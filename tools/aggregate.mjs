/**
 * 大绿叶 ACE 云端共享黑名单 —— 聚合脚本
 *
 * 跑在仓库里的 GitHub Actions（每 30 分钟），也可以在本地手动跑：
 *   1. 从投递箱（ntfy 主题）拉最近 12 小时的客户端上报
 *   2. 合并进 data/reports.json（每个 id 记录各房主最近一次的理由与级别）
 *   3. 按规则生成公开名单 global.txt / global.json
 *
 * 规则：
 *   · 恶劣 lv=1（攻速/移速/传送/旋转/生成/销毁/穿墙/无敌/自瞄/删单位/炸端）——任意 1 个房主实锤即入榜
 *   · 普通 lv=0（改名/眩晕/击飞/秒吃/特效…）——需要 MIN_REPORTS 个不同房主都报过
 *   · exclude.txt 里的 id 永不入榜；manual_deny.txt 里的 id 强制入榜
 *   · 超过 EXPIRE_DAYS 没再被上报的记录自动清掉
 *
 * 用法：
 *   node tools/aggregate.mjs            # 正常聚合
 *   node tools/aggregate.mjs --dry      # 只打印，不写文件
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const CHANNEL = process.env.ACE_CHANNEL || 'https://ntfy.sh/acebl-9c4f2a7d61';
const WINDOW = process.env.ACE_WINDOW || '12h';
const MIN_REPORTS = 2;
const EXPIRE_DAYS = 180;
const DAY = 86400 * 1000;
const ID_RE = /^[0-9a-f]{16,32}$/;
const HOST_RE = /^[0-9a-f]{16}$/;
const DRY = process.argv.includes('--dry');

const root = process.cwd();
const reportsPath = path.join(root, 'data', 'reports.json');

function readJson(p, fallback) {
  try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return fallback; }
}

function readIdList(name) {
  try {
    return new Set(
      fs.readFileSync(path.join(root, name), 'utf8')
        .split(/\r?\n/).map(s => s.trim().toLowerCase())
        .filter(s => s && !s.startsWith('#') && ID_RE.test(s))
    );
  } catch { return new Set(); }
}

async function poll() {
  const url = `${CHANNEL}/json?poll=1&since=${encodeURIComponent(WINDOW)}`;
  const r = await fetch(url, { headers: { 'User-Agent': 'ace-aggregate' } });
  if (!r.ok) throw new Error(`poll ${r.status} ${await r.text()}`);
  const text = await r.text();
  const out = [];
  for (const line of text.split('\n')) {
    const s = line.trim();
    if (!s) continue;
    let ev;
    try { ev = JSON.parse(s); } catch { continue; }
    if (ev.event !== 'message' || !ev.message) continue;
    out.push(ev);
  }
  return out;
}

/**
 * 行签名密钥 —— 必须与客户端 AceCloud.Sign() 里的 _keyParts 拼起来的字符串完全一致：
 *   "ace|board" + "|2026-12|" + "7f3a9c5e"
 * 只挡"知道投递箱地址就往里灌假 ID"的路人；挡不住肯反编译 DLL 的人（那是另一个量级的事）。
 */
const HMAC_KEY = process.env.ACE_HMAC_KEY || 'ace|board|2026-12|7f3a9c5e';

/** 时间戳容差：太旧（>45 天）或太新（>1 天）的行一律丢弃，防止有人重放老消息刷名单 */
const TS_MAX_OLD = 45 * DAY;
const TS_MAX_FUTURE = 1 * DAY;

/** 行签名：HMAC-SHA256(key, "host|ts|id|lv") 的前 8 字节，16 位小写 hex（与客户端一致） */
function lineSig(host, ts, id, lv) {
  const mac = crypto.createHmac('sha256', HMAC_KEY).update(`${host}|${ts}|${id}|${lv}`).digest();
  return mac.subarray(0, 8).toString('hex');
}

/**
 * 一行格式：
 *   v2|host|ts|id|lv|sig|reason   ← 带签名，可信
 *   v1|host|ts|id|lv|reason       ← 老版本客户端，无签名，只能算"待人工核对"，一律按普通级别处理
 */
function parseLine(msg, now) {
  const body = String(msg);
  const parts = body.split('|');
  if (parts.length < 6) return null;

  const marked = parts[0] === 'v2';
  if (!marked && parts[0] !== 'v1') return null;

  const host = parts[1].trim().toLowerCase();
  const tsRaw = parts[2].trim();
  const ts = Number(tsRaw) * 1000;
  const id = parts[3].trim().toLowerCase();
  let lv = parts[4] === '1' ? 1 : 0;
  let sig = '';
  let reason;
  if (marked) {
    sig = parts[5].trim().toLowerCase();
    reason = parts.slice(6).join('|').trim().slice(0, 120) || '未标注';
  } else {
    reason = parts.slice(5).join('|').trim().slice(0, 120) || '未标注';
  }

  if (!HOST_RE.test(host) || !ID_RE.test(id) || !ts) return null;
  if (ts < now - TS_MAX_OLD || ts > now + TS_MAX_FUTURE) return null;

  if (marked) {
    const want = lineSig(host, tsRaw, id, String(parts[4] === '1' ? 1 : 0));
    if (sig !== want) {
      badSig++;
      return null;
    }
    verified++;
  } else {
    // 老格式没有签名：可以被任何人伪造，所以只能降级成普通条目，绝不触发"单个房主即入榜"
    lv = 0;
    unsigned++;
  }
  return { host, ts, id, lv, reason, signed: marked };
}

let verified = 0, unsigned = 0, badSig = 0;

function prune(reports, now) {
  const cutoff = now - EXPIRE_DAYS * DAY;
  for (const [id, rec] of Object.entries(reports)) {
    if (!rec || !rec.h) { delete reports[id]; continue; }
    let keep = 0, last = 0;
    for (const [host, v] of Object.entries(rec.h)) {
      if (!v || !v.t || v.t < cutoff) { delete rec.h[host]; continue; }
      keep++;
      if (v.t > last) last = v.t;
    }
    rec.last = last;
    if (!keep) delete reports[id];
  }
}

function board(reports, exclude, manual) {
  const listed = new Map();
  for (const [id, rec] of Object.entries(reports)) {
    if (exclude.has(id)) continue;
    const hosts = Object.values(rec.h || {});
    const hard = hosts.some(v => v.lv === 1);
    if (hard || hosts.length >= MIN_REPORTS) {
      listed.set(id, {
        hosts: hosts.length,
        hard,
        last: rec.last,
        reasons: [...new Set(hosts.map(v => v.r).filter(Boolean))].slice(0, 3)
      });
    }
  }
  for (const id of manual) {
    if (exclude.has(id)) continue;
    if (!listed.has(id)) listed.set(id, { hosts: 999, hard: true, last: Date.now(), reasons: ['manual'] });
  }
  return listed;
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

function hhmmss(d) {
  return d.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
}

async function main() {
  const now = Date.now();
  const reports = readJson(reportsPath, {});

  let events = [];
  try {
    events = await poll();
  } catch (e) {
    console.error('拉取上报失败（本轮跳过聚合，保留上一版名单）:', e.message);
    process.exit(0);
  }

  let added = 0, touched = 0;
  for (const ev of events) {
    // 一条消息里可能有多行（客户端按 3.2KB 打包），逐行解析
    for (const rawLine of String(ev.message).split('\n')) {
      const p = parseLine(rawLine, now);
      if (!p) continue;
      let rec = reports[p.id];
      if (!rec) { rec = { h: {}, last: p.ts }; reports[p.id] = rec; }
      const old = rec.h[p.host];
      if (!old || p.ts >= old.t) {
        rec.h[p.host] = { t: p.ts, lv: p.lv, r: p.reason };
        touched++;
        if (!old) added++;
      }
    }
  }

  prune(reports, now);

  const exclude = readIdList('exclude.txt');
  const manual = readIdList('manual_deny.txt');
  const listed = board(reports, exclude, manual);

  const ids = [...listed.keys()].sort();
  let hardCount = 0;
  for (const v of listed.values()) if (v.hard) hardCount++;

  const stamp = new Date(now);
  const txt = [
    '# ACE 云端黑名单 v2 - 一行一个玩家ID（32 位），`#` 开头为注释。客户端只读，写入仅限仓库拥有者。',
    `# updated ${hhmmss(stamp)} count=${ids.length} hard=${hardCount} minReports=${MIN_REPORTS} expireDays=${EXPIRE_DAYS}`,
    ...ids
  ].join('\n') + '\n';

  const meta = {
    version: 2,
    updated: stamp.toISOString(),
    count: ids.length,
    hard: hardCount,
    minReports: MIN_REPORTS,
    expireDays: EXPIRE_DAYS,
    sha256: await sha256Hex(txt)
  };

  console.log(`签名校验：通过 ${verified}，无签名降级 ${unsigned}，签名错误丢弃 ${badSig}`);
  console.log(`投递箱 ${events.length} 条消息 → 合并 ${touched} 条（新 id ${added} 个）`);
  console.log(`记录库 ${Object.keys(reports).length} 个 id，公开名单 ${ids.length} 条（恶劣 ${hardCount}）`);

  if (DRY) return;

  fs.mkdirSync(path.join(root, 'data'), { recursive: true });
  fs.writeFileSync(reportsPath, JSON.stringify(reports) + '\n', 'utf8');
  fs.writeFileSync(path.join(root, 'global.txt'), txt, 'utf8');
  fs.writeFileSync(path.join(root, 'global.json'), JSON.stringify(meta, null, 1) + '\n', 'utf8');
}

main().catch(e => { console.error(e); process.exit(1); });


