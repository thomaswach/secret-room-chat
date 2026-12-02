// Secret Room Chat — relay server.
// The server NEVER sees plaintext or keys: clients send only AES-256-GCM
// ciphertext frames. Ciphertext frames are kept in memory for up to 168
// hours so a participant can reopen the page and catch up; they expire
// automatically and either participant can purge them instantly.
// Nothing is written to disk and no content is logged.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const PUBLIC = path.join(__dirname, 'public');
const HISTORY_TTL_MS = 168 * 3600 * 1000;
const HISTORY_CAP = 1000;
let globalCap = parseInt(process.env.GLOBAL_CAP || '2500', 10); // max members across ALL rooms combined; admin-adjustable (2–2000), persisted as sys:cap
let fullLatch = false; // once the cap is hit, joins stay refused until total drops below the cap

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml' };

// ---------- Accounts & friends (optional layer) ----------
// Data lives in Upstash Redis (REST) when UPSTASH_REDIS_REST_URL/TOKEN
// are configured; otherwise an in-memory stand-in is used (local tests —
// accounts then vanish on restart). Passwords are stored ONLY as scrypt
// hashes with a per-user random salt. An account row also holds the
// user's public key and their private key encrypted client-side with a
// password-derived key: the server can never read the private key, and
// a forgotten password means the identity is unrecoverable.
const UP_URL = (process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/+$/, '');
const UP_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || '';
const memStore = new Map();
// All Upstash traffic uses the documented JSON-body command form:
// POST the command as a JSON array to the REST URL, read {"result":…}.
// (The path-style /setnx/ form silently failed against the real API,
// which broke registration on the first live deploy — do not go back.)
async function upCmd(...args) {
  const r = await fetch(UP_URL, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + UP_TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify(args.map(a => String(a)))
  });
  const j = await r.json();
  if (j && j.error) { console.error('upstash rejected', args[0], '-', j.error); throw new Error('upstash error: ' + j.error); }
  return j ? j.result : null;
}
async function kvGet(key) {
  if (!UP_URL) return memStore.has(key) ? memStore.get(key) : null;
  return await upCmd('GET', key);
}
async function kvSet(key, val, exSec) {
  if (!UP_URL) { memStore.set(key, val); return true; }
  const r = exSec ? await upCmd('SET', key, val, 'EX', exSec) : await upCmd('SET', key, val);
  return r === 'OK';
}
async function kvSetNx(key, val) {
  if (!UP_URL) { if (memStore.has(key)) return false; memStore.set(key, val); return true; }
  return (await upCmd('SET', key, val, 'NX')) === 'OK';
}
async function kvDel(key) {
  if (!UP_URL) { memStore.delete(key); return; }
  await upCmd('DEL', key);
}
const scryptAsync = (pass, salt) => new Promise((res, rej) => crypto.scrypt(pass, salt, 64, (e, k) => (e ? rej(e) : res(k))));
async function hashPass(pass) {
  const salt = crypto.randomBytes(16);
  const h = await scryptAsync(pass, salt);
  return { salt: salt.toString('hex'), hash: h.toString('hex') };
}
async function checkPass(pass, saltHex, hashHex) {
  const h = await scryptAsync(pass, Buffer.from(saltHex, 'hex'));
  const want = Buffer.from(hashHex, 'hex');
  return h.length === want.length && crypto.timingSafeEqual(h, want);
}
// Abuse brake: 15 consecutive failures lock the key for 10 minutes.
const failMap = new Map();
function rateLimited(key) { const e = failMap.get(key); return !!(e && e.until > Date.now()); }
function noteFail(key) {
  const e = failMap.get(key) || { n: 0, until: 0 };
  e.n++;
  if (e.n >= 15) { e.until = Date.now() + 10 * 60 * 1000; e.n = 0; }
  failMap.set(key, e);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', c => { data += c; if (data.length > 128 * 1024) { reject(new Error('too large')); req.destroy(); } });
    req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch { reject(new Error('bad json')); } });
    req.on('error', reject);
  });
}
function jsonRes(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}
function tokenOf(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  return m ? m[1] : null;
}
async function authUser(req) {
  const t = tokenOf(req);
  if (!t) return null;
  const exp = adminSessions.get(t);
  if (exp) {
    if (exp > Date.now()) return SEED_ADMIN_ROW ? SEED_ADMIN_ROW.name : null;
    adminSessions.delete(t);
    return null;
  }
  return (await kvGet('sess:' + t)) || null;
}
// Per-user session list so a password change or account deletion can
// sign out every other device.
async function addSession(name, token) {
  const k = 'usess:' + name.toLowerCase();
  const arr = JSON.parse((await kvGet(k)) || '[]');
  arr.push(token);
  while (arr.length > 10) arr.shift();
  await kvSet(k, JSON.stringify(arr));
}
async function dropSessions(name, exceptToken) {
  const k = 'usess:' + name.toLowerCase();
  const arr = JSON.parse((await kvGet(k)) || '[]');
  for (const t of arr) if (t !== exceptToken) await kvDel('sess:' + t);
  await kvSet(k, JSON.stringify(exceptToken ? [exceptToken] : []));
}
async function removeSession(name, token) {
  const k = 'usess:' + name.toLowerCase();
  const arr = JSON.parse((await kvGet(k)) || '[]');
  await kvSet(k, JSON.stringify(arr.filter(t => t !== token)));
}
const NAME_RE = /^[a-zA-Z0-9_]{3,20}$/;
// Password policy: 6–20 chars, must contain an English letter; digits
// and symbols allowed (printable ASCII, no spaces).
function passPolicyOk(p) {
  return typeof p === 'string' && p.length >= 6 && p.length <= 20 && /[a-zA-Z]/.test(p) && /^[!-~]+$/.test(p);
}
const PASS_ERR = '密码需为 6–20 位，必须包含英文字母，可含数字或符号';
// Admin accounts: usernames in ADMIN_USERS (comma-separated env) get
// the admin section in settings. One admin account can optionally be
// seeded from the SEED_ADMIN_JSON env var — a JSON object shaped like a
// registered account row ({"name","salt","hash","pub","wrapped",
// "created"}), holding only a salted scrypt hash and the
// password-wrapped identity, exactly like a normal registration; the
// seed applies only when the account does not exist yet, so an in-app
// password change permanently replaces it. With SEED_ADMIN_JSON unset
// there is no seeded account and the standalone admin entrance below
// is disabled.
const ADMIN_USERS = new Set((process.env.ADMIN_USERS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean));
const SEED_ADMIN_ROW = (() => {
  try {
    const r = JSON.parse(process.env.SEED_ADMIN_JSON || '');
    if (r && typeof r.name === 'string' && r.salt && r.hash) return r;
  } catch {}
  return null;
})();
let allOffline = false; // admin "everyone out" switch: refuses all room joins while on
let dead = false; // set by the admin nuke (or the sys:dead tombstone at boot): the site serves nothing
// Standalone admin entrance: the admin password alone (checked against
// the seed hash supplied via SEED_ADMIN_JSON) mints an in-memory session, so the
// admin can always get in — even while the account database is down.
// Sessions live only in RAM; a restart signs the admin out.
const adminSessions = new Map(); // token -> expiry timestamp
const adminLoginGuard = { fails: 0, lockUntil: 0 };
let noticeText = ''; // site-wide announcement set by the admin; persisted as sys:notice
async function kvWipeAll() {
  if (!UP_URL) { memStore.clear(); return; }
  await upCmd('FLUSHDB');
}
async function listAccounts() {
  const rows = [];
  if (!UP_URL) {
    for (const [k, v] of memStore) {
      if (k.startsWith('acct:')) { try { rows.push(JSON.parse(v)); } catch {} }
    }
    return rows;
  }
  let cursor = '0';
  do {
    const res = (await upCmd('SCAN', cursor, 'MATCH', 'acct:*', 'COUNT', 200)) || ['0', []];
    cursor = res[0];
    for (const k of res[1] || []) {
      const v = await kvGet(k);
      if (v) { try { rows.push(JSON.parse(v)); } catch {} }
    }
  } while (String(cursor) !== '0');
  return rows;
}
async function requireAdmin(req, res) {
  const name = await authUser(req);
  if (!name || !ADMIN_USERS.has(name.toLowerCase())) { jsonRes(res, 403, { error: '无权限' }); return null; }
  return name;
}
async function handleApi(req, res, url) {
  if (url === '/api/admin-login' && req.method === 'POST') {
    if (!SEED_ADMIN_ROW) return jsonRes(res, 404, { error: '管理员入口未启用' });
    if (adminLoginGuard.lockUntil > Date.now()) return jsonRes(res, 429, { error: '尝试次数过多，请 10 分钟后再试' });
    const b = await readBody(req);
    const ok = await checkPass(String(b.pass || ''), SEED_ADMIN_ROW.salt, SEED_ADMIN_ROW.hash);
    if (!ok) {
      adminLoginGuard.fails++;
      if (adminLoginGuard.fails >= 15) { adminLoginGuard.lockUntil = Date.now() + 600000; adminLoginGuard.fails = 0; }
      return jsonRes(res, 401, { error: '密码不正确' });
    }
    adminLoginGuard.fails = 0;
    const token = crypto.randomBytes(32).toString('hex');
    adminSessions.set(token, Date.now() + 30 * 864e5);
    return jsonRes(res, 200, { token, name: SEED_ADMIN_ROW.name, pub: SEED_ADMIN_ROW.pub, wrapped: SEED_ADMIN_ROW.wrapped, isAdmin: true, standalone: true });
  }
  if (url === '/api/notice' && req.method === 'GET') {
    return jsonRes(res, 200, { text: noticeText });
  }
  if (url === '/api/register' && req.method === 'POST') {
    const b = await readBody(req);
    const name = String(b.user || '');
    const pass = String(b.pass || '');
    if (!NAME_RE.test(name)) return jsonRes(res, 400, { error: '用户名需为 3–20 位字母、数字或下划线' });
    if (!passPolicyOk(pass)) return jsonRes(res, 400, { error: PASS_ERR });
    if (typeof b.pub !== 'string' || !b.pub || b.pub.length > 1024 || typeof b.wrapped !== 'string' || !b.wrapped || b.wrapped.length > 8192) return jsonRes(res, 400, { error: '数据不完整' });
    const ipKey = 'reg:' + (req.socket.remoteAddress || '');
    if (rateLimited(ipKey)) return jsonRes(res, 429, { error: '操作过于频繁，请稍后再试' });
    const { salt, hash } = await hashPass(pass);
    const row = JSON.stringify({ name, salt, hash, pub: b.pub, wrapped: b.wrapped, created: Date.now() });
    const ok = await kvSetNx('acct:' + name.toLowerCase(), row);
    if (!ok) { noteFail(ipKey); return jsonRes(res, 409, { error: '用户名已被注册' }); }
    const token = crypto.randomBytes(32).toString('hex');
    await kvSet('sess:' + token, name, 30 * 24 * 3600);
    await addSession(name, token);
    return jsonRes(res, 200, { token, name, pub: b.pub, wrapped: b.wrapped, isAdmin: ADMIN_USERS.has(name.toLowerCase()) });
  }
  if (url === '/api/login' && req.method === 'POST') {
    const b = await readBody(req);
    const name = String(b.user || '');
    const pass = String(b.pass || '');
    const key = 'login:' + name.toLowerCase() + ':' + (req.socket.remoteAddress || '');
    if (rateLimited(key)) return jsonRes(res, 429, { error: '尝试次数过多，请 10 分钟后再试' });
    const raw = await kvGet('acct:' + name.toLowerCase());
    if (!raw) { noteFail(key); return jsonRes(res, 401, { error: '用户名或密码不正确' }); }
    const row = JSON.parse(raw);
    if (!(await checkPass(pass, row.salt, row.hash))) { noteFail(key); return jsonRes(res, 401, { error: '用户名或密码不正确' }); }
    failMap.delete(key);
    if (row.banned) return jsonRes(res, 403, { error: '该账号已被封禁' });
    const token = crypto.randomBytes(32).toString('hex');
    await kvSet('sess:' + token, row.name, 30 * 24 * 3600);
    await addSession(row.name, token);
    return jsonRes(res, 200, { token, name: row.name, pub: row.pub, wrapped: row.wrapped, isAdmin: ADMIN_USERS.has(row.name.toLowerCase()) });
  }
  if (url === '/api/me' && req.method === 'GET') {
    const t = tokenOf(req);
    if (t && adminSessions.has(t) && SEED_ADMIN_ROW) return jsonRes(res, 200, { name: SEED_ADMIN_ROW.name, pub: SEED_ADMIN_ROW.pub, isAdmin: true, standalone: true });
    const name = await authUser(req);
    if (!name) return jsonRes(res, 401, { error: '未登录' });
    const raw = await kvGet('acct:' + name.toLowerCase());
    if (!raw) return jsonRes(res, 401, { error: '未登录' });
    const row = JSON.parse(raw);
    return jsonRes(res, 200, { name: row.name, pub: row.pub, isAdmin: ADMIN_USERS.has(row.name.toLowerCase()), notifyEmail: row.notifyEmail || '' });
  }
  // Email notifications (opt-in): the user stores a notification address
  // on their account, but it only becomes active after a one-time 6-digit
  // code sent to that address is entered correctly. Turning it off needs
  // no code. Codes are stored as hashes, expire in 10 minutes, and allow
  // 5 attempts; resends are limited to one per minute per account.
  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
  if (url === '/api/notify-email/request' && req.method === 'POST') {
    const name = await authUser(req);
    if (!name) return jsonRes(res, 401, { error: '未登录' });
    const b = await readBody(req);
    const email = String(b.email || '').trim();
    if (email.length > 254 || !EMAIL_RE.test(email)) return jsonRes(res, 400, { error: '邮箱格式不正确' });
    const key = 'ncode:' + name.toLowerCase();
    const prev = JSON.parse((await kvGet(key)) || 'null');
    if (prev && Date.now() - (prev.sentAt || 0) < 60 * 1000) return jsonRes(res, 429, { error: '发送过于频繁，请稍后再试' });
    const dayKey = 'ncode-day:' + name.toLowerCase();
    const today = new Date().toISOString().slice(0, 10);
    const dayRec = JSON.parse((await kvGet(dayKey)) || 'null');
    const sentToday = dayRec && dayRec.day === today ? dayRec.n : 0;
    if (sentToday >= 10) return jsonRes(res, 429, { error: '今日发送次数已达上限' });
    await kvSet(dayKey, JSON.stringify({ day: today, n: sentToday + 1 }));
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
    const hash = crypto.createHash('sha256').update(code + ':' + name.toLowerCase()).digest('hex');
    await kvSet(key, JSON.stringify({ email, hash, exp: Date.now() + 10 * 60 * 1000, tries: 0, sentAt: Date.now() }));
    const sent = await sendMail(email, '验证码', '你正在开启消息提醒邮箱。\n\n验证码：' + code + '（10 分钟内有效）\n\n如非本人操作，请忽略本邮件。');
    if (!sent) { await kvDel(key); return jsonRes(res, 503, { error: '邮件服务暂不可用' }); }
    return jsonRes(res, 200, { ok: true });
  }
  if (url === '/api/notify-email/verify' && req.method === 'POST') {
    const name = await authUser(req);
    if (!name) return jsonRes(res, 401, { error: '未登录' });
    const b = await readBody(req);
    const key = 'ncode:' + name.toLowerCase();
    const rec = JSON.parse((await kvGet(key)) || 'null');
    if (!rec || rec.exp < Date.now() || rec.tries >= 5) { await kvDel(key); return jsonRes(res, 400, { error: '验证码已失效，请重新发送' }); }
    const hash = crypto.createHash('sha256').update(String(b.code || '').trim() + ':' + name.toLowerCase()).digest('hex');
    const got = Buffer.from(hash), want = Buffer.from(rec.hash || '');
    if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) {
      rec.tries++;
      await kvSet(key, JSON.stringify(rec));
      return jsonRes(res, 401, { error: '验证码不正确' });
    }
    const raw = await kvGet('acct:' + name.toLowerCase());
    if (!raw) return jsonRes(res, 401, { error: '未登录' });
    const row = JSON.parse(raw);
    row.notifyEmail = rec.email;
    await kvSet('acct:' + name.toLowerCase(), JSON.stringify(row));
    await kvDel(key);
    return jsonRes(res, 200, { ok: true, email: rec.email });
  }
  if (url === '/api/notify-email/disable' && req.method === 'POST') {
    const name = await authUser(req);
    if (!name) return jsonRes(res, 401, { error: '未登录' });
    const raw = await kvGet('acct:' + name.toLowerCase());
    if (raw) {
      const row = JSON.parse(raw);
      row.notifyEmail = '';
      await kvSet('acct:' + name.toLowerCase(), JSON.stringify(row));
    }
    await kvDel('ncode:' + name.toLowerCase());
    return jsonRes(res, 200, { ok: true });
  }
  // Account recovery: only accounts that enabled the notification email
  // can recover. A one-time code sent to that verified address authorizes
  // a full password + identity reset, and every existing session is
  // signed out. The request endpoint always answers 200 so it cannot be
  // used to probe which accounts exist or have recovery enabled.
  if (url === '/api/recover/request' && req.method === 'POST') {
    const b = await readBody(req);
    const name = String(b.user || '');
    const ipKey = 'rcvr:' + name.toLowerCase() + ':' + (req.socket.remoteAddress || '');
    if (rateLimited(ipKey)) return jsonRes(res, 429, { error: '尝试次数过多，请 10 分钟后再试' });
    const raw = NAME_RE.test(name) ? await kvGet('acct:' + name.toLowerCase()) : null;
    const row = raw ? JSON.parse(raw) : null;
    if (row && row.notifyEmail && !row.banned) {
      const key = 'rcode:' + name.toLowerCase();
      const prev = JSON.parse((await kvGet(key)) || 'null');
      if (!prev || Date.now() - (prev.sentAt || 0) >= 60 * 1000) {
        const dayKey = 'rcode-day:' + name.toLowerCase();
        const today = new Date().toISOString().slice(0, 10);
        const dayRec = JSON.parse((await kvGet(dayKey)) || 'null');
        const sentToday = dayRec && dayRec.day === today ? dayRec.n : 0;
        if (sentToday < 10) {
          await kvSet(dayKey, JSON.stringify({ day: today, n: sentToday + 1 }));
          const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
          const hash = crypto.createHash('sha256').update(code + ':' + name.toLowerCase()).digest('hex');
          await kvSet(key, JSON.stringify({ hash, exp: Date.now() + 10 * 60 * 1000, tries: 0, sentAt: Date.now() }));
          const sent = await sendMail(row.notifyEmail, '账号找回验证码', '你正在找回账号 ' + row.name + '。\n\n验证码：' + code + '（10 分钟内有效）\n\n如非本人操作，请忽略本邮件。');
          if (!sent) await kvDel(key);
        }
      }
    }
    return jsonRes(res, 200, { ok: true });
  }
  if (url === '/api/recover/verify' && req.method === 'POST') {
    const b = await readBody(req);
    const name = String(b.user || '');
    const pass = String(b.pass || '');
    const ipKey = 'rcvr:' + name.toLowerCase() + ':' + (req.socket.remoteAddress || '');
    if (rateLimited(ipKey)) return jsonRes(res, 429, { error: '尝试次数过多，请 10 分钟后再试' });
    if (!NAME_RE.test(name) || !passPolicyOk(pass)) { noteFail(ipKey); return jsonRes(res, 400, { error: '参数不正确' }); }
    if (typeof b.pub !== 'string' || !b.pub || b.pub.length > 1024 || typeof b.wrapped !== 'string' || !b.wrapped || b.wrapped.length > 8192) return jsonRes(res, 400, { error: '数据不完整' });
    const key = 'rcode:' + name.toLowerCase();
    const rec = JSON.parse((await kvGet(key)) || 'null');
    if (!rec || rec.exp < Date.now() || rec.tries >= 5) { if (rec) await kvDel(key); noteFail(ipKey); return jsonRes(res, 400, { error: '验证码已失效，请重新发送' }); }
    const hash = crypto.createHash('sha256').update(String(b.code || '').trim() + ':' + name.toLowerCase()).digest('hex');
    const got = Buffer.from(hash), want = Buffer.from(rec.hash || '');
    if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) {
      rec.tries++;
      await kvSet(key, JSON.stringify(rec));
      noteFail(ipKey);
      return jsonRes(res, 401, { error: '验证码不正确' });
    }
    const raw = await kvGet('acct:' + name.toLowerCase());
    if (!raw) return jsonRes(res, 400, { error: '验证码已失效，请重新发送' });
    const row = JSON.parse(raw);
    if (row.banned) return jsonRes(res, 403, { error: '该账号已被封禁' });
    const fresh = await hashPass(pass);
    row.salt = fresh.salt; row.hash = fresh.hash; row.pub = b.pub; row.wrapped = b.wrapped;
    await kvSet('acct:' + name.toLowerCase(), JSON.stringify(row));
    await kvDel(key);
    await kvDel('ncode:' + name.toLowerCase());
    await dropSessions(name, null);
    const token = crypto.randomBytes(32).toString('hex');
    await kvSet('sess:' + token, row.name, 30 * 24 * 3600);
    await addSession(row.name, token);
    return jsonRes(res, 200, { token, name: row.name, pub: row.pub, wrapped: row.wrapped, isAdmin: ADMIN_USERS.has(row.name.toLowerCase()) });
  }
  if (url === '/api/logout' && req.method === 'POST') {
    const t = tokenOf(req);
    if (t) {
      adminSessions.delete(t);
      try {
        const name = await kvGet('sess:' + t);
        await kvDel('sess:' + t);
        if (name) await removeSession(name, t);
      } catch {}
    }
    return jsonRes(res, 200, { ok: true });
  }
  if (url === '/api/change-password' && req.method === 'POST') {
    const name = await authUser(req);
    if (!name) return jsonRes(res, 401, { error: '未登录' });
    const b = await readBody(req);
    const oldPass = String(b.oldPass || '');
    const newPass = String(b.newPass || '');
    if (!passPolicyOk(newPass)) return jsonRes(res, 400, { error: PASS_ERR });
    if (typeof b.wrapped !== 'string' || !b.wrapped || b.wrapped.length > 8192) return jsonRes(res, 400, { error: '数据不完整' });
    const key = 'pw:' + name.toLowerCase() + ':' + (req.socket.remoteAddress || '');
    if (rateLimited(key)) return jsonRes(res, 429, { error: '尝试次数过多，请 10 分钟后再试' });
    const raw = await kvGet('acct:' + name.toLowerCase());
    if (!raw) return jsonRes(res, 401, { error: '未登录' });
    const row = JSON.parse(raw);
    if (!(await checkPass(oldPass, row.salt, row.hash))) { noteFail(key); return jsonRes(res, 401, { error: '原密码不正确' }); }
    const { salt, hash } = await hashPass(newPass);
    row.salt = salt; row.hash = hash; row.wrapped = b.wrapped;
    await kvSet('acct:' + name.toLowerCase(), JSON.stringify(row));
    await dropSessions(name, tokenOf(req)); // sign out every other device
    return jsonRes(res, 200, { ok: true });
  }
  if (url === '/api/delete-account' && req.method === 'POST') {
    const name = await authUser(req);
    if (!name) return jsonRes(res, 401, { error: '未登录' });
    if (ADMIN_USERS.has(name.toLowerCase())) return jsonRes(res, 400, { error: '管理员账号不能注销' });
    const b = await readBody(req);
    const key = 'pw:' + name.toLowerCase() + ':' + (req.socket.remoteAddress || '');
    if (rateLimited(key)) return jsonRes(res, 429, { error: '尝试次数过多，请 10 分钟后再试' });
    const raw = await kvGet('acct:' + name.toLowerCase());
    if (!raw) return jsonRes(res, 401, { error: '未登录' });
    const row = JSON.parse(raw);
    if (!(await checkPass(String(b.pass || ''), row.salt, row.hash))) { noteFail(key); return jsonRes(res, 401, { error: '密码不正确' }); }
    await dropSessions(name, null);
    await kvDel('friends:' + name.toLowerCase());
    await kvDel('freq:' + name.toLowerCase());
    await kvDel('usess:' + name.toLowerCase());
    await kvDel('acct:' + name.toLowerCase());
    return jsonRes(res, 200, { ok: true });
  }
  if (url === '/api/friends') {
    const name = await authUser(req);
    if (!name) return jsonRes(res, 401, { error: '未登录' });
    const fkey = 'friends:' + name.toLowerCase();
    const list = JSON.parse((await kvGet(fkey)) || '[]');
    if (req.method === 'GET') return jsonRes(res, 200, { friends: list });
    const b = await readBody(req);
    const target = String(b.name || '');
    if (req.method === 'DELETE') {
      const next = list.filter(f => f.name.toLowerCase() !== target.toLowerCase());
      await kvSet(fkey, JSON.stringify(next));
      return jsonRes(res, 200, { friends: next });
    }
  }
  // Friend requests: adding a friend needs the other side's consent.
  // A request lands in the target's inbox (freq:<name>); accepting adds
  // BOTH users to each other's friend lists.
  if (url === '/api/friend-request' && req.method === 'POST') {
    const name = await authUser(req);
    if (!name) return jsonRes(res, 401, { error: '未登录' });
    const b = await readBody(req);
    const target = String(b.name || '');
    if (!NAME_RE.test(target)) return jsonRes(res, 400, { error: '用户名格式不对' });
    if (target.toLowerCase() === name.toLowerCase()) return jsonRes(res, 400, { error: '不能添加自己' });
    const traw = await kvGet('acct:' + target.toLowerCase());
    if (!traw) return jsonRes(res, 404, { error: '用户不存在' });
    const myFriends = JSON.parse((await kvGet('friends:' + name.toLowerCase())) || '[]');
    if (myFriends.some(f => f.name.toLowerCase() === target.toLowerCase())) return jsonRes(res, 400, { error: '对方已经是你的好友' });
    const fkey = 'freq:' + target.toLowerCase();
    const pend = JSON.parse((await kvGet(fkey)) || '[]');
    if (pend.some(p => p.name.toLowerCase() === name.toLowerCase())) return jsonRes(res, 200, { ok: true, already: true });
    const me = JSON.parse(await kvGet('acct:' + name.toLowerCase()));
    pend.push({ name: me.name, pub: me.pub, ts: Date.now() });
    while (pend.length > 50) pend.shift();
    await kvSet(fkey, JSON.stringify(pend));
    return jsonRes(res, 200, { ok: true });
  }
  if (url === '/api/friend-requests' && req.method === 'GET') {
    const name = await authUser(req);
    if (!name) return jsonRes(res, 401, { error: '未登录' });
    const pend = JSON.parse((await kvGet('freq:' + name.toLowerCase())) || '[]');
    return jsonRes(res, 200, { requests: pend });
  }
  if ((url === '/api/friend-requests/accept' || url === '/api/friend-requests/reject') && req.method === 'POST') {
    const name = await authUser(req);
    if (!name) return jsonRes(res, 401, { error: '未登录' });
    const b = await readBody(req);
    const target = String(b.name || '').toLowerCase();
    const fkey = 'freq:' + name.toLowerCase();
    const pend = JSON.parse((await kvGet(fkey)) || '[]');
    const entry = pend.find(p => p.name.toLowerCase() === target);
    if (!entry) return jsonRes(res, 404, { error: '没有这条申请' });
    await kvSet(fkey, JSON.stringify(pend.filter(p => p.name.toLowerCase() !== target)));
    if (url.endsWith('/reject')) return jsonRes(res, 200, { ok: true });
    const myRow = JSON.parse(await kvGet('acct:' + name.toLowerCase()));
    const myFriends = JSON.parse((await kvGet('friends:' + name.toLowerCase())) || '[]');
    if (!myFriends.some(f => f.name.toLowerCase() === target)) {
      myFriends.push({ name: entry.name, pub: entry.pub });
      await kvSet('friends:' + name.toLowerCase(), JSON.stringify(myFriends));
    }
    const theirKey = 'friends:' + entry.name.toLowerCase();
    const theirFriends = JSON.parse((await kvGet(theirKey)) || '[]');
    if (!theirFriends.some(f => f.name.toLowerCase() === name.toLowerCase())) {
      theirFriends.push({ name: myRow.name, pub: myRow.pub });
      await kvSet(theirKey, JSON.stringify(theirFriends));
    }
    return jsonRes(res, 200, { ok: true, friends: myFriends });
  }
  // ---------- Admin (usernames in ADMIN_USERS) ----------
  if (url === '/api/admin/users' && req.method === 'GET') {
    if (!(await requireAdmin(req, res))) return;
    let rows;
    try { rows = await listAccounts(); } catch { return jsonRes(res, 200, { users: [], dbDown: true }); }
    const users = [];
    for (const row of rows) {
      const friends = JSON.parse((await kvGet('friends:' + row.name.toLowerCase())) || '[]');
      const sess = JSON.parse((await kvGet('usess:' + row.name.toLowerCase())) || '[]');
      users.push({ name: row.name, created: row.created || null, banned: !!row.banned, friends: friends.length, sessions: sess.length, admin: ADMIN_USERS.has(row.name.toLowerCase()) });
    }
    users.sort((a, b) => (a.created || 0) - (b.created || 0));
    return jsonRes(res, 200, { users });
  }
  if (url === '/api/admin/stats' && req.method === 'GET') {
    if (!(await requireAdmin(req, res))) return;
    let rows = null;
    try { rows = await listAccounts(); } catch {}
    let online = 0;
    for (const s of rooms.values()) online += s.size;
    return jsonRes(res, 200, { accounts: rows ? rows.length : null, banned: rows ? rows.filter(r => r.banned).length : null, rooms: rooms.size, online, allOffline, cap: globalCap, notice: noticeText, dbDown: !rows });
  }
  if (url === '/api/admin/cap' && req.method === 'POST') {
    if (!(await requireAdmin(req, res))) return;
    const b = await readBody(req);
    const n = Number(b.cap);
    if (!Number.isInteger(n) || n < 2 || n > 2000) return jsonRes(res, 400, { error: '在线上限须为 2–2000 的整数' });
    globalCap = n;
    try { await kvSet('sys:cap', String(n)); } catch {}
    return jsonRes(res, 200, { ok: true, cap: globalCap });
  }
  if (url === '/api/admin/notice' && req.method === 'POST') {
    if (!(await requireAdmin(req, res))) return;
    const b = await readBody(req);
    noticeText = String(b.text || '').trim().slice(0, 200);
    try { if (noticeText) await kvSet('sys:notice', noticeText); else await kvDel('sys:notice'); } catch {}
    for (const c of wss.clients) { try { c.send(JSON.stringify({ type: 'notice', text: noticeText })); } catch {} }
    return jsonRes(res, 200, { ok: true, text: noticeText });
  }
  if ((url === '/api/admin/ban' || url === '/api/admin/unban') && req.method === 'POST') {
    if (!(await requireAdmin(req, res))) return;
    const b = await readBody(req);
    const target = String(b.name || '');
    if (ADMIN_USERS.has(target.toLowerCase())) return jsonRes(res, 400, { error: '不能封禁管理员' });
    const raw = await kvGet('acct:' + target.toLowerCase());
    if (!raw) return jsonRes(res, 404, { error: '用户不存在' });
    const row = JSON.parse(raw);
    if (url === '/api/admin/ban') {
      row.banned = true;
      await kvSet('acct:' + target.toLowerCase(), JSON.stringify(row));
      await dropSessions(row.name, null); // sign them out everywhere, now
    } else {
      delete row.banned;
      await kvSet('acct:' + target.toLowerCase(), JSON.stringify(row));
    }
    return jsonRes(res, 200, { ok: true });
  }
  if (url === '/api/admin/all-offline' && req.method === 'POST') {
    if (!(await requireAdmin(req, res))) return;
    const b = await readBody(req);
    allOffline = !!b.on;
    if (allOffline) {
      for (const c of wss.clients) {
        try { c.send(JSON.stringify({ type: 'force_exit' })); } catch {}
        try { c.close(); } catch {}
      }
    }
    return jsonRes(res, 200, { ok: true, allOffline });
  }
  // One-click self-destruct: wipes every account/friend/session record,
  // clears all rooms and retained ciphertext, deletes the app's own
  // files from disk (best effort) and leaves a tombstone so restarts and
  // redeploys stay dead. Requires the admin's password and the exact
  // phrase — the five-step ceremony lives in the client.
  if (url === '/api/admin/nuke' && req.method === 'POST') {
    const admin = await requireAdmin(req, res);
    if (!admin) return;
    const b = await readBody(req);
    if (String(b.confirm || '') !== '确认删除') return jsonRes(res, 400, { error: '确认文字不正确' });
    const key = 'nuke:' + admin.toLowerCase();
    if (rateLimited(key)) return jsonRes(res, 429, { error: '尝试次数过多，请 10 分钟后再试' });
    let row = null;
    try { const raw = await kvGet('acct:' + admin.toLowerCase()); row = raw ? JSON.parse(raw) : null; } catch {}
    if (!row && adminSessions.has(tokenOf(req))) row = SEED_ADMIN_ROW;
    if (!row || !(await checkPass(String(b.pass || ''), row.salt, row.hash))) { noteFail(key); return jsonRes(res, 403, { error: '密码不正确' }); }
    dead = true;
    for (const c of wss.clients) {
      try { c.send(JSON.stringify({ type: 'force_exit' })); } catch {}
      try { c.close(); } catch {}
    }
    rooms.clear(); roomMeta.clear(); history.clear(); readSets.clear(); purgeMarks.clear();
    try { await kvWipeAll(); } catch {}
    try { await kvSet('sys:dead', '1'); } catch {}
    const filesDeleted = [], filesFailed = [];
    for (const rel of ['server.js', 'package.json', path.join('public', 'index.html')]) {
      try { fs.unlinkSync(path.join(__dirname, rel)); filesDeleted.push(rel); } catch { filesFailed.push(rel); }
    }
    return jsonRes(res, 200, { ok: true, filesDeleted, filesFailed });
  }
  return jsonRes(res, 404, { error: 'not found' });
}

const server = http.createServer((req, res) => {
  if (dead) { res.writeHead(404); return res.end('not found'); }
  const url = req.url.split('?')[0];
  if (url.startsWith('/api/')) {
    handleApi(req, res, url).catch((e) => { console.error('api error', url, e && e.message); try { jsonRes(res, 500, { error: '服务器错误，请稍后重试' }); } catch {} });
    return;
  }
  if (url === '/health') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
  const file = url === '/' ? 'index.html' : url.replace(/^\/+/, '');
  const full = path.join(PUBLIC, file);
  if (!full.startsWith(PUBLIC) || !fs.existsSync(full)) { res.writeHead(404); return res.end('not found'); }
  res.writeHead(200, { 'Content-Type': MIME[path.extname(full)] || 'application/octet-stream' });
  fs.createReadStream(full).pipe(res);
});

const wss = new WebSocketServer({ server, maxPayload: 64 * 1024 });
const rooms = new Map();   // roomId -> Set<ws> (live connections, one per member id)
// Room metadata outlives momentary disconnects: the member cap, the lock
// and the known-member list are kept for up to 168h after the room empties,
// so a brief dropout can never reset the cap or drop the lock.
const roomMeta = new Map(); // roomId -> { size, locked, known:Set<uid>, owner, banned:Set<uid>, ts }
function metaOf(room) {
  let m = roomMeta.get(room);
  if (!m) { m = { size: null, locked: false, known: new Set(), owner: null, banned: new Set(), ts: Date.now() }; roomMeta.set(room, m); }
  m.ts = Date.now();
  return m;
}
const history = new Map(); // roomId -> [{iv, ct, from, ts}] (ciphertext only)
const readSets = new Map(); // roomId -> Set<iv> (which ciphertexts the peer has read)
const purgeMarks = new Map(); // roomId -> ts of the last purge (so a member who was offline still gets told)

function liveItems(room) {
  const now = Date.now();
  const arr = (history.get(room) || []).filter(m => now - m.ts < HISTORY_TTL_MS);
  if (arr.length) history.set(room, arr); else { history.delete(room); readSets.delete(room); }
  return arr;
}
// Sweep expired ciphertext periodically.
setInterval(() => {
  for (const room of [...history.keys()]) liveItems(room);
  for (const [room, m] of [...roomMeta.entries()]) {
    if (!rooms.has(room) && Date.now() - m.ts > HISTORY_TTL_MS && !history.has(room)) roomMeta.delete(room);
  }
}, 30 * 60 * 1000).unref();

// Heartbeat: drop half-open sockets (frozen or closed tabs) so they stop
// occupying member slots.
const hbTimer = setInterval(() => {
  for (const c of wss.clients) {
    if (c.isAlive === false) { try { c.terminate(); } catch {} continue; }
    c.isAlive = false;
    try { c.ping(); } catch {}
  }
}, 25000);
hbTimer.unref();

// ---------- Email notification plumbing ----------
// Transport is configured by environment: a generic webhook
// (MAIL_WEBHOOK_URL, receives {to, subject, text} as JSON), Brevo
// (BREVO_API_KEY + MAIL_FROM), Resend (RESEND_API_KEY + MAIL_FROM), or
// MAIL_DRY_RUN=1 to only log. With none configured, sendMail returns
// false and the verification endpoint reports the service unavailable.
const SITE_URL = process.env.SITE_URL || 'http://localhost:3000/';
async function sendMail(to, subject, text) {
  try {
    if (process.env.MAIL_WEBHOOK_URL) {
      const r = await fetch(process.env.MAIL_WEBHOOK_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ to, subject, text }) });
      return r.ok;
    }
    if (process.env.BREVO_API_KEY) {
      const r = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: { 'api-key': process.env.BREVO_API_KEY, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sender: { name: 'Secret Room', email: process.env.MAIL_FROM || '' }, to: [{ email: to }], subject, textContent: text })
      });
      return r.ok;
    }
    if (process.env.RESEND_API_KEY) {
      const r = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' },
        body: JSON.stringify({ from: process.env.MAIL_FROM || 'onboarding@resend.dev', to, subject, text })
      });
      return r.ok;
    }
    if (process.env.MAIL_DRY_RUN === '1') { console.log('[mail dry-run]', JSON.stringify({ to, subject, text })); return true; }
    return false;
  } catch (e) { console.error('mail send failed:', e && e.message); return false; }
}
// Friend pair rooms have a deterministic id both clients derive from the
// two usernames; the server derives it the same way to recognise a
// friend conversation without ever seeing message content.
function pairRoomId(a, b) {
  return crypto.createHash('sha256').update('pair:' + [a.toLowerCase(), b.toLowerCase()].sort().join(':')).digest('hex').slice(0, 12);
}
const NOTIFY_THROTTLE_MS = 30 * 60 * 1000;
// When a retained message lands in a friend pair room and the friend is
// not in the room, email the friend (if they opted in and verified an
// address). At most one email per pair per throttle window. The email
// carries only the sender's name — never any message content.
async function maybeNotify(roomId, senderWs) {
  try {
    const senderName = senderWs._acctName;
    if (!senderName) return;
    const myFriends = JSON.parse((await kvGet('friends:' + senderName.toLowerCase())) || '[]');
    const match = myFriends.find(f => f.name && pairRoomId(senderName, f.name) === roomId);
    if (!match) return;
    const recipientName = match.name;
    const theirFriends = JSON.parse((await kvGet('friends:' + recipientName.toLowerCase())) || '[]');
    if (!theirFriends.some(f => f.name && f.name.toLowerCase() === senderName.toLowerCase())) return;
    // Skip when the recipient is currently in this room (presence is
    // resolved through the uid->account bindings made by 'bind' frames).
    const roomSet = rooms.get(roomId);
    if (roomSet) {
      for (const p of roomSet) {
        if (p === senderWs || !p._uid) continue;
        const n = await kvGet('uid2name:' + p._uid);
        if (n && n.toLowerCase() === recipientName.toLowerCase()) return;
      }
    }
    const raw = await kvGet('acct:' + recipientName.toLowerCase());
    if (!raw) return;
    const email = JSON.parse(raw).notifyEmail;
    if (!email) return;
    const tKey = 'nmail:' + recipientName.toLowerCase() + ':' + senderName.toLowerCase();
    const last = Number((await kvGet(tKey)) || 0);
    if (Date.now() - last < NOTIFY_THROTTLE_MS) return;
    await kvSet(tKey, String(Date.now()));
    await sendMail(email, senderName + ' 给你发了新消息', '你的好友 ' + senderName + ' 给你发了新消息。\n\n打开网站查看：' + SITE_URL + '\n');
  } catch {}
}

wss.on('connection', (ws) => {
  if (dead) { try { ws.close(); } catch {} return; }
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  if (noticeText) { try { ws.send(JSON.stringify({ type: 'notice', text: noticeText })); } catch {} }
  let room = null;
  ws.on('message', (data) => {
    let msg;
    try { msg = JSON.parse(data.toString()); } catch { return; }
    // A logged-in client binds its account session token to this socket
    // so the server knows which account a member id belongs to (used
    // only for friend-message email notifications and presence).
    if (msg.type === 'bind' && typeof msg.token === 'string') {
      const t = msg.token;
      (async () => {
        try {
          let name = null;
          const exp = adminSessions.get(t);
          if (exp && exp > Date.now() && SEED_ADMIN_ROW) name = SEED_ADMIN_ROW.name;
          else name = await kvGet('sess:' + t);
          if (name) {
            ws._acctName = name;
            if (ws._uid) await kvSet('uid2name:' + ws._uid, name);
          }
        } catch {}
      })();
      return;
    }
    if (msg.type === 'join' && typeof msg.room === 'string' && /^[a-zA-Z0-9_-]{4,64}$/.test(msg.room)) {
      if (allOffline) { ws.send(JSON.stringify({ type: 'all_offline' })); return; }
      const uid = String(msg.id || '').slice(0, 8);
      const meta = metaOf(msg.room);
      if (meta.banned.has(uid)) {
        ws.send(JSON.stringify({ type: 'kicked' }));
        return;
      }
      // The room creator's client claims ownership in its join frame;
      // the first claim wins and sticks for the room's 168h lifetime.
      if (!meta.owner && msg.owner === true) meta.owner = uid;
      const wantSize = Number.isInteger(msg.size) && msg.size >= 2 && msg.size <= 20 ? msg.size : null;
      if (wantSize && !meta.size) meta.size = wantSize;
      const cap = Math.min(meta.size || 4, 20);
      if (!rooms.has(msg.room)) rooms.set(msg.room, new Set());
      const roomSet = rooms.get(msg.room);
      // One live connection per member id: a second tab or a reconnect
      // with the same identity replaces the older socket instead of
      // taking another member slot.
      let alreadyIn = false;
      for (const p of [...roomSet]) {
        if (p._uid && p._uid === uid) {
          alreadyIn = true;
          if (p !== ws) {
            roomSet.delete(p);
            try { p.send(JSON.stringify({ type: 'replaced' })); } catch {}
            try { p.close(); } catch {}
          }
        }
      }
      if (!alreadyIn) {
        let totalMembers = 0;
        for (const s of rooms.values()) totalMembers += s.size;
        if (fullLatch && totalMembers < globalCap) fullLatch = false;
        if (!fullLatch && totalMembers >= globalCap) fullLatch = true;
        if (fullLatch) {
          ws.send(JSON.stringify({ type: 'server_full' }));
          return;
        }
        if (roomSet.size >= cap) {
          ws.send(JSON.stringify({ type: 'room_full' }));
          return;
        }
        if (meta.locked && !meta.known.has(uid)) {
          ws.send(JSON.stringify({ type: 'room_locked' }));
          return;
        }
      }
      room = msg.room;
      roomSet.add(ws);
      ws._uid = uid;
      if (ws._acctName) kvSet('uid2name:' + uid, ws._acctName).catch(() => {});
      meta.known.add(uid);
      const n = roomSet.size;
      const members = [...roomSet].map(p => p._uid).filter(Boolean); // join order
      for (const peer of roomSet) {
        if (peer.readyState === 1) peer.send(JSON.stringify({ type: 'peers', n, members, cap, locked: meta.locked, owner: meta.owner }));
      }
      // If the room was purged after its last retained message, tell the
      // joiner — covers members who were offline when the purge happened.
      const pTs = purgeMarks.get(room);
      if (pTs) {
        const arr0 = history.get(room) || [];
        const lastTs = arr0.length ? arr0[arr0.length - 1].ts : 0;
        if (Date.now() - pTs < HISTORY_TTL_MS && pTs > lastTs) {
          ws.send(JSON.stringify({ type: 'purge_notice' }));
        } else if (Date.now() - pTs >= HISTORY_TTL_MS) purgeMarks.delete(room);
      }
      // Send this joiner the room's retained ciphertext (<= 168h old).
      const items = liveItems(room);
      if (items.length) {
        ws.send(JSON.stringify({ type: 'history', items: items.map(({ iv, ct, from, to, mid }) => ({ iv, ct, from, to, mid })), reads: [...(readSets.get(room) || [])] }));
      }
      return;
    }
    // Relay ciphertext frames verbatim to everyone else in the room,
    // and retain the ciphertext (never plaintext) for up to 168 hours.
    if (msg.type === 'msg' && room && typeof msg.iv === 'string' && typeof msg.ct === 'string') {
      const from = String(msg.from || '').slice(0, 8);
      const to = String(msg.to || '').slice(0, 8);
      const mid = String(msg.mid || '').slice(0, 16);
      const frame = JSON.stringify({ type: 'msg', iv: msg.iv, ct: msg.ct, from, to, mid, f: msg.f === 1 ? 1 : undefined });
      for (const peer of rooms.get(room)) {
        if (peer !== ws && peer.readyState === 1) peer.send(frame);
      }
      // File-transfer frames (f=1) are relayed only, never retained:
      // files are online-only and far too large for the 168h store.
      if (msg.f !== 1) {
        const arr = liveItems(room);
        arr.push({ iv: msg.iv, ct: msg.ct, from, to, mid, ts: Date.now() });
        while (arr.length > HISTORY_CAP) arr.shift();
        history.set(room, arr);
        maybeNotify(room, ws);
      }
      return;
    }
    // Relay read receipts verbatim (just the message iv, no content).
    if (msg.type === 'read' && room && (typeof msg.mid === 'string' || typeof msg.iv === 'string')) {
      if (!readSets.has(room)) readSets.set(room, new Set());
      readSets.get(room).add(String(msg.mid || msg.iv).slice(0, 16));
      const frame = JSON.stringify({ type: 'read', mid: String(msg.mid || '').slice(0, 16), iv: msg.iv, from: String(msg.from || '').slice(0, 8) });
      for (const peer of rooms.get(room)) {
        if (peer !== ws && peer.readyState === 1) peer.send(frame);
      }
      return;
    }
    // The room owner can kick a member: they are disconnected at once and
    // banned for the room's lifetime (rejoining with the link won't work).
    if (msg.type === 'kick' && room) {
      const meta = roomMeta.get(room);
      if (meta && meta.owner && meta.owner === ws._uid) {
        const targetUid = String(msg.target || '').slice(0, 8);
        if (targetUid && targetUid !== ws._uid) {
          meta.banned.add(targetUid);
          meta.known.delete(targetUid);
          const roomSet = rooms.get(room);
          if (roomSet) {
            for (const p of [...roomSet]) {
              if (p._uid === targetUid) {
                roomSet.delete(p);
                try { p.send(JSON.stringify({ type: 'kicked' })); } catch {}
                try { p.close(); } catch {}
              }
            }
            const members = [...roomSet].map(p => p._uid).filter(Boolean);
            const frame = JSON.stringify({ type: 'peers', n: roomSet.size, members, cap: Math.min(meta.size || 4, 20), locked: meta.locked, owner: meta.owner });
            for (const p of roomSet) {
              if (p.readyState === 1) p.send(frame);
            }
          }
        }
      }
      return;
    }
    // Any member can lock the room (new identities are refused) or unlock it.
    if (msg.type === 'lock' && room) {
      metaOf(room).locked = true;
      for (const peer of rooms.get(room)) {
        if (peer.readyState === 1) peer.send(JSON.stringify({ type: 'locked' }));
      }
      return;
    }
    if (msg.type === 'unlock' && room) {
      metaOf(room).locked = false;
      for (const peer of rooms.get(room)) {
        if (peer.readyState === 1) peer.send(JSON.stringify({ type: 'unlocked' }));
      }
      return;
    }
    // Either participant can instantly purge the room's retained ciphertext.
    if (msg.type === 'purge' && room) {
      history.delete(room);
      readSets.delete(room);
      purgeMarks.set(room, Date.now());
      for (const peer of rooms.get(room)) {
        if (peer.readyState === 1) peer.send(JSON.stringify({ type: 'purged' }));
      }
      return;
    }
    // Relay ECDH public keys verbatim. Public keys are safe to expose:
    // the shared secret can only be derived with a private key, which
    // never leaves a device.
    if (msg.type === 'pubkey' && room && typeof msg.pub === 'string' && msg.pub.length < 512) {
      const frame = JSON.stringify({ type: 'pubkey', pub: msg.pub, from: String(msg.from || '').slice(0, 8) });
      for (const peer of rooms.get(room)) {
        if (peer !== ws && peer.readyState === 1) peer.send(frame);
      }
    }
  });
  ws.on('close', () => {
    if (room && rooms.has(room)) {
      rooms.get(room).delete(ws);
      if (rooms.get(room).size === 0) { rooms.delete(room); const m0 = roomMeta.get(room); if (m0) m0.ts = Date.now(); return; }
      const m2 = roomMeta.get(room);
      const members = [...rooms.get(room)].map(p => p._uid).filter(Boolean);
      const frame = JSON.stringify({ type: 'peers', n: rooms.get(room).size, members, cap: Math.min((m2 && m2.size) || 4, 20), locked: !!(m2 && m2.locked), owner: m2 ? m2.owner : null });
      for (const peer of rooms.get(room)) {
        if (peer.readyState === 1) peer.send(frame);
      }
    }
  });
});

// Boot: a tombstone from a past nuke keeps the site dead across
// restarts and redeploys; only seed the admin account on a live site.
(async () => {
  try { if ((await kvGet('sys:dead')) === '1') dead = true; } catch {}
  try {
    const savedCap = parseInt((await kvGet('sys:cap')) || '', 10);
    if (Number.isInteger(savedCap) && savedCap >= 2 && savedCap <= 2000) globalCap = savedCap;
  } catch {}
  try { const n = await kvGet('sys:notice'); if (n) noticeText = String(n).slice(0, 200); } catch {}
  if (!dead && SEED_ADMIN_ROW) { try { await kvSetNx('acct:' + SEED_ADMIN_ROW.name.toLowerCase(), JSON.stringify(SEED_ADMIN_ROW)); } catch {} }
  server.listen(PORT, () => console.log('listening on', PORT, dead ? '(dead)' : ''));
})();
