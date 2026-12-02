// Standalone admin entrance under a BROKEN account database: Upstash is
// pointed at the real host with a wrong token, so every kv call throws
// (exactly the production WRONGPASS failure). The admin entrance must
// still work end to end.
const { spawn } = require('child_process');

const PORT = 3211;
const BASE = 'http://127.0.0.1:' + PORT;
const ADMIN_USER = process.env.TEST_ADMIN_USER || 'admin';
const PASS = process.env.ADMIN_TEST_PASS;
if (!PASS) { console.error('set ADMIN_TEST_PASS'); process.exit(1); }
let fails = 0;
function check(name, cond) { console.log((cond ? 'PASS' : 'FAIL') + '  ' + name); if (!cond) fails++; }
async function api(path, method, body, token) {
  const r = await fetch(BASE + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined
  });
  let j = null;
  try { j = await r.json(); } catch {}
  return { status: r.status, j };
}

(async () => {
  const srv = spawn('node', ['server.js'], {
    cwd: __dirname,
    env: { ...process.env, PORT: String(PORT), UPSTASH_REDIS_REST_URL: 'https://healthy-meerkat-197156.upstash.io', UPSTASH_REDIS_REST_TOKEN: 'definitely-wrong-token' },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  srv.stderr.on('data', () => {});
  try {
    await new Promise((res, rej) => {
      const to = setTimeout(() => rej(new Error('no listen')), 15000);
      srv.stdout.on('data', d => { if (String(d).includes('listening')) { clearTimeout(to); res(); } });
    });
    await new Promise(r => setTimeout(r, 800)); // let the (failing) boot kv calls settle

    const bad = await api('/api/admin-login', 'POST', { pass: 'Wrong-pass-1' });
    check('admin-login wrong password -> 401', bad.status === 401);
    const ok = await api('/api/admin-login', 'POST', { pass: PASS });
    check('admin-login correct -> 200 standalone token', ok.status === 200 && !!ok.j.token && ok.j.standalone === true && ok.j.isAdmin === true);
    const tok = ok.j.token;

    const me = await api('/api/me', 'GET', null, tok);
    check('me with standalone token -> admin standalone', me.status === 200 && me.j.name === ADMIN_USER && me.j.standalone === true);
    const stats = await api('/api/admin/stats', 'GET', null, tok);
    check('stats works with db down (dbDown, accounts null)', stats.status === 200 && stats.j.dbDown === true && stats.j.accounts === null && typeof stats.j.cap === 'number');
    const users = await api('/api/admin/users', 'GET', null, tok);
    check('users degrades to dbDown, no 500', users.status === 200 && users.j.dbDown === true && Array.isArray(users.j.users));
    const cap = await api('/api/admin/cap', 'POST', { cap: 100 }, tok);
    check('cap set works with db down', cap.status === 200 && cap.j.cap === 100);
    const off = await api('/api/admin/all-offline', 'POST', { on: false }, tok);
    check('all-offline works with db down', off.status === 200 && off.j.allOffline === false);
    const normal = await api('/api/login', 'POST', { user: ADMIN_USER, pass: PASS });
    check('normal account login still 500 while db down (expected)', normal.status === 500);
    const out = await api('/api/logout', 'POST', {}, tok);
    check('logout -> 200 even with db down', out.status === 200);
    const me2 = await api('/api/me', 'GET', null, tok);
    check('standalone token dead after logout (401, or 500 via the down db path)', me2.status === 401 || me2.status === 500);
  } catch (e) {
    console.error('ERR', e);
    fails++;
  }
  srv.kill();
  console.log(fails ? ('FAILURES: ' + fails) : 'ALL PASS');
  process.exit(fails ? 1 : 0);
})();
