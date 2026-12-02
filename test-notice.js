// Site-wide announcement: admin publishes, everyone sees it (HTTP + WS),
// non-admins cannot, clearing works. In-memory store.
const { spawn } = require('child_process');
const WebSocket = require('ws');

const PORT = 3213;
const BASE = 'http://127.0.0.1:' + PORT;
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
  const srv = spawn('node', ['server.js'], { cwd: __dirname, env: { ...process.env, PORT: String(PORT) }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stderr.on('data', () => {});
  try {
    await new Promise((res, rej) => {
      const to = setTimeout(() => rej(new Error('no listen')), 15000);
      srv.stdout.on('data', d => { if (String(d).includes('listening')) { clearTimeout(to); res(); } });
    });
    const n0 = await api('/api/notice', 'GET');
    check('notice empty at boot', n0.status === 200 && n0.j.text === '');
    const noauth = await api('/api/admin/notice', 'POST', { text: 'x' });
    check('publish without admin -> 403', noauth.status === 403);
    const login = await api('/api/admin-login', 'POST', { pass: PASS });
    const tok = login.j.token;
    check('admin login', !!tok);
    const pub = await api('/api/admin/notice', 'POST', { text: '今晚 22 点维护，预计 10 分钟。' }, tok);
    check('publish -> 200 with text', pub.status === 200 && pub.j.text.includes('维护'));
    const n1 = await api('/api/notice', 'GET');
    check('public GET returns the notice', n1.j.text.includes('维护'));
    const stats = await api('/api/admin/stats', 'GET', null, tok);
    check('stats carries current notice', stats.j.notice === n1.j.text);
    // A fresh WS connection receives the notice frame immediately.
    const got = await new Promise((resolve) => {
      const ws = new WebSocket('ws://127.0.0.1:' + PORT);
      const to = setTimeout(() => { ws.close(); resolve(null); }, 4000);
      ws.on('message', (d) => {
        try { const f = JSON.parse(d.toString()); if (f.type === 'notice') { clearTimeout(to); ws.close(); resolve(f); } } catch {}
      });
      ws.on('error', () => { clearTimeout(to); resolve(null); });
    });
    check('WS connect pushes notice frame', !!got && got.text.includes('维护'));
    const long = await api('/api/admin/notice', 'POST', { text: '长'.repeat(300) }, tok);
    check('notice truncated to 200 chars', long.status === 200 && long.j.text.length === 200);
    const clr = await api('/api/admin/notice', 'POST', { text: '' }, tok);
    const n2 = await api('/api/notice', 'GET');
    check('clear -> empty', clr.status === 200 && n2.j.text === '');
  } catch (e) {
    console.error('ERR', e);
    fails++;
  }
  srv.kill();
  console.log(fails ? ('FAILURES: ' + fails) : 'ALL PASS');
  process.exit(fails ? 1 : 0);
})();
