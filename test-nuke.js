// Self-contained nuke test: runs the server from a throwaway copy in
// /tmp (the endpoint deletes its own files — never point it at the real
// workspace). Requires TEST_ADMIN_PASS in the environment; skips without.
const { execSync, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const SRC = __dirname;
const DIR = '/tmp/nuke-ws';
const PORT = 3219;
const BASE = 'http://127.0.0.1:' + PORT;
const ADMIN_USER = process.env.TEST_ADMIN_USER || 'admin';
function need(c, msg) { if (!c) throw new Error('FAIL: ' + msg); }
async function api(method, p, body, token) {
  const r = await fetch(BASE + p, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined
  });
  let json = {};
  try { json = await r.json(); } catch {}
  return { status: r.status, json };
}
(async () => {
  if (!process.env.TEST_ADMIN_PASS) { console.log('SKIP: TEST_ADMIN_PASS not set'); return; }
  execSync('rm -rf ' + DIR + ' && mkdir -p ' + DIR);
  execSync('cp -r server.js package.json public ' + DIR + '/ && cp -r node_modules ' + DIR + '/ 2>/dev/null || true', { cwd: SRC });
  const srv = spawn('node', ['server.js'], { cwd: DIR, env: { ...process.env, PORT: String(PORT) }, stdio: 'pipe' });
  try {
    let up = false;
    for (let i = 0; i < 40 && !up; i++) {
      try { const r = await fetch(BASE + '/health'); up = r.status === 200; } catch {}
      if (!up) await new Promise(r => setTimeout(r, 250));
    }
    need(up, 'server did not start');
    const reg = await api('POST', '/api/register', { user: 'victim01', pass: 'victim-pass-1', pub: 'PUBV', wrapped: 'WV' });
    need(reg.status === 200, 'victim register: ' + JSON.stringify(reg));
    const adm = await api('POST', '/api/login', { user: ADMIN_USER, pass: process.env.TEST_ADMIN_PASS });
    need(adm.status === 200 && adm.json.isAdmin === true, 'admin login');
    const badPhrase = await api('POST', '/api/admin/nuke', { pass: process.env.TEST_ADMIN_PASS, confirm: '删了' }, adm.json.token);
    need(badPhrase.status === 400, 'wrong phrase should be 400, got ' + badPhrase.status);
    const badPass = await api('POST', '/api/admin/nuke', { pass: 'wrong-pass-9', confirm: '确认删除' }, adm.json.token);
    need(badPass.status === 403, 'wrong password should be 403, got ' + badPass.status);
    const stillAlive = await api('POST', '/api/login', { user: 'victim01', pass: 'victim-pass-1' });
    need(stillAlive.status === 200, 'site must survive failed nuke attempts');
    console.log('NUKE-GATES PASS');
    const boom = await api('POST', '/api/admin/nuke', { pass: process.env.TEST_ADMIN_PASS, confirm: '确认删除' }, adm.json.token);
    need(boom.status === 200 && boom.json.ok === true, 'nuke: ' + JSON.stringify(boom));
    need(boom.json.filesDeleted.includes('server.js'), 'server.js should be deleted: ' + JSON.stringify(boom.json));
    need(!fs.existsSync(path.join(DIR, 'server.js')), 'server.js file must be gone from disk');
    need(!fs.existsSync(path.join(DIR, 'public', 'index.html')), 'index.html file must be gone from disk');
    const home = await fetch(BASE + '/');
    need(home.status === 404, 'homepage after nuke should be 404, got ' + home.status);
    const after = await api('POST', '/api/login', { user: 'victim01', pass: 'victim-pass-1' });
    need(after.status === 404, 'api after nuke should be 404, got ' + after.status);
    console.log('NUKE PASS');
  } finally {
    srv.kill();
    execSync('rm -rf ' + DIR);
  }
})().catch(e => { console.error(e.message); process.exit(1); });
