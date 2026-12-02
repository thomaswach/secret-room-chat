// Account recovery: only accounts with a verified notification email can
// recover. A code sent to that email authorizes a password + identity
// reset; all previous sessions are signed out. The request endpoint is
// generic (always 200) so it cannot probe account existence.
const http = require('http');
const { spawn } = require('child_process');

const APP_PORT = 3218, HOOK_PORT = 3217;
const BASE = 'http://127.0.0.1:' + APP_PORT;
const mails = [];
let fails = 0;
function check(name, cond) {
  console.log((cond ? 'PASS' : 'FAIL') + ': ' + name);
  if (!cond) fails++;
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function api(path, method, body, token) {
  const r = await fetch(BASE + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined
  });
  return { status: r.status, ...(await r.json().catch(() => ({}))) };
}
const findCode = (to, subjRe) => {
  const m = mails.find(x => x.to === to && subjRe.test(x.subject));
  return m && (m.text.match(/验证码：(\d{6})/) || [])[1];
};

(async () => {
  const hook = http.createServer((req, res) => {
    let d = '';
    req.on('data', c => d += c);
    req.on('end', () => { try { mails.push(JSON.parse(d)); } catch {} res.writeHead(200); res.end('ok'); });
  });
  await new Promise(r => hook.listen(HOOK_PORT, r));
  const srv = spawn('node', ['server.js'], {
    cwd: __dirname,
    env: { ...process.env, PORT: String(APP_PORT), MAIL_WEBHOOK_URL: 'http://127.0.0.1:' + HOOK_PORT + '/mail', SITE_URL: 'http://test.local/' },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  srv.stderr.on('data', d => process.stderr.write('[srv] ' + d));
  await new Promise((resolve, reject) => {
    srv.stdout.on('data', d => { if (String(d).includes('listening')) resolve(); });
    setTimeout(() => reject(new Error('server start timeout')), 10000);
  });

  try {
    // carol: no notification email -> recovery must not send anything.
    const regC = await api('/api/register', 'POST', { user: 'carol', pass: 'Pass123', pub: 'pubcarol', wrapped: 'wrapcarol' });
    check('register carol', regC.status === 200);
    const reqC = await api('/api/recover/request', 'POST', { user: 'carol' });
    check('recover request generic 200 (no notify)', reqC.status === 200);
    await sleep(300);
    check('no mail for account without notify email', !mails.some(m => /账号找回/.test(m.subject)));
    const verC = await api('/api/recover/verify', 'POST', { user: 'carol', code: '123456', pass: 'Newpass1', pub: 'pubx', wrapped: 'wrapx' });
    check('verify without code record fails', verC.status === 400);

    // Unknown account: same generic 200, no mail.
    const reqU = await api('/api/recover/request', 'POST', { user: 'nosuchuser' });
    check('recover request generic 200 (unknown user)', reqU.status === 200);
    await sleep(200);
    check('still no recovery mail', !mails.some(m => /账号找回/.test(m.subject)));

    // dave: enable notify email first.
    const regD = await api('/api/register', 'POST', { user: 'dave', pass: 'Pass123', pub: 'pubdave', wrapped: 'wrapdave' });
    check('register dave', regD.status === 200);
    const tokD = regD.token;
    const reqN = await api('/api/notify-email/request', 'POST', { email: 'dave@example.com' }, tokD);
    check('dave notify request 200', reqN.status === 200);
    await sleep(300);
    const ncode = findCode('dave@example.com', /验证码/);
    check('dave notify code captured', !!ncode);
    const verN = await api('/api/notify-email/verify', 'POST', { code: ncode }, tokD);
    check('dave notify verified', verN.status === 200);

    // Recovery for dave.
    const reqR = await api('/api/recover/request', 'POST', { user: 'dave' });
    check('dave recover request 200', reqR.status === 200);
    await sleep(300);
    const rcode = findCode('dave@example.com', /账号找回/);
    check('recovery code mailed to notify address', !!rcode);
    const badR = await api('/api/recover/verify', 'POST', { user: 'dave', code: '000000' === rcode ? '111111' : '000000', pass: 'Newpass1', pub: 'pubdave2', wrapped: 'wrapdave2' }, null);
    check('wrong recovery code rejected', badR.status === 401);
    const okR = await api('/api/recover/verify', 'POST', { user: 'dave', code: rcode, pass: 'Newpass1', pub: 'pubdave2', wrapped: 'wrapdave2' });
    check('recovery succeeds', okR.status === 200 && !!okR.token);
    const meOld = await api('/api/me', 'GET', null, tokD);
    check('old session signed out after recovery', meOld.status === 401);
    const loginOld = await api('/api/login', 'POST', { user: 'dave', pass: 'Pass123' });
    check('old password no longer works', loginOld.status === 401);
    const loginNew = await api('/api/login', 'POST', { user: 'dave', pass: 'Newpass1' });
    check('new password works', loginNew.status === 200 && loginNew.pub === 'pubdave2');
    const replay = await api('/api/recover/verify', 'POST', { user: 'dave', code: rcode, pass: 'Other123', pub: 'pubz', wrapped: 'wrapz' });
    check('recovery code cannot be replayed', replay.status === 400);
    const meNew = await api('/api/me', 'GET', null, okR.token);
    check('notify email survives recovery', meNew.notifyEmail === 'dave@example.com');
  } finally {
    srv.kill();
    hook.close();
  }

  console.log(fails ? ('RESULT: ' + fails + ' FAILURES') : 'RESULT: ALL PASS');
  process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERROR', e); process.exit(1); });
