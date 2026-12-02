// End-to-end test for opt-in friend-message email notifications:
// verified-email opt-in (one-time code), friend pair-room trigger,
// presence skip, 30-minute throttle, non-friend / unbound negatives,
// and disable. Mail is captured through the MAIL_WEBHOOK_URL transport.
const http = require('http');
const { spawn } = require('child_process');
const crypto = require('crypto');
const WebSocket = require('ws');

const APP_PORT = 3216, HOOK_PORT = 3215;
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
const pairRoom = (a, b) => crypto.createHash('sha256').update('pair:' + [a, b].sort().join(':')).digest('hex').slice(0, 12);
function wsJoin(uid, room, size) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket('ws://127.0.0.1:' + APP_PORT);
    ws.on('open', () => { ws.send(JSON.stringify({ type: 'join', room, id: uid, size })); resolve(ws); });
    ws.on('error', reject);
  });
}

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
    // Accounts
    const regA = await api('/api/register', 'POST', { user: 'alice', pass: 'Pass123', pub: 'pubalice', wrapped: 'wrapalice' });
    const regB = await api('/api/register', 'POST', { user: 'bob', pass: 'Pass123', pub: 'pubbob', wrapped: 'wrapbob' });
    check('register alice+bob', regA.status === 200 && regB.status === 200);
    const tokA = regA.token, tokB = regB.token;

    // Opt-in flow for bob: request code, wrong code rejected, right code works
    const reqCode = await api('/api/notify-email/request', 'POST', { email: 'bob@example.com' }, tokB);
    check('request code 200', reqCode.status === 200);
    await sleep(300);
    const codeMail = mails.find(m => m.to === 'bob@example.com' && /验证码/.test(m.subject));
    check('verification mail captured', !!codeMail);
    const code = codeMail && (codeMail.text.match(/验证码：(\d{6})/) || [])[1];
    check('code parseable from mail', !!code);
    const resendFast = await api('/api/notify-email/request', 'POST', { email: 'bob@example.com' }, tokB);
    check('immediate resend throttled', resendFast.status === 429);
    const badVerify = await api('/api/notify-email/verify', 'POST', { code: '000000' === code ? '111111' : '000000' }, tokB);
    check('wrong code rejected', badVerify.status === 401);
    const meBefore = await api('/api/me', 'GET', null, tokB);
    check('email not active before verify', !meBefore.notifyEmail);
    const okVerify = await api('/api/notify-email/verify', 'POST', { code }, tokB);
    check('verify ok', okVerify.status === 200 && okVerify.email === 'bob@example.com');
    const meAfter = await api('/api/me', 'GET', null, tokB);
    check('me shows verified email', meAfter.notifyEmail === 'bob@example.com');
    const badEmail = await api('/api/notify-email/request', 'POST', { email: 'not-an-email' }, tokA);
    check('bad email format rejected', badEmail.status === 400);
    const replay = await api('/api/notify-email/verify', 'POST', { code }, tokB);
    check('used code cannot be replayed', replay.status === 400);

    // Account isolation: bob's opt-in must not touch alice's account,
    // and bob must not be able to spend alice's verification code.
    const meAlice = await api('/api/me', 'GET', null, tokA);
    check('other account unaffected by bob opt-in', !meAlice.notifyEmail);
    const reqAlice = await api('/api/notify-email/request', 'POST', { email: 'alice@example.com' }, tokA);
    check('alice request code 200', reqAlice.status === 200);
    await sleep(300);
    const aliceMail = mails.find(m => m.to === 'alice@example.com' && /验证码/.test(m.subject));
    const aliceCode = aliceMail && (aliceMail.text.match(/验证码：(\d{6})/) || [])[1];
    check('alice code parseable', !!aliceCode);
    const crossVerify = await api('/api/notify-email/verify', 'POST', { code: aliceCode }, tokB);
    check('bob cannot verify with alice code', crossVerify.status === 400 || crossVerify.status === 401);
    const meBobStill = await api('/api/me', 'GET', null, tokB);
    check('bob email unchanged after cross attempt', meBobStill.notifyEmail === 'bob@example.com');

    // Friendship alice <-> bob
    const fr = await api('/api/friend-request', 'POST', { name: 'bob' }, tokA);
    const acc = await api('/api/friend-requests/accept', 'POST', { name: 'alice' }, tokB);
    check('friend request + accept', fr.status === 200 && acc.status === 200);

    const room = pairRoom('alice', 'bob');
    const notifyMails = () => mails.filter(m => /给你发了新消息/.test(m.subject));

    // Bob visits the room once (binds his uid), then leaves.
    const wsB0 = await wsJoin('b0b00001', room, 2);
    wsB0.send(JSON.stringify({ type: 'bind', token: tokB }));
    await sleep(300);
    wsB0.close();
    await sleep(300);

    // Alice (bound) sends a message while bob is offline -> email to bob.
    const wsA = await wsJoin('a11ce001', room, 2);
    wsA.send(JSON.stringify({ type: 'bind', token: tokA }));
    await sleep(300);
    wsA.send(JSON.stringify({ type: 'msg', iv: 'iv1', ct: 'ct1', from: 'a11ce001', to: 'b0b00001', mid: 'm1' }));
    await sleep(800);
    check('offline friend gets email', notifyMails().length === 1 && notifyMails()[0].to === 'bob@example.com');
    check('email names the sender', notifyMails().length === 1 && notifyMails()[0].subject === 'alice 给你发了新消息');
    check('email carries no ciphertext', notifyMails().length === 1 && !/ct1|iv1/.test(notifyMails()[0].text));

    // Second message right away -> throttled, no new email.
    wsA.send(JSON.stringify({ type: 'msg', iv: 'iv2', ct: 'ct2', from: 'a11ce001', to: 'b0b00001', mid: 'm2' }));
    await sleep(800);
    check('throttle: no second email', notifyMails().length === 1);

    // Bob enters the room: alice sends again -> bob present, no email.
    const wsB = await wsJoin('b0b00001', room, 2);
    wsB.send(JSON.stringify({ type: 'bind', token: tokB }));
    await sleep(300);
    wsA.send(JSON.stringify({ type: 'msg', iv: 'iv3', ct: 'ct3', from: 'a11ce001', to: 'b0b00001', mid: 'm3' }));
    await sleep(800);
    check('no email while recipient in room', notifyMails().length === 1);
    wsB.close();
    wsA.close();
    await sleep(300);

    // Unbound sender in the pair room -> no email.
    const wsAnon = await wsJoin('a11ce001', room, 2);
    await sleep(200);
    wsAnon.send(JSON.stringify({ type: 'msg', iv: 'iv4', ct: 'ct4', from: 'a11ce001', to: 'b0b00001', mid: 'm4' }));
    await sleep(800);
    check('unbound sender triggers nothing', notifyMails().length === 1);
    wsAnon.close();

    // Bound sender in a NON-pair room -> no email.
    const wsA2 = await wsJoin('a11ce001', 'randomroom1', 4);
    wsA2.send(JSON.stringify({ type: 'bind', token: tokA }));
    await sleep(300);
    wsA2.send(JSON.stringify({ type: 'msg', iv: 'iv5', ct: 'ct5', from: 'a11ce001', to: 'b0b00001', mid: 'm5' }));
    await sleep(800);
    check('non-pair room triggers nothing', notifyMails().length === 1);
    wsA2.close();

    // Disable: new friend erin messages bob -> no email after disable.
    const regE = await api('/api/register', 'POST', { user: 'erin', pass: 'Pass123', pub: 'puberin', wrapped: 'wraperin' });
    await api('/api/friend-request', 'POST', { name: 'bob' }, regE.token);
    await api('/api/friend-requests/accept', 'POST', { name: 'erin' }, tokB);
    const dis = await api('/api/notify-email/disable', 'POST', {}, tokB);
    const meOff = await api('/api/me', 'GET', null, tokB);
    check('disable clears email', dis.status === 200 && !meOff.notifyEmail);
    const roomE = pairRoom('erin', 'bob');
    const wsE = await wsJoin('er1n0001', roomE, 2);
    wsE.send(JSON.stringify({ type: 'bind', token: regE.token }));
    await sleep(300);
    wsE.send(JSON.stringify({ type: 'msg', iv: 'iv6', ct: 'ct6', from: 'er1n0001', to: 'b0b00001', mid: 'm6' }));
    await sleep(800);
    check('no email after disable', notifyMails().length === 1);
    wsE.close();
  } finally {
    srv.kill();
    hook.close();
  }

  console.log(fails ? ('RESULT: ' + fails + ' FAILURES') : 'RESULT: ALL PASS');
  process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERROR', e); process.exit(1); });
