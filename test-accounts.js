// test-accounts.js: register/login/me/friends/logout over the HTTP API
// (in-memory store fallback — no Upstash env needed locally).
const PORT = process.env.TEST_PORT || 3210;
const BASE = 'http://127.0.0.1:' + PORT;
const ADMIN_USER = process.env.TEST_ADMIN_USER || 'admin';

async function api(method, path, body, token) {
  const r = await fetch(BASE + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined
  });
  return { status: r.status, json: await r.json().catch(() => ({})) };
}
function need(cond, msg) { if (!cond) throw new Error(msg); }

(async () => {
  const reg = await api('POST', '/api/register', { user: 'alice01', pass: 'secret-pass-1', pub: 'PUBALICE', wrapped: 'WRAPPEDALICE' });
  need(reg.status === 200 && reg.json.token, 'register alice: ' + JSON.stringify(reg));
  console.log('REGISTER PASS');

  const dup = await api('POST', '/api/register', { user: 'ALICE01', pass: 'whatever-1', pub: 'X', wrapped: 'Y' });
  need(dup.status === 409, 'duplicate (case-insensitive) should be 409, got ' + dup.status);
  console.log('DUPLICATE PASS');

  const polShort = await api('POST', '/api/register', { user: 'dave04', pass: 'ab1', pub: 'X', wrapped: 'Y' });
  need(polShort.status === 400, 'too-short password should be 400, got ' + polShort.status);
  const polNoLetter = await api('POST', '/api/register', { user: 'dave04', pass: '123456', pub: 'X', wrapped: 'Y' });
  need(polNoLetter.status === 400, 'digits-only password should be 400, got ' + polNoLetter.status);
  const polLong = await api('POST', '/api/register', { user: 'dave04', pass: 'a'.repeat(21), pub: 'X', wrapped: 'Y' });
  need(polLong.status === 400, 'too-long password should be 400, got ' + polLong.status);
  console.log('PASSWORD-POLICY PASS');

  const bad = await api('POST', '/api/login', { user: 'alice01', pass: 'wrong-pass' });
  need(bad.status === 401, 'wrong password should be 401, got ' + bad.status);
  const login = await api('POST', '/api/login', { user: 'alice01', pass: 'secret-pass-1' });
  need(login.status === 200 && login.json.token && login.json.wrapped === 'WRAPPEDALICE' && login.json.pub === 'PUBALICE', 'login payload: ' + JSON.stringify(login));
  console.log('LOGIN PASS (salt+hash verified, wrapped key returned)');

  const me = await api('GET', '/api/me', null, login.json.token);
  need(me.status === 200 && me.json.name === 'alice01', 'me: ' + JSON.stringify(me));
  const meNo = await api('GET', '/api/me');
  need(meNo.status === 401, 'me without token should be 401');
  console.log('SESSION PASS');

  await api('POST', '/api/register', { user: 'lockme01', pass: 'lock-pass-123', pub: 'PUBLOCK', wrapped: 'WLOCK' });
  for (let i = 0; i < 15; i++) await api('POST', '/api/login', { user: 'lockme01', pass: 'wrong-pass-' + i });
  const lockedLogin = await api('POST', '/api/login', { user: 'lockme01', pass: 'lock-pass-123' });
  need(lockedLogin.status === 429, 'after 15 failures even the correct password should be 429, got ' + lockedLogin.status);
  console.log('LOCKOUT PASS (15 failures -> 10 min lock)');

  await api('POST', '/api/register', { user: 'bob02', pass: 'bob-pass-123', pub: 'PUBBOB', wrapped: 'WRAPPEDBOB' });
  const bobLogin0 = await api('POST', '/api/login', { user: 'bob02', pass: 'bob-pass-123' });
  need(bobLogin0.status === 200, 'bob login for request flow');
  const reqGhost = await api('POST', '/api/friend-request', { name: 'nobody99' }, login.json.token);
  need(reqGhost.status === 404, 'requesting a ghost should be 404, got ' + reqGhost.status);
  const reqSelf = await api('POST', '/api/friend-request', { name: 'alice01' }, login.json.token);
  need(reqSelf.status === 400, 'requesting self should be 400, got ' + reqSelf.status);
  const req1 = await api('POST', '/api/friend-request', { name: 'BOB02' }, login.json.token);
  need(req1.status === 200 && req1.json.ok, 'request bob: ' + JSON.stringify(req1));
  const reqDup = await api('POST', '/api/friend-request', { name: 'bob02' }, login.json.token);
  need(reqDup.status === 200 && reqDup.json.already === true, 'duplicate request should be already:true, got ' + JSON.stringify(reqDup));
  const inbox = await api('GET', '/api/friend-requests', null, bobLogin0.json.token);
  need(inbox.json.requests.length === 1 && inbox.json.requests[0].name === 'alice01' && inbox.json.requests[0].pub === 'PUBALICE', 'bob inbox: ' + JSON.stringify(inbox));
  const preList = await api('GET', '/api/friends', null, login.json.token);
  need(preList.json.friends.length === 0, 'not friends before consent');
  const acc = await api('POST', '/api/friend-requests/accept', { name: 'alice01' }, bobLogin0.json.token);
  need(acc.status === 200 && acc.json.friends.length === 1 && acc.json.friends[0].name === 'alice01', 'accept: ' + JSON.stringify(acc));
  const aliceList = await api('GET', '/api/friends', null, login.json.token);
  need(aliceList.json.friends.length === 1 && aliceList.json.friends[0].name === 'bob02' && aliceList.json.friends[0].pub === 'PUBBOB', 'mutual friends: ' + JSON.stringify(aliceList));
  const reqAgain = await api('POST', '/api/friend-request', { name: 'bob02' }, login.json.token);
  need(reqAgain.status === 400, 'requesting an existing friend should be 400, got ' + reqAgain.status);
  console.log('FRIEND-REQUEST PASS');

  await api('POST', '/api/register', { user: 'carol03', pass: 'carol-pass-1', pub: 'PUBCAROL', wrapped: 'WCAROL' });
  const carolLogin = await api('POST', '/api/login', { user: 'carol03', pass: 'carol-pass-1' });
  await api('POST', '/api/friend-request', { name: 'bob02' }, carolLogin.json.token);
  const rej = await api('POST', '/api/friend-requests/reject', { name: 'carol03' }, bobLogin0.json.token);
  need(rej.status === 200, 'reject: ' + JSON.stringify(rej));
  const inbox2 = await api('GET', '/api/friend-requests', null, bobLogin0.json.token);
  need(inbox2.json.requests.length === 0, 'inbox empty after reject');
  const bobList2 = await api('GET', '/api/friends', null, bobLogin0.json.token);
  need(bobList2.json.friends.length === 1, 'bob should still have exactly alice');
  console.log('REJECT PASS');

  const del = await api('DELETE', '/api/friends', { name: 'bob02' }, login.json.token);
  need(del.status === 200 && del.json.friends.length === 0, 'delete friend: ' + JSON.stringify(del));
  const out = await api('POST', '/api/logout', null, login.json.token);
  need(out.status === 200, 'logout');
  const meAfter = await api('GET', '/api/me', null, login.json.token);
  need(meAfter.status === 401, 'after logout me should be 401, got ' + meAfter.status);
  console.log('LOGOUT PASS');

  // --- change password ---
  const carol1 = await api('POST', '/api/login', { user: 'bob02', pass: 'bob-pass-123' });
  const carol2 = await api('POST', '/api/login', { user: 'bob02', pass: 'bob-pass-123' });
  need(carol1.status === 200 && carol2.status === 200, 'bob two sessions');
  const pwWrong = await api('POST', '/api/change-password', { oldPass: 'nope-nope', newPass: 'bob-new-456', wrapped: 'WRAPPEDBOB2' }, carol1.json.token);
  need(pwWrong.status === 401, 'change with wrong old pass should be 401, got ' + pwWrong.status);
  const pwOk = await api('POST', '/api/change-password', { oldPass: 'bob-pass-123', newPass: 'bob-new-456', wrapped: 'WRAPPEDBOB2' }, carol1.json.token);
  need(pwOk.status === 200, 'change password: ' + JSON.stringify(pwOk));
  const otherKilled = await api('GET', '/api/me', null, carol2.json.token);
  need(otherKilled.status === 401, 'other session must be signed out after password change, got ' + otherKilled.status);
  const selfAlive = await api('GET', '/api/me', null, carol1.json.token);
  need(selfAlive.status === 200, 'current session stays alive');
  const oldLogin = await api('POST', '/api/login', { user: 'bob02', pass: 'bob-pass-123' });
  need(oldLogin.status === 401, 'old password must fail');
  const newLogin = await api('POST', '/api/login', { user: 'bob02', pass: 'bob-new-456' });
  need(newLogin.status === 200 && newLogin.json.wrapped === 'WRAPPEDBOB2', 'new password works and returns new wrapped blob');
  console.log('CHANGE-PASSWORD PASS');

  // --- delete account ---
  const delWrong = await api('POST', '/api/delete-account', { pass: 'nope' }, newLogin.json.token);
  need(delWrong.status === 401, 'delete with wrong pass should be 401');
  const delOk = await api('POST', '/api/delete-account', { pass: 'bob-new-456' }, newLogin.json.token);
  need(delOk.status === 200, 'delete account: ' + JSON.stringify(delOk));
  const goneLogin = await api('POST', '/api/login', { user: 'bob02', pass: 'bob-new-456' });
  need(goneLogin.status === 401, 'deleted account cannot log in');
  const reReg = await api('POST', '/api/register', { user: 'bob02', pass: 'fresh-pass-1', pub: 'PUBBOBNEW', wrapped: 'WNEW' });
  need(reReg.status === 200, 'username is free again after deletion');
  console.log('DELETE-ACCOUNT PASS');

  // --- admin (only when the admin password is provided via env) ---
  if (process.env.TEST_ADMIN_PASS) {
    const WebSocket = require('ws');
    const adm = await api('POST', '/api/login', { user: ADMIN_USER, pass: process.env.TEST_ADMIN_PASS });
    need(adm.status === 200 && adm.json.isAdmin === true, 'admin login + isAdmin: ' + JSON.stringify(adm).slice(0, 120));
    const admBad = await api('POST', '/api/login', { user: ADMIN_USER, pass: 'wrong-admin-1' });
    need(admBad.status === 401, 'admin wrong password should be 401');
    const users = await api('GET', '/api/admin/users', null, adm.json.token);
    need(users.status === 200 && users.json.users.some(u => u.name === 'alice01') && users.json.users.some(u => u.name === ADMIN_USER && u.admin), 'admin users list');
    const noPerm = await api('GET', '/api/admin/users', null, login.json.token);
    need(noPerm.status === 403, 'non-admin should get 403, got ' + noPerm.status);
    const stats = await api('GET', '/api/admin/stats', null, adm.json.token);
    need(stats.status === 200 && typeof stats.json.accounts === 'number' && stats.json.allOffline === false, 'admin stats: ' + JSON.stringify(stats.json));
    const banSelf = await api('POST', '/api/admin/ban', { name: ADMIN_USER }, adm.json.token);
    need(banSelf.status === 400, 'banning an admin should be 400');
    const victim = await api('POST', '/api/login', { user: 'alice01', pass: 'secret-pass-1' });
    need(victim.status === 200, 'victim pre-ban login');
    const ban = await api('POST', '/api/admin/ban', { name: 'alice01' }, adm.json.token);
    need(ban.status === 200, 'ban alice');
    const victimMe = await api('GET', '/api/me', null, victim.json.token);
    need(victimMe.status === 401, 'banned user sessions must be dropped, got ' + victimMe.status);
    const victimLogin = await api('POST', '/api/login', { user: 'alice01', pass: 'secret-pass-1' });
    need(victimLogin.status === 403, 'banned user login should be 403, got ' + victimLogin.status);
    const unban = await api('POST', '/api/admin/unban', { name: 'alice01' }, adm.json.token);
    need(unban.status === 200, 'unban alice');
    const victimBack = await api('POST', '/api/login', { user: 'alice01', pass: 'secret-pass-1' });
    need(victimBack.status === 200, 'unbanned user can log in again');
    console.log('ADMIN-BAN PASS');

    const on = await api('POST', '/api/admin/all-offline', { on: true }, adm.json.token);
    need(on.status === 200 && on.json.allOffline === true, 'all-offline on');
    const joinFrame = await new Promise((resolve, reject) => {
      const ws = new WebSocket('ws://127.0.0.1:' + PORT);
      const to = setTimeout(() => reject(new Error('ws timeout')), 3000);
      ws.on('open', () => ws.send(JSON.stringify({ type: 'join', room: 'admroom1', id: 'admusr01' })));
      ws.on('message', d => { clearTimeout(to); ws.close(); resolve(JSON.parse(d)); });
      ws.on('error', reject);
    });
    need(joinFrame.type === 'all_offline', 'join while all-offline should be refused, got ' + JSON.stringify(joinFrame));
    const off = await api('POST', '/api/admin/all-offline', { on: false }, adm.json.token);
    need(off.status === 200 && off.json.allOffline === false, 'all-offline off');
    const joinFrame2 = await new Promise((resolve, reject) => {
      const ws = new WebSocket('ws://127.0.0.1:' + PORT);
      const to = setTimeout(() => reject(new Error('ws timeout 2')), 3000);
      ws.on('open', () => ws.send(JSON.stringify({ type: 'join', room: 'admroom1', id: 'admusr01' })));
      ws.on('message', d => { clearTimeout(to); ws.close(); resolve(JSON.parse(d)); });
      ws.on('error', reject);
    });
    need(joinFrame2.type === 'peers', 'join after restore should work, got ' + JSON.stringify(joinFrame2));
    console.log('ADMIN-ALL-OFFLINE PASS');

    const capLow = await api('POST', '/api/admin/cap', { cap: 1 }, adm.json.token);
    need(capLow.status === 400, 'cap 1 should be 400, got ' + capLow.status);
    const capHigh = await api('POST', '/api/admin/cap', { cap: 2001 }, adm.json.token);
    need(capHigh.status === 400, 'cap 2001 should be 400, got ' + capHigh.status);
    const capFrac = await api('POST', '/api/admin/cap', { cap: 3.5 }, adm.json.token);
    need(capFrac.status === 400, 'cap 3.5 should be 400, got ' + capFrac.status);
    const capSet = await api('POST', '/api/admin/cap', { cap: 137 }, adm.json.token);
    need(capSet.status === 200 && capSet.json.cap === 137, 'cap set 137: ' + JSON.stringify(capSet));
    const stats2 = await api('GET', '/api/admin/stats', null, adm.json.token);
    need(stats2.json.cap === 137, 'stats should report cap 137, got ' + JSON.stringify(stats2.json));
    const capBack = await api('POST', '/api/admin/cap', { cap: 2000 }, adm.json.token);
    need(capBack.status === 200 && capBack.json.cap === 2000, 'cap restore 2000');
    console.log('ADMIN-CAP PASS');
  }
  console.log('ALL PASS');
  process.exit(0);
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
