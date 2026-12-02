// Owner kick: the creator (owner:true in join) can kick a member; the
// kicked member is disconnected, told 'kicked', and cannot rejoin.
// A non-owner's kick attempt does nothing. Expects a server on port 3210.
const WebSocket = require('ws');
const URL = 'ws://127.0.0.1:3210';
const wait = ms => new Promise(r => setTimeout(r, ms));
const open = ws => new Promise(r => ws.on('open', r));

function client() {
  const ws = new WebSocket(URL);
  const frames = [];
  ws.on('message', d => frames.push(JSON.parse(d.toString())));
  return { ws, frames };
}
async function join(c, room, id, extra) {
  await open(c.ws);
  c.ws.send(JSON.stringify({ type: 'join', room, id, ...(extra || {}) }));
  await wait(250);
  return c.frames.some(f => f.type === 'peers') ? 'joined' : (c.frames.find(f => f.type !== 'peers') || {}).type || 'timeout';
}

(async () => {
  const room = 'kick-a';
  const owner = client();
  console.log('owner join:', await join(owner, room, 'own00001', { owner: true, size: 3 }));
  const peersFrame = owner.frames.find(f => f.type === 'peers');
  console.log('owner in peers frame:', peersFrame && peersFrame.owner);
  const m = client();
  console.log('member join:', await join(m, room, 'mem00002'));
  const v = client();
  console.log('victim join:', await join(v, room, 'vic00003'));

  // Non-owner kick attempt must do nothing.
  m.ws.send(JSON.stringify({ type: 'kick', target: 'vic00003' }));
  await wait(300);
  const victimStillIn = !v.frames.some(f => f.type === 'kicked');
  console.log('non-owner kick ignored:', victimStillIn);

  // Owner kicks the victim.
  owner.ws.send(JSON.stringify({ type: 'kick', target: 'vic00003' }));
  await wait(300);
  const victimKicked = v.frames.some(f => f.type === 'kicked');
  console.log('victim got kicked frame:', victimKicked);

  // Victim cannot rejoin (kicked out for the room lifetime).
  const v2 = client();
  const rejoin = await join(v2, room, 'vic00003');
  console.log('victim rejoin:', rejoin);

  // Other member is unaffected.
  const mPeers = [...m.frames].reverse().find(f => f.type === 'peers');
  console.log('member still in, peers n:', mPeers && mPeers.n);

  const pass = peersFrame && peersFrame.owner === 'own00001' && victimStillIn && victimKicked &&
    rejoin === 'kicked' && mPeers && mPeers.n === 2;
  console.log(pass ? 'KICK PASS' : 'KICK FAIL');
  process.exit(pass ? 0 : 1);
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
