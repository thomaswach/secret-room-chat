// Persistence + dedupe: room cap and lock survive the room emptying;
// the same member id reconnecting replaces its old socket instead of
// taking a second slot. Expects a server on port 3210.
const WebSocket = require('ws');
const URL = 'ws://127.0.0.1:3210';
const wait = ms => new Promise(r => setTimeout(r, ms));
const open = ws => new Promise(r => ws.on('open', r));

function join(room, id, size) {
  return new Promise(async res => {
    const ws = new WebSocket(URL); await open(ws);
    const frames = [];
    let done = false;
    ws.on('message', d => {
      const f = JSON.parse(d.toString());
      frames.push(f);
      if (!done && (f.type === 'peers' || f.type === 'room_full' || f.type === 'room_locked' || f.type === 'server_full')) {
        done = true; res({ ws, outcome: f.type === 'peers' ? 'joined' : f.type, frames });
      }
    });
    ws.send(JSON.stringify({ type: 'join', room, id, size }));
    setTimeout(() => { if (!done) { done = true; res({ ws, outcome: 'timeout', frames }); } }, 1500);
  });
}

(async () => {
  // 1) Cap persists after the room empties, even if a non-creator returns first.
  const a = await join('persist-a', 'pers-a01', 2);
  const b = await join('persist-a', 'pers-b02');
  a.ws.close(); b.ws.close(); await wait(300);
  const c = await join('persist-a', 'pers-c03');           // no size: must NOT reset cap to 4
  const d = await join('persist-a', 'pers-d04');
  const e = await join('persist-a', 'pers-e05');
  console.log('cap-after-empty:', c.outcome, d.outcome, e.outcome);
  const capOk = c.outcome === 'joined' && d.outcome === 'joined' && e.outcome === 'room_full';
  c.ws.close(); d.ws.close();

  // 2) Lock persists after the room empties.
  const l1 = await join('persist-l', 'lock-a01', 3);
  const l2 = await join('persist-l', 'lock-b02');
  l1.ws.send(JSON.stringify({ type: 'lock' }));
  await wait(200);
  l1.ws.close(); l2.ws.close(); await wait(300);
  const stranger = await join('persist-l', 'lock-z99');
  const known = await join('persist-l', 'lock-b02');
  console.log('lock-after-empty: stranger =', stranger.outcome, ', known =', known.outcome);
  const lockOk = stranger.outcome === 'room_locked' && known.outcome === 'joined';
  stranger.ws.close(); known.ws.close();

  // 3) Same member id joining again replaces the old socket (n stays 1).
  const r1 = await join('persist-r', 'dupe-a01', 2);
  let replaced = false;
  r1.ws.on('message', d => { if (JSON.parse(d.toString()).type === 'replaced') replaced = true; });
  const r2 = await join('persist-r', 'dupe-a01');
  await wait(300);
  const lastPeers = [...r2.frames].reverse().find(f => f.type === 'peers');
  console.log('dedupe: second join =', r2.outcome, ', peers n =', lastPeers && lastPeers.n, ', old socket replaced =', replaced);
  const dedupeOk = r2.outcome === 'joined' && lastPeers && lastPeers.n === 1 && replaced;
  r2.ws.close();

  const pass = capOk && lockOk && dedupeOk;
  console.log(pass ? 'PERSIST PASS' : 'PERSIST FAIL');
  process.exit(pass ? 0 : 1);
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
