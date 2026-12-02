// Global cap: with GLOBAL_CAP=5, five members across two rooms join fine,
// the sixth is refused with server_full, and a join succeeds again after
// someone leaves. Expects a server with GLOBAL_CAP=5 on port 3212.
const WebSocket = require('ws');
const URL = 'ws://127.0.0.1:3212';
const wait = ms => new Promise(r => setTimeout(r, ms));
const open = ws => new Promise(r => ws.on('open', r));
(async () => {
  const join = async (room, id) => {
    const ws = new WebSocket(URL); await open(ws);
    const result = new Promise(res => ws.on('message', d => {
      const f = JSON.parse(d.toString());
      if (f.type === 'peers') res('joined');
      if (f.type === 'server_full') res('server_full');
    }));
    ws.send(JSON.stringify({ type: 'join', room, id }));
    return { ws, outcome: await Promise.race([result, wait(1500).then(() => 'timeout')]) };
  };
  const a = await join('cap-a', 'cap00001');
  const b = await join('cap-a', 'cap00002');
  const c = await join('cap-b', 'cap00003');
  const d = await join('cap-b', 'cap00004');
  const e = await join('cap-b', 'cap00005');
  console.log('first five:', a.outcome, b.outcome, c.outcome, d.outcome, e.outcome);
  const f6 = await join('cap-a', 'cap00006');
  console.log('sixth:', f6.outcome);
  e.ws.close(); await wait(300);
  const g = await join('cap-a', 'cap00007');
  console.log('after one leaves:', g.outcome);
  const pass = [a, b, c, d, e].every(x => x.outcome === 'joined') && f6.outcome === 'server_full' && g.outcome === 'joined';
  console.log(pass ? 'GLOBAL CAP PASS' : 'GLOBAL CAP FAIL');
  process.exit(pass ? 0 : 1);
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
