// test-file.js: file frames (f=1) are relayed live but NEVER retained in
// the 48h history; normal frames still are.
const WebSocket = require('ws');
const PORT = process.env.TEST_PORT || 3210;
const URL = 'ws://127.0.0.1:' + PORT;
const ROOM = 'filetest';
const enc = s => Buffer.from(s).toString('base64');
const sleep = ms => new Promise(r => setTimeout(r, ms));

function client(id, frames) {
  const ws = new WebSocket(URL);
  ws.on('message', d => { try { frames.push(JSON.parse(d)); } catch {} });
  return new Promise(res => ws.on('open', () => {
    ws.send(JSON.stringify({ type: 'join', room: ROOM, id, name: id, pub: 'x' }));
    res(ws);
  }));
}
const waitFor = async (frames, pred, ms, what) => {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { const f = frames.find(pred); if (f) return f; await sleep(50); }
  throw new Error('timeout: ' + what);
};

(async () => {
  const fa = [], fb = [];
  const a = await client('file-a01', fa);
  const b = await client('file-b02', fb);
  await sleep(300);

  // A sends 3 file frames and 1 normal frame.
  for (let i = 0; i < 3; i++) {
    a.send(JSON.stringify({ type: 'msg', iv: enc('ivf' + i), ct: enc('ctf' + i), from: 'file-a01', to: 'file-b02', mid: 'fid0000000000001', f: 1 }));
  }
  a.send(JSON.stringify({ type: 'msg', iv: enc('ivn0'), ct: enc('ctn0'), from: 'file-a01', to: 'file-b02', mid: 'midnormal0000001' }));
  await sleep(400);

  const bFiles = fb.filter(f => f.type === 'msg' && f.f === 1);
  const bNormal = fb.filter(f => f.type === 'msg' && f.f !== 1);
  if (bFiles.length !== 3) throw new Error('B should receive 3 file frames live, got ' + bFiles.length);
  if (bNormal.length !== 1) throw new Error('B should receive 1 normal frame, got ' + bNormal.length);
  console.log('RELAY PASS: file frames delivered live');

  // B rejoins: history must contain ONLY the normal frame.
  b.close();
  await sleep(300);
  const fb2 = [];
  const b2 = await client('file-b02', fb2);
  const hist = await waitFor(fb2, f => f.type === 'history', 3000, 'history frame');
  const items = hist.items || [];
  if (items.length !== 1) throw new Error('history should hold exactly 1 item (the normal frame), got ' + items.length);
  if (items[0].iv !== enc('ivn0')) throw new Error('history item is not the normal frame');
  console.log('NORETAIN PASS: file frames absent from history');

  a.close(); b2.close();
  console.log('ALL PASS');
  process.exit(0);
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
