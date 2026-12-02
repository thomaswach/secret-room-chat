// Load test: run the real server capped at 1 CPU + 256MB heap (proxy for a
// small free container), ramp WebSocket clients in rooms of 4, each sending
// a ~200B ciphertext frame every 2s. Report server RSS + delivery latency.
const { spawn, execSync } = require('child_process');
const WebSocket = require('ws');
const PORT = 3211;
const URL = 'ws://127.0.0.1:' + PORT;
const wait = ms => new Promise(r => setTimeout(r, ms));
const rssMB = pid => { try { return parseInt(execSync(`ps -o rss= -p ${pid}`).toString().trim(), 10) / 1024; } catch { return -1; } };

(async () => {
  const srv = spawn('taskset', ['-c', '0', 'node', '--max-old-space-size=256', 'server.js'], { env: { ...process.env, PORT }, stdio: 'ignore' });
  await wait(1200);
  console.log('server pid', srv.pid, 'base RSS MB', rssMB(srv.pid).toFixed(0));
  const clients = [];
  const lat = [];
  let errors = 0, received = 0;
  const idOf = i => ('ld' + String(i).padStart(6, '0')).slice(0, 8);
  async function addClient(i) {
    const ws = new WebSocket(URL);
    const me = { ws, i, timer: null };
    ws.on('message', d => {
      try { const f = JSON.parse(d.toString()); if (f.type === 'msg') { received++; const p = JSON.parse(Buffer.from(f.ct, 'base64').toString()); lat.push(Date.now() - p.t); } } catch {}
    });
    ws.on('error', () => { errors++; });
    await new Promise((res, rej) => { ws.on('open', res); ws.on('error', rej); });
    ws.send(JSON.stringify({ type: 'join', room: 'load-' + Math.floor(i / 4), id: idOf(i), size: 4 }));
    me.timer = setInterval(() => {
      if (ws.readyState !== 1) return;
      const payload = Buffer.from(JSON.stringify({ t: Date.now(), pad: 'x'.repeat(160) })).toString('base64');
      const peer = i % 4 === 0 ? i + 1 : i - 1;
      ws.send(JSON.stringify({ type: 'msg', iv: 'AAAAAAAAAAAAAAAAAAAAAA', ct: payload, from: idOf(i), to: idOf(peer), mid: 'm' + Date.now() }));
    }, 2000);
    clients.push(me);
  }
  for (const target of [100, 250, 500, 750, 1000]) {
    const from = clients.length;
    for (let i = from; i < target; i++) { try { await addClient(i); } catch { errors++; } }
    lat.length = 0; received = 0;
    await wait(8000);
    const s = [...lat].sort((a, b) => a - b);
    const p95 = s.length ? s[Math.floor(s.length * 0.95)] : -1;
    const avg = s.length ? Math.round(s.reduce((a, b) => a + b, 0) / s.length) : -1;
    console.log(`clients=${clients.length} serverRSS=${rssMB(srv.pid).toFixed(0)}MB msgsIn8s=${received} latencyAvg=${avg}ms p95=${p95}ms errors=${errors}`);
    if (errors > 20 || p95 > 3000) { console.log('knee reached'); break; }
  }
  for (const c of clients) { clearInterval(c.timer); try { c.ws.close(); } catch {} }
  srv.kill();
  process.exit(0);
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
