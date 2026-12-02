// Exercises the Upstash REST branch of server.js against a tiny mock
// that speaks the documented JSON-body command protocol — the branch
// local in-memory tests cannot reach (and whose path-style predecessor
// silently broke live registration). Spawns server.js with
// UPSTASH_REDIS_REST_URL pointed at the mock, then runs the full
// test-accounts.js suite against it.
const http = require('http');
const { spawn } = require('child_process');

const store = new Map();
function globToRe(g) {
  return new RegExp('^' + g.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\\\*/g, '.*') + '$');
}
const mock = http.createServer((req, res) => {
  let body = '';
  req.on('data', d => { body += d; });
  req.on('end', () => {
    let out;
    try {
      const args = JSON.parse(body).map(String);
      const cmd = (args[0] || '').toUpperCase();
      if (cmd === 'GET') out = { result: store.has(args[1]) ? store.get(args[1]) : null };
      else if (cmd === 'SET') {
        const nx = args.some(a => a.toUpperCase() === 'NX');
        if (nx && store.has(args[1])) out = { result: null };
        else { store.set(args[1], args[2]); out = { result: 'OK' }; }
      }
      else if (cmd === 'DEL') out = { result: store.delete(args[1]) ? 1 : 0 };
      else if (cmd === 'SCAN') {
        const mi = args.findIndex(a => a.toUpperCase() === 'MATCH');
        const re = mi >= 0 ? globToRe(args[mi + 1]) : /.*/;
        out = { result: ['0', [...store.keys()].filter(k => re.test(k))] };
      }
      else if (cmd === 'FLUSHDB') { store.clear(); out = { result: 'OK' }; }
      else out = { error: 'ERR unknown command' };
    } catch (e) { out = { error: 'ERR ' + e.message }; }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(out));
  });
});
mock.listen(3299, async () => {
  const srv = spawn('node', ['server.js'], {
    cwd: __dirname,
    env: { ...process.env, PORT: '3221', UPSTASH_REDIS_REST_URL: 'http://127.0.0.1:3299', UPSTASH_REDIS_REST_TOKEN: 'mocktoken' },
    stdio: 'pipe'
  });
  srv.stderr.on('data', d => process.stderr.write('[srv] ' + d));
  try {
    let up = false;
    for (let i = 0; i < 40 && !up; i++) {
      try { const r = await fetch('http://127.0.0.1:3221/health'); up = r.status === 200; } catch {}
      if (!up) await new Promise(r => setTimeout(r, 250));
    }
    if (!up) throw new Error('server did not start against mock');
    const code = await new Promise(resolve => {
      const t = spawn('node', ['test-accounts.js'], {
        cwd: __dirname,
        env: { ...process.env, TEST_PORT: '3221' },
        stdio: 'inherit'
      });
      t.on('exit', resolve);
    });
    if (code !== 0) throw new Error('accounts suite failed against mock Upstash, exit ' + code);
    console.log('UPSTASH-MOCK PASS (REST branch verified end to end)');
  } catch (e) {
    console.error(e.message);
    process.exitCode = 1;
  } finally {
    srv.kill();
    mock.close();
  }
});
