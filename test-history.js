const WebSocket = require('ws');
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = b => Buffer.from(b).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const hexOf = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const room = 'hist-' + hexOf(crypto.getRandomValues(new Uint8Array(4)));
const URL = 'ws://127.0.0.1:3210';
async function ident() { const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']); return { kp, pub: b64(await crypto.subtle.exportKey('raw', kp.publicKey)), key: null }; }
async function sess(me, peerPub) { const pk = await crypto.subtle.importKey('raw', unb64(peerPub), { name: 'ECDH', namedCurve: 'P-256' }, false, []); const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pk }, me.kp.privateKey, 256); const base = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']); const salt = await crypto.subtle.digest('SHA-256', enc.encode('secret-room:' + room)); me.key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(salt), info: enc.encode('secret-room-v3') }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); }
const open = ws => new Promise(r => ws.on('open', r));
(async () => {
  const A = await ident(), B = await ident();
  const a = new WebSocket(URL), b = new WebSocket(URL);
  await Promise.all([open(a), open(b)]);
  a.send(JSON.stringify({ type: 'join', room })); b.send(JSON.stringify({ type: 'join', room }));
  await new Promise(r => setTimeout(r, 300));
  await sess(A, B.pub); await sess(B, A.pub);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, A.key, enc.encode(JSON.stringify({ nick: 'A', text: 'hist-1' })));
  a.send(JSON.stringify({ type: 'msg', iv: b64(iv), ct: b64(ct), from: 'aaaa0001' }));
  await new Promise(r => setTimeout(r, 300));
  b.close(); await new Promise(r => setTimeout(r, 200));
  // B rejoins -> should get history and decrypt it
  const b2 = new WebSocket(URL); await open(b2);
  const gotHist = new Promise((res, rej) => { b2.on('message', async d => { const f = JSON.parse(d.toString()); if (f.type === 'history') { try { const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.items[0].iv) }, B.key, unb64(f.items[0].ct)); res(JSON.parse(dec.decode(pt)).text); } catch (e) { rej(e); } } }); setTimeout(() => rej(new Error('no history frame')), 4000); });
  b2.send(JSON.stringify({ type: 'join', room }));
  console.log('HISTORY PASS:', await gotHist);
  a.send(JSON.stringify({ type: 'purge' }));
  await new Promise(r => setTimeout(r, 300));
  b2.close(); await new Promise(r => setTimeout(r, 200));
  const b3 = new WebSocket(URL); await open(b3);
  let histAfterPurge = false;
  b3.on('message', d => { if (JSON.parse(d.toString()).type === 'history') histAfterPurge = true; });
  b3.send(JSON.stringify({ type: 'join', room }));
  await new Promise(r => setTimeout(r, 600));
  console.log('PURGE PASS:', histAfterPurge ? 'FAIL - history still sent' : 'no history after purge');
  process.exit(histAfterPurge ? 1 : 0);
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });
