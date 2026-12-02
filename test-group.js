const WebSocket = require('ws');
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = b => Buffer.from(b).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const hexOf = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const room = 'grp-' + hexOf(crypto.getRandomValues(new Uint8Array(4)));
const URL = 'ws://127.0.0.1:3210';
async function ident(id) { const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']); return { id, kp, pub: b64(await crypto.subtle.exportKey('raw', kp.publicKey)), keys: new Map() }; }
async function sess(me, peer) { const pk = await crypto.subtle.importKey('raw', unb64(peer.pub), { name: 'ECDH', namedCurve: 'P-256' }, false, []); const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pk }, me.kp.privateKey, 256); const base = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']); const salt = await crypto.subtle.digest('SHA-256', enc.encode('secret-room:' + room)); me.keys.set(peer.id, await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(salt), info: enc.encode('secret-room-v3') }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])); }
const open = ws => new Promise(r => ws.on('open', r));
const wait = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  const A = await ident('aaaa0001'), B = await ident('bbbb0002'), C = await ident('cccc0003'), D = await ident('dddd0004');
  const socks = {};
  for (const p of [A, B, C, D]) { const ws = new WebSocket(URL); await open(ws); ws.send(JSON.stringify({ type: 'join', room })); socks[p.id] = ws; }
  await wait(300);
  // 5th member must be refused (cap 4)
  const e = new WebSocket(URL); await open(e);
  const refused = new Promise(res => e.on('message', d => { if (JSON.parse(d.toString()).type === 'room_full') res(true); }));
  e.send(JSON.stringify({ type: 'join', room }));
  console.log('CAP PASS:', (await Promise.race([refused, wait(2000).then(() => false)])) ? '5th refused' : 'FAIL');
  e.close();
  for (const [x, y] of [[A, B], [A, C], [B, C]]) { await sess(x, y); await sess(y, x); }
  const inbox = { bbbb0002: [], cccc0003: [] };
  let readAtA = null;
  socks['bbbb0002'].on('message', d => { const f = JSON.parse(d.toString()); if (f.type === 'msg' && f.to === 'bbbb0002') inbox['bbbb0002'].push(f); });
  socks['cccc0003'].on('message', d => { const f = JSON.parse(d.toString()); if (f.type === 'msg' && f.to === 'cccc0003') inbox['cccc0003'].push(f); });
  socks['aaaa0001'].on('message', d => { const f = JSON.parse(d.toString()); if (f.type === 'read') readAtA = f; });
  // A fans out one message to B and C under the same mid
  const mid = 'mid' + Date.now();
  for (const p of [B, C]) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, A.keys.get(p.id), enc.encode(JSON.stringify({ nick: 'A', text: 'hello-group' })));
    socks['aaaa0001'].send(JSON.stringify({ type: 'msg', iv: b64(iv), ct: b64(ct), from: 'aaaa0001', to: p.id, mid }));
  }
  await wait(400);
  for (const p of [B, C]) {
    const f = inbox[p.id][0];
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, p.keys.get('aaaa0001'), unb64(f.ct));
    console.log('FANOUT PASS:', p.id, 'decrypted:', JSON.parse(dec.decode(pt)).text);
  }
  // B acks read by mid -> A receives it
  socks['bbbb0002'].send(JSON.stringify({ type: 'read', mid, from: 'bbbb0002' }));
  await wait(300);
  console.log('READ PASS:', readAtA && readAtA.mid === mid ? 'A got read for mid from B' : 'FAIL ' + JSON.stringify(readAtA));
  // C leaves; A sends another to C; C rejoins and decrypts from history
  socks['cccc0003'].close(); await wait(200);
  const iv2 = crypto.getRandomValues(new Uint8Array(12));
  const ct2 = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv2 }, A.keys.get('cccc0003'), enc.encode(JSON.stringify({ nick: 'A', text: 'while-away' })));
  socks['aaaa0001'].send(JSON.stringify({ type: 'msg', iv: b64(iv2), ct: b64(ct2), from: 'aaaa0001', to: 'cccc0003', mid: 'mid2' }));
  await wait(300);
  const c2 = new WebSocket(URL); await open(c2);
  const hist = new Promise((res, rej) => { c2.on('message', async d => { const f = JSON.parse(d.toString()); if (f.type === 'history') { const it = f.items.find(i => i.to === 'cccc0003' && i.mid === 'mid2'); if (!it) return rej(new Error('mid2 not in history')); const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(it.iv) }, C.keys.get('aaaa0001'), unb64(it.ct)); res(JSON.parse(dec.decode(pt)).text); } }); setTimeout(() => rej(new Error('no history')), 4000); });
  c2.send(JSON.stringify({ type: 'join', room }));
  console.log('HISTORY PASS:', await hist);
  // Per-room size: creator picks 2 -> the third join is refused.
  const room2 = 'sz2-' + hexOf(crypto.getRandomValues(new Uint8Array(4)));
  const joinAs = async (id, size) => { const w = new WebSocket(URL); await open(w); w.send(JSON.stringify({ type: 'join', room: room2, id, size })); return w; };
  await joinAs('sz000001', 2); await joinAs('sz000002'); await wait(200);
  const j3 = new WebSocket(URL); await open(j3);
  const ref2 = new Promise(res => j3.on('message', d => { if (JSON.parse(d.toString()).type === 'room_full') res(true); }));
  j3.send(JSON.stringify({ type: 'join', room: room2, id: 'sz000003' }));
  console.log('SIZE PASS:', (await Promise.race([ref2, wait(2000).then(() => false)])) ? 'size-2 room refused 3rd' : 'FAIL');
  // Lock: new identities refused, known member may rejoin, unlock reopens.
  const room3 = 'lk-' + hexOf(crypto.getRandomValues(new Uint8Array(4)));
  const mk = async () => { const w = new WebSocket(URL); await open(w); return w; };
  const join3 = (w, id) => w.send(JSON.stringify({ type: 'join', room: room3, id, size: 4 }));
  const wA = await mk();
  let lockedSeen = false;
  wA.on('message', d => { if (JSON.parse(d.toString()).type === 'locked') lockedSeen = true; });
  join3(wA, 'lk0000a1'); await wait(150);
  wA.send(JSON.stringify({ type: 'lock' })); await wait(200);
  const wB = await mk();
  const lockRef = new Promise(res => wB.on('message', d => { if (JSON.parse(d.toString()).type === 'room_locked') res(true); }));
  join3(wB, 'lk0000b2');
  const blockedNew = await Promise.race([lockRef, wait(1500).then(() => false)]);
  wA.close(); await wait(250);
  const wA2 = await mk();
  let rejoinOk = false;
  wA2.on('message', d => { if (JSON.parse(d.toString()).type === 'peers') rejoinOk = true; });
  join3(wA2, 'lk0000a1'); await wait(300);
  wA2.send(JSON.stringify({ type: 'unlock' })); await wait(200);
  const wB2 = await mk();
  let unlockJoinOk = false;
  wB2.on('message', d => { if (JSON.parse(d.toString()).type === 'peers') unlockJoinOk = true; });
  join3(wB2, 'lk0000b3'); await wait(300);
  console.log('LOCK PASS:', lockedSeen && blockedNew && rejoinOk && unlockJoinOk ? 'locked blocks new, member rejoins, unlock reopens' : `FAIL seen=${lockedSeen} blocked=${blockedNew} rejoin=${rejoinOk} unlockJoin=${unlockJoinOk}`);
  process.exit(0);
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });
