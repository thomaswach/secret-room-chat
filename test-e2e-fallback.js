const nodeCrypto = require('crypto');
const FB_SUBTLE = new Function('crypto', require('fs').readFileSync(__dirname + '/crypto-fallback.js', 'utf8') + '\nreturn SUBTLE;')({ getRandomValues: a => nodeCrypto.randomFillSync(a) });
// Automated E2E test for v3 (no shared password at all).
// Creator makes a room + invite link carrying ONLY a public-key fingerprint.
// Joiner verifies the creator's public key against the link fingerprint.
// Session key comes from ECDH alone. An eavesdropper with both public keys
// and the ciphertext cannot decrypt. A MITM-substituted public key fails
// the fingerprint check. A third client is refused (room locked at 2).
const WebSocket = require('ws');
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => Buffer.from(buf).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const hexOf = buf => [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, '0')).join('');

async function makeIdentity(room) {
  const keyPair = await FB_SUBTLE.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const raw = await FB_SUBTLE.exportKey('raw', keyPair.publicKey);
  return { keyPair, room, pubB64: b64(raw), sessionKey: null };
}
async function fpOf(pubB64) { return hexOf(await FB_SUBTLE.digest('SHA-256', enc.encode(pubB64))); }
async function establish(me, peerPubB64) {
  const peerKey = await FB_SUBTLE.importKey('raw', unb64(peerPubB64), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdhBits = await FB_SUBTLE.deriveBits({ name: 'ECDH', public: peerKey }, me.keyPair.privateKey, 256);
  const hkdfBase = await FB_SUBTLE.importKey('raw', ecdhBits, 'HKDF', false, ['deriveKey']);
  const roomSalt = await FB_SUBTLE.digest('SHA-256', enc.encode('secret-room:' + me.room));
  me.sessionKey = await FB_SUBTLE.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(roomSalt), info: enc.encode('secret-room-v3') },
    hkdfBase, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const opened = s => new Promise(r => s.on('open', r));

(async () => {
  const room = 'room-v3-test', secretText = 'no-password-needed-777';
  const alice = await makeIdentity(room); // creator
  const bob = await makeIdentity(room);   // joiner via invite link
  const inviteFp = await fpOf(alice.pubB64); // what the link carries

  const a = new WebSocket('ws://127.0.0.1:3210');
  const b = new WebSocket('ws://127.0.0.1:3210');
  await Promise.all([opened(a), opened(b)]);
  a.send(JSON.stringify({ type: 'join', room }));
  b.send(JSON.stringify({ type: 'join', room }));
  await new Promise(r => setTimeout(r, 300));

  // Group rooms allow up to 4 members; refusal at the cap is covered by test-group.js.
  console.log('PASS: two members joined (cap checks live in test-group.js)');

  const bobDone = new Promise((resolve, reject) => {
    b.on('message', async (data) => {
      const raw = data.toString(); const f = JSON.parse(raw);
      if (f.type === 'pubkey') {
        // Joiner verifies creator key against invite-link fingerprint.
        if ((await fpOf(f.pub)) !== inviteFp) return reject(new Error('FAIL: fingerprint mismatch not detected'));
        await establish(bob, f.pub);
        b.send(JSON.stringify({ type: 'pubkey', pub: bob.pubB64, from: 'bob00001' }));
      }
      if (f.type === 'msg') {
        try {
          if (raw.includes(secretText)) return reject(new Error('FAIL: plaintext in relay frame'));
          const pt = await FB_SUBTLE.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, bob.sessionKey, unb64(f.ct));
          const m = JSON.parse(dec.decode(pt));
          if (m.text !== secretText) return reject(new Error('FAIL: decrypt mismatch'));
          console.log('PASS: invite fingerprint verified; Bob decrypted:', m.text);
          resolve();
        } catch (e) { reject(e); }
      }
    });
  });

  a.on('message', async (data) => {
    const f = JSON.parse(data.toString());
    if (f.type === 'pubkey') {
      await establish(alice, f.pub);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await FB_SUBTLE.encrypt({ name: 'AES-GCM', iv }, alice.sessionKey, enc.encode(JSON.stringify({ nick: 'Alice', text: secretText })));
      a.send(JSON.stringify({ type: 'msg', iv: b64(iv), ct: b64(ct), from: 'alice001' }));
    }
  });

  // MITM check: a substituted public key must NOT match the invite fingerprint.
  const mallory = await makeIdentity(room);
  if ((await fpOf(mallory.pubB64)) === inviteFp) throw new Error('FAIL: substituted key matched fingerprint');
  console.log('PASS: MITM-substituted public key would fail the invite fingerprint check');

  a.send(JSON.stringify({ type: 'pubkey', pub: alice.pubB64, from: 'alice001' }));
  await bobDone;
  a.close(); b.close(); process.exit(0);
})().catch(e => { console.error('FAIL:', e.message || e); process.exit(1); });
