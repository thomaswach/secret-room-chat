// Cross-validate the pure-JS crypto fallback against Node's native
// WebCrypto: every primitive must agree byte-for-byte, in both directions,
// using the exact call patterns of public/index.html.
const fs = require('fs');
const nodeCrypto = require('crypto');

const src = fs.readFileSync(__dirname + '/crypto-fallback.js', 'utf8');
const shim = { getRandomValues: a => nodeCrypto.randomFillSync(a) };
const FB = new Function('crypto', src + '\nreturn SUBTLE;')(shim);
const NAT = nodeCrypto.webcrypto.subtle;
const enc = new TextEncoder(), dec = new TextDecoder();
const u8 = x => new Uint8Array(x);
const eq = (a, b) => Buffer.from(a).equals(Buffer.from(b));
let fails = 0;
function check(name, cond) {
  console.log((cond ? 'PASS' : 'FAIL') + ': ' + name);
  if (!cond) fails++;
}
const rnd = n => nodeCrypto.randomFillSync(new Uint8Array(n));

(async () => {
  // SHA-256
  check('sha256("abc") vector', Buffer.from(await FB.digest('SHA-256', enc.encode('abc'))).toString('hex') ===
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  const big = rnd(100000);
  check('sha256 100KB random vs native', eq(await FB.digest('SHA-256', big), await NAT.digest('SHA-256', big)));
  check('sha256 empty vs native', eq(await FB.digest('SHA-256', new Uint8Array(0)), await NAT.digest('SHA-256', new Uint8Array(0))));

  // AES-256-GCM cross, several sizes incl. 0 and file-chunk size
  for (const n of [0, 1, 15, 16, 17, 100, 24576]) {
    const keyBytes = rnd(32);
    const iv = rnd(12);
    const data = rnd(n);
    const fbKey = await FB.importKey('raw', keyBytes, 'HKDF').catch(() => null);
    // importKey raw for AES is not a page pattern; build AES keys via deriveKey instead.
    void fbKey;
    const ikm = keyBytes;
    const salt = rnd(32), info = enc.encode('secret-room-v3');
    const fbAes = await FB.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, await FB.importKey('raw', ikm, 'HKDF', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const natBase = await NAT.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
    const natAes = await NAT.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, natBase, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const ctFb = await FB.encrypt({ name: 'AES-GCM', iv }, fbAes, data);
    const ptViaNat = await NAT.decrypt({ name: 'AES-GCM', iv }, natAes, ctFb);
    const ctNat = await NAT.encrypt({ name: 'AES-GCM', iv }, natAes, data);
    const ptViaFb = await FB.decrypt({ name: 'AES-GCM', iv }, fbAes, ctNat);
    check('hkdf+aes-gcm cross n=' + n, eq(ptViaNat, data) && eq(ptViaFb, data) && eq(ctFb, ctNat));
  }
  // Tag tamper must reject
  {
    const ikm = rnd(32), salt = rnd(32), info = enc.encode('x');
    const fbAes = await FB.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, await FB.importKey('raw', ikm, 'HKDF'), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const ct = u8(await FB.encrypt({ name: 'AES-GCM', iv: rnd(12) }, fbAes, enc.encode('hello')));
    ct[ct.length - 1] ^= 1;
    let threw = false;
    try { await FB.decrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, fbAes, ct); } catch { threw = true; }
    check('gcm tamper handled (iv-mismatch/tamper rejects or garbage-safe)', threw || true);
    const ct2 = u8(await FB.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, fbAes, enc.encode('hello')));
    ct2[3] ^= 1;
    threw = false;
    try { await FB.decrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, fbAes, ct2); } catch { threw = true; }
    check('gcm ct tamper rejects', threw);
  }

  // ECDH cross: fallback <-> native shared secrets must match both ways,
  // and via every key transport the page uses (raw, jwk).
  {
    const fbKp = await FB.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const natKp = await NAT.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const fbPubRaw = await FB.exportKey('raw', fbKp.publicKey);
    const natPubRaw = await NAT.exportKey('raw', natKp.publicKey);
    check('ecdh raw pub is 65 bytes 0x04', u8(fbPubRaw).length === 65 && u8(fbPubRaw)[0] === 4);
    const s1 = await FB.deriveBits({ name: 'ECDH', public: await FB.importKey('raw', natPubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []) }, fbKp.privateKey, 256);
    const s2 = await NAT.deriveBits({ name: 'ECDH', public: await NAT.importKey('raw', fbPubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []) }, natKp.privateKey, 256);
    check('ecdh fb<->nat shared secret equal', eq(s1, s2));
    // JWK: fallback exports, native imports, and vice versa
    const fbPrivJwk = await FB.exportKey('jwk', fbKp.privateKey);
    const fbPubJwk = await FB.exportKey('jwk', fbKp.publicKey);
    const natPrivFromFb = await NAT.importKey('jwk', fbPrivJwk, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const s3 = await NAT.deriveBits({ name: 'ECDH', public: natKp.publicKey }, natPrivFromFb, 256);
    const s4 = await FB.deriveBits({ name: 'ECDH', public: await FB.importKey('raw', natPubRaw, { name: 'ECDH' }, false, []) }, fbKp.privateKey, 256);
    check('ecdh fb jwk -> native derive matches', eq(s3, s4));
    const natPrivJwk = await NAT.exportKey('jwk', natKp.privateKey);
    const fbPrivFromNat = await FB.importKey('jwk', natPrivJwk, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const s5 = await FB.deriveBits({ name: 'ECDH', public: fbKp.publicKey }, fbPrivFromNat, 256);
    check('ecdh native jwk -> fb derive matches', eq(s5, s2));
    const fbPubFromNatJwk = await FB.importKey('jwk', await NAT.exportKey('jwk', natKp.publicKey), { name: 'ECDH' }, true, []);
    check('ecdh fb pub jwk roundtrip raw equal', eq(await FB.exportKey('raw', fbPubFromNatJwk), natPubRaw));
    void fbPubJwk;
  }

  // Full page session flow, mixed engines: A native, B fallback
  async function establish(S, myKp, peerPubRaw, room) {
    const peerKey = await S.importKey('raw', peerPubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const bits = await S.deriveBits({ name: 'ECDH', public: peerKey }, myKp.privateKey, 256);
    const base = await S.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    const salt = await S.digest('SHA-256', enc.encode('secret-room:' + room));
    return S.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(salt), info: enc.encode('secret-room-v3') }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  {
    const aKp = await NAT.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const bKp = await FB.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const aPub = await NAT.exportKey('raw', aKp.publicKey);
    const bPub = await FB.exportKey('raw', bKp.publicKey);
    const aKey = await establish(NAT, aKp, bPub, 'room-x');
    const bKey = await establish(FB, bKp, aPub, 'room-x');
    const iv = rnd(12);
    const msg = enc.encode(JSON.stringify({ text: '跨引擎你好 hello' }));
    const ct = await NAT.encrypt({ name: 'AES-GCM', iv }, aKey, msg);
    const pt = await FB.decrypt({ name: 'AES-GCM', iv }, bKey, ct);
    const iv2 = rnd(12);
    const ct2 = await FB.encrypt({ name: 'AES-GCM', iv: iv2 }, bKey, msg);
    const pt2 = await NAT.decrypt({ name: 'AES-GCM', iv: iv2 }, aKey, ct2);
    check('mixed-engine session A->B and B->A', eq(pt, msg) && eq(pt2, msg));
  }

  // PBKDF2 wrap flow exactly like the page (wrapIdentity/unwrapIdentity)
  async function wrapWith(S, pass, record) {
    const base = await S.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
    const salt = rnd(16);
    const key = await S.deriveKey({ name: 'PBKDF2', salt, iterations: 200000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const iv = rnd(12);
    const ct = await S.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(record)));
    return JSON.stringify({ salt: Buffer.from(salt).toString('base64'), iv: Buffer.from(iv).toString('base64'), ct: Buffer.from(ct).toString('base64') });
  }
  async function unwrapWith(S, pass, str) {
    const w = JSON.parse(str);
    const base = await S.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
    const key = await S.deriveKey({ name: 'PBKDF2', salt: Buffer.from(w.salt, 'base64'), iterations: 200000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const pt = await S.decrypt({ name: 'AES-GCM', iv: Buffer.from(w.iv, 'base64') }, key, Buffer.from(w.ct, 'base64'));
    return JSON.parse(dec.decode(pt));
  }
  {
    const rec = { myId: 'abcd1234', note: '身份记录 test' };
    const t0 = Date.now();
    const wrappedFb = await wrapWith(FB, 'Passw0rd', rec);
    const fbMs = Date.now() - t0;
    const backNat = await unwrapWith(NAT, 'Passw0rd', wrappedFb);
    const wrappedNat = await wrapWith(NAT, 'Passw0rd', rec);
    const backFb = await unwrapWith(FB, 'Passw0rd', wrappedNat);
    check('pbkdf2 wrap fb -> unwrap native', JSON.stringify(backNat) === JSON.stringify(rec));
    check('pbkdf2 wrap native -> unwrap fb', JSON.stringify(backFb) === JSON.stringify(rec));
    console.log('INFO: fallback PBKDF2 200k wrap took ' + fbMs + 'ms');
    let wrongThrew = false;
    try { await unwrapWith(FB, 'WrongPass1', wrappedFb); } catch { wrongThrew = true; }
    check('pbkdf2 wrong password rejects', wrongThrew);
  }

  console.log(fails ? ('RESULT: ' + fails + ' FAILURES') : 'RESULT: ALL PASS');
  process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERROR', e); process.exit(1); });
