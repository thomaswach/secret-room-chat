// Pure-JS fallback for the subset of crypto.subtle this page uses, for
// non-secure contexts (plain http on a raw IP) where browsers withhold
// WebCrypto. Byte-identical outputs to WebCrypto: SHA-256, HMAC,
// HKDF-SHA256, PBKDF2-SHA256, ECDH P-256, AES-256-GCM (ct||tag layout).
// When crypto.subtle exists it is used untouched.
const SUBTLE = (() => {
  if (typeof crypto !== 'undefined' && crypto.subtle) return crypto.subtle;

  const u8 = x => x instanceof Uint8Array ? x : new Uint8Array(x);
  const cat = (...arrs) => {
    let n = 0; for (const a of arrs) n += a.length;
    const out = new Uint8Array(n); let o = 0;
    for (const a of arrs) { out.set(a, o); o += a.length; }
    return out;
  };
  const b64urlEnc = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const b64urlDec = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  const bytesToInt = bytes => { let v = 0n; for (const b of bytes) v = (v << 8n) | BigInt(b); return v; };
  const intToBytes = (v, len) => {
    const out = new Uint8Array(len);
    for (let i = len - 1; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
    return out;
  };

  // ---------- SHA-256 ----------
  const K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  const H256_INIT = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const W256 = new Uint32Array(64);
  function sha256Block(H, block, off) {
    for (let i = 0; i < 16; i++)
      W256[i] = (block[off + i * 4] << 24) | (block[off + i * 4 + 1] << 16) | (block[off + i * 4 + 2] << 8) | block[off + i * 4 + 3];
    for (let i = 16; i < 64; i++) {
      const x = W256[i - 15], y = W256[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      W256[i] = (W256[i - 16] + s0 + W256[i - 7] + s1) | 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K256[i] + W256[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  // Hash of a message whose first prefixLen bytes (a multiple of 64) are
  // already compressed into H, followed by tail.
  function sha256Tail(H, prefixLen, tail) {
    const total = prefixLen + tail.length;
    let off = 0;
    while (off + 64 <= tail.length) { sha256Block(H, tail, off); off += 64; }
    const rem = tail.length - off;
    const fin = new Uint8Array(rem < 56 ? 64 : 128);
    fin.set(tail.subarray(off), 0);
    fin[rem] = 0x80;
    const bitLen = total * 8;
    const dv = new DataView(fin.buffer);
    dv.setUint32(fin.length - 4, bitLen >>> 0);
    dv.setUint32(fin.length - 8, Math.floor(bitLen / 4294967296));
    sha256Block(H, fin, 0);
    if (fin.length === 128) sha256Block(H, fin, 64);
    const out = new Uint8Array(32);
    const od = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) od.setUint32(i * 4, H[i] >>> 0);
    return out;
  }
  const sha256 = bytes => sha256Tail(new Uint32Array(H256_INIT), 0, u8(bytes));

  // ---------- HMAC / HKDF / PBKDF2 (SHA-256) ----------
  function hmacPre(key) {
    let k = u8(key);
    if (k.length > 64) k = sha256(k);
    const ipad = new Uint8Array(64).fill(0x36), opad = new Uint8Array(64).fill(0x5c);
    for (let i = 0; i < k.length; i++) { ipad[i] ^= k[i]; opad[i] ^= k[i]; }
    const iH = new Uint32Array(H256_INIT); sha256Block(iH, ipad, 0);
    const oH = new Uint32Array(H256_INIT); sha256Block(oH, opad, 0);
    return { iH, oH };
  }
  function hmacWith(pre, data) {
    const inner = sha256Tail(new Uint32Array(pre.iH), 64, u8(data));
    return sha256Tail(new Uint32Array(pre.oH), 64, inner);
  }
  const hmac = (key, data) => hmacWith(hmacPre(key), data);
  function hkdf(ikm, salt, info, len) {
    const prk = hmac(salt.length ? salt : new Uint8Array(32), ikm);
    const pre = hmacPre(prk);
    const out = new Uint8Array(len);
    let t = new Uint8Array(0), pos = 0, ctr = 1;
    while (pos < len) {
      t = hmacWith(pre, cat(t, info, new Uint8Array([ctr++])));
      out.set(t.subarray(0, Math.min(32, len - pos)), pos);
      pos += 32;
    }
    return out;
  }
  function pbkdf2(pass, salt, iterations, len) {
    const pre = hmacPre(pass);
    const out = new Uint8Array(len);
    let pos = 0, block = 1;
    while (pos < len) {
      const int = new Uint8Array(4);
      new DataView(int.buffer).setUint32(0, block++);
      let u = hmacWith(pre, cat(salt, int));
      const t = new Uint8Array(u);
      for (let i = 1; i < iterations; i++) {
        u = hmacWith(pre, u);
        for (let j = 0; j < 32; j++) t[j] ^= u[j];
      }
      out.set(t.subarray(0, Math.min(32, len - pos)), pos);
      pos += 32;
    }
    return out;
  }

  // ---------- AES (encrypt direction only; GCM needs nothing else) ----------
  const AES_SBOX = (() => {
    const exp = new Uint8Array(512), log = new Uint8Array(256);
    let x = 1;
    for (let i = 0; i < 255; i++) {
      exp[i] = x; log[x] = i;
      x ^= ((x << 1) & 0xff) ^ (x & 0x80 ? 0x1b : 0);
    }
    for (let i = 255; i < 512; i++) exp[i] = exp[i - 255];
    const rotl = (v, n) => ((v << n) | (v >>> (8 - n))) & 0xff;
    const s = new Uint8Array(256);
    for (let i = 0; i < 256; i++) {
      const inv = i === 0 ? 0 : exp[255 - log[i]];
      s[i] = (inv ^ rotl(inv, 1) ^ rotl(inv, 2) ^ rotl(inv, 3) ^ rotl(inv, 4) ^ 0x63) & 0xff;
    }
    return s;
  })();
  function aesExpandKey(key) {
    const w = new Uint8Array(240);
    w.set(key, 0);
    let rcon = 1;
    for (let i = 8; i < 60; i++) {
      let t0 = w[(i - 1) * 4], t1 = w[(i - 1) * 4 + 1], t2 = w[(i - 1) * 4 + 2], t3 = w[(i - 1) * 4 + 3];
      if (i % 8 === 0) {
        const tt = t0;
        t0 = AES_SBOX[t1] ^ rcon; t1 = AES_SBOX[t2]; t2 = AES_SBOX[t3]; t3 = AES_SBOX[tt];
        rcon = ((rcon << 1) & 0xff) ^ (rcon & 0x80 ? 0x1b : 0);
      } else if (i % 8 === 4) {
        t0 = AES_SBOX[t0]; t1 = AES_SBOX[t1]; t2 = AES_SBOX[t2]; t3 = AES_SBOX[t3];
      }
      w[i * 4] = w[(i - 8) * 4] ^ t0;
      w[i * 4 + 1] = w[(i - 8) * 4 + 1] ^ t1;
      w[i * 4 + 2] = w[(i - 8) * 4 + 2] ^ t2;
      w[i * 4 + 3] = w[(i - 8) * 4 + 3] ^ t3;
    }
    return w;
  }
  function aesEncryptBlock(w, input) {
    const s = new Uint8Array(16);
    for (let i = 0; i < 16; i++) s[i] = input[i] ^ w[i];
    const xtime = v => ((v << 1) & 0xff) ^ (v & 0x80 ? 0x1b : 0);
    for (let round = 1; round <= 14; round++) {
      for (let i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
      const t = new Uint8Array(16);
      for (let col = 0; col < 4; col++)
        for (let row = 0; row < 4; row++)
          t[col * 4 + row] = s[((col + row) % 4) * 4 + row];
      s.set(t);
      if (round < 14) {
        for (let c = 0; c < 4; c++) {
          const a0 = s[c * 4], a1 = s[c * 4 + 1], a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
          const m0 = xtime(a0), m1 = xtime(a1), m2 = xtime(a2), m3 = xtime(a3);
          s[c * 4] = m0 ^ (m1 ^ a1) ^ a2 ^ a3;
          s[c * 4 + 1] = a0 ^ m1 ^ (m2 ^ a2) ^ a3;
          s[c * 4 + 2] = a0 ^ a1 ^ m2 ^ (m3 ^ a3);
          s[c * 4 + 3] = (m0 ^ a0) ^ a1 ^ a2 ^ m3;
        }
      }
      for (let i = 0; i < 16; i++) s[i] ^= w[round * 16 + i];
    }
    return s;
  }

  // ---------- AES-256-GCM ----------
  const GCM_R = 0xe1000000000000000000000000000000n;
  function gfMul(x, y) {
    let z = 0n, v = y;
    for (let i = 0; i < 128; i++) {
      if ((x >> BigInt(127 - i)) & 1n) z ^= v;
      v = (v & 1n) ? (v >> 1n) ^ GCM_R : (v >> 1n);
    }
    return z;
  }
  function ghash(hInt, data) {
    let y = 0n;
    for (let off = 0; off < data.length; off += 16) {
      const block = new Uint8Array(16);
      block.set(data.subarray(off, off + 16));
      y = gfMul(y ^ bytesToInt(block), hInt);
    }
    return y;
  }
  function aesGcmCrypt(keyBytes, iv, data, encrypting, expectedTag) {
    const w = aesExpandKey(keyBytes);
    const H = bytesToInt(aesEncryptBlock(w, new Uint8Array(16)));
    const J0 = new Uint8Array(16);
    J0.set(iv, 0);
    J0[15] = 1;
    const out = new Uint8Array(data.length);
    const ctr = new Uint8Array(J0);
    for (let off = 0; off < data.length; off += 16) {
      const c = new DataView(ctr.buffer);
      c.setUint32(12, (c.getUint32(12) + 1) >>> 0);
      const ks = aesEncryptBlock(w, ctr);
      const n = Math.min(16, data.length - off);
      for (let i = 0; i < n; i++) out[off + i] = data[off + i] ^ ks[i];
    }
    const lenBlock = new Uint8Array(16);
    new DataView(lenBlock.buffer).setBigUint64(8, BigInt(data.length) * 8n);
    const ctForHash = encrypting ? out : data;
    const paddedCt = new Uint8Array(Math.ceil(ctForHash.length / 16) * 16);
    paddedCt.set(ctForHash);
    const s = ghash(H, cat(paddedCt, lenBlock));
    const tag = intToBytes(s ^ bytesToInt(aesEncryptBlock(w, J0)), 16);
    if (encrypting) return { out, tag };
    for (let i = 0; i < 16; i++)
      if (tag[i] !== expectedTag[i]) throw new Error('AES-GCM tag mismatch');
    return { out };
  }

  // ---------- EC P-256 (Jacobian coordinates) ----------
  const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
  const B_COEF = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
  const GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
  const GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
  const N_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const mod = v => { const r = v % P; return r < 0n ? r + P : r; };
  function modPow(base, exp) {
    let r = 1n, b = mod(base);
    while (exp > 0n) {
      if (exp & 1n) r = mod(r * b);
      b = mod(b * b);
      exp >>= 1n;
    }
    return r;
  }
  const INF = [0n, 1n, 0n];
  function ptDouble([x, y, z]) {
    if (z === 0n || y === 0n) return INF;
    const delta = mod(z * z);
    const gamma = mod(y * y);
    const beta = mod(x * gamma);
    const alpha = mod(3n * mod(x - delta) * mod(x + delta));
    const x3 = mod(alpha * alpha - 8n * beta);
    const z3 = mod(mod(y + z) * mod(y + z) - gamma - delta);
    const y3 = mod(alpha * mod(4n * beta - x3) - 8n * gamma * gamma);
    return [x3, y3, z3];
  }
  function ptAdd([x1, y1, z1], [x2, y2, z2]) {
    if (z1 === 0n) return [x2, y2, z2];
    if (z2 === 0n) return [x1, y1, z1];
    const z1z1 = mod(z1 * z1), z2z2 = mod(z2 * z2);
    const u1 = mod(x1 * z2z2), u2 = mod(x2 * z1z1);
    const s1 = mod(y1 * z2 * z2z2), s2 = mod(y2 * z1 * z1z1);
    if (u1 === u2) {
      if (s1 !== s2) return INF;
      return ptDouble([x1, y1, z1]);
    }
    const h = mod(u2 - u1), r = mod(s2 - s1);
    const h2 = mod(h * h), h3 = mod(h * h2);
    const x3 = mod(r * r - h3 - 2n * u1 * h2);
    const y3 = mod(r * mod(u1 * h2 - x3) - s1 * h3);
    const z3 = mod(h * z1 * z2);
    return [x3, y3, z3];
  }
  function ptMul(k, pt) {
    // MSB-first double-and-add; ptDouble(INF) is INF and ptAdd(INF, pt)
    // is pt, so no special-casing is needed.
    let acc = INF;
    for (const ch of k.toString(2)) {
      acc = ptDouble(acc);
      if (ch === '1') acc = ptAdd(acc, pt);
    }
    return acc;
  }
  function toAffine([x, y, z]) {
    if (z === 0n) return null;
    const zi = modPow(z, P - 2n);
    const zi2 = mod(zi * zi);
    return [mod(x * zi2), mod(y * zi2 * zi)];
  }
  function onCurve(x, y) {
    return mod(y * y) === mod(mod(x * x) * x - 3n * x + B_COEF);
  }

  // ---------- Key objects + subtle-shaped API ----------
  const ecPub = (x, y) => ({ __fb: 1, kind: 'ecpub', x, y });
  const ecPriv = (d, x, y) => ({ __fb: 1, kind: 'ecpriv', d, x, y });
  const rawKey = (alg, bytes) => ({ __fb: 1, kind: 'raw', alg, bytes });
  const aesKeyObj = bytes => ({ __fb: 1, kind: 'aes', bytes });

  async function digest(_alg, data) { return sha256(u8(data)).buffer; }

  async function generateKey() {
    let d;
    do {
      const b = new Uint8Array(32);
      crypto.getRandomValues(b);
      d = bytesToInt(b);
    } while (d === 0n || d >= N_ORDER);
    const [x, y] = toAffine(ptMul(d, [GX, GY, 1n]));
    return { publicKey: ecPub(x, y), privateKey: ecPriv(d, x, y) };
  }

  async function exportKey(format, key) {
    if (format === 'raw') return cat(new Uint8Array([4]), intToBytes(key.x, 32), intToBytes(key.y, 32)).buffer;
    if (format === 'jwk') {
      const jwk = {
        kty: 'EC', crv: 'P-256',
        x: b64urlEnc(intToBytes(key.x, 32)),
        y: b64urlEnc(intToBytes(key.y, 32)),
        key_ops: key.kind === 'ecpriv' ? ['deriveBits'] : [],
        ext: true
      };
      if (key.kind === 'ecpriv') jwk.d = b64urlEnc(intToBytes(key.d, 32));
      return jwk;
    }
    throw new Error('unsupported export format');
  }

  async function importKey(format, data, alg) {
    const name = typeof alg === 'string' ? alg : alg && alg.name;
    if (name === 'HKDF' || name === 'PBKDF2') return rawKey(name, u8(data));
    if (format === 'raw') {
      const b = u8(data);
      if (b.length !== 65 || b[0] !== 4) throw new Error('bad raw EC point');
      const x = bytesToInt(b.subarray(1, 33)), y = bytesToInt(b.subarray(33, 65));
      if (x >= P || y >= P || !onCurve(x, y)) throw new Error('EC point not on curve');
      return ecPub(x, y);
    }
    if (format === 'jwk') {
      const x = bytesToInt(b64urlDec(data.x)), y = bytesToInt(b64urlDec(data.y));
      if (data.d) {
        const d = bytesToInt(b64urlDec(data.d));
        const aff = toAffine(ptMul(d, [GX, GY, 1n]));
        return ecPriv(d, aff[0], aff[1]);
      }
      if (!onCurve(x, y)) throw new Error('EC point not on curve');
      return ecPub(x, y);
    }
    throw new Error('unsupported import format');
  }

  async function deriveBits(alg, priv, length) {
    const peer = alg.public;
    const aff = toAffine(ptMul(priv.d, [peer.x, peer.y, 1n]));
    if (!aff) throw new Error('ECDH failed');
    return intToBytes(aff[0], length / 8).buffer;
  }

  async function deriveKey(alg, base, _derivedAlg) {
    if (alg.name === 'HKDF') return aesKeyObj(hkdf(base.bytes, u8(alg.salt), u8(alg.info), 32));
    if (alg.name === 'PBKDF2') return aesKeyObj(pbkdf2(base.bytes, u8(alg.salt), alg.iterations, 32));
    throw new Error('unsupported deriveKey algorithm');
  }

  async function encrypt(alg, key, data) {
    const { out, tag } = aesGcmCrypt(key.bytes, u8(alg.iv), u8(data), true);
    return cat(out, tag).buffer;
  }
  async function decrypt(alg, key, data) {
    const b = u8(data);
    const { out } = aesGcmCrypt(key.bytes, u8(alg.iv), b.subarray(0, b.length - 16), false, b.subarray(b.length - 16));
    return out.buffer;
  }

  return { digest, generateKey, exportKey, importKey, deriveBits, deriveKey, encrypt, decrypt };
})();
