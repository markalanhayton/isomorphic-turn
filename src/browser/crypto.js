// Synchronous pure-JS crypto shim for the browser build.
// esbuild aliases `node:crypto` → this file when bundling for browsers.
//
// The library's client hot path is synchronous (encode/validate per packet),
// so this shim implements the primitives the code actually uses in sync
// form: MD5 (long-term key derivation), SHA-1/SHA-256 (MESSAGE-INTEGRITY +
// HMAC), randomBytes and timingSafeEqual. SHA-384/512 are not available in
// sync form here and throw — they are opt-in defense-in-depth variants.
//
// Correctness is verified by the RFC 5769 / RFC 8489 test-vector suites run
// against this bundle (see test/browser.test.mjs).

/**
 * Synchronous pure-JS crypto shim — the browser replacement for
 * `node:crypto` (esbuild-alias target in `npm run build:browser`).
 *
 * The TURN client's hot path is synchronous (per-packet encode/validate),
 * so this module implements the primitives in sync form:
 * - MD5 — long-term credential key derivation (RFC 5389 §15.4)
 * - SHA-1 / SHA-256 — MESSAGE-INTEGRITY + HMAC (RFC 8489 §14.5/§14.6)
 * - `randomBytes` — transaction ids (WebCrypto `getRandomValues`)
 * - `timingSafeEqual` — constant-time integrity comparison
 *
 * String inputs to `update()` are UTF-8 encoded, matching Node's crypto
 * semantics. SHA-384/512 are unavailable in sync form and throw — they
 * are opt-in defense-in-depth variants not used by the client paths.
 *
 * Correctness is proven end-to-end by the RFC 5769 (2.1/2.2/2.4) and
 * RFC 8489 B.1 test vectors running through the browser bundle — see
 * {@link module:browser}.
 *
 * @module browser.crypto
 * @see {@link module:browser}
 * @see {@link module:wire}
 */

/* ============================== MD5 (RFC 1321) ============================== */

const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K = new Int32Array(64);
for (let i = 0; i < 64; i++) {
  MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000);
}

function md5(bytes) {
  // pad: 0x80, zeros, 64-bit bit length (little-endian)
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array((((bytes.length + 8) >> 6) + 1) << 6);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  new DataView(padded.buffer).setUint32(padded.length - 8, bitLen >>> 0, true);
  new DataView(padded.buffer).setUint32(padded.length - 4, Math.floor(bitLen / 0x100000000), true);

  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const M = new Int32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let j = 0; j < 16; j++) {
      M[j] = padded[off + j * 4] | (padded[off + j * 4 + 1] << 8) | (padded[off + j * 4 + 2] << 16) | (padded[off + j * 4 + 3] << 24);
    }
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16)       { F = (B & C) | (~B & D); g = i; }
      else if (i < 32)  { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48)  { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else              { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + MD5_K[i] + M[g]) | 0;
      A = D; D = C; C = B;
      B = (B + ((F << MD5_S[i]) | (F >>> (32 - MD5_S[i])))) | 0;
    }
    a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
  }
  const out = new Uint8Array(16);
  const v = new DataView(out.buffer);
  v.setUint32(0, a0, true); v.setUint32(4, b0, true); v.setUint32(8, c0, true); v.setUint32(12, d0, true);
  return out;
}

/* ============================== SHA-1 (FIPS 180-4) ============================== */

function sha1(bytes) {
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array((((bytes.length + 8) >> 6) + 1) << 6);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  new DataView(padded.buffer).setUint32(padded.length - 4, bitLen >>> 0, false);
  new DataView(padded.buffer).setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000), false);

  let h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
  const W = new Int32Array(80);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      W[i] = (padded[off + i * 4] << 24) | (padded[off + i * 4 + 1] << 16) | (padded[off + i * 4 + 2] << 8) | padded[off + i * 4 + 3];
    }
    for (let i = 16; i < 80; i++) {
      W[i] = ((W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16]) << 1) | ((W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16]) >>> 31);
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20)       { f = (b & c) | (~b & d); k = 0x5A827999; }
      else if (i < 40)  { f = b ^ c ^ d; k = 0x6ED9EBA1; }
      else if (i < 60)  { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
      else              { f = b ^ c ^ d; k = 0xCA62C1D6; }
      const temp = (((a << 5) | (a >>> 27)) + f + e + k + W[i]) | 0;
      e = d; d = c;
      c = ((b << 30) | (b >>> 2)) | 0;
      b = a; a = temp;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
  }
  const out = new Uint8Array(20);
  const v = new DataView(out.buffer);
  v.setUint32(0, h0, false); v.setUint32(4, h1, false); v.setUint32(8, h2, false);
  v.setUint32(12, h3, false); v.setUint32(16, h4, false);
  return out;
}

/* ============================== SHA-256 (FIPS 180-4) ============================== */

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256(bytes) {
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array((((bytes.length + 8) >> 6) + 1) << 6);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  new DataView(padded.buffer).setUint32(padded.length - 4, bitLen >>> 0, false);
  new DataView(padded.buffer).setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000), false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
      h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const W = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      W[i] = (padded[off + i * 4] << 24) | (padded[off + i * 4 + 1] << 16) | (padded[off + i * 4 + 2] << 8) | padded[off + i * 4 + 3];
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((W[i - 15] >>> 7) | (W[i - 15] << 25)) ^ ((W[i - 15] >>> 18) | (W[i - 15] << 14)) ^ (W[i - 15] >>> 3);
      const s1 = ((W[i - 2] >>> 17) | (W[i - 2] << 15)) ^ ((W[i - 2] >>> 19) | (W[i - 2] << 13)) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + W[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e;
      e = (d + t1) >>> 0;
      d = c; c = b; b = a;
      a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const v = new DataView(out.buffer);
  v.setUint32(0, h0, false); v.setUint32(4, h1, false); v.setUint32(8, h2, false); v.setUint32(12, h3, false);
  v.setUint32(16, h4, false); v.setUint32(20, h5, false); v.setUint32(24, h6, false); v.setUint32(28, h7, false);
  return out;
}

/* ============================== HMAC (RFC 2104) ============================== */

function hashBytes(algo, bytes) {
  switch (algo) {
    case 'md5': return md5(bytes);
    case 'sha1': return sha1(bytes);
    case 'sha256': return sha256(bytes);
    default: throw new Error('browser crypto shim: unsupported hash ' + algo);
  }
}

function hmac(algo, key, msg) {
  const blockSize = (algo === 'md5' || algo === 'sha1') ? 64 : 64;
  const hashSize = (algo === 'md5') ? 16 : (algo === 'sha1') ? 20 : 32;
  let k = key;
  if (k.length > blockSize) k = hashBytes(algo, k);
  const ipad = new Uint8Array(blockSize);
  const opad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    const kb = i < k.length ? k[i] : 0;
    ipad[i] = kb ^ 0x36;
    opad[i] = kb ^ 0x5c;
  }
  const inner = new Uint8Array(blockSize + msg.length);
  inner.set(ipad, 0);
  inner.set(msg, blockSize);
  const innerHash = hashBytes(algo, inner);
  const outer = new Uint8Array(blockSize + innerHash.length);
  outer.set(opad, 0);
  outer.set(innerHash, blockSize);
  return hashBytes(algo, outer).slice(0, hashSize);
}

/* ============================== Public API ============================== */

/**
 * Create a hash object (Node `crypto.createHash` shape).
 * @param {string} algo - `'md5'` | `'sha1'` | `'sha256'` (others throw).
 * @returns {{update: Function, digest: Function}} `update(data)` accepts
 *   strings (UTF-8 encoded, like Node) or byte arrays; `digest()` returns
 *   a `Uint8Array`.
 */
function createHash(algo) {
  let chunks = [];
  return {
    update(data) {
      chunks.push(typeof data === 'string'
        ? new TextEncoder().encode(data)          // Node crypto UTF-8 encodes strings
        : data instanceof Uint8Array ? data : new Uint8Array(data));
      return this;
    },
    digest() {
      const all = concat(chunks);
      chunks = [];
      return hashBytes(algo, all);
    },
  };
}

/**
 * Create an HMAC object (Node `crypto.createHmac` shape).
 * @param {string} algo - `'md5'` | `'sha1'` | `'sha256'` (others throw).
 * @param {Uint8Array|string} key - HMAC key (strings UTF-8 encoded).
 * @returns {{update: Function, digest: Function}} `update(data)` accepts
 *   strings or byte arrays; `digest()` returns a `Uint8Array`.
 */
function createHmac(algo, key) {
  let chunks = [];
  const keyBytes = typeof key === 'string'
    ? new TextEncoder().encode(key)
    : key instanceof Uint8Array ? key : new Uint8Array(key);
  return {
    update(data) {
      chunks.push(typeof data === 'string'
        ? new TextEncoder().encode(data)
        : data instanceof Uint8Array ? data : new Uint8Array(data));
      return this;
    },
    digest() {
      const all = concat(chunks);
      chunks = [];
      return hmac(algo, keyBytes, all);
    },
  };
}

/**
 * Generate `size` cryptographically-random bytes via WebCrypto
 * `getRandomValues` (Node `crypto.randomBytes` shape).
 * @param {number} size - number of bytes.
 * @returns {Uint8Array} random bytes.
 */
function randomBytes(size) {
  const out = new Uint8Array(size);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * Constant-time byte comparison (Node `crypto.timingSafeEqual` shape).
 * Length is leaked; contents are not.
 * @param {Uint8Array} a - first buffer.
 * @param {Uint8Array} b - second buffer.
 * @returns {boolean} `true` when the buffers are equal.
 */
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function concat(list) {
  let len = 0;
  for (const c of list) len += c.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const c of list) { out.set(c, off); off += c.length; }
  return out;
}

const crypto = {
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
};

export default crypto;
export { createHash, createHmac, randomBytes, timingSafeEqual };