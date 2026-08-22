var __defProp = Object.defineProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};

// src/browser/buffer.js
var Buffer2 = class _Buffer extends Uint8Array {
  /**
   * `true` when the value is an instance of this polyfill.
   * @param {*} b - value to test.
   * @returns {boolean}
   */
  static isBuffer(b) {
    return b instanceof _Buffer;
  }
  /**
   * Create a Buffer from a string, byte array, ArrayBuffer view,
   * ArrayBuffer or Array.
   * @param {string|ArrayLike<number>|ArrayBuffer} input - source data.
   * @param {string} [encoding] - `'hex'` | `'utf8'` (default).
   * @param {number} [byteOffset] - view start (ArrayBuffer views).
   * @param {number} [byteLength] - view length (ArrayBuffer views).
   * @returns {Buffer}
   */
  static from(input, encoding, byteOffset, byteLength) {
    if (input == null) return new _Buffer(0);
    if (typeof input === "string") {
      if (encoding === "hex") {
        const out = new _Buffer(Math.floor(input.length / 2));
        for (let i = 0; i < out.length; i++) {
          out[i] = parseInt(input.substr(i * 2, 2), 16);
        }
        return out;
      }
      const bytes = new TextEncoder().encode(input);
      return new _Buffer(bytes);
    }
    if (ArrayBuffer.isView(input)) {
      const view = new Uint8Array(input.buffer, input.byteOffset || 0, input.byteLength || input.length);
      if (byteOffset !== void 0 && byteLength !== void 0) {
        return new _Buffer(view.subarray(byteOffset, byteOffset + byteLength));
      }
      return new _Buffer(view);
    }
    if (input instanceof ArrayBuffer) return new _Buffer(new Uint8Array(input));
    if (Array.isArray(input)) return new _Buffer(input);
    if (input.buffer) return _Buffer.from(input.buffer, input.byteOffset, input.byteLength);
    return new _Buffer(0);
  }
  /**
   * Allocate a zero-filled (or `fill`-filled) Buffer.
   * @param {number} size - byte length.
   * @param {number} [fill] - fill value.
   * @returns {Buffer}
   */
  static alloc(size, fill) {
    const b = new _Buffer(size);
    if (fill !== void 0) b.fill(fill);
    return b;
  }
  /**
   * Concatenate a list of byte arrays into one Buffer.
   * @param {Array<ArrayLike<number>>} list - buffers to join.
   * @param {number} [total] - total length (computed when omitted).
   * @returns {Buffer}
   */
  static concat(list, total) {
    if (!list || list.length === 0) return new _Buffer(0);
    const len = total === void 0 ? list.reduce((n, b) => n + b.length, 0) : total;
    const out = new _Buffer(len);
    let off = 0;
    for (const b of list) {
      out.set(b, off);
      off += b.length;
    }
    return out;
  }
  /**
   * Decode the buffer contents.
   * @param {string} [encoding] - `'hex'` | `'base64'` | `'utf8'` (default).
   * @returns {string}
   */
  toString(encoding) {
    if (encoding === "hex") {
      let s = "";
      for (let i = 0; i < this.length; i++) {
        s += this[i].toString(16).padStart(2, "0");
      }
      return s;
    }
    if (encoding === "base64") {
      const bytes = new Uint8Array(this);
      let bin = "";
      const CHUNK = 32768;
      for (let i = 0; i < bytes.length; i += CHUNK) {
        bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
      }
      return btoa(bin);
    }
    return new TextDecoder().decode(this);
  }
  /**
   * `true` when this buffer equals `other` byte-for-byte.
   * @param {Uint8Array} other - buffer to compare.
   * @returns {boolean}
   */
  equals(other) {
    if (!other || this.length !== other.length) return false;
    for (let i = 0; i < this.length; i++) {
      if (this[i] !== other[i]) return false;
    }
    return true;
  }
  slice(start, end) {
    return new _Buffer(super.slice(start, end));
  }
  write(str, offset, length, encoding) {
    const bytes = _Buffer.from(str, encoding);
    this.set(bytes, offset || 0);
    return bytes.length;
  }
};

// src/wire.js
var wire_exports = {};
__export(wire_exports, {
  ATTR: () => ATTR,
  CLASS: () => CLASS,
  CLASS_NAME: () => CLASS_NAME,
  ERROR_CODE: () => ERROR_CODE,
  ERROR_REASON: () => ERROR_REASON,
  FAMILY: () => FAMILY,
  FINGERPRINT_XOR: () => FINGERPRINT_XOR,
  HEADER_SIZE: () => HEADER_SIZE,
  MAGIC_COOKIE: () => MAGIC_COOKIE,
  MAGIC_COOKIE_BUF: () => MAGIC_COOKIE_BUF,
  METHOD: () => METHOD,
  METHOD_NAME: () => METHOD_NAME,
  TRANSPORT: () => TRANSPORT,
  add_fingerprint: () => add_fingerprint,
  add_integrity: () => add_integrity,
  attrs: () => attrs,
  compute_fingerprint: () => compute_fingerprint,
  compute_integrity: () => compute_integrity,
  compute_integrity_hmac: () => compute_integrity_hmac,
  compute_integrity_sha256: () => compute_integrity_sha256,
  compute_integrity_sha384: () => compute_integrity_sha384,
  compute_integrity_sha512: () => compute_integrity_sha512,
  compute_long_term_key: () => compute_long_term_key,
  compute_long_term_key_sha256: () => compute_long_term_key_sha256,
  compute_short_term_key: () => compute_short_term_key,
  compute_userhash: () => compute_userhash,
  decode_channel_data: () => decode_channel_data,
  decode_message: () => decode_message,
  decode_type: () => decode_type,
  demux: () => demux,
  detect_family: () => detect_family,
  encode_channel_data: () => encode_channel_data,
  encode_message: () => encode_message,
  encode_type: () => encode_type,
  format_ipv4: () => format_ipv4,
  format_ipv6: () => format_ipv6,
  generateTransactionId: () => generateTransactionId,
  is_channel_data: () => is_channel_data,
  is_dtls: () => is_dtls,
  is_rtcp: () => is_rtcp,
  is_rtp: () => is_rtp,
  is_stun: () => is_stun,
  parseUri: () => parseUri,
  parse_ipv4: () => parse_ipv4,
  parse_ipv6: () => parse_ipv6,
  r_bytes: () => r_bytes,
  r_u16: () => r_u16,
  r_u32: () => r_u32,
  r_u8: () => r_u8,
  saslprep: () => saslprep,
  stun_stream_frame_length: () => stun_stream_frame_length,
  to_buffer: () => to_buffer,
  validateStunMessage: () => validateStunMessage,
  validate_integrity: () => validate_integrity,
  validate_integrity_by_length: () => validate_integrity_by_length,
  validate_integrity_sha256: () => validate_integrity_sha256,
  w_bytes: () => w_bytes,
  w_u16: () => w_u16,
  w_u32: () => w_u32,
  w_u8: () => w_u8
});

// src/browser/crypto.js
var MD5_S = [
  7,
  12,
  17,
  22,
  7,
  12,
  17,
  22,
  7,
  12,
  17,
  22,
  7,
  12,
  17,
  22,
  5,
  9,
  14,
  20,
  5,
  9,
  14,
  20,
  5,
  9,
  14,
  20,
  5,
  9,
  14,
  20,
  4,
  11,
  16,
  23,
  4,
  11,
  16,
  23,
  4,
  11,
  16,
  23,
  4,
  11,
  16,
  23,
  6,
  10,
  15,
  21,
  6,
  10,
  15,
  21,
  6,
  10,
  15,
  21,
  6,
  10,
  15,
  21
];
var MD5_K = new Int32Array(64);
for (let i = 0; i < 64; i++) {
  MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296);
}
function md5(bytes) {
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array((bytes.length + 8 >> 6) + 1 << 6);
  padded.set(bytes);
  padded[bytes.length] = 128;
  new DataView(padded.buffer).setUint32(padded.length - 8, bitLen >>> 0, true);
  new DataView(padded.buffer).setUint32(padded.length - 4, Math.floor(bitLen / 4294967296), true);
  let a0 = 1732584193, b0 = 4023233417, c0 = 2562383102, d0 = 271733878;
  const M = new Int32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let j = 0; j < 16; j++) {
      M[j] = padded[off + j * 4] | padded[off + j * 4 + 1] << 8 | padded[off + j * 4 + 2] << 16 | padded[off + j * 4 + 3] << 24;
    }
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) {
        F = B & C | ~B & D;
        g = i;
      } else if (i < 32) {
        F = D & B | ~D & C;
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | ~D);
        g = 7 * i % 16;
      }
      F = F + A + MD5_K[i] + M[g] | 0;
      A = D;
      D = C;
      C = B;
      B = B + (F << MD5_S[i] | F >>> 32 - MD5_S[i]) | 0;
    }
    a0 = a0 + A | 0;
    b0 = b0 + B | 0;
    c0 = c0 + C | 0;
    d0 = d0 + D | 0;
  }
  const out = new Uint8Array(16);
  const v = new DataView(out.buffer);
  v.setUint32(0, a0, true);
  v.setUint32(4, b0, true);
  v.setUint32(8, c0, true);
  v.setUint32(12, d0, true);
  return out;
}
function sha1(bytes) {
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array((bytes.length + 8 >> 6) + 1 << 6);
  padded.set(bytes);
  padded[bytes.length] = 128;
  new DataView(padded.buffer).setUint32(padded.length - 4, bitLen >>> 0, false);
  new DataView(padded.buffer).setUint32(padded.length - 8, Math.floor(bitLen / 4294967296), false);
  let h0 = 1732584193, h1 = 4023233417, h2 = 2562383102, h3 = 271733878, h4 = 3285377520;
  const W = new Int32Array(80);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      W[i] = padded[off + i * 4] << 24 | padded[off + i * 4 + 1] << 16 | padded[off + i * 4 + 2] << 8 | padded[off + i * 4 + 3];
    }
    for (let i = 16; i < 80; i++) {
      W[i] = (W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16]) << 1 | (W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16]) >>> 31;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) {
        f = b & c | ~b & d;
        k = 1518500249;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 1859775393;
      } else if (i < 60) {
        f = b & c | b & d | c & d;
        k = 2400959708;
      } else {
        f = b ^ c ^ d;
        k = 3395469782;
      }
      const temp = (a << 5 | a >>> 27) + f + e + k + W[i] | 0;
      e = d;
      d = c;
      c = b << 30 | b >>> 2 | 0;
      b = a;
      a = temp;
    }
    h0 = h0 + a | 0;
    h1 = h1 + b | 0;
    h2 = h2 + c | 0;
    h3 = h3 + d | 0;
    h4 = h4 + e | 0;
  }
  const out = new Uint8Array(20);
  const v = new DataView(out.buffer);
  v.setUint32(0, h0, false);
  v.setUint32(4, h1, false);
  v.setUint32(8, h2, false);
  v.setUint32(12, h3, false);
  v.setUint32(16, h4, false);
  return out;
}
var SHA256_K = new Uint32Array([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
function sha256(bytes) {
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array((bytes.length + 8 >> 6) + 1 << 6);
  padded.set(bytes);
  padded[bytes.length] = 128;
  new DataView(padded.buffer).setUint32(padded.length - 4, bitLen >>> 0, false);
  new DataView(padded.buffer).setUint32(padded.length - 8, Math.floor(bitLen / 4294967296), false);
  let h0 = 1779033703, h1 = 3144134277, h2 = 1013904242, h3 = 2773480762, h4 = 1359893119, h5 = 2600822924, h6 = 528734635, h7 = 1541459225;
  const W = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      W[i] = padded[off + i * 4] << 24 | padded[off + i * 4 + 1] << 16 | padded[off + i * 4 + 2] << 8 | padded[off + i * 4 + 3];
    }
    for (let i = 16; i < 64; i++) {
      const s0 = (W[i - 15] >>> 7 | W[i - 15] << 25) ^ (W[i - 15] >>> 18 | W[i - 15] << 14) ^ W[i - 15] >>> 3;
      const s1 = (W[i - 2] >>> 17 | W[i - 2] << 15) ^ (W[i - 2] >>> 19 | W[i - 2] << 13) ^ W[i - 2] >>> 10;
      W[i] = W[i - 16] + s0 + W[i - 7] + s1 >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
      const ch = e & f ^ ~e & g;
      const t1 = h + S1 + ch + SHA256_K[i] + W[i] >>> 0;
      const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
      const maj = a & b ^ a & c ^ b & c;
      const t2 = S0 + maj >>> 0;
      h = g;
      g = f;
      f = e;
      e = d + t1 >>> 0;
      d = c;
      c = b;
      b = a;
      a = t1 + t2 >>> 0;
    }
    h0 = h0 + a >>> 0;
    h1 = h1 + b >>> 0;
    h2 = h2 + c >>> 0;
    h3 = h3 + d >>> 0;
    h4 = h4 + e >>> 0;
    h5 = h5 + f >>> 0;
    h6 = h6 + g >>> 0;
    h7 = h7 + h >>> 0;
  }
  const out = new Uint8Array(32);
  const v = new DataView(out.buffer);
  v.setUint32(0, h0, false);
  v.setUint32(4, h1, false);
  v.setUint32(8, h2, false);
  v.setUint32(12, h3, false);
  v.setUint32(16, h4, false);
  v.setUint32(20, h5, false);
  v.setUint32(24, h6, false);
  v.setUint32(28, h7, false);
  return out;
}
function hashBytes(algo, bytes) {
  switch (algo) {
    case "md5":
      return md5(bytes);
    case "sha1":
      return sha1(bytes);
    case "sha256":
      return sha256(bytes);
    default:
      throw new Error("browser crypto shim: unsupported hash " + algo);
  }
}
function hmac(algo, key, msg) {
  const blockSize = algo === "md5" || algo === "sha1" ? 64 : 64;
  const hashSize = algo === "md5" ? 16 : algo === "sha1" ? 20 : 32;
  let k = key;
  if (k.length > blockSize) k = hashBytes(algo, k);
  const ipad = new Uint8Array(blockSize);
  const opad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    const kb = i < k.length ? k[i] : 0;
    ipad[i] = kb ^ 54;
    opad[i] = kb ^ 92;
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
function createHash(algo) {
  let chunks = [];
  return {
    update(data) {
      chunks.push(typeof data === "string" ? new TextEncoder().encode(data) : data instanceof Uint8Array ? data : new Uint8Array(data));
      return this;
    },
    digest() {
      const all = concat(chunks);
      chunks = [];
      return hashBytes(algo, all);
    }
  };
}
function createHmac(algo, key) {
  let chunks = [];
  const keyBytes = typeof key === "string" ? new TextEncoder().encode(key) : key instanceof Uint8Array ? key : new Uint8Array(key);
  return {
    update(data) {
      chunks.push(typeof data === "string" ? new TextEncoder().encode(data) : data instanceof Uint8Array ? data : new Uint8Array(data));
      return this;
    },
    digest() {
      const all = concat(chunks);
      chunks = [];
      return hmac(algo, keyBytes, all);
    }
  };
}
function randomBytes(size) {
  const out = new Uint8Array(size);
  globalThis.crypto.getRandomValues(out);
  return out;
}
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
  for (const c of list) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}
var crypto = {
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual
};
var crypto_default = crypto;

// src/wire.js
var _te = new TextEncoder();
var _td = new TextDecoder();
var MAGIC_COOKIE = 554869826;
var MAGIC_COOKIE_BUF = new Uint8Array([33, 18, 164, 66]);
var HEADER_SIZE = 20;
var CLASS = {
  REQUEST: 0,
  INDICATION: 16,
  SUCCESS: 256,
  ERROR: 272
};
var ATTR = {
  MAPPED_ADDRESS: 1,
  USERNAME: 6,
  MESSAGE_INTEGRITY: 8,
  ERROR_CODE: 9,
  UNKNOWN_ATTRIBUTES: 10,
  REALM: 20,
  NONCE: 21,
  XOR_MAPPED_ADDRESS: 32,
  CHANNEL_NUMBER: 12,
  LIFETIME: 13,
  XOR_PEER_ADDRESS: 18,
  DATA: 19,
  XOR_RELAYED_ADDRESS: 22,
  EVEN_PORT: 24,
  REQUESTED_TRANSPORT: 25,
  DONT_FRAGMENT: 26,
  RESERVATION_TOKEN: 34,
  REQUESTED_ADDRESS_FAMILY: 23,
  // RFC 8489 (STUN-bis)
  MESSAGE_INTEGRITY_SHA256: 28,
  PASSWORD_ALGORITHM: 29,
  USERHASH: 30,
  PASSWORD_ALGORITHMS: 32770,
  // RFC 6062 (TCP relay)
  CONNECTION_ID: 42,
  // RFC 5780 (NAT detection)
  CHANGE_REQUEST: 3,
  PADDING: 38,
  RESPONSE_PORT: 39,
  RESPONSE_ORIGIN: 32811,
  OTHER_ADDRESS: 32812,
  // RFC 8656 (TURN-bis)
  ADDITIONAL_ADDRESS_FAMILY: 32768,
  ADDRESS_ERROR_CODE: 32769,
  ICMP: 32772,
  // RFC 5245 (ICE)
  PRIORITY: 36,
  USE_CANDIDATE: 37,
  ICE_CONTROLLED: 32809,
  ICE_CONTROLLING: 32810,
  // RFC 7635 (Third-party / OAuth)
  ACCESS_TOKEN: 27,
  THIRD_PARTY_AUTHORIZATION: 32814,
  // RFC 8489 (STUN-bis extras)
  ALTERNATE_DOMAIN: 32771,
  // RFC 5780 (NAT detection extras)
  CACHE_TIMEOUT: 32807,
  // RFC 7982 (retransmission counting)
  TRANSACTION_TRANSMIT_COUNTER: 32805,
  // RFC 6679 (ECN)
  ECN_CHECK: 32813,
  // RFC 8016 (Mobility)
  MOBILITY_TICKET: 32816,
  // Multi-tenant TURN (draft-ietf-tram-stun-origin)
  ORIGIN: 32815,
  // Meta (RFC pending)
  META_DTLS_IN_STUN: 49264,
  META_DTLS_IN_STUN_ACK: 49265,
  // Cisco
  CISCO_STUN_FLOWDATA: 49152,
  CISCO_WEBEX_FLOW_INFO: 49155,
  // Location-aware / Odin (Cisco-related)
  ENF_FLOW_DESCRIPTION: 49153,
  ENF_NETWORK_STATUS: 49154,
  // Citrix
  CITRIX_TRANSACTION_ID: 49238,
  // Google
  GOOG_NETWORK_INFO: 49239,
  GOOG_LAST_ICE_CHECK_RECEIVED: 49240,
  GOOG_MISC_INFO: 49241,
  GOOG_OBSOLETE_1: 49242,
  GOOG_CONNECTION_ID: 49243,
  GOOG_DELTA: 49244,
  GOOG_DELTA_ACK: 49245,
  GOOG_DELTA_SYNC_REQ: 49246,
  GOOG_MESSAGE_INTEGRITY_32: 49248,
  SOFTWARE: 32802,
  ALTERNATE_SERVER: 32803,
  FINGERPRINT: 32808
};
var METHOD = {
  BINDING: 1,
  ALLOCATE: 3,
  REFRESH: 4,
  SEND: 6,
  DATA: 7,
  CREATE_PERMISSION: 8,
  CHANNEL_BIND: 9,
  // RFC 6062 — TCP relay
  CONNECT: 10,
  CONNECTION_BIND: 11,
  CONNECTION_ATTEMPT: 12,
  // Google extension
  GOOG_PING: 128
};
var ERROR_CODE = {
  TRY_ALTERNATE: 300,
  BAD_REQUEST: 400,
  UNAUTHORIZED: 401,
  FORBIDDEN: 403,
  UNKNOWN_ATTRIBUTE: 420,
  ALLOCATION_MISMATCH: 437,
  STALE_NONCE: 438,
  ADDRESS_FAMILY_NOT_SUPPORTED: 440,
  WRONG_CREDENTIALS: 441,
  UNSUPPORTED_TRANSPORT: 442,
  PEER_ADDRESS_FAMILY_MISMATCH: 443,
  ALLOCATION_QUOTA: 486,
  SERVER_ERROR: 500,
  INSUFFICIENT_CAPACITY: 508,
  // RFC 6062
  CONNECTION_ALREADY_EXISTS: 446,
  CONNECTION_TIMEOUT_OR_FAILURE: 447,
  // RFC 5245 (ICE)
  ROLE_CONFLICT: 487,
  // RFC 8016 (Mobility)
  MOBILITY_FORBIDDEN: 405
};
var ERROR_REASON = {};
ERROR_REASON[300] = "Try Alternate";
ERROR_REASON[400] = "Bad Request";
ERROR_REASON[401] = "Unauthorized";
ERROR_REASON[403] = "Forbidden";
ERROR_REASON[420] = "Unknown Attribute";
ERROR_REASON[437] = "Allocation Mismatch";
ERROR_REASON[438] = "Stale Nonce";
ERROR_REASON[440] = "Address Family not Supported";
ERROR_REASON[441] = "Wrong Credentials";
ERROR_REASON[442] = "Unsupported Transport Protocol";
ERROR_REASON[486] = "Allocation Quota Reached";
ERROR_REASON[500] = "Server Error";
ERROR_REASON[508] = "Insufficient Capacity";
ERROR_REASON[443] = "Peer Address Family Mismatch";
ERROR_REASON[446] = "Connection Already Exists";
ERROR_REASON[447] = "Connection Timeout or Failure";
ERROR_REASON[487] = "Role Conflict";
ERROR_REASON[405] = "Mobility Forbidden";
var TRANSPORT = { UDP: 17, TCP: 6 };
var FAMILY = { IPV4: 1, IPV6: 2 };
var METHOD_NAME = {};
METHOD_NAME[1] = "binding";
METHOD_NAME[3] = "allocate";
METHOD_NAME[4] = "refresh";
METHOD_NAME[6] = "send";
METHOD_NAME[7] = "data";
METHOD_NAME[8] = "create_permission";
METHOD_NAME[9] = "channel_bind";
METHOD_NAME[10] = "connect";
METHOD_NAME[11] = "connection_bind";
METHOD_NAME[12] = "connection_attempt";
METHOD_NAME[128] = "goog_ping";
var CLASS_NAME = {};
CLASS_NAME[0] = "request";
CLASS_NAME[16] = "indication";
CLASS_NAME[256] = "success";
CLASS_NAME[272] = "error";
function w_u8(buf, off, v) {
  buf[off++] = v & 255;
  return off;
}
function w_u16(buf, off, v) {
  buf[off++] = v >>> 8 & 255;
  buf[off++] = v & 255;
  return off;
}
function w_u32(buf, off, v) {
  buf[off++] = v >>> 24 & 255;
  buf[off++] = v >>> 16 & 255;
  buf[off++] = v >>> 8 & 255;
  buf[off++] = v & 255;
  return off;
}
function w_bytes(buf, off, b) {
  buf.set(b, off);
  return off + b.length;
}
function r_u8(buf, off) {
  return [buf[off++] >>> 0, off];
}
function r_u16(buf, off) {
  return [(buf[off] << 8 | buf[off + 1]) >>> 0, off + 2];
}
function r_u32(buf, off) {
  return [(buf[off] << 24 | buf[off + 1] << 16 | buf[off + 2] << 8 | buf[off + 3]) >>> 0, off + 4];
}
function r_bytes(buf, off, n) {
  var slice = buf.slice(off, off + n);
  return [Buffer.isBuffer(slice) ? new Uint8Array(slice) : slice, off + n];
}
function parse_ipv4(str) {
  var parts = str.split(".");
  var out = new Uint8Array(4);
  for (var i = 0; i < 4; i++) out[i] = parseInt(parts[i], 10) & 255;
  return out;
}
function format_ipv4(buf) {
  return buf[0] + "." + buf[1] + "." + buf[2] + "." + buf[3];
}
function parse_ipv6(str) {
  var halves = str.split("::");
  var left = halves[0] ? halves[0].split(":") : [];
  var right = halves.length > 1 && halves[1] ? halves[1].split(":") : [];
  var missing = 8 - left.length - right.length;
  var groups = [];
  for (var i = 0; i < left.length; i++) groups.push(left[i]);
  for (var j = 0; j < missing; j++) groups.push("0");
  for (var k = 0; k < right.length; k++) groups.push(right[k]);
  var out = new Uint8Array(16);
  for (var g = 0; g < 8; g++) {
    var val = parseInt(groups[g] || "0", 16);
    out[g * 2] = val >>> 8 & 255;
    out[g * 2 + 1] = val & 255;
  }
  return out;
}
function format_ipv6(buf) {
  var groups = [];
  for (var i = 0; i < 16; i += 2) groups.push(buf[i] << 8 | buf[i + 1]);
  var best_start = -1, best_len = 0, cur_start = -1, cur_len = 0;
  for (var j = 0; j < 8; j++) {
    if (groups[j] === 0) {
      if (cur_start < 0) cur_start = j;
      cur_len++;
      if (cur_len > best_len) {
        best_start = cur_start;
        best_len = cur_len;
      }
    } else {
      cur_start = -1;
      cur_len = 0;
    }
  }
  if (best_len < 2) {
    return groups.map(function(g) {
      return g.toString(16);
    }).join(":");
  }
  var parts = [];
  for (var k = 0; k < 8; k++) {
    if (k === best_start) {
      parts.push("");
      if (k === 0) parts.push("");
      continue;
    }
    if (k > best_start && k < best_start + best_len) continue;
    parts.push(groups[k].toString(16));
  }
  if (best_start + best_len === 8) parts.push("");
  return parts.join(":");
}
function detect_family(ip) {
  return ip.indexOf(":") >= 0 ? FAMILY.IPV6 : FAMILY.IPV4;
}
function encode_type(method, cls) {
  var m = method & 4095;
  var c = cls & 272;
  var c0 = c >> 4 & 1;
  var c1 = c >> 8 & 1;
  return (m & 3968) << 2 | c1 << 8 | (m & 112) << 1 | c0 << 4 | m & 15;
}
function decode_type(type) {
  var c0 = type >> 4 & 1;
  var c1 = type >> 8 & 1;
  return { method: (type & 15872) >> 2 | (type & 224) >> 1 | type & 15, cls: c1 << 8 | c0 << 4 };
}
var attrs = {};
function encode_address(value, xor_port, xor_ip, xor_ip6_extra) {
  var family = value.family || detect_family(value.ip);
  var port = (value.port || 0) ^ xor_port;
  if (family === FAMILY.IPV4) {
    var ip = parse_ipv4(value.ip);
    if (xor_ip) {
      for (var i = 0; i < 4; i++) ip[i] ^= xor_ip[i];
    }
    var out = new Uint8Array(8);
    out[1] = FAMILY.IPV4;
    w_u16(out, 2, port);
    w_bytes(out, 4, ip);
    return out;
  }
  var ip6 = parse_ipv6(value.ip);
  if (xor_ip) {
    for (var j = 0; j < 4; j++) ip6[j] ^= xor_ip[j];
  }
  if (xor_ip6_extra) {
    for (var k = 0; k < 12; k++) ip6[4 + k] ^= xor_ip6_extra[k];
  }
  var out6 = new Uint8Array(20);
  out6[1] = FAMILY.IPV6;
  w_u16(out6, 2, port);
  w_bytes(out6, 4, ip6);
  return out6;
}
function decode_address(data, xor_port, xor_ip, xor_ip6_extra) {
  var off = 0;
  var reserved;
  [reserved, off] = r_u8(data, off);
  var family;
  [family, off] = r_u8(data, off);
  var port;
  [port, off] = r_u16(data, off);
  port ^= xor_port;
  if (family === FAMILY.IPV4) {
    var addr;
    [addr, off] = r_bytes(data, off, 4);
    if (xor_ip) {
      for (var i = 0; i < 4; i++) addr[i] ^= xor_ip[i];
    }
    return { family: FAMILY.IPV4, ip: format_ipv4(addr), port };
  }
  var addr6;
  [addr6, off] = r_bytes(data, off, 16);
  if (xor_ip) {
    for (var j = 0; j < 4; j++) addr6[j] ^= xor_ip[j];
  }
  if (xor_ip6_extra) {
    for (var k = 0; k < 12; k++) addr6[4 + k] ^= xor_ip6_extra[k];
  }
  return { family: FAMILY.IPV6, ip: format_ipv6(addr6), port };
}
attrs[ATTR.MAPPED_ADDRESS] = {
  encode: function(v) {
    return encode_address(v, 0, null, null);
  },
  decode: function(d) {
    return decode_address(d, 0, null, null);
  }
};
attrs[ATTR.XOR_MAPPED_ADDRESS] = {
  encode: function(v, tid) {
    return encode_address(v, 8466, MAGIC_COOKIE_BUF, tid);
  },
  decode: function(d, tid) {
    return decode_address(d, 8466, MAGIC_COOKIE_BUF, tid);
  }
};
attrs[ATTR.FINGERPRINT] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    w_u32(o, 0, v);
    return o;
  },
  decode: function(d) {
    return r_u32(d, 0)[0];
  }
};
attrs[ATTR.XOR_PEER_ADDRESS] = attrs[ATTR.XOR_MAPPED_ADDRESS];
attrs[ATTR.XOR_RELAYED_ADDRESS] = attrs[ATTR.XOR_MAPPED_ADDRESS];
attrs[ATTR.ALTERNATE_SERVER] = attrs[ATTR.MAPPED_ADDRESS];
function make_str_codec(max_bytes) {
  return {
    encode: function(v) {
      if (v == null) return new Uint8Array(0);
      var bytes = typeof v === "string" ? _te.encode(v) : v;
      if (max_bytes && bytes.length > max_bytes) bytes = bytes.slice(0, max_bytes);
      return bytes;
    },
    decode: function(d) {
      return _td.decode(d);
    }
  };
}
attrs[ATTR.USERNAME] = make_str_codec(513);
attrs[ATTR.REALM] = make_str_codec(763);
attrs[ATTR.NONCE] = make_str_codec(763);
attrs[ATTR.SOFTWARE] = make_str_codec(763);
attrs[ATTR.ERROR_CODE] = {
  encode: function(value) {
    var code = value.code || value;
    if (code < 300 || code > 699) code = 500;
    var reason = value.reason || ERROR_REASON[code] || "";
    var rb = _te.encode(reason);
    if (rb.length > 763) rb = rb.slice(0, 763);
    var out = new Uint8Array(4 + rb.length);
    w_u16(out, 0, 0);
    w_u8(out, 2, Math.floor(code / 100) & 7);
    w_u8(out, 3, code % 100);
    w_bytes(out, 4, rb);
    return out;
  },
  decode: function(data) {
    var cls;
    [cls] = r_u8(data, 2);
    var num;
    [num] = r_u8(data, 3);
    var code = (cls & 7) * 100 + num;
    var reason = data.length > 4 ? _td.decode(data.slice(4)) : "";
    return { code, reason };
  }
};
attrs[ATTR.UNKNOWN_ATTRIBUTES] = {
  encode: function(v) {
    var o = new Uint8Array(v.length * 2);
    for (var i = 0; i < v.length; i++) w_u16(o, i * 2, v[i]);
    return o;
  },
  decode: function(d) {
    var o = [], off = 0;
    while (off + 2 <= d.length) {
      var v;
      [v, off] = r_u16(d, off);
      o.push(v);
    }
    return o;
  }
};
attrs[ATTR.CHANNEL_NUMBER] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    w_u16(o, 0, v);
    return o;
  },
  decode: function(d) {
    return r_u16(d, 0)[0];
  }
};
attrs[ATTR.LIFETIME] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    w_u32(o, 0, v);
    return o;
  },
  decode: function(d) {
    return r_u32(d, 0)[0];
  }
};
attrs[ATTR.REQUESTED_TRANSPORT] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    o[0] = v;
    return o;
  },
  decode: function(d) {
    return d[0];
  }
};
attrs[ATTR.EVEN_PORT] = {
  encode: function(v) {
    var reserve = v === true || !!(v && v.reserve);
    return new Uint8Array([reserve ? 128 : 0]);
  },
  decode: function(d) {
    return { reserve: (d[0] & 128) !== 0 };
  }
};
attrs[ATTR.RESERVATION_TOKEN] = {
  encode: function(v) {
    var o = new Uint8Array(8);
    w_bytes(o, 0, v);
    return o;
  },
  decode: function(d) {
    return d.slice(0, 8);
  }
};
attrs[ATTR.DONT_FRAGMENT] = {
  encode: function() {
    return new Uint8Array(0);
  },
  decode: function() {
    return true;
  }
};
attrs[ATTR.REQUESTED_ADDRESS_FAMILY] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    o[0] = v;
    return o;
  },
  decode: function(d) {
    return d[0];
  }
};
attrs[ATTR.DATA] = {
  encode: function(v) {
    return v instanceof Uint8Array ? v : new Uint8Array(v);
  },
  decode: function(d) {
    return d.slice(0);
  }
  // explicit copy — caller may store this
};
attrs[ATTR.PRIORITY] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    w_u32(o, 0, v);
    return o;
  },
  decode: function(d) {
    return r_u32(d, 0)[0];
  }
};
attrs[ATTR.USE_CANDIDATE] = {
  encode: function() {
    return new Uint8Array(0);
  },
  decode: function() {
    return true;
  }
};
attrs[ATTR.ICE_CONTROLLED] = {
  encode: function(v) {
    if (v instanceof Uint8Array) return v;
    var o = new Uint8Array(8);
    if (typeof v === "bigint") {
      var dv = new DataView(o.buffer);
      dv.setBigUint64(0, v);
    } else if (Array.isArray(v)) {
      w_u32(o, 0, v[0]);
      w_u32(o, 4, v[1]);
    } else {
      w_u32(o, 0, 0);
      w_u32(o, 4, v >>> 0);
    }
    return o;
  },
  decode: function(d) {
    var raw = d.slice(0, 8);
    var dv = new DataView(raw.buffer, raw.byteOffset, 8);
    return { raw, value: dv.getBigUint64(0) };
  }
};
attrs[ATTR.ICE_CONTROLLING] = attrs[ATTR.ICE_CONTROLLED];
attrs[ATTR.ORIGIN] = make_str_codec(763);
attrs[ATTR.ICMP] = {
  encode: function(v) {
    var o = new Uint8Array(8);
    w_u8(o, 2, v.type || 0);
    w_u8(o, 3, v.code || 0);
    w_u32(o, 4, v.data || 0);
    return o;
  },
  decode: function(d) {
    return { type: d[2], code: d[3], data: r_u32(d, 4)[0] };
  }
};
attrs[ATTR.ACCESS_TOKEN] = {
  encode: function(v) {
    return v instanceof Uint8Array ? v : _te.encode(v);
  },
  decode: function(d) {
    return _td.decode(d);
  }
};
attrs[ATTR.THIRD_PARTY_AUTHORIZATION] = make_str_codec(763);
attrs[ATTR.ALTERNATE_DOMAIN] = make_str_codec(255);
attrs[ATTR.CACHE_TIMEOUT] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    w_u32(o, 0, v);
    return o;
  },
  decode: function(d) {
    return r_u32(d, 0)[0];
  }
};
attrs[ATTR.TRANSACTION_TRANSMIT_COUNTER] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    w_u16(o, 0, v.req || v[0] || 0);
    w_u16(o, 2, v.resp || v[1] || 0);
    return o;
  },
  decode: function(d) {
    return { req: r_u16(d, 0)[0], resp: r_u16(d, 2)[0] };
  }
};
attrs[ATTR.ECN_CHECK] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    var flags = 0;
    if (v.valid) flags |= 128;
    if (v.val) flags |= 64;
    w_u8(o, 0, flags);
    return o;
  },
  decode: function(d) {
    return { valid: !!(d[0] & 128), val: !!(d[0] & 64) };
  }
};
attrs[ATTR.MOBILITY_TICKET] = {
  encode: function(v) {
    return v instanceof Uint8Array ? v : new Uint8Array(v);
  },
  decode: function(d) {
    return d.slice(0);
  }
};
attrs[ATTR.USERHASH] = {
  encode: function(v) {
    return v instanceof Uint8Array ? v : new Uint8Array(v);
  },
  decode: function(d) {
    return d.slice(0);
  }
};
var _opaque_codec = {
  encode: function(v) {
    return v instanceof Uint8Array ? v : new Uint8Array(v);
  },
  decode: function(d) {
    return d.slice(0);
  }
};
attrs[ATTR.META_DTLS_IN_STUN] = _opaque_codec;
attrs[ATTR.META_DTLS_IN_STUN_ACK] = _opaque_codec;
attrs[ATTR.CISCO_STUN_FLOWDATA] = _opaque_codec;
attrs[ATTR.CISCO_WEBEX_FLOW_INFO] = _opaque_codec;
attrs[ATTR.ENF_FLOW_DESCRIPTION] = _opaque_codec;
attrs[ATTR.ENF_NETWORK_STATUS] = _opaque_codec;
attrs[ATTR.CITRIX_TRANSACTION_ID] = _opaque_codec;
attrs[ATTR.GOOG_NETWORK_INFO] = _opaque_codec;
attrs[ATTR.GOOG_LAST_ICE_CHECK_RECEIVED] = _opaque_codec;
attrs[ATTR.GOOG_MISC_INFO] = _opaque_codec;
attrs[ATTR.GOOG_OBSOLETE_1] = _opaque_codec;
attrs[ATTR.GOOG_CONNECTION_ID] = _opaque_codec;
attrs[ATTR.GOOG_DELTA] = _opaque_codec;
attrs[ATTR.GOOG_DELTA_ACK] = _opaque_codec;
attrs[ATTR.GOOG_DELTA_SYNC_REQ] = _opaque_codec;
attrs[ATTR.GOOG_MESSAGE_INTEGRITY_32] = {
  encode: function(v) {
    return v instanceof Uint8Array ? v : new Uint8Array(v);
  },
  decode: function(d) {
    return d.slice(0, 4);
  }
};
attrs[ATTR.MESSAGE_INTEGRITY] = {
  encode: function(v) {
    return v instanceof Uint8Array ? v : new Uint8Array(v);
  },
  decode: function(d) {
    return d.slice(0);
  }
};
attrs[ATTR.MESSAGE_INTEGRITY_SHA256] = {
  encode: function(v) {
    return v instanceof Uint8Array ? v : new Uint8Array(v);
  },
  decode: function(d) {
    return d.slice(0);
  }
};
attrs[ATTR.CONNECTION_ID] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    w_u32(o, 0, v);
    return o;
  },
  decode: function(d) {
    return r_u32(d, 0)[0];
  }
};
attrs[ATTR.CHANGE_REQUEST] = {
  encode: function(v) {
    var flags = 0;
    if (v.changeIp) flags |= 4;
    if (v.changePort) flags |= 2;
    var o = new Uint8Array(4);
    w_u32(o, 0, flags);
    return o;
  },
  decode: function(d) {
    var flags = r_u32(d, 0)[0];
    return { changeIp: !!(flags & 4), changePort: !!(flags & 2) };
  }
};
attrs[ATTR.RESPONSE_ORIGIN] = attrs[ATTR.MAPPED_ADDRESS];
attrs[ATTR.OTHER_ADDRESS] = attrs[ATTR.MAPPED_ADDRESS];
attrs[ATTR.PADDING] = {
  encode: function(v) {
    if (typeof v === "number") return new Uint8Array(v);
    return v instanceof Uint8Array ? v : new Uint8Array(v);
  },
  decode: function(d) {
    return d.slice(0);
  }
};
attrs[ATTR.RESPONSE_PORT] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    w_u16(o, 0, v);
    return o;
  },
  decode: function(d) {
    return r_u16(d, 0)[0];
  }
};
attrs[ATTR.ADDITIONAL_ADDRESS_FAMILY] = attrs[ATTR.REQUESTED_ADDRESS_FAMILY];
attrs[ATTR.ADDRESS_ERROR_CODE] = {
  encode: function(v) {
    var rb = v.reason ? _te.encode(v.reason) : new Uint8Array(0);
    if (rb.length > 763) rb = rb.slice(0, 763);
    var out = new Uint8Array(4 + rb.length);
    w_u8(out, 0, v.family || 0);
    w_u8(out, 2, Math.floor(v.code / 100) & 7);
    w_u8(out, 3, v.code % 100);
    if (rb.length) w_bytes(out, 4, rb);
    return out;
  },
  decode: function(d) {
    var family = d[0];
    var code = (d[2] & 7) * 100 + d[3];
    var reason = d.length > 4 ? _td.decode(d.slice(4)) : "";
    return { family, code, reason };
  }
};
attrs[ATTR.PASSWORD_ALGORITHM] = {
  encode: function(v) {
    var params = v.params || new Uint8Array(0);
    var o = new Uint8Array(4 + params.length);
    w_u16(o, 0, v.algorithm);
    w_u16(o, 2, params.length);
    if (params.length) w_bytes(o, 4, params);
    return o;
  },
  decode: function(d) {
    var alg = r_u16(d, 0)[0];
    var len = r_u16(d, 2)[0];
    var params = len > 0 ? d.slice(4, 4 + len) : new Uint8Array(0);
    return { algorithm: alg, params };
  }
};
attrs[ATTR.PASSWORD_ALGORITHMS] = {
  encode: function(v) {
    var parts = [];
    for (var i = 0; i < v.length; i++) parts.push(attrs[ATTR.PASSWORD_ALGORITHM].encode(v[i]));
    var total = 0;
    for (var j = 0; j < parts.length; j++) total += parts[j].length;
    var o = new Uint8Array(total);
    var off = 0;
    for (var k = 0; k < parts.length; k++) {
      o.set(parts[k], off);
      off += parts[k].length;
    }
    return o;
  },
  decode: function(d) {
    var out = [];
    var off = 0;
    while (off + 4 <= d.length) {
      var alg = r_u16(d, off)[0];
      var len = r_u16(d, off + 2)[0];
      var params = len > 0 ? d.slice(off + 4, off + 4 + len) : new Uint8Array(0);
      out.push({ algorithm: alg, params });
      off += 4 + len + (4 - len % 4) % 4;
    }
    return out;
  }
};
function saslprep(str) {
  if (typeof str !== "string") return str;
  var out = "";
  for (var i = 0; i < str.length; i++) {
    var c = str.codePointAt(i);
    if (c > 65535) {
      out += String.fromCodePoint(c);
      i++;
      continue;
    }
    if (c === 160 || c === 5760 || c === 8239 || c === 8287 || c === 12288) {
      out += " ";
      continue;
    }
    if (c >= 8192 && c <= 8202) {
      out += " ";
      continue;
    }
    if (c === 173 || c === 847 || c === 6150 || c === 8288 || c === 65279) continue;
    if (c >= 6155 && c <= 6157) continue;
    if (c >= 8203 && c <= 8205) continue;
    if (c >= 65024 && c <= 65039) continue;
    out += str[i];
  }
  return out.normalize("NFKC");
}
function compute_long_term_key(username, realm, password) {
  return crypto_default.createHash("md5").update(
    saslprep(username) + ":" + saslprep(realm) + ":" + saslprep(password)
  ).digest();
}
function compute_long_term_key_sha256(username, realm, password) {
  return crypto_default.createHash("sha256").update(
    saslprep(username) + ":" + saslprep(realm) + ":" + saslprep(password)
  ).digest();
}
function compute_short_term_key(password) {
  return Buffer.from(saslprep(password), "utf8");
}
function compute_userhash(username, realm) {
  return new Uint8Array(crypto_default.createHash("sha256").update(
    saslprep(username) + ":" + saslprep(realm)
  ).digest());
}
function compute_integrity(msg_buf, key) {
  return compute_integrity_hmac("sha1", 20, msg_buf, key, 20);
}
function compute_integrity_sha256(msg_buf, key, truncate_len) {
  return compute_integrity_hmac("sha256", 32, msg_buf, key, truncate_len || 32);
}
function compute_integrity_hmac(algo, digest_len, msg_buf, key, truncate_len) {
  var b2 = msg_buf[2], b3 = msg_buf[3];
  var hmac_len = truncate_len || digest_len;
  var attr_total_bytes = algo === "sha1" ? 24 : 4 + hmac_len;
  var new_len = msg_buf.length - HEADER_SIZE + attr_total_bytes;
  msg_buf[2] = new_len >>> 8 & 255;
  msg_buf[3] = new_len & 255;
  var full_hmac = new Uint8Array(crypto_default.createHmac(algo, key).update(msg_buf).digest());
  msg_buf[2] = b2;
  msg_buf[3] = b3;
  return hmac_len < digest_len ? full_hmac.slice(0, hmac_len) : full_hmac;
}
function compute_integrity_sha384(msg_buf, key) {
  return compute_integrity_hmac("sha384", 48, msg_buf, key, 48);
}
function compute_integrity_sha512(msg_buf, key) {
  return compute_integrity_hmac("sha512", 64, msg_buf, key, 64);
}
function validate_integrity_by_length(raw_buf, integrity_offset, key) {
  var attr_len_off = integrity_offset + 2;
  var hmac_len = raw_buf[attr_len_off] << 8 | raw_buf[attr_len_off + 1];
  var before_raw = raw_buf.slice(0, integrity_offset);
  var before = Buffer.isBuffer(before_raw) ? new Uint8Array(before_raw) : before_raw;
  var expected;
  if (hmac_len === 20) expected = compute_integrity(before, key);
  else if (hmac_len <= 32) expected = compute_integrity_sha256(before, key, hmac_len);
  else if (hmac_len === 48) expected = compute_integrity_sha384(before, key);
  else if (hmac_len === 64) expected = compute_integrity_sha512(before, key);
  else return false;
  var actual = raw_buf.slice(integrity_offset + 4, integrity_offset + 4 + hmac_len);
  if (expected.length !== actual.length) return false;
  return crypto_default.timingSafeEqual(Buffer.from(expected), Buffer.from(actual));
}
function validate_integrity_sha256(raw_buf, integrity_offset, key) {
  return validate_integrity_by_length(raw_buf, integrity_offset, key);
}
function validate_integrity(raw_buf, integrity_offset, key) {
  var before_raw = raw_buf.slice(0, integrity_offset);
  var before = Buffer.isBuffer(before_raw) ? new Uint8Array(before_raw) : before_raw;
  var expected = compute_integrity(before, key);
  var actual = raw_buf.slice(integrity_offset + 4, integrity_offset + 4 + 20);
  if (expected.length !== actual.length) return false;
  return crypto_default.timingSafeEqual(Buffer.from(expected), Buffer.from(actual));
}
var crc32_table = new Uint32Array(256);
(function() {
  for (var i = 0; i < 256; i++) {
    var c = i;
    for (var j = 0; j < 8; j++) c = c & 1 ? 3988292384 ^ c >>> 1 : c >>> 1;
    crc32_table[i] = c;
  }
})();
function crc32(buf) {
  var c = 4294967295;
  for (var i = 0; i < buf.length; i++) c = crc32_table[(c ^ buf[i]) & 255] ^ c >>> 8;
  return (c ^ 4294967295) >>> 0;
}
var FINGERPRINT_XOR = 1398035790;
function compute_fingerprint(msg_buf) {
  var b2 = msg_buf[2], b3 = msg_buf[3];
  var new_len = msg_buf.length - HEADER_SIZE + 8;
  msg_buf[2] = new_len >>> 8 & 255;
  msg_buf[3] = new_len & 255;
  var fp = (crc32(msg_buf) ^ FINGERPRINT_XOR) >>> 0;
  msg_buf[2] = b2;
  msg_buf[3] = b3;
  return fp;
}
function add_integrity(msg_buf, key) {
  var hmac2 = compute_integrity(msg_buf, key);
  var out = new Uint8Array(msg_buf.length + 24);
  out.set(msg_buf, 0);
  var off = msg_buf.length;
  off = w_u16(out, off, ATTR.MESSAGE_INTEGRITY);
  off = w_u16(out, off, 20);
  w_bytes(out, off, hmac2);
  var new_len = out.length - HEADER_SIZE;
  out[2] = new_len >>> 8 & 255;
  out[3] = new_len & 255;
  return out;
}
function add_fingerprint(msg_buf) {
  var fp = compute_fingerprint(msg_buf);
  var out = new Uint8Array(msg_buf.length + 8);
  out.set(msg_buf, 0);
  var off = msg_buf.length;
  off = w_u16(out, off, ATTR.FINGERPRINT);
  off = w_u16(out, off, 4);
  w_u32(out, off, fp);
  var new_len = out.length - HEADER_SIZE;
  out[2] = new_len >>> 8 & 255;
  out[3] = new_len & 255;
  return out;
}
function is_dtls(buf) {
  return buf.length >= 1 && buf[0] >= 20 && buf[0] <= 63;
}
function is_rtp(buf) {
  return buf.length >= 2 && buf[0] >= 128 && buf[0] <= 191;
}
function is_rtcp(buf) {
  return buf.length >= 2 && buf[0] >= 128 && buf[0] <= 191 && buf[1] >= 192 && buf[1] <= 223;
}
function demux(buf) {
  if (buf.length < 1) return "unknown";
  var b0 = buf[0];
  if (b0 <= 3) return "stun";
  if (b0 >= 20 && b0 <= 63) return "dtls";
  if (b0 >= 64 && b0 <= 79) return "channel";
  if (b0 >= 128 && b0 <= 191) {
    return buf.length >= 2 && buf[1] >= 192 && buf[1] <= 223 ? "rtcp" : "rtp";
  }
  return "unknown";
}
function generateTransactionId() {
  return new Uint8Array(crypto_default.randomBytes(12));
}
function validateStunMessage(buf, password) {
  var msg = decode_message(buf);
  if (!msg) return null;
  if (msg.fingerprint_offset !== null) {
    var fp_val = msg.getAttribute(ATTR.FINGERPRINT);
    var expected_fp = compute_fingerprint(buf.slice(0, msg.fingerprint_offset));
    if (fp_val !== expected_fp) return null;
  }
  if (msg.integrity_offset !== null && password) {
    var key = compute_short_term_key(password);
    if (!validate_integrity(buf, msg.integrity_offset, key)) return null;
  }
  return msg;
}
function encode_channel_data(channel_number, data) {
  var out = new Uint8Array(4 + data.length);
  w_u16(out, 0, channel_number);
  w_u16(out, 2, data.length);
  w_bytes(out, 4, data);
  return out;
}
function decode_channel_data(buf) {
  var channel = (buf[0] << 8 | buf[1]) >>> 0;
  var len = (buf[2] << 8 | buf[3]) >>> 0;
  return { channel, data: buf.subarray(4, 4 + len) };
}
function is_stun(buf) {
  return buf.length >= 4 && (buf[0] & 192) === 0;
}
function is_channel_data(buf) {
  return buf.length >= 4 && buf[0] >= 64 && buf[0] <= 79;
}
function to_buffer(u) {
  if (Buffer.isBuffer(u)) return u;
  return Buffer.from(u.buffer, u.byteOffset, u.byteLength);
}
function stun_stream_frame_length(buf, off, avail) {
  if (avail < 4) return 0;
  var first = buf[off];
  if ((first & 192) === 0) {
    return 20 + ((buf[off + 2] << 8 | buf[off + 3]) >>> 0);
  }
  if (first >= 64 && first <= 79) {
    var n = 4 + ((buf[off + 2] << 8 | buf[off + 3]) >>> 0);
    if (n % 4 !== 0) n += 4 - n % 4;
    return n;
  }
  return -1;
}
function encode_message(options) {
  var method = options.method || METHOD.BINDING;
  var cls = options.cls || CLASS.REQUEST;
  var tid = options.transactionId || new Uint8Array(crypto_default.randomBytes(12));
  var key = options.key || null;
  var do_fingerprint = options.fingerprint !== false;
  var integrity_algo = options.integrity || "sha1";
  var attribute_list = options.attributes || [];
  var encoded_attrs = [];
  var attrs_len = 0;
  for (var i = 0; i < attribute_list.length; i++) {
    var a = attribute_list[i];
    var type = a.type;
    var vb;
    if (a.raw) {
      vb = a.raw;
    } else if (attrs[type] && attrs[type].encode) {
      vb = type === ATTR.XOR_MAPPED_ADDRESS || type === ATTR.XOR_PEER_ADDRESS || type === ATTR.XOR_RELAYED_ADDRESS ? attrs[type].encode(a.value, tid) : attrs[type].encode(a.value);
    } else {
      vb = a.value instanceof Uint8Array ? a.value : new Uint8Array(0);
    }
    var padded = vb.length + (4 - vb.length % 4) % 4;
    attrs_len += 4 + padded;
    encoded_attrs.push({ type, value: vb, padded });
  }
  var hmac_sizes = { sha1: 20, sha256: 32, sha384: 48, sha512: 64 };
  var hmac_len = hmac_sizes[integrity_algo] || 20;
  var integrity_size = key ? 4 + hmac_len : 0;
  var total = HEADER_SIZE + attrs_len + integrity_size + (do_fingerprint ? 8 : 0);
  var buf = new Uint8Array(total);
  var off = 0;
  off = w_u16(buf, off, encode_type(method, cls));
  off = w_u16(buf, off, attrs_len);
  off = w_u32(buf, off, MAGIC_COOKIE);
  off = w_bytes(buf, off, tid);
  for (var j = 0; j < encoded_attrs.length; j++) {
    var ea = encoded_attrs[j];
    off = w_u16(buf, off, ea.type);
    off = w_u16(buf, off, ea.value.length);
    off = w_bytes(buf, off, ea.value);
    off += ea.padded - ea.value.length;
  }
  if (key) {
    var i_attr = integrity_algo === "sha1" ? ATTR.MESSAGE_INTEGRITY : ATTR.MESSAGE_INTEGRITY_SHA256;
    var i_hmac;
    if (integrity_algo === "sha384") i_hmac = compute_integrity_sha384(buf.subarray(0, off), key);
    else if (integrity_algo === "sha512") i_hmac = compute_integrity_sha512(buf.subarray(0, off), key);
    else if (integrity_algo === "sha256") i_hmac = compute_integrity_sha256(buf.subarray(0, off), key, 32);
    else i_hmac = compute_integrity(buf.subarray(0, off), key);
    off = w_u16(buf, off, i_attr);
    off = w_u16(buf, off, i_hmac.length);
    off = w_bytes(buf, off, i_hmac);
    buf[2] = off - HEADER_SIZE >>> 8 & 255;
    buf[3] = off - HEADER_SIZE & 255;
  }
  if (do_fingerprint) {
    var fp = compute_fingerprint(buf.subarray(0, off));
    off = w_u16(buf, off, ATTR.FINGERPRINT);
    off = w_u16(buf, off, 4);
    off = w_u32(buf, off, fp);
    buf[2] = off - HEADER_SIZE >>> 8 & 255;
    buf[3] = off - HEADER_SIZE & 255;
  }
  return { buf, transactionId: tid };
}
function _getAttribute(type) {
  return this.attr[type] !== void 0 ? this.attr[type] : null;
}
function decode_message(buf) {
  if (buf.length < HEADER_SIZE) return null;
  var off = 0;
  var raw_type;
  [raw_type, off] = r_u16(buf, off);
  if ((raw_type & 49152) !== 0) return null;
  var dt = decode_type(raw_type);
  var msg_len;
  [msg_len, off] = r_u16(buf, off);
  var cookie;
  [cookie, off] = r_u32(buf, off);
  if (cookie !== MAGIC_COOKIE) return null;
  var tid;
  [tid, off] = r_bytes(buf, off, 12);
  if (HEADER_SIZE + msg_len > buf.length) return null;
  if (msg_len % 4 !== 0) return null;
  var attributes = [];
  var attribute_map = {};
  var integrity_offset = null;
  var integrity_sha256_offset = null;
  var fingerprint_offset = null;
  var end = HEADER_SIZE + msg_len;
  while (off + 4 <= end) {
    var at;
    [at, off] = r_u16(buf, off);
    var al;
    [al, off] = r_u16(buf, off);
    if (off + al > end) break;
    var ar;
    [ar] = r_bytes(buf, off, al);
    if (at === ATTR.MESSAGE_INTEGRITY) integrity_offset = off - 4;
    if (at === ATTR.MESSAGE_INTEGRITY_SHA256) integrity_sha256_offset = off - 4;
    if (at === ATTR.FINGERPRINT) fingerprint_offset = off - 4;
    var dv = ar;
    if (attrs[at] && attrs[at].decode) {
      dv = at === ATTR.XOR_MAPPED_ADDRESS || at === ATTR.XOR_PEER_ADDRESS || at === ATTR.XOR_RELAYED_ADDRESS ? attrs[at].decode(ar, tid) : attrs[at].decode(ar);
    }
    attributes.push({ type: at, value: dv, raw: ar });
    attribute_map[at] = dv;
    off += al + (4 - al % 4) % 4;
  }
  return {
    method: dt.method,
    cls: dt.cls,
    methodName: METHOD_NAME[dt.method] || null,
    className: CLASS_NAME[dt.cls] || null,
    transactionId: tid,
    length: msg_len,
    attributes,
    attr: attribute_map,
    raw: buf,
    integrity_offset,
    integrity_sha256_offset,
    fingerprint_offset,
    getAttribute: _getAttribute
  };
}
function parseUri(uri) {
  var m = uri.match(/^(stuns?|turns?|wss?):(?:\/\/)?\[([^\]]+)\](?::(\d+))?(?:[/?](.*))?$/i);
  if (!m) m = uri.match(/^(stuns?|turns?|wss?):(?:\/\/)?([^/?:]+)(?::(\d+))?(?:[/?](.*))?$/i);
  if (!m) return null;
  var scheme = m[1].toLowerCase();
  var host = m[2].toLowerCase();
  var port = m[3] ? parseInt(m[3], 10) : null;
  var params = {};
  if (m[4]) {
    m[4].split("&").forEach(function(p) {
      var kv = p.split("=");
      params[kv[0].toLowerCase()] = (kv[1] || "").toLowerCase();
    });
  }
  var isWs = scheme === "ws" || scheme === "wss";
  var secure = scheme === "stuns" || scheme === "turns" || scheme === "wss";
  var isTurn = scheme === "turn" || scheme === "turns" || isWs;
  var transport;
  if (isWs) {
    transport = scheme;
  } else if (params.transport === "dtls") {
    transport = "dtls";
  } else if (secure && params.transport === "udp") {
    transport = "dtls";
  } else {
    transport = params.transport || (secure ? "tls" : "udp");
  }
  if (!port) {
    port = secure ? 5349 : 3478;
  }
  return {
    scheme,
    host,
    port,
    transport,
    secure,
    isTurn,
    isWs,
    params
  };
}

// src/browser/builtins.js
function thrower(name) {
  return function() {
    throw new Error("browser build: " + name + " is not available in the browser (Node-only transport)");
  };
}
var dgram = { createSocket: thrower("dgram.createSocket") };
var net = { connect: thrower("net.connect"), createServer: thrower("net.createServer") };
var tls = { connect: thrower("tls.connect"), createServer: thrower("tls.createServer") };
var os = { networkInterfaces: thrower("os.networkInterfaces") };
var dns = {
  resolveSrv: thrower("dns.resolveSrv"),
  lookup: thrower("dns.lookup")
};
var fs = { readFileSync: thrower("fs.readFileSync") };
var EventEmitter = class {
  constructor() {
    this._events = /* @__PURE__ */ new Map();
  }
  on(name, fn) {
    const list = this._events.get(name) || [];
    list.push(fn);
    this._events.set(name, list);
    return this;
  }
  once(name, fn) {
    const wrapper = (...args) => {
      this.off(name, wrapper);
      fn.apply(this, args);
    };
    wrapper._original = fn;
    this.on(name, wrapper);
    return this;
  }
  off(name, fn) {
    const list = this._events.get(name);
    if (!list) return this;
    const idx = list.findIndex((f) => f === fn || f._original === fn);
    if (idx >= 0) list.splice(idx, 1);
    if (list.length === 0) this._events.delete(name);
    return this;
  }
  removeListener(name, fn) {
    return this.off(name, fn);
  }
  emit(name, ...args) {
    const list = this._events.get(name);
    if (!list || list.length === 0) return false;
    for (const fn of list.slice()) fn.apply(this, args);
    return true;
  }
  listenerCount(name) {
    const list = this._events.get(name);
    return list ? list.length : 0;
  }
};
var builtins_default = { dgram, net, tls, os, dns, fs, EventEmitter };

// src/session.js
function Session(options) {
  if (!(this instanceof Session)) return new Session(options);
  options = options || {};
  var ev = new EventEmitter();
  var context = {
    state: "new",
    // new | ready | closed
    isServer: !!options.isServer,
    software: options.software || null,
    // auth
    authMech: options.authMech || "none",
    // 'none' | 'short-term' | 'long-term' | 'oauth'
    realm: options.realm || null,
    nonce: options.nonce || null,
    nonceExpiry: options.nonceExpiry || 6e5,
    nonceCreatedAt: null,
    thirdPartyAuthUrl: options.thirdPartyAuthUrl || null,
    // RFC 8489 §7: FINGERPRINT SHOULD NOT be used over TLS/DTLS
    useFingerprint: options.useFingerprint !== false,
    // default true, set false for TLS
    // REST API credentials (shared secret mode)
    secret: options.secret || null,
    restCredentialExpiry: options.restCredentialExpiry || 86400,
    // 24h default
    // static credentials (server)
    credentials: options.credentials || {},
    // client credentials
    username: options.username || null,
    password: options.password || null,
    // client retransmission (RFC 5389 §7.2.1) — set rto for UDP, null for TCP/TLS
    rto: options.rto || null,
    // RFC 8489 — client chosen password algorithm (0x0001=MD5, 0x0002=SHA256)
    passwordAlgorithm: options.passwordAlgorithm || null,
    // source address of the remote side (set by transport layer)
    source: options.source || null,
    // { ip, port, family }
    // { ip, port } — server listening address / RFC 5780 primary address
    localAddress: options.localAddress || null,
    // server-side relay config
    relayIp: options.relayIp || null,
    externalIp: options.externalIp || null,
    portRange: options.portRange || [49152, 65535],
    maxAllocateLifetime: options.maxAllocateLifetime || 3600,
    defaultAllocateLifetime: options.defaultAllocateLifetime || 600,
    // NAT detection (RFC 5780) — secondary IP/port for CHANGE-REQUEST
    secondaryAddress: options.secondaryAddress || null,
    // { ip, port } — alternate IP/port
    // Security — peer address blocking (coturn CVE-2020-26262)
    allowLoopback: !!options.allowLoopback,
    // default false
    allowMulticast: !!options.allowMulticast,
    // default false
    secureStun: !!options.secureStun,
    // require auth for BINDING
    checkOriginConsistency: !!options.checkOriginConsistency,
    _sessionOrigin: null,
    // Bandwidth tracking (built-in counters)
    bytesIn: 0,
    bytesOut: 0,
    // allocation state (one per session / 5-tuple)
    allocation: null,
    // TCP relay connections (RFC 6062)
    tcpConnections: {},
    nextConnectionId: 1,
    lastTransactionId: null,
    lastResponse: null
  };
  function check_hook(name, info) {
    if (ev.listenerCount(name) === 0) return true;
    var allowed = true;
    ev.emit(name, info, function(result) {
      allowed = !!result;
    });
    return allowed;
  }
  var _nonceKey = crypto_default.randomBytes(16);
  function _nonce_scope() {
    return context.source ? context.source.ip + ":" + context.source.port : "";
  }
  function generate_nonce() {
    var timestamp = Math.floor(Date.now() / 1e3).toString(16);
    var mac = crypto_default.createHmac("sha1", _nonceKey).update(timestamp + _nonce_scope()).digest("hex").slice(0, 16);
    context.nonce = timestamp + ":" + mac;
    context.nonceCreatedAt = Date.now();
    return context.nonce;
  }
  function is_nonce_stale() {
    if (context.nonceCreatedAt === null) return true;
    return Date.now() - context.nonceCreatedAt > context.nonceExpiry;
  }
  function validate_nonce(nonce) {
    if (!nonce || nonce.indexOf(":") < 0) return false;
    var parts = nonce.split(":");
    var timestamp = parts[0];
    var mac = parts[1];
    var expected_mac = crypto_default.createHmac("sha1", _nonceKey).update(timestamp + _nonce_scope()).digest("hex").slice(0, 16);
    if (mac !== expected_mac) return false;
    var nonce_time = parseInt(timestamp, 16) * 1e3;
    return Date.now() - nonce_time <= context.nonceExpiry;
  }
  function make_auth_cb(onResult) {
    var settled = false;
    return function(a, b) {
      if (settled) return;
      settled = true;
      var result;
      if (arguments.length >= 2) {
        result = a ? null : b;
      } else {
        result = a instanceof Error ? null : a;
      }
      onResult(result == null ? null : result);
    };
  }
  function get_key_for_user(username, cb) {
    if (context.credentials && context.credentials[username] != null) {
      return cb(compute_long_term_key(username, context.realm, context.credentials[username]));
    }
    if (context.secret) {
      var parts = username.split(":");
      if (parts.length >= 2) {
        var timestamp = parseInt(parts[0], 10);
        if (timestamp > 0 && timestamp < Math.floor(Date.now() / 1e3)) {
          return cb(null);
        }
      }
      var password = crypto_default.createHmac("sha1", context.secret).update(username).digest("base64");
      return cb(compute_long_term_key(username, context.realm, password));
    }
    if (ev.listenerCount("authenticate") > 0) {
      ev.emit("authenticate", username, context.realm, make_auth_cb(function(result) {
        if (result == null) return cb(null);
        if (typeof result === "string") return cb(compute_long_term_key(username, context.realm, result));
        cb(result);
      }));
      return;
    }
    cb(null);
  }
  function send_challenge(msg) {
    if (!context.realm) {
      ev.emit("error", new Error(
        "long-term auth requires a realm \u2014 cannot send the 401 challenge. Set auth.realm (or provide it via realmCallback / set_context)."
      ));
      send_error(msg, 500, null, null);
      return;
    }
    if (context.nonce === null || is_nonce_stale()) generate_nonce();
    var attrs2 = [
      { type: ATTR.ERROR_CODE, value: { code: 401 } },
      { type: ATTR.REALM, value: context.realm },
      { type: ATTR.NONCE, value: context.nonce },
      // RFC 8489 §9.1 — advertise supported password algorithms
      { type: ATTR.PASSWORD_ALGORITHMS, value: [
        { algorithm: 2, params: new Uint8Array(0) },
        // SHA256 preferred
        { algorithm: 1, params: new Uint8Array(0) }
        // MD5 fallback
      ] }
    ];
    send_error(msg, 401, attrs2, null);
  }
  function send_stale_nonce(msg) {
    generate_nonce();
    send_error(msg, 438, [
      { type: ATTR.ERROR_CODE, value: { code: 438 } },
      { type: ATTR.REALM, value: context.realm },
      { type: ATTR.NONCE, value: context.nonce },
      { type: ATTR.PASSWORD_ALGORITHMS, value: [
        { algorithm: 2, params: new Uint8Array(0) },
        { algorithm: 1, params: new Uint8Array(0) }
      ] }
    ], null);
  }
  function send_message(method, cls, tid, attributes, key) {
    var final_attrs = attributes;
    if (context.software && cls !== CLASS.INDICATION) {
      final_attrs = attributes.concat([{ type: ATTR.SOFTWARE, value: context.software }]);
    }
    var result = encode_message({
      method,
      cls,
      transactionId: tid,
      attributes: final_attrs,
      key: key || null,
      fingerprint: context.useFingerprint !== false
    });
    var buf = result.buf;
    context.lastTransactionId = tid;
    context.lastResponse = buf;
    ev.emit("message", buf);
  }
  function send_success(msg, attributes, key) {
    send_message(msg.method, CLASS.SUCCESS, msg.transactionId, attributes, key);
  }
  function send_error(msg, code, attributes, key) {
    if (!attributes) {
      attributes = [{ type: ATTR.ERROR_CODE, value: { code } }];
    }
    send_message(msg.method, CLASS.ERROR, msg.transactionId, attributes, key);
  }
  function send_indication(method, attributes) {
    var result = encode_message({
      method,
      cls: CLASS.INDICATION,
      attributes,
      fingerprint: false
    });
    ev.emit("message", result.buf);
  }
  function send_redirect(msg, alternateServer) {
    send_error(msg, 300, [
      { type: ATTR.ERROR_CODE, value: { code: 300 } },
      { type: ATTR.ALTERNATE_SERVER, value: alternateServer }
    ], null);
  }
  function is_retransmission(msg) {
    if (context.lastTransactionId === null) return false;
    var a = context.lastTransactionId, b = msg.transactionId;
    if (a.length !== b.length) return false;
    for (var i = 0; i < 12; i++) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  }
  function create_allocation(msg, transport, lifetime) {
    var min_port = context.portRange[0];
    var max_port = context.portRange[1];
    var relay_port = min_port + Math.floor(Math.random() * (max_port - min_port));
    var relay_ip = context.externalIp || context.relayIp || "0.0.0.0";
    if (relay_ip === "0.0.0.0" || relay_ip === "::" || relay_ip === "0:0:0:0:0:0:0:0") {
      if (context.localAddress && context.localAddress.ip && context.localAddress.ip !== "0.0.0.0" && context.localAddress.ip !== "::" && !context.localAddress.ip.startsWith("127.") && context.localAddress.ip !== "::1") {
        relay_ip = context.localAddress.ip;
      }
    }
    if (lifetime > context.maxAllocateLifetime) lifetime = context.maxAllocateLifetime;
    if (lifetime < context.defaultAllocateLifetime) lifetime = context.defaultAllocateLifetime;
    var alloc = {
      relayAddress: { ip: relay_ip, port: relay_port },
      lifetime,
      expiresAt: Date.now() + lifetime * 1e3,
      transport,
      permissions: {},
      channels: {},
      username: msg.getAttribute(ATTR.USERNAME) || null,
      timer: null
    };
    alloc.timer = setTimeout(function() {
      expire_allocation();
    }, lifetime * 1e3);
    context.allocation = alloc;
    context.state = "ready";
    return alloc;
  }
  function refresh_allocation(lifetime) {
    var alloc = context.allocation;
    if (!alloc) return;
    if (alloc.timer) clearTimeout(alloc.timer);
    if (lifetime === 0) {
      expire_allocation();
      return;
    }
    if (lifetime > context.maxAllocateLifetime) lifetime = context.maxAllocateLifetime;
    if (lifetime > 0 && lifetime < context.defaultAllocateLifetime) lifetime = context.defaultAllocateLifetime;
    alloc.lifetime = lifetime;
    alloc.expiresAt = Date.now() + lifetime * 1e3;
    alloc.timer = setTimeout(function() {
      expire_allocation();
    }, lifetime * 1e3);
    ev.emit("refresh", alloc);
  }
  function expire_allocation() {
    var alloc = context.allocation;
    if (!alloc) return;
    if (alloc.timer) clearTimeout(alloc.timer);
    context.allocation = null;
    context.state = "new";
    ev.emit("allocate:expired", alloc);
  }
  function is_blocked_peer(ip) {
    if (!ip) return true;
    if (!context.allowLoopback) {
      if (ip === "127.0.0.1" || ip.startsWith("127.") || ip === "::1" || ip === "0:0:0:0:0:0:0:1") return true;
    }
    if (ip === "0.0.0.0" || ip.startsWith("0.") || ip === "::" || ip === "0:0:0:0:0:0:0:0") return true;
    if (!context.allowMulticast) {
      var first = parseInt(ip.split(".")[0], 10);
      if (first >= 224 && first <= 255) return true;
      if (ip.toLowerCase().startsWith("ff")) return true;
    }
    return false;
  }
  function add_permission(ip) {
    var alloc = context.allocation;
    if (!alloc) return false;
    if (is_blocked_peer(ip)) return false;
    alloc.permissions[ip] = Date.now() + 3e5;
    ev.emit("permission", { ip, allocation: alloc });
    return true;
  }
  function has_permission(ip) {
    var alloc = context.allocation;
    if (!alloc) return false;
    var exp = alloc.permissions[ip];
    if (!exp) return false;
    if (Date.now() > exp) {
      delete alloc.permissions[ip];
      return false;
    }
    return true;
  }
  function bind_channel(channel_number, peer) {
    var alloc = context.allocation;
    if (!alloc) return false;
    if (channel_number < 16384 || channel_number > 20479) return false;
    var existing = alloc.channels[channel_number];
    if (existing) {
      if (existing.peer.ip !== peer.ip || existing.peer.port !== peer.port) return false;
    }
    var existing_channel = get_channel_by_peer(peer.ip, peer.port);
    if (existing_channel !== null && existing_channel !== channel_number) return false;
    alloc.channels[channel_number] = {
      peer,
      expiresAt: Date.now() + 6e5
      // 10 minutes
    };
    if (!alloc._peerToChannel) alloc._peerToChannel = {};
    alloc._peerToChannel[peer.ip + ":" + peer.port] = channel_number;
    if (!add_permission(peer.ip)) {
      delete alloc.channels[channel_number];
      if (alloc._peerToChannel) delete alloc._peerToChannel[peer.ip + ":" + peer.port];
      return false;
    }
    ev.emit("channel", { number: channel_number, peer, allocation: alloc });
    return true;
  }
  function client_record_channel(channel_number, peer) {
    var alloc = context.allocation;
    if (!alloc) return;
    if (channel_number < 16384 || channel_number > 20479) return;
    var existing = alloc.channels[channel_number];
    if (existing && (existing.peer.ip !== peer.ip || existing.peer.port !== peer.port)) return;
    alloc.channels[channel_number] = {
      peer,
      expiresAt: Date.now() + 6e5
      // 10 minutes
    };
    if (!alloc._peerToChannel) alloc._peerToChannel = {};
    alloc._peerToChannel[peer.ip + ":" + peer.port] = channel_number;
    add_permission(peer.ip);
  }
  function get_channel_by_peer(ip, port) {
    var alloc = context.allocation;
    if (!alloc) return null;
    var key = ip + ":" + port;
    var ch_num = alloc._peerToChannel ? alloc._peerToChannel[key] : void 0;
    if (ch_num === void 0) return null;
    var ch = alloc.channels[ch_num];
    if (!ch) {
      if (alloc._peerToChannel) delete alloc._peerToChannel[key];
      return null;
    }
    if (Date.now() > ch.expiresAt) {
      delete alloc.channels[ch_num];
      if (alloc._peerToChannel) delete alloc._peerToChannel[key];
      return null;
    }
    return ch_num;
  }
  function get_peer_by_channel(channel_number) {
    var alloc = context.allocation;
    if (!alloc) return null;
    var ch = alloc.channels[channel_number];
    if (!ch) return null;
    if (Date.now() > ch.expiresAt) {
      delete alloc.channels[channel_number];
      return null;
    }
    return ch.peer;
  }
  function process_income_message(data) {
    try {
      if (is_channel_data(data)) {
        process_channel_data(data);
        return;
      }
      if (!is_stun(data)) return;
      var msg = decode_message(data);
      if (msg === null) return;
      ev.emit("raw", msg);
      if (is_retransmission(msg) && context.lastResponse) {
        ev.emit("message", context.lastResponse);
        return;
      }
      if (msg.fingerprint_offset !== null) {
        var fp_val = msg.getAttribute(ATTR.FINGERPRINT);
        var fp_slice = data.slice(0, msg.fingerprint_offset);
        var before = Buffer.isBuffer(fp_slice) ? new Uint8Array(fp_slice) : fp_slice;
        var expected_fp = compute_fingerprint(before);
        if (fp_val !== expected_fp) return;
      }
      if (context.isServer) {
        process_server_message(msg, data);
      } else {
        process_client_message(msg, data);
      }
    } catch (e) {
      ev.emit("error", e);
    }
  }
  function process_channel_data(data) {
    var parsed = decode_channel_data(data);
    var peer = get_peer_by_channel(parsed.channel);
    if (!peer) return;
    if (context.isServer && ev.listenerCount("beforeRelay") > 0) {
      if (!check_hook("beforeRelay", {
        username: context.allocation ? context.allocation.username : null,
        source: context.source,
        peer,
        channel: parsed.channel,
        size: parsed.data.length,
        direction: "outbound"
      })) return;
    }
    context.bytesOut += parsed.data.length;
    ev.emit("data", peer, parsed.data, parsed.channel);
  }
  function check_unknown_comprehension(msg) {
    var unknown = [];
    for (var i = 0; i < msg.attributes.length; i++) {
      var type = msg.attributes[i].type;
      if (type < 32768 && type !== ATTR.MESSAGE_INTEGRITY && type !== ATTR.FINGERPRINT) {
        if (!(type in attrs)) {
          unknown.push(type);
        }
      }
    }
    return unknown;
  }
  function process_server_message(msg, raw) {
    if (msg.cls === CLASS.REQUEST) {
      context.useFingerprint = msg.fingerprint_offset !== null;
    }
    if (msg.cls === CLASS.REQUEST) {
      var unknown = check_unknown_comprehension(msg);
      if (unknown.length > 0) {
        send_error(msg, 420, [
          { type: ATTR.ERROR_CODE, value: { code: 420 } },
          { type: ATTR.UNKNOWN_ATTRIBUTES, value: unknown }
        ], null);
        return;
      }
    }
    if (msg.cls === CLASS.INDICATION) {
      var unknown_ind = check_unknown_comprehension(msg);
      if (unknown_ind.length > 0) return;
    }
    if (msg.method === METHOD.BINDING && msg.cls === CLASS.INDICATION) {
      return;
    }
    if (context.checkOriginConsistency && context.isServer) {
      var origin = msg.getAttribute(ATTR.ORIGIN);
      if (origin) {
        if (context._sessionOrigin === null) {
          context._sessionOrigin = origin;
        } else if (origin !== context._sessionOrigin) {
          if (msg.cls === CLASS.REQUEST) send_error(msg, 403, null, null);
          return;
        }
      }
    }
    if (msg.method === METHOD.BINDING && msg.cls === CLASS.REQUEST) {
      if (context.secureStun && context.authMech !== "none") {
        authenticate_and_handle(msg, raw);
      } else {
        handle_binding(msg);
      }
      return;
    }
    if (msg.method === METHOD.SEND && msg.cls === CLASS.INDICATION) {
      handle_send_indication(msg);
      return;
    }
    if (context.authMech !== "none" && msg.cls === CLASS.REQUEST) {
      authenticate_and_handle(msg, raw);
      return;
    }
    route_server_request(msg, null);
  }
  function authenticate_and_handle(msg, raw) {
    if (context.authMech === "long-term") {
      authenticate_long_term(msg, raw);
    } else if (context.authMech === "short-term") {
      authenticate_short_term(msg, raw);
    } else if (context.authMech === "oauth") {
      authenticate_oauth(msg, raw);
    }
  }
  function authenticate_oauth(msg, raw) {
    var token = msg.getAttribute(ATTR.ACCESS_TOKEN);
    if (token === null) {
      var attrs2 = [{ type: ATTR.ERROR_CODE, value: { code: 401 } }];
      if (context.realm) attrs2.push({ type: ATTR.REALM, value: context.realm });
      if (context.thirdPartyAuthUrl) {
        attrs2.push({ type: ATTR.THIRD_PARTY_AUTHORIZATION, value: context.thirdPartyAuthUrl });
      }
      send_error(msg, 401, attrs2, null);
      return;
    }
    if (ev.listenerCount("authenticate_oauth") > 0) {
      ev.emit("authenticate_oauth", token, context.realm, function(err, key) {
        if (err || key === null) {
          ev.emit("auth:failure", { username: null, code: 401, reason: "invalid-token" });
          send_error(msg, 401, null, null);
          return;
        }
        if (msg.integrity_offset !== null) {
          var valid = validate_integrity(raw, msg.integrity_offset, key);
          if (!valid) {
            ev.emit("auth:failure", { username: null, code: 401, reason: "bad-integrity" });
            send_error(msg, 401, null, null);
            return;
          }
        }
        route_server_request(msg, key);
      });
    } else {
      send_error(msg, 401, null, null);
    }
  }
  function authenticate_short_term(msg, raw) {
    var username = msg.getAttribute(ATTR.USERNAME);
    if (username === null || msg.integrity_offset === null) {
      ev.emit("auth:failure", { username, code: 400, reason: "missing-credentials" });
      send_error(msg, 400, null, null);
      return;
    }
    function finish(passwordOrKey) {
      if (passwordOrKey == null) {
        ev.emit("auth:failure", { username, code: 401, reason: "unknown-user" });
        send_error(msg, 401, null, null);
        return;
      }
      var key = typeof passwordOrKey === "string" ? compute_short_term_key(passwordOrKey) : passwordOrKey;
      var valid = validate_integrity(raw, msg.integrity_offset, key);
      if (!valid) {
        ev.emit("auth:failure", { username, code: 401, reason: "bad-integrity" });
        send_error(msg, 401, null, null);
        return;
      }
      if (context.allocation && context.allocation.username !== null) {
        if (context.allocation.username !== username) {
          ev.emit("auth:failure", { username, code: 441, reason: "wrong-credentials" });
          send_error(msg, 441, null, key);
          return;
        }
      }
      route_server_request(msg, key);
    }
    var staticPassword = context.credentials[username];
    if (staticPassword != null) {
      finish(staticPassword);
    } else if (ev.listenerCount("authenticate") > 0) {
      ev.emit("authenticate", username, null, make_auth_cb(finish));
    } else {
      finish(context.password || null);
    }
  }
  function authenticate_long_term(msg, raw) {
    var username = msg.getAttribute(ATTR.USERNAME);
    var msg_realm = msg.getAttribute(ATTR.REALM);
    var msg_nonce = msg.getAttribute(ATTR.NONCE);
    if (username === null) {
      var userhash = msg.getAttribute(ATTR.USERHASH);
      if (userhash && msg_realm !== null && msg_realm === context.realm && context.credentials) {
        var keys = Object.keys(context.credentials);
        for (var ui = 0; ui < keys.length; ui++) {
          var candidate = compute_userhash(keys[ui], context.realm);
          if (candidate.length === userhash.length && crypto_default.timingSafeEqual(Buffer.from(candidate), Buffer.from(userhash))) {
            username = keys[ui];
            break;
          }
        }
      }
    }
    if (username === null || msg_realm === null || msg_nonce === null) {
      send_challenge(msg);
      return;
    }
    if (!validate_nonce(msg_nonce)) {
      send_stale_nonce(msg);
      return;
    }
    if (msg.integrity_offset === null && msg.integrity_sha256_offset === null) {
      send_challenge(msg);
      return;
    }
    get_key_for_user(username, function(key) {
      if (key === null) {
        ev.emit("auth:failure", { username, code: 401, reason: "unknown-user" });
        send_challenge(msg);
        return;
      }
      var valid = false;
      if (msg.integrity_sha256_offset !== null) {
        valid = validate_integrity_sha256(raw, msg.integrity_sha256_offset, key);
      } else if (msg.integrity_offset !== null) {
        valid = validate_integrity(raw, msg.integrity_offset, key);
      }
      if (!valid) {
        ev.emit("auth:failure", { username, code: 401, reason: "bad-integrity" });
        send_challenge(msg);
        return;
      }
      var client_algo = msg.getAttribute(ATTR.PASSWORD_ALGORITHM);
      if (msg.integrity_sha256_offset === null && msg.integrity_offset !== null) {
        if (client_algo && client_algo.algorithm !== 1) {
          ev.emit("auth:failure", { username, code: 400, reason: "algorithm-mismatch" });
          send_error(msg, 400, null, null);
          return;
        }
      }
      if (context.allocation && context.allocation.username !== null) {
        if (context.allocation.username !== username) {
          ev.emit("auth:failure", { username, code: 441, reason: "wrong-credentials" });
          send_error(msg, 441, null, key);
          return;
        }
      }
      route_server_request(msg, key);
    });
  }
  function route_server_request(msg, key) {
    var username = msg.getAttribute(ATTR.USERNAME);
    if (!check_hook("authorize", {
      method: msg.method,
      methodName: METHOD_NAME[msg.method] || null,
      username,
      source: context.source
    })) {
      send_error(msg, 403, null, key);
      return;
    }
    switch (msg.method) {
      case METHOD.BINDING:
        handle_binding(msg);
        break;
      case METHOD.ALLOCATE:
        handle_allocate(msg, key);
        break;
      case METHOD.REFRESH:
        handle_refresh(msg, key);
        break;
      case METHOD.CREATE_PERMISSION:
        handle_create_permission(msg, key);
        break;
      case METHOD.CHANNEL_BIND:
        handle_channel_bind(msg, key);
        break;
      case METHOD.CONNECT:
        handle_connect(msg, key);
        break;
      case METHOD.CONNECTION_BIND:
        handle_connection_bind(msg, key);
        break;
      default:
        send_error(msg, 400, null, key);
        break;
    }
  }
  function handle_binding(msg) {
    if (context.source === null) {
      send_error(msg, 400, null, null);
      return;
    }
    var response_attrs = [
      { type: ATTR.XOR_MAPPED_ADDRESS, value: context.source }
    ];
    if (context.localAddress) {
      response_attrs.push({ type: ATTR.RESPONSE_ORIGIN, value: context.localAddress });
    }
    if (context.secondaryAddress) {
      response_attrs.push({ type: ATTR.OTHER_ADDRESS, value: context.secondaryAddress });
    }
    var change = msg.getAttribute(ATTR.CHANGE_REQUEST);
    if (change) {
      if (ev.listenerCount("change_request") > 0) {
        ev.emit("change_request", msg, change, response_attrs);
      } else {
        send_success(msg, response_attrs, null);
      }
      return;
    }
    send_success(msg, response_attrs, null);
  }
  function handle_allocate(msg, key) {
    if (context.allocation !== null) {
      send_error(msg, 437, null, key);
      return;
    }
    var transport = msg.getAttribute(ATTR.REQUESTED_TRANSPORT);
    if (transport === null) {
      send_error(msg, 400, null, key);
      return;
    }
    if (transport !== TRANSPORT.UDP && transport !== TRANSPORT.TCP) {
      send_error(msg, 442, null, key);
      return;
    }
    if (msg.getAttribute(ATTR.DONT_FRAGMENT) !== null) {
      send_error(msg, 420, [
        { type: ATTR.ERROR_CODE, value: { code: 420 } },
        { type: ATTR.UNKNOWN_ATTRIBUTES, value: [ATTR.DONT_FRAGMENT] }
      ], key);
      return;
    }
    var reservation_token = msg.getAttribute(ATTR.RESERVATION_TOKEN);
    var even_port = msg.getAttribute(ATTR.EVEN_PORT);
    if (reservation_token !== null && even_port !== null) {
      send_error(msg, 400, null, key);
      return;
    }
    var requested_family = msg.getAttribute(ATTR.REQUESTED_ADDRESS_FAMILY);
    if (requested_family !== null && requested_family !== FAMILY.IPV4 && requested_family !== FAMILY.IPV6) {
      send_error(msg, 440, null, key);
      return;
    }
    var username = msg.getAttribute(ATTR.USERNAME);
    if (ev.listenerCount("quota") > 0) {
      var allowed = true;
      ev.emit("quota", username, function(result) {
        allowed = result;
      });
      if (!allowed) {
        send_error(msg, 486, null, key);
        return;
      }
    }
    var lifetime = msg.getAttribute(ATTR.LIFETIME);
    if (lifetime === null) lifetime = context.defaultAllocateLifetime;
    var alloc_info = {
      username,
      source: context.source,
      transport,
      lifetime,
      requestedFamily: requested_family,
      evenPort: even_port,
      reservationToken: reservation_token
    };
    if (!check_hook("beforeAllocate", alloc_info)) {
      send_error(msg, 403, null, key);
      return;
    }
    lifetime = alloc_info.lifetime;
    var alloc = create_allocation(msg, transport, lifetime);
    alloc.evenPort = even_port;
    alloc.reservationToken = reservation_token;
    alloc.requestedFamily = requested_family;
    var additional_family = msg.getAttribute(ATTR.ADDITIONAL_ADDRESS_FAMILY);
    if (additional_family !== null) {
      if (additional_family !== FAMILY.IPV4 && additional_family !== FAMILY.IPV6) {
        additional_family = null;
      } else if (additional_family === requested_family || requested_family === null && additional_family === FAMILY.IPV4) {
        additional_family = null;
      }
    }
    alloc.additionalFamily = additional_family;
    alloc._confirmed = false;
    alloc._responseSent = false;
    alloc.confirm = function(addr, extra) {
      if (alloc._responseSent) return;
      alloc._responseSent = true;
      alloc._confirmed = true;
      alloc.relayAddress = addr;
      var success_attrs = [
        { type: ATTR.XOR_RELAYED_ADDRESS, value: alloc.relayAddress },
        { type: ATTR.XOR_MAPPED_ADDRESS, value: context.source },
        { type: ATTR.LIFETIME, value: alloc.lifetime }
      ];
      if (extra && extra.reservationToken) {
        success_attrs.push({ type: ATTR.RESERVATION_TOKEN, value: extra.reservationToken });
      }
      send_success(msg, success_attrs, key);
    };
    alloc.reject = function(err) {
      if (alloc._responseSent) return;
      alloc._responseSent = true;
      alloc._confirmed = true;
      expire_allocation();
      var code = err && err.code || 508;
      send_error(msg, code, null, key);
    };
    ev.emit("allocate", alloc);
    if (!alloc._confirmed) {
      alloc.reject({ code: 508, message: "No relay socket bound (missing transport layer)" });
    }
  }
  function handle_refresh(msg, key) {
    if (context.allocation === null) {
      send_error(msg, 437, null, key);
      return;
    }
    var lifetime = msg.getAttribute(ATTR.LIFETIME);
    if (lifetime === null) lifetime = context.allocation.lifetime;
    var refresh_info = {
      username: context.allocation.username,
      source: context.source,
      lifetime,
      currentLifetime: context.allocation.lifetime
    };
    if (!check_hook("beforeRefresh", refresh_info)) {
      send_error(msg, 403, null, key);
      return;
    }
    lifetime = refresh_info.lifetime;
    refresh_allocation(lifetime);
    var granted = lifetime === 0 || !context.allocation ? 0 : context.allocation.lifetime;
    send_success(msg, [
      { type: ATTR.LIFETIME, value: granted }
    ], key);
  }
  function handle_create_permission(msg, key) {
    if (context.allocation === null) {
      send_error(msg, 437, null, key);
      return;
    }
    var peers = [];
    for (var i = 0; i < msg.attributes.length; i++) {
      if (msg.attributes[i].type === ATTR.XOR_PEER_ADDRESS) {
        peers.push(msg.attributes[i].value);
      }
    }
    if (peers.length === 0) {
      send_error(msg, 400, null, key);
      return;
    }
    for (var j = 0; j < peers.length; j++) {
      if (!check_hook("beforePermission", {
        username: context.allocation.username,
        source: context.source,
        peer: peers[j]
      })) {
        send_error(msg, 403, null, key);
        return;
      }
    }
    for (var k2 = 0; k2 < peers.length; k2++) {
      if (!add_permission(peers[k2].ip)) {
        send_error(msg, 403, null, key);
        return;
      }
    }
    send_success(msg, [], key);
  }
  function handle_channel_bind(msg, key) {
    if (context.allocation === null) {
      send_error(msg, 437, null, key);
      return;
    }
    var channel_number = msg.getAttribute(ATTR.CHANNEL_NUMBER);
    var peer = msg.getAttribute(ATTR.XOR_PEER_ADDRESS);
    if (channel_number === null || peer === null) {
      send_error(msg, 400, null, key);
      return;
    }
    if (channel_number < 16384 || channel_number > 20479) {
      send_error(msg, 400, null, key);
      return;
    }
    if (!check_hook("beforeChannelBind", {
      username: context.allocation.username,
      source: context.source,
      channel: channel_number,
      peer
    })) {
      send_error(msg, 403, null, key);
      return;
    }
    if (is_blocked_peer(peer.ip)) {
      send_error(msg, 403, null, key);
      return;
    }
    var ok = bind_channel(channel_number, peer);
    if (!ok) {
      send_error(msg, 400, null, key);
      return;
    }
    send_success(msg, [], key);
  }
  function handle_send_indication(msg) {
    if (context.allocation === null) return;
    if (msg.getAttribute(ATTR.DONT_FRAGMENT) !== null) return;
    var peer = msg.getAttribute(ATTR.XOR_PEER_ADDRESS);
    var data = msg.getAttribute(ATTR.DATA);
    if (peer === null || data === null) return;
    if (!has_permission(peer.ip)) return;
    if (ev.listenerCount("beforeRelay") > 0 && !check_hook("beforeRelay", {
      username: context.allocation.username,
      source: context.source,
      peer,
      size: data.length,
      direction: "outbound"
    })) return;
    context.bytesOut += data.length;
    ev.emit("relay", peer, data);
  }
  function handle_connect(msg, key) {
    if (context.allocation === null) {
      send_error(msg, 437, null, key);
      return;
    }
    var peer = msg.getAttribute(ATTR.XOR_PEER_ADDRESS);
    if (peer === null) {
      send_error(msg, 400, null, key);
      return;
    }
    if (!has_permission(peer.ip)) {
      send_error(msg, 403, null, key);
      return;
    }
    var conn_keys = Object.keys(context.tcpConnections);
    for (var i = 0; i < conn_keys.length; i++) {
      var existing = context.tcpConnections[conn_keys[i]];
      if (existing.peer.ip === peer.ip && existing.peer.port === peer.port) {
        send_error(msg, 446, null, key);
        return;
      }
    }
    if (!check_hook("beforeConnect", {
      username: context.allocation.username,
      source: context.source,
      peer
    })) {
      send_error(msg, 403, null, key);
      return;
    }
    var connectionId = context.nextConnectionId++;
    context.tcpConnections[connectionId] = {
      peer,
      state: "pending"
    };
    ev.emit("connect_peer", connectionId, peer, function(err) {
      if (err) {
        delete context.tcpConnections[connectionId];
        send_error(msg, 447, null, key);
        return;
      }
      context.tcpConnections[connectionId].state = "established";
      send_success(msg, [
        { type: ATTR.CONNECTION_ID, value: connectionId }
      ], key);
      send_indication(METHOD.CONNECTION_ATTEMPT, [
        { type: ATTR.XOR_PEER_ADDRESS, value: peer },
        { type: ATTR.CONNECTION_ID, value: connectionId }
      ]);
    });
  }
  function handle_connection_bind(msg, key) {
    var connectionId = msg.getAttribute(ATTR.CONNECTION_ID);
    if (connectionId === null) {
      send_error(msg, 400, null, key);
      return;
    }
    var conn = context.tcpConnections[connectionId];
    if (!conn || conn.state !== "established") {
      send_error(msg, 400, null, key);
      return;
    }
    ev.emit("connection_bind", connectionId, conn.peer, function(err) {
      if (err) {
        send_error(msg, 400, null, key);
        return;
      }
      send_success(msg, [], key);
    });
  }
  var _pendingRequest = null;
  var _pendingTransactionId = null;
  function take_pending_cb() {
    if (!_pendingRequest || !_pendingRequest.cb) return null;
    var cb = _pendingRequest.cb;
    _pendingRequest.cb = null;
    return cb;
  }
  function settle_timeout() {
    var cb = take_pending_cb();
    _pendingRequest = null;
    _pendingTransactionId = null;
    stop_retransmission();
    ev.emit("timeout");
    if (cb) cb(new Error("STUN transaction timed out"));
  }
  function process_client_message(msg) {
    if (_pendingTransactionId !== null && msg.transactionId) {
      var match = true;
      for (var ti = 0; ti < 12; ti++) {
        if (msg.transactionId[ti] !== _pendingTransactionId[ti]) {
          match = false;
          break;
        }
      }
      if (!match) return;
    }
    if (msg.cls === CLASS.SUCCESS) {
      if (_pendingRequest && _pendingRequest.method === METHOD.CHANNEL_BIND) {
        var _cb_ch = null, _cb_peer = null;
        for (var _ci = 0; _ci < _pendingRequest.attributes.length; _ci++) {
          var _a = _pendingRequest.attributes[_ci];
          if (_a.type === ATTR.CHANNEL_NUMBER) _cb_ch = _a.value;
          else if (_a.type === ATTR.XOR_PEER_ADDRESS) _cb_peer = _a.value;
        }
        if (_cb_ch !== null && _cb_peer) client_record_channel(_cb_ch, _cb_peer);
      }
      var okCb = take_pending_cb();
      _pendingRequest = null;
      _pendingTransactionId = null;
      stop_retransmission();
      ev.emit("success", msg);
      ev.emit((METHOD_NAME[msg.method] || "unknown") + ":success", msg);
      if (okCb) okCb(null, msg);
      return;
    }
    if (msg.cls === CLASS.ERROR) {
      var err = msg.getAttribute(ATTR.ERROR_CODE);
      if (err && err.code === 300) {
        var alt_server = msg.getAttribute(ATTR.ALTERNATE_SERVER);
        var alt_domain = msg.getAttribute(ATTR.ALTERNATE_DOMAIN);
        var redirectCb = take_pending_cb();
        _pendingRequest = null;
        _pendingTransactionId = null;
        stop_retransmission();
        ev.emit("redirect", { server: alt_server, domain: alt_domain });
        if (redirectCb) {
          var redirectErr = new Error("300 Try Alternate");
          redirectErr.code = 300;
          redirectErr.server = alt_server;
          redirectErr.domain = alt_domain;
          redirectCb(redirectErr);
        }
        return;
      }
      if (err && err.code === 401 && _pendingRequest && _pendingRequest.retries < 1) {
        var new_realm = msg.getAttribute(ATTR.REALM);
        var new_nonce = msg.getAttribute(ATTR.NONCE);
        if (new_realm && new_nonce && context.username && context.password) {
          context.realm = new_realm;
          context.nonce = new_nonce;
          _clientKeyInputs = null;
          var pw_algos = msg.getAttribute(ATTR.PASSWORD_ALGORITHMS);
          if (pw_algos && pw_algos.length > 0) {
            for (var pa = 0; pa < pw_algos.length; pa++) {
              if (pw_algos[pa].algorithm === 2) {
                context.passwordAlgorithm = 2;
                break;
              }
            }
            if (!context.passwordAlgorithm) context.passwordAlgorithm = pw_algos[0].algorithm;
          }
          _pendingRequest.retries++;
          send_client_request(_pendingRequest.method, _pendingRequest.attributes, null, true);
          return;
        }
      }
      if (err && err.code === 438 && _pendingRequest && _pendingRequest.retries < 1) {
        var stale_nonce = msg.getAttribute(ATTR.NONCE);
        if (stale_nonce) {
          context.nonce = stale_nonce;
          _pendingRequest.retries++;
          send_client_request(_pendingRequest.method, _pendingRequest.attributes, null, true);
          return;
        }
      }
      var errCb = take_pending_cb();
      _pendingRequest = null;
      _pendingTransactionId = null;
      stop_retransmission();
      ev.emit("error_response", msg, err);
      ev.emit((METHOD_NAME[msg.method] || "unknown") + ":error", msg, err);
      if (errCb) {
        var errObj = new Error(err.reason || "STUN error " + err.code);
        errObj.code = err.code;
        errObj.msg = msg;
        errCb(errObj);
      }
      return;
    }
    if (msg.method === METHOD.DATA && msg.cls === CLASS.INDICATION) {
      var peer = msg.getAttribute(ATTR.XOR_PEER_ADDRESS);
      var data = msg.getAttribute(ATTR.DATA);
      var icmp = msg.getAttribute(ATTR.ICMP);
      if (peer && icmp) ev.emit("icmp", peer, icmp);
      else if (peer && data) ev.emit("data", peer, data, null);
    }
  }
  var _clientKey = null;
  var _clientKeyInputs = null;
  function get_client_key() {
    if (context.authMech === "long-term" && context.username && context.realm && context.password) {
      var inputs = context.username + ":" + context.realm + ":" + context.password;
      if (_clientKeyInputs !== inputs) {
        _clientKey = compute_long_term_key(context.username, context.realm, context.password);
        _clientKeyInputs = inputs;
      }
      return _clientKey;
    }
    if (context.authMech === "short-term" && context.password) {
      return compute_short_term_key(context.password);
    }
    return null;
  }
  var _rtoTimer = null;
  var _rtoAttempt = 0;
  var _rtoLastBuf = null;
  var _rtoMaxRetries = 7;
  var _rtoBase = context.rto || null;
  var _tcpTimeout = options.tcpTimeout || 39500;
  function start_retransmission(buf) {
    stop_retransmission();
    if (_rtoBase !== null) {
      _rtoLastBuf = buf;
      _rtoAttempt = 0;
      schedule_retransmit();
    } else {
      _rtoLastBuf = buf;
      _rtoTimer = setTimeout(function() {
        _rtoTimer = null;
        settle_timeout();
      }, _tcpTimeout);
    }
  }
  function schedule_retransmit() {
    if (_rtoAttempt >= _rtoMaxRetries) {
      settle_timeout();
      return;
    }
    var delay = _rtoBase * Math.pow(2, _rtoAttempt);
    if (delay > 16 * _rtoBase) delay = 16 * _rtoBase;
    _rtoTimer = setTimeout(function() {
      _rtoAttempt++;
      ev.emit("message", _rtoLastBuf);
      schedule_retransmit();
    }, delay);
  }
  function stop_retransmission() {
    if (_rtoTimer) {
      clearTimeout(_rtoTimer);
      _rtoTimer = null;
    }
    _rtoLastBuf = null;
    _rtoAttempt = 0;
  }
  function send_client_request(method, attributes, cb, _isAuthRetry) {
    if (!_isAuthRetry) {
      _pendingRequest = { method, attributes, retries: 0, cb: cb || null };
    } else if (_pendingRequest) {
      _pendingRequest.cb = _pendingRequest.cb || cb || null;
    }
    var final_attrs = attributes;
    if (context.authMech === "long-term" && context.username && context.realm && context.nonce) {
      final_attrs = attributes.concat([
        { type: ATTR.USERNAME, value: context.username },
        { type: ATTR.REALM, value: context.realm },
        { type: ATTR.NONCE, value: context.nonce }
      ]);
    } else if (context.authMech === "short-term" && context.username) {
      final_attrs = attributes.concat([
        { type: ATTR.USERNAME, value: context.username }
      ]);
    }
    if (context.authMech === "long-term" && context.passwordAlgorithm) {
      final_attrs = final_attrs.concat([
        { type: ATTR.PASSWORD_ALGORITHM, value: { algorithm: context.passwordAlgorithm, params: new Uint8Array(0) } }
      ]);
    }
    if (context.software) {
      final_attrs = final_attrs.concat([{ type: ATTR.SOFTWARE, value: context.software }]);
    }
    var integrity_algo = "sha1";
    if (context.authMech === "long-term" && context.passwordAlgorithm === 2) {
      integrity_algo = "sha256";
    }
    var result = encode_message({
      method,
      cls: CLASS.REQUEST,
      attributes: final_attrs,
      key: get_client_key(),
      integrity: integrity_algo,
      fingerprint: context.useFingerprint !== false
    });
    ev.emit("message", result.buf);
    _pendingTransactionId = result.transactionId;
    start_retransmission(result.buf);
  }
  function set_context(options2) {
    var has_changed = false;
    if (options2 && typeof options2 === "object") {
      if ("source" in options2) {
        if (options2.source !== context.source) {
          context.source = options2.source;
          has_changed = true;
        }
      }
      if ("realm" in options2) {
        if (options2.realm !== context.realm) {
          context.realm = options2.realm;
          has_changed = true;
        }
      }
      if ("nonce" in options2) {
        if (options2.nonce !== context.nonce) {
          context.nonce = options2.nonce;
          has_changed = true;
        }
      }
      if ("username" in options2) {
        if (options2.username !== context.username) {
          context.username = options2.username;
          has_changed = true;
        }
      }
      if ("password" in options2) {
        if (options2.password !== context.password) {
          context.password = options2.password;
          has_changed = true;
        }
      }
      if ("authMech" in options2) {
        if (options2.authMech !== context.authMech) {
          context.authMech = options2.authMech;
          has_changed = true;
        }
      }
      if ("secret" in options2) {
        if (options2.secret !== context.secret) {
          context.secret = options2.secret;
          has_changed = true;
        }
      }
      if ("software" in options2) {
        if (options2.software !== context.software) {
          context.software = options2.software;
          has_changed = true;
        }
      }
      if ("relayIp" in options2) {
        if (options2.relayIp !== context.relayIp) {
          context.relayIp = options2.relayIp;
          has_changed = true;
        }
      }
      if ("externalIp" in options2) {
        if (options2.externalIp !== context.externalIp) {
          context.externalIp = options2.externalIp;
          has_changed = true;
        }
      }
      if ("credentials" in options2) {
        context.credentials = options2.credentials;
        has_changed = true;
      }
      if ("relayAddress" in options2 && context.allocation) {
        context.allocation.relayAddress = options2.relayAddress;
        has_changed = true;
      }
    }
    if (has_changed) ev.emit("contextChanged", context);
  }
  var _refreshTimer = null;
  var _permissionTimers = {};
  var _channelTimers = {};
  var _autoRefresh = false;
  function enable_auto_refresh() {
    _autoRefresh = true;
  }
  function schedule_allocation_refresh(lifetime) {
    if (!_autoRefresh || context.isServer) return;
    if (_refreshTimer) clearTimeout(_refreshTimer);
    var delay = Math.max((lifetime - 60) * 1e3, 3e4);
    _refreshTimer = setTimeout(function() {
      if (context.state === "closed") return;
      send_client_request(METHOD.REFRESH, [
        { type: ATTR.LIFETIME, value: lifetime }
      ]);
    }, delay);
  }
  function schedule_permission_refresh(peers) {
    if (!_autoRefresh || context.isServer) return;
    var key = peers.map(function(p) {
      return p.ip || p;
    }).join(",");
    if (_permissionTimers[key]) clearTimeout(_permissionTimers[key]);
    _permissionTimers[key] = setTimeout(function() {
      if (context.state === "closed") return;
      var attrs2 = [];
      for (var i = 0; i < peers.length; i++) {
        var p = typeof peers[i] === "string" ? { ip: peers[i], port: 0 } : peers[i];
        attrs2.push({ type: ATTR.XOR_PEER_ADDRESS, value: p });
      }
      send_client_request(METHOD.CREATE_PERMISSION, attrs2);
      schedule_permission_refresh(peers);
    }, 24e4);
  }
  function schedule_channel_refresh(channel, peer) {
    if (!_autoRefresh || context.isServer) return;
    if (_channelTimers[channel]) clearTimeout(_channelTimers[channel]);
    _channelTimers[channel] = setTimeout(function() {
      if (context.state === "closed") return;
      var p = typeof peer === "string" ? { ip: peer, port: 0 } : peer;
      send_client_request(METHOD.CHANNEL_BIND, [
        { type: ATTR.CHANNEL_NUMBER, value: channel },
        { type: ATTR.XOR_PEER_ADDRESS, value: p }
      ]);
      schedule_channel_refresh(channel, peer);
    }, 54e4);
  }
  function clear_refresh_timers() {
    if (_refreshTimer) {
      clearTimeout(_refreshTimer);
      _refreshTimer = null;
    }
    var pk = Object.keys(_permissionTimers);
    for (var i = 0; i < pk.length; i++) clearTimeout(_permissionTimers[pk[i]]);
    _permissionTimers = {};
    var ck = Object.keys(_channelTimers);
    for (var j = 0; j < ck.length; j++) clearTimeout(_channelTimers[ck[j]]);
    _channelTimers = {};
  }
  if (!context.isServer) {
    ev.on("allocate:success", function(msg) {
      var relay = msg.getAttribute(ATTR.XOR_RELAYED_ADDRESS);
      var lt = msg.getAttribute(ATTR.LIFETIME) || context.defaultAllocateLifetime;
      var alloc = context.allocation || {
        relayAddress: relay || null,
        lifetime: lt,
        expiresAt: Date.now() + lt * 1e3,
        transport: TRANSPORT.UDP,
        permissions: {},
        channels: {},
        username: context.username || null,
        timer: null
      };
      if (relay) alloc.relayAddress = relay;
      alloc.lifetime = lt;
      alloc.expiresAt = Date.now() + lt * 1e3;
      context.allocation = alloc;
      if (_autoRefresh) schedule_allocation_refresh(lt);
    });
    ev.on("refresh:success", function(msg) {
      var lt = msg.getAttribute(ATTR.LIFETIME);
      if (lt !== null && lt !== void 0) {
        if (lt === 0) {
          expire_allocation();
        } else if (context.allocation) {
          context.allocation.lifetime = lt;
          context.allocation.expiresAt = Date.now() + lt * 1e3;
        }
      }
      if (lt && lt > 0 && _autoRefresh) schedule_allocation_refresh(lt);
    });
    ev.on("create_permission:success", function(msg) {
      if (!context.allocation) return;
      if (_pendingRequest && _pendingRequest.method === METHOD.CREATE_PERMISSION) {
        for (var _pi = 0; _pi < _pendingRequest.attributes.length; _pi++) {
          var _pa = _pendingRequest.attributes[_pi];
          if (_pa.type === ATTR.XOR_PEER_ADDRESS && _pa.value) add_permission(_pa.value.ip);
        }
      }
    });
    ev.on("channel_bind:success", function() {
    });
  }
  function close() {
    stop_retransmission();
    clear_refresh_timers();
    var cb = take_pending_cb();
    if (cb) cb(new Error("Session closed"));
    if (context.allocation) expire_allocation();
    context.state = "closed";
    ev.emit("close");
  }
  var api = {
    /** Raw internal context — advanced use only. @type {object} */
    context,
    /** `true` when this Session acts as a server. @type {boolean} */
    isServer: context.isServer,
    /**
     * Subscribe to a session event.
     * @param {string} name - event name.
     * @param {Function} fn - listener.
     * @returns {Session} this — for chaining.
     */
    on: function(name, fn) {
      ev.on(name, fn);
    },
    /**
     * Unsubscribe from a session event.
     * @param {string} name - event name.
     * @param {Function} fn - listener.
     * @returns {Session} this — for chaining.
     */
    off: function(name, fn) {
      ev.off(name, fn);
    },
    /**
     * Feed one inbound STUN/ChannelData message (server-side entry point;
     * the transport layer calls this on every received packet).
     * @param {Uint8Array|Buffer} buf - the raw message.
     */
    message: process_income_message,
    /**
     * Patch session context fields (auth config, source, relay address…).
     * @param {object} options - partial context patch.
     */
    set_context,
    /**
     * Close the session: stops retransmission/refresh timers, settles any
     * pending request callback with an error, expires the allocation, and
     * emits `'close'`.
     */
    close,
    /**
     * Add a static credential (server-side).
     * @param {string} u - username.
     * @param {string} p - password.
     */
    addUser: function(u, p) {
      context.credentials[u] = p;
    },
    /**
     * Remove a static credential (server-side).
     * @param {string} u - username.
     */
    removeUser: function(u) {
      delete context.credentials[u];
    },
    // Server-side
    /**
     * Send a DATA indication to the client (RFC 8656 §11.4).
     * @param {Address} peer - peer whose data is being relayed.
     * @param {Uint8Array|Buffer} data - the relayed payload.
     */
    sendData: function(peer, data) {
      send_indication(METHOD.DATA, [
        { type: ATTR.XOR_PEER_ADDRESS, value: peer },
        { type: ATTR.DATA, value: data }
      ]);
    },
    /**
     * Notify the client that relaying to a peer hit an ICMP error
     * (RFC 8656 §11.5): Data indication with XOR-PEER-ADDRESS + ICMP,
     * no DATA attribute.
     * @param {Address} peer - the peer the error concerns.
     * @param {{type: number, code: number, data: *}} icmp - ICMP
     *   type/code (family-aware).
     */
    sendIcmpError: function(peer, icmp) {
      send_indication(METHOD.DATA, [
        { type: ATTR.XOR_PEER_ADDRESS, value: peer },
        { type: ATTR.ICMP, value: icmp }
      ]);
    },
    /**
     * Send a ChannelData message to the client (RFC 8656 §12.4).
     * @param {number} channel_number - bound channel number.
     * @param {Uint8Array|Buffer} data - payload.
     */
    sendChannelData: function(channel_number, data) {
      ev.emit("message", encode_channel_data(channel_number, data));
    },
    /**
     * Check whether a peer IP has a live permission (RFC 8656 §9).
     * @param {string} ip - peer IP.
     * @returns {boolean}
     */
    hasPermission: has_permission,
    /**
     * Resolve a channel number to its bound peer.
     * @param {number} channel_number - channel number.
     * @returns {Address|null} the bound peer, or `null`.
     */
    getPeerByChannel: get_peer_by_channel,
    /**
     * Resolve a peer address to its bound channel number.
     * @param {string} ip - peer IP.
     * @param {number} port - peer port.
     * @returns {number|null}
     */
    getChannelByPeer: function(ip, port) {
      return get_channel_by_peer(ip, port);
    },
    /**
     * The current allocation record (client and server side).
     * @returns {Allocation|null}
     */
    getAllocation: function() {
      return context.allocation;
    },
    /**
     * Relay byte counters.
     * @returns {{bytesIn: number, bytesOut: number}}
     */
    getBandwidth: function() {
      return { bytesIn: context.bytesIn, bytesOut: context.bytesOut };
    },
    /**
     * Send a 300 Try Alternate response, redirecting the client to
     * another server (RFC 8489 §10).
     * @param {object} msg - the request being redirected.
     * @param {Address} alternateServer - the alternate server address.
     */
    redirect: function(msg, alternateServer) {
      send_redirect(msg, alternateServer);
    },
    /**
     * Check whether a peer IP is blocked by the security policy
     * (loopback/multicast/unspecified, CVE-2020-26262).
     * @param {string} ip - peer IP.
     * @returns {boolean}
     */
    isBlockedPeer: function(ip) {
      return is_blocked_peer(ip);
    },
    // Client-side
    /**
     * Send a BINDING request (RFC 8489 §6). With optional attributes —
     * e.g. CHANGE-REQUEST for RFC 5780 NAT tests.
     * @param {Array<AttributeInput>} [attrs] - attributes.
     * @param {requestCallback} [cb] - fires on the response.
     */
    binding: function(attrs2, cb) {
      if (typeof attrs2 === "function") {
        cb = attrs2;
        attrs2 = [];
      }
      send_client_request(METHOD.BINDING, attrs2 || [], cb);
    },
    /**
     * Send an ALLOCATE request (RFC 8656 §7) — create the relay.
     * @param {object} [options] - allocation options.
     * @param {number} [options.transport=wire.TRANSPORT.UDP] - relay
     *   protocol: {@link module:wire.TRANSPORT}.UDP (17) or
     *   {@link module:wire.TRANSPORT}.TCP (6, RFC 6062).
     * @param {number} [options.lifetime] - requested lifetime (seconds);
     *   the server may grant a different value (RFC 8656 §7.2).
     * @param {boolean} [options.dontFragment] - add DONT-FRAGMENT.
     * @param {boolean|{reserve: boolean}} [options.evenPort] - even relay
     *   port; `true` also reserves port+1 (RFC 8656 §14.6).
     * @param {Uint8Array} [options.reservationToken] - 8-byte token to
     *   claim a reserved port+1 (RFC 8656 §14.9).
     * @param {number} [options.requestedAddressFamily] -
     *   {@link module:wire.FAMILY}.IPV4 (0x01) or IPV6 (0x02) (RFC 6156).
     * @param {requestCallback} [cb] - fires on the response; the success
     *   message carries XOR-RELAYED-ADDRESS, XOR-MAPPED-ADDRESS, LIFETIME
     *   and optionally RESERVATION-TOKEN.
     */
    allocate: function(options2, cb) {
      options2 = options2 || {};
      var a = [{ type: ATTR.REQUESTED_TRANSPORT, value: options2.transport || TRANSPORT.UDP }];
      if (options2.lifetime) a.push({ type: ATTR.LIFETIME, value: options2.lifetime });
      if (options2.dontFragment) a.push({ type: ATTR.DONT_FRAGMENT, value: true });
      if (options2.evenPort) a.push({ type: ATTR.EVEN_PORT, value: options2.evenPort });
      if (options2.reservationToken) a.push({ type: ATTR.RESERVATION_TOKEN, value: options2.reservationToken });
      if (options2.requestedAddressFamily) a.push({ type: ATTR.REQUESTED_ADDRESS_FAMILY, value: options2.requestedAddressFamily });
      send_client_request(METHOD.ALLOCATE, a, cb);
    },
    /**
     * Send a REFRESH request (RFC 8656 §8) — extend or delete the
     * allocation. `lifetime: 0` deallocates.
     * @param {number} [lifetime] - new lifetime in seconds (0 = delete).
     * @param {requestCallback} [cb] - fires on the response; the success
     *   message carries the granted LIFETIME.
     */
    refresh: function(lifetime, cb) {
      var a = [];
      if (typeof lifetime === "number") a.push({ type: ATTR.LIFETIME, value: lifetime });
      send_client_request(METHOD.REFRESH, a, cb);
    },
    /**
     * Send a CREATE_PERMISSION request (RFC 8656 §10) — install
     * permissions for one or more peers. Any blocked peer rejects the
     * whole request with 403.
     * @param {Address|Address[]} peers - peer(s) to permit.
     * @param {requestCallback} [cb] - fires on the response.
     */
    createPermission: function(peers, cb) {
      if (!Array.isArray(peers)) peers = [peers];
      var a = [];
      for (var i = 0; i < peers.length; i++) {
        var p = typeof peers[i] === "string" ? { ip: peers[i], port: 0 } : peers[i];
        a.push({ type: ATTR.XOR_PEER_ADDRESS, value: p });
      }
      send_client_request(METHOD.CREATE_PERMISSION, a, cb);
    },
    /**
     * Send a CHANNEL_BIND request (RFC 8656 §12) — bind a channel number
     * to a peer. The client records the binding locally on success so
     * inbound ChannelData can be routed (RFC 8656 §12.5/§13).
     * @param {number} channel_number - channel number (0x4000–0x4FFF).
     * @param {Address|string} peer - peer address (string = IP, port 0).
     * @param {requestCallback} [cb] - fires on the response.
     */
    channelBind: function(channel_number, peer, cb) {
      var p = typeof peer === "string" ? { ip: peer, port: 0 } : peer;
      send_client_request(METHOD.CHANNEL_BIND, [
        { type: ATTR.CHANNEL_NUMBER, value: channel_number },
        { type: ATTR.XOR_PEER_ADDRESS, value: p }
      ], cb);
    },
    /**
     * Send a SEND indication (RFC 8656 §11) — application data to a peer
     * via the relay. Fire-and-forget: no response, no callback.
     * @param {Address|string} peer - peer address.
     * @param {Uint8Array|Buffer} data - application payload.
     */
    send: function(peer, data) {
      var p = typeof peer === "string" ? { ip: peer, port: 0 } : peer;
      send_indication(METHOD.SEND, [
        { type: ATTR.XOR_PEER_ADDRESS, value: p },
        { type: ATTR.DATA, value: data }
      ]);
    },
    // RFC 6062 — TCP relay
    /**
     * Send a CONNECT request (RFC 6062 §5) — establish a TCP connection
     * to a peer through the relay. The callback fires on the CONNECT
     * response (the success message carries the CONNECTION-ID attribute).
     * @param {Address|string} peer - peer address.
     * @param {requestCallback} [cb] - fires on the response.
     */
    connect: function(peer, cb) {
      var p = typeof peer === "string" ? { ip: peer, port: 0 } : peer;
      send_client_request(METHOD.CONNECT, [
        { type: ATTR.XOR_PEER_ADDRESS, value: p }
      ], cb);
    },
    /**
     * Send a CONNECTION-BIND request (RFC 6062 §6) — enable peer→client
     * data flow over an established TCP-relay connection.
     * @param {number} connectionId - the CONNECTION-ID from CONNECT.
     * @param {requestCallback} [cb] - fires on the response.
     */
    connectionBind: function(connectionId, cb) {
      send_client_request(METHOD.CONNECTION_BIND, [
        { type: ATTR.CONNECTION_ID, value: connectionId }
      ], cb);
    },
    /**
     * Enable auto-refresh of the allocation (lifetime − 60 s), peer
     * permissions (every 4 min) and channel bindings (every 9 min).
     */
    enableAutoRefresh: function() {
      enable_auto_refresh();
    },
    /**
     * Schedule a permission refresh (call after `create_permission:success`).
     * @param {Address[]} peers - the permitted peers.
     */
    schedulePermissionRefresh: function(peers) {
      schedule_permission_refresh(peers);
    },
    /**
     * Schedule a channel rebind (call after `channel_bind:success`).
     * @param {number} channel - channel number.
     * @param {Address|string} peer - bound peer.
     */
    scheduleChannelRefresh: function(channel, peer) {
      schedule_channel_refresh(channel, peer);
    }
  };
  for (var k in api) {
    if (Object.prototype.hasOwnProperty.call(api, k)) this[k] = api[k];
  }
  return this;
}
var session_default = Session;

// src/socket.js
function toBuffer(u) {
  if (Buffer.isBuffer(u)) return u;
  return Buffer.from(u.buffer, u.byteOffset, u.byteLength);
}
function toMsg(d) {
  if (Buffer.isBuffer(d) || d instanceof Uint8Array) return d;
  if (d instanceof ArrayBuffer) return new Uint8Array(d);
  if (d && d.buffer) return new Uint8Array(d.buffer, d.byteOffset, d.byteLength);
  return d;
}
function resolveConnectDTLS(options, cb) {
  if (typeof options.connectDTLS === "function") return cb(null, options.connectDTLS);
  if (options.lemonTls && typeof options.lemonTls.connectDTLS === "function") {
    return cb(null, options.lemonTls.connectDTLS);
  }
  import("lemon-tls").then(function(m) {
    var fn = m.connectDTLS || m.default && m.default.connectDTLS;
    if (typeof fn !== "function") return cb(new Error("lemon-tls has no connectDTLS export"));
    cb(null, fn);
  }).catch(function() {
    cb(new Error("DTLS transport requires lemon-tls. Install it (npm i lemon-tls) or pass options.connectDTLS / options.lemonTls."));
  });
}
function Socket(options) {
  if (!(this instanceof Socket)) return new Socket(options);
  options = options || {};
  var ev = new EventEmitter();
  var self = this;
  var context = {
    options,
    isServer: !!options.isServer,
    destroyed: false,
    // Internal Session
    session: options.session || new session_default({
      isServer: !!options.isServer,
      software: options.software || null,
      authMech: options.authMech || "none",
      realm: options.realm || null,
      credentials: options.credentials || {},
      secret: options.secret || null,
      username: options.username || null,
      password: options.password || null,
      source: options.source || null,
      localAddress: options.localAddress || null,
      relayIp: options.relayIp || null,
      externalIp: options.externalIp || null,
      portRange: options.portRange || [49152, 65535],
      maxAllocateLifetime: options.maxAllocateLifetime || 3600,
      defaultAllocateLifetime: options.defaultAllocateLifetime || 600,
      secureStun: options.secureStun || false,
      checkOriginConsistency: options.checkOriginConsistency || false,
      allowLoopback: options.allowLoopback || false,
      allowMulticast: options.allowMulticast || false,
      // Client-side retransmission: RFC 8489 §6.2.1 requires RTO-based
      // retransmission for unreliable datagram transports (UDP/DTLS) and a
      // single Ti timeout for reliable ones (TCP/TLS/WS, RFC 8489 §6.2.2).
      // Forwarded from Socket options — connect() computes the default.
      rto: options.rto !== void 0 ? options.rto : null,
      tcpTimeout: options.tcpTimeout !== void 0 ? options.tcpTimeout : 39500,
      // RFC 8489 §7: skip FINGERPRINT over TLS/DTLS (wss = WebSocket over TLS)
      useFingerprint: options.useFingerprint !== void 0 ? options.useFingerprint : options.transportType !== "tls" && options.transportType !== "dtls" && options.transportType !== "wss"
    }),
    // Server-side: function to send data back to client (provided by Server)
    // signature: send(buf)
    sendToClient: options.send || null,
    // Client-side: transport socket to TURN server
    transport: options.transport || null,
    // udp socket, tcp socket, or tls socket
    transportType: options.transportType || "udp",
    // 'udp' | 'tcp' | 'tls'
    // Client-side: server address
    serverHost: options.server || options.host || null,
    serverPort: options.port || 3478,
    // Server-side: relay socket (created on allocate)
    relaySocket: null,
    relayAddress: null,
    // { ip, port } after bind
    // Server-side: reservation tokens (RFC 5766 §14.9).
    // A reserved port must be claimable from a NEW allocation — i.e. from a
    // DIFFERENT 5-tuple — so the map is shared across all client Sockets:
    // Server passes one shared object via options.reservations. A standalone
    // Socket (no Server) falls back to a private map and owns its cleanup.
    // Entry shape: tokenHex → { socket, timer } (timer = 30s expiry, §14.9).
    reservations: options.reservations || {},
    ownsReservations: !options.reservations,
    // Server-side: TCP relay connections (RFC 6062)
    tcpPeerConnections: {},
    // connectionId → net.Socket
    // Server-side: secondary address for NAT detection (RFC 5780)
    secondaryAddress: options.secondaryAddress || null,
    secondarySend: options.secondarySend || null,
    // TCP framing buffer (for TCP/TLS transports)
    tcpBuffer: null
  };
  var session = context.session;
  function feed(data) {
    if (context.destroyed) return;
    session.message(data);
  }
  function bindTransport() {
    if (!context.transport) return;
    if (context.transportType === "udp") {
      context.transport.on("message", function(msg) {
        if (context.destroyed) return;
        session.message(msg);
      });
      context.transport.on("error", function(err) {
        ev.emit("error", err);
      });
      context.transport.on("close", function() {
        ev.emit("close");
      });
    } else if (context.transportType === "dtls") {
      context.transport.on("data", function(d) {
        if (context.destroyed) return;
        session.message(toMsg(d));
      });
      context.transport.on("error", function(err) {
        ev.emit("error", err);
      });
      context.transport.on("close", function() {
        ev.emit("close");
      });
    } else if (context.transportType === "ws" || context.transportType === "wss") {
      context.transport.binaryType = "arraybuffer";
      context.transport.onmessage = function(event) {
        if (context.destroyed) return;
        var d = event.data;
        var frame = d instanceof ArrayBuffer ? new Uint8Array(d) : Buffer.isBuffer(d) ? d : d && d.buffer ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength) : d;
        session.message(frame);
      };
      context.transport.onerror = function(e) {
        ev.emit("error", e && e.error ? e.error : new Error("WebSocket error"));
      };
      context.transport.onclose = function() {
        ev.emit("close");
      };
    } else {
      let compactBuffer = function() {
        if (_tcpChunks.length > 1) {
          _tcpChunks = [Buffer.concat(_tcpChunks)];
        }
        return _tcpChunks[0] || Buffer.alloc(0);
      }, parseTcpFrames = function() {
        while (_tcpLen >= 4) {
          var buf = compactBuffer();
          var msgLen = stun_stream_frame_length(buf, 0, _tcpLen);
          if (msgLen === -1) {
            _tcpChunks = [buf.slice(1)];
            _tcpLen -= 1;
            continue;
          }
          if (msgLen === 0 || _tcpLen < msgLen) break;
          var frame = buf.slice(0, msgLen);
          _tcpChunks = [buf.slice(msgLen)];
          _tcpLen -= msgLen;
          session.message(frame);
        }
      };
      var _tcpChunks = [];
      var _tcpLen = 0;
      context.transport.on("data", function(chunk) {
        if (context.destroyed) return;
        _tcpChunks.push(chunk);
        _tcpLen += chunk.length;
        parseTcpFrames();
      });
      context.transport.on("error", function(err) {
        ev.emit("error", err);
      });
      context.transport.on("close", function() {
        ev.emit("close");
      });
    }
  }
  session.on("message", function(buf) {
    if (context.destroyed) return;
    if (context.sendToClient) {
      context.sendToClient(buf);
    } else if (!context.isServer) {
      sendToServer(buf);
    }
  });
  function sendToServer(buf) {
    if (!context.transport || context.destroyed) return;
    if (context.transportType === "udp") {
      var msg = toBuffer(buf);
      context.transport.send(msg, 0, msg.length, context.serverPort, context.serverHost, function(err) {
        if (err) ev.emit("error", err);
      });
    } else if (context.transportType === "ws" || context.transportType === "wss") {
      if (context.transport.readyState === 1) {
        context.transport.send(toBuffer(buf));
      }
    } else if (context.transportType === "dtls") {
      context.transport.send(toBuffer(buf));
    } else {
      context.transport.write(toBuffer(buf));
    }
  }
  session.on("allocate", function(alloc) {
    if (!context.isServer) return;
    alloc._confirmed = true;
    allocateRelayPort(alloc, function(err, relaySocket, address, reservationToken) {
      if (err) {
        if (alloc.requestedFamily === FAMILY.IPV6 && !err.code) {
          err = { code: 440, message: err.message || "Address Family not Supported" };
        }
        if (alloc.reject) alloc.reject(err);
        else ev.emit("error", err);
        return;
      }
      context.relaySocket = relaySocket;
      context.relayAddress = address;
      if (alloc.confirm) {
        alloc.confirm(address, reservationToken ? { reservationToken } : null);
      }
      ev.emit("allocate", alloc);
    });
  });
  session.on("allocate:expired", function(alloc) {
    if (context.relaySocket) {
      try {
        context.relaySocket.close();
      } catch (e) {
      }
      context.relaySocket = null;
      context.relayAddress = null;
    }
    ev.emit("allocate:expired", alloc);
  });
  function allocateRelayPort(alloc, cb) {
    var relay_ip = context.options.relayIp || "0.0.0.0";
    var external_ip = context.options.externalIp || relay_ip;
    if (external_ip === "0.0.0.0" || external_ip === "::") {
      var la = session.context.localAddress;
      if (la && la.ip && la.ip !== "0.0.0.0" && la.ip !== "::" && !la.ip.startsWith("127.") && la.ip !== "::1") {
        external_ip = la.ip;
      } else {
        var ifaces = builtins_default.networkInterfaces();
        var keys = Object.keys(ifaces);
        for (var ki = 0; ki < keys.length; ki++) {
          var addrs = ifaces[keys[ki]];
          for (var ai = 0; ai < addrs.length; ai++) {
            if (addrs[ai].family === "IPv4" && !addrs[ai].internal) {
              external_ip = addrs[ai].address;
              break;
            }
          }
          if (external_ip !== "0.0.0.0") break;
        }
        if (external_ip === "0.0.0.0") external_ip = "127.0.0.1";
      }
    }
    var min_port = context.options.portRange ? context.options.portRange[0] : 49152;
    var max_port = context.options.portRange ? context.options.portRange[1] : 65535;
    if (context.options.relayCallback) {
      var relay_info = {
        username: alloc.username,
        source: session.context.source,
        requestedFamily: alloc.requestedFamily
      };
      context.options.relayCallback(relay_info, function(config) {
        if (config) {
          if (config.ip) relay_ip = config.ip;
          if (config.externalIp) external_ip = config.externalIp;
          if (config.portRange) {
            min_port = config.portRange[0];
            max_port = config.portRange[1];
          }
        }
        doAllocate();
      });
      return;
    }
    doAllocate();
    function doAllocate() {
      var family = alloc.requestedFamily === FAMILY.IPV6 ? "udp6" : "udp4";
      var need_even = alloc.evenPort != null;
      var need_reserve = !!(alloc.evenPort && (alloc.evenPort === true || alloc.evenPort.reserve));
      var attempts = 0;
      var max_attempts = 100;
      function tryBind() {
        if (attempts >= max_attempts) {
          return cb(new Error("No available relay port in range"));
        }
        attempts++;
        var port;
        if (need_even) {
          port = min_port + Math.floor(Math.random() * ((max_port - min_port) / 2)) * 2;
          if (port % 2 !== 0) port++;
        } else {
          port = min_port + Math.floor(Math.random() * (max_port - min_port));
        }
        var sock = builtins_default.createSocket(family);
        function onBindError() {
          try {
            sock.close();
          } catch (e) {
          }
          tryBind();
        }
        sock.once("error", onBindError);
        sock.bind({ address: relay_ip, port, exclusive: true }, function() {
          sock.removeListener("error", onBindError);
          var addr = sock.address();
          bindRelaySocket(sock);
          if (need_reserve) {
            let onReserveBindError = function() {
              try {
                sock.close();
              } catch (e) {
              }
              try {
                reserveSock.close();
              } catch (e) {
              }
              tryBind();
            };
            var reserveSock = builtins_default.createSocket(family);
            reserveSock.once("error", onReserveBindError);
            reserveSock.bind({ address: relay_ip, port: port + 1, exclusive: true }, function() {
              reserveSock.removeListener("error", onReserveBindError);
              reserveSock.on("error", function(err) {
                ev.emit("error", err);
              });
              var token = new Uint8Array(crypto_default.randomBytes(8));
              var tokenHex = Buffer.from(token).toString("hex");
              var ttl = setTimeout(function() {
                var entry2 = context.reservations[tokenHex];
                if (!entry2) return;
                delete context.reservations[tokenHex];
                try {
                  entry2.socket.close();
                } catch (e) {
                }
              }, 3e4);
              if (ttl.unref) ttl.unref();
              context.reservations[tokenHex] = { socket: reserveSock, timer: ttl };
              cb(null, sock, { ip: external_ip, port: addr.port }, token);
            });
            return;
          }
          cb(null, sock, { ip: external_ip, port: addr.port });
        });
      }
      if (alloc.reservationToken) {
        var token_hex = Buffer.from(alloc.reservationToken).toString("hex");
        var entry = context.reservations[token_hex];
        if (entry) {
          delete context.reservations[token_hex];
          if (entry.timer) clearTimeout(entry.timer);
          var reserved = entry.socket;
          bindRelaySocket(reserved);
          var raddr = reserved.address();
          cb(null, reserved, { ip: external_ip, port: raddr.port });
          return;
        }
        return cb(new Error("Invalid reservation token"));
      }
      tryBind();
    }
  }
  function check_hook(name, info) {
    if (ev.listenerCount(name) === 0) return true;
    var allowed = true;
    ev.emit(name, info, function(result) {
      allowed = !!result;
    });
    return allowed;
  }
  function errnoToIcmp(err, peerIp) {
    if (!err || !err.code) return null;
    var v6 = peerIp && peerIp.indexOf(":") >= 0;
    switch (err.code) {
      case "ECONNREFUSED":
        return v6 ? { type: 1, code: 4, data: 0 } : { type: 3, code: 3, data: 0 };
      // port unreachable
      case "EHOSTUNREACH":
        return v6 ? { type: 1, code: 3, data: 0 } : { type: 3, code: 1, data: 0 };
      // host unreachable
      case "ENETUNREACH":
        return v6 ? { type: 1, code: 0, data: 0 } : { type: 3, code: 0, data: 0 };
      // net unreachable
      case "EMSGSIZE":
        return v6 ? { type: 2, code: 0, data: 0 } : { type: 3, code: 4, data: 0 };
      // frag needed / too big
      default:
        return null;
    }
  }
  function reportRelaySendError(peer, err) {
    var icmp = errnoToIcmp(err, peer && peer.ip);
    if (icmp) {
      try {
        session.sendIcmpError(peer, icmp);
      } catch (e) {
        ev.emit("error", e);
      }
      ev.emit("icmpError", { type: icmp.type, code: icmp.code, peer, error: err });
    } else {
      ev.emit("error", err);
    }
  }
  function bindRelaySocket(sock) {
    sock.on("message", function(data, rinfo) {
      if (context.destroyed) return;
      var from = { ip: rinfo.address, port: rinfo.port };
      if (!session.hasPermission(from.ip)) return;
      if (ev.listenerCount("beforeData") > 0 && !check_hook("beforeData", {
        peer: from,
        source: session.context.source,
        username: session.getAllocation() ? session.getAllocation().username : null,
        size: data.length,
        direction: "inbound"
      })) return;
      session.context.bytesIn += data.length;
      var channel = session.getChannelByPeer(from.ip, from.port);
      if (channel !== null) {
        session.sendChannelData(channel, data);
      } else {
        session.sendData(from, data);
      }
      if (ev.listenerCount("onRelayed") > 0) ev.emit("onRelayed", {
        direction: "inbound",
        peer: from,
        source: session.context.source,
        username: session.getAllocation() ? session.getAllocation().username : null,
        size: data.length,
        channel
      });
    });
    sock.on("error", function(err) {
      if (context.destroyed) return;
      var icmp = errnoToIcmp(err);
      if (icmp) ev.emit("icmpError", { type: icmp.type, code: icmp.code, peer: null, error: err });
      else ev.emit("error", err);
    });
  }
  session.on("relay", function(peer, data) {
    relayToPeer(peer, data, null, "Send indication");
  });
  session.on("data", function(peer, data, channel) {
    relayToPeer(peer, data, channel, "ChannelData");
  });
  function relayToPeer(peer, data, channel, via) {
    if (context.destroyed) return;
    var alloc = session.getAllocation();
    var isTcpAlloc = alloc && alloc.transport === TRANSPORT.TCP;
    if (isTcpAlloc) {
      var conn = getTcpConnectionForPeer(peer);
      if (!conn) return;
      conn.write(toBuffer(data), function(err) {
        if (err) ev.emit("error", err);
      });
    } else {
      if (!context.relaySocket) return;
      var out = toBuffer(data);
      context.relaySocket.send(out, 0, out.length, peer.port, peer.ip, function(err) {
        if (err) reportRelaySendError(peer, err);
      });
    }
    if (ev.listenerCount("onRelayed") > 0) ev.emit("onRelayed", {
      direction: "outbound",
      peer,
      source: session.context.source,
      username: session.getAllocation() ? session.getAllocation().username : null,
      size: data.length,
      channel,
      via
    });
  }
  function getTcpConnectionForPeer(peer) {
    var tcpConns = session.context && session.context.tcpConnections;
    if (!tcpConns) return null;
    var ids = Object.keys(tcpConns);
    for (var i = 0; i < ids.length; i++) {
      var entry = tcpConns[ids[i]];
      if (entry && entry.peer && entry.state === "established" && entry.peer.ip === peer.ip && entry.peer.port === peer.port) {
        return context.tcpPeerConnections[ids[i]] || null;
      }
    }
    return null;
  }
  session.on("connect_peer", function(connectionId, peer, cb) {
    if (context.destroyed) {
      cb(new Error("Socket destroyed"));
      return;
    }
    var settled = false;
    var conn = builtins_default.connect({ host: peer.ip, port: peer.port }, function() {
      if (settled) return;
      settled = true;
      context.tcpPeerConnections[connectionId] = conn;
      cb(null);
    });
    conn.on("error", function(err) {
      if (settled) {
        delete context.tcpPeerConnections[connectionId];
        return;
      }
      settled = true;
      delete context.tcpPeerConnections[connectionId];
      cb(err);
    });
    conn.setTimeout(1e4, function() {
      if (settled) return;
      settled = true;
      conn.destroy();
      delete context.tcpPeerConnections[connectionId];
      cb(new Error("Connection timeout"));
    });
  });
  session.on("connection_bind", function(connectionId, peer, cb) {
    var conn = context.tcpPeerConnections[connectionId];
    if (!conn) {
      cb(new Error("No connection for ID"));
      return;
    }
    conn.on("data", function(data) {
      if (context.destroyed) return;
      session.sendData(peer, data);
    });
    conn.on("close", function() {
      delete context.tcpPeerConnections[connectionId];
    });
    cb(null);
  });
  session.on("change_request", function(msg, change, response_attrs) {
    var result = encode_message({
      method: METHOD.BINDING,
      cls: CLASS.SUCCESS,
      transactionId: msg.transactionId,
      attributes: response_attrs
    });
    if (!context.secondarySend) {
      if (context.sendToClient) context.sendToClient(to_buffer(result.buf));
      return;
    }
    context.secondarySend(result.buf, change);
  });
  function connect2(cb) {
    if (context.isServer) return;
    if (cb !== void 0 && typeof cb !== "function") {
      ev.emit("error", new TypeError("Socket.connect(cb): cb must be a function, got " + typeof cb));
      return;
    }
    function _preErr(err) {
      ev.emit("error", err);
    }
    if (context.transportType === "udp") {
      var family = context.serverHost && context.serverHost.indexOf(":") >= 0 ? "udp6" : "udp4";
      context.transport = builtins_default.createSocket(family);
      context.transport.bind(0, function() {
        bindTransport();
        if (cb) cb();
        ev.emit("connect");
      });
    } else if (context.transportType === "tcp") {
      context.transport = builtins_default.connect({
        host: context.serverHost,
        port: context.serverPort
      }, function() {
        if (typeof context.transport.off === "function") context.transport.off("error", _preErr);
        bindTransport();
        if (cb) cb();
        ev.emit("connect");
      });
      context.transport.on("error", _preErr);
    } else if (context.transportType === "tls") {
      var isIpHost = /^\d+\.\d+\.\d+\.\d+$/.test(context.serverHost) || context.serverHost.indexOf(":") >= 0;
      context.transport = builtins_default.connect({
        host: context.serverHost,
        port: context.serverPort,
        servername: !isIpHost && (options.servername || context.serverHost) || void 0,
        rejectUnauthorized: options.rejectUnauthorized !== false,
        ca: options.ca || void 0,
        SNICallback: options.SNICallback || void 0
      }, function() {
        if (typeof context.transport.off === "function") context.transport.off("error", _preErr);
        bindTransport();
        if (cb) cb();
        ev.emit("connect");
      });
      context.transport.on("error", _preErr);
    } else if (context.transportType === "ws" || context.transportType === "wss") {
      var WS = options.WebSocket || (typeof WebSocket !== "undefined" ? WebSocket : null) || (typeof globalThis !== "undefined" ? globalThis.WebSocket : null);
      if (!WS) {
        ev.emit("error", new Error(
          'WebSocket transport requires a global WebSocket (Node >= 22) or options.WebSocket (e.g. the "ws" package).'
        ));
        return;
      }
      var scheme = context.transportType === "wss" ? "wss" : "ws";
      var path = options.wsPath || "/";
      var hostPart = context.serverHost && context.serverHost.indexOf(":") >= 0 ? "[" + context.serverHost + "]" : context.serverHost;
      var url = options.wsUrl || scheme + "://" + hostPart + ":" + context.serverPort + path;
      var wsOpts;
      if (context.transportType === "wss") {
        wsOpts = {
          rejectUnauthorized: options.rejectUnauthorized !== false,
          ca: options.ca || void 0,
          servername: options.servername || context.serverHost
        };
      }
      try {
        context.transport = wsOpts ? new WS(url, wsOpts) : new WS(url);
      } catch (e) {
        ev.emit("error", e);
        return;
      }
      context.transport.binaryType = "arraybuffer";
      var _opened = false;
      context.transport.onopen = function() {
        if (_opened) return;
        _opened = true;
        bindTransport();
        if (cb) cb();
        ev.emit("connect");
      };
    } else if (context.transportType === "dtls") {
      resolveConnectDTLS(options, function(err, connectDTLS) {
        if (err) {
          ev.emit("error", err);
          return;
        }
        var dsock;
        try {
          dsock = connectDTLS({
            host: context.serverHost,
            port: context.serverPort,
            servername: options.servername || context.serverHost,
            rejectUnauthorized: options.rejectUnauthorized !== false,
            ca: options.ca || void 0,
            alpnProtocols: options.alpnProtocols || ["stun.turn", "stun.nat-discovery"],
            minVersion: options.minVersion || "DTLSv1.2",
            maxVersion: options.maxVersion || "DTLSv1.3",
            mtu: options.mtu
          });
        } catch (e) {
          ev.emit("error", e);
          return;
        }
        context.transport = dsock;
        function preErr(e) {
          ev.emit("error", e);
        }
        var _connected = false;
        function onConn() {
          if (_connected) return;
          _connected = true;
          if (typeof dsock.off === "function") {
            dsock.off("connect", onConn);
            dsock.off("error", preErr);
          }
          bindTransport();
          if (cb) cb();
          ev.emit("connect");
        }
        dsock.on("connect", onConn);
        dsock.on("error", preErr);
      });
    }
  }
  session.on("error", function(err) {
    ev.emit("error", err);
  });
  session.on("success", function(msg) {
    ev.emit("success", msg);
  });
  session.on("error_response", function(msg, err) {
    ev.emit("error_response", msg, err);
  });
  var method_names = [
    "binding",
    "allocate",
    "refresh",
    "create_permission",
    "channel_bind",
    "connect",
    "connection_bind"
  ];
  for (var mn = 0; mn < method_names.length; mn++) {
    (function(name) {
      session.on(name + ":success", function(msg) {
        ev.emit(name + ":success", msg);
      });
      session.on(name + ":error", function(msg, err) {
        ev.emit(name + ":error", msg, err);
      });
    })(method_names[mn]);
  }
  session.on("data", function(peer, data, channel) {
    if (!context.isServer) {
      ev.emit("data", peer, data, channel);
    }
  });
  session.on("icmp", function(peer, icmp) {
    if (!context.isServer) {
      ev.emit("icmp", peer, icmp);
    }
  });
  function close() {
    if (context.destroyed) return;
    context.destroyed = true;
    session.close();
    if (context.relaySocket) {
      try {
        context.relaySocket.close();
      } catch (e) {
      }
      context.relaySocket = null;
    }
    if (context.ownsReservations) {
      var rkeys = Object.keys(context.reservations);
      for (var i = 0; i < rkeys.length; i++) {
        var rentry = context.reservations[rkeys[i]];
        if (rentry && rentry.timer) clearTimeout(rentry.timer);
        try {
          (rentry && rentry.socket ? rentry.socket : rentry).close();
        } catch (e) {
        }
        delete context.reservations[rkeys[i]];
      }
    }
    var ckeys = Object.keys(context.tcpPeerConnections);
    for (var j = 0; j < ckeys.length; j++) {
      try {
        context.tcpPeerConnections[ckeys[j]].destroy();
      } catch (e) {
      }
    }
    context.tcpPeerConnections = {};
    if (!context.isServer && context.transport) {
      if (context.transportType === "udp") {
        try {
          context.transport.close();
        } catch (e) {
        }
      } else if (context.transportType === "ws" || context.transportType === "wss") {
        try {
          context.transport.close();
        } catch (e) {
        }
      } else if (context.transportType === "dtls") {
        try {
          context.transport.close();
        } catch (e) {
        }
      } else {
        try {
          context.transport.end();
        } catch (e) {
        }
      }
    }
    ev.emit("close");
  }
  var api = {
    /** Raw internal context — advanced use only. @type {object} */
    context,
    /** `true` when this Socket acts as a server. @type {boolean} */
    isServer: context.isServer,
    /**
     * Subscribe to a socket event (e.g. `allocate:success`,
     * `data`, `timeout`, `error`).
     * @param {string} name - event name.
     * @param {Function} fn - listener.
     * @returns {Socket} this — for chaining.
     */
    on: function(name, fn) {
      ev.on(name, fn);
    },
    /**
     * Unsubscribe from a socket event.
     * @param {string} name - event name.
     * @param {Function} fn - listener.
     * @returns {Socket} this — for chaining.
     */
    off: function(name, fn) {
      ev.off(name, fn);
    },
    /**
     * Feed incoming data (server-side, called by {@link module:server}).
     * @param {Uint8Array|Buffer} buf - raw bytes from the client.
     */
    feed,
    /**
     * Connect to the TURN server (client-side). The callback fires once
     * the transport is connected — send requests afterwards.
     * @param {Function} [cb] - `() => void`.
     */
    connect: connect2,
    /**
     * The internal {@link module:session.Session}.
     * @returns {Session}
     */
    getSession: function() {
      return session;
    },
    /** Close the socket and release all resources. */
    close,
    // ---- Session passthrough (server-side) ----
    /**
     * Add a static credential.
     * @param {string} u - username.
     * @param {string} p - password.
     */
    addUser: function(u, p) {
      session.addUser(u, p);
    },
    /**
     * Remove a static credential.
     * @param {string} u - username.
     */
    removeUser: function(u) {
      session.removeUser(u);
    },
    /** Patch session context. @param {object} opts - partial patch. */
    set_context: function(opts) {
      session.set_context(opts);
    },
    /**
     * Check whether a peer IP has a live permission.
     * @param {string} ip - peer IP.
     * @returns {boolean}
     */
    hasPermission: function(ip) {
      return session.hasPermission(ip);
    },
    /**
     * Resolve a channel number to its bound peer.
     * @param {number} n - channel number.
     * @returns {Address|null}
     */
    getPeerByChannel: function(n) {
      return session.getPeerByChannel(n);
    },
    /**
     * Resolve a peer address to its bound channel number.
     * @param {string} ip - peer IP.
     * @param {number} port - peer port.
     * @returns {number|null}
     */
    getChannelByPeer: function(ip, port) {
      return session.getChannelByPeer(ip, port);
    },
    /**
     * The current allocation record.
     * @returns {Allocation|null}
     */
    getAllocation: function() {
      return session.getAllocation();
    },
    /**
     * The bound relay address (server-side, after allocate).
     * @returns {Address|null}
     */
    getRelayAddress: function() {
      return context.relayAddress;
    },
    // ---- Client-side convenience ----
    /**
     * Send a BINDING request.
     * @param {Array<AttributeInput>} [attrs] - attributes.
     * @param {requestCallback} [cb] - fires on the response.
     */
    binding: function(attrs2, cb) {
      session.binding(attrs2, cb);
    },
    /**
     * Send an ALLOCATE request (see
     * {@link module:session.Session#allocate} for the options).
     * @param {object} [opts] - allocation options.
     * @param {requestCallback} [cb] - fires on the response.
     */
    allocate: function(opts, cb) {
      session.allocate(opts, cb);
    },
    /**
     * Send a REFRESH request.
     * @param {number} [lifetime] - lifetime in seconds (0 = delete).
     * @param {requestCallback} [cb] - fires on the response.
     */
    refresh: function(lifetime, cb) {
      session.refresh(lifetime, cb);
    },
    /**
     * Send a CREATE_PERMISSION request.
     * @param {Address|Address[]} peers - peer(s) to permit.
     * @param {requestCallback} [cb] - fires on the response.
     */
    createPermission: function(peers, cb) {
      session.createPermission(peers, cb);
    },
    /**
     * Send a CHANNEL_BIND request.
     * @param {number} channel - channel number (0x4000–0x4FFF).
     * @param {Address|string} peer - peer address.
     * @param {requestCallback} [cb] - fires on the response.
     */
    channelBind: function(channel, peer, cb) {
      session.channelBind(channel, peer, cb);
    },
    /**
     * Send application data to a peer via a SEND indication.
     * @param {Address|string} peer - peer address.
     * @param {Uint8Array|Buffer} data - application payload.
     */
    send: function(peer, data) {
      session.send(peer, data);
    },
    /**
     * Send application data to a peer via ChannelData (requires a
     * channel binding).
     * @param {number} channel - bound channel number.
     * @param {Uint8Array|Buffer} data - application payload.
     */
    sendChannel: function(channel, data) {
      session.sendChannelData(channel, data);
    },
    // RFC 6062 — TCP relay (client-side)
    /**
     * Send a CONNECT request (RFC 6062 §5) — establish a TCP connection
     * to a peer through the relay.
     * @param {Address|string} peer - peer address.
     * @param {requestCallback} [cb] - fires on the response.
     */
    connectPeer: function(peer, cb) {
      session.connect(peer, cb);
    },
    /**
     * Send a CONNECTION-BIND request (RFC 6062 §6).
     * @param {number} connectionId - CONNECTION-ID from CONNECT.
     * @param {requestCallback} [cb] - fires on the response.
     */
    connectionBind: function(connectionId, cb) {
      session.connectionBind(connectionId, cb);
    }
  };
  for (var k in api) {
    if (Object.prototype.hasOwnProperty.call(api, k)) this[k] = api[k];
  }
  if (!context.isServer && context.transport) {
    bindTransport();
  }
  return this;
}
var socket_default = Socket;

// src/browser.js
if (typeof globalThis.Buffer === "undefined") {
  globalThis.Buffer = Buffer2;
}
function connect(uri, options, cb) {
  if (typeof options === "function") {
    cb = options;
    options = {};
  }
  options = options || {};
  const parsed = typeof uri === "string" ? parseUri(uri) : uri;
  if (!parsed) throw new Error("Invalid URI: " + uri);
  const transportType = parsed.transport === "ws" || parsed.transport === "wss" ? parsed.transport : parsed.secure ? "wss" : "ws";
  if (parsed.transport !== "ws" && parsed.transport !== "wss") {
    throw new Error(
      "browser build supports only ws/wss transports (got " + parsed.transport + "); UDP/TCP/TLS/DTLS TURN is available in the Node build (isomorphic-turn or isomorphic-turn/dist)"
    );
  }
  const socket = new socket_default({
    isServer: false,
    server: parsed.host,
    port: parsed.port,
    transportType,
    username: options.username || null,
    password: options.password || null,
    authMech: options.authMech || (options.username && options.password ? "long-term" : "none"),
    software: options.software || null,
    WebSocket: options.WebSocket || null,
    wsPath: options.wsPath || null,
    wsUrl: options.wsUrl || null
  });
  if (options.autoRefresh !== false) {
    socket.getSession().enableAutoRefresh();
  }
  socket.connect(function() {
    if (cb) cb(null, socket);
  });
  return socket;
}
var browser_default = { connect, wire: wire_exports, Socket: socket_default };
export {
  socket_default as Socket,
  connect,
  browser_default as default,
  wire_exports as wire
};
//# sourceMappingURL=isomorphic-turn.browser.mjs.map
