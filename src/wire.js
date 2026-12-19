import crypto from 'node:crypto';

/**
 * STUN/TURN wire protocol codec (RFC 5389 / 8489 / 8656).
 *
 * Binary message encode/decode, attribute codecs, MESSAGE-INTEGRITY
 * (SHA-1/SHA-256/SHA-384/SHA-512), FINGERPRINT (CRC-32), ChannelData,
 * STUN-over-stream framing (RFC 8489 §6.2.2), URI parsing (RFC 7064/7065),
 * SASLprep (RFC 4013) and credential-key derivation.
 *
 * Every STUN/TURN conversation in this library flows through this module:
 * the server ({@link module:server}), the per-connection transport state
 * ({@link module:session}), the network transport layer
 * ({@link module:socket}), and the ICE agent ({@link module:ice_agent})
 * all call {@link module:wire.encode_message} /
 * {@link module:wire.decode_message} on the hot path.
 *
 * @module wire
 * @see {@link https://www.rfc-editor.org/rfc/rfc8489|RFC 8489 — STUN}
 * @see {@link https://www.rfc-editor.org/rfc/rfc8656|RFC 8656 — TURN}
 * @see {@link https://www.rfc-editor.org/rfc/rfc5769|RFC 5769 — Test Vectors}
 */

/* ================================ Constants ================================ */

var _te = new TextEncoder();
var _td = new TextDecoder();

/**
 * STUN magic cookie (RFC 8489 §5) — fixed value `0x2112A442`.
 * @constant {number}
 */
var MAGIC_COOKIE = 0x2112A442;
/**
 * The magic cookie as a 4-byte big-endian array.
 * @constant {Uint8Array}
 */
var MAGIC_COOKIE_BUF = new Uint8Array([0x21, 0x12, 0xA4, 0x42]);
/**
 * Size of the STUN message header in bytes (RFC 8489 §5).
 * @constant {number}
 */
var HEADER_SIZE = 20;

/**
 * STUN message classes (RFC 8489 §5, 2-bit encoding inside the message type).
 * @constant {Object<string, number>}
 * @property {number} REQUEST - class 0b00 — a request (waits for a response).
 * @property {number} INDICATION - class 0b01 — an indication (no response).
 * @property {number} SUCCESS - class 0b10 — a success response.
 * @property {number} ERROR - class 0b11 — an error response.
 */
var CLASS = {
  REQUEST: 0x0000, INDICATION: 0x0010, SUCCESS: 0x0100, ERROR: 0x0110,
};

/**
 * IANA-registered STUN/TURN attribute types (RFC 8489 §14 / RFC 8656 §18).
 * Pass any of these to {@link module:wire.encode_message} in the
 * `attributes` array or read them from a decoded message's
 * {@link module:wire.decode_message} result via `getAttribute(type)`.
 * @constant {Object<string, number>}
 * @property {number} MAPPED_ADDRESS - 0x0001 — old non-XOR mapped address (RFC 3489).
 * @property {number} USERNAME - 0x0006 — long/short-term credential username.
 * @property {number} MESSAGE_INTEGRITY - 0x0008 — HMAC-SHA1 over the message.
 * @property {number} ERROR_CODE - 0x0009 — `{ code, reason }` error descriptor.
 * @property {number} UNKNOWN_ATTRIBUTES - 0x000A — types the server didn't understand.
 * @property {number} REALM - 0x0014 — long-term credential realm.
 * @property {number} NONCE - 0x0015 — long-term credential nonce.
 * @property {number} XOR_MAPPED_ADDRESS - 0x0020 — `{ ip, port, family }` mapped address.
 * @property {number} CHANNEL_NUMBER - 0x000C — TURN channel number (RFC 8656 §18.1).
 * @property {number} LIFETIME - 0x000D — allocation lifetime in seconds.
 * @property {number} XOR_PEER_ADDRESS - 0x0012 — peer transport address.
 * @property {number} DATA - 0x0013 — application data in a Send/Data indication.
 * @property {number} XOR_RELAYED_ADDRESS - 0x0016 — allocated relay address.
 * @property {number} EVEN_PORT - 0x0018 — even-port allocation request.
 * @property {number} REQUESTED_TRANSPORT - 0x0019 — relay transport protocol (17/6).
 * @property {number} DONT_FRAGMENT - 0x001A — set the DF bit on relay datagrams.
 * @property {number} RESERVATION_TOKEN - 0x0022 — 8-byte port reservation token.
 * @property {number} REQUESTED_ADDRESS_FAMILY - 0x0017 — 0x01 IPv4 / 0x02 IPv6.
 * @property {number} MESSAGE_INTEGRITY_SHA256 - 0x001C — HMAC-SHA256 integrity.
 * @property {number} PASSWORD_ALGORITHM - 0x001D — `{ algorithm, params }` chosen algo.
 * @property {number} USERHASH - 0x001E — SHA-256(username ":" realm) anonymity hash.
 * @property {number} PASSWORD_ALGORITHMS - 0x8002 — algorithms advertised by the server.
 * @property {number} CONNECTION_ID - 0x002A — RFC 6062 TCP-relay connection id.
 * @property {number} CHANGE_REQUEST - 0x0003 — RFC 5780 `{ changeIp, changePort }` NAT-test.
 * @property {number} PADDING - 0x0026 — RFC 5780 padding.
 * @property {number} RESPONSE_PORT - 0x0027 — RFC 5780 alternate response port.
 * @property {number} RESPONSE_ORIGIN - 0x802B — RFC 5780 source address of the response.
 * @property {number} OTHER_ADDRESS - 0x802C — RFC 5780 secondary server address.
 * @property {number} ADDITIONAL_ADDRESS_FAMILY - 0x8000 — RFC 8656 dual-stack allocation.
 * @property {number} ADDRESS_ERROR_CODE - 0x8001 — RFC 8656 per-family error.
 * @property {number} ICMP - 0x8004 — RFC 8656 §11.5 ICMP error payload.
 * @property {number} PRIORITY - 0x0024 — ICE candidate priority (RFC 8445).
 * @property {number} USE_CANDIDATE - 0x0025 — ICE regular nomination.
 * @property {number} ICE_CONTROLLED - 0x8029 — ICE role: controlled.
 * @property {number} ICE_CONTROLLING - 0x802A — ICE role: controlling.
 * @property {number} ACCESS_TOKEN - 0x001B — RFC 7635 OAuth access token.
 * @property {number} THIRD_PARTY_AUTHORIZATION - 0x802E — RFC 7635 authorization URL.
 * @property {number} ALTERNATE_DOMAIN - 0x8003 — RFC 8489 alternate server domain.
 * @property {number} CACHE_TIMEOUT - 0x8027 — RFC 5780 NAT-test cache hint.
 * @property {number} TRANSACTION_TRANSMIT_COUNTER - 0x8025 — RFC 7982 retransmission count.
 * @property {number} ECN_CHECK - 0x802D — RFC 6679 ECN.
 * @property {number} MOBILITY_TICKET - 0x8030 — RFC 8016 mobility ticket.
 * @property {number} ORIGIN - 0x802F — draft-ietf-tram-stun-origin multi-tenant origin.
 * @property {number} META_DTLS_IN_STUN - 0xC070 — Meta DTLS-in-STUN (vendor).
 * @property {number} META_DTLS_IN_STUN_ACK - 0xC071 — Meta DTLS-in-STUN ACK (vendor).
 * @property {number} CISCO_STUN_FLOWDATA - 0xC000 — Cisco flowdata (vendor).
 * @property {number} CISCO_WEBEX_FLOW_INFO - 0xC001 — Cisco Webex flow info (vendor).
 */
var ATTR = {
  MAPPED_ADDRESS: 0x0001, USERNAME: 0x0006, MESSAGE_INTEGRITY: 0x0008,
  ERROR_CODE: 0x0009, UNKNOWN_ATTRIBUTES: 0x000A, REALM: 0x0014,
  NONCE: 0x0015, XOR_MAPPED_ADDRESS: 0x0020,
  CHANNEL_NUMBER: 0x000C, LIFETIME: 0x000D, XOR_PEER_ADDRESS: 0x0012,
  DATA: 0x0013, XOR_RELAYED_ADDRESS: 0x0016, EVEN_PORT: 0x0018,
  REQUESTED_TRANSPORT: 0x0019, DONT_FRAGMENT: 0x001A, RESERVATION_TOKEN: 0x0022,
  REQUESTED_ADDRESS_FAMILY: 0x0017,

  // RFC 8489 (STUN-bis)
  MESSAGE_INTEGRITY_SHA256: 0x001C,
  PASSWORD_ALGORITHM:       0x001D,
  USERHASH:                 0x001E,
  PASSWORD_ALGORITHMS:      0x8002,

  // RFC 6062 (TCP relay)
  CONNECTION_ID: 0x002A,

  // RFC 5780 (NAT detection)
  CHANGE_REQUEST:  0x0003,
  PADDING:         0x0026,
  RESPONSE_PORT:   0x0027,
  RESPONSE_ORIGIN: 0x802B,
  OTHER_ADDRESS:   0x802C,

  // RFC 8656 (TURN-bis)
  ADDITIONAL_ADDRESS_FAMILY: 0x8000,
  ADDRESS_ERROR_CODE:        0x8001,
  ICMP:                      0x8004,

  // RFC 5245 (ICE)
  PRIORITY:        0x0024,
  USE_CANDIDATE:   0x0025,
  ICE_CONTROLLED:  0x8029,
  ICE_CONTROLLING: 0x802A,

  // RFC 7635 (Third-party / OAuth)
  ACCESS_TOKEN:               0x001B,
  THIRD_PARTY_AUTHORIZATION:  0x802E,

  // RFC 8489 (STUN-bis extras)
  ALTERNATE_DOMAIN: 0x8003,

  // RFC 5780 (NAT detection extras)
  CACHE_TIMEOUT: 0x8027,

  // RFC 7982 (retransmission counting)
  TRANSACTION_TRANSMIT_COUNTER: 0x8025,

  // RFC 6679 (ECN)
  ECN_CHECK: 0x802D,

  // RFC 8016 (Mobility)
  MOBILITY_TICKET: 0x8030,

  // Multi-tenant TURN (draft-ietf-tram-stun-origin)
  ORIGIN: 0x802F,

  // Meta (RFC pending)
  META_DTLS_IN_STUN:     0xC070,
  META_DTLS_IN_STUN_ACK: 0xC071,

  // Cisco
  CISCO_STUN_FLOWDATA:  0xC000,
  CISCO_WEBEX_FLOW_INFO: 0xC003,

  // Location-aware / Odin (Cisco-related)
  ENF_FLOW_DESCRIPTION: 0xC001,
  ENF_NETWORK_STATUS:   0xC002,

  // Citrix
  CITRIX_TRANSACTION_ID: 0xC056,

  // Google
  GOOG_NETWORK_INFO:              0xC057,
  GOOG_LAST_ICE_CHECK_RECEIVED:   0xC058,
  GOOG_MISC_INFO:                 0xC059,
  GOOG_OBSOLETE_1:                0xC05A,
  GOOG_CONNECTION_ID:             0xC05B,
  GOOG_DELTA:                     0xC05C,
  GOOG_DELTA_ACK:                 0xC05D,
  GOOG_DELTA_SYNC_REQ:            0xC05E,
  GOOG_MESSAGE_INTEGRITY_32:      0xC060,

  SOFTWARE: 0x8022, ALTERNATE_SERVER: 0x8023, FINGERPRINT: 0x8028,
};

/**
 * STUN/TURN methods (RFC 8489 §5 / RFC 8656 §5 / RFC 6062 / Google ext).
 * @constant {Object<string, number>}
 * @property {number} BINDING - 0x0001 — STUN binding (NAT discovery, ICE checks).
 * @property {number} ALLOCATE - 0x0003 — TURN allocation request.
 * @property {number} REFRESH - 0x0004 — allocation lifetime refresh / deallocate.
 * @property {number} SEND - 0x0006 — client → peer data indication.
 * @property {number} DATA - 0x0007 — server → client data indication.
 * @property {number} CREATE_PERMISSION - 0x0008 — install peer permissions.
 * @property {number} CHANNEL_BIND - 0x0009 — bind a channel number to a peer.
 * @property {number} CONNECT - 0x000A — RFC 6062 TCP-relay connect.
 * @property {number} CONNECTION_BIND - 0x000B — RFC 6062 connection bind.
 * @property {number} CONNECTION_ATTEMPT - 0x000C — RFC 6062 connection attempt.
 * @property {number} GOOG_PING - 0x0080 — Google extension ping.
 */
var METHOD = {
  BINDING: 0x0001, ALLOCATE: 0x0003, REFRESH: 0x0004,
  SEND: 0x0006, DATA: 0x0007, CREATE_PERMISSION: 0x0008, CHANNEL_BIND: 0x0009,
  // RFC 6062 — TCP relay
  CONNECT: 0x000A, CONNECTION_BIND: 0x000B, CONNECTION_ATTEMPT: 0x000C,
  // Google extension
  GOOG_PING: 0x080,
};

/**
 * STUN error response codes (RFC 8489 §14.8 / RFC 8656 §19 / RFC 6062 / RFC 8445).
 * @constant {Object<string, number>}
 */
var ERROR_CODE = {
  TRY_ALTERNATE: 300, BAD_REQUEST: 400, UNAUTHORIZED: 401, FORBIDDEN: 403,
  UNKNOWN_ATTRIBUTE: 420, ALLOCATION_MISMATCH: 437, STALE_NONCE: 438,
  ADDRESS_FAMILY_NOT_SUPPORTED: 440, WRONG_CREDENTIALS: 441,
  UNSUPPORTED_TRANSPORT: 442, PEER_ADDRESS_FAMILY_MISMATCH: 443,
  ALLOCATION_QUOTA: 486, SERVER_ERROR: 500, INSUFFICIENT_CAPACITY: 508,
  // RFC 6062
  CONNECTION_ALREADY_EXISTS: 446, CONNECTION_TIMEOUT_OR_FAILURE: 447,
  // RFC 5245 (ICE)
  ROLE_CONFLICT: 487,
  // RFC 8016 (Mobility)
  MOBILITY_FORBIDDEN: 405,
};

/**
 * Reason phrases keyed by {@link module:wire.ERROR_CODE} value.
 * @type {Record<number, string>}
 */
var ERROR_REASON = {};
ERROR_REASON[300] = 'Try Alternate';       ERROR_REASON[400] = 'Bad Request';
ERROR_REASON[401] = 'Unauthorized';        ERROR_REASON[403] = 'Forbidden';
ERROR_REASON[420] = 'Unknown Attribute';   ERROR_REASON[437] = 'Allocation Mismatch';
ERROR_REASON[438] = 'Stale Nonce';         ERROR_REASON[440] = 'Address Family not Supported';
ERROR_REASON[441] = 'Wrong Credentials';   ERROR_REASON[442] = 'Unsupported Transport Protocol';
ERROR_REASON[486] = 'Allocation Quota Reached';
ERROR_REASON[500] = 'Server Error';        ERROR_REASON[508] = 'Insufficient Capacity';
ERROR_REASON[443] = 'Peer Address Family Mismatch';
ERROR_REASON[446] = 'Connection Already Exists';
ERROR_REASON[447] = 'Connection Timeout or Failure';
ERROR_REASON[487] = 'Role Conflict';
ERROR_REASON[405] = 'Mobility Forbidden';

/**
 * Transport protocol numbers for the REQUESTED-TRANSPORT attribute and
 * allocation `transport` fields (RFC 8656 §18.8).
 * @constant {Object<string, number>}
 * @property {number} UDP - 17 — UDP relay (RFC 8656).
 * @property {number} TCP - 6 — TCP relay (RFC 6062).
 */
var TRANSPORT = { UDP: 17, TCP: 6 };

/**
 * Address family codes (RFC 8656 §18.6).
 * @constant {Object<string, number>}
 * @property {number} IPV4 - 0x01
 * @property {number} IPV6 - 0x02
 */
var FAMILY = { IPV4: 0x01, IPV6: 0x02 };

/**
 * Human-readable method names keyed by {@link module:wire.METHOD} value —
 * also the suffix used for client `:success` / `:error` events on
 * {@link module:socket.Socket} (e.g. `allocate:success`, `connect:success`).
 * @type {Record<number, string>}
 */
var METHOD_NAME = {};
METHOD_NAME[0x0001] = 'binding';    METHOD_NAME[0x0003] = 'allocate';
METHOD_NAME[0x0004] = 'refresh';    METHOD_NAME[0x0006] = 'send';
METHOD_NAME[0x0007] = 'data';       METHOD_NAME[0x0008] = 'create_permission';
METHOD_NAME[0x0009] = 'channel_bind';
METHOD_NAME[0x000A] = 'connect';    METHOD_NAME[0x000B] = 'connection_bind';
METHOD_NAME[0x000C] = 'connection_attempt';
METHOD_NAME[0x0080] = 'goog_ping';

/**
 * Human-readable class names keyed by {@link module:wire.CLASS} value.
 * @type {Record<number, string>}
 */
var CLASS_NAME = {};
CLASS_NAME[0x0000] = 'request';  CLASS_NAME[0x0010] = 'indication';
CLASS_NAME[0x0100] = 'success';  CLASS_NAME[0x0110] = 'error';


/* ========================= Binary helpers ================================= */

/**
 * Write a single unsigned byte (big-endian) into `buf` at `off`.
 * @param {Uint8Array|Buffer} buf - destination buffer.
 * @param {number} off - byte offset.
 * @param {number} v - value to write (masked to 8 bits).
 * @returns {number} the new offset (`off + 1`).
 */
function w_u8(buf, off, v)  { buf[off++] = v & 0xFF; return off; }

/**
 * Write a 16-bit unsigned integer (big-endian) into `buf` at `off`.
 * @param {Uint8Array|Buffer} buf - destination buffer.
 * @param {number} off - byte offset.
 * @param {number} v - value to write (masked to 16 bits).
 * @returns {number} the new offset (`off + 2`).
 */
function w_u16(buf, off, v) { buf[off++] = (v >>> 8) & 0xFF; buf[off++] = v & 0xFF; return off; }

/**
 * Write a 32-bit unsigned integer (big-endian) into `buf` at `off`.
 * @param {Uint8Array|Buffer} buf - destination buffer.
 * @param {number} off - byte offset.
 * @param {number} v - value to write (masked to 32 bits).
 * @returns {number} the new offset (`off + 4`).
 */
function w_u32(buf, off, v) { buf[off++] = (v >>> 24) & 0xFF; buf[off++] = (v >>> 16) & 0xFF; buf[off++] = (v >>> 8) & 0xFF; buf[off++] = v & 0xFF; return off; }

/**
 * Copy `b` into `buf` at `off`.
 * @param {Uint8Array|Buffer} buf - destination buffer.
 * @param {number} off - byte offset.
 * @param {Uint8Array|Buffer} b - bytes to copy.
 * @returns {number} the new offset (`off + b.length`).
 */
function w_bytes(buf, off, b) { buf.set(b, off); return off + b.length; }

/**
 * Read a single unsigned byte at `off`.
 * @param {Uint8Array|Buffer} buf - source buffer.
 * @param {number} off - byte offset.
 * @returns {[number, number]} `[value, newOffset]`.
 */
function r_u8(buf, off)  { return [buf[off++] >>> 0, off]; }

/**
 * Read a 16-bit unsigned integer (big-endian) at `off`.
 * @param {Uint8Array|Buffer} buf - source buffer.
 * @param {number} off - byte offset.
 * @returns {[number, number]} `[value, newOffset]`.
 */
function r_u16(buf, off) { return [((buf[off] << 8) | buf[off + 1]) >>> 0, off + 2]; }

/**
 * Read a 32-bit unsigned integer (big-endian) at `off`.
 * @param {Uint8Array|Buffer} buf - source buffer.
 * @param {number} off - byte offset.
 * @returns {[number, number]} `[value, newOffset]`.
 */
function r_u32(buf, off) { return [((buf[off] << 24) | (buf[off+1] << 16) | (buf[off+2] << 8) | buf[off+3]) >>> 0, off + 4]; }

/**
 * Read `n` bytes at `off`.
 * Always returns a plain `Uint8Array` — a copy when `buf` is a Buffer
 * (Buffer.slice is a view sharing memory; a copy detaches it so header
 * mutations in {@link module:wire.compute_integrity_hmac} can't leak).
 * @param {Uint8Array|Buffer} buf - source buffer.
 * @param {number} off - byte offset.
 * @param {number} n - number of bytes to read.
 * @returns {[Uint8Array, number]} `[bytes, newOffset]`.
 */
function r_bytes(buf, off, n) {
  var slice = buf.slice(off, off + n);
  // Buffer.slice is a view; detach by copying into a fresh Uint8Array.
  // Uint8Array.slice is already a copy, so this is a no-op in that case.
  return [Buffer.isBuffer(slice) ? new Uint8Array(slice) : slice, off + n];
}


/* ============================ Address helpers ============================== */

/**
 * Parse a dotted-quad IPv4 string into 4 raw bytes.
 * @param {string} str - e.g. `'192.0.2.1'`.
 * @returns {Uint8Array} 4 bytes, network byte order.
 */
function parse_ipv4(str) {
  var parts = str.split('.');
  var out = new Uint8Array(4);
  for (var i = 0; i < 4; i++) out[i] = parseInt(parts[i], 10) & 0xFF;
  return out;
}

/**
 * Format 4 raw IPv4 bytes as a dotted-quad string.
 * @param {Uint8Array|Buffer} buf - 4 bytes, network byte order.
 * @returns {string} e.g. `'192.0.2.1'`.
 */
function format_ipv4(buf) {
  return buf[0] + '.' + buf[1] + '.' + buf[2] + '.' + buf[3];
}

/**
 * Parse an IPv6 string (with `::` compression, RFC 5952) into 16 raw bytes.
 * @param {string} str - e.g. `'2001:db8::1'`.
 * @returns {Uint8Array} 16 bytes, network byte order.
 */
function parse_ipv6(str) {
  var halves = str.split('::');
  var left = halves[0] ? halves[0].split(':') : [];
  var right = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  var missing = 8 - left.length - right.length;
  var groups = [];
  for (var i = 0; i < left.length; i++) groups.push(left[i]);
  for (var j = 0; j < missing; j++) groups.push('0');
  for (var k = 0; k < right.length; k++) groups.push(right[k]);
  var out = new Uint8Array(16);
  for (var g = 0; g < 8; g++) {
    var val = parseInt(groups[g] || '0', 16);
    out[g * 2] = (val >>> 8) & 0xFF;
    out[g * 2 + 1] = val & 0xFF;
  }
  return out;
}

/**
 * Format 16 raw IPv6 bytes as a string, compressing the longest zero run
 * per RFC 5952.
 * @param {Uint8Array|Buffer} buf - 16 bytes, network byte order.
 * @returns {string} e.g. `'2001:db8::1'`.
 */
function format_ipv6(buf) {
  var groups = [];
  for (var i = 0; i < 16; i += 2) groups.push(((buf[i] << 8) | buf[i + 1]));

  // RFC 5952: find longest run of consecutive zero groups for :: compression
  var best_start = -1, best_len = 0, cur_start = -1, cur_len = 0;
  for (var j = 0; j < 8; j++) {
    if (groups[j] === 0) {
      if (cur_start < 0) cur_start = j;
      cur_len++;
      if (cur_len > best_len) { best_start = cur_start; best_len = cur_len; }
    } else {
      cur_start = -1; cur_len = 0;
    }
  }

  if (best_len < 2) {
    // No compression
    return groups.map(function(g) { return g.toString(16); }).join(':');
  }

  var parts = [];
  for (var k = 0; k < 8; k++) {
    if (k === best_start) { parts.push(''); if (k === 0) parts.push(''); continue; }
    if (k > best_start && k < best_start + best_len) continue;
    parts.push(groups[k].toString(16));
  }
  if (best_start + best_len === 8) parts.push('');
  return parts.join(':');
}

/**
 * Detect the address family of an IP string.
 * @param {string} ip - IPv4 or IPv6 address.
 * @returns {number} {@link module:wire.FAMILY}.IPV4 (0x01) or
 *   {@link module:wire.FAMILY}.IPV6 (0x02).
 */
function detect_family(ip) { return ip.indexOf(':') >= 0 ? FAMILY.IPV6 : FAMILY.IPV4; }


/* ========================== Message type encoding ========================== */

/**
 * Encode a `(method, class)` pair into the 16-bit STUN message type field
 * (RFC 8489 §5 — method and class bits are interleaved).
 * @param {number} method - a {@link module:wire.METHOD} value.
 * @param {number} cls - a {@link module:wire.CLASS} value.
 * @returns {number} the 16-bit wire type (e.g. BINDING+REQUEST → `0x0001`).
 * @see {@link module:wire.decode_type}
 */
function encode_type(method, cls) {
  var m = method & 0xFFF; var c = cls & 0x110;
  var c0 = (c >> 4) & 1; var c1 = (c >> 8) & 1;
  return ((m & 0x0F80) << 2) | (c1 << 8) | ((m & 0x0070) << 1) | (c0 << 4) | (m & 0x000F);
}

/**
 * Decode a 16-bit STUN message type field into its `(method, class)` pair.
 * @param {number} type - the raw wire type.
 * @returns {{method: number, cls: number}} decoded method and
 *   {@link module:wire.CLASS} values.
 * @see {@link module:wire.encode_type}
 */
function decode_type(type) {
  var c0 = (type >> 4) & 1; var c1 = (type >> 8) & 1;
  return { method: ((type & 0x3E00) >> 2) | ((type & 0x00E0) >> 1) | (type & 0x000F), cls: (c1 << 8) | (c0 << 4) };
}


/* ======================== Attribute encode/decode ========================== */

/**
 * Attribute codec pair: `encode(value, tid?)` returns the wire bytes and
 * `decode(data, tid?)` returns the decoded value. The `tid` argument is
 * only passed to the XOR-address codecs (XOR-MAPPED-ADDRESS etc.).
 * @typedef {{
 *   encode: function(*, Uint8Array=): Uint8Array,
 *   decode: function(Uint8Array, Uint8Array=): *
 * }} AttributeCodec
 */
/** @type {Record<number, AttributeCodec>} */
var attrs = {};

// ---- address helpers (shared by MAPPED, XOR-MAPPED, XOR-PEER, XOR-RELAYED, ALTERNATE) ----

/**
 * Encode a `{ ip, port, family }` address as STUN address bytes
 * (RFC 8489 §14.1), XOR-masked with the magic cookie / transaction id
 * when `xor_port` / `xor_ip` / `xor_ip6_extra` are given.
 * @param {{ip: string, port: number, family?: number}} value - address.
 * @param {number} xor_port - port XOR mask (0 = unmasked).
 * @param {?Uint8Array=} xor_ip - 4-byte IP XOR mask (null = unmasked).
 * @param {?Uint8Array=} xor_ip6_extra - remaining 12 bytes of the IPv6 mask.
 * @returns {Uint8Array} 8 bytes (IPv4) or 20 bytes (IPv6).
 */
function encode_address(value, xor_port, xor_ip, xor_ip6_extra) {
  var family = value.family || detect_family(value.ip);
  var port = (value.port || 0) ^ xor_port;

  if (family === FAMILY.IPV4) {
    var ip = parse_ipv4(value.ip);
    if (xor_ip) { for (var i = 0; i < 4; i++) ip[i] ^= xor_ip[i]; }
    var out = new Uint8Array(8);
    out[1] = FAMILY.IPV4;
    w_u16(out, 2, port);
    w_bytes(out, 4, ip);
    return out;
  }

  var ip6 = parse_ipv6(value.ip);
  if (xor_ip) { for (var j = 0; j < 4; j++) ip6[j] ^= xor_ip[j]; }
  if (xor_ip6_extra) { for (var k = 0; k < 12; k++) ip6[4 + k] ^= xor_ip6_extra[k]; }
  var out6 = new Uint8Array(20);
  out6[1] = FAMILY.IPV6;
  w_u16(out6, 2, port);
  w_bytes(out6, 4, ip6);
  return out6;
}

/**
 * Decode STUN address bytes into `{ ip, port, family }`, applying the
 * XOR mask when given (RFC 8489 §14.1).
 * @param {Uint8Array} data - attribute value bytes.
 * @param {number} xor_port - port XOR mask.
 * @param {?Uint8Array=} xor_ip - 4-byte IP XOR mask.
 * @param {?Uint8Array=} xor_ip6_extra - remaining 12 bytes of the IPv6 mask.
 * @returns {{ip: string, port: number, family: number}}
 */
function decode_address(data, xor_port, xor_ip, xor_ip6_extra) {
  var off = 0;
  var reserved; [reserved, off] = r_u8(data, off);
  var family;   [family, off] = r_u8(data, off);
  var port;     [port, off] = r_u16(data, off);
  port ^= xor_port;

  if (family === FAMILY.IPV4) {
    var addr; [addr, off] = r_bytes(data, off, 4);
    if (xor_ip) { for (var i = 0; i < 4; i++) addr[i] ^= xor_ip[i]; }
    return { family: FAMILY.IPV4, ip: format_ipv4(addr), port: port };
  }

  var addr6; [addr6, off] = r_bytes(data, off, 16);
  if (xor_ip) { for (var j = 0; j < 4; j++) addr6[j] ^= xor_ip[j]; }
  if (xor_ip6_extra) { for (var k = 0; k < 12; k++) addr6[4 + k] ^= xor_ip6_extra[k]; }
  return { family: FAMILY.IPV6, ip: format_ipv6(addr6), port: port };
}

attrs[ATTR.MAPPED_ADDRESS] = {
  encode: function(v) { return encode_address(v, 0, null, null); },
  decode: function(d) { return decode_address(d, 0, null, null); }
};

attrs[ATTR.XOR_MAPPED_ADDRESS] = {
  encode: function(v, tid) { return encode_address(v, 0x2112, MAGIC_COOKIE_BUF, tid); },
  decode: function(d, tid) { return decode_address(d, 0x2112, MAGIC_COOKIE_BUF, tid); }
};

attrs[ATTR.FINGERPRINT] = {
  encode: function(v) { var o = new Uint8Array(4); w_u32(o, 0, v); return o; },
  decode: function(d) { return r_u32(d, 0)[0]; }
};

attrs[ATTR.XOR_PEER_ADDRESS]    = attrs[ATTR.XOR_MAPPED_ADDRESS];
attrs[ATTR.XOR_RELAYED_ADDRESS] = attrs[ATTR.XOR_MAPPED_ADDRESS];
attrs[ATTR.ALTERNATE_SERVER]    = attrs[ATTR.MAPPED_ADDRESS];

// RFC 8489 byte limits: USERNAME <513, REALM <763, NONCE <763, SOFTWARE <763
/**
 * Build a string attribute codec with an RFC 8489 byte limit
 * (USERNAME <513, REALM/NONCE/SOFTWARE <763).
 * @param {number} max_bytes - maximum encoded length; longer values are
 *   truncated.
 * @returns {AttributeCodec} the codec pair.
 */
function make_str_codec(max_bytes) {
  return {
    encode: function(v) {
      if (v == null) return new Uint8Array(0); // null-safe: encode as empty
      var bytes = typeof v === 'string' ? _te.encode(v) : v;
      if (max_bytes && bytes.length > max_bytes) bytes = bytes.slice(0, max_bytes);
      return bytes;
    },
    decode: function(d) { return _td.decode(d); }
  };
}

attrs[ATTR.USERNAME] = make_str_codec(513);
attrs[ATTR.REALM]    = make_str_codec(763);
attrs[ATTR.NONCE]    = make_str_codec(763);
attrs[ATTR.SOFTWARE] = make_str_codec(763);

attrs[ATTR.ERROR_CODE] = {
  encode: function(value) {
    var code = value.code || value;
    // RFC 5389 §15.6: error code MUST be in range 300-699
    if (code < 300 || code > 699) code = 500;
    var reason = value.reason || ERROR_REASON[code] || '';
    var rb = _te.encode(reason);
    if (rb.length > 763) rb = rb.slice(0, 763);
    var out = new Uint8Array(4 + rb.length);
    w_u16(out, 0, 0);
    w_u8(out, 2, Math.floor(code / 100) & 0x07);
    w_u8(out, 3, code % 100);
    w_bytes(out, 4, rb);
    return out;
  },
  decode: function(data) {
    var cls; [cls] = r_u8(data, 2);
    var num; [num] = r_u8(data, 3);
    var code = (cls & 0x07) * 100 + num;
    var reason = data.length > 4 ? _td.decode(data.slice(4)) : '';
    return { code: code, reason: reason };
  }
};

attrs[ATTR.UNKNOWN_ATTRIBUTES] = {
  encode: function(v) { var o = new Uint8Array(v.length * 2); for (var i = 0; i < v.length; i++) w_u16(o, i * 2, v[i]); return o; },
  decode: function(d) { var o = [], off = 0; while (off + 2 <= d.length) { var v; [v, off] = r_u16(d, off); o.push(v); } return o; }
};

attrs[ATTR.CHANNEL_NUMBER] = {
  encode: function(v) { var o = new Uint8Array(4); w_u16(o, 0, v); return o; },
  decode: function(d) { return r_u16(d, 0)[0]; }
};

attrs[ATTR.LIFETIME] = {
  encode: function(v) { var o = new Uint8Array(4); w_u32(o, 0, v); return o; },
  decode: function(d) { return r_u32(d, 0)[0]; }
};

attrs[ATTR.REQUESTED_TRANSPORT] = {
  encode: function(v) { var o = new Uint8Array(4); o[0] = v; return o; },
  decode: function(d) { return d[0]; }
};

// RFC 5766 §14.6 — EVEN-PORT. The attribute's PRESENCE requests an even
// relay port; the high (R) bit additionally asks to reserve port+1 for a
// follow-up allocation via RESERVATION-TOKEN.
//   encode: true (legacy: even + reserve) or { reserve: boolean }
//   decode: { reserve: boolean }   (attribute present ⇒ even was requested)
attrs[ATTR.EVEN_PORT] = {
  encode: function(v) {
    var reserve = (v === true) || !!(v && v.reserve);
    return new Uint8Array([reserve ? 0x80 : 0x00]);
  },
  decode: function(d) { return { reserve: (d[0] & 0x80) !== 0 }; }
};

attrs[ATTR.RESERVATION_TOKEN] = {
  encode: function(v) { var o = new Uint8Array(8); w_bytes(o, 0, v); return o; },
  decode: function(d) { return d.slice(0, 8); }
};

attrs[ATTR.DONT_FRAGMENT] = {
  encode: function() { return new Uint8Array(0); },
  decode: function() { return true; }
};

// RFC 6156 — 1 byte family + 3 bytes RFFU
attrs[ATTR.REQUESTED_ADDRESS_FAMILY] = {
  encode: function(v) { var o = new Uint8Array(4); o[0] = v; return o; },
  decode: function(d) { return d[0]; }
};

attrs[ATTR.DATA] = {
  encode: function(v) { return v instanceof Uint8Array ? v : new Uint8Array(v); },
  decode: function(d) { return d.slice(0); } // explicit copy — caller may store this
};

// RFC 5245 — ICE attributes
attrs[ATTR.PRIORITY] = {
  encode: function(v) { var o = new Uint8Array(4); w_u32(o, 0, v); return o; },
  decode: function(d) { return r_u32(d, 0)[0]; }
};

attrs[ATTR.USE_CANDIDATE] = {
  encode: function() { return new Uint8Array(0); },
  decode: function() { return true; }
};

// ICE-CONTROLLED / ICE-CONTROLLING — 64-bit tiebreaker
attrs[ATTR.ICE_CONTROLLED] = {
  encode: function(v) {
    if (v instanceof Uint8Array) return v;
    var o = new Uint8Array(8);
    if (typeof v === 'bigint') {
      var dv = new DataView(o.buffer); dv.setBigUint64(0, v);
    } else if (Array.isArray(v)) { w_u32(o, 0, v[0]); w_u32(o, 4, v[1]); }
    else { w_u32(o, 0, 0); w_u32(o, 4, v >>> 0); }
    return o;
  },
  decode: function(d) {
    var raw = d.slice(0, 8);
    var dv = new DataView(raw.buffer, raw.byteOffset, 8);
    return { raw: raw, value: dv.getBigUint64(0) };
  }
};
attrs[ATTR.ICE_CONTROLLING] = attrs[ATTR.ICE_CONTROLLED];

// draft-ietf-tram-stun-origin — ORIGIN (string, like a URL origin)
attrs[ATTR.ORIGIN] = make_str_codec(763);

// RFC 8656 §18.14 — ICMP attribute: Reserved(16) | ICMP Type(8) | ICMP Code(8) | Error Data(32)
attrs[ATTR.ICMP] = {
  encode: function(v) {
    var o = new Uint8Array(8);
    // bytes 0-1: reserved (zero)
    w_u8(o, 2, v.type || 0);
    w_u8(o, 3, v.code || 0);
    w_u32(o, 4, v.data || 0);
    return o;
  },
  decode: function(d) {
    return { type: d[2], code: d[3], data: r_u32(d, 4)[0] };
  }
};

// RFC 7635 — ACCESS-TOKEN (variable-length opaque; semantically a UTF-8 string,
// see RFC 7635 §3.1 access-token = string — decode to a string so auth hooks
// can compare directly)
attrs[ATTR.ACCESS_TOKEN] = {
  encode: function(v) { return v instanceof Uint8Array ? v : _te.encode(v); },
  decode: function(d) { return _td.decode(d); }
};

// RFC 7635 — THIRD-PARTY-AUTHORIZATION (URL string)
attrs[ATTR.THIRD_PARTY_AUTHORIZATION] = make_str_codec(763);

// RFC 8489 — ALTERNATE-DOMAIN (string)
attrs[ATTR.ALTERNATE_DOMAIN] = make_str_codec(255);

// RFC 5780 — CACHE-TIMEOUT (uint32, seconds)
attrs[ATTR.CACHE_TIMEOUT] = {
  encode: function(v) { var o = new Uint8Array(4); w_u32(o, 0, v); return o; },
  decode: function(d) { return r_u32(d, 0)[0]; }
};

// RFC 7982 — TRANSACTION-TRANSMIT-COUNTER (uint16 req + uint16 resp)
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

// RFC 6679 — ECN-CHECK (valid bit + val bit + padding, 4 bytes)
attrs[ATTR.ECN_CHECK] = {
  encode: function(v) {
    var o = new Uint8Array(4);
    var flags = 0;
    if (v.valid) flags |= 0x80;
    if (v.val) flags |= 0x40;
    w_u8(o, 0, flags);
    return o;
  },
  decode: function(d) {
    return { valid: !!(d[0] & 0x80), val: !!(d[0] & 0x40) };
  }
};

// RFC 8016 — MOBILITY-TICKET (variable-length opaque, encrypted by server)
attrs[ATTR.MOBILITY_TICKET] = {
  encode: function(v) { return v instanceof Uint8Array ? v : new Uint8Array(v); },
  decode: function(d) { return d.slice(0); }
};

// RFC 8489 — USERHASH (32 bytes, SHA256(username:realm))
attrs[ATTR.USERHASH] = {
  encode: function(v) { return v instanceof Uint8Array ? v : new Uint8Array(v); },
  decode: function(d) { return d.slice(0); }
};


/* ==================== Vendor extension codecs ============================ */

// Generic opaque codec for vendor attributes — pass-through raw bytes
/** @type {AttributeCodec} */
var _opaque_codec = {
  encode: function(v) { return v instanceof Uint8Array ? v : new Uint8Array(v); },
  decode: function(d) { return d.slice(0); }
};

// Meta (Facebook/WhatsApp)
attrs[ATTR.META_DTLS_IN_STUN]     = _opaque_codec;
attrs[ATTR.META_DTLS_IN_STUN_ACK] = _opaque_codec;

// Cisco
attrs[ATTR.CISCO_STUN_FLOWDATA]   = _opaque_codec;
attrs[ATTR.CISCO_WEBEX_FLOW_INFO] = _opaque_codec;

// Odin / ENF
attrs[ATTR.ENF_FLOW_DESCRIPTION]  = _opaque_codec;
attrs[ATTR.ENF_NETWORK_STATUS]    = _opaque_codec;

// Citrix
attrs[ATTR.CITRIX_TRANSACTION_ID] = _opaque_codec;

// Google
attrs[ATTR.GOOG_NETWORK_INFO]            = _opaque_codec;
attrs[ATTR.GOOG_LAST_ICE_CHECK_RECEIVED] = _opaque_codec;
attrs[ATTR.GOOG_MISC_INFO]               = _opaque_codec;
attrs[ATTR.GOOG_OBSOLETE_1]              = _opaque_codec;
attrs[ATTR.GOOG_CONNECTION_ID]           = _opaque_codec;
attrs[ATTR.GOOG_DELTA]                   = _opaque_codec;
attrs[ATTR.GOOG_DELTA_ACK]               = _opaque_codec;
attrs[ATTR.GOOG_DELTA_SYNC_REQ]          = _opaque_codec;

// Google — 4-byte truncated message integrity
attrs[ATTR.GOOG_MESSAGE_INTEGRITY_32] = {
  encode: function(v) { return v instanceof Uint8Array ? v : new Uint8Array(v); },
  decode: function(d) { return d.slice(0, 4); }
};

attrs[ATTR.MESSAGE_INTEGRITY] = {
  encode: function(v) { return v instanceof Uint8Array ? v : new Uint8Array(v); },
  decode: function(d) { return d.slice(0); }
};

// RFC 8489 — MESSAGE-INTEGRITY-SHA256 (variable length, up to 32 bytes)
attrs[ATTR.MESSAGE_INTEGRITY_SHA256] = {
  encode: function(v) { return v instanceof Uint8Array ? v : new Uint8Array(v); },
  decode: function(d) { return d.slice(0); }
};

// RFC 6062 — CONNECTION-ID (4 bytes)
attrs[ATTR.CONNECTION_ID] = {
  encode: function(v) { var o = new Uint8Array(4); w_u32(o, 0, v); return o; },
  decode: function(d) { return r_u32(d, 0)[0]; }
};

// RFC 5780 — CHANGE-REQUEST (4 bytes, bit flags)
attrs[ATTR.CHANGE_REQUEST] = {
  encode: function(v) {
    var flags = 0;
    if (v.changeIp) flags |= 0x04;
    if (v.changePort) flags |= 0x02;
    var o = new Uint8Array(4);
    w_u32(o, 0, flags);
    return o;
  },
  decode: function(d) {
    var flags = r_u32(d, 0)[0];
    return { changeIp: !!(flags & 0x04), changePort: !!(flags & 0x02) };
  }
};

// RFC 5780 — RESPONSE-ORIGIN, OTHER-ADDRESS (same as MAPPED-ADDRESS)
attrs[ATTR.RESPONSE_ORIGIN] = attrs[ATTR.MAPPED_ADDRESS];
attrs[ATTR.OTHER_ADDRESS]   = attrs[ATTR.MAPPED_ADDRESS];

// RFC 5780 — PADDING (arbitrary bytes)
attrs[ATTR.PADDING] = {
  encode: function(v) {
    if (typeof v === 'number') return new Uint8Array(v); // pad to N bytes
    return v instanceof Uint8Array ? v : new Uint8Array(v);
  },
  decode: function(d) { return d.slice(0); }
};

// RFC 5780 — RESPONSE-PORT (2 bytes + 2 RFFU)
attrs[ATTR.RESPONSE_PORT] = {
  encode: function(v) { var o = new Uint8Array(4); w_u16(o, 0, v); return o; },
  decode: function(d) { return r_u16(d, 0)[0]; }
};

// RFC 8656 — ADDITIONAL-ADDRESS-FAMILY (same format as REQUESTED-ADDRESS-FAMILY)
attrs[ATTR.ADDITIONAL_ADDRESS_FAMILY] = attrs[ATTR.REQUESTED_ADDRESS_FAMILY];

// RFC 8656 §18.9 — ADDRESS-ERROR-CODE:
//   Family(8) | Reserved(13) | Class(3) | Number(8), then Reason Phrase.
// Fixed part is 4 bytes (same shape as ERROR-CODE with Family replacing
// the first reserved byte); the reason phrase starts at byte 4.
attrs[ATTR.ADDRESS_ERROR_CODE] = {
  encode: function(v) {
    var rb = v.reason ? _te.encode(v.reason) : new Uint8Array(0);
    if (rb.length > 763) rb = rb.slice(0, 763);
    var out = new Uint8Array(4 + rb.length);
    w_u8(out, 0, v.family || 0);
    // byte 1 + top 5 bits of byte 2: reserved (zero)
    w_u8(out, 2, Math.floor(v.code / 100) & 0x07);
    w_u8(out, 3, v.code % 100);
    if (rb.length) w_bytes(out, 4, rb);
    return out;
  },
  decode: function(d) {
    var family = d[0];
    var code = (d[2] & 0x07) * 100 + d[3];
    var reason = d.length > 4 ? _td.decode(d.slice(4)) : '';
    return { family: family, code: code, reason: reason };
  }
};

// RFC 8489 — PASSWORD-ALGORITHM (variable)
attrs[ATTR.PASSWORD_ALGORITHM] = {
  encode: function(v) {
    // v = { algorithm: 0x0001(MD5) or 0x0002(SHA256), params: Uint8Array }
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
    return { algorithm: alg, params: params };
  }
};

// PASSWORD-ALGORITHMS (list of PASSWORD-ALGORITHM)
attrs[ATTR.PASSWORD_ALGORITHMS] = {
  encode: function(v) {
    var parts = [];
    for (var i = 0; i < v.length; i++) parts.push(attrs[ATTR.PASSWORD_ALGORITHM].encode(v[i]));
    var total = 0; for (var j = 0; j < parts.length; j++) total += parts[j].length;
    var o = new Uint8Array(total);
    var off = 0;
    for (var k = 0; k < parts.length; k++) { o.set(parts[k], off); off += parts[k].length; }
    return o;
  },
  decode: function(d) {
    var out = [];
    var off = 0;
    while (off + 4 <= d.length) {
      var alg = r_u16(d, off)[0];
      var len = r_u16(d, off + 2)[0];
      var params = len > 0 ? d.slice(off + 4, off + 4 + len) : new Uint8Array(0);
      out.push({ algorithm: alg, params: params });
      off += 4 + len + ((4 - (len % 4)) % 4);
    }
    return out;
  }
};


/* ==================== Integrity / Fingerprint ============================== */

// RFC 8265 OpaqueString / SASLprep — basic normalization.
// RFC 4013 §2.1 mapping phase (the piece NFKC alone does not cover):
//   1. Non-ASCII space characters → U+0020 (ASCII space)
//      (U+00A0, U+1680, U+2000–U+200A, U+202F, U+205F, U+3000)
//   2. "Commonly mapped to nothing" — removed entirely
//      (U+00AD, U+034F, U+1806, U+180B–U+180D, U+200B–U+200D,
//       U+2060, U+FE00–U+FE0F, U+FEFF)
// then RFC 4013 §2.2 NFKC normalization. Without the mapping table the
// RFC 5769 §2.4 long-term-auth vector fails: "The<U+00AD>M<U+00AA>tr<U+2168>"
// must normalize to "TheMatrIX" (the soft hyphen is NOT decomposed by NFKC).
// Full SASLprep also rejects prohibited output (control chars, etc.) — not
// implemented here: credentials containing them simply fail integrity
// validation against a compliant peer.
/**
 * SASLprep normalization (RFC 4013 §2): non-ASCII spaces map to ASCII space,
 * the "mapped to nothing" table is stripped, then NFKC is applied.
 * Used by every credential-key derivation below; the RFC 5769 §2.4 vector
 * (soft hyphen U+00AD etc.) passes only with the full mapping phase.
 * @param {string} str - input string (username, realm or password).
 * @returns {string} the normalized string.
 */
function saslprep(str) {
  if (typeof str !== 'string') return str;
  var out = '';
  for (var i = 0; i < str.length; i++) {
    var c = /** @type {number} */ (str.codePointAt(i));
    if (c > 0xFFFF) { out += String.fromCodePoint(c); i++; continue; }
    if (c === 0x00A0 || c === 0x1680 || c === 0x202F || c === 0x205F || c === 0x3000) {
      out += ' '; continue;
    }
    if (c >= 0x2000 && c <= 0x200A) { out += ' '; continue; }
    if (c === 0x00AD || c === 0x034F || c === 0x1806 || c === 0x2060 || c === 0xFEFF) continue;
    if (c >= 0x180B && c <= 0x180D) continue;
    if (c >= 0x200B && c <= 0x200D) continue;
    if (c >= 0xFE00 && c <= 0xFE0F) continue;
    out += str[i];
  }
  return out.normalize('NFKC');
}

/**
 * Derive the long-term credential HMAC key (RFC 5389 §15.4):
 * `MD5(SASLprep(username) ":" SASLprep(realm) ":" SASLprep(password))`.
 * @param {string} username - credential username.
 * @param {string} realm - server realm.
 * @param {string} password - raw password (SASLprep applied internally).
 * @returns {Buffer} 16-byte MD5 key — the HMAC key for MESSAGE-INTEGRITY.
 */
function compute_long_term_key(username, realm, password) {
  return crypto.createHash('md5').update(
    saslprep(username) + ':' + saslprep(realm) + ':' + saslprep(password)
  ).digest();
}

/**
 * Derive the long-term credential key for SHA-256 integrity (RFC 8489
 * §18.5.1.2): `SHA-256(SASLprep(username) ":" SASLprep(realm) ":"
 * SASLprep(password))`.
 * @param {string} username - credential username.
 * @param {string} realm - server realm.
 * @param {string} password - raw password (SASLprep applied internally).
 * @returns {Buffer} 32-byte key for MESSAGE-INTEGRITY-SHA256.
 */
function compute_long_term_key_sha256(username, realm, password) {
  return crypto.createHash('sha256').update(
    saslprep(username) + ':' + saslprep(realm) + ':' + saslprep(password)
  ).digest();
}

/**
 * Derive the short-term credential key (RFC 8489 §9.1.1): the
 * SASLprep'd password itself, used verbatim as the HMAC key. This is
 * what ICE connectivity checks use (username `"remoteUfrag:localUfrag"`,
 * password `ice-pwd`).
 * @param {string} password - raw short-term password.
 * @returns {Buffer} the HMAC key (SASLprep'd UTF-8 bytes).
 */
function compute_short_term_key(password) {
  return Buffer.from(saslprep(password), 'utf8');
}

/**
 * Compute the USERHASH value (RFC 8489 §14.4):
 * `SHA-256(SASLprep(username) ":" SASLprep(realm))` — 32 bytes. Sent by
 * privacy-conscious clients instead of USERNAME; the server resolves it
 * against its credential store (see {@link module:session}).
 * @param {string} username - credential username.
 * @param {string} realm - server realm.
 * @returns {Uint8Array} 32-byte hash.
 */
function compute_userhash(username, realm) {
  return new Uint8Array(crypto.createHash('sha256').update(
    saslprep(username) + ':' + saslprep(realm)
  ).digest());
}

/**
 * Compute the HMAC-SHA1 message integrity value (RFC 5389 §15.4), always
 * 20 bytes. The message length field is temporarily extended to include
 * the forthcoming MESSAGE-INTEGRITY attribute (see
 * {@link module:wire.compute_integrity_hmac}).
 * @param {Uint8Array|Buffer} msg_buf - message up to the integrity attribute.
 * @param {Uint8Array|Buffer} key - HMAC key (see {@link module:wire.compute_long_term_key}).
 * @returns {Uint8Array} 20-byte HMAC.
 */
function compute_integrity(msg_buf, key) {
  // RFC 5389 §15.4 — SHA1-HMAC, always 20 bytes
  return compute_integrity_hmac('sha1', 20, msg_buf, key, 20);
}

/**
 * Compute the HMAC-SHA256 message integrity value (RFC 8489 §14.6),
 * optionally truncated to `truncate_len` bytes (min 16, multiple of 4).
 * @param {Uint8Array|Buffer} msg_buf - message up to the integrity attribute.
 * @param {Uint8Array|Buffer} key - 32-byte key (see {@link module:wire.compute_long_term_key_sha256}).
 * @param {number} [truncate_len=32] - output length in bytes.
 * @returns {Uint8Array} truncated HMAC-SHA256.
 */
function compute_integrity_sha256(msg_buf, key, truncate_len) {
  return compute_integrity_hmac('sha256', 32, msg_buf, key, truncate_len || 32);
}

/**
 * Generic HMAC integrity computation. Supports SHA-1 (RFC 5389), SHA-256
 * (RFC 8489) and the extended SHA-384/SHA-512 variants (coturn
 * defense-in-depth).
 *
 * IMPORTANT: temporarily rewrites bytes 2–3 of `msg_buf` (the STUN length
 * field) to include the forthcoming integrity attribute, computes the
 * HMAC, then restores the original length — matching RFC 5389 §15.4.
 * @param {string} algo - `'sha1'` | `'sha256'` | `'sha384'` | `'sha512'`.
 * @param {number} digest_len - full digest length of `algo` (20/32/48/64).
 * @param {Uint8Array|Buffer} msg_buf - message up to the integrity attribute.
 * @param {Uint8Array|Buffer} key - HMAC key.
 * @param {number} [truncate_len] - output length; defaults to `digest_len`.
 * @returns {Uint8Array} the (possibly truncated) HMAC.
 */
function compute_integrity_hmac(algo, digest_len, msg_buf, key, truncate_len) {
  var b2 = msg_buf[2], b3 = msg_buf[3];
  var hmac_len = truncate_len || digest_len;
  // SHA1 integrity attribute = 4-byte header + 20 data bytes = 24 total.
  // All other variants have the same 4-byte header + truncated HMAC.
  var attr_total_bytes = (algo === 'sha1') ? 24 : (4 + hmac_len);
  var new_len = (msg_buf.length - HEADER_SIZE) + attr_total_bytes;
  msg_buf[2] = (new_len >>> 8) & 0xFF;
  msg_buf[3] = new_len & 0xFF;
  var full_hmac = new Uint8Array(crypto.createHmac(algo, key).update(msg_buf).digest());
  msg_buf[2] = b2; msg_buf[3] = b3;
  return hmac_len < digest_len ? full_hmac.slice(0, hmac_len) : full_hmac;
}

/**
 * Compute the HMAC-SHA384 integrity value (48 bytes).
 * @param {Uint8Array|Buffer} msg_buf - message up to the integrity attribute.
 * @param {Uint8Array|Buffer} key - HMAC key.
 * @returns {Uint8Array} 48-byte HMAC-SHA384.
 */
function compute_integrity_sha384(msg_buf, key) {
  return compute_integrity_hmac('sha384', 48, msg_buf, key, 48);
}

/**
 * Compute the HMAC-SHA512 integrity value (64 bytes).
 * @param {Uint8Array|Buffer} msg_buf - message up to the integrity attribute.
 * @param {Uint8Array|Buffer} key - HMAC key.
 * @returns {Uint8Array} 64-byte HMAC-SHA512.
 */
function compute_integrity_sha512(msg_buf, key) {
  return compute_integrity_hmac('sha512', 64, msg_buf, key, 64);
}

/**
 * Timing-safe integrity validation with automatic variant detection —
 * the SHA family is inferred from the MESSAGE-INTEGRITY attribute value
 * length (20=SHA1, 32=SHA256, 48=SHA384, 64=SHA512). Use
 * {@link module:wire.validate_integrity} for the SHA-1-only fast path.
 * @param {Uint8Array|Buffer} raw_buf - the complete received message.
 * @param {number} integrity_offset - byte offset of the MESSAGE-INTEGRITY
 *   attribute header (from {@link module:wire.decode_message}).
 * @param {Uint8Array|Buffer} key - HMAC key.
 * @returns {boolean} `true` when the integrity value matches.
 */
function validate_integrity_by_length(raw_buf, integrity_offset, key) {
  var attr_len_off = integrity_offset + 2;
  var hmac_len = (raw_buf[attr_len_off] << 8) | raw_buf[attr_len_off + 1];
  // Detach: compute_integrity_hmac temporarily mutates bytes [2,3] of its
  // input to rewrite the STUN length. If raw_buf is a Buffer, .slice() returns
  // a *view* and those mutations would leak to other views of the same memory
  // (attributes, tid). Force a copy here.
  var before_raw = raw_buf.slice(0, integrity_offset);
  var before = Buffer.isBuffer(before_raw) ? new Uint8Array(before_raw) : before_raw;
  var expected;
  if (hmac_len === 20)      expected = compute_integrity(before, key);
  else if (hmac_len <= 32)  expected = compute_integrity_sha256(before, key, hmac_len);
  else if (hmac_len === 48) expected = compute_integrity_sha384(before, key);
  else if (hmac_len === 64) expected = compute_integrity_sha512(before, key);
  else return false;
  var actual = raw_buf.slice(integrity_offset + 4, integrity_offset + 4 + hmac_len);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(actual));
}

/**
 * Validate MESSAGE-INTEGRITY-SHA256 (RFC 8489 §14.6). Alias of
 * {@link module:wire.validate_integrity_by_length}.
 * @param {Uint8Array|Buffer} raw_buf - the complete received message.
 * @param {number} integrity_offset - byte offset of the integrity attribute.
 * @param {Uint8Array|Buffer} key - HMAC key.
 * @returns {boolean} `true` when the integrity value matches.
 */
function validate_integrity_sha256(raw_buf, integrity_offset, key) {
  return validate_integrity_by_length(raw_buf, integrity_offset, key);
}

/**
 * Fast-path validation of MESSAGE-INTEGRITY (HMAC-SHA1, RFC 5389 §15.4 —
 * used by ICE connectivity checks). Skips variant detection; the caller
 * guarantees SHA-1.
 * @param {Uint8Array|Buffer} raw_buf - the complete received message.
 * @param {number} integrity_offset - byte offset of the integrity attribute.
 * @param {Uint8Array|Buffer} key - HMAC key (short-term for ICE checks).
 * @returns {boolean} `true` when the integrity value matches.
 */
function validate_integrity(raw_buf, integrity_offset, key) {
  // Same detach as validate_integrity_by_length — see comment there.
  var before_raw = raw_buf.slice(0, integrity_offset);
  var before = Buffer.isBuffer(before_raw) ? new Uint8Array(before_raw) : before_raw;
  var expected = compute_integrity(before, key);
  var actual = raw_buf.slice(integrity_offset + 4, integrity_offset + 4 + 20);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(actual));
}

var crc32_table = new Uint32Array(256);
(function() {
  for (var i = 0; i < 256; i++) {
    var c = i;
    for (var j = 0; j < 8; j++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    crc32_table[i] = c;
  }
})();

/**
 * CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320) over `buf`.
 * @param {Uint8Array|Buffer} buf - input bytes.
 * @returns {number} unsigned 32-bit CRC.
 * @private
 */
function crc32(buf) {
  var c = 0xFFFFFFFF;
  for (var i = 0; i < buf.length; i++) c = crc32_table[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

/**
 * XOR mask for the FINGERPRINT attribute (RFC 8489 §14.7): the STUN
 * ASCII constant `"STUN"` = `0x5354554E`.
 * @constant {number}
 */
var FINGERPRINT_XOR = 0x5354554E;

/**
 * Compute the FINGERPRINT value (RFC 8489 §14.7):
 * `CRC32(message with extended length) XOR 0x5354554E`. The message
 * length field is temporarily extended to include the forthcoming
 * FINGERPRINT attribute, then restored (zero-copy, in place).
 * @param {Uint8Array|Buffer} msg_buf - message up to the FINGERPRINT attribute.
 * @returns {number} unsigned 32-bit fingerprint value.
 */
function compute_fingerprint(msg_buf) {
  var b2 = msg_buf[2], b3 = msg_buf[3];
  var new_len = (msg_buf.length - HEADER_SIZE) + 8;
  msg_buf[2] = (new_len >>> 8) & 0xFF;
  msg_buf[3] = new_len & 0xFF;
  var fp = (crc32(msg_buf) ^ FINGERPRINT_XOR) >>> 0;
  msg_buf[2] = b2; msg_buf[3] = b3;
  return fp;
}

/**
 * Append a MESSAGE-INTEGRITY (HMAC-SHA1) attribute to a message.
 * Legacy helper — prefer {@link module:wire.encode_message} with `key`.
 * @param {Uint8Array|Buffer} msg_buf - message without integrity.
 * @param {Uint8Array|Buffer} key - HMAC key.
 * @returns {Uint8Array} new message with the attribute appended.
 */
function add_integrity(msg_buf, key) {
  var hmac = compute_integrity(msg_buf, key);
  var out = new Uint8Array(msg_buf.length + 24);
  out.set(msg_buf, 0);
  var off = msg_buf.length;
  off = w_u16(out, off, ATTR.MESSAGE_INTEGRITY);
  off = w_u16(out, off, 20);
  w_bytes(out, off, hmac);
  var new_len = out.length - HEADER_SIZE;
  out[2] = (new_len >>> 8) & 0xFF; out[3] = new_len & 0xFF;
  return out;
}

/**
 * Append a FINGERPRINT attribute to a message.
 * Legacy helper — prefer {@link module:wire.encode_message} with
 * `fingerprint: true`.
 * @param {Uint8Array|Buffer} msg_buf - message without fingerprint.
 * @returns {Uint8Array} new message with the attribute appended.
 */
function add_fingerprint(msg_buf) {
  var fp = compute_fingerprint(msg_buf);
  var out = new Uint8Array(msg_buf.length + 8);
  out.set(msg_buf, 0);
  var off = msg_buf.length;
  off = w_u16(out, off, ATTR.FINGERPRINT);
  off = w_u16(out, off, 4);
  w_u32(out, off, fp);
  var new_len = out.length - HEADER_SIZE;
  out[2] = (new_len >>> 8) & 0xFF; out[3] = new_len & 0xFF;
  return out;
}


/* ========================= RFC 7983 multiplexing ========================= */

/**
 * `true` when the first byte marks a DTLS record (RFC 7983 §7: 20–63).
 * @param {Uint8Array|Buffer} buf - packet bytes.
 * @returns {boolean}
 */
function is_dtls(buf)  { return buf.length >= 1 && buf[0] >= 20 && buf[0] <= 63; }

/**
 * `true` when the first byte marks RTP (RFC 7983 §7: 128–191, not RTCP).
 * @param {Uint8Array|Buffer} buf - packet bytes.
 * @returns {boolean}
 */
function is_rtp(buf)   { return buf.length >= 2 && buf[0] >= 128 && buf[0] <= 191; }

/**
 * `true` when the first two bytes mark RTCP (RFC 7983 §7: 128–191, then
 * payload type 192–223).
 * @param {Uint8Array|Buffer} buf - packet bytes.
 * @returns {boolean}
 */
function is_rtcp(buf)  { return buf.length >= 2 && buf[0] >= 128 && buf[0] <= 191 && buf[1] >= 192 && buf[1] <= 223; }

/**
 * Full WebRTC demultiplexer (RFC 7983 §7): classify a packet by its
 * first byte into `'stun'` | `'dtls'` | `'channel'` (TURN ChannelData) |
 * `'rtp'` | `'rtcp'` | `'unknown'`.
 * @param {Uint8Array|Buffer} buf - packet bytes.
 * @returns {string} the transport class.
 */
function demux(buf) {
  if (buf.length < 1) return 'unknown';
  var b0 = buf[0];
  if (b0 <= 3)                             return 'stun';     // 0-3
  if (b0 >= 20 && b0 <= 63)               return 'dtls';     // 20-63
  if (b0 >= 0x40 && b0 <= 0x4F)           return 'channel';  // 64-79
  if (b0 >= 128 && b0 <= 191) {                               // 128-191
    return (buf.length >= 2 && buf[1] >= 192 && buf[1] <= 223) ? 'rtcp' : 'rtp';
  }
  return 'unknown';
}

/**
 * Generate a fresh 96-bit (12-byte) STUN transaction id.
 * @returns {Uint8Array} 12 cryptographically-random bytes.
 */
function generateTransactionId() {
  return new Uint8Array(crypto.randomBytes(12));
}

/**
 * Standalone STUN validation for ICE connectivity checks — verifies
 * FINGERPRINT and MESSAGE-INTEGRITY (short-term key) without creating a
 * {@link module:session.Session}. Used by the ICE agent on every inbound
 * STUN packet.
 * @param {Uint8Array|Buffer} buf - the received message.
 * @param {string} [password] - short-term password (`ice-pwd`); when
 *   omitted, only FINGERPRINT is verified.
 * @returns {object|null} the decoded message (see
 *   {@link module:wire.decode_message}) or `null` on any validation failure.
 */
function validateStunMessage(buf, password) {
  var msg = decode_message(buf);
  if (!msg) return null;

  // Verify FINGERPRINT if present
  if (msg.fingerprint_offset !== null) {
    var fp_val = msg.getAttribute(ATTR.FINGERPRINT);
    var expected_fp = compute_fingerprint(buf.slice(0, msg.fingerprint_offset));
    if (fp_val !== expected_fp) return null;
  }

  // Verify MESSAGE-INTEGRITY with short-term key (ICE password)
  if (msg.integrity_offset !== null && password) {
    var key = compute_short_term_key(password);
    if (!validate_integrity(buf, msg.integrity_offset, key)) return null;
  }

  return msg;
}


/* ========================= ChannelData / detect ========================== */

/**
 * Encode a TURN ChannelData message (RFC 8656 §12.4): 4-byte header
 * (channel number + payload length) followed by the raw payload.
 * @param {number} channel_number - bound channel number (0x4000–0x4FFF).
 * @param {Uint8Array|Buffer} data - application payload.
 * @returns {Uint8Array} the ChannelData message (no padding added).
 */
function encode_channel_data(channel_number, data) {
  var out = new Uint8Array(4 + data.length);
  w_u16(out, 0, channel_number);
  w_u16(out, 2, data.length);
  w_bytes(out, 4, data);
  return out;
}

/**
 * Decode a TURN ChannelData message (RFC 8656 §12.4). Hot path — the
 * payload is a zero-copy `subarray` view over the input buffer.
 * @param {Uint8Array|Buffer} buf - the ChannelData message.
 * @returns {{channel: number, data: Uint8Array}} channel number and payload.
 */
function decode_channel_data(buf) {
  var channel = ((buf[0] << 8) | buf[1]) >>> 0;
  var len     = ((buf[2] << 8) | buf[3]) >>> 0;
  return { channel: channel, data: buf.subarray(4, 4 + len) };
}

/**
 * `true` when the buffer starts with a valid STUN header (top two bits of
 * the first byte are zero — RFC 8489 §5).
 * @param {Uint8Array|Buffer} buf - packet bytes.
 * @returns {boolean}
 */
function is_stun(buf)         { return buf.length >= 4 && (buf[0] & 0xC0) === 0x00; }

/**
 * `true` when the buffer starts with a TURN ChannelData header (first
 * byte 0x40–0x4F, RFC 7983 §7).
 * @param {Uint8Array|Buffer} buf - packet bytes.
 * @returns {boolean}
 */
function is_channel_data(buf) { return buf.length >= 4 && buf[0] >= 0x40 && buf[0] <= 0x4F; }

/**
 * Zero-copy `Uint8Array` → `Buffer` view (no copy when already a Buffer).
 * Shared by every transport's send path so the conversion lives in exactly
 * one place.
 * @param {Uint8Array|Buffer} u - bytes to convert.
 * @returns {Buffer} a Buffer view over the same memory.
 */
function to_buffer(u) {
  if (Buffer.isBuffer(u)) return u;
  return Buffer.from(u.buffer, u.byteOffset, u.byteLength);
}

/**
 * STUN-over-stream framing (RFC 8489 §6.2.2): on TCP/TLS, STUN messages
 * and ChannelData are self-delimiting by their own headers (no length
 * prefix). Given `avail` bytes starting at `off`, returns the next
 * frame's full length:
 * - `> 0` — STUN (20 + body) or ChannelData (4 + data, padded to 4 bytes)
 * - `0` — need more bytes to classify or complete the frame (caller waits)
 * - `-1` — unrecognized leading byte (caller skips 1 byte to resync)
 *
 * Centralizes the classification shared by the client and server stream
 * parsers (see {@link module:socket} and {@link module:server}).
 * @param {Uint8Array|Buffer} buf - buffered stream bytes.
 * @param {number} off - start offset.
 * @param {number} avail - bytes available from `off`.
 * @returns {number} the full frame length, `0`, or `-1`.
 */
function stun_stream_frame_length(buf, off, avail) {
  if (avail < 4) return 0;
  var first = buf[off];
  if ((first & 0xC0) === 0x00) {
    return 20 + (((buf[off + 2] << 8) | buf[off + 3]) >>> 0);
  }
  if (first >= 0x40 && first <= 0x4F) {
    var n = 4 + (((buf[off + 2] << 8) | buf[off + 3]) >>> 0);
    if (n % 4 !== 0) n += 4 - (n % 4);
    return n;
  }
  return -1;
}


/* ========================= Message encode ================================ */

/**
 * One entry in an {@link module:wire.encode_message} attribute list.
 * `value` is the codec input; `raw` (when set) is pre-encoded bytes
 * passed through verbatim, skipping the codec.
 * @typedef {Object} AttributeInput
 * @property {number} type - an {@link module:wire.ATTR} value.
 * @property {*=} value - codec input (shape depends on the codec).
 * @property {Uint8Array=} raw - pre-encoded bytes (bypasses the codec).
 */

/**
 * Single-pass STUN message encoder — one buffer allocation, optional
 * MESSAGE-INTEGRITY (SHA-1/256/384/512) and FINGERPRINT. The wire source
 * of truth used by the client ({@link module:session}), the server
 * ({@link module:session} server path) and the ICE agent
 * ({@link module:ice_agent}).
 *
 * Attribute values follow the codecs registered in `attrs` — see
 * {@link module:wire.ATTR} for the shape of each (addresses are
 * `{ ip, port, family }`, ERROR-CODE `{ code, reason }`, EVEN-PORT
 * `{ reserve }`/`true`, PASSWORD-ALGORITHM `{ algorithm, params }`, …).
 * @param {object} options - encode options.
 * @param {number} [options.method=wire.METHOD.BINDING] - a
 *   {@link module:wire.METHOD} value.
 * @param {number} [options.cls=wire.CLASS.REQUEST] - a
 *   {@link module:wire.CLASS} value.
 * @param {Uint8Array} [options.transactionId] - 12-byte transaction id;
 *   a fresh one is generated when omitted (see
 *   {@link module:wire.generateTransactionId}).
 * @param {Array<AttributeInput>} [options.attributes] - attribute list;
 *   use `raw` to pass pre-encoded bytes verbatim.
 * @param {Uint8Array|Buffer|null} [options.key=null] - HMAC key; when set,
 *   a MESSAGE-INTEGRITY attribute is appended.
 * @param {boolean} [options.fingerprint=true] - append a FINGERPRINT
 *   attribute.
 * @param {string} [options.integrity='sha1'] - `'sha1'` | `'sha256'` |
 *   `'sha384'` | `'sha512'`.
 * @returns {{buf: Uint8Array, transactionId: Uint8Array}} the encoded
 *   message and the transaction id actually used.
 */
function encode_message(options) {
  var method = options.method || METHOD.BINDING;
  var cls = options.cls || CLASS.REQUEST;
  var tid = options.transactionId || new Uint8Array(crypto.randomBytes(12));
  var key = options.key || null;
  var do_fingerprint = options.fingerprint !== false;
  var integrity_algo = options.integrity || 'sha1'; // 'sha1' | 'sha256'
  var attribute_list = options.attributes || [];

  var encoded_attrs = [];
  var attrs_len = 0;

  for (var i = 0; i < attribute_list.length; i++) {
    var a = attribute_list[i];
    var type = a.type;
    var vb;
    if (a.raw) { vb = a.raw; }
    else if (attrs[type]) {
      vb = (type === ATTR.XOR_MAPPED_ADDRESS || type === ATTR.XOR_PEER_ADDRESS || type === ATTR.XOR_RELAYED_ADDRESS)
        ? attrs[type].encode(a.value, tid) : attrs[type].encode(a.value);
    } else { vb = a.value instanceof Uint8Array ? a.value : new Uint8Array(0); }

    var padded = vb.length + ((4 - (vb.length % 4)) % 4);
    attrs_len += 4 + padded;
    encoded_attrs.push({ type: type, value: vb, padded: padded });
  }

  // Integrity size: SHA1=4+20=24, SHA256=4+32=36, SHA384=4+48=52, SHA512=4+64=68
  /** @type {Record<string, number>} */
  var hmac_sizes = { sha1: 20, sha256: 32, sha384: 48, sha512: 64 };
  var hmac_len = hmac_sizes[integrity_algo] || 20;
  var integrity_size = key ? (4 + hmac_len) : 0;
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
    var i_attr = (integrity_algo === 'sha1')
      ? ATTR.MESSAGE_INTEGRITY : ATTR.MESSAGE_INTEGRITY_SHA256;
    var i_hmac;
    if (integrity_algo === 'sha384') i_hmac = compute_integrity_sha384(buf.subarray(0, off), key);
    else if (integrity_algo === 'sha512') i_hmac = compute_integrity_sha512(buf.subarray(0, off), key);
    else if (integrity_algo === 'sha256') i_hmac = compute_integrity_sha256(buf.subarray(0, off), key, 32);
    else i_hmac = compute_integrity(buf.subarray(0, off), key);

    off = w_u16(buf, off, i_attr);
    off = w_u16(buf, off, i_hmac.length);
    off = w_bytes(buf, off, i_hmac);
    buf[2] = ((off - HEADER_SIZE) >>> 8) & 0xFF;
    buf[3] = (off - HEADER_SIZE) & 0xFF;
  }

  if (do_fingerprint) {
    var fp = compute_fingerprint(buf.subarray(0, off));
    off = w_u16(buf, off, ATTR.FINGERPRINT);
    off = w_u16(buf, off, 4);
    off = w_u32(buf, off, fp);
    buf[2] = ((off - HEADER_SIZE) >>> 8) & 0xFF;
    buf[3] = (off - HEADER_SIZE) & 0xFF;
  }

  return { buf: buf, transactionId: tid };
}


/* ========================= Message decode ================================ */

// Shared getAttribute — avoids per-message closure allocation
/**
 * Shared `getAttribute` helper — attached to every decoded message.
 * @param {number} type - an {@link module:wire.ATTR} value.
 * @this {{attr: Record<number, *>}}
 * @returns {*} the decoded value or `null`.
 */
function _getAttribute(type) {
  return this.attr[type] !== undefined ? this.attr[type] : null;
}

/**
 * A decoded STUN message (see {@link module:wire.decode_message}).
 * @typedef {Object} DecodedMessage
 * @property {number} method - decoded {@link module:wire.METHOD} value.
 * @property {number} cls - decoded {@link module:wire.CLASS} value.
 * @property {?string} methodName - human-readable method name.
 * @property {?string} className - human-readable class name.
 * @property {Uint8Array} transactionId - 12-byte transaction id.
 * @property {number} length - message length field.
 * @property {Array<{type: number, value: *, raw: Uint8Array}>} attributes
 * @property {Record<number, *>} attr - attribute type → decoded value map.
 * @property {Uint8Array|Buffer} raw - the complete input message.
 * @property {?number} integrity_offset - byte offset of MESSAGE-INTEGRITY.
 * @property {?number} integrity_sha256_offset - MESSAGE-INTEGRITY-SHA256.
 * @property {?number} fingerprint_offset - byte offset of FINGERPRINT.
 * @property {function(number): *} getAttribute - lookup helper.
 */

/**
 * Decode a STUN message (RFC 8489 §5): header validation (top bits,
 * magic cookie, length multiple of 4, in-bounds) plus attribute codec
 * dispatch. Malformed input returns `null` — protocol-correct silent
 * discard (RFC 8489 §6.3).
 *
 * The result carries the raw attribute offsets needed by the integrity
 * validators ({@link module:wire.validate_integrity},
 * {@link module:wire.validate_integrity_by_length}).
 * @param {Uint8Array|Buffer} buf - a complete STUN message.
 * @returns {DecodedMessage|null} decoded message, or `null` when the
 *   message is malformed. Shape:
 *   - `method` / `cls` — decoded {@link module:wire.METHOD} /
 *     {@link module:wire.CLASS} values
 *   - `methodName` / `className` — human-readable names
 *   - `transactionId` — 12-byte id
 *   - `length` — message length field (bytes after the header)
 *   - `attributes` — `[{ type, value, raw }]` in wire order
 *   - `attr` — `type → value` map
 *   - `integrity_offset` / `integrity_sha256_offset` / `fingerprint_offset`
 *     — byte offsets of those attributes (or `null`)
 *   - `getAttribute(type)` — lookup helper
 */
function decode_message(buf) {
  if (buf.length < HEADER_SIZE) return null;

  var off = 0;
  var raw_type; [raw_type, off] = r_u16(buf, off);
  if ((raw_type & 0xC000) !== 0) return null;

  var dt = decode_type(raw_type);
  var msg_len; [msg_len, off] = r_u16(buf, off);
  var cookie;  [cookie, off] = r_u32(buf, off);
  if (cookie !== MAGIC_COOKIE) return null;

  var tid; [tid, off] = r_bytes(buf, off, 12);
  if (HEADER_SIZE + msg_len > buf.length) return null;

  // RFC 5389 §6: message length MUST be a multiple of 4
  if (msg_len % 4 !== 0) return null;

  var attributes = [];
  /** @type {Record<number, *>} */
  var attribute_map = {};
  var integrity_offset = null;
  var integrity_sha256_offset = null;
  var fingerprint_offset = null;
  var end = HEADER_SIZE + msg_len;

  while (off + 4 <= end) {
    var at; [at, off] = r_u16(buf, off);
    var al; [al, off] = r_u16(buf, off);
    if (off + al > end) break;

    var ar; [ar, ] = r_bytes(buf, off, al);

    if (at === ATTR.MESSAGE_INTEGRITY) integrity_offset = off - 4;
    if (at === ATTR.MESSAGE_INTEGRITY_SHA256) integrity_sha256_offset = off - 4;
    if (at === ATTR.FINGERPRINT) fingerprint_offset = off - 4;

    var dv = ar;
    if (attrs[at]) {
      dv = (at === ATTR.XOR_MAPPED_ADDRESS || at === ATTR.XOR_PEER_ADDRESS || at === ATTR.XOR_RELAYED_ADDRESS)
        ? attrs[at].decode(ar, tid) : attrs[at].decode(ar);
    }

    attributes.push({ type: at, value: dv, raw: ar });
    attribute_map[at] = dv;

    off += al + ((4 - (al % 4)) % 4);
  }

  return {
    method: dt.method, cls: dt.cls,
    methodName: METHOD_NAME[dt.method] || null,
    className: CLASS_NAME[dt.cls] || null,
    transactionId: tid, length: msg_len,
    attributes: attributes, attr: attribute_map,
    raw: buf,
    integrity_offset: integrity_offset,
    integrity_sha256_offset: integrity_sha256_offset,
    fingerprint_offset: fingerprint_offset,
    getAttribute: _getAttribute,
  };
}


/* ============================== Exports ================================== */

/**
 * Parse a STUN/TURN URI (RFC 7064/7065, RFC 7350 §3.2) —
 * case-insensitive scheme, host, port and `?transport=` parameter.
 *
 * Examples:
 * - `turn:example.com:3478?transport=udp` → UDP TURN
 * - `turn:example.com:3478?transport=tcp` → TCP TURN
 * - `turns:example.com:5349?transport=tcp` → TLS
 * - `turns:example.com:5349?transport=udp` → DTLS (RFC 7350)
 * - `stun:example.com:3478` → UDP STUN
 * - `wss://example.com:8443/turn` → WebSocket over TLS
 * @param {string} uri - the STUN/TURN URI.
 * @returns {import('../index.js').ParsedUri|null} parsed result:
 *   - `scheme` — lowercased scheme
 *   - `host` — lowercased hostname or IP (IPv6 without brackets)
 *   - `port` — explicit port or the scheme default (3478 / 5349 / 8080+path)
 *   - `transport` — `'udp'` | `'tcp'` | `'tls'` | `'dtls'` | `'ws'` | `'wss'`
 *   - `secure` — `true` for `stuns`/`turns`/`wss`
 *   - `isTurn` — `true` for `turn`/`turns`/`ws`/`wss`
 *   - `isWs` — `true` for `ws`/`wss`
 *   - `params` — raw query parameters (lowercased)
 *   `null` when the URI doesn't match any scheme.
 * @see {@link https://www.rfc-editor.org/rfc/rfc7064|RFC 7064 — stun/stuns URIs}
 * @see {@link https://www.rfc-editor.org/rfc/rfc7065|RFC 7065 — turn/turns URIs}
 * @see {@link https://www.rfc-editor.org/rfc/rfc7350|RFC 7350 — DTLS transport}
 */
function parseUri(uri) {
  // Case-insensitivity contract (parse boundary):
  //  - URI schemes are case-insensitive (RFC 3986 §3.1: "STUN:", "Turn:"
  //    are the same scheme; producers should lowercase, consumers MUST
  //    accept any casing).
  //  - The ?transport= parameter — both its NAME and its value tokens
  //    ("udp"/"tcp", RFC 7064/7065 ABNF) — is likewise case-insensitive,
  //    since ABNF string literals match either case (RFC 5234 §2.3).
  //  - Hostnames are case-insensitive by DNS; normalized for consistency.
  //  What must NOT be normalized here: nothing — but note for the wider
  //  library: STUN USERNAME/REALM/credentials are opaque octet strings
  //  (RFC 5389) and are correctly compared byte-exact elsewhere.
  var m = uri.match(/^(stuns?|turns?|wss?):(?:\/\/)?\[([^\]]+)\](?::(\d+))?(?:[/?](.*))?$/i);
  // Fall back to IPv4/hostname: scheme:host:port?params  (or scheme://host...)
  if (!m) m = uri.match(/^(stuns?|turns?|wss?):(?:\/\/)?([^/?:]+)(?::(\d+))?(?:[/?](.*))?$/i);
  if (!m) return null;

  var scheme = m[1].toLowerCase();
  var host = m[2].toLowerCase();
  var port = m[3] ? parseInt(m[3], 10) : null;
  /** @type {Record<string, string>} */
  var params = {};

  if (m[4]) {
    m[4].split('&').forEach(function(p) {
      var kv = p.split('=');
      params[kv[0].toLowerCase()] = (kv[1] || '').toLowerCase();
    });
  }

  var isWs = scheme === 'ws' || scheme === 'wss';
  var secure = scheme === 'stuns' || scheme === 'turns' || scheme === 'wss';
  var isTurn = scheme === 'turn' || scheme === 'turns' || isWs;

  var transport;
  if (isWs) {
    transport = scheme;                                      // 'ws' | 'wss'
  } else if (params.transport === 'dtls') {
    transport = 'dtls';                                      // explicit
  } else if (secure && params.transport === 'udp') {
    // RFC 7350 §3.2: 'turns'/'stuns' + transport=udp == STUN/TURN over DTLS
    transport = 'dtls';
  } else {
    transport = params.transport || (secure ? 'tls' : 'udp');
  }

  if (!port) {
    port = secure ? 5349 : 3478;
  }

  return {
    scheme: scheme,
    host: host,
    port: port,
    transport: /** @type {import('../index.js').Transport} */ (transport),
    secure: secure,
    isTurn: isTurn,
    isWs: isWs,
    params: params,
  };
}


export {
  MAGIC_COOKIE, MAGIC_COOKIE_BUF, HEADER_SIZE,
  METHOD, CLASS, ATTR, ERROR_CODE, ERROR_REASON, TRANSPORT, FAMILY,
  METHOD_NAME, CLASS_NAME, FINGERPRINT_XOR,
  w_u8, w_u16, w_u32, w_bytes, r_u8, r_u16, r_u32, r_bytes,
  parse_ipv4, format_ipv4, parse_ipv6, format_ipv6, detect_family,
  encode_type, decode_type,
  attrs,
  encode_message, decode_message,
  compute_long_term_key, compute_long_term_key_sha256, compute_short_term_key, compute_userhash, saslprep,
  compute_integrity, validate_integrity,
  compute_integrity_sha256, validate_integrity_sha256,
  compute_integrity_sha384, compute_integrity_sha512,
  compute_integrity_hmac, validate_integrity_by_length,
  add_integrity, add_fingerprint, compute_fingerprint,
  encode_channel_data, decode_channel_data, is_stun, is_channel_data,
  to_buffer, stun_stream_frame_length, parseUri,
  // RFC 7983 multiplexing (WebRTC stack)
  is_dtls, is_rtp, is_rtcp, demux,
  generateTransactionId, validateStunMessage,
};