
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';

import * as wire from './wire.js';

/**
 * Per-connection STUN/TURN protocol state machine — the brains shared by
 * both roles:
 *
 * - **Server side** (created by {@link module:server.Server} via
 *   {@link module:socket.Socket}): receives client messages through
 *   {@link module:session.Session#message}, runs authentication
 *   (long-term / short-term / OAuth), and routes requests to the
 *   ALLOCATE / REFRESH / CREATE_PERMISSION / CHANNEL_BIND / CONNECT /
 *   CONNECTION_BIND / BINDING handlers.
 * - **Client side** (created by {@link module:index.connect}): sends
 *   requests, auto-retries 401/438, retransmits over UDP (RFC 8489
 *   §6.2.1), tracks the local allocation record, and settles request
 *   callbacks on the real response (Node convention — see
 *   {@link module:session.Session#allocate}).
 *
 * All wire encoding/decoding is delegated to {@link module:wire}; all
 * network I/O lives in {@link module:socket.Socket}; the multi-endpoint
 * listener wiring lives in {@link module:server}.
 *
 * @module session
 * @see {@link module:wire}
 * @see {@link module:socket}
 * @see {@link module:server}
 */

/**
 * Session constructor options (client and server sides).
 * @typedef {Object} SessionOptions
 * @property {boolean=} isServer - role: server vs client.
 * @property {string=} software - SOFTWARE attribute value.
 * @property {string=} authMech - `'none' | 'short-term' | 'long-term' | 'oauth'`.
 * @property {string=} realm - long-term credential realm.
 * @property {string=} nonce - pre-seeded server nonce.
 * @property {number=} nonceExpiry - nonce validity window (ms).
 * @property {string=} thirdPartyAuthUrl - RFC 7635 authorization URL.
 * @property {boolean=} useFingerprint - send FINGERPRINT on responses.
 * @property {string=} secret - REST API shared secret.
 * @property {number=} restCredentialExpiry - REST credential TTL (s).
 * @property {Object<string, string>=} credentials - static credentials.
 * @property {string=} username - client-side credential username.
 * @property {string=} password - client-side credential password.
 * @property {?number=} rto - UDP/DTLS retransmission base (ms).
 * @property {number=} tcpTimeout - reliable-transport timeout Ti.
 * @property {?number=} passwordAlgorithm - 0x0001 MD5 / 0x0002 SHA256.
 * @property {import('../index.js').Address=} source - client 5-tuple.
 * @property {import('../index.js').Address=} localAddress - local endpoint.
 * @property {string=} relayIp - relay socket bind IP.
 * @property {string=} externalIp - advertised relay address.
 * @property {Array<number>=} portRange - relay port range.
 * @property {number=} maxAllocateLifetime
 * @property {number=} defaultAllocateLifetime
 * @property {*=} secondaryAddress - RFC 5780 secondary address.
 * @property {boolean=} allowLoopback
 * @property {boolean=} allowMulticast
 * @property {boolean=} secureStun
 * @property {boolean=} checkOriginConsistency
 */

/**
 * The live allocation record owned by the Session (client and server).
 * @typedef {Object} AllocationRecord
 * @property {{ip: string, port: number}} relayAddress
 * @property {number} lifetime
 * @property {number} expiresAt
 * @property {number} transport
 * @property {Record<string, number>} permissions - peer IP → expiry.
 * @property {Record<number, {peer: {ip: string, port: number}, expiresAt: number}>} channels
 * @property {?string} username
 * @property {?NodeJS.Timeout} timer
 * @property {*=} evenPort
 * @property {?Uint8Array=} reservationToken
 * @property {?number=} requestedFamily
 * @property {?number=} additionalFamily
 * @property {boolean=} _confirmed
 * @property {boolean=} _responseSent
 * @property {Record<string, number>=} _peerToChannel
 * @property {function({ip: string, port: number}, ?{reservationToken: Uint8Array}): void=} confirm
 * @property {function(?{code?: number, message?: string}): void=} reject
 */

/**
 * A decoded STUN message (the subset of the wire module's decoded shape
 * the protocol state machine reads).
 * @typedef {Object} StunMessage
 * @property {number} method - wire.METHOD value.
 * @property {number} cls - wire.CLASS value.
 * @property {Uint8Array} transactionId - 12-byte transaction id.
 * @property {Array<{type: number, value: *, raw: Uint8Array}>} attributes
 * @property {?number} integrity_offset
 * @property {?number} integrity_sha256_offset
 * @property {?number} fingerprint_offset
 * @property {function(number): *} getAttribute
 */

/**
 * Creates a Session — the protocol state machine for one 5-tuple.
 *
 * Normally you do NOT construct this directly: the client path is
 * {@link module:index.connect} and the server path is
 * {@link module:server.createServer}, which build the Session internally.
 * A standalone Session (no transport layer) can still answer messages
 * fed via {@link module:session.Session#message}, but allocations are
 * rejected with 508 — a relay socket must be bound by the transport
 * layer for a success response to be honest (see {@link module:socket}).
 *
 * @constructor Session
 * @param {SessionOptions} [options] - configuration.
 * @returns {Session} the Session instance.
 * @example
 * // Via the public API (recommended):
 * import { connect } from 'isomorphic-turn';
 * const sock = connect('turn:example.com:3478', { username, password });
 */
function Session(options) {
  options = /** @type {SessionOptions} */ (options || {});

  var ev = new EventEmitter();

  var context = {
    state: 'new',  // new | ready | closed
    isServer: !!options.isServer,

    software: options.software || null,

    // auth
    authMech: options.authMech || 'none',  // 'none' | 'short-term' | 'long-term' | 'oauth'
    realm: options.realm || null,
    nonce: options.nonce || null,
    nonceExpiry: options.nonceExpiry || 600000,
    nonceCreatedAt: /** @type {?number} */ (null),
    thirdPartyAuthUrl: options.thirdPartyAuthUrl || null,

    // RFC 8489 §7: FINGERPRINT SHOULD NOT be used over TLS/DTLS
    useFingerprint: options.useFingerprint !== false, // default true, set false for TLS

    // REST API credentials (shared secret mode)
    secret: options.secret || null,
    restCredentialExpiry: options.restCredentialExpiry || 86400, // 24h default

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
    source: options.source || null,   // { ip, port, family }
    // { ip, port } — server listening address / RFC 5780 primary address
    localAddress: options.localAddress || null,

    // server-side relay config
    relayIp: options.relayIp || null,
    externalIp: options.externalIp || null,
    portRange: options.portRange || [49152, 65535],
    maxAllocateLifetime: options.maxAllocateLifetime || 3600,
    defaultAllocateLifetime: options.defaultAllocateLifetime || 600,

    // NAT detection (RFC 5780) — secondary IP/port for CHANGE-REQUEST
    secondaryAddress: options.secondaryAddress || null,  // { ip, port } — alternate IP/port

    // Security — peer address blocking (coturn CVE-2020-26262)
    allowLoopback: !!options.allowLoopback,    // default false
    allowMulticast: !!options.allowMulticast,   // default false
    secureStun: !!options.secureStun,          // require auth for BINDING
    checkOriginConsistency: !!options.checkOriginConsistency,
    _sessionOrigin: null,

    // Bandwidth tracking (built-in counters)
    bytesIn: 0,
    bytesOut: 0,

    // allocation state (one per session / 5-tuple)
    allocation: /** @type {?AllocationRecord} */ (null),

    // TCP relay connections (RFC 6062)
    tcpConnections: /** @type {Record<number|string, {peer: {ip: string, port: number}, state: string}>} */ ({}),
    nextConnectionId: 1,

    lastTransactionId: /** @type {?Uint8Array} */ (null),
    lastResponse: /** @type {?Uint8Array} */ (null),
  };


  /* ====================== Hook helper ====================== */

  // Synchronous hook pattern. If no listener → default to allowed.
  // Listener calls cb(true/false). Same pattern for all hooks.
  /**
   * Synchronous hook — allowed by default; a registered listener's
   * callback decides.
   * @param {string} name - hook name.
   * @param {object} info - hook info object.
   * @returns {boolean} `true` when the action is allowed.
   */
  function check_hook(name, info) {
    if (ev.listenerCount(name) === 0) return true;
    var allowed = true;
    ev.emit(name, info, function(/** @type {*} */ result) { allowed = !!result; });
    return allowed;
  }


  /* ====================== Auth helpers ====================== */

  // RFC 8489 §9.2 — structured nonce: timestamp:HMAC(nonceKey, timestamp)
  // Server can validate nonce without storing it. Nonce is stale if timestamp too old.
  var _nonceKey = crypto.randomBytes(16);

  // Source-address binding: include source IP in HMAC so nonce can't be replayed from different 5-tuple
  function _nonce_scope() {
    return context.source ? (context.source.ip + ':' + context.source.port) : '';
  }

  function generate_nonce() {
    var timestamp = Math.floor(Date.now() / 1000).toString(16);
    var mac = crypto.createHmac('sha1', _nonceKey).update(timestamp + _nonce_scope()).digest('hex').slice(0, 16);
    context.nonce = timestamp + ':' + mac;
    context.nonceCreatedAt = Date.now();
    return context.nonce;
  }

  function is_nonce_stale() {
    if (context.nonceCreatedAt === null) return true;
    return (Date.now() - context.nonceCreatedAt) > context.nonceExpiry;
  }

  /**
   * Validate a structured nonce (RFC 8489 §9.2): `timestamp:HMAC`, HMAC
   * scoped to the source 5-tuple.
   * @param {string} nonce - the client-supplied nonce.
   * @returns {boolean}
   */
  function validate_nonce(nonce) {
    if (!nonce || nonce.indexOf(':') < 0) return false;
    var parts = nonce.split(':');
    var timestamp = parts[0];
    var mac = parts[1];
    var expected_mac = crypto.createHmac('sha1', _nonceKey).update(timestamp + _nonce_scope()).digest('hex').slice(0, 16);
    if (mac !== expected_mac) return false;
    var nonce_time = parseInt(timestamp, 16) * 1000;
    return (Date.now() - nonce_time) <= context.nonceExpiry;
  }

  // Normalize the 'authenticate' hook callback so BOTH styles work, called
  // synchronously OR asynchronously (e.g. a database lookup):
  //     cb(result)        — result: password string | HMAC key (Buffer/Uint8Array)
  //                         | null (unknown user) | Error (treated as unknown)
  //     cb(err, result)   — Node style
  // Only the first invocation wins; later calls are ignored.
  /**
   * Normalize the `authenticate` hook callback so both styles work,
   * called synchronously OR asynchronously.
   * @param {function(*): void} onResult - settled credential (or `null`).
   * @returns {function(*, *): void} the wrapper callback.
   */
  function make_auth_cb(onResult) {
    var settled = false;
    return function(/** @type {*} */ a, /** @type {*} */ b) {
      if (settled) return;
      settled = true;
      var result;
      if (arguments.length >= 2) {
        result = a ? null : b;                       // cb(err, result)
      } else {
        result = (a instanceof Error) ? null : a;    // cb(result)
      }
      onResult(result == null ? null : result);
    };
  }

  // The 'authenticate' listener may call cb synchronously or asynchronously.
  // No response is sent until cb fires (async DB lookups are fully supported).
  /**
   * Resolve the long-term HMAC key for a username: static credentials,
   * REST API credentials, then the dynamic `authenticate` hook.
   * @param {string} username - credential username.
   * @param {function(?Buffer): void} cb - `(key)` — `null` = unknown user.
   */
  function get_key_for_user(username, cb) {
    // 1. Static credentials — check first (exact username match)
    if (context.credentials && context.credentials[username] != null) {
      return cb(wire.compute_long_term_key(username, /** @type {string} */ (context.realm), context.credentials[username]));
    }

    // 2. REST API credentials: username = "timestamp:userId", password = HMAC(secret, username)
    if (context.secret) {
      var parts = username.split(':');
      if (parts.length >= 2) {
        var timestamp = parseInt(parts[0], 10);
        if (timestamp > 0 && timestamp < Math.floor(Date.now() / 1000)) {
          return cb(null); // expired
        }
      }
      var password = crypto.createHmac('sha1', context.secret).update(username).digest('base64');
      return cb(wire.compute_long_term_key(username, /** @type {string} */ (context.realm), password));
    }

    // 3. Dynamic lookup via 'authenticate' event (sync or async — see make_auth_cb)
    if (ev.listenerCount('authenticate') > 0) {
      ev.emit('authenticate', username, context.realm, make_auth_cb(function(/** @type {*} */ result) {
        if (result == null) return cb(null);
        // result can be a pre-computed HMAC key (Buffer) or a password (string)
        if (typeof result === 'string') return cb(wire.compute_long_term_key(username, /** @type {string} */ (context.realm), result));
        cb(result); // assume pre-computed key
      }));
      return;
    }

    cb(null); // no credentials found
  }

  /**
   * Send the long-term auth 401 challenge (RFC 8489 §9.2.3).
   * @param {StunMessage} msg - the request being challenged.
   */
  function send_challenge(msg) {
    // Long-term auth cannot challenge without a realm (RFC 8489 §9.2.3 —
    // REALM is mandatory in the 401). Surface a clear, actionable error
    // instead of crashing deep inside attribute encoding.
    if (!context.realm) {
      ev.emit('error', new Error(
        "long-term auth requires a realm — cannot send the 401 challenge. " +
        "Set auth.realm (or provide it via realmCallback / set_context)."));
      send_error(msg, 500, null, null);
      return;
    }

    if (context.nonce === null || is_nonce_stale()) generate_nonce();

    /** @type {Array<*>} */
    var attrs = [
      { type: wire.ATTR.ERROR_CODE, value: { code: 401 } },
      { type: wire.ATTR.REALM, value: context.realm },
      { type: wire.ATTR.NONCE, value: context.nonce },
      // RFC 8489 §9.1 — advertise supported password algorithms
      { type: wire.ATTR.PASSWORD_ALGORITHMS, value: [
        { algorithm: 0x0002, params: new Uint8Array(0) }, // SHA256 preferred
        { algorithm: 0x0001, params: new Uint8Array(0) }, // MD5 fallback
      ] },
    ];

    send_error(msg, 401, attrs, null);
  }

  /**
   * Send a 438 Stale Nonce response (RFC 8489 §9.2.4).
   * @param {StunMessage} msg - the request with the stale nonce.
   */
  function send_stale_nonce(msg) {
    generate_nonce();

    send_error(msg, 438, /** @type {Array<*>} */ ([
      { type: wire.ATTR.ERROR_CODE, value: { code: 438 } },
      { type: wire.ATTR.REALM, value: context.realm },
      { type: wire.ATTR.NONCE, value: context.nonce },
      { type: wire.ATTR.PASSWORD_ALGORITHMS, value: [
        { algorithm: 0x0002, params: new Uint8Array(0) },
        { algorithm: 0x0001, params: new Uint8Array(0) },
      ] },
    ]), null);
  }


  /* ====================== Response helpers ====================== */

  // key: HMAC key for MESSAGE-INTEGRITY, or null
  /**
   * Encode and emit one STUN response message.
   * @param {number} method - wire.METHOD value.
   * @param {number} cls - wire.CLASS value.
   * @param {Uint8Array} tid - 12-byte transaction id.
   * @param {Array<*>} attributes - attribute list.
   * @param {?(Uint8Array|Buffer)} key - HMAC key (or null).
   */
  function send_message(method, cls, tid, attributes, key) {
    // FIX: concat instead of push — never mutate caller's array
    var final_attrs = attributes;
    if (context.software && cls !== wire.CLASS.INDICATION) {
      final_attrs = attributes.concat([{ type: wire.ATTR.SOFTWARE, value: context.software }]);
    }

    var result = wire.encode_message({
      method: method,
      cls: cls,
      transactionId: tid,
      attributes: final_attrs,
      key: key || null,
      fingerprint: context.useFingerprint !== false,
    });

    var buf = result.buf;

    // Cache for retransmission detection
    context.lastTransactionId = tid;
    context.lastResponse = buf;

    ev.emit('message', buf);
  }

  /**
   * Send a success response for `msg`.
   * @param {StunMessage} msg - the request.
   * @param {Array<*>} attributes - response attributes.
   * @param {?(Uint8Array|Buffer)} key - HMAC key (or null).
   */
  function send_success(msg, attributes, key) {
    send_message(msg.method, wire.CLASS.SUCCESS, msg.transactionId, attributes, key);
  }

  /**
   * Send an error response for `msg`.
   * @param {StunMessage} msg - the request.
   * @param {number} code - STUN error code.
   * @param {?Array<*>} attributes - extra attributes (ERROR_CODE added
   *   when omitted).
   * @param {?(Uint8Array|Buffer)} key - HMAC key (or null).
   */
  function send_error(msg, code, attributes, key) {
    if (!attributes) {
      attributes = [{ type: wire.ATTR.ERROR_CODE, value: { code: code } }];
    }
    send_message(msg.method, wire.CLASS.ERROR, msg.transactionId, attributes, key);
  }

  // Indications: no fingerprint (RFC 5389 — FINGERPRINT is optional, and skipping it
  // avoids CRC32 computation on every relayed data packet. Data indications are the
  // hot path in TURN relay.)
  /**
   * Send an indication (no response, no FINGERPRINT — the relay hot path).
   * @param {number} method - wire.METHOD value.
   * @param {Array<*>} attributes - attribute list.
   */
  function send_indication(method, attributes) {
    var result = wire.encode_message({
      method: method,
      cls: wire.CLASS.INDICATION,
      attributes: attributes,
      fingerprint: false,
    });

    ev.emit('message', result.buf);
  }

  // 300 Try Alternate — redirect client to another server
  /**
   * Send a 300 Try Alternate response (RFC 8489 §10).
   * @param {StunMessage} msg - the request.
   * @param {*} alternateServer - the ALTERNATE-SERVER value.
   */
  function send_redirect(msg, alternateServer) {
    send_error(msg, 300, [
      { type: wire.ATTR.ERROR_CODE, value: { code: 300 } },
      { type: wire.ATTR.ALTERNATE_SERVER, value: alternateServer },
    ], null);
  }


  /* ====================== Retransmission detection ====================== */

  /**
   * `true` when `msg` carries the same transaction id as the previous
   * request (a retransmission — reply with the cached response).
   * @param {StunMessage} msg - the incoming request.
   * @returns {boolean}
   */
  function is_retransmission(msg) {
    if (context.lastTransactionId === null) return false;
    var a = context.lastTransactionId, b = msg.transactionId;
    if (a.length !== b.length) return false;
    for (var i = 0; i < 12; i++) { if (a[i] !== b[i]) return false; }
    return true;
  }


  /* ====================== Allocation management ====================== */

  // NOTE: Session picks a placeholder relay port. The Socket layer is responsible
  // for actual port binding and should update via set_context({ relayAddress }).
  /**
   * Create the allocation record (placeholder relay address; the Socket
   * layer binds the real port and confirms).
   * @param {StunMessage} msg - the ALLOCATE request.
   * @param {number} transport - wire.TRANSPORT value (17/6).
   * @param {number} lifetime - granted lifetime (seconds).
   * @returns {AllocationRecord} the allocation.
   */
  function create_allocation(msg, transport, lifetime) {
    var min_port = context.portRange[0];
    var max_port = context.portRange[1];
    var relay_port = min_port + Math.floor(Math.random() * (max_port - min_port));
    var relay_ip = context.externalIp || context.relayIp || '0.0.0.0';
    // When relay IP is unspecified, use a consistent routable address
    if (relay_ip === '0.0.0.0' || relay_ip === '::' || relay_ip === '0:0:0:0:0:0:0:0') {
      if (context.localAddress && context.localAddress.ip && context.localAddress.ip !== '0.0.0.0' && context.localAddress.ip !== '::' &&
          !context.localAddress.ip.startsWith('127.') && context.localAddress.ip !== '::1') {
        relay_ip = context.localAddress.ip;
      }
      // Note: if still 0.0.0.0, Socket.allocateRelayPort resolves it via os.networkInterfaces()
    }

    if (lifetime > context.maxAllocateLifetime) lifetime = context.maxAllocateLifetime;
    if (lifetime < context.defaultAllocateLifetime) lifetime = context.defaultAllocateLifetime;

    /** @type {AllocationRecord} */
    var alloc = {
      relayAddress: { ip: relay_ip, port: relay_port },
      lifetime: lifetime,
      expiresAt: Date.now() + (lifetime * 1000),
      transport: transport,
      permissions: {},
      channels: {},
      username: msg.getAttribute(wire.ATTR.USERNAME) || null,
      timer: null,
    };

    alloc.timer = setTimeout(function() {
      expire_allocation();
    }, lifetime * 1000);

    context.allocation = alloc;
    context.state = 'ready';

    return alloc;
  }

  /**
   * Refresh the allocation lifetime; `0` deallocates (RFC 8656 §8).
   * @param {number} lifetime - new lifetime (seconds).
   */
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
    alloc.expiresAt = Date.now() + (lifetime * 1000);

    alloc.timer = setTimeout(function() {
      expire_allocation();
    }, lifetime * 1000);

    ev.emit('refresh', alloc);
  }

  function expire_allocation() {
    var alloc = context.allocation;
    if (!alloc) return;
    if (alloc.timer) clearTimeout(alloc.timer);
    context.allocation = null;
    context.state = 'new';
    ev.emit('allocate:expired', alloc);
  }

  // CVE-2020-26262 — block dangerous peer addresses by default
  /**
   * `true` when the peer IP is blocked by the security policy
   * (loopback/multicast/unspecified — CVE-2020-26262).
   * @param {string} ip - peer IP.
   * @returns {boolean}
   */
  function is_blocked_peer(ip) {
    if (!ip) return true;
    // Loopback
    if (!context.allowLoopback) {
      if (ip === '127.0.0.1' || ip.startsWith('127.') || ip === '::1' || ip === '0:0:0:0:0:0:0:1') return true;
    }
    // Unspecified (0.0.0.0/8, ::/128)
    if (ip === '0.0.0.0' || ip.startsWith('0.') || ip === '::' || ip === '0:0:0:0:0:0:0:0') return true;
    // Multicast
    if (!context.allowMulticast) {
      var first = parseInt(ip.split('.')[0], 10);
      if (first >= 224 && first <= 255) return true; // 224.0.0.0 - 255.255.255.255
      if (ip.toLowerCase().startsWith('ff')) return true; // IPv6 multicast FFxx::
    }
    return false;
  }

  /**
   * Grant a peer permission for 5 minutes (RFC 8656 §9).
   * @param {string} ip - peer IP.
   * @returns {boolean} `false` when blocked or no allocation exists.
   */
  function add_permission(ip) {
    var alloc = context.allocation;
    if (!alloc) return false;
    if (is_blocked_peer(ip)) return false;
    alloc.permissions[ip] = Date.now() + 300000; // 5 minutes
    ev.emit('permission', { ip: ip, allocation: alloc });
    return true;
  }

  /**
   * `true` when the peer has a live permission.
   * @param {string} ip - peer IP.
   * @returns {boolean}
   */
  function has_permission(ip) {
    var alloc = context.allocation;
    if (!alloc) return false;
    var exp = alloc.permissions[ip];
    if (!exp) return false;
    if (Date.now() > exp) { delete alloc.permissions[ip]; return false; }
    return true;
  }

  /**
   * Bind a channel number to a peer (RFC 8656 §12) — also installs the
   * implied permission.
   * @param {number} channel_number - 0x4000–0x4FFF.
   * @param {{ip: string, port: number}} peer - peer address.
   * @returns {boolean} `false` on range/rebind conflicts or blocked peers.
   */
  function bind_channel(channel_number, peer) {
    var alloc = context.allocation;
    if (!alloc) return false;

    if (channel_number < 0x4000 || channel_number > 0x4FFF) return false;

    // Channel already bound to a different peer?
    var existing = alloc.channels[channel_number];
    if (existing) {
      if (existing.peer.ip !== peer.ip || existing.peer.port !== peer.port) return false;
    }

    // Peer already bound to a different channel?
    var existing_channel = get_channel_by_peer(peer.ip, peer.port);
    if (existing_channel !== null && existing_channel !== channel_number) return false;

    alloc.channels[channel_number] = {
      peer: peer,
      expiresAt: Date.now() + 600000, // 10 minutes
    };

    // Maintain reverse index for O(1) peer→channel lookup
    if (!alloc._peerToChannel) alloc._peerToChannel = {};
    alloc._peerToChannel[peer.ip + ':' + peer.port] = channel_number;

    // A channel binding implies a permission for the peer (RFC 8656 §12.2).
    // If the peer is blocked (CVE-2020-26262), the binding MUST NOT be
    // reported as successful — propagate the failure to the caller.
    if (!add_permission(peer.ip)) {
      delete alloc.channels[channel_number];
      if (alloc._peerToChannel) delete alloc._peerToChannel[peer.ip + ':' + peer.port];
      return false;
    }
    ev.emit('channel', { number: channel_number, peer: peer, allocation: alloc });
    return true;
  }

  // Client-side mirror of bind_channel, used when a CHANNEL_BIND success
  // response arrives. The SERVER already validated the peer (blocked peers
  // are rejected with 403 there — see handle_channel_bind), so the client
  // must record the granted binding unconditionally: applying the client's
  // own (typically stricter) block policy here would roll back a binding
  // the server granted, silently dropping all inbound ChannelData for it.
  /**
   * Client-side mirror of `bind_channel`, applied when a CHANNEL_BIND
   * success response arrives (the server already validated the peer).
   * @param {number} channel_number - 0x4000–0x4FFF.
   * @param {{ip: string, port: number}} peer - peer address.
   */
  function client_record_channel(channel_number, peer) {
    var alloc = context.allocation;
    if (!alloc) return;
    if (channel_number < 0x4000 || channel_number > 0x4FFF) return;

    var existing = alloc.channels[channel_number];
    if (existing && (existing.peer.ip !== peer.ip || existing.peer.port !== peer.port)) return;

    alloc.channels[channel_number] = {
      peer: peer,
      expiresAt: Date.now() + 600000, // 10 minutes
    };

    if (!alloc._peerToChannel) alloc._peerToChannel = {};
    alloc._peerToChannel[peer.ip + ':' + peer.port] = channel_number;

    // Local permission record (best-effort; no-op when the peer is blocked
    // by the client's own policy — the server granted the binding anyway).
    add_permission(peer.ip);
  }

  /**
   * O(1) peer → channel lookup via the reverse index.
   * @param {string} ip - peer IP.
   * @param {number} port - peer port.
   * @returns {?number} the bound channel number, or `null`.
   */
  function get_channel_by_peer(ip, port) {
    var alloc = context.allocation;
    if (!alloc) return null;
    // O(1) lookup via reverse index
    var key = ip + ':' + port;
    var ch_num = alloc._peerToChannel ? alloc._peerToChannel[key] : undefined;
    if (ch_num === undefined) return null;
    var ch = alloc.channels[ch_num];
    if (!ch) { if (alloc._peerToChannel) delete alloc._peerToChannel[key]; return null; }
    if (Date.now() > ch.expiresAt) {
      delete alloc.channels[ch_num];
      if (alloc._peerToChannel) delete alloc._peerToChannel[key];
      return null;
    }
    return ch_num;
  }

  /**
   * Channel number → bound peer.
   * @param {number} channel_number - bound channel number.
   * @returns {?{ip: string, port: number}} the peer, or `null`.
   */
  function get_peer_by_channel(channel_number) {
    var alloc = context.allocation;
    if (!alloc) return null;
    var ch = alloc.channels[channel_number];
    if (!ch) return null;
    if (Date.now() > ch.expiresAt) { delete alloc.channels[channel_number]; return null; }
    return ch.peer;
  }


  /* ====================== Message processing ====================== */

  /**
   * Entry point for one inbound message (STUN or ChannelData).
   * @param {Uint8Array|Buffer} data - the raw message.
   */
  function process_income_message(data) {
    // FIX: wrap in try/catch — malformed messages must not crash
    try {
      if (wire.is_channel_data(data)) {
        process_channel_data(data);
        return;
      }
      if (!wire.is_stun(data)) return;

      var msg = wire.decode_message(data);
      if (msg === null) return;

      ev.emit('raw', msg);

      // Retransmission detection
      if (is_retransmission(msg) && context.lastResponse) {
        ev.emit('message', context.lastResponse);
        return;
      }

      // Fingerprint check
      if (msg.fingerprint_offset !== null) {
        var fp_val = msg.getAttribute(wire.ATTR.FINGERPRINT);
        // compute_fingerprint temporarily mutates bytes [2,3]. If data is a
        // Buffer, .slice() returns a view that shares memory with the original
        // — detach by copying into a fresh Uint8Array to avoid leaking the
        // mutation to other views (attrs, tid).
        var fp_slice = data.slice(0, msg.fingerprint_offset);
        var before = Buffer.isBuffer(fp_slice) ? new Uint8Array(fp_slice) : fp_slice;
        var expected_fp = wire.compute_fingerprint(before);
        if (fp_val !== expected_fp) return;
      }

      if (context.isServer) {
        process_server_message(msg, data);
      } else {
        process_client_message(msg);
      }
    } catch (e) {
      ev.emit('error', e);
    }
  }

  /**
   * Inbound ChannelData (RFC 8656 §12.4) — route to the bound peer.
   * @param {Uint8Array|Buffer} data - the ChannelData message.
   */
  function process_channel_data(data) {
    var parsed = wire.decode_channel_data(data);
    var peer = get_peer_by_channel(parsed.channel);
    if (!peer) return;

    // Hook: beforeRelay — client → peer via ChannelData. listenerCount guard
    // first so the info object isn't allocated per packet on the relay hot path.
    if (context.isServer && ev.listenerCount('beforeRelay') > 0) {
      if (!check_hook('beforeRelay', {
        username: context.allocation ? context.allocation.username : null,
        source: context.source,
        peer: peer,
        channel: parsed.channel,
        size: parsed.data.length,
        direction: 'outbound',
      })) return;
    }

    context.bytesOut += parsed.data.length;
    ev.emit('data', peer, parsed.data, parsed.channel);
  }


  /* ====================== Server-side processing ====================== */

  // RFC 5389 §7.3.1 — reject requests with unknown comprehension-required attrs
  /**
   * Collect unknown comprehension-required attribute types
   * (RFC 5389 §7.3.1) — MESSAGE-INTEGRITY and FINGERPRINT are exempt
   * (handled at protocol level).
   * @param {StunMessage} msg - the message.
   * @returns {Array<number>} the unknown attribute types.
   */
  function check_unknown_comprehension(msg) {
    var unknown = [];
    for (var i = 0; i < msg.attributes.length; i++) {
      var type = msg.attributes[i].type;
      // Comprehension-required range: 0x0000-0x7FFF
      // Skip MESSAGE-INTEGRITY and FINGERPRINT (always handled at protocol level)
      if (type < 0x8000 && type !== wire.ATTR.MESSAGE_INTEGRITY && type !== wire.ATTR.FINGERPRINT) {
        if (!(type in wire.attrs)) {
          unknown.push(type);
        }
      }
    }
    return unknown;
  }

  /**
   * Server-side message routing (fingerprint mirroring, comprehension
   * checks, origin consistency, auth gating).
   * @param {StunMessage} msg - the decoded message.
   * @param {Uint8Array|Buffer} raw - the complete raw message.
   */
  function process_server_message(msg, raw) {

    // Fingerprint mirroring (coturn behavior, RFC best practice):
    // If client sends FINGERPRINT, server mirrors it in responses for this session.
    // If client does not send FINGERPRINT, server omits it.
    if (msg.cls === wire.CLASS.REQUEST) {
      context.useFingerprint = msg.fingerprint_offset !== null;
    }

    // RFC 5389 §7.3.1 — unknown comprehension-required attrs → 420
    if (msg.cls === wire.CLASS.REQUEST) {
      var unknown = check_unknown_comprehension(msg);
      if (unknown.length > 0) {
        send_error(msg, 420, [
          { type: wire.ATTR.ERROR_CODE, value: { code: 420 } },
          { type: wire.ATTR.UNKNOWN_ATTRIBUTES, value: unknown },
        ], null);
        return;
      }
    }

    // RFC 5389 §7.3.2 — indications with unknown comprehension-required → silent discard
    if (msg.cls === wire.CLASS.INDICATION) {
      var unknown_ind = check_unknown_comprehension(msg);
      if (unknown_ind.length > 0) return;
    }

    // BINDING indication — keep-alive, no response (RFC 5389)
    if (msg.method === wire.METHOD.BINDING && msg.cls === wire.CLASS.INDICATION) {
      return; // silent accept
    }

    // Origin consistency check (coturn --check-origin-consistency)
    if (context.checkOriginConsistency && context.isServer) {
      var origin = msg.getAttribute(wire.ATTR.ORIGIN);
      if (origin) {
        if (context._sessionOrigin === null) { context._sessionOrigin = origin; }
        else if (origin !== context._sessionOrigin) {
          if (msg.cls === wire.CLASS.REQUEST) send_error(msg, 403, null, null);
          return;
        }
      }
    }

    // BINDING request — no auth needed (unless secureStun)
    if (msg.method === wire.METHOD.BINDING && msg.cls === wire.CLASS.REQUEST) {
      if (context.secureStun && context.authMech !== 'none') {
        authenticate_and_handle(msg, raw);
      } else {
        handle_binding(msg);
      }
      return;
    }

    // SEND indication — no auth (but must have allocation)
    if (msg.method === wire.METHOD.SEND && msg.cls === wire.CLASS.INDICATION) {
      handle_send_indication(msg);
      return;
    }

    // Everything else needs auth (if authMech !== 'none')
    if (context.authMech !== 'none' && msg.cls === wire.CLASS.REQUEST) {
      authenticate_and_handle(msg, raw);
      return;
    }

    // No auth mode — route directly
    route_server_request(msg, null);
  }

  /**
   * Dispatch to the auth handler for the configured mechanism.
   * @param {StunMessage} msg - the decoded message.
   * @param {Uint8Array|Buffer} raw - the complete raw message.
   */
  function authenticate_and_handle(msg, raw) {
    if (context.authMech === 'long-term') {
      authenticate_long_term(msg, raw);
    } else if (context.authMech === 'short-term') {
      authenticate_short_term(msg, raw);
    } else if (context.authMech === 'oauth') {
      authenticate_oauth(msg, raw);
    }
  }

  // RFC 7635 — OAuth / Third-party auth: ACCESS-TOKEN attribute
  /**
   * OAuth token authentication (RFC 7635).
   * @param {StunMessage} msg - the decoded message.
   * @param {Uint8Array|Buffer} raw - the complete raw message.
   */
  function authenticate_oauth(msg, raw) {
    var token = msg.getAttribute(wire.ATTR.ACCESS_TOKEN);
    if (token === null) {
      // No token — send 401 with THIRD-PARTY-AUTHORIZATION URL if configured
    /** @type {Array<*>} */
    var attrs = [{ type: wire.ATTR.ERROR_CODE, value: { code: 401 } }];
    if (context.realm) attrs.push({ type: wire.ATTR.REALM, value: context.realm });
    if (context.thirdPartyAuthUrl) {
      attrs.push({ type: wire.ATTR.THIRD_PARTY_AUTHORIZATION, value: context.thirdPartyAuthUrl });
    }
    send_error(msg, 401, /** @type {Array<*>} */ (attrs), null);
      return;
    }

    // Delegate token validation to 'authenticate_oauth' event
    if (ev.listenerCount('authenticate_oauth') > 0) {
      ev.emit('authenticate_oauth', token, context.realm, function(/** @type {?Error} */ err, /** @type {?(Uint8Array|Buffer)} */ key) {
        if (err || key === null) {
          ev.emit('auth:failure', { username: null, code: 401, reason: 'invalid-token' });
          send_error(msg, 401, null, null);
          return;
        }
        // Validate integrity with the derived key
        if (msg.integrity_offset !== null) {
      var valid = wire.validate_integrity(raw, /** @type {number} */ (msg.integrity_offset), key);
          if (!valid) {
            ev.emit('auth:failure', { username: null, code: 401, reason: 'bad-integrity' });
            send_error(msg, 401, null, null);
            return;
          }
        }
        route_server_request(msg, key);
      });
    } else {
      // No handler registered
      send_error(msg, 401, null, null);
    }
  }

  // RFC 5389 §10 — Short-term credential: USERNAME + INTEGRITY, no REALM/NONCE
  /**
   * Short-term credential authentication (RFC 5389 §10) — USERNAME +
   * MESSAGE-INTEGRITY, no REALM/NONCE.
   * @param {StunMessage} msg - the decoded message.
   * @param {Uint8Array|Buffer} raw - the complete raw message.
   */
  function authenticate_short_term(msg, raw) {
    var username = msg.getAttribute(wire.ATTR.USERNAME);

    if (username === null || msg.integrity_offset === null) {
      ev.emit('auth:failure', { username: username, code: 400, reason: 'missing-credentials' });
      send_error(msg, 400, null, null);
      return;
    }

    function finish(/** @type {*} */ passwordOrKey) {
      if (passwordOrKey == null) {
        ev.emit('auth:failure', { username: username, code: 401, reason: 'unknown-user' });
        send_error(msg, 401, null, null);
        return;
      }

      // The hook may return either the raw password (string) or a
      // pre-computed short-term key (Buffer/Uint8Array).
      var key = (typeof passwordOrKey === 'string')
        ? wire.compute_short_term_key(passwordOrKey)
        : passwordOrKey;

      var valid = wire.validate_integrity(raw, /** @type {number} */ (msg.integrity_offset), key);
      if (!valid) {
        ev.emit('auth:failure', { username: username, code: 401, reason: 'bad-integrity' });
        send_error(msg, 401, null, null);
        return;
      }

      // Wrong credentials check
      if (context.allocation && context.allocation.username !== null) {
        if (context.allocation.username !== username) {
          ev.emit('auth:failure', { username: username, code: 441, reason: 'wrong-credentials' });
          send_error(msg, 441, null, key);
          return;
        }
      }

      route_server_request(msg, key);
    }

    // Same unified 'authenticate' hook contract as long-term auth:
    // cb(passwordOrKey) or cb(err, passwordOrKey), sync or async.
    // IMPORTANT: consult the static credentials map FIRST. The server always
    // wires a session-level 'authenticate' listener (to forward to the
    // server emitter), so a listenerCount check alone would shadow the
    // static map and make short-term auth with configured credentials
    // impossible — exactly the get_key_for_user ordering for long-term.
    var staticPassword = context.credentials[username];
    if (staticPassword != null) {
      finish(staticPassword);
    } else if (ev.listenerCount('authenticate') > 0) {
      ev.emit('authenticate', username, null, make_auth_cb(finish));
    } else {
      // ICE connectivity checks use USERNAME = "remoteUfrag:localUfrag" with
      // a single shared password (ice-pwd) — direct password fallback.
      finish(context.password || null);
    }
  }

  // RFC 5389 §11 — Long-term credential: USERNAME + REALM + NONCE + INTEGRITY
  /**
   * Long-term credential authentication (RFC 5389 §11) — USERNAME +
   * REALM + NONCE + MESSAGE-INTEGRITY.
   * @param {StunMessage} msg - the decoded message.
   * @param {Uint8Array|Buffer} raw - the complete raw message.
   */
  function authenticate_long_term(msg, raw) {
    var username = msg.getAttribute(wire.ATTR.USERNAME);
    var msg_realm = msg.getAttribute(wire.ATTR.REALM);
    var msg_nonce = msg.getAttribute(wire.ATTR.NONCE);

    // RFC 8489 §14.4: a privacy-conscious client MAY send USERHASH instead
    // of USERNAME. Resolve it against the static credential store (the only
    // enumerable store — hook/secret-backed lookups cannot be reversed).
    // userhash = SHA-256(OpaqueString(username) ":" OpaqueString(realm)).
    if (username === null) {
      var userhash = msg.getAttribute(wire.ATTR.USERHASH);
      if (userhash && msg_realm !== null && msg_realm === context.realm && context.credentials) {
        var keys = Object.keys(context.credentials);
        for (var ui = 0; ui < keys.length; ui++) {
          var candidate = wire.compute_userhash(keys[ui], /** @type {string} */ (context.realm));
          if (candidate.length === userhash.length &&
              crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(userhash))) {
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

    get_key_for_user(username, function(/** @type {?Buffer} */ key) {
      if (key === null) {
        // Credentials were supplied but the user is unknown — a real failure
        // (unlike the initial no-credentials 401, which is the normal flow).
        ev.emit('auth:failure', { username: username, code: 401, reason: 'unknown-user' });
        send_challenge(msg);
        return;
      }

      // Validate integrity — prefer SHA256 if present, fall back to SHA1
      var valid = false;
      if (msg.integrity_sha256_offset !== null) {
        valid = wire.validate_integrity_sha256(raw, /** @type {number} */ (msg.integrity_sha256_offset), key);
      } else if (msg.integrity_offset !== null) {
        valid = wire.validate_integrity(raw, /** @type {number} */ (msg.integrity_offset), key);
      }
      if (!valid) {
        ev.emit('auth:failure', { username: username, code: 401, reason: 'bad-integrity' });
        send_challenge(msg);
        return;
      }

      // RFC 8489 §9.2.1 — bid-down attack prevention
      // If server advertised PASSWORD-ALGORITHMS, client SHOULD include PASSWORD-ALGORITHM
      // If client uses SHA1 but SHA256 was offered, SHOULD reject
      var client_algo = msg.getAttribute(wire.ATTR.PASSWORD_ALGORITHM);
      if (msg.integrity_sha256_offset === null && msg.integrity_offset !== null) {
        // Client used SHA1 — check if we offered SHA256
        if (client_algo && client_algo.algorithm !== 0x0001) {
          // Mismatch: client claims one algo but used another
          ev.emit('auth:failure', { username: username, code: 400, reason: 'algorithm-mismatch' });
          send_error(msg, 400, null, null);
          return;
        }
      }

      // Wrong credentials check
      if (context.allocation && context.allocation.username !== null) {
        if (context.allocation.username !== username) {
          ev.emit('auth:failure', { username: username, code: 441, reason: 'wrong-credentials' });
          send_error(msg, 441, null, key);
          return;
        }
      }

      route_server_request(msg, key);
    });
  }

  /**
   * Route an authenticated server request to its handler.
   * @param {StunMessage} msg - the decoded message.
   * @param {?(Uint8Array|Buffer)} key - the verified HMAC key.
   */
  function route_server_request(msg, key) {
    // Hook: authorize — called after auth, before executing any method
    var username = msg.getAttribute(wire.ATTR.USERNAME);
    if (!check_hook('authorize', {
      method: msg.method,
      methodName: wire.METHOD_NAME[msg.method] || null,
      username: username,
      source: context.source,
    })) {
      send_error(msg, 403, null, key); // Forbidden
      return;
    }

    switch (msg.method) {
      case wire.METHOD.BINDING:           handle_binding(msg); break;
      case wire.METHOD.ALLOCATE:          handle_allocate(msg, key); break;
      case wire.METHOD.REFRESH:           handle_refresh(msg, key); break;
      case wire.METHOD.CREATE_PERMISSION: handle_create_permission(msg, key); break;
      case wire.METHOD.CHANNEL_BIND:      handle_channel_bind(msg, key); break;
      case wire.METHOD.CONNECT:           handle_connect(msg, key); break;
      case wire.METHOD.CONNECTION_BIND:   handle_connection_bind(msg, key); break;
      default: send_error(msg, 400, null, key); break;
    }
  }


  /* ====================== Server handlers ====================== */

  /**
   * BINDING request handler (RFC 8489 §6 / RFC 5780 CHANGE-REQUEST).
   * @param {StunMessage} msg - the decoded request.
   */
  function handle_binding(msg) {
    if (context.source === null) { send_error(msg, 400, null, null); return; }

    var response_attrs = [
      { type: wire.ATTR.XOR_MAPPED_ADDRESS, value: context.source },
    ];

    // RFC 5780 — RESPONSE-ORIGIN: address the response is sent from
    if (context.localAddress) {
      response_attrs.push({ type: wire.ATTR.RESPONSE_ORIGIN, value: context.localAddress });
    }

    // RFC 5780 — OTHER-ADDRESS: the secondary address for NAT tests
    if (context.secondaryAddress) {
      response_attrs.push({ type: wire.ATTR.OTHER_ADDRESS, value: context.secondaryAddress });
    }

    // RFC 5780 — CHANGE-REQUEST: client asks response from different IP/port
    var change = msg.getAttribute(wire.ATTR.CHANGE_REQUEST);
    if (change) {
      // Emit 'change_request' — Socket layer must send the response from the
      // alternate address. If no transport layer is listening, respond from
      // the primary address (RFC 5780 §5: an unhonorable CHANGE-REQUEST is
      // ignored and the request processed normally) — never leave the client
      // hanging on retransmissions.
      if (ev.listenerCount('change_request') > 0) {
        ev.emit('change_request', msg, change, response_attrs);
      } else {
        send_success(msg, response_attrs, null);
      }
      return;
    }

    send_success(msg, response_attrs, null);
  }

  /**
   * ALLOCATE request handler (RFC 8656 §7, RFC 5766 §14.6/§14.9,
   * RFC 6156). The response is deferred until the transport layer
   * confirms a bound relay port (`alloc.confirm`).
   * @param {StunMessage} msg - the decoded request.
   * @param {?(Uint8Array|Buffer)} key - the verified HMAC key.
   */
  function handle_allocate(msg, key) {
    if (context.allocation !== null) {
      send_error(msg, 437, null, key);
      return;
    }

    var transport = msg.getAttribute(wire.ATTR.REQUESTED_TRANSPORT);
    if (transport === null) { send_error(msg, 400, null, key); return; }
    // RFC 5766: UDP (17) required. RFC 6062: TCP (6) also allowed for TCP relay.
    if (transport !== wire.TRANSPORT.UDP && transport !== wire.TRANSPORT.TCP) {
      send_error(msg, 442, null, key); return;
    }

    // RFC 8656 §7.2 step 4: DONT-FRAGMENT requires the server to send UDP
    // datagrams with the DF bit set. Node's dgram cannot set IP_DONTFRAG, so
    // DONT-FRAGMENT is treated as an unknown comprehension-required attribute
    // → 420 with the attribute listed in UNKNOWN-ATTRIBUTES (the client then
    // knows to retry without it). Accepting it silently would be a lie.
    if (msg.getAttribute(wire.ATTR.DONT_FRAGMENT) !== null) {
      send_error(msg, 420, [
        { type: wire.ATTR.ERROR_CODE, value: { code: 420 } },
        { type: wire.ATTR.UNKNOWN_ATTRIBUTES, value: [wire.ATTR.DONT_FRAGMENT] },
      ], key);
      return;
    }

    // RESERVATION-TOKEN and EVEN-PORT together is invalid
    var reservation_token = msg.getAttribute(wire.ATTR.RESERVATION_TOKEN);
    var even_port = msg.getAttribute(wire.ATTR.EVEN_PORT);
    if (reservation_token !== null && even_port !== null) {
      send_error(msg, 400, null, key);
      return;
    }

    // RFC 6156 — REQUESTED-ADDRESS-FAMILY (0x0017)
    var requested_family = msg.getAttribute(wire.ATTR.REQUESTED_ADDRESS_FAMILY);
    if (requested_family !== null && requested_family !== wire.FAMILY.IPV4 && requested_family !== wire.FAMILY.IPV6) {
      send_error(msg, 440, null, key); // Address Family not Supported
      return;
    }

    // Quota check via synchronous event
    var username = msg.getAttribute(wire.ATTR.USERNAME);
    if (ev.listenerCount('quota') > 0) {
      var allowed = true;
      ev.emit('quota', username, function(/** @type {*} */ result) { allowed = result; });
      if (!allowed) { send_error(msg, 486, null, key); return; }
    }

    var lifetime = msg.getAttribute(wire.ATTR.LIFETIME);
    if (lifetime === null) lifetime = context.defaultAllocateLifetime;

    // Hook: beforeAllocate — can inspect/modify allocation params or reject
    var alloc_info = {
      username: username,
      source: context.source,
      transport: transport,
      lifetime: lifetime,
      requestedFamily: requested_family,
      evenPort: even_port,
      reservationToken: reservation_token,
    };

    if (!check_hook('beforeAllocate', alloc_info)) {
      send_error(msg, 403, null, key);
      return;
    }

    // Hook may have modified lifetime
    lifetime = alloc_info.lifetime;

    var alloc = create_allocation(msg, transport, lifetime);

    // Store flags for Socket layer
    alloc.evenPort = even_port;
    alloc.reservationToken = reservation_token;
    alloc.requestedFamily = requested_family;

    // RFC 8656 — ADDITIONAL-ADDRESS-FAMILY for dual-stack allocation
    var additional_family = msg.getAttribute(wire.ATTR.ADDITIONAL_ADDRESS_FAMILY);
    if (additional_family !== null) {
      if (additional_family !== wire.FAMILY.IPV4 && additional_family !== wire.FAMILY.IPV6) {
        additional_family = null;
      } else if (additional_family === requested_family || (requested_family === null && additional_family === wire.FAMILY.IPV4)) {
        additional_family = null;
      }
    }
    alloc.additionalFamily = additional_family;

    // Deferred response: Socket needs to bind relay port first, then call alloc.confirm(addr)
    // If nobody calls confirm synchronously during the 'allocate' event, send response immediately
      alloc._confirmed = false;
      alloc._responseSent = false;

    alloc.confirm = function(/** @type {{ip: string, port: number}} */ addr, /** @type {?{reservationToken: Uint8Array}} */ extra) {
      if (alloc._responseSent) return; // guard against double-confirm
      alloc._responseSent = true;
      alloc._confirmed = true;
      alloc.relayAddress = addr;
      /** @type {Array<*>} */
      var success_attrs = [
        { type: wire.ATTR.XOR_RELAYED_ADDRESS, value: alloc.relayAddress },
        { type: wire.ATTR.XOR_MAPPED_ADDRESS, value: context.source },
        { type: wire.ATTR.LIFETIME, value: alloc.lifetime },
      ];
      // RFC 5766 §14.9 — EVEN-PORT with the R bit reserves port+1; the token
      // identifying the reservation MUST be returned in the success response.
      if (extra && extra.reservationToken) {
        success_attrs.push({ type: wire.ATTR.RESERVATION_TOKEN, value: extra.reservationToken });
      }
      send_success(msg, success_attrs, key);
    };

    alloc.reject = function(/** @type {?{code?: number, message?: string}} */ err) {
      if (alloc._responseSent) return;
      alloc._responseSent = true;
      alloc._confirmed = true;
      expire_allocation();
      // err may carry a specific STUN error code (e.g. 440 Address Family not
      // Supported when an IPv6 relay cannot be allocated, RFC 6156 §4.1.1);
      // default is 508 Insufficient Capacity.
      var code = (err && err.code) || 508;
      send_error(msg, code, null, key);
    };

    // Emit allocate event — Socket.js binds a real relay port and calls
    // alloc.confirm(addr). A success response must NEVER carry a relay
    // address that was never bound (a "fake" allocation): if no transport
    // layer confirmed synchronously, reject honestly instead.
    ev.emit('allocate', alloc);
    if (!alloc._confirmed) {
      alloc.reject({ code: 508, message: 'No relay socket bound (missing transport layer)' });
    }
  }

  /**
   * REFRESH request handler (RFC 8656 §8) — `lifetime: 0` deallocates.
   * @param {StunMessage} msg - the decoded request.
   * @param {?(Uint8Array|Buffer)} key - the verified HMAC key.
   */
  function handle_refresh(msg, key) {
    if (context.allocation === null) { send_error(msg, 437, null, key); return; }

    var lifetime = msg.getAttribute(wire.ATTR.LIFETIME);
    if (lifetime === null) lifetime = context.allocation.lifetime;

    // Hook: beforeRefresh — can modify lifetime or reject
    var refresh_info = {
      username: context.allocation.username,
      source: context.source,
      lifetime: lifetime,
      currentLifetime: context.allocation.lifetime,
    };

    if (!check_hook('beforeRefresh', refresh_info)) {
      send_error(msg, 403, null, key);
      return;
    }

    // Hook may have modified lifetime
    lifetime = refresh_info.lifetime;

    refresh_allocation(lifetime);

    // lifetime=0 deallocates (context.allocation is now null) — respond 0.
    // Otherwise respond with the granted (possibly clamped) lifetime.
    var granted = (lifetime === 0 || !context.allocation) ? 0 : context.allocation.lifetime;
    send_success(msg, [
      { type: wire.ATTR.LIFETIME, value: granted },
    ], key);
  }

  /**
   * CREATE_PERMISSION request handler (RFC 8656 §10).
   * @param {StunMessage} msg - the decoded request.
   * @param {?(Uint8Array|Buffer)} key - the verified HMAC key.
   */
  function handle_create_permission(msg, key) {
    if (context.allocation === null) { send_error(msg, 437, null, key); return; }

    var peers = [];
    for (var i = 0; i < msg.attributes.length; i++) {
      if (msg.attributes[i].type === wire.ATTR.XOR_PEER_ADDRESS) {
        peers.push(msg.attributes[i].value);
      }
    }
    if (peers.length === 0) { send_error(msg, 400, null, key); return; }

    // Hook: beforePermission — check each peer
    for (var j = 0; j < peers.length; j++) {
      if (!check_hook('beforePermission', {
        username: context.allocation.username,
        source: context.source,
        peer: peers[j],
      })) {
        send_error(msg, 403, null, key);
        return;
      }
    }

    for (var k = 0; k < peers.length; k++) {
      // add_permission returns false when the peer IP is blocked
      // (loopback/multicast/unspecified — CVE-2020-26262) or the hook
      // chain rejected it. A success response must NOT be sent when no
      // permission was actually granted: reject the whole request with
      // 403 Forbidden (same code the beforePermission hook uses).
      if (!add_permission(peers[k].ip)) {
        send_error(msg, 403, null, key);
        return;
      }
    }

    send_success(msg, [], key);
  }

  /**
   * CHANNEL_BIND request handler (RFC 8656 §12).
   * @param {StunMessage} msg - the decoded request.
   * @param {?(Uint8Array|Buffer)} key - the verified HMAC key.
   */
  function handle_channel_bind(msg, key) {
    if (context.allocation === null) { send_error(msg, 437, null, key); return; }

    var channel_number = msg.getAttribute(wire.ATTR.CHANNEL_NUMBER);
    var peer = msg.getAttribute(wire.ATTR.XOR_PEER_ADDRESS);

    if (channel_number === null || peer === null) { send_error(msg, 400, null, key); return; }
    // RFC 8656 §12 narrowed the usable channel range to 0x4000–0x4FFF (RFC 5766
    // allowed up to 0x7FFF); 0x5000–0xFFFF is reserved for RFC 7983 demux.
    if (channel_number < 0x4000 || channel_number > 0x4FFF) { send_error(msg, 400, null, key); return; }

    // Hook: beforeChannelBind
    if (!check_hook('beforeChannelBind', {
      username: context.allocation.username,
      source: context.source,
      channel: channel_number,
      peer: peer,
    })) {
      send_error(msg, 403, null, key);
      return;
    }

    // RFC 8656 §12.2 / CVE-2020-26262: a blocked peer (loopback/multicast/
    // unspecified) must surface as 403 Forbidden — same code as the
    // beforeChannelBind rejection above. (bind_channel also returns false
    // for blocked peers; distinguishing the codes keeps 400 for genuine
    // binding conflicts — range, rebind — per RFC 8656 §12.2.)
    if (is_blocked_peer(peer.ip)) { send_error(msg, 403, null, key); return; }

    var ok = bind_channel(channel_number, peer);
    if (!ok) { send_error(msg, 400, null, key); return; }

    send_success(msg, [], key);
  }

  /**
   * SEND indication handler (RFC 8656 §11) — relay to the peer.
   * @param {StunMessage} msg - the decoded indication.
   */
  function handle_send_indication(msg) {
    if (context.allocation === null) return;
    // RFC 8656 §11.2 / §18.9: a server that cannot set the DF bit on
    // outgoing datagrams MUST treat DONT-FRAGMENT in a Send indication as
    // an unknown comprehension-required attribute → the indication is
    // discarded. Node's dgram cannot set IP_DONTFRAG, so DONT-FRAGMENT is
    // never supported here.
    if (msg.getAttribute(wire.ATTR.DONT_FRAGMENT) !== null) return;
    var peer = msg.getAttribute(wire.ATTR.XOR_PEER_ADDRESS);
    var data = msg.getAttribute(wire.ATTR.DATA);
    if (peer === null || data === null) return;
    if (!has_permission(peer.ip)) return;

    // Hook: beforeRelay — client → peer direction. listenerCount guard first.
    if (ev.listenerCount('beforeRelay') > 0 && !check_hook('beforeRelay', {
      username: context.allocation.username,
      source: context.source,
      peer: peer,
      size: data.length,
      direction: 'outbound',
    })) return; // silent drop

    context.bytesOut += data.length;
    ev.emit('relay', peer, data);
  }


  /* ====================== TCP relay — RFC 6062 ====================== */

  /**
   * CONNECT request handler (RFC 6062 §5) — TCP relay.
   * @param {StunMessage} msg - the decoded request.
   * @param {?(Uint8Array|Buffer)} key - the verified HMAC key.
   */
  function handle_connect(msg, key) {
    // Must have allocation with TCP transport
    if (context.allocation === null) { send_error(msg, 437, null, key); return; }

    var peer = msg.getAttribute(wire.ATTR.XOR_PEER_ADDRESS);
    if (peer === null) { send_error(msg, 400, null, key); return; }

    // Must have permission for this peer
    if (!has_permission(peer.ip)) {
      send_error(msg, 403, null, key);
      return;
    }

    // Check if connection to this peer already exists
    var conn_keys = Object.keys(context.tcpConnections);
    for (var i = 0; i < conn_keys.length; i++) {
      var existing = context.tcpConnections[conn_keys[i]];
      if (existing.peer.ip === peer.ip && existing.peer.port === peer.port) {
        send_error(msg, 446, null, key); // Connection Already Exists
        return;
      }
    }

    // Hook: beforeConnect
    if (!check_hook('beforeConnect', {
      username: context.allocation.username,
      source: context.source,
      peer: peer,
    })) {
      send_error(msg, 403, null, key);
      return;
    }

    // Assign connection ID
    var connectionId = context.nextConnectionId++;

    context.tcpConnections[connectionId] = {
      peer: peer,
      state: 'pending',
    };

    // Emit 'connect_peer' — Socket layer opens the actual TCP connection
    ev.emit('connect_peer', connectionId, peer, function(/** @type {?Error} */ err) {
      if (err) {
        delete context.tcpConnections[connectionId];
        send_error(msg, 447, null, key); // Connection Timeout or Failure
        return;
      }

      context.tcpConnections[connectionId].state = 'established';

      send_success(msg, [
        { type: wire.ATTR.CONNECTION_ID, value: connectionId },
      ], key);

      // Send ConnectionAttempt indication to client
      send_indication(wire.METHOD.CONNECTION_ATTEMPT, [
        { type: wire.ATTR.XOR_PEER_ADDRESS, value: peer },
        { type: wire.ATTR.CONNECTION_ID, value: connectionId },
      ]);
    });
  }

  /**
   * CONNECTION-BIND request handler (RFC 6062 §6) — TCP relay.
   * @param {StunMessage} msg - the decoded request.
   * @param {?(Uint8Array|Buffer)} key - the verified HMAC key.
   */
  function handle_connection_bind(msg, key) {
    var connectionId = msg.getAttribute(wire.ATTR.CONNECTION_ID);
    if (connectionId === null) { send_error(msg, 400, null, key); return; }

    var conn = context.tcpConnections[connectionId];
    if (!conn || conn.state !== 'established') {
      send_error(msg, 400, null, key);
      return;
    }

    // Emit 'connection_bind' — Socket layer binds this TCP stream to the peer connection
    ev.emit('connection_bind', connectionId, conn.peer, function(/** @type {?Error} */ err) {
      if (err) {
        send_error(msg, 400, null, key);
        return;
      }
      send_success(msg, [], key);
    });
  }


  /* ====================== Client-side processing ====================== */

  // Pending request tracking for auto-retry on 401/438
  /**
   * Client-side pending request record (401/438 auto-retry state).
   * @typedef {Object} PendingRequest
   * @property {number} method - wire.METHOD value.
   * @property {Array<*>} attributes - base attributes (before auth).
   * @property {number} retries - 401/438 retry counter.
 * @property {(function(?Error, ...*): void)|null} cb - outcome callback.
 */
  /** @type {?PendingRequest} */
  var _pendingRequest = null; // { method, attributes, retries, cb }
  /** @type {?Uint8Array} */
  var _pendingTransactionId = null; // 12-byte Uint8Array

  // Settle the pending request's callback (Node convention: fires on the
  // final outcome — success response, error response, or timeout — not on
  // send). Returns the cb so the caller can fire it after event dispatch.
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
    ev.emit('timeout');
    if (cb) cb(new Error('STUN transaction timed out'));
  }

  /**
   * Client-side message processing: transaction-id match, success/error
   * settlement, 401/438 auto-retry, Data-indication routing.
   * @param {StunMessage} msg - the decoded response/indication.
   */
  function process_client_message(msg) {
    // RFC 8489 §6.3.3: client MUST verify transactionId matches pending request
    if (_pendingTransactionId !== null && msg.transactionId) {
      var match = true;
      for (var ti = 0; ti < 12; ti++) {
        if (msg.transactionId[ti] !== _pendingTransactionId[ti]) { match = false; break; }
      }
      if (!match) return; // silently discard unmatched response
    }

    if (msg.cls === wire.CLASS.SUCCESS) {
      // Client-side CHANNEL_BIND (RFC 8656 §12.5): the server does not echo
      // the binding in the success response — the client must remember its own
      // channel→peer mapping, or inbound ChannelData (RFC 8656 §13) has no
      // peer to route to and is silently dropped. Register from the request
      // we sent (re-covers the auto-refresh re-bind path too).
      if (_pendingRequest && _pendingRequest.method === wire.METHOD.CHANNEL_BIND) {
        var _cb_ch = null, _cb_peer = null;
        for (var _ci = 0; _ci < _pendingRequest.attributes.length; _ci++) {
          var _a = _pendingRequest.attributes[_ci];
          if (_a.type === wire.ATTR.CHANNEL_NUMBER) _cb_ch = _a.value;
          else if (_a.type === wire.ATTR.XOR_PEER_ADDRESS) _cb_peer = _a.value;
        }
        if (_cb_ch !== null && _cb_peer) client_record_channel(_cb_ch, _cb_peer);
      }
      var okCb = take_pending_cb();
      _pendingRequest = null;
      _pendingTransactionId = null;
      stop_retransmission();
      ev.emit('success', msg);
      ev.emit((wire.METHOD_NAME[msg.method] || 'unknown') + ':success', msg);
      if (okCb) okCb(null, msg);
      return;
    }

    if (msg.cls === wire.CLASS.ERROR) {
      var err = msg.getAttribute(wire.ATTR.ERROR_CODE);

      // 300 Try Alternate — emit redirect event with alternate server info
      if (err && err.code === 300) {
        var alt_server = msg.getAttribute(wire.ATTR.ALTERNATE_SERVER);
        var alt_domain = msg.getAttribute(wire.ATTR.ALTERNATE_DOMAIN);
        var redirectCb = take_pending_cb();
        _pendingRequest = null;
        _pendingTransactionId = null;
        stop_retransmission();
        ev.emit('redirect', { server: alt_server, domain: alt_domain });
        if (redirectCb) {
          var redirectErr = /** @type {Error & {code?: number, server?: *, domain?: *}} */ (new Error('300 Try Alternate'));
          redirectErr.code = 300; redirectErr.server = alt_server; redirectErr.domain = alt_domain;
          redirectCb(redirectErr);
        }
        return;
      }

      // Auto-retry on 401 Unauthorized — extract realm+nonce and resend
      if (err && err.code === 401 && _pendingRequest && _pendingRequest.retries < 1) {
        var new_realm = msg.getAttribute(wire.ATTR.REALM);
        var new_nonce = msg.getAttribute(wire.ATTR.NONCE);
        if (new_realm && new_nonce && context.username && context.password) {
          context.realm = new_realm;
          context.nonce = new_nonce;
          _clientKeyInputs = null; // invalidate key cache

          // RFC 8489 §9.2.1 — bid-down prevention: extract PASSWORD-ALGORITHMS
          var pw_algos = msg.getAttribute(wire.ATTR.PASSWORD_ALGORITHMS);
          if (pw_algos && pw_algos.length > 0) {
            // Prefer SHA256 (0x0002) over MD5 (0x0001)
            for (var pa = 0; pa < pw_algos.length; pa++) {
              if (pw_algos[pa].algorithm === 0x0002) { context.passwordAlgorithm = 0x0002; break; }
            }
            if (!context.passwordAlgorithm) context.passwordAlgorithm = pw_algos[0].algorithm;
          }

          _pendingRequest.retries++;
          send_client_request(_pendingRequest.method, _pendingRequest.attributes, undefined, true);
          return;
        }
      }

      // Auto-retry on 438 Stale Nonce — extract new nonce and resend
      if (err && err.code === 438 && _pendingRequest && _pendingRequest.retries < 1) {
        var stale_nonce = msg.getAttribute(wire.ATTR.NONCE);
        if (stale_nonce) {
          context.nonce = stale_nonce;
          _pendingRequest.retries++;
          send_client_request(_pendingRequest.method, _pendingRequest.attributes, undefined, true);
          return;
        }
      }

      var errCb = take_pending_cb();
      _pendingRequest = null;
      _pendingTransactionId = null;
      stop_retransmission();
      ev.emit('error_response', msg, err);
      ev.emit((wire.METHOD_NAME[msg.method] || 'unknown') + ':error', msg, err);
      if (errCb) {
        var errObj = /** @type {Error & {code?: number, msg?: *}} */ (new Error(err.reason || ('STUN error ' + err.code)));
        errObj.code = err.code;
        errObj.msg = msg;
        errCb(errObj);
      }
      return;
    }

    if (msg.method === wire.METHOD.DATA && msg.cls === wire.CLASS.INDICATION) {
      var peer = msg.getAttribute(wire.ATTR.XOR_PEER_ADDRESS);
      var data = msg.getAttribute(wire.ATTR.DATA);
      var icmp = msg.getAttribute(wire.ATTR.ICMP);
      // RFC 8656 §11.5 — an ICMP-carrying Data indication has no DATA attr:
      // the server is telling us a previous Send to this peer hit an ICMP error.
      if (peer && icmp) ev.emit('icmp', peer, icmp);
      else if (peer && data) ev.emit('data', peer, data, null);
    }
  }


  /* ====================== Client-side send helpers ====================== */

  // Cached client key — invalidated when username/realm/password change in set_context
  /** @type {?Buffer} */
  var _clientKey = null;
  /** @type {?string} */
  var _clientKeyInputs = null; // 'user:realm:pass' to detect changes

  function get_client_key() {
    if (context.authMech === 'long-term' && context.username && context.realm && context.password) {
      var inputs = context.username + ':' + context.realm + ':' + context.password;
      if (_clientKeyInputs !== inputs) {
        _clientKey = wire.compute_long_term_key(context.username, context.realm, context.password);
        _clientKeyInputs = inputs;
      }
      return _clientKey;
    }
    if (context.authMech === 'short-term' && context.password) {
      return wire.compute_short_term_key(context.password);
    }
    return null;
  }

  // RFC 8489 §6.2.1 — UDP: retransmission with exponential backoff
  // RFC 8489 §6.2.2 — TCP: transaction timeout Ti (default 39.5s)
  /** @type {?NodeJS.Timeout} */
  var _rtoTimer = null;
  var _rtoAttempt = 0;
  /** @type {?Uint8Array} */
  var _rtoLastBuf = null;
  var _rtoMaxRetries = 7;
  var _rtoBase = context.rto || null;
  var _tcpTimeout = options.tcpTimeout || 39500; // Ti = 39.5s default

  /**
   * Arm retransmission (UDP backoff) or the single Ti timeout (reliable
   * transports) for a sent request.
   * @param {Uint8Array|Buffer} buf - the encoded request.
   */
  function start_retransmission(buf) {
    stop_retransmission();
    if (_rtoBase !== null) {
      // UDP/DTLS mode: exponential-backoff retransmission (RFC 8489 §6.2.1).
      _rtoLastBuf = buf;
      _rtoAttempt = 0;
      schedule_retransmit();
    } else {
      // TCP/TLS/WS mode: reliable transport — a single transaction timeout Ti
      // (RFC 8489 §6.2.2), no retransmission.
      _rtoLastBuf = buf;
      _rtoTimer = setTimeout(function() {
        _rtoTimer = null;
        settle_timeout();
      }, _tcpTimeout);
    }
  }

  function schedule_retransmit() {
    if (_rtoAttempt >= _rtoMaxRetries) {
      // Timeout — no response
      settle_timeout();
      return;
    }
    var delay = /** @type {number} */ (_rtoBase) * Math.pow(2, _rtoAttempt);
    if (delay > 16 * /** @type {number} */ (_rtoBase)) delay = 16 * /** @type {number} */ (_rtoBase); // Rm cap
    _rtoTimer = setTimeout(function() {
      _rtoAttempt++;
      ev.emit('message', _rtoLastBuf); // resend
      schedule_retransmit();
    }, delay);
  }

  function stop_retransmission() {
    if (_rtoTimer) { clearTimeout(_rtoTimer); _rtoTimer = null; }
    _rtoLastBuf = null;
    _rtoAttempt = 0;
  }

  /**
   * Encode and send one client request, storing it for 401/438 auto-retry
   * and settlement. The callback fires on the final outcome, not on send.
   * @param {number} method - wire.METHOD value.
   * @param {Array<*>} attributes - attribute list.
   * @param {function(?Error, ...*): void=} cb - outcome callback.
   * @param {boolean=} _isAuthRetry - internal 401/438 retry flag.
   */
  function send_client_request(method, attributes, cb, _isAuthRetry) {
    // Save for auto-retry on 401/438 (base attributes, before auth).
    // Always snapshot on a NEW request — matching only on method would keep
    // stale attributes when the same method is sent twice with different
    // arguments (e.g. createPermission for a different peer). The internal
    // 401/438 retry path passes _isAuthRetry to preserve the retry counter.
    if (!_isAuthRetry) {
      _pendingRequest = { method: method, attributes: attributes, retries: 0, cb: cb || null };
    } else if (_pendingRequest) {
      // Preserve the original callback across 401/438 retries.
      _pendingRequest.cb = _pendingRequest.cb || cb || null;
    }

    // Build auth attributes
    var final_attrs = attributes;
    if (context.authMech === 'long-term' && context.username && context.realm && context.nonce) {
      final_attrs = attributes.concat([
        { type: wire.ATTR.USERNAME, value: context.username },
        { type: wire.ATTR.REALM, value: context.realm },
        { type: wire.ATTR.NONCE, value: context.nonce },
      ]);
    } else if (context.authMech === 'short-term' && context.username) {
      final_attrs = attributes.concat([
        { type: wire.ATTR.USERNAME, value: context.username },
      ]);
    }

    // Client may echo PASSWORD-ALGORITHM to indicate chosen algo
    if (context.authMech === 'long-term' && context.passwordAlgorithm) {
      final_attrs = final_attrs.concat([
        { type: wire.ATTR.PASSWORD_ALGORITHM, value: { algorithm: context.passwordAlgorithm, params: new Uint8Array(0) } },
      ]);
    }

    if (context.software) {
      final_attrs = final_attrs.concat([{ type: wire.ATTR.SOFTWARE, value: context.software }]);
    }

    // RFC 8489 §9.2.1: if we chose a password algorithm (e.g. SHA256 after
    // the server advertised PASSWORD-ALGORITHMS), the MESSAGE-INTEGRITY
    // variant MUST match. Otherwise the server sees mismatched algo/integrity
    // and rejects with 400 Bad Request (bid-down protection).
    var integrity_algo = 'sha1';
    if (context.authMech === 'long-term' && context.passwordAlgorithm === 0x0002) {
      integrity_algo = 'sha256';
    }

    var result = wire.encode_message({
      method: method,
      cls: wire.CLASS.REQUEST,
      attributes: final_attrs,
      key: get_client_key(),
      integrity: integrity_algo,
      fingerprint: context.useFingerprint !== false,
    });

    ev.emit('message', result.buf);
    _pendingTransactionId = result.transactionId;
    start_retransmission(result.buf);
    // NOTE: the callback does NOT fire here. Per Node convention it fires on
    // the transaction's final outcome: success response → cb(null, msg),
    // error response → cb(err), timeout → cb(timeoutError). Stored in
    // _pendingRequest and settled by process_client_message / settle_timeout.
  }


  /* ====================== set_context ====================== */

  /**
   * Patch session context fields (auth config, source, relay address…).
   * @param {Record<string, *>} options - partial context patch.
   */
  function set_context(options) {
    var has_changed = false;

    if (options && typeof options === 'object') {

      if ('source' in options) {
        if (options.source !== context.source) {
          context.source = options.source;
          has_changed = true;
        }
      }

      if ('realm' in options) {
        if (options.realm !== context.realm) {
          context.realm = options.realm;
          has_changed = true;
        }
      }

      if ('nonce' in options) {
        if (options.nonce !== context.nonce) {
          context.nonce = options.nonce;
          has_changed = true;
        }
      }

      if ('username' in options) {
        if (options.username !== context.username) {
          context.username = options.username;
          has_changed = true;
        }
      }

      if ('password' in options) {
        if (options.password !== context.password) {
          context.password = options.password;
          has_changed = true;
        }
      }

      if ('authMech' in options) {
        if (options.authMech !== context.authMech) {
          context.authMech = options.authMech;
          has_changed = true;
        }
      }

      if ('secret' in options) {
        if (options.secret !== context.secret) {
          context.secret = options.secret;
          has_changed = true;
        }
      }

      if ('software' in options) {
        if (options.software !== context.software) {
          context.software = options.software;
          has_changed = true;
        }
      }

      if ('relayIp' in options) {
        if (options.relayIp !== context.relayIp) {
          context.relayIp = options.relayIp;
          has_changed = true;
        }
      }

      if ('externalIp' in options) {
        if (options.externalIp !== context.externalIp) {
          context.externalIp = options.externalIp;
          has_changed = true;
        }
      }

      if ('credentials' in options) {
        context.credentials = options.credentials;
        has_changed = true;
      }

      // Allow Socket layer to update relay address after real port binding
      if ('relayAddress' in options && context.allocation) {
        context.allocation.relayAddress = options.relayAddress;
        has_changed = true;
      }
    }

    if (has_changed) ev.emit('contextChanged', context);
  }


  /* ====================== Client auto-refresh ====================== */

  /** @type {?NodeJS.Timeout} */
  var _refreshTimer = null;
  /** @type {Record<string, NodeJS.Timeout>} */
  var _permissionTimers = {};  // ip → timer
  /** @type {Record<number|string, NodeJS.Timeout>} */
  var _channelTimers = {};     // channel → timer
  var _autoRefresh = false;

  function enable_auto_refresh() {
    _autoRefresh = true;
  }

  // Schedule allocation refresh (lifetime - 60s margin, minimum 30s)
  /**
   * Schedule the allocation refresh (lifetime − 60 s margin, min 30 s).
   * @param {number} lifetime - the granted lifetime (seconds).
   */
  function schedule_allocation_refresh(lifetime) {
    if (!_autoRefresh || context.isServer) return;
    if (_refreshTimer) clearTimeout(_refreshTimer);
    var delay = Math.max((lifetime - 60) * 1000, 30000);
    _refreshTimer = setTimeout(function() {
      if (context.state === 'closed') return;
      send_client_request(wire.METHOD.REFRESH, [
        { type: wire.ATTR.LIFETIME, value: lifetime },
      ]);
      // Re-schedule on success (handled by allocate:success)
    }, delay);
  }

  // Schedule permission refresh (every 4 min, expires at 5). Periodic:
  // each fire re-arms itself, so permissions stay alive for the whole
  // session lifetime (until close() or auto-refresh is never enabled).
  /**
   * Schedule the periodic permission refresh (every 4 min, expiry 5 min).
   * @param {Array<*>} peers - the permitted peers.
   */
  function schedule_permission_refresh(peers) {
    if (!_autoRefresh || context.isServer) return;
    var key = peers.map(function(p) { return p.ip || p; }).join(',');
    if (_permissionTimers[key]) clearTimeout(_permissionTimers[key]);
    _permissionTimers[key] = setTimeout(function() {
      if (context.state === 'closed') return;
      var attrs = [];
      for (var i = 0; i < peers.length; i++) {
        var p = typeof peers[i] === 'string' ? { ip: peers[i], port: 0 } : peers[i];
        attrs.push({ type: wire.ATTR.XOR_PEER_ADDRESS, value: p });
      }
      send_client_request(wire.METHOD.CREATE_PERMISSION, attrs);
      schedule_permission_refresh(peers); // re-arm — keep the permission alive
    }, 240000); // 4 minutes
  }

  // Schedule channel rebind (every 9 min, expires at 10). Periodic — see above.
  /**
   * Schedule the periodic channel rebind (every 9 min, expiry 10 min).
   * @param {number} channel - channel number.
   * @param {*} peer - bound peer.
   */
  function schedule_channel_refresh(channel, peer) {
    if (!_autoRefresh || context.isServer) return;
    if (_channelTimers[channel]) clearTimeout(_channelTimers[channel]);
    _channelTimers[channel] = setTimeout(function() {
      if (context.state === 'closed') return;
      var p = typeof peer === 'string' ? { ip: peer, port: 0 } : peer;
      send_client_request(wire.METHOD.CHANNEL_BIND, [
        { type: wire.ATTR.CHANNEL_NUMBER, value: channel },
        { type: wire.ATTR.XOR_PEER_ADDRESS, value: p },
      ]);
      schedule_channel_refresh(channel, peer); // re-arm — keep the binding alive
    }, 540000); // 9 minutes
  }

  function clear_refresh_timers() {
    if (_refreshTimer) { clearTimeout(_refreshTimer); _refreshTimer = null; }
    var pk = Object.keys(_permissionTimers);
    for (var i = 0; i < pk.length; i++) clearTimeout(_permissionTimers[pk[i]]);
    _permissionTimers = {};
    var ck = Object.keys(_channelTimers);
    for (var j = 0; j < ck.length; j++) clearTimeout(_channelTimers[ck[j]]);
    _channelTimers = {};
  }

  // Hook into success events for auto-scheduling + client-side state
  if (!context.isServer) {
    // RFC 8656 §12.2/§13 — the client keeps its own allocation record (relay
    // address, lifetime, permission and channel bookkeeping). Without it,
    // inbound ChannelData has no channel→peer map and is silently dropped.
    ev.on('allocate:success', function(msg) {
      var relay = msg.getAttribute(wire.ATTR.XOR_RELAYED_ADDRESS);
      var lt = msg.getAttribute(wire.ATTR.LIFETIME) || context.defaultAllocateLifetime;
      var alloc = context.allocation || /** @type {AllocationRecord} */ ({
        relayAddress: relay || null,
        lifetime: lt,
        expiresAt: Date.now() + (lt * 1000),
        transport: wire.TRANSPORT.UDP,
        permissions: {},
        channels: {},
        username: context.username || null,
        timer: null,
      });
      if (relay) alloc.relayAddress = relay;
      alloc.lifetime = lt;
      alloc.expiresAt = Date.now() + (lt * 1000);
      context.allocation = alloc;
      if (_autoRefresh) schedule_allocation_refresh(lt);
    });
    ev.on('refresh:success', function(msg) {
      var lt = msg.getAttribute(wire.ATTR.LIFETIME);
      if (lt !== null && lt !== undefined) {
        if (lt === 0) {
          expire_allocation();
        } else if (context.allocation) {
          context.allocation.lifetime = lt;
          context.allocation.expiresAt = Date.now() + (lt * 1000);
        }
      }
      if (lt && lt > 0 && _autoRefresh) schedule_allocation_refresh(lt);
    });
    ev.on('create_permission:success', function(msg) {
      if (!context.allocation) return;
      // Record the granted permissions locally (same 5-min expiry as the
      // server). The response carries no attributes — read the request we sent.
      if (_pendingRequest && _pendingRequest.method === wire.METHOD.CREATE_PERMISSION) {
        for (var _pi = 0; _pi < _pendingRequest.attributes.length; _pi++) {
          var _pa = _pendingRequest.attributes[_pi];
          if (_pa.type === wire.ATTR.XOR_PEER_ADDRESS && _pa.value) add_permission(_pa.value.ip);
        }
      }
    });
    ev.on('channel_bind:success', function() {
      // Re-schedule handled by caller via schedule_channel_refresh
    });
  }


  /* ====================== close ====================== */

  function close() {
    stop_retransmission();
    clear_refresh_timers();
    // An in-flight request can never complete — settle its callback honestly.
    var cb = take_pending_cb();
    if (cb) cb(new Error('Session closed'));
    if (context.allocation) expire_allocation();
    context.state = 'closed';
    ev.emit('close');
  }


  /* ====================== API ====================== */

  /**
   * Public API surface of a Session. Instances are event emitters;
   * client-side methods take Node-convention callbacks that fire on the
   * FINAL outcome (`cb(null, msg)` on success, `cb(err)` with
   * `err.code` on an error response, timeout, or close).
   * @namespace Session
   */
  var api = {
    /** Raw internal context — advanced use only. @type {object} */
    context: context,
    /** `true` when this Session acts as a server. @type {boolean} */
    isServer: context.isServer,

    /**
     * Subscribe to a session event.
     * @param {string} name - event name.
     * @param {function(...*): void} fn - listener.
     * @returns {void}
     */
    on:  function(name, fn) { ev.on(name, fn); },
    /**
     * Unsubscribe from a session event.
     * @param {string} name - event name.
     * @param {function(...*): void} fn - listener.
     * @returns {void}
     */
    off: function(name, fn) { ev.off(name, fn); },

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
    set_context: set_context,
    /**
     * Close the session: stops retransmission/refresh timers, settles any
     * pending request callback with an error, expires the allocation, and
     * emits `'close'`.
     */
    close: close,

    /**
     * Add a static credential (server-side).
     * @param {string} u - username.
     * @param {string} p - password.
     */
    addUser: function(u, p) { context.credentials[u] = p; },
    /**
     * Remove a static credential (server-side).
     * @param {string} u - username.
     */
    removeUser: function(u) { delete context.credentials[u]; },

    // Server-side
    /**
     * Send a DATA indication to the client (RFC 8656 §11.4).
     * @param {import('../index.js').Address} peer - peer whose data is being relayed.
     * @param {Uint8Array|Buffer} data - the relayed payload.
     */
    sendData: function(peer, data) {
      send_indication(wire.METHOD.DATA, [
        { type: wire.ATTR.XOR_PEER_ADDRESS, value: peer },
        { type: wire.ATTR.DATA, value: data },
      ]);
    },
    /**
     * Notify the client that relaying to a peer hit an ICMP error
     * (RFC 8656 §11.5): Data indication with XOR-PEER-ADDRESS + ICMP,
     * no DATA attribute.
     * @param {import('../index.js').Address} peer - the peer the error concerns.
     * @param {{type: number, code: number, data: *}} icmp - ICMP
     *   type/code (family-aware).
     */
    sendIcmpError: function(peer, icmp) {
      send_indication(wire.METHOD.DATA, [
        { type: wire.ATTR.XOR_PEER_ADDRESS, value: peer },
        { type: wire.ATTR.ICMP, value: icmp },
      ]);
    },
    /**
     * Send a ChannelData message to the client (RFC 8656 §12.4).
     * @param {number} channel_number - bound channel number.
     * @param {Uint8Array|Buffer} data - payload.
     */
    sendChannelData: function(channel_number, data) {
      ev.emit('message', wire.encode_channel_data(channel_number, data));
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
     * @returns {import('../index.js').Address|null} the bound peer, or `null`.
     */
    getPeerByChannel: get_peer_by_channel,
    /**
     * Resolve a peer address to its bound channel number.
     * @param {string} ip - peer IP.
     * @param {number} port - peer port.
     * @returns {number|null}
     */
    getChannelByPeer: function(ip, port) { return get_channel_by_peer(ip, port); },
    /**
     * The current allocation record (client and server side).
     * @returns {import('../index.js').Allocation|null}
     */
    getAllocation: function() { return context.allocation; },
    /**
     * Relay byte counters.
     * @returns {{bytesIn: number, bytesOut: number}}
     */
    getBandwidth: function() { return { bytesIn: context.bytesIn, bytesOut: context.bytesOut }; },

    /**
     * Send a 300 Try Alternate response, redirecting the client to
     * another server (RFC 8489 §10).
     * @param {StunMessage} msg - the request being redirected.
     * @param {import('../index.js').Address} alternateServer - the alternate server address.
     */
    redirect: function(msg, alternateServer) { send_redirect(msg, alternateServer); },

    /**
     * Check whether a peer IP is blocked by the security policy
     * (loopback/multicast/unspecified, CVE-2020-26262).
     * @param {string} ip - peer IP.
     * @returns {boolean}
     */
    isBlockedPeer: function(ip) { return is_blocked_peer(ip); },

    // Client-side
    /**
     * Send a BINDING request (RFC 8489 §6). With optional attributes —
     * e.g. CHANGE-REQUEST for RFC 5780 NAT tests.
     * @param {Array<import('../index.js').AttributeInput>} [attrs] - attributes.
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    binding: function(attrs, cb) {
      if (typeof attrs === 'function') { cb = attrs; attrs = []; }
      send_client_request(wire.METHOD.BINDING, attrs || [], cb);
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
     * @param {function(?Error, *): void} [cb] - fires on the response; the success
     *   message carries XOR-RELAYED-ADDRESS, XOR-MAPPED-ADDRESS, LIFETIME
     *   and optionally RESERVATION-TOKEN.
     */
    allocate: function(options, cb) {
      options = options || {};
      /** @type {Array<*>} */
      var a = [{ type: wire.ATTR.REQUESTED_TRANSPORT, value: options.transport || wire.TRANSPORT.UDP }];
      if (options.lifetime) a.push({ type: wire.ATTR.LIFETIME, value: options.lifetime });
      if (options.dontFragment) a.push({ type: wire.ATTR.DONT_FRAGMENT, value: true });
      // RFC 5766 §14.6: evenPort: true → even port + reserve port+1 (R bit);
      //                 evenPort: { reserve: false } → even port only.
      if (options.evenPort) a.push({ type: wire.ATTR.EVEN_PORT, value: options.evenPort });
      // RFC 5766 §14.9: claim a previously reserved port (8-byte token from
      // a prior Allocate success that used evenPort with the R bit).
      if (options.reservationToken) a.push({ type: wire.ATTR.RESERVATION_TOKEN, value: options.reservationToken });
      // RFC 6156: request IPv4 (0x01) / IPv6 (0x02) relay explicitly.
      if (options.requestedAddressFamily) a.push({ type: wire.ATTR.REQUESTED_ADDRESS_FAMILY, value: options.requestedAddressFamily });
      send_client_request(wire.METHOD.ALLOCATE, a, cb);
    },
    /**
     * Send a REFRESH request (RFC 8656 §8) — extend or delete the
     * allocation. `lifetime: 0` deallocates.
     * @param {number} [lifetime] - new lifetime in seconds (0 = delete).
     * @param {function(?Error, *): void} [cb] - fires on the response; the success
     *   message carries the granted LIFETIME.
     */
    refresh: function(lifetime, cb) {
      var a = [];
      if (typeof lifetime === 'number') a.push({ type: wire.ATTR.LIFETIME, value: lifetime });
      send_client_request(wire.METHOD.REFRESH, a, cb);
    },
    /**
     * Send a CREATE_PERMISSION request (RFC 8656 §10) — install
     * permissions for one or more peers. Any blocked peer rejects the
     * whole request with 403.
     * @param {import('../index.js').Address|Array<import('../index.js').Address>} peers - peer(s) to permit.
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    createPermission: function(peers, cb) {
      if (!Array.isArray(peers)) peers = [peers];
      var a = [];
      for (var i = 0; i < peers.length; i++) {
        var p = typeof peers[i] === 'string' ? { ip: peers[i], port: 0 } : peers[i];
        a.push({ type: wire.ATTR.XOR_PEER_ADDRESS, value: p });
      }
      send_client_request(wire.METHOD.CREATE_PERMISSION, a, cb);
    },
    /**
     * Send a CHANNEL_BIND request (RFC 8656 §12) — bind a channel number
     * to a peer. The client records the binding locally on success so
     * inbound ChannelData can be routed (RFC 8656 §12.5/§13).
     * @param {number} channel_number - channel number (0x4000–0x4FFF).
     * @param {import('../index.js').Address|string} peer - peer address (string = IP, port 0).
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    channelBind: function(channel_number, peer, cb) {
      var p = typeof peer === 'string' ? { ip: peer, port: 0 } : peer;
      send_client_request(wire.METHOD.CHANNEL_BIND, [
        { type: wire.ATTR.CHANNEL_NUMBER, value: channel_number },
        { type: wire.ATTR.XOR_PEER_ADDRESS, value: p },
      ], cb);
    },
    /**
     * Send a SEND indication (RFC 8656 §11) — application data to a peer
     * via the relay. Fire-and-forget: no response, no callback.
     * @param {import('../index.js').Address|string} peer - peer address.
     * @param {Uint8Array|Buffer} data - application payload.
     */
    send: function(peer, data) {
      var p = typeof peer === 'string' ? { ip: peer, port: 0 } : peer;
      send_indication(wire.METHOD.SEND, [
        { type: wire.ATTR.XOR_PEER_ADDRESS, value: p },
        { type: wire.ATTR.DATA, value: data },
      ]);
    },

    // RFC 6062 — TCP relay
    /**
     * Send a CONNECT request (RFC 6062 §5) — establish a TCP connection
     * to a peer through the relay. The callback fires on the CONNECT
     * response (the success message carries the CONNECTION-ID attribute).
     * @param {import('../index.js').Address|string} peer - peer address.
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    connect: function(peer, cb) {
      var p = typeof peer === 'string' ? { ip: peer, port: 0 } : peer;
      send_client_request(wire.METHOD.CONNECT, [
        { type: wire.ATTR.XOR_PEER_ADDRESS, value: p },
      ], cb);
    },
    /**
     * Send a CONNECTION-BIND request (RFC 6062 §6) — enable peer→client
     * data flow over an established TCP-relay connection.
     * @param {number} connectionId - the CONNECTION-ID from CONNECT.
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    connectionBind: function(connectionId, cb) {
      send_client_request(wire.METHOD.CONNECTION_BIND, [
        { type: wire.ATTR.CONNECTION_ID, value: connectionId },
      ], cb);
    },

    /**
     * Enable auto-refresh of the allocation (lifetime − 60 s), peer
     * permissions (every 4 min) and channel bindings (every 9 min).
     */
    enableAutoRefresh: function() { enable_auto_refresh(); },

    /**
     * Schedule a permission refresh (call after `create_permission:success`).
     * @param {Array<import('../index.js').Address>} peers - the permitted peers.
     */
    schedulePermissionRefresh: function(peers) { schedule_permission_refresh(peers); },

    /**
     * Schedule a channel rebind (call after `channel_bind:success`).
     * @param {number} channel - channel number.
     * @param {import('../index.js').Address|string} peer - bound peer.
     */
    scheduleChannelRefresh: function(channel, peer) { schedule_channel_refresh(channel, peer); },
  };

  // Expose the API. Explicit assignments (not a loop) so the instance type
  // carries each member's JSDoc type.
  this.context = api.context;
  this.isServer = api.isServer;
  this.on = api.on;
  this.off = api.off;
  this.message = api.message;
  this.set_context = api.set_context;
  this.close = api.close;
  this.addUser = api.addUser;
  this.removeUser = api.removeUser;
  this.sendData = api.sendData;
  this.sendIcmpError = api.sendIcmpError;
  this.sendChannelData = api.sendChannelData;
  this.hasPermission = api.hasPermission;
  this.getPeerByChannel = api.getPeerByChannel;
  this.getChannelByPeer = api.getChannelByPeer;
  this.getAllocation = api.getAllocation;
  this.getBandwidth = api.getBandwidth;
  this.redirect = api.redirect;
  this.isBlockedPeer = api.isBlockedPeer;
  this.binding = api.binding;
  this.allocate = api.allocate;
  this.refresh = api.refresh;
  this.createPermission = api.createPermission;
  this.channelBind = api.channelBind;
  this.send = api.send;
  this.connect = api.connect;
  this.connectionBind = api.connectionBind;
  this.enableAutoRefresh = api.enableAutoRefresh;
  this.schedulePermissionRefresh = api.schedulePermissionRefresh;
  this.scheduleChannelRefresh = api.scheduleChannelRefresh;

  // Plain call without `new` → construct properly. Kept AFTER the API
  // assignments so the instance type's members are unconditionally
  // assigned (TS definite assignment).
  if (!(this instanceof Session)) return new Session(options);

  return this;
}

export default Session;
