import dns from 'node:dns';

import Session from './src/session.js';
import Socket from './src/socket.js';
import { Server, createServer } from './src/server.js';
import * as wire from './src/wire.js';
import { IceAgent } from './src/ice_agent.js';
import * as candidate from './src/ice_candidate.js';
import * as iceMdns from './src/ice_mdns.js';
import * as icePortmap from './src/ice_portmap.js';

/**
 * Public package entry point — a STUN/TURN server + client + full ICE
 * agent (RFC 8489 / 8656 / 8445 / 6062 / 6156 / 7350 / 7675 / 5780).
 *
 * Everything documented below is re-exported from the internal modules,
 * which carry the detailed JSDoc:
 * - {@link module:server} — multi-endpoint server + hooks + limits.
 * - {@link module:socket} — per-connection transport (Socket).
 * - {@link module:session} — protocol state machine (Session).
 * - {@link module:wire} — binary codec, integrity, ChannelData, URIs.
 * - {@link module:ice_agent} — ICE agent (IceAgent).
 * - {@link module:ice_candidate} — candidate primitives (candidate).
 * - {@link module:ice_mdns} — mDNS bridge (iceMdns).
 * - {@link module:ice_portmap} — UPnP/NAT-PMP/PCP bridge (icePortmap).
 *
 * @module index
 * @see {@link module:server}
 * @see {@link module:socket}
 * @see {@link module:session}
 * @see {@link module:wire}
 * @see {@link module:ice_agent}
 */

/**
 * A network transport address. `family` is 1 (IPv4) or 2 (IPv6).
 * @typedef {Object} Address
 * @property {string} ip - IP address (v4 or v6).
 * @property {number} port - UDP/TCP port.
 * @property {number} [family] - 1 = IPv4, 2 = IPv6.
 */

/**
 * PEM certificate/key material — an inline string, a Buffer, or a file path.
 * @typedef {string|Buffer} PemSource
 */

/**
 * A TURN allocation record (server-side created on Allocate; client-side
 * mirrored from the response — see {@link module:session}).
 * @typedef {Object} Allocation
 * @property {Address} relayAddress - the allocated relay address.
 * @property {number} lifetime - granted lifetime (seconds).
 * @property {number} expiresAt - epoch-ms expiry.
 * @property {number} transport - relay protocol ({@link module:wire.TRANSPORT}).
 * @property {string|null} username - the allocating user.
 * @property {Object<string, number>} permissions - peer IP → expiry-ms.
 * @property {Object<number, {peer: Address, expiresAt: number}>} channels -
 *   channel number → binding.
 * @property {number|null} [evenPort] - EVEN-PORT request (RFC 8656 §14.6).
 * @property {Uint8Array|null} [reservationToken] - 8-byte reservation token.
 */

/**
 * A STUN/TURN URI parsed by {@link module:wire.parseUri}.
 * @typedef {Object} ParsedUri
 * @property {string} scheme - lowercased scheme (`turn`, `turns`, `stun`, `wss`…).
 * @property {string} host - lowercased hostname/IP.
 * @property {number} port - port (explicit or scheme default).
 * @property {string} transport - `'udp'` | `'tcp'` | `'tls'` | `'dtls'` | `'ws'` | `'wss'`.
 * @property {boolean} secure - `true` for `stuns`/`turns`/`wss`.
 * @property {boolean} isTurn - `true` for `turn`/`turns`/`ws`/`wss`.
 * @property {boolean} [isWs] - `true` for `ws`/`wss`.
 * @property {Object<string, string>} [params] - raw query parameters.
 */

/**
 * An attribute for {@link module:wire.encode_message}:
 * `{ type: <wire.ATTR code>, value: <codec-shaped value> }`.
 * @typedef {Object} AttributeInput
 * @property {number} type - a {@link module:wire.ATTR} value.
 * @property {*} [value] - codec-shaped value (address `{ip,port,family}`,
 *   strings, numbers, `{code, reason}`, `{algorithm, params}`, …).
 * @property {Uint8Array} [raw] - pre-encoded bytes (used verbatim).
 */

/**
 * Node-convention callback used by all client request methods. Fires on
 * the transaction's FINAL outcome, not on send:
 * `cb(null, msg)` on the success response, `cb(err)` with `err.code`
 * (a {@link module:wire.ERROR_CODE}) on an error response, a timeout, or
 * a session close.
 * @typedef {Function} requestCallback
 * @param {Error|null} err - `null` on success; otherwise carries `.code`.
 * @param {object} [msg] - the decoded success message (see
 *   {@link module:wire.decode_message}).
 */

/**
 * Server statistics snapshot (see {@link module:server.Server#getStats}).
 * @typedef {Object} ServerStats
 * @property {number} totalConnections
 * @property {number} activeConnections
 * @property {number} totalAllocations
 * @property {number} activeAllocations
 * @property {number} authFailures
 * @property {number} packetsRelayed
 * @property {number} bytesRelayed
 */

/**
 * One endpoint config for {@link module:server.Server#listen}.
 * @typedef {Object} ListenEntry
 * @property {number} port - listen port.
 * @property {string} transport - `'udp'` | `'tcp'` | `'tls'` | `'ws'` | `'wss'` | `'dtls'`.
 * @property {string} [address='0.0.0.0'] - bind address.
 * @property {PemSource} [cert] / {@link ListenEntry} [key] - TLS/DTLS certificate material.
 * @property {PemSource} [ca] - CA bundle.
 * @property {Function} [SNICallback] - TLS SNI callback.
 * @property {string[]} [ALPNProtocols] - ALPN list (STUN defaults).
 * @property {Function} [WebSocketServer] - injected `ws` constructor (WS transport).
 * @property {object} [wsServer] - running WS server instance.
 */

/**
 * Auth config for {@link module:index.createServer}.
 * @typedef {Object} AuthOptions
 * @property {'none'|'short-term'|'long-term'|'oauth'} [mechanism] - auth mechanism.
 * @property {string} [realm] - long-term realm (required for long-term).
 * @property {Object<string, string>} [credentials] - username → password map.
 * @property {string} [secret] - REST API shared secret.
 */

/**
 * Relay config for {@link module:index.createServer}.
 * @typedef {Object} RelayOptions
 * @property {string} [ip='0.0.0.0'] - relay socket bind IP.
 * @property {string} [externalIp] - advertised relay IP (behind NAT).
 * @property {Array<number>} [portRange] - relay port range.
 */

/**
 * ICE candidate (RFC 8445 / 8839 shape).
 * @typedef {Object} IceCandidate
 * @property {string} foundation - foundation string.
 * @property {number} component - component id (1..256).
 * @property {string} protocol - `'udp'` | `'tcp'`.
 * @property {number} priority - candidate priority.
 * @property {string} ip - connection address.
 * @property {number} port - port.
 * @property {'host'|'srflx'|'prflx'|'relay'} type - candidate type.
 * @property {string} [relatedAddress] - base address (srflx/relay).
 * @property {number} [relatedPort] - base port (srflx/relay).
 * @property {string} [tcpType] - `'active'` | `'passive'` | `'so'` (RFC 6544).
 * @property {Object<string, string>} [extensions] - SDP extension attributes.
 */

/**
 * ICE credentials pair (RFC 8445 §5.4).
 * @typedef {Object} IceParameters
 * @property {string} ufrag - username fragment.
 * @property {string} pwd - ICE password (used as the short-term key).
 * @property {boolean} [iceLite] - peer runs ICE-Lite (RFC 8445 §2.4).
 */

/**
 * A dgram-style source descriptor (Node `dgram.Socket` rinfo shape), as
 * used by {@link module:server.Server#handlePacket} /
 * {@link module:ice_agent.IceAgent#handlePacket}.
 * @typedef {Object} DgramRinfo
 * @property {string} address - source IP.
 * @property {number} port - source port.
 * @property {string} [family] - `'IPv4'` | `'IPv6'`.
 * @property {number} [size] - datagram size.
 */

/**
 * An ICE server config in WebRTC-API format (see README "ICE Agent").
 * @typedef {Object} IceServerConfig
 * @property {string|string[]} urls - STUN/TURN URI(s); each may carry
 *   `?transport=udp|tcp`; `turns://` URLs honor the TLS options below.
 * @property {string} [username] - TURN credential username.
 * @property {string} [credential] - TURN credential password.
 * @property {string} [servername] - TLS SNI hostname.
 * @property {boolean} [rejectUnauthorized] - TLS cert verification.
 * @property {PemSource} [ca] - TLS CA.
 */

/**
 * An ICE server config list — see {@link IceServerConfig}.
 * @typedef {Object} IceAgentOptions
 * @property {IceServerConfig[]} [iceServers]
 * @property {'full'|'lite'} [mode]
 * @property {boolean} [controlling]
 * @property {boolean} [trickle]
 * @property {'all'|'relay'} [iceTransportPolicy]
 * @property {boolean} [includeLoopback]
 * @property {boolean} [ipv6]
 * @property {string} [ufrag]
 * @property {string} [pwd]
 * @property {boolean|object} [mdns]
 * @property {boolean|object} [portMapping]
 * @property {object} [socket]
 * @property {object} [socket6]
 */

/**
 * A relay event info object (see `onRelayed` hook / `icmp` event).
 * @typedef {Object} RelayInfo
 * @property {'inbound'|'outbound'} direction - relay direction.
 * @property {Address} peer - the peer address.
 * @property {Address|null} source - the TURN client's transport address.
 * @property {string|null} username - the allocating user.
 * @property {number} size - payload size (bytes).
 * @property {number|null} channel - channel number when relaying via ChannelData.
 */

/* ====================== TURN URI + DNS SRV ====================== */

/**
 * Resolve a STUN/TURN URI to a concrete host/port: DNS SRV lookup
 * (`_turn._udp`, `_turns._tcp`, `_stun._udp`, `_stuns._tcp` …) followed
 * by A/AAAA resolution.
 * @param {string} uri - the STUN/TURN URI (see {@link module:wire.parseUri}).
 * @param {function(?Error, ...*): void} cb - `cb(err, parsed)` where
 *   `parsed` is a {@link ParsedUri} with `host`/`port` replaced by the
 *   resolution.
 * @returns {void}
 * @example
 * resolve('turn:example.com', (err, parsed) => console.log(parsed.host, parsed.port));
 */
function resolve(uri, cb) {
  var parsed = wire.parseUri(uri);
  if (!parsed) return cb(new Error('Invalid URI: ' + uri));

  if (/^\d+\.\d+\.\d+\.\d+$/.test(parsed.host) || parsed.host.indexOf(':') >= 0) {
    return cb(null, parsed);
  }

  var prefix = parsed.secure ? (parsed.isTurn ? '_turns' : '_stuns') : (parsed.isTurn ? '_turn' : '_stun');
  var proto = (parsed.transport === 'udp') ? '_udp' : '_tcp';
  var srvName = prefix + '.' + proto + '.' + parsed.host;

  dns.resolveSrv(srvName, function(/** @type {?Error} */ err, /** @type {?Array<{priority: number, weight: number, name: string, port: number}>} */ records) {
    if (!err && records && records.length > 0) {
      records.sort(function(/** @type {{priority: number, weight: number}} */ a, /** @type {{priority: number, weight: number}} */ b) { return a.priority - b.priority || b.weight - a.weight; });
      /** @type {ParsedUri} */ (parsed).host = records[0].name;
      /** @type {ParsedUri} */ (parsed).port = records[0].port;
    }
    dns.lookup(/** @type {ParsedUri} */ (parsed).host, function(/** @type {?Error} */ err2, /** @type {string} */ address) {
      if (!err2 && address) /** @type {ParsedUri} */ (parsed).host = address;
      cb(null, /** @type {ParsedUri} */ (parsed));
    });
  });
}


/* ====================== connect() ====================== */

/**
 * Connect to a STUN/TURN server and return a {@link module:socket.Socket}
 * (TURN client). Transport is chosen by the URI (RFC 7064/7065/7350):
 * - `turn:host:3478?transport=udp` → UDP
 * - `turn:host:3478?transport=tcp` → TCP
 * - `turns:host:5349?transport=tcp` → TLS over TCP
 * - `turns:host:5349?transport=udp` → DTLS (RFC 7350)
 * - `wss://host:8443/turn` → WebSocket over TLS
 *
 * The callback fires once the transport is connected (not on allocate —
 * listen for the `allocate:success` event or pass a callback to
 * {@link module:socket.Socket#allocate}).
 * @param {string|ParsedUri} uri - the STUN/TURN URI (or a pre-parsed
 *   {@link ParsedUri}).
 * @param {object} [options] - client options (a function is treated as
 *   the callback).
 * @param {string} [options.username] - credential username.
 * @param {string} [options.password] - credential password.
 * @param {'none'|'short-term'|'long-term'|'oauth'} [options.authMech] -
 *   auth mechanism; default `'long-term'` when credentials are given,
 *   `'none'` otherwise. Pass `'short-term'` for ICE-style auth.
 * @param {string} [options.software] - SOFTWARE attribute value.
 * @param {number} [options.rto=500] - UDP/DTLS retransmission base (ms).
 * @param {number} [options.timeout] - overall connect timeout (ms).
 * @param {string} [options.transport] - transport override.
 * @param {boolean} [options.autoRefresh=true] - auto-refresh allocation,
 *   permissions and channels.
 * @param {string} [options.servername] - TLS/DTLS SNI hostname.
 * @param {PemSource} [options.ca] - TLS/DTLS CA.
 * @param {boolean} [options.rejectUnauthorized] - TLS/DTLS cert verification.
 * @param {string[]} [options.alpnProtocols] - ALPN list.
 * @param {string} [options.minVersion] - TLS/DTLS minimum version.
 * @param {string} [options.maxVersion] - TLS/DTLS maximum version.
 * @param {number} [options.mtu] - DTLS MTU.
 * @param {Function} [options.WebSocket] - WebSocket constructor injection.
 * @param {string} [options.wsPath] - WebSocket path override (default `/`).
 * @param {string} [options.wsUrl] - full WebSocket URL override.
 * @param {Function} [options.connectDTLS] - lemon-tls connectDTLS injection.
 * @param {object} [options.lemonTls] - lemon-tls module injection.
 * @param {Function} [cb] - `cb(err, socket)` — fires once connected.
 * @returns {Socket} the client socket (attach `:success`/`:error`/`data`
 *   listeners immediately).
 * @example
 * import { connect } from 'isomorphic-turn';
 * const sock = connect('turn:turn.example.com:3478?transport=udp', {
 *   username: 'alice', password: 'password123',
 * }, (err, socket) => {
 *   socket.allocate({ lifetime: 600 });
 *   socket.on('allocate:success', (msg) => {
 *     console.log('Relay:', msg.getAttribute(0x0016));
 *   });
 *   socket.on('data', (peer, data) => { /* … *\/ });
 * });
 */
function connect(uri, options, cb) {
  if (typeof options === 'function') { cb = options; options = {}; }
  options = options || {};

  var parsed = typeof uri === 'string' ? wire.parseUri(uri) : uri;
  if (!parsed && typeof uri === 'string') {
    var parts = uri.split(':');
    parsed = { host: parts[0], port: parseInt(parts[1]) || 3478, transport: 'udp', secure: false, isTurn: true };
  }
  parsed = /** @type {ParsedUri} */ (parsed);

  // Map the parsed URI onto a concrete transport for the Socket layer.
  // Same mapping as the ICE agent (RFC 8656 §4.1 / RFC 7350 §3.2):
  //   turn:?transport=udp    → 'udp'
  //   turn:?transport=tcp    → 'tcp'
  //   turns:?transport=tcp   → 'tls'   (TLS over TCP)
  //   turns:?transport=udp   → 'dtls'  (DTLS, RFC 7350 — already 'dtls' from parseUri)
  //   turns: (no transport)  → 'tls'
  var transportType = parsed.transport || options.transport || 'udp';
  if (parsed.transport === 'ws' || parsed.transport === 'wss') {
    transportType = parsed.transport;
  } else if (parsed.transport === 'dtls') {
    transportType = 'dtls';
  } else if (parsed.secure) {
    transportType = 'tls';
  }

  var isWs   = transportType === 'ws' || transportType === 'wss';
  var isDtls = transportType === 'dtls';

  var socket = new Socket({
    isServer: false,
    server: parsed.host,
    port: parsed.port,
    transportType: transportType,
    username: options.username || undefined,
    password: options.password || undefined,
    // Explicit authMech wins; default is long-term when credentials are
    // given (RFC 8489 §9.2), 'none' otherwise. Short-term (§9.1, ICE-style)
    // must be requested explicitly via options.authMech.
    authMech: options.authMech || ((options.username && options.password) ? 'long-term' : 'none'),
    software: options.software || undefined,
    // STUN retransmission applies to unreliable datagram transports: UDP and
    // DTLS (DTLS does NOT retransmit application data — only its handshake).
    rto: (transportType === 'udp' || isDtls) ? (options.rto || 500) : null,
    servername: options.servername || parsed.host,
    ca: options.ca || undefined,
    rejectUnauthorized: options.rejectUnauthorized,
    // WebSocket transport options (ws/wss)
    WebSocket: options.WebSocket || undefined,
    wsPath: options.wsPath || undefined,
    wsUrl: options.wsUrl || undefined,
    // DTLS transport options (lemon-tls)
    connectDTLS: options.connectDTLS || undefined,
    lemonTls: /** @type {{connectDTLS?: Function}|undefined} */ (options.lemonTls || undefined),
    alpnProtocols: options.alpnProtocols || undefined,
    minVersion: options.minVersion || undefined,
    maxVersion: options.maxVersion || undefined,
    mtu: options.mtu || undefined,
  });

  if (options.autoRefresh !== false) {
    socket.getSession().enableAutoRefresh();
  }

  // Skip the SRV/DNS IP-rewrite for transports that must connect by hostname
  // to preserve TLS/DTLS certificate (SNI) validation; their implementations
  // do their own DNS. (resolve() also has no SRV record type for ws/dtls.)
  var skipResolve = isWs || isDtls || transportType === 'tls';

  if (typeof uri === 'string' && !skipResolve && !/^\d+\.\d+\.\d+\.\d+$/.test(parsed.host)) {
    resolve(uri, function(/** @type {?Error} */ err, /** @type {?ParsedUri} */ resolved) {
      if (resolved) {
        /** @type {Record<string, any>} */ (socket.context).serverHost = resolved.host;
        /** @type {Record<string, any>} */ (socket.context).serverPort = resolved.port;
      }
      socket.connect(function() { if (cb) cb(null, socket); });
    });
  } else {
    socket.connect(function() { if (cb) cb(null, socket); });
  }

  return socket;
}


/* ====================== getPublicIP() ====================== */

/**
 * Discover your public (server-reflexive) address with a one-shot STUN
 * Binding request (RFC 8489 §6). One-liner for `stun:stun.l.google.com:19302`.
 * @param {string|Function} [server='stun:stun.l.google.com:19302'] - STUN
 *   server URI (or pass the callback as the first argument).
 * @param {object} [options] - `{ timeout }` in ms (a function is treated
 *   as the callback).
 * @param {number} [options.timeout=5000] - overall timeout (ms).
 * @param {Function} [cb] - `cb(err, info)` where `info` is
 *   `{ ip, port, family } | null`.
 * @returns {Socket} the underlying client socket (already closed on
 *   completion).
 * @example
 * import { getPublicIP } from 'isomorphic-turn';
 * getPublicIP((err, info) => console.log('My public IP:', info.ip));
 */
function getPublicIP(server, options, cb) {
  if (typeof options === 'function') { cb = options; options = {}; }
  if (typeof server === 'function') { cb = server; server = 'stun:stun.l.google.com:19302'; options = {}; }
  options = options || {};

  var parsed = /** @type {ParsedUri} */ (wire.parseUri(/** @type {string} */ (server)) || { host: server, port: 3478, transport: 'udp', secure: false, isTurn: true });
  var done = false;

  var socket = new Socket({
    isServer: false,
    server: parsed.host,
    port: parsed.port,
    transportType: parsed.transport || 'udp',
    rto: 500,
  });

  socket.on('binding:success', function(/** @type {*} */ msg) {
    if (done) return; done = true;
    var mapped = msg.getAttribute(wire.ATTR.XOR_MAPPED_ADDRESS)
              || msg.getAttribute(wire.ATTR.MAPPED_ADDRESS);
    socket.close();
    /** @type {Function} */ (cb)(null, mapped ? { ip: mapped.ip, port: mapped.port, family: mapped.family } : null);
  });

  socket.on('binding:error', function(/** @type {*} */ msg, /** @type {?Error} */ err) {
    if (done) return; done = true;
    socket.close();
    /** @type {Function} */ (cb)(new Error('Binding error: ' + (err ? /** @type {*} */ (err).code : 'unknown')));
  });

  // Transport-level failure (send error, socket error) — never let an
  // unhandled 'error' event crash the process.
  socket.on('error', function(/** @type {Error} */ err) {
    if (done) return; done = true;
    socket.close();
    /** @type {Function} */ (cb)(new Error('STUN transport error: ' + (err && err.message ? err.message : err)));
  });

  socket.on('timeout', function() {
    if (done) return; done = true;
    socket.close();
    /** @type {Function} */ (cb)(new Error('STUN timeout'));
  });

  socket.connect(function() { socket.binding(); });

  setTimeout(function() {
    if (done) return; done = true;
    socket.close();
    /** @type {Function} */ (cb)(new Error('STUN timeout'));
  }, options.timeout || 5000);

  return socket;
}


/* ====================== NAT type detection (RFC 5780) ====================== */

/**
 * Best-effort NAT type detection (RFC 5780) using CHANGE-REQUEST /
 * OTHER-ADDRESS. Requires a STUN server that supports the RFC 5780
 * extensions; the type is `'unknown (server lacks OTHER-ADDRESS)'` when
 * the server does not advertise OTHER-ADDRESS.
 * @param {string} server - the RFC 5780 STUN server URI.
 * @param {object} [options] - `{ timeout }` in ms (a function is treated
 *   as the callback).
 * @param {number} [options.timeout=10000] - overall timeout (ms).
 * @param {Function} [cb] - `cb(err, result)` where `result` is
 *   `{ mappedAddress, otherAddress, type }` and `type` is one of
 *   `'full-cone'`, `'restricted-cone'`, `'symmetric-or-port-restricted'`,
 *   `'blocked'`, `'unknown (…)'`, `'error: …'` or `'timeout'`.
 * @returns {Socket} the underlying client socket (closed on completion).
 * @example
 * import { detectNAT } from 'isomorphic-turn';
 * detectNAT('stun:stun.example.com:3478', (err, result) => console.log(result.type));
 */
function detectNAT(server, options, cb) {
  if (typeof options === 'function') { cb = options; options = {}; }
  options = options || {};

  var parsed = /** @type {ParsedUri} */ (wire.parseUri(server) || { host: server, port: 3478, transport: 'udp', secure: false, isTurn: true });
  var results = { mappedAddress: null, otherAddress: null, type: 'unknown' };
  var step = 0;
  var done = false;

  var socket = new Socket({
    isServer: false,
    server: parsed.host,
    port: parsed.port,
    transportType: 'udp',
    rto: 500,
  });

  /**
   * Settle the detection with a final verdict.
   * @param {string} type - the NAT type verdict.
   */
  function finish(type) {
    if (done) return; done = true;
    results.type = type;
    socket.close();
    /** @type {Function} */ (cb)(null, results);
  }

  socket.on('binding:success', function(/** @type {*} */ msg) {
    var mapped = msg.getAttribute(wire.ATTR.XOR_MAPPED_ADDRESS);
    var other = msg.getAttribute(wire.ATTR.OTHER_ADDRESS);

    if (step === 0) {
      results.mappedAddress = mapped;
      results.otherAddress = other;
      if (!other) return finish('unknown (server lacks OTHER-ADDRESS)');
      // Test II: binding with CHANGE-REQUEST (change IP + port)
      step = 1;
      socket.binding([{ type: wire.ATTR.CHANGE_REQUEST, value: { changeIp: true, changePort: true } }]);
    } else if (step === 1) {
      finish('full-cone');
    } else if (step === 2) {
      finish('restricted-cone');
    }
  });

  socket.on('timeout', function() {
    if (step === 1) {
      // Test II timeout → Test III: change port only
      step = 2;
      socket.binding([{ type: wire.ATTR.CHANGE_REQUEST, value: { changeIp: false, changePort: true } }]);
    } else if (step === 2) {
      finish('symmetric-or-port-restricted');
    } else {
      finish('blocked');
    }
  });

  // Transport-level failure — never let an unhandled 'error' event crash.
  socket.on('error', function(/** @type {Error} */ err) {
    finish('error: ' + (err && err.message ? err.message : err));
  });

  socket.connect(function() { socket.binding(); });

  setTimeout(function() { if (!done) finish('timeout'); }, options.timeout || 10000);

  return socket;
}


/* ====================== Exports ====================== */

export {
  Session, Socket, Server, createServer,
  connect, getPublicIP, detectNAT, resolve,
  wire,
  IceAgent, candidate, iceMdns, icePortmap,
};

export default {
  Session, Socket, Server, createServer,
  connect, getPublicIP, detectNAT, resolve,
  wire,
  IceAgent, candidate, iceMdns, icePortmap,
};