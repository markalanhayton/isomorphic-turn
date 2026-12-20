
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import net from 'node:net';
import tls from 'node:tls';
import os from 'node:os';
import { EventEmitter } from 'node:events';

import Session from './session.js';
import * as wire from './wire.js';

/**
 * Network transport layer — the bridge between the wire
 * ({@link module:wire}) and the protocol state machine
 * ({@link module:session.Session}).
 *
 * One Socket represents one 5-tuple:
 * - **Client side** — binds/connects the transport (UDP, TCP, TLS,
 *   WebSocket or DTLS via RFC 7350), feeds inbound bytes into the
 *   Session, and sends outbound STUN/ChannelData through the transport.
 * - **Server side** — created by {@link module:server.Server} per
 *   client; owns the relay socket (port binding, EVEN-PORT reservations,
 *   RFC 6062 TCP peer connections) and relays peer traffic both ways
 *   ({@link module:session.Session#sendData},
 *   {@link module:session.Session#sendChannelData}).
 *
 * Event forwarding: the Socket re-emits the Session's `:success` /
 * `:error` events for `binding`, `allocate`, `refresh`,
 * `create_permission`, `channel_bind`, `connect`, `connection_bind`,
 * plus `data`, `icmp`, `timeout` and `error`.
 *
 * @module socket
 * @see {@link module:session}
 * @see {@link module:server}
 * @see {@link module:index.connect}
 */

// Zero-copy Uint8Array → Buffer conversion. Node's dgram.send() and
// stream.write() accept Uint8Array since Node 18, but internally some
// paths are optimized for Buffer. Buffer.from(u.buffer, ...) creates a
// Buffer *view* over the same memory — no copy.
/**
 * Zero-copy `Uint8Array` → `Buffer` view (no copy when already a Buffer).
 * @param {Uint8Array|Buffer} u - bytes to convert.
 * @returns {Buffer} a Buffer view over the same memory.
 */
function toBuffer(u) {
  if (Buffer.isBuffer(u)) return u;
  return Buffer.from(u.buffer, u.byteOffset, u.byteLength);
}

// Normalize an inbound datagram payload to something session.message accepts
// (Buffer or Uint8Array). lemon-tls emits Uint8Array on 'data'.
/**
 * Normalize an inbound datagram payload (Buffer, Uint8Array, ArrayBuffer
 * or ArrayBuffer view) to `Uint8Array|Buffer`.
 * @param {*} d - payload from the transport.
 * @returns {Uint8Array|Buffer}
 */
function toMsg(d) {
  if (Buffer.isBuffer(d) || d instanceof Uint8Array) return d;
  if (d instanceof ArrayBuffer) return new Uint8Array(d);
  if (d && d.buffer) return new Uint8Array(d.buffer, d.byteOffset, d.byteLength);
  return d;
}

// Resolve lemon-tls's connectDTLS: prefer an injected implementation
// (options.connectDTLS), otherwise lazy-import 'lemon-tls'. Kept optional so
// turn-server has no hard dependency for non-DTLS users. cb(err, connectDTLS).
/**
 * Resolve lemon-tls's `connectDTLS` — injected, from `options.lemonTls`,
 * or lazy-imported (kept optional so non-DTLS users have no hard dep).
 * @param {{connectDTLS?: Function, lemonTls?: {connectDTLS?: Function}}} options - Socket options.
 * @param {function(?Error, Function=): void} cb - `(err, connectDTLS)`.
 */
function resolveConnectDTLS(options, cb) {
  if (typeof options.connectDTLS === 'function') return cb(null, options.connectDTLS);
  if (options.lemonTls && typeof options.lemonTls.connectDTLS === 'function') {
    return cb(null, options.lemonTls.connectDTLS);
  }
  import('lemon-tls').then(function(m) {
    var fn = m.connectDTLS || (m.default && m.default.connectDTLS);
    if (typeof fn !== 'function') return cb(new Error("lemon-tls has no connectDTLS export"));
    cb(null, fn);
  }).catch(function() {
    cb(new Error("DTLS transport requires lemon-tls. Install it (npm i lemon-tls) " +
      "or pass options.connectDTLS / options.lemonTls."));
  });
}



/**
 * Socket constructor options (client and server sides).
 * @typedef {Object} SocketOptions
 * @property {boolean=} isServer - role.
 * @property {string=} server - client-side: TURN server host/IP.
 * @property {string=} host - client-side: TURN server host alias.
 * @property {number=} port - client-side: server port.
 * @property {string=} transportType - `'udp' | 'tcp' | 'tls' | 'ws' |
 *   'wss' | 'dtls'`.
 * @property {string=} username - client credential username.
 * @property {string=} password - client credential password.
 * @property {string=} authMech - `'short-term' | 'long-term' | 'oauth'`.
 * @property {string=} software - SOFTWARE attribute value.
 * @property {?number=} rto - UDP/DTLS retransmission base (ms).
 * @property {number=} tcpTimeout - reliable-transport timeout Ti.
 * @property {string=} servername - TLS/DTLS SNI hostname.
 * @property {import('../index.js').PemSource=} ca - TLS/DTLS CA.
 * @property {boolean=} rejectUnauthorized - TLS/DTLS cert verification.
 * @property {Array<string>=} alpnProtocols - TLS/DTLS ALPN list.
 * @property {string=} minVersion - TLS/DTLS minimum version.
 * @property {string=} maxVersion - TLS/DTLS maximum version.
 * @property {number=} mtu - DTLS MTU.
 * @property {Function=} WebSocket - injected WebSocket constructor.
 * @property {string=} wsPath - WebSocket path.
 * @property {string=} wsUrl - full WebSocket URL override.
 * @property {Function=} connectDTLS - injected lemon-tls `connectDTLS`.
 * @property {{connectDTLS?: Function}=} lemonTls - injected lemon-tls.
 * @property {Function=} send - server-side: send `(buf)` to the client.
 * @property {import('../index.js').Address=} source - client transport address.
 * @property {import('../index.js').Address=} localAddress - local endpoint.
 * @property {string=} realm - server-side realm.
 * @property {Object<string, string>=} credentials - static credentials.
 * @property {string=} secret - REST shared secret.
 * @property {string=} relayIp - relay socket bind IP.
 * @property {string=} externalIp - advertised relay address.
 * @property {Array<number>=} portRange - relay port range.
 * @property {boolean=} allowLoopback - allow loopback peers.
 * @property {boolean=} allowMulticast - allow multicast peers.
 * @property {Record<string, *>=} reservations - shared reservation map.
 * @property {*=} session - prebuilt Session.
 * @property {number=} maxAllocateLifetime
 * @property {number=} defaultAllocateLifetime
 * @property {boolean=} secureStun
 * @property {boolean=} checkOriginConsistency
 * @property {boolean=} useFingerprint
 * @property {*=} transport - pre-wired transport socket.
 * @property {*=} secondaryAddress - RFC 5780 secondary address.
 * @property {Function=} secondarySend - RFC 5780 secondary send.
 * @property {Function=} relayCallback - per-allocation relay override.
 * @property {Function=} SNICallback - TLS SNI callback.
 */

/**
 * Creates a Socket — one transport connection plus its Session.
 *
 * Normally you use {@link module:index.connect} (client) or
 * {@link module:server.createServer} (server), which construct this
 * internally with the right options. Direct construction is for custom
 * transports or embedding.
 *
 * @constructor Socket
 * @param {SocketOptions} [options] - configuration.
 * @example
 * import { connect } from 'isomorphic-turn';          // recommended
 * const sock = connect('turn:example.com:3478', { username, password });
 * sock.on('allocate:success', (msg) => console.log(msg.getAttribute(0x0016)));
 */
function Socket(options) {
  options = /** @type {SocketOptions} */ (options || {});
  var opts = options;

  var ev = new EventEmitter();
  var self = this;

  var context = {

    options: options,
    isServer: !!options.isServer,
    destroyed: false,

    // Internal Session
    session: options.session || new Session(/** @type {any} */ ({
      isServer: !!options.isServer,
      software: options.software || null,
      authMech: options.authMech || 'none',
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
      rto: options.rto !== undefined ? options.rto : null,
      tcpTimeout: options.tcpTimeout !== undefined ? options.tcpTimeout : 39500,
      // RFC 8489 §7: skip FINGERPRINT over TLS/DTLS (wss = WebSocket over TLS)
      useFingerprint: options.useFingerprint !== undefined ? options.useFingerprint
        : (options.transportType !== 'tls' && options.transportType !== 'dtls'
           && options.transportType !== 'wss'),
    })),

    // Server-side: function to send data back to client (provided by Server)
    // signature: send(buf)
    sendToClient: options.send || null,

    // Client-side: transport socket to TURN server
    transport: options.transport || null, // udp socket, tcp socket, or tls socket
    transportType: options.transportType || 'udp', // 'udp' | 'tcp' | 'tls'

    // Client-side: server address
    serverHost: options.server || options.host || null,
    serverPort: options.port || 3478,

    // Server-side: relay socket (created on allocate)
    relaySocket: /** @type {import('node:dgram').Socket|null} */ (null),
    relayAddress: /** @type {{ip: string, port: number}|null} */ (null), // { ip, port } after bind

    // Server-side: reservation tokens (RFC 5766 §14.9).
    // A reserved port must be claimable from a NEW allocation — i.e. from a
    // DIFFERENT 5-tuple — so the map is shared across all client Sockets:
    // Server passes one shared object via options.reservations. A standalone
    // Socket (no Server) falls back to a private map and owns its cleanup.
    // Entry shape: tokenHex → { socket, timer } (timer = 30s expiry, §14.9).
    reservations: /** @type {Record<string, *>} */ (options.reservations || {}),
    ownsReservations: !options.reservations,

    // Server-side: TCP relay connections (RFC 6062)
    tcpPeerConnections: /** @type {Record<number|string, import('node:net').Socket>} */ ({}),  // connectionId → net.Socket

    // Server-side: secondary address for NAT detection (RFC 5780)
    secondaryAddress: options.secondaryAddress || null,
    secondarySend: options.secondarySend || null,

    // TCP framing buffer (for TCP/TLS transports)
    tcpBuffer: null,
  };

  var session = context.session;


  /* ====================== Transport → Session (incoming data) ====================== */

  // Server-side: called by Server when data arrives from the client
  /**
   * Feed inbound bytes from the client into the Session (server-side;
   * called by {@link module:server}).
   * @param {Uint8Array|Buffer} data - raw bytes from the client.
   */
  function feed(data) {
    if (context.destroyed) return;
    session.message(data);
  }

  // Client-side: bind to transport and feed incoming data to session
  function bindTransport() {
    if (!context.transport) return;

    if (context.transportType === 'udp') {
      context.transport.on('message', function(/** @type {Buffer} */ msg) {
        if (context.destroyed) return;
        // HOT PATH: msg is a Buffer. With r_bytes/validate_integrity fixed
        // to detach when needed, passing Buffer directly is safe and saves
        // a ~1200-byte copy per incoming packet.
        session.message(msg);
      });
      context.transport.on('error', function(/** @type {Error} */ err) { ev.emit('error', err); });
      context.transport.on('close', function() { ev.emit('close'); });

    } else if (context.transportType === 'dtls') {
      // DTLS preserves datagram boundaries — each 'data' event is exactly one
      // decrypted STUN/ChannelData message. No framing of our own (like UDP).
      // context.transport is a lemon-tls DTLSSocket.
      context.transport.on('data', function(/** @type {Uint8Array} */ d) {
        if (context.destroyed) return;
        session.message(toMsg(d));
      });
      context.transport.on('error', function(/** @type {Error} */ err) { ev.emit('error', err); });
      context.transport.on('close', function() { ev.emit('close'); });

    } else if (context.transportType === 'ws' || context.transportType === 'wss') {
      // WebSocket — the WS protocol already delimits messages, so each
      // incoming message is exactly one STUN/ChannelData frame. No stream
      // framing of our own. Works with the global WebSocket (Node >= 22),
      // the browser WebSocket, or any injected `options.WebSocket`.
      context.transport.binaryType = 'arraybuffer';
      context.transport.onmessage = function(/** @type {{data: *}} */ event) {
        if (context.destroyed) return;
        var d = event.data;
        var frame = (d instanceof ArrayBuffer) ? new Uint8Array(d)
                  : Buffer.isBuffer(d) ? d
                  : (d && d.buffer) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength)
                  : d;
        session.message(frame);
      };
      context.transport.onerror = function(/** @type {{error?: Error}} */ e) { ev.emit('error', e && e.error ? e.error : new Error('WebSocket error')); };
      context.transport.onclose = function() { ev.emit('close'); };

    } else {
      // TCP / TLS — RFC 8489 §7.2: STUN over TCP is NOT length-prefixed.
      // Messages are self-delimiting: STUN by its 20-byte header + length
      // field, ChannelData by its 4-byte header + length (padded to 4).
      // This matches what the server emits (server.js start_tcp/start_tls)
      // and what coturn / browsers send. (The previous 2-byte tcp_frame()
      // prefix was a mismatch that broke client<->server TCP entirely.)
      /** @type {Array<Buffer>} */
      var _tcpChunks = [];
      var _tcpLen = 0;

      context.transport.on('data', function(/** @type {Buffer} */ chunk) {
        if (context.destroyed) return;
        _tcpChunks.push(chunk);
        _tcpLen += chunk.length;
        parseTcpFrames();
      });

      function compactBuffer() {
        if (_tcpChunks.length > 1) {
          _tcpChunks = [Buffer.concat(_tcpChunks)];
        }
        return _tcpChunks[0] || Buffer.alloc(0);
      }

      function parseTcpFrames() {
        while (_tcpLen >= 4) {
          var buf = compactBuffer();
          var msgLen = wire.stun_stream_frame_length(buf, 0, _tcpLen);
          if (msgLen === -1) { _tcpChunks = [buf.slice(1)]; _tcpLen -= 1; continue; } // resync
          if (msgLen === 0 || _tcpLen < msgLen) break;                                 // wait for more
          var frame = buf.slice(0, msgLen);
          _tcpChunks = [buf.slice(msgLen)];
          _tcpLen -= msgLen;
          // HOT PATH: frame is a Buffer — pass directly, no wrapping.
          session.message(frame);
        }
      }

      context.transport.on('error', function(/** @type {Error} */ err) { ev.emit('error', err); });
      context.transport.on('close', function() { ev.emit('close'); });
    }
  }


  /* ====================== Session → Transport (outgoing data) ====================== */

  session.on('message', function(/** @type {Uint8Array|Buffer} */ buf) {
    if (context.destroyed) return;

    if (context.sendToClient) {
      // Shared transport mode (server-side, or client-side via send function)
      context.sendToClient(buf);
    } else if (!context.isServer) {
      // Client: send to TURN server via own transport
      sendToServer(buf);
    }
  });

  function sendToServer(/** @type {Uint8Array|Buffer} */ buf) {
    if (!context.transport || context.destroyed) return;

    if (context.transportType === 'udp') {
      // HOT PATH: buf is Uint8Array from wire.encode_message. toBuffer() gives
      // a zero-copy Buffer view over the same memory.
      var msg = toBuffer(buf);
      context.transport.send(msg, 0, msg.length, context.serverPort, context.serverHost, function(/** @type {?Error} */ err) {
        if (err) ev.emit('error', err);
      });
    } else if (context.transportType === 'ws' || context.transportType === 'wss') {
      // WebSocket frames the message for us — send one STUN/ChannelData frame
      // as one binary WS message. No 2-byte prefix.
      if (context.transport.readyState === 1 /* OPEN */) {
        context.transport.send(toBuffer(buf));
      }
    } else if (context.transportType === 'dtls') {
      // One DTLS datagram per STUN/ChannelData message (no framing, like UDP).
      context.transport.send(toBuffer(buf));
    } else {
      // TCP/TLS — RFC 8489 §7.2: send raw STUN, self-delimited by its own
      // header length. NO 2-byte tcp_frame() prefix (that was the bug).
      context.transport.write(toBuffer(buf));
    }
  }


  /* ====================== Server-side: Relay socket management ====================== */

  /**
   * The allocation payload the session hands to the Socket on its
   * `allocate` event (see {@link module:session.Session}).
   * @typedef {Object} AllocateEvent
   * @property {boolean=} _confirmed - sync-fallback guard.
   * @property {number=} requestedFamily - a wire.FAMILY value.
   * @property {string=} username - credential username.
   * @property {*=} evenPort - EVEN-PORT option.
   * @property {?Uint8Array} reservationToken - RFC 5766 §14.9 token.
   * @property {function(?Error): void} reject - fail the allocation.
   * @property {function({ip: string, port: number}, ?{reservationToken: Uint8Array}): void} confirm
   */

  session.on('allocate', function(/** @type {AllocateEvent} */ alloc) {
    if (!context.isServer) return;

    // Mark as handled — prevents session's sync fallback from firing
    alloc._confirmed = true;

    allocateRelayPort(alloc, function(/** @type {?Error} */ err, /** @type {import('node:dgram').Socket=} */ relaySocket, /** @type {{ip: string, port: number}=} */ address, /** @type {Uint8Array=} */ reservationToken) {
      if (err) {
        // RFC 6156 §4.1.1 / RFC 8656 §6.2: when the client requested an IPv6
        // relay (REQUESTED-ADDRESS-FAMILY=IPv6) and no IPv6 relay address can
        // be allocated, the server MUST reply 440 (Address Family not
        // Supported) — not 508 (Insufficient Capacity).
        if (alloc.requestedFamily === wire.FAMILY.IPV6 && !/** @type {*} */ (err).code) {
          err = /** @type {any} */ ({ code: 440, message: err.message || 'Address Family not Supported' });
        }
        if (alloc.reject) alloc.reject(err);
        else ev.emit('error', err);
        return;
      }

      context.relaySocket = /** @type {import('node:dgram').Socket} */ (relaySocket);
      context.relayAddress = /** @type {{ip: string, port: number}} */ (address);

      // Confirm the allocation with the real relay address — this sends the
      // response to the client (including RESERVATION-TOKEN when port+1 was
      // reserved via EVEN-PORT's R bit).
      if (alloc.confirm) {
        alloc.confirm(/** @type {{ip: string, port: number}} */ (address), reservationToken ? { reservationToken: reservationToken } : null);
      }

      ev.emit('allocate', alloc);
    });
  });

  session.on('allocate:expired', function(/** @type {AllocateEvent} */ alloc) {
    if (context.relaySocket) {
      try { context.relaySocket.close(); } catch (e) {}
      context.relaySocket = null;
      context.relayAddress = null;
    }
    ev.emit('allocate:expired', alloc);
  });

  /**
   * Bind a relay port for an allocation (server-side), honouring
   * EVEN-PORT / RESERVATION-TOKEN (RFC 5766 §14.6/§14.9).
   * @param {AllocateEvent} alloc - the allocation to serve.
   * @param {function(?Error, import('node:dgram').Socket=, {ip: string, port: number}=, Uint8Array=): void} cb
   */
  function allocateRelayPort(alloc, cb) {
    var relay_ip = context.options.relayIp || '0.0.0.0';
    var external_ip = context.options.externalIp || relay_ip;

    // Resolve 0.0.0.0 to a reachable address
    if (external_ip === '0.0.0.0' || external_ip === '::') {
      var la = session.context.localAddress;
      // Use localAddress only if it's a real routable IP (not unspecified/loopback)
      if (la && la.ip && la.ip !== '0.0.0.0' && la.ip !== '::' &&
          !la.ip.startsWith('127.') && la.ip !== '::1') {
        external_ip = la.ip;
      } else {
        // Auto-detect default non-loopback IP (consistent for all transports)
        var ifaces = os.networkInterfaces();
        var keys = Object.keys(ifaces);
        for (var ki = 0; ki < keys.length; ki++) {
          var addrs = /** @type {Array<{family: string, internal: boolean, address: string}>} */ (ifaces[keys[ki]]);
          for (var ai = 0; ai < addrs.length; ai++) {
            if (addrs[ai].family === 'IPv4' && !addrs[ai].internal) {
              external_ip = addrs[ai].address;
              break;
            }
          }
          if (external_ip !== '0.0.0.0') break;
        }
        // Still 0.0.0.0? Last resort: use loopback (localhost testing)
        if (external_ip === '0.0.0.0') external_ip = '127.0.0.1';
      }
    }
    var min_port = context.options.portRange ? context.options.portRange[0] : 49152;
    var max_port = context.options.portRange ? context.options.portRange[1] : 65535;

    // relayCallback: override relay config per allocation (multi-IP, geo-routing)
    if (context.options.relayCallback) {
      var relay_info = {
        username: alloc.username,
        source: session.context.source,
        requestedFamily: alloc.requestedFamily,
      };
      context.options.relayCallback(relay_info, function(/** @type {{ip?: string, externalIp?: string, portRange?: [number, number]}} */ config) {
        if (config) {
          if (config.ip) relay_ip = config.ip;
          if (config.externalIp) external_ip = config.externalIp;
          if (config.portRange) { min_port = config.portRange[0]; max_port = config.portRange[1]; }
        }
        doAllocate();
      });
      return;
    }

    doAllocate();

    function doAllocate() {

    /** @type {'udp4'|'udp6'} */
    var family = (alloc.requestedFamily === wire.FAMILY.IPV6) ? 'udp6' : 'udp4';

    // EVEN-PORT (RFC 5766 §14.6): presence requests an even port; the R bit
    // additionally reserves port+1 (claimed later via RESERVATION-TOKEN).
    var need_even = alloc.evenPort != null;
    var need_reserve = !!(alloc.evenPort && (alloc.evenPort === true || alloc.evenPort.reserve));

    var attempts = 0;
    var max_attempts = 100;

    function tryBind() {
      if (attempts >= max_attempts) {
        return cb(new Error('No available relay port in range'));
      }
      attempts++;

      /** @type {number} */
      var port;
      if (need_even) {
        // Pick a random even port
        port = min_port + Math.floor(Math.random() * ((max_port - min_port) / 2)) * 2;
        if (port % 2 !== 0) port++;
      } else {
        port = min_port + Math.floor(Math.random() * (max_port - min_port));
      }

      var sock = dgram.createSocket(family);

      // Bind-retry handler: fires when the port is busy. It MUST be detached
      // once the bind succeeds — otherwise a later runtime error on the relay
      // socket (e.g. ICMP-driven errors on some platforms) would re-enter
      // tryBind() and silently swap the relay socket to a NEW port, while the
      // client was already told the OLD relay address in the Allocate response.
      function onBindError() {
        try { sock.close(); } catch (e) {}
        tryBind(); // port busy, try another
      }
      sock.once('error', onBindError);

      sock.bind({ address: relay_ip, port: port, exclusive: true }, function() {
        sock.removeListener('error', onBindError);
        var addr = sock.address();

        // DONT-FRAGMENT is NOT supported: Node's dgram cannot set
        // setsockopt(IP_DONTFRAG), so session.js rejects DONT-FRAGMENT
        // Allocate requests with 420 (RFC 8656 §7.2 step 4) and discards
        // Send indications carrying it (RFC 8656 §11.2).

        // Setup relay socket to receive data from peers
        bindRelaySocket(sock);

        // EVEN-PORT with R bit: reserve the next port (N+1)
        if (need_reserve) {
          var reserveSock = dgram.createSocket(family);
          function onReserveBindError() {
            // Can't reserve N+1, try a different even port
            try { sock.close(); } catch (e) {}
            try { reserveSock.close(); } catch (e) {}
            tryBind();
          }
          reserveSock.once('error', onReserveBindError);
          reserveSock.bind({ address: relay_ip, port: port + 1, exclusive: true }, function() {
            reserveSock.removeListener('error', onReserveBindError);
            // The reserved socket sits idle until claimed via RESERVATION-TOKEN;
            // keep a handler attached so a stray error can't crash the process.
            reserveSock.on('error', function(err) { ev.emit('error', err); });

            // Store reservation token → reserved socket. RFC 5766 §14.9:
            // the server MUST hold the reservation for at least 30 seconds;
            // after that, release the port.
            var token = new Uint8Array(crypto.randomBytes(8));
            var tokenHex = Buffer.from(token).toString('hex');
            var ttl = setTimeout(function() {
              var entry = context.reservations[tokenHex];
              if (!entry) return;
              delete context.reservations[tokenHex];
              try { entry.socket.close(); } catch (e) {}
            }, 30000);
            if (ttl.unref) ttl.unref();
            context.reservations[tokenHex] = { socket: reserveSock, timer: ttl };

            // Hand the token up so the Allocate success can carry
            // RESERVATION-TOKEN (see session alloc.confirm).
            cb(null, sock, { ip: external_ip, port: addr.port }, token);
          });
          return;
        }

        cb(null, sock, { ip: external_ip, port: addr.port });
      });
    }

    // RESERVATION-TOKEN: use previously reserved socket
    if (alloc.reservationToken) {
      var token_hex = Buffer.from(alloc.reservationToken).toString('hex');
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
      return cb(new Error('Invalid reservation token'));
    }

    tryBind();
    } // end doAllocate
  }


  /* ====================== Server-side: Relay data between client and peers ====================== */

  // Synchronous hook — same pattern as Session
  /**
   * Synchronous hook — same pattern as Session: if no listener is
   * registered the action is allowed; otherwise the hook's callback
   * decides.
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

  // Map a Node.js UDP send errno to an ICMP { type, code } (RFC 8656 §11.5).
  // Family-aware: ICMPv4 Destination Unreachable is type 3; ICMPv6 (RFC 4443)
  // is type 1 with different codes, Packet Too Big is type 2.
  // Returns null for errors that don't correspond to an ICMP condition.
  /**
   * Map a Node.js UDP send errno to an ICMP `{ type, code }` pair
   * (RFC 8656 §11.5). Family-aware: ICMPv4 Destination Unreachable is
   * type 3; ICMPv6 (RFC 4443) is type 1 with different codes, Packet Too
   * Big is type 2.
   * @param {?{code?: string, message?: string}} err - Node error carrying an errno code.
   * @param {string=} peerIp - peer IP, to pick the ICMP family.
   * @returns {?{type: number, code: number, data: number}} `null` for
   *   errors that don't correspond to an ICMP condition.
   */
  function errnoToIcmp(err, peerIp) {
    if (!err || !err.code) return null;
    var v6 = peerIp && peerIp.indexOf(':') >= 0;
    switch (err.code) {
      case 'ECONNREFUSED': return v6 ? { type: 1, code: 4, data: 0 } : { type: 3, code: 3, data: 0 }; // port unreachable
      case 'EHOSTUNREACH': return v6 ? { type: 1, code: 3, data: 0 } : { type: 3, code: 1, data: 0 }; // host unreachable
      case 'ENETUNREACH':  return v6 ? { type: 1, code: 0, data: 0 } : { type: 3, code: 0, data: 0 }; // net unreachable
      case 'EMSGSIZE':     return v6 ? { type: 2, code: 0, data: 0 } : { type: 3, code: 4, data: 0 }; // frag needed / too big
      default: return null;
    }
  }

  // Relay send failed for a known peer → RFC 8656 §11.5: tell the client via
  // a Data indication carrying XOR-PEER-ADDRESS + ICMP (no DATA attribute).
  // Non-ICMP-like errors still surface on the 'error' event as before.
  /**
   * Relay send failed for a known peer → RFC 8656 §11.5: tell the client
   * via a Data indication carrying XOR-PEER-ADDRESS + ICMP (no DATA
   * attribute). Non-ICMP-like errors still surface on the 'error' event.
   * @param {{ip: string, port: number}} peer - the target peer.
   * @param {Error} err - the send error.
   */
  function reportRelaySendError(peer, err) {
    var icmp = errnoToIcmp(err, peer && peer.ip);
    if (icmp) {
      try { session.sendIcmpError(peer, icmp); }
      catch (e) { ev.emit('error', e); }
      ev.emit('icmpError', { type: icmp.type, code: icmp.code, peer: peer, error: err });
    } else {
      ev.emit('error', err);
    }
  }

  /**
   * Wire up a bound relay socket: peer datagrams with a live permission
   * become Data indications / ChannelData toward the client.
   * @param {import('node:dgram').Socket} sock - the bound relay socket.
   */
  function bindRelaySocket(sock) {
    sock.on('message', function(/** @type {Buffer} */ data, /** @type {{address: string, port: number}} */ rinfo) {
      if (context.destroyed) return;

      var from = { ip: rinfo.address, port: rinfo.port };

      // Check permission
      if (!session.hasPermission(from.ip)) return;

      // Hook: beforeData — peer → client direction. Short-circuit on
      // listenerCount FIRST so the info object isn't allocated per packet when
      // no hook is registered (this is the relay hot path).
      if (ev.listenerCount('beforeData') > 0 && !check_hook('beforeData', {
        peer: from,
        source: session.context.source,
        username: session.getAllocation() ? session.getAllocation().username : null,
        size: data.length,
        direction: 'inbound',
      })) return; // silent drop

      // Bandwidth tracking
      session.context.bytesIn += data.length;

      // Check if there's a channel binding for this peer
      var channel = session.getChannelByPeer(from.ip, from.port);
      if (channel !== null) {
        // Send as ChannelData (more efficient). `data` is Buffer from dgram —
        // pass directly, wire.encode_channel_data works on both Buffer and Uint8Array.
        session.sendChannelData(channel, data);
      } else {
        // Send as Data indication
        session.sendData(from, data);
      }

      // Info event: onRelayed (peer → client, inbound). Guard allocation.
      if (ev.listenerCount('onRelayed') > 0) ev.emit('onRelayed', {
        direction: 'inbound',
        peer: from,
        source: session.context.source,
        username: session.getAllocation() ? session.getAllocation().username : null,
        size: data.length,
        channel: channel,
      });
    });

    // Socket-level errors have no peer attached (Node doesn't tell us which
    // datagram triggered them), so we can't build an RFC 8656 §11.5 indication
    // here — the per-send callbacks above handle that. Surface for observability.
    // Never fabricate an ICMP class for an error that doesn't map to one.
    sock.on('error', function(/** @type {Error} */ err) {
      if (context.destroyed) return;
      var icmp = errnoToIcmp(err);
      if (icmp) ev.emit('icmpError', { type: icmp.type, code: icmp.code, peer: null, error: err });
      else ev.emit('error', err);
    });
  }

  // Session 'relay' event: client sent a Send indication → relay to peer
  session.on('relay', function(/** @type {{ip: string, port: number}} */ peer, /** @type {Uint8Array|Buffer} */ data) {
    relayToPeer(peer, data, null, 'Send indication');
  });

  // Session 'data' event: ChannelData from client → relay to peer
  session.on('data', function(/** @type {{ip: string, port: number}} */ peer, /** @type {Uint8Array|Buffer} */ data, /** @type {?number} */ channel) {
    relayToPeer(peer, data, channel, 'ChannelData');
  });

  // Relay application data from the client to a peer. UDP allocations use
  // the relay socket; TCP allocations (RFC 6062 §7) must relay through the
  // established TCP connection for that peer — the relay socket does not
  // exist there, so data was previously dropped.
  /**
   * Relay application data from the client to a peer. UDP allocations
   * use the relay socket; TCP allocations (RFC 6062 §7) relay through
   * the established TCP connection for that peer.
   * @param {{ip: string, port: number}} peer - target peer address.
   * @param {Uint8Array|Buffer} data - application payload.
   * @param {?number} channel - bound channel number (ChannelData path).
   * @param {string} via - origin label for the `onRelayed` event.
   */
  function relayToPeer(peer, data, channel, via) {
    if (context.destroyed) return;

    var alloc = session.getAllocation();
    var isTcpAlloc = alloc && alloc.transport === wire.TRANSPORT.TCP;

    if (isTcpAlloc) {
      var conn = getTcpConnectionForPeer(peer);
      if (!conn) return; // no established TCP connection → drop (RFC 6062 §7)
      // HOT PATH: zero-copy Buffer view (was Buffer.from(data) which copied).
      conn.write(toBuffer(data), /** @type {any} */ (function(/** @type {?Error} */ err) {
        if (err) ev.emit('error', err);
      }));
    } else {
      if (!context.relaySocket) return;
      // HOT PATH: zero-copy Buffer view (was Buffer.from(data) which copied).
      var out = toBuffer(data);
      context.relaySocket.send(out, 0, out.length, peer.port, peer.ip, function(/** @type {?Error} */ err) {
        if (err) reportRelaySendError(peer, err);
      });
    }

    // Info event: onRelayed (client → peer, outbound)
    if (ev.listenerCount('onRelayed') > 0) ev.emit('onRelayed', {
      direction: 'outbound',
      peer: peer,
      source: session.context.source,
      username: session.getAllocation() ? session.getAllocation().username : null,
      size: data.length,
      channel: channel,
      via: via,
    });
  }

  // RFC 6062: find the established TCP peer connection matching a peer
  // address (the connectionId ↔ peer map lives on the Session).
  /**
   * RFC 6062: find the established TCP peer connection matching a peer
   * address (the connectionId ↔ peer map lives on the Session).
   * @param {{ip: string, port: number}} peer - peer address.
   * @returns {import('node:net').Socket|null}
   */
  function getTcpConnectionForPeer(peer) {
    var tcpConns = /** @type {Record<string, *>} */ (session.context && session.context.tcpConnections);
    if (!tcpConns) return null;
    var ids = Object.keys(tcpConns);
    for (var i = 0; i < ids.length; i++) {
      var entry = tcpConns[ids[i]];
      if (entry && entry.peer && entry.state === 'established' &&
          entry.peer.ip === peer.ip && entry.peer.port === peer.port) {
        return context.tcpPeerConnections[ids[i]] || null;
      }
    }
    return null;
  }


  /* ====================== Server-side: TCP relay (RFC 6062) ====================== */

  // Session emits 'connect_peer' when client sends CONNECT request
  session.on('connect_peer', function(/** @type {number} */ connectionId, /** @type {{ip: string, port: number}} */ peer, /** @type {function(?Error): void} */ cb) {
    if (context.destroyed) { cb(new Error('Socket destroyed')); return; }

    // RFC 6062 §5.2: the CONNECT transaction gets exactly ONE response.
    // A late socket error (e.g. ECONNRESET after establishment) must not
    // trigger a second (spurious 447) response for the same transaction.
    var settled = false;
    var conn = net.connect({ host: peer.ip, port: peer.port }, function() {
      if (settled) return; settled = true;
      context.tcpPeerConnections[connectionId] = conn;
      cb(null);
    });

    conn.on('error', function(/** @type {Error} */ err) {
      if (settled) {
        // Connection dropped after establishment — clean up quietly; the
        // client is informed via connection lifecycle, not a 447 response.
        delete context.tcpPeerConnections[connectionId];
        return;
      }
      settled = true;
      delete context.tcpPeerConnections[connectionId];
      cb(err);
    });

    // Timeout for connection attempt
    conn.setTimeout(10000, function() {
      if (settled) return; settled = true;
      conn.destroy();
      delete context.tcpPeerConnections[connectionId];
      cb(new Error('Connection timeout'));
    });
  });

  // Session emits 'connection_bind' when client sends CONNECTION-BIND
  session.on('connection_bind', function(/** @type {number} */ connectionId, /** @type {{ip: string, port: number}} */ peer, /** @type {function(?Error): void} */ cb) {
    var conn = context.tcpPeerConnections[connectionId];
    if (!conn) { cb(new Error('No connection for ID')); return; }

    // Data from peer → send to client. `data` is already a Buffer.
    conn.on('data', function(/** @type {Buffer} */ data) {
      if (context.destroyed) return;
      session.sendData(peer, data);
    });

    conn.on('close', function() {
      delete context.tcpPeerConnections[connectionId];
    });

    cb(null);
  });


  /* ====================== Server-side: NAT detection (RFC 5780) ====================== */

  // Session emits 'change_request' when client sends BINDING with CHANGE-REQUEST
  session.on('change_request', function(/** @type {{transactionId: Uint8Array}} */ msg, /** @type {*} */ change, /** @type {Array<*>} */ response_attrs) {
    var result = wire.encode_message({
      method: wire.METHOD.BINDING,
      cls: wire.CLASS.SUCCESS,
      transactionId: msg.transactionId,
      attributes: response_attrs,
    });

    if (!context.secondarySend) {
      // RFC 5780 §5: a server that cannot honor CHANGE-REQUEST MUST ignore
      // the attribute and process the request normally — reply from the
      // primary address. (Silently dropping would leave the client waiting
      // on retransmissions until timeout.)
      if (context.sendToClient) context.sendToClient(wire.to_buffer(result.buf));
      return;
    }

    // Send from secondary address (Socket layer manages this)
    context.secondarySend(result.buf, change);
  });


  /* ====================== Client-side: connect to server ====================== */

  /**
   * Connect to the TURN server (client-side) — binds the transport and
   * feeds inbound bytes into the Session.
   * @param {function(): void} [cb] - fired once the transport is connected.
   */
  function connect(cb) {
    if (context.isServer) return;
    if (cb !== undefined && typeof cb !== 'function') {
      ev.emit('error', new TypeError('Socket.connect(cb): cb must be a function, got ' + typeof cb));
      return;
    }

    // Forwards transport errors that occur before bindTransport() runs (i.e.
    // during TCP connect / TLS handshake). Detached on successful connect so
    // the persistent handler in bindTransport() is the only one afterward.
    function _preErr(/** @type {Error} */ err) { ev.emit('error', err); }

    if (context.transportType === 'udp') {
      /** @type {'udp4'|'udp6'} */
      var family = context.serverHost && context.serverHost.indexOf(':') >= 0 ? 'udp6' : 'udp4';
      context.transport = dgram.createSocket(family);
      context.transport.bind(0, function() {
        bindTransport();
        if (cb) cb();
        ev.emit('connect');
      });

    } else if (context.transportType === 'tcp') {
      context.transport = net.connect(/** @type {import('node:net').NetConnectOpts} */ ({
        host: context.serverHost,
        port: context.serverPort,
      }), function() {
        if (typeof context.transport.off === 'function') context.transport.off('error', _preErr);
        bindTransport();
        if (cb) cb();
        ev.emit('connect');
      });
      // Capture connect-phase errors (ECONNREFUSED, etc.) before bindTransport
      // attaches the persistent handler. Detached above on successful connect.
      context.transport.on('error', _preErr);

    } else if (context.transportType === 'tls') {
      // RFC 6066: SNI carries hostnames only — never an IP literal (Node
      // warns DEP0123 and will ignore it). Omit servername for IP hosts;
      // Node then derives SNI from `host` only when it is a hostname.
      var isIpHost = /^\d+\.\d+\.\d+\.\d+$/.test(/** @type {string} */ (context.serverHost)) || /** @type {string} */ (context.serverHost).indexOf(':') >= 0;
      context.transport = tls.connect(/** @type {import('node:tls').ConnectionOptions} */ ({
        host: context.serverHost,
        port: context.serverPort,
        servername: (!isIpHost && (opts.servername || context.serverHost)) || undefined,
        rejectUnauthorized: opts.rejectUnauthorized !== false,
        ca: opts.ca || undefined,
        SNICallback: opts.SNICallback || undefined,
      }), function() {
        if (typeof context.transport.off === 'function') context.transport.off('error', _preErr);
        bindTransport();
        if (cb) cb();
        ev.emit('connect');
      });
      // Capture handshake-phase errors (cert rejection, ECONNREFUSED) before
      // bindTransport attaches the persistent handler. Detached on 'secureConnect'.
      context.transport.on('error', _preErr);

    } else if (context.transportType === 'ws' || context.transportType === 'wss') {
      // WebSocket client. Zero-dep by default via the global WebSocket
      // (Node >= 22 / browsers). For older Node or custom transports, inject
      // an implementation through options.WebSocket.
      var WS = /** @type {typeof WebSocket} */ (opts.WebSocket
        || (typeof WebSocket !== 'undefined' ? WebSocket : null)
        || (typeof globalThis !== 'undefined' ? globalThis.WebSocket : null));
      if (!WS) {
        ev.emit('error', new Error(
          'WebSocket transport requires a global WebSocket (Node >= 22) ' +
          'or options.WebSocket (e.g. the "ws" package).'));
        return;
      }

      var scheme = (context.transportType === 'wss') ? 'wss' : 'ws';
      var path = opts.wsPath || '/';
      var hostPart = (context.serverHost && context.serverHost.indexOf(':') >= 0)
        ? '[' + context.serverHost + ']' : context.serverHost;
      var url = opts.wsUrl || (scheme + '://' + hostPart + ':' + context.serverPort + path);

      var wsOpts;
      if (context.transportType === 'wss') {
        // 'ws' package honours these; the global/browser WebSocket ignores extra args.
        wsOpts = {
          rejectUnauthorized: opts.rejectUnauthorized !== false,
          ca: opts.ca || undefined,
          servername: opts.servername || context.serverHost,
        };
      }

      try {
        context.transport = wsOpts ? new WS(url, /** @type {any} */ (wsOpts)) : new WS(url);
      } catch (e) {
        ev.emit('error', e);
        return;
      }
      context.transport.binaryType = 'arraybuffer';

      var _opened = false;
      context.transport.onopen = function() {
        if (_opened) return; _opened = true;
        bindTransport();
        if (cb) cb();
        ev.emit('connect');
      };
      // bindTransport sets onmessage/onerror/onclose; onopen above is enough here.

    } else if (context.transportType === 'dtls') {
      // DTLS client via lemon-tls connectDTLS (datagram transport over UDP).
      // RFC 7350: STUN/TURN over DTLS. RFC 7350 also defines ALPN ids.
      resolveConnectDTLS(opts, function(/** @type {?Error} */ err, /** @type {Function=} */ connectDTLS) {
        if (err) { ev.emit('error', err); return; }
        /** @type {any} */
        var dsock;
        try {
          dsock = /** @type {Function} */ (connectDTLS)({
            host: context.serverHost,
            port: context.serverPort,
            servername: opts.servername || context.serverHost,
            rejectUnauthorized: opts.rejectUnauthorized !== false,
            ca: opts.ca || undefined,
            alpnProtocols: opts.alpnProtocols || ['stun.turn', 'stun.nat-discovery'],
            minVersion: opts.minVersion || 'DTLSv1.2',
            maxVersion: opts.maxVersion || 'DTLSv1.3',
            mtu: opts.mtu,
          });
        } catch (e) { ev.emit('error', e); return; }

        context.transport = dsock;

        function preErr(/** @type {Error} */ e) { ev.emit('error', e); }

        var _connected = false;
        function onConn() {
          if (_connected) return; _connected = true;
          if (typeof dsock.off === 'function') {
            dsock.off('connect', onConn);
            dsock.off('error', preErr);
          }
          bindTransport();          // wires 'data' / 'error' / 'close'
          if (cb) cb();
          ev.emit('connect');
        }
        dsock.on('connect', onConn);
        // Surface pre-handshake errors (handshake timeout, cert rejection, …)
        dsock.on('error', preErr);
      });
    }
  }


  /* ====================== Forward session events ====================== */

  session.on('error', function(/** @type {Error} */ err) { ev.emit('error', err); });

  // Client-side: forward success/error events for convenience
  session.on('success', function(/** @type {*} */ msg) { ev.emit('success', msg); });
  session.on('error_response', function(/** @type {*} */ msg, /** @type {*} */ err) { ev.emit('error_response', msg, err); });

  // Forward specific method events
  var method_names = ['binding', 'allocate', 'refresh', 'create_permission', 'channel_bind',
                      'connect', 'connection_bind'];
  for (var mn = 0; mn < method_names.length; mn++) {
    (function(name) {
      session.on(name + ':success', function(/** @type {*} */ msg) { ev.emit(name + ':success', msg); });
      session.on(name + ':error', function(/** @type {*} */ msg, /** @type {*} */ err) { ev.emit(name + ':error', msg, err); });
    })(method_names[mn]);
  }

  // Client-side: forward data events (from Data indication or ChannelData)
  session.on('data', function(/** @type {{ip: string, port: number}} */ peer, /** @type {Uint8Array|Buffer} */ data, /** @type {?number} */ channel) {
    if (!context.isServer) {
      ev.emit('data', peer, data, channel);
    }
  });

  // Client-side: forward ICMP error notifications from the server
  // (RFC 8656 §11.5 — Data indication with XOR-PEER-ADDRESS + ICMP).
  session.on('icmp', function(/** @type {{ip: string, port: number}} */ peer, /** @type {*} */ icmp) {
    if (!context.isServer) {
      ev.emit('icmp', peer, icmp);
    }
  });


  /* ====================== close / destroy ====================== */

  function close() {
    if (context.destroyed) return;
    context.destroyed = true;

    session.close();

    if (context.relaySocket) {
      try { context.relaySocket.close(); } catch (e) {}
      context.relaySocket = null;
    }

    // Close reservation sockets — but ONLY when this Socket owns the map.
    // Under a Server the map is shared across all clients (a token issued
    // here must be claimable from a different 5-tuple); the Server sweeps
    // it in stop(), and each entry has its own 30s TTL anyway.
    if (context.ownsReservations) {
      var rkeys = Object.keys(context.reservations);
      for (var i = 0; i < rkeys.length; i++) {
        var rentry = context.reservations[rkeys[i]];
        if (rentry && rentry.timer) clearTimeout(rentry.timer);
        try { (rentry && rentry.socket ? rentry.socket : rentry).close(); } catch (e) {}
        delete context.reservations[rkeys[i]];
      }
    }

    // Close TCP relay peer connections
    var ckeys = Object.keys(context.tcpPeerConnections);
    for (var j = 0; j < ckeys.length; j++) {
      try { context.tcpPeerConnections[ckeys[j]].destroy(); } catch (e) {}
    }
    context.tcpPeerConnections = {};

    if (!context.isServer && context.transport) {
      if (context.transportType === 'udp') {
        try { context.transport.close(); } catch (e) {}
      } else if (context.transportType === 'ws' || context.transportType === 'wss') {
        try { context.transport.close(); } catch (e) {}
      } else if (context.transportType === 'dtls') {
        try { context.transport.close(); } catch (e) {}
      } else {
        try { context.transport.end(); } catch (e) {}
      }
    }

    ev.emit('close');
  }


  /* ====================== API ====================== */

  /**
   * Public API surface of a Socket. Instances are event emitters; client
   * request methods accept Node-convention callbacks that fire on the
   * final outcome (see {@link module:session.Session#allocate}).
   * @namespace Socket
   */
  var api = {
    /** Raw internal context — advanced use only. @type {object} */
    context: context,
    /** `true` when this Socket acts as a server. @type {boolean} */
    isServer: context.isServer,

    /**
     * Subscribe to a socket event (e.g. `allocate:success`,
     * `data`, `timeout`, `error`).
     * @param {string} name - event name.
     * @param {function(...*): void} fn - listener.
     * @returns {void}
     */
    on:  function(name, fn) { ev.on(name, fn); },
    /**
     * Unsubscribe from a socket event.
     * @param {string} name - event name.
     * @param {function(...*): void} fn - listener.
     * @returns {void}
     */
    off: function(name, fn) { ev.off(name, fn); },

    /**
     * Feed incoming data (server-side, called by {@link module:server}).
     * @param {Uint8Array|Buffer} buf - raw bytes from the client.
     */
    feed: feed,

    /**
     * Connect to the TURN server (client-side). The callback fires once
     * the transport is connected — send requests afterwards.
     * @param {Function} [cb] - `() => void`.
     */
    connect: connect,

    /**
     * The internal {@link module:session.Session}.
     * @returns {Session}
     */
    getSession: function() { return session; },

    /** Close the socket and release all resources. */
    close: close,

    // ---- Session passthrough (server-side) ----

    /**
     * Add a static credential.
     * @param {string} u - username.
     * @param {string} p - password.
     */
    addUser: function(u, p) { session.addUser(u, p); },
    /**
     * Remove a static credential.
     * @param {string} u - username.
     */
    removeUser: function(u) { session.removeUser(u); },
    /** Patch session context. @param {object} opts - partial patch. */
    set_context: function(opts) { session.set_context(opts); },

    /**
     * Check whether a peer IP has a live permission.
     * @param {string} ip - peer IP.
     * @returns {boolean}
     */
    hasPermission: function(ip) { return session.hasPermission(ip); },
    /**
     * Resolve a channel number to its bound peer.
     * @param {number} n - channel number.
     * @returns {import('../index.js').Address|null}
     */
    getPeerByChannel: function(n) { return session.getPeerByChannel(n); },
    /**
     * Resolve a peer address to its bound channel number.
     * @param {string} ip - peer IP.
     * @param {number} port - peer port.
     * @returns {number|null}
     */
    getChannelByPeer: function(ip, port) { return session.getChannelByPeer(ip, port); },
    /**
     * The current allocation record.
     * @returns {import('../index.js').Allocation|null}
     */
    getAllocation: function() { return session.getAllocation(); },
    /**
     * The bound relay address (server-side, after allocate).
     * @returns {import('../index.js').Address|null}
     */
    getRelayAddress: function() { return context.relayAddress; },

    // ---- Client-side convenience ----

    /**
     * Send a BINDING request.
     * @param {Array<import('../index.js').AttributeInput>} [attrs] - attributes.
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    binding: function(attrs, cb) { session.binding(attrs, cb); },
    /**
     * Send an ALLOCATE request (see
     * {@link module:session.Session#allocate} for the options).
     * @param {object} [opts] - allocation options.
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    allocate: function(opts, cb) { session.allocate(opts, cb); },
    /**
     * Send a REFRESH request.
     * @param {number} [lifetime] - lifetime in seconds (0 = delete).
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    refresh: function(lifetime, cb) { session.refresh(lifetime, cb); },
    /**
     * Send a CREATE_PERMISSION request.
     * @param {import('../index.js').Address|Array<import('../index.js').Address>} peers - peer(s) to permit.
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    createPermission: function(peers, cb) { session.createPermission(peers, cb); },
    /**
     * Send a CHANNEL_BIND request.
     * @param {number} channel - channel number (0x4000–0x4FFF).
     * @param {import('../index.js').Address|string} peer - peer address.
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    channelBind: function(channel, peer, cb) { session.channelBind(channel, peer, cb); },

    /**
     * Send application data to a peer via a SEND indication.
     * @param {import('../index.js').Address|string} peer - peer address.
     * @param {Uint8Array|Buffer} data - application payload.
     */
    send: function(peer, data) { session.send(peer, data); },

    /**
     * Send application data to a peer via ChannelData (requires a
     * channel binding).
     * @param {number} channel - bound channel number.
     * @param {Uint8Array|Buffer} data - application payload.
     */
    sendChannel: function(channel, data) { session.sendChannelData(channel, data); },

    // RFC 6062 — TCP relay (client-side)
    /**
     * Send a CONNECT request (RFC 6062 §5) — establish a TCP connection
     * to a peer through the relay.
     * @param {import('../index.js').Address|string} peer - peer address.
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    connectPeer: function(peer, cb) { session.connect(peer, cb); },
    /**
     * Send a CONNECTION-BIND request (RFC 6062 §6).
     * @param {number} connectionId - CONNECTION-ID from CONNECT.
     * @param {function(?Error, *): void} [cb] - fires on the response.
     */
    connectionBind: function(connectionId, cb) { session.connectionBind(connectionId, cb); },
  };

  // Expose the API. Explicit assignments (not a loop) so the instance type
  // carries each member's JSDoc type.
  this.context = api.context;
  this.isServer = api.isServer;
  this.on = api.on;
  this.off = api.off;
  this.feed = api.feed;
  this.connect = api.connect;
  this.getSession = api.getSession;
  this.close = api.close;
  this.addUser = api.addUser;
  this.removeUser = api.removeUser;
  this.set_context = api.set_context;
  this.hasPermission = api.hasPermission;
  this.getPeerByChannel = api.getPeerByChannel;
  this.getChannelByPeer = api.getChannelByPeer;
  this.getAllocation = api.getAllocation;
  this.getRelayAddress = api.getRelayAddress;
  this.binding = api.binding;
  this.allocate = api.allocate;
  this.refresh = api.refresh;
  this.createPermission = api.createPermission;
  this.channelBind = api.channelBind;
  this.send = api.send;
  this.sendChannel = api.sendChannel;
  this.connectPeer = api.connectPeer;
  this.connectionBind = api.connectionBind;

  // Plain call without `new` → construct properly. Kept AFTER the API
  // assignments so the instance type's members are unconditionally
  // assigned (TS definite assignment) and before the transport bind so a
  // throwaway instance never binds a pre-passed transport.
  if (!(this instanceof Socket)) return new Socket(options);

  // If client-side transport was passed directly, bind it
  if (!context.isServer && context.transport) {
    bindTransport();
  }

  return this;
}


export default Socket;
