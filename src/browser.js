// Browser entry — the real TURN client over WebSocket, bundled for browsers.
//
// The browser cannot open raw UDP/DTLS sockets, so this build speaks the
// TURN client protocol over WebSocket (the `ws`/`wss` transport the
// server implements). The STUN/TURN wire format, authentication
// (long-term / short-term), permissions, channels and ChannelData are
// all standard — only the client↔server transport is the WebSocket
// bridge, exactly as coturn and other TURN servers support it.
//
// Everything here is the SAME code the Node client uses (src/session.js
// and src/socket.js verbatim); the browser build only swaps Node's
// crypto/Buffer for synchronous pure-JS implementations and stubs the
// Node-only transport modules. One source of truth, no divergent fork.

/**
 * Browser TURN client — the WebSocket transport build of the library.
 *
 * One import gives a working TURN **client** (allocation, permissions,
 * channels, ChannelData, long-term/short-term auth) using the identical
 * code the Node client runs — see {@link module:socket},
 * {@link module:session} and {@link module:wire}. The artifacts live at
 * `dist/isomorphic-turn.browser.mjs` (built with `npm run build:browser`)
 * and are imported via the `isomorphic-turn/browser` package subpath.
 *
 * What is NOT here: the TURN **server** ({@link module:server} is
 * Node-only — browsers cannot bind UDP) and the Node-only transports
 * (UDP/TCP/TLS/DTLS URIs throw a clear error; see
 * {@link module:browser.connect}).
 *
 * The browser-specific support modules are documented as:
 * - {@link module:browser.crypto} — synchronous pure-JS MD5/SHA-1/
 *   SHA-256/HMAC shim standing in for `node:crypto`
 * - {@link module:browser.buffer} — minimal Buffer polyfill
 * - {@link module:browser.builtins} — EventEmitter shim + Node builtin
 *   stubs
 *
 * For real WebRTC media in browsers, use the native stack
 * (`RTCPeerConnection` + `iceServers`) against this project's server —
 * this module is for non-WebRTC clients and custom protocols.
 *
 * @module browser
 * @see {@link module:wire}
 * @see {@link module:session}
 * @see {@link module:socket}
 * @see {@link module:browser.crypto}
 * @see {@link module:browser.buffer}
 * @see {@link module:browser.builtins}
 */

// Buffer must exist as a global before any library function runs.
// (Imported modules do not touch Buffer at module-evaluation time.)
import { Buffer } from './browser/buffer.js';
if (typeof globalThis.Buffer === 'undefined') {
  globalThis.Buffer = /** @type {any} */ (Buffer);
}

import * as wire from './wire.js';
import Socket from './socket.js';

/**
 * Connect to a TURN server from the browser (WebSocket transport only).
 *
 * @param {string} uri - `ws://host:port` or `wss://host:port` (optionally
 *   with a path, e.g. `wss://host:8443/turn`).
 * @param {object} [options] - client options.
 * @param {string} [options.username] - credential username (long-term).
 * @param {string} [options.password] - credential password.
 * @param {'long-term'|'short-term'|'none'} [options.authMech] - default
 *   `'long-term'` when credentials are given.
 * @param {boolean} [options.autoRefresh=true] - auto-refresh allocations,
 *   permissions and channels.
 * @param {Function} [options.WebSocket] - custom WebSocket implementation
 *   (defaults to the global `WebSocket`).
 * @param {string} [options.wsPath] - path override (default `/`).
 * @param {string} [options.wsUrl] - full URL override.
 * @param {string} [options.software] - SOFTWARE attribute value.
 * @param {Function} [cb] - `cb(err, socket)` once connected. The socket is
 *   the same {@link module:socket.Socket} API as the Node client:
 *   `allocate`, `createPermission`, `channelBind`, `send`,
 *   `sendChannel`, and the `allocate:success`, `data`, `icmp` events.
 * @returns {Socket} the client socket.
 * @throws {Error} when the URI is not a ws/wss transport (the browser
 *   build cannot do UDP/TCP/TLS/DTLS).
 * @example
 * import { connect } from 'isomorphic-turn/browser';
 * const sock = connect('wss://your-server.com:8443/turn', {
 *   username: 'alice', password: 'password123',
 * }, (err, sock) => {
 *   sock.allocate({ lifetime: 600 });
 *   sock.on('allocate:success', (msg) => console.log('Relay:', msg.getAttribute(0x0016)));
 * });
 */
export function connect(uri, options, cb) {
  if (typeof options === 'function') { cb = options; options = {}; }
  options = options || {};

  const parsed = typeof uri === 'string' ? wire.parseUri(uri) : uri;
  if (!parsed) throw new Error('Invalid URI: ' + uri);

  const transportType = parsed.transport === 'ws' || parsed.transport === 'wss'
    ? parsed.transport
    : (parsed.secure ? 'wss' : 'ws');

  if (parsed.transport !== 'ws' && parsed.transport !== 'wss') {
    throw new Error(
      'browser build supports only ws/wss transports (got ' + parsed.transport + '); ' +
      'UDP/TCP/TLS/DTLS TURN is available in the Node build (isomorphic-turn or isomorphic-turn/dist)');
  }

  const socket = new Socket({
    isServer: false,
    server: parsed.host,
    port: parsed.port,
    transportType: transportType,
    username: /** @type {string|undefined} */ (options.username || null),
    password: /** @type {string|undefined} */ (options.password || null),
    authMech: options.authMech || ((options.username && options.password) ? 'long-term' : 'none'),
    software: /** @type {string|undefined} */ (options.software || null),
    WebSocket: /** @type {Function|undefined} */ (options.WebSocket || null),
    wsPath: /** @type {string|undefined} */ (options.wsPath || null),
    wsUrl: /** @type {string|undefined} */ (options.wsUrl || null),
  });

  if (options.autoRefresh !== false) {
    socket.getSession().enableAutoRefresh();
  }

  socket.connect(function() { if (cb) cb(null, socket); });
  return socket;
}

export { wire, Socket };

export default { connect, wire, Socket };