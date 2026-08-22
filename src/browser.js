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

// Buffer must exist as a global before any library function runs.
// (Imported modules do not touch Buffer at module-evaluation time.)
import { Buffer } from './browser/buffer.js';
if (typeof globalThis.Buffer === 'undefined') {
  globalThis.Buffer = Buffer;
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
 * @param {Function} [cb] - `cb(err, socket)` once connected. The socket is
 *   the same {@link module:socket.Socket} API as the Node client:
 *   `allocate`, `createPermission`, `channelBind`, `send`,
 *   `sendChannel`, and the `allocate:success`, `data`, `icmp` events.
 * @returns {Socket} the client socket.
 * @throws {Error} when the URI is not a ws/wss transport (the browser
 *   build cannot do UDP/TCP/TLS/DTLS).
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
    username: options.username || null,
    password: options.password || null,
    authMech: options.authMech || ((options.username && options.password) ? 'long-term' : 'none'),
    software: options.software || null,
    WebSocket: options.WebSocket || null,
    wsPath: options.wsPath || null,
    wsUrl: options.wsUrl || null,
  });

  if (options.autoRefresh !== false) {
    socket.getSession().enableAutoRefresh();
  }

  socket.connect(function() { if (cb) cb(null, socket); });
  return socket;
}

export { wire, Socket };

export default { connect, wire, Socket };