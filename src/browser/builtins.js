// Node-only builtin stubs for the browser build.
// The browser bundle only exercises the WebSocket client path
// (socket.js + session.js + wire.js), so these modules are imported at
// module scope but never called. If a Node-only API is ever reached,
// fail loudly and honestly instead of silently misbehaving.

/**
 * Node-builtin stubs for the browser build. The browser bundle imports
 * `dgram`, `net`, `tls`, `os`, `dns` and `fs` only to satisfy the module
 * graph of the shared client code — every function throws a clear error
 * if a Node-only path is ever actually reached (browsers cannot bind
 * UDP/TCP sockets or do filesystem work). Also provides a minimal
 * synchronous {@link module:browser.builtins.EventEmitter} standing in
 * for `node:events`.
 *
 * @module browser.builtins
 * @see {@link module:browser}
 */

function thrower(name) {
  return function() {
    throw new Error('browser build: ' + name + ' is not available in the browser (Node-only transport)');
  };
}

export const dgram = { createSocket: thrower('dgram.createSocket') };
export const net = { connect: thrower('net.connect'), createServer: thrower('net.createServer') };
export const tls = { connect: thrower('tls.connect'), createServer: thrower('tls.createServer') };
export const os = { networkInterfaces: thrower('os.networkInterfaces') };
export const dns = {
  resolveSrv: thrower('dns.resolveSrv'),
  lookup: thrower('dns.lookup'),
};
export const fs = { readFileSync: thrower('fs.readFileSync') };

/**
 * Minimal EventEmitter for the browser build (the subset session.js and
 * socket.js actually use: on/off/once/emit/listenerCount/removeListener).
 */
export class EventEmitter {
  constructor() {
    this._events = new Map();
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
    // copy — listeners may unsubscribe during emit
    for (const fn of list.slice()) fn.apply(this, args);
    return true;
  }

  listenerCount(name) {
    const list = this._events.get(name);
    return list ? list.length : 0;
  }
}

export default { dgram, net, tls, os, dns, fs, EventEmitter };