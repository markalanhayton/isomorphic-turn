// Minimal Buffer polyfill for the browser build (esbuild platform=browser
// does not provide Node's Buffer). Uint8Array subclass with the handful of
// Buffer methods the client paths actually use: from/alloc/concat/
// isBuffer/toString('hex'|'utf8'|'base64')/equals.

/**
 * Minimal synchronous `Buffer` polyfill for the browser build — a
 * `Uint8Array` subclass covering the methods the client actually uses:
 * `from`, `alloc`, `concat`, `isBuffer`, `equals`, `toString('hex'|
 * 'utf8'|'base64')`, `slice`, `write`. The browser bundle installs it as
 * `globalThis.Buffer` so the unchanged client code (`wire.js`,
 * `session.js`, `socket.js`) runs verbatim.
 *
 * @module browser.buffer
 * @see {@link module:browser}
 */
class Buffer extends Uint8Array {
  /**
   * `true` when the value is an instance of this polyfill.
   * @param {*} b - value to test.
   * @returns {boolean}
   */
  static isBuffer(b) {
    return b instanceof Buffer;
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
    if (input == null) return new Buffer(0);
    if (typeof input === 'string') {
      if (encoding === 'hex') {
        const out = new Buffer(Math.floor(input.length / 2));
        for (let i = 0; i < out.length; i++) {
          out[i] = parseInt(input.substr(i * 2, 2), 16);
        }
        return out;
      }
      const bytes = new TextEncoder().encode(input);
      return new Buffer(bytes);
    }
    if (ArrayBuffer.isView(input)) {
      const view = new Uint8Array(input.buffer, input.byteOffset || 0, input.byteLength || input.length);
      if (byteOffset !== undefined && byteLength !== undefined) {
        return new Buffer(view.subarray(byteOffset, byteOffset + byteLength));
      }
      return new Buffer(view);
    }
    if (input instanceof ArrayBuffer) return new Buffer(new Uint8Array(input));
    if (Array.isArray(input)) return new Buffer(input);
    // object with buffer (e.g. our own subarray views)
    if (input.buffer) return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
    return new Buffer(0);
  }

  /**
   * Allocate a zero-filled (or `fill`-filled) Buffer.
   * @param {number} size - byte length.
   * @param {number} [fill] - fill value.
   * @returns {Buffer}
   */
  static alloc(size, fill) {
    const b = new Buffer(size);
    if (fill !== undefined) b.fill(fill);
    return b;
  }

  /**
   * Concatenate a list of byte arrays into one Buffer.
   * @param {Array<ArrayLike<number>>} list - buffers to join.
   * @param {number} [total] - total length (computed when omitted).
   * @returns {Buffer}
   */
  static concat(list, total) {
    if (!list || list.length === 0) return new Buffer(0);
    const len = total === undefined ? list.reduce((n, b) => n + b.length, 0) : total;
    const out = new Buffer(len);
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
    if (encoding === 'hex') {
      let s = '';
      for (let i = 0; i < this.length; i++) {
        s += this[i].toString(16).padStart(2, '0');
      }
      return s;
    }
    if (encoding === 'base64') {
      // btoa handles binary strings; chunk to avoid call-stack limits
      const bytes = new Uint8Array(this);
      let bin = '';
      const CHUNK = 0x8000;
      for (let i = 0; i < bytes.length; i += CHUNK) {
        bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
      }
      return btoa(bin);
    }
    // utf8 (default)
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
    return new Buffer(super.slice(start, end));
  }

  write(str, offset, length, encoding) {
    const bytes = Buffer.from(str, encoding);
    this.set(bytes, offset || 0);
    return bytes.length;
  }
}

export default Buffer;
export { Buffer };