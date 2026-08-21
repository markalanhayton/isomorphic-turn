import crypto from 'node:crypto';
import * as wire from 'file:///D:/Projects/isomorphic-turn/src/wire.js';

let failures = 0;
const ok = (n, c, x) => { console.log((c ? 'PASS' : 'FAIL'), n, x || ''); if (!c) failures++; };

/* ============ 1. SHA-384 / SHA-512 integrity round-trip ============ */
{
  const key = Buffer.from('0123456789abcdef');
  const tid = new Uint8Array(crypto.randomBytes(12));
  for (const algo of ['sha384', 'sha512']) {
    const enc = wire.encode_message({
      method: 0x001, cls: 0x000, transactionId: tid,
      integrity: algo, key,
      attributes: [{ type: 0x0024, value: 100 }],
      fingerprint: false,
    });
    const buf = Buffer.from(enc.buf);
    const d = wire.decode_message(buf);
    const off = d.integrity_offset || d.integrity_sha256_offset;
    ok(algo + ' integrity round-trip validates', wire.validate_integrity_by_length(buf, off, key));
    // tamper must fail
    const bad = Buffer.from(buf); bad[bad.length - 1] ^= 0xFF;
    const db = wire.decode_message(bad);
    const offb = db.integrity_offset || db.integrity_sha256_offset;
    ok(algo + ' tampered message rejected', !wire.validate_integrity_by_length(bad, offb, key));
  }
}

/* ============ 2. SASLprep full mapping table (RFC 4013 §2.1) ============ */
{
  // non-ASCII spaces → ASCII space
  ok('NBSP → space', wire.saslprep('a\u00A0b') === 'a b');
  ok('U+1680 → space', wire.saslprep('a\u1680b') === 'a b');
  ok('U+2000..U+200A → space', wire.saslprep('a\u2009b') === 'a b');
  ok('U+202F → space', wire.saslprep('a\u202Fb') === 'a b');
  ok('U+205F → space', wire.saslprep('a\u205Fb') === 'a b');
  ok('U+3000 → space', wire.saslprep('a\u3000b') === 'a b');
  // mapped to nothing
  ok('U+00AD removed', wire.saslprep('a\u00ADb') === 'ab');
  ok('U+034F removed', wire.saslprep('a\u034Fb') === 'ab');
  ok('U+1806 removed', wire.saslprep('a\u1806b') === 'ab');
  ok('U+180B-180D removed', wire.saslprep('a\u180Cb') === 'ab');
  ok('U+200B-200D removed', wire.saslprep('a\u200Cb') === 'ab');
  ok('U+2060 removed', wire.saslprep('a\u2060b') === 'ab');
  ok('U+FE00-FE0F removed', wire.saslprep('a\uFE0Fb') === 'ab');
  ok('U+FEFF removed', wire.saslprep('a\uFEFFb') === 'ab');
  // NFKC after mapping
  ok('NFKC composition', wire.saslprep('a\u00AA') === 'aa');
  ok('compatibility ideographs', wire.saslprep('\uFDFA') === '\u0635\u0644\u0649 \u0627\u0644\u0644\u0647 \u0639\u0644\u064A\u0647 \u0648\u0633\u0644\u0645');
}

/* ============ 3. ChannelData round-trip + 4-byte alignment ============ */
{
  for (const len of [0, 1, 3, 4, 5, 100, 65535]) {
    const data = crypto.randomBytes(len);
    const enc = Buffer.from(wire.encode_channel_data(0x4001, data));
    const dec = wire.decode_channel_data(enc);
    ok('channeldata len ' + len + ' round-trips', dec.channel === 0x4001 && Buffer.compare(Buffer.from(dec.data), data) === 0);
  }
  // stream framing pads channel data to 4 bytes
  const enc = Buffer.from(wire.encode_channel_data(0x4001, Buffer.alloc(2)));
  ok('frame length = 4 + padded data', wire.stun_stream_frame_length(enc, 0, enc.length) === 8, String(wire.stun_stream_frame_length(enc, 0, enc.length)));
  ok('is_channel_data', wire.is_channel_data(enc) === true);
  ok('is_stun (channel data) false', wire.is_stun(enc) === false);
}

/* ============ 4. XOR address encode/decode round trips (RFC 8489 §14.2) ============ */
{
  const tid = new Uint8Array(crypto.randomBytes(12));
  const cases = [
    { ip: '192.0.2.1', port: 32853, family: 1 },
    { ip: '8.8.8.8', port: 12345, family: 1 },
    { ip: '2001:db8:1234:5678:11:2233:4455:6677', port: 32853, family: 2 },
    { ip: '::1', port: 5000, family: 2 },
  ];
  for (const c of cases) {
    const enc = wire.encode_message({
      method: 0x001, cls: 0x000, transactionId: tid,
      attributes: [{ type: 0x0020, value: c }],
      fingerprint: false,
    });
    const d = wire.decode_message(Buffer.from(enc.buf));
    const got = d.getAttribute(0x0020);
    ok('xor-mapped ' + c.ip + ':' + c.port + ' round-trips',
      got.ip === c.ip && got.port === c.port && got.family === c.family, JSON.stringify(got));
  }
}

/* ============ 5. parseUri cases (RFC 7064/7065/7350) ============ */
{
  const cases = [
    ['turn:example.com:3478?transport=udp', { transport: 'udp', secure: false, port: 3478, isTurn: true }],
    ['turn:example.com:3478?transport=tcp', { transport: 'tcp', secure: false, port: 3478 }],
    ['turns:example.com:5349?transport=tcp', { transport: 'tcp', secure: true, port: 5349 }],
    ['turns:example.com:5349?transport=udp', { transport: 'dtls', secure: true, port: 5349 }], // RFC 7350
    ['stun:example.com:3478', { transport: 'udp', secure: false, isTurn: false }],
    ['stuns:example.com', { transport: 'tls', secure: true, port: 5349 }],
    ['turn:example.com', { transport: 'udp', secure: false, port: 3478 }],
    ['TURN:Example.COM:3478?Transport=UDP', { transport: 'udp', secure: false, host: 'example.com' }], // case-insensitive
    ['turn:[2001:db8::1]:3478?transport=udp', { transport: 'udp', host: '2001:db8::1', port: 3478 }],
    ['ws://example.com:8080/turn', { transport: 'ws', isTurn: true, isWs: true }],
    ['wss://example.com:8443/turn', { transport: 'wss', secure: true }],
    ['bogus:foo', null],
    ['', null],
  ];
  for (const [uri, expected] of cases) {
    const p = wire.parseUri(uri);
    if (expected === null) {
      ok('parseUri(' + uri + ') → null', p === null);
      continue;
    }
    let allOk = p !== null;
    for (const [k, v] of Object.entries(expected)) {
      if (p[k] !== v) allOk = false;
    }
    ok('parseUri(' + uri + ')', allOk, p && JSON.stringify({ transport: p.transport, secure: p.secure, port: p.port, host: p.host }));
  }
}

/* ============ 6. decode_message rejects malformed headers ============ */
{
  ok('short buffer → null', wire.decode_message(Buffer.alloc(10)) === null);
  ok('bad magic cookie → null', wire.decode_message(Buffer.from('0001000022222222' + '00'.repeat(12), 'hex')) === null);
  ok('non-zero top bits → null', wire.decode_message(Buffer.from('c00100582112a442' + '00'.repeat(12), 'hex')) === null);
  ok('length not multiple of 4 → null', wire.decode_message(Buffer.from('000100022112a442' + '00'.repeat(12) + '0000', 'hex')) === null);
  ok('declared length beyond buffer → null', wire.decode_message(Buffer.from('000100582112a442' + '00'.repeat(12), 'hex')) === null);
}

console.log(failures === 0 ? 'ALL DEEP-WIRE TESTS PASSED' : failures + ' FAILURES');
process.exit(failures === 0 ? 0 : 1);