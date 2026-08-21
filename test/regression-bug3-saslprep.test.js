// Regression tests — Bug 3: SASLprep (RFC 4013) must apply the mapping
// phase (non-ASCII spaces → ASCII space, "mapped to nothing" table) before
// NFKC. Two tests:
//   1. direct unit check on wire.saslprep with the exact character
//      sequence from the fix (soft hyphen, feminine ordinal, roman IX).
//   2. full end-to-end long-term auth where the expected key is computed
//      INDEPENDENTLY via Node's own crypto — not the library's saslprep —
//      so the test proves the client's normalization is actually correct
//      rather than merely self-consistent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';

import { createServer } from '../index.js';
import * as wire from '../src/wire.js';

test('Bug 3a: wire.saslprep maps the RFC 4013 table correctly', () => {
  assert.equal(wire.saslprep('The\u00ADM\u00AAtr\u2168'), 'TheMatrIX');
  assert.equal(wire.saslprep('a\u00A0b'), 'a b');       // NBSP → space
  assert.equal(wire.saslprep('a\uFEFFb'), 'ab');        // BOM → nothing
});

test('Bug 3b: end-to-end long-term auth with independently-derived key', (t, done) => {
  const server = createServer({
    auth: {
      mechanism: 'long-term',
      realm: 'example.org',
      credentials: { '\u30DE\u30C8\u30EA\u30C3\u30AF\u30B9': 'The\u00ADM\u00AAtr\u2168' },
    },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', () => {});
  server.listen([{ port: 5362, transport: 'udp' }]);

  setTimeout(() => {
    // Raw client performing the long-term dance with a password that
    // REQUIRES SASLprep ("TheMatrIX" after normalization).
    const username = '\u30DE\u30C8\u30EA\u30C3\u30AF\u30B9';
    const realm = 'example.org';
    const password = 'The\u00ADM\u00AAtr\u2168';

    // Independent key: MD5 of the SASLprep'd triple via Node's own crypto.
    const saslprepNode = (s) => s.normalize('NFKC')
      .replace(/[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/g, ' ')
      .replace(/[\u00AD\u034F\u1806\u180B-\u180D\u200B-\u200D\u2060\uFE00-\uFE0F\uFEFF]/g, '');
    const expectedKey = crypto.createHash('md5')
      .update(saslprepNode(username) + ':' + saslprepNode(realm) + ':' + saslprepNode(password))
      .digest();

    const sock = dgram.createSocket('udp4');
    let nonce = null;
    sock.bind(0, '127.0.0.1', () => {
      const attempt = () => {
        const attrs = [
          { type: 0x0006, value: username },
          { type: 0x0014, value: realm },
          { type: 0x0019, value: 17 },
        ];
        if (nonce) attrs.push({ type: 0x0015, value: nonce });
        const enc = wire.encode_message({
          method: 0x003, cls: 0x000,
          key: expectedKey, integrity: 'sha1', fingerprint: true,
          attributes: attrs,
        });
        sock.send(Buffer.from(enc.buf), 5362, '127.0.0.1', () => {});
      };
      attempt();
      sock.on('message', (m) => {
        const msg = wire.decode_message(m);
        if (!msg) return;
        if (msg.cls === 0x0110 && msg.getAttribute(0x0009).code === 401) {
          nonce = msg.getAttribute(0x0015);
          attempt();
        } else if (msg.cls === 0x0100) {
          const relay = msg.getAttribute(0x0016);
          try {
            assert.ok(relay, 'no XOR-RELAYED-ADDRESS');
            assert.ok(relay.port > 0);
            try { sock.close(); } catch (e) {}
              server.stop(() => done());
          } catch (e) {
            try { sock.close(); } catch (err) {}
              server.stop(() => done(e));
          }
        }
      });
    });
  }, 300);
});