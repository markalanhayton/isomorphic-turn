// Browser-build verification, run in Node as a harness (Node's WebSocket
// and WebCrypto are the same standard APIs a browser exposes; the artifact
// itself is browser-only by design — see dist/isomorphic-turn.browser.mjs).
//
// Part 1: RFC 5769 / RFC 8489 test vectors against the browser bundle's
//         wire codec — proves the pure-JS crypto shim (MD5, SHA-1,
//         SHA-256, HMAC, CRC-32 fingerprint) is correct.
// Part 2: live end-to-end TURN client over WebSocket against the real
//         server: allocate → permission → channel → bidirectional relay.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { WebSocketServer } from 'ws';

import { createServer } from '../index.js';
import { connect as browserConnect, wire as browserWire } from '../dist/isomorphic-turn.browser.mjs';

const hex = (h) => Buffer.from(h.replace(/[\s"]/g, ''), 'hex');

/* ============================ Part 1: vectors ============================ */

test('browser wire: RFC 5769 2.1 sample request (SHA-1 + fingerprint)', () => {
  const req = hex(`
    00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
    80 22 00 10 53 54 55 4e 20 74 65 73 74 20 63 6c 69 65 6e 74
    00 24 00 04 6e 00 01 ff
    80 29 00 08 93 2f f9 b1 51 26 3b 36
    00 06 00 09 65 76 74 6a 3a 68 36 76 59 20 20 20
    00 08 00 14 9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49 c1 b5 71 a2
    80 28 00 04 e5 7a 3b cf`);
  const d = browserWire.decode_message(req);
  assert.ok(d, 'decode');
  assert.equal(d.getAttribute(0x8022), 'STUN test client');
  assert.equal(d.getAttribute(0x0006), 'evtj:h6vY');
  assert.ok(browserWire.validate_integrity(req, d.integrity_offset, browserWire.compute_short_term_key('VOkJxbRl1RmTxUk/WvJxBt')));
  assert.equal(d.getAttribute(0x8028), 0xe57a3bcf);
});

test('browser wire: RFC 5769 2.4 long-term auth (MD5 key + SHA-1)', () => {
  const reqltc = hex(`
    00 01 00 60 21 12 a4 42 78 ad 34 33 c6 ad 72 c0 29 da 41 2e
    00 06 00 12 e3 83 9e e3 83 88 e3 83 aa e3 83 83 e3 82 af e3 82 b9 00 00
    00 15 00 1c 66 2f 2f 34 39 39 6b 39 35 34 64 36 4f 4c 33 34 6f 4c 39 46 53 54 76 79 36 34 73 41
    00 14 00 0b 65 78 61 6d 70 6c 65 2e 6f 72 67 00
    00 08 00 14 f6 70 24 65 6d d6 4a 3e 02 b8 e0 71 2e 85 c9 a2 8c a8 96 66`);
  const d = browserWire.decode_message(reqltc);
  assert.ok(d, 'decode');
  assert.equal(d.getAttribute(0x0006), '\u30DE\u30C8\u30EA\u30C3\u30AF\u30B9');
  assert.equal(d.getAttribute(0x0014), 'example.org');
  const key = browserWire.compute_long_term_key('\u30DE\u30C8\u30EA\u30C3\u30AF\u30B9', 'example.org', 'The\u00ADM\u00AAtr\u2168');
  assert.equal(Buffer.from(key).toString('hex'), 'e8ca7ad59d5eb0518e312911d2dab2a9');
  assert.ok(browserWire.validate_integrity(reqltc, d.integrity_offset, key));
});

test('browser wire: RFC 8489 B.1 SHA-256 + USERHASH (erratum-corrected)', () => {
  const vec = hex(`
    00 01 00 90 21 12 a4 42 78 ad 34 33 c6 ad 72 c0 29 da 41 2e
    00 1e 00 20 4a 3c f3 8f ef 69 92 bd a9 52 c6 78 04 17 da 0f
                  24 81 94 15 56 9e 60 b2 05 c4 6e 41 40 7f 17 04
    00 15 00 29 6f 62 4d 61 74 4a 6f 73 32 41 41 41 43 66 2f 2f
                  34 39 39 6b 39 35 34 64 36 4f 4c 33 34 6f 4c 39
                  46 53 54 76 79 36 34 73 41 00 00 00
    00 14 00 0b 65 78 61 6d 70 6c 65 2e 6f 72 67 00
    00 1d 00 04 00 02 00 00
    00 1c 00 20 b5 c7 bf 00 5b 6c 52 a2 1c 51 c5 e8 92 f8 19 24
                  13 62 96 cb 92 7c 43 14 93 09 27 8c c6 51 8e 65`);
  const d = browserWire.decode_message(vec);
  assert.ok(d, 'decode');
  const uh = browserWire.compute_userhash('\u30DE\u30C8\u30EA\u30C3\u30AF\u30B9', 'example.org');
  assert.equal(Buffer.from(uh).toString('hex'), '4a3cf38fef6992bda952c6780417da0f24819415569e60b205c46e41407f1704');
  const key = browserWire.compute_long_term_key_sha256('\u30DE\u30C8\u30EA\u30C3\u30AF\u30B9', 'example.org', 'The\u00ADM\u00AAtr\u2168');
  assert.ok(browserWire.validate_integrity_sha256(vec, d.integrity_sha256_offset, key));
});

test('browser wire: encode round-trip matches the RFC 8489 B.1 bytes', () => {
  const expected = hex(`
    00 01 00 90 21 12 a4 42 78 ad 34 33 c6 ad 72 c0 29 da 41 2e
    00 1e 00 20 4a 3c f3 8f ef 69 92 bd a9 52 c6 78 04 17 da 0f
                  24 81 94 15 56 9e 60 b2 05 c4 6e 41 40 7f 17 04
    00 15 00 29 6f 62 4d 61 74 4a 6f 73 32 41 41 41 43 66 2f 2f
                  34 39 39 6b 39 35 34 64 36 4f 4c 33 34 6f 4c 39
                  46 53 54 76 79 36 34 73 41 00 00 00
    00 14 00 0b 65 78 61 6d 70 6c 65 2e 6f 72 67 00
    00 1d 00 04 00 02 00 00
    00 1c 00 20 b5 c7 bf 00 5b 6c 52 a2 1c 51 c5 e8 92 f8 19 24
                  13 62 96 cb 92 7c 43 14 93 09 27 8c c6 51 8e 65`);
  const key = browserWire.compute_long_term_key_sha256('\u30DE\u30C8\u30EA\u30C3\u30AF\u30B9', 'example.org', 'The\u00ADM\u00AAtr\u2168');
  const enc = browserWire.encode_message({
    method: 0x001, cls: 0x000,
    transactionId: hex('78 ad 34 33 c6 ad 72 c0 29 da 41 2e'),
    integrity: 'sha256', key,
    fingerprint: false,
    attributes: [
      { type: 0x001E, value: browserWire.compute_userhash('\u30DE\u30C8\u30EA\u30C3\u30AF\u30B9', 'example.org') },
      { type: 0x0015, value: 'obMatJos2AAACf//499k954d6OL34oL9FSTvy64sA' },
      { type: 0x0014, value: 'example.org' },
      { type: 0x001D, value: { algorithm: 0x0002, params: new Uint8Array(0) } },
    ],
  });
  assert.equal(Buffer.from(enc.buf).toString('hex'), expected.toString('hex'));
});

/* ============================ Part 2: live client ============================ */

test('browser client: full TURN relay over WebSocket', (t, done) => {
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', () => {});
  server.listen([{ port: 8444, transport: 'ws', WebSocketServer }]);

  setTimeout(() => {
    const sock = browserConnect('ws://127.0.0.1:8444', {
      username: 'alice', password: 'password123', autoRefresh: false,
    }, (err) => {
      if (err) { done(new Error('connect: ' + err.message)); return; }

      sock.allocate({ lifetime: 60 }, (aErr, aMsg) => {
        if (aErr) { done(new Error('allocate: ' + aErr.message)); return; }
        const relay = aMsg.getAttribute(0x0016);
        assert.ok(relay && relay.port > 0, 'relay address missing');

        const peer = dgram.createSocket('udp4');
        peer.on('error', () => {});
        peer.bind(0, '127.0.0.1', () => {
          const peerPort = peer.address().port;

          sock.createPermission([{ ip: '127.0.0.1', port: peerPort }], (pErr) => {
            if (pErr) { done(new Error('permission: ' + pErr.message)); return; }

            sock.channelBind(0x4001, { ip: '127.0.0.1', port: peerPort }, (cErr) => {
              if (cErr) { done(new Error('channelBind: ' + cErr.message)); return; }

              let got = false;
              sock.on('data', (fromPeer, data) => {
                got = true;
                try {
                  assert.equal(Buffer.from(data).toString(), 'PEER-TO-CLIENT');
                  assert.equal(fromPeer.port, peerPort);
                  try { sock.close(); } catch (e) {}
                  try { peer.close(); } catch (e) {}
                  server.stop(() => done());
                } catch (e) {
                  try { sock.close(); } catch (x) {}
                  try { peer.close(); } catch (x) {}
                  server.stop(() => done(e));
                }
              });

              sock.sendChannel(0x4001, Buffer.from('CLIENT-TO-PEER'));
              peer.on('message', (m) => {
                assert.equal(m.toString(), 'CLIENT-TO-PEER');
                setTimeout(() => peer.send(Buffer.from('PEER-TO-CLIENT'), relay.port, relay.ip, () => {
                  setTimeout(() => {
                    if (!got) {
                      try { sock.close(); } catch (e) {}
                      try { peer.close(); } catch (e) {}
                      server.stop(() => done(new Error('client never received peer data')));
                    }
                  }, 2000);
                }), 200);
              });
            });
          });
        });
      });
    });
  }, 300);
});

test('browser client: non-ws URIs fail loudly (browser-only build)', () => {
  assert.throws(() => browserConnect('turn:127.0.0.1:3478?transport=udp', {}, () => {}), /browser build supports only ws\/wss/);
});