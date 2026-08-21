// Regression test — Bug 1: `turns:` URIs must dial TLS, not plaintext TCP.
// A genuine TLS-only listener is used: a client that dialed plaintext would
// never complete a valid STUN exchange against it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import { createServer, connect } from '../index.js';

const here = dirname(fileURLToPath(import.meta.url));
const cert = readFileSync(join(here, 'fixtures', 'test-cert.pem'));
const key = readFileSync(join(here, 'fixtures', 'test-key.pem'));

test('turns:...?transport=tcp completes a real STUN exchange over TLS', (t, done) => {
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
    tls: { cert, key },
  });
  server.on('error', (e) => done(new Error('server error: ' + e.message)));
  server.listen([{ port: 5359, transport: 'tls' }]);

  setTimeout(() => {
    const sock = connect('turns:127.0.0.1:5359?transport=tcp', {
      username: 'alice',
      password: 'password123',
      rejectUnauthorized: false,
      autoRefresh: false,
    }, (err) => {
      if (err) { done(new Error('connect error: ' + err.message)); return; }
      sock.binding([], (bErr, msg) => {
        if (bErr) { done(new Error('binding error: ' + bErr.message)); return; }
        const mapped = msg.getAttribute(0x0020);
        try {
          assert.ok(mapped, 'XOR-MAPPED-ADDRESS missing from TLS binding response');
          assert.equal(mapped.ip, '127.0.0.1');
          try { sock.close(); } catch (e) {}
              server.stop(() => done());
        } catch (e) {
          try { sock.close(); } catch (err) {}
              server.stop(() => done(e));
        }
      });
    });
  }, 300);
});