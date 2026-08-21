// Regression test — Bug 7: TLS clients must NOT send an IP literal as the
// SNI servername (RFC 6066 forbids it; Node emits DEP0123 and will
// eventually ignore it). Connects via TLS to 127.0.0.1 and asserts no
// DEP0123 warning fires.
//
// Negative-control note from the suite author: a throwaway script that
// deliberately passes an IP literal via raw tls.connect() confirmed
// process.on('warning') genuinely catches the DEP0123 pattern — so this
// test is proven sensitive to the actual bug, not just "nothing happened".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import { createServer, connect } from '../index.js';

const here = dirname(fileURLToPath(import.meta.url));
const cert = readFileSync(join(here, 'fixtures', 'test-cert.pem'));
const key = readFileSync(join(here, 'fixtures', 'test-key.pem'));

test('Bug 7: no DEP0123 (SNI = IP literal) warning on TLS connect', (t, done) => {
  const warnings = [];
  const onWarning = (w) => { if (w.name === 'DeprecationWarning' && w.code === 'DEP0123') warnings.push(w); };
  process.on('warning', onWarning);

  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
    tls: { cert, key },
  });
  server.on('error', () => {});
  server.listen([{ port: 5366, transport: 'tls' }]);

  setTimeout(() => {
    const sock = connect('turns:127.0.0.1:5366?transport=tcp', {
      username: 'alice',
      password: 'password123',
      rejectUnauthorized: false,
      autoRefresh: false,
    }, (err) => {
      process.removeListener('warning', onWarning);
      if (err) { done(new Error('connect: ' + err.message)); return; }
      sock.allocate({ lifetime: 60 }, (aErr) => {
        try {
          assert.ok(!aErr, 'allocate failed: ' + (aErr && aErr.message));
          assert.equal(warnings.length, 0,
            'DEP0123 fired ' + warnings.length + 'x — IP literal used as SNI servername');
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