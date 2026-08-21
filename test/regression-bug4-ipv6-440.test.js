// Regression test — Bug 4: a REQUESTED-ADDRESS-FAMILY=IPv6 allocation
// against an IPv4-only relay config must return 440 (Address Family not
// Supported, RFC 6156 §4.1.1) — not the generic 508 (Insufficient
// Capacity).
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createServer, connect } from '../index.js';

test('Bug 4: IPv6 relay request on IPv4-only server → 440', (t, done) => {
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', () => {});
  server.listen([{ port: 5363, transport: 'udp' }]);

  setTimeout(() => {
    const sock = connect('turn:127.0.0.1:5363?transport=udp', {
      username: 'alice', password: 'password123', autoRefresh: false,
    }, (err) => {
      if (err) { done(new Error('connect: ' + err.message)); return; }

      sock.allocate({ requestedAddressFamily: 0x02 }, (aErr) => {
        try {
          assert.ok(aErr, 'IPv6 allocation must fail');
          assert.equal(aErr.code, 440, 'expected 440, got ' + aErr.code + ' (' + aErr.message + ')');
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