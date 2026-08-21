// Regression test — Bug 6: a rejected allocation must not corrupt the
// stats counters. A rejected allocation (IPv6-on-IPv4-only, 440 — same
// setup as Bug 4) leaves activeAllocations/totalAllocations exactly 0; a
// subsequent real successful allocation correctly shows 1 — proving the
// counters still work at all, not just "stuck at zero".
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createServer, connect } from '../index.js';

test('Bug 6: rejected allocation leaves stats at 0; real one counts 1', (t, done) => {
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', () => {});
  server.listen([{ port: 5365, transport: 'udp' }]);

  setTimeout(() => {
    // 1. Rejected allocation (IPv6 on an IPv4-only server → 440).
    const sock1 = connect('turn:127.0.0.1:5365?transport=udp', {
      username: 'alice', password: 'password123', autoRefresh: false,
    }, (err) => {
      if (err) { done(new Error('connect: ' + err.message)); return; }
      sock1.allocate({ requestedAddressFamily: 0x02 }, (aErr) => {
        try {
          assert.ok(aErr && aErr.code === 440, 'setup: expected 440');
          const afterReject = server.getStats();
          assert.equal(afterReject.activeAllocations, 0, 'activeAllocations after reject');
          assert.equal(afterReject.totalAllocations, 0, 'totalAllocations after reject');
        } catch (e) {
          done(e);
          return;
        }

        // 2. Real successful allocation → counters move to 1.
        const sock2 = connect('turn:127.0.0.1:5365?transport=udp', {
          username: 'alice', password: 'password123', autoRefresh: false,
        }, (err2) => {
          if (err2) { done(new Error('connect2: ' + err2.message)); return; }
          sock2.allocate({ lifetime: 60 }, (aErr2) => {
            try {
              assert.ok(!aErr2, 'second allocate should succeed: ' + (aErr2 && aErr2.message));
              const afterOk = server.getStats();
              assert.equal(afterOk.activeAllocations, 1, 'activeAllocations after real alloc');
              assert.equal(afterOk.totalAllocations, 1, 'totalAllocations after real alloc');
              try { sock1.close(); } catch (e) {}
              try { sock2.close(); } catch (e) {}
              server.stop(() => done());
            } catch (e) {
              try { sock1.close(); } catch (err) {}
              try { sock2.close(); } catch (err) {}
              server.stop(() => done(e));
            }
          });
        });
      });
    });
  }, 300);
});