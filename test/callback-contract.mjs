import { createServer, connect } from 'file:///D:/Projects/isomorphic-turn/index.js';

let failures = 0;
const ok = (name, cond, extra) => { console.log((cond ? 'PASS' : 'FAIL'), name, extra || ''); if (!cond) failures++; };

const server = createServer({
  auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
  relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
  allowLoopback: true,
});
server.on('error', (e) => console.error('SERVER ERROR', e));
server.listen([{ port: 3478, transport: 'udp' }]);

setTimeout(() => {
  const c = connect('turn:127.0.0.1:3478', { username: 'alice', password: 'password123', autoRefresh: false }, (err, sock) => {
    if (err) { console.error('CONNECT ERR', err.message); process.exit(1); }

    // 1. Success path: cb fires on the response, NOT on send
    const t0 = Date.now();
    sock.allocate({ lifetime: 60 }, (aErr, aMsg) => {
      ok('allocate cb fired after response', !aErr && !!aMsg && Date.now() - t0 > 0, 'elapsed ' + (Date.now() - t0) + 'ms');
      const relay = aMsg.getAttribute(0x0016);
      ok('allocate cb carries response msg', relay && relay.port > 0);

      // 2. Failure path: cb receives real error with code
      sock.createPermission([{ ip: '192.0.2.55', port: 5000 }], (pErr) => {
        ok('permission cb success', !pErr);

        sock.channelBind(0x4001, { ip: '192.0.2.55', port: 5000 }, (chErr) => {
          ok('channelBind cb success', !chErr);

          // 3. Error path: DONT-FRAGMENT → 420 (server rejects)
          sock.refresh(0, (rErr) => {
            ok('refresh(0) dealloc cb success', !rErr);

            // refresh after dealloc → 437 Allocation Mismatch → cb(err.code=437)
            sock.refresh(60, (rErr2) => {
              ok('refresh-after-dealloc cb error', rErr2 && rErr2.code === 437, rErr2 && rErr2.message);

              // 4. Timeout path: TCP to a dead port → cb(timeout) (Ti=39.5s is too long;
              // use UDP retransmission against a silent server via short rto)
              const c2 = connect('turn:127.0.0.1:39999', { username: 'alice', password: 'password123', autoRefresh: false, rto: 100 }, (e2, sock2) => {
                if (e2) { console.error('UNEXPECTED connect err', e2.message); process.exit(1); }
                const t1 = Date.now();
                sock2.allocate({ lifetime: 60 }, (aErr2) => {
                  ok('allocate cb fires with timeout error', !!aErr2 && /timed out/.test(aErr2.message), aErr2 && aErr2.message + ' after ' + (Date.now() - t1) + 'ms');
                  console.log(failures === 0 ? 'ALL CALLBACK TESTS PASSED' : failures + ' FAILURES');
                  process.exit(failures === 0 ? 0 : 1);
                });
              });
              c2.on('error', (e) => { /* transport errors surfaced; not fatal here */ });
            });
          });
        });
      });
    });
  });
  setTimeout(() => { console.log('GLOBAL TIMEOUT'); process.exit(2); }, 20000);
}, 300);