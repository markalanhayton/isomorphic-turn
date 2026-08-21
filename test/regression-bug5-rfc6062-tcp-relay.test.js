// Regression test — Bug 5: RFC 6062 TCP relay. Real TCP allocation, real
// CONNECT to a genuine TCP peer server that echoes data back,
// CONNECTION_BIND, and real bidirectional data flow confirmed via the
// peer's echo. Also asserts no spurious `connect:error` fires after a
// successful CONNECT (one of the originally reported symptoms).
//
// NOTE (from the suite author): RFC 6062 §4 describes CONNECTION_BIND
// happening on a SEPARATE new client-to-server TCP connection from the one
// that sent CONNECT. That cross-connection pattern is NOT supported (the
// session registry is per-connection); this test uses the same-connection
// pattern, which is what is actually implemented.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';

import { createServer, connect } from '../index.js';

test('Bug 5: RFC 6062 TCP relay — bidirectional data over CONNECT/CONNECTION_BIND', (t, done) => {
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', () => {});
  server.listen([{ port: 5364, transport: 'tcp' }]);

  // A genuine TCP peer that echoes everything it receives.
  const peer = net.createServer((conn) => {
    conn.on('data', (d) => conn.write(d));
  });
  peer.listen(0, '127.0.0.1', () => {
    const peerPort = peer.address().port;

    setTimeout(() => {
      const sock = connect('turn:127.0.0.1:5364?transport=tcp', {
        username: 'alice', password: 'password123', autoRefresh: false,
      }, (err) => {
        if (err) { done(new Error('connect: ' + err.message)); return; }

        sock.allocate({ transport: 6 }, (aErr) => {
          if (aErr) { done(new Error('allocate: ' + aErr.message)); return; }

          sock.createPermission([{ ip: '127.0.0.1', port: peerPort }], (pErr) => {
            if (pErr) { done(new Error('permission: ' + pErr.message)); return; }

            let spuriousError = null;
            sock.on('connect:error', (msg, e) => { spuriousError = e; });

            sock.connectPeer({ ip: '127.0.0.1', port: peerPort });
            sock.on('connect:success', () => {
              sock.connectionBind(1, (bErr) => {
                if (bErr) { done(new Error('connectionBind: ' + bErr.message)); return; }

                sock.send({ ip: '127.0.0.1', port: peerPort }, Buffer.from('via-tcp-relay'));
                sock.on('data', (fromPeer, data) => {
                  try {
                    // data may arrive as a Uint8Array — decode via Buffer
                    assert.equal(Buffer.from(data).toString(), 'via-tcp-relay', 'echo mismatch');
                    assert.ok(!spuriousError, 'spurious connect:error after success: ' + (spuriousError && spuriousError.message));
                    try { sock.close(); } catch (e) {}
                    server.stop(() => { peer.close(() => done()); });
                  } catch (e) {
                    try { sock.close(); } catch (err) {}
                    server.stop(() => { peer.close(() => done(e)); });
                  }
                });
              });
            });
            sock.on('connect:error', (msg, e) => {
              done(new Error('CONNECT failed: ' + e.code + ' ' + e.reason));
            });
          });
        });
      });
    }, 300);
  });
});