// Regression tests — Bug 2 (client-side relay state: inbound ChannelData
// was silently dropped because the client never registered its channel
// bindings or allocation record) + the Issue 3 follow-up (a blocked peer
// must surface as a real 403, not fake success).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';

import { createServer, connect } from '../index.js';

function startServer(port, options = {}) {
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    ...options,
  });
  server.on('error', () => {});
  server.listen([{ port, transport: 'udp' }]);
  return server;
}

test('Bug 2: peer-to-client data reaches the client over a channel binding', (t, done) => {
  const server = startServer(5360, { allowLoopback: true });

  setTimeout(() => {
    const sock = connect('turn:127.0.0.1:5360?transport=udp', {
      username: 'alice', password: 'password123', autoRefresh: false,
    }, (err) => {
      if (err) { done(new Error('connect: ' + err.message)); return; }

      sock.allocate({ lifetime: 60 }, (aErr, aMsg) => {
        if (aErr) { done(new Error('allocate: ' + aErr.message)); return; }
        const relay = aMsg.getAttribute(0x0016);

        const peer = dgram.createSocket('udp4');
        peer.on('error', () => {});   // close() on a closed socket emits an error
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
                  try { sock.close(); } catch (err) {}
                  try { peer.close(); } catch (err) {}
                  server.stop(() => done(e));
                }
              });

              // client → peer (ChannelData)
              sock.sendChannel(0x4001, Buffer.from('CLIENT-TO-PEER'));
              peer.on('message', () => {
                // peer → client (server relays as ChannelData back to the client)
                setTimeout(() => peer.send(Buffer.from('PEER-TO-CLIENT'), relay.port, relay.ip, () => {
                  setTimeout(() => {
                    if (!got) {
                      try { sock.close(); } catch (e) {}
                      try { peer.close(); } catch (e) {}
                      server.stop(() => done(new Error('client never received peer data (relay state bug)')));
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

test('Issue 3 follow-up: blocked peer surfaces a real 403, not fake success', (t, done) => {
  // allowLoopback deliberately NOT set — production default.
  const server = startServer(5361);

  setTimeout(() => {
    const sock = connect('turn:127.0.0.1:5361?transport=udp', {
      username: 'alice', password: 'password123', autoRefresh: false,
    }, (err) => {
      if (err) { done(new Error('connect: ' + err.message)); return; }

      sock.allocate({ lifetime: 60 }, (aErr) => {
        if (aErr) { done(new Error('allocate: ' + aErr.message)); return; }

        sock.createPermission([{ ip: '127.0.0.1', port: 12345 }], (pErr) => {
          try {
            assert.ok(pErr, 'blocked peer must not report success');
            assert.equal(pErr.code, 403, 'expected 403 Forbidden, got ' + pErr.code);
            try { sock.close(); } catch (e) {}
            server.stop(() => done());
          } catch (e) {
            try { sock.close(); } catch (err) {}
            server.stop(() => done(e));
          }
        });
      });
    });
  }, 300);
});