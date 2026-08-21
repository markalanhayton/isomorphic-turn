import dgram from 'node:dgram';
import crypto from 'node:crypto';
import { createServer, connect } from 'file:///D:/Projects/isomorphic-turn/index.js';
import * as wire from 'file:///D:/Projects/isomorphic-turn/src/wire.js';

let failures = 0;
let running = 0;
const ok = (n, c, x) => { console.log((c ? 'PASS' : 'FAIL'), n, x || ''); if (!c) failures++; };
const done = () => { if (--running === 0) { console.log(failures === 0 ? 'ALL DEEP-AUTH TESTS PASSED' : failures + ' FAILURES'); process.exit(failures === 0 ? 0 : 1); } };

/* ============ 1. Short-term auth (ICE-style) ============ */
{
  const server = createServer({
    auth: { mechanism: 'short-term', realm: 'example.com', credentials: { 'ufrag1:ufrag2': 'ice-pwd' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', (e) => console.error('SRV-1 ERROR', e));
  server.listen([{ port: 3500, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    const c = connect('turn:127.0.0.1:3500?transport=udp', { username: 'ufrag1:ufrag2', password: 'ice-pwd', authMech: 'short-term', autoRefresh: false }, (err, sock) => {
      if (err) { ok('short-term connect', false, err.message); done(); return; }
      sock.binding([], (bErr, bMsg) => {
        ok('short-term binding success', !bErr && bMsg.getAttribute(0x0020) !== null, bErr && bErr.message);
        sock.allocate({ lifetime: 60 }, (aErr) => {
          ok('short-term allocate success', !aErr, aErr && aErr.message);
          // wrong password must fail
          const c2 = connect('turn:127.0.0.1:3500?transport=udp', { username: 'ufrag1:ufrag2', password: 'wrong-pwd', authMech: 'short-term', autoRefresh: false }, (e2, sock2) => {
            if (e2) { ok('short-term wrong-pwd connect', false, e2.message); done(); return; }
            sock2.allocate({ lifetime: 60 }, (aErr2) => {
              ok('short-term wrong password → 401', aErr2 && aErr2.code === 401, aErr2 && aErr2.message);
              done();
            });
          });
        });
      });
    });
  }, 300);
}

/* ============ 2. REST secret credentials: valid + expired ============ */
{
  const secret = 'test-secret';
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'test.local', secret },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', (e) => console.error('SRV-2 ERROR', e));
  server.listen([{ port: 3501, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    const mkUser = (ttl) => {
      const exp = Math.floor(Date.now() / 1000) + ttl;
      const u = exp + ':t';
      return { u, p: crypto.createHmac('sha1', secret).update(u).digest('base64') };
    };
    const valid = mkUser(3600);
    const c = connect('turn:127.0.0.1:3501?transport=udp', { username: valid.u, password: valid.p, autoRefresh: false }, (err, sock) => {
      if (err) { ok('REST valid connect', false, err.message); done(); return; }
      sock.allocate({ lifetime: 60 }, (aErr) => {
        ok('REST valid credentials → allocate success', !aErr, aErr && aErr.code);
        const expired = mkUser(-3600);
        const c2 = connect('turn:127.0.0.1:3501?transport=udp', { username: expired.u, password: expired.p, autoRefresh: false }, (e2, sock2) => {
          if (e2) { ok('REST expired connect', false, e2.message); done(); return; }
          sock2.allocate({ lifetime: 60 }, (aErr2) => {
            ok('REST expired timestamp → 401', aErr2 && aErr2.code === 401, aErr2 && aErr2.message);
            done();
          });
        });
      });
    });
  }, 300);
}

/* ============ 3. OAuth / third-party auth (RFC 7635) ============ */
{
  const server = createServer({
    auth: { mechanism: 'oauth', realm: 'example.com' },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', (e) => console.error('SRV-3 ERROR', e));
  server.on('authenticate_oauth', (token, realm, cb) => {
    if (token === 'valid-token') cb(null, wire.compute_short_term_key('oauth-key'));
    else cb(new Error('bad token'));
  });
  server.listen([{ port: 3502, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    // Raw client: Allocate with ACCESS-TOKEN + integrity (short-term key style)
    function oauthAllocate(token, cb) {
      const s = dgram.createSocket('udp4');
      s.bind(0, '127.0.0.1', () => {
        const key = wire.compute_short_term_key('oauth-key');
        const enc = wire.encode_message({
          method: 0x003, cls: 0x000,
          key, integrity: 'sha1', fingerprint: true,
          attributes: [{ type: 0x001B, value: token }, { type: 0x0019, value: 17 }],
        });
        s.send(Buffer.from(enc.buf), 3502, '127.0.0.1', () => {
          const t = setTimeout(() => { s.close(); cb(new Error('timeout')); }, 3000);
          s.on('message', (m) => {
            clearTimeout(t);
            const msg = wire.decode_message(m);
            if (!msg || msg.cls !== 0x0110) { s.close(); cb(null, msg); return; }
            const e = msg.getAttribute(0x0009);
            const err = new Error(e.reason); err.code = e.code; err.msg = msg;
            s.close(); cb(err);
          });
        });
      });
    }
    oauthAllocate('valid-token', (err) => {
      ok('oauth valid token → allocate success', !err, err && err.message);
      oauthAllocate('bad-token', (err2) => {
        ok('oauth bad token → 401', err2 && err2.code === 401, err2 && err2.message);
        done();
      });
    });
  }, 300);
}

/* ============ 4. USERHASH-only auth (RFC 8489 §14.4 / §9.2.4) ============ */
{
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', (e) => console.error('SRV-4 ERROR', e));
  server.listen([{ port: 3503, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    // Raw client: allocate using USERHASH instead of USERNAME.
    function userhashAllocate(cb) {
      const s = dgram.createSocket('udp4');
      s.bind(0, '127.0.0.1', () => {
        const key = wire.compute_long_term_key('alice', 'example.com', 'password123');
        const uh = wire.compute_userhash('alice', 'example.com');
        const enc = wire.encode_message({
          method: 0x003, cls: 0x000,
          key, integrity: 'sha1', fingerprint: true,
          attributes: [
            { type: 0x001E, value: uh },
            { type: 0x0015, value: 'nonce-x' },
            { type: 0x0014, value: 'example.com' },
            { type: 0x0019, value: 17 },
          ],
        });
        let retried = false;
        const t = setTimeout(() => { s.close(); cb(new Error('timeout (no response)')); }, 3000);
        s.send(Buffer.from(enc.buf), 3503, '127.0.0.1', () => {});
        s.on('message', (m) => {
          const msg = wire.decode_message(m);
          if (!msg) return;
          if (msg.cls === 0x0110) {
            const e = msg.getAttribute(0x0009);
            if ((e.code === 401 || e.code === 438) && !retried) {
              // first challenge (401) or stale nonce (438) — retry with the
              // offered realm+nonce and USERHASH
              retried = true;
              const nonce = msg.getAttribute(0x0015);
              const enc2 = wire.encode_message({
                method: 0x003, cls: 0x000,
                key, integrity: 'sha1', fingerprint: true,
                attributes: [
                  { type: 0x001E, value: uh },
                  { type: 0x0015, value: nonce },
                  { type: 0x0014, value: 'example.com' },
                  { type: 0x0019, value: 17 },
                ],
              });
              s.send(Buffer.from(enc2.buf), 3503, '127.0.0.1', () => {});
              return;
            }
            clearTimeout(t);
            const err = new Error(e.reason); err.code = e.code; err.msg = msg;
            s.close(); cb(err);
            return;
          }
          if (msg.cls === 0x0100) {
            clearTimeout(t);
            const relay = msg.getAttribute(0x0016);
            s.close(); cb(null, relay);
          }
        });
      });
    }
    userhashAllocate((err, relay) => {
      ok('USERHASH-only auth → allocate success', !err && relay && relay.port > 0, err && (err.code + ' ' + err.message));
      done();
    });
  }, 300);
}

/* ============ 5. Wrong credentials → authFailures counter ============ */
{
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', (e) => console.error('SRV-5 ERROR', e));
  server.listen([{ port: 3504, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    const c = connect('turn:127.0.0.1:3504?transport=udp', { username: 'alice', password: 'WRONG', autoRefresh: false }, (err, sock) => {
      if (err) { ok('wrong-creds connect', false, err.message); done(); return; }
      sock.allocate({ lifetime: 60 }, (aErr) => {
        ok('wrong password → 401', aErr && aErr.code === 401);
        ok('authFailures counter incremented', server.getStats().authFailures >= 1, 'authFailures=' + server.getStats().authFailures);
        // unknown user
        const c2 = connect('turn:127.0.0.1:3504?transport=udp', { username: 'nobody', password: 'x', autoRefresh: false }, (e2, sock2) => {
          if (e2) { ok('unknown-user connect', false, e2.message); done(); return; }
          sock2.allocate({ lifetime: 60 }, (aErr2) => {
            ok('unknown user → 401', aErr2 && aErr2.code === 401);
            ok('authFailures counter incremented (unknown user)', server.getStats().authFailures >= 2, 'authFailures=' + server.getStats().authFailures);
            done();
          });
        });
      });
    });
  }, 300);
}

/* ============ 6. 438 Stale Nonce → client auto-retry ============ */
{
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', (e) => console.error('SRV-6 ERROR', e));
  server.listen([{ port: 3505, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    // First client: allocate → learns nonce N (bound to ITS source address)
    const c1 = connect('turn:127.0.0.1:3505?transport=udp', { username: 'alice', password: 'password123', autoRefresh: false }, (e1, sock1) => {
      if (e1) { ok('438 setup connect', false, e1.message); done(); return; }
      sock1.allocate({ lifetime: 60 }, (aErr1) => {
        if (aErr1) { ok('438 setup allocate', false, aErr1.message); done(); return; }
        const nonce1 = sock1.getSession().context.nonce;
        ok('nonce issued to client 1', !!nonce1, nonce1);
        // Second client from a DIFFERENT source port, forced to reuse nonce1:
        // the server's structured nonce is bound to the source address → 438.
        const c2 = connect('turn:127.0.0.1:3505?transport=udp', { username: 'alice', password: 'password123', autoRefresh: false }, (e2, sock2) => {
          if (e2) { ok('438 client connect', false, e2.message); done(); return; }
          // Force the stale nonce into client 2, then allocate → server: 438 → client auto-retries with fresh nonce.
          sock2.getSession().set_context({ nonce: nonce1 });
          sock2.allocate({ lifetime: 60 }, (aErr, aMsg) => {
            ok('stale nonce → 438 auto-retry succeeds', !aErr && aMsg && aMsg.getAttribute(0x0016) !== null,
              aErr && (aErr.code + ' ' + aErr.message));
            const nonce2 = sock2.getSession().context.nonce;
            ok('client received fresh nonce', nonce2 !== nonce1, nonce1 + ' → ' + nonce2);
            done();
          });
        });
      });
    });
  }, 300);
}