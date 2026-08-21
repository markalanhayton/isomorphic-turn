import dgram from 'node:dgram';
import net from 'node:net';
import crypto from 'node:crypto';
import { createServer, connect } from 'file:///D:/Projects/isomorphic-turn/index.js';
import * as wire from 'file:///D:/Projects/isomorphic-turn/src/wire.js';

let failures = 0;
let running = 0;
const ok = (n, c, x) => { console.log((c ? 'PASS' : 'FAIL'), n, x || ''); if (!c) failures++; };
const done = () => { if (--running === 0) { console.log(failures === 0 ? 'ALL DEEP-SERVER TESTS PASSED' : failures + ' FAILURES'); process.exit(failures === 0 ? 0 : 1); } };

/* ============ 1. userQuota → 486 Allocation Quota Reached ============ */
{
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
    userQuota: 1,
  });
  server.on('error', (e) => console.error('SRV-1 ERROR', e));
  server.listen([{ port: 3510, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    const c = connect('turn:127.0.0.1:3510?transport=udp', { username: 'alice', password: 'password123', autoRefresh: false }, (err, sock) => {
      if (err) { ok('quota connect', false, err.message); done(); return; }
      sock.allocate({ lifetime: 60 }, (aErr) => {
        ok('first allocation ok', !aErr, aErr && aErr.message);
        // second allocation from a DIFFERENT 5-tuple (new socket) → userQuota exceeded
        const c2 = connect('turn:127.0.0.1:3510?transport=udp', { username: 'alice', password: 'password123', autoRefresh: false }, (e2, sock2) => {
          if (e2) { ok('quota connect2', false, e2.message); done(); return; }
          sock2.allocate({ lifetime: 60 }, (aErr2) => {
            ok('second allocation → 486', aErr2 && aErr2.code === 486, aErr2 && aErr2.message);
            done();
          });
        });
      });
    });
  }, 300);
}

/* ============ 2. Allocation expiry → 437 on stale refresh ============ */
{
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
    defaultAllocateLifetime: 1,   // 1 second — allocation expires almost immediately
  });
  server.on('error', (e) => console.error('SRV-2 ERROR', e));
  server.listen([{ port: 3511, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    const c = connect('turn:127.0.0.1:3511?transport=udp', { username: 'alice', password: 'password123', autoRefresh: false }, (err, sock) => {
      if (err) { ok('expiry connect', false, err.message); done(); return; }
      sock.allocate({ lifetime: 1 }, (aErr) => {
        ok('short-lifetime allocate ok', !aErr, aErr && aErr.message);
        setTimeout(() => {
          sock.refresh(60, (rErr) => {
            ok('refresh after expiry → 437', rErr && rErr.code === 437, rErr && rErr.message);
            done();
          });
        }, 2500); // allocation default lifetime is 1s — wait past expiry
      });
    });
  }, 300);
}

/* ============ 3. Garbage input — server must stay healthy ============ */
{
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', (e) => console.error('SRV-3 ERROR', e));
  server.listen([{ port: 3512, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    const s = dgram.createSocket('udp4');
    s.bind(0, '127.0.0.1', () => {
      const garbage = [
        Buffer.from([0xFF, 0xFF, 0xFF, 0xFF, 0x00]),
        Buffer.from([0x00, 0x01, 0x00, 0x58]), // valid header, no body
        crypto.randomBytes(1500), // random bytes
        Buffer.from([0x40, 0x01, 0xFF, 0xFF]), // fake channel data header
        Buffer.from('GET / HTTP/1.1\r\n\r\n'),
      ];
      let sent = 0;
      garbage.forEach((g) => {
        s.send(g, 3512, '127.0.0.1', () => { if (++sent === garbage.length) afterGarbage(); });
      });
      function afterGarbage() {
        // server must still work: a real client allocate must succeed
        const c = connect('turn:127.0.0.1:3512?transport=udp', { username: 'alice', password: 'password123', autoRefresh: false }, (err, sock) => {
          if (err) { ok('garbage robustness', false, err.message); done(); return; }
          sock.allocate({ lifetime: 60 }, (aErr) => {
            ok('server healthy after garbage input', !aErr, aErr && aErr.message);
            ok('server isHealthy()', server.isHealthy() === true);
            done();
          });
        });
      }
    });
  }, 300);
}

/* ============ 4. TCP framing stress — fragmented + interleaved frames ============ */
{
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', (e) => console.error('SRV-4 ERROR', e));
  server.listen([{ port: 3513, transport: 'tcp' }]);
  running++;
  setTimeout(() => {
    // Raw TCP client: perform the full long-term auth dance manually, then
    // send frames split at arbitrary byte offsets and interleaved.
    const sock = net.connect(3513, '127.0.0.1', () => {
      const key = wire.compute_long_term_key('alice', 'example.com', 'password123');
      let buffer = Buffer.alloc(0);
      let nonce = null;
      let allocDone = false;

      sock.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);
        let frame;
        while ((frame = nextFrame(buffer)) !== null) {
          buffer = buffer.slice(frame.length);
          const msg = wire.decode_message(frame);
          if (!msg) continue;
          if (msg.cls === 0x0110 && msg.method === 0x003) {
            nonce = msg.getAttribute(0x0015);
            // authenticated allocate with the offered nonce
            const enc = wire.encode_message({
              method: 0x003, cls: 0x000,
              key, integrity: 'sha1', fingerprint: true,
              attributes: [
                { type: 0x0006, value: 'alice' },
                { type: 0x0014, value: 'example.com' },
                { type: 0x0015, value: nonce },
                { type: 0x0019, value: 17 },
                { type: 0x000D, value: 60 },
              ],
            });
            // Send the allocate in 3 random-size chunks to stress framing
            const buf = Buffer.from(enc.buf);
            sock.write(buf.slice(0, 7));
            setTimeout(() => sock.write(buf.slice(7, 43)), 10);
            setTimeout(() => sock.write(buf.slice(43)), 20);
            return;
          }
          if (msg.cls === 0x0100 && msg.method === 0x003) {
            allocDone = true;
            const relay = msg.getAttribute(0x0016);
            ok('fragmented allocate success', relay && relay.port > 0, relay && (relay.ip + ':' + relay.port));
            // Now stress ChannelData: send two channel binds + channel data interleaved
            const cbEnc = wire.encode_message({
              method: 0x009, cls: 0x000,
              key, integrity: 'sha1', fingerprint: true,
              attributes: [
                { type: 0x0006, value: 'alice' },
                { type: 0x0014, value: 'example.com' },
                { type: 0x0015, value: nonce },
                { type: 0x000C, value: 0x4001 },
                { type: 0x0012, value: { ip: '127.0.0.1', port: 9999 } },
              ],
            });
            const data = Buffer.from(wire.encode_channel_data(0x4001, Buffer.alloc(100, 7)));
            const full = Buffer.concat([cbEnc.buf, data, cbEnc.buf, data]);
            // interleave at odd offsets
            sock.write(full.slice(0, 5));
            setTimeout(() => sock.write(full.slice(5, 61)), 10);
            setTimeout(() => sock.write(full.slice(61)), 20);
            return;
          }
          if (msg.cls === 0x0100 && msg.method === 0x009) {
            ok('interleaved channel_bind success', true);
            done();
            sock.destroy();
            return;
          }
        }
      });

      // initial unauthenticated allocate
      const first = wire.encode_message({
        method: 0x003, cls: 0x000,
        attributes: [{ type: 0x0019, value: 17 }, { type: 0x000D, value: 60 }],
        fingerprint: true,
      });
      sock.write(Buffer.from(first.buf));
    });

    function nextFrame(b) {
      const len = wire.stun_stream_frame_length(b, 0, b.length);
      if (len > 0 && b.length >= len) return b;
      return null;
    }
  }, 300);
}

/* ============ 5. Fingerprint mirroring ============ */
{
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
  });
  server.on('error', (e) => console.error('SRV-5 ERROR', e));
  server.listen([{ port: 3514, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    // raw client: binding WITHOUT fingerprint
    const s = dgram.createSocket('udp4');
    s.bind(0, '127.0.0.1', () => {
      const enc = wire.encode_message({ method: 0x001, cls: 0x000, fingerprint: false });
      s.send(Buffer.from(enc.buf), 3514, '127.0.0.1', () => {
        s.on('message', (m) => {
          const msg = wire.decode_message(m);
          ok('no-fingerprint request → response has no fingerprint', msg.fingerprint_offset === null);
          // now with fingerprint
          const s2 = dgram.createSocket('udp4');
          s2.bind(0, '127.0.0.1', () => {
            const enc2 = wire.encode_message({ method: 0x001, cls: 0x000, fingerprint: true });
            s2.send(Buffer.from(enc2.buf), 3514, '127.0.0.1', () => {
              s2.on('message', (m2) => {
                const msg2 = wire.decode_message(m2);
                ok('fingerprint request → response mirrors fingerprint', msg2.fingerprint_offset !== null);
                // fingerprint value must validate
                const expected = wire.compute_fingerprint(Buffer.from(m2.slice(0, msg2.fingerprint_offset)));
                ok('response fingerprint value valid', msg2.getAttribute(0x8028) === expected);
                done();
              });
            });
          });
        });
      });
    });
  }, 300);
}

/* ============ 6. Origin consistency → 403 ============ */
{
  const server = createServer({
    auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
    relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
    allowLoopback: true,
    checkOriginConsistency: true,
  });
  server.on('error', (e) => console.error('SRV-6 ERROR', e));
  server.listen([{ port: 3515, transport: 'udp' }]);
  running++;
  setTimeout(() => {
    // raw client: two requests from the same 5-tuple with DIFFERENT ORIGIN attrs
    const s = dgram.createSocket('udp4');
    s.bind(0, '127.0.0.1', () => {
      const key = wire.compute_long_term_key('alice', 'example.com', 'password123');
      let nonce = null;
      const req = (origin, cb) => {
        const enc = wire.encode_message({
          method: 0x003, cls: 0x000,
          key, integrity: 'sha1', fingerprint: true,
          attributes: [
            { type: 0x802F, value: origin },
            { type: 0x0006, value: 'alice' },
            ...(nonce ? [{ type: 0x0014, value: 'example.com' }, { type: 0x0015, value: nonce }] : []),
            { type: 0x0019, value: 17 },
          ],
        });
        s.send(Buffer.from(enc.buf), 3515, '127.0.0.1', () => {});
        s.once('message', (m) => {
          const msg = wire.decode_message(m);
          if (msg.cls === 0x0110 && msg.getAttribute(0x0009).code === 401) {
            nonce = msg.getAttribute(0x0015);
            cb(null, msg);
          } else if (msg.cls === 0x0110) {
            cb(null, msg);
          } else {
            cb(null, msg);
          }
        });
      };
      req('https://a.example', (e1, m1) => {
        req('https://b.example', (e2, m2) => {
          const err2 = m2.cls === 0x0110 ? m2.getAttribute(0x0009) : null;
          ok('origin change → 403', err2 && err2.code === 403, err2 && (err2.code + ' ' + err2.reason));
          done();
        });
      });
    });
  }, 300);
}