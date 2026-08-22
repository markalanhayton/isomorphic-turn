import dgram from 'node:dgram';
import { createServer, connect, getPublicIP } from '../dist/isomorphic-turn.mjs';

const server = createServer({
  auth: { mechanism: 'long-term', realm: 'example.com', credentials: { alice: 'password123' } },
  relay: { ip: '0.0.0.0', externalIp: '127.0.0.1' },
  allowLoopback: true,
});
server.on('error', (e) => console.error('SERVER ERROR', e));
server.listen([{ port: 3478, transport: 'udp' }]);

setTimeout(() => {
  const client = connect('turn:127.0.0.1:3478?transport=udp', { username: 'alice', password: 'password123', autoRefresh: false }, (err, sock) => {
    if (err) { console.error('CONNECT ERR', err.message); process.exit(1); }
    sock.allocate({ lifetime: 60 });
    sock.on('allocate:success', (msg) => {
      const relay = msg.getAttribute(0x0016);
      console.log('BUNDLE allocate OK:', relay.ip + ':' + relay.port);
      const peer = dgram.createSocket('udp4');
      peer.bind(0, '127.0.0.1', () => {
        const peerPort = peer.address().port;
        sock.createPermission([{ ip: '127.0.0.1', port: peerPort }]);
        sock.on('create_permission:success', () => {
          sock.channelBind(0x4001, { ip: '127.0.0.1', port: peerPort });
          sock.on('channel_bind:success', () => {
            sock.sendChannel(0x4001, Buffer.from('bundle-test'));
            setTimeout(() => peer.send(Buffer.from('bundle-reply'), relay.port, relay.ip, () => {}), 200);
          });
        });
      });
      peer.on('message', (m) => {
        console.log('PEER received:', m.toString());
        sock.on('data', (fp, data) => {
          console.log('CLIENT received:', Buffer.from(data).toString());
          console.log('BUNDLE SMOKE PASSED');
          process.exit(0);
        });
      });
    });
    sock.on('allocate:error', (m, e) => { console.error('ALLOC ERR', e && e.code); process.exit(1); });
  });
  setTimeout(() => { console.log('TIMEOUT'); process.exit(2); }, 8000);
}, 300);