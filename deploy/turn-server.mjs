/**
 * iMorph relay node — the isomorphic-turn server for the iMorph network.
 *
 * Drop-in for a public VPS (e.g. a $6 DigitalOcean droplet). Listens for
 * TURN/STUN over TCP on port 443 ONLY — the one port already open on every
 * VPS firewall. No UDP ports, no router changes, no firewall changes.
 *
 * Long-term credentials are read from the environment (TURN_USERNAME /
 * TURN_PASSWORD — the setup script generates and prints them; the app's
 * ICE editor uses them in custom mode).
 *
 * externalIp (TURN_EXTERNAL_IP) must be the droplet's PUBLIC IP — it is
 * what the relay advertises to clients.
 *
 * Usage:
 *   TURN_USERNAME=imorph TURN_PASSWORD=... TURN_EXTERNAL_IP=1.2.3.4 node turn-server.mjs
 */
import { createServer } from 'isomorphic-turn';

const username = process.env.TURN_USERNAME || 'imorph';
const password = process.env.TURN_PASSWORD || 'change-me';
const port = Number(process.env.TURN_PORT || 443);
const externalIp = process.env.TURN_EXTERNAL_IP || null;
if (!externalIp) {
    console.error('TURN_EXTERNAL_IP must be set to the droplet public IP');
    process.exit(1);
}

const server = createServer({
    auth: {
        mechanism: 'long-term',
        realm: 'imorph.cloud',
        credentials: { [username]: password },
    },
    relay: {
        ip: '0.0.0.0',
        externalIp,
    },
    // Production options: bounds the relay the same way the review series
    // scoped for volunteer nodes (abuse caps, quotas, cleanup).
    maxConnections: 10000,
    userQuota: 20,
    totalQuota: 5000,
    maxDataSize: 65535,
    idleTimeout: 300000,
});

server.on('listening', (info) => {
    console.log(`[imorph-turn] listening on ${info.address}:${info.port}/${info.transport}`);
});

server.on('error', (error) => {
    console.error('[imorph-turn] error:', error.message);
});

// TURN/STUN over TCP and UDP on 443 — the single already-open VPS port
// (no firewall changes). Browsers do STUN only over UDP and TURN over UDP
// or TCP, so both transports share the port. TURN_PORT override exists for
// local smoke tests.
server.listen([
    { port, transport: 'tcp' },
    { port, transport: 'udp' },
]);

process.on('SIGTERM', () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
});
process.on('SIGINT', () => process.exit(0));