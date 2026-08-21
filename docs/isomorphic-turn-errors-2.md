# Follow-up: one more issue, surfaced by your own fix (commit c10d298)

Verified `c10d298` ("Honest protocol: no fakes, no silent errors") live,
independently. Both original issues are genuinely fixed:

- **Callback timing (Issue 1):** confirmed — `allocate`/`createPermission`
  callbacks now fire only on the real response (~8ms round trip observed,
  not instant), carry the actual `msg`, and the "no fakes" ALLOCATE fix
  (508 instead of confirming a placeholder relay address) is a good,
  correct addition beyond what was asked.
- **`allowLoopback` docs (Issue 2):** confirmed — added exactly where it
  should be, in the Quick Start, plus `index.d.ts` JSDoc.

Live full-relay test (allocate → permission → real data via an independent
peer socket) passes cleanly on this commit.

**But the honest-callback fix itself surfaced a new, real gap** — worth
fixing given the commit's own stated goal ("no fakes, no silent errors").

---

## Issue 3: `handle_create_permission` / `bind_channel` send success even when the permission was silently blocked

### Reproduction

```js
import { createServer, connect } from 'isomorphic-turn';
import crypto from 'node:crypto';

const secret = 'test-secret';
const server = createServer({
  auth: { mechanism: 'long-term', realm: 'test.local', secret },
  relay: { ip: '127.0.0.1', externalIp: '127.0.0.1' },
  // allowLoopback intentionally NOT set (the default, correct for production)
});
server.on('authenticate', (u, r, cb) => cb(null));
server.listen({ port: 3999 });

setTimeout(() => {
  const expiry = Math.floor(Date.now() / 1000) + 3600;
  const username = `${expiry}:t`;
  const password = crypto.createHmac('sha1', secret).update(username).digest('base64');

  connect('turn:127.0.0.1:3999?transport=udp', { username, password }, (err, sock) => {
    sock.allocate({ lifetime: 60 }, () => {
      sock.createPermission([{ ip: '127.0.0.1', port: 12345 }], (permErr) => {
        console.log('permErr:', permErr);
        // Prints: permErr: null
        // Expected: a real error, since 127.0.0.1 is blocked by default
        // and no permission was actually granted.
      });
    });
  });
}, 500);
```

Same reproduction with `sock.channelBind(0x4001, { ip: '127.0.0.1', port: 12345 }, cb)`
instead of `createPermission` — same result, `cb` fires with no error.

### Root cause

`handle_create_permission` (`src/session.js`):

```js
for (var k = 0; k < peers.length; k++) add_permission(peers[k].ip);

send_success(msg, [], key);   // <-- unconditional, ignores add_permission's return value
```

`add_permission(ip)` returns `false` when `is_blocked_peer(ip)` is true (the
correct CVE-2020-26262 loopback/multicast protection), but that return
value is discarded — the loop doesn't check it, and `send_success` fires
regardless of whether *any* peer's permission was actually granted.

`bind_channel` (also `src/session.js`) has the identical pattern one layer
deeper — it calls `add_permission(peer.ip)` internally, discards the
result, and unconditionally `return true`s (assuming the channel-number and
existing-binding checks passed). `handle_channel_bind` correctly checks
`bind_channel`'s return value, but since `bind_channel` itself always
returns `true` once past its own validity checks, the blocked-peer case
never surfaces there either.

### Why this matters

This is exactly the "silent success when it should be an error" pattern the
callback-timing fix (Issue 1) was meant to eliminate — just moved one layer
deeper, from the client-side callback contract into the server's own
response logic. With Issue 1 now fixed, callers correctly trust that
`cb(null, msg)` means the server confirmed success — which makes this gap
more consequential, not less: there's no longer a "well, the callback was
lying anyway" excuse. A caller doing exactly the right thing (waiting for a
real, confirmed response) still can't tell the difference between "the
permission was actually granted" and "the peer was silently blocked and
nothing happened."

Concretely: a real deployment that unintentionally has a peer address fall
into a blocked range (loopback, multicast, or any future `beforePermission`
hook that returns `false` inconsistently with per-peer results) gets no
signal at all that relay for that peer will silently never work.

### Recommended fix

`add_permission`/`bind_channel`'s per-peer success should propagate up to
the STUN response:

```js
// handle_create_permission
var anyBlocked = false;
for (var k = 0; k < peers.length; k++) {
  if (!add_permission(peers[k].ip)) anyBlocked = true;
}
if (anyBlocked) {
  send_error(msg, 403, null, key);  // Forbidden — matches the beforePermission-rejection path already used above
  return;
}
send_success(msg, [], key);
```

Same idea for `bind_channel` → `handle_channel_bind`: have `bind_channel`
return `false` if the internal `add_permission` call fails, so the existing
`if (!ok) { send_error(msg, 400, null, key); return; }` check in
`handle_channel_bind` (which is already correct) actually catches it.

Worth a quick check for the same pattern anywhere else `add_permission` is
called with its return value unused.

---

## Priority

Lower urgency than the original two — this requires the peer to actually
fall into a blocked range (loopback/multicast by default, or a future
per-peer `beforePermission` inconsistency), which is a narrower case than
the original bugs. But given the "no fakes" theme of the last commit, it's
in the same spirit and worth closing out.
