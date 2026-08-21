# Issues found during independent verification (isomorphic-vid side)

Two issues found while independently re-testing `isomorphic-turn` at commit
`b9e9190` (confirmed pushed, working tree clean). Neither breaks the actual
relay functionality — both are real, and one directly caused a false-positive
"this is broken" diagnosis during verification, so worth fixing.

---

## Issue 1: Client request callbacks fire on send, not on confirmed response

**Severity: real API footgun, recommend fixing the behavior (not just the docs).**

### Reproduction

```js
import { createServer, connect } from 'isomorphic-turn';
import crypto from 'node:crypto';

const secret = 'test-secret';
const server = createServer({
  auth: { mechanism: 'long-term', realm: 'test.local', secret },
  relay: { ip: '127.0.0.1', externalIp: '127.0.0.1' },
});
server.on('authenticate', (u, r, cb) => cb(null));
server.listen({ port: 3999 });

setTimeout(() => {
  const expiry = Math.floor(Date.now() / 1000) + 3600;
  const username = `${expiry}:t`;
  const password = crypto.createHmac('sha1', secret).update(username).digest('base64');

  connect('turn:127.0.0.1:3999?transport=udp', { username, password }, (err, sock) => {
    sock.allocate({ lifetime: 60 });
    sock.on('allocate:success', () => {
      sock.createPermission([{ ip: '127.0.0.1', port: 12345 }], (cbErr) => {
        // This fires almost instantly, BEFORE the server has processed
        // anything — including before add_permission() runs server-side.
        console.log('callback fired, err=', cbErr); // prints "err= null" every time
      });
    });
  });
}, 500);
```

### What happens

`sock.createPermission(peers, cb)` → `session.createPermission()` →
`send_client_request()`. The last lines of `send_client_request()`
(`src/session.js`):

```js
ev.emit('message', result.buf);
_pendingTransactionId = result.transactionId;
start_retransmission(result.buf);
if (cb) cb(null, result.transactionId);   // <-- fires here, immediately
```

`cb(null, result.transactionId)` fires the moment the request is *queued
for transmission* — not when the server's response actually arrives. This
is true for every method that routes through `send_client_request`
(`allocate`, `createPermission`, `channelBind`, `refresh`, etc).

### Why this matters

This violates the standard Node.js callback convention (`cb(err, result)`
implies the operation *completed* with that outcome). A caller doing normal
`if (err) { ... } else { /* assume success */ }` will proceed as if the
permission/allocation/etc. is live, when the server hasn't even seen the
request yet — regardless of whether it will actually succeed, fail, or
never arrive at all.

**This exact pattern caused a real false-positive during independent
verification**: a test script's `createPermission` callback reported
`err: null` while the server had not yet — and in one investigation branch,
never — actually processed the request. It looked like a clean success
from the caller's point of view while nothing had happened.

The README's Quick Start examples (`Client - allocate a TURN relay`)
demonstrate the pattern that gets this wrong — `socket.allocate({ lifetime: 600 })`
with no callback shown, and elsewhere relying on `:success` events. But
anywhere a callback *is* used (as in the "Server with REST API credentials"
example's implicit pattern, and as any reasonable caller would naturally
try first), the misleading contract is live.

### Recommended fix (pick one)

**Option A (preferred): make the callback semantically correct.** Have
`send_client_request`'s callback fire only once a matching `:success` or
`:error` response is received (or the request times out), with the
signature `cb(err, msg)` matching normal Node.js conventions. This is a
larger change (the retransmission/timeout logic would need to own callback
resolution, not just the initial send), but it removes an entire class of
footgun for every caller, not just ones who read the docs carefully.

**Option B (minimum bar, if A is too large a change right now):** Rename
the parameter/keep behavior but make the mismatch impossible to miss:
- Update `index.d.ts` so the callback signature reads something like
  `cb: (err: Error | null, transactionId: string) => void` with a doc
  comment stating explicitly it fires on send, not completion.
- Add a prominent callout in the README's Quick Start (not buried later in
  the doc) showing the *correct* pattern — listening for `:success`/`:error`
  events — right next to the first example that uses a callback at all.
- Consider renaming the callback parameter from implying a result (`cb`)
  to something like `sentCb` or `onSent` in the public API to make the
  semantics unmistakable from the call site itself.

Option A is strongly preferred — it fixes the actual problem rather than
asking every future caller to remember a gotcha.

---

## Issue 2: `allowLoopback` isn't documented anywhere a first-time local tester would see it

**Severity: documentation gap, real-world impact — caused a false "broken"
diagnosis.**

### Reproduction

```js
const server = createServer({
  auth: { mechanism: 'long-term', realm: 'test.local', secret: 'x' },
  relay: { ip: '127.0.0.1', externalIp: '127.0.0.1' },
  // no allowLoopback set — defaults to false
});
// ... allocate + createPermission against a peer on 127.0.0.1 ...
// add_permission() silently returns false, because is_blocked_peer('127.0.0.1')
// correctly returns true (CVE-2020-26262 loopback-peer protection).
// No error surfaces to the client (see Issue 1) — the caller just never
// sees data relayed, with no indication why.
```

### What happens

This is **correct, intentional behavior** — loopback/multicast peer
addresses are blocked by default for good security reasons, and that's the
right default. The problem is purely discoverability: nothing in the
README's Quick Start, Server examples, or Features list mentions
`allowLoopback` at all. Someone testing locally (the single most common
first thing anyone does with a new TURN server) will use `127.0.0.1` as
both the relay IP and the simulated peer, hit this block, get no visible
error (compounded by Issue 1 — the callback already lied about success),
and reasonably conclude the relay is broken.

**This exact sequence happened during independent verification of this
repo** — it looked identical to the original pre-fix bug until
`allowLoopback: true` was found by reading `session.js`'s option-parsing
code directly, since it isn't mentioned in any user-facing documentation.

### Recommended fix

Add a short, prominent note — ideally right in the Quick Start section,
not buried in Features — along these lines:

> **Testing locally?** Peer and relay addresses on loopback (`127.0.0.1`)
> are blocked by default (`allowLoopback: false`), per CVE-2020-26262
> hardening against relay-to-localhost abuse. Set `allowLoopback: true` for
> local development/testing only — never enable it in a production
> deployment facing real external peers.

Also worth surfacing in `index.d.ts`'s JSDoc for the `allowLoopback` option
itself, if it isn't already documented there.

---

## Priority

Issue 2 is a quick, low-risk documentation fix — do it first. Issue 1 is
more consequential (a real correctness footgun affecting every caller who
uses callbacks the normal way) but Option A is a real behavioral change
that deserves its own careful testing pass before merging, given how many
other pieces of this library route through `send_client_request`.

Please push both fixes (or at minimum Issue 2 plus the Option B minimum
bar for Issue 1) to `main`, and let me know once done so `isomorphic-vid`'s
integration can be reviewed against the update.
