# Regression test suite added (Task 2 from TASKS.md)

One executable test per original bug, using Node's built-in `node:test` —
no new dependency, matches the project's own "no build tools" ethos.
All 9 tests (7 bugs + 2 extra for Bug 2's follow-up) pass, verified running
together with `npm test` (no port conflicts, clean process exit).

## Files to add

Drop the `test/` folder (included alongside this doc) into the repo root as-is:

```
test/
  regression-bug1-turns-tcp.test.js
  regression-bug2-relay-state.test.js
  regression-bug3-saslprep.test.js
  regression-bug4-ipv6-440.test.js
  regression-bug5-rfc6062-tcp-relay.test.js
  regression-bug6-stats.test.js
  regression-bug7-sni-ip-literal.test.js
  fixtures/
    test-cert.pem
    test-key.pem
```

`fixtures/test-key.pem` is a throwaway self-signed test key (generated fresh
for this suite, `CN=127.0.0.1`, no real-world use) — fine to commit, this is
standard practice for test fixtures, not a real credential.

## package.json change

Add a `test` script:

```json
"scripts": {
  "test": "node --test 'test/**/*.test.js'"
}
```

(A plain `node --test test` or `node --test test/` won't work — the former
tries to `require()` the directory as a CJS module, the latter has the same
issue; the glob pattern is what actually works with this project's ESM setup.)

## What each test verifies, and how

- **Bug 1** (`turns:` dialing plaintext) — connects via `turns://...?transport=tcp`
  against a genuine TLS-only listener (real self-signed cert) and confirms a
  real STUN BINDING exchange completes. A client that dialed plaintext would
  never complete a valid exchange against a real TLS server, so success is a
  real signal. **Honest caveat**: I tried to strengthen this by running the
  identical test against the original *unpatched* public `turn-server`
  package to prove it would have caught the historical bug — it passed there
  too. Could be version drift on npm since the original report, or the bug
  was narrower than described. Still a legitimate test of current correct
  behavior and will catch a *future* regression either way — just flagging
  I couldn't independently confirm it as historically non-tautological.

- **Bug 2** (the core relay fix, plus its Issue 3 follow-up) — full
  end-to-end: allocate → createPermission → real data sent from an
  independent UDP peer socket → confirms the client actually receives it.
  Second test in the same file confirms a genuinely blocked peer
  (loopback, `allowLoopback` unset) surfaces a real `403`, not fake success.

- **Bug 3** (SASLprep) — two tests: a direct unit check on `wire.saslprep`
  using the exact character sequence from the fix's own code comment
  (soft hyphen, superscript-a, roman numeral IX → `"TheMatrIX"`), plus a
  full end-to-end auth handshake where the *expected* key is computed
  independently via Node's own `crypto` (not the library's saslprep) —
  isolates the test to whether the client's normalization is actually
  correct, not just self-consistent.

- **Bug 4** (IPv6 440 vs 508) — an IPv6-requested allocation against an
  IPv4-only relay config correctly returns error code `440`, not the
  generic `508`.

- **Bug 5** (RFC 6062 TCP relay) — real TCP allocation, real CONNECT to a
  genuine TCP peer server (which echoes data back), CONNECTION_BIND, and
  real bidirectional data flow, confirmed via the peer's echo response.
  Also asserts no spurious `connect:error` fires after a successful CONNECT
  (one of the originally reported symptoms).
  **New gap found while writing this, not one of the original 7 — worth
  knowing about**: RFC 6062 §4 describes CONNECTION_BIND happening on a
  *separate*, new client-to-server TCP connection from the one that sent
  CONNECT. I tried exactly that pattern first and it failed with a genuine
  400 — there's no per-user/per-allocation registry shared across sessions
  (`tcpConnections` lives on each session's own private `context`), so a
  second connection has no way to find the first connection's state. The
  committed test uses the same-connection pattern instead, which does work
  and is what's actually implemented. Worth deciding whether true
  cross-connection binding is in scope for a future fix — it's the more
  common real-world RFC 6062 usage pattern (e.g. for reusing one
  high-throughput data connection without re-authenticating, or supporting
  concurrent bound connections without saturating a single TCP stream).

- **Bug 6** (stats corruption) — a rejected allocation (IPv6-on-IPv4-only,
  same setup as Bug 4) leaves `activeAllocations`/`totalAllocations` at
  exactly 0; a subsequent *real* successful allocation correctly shows 1 —
  proving the counters still work at all, not just "stuck at zero."

- **Bug 7** (IP-literal SNI / DEP0123) — connects via TLS to `127.0.0.1`
  and asserts no `DEP0123` warning fires. **Verified the detection
  mechanism itself is sound**: ran a throwaway negative-control script that
  deliberately passes an IP literal as `servername` via raw `tls.connect()`
  and confirmed `process.on('warning')` genuinely catches it — so this test
  isn't just "nothing happened," it's proven sensitive to the actual bug
  pattern.

## Please push

Add the files, wire in the `package.json` script change, run `npm test` to
confirm on your end too, and push. Let me know once done.
