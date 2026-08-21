# Quick fix: hardcoded absolute paths in the new test suites

The 5 test files added in `594dc8c` import via an absolute Windows path:

```js
import { createServer, connect } from 'file:///D:/Projects/isomorphic-turn/index.js';
import * as wire from 'file:///D:/Projects/isomorphic-turn/src/wire.js';
```

This only works on the machine that path exists on — anyone else cloning
the repo, or any CI system, gets `ERR_MODULE_NOT_FOUND` immediately.
Verified by running all 5 files as-is (all failed with that exact error),
then rewriting the imports to relative paths, at which point all 5 passed
cleanly.

## Fix

In each of `test/auth-mechanisms.mjs`, `test/server-robustness.mjs`,
`test/ice-agent.mjs`, `test/wire-crypto.mjs`, `test/callback-contract.mjs`,
replace:

```js
import { createServer, connect } from 'file:///D:/Projects/isomorphic-turn/index.js';
import * as wire from 'file:///D:/Projects/isomorphic-turn/src/wire.js';
```

with:

```js
import { createServer, connect } from '../index.js';
import * as wire from '../src/wire.js';
```

(adjust the named imports to whatever each specific file actually uses —
some may only need one or the other, or additional exports like `IceAgent`).

Once fixed, consider whether these belong under the same `node --test`
runner as the regression suite (they're plain `.mjs` scripts with their own
PASS/FAIL logging right now, not `node:test`-based) — not required, but
would let `npm test` run everything in one pass instead of needing a
separate invocation per file.
