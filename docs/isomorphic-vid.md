# Isomorphic Turn — Project Notes

## Goal
Self-hosted video conferencing backend that supports **several simultaneous participants** in a room (not just 2), running on a home desktop.

## Hardware
- Desktop with RTX 5060 (OC), 16GB VRAM
- GPU is **not** the bottleneck for live forwarding (see below) — CPU + upload bandwidth are what determine capacity.

## Why the "zoom-clone" GitHub repos won't work as-is
Surveyed https://github.com/topics/zoom-clone?l=javascript&o=desc&s=stars (27 JS repos). All of them use **mesh WebRTC** — PeerJS or raw `RTCPeerConnection` + Socket.io signaling, where every client connects directly to every other client.

**Mesh math:** with N participants, each client uploads N-1 video streams simultaneously. Home upload bandwidth and per-client CPU encode load both scale with N. Mesh architectures realistically cap out around 3-4 people. This is inherent to the architecture, not a fixable bug in those repos.

## Chosen architecture: SFU (Selective Forwarding Unit)
Each client uploads **one** stream to the server. The server forwards (routes, doesn't transcode) copies to whoever needs them. Upload bandwidth per client stays constant regardless of room size — this is how Zoom/Meet/Teams work at the transport layer.

### Chosen library: [mediasoup](https://mediasoup.org/)
- De facto standard Node.js SFU
- Pure Node.js API layered on a C++ worker process (libwebrtc-based) that does the actual media-plane work
- We write signaling ourselves (Express/Socket.io): room join, transport negotiation, ICE
- CPU/bandwidth bound, not GPU bound, for plain forwarding

**Why mediasoup over the alternatives (decided):**
Priorities were: total control, own the Node.js source, lenient license.

| | mediasoup | LiveKit (self-hosted) | Janus |
|---|---|---|---|
| Runtime | Node.js + C++ worker | Go binary, driven via Node/JS SDK | C, plugin-based |
| Built-in | Just the media engine | Rooms, auth, recording, ingest | Plugin-specific |
| License | **ISC** (MIT-equivalent, permissive) | Apache 2.0 (permissive) | **GPL 3.0 (copyleft)** |
| Control | Maximum — full transport/producer/consumer access | Platform-level, less byte-path control | Solid but less JS-native |
| Verdict | ✅ Chosen | Faster to ship, but not "our" Node server, and not what we asked for | Ruled out — copyleft license, not Node |

mediasoup is ISC-licensed: permissive, no copyleft, no requirement to open-source our app, proven in production (Daily.co, BigBlueButton, Atlassian Loom). Full source on GitHub (versatica/mediasoup) — no vendor lock-in.

## Where the GPU actually helps
The 5060 is mostly idle for a plain SFU (RTP packets are forwarded encrypted, not decoded/re-encoded). GPU becomes relevant for:
- **Recording/compositing** — decoding N streams and re-encoding one mixed-grid recording → NVENC helps a lot here
- **Transcoding for bandwidth-limited viewers** — serving lower bitrate/resolution beyond what simulcast layers already provide
- **MCU-style server-side mixing** — mostly obsolete now vs. simulcast + SFU, but an option

None of this is needed for the MVP (live N-way calls). Treat it as a phase-2 feature (recording).

## Planned architecture

1. **Node/Express server** running mediasoup workers (rule of thumb: one worker per CPU core)
2. **Socket.io** (or plain WebSocket) for signaling — join-room, produce, consume, exchange ICE candidates/SDP-equivalent params
3. **Client**: `mediasoup-client` library handles the WebRTC plumbing against the server's transports
4. **TURN server (coturn)** — needed for reliability outside the LAN / behind strict NATs, since this is self-hosted from a home desktop rather than a cloud box with a public IP baked in

## Backend scaffold (v0.1 — done)
Delivered as `isomorphic-vid.zip`. Structure:
```
src/server.js                  Express + Socket.io + mediasoup worker bootstrap
src/config.js                  worker/router/transport config, reads .env
src/mediasoup/WorkerPool.js     spawns & round-robins C++ Worker processes
src/mediasoup/Room.js           Router + Peers; transport/produce/consume logic
src/mediasoup/Peer.js           one client's transports/producers/consumers
src/mediasoup/RoomManager.js    creates/looks up/tears down rooms by id
src/signaling/socketHandlers.js the Socket.io event protocol
public/index.html               bare-bones mediasoup-client test page (2+ tabs = multi-party test)
```
Signaling protocol, setup steps (incl. `.env` / `MEDIASOUP_ANNOUNCED_IP` for LAN vs internet), and known gaps are documented in the project's own `README.md`.

**Known gaps in v0.1 (intentional, not yet built):**
- No auth on room join
- No TURN server (coturn) — needed for reliable off-LAN connectivity
- No recording (phase 2 — NVENC on the 5060)
- Test client (`public/index.html`) is a bare harness, not a real frontend

## Project naming
Project folder/repo name: **isomorphic-vid** (renamed from the working title
`node-zoom-clone`). Updated everywhere: `package.json` name, `public/config.json`
appName ("Isomorphic Vid"), `public/index.html` title, and all README references.

**Explicit constraint (confirmed, locked in): no third-party UI framework, ever.**
No React, Vue, Svelte, or any component/templating framework — the frontend is
hand-written HTML5/CSS/vanilla-ESM-JS, "our own," full stop. This is distinct
from `mediasoup-client` and `socket.io-client` (CDN ESM imports in
`public/js/`), which are *protocol* libraries, not UI frameworks — they speak
the specific wire protocols of mediasoup's SFU signaling and Socket.io's
transport, matching the server-side logic in `src/mediasoup/` and
`src/signaling/`. Replacing those means hand-rolling WebRTC SDP-equivalent
negotiation and a WebSocket protocol — real, low-payoff work, not a UI
framework swap. Kept as-is unless explicitly asked to remove them too.

## Stack decision (v0.2): vanilla HTML5 / ESM / CSS / JSON / SQLite
User requirement: no frontend framework, no bundler, no build step, no ORM.

- **Frontend**: `public/index.html` (semantic HTML5) + `public/css/styles.css` + `public/js/*.js` (native ES modules, `<script type="module">`, no bundler). `mediasoup-client` and `socket.io-client` are imported directly as ESM from a CDN (`+esm` on jsdelivr) — no npm install needed client-side.
- **Backend**: converted from CommonJS to ESM (`"type": "module"` in package.json, `import`/`export` throughout).
- **Config**: `public/config.json` is the single source of truth for shared, non-secret settings (`appName`, `maxParticipantsPerRoom`, `iceServers`) — read by the Node server (`src/config.js`) *and* fetched directly by the browser (`public/js/config.js`). Server-only/secret settings (announced IP, port ranges) stay in `.env`.
- **Persistence**: `node:sqlite` (Node's own built-in driver, stable since Node 22.5+, still flagged experimental — hence `--experimental-sqlite` in the npm scripts). No npm DB package, no native compilation. Two tables: `rooms` and `room_events` (append-only join/leave audit log). Exposed read-only via `GET /api/rooms` and `GET /api/rooms/:id/history`.

**Verified working (v0.2):** `npm install` succeeded with prebuilt mediasoup binary (no compile needed on the dev machine tested). Server boots, spawns mediasoup workers, initializes the SQLite schema, and `/health` + `/config.json` responded correctly in a live smoke test.

## Backend scaffold — current structure (v0.2)
```
public/
  index.html                    Clean HTML5 shell
  config.json                   Shared JSON config (server + browser)
  css/styles.css                 All styling
  js/
    main.js                      Entry point
    config.js                    Fetches /config.json
    socket-client.js             Socket.io ESM import + emitAsync helper
    media-client.js              mediasoup-client Device/Transport wrapper
    ui.js                        DOM rendering

src/
  server.js                     Express + Socket.io + worker + DB bootstrap (ESM)
  config.js                     mediasoup settings (.env) merged with public/config.json
  db/database.js                 node:sqlite schema + queries
  mediasoup/
    WorkerPool.js, Room.js, Peer.js, RoomManager.js   (all ESM now)
  signaling/socketHandlers.js    Socket.io protocol; writes join/leave to SQLite

data/app.db                     SQLite file, created on first run (gitignored)
```

## TURN setup (v0.3 — done)
Added coturn integration so calls work beyond the LAN.

- **`deploy/coturn/turnserver.conf`** — config template for coturn itself (the actual relay service — a system package/Docker container, not an npm dependency). Includes NAT external-ip handling (desktop is behind a home router), a hardened `denied-peer-ip` list (blocks relaying into RFC1918/loopback ranges), and time-limited auth via a shared secret.
- **`deploy/coturn/README.md`** — full setup guide: generate secret → install coturn (native apt or Docker, `--network host`) → forward router ports (3478 UDP/TCP control, 49160–49200 UDP relay range — separate from the mediasoup port range) → configure the Node app → verify with the WebRTC trickle-ICE test page.
- **`src/turn.js`** — generates ephemeral TURN credentials server-side using coturn's REST API convention (`username = "<expiry>:<label>"`, `credential = base64(HMAC-SHA1(secret, username))`). Verified independently against a Python HMAC implementation — matches exactly. Credentials expire after 4h by default; nothing static/long-lived leaks.
- **`GET /api/turn-credentials`** — new server route; returns 404 with a clear message if `turn.enabled` is false in `public/config.json` (default state), otherwise a fresh signed credential set.
- **`public/js/config.js`**'s new `loadIceServers()` — fetches STUN (static, from config.json) + TURN (fresh, per-join, from the new endpoint) and merges them; `main.js` now uses this instead of the static `iceServers` array.
- **`.env`**: new `TURN_SECRET` (server-only, must match coturn's `static-auth-secret`). **`public/config.json`**: new `turn: {enabled, host, port}` block (non-secret, safe to expose to the browser).

**Verified working:** booted the server with TURN both disabled (correct 404) and enabled (returned a valid credential set); independently recomputed the HMAC-SHA1 in Python and confirmed it matches the server's output exactly.

## Technology reference (what each piece is and why it's here)

The stack, front to back, with what each module actually does in this project:

| Technology | Role | Why this one |
|---|---|---|
| **[mediasoup](https://mediasoup.org/)** (Node.js + C++ worker) | The SFU itself — routes RTP media between participants server-side. `src/mediasoup/` (WorkerPool, Room, Peer, RoomManager) wraps its API. | Only real Node.js-native SFU; ISC license (permissive, own-the-source); mediasoup was the deciding factor for the whole architecture — see the mediasoup vs LiveKit vs Janus comparison above. |
| **[mediasoup-client](https://github.com/versatica/mediasoup-client)** | Browser-side counterpart to mediasoup — the `Device`/Transport API that negotiates with the server's Router. Wrapped in `public/js/media-client.js`. | Required to speak mediasoup's specific SFU protocol; no substitute without reimplementing WebRTC negotiation by hand. Vendored locally at `public/vendor/mediasoup-client.esm.js` (see below — CDN delivery proved unreliable). |
| **[Socket.io](https://socket.io/)** (server) + **socket.io-client** (browser) | Signaling transport only — room join, transport negotiation, produce/consume messages. Never carries media. Server side in `src/signaling/socketHandlers.js`; client side wrapped in `public/js/socket-client.js`. | Reliable, well-understood WebSocket-plus-fallback library; not something worth hand-rolling for this project. Client also vendored locally now. |
| **[Express](https://expressjs.com/)** | HTTP server: serves `public/` statically, hosts the small REST surface (`/api/rooms`, `/api/turn-credentials`, `/health`). | Standard, minimal, does exactly the one job needed. |
| **[node:sqlite](https://nodejs.org/api/sqlite.html)** | Persistence — `rooms` and `room_events` tables in `src/db/database.js`. Built into Node itself (22.5+), no npm package. | Matches the "our own, vanilla, no ORM" requirement; zero native compilation, one less dependency to manage. Still experimental in Node, hence `--experimental-sqlite` in the npm scripts. |
| **Vanilla HTML5 / CSS / ES modules** | The entire UI — `public/index.html`, `public/css/styles.css`, `public/js/*.js`. Hand-written, no component framework. | Explicit, repeated requirement: no React/Vue/etc, "our own." |
| **[esbuild](https://esbuild.github.io/)** | Build-time only tool (not a runtime dependency) used once to bundle mediasoup-client and socket.io-client from their published npm CJS packages into single-file browser ESM bundles at `public/vendor/*.esm.js`. | Used after two live CDN failures (see "Vendor bundling" below) — bundling once, locally, and checking the result in removed the dependency on any third party's live build pipeline. |
| **[coturn](https://github.com/coturn/coturn)** | TURN relay server for off-LAN connectivity. Runs as its own OS-level service, not an npm package — `deploy/coturn/turnserver.conf` + `deploy/coturn/README.md`. | The standard open-source TURN implementation; nothing Node-specific replaces this, it's a networking-layer service. |
| **`crypto` (Node built-in)** | Signs ephemeral TURN credentials via HMAC-SHA1 in `src/turn.js`, matching coturn's `use-auth-secret` REST API convention. | Built-in, no dependency needed for this. |

### mediasoup architecture deep dive

Two planes: **control (Node.js)** issues commands like `createRouter()`,
`createWebRtcTransport()`; **media (C++)** is a separate process per Worker
that actually forwards RTP packets. JS never touches raw packets — this is
why it's fast, and why a Worker can die independently without taking the
whole server down (`WorkerPool.js`'s `worker.on('died', ...)`).

Four objects, strict containment hierarchy:

- **Worker** — one OS process (`mediasoup.createWorker()`). One per CPU core
  (`WorkerPool.js`, round-robinned across new rooms). The real unit of
  horizontal scaling on a single machine — more workers, more cores doing
  RTP forwarding in parallel. A Worker's failure domain is itself.
- **Router** — lives inside exactly one Worker. **One Router = one Room** in
  this project (`Room.js`'s `init()`). Scoped to a codec set
  (`config.router.mediaCodecs`: VP8, H264, Opus) and is what actually routes
  media between the Producers/Consumers registered on it. Because a Router
  lives on one Worker, a Room's entire routing workload runs on a single CPU
  core — that's the real per-room capacity ceiling (mediasoup supports
  piping between Routers on different Workers via `PipeTransport` for very
  large rooms; not used here yet).
- **Transport** — one ICE/DTLS/SRTP connection between the Router and one
  client. This project uses `WebRtcTransport` only (mediasoup also has
  `PlainTransport` for raw RTP endpoints and `PipeTransport` for
  worker-to-worker links). Each Peer gets two — `sendTransport` and
  `recvTransport` (`Peer.js`) — a Transport is just the pipe; it doesn't
  carry media itself.
- **Producer / Consumer** — the actual tracks. A Producer is created via
  `transport.produce()`, one per track (camera/mic/screen-share are each
  their own Producer). A Consumer is created server-side
  (`Room.consume()`) when another peer wants that Producer's media —
  created **paused** on purpose, so the client finishes setting up its
  `<video>` element before frames arrive (`resume-consumer` in the
  signaling protocol un-pauses it).

Negotiation glue: `router.rtpCapabilities` (Room's supported codecs) is sent
to the client on join; the client's `Device.load()` intersects that with
what the browser itself supports; `router.canConsume({ producerId,
rtpCapabilities })` gate-checks compatibility before every `consume()` call
(see the guard in `Room.js`).

## Features roadmap (CPU-cheap → GPU-dependent)

Ordered roughly by effort/dependency, not by importance. Items near the top
need no new infrastructure; items near the bottom need a decode→process→encode
pipeline (FFmpeg/GStreamer + NVDEC/NVENC) that doesn't exist yet.

| # | Feature | Runs on | Depends on | Notes |
|---|---|---|---|---|
| 1 | **Simulcast — Tier 1: auto-adapt** ✅ **done** | CPU (mediasoup Router) | Nothing new — implemented | `public/js/media-client.js`'s `produceStream()` sends 3 video quality layers (150k/500k/1.2M bitrate); mediasoup's own congestion control forwards the right one per consumer automatically. **Zero server changes needed** — `Room.produce()`/`transport.produce()` already just pass through whatever `rtpParameters` the client negotiates, encodings included. Verified: server boots clean, `/health` responds, no regressions. |
| 1b | **Simulcast — Tier 2: app-directed layer selection** | CPU (mediasoup `consumer.setPreferredLayers()`) | Tier 1 + a "which tile is big / active speaker" UI concept (doesn't exist yet) | New signaling event (`set-consumer-layers`) + client state. Deferred — genuinely separate feature work, not a follow-on tweak. |
| 2 | **Active speaker detection** | CPU (mediasoup `AudioLevelObserver`) | Nothing new | Reads RTP audio levels only, no decoding. Drives a "spotlight current speaker" UI — also what Tier 2 above would key off of. |
| 3 | **Bandwidth estimation / congestion control tuning** | CPU (mediasoup) | Nothing new | `maxIncomingBitrate` already set in `config.js`; more tuning possible as room sizes grow. |
| 4 | **Room-join auth** | CPU (Node/Express) | Nothing new | Already tracked in Open Questions below — not GPU-related, just not built yet. |
| 5 | **Recording** | GPU (NVDEC decode → composite → NVENC encode) | `PlainTransport` pull from mediasoup + FFmpeg/GStreamer pipeline | The phase-2 item already in this doc. NVENC is far more efficient than CPU (x264) encode, so this can run alongside live calls without starving mediasoup's CPU budget. |
| 6 | **Live restreaming/broadcast** (RTMP out to YouTube/Twitch etc.) | GPU (same pipeline as #5, pushed out instead of saved) | Everything in #5 | Turns a room into a one-to-many webinar. |
| 7 | **Server-side background blur/replacement** | GPU (segmentation model inference) | A decode pipeline + a segmentation model | Gives every participant consistent blur regardless of their own device's power. |
| 8 | **Real-time transcription/captions** | GPU (Whisper-class model) | A decode pipeline + audio extraction | 16GB VRAM comfortably fits a solid Whisper model alongside the encode pipeline. |
| 9 | **AI noise suppression** | GPU (RNNoise-class model) | A decode pipeline | Decouples call audio quality from the sending device's own hardware. |
| 10 | **Live translation captions** | GPU (translation model, per-viewer) | Everything in #8 | Natural extension once transcription exists. |

**Caveat worth confirming before planning around #5–7 running many rooms at
once:** NVIDIA has historically capped concurrent NVENC sessions on
consumer GeForce cards (vs. unlimited on workstation/Quadro cards). This has
loosened on recent driver/architecture generations, but the current limit
for the 5060 specifically should be confirmed before assuming many
simultaneous recording/composite pipelines are viable — it would cap how
many rooms can be recorded concurrently, not whether recording works at all.

## HTTPS / secure context (required for phone or off-network testing)

Discovered while planning the phone-invite test: browsers require a **secure
context** (HTTPS, or specifically `localhost`) before allowing camera/mic
access at all — plain HTTP silently fails `getUserMedia` on any device other
than `http://localhost`. This applies whether the device is on the home LAN
or the open internet; it's independent of the TURN/port-forwarding work
above.

**Built and verified (not just written):**
- `scripts/generate-cert.js` — generates a self-signed cert via the
  `selfsigned` npm package (pure JS, no native compile — same "no native
  build tools required" bar as everything else in this project), covering
  `localhost`, `127.0.0.1`, and every LAN IPv4 address the machine has.
  Actually ran it: produced a real, valid PEM cert with the correct Subject
  Alternative Names (confirmed via `openssl x509 -text`).
- `src/server.js` now conditionally starts `https.createServer` when
  `certs/cert.pem` + `certs/key.pem` exist, falling back to plain HTTP with
  an explicit console warning otherwise. Both paths were actually booted and
  tested: with a cert present, the server served real TLS (a plain HTTP
  request to the same port was flatly rejected, confirming it's HTTPS-only,
  not accepting both); with no cert, it cleanly falls back to HTTP and logs
  the warning telling you to run `npm run generate-cert`.
- New npm script: `npm run generate-cert`.

Each new device will show a one-time "not secure" browser warning for the
self-signed cert — expected, click through it once per device. For a real
public deployment (not just LAN testing) behind an actual domain, swap in a
real cert (Let's Encrypt, or a reverse proxy like Caddy terminating TLS) —
same file paths, no code change needed.

## Off-network testing / invite links

To test with more than the people physically in the house, three separate
things are needed:

**Built (code, done):**
1. **HTTPS** — see section above. Required or `getUserMedia` fails outright on any non-localhost device, phone included.
2. **Shareable invite links.** `public/js/main.js` reads `?room=xyz` from the URL on page load and prefills the room id, and once you've joined, it updates the address bar to that same `?room=` URL and shows a copyable invite link (`ui.js`'s `showInviteLink()`) — so instead of telling someone a room id to type in, you send them a link that drops them straight into the room. Verified: the new HTML elements are actually served by the real running server, and a `?room=` URL correctly resolves to the page (Express serves `index.html` regardless of query string, so client-side URL parsing handles the rest).

**Not code — network setup, still pending:** none of this is reachable from
outside the house yet. This is item 3 and the real remaining gate:
3. **Off-LAN media routing:**
- **Signaling** (HTTP join messages) is easy to expose — forward the app's
  port (3000) on the router.
- **Media** (actual audio/video, WebRTC/UDP) does **not** ride over that same
  path and is the hard part. It needs either a direct route to mediasoup's
  UDP port range (forward `MEDIASOUP_MIN_PORT`–`MEDIASOUP_MAX_PORT`, set
  `MEDIASOUP_ANNOUNCED_IP` to the public IP), or — for anyone behind a
  stricter NAT/firewall than that allows — the TURN relay from the "TURN
  setup" section above. **coturn is built and documented but not yet
  actually installed on the desktop** — that's the real blocker for inviting
  real outside participants, not the invite-link feature itself.

Sequence to actually get a working outside invite: **run `npm run
generate-cert` (done, just needs running on the desktop)** → install coturn
for real (`deploy/coturn/README.md`) → forward the app port + mediasoup UDP
range on the router → then invite links are genuinely useful.

## UI gap found and fixed: peers were invisible without media

Running the load test against a real browser tab surfaced a genuine UX gap:
the client only rendered a tile in reaction to actual video arriving
(`new-producer`). A peer who joined but never called `produce` — exactly
what the load-test harness does, and also true of a real peer still setting
up their camera — was completely invisible, no indication they were even in
the room. This is why running the load test against a browser tab open on
`load-test-room` showed nothing, correctly, and prompted this fix.

**Built and verified for real:** `join-room`'s response now includes
`peers`: the roster of who's already in the room (`Room.getPeerList()`,
new). `ui.js`'s `addTile()`/`updateTile()` now support a placeholder
("ghost") state — initials + "no video yet" — for a stream-less tile, and
cleanly upgrade to real video later via `.has-video` CSS class toggling.
`main.js` renders the initial roster as ghost tiles on join, and adds one
immediately on every `peer-joined` event, rather than waiting for media.

Verified with a real two-client test (not just code review): connected two
real Socket.io clients as "Alice" then "Bob" against the actual running
server — confirmed Alice's join response has an empty `peers` array (she's
first), and Bob's join response correctly includes
`[{socketId, displayName: "Alice"}]`.

Side benefit: tiles now show actual display names instead of raw socket
ids, for both ghost and real-video tiles (`main.js` now tracks a
`peerNames` map).

## Real-media load test — Tier B, Option A: PlainTransport (built and verified)

The signaling-only load test above can't measure real RTP-forwarding load.
This closes that gap using mediasoup's own officially-documented escape
hatch for injecting real media without a full WebRTC/ICE/DTLS handshake:
**`PlainTransport`** — plain UDP, no encryption negotiation, just RTP.

**What was built:**
- `Room.createPlainProducer()` — creates a `PlainTransport` (`comedia: true`,
  auto-detects the sender's ip:port from the first packet) and a Producer
  fed by an external RTP source. New signaling event `create-plain-producer`.
- `Room.createPlainConsumer()` — the symmetric consume-side path, pushing a
  Consumer's RTP to an arbitrary external UDP listener instead of a WebRTC
  client. New event `create-plain-consumer`.
- `scripts/synthetic-producer-plain.js` — joins a real room, declares VP8
  `rtpParameters` (payload type + ssrc), gets back the UDP port mediasoup is
  listening on, then spawns **real ffmpeg** (`testsrc` lavfi source ->
  `libvpx` encode -> RTP muxer with matching payload type/ssrc) pointed at
  that port. `npm run synthetic-producer -- --room <id> --duration <seconds>`.
- Existing browser client code needs **zero changes** — `new-producer` is
  broadcast exactly like a real `produce()`, so `main.js`'s existing
  `consume()`/`media-client.js` flow picks it up unmodified. A real browser
  tab on the same room should show the actual moving ffmpeg test pattern.

**Verified for real, two independent ways — not just "the script exited 0":**
1. mediasoup's own `producer.getStats()`, checked 4s into a run: **124
   packets, 118,681 bytes received** — confirms the C++ media engine itself
   ingested real RTP from ffmpeg.
2. A genuinely independent witness: the test script also opens a plain
   Node `dgram` UDP socket, asks the server to create a second
   `PlainTransport` that *consumes* the same producer and pushes its RTP to
   that socket, and counts bytes arriving there — with zero involvement
   from mediasoup's own stats reporting. Result over a 12s run: **201
   packets, 227,804 bytes received**. This proves the full
   produce -> Router -> consume forwarding path actually works, confirmed
   by code that has no way to lie to itself the way trusting a single
   self-reported stat might.

This is real, measurable RTP load on the actual mediasoup Router — the
thing the original signaling-only harness explicitly could not test.

## Real-media load test — Tier B, Option B: full WebRTC via werift (not attempted)

The originally-discussed alternative — driving a real ICE+DTLS+SRTP
handshake from Node via `werift`, matching what a real browser's
`mediasoup-client` does exactly — was evaluated and **deliberately not
attempted**, for a specific reason rather than by default: there's no
official reference implementation for wiring werift to mediasoup's specific
ORTC-style transport-parameter protocol (mediasoup-client's browser
"Handler" classes do this via real `RTCPeerConnection` internals, which
werift would need to replicate exactly — SDP munging, DTLS fingerprint
exchange, SRTP key derivation — with no working example to build from). One
early community project (`mediasoup-client-node`) exists but is
experimental and unverified here. Given PlainTransport already delivers the
actual goal — real, independently-verified RTP load on the real Router —
with an officially-supported, low-risk API, the werift path was judged not
worth the added fragility for the marginal gain of "matches a browser's
handshake exactly" (which mostly matters for testing ICE/DTLS negotiation
itself, not RTP-forwarding capacity). Left as a genuine open item if a
future need specifically requires testing the WebRTC handshake path itself,
not just RTP-forwarding load.

## Load-test harness (built) — and a real capacity ceiling it found

Built `scripts/load-test.js`, per the idea borrowed from smoke's
`Media.pattern()` above. Connects N real Socket.io clients to the actual
running server and drives them through the real signaling sequence
(`join-room` -> `create-transport` x2 -> `get-producers`) — the same path
`public/js/main.js` uses. `npm run load-test -- --peers <n> --room <id>
--stagger <ms> --hold <seconds> [--insecure]`.

**Explicit scope, stated in the script's own header comment:** this does
NOT send real audio/video — no Producer is ever created, since that needs a
real DTLS+ICE handshake and RTP encoder (a real WebRTC stack: a browser, or
a Node library like `werift`). What it *does* exercise for real: mediasoup
Worker/Router/Peer/Transport creation, and critically, **real UDP port
allocation** — each `WebRtcTransport` claims a real port on creation
regardless of whether a client ever finishes the handshake. It does not
measure RTP-forwarding CPU/bandwidth load; that's the still-unbuilt "Tier B"
described above.

**Actually run against the real server, not just written:**
- 10 peers: 10/10 succeeded, ~5-40ms per signaling step.
- 60 peers, default `maxParticipantsPerRoom: 12`: 12 succeeded, 48 failed
  with `room is full` — confirms the app-level room cap works as intended,
  found via the harness rather than by inspection.
- 60 peers, cap temporarily raised to 200 (to isolate the *next* ceiling):
  **exactly 50 succeeded, peer 51 failed with mediasoup's own error** —
  `no more available ports [protocol:udp, ip:'0.0.0.0', numAttempt:101]`.
  This matches the math exactly: the default `MEDIASOUP_MIN_PORT`–
  `MEDIASOUP_MAX_PORT` range (`40000`–`40100`) is 101 ports, each peer's
  send+recv transport pair claims 2, so ⌊101/2⌋ = 50. Not a guess — mediasoup
  itself reported exhausting the allocator at that exact number.

**Actionable finding, not yet applied:** the current `.env.example` port
range (101 ports) hard-caps the *entire server* — across all rooms combined
— at ~50 concurrent peers, regardless of CPU/bandwidth. Widening
`MEDIASOUP_MIN_PORT`/`MEDIASOUP_MAX_PORT` (e.g. to a few thousand ports) is
a one-line `.env` change with no code change needed, and should happen
before any real capacity planning past 50 total concurrent participants
server-wide.

## Related project reviewed: sinclairzx81/smoke

[github.com/sinclairzx81/smoke](https://github.com/sinclairzx81/smoke) — reviewed
as a possible reference/alternative. **Verdict: not a fit for the core
architecture, but has one concrete idea worth borrowing.**

**What it is:** an MIT-licensed TypeScript library that reshapes raw WebRTC
into familiar server-style APIs — `Http.listen()`/`Http.fetch()`,
`Net.listen()`/`Net.connect()` (TCP-like sockets over RTCDataChannel), and
`Media.listen()`/`Media.send()` for streaming a `MediaStream`. The pitch: a
browser tab can *be* a web server, another tab can `fetch()` it directly, no
cloud backend needed for app logic — only a lightweight signaling "Hub" for
the initial ICE/SDP handshake (a `Private` Hub using `BroadcastChannel`,
same-browser-only; a `Public` WebSocket Hub for real cross-device use is
listed in their README as still pending/unimplemented).

**Why it's not a fit here:** Smoke's `Media` API is **pure mesh**, not an
SFU — `Media.send()` opens one direct peer connection per recipient, no
server-side fan-out. Structurally identical to the "zoom-clone" GitHub repos
this project rejected at the very start (see top of this doc) — same N-1
upload-per-sender ceiling, same reason it caps out around 3-4 people. It
does not solve, and doesn't attempt to solve, the >5-participant problem
mediasoup was specifically chosen to solve. It's also still bound by the
same secure-context (HTTPS/localhost) rules as this project — nothing about
Smoke's approach bypasses that.

**What's genuinely worth taking from it — not code, just the idea:**
`Media.pattern()` — a synthetic test-pattern `MediaStream` generator, used
for testing live media without a real webcam. Directly applicable to our own
multi-participant load testing (the earlier discussion of testing >5 users
without gathering 5 physical devices): a fake producer that generates a
synthetic video track (e.g. an animated `<canvas>` captured via
`canvas.captureStream()`, or `OfflineAudioContext` for fake audio) can join
a room the same way a real browser would, letting us script N simulated
participants against the real mediasoup backend and find the real capacity
ceiling — CPU, bandwidth, or otherwise — without needing N physical devices
or people. Not yet built; a natural companion to the load-test harness idea
raised earlier in this conversation.

## Full resolution, independently verified through three rounds

Complete arc, each round independently re-verified rather than trusted from
summary alone:

- **`b9e9190`** — initial fork with the original relay fix (Issue found
  jointly: client never persisted allocation state).
- **`c10d298`** ("Honest protocol: no fakes, no silent errors;
  Node-convention callbacks") — fixed the two issues from `errors.md`
  (callback-fires-on-send footgun; undocumented `allowLoopback`). Verified
  live: `allocate`/`createPermission` callbacks now genuinely wait for a
  real response (~8ms round trip observed), carry the actual message, and a
  bonus fix landed matching the commit's own theme — ALLOCATE no longer
  confirms a placeholder relay address if nothing actually bound (rejects
  508 instead).
- **This verification pass surfaced a new gap** (`errors-2.md`):
  `handle_create_permission`/`bind_channel` discarded `add_permission`'s
  return value and sent STUN success unconditionally, so a blocked peer
  (loopback/multicast, or a future hook inconsistency) got a genuinely-
  confirmed-but-fake success — more consequential once Issue 1 was fixed,
  since callers can no longer chalk up a bad result to "the callback lies
  anyway."
- **`6434945`** ("No silent permission success: blocked peers now surface
  as 403") — fixed cleanly: `handle_create_permission` now rejects the
  whole request with 403 if any peer is blocked; `bind_channel` rolls back
  the channel registration it had already made before discovering the
  block, rather than leaving orphaned state; `handle_channel_bind` checks
  `is_blocked_peer` up front so blocked-peer correctly returns 403 while
  genuine binding conflicts (range, rebind) still return 400 per RFC 8656
  §12.2.

**Verified independently, live, on the exact pushed commit** — not just
the summary: blocked server (`allowLoopback` unset) → both
`createPermission` and `channelBind` correctly return `err.code === 403`;
allowed server (`allowLoopback: true`) → both succeed cleanly; full
produce→permission→relay path re-run as a regression check → still works,
real data received.

**No further issues found.** Three rounds of "fix → independently
re-verify → find the next real gap" landed on a version that's now been
checked from multiple angles: the original relay bug, the callback
contract, and the silent-success edge case it exposed.

## Independent re-verification once the repo went public (with a self-correction)

Once `markalanhayton/isomorphic-turn` went public, cloned and independently
re-tested it directly (not just read the summary) — same standard applied
throughout this project.

**Found real new scope beyond the original bug-fix task:** two entirely new
subsystems not in the original evaluation — mDNS candidate resolution/concealment
and UPnP/NAT-PMP/PCP gateway port-mapping (~1,800 additional lines,
`src/ice_mdns.js` + `src/ice_portmap.js`, neither existed in
`colocohen/turn-server`'s roadmap). Real and substantial; worth being aware
this is more than "fix one bug" now.

**False alarm, corrected:** first independent relay test (my own script,
loopback peer, no special config) failed — same symptom as the original
bug. Confirmed it wasn't sandbox networking (raw UDP loopback sanity-checked
fine). Instrumented `session.js` the same way as the original investigation
and traced it precisely to `add_permission` returning `false`. **Root
cause: `is_blocked_peer("127.0.0.1")` correctly returned `true`** — this is
the library's own documented CVE-2020-26262 loopback/multicast peer-blocking
protection, working as designed, not a bug. My test used a loopback address
as the simulated "external peer," which is exactly the scenario that
protection exists to block. Re-ran with the real, documented
`allowLoopback: true` option (found in `session.js`'s own option parsing) —
**passed cleanly on the exact same commit** (`b9e9190`): real
`add_permission`, real `beforeData` firing with genuine peer info, real
data received client-side. Independently confirmed the fix is real, on the
actual pushed commit, using a test the user hadn't seen in advance.

**Retracted the false alarm explicitly and took the correction on record** —
this is exactly the standard applied to the library itself: verify before
concluding, and correct visibly when the verification was wrong.

**Still true and worth carrying forward (not a bug, a usage note):**
`send_client_request`'s callback fires on request *send*, not on a
confirmed server response — consistent with the user's own documented
caveat ("client request callbacks fire when the request is sent — wait for
the `:success` events"). `src/embeddedTurnServer.js`'s integration code
should be written with this in mind if it ever relies on request callbacks
rather than `:success`/`:error` events for anything consequential.

**Net assessment, updated:** the core relay fix holds under independent
re-verification. The new mDNS/port-mapping scope hasn't been independently
verified by this project and isn't currently used by
`embeddedTurnServer.js`'s config (which only touches `auth`/`relay`/basic
limits) — low risk as unused surface area, but worth knowing it's there.

## Evaluated: colocohen/turn-server (Node-native TURN) — real bug found, not adopted

User asked whether a Node.js-native TURN server could replace eturnal (better
fit architecturally — embeddable directly in our own process instead of a
separate Erlang service). Searched for alternatives first: confirmed via
GitHub Topics that no other credible option exists — `node-turn` is
5-6 years unmaintained (confirmed via multiple sources including
`turn-server`'s own comparison table), and nothing else on GitHub Topics is
a real TURN server implementation, just unrelated apps that *use* one.

**`colocohen/turn-server`** looked genuinely promising on paper: pure JS,
ESM, embeddable, Apache-2.0, claims full RFC 8656 coverage, and — same
caution flag as werift earlier — is solo-maintained, 8 commits, 1 star,
README states "Active development. APIs may change before v1.0. Use at your
own risk." Applied the same bar as the werift decision rather than getting
swayed by a well-written README.

**Actually installed and tested it for real** (not just read the docs):
- Auth + allocate: **works**. Real HMAC-SHA1 TURN REST API credentials (same
  scheme as `src/turn.js`), real allocate request, real relay address
  returned.
- CreatePermission: **appears to work** — client receives a genuine success
  response.
- **Actual data relay: broken.** Sent a real UDP packet from an independent
  peer socket straight at the allocated relay address (multiple times, with
  generous delays to rule out timing) — it never reached the client. The
  `beforeData` hook that should fire on that path never fired.
- **Root-caused, not just observed**: patched the library's own source
  in-place with debug logging at `add_permission()`/`has_permission()`. Found
  that `add_permission()` — the exact function `handle_create_permission`
  calls — **never fires** despite the client receiving a successful
  response, while `has_permission()` (called from the relay socket's inbound
  packet handler) reads a permanently empty permission set. This points to
  the control-plane connection and the relay socket operating on two
  different session/context instances that don't share state — an
  architectural bug, not a one-line fix.

**Decision: not adopted.** Recommended against sinking further effort into
patching unfamiliar ~10,000-line session/routing code for a component where
a silent failure means real calls just don't connect. Sticking with
eturnal — proven, production-grade, and already independently verified
byte-for-byte compatible with our credential generation.

**Follow-up investigation (deeper root cause found):** user asked to
attempt a real fix. Cloned the actual git repo (not just the npm tarball)
to trace with matching source. Placed an unconditional debug log as the
literal first line of `handle_create_permission` — the server-side function
that must run for a CreatePermission request to be real. **It never printed
at all**, on any run, yet the client's `createPermission()` callback still
reported success (`err: null`). This is a more serious finding than the
initial one: it's not a subtle state-desync between two session objects —
**the client library is resolving `createPermission()` as successful without
the server ever actually processing the request.** The "success" is
fabricated client-side, not derived from a real server response.

**Final decision: not adopted, and not worth attempting a fix.** A bug where
a security-relevant operation (granting TURN relay permission) can report
success without server-side validation ever running isn't a narrow thing to
patch — it calls into question whether the client/server response-matching
logic can be trusted elsewhere in the ~10,000-line codebase too. That's a
different, much larger audit than "find and fix one function." Sticking
with eturnal.

## Resolution: colocohen/turn-server fixed and adopted as the primary TURN server

Continuing directly from the evaluation above. User took on the fix
themselves rather than accepting the "not adopted" conclusion — cloned the
repo and did real, substantive debugging.

**Root cause, more precisely than what was found together:** the client
never persisted allocation state locally (`context.allocation` stayed null
client-side) — per RFC 8656 §12.2/§13 the client must maintain this state
from the ALLOCATE response. Without it, subsequent operations
(permission/channel calls) silently no-op instead of sending real requests
or erroring — which is exactly why the earlier joint debugging found
`handle_create_permission` never entered server-side, while the client
still reported fake success.

**Verified independently by the user, not just claimed:**
- A real bidirectional relay test: `PERMISSION OK`, `CHANNEL OK`,
  `beforeData` firing with real inbound peer info (the exact hook that
  never fired during the original evaluation), `CLIENT RECEIVED:
  PEER-TO-CLIENT` confirming a full peer → relay → client round trip,
  including a real channel bind (not just plain permissions).
- Full test suite pass across **every transport** (UDP, TCP, TLS,
  WebSocket, DTLS) — not just the one that was originally broken.
- **Six additional real bugs found and fixed** beyond the one this project
  found together, each grounded in a specific RFC section:
  1. `turns:` TCP dialed plaintext instead of TLS (RFC 8656 §4.1)
  2. Inbound ChannelData silently dropped — the client-side allocation/channel
     state bug (RFC 8656 §12.2/§13) — this is the one found jointly
  3. SASLprep was NFKC-only, didn't strip soft hyphen etc. (broke RFC 5769 §2.4)
  4. IPv6 relay requests answered `508` instead of the correct `440`
     Address Family not Supported (RFC 6156 §4.1.1)
  5. RFC 6062 TCP relay: Send/ChannelData to TCP allocations dropped
     entirely (no relay socket), a spurious duplicate 447 after connection,
     `connect:*` events never forwarded — root-caused via their own
     testing tool's false-positive: client callbacks fire on request
     *sent*, not on confirmed success, which is what masked bug #5
  6. Server stats corrupted on rejected allocations (decremented without
     having incremented)
  7. TLS client sent a raw IP literal as SNI (triggers Node's DEP0123 warning)
- RFC 5769 test vectors: 22/22 passing, including the RFC 8489 B.1 SHA-256
  vector reproduced byte-for-byte per Erratum 6268.

**Decision reversed from the original evaluation: adopted.** The original
hesitation was specifically "we don't know what else might be broken in
code we don't understand" — that concern is substantially reduced by this
level of demonstrated ability to actually diagnose and correctly fix this
codebase's real failure modes, not just patch around a symptom.

**Integrated into the project** (fork: private repo,
[markalanhayton/isomorphic-turn](https://github.com/markalanhayton/isomorphic-turn)):
- `package.json` — new dependency `"turn-server": "github:markalanhayton/isomorphic-turn"`.
  **Not yet pinned to a specific commit** — should be, once the fork
  stabilizes, for reproducibility (a mutable branch reference means a
  future `npm install` could pull in an unintended later change).
- `src/embeddedTurnServer.js` (new) — starts the TURN server in-process
  alongside mediasoup, no separate service. Uses the same REST API
  credential scheme already in `src/turn.js` (zero changes needed there —
  confirmed by design, the whole point of that convention is
  implementation-agnosticity).
- `src/config.js` — new `turnListenPort`/`turnRelayMinPort`/`turnRelayMaxPort`
  settings, read from `.env` (new `TURN_LISTEN_PORT`,
  `TURN_RELAY_MIN_PORT`/`TURN_RELAY_MAX_PORT` variables).
- `src/server.js` — starts the embedded TURN server alongside mediasoup
  workers when `turn.enabled` is true.
- Verified the exact `RelayOptions` shape (`portRange: [min, max]` — a
  tuple, not separate min/max fields as first assumed) against the public
  package's actual `index.d.ts` before wiring it in, rather than guessing.

**Honest limitation on this integration work specifically:** the fork lives
in a private GitHub repo, so unlike everything else in this project, this
integration could **not** be independently installed and tested from this
side — no access to clone or install a private repo without the user's own
credentials. The code above is written carefully against the documented
API (verified independently for the parts that matched the public
package), but should be treated as "should be correct" rather than
"verified," until run for real.

**Recommended before fully committing (from the pre-agreement, still
open):**
1. Contribute the fix upstream as a PR to `colocohen/turn-server` — gets a
   second set of eyes from someone with deeper context on the codebase, and
   avoids permanently maintaining a silent fork
2. Pin `package.json`'s dependency to an exact commit SHA, not a mutable
   branch reference
3. One more integration-level test specifically through this project's own
   `/api/turn-credentials` flow with `iceTransportPolicy: 'relay'` forced,
   not just the standalone protocol test scripts — this is the test that
   actually matters for the app's real use case

`deploy/eturnal/` and `deploy/coturn/` are kept as documented fallbacks —
cost nothing to keep, already fully built/verified, useful if the embedded
path ever needs a working comparison point.

## TURN on Windows: pivoted from coturn to eturnal (built)

The original TURN plan assumed Docker or WSL2 for coturn — neither is
available on this desktop (confirmed: no Docker Desktop, Windows-native
only). Researched coturn's native Windows story first: it has no clean
install path (effectively a from-source Cygwin build per available
references), not worth the fragility.

**Pivoted to eturnal** — a modern STUN/TURN server that ships an actual
Windows installer (confirmed via its own GitHub releases and changelog,
which includes Windows-specific fixes like explicit IPv4 listener handling
since `"::"` doesn't create a dual-stack socket on Windows). Critically,
**eturnal implements the identical TURN REST API credential scheme**
already built into `src/turn.js` (`username = expiry:label`,
`credential = base64(HMAC-SHA1(secret, username))`, per
draft-uberti-behave-turn-rest-00) — confirmed by reading eturnal's own
documentation, not assumed. This means **zero application code changes**
were needed; only the TURN server deployment differs from the coturn docs.

**Built:**
- `deploy/eturnal/eturnal.yml` — config template with the Windows-specific
  explicit-IPv4-listener fix already applied, and the same
  `relay_ipv4_addr`/port-range/`blacklist_peers` hardening as the coturn template.
- `deploy/eturnal/README.md` — full Windows walkthrough: download installer
  from GitHub releases, edit config, start the service, Windows Firewall
  rules, router forwarding, verification via the same trickle-ICE test page
  approach as the coturn docs.
- `src/turn.js`'s doc comment updated to reflect the convention is shared
  by both coturn and eturnal, not coturn-specific.
- README.md and `.env.example` updated to route Windows users to eturnal,
  Linux/Docker users to the original coturn docs (kept, still valid for a
  future cloud/Linux deployment).

**Verified for real, not just documented:** booted the real server with
`TURN_SECRET` set and `turn.enabled: true`, hit the real
`/api/turn-credentials` endpoint, got back a real generated credential
(`username: "1787361797:peer"`, a real HMAC credential), then **independently
recomputed the same HMAC-SHA1 in Python from scratch** using the exact
formula eturnal's documentation describes — the two values matched
byte-for-byte. This confirms genuine compatibility, not just "the docs say
it should work."

**Still pending (real hardware, not code):** actually downloading and
installing eturnal on the desktop, and running the trickle-ICE verification
against the live relay.

## Milestone: first confirmed real 2-person video call ✅

Desktop (`https://localhost:3000`) + phone (`https://192.168.68.102:3000`,
same WiFi), `MEDIASOUP_ANNOUNCED_IP` set to the real LAN IP, self-signed
cert accepted on both. **Confirmed: real live video from both devices**,
not just presence/placeholder tiles. This is the first end-to-end
confirmation that the actual mediasoup SFU media path works on real
hardware over a real network, not just in signaling tests — everything
built up to this point (mediasoup backend, vanilla ESM frontend, HTTPS,
ghost-tile presence, load testing) was leading to this.

## Open questions / next steps
- [x] Scaffold Node backend: mediasoup workers/routers, room management, producer/consumer signaling
- [x] Rebuild on vanilla HTML5/ESM/CSS/JSON/SQLite stack (v0.2)
- [x] Confirm `npm install` + server boot on Node 22 (worked, prebuilt binary, no compile needed)
- [x] Set up coturn for NAT traversal beyond the LAN (v0.3 — config template + credential generation done; actual coturn install/router forwarding still needs doing *on the desktop*, since that's real hardware/network access I don't have)
- [x] Simulcast Tier 1 implemented (auto-adapt, no server changes needed) — code-verified (server boots clean, produce() confirmed generic), not yet confirmed with a real multi-quality-network test
- [x] Invite-link feature (`?room=` URL prefill + shareable link on join) — implemented and verified serving correctly
- [x] HTTPS support for non-localhost devices (self-signed cert via `npm run generate-cert`) — implemented, actually generated a real cert, and booted the server in both HTTPS and HTTP-fallback modes to confirm both work correctly
- [x] Build a synthetic-participant load-test harness (idea borrowed from smoke's `Media.pattern()` — fake video/audio tracks join real rooms) — **done**: `scripts/load-test.js`, actually run against the real server, found the real ~50-peer port-range ceiling (see "Load-test harness" section above)
- [x] UI gap fixed: peers now show a placeholder tile on join, not just when they send media (found via running load-test against a real browser tab) — verified with a real two-client roster test
- [ ] Widen `MEDIASOUP_MIN_PORT`/`MEDIASOUP_MAX_PORT` in `.env` past the default 101-port range — currently hard-caps the whole server at ~50 concurrent peers regardless of CPU/bandwidth, confirmed via load test
- [x] Build the real-media "Tier B" load test — **done via PlainTransport** (`scripts/synthetic-producer-plain.js`), verified two independent ways (mediasoup's own stats + a separate plain UDP witness socket, both confirming real non-zero RTP flow). Full WebRTC-handshake version via `werift` deliberately not attempted — see "Real-media load test — Tier B, Option B" above for why.
- [ ] Open a real browser tab on a room while running `npm run synthetic-producer` to confirm the moving test pattern actually renders (code path is unmodified from the normal consume flow and should work, but hasn't been eyeballed in an actual browser yet)
- [x] Install coturn for real on the desktop — **superseded**: pivoted to eturnal for Windows (no Docker/WSL available); config + credential compatibility built and verified (byte-for-byte HMAC match) — see "TURN on Windows" section above. Actually downloading/installing eturnal on the real desktop still pending.
- [x] Embedded TURN server (patched turn-server fork) integrated as the primary path — `src/embeddedTurnServer.js`, `src/server.js`, `src/config.js`, `.env.example` all updated; syntax-checked, but **not yet run** (private repo, needs the user's own machine)
- [ ] Run `npm install` on the desktop (needs GitHub auth for the private fork) and confirm the embedded TURN server actually boots
- [ ] Run the full integration test: real call through this project's `/api/turn-credentials` flow with `iceTransportPolicy: 'relay'` forced, not just the standalone protocol test scripts
- [x] Pin `package.json`'s turn-server dependency to an exact commit SHA — **done**: pinned to `6434945`, the fully verified commit (three rounds of fix → independent re-verify, see "Full resolution" section above)
- [ ] Consider opening a PR upstream to `colocohen/turn-server` with the fixes
- [ ] Download and install eturnal on the desktop (`deploy/eturnal/README.md`) — now a documented fallback, not the primary path; still worth having as a comparison point
- [ ] Forward router ports: app port (3000) + mediasoup UDP range + coturn's ports, for real off-LAN participants
- [x] Run the two-tab local call test on the actual desktop — **confirmed, real video, desktop + phone** (see Milestone above)
- [x] Run `npm run generate-cert` on the actual desktop and confirm a phone/other device can load the page — **confirmed working**
- [x] Determine `MEDIASOUP_ANNOUNCED_IP` for the desktop — confirmed: real LAN IP `192.168.68.102` (the `172.21.192.1` virtual adapter IP was correctly identified and avoided)
- [ ] Forward router ports for eturnal (3478 UDP/TCP + relay range) and verify a real off-LAN join (trickle-ICE test, then a real cellular-network test)
- [ ] Add room-join auth (SQLite `room_events` gives an audit trail but no gate yet)
- [ ] Decide max participants per room for capacity planning (currently a placeholder `12` in `public/config.json`)
- [ ] Phase 2: recording/compositing using NVENC on the 5060

## Status
Architecture + library decided (mediasoup, ISC license). Stack rebuilt
(v0.2): vanilla HTML5/ESM/CSS frontend, JSON shared config, node:sqlite
persistence. TURN groundwork built and verified (v0.3): coturn config
template, ephemeral credential generation, wired end-to-end through server
and client — coturn itself still needs to be installed on the actual
desktop. HTTPS, invite links, simulcast Tier 1, ghost-tile presence, and
both load-testing tiers (signaling-only and real-RTP via PlainTransport)
built and verified. **Milestone reached: real 2-person video call confirmed
working end-to-end on real hardware (desktop + phone, real WiFi, real
HTTPS, real mediasoup SFU routing)** — this was the core goal the whole
project has been building toward, and it works. Next: install coturn for
real (for off-LAN participants), then widen the port range past ~50 peers,
then room-join auth.
