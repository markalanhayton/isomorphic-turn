import { IceAgent } from 'file:///D:/Projects/isomorphic-turn/index.js';

let failures = 0;
let pending = 2;
const ok = (n, c, x) => { console.log((c ? 'PASS' : 'FAIL'), n, x || ''); if (!c) failures++; };
const done = () => { if (--pending === 0) { console.log(failures === 0 ? 'ALL DEEP-ICE TESTS PASSED' : failures + ' FAILURES'); process.exit(failures === 0 ? 0 : 1); } };

/* ============ 1. ICE restart (RFC 8445 §9) ============ */
{
  const a1 = new IceAgent({ mode: 'full', controlling: true, trickle: true, includeLoopback: true, iceServers: [] });
  const a2 = new IceAgent({ mode: 'full', controlling: false, trickle: true, includeLoopback: true, iceServers: [] });
  a1.on('candidate', (c) => { if (c) a2.addRemoteCandidate(c); });
  a2.on('candidate', (c) => { if (c) a1.addRemoteCandidate(c); });
  a1.setRemoteParameters({ ufrag: a2.localParameters.ufrag, pwd: a2.localParameters.pwd });
  a2.setRemoteParameters({ ufrag: a1.localParameters.ufrag, pwd: a1.localParameters.pwd });
  let gotBefore = false, gotAfter = false;
  a2.on('packet', (buf) => {
    const s = buf.toString();
    if (s === 'before-restart') gotBefore = true;
    if (s === 'after-restart') gotAfter = true;
  });
  a1.on('statechange', (s) => {
    if (s === 'connected' && !a1._restarted) {
      a1._restarted = true;
      a1.send(Buffer.from('before-restart'));
      setTimeout(() => {
        const { ufrag, pwd } = a1.restart();
        ok('restart returns new credentials', !!ufrag && !!pwd && ufrag !== a2.localParameters.ufrag, ufrag);
        a2.setRemoteParameters({ ufrag: a1.localParameters.ufrag, pwd: a1.localParameters.pwd });
        for (const c of a1.localCandidates) a2.addRemoteCandidate(c);
        a1.gather();
        a2.gather();
        setTimeout(() => {
          a1.send(Buffer.from('after-restart'));
          setTimeout(() => {
            ok('data flowed before restart', gotBefore);
            ok('data flows after restart', gotAfter);
            ok('agent reconnected after restart', a1.state === 'connected', a1.state);
            done();
          }, 2000);
        }, 2000);
      }, 500);
    }
  });
  a1.gather(); a2.gather();
}

/* ============ 2. Lite vs Full (RFC 8445 §2.4) ============ */
{
  const full = new IceAgent({ mode: 'full', controlling: true, trickle: true, includeLoopback: true, iceServers: [] });
  const lite = new IceAgent({ mode: 'lite', controlling: false, trickle: true, includeLoopback: true, iceServers: [] });
  full.on('candidate', (c) => { if (c) lite.addRemoteCandidate(c); });
  lite.on('candidate', (c) => { if (c) full.addRemoteCandidate(c); });
  full.setRemoteParameters({ ufrag: lite.localParameters.ufrag, pwd: lite.localParameters.pwd });
  lite.setRemoteParameters({ ufrag: full.localParameters.ufrag, pwd: full.localParameters.pwd });
  let liteGot = false;
  lite.on('packet', (buf) => { if (buf.toString() === 'lite-test') liteGot = true; });
  full.on('statechange', (s) => {
    if (s === 'connected' && !full._liteSent) {
      full._liteSent = true;
      ok('full-lite ICE connected', true);
      full.send(Buffer.from('lite-test'));
      setTimeout(() => {
        ok('lite agent received data', liteGot);
        done();
      }, 2000);
    }
  });
  full.gather(); lite.gather();
}

setTimeout(() => { console.log('TIMEOUT'); process.exit(2); }, 30000);