// Headless check for the Privacy Shield WebRTC wrapper (PRIVACY_SHIELD_SCRIPTLET in src/https.rs).
// No dependencies. Run: node tests/js/privacy_shield.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SRC = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'https.rs'), 'utf8');
const m = /const PRIVACY_SHIELD_SCRIPTLET: &str = r#"<script[^>]*>([\s\S]*?)<\/script>"#;/.exec(SRC);
if (!m) { console.log('FAIL could not extract PRIVACY_SHIELD_SCRIPTLET'); process.exit(1); }
const SCRIPT = m[1];

let failed = 0;
const check = (n, c) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}`); if (!c) failed++; };

function makeEnv() {
  const seen = [];
  class FakeRTC {
    constructor(cfg) { seen.push(cfg === undefined ? undefined : JSON.parse(JSON.stringify(cfg))); this.listeners = []; this.added = []; }
    addEventListener(t, fn) { this.listeners.push([t, fn]); }
    fire(cand) { for (const [t, fn] of this.listeners) if (t === 'icecandidate') fn.call(this, { candidate: cand === null ? null : { candidate: cand } }); }
    createOffer() { return Promise.resolve({ type: 'offer', sdp: OFFER }); }
    addIceCandidate(c) { this.added.push(c); return Promise.resolve(); }
    static generateCertificate() { return 'cert'; }
  }
  const window = { RTCPeerConnection: FakeRTC, navigator: {}, document: { addEventListener() {} } };
  window.window = window;
  const ctx = vm.createContext(window);
  vm.runInContext(SCRIPT, ctx);
  return { window, seen, FakeRTC };
}

const HOST_IP = 'candidate:1 1 udp 2122260223 192.168.1.20 50000 typ host generation 0';
const HOST_MDNS = 'candidate:2 1 udp 2122260223 3f0c1a2b-1111-2222-3333-444455556666.local 50001 typ host generation 0';
const SRFLX = 'candidate:3 1 udp 1686052607 203.0.113.9 50002 typ srflx raddr 0.0.0.0 rport 0 generation 0';
const RELAY = 'candidate:4 1 udp 41885439 198.51.100.7 3478 typ relay raddr 203.0.113.9 rport 50002 generation 0';
const OFFER = ['v=0', 'c=IN IP4 203.0.113.9', 'a=' + HOST_IP, 'a=' + HOST_MDNS, 'a=' + SRFLX, 'a=' + RELAY, ''].join('\r\n');

(async () => {
  // 1. The page's ICE config reaches the browser unchanged (no iceServers=[] / relay-only).
  {
    const { window, seen } = makeEnv();
    const cfg = { iceServers: [{ urls: 'stun:stun.example:3478' }] };
    const pc = new window.RTCPeerConnection(cfg);
    check('STUN-only config passed through unchanged', JSON.stringify(seen[0]) === JSON.stringify(cfg));
    check('iceTransportPolicy not forced', seen[0].iceTransportPolicy === undefined);
    const got = [];
    pc.onicecandidate = (e) => got.push(e.candidate && e.candidate.candidate);
    pc.fire(HOST_IP); pc.fire(HOST_MDNS); pc.fire(SRFLX); pc.fire(null);
    check('raw-IP host candidate hidden', !got.includes(HOST_IP));
    check('mDNS host candidate kept', got.includes(HOST_MDNS));
    check('srflx kept when no TURN server (call must still connect)', got.includes(SRFLX));
    check('end-of-candidates (null) delivered', got.includes(null));
    // Remote candidates are never dropped.
    await pc.addIceCandidate({ candidate: HOST_IP });
    check('remote host candidate reaches addIceCandidate', pc.added.length === 1);
    const offer = await pc.createOffer();
    check('SDP: raw-IP host line removed', !offer.sdp.includes('192.168.1.20 50000 typ host'));
    check('SDP: srflx line kept without TURN', offer.sdp.includes('typ srflx'));
  }
  // 2. With a TURN server, srflx is hidden too (relay carries the call), config still unchanged.
  {
    const { window, seen } = makeEnv();
    const cfg = { iceServers: [{ urls: ['stun:s.example', 'turn:turn.example:3478'], username: 'u', credential: 'p' }] };
    const pc = new window.RTCPeerConnection(cfg);
    check('TURN config passed through unchanged', JSON.stringify(seen[0]) === JSON.stringify(cfg));
    const got = [];
    pc.addEventListener('icecandidate', (e) => got.push(e.candidate && e.candidate.candidate));
    pc.fire(SRFLX); pc.fire(RELAY);
    check('srflx hidden when TURN present', !got.includes(SRFLX));
    check('relay kept', got.includes(RELAY));
    const offer = await pc.createOffer();
    check('SDP: srflx removed with TURN, relay kept', !offer.sdp.includes('typ srflx') && offer.sdp.includes('typ relay'));
  }
  // 3. No-arg constructor and statics still work.
  {
    const { window, seen } = makeEnv();
    new window.RTCPeerConnection();
    check('no-arg constructor passes no config', seen[0] === undefined);
    check('static generateCertificate inherited', window.RTCPeerConnection.generateCertificate() === 'cert');
  }
  console.log(failed ? `${failed} FAILED` : 'all ok');
  process.exit(failed ? 1 : 0);
})();
