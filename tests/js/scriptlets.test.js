// Headless check that the scriptlets Brave's engine (adblock-rust + Brave/uBO resources)
// produces for filter-list `+js(...)` rules actually work in a page.
// Run: NODE_PATH=<dir with jsdom> node tests/js/scriptlets.test.js
// It asks the Rust test `brave::tests::test_dump_script_for_jsdom` to write the injected
// script for the rules below (so this exercises the daemon's real output), then runs it in jsdom.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { JSDOM } = require('jsdom');

const RULES = [
  'm.youtube.com##+js(set, ihaTest.adsEnabled, false)',
  'm.youtube.com##+js(json-prune, playerResponse.adPlacements playerResponse.playerAds adPlacements playerAds)',
  'm.youtube.com##+js(json-prune-fetch-response, playerResponse.adPlacements playerResponse.playerAds adPlacements playerAds, , propsToMatch, /player)',
  'm.youtube.com##+js(aopr, ihaAdblockDetector)',
  'm.youtube.com##+js(nostif, adblockCheck)',
  'm.youtube.com##+js(no-fetch-if, pagead2)',
  'm.youtube.com##+js(trusted-rpfr, "adSlotRenderer", "noSlotRenderer")',
  'other.example##+js(set, ihaOther, 1)',
];

function engineScript(host) {
  const out = path.join(os.tmpdir(), `iha-brave-${process.pid}-${host}.js`);
  const root = process.env.IHA_REPO || path.join(__dirname, '..', '..');
  execFileSync('cargo', ['test', '--quiet', 'brave::tests::test_dump_script_for_jsdom', '--', '--exact'], {
    cwd: root,
    stdio: ['ignore', 'ignore', 'inherit'],
    env: Object.assign({}, process.env, { IHA_BRAVE_JS_OUT: out, IHA_BRAVE_JS_RULES: RULES.join('\\n'), IHA_BRAVE_JS_HOST: host }),
  });
  const js = fs.readFileSync(out, 'utf8');
  fs.unlinkSync(out);
  return js;
}

let failed = 0;
const check = (n, c) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}`); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// A page whose fetch/Response live in the page's own realm (as in a browser), with a fake
// network. The engine script is added as a real <script> element, as the daemon injects it.
const PRELUDE = `
  (function () {
    var P = JSON.parse;
    function Headers(h) { this._h = h || {}; }
    Headers.prototype.get = function (k) { return this._h[k] || null; };
    function Response(body, init) {
      init = init || {};
      this._b = body == null ? '' : String(body);
      this.status = init.status === undefined ? 200 : init.status;
      this.statusText = init.statusText || '';
      this.headers = init.headers instanceof Headers ? init.headers : new Headers(init.headers);
      this.ok = this.status >= 200 && this.status < 300;
      this.url = ''; this.type = 'basic'; this.redirected = false; this.bodyUsed = false;
    }
    Response.prototype.text = function () { return Promise.resolve(this._b); };
    Response.prototype.json = function () { var b = this._b; return Promise.resolve().then(function () { return P(b); }); };
    Response.json = function (data, init) { return new Response(JSON.stringify(data), init); };
    Response.prototype.clone = function () { return new Response(this._b, { status: this.status, statusText: this.statusText, headers: this.headers }); };
    function Request(url, init) { this.url = String(url); this.method = (init && init.method) || 'GET'; }
    window.Headers = Headers; window.Response = Response; window.Request = Request;
    window.__net = [];
    window.fetch = function (input) {
      var url = typeof input === 'string' ? input : input.url;
      window.__net.push(url);
      var body = url.indexOf('player') !== -1
        ? '{"playerResponse":{"adPlacements":[1],"playerAds":[2],"videoDetails":{"id":"x"}},"adPlacements":[3]}'
        : '{"items":[{"adSlotRenderer":{}}]}';
      return Promise.resolve(new Response(body, { status: 200 }));
    };
  })();`;

function page(js) {
  const dom = new JSDOM('<!doctype html><html><head></head><body></body></html>',
    { runScripts: 'dangerously', url: 'https://m.youtube.com/watch?v=x' });
  const w = dom.window, d = w.document;
  const add = (code) => { const s = d.createElement('script'); s.textContent = code; d.head.appendChild(s); };
  add(PRELUDE);
  add(js);
  return w;
}

(async () => {
  const js = engineScript('m.youtube.com');
  check('engine produced a script for m.youtube.com', js.length > 1000 && js.startsWith('(function() {'));
  check('script has no </script', !/<\/script/i.test(js));
  check('no script for an unrelated host', engineScript('unrelated.example') === '');

  const w = page(js);

  // set-constant waits for the chain to be created, then pins the value.
  w.eval('window.ihaTest = {}; window.ihaTest.adsEnabled = true;');
  check('set-constant: ihaTest.adsEnabled forced to false', w.eval('window.ihaTest.adsEnabled') === false);

  // json-prune on JSON.parse
  const parsed = w.eval(`JSON.parse('{"playerResponse":{"adPlacements":[1],"playerAds":[2],"videoDetails":{"id":"x"}},"adPlacements":[3],"keep":1}')`);
  check('json-prune JSON.parse: playerResponse.adPlacements removed', parsed.playerResponse.adPlacements === undefined);
  check('json-prune JSON.parse: playerResponse.playerAds removed', parsed.playerResponse.playerAds === undefined);
  check('json-prune JSON.parse: top-level adPlacements removed', parsed.adPlacements === undefined);
  check('json-prune JSON.parse: other data kept', parsed.keep === 1 && parsed.playerResponse.videoDetails.id === 'x');

  // uBO's json-prune hooks JSON.parse; fetch() responses are pruned by json-prune-fetch-response.
  const viaJson = await w.eval(`fetch('https://m.youtube.com/youtubei/v1/player').then(r => r.json())`);
  check('json-prune-fetch-response (Response.json): ad keys removed', viaJson.playerResponse.adPlacements === undefined && viaJson.adPlacements === undefined);
  check('json-prune-fetch-response (Response.json): video data kept', viaJson.playerResponse.videoDetails.id === 'x');

  // abort-on-property-read
  const aopr = w.eval(`(function(){ try { return typeof window.ihaAdblockDetector + ':read'; } catch (e) { return 'threw'; } })()`);
  check('abort-on-property-read: reading ihaAdblockDetector throws', aopr === 'threw');

  // no-setTimeout-if
  w.eval(`window.__ran = []; setTimeout(function adblockCheck(){ window.__ran.push('adblock'); }, 0); setTimeout(function fine(){ window.__ran.push('fine'); }, 0);`);
  await sleep(50);
  const ran = w.eval('window.__ran.join(",")');
  check('no-setTimeout-if: matching callback defused', !ran.includes('adblock'));
  check('no-setTimeout-if: other callbacks still run', ran.includes('fine'));

  // prevent-fetch (no-fetch-if)
  const before = w.eval('window.__net.length');
  const blocked = await w.eval(`fetch('https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js').then(r => r.text().then(t => r.status + ':' + t.length))`);
  check('no-fetch-if: matching request never reaches the network', w.eval('window.__net.length') === before);
  check('no-fetch-if: page gets an empty 200 response', blocked === '200:0');

  // trusted-replace-fetch-response
  const replaced = await w.eval(`fetch('https://m.youtube.com/youtubei/v1/browse').then(r => r.text())`);
  check('trusted-replace-fetch-response: body rewritten', replaced.includes('noSlotRenderer') && !replaced.includes('adSlotRenderer'));

  check('rule for another host not applied', w.eval('typeof window.ihaOther') === 'undefined');

  console.log(failed ? `\n${failed} FAILED` : '\nall scriptlet checks passed');
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
