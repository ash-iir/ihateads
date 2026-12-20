// Headless check for src/scriptlets.js. Run: npm i --no-save jsdom@24 && node tests/js/scriptlets.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');
const LIB = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'scriptlets.js'), 'utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (n, c) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}`); if (!c) failed++; };

// Same shape src/scriptlets.rs injects: the library expression called with the call list.
const program = (calls) => `${LIB}(${JSON.stringify(calls)});`;

function page(body = '', calls = [], { dangerously = false } = {}) {
  const html = dangerously
    ? `<!doctype html><html><head><script data-ihateads="scriptlets">${program(calls)}</script></head><body>${body}</body></html>`
    : `<!doctype html><html><head></head><body>${body}</body></html>`;
  const dom = new JSDOM(html, { runScripts: dangerously ? 'dangerously' : 'outside-only', url: 'https://news.example.com/a' });
  const w = dom.window;
  if (!dangerously) w.eval(program(calls));
  return { w, d: w.document };
}

(async () => {
  check('library has no markup that could end the inline script', !/<\/|<!--/.test(LIB));

  // set-constant, with value tokens and chains that appear later.
  {
    const { w } = page('', [
      ['set-constant', 'ads.enabled', 'false'],
      ['set-constant', 'cfg.hook', 'noopFunc'],
      ['set-constant', 'cfg.check', 'trueFunc'],
      ['set-constant', 'num', '5'],
      ['set-constant', 'list', 'emptyArr'],
      ['set-constant', 'weird', 'not-a-token'],
      ['set-constant', 'noValue'],
    ]);
    w.eval("window.ads = { enabled: true, other: 1 }; window.cfg = { hook: 42 }; window.num = 9; window.weird = 'kept';");
    check('set-constant false on a chain created later', w.ads.enabled === false && w.ads.other === 1);
    check('set-constant noopFunc / trueFunc', typeof w.cfg.hook === 'function' && w.cfg.hook() === undefined && w.cfg.check() === true);
    check('set-constant number', w.num === 5);
    check('set-constant emptyArr', Array.isArray(w.list) && w.list.length === 0);
    check('unknown value token leaves the property alone', w.weird === 'kept');
    check('missing value does nothing', !('noValue' in w));
  }

  // abort-on-property-read / -write
  {
    const { w } = page('', [['abort-on-property-read', 'adblockCheck'], ['abort-on-property-read', 'detector.run'], ['abort-on-property-write', 'blocker']]);
    check('aopr throws on read', w.eval("(function(){try{adblockCheck;return 'read'}catch(e){return e instanceof ReferenceError?'threw':'other'}})()") === 'threw');
    w.eval('window.detector = { run: function () { return 1; } };');
    check('aopr on a nested chain created later', w.eval("(function(){try{detector.run();return 'ran'}catch(e){return 'threw'}})()") === 'threw');
    check('aopw throws on write', w.eval("(function(){try{window.blocker=1;return 'set'}catch(e){return 'threw'}})()") === 'threw');
  }

  // abort-current-inline-script: only the inline script whose text matches is stopped.
  {
    const { w } = page(
      '<script>window.r1 = "start"; try { /* adblock wall */ window.r1 = typeof Math.random(); } catch (e) { window.r1 = "aborted"; }</script>' +
      '<script>window.r2 = typeof Math.random();</script>',
      [['abort-current-inline-script', 'Math.random', 'adblock']],
      { dangerously: true }
    );
    check('acis aborts the matching inline script', w.r1 === 'aborted');
    check('acis leaves other scripts alone', w.r2 === 'number');
  }

  // json-prune (paths, [] wildcard, required props)
  {
    const { w } = page('', [['json-prune', 'ads data.[].ad'], ['json-prune', 'tracking', 'player']]);
    const o = w.JSON.parse('{"ads":[1],"data":[{"ad":1,"x":2},{"ad":3}],"keep":3,"tracking":1}');
    check('json-prune removes listed paths', !('ads' in o) && !('ad' in o.data[0]) && o.data[0].x === 2 && !('ad' in o.data[1]) && o.keep === 3);
    check('json-prune keeps props when required ones are missing', o.tracking === 1);
    const p = w.JSON.parse('{"player":1,"tracking":1}');
    check('json-prune removes once required props are present', !('tracking' in p) && p.player === 1);
  }

  // prevent-setTimeout / prevent-setInterval
  {
    const { w } = page('', [['prevent-setTimeout', 'adblock'], ['prevent-setInterval', 'checkAds', '500'], ['prevent-setTimeout', '!keep', '77']]);
    w.eval("setTimeout(function(){ window.t1 = 'adblock ran'; }, 5); setTimeout(function(){ window.t2 = 'ok'; }, 5);");
    w.eval("var i1 = setInterval(function(){ window.checkAds = 1; window.n1 = (window.n1||0)+1; }, 500); var i2 = setInterval(function(){ window.checkAds2 = 1; }, 10);");
    w.eval("setTimeout(function(){ window.t3 = 'other'; }, 77); setTimeout(function(){ window.t4 = 'keep'; }, 77);");
    await sleep(150);
    check('prevent-setTimeout drops matching callbacks', w.t1 === undefined && w.t2 === 'ok');
    check('prevent-setInterval matches needle and delay', w.n1 === undefined && w.checkAds2 === 1);
    check('negated needle with delay', w.t3 === undefined && w.t4 === 'keep');
    w.eval('clearInterval(i1); clearInterval(i2);');
  }

  // prevent-addEventListener
  {
    const { w, d } = page('', [['prevent-addEventListener', 'scroll'], ['prevent-addEventListener', 'click', 'popunder']]);
    w.eval("window.s = 0; window.c = 0; window.p = 0; addEventListener('scroll', function(){ window.s++; }); document.addEventListener('click', function(){ window.c++; }); document.addEventListener('click', function(){ /* popunder */ window.p++; });");
    w.dispatchEvent(new w.Event('scroll'));
    d.dispatchEvent(new w.Event('click'));
    check('aeld blocks by type', w.s === 0);
    check('aeld blocks by type + handler text only', w.c === 1 && w.p === 0);
  }

  // prevent-fetch (jsdom has no fetch: give the page a stub and Node's Response)
  {
    const dom = new JSDOM('<!doctype html><html><head></head><body></body></html>', { runScripts: 'outside-only', url: 'https://news.example.com/' });
    const w = dom.window;
    let real = 0;
    w.fetch = () => { real++; return Promise.resolve(new Response('real')); };
    w.Response = Response;
    w.eval(program([['prevent-fetch', 'pagead2'], ['prevent-fetch', 'url:/track/ method:POST', 'emptyObj']]));
    const a = await w.fetch('https://pagead2.example/ads.js');
    const b = await w.fetch('https://cdn.example/app.js');
    const c = await w.fetch('https://x.example/track/1', { method: 'POST' });
    const e = await w.fetch('https://x.example/track/1');
    check('prevent-fetch answers matching requests itself', (await a.text()) === '' && a.status === 200);
    check('prevent-fetch method + url props and emptyObj body', (await c.text()) === '{}');
    check('prevent-fetch passes other requests through', (await b.text()) === 'real' && (await e.text()) === 'real' && real === 2);
  }

  // prevent-xhr
  {
    const { w } = page('', [['prevent-xhr', 'ads.js']]);
    w.eval("window.done = []; var x = new XMLHttpRequest(); x.onload = function(){ window.done.push(['load', x.status, x.readyState, x.responseText]); }; x.addEventListener('loadend', function(){ window.done.push('loadend'); }); x.open('GET', 'https://ads.example/ads.js'); x.send();");
    await sleep(50);
    check('prevent-xhr fakes a finished empty response', w.done.length === 2 && w.done[0][1] === 200 && w.done[0][2] === 4 && w.done[0][3] === '' && w.done[1] === 'loadend');
  }

  // remove-attr / remove-class, now and for elements added later
  {
    const { w, d } = page('<a id="l1" href="/x" onclick="pop()">x</a><div id="d1" class="blur card">t</div>', [
      ['remove-attr', 'onclick', 'a'],
      ['remove-class', 'blur|locked'],
      ['remove-attr', 'bad name]'],
    ]);
    check('remove-attr', !d.getElementById('l1').hasAttribute('onclick') && d.getElementById('l1').getAttribute('href') === '/x');
    check('remove-class', d.getElementById('d1').className === 'card');
    const a2 = d.createElement('a'); a2.setAttribute('onclick', 'pop()'); d.body.appendChild(a2);
    d.body.classList.add('locked');
    await sleep(150);
    check('remove-attr on a later element', !a2.hasAttribute('onclick'));
    check('remove-class on a later class change', !d.body.classList.contains('locked'));
  }

  // Unknown names and malformed calls are ignored without breaking the others.
  {
    const { w } = page('', [['nope', 'x'], 'not-a-call', ['set-constant'], ['__proto__'], ['set-constant', 'fine', 'true']]);
    check('unknown / malformed calls ignored', w.fine === true);
  }

  console.log(failed ? `\n${failed} FAILED` : '\nall passed');
  process.exit(failed ? 1 : 0);
})();
