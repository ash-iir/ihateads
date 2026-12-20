// Headless check for src/yt_fast_start.js. Run: npm i --no-save jsdom@24 && node tests/js/yt_fast_start.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM, VirtualConsole } = require('jsdom');
const SCRIPT = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'yt_fast_start.js'), 'utf8');
let failed = 0;
const check = (n, c) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}`); if (!c) failed++; };

function page(url) {
  const vc = new VirtualConsole(); // jsdom prints "navigation not implemented"; keep it quiet
  const dom = new JSDOM(`<!doctype html><html><head></head><body>
    <a id="w" href="/watch?v=abc123&pp=x"><span id="thumb">t</span></a>
    <a id="s" href="/shorts/xyz">s</a>
    <a id="r" href="/results?search_query=a">r</a>
    <a id="n" href="/watch?v=abc123" target="_blank">n</a>
    <a id="o" href="https://www.example.com/watch?v=abc">o</a>
  </body></html>`, { runScripts: 'outside-only', url, virtualConsole: vc });
  const w = dom.window;
  w.fetch = function () { return Promise.resolve(null); };
  w.eval(SCRIPT);
  return w;
}
function tap(w, id) {
  const ev = new w.MouseEvent('click', { bubbles: true, cancelable: true, button: 0 });
  let bubbledToPage = false;
  w.document.body.addEventListener('click', () => { bubbledToPage = true; });
  w.document.getElementById(id).dispatchEvent(ev);
  return { prevented: ev.defaultPrevented, bubbledToPage };
}

{
  const w = page('https://m.youtube.com/results?search_query=a');
  check('runs on m.youtube.com', w.__ihaYtFast === 1);
  const t = tap(w, 'thumb');
  check('tap inside a video link -> full load (default prevented)', t.prevented);
  check('the page\'s own click handlers do not see it', !t.bubbledToPage);
  check('shorts link untouched', !tap(w, 's').prevented);
  check('search link untouched', !tap(w, 'r').prevented);
  check('target=_blank untouched', !tap(w, 'n').prevented);
  check('other host untouched', !tap(w, 'o').prevented);
  const f = w.fetch;
  w.eval(SCRIPT);
  check('second run does nothing (fetch wrapped once)', w.fetch === f);
}
{
  const w = page('https://www.youtube.com/');
  check('not on www.youtube.com', !tap(w, 'thumb').prevented);
}
{
  const w = page('https://music.youtube.com/');
  check('not on music.youtube.com', !tap(w, 'thumb').prevented);
}
if (failed) { console.log(`${failed} failed`); process.exit(1); }
console.log('all ok');
