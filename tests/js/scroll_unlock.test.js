// Headless check for src/scroll_unlock.js. Run: npm i --no-save jsdom@24 && node tests/js/scroll_unlock.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');
const SCRIPT = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'scroll_unlock.js'), 'utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (n, c) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}`); if (!c) failed++; };

// jsdom has no layout: fake a tall page, a 800px viewport and fixed overlays that cover the screen.
function page(html, { tall = true } = {}) {
  const dom = new JSDOM(`<!doctype html><html><head></head><body>${html}<p>${'text '.repeat(50)}</p></body></html>`,
    { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://news.example.com/a' });
  const w = dom.window, d = w.document;
  Object.defineProperty(w, 'innerHeight', { value: 800, configurable: true });
  Object.defineProperty(w, 'innerWidth', { value: 400, configurable: true });
  Object.defineProperty(w.HTMLElement.prototype, 'scrollHeight', { configurable: true, get() { return tall ? 4000 : 800; } });
  w.HTMLElement.prototype.getBoundingClientRect = function () {
    const s = w.getComputedStyle(this);
    if (s.position === 'fixed') return { width: 400, height: 800, top: 0, left: 0 };
    return { width: 400, height: 100, top: 0, left: 0 };
  };
  d.elementsFromPoint = () => Array.from(d.querySelectorAll('.overlay')).filter((e) => w.getComputedStyle(e).display !== 'none');
  w.scrollTo = () => {};
  return { w, d };
}
const unlocked = (w) => w.__ihaScrollState && w.__ihaScrollState().unlocked;

(async () => {
  // 1. Didomi-style: body class locks scroll, popup hidden by our cosmetic CSS -> unlock.
  {
    const { w, d } = page('<style>.didomi-popup-open{overflow:hidden!important}#didomi-host{display:none!important}</style><div id="didomi-host" class="overlay" style="position:fixed;inset:0">consent</div>');
    d.body.className = 'didomi-popup-open';
    w.eval(SCRIPT); await sleep(400);
    check('Didomi lock with hidden popup -> unlocked', unlocked(w));
    check('body overflow-y forced visible', d.body.style.getPropertyValue('overflow-y') === 'visible');
  }
  // 2. Piano-style: popup visible -> keep lock (user still sees it).
  {
    const { w, d } = page('<div class="overlay tp-modal" style="position:fixed;inset:0">Subscribe</div>');
    d.body.style.overflow = 'hidden';
    w.eval(SCRIPT); await sleep(400);
    check('visible overlay keeps lock', !unlocked(w));
    // popup gets hidden later (by filters / timeout) -> unlock
    d.querySelector('.overlay').style.display = 'none';
    d.body.setAttribute('data-x', '1'); d.body.className = 'tp-modal-open';
    await sleep(500);
    check('overlay hidden later -> unlocked', unlocked(w));
  }
  // 3. position:fixed body lock (scroll position saved in top) -> static
  {
    const { w, d } = page('');
    d.body.style.position = 'fixed'; d.body.style.top = '-300px';
    w.eval(SCRIPT); await sleep(400);
    check('position:fixed body lock -> unlocked', unlocked(w) && d.body.style.getPropertyValue('position') === 'static');
  }
  // 4. Not locked -> untouched
  {
    const { w, d } = page('');
    w.eval(SCRIPT); await sleep(400);
    check('unlocked page untouched', !unlocked(w) && !d.documentElement.hasAttribute('data-iha-unlocked'));
  }
  // 5. App-like page (short document, inner scroller) -> untouched
  {
    const { w, d } = page('', { tall: false });
    d.documentElement.style.overflow = 'hidden';
    w.eval(SCRIPT); await sleep(400);
    check('short app-like page keeps overflow hidden', !unlocked(w));
  }
  // 6. After unlock, a real menu/modal opens -> our override is removed
  {
    const { w, d } = page('');
    d.body.style.overflow = 'hidden';
    w.eval(SCRIPT); await sleep(400);
    const m = d.createElement('div'); m.className = 'overlay'; m.setAttribute('role', 'dialog'); m.style.cssText = 'position:fixed;inset:0';
    d.body.appendChild(m); await sleep(500);
    check('user-opened modal -> lock restored', !unlocked(w) && d.body.style.getPropertyValue('overflow-y') === '');
  }
  console.log(failed ? `\n${failed} check(s) failed` : '\nall scroll-unlock checks passed');
  process.exit(failed ? 1 : 0);
})();
