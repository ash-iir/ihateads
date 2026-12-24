// Headless check for src/clean_links.js. Run: npm i --no-save jsdom@24 && node tests/js/clean_links.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');
const SCRIPT = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'clean_links.js'), 'utf8');
let failed = 0;
const check = (n, c) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}`); if (!c) failed++; };

function page(url, body = '') {
  const dom = new JSDOM(`<!doctype html><html><head></head><body>${body}</body></html>`,
    { runScripts: 'outside-only', url });
  return dom.window;
}

(async () => {
  // 1. Address bar cleaned, other params and the fragment kept.
  let w = page('https://news.example.com/a?id=7&utm_source=x&fbclid=abc#top');
  w.eval(SCRIPT);
  check('address bar cleaned', w.location.href === 'https://news.example.com/a?id=7#top');

  // 2. Nothing to clean: URL untouched, no history change.
  w = page('https://shop.example.com/p?q=shoes');
  let replaced = 0;
  const rs = w.history.replaceState.bind(w.history);
  w.history.replaceState = (...a) => { replaced++; return rs(...a); };
  w.eval(SCRIPT);
  check('clean url untouched', w.location.href === 'https://shop.example.com/p?q=shoes' && replaced === 0);

  const clean = (u) => { const x = page('https://a.example/'); x.eval(SCRIPT); return x.__ihaCleanUrl(u); };
  check('youtube si removed', clean('https://youtu.be/dQw4w9WgXcQ?si=AbC123') === 'https://youtu.be/dQw4w9WgXcQ');
  check('youtube t kept', clean('https://www.youtube.com/watch?v=x&si=a&t=42') === 'https://www.youtube.com/watch?v=x&t=42');
  check('instagram igsh removed', clean('https://www.instagram.com/p/abc/?igsh=MWQ1') === 'https://www.instagram.com/p/abc/');
  check('case-insensitive keys', clean('https://a.example/?UTM_Medium=x&b=1') === 'https://a.example/?b=1');
  check('encoded key handled', clean('https://a.example/?utm%5Fsource=x&b=1') === 'https://a.example/?b=1');
  check('look-alike params kept', clean('https://a.example/?site=1&sig=2&utm=3') === 'https://a.example/?site=1&sig=2&utm=3');
  check('non-http untouched', clean('mailto:a@b.c?utm_source=x') === 'mailto:a@b.c?utm_source=x');

  // 3. Link in page cleaned on long-press (contextmenu) / click.
  w = page('https://news.example.com/', '<a id="l" href="https://other.example/x?ref_src=tw&id=2">x</a><a id="m" href="/rel?gclid=1">y</a>');
  w.eval(SCRIPT);
  w.document.getElementById('l').dispatchEvent(new w.MouseEvent('contextmenu', { bubbles: true }));
  check('link cleaned on long-press', w.document.getElementById('l').getAttribute('href') === 'https://other.example/x?id=2');
  w.document.getElementById('m').addEventListener('click', (e) => e.preventDefault());
  w.document.getElementById('m').dispatchEvent(new w.MouseEvent('click', { bubbles: true, cancelable: true }));
  check('relative link cleaned on click', w.document.getElementById('m').href === 'https://news.example.com/rel');

  // 4. Copy-link and share buttons.
  w = page('https://www.youtube.com/watch?v=x');
  let copied = null, shared = null;
  Object.defineProperty(w.navigator, 'clipboard', { value: { writeText: (t) => { copied = t; return Promise.resolve(); } }, configurable: true });
  w.navigator.share = (d) => { shared = d; return Promise.resolve(); };
  w.eval(SCRIPT);
  await w.navigator.clipboard.writeText('https://youtu.be/x?si=zzz');
  check('clipboard link cleaned', copied === 'https://youtu.be/x');
  await w.navigator.clipboard.writeText('hello ?utm_source=x');
  check('plain text untouched', copied === 'hello ?utm_source=x');
  await w.navigator.share({ title: 'T', url: 'https://youtu.be/x?si=1&t=5' });
  check('share url cleaned', shared.url === 'https://youtu.be/x?t=5' && shared.title === 'T');

  // 5. Runs once.
  w.eval(SCRIPT);
  await w.navigator.clipboard.writeText('https://a.example/?fbclid=1');
  check('wrapped once', copied === 'https://a.example/');

  if (failed) { console.log(`${failed} failed`); process.exit(1); }
  console.log('all clean_links tests passed');
  process.exit(0);
})();
