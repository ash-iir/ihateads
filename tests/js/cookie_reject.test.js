// Headless check for src/cookie_reject.js. Run: npm i --no-save jsdom@24 && node tests/js/cookie_reject.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');
const SCRIPT = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'cookie_reject.js'), 'utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (n, c) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}`); if (!c) failed++; };

function page(body, url = 'https://news.example.com/a') {
  const dom = new JSDOM(`<!doctype html><html><head></head><body>${body}</body></html>`,
    { runScripts: 'outside-only', pretendToBeVisual: true, url });
  const w = dom.window;
  w.HTMLElement.prototype.getBoundingClientRect = function () { return { width: 100, height: 30, top: 0, left: 0 }; };
  w.__clicked = [];
  w.document.addEventListener('click', (e) => { w.__clicked.push(e.target.id || e.target.className || e.target.textContent.trim()); e.preventDefault(); }, true);
  return w;
}
const run = async (w) => { w.eval(SCRIPT); await sleep(60); };

(async () => {
  // 1. OneTrust: its own reject button.
  let w = page('<div id="onetrust-banner-sdk"><button id="onetrust-accept-btn-handler">Accept all</button><button id="onetrust-reject-all-handler">Reject All</button></div>');
  await run(w);
  check('onetrust reject clicked', w.__clicked.includes('onetrust-reject-all-handler'));
  check('onetrust accept never clicked', !w.__clicked.includes('onetrust-accept-btn-handler'));

  // 2. Generic, German, inside a cookie container.
  w = page('<div class="cookie-notice"><button class="a">Alle akzeptieren</button><button class="b">Alle ablehnen</button></div>');
  await run(w);
  check('german reject clicked', w.__clicked.includes('b') && !w.__clicked.includes('a'));

  // 3. A "Reject" button outside any consent container is left alone.
  w = page('<form class="comment"><button class="x">Reject</button></form>');
  await run(w);
  check('unrelated reject button untouched', w.__clicked.length === 0);

  // 4. A link to another page is never followed.
  w = page('<div id="cookie-bar"><a class="lnk" href="/privacy">Decline</a></div>');
  await run(w);
  check('navigation link not clicked', w.__clicked.length === 0);

  // 5. Banner added late (after load) is still answered, only once.
  w = page('<main>hi</main>');
  await run(w);
  const d = w.document.createElement('div');
  d.id = 'CybotCookiebotDialog';
  d.innerHTML = '<button id="CybotCookiebotDialogBodyButtonDecline">Deny</button>';
  w.document.body.appendChild(d);
  await sleep(400);
  w.document.body.appendChild(w.document.createElement('p'));
  await sleep(400);
  check('late cookiebot clicked once', w.__clicked.filter((c) => c === 'CybotCookiebotDialogBodyButtonDecline').length === 1);

  // 6. Hidden buttons are not clicked.
  w = page('<div class="consent-box" style="display:none"><button class="h">Reject all</button></div>');
  await run(w);
  check('hidden banner untouched', w.__clicked.length === 0);

  // 7. Runs once per window.
  w = page('<div class="gdpr"><button class="r">Reject all</button></div>');
  await run(w); await run(w);
  check('single run per window', w.__clicked.length === 1);

  // 8. Mixed text ("Accept or reject") is not treated as reject.
  w = page('<div class="cookie"><button class="m">Accept or reject</button></div>');
  await run(w);
  check('mixed text untouched', w.__clicked.length === 0);

  // 9. Didomi API path.
  w = page('<main></main>');
  let disagreed = 0;
  w.Didomi = { setUserDisagreeToAll() { disagreed++; }, notice: { isVisible: () => true } };
  await run(w);
  check('didomi api used', disagreed === 1);

  // 10. Swedish only-necessary.
  w = page('<div id="cookie-consent"><button class="sv">Endast nödvändiga</button></div>');
  await run(w);
  check('swedish necessary-only clicked', w.__clicked.includes('sv'));

  w.close();
  if (failed) { console.log(`${failed} failed`); process.exit(1); }
  console.log('all cookie_reject tests passed');
  process.exit(0);
})();
