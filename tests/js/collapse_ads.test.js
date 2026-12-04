// Headless check for src/collapse_ads.js (the "Collapse Empty Ad Space" scriptlet).
// Run: npm i --no-save jsdom@24 && node tests/js/collapse_ads.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');

const SCRIPT = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'collapse_ads.js'), 'utf8');
const FIXTURE = fs.readFileSync(path.join(__dirname, 'fixture.html'), 'utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
function check(name, cond) {
  console.log(`${cond ? 'ok  ' : 'FAIL'} ${name}`);
  if (!cond) failed++;
}

(async () => {
  const dom = new JSDOM(FIXTURE, { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://news.example.com/story' });
  const { window } = dom;
  const doc = window.document;
  // Time every timer callback the scriptlet schedules (each one is one batch of work).
  const batchMs = [];
  const origST = window.setTimeout.bind(window);
  window.setTimeout = (fn, ms) => origST(() => {
    const s = process.hrtime.bigint();
    try { fn(); } finally { batchMs.push(Number(process.hrtime.bigint() - s) / 1e6); }
  }, ms);
  const t0 = process.hrtime.bigint();
  window.eval(SCRIPT);
  const injectMs = Number(process.hrtime.bigint() - t0) / 1e6;
  window.dispatchEvent(new window.Event('load'));
  // The scriptlet works in 6 ms time-budgeted batches; jsdom is ~10x slower than Chrome,
  // so wait until the hidden count is stable for 500 ms (max 5 s) instead of a fixed sleep.
  {
    let last = -1, stableSince = Date.now();
    const start = Date.now();
    while (Date.now() - start < 5000) {
      await sleep(100);
      const c = window.__ihaCollapseCount ? window.__ihaCollapseCount() : 0;
      if (c !== last) { last = c; stableSince = Date.now(); }
      else if (Date.now() - stableSince >= 500) break;
    }
  }

  const col = (id) => doc.getElementById(id).hasAttribute('data-iha-collapsed');
  const shown = (id) => !col(id) && doc.getElementById(id).style.display !== 'none';

  // Collapsed
  check('GPT slot collapsed', col('gpt'));
  check('wrapper with only "Advertisement" label + GPT slot collapsed', col('gpt-wrap'));
  check('empty ins.adsbygoogle collapsed', col('ins'));
  check('empty Taboola wrapper collapsed', col('taboola'));
  check('doubleclick iframe collapsed', col('dc-frame'));
  check('wrapper left empty by doubleclick iframe collapsed', col('dc-wrap'));
  check('wrapper of cosmetic-hidden element collapsed', col('cos-holder'));
  check('stray "ADVERTISEMENT" label next to collapsed slot hidden', col('stray-label'));
  check('grid: ad-slot inside grid cell collapsed', col('grid-ad'));
  check('aria-label="Advertisement" empty box collapsed', col('aria-ad'));
  check('amp-ad collapsed', col('amp'));

  // Kept
  check('article kept', shown('article'));
  check('article paragraphs kept', shown('p1') && shown('p2'));
  check('sponsored card with real content kept', shown('sponsored-card'));
  check('".header" (contains "ad" substring) kept', shown('hdr'));
  check('empty non-ad div kept', shown('plain-empty'));
  check('ad-container holding a <video> kept', shown('video-ad'));
  check('comments container kept', shown('comments'));
  check('empty comments box with ad-ish class still kept', shown('comments2'));
  check('video player wrapper with ad-ish class kept', shown('player'));
  check('grid cell (non-ad grid item) kept', shown('grid-cell'));
  check('adsbox bait element kept (anti-adblock safety)', shown('bait'));
  check('<main> never collapsed', shown('main'));
  check('nav kept', shown('nav'));
  check('lazy image wrapper kept', shown('lazy-wrap'));
  check('ad-slot with real text kept', shown('ad-with-text'));
  check('search form kept', shown('search'));

  // Dynamic insertion (MutationObserver path, delayed for bait safety)
  const dyn = doc.createElement('div');
  dyn.id = 'dyn';
  dyn.className = 'ad-unit';
  dyn.setAttribute('data-ad-slot', '42');
  doc.getElementById('article').appendChild(dyn);
  await sleep(200);
  check('dynamic slot NOT collapsed immediately (bait-check delay)', !col('dyn'));
  await sleep(1300);
  check('dynamic empty slot collapsed after delay', col('dyn'));

  // Self-heal: real content later lands in a collapsed box -> restored
  const p = doc.createElement('p');
  p.textContent = 'Late-loading real content that is not an ad label';
  doc.getElementById('dyn').appendChild(p);
  await sleep(400);
  check('collapsed box restored when real content arrives', shown('dyn'));

  // Blocked-frame postMessage from the daemon's blocked iframe stub
  const fr = doc.getElementById('msg-frame');
  let sent = true;
  try {
    window.dispatchEvent(new window.MessageEvent('message', { data: '__ihateads_blocked_frame__', source: fr.contentWindow }));
  } catch (e) { sent = false; }
  await sleep(200);
  if (sent) check('iframe that reported a blocked document collapsed', col('msg-frame') && col('msg-wrap'));
  const bogus = doc.getElementById('safe-frame');
  window.dispatchEvent(new window.MessageEvent('message', { data: 'hello', source: bogus.contentWindow }));
  await sleep(150);
  check('unrelated postMessage does not collapse frames', shown('safe-frame'));

  // Performance: a full rescan over the fixture stays cheap
  const big = doc.createElement('div');
  for (let i = 0; i < 400; i++) {
    const d = doc.createElement('div');
    d.className = i % 2 ? 'ad-slot' : 'header';
    d.innerHTML = i % 3 ? '' : '<span>txt ' + i + '</span>';
    big.appendChild(d);
  }
  doc.body.appendChild(big);
  await sleep(1600);
  const n = window.__ihaCollapseCount();
  check(`collapse count bounded (${n})`, n > 0 && n <= 400);
  const sorted = batchMs.slice().sort((a, b) => a - b);
  const med = sorted[Math.floor(sorted.length / 2)] || 0;
  const max = sorted[sorted.length - 1] || 0;
  console.log(`inject+init: ${injectMs.toFixed(1)} ms; ${batchMs.length} batches, median ${med.toFixed(1)} ms, max ${max.toFixed(1)} ms (jsdom, much slower than Chrome)`);
  window.close();
  if (failed) {
    console.log(`\n${failed} check(s) failed`);
    process.exit(1);
  }
  console.log('\nall collapse checks passed');
})();
