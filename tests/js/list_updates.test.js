// WebUI: smarter filter-list downloads. Settings -> Filter updates gets a "Parallel downloads"
// choice (list_download_concurrency, 1-10) and the last run says how many lists were
// unchanged; Filters -> Custom Rules & URLs gets a "Test" button that previews a list URL
// through POST /api/lists/preview without saving anything.
// Run: npm i --no-save jsdom@24 && node tests/js/list_updates.test.js
'use strict';
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const path = require('path');
const P = path.join(__dirname, '..', '..', 'module', 'webroot') + '/';

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const NOW = Math.floor(new Date(2026, 11, 19, 23, 0, 0).getTime() / 1000);

function baseConfig() {
  return {
    enabled: true,
    list_update_interval_hours: 24,
    list_update_time: '',
    list_update_wifi_only: false,
    list_download_concurrency: 5,
    filter_lists: [
      { name: 'AdGuard DNS filter', url: 'https://a.example/1.txt', enabled: true, rule_count: 100, last_updated: NOW - 3600 },
    ],
    custom_block: [], custom_allow: [],
  };
}

function baseStatus(over = {}) {
  return {
    ok: true, now: NOW, interval_hours: 24, time: '', wifi_only: false, download_concurrency: 5, enabled_lists: 1,
    last_updated: NOW - 3600, oldest_updated: NOW - 3600, next_update: NOW + 3600, next_reason: 'scheduled',
    retry_after: 0, last_auto_update: 0, last_auto_failed: 0, network: null, utc_offset_secs: 3600,
    running: false, running_trigger: null, progress_done: 0, progress_total: 0, run_started: 0, last_result: null,
    ...over,
  };
}

async function boot() {
  const html = fs.readFileSync(P + 'index.html', 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://mui.kernelsu.org/', virtualConsole: new VirtualConsole() });
  const w = dom.window;
  if (w.document.readyState !== 'complete') await new Promise((r) => w.addEventListener('load', r));
  Object.defineProperty(w.navigator, 'languages', { value: ['en'], configurable: true });
  w.__WEBUI_TOKEN = 'test-token';
  const srv = { cfg: baseConfig(), status: baseStatus(), posts: [], preview: null, previewStatus: 200, previewGate: null };
  w.fetch = async (url, init = {}) => {
    const u = new URL(url, 'http://127.0.0.1:15380');
    const method = (init.method || 'GET').toUpperCase();
    let body = {};
    if (method === 'POST') {
      body = init.body ? JSON.parse(init.body) : {};
      srv.posts.push({ path: u.pathname, body });
    }
    let data = { ok: true };
    let status = 200;
    if (u.pathname === '/api/config' && method === 'GET') data = srv.cfg;
    else if (u.pathname === '/api/config' && method === 'POST') { Object.assign(srv.cfg, body); data = { ok: true, config: srv.cfg }; }
    else if (u.pathname === '/api/lists/schedule') data = srv.status;
    else if (u.pathname === '/api/lists/preview') {
      if (srv.previewGate) await srv.previewGate;
      data = srv.preview;
      status = srv.previewStatus;
    }
    return { ok: status < 400, status, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  w.eval(`(function(){const R=Date;const fixed=${NOW * 1000};class D extends R{constructor(...a){if(a.length===0){super(fixed);}else{super(...a);}} static now(){return fixed;}};window.Date=D;})();`);
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  await sleep(300);
  return { w, d: w.document, srv };
}

(async () => {
  // 1) Parallel downloads: in the Filter updates sheet, next to the other schedule choices.
  const { w, d, srv } = await boot();
  const sheet = d.getElementById('sheet-list-updates');
  const conc = d.getElementById('list-download-concurrency');
  check('"Parallel downloads" lives in the Filter updates sheet', !!conc && sheet.contains(conc) && /Parallel downloads/.test(sheet.textContent));
  check('it sits with the interval / time controls (same card, same style)',
    conc.closest('.list-sched-card') === d.getElementById('list-update-interval').closest('.list-sched-card') && conc.classList.contains('list-sched-select'));
  check('options 1..10', [...conc.querySelectorAll('option')].map((o) => o.value).join(',') === '1,2,3,4,5,6,7,8,9,10');
  check('Settings tab itself stays uncluttered', !d.querySelector('#tab-settings #list-download-concurrency'));
  d.querySelector('.nav-btn[data-tab="settings"]').click();
  await sleep(80);
  d.querySelector('#tab-settings [data-open-sheet="list-updates"]').click();
  await sleep(150);
  check('shows the saved value', conc.value === '5', conc.value);
  conc.value = '8';
  conc.dispatchEvent(new w.Event('change'));
  await sleep(120);
  check('change saves list_download_concurrency', srv.posts.some((p) => p.path === '/api/config' && p.body.list_download_concurrency === 8));

  // 2) Last run: unchanged lists are counted.
  srv.status = baseStatus({
    last_result: { trigger: 'auto', started: NOW - 60, finished: NOW - 50, total: 42, ok: 42, updated: 12, unchanged: 30, failed: 0, failed_lists: [] },
  });
  d.getElementById('btn-sheet-close').click();
  await sleep(50);
  d.querySelector('#tab-settings [data-open-sheet="list-updates"]').click();
  await sleep(150);
  const res = d.getElementById('list-last-run-result');
  check('last run: "12 updated, 30 unchanged"', res.textContent === 'All 42 lists OK · 12 updated, 30 unchanged', res.textContent);
  srv.status = baseStatus({
    last_result: { trigger: 'manual', started: NOW - 60, finished: NOW - 50, total: 3, ok: 2, updated: 2, unchanged: 0, failed: 1, failed_lists: [{ name: 'X', error: 'HTTP 404' }] },
  });
  d.getElementById('btn-sheet-close').click();
  await sleep(50);
  d.querySelector('#tab-settings [data-open-sheet="list-updates"]').click();
  await sleep(150);
  check('no unchanged lists: plain result', res.textContent === '2/3 lists OK, 1 failed', res.textContent);
  d.getElementById('btn-sheet-close').click();
  await sleep(50);

  // 3) Test a custom list URL before adding it.
  const form = d.getElementById('add-list-form');
  const testBtn = d.getElementById('btn-test-list');
  check('"Test" button sits in the add-custom-list form', !!testBtn && form.contains(testBtn) && testBtn.type === 'button');
  const box = d.getElementById('list-preview');
  check('preview hidden at first', box.classList.contains('hidden'));
  d.getElementById('new-list-name').value = 'My list';
  d.getElementById('new-list-url').value = 'https://lists.example/my.txt';
  srv.preview = { ok: true, rules: { network: 1200, cosmetic: 34, other: 5 }, bytes: 2 * 1048576, sample: ['||ads.example^', 'example.com##.ad'] };
  let release;
  srv.previewGate = new Promise((r) => { release = r; });
  testBtn.click();
  await sleep(50);
  check('button busy while testing', testBtn.disabled && /Testing/.test(testBtn.textContent));
  release();
  srv.previewGate = null;
  await sleep(100);
  const req = srv.posts.find((p) => p.path === '/api/lists/preview');
  check('POST /api/lists/preview with url + name', !!req && req.body.url === 'https://lists.example/my.txt' && req.body.name === 'My list', JSON.stringify(req));
  check('nothing saved by a test', !srv.posts.some((p) => p.path === '/api/config' && (p.body.filter_list_add || p.body.filter_lists)));
  const summary = d.getElementById('list-preview-summary').textContent;
  check('preview shown inline under the input', !box.classList.contains('hidden') && box.classList.contains('list-preview-ok') && box.previousElementSibling === form);
  check('rule counts by kind', /^1,234 usable rules \(1,200 network\/DNS, 34 cosmetic\), 5 not supported · 2 MB$/.test(summary), summary);
  check('sample rules listed', d.getElementById('list-preview-sample').textContent === '||ads.example^\nexample.com##.ad' && !d.getElementById('list-preview-sample').classList.contains('hidden'));
  check('button usable again', !testBtn.disabled && testBtn.textContent === 'Test');

  // Editing the URL clears the old result.
  d.getElementById('new-list-url').dispatchEvent(new w.Event('input'));
  check('editing the URL clears the preview', box.classList.contains('hidden'));

  // A failed download is shown as an error, still nothing saved.
  srv.preview = { ok: false, rules: { network: 0, cosmetic: 0, other: 0 }, bytes: 0, sample: [], error: 'server returned an HTML page, not a filter list' };
  testBtn.click();
  await sleep(150);
  check('error shown inline', box.classList.contains('list-preview-bad') && /Test failed: server returned an HTML page/.test(d.getElementById('list-preview-summary').textContent), d.getElementById('list-preview-summary').textContent);
  check('no sample on error', d.getElementById('list-preview-sample').classList.contains('hidden'));

  // Empty URL: no request.
  const before = srv.posts.length;
  d.getElementById('new-list-url').value = '';
  testBtn.click();
  await sleep(50);
  check('empty URL sends nothing', srv.posts.length === before);

  // A 400 answer (missing url server-side) is shown, not thrown.
  d.getElementById('new-list-url').value = 'https://lists.example/x.txt';
  srv.preview = { ok: false, error: 'url is required' };
  srv.previewStatus = 400;
  testBtn.click();
  await sleep(150);
  check('HTTP error answer shown inline', /Test failed: url is required/.test(d.getElementById('list-preview-summary').textContent));
  w.close();

  console.log(failed ? `${failed} check(s) failed` : 'all list-update checks passed');
  process.exit(failed ? 1 : 0);
})();
