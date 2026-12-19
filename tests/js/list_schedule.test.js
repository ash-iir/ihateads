// WebUI "Filter updates" page (issue #26; v1.0.126 moved it from Filters -> Filter Lists to
// Settings -> Filter updates, its own sheet): location, open / back, summary, Update now with
// live progress, last-run result, network choice, the Filter Lists shortcut, translations.
// Run: npm i --no-save jsdom@24 && node tests/js/list_schedule.test.js
'use strict';
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const path = require('path');
const P = path.join(__dirname, '..', '..', 'module', 'webroot') + '/';

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// A fixed "now" (local time) so "today / tomorrow" is deterministic: 2026-12-19 23:00 local.
const NOW = Math.floor(new Date(2026, 11, 19, 23, 0, 0).getTime() / 1000);
const NEXT = Math.floor(new Date(2026, 11, 20, 4, 0, 0).getTime() / 1000);

function baseConfig() {
  return {
    enabled: true,
    list_update_interval_hours: 24,
    list_update_time: '04:00',
    list_update_wifi_only: false,
    filter_lists: [
      { name: 'AdGuard DNS filter', url: 'https://a.example/1.txt', enabled: true, rule_count: 100, last_updated: NOW - 3600 },
      { name: 'Broken list', url: 'https://a.example/2.txt', enabled: true, rule_count: 10, last_updated: NOW - 7200 },
    ],
    custom_block: [], custom_allow: [],
  };
}

function baseStatus(over = {}) {
  return {
    ok: true, now: NOW, interval_hours: 24, time: '04:00', wifi_only: false, enabled_lists: 2,
    last_updated: NOW - 3600, oldest_updated: NOW - 7200, next_update: NEXT, next_reason: 'scheduled',
    retry_after: 0, last_auto_update: 0, last_auto_failed: 0, network: null, utc_offset_secs: 3600,
    running: false, running_trigger: null, progress_done: 0, progress_total: 0, run_started: 0, last_result: null,
    ...over,
  };
}

async function boot(lang = 'en') {
  const html = fs.readFileSync(P + 'index.html', 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://mui.kernelsu.org/', virtualConsole: new VirtualConsole() });
  const w = dom.window;
  if (w.document.readyState !== 'complete') await new Promise((r) => w.addEventListener('load', r));
  Object.defineProperty(w.navigator, 'languages', { value: [lang], configurable: true });
  w.__WEBUI_TOKEN = 'test-token';
  const srv = { cfg: baseConfig(), status: baseStatus(), posts: [], updateRelease: null };
  w.fetch = async (url, init = {}) => {
    const u = new URL(url, 'http://127.0.0.1:15380');
    const method = (init.method || 'GET').toUpperCase();
    let body = {};
    if (method === 'POST') {
      body = init.body ? JSON.parse(init.body) : {};
      srv.posts.push({ path: u.pathname, body });
    }
    let data = { ok: true };
    if (u.pathname === '/api/config' && method === 'GET') data = srv.cfg;
    else if (u.pathname === '/api/config' && method === 'POST') { Object.assign(srv.cfg, body); data = { ok: true, config: srv.cfg }; }
    else if (u.pathname === '/api/lists/schedule') data = srv.status;
    else if (u.pathname === '/api/lists/update') {
      srv.status = baseStatus({ running: true, running_trigger: 'manual', progress_done: 1, progress_total: 2, run_started: NOW });
      await new Promise((r) => { srv.updateRelease = r; });
      srv.status = baseStatus({
        last_result: { trigger: 'manual', started: NOW, finished: NOW + 5, total: 2, ok: 1, failed: 1, failed_lists: [{ name: 'Broken list', error: 'HTTP 404' }] },
      });
      data = { ok: true, summary: { lists: [{ name: 'AdGuard DNS filter', ok: true }, { name: 'Broken list', ok: false, error: 'HTTP 404' }], stats: { total_rules: 110 } } };
    }
    return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', ...(lang === 'en' ? [] : ['locales/' + lang + '.js']), 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  // Freeze "now" for the page's own Date.now() as well.
  w.eval(`(function(){const R=Date;const fixed=${NOW * 1000};class D extends R{constructor(...a){if(a.length===0){super(fixed);}else{super(...a);}} static now(){return fixed;}};window.Date=D;})();`);
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  await sleep(300);
  return { w, d: w.document, srv };
}

(async () => {
  // 1) Location: a row in Settings, the controls in their own sheet, nothing in Filters.
  let { w, d, srv } = await boot('en');
  const settings = d.getElementById('tab-settings');
  const row = settings.querySelector('[data-open-sheet="list-updates"]');
  check('Settings tab has a "Filter updates" row', !!row && /Filter updates/.test(row.textContent));
  check('Settings tab holds no schedule controls itself', !settings.querySelector('#list-update-interval, #list-update-time, #list-update-net'));
  const sheet = d.getElementById('sheet-list-updates');
  check('controls live in the Filter updates sheet', !!sheet && !!sheet.querySelector('#list-update-interval') && !!sheet.querySelector('#list-update-time') && !!sheet.querySelector('#list-update-net') && !!sheet.querySelector('#btn-list-update-now'));
  check('Filters tab / Filter Lists sheet no longer has the card', !d.querySelector('#tab-filters #list-schedule-card, #sheet-filter-lists #list-schedule-card, #sheet-filter-lists #list-update-interval'));
  check('Filter Lists keeps one small "next update" line + shortcut', !!d.querySelector('#sheet-filter-lists #list-next-update-mini') && !!d.querySelector('#sheet-filter-lists #btn-open-list-schedule'));
  check('interval options Off/6/12/24/72/168', [...d.querySelectorAll('#list-update-interval option')].map((o) => o.value).join(',') === '0,6,12,24,72,168');

  // 2) Open from Settings, back closes it.
  d.querySelector('.nav-btn[data-tab="settings"]').click();
  await sleep(100);
  check('row subtitle: interval + next', /^Every 24 hours · next tomorrow 0?4:00/.test(d.getElementById('list-sched-summary').textContent), d.getElementById('list-sched-summary').textContent);
  row.click();
  await sleep(150);
  const cs = d.getElementById('category-sheet');
  check('row opens the sheet', !cs.classList.contains('hidden') && sheet.classList.contains('active'));
  check('sheet title is "Filter updates"', d.getElementById('category-sheet-title').textContent === 'Filter updates');
  check('hero: next update in words', /^tomorrow 0?4:00/.test(d.getElementById('list-next-update').textContent), d.getElementById('list-next-update').textContent);
  check('controls show saved config', d.getElementById('list-update-interval').value === '24' && d.getElementById('list-update-time').value === '04:00');
  check('network: "Any network" selected', d.querySelector('[data-list-net="any"]').classList.contains('active') && !d.querySelector('[data-list-net="wifi"]').classList.contains('active'));
  check('no last run yet -> empty note', !d.getElementById('list-last-run-empty').classList.contains('hidden') && d.getElementById('list-last-run').classList.contains('hidden'));
  d.getElementById('btn-sheet-back').click();
  await sleep(50);
  check('back button closes the sheet', cs.classList.contains('hidden'));

  // 3) Network choice saves list_update_wifi_only; interval change saves the hours.
  row.click();
  await sleep(100);
  d.querySelector('[data-list-net="wifi"]').click();
  await sleep(100);
  check('"Only on Wi-Fi" saves list_update_wifi_only=true', srv.posts.some((p) => p.path === '/api/config' && p.body.list_update_wifi_only === true));
  check('"Only on Wi-Fi" becomes the active option', d.querySelector('[data-list-net="wifi"]').classList.contains('active') && d.querySelector('[data-list-net="wifi"]').getAttribute('aria-checked') === 'true');
  const iv = d.getElementById('list-update-interval');
  iv.value = '0';
  iv.dispatchEvent(new w.Event('change'));
  await sleep(100);
  check('interval Off saves 0', srv.posts.some((p) => p.path === '/api/config' && p.body.list_update_interval_hours === 0));
  check('Off disables time and network', d.getElementById('list-update-time').disabled && d.querySelector('[data-list-net="any"]').disabled);

  // 4) Update now: busy + live progress, then the last-run result and the failed list.
  srv.status = baseStatus();
  d.getElementById('btn-list-update-now').click();
  await sleep(1300);
  check('Update now calls POST /api/lists/update', srv.posts.some((p) => p.path === '/api/lists/update'));
  check('button is busy while updating', d.getElementById('btn-list-update-now').disabled);
  check('live progress shown', !d.getElementById('list-update-progress').classList.contains('hidden') && /1\/2/.test(d.getElementById('list-update-progress-text').textContent), d.getElementById('list-update-progress-text').textContent);
  srv.updateRelease();
  await sleep(300);
  check('button usable again after the run', !d.getElementById('btn-list-update-now').disabled);
  check('progress hidden after the run', d.getElementById('list-update-progress').classList.contains('hidden'));
  check('last run: result with failures', d.getElementById('list-last-run-result').textContent === '1/2 lists OK, 1 failed', d.getElementById('list-last-run-result').textContent);
  check('last run: manual, today', /today .* · Manual/.test(d.getElementById('list-last-run-when').textContent), d.getElementById('list-last-run-when').textContent);
  const fl = d.getElementById('list-last-run-failed');
  check('failed list named with its error', !fl.classList.contains('hidden') && /Broken list/.test(fl.textContent) && /HTTP 404/.test(fl.textContent));
  check('Settings row shows a "Failed" badge', !d.getElementById('list-sched-pill').classList.contains('hidden'));
  check('Filter Lists marks the failed list', /Last update failed/.test(d.getElementById('filter-lists').textContent));
  d.getElementById('btn-sheet-close').click();
  await sleep(50);

  // 5) Retry / Wi-Fi wait / off texts.
  const show = async (st) => { srv.status = st; d.querySelector('.nav-btn[data-tab="settings"]').click(); await sleep(80); };
  srv.cfg.list_update_interval_hours = 24;
  await show(baseStatus({ next_reason: 'retry' }));
  check('retry text', /retrying after an error/.test(d.getElementById('list-next-update').textContent));
  await show(baseStatus({ next_reason: 'waiting_wifi' }));
  check('Wi-Fi wait text in the row', /Waiting for Wi-Fi/.test(d.getElementById('list-sched-summary').textContent));
  await show(baseStatus({ interval_hours: 0, next_update: null, next_reason: 'off' }));
  check('Off in the row', d.getElementById('list-sched-summary').textContent === 'Off (manual only)');

  // 6) Filter Lists shortcut opens Settings -> Filter updates.
  d.querySelector('.nav-btn[data-tab="filters"]').click();
  await sleep(50);
  d.querySelector('[data-open-sheet="filter-lists"]').click();
  await sleep(80);
  check('mini line shows next update', /Next automatic update:/.test(d.getElementById('list-next-update-mini').textContent));
  d.getElementById('btn-open-list-schedule').click();
  await sleep(100);
  check('shortcut: Settings tab active', d.getElementById('tab-settings').classList.contains('active'));
  check('shortcut: Filter updates sheet open', !cs.classList.contains('hidden') && sheet.classList.contains('active'));
  w.close();

  // 7) Translated (zh-CN).
  ({ w, d, srv } = await boot('zh-CN'));
  d.querySelector('.nav-btn[data-tab="settings"]').click();
  await sleep(100);
  const r2 = d.querySelector('#tab-settings [data-open-sheet="list-updates"]');
  check('zh-CN: row title translated', /过滤器更新/.test(r2.textContent), r2.textContent);
  check('zh-CN: subtitle translated', /每 24 小时/.test(d.getElementById('list-sched-summary').textContent) && /明天/.test(d.getElementById('list-sched-summary').textContent), d.getElementById('list-sched-summary').textContent);
  r2.click();
  await sleep(100);
  check('zh-CN: sheet title translated', d.getElementById('category-sheet-title').textContent === '过滤器更新', d.getElementById('category-sheet-title').textContent);
  check('zh-CN: Update now translated', d.getElementById('list-update-now-label').textContent === '立即更新');
  w.close();

  console.log(failed ? `${failed} check(s) failed` : 'all filter-update page checks passed');
  process.exit(failed ? 1 : 0);
})();
