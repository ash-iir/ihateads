// v1.0.141: firewall options (roaming, LAN, schedule, new apps), log multi-select, settings
// search and backup parts, driven through the real WebUI with a stub API.
// Run: npm i --no-save jsdom@24 && node tests/js/fw_logs_search_backup.test.js
'use strict';
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const path = require('path');
const P = path.join(__dirname, '..', '..', 'module', 'webroot') + '/';

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const html = fs.readFileSync(P + 'index.html', 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://mui.kernelsu.org/', virtualConsole: new VirtualConsole() });
  const w = dom.window;
  if (w.document.readyState !== 'complete') await new Promise((r) => w.addEventListener('load', r));
  Object.defineProperty(w.navigator, 'languages', { value: ['en'], configurable: true });
  w.__WEBUI_TOKEN = 'test-token';
  const cfg = {
    enabled: true, filter_lists: [], custom_block: ['old.example'], custom_allow: ['b.example'],
    firewall_rules: [{ uid: 10100, block_wifi: true, block_mobile: false }],
    proxy: { wg_config: '[Interface]\nPrivateKey = abc\n' }, proxy_profiles: [], upstream_dns: 'x', userscripts: [],
    fw_new_apps_wifi: false, fw_new_apps_mobile: false,
  };
  const posts = [];
  w.fetch = async (url, opts = {}) => {
    const u = new URL(url, 'http://127.0.0.1:15380');
    let data = { ok: true };
    if (opts.method === 'POST') posts.push({ path: u.pathname, body: JSON.parse(opts.body || '{}') });
    if (u.pathname === '/api/status') data = { enabled: true, version: '1.0.141', rules: { total_rules: 1 }, web_filter: { rules: 0 }, proxy: {}, lists_update: {} };
    else if (u.pathname === '/api/config' && opts.method !== 'POST') data = cfg;
    else if (u.pathname === '/api/apps') data = { apps: [{ uid: 10100, package: 'com.a', label: 'Alpha', system: false }, { uid: 10200, package: 'com.b', label: 'Beta', system: false }] };
    else if (u.pathname === '/api/logs') data = { logs: [
      { domain: 'a.example', blocked: false, timestamp: 3, uid: 10100 },
      { domain: 'b.example', blocked: false, timestamp: 2, uid: 10100 },
      { domain: 'c.example', blocked: true, timestamp: 1, uid: 10200 },
    ], apps: {} };
    else if (u.pathname === '/api/stats') data = { hourly: [] };
    return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  const d = w.document;
  const $ = (id) => d.getElementById(id);
  const lastConfigPost = () => [...posts].reverse().find((p) => p.path === '/api/config');
  await sleep(300);

  // ---- firewall ----
  d.querySelector('[data-tab="https"]').click();
  await sleep(300);
  d.querySelector('[data-apps-mode="firewall"]').click();
  await sleep(300);
  const more = d.querySelector('[data-fw-more="10100"]');
  check('firewall row has the ▾ options button', !!more);
  more.click();
  await sleep(50);
  check('options open under the app', !!d.querySelector('[data-fw-detail="10100"]'));
  const lan = d.querySelector('[data-fw-opt="block_lan"][data-uid="10100"]');
  lan.checked = true; lan.dispatchEvent(new w.Event('change', { bubbles: true }));
  const sched = d.querySelector('[data-fw-sched-on="10100"]');
  sched.checked = true; sched.dispatchEvent(new w.Event('change', { bubbles: true }));
  await sleep(50);
  d.querySelector('[data-fw-day="0"][data-uid="10100"]').click(); // Monday off -> Tue–Fri
  await sleep(500);
  let body = lastConfigPost() && lastConfigPost().body;
  const r = body && (body.firewall_rules || []).find((x) => x.uid === 10100);
  check('rule saved with LAN block', r && r.block_lan === true && r.block_wifi === true, JSON.stringify(r));
  check('schedule saved: Tue–Fri 09:00–17:00', r && r.sched_days === 30 && r.sched_start === 540 && r.sched_end === 1020, JSON.stringify(r));
  check('tags show the schedule', /09:00–17:00/.test(d.querySelector('#fw-list').textContent));
  const nw = $('fw-new-mobile');
  nw.checked = true; nw.dispatchEvent(new w.Event('change'));
  await sleep(50);
  body = lastConfigPost().body;
  check('block new apps saved', body.fw_new_apps_mobile === true && body.fw_new_apps_wifi === false, JSON.stringify(body));

  // ---- logs multi-select ----
  d.querySelector('[data-tab="logs"]').click();
  await sleep(400);
  $('log-select-toggle').click();
  await sleep(50);
  check('select mode shows the bulk bar', !$('log-bulk').classList.contains('hidden'));
  d.querySelector('#log-list [data-domain-menu="a.example"]').click();
  d.querySelector('#log-list [data-domain-menu="b.example"]').click();
  await sleep(50);
  check('two rows picked', $('log-bulk-count').textContent === '2 selected', $('log-bulk-count').textContent);
  check('no domain menu opened while selecting', !d.querySelector('#action-menu:not(.hidden)'));
  $('log-bulk-block').click();
  await sleep(100);
  body = lastConfigPost().body;
  check('bulk block adds both and lifts their allow rule',
    JSON.stringify(body.custom_block_add) === '["a.example","b.example"]' && JSON.stringify(body.custom_allow_remove) === '["a.example","b.example"]', JSON.stringify(body));
  check('select mode ends after the action', $('log-bulk').classList.contains('hidden'));

  // ---- settings search ----
  d.querySelector('[data-tab="settings"]').click();
  await sleep(200);
  const inp = $('settings-search');
  inp.value = 'kill switch';
  inp.dispatchEvent(new w.Event('input'));
  await sleep(200);
  const hits = [...d.querySelectorAll('#settings-search-results [data-settings-hit] strong')].map((x) => x.textContent);
  check('search finds the Kill Switch inside the VPN sheet', hits.includes('Kill Switch'), hits.join('|'));
  check('categories hidden while searching', d.querySelector('#tab-settings > .cat-section-label').classList.contains('hidden'));
  inp.value = '';
  inp.dispatchEvent(new w.Event('input'));
  await sleep(200);
  check('categories back when the search is cleared', !d.querySelector('#tab-settings > .cat-section-label').classList.contains('hidden'));

  // ---- backup parts ----
  let exported = null;
  // jsdom's Blob has no text() in some versions: read the parts directly.
  w.Blob = class { constructor(parts) { this._t = parts.join(''); } text() { return Promise.resolve(this._t); } };
  w.URL.createObjectURL = (blob) => { blob.text().then((t) => { exported = JSON.parse(t); }); return 'blob:x'; };
  w.URL.revokeObjectURL = () => {};
  w.navigator.clipboard = { writeText: async () => {} };
  w.confirm = () => { throw new Error('asked about private keys although VPN was left out'); };
  d.querySelector('[data-backup-part="vpn"]').checked = false;
  d.querySelector('[data-backup-part="userscripts"]').checked = false;
  $('btn-export-backup').click();
  await sleep(300);
  check('export leaves VPN keys out', exported && !('proxy' in exported) && !('proxy_profiles' in exported), exported && Object.keys(exported).join(','));
  check('export keeps the other parts', exported && 'firewall_rules' in exported && 'custom_block' in exported && 'enabled' in exported);

  console.log(failed ? `\n${failed} failed` : '\nall ok');
  w.close();
  process.exit(failed ? 1 : 0);
})();
