// WebUI first run: while the filter lists are still downloading the dashboard must not claim
// "Protected · 20 rules"; the top badge, hero, orbit chip, Filters row and list buttons show the
// download live, and the config is reloaded once the download finishes.
// Run: npm i --no-save jsdom@24 && node tests/js/first_run.test.js
'use strict';
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const path = require('path');
const P = path.join(__dirname, '..', '..', 'module', 'webroot') + '/';

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function status(lu) {
  return {
    enabled: true, version: '1.0.131', dns_port: 5353, dns6_port: 5354, http_port: 8443, upstream_mode: 'doh',
    rules: { total_rules: 20 }, web_filter: { rules: 0 }, proxy: {}, lists_update: lu,
  };
}

(async () => {
  const html = fs.readFileSync(P + 'index.html', 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://mui.kernelsu.org/', virtualConsole: new VirtualConsole() });
  const w = dom.window;
  if (w.document.readyState !== 'complete') await new Promise((r) => w.addEventListener('load', r));
  Object.defineProperty(w.navigator, 'languages', { value: ['en'], configurable: true });
  w.__WEBUI_TOKEN = 'test-token';
  const srv = { status: status({ running: true, done: 3, total: 9, initial: true }), configLoads: 0, posts: [] };
  w.fetch = async (url, init = {}) => {
    const u = new URL(url, 'http://127.0.0.1:15380');
    const method = (init.method || 'GET').toUpperCase();
    if (method === 'POST') srv.posts.push(u.pathname);
    let data = { ok: true };
    if (u.pathname === '/api/status') data = srv.status;
    else if (u.pathname === '/api/stats') data = { dns_total: 0, https_total: 0, hourly: [] };
    else if (u.pathname === '/api/config') { srv.configLoads++; data = { enabled: true, filter_lists: [], custom_block: [], custom_allow: [] }; }
    return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  await sleep(300);
  const d = w.document;
  const txt = (id) => d.getElementById(id).textContent;
  d.getElementById('btn-topbar-refresh').click();
  await sleep(150);

  check('top badge shows Lists 3/9', txt('rules-badge') === 'Lists 3/9', txt('rules-badge'));
  check('hero does not say Protected', txt('status-title') === 'Setting up' && txt('hero-status-badge') === 'Setting up', txt('status-title'));
  check('status pill does not say Protected', txt('status-pill') === 'Setting up', txt('status-pill'));
  check('sub line says downloading', txt('status-sub') === 'Downloading filter lists…', txt('status-sub'));
  check('orbit chip shows progress, not 20', txt('orbit-rules-count') === 'Lists 3/9', txt('orbit-rules-count'));
  check('Filters row shows progress, not Active', txt('filter-lists-pill') === 'Lists 3/9', txt('filter-lists-pill'));
  check('Update lists quick action busy while running', d.getElementById('qa-update-lists').disabled === true);

  const before = srv.configLoads;
  srv.status = status({ running: false, done: 9, total: 9, initial: false });
  srv.status.rules.total_rules = 250000;
  d.getElementById('btn-topbar-refresh').click();
  await sleep(200);
  check('after finish: Protected', txt('status-title') === 'Protected', txt('status-title'));
  check('after finish: rule count', /250,000 rules/.test(txt('rules-badge')), txt('rules-badge'));
  check('after finish: Filters row Active', txt('filter-lists-pill') === 'Active', txt('filter-lists-pill'));
  check('after finish: quick action enabled', d.getElementById('qa-update-lists').disabled === false);
  check('after finish: config reloaded for fresh per-list counts', srv.configLoads > before);

  srv.status = status({ running: false, done: 2, total: 9, initial: true });
  d.getElementById('btn-topbar-refresh').click();
  await sleep(150);
  check('failed/offline first download: not stuck on "Downloading"', txt('rules-badge') === 'Lists not downloaded' && /Tap Update lists/.test(txt('status-sub')), `${txt('rules-badge')} | ${txt('status-sub')}`);
  check('failed first download: Update lists usable', d.getElementById('qa-update-lists').disabled === false);

  console.log(failed ? `\n${failed} FAILED` : '\nall ok');
  process.exit(failed ? 1 : 0);
})();
