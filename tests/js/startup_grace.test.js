// WebUI opened while the daemon is still starting (right after an install or update): no red
// "Daemon Offline" for the first seconds, a calm "Starting…" state instead, then the normal
// dashboard as soon as the daemon answers.
// Run: npm i --no-save jsdom@24 && node tests/js/startup_grace.test.js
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
  let up = false;
  w.fetch = async (url) => {
    if (!up) throw new w.TypeError('Failed to fetch');
    const u = new URL(url, 'http://127.0.0.1:15380');
    let data = { ok: true };
    if (u.pathname === '/api/status') data = { enabled: true, version: '1.0.132', dns_port: 5353, http_port: 8443, upstream_mode: 'doh', rules: { total_rules: 250000 }, web_filter: { rules: 0 }, proxy: {}, lists_update: { running: false, initial: false } };
    else if (u.pathname === '/api/stats') data = { dns_total: 0, https_total: 0, hourly: [] };
    else if (u.pathname === '/api/config') data = { enabled: true, filter_lists: [], custom_block: [], custom_allow: [] };
    return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  const d = w.document;
  const txt = (id) => d.getElementById(id).textContent;
  d.getElementById('btn-topbar-refresh').click();
  await sleep(300);

  check('daemon starting: no red offline banner', d.getElementById('offline-banner').classList.contains('hidden'));
  check('daemon starting: hero says Starting…', txt('status-title') === 'Starting…', txt('status-title'));
  check('daemon starting: status pill says Starting…', txt('status-pill') === 'Starting…', txt('status-pill'));
  check('daemon starting: body not in offline state', !d.body.classList.contains('state-offline'));
  check('daemon starting: power button not "Daemon Offline"', d.getElementById('master-power').dataset.stateLabel === 'Starting…', d.getElementById('master-power').dataset.stateLabel);

  up = true;
  d.getElementById('btn-topbar-refresh').click();
  await sleep(300);
  check('daemon up: Protected', txt('status-title') === 'Protected', txt('status-title'));

  up = false;
  d.getElementById('btn-topbar-refresh').click();
  await sleep(300);
  check('daemon lost after it was up: real offline banner', !d.getElementById('offline-banner').classList.contains('hidden'));

  // In-app update: the daemon restarts after it was up; that is "Starting…", not Offline.
  up = true;
  d.getElementById('btn-topbar-refresh').click();
  await sleep(300);
  w.localStorage.setItem('iha_update_at', String(Date.now()));
  up = false;
  d.getElementById('btn-topbar-refresh').click();
  await sleep(300);
  check('restart after update: no offline banner', d.getElementById('offline-banner').classList.contains('hidden'));
  check('restart after update: Starting…', txt('status-title') === 'Starting…', txt('status-title'));
  w.localStorage.setItem('iha_update_at', String(Date.now() - 200000));
  d.getElementById('btn-topbar-refresh').click();
  await sleep(300);
  check('long after the update: real offline banner', !d.getElementById('offline-banner').classList.contains('hidden'));

  console.log(failed ? `\n${failed} failed` : '\nall ok');
  w.close();
  process.exit(failed ? 1 : 0);
})();
