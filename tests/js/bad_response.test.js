// A 2xx reply that is not JSON (captive portal / proxy page, cut-off body) must not count as an
// answer from ihateadsd: the WebUI must not switch to "online" or treat it as success.
// Run: npm i --no-save jsdom@24 && node tests/js/bad_response.test.js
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
  let mode = 'html';
  w.fetch = async (url) => {
    const u = new URL(url, 'http://127.0.0.1:15380');
    if (mode === 'html') {
      return { ok: true, status: 200, json: async () => { throw new SyntaxError('Unexpected token <'); }, text: async () => '<html>login</html>' };
    }
    let data = { ok: true };
    if (u.pathname === '/api/status') data = { enabled: true, version: '1.0.150', dns_port: 5353, http_port: 8443, upstream_mode: 'doh', rules: { total_rules: 1000 }, web_filter: { rules: 0 }, proxy: {}, lists_update: { running: false, initial: false } };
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
  check('non-JSON 200: no state rendered from an empty answer', ['Connecting…', 'Starting…'].includes(txt('status-title')), txt('status-title'));

  mode = 'json';
  d.getElementById('btn-topbar-refresh').click();
  await sleep(300);
  check('real JSON answer: Protected', txt('status-title') === 'Protected', txt('status-title'));

  console.log(failed ? `\n${failed} failed` : '\nall ok');
  w.close();
  process.exit(failed ? 1 : 0);
})();
