// Issue #28: the API port only answers known root managers and apps with a grant. A WebUI host
// IHateAds does not know (a new KernelSU fork) asks for a grant for itself through its root bridge
// when the daemon cannot be reached: async exec only, at most once a minute, never without a
// root bridge, and the page comes up once the port answers.
// Run: npm i --no-save jsdom@24 && node tests/js/api_gate.test.js
'use strict';
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const path = require('path');
const P = path.join(__dirname, '..', '..', 'module', 'webroot') + '/';

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const GRANT = 'sh /data/adb/modules/ihateads/scripts/iptables.sh grant-foreground 1800 >/dev/null 2>&1';

async function page(withBridge) {
  const html = fs.readFileSync(P + 'index.html', 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://mui.kernelsu.org/', virtualConsole: new VirtualConsole() });
  const w = dom.window;
  if (w.document.readyState !== 'complete') await new Promise((r) => w.addEventListener('load', r));
  Object.defineProperty(w.navigator, 'languages', { value: ['en'], configurable: true });
  w.__WEBUI_TOKEN = 'test-token';
  const env = { up: false, calls: [], w };
  if (withBridge) {
    w.ksu = {
      exec(cmd, opts, cb) {
        env.calls.push({ cmd, async: typeof cb === 'string' });
        if (cmd === GRANT) { env.up = true; if (typeof cb === 'string' && w[cb]) w[cb](0, '', ''); }
        return '';
      },
    };
  }
  w.fetch = async (url) => {
    if (!env.up) throw new w.TypeError('Failed to fetch');
    const u = new URL(url, 'http://127.0.0.1:15380');
    let data = { ok: true };
    if (u.pathname === '/api/status') data = { enabled: true, version: '1.0.133', dns_port: 5353, http_port: 8443, upstream_mode: 'doh', rules: { total_rules: 250000 }, web_filter: { rules: 0 }, proxy: {}, lists_update: { running: false, initial: false } };
    else if (u.pathname === '/api/stats') data = { dns_total: 0, https_total: 0, hourly: [] };
    else if (u.pathname === '/api/config') data = { enabled: true, filter_lists: [], custom_block: [], custom_allow: [] };
    return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  return env;
}

(async () => {
  // Unknown manager with a root bridge: port refused -> one async grant -> page comes up.
  const a = await page(true);
  const d = a.w.document;
  d.getElementById('btn-topbar-refresh').click();
  await sleep(300);
  const grants = () => a.calls.filter((c) => c.cmd === GRANT);
  check('refused port: grant asked through the root bridge', grants().length === 1, JSON.stringify(a.calls));
  check('grant uses async exec (never blocks the page)', grants().every((c) => c.async));
  d.getElementById('btn-topbar-refresh').click();
  await sleep(300);
  check('page comes up after the grant', d.getElementById('status-title').textContent === 'Protected', d.getElementById('status-title').textContent);
  a.up = false;
  for (let i = 0; i < 3; i++) { d.getElementById('btn-topbar-refresh').click(); await sleep(150); }
  check('at most one grant a minute', grants().length === 1, String(grants().length));
  a.w.close();

  // Plain browser (no root bridge): nothing to ask, nothing thrown.
  const b = await page(false);
  b.w.document.getElementById('btn-topbar-refresh').click();
  await sleep(300);
  check('no root bridge: no grant, page shows starting/offline', b.calls.length === 0 && !b.up);
  b.w.close();

  console.log(failed ? `\n${failed} failed` : '\nall ok');
  process.exit(failed ? 1 : 0);
})();
