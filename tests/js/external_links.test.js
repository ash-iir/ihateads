// Outside links (script stores, release notes) open in the default browser through the root
// bridge, so the in-page script installer can run there; async exec only, only plain https
// URLs, and without a root bridge the link opens as usual.
// Run: npm i --no-save jsdom@24 && node tests/js/external_links.test.js
'use strict';
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const path = require('path');
const P = path.join(__dirname, '..', '..', 'module', 'webroot') + '/';

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function page(withBridge) {
  const html = fs.readFileSync(P + 'index.html', 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://mui.kernelsu.org/', virtualConsole: new VirtualConsole() });
  const w = dom.window;
  if (w.document.readyState !== 'complete') await new Promise((r) => w.addEventListener('load', r));
  Object.defineProperty(w.navigator, 'languages', { value: ['en'], configurable: true });
  w.__WEBUI_TOKEN = 'test-token';
  const env = { calls: [], w };
  if (withBridge) {
    w.ksu = { exec(cmd, opts, cb) { env.calls.push({ cmd, async: typeof cb === 'string' }); if (typeof cb === 'string' && w[cb]) w[cb](0, '', ''); return ''; } };
  }
  env.cfg = { userscripts: [] };
  w.fetch = async (url) => {
    const u = new URL(url, 'http://127.0.0.1:15380');
    const data = u.pathname === '/api/config' ? env.cfg : {};
    return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  return env;
}

function clickLink(w, href) {
  const a = w.document.createElement('a');
  a.href = href; a.target = '_blank'; a.rel = 'noopener'; a.textContent = 'x';
  w.document.body.appendChild(a);
  const ev = new w.MouseEvent('click', { bubbles: true, cancelable: true, button: 0 });
  a.dispatchEvent(ev);
  a.remove();
  return ev.defaultPrevented;
}

(async () => {
  const a = await page(true);
  await sleep(200);
  const opens = () => a.calls.filter((c) => c.cmd.startsWith('am start -a android.intent.action.VIEW'));
  const chip = a.w.document.querySelector('a.us-store-chip');
  check('store chip exists', !!chip);
  const ev = new a.w.MouseEvent('click', { bubbles: true, cancelable: true, button: 0 });
  chip.dispatchEvent(ev);
  check('store chip opens in the default browser', opens().length === 1 && opens()[0].cmd.includes("-d 'https://greasyfork.org/en/scripts'"), JSON.stringify(a.calls));
  check('WebView navigation is stopped', ev.defaultPrevented);
  check('open uses async exec', opens().every((c) => c.async));
  const n = opens().length;
  check("URL with a quote is not passed to the shell", !clickLink(a.w, "https://example.com/a'b") && opens().length === n);
  check('http link is left alone', !clickLink(a.w, 'http://example.com/') && opens().length === n);
  check('URL with query is opened', clickLink(a.w, 'https://github.com/ash-iir/ihateads/releases?x=1&y=2#top') && opens().length === n + 1);
  a.w.close();

  const b = await page(false);
  await sleep(200);
  check('no root bridge: link opens as usual', !clickLink(b.w, 'https://greasyfork.org/en/scripts'));
  b.w.close();

  // A script installed from the browser shows up when the WebUI comes back on screen.
  const c = await page(true);
  await sleep(300);
  c.cfg = { userscripts: [{ id: 'demo', name: 'Demo Script', enabled: true, domains: ['*'], code: '', source_url: 'https://greasyfork.org/x.user.js' }] };
  Object.defineProperty(c.w.document, 'hidden', { value: false, configurable: true });
  c.w.document.dispatchEvent(new c.w.Event('visibilitychange'));
  await sleep(300);
  const list = c.w.document.getElementById('userscripts-list');
  check('installed list refreshes when the WebUI is back on screen', list && list.textContent.includes('Demo Script'), list && list.textContent.slice(0, 200));
  c.cfg = { userscripts: [...c.cfg.userscripts, { id: 'demo2', name: 'Second Script', enabled: true, domains: ['*'], code: '', source_url: 'https://greasyfork.org/y.user.js' }] };
  c.w.dispatchEvent(new c.w.Event('focus'));
  await sleep(300);
  check('installed list refreshes on window focus', list.textContent.includes('Second Script'), list.textContent.slice(0, 200));
  c.w.close();

  console.log(failed ? `${failed} FAILED` : 'all passed');
  process.exit(failed ? 1 : 0);
})();
