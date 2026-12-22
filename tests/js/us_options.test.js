// Site Scripts -> per-script options panel: header details (sites, @grant, @connect), Mobile
// sites / Desktop mode switches, "Off on these sites" list, editor for scripts with inline
// code, and the recent-errors list.
// Run: npm i --no-save jsdom@24 && node tests/js/us_options.test.js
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
  const posts = [];
  const cfg = {
    userscripts: [
      { id: 'remote-a', name: 'Remote A', enabled: true, domains: ['*'], source_url: 'https://x.org/a.user.js', version: '1.0' },
      { id: 'local-b', name: 'Local B', enabled: true, domains: ['example.com'], code: 'window.b=1' },
    ],
  };
  const meta = { 'remote-a': { ok: true, version: '1.0', sites: ['*://www.youtube.com/*'], grants: ['GM_download', 'none'], connects: ['api.x.org'] } };
  const errors = { 'remote-a': [{ time: 1766440000, host: 'www.youtube.com', message: 'TypeError: x is null', count: 3 }] };
  w.fetch = async (url, init) => {
    const u = new URL(url, 'http://127.0.0.1:15380');
    let data = {};
    if (u.pathname === '/api/config' && init && init.method === 'POST') {
      const patch = JSON.parse(init.body);
      posts.push(patch);
      Object.assign(cfg, patch);
      data = { ok: true, config: cfg };
    } else if (u.pathname === '/api/config') data = cfg;
    else if (u.pathname === '/api/userscripts/meta') data = { ok: true, meta };
    else if (u.pathname === '/api/userscripts/errors') data = { ok: true, errors };
    return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  await sleep(300);
  const $ = (s) => w.document.querySelector(s);
  const click = (el) => el && el.dispatchEvent(new w.MouseEvent('click', { bubbles: true, cancelable: true }));
  check('installed list rendered', w.document.querySelectorAll('#userscripts-list [data-us-opts]').length === 2);
  click($('[data-us-opts="0"]'));
  await sleep(100);
  const panel = $('[data-us-opts-for="remote-a"]');
  check('options panel opens under the row', !!panel);
  const text = panel ? panel.textContent : '';
  check('shows sites, permissions (no "none"), connects', /www\.youtube\.com/.test(text) && /GM_download/.test(text) && !/GM_download, none/.test(text) && /api\.x\.org/.test(text), text.replace(/\s+/g, ' ').slice(0, 200));
  check('shows the recent error with count', /x is null/.test(text) && /×3/.test(text));
  check('remote script has no code editor', !panel.querySelector('.us-edit'));
  // Off on a site
  const inp = panel.querySelector('[data-us-offin="0"]');
  inp.value = 'https://M.YouTube.com/watch?v=1';
  click(panel.querySelector('[data-us-offadd="0"]'));
  await sleep(100);
  const last = posts[posts.length - 1];
  check('site added to disabled_sites as a bare host', last && last.userscripts[0].disabled_sites && last.userscripts[0].disabled_sites[0] === 'm.youtube.com', JSON.stringify(last && last.userscripts[0]));
  // Mobile sites switch
  const sw = $('[data-us-opts-for="remote-a"] [data-us-opt="mobile_hosts"]');
  sw.checked = true;
  sw.dispatchEvent(new w.Event('change', { bubbles: true }));
  await sleep(100);
  check('Mobile sites switch saves mobile_hosts', posts[posts.length - 1].userscripts[0].mobile_hosts === true);
  // invalid site is refused
  const n0 = posts.length;
  const inp2 = $('[data-us-opts-for="remote-a"] [data-us-offin="0"]');
  inp2.value = 'not a host';
  click($('[data-us-opts-for="remote-a"] [data-us-offadd="0"]'));
  await sleep(50);
  check('invalid site is not saved', posts.length === n0);
  // local script editor
  click($('[data-us-opts="1"]'));
  await sleep(100);
  const lp = $('[data-us-opts-for="local-b"]');
  check('inline script has an editor', !!(lp && lp.querySelector('.us-edit')));
  lp.querySelector('[data-us-editcode="1"]').value = 'window.b=2';
  lp.querySelector('[data-us-editdom="1"]').value = 'example.com, example.org';
  click(lp.querySelector('[data-us-editsave="1"]'));
  await sleep(100);
  const le = posts[posts.length - 1].userscripts[1];
  check('editor saves code and domains', le.code === 'window.b=2' && le.domains.join() === 'example.com,example.org');
  console.log(failed ? `${failed} FAILED` : 'all script options checks passed');
  process.exit(failed ? 1 : 0);
})();
