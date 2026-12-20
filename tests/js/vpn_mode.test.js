// WireGuard Routing Mode (Settings -> Proxy & WireGuard VPN -> Options), v1.0.129: the
// Exclude / Include control switches at once, saves in the background with only the latest
// choice sent, never aborts or piles up requests on rapid taps, keeps both app lists, shows
// a clear empty text per mode, and goes back (with a message) when a save really fails.
// Run: npm i --no-save jsdom@24 && node tests/js/vpn_mode.test.js
'use strict';
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const path = require('path');
const P = path.join(__dirname, '..', '..', 'module', 'webroot') + '/';

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function baseConfig(over = {}) {
  return {
    enabled: true,
    excluded_uids: [10652, 10768],
    filter_lists: [], custom_block: [], custom_allow: [],
    proxy: {
      enabled: true, protocol: 'wireguard', host: '', port: 1080, username: '', password: '',
      wg_config: '[Interface]\nAddress = 10.5.0.2/16\n', route_dns: true, route_https: true,
      kill_switch: false, vpn_mode: 'exclude', vpn_include_uids: [],
      ...over,
    },
    proxy_profiles: [], active_proxy_id: '',
  };
}

async function boot(lang = 'en', proxyOver = {}) {
  const html = fs.readFileSync(P + 'index.html', 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://mui.kernelsu.org/', virtualConsole: new VirtualConsole() });
  const w = dom.window;
  if (w.document.readyState !== 'complete') await new Promise((r) => w.addEventListener('load', r));
  Object.defineProperty(w.navigator, 'languages', { value: [lang], configurable: true });
  w.__WEBUI_TOKEN = 'test-token';
  // srv.delay: how long the daemon takes to answer a mode save; srv.failNext: answer the next
  // N mode saves with an error; srv.inflight / srv.maxInflight: concurrent mode saves.
  const srv = { cfg: baseConfig(proxyOver), posts: [], delay: 0, failNext: 0, inflight: 0, maxInflight: 0 };
  w.fetch = async (url, init = {}) => {
    const u = new URL(url, 'http://127.0.0.1:15380');
    const method = (init.method || 'GET').toUpperCase();
    let data = { ok: true };
    let status = 200;
    if (u.pathname === '/api/config' && method === 'GET') data = JSON.parse(JSON.stringify(srv.cfg));
    else if (u.pathname === '/api/config' && method === 'POST') {
      const body = init.body ? JSON.parse(init.body) : {};
      const isMode = body.proxy && 'vpn_mode' in body.proxy;
      srv.posts.push({ body, at: Date.now() });
      if (isMode) { srv.inflight++; srv.maxInflight = Math.max(srv.maxInflight, srv.inflight); }
      // the page's own abort (timeout) must never be what ends a request
      if (init.signal && init.signal.aborted) throw Object.assign(new Error('aborted early'), { name: 'AbortError' });
      await sleep(srv.delay);
      if (init.signal && init.signal.aborted) { if (isMode) srv.inflight--; srv.aborted = (srv.aborted || 0) + 1; throw Object.assign(new w.Error('signal is aborted without reason'), { name: 'AbortError' }); }
      if (isMode) srv.inflight--;
      if (isMode && srv.failNext > 0) {
        srv.failNext--;
        status = 500;
        data = { ok: false, error: 'wireguard.sh rules failed: test', config: JSON.parse(JSON.stringify(srv.cfg)) };
      } else {
        if (body.proxy) Object.assign(srv.cfg.proxy, body.proxy);
        data = { ok: true, config: JSON.parse(JSON.stringify(srv.cfg)), wg_pending: false };
      }
    }
    return { ok: status < 400, status, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', ...(lang === 'en' ? [] : ['locales/' + lang + '.js']), 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  await sleep(300);
  const d = w.document;
  const tap = (mode) => {
    const r = d.querySelector(`input[name="proxy_vpn_mode"][value="${mode}"]`);
    r.checked = true;
    r.dispatchEvent(new w.Event('change', { bubbles: true }));
  };
  const checked = () => d.querySelector('input[name="proxy_vpn_mode"]:checked')?.value;
  const summary = () => d.getElementById('vpn-scope-summary').textContent.replace(/\s+/g, ' ').trim();
  const toastText = () => d.getElementById('toast').textContent;
  const modePosts = () => srv.posts.filter((p) => p.body.proxy && 'vpn_mode' in p.body.proxy).map((p) => p.body.proxy.vpn_mode);
  const settle = async (max = 5000) => { const t0 = Date.now(); await sleep(50); while (Date.now() - t0 < max && /Saving/.test(summary())) await sleep(25); await sleep(50); };
  return { w, d, srv, tap, checked, summary, toastText, modePosts, settle };
}

(async () => {
  // 1) Loaded state: Exclude with the two excluded apps.
  let p = await boot('en');
  check('loads Exclude from the daemon', p.checked() === 'exclude');
  check('Exclude summary counts the excluded apps', /All apps except 2 excluded use VPN/.test(p.summary()), p.summary());

  // 2) One tap: the page switches at once (before the daemon answers) and says it is saving.
  p.srv.delay = 400;
  p.tap('include');
  check('tap: control shows Include at once', p.checked() === 'include');
  check('tap: Include empty text at once', /No apps included yet — no app uses the VPN/.test(p.summary()), p.summary());
  check('tap: the excluded list is kept and said so', /Excluded apps kept for Exclude mode: 2/.test(p.summary()), p.summary());
  check('tap: "Saving…" while the save is pending', /Saving…/.test(p.summary()), p.summary());
  await p.settle();
  check('one tap -> one save of include', p.modePosts().join(',') === 'include', p.modePosts().join(','));
  check('saved: "Saving…" gone, still Include', !/Saving/.test(p.summary()) && p.checked() === 'include');
  check('saved: confirmation toast', /VPN Include Mode active/.test(p.toastText()), p.toastText());
  check('excluded_uids never sent by a mode switch', !p.srv.posts.some((x) => 'excluded_uids' in x.body));

  // 3) Five quick alternations while the daemon is slow: no abort, no pile-up, last one wins.
  p = await boot('en');
  p.srv.delay = 600;
  const seq = ['include', 'exclude', 'include', 'exclude', 'include'];
  for (const m of seq) { p.tap(m); await sleep(40); }
  check('rapid taps: control follows every tap', p.checked() === 'include');
  await p.settle();
  const posts = p.modePosts();
  check('rapid taps: at most 2 saves sent', posts.length <= 2 && posts.length >= 1, posts.join(','));
  check('rapid taps: last save is the last choice', posts[posts.length - 1] === 'include', posts.join(','));
  check('rapid taps: never two saves at once', p.srv.maxInflight === 1, String(p.srv.maxInflight));
  check('rapid taps: no aborted request', !p.srv.aborted, String(p.srv.aborted));
  check('rapid taps: daemon ends on the last choice', p.srv.cfg.proxy.vpn_mode === 'include');
  check('rapid taps: no error toast', !/fail|abort|not changed/i.test(p.toastText()), p.toastText());
  check('rapid taps: both lists kept', p.srv.cfg.excluded_uids.join(',') === '10652,10768' && p.srv.cfg.proxy.vpn_include_uids.length === 0);

  // 4) Taps while a save is in flight: the in-flight one finishes, then only the latest goes.
  p = await boot('en');
  p.srv.delay = 500;
  p.tap('include');
  await sleep(300); // debounce over, save of "include" in flight
  for (const m of ['exclude', 'include', 'exclude']) { p.tap(m); await sleep(30); }
  await p.settle();
  check('in-flight + 3 taps: exactly include then exclude', p.modePosts().join(',') === 'include,exclude', p.modePosts().join(','));
  check('in-flight + 3 taps: ends on Exclude everywhere', p.checked() === 'exclude' && p.srv.cfg.proxy.vpn_mode === 'exclude');
  check('in-flight + 3 taps: Exclude summary again', /All apps except 2 excluded use VPN/.test(p.summary()), p.summary());

  // 5) Back to the saved mode before the save starts: nothing is sent.
  p = await boot('en');
  p.tap('include'); p.tap('exclude');
  await p.settle();
  check('Include then Exclude within the debounce: no save', p.modePosts().length === 0, p.modePosts().join(','));

  // 6) A real failure: the control goes back to the daemon's mode with a clear message.
  p = await boot('en');
  p.srv.delay = 100;
  p.srv.failNext = 1;
  p.tap('include');
  await p.settle();
  check('failure: control back to Exclude', p.checked() === 'exclude');
  check('failure: clear message', /^Routing mode not changed: wireguard\.sh rules failed: test$/.test(p.toastText()), p.toastText());
  check('failure: summary back to Exclude', /All apps except 2 excluded use VPN/.test(p.summary()) && !/Saving/.test(p.summary()), p.summary());
  check('failure: the daemon kept Exclude', p.srv.cfg.proxy.vpn_mode === 'exclude');

  // 7) A failed save the user already moved away from (back to the saved mode while it was in
  // flight) is not reported, and nothing else is sent.
  p = await boot('en');
  p.srv.delay = 300;
  p.srv.failNext = 1;
  p.tap('include');
  await sleep(250);
  p.tap('exclude');
  await p.settle();
  check('failed save the user moved away from: ends on Exclude', p.checked() === 'exclude' && p.srv.cfg.proxy.vpn_mode === 'exclude');
  check('failed save the user moved away from: no error message', !/not changed/.test(p.toastText()), p.toastText());
  check('failed save the user moved away from: only that one save', p.modePosts().join(',') === 'include', p.modePosts().join(','));

  // 8) Each mode shows its own list; Exclude mentions the kept include list.
  p = await boot('en', { vpn_mode: 'include', vpn_include_uids: [10189] });
  check('Include with one app', p.checked() === 'include' && /1 app routed via VPN/.test(p.summary()), p.summary());
  p.tap('exclude');
  check('Exclude shows its own list + kept include list', /All apps except 2 excluded use VPN/.test(p.summary()) && /Included apps kept for Include mode: 1/.test(p.summary()), p.summary());
  await p.settle();
  // no excluded apps at all: the Exclude empty text
  const cfgEmpty = baseConfig(); cfgEmpty.excluded_uids = [];
  const e = await (async () => {
    const b = await boot('en');
    b.srv.cfg = cfgEmpty;
    b.tap('include'); await b.settle(); b.tap('exclude'); await b.settle();
    return b;
  })();
  check('Exclude with no excluded apps: clear empty text', /No apps excluded — all apps use the VPN/.test(e.summary()), e.summary());

  // 9) Translated (German).
  const g = await boot('de');
  g.tap('include');
  check('de: Include empty text translated', /Noch keine Apps eingeschlossen/.test(g.summary()), g.summary());
  check('de: kept list translated', /Ausgeschlossene Apps bleiben/.test(g.summary()), g.summary());
  await g.settle();

  // 10) v1.0.130 "No VPN" (WireGuard-only exclude, filtering stays on): counted with the
  // Bypass list in Exclude mode, offered only in Exclude mode with WireGuard on.
  const nv = await boot('en', { vpn_exclude_uids: [10189] });
  const shown = (id) => !nv.d.getElementById(id).classList.contains('hidden');
  check('No VPN: Exclude summary counts Bypass + No VPN apps', /All apps except 3 excluded use VPN/.test(nv.summary()), nv.summary());
  check('No VPN: filter chip and hint shown in Exclude mode', shown('chip-novpn-filter') && shown('novpn-hint'));
  check('No VPN: filter chip count', nv.d.getElementById('novpn-count').textContent === '1', nv.d.getElementById('novpn-count').textContent);
  nv.tap('include');
  check('No VPN: hidden in Include mode', !shown('chip-novpn-filter') && !shown('novpn-hint'));
  await nv.settle();
  const nvOff = await boot('en', { enabled: false, vpn_exclude_uids: [10189] });
  check('No VPN: hidden while WireGuard is off', nvOff.d.getElementById('chip-novpn-filter').classList.contains('hidden'));

  if (failed) { console.log(`\n${failed} check(s) failed`); process.exit(1); }
  console.log('\nall routing mode checks passed');
  process.exit(0);
})();
