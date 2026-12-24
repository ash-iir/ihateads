// v1.0.142: Advanced settings sheet and the DNS server test before saving, driven through the
// real WebUI with a stub API.
// Run: npm i --no-save jsdom@24 && node tests/js/advanced.test.js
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
  let testAnswer = { ok: false, error: 'timed out' };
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
    else if (u.pathname === '/api/dns/test') data = testAnswer;
    else if (u.pathname === '/api/debug') data = { har: true, har_left_secs: 1700, requests: 5, pages_on: false, pages: 1 };
    else if (u.pathname === '/api/debug/pages') data = { pages: [{ at_ms: 1, url: 'https://news.example/a', scriptlets: ['setConstant(x)'], hide_rules: 9, hidden: 4, top_selectors: [['.ad', 4]], errors: ['setConstant: boom'] }] };
    else if (u.pathname === '/api/debug/har/save') data = { ok: true, path: '/storage/emulated/0/Download/x.har', entries: 5 };
    return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  const d = w.document;
  const $ = (id) => d.getElementById(id);
  const lastConfigPost = () => [...posts].reverse().find((p) => p.path === '/api/config');
  await sleep(300);

  const click = (el) => el.dispatchEvent(new w.MouseEvent('click', { bubbles: true }));
  d.querySelector('[data-tab="settings"]').click();
  await sleep(200);
  check('Advanced row in Settings', !!$('row-advanced'));
  $('row-advanced').click();
  await sleep(200);
  check('sheet opens on the DNS part', d.querySelector('[data-adv-panel="dns"]').classList.contains('active'));
  check('defaults shown', $('adv-blocked-ttl').value === '60' && $('adv-local-names').checked && $('adv-validate').checked && !$('adv-block-ech').checked);
  check('no changed pill at defaults', $('adv-pill').classList.contains('hidden'));

  click(d.querySelector('[data-adv-ttl="300"]'));
  await sleep(50);
  check('TTL preset saves', lastConfigPost().body.blocked_ttl === 300);

  $('adv-fb-input').value = '*.Corp.Example.';
  click($('adv-fb-add'));
  await sleep(50);
  check('domain saved normalized', JSON.stringify(lastConfigPost().body.fallback_domains) === '["corp.example"]', JSON.stringify(lastConfigPost().body));

  const before = posts.length;
  $('adv-port-input').value = '443';
  click($('adv-port-add'));
  await sleep(50);
  check('443 refused in the page', posts.length === before);

  d.querySelector('[data-adv-tab="filter"]').click();
  check('Filtering part opens', d.querySelector('[data-adv-panel="filter"]').classList.contains('active'));
  $('adv-quic-input').value = 'Beta';
  click($('adv-quic-add'));
  await sleep(50);
  check('app saved by uid', JSON.stringify(lastConfigPost().body.quic_allowed_uids) === '[10200]', JSON.stringify(lastConfigPost().body));

  const ech = $('adv-block-ech');
  ech.checked = true; ech.dispatchEvent(new w.Event('change'));
  await sleep(50);
  check('ECH switch saves', lastConfigPost().body.block_ech === true);

  // Custom DNS server is tested first; a failed test asks before saving.
  let asked = 0;
  w.confirm = () => { asked++; return false; };
  $('upstream-dns').value = 'https://dead.example/dns-query';
  const n0 = posts.filter((p) => p.path === '/api/config').length;
  $('settings-form').dispatchEvent(new w.Event('submit', { cancelable: true }));
  await sleep(100);
  check('failed test asks and does not save', asked === 1 && posts.filter((p) => p.path === '/api/config').length === n0);
  check('test called with the new server', posts.some((p) => p.path === '/api/dns/test' && p.body.upstream === 'https://dead.example/dns-query'));
  testAnswer = { ok: true, ms: 42 };
  $('settings-form').dispatchEvent(new w.Event('submit', { cancelable: true }));
  await sleep(100);
  check('working server is saved', lastConfigPost().body.upstream_dns === 'https://dead.example/dns-query');

  w.confirm = () => true;
  click($('adv-reset'));
  await sleep(50);
  const r = lastConfigPost().body;
  check('reset sends all defaults', r.blocked_ttl === 60 && r.local_names_to_network === true && r.block_ech === false && Array.isArray(r.quic_allowed_uids) && r.quic_allowed_uids.length === 0);

  // Debug tab: switches post to /api/debug, page log shows counts and errors.
  $('row-advanced').click();
  await sleep(100);
  d.querySelector('[data-adv-tab="debug"]').click();
  await sleep(150);
  check('Debug tab opens, reset hidden', d.querySelector('[data-adv-panel="debug"]').classList.contains('active') && $('adv-reset').classList.contains('hidden'));
  check('status shows recording', $('dbg-har').checked && /5/.test($('dbg-har-status').textContent));
  check('page log lists the page', /news\.example/.test($('dbg-page-list').textContent) && /4 hidden/.test($('dbg-page-list').textContent) && /boom/.test($('dbg-page-list').innerHTML));
  const pg = $('dbg-pages');
  pg.checked = true; pg.dispatchEvent(new w.Event('change'));
  await sleep(80);
  check('page log switch posts', posts.some((p) => p.path === '/api/debug' && p.body.pages === true));
  click($('dbg-har-save'));
  await sleep(80);
  check('HAR save called', posts.some((p) => p.path === '/api/debug/har/save'));
  d.querySelector('[data-adv-tab="dns"]').click();

  // Search finds the new sheet.
  $('category-sheet') && $('category-sheet').classList.add('hidden');
  const inp = $('settings-search');
  inp.value = 'bootstrap';
  inp.dispatchEvent(new w.Event('input'));
  await sleep(150);
  check('settings search finds Bootstrap DNS', [...d.querySelectorAll('#settings-search-results [data-settings-hit] strong')].some((x) => x.textContent === 'Bootstrap DNS'));

  console.log(failed ? `\n${failed} failed` : '\nall ok');
  w.close();
  process.exit(failed ? 1 : 0);
})();
