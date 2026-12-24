// Home shortcuts, DNS save failures and logs with a simulated daemon.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const read = file => fs.readFileSync(path.join(__dirname, '../../module/webroot', file), 'utf8');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
(async () => {
  const { window: w } = new JSDOM(read('index.html'), {
    url: 'https://mui.kernelsu.org/', runScripts: 'outside-only', pretendToBeVisual: true
  });
  const d = w.document;
  const one = selector => d.querySelector(selector);
  const click = selector => one(selector).click();
  const issues = [];
  function check(name, condition) {
    console.log(condition ? 'ok' : 'FAIL', name);
    if (!condition) issues.push(name);
  }
  let delayed;
  try {
    w.scrollTo = () => {};
    w.__WEBUI_TOKEN = 'fixture';
    w.localStorage.setItem('ihateads_ui_theme', 'editorial');
    w.fetch = async (url, opts = {}) => {
      const u = new URL(url);
      if (u.pathname === '/api/config' && opts.method === 'POST') throw new Error('test refusal');
      const data = {
        '/api/status': { enabled: true, rules: {}, web_filter: {}, proxy: {}, lists_update: {} },
        '/api/config': { filter_lists: [], proxy: {}, userscripts: [], firewall_rules: [],
          upstream_mode: 'doh', upstream_dns: 'https://dns.google/dns-query' },
        '/api/stats': { hourly: [] },
        '/api/logs': { logs: [
          {domain: 'ok.example', uid: 11, timestamp: 2, blocked: false},
          {domain: 'ads.example', uid: 12, timestamp: 1, blocked: true}
        ], apps: {} }
      }[u.pathname] || {};
      if (u.pathname === '/api/logs' && opts.method === 'GET' && delayed) {
        const pending = delayed;
        delayed = null;
        await pending;
      }
      return { ok: true, status: 200, json: async () => data };
    };
    w.eval(read('app.js'));
    await wait(180);
    click('.qa-btn[data-jump-sheet="dns"]');
    await wait(50);
    check('DNS test opens Test', one('[data-dns-panel="test"]').classList.contains('active'));
    check('DNS popup keeps Home underneath', one('#tab-dashboard.active') &&
      !one('#category-sheet').classList.contains('hidden'));
    click('[data-dns-tab="server"]');
    const before = one('#upstream-dns').value;
    click('[data-provider="cloudflare"]');
    await wait(60);
    check('failed DNS save restores provider', one('#upstream-dns').value === before &&
      one('[data-provider="google"]').classList.contains('selected'));
    if (one('#btn-pin-sheet')) {
      click('#btn-pin-sheet');
      check('pin persists', JSON.parse(w.localStorage.getItem('ihateads_home_pins')).includes('dns'));
    }
    click('#btn-sheet-close');
    await wait(80);
    if (one('#btn-pin-sheet')) {
      click('#home-pins button');
      check('shortcut reopens the saved page', one('#sheet-dns').classList.contains('active'));
      click('#btn-pin-sheet');
      check('unpin clears Home', !one('#home-pins button'));
      click('#btn-sheet-back');
      await wait(80);
    }
    click('[data-tab="settings"]');
    for (const id of ['dns', 'sni', 'vpn', 'advanced']) {
      check(id + ' has direct shortcuts', one('[data-open-sheet="' + id + '"] + .sheet-shortcuts button'));
    }
    click('[data-open-sheet="dns"] + .sheet-shortcuts button:last-child');
    check('one tap opens Test from Settings', one('#sheet-dns.active [data-dns-panel="test"].active'));
    click('#category-sheet');
    await wait(80);
    check('backdrop returns to Settings', one('#category-sheet.hidden') && one('#tab-settings.active'));
    click('[data-tab="dashboard"]');
    click('#stat-blocked');
    await wait(80);
    check('blocked tile filters logs', one('[data-log-filter="blocked"]').classList.contains('active'));
    click('#log-top-toggle');
    click('[data-log-filter="all"]');
    check('top blocked stays expanded after render', one('#log-top-toggle').getAttribute('aria-expanded') === 'true');
    click('#log-top-toggle');
    check('top blocked can collapse', one('#log-top-toggle').getAttribute('aria-expanded') === 'false');
    click('#log-select-toggle');
    const search = one('#log-search');
    search.value = 'missing.example';
    search.dispatchEvent(new w.Event('input'));
    await wait(170);
    click('#log-bulk-all');
    check('no bulk actions for empty query', one('#log-bulk-block').disabled);
    search.value = '';
    search.dispatchEvent(new w.Event('input'));
    await wait(160);
    let release;
    delayed = new Promise(resolve => { release = resolve; });
    click('[data-tab="logs"]');
    click('#btn-clear-logs');
    await wait(50);
    release();
    await wait(50);
    check('late GET cannot restore cleared entries', !one('#log-list [data-domain-menu]'));
    assert.deepEqual(issues, []);
  } finally { w.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
