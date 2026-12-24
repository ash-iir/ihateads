// Run with jsdom@24. Exercise the real dashboard without a daemon.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const read = file => fs.readFileSync(path.join(__dirname, '../../module/webroot', file), 'utf8');

(async () => {
  const { window: w } = new JSDOM(read('index.html'), {
    url: 'https://mui.kernelsu.org/', runScripts: 'outside-only', pretendToBeVisual: true
  });
  try {
    const d = w.document;
    const pick = d.getElementById('act-hour');
    const hourly = Array.from({ length: 24 }, (_, i) => ({ hour: 480000 + i, total: i + 10, blocked: i }));
    w.scrollTo = () => {};
    w.__WEBUI_TOKEN = 'fixture';
    w.fetch = async url => {
      const data = {
        '/api/status': { enabled: true, rules: {}, web_filter: {}, proxy: {}, lists_update: {} },
        '/api/config': { filter_lists: [], proxy: {}, userscripts: [], firewall_rules: [] },
        '/api/stats': { hourly, dns_total: 200, dns_blocked: 50, dns_cached: 40 },
        '/api/logs': { logs: [], apps: {} }
      }[new URL(url).pathname] || {};
      return { ok: true, status: 200, json: async () => data };
    };
    w.eval(read('app.js'));
    for (let i = 0; i < 50 && pick.disabled; i++) await new Promise(r => setTimeout(r, 40));
    assert.equal(pick.disabled, false);
    assert.match(pick.getAttribute('aria-valuetext'), /this hour.*33 queries.*23 blocked/);
    const theme = (k) => d.querySelector('[data-ui-theme-pick="' + k + '"]').click();
    for (const k of ['editorial','material','aurora','spatial','editorial']) {
      theme(k);
      assert.equal(d.documentElement.dataset.uiTheme,k);
    }
    await new Promise((r) => setTimeout(r, 700));
    assert.equal(d.querySelector('#hero-rate').textContent,'25.0%');
    console.log('Theme switches and live rate passed');
    pick.value = '3';
    pick.dispatchEvent(new w.Event('input'));
    assert.match(d.getElementById('act-detail').textContent, /20h ago.*13 queries.*3 blocked/);
    assert.equal(d.querySelectorAll('.act-col.selected').length, 1);
    assert.equal(d.getElementById('hour-allowed').textContent, '10');
    assert.equal(d.getElementById('hour-blocked').textContent, '3');
    assert.equal(d.getElementById('line-blocked').getAttribute('d').split('C').length, 24);
    assert.ok(Math.abs(parseFloat(d.getElementById('act-cursor').style.left) - 14.5833) < 0.001);
    hourly.shift();
    hourly.push({ hour: 480024, total: 34, blocked: 24 });
    d.getElementById('btn-topbar-refresh').click();
    await new Promise(r => setTimeout(r, 160));
    assert.equal(pick.value, '2');
    assert.equal(d.getElementById('hour-blocked').textContent, '3');
    assert.equal(d.querySelector('.nav-btn[aria-current]').dataset.tab, 'dashboard');
    d.querySelector('.activity-link').click();
    assert.equal(d.querySelector('.nav-btn[aria-current]').dataset.tab, 'logs');
    assert.equal(d.querySelectorAll('.nav-btn[aria-current]').length, 1);
    console.log('Dashboard hour selection and log navigation passed');
    d.querySelector('[data-tab="settings"]').click();
    const filters = d.querySelectorAll('#settings-filters button');
    const network = [...filters].find(btn => btn.textContent === 'Network');
    network.click();
    assert.equal(network.getAttribute('aria-pressed'), 'true');
    const visible = '#tab-settings .cat-group-card:not(.outside-section) [data-open-sheet]';
    assert.deepEqual([...d.querySelectorAll(visible)].map(b => b.dataset.openSheet), ['trusted-wifi', 'vpn', 'tuning']);
    const search = d.getElementById('settings-search');
    search.value = 'Bootstrap DNS';
    search.dispatchEvent(new w.Event('input'));
    await new Promise(r => setTimeout(r, 160));
    assert.ok(d.querySelector('#settings-search-results .settings-hit'));
    assert.equal(filters[0].getAttribute('aria-pressed'), 'true');
    search.value = '';
    search.dispatchEvent(new w.Event('input'));
    await new Promise(r => setTimeout(r, 160));
    assert.equal(d.querySelectorAll('#tab-settings .outside-section').length, 0);
    assert.ok(!d.getElementById('settings-filters').classList.contains('hidden'));
    console.log('Settings filters and cross-category search passed');
    d.querySelector('#tab-settings [data-open-sheet="dns"]').click();
    const sheetBody = d.getElementById('category-sheet-body');
    for (const section of ['tuning', 'test', 'server']) {
      sheetBody.scrollTop = 320;
      d.querySelector('[data-dns-tab="' + section + '"]').click();
      assert.equal(sheetBody.scrollTop, 0);
      assert.equal(d.querySelector('#sheet-dns .dns-subpanel.active').dataset.dnsPanel, section);
    }
    assert.equal(d.querySelectorAll('#dns-provider-grid [role="radio"]').length, 6);
    const finder = d.getElementById('sheet-finder');
    // jsdom has dialog elements but no native dialog methods.
    finder.showModal = () => { finder.open = true; };
    finder.close = () => { finder.open = false; finder.dispatchEvent(new w.Event('close')); };
    const openFinder = () => d.getElementById('btn-sheet-find').click();
    openFinder();
    assert.equal(d.querySelectorAll('#sheet-results button').length, 17);
    d.getElementById('btn-finder-close').click();
    assert.ok(d.getElementById('sheet-dns').classList.contains('active'));
    for (const [term, panel] of [['Bootstrap DNS', 'advanced'], ['DNS Cache Size', 'dns']]) {
      openFinder();
      const query = d.getElementById('sheet-query');
      query.value = term;
      query.dispatchEvent(new w.Event('input'));
      d.querySelector('#sheet-results button').click();
      assert.equal(finder.open, false);
      assert.equal(d.querySelector('.sheet-panel.active').dataset.sheetPanel, panel);
    }
    assert.equal(d.querySelector('#sheet-dns .dns-subpanel.active').dataset.dnsPanel, 'tuning');
    d.getElementById('btn-sheet-back').click();
    assert.ok(d.getElementById('category-sheet').classList.contains('hidden'));
    console.log('Swiss OLED detail navigation passed');
  } finally { w.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
