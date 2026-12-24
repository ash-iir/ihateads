// VPN → Free proxies: status of the public proxy in use and the manual check button.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const read = file => fs.readFileSync(path.join(__dirname, '../../module/webroot', file), 'utf8');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
(async () => {
  const { window: w } = new JSDOM(read('index.html'), { url: 'https://mui.kernelsu.org/', runScripts: 'outside-only', pretendToBeVisual: true });
  const d = w.document;
  const one = s => d.querySelector(s);
  let refreshed = 0;
  let pp = { ok: true, active_public_id: null, selected_public_id: null, status: {} };
  w.scrollTo = () => {};
  w.__WEBUI_TOKEN = 'fixture';
  w.ResizeObserver = class { observe() {} };
  w.fetch = async (url, opts = {}) => {
    const u = new URL(url);
    let data = {};
    if (u.pathname === '/api/proxy/public/status') data = pp;
    else if (u.pathname === '/api/proxy/public/refresh') { refreshed++; data = { ok: true, switched: true, active_proxy_id: 'pub-socks5-1.2.3.4-1080' }; }
    else if (u.pathname === '/api/config') data = { filter_lists: [], userscripts: [], firewall_rules: [], proxy: { enabled: true, protocol: 'socks5' },
      proxy_profiles: [{ id: 'pub-socks5-1.2.3.4-1080', name: 'DE 1.2.3.4' }] };
    else if (u.pathname === '/api/status') data = { enabled: true, rules: {}, web_filter: {}, lists_update: {}, proxy: {} };
    else if (u.pathname === '/api/logs') data = { logs: [], apps: {} };
    return { ok: true, status: 200, json: async () => data };
  };
  w.eval(read('app.js'));
  await wait(200);
  const tab = () => { one('[data-vpn-tab="discover"]').click(); return wait(60); };
  await tab();
  assert.ok(one('#public-proxy-status').classList.contains('hidden'), 'hidden without a public proxy');
  pp = { ok: true, active_public_id: 'pub-socks5-1.2.3.4-1080', selected_public_id: 'pub-socks5-1.2.3.4-1080',
    status: { last_check: Math.floor(Date.now() / 1000) - 120, last_ok: true, last_latency_ms: 140, failures: 0, last_switch: 0 } };
  await tab();
  assert.ok(!one('#public-proxy-status').classList.contains('hidden'), 'shown for a public proxy');
  assert.equal(one('#pp-name').textContent, 'DE 1.2.3.4');
  assert.equal(one('#pp-state').textContent, 'Working');
  assert.ok(one('#pp-check').textContent.includes('140 ms'));
  assert.ok(one('#pp-switch').classList.contains('hidden'));
  pp.status = Object.assign({}, pp.status, { last_ok: false, failures: 2, last_switch: Math.floor(Date.now() / 1000) - 30 });
  one('#btn-pp-refresh').click();
  await wait(120);
  assert.equal(refreshed, 1, 'button runs a check');
  assert.equal(one('#pp-state').textContent, 'Not responding');
  assert.ok(one('#pp-check').textContent.includes('2 in a row'));
  assert.ok(!one('#pp-switch').classList.contains('hidden'));
  console.log('public proxy status passed');
  w.close();
})().catch((e) => { console.error(e); process.exit(1); });
