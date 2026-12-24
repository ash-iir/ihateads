// Trusted Wi-Fi sheet: current network, add / remove, pause switches, status badges.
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
  const one = s => d.querySelector(s);
  const issues = [];
  const check = (name, ok) => { console.log(ok ? 'ok' : 'FAIL', name); if (!ok) issues.push(name); };
  const posts = [];
  let config = { filter_lists: [], proxy: { enabled: true, protocol: 'wireguard' }, userscripts: [], firewall_rules: [],
    trusted_wifi: { ssids: ['Office'], pause_dns: true, pause_https: true, pause_firewall: false, pause_vpn: false } };
  let status = { enabled: true, rules: {}, web_filter: {}, lists_update: {},
    proxy: { enabled: true, protocol: 'wireguard', active: false, trusted_paused: false },
    trusted_wifi: { ssid: null, active: false, paused: [] } };
  try {
    w.scrollTo = () => {};
    w.__WEBUI_TOKEN = 'fixture';
    w.ResizeObserver = class { observe() {} };
    w.fetch = async (url, opts = {}) => {
      const u = new URL(url);
      let data = {};
      if (u.pathname === '/api/config' && opts.method === 'POST') {
        const body = JSON.parse(opts.body);
        posts.push(body);
        config = Object.assign({}, config, { trusted_wifi: Object.assign({}, config.trusted_wifi, body.trusted_wifi) });
        data = { ok: true, config };
      } else if (u.pathname === '/api/config') data = config;
      else if (u.pathname === '/api/status') data = status;
      else if (u.pathname === '/api/trusted_wifi/current') data = { ssid: 'Home 5G' };
      else if (u.pathname === '/api/stats') data = { hourly: [] };
      else if (u.pathname === '/api/logs') data = { logs: [], apps: {} };
      return { ok: true, status: 200, json: async () => data };
    };
    w.eval(read('app.js'));
    await wait(200);
    one('#row-trusted-wifi').click();
    await wait(80);
    check('sheet opens', one('#sheet-trusted-wifi.active'));
    check('shows the current network', one('#tw-current').textContent === 'Home 5G');
    check('lists saved networks', one('#tw-list').textContent.includes('Office') && one('#tw-empty').classList.contains('hidden'));
    check('defaults: DNS + HTTPS on, firewall + VPN off', one('#tw-pause-dns').checked && one('#tw-pause-https').checked &&
      !one('#tw-pause-fw').checked && !one('#tw-pause-vpn').checked);
    check('settings row shows count', one('#tw-pill').textContent.includes('1'));

    one('#tw-add-current').click();
    await wait(50);
    check('trust this network saves it', posts.at(-1).trusted_wifi.ssids.join('|') === 'Office|Home 5G');
    check('button flips to stop trusting', one('#tw-add-current').textContent.includes('Stop'));

    one('#tw-pause-vpn').checked = true;
    one('#tw-pause-vpn').dispatchEvent(new w.Event('change', { bubbles: true }));
    await wait(50);
    check('switch saves only its own key', JSON.stringify(posts.at(-1)) === '{"trusted_wifi":{"pause_vpn":true}}');

    one('#tw-input').value = 'Cafe';
    one('#tw-add').click();
    await wait(50);
    check('manual add keeps exact name', posts.at(-1).trusted_wifi.ssids.at(-1) === 'Cafe');
    one('#tw-input').value = '   ';
    const before = posts.length;
    one('#tw-add').click();
    await wait(30);
    check('blank name is ignored', posts.length === before);

    one('[data-tw-remove="Office"]').click();
    await wait(50);
    check('remove drops only that network', posts.at(-1).trusted_wifi.ssids.join('|') === 'Home 5G|Cafe');

    status = Object.assign({}, status, {
      proxy: Object.assign({}, status.proxy, { trusted_paused: true }),
      trusted_wifi: { ssid: 'Home 5G', active: true, paused: ['dns', 'https', 'vpn'] } });
    // Any save refreshes the dashboard status.
    one('#tw-pause-fw').checked = true;
    one('#tw-pause-fw').dispatchEvent(new w.Event('change', { bubbles: true }));
    await wait(120);
    check('status badge lists what is paused', /DNS, HTTPS, VPN/.test(one('#tw-state').textContent));
    check('settings row says paused here', one('#tw-pill').textContent === 'Paused here');
    check('VPN pill says paused on trusted Wi-Fi', one('#proxy-status-pill').textContent === 'Paused on trusted Wi-Fi');
  } catch (err) {
    console.log('FAIL exception', err && err.stack);
    issues.push('exception');
  }
  assert.equal(issues.length, 0, issues.join(', '));
  w.close();
})();
