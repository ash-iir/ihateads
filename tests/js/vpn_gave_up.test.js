// VPN pill after an own WireGuard server stopped answering, and the per-script "Allow HTML" option.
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
  const posts = [];
  const us = [
    { id: 'remote', name: 'Remote', enabled: true, source_url: 'https://e.org/a.user.js', domains: ['youtube.com'] },
    { id: 'local', name: 'Local', enabled: true, code: '1', domains: ['a.com'] },
  ];
  w.scrollTo = () => {};
  w.__WEBUI_TOKEN = 'fixture';
  w.ResizeObserver = class { observe() {} };
  w.fetch = async (url, opts = {}) => {
    const u = new URL(url);
    let data = {};
    if (u.pathname === '/api/config' && opts.method === 'POST') { posts.push(JSON.parse(opts.body)); data = { ok: true }; }
    else if (u.pathname === '/api/config') data = { filter_lists: [], userscripts: us, firewall_rules: [], proxy: { enabled: false, protocol: 'wireguard' } };
    else if (u.pathname === '/api/status') data = { enabled: true, rules: {}, web_filter: {}, lists_update: {}, proxy: { enabled: false, protocol: 'wireguard', gave_up: true } };
    else if (u.pathname === '/api/logs') data = { logs: [], apps: {} };
    return { ok: true, status: 200, json: async () => data };
  };
  w.eval(read('app.js'));
  await wait(250);
  assert.equal(d.getElementById('proxy-status-pill').textContent, 'Turned off: server not answering');
  d.querySelector('[data-us-opts="0"]').click();
  d.querySelector('[data-us-opts="1"]').click();
  await wait(40);
  const html = d.querySelectorAll('[data-us-opt="allow_html"]');
  assert.equal(html.length, 1, 'only remote scripts get the option');
  html[0].checked = true;
  html[0].dispatchEvent(new w.Event('change', { bubbles: true }));
  await wait(80);
  const saved = posts.at(-1).userscripts;
  assert.equal(saved[0].allow_html, true);
  assert.equal(saved[1].allow_html, undefined);
  console.log('vpn gave up + allow html passed');
  w.close();
})().catch((e) => { console.error(e); process.exit(1); });
