// Privacy report: numbers only by default, app names only when switched on, saved through the API.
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
  let texts = [];
  let fills = [];
  let stops = [];
  const stats = { dns_total: 1000, dns_blocked: 200, https_total: 0, https_blocked: 50, stats_since: 1766534400,
    top_apps: [{ uid: 10101, label: 'Secret Chat', blocked: 90, total: 300 }, { uid: 10102, label: 'Game X', blocked: 10, total: 50 }],
    top_countries: [{ code: 'US', name: 'United States', count: 75 }, { code: 'CN', name: 'China', count: 25 }], hourly: [] };
  try {
    w.scrollTo = () => {};
    w.__WEBUI_TOKEN = 'fixture';
    w.ResizeObserver = class { observe() {} };
    const grad = { addColorStop: (_, col) => stops.push(String(col)) };
    w.HTMLCanvasElement.prototype.getContext = function () {
      const noop = () => {};
      return { set fillStyle(v) { if (typeof v === 'string') fills.push(v); }, get fillStyle() { return ''; }, fillRect: noop, beginPath: noop, moveTo: noop, lineTo: noop, quadraticCurveTo: noop, closePath: noop, fill: noop,
        stroke: noop, arc: noop, createLinearGradient: () => grad, createRadialGradient: () => grad, fillText: (s) => texts.push(String(s)) };
    };
    w.HTMLCanvasElement.prototype.toDataURL = () => 'data:image/png;base64,iVBORw0KGgo=';
    w.fetch = async (url, opts = {}) => {
      const u = new URL(url);
      let data = {};
      if (opts.method === 'POST') posts.push({ path: u.pathname, body: JSON.parse(opts.body || '{}') });
      if (u.pathname === '/api/report/save') data = { ok: true, path: '/storage/emulated/0/Download/IHateAds-report-1.png' };
      else if (u.pathname === '/api/config') data = { filter_lists: [], proxy: {}, userscripts: [], firewall_rules: [] };
      else if (u.pathname === '/api/status') data = { enabled: true, rules: {}, web_filter: {}, lists_update: {}, proxy: {} };
      else if (u.pathname === '/api/stats') data = stats;
      else if (u.pathname === '/api/logs') data = { logs: [], apps: {} };
      return { ok: true, status: 200, json: async () => data };
    };
    const html = read('index.html');
    check('report popup is in the page before app.js (its buttons get handlers)', html.indexOf('id="report-overlay"') < html.indexOf('src="app.js'));
    w.eval(read('app.js'));
    await wait(250);
    texts = [];
    one('#btn-privacy-report').click();
    await wait(30);
    check('overlay opens', !one('#report-overlay').classList.contains('hidden'));
    check('shows blocked total', texts.includes('250'));
    check('shows countries with flags', texts.some((x) => x.includes('🇺🇸') && x.includes('United States')) && texts.includes('75%'));
    check('no app names by default', !texts.some((s) => /Secret Chat|Game X/.test(s)));
    texts = [];
    one('#report-apps').checked = true;
    one('#report-apps').dispatchEvent(new w.Event('change', { bubbles: true }));
    await wait(30);
    check('app names when switched on, most blocked first', texts.indexOf('Secret Chat') >= 0 && texts.indexOf('Secret Chat') < texts.indexOf('Game X'));
    // Look follows the resolved Swiss OLED mode (re-drawn while open); other themes stay dark.
    const look = () => ({ light: stops.includes('#fbfbf8') && fills.includes('#047857') && fills.includes('#111113') && !fills.includes('#34d399'),
      dark: stops.includes('#070b16') && fills.includes('#34d399') && fills.includes('#ffffff') && !fills.includes('#047857') });
    const redraw = async (fn) => { texts = []; fills = []; stops = []; fn(); await wait(30); return look(); };
    let lk = await redraw(() => renderAgain());
    function renderAgain() { one('#report-apps').dispatchEvent(new w.Event('change', { bubbles: true })); }
    check('Spatial Glass: report is dark', lk.dark && !lk.light);
    one('[data-ui-theme-pick="editorial"]').click();
    lk = await redraw(() => renderAgain());
    check('Swiss OLED dark (System, phone dark): report stays dark', d.documentElement.dataset.swissMode === 'dark' && lk.dark);
    lk = await redraw(() => one('[data-swiss-mode-pick="light"]').click());
    check('Swiss OLED Light: open report is re-drawn light', lk.light && texts.includes('250'));
    check('light report uses the deeper light accents', fills.includes('#4f46e5') && fills.includes('#e11d48') && !fills.includes('#818cf8'));
    lk = await redraw(() => renderAgain());
    check('Swiss OLED Light: saved image is the light one', lk.light);
    lk = await redraw(() => one('[data-swiss-mode-pick="dark"]').click());
    check('Swiss OLED Dark: report back to dark', lk.dark);
    one('[data-swiss-mode-pick="light"]').click();
    lk = await redraw(() => one('[data-ui-theme-pick="material"]').click());
    check('other theme with a saved Light choice: report dark', lk.dark);
    one('[data-ui-theme-pick="editorial"]').click();
    await wait(30);
    one('#report-save').click();
    await wait(60);
    const p = posts.find((x) => x.path === '/api/report/save');
    check('save posts the png without data: prefix', p && p.body.png === 'iVBORw0KGgo=');
    one('#report-close').click();
    check('close hides overlay', one('#report-overlay').classList.contains('hidden'));
  } catch (err) {
    console.log('FAIL exception', err && err.stack);
    issues.push('exception');
  }
  assert.equal(issues.length, 0, issues.join(', '));
  w.close();
  process.exit(0);
})();
