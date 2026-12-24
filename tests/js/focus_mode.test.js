// Focus mode (Apps → Firewall): mark apps, Focus now, stop, schedule.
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
  let config = { filter_lists: [], proxy: {}, userscripts: [], firewall_rules: [],
    focus_mode: { uids: [10101], sched_days: 0, sched_start: 0, sched_end: 0, until: 0 } };
  const status = { enabled: true, rules: {}, web_filter: {}, lists_update: {}, proxy: {} };
  const apps = [{ uid: 10101, package: 'com.social.a', label: 'Social A', system: false },
    { uid: 10102, package: 'com.video.b', label: 'Video B', system: false }];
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
        config = Object.assign({}, config, body);
        data = { ok: true, config };
      } else if (u.pathname === '/api/config') data = config;
      else if (u.pathname === '/api/status') data = status;
      else if (u.pathname === '/api/apps') data = { apps };
      else if (u.pathname === '/api/stats') data = { hourly: [] };
      else if (u.pathname === '/api/logs') data = { logs: [], apps: {} };
      return { ok: true, status: 200, json: async () => data };
    };
    w.eval(read('app.js'));
    await wait(250);
    check('status shows off with 1 app', /Off/.test(one('#focus-status').textContent) && /1 app/.test(one('#focus-status').textContent));
    check('stop hidden while off', one('#focus-stop').classList.contains('hidden'));

    const t0 = Math.floor(Date.now() / 1000);
    one('[data-focus-for="60"]').click();
    await wait(60);
    const fm = posts.at(-1).focus_mode;
    check('focus now saves until ~1 h ahead', fm && fm.until >= t0 + 3590 && fm.until <= t0 + 3610 && fm.uids.join() === '10101');
    check('status says on until', /On until/.test(one('#focus-status').textContent));
    check('stop shown while on', !one('#focus-stop').classList.contains('hidden'));
    check('card marked active', one('#fw-focus').classList.contains('focus-active'));

    one('#focus-stop').click();
    await wait(60);
    check('stop clears until', posts.at(-1).focus_mode.until === 0);

    one('#focus-sched-on').checked = true;
    one('#focus-sched-on').dispatchEvent(new w.Event('change', { bubbles: true }));
    await wait(60);
    const s = posts.at(-1).focus_mode;
    check('schedule defaults to weekdays 22:00-07:00', s.sched_days === 31 && s.sched_start === 1320 && s.sched_end === 420);
    check('schedule fields shown', !one('#focus-sched').classList.contains('hidden') && one('#focus-start').value === '22:00');
    one('[data-focus-day="5"]').click();
    await wait(60);
    check('day toggle adds Saturday', posts.at(-1).focus_mode.sched_days === 63);

    // Mark a second app from the firewall list.
    one('.nav-btn[data-tab="https"]').click();
    await wait(200);
    const fwTab = one('[data-apps-mode="firewall"]');
    if (fwTab) fwTab.click();
    await wait(120);
    const chip = one('[data-fw-focus="10102"]');
    check('firewall row has a Focus chip', !!chip);
    if (chip) {
      chip.click();
      await wait(60);
      check('focus chip adds the app', posts.at(-1).focus_mode.uids.join() === '10101,10102');
      check('chip shows on', one('[data-fw-focus="10102"]').classList.contains('focus-on'));
    }
  } catch (err) {
    console.log('FAIL exception', err && err.stack);
    issues.push('exception');
  }
  assert.equal(issues.length, 0, issues.join(', '));
  w.close();
  process.exit(0);
})();
