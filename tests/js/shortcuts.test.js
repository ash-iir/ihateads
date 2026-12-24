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
    let resizeSheet;
    w.ResizeObserver = class {
      constructor(callback) { this.callback = callback; }
      observe(el) { if (el.id === 'category-sheet-body') resizeSheet = this.callback; }
    };
    w.eval(read('app.js'));
    await wait(180);
    const nav = one('.bottom-nav');
    const buttons = [...nav.querySelectorAll('.nav-btn')];
    buttons.forEach((btn, i) => {
      btn.getBoundingClientRect = () => ({ left: i * 70, width: 70 });
    });
    const offset = () => nav.querySelector('.nav-track').style.getPropertyValue('--nav-offset');
    function drag(type, clientX) {
      const event = new w.Event('touch' + type, { bubbles: true, cancelable: true });
      const point = { clientX, clientY: 680 };
      event.touches = ['end', 'cancel'].includes(type) ? [] : [point];
      event.changedTouches = [point];
      buttons[0].dispatchEvent(event);
      return event.defaultPrevented;
    }
    drag('start', 35);
    await wait(260);
    check('hold previews Home', buttons[0].classList.contains('nav-preview'));
    drag('move', 315);
    check('drag previews Settings without leaving Home', buttons[4].classList.contains('nav-preview') &&
      one('#tab-dashboard.active'));
    check('Settings preview centered on fifth slot', offset() === '400%');
    drag('move', 245);
    check('drag reverses to Logs', buttons[3].classList.contains('nav-preview'));
    check('release suppresses original tap', drag('end', 245));
    check('release selects Logs directly', one('#tab-logs.active') && !nav.querySelector('.nav-preview'));
    check('Logs remains on fourth slot after release', offset() === '300%');
    check('nav switch skips the card fade-in (no black flash)', one('#tab-logs.seen.active') && one('#tab-logs.from-right'));
    one('.nav-btn[data-tab="logs"]').click();
    check('tapping the current tab again keeps its classes (no replayed fade)', one('#tab-logs.seen.active.from-right'));
    drag('start', 245);
    drag('move', 35);
    drag('cancel', 35);
    check('cancel restores Logs highlight', offset() === '300%');
    check('cancel keeps Logs', one('#tab-logs.active') && !nav.classList.contains('scrubbing'));
    drag('start', 245);
    drag('move', 35);
    drag('end', 35);
    await wait(80);
    check('drag left returns Home', one('#tab-dashboard.active'));
    drag('start', 35);
    check('tap still uses native click', !drag('end', 35));
    buttons.forEach(btn => { delete btn.getBoundingClientRect; });
    function swipe(selector, dx, dy = 0) {
      const target = one(selector);
      for (const type of ['touchstart', 'touchmove', 'touchend']) {
        const event = new w.Event(type, { bubbles: true, cancelable: true });
        const point = type === 'touchstart' ? { clientX: 150, clientY: 100 } :
          { clientX: 150 + dx, clientY: 100 + dy };
        event.touches = type === 'touchend' ? [] : [point];
        event.changedTouches = [point];
        target.dispatchEvent(event);
      }
    }
    swipe('#tab-dashboard', -80, 120);
    swipe('#act-hour', -90);
    swipe('#tab-dashboard', -20);
    check('scrolling, slider and short motions stay on Home', one('#tab-dashboard.active'));
    swipe('#tab-dashboard', -90);
    check('left swipe opens Filters', one('#tab-filters.active'));
    swipe('#tab-filters', 90);
    await wait(80);
    check('right swipe returns Home', one('#tab-dashboard.active'));
    click('.qa-btn[data-jump-sheet="dns"]');
    await wait(50);
    check('DNS test opens Test', one('[data-dns-panel="test"]').classList.contains('active'));
    check('DNS popup keeps Home underneath', one('#tab-dashboard.active') &&
      !one('#category-sheet').classList.contains('hidden'));
    swipe('#category-sheet-body', 90);
    check('swipe within DNS opens Tuning', one('[data-dns-panel="tuning"].active'));
    swipe('#category-sheet-body', -90);
    check('popup swipe leaves Home in place', one('[data-dns-panel="test"].active') && one('#tab-dashboard.active'));
    swipe('#category-sheet-title', -90);
    check('header swipe opens adjacent popup', one('#sheet-https.active'));
    swipe('#category-sheet-title', 90);
    check('header swipe returns to DNS', one('#sheet-dns.active'));
    // Past the last tab, a body swipe goes on to the next card (and back).
    const dnsTabs = [...document_tabs()];
    function document_tabs() { return w.document.querySelectorAll('#sheet-dns [data-dns-tab]'); }
    dnsTabs[dnsTabs.length - 1].click();
    await wait(30);
    swipe('#category-sheet-body', -90);
    check('swipe past last tab opens next card', one('#sheet-https.active'));
    swipe('#category-sheet-title', 90);
    check('and returns to DNS', one('#sheet-dns.active'));
    const body = one('#category-sheet-body');
    const rail = one('.sheet-rail');
    Object.defineProperty(body, 'clientHeight', { configurable: true, value: 400 });
    Object.defineProperty(body, 'scrollHeight', { configurable: true, value: 800 });
    resizeSheet();
    check('long popup shows proportional indicator', !rail.hidden &&
      parseFloat(rail.firstChild.style.height) === parseFloat(rail.style.height) / 2);
    body.scrollTop = 400;
    body.dispatchEvent(new w.Event('scroll'));
    check('indicator reaches bottom', rail.firstChild.style.transform ===
      'translateY(' + rail.firstChild.style.height + ')');
    body.scrollTop = 0;
    delete body.clientHeight;
    delete body.scrollHeight;
    resizeSheet();
    check('indicator hides without overflow', rail.hidden);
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
