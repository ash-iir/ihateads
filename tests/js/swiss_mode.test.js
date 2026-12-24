// Run with jsdom@24. Swiss OLED appearance: System (default) / Light / Dark.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const read = (file) => fs.readFileSync(path.join(__dirname, '../../module/webroot', file), 'utf8');
const html = read('index.html');
const headScript = html.match(/<script>(\(function\(\)\{var h=document\.documentElement[\s\S]*?)<\/script>/)[1];

// A prefers-color-scheme: light query whose answer the test can flip.
function fakeMedia(light) {
  const mq = { matches: light, media: '(prefers-color-scheme: light)', listeners: [] };
  mq.addEventListener = (type, fn) => { if (type === 'change') mq.listeners.push(fn); };
  mq.removeEventListener = () => {};
  mq.set = (v) => { mq.matches = v; mq.listeners.forEach((fn) => fn({ matches: v })); };
  return mq;
}

function page({ light = false, stored = {} } = {}) {
  const dom = new JSDOM(html, { url: 'https://mui.kernelsu.org/', runScripts: 'outside-only', pretendToBeVisual: true });
  const w = dom.window;
  const mq = fakeMedia(light);
  w.matchMedia = () => mq;
  for (const [k, v] of Object.entries(stored)) w.localStorage.setItem(k, v);
  w.scrollTo = () => {};
  w.__WEBUI_TOKEN = 'fixture';
  w.fetch = async () => ({ ok: true, status: 200, json: async () => ({}) });
  return { w, d: w.document, mq };
}

const meta = (d) => d.querySelector('meta[name="theme-color"]').getAttribute('content');
const accent = (d) => d.documentElement.style.getPropertyValue('--accent');
const pick = (d, m) => d.querySelector('[data-swiss-mode-pick="' + m + '"]').click();
const checked = (d) => [...d.querySelectorAll('#swiss-mode [data-swiss-mode-pick]')]
  .filter((b) => b.getAttribute('aria-checked') === 'true').map((b) => b.dataset.swissModePick);

(async () => {
  // Before first paint (inline head script).
  {
    const { w, d } = page({ light: true, stored: { ihateads_ui_theme: 'editorial' } });
    w.eval(headScript);
    assert.equal(d.documentElement.dataset.uiTheme, 'editorial');
    assert.equal(d.documentElement.dataset.swissMode, 'light', 'system light is applied before paint');
    assert.equal(meta(d), '#f3f3f0');
    const p2 = page({ light: true, stored: { ihateads_ui_theme: 'editorial', ihateads_swiss_mode: 'dark' } });
    p2.w.eval(headScript);
    assert.equal(p2.d.documentElement.dataset.swissMode, 'dark', 'saved Dark wins over a light system');
    assert.equal(meta(p2.d), '#000000');
    const p3 = page({ light: false, stored: { ihateads_ui_theme: 'spatial', ihateads_swiss_mode: 'bogus' } });
    p3.w.eval(headScript);
    assert.equal(p3.d.documentElement.dataset.swissMode, 'dark', 'unknown value falls back to System');
    assert.equal(meta(p3.d), '#090f17', 'other themes keep their colour');
    console.log('Head script applies the mode before paint');
  }

  // Default is System and follows the phone live.
  const { w, d, mq } = page({ light: false, stored: { ihateads_ui_theme: 'editorial' } });
  w.eval(headScript);
  w.eval(read('app.js'));
  await new Promise((r) => setTimeout(r, 50));
  const row = d.getElementById('swiss-mode-row');
  assert.equal(row.hidden, false, 'control shows for Swiss OLED');
  assert.equal(d.querySelectorAll('#swiss-mode [data-swiss-mode-pick]').length, 3);
  assert.deepEqual(checked(d), ['system']);
  assert.equal(d.documentElement.dataset.swissMode, 'dark');
  assert.equal(meta(d), '#000000');
  assert.equal(accent(d), '#10b981', 'dark keeps the original accent');
  mq.set(true);
  assert.equal(d.documentElement.dataset.swissMode, 'light', 'follows the system switching to light');
  assert.equal(meta(d), '#f3f3f0');
  assert.equal(accent(d), '#047857', 'light uses the deeper accent shade');
  mq.set(false);
  assert.equal(d.documentElement.dataset.swissMode, 'dark', 'and back to dark');
  assert.equal(accent(d), '#10b981');
  assert.equal(w.localStorage.getItem('ihateads_swiss_mode'), null, 'System is the default and is not stored');
  console.log('System follows prefers-color-scheme live');

  // Light / Dark override the system and persist.
  pick(d, 'light');
  assert.equal(w.localStorage.getItem('ihateads_swiss_mode'), 'light');
  assert.deepEqual(checked(d), ['light']);
  assert.equal(d.documentElement.dataset.swissMode, 'light');
  mq.set(false);
  assert.equal(d.documentElement.dataset.swissMode, 'light', 'Light ignores the system');
  pick(d, 'dark');
  assert.equal(w.localStorage.getItem('ihateads_swiss_mode'), 'dark');
  mq.set(true);
  assert.equal(d.documentElement.dataset.swissMode, 'dark', 'Dark ignores the system');
  assert.equal(meta(d), '#000000');
  pick(d, 'system');
  assert.equal(w.localStorage.getItem('ihateads_swiss_mode'), null);
  assert.equal(d.documentElement.dataset.swissMode, 'light', 'System picks the current system mode again');
  console.log('Light and Dark override and persist');

  // Accent choice keeps working in light mode; other themes are not affected.
  d.querySelector('[data-accent="amber"]').click();
  assert.equal(accent(d), '#b45309');
  assert.equal(w.localStorage.getItem('ihateads_accent'), 'amber');
  d.querySelector('[data-ui-theme-pick="spatial"]').click();
  assert.equal(row.hidden, true, 'control hides for other themes');
  assert.equal(accent(d), '#f59e0b', 'other themes keep the original accent');
  assert.equal(meta(d), '#090f17');
  d.querySelector('[data-ui-theme-pick="editorial"]').click();
  assert.equal(row.hidden, false);
  assert.equal(accent(d), '#b45309');
  assert.equal(meta(d), '#f3f3f0');
  console.log('Accent and theme switches respect the mode');

  // A saved choice is restored on the next open.
  const again = page({ light: true, stored: { ihateads_ui_theme: 'editorial', ihateads_swiss_mode: 'dark' } });
  again.w.eval(headScript);
  again.w.eval(read('app.js'));
  await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(checked(again.d), ['dark']);
  assert.equal(again.d.documentElement.dataset.swissMode, 'dark');
  console.log('Saved choice restored');

  // Every light rule is scoped to Swiss OLED light, so Dark and the other themes are untouched.
  const css = read('style.css').replace(/\/\*[\s\S]*?\*\//g, '');
  const lightRules = css.match(/[^{}]*data-swiss-mode="light"[^{}]*\{/g) || [];
  assert.ok(lightRules.length > 50);
  for (const r of lightRules) {
    const sels = []; let depth = 0, cur = '';
    for (const ch of r.replace(/\{$/, '')) {
      if (ch === ',' && depth === 0) { sels.push(cur); cur = ''; continue; }
      if (ch === '(') depth++; else if (ch === ')') depth--;
      cur += ch;
    }
    sels.push(cur);
    for (const sel of sels) {
      if (!sel.trim()) continue;
      assert.match(sel, /html\[data-ui-theme="editorial"\]\[data-swiss-mode="light"\]/, 'unscoped light selector: ' + sel.trim());
    }
  }
  console.log('Light styles are scoped (' + lightRules.length + ' rules)');
  w.close(); again.w.close();
  console.log('swiss_mode tests passed');
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
