// WebUI i18n checks: locale completeness, placeholders, detection mapping, fallback, RTL.
// Run: npm i --no-save jsdom@24 && node tests/js/i18n.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { JSDOM } = require('jsdom');

const WEB = path.join(__dirname, '..', '..', 'module', 'webroot');
const I18N_SRC = fs.readFileSync(path.join(WEB, 'i18n.js'), 'utf8');
const extract = require(path.join(__dirname, '..', '..', 'tools', 'i18n', 'extract.js'));

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };

function loadLocale(code) {
  const ctx = { window: {} };
  vm.runInNewContext(fs.readFileSync(path.join(WEB, 'locales', code + '.js'), 'utf8'), ctx);
  return ctx.window.IHA_LOCALES[code];
}
const placeholders = (s) => (String(s).match(/\{\w+\}/g) || []).sort().join(',');
const forms = (v) => (typeof v === 'string' ? [v] : v && typeof v === 'object' ? Object.values(v) : []);

// 1) en.js is in sync with the source (every t('...') and data-i18n string has a key)
const srcKeys = extract.collect();
const en = loadLocale('en');
const enKeys = Object.keys(en);
const missingInEn = srcKeys.filter((k) => !(k in en));
check(`en.js has every source key (${srcKeys.length})`, missingInEn.length === 0, missingInEn.slice(0, 5).join(' | '));
const staleInEn = enKeys.filter((k) => !srcKeys.includes(k));
check('en.js has no stale keys', staleInEn.length === 0, staleInEn.slice(0, 5).join(' | '));

// 2) every locale file exists and has every en key, non-empty, with the same {placeholders}
const dom0 = new JSDOM('<!doctype html><html><body></body></html>', { runScripts: 'outside-only', url: 'https://mui.kernelsu.org/' });
dom0.window.eval(I18N_SRC);
const LANGS = dom0.window.I18N.languages.map((l) => l.code);
check('16 languages declared', LANGS.length === 16, LANGS.join(','));
for (const code of LANGS) {
  if (code === 'en') continue;
  const file = path.join(WEB, 'locales', code + '.js');
  if (!fs.existsSync(file)) { check(`${code}: locale file exists`, false); continue; }
  const L = loadLocale(code);
  const missing = enKeys.filter((k) => L[k] == null || forms(L[k]).some((f) => !String(f).trim()));
  check(`${code}: all ${enKeys.length} keys translated`, missing.length === 0, missing.slice(0, 5).join(' | '));
  const extra = Object.keys(L).filter((k) => !(k in en));
  check(`${code}: no unknown keys`, extra.length === 0, extra.slice(0, 5).join(' | '));
  // Plain strings must carry exactly the key's {placeholders}. Plural objects: the 'other' form
  // must carry all of them; other forms may drop {n} (e.g. Arabic "one"/"two") but add none.
  const subset = (f, k) => placeholders(f).split(',').filter(Boolean).every((p) => placeholders(k).split(',').includes(p));
  const badPh = enKeys.filter((k) => {
    const v = L[k];
    if (v == null) return false;
    if (typeof v === 'string') return placeholders(v) !== placeholders(k);
    return placeholders(v.other) !== placeholders(k) || forms(v).some((f) => !subset(f, k));
  });
  check(`${code}: placeholders match`, badPh.length === 0, badPh.slice(0, 5).join(' | '));
  const html = enKeys.filter((k) => /<\w/.test(k) && L[k] != null && forms(L[k]).some((f) => (String(f).match(/<\/?\w+/g) || []).length !== (k.match(/<\/?\w+/g) || []).length));
  check(`${code}: inline markup preserved`, html.length === 0, html.slice(0, 3).join(' | '));
}

// 3) locale detection mapping
const N = dom0.window.I18N.normalize;
const cases = [
  ['zh-Hans-CN', 'zh-CN'], ['zh-CN', 'zh-CN'], ['zh_SG', 'zh-CN'], ['zh', 'zh-CN'],
  ['zh-Hant-TW', 'zh-TW'], ['zh-TW', 'zh-TW'], ['zh-HK', 'zh-TW'], ['zh-Hant', 'zh-TW'], ['b+zh+Hant+MO', 'zh-TW'],
  ['pt-PT', 'pt-BR'], ['pt_BR', 'pt-BR'], ['pt', 'pt-BR'], ['in-ID', 'id'], ['id', 'id'],
  ['en-US', 'en'], ['en_GB', 'en'], ['hi-IN', 'hi'], ['ur-PK', 'ur'], ['ar-EG', 'ar'], ['es-419', 'es'],
  ['ru-RU', 'ru'], ['tr-TR', 'tr'], ['fr-CA', 'fr'], ['de-AT', 'de'], ['ja-JP', 'ja'], ['ko-KR', 'ko'], ['vi-VN', 'vi'],
  ['nl-NL', null], ['', null], ['auto', null], [null, null],
];
for (const [inp, want] of cases) check(`normalize(${JSON.stringify(inp)}) = ${want}`, N(inp) === want, String(N(inp)));
const D = dom0.window.I18N.detect;
check('detect: user choice wins', D({ user: 'fr', device: 'de-DE', nav: 'es' }) === 'fr');
check('detect: "auto" user -> device locale', D({ user: 'auto', device: 'zh-Hant-TW', nav: 'es' }) === 'zh-TW');
check('detect: device locale beats navigator', D({ user: null, device: 'ja_JP', nav: 'es' }) === 'ja');
check('detect: navigator when no device file', D({ user: null, device: null, nav: 'ko' }) === 'ko');
check('detect: unsupported everything -> en', D({ user: 'xx', device: 'nl-NL', nav: null }) === 'en');

// 4) end-to-end in a page: navigator.languages, localStorage, RTL, fallback, apply()
async function page({ langs = ['en-US'], ls = {}, locales = [] } = {}) {
  const dom = new JSDOM(`<!doctype html><html><head></head><body>
    <span id="a" data-i18n>Settings</span><input id="b" placeholder="Search package or UID…" data-i18n-placeholder>
    <p id="c" data-i18n-html>Turn OFF <em>Chrome Secure DNS</em> and <em>Android Private DNS</em> for maximum ad blocking.</p>
    <select id="set-ui-lang"></select></body></html>`, { runScripts: 'outside-only', url: 'https://mui.kernelsu.org/', virtualConsole: new (require('jsdom').VirtualConsole)() });
  const w = dom.window;
  // Like the real page after parsing: i18n.js then sees a finished document and applies at once.
  if (w.document.readyState !== 'complete') await new Promise((r) => w.addEventListener('load', r));
  Object.defineProperty(w.navigator, 'languages', { value: langs, configurable: true });
  Object.defineProperty(w.navigator, 'language', { value: langs[0], configurable: true });
  for (const [k, v] of Object.entries(ls)) w.localStorage.setItem(k, v);
  w.eval(fs.readFileSync(path.join(WEB, 'locales', 'en.js'), 'utf8'));
  for (const c of locales) w.eval(fs.readFileSync(path.join(WEB, 'locales', c + '.js'), 'utf8'));
  w.eval(I18N_SRC);
  return w;
}
(async () => {
let w = await page({ langs: ['ar-EG', 'en'], locales: ['ar'] });
check('navigator ar -> lang=ar, dir=rtl', w.I18N.lang === 'ar' && w.document.documentElement.dir === 'rtl');
check('apply() translated data-i18n text', w.document.getElementById('a').textContent !== 'Settings' && w.document.getElementById('a').textContent.length > 0);
check('apply() translated placeholder', w.document.getElementById('b').placeholder !== 'Search package or UID…');
check('apply() kept inline markup', w.document.querySelectorAll('#c em').length === 2);
check('missing key falls back to English text', w.t('No such key {x}', { x: 1 }) === 'No such key 1');
check('settings selector: auto + 16 languages', w.document.getElementById('set-ui-lang').options.length === 17);
check('settings selector shows native names', [...w.document.getElementById('set-ui-lang').options].some((o) => o.textContent === '日本語'));

w.I18N.setLang('fr');
check('setLang(fr) persists the user choice', w.localStorage.getItem('ihateads_lang') === 'fr');
w.I18N.setLang('auto');
check('setLang(auto) stores "auto" (device language)', w.localStorage.getItem('ihateads_lang') === 'auto' && w.I18N.choice() === 'auto');

w = await page({ langs: ['de-DE'], ls: { ihateads_lang: 'zh-TW' }, locales: ['zh-TW'] });
check('saved choice beats navigator (zh-TW)', w.I18N.lang === 'zh-TW' && w.document.documentElement.lang === 'zh-TW' && w.document.documentElement.dir === 'ltr');
check('settings selector preselects saved choice', w.document.getElementById('set-ui-lang').value === 'zh-TW');

w = await page({ langs: ['es-ES'], ls: { ihateads_lang_device: 'ur-PK' }, locales: ['ur'] });
check('install-time device locale beats navigator (ur, rtl)', w.I18N.lang === 'ur' && w.document.documentElement.dir === 'rtl');

w = await page({ langs: ['ru-RU'], locales: ['ru'] });
const ru = loadLocale('ru');
check('ru plural forms (1 / 3 / 5 apps differ)', typeof ru['{n} apps'] === 'object' &&
  new Set([w.t('{n} apps', { n: 1 }), w.t('{n} apps', { n: 3 }), w.t('{n} apps', { n: 5 })]).size === 3);
w = await page({ langs: ['en-US'] });
check('en plural forms', w.t('{n} apps', { n: 1 }) === '1 app' && w.t('{n} apps', { n: 2 }) === '2 apps');
check('numbers via Intl (en)', w.t('{n} rules', { n: 12345 }) === '12,345 rules');
w = await page({ langs: ['de-DE'], locales: ['de'] });
check('numbers via Intl (de)', w.I18N.num(12345) === '12.345');

// 5) index.html loads i18n.js before app.js and has the language selector
const html = fs.readFileSync(path.join(WEB, 'index.html'), 'utf8');
check('index.html: i18n.js before app.js', html.indexOf('i18n.js') > 0 && html.indexOf('i18n.js') < html.indexOf('app.js?v='));
check('index.html: language selector present', html.includes('id="set-ui-lang"'));
// i18n.js?v= must follow I18N_VERSION: a WebUI host that cached an older i18n.js keeps asking
// for locales/*.js with the old version, so new strings would stay in English.
{
  const i18nSrc = fs.readFileSync(path.join(WEB, 'i18n.js'), 'utf8');
  const ver = (i18nSrc.match(/I18N_VERSION\s*=\s*'([^']+)'/) || [])[1];
  const tag = (html.match(/<script src="i18n\.js\?v=([^"]+)"/) || [])[1];
  check(`index.html: i18n.js?v=${tag} matches I18N_VERSION ${ver}`, !!ver && tag === ver);
}

if (failed) { console.error(`\n${failed} i18n check(s) failed`); process.exit(1); }
console.log('\nall i18n checks passed');
})();
