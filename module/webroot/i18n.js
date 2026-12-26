/* IHateAds WebUI internationalisation (i18n).
 *
 * Loaded by index.html BEFORE app.js. It picks the UI language synchronously and loads
 * locales/<lang>.js (en.js = English catalog + plural forms) with document.write so
 * that every string is available before app.js renders anything.
 *
 * Keys are the English source strings (gettext style), so a missing translation always
 * falls back to readable English and never shows a raw key.
 *   t('Save failed: {msg}', { msg: err.message })
 *   t('{n} apps', { n: 3 })          // plural forms come from the catalog (Intl.PluralRules)
 *
 * Static HTML is marked with attributes whose value is empty (key = original English):
 *   data-i18n            -> textContent
 *   data-i18n-html       -> innerHTML (strings that contain inline markup)
 *   data-i18n-placeholder / data-i18n-title / data-i18n-aria (aria-label)
 *
 * Language order: saved user choice (localStorage 'ihateads_lang', mirrored to
 * /data/adb/ihateads/ui_lang) > install-time device locale (/data/adb/ihateads/ui_lang_device,
 * written by customize.sh, cached in localStorage 'ihateads_lang_device') >
 * navigator.languages > English. See ai_documentation/ihateads/i18n.md.
 */
(function () {
  'use strict';

  var I18N_VERSION = '23';
  // The release minifier sets this to true: locales/_k.js then holds the English keys once and
  // every locale file only its values in key order (about 600 KB less on disk).
  var PACKED_LOCALES = false;
  var DATA_DIR = '/data/adb/ihateads';
  var LS_USER = 'ihateads_lang';
  var LS_DEVICE = 'ihateads_lang_device';

  // Each language in its own name. Order = order in the Settings selector.
  var LANGS = [
    { code: 'en', name: 'English' },
    { code: 'zh-CN', name: '简体中文' },
    { code: 'zh-TW', name: '繁體中文' },
    { code: 'hi', name: 'हिन्दी' },
    { code: 'ur', name: 'اردو', rtl: true },
    { code: 'ar', name: 'العربية', rtl: true },
    { code: 'es', name: 'Español' },
    { code: 'pt-BR', name: 'Português (Brasil)' },
    { code: 'ru', name: 'Русский' },
    { code: 'id', name: 'Bahasa Indonesia' },
    { code: 'tr', name: 'Türkçe' },
    { code: 'fr', name: 'Français' },
    { code: 'de', name: 'Deutsch' },
    { code: 'ja', name: '日本語' },
    { code: 'ko', name: '한국어' },
    { code: 'vi', name: 'Tiếng Việt' },
  ];
  var CODES = LANGS.map(function (l) { return l.code; });

  // Map any BCP-47 / Android locale tag to a supported UI language, or null.
  //   zh-Hans / zh-CN / zh-SG / zh -> zh-CN ; zh-Hant / zh-TW / zh-HK / zh-MO -> zh-TW
  //   pt* -> pt-BR ; in (old Android code for Indonesian) -> id ; others by base language.
  function normalize(tag) {
    if (tag == null) return null;
    var s = String(tag).trim().replace(/_/g, '-');
    if (!s || s.toLowerCase() === 'auto') return null;
    // Android "b+zh+Hant+TW" resource style
    if (/^b\+/i.test(s)) s = s.slice(2).replace(/\+/g, '-');
    var l = s.toLowerCase();
    var base = l.split('-')[0];
    if (base === 'zh') {
      return /(^|-)(hant|tw|hk|mo)(-|$)/.test(l) ? 'zh-TW' : 'zh-CN';
    }
    if (base === 'pt') return 'pt-BR';
    if (base === 'in') base = 'id';
    for (var i = 0; i < CODES.length; i++) {
      if (CODES[i].toLowerCase() === base) return CODES[i];
    }
    return null;
  }

  function lsGet(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function lsSet(k, v) { try { if (v == null) localStorage.removeItem(k); else localStorage.setItem(k, v); } catch (e) {} }

  function navigatorLang() {
    var list = [];
    try {
      if (navigator.languages && navigator.languages.length) list = list.concat(navigator.languages);
      if (navigator.language) list.push(navigator.language);
    } catch (e) {}
    for (var i = 0; i < list.length; i++) {
      var n = normalize(list[i]);
      if (n) return n;
    }
    return null;
  }

  // Pure detection (exported for tests): user choice > device locale > navigator > en.
  function detect(src) {
    return normalize(src.user) || normalize(src.device) || src.nav || 'en';
  }

  function currentSources() {
    return { user: lsGet(LS_USER), device: lsGet(LS_DEVICE), nav: navigatorLang() };
  }

  var lang = detect(currentSources());
  var info = LANGS[CODES.indexOf(lang)] || LANGS[0];

  var root = document.documentElement;
  root.setAttribute('lang', lang);
  root.setAttribute('dir', info.rtl ? 'rtl' : 'ltr');

  window.IHA_LOCALES = window.IHA_LOCALES || {};
  // Synchronous load (the parser is still before app.js). document.write is allowed here
  // because i18n.js is a classic, parser-inserted script.
  try {
    if (document.readyState === 'loading') {
      var v = '?v=' + I18N_VERSION + (window.IHA_I18N_BUST ? '.' + window.IHA_I18N_BUST : '');
      // Only the page's own locale: every locale carries every key (en.js is the English
      // catalog itself), so a non-English page never needs the 72 KB English file.
      if (PACKED_LOCALES) document.write('<script src="locales/_k.js' + v + '"><\/script>');
      document.write('<script src="locales/' + lang + '.js' + v + '"><\/script>');
    }
  } catch (e) { /* stays English */ }

  var pluralRules = null;
  function plural(n) {
    try {
      if (!pluralRules) pluralRules = new Intl.PluralRules(lang);
      return pluralRules.select(Number(n));
    } catch (e) { return Number(n) === 1 ? 'one' : 'other'; }
  }

  function pick(entry, vars) {
    if (entry == null) return null;
    if (typeof entry === 'string') return entry;
    if (typeof entry === 'object') {
      var n = vars && vars.n != null ? vars.n : (vars && vars.count != null ? vars.count : null);
      var cat = n != null ? plural(n) : 'other';
      return entry[cat] != null ? entry[cat] : (entry.other != null ? entry.other : entry.one);
    }
    return null;
  }

  function fill(s, vars) {
    if (!vars) return s;
    return s.replace(/\{(\w+)\}/g, function (m, k) {
      if (!Object.prototype.hasOwnProperty.call(vars, k)) return m;
      var val = vars[k];
      if (typeof val === 'number' && isFinite(val)) return num(val);
      if (val == null) return '';
      // In RTL, isolate inserted text (domains, paths, names) so punctuation stays in place.
      return info && info.rtl && val !== '' ? '\u2068' + String(val) + '\u2069' : String(val);
    });
  }

  function t(key, vars) {
    var L = window.IHA_LOCALES;
    var s = pick(L[lang] && L[lang][key], vars);
    if (s == null || s === '') s = pick(L.en && L.en[key], vars);
    if (s == null || s === '') s = String(key);
    return fill(s, vars);
  }

  // Translate only when the string is a known key (used by toast() so indirect
  // literal messages are translated too). Unknown text passes through unchanged.
  function tMaybe(s) {
    var L = window.IHA_LOCALES;
    if (typeof s !== 'string') return s;
    if ((L[lang] && L[lang][s] != null) || (L.en && L.en[s] != null)) return t(s);
    return s;
  }

  var nfCache = {};
  function num(n, opts) {
    var k = opts ? JSON.stringify(opts) : '';
    try {
      if (!nfCache[k]) nfCache[k] = new Intl.NumberFormat(lang, opts);
      return nfCache[k].format(Number(n));
    } catch (e) { return String(n); }
  }
  function pct(n, digits) {
    var d = digits == null ? 1 : digits;
    return num(Number(n) / 100, { style: 'percent', minimumFractionDigits: d, maximumFractionDigits: d });
  }
  function unit(n, u) {
    // English keeps the compact "1d 2h" look; other languages use their own short unit names.
    try { return num(n, { style: 'unit', unit: u, unitDisplay: lang === 'en' ? 'narrow' : 'short' }); }
    catch (e) { return n + ' ' + u; }
  }
  // "5 min ago" etc. secondsAgo >= 0
  function ago(secondsAgo) {
    var s = Math.max(0, Math.floor(secondsAgo));
    var v, u;
    if (s < 3600) { v = Math.floor(s / 60); u = 'minute'; }
    else if (s < 86400) { v = Math.floor(s / 3600); u = 'hour'; }
    else { v = Math.floor(s / 86400); u = 'day'; }
    if (lang === 'en') return v + u.charAt(0) + ' ago'; // unchanged English look ("5m ago")
    try { return new Intl.RelativeTimeFormat(lang, { numeric: 'always', style: 'short' }).format(-v, u); }
    catch (e) { return v + u.charAt(0) + ' ago'; }
  }
  function time(d) {
    try { return new Intl.DateTimeFormat(lang, { hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(d); }
    catch (e) { return d.toTimeString().slice(0, 8); }
  }
  function date(d, opts) {
    try { return new Intl.DateTimeFormat(lang, opts || { dateStyle: 'medium' }).format(d); }
    catch (e) { return d.toDateString(); }
  }

  // Translate marked static elements. A second pass (e.g. a late locale) never overwrites text
  // that app.js has changed since our last write, so live values are not reset.
  function apply(scope) {
    var rootEl = scope || document;
    var each = function (sel, fn) {
      var nodes = rootEl.querySelectorAll(sel);
      for (var i = 0; i < nodes.length; i++) fn(nodes[i]);
    };
    var norm = function (s) { return String(s || '').replace(/\s+/g, ' ').trim(); };
    each('[data-i18n]', function (el) {
      if (el.__i18nKey && el.textContent !== el.__i18nSet) return;
      var key = el.getAttribute('data-i18n') || el.__i18nKey || norm(el.textContent);
      el.__i18nKey = key;
      // Optional count for placeholders like data-i18n="{n} rules" data-i18n-n="0"
      var n = el.getAttribute('data-i18n-n');
      if (key) { el.textContent = t(key, n != null ? { n: Number(n) } : undefined); el.__i18nSet = el.textContent; }
    });
    each('[data-i18n-html]', function (el) {
      if (el.__i18nHtmlKey && el.innerHTML !== el.__i18nHtmlSet) return;
      var key = el.getAttribute('data-i18n-html') || el.__i18nHtmlKey || norm(el.innerHTML);
      el.__i18nHtmlKey = key;
      var s = t(key);
      if (key && s !== key) el.innerHTML = s;
      el.__i18nHtmlSet = el.innerHTML;
    });
    var attr = function (dataAttr, target) {
      each('[' + dataAttr + ']', function (el) {
        var prop = '__i18n_' + target;
        if (el[prop] && el.getAttribute(target) !== el[prop + '_set']) return;
        var key = el.getAttribute(dataAttr) || el[prop] || norm(el.getAttribute(target));
        el[prop] = key;
        if (key) { el.setAttribute(target, t(key)); el[prop + '_set'] = el.getAttribute(target); }
      });
    };
    attr('data-i18n-placeholder', 'placeholder');
    attr('data-i18n-title', 'title');
    attr('data-i18n-aria', 'aria-label');
    attr('data-i18n-sheet-title', 'data-sheet-title');
  }

  // ---- Root bridge (KernelSU / APatch / MMRL) for the ui_lang files -----------------
  function bridge() {
    try {
      if (window.ksu && typeof window.ksu.exec === 'function') return window.ksu;
      if (window.$ihateads && typeof window.$ihateads.exec === 'function') return window.$ihateads;
    } catch (e) {}
    return null;
  }
  function exec(cmd) {
    var b = bridge();
    if (!b) return Promise.resolve(null);
    return new Promise(function (resolve) {
      var cb = '__ihaI18n' + Date.now() + Math.floor(Math.random() * 1e6);
      var done = false;
      var finish = function (v) { if (done) return; done = true; try { delete window[cb]; } catch (e) {} resolve(v); };
      var timer = setTimeout(function () { finish(null); }, 3000);
      window[cb] = function (errno, stdout) { clearTimeout(timer); finish(String(stdout || '')); };
      try {
        b.exec(cmd, '{}', cb);
      } catch (e) {
        // Some bridges only offer a synchronous exec(cmd) -> stdout
        try { clearTimeout(timer); var out = b.exec(cmd); finish(typeof out === 'string' ? out : null); }
        catch (e2) { clearTimeout(timer); finish(null); }
      }
    });
  }

  function writeUserFile(code) {
    // code is validated against CODES, so it is safe to put in a shell command.
    var cmd = code && CODES.indexOf(code) >= 0
      ? "printf '%s\\n' '" + code + "' > " + DATA_DIR + '/ui_lang.tmp && mv -f ' + DATA_DIR + '/ui_lang.tmp ' + DATA_DIR + '/ui_lang'
      : 'rm -f ' + DATA_DIR + '/ui_lang';
    return exec(cmd);
  }

  // After start: reconcile localStorage with the files on disk. If that changes the
  // language (e.g. first open after install, or WebView data was cleared), reload once.
  function syncFromDisk() {
    return exec('cat ' + DATA_DIR + '/ui_lang 2>/dev/null; echo "|"; cat ' + DATA_DIR + '/ui_lang_device 2>/dev/null').then(function (out) {
      if (out == null || out.indexOf('|') < 0) return;
      var parts = out.split('|');
      var fileUser = normalize(parts[0]);
      var fileDev = normalize(parts[1]);
      var lsUser = lsGet(LS_USER);
      if (fileDev && lsGet(LS_DEVICE) !== fileDev) lsSet(LS_DEVICE, fileDev);
      if (lsUser === 'auto') {
        if (fileUser) writeUserFile(null);
      } else if (normalize(lsUser)) {
        if (fileUser !== normalize(lsUser)) writeUserFile(normalize(lsUser));
      } else if (fileUser) {
        lsSet(LS_USER, fileUser);
      }
      var want = detect(currentSources());
      if (want !== lang) {
        var guard = 'ihateads_lang_reloaded';
        var already = null;
        try { already = sessionStorage.getItem(guard); } catch (e) {}
        if (already !== want) {
          try { sessionStorage.setItem(guard, want); } catch (e) {}
          location.reload();
        }
      }
    }).catch(function () {});
  }

  // Settings: code = 'auto' or a supported code. Persists and reloads to re-render.
  function setLang(code) {
    var c = code === 'auto' ? 'auto' : normalize(code);
    if (!c) c = 'auto';
    lsSet(LS_USER, c);
    var p = writeUserFile(c === 'auto' ? null : c);
    var reload = function () { location.reload(); };
    // Give the bridge a moment to write the file, but never block the switch on it.
    Promise.race([p, new Promise(function (r) { setTimeout(r, 600); })]).then(reload, reload);
  }

  function choice() {
    var u = lsGet(LS_USER);
    return normalize(u) || 'auto';
  }

  // Fill a <select> with "Auto (device language)" + every language in its own name.
  function fillSelect(sel) {
    if (!sel) return;
    var autoLang = normalize(lsGet(LS_DEVICE)) || navigatorLang() || 'en';
    var autoName = (LANGS[CODES.indexOf(autoLang)] || LANGS[0]).name;
    var html = '';
    var opt = function (v, label) {
      var o = document.createElement('option');
      o.value = v;
      o.textContent = label;
      return o;
    };
    sel.innerHTML = html;
    sel.appendChild(opt('auto', t('Auto (device language)') + ' · ' + autoName));
    LANGS.forEach(function (l) {
      var o = opt(l.code, l.name);
      o.setAttribute('lang', l.code);
      if (l.rtl) o.setAttribute('dir', 'rtl');
      sel.appendChild(o);
    });
    sel.value = choice();
    if (!sel.__i18nBound) {
      sel.__i18nBound = true;
      sel.addEventListener('change', function () { setLang(sel.value); });
    }
  }

  function init() {
    apply(document);
    fillSelect(document.getElementById('set-ui-lang'));
    syncFromDisk();
  }

  window.I18N = {
    version: I18N_VERSION,
    lang: lang,
    rtl: !!info.rtl,
    languages: LANGS,
    t: t,
    tMaybe: tMaybe,
    num: num,
    pct: pct,
    unit: unit,
    ago: ago,
    time: time,
    date: date,
    apply: apply,
    setLang: setLang,
    choice: choice,
    fillSelect: fillSelect,
    normalize: normalize,
    detect: detect,
  };
  window.t = t;

  // app.js is loaded after this file; translate the static HTML before it runs.
  // The DOM above the <script> tags is already parsed when the locale scripts finish,
  // so run on DOMContentLoaded is too late for app.js. index.html calls
  // I18N.apply() inline right before app.js; this is a safety net.
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { if (!window.__ihaI18nInit) { window.__ihaI18nInit = true; init(); } });
  } else {
    window.__ihaI18nInit = true;
    init();
  }
  // Called at the end of every locale file. Normally the locale is in place before init();
  // if a WebView ever runs it late, re-translate the static page so nothing stays English.
  window.I18N._late = function (code) {
    if (window.__ihaI18nInit && (code === lang || code === 'en')) {
      try { apply(document); fillSelect(document.getElementById('set-ui-lang')); } catch (e) {}
    }
  };
  window.I18N.init = function () { if (!window.__ihaI18nInit) { window.__ihaI18nInit = true; init(); } };
})();
