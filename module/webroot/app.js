(() => {
  'use strict';

  // i18n (module/webroot/i18n.js, loaded first): t(<English source text with {vars}>, { vars }).
  // Falls back to the English key if i18n.js did not load.
  const t = (window.I18N && window.I18N.t) || ((k, v) => String(k).replace(/\{(\w+)\}/g, (m, x) => (v && x in v ? v[x] : m)));
  const LOCALE = (window.I18N && window.I18N.lang) || undefined;

  // Served by the daemon itself (browser / Magisk Action): same origin. Inside a root manager the
  // page is served by the manager and talks to the daemon's loopback port: 15380, or the
  // "api_port" of config.json, which the root bridge reads with the token (kept for this tab).
  const SAME_ORIGIN_API =
    location.protocol.startsWith('http') &&
    (location.hostname === '127.0.0.1' || location.hostname === 'localhost' || location.port === '15380');
  let API_BASE = SAME_ORIGIN_API ? '' : 'http://127.0.0.1:15380';
  function setApiPort(p) {
    const v = String(p == null ? '' : p).trim();
    if (SAME_ORIGIN_API || !/^[0-9]{1,5}$/.test(v)) return;
    const n = Number(v);
    if (n < 1 || n > 65535) return;
    API_BASE = `http://127.0.0.1:${n}`;
    try { sessionStorage.setItem('ihateads_api_port', String(n)); } catch {}
  }
  try { setApiPort(sessionStorage.getItem('ihateads_api_port')); } catch {}

  // When the WebUI is opened through the root manager, index.html is served by
  // the manager itself and window.__WEBUI_TOKEN is never injected by the
  // daemon. Fetch the daemon-served index page once and pick up the token.
  // A browser opened via the module's Action button carries the token in ?t=.
  // Keep it for this tab so in-app navigation and reloads stay authorised.
  try {
    // The daemon-served page carries the token in a <meta> (no inline script: CSP).
    const mt = document.querySelector('meta[name="ihateads-token"]');
    if (mt && /^[0-9a-f]{32}$/i.test(mt.content)) window.__WEBUI_TOKEN = mt.content;
    const qt = new URLSearchParams(location.search).get('t');
    if (qt && /^[0-9a-f]{32}$/i.test(qt)) window.__WEBUI_TOKEN = qt;
    // Drop ?t= from the address bar and history so the token is not kept in history or screenshots.
    if (qt !== null) history.replaceState(history.state, '', location.pathname + location.hash);
    if (window.__WEBUI_TOKEN) sessionStorage.setItem('ihateads_token', window.__WEBUI_TOKEN);
    else window.__WEBUI_TOKEN = sessionStorage.getItem('ihateads_token') || window.__WEBUI_TOKEN;
  } catch (e) { /* storage unavailable */ }

  // Inside KernelSU / APatch / MMRL WebUI the manager exposes a root shell bridge.
  // Read the token straight from disk as root: this works whatever the manager's
  // package name is, so the daemon's UID allow-list is no longer a single point of failure.
  // Line 2: a custom "api_port" (top-level key only, read with iptables.sh's JSON reader), only
  // when config.json mentions one, so the common case costs nothing extra.
  const TOKEN_CMD = "echo \"$(cat /data/adb/ihateads/webui_token 2>/dev/null)\"; grep -q '\"api_port\"' /data/adb/ihateads/config.json 2>/dev/null && IHATEADS_IPT_LIB=1 sh -c '. \"$0\"; json_get_top_scalar api_port' /data/adb/modules/ihateads/scripts/iptables.sh 2>/dev/null || :";
  const TOKEN_RE = /^[0-9a-f]{32}$/i;
  // stdout of TOKEN_CMD -> the token ('' when invalid); a valid port on line 2 is applied.
  function parseTokenOut(out) {
    const lines = String(out || '').split('\n');
    if (lines.length > 1) setApiPort(lines[1]);
    const tok = (lines[0] || '').trim();
    return TOKEN_RE.test(tok) ? tok : '';
  }
  function rootBridge() {
    try {
      if (window.ksu && typeof window.ksu.exec === 'function') return window.ksu;
      if (window.$ihateads && typeof window.$ihateads.exec === 'function') return window.$ihateads;
    } catch {}
    return null;
  }
  function readTokenViaRoot() {
    const bridge = rootBridge();
    if (!bridge) return Promise.resolve('');
    // Issue #30: the async exec(cmd, options, callbackName) runs off the page's thread. The
    // synchronous exec(cmd) blocks the whole page until a root shell answers, which on some
    // WebUI hosts (KsuWebUIStandalone on Magisk opens a new su shell per call) takes seconds:
    // the page froze on "Starting…" and showed a black screen when reopened. It is only a
    // fallback for bridges without the async form.
    const sync = () => {
      try {
        const out = bridge.exec(TOKEN_CMD);
        return typeof out === 'string' ? parseTokenOut(out) : '';
      } catch {
        return '';
      }
    };
    return new Promise((resolve) => {
      const cb = `__ihaTok${Date.now()}${Math.floor(Math.random() * 1e6)}`;
      const timer = setTimeout(() => { delete window[cb]; resolve(''); }, 3000);
      window[cb] = (errno, stdout) => {
        clearTimeout(timer);
        delete window[cb];
        resolve(parseTokenOut(stdout));
      };
      try {
        bridge.exec(TOKEN_CMD, '{}', cb);
      } catch {
        clearTimeout(timer);
        delete window[cb];
        resolve(sync());
      }
    });
  }

  // Links to outside pages (script stores, release notes) open in the phone's default browser
  // when the page runs inside a root manager: its own WebView is not HTTPS-filtered, so the
  // in-page script installer cannot run there. Async exec; without a root bridge the link
  // opens as usual.
  const EXT_URL_RE = /^https:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?(?:[/?#][A-Za-z0-9._~!$&()*+,;=:@%/?#-]*)?$/;
  function openExternalCmd(url) {
    if (typeof url !== 'string' || url.length > 2048 || !EXT_URL_RE.test(url) || url.includes("'")) return '';
    return `am start -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -f 0x10000000 -d '${url}' >/dev/null 2>&1`;
  }
  function openExternal(url) {
    const bridge = rootBridge();
    const cmd = openExternalCmd(url);
    if (!bridge || !cmd) return false;
    const cb = `__ihaOpen${Date.now()}${Math.floor(Math.random() * 1e6)}`;
    window[cb] = () => { delete window[cb]; };
    setTimeout(() => { delete window[cb]; }, 30000);
    try {
      bridge.exec(cmd, '{}', cb);
    } catch {
      delete window[cb];
      return false;
    }
    return true;
  }
  document.addEventListener('click', (ev) => {
    if (ev.defaultPrevented || ev.button > 0) return;
    const a = ev.target && ev.target.closest ? ev.target.closest('a[target="_blank"][href^="https://"]') : null;
    if (!a) return;
    if (openExternal(a.href)) ev.preventDefault();
  });

  // Issue #28: the API port only answers root / system, the root-manager apps IHateAds knows
  // and apps with a short grant; every other app sees a closed port. A WebUI host it does not
  // know yet (a new KernelSU fork) asks for a grant for the app on screen, i.e. itself, through
  // its root bridge when the daemon cannot be reached, at most once a minute. Async exec only:
  // the grant rebuilds firewall rules and must not block the page.
  const GRANT_CMD = 'sh /data/adb/modules/ihateads/scripts/iptables.sh grant-foreground 1800 >/dev/null 2>&1';
  let lastGrantAt = 0;
  function requestApiGrant() {
    const bridge = rootBridge();
    if (!bridge || Date.now() - lastGrantAt < 60000) return false;
    lastGrantAt = Date.now();
    const cb = `__ihaGrant${Date.now()}${Math.floor(Math.random() * 1e6)}`;
    window[cb] = () => { delete window[cb]; };
    setTimeout(() => { delete window[cb]; }, 30000);
    try {
      bridge.exec(GRANT_CMD, '{}', cb);
    } catch {
      delete window[cb];
      return false;
    }
    return true;
  }

  // Issue #28: the daemon opens its WebUI port only while the WebUI is used (Settings ->
  // WebUI auto-close). Inside a root manager the page opens it through the root bridge: at
  // start, when the page comes back to the screen, and when a request finds it closed (that
  // request is then sent again, so the page never shows "offline" for it). One wake at a time.
  const WAKE_CMD = '/data/adb/modules/ihateads/bin/ihateadsd --wake-api >/dev/null 2>&1';
  let wakePromise = null;
  let lastWakeFail = 0;
  function wakeApi() {
    const bridge = rootBridge();
    if (!bridge) return Promise.resolve(false);
    if (wakePromise) return wakePromise;
    if (Date.now() - lastWakeFail < 1500) return Promise.resolve(false);
    wakePromise = new Promise((resolve) => {
      const cb = `__ihaWake${Date.now()}${Math.floor(Math.random() * 1e6)}`;
      const done = (ok) => {
        clearTimeout(timer);
        delete window[cb];
        if (!ok) lastWakeFail = Date.now();
        wakePromise = null;
        resolve(ok);
      };
      const timer = setTimeout(() => done(false), 7000);
      window[cb] = (errno) => done(Number(errno) === 0);
      try {
        bridge.exec(WAKE_CMD, '{}', cb);
      } catch {
        done(false);
      }
    });
    return wakePromise;
  }
  if (rootBridge()) {
    wakeApi();
    document.addEventListener('visibilitychange', () => { if (!document.hidden) wakeApi(); });
  }

  let tokenPromise = null;
  async function ensureToken() {
    if (window.__WEBUI_TOKEN) return;
    if (tokenPromise) return tokenPromise;
    tokenPromise = (async () => {
      try {
        const rootTok = await readTokenViaRoot();
        if (rootTok) {
          window.__WEBUI_TOKEN = rootTok;
          try { sessionStorage.setItem('ihateads_token', rootTok); } catch {}
          return;
        }
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 5000);
        const res = await fetch(API_BASE + '/', { signal: ctrl.signal });
        clearTimeout(timer);
        const html = await res.text();
        const m = html.match(/<meta name="ihateads-token" content="([0-9a-f]{32})"/i) || html.match(/__WEBUI_TOKEN='([^']+)'/);
        if (m) window.__WEBUI_TOKEN = m[1];
      } catch (err) {
        // Daemon unreachable: the offline banner in api() will surface it.
      } finally {
        tokenPromise = null;
      }
    })();
    return tokenPromise;
  }
  if (!window.__WEBUI_TOKEN) ensureToken();

  const RING_CIRC = 2 * Math.PI * 50; // 314.16
  const TUNE_SVG =
    '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 17v2h6v-2H3zM3 5v2h10V5H3zm10 16v-2h8v-2h-8v-2h-2v6h2zM7 9v2H3v2h4v2h2V9H7zm14 4v-2H11v2h10zm-6-4h2V7h4V5h-4V3h-2v6z"/></svg>';
  // Userscript rows whose options panel is open (by id).
  const usOptsOpen = new Set();
  // Recent userscript errors from the daemon (memory only), by script id.
  let usErrors = {};
  // Header of each downloaded script (sites, @grant, @connect, version), by id.
  let usMeta = {};
  async function loadUsErrors() {
    try {
      const [r, m] = await Promise.all([api('/api/userscripts/errors'), api('/api/userscripts/meta')]);
      usErrors = (r && r.errors) || {};
      usMeta = (m && m.meta) || {};
    } catch {
      return;
    }
    if (usOptsOpen.size && !document.activeElement?.closest?.('.us-opts')) renderUserScripts();
  }
  const usList = (a, none) => (a && a.length ? a.slice(0, 6).join(', ') + (a.length > 6 ? ` (+${a.length - 6})` : '') : none);
  const TRASH_SVG =
    '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/></svg>';

  const ACCENT_PRESETS = {
    emerald: { name: t('Emerald'), hex: '#10b981', soft: 'rgba(16, 185, 129, 0.16)', glow: 'rgba(16, 185, 129, 0.34)' },
    indigo:  { name: t('Indigo'),  hex: '#6366f1', soft: 'rgba(99, 102, 241, 0.16)', glow: 'rgba(99, 102, 241, 0.36)' },
    sky:     { name: t('Sky'),     hex: '#0ea5e9', soft: 'rgba(14, 165, 233, 0.16)', glow: 'rgba(14, 165, 233, 0.36)' },
    rose:    { name: t('Rose'),    hex: '#f43f5e', soft: 'rgba(244, 63, 94, 0.16)',  glow: 'rgba(244, 63, 94, 0.36)' },
    amber:   { name: t('Amber'),   hex: '#f59e0b', soft: 'rgba(245, 158, 11, 0.16)', glow: 'rgba(245, 158, 11, 0.36)' },
    violet:  { name: t('Violet'),  hex: '#8b5cf6', soft: 'rgba(139, 92, 246, 0.16)', glow: 'rgba(139, 92, 246, 0.36)' },
    teal:    { name: t('Teal'),    hex: '#14b8a6', soft: 'rgba(20, 184, 166, 0.16)', glow: 'rgba(20, 184, 166, 0.36)' },
  };

  const UI_THEMES = {
    spatial: 'Spatial Glass',
    editorial: 'Swiss OLED',
    material: 'Material Expressive',
    aurora: 'Aurora Alive',
  };

  let accentKey = '';

  // Swiss OLED appearance: 'system' (default) follows the phone's light/dark setting live; 'light'/'dark' are fixed.
  // index.html applies the same choice before the first paint, so there is no flash.
  const SWISS_MODES = ['system', 'light', 'dark'];
  const swissMq = (() => { try { return window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null; } catch { return null; } })();
  function swissModePref() {
    try { const m = localStorage.getItem('ihateads_swiss_mode'); return SWISS_MODES.includes(m) ? m : 'system'; } catch { return 'system'; }
  }
  const resolveSwissMode = (pref) => (pref === 'light' || pref === 'dark' ? pref : (swissMq && swissMq.matches ? 'light' : 'dark'));
  const swissLight = () => document.documentElement.dataset.uiTheme === 'editorial' && document.documentElement.dataset.swissMode === 'light';
  function syncThemeColor() {
    const theme = document.documentElement.dataset.uiTheme;
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content',
      theme === 'editorial' ? (swissLight() ? '#f3f3f0' : '#000000') : '#090f17');
  }
  function applySwissMode(pref, save) {
    const p = SWISS_MODES.includes(pref) ? pref : 'system';
    const prev = document.documentElement.dataset.swissMode;
    document.documentElement.setAttribute('data-swiss-mode', resolveSwissMode(p));
    if (save) { try { if (p === 'system') localStorage.removeItem('ihateads_swiss_mode'); else localStorage.setItem('ihateads_swiss_mode', p); } catch {} }
    document.querySelectorAll('#swiss-mode [data-swiss-mode-pick]').forEach((btn) => {
      const on = btn.dataset.swissModePick === p;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-checked', on ? 'true' : 'false');
    });
    syncThemeColor();
    if (prev !== document.documentElement.dataset.swissMode) {
      if (accentKey) applyAccent(accentKey);
      refreshOpenReport();
    }
  }
  // The privacy report picture is drawn in the current look; draw it again when the look changes while it is open.
  function refreshOpenReport() {
    const ov = document.getElementById('report-overlay');
    if (ov && !ov.classList.contains('hidden') && typeof renderReport === 'function') renderReport();
  }
  if (swissMq) {
    const follow = () => { if (swissModePref() === 'system') applySwissMode('system', false); };
    if (swissMq.addEventListener) swissMq.addEventListener('change', follow);
    else if (swissMq.addListener) swissMq.addListener(follow);
  }

  function applyUiTheme(key) {
    const k = UI_THEMES[key] ? key : 'editorial';
    const prevLight = swissLight();
    document.documentElement.setAttribute('data-ui-theme', k);
    syncThemeColor();
    try { localStorage.setItem('ihateads_ui_theme', k); } catch {}
    document.querySelectorAll('#ui-theme-grid [data-ui-theme-pick]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.uiThemePick === k);
      btn.setAttribute('aria-checked', String(btn.dataset.uiThemePick === k));
    });
    const row = $('swiss-mode-row');
    if (row) row.hidden = k !== 'editorial';
    if (prevLight !== swissLight()) {
      if (accentKey) applyAccent(accentKey);
      refreshOpenReport();
    }
  }

  // Swiss OLED light: deeper shades of the same accents, so accent text and fills stay readable on white.
  const ACCENT_LIGHT = {
    emerald: ['#047857', '4, 120, 87'],
    indigo: ['#4f46e5', '79, 70, 229'],
    sky: ['#0369a1', '3, 105, 161'],
    rose: ['#e11d48', '225, 29, 72'],
    amber: ['#b45309', '180, 83, 9'],
    violet: ['#7c3aed', '124, 58, 237'],
    teal: ['#0f766e', '15, 118, 110'],
  };
  function applyAccent(key) {
    const k = ACCENT_PRESETS[key] ? key : 'emerald';
    accentKey = k;
    const lt = swissLight() && ACCENT_LIGHT[k];
    const p = lt ? { ...ACCENT_PRESETS[k], hex: lt[0], soft: `rgba(${lt[1]}, 0.12)`, glow: `rgba(${lt[1]}, 0.28)` } : ACCENT_PRESETS[k];
    const root = document.documentElement.style;
    root.setProperty('--accent', p.hex);
    root.setProperty('--accent-soft', p.soft);
    root.setProperty('--accent-glow', p.glow);
    try { localStorage.setItem('ihateads_accent', k); } catch {}
    const pill = $('accent-name-pill');
    if (pill) pill.textContent = p.name;
    document.querySelectorAll('#accent-grid .accent-swatch').forEach((btn) =>
      btn.classList.toggle('active', btn.dataset.accent === k)
    );
  }

  const DNS_PROVIDERS = [
    {
      id: 'adguard',
      name: 'AdGuard',
      desc: t('Blocks Ads'),
      tag: t('Adblock'),
      tagCls: 'cat-privacy',
      icon: '<path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm-1 14l-3.5-3.5 1.41-1.41L11 13.17l4.59-4.58L17 10l-6 6z"/>',
      logo: '<rect width="24" height="24" rx="6" fill="#68BC71"/><path d="M12 4.5 6 6.8v4.6c0 3.8 2.6 7.1 6 8.1 3.4-1 6-4.3 6-8.1V6.8z" fill="#fff"/><path d="m9.2 12.1 2 2 3.8-4" fill="none" stroke="#68BC71" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>',
      endpoints: {
        doh: 'https://dns.adguard-dns.com/dns-query',
        dot: 'tls://dns.adguard-dns.com:853',
        plain: '94.140.14.14:53',
      },
    },
    {
      id: 'cloudflare',
      name: 'Cloudflare',
      desc: t('Fastest'),
      tag: t('Speed'),
      tagCls: 'cat-dns',
      icon: '<path d="M7 2v11h3v9l7-12h-4l4-8z"/>',
      logo: '<rect width="24" height="24" rx="6" fill="#fff"/><path d="M7.6 17.2h9.6a3.1 3.1 0 0 0 .3-6.2 5.3 5.3 0 0 0-10.1-1.3 3.8 3.8 0 0 0 .2 7.5z" fill="#F38020"/><path d="M15.4 17.2h2a2.2 2.2 0 0 0 .4-4.4 3.7 3.7 0 0 1-2.4 4.4z" fill="#FBAD41"/>',
      endpoints: {
        doh: 'https://cloudflare-dns.com/dns-query',
        dot: 'tls://1.1.1.1:853',
        plain: '1.1.1.1:53',
      },
    },
    {
      id: 'google',
      name: 'Google',
      desc: t('Reliable'),
      tag: t('Stable'),
      tagCls: 'cat-mobile',
      icon: '<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z"/>',
      logo: '<rect width="24" height="24" rx="6" fill="#fff"/><path d="M17.8 12.2c0-.4 0-.8-.1-1.2H12v2.3h3.3a2.8 2.8 0 0 1-1.2 1.8v1.5h2c1.1-1.1 1.7-2.6 1.7-4.4z" fill="#4285F4"/><path d="M12 18.2c1.6 0 3-.5 4-1.5l-2-1.5c-.5.4-1.2.6-2 .6-1.6 0-2.9-1-3.3-2.4H6.6v1.5A6.1 6.1 0 0 0 12 18.2z" fill="#34A853"/><path d="M8.7 13.4a3.6 3.6 0 0 1 0-2.8V9.1H6.6a6.1 6.1 0 0 0 0 5.8z" fill="#FBBC05"/><path d="M12 8.2c.9 0 1.7.3 2.3.9l1.8-1.7A6.1 6.1 0 0 0 6.6 9.1l2.1 1.5c.4-1.4 1.7-2.4 3.3-2.4z" fill="#EA4335"/>',
      endpoints: {
        doh: 'https://dns.google/dns-query',
        dot: 'tls://dns.google:853',
        plain: '8.8.8.8:53',
      },
    },
    {
      id: 'quad9',
      name: 'Quad9',
      desc: t('Security'),
      tag: t('Malware'),
      tagCls: 'cat-security',
      icon: '<path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 10.99h7c-.53 4.12-3.28 7.79-7 8.94V12H5V6.3l7-3.11v8.8z"/>',
      logo: '<rect width="24" height="24" rx="6" fill="#D7266A"/><text x="12" y="16.4" font-size="11.5" font-family="system-ui,-apple-system,Segoe UI,Roboto,sans-serif" font-weight="800" text-anchor="middle" fill="#fff">Q9</text>',
      endpoints: {
        doh: 'https://dns.quad9.net/dns-query',
        dot: 'tls://dns.quad9.net:853',
        plain: '9.9.9.9:53',
      },
    },
    {
      id: 'mullvad',
      name: 'Mullvad',
      desc: t('Zero-Log'),
      tag: t('Privacy'),
      tagCls: 'cat-cosmetic',
      icon: '<path d="M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1s3.1 1.39 3.1 3.1v2z"/>',
      logo: '<rect width="24" height="24" rx="6" fill="#192E45"/><text x="12" y="16.8" font-size="13" font-family="system-ui,-apple-system,Segoe UI,Roboto,sans-serif" font-weight="800" text-anchor="middle" fill="#FFD524">M</text>',
      endpoints: {
        doh: 'https://adblock.dns.mullvad.net/dns-query',
        dot: 'tls://adblock.dns.mullvad.net:853',
      },
    },
    {
      id: 'custom',
      name: t('Custom'),
      desc: t('Advanced'),
      tag: t('Manual'),
      tagCls: 'badge',
      icon: '<path d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04a.996.996 0 000-1.41l-2.34-2.34a.996.996 0 00-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83z"/>',
      logo: '<rect width="24" height="24" rx="6" fill="#5B6170"/><path d="M6.5 15.6v2h2l6.3-6.3-2-2zm10.4-5.5a.6.6 0 0 0 0-.8l-1.2-1.2a.6.6 0 0 0-.8 0l-1 1 2 2z" fill="#fff"/>',
      endpoints: {},
    },
  ];

  const DNS_BLOCK_MODES = [
    {
      id: 'null_ip',
      title: t('Null IP (0.0.0.0 / ::)'),
      badge: t('Recommended'),
      badgeCls: 'badge-allowed',
      desc: t('Fastest & best battery on Android. Apps fail immediately without aggressive retries.'),
    },
    {
      id: 'nxdomain',
      title: t('NXDOMAIN (Domain Not Found)'),
      badge: t('Strict'),
      badgeCls: 'cat-dns',
      desc: t("Tells apps the ad domain doesn't exist. Great for browsers; some apps may retry more."),
    },
    {
      id: 'nodata',
      title: t('NODATA (Empty Response)'),
      badge: t('Stealth'),
      badgeCls: 'cat-cosmetic',
      desc: t('Returns an empty valid answer. Good for apps that error out on NXDOMAIN or 0.0.0.0.'),
    },
    {
      id: 'refused',
      title: t('REFUSED (Query Refused)'),
      badge: t('Debug'),
      badgeCls: 'badge',
      desc: t('Explicitly refuses blocked queries (RCODE 5). Note: some apps/browsers may try fallback DNS.'),
    },
  ];

  const COUNTRY_RULES = [
    { cc: 'US', label: 'United States', re: /(^|[^a-z])(us|usa|new[-_ ]?york|nyc|miami|dallas|chicago|atlanta|los[-_ ]?angeles|seattle|denver|phoenix|ashburn|san[-_ ]?jose)([^a-z]|$)/i },
    { cc: 'SE', label: 'Sweden', re: /(^|[^a-z])(se|sweden|stockholm|gothenburg|malmo)([^a-z]|$)/i },
    { cc: 'GB', label: 'United Kingdom', re: /(^|[^a-z])(uk|gb|london|manchester|glasgow|britain)([^a-z]|$)/i },
    { cc: 'DE', label: 'Germany', re: /(^|[^a-z])(de|germany|frankfurt|berlin|munich)([^a-z]|$)/i },
    { cc: 'NL', label: 'Netherlands', re: /(^|[^a-z])(nl|netherlands|amsterdam|rotterdam)([^a-z]|$)/i },
    { cc: 'SG', label: 'Singapore', re: /(^|[^a-z])(sg|singapore)([^a-z]|$)/i },
    { cc: 'JP', label: 'Japan', re: /(^|[^a-z])(jp|japan|tokyo|osaka)([^a-z]|$)/i },
    { cc: 'CA', label: 'Canada', re: /(^|[^a-z])(ca|canada|toronto|montreal|vancouver)([^a-z]|$)/i },
    { cc: 'FR', label: 'France', re: /(^|[^a-z])(fr|france|paris|marseille)([^a-z]|$)/i },
    { cc: 'CH', label: 'Switzerland', re: /(^|[^a-z])(ch|switzerland|zurich|geneva)([^a-z]|$)/i },
    { cc: 'IN', label: 'India', re: /(^|[^a-z])(in|india|mumbai|delhi|chennai|bangalore)([^a-z]|$)/i },
    { cc: 'PK', label: 'Pakistan', re: /(^|[^a-z])(pk|pakistan|karachi|lahore|islamabad)([^a-z]|$)/i },
    { cc: 'AE', label: 'UAE', re: /(^|[^a-z])(ae|uae|dubai|abu[-_ ]?dhabi)([^a-z]|$)/i },
    { cc: 'AU', label: 'Australia', re: /(^|[^a-z])(au|australia|sydney|melbourne|perth)([^a-z]|$)/i },
  ];

  function countryCodeToFlag(cc) {
    const c = (cc || '').trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(c)) return '🌐';
    return String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65, 0x1f1e6 + c.charCodeAt(1) - 65);
  }

  function detectProfileMeta(protocol, wgConfig, host, nameHint = '') {
    const ep = ((wgConfig || '').match(/^\s*Endpoint\s*=\s*(.+)$/im) || [])[1]?.trim() || '';
    const hay = `${nameHint} ${ep} ${host || ''}`;
    let provider = protocol === 'socks5' ? 'SOCKS5' : protocol === 'http' ? 'HTTP' : 'WireGuard';
    if (/nordhold|nordvpn/i.test(hay)) provider = 'NordVPN';
    else if (/mullvad/i.test(hay)) provider = 'Mullvad';
    else if (/proton/i.test(hay)) provider = 'ProtonVPN';
    else if (/cloudflareclient|warp/i.test(hay)) provider = 'WARP';
    else if (/surfshark/i.test(hay)) provider = 'Surfshark';
    else if (/windscribe/i.test(hay)) provider = 'Windscribe';

    let country = '';
    let countryLabel = '';
    for (const r of COUNTRY_RULES) {
      if (r.re.test(hay)) {
        country = r.cc;
        countryLabel = r.label;
        break;
      }
    }
    const flag = country ? countryCodeToFlag(country) : '🌐';
    const suggestedName = nameHint.trim() || (countryLabel ? `${regionName(country, countryLabel)} ${provider}` : t('{provider} Profile', { provider }));
    return { country, flag, provider, endpoint: ep || host || '', suggestedName };
  }

  // Localised country name for a 2-letter code (Intl.DisplayNames), English label as fallback.
  function regionName(cc, fallback) {
    try {
      const n = new Intl.DisplayNames([LOCALE || 'en'], { type: 'region' }).of(cc);
      return n && n !== cc ? n : fallback;
    } catch { return fallback; }
  }

  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmt = (n) => Number(n || 0).toLocaleString(LOCALE);
  const fmtInt = (n) => Math.round(Number(n || 0)).toLocaleString(LOCALE);
  const fmtCompact = (n, fallback) => {
    try { return new Intl.NumberFormat(LOCALE, { notation: 'compact', maximumFractionDigits: 1 }).format(n); } catch { return fallback; }
  };
  const fmtPct = (v) => (window.I18N ? window.I18N.pct(v, 1) : `${Number(v || 0).toFixed(1)}%`);

  // Smoothly counts a numeric display from its previous value to the new one.
  function animateNum(el, target, format) {
    if (!el) return;
    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const from = typeof el._numVal === 'number' ? el._numVal : 0;
    el._numVal = target;
    if (reduce || from === target) { el.textContent = format(target); return; }
    if (el._numRaf) cancelAnimationFrame(el._numRaf);
    const t0 = performance.now();
    const dur = 550;
    const step = (now) => {
      const p = Math.min(1, (now - t0) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = format(from + (target - from) * eased);
      el._numRaf = p < 1 ? requestAnimationFrame(step) : null;
    };
    el._numRaf = requestAnimationFrame(step);
  }

  function fmtUptime(secs) {
    secs = Math.max(0, Math.floor(secs || 0));
    const d = Math.floor(secs / 86400);
    const h = Math.floor((secs % 86400) / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const U = (n, u) => (window.I18N ? window.I18N.unit(n, u) : `${n}${u[0]}`);
    if (d > 0) return `${U(d, 'day')} ${U(h, 'hour')}`;
    if (h > 0) return `${U(h, 'hour')} ${U(m, 'minute')}`;
    return `${U(m, 'minute')} ${U(secs % 60, 'second')}`;
  }

  function fmtTime(ts) {
    if (!ts) return '';
    const d = new Date(ts > 1e12 ? ts : ts * 1000);
    return window.I18N ? window.I18N.time(d) : d.toTimeString().slice(0, 8);
  }

  // "12.3 MB" in the UI language (МБ, Mo, ...). unitLabelMB() is the unit word alone.
  // "12 ms", "40 kB/s" in the UI language; non-numbers show as a dash.
  function fmtUnit(v, unit) {
    const n = Number(v);
    if (!Number.isFinite(n)) return '—';
    const lang = (window.I18N && window.I18N.lang) || LOCALE || undefined;
    try { return new Intl.NumberFormat(lang, { style: 'unit', unit, unitDisplay: 'short', maximumFractionDigits: 1 }).format(n); } catch { return `${n} ${unit}`; }
  }
  function fmtMB(v, digits = 1) {
    const lang = (window.I18N && window.I18N.lang) || LOCALE || undefined;
    try {
      return new Intl.NumberFormat(lang, { style: 'unit', unit: 'megabyte', unitDisplay: 'short', minimumFractionDigits: digits, maximumFractionDigits: digits }).format(v);
    } catch { return `${Number(v).toFixed(digits)} MB`; }
  }
  function unitLabelMB() {
    const lang = (window.I18N && window.I18N.lang) || LOCALE || undefined;
    try {
      return new Intl.NumberFormat(lang, { style: 'unit', unit: 'megabyte', unitDisplay: 'short' }).formatToParts(1).filter((p) => p.type === 'unit').map((p) => p.value).join('').trim() || 'MB';
    } catch { return 'MB'; }
  }

  // Daemon block reason codes -> short translated labels (unknown codes fall back to plain words).
  function reasonLabel(code) {
    const c = String(code || '');
    switch (c) {
      case 'domain_rule': return t('Filter list');
      case 'custom_block': return t('Blocked by you');
      case 'url_rule': return t('URL rule');
      case 'third_party_url':
      case 'third_party_rule': return t('Third-party rule');
      case 'app_rule': return t('App rule');
      case 'cname': return t('Hidden behind CNAME');
      case 'rebinding': return t('DNS rebinding');
      case 'web_filter': return t('Page filter');
      case 'doh_bypass': return t('Encrypted DNS bypass');
      default: return c.replace(/_/g, ' ');
    }
  }
  const smoothOrAuto = () => {
    try { return window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'; } catch { return 'smooth'; }
  };

  function fmtRelative(ts) {
    if (!ts) return t('Never updated');
    const ms = ts > 1e12 ? ts : ts * 1000;
    const diff = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (diff < 60) return t('Just now');
    if (window.I18N) return window.I18N.ago(diff);
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return t('{n}h ago', { n: Math.floor(diff / 3600) });
    return `${Math.floor(diff / 86400)}d ago`;
  }

  const FILTER_CATS = [
    { id: 'web', label: t('Web Filters (HTTPS)'), pill: t('Web'), defaultOpen: false, icon: '<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm6.93 6h-2.95c-.32-1.25-.78-2.45-1.38-3.56 1.84.63 3.37 1.91 4.33 3.56zM12 4.04c.83 1.2 1.48 2.53 1.91 3.96h-3.82c.43-1.43 1.08-2.76 1.91-3.96zM4.26 14C4.1 13.36 4 12.69 4 12s.1-1.36.26-2h3.38c-.08.66-.14 1.32-.14 2s.06 1.34.14 2H4.26zm.82 2h2.95c.32 1.25.78 2.45 1.38 3.56-1.84-.63-3.37-1.9-4.33-3.56zM8.03 8H5.08c.96-1.66 2.49-2.93 4.33-3.56C8.81 5.55 8.35 6.75 8.03 8zM12 19.96c-.83-1.2-1.48-2.53-1.91-3.96h3.82c-.43 1.43-1.08 2.76-1.91 3.96zM14.34 14H9.66c-.09-.66-.16-1.32-.16-2s.07-1.35.16-2h4.68c.09.65.16 1.32.16 2s-.07 1.34-.16 2zm.25 5.56c.6-1.11 1.06-2.31 1.38-3.56h2.95c-.96 1.65-2.49 2.93-4.33 3.56zM16.36 14c.08-.66.14-1.32.14-2s-.06-1.34-.14-2h3.38c.16.64.26 1.31.26 2s-.1 1.36-.26 2h-3.38z"/>' },
    { id: 'dns', label: t('DNS & Ad Blocking'), pill: 'DNS', defaultOpen: false, icon: '<path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm-1 14l-3.5-3.5 1.41-1.41L11 13.17l4.59-4.58L17 10l-6 6z"/>' },
    { id: 'cosmetic', label: t('Cosmetic & Mobile'), pill: t('Cosmetic'), defaultOpen: false, icon: '<path d="M12 3c-4.97 0-9 4.03-9 9s4.03 9 9 9c.83 0 1.5-.67 1.5-1.5 0-.39-.15-.74-.39-1.01-.23-.26-.38-.61-.38-.99 0-.83.67-1.5 1.5-1.5H16c2.76 0 5-2.24 5-5 0-4.42-4.03-8-9-8z"/>' },
    { id: 'annoyances', label: t('Annoyances & Popups'), pill: t('Annoyances'), defaultOpen: false, icon: '<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/>' },
    { id: 'privacy', label: t('Privacy & Security'), pill: t('Privacy'), defaultOpen: false, icon: '<path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/>' },
    { id: 'custom', label: t('Custom Lists'), pill: t('Custom'), defaultOpen: false, icon: '<path d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25z"/>' },
  ];

  function resolveListCategory(list) {
    const raw = (list.category || '').toLowerCase().trim();
    if (FILTER_CATS.some((c) => c.id === raw)) return raw;
    const s = `${list.name || ''} ${list.url || ''}`.toLowerCase();
    if (s.includes('annoyance') || s.includes('cookie') || s.includes('popup') || s.includes('banner') || s.includes('14_optimized') || s.includes('18_optimized') || s.includes('19_optimized') || s.includes('20_optimized')) {
      return 'annoyances';
    }
    if (s.includes('cosmetic') || s.includes('mobile') || s.includes('social') || s.includes('experimental') || s.includes('base') || s.includes('2_optimized') || s.includes('4_optimized') || s.includes('5_optimized') || s.includes('11_optimized')) {
      return 'cosmetic';
    }
    if (s.includes('track') || s.includes('privacy') || s.includes('tif') || s.includes('threat') || s.includes('peter lowe') || s.includes('3_optimized')) {
      return 'privacy';
    }
    return 'dns';
  }

  let toastTimer = null;
  function toast(msg, duration = 2600) {
    const el = $('toast');
    el.textContent = window.I18N ? window.I18N.tMaybe(msg) : msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), duration);
  }

  const state = {
    tab: 'dashboard',
    online: false,
    enabled: true,
    status: null,
    config: null,
    apps: null,
    selectedUids: new Set(),
    excludedUids: new Set(),
    gamingUids: new Set(),
    dnsDirectUids: new Set(),
    vpnIncludeUids: new Set(),
    vpnExcludeUids: new Set(),
    wgOn: false,
    vpnMode: 'exclude',
    firewallMap: new Map(),
    appFilter: 'all',
    fwFilter: 'all',
    exclFilter: 'all',
    // Apps with any Bypass / Game / DNS / VPN choice, listed first in All. Taken when the list
    // opens, the filter or search changes, so a row never jumps away from the finger on a tap.
    exclPinned: null,
    appsMode: 'mitm',
    logs: [],
    logFilter: 'all',
    filterCat: 'all',
    selectedProvider: 'custom',
    dnsBlockMode: 'null_ip',
    proxyProfiles: [],
    activeProxyId: '',
    userscripts: [],
  };

  function getSelectedMode() {
    return document.querySelector('input[name="upstream_mode"]:checked')?.value || 'doh';
  }

  function detectProvider(endpoint) {
    const clean = (endpoint || '').trim().toLowerCase().replace(/^tls:\/\//, '');
    for (const p of DNS_PROVIDERS) {
      if (p.id === 'custom') continue;
      for (const val of Object.values(p.endpoints)) {
        if (val.toLowerCase() === (endpoint || '').trim().toLowerCase() || val.toLowerCase().replace(/^tls:\/\//, '') === clean) {
          return p.id;
        }
      }
    }
    return 'custom';
  }

  function updateDnsSummary() {
    const provEl = $('dns-sum-provider');
    const modeEl = $('dns-sum-mode');
    const epEl = $('dns-sum-endpoint');
    const cacheEl = $('dns-sum-cache');
    const customCard = $('dns-custom-card');
    const cur = DNS_PROVIDERS.find((p) => p.id === state.selectedProvider) || DNS_PROVIDERS[DNS_PROVIDERS.length - 1];
    const mode = getSelectedMode();
    const modeLabel = mode === 'plain' ? t('Plain') : mode.toUpperCase();
    const endpoint = ($('upstream-dns') && $('upstream-dns').value.trim()) || (cur.endpoints && cur.endpoints[mode]) || '—';
    if (provEl) provEl.textContent = cur.name;
    if (modeEl) modeEl.textContent = modeLabel;
    if (epEl) {
      epEl.textContent = endpoint;
      epEl.title = endpoint;
    }
    if (cacheEl && $('cache-size')) cacheEl.textContent = fmt(Number($('cache-size').value) || 4096);
    if (customCard) customCard.classList.toggle('is-custom-highlight', state.selectedProvider === 'custom');
  }

  function renderProviders() {
    const grid = $('dns-provider-grid');
    if (!grid) return;
    const cur = DNS_PROVIDERS.find((p) => p.id === state.selectedProvider) || DNS_PROVIDERS[DNS_PROVIDERS.length - 1];
    const mode = getSelectedMode().toUpperCase();
    const dnsPill = $('acc-dns-pill');
    if (dnsPill) dnsPill.textContent = `${cur.name} · ${mode}`;
    updateDnsSummary();
    grid.innerHTML = DNS_PROVIDERS.map((p) => {
      const sel = p.id === state.selectedProvider;
      return `<button type="button" class="provider-card${sel ? ' selected' : ''}" data-provider="${p.id}" role="radio" aria-checked="${sel}">
        <div class="provider-head">
          <span class="provider-ico${p.logo ? ' provider-logo' : ''}"><svg viewBox="0 0 24 24" aria-hidden="true">${p.logo || p.icon}</svg></span>
          <span class="provider-tag ${p.tagCls}">${p.tag}</span>
        </div>
        <div class="provider-name">${esc(p.name)}</div>
        <div class="provider-sub">${esc(p.desc)}</div>
      </button>`;
    }).join('');
  }

  function renderDnsBlockModes() {
    const el = $('dns-block-mode-list');
    if (!el) return;
    const cur = state.dnsBlockMode || 'null_ip';
    el.innerHTML = DNS_BLOCK_MODES.map((m) => {
      const sel = m.id === cur;
      return `<button type="button" class="bmode-row${sel ? ' selected' : ''}" data-bmode="${m.id}" role="radio" aria-checked="${sel}">
        <span class="bmode-radio" aria-hidden="true"></span>
        <span class="bmode-body">
          <span class="bmode-head">
            <span class="bmode-title">${esc(m.title)}</span>
            <span class="badge ${m.badgeCls}">${esc(m.badge)}</span>
          </span>
          <span class="bmode-desc">${esc(m.desc)}</span>
        </span>
      </button>`;
    }).join('');
  }

  function updateCacheDisplay(val) {
    const clamped = Math.min(16384, Math.max(1024, Math.round((Number(val) || 4096) / 512) * 512));
    $('cache-size').value = clamped;
    $('cache-size-val').textContent = fmt(clamped);
    if ($('dns-sum-cache')) $('dns-sum-cache').textContent = fmt(clamped);
  }

  function getProxyProtocol() {
    return document.querySelector('input[name="proxy_protocol"]:checked')?.value || 'wireguard';
  }

  function updateDetectedProfilePill() {
    const proto = getProxyProtocol();
    const meta = detectProfileMeta(proto, $('wg-config').value, $('proxy-host').value, $('prof-name').value);
    const pill = $('prof-detected-pill');
    if (pill) pill.textContent = `${meta.flag} ${meta.provider}`;
  }

  function syncProxyPanels() {
    const proto = getProxyProtocol();
    $('panel-wg').classList.toggle('hidden', proto !== 'wireguard');
    $('panel-proxy-net').classList.toggle('hidden', proto === 'wireguard');
    $('proxy-port').placeholder = proto === 'http' ? '8080' : '1080';
    updateDetectedProfilePill();
  }

  function renderWgPreview() {
    const text = $('wg-config').value || '';
    const ep = (text.match(/^\s*Endpoint\s*=\s*(.+)$/im) || [])[1]?.trim();
    const addr = (text.match(/^\s*Address\s*=\s*(.+)$/im) || [])[1]?.trim();
    const box = $('wg-preview');
    updateDetectedProfilePill();
    if (!ep && !addr) {
      box.classList.add('hidden');
      box.innerHTML = '';
      return;
    }
    box.classList.remove('hidden');
    box.innerHTML =
      (ep ? `<span class="ip-chip">${esc(t('Endpoint: {v}', { v: ep }))}</span>` : '') +
      (addr ? `<span class="ip-chip">${esc(t('Addr: {v}', { v: addr }))}</span>` : '');
  }

  function renderProxyProfiles() {
    const el = $('proxy-profiles-list');
    if (!el) return;
    // The NordVPN connection lives in its own card, not in the profile list. Without a
    // NordVPN sign-in (e.g. after restoring a backup) it is listed, so it can be seen and removed.
    const profiles = (state.proxyProfiles || []).filter((p) => p.id !== 'nordvpn' || state.nordSignedIn === false);
    const vpnOn = $('proxy-toggle').checked;
    // Nothing to connect to without a profile; a running VPN can still be turned off.
    $('proxy-toggle').disabled = !(state.proxyProfiles || []).length && !vpnOn;
    if (typeof updateNordCard === 'function') updateNordCard();
    if (!profiles.length) {
      el.innerHTML = state.nordSignedIn ? '' : `<p class="empty">${esc(t('No VPN profiles yet. Add one to get started.'))}</p>`;
      return;
    }
    el.innerHTML = profiles
      .map((p) => {
        const meta = detectProfileMeta(p.protocol || 'wireguard', p.wg_config || '', p.host || '', p.name || '');
        const flag = p.flag || meta.flag || '🌐';
        const provider = p.provider || meta.provider;
        const isActive = p.id === state.activeProxyId;
        const isConnected = isActive && vpnOn;
        const sub = meta.endpoint ? esc(meta.endpoint) : esc((p.protocol || 'wireguard').toUpperCase());
        return `<div class="profile-card${isConnected ? ' active-prof' : ''}">
          <div class="prof-left" data-prof-connect="${esc(p.id)}">
            <span class="prof-flag" aria-hidden="true">${esc(flag)}</span>
            <div class="prof-meta">
              <div class="prof-title">
                <span class="prof-name">${esc(p.name || meta.suggestedName)}</span>
                <span class="badge cat-dns">${esc(provider)}</span>
              </div>
              <div class="prof-sub">${sub}</div>
            </div>
          </div>
          <div class="prof-actions">
            <button type="button" class="btn btn-xs ${isConnected ? 'btn-allow' : 'btn-primary'}" data-prof-connect="${esc(p.id)}">${
              isConnected ? t('Active') : t('Connect')
            }</button>
            <button type="button" class="btn btn-danger btn-icon" data-prof-del="${esc(p.id)}" aria-label="${esc(t('Delete profile'))}">${TRASH_SVG}</button>
          </div>
        </div>`;
      })
      .join('');
  }

  function updateProxyStatusUI(p) {
    if (!p) return;
    const enabled = !!p.enabled;
    const active = !!p.active;
    $('proxy-toggle').checked = enabled;

    const pill = $('proxy-status-pill');
    const accVpn = $('acc-vpn-pill');
    const protoLabel = (p.protocol || 'wireguard').toUpperCase();
    state.proxyEgressIp = enabled && active ? (p.egress_ip || '') : '';
    state.proxyNoResponse = enabled && active && !!p.no_response;
    state.nordRepicks = p.nord_repicks || 0;
    state.nordGaveUp = !!p.nord_gave_up;
    if (typeof updateNordCard === 'function') updateNordCard();
    if (!enabled && p.gave_up) {
      pill.textContent = t('Turned off: server not answering');
      pill.className = 'pill pill-warn';
      if (accVpn) { accVpn.textContent = t('VPN Off'); accVpn.className = 'badge badge-glow'; }
    } else if (enabled && p.trusted_paused) {
      pill.textContent = t('Paused on trusted Wi-Fi');
      pill.className = 'pill pill-warn';
      if (accVpn) { accVpn.textContent = `${protoLabel} · ${t('Paused')}`; accVpn.className = 'badge'; }
    } else if (state.proxyNoResponse) {
      pill.textContent = t('Server not responding');
      pill.className = 'pill pill-warn';
      if (accVpn) { accVpn.textContent = `${protoLabel} · ${t('Not responding')}`; accVpn.className = 'badge badge-glow'; }
    } else if (enabled && active) {
      pill.textContent = p.egress_ip ? `${t('Connected')} · ${p.egress_ip}` : t('Connected');
      pill.className = 'pill pill-on';
      if (accVpn) { accVpn.textContent = `${protoLabel} · ${t('Connected')}`; accVpn.className = 'badge badge-allowed'; }
    } else if (enabled) {
      pill.textContent = t('Enabled');
      pill.className = 'pill pill-on';
      if (accVpn) { accVpn.textContent = `${protoLabel} · ${t('On')}`; accVpn.className = 'badge badge-glow'; }
    } else {
      pill.textContent = t('Off');
      pill.className = 'pill pill-off';
      if (accVpn) { accVpn.textContent = t('VPN Off'); accVpn.className = 'badge'; }
    }

    if (p.wg_supported !== undefined) {
      const wgBadge = $('wg-kernel-badge');
      if (wgBadge) {
        wgBadge.textContent = p.wg_supported ? t('WG Ready') : t('No Kernel WG');
        wgBadge.className = `badge ${p.wg_supported ? 'badge-allowed' : 'ms-med'}`;
        wgBadge.classList.remove('hidden');
      }
    }
    renderProxyProfiles();
  }

  // Issue #17: "Install Root CA in System" (config `system_ca_trust`). Off = DNS-only: the
  // HTTPS MITM switches show the effective state (off) and cannot be turned on.
  function renderCaTrust(trustSetting, forcedOff, mitmPref) {
    const trustOn = trustSetting && !forcedOff;
    const sw = $('settings-ca-trust-toggle');
    if (sw) {
      sw.checked = trustOn;
      sw.disabled = forcedOff;
    }
    ['settings-https-toggle'].forEach((id) => {
      const el = $(id);
      if (!el) return;
      el.checked = trustOn && mitmPref;
      el.disabled = !trustOn;
    });
    ['settings-ca-trust-hint'].forEach((id) => {
      const el = $(id);
      if (el) el.classList.toggle('hidden', trustOn);
    });
    const flagHint = $('settings-ca-flag-hint');
    if (flagHint) flagHint.classList.toggle('hidden', !forcedOff);
    updateHttpsSummaryPill();
  }

  function updateHttpsSummaryPill() {
    const pill = $('acc-https-pill');
    if (!pill) return;
    const on = $('settings-https-toggle').checked;
    const n = state.selectedUids.size;
    if (!on) {
      pill.textContent = t('Off');
      pill.className = 'badge';
    } else {
      pill.textContent = t('{n} apps', { n });
      pill.className = 'badge badge-glow';
    }
  }

  function applyThemeState() {
    document.body.classList.remove('state-on', 'state-off', 'state-offline', 'state-starting');
    if (!state.online) document.body.classList.add(state.starting ? 'state-starting' : 'state-offline');
    else document.body.classList.add(state.enabled ? 'state-on' : 'state-off');
    const pwr = $('master-power');
    if (pwr) {
      pwr.dataset.stateLabel = !state.online
        ? (state.starting ? t('Starting…') : t('Daemon Offline'))
        : state.enabled
          ? t('Protected')
          : t('Paused');
    }
  }

  function debounce(fn, ms = 120) {
    let timer = null;
    return function (...args) {
      clearTimeout(timer);
      timer = setTimeout(() => fn.apply(this, args), ms);
    };
  }

  async function copyText(txt) {
    if (!txt) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(txt);
        return true;
      }
    } catch {}
    try {
      const ta = document.createElement('textarea');
      ta.value = txt;
      ta.setAttribute('readonly', '');
      ta.style.cssText = 'position:fixed;opacity:0;pointer-events:none';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }

  // Latest-wins background saver (v1.0.129). set(v) shows nothing itself; it schedules a save
  // of v after `delay` ms of quiet. Only one save runs at a time and nothing is aborted: when
  // a save returns and a newer value was chosen meanwhile, that one is sent next; values
  // chosen in between are never sent. A failure is reported (onError) only when no newer
  // choice is waiting, and the saver then goes back to the last confirmed value.
  function createLatestSaver(send, opts = {}) {
    const delay = opts.delay == null ? 200 : opts.delay;
    let confirmed = opts.initial;
    let wanted = opts.initial;
    let busy = false;
    let timer = null;
    const notify = () => { try { (opts.onState || (() => {}))(); } catch {} };
    async function pump() {
      timer = null;
      if (busy) return;
      busy = true;
      notify();
      try {
        while (wanted !== confirmed) {
          const value = wanted;
          let res;
          try {
            res = await send(value);
          } catch (err) {
            if (wanted !== value) continue; // a newer choice is waiting: send that one
            wanted = confirmed;
            busy = false;
            notify();
            if (opts.onError) opts.onError(err, confirmed);
            return;
          }
          confirmed = value;
          if (wanted === value && opts.onSaved) {
            busy = false;
            try { opts.onSaved(value, res); } catch {}
            busy = true;
          }
        }
      } finally {
        busy = false;
        notify();
      }
    }
    return {
      set(value) {
        wanted = value;
        if (timer) clearTimeout(timer);
        timer = setTimeout(pump, delay);
        notify();
      },
      // The daemon reported its value (config load): adopt it when nothing is pending.
      confirm(value) {
        if (!busy && !timer) { confirmed = value; wanted = value; }
      },
      get pending() { return busy || !!timer || wanted !== confirmed; },
      get wanted() { return wanted; },
      get confirmed() { return confirmed; },
    };
  }

  async function api(path, opts = {}) {
    if (!window.__WEBUI_TOKEN) await ensureToken();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), opts.timeout || 7000);
    try {
      const init = {
        method: opts.method || 'GET',
        signal: ctrl.signal,
        headers: {},
      };
      init.headers['X-WebUI-Token'] = window.__WEBUI_TOKEN || '';
      if (opts.body !== undefined) {
        init.headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(opts.body);
      }
      const res = await fetch(API_BASE + path, init);
      let parsed = true;
      const data = await res.json().catch(() => { parsed = false; return {}; });
      if (res.status === 403 && data.error === 'unauthorized') {
        // Stale token (e.g. regenerated after reinstall): drop it and try once more.
        if (!opts._retried) {
          window.__WEBUI_TOKEN = '';
          try { sessionStorage.removeItem('ihateads_token'); } catch {}
          await ensureToken();
          if (window.__WEBUI_TOKEN) {
            clearTimeout(timer);
            return api(path, { ...opts, _retried: true });
          }
        }
        setOnline(false, t('WebUI is locked. Open IHateAds from your root manager: the KernelSU / APatch WebUI button, or on Magisk the IHateAds Action button (it opens this page with its access token).'));
        throw new Error('unauthorized');
      }
      if (!res.ok) {
        // opts.allowError: the caller reads {code, error} itself (v1.0.127 certificates).
        if (opts.allowError && res.status !== 403) {
          setOnline(true);
          return { ...data, ok: false, _status: res.status };
        }
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      // A 2xx that is not JSON (a proxy or captive page, a cut-off body) is not an answer from
      // ihateadsd: never report it as success or show the daemon as online because of it.
      if (!parsed && res.status !== 204) throw new Error('Bad response');
      setOnline(true);
      // Issue #33: a WireGuard routing change still applying in the background.
      if (data && data.wg_pending) waitForWireGuard();
      return data;
    } catch (err) {
      if (err instanceof TypeError && rootBridge() && !opts._woke) {
        // A refused connection: the port may be closed while unused (wake it and send the
        // request again) or this host may not be allowed yet (ask for a grant once a minute).
        requestApiGrant();
        if (await wakeApi()) {
          clearTimeout(timer);
          return api(path, { ...opts, _woke: true });
        }
      }
      // opts.keepOnline: a slow request (a WireGuard switch can take several seconds) that
      // timed out says nothing about the daemon; the caller checks the real state itself.
      if ((err.name === 'AbortError' || err instanceof TypeError) && !(opts.keepOnline && err.name === 'AbortError')) {
        setOnline(false, err.name === 'AbortError' ? t('Request timed out.') : t('Cannot reach ihateadsd API.'));
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  // Startup grace: right after an install or update the WebUI can open while the daemon is
  // still starting. For the first 30 s, until the daemon has answered once, an unreachable
  // daemon shows a calm "Starting…" state (no red banner) and is polled every second.
  var PAGE_T0 = Date.now();
  var STARTUP_GRACE_MS = 30000;
  var everOnline = false;

  // After an in-app update the daemon restarts (and the manager may reopen the WebUI): for
  // 2 minutes after the install an unreachable daemon is "Starting…", never "Offline".
  var UPDATE_KEY = 'iha_update_at';
  function updateRestartWindow() {
    try { return Date.now() - Number(localStorage.getItem(UPDATE_KEY) || 0) < 120000; } catch (_) { return false; }
  }
  function markUpdateRestart() {
    try { localStorage.setItem(UPDATE_KEY, String(Date.now())); } catch (_) { /* private mode */ }
  }

  function setOnline(ok, msg) {
    if (ok) everOnline = true;
    const unreachable = !msg || msg === t('Cannot reach ihateadsd API.') || msg === t('Request timed out.');
    state.starting = !ok && unreachable
      && ((!everOnline && Date.now() - PAGE_T0 < STARTUP_GRACE_MS) || updateRestartWindow());
    const wasDown = !state.online;
    state.online = ok;
    $('offline-banner').classList.toggle('hidden', ok || state.starting);
    // Back online: the pill and hero leave "Offline"/"Starting…" right away.
    if (ok && wasDown && state.statusKnown) setProtectionUI(state.enabled);
    if (state.starting) {
      const st = t('Starting…');
      $('status-pill').textContent = st;
      $('status-pill').className = 'pill pill-warn';
      $('hero-status-badge').textContent = st;
      $('hero-status-badge').className = 'pill pill-warn pill-pulse';
      if ($('status-title')) $('status-title').textContent = st;
      if ($('status-sub')) $('status-sub').textContent = t('IHateAds is starting. This takes a few seconds.');
    } else if (!ok) {
      $('offline-msg').textContent = msg || t('Cannot reach ihateadsd API. Make sure the service is running.');
      $('status-pill').textContent = t('Offline');
      $('status-pill').className = 'pill pill-offline';
      $('hero-status-badge').textContent = t('Offline');
      $('hero-status-badge').className = 'pill pill-offline';
      if ($('status-title')) $('status-title').textContent = t('Offline');
      if ($('status-sub')) $('status-sub').textContent = t('Daemon unreachable — tap Retry below');
    }
    applyThemeState();
  }

  function setProtectionUI(enabled) {
    const power = $('master-power');
    if (power.dataset.ready && state.enabled !== !!enabled && !document.hidden && smoothOrAuto() === 'smooth') {
      power.animate?.([{ scale: '1' }, { scale: '1.07', offset: .36 }, { scale: '1' }],
        { duration: 330, easing: 'ease-out' });
    }
    power.dataset.ready = '1';
    state.enabled = !!enabled;
    $('master-power').setAttribute('aria-pressed', String(state.enabled));
    const txt = state.enabled ? t('Protected') : t('Paused');
    const cls = state.enabled ? 'pill-on' : 'pill-off';
    $('status-pill').textContent = txt;
    $('status-pill').className = `pill ${cls}`;
    $('hero-status-badge').textContent = txt;
    $('hero-status-badge').className = `pill ${cls}${state.enabled ? ' pill-pulse' : ''}`;
    if ($('status-title')) $('status-title').textContent = txt;
    if ($('status-sub')) {
      $('status-sub').textContent = state.enabled
        ? t('Your device is protected from ads')
        : t('Ad & tracker blocking is paused');
    }
    applyThemeState();
  }

  function renderListCount(status) {
    const lists = state.config?.filter_lists || [];
    const update = status?.lists_update;
    const label = $('orbit-rules-count');
    if (update?.running || update?.initial) {
      label.textContent = $('rules-badge').textContent;
    } else {
      label.textContent = lists.length
        ? t('Lists {done}/{total}', { done: lists.filter(l => l.enabled).length, total: lists.length })
        : t('Filter Lists');
    }
  }

  // Lists download (first start or any running update): show it live everywhere a rule
  // count would otherwise look final (top badge, hero, orbit chip, Filters row, buttons).
  function renderListsUpdate(s, totalRules) {
    if (totalRules === undefined) totalRules = (s.rules ? s.rules.total_rules : 0) + (s.web_filter ? Number(s.web_filter.rules || 0) : 0);
    const lu = s.lists_update || {};
    const luRunning = !!lu.running;
    const luInitial = !!lu.initial;
    const luTotal = Number(lu.total) || 0;
    const luDone = Math.min(Number(lu.done) || 0, luTotal);
    if (luRunning && !state.listsRunning && !state.listUpdating && !$("category-sheet")?.classList.contains("hidden")) loadListSchedule();
    const luText = luRunning
      ? (luTotal ? t('Lists {done}/{total}', { done: luDone, total: luTotal }) : t('Downloading filter lists…'))
      : t('Lists not downloaded');
    const showLists = luRunning || luInitial;
    $('rules-badge').textContent = showLists ? luText : t('{n} rules', { n: totalRules });
    if (luInitial && s.enabled) {
      // Only the built-in rules are active yet: do not claim full protection.
      const setting = t('Setting up');
      $('status-pill').textContent = setting;
      $('status-pill').className = 'pill pill-warn';
      $('hero-status-badge').textContent = setting;
      $('hero-status-badge').className = 'pill pill-warn pill-pulse';
      if ($('status-title')) $('status-title').textContent = setting;
      if ($('status-sub')) {
        $('status-sub').textContent = luRunning
          ? t('Downloading filter lists…')
          : t('Filter lists not downloaded yet. Tap Update lists.');
      }
    }
    if ($('stat-rules')) $('stat-rules').textContent = fmt(totalRules);
    renderListCount(s);
    const flPill = $('filter-lists-pill');
    if (flPill) {
      flPill.textContent = showLists ? luText : t('Active');
      flPill.className = `badge ${luInitial && !luRunning ? 'badge-warn' : 'badge-glow'}`;
    }
    // A background update (first download / schedule) is running: mirror it on the list
    // buttons so a tap does not queue a second full download behind it.
    if (!state.listUpdating) {
      const qa = $('qa-update-lists');
      if (qa) {
        qa.disabled = luRunning;
        qa.classList.toggle('busy', luRunning);
        $('qa-update-label').textContent = luRunning ? t('Updating…') : t('Update lists');
      }
      const ub = $('btn-update-lists');
      if (ub) {
        ub.disabled = luRunning;
        ub.classList.toggle('spinning', luRunning);
        $('update-lists-label').textContent = luRunning ? t('Updating…') : t('Update Lists');
      }
    }
    // When a download finishes, reload the config so per-list rule counts and dates are fresh.
    if (state.listsRunning && !luRunning && !state.listUpdating) {
      loadConfig().catch(() => {});
      loadListSchedule();
    }
    state.listsRunning = luRunning;
  }

  function updateStatusUI(s) {
    const oemBefore = state.status && state.status.oem ? state.status.oem.list_url : '';
    state.status = s;
    if ((s.oem ? s.oem.list_url : '') !== oemBefore && state.config) renderFilterLists();
    if (typeof renderTrustedWifi === 'function') renderTrustedWifi();
    const webNote = $('web-engine-note');
    if (webNote) webNote.textContent = webEngineText();
    setProtectionUI(s.enabled);

    const totalRules = (s.rules ? s.rules.total_rules : 0) + (s.web_filter ? Number(s.web_filter.rules || 0) : 0);
    renderListsUpdate(s, totalRules);

    const mode = (s.upstream_mode || 'doh').toUpperCase();
    const mitmOn = s.https_mitm_effective !== undefined ? !!s.https_mitm_effective : !!s.https_mitm_enabled;
    const mitm = mitmOn ? t('MITM On') : t('DNS Only');
    const modeLabel = mode === 'DOH' ? 'DoH' : mode === 'DOT' ? 'DoT' : mode;
    $('hero-mode-line').textContent = `${modeLabel} · ${mitm}`;
    // Orbit chips show live state instead of static labels
    if ($('orbit-dns-label')) $('orbit-dns-label').textContent = `DNS · \u2068${modeLabel}\u2069`;
    if ($('orbit-fw-label')) {
      const fw = Number(s.firewall_count || 0);
      $('orbit-fw-label').textContent = fw ? `${t('Firewall')} · ${fmt(fw)}` : t('Firewall');
    }
    if ($('orbit-vpn-label')) {
      const on = !!(s.proxy && s.proxy.enabled && s.proxy.active);
      $('orbit-vpn-label').textContent = on ? t('VPN On') : t('VPN Off');
    }

    // Issue #17: with system CA trust off the CA is not installed on purpose (DNS-only).
    const trustOn = s.ca_trust_effective !== undefined ? !!s.ca_trust_effective : true;
    const caTxt = !trustOn ? t('Off') : s.ca_installed ? t('CA Installed') : t('Not Installed');
    const caCls = `pill ${!trustOn ? 'pill-off' : s.ca_installed ? 'pill-on' : 'pill-warn'}`;
    const sca = $('settings-ca-badge');
    sca.textContent = caTxt;
    sca.className = caCls;

    renderCaTrust(s.system_ca_trust !== false, !!s.ca_disable_flag, !!s.https_mitm_enabled);
    if (s.anti_adblock_enabled !== undefined) {
      $('settings-anti-adblock-toggle').checked = !!s.anti_adblock_enabled;
    }
    if (s.privacy_shield_enabled !== undefined) {
      $('settings-privacy-shield-toggle').checked = !!s.privacy_shield_enabled;
    }
    if (s.collapse_empty_ads !== undefined) {
      $('settings-collapse-ads-toggle').checked = !!s.collapse_empty_ads;
    }
    if (s.cookie_auto_reject !== undefined && $('settings-cookie-reject-toggle')) {
      $('settings-cookie-reject-toggle').checked = !!s.cookie_auto_reject;
    }
    if (s.scam_warning_page !== undefined && $('settings-scam-page-toggle')) {
      $('settings-scam-page-toggle').checked = !!s.scam_warning_page;
    }
    if (s.tuning_status) {
      const cc = String(s.tuning_status.congestion_control || '').toLowerCase();
      const badge = $('tuning-cc-badge');
      const ccLabel = cc === 'bbr' ? 'BBR' : cc ? cc.charAt(0).toUpperCase() + cc.slice(1) : 'TCP';
      if (cc === 'bbr') {
        badge.textContent = t('BBR Active');
        badge.className = 'badge badge-allowed';
      } else if (cc) {
        badge.textContent = ccLabel;
        badge.className = 'badge badge-glow';
      }
      const advPill = $('acc-adv-pill');
      const mtu = $('tuning-wg-mtu')?.value || '1420';
      if (advPill) advPill.textContent = `${ccLabel} · MTU ${mtu}`;
    }
    if (s.proxy) updateProxyStatusUI(s.proxy);
    if (s.excluded_count !== undefined && state.excludedUids.size === 0) {
      $('excluded-tab-count').textContent = s.excluded_count;
      $('settings-excluded-pill').textContent = s.excluded_count;
    }
    updateHttpsSummaryPill();
    $('meta-version').textContent = `v${s.version || '1.0.13'}`;
    $('meta-api').textContent = API_BASE || location.origin;
    $('meta-ports').textContent = `\u2068DNS ${s.dns_port ?? '—'}${s.dns6_port ? '/' + s.dns6_port : ''}\u2069 · \u2068HTTPS ${s.http_port ?? '—'}\u2069`;
  }

  let lastTopSig = null;
  let lastActSig = null;
  const hourPicker = $('act-hour');
  // Each pair of points shares a horizontal tangent. The curves stay between
  // the measured counts, including at the edges of an empty hour.
  function activityPath(points) {
    return points.map((y, i) => {
      const x = i * 12 + 6;
      return i ? `C${x - 6} ${points[i - 1]} ${x - 6} ${y} ${x} ${y}` : `M${x} ${y}`;
    }).join(' ');
  }

  let activityPoints = [];
  let activityBuckets = [];
  function updateCurves(buckets) {
    const values = buckets.map(b => {
      const total = Math.max(0, b.total || 0);
      const blocked = Math.max(0, Math.min(total, b.blocked || 0));
      return [total - blocked, blocked];
    });
    const peak = Math.max(1, ...values.flat());
    const width = values.length * 12;
    activityPoints = values.map(pair => pair.map(value => +(94 - 86 * value / peak).toFixed(2)));
    $('act-curves').setAttribute('viewBox', '0 0 ' + width + ' 100');
    ['allowed', 'blocked'].forEach((key, i) => {
      const line = activityPath(activityPoints.map(point => point[i]));
      $('line-' + key).setAttribute('d', line);
      $('area-' + key).setAttribute('d', line + ' L' + (width - 6) + ' 94 L6 94 Z');
    });
  }

  function showHour() {
    const chart = $('act-chart');
    const col = chart.children[hourPicker.valueAsNumber];
    if (!col) return;
    chart.querySelector('.selected')?.classList.remove('selected');
    col.classList.add('selected');
    const index = hourPicker.valueAsNumber;
    const cursor = $('act-cursor');
    cursor.style.left = ((index + 0.5) / activityPoints.length * 100) + '%';
    activityPoints[index].forEach((y, i) => { cursor.children[i].style.top = y + '%'; });
    const bucket = activityBuckets[index];
    const total = bucket.total || 0;
    const blocked = Math.min(total, bucket.blocked || 0);
    $('hour-allowed').textContent = hourPicker.disabled ? '' : fmt(total - blocked);
    $('hour-blocked').textContent = hourPicker.disabled ? '' : fmt(blocked);
    const time = Number.isFinite(bucket.hour)
      ? new Date(bucket.hour * 3600000).toLocaleTimeString(LOCALE, { hour: '2-digit', minute: '2-digit' })
      : '';
    const detail = time ? time + ' · ' + col.title : col.title;
    $('act-detail').textContent = detail;
    hourPicker.setAttribute('aria-valuetext', detail);
  }
  hourPicker.addEventListener('input', showHour);

  // Both chart styles share the same 24 hourly buckets and accessible slider.
  function renderActivity(hourly) {
    const chart = $('act-chart');
    if (!chart) return;
    const buckets = hourly.length ? hourly : Array.from({ length: 24 }, () => ({ total: 0, blocked: 0 }));
    let sumT = 0;
    let sumB = 0;
    buckets.forEach((b) => { sumT += b.total || 0; sumB += b.blocked || 0; });
    $('act-total').textContent = t('{n} queries', { n: Math.round(sumT) });
    $('act-sub').textContent = sumT
      ? `${t('{n} blocked', { n: Math.round(sumB) })} · ${fmtPct((sumB / sumT) * 100)}`
      : t('No activity yet');
    chart.setAttribute('role', 'img');
    chart.setAttribute('aria-label', `${t('Last 24 hours')}: ${t('{n} queries', { n: Math.round(sumT) })}, ${t('{n} blocked', { n: Math.round(sumB) })}`);
    const sig = t('this hour') + buckets.map((b) => `${b.hour}:${b.total}:${b.blocked}`).join('|');
    if (sig === lastActSig) return;
    lastActSig = sig;
    const selectedHour = activityBuckets[hourPicker.valueAsNumber]?.hour;
    activityBuckets = buckets.slice();
    updateCurves(buckets);
    const followLatest = hourPicker.disabled || hourPicker.value === hourPicker.max;
    hourPicker.max = String(buckets.length - 1);
    if (followLatest) hourPicker.value = hourPicker.max;
    else if (Number.isFinite(selectedHour)) {
      hourPicker.value = String(Math.max(0, buckets.findIndex(b => b.hour === selectedHour)));
    }
    hourPicker.disabled = !sumT;
    chart.parentElement.classList.toggle('empty-plot', !sumT);
    $('act-detail').classList.toggle('hidden', !sumT);
    const max = Math.max(1, ...buckets.map((b) => b.total || 0));
    if ($('act-axis-mid')) $('act-axis-mid').textContent = t('{n}h ago', { n: 12 });
    // Keep columns mounted so only changed heights transition on a live refresh.
    if (chart.childElementCount !== buckets.length) {
      chart.innerHTML = buckets.map((_, i) =>
        `<div class="act-col${i === buckets.length - 1 ? ' now' : ''}"><i class="seg-a"></i><i class="seg-b"></i></div>`
      ).join('');
    }
    buckets.forEach((b, i) => {
      const col = chart.children[i];
      const tot = b.total || 0;
      const bl = Math.min(tot, b.blocked || 0);
      const when = i === buckets.length - 1 ? t('this hour') : t('{n}h ago', { n: buckets.length - 1 - i });
      col.title = `${when}: ${t('{n} queries', { n: Math.round(tot) })}, ${t('{n} blocked', { n: Math.round(bl) })}`;
      col.children[0].style.height = ((tot - bl) / max * 100).toFixed(2) + '%';
      col.children[1].style.height = (bl / max * 100).toFixed(2) + '%';
    });
    showHour();
  }

  function updateStatsUI(st) {
    state.lastStats = st;
    const blocked = (st.dns_blocked || 0) + (st.https_blocked || 0);
    const total = (st.dns_total || 0) + (st.https_total || 0);
    const rawRate = Number.isFinite(Number(st.block_rate_pct))
      ? Number(st.block_rate_pct)
      : total > 0
        ? (blocked / total) * 100
        : 0;
    const rate = total > 0 ? Math.max(0, Math.min(100, rawRate)) : 0;
    const cachePctNum = st.dns_total > 0 ? Math.max(0, Math.min(100, (st.dns_cached / st.dns_total) * 100)) : 0;

    // Hero circular ring & Block Rate card
    $('rate-fill').style.transform = 'scaleX(' + rate / 100 + ')';
    $('ring-progress').style.strokeDashoffset = (RING_CIRC * (1 - rate / 100)).toFixed(2);
    const since = st.stats_since ? new Date(st.stats_since * 1000) : null;
    const sinceText = since && Number.isFinite(since.getTime())
      ? t('Since {date}', { date: since.toLocaleDateString(LOCALE, { day: 'numeric', month: 'short', year: 'numeric' }) }) : '';
    $('hero-since').textContent = sinceText;
    if ($('hero-rate')) animateNum($('hero-rate'), rate, fmtPct);
    if ($('stat-rate')) animateNum($('stat-rate'), rate, fmtPct);
    if ($('hero-blocked-num')) animateNum($('hero-blocked-num'), blocked, fmtInt);
    if ($('hero-total-num')) animateNum($('hero-total-num'), total, (v) => t('{n} queries', { n: Math.round(v) }));
    renderActivity(st.hourly || []);

    // 2x2 stat cards
    animateNum($('stat-blocked'), blocked, fmtInt);
    $('stat-blocked-pct').textContent = [t('{pct} of queries', { pct: fmtPct(rate) }), sinceText].filter(Boolean).join(' · ');
    animateNum($('stat-total'), total, fmtInt);
    $('stat-breakdown').textContent = `\u2068${fmt(st.dns_total)} DNS\u2069 · \u2068${fmt(st.https_total)} HTTPS\u2069`;
    animateNum($('stat-cache'), cachePctNum, fmtPct);
    $('stat-cache-sub').textContent = t('{n} cached', { n: Number(st.dns_cached || 0) });
    $('stat-ram').textContent = fmtMB((st.rss_kb || 0) / 1024);
    $('stat-uptime').textContent = t('Up {time}', { time: fmtUptime(st.uptime_secs) });
    if ($('stats-since-label') && st.stats_since) {
      $('stats-since-label').textContent = t('Counting since {date}', { date: (window.I18N && window.I18N.date) ? window.I18N.date(new Date(st.stats_since * 1000)) : new Date(st.stats_since * 1000).toLocaleString(LOCALE || undefined, { dateStyle: 'medium', timeStyle: 'short' }) });
    }

    const list = $('top-blocked-list');
    const items = st.top_blocked || [];
    $('top-blocked-badge').textContent = items.length ? t('Top {n}', { n: items.length }) : t('Live');
    if (!items.length) {
      lastTopSig = '';
      list.innerHTML = `<p class="empty">${esc(t('No blocked domains yet.'))}</p>`;
      renderTopApps(st.top_apps || []);
      renderTopCountries(st.top_countries || []);
      return;
    }
    const sig = items.map((it) => `${it.domain}:${it.count}`).join('|');
    if (sig !== lastTopSig) {
      lastTopSig = sig;
      const max = Math.max(1, items[0].count || 1);
      list.innerHTML = items
        .map((item, idx) => {
          const w = Math.max(5, Math.round((item.count / max) * 100));
          const rawDomain = item.domain || '';
          const d = esc(rawDomain);
          let hue = 0;
          for (let i = 0; i < rawDomain.length; i++) hue = (hue * 31 + rawDomain.charCodeAt(i)) >>> 0;
          hue %= 360;
          const letter = esc((rawDomain.charAt(0) || '?').toUpperCase());
          const subs = item.subdomains
            ? `<span class="bar-subs">${esc(t('{n} subs', { n: Number(item.subdomains) }))}</span>`
            : "";
          return `<div class="bar-row bar-tap" data-domain-menu="${d}" style="animation-delay:${Math.min(idx * 45, 400)}ms">
          <div class="bar-meta">
            <div class="bar-left">
              <span class="bar-rank">#${idx + 1}</span>
              <span class="bar-fav letter" style="background:hsl(${hue},65%,38%)">${letter}</span>
              <span class="bar-domain">${d}</span>${subs}
            </div>
            <span class="bar-count">${fmt(item.count)}</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${w}%"></div></div>
        </div>`;
        })
        .join('');
    }

    renderTopApps(st.top_apps || []);
    renderTopCountries(st.top_countries || []);
  }

  let lastTopAppsSig = null;
  // Privacy report (v1.0.147): a share-ready picture drawn here from the stats. Numbers only;
  // app names only when the user switches them on. Nothing is uploaded.
  function reportFlag(code) {
    const c = String(code || '').toUpperCase();
    if (!/^[A-Z]{2}$/.test(c)) return '🌐';
    return String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65, 0x1f1e6 + c.charCodeAt(1) - 65);
  }
  function reportCountryName(c) {
    try {
      const dn = new Intl.DisplayNames([document.documentElement.lang || 'en'], { type: 'region' });
      const n = /^[A-Z]{2}$/i.test(c.code || '') ? dn.of(String(c.code).toUpperCase()) : '';
      if (n) return n;
    } catch (_) { /* old WebView */ }
    return c.name || c.code || '?';
  }
  function reportData(st, withApps) {
    const dnsB = Number(st.dns_blocked || 0), httpsB = Number(st.https_blocked || 0);
    const blocked = dnsB + httpsB;
    const total = Number(st.dns_total || 0) + Number(st.https_total || 0);
    const rate = total > 0 ? Math.max(0, Math.min(100, (blocked / total) * 100)) : 0;
    const apps = withApps
      ? (st.top_apps || []).filter((a) => Number(a.blocked) > 0).sort((a, b) => b.blocked - a.blocked).slice(0, 3)
        .map((a) => ({ name: a.label || appInfo(a.uid).label, n: Number(a.blocked) }))
      : [];
    const cTotal = (st.top_countries || []).reduce((s, c) => s + Number(c.count || 0), 0);
    const countries = (st.top_countries || []).slice(0, 4).map((c) => ({
      flag: reportFlag(c.code), name: reportCountryName(c),
      pct: cTotal ? Math.round((Number(c.count) / cTotal) * 100) : 0,
    }));
    const since = Number(st.stats_since || 0) * 1000;
    return { blocked, dnsB, httpsB, total, rate, apps, countries, since };
  }
  // Report colours. Dark is the original look; Light follows Swiss OLED when it resolves to light
  // (deeper accent shades from ACCENT_LIGHT so text and bars stay readable on white).
  const REPORT_DARK = {
    bg0: '#070b16', bg1: '#151033', glowA: 'rgba(99,102,241,0.35)', glowB: 'rgba(16,185,129,0.18)', glowEnd: 'rgba(0,0,0,0)',
    brand: '#a5b4fc', title: '#ffffff', muted: '#94a3b8', card: 'rgba(255,255,255,0.06)', cardLine: 'rgba(255,255,255,0.10)',
    track: 'rgba(255,255,255,0.10)', ring0: '#34d399', ring1: '#818cf8', rate: '#ffffff', big: '#34d399', sub: '#e2e8f0',
    dns: '#818cf8', https: '#f472b6', bar0: 'rgba(52,211,153,0.35)', bar1: 'rgba(129,140,248,0.35)', row: '#f8fafc',
    rowVal: '#34d399', foot: '#64748b',
  };
  const REPORT_LIGHT = {
    bg0: '#fbfbf8', bg1: '#eeedf6', glowA: 'rgba(79,70,229,0.12)', glowB: 'rgba(4,120,87,0.08)', glowEnd: 'rgba(255,255,255,0)',
    brand: ACCENT_LIGHT.indigo[0], title: '#111113', muted: '#52525b', card: '#ffffff', cardLine: 'rgba(0,0,0,0.09)',
    track: 'rgba(0,0,0,0.08)', ring0: ACCENT_LIGHT.emerald[0], ring1: ACCENT_LIGHT.indigo[0], rate: '#111113',
    big: ACCENT_LIGHT.emerald[0], sub: '#27272a', dns: ACCENT_LIGHT.indigo[0], https: ACCENT_LIGHT.rose[0],
    bar0: 'rgba(4,120,87,0.18)', bar1: 'rgba(79,70,229,0.18)', row: '#18181b', rowVal: ACCENT_LIGHT.emerald[0], foot: '#5f5f68',
  };
  const reportPalette = () => (swissLight() ? REPORT_LIGHT : REPORT_DARK);
  function drawReport(canvas, d, pal) {
    const P = pal || reportPalette();
    const W = 1080;
    const rowsH = (d.apps.length ? 110 + d.apps.length * 92 : 0) + (d.countries.length ? 110 + d.countries.length * 92 : 0);
    const H = Math.max(1350, 900 + rowsH + 170);
    canvas.width = W; canvas.height = H;
    const c = canvas.getContext('2d');
    if (!c) return false;
    const rtl = document.documentElement.dir === 'rtl';
    const L = 70, R = W - 70;
    const S = rtl ? R : L, E = rtl ? L : R;
    const ff = 'system-ui, -apple-system, "Segoe UI", Roboto, "Noto Sans", "Noto Color Emoji", sans-serif';
    const font = (w, px) => `${w} ${px}px ${ff}`;
    const align = (a) => { c.textAlign = a === 'start' ? (rtl ? 'right' : 'left') : (rtl ? 'left' : 'right'); };
    const rr = (x, y, w, h, r) => { c.beginPath(); c.moveTo(x + r, y); c.lineTo(x + w - r, y); c.quadraticCurveTo(x + w, y, x + w, y + r);
      c.lineTo(x + w, y + h - r); c.quadraticCurveTo(x + w, y + h, x + w - r, y + h); c.lineTo(x + r, y + h);
      c.quadraticCurveTo(x, y + h, x, y + h - r); c.lineTo(x, y + r); c.quadraticCurveTo(x, y, x + r, y); c.closePath(); };
    c.direction = rtl ? 'rtl' : 'ltr';
    // Draw text no wider than maxW: shrink the font first (to 70 %), then let the canvas squeeze the rest.
    const fitText = (txt, x, y, maxW, w, px) => {
      let size = px;
      c.font = font(w, size);
      while (typeof c.measureText === 'function' && size > px * 0.7 && c.measureText(txt).width > maxW) { size -= 1; c.font = font(w, size); }
      c.fillText(txt, x, y, maxW);
    };
    // Background with soft glows.
    const g = c.createLinearGradient(0, 0, W, H);
    g.addColorStop(0, P.bg0); g.addColorStop(1, P.bg1);
    c.fillStyle = g; c.fillRect(0, 0, W, H);
    const glow = (x, y, r, col) => { const rg = c.createRadialGradient(x, y, 0, x, y, r); rg.addColorStop(0, col); rg.addColorStop(1, P.glowEnd); c.fillStyle = rg; c.fillRect(0, 0, W, H); };
    glow(W * 0.85, 180, 520, P.glowA);
    glow(W * 0.1, H * 0.55, 560, P.glowB);
    // Header.
    align('start');
    c.fillStyle = P.brand; c.font = font(800, 38); c.fillText('🛡️ IHateAds', S, 118);
    c.fillStyle = P.title; fitText(t('Privacy report'), S, 204, R - L, 800, 66);
    const sinceTxt = d.since ? t('Since {date}', { date: new Date(d.since).toLocaleDateString(document.documentElement.lang || undefined, { day: 'numeric', month: 'long', year: 'numeric' }) }) : '';
    c.fillStyle = P.muted; fitText(sinceTxt, S, 258, R - L, 500, 34);
    // Hero card with a ring.
    const cardY = 310, cardH = 400;
    c.fillStyle = P.card; rr(L, cardY, R - L, cardH, 44); c.fill();
    c.strokeStyle = P.cardLine; c.lineWidth = 2; c.stroke();
    const cx = rtl ? L + 180 : R - 180, cy = cardY + cardH / 2, rad = 125;
    c.lineCap = 'round'; c.lineWidth = 30;
    c.strokeStyle = P.track; c.beginPath(); c.arc(cx, cy, rad, 0, Math.PI * 2); c.stroke();
    const ring = c.createLinearGradient(cx - rad, cy - rad, cx + rad, cy + rad);
    ring.addColorStop(0, P.ring0); ring.addColorStop(1, P.ring1);
    c.strokeStyle = ring; c.beginPath(); c.arc(cx, cy, rad, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * Math.max(0.02, d.rate / 100)); c.stroke();
    c.textAlign = 'center'; c.fillStyle = P.rate; c.font = font(800, 58); c.fillText(fmtPct(d.rate), cx, cy + 12, rad * 2 - 40);
    c.fillStyle = P.muted; fitText(t('blocked'), cx, cy + 52, rad * 2 - 50, 500, 26);
    const hx = rtl ? R - 50 : L + 50;
    const heroW = R - L - 50 - (rad * 2 + 30 + 55 + 30); // room left of (or right of, in RTL) the ring
    align('start');
    c.fillStyle = P.big; fitText(fmt(d.blocked), hx, cardY + 190, heroW, 900, d.blocked >= 1e7 ? 96 : 120);
    c.fillStyle = P.sub; fitText(t('ads & trackers blocked'), hx, cardY + 250, heroW, 600, 38);
    c.fillStyle = P.muted;
    fitText(t('{rate}% of all requests', { rate: Math.round(d.rate * 10) / 10 }), hx, cardY + 300, heroW, 500, 30);
    // Two stat tiles.
    const tileY = cardY + cardH + 30, tileW = (R - L - 30) / 2, tileH = 170;
    [[t('DNS blocked'), d.dnsB, P.dns], [t('HTTPS blocked'), d.httpsB, P.https]].forEach(([lab, val, col], i) => {
      const x = rtl ? R - tileW - i * (tileW + 30) : L + i * (tileW + 30);
      c.fillStyle = P.card; rr(x, tileY, tileW, tileH, 36); c.fill();
      if (P === REPORT_LIGHT) { c.strokeStyle = P.cardLine; c.lineWidth = 2; c.stroke(); }
      const tx = rtl ? x + tileW - 40 : x + 40;
      align('start');
      c.fillStyle = col; fitText(fmt(val), tx, tileY + 90, tileW - 80, 800, 60);
      c.fillStyle = P.muted; fitText(lab, tx, tileY + 135, tileW - 80, 500, 28);
    });
    // Bar sections.
    let y = tileY + tileH + 90;
    const section = (title, rows) => {
      if (!rows.length) return;
      align('start'); c.fillStyle = P.brand; fitText(title, S, y, R - L, 700, 34); y += 40;
      const max = Math.max(1, ...rows.map((r) => r.v));
      rows.forEach((r) => {
        c.fillStyle = P.card; rr(L, y, R - L, 76, 26); c.fill();
        if (P === REPORT_LIGHT) { c.strokeStyle = P.cardLine; c.lineWidth = 2; c.stroke(); }
        const w = Math.max(60, ((R - L) * r.v) / max);
        const bg = c.createLinearGradient(L, 0, R, 0);
        bg.addColorStop(0, P.bar0); bg.addColorStop(1, P.bar1);
        c.fillStyle = bg; rr(rtl ? R - w : L, y, w, 76, 26); c.fill();
        align('start'); c.fillStyle = P.row; c.font = font(600, 34);
        const name = r.label.length > 24 ? r.label.slice(0, 23) + '…' : r.label;
        c.fillText(name, rtl ? R - 28 : L + 28, y + 50, (R - L) * 0.7);
        align('end'); c.fillStyle = P.rowVal; c.font = font(700, 34); c.fillText(r.text, rtl ? L + 28 : R - 28, y + 50);
        y += 92;
      });
      y += 50;
    };
    section(t('Most protected apps'), d.apps.map((a) => ({ label: a.name, v: a.n, text: fmt(a.n) })));
    section(t('Blocked servers by country'), d.countries.map((k) => ({ label: `${k.flag}  ${k.name}`, v: k.pct, text: window.I18N ? window.I18N.pct(k.pct, 0) : `${k.pct}%` })));
    align('start'); c.fillStyle = P.foot; c.font = font(500, 28);
    fitText(t('Blocked on my phone with IHateAds'), S, H - 96, R - L, 500, 28);
    c.font = font(500, 28);
    c.fillText('github.com/ash-iir/ihateads', S, H - 56);
    return true;
  }
  function renderReport() {
    const st = state.lastStats || {};
    const canvas = document.createElement('canvas');
    const ok = drawReport(canvas, reportData(st, $('report-apps').checked));
    let url = '';
    try { url = ok ? canvas.toDataURL('image/png') : ''; } catch (_) { url = ''; }
    state.reportPng = url;
    $('report-img').src = url;
    $('report-img').classList.toggle('hidden', !url);
    $('report-save').disabled = !url;
  }
  function closeReport(fromPop = false) {
    if ($('report-overlay').classList.contains('hidden')) return;
    $('report-overlay').classList.add('hidden');
    if (!fromPop) overlayPop('report');
  }
  $('btn-privacy-report')?.addEventListener('click', () => {
    $('report-overlay').classList.remove('hidden');
    overlayPush('report');
    renderReport();
    $('report-close').focus();
  });
  $('report-apps')?.addEventListener('change', renderReport);
  $('report-close')?.addEventListener('click', () => closeReport());
  $('report-overlay')?.addEventListener('click', (e) => { if (e.target === $('report-overlay')) closeReport(); });
  $('report-save')?.addEventListener('click', async () => {
    const png = String(state.reportPng || '').replace(/^data:image\/png;base64,/, '');
    if (!png) return;
    $('report-save').disabled = true;
    try {
      const res = await api('/api/report/save', { method: 'POST', body: { png }, timeout: 20000 });
      if (!res.ok) throw new Error(res.error || 'error');
      toast(t('Saved to {path}', { path: res.path }));
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    } finally {
      $('report-save').disabled = false;
    }
  });

  function renderTopApps(apps) {
    const card = $('top-apps-card');
    const list = $('top-apps-list');
    if (!card || !list) return;
    if (!apps.length) {
      lastTopAppsSig = '';
      card.classList.add('hidden');
      return;
    }
    card.classList.remove('hidden');
    $('top-apps-badge').textContent = t('{n} apps', { n: apps.length });
    const sig = apps.map((a) => `${Number(a.uid)}:${a.blocked}:${a.total}`).join('|');
    if (sig === lastTopAppsSig) return;
    lastTopAppsSig = sig;
    const max = Math.max(1, ...apps.map((a) => Number(a.total || a.blocked || 1)));
    list.innerHTML = apps
      .slice(0, 10)
      .map((a) => {
        const label = a.label || a.package || `UID ${Number(a.uid)}`;
        const pkg = a.package || String(a.uid);
        const val = Number(a.blocked || 0);
        const tot = Number(a.total || val);
        const w = Math.max(5, Math.round((tot / max) * 100));
        const hue = appAvatarHue(pkg);
        const initial = (label.trim()[0] || '?').toUpperCase();
        const iconUrl = a.package
          ? appIconUrl(a.package)
          : '';
        const icoHtml = iconUrl
          ? `<img class="top-app-ico" loading="lazy" src="${iconUrl}" alt="" data-ico-fallback><span class="top-app-ico letter hidden" style="background:hsl(${hue},58%,32%)">${esc(initial)}</span>`
          : `<span class="top-app-ico letter" style="background:hsl(${hue},58%,32%)">${esc(initial)}</span>`;
        const blkChip = val > 0 ? `<span class="bar-blocked-chip">${esc(t('{n} blocked', { n: val }))}</span>` : '';
        if (a.package || a.label) state.logApps[String(a.uid)] = { package: a.package, label: a.label };
        return `<div class="bar-row bar-tap" data-app-page="${Number(a.uid)}" data-app-label="${esc(label)}">
          <div class="bar-meta">
            <div class="bar-left">${icoHtml}<span class="bar-domain">${esc(label)}</span>${blkChip}</div>
            <span class="bar-count">${esc(t('{n} req', { n: tot }))}</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${w}%"></div></div>
        </div>`;
      })
      .join('');
  }

  let lastTopCountriesSig = '';
  function renderTopCountries(countries) {
    const list = $('top-countries-list');
    const badge = $('top-countries-badge');
    if (!list) return;
    if (!countries || !countries.length) {
      lastTopCountriesSig = '';
      if (badge) badge.textContent = t('Live');
      list.innerHTML = `<p class="empty">${esc(t('No destination country data yet.'))}</p>`;
      return;
    }
    if (badge) badge.textContent = t('{n} regions', { n: countries.length });
    const sig = countries.map((c) => `${c.code}:${c.count}`).join('|');
    if (sig === lastTopCountriesSig) return;
    lastTopCountriesSig = sig;
    const total = Math.max(1, countries.reduce((acc, c) => acc + Number(c.count || 0), 0));
    list.innerHTML = countries
      .slice(0, 8)
      .map((c) => {
        const cnt = Number(c.count || 0);
        const pct = Math.round((cnt / total) * 100);
        return `<div class="bar-row">
          <div class="bar-meta">
            <div class="bar-left">
              <span class="bar-flag">${esc(c.flag || '🌐')}</span>
              <span class="bar-domain bar-label">${esc((c.code && regionName(String(c.code).toUpperCase(), '')) || c.name || c.code || t('Unknown'))}</span>
            </div>
            <span class="bar-count"><bdi>${fmt(cnt)}</bdi><bdi class="bar-pct">${window.I18N ? window.I18N.pct(pct, 0) : `${pct}%`}</bdi></span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${Math.max(5, pct)}%"></div></div>
        </div>`;
      })
      .join('');
  }

  function updateShieldsPill() {
    const pickerOn = !!$('settings-element-picker-toggle')?.checked;
    const pickerPill = $('picker-active-pill');
    if (pickerPill) pickerPill.classList.toggle('hidden', !pickerOn);

    const pill = $('shields-count-pill');
    if (!pill) return;
    const on =
      ($('settings-anti-adblock-toggle')?.checked ? 1 : 0) +
      ($('settings-collapse-ads-toggle')?.checked ? 1 : 0) +
      ($('settings-cookie-reject-toggle')?.checked ? 1 : 0) +
      ($('settings-scam-page-toggle')?.checked ? 1 : 0) +
      ($('settings-tracking-toggle')?.checked ? 1 : 0) +
      (pickerOn ? 1 : 0);
    pill.textContent = t('{on}/{total} active', { on, total: 6 });
    pill.className = on ? 'badge badge-glow' : 'badge';
  }

  function syncFilterSectionVisibility() {
    const cat = state.filterCat;
    const isAll = cat === 'all';
    const isListCat = ['all', 'web', 'dns', 'cosmetic', 'annoyances', 'privacy', 'custom'].includes(cat);

    const listsEl = $('filter-lists');
    const shieldsEl = $('shields-acc');
    const scriptsEl = $('userscripts-card');
    const urlEl = $('custom-url-acc');
    const rulesEl = $('custom-rules-acc');

    if (listsEl) listsEl.classList.toggle('hidden', !isListCat);
    if (shieldsEl) {
      const show = isAll || cat === 'shields';
      shieldsEl.classList.toggle('hidden', !show);
      shieldsEl.open = cat === 'shields';
    }
    if (scriptsEl) {
      const show = isAll || cat === 'scripts';
      scriptsEl.classList.toggle('hidden', !show);
      scriptsEl.open = cat === 'scripts';
    }
    if (urlEl) {
      const show = isAll || cat === 'custom';
      urlEl.classList.toggle('hidden', !show);
      urlEl.open = cat === 'custom';
    }
    if (rulesEl) {
      const show = isAll || cat === 'custom';
      rulesEl.classList.toggle('hidden', !show);
      rulesEl.open = false;
    }
  }

  // Issue #26 / v1.0.126: lists that failed in the last update (from /api/lists/schedule).
  function listFailure(name) {
    const r = state.listSched && state.listSched.last_result;
    return (r && (r.failed_lists || []).find((f) => f.name === name)) || null;
  }

  // v1.0.131: one line on the HTTPS filter engine (web lists + scriptlet library).
  function webEngineText() {
    const w = state.status && state.status.web_filter;
    if (!w) return '';
    const parts = [
      w.loaded ? t('Engine loaded: {n} rules', { n: Number(w.rules || 0) }) : t('Engine not loaded yet'),
      w.resources ? t('{n} scriptlets', { n: Number(w.resources) }) : t('Scriptlet library not downloaded yet'),
    ];
    if (w.resources_updated) parts.push(t('library updated {when}', { when: fmtRelative(Number(w.resources_updated) * 1000) }));
    return parts.join(' · ');
  }

  function webEngineNote() {
    return `<p class="list-sub web-engine-note" id="web-engine-note">${esc(webEngineText())}</p>`;
  }

  // "Block {brand}'s built-in trackers": shown while the phone maker's tracker list is off.
  function oemCard(lists) {
    const oem = state.status && state.status.oem;
    if (!oem || !oem.list_url) return '';
    if (state.filterCat !== 'all' && state.filterCat !== 'privacy') return '';
    const list = lists.find((l) => l.url === oem.list_url);
    if (!list || list.enabled) return '';
    return `<div class="card oem-card" id="oem-card">
      <div class="card-title-block">
        <h2>${esc(t('Block {brand} built-in trackers', { brand: oem.name }))}</h2>
        <p class="muted">${esc(t('Your phone sends usage data to {brand}. One tap blocks it with a list made for {brand} phones.', { brand: oem.name }))}</p>
      </div>
      <button type="button" class="btn btn-primary" data-oem-enable="${esc(oem.list_url)}">${esc(t('Block'))}</button>
    </div>`;
  }

  function renderFilterLists() {
    const el = $('filter-lists');
    const bar = $('filter-cat-bar');
    const lists = (state.config && state.config.filter_lists) || [];

    // Group with original index preserved
    const grouped = new Map(FILTER_CATS.map((c) => [c.id, []]));
    lists.forEach((l, idx) => {
      const cat = resolveListCategory(l);
      grouped.get(cat).push({ list: l, idx });
    });

    const totalEnabled = lists.filter((l) => l.enabled).length;
    if (bar) {
      const chip = (id, label, on, total, showCount = true) => {
        const count = total ? ` (${on}/${total})` : '';
        const name = esc(label + count);
        return `<button type="button" class="chip${state.filterCat === id ? ' active' : ''}" data-fcat="${id}" aria-label="${name}" title="${name}">${showCount ? name : esc(label)}</button>`;
      };
      const pills = [chip('all', t('All'), totalEnabled, lists.length)];
      ['web', 'dns', 'cosmetic', 'annoyances', 'privacy'].forEach((id) => {
        const c = FILTER_CATS.find((x) => x.id === id);
        const items = grouped.get(id) || [];
        if (!c || !items.length) return;
        const on = items.filter((x) => x.list.enabled).length;
        // Group headers below already show the individual counts.
        pills.push(chip(id, c.pill, on, items.length, false));
      });
      const shieldsOn =
        ($('settings-anti-adblock-toggle')?.checked ? 1 : 0) +
        ($('settings-collapse-ads-toggle')?.checked ? 1 : 0) +
        ($('settings-cookie-reject-toggle')?.checked ? 1 : 0) +
        ($('settings-scam-page-toggle')?.checked ? 1 : 0) +
        ($('settings-tracking-toggle')?.checked ? 1 : 0) +
        ($('settings-element-picker-toggle')?.checked ? 1 : 0);
      pills.push(chip('shields', t('Shields'), shieldsOn, 6));
      const usList = state.userscripts || [];
      const usOn = usList.filter((u) => u.enabled).length;
      pills.push(chip('scripts', t('Scripts'), usOn, usList.length));
      const customItems = grouped.get('custom') || [];
      const customOn = customItems.filter((x) => x.list.enabled).length;
      pills.push(chip('custom', t('Custom'), customOn, customItems.length, false));
      const focused = bar.contains(document.activeElement) && document.activeElement.dataset.fcat;
      bar.innerHTML = pills.join('');
      if (focused) [...bar.children].find(b => b.dataset.fcat === focused)?.focus({ preventScroll: true });
      bar.querySelectorAll('[data-fcat]').forEach((b) => b.setAttribute('aria-pressed', String(b.classList.contains('active'))));
    }

    if (!lists.length) {
      el.innerHTML = `<div class="card"><p class="empty">${esc(t('No filter lists configured.'))}</p></div>`;
      syncFilterSectionVisibility();
      return;
    }

    const sections = [];
    FILTER_CATS.forEach((c) => {
      const items = grouped.get(c.id) || [];
      if (!items.length) return;
      if (state.filterCat !== 'all' && state.filterCat !== c.id) return;
      const onCount = items.filter((x) => x.list.enabled).length;
      const catRules = items.reduce((sum, x) => sum + (x.list.enabled ? Number(x.list.rule_count || 0) : 0), 0);
      const rulesBadge = catRules >= 1000 ? fmtCompact(catRules, `${(catRules / 1000).toFixed(catRules >= 100000 ? 0 : 1)}k`) : fmt(catRules);
      const isOpen = state.filterCat !== 'all' ? true : c.defaultOpen;
      const rowsHtml = items
        .map(({ list: l, idx }) => {
          const rulesTxt = esc(l.rule_count ? t('{n} rules', { n: Number(l.rule_count) }) : (l.last_updated ? t('0 rules (list empty)') : t('Not downloaded')));
          const updTxt = fmtRelative(l.last_updated);
          const fail = l.enabled ? listFailure(l.name) : null;
          const failTxt = fail ? ` · <span class="list-fail" title="${esc(fail.error || '')}">${esc(t('Last update failed'))}</span>` : '';
          const delBtn =
            c.id === 'custom'
              ? `<button type="button" class="btn btn-danger btn-icon" data-list-del="${idx}" aria-label="${esc(t('Remove list'))}">${TRASH_SVG}</button>`
              : '';
          return `<div class="list-item">
            <div class="list-info">
              <div class="list-name">${esc(l.name)}</div>
              <div class="list-sub" title="${esc(l.url)}">${rulesTxt} · ${updTxt}${failTxt}</div>
            </div>
            <div class="list-actions">
              <label class="switch switch-sm">
                <input type="checkbox" role="switch" aria-label="${esc(l.name)}" data-list-toggle="${idx}" ${l.enabled ? 'checked' : ''}>
                <span class="slider"></span>
              </label>
              ${delBtn}
            </div>
          </div>`;
        })
        .join('');

      sections.push(`<details class="card acc-card" data-fgroup="${c.id}"${isOpen ? ' open' : ''}>
        <summary class="acc-head">
          <div class="card-title">
            <svg class="ico" viewBox="0 0 24 24" aria-hidden="true">${c.icon}</svg>
            <h2>${esc(c.label)}</h2>
          </div>
          <div class="acc-right">
            ${catRules > 0 ? `<span class="badge">${rulesBadge}</span>` : ''}
            <span class="badge${onCount ? ' badge-glow' : ''}">${onCount}/${items.length}</span>
            <svg class="ico acc-chevron" viewBox="0 0 24 24" aria-hidden="true"><path d="M7.41 8.59L12 13.17l4.59-4.58L18 10l-6 6-6-6z"/></svg>
          </div>
        </summary>
        <div class="acc-body">
          ${c.id === 'web' ? webEngineNote() : ''}
          <div class="filter-group-list">${rowsHtml}</div>
        </div>
      </details>`);
    });

    el.innerHTML = oemCard(lists) + sections.join('');
    syncFilterSectionVisibility();
  }

  function updateMtuDisplay(val) {
    const clamped = Math.min(1500, Math.max(1280, Math.round((Number(val) || 1420) / 10) * 10));
    $('tuning-wg-mtu').value = clamped;
    $('tuning-mtu-val').textContent = String(clamped);
    const advPill = $('acc-adv-pill');
    if (advPill) {
      const cc = state.status?.tuning_status?.congestion_control;
      const ccLabel = cc === 'bbr' ? 'BBR' : cc ? cc.charAt(0).toUpperCase() + cc.slice(1) : 'TCP';
      advPill.textContent = `${ccLabel} · MTU ${clamped}`;
    }
  }

  function renderUpdateChannel(channel) {
    const ch = channel === 'canary' ? 'canary' : 'stable';
    document.querySelectorAll('[data-update-channel]').forEach((b) => {
      const on = b.dataset.updateChannel === ch;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    const hint = $('update-channel-hint');
    if (hint) hint.textContent = ch === 'canary' ? t('Early test builds, may be unstable') : t('Official releases only');
  }

  // Issue #26: automatic filter-list update schedule. v1.0.126: Settings -> Filter updates (own sheet).
  const LIST_INTERVALS = [0, 6, 12, 24, 72, 168];
  function intervalLabel(h) {
    switch (Number(h)) {
      case 0: return t('Off (manual only)');
      case 6: return t('Every 6 hours');
      case 12: return t('Every 12 hours');
      case 24: return t('Every 24 hours');
      case 72: return t('Every 3 days');
      case 168: return t('Every 7 days');
      default: return Number.isFinite(Number(h)) && h !== null && h !== '' ? (window.I18N ? window.I18N.unit(Number(h), 'hour') : `${h} h`) : '—';
    }
  }
  function fmtWhen(ts) {
    const d = new Date(ts * 1000);
    const opts = { weekday: 'short', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' };
    return window.I18N ? window.I18N.date(d, opts) : d.toLocaleString(LOCALE || undefined, opts);
  }
  function fmtClock(d) {
    const opts = { hour: '2-digit', minute: '2-digit' };
    return window.I18N ? window.I18N.date(d, opts) : d.toLocaleTimeString(LOCALE || undefined, opts);
  }
  // "today 04:00" / "tomorrow 04:00" / "Mon 04:00" (within a week) / full date, in local time.
  function fmtWhenHuman(ts, nowMs) {
    const d = new Date(ts * 1000);
    const now = new Date(nowMs || Date.now());
    const day0 = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const days = Math.round((day0(d) - day0(now)) / 86400000);
    const time = fmtClock(d);
    if (days === 0) return t('today {time}', { time });
    if (days === 1) return t('tomorrow {time}', { time });
    if (days === -1) return t('yesterday {time}', { time });
    if (days > 1 && days < 7) {
      const wd = window.I18N ? window.I18N.date(d, { weekday: 'short' }) : d.toLocaleDateString(LOCALE || undefined, { weekday: 'short' });
      return `${wd} ${time}`;
    }
    return fmtWhen(ts);
  }
  function fillListTimeOptions(current) {
    const sel = $('list-update-time');
    if (!sel) return;
    const wanted = ['', ...Array.from({ length: 24 }, (_, h) => `${String(h).padStart(2, '0')}:00`)];
    if (current && !wanted.includes(current)) wanted.push(current);
    wanted.sort();
    const label = (v) => {
      if (!v) return t('Any time');
      const [h, m] = v.split(':').map(Number);
      const d = new Date(2000, 0, 1, h, m);
      try { return new Intl.DateTimeFormat((window.I18N && window.I18N.lang) || LOCALE || undefined, { hour: '2-digit', minute: '2-digit' }).format(d); } catch { return v; }
    };
    sel.innerHTML = wanted.map((v) => `<option value="${esc(v)}">${esc(label(v))}</option>`).join('');
  }
  function setListNetUI(wifiOnly, disabled) {
    document.querySelectorAll('#list-update-net [data-list-net]').forEach((b) => {
      const on = (b.dataset.listNet === 'wifi') === !!wifiOnly;
      b.classList.toggle('active', on);
      b.setAttribute('aria-checked', on ? 'true' : 'false');
      b.disabled = !!disabled;
    });
    $('list-update-net-hint')?.classList.toggle('hidden', !wifiOnly);
  }
  function renderListScheduleControls(cfg) {
    const iv = $('list-update-interval');
    if (!iv || !cfg) return;
    const hours = LIST_INTERVALS.includes(Number(cfg.list_update_interval_hours)) ? Number(cfg.list_update_interval_hours) : 24;
    iv.value = String(hours);
    const time = cfg.list_update_time || '';
    fillListTimeOptions(time);
    $('list-update-time').value = time;
    $('list-update-time').disabled = hours === 0;
    setListNetUI(!!cfg.list_update_wifi_only, hours === 0);
    const conc = $('list-download-concurrency');
    if (conc) conc.value = String(listConcurrency(cfg.list_download_concurrency));
  }
  // Filter lists downloaded at the same time: 1-10, default 3 (the daemon clamps it too).
  function listConcurrency(v) {
    const n = Math.round(Number(v));
    return Number.isFinite(n) && v !== null && v !== undefined && v !== '' ? Math.min(10, Math.max(1, n)) : 3;
  }
  // Text for "when is the next automatic update", or null when there is none.
  function listNextText(st) {
    switch (st.next_reason) {
      case 'off': return t('Off (manual only)');
      case 'no_lists': return t('No lists enabled');
      case 'waiting_wifi': return t('Waiting for Wi-Fi');
      default: {
        const now = st.now || Date.now() / 1000;
        if (!st.next_update || st.next_update <= now + 30) return t('Due now');
        const when = fmtWhenHuman(st.next_update, now * 1000);
        return st.next_reason === 'retry' ? t('{time} (retrying after an error)', { time: when }) : when;
      }
    }
  }
  function listTriggerLabel(tr) {
    if (tr === 'auto') return t('Automatic');
    if (tr === 'missing') return t('First download');
    return t('Manual');
  }
  function renderListProgress(st) {
    const box = $('list-update-progress');
    if (!box) return;
    const running = !!st?.running || !!state.listUpdating;
    $('filter-progress').classList.toggle('hidden', !running);
    box.classList.toggle('hidden', !running);
    if (!running) return;
    const total = st?.running ? Math.max(0, Number(st.progress_total) || 0) : 0;
    const done = Math.max(0, Math.min(total, Number(st?.progress_done) || 0));
    const pct = total ? Math.min(100, Math.round((done / total) * 100)) : 0;
    const fill = $('list-update-progress-fill');
    if (fill) fill.style.width = `${pct}%`;
    const txt = !total ? t('Downloading filter lists…') : done >= total
      ? t('Loading rules…')
      : t('Downloading {done}/{total} lists', { done, total });
    $('filter-progress-text').textContent = txt;
    $('filter-progress-pct').textContent = total ? fmtPct(pct) : '';
    $('filter-progress-fill').style.width = total ? pct + '%' : '36%';
    $('filter-progress-fill').classList.toggle('indeterminate', !total);
    $('list-update-progress-text').textContent = `${txt} · ${listTriggerLabel(st?.running_trigger)}`;
  }
  function renderListLastRun(st) {
    const box = $('list-last-run');
    if (!box) return;
    const r = st && st.last_result;
    $('list-last-run-empty')?.classList.toggle('hidden', !!r);
    box.classList.toggle('hidden', !r);
    const ul = $('list-last-run-failed');
    if (!r) { if (ul) { ul.classList.add('hidden'); ul.innerHTML = ''; } return; }
    $('list-last-run-when').textContent = `${fmtWhenHuman(r.finished)} · ${listTriggerLabel(r.trigger)}`;
    const res = $('list-last-run-result');
    res.classList.toggle('list-sched-bad', !!(r.error || r.failed));
    if (r.error) res.textContent = t('Update failed: {msg}', { msg: r.error });
    else if (!r.total) res.textContent = t('No lists enabled');
    else if (r.failed) res.textContent = t('{ok}/{total} lists OK, {failed} failed', { ok: r.ok, total: r.total, failed: r.failed });
    else res.textContent = t('All {total} lists OK', { total: r.total });
    // Lists the server reported unchanged were not downloaded again.
    if (!r.error && r.total && Number(r.unchanged) > 0) {
      const updated = Number.isFinite(Number(r.updated)) ? Number(r.updated) : Math.max(0, (Number(r.ok) || 0) - Number(r.unchanged));
      res.textContent += ` · ${t('{updated} updated, {unchanged} unchanged', { updated, unchanged: Number(r.unchanged) })}`;
    }
    if (ul) {
      const items = r.failed_lists || [];
      ul.classList.toggle('hidden', !items.length);
      ul.innerHTML = items.map((f) => `<li><strong>${esc(f.name)}</strong> <span class="muted small">${esc(f.error || '')}</span></li>`).join('');
    }
  }
  function renderListScheduleStatus(st) {
    if (!st) return;
    state.listSched = st;
    const nextTxt = listNextText(st);
    const next = $('list-next-update');
    if (next) next.textContent = nextTxt;
    const last = $('list-last-updated-line');
    if (last) {
      last.textContent = st.last_updated
        ? t('Lists last updated {when}', { when: `${fmtWhenHuman(st.last_updated)} (${fmtRelative(st.last_updated)})` })
        : t('Never updated');
    }
    const mini = $('list-next-update-mini');
    if (mini) mini.textContent = t('Next automatic update: {when}', { when: nextTxt });
    // Settings row subtitle, e.g. "Every 24 hours · next tomorrow 04:00".
    const sum = $('list-sched-summary');
    if (sum) {
      const iv = Number(st.interval_hours);
      if (st.running) sum.textContent = t('Updating…');
      else if (iv === 0 || st.next_reason === 'off') sum.textContent = t('Off (manual only)');
      else if (st.next_reason === 'scheduled' || st.next_reason === 'retry' || st.next_reason === 'missing')
        sum.textContent = t('{interval} · next {when}', { interval: intervalLabel(iv), when: nextTxt });
      else sum.textContent = Number.isFinite(iv) ? `${intervalLabel(iv)} · ${nextTxt}` : nextTxt;
    }
    const pill = $('list-sched-pill');
    if (pill) {
      const failed = st.last_result && (st.last_result.failed || st.last_result.error);
      pill.classList.toggle('hidden', !failed);
      pill.classList.toggle('badge-warn', !!failed);
      pill.textContent = failed ? t('Failed') : '';
    }
    renderListProgress(st);
    renderListLastRun(st);
    setListUpdateBusy(!!st.running || state.listUpdating);
    // Re-draw the lists only when the set of failed lists changed (keeps open groups / scroll).
    const failKey = ((st.last_result && st.last_result.failed_lists) || []).map((f) => `${f.name}\u0000${f.error}`).join('\u0001');
    if (failKey !== state.listFailKey) {
      state.listFailKey = failKey;
      if (state.config && $('filter-lists')) renderFilterLists();
    }
    if (st.running || state.listUpdating) scheduleListPoll();
  }
  let listPollTimer = 0;
  function scheduleListPoll() {
    if (listPollTimer) return;
    listPollTimer = setTimeout(() => {
      listPollTimer = 0;
      const sheet = $('category-sheet');
      const visible = sheet && !sheet.classList.contains('hidden');
      if (visible || state.listUpdating) loadListSchedule();
    }, 1000);
  }
  async function loadListSchedule() {
    try {
      renderListScheduleStatus(await api('/api/lists/schedule'));
    } catch {}
  }
  function setListUpdateBusy(busy) {
    const b = $('btn-list-update-now');
    if (b) {
      b.disabled = busy;
      b.classList.toggle('spinning', busy);
      const l = $('list-update-now-label');
      if (l) l.textContent = busy ? t('Updating…') : t('Update now');
    }
  }
  // One list update at a time from the WebUI; both "Update Lists" and "Update now" use it.
  async function runListUpdate() {
    if (state.listUpdating) return null;
    state.listUpdating = true;
    renderListProgress({ running: true });
    setListUpdateBusy(true);
    scheduleListPoll();
    try {
      const res = await api('/api/lists/update', { method: 'POST', timeout: 180000 });
      const items = (res.summary && res.summary.lists) || [];
      const okCount = items.filter((i) => i.ok).length;
      const totalRules = res.summary && res.summary.stats ? res.summary.stats.total_rules : null;
      const failed = items.filter((i) => !i.ok);
      const base = totalRules !== null
        ? t('Updated {ok}/{total} lists ({rules} rules)', { ok: okCount, total: items.length, rules: fmt(totalRules) })
        : t('Updated {ok}/{total} lists', { ok: okCount, total: items.length });
      toast(
        failed.length
          ? `${base}. ${t('Failed: {list}', { list: failed.map((i) => `${i.name} (${i.error || t('error')})`).join('; ') })}`
          : base,
        failed.length ? 8000 : 3500
      );
      await Promise.all([loadConfig(), refreshDashboard()]);
      return res;
    } catch (err) {
      toast(t('Update failed: {msg}', { msg: err.message }), 3500);
      return null;
    } finally {
      state.listUpdating = false;
      renderListProgress({ running: false });
      setListUpdateBusy(false);
      loadListSchedule();
    }
  }
  async function saveListSchedule(patch) {
    try {
      await savePartialConfig(patch, t('Saved'));
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
      if (state.config) renderListScheduleControls(state.config);
    }
    // The daemon re-plans a moment after a save.
    setTimeout(loadListSchedule, 2500);
    loadListSchedule();
  }
  // Keep the originating tab visible behind Swiss OLED popups.
  function openListSchedulePage() {
    if (!swissPopups()) switchTab('settings');
    openSheet('list-updates', t('Filter updates'));
  }

  // ---- v1.0.127: Settings -> Certificates (custom CAs + trust user certificates) ----
  const CERT_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6l8-4z"/><path d="M9 12l2 2 4-4"/></svg>';
  const TRASH_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6"/></svg>';
  function fmtCertDate(ts) {
    if (!ts) return '—';
    const d = new Date(ts * 1000);
    const opts = { year: 'numeric', month: 'short', day: 'numeric' };
    try { return window.I18N ? window.I18N.date(d, opts) : d.toLocaleDateString(LOCALE || undefined, opts); } catch { return d.toISOString().slice(0, 10); }
  }
  // Status chip of one certificate: in the system store now / pending / expired / not trusted.
  function certChip(c, userList) {
    if (c.module) return `<span class="cert-chip ok">IHateAds</span>`;
    if (c.expired) return `<span class="cert-chip bad">${esc(t('Expired'))}</span>`;
    if (c.trusted_now) return `<span class="cert-chip ok">${esc(t('Trusted'))}</span>`;
    if (userList && !(state.certs && state.certs.trust_user_certs)) return `<span class="cert-chip">${esc(t('Not trusted by apps'))}</span>`;
    return `<span class="cert-chip warn">${esc(t('Pending'))}</span>`;
  }
  function certDetails(c, extra) {
    const rows = [
      [t('Subject'), esc(c.subject)],
      [t('Issuer'), esc(c.issuer)],
      [t('Valid from'), esc(fmtCertDate(c.not_before))],
      [t('Valid until'), esc(fmtCertDate(c.not_after))],
      [t('Type'), esc(c.is_ca ? t('CA certificate') : (c.self_signed ? t('Self-signed, not marked as a CA') : t('Not a CA certificate')))],
      ['SHA-256', `<span class="mono">${esc(c.sha256).replace(/:/g, ':<wbr>')}</span>`],
      ...(extra || []),
    ];
    return `<details class="cert-details"><summary>${esc(t('Details'))}</summary><dl class="cert-dl">${rows
      .map(([k, v]) => `<dt>${esc(k)}</dt><dd${String(v).startsWith('<span class="mono">') ? ' class="mono"' : ''}>${v}</dd>`)
      .join('')}</dl></details>`;
  }
  function certSubline(c) {
    const by = c.self_signed ? t('Self-signed') : t('Issued by {name}', { name: (c.issuer.match(/CN=([^,]+)/) || [])[1] || c.issuer });
    const until = c.expired ? t('Expired {date}', { date: fmtCertDate(c.not_after) }) : t('Expires {date}', { date: fmtCertDate(c.not_after) });
    return `${by} · ${until}`;
  }
  function renderCertList(el, items, userList) {
    if (!el) return;
    el.innerHTML = items.map((c) => `
      <div class="cert-item${userList ? ' is-user' : ''}">
        <span class="cert-item-ico">${CERT_ICON}</span>
        <div class="cert-main">
          <div class="cert-title"><strong>${esc(c.name)}</strong>${certChip(c, userList)}</div>
          <div class="cert-sub">${esc(certSubline(c))}</div>
          ${certDetails(c, userList ? [[t('Android user'), esc(String(c.user))], [t('File'), esc(c.file)]] : [[t('File'), esc(c.file)]])}
        </div>
        ${userList ? '' : `<button type="button" class="cert-remove" data-cert-remove="${esc(c.file)}" data-cert-name="${esc(c.name)}" aria-label="${esc(t('Remove'))}" title="${esc(t('Remove'))}">${TRASH_ICON}</button>`}
      </div>`).join('');
  }
  function renderCertsSummary(st) {
    const sum = $('certs-summary');
    const pill = $('certs-pill');
    const custom = (st && st.custom) || [];
    if (sum) {
      const parts = [];
      if (custom.length) parts.push(t('Your certificates: {n}', { n: custom.length }));
      if (st && st.trust_user_certs) parts.push(t('User certificates trusted'));
      sum.textContent = parts.length ? parts.join(' · ') : t('Trust your own CA certificates system-wide');
    }
    if (pill) {
      const expired = custom.some((c) => c.expired);
      pill.classList.toggle('hidden', !expired);
      pill.classList.toggle('badge-warn', expired);
      pill.textContent = expired ? t('Expired') : '';
    }
  }
  // An Apply that still reports "applying" this long after it was started is shown as failed
  // (the daemon kills a run after 120 s), so the page never stays on "Applying…".
  const CERT_APPLY_MAX_MS = 150000;
  function renderCerts(st) {
    if (!st || st.ok === false) return;
    // A background sync can begin after an idle poll or before this page opens.
    // Keep a timed-out run failed until the daemon reports idle or a new Apply starts.
    if (!st.applying) state.certApplyAt = 0;
    else if (!state.certApplyAt) state.certApplyAt = Date.now();
    if (st.applying && Date.now() - state.certApplyAt > CERT_APPLY_MAX_MS) {
      const at = Math.floor((state.certApplyAt + CERT_APPLY_MAX_MS) / 1000);
      st = { ...st, applying: false, progress: null, last_apply: { at, ok: false } };
    }
    state.certs = st;
    renderCertsSummary(st);
    const custom = st.custom || [];
    const user = st.user || [];
    renderCertList($('certs-custom-list'), custom, false);
    $('certs-custom-empty')?.classList.toggle('hidden', custom.length > 0);
    const cc = $('certs-custom-count');
    if (cc) cc.textContent = custom.length ? `${custom.length} / ${st.max_custom || 64}` : '';
    renderCertList($('certs-user-list'), user, true);
    $('certs-user-empty')?.classList.toggle('hidden', user.length > 0);
    const tg = $('certs-user-toggle');
    if (tg && !state.certToggleBusy) tg.checked = !!st.trust_user_certs;
    const inj = $('certs-injected');
    if (inj) inj.textContent = String((st.injected || []).length);
    const root = st.root || {};
    const rootName = $('certs-root-name');
    if (rootName) {
      rootName.textContent = root.present && root.name
        ? root.name
        : (root.present ? t('Module certificate') : t('Not created yet'));
    }
    // Where the module certificate is trusted right now.
    const where = (el, on) => {
      if (!el) return;
      el.textContent = root.present ? (on ? t('Installed') : t('Not installed')) : '—';
      el.classList.toggle('ok', !!(root.present && on));
      el.classList.toggle('warn', !!(root.present && !on));
    };
    where($('certs-root-system'), root.in_system);
    where($('certs-root-user'), root.in_user);
    // Step-by-step install in Android Settings, only while the certificate is not there yet.
    $('cert-user-steps')?.classList.toggle('hidden', !(root.present && !root.in_user));
    const pr = st.applying && st.progress && st.progress.total ? ` ${Math.min(st.progress.done, st.progress.total)}/${st.progress.total}` : '';
    const la = $('certs-last-apply');
    if (la) {
      la.classList.toggle('list-sched-bad', !!(st.last_apply && !st.last_apply.ok));
      if (st.applying) la.textContent = t('Applying…') + pr;
      else if (st.last_apply) la.textContent = st.last_apply.ok ? fmtWhenHuman(st.last_apply.at) : t('Failed at {when}', { when: fmtWhenHuman(st.last_apply.at) });
      else la.textContent = t('Not since the module started');
    }
    const b = $('btn-certs-apply');
    if (b) {
      b.disabled = !!st.applying;
      b.classList.toggle('spinning', !!st.applying);
      const l = $('certs-apply-label');
      if (l) l.textContent = st.applying ? t('Applying…') : t('Apply now');
    }
    if (st.applying || state.certPollUntil > Date.now()) scheduleCertPoll();
  }
  let certPollTimer = 0;
  function scheduleCertPoll() {
    if (certPollTimer) return;
    certPollTimer = setTimeout(() => {
      certPollTimer = 0;
      const sheet = $('category-sheet');
      const visible = sheet && !sheet.classList.contains('hidden') && $('sheet-certs')?.classList.contains('active');
      if (visible) loadCerts();
    }, 1500);
  }
  // Keep polling for a while after a change: the sync runs in the background.
  function watchCertApply() {
    state.certPollUntil = Date.now() + 20000;
    scheduleCertPoll();
  }
  async function loadCerts() {
    try { renderCerts(await api('/api/certs', { timeout: 15000 })); } catch {}
  }

  // Add-certificate panel: file or paste -> preview -> install.
  function setCertMode(mode) {
    state.certMode = mode;
    document.querySelectorAll('#cert-add-mode [data-cert-mode]').forEach((b) => {
      const on = b.dataset.certMode === mode;
      b.classList.toggle('active', on);
      b.setAttribute('aria-checked', on ? 'true' : 'false');
    });
    $('cert-add-file')?.classList.toggle('hidden', mode !== 'file');
    $('cert-paste')?.classList.toggle('hidden', mode !== 'paste');
    clearCertPreview();
  }
  function clearCertPreview() {
    state.certPreview = null;
    const pv = $('cert-preview');
    if (pv) { pv.classList.add('hidden'); pv.innerHTML = ''; }
    certError('');
    const btn = $('btn-cert-check');
    if (btn) { btn.textContent = t('Check certificate'); btn.disabled = false; }
  }
  function certError(msg) {
    const e = $('cert-add-error');
    if (!e) return;
    e.textContent = msg || '';
    e.classList.toggle('hidden', !msg);
  }
  function resetCertAdd() {
    state.certFile = null;
    $('cert-add-panel')?.classList.add('hidden');
    $('btn-cert-add')?.classList.remove('hidden');
    const fi = $('cert-file-input');
    if (fi) fi.value = '';
    const pa = $('cert-paste');
    if (pa) pa.value = '';
    const pw = $('cert-password');
    if (pw) pw.value = '';
    $('cert-pass-row')?.classList.add('hidden');
    const fn = $('cert-file-name');
    if (fn) fn.textContent = t('PEM, DER, CRT, CER, P7B / P7C, P12 / PFX or an Android hashed file (.0)');
    setCertMode('file');
  }
  function bytesToB64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }
  function certRequestBody() {
    const body = {};
    if (state.certMode === 'paste') {
      const txt = ($('cert-paste')?.value || '').trim();
      if (!txt) return null;
      body.text = txt;
    } else {
      if (!state.certFile) return null;
      body.b64 = state.certFile.b64;
    }
    const pw = $('cert-password')?.value || '';
    if (pw) body.password = pw;
    return body;
  }
  function certErrorText(res) {
    switch (res.code) {
      case 'needs_password': return t('This file is protected by a password. Enter it below.');
      case 'wrong_password': return t('Wrong password for this file.');
      case 'unsupported': return t('This certificate file type is not supported: {msg}', { msg: res.error || '' });
      case 'too_many': return t('You can add up to {n} certificates.', { n: (state.certs && state.certs.max_custom) || 64 });
      case 'invalid': return t('This is not a valid certificate file. Use PEM, DER, CRT, CER, P7B, P12 / PFX or an Android .0 file. ({msg})', { msg: res.error || '' });
      default: return t('Failed: {msg}', { msg: res.error || res.code || '' });
    }
  }
  function renderCertPreview(res) {
    const pv = $('cert-preview');
    if (!pv) return;
    const certs = res.certs || [];
    const fresh = certs.filter((c) => !c.already_installed);
    const fmtName = { pem: 'PEM', der: 'DER', pkcs7: 'PKCS#7', pkcs12: 'PKCS#12', base64: 'Base64' }[res.format] || res.format;
    const head = `<div class="cert-preview-head"><strong>${esc(t('Certificates found: {n} ({format})', { n: certs.length, format: fmtName }))}</strong>${
      res.skipped_non_ca ? `<br>${esc(t('Left out (not CA certificates): {n}', { n: res.skipped_non_ca }))}` : ''}</div>`;
    const items = certs.map((c) => {
      const notes = [];
      if (c.already_installed) notes.push(`<p class="cert-note">${esc(t('Already added'))}</p>`);
      if (!c.is_ca) notes.push(`<p class="cert-note">${esc(c.self_signed ? t('Self-signed but not marked as a CA. Apps trust it only for itself, not for other certificates it signs.') : t('Not marked as a CA. Apps trust it only for itself, not for other certificates it signs.'))}</p>`);
      if (c.expired) notes.push(`<p class="cert-note bad">${esc(t('This certificate has expired.'))}</p>`);
      return `
      <div class="cert-item">
        <span class="cert-item-ico">${CERT_ICON}</span>
        <div class="cert-main">
          <div class="cert-title"><strong>${esc(c.name)}</strong></div>
          <div class="cert-sub">${esc(certSubline(c))}</div>
          ${notes.join('')}
          ${certDetails(c)}
        </div>
      </div>`;
    }).join('');
    pv.innerHTML = head + items;
    pv.classList.remove('hidden');
    const btn = $('btn-cert-check');
    if (btn) {
      if (!fresh.length) { btn.textContent = t('Already added'); btn.disabled = true; }
      else if (res.needs_confirm_non_ca) btn.textContent = t('Add anyway');
      else btn.textContent = fresh.length === 1 ? t('Trust this certificate') : t('Trust all {n} certificates', { n: fresh.length });
    }
  }
  async function certCheckOrInstall() {
    const btn = $('btn-cert-check');
    const body = certRequestBody();
    if (!body) { certError(state.certMode === 'paste' ? t('Paste a certificate first.') : t('Choose a certificate file first.')); return; }
    if (btn) btn.disabled = true;
    try {
      if (!state.certPreview) {
        const res = await api('/api/certs/preview', { method: 'POST', body, timeout: 30000, allowError: true });
        if (!res.ok) {
          if (res.code === 'needs_password' || res.code === 'wrong_password') {
            $('cert-pass-row')?.classList.remove('hidden');
            $('cert-password')?.focus();
          }
          certError(certErrorText(res));
          return;
        }
        certError('');
        state.certPreview = res;
        renderCertPreview(res);
        return;
      }
      body.allow_non_ca = !!state.certPreview.needs_confirm_non_ca;
      const res = await api('/api/certs/install', { method: 'POST', body, timeout: 30000, allowError: true });
      if (!res.ok) { certError(certErrorText(res)); return; }
      toast(res.added
        ? t('Added. IHateAds is putting it into the system trust store now.')
        : t('Already added'), 3500);
      resetCertAdd();
      await loadCerts();
      watchCertApply();
    } catch (err) {
      certError(t('Failed: {msg}', { msg: err.message }));
    } finally {
      if (btn && !(state.certPreview && btn.textContent === t('Already added'))) btn.disabled = false;
    }
  }
  async function certReadFile(file) {
    clearCertPreview();
    if (!file) return;
    if (file.size > 190 * 1024) { certError(t('This file is too large for a certificate.')); return; }
    const buf = typeof file.arrayBuffer === 'function'
      ? await file.arrayBuffer()
      : await new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(r.result); r.onerror = () => rej(r.error); r.readAsArrayBuffer(file); });
    state.certFile = { name: file.name, b64: bytesToB64(buf) };
    const fn = $('cert-file-name');
    if (fn) fn.textContent = file.name;
    const p12 = /\.(p12|pfx)$/i.test(file.name);
    $('cert-pass-row')?.classList.toggle('hidden', !p12);
  }
  async function removeCert(file, name) {
    if (!await askSheet({ title: name, sub: t('Remove "{name}"? IHateAds takes it out of the system trust store now.', { name }), label: t('Remove'), danger: true })) return;
    try {
      await api('/api/certs/remove', { method: 'POST', body: { file } });
      toast(t('Removed'));
      await loadCerts();
      watchCertApply();
    } catch (err) {
      toast(t('Failed: {msg}', { msg: err.message }));
    }
  }
  async function setUserCertTrust(want) {
    const tg = $('certs-user-toggle');
    if (want && !await askSheet({ title: t('Trust user certificates'), sub: t('Trust every CA certificate installed in Android Settings, in all apps? A trusted CA can read the HTTPS traffic it is used for.'), label: t('Trust user certificates'), icon: AM_ICO.shield, danger: true })) {
      if (tg) tg.checked = false;
      return;
    }
    state.certToggleBusy = true;
    try {
      await savePartialConfig({ trust_user_certs: want }, want ? t('User certificates are now trusted by apps') : t('User certificates are no longer trusted by apps'));
      watchCertApply();
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
      if (tg) tg.checked = !want;
    } finally {
      state.certToggleBusy = false;
      loadCerts();
    }
  }
  function certExportError(res) {
    if (res.code === 'no_root') return t('The module certificate is not on this device yet.');
    return t('Export failed: {msg}', { msg: res.error || res.code || '' });
  }
  async function exportCerts(which) {
    const btn = $(which === 'system' ? 'btn-cert-export-system' : 'btn-cert-export-user');
    if (btn) btn.disabled = true;
    try {
      const res = await api('/api/certs/export?which=' + encodeURIComponent(which), { timeout: 20000, allowError: true });
      if (!res || res.ok === false) { toast(certExportError(res || {})); return; }
      const pem = res.pem || '';
      const filename = res.filename || (which === 'system' ? 'ihateads-system-ca.pem' : 'ihateads-user-ca.crt');
      const copied = await copyText(pem);
      try {
        const blob = new Blob([pem], { type: 'application/x-pem-file' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
      } catch {}
      toast(copied ? t('Certificate copied and saved') : t('Certificate saved'), 3500);
    } catch (err) {
      toast(t('Export failed: {msg}', { msg: err.message }));
    } finally {
      if (btn) btn.disabled = false;
    }
  }
  async function applyCertsNow() {
    try {
      state.certApplyAt = Date.now();
      await api('/api/certs/apply', { method: 'POST' });
      if (state.certs) renderCerts({ ...state.certs, applying: true, progress: null });
      watchCertApply();
    } catch (err) {
      toast(t('Failed: {msg}', { msg: err.message }));
    }
  }
  $('btn-cert-add')?.addEventListener('click', () => {
    $('cert-add-panel')?.classList.remove('hidden');
    $('btn-cert-add')?.classList.add('hidden');
  });
  $('btn-cert-cancel')?.addEventListener('click', () => resetCertAdd());
  $('btn-cert-choose')?.addEventListener('click', () => $('cert-file-input')?.click());
  $('cert-file-input')?.addEventListener('change', (e) => certReadFile(e.target.files && e.target.files[0]).catch((err) => certError(err.message)));
  const certDrop = $('cert-add-file');
  if (certDrop) {
    certDrop.addEventListener('dragover', (e) => { e.preventDefault(); certDrop.classList.add('dragover'); });
    certDrop.addEventListener('dragleave', () => certDrop.classList.remove('dragover'));
    certDrop.addEventListener('drop', (e) => {
      e.preventDefault();
      certDrop.classList.remove('dragover');
      certReadFile(e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]).catch((err) => certError(err.message));
    });
  }
  $('cert-paste')?.addEventListener('input', () => { if (state.certPreview) clearCertPreview(); });
  $('cert-password')?.addEventListener('input', () => { if (state.certPreview) clearCertPreview(); });
  document.querySelectorAll('#cert-add-mode [data-cert-mode]').forEach((b) => b.addEventListener('click', () => setCertMode(b.dataset.certMode)));
  $('btn-cert-check')?.addEventListener('click', () => certCheckOrInstall());
  $('certs-custom-list')?.addEventListener('click', (e) => {
    const b = e.target.closest('[data-cert-remove]');
    if (b) removeCert(b.dataset.certRemove, b.dataset.certName || b.dataset.certRemove);
  });
  $('certs-user-toggle')?.addEventListener('change', (e) => setUserCertTrust(e.target.checked));
  $('btn-certs-apply')?.addEventListener('click', () => applyCertsNow());
  $('btn-cert-export-system')?.addEventListener('click', () => exportCerts('system'));
  $('btn-cert-export-user')?.addEventListener('click', () => exportCerts('user'));
  // Opens Android's Security settings through the root bridge (the user picks the CA there;
  // Android does not let apps install a CA certificate for the user).
  const SECURITY_SETTINGS_CMD = 'am start -a android.settings.SECURITY_SETTINGS -f 0x10000000 >/dev/null 2>&1';
  function openSecuritySettings() {
    const bridge = rootBridge();
    if (bridge) {
      const cb = `__ihaSec${Date.now()}${Math.floor(Math.random() * 1e6)}`;
      window[cb] = () => { delete window[cb]; };
      setTimeout(() => { delete window[cb]; }, 30000);
      try {
        bridge.exec(SECURITY_SETTINGS_CMD, '{}', cb);
        state.certReturnCheck = true;
        return;
      } catch {
        delete window[cb];
      }
    }
    toast(t('Open Android Settings → Security yourself.'), 4000);
  }
  $('btn-cert-open-settings')?.addEventListener('click', () => openSecuritySettings());
  $('btn-cert-recheck')?.addEventListener('click', () => loadCerts());
  // Back from Android Settings: read the status again so the new state shows at once.
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return;
    const sheet = $('category-sheet');
    const visible = sheet && !sheet.classList.contains('hidden') && $('sheet-certs')?.classList.contains('active');
    if (visible || state.certReturnCheck) { state.certReturnCheck = false; loadCerts(); }
  });

  // Forms the user is editing keep their text when the config reloads (another save,
  // a list update finishing, a tab switch); a successful save of that form clears it.
  const FORM_FIELDS = {
    rules: ['custom-block', 'custom-allow'],
    dns: ['upstream-dns', 'fallback-dns'],
    proxy: ['wg-config', 'proxy-host', 'proxy-port', 'proxy-user', 'proxy-pass'],
    tuning: ['tuning-wg-mtu', 'tuning-tcp-bbr', 'tuning-tcp-fastopen', 'tuning-tcp-low-latency', 'tuning-block-ipv6', 'tuning-dns-timeout'],
    https: ['app-list'],
  };
  const FORM_KEYS = {
    rules: /^custom_(block|allow)/,
    dns: /^(upstream_dns|fallback_dns|upstream_mode)$/,
    tuning: /^tuning$/,
    https: /^https_uids$/,
  };
  const dirtyForms = new Set();
  const fieldForm = new Map();
  Object.entries(FORM_FIELDS).forEach(([form, ids]) => ids.forEach((id) => fieldForm.set(id, form)));
  const markFormDirty = (e) => {
    const el = e.target;
    const form = el && (fieldForm.get(el.id) || (el.closest && el.closest('#app-list') && el.dataset.uid !== undefined ? 'https' : null));
    if (form && e.isTrusted) dirtyForms.add(form);
  };
  document.addEventListener('input', markFormDirty, true);
  document.addEventListener('change', markFormDirty, true);
  const formHeld = (form) => dirtyForms.has(form);
  function clearDirtyForPatch(patch) {
    if (!patch) return;
    const keys = Object.keys(patch);
    Object.entries(FORM_KEYS).forEach(([form, re]) => {
      if (keys.some((k) => re.test(k))) dirtyForms.delete(form);
    });
  }

  function applyConfigUI(cfg) {
    if (cfg) renderUpdateChannel(cfg.update_channel);
    if (cfg) renderListScheduleControls(cfg);
    state.config = cfg;
    renderListCount(state.status);
    if (!formHeld('rules')) {
      $('custom-block').value = (cfg.custom_block || []).join('\n');
      $('custom-allow').value = (cfg.custom_allow || []).join('\n');
    }
    renderCaTrust(cfg.system_ca_trust !== false, !!(state.status && state.status.ca_disable_flag), !!cfg.https_mitm_enabled);
    $('settings-anti-adblock-toggle').checked = cfg.anti_adblock_enabled !== false;
    $('settings-collapse-ads-toggle').checked = cfg.collapse_empty_ads !== false;
    if ($('settings-cookie-reject-toggle')) $('settings-cookie-reject-toggle').checked = cfg.cookie_auto_reject !== false;
    if ($('settings-scam-page-toggle')) $('settings-scam-page-toggle').checked = cfg.scam_warning_page !== false;
    $('settings-privacy-shield-toggle').checked = cfg.privacy_shield_enabled !== false;
    if (!formHeld('https')) state.selectedUids = new Set((cfg.https_uids || []).map(Number));
    state.excludedUids = new Set((cfg.excluded_uids || []).map(Number));
    state.gamingUids = new Set((cfg.gaming_uids || []).map(Number));
    state.dnsDirectUids = new Set((cfg.dns_direct_uids || []).map(Number));
    const fm = cfg.focus_mode || {};
    state.focus = {
      uids: (fm.uids || []).map(Number),
      sched_days: Number(fm.sched_days || 0),
      sched_start: Number(fm.sched_start || 0),
      sched_end: Number(fm.sched_end || 0),
      until: Number(fm.until || 0),
    };
    if (typeof renderFocus === 'function') renderFocus();
    state.firewallMap = new Map();
    (cfg.firewall_rules || []).forEach((r) => {
      const rule = fwNormalize(r);
      if (fwBlocksAny(rule)) state.firewallMap.set(rule.uid, rule);
    });
    if ($('fw-new-wifi')) {
      $('fw-new-wifi').checked = !!cfg.fw_new_apps_wifi;
      $('fw-new-mobile').checked = !!cfg.fw_new_apps_mobile;
    }
    $('selected-app-count').textContent = state.selectedUids.size;
    updateAppsUnsaved();
    $('excluded-app-count').textContent = state.excludedUids.size;
    $('excluded-tab-count').textContent = state.excludedUids.size;
    $('settings-excluded-pill').textContent = state.excludedUids.size;
    $('gaming-app-count').textContent = state.gamingUids.size;
    $('fw-tab-count').textContent = state.firewallMap.size;
    $('fw-count-badge').textContent = state.firewallMap.size;
    $('fw-blocked-chip').textContent = state.firewallMap.size;

    $('settings-rebinding-toggle').checked = cfg.dns_rebinding_protection !== false;
    $('settings-safesearch-toggle').checked = !!cfg.safe_search_enabled;
    $('settings-dohblock-toggle').checked = !!cfg.block_doh_bypass;
    if ($('settings-sniblock-toggle')) $('settings-sniblock-toggle').checked = !!cfg.sni_block;
    if ($('set-webui-idle')) $('set-webui-idle').value = String([5, 15, 30, 60, 0].includes(Number(cfg.webui_idle_minutes)) ? Number(cfg.webui_idle_minutes) : 15);
    if ($('stats-retention')) $('stats-retention').value = String([0, 1, 7, 30].includes(Number(cfg.stats_retention_days)) ? Number(cfg.stats_retention_days) : 0);
    if ($('settings-strictdns-toggle')) $('settings-strictdns-toggle').checked = !!cfg.strict_encrypted_dns;
    $('settings-tracking-toggle').checked = cfg.strip_tracking_params !== false;
    $('settings-element-picker-toggle').checked = !!cfg.element_picker_enabled;
    state.dnsBlockMode = cfg.dns_block_mode || 'null_ip';
    renderDnsBlockModes();

    state.userscripts = Array.isArray(cfg.userscripts) ? cfg.userscripts : [];
    state.usStale = false;
    const loggingOn = cfg.query_logging_enabled !== false;
    if ($('logs-autorefresh')) $('logs-autorefresh').checked = loggingOn;
    try { localStorage.setItem('ihateads_logs_live', loggingOn ? '1' : '0'); } catch {}
    state.httpsSkipDomains = Array.isArray(cfg.https_skip_domains) ? cfg.https_skip_domains : [];
    state.sniProxyRules = Array.isArray(cfg.sni_proxy_rules) ? cfg.sni_proxy_rules : [];
    state.sniSpoofRules = Array.isArray(cfg.sni_spoof_rules) ? cfg.sni_spoof_rules : [];
    renderSkipDomains();
    renderSniProxyRules();
    renderSniSpoofRules();
    const privPill = $('privacy-sheet-pill');
    if (privPill) {
      const privOn = cfg.privacy_shield_enabled !== false;
      privPill.textContent = privOn ? t('On') : t('Off');
      privPill.className = privOn ? 'badge badge-glow' : 'badge';
    }
    updateShieldsPill();
    renderUserScripts();
    renderFilterLists();
    renderAdvanced();
    if (typeof renderTrustedWifi === 'function') renderTrustedWifi();
    if (state.apps && state.appsMode === 'firewall') renderFirewallApps(true);
    if (state.apps && state.appsMode === 'exclude') renderExcludedApps(true);

    const mode = cfg.upstream_mode || 'doh';
    const radio = document.querySelector(`input[name="upstream_mode"][value="${mode}"]`);
    if (radio) radio.checked = true;
    if (!formHeld('dns')) {
      $('upstream-dns').value = cfg.upstream_dns || '';
      $('fallback-dns').value = cfg.fallback_dns || '';
    }
    updateCacheDisplay(cfg.cache_size ?? 4096);
    state.selectedProvider = detectProvider(cfg.upstream_dns);
    renderProviders();
    updateHttpsSummaryPill();

    if (cfg.proxy) {
      const p = cfg.proxy;
      $('proxy-toggle').checked = !!p.enabled;
      $('proxy-killswitch-toggle').checked = !!p.kill_switch;
      // SOCKS5/HTTP only carries browser HTTP(S) (review https #13): the kill switch is a
      // WireGuard feature, so hide it unless the active protocol is WireGuard.
      const isWg = !p.protocol || String(p.protocol).toLowerCase() === 'wireguard';
      if ($('ks-row')) $('ks-row').classList.toggle('hidden', !isWg && !p.kill_switch);
      if ($('ks-proxy-note')) $('ks-proxy-note').classList.toggle('hidden', isWg);
      // While a Routing Mode change is still being saved, the page keeps showing the
      // user's latest choice instead of an older answer from the daemon.
      const savedMode = p.vpn_mode === 'include' ? 'include' : 'exclude';
      const modeSaver = state.vpnModeSaver;
      if (modeSaver) modeSaver.confirm(savedMode);
      state.vpnMode = modeSaver && modeSaver.pending ? modeSaver.wanted : savedMode;
      state.vpnIncludeUids = new Set((p.vpn_include_uids || []).map(Number));
      state.vpnExcludeUids = new Set((p.vpn_exclude_uids || []).map(Number));
      const wgWasOn = state.wgOn;
      state.wgOn = !!p.enabled && isWg;
      syncNoVpnUI();
      if (wgWasOn !== state.wgOn && state.apps && state.appsMode === 'exclude') renderExcludedApps(true);
      const vmRadio = document.querySelector(`input[name="proxy_vpn_mode"][value="${state.vpnMode}"]`);
      if (vmRadio) vmRadio.checked = true;
      $('vpn-include-count').textContent = state.vpnIncludeUids.size;
      $('chip-vpn-include-filter').classList.toggle('hidden', state.vpnMode !== 'include');

      const pRadio = document.querySelector(`input[name="proxy_protocol"][value="${p.protocol || 'wireguard'}"]`);
      if (pRadio) pRadio.checked = true;
      if (!formHeld('proxy')) {
        $('wg-config').value = p.wg_config || '';
        $('proxy-host').value = p.host || '';
        $('proxy-port').value = p.port || '';
        $('proxy-user').value = p.username || '';
        $('proxy-pass').value = p.password || '';
      }
      $('proxy-route-https').checked = p.route_https !== false;
      syncProxyPanels();
      renderWgPreview();
      if (typeof renderVpnScopeUI === 'function') renderVpnScopeUI();
    }
    state.proxyProfiles = Array.isArray(cfg.proxy_profiles) ? cfg.proxy_profiles : [];
    state.activeProxyId = cfg.active_proxy_id || '';
    // Auto-surface legacy single config as an in-memory profile if user had one configured
    if (!state.proxyProfiles.length && cfg.proxy && (cfg.proxy.wg_config || cfg.proxy.host)) {
      const meta = detectProfileMeta(cfg.proxy.protocol || 'wireguard', cfg.proxy.wg_config, cfg.proxy.host);
      state.proxyProfiles = [
        {
          id: 'default-1',
          name: meta.suggestedName,
          country: meta.country,
          flag: meta.flag,
          provider: meta.provider,
          protocol: cfg.proxy.protocol || 'wireguard',
          host: cfg.proxy.host || '',
          port: cfg.proxy.port || 1080,
          username: cfg.proxy.username || '',
          password: cfg.proxy.password || '',
          wg_config: cfg.proxy.wg_config || '',
        },
      ];
      state.activeProxyId = 'default-1';
    }
    renderProxyProfiles();
    if (cfg.proxy && (!state.status || !state.status.proxy)) updateProxyStatusUI(cfg.proxy);

    if (cfg.tuning && !formHeld('tuning')) {
      const tun = cfg.tuning;
      updateMtuDisplay(tun.wg_mtu ?? 1420);
      $('tuning-tcp-bbr').checked = tun.tcp_bbr !== false;
      $('tuning-tcp-fastopen').checked = tun.tcp_fastopen !== false;
      $('tuning-tcp-low-latency').checked = tun.tcp_low_latency !== false;
      $('tuning-block-ipv6').checked = tun.block_ipv6_on_v4_vpn !== false;
      $('tuning-dns-timeout').value = tun.dns_timeout_ms ?? 2500;
    }
  }

  function appAvatarHue(pkg) {
    let h = 0;
    for (let i = 0; i < pkg.length; i++) h = (h * 31 + pkg.charCodeAt(i)) % 360;
    return h;
  }

  function renderAppRowHTML(a, mode) {
    const label = a.label || a.package;
    const initial = (label.trim()[0] || '?').toUpperCase();
    const hue = appAvatarHue(a.package);
    const isExcl = mode === 'exclude';
    const checked = isExcl ? state.excludedUids.has(a.uid) : state.selectedUids.has(a.uid);
    const rowCls = checked ? (isExcl ? ' excluded-checked' : ' checked') : '';
    const dataAttr = isExcl ? `data-excl-uid="${Number(a.uid)}"` : `data-uid="${Number(a.uid)}"`;
    const iconUrl = appIconUrl(a.package);
    return `<label class="app-row${rowCls}">
      <input type="checkbox" ${dataAttr} ${checked ? 'checked' : ''}>
      <span class="app-ico-wrap">
        <img class="app-ico" src="${iconUrl}" loading="lazy" alt="" data-ico-fallback>
        <span class="app-avatar hidden" style="background:hsl(${hue},58%,32%)">${esc(initial)}</span>
      </span>
      <span class="app-info">
        <span class="app-label">${esc(label)}</span>
        <span class="app-sub">${pkgWrapHtml(a.package)} <span class="app-uid">· UID ${Number(a.uid)}</span></span>
      </span>
    </label>`;
  }

  // Keep the first package for shared UIDs, matching the original list order.
  const appsByUid = new Map();
  function indexApp(a) {
    a.searchText = [a.label || '', a.package, a.uid].join('\n').toLowerCase();
    if (!appsByUid.has(a.uid)) appsByUid.set(a.uid, a);
  }
  function matchesAppQuery(a, q) {
    return !q || a.searchText.includes(q);
  }

  state.appScope = 'user';

  function matchesAppScope(a) {
    if (state.appScope === 'all' || a.is_system === undefined) return true;
    return state.appScope === 'system' ? !!a.is_system : !a.is_system;
  }

  function countInstalledUids(uidSet) {
    if (!state.apps) return uidSet.size;
    const installed = appsByUid;
    let n = 0;
    uidSet.forEach((u) => { if (installed.has(u)) n++; });
    return n;
  }

  function countInstalledFirewall() {
    if (!state.apps) return state.firewallMap.size;
    const installed = appsByUid;
    let n = 0;
    state.firewallMap.forEach((_, u) => { if (installed.has(u)) n++; });
    return n;
  }

  function renderApps() {
    const el = $('app-list');
    if (!state.apps) {
      el.innerHTML = appPlaceholder();
      return;
    }
    const scoped = state.apps.filter(matchesAppScope);
    $('total-app-count').textContent = scoped.length;
    $('selected-app-count').textContent = countInstalledUids(state.selectedUids);
    const q = $('app-search').value.trim().toLowerCase();
    const filtered = scoped.filter((a) => {
      if (state.appFilter === 'selected' && !state.selectedUids.has(a.uid)) return false;
      return matchesAppQuery(a, q);
    });
    if (!filtered.length) {
      el.innerHTML = `<p class="empty">${esc(t('No matching apps found.'))}</p>`;
      return;
    }
    el.innerHTML = filtered.map((a) => renderAppRowHTML(a, 'mitm')).join('');
  }

  // Package name that may wrap after its dots (never cut off).
  function pkgWrapHtml(pkg) {
    return esc(pkg).replace(/\./g, '.<wbr>');
  }
  function renderAppIconHTML(a) {
    const label = a.label || a.package;
    const initial = (label.trim()[0] || '?').toUpperCase();
    const hue = appAvatarHue(a.package);
    const iconUrl = appIconUrl(a.package);
    return `<span class="app-ico-wrap">
      <img class="app-ico" src="${iconUrl}" loading="lazy" alt="" data-ico-fallback>
      <span class="app-avatar hidden" style="background:hsl(${hue},58%,32%)">${esc(initial)}</span>
    </span>
    <span class="app-info">
      <span class="app-label">${esc(label)}</span>
      <span class="app-sub">${pkgWrapHtml(a.package)} <span class="app-uid">· UID ${Number(a.uid)}</span></span>
    </span>`;
  }

  // Firewall rule: Wi-Fi / mobile / roaming-only / local network, optionally on a schedule
  // (sched_days bitmask Mon = bit 0, window in minutes; start == end = all day).
  function fwNormalize(r) {
    return {
      uid: Number(r.uid),
      block_wifi: !!r.block_wifi,
      block_mobile: !!r.block_mobile,
      block_roaming: !!r.block_roaming,
      block_lan: !!r.block_lan,
      sched_days: Number(r.sched_days || 0) & 127,
      sched_start: Math.min(1439, Number(r.sched_start || 0)),
      sched_end: Math.min(1439, Number(r.sched_end || 0)),
    };
  }
  const fwBlocksAny = (r) => !!(r && (r.block_wifi || r.block_mobile || r.block_roaming || r.block_lan));
  const fwHHMM = (m) => `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;
  const fwMin = (v) => { const [h, m] = String(v || '0:0').split(':').map(Number); return Math.min(1439, (h || 0) * 60 + (m || 0)); };
  function fwDayNames() {
    // Mon … Sun in the UI language (2024-01-01 was a Monday).
    let fmt;
    try { fmt = new Intl.DateTimeFormat(document.documentElement.lang || undefined, { weekday: 'narrow' }); } catch (_) { fmt = null; }
    return [0, 1, 2, 3, 4, 5, 6].map((i) => (fmt ? fmt.format(new Date(2024, 0, 1 + i)) : 'MTWTFSS'[i]));
  }
  function fwScheduleLabel(r) {
    if (!r.sched_days) return '';
    const names = fwDayNames();
    const days = r.sched_days === 127 ? t('Every day') : r.sched_days === 31 ? t('Weekdays') : r.sched_days === 96 ? t('Weekend')
      : names.filter((_, i) => r.sched_days & (1 << i)).join(' ');
    const win = r.sched_start === r.sched_end ? t('All day') : `${fwHHMM(r.sched_start)}–${fwHHMM(r.sched_end)}`;
    return `${days} · ${win}`;
  }
  // Firewall edits go out as per-app `firewall_set` ops, so rules the daemon added since
  // the last load (new apps blocked automatically) are never overwritten. uid -> rule
  // before the first unsaved edit (null: none), used to roll back a failed save.
  let fwPending = new Map();
  function fwSetRule(uid, patch) {
    const cur = state.firewallMap.get(uid) || fwNormalize({ uid });
    if (!fwPending.has(uid)) fwPending.set(uid, state.firewallMap.get(uid) || null);
    const next = fwNormalize({ ...cur, ...patch, uid });
    if (!fwBlocksAny(next)) state.firewallMap.delete(uid);
    else state.firewallMap.set(uid, next);
    return next;
  }
  // Focus mode (v1.0.147): the apps marked "Focus" lose Wi-Fi and mobile data for a while
  // ("Focus now", at most a day) or at set times. iptables.sh applies it with the firewall.
  function focusState() {
    return state.focus || { uids: [], sched_days: 0, sched_start: 0, sched_end: 0, until: 0 };
  }
  function focusHas(uid) {
    return focusState().uids.includes(Number(uid));
  }
  function focusNowOn() {
    return focusState().until * 1000 > Date.now();
  }
  function focusSchedOn() {
    const f = focusState();
    if (!f.sched_days) return false;
    const d = new Date();
    const dow = (d.getDay() + 6) % 7;
    if (!(f.sched_days & (1 << dow))) return false;
    const m = d.getHours() * 60 + d.getMinutes();
    if (f.sched_start === f.sched_end) return true;
    return f.sched_start < f.sched_end ? m >= f.sched_start && m < f.sched_end : m >= f.sched_start || m < f.sched_end;
  }
  function renderFocus() {
    const box = $('fw-focus');
    if (!box) return;
    const f = focusState();
    const nowOn = focusNowOn();
    const n = f.uids.length;
    let txt;
    if (!n) txt = t('Mark apps with Focus in the list below.');
    else {
      let st;
      if (nowOn) {
        const time = new Date(f.until * 1000).toLocaleTimeString(document.documentElement.lang || undefined, { hour: '2-digit', minute: '2-digit' });
        st = t('On until {time}', { time });
      } else st = focusSchedOn() ? t('On by schedule') : t('Off');
      txt = `${st} · ${t('{n} apps', { n })}`;
    }
    $('focus-status').textContent = txt;
    box.classList.toggle('focus-active', !!n && (nowOn || focusSchedOn()));
    $('focus-stop').classList.toggle('hidden', !nowOn);
    const sched = !!f.sched_days;
    $('focus-sched-on').checked = sched;
    $('focus-sched').classList.toggle('hidden', !sched);
    const names = fwDayNames();
    $('focus-days').innerHTML = names.map((nm, i) => `<button type="button" class="fw-day${f.sched_days & (1 << i) ? ' on' : ''}" data-focus-day="${i}" aria-pressed="${!!(f.sched_days & (1 << i))}">${esc(nm)}</button>`).join('');
    if (document.activeElement !== $('focus-start')) $('focus-start').value = fwHHMM(f.sched_start);
    if (document.activeElement !== $('focus-end')) $('focus-end').value = fwHHMM(f.sched_end);
  }
  // The app rows only show the Focus mark: redraw the rows whose mark changed.
  function renderFocusRows(a, b) {
    if (!state.apps || state.appsMode !== 'firewall') return;
    const sa = new Set(a);
    const sb = new Set(b);
    [...sa].filter((u) => !sb.has(u)).concat([...sb].filter((u) => !sa.has(u))).forEach(renderFirewallRow);
  }
  async function saveFocus(patch, okMsg) {
    const prev = { ...focusState(), uids: [...focusState().uids] };
    state.focus = { ...prev, ...patch };
    renderFocus();
    renderFocusRows(prev.uids, focusState().uids);
    try {
      await savePartialConfig({ focus_mode: state.focus }, okMsg);
    } catch (err) {
      const failed = focusState().uids;
      state.focus = prev;
      renderFocus();
      renderFocusRows(failed, prev.uids);
      toast(t('Firewall save failed: {msg}', { msg: err.message }));
    }
  }

  function renderFwDetail(a, r) {
    const names = fwDayNames();
    const sched = !!r.sched_days;
    const opt = (key, label, hint) => `<label class="fw-opt">
        <span class="fw-opt-text"><strong>${esc(label)}</strong><span class="muted small">${esc(hint)}</span></span>
        <span class="switch switch-sm"><input type="checkbox" role="switch" data-fw-opt="${key}" data-uid="${Number(a.uid)}"${r[key] ? ' checked' : ''}><span class="slider"></span></span>
      </label>`;
    return `<div class="fw-detail" data-fw-detail="${Number(a.uid)}">
      <div class="fw-group-title">${esc(t('Block'))}</div>
      ${opt('block_wifi', t('Wi-Fi'), t('No internet over Wi-Fi'))}
      ${opt('block_mobile', t('Mobile data'), t('No internet over mobile data'))}
      ${opt('block_roaming', t('Only while roaming'), t('Mobile data is blocked abroad only'))}
      ${opt('block_lan', t('Local network'), t('Router, printers and other devices; DNS keeps working'))}
      <div class="fw-group-title">${esc(t('Schedule'))}</div>
      <label class="fw-opt">
        <span class="fw-opt-text"><strong>${esc(t('Only at set times'))}</strong><span class="muted small">${esc(t('Outside these times the app is not blocked'))}</span></span>
        <span class="switch switch-sm"><input type="checkbox" role="switch" data-fw-sched-on="${Number(a.uid)}"${sched ? ' checked' : ''}><span class="slider"></span></span>
      </label>
      <div class="fw-sched${sched ? '' : ' hidden'}">
        <div class="fw-days">${names.map((n, i) => `<button type="button" class="fw-day${r.sched_days & (1 << i) ? ' on' : ''}" data-fw-day="${i}" data-uid="${Number(a.uid)}" aria-pressed="${!!(r.sched_days & (1 << i))}">${esc(n)}</button>`).join('')}</div>
        <div class="fw-times">
          <label>${esc(t('From'))} <input type="time" data-fw-time="sched_start" data-uid="${Number(a.uid)}" value="${fwHHMM(r.sched_start)}"></label>
          <label>${esc(t('To'))} <input type="time" data-fw-time="sched_end" data-uid="${Number(a.uid)}" value="${fwHHMM(r.sched_end)}"></label>
        </div>
      </div>
    </div>`;
  }

  // App lists keep the HTML of each row they drew, so a chip tap redraws one row (focus stays
  // on the tapped control) and a config reload that changes nothing leaves the DOM alone.
  function listFocusKey(el) {
    const a = document.activeElement;
    if (!a || a === el || !el.contains(a)) return null;
    const attrs = [...a.attributes].filter((x) => x.name.startsWith('data-'));
    if (!attrs.length) return null;
    return a.tagName.toLowerCase() + attrs.map((x) => `[${x.name}="${String(x.value).replace(/["\\]/g, '\\$&')}"]`).join('');
  }
  function restoreListFocus(el, key) {
    if (!key) return;
    const n = el.querySelector(key);
    if (n && document.activeElement !== n) {
      try { n.focus({ preventScroll: true }); } catch (_) { n.focus(); }
    }
  }
  // view = { html, rows: [row HTML], apps: [app per row] } of what `el` shows now.
  function writeAppList(el, view, rows, apps, keep) {
    const html = rows.join('');
    if (keep && view.html === html && el.childElementCount === rows.length) return;
    const key = listFocusKey(el);
    el.innerHTML = html;
    view.html = html;
    view.rows = rows;
    view.apps = apps;
    restoreListFocus(el, key);
  }
  function writeAppListEmpty(el, view, html, keep) {
    if (keep && view.html === html) return;
    el.innerHTML = html;
    view.html = html;
    view.rows = null;
    view.apps = null;
  }
  // Redraws the rows of `uid` only; false when the whole list has to be drawn instead.
  function patchAppListRows(el, view, uid, visible, rowHtml) {
    if (!view.rows || el.childElementCount !== view.rows.length) return false;
    const idx = [];
    view.apps.forEach((a, i) => { if (a.uid === uid) idx.push(i); });
    if (!idx.length || !idx.every((i) => visible(view.apps[i]))) return false;
    const key = listFocusKey(el);
    idx.forEach((i) => {
      const next = rowHtml(view.apps[i]);
      if (next === view.rows[i]) return;
      el.children[i].outerHTML = next;
      view.rows[i] = next;
    });
    view.html = view.rows.join('');
    restoreListFocus(el, key);
    return true;
  }

  const fwView = { html: null, rows: null, apps: null };
  function fwAppVisible(a, q) {
    if (!matchesAppScope(a)) return false;
    if (state.fwFilter === 'blocked' && !fwBlocksAny(state.firewallMap.get(a.uid))) return false;
    return matchesAppQuery(a, q);
  }
  function fwItemHTML(a) {
    const r = state.firewallMap.get(a.uid) || fwNormalize({ uid: a.uid });
    const wifiOn = !!r.block_wifi;
    const mobOn = !!r.block_mobile;
    const open = state.fwOpenUid === a.uid;
    const tags = [
      r.block_roaming ? `<span class="fw-tag">${esc(t('Roaming'))}</span>` : '',
      r.block_lan ? `<span class="fw-tag">${esc(t('LAN'))}</span>` : '',
      r.sched_days ? `<span class="fw-tag fw-tag-time">${esc(fwScheduleLabel(r))}</span>` : '',
    ].join('');
    const name = a.label || a.package || `UID ${Number(a.uid)}`;
    return `<div class="fw-item${open ? ' open' : ''}"><div class="app-row${fwBlocksAny(r) ? ' excluded-checked' : ''}">
          ${renderAppIconHTML(a)}
          <div class="fw-toggles" role="group" aria-label="${esc(name)}">
            <button type="button" class="fw-chip${wifiOn ? ' fw-on' : ''}" data-fw-wifi="${Number(a.uid)}" aria-pressed="${!!wifiOn}" aria-label="${esc(t('Block Wi-Fi for {app}', { app: name }))}">${esc(t('Wi-Fi'))}</button>
            <button type="button" class="fw-chip${mobOn ? ' fw-on' : ''}" data-fw-mobile="${Number(a.uid)}" aria-pressed="${!!mobOn}" aria-label="${esc(t('Block mobile data (5G) for {app}', { app: name }))}">5G</button>
            <button type="button" class="fw-chip${focusHas(a.uid) ? ' focus-on' : ''}" data-fw-focus="${Number(a.uid)}" aria-pressed="${focusHas(a.uid)}" aria-label="${esc(t('Focus mode for {app}', { app: name }))}">${esc(t('Focus'))}</button>
            <button type="button" class="fw-more" data-fw-more="${Number(a.uid)}" aria-expanded="${open}" aria-label="${esc(t('More firewall options'))}">${open ? '▴' : '▾'}</button>
          </div>
        </div>${tags ? `<div class="fw-tags">${tags}</div>` : ''}${open ? renderFwDetail(a, r) : ''}</div>`;
  }
  function fwUpdateCounts() {
    const fwCnt = countInstalledFirewall();
    $('fw-blocked-chip').textContent = fwCnt;
    $('fw-tab-count').textContent = fwCnt;
    $('fw-count-badge').textContent = fwCnt;
  }

  // keep: leave the list as it is when it would come out the same (config reloads).
  function renderFirewallApps(keep) {
    const el = $('fw-list');
    if (!el) return;
    keep = keep === true;
    if (!state.apps) {
      writeAppListEmpty(el, fwView, appPlaceholder(), keep);
      return;
    }
    const scoped = state.apps.filter(matchesAppScope);
    $('fw-total-count').textContent = scoped.length;
    fwUpdateCounts();
    const q = $('fw-search').value.trim().toLowerCase();
    const filtered = scoped.filter((a) => fwAppVisible(a, q));
    if (!filtered.length) {
      writeAppListEmpty(el, fwView, `<p class="empty">${esc(t('No matching apps found.'))}</p>`, keep);
      return;
    }
    writeAppList(el, fwView, filtered.map(fwItemHTML), filtered, keep);
  }
  // One app changed (chip tap, options): redraw its row only.
  function renderFirewallRow(uid) {
    const el = $('fw-list');
    if (!el) return;
    const q = $('fw-search').value.trim().toLowerCase();
    if (!state.apps || !patchAppListRows(el, fwView, uid, (a) => fwAppVisible(a, q), fwItemHTML)) {
      renderFirewallApps();
      return;
    }
    fwUpdateCounts();
  }

  const exclView = { html: null, rows: null, apps: null };
  function exclAppVisible(a, q) {
    if (!matchesAppScope(a)) return false;
    if (state.exclFilter === 'excluded' && !state.excludedUids.has(a.uid)) return false;
    if (state.exclFilter === 'gaming' && !state.gamingUids.has(a.uid)) return false;
    if (state.exclFilter === 'dns' && !state.dnsDirectUids.has(a.uid)) return false;
    if (state.exclFilter === 'vpn' && !state.vpnIncludeUids.has(a.uid)) return false;
    if (state.exclFilter === 'novpn' && !state.vpnExcludeUids.has(a.uid)) return false;
    return matchesAppQuery(a, q);
  }
  function exclItemHTML(a) {
    const showVpn = state.vpnMode === 'include';
    const showNoVpn = noVpnAvailable();
    const isExcl = state.excludedUids.has(a.uid);
    const isGame = state.gamingUids.has(a.uid);
    const isDns = state.dnsDirectUids.has(a.uid);
    const isVpn = state.vpnIncludeUids.has(a.uid);
    const name = a.label || a.package || `UID ${Number(a.uid)}`;
    return `<div class="app-row${isExcl ? ' excluded-checked' : ''}">
          <input type="checkbox" data-excl-uid="${Number(a.uid)}" ${isExcl ? 'checked' : ''} aria-label="${esc(t('Bypass {app}', { app: name }))}">
          ${renderAppIconHTML(a)}
          <div class="fw-toggles" role="group" aria-label="${esc(name)}">
            <button type="button" class="fw-chip${isGame ? ' game-on' : ''}" data-game-uid="${Number(a.uid)}" aria-pressed="${!!isGame}" aria-label="${esc(t('Game bypass for {app}', { app: name }))}">${esc(t('Game'))}</button>
            <button type="button" class="fw-chip${isDns ? ' game-on' : ''}" data-dnsdirect-uid="${Number(a.uid)}" aria-pressed="${!!isDns}" aria-label="${esc(t('Direct DNS for {app}', { app: name }))}" title="${esc(t('Its own DNS goes straight to the network'))}">DNS</button>
            ${showVpn ? `<button type="button" class="fw-chip${isVpn ? ' vpn-on' : ''}" data-vpn-uid="${Number(a.uid)}" aria-pressed="${!!isVpn}" aria-label="${esc(t('VPN for {app}', { app: name }))}">VPN</button>` : ''}
            ${showNoVpn && !isExcl ? `<button type="button" class="fw-chip${state.vpnExcludeUids.has(a.uid) ? ' vpn-on' : ''}" data-novpn-uid="${Number(a.uid)}" aria-pressed="${state.vpnExcludeUids.has(a.uid)}" aria-label="${esc(t('No VPN for {app}', { app: name }))}">${esc(t('No VPN'))}</button>` : ''}
          </div>
        </div>`;
  }
  function exclUpdateCounts() {
    const exclCnt = countInstalledUids(state.excludedUids);
    $('excluded-app-count').textContent = exclCnt;
    $('excluded-tab-count').textContent = exclCnt;
    $('settings-excluded-pill').textContent = exclCnt;
    $('gaming-app-count').textContent = countInstalledUids(state.gamingUids);
    $('dns-direct-count').textContent = countInstalledUids(state.dnsDirectUids);
    $('vpn-include-count').textContent = countInstalledUids(state.vpnIncludeUids);
  }

  function exclHasChoice(uid) {
    return state.excludedUids.has(uid) || state.gamingUids.has(uid) || state.dnsDirectUids.has(uid)
      || (state.vpnMode === 'include' && state.vpnIncludeUids.has(uid))
      || (noVpnAvailable() && state.vpnExcludeUids.has(uid));
  }
  // keep: leave the list as it is when it would come out the same (config reloads).
  function renderExcludedApps(keep) {
    const el = $('excl-list');
    keep = keep === true;
    if (!state.apps) {
      writeAppListEmpty(el, exclView, appPlaceholder(), keep);
      return;
    }
    const scoped = state.apps.filter(matchesAppScope);
    $('excl-total-count').textContent = scoped.length;
    exclUpdateCounts();
    $('chip-vpn-include-filter').classList.toggle('hidden', state.vpnMode !== 'include');
    syncNoVpnUI();

    const q = $('excl-search').value.trim().toLowerCase();
    const filtered = scoped.filter((a) => exclAppVisible(a, q));
    if (state.exclFilter === 'all') {
      if (!keep || !state.exclPinned) state.exclPinned = new Set(scoped.filter((a) => exclHasChoice(a.uid)).map((a) => a.uid));
      const pinned = state.exclPinned;
      // Stable sort: apps with a choice first, each group in its usual order.
      if (pinned.size) filtered.sort((a, b) => (pinned.has(b.uid) ? 1 : 0) - (pinned.has(a.uid) ? 1 : 0));
    }
    if (!filtered.length) {
      writeAppListEmpty(el, exclView, `<p class="empty">${esc(t('No matching apps found.'))}</p>`, keep);
      return;
    }
    writeAppList(el, exclView, filtered.map(exclItemHTML), filtered, keep);
  }
  // One app changed (chip tap): redraw its row only.
  function renderExcludedRow(uid) {
    const el = $('excl-list');
    if (!el) return;
    const q = $('excl-search').value.trim().toLowerCase();
    if (!state.apps || !patchAppListRows(el, exclView, uid, (a) => exclAppVisible(a, q), exclItemHTML)) {
      renderExcludedApps();
      return;
    }
    exclUpdateCounts();
    syncNoVpnUI();
  }

  // WireGuard-only exclude (v1.0.130): in Exclude mode with WireGuard on, "No VPN" keeps an
  // app out of the tunnel while IHateAds keeps filtering it (Bypass also skips all filtering).
  function noVpnAvailable() {
    return state.wgOn && state.vpnMode !== 'include';
  }

  function syncNoVpnUI() {
    const on = noVpnAvailable();
    const chip = $('chip-novpn-filter');
    if (chip) chip.classList.toggle('hidden', !on);
    if ($('novpn-count')) $('novpn-count').textContent = countInstalledUids(state.vpnExcludeUids);
    if ($('novpn-hint')) $('novpn-hint').classList.toggle('hidden', !on);
    if (!on && state.exclFilter === 'novpn') {
      state.exclFilter = 'all';
      document.querySelectorAll('[data-excl-filter]').forEach((c) => c.classList.toggle('active', c.dataset.exclFilter === 'all'));
    }
  }

  function setPressedOption(button, active) {
    button.classList.toggle('active', active);
    button.setAttribute('aria-pressed', String(active));
  }

  function switchAppsMode(mode) {
    state.appsMode = mode;
    state.exclPinned = null;
    $('apps-pane-mitm').classList.toggle('hidden', mode !== 'mitm');
    $('apps-pane-firewall').classList.toggle('hidden', mode !== 'firewall');
    $('apps-pane-exclude').classList.toggle('hidden', mode !== 'exclude');
    $('apps-mode-bar')
      .querySelectorAll('[data-apps-mode]')
      .forEach((b) => setPressedOption(b, b.dataset.appsMode === mode));
    renderAppPane();
  }

  function renderAppPane() {
    // Inactive lists can contain hundreds of rows. Build them only when opened.
    if (state.appsMode === 'exclude') renderExcludedApps(true);
    else if (state.appsMode === 'firewall') renderFirewallApps(true);
    else renderApps();
  }

  const BUILTIN_US_IDS = new Set([
    'empty-ad-collapser',
    'instagram-web-unlock',
    'youtube-clean',
    'yt-shorts-hider',
    'reddit-nag-remover',
    'twitter-x-clean',
    'facebook-clean',
    'quora-medium-unblock',
    'scroll-unlock',
    'adguard-extra',
    'adguard-popup-blocker',
    'adguard-disable-amp',
  ]);
  // Text typed in a script's editor or "off on site" field survives re-renders (another
  // save, a reload, the background sync); key `${script id}:${field}`.
  const usDrafts = new Map();
  const US_DRAFT_FIELDS = [['dom', 'data-us-editdom'], ['code', 'data-us-editcode'], ['off', 'data-us-offin']];
  function usDraftKey(input) {
    const box = input.closest('[data-us-opts-for]');
    const f = box && US_DRAFT_FIELDS.find(([, attr]) => input.hasAttribute(attr));
    return f ? `${box.dataset.usOptsFor}:${f[0]}` : null;
  }
  function usRestoreDrafts(el, focusKey, caret) {
    el.querySelectorAll('[data-us-opts-for]').forEach((box) => {
      US_DRAFT_FIELDS.forEach(([field, attr]) => {
        const input = box.querySelector(`[${attr}]`);
        const key = `${box.dataset.usOptsFor}:${field}`;
        if (!input || !usDrafts.has(key)) return;
        input.value = usDrafts.get(key);
        if (field !== 'off') { const d = input.closest('details'); if (d) d.open = true; }
        if (key === focusKey) {
          input.focus();
          try { input.setSelectionRange(caret, caret); } catch {}
        }
      });
    });
  }
  $('userscripts-list')?.addEventListener('input', (e) => {
    const key = usDraftKey(e.target);
    if (key) usDrafts.set(key, e.target.value);
  });

  function renderUserScripts() {
    const el = $('userscripts-list');
    const pill = $('userscripts-count-pill');
    if (!el || !pill) return;
    const list = state.userscripts || [];
    const active = list.filter((u) => u.enabled).length;
    pill.textContent = t('{on}/{total} active', { on: active, total: list.length });
    pill.className = active ? 'badge badge-glow' : 'badge';
    if (!list.length) {
      el.innerHTML = `<p class="empty">${esc(t('No UserScripts configured.'))}</p>`;
      renderDiscoverUserScripts();
      return;
    }
    const focused = document.activeElement && el.contains(document.activeElement) ? document.activeElement : null;
    const focusKey = focused ? usDraftKey(focused) : null;
    const caret = focused && typeof focused.selectionStart === 'number' ? focused.selectionStart : 0;
    el.innerHTML = list
      .map((u, idx) => {
        const isBuiltin = !!u.builtin || BUILTIN_US_IDS.has(u.id);
        const domains = (u.domains || []).slice(0, 4);
        const domChips = domains.map((d) => `<span class="badge badge-proto">${esc(d === '*' ? t('All Sites') : d)}</span>`).join('');
        const extra = (u.domains || []).length > 4 ? `<span class="badge">+${u.domains.length - 4}</span>` : '';
        const remote = !!u.source_url;
        const verified = remote && u.source && u.source !== 'Custom URL';
        const srcChip = remote
          ? `<span class="badge ${verified ? 'badge-verified' : 'badge-proto'}">${verified ? '✓ ' : ''}${esc(u.source || t('Remote'))}</span>`
          : '';
        const verChip = remote
          ? (u.version
              ? `<span class="badge">v${esc(u.version)}</span>`
              : `<span class="badge badge-warn">${esc(u.enabled ? t('Downloading…') : t('Not downloaded'))}</span>`)
          : '';
        return `<div class="list-item">
          <div class="list-info">
            <div class="list-name">${esc(u.name || u.id)}</div>
            <div class="log-meta">${srcChip}${verChip}${remote ? '' : domChips + extra}</div>
          </div>
          <div class="list-actions">
            <button type="button" class="btn btn-icon us-opts-btn${usOptsOpen.has(u.id) ? ' active' : ''}" data-us-opts="${idx}" aria-expanded="${usOptsOpen.has(u.id)}" aria-label="${esc(t('Script options'))}">${TUNE_SVG}</button>
            <label class="switch switch-sm">
              <input type="checkbox" role="switch" aria-label="${esc(u.name || u.id)}" data-us-toggle="${idx}" ${u.enabled ? 'checked' : ''}>
              <span class="slider"></span>
            </label>
            ${
              !isBuiltin
                ? `<button type="button" class="btn btn-danger btn-icon" data-us-del="${idx}" aria-label="${esc(t('Delete UserScript'))}">${TRASH_SVG}</button>`
                : ''
            }
          </div>
        </div>${usOptsOpen.has(u.id) ? renderUsOpts(u, idx) : ''}`;
      })
      .join('');
    usRestoreDrafts(el, focusKey, caret);
    renderDiscoverUserScripts();
  }

  // Per-script options, shown under the script's row.
  function renderUsOpts(u, idx) {
    const opt = (key, title, desc) => `<label class="us-opt">
        <span class="us-opt-text"><span class="us-opt-title">${esc(title)}</span><span class="setting-desc">${esc(desc)}</span></span>
        <span class="switch switch-sm"><input type="checkbox" role="switch" data-us-opt="${key}" data-us-idx="${idx}" ${u[key] ? 'checked' : ''}><span class="slider"></span></span>
      </label>`;
    const errs = usErrors[u.id] || [];
    const errRows = errs
      .slice(0, 5)
      .map((e) => `<div class="us-err"><div class="us-err-meta">${esc(fmtWhen(e.time))} · ${esc(e.host || '')}${e.count > 1 ? ` · ×${e.count}` : ''}</div><div class="us-err-msg">${esc(e.message)}</div></div>`)
      .join('');
    const errBlock = `<div class="us-errs">
        <div class="us-errs-head"><span class="us-opt-title">${esc(t('Recent errors'))}</span>${errs.length ? `<button type="button" class="btn btn-xs" data-us-errclear="${esc(u.id)}">${esc(t('Clear'))}</button>` : ''}</div>
        ${errRows || `<div class="setting-desc">${esc(t('No errors since the daemon started.'))}</div>`}
      </div>`;
    const off = u.disabled_sites || [];
    const offBlock = `<div class="us-off">
        <span class="us-opt-title">${esc(t('Off on these sites'))}</span>
        <div class="us-off-chips">${off.map((h, i) => `<span class="badge us-off-chip">${esc(h)}<button type="button" class="us-chip-x" data-us-offdel="${idx}:${i}" aria-label="${esc(t('Remove'))}">×</button></span>`).join('') || `<span class="setting-desc">${esc(t('Runs on every site it matches.'))}</span>`}</div>
        <div class="us-off-add"><input type="text" class="us-off-input" data-us-offin="${idx}" placeholder="example.com" aria-label="${esc(t('Off on these sites'))}" autocapitalize="off" spellcheck="false"><button type="button" class="btn btn-xs" data-us-offadd="${idx}">${esc(t('Add'))}</button></div>
      </div>`;
    const m = usMeta[u.id];
    const grants = m ? (m.grants || []).filter((g) => g && g !== 'none') : [];
    const metaBlock = m
      ? `<div class="us-meta">
          ${m.version ? `<div><span class="us-meta-k">${esc(t('Version'))}</span> ${esc(m.version)}</div>` : ''}
          <div><span class="us-meta-k">${esc(t('Runs on'))}</span> ${esc(usList(m.sites, t('All sites')))}</div>
          <div><span class="us-meta-k">${esc(t('Permissions'))}</span> ${esc(usList(grants, t('None')))}</div>
          <div><span class="us-meta-k">${esc(t('Connects to'))}</span> ${esc(usList(m.connects, t('Only the site it runs on')))}</div>
        </div>`
      : '';
    const editBlock = u.source_url
      ? ''
      : `<details class="us-edit"><summary class="us-opt-title">${esc(t('Edit script'))}</summary>
          <input type="text" class="us-edit-domains" data-us-editdom="${idx}" aria-label="${esc(t('Domains'))}" value="${esc((u.domains || []).join(', '))}" placeholder="${esc(t('Domains (comma-separated, or *)'))}">
          <textarea class="us-edit-code" data-us-editcode="${idx}" aria-label="${esc(t('Edit script'))}" rows="8" spellcheck="false">${esc(u.code || '')}</textarea>
          <button type="button" class="btn btn-primary btn-xs" data-us-editsave="${idx}">${esc(t('Save'))}</button>
        </details>`;
    return `<div class="us-opts" data-us-opts-for="${esc(u.id)}">
      ${metaBlock}
      ${opt('mobile_hosts', t('Mobile sites'), t('Also run on the m. and mobile. versions of the sites this script names.'))}
      ${opt('desktop_mode', t('Desktop mode'), t('Load the sites this script names as the desktop site.'))}
      ${u.source_url ? opt('allow_html', t('Allow HTML on strict sites'), t('For scripts that stop on YouTube or Google. Relaxes that page\'s Trusted Types protection while the script runs.')) : ''}
      ${offBlock}
      ${editBlock}
      ${u.source_url ? errBlock : ''}
    </div>`;
  }

  const POPULAR_USERSCRIPTS = [
    {
      id: 'pop-bypass-shortlinks',
      name: 'Bypass All Shortlinks',
      source: 'GreasyFork',
      url: 'https://update.greasyfork.org/scripts/431691/Bypass%20All%20Shortlinks.user.js',
      desc: () => t('Skip link shorteners & countdowns automatically.'),
    },
    {
      id: 'pop-enable-copy',
      name: 'Enable Right-Click & Copy',
      source: 'GreasyFork',
      url: 'https://update.greasyfork.org/scripts/23772/Absolute%20Enable%20Right%20Click%20%26%20Copy.user.js',
      desc: () => t('Restore copy, paste & text selection on locked sites.'),
    },
    {
      id: 'pop-return-yt-dislike',
      name: 'Return YouTube Dislike',
      source: 'GitHub',
      url: 'https://raw.githubusercontent.com/Anarios/return-youtube-dislike/main/Extensions/UserScript/Return%20Youtube%20Dislike.user.js',
      desc: () => t('Show dislike counts on YouTube.'),
    },
    {
      id: 'pop-pagetual',
      name: 'Pagetual (Auto Pager)',
      source: 'GreasyFork',
      url: 'https://update.greasyfork.org/scripts/438684/Pagetual.user.js',
      desc: () => t('Auto-load next pages seamlessly while scrolling.'),
    },
    {
      id: 'pop-html5-speed',
      name: 'HTML5 Video Speed Controller',
      source: 'GreasyFork',
      url: 'https://update.greasyfork.org/scripts/381682/HTML5%E8%A7%86%E9%A2%91%E6%92%AD%E6%94%BE%E5%99%A8%E5%A2%9E%E5%BC%BA%E8%84%9A%E6%9C%AC.user.js',
      desc: () => t('Speed & playback controls for web videos.'),
    },
    {
      id: 'pop-google-hit-hider',
      name: 'Google Hit Hider',
      source: 'GreasyFork',
      url: 'https://update.greasyfork.org/scripts/1682/Google%20Hit%20Hider%20by%20Domain%20%28Search%20Filter%20Block%20Sites%29.user.js',
      desc: () => t('Hide unwanted domains from search results.'),
    },
  ];

  function renderDiscoverUserScripts() {
    const el = $('us-discover-list');
    if (!el) return;
    const installedUrls = new Set((state.userscripts || []).map((u) => u.source_url).filter(Boolean));
    el.innerHTML = POPULAR_USERSCRIPTS.map((s) => {
      const installed = installedUrls.has(s.url);
      return `<div class="list-item us-discover-row">
        <div class="list-info">
          <div class="list-name">${esc(s.name)}</div>
          <div class="us-discover-desc">${esc(typeof s.desc === 'function' ? s.desc() : t(s.desc))}</div>
          <div class="log-meta"><span class="badge badge-verified">✓ ${esc(s.source)}</span></div>
        </div>
        <div class="list-actions">
          ${
            installed
              ? `<span class="badge badge-verified">${esc(t('✓ Installed'))}</span>`
              : `<button type="button" class="btn btn-primary btn-xs" data-us-discover="${esc(s.id)}">${esc(t('Install'))}</button>`
          }
        </div>
      </div>`;
    }).join('');
  }

  let lastLogsSig = '';
  let logsScrollPaused = false;
  let logsPendingRender = false;

  // Domains whose Block/Allow is still saving: their row button stays disabled across
  // re-renders, so a second tap cannot undo the rule straight away.
  const pendingRules = new Set();
  function renderLogs() {
    renderLogSummary();
    const el = $('log-list');
    const q = $('log-search').value.trim().toLowerCase();
    const filtered = state.logs.filter((l) => {
      if (state.logApp && String(l.uid || '') !== state.logApp) return false;
      if (state.logFilter === 'blocked' && !l.blocked) return false;
      if (state.logFilter === 'cached' && (!l.cached || l.blocked)) return false;
      if (state.logFilter === 'allowed' && (l.blocked || l.cached)) return false;
      if (!q) return true;
      return (
        (l.domain || '').toLowerCase().includes(q) ||
        (l.kind || '').toLowerCase().includes(q) ||
        (l.url || '').toLowerCase().includes(q) ||
        (l.uid ? appInfo(l.uid).label.toLowerCase().includes(q) : false)
      );
    });
    const first = filtered[0];
    const last = filtered[filtered.length - 1];
    const liveOn = !!$('logs-autorefresh')?.checked;
    const userBlock = new Set((state.config && state.config.custom_block) || []);
    const userAllow = new Set((state.config && state.config.custom_allow) || []);
    const selOn = !!state.logSelect;
    const sel = state.logSel || new Set();
    const sig = `${selOn ? `sel:${sel.size}:${[...sel].join(',').length}` : ''}|${userBlock.size}:${userAllow.size}:${[...userBlock].slice(-1)}:${[...userAllow].slice(-1)}|${liveOn}|${state.logFilter}|${state.logApp}|${state.logGroup}|${q}|${filtered.length}|${first ? `${first.timestamp}:${first.domain}:${first.blocked}` : ''}|${last ? `${last.timestamp}:${last.domain}:${last.blocked}` : ''}`;
    if (sig === lastLogsSig) return;
    lastLogsSig = sig;
    if (!filtered.length) {
      state.logVisibleDomains = [];
      el.innerHTML = `<p class="empty">${esc(!liveOn && !state.logs.length ? t('Query logging is OFF — toggle Live ON to capture new queries.') : (state.logs.length ? t('No entries match this filter.') : t('No queries yet. Open any app or site and they appear here live.')))}</p>`;
      return;
    }
    // Collapse consecutive identical queries (same domain + verdict) into one row with a ×N count;
    // with "Merge same domains" on (issue #15) every entry of a domain is one row.
    const rows = [];
    if (state.logGroup) {
      const byDom = new Map();
      for (const l of filtered) {
        const key = `${l.domain}|${l.kind || 'dns'}`;
        const g = byDom.get(key);
        if (g) {
          g._n += 1;
          if (l.blocked) g._b += 1;
          if (l.uid) g._uids.add(l.uid);
          continue;
        }
        const row = { ...l, _n: 1, _b: l.blocked ? 1 : 0, _uids: new Set(l.uid ? [l.uid] : []) };
        byDom.set(key, row);
        rows.push(row);
      }
      rows.splice(150);
    } else {
      for (const l of filtered) {
        if (rows.length >= 150) break;
        const prev = rows[rows.length - 1];
        if (prev && prev.domain === l.domain && prev.blocked === l.blocked && !!prev.cached === !!l.cached && (prev.kind || '') === (l.kind || '') && prev.uid === l.uid) {
          prev._n += 1;
          continue;
        }
        rows.push({ ...l, _n: 1, _uids: new Set(l.uid ? [l.uid] : []) });
      }
    }
    state.logVisibleDomains = [...new Set(rows.map((l) => l.domain))];
    el.innerHTML = rows
      .map((l) => {
        // A rule the user just added wins over what this (older) log entry recorded.
        const ruled = userBlock.has(l.domain) ? 'block' : userAllow.has(l.domain) ? 'allow' : '';
        const isBlocked = ruled ? ruled === 'block' : l.blocked;
        const st = isBlocked ? 'blocked' : !ruled && l.cached ? 'cached' : 'allowed';
        const stTxt = esc(ruled ? (ruled === 'block' ? t('Blocked by you') : t('Allowed by you')) : l.blocked ? t('Blocked') : l.cached ? t('Cached') : t('Allowed'));
        const ICO_CHECK = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg>';
        const ICO_BLOCK = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zM4 12c0-4.42 3.58-8 8-8 1.85 0 3.55.63 4.9 1.69L5.69 16.9A7.902 7.902 0 014 12zm8 8c-1.85 0-3.55-.63-4.9-1.69L18.31 7.1A7.902 7.902 0 0120 12c0 4.42-3.58 8-8 8z"/></svg>';
        const ICO_UNDO = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12.5 8c-2.65 0-5.05.99-6.9 2.6L2 7v9h9l-3.62-3.62c1.39-1.16 3.16-1.88 5.12-1.88 3.54 0 6.55 2.31 7.6 5.5l2.37-.78C21.08 11.03 17.15 8 12.5 8z"/></svg>';
        let act;
        let actTxt;
        let actAria;
        let actIco;
        if (ruled) {
          act = ruled === 'block' ? 'unblock' : 'unallow';
          actTxt = esc(t('Undo'));
          actAria = esc(t('Undo the rule for {domain}', { domain: l.domain }));
          actIco = ICO_UNDO;
        } else if (l.blocked) {
          act = 'allow';
          actTxt = esc(t('Allow'));
          actAria = esc(t('Allow {domain}', { domain: l.domain }));
          actIco = ICO_CHECK;
        } else {
          act = 'block';
          actTxt = esc(t('Block'));
          actAria = esc(t('Block {domain}', { domain: l.domain }));
          actIco = ICO_BLOCK;
        }
        const reason = !ruled && l.blocked && l.reason ? `<span class="lg-reason">${esc(reasonLabel(l.reason))}</span>` : '';
        const uids = [...(l._uids || [])];
        const appChip = uids.length === 1
          ? `<span class="lg-app" data-app-page="${Number(uids[0])}">${esc(appInfo(uids[0]).label)}</span>`
          : uids.length > 1 ? `<span class="lg-app">${esc(t('{n} apps', { n: uids.length }))}</span>` : `<span class="lg-app lg-app-none">${esc(t('Unknown app'))}</span>`;
        const mixed = state.logGroup && l._b > 0 && l._b < l._n ? `<span>${esc(t('{n} blocked', { n: l._b }))}</span>` : '';
        const picked = selOn && sel.has(l.domain);
        return `<div class="lg-row lg-tap lgr-${st}${ruled ? ' lgr-ruled' : ''}${picked ? ' lg-picked' : ''}" data-domain-menu="${esc(l.domain)}" data-uid="${uids.length === 1 ? Number(uids[0]) : ''}"${selOn ? ` role="checkbox" aria-checked="${picked}"` : ''}>
          <span class="lg-dot" aria-hidden="true"></span>
          <div class="lg-main">
            <div class="lg-top">
              <span class="lg-domain" title="${esc(l.url || l.domain)}">${esc(l.domain)}</span>
              ${l._n > 1 ? `<span class="lg-count">×${l._n}</span>` : ''}
            </div>
            <div class="lg-meta">
              <span class="lg-st">${stTxt}</span>
              <span>${esc((l.kind || 'dns').toUpperCase())}</span>
              <span>${fmtTime(l.timestamp)}</span>
              ${l.blocked || l.cached ? '' : `<span>${fmtUnit(l.latency_ms ?? 0, 'millisecond')}</span>`}
              ${reason}
              ${mixed}
              ${appChip}
            </div>
          </div>
          ${selOn
            ? `<span class="lg-check${picked ? ' on' : ''}" aria-hidden="true">${picked ? ICO_CHECK : ''}</span>`
            : `<button type="button" class="lg-act lg-act-${act}" data-quick="${act}" data-domain="${esc(l.domain)}"${pendingRules.has(l.domain) ? ' disabled aria-busy="true"' : ''} aria-label="${actAria}" title="${actTxt}">${actIco}<span>${actTxt}</span></button>`}
        </div>`;
      })
      .join('');
  }

  $('log-top-toggle').addEventListener('click', (event) => {
    const button = event.currentTarget;
    button.setAttribute('aria-expanded', String(button.getAttribute('aria-expanded') !== 'true'));
  });
  function renderLogSummary() {
    const logs = state.logs || [];
    let blocked = 0;
    let cached = 0;
    const top = new Map();
    for (const l of logs) {
      if (l.blocked) {
        blocked++;
        top.set(l.domain, (top.get(l.domain) || 0) + 1);
      } else if (l.cached) cached++;
    }
    const allowed = logs.length - blocked - cached;
    const set = (id, v) => { const n = $(id); if (n) n.textContent = fmt(v); };
    set('lc-all', logs.length);
    set('lc-blocked', blocked);
    set('lc-allowed', allowed);
    set('lc-cached', cached);
    const box = $('log-top');
    if (!box) return;
    const items = [...top.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
    $('log-top-toggle').classList.toggle('hidden', !items.length);
    if (!items.length) {
      box.classList.add('hidden');
      return;
    }
    const max = items[0][1];
    box.classList.remove('hidden');
    box.innerHTML = `<div class="log-top-title">${esc(t('Top blocked'))}</div>${items
      .map(([d, n]) => `<button type="button" class="log-top-item" data-log-search="${esc(d)}">
          <span class="log-top-bar" style="width:${Math.max(8, Math.round((n / max) * 100))}%"></span>
          <span class="log-top-name">${esc(d)}</span><span class="log-top-n">${fmt(n)}</span>
        </button>`)
      .join('')}`;
  }

  // A status asked for before the last protection toggle finished can carry the old
  // on/off state; the toggle's own answer wins.
  async function fetchStatus() {
    const asked = Date.now();
    const st = await api('/api/status');
    if (st && typeof st.icon_key === 'string' && st.icon_key) state.iconKey = st.icon_key;
    // Config revision (moves on every saved change): Site Scripts skips unchanged re-reads.
    if (st && st.config_rev != null) { state.configRev = st.config_rev; state.configRevAt = Date.now(); }
    if (st && (state.toggleBusy || asked < (state.toggleDoneAt || 0))) st.enabled = state.enabled;
    state.statusKnown = true;
    return st;
  }

  async function refreshDashboard() {
    const [status, stats] = await Promise.all([fetchStatus(), api('/api/stats')]);
    updateStatusUI(status);
    updateStatsUI(stats);
  }

  async function loadConfig() {
    if (!state.config) $('filter-lists').innerHTML = loadingRows(t('Loading filter lists…'));
    try {
      const cfg = await api('/api/config');
      applyConfigUI(cfg);
    } catch (error) {
      if (!state.config) $('filter-lists').innerHTML = retryRow('filters', t('Failed to load'));
      throw error;
    }
  }

  // KernelSU WebUI: app labels from the manager. Each bridge call blocks the page until the manager
  // has read every label, so it goes in steps of 50 packages while the page is idle; the lists are
  // drawn again once at the end, only when a label changed. A newer app list stops the old run.
  let ksuLabelRun = 0;
  function enrichKsuLabels(apps) {
    const run = ++ksuLabelRun;
    if (!window.ksu || typeof window.ksu.getPackagesInfo !== 'function' || !apps.length) return;
    const idle = (fn) => (typeof window.requestIdleCallback === 'function'
      ? window.requestIdleCallback(fn, { timeout: 500 }) : setTimeout(fn, 16));
    let pos = 0;
    let changed = false;
    const step = () => {
      if (run !== ksuLabelRun || apps !== state.apps) return;
      const part = apps.slice(pos, pos + 50);
      pos += part.length;
      try {
        const raw = window.ksu.getPackagesInfo(JSON.stringify(part.map((a) => a.package)));
        const infoList = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (Array.isArray(infoList)) {
          const map = new Map(infoList.map((i) => [i && i.packageName, i && i.appLabel]));
          part.forEach((a) => {
            const nativeLabel = map.get(a.package);
            if (nativeLabel && typeof nativeLabel === 'string' && nativeLabel !== a.label) {
              a.label = nativeLabel;
              indexApp(a);
              changed = true;
            }
          });
        }
      } catch {
        // Keep daemon labels for this batch and publish the successful batches at the end.
      }
      if (pos < apps.length) { idle(step); return; }
      if (!changed) return;
      renderAppPane();
      if (typeof renderVpnScopeUI === 'function') renderVpnScopeUI();
      if (typeof renderSniProxyRules === 'function') renderSniProxyRules();
    };
    idle(step);
  }

  function loadingRows(message) {
    return `<div class="loading-rows" role="status"><span class="sr-only">${esc(message)}</span><i></i><i></i><i></i></div>`;
  }
  function retryRow(action, message) {
    return `<div class="load-error"><span role="alert">${esc(message)}</span><button type="button" class="btn btn-subtle btn-sm" data-load-retry="${action}">${esc(t('Retry'))}</button></div>`;
  }
  let appsFailed = false;
  function appPlaceholder() {
    return appsFailed ? retryRow('apps', t('Failed to load installed apps.')) : loadingRows(t('Loading installed apps…'));
  }
  function resetAppPanes(failed) {
    appsFailed = failed;
    const html = appPlaceholder();
    $('app-list').innerHTML = html;
    writeAppListEmpty($('fw-list'), fwView, html, false);
    writeAppListEmpty($('excl-list'), exclView, html, false);
  }
  let appsPending;
  function loadApps() {
    if (!appsPending) appsPending = requestApps().finally(() => { appsPending = null; });
    return appsPending;
  }
  async function requestApps() {
    if (!state.apps && !$('app-list').querySelector('.loading-rows')) resetAppPanes(false);
    try {
      const data = await api('/api/apps', { timeout: 10000 });
      if (data && typeof data.icon_key === 'string' && data.icon_key) state.iconKey = data.icon_key;
      // UIDs go into markup attributes: keep them numbers.
      state.apps = (data.apps || []).map((x) => ({ ...x, uid: Number(x.uid) }));
      appsByUid.clear();
      state.apps.forEach(indexApp);
      // Show the list at once with the daemon's names; KernelSU's own labels follow in small idle steps.
      renderAppPane();
      if (typeof renderVpnScopeUI === 'function') renderVpnScopeUI();
      if (typeof renderSniProxyRules === 'function') renderSniProxyRules();
      enrichKsuLabels(state.apps);
    } catch {
      if (!state.apps) resetAppPanes(true);
      else toast(t('Failed to load installed apps.'));
    }
  }

  async function openApps() {
    if (!state.apps) resetAppPanes(false);
    try {
      await loadConfig();
      if (!state.apps) await loadApps();
      else if (state.appsMode === 'mitm') renderApps();
    } catch {
      if (!state.apps) resetAppPanes(true);
      else toast(t('Failed to load'));
    }
  }

  document.addEventListener('click', (e) => {
    const button = e.target.closest('[data-load-retry]');
    if (!button) return;
    switch (button.dataset.loadRetry) {
      case 'apps': openApps(); break;
      case 'logs': refreshLogs().catch(() => {}); break;
      case 'appLog': openAppLog(state.appLogUid); break;
      case 'filters': loadConfig().catch(() => {}); break;
    }
  });

  let updateInfo = null;
  // Version whose popup was closed in THIS WebUI session (memory only), so every
  // new WebUI open asks again while a reload within the session does not nag.
  let dismissedUpdateVer = '';

  function openUpdateModal(res) {
    if (!res || !res.update_available || !res.latest_version) return;
    const cur = res.current_version || t('current');
    $('update-modal-versions').textContent = `${cur} → ${res.latest_version}`;
    const rawNotes = (res.notes || '').trim();
    $('update-modal-notes').textContent = res.channel_switch
      ? `${t('You are on a canary test build. Installing {v} moves you back to the stable Release build.', { v: res.latest_version })}${rawNotes ? '\n\n' + rawNotes : ''}`
      : (rawNotes || t('IHateAds {v} is ready to install.', { v: res.latest_version }));
    $('modal-download-link').href = res.download_url || res.release_url || '#';
    $('modal-notes-link').href = res.release_url || '#';
    $('update-modal').classList.remove('hidden');
    try {
      if (!(history.state && history.state.ihModal)) {
        history.pushState({ ihModal: true, ihTab: state.tab }, '');
      }
    } catch {}
  }

  function closeUpdateModal(rememberDismiss = false, fromPop = false) {
    $('update-modal').classList.add('hidden');
    if (rememberDismiss && updateInfo && updateInfo.latest_version) {
      dismissedUpdateVer = updateInfo.latest_version;
    }
    if (!fromPop) {
      try {
        if (history.state && history.state.ihModal) {
          suppressPopCount++;
          history.back();
        }
      } catch {}
    }
  }

  async function checkForUpdates(force = false, onOpen = false, quiet = false) {
    const btn = $('btn-check-update');
    const lbl = $('check-update-label');
    const pill = $('update-status-pill');
    if (force && btn) {
      btn.disabled = true;
      btn.classList.add('spinning');
      lbl.textContent = t('Checking…');
    }
    try {
      const res = await api(`/api/update${force ? '?force=1' : (onOpen ? '?open=1' : '')}`, { timeout: 12000 });
      // ok:false = GitHub unreachable or rate-limited: never show that as "Up to date".
      if (res && res.ok === false) throw new Error(res.notes || res.error || 'GitHub unreachable');
      updateInfo = res;
      const banner = $('update-banner');
      if (res.update_available && res.latest_version) {
        if (res.channel_switch) {
          $('update-title').textContent = t('Switch to Release: {v}', { v: res.latest_version });
          $('update-sub').textContent = t('You are on test build {cur}. Install {v} to go back to the stable release.', { cur: res.current_version || 'canary', v: res.latest_version });
        } else {
          $('update-title').textContent = t('Update Available: {v}', { v: res.latest_version });
          $('update-sub').textContent = t('Installed {cur} → {v} ready on GitHub.', { cur: res.current_version || t('current'), v: res.latest_version });
        }
        $('update-download-link').href = res.download_url || res.release_url || '#';
        $('update-notes-link').href = res.release_url || '#';
        banner.classList.remove('hidden');
        pill.textContent = t('{v} available', { v: res.latest_version });
        pill.className = 'badge badge-glow';
        pill.classList.remove('hidden');
        if (force || dismissedUpdateVer !== res.latest_version) {
          openUpdateModal(res);
        }
        if (force && !quiet) toast(res.channel_switch ? t('Release build {v} available', { v: res.latest_version }) : t('Update available: {v}', { v: res.latest_version }), 3200);
      } else {
        banner.classList.add('hidden');
        closeUpdateModal(false);
        pill.textContent = t('Up to date');
        pill.className = 'badge badge-allowed';
        pill.classList.remove('hidden');
        if (force && !quiet) toast(t('Up to date ({v})', { v: res.current_version || t('latest') }));
      }
    } catch (err) {
      if (force && !quiet) toast(t('Update check failed: {msg}', { msg: err.message }));
      else if (onOpen) setTimeout(() => checkForUpdates(false, false).catch(() => {}), 15000);
    } finally {
      if (force && btn) {
        btn.disabled = false;
        btn.classList.remove('spinning');
        lbl.textContent = t('Check Updates');
      }
    }
  }

  // An older poll must not replace a newer app selection or resurrect cleared rows.
  let logRequest = 0;
  let appliedLogRequest = 0;
  function resetClearedLogs() {
    appliedLogRequest = ++logRequest;
    state.logs = [];
    logsPendingRender = false;
    setLogSelect(false);
  }

  async function refreshLogs() {
    const request = ++logRequest;
    const app = state.logApp;
    let data;
    const list = $('log-list');
    const pending = !state.logs.length && (!appliedLogRequest || list.querySelector('.load-error'));
    if (pending) list.innerHTML = loadingRows(t('Loading…'));
    try {
      data = await api(`/api/logs?limit=${state.logApp ? 300 : 400}${state.logApp ? `&uid=${encodeURIComponent(state.logApp)}` : ''}`);
    } catch (error) {
      if (request === logRequest && !state.logs.length) {
        lastLogsSig = '';
        $('log-list').innerHTML = retryRow('logs', t('Failed to load'));
      }
      throw error;
    }
    if (request <= appliedLogRequest || app !== state.logApp) return;
    if (pending || list.firstElementChild?.matches('.loading-rows,.load-error')) lastLogsSig = '';
    appliedLogRequest = request;
    state.logs = data.logs || [];
    Object.assign(state.logApps, data.apps || {});
    syncLogAppFilter();
    if (logsScrollPaused) {
      logsPendingRender = true;
      return;
    }
    logsPendingRender = false;
    renderLogs();
  }

  // Userscript edits go out per script (by id), so a whole-array write from a stale copy
  // never drops a script that was installed from the browser in the meantime.
  function usOps(next) {
    const prev = state.userscripts || [];
    if ([...prev, ...next].some((u) => !u || !u.id)) return { userscripts: next };
    const before = new Map(prev.map((u) => [u.id, JSON.stringify(u)]));
    const ids = new Set(next.map((u) => u.id));
    const ops = {};
    const set = next.filter((u) => before.get(u.id) !== JSON.stringify(u));
    const remove = prev.filter((u) => !ids.has(u.id)).map((u) => u.id);
    if (set.length) ops.userscript_set = set;
    if (remove.length) ops.userscript_remove = remove;
    return Object.keys(ops).length ? ops : { userscripts: next };
  }
  async function savePartialConfig(patch, okMsg) {
    const res = await api('/api/config', { method: 'POST', body: patch });
    clearDirtyForPatch(patch);
    if (res.config) applyConfigUI(res.config);
    if (okMsg) toast(okMsg);
    refreshDashboard().catch(() => {});
  }

  // Rule edits go out as add/remove operations so a stale copy of the config never
  // overwrites rules added elsewhere (element picker, another tab).
  function ruleOps(prevBlock, prevAllow, block, allow) {
    const diff = (a, b) => { const s = new Set(a || []); return [...b].filter((x) => !s.has(x)); };
    return {
      custom_block_add: diff(prevBlock, block), custom_block_remove: diff(block, prevBlock || []),
      custom_allow_add: diff(prevAllow, allow), custom_allow_remove: diff(allow, prevAllow || []),
    };
  }

  async function quickRule(domain, action) {
    if (pendingRules.has(domain)) return;
    if (!state.config) await loadConfig();
    const block = new Set(state.config.custom_block || []);
    const allow = new Set(state.config.custom_allow || []);
    let msg;
    if (action === 'allow') {
      block.delete(domain);
      allow.add(domain);
      msg = t('Allowed {domain}', { domain });
    } else if (action === 'unblock') {
      block.delete(domain);
      msg = t('Removed block rule for {domain}', { domain });
    } else if (action === 'unallow') {
      allow.delete(domain);
      msg = t('Removed allow rule for {domain}', { domain });
    } else {
      allow.delete(domain);
      block.add(domain);
      msg = t('Blocked {domain}', { domain });
    }
    // Optimistic: show the new state on the log rows right away (the daemon's
    // filter reload can take a few seconds before the POST returns).
    const prevBlock = state.config.custom_block;
    const prevAllow = state.config.custom_allow;
    state.config.custom_block = [...block];
    state.config.custom_allow = [...allow];
    pendingRules.add(domain);
    lastLogsSig = '';
    renderLogs();
    try {
      await savePartialConfig(ruleOps(prevBlock, prevAllow, block, allow), msg);
    } catch (err) {
      state.config.custom_block = prevBlock;
      state.config.custom_allow = prevAllow;
      throw err;
    } finally {
      pendingRules.delete(domain);
      lastLogsSig = '';
      renderLogs();
    }
  }

  let suppressPopCount = 0;
  // Overlays (privacy report, action menu) get their own history entry, so Android Back
  // closes the top-most one instead of the screen under it.
  let popWaiters = [];
  function overlayPush(key) {
    try {
      if (!(history.state && history.state.ihOverlay === key)) history.pushState({ ihOverlay: key, ihTab: state.tab }, '');
    } catch {}
  }
  // Resolves once the overlay's entry is gone, so a follow-up that pushes its own entry
  // (opening a sheet from the menu) lands in the right place.
  function overlayPop(key) {
    return new Promise((resolve) => {
      try {
        if (history.state && history.state.ihOverlay === key) {
          suppressPopCount++;
          popWaiters.push(resolve);
          history.back();
          setTimeout(resolve, 400);
          return;
        }
      } catch {}
      resolve();
    });
  }

  const bottomNav = document.querySelector('.bottom-nav');
  const navButtons = [...bottomNav.querySelectorAll('.nav-btn[data-tab]')];
  const navTrack = bottomNav.querySelector('.nav-track');
  // One grid track is exactly one button, even at fractional viewport widths.
  function moveNavIndicator() {
    const button = bottomNav.querySelector('.nav-preview') || bottomNav.querySelector('.nav-btn.active');
    const index = navButtons.indexOf(button);
    if (index < 0) return;
    navTrack.style.setProperty('--nav-offset', (index * 100) + '%');
    bottomNav.classList.add('has-indicator');
  }

  // Preview the nearest tab while scrubbing. Only load a page on release.
  let navDrag = null;
  function previewNav(x) {
    const next = navDrag.targets.reduce((best, item) =>
      Math.abs(item.x - x) < Math.abs(best.x - x) ? item : best).button;
    if (navDrag.preview === next) return;
    navDrag.preview?.classList.remove('nav-preview');
    navDrag.preview = next;
    next.classList.add('nav-preview');
    bottomNav.classList.add('scrubbing');
    moveNavIndicator();
  }
  function finishNavDrag() {
    if (!navDrag) return;
    clearTimeout(navDrag.timer);
    navDrag.preview?.classList.remove('nav-preview');
    bottomNav.classList.remove('scrubbing');
    navDrag = null;
    moveNavIndicator();
  }
  bottomNav.addEventListener('touchstart', event => {
    finishNavDrag();
    if (event.touches.length !== 1) return;
    const x = event.touches[0].clientX;
    const targets = navButtons.map(button => {
      const rect = button.getBoundingClientRect();
      return { button, x: rect.left + rect.width / 2 };
    });
    navDrag = { x, targets, timer: setTimeout(() => previewNav(x), 220) };
  }, { passive: true });
  bottomNav.addEventListener('touchmove', event => {
    if (!navDrag) return;
    if (event.touches.length !== 1) return finishNavDrag();
    const x = event.touches[0].clientX;
    if (!navDrag.preview && Math.abs(x - navDrag.x) < 7) return;
    clearTimeout(navDrag.timer);
    previewNav(x);
  }, { passive: true });
  bottomNav.addEventListener('touchend', event => {
    if (!navDrag) return;
    const x = event.changedTouches[0].clientX;
    if (event.touches.length || (!navDrag.preview && Math.abs(x - navDrag.x) < 7)) {
      finishNavDrag();
      return;
    }
    event.preventDefault();
    previewNav(x);
    const tab = navDrag.preview.dataset.tab;
    if (tab !== state.tab) switchTab(tab);
    finishNavDrag();
  }, { passive: false });
  bottomNav.addEventListener('touchcancel', finishNavDrag);
  bottomNav.addEventListener('contextmenu', event => event.preventDefault());
  window.addEventListener('blur', finishNavDrag);
  window.addEventListener('resize', finishNavDrag);

  // Tap ripple on buttons and rows (one element, removed when its animation ends).
  const RIPPLE_SEL = '.btn, .cat-row, .seg-btn, .chip, .qa-btn, .lf-btn, .theme-card, .settings-hit';
  document.addEventListener('pointerdown', (e) => {
    if (e.button > 0) return;
    const host = e.target.closest(RIPPLE_SEL);
    if (!host || host.disabled) return;
    try { if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return; } catch (_) { /* old WebView */ }
    const r = host.getBoundingClientRect();
    const size = Math.max(r.width, r.height) * 2.2;
    const dot = document.createElement('span');
    dot.className = 'rpl';
    dot.style.width = dot.style.height = `${size}px`;
    dot.style.left = `${e.clientX - r.left - size / 2}px`;
    dot.style.top = `${e.clientY - r.top - size / 2}px`;
    if (!host.classList.contains('rpl-host')) {
      if (getComputedStyle(host).position === 'static') host.style.position = 'relative';
      host.classList.add('rpl-host');
    }
    host.appendChild(dot);
    dot.addEventListener('animationend', () => dot.remove(), { once: true });
    setTimeout(() => dot.remove(), 900);
  }, { passive: true });

  function switchTab(tab, fromPop = false) {
    const prevTab = state.tab;
    state.tab = tab;
    // Opening the Apps tab lists apps with a choice first again (see exclPinned).
    if (tab === 'https' && prevTab !== 'https' && state.exclPinned) {
      state.exclPinned = null;
      if (state.apps && state.appsMode === 'exclude') renderExcludedApps(true);
    }
    if (tab === 'applog') {
      // Per-app log page (issue #15): its own history entry, so Back returns to where it was opened.
      if (prevTab !== 'applog') state.appReturnTab = prevTab || 'dashboard';
      if (!fromPop && prevTab !== 'applog') {
        try {
          // Opened from a sheet: reuse the sheet's history entry instead of stacking a new one.
          if (state.appReplaceHistory) history.replaceState({ ihTab: 'applog' }, '');
          else {
            // Remember whether a tab entry sits below, so leaving through the nav drops both.
            const below = !!(history.state && history.state.ihTab);
            history.pushState({ ihTab: 'applog', ihBelow: below }, '');
          }
        } catch {}
      }
      state.appReplaceHistory = false;
    }
    if (tab !== 'applog' && !fromPop && tab !== prevTab) {
      try {
        const twoDeep = prevTab === 'applog' && history.state && history.state.ihTab === 'applog' && history.state.ihBelow;
        if (tab === 'dashboard') {
          if (history.state && (history.state.ihTab || history.state.ihSheet || history.state.ihModal)) {
            suppressPopCount++;
            history.go(twoDeep ? -2 : -1);
          }
        } else if (twoDeep) {
          // Leave the app page's entry and reuse the tab entry below it.
          suppressPopCount++;
          popWaiters.push(() => { try { history.replaceState({ ihTab: tab }, ''); } catch {} });
          history.back();
        } else if (prevTab === 'dashboard' && !(history.state && (history.state.ihTab || history.state.ihSheet || history.state.ihModal))) {
          history.pushState({ ihTab: tab }, '');
        } else {
          history.replaceState({ ihTab: tab }, '');
        }
      } catch {}
    }
    // Slide the new tab in from the side of the tab it replaces (nav order).
    const order = ['dashboard', 'filters', 'https', 'logs', 'settings'];
    const fromIdx = order.indexOf(prevTab === 'applog' ? state.appReturnTab : prevTab);
    const toIdx = order.indexOf(tab);
    const dir = tab === prevTab || fromIdx < 0 || toIdx < 0 ? '' : toIdx > fromIdx ? 'from-right' : 'from-left';
    // Tapping the current tab again only refreshes its data. Touching the
    // tab's classes would swap its animation and replay the fade (a blink).
    const reselect = tab === prevTab && !!document.querySelector(`#tab-${tab}.active`);
    if (!reselect) document.querySelectorAll('.tab').forEach((s) => {
      const on = s.id === `tab-${tab}`;
      s.classList.toggle('active', on);
      s.classList.remove('from-right', 'from-left');
      if (on && dir) s.classList.add(dir);
      // Card stagger plays only at app start. Replaying it on every nav switch
      // faded the whole page through black (looked like a blink).
      if (on && prevTab && tab !== prevTab) s.classList.add('seen');
    });
    const navTab = tab === 'applog' ? state.appReturnTab || 'dashboard' : tab;
    document.querySelectorAll('.nav-btn').forEach((b) => {
      const current = b.dataset.tab === navTab;
      b.classList.toggle('active', current);
      if (current) b.setAttribute('aria-current', 'page');
      else b.removeAttribute('aria-current');
    });
    moveNavIndicator();
    document.body.classList.toggle('on-dashboard', tab === 'dashboard');
    // A new tab opens at its top, not at the scroll position of the tab it replaces.
    if (tab !== prevTab) {
      window.scrollTo(0, 0);
      updateLogsScrollPause();
    }
    if (tab === 'dashboard') refreshDashboard().catch(() => {});
    if (tab === 'filters' || tab === 'settings') loadConfig().catch(() => {});
    if (tab === 'settings') { loadListSchedule(); loadCerts(); }
    if (tab === 'https') {
      openApps();
    }
    if (tab === 'logs') refreshLogs().catch(() => {});
  }

  // Event bindings
  document.querySelectorAll('.nav-btn').forEach((btn) =>
    btn.addEventListener('click', () => switchTab(btn.dataset.tab))
  );

  $('btn-retry').addEventListener('click', async () => {
    pollDelayMs = 2500;
    await ensureToken();
    refreshDashboard().then(() => loadConfig()).catch(() => toast(t('Still offline')));
  });

  const pickerPillEl = $('picker-active-pill');
  if (pickerPillEl) {
    pickerPillEl.addEventListener('click', () => {
      if (!swissPopups()) switchTab('filters');
      openSheet('shields', t('Browser Shields & Picker'));
    });
  }

  $('master-power').addEventListener('click', async () => {
    // Before the real state is known a tap could send the opposite of what the user means.
    if (!state.statusKnown) return;
    if (!state.online && !state.starting) {
      toast(t('Cannot reach ihateadsd API.'));
      return;
    }
    const want = !state.enabled;
    const btn = $('master-power');
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    state.toggleBusy = true;
    try {
      const res = await api('/api/toggle', { method: 'POST', body: { enabled: want } });
      if (state.status) state.status.enabled = res.enabled;
      setProtectionUI(res.enabled);
      if (state.status) renderListsUpdate(state.status);
      toast(res.enabled ? t('Protection enabled') : t('Protection paused'));
    } catch (err) {
      toast(t('Toggle failed: {msg}', { msg: err.message }));
    } finally {
      state.toggleBusy = false;
      state.toggleDoneAt = Date.now();
      btn.removeAttribute('aria-busy');
      btn.disabled = false;
    }
  });

  function pollFilterListDownload(url) {
    const delays = [1500, 3500, 7000];
    let i = 0;
    const step = () => {
      if (i >= delays.length) return;
      const wait = delays[i++];
      setTimeout(async () => {
        try {
          await Promise.all([loadConfig(), refreshDashboard()]);
          const updated = (state.config?.filter_lists || []).find((l) => l.url === url);
          if (updated && updated.last_updated > 0) return;
        } catch {}
        step();
      }, wait);
    };
    step();
  }

  $('filter-lists').addEventListener('change', async (e) => {
    const idx = e.target.dataset.listToggle;
    if (idx === undefined || !state.config) return;
    const list = state.config.filter_lists[Number(idx)];
    if (!list) return;
    const needsDl = e.target.checked && !list.last_updated;
    try {
      await savePartialConfig(
        { filter_list_set: { url: list.url, enabled: e.target.checked } },
        needsDl ? t('Filter list enabled — downloading…') : t('Filter list updated')
      );
      if (needsDl) pollFilterListDownload(list.url);
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('filter-lists').addEventListener('click', async (e) => {
    const ob = e.target.closest('[data-oem-enable]');
    if (!ob) return;
    const url = ob.dataset.oemEnable;
    ob.disabled = true;
    try {
      await savePartialConfig({ filter_list_set: { url, enabled: true } }, t('Filter list enabled — downloading…'));
      pollFilterListDownload(url);
    } catch (err) {
      ob.disabled = false;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('filter-lists').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-list-del]');
    if (!btn || !state.config) return;
    const idx = Number(btn.dataset.listDel);
    const list = state.config.filter_lists[idx];
    if (!list) return;
    confirmDanger(list.name || list.url, t('Remove'), async () => {
      try {
        await savePartialConfig({ filter_list_remove: list.url }, t('Filter list removed'));
      } catch (err) {
        toast(t('Remove failed: {msg}', { msg: err.message }));
      }
    });
  });

  $('filter-cat-bar').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-fcat]');
    if (!btn) return;
    // Shields / Scripts content lives in bottom sheets, not in the list area.
    const sheetId = { shields: 'shields', scripts: 'userscripts' }[btn.dataset.fcat];
    if (sheetId) {
      const row = document.querySelector(`[data-open-sheet="${sheetId}"]`);
      openSheet(sheetId, row ? row.dataset.sheetTitle : '');
      return;
    }
    state.filterCat = btn.dataset.fcat;
    renderFilterLists();
  });

  // "Test" a list URL before adding it: the daemon downloads and counts it, nothing is saved.
  function fmtListBytes(n) {
    const b = Number(n) || 0;
    const lang = (window.I18N && window.I18N.lang) || LOCALE || undefined;
    const [unit, v] = b >= 1048576 ? ['megabyte', b / 1048576] : ['kilobyte', Math.max(b, 1) / 1024];
    try {
      return new Intl.NumberFormat(lang, { style: 'unit', unit, unitDisplay: 'short', maximumFractionDigits: 1 }).format(v);
    } catch {
      return `${v.toFixed(1)} ${unit === 'megabyte' ? 'MB' : 'kB'}`;
    }
  }
  function clearListPreview() {
    const box = $('list-preview');
    if (!box) return;
    box.classList.add('hidden');
    box.classList.remove('list-preview-ok', 'list-preview-bad');
    $('list-preview-summary').textContent = '';
    const pre = $('list-preview-sample');
    pre.textContent = '';
    pre.classList.add('hidden');
  }
  function renderListPreview(res) {
    const box = $('list-preview');
    if (!box) return;
    const ok = !!(res && res.ok);
    box.classList.remove('hidden');
    box.classList.toggle('list-preview-ok', ok);
    box.classList.toggle('list-preview-bad', !ok);
    const sum = $('list-preview-summary');
    const pre = $('list-preview-sample');
    if (!ok) {
      sum.textContent = t('Test failed: {msg}', { msg: (res && res.error) || t('error') });
      pre.textContent = '';
      pre.classList.add('hidden');
      return;
    }
    const r = res.rules || {};
    const network = Number(r.network) || 0;
    const cosmetic = Number(r.cosmetic) || 0;
    const other = Number(r.other) || 0;
    sum.textContent = t('{usable} usable rules ({network} network/DNS, {cosmetic} cosmetic), {other} not supported · {size}', {
      usable: fmt(network + cosmetic), network: fmt(network), cosmetic: fmt(cosmetic), other: fmt(other), size: fmtListBytes(res.bytes),
    });
    const sample = Array.isArray(res.sample) ? res.sample : [];
    pre.textContent = sample.join('\n');
    pre.classList.toggle('hidden', !sample.length);
  }
  async function testListUrl() {
    const input = $('new-list-url');
    const btn = $('btn-test-list');
    const url = input.value.trim();
    if (!url) { input.focus(); return; }
    if (btn.disabled) return;
    btn.disabled = true;
    btn.textContent = t('Testing…');
    try {
      const res = await api('/api/lists/preview', {
        method: 'POST',
        body: { url, name: $('new-list-name').value.trim() },
        timeout: 130000,
        allowError: true,
      });
      // Ignore an answer for a URL the user has changed meanwhile.
      if (input.value.trim() === url) renderListPreview(res);
    } catch (err) {
      renderListPreview({ ok: false, error: err.message });
    } finally {
      btn.disabled = false;
      btn.textContent = t('Test');
    }
  }
  $('btn-test-list')?.addEventListener('click', testListUrl);
  $('new-list-url')?.addEventListener('input', clearListPreview);

  $('add-list-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!state.config) await loadConfig();
    const name = $('new-list-name').value.trim();
    const url = $('new-list-url').value.trim();
    if (!name || !url) return;
    const list = { name, url, category: 'custom', enabled: true, last_updated: 0, rule_count: 0 };
    // A URL already in the lists is not added twice: an enabled one is reported, an
    // off one is switched on.
    const same = (state.config.filter_lists || []).find((l) => String(l.url || '').trim().toLowerCase() === url.toLowerCase());
    if (same && same.enabled) {
      toast(t('Already added'));
      return;
    }
    try {
      await savePartialConfig(same ? { filter_list_set: { url: same.url, enabled: true } } : { filter_list_add: list }, t('Filter list enabled — downloading…'));
      $('new-list-name').value = '';
      $('new-list-url').value = '';
      clearListPreview();
      pollFilterListDownload(same ? same.url : url);
    } catch (err) {
      toast(t('Add failed: {msg}', { msg: err.message }));
    }
  });

  $('btn-update-lists').addEventListener('click', async () => {
    const btn = $('btn-update-lists');
    const lbl = $('update-lists-label');
    if (state.listUpdating) return;
    btn.disabled = true;
    btn.classList.add('spinning');
    lbl.textContent = t('Updating…');
    toast(t('Downloading filter lists…'), 15000);
    try {
      await runListUpdate();
    } finally {
      btn.disabled = false;
      btn.classList.remove('spinning');
      lbl.textContent = t('Update Lists');
    }
  });
  $('btn-list-update-now')?.addEventListener('click', () => {
    if (state.listUpdating) return;
    runListUpdate();
  });
  $('btn-open-list-schedule')?.addEventListener('click', openListSchedulePage);
  document.querySelectorAll('#list-update-net [data-list-net]').forEach((b) =>
    b.addEventListener('click', () => {
      if (b.disabled || b.classList.contains('active')) return;
      const wifi = b.dataset.listNet === 'wifi';
      setListNetUI(wifi, false);
      saveListSchedule({ list_update_wifi_only: wifi });
    })
  );

  $('list-update-interval')?.addEventListener('change', (e) => {
    const hours = Number(e.target.value);
    if (!LIST_INTERVALS.includes(hours)) return;
    saveListSchedule({ list_update_interval_hours: hours });
  });
  $('list-update-time')?.addEventListener('change', (e) => saveListSchedule({ list_update_time: e.target.value || '' }));
  $('list-download-concurrency')?.addEventListener('change', (e) => {
    saveListSchedule({ list_download_concurrency: listConcurrency(e.target.value) });
  });

  $('qa-update-lists')?.addEventListener('click', async () => {
    const qa = $('qa-update-lists');
    if (qa.disabled) return;
    qa.disabled = true;
    qa.classList.add('busy');
    $('qa-update-label').textContent = t('Updating…');
    $('btn-update-lists').click();
    // The filters handler re-enables its own button when done; mirror it here.
    const done = () => {
      if ($('btn-update-lists').disabled) return setTimeout(done, 400);
      qa.disabled = false;
      qa.classList.remove('busy');
      $('qa-update-label').textContent = t('Update lists');
    };
    setTimeout(done, 400);
  });

  $('btn-save-rules').addEventListener('click', async () => {
    const parse = (id) => $(id).value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    try {
      const cfg = state.config || {};
      const block = parse('custom-block');
      const allow = parse('custom-allow');
      // Lines neither filter engine understands are still saved; say how many (S-18).
      let invalid = 0;
      try {
        const chk = await api('/api/rules/check', { method: 'POST', body: { block, allow } });
        invalid = Number(chk && chk.invalid) || 0;
      } catch { /* older daemon: no check */ }
      await savePartialConfig(ruleOps(cfg.custom_block, cfg.custom_allow, block, allow),
        invalid ? t('Custom rules saved. Lines not recognised: {n}', { n: invalid }) : t('Custom rules saved'));
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('app-search').addEventListener('input', debounce(() => renderApps(), 70));
  document.querySelectorAll('[data-app-filter]').forEach((btn) =>
    btn.addEventListener('click', () => {
      state.appFilter = btn.dataset.appFilter;
      document.querySelectorAll('[data-app-filter]').forEach((c) => c.classList.toggle('active', c === btn));
      renderApps();
    })
  );

  $('app-list').addEventListener('change', (e) => {
    const uid = e.target.dataset.uid;
    if (uid === undefined) return;
    if (e.target.checked) state.selectedUids.add(Number(uid));
    else state.selectedUids.delete(Number(uid));
    const row = e.target.closest('.app-row');
    if (row) row.classList.toggle('checked', e.target.checked);
    $('selected-app-count').textContent = state.selectedUids.size;
    updateAppsUnsaved();
  });
  // Picks not saved yet (the HTTPS app list saves with its button, unlike the other lists).
  function updateAppsUnsaved() {
    const pill = $('apps-unsaved');
    if (!pill) return;
    const saved = new Set(((state.config && state.config.https_uids) || []).map(Number));
    let n = 0;
    state.selectedUids.forEach((u) => { if (!saved.has(u)) n++; });
    saved.forEach((u) => { if (!state.selectedUids.has(u)) n++; });
    pill.textContent = t('{n} changed', { n });
    pill.classList.toggle('hidden', !n);
  }

  $('btn-save-apps').addEventListener('click', async () => {
    try {
      await savePartialConfig({ https_uids: [...state.selectedUids].sort((a, b) => a - b) }, t('Saved {n} MITM apps', { n: state.selectedUids.size }));
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  const queueLogSearch = debounce(renderLogs, 120);
  $('log-search').addEventListener('input', () => {
    if (state.logSelect) setLogSelect(true);
    else queueLogSearch();
  });
  $('log-top')?.addEventListener('click', (e) => {
    const it = e.target.closest('[data-log-search]');
    if (!it) return;
    const inp = $('log-search');
    inp.value = inp.value === it.dataset.logSearch ? '' : it.dataset.logSearch;
    if (state.logSelect) setLogSelect(true);
    else renderLogs();
  });
  document.querySelectorAll('[data-log-filter]').forEach((btn) =>
    btn.addEventListener('click', () => {
      if (state.logSelect && state.logFilter !== btn.dataset.logFilter) setLogSelect(false);
      state.logFilter = btn.dataset.logFilter;
      document.querySelectorAll('[data-log-filter]').forEach((c) => setPressedOption(c, c === btn));
      renderLogs();
    })
  );

  function updateLogsScrollPause() {
    if (state.tab !== 'logs') return;
    const scrolled = window.scrollY > 120 || ($('log-list')?.scrollTop || 0) > 20;
    const paused = scrolled && !!$('logs-autorefresh')?.checked;
    if (paused === logsScrollPaused) return;
    logsScrollPaused = paused;
    const pill = $('logs-paused-pill');
    if (pill) {
      pill.textContent = paused ? t('Paused while scrolling') : t('Paused');
      pill.classList.toggle('hidden', !paused);
    }
    if (!paused && logsPendingRender) {
      logsPendingRender = false;
      renderLogs();
    }
  }
  window.addEventListener('scroll', updateLogsScrollPause, { passive: true });
  $('log-list').addEventListener('scroll', updateLogsScrollPause, { passive: true });
  $('logs-autorefresh').addEventListener('change', async (e) => {
    const live = !!e.target.checked;
    // This switch is the daemon's query logging (F-14): ask before it stops recording.
    if (!live && e.isTrusted) {
      e.target.checked = true;
      openActionMenu({
        title: t('Record'),
        sub: t('Off: no new queries are logged, here or on the app pages.'),
        items: [{ icon: AM_ICO.reset, danger: true, label: t('Stop'), run: () => {
          e.target.checked = false;
          e.target.dispatchEvent(new Event('change'));
        } }],
      });
      return;
    }
    try { localStorage.setItem('ihateads_logs_live', live ? '1' : '0'); } catch {}
    updateLogsScrollPause();
    try {
      await savePartialConfig(
        { query_logging_enabled: live },
        live ? t('Live query logging enabled') : t('Live query logging paused')
      );
      if (live) refreshLogs().catch(() => {});
      else { lastLogsSig = ''; renderLogs(); }
    } catch (err) {
      e.target.checked = !live;
      try { localStorage.setItem('ihateads_logs_live', !live ? '1' : '0'); } catch {}
      updateLogsScrollPause();
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });
  if ($('logs-paused-pill')) {
    $('logs-paused-pill').addEventListener('click', () => {
      $('log-list').scrollTop = 0;
      window.scrollTo({ top: 0, behavior: smoothOrAuto() });
      logsScrollPaused = false;
      $('logs-paused-pill').classList.add('hidden');
      refreshLogs().catch(() => {});
    });
  }

  $('log-list').addEventListener('click', async (e) => {
    const domEl = e.target.closest('[data-copy-domain]');
    if (domEl) {
      const dom = domEl.dataset.copyDomain || domEl.textContent.trim();
      if (dom && (await copyText(dom))) toast(t('Copied {domain}', { domain: dom }));
      return;
    }
    const btn = e.target.closest('[data-quick]');
    if (!btn || btn.disabled) return;
    btn.disabled = true;
    try {
      await quickRule(btn.dataset.domain, btn.dataset.quick);
    } catch (err) {
      toast(t('Rule failed: {msg}', { msg: err.message }));
    } finally {
      if (btn.isConnected) btn.disabled = false;
    }
  });

  $('btn-clear-logs').addEventListener('click', async () => {
    try {
      await api('/api/logs', { method: 'DELETE' });
      resetClearedLogs();
      toast(t('Logs cleared'));
    } catch (err) {
      toast(t('Clear failed: {msg}', { msg: err.message }));
    }
  });

  function setDnsSubTab(tab) {
    const next = tab === 'tuning' || tab === 'test' ? tab : 'server';
    document.querySelectorAll('#sheet-dns .dns-subtab').forEach((btn) => {
      const on = btn.dataset.dnsTab === next;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', String(on));
    });
    document.querySelectorAll('#sheet-dns .dns-subpanel').forEach((p) => {
      p.classList.toggle('active', p.dataset.dnsPanel === next);
    });
  }

  document.querySelectorAll('#sheet-dns .dns-subtab').forEach((btn) =>
    btn.addEventListener('click', () => setDnsSubTab(btn.dataset.dnsTab))
  );

  let savingProvider = false;
  $('dns-provider-grid').addEventListener('click', async (e) => {
    if (savingProvider) return;
    const card = e.target.closest('[data-provider]');
    if (!card) return;
    const id = card.dataset.provider;
    const p = DNS_PROVIDERS.find((x) => x.id === id);
    if (!p) return;
    const previous = { id: state.selectedProvider, mode: getSelectedMode(), endpoint: $('upstream-dns').value };
    state.selectedProvider = id;
    if (id === 'custom') {
      setDnsSubTab('server');
      renderProviders();
      ($('dns-custom-card') || $('upstream-dns')).scrollIntoView({ behavior: smoothOrAuto(), block: 'center' });
      return;
    }
    let mode = getSelectedMode();
    if (!p.endpoints[mode]) {
      mode = Object.keys(p.endpoints)[0] || 'doh';
      const radio = document.querySelector(`input[name="upstream_mode"][value="${mode}"]`);
      if (radio) radio.checked = true;
    }
    const endpoint = p.endpoints[mode] || '';
    $('upstream-dns').value = endpoint;
    renderProviders();
    savingProvider = true;
    $('dns-provider-grid').setAttribute('aria-busy', 'true');
    try {
      await savePartialConfig({ upstream_mode: mode, upstream_dns: endpoint }, t('DNS switched to {name}', { name: p.name }));
    } catch (err) {
      // Keep any subsequent manual edits intact.
      if (state.selectedProvider === id && $('upstream-dns').value === endpoint && getSelectedMode() === mode) {
        state.selectedProvider = previous.id;
        $('upstream-dns').value = previous.endpoint;
        document.querySelector('input[name="upstream_mode"][value="' + previous.mode + '"]').checked = true;
        renderProviders();
      }
      toast(t('DNS save failed: {msg}', { msg: err.message }));
    } finally {
      savingProvider = false;
      $('dns-provider-grid').removeAttribute('aria-busy');
    }
  });

  document.querySelectorAll('input[name="upstream_mode"]').forEach((r) =>
    r.addEventListener('change', () => {
      const p = DNS_PROVIDERS.find((x) => x.id === state.selectedProvider);
      if (p && p.id !== 'custom') {
        const mode = getSelectedMode();
        if (p.endpoints[mode]) {
          $('upstream-dns').value = p.endpoints[mode];
        } else {
          state.selectedProvider = 'custom';
        }
      }
      renderProviders();
    })
  );

  ['upstream-dns', 'fallback-dns'].forEach((id) => {
    const el = $(id);
    if (el) el.addEventListener('focus', () => setTimeout(() => el.scrollIntoView({ behavior: smoothOrAuto(), block: 'center' }), 250));
  });

  $('upstream-dns').addEventListener('input', (e) => {
    const detected = detectProvider(e.target.value);
    if (detected !== state.selectedProvider) {
      state.selectedProvider = detected;
      renderProviders();
    } else {
      updateDnsSummary();
    }
  });

  document.querySelectorAll('[data-fallback]').forEach((btn) =>
    btn.addEventListener('click', () => {
      $('fallback-dns').value = btn.dataset.fallback;
    })
  );

  $('cache-size').addEventListener('input', (e) => updateCacheDisplay(e.target.value));
  $('btn-cache-dec').addEventListener('click', () => updateCacheDisplay(Number($('cache-size').value) - 512));
  $('btn-cache-inc').addEventListener('click', () => updateCacheDisplay(Number($('cache-size').value) + 512));

  $('settings-https-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    try {
      await savePartialConfig({ https_mitm_enabled: want }, want ? t('HTTPS MITM enabled') : t('HTTPS MITM disabled'));
    } catch (err) {
      e.target.checked = !want;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-ca-trust-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    if (!want && !await askSheet({ title: t('System Root CA Trust'), sub: t('Turn off the system Root CA? IHateAds removes its certificate and Certificate Transparency changes now. HTTPS filtering stops; DNS filtering, firewall and VPN keep working.'), label: t('Turn off'), icon: AM_ICO.shield, danger: true })) {
      e.target.checked = true;
      return;
    }
    try {
      await savePartialConfig(
        { system_ca_trust: want },
        want ? t('Root CA is being installed. Open browsers restart to load it.') : t('Root CA and Certificate Transparency changes are being removed')
      );
    } catch (err) {
      e.target.checked = !want;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-anti-adblock-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    updateShieldsPill();
    try {
      await savePartialConfig(
        { anti_adblock_enabled: want },
        want ? t('Anti-Adblock Bypass enabled') : t('Anti-Adblock Bypass disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      updateShieldsPill();
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-collapse-ads-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    updateShieldsPill();
    try {
      await savePartialConfig(
        { collapse_empty_ads: want },
        want ? t('Collapse Empty Ad Space enabled') : t('Collapse Empty Ad Space disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      updateShieldsPill();
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-cookie-reject-toggle')?.addEventListener('change', async (e) => {
    const want = e.target.checked;
    updateShieldsPill();
    try {
      await savePartialConfig(
        { cookie_auto_reject: want },
        want ? t('Cookie auto-reject enabled') : t('Cookie auto-reject disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      updateShieldsPill();
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-scam-page-toggle')?.addEventListener('change', async (e) => {
    const want = e.target.checked;
    updateShieldsPill();
    try {
      await savePartialConfig(
        { scam_warning_page: want },
        want ? t('Scam warning page enabled') : t('Scam warning page disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      updateShieldsPill();
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-privacy-shield-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    try {
      await savePartialConfig(
        { privacy_shield_enabled: want },
        want ? t('WebRTC & Privacy Shield enabled') : t('WebRTC & Privacy Shield disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-tracking-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    updateShieldsPill();
    try {
      await savePartialConfig(
        { strip_tracking_params: want },
        want ? t('URL Tracking Stripper enabled') : t('URL Tracking Stripper disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      updateShieldsPill();
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-element-picker-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    updateShieldsPill();
    try {
      await savePartialConfig(
        { element_picker_enabled: want },
        want ? t('Element Picker enabled') : t('Element Picker disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      updateShieldsPill();
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-rebinding-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    try {
      await savePartialConfig(
        { dns_rebinding_protection: want },
        want ? t('DNS Rebinding Protection enabled') : t('DNS Rebinding Protection disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  if ($('settings-strictdns-toggle')) $('settings-strictdns-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    try {
      await savePartialConfig(
        { strict_encrypted_dns: want },
        want ? t('Strict encrypted DNS enabled') : t('Strict encrypted DNS disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-dohblock-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    try {
      await savePartialConfig(
        { block_doh_bypass: want },
        want ? t('DoH bypass block enabled') : t('DoH bypass block disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  if ($('settings-sniblock-toggle')) $('settings-sniblock-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    try {
      await savePartialConfig(
        { sni_block: want },
        want ? t('Ad blocking for apps that skip DNS enabled') : t('Ad blocking for apps that skip DNS disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('settings-safesearch-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    try {
      await savePartialConfig(
        { safe_search_enabled: want },
        want ? t('SafeSearch enabled') : t('SafeSearch disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('proxy-killswitch-toggle').addEventListener('change', async (e) => {
    const want = e.target.checked;
    try {
      await savePartialConfig(
        { proxy: { kill_switch: want } },
        want ? t('VPN Kill Switch enabled') : t('VPN Kill Switch disabled')
      );
    } catch (err) {
      e.target.checked = !want;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  // v1.0.129: Routing Mode switches at once and saves in the background. Rapid taps never
  // abort or pile up requests: one save is in flight at a time, and when it returns only the
  // latest choice is sent (if it still differs from what the daemon has). A real failure
  // puts the control back to the daemon's mode with a clear message.
  const vpnModeSaver = createLatestSaver(
    (mode) => api('/api/config', { method: 'POST', body: { proxy: { vpn_mode: mode } }, timeout: 20000 }),
    {
      initial: state.vpnMode || 'exclude',
      onState: () => renderVpnScopeUI(),
      onSaved: (mode, res) => {
        if (res && res.config) applyConfigUI(res.config);
        toast(mode === 'include' ? t('VPN Include Mode active') : t('VPN Exclude Mode active'));
        refreshDashboard().catch(() => {});
      },
      onError: (err, confirmed) => {
        setVpnModeUI(confirmed);
        toast(t('Routing mode not changed: {msg}', { msg: err.message }));
      },
    }
  );
  state.vpnModeSaver = vpnModeSaver;

  document.querySelectorAll('input[name="proxy_vpn_mode"]').forEach((r) =>
    r.addEventListener('change', () => {
      const mode = document.querySelector('input[name="proxy_vpn_mode"]:checked')?.value || 'exclude';
      setVpnModeUI(mode);
      vpnModeSaver.set(mode);
    })
  );

  function setUsSubTab(tab) {
    const next = tab === 'discover' ? 'discover' : 'installed';
    document.querySelectorAll('#sheet-userscripts .us-subtab').forEach((btn) => {
      const on = btn.dataset.usTab === next;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', String(on));
    });
    document.querySelectorAll('#sheet-userscripts .us-subpanel').forEach((p) => {
      p.classList.toggle('active', p.dataset.usPanel === next);
    });
  }

  document.querySelectorAll('#sheet-userscripts .us-subtab').forEach((btn) =>
    btn.addEventListener('click', () => setUsSubTab(btn.dataset.usTab))
  );

  let usConfirmTimer = null;
  let usConfirmPending = null;

  function closeUsConfirmModal() {
    if (usConfirmTimer) {
      clearInterval(usConfirmTimer);
      usConfirmTimer = null;
    }
    usConfirmPending = null;
    const modal = $('us-confirm-modal');
    if (modal) modal.classList.add('hidden');
  }

  function openUsConfirmModal(item) {
    const modal = $('us-confirm-modal');
    const btn = $('us-cm-confirm');
    if (!modal || !btn) return;
    closeUsConfirmModal();
    usConfirmPending = item;
    $('us-cm-title').textContent = item.name;
    $('us-cm-source').textContent = `✓ ${item.source}`;
    $('us-cm-url').textContent = item.url;
    let sec = 5;
    btn.disabled = true;
    btn.textContent = t('Install in {s}s', { s: sec });
    modal.classList.remove('hidden');
    usConfirmTimer = setInterval(() => {
      sec -= 1;
      if (sec <= 0) {
        clearInterval(usConfirmTimer);
        usConfirmTimer = null;
        btn.disabled = false;
        btn.textContent = t('Install Script');
      } else {
        btn.textContent = t('Install in {s}s', { s: sec });
      }
    }, 1000);
  }

  if ($('us-discover-list')) {
    $('us-discover-list').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-us-discover]');
      if (!btn) return;
      const item = POPULAR_USERSCRIPTS.find((s) => s.id === btn.dataset.usDiscover);
      if (item) openUsConfirmModal(item);
    });
  }
  if ($('us-cm-close')) $('us-cm-close').addEventListener('click', closeUsConfirmModal);
  if ($('us-cm-cancel')) $('us-cm-cancel').addEventListener('click', closeUsConfirmModal);
  if ($('us-confirm-modal')) {
    $('us-confirm-modal').addEventListener('click', (e) => {
      if (e.target === $('us-confirm-modal')) closeUsConfirmModal();
    });
  }
  if ($('us-cm-confirm')) {
    $('us-cm-confirm').addEventListener('click', async () => {
      const item = usConfirmPending;
      if (!item) return;
      const btn = $('us-cm-confirm');
      btn.disabled = true;
      btn.textContent = t('Installing…');
      const script = {
        id: `${item.id}-${Date.now().toString(36)}`,
        name: item.name,
        enabled: true,
        domains: ['*'],
        code: '',
        source_url: item.url,
        source: item.source,
      };
      try {
        await savePartialConfig(usOps([...state.userscripts, script]), t('Added "{name}"', { name: item.name }));
        closeUsConfirmModal();
        renderDiscoverUserScripts();
        setTimeout(() => loadConfig().catch(() => {}), 2000);
        setTimeout(() => loadConfig().catch(() => {}), 5000);
      } catch (err) {
        btn.disabled = false;
        btn.textContent = t('Install Script');
        toast(t('Add failed: {msg}', { msg: err.message }));
      }
    });
  }

  // UserScripts events
  $('userscripts-list').addEventListener('change', async (e) => {
    const optKey = e.target.dataset.usOpt;
    if (optKey === 'mobile_hosts' || optKey === 'desktop_mode' || optKey === 'allow_html') {
      const i = Number(e.target.dataset.usIdx);
      const next = state.userscripts.map((u, j) => (j === i ? { ...u, [optKey]: e.target.checked } : u));
      try {
        await savePartialConfig(usOps(next), t('UserScript updated'));
      } catch (err) {
        e.target.checked = !e.target.checked;
        toast(t('Save failed: {msg}', { msg: err.message }));
      }
      return;
    }
    const idx = e.target.dataset.usToggle;
    if (idx === undefined) return;
    const next = state.userscripts.map((u, i) => (i === Number(idx) ? { ...u, enabled: e.target.checked } : u));
    try {
      await savePartialConfig(usOps(next), t('UserScript updated'));
      const item = next[Number(idx)];
      if (item && item.enabled && item.source_url && !item.version) {
        // Remote script: the daemon downloads it in the background; refresh to show its version.
        setTimeout(() => loadConfig().catch(() => {}), 2000);
        setTimeout(() => loadConfig().catch(() => {}), 5000);
      }
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('userscripts-list').addEventListener('click', async (e) => {
    const ob = e.target.closest('[data-us-opts]');
    if (ob) {
      const u = state.userscripts[Number(ob.dataset.usOpts)];
      if (!u) return;
      if (usOptsOpen.has(u.id)) usOptsOpen.delete(u.id);
      else usOptsOpen.add(u.id);
      renderUserScripts();
      if (usOptsOpen.has(u.id)) loadUsErrors();
      return;
    }
    const saveUs = async (next, msg) => {
      try {
        await savePartialConfig(usOps(next), msg);
        return true;
      } catch (err) {
        toast(t('Save failed: {msg}', { msg: err.message }));
        return false;
      }
    };
    const offAdd = e.target.closest('[data-us-offadd]');
    if (offAdd) {
      const i = Number(offAdd.dataset.usOffadd);
      const inp = document.querySelector(`[data-us-offin="${i}"]`);
      let host = String(inp?.value || '').trim().toLowerCase();
      try { if (/^[a-z]+:\/\//.test(host)) host = new URL(host).hostname; } catch {}
      host = host.replace(/^\*\./, '').replace(/\/.*$/, '');
      if (!/^[a-z0-9.-]+\.[a-z0-9-]+$/.test(host)) {
        toast(t('Enter a site like example.com'));
        return;
      }
      const next = state.userscripts.map((u, j) => (j === i ? { ...u, disabled_sites: [...new Set([...(u.disabled_sites || []), host])] } : u));
      const offKey = `${state.userscripts[i]?.id}:off`;
      const offDraft = usDrafts.get(offKey);
      usDrafts.delete(offKey);
      if (!(await saveUs(next, t('UserScript updated'))) && offDraft !== undefined) {
        usDrafts.set(offKey, offDraft);
        if (inp && inp.isConnected) inp.value = offDraft;
      }
      return;
    }
    const offDel = e.target.closest('[data-us-offdel]');
    if (offDel) {
      const [i, k] = offDel.dataset.usOffdel.split(':').map(Number);
      const next = state.userscripts.map((u, j) => (j === i ? { ...u, disabled_sites: (u.disabled_sites || []).filter((_, x) => x !== k) } : u));
      await saveUs(next, t('UserScript updated'));
      return;
    }
    const edSave = e.target.closest('[data-us-editsave]');
    if (edSave) {
      const i = Number(edSave.dataset.usEditsave);
      const code = document.querySelector(`[data-us-editcode="${i}"]`)?.value || '';
      const domains = (document.querySelector(`[data-us-editdom="${i}"]`)?.value || '').split(',').map((x) => x.trim()).filter(Boolean);
      if (!code.trim() || !domains.length) {
        toast(t('Add a script URL, or code + domains'));
        return;
      }
      const next = state.userscripts.map((u, j) => (j === i ? { ...u, code, domains } : u));
      const sid = state.userscripts[i]?.id;
      if (await saveUs(next, t('UserScript updated'))) {
        usDrafts.delete(`${sid}:dom`);
        usDrafts.delete(`${sid}:code`);
      }
      return;
    }
    const ec = e.target.closest('[data-us-errclear]');
    if (ec) {
      const id = ec.dataset.usErrclear;
      try {
        await api('/api/userscripts/errors/clear', { method: 'POST', body: { id } });
        delete usErrors[id];
        renderUserScripts();
      } catch (err) {
        toast(t('Save failed: {msg}', { msg: err.message }));
      }
      return;
    }
    const btn = e.target.closest('[data-us-del]');
    if (!btn) return;
    const idx = Number(btn.dataset.usDel);
    const script = state.userscripts[idx];
    if (!script) return;
    confirmDanger(script.name || script.url || '', t('Delete UserScript'), async () => {
      // By identity: the list may have been re-read while the sheet was open.
      const next = state.userscripts.filter((s) => s !== script && !(script.id && s.id === script.id));
      try {
        await savePartialConfig(usOps(next), t('UserScript removed'));
      } catch (err) {
        toast(t('Remove failed: {msg}', { msg: err.message }));
      }
    });
  });

  $('us-add-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = $('us-name').value.trim();
    const url = ($('us-url')?.value || '').trim();
    let domains = $('us-domains').value.split(',').map((s) => s.trim()).filter(Boolean);
    const code = $('us-code').value.trim();
    if (!name) return;
    if (url && !/^https:\/\/\S+$/i.test(url)) {
      toast(t('Script URL must start with https://'));
      return;
    }
    if (!url && (!code || !domains.length)) {
      toast(t('Add a script URL, or code + domains'));
      return;
    }
    if (url && !domains.length) domains = ['*'];
    const script = {
      id: `us-${Date.now().toString(36)}`,
      name,
      enabled: true,
      domains,
      code: url ? '' : code,
      ...(url ? { source_url: url, source: 'Custom URL' } : {}),
    };
    try {
      await savePartialConfig(usOps([...state.userscripts, script]), t('Added "{name}"', { name }));
      if (script.source_url) {
        setTimeout(() => loadConfig().catch(() => {}), 5000);
        setTimeout(() => loadConfig().catch(() => {}), 15000);
      }
      $('us-name').value = '';
      if ($('us-url')) $('us-url').value = '';
      $('us-domains').value = '';
      $('us-code').value = '';
    } catch (err) {
      toast(t('Add failed: {msg}', { msg: err.message }));
    }
  });

  $('btn-goto-apps').addEventListener('click', () => {
    closeSheet(true);
    switchAppsMode('mitm');
    switchTab('https');
  });

  $('btn-goto-excluded').addEventListener('click', () => {
    closeSheet(true);
    switchAppsMode('exclude');
    switchTab('https');
  });

  $('apps-mode-bar').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-apps-mode]');
    if (btn) switchAppsMode(btn.dataset.appsMode);
  });

  $('app-scope-bar')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-app-scope]');
    if (!btn) return;
    state.appScope = btn.dataset.appScope;
    document.querySelectorAll('#app-scope-bar [data-app-scope]').forEach((c) =>
      setPressedOption(c, c === btn)
    );
    renderAppPane();
  });

  $('fw-search').addEventListener('input', debounce(() => renderFirewallApps(), 70));
  document.querySelectorAll('[data-fw-filter]').forEach((btn) =>
    btn.addEventListener('click', () => {
      state.fwFilter = btn.dataset.fwFilter;
      document.querySelectorAll('[data-fw-filter]').forEach((c) => c.classList.toggle('active', c === btn));
      renderFirewallApps();
    })
  );

  let fwSaveTimer = null;
  function scheduleFirewallSave() {
    $('fw-tab-count').textContent = state.firewallMap.size;
    $('fw-count-badge').textContent = state.firewallMap.size;
    $('fw-blocked-chip').textContent = state.firewallMap.size;
    clearTimeout(fwSaveTimer);
    fwSaveTimer = setTimeout(async () => {
      const batch = fwPending;
      fwPending = new Map();
      let res = null;
      let error = null;
      for (const [uid, prev] of batch) {
        const rule = state.firewallMap.get(uid) || fwNormalize({ uid });
        try {
          res = await api('/api/config', { method: 'POST', body: { firewall_set: { ...rule, uid } } });
        } catch (err) {
          error = err;
          // Roll back unless the app was changed again while this save ran.
          if (!fwPending.has(uid)) {
            if (prev) state.firewallMap.set(uid, prev);
            else state.firewallMap.delete(uid);
          }
        }
      }
      // Edits made while saving stay on screen until their own save runs.
      const local = new Map([...fwPending.keys()].map((uid) => [uid, state.firewallMap.get(uid)]));
      if (res && res.config) applyConfigUI(res.config);
      local.forEach((rule, uid) => (rule ? state.firewallMap.set(uid, rule) : state.firewallMap.delete(uid)));
      if (state.apps) renderFirewallApps(true);
      $('fw-tab-count').textContent = state.firewallMap.size;
      $('fw-count-badge').textContent = state.firewallMap.size;
      $('fw-blocked-chip').textContent = state.firewallMap.size;
      if (error) toast(t('Firewall save failed: {msg}', { msg: error.message }));
      else toast(t('Firewall updated ({n} apps)', { n: state.firewallMap.size }));
      refreshDashboard().catch(() => {});
    }, 350);
  }

  $('fw-list').addEventListener('click', (e) => {
    const more = e.target.closest('[data-fw-more]');
    if (more) {
      const uid = Number(more.dataset.fwMore);
      const prevOpen = state.fwOpenUid;
      state.fwOpenUid = prevOpen === uid ? null : uid;
      if (prevOpen != null && prevOpen !== uid) renderFirewallRow(prevOpen);
      renderFirewallRow(uid);
      return;
    }
    const day = e.target.closest('[data-fw-day]');
    if (day) {
      const uid = Number(day.dataset.uid);
      const cur = state.firewallMap.get(uid) || fwNormalize({ uid });
      const days = (cur.sched_days ^ (1 << Number(day.dataset.fwDay))) & 127;
      // The last day switched off turns the schedule off (the rule applies all the time again).
      fwSetRule(uid, { sched_days: days });
      renderFirewallRow(uid);
      scheduleFirewallSave();
      return;
    }
    const fBtn = e.target.closest('[data-fw-focus]');
    if (fBtn) {
      const uid = Number(fBtn.dataset.fwFocus);
      const cur = focusState().uids;
      const uids = cur.includes(uid) ? cur.filter((u) => u !== uid) : [...cur, uid];
      saveFocus({ uids });
      return;
    }
    const wBtn = e.target.closest('[data-fw-wifi]');
    const mBtn = e.target.closest('[data-fw-mobile]');
    if (!wBtn && !mBtn) return;
    const uid = Number((wBtn || mBtn).dataset.fwWifi || (wBtn || mBtn).dataset.fwMobile);
    const cur = state.firewallMap.get(uid) || fwNormalize({ uid });
    fwSetRule(uid, wBtn ? { block_wifi: !cur.block_wifi } : { block_mobile: !cur.block_mobile });
    renderFirewallRow(uid);
    scheduleFirewallSave();
  });
  $('fw-list').addEventListener('change', (e) => {
    const el = e.target;
    const uid = Number(el.dataset.uid || el.dataset.fwSchedOn);
    if (!uid) return;
    if (el.dataset.fwOpt) fwSetRule(uid, { [el.dataset.fwOpt]: el.checked });
    else if (el.dataset.fwSchedOn) {
      const cur = state.firewallMap.get(uid) || fwNormalize({ uid });
      // Default schedule: weekdays 09:00–17:00.
      fwSetRule(uid, el.checked
        ? { sched_days: cur.sched_days || 31, sched_start: cur.sched_days ? cur.sched_start : 540, sched_end: cur.sched_days ? cur.sched_end : 1020 }
        : { sched_days: 0, sched_start: 0, sched_end: 0 });
      if (el.checked && !fwBlocksAny(state.firewallMap.get(uid))) toast(t('Choose what to block first'));
    } else if (el.dataset.fwTime) {
      // A cleared time is ignored (00:00 could turn the schedule into an all-day rule).
      if (!el.value) { renderFirewallApps(); return; }
      fwSetRule(uid, { [el.dataset.fwTime]: fwMin(el.value) });
    }
    else return;
    renderFirewallRow(uid);
    scheduleFirewallSave();
  });
  $('fw-focus')?.addEventListener('click', (e) => {
    const forBtn = e.target.closest('[data-focus-for]');
    if (forBtn) {
      if (!focusState().uids.length) { toast(t('Mark apps with Focus in the list below.')); return; }
      const until = Math.floor(Date.now() / 1000) + Number(forBtn.dataset.focusFor) * 60;
      const time = new Date(until * 1000).toLocaleTimeString(document.documentElement.lang || undefined, { hour: '2-digit', minute: '2-digit' });
      saveFocus({ until }, t('Focus on until {time}', { time }));
      return;
    }
    if (e.target.closest('#focus-stop')) {
      saveFocus({ until: 0 }, t('Focus stopped'));
      return;
    }
    const day = e.target.closest('[data-focus-day]');
    if (day) saveFocus({ sched_days: (focusState().sched_days ^ (1 << Number(day.dataset.focusDay))) & 127 });
  });
  $('focus-sched-on')?.addEventListener('change', (e) => {
    const f = focusState();
    // Default: weekdays 22:00-07:00.
    saveFocus(e.target.checked
      ? { sched_days: f.sched_days || 31, sched_start: f.sched_days ? f.sched_start : 1320, sched_end: f.sched_days ? f.sched_end : 420 }
      : { sched_days: 0, sched_start: 0, sched_end: 0 });
  });
  ['focus-start', 'focus-end'].forEach((id) => $(id)?.addEventListener('change', (e) => {
    if (!e.target.value) return;
    saveFocus({ [id === 'focus-start' ? 'sched_start' : 'sched_end']: fwMin(e.target.value) });
  }));
  // The status line follows the clock (focus ends, schedule starts) while the page is open.
  setInterval(() => { if (!document.hidden && state.focus) renderFocus(); }, 30000);

  ['fw-new-wifi', 'fw-new-mobile'].forEach((id) => $(id)?.addEventListener('change', async () => {
    try {
      await savePartialConfig({ fw_new_apps_wifi: $('fw-new-wifi').checked, fw_new_apps_mobile: $('fw-new-mobile').checked },
        t('New apps setting saved'));
    } catch (err) {
      toast(t('Firewall save failed: {msg}', { msg: err.message }));
    }
  }));

  $('excl-search').addEventListener('input', debounce(() => renderExcludedApps(), 70));
  document.querySelectorAll('[data-excl-filter]').forEach((btn) =>
    btn.addEventListener('click', () => {
      state.exclFilter = btn.dataset.exclFilter;
      document.querySelectorAll('[data-excl-filter]').forEach((c) => c.classList.toggle('active', c === btn));
      renderExcludedApps();
    })
  );

  let exclSaveTimer = null;
  let gameSaveTimer = null;
  let dnsDirectSaveTimer = null;
  let vpnSaveTimer = null;
  let noVpnSaveTimer = null;
  $('excl-list').addEventListener('change', (e) => {
    const uid = e.target.dataset.exclUid;
    if (uid === undefined) return;
    if (e.target.checked) state.excludedUids.add(Number(uid));
    else state.excludedUids.delete(Number(uid));
    const row = e.target.closest('.app-row');
    if (row) row.classList.toggle('excluded-checked', e.target.checked);
    $('excluded-app-count').textContent = state.excludedUids.size;
    $('excluded-tab-count').textContent = state.excludedUids.size;
    $('settings-excluded-pill').textContent = state.excludedUids.size;
    $('excl-save-badge').textContent = t('Saving…');
    clearTimeout(exclSaveTimer);
    exclSaveTimer = setTimeout(async () => {
      try {
        await savePartialConfig(
          { excluded_uids: [...state.excludedUids].sort((a, b) => a - b) },
          t('Excluded {n} apps', { n: state.excludedUids.size })
        );
        $('excl-save-badge').textContent = t('Saved');
      } catch (err) {
        $('excl-save-badge').textContent = t('Save Failed');
        toast(t('Save failed: {msg}', { msg: err.message }));
      }
    }, 350);
  });

  $('excl-list').addEventListener('click', (e) => {
    const gBtn = e.target.closest('[data-game-uid]');
    if (gBtn) {
      const uid = Number(gBtn.dataset.gameUid);
      if (state.gamingUids.has(uid)) state.gamingUids.delete(uid);
      else state.gamingUids.add(uid);
      renderExcludedRow(uid);
      $('excl-save-badge').textContent = t('Saving…');
      clearTimeout(gameSaveTimer);
      gameSaveTimer = setTimeout(async () => {
        try {
          await savePartialConfig(
            { gaming_uids: [...state.gamingUids].sort((a, b) => a - b) },
            t('Gaming bypass: {n} apps', { n: state.gamingUids.size })
          );
          $('excl-save-badge').textContent = t('Saved');
        } catch (err) {
          $('excl-save-badge').textContent = t('Save Failed');
          toast(t('Save failed: {msg}', { msg: err.message }));
        }
      }, 350);
      return;
    }

    const dBtn = e.target.closest('[data-dnsdirect-uid]');
    if (dBtn) {
      // Issue #19: apps whose own DNS skips the IHateAds resolver (separate from Bypass).
      const uid = Number(dBtn.dataset.dnsdirectUid);
      if (state.dnsDirectUids.has(uid)) state.dnsDirectUids.delete(uid);
      else state.dnsDirectUids.add(uid);
      renderExcludedRow(uid);
      $('excl-save-badge').textContent = t('Saving…');
      clearTimeout(dnsDirectSaveTimer);
      dnsDirectSaveTimer = setTimeout(async () => {
        try {
          await savePartialConfig(
            { dns_direct_uids: [...state.dnsDirectUids].sort((a, b) => a - b) },
            t('Direct DNS apps: {n}', { n: state.dnsDirectUids.size })
          );
          $('excl-save-badge').textContent = t('Saved');
        } catch (err) {
          $('excl-save-badge').textContent = t('Save Failed');
          toast(t('Save failed: {msg}', { msg: err.message }));
        }
      }, 350);
      return;
    }

    const nBtn = e.target.closest('[data-novpn-uid]');
    if (nBtn) {
      const uid = Number(nBtn.dataset.novpnUid);
      if (state.vpnExcludeUids.has(uid)) state.vpnExcludeUids.delete(uid);
      else state.vpnExcludeUids.add(uid);
      renderExcludedRow(uid);
      renderVpnScopeUI();
      $('excl-save-badge').textContent = t('Saving…');
      clearTimeout(noVpnSaveTimer);
      noVpnSaveTimer = setTimeout(async () => {
        try {
          await savePartialConfig(
            { proxy: { vpn_exclude_uids: [...state.vpnExcludeUids].sort((a, b) => a - b) } },
            t('Apps outside the VPN: {n}', { n: state.vpnExcludeUids.size })
          );
          $('excl-save-badge').textContent = t('Saved');
        } catch (err) {
          $('excl-save-badge').textContent = t('Save Failed');
          toast(t('Save failed: {msg}', { msg: err.message }));
        }
      }, 350);
      return;
    }

    const vBtn = e.target.closest('[data-vpn-uid]');
    if (vBtn) {
      const uid = Number(vBtn.dataset.vpnUid);
      if (state.vpnIncludeUids.has(uid)) state.vpnIncludeUids.delete(uid);
      else state.vpnIncludeUids.add(uid);
      renderExcludedRow(uid);
      $('excl-save-badge').textContent = t('Saving…');
      clearTimeout(vpnSaveTimer);
      vpnSaveTimer = setTimeout(async () => {
        try {
          await savePartialConfig(
            { proxy: { vpn_include_uids: [...state.vpnIncludeUids].sort((a, b) => a - b) } },
            t('VPN apps: {n}', { n: state.vpnIncludeUids.size })
          );
          $('excl-save-badge').textContent = t('Saved');
        } catch (err) {
          $('excl-save-badge').textContent = t('Save Failed');
          toast(t('Save failed: {msg}', { msg: err.message }));
        }
      }, 350);
    }
  });

  const SHIELD_SVG =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z"/></svg>';
  const CHECK_OK_SVG =
    '<svg class="ico check-ico-ok" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"/></svg>';
  const CHECK_FAIL_SVG =
    '<svg class="ico check-ico-fail" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2C6.47 2 2 6.47 2 12s4.47 10 10 10 10-4.47 10-10S17.53 2 12 2zm5 13.59L15.59 17 12 13.41 8.41 17 7 15.59 10.59 12 7 8.41 8.41 7 12 10.59 15.59 7 17 8.41 13.41 12 17 15.59z"/></svg>';

  $('btn-run-bench').addEventListener('click', async () => {
    const btn = $('btn-run-bench');
    const lbl = $('bench-btn-label');
    const out = $('bench-results');
    const mode = getSelectedMode();
    btn.disabled = true;
    btn.classList.add('spinning');
    lbl.textContent = t('Testing…');
    out.classList.remove('hidden');
    out.innerHTML = `<p class="empty">${esc(t('Benchmarking {mode} providers…', { mode: mode.toUpperCase() }))}</p>`;
    try {
      const res = await api('/api/dns/benchmark', { method: 'POST', body: { mode }, timeout: 30000 });
      const rows = res.results || [];
      if (!rows.length) {
        out.innerHTML = `<p class="empty">${esc(t('No benchmark results returned.'))}</p>`;
        return;
      }
      const maxMs = Math.max(80, ...rows.filter((r) => r.ok).map((r) => Number(r.avg_ms || 0)));
      const resMode = res.mode || mode;
      out.innerHTML = rows
        .map((r) => {
          const avg = Math.round(Number(r.avg_ms || 0));
          const tier = !r.ok ? 'slow' : avg < 60 ? 'fast' : avg <= 150 ? 'med' : 'slow';
          const pct = r.ok ? Math.max(8, Math.min(100, Math.round((avg / maxMs) * 100))) : 100;
          return `<div class="bench-row${r.recommended ? ' recommended' : ''}">
            <div class="bench-top">
              <div class="bench-left">
                <span class="bench-name">${esc(r.name)}</span>
                ${r.recommended ? `<span class="badge ms-fast">${esc(t('Fastest'))}</span>` : ''}
              </div>
              <div class="bench-right">
                <span class="badge ms-${tier}">${r.ok ? fmtUnit(avg, 'millisecond') : esc(t('Failed'))}</span>
                ${
                  r.ok
                    ? `<button type="button" class="btn btn-xs btn-allow" data-bench-mode="${esc(resMode)}" data-bench-endpoint="${esc(r.endpoint)}" data-bench-id="${esc(r.id)}">${esc(t('Apply'))}</button>`
                    : ''
                }
              </div>
            </div>
            <div class="bench-bar-track"><div class="bench-bar-fill bar-${tier}" style="width:${pct}%"></div></div>
          </div>`;
        })
        .join('');
    } catch (err) {
      out.innerHTML = `<p class="empty">${esc(t('Benchmark failed: {msg}', { msg: err.message }))}</p>`;
      toast(t('Benchmark failed: {msg}', { msg: err.message }));
    } finally {
      btn.disabled = false;
      btn.classList.remove('spinning');
      lbl.textContent = t('Run Benchmark');
    }
  });

  $('bench-results').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-bench-endpoint]');
    if (!btn) return;
    const mode = btn.dataset.benchMode || getSelectedMode();
    const endpoint = btn.dataset.benchEndpoint;
    const id = btn.dataset.benchId;
    btn.disabled = true;
    try {
      const radio = document.querySelector(`input[name="upstream_mode"][value="${mode}"]`);
      if (radio) radio.checked = true;
      $('upstream-dns').value = endpoint;
      state.selectedProvider = DNS_PROVIDERS.some((p) => p.id === id) ? id : detectProvider(endpoint);
      renderProviders();
      await savePartialConfig({ upstream_mode: mode, upstream_dns: endpoint }, t('Applied {endpoint}', { endpoint }));
    } catch (err) {
      toast(t('Apply failed: {msg}', { msg: err.message }));
    } finally {
      btn.disabled = false;
    }
  });

  $('btn-run-leak').addEventListener('click', async () => {
    const btn = $('btn-run-leak');
    const lbl = $('leak-btn-label');
    const out = $('leak-results');
    btn.disabled = true;
    btn.classList.add('spinning');
    lbl.textContent = t('Testing…');
    out.classList.remove('hidden');
    out.innerHTML = `<p class="empty">${esc(t('Running DNS leak & firewall diagnostics…'))}</p>`;
    try {
      const res = await api('/api/dns/leak-test', { method: 'POST', timeout: 25000 });
      const st = res.status === 'protected' || res.status === 'warning' ? res.status : 'leaking';
      const title =
        st === 'protected'
          ? t('No DNS Leak — Protected')
          : st === 'warning'
            ? t('Partial Protection — Warning')
            : t('DNS Leaking');
      const ips = res.resolver_ips || [];
      const checks = res.checks || [];
      out.innerHTML = `
        <div class="leak-banner leak-banner-${st}">
          ${SHIELD_SVG}
          <div class="leak-banner-text">
            <strong>${esc(title)}</strong>
            <span>${esc((res.upstream_mode || 'doh').toUpperCase())} · ${esc(res.upstream_dns || '—')}</span>
          </div>
        </div>
        <div class="ip-chips">
          <span class="muted">${esc(t('Egress Resolver:'))}</span>
          ${ips.length ? ips.map((ip) => `<span class="ip-chip">${esc(ip)}</span>`).join('') : `<span class="badge ms-med">${esc(t('None detected'))}</span>`}
        </div>
        ${checks
          .map(
            (c) => `<div class="check-row">
              <div class="check-left">${c.ok ? CHECK_OK_SVG : CHECK_FAIL_SVG}<span class="check-name">${esc(c.name)}</span></div>
              <span class="check-detail" title="${esc(c.detail)}">${esc(c.detail)}</span>
            </div>`
          )
          .join('')}`;
    } catch (err) {
      out.innerHTML = `<p class="empty">${esc(t('Leak test failed: {msg}', { msg: err.message }))}</p>`;
      toast(t('Leak test failed: {msg}', { msg: err.message }));
    } finally {
      btn.disabled = false;
      btn.classList.remove('spinning');
      lbl.textContent = t('Run Leak Test');
    }
  });

  $('btn-settings-clear-logs').addEventListener('click', () => confirmDanger(t('Clear Logs'), t('Clear Logs'), async () => {
    try {
      await api('/api/logs', { method: 'DELETE' });
      resetClearedLogs();
      toast(t('Query logs cleared'));
    } catch (err) {
      toast(t('Clear failed: {msg}', { msg: err.message }));
    }
  }));

  $('settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const mode = getSelectedMode();
    const upstream_dns = $('upstream-dns').value.trim();
    const fallback_dns = $('fallback-dns').value.trim();
    const cache_size = Math.max(0, parseInt($('cache-size').value, 10) || 4096);
    const cfgNow = state.config || {};
    const changed = upstream_dns !== (cfgNow.upstream_dns || '') || mode !== (cfgNow.upstream_mode || 'doh');
    if (changed && upstream_dns && cfgNow.validate_upstream !== false) {
      const btn = $('btn-save-settings');
      btn.disabled = true;
      const old = btn.textContent;
      btn.textContent = t('Testing…');
      let res;
      try {
        res = await api('/api/dns/test', { method: 'POST', body: { mode, upstream: upstream_dns }, timeout: 12000 });
      } catch (err) {
        res = { ok: false, error: err.message };
      } finally {
        btn.disabled = false;
        btn.textContent = old;
      }
      if (!res.ok && !await askSheet({ title: t('Upstream DNS Mode'), sub: t('{server} did not answer ({msg}). Save it anyway?', { server: upstream_dns, msg: res.error || '' }), label: t('Save'), icon: AM_ICO.list })) return;
      if (res.ok) toast(t('{server} answered in {ms} ms', { server: upstream_dns, ms: res.ms }));
    }
    try {
      await savePartialConfig({ upstream_mode: mode, upstream_dns, fallback_dns, cache_size }, t('Settings saved & applied'));
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  // Adaptive periodic polling (exponential backoff while offline, immediate resume on visibilitychange)
  let pollInFlight = false;
  let pollDelayMs = 2500;
  let pollTimer = null;

  async function runPoll() {
    clearTimeout(pollTimer);
    if (document.hidden) return;
    if (!pollInFlight) {
      pollInFlight = true;
      try {
        if (state.tab === 'dashboard') await refreshDashboard();
        else if (!(state.tab === 'logs' && $('logs-autorefresh').checked)) {
          // Keep the top badge, the offline banner and the Filter Lists row live on every
          // tab (a daemon restart is noticed on the HTTPS and app pages too).
          const st = await fetchStatus();
          state.status = st;
          setProtectionUI(st.enabled);
          renderListsUpdate(st);
        }
        else if (state.tab === 'logs' && $('logs-autorefresh').checked) await refreshLogs();
        if (usSheetOpen() && Date.now() - lastUsSync > 4000) {
          // A fresh revision equal to the one last read: nothing to re-read but the errors.
          if (state.configRev != null && state.configRev === usSyncedRev && Date.now() - state.configRevAt < 6000) {
            lastUsSync = Date.now();
            if (usOptsOpen.size) loadUsErrors();
          } else syncUserScripts();
        }
      } catch (_) {
        // Errors handled inside refreshDashboard/refreshLogs via setOnline(false)
      } finally {
        pollInFlight = false;
        pollDelayMs = state.online ? 2500 : state.starting ? 1000 : Math.min(20000, pollDelayMs * 2);
      }
    }
    if (!document.hidden) pollTimer = setTimeout(runPoll, pollDelayMs);
  }

  // Scripts added from the browser (in-page installer) show up as soon as the WebUI is back on screen.
  // Some root managers do not report the page as hidden while another app is in front, so the
  // list is also re-read on focus and every few seconds while Site Scripts is open.
  let usSyncInFlight = false;
  let lastUsSync = 0;
  let usSyncedRev = null;
  function usSheetOpen() {
    const sheet = $('category-sheet');
    const panel = document.querySelector('#category-sheet-body .sheet-panel[data-sheet-panel="userscripts"]');
    return !!(sheet && !sheet.classList.contains('hidden') && panel && panel.classList.contains('active'));
  }
  async function syncUserScripts() {
    if (usSyncInFlight) return;
    usSyncInFlight = true;
    state.usStale = false;
    lastUsSync = Date.now();
    // Taken before the read: a change saved meanwhile shows a newer revision and is read next.
    usSyncedRev = state.configRev != null ? state.configRev : null;
    try {
      if (usOptsOpen.size) loadUsErrors();
      const cfg = await api('/api/config');
      const next = Array.isArray(cfg.userscripts) ? cfg.userscripts : [];
      if (JSON.stringify(next) !== JSON.stringify(state.userscripts || [])) {
        state.userscripts = next;
        renderUserScripts();
        renderDiscoverUserScripts();
      }
    } catch (_) {
      // Offline: the next poll shows it.
      usSyncedRev = null;
    } finally {
      usSyncInFlight = false;
    }
  }

  // The full config (with every script's code) is only re-read where the list is shown: the
  // Site Scripts sheet or the Settings page with its count (opening Settings reloads the
  // config anyway). focus, pageshow and visibilitychange often fire together: one read for all.
  function syncUserScriptsIfShown() {
    if (usSheetOpen() || state.tab === 'settings') {
      if (Date.now() - lastUsSync > 250) syncUserScripts();
    } else {
      state.usStale = true;
    }
  }
  document.addEventListener('visibilitychange', () => {
    clearTimeout(pollTimer);
    if (!document.hidden) {
      pollDelayMs = 2500;
      runPoll();
      syncUserScriptsIfShown();
    }
  });
  window.addEventListener('focus', () => syncUserScriptsIfShown());
  window.addEventListener('pageshow', () => syncUserScriptsIfShown());
  pollTimer = setTimeout(runPoll, pollDelayMs);
  // Grace ended with the daemon still down: show the real offline state at once.
  setTimeout(() => {
    if (!state.online && state.starting) {
      state.starting = false;
      setOnline(false);
    }
  }, STARTUP_GRACE_MS + 500);

  // Root VPN / Proxy & Saved Profiles bindings
  document.querySelectorAll('input[name="proxy_protocol"]').forEach((r) =>
    r.addEventListener('change', syncProxyPanels)
  );

  $('prof-name').addEventListener('input', updateDetectedProfilePill);
  $('proxy-host').addEventListener('input', updateDetectedProfilePill);
  $('wg-config').addEventListener('input', () => {
    renderWgPreview();
    if (!$('prof-name').value.trim()) {
      const meta = detectProfileMeta('wireguard', $('wg-config').value, '', '');
      if (meta.country) $('prof-name').value = meta.suggestedName;
    }
  });
  $('btn-import-wg').addEventListener('click', () => $('wg-file-input').click());
  let nordCountriesLoaded = false;
  const NORD_ID = 'nordvpn';
  const ccFlag = (cc) => (/^[A-Z]{2}$/.test(cc || '') ? String.fromCodePoint(...[...cc].map((ch) => 0x1f1a5 + ch.charCodeAt(0))) : '🌐');
  function showNordState(signedIn) {
    const changed = state.nordSignedIn !== signedIn;
    state.nordSignedIn = signedIn;
    if (changed && typeof renderProxyProfiles === 'function') renderProxyProfiles();
    $('nord-signin').classList.toggle('hidden', signedIn);
    $('nord-signed').classList.toggle('hidden', !signedIn);
    const pill = $('nord-state-pill');
    pill.textContent = signedIn ? t('Signed in') : 'WireGuard';
    pill.classList.toggle('on', signedIn);
  }
  async function loadNordCountries() {
    if (nordCountriesLoaded) return;
    try {
      const res = await api('/api/proxy/nordvpn/countries', { timeout: 30000 });
      if (!res || !res.ok || !Array.isArray(res.countries)) return;
      const sel = $('nord-country');
      const nord = state.proxyProfiles.find((p) => p.id === NORD_ID);
      for (const c of res.countries) {
        const o = document.createElement('option');
        o.value = String(c.id);
        o.textContent = `${ccFlag(c.code)} ${c.name}`;
        o.dataset.cc = c.code;
        sel.appendChild(o);
      }
      if (nord && nord.country) {
        const o = [...sel.options].find((x) => x.dataset.cc === nord.country);
        if (o) sel.value = o.value;
      }
      nordCountriesLoaded = true;
    } catch (_) { /* list stays at Fastest server */ }
  }
  // Signed in: the NordVPN card stays open in Profiles and shows the live connection.
  function updateNordCard() {
    const box = $('nord-box');
    if (!box || state.nordSignedIn === undefined) return;
    const signed = !!state.nordSignedIn;
    $('btn-nord-open').classList.toggle('hidden', signed);
    document.querySelector('.vpn-add-actions')?.classList.toggle('single', signed);
    if (signed) box.classList.remove('hidden');
    const nord = (state.proxyProfiles || []).find((p) => p.id === NORD_ID);
    const on = signed && !!nord && state.activeProxyId === NORD_ID && $('proxy-toggle').checked;
    const gaveUp = signed && !on && state.nordGaveUp && state.activeProxyId === NORD_ID;
    const warn = $('nord-warn');
    if (warn) {
      let msg = '';
      if (gaveUp) msg = t('NordVPN stopped answering, so the VPN was turned off. Check that your subscription is active, then connect again.');
      else if (on && state.proxyNoResponse) {
        msg = state.nordRepicks >= 3
          ? t('NordVPN is not answering. Check that your subscription is active, or sign out and sign in again.')
          : t('This server is not answering. Switching to another one…');
      }
      warn.textContent = msg;
      warn.classList.toggle('hidden', !msg);
    }
    $('nord-conn').classList.toggle('hidden', !on);
    $('btn-nord-disconnect').classList.toggle('hidden', !on);
    $('btn-nord-connect').textContent = on ? t('Switch server') : t('Connect');
    if (on) {
      const cfg = nord.wg_config || '';
      const host = (cfg.match(/^#\s*(\S+\.nordvpn\.com)\s*$/im) || [])[1] || '';
      const station = ((cfg.match(/^\s*Endpoint\s*=\s*([^:\s]+)/im) || [])[1]) || '';
      const ip = state.proxyEgressIp || station;
      $('nord-conn-flag').textContent = nord.flag || '🌐';
      $('nord-conn-title').textContent = t('Connected to {name}', { name: (nord.name || '').replace(/^NordVPN\s*/, '') || 'NordVPN' });
      $('nord-conn-sub').textContent = [host, ip ? `IP ${ip}` : ''].filter(Boolean).join(' · ');
    }
  }
  async function refreshNordStatus(tries = 0) {
    try {
      const st = await api('/api/proxy/nordvpn/status');
      if (!st || st.ok === false) throw new Error('status');
      showNordState(!!st.signed_in);
      if (st.signed_in) loadNordCountries();
    } catch (_) {
      // The API may still be waking up: try again shortly so the card is not missing.
      if (tries < 5) setTimeout(() => refreshNordStatus(tries + 1), 2000);
    }
    updateNordCard();
  }
  refreshNordStatus();
  $('btn-nord-disconnect').addEventListener('click', async () => {
    try {
      await savePartialConfig({ proxy: { enabled: false } }, t('Disconnected'));
    } catch (err) {
      toast(err.message, 3500);
    }
  });
  $('btn-nord-open').addEventListener('click', async () => {
    const box = $('nord-box');
    const willShow = box.classList.contains('hidden');
    box.classList.toggle('hidden', !willShow);
    if (!willShow) return;
    $('vpn-add-form-wrap')?.classList.add('hidden');
    try {
      const st = await api('/api/proxy/nordvpn/status');
      showNordState(!!(st && st.signed_in));
      if (st && st.signed_in) loadNordCountries();
    } catch (_) { showNordState(false); }
  });
  $('btn-nord-login').addEventListener('click', async () => {
    const token = $('nord-token').value.trim();
    if (!token) { toast(t('Enter your access token')); $('nord-token').focus(); return; }
    const btn = $('btn-nord-login');
    btn.disabled = true;
    try {
      const res = await api('/api/proxy/nordvpn/login', { method: 'POST', body: { token }, timeout: 45000 });
      $('nord-token').value = '';
      if (!res || !res.ok) {
        toast(res && res.error === 'token rejected' ? t('NordVPN did not accept this token') : t('Could not sign in to NordVPN'), 3500);
        return;
      }
      showNordState(true);
      loadNordCountries();
      updateNordCard();
      toast(t('Signed in to NordVPN'));
    } catch (_) {
      toast(t('Could not sign in to NordVPN'), 3500);
    } finally {
      btn.disabled = false;
    }
  });
  $('btn-nord-connect').addEventListener('click', async () => {
    const btn = $('btn-nord-connect');
    btn.disabled = true;
    try {
      const country = Number($('nord-country').value) || 0;
      const res = await api('/api/proxy/nordvpn/connect', { method: 'POST', body: { country_id: country }, timeout: 45000 });
      if (!res || !res.ok) {
        if (res && res.error === 'not signed in') showNordState(false);
        toast(t('Could not connect to NordVPN'), 3500);
        return;
      }
      const prof = {
        id: NORD_ID,
        name: res.name,
        country: res.country_code || '',
        flag: ccFlag(res.country_code),
        provider: 'NordVPN',
        protocol: 'wireguard',
        host: '',
        port: 1080,
        username: '',
        password: '',
        wg_config: res.wg_config,
      };
      const others = state.proxyProfiles.filter((p) => p.id !== NORD_ID);
      await savePartialConfig(
        {
          proxy_profiles: [prof, ...others],
          active_proxy_id: NORD_ID,
          proxy: {
            enabled: true,
            protocol: 'wireguard',
            host: '',
            port: 1080,
            username: '',
            password: '',
            wg_config: res.wg_config,
            route_dns: true,
            route_https: $('proxy-route-https').checked,
          },
        },
        t('Connected to {name}', { name: `${prof.flag} ${prof.name}` })
      );
    } catch (err) {
      toast(t('Connect failed: {msg}', { msg: err.message }), 3500);
    } finally {
      btn.disabled = false;
    }
  });
  $('btn-nord-logout').addEventListener('click', async () => {
    try {
      // The daemon removes the key everywhere (profile, live tunnel, backup) and turns the
      // tunnel off when it was the NordVPN one.
      const res = await api('/api/proxy/nordvpn/logout', { method: 'POST', body: {} });
      if (!res || !res.ok) throw new Error('logout');
      showNordState(false);
      if (res.config) applyConfigUI(res.config);
      refreshDashboard().catch(() => {});
      updateNordCard();
      toast(t('Signed out of NordVPN'));
    } catch (_) {
      toast(t('Could not sign out'), 3500);
    }
  });
  $('wg-file-input').addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const content = String(reader.result || '').trim();
      $('wg-config').value = content;
      const baseName = file.name.replace(/\.(conf|txt)$/i, '');
      const meta = detectProfileMeta('wireguard', content, '', baseName);
      $('prof-name').value = meta.country ? `${meta.suggestedName} (${baseName})` : baseName;
      renderWgPreview();
      toast(t('Imported {file}', { file: file.name }));
    };
    reader.readAsText(file);
    e.target.value = '';
  });

  function collectProxyConfig() {
    const protocol = getProxyProtocol();
    const defaultPort = protocol === 'http' ? 8080 : 1080;
    return {
      enabled: $('proxy-toggle').checked,
      protocol,
      host: $('proxy-host').value.trim(),
      port: Math.max(1, Math.min(65535, parseInt($('proxy-port').value, 10) || defaultPort)),
      username: $('proxy-user').value.trim(),
      password: $('proxy-pass').value,
      wg_config: $('wg-config').value.trim(),
      route_dns: true,
      route_https: $('proxy-route-https').checked,
    };
  }

  // An empty port uses the protocol default; a typed port out of range is refused, not clamped.
  function proxyPortInvalid() {
    return String($('proxy-port').value).trim() !== '' && readNumberField('proxy-port', 1, 65535) === null;
  }
  function buildProfileFromForm() {
    const cfg = collectProxyConfig();
    const rawName = $('prof-name').value.trim();
    const meta = detectProfileMeta(cfg.protocol, cfg.wg_config, cfg.host, rawName);
    return {
      id: `prof-${Date.now().toString(36)}`,
      name: rawName || meta.suggestedName,
      country: meta.country,
      flag: meta.flag,
      provider: meta.provider,
      protocol: cfg.protocol,
      host: cfg.host,
      port: cfg.port,
      username: cfg.username,
      password: cfg.password,
      wg_config: cfg.wg_config,
    };
  }

  function clearProfileForm() {
    dirtyForms.delete('proxy');
    $('prof-name').value = '';
    $('wg-config').value = '';
    $('proxy-host').value = '';
    $('proxy-port').value = '';
    $('proxy-user').value = '';
    $('proxy-pass').value = '';
    renderWgPreview();
  }

  function validateWgConf(text) {
    if (!text || !text.trim()) return t('WireGuard .conf is empty. Paste or import a valid .conf file first.');
    const missing = [];
    if (!/^\s*PrivateKey\s*=\s*\S+/im.test(text)) missing.push('PrivateKey');
    if (!/^\s*PublicKey\s*=\s*\S+/im.test(text)) missing.push('PublicKey');
    if (!/^\s*Endpoint\s*=\s*\S+/im.test(text)) missing.push('Endpoint');
    if (!/^\s*Address\s*=\s*\S+/im.test(text)) missing.push('Address');
    return missing.length ? t('Invalid WireGuard .conf — missing: {list}', { list: missing.join(', ') }) : null;
  }

  function showProxyBanner(ok, msg) {
    const bar = $('proxy-test-result');
    bar.className = `proxy-test-bar ${ok ? 'proxy-test-ok' : 'proxy-test-err'}`;
    bar.classList.remove('hidden');
    bar.textContent = msg;
  }

  $('btn-save-profile').addEventListener('click', async () => {
    const prof = buildProfileFromForm();
    if (prof.protocol === 'wireguard') {
      const wgErr = validateWgConf(prof.wg_config);
      if (wgErr) {
        showProxyBanner(false, wgErr);
        toast(wgErr, 3500);
        return;
      }
    } else if (!prof.host) {
      showProxyBanner(false, t('Enter a proxy host/IP first.'));
      return;
    } else if (proxyPortInvalid()) {
      return;
    }
    const nextProfiles = [...state.proxyProfiles, prof];
    const activeId = state.activeProxyId || prof.id;
    const btn = $('btn-save-profile');
    btn.disabled = true;
    try {
      await savePartialConfig(
        { proxy_profiles: nextProfiles, active_proxy_id: activeId },
        t('Saved {name}', { name: `${prof.flag} ${prof.name}` })
      );
      clearProfileForm();
      $('vpn-add-form-wrap')?.classList.add('hidden');
    } catch (err) {
      showProxyBanner(false, err.message);
      toast(t('Save failed: {msg}', { msg: err.message }), 3500);
    } finally {
      btn.disabled = false;
    }
  });

  $('btn-save-proxy').addEventListener('click', async () => {
    const prof = buildProfileFromForm();
    if (prof.protocol === 'wireguard') {
      const wgErr = validateWgConf(prof.wg_config);
      if (wgErr) {
        showProxyBanner(false, wgErr);
        toast(wgErr, 3500);
        return;
      }
    } else if (!prof.host) {
      showProxyBanner(false, t('Enter a proxy host/IP first.'));
      return;
    } else if (proxyPortInvalid()) {
      return;
    }
    const nextProfiles = [...state.proxyProfiles, prof];
    const proxyCfg = {
      enabled: true,
      protocol: prof.protocol,
      host: prof.host,
      port: prof.port,
      username: prof.username,
      password: prof.password,
      wg_config: prof.wg_config,
      route_dns: true,
      route_https: $('proxy-route-https').checked,
    };
    const btn = $('btn-save-proxy');
    btn.disabled = true;
    try {
      await savePartialConfig(
        { proxy_profiles: nextProfiles, active_proxy_id: prof.id, proxy: proxyCfg },
        t('Connected to {name}', { name: `${prof.flag} ${prof.name}` })
      );
      clearProfileForm();
      $('vpn-add-form-wrap')?.classList.add('hidden');
      $('proxy-test-result').classList.add('hidden');
    } catch (err) {
      showProxyBanner(false, err.message);
      toast(t('Connect failed: {msg}', { msg: err.message }), 3500);
    } finally {
      btn.disabled = false;
    }
  });

  $('proxy-profiles-list').addEventListener('click', async (e) => {
    const delBtn = e.target.closest('[data-prof-del]');
    if (delBtn) {
      const id = delBtn.dataset.profDel;
      const prof = state.proxyProfiles.find((p) => p.id === id);
      if (!prof) return;
      confirmDanger(`${prof.flag || '🌐'} ${prof.name || ''}`.trim(), t('Delete profile'), () => deleteProfile(id));
      return;
    }
    async function deleteProfile(id) {
      const target = state.proxyProfiles.find((p) => p.id === id);
      const next = state.proxyProfiles.filter((p) => p.id !== id);
      const wasActive = state.activeProxyId === id;
      const nextActive = wasActive ? (next[0]?.id || '') : state.activeProxyId;
      const patch = { proxy_profiles: next, active_proxy_id: nextActive };
      const persisted = Array.isArray(state.config?.proxy_profiles) && state.config.proxy_profiles.some((p) => p.id === id);
      if (!persisted && target) {
        // Legacy profile lives only in the UI, surfaced from the old single config;
        // clear its source fields or it gets re-created on the next config load.
        patch.proxy = { enabled: false, host: '', username: '', password: '', wg_config: '' };
      } else if (wasActive && $('proxy-toggle').checked) {
        patch.proxy = { enabled: false };
      }
      try {
        await savePartialConfig(patch, t('Profile removed'));
      } catch (err) {
        toast(t('Delete failed: {msg}', { msg: err.message }));
      }
    }

    const connEl = e.target.closest('[data-prof-connect]');
    if (!connEl) return;
    const id = connEl.dataset.profConnect;
    const prof = state.proxyProfiles.find((p) => p.id === id);
    if (!prof) return;
    toast(t('Connecting to {name}…', { name: `${prof.flag || '🌐'} ${prof.name}` }), 8000);
    try {
      const persisted = Array.isArray(state.config?.proxy_profiles) && state.config.proxy_profiles.some((p) => p.id === id);
      if (!persisted) {
        await api('/api/proxy/profiles', { method: 'POST', body: { action: 'save', profile: prof }, timeout: 10000 });
      }
      const res = await api('/api/proxy/profiles', {
        method: 'POST',
        body: { action: 'activate', id: prof.id },
        timeout: 15000,
      });
      if (res.config) applyConfigUI(res.config);
      else await loadConfig();
      $('proxy-test-result').classList.add('hidden');
      toast(t('Connected: {name}', { name: `${prof.flag || '🌐'} ${prof.name}` }));
      refreshDashboard().catch(() => {});
    } catch (err) {
      showProxyBanner(false, err.message);
      toast(t('Connect failed: {msg}', { msg: err.message }), 3500);
    }
  });

  // Issue #33: one WireGuard switch request at a time. Taps while one is running only remember
  // the last wanted state, which is sent when it finishes; the daemon applies the last one too.
  var proxyToggleBusy = false;
  var proxyToggleWant = null;
  $('proxy-toggle').addEventListener('change', (e) => {
    proxyToggleWant = e.target.checked;
    if (!proxyToggleBusy) runProxyToggles();
  });
  async function runProxyToggles() {
    proxyToggleBusy = true;
    try {
      while (proxyToggleWant !== null) {
        const want = proxyToggleWant;
        proxyToggleWant = null;
        await sendProxyToggle(want);
      }
    } finally {
      proxyToggleBusy = false;
    }
  }
  async function sendProxyToggle(want) {
    const toggle = $('proxy-toggle');
    const activeProf =
      state.proxyProfiles.find((p) => p.id === state.activeProxyId) || state.proxyProfiles[0] || null;
    let payload;
    if (activeProf) {
      payload = {
        enabled: want,
        active_proxy_id: activeProf.id,
        protocol: activeProf.protocol || 'wireguard',
        host: activeProf.host || '',
        port: activeProf.port || 1080,
        username: activeProf.username || '',
        password: activeProf.password || '',
        wg_config: activeProf.wg_config || '',
        route_dns: true,
        route_https: $('proxy-route-https').checked,
      };
    } else {
      payload = { ...collectProxyConfig(), enabled: want };
    }
    if (want && payload.protocol === 'wireguard') {
      const wgErr = validateWgConf(payload.wg_config);
      if (wgErr) {
        if (proxyToggleWant === null) toggle.checked = false;
        $('vpn-add-form-wrap')?.classList.remove('hidden');
        showProxyBanner(false, wgErr);
        toast(wgErr, 3500);
        return;
      }
    }
    try {
      const res = await api('/api/proxy/toggle', { method: 'POST', body: payload, timeout: 20000, keepOnline: true });
      $('proxy-test-result').classList.add('hidden');
      renderProxyProfiles();
      if (proxyToggleWant === null) toast(res.enabled ? t('Root VPN / Proxy enabled') : t('Root VPN / Proxy disabled'));
      refreshDashboard().catch(() => {});
    } catch (err) {
      if (err.name === 'AbortError') {
        // Still switching in the daemon: wait for it and show what it really did.
        toast(t('Applying…'), 2500);
        await waitForWireGuard();
        return;
      }
      if (proxyToggleWant === null) toggle.checked = !want;
      showProxyBanner(false, err.message);
      toast(t('Toggle failed: {msg}', { msg: err.message }), 3500);
    }
  }

  // Waits (up to 45 s) until the daemon has finished changing the tunnel or its rules, then
  // shows the real state: the switch follows the saved config unless a newer tap is pending.
  var wgWaitRunning = false;
  async function waitForWireGuard() {
    if (wgWaitRunning) return;
    wgWaitRunning = true;
    try {
      const until = Date.now() + 45000;
      while (Date.now() < until) {
        await new Promise((r) => setTimeout(r, 1500));
        let st;
        try {
          st = await api('/api/status', { timeout: 5000, keepOnline: true });
        } catch (_) {
          continue;
        }
        if (st && st.proxy && st.proxy.busy) continue;
        if (st && st.proxy && proxyToggleWant === null) $('proxy-toggle').checked = !!st.proxy.enabled;
        break;
      }
    } finally {
      wgWaitRunning = false;
    }
    renderProxyProfiles();
    refreshDashboard().catch(() => {});
  }



  $('btn-test-proxy').addEventListener('click', async () => {
    const btn = $('btn-test-proxy');
    const lbl = $('proxy-test-label');
    const bar = $('proxy-test-result');
    const activeProf =
      state.proxyProfiles.find((p) => p.id === state.activeProxyId) || state.proxyProfiles[0] || null;
    const testBody =
      !$('vpn-add-form-wrap')?.classList.contains('hidden') && ($('wg-config').value.trim() || $('proxy-host').value.trim())
        ? collectProxyConfig()
        : activeProf
          ? {
              enabled: $('proxy-toggle').checked,
              protocol: activeProf.protocol || 'wireguard',
              host: activeProf.host || '',
              port: activeProf.port || 1080,
              username: activeProf.username || '',
              password: activeProf.password || '',
              wg_config: activeProf.wg_config || '',
            }
          : collectProxyConfig();

    btn.disabled = true;
    btn.classList.add('spinning');
    lbl.textContent = t('Testing…');
    bar.className = 'proxy-test-bar';
    bar.classList.remove('hidden');
    bar.textContent = t('Checking tunnel & egress IP…');
    try {
      const res = await api('/api/proxy/test', { method: 'POST', body: testBody, timeout: 10000 });
      if (res.ok) {
        const cc = (res.country || '').toUpperCase();
        const flag = cc ? countryCodeToFlag(cc) : '🌐';
        const geoTxt = cc ? `${flag} ${esc(cc)} · ` : `${flag} `;
        bar.className = 'proxy-test-bar proxy-test-ok';
        bar.innerHTML = `<span><strong>${esc(t('Connected'))}</strong> (${esc((res.protocol || testBody.protocol || 'VPN').toUpperCase())})</span><span class="ip-chip">${geoTxt}${esc(res.egress_ip || 'OK')} · ${fmtUnit(res.latency_ms ?? 0, 'millisecond')}</span>`;
      } else {
        bar.className = 'proxy-test-bar proxy-test-err';
        bar.textContent = res.error || t('Connection test failed');
      }
    } catch (err) {
      bar.className = 'proxy-test-bar proxy-test-err';
      bar.textContent = t('Test failed: {msg}', { msg: err.message });
    } finally {
      btn.disabled = false;
      btn.classList.remove('spinning');
      lbl.textContent = t('Test Connection');
    }
  });

  $('btn-check-update').addEventListener('click', () => checkForUpdates(true));
  document.querySelectorAll('[data-update-channel]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const ch = btn.dataset.updateChannel;
      if (state.config && state.config.update_channel === ch) return;
      renderUpdateChannel(ch);
      try {
        await savePartialConfig({ update_channel: ch }, ch === 'canary' ? t('Canary channel on: you will get test builds') : t('Release channel on'));
        await checkForUpdates(true);
      } catch (err) {
        toast(t('Could not switch channel: {msg}', { msg: err.message }));
        renderUpdateChannel(state.config && state.config.update_channel);
      }
    });
  });

  // resume: an install is already running (started before the WebUI was reopened); show
  // its progress instead of starting another one.
  // Marks this failed update job as told; returns whether it had been told before.
  function updateFailSeen(job) {
    const sig = `${job.target_version || ''}|${job.message || ''}`;
    try {
      if (localStorage.getItem('ihateads_update_fail_seen') === sig) return true;
      localStorage.setItem('ihateads_update_fail_seen', sig);
    } catch {}
    return false;
  }
  async function applyUpdate(resume = false) {
    if (resume !== true) resume = false;
    const btns = [$('btn-apply-update'), $('btn-modal-apply-update')];
    const lbls = [$('apply-update-label'), $('modal-apply-update-label')];
    const bars = [$('update-progress-bar'), $('modal-update-progress-bar')];
    const wraps = [$('update-progress'), $('modal-update-progress')];
    const sts = [$('update-status-text'), $('modal-update-status-text')];
    if (!resume && (!updateInfo || !updateInfo.update_available)) { toast(t('No update available')); return; }
    const setBusy = (busy) => {
      btns.forEach((b) => { if (b) { b.disabled = busy; b.classList.toggle('spinning', busy); } });
      lbls.forEach((l) => { if (l) l.textContent = busy ? t('Updating…') : t('Update Now'); });
    };
    const showProgress = (visible) => {
      wraps.forEach((w) => { if (w) w.classList.toggle('hidden', !visible); });
      sts.forEach((s) => { if (s) s.classList.toggle('hidden', !visible); });
    };
    const setProgress = (pct, msg) => {
      if (pct !== null) bars.forEach((b) => { if (b) b.style.width = `${pct}%`; });
      if (msg !== null) sts.forEach((s) => { if (s) s.textContent = msg; });
    };
    setBusy(true);
    showProgress(true);
    setProgress(0, t('Starting download...'));
    if (!resume) try {
      const res = await api('/api/update/apply', { method: 'POST', timeout: 10000, allowError: true });
      // 409: an install is already running (started from another WebUI window).
      if (!res.ok && res._status !== 409) throw new Error(res.error || t('failed to start update'));
      markUpdateRestart();
    } catch (err) {
      toast(t('Update failed: {msg}', { msg: err.message }), 3500);
      setBusy(false);
      showProgress(false);
      return;
    }
    const deadline = Date.now() + 180000;
    let restartSeen = false;
    const finish = async (ok, msg) => {
      toast(msg, 4000);
      showProgress(false);
      setBusy(false);
      if (ok) {
        closeUpdateModal(false);
        // Quiet: the "Updated to" toast above stays on screen.
        await checkForUpdates(true, false, true).catch(() => {});
        refreshDashboard().catch(() => {});
      }
    };
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, restartSeen ? 2500 : 1200));
      let job = null;
      try {
        job = await api('/api/update/status', { timeout: 5000 });
        if (restartSeen) {
          // The daemon restarted (installer kills + relaunches it): confirm the new version.
          const ui = await api('/api/update', { timeout: 8000 });
          if (!ui.update_available) { await finish(true, t('Updated to {v}!', { v: ui.current_version || t('latest') })); return; }
        }
      } catch {
        if (!restartSeen) {
          restartSeen = true;
          markUpdateRestart();
          setProgress(100, t('Installed. Module restarting, waiting for it to come back...'));
        }
        continue;
      }
      if (job.state === 'failed') { updateFailSeen(job); await finish(false, t('Update failed: {msg}', { msg: job.message || t('unknown error') })); return; }
      if (job.state === 'installing') { setProgress(100, t('Installing module...')); continue; }
      if (job.state === 'downloading') {
        const pct = job.total ? Math.round((job.downloaded / job.total) * 100) : 0;
        setProgress(pct, t('Downloading... {pct}', { pct: window.I18N ? window.I18N.pct(pct, 0) : `${pct}%` }));
        continue;
      }
      if (job.state === 'done') {
        if (!restartSeen) {
          restartSeen = true;
          markUpdateRestart();
          setProgress(100, t('Installed. Restarting module...'));
        }
        continue;
      }
    }
    setProgress(null, t('Still working... reload the WebUI in a minute to verify.'));
    setBusy(false);
  }

  $('btn-apply-update').addEventListener('click', applyUpdate);
  $('btn-modal-apply-update').addEventListener('click', applyUpdate);
  $('btn-update-modal-close').addEventListener('click', () => closeUpdateModal(true));
  $('btn-update-modal-later').addEventListener('click', () => closeUpdateModal(true));
  $('update-modal').addEventListener('click', (e) => {
    if (e.target === $('update-modal')) closeUpdateModal(true);
  });

  // Auto-accordion for top-level Settings cards
  const settingsAccs = document.querySelectorAll('[data-settings-acc]');
  settingsAccs.forEach((acc) => {
    acc.addEventListener('toggle', () => {
      if (!acc.open) return;
      settingsAccs.forEach((other) => {
        if (other !== acc && other.open) other.open = false;
      });
    });
  });

  // Performance & Network Tuning + Reset Defaults
  $('tuning-wg-mtu').addEventListener('input', (e) => updateMtuDisplay(e.target.value));
  $('btn-mtu-dec').addEventListener('click', () => { dirtyForms.add('tuning'); updateMtuDisplay(Number($('tuning-wg-mtu').value) - 10); });
  $('btn-mtu-inc').addEventListener('click', () => { dirtyForms.add('tuning'); updateMtuDisplay(Number($('tuning-wg-mtu').value) + 10); });

  $('btn-save-tuning').addEventListener('click', async () => {
    const btn = $('btn-save-tuning');
    const dnsTimeout = readNumberField('tuning-dns-timeout', 1000, 8000);
    if (dnsTimeout === null) return;
    btn.disabled = true;
    const tuning = {
      wg_mtu: Math.min(1500, Math.max(1280, parseInt($('tuning-wg-mtu').value, 10) || 1420)),
      tcp_bbr: $('tuning-tcp-bbr').checked,
      tcp_fastopen: $('tuning-tcp-fastopen').checked,
      tcp_low_latency: $('tuning-tcp-low-latency').checked,
      block_ipv6_on_v4_vpn: $('tuning-block-ipv6').checked,
      dns_timeout_ms: dnsTimeout,
    };
    try {
      await savePartialConfig({ tuning }, t('Performance tuning applied'));
    } catch (err) {
      toast(t('Tuning failed: {msg}', { msg: err.message }), 3500);
    } finally {
      btn.disabled = false;
    }
  });

  $('btn-reset-defaults').addEventListener('click', () => openActionMenu({
    title: t('Reset Defaults'),
    sub: t('Reset all options to optimal defaults? Your rules, filter lists, userscripts, firewall, Focus, Trusted Wi-Fi and saved VPN profiles are kept.'),
    items: [{ icon: AM_ICO.reset, danger: true, label: t('Reset Defaults'), run: resetDefaults }],
  }));
  async function resetDefaults() {
    const btn = $('btn-reset-defaults');
    btn.disabled = true;
    try {
      const res = await api('/api/config/reset', {
        method: 'POST',
        body: { keep_profiles: true },
        timeout: 12000,
      });
      if (res.config) applyConfigUI(res.config);
      else await loadConfig();
      toast(t('Settings reset to optimal defaults (saved VPN profiles kept)'), 3500);
      refreshDashboard().catch(() => {});
    } catch (err) {
      toast(t('Reset failed: {msg}', { msg: err.message }), 3500);
    } finally {
      btn.disabled = false;
    }
  }

  $('dns-block-mode-list').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-bmode]');
    if (!btn) return;
    const mode = btn.dataset.bmode;
    const prev = state.dnsBlockMode;
    if (mode === prev) return;
    state.dnsBlockMode = mode;
    renderDnsBlockModes();
    const meta = DNS_BLOCK_MODES.find((m) => m.id === mode);
    try {
      await savePartialConfig({ dns_block_mode: mode }, t('Block mode: {mode}', { mode: meta ? meta.title : mode }));
    } catch (err) {
      state.dnsBlockMode = prev;
      renderDnsBlockModes();
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  function renderSkipDomains() {
    const el = $('https-skip-list');
    if (!el) return;
    const list = state.httpsSkipDomains || [];
    if (!list.length) {
      el.innerHTML = `<span class="muted">${esc(t('No custom bypassed domains yet.'))}</span>`;
      return;
    }
    el.innerHTML = list
      .map((d) => `<span class="skip-chip">${esc(d)}<button type="button" data-del-skip="${esc(d)}" aria-label="${esc(t('Remove {domain}', { domain: d }))}">&times;</button></span>`)
      .join('');
  }

  async function addSkipDomain() {
    const inp = $('https-skip-input');
    // Several domains may be entered at once, separated by commas or spaces.
    const items = (inp.value || '').toLowerCase().split(/[\s,;]+/)
      .map((d) => d.replace(/^https?:\/\//, '').split('/')[0].replace(/^\*?\./, '').replace(/\.$/, ''))
      .filter(Boolean);
    const valid = (d) => d.length <= 253 && /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(d);
    if (!items.length || !items.every(valid)) {
      toast(t('Enter a valid domain (e.g. mybank.com)'));
      inp.focus();
      return;
    }
    const added = items.filter((d) => !(state.httpsSkipDomains || []).includes(d));
    if (!added.length) {
      toast(t('Already added'));
      return;
    }
    const next = Array.from(new Set([...(state.httpsSkipDomains || []), ...added]));
    try {
      await savePartialConfig({ https_skip_domains: next }, t('Bypassed {domain}', { domain: added.join(', ') }));
      inp.value = '';
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  }

  $('btn-add-skip-domain')?.addEventListener('click', addSkipDomain);
  $('https-skip-input')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); addSkipDomain(); }
  });
  $('https-skip-list')?.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-del-skip]');
    if (!btn) return;
    const dom = btn.dataset.delSkip;
    const next = (state.httpsSkipDomains || []).filter((d) => d !== dom);
    try {
      await savePartialConfig({ https_skip_domains: next }, t('Removed {domain}', { domain: dom }));
    } catch (err) {
      toast(t('Remove failed: {msg}', { msg: err.message }));
    }
  });

  $('ui-theme-grid')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-ui-theme-pick]');
    if (!btn) return;
    const key = btn.dataset.uiThemePick;
    applyUiTheme(key);
    toast(UI_THEMES[key] || 'Spatial Glass');
  });

  $('swiss-mode')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-swiss-mode-pick]');
    if (!btn) return;
    applySwissMode(btn.dataset.swissModePick, true);
  });

  $('accent-grid')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-accent]');
    if (!btn) return;
    applyAccent(btn.dataset.accent);
    toast(t('Accent: {name}', { name: ACCENT_PRESETS[btn.dataset.accent]?.name || t('Updated') }));
  });

  // Home-screen shortcut without any companion app. MMRL / WebUI X exposes
  // window.$<moduleId>.createShortcut(), which takes title + icon from webroot/config.mmrl.json.
  // KernelSU and APatch have no JS shortcut API: there the manager's own long-press on the
  // WebUI button adds it (icon from module.prop webuiIcon), so only a hint is shown.
  (function initHomeShortcut() {
    const btn = $('btn-home-shortcut');
    if (!btn) return;
    let wx = null;
    try { wx = window['$ihateads']; } catch (_) { wx = null; }
    const canCreate = !!(wx && typeof wx.createShortcut === 'function');
    btn.classList.toggle('hidden', !canCreate);
    $('home-shortcut-sub')?.classList.toggle('hidden', !canCreate);
    $('home-shortcut-hint')?.classList.toggle('hidden', canCreate);
    if (!canCreate) return;
    btn.addEventListener('click', () => {
      try {
        if (typeof wx.hasShortcut === 'function' && wx.hasShortcut()) {
          toast(t('Shortcut already on your home screen'));
          return;
        }
        wx.createShortcut();
        toast(t('Shortcut sent to your launcher'));
      } catch (_) {
        toast(t('Could not create the shortcut'));
      }
    });
  })();

  // ---------------------------------------------------------------- Advanced settings (v1.0.142)
  var ADV_DEFAULTS = {
    blocked_ttl: 60, block_ip4: '', block_ip6: '', bootstrap_dns: '', fallback_domains: [], local_names_to_network: true,
    block_ech: false, validate_upstream: true, https_extra_ports: [], never_filter_ranges: [], quic_allowed_uids: [],
    filter_vpn_dns: false, html_buffer_mb: 64, max_filtered_conns: 512, us_parallel_requests: 6, watchdog_checks: 2,
  };
  const ADV_PERF = [
    ['adv-html-mb', 'html_buffer_mb', 8, 256], ['adv-filter-conns', 'max_filtered_conns', 64, 2048],
    ['adv-us-parallel', 'us_parallel_requests', 1, 16], ['adv-watchdog', 'watchdog_checks', 2, 10],
  ];
  // Settings each Advanced tab's reset puts back. The lists (fallback domains, ports, ranges,
  // QUIC apps) are the user's own entries and are never reset.
  var ADV_TAB_KEYS = {
    dns: ['blocked_ttl', 'block_ip4', 'block_ip6', 'bootstrap_dns', 'local_names_to_network', 'validate_upstream', 'block_ech', 'filter_vpn_dns'],
    filter: ['html_buffer_mb', 'max_filtered_conns', 'us_parallel_requests', 'watchdog_checks'],
  };
  var advTab = 'dns';
  function setAdvTab(tab) {
    const next = tab === 'filter' || tab === 'debug' ? tab : 'dns';
    advTab = next;
    $('adv-reset') && $('adv-reset').classList.toggle('hidden', next === 'debug');
    if (next === 'debug') dbgStart(); else dbgStop();
    document.querySelectorAll('#sheet-advanced [data-adv-tab]').forEach((b) => {
      const on = b.dataset.advTab === next;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', String(on));
    });
    document.querySelectorAll('#sheet-advanced [data-adv-panel]').forEach((p) => p.classList.toggle('active', p.dataset.advPanel === next));
  }
  document.querySelectorAll('#sheet-advanced [data-adv-tab]').forEach((b) => b.addEventListener('click', () => setAdvTab(b.dataset.advTab)));

  function advChangedCount(cfg) {
    let n = 0;
    for (const [k, d] of Object.entries(ADV_DEFAULTS)) {
      const v = cfg[k] === undefined ? d : cfg[k];
      if (JSON.stringify(v) !== JSON.stringify(d)) n++;
    }
    return n;
  }
  function advAppName(uid) {
    const a = appsByUid.get(Number(uid));
    return a ? (a.label || a.package) : `UID ${uid}`;
  }
  function advTags(id, items, labelOf) {
    const box = $(id);
    if (!box) return;
    if (!items.length) { box.innerHTML = `<span class="muted small adv-empty">${esc(t('Nothing added'))}</span>`; return; }
    box.innerHTML = items.map((v) => `<span class="adv-tag"><span>${esc(labelOf ? labelOf(v) : String(v))}</span>`
      + `<button type="button" class="adv-tag-x" data-adv-remove="${esc(id)}" data-v="${esc(String(v))}" aria-label="${esc(t('Remove'))}">✕</button></span>`).join('');
  }
  function renderAdvanced() {
    if ($('adv-html-mb-unit')) $('adv-html-mb-unit').textContent = unitLabelMB();
    const cfg = state.config;
    if (!cfg || !$('sheet-advanced')) return;
    const g = (k) => (cfg[k] === undefined ? ADV_DEFAULTS[k] : cfg[k]);
    const set = (id, v) => { const el = $(id); if (el && document.activeElement !== el) el.value = v; };
    set('adv-blocked-ttl', g('blocked_ttl'));
    ADV_PERF.forEach(([id, key]) => set(id, g(key)));
    set('adv-block-ip4', g('block_ip4'));
    set('adv-block-ip6', g('block_ip6'));
    set('adv-bootstrap', g('bootstrap_dns'));
    $('adv-local-names').checked = !!g('local_names_to_network');
    $('adv-validate').checked = !!g('validate_upstream');
    $('adv-block-ech').checked = !!g('block_ech');
    if ($('adv-vpn-dns')) $('adv-vpn-dns').checked = !!g('filter_vpn_dns');
    document.querySelectorAll('#sheet-advanced [data-adv-ttl]').forEach((b) => b.classList.toggle('active', Number(b.dataset.advTtl) === Number(g('blocked_ttl'))));
    advTags('adv-fb-list', g('fallback_domains'));
    advTags('adv-port-list', g('https_extra_ports'));
    advTags('adv-range-list', g('never_filter_ranges'));
    advTags('adv-quic-list', g('quic_allowed_uids'), advAppName);
    const dl = $('adv-quic-apps');
    if (dl && state.apps && dl.childElementCount !== state.apps.length) {
      dl.innerHTML = state.apps.filter((a) => !a.system).concat(state.apps.filter((a) => a.system))
        .map((a) => `<option value="${esc(a.package)}">${esc(a.label || a.package)}</option>`).join('');
    }
    const pill = $('adv-pill');
    if (pill) {
      const n = advChangedCount(cfg);
      pill.textContent = t('{n} changed', { n });
      pill.classList.toggle('hidden', !n);
    }
  }
  async function advSave(patch, okMsg) {
    try {
      await savePartialConfig(patch, okMsg || t('Saved'));
      return true;
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
      renderAdvanced();
      return false;
    }
  }
  function advList(k) { return [...((state.config && state.config[k]) || [])]; }

  // A number field's value, or null after telling the user the allowed range (an empty or
  // out-of-range value is never silently replaced).
  function readNumberField(id, lo, hi) {
    const raw = String($(id).value).trim();
    const n = Math.round(Number(raw));
    if (!raw || !Number.isFinite(n) || n < lo || n > hi) {
      toast(t('Enter a number from {lo} to {hi}', { lo, hi }));
      $(id).focus();
      return null;
    }
    return n;
  }
  $('adv-perf-save') && $('adv-perf-save').addEventListener('click', () => {
    const patch = {};
    for (const [id, key, lo, hi] of ADV_PERF) {
      const n = Math.round(Number($(id).value));
      if (!Number.isFinite(n) || n < lo || n > hi) {
        toast(t('Enter a number from {lo} to {hi}', { lo, hi }));
        $(id).focus();
        return;
      }
      patch[key] = n;
    }
    advSave(patch);
  });
  $('adv-save-blocked') && $('adv-save-blocked').addEventListener('click', () => {
    const ttl = readNumberField('adv-blocked-ttl', 0, 86400);
    if (ttl === null) return;
    advSave({ blocked_ttl: ttl, block_ip4: $('adv-block-ip4').value.trim(), block_ip6: $('adv-block-ip6').value.trim() });
  });
  document.querySelectorAll('#sheet-advanced [data-adv-ttl]').forEach((b) => b.addEventListener('click', () => {
    $('adv-blocked-ttl').value = b.dataset.advTtl;
    advSave({ blocked_ttl: Number(b.dataset.advTtl) });
  }));
  for (const [id, key] of [['adv-local-names', 'local_names_to_network'], ['adv-validate', 'validate_upstream'], ['adv-block-ech', 'block_ech'], ['adv-vpn-dns', 'filter_vpn_dns']]) {
    const el = $(id);
    if (el) el.addEventListener('change', () => advSave({ [key]: el.checked }));
  }
  $('adv-bootstrap-save') && $('adv-bootstrap-save').addEventListener('click', () => advSave({ bootstrap_dns: $('adv-bootstrap').value.trim() }));

  async function advAdd(inputId, key, parse) {
    const input = $(inputId);
    const raw = input.value.trim();
    if (!raw) return;
    const v = parse(raw);
    if (v === null || v === undefined) { toast(t('“{v}” is not valid here', { v: raw })); return; }
    const list = advList(key);
    if (list.map(String).includes(String(v))) { input.value = ''; toast(t('Already added')); return; }
    list.push(v);
    if (await advSave({ [key]: list }, t('Added'))) input.value = '';
  }
  const advAddMap = {
    'adv-fb-add': ['adv-fb-input', 'fallback_domains', (r) => (/^[*.]*[a-z0-9_-]+(\.[a-z0-9_-]+)*\.?$/i.test(r) ? r.replace(/^[*.]+/, '').replace(/\.$/, '').toLowerCase() : null)],
    'adv-port-add': ['adv-port-input', 'https_extra_ports', (r) => { const n = Number(r); return Number.isInteger(n) && n > 0 && n < 65536 && ![53, 80, 443, 853].includes(n) ? n : null; }],
    'adv-range-add': ['adv-range-input', 'never_filter_ranges', (r) => (/^[0-9a-f:.]+(\/\d{1,3})?$/i.test(r) && /[.:]/.test(r) ? r : null)],
    'adv-quic-add': ['adv-quic-input', 'quic_allowed_uids', (r) => {
      // Package names are unique; a label only counts when one app has it.
      const apps = state.apps || [];
      const byLabel = apps.filter((x) => (x.label || x.package) === r);
      const a = apps.find((x) => x.package === r) || (byLabel.length === 1 ? byLabel[0] : null);
      if (a) return Number(a.uid);
      return /^\d{4,}$/.test(r) && (apps.some((x) => Number(x.uid) === Number(r)) || Number(r) >= 10000) ? Number(r) : null;
    }],
  };
  for (const [btnId, [inputId, key, parse]] of Object.entries(advAddMap)) {
    const b = $(btnId);
    if (!b) continue;
    b.addEventListener('click', () => advAdd(inputId, key, parse));
    $(inputId).addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); advAdd(inputId, key, parse); } });
  }
  var ADV_LIST_KEY = { 'adv-fb-list': 'fallback_domains', 'adv-port-list': 'https_extra_ports', 'adv-range-list': 'never_filter_ranges', 'adv-quic-list': 'quic_allowed_uids' };
  $('sheet-advanced') && $('sheet-advanced').addEventListener('click', (e) => {
    const x = e.target.closest('[data-adv-remove]');
    if (!x) return;
    const key = ADV_LIST_KEY[x.dataset.advRemove];
    const list = advList(key).filter((v) => String(v) !== x.dataset.v);
    advSave({ [key]: list }, t('Removed'));
  });
  $('adv-reset') && $('adv-reset').addEventListener('click', () => {
    const keys = ADV_TAB_KEYS[advTab];
    if (!keys) return;
    const patch = {};
    keys.forEach((k) => { patch[k] = ADV_DEFAULTS[k]; });
    openActionMenu({
      title: advTab === 'filter' ? t('Filtering') : t('DNS'),
      sub: advTab === 'filter'
        ? t('Reset the Filtering settings on this tab to their defaults? Your added entries are kept.')
        : t('Reset the DNS settings on this tab to their defaults? Your added entries are kept.'),
      items: [{ icon: AM_ICO.reset, danger: true, label: t('Reset advanced settings'), run: () => advSave(patch, t('Advanced settings reset')) }],
    });
  });

  // ---- Debug tools (v1.0.143): runtime only, never saved in the config.
  var dbgTimer = null;
  function dbgLeft(secs) {
    const m = Math.max(1, Math.round(secs / 60));
    return t('turns off in {n} min', { n: m });
  }
  function dbgRenderStatus(st) {
    $('dbg-har').checked = !!st.har;
    $('dbg-pages').checked = !!st.pages_on;
    $('dbg-har-status').textContent = (st.har ? `${t('Recording')} · ${dbgLeft(st.har_left_secs)} · ` : '') + t('{n} requests recorded', { n: st.requests || 0 });
    $('dbg-pages-status').textContent = (st.pages_on ? `${t('Logging')} · ${dbgLeft(st.pages_left_secs)} · ` : '') + t('{n} pages logged', { n: st.pages || 0 });
    $('dbg-har-save').disabled = !st.requests;
  }
  function dbgShortUrl(u) {
    try { const x = new URL(u); return x.hostname + (x.pathname.length > 1 ? x.pathname.slice(0, 40) : ''); } catch { return u.slice(0, 60); }
  }
  function dbgRenderPages(list) {
    const box = $('dbg-page-list');
    if (!list.length) { box.innerHTML = `<span class="muted small adv-empty">${esc(t('Open a page in an HTTPS-filtered browser, then come back here.'))}</span>`; return; }
    const open = new Set([...box.querySelectorAll('details[open]')].map((d) => d.dataset.k));
    box.innerHTML = list.slice(0, 50).map((p) => {
      const k = `${p.at_ms}|${p.url}`;
      const errs = (p.errors || []).length;
      const chips = [
        `<span class="dbg-chip">${esc(t('{n} scriptlets', { n: (p.scriptlets || []).length }))}</span>`,
        `<span class="dbg-chip">${esc(t('{n} rules', { n: p.hide_rules || 0 }))}</span>`,
        p.hidden == null ? '' : `<span class="dbg-chip dbg-chip-ok">${esc(t('{n} hidden', { n: p.hidden }))}</span>`,
        errs ? `<span class="dbg-chip dbg-chip-err">${esc(t('{n} failed', { n: errs }))}</span>` : '',
      ].join('');
      const sl = (p.scriptlets || []).map((x) => `<li><code>${esc(x)}</code></li>`).join('');
      const top = (p.top_selectors || []).map(([sel, n]) => `<li><code>${esc(sel)}</code> <span class="muted">×${n}</span></li>`).join('');
      const er = (p.errors || []).map((x) => `<li class="dbg-err"><code>${esc(x)}</code></li>`).join('');
      return `<details class="dbg-page" data-k="${esc(k)}"${open.has(k) ? ' open' : ''}><summary><span class="dbg-url" dir="ltr">${esc(dbgShortUrl(p.url))}</span><span class="dbg-chips">${chips}</span></summary>`
        + (sl ? `<h4>${esc(t('Scriptlets'))}</h4><ul>${sl}</ul>` : '')
        + (top ? `<h4>${esc(t('Most hidden'))}</h4><ul>${top}</ul>` : '')
        + (er ? `<h4>${esc(t('Errors'))}</h4><ul>${er}</ul>` : '')
        + (!sl && !top && !er ? `<p class="muted small">${esc(t('Nothing ran on this page.'))}</p>` : '')
        + '</details>';
    }).join('');
  }
  async function dbgRefresh() {
    try {
      const st = await api('/api/debug', { timeout: 6000 });
      dbgRenderStatus(st);
      if (st.pages || st.pages_on) dbgRenderPages((await api('/api/debug/pages', { timeout: 6000 })).pages || []);
      else dbgRenderPages([]);
    } catch {}
  }
  function dbgStart() { dbgRefresh(); clearInterval(dbgTimer); dbgTimer = setInterval(() => { if (document.hidden || $('category-sheet').classList.contains('hidden')) return dbgStop(); dbgRefresh(); }, 3000); }
  function dbgStop() { clearInterval(dbgTimer); dbgTimer = null; }
  async function dbgSet(body, msg) {
    try { dbgRenderStatus(await api('/api/debug', { method: 'POST', body })); if (msg) toast(msg); } catch (err) { toast(t('Save failed: {msg}', { msg: err.message })); }
    dbgRefresh();
  }
  $('dbg-har') && $('dbg-har').addEventListener('change', (e) => dbgSet({ har: e.target.checked }, e.target.checked ? t('Recording started') : t('Recording stopped')));
  $('dbg-pages') && $('dbg-pages').addEventListener('change', (e) => dbgSet({ pages: e.target.checked }, e.target.checked ? t('Page log started') : t('Page log stopped')));
  $('dbg-clear') && $('dbg-clear').addEventListener('click', () => dbgSet({ clear: true }, t('Cleared')));
  $('dbg-har-save') && $('dbg-har-save').addEventListener('click', async () => {
    const b = $('dbg-har-save');
    b.disabled = true;
    try {
      const r = await api('/api/debug/har/save', { method: 'POST', timeout: 20000 });
      toast(r.ok ? t('Saved {n} requests to {path}', { n: r.entries, path: r.path }) : t('Save failed: {msg}', { msg: r.error }));
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    } finally {
      b.disabled = false;
    }
  });

  // ---- Trusted Wi-Fi: pause chosen protections on the user's own networks ----
  var TW_DEFAULTS = { ssids: [], pause_dns: true, pause_https: true, pause_firewall: false, pause_vpn: false, bind_bssid: false, bssids: {} };
  var TW_SWITCHES = [['tw-pause-dns', 'pause_dns'], ['tw-pause-https', 'pause_https'], ['tw-pause-fw', 'pause_firewall'], ['tw-pause-vpn', 'pause_vpn']];
  var TW_PART_LABEL = { dns: 'DNS', https: 'HTTPS', fw: 'Firewall', vpn: 'VPN' };
  state.twCurrent = undefined;
  state.twCurrentBssid = undefined;
  function twCfg() {
    const c = Object.assign({}, TW_DEFAULTS, (state.config && state.config.trusted_wifi) || {});
    if (!c.bssids || typeof c.bssids !== 'object') c.bssids = {};
    return c;
  }
  // With access point binding on, a saved name only counts on an access point saved for it.
  function twApSaved(cfg, name, bssid) {
    return !cfg.bind_bssid || (!!bssid && (cfg.bssids[name] || []).includes(bssid));
  }
  // Saved access points with `bssid` added for `name` (unchanged when none is known).
  function twWithAp(cfg, name, bssid) {
    const out = Object.assign({}, cfg.bssids);
    if (!bssid) return out;
    const list = out[name] || [];
    if (!list.includes(bssid)) out[name] = list.concat([bssid]);
    return out;
  }
  function twCurBssid(st) { return state.twCurrentBssid !== undefined ? state.twCurrentBssid : (st.bssid || null); }
  function renderTrustedWifi() {
    if (!$('sheet-trusted-wifi') || !TW_SWITCHES) return;
    const cfg = twCfg();
    const st = (state.status && state.status.trusted_wifi) || {};
    TW_SWITCHES.forEach(([id, key]) => { const el = $(id); if (el) el.checked = !!cfg[key]; });
    if ($('tw-bind-bssid')) $('tw-bind-bssid').checked = !!cfg.bind_bssid;
    const list = $('tw-list');
    list.innerHTML = cfg.ssids.map((n) => `<span class="adv-tag"><span dir="auto">${esc(n)}</span>`
      + `<button type="button" class="adv-tag-x" data-tw-remove="${esc(n)}" aria-label="${esc(t('Remove'))}">✕</button></span>`).join('');
    $('tw-empty').classList.toggle('hidden', cfg.ssids.length > 0);
    const cur = state.twCurrent !== undefined ? state.twCurrent : (st.ssid || null);
    $('tw-current').textContent = cur || t('Not on Wi-Fi');
    const named = !!cur && cfg.ssids.includes(cur);
    const curB = twCurBssid(st);
    // Saved name, but this access point is not saved yet (binding on).
    const otherAp = named && !twApSaved(cfg, cur, curB);
    const trusted = named && !otherAp;
    const add = $('tw-add-current');
    add.disabled = !cur || (otherAp && !curB);
    add.textContent = otherAp ? t('Trust this access point') : trusted ? t('Stop trusting this network') : t('Trust this network');
    add.classList.toggle('btn-primary', !trusted);
    add.classList.toggle('btn-subtle', trusted);
    const badge = $('tw-state');
    const parts = (st.paused || []).map((p) => t(TW_PART_LABEL[p] || p));
    if (st.active && parts.length) {
      badge.textContent = t('Paused: {list}', { list: parts.join(', ') });
      badge.className = 'badge badge-glow';
    } else if (trusted) {
      badge.textContent = t('Trusted');
      badge.className = 'badge badge-allowed';
    } else if (otherAp) {
      badge.textContent = t('Other access point');
      badge.className = 'badge';
    } else {
      badge.className = 'badge hidden';
    }
    const pill = $('tw-pill');
    if (pill) {
      if (st.active) { pill.textContent = t('Paused here'); pill.className = 'badge badge-glow'; }
      else if (cfg.ssids.length) { pill.textContent = t('{n} networks', { n: cfg.ssids.length }); pill.className = 'badge'; }
      else pill.className = 'badge hidden';
    }
  }
  async function loadTrustedWifiCurrent() {
    try {
      const r = await api('/api/trusted_wifi/current');
      state.twCurrent = r.ssid || null;
      state.twCurrentBssid = r.bssid || null;
    } catch { /* keep the last known name */ }
    renderTrustedWifi();
  }
  async function twSave(patch, okMsg) {
    let ok = false;
    try {
      await savePartialConfig({ trusted_wifi: patch }, okMsg || t('Saved'));
      ok = true;
      // The daemon applies the change within a few seconds.
      setTimeout(() => refreshDashboard().then(renderTrustedWifi).catch(() => {}), 3000);
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
    renderTrustedWifi();
    return ok;
  }
  async function twAddName(name, bssid) {
    const n = String(name || '');
    if (!n.trim()) return false;
    // The limit is 32 bytes: fewer characters in non-Latin scripts.
    let bytes = 33;
    try { bytes = encodeURIComponent(n).replace(/%[0-9A-F]{2}/gi, 'x').length; } catch {}
    if (bytes > 32) {
      toast(t('A Wi-Fi name can have at most 32 bytes'));
      return false;
    }
    const cfg = twCfg();
    const ssids = cfg.ssids;
    if (ssids.includes(n)) {
      toast(t('Already added'));
      return false;
    }
    const patch = { ssids: ssids.concat([n]) };
    // The current network's access point is saved with it when binding is on.
    if (cfg.bind_bssid && bssid) patch.bssids = twWithAp(cfg, n, bssid);
    return twSave(patch);
  }
  if ($('sheet-trusted-wifi')) {
    TW_SWITCHES.forEach(([id, key]) => $(id).addEventListener('change', (e) => twSave({ [key]: e.target.checked })));
    $('tw-add').addEventListener('click', async () => {
      // Cleared only once saved, so a rejected name can be corrected.
      if (await twAddName($('tw-input').value)) $('tw-input').value = '';
    });
    $('tw-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); $('tw-add').click(); } });
    $('tw-add-current').addEventListener('click', () => {
      const cur = state.twCurrent;
      if (!cur) return;
      const cfg = twCfg();
      const curB = twCurBssid((state.status && state.status.trusted_wifi) || {});
      if (cfg.ssids.includes(cur) && !twApSaved(cfg, cur, curB)) {
        if (curB) twSave({ bssids: twWithAp(cfg, cur, curB) });
      } else if (cfg.ssids.includes(cur)) twSave({ ssids: cfg.ssids.filter((x) => x !== cur) });
      else twAddName(cur, curB);
    });
    $('tw-bind-bssid').addEventListener('change', (e) => {
      const on = e.target.checked;
      const cfg = twCfg();
      const patch = { bind_bssid: on };
      // Turning it on while connected to a trusted network keeps that network trusted.
      const cur = state.twCurrent;
      const curB = twCurBssid((state.status && state.status.trusted_wifi) || {});
      if (on && cur && curB && cfg.ssids.includes(cur)) patch.bssids = twWithAp(cfg, cur, curB);
      twSave(patch);
    });
    $('tw-list').addEventListener('click', (e) => {
      const b = e.target.closest('[data-tw-remove]');
      if (b) twSave({ ssids: twCfg().ssids.filter((x) => x !== b.dataset.twRemove) });
    });
  }

  // Backup parts: every config key belongs to one part; keys not listed are "general".
  const BACKUP_PARTS = {
    rules: ['site_controls', 'dns_rewrites', 'custom_block', 'custom_allow', 'filter_lists', 'known_preset_lists', 'list_update_interval_hours', 'list_update_time',
      'list_update_wifi_only', 'list_download_concurrency', 'app_rules', 'web_filters_migrated', 'dns_block_mode',
      'collapse_empty_ads', 'cookie_auto_reject', 'scam_warning_page', 'anti_adblock_enabled', 'element_picker_enabled', 'strip_tracking_params'],
    apps: ['firewall_rules', 'fw_new_apps_wifi', 'fw_new_apps_mobile', 'excluded_uids', 'gaming_uids', 'dns_direct_uids',
      'https_uids', 'https_uids_customized', 'https_skip_domains', 'quic_allowed_uids'],
    dns: ['upstream_dns', 'upstream_mode', 'fallback_dns', 'cache_size', 'dns_rebinding_protection', 'strict_encrypted_dns',
      'block_doh_bypass', 'safe_search_enabled', 'privacy_shield_enabled', 'tuning', 'sni_block', 'sni_block_port',
      'sni_proxy_rules', 'sni_spoof_rules', 'blocked_ttl', 'block_ip4', 'block_ip6', 'bootstrap_dns', 'fallback_domains',
      'local_names_to_network', 'block_ech', 'validate_upstream', 'https_extra_ports', 'never_filter_ranges', 'trusted_wifi', 'filter_vpn_dns'],
    vpn: ['proxy', 'proxy_profiles', 'active_proxy_id'],
    userscripts: ['userscripts', 'userscript_values'],
  };
  function backupPartOf(key) {
    for (const [part, keys] of Object.entries(BACKUP_PARTS)) if (keys.includes(key)) return part;
    return 'general';
  }
  function backupPartsChosen() {
    const on = new Set();
    document.querySelectorAll('#backup-parts [data-backup-part]').forEach((c) => { if (c.checked) on.add(c.dataset.backupPart); });
    return on;
  }
  // Keeps only the keys of the chosen parts.
  function pickBackupParts(obj, parts) {
    const out = {};
    Object.keys(obj).forEach((k) => { if (!['profile_history','profile_mode','profile_base','companion_timers_v1'].includes(k) && parts.has(backupPartOf(k))) out[k] = obj[k]; });
    return out;
  }

  $('btn-export-backup')?.addEventListener('click', async () => {
    try {
      const parts = backupPartsChosen();
      if (!parts.size) { toast(t('Choose at least one part')); return; }
      const full = await api('/api/config');
      // Saved values of userscripts (GM_setValue) travel with the backup.
      if (parts.has('userscripts')) {
        try {
          const v = await api('/api/userscripts/values');
          if (v && v.values && Object.keys(v.values).length) full.userscript_values = v.values;
        } catch {}
      }
      const cfg = pickBackupParts(full, parts);
      const jsonStr = JSON.stringify(cfg, null, 2);
      if (/PrivateKey\s*=/i.test(jsonStr)
        && !await askSheet({ title: t('Export Backup (.json)'), sub: t('This backup contains your VPN private keys. Anyone with the file can use your VPN. Keep it private. Continue?'), label: t('Export Backup (.json)'), icon: AM_ICO.copy })) return;
      const copied = await copyText(jsonStr);
      try {
        const blob = new Blob([jsonStr], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `ihateads-backup-${new Date().toISOString().slice(0, 10)}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch {}
      toast(copied ? t('Backup copied to clipboard & exported') : t('Backup exported'));
    } catch (err) {
      toast(t('Export failed: {msg}', { msg: err.message }));
    }
  });

  // Restore a backup: userscript values go to their own store, the rest to the config.
  async function restoreBackup(all) {
    const parts = backupPartsChosen();
    const parsed = pickBackupParts(all, parts);
    if (!Object.keys(parsed).length) throw new Error(t('The backup has none of the chosen parts'));
    const values = parsed.userscript_values;
    delete parsed.userscript_values;
    await savePartialConfig(parsed, t('Backup restored & applied'));
    if (values && typeof values === 'object' && !Array.isArray(values)) {
      await api('/api/userscripts/values', { method: 'POST', body: values, timeout: 20000 }).catch(() => {});
    }
  }
  $('btn-import-backup')?.addEventListener('click', () => $('backup-file-input')?.click());
  $('btn-import-paste')?.addEventListener('click', async () => {
    const raw = window.prompt(t('Paste exported IHateAds backup JSON:'));
    if (!raw || !raw.trim()) return;
    try {
      const parsed = JSON.parse(raw.trim());
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(t('Invalid backup JSON'));
      }
      await restoreBackup(parsed);
    } catch (err) {
      toast(t('Import failed: {msg}', { msg: err.message }), 3500);
    }
  });
  $('backup-file-input')?.addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const parsed = JSON.parse(String(reader.result || '{}'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error(t('Invalid backup JSON'));
        }
        await restoreBackup(parsed);
      } catch (err) {
        toast(t('Import failed: {msg}', { msg: err.message }), 3500);
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  });

  // Only store stable page IDs. Titles and icons come from the current locale.
  const pinKey = 'ihateads_home_pins';
  const pageRows = new Map([...document.querySelectorAll('.cat-row[data-open-sheet]')]
    .map(row => [row.dataset.openSheet, row]));
  const pins = new Set();
  try {
    const saved = JSON.parse(localStorage.getItem(pinKey) || '[]');
    if (Array.isArray(saved)) saved.forEach(id => { if (pageRows.has(id)) pins.add(id); });
  } catch { /* Storage is optional in embedded WebViews. */ }

  function renderPins() {
    const strip = $('home-pins');
    strip.replaceChildren();
    for (const id of pins) {
      const row = pageRows.get(id);
      const button = document.createElement('button');
      button.type = 'button';
      button.dataset.pinnedSheet = id;
      const icon = row.querySelector('.cat-ico');
      if (icon) button.append(icon.cloneNode(true));
      button.append(row.querySelector('strong')?.textContent || row.dataset.sheetTitle);
      button.addEventListener('click', () => openSheet(id, row.dataset.sheetTitle));
      strip.append(button);
    }
  }
  function syncPin(id) {
    const btn = $('btn-pin-sheet');
    btn.classList.toggle('hidden', !pageRows.has(id));
    btn.dataset.page = id;
    btn.setAttribute('aria-pressed', String(pins.has(id)));
    // A fixed name; aria-pressed tells whether the page is pinned.
    btn.setAttribute('aria-label', t('Pin {page} to Home', { page: $('category-sheet-title').textContent }));
  }
  $('btn-pin-sheet').addEventListener('click', () => {
    const id = $('btn-pin-sheet').dataset.page;
    if (!pageRows.has(id)) return;
    if (pins.has(id)) pins.delete(id);
    else pins.add(id);
    try { localStorage.setItem(pinKey, JSON.stringify([...pins])); } catch {}
    syncPin(id);
    renderPins();
    toast((pins.has(id) ? '★ ' : '☆ ') + t('Home') + ' · ' + $('category-sheet-title').textContent);
  });
  renderPins();

  const swissPopups = () => document.documentElement.dataset.uiTheme === 'editorial';
  // Reuse the translated tab labels and handlers, including the version-specific
  // Advanced tabs. The shortcuts never toggle a setting themselves.
  for (const id of ['dns', 'sni', 'vpn', 'advanced']) {
    const row = pageRows.get(id);
    const tabs = document.querySelectorAll('#sheet-' + id + ' > [role="tablist"] > button');
    if (!row || !tabs.length) continue;
    const strip = document.createElement('div');
    strip.className = 'sheet-shortcuts';
    strip.setAttribute('role', 'group');
    strip.setAttribute('aria-label', row.dataset.sheetTitle);
    for (const tab of tabs) {
      const shortcut = document.createElement('button');
      shortcut.type = 'button';
      shortcut.textContent = (tab.querySelector('[data-i18n]') || tab).textContent.trim();
      shortcut.setAttribute('aria-haspopup', 'dialog');
      shortcut.addEventListener('click', () => {
        openSheet(id, row.dataset.sheetTitle);
        tab.click();
      });
      strip.append(shortcut);
    }
    row.classList.add('has-shortcuts');
    row.after(strip);
  }

  // Android hides native scrollbars at rest. Keep a slim position indicator
  // outside the scrolling content so it stays visible as panels change size.
  const sheetBody = $('category-sheet-body');
  if (sheetBody && window.ResizeObserver) {
    const rail = document.createElement('div');
    rail.className = 'sheet-rail';
    rail.setAttribute('aria-hidden', 'true');
    const thumb = document.createElement('span');
    rail.append(thumb);
    sheetBody.after(rail);
    function updateRail() {
      const height = sheetBody.clientHeight;
      const range = sheetBody.scrollHeight - height;
      rail.hidden = range <= 1 || height < 48;
      if (rail.hidden) return;
      const track = height - 28;
      const size = Math.min(track, Math.max(20, track * height / sheetBody.scrollHeight));
      const progress = Math.max(0, Math.min(1, sheetBody.scrollTop / range));
      rail.style.height = track + 'px';
      thumb.style.height = size + 'px';
      thumb.style.transform = 'translateY(' + (track - size) * progress + 'px)';
    }
    const observer = new ResizeObserver(updateRail);
    observer.observe(sheetBody);
    for (const panel of sheetBody.children) observer.observe(panel);
    sheetBody.addEventListener('scroll', updateRail, { passive: true });
    sheetBody.classList.add('has-rail');
    updateRail();
  }

  // Navigate only between views. Radio groups, update channels and app
  // scopes can change saved settings, so never infer targets from role alone.
  function swipeView(target, step) {
    const panel = swipePanel();
    let buttons;
    if (panel) {
      if (!target.closest('#category-sheet-card')) return;
      const tabs = [...panel.querySelectorAll('[data-dns-tab], [data-us-tab], [data-adv-tab], [data-sni-tab], [data-vpn-tab], [data-fcat]')]
        .filter(btn => !btn.closest('.hidden'));
      const at = tabs.findIndex(btn => btn.matches('.active, [aria-pressed="true"], [aria-selected="true"]'));
      // Inside a card the swipe walks its tabs; past the first or last tab it goes on to the
      // previous or next card, like a swipe on the card's header.
      if (tabs.length > 1 && !target.closest('.sheet-header') && at >= 0 && tabs[at + step]) {
        buttons = tabs;
      } else {
        const row = pageRows.get(panel.dataset.sheetPanel);
        if (!row) return;
        const rows = [...row.closest('.tab').querySelectorAll('.cat-row[data-open-sheet]')];
        const next = rows[rows.indexOf(row) + step];
        if (next) next.click();
        return;
      }
    } else if (target.closest('#settings-filters')) {
      buttons = [...settingsFilters.children];
    } else if (target.closest('[data-app-filter]')) {
      buttons = [...document.querySelectorAll('[data-app-filter]')];
    } else if (state.tab === 'applog' || target.closest('.log-filters')) {
      buttons = [...document.querySelectorAll('.tab.active .log-filters button')];
    } else {
      buttons = [...document.querySelectorAll('.nav-btn[data-tab]')];
    }
    const index = buttons.findIndex(btn => btn.matches('.active, [aria-pressed="true"]'));
    const next = buttons[index + step];
    if (index < 0 || !next || next.disabled) return;
    next.click();
    if (panel) sheetBody.scrollTop = 0;
  }

  const swipePanel = () => document.querySelector('#category-sheet:not(.hidden) .sheet-panel.active');
  let swipeStart = null;
  const swipeBlocked = () => document.querySelector('dialog[open], .modal-backdrop:not(.hidden), .am-backdrop:not(.hidden), .report-overlay:not(.hidden)');
  document.addEventListener('touchstart', event => {
    swipeStart = null;
    if (event.touches.length !== 1 || swipeBlocked() ||
        event.target.closest('.bottom-nav, input, textarea, select, [contenteditable], [role="slider"], .switch, #home-pins, .list-preview-sample')) return;
    const touch = event.touches[0];
    swipeStart = { x: touch.clientX, y: touch.clientY, tab: state.tab, panel: swipePanel(), time: event.timeStamp };
  }, { passive: true });
  document.addEventListener('touchmove', event => {
    if (!swipeStart) return;
    const touch = event.touches[0];
    const dy = Math.abs(touch.clientY - swipeStart.y);
    if (dy > 12 && dy > Math.abs(touch.clientX - swipeStart.x)) swipeStart = null;
  }, { passive: true });
  document.addEventListener('touchcancel', () => { swipeStart = null; }, { passive: true });
  document.addEventListener('touchend', event => {
    const start = swipeStart;
    swipeStart = null;
    if (!start || event.touches.length || event.timeStamp - start.time > 800 ||
        start.tab !== state.tab || start.panel !== swipePanel() || swipeBlocked()) return;
    const touch = event.changedTouches[0];
    const dx = touch.clientX - start.x;
    const dy = touch.clientY - start.y;
    if (Math.abs(dx) < 48 || Math.abs(dx) < Math.abs(dy) * 1.65) return;
    if (event.cancelable) event.preventDefault();
    const rtl = document.documentElement.dir === 'rtl';
    swipeView(event.target, (dx < 0) !== rtl ? 1 : -1);
  }, { passive: false });

  const featureViews = {
    'network-tools': 'IhaNetwork',
    'sites': 'IhaSites',};
  let featureVisit = 0;
  function openSheet(panelId, title, detail) {
    const visit = ++featureVisit;
    const sheet = $('category-sheet');
    if (!sheet) return;
    $('category-sheet-title').textContent = title || t('Settings');
    syncPin(panelId);
    document.querySelectorAll('#category-sheet-body .sheet-panel').forEach((p) =>
      p.classList.toggle('active', p.dataset.sheetPanel === panelId)
    );
    const body = $('category-sheet-body');
    if (featureViews[panelId]) {
      const root = $('view-' + panelId);
      const active = () => visit === featureVisit && !sheet.classList.contains('hidden');
      root.replaceChildren();
      root.innerHTML = loadingRows(t('Loading…'));
      const render = async () => {
        if (!state.config) await loadConfig();
        if (!active()) return;
        const view = document.createElement('div');
        view.className = 'tool-view';
        root.replaceChildren(view);
        await window[featureViews[panelId]]({ root: view, api, t, esc, fmt, toast, savePartialConfig, state,
          loadApps, askSheet, appInfo, appIconHtml, openSheet, openDomainMenu, openAppLog, openActionMenu,
          AM_ICO, detail, active, copyText, loadConfig, switchTab });
      };
      Promise.resolve().then(render).catch((err) => {
        if (!active()) return;
        root.innerHTML = '<div class="load-error"><span role="alert"></span><button class="btn"></button></div>';
        root.querySelector('span').textContent = err.message;
        const retry = root.querySelector('button');
        retry.textContent = t('Retry');
        retry.onclick = () => openSheet(panelId, title, detail);
      });
    }
    if (panelId === 'dns') setDnsSubTab('server');
    if (panelId === 'userscripts') {
      setUsSubTab('installed');
      if (state.usStale) syncUserScripts();
    }
    if (panelId === 'filter-lists' || panelId === 'list-updates') loadListSchedule();
    if (panelId === 'certs') { resetCertAdd(); loadCerts(); }
    if (panelId === 'trusted-wifi') loadTrustedWifiCurrent();
    if (panelId === 'advanced') {
      setAdvTab('dns');
      renderAdvanced();
      if (!state.apps) loadApps().then(renderAdvanced).catch(() => {});
    }
    sheet.classList.remove('hidden');
    if (body) body.scrollTop = 0;
    if (panelId === 'vpn' && !state.apps) {
      loadApps().catch(() => {});
    }
    try {
      if (!(history.state && history.state.ihSheet)) {
        history.pushState({ ihSheet: true, ihTab: state.tab }, '');
      }
    } catch {}
  }

  function closeSheet(fromPop = false) {
    const sheet = $('category-sheet');
    if (!sheet || sheet.classList.contains('hidden')) return;
    sheet.classList.add('hidden');
    featureVisit++;
    // Closing a sheet drops its unsaved edits, so it reopens showing the saved values.
    const sheetForms = ['rules', 'dns', 'proxy', 'tuning'].filter((f) => dirtyForms.has(f));
    if (sheetForms.length && state.config) {
      sheetForms.forEach((f) => dirtyForms.delete(f));
      applyConfigUI(state.config);
    } else if (state.config && typeof renderAdvanced === 'function') renderAdvanced();
    if (!fromPop) {
      try {
        if (history.state && history.state.ihSheet) {
          suppressPopCount++;
          history.back();
        }
      } catch {}
    }
  }

  document.querySelectorAll('[data-open-sheet]').forEach((btn) =>
    btn.addEventListener('click', () => openSheet(btn.dataset.openSheet, btn.dataset.sheetTitle || btn.textContent.trim()))
  );

  // ---- Settings search: every category and the settings inside its sheet ---------------
  let settingsIndex = null;
  const normText = (x) => String(x || '').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/\s+/g, ' ').trim();
  function buildSettingsIndex(includeFilters = false) {
    const out = [];
    const rows = '#tab-settings .cat-row[data-open-sheet]';
    document.querySelectorAll(includeFilters ? rows + ', #tab-filters .cat-row[data-open-sheet]' : rows).forEach((row) => {
      const sheet = row.dataset.openSheet;
      const sheetTitle = row.dataset.sheetTitle || row.querySelector('strong')?.textContent.trim() || '';
      const desc = row.querySelector('.cat-row-text .muted')?.textContent.trim() || '';
      out.push({ sheet, sheetTitle, label: sheetTitle, hint: desc, el: null, key: normText(`${sheetTitle} ${desc}`) });
      const panel = document.querySelector(`#category-sheet-body .sheet-panel[data-sheet-panel="${sheet}"]`);
      if (!panel) return;
      const seen = new Set([normText(sheetTitle)]);
      panel.querySelectorAll('strong, h2, h3, h4, .sub-label, label, .setting-title, .subrow-title, .dns-card-title').forEach((el) => {
        if (el.closest('select, option, button.chip')) return;
        const label = el.textContent.replace(/\s+/g, ' ').trim();
        const k = normText(label);
        if (!label || label.length > 80 || seen.has(k)) return;
        seen.add(k);
        const near = el.closest('.card-title-block, .row-between, .field, .setting-row, .sheet-subcard')?.querySelector('.muted, .field-hint, .setting-desc');
        const hint = near && near !== el ? near.textContent.replace(/\s+/g, ' ').trim().slice(0, 120) : '';
        out.push({ sheet, sheetTitle, label, hint, el, key: normText(`${label} ${hint}`) });
      });
    });
    return out;
  }
  // Filter the directory without changing the existing cross-category search.
  const settingsSections = [...document.querySelectorAll('#tab-settings > .cat-section-label')];
  const settingsFilters = $('settings-filters');
  function selectSettingsSection(selected) {
    settingsSections.forEach((heading) => {
      const excluded = !!selected && heading !== selected;
      heading.classList.toggle('outside-section', excluded);
      heading.nextElementSibling.classList.toggle('outside-section', excluded);
    });
    [...settingsFilters.children].forEach((btn, i) => {
      btn.setAttribute('aria-pressed', String(settingsSections[i - 1] === selected));
    });
  }
  [undefined, ...settingsSections].forEach((heading) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = heading ? heading.textContent : t('All');
    btn.addEventListener('click', () => selectSettingsSection(heading));
    settingsFilters.appendChild(btn);
  });
  selectSettingsSection();

  function runSettingsSearch() {
    const q = normText($('settings-search').value);
    settingsFilters.classList.toggle('hidden', !!q);
    if (q) selectSettingsSection();
    const box = $('settings-search-results');
    const groups = document.querySelectorAll('#tab-settings > .cat-section-label, #tab-settings > .cat-group-card:not(#settings-search-results)');
    groups.forEach((g) => g.classList.toggle('hidden', !!q));
    box.classList.toggle('hidden', !q);
    if (!q) { box.innerHTML = ''; settingsIndex = null; return; }
    // Built when a search starts, so it follows the current UI language.
    if (!settingsIndex) settingsIndex = buildSettingsIndex();
    const words = q.split(' ');
    const hits = settingsIndex.filter((e) => words.every((w) => e.key.includes(w))).slice(0, 30);
    state.settingsHits = hits;
    box.innerHTML = hits.length
      ? hits.map((h, i) => `<button type="button" class="cat-row settings-hit" data-settings-hit="${i}">
          <span class="cat-row-text">
            <strong>${esc(h.label)}</strong>
            <span class="muted">${esc(h.el ? `${h.sheetTitle}${h.hint ? ` · ${h.hint}` : ''}` : h.hint)}</span>
          </span>
          <svg class="cat-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg>
        </button>`).join('')
      : `<p class="empty">${esc(t('No setting matches “{q}”', { q: $('settings-search').value.trim() }))}</p>`;
  }
  $('settings-search')?.addEventListener('input', debounce(runSettingsSearch, 80));
  $('settings-search-results')?.addEventListener('click', (e) => {
    const b = e.target.closest('[data-settings-hit]');
    if (!b) return;
    const h = (state.settingsHits || [])[Number(b.dataset.settingsHit)];
    goToSetting(h);
  });

  function goToSetting(h) {
    if (!h) return;
    const current = document.querySelector('#category-sheet:not(.hidden) .sheet-panel.active');
    if (current?.dataset.sheetPanel !== h.sheet) {
      if (current?.dataset.sheetPanel === 'advanced') dbgStop();
      openSheet(h.sheet, h.sheetTitle);
    }
    if (!h.el) return;
    // A setting on another sub-tab of the sheet: switch to that sub-tab first.
    for (let n = h.el.parentElement; n && !n.classList.contains('sheet-panel'); n = n.parentElement) {
      const m = /^([a-z]+)-panel-([a-z-]+)$/.exec(n.id || '');
      if (m && n.classList.contains('hidden')) document.querySelector(`[data-${m[1]}-tab="${m[2]}"]`)?.click();
      if (n.dataset.dnsPanel && !n.classList.contains('active')) setDnsSubTab(n.dataset.dnsPanel);
      if (n.dataset.usPanel && !n.classList.contains('active')) setUsSubTab(n.dataset.usPanel);
      if (n.dataset.advPanel && !n.classList.contains('active')) setAdvTab(n.dataset.advPanel);
    }
    setTimeout(() => {
      if (!h.el.offsetParent) return;
      const target = h.el.closest('.adv-field, .adv-label, .setting-subrow, .setting-row, .row-between, .field') || h.el;
      const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
      target.scrollIntoView({ block: 'center', behavior: reduced ? 'auto' : 'smooth' });
      target.classList.remove('search-flash');
      void target.offsetWidth;
      target.classList.add('search-flash');
      setTimeout(() => target.classList.remove('search-flash'), 2800);
    }, 220);
  }

  // Search from any Swiss OLED detail page without replacing it until a result is chosen.
  const finder = $('sheet-finder');
  const query = $('sheet-query');
  const results = $('sheet-results');
  let directory = [];
  let matches = [];

  function renderFinder() {
    const words = normText(query.value).split(/\s+/).filter(Boolean);
    matches = directory.filter((item) => words.length
      ? words.every(word => item.key.includes(word))
      : !item.el).slice(0, 40);
    results.replaceChildren();
    for (const [index, item] of matches.entries()) {
      const row = document.createElement('button');
      row.type = 'button';
      row.dataset.result = String(index);
      const icon = document.querySelector('.cat-row[data-open-sheet="' + item.sheet + '"] .cat-ico');
      if (icon) row.append(icon.cloneNode(true));
      const text = document.createElement('span');
      text.textContent = item.label;
      if (item.el) {
        const parent = document.createElement('small');
        parent.textContent = item.sheetTitle;
        text.append(parent);
      }
      row.append(text);
      results.append(row);
    }
    if (!matches.length) {
      const empty = document.createElement('p');
      empty.className = 'empty';
      empty.textContent = t('No setting matches “{q}”', { q: query.value.trim() });
      results.append(empty);
    }
    results.scrollTop = 0;
  }
  $('btn-sheet-find').addEventListener('click', () => {
    directory = buildSettingsIndex(true);
    query.value = '';
    renderFinder();
    finder.showModal();
    query.focus();
  });
  query.addEventListener('input', renderFinder);
  $('btn-finder-close').addEventListener('click', () => finder.close());
  finder.addEventListener('close', () => {
    query.value = '';
    directory = [];
    matches = [];
    results.replaceChildren();
  });
  results.addEventListener('click', (event) => {
    const btn = event.target.closest('[data-result]');
    if (!btn) return;
    const hit = matches[Number(btn.dataset.result)];
    finder.close();
    goToSetting(hit);
  });

  // A sticky section switch should always reveal the start of the new panel.
  $('category-sheet-body').addEventListener('click', (event) => {
    if (document.documentElement.dataset.uiTheme !== 'editorial') return;
    if (event.target.closest('.sheet-panel > [role="tablist"] > button')) {
      event.currentTarget.scrollTop = 0;
    }
  });
  $('btn-sheet-back')?.addEventListener('click', () => closeSheet());
  $('btn-sheet-close')?.addEventListener('click', () => closeSheet());
  $('category-sheet')?.addEventListener('click', (e) => {
    if (e.target === $('category-sheet')) closeSheet();
  });
  // Escape closes only the top-most overlay.
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (!$('report-overlay').classList.contains('hidden')) return closeReport();
    if (!$('action-menu').classList.contains('hidden')) return closeActionMenu();
    if (!$('update-modal').classList.contains('hidden')) return closeUpdateModal();
    if (finder.open) return;
    if ($('category-sheet') && !$('category-sheet').classList.contains('hidden')) closeSheet();
  });
  window.addEventListener('popstate', () => {
    if (suppressPopCount > 0) {
      suppressPopCount--;
      popWaiters.splice(0).forEach((resolve) => resolve());
      return;
    }
    // Top-most overlay first: report, action menu, update popup, then the sheet.
    if (!$('report-overlay').classList.contains('hidden')) {
      closeReport(true);
      return;
    }
    if (!$('action-menu').classList.contains('hidden')) {
      closeActionMenu(true);
      return;
    }
    const modal = $('update-modal');
    if (modal && !modal.classList.contains('hidden')) {
      closeUpdateModal(false, true);
      return;
    }
    const sheet = $('category-sheet');
    if (sheet && !sheet.classList.contains('hidden')) {
      if (finder.open) finder.close();
      closeSheet(true);
      return;
    }
    if (state.tab === 'applog') {
      switchTab(state.appReturnTab || 'dashboard', true);
      return;
    }
    if (state.tab !== 'dashboard') {
      switchTab('dashboard', true);
    }
  });

  state.sniScope = 'all';
  state.sniSelectedUids = new Set();

  function renderSniAppPicker() {
    const el = $('sni-app-list');
    if (!el) return;
    if ($('sni-app-count')) $('sni-app-count').textContent = state.sniSelectedUids.size;
    if (!state.apps) {
      el.innerHTML = `<p class="empty">${esc(t('Loading installed apps…'))}</p>`;
      return;
    }
    const q = ($('sni-app-search')?.value || '').trim().toLowerCase();
    const filtered = state.apps.filter((a) => matchesAppQuery(a, q));
    if (!filtered.length) {
      el.innerHTML = `<p class="empty">${esc(t('No matching apps.'))}</p>`;
      return;
    }
    el.innerHTML = filtered
      .slice(0, 80)
      .map((a) => `<label class="sni-app-item">
        <input type="checkbox" data-sni-uid="${Number(a.uid)}" ${state.sniSelectedUids.has(a.uid) ? 'checked' : ''}>
        ${renderAppIconHTML(a)}
      </label>`)
      .join('');
  }

  // Shows a Routing Mode on the page right away (radio, app list chips, summary), without
  // saving it. Each mode keeps its own app list: excluded_uids for Exclude, vpn_include_uids
  // for Include; switching never touches either list.
  function setVpnModeUI(mode) {
    state.vpnMode = mode === 'include' ? 'include' : 'exclude';
    const radio = document.querySelector(`input[name="proxy_vpn_mode"][value="${state.vpnMode}"]`);
    if (radio) radio.checked = true;
    $('chip-vpn-include-filter')?.classList.toggle('hidden', state.vpnMode !== 'include');
    syncNoVpnUI();
    if (state.apps && state.appsMode === 'exclude') renderExcludedApps(true);
    renderVpnScopeUI();
  }

  function renderVpnScopeUI() {
    const sumEl = $('vpn-scope-summary');
    if (!sumEl) return;
    const inclCnt = countInstalledUids(state.vpnIncludeUids);
    // Exclude mode: the Bypass list and the "No VPN" list both stay out of the tunnel.
    const exclCnt = countInstalledUids(new Set([...state.excludedUids, ...state.vpnExcludeUids]));
    let main;
    let kept = '';
    if (state.vpnMode === 'include') {
      main = inclCnt > 0
        ? `<span class="vpn-scope-pill">${esc(t('{n} apps routed via VPN', { n: inclCnt }))}</span>`
        : `<span class="vpn-scope-empty">${esc(t('No apps included yet — no app uses the VPN'))}</span>`;
      if (exclCnt > 0) kept = t('Excluded apps kept for Exclude mode: {n}', { n: exclCnt });
    } else {
      main = exclCnt > 0
        ? `<span class="vpn-scope-pill">${esc(t('All apps except {n} excluded use VPN', { n: exclCnt }))}</span>`
        : `<span class="vpn-scope-empty">${esc(t('No apps excluded — all apps use the VPN'))}</span>`;
      if (inclCnt > 0) kept = t('Included apps kept for Include mode: {n}', { n: inclCnt });
    }
    const saving = state.vpnModeSaver && state.vpnModeSaver.pending
      ? `<span class="vpn-scope-saving muted" role="status">${esc(t('Saving…'))}</span>`
      : '';
    sumEl.innerHTML = main + saving + (kept ? `<span class="vpn-scope-kept muted">${esc(kept)}</span>` : '');
    const seg = sumEl.parentElement && sumEl.parentElement.querySelector('.segmented');
    if (seg) seg.setAttribute('aria-busy', saving ? 'true' : 'false');
  }

  // ---- Public proxy in use: liveness, last automatic switch, manual refresh ----
  async function loadPublicProxyStatus() {
    const box = $('public-proxy-status');
    if (!box) return;
    let r;
    try { r = await api('/api/proxy/public/status'); } catch { return; }
    const id = r.active_public_id || r.selected_public_id;
    box.classList.toggle('hidden', !id);
    if (!id) return;
    const st = r.status || {};
    const prof = ((state.config && state.config.proxy_profiles) || []).find((p) => p.id === id);
    $('pp-name').textContent = prof ? (prof.name || id) : id;
    const badge = $('pp-state');
    if (!r.active_public_id) { badge.textContent = t('Off'); badge.className = 'badge'; }
    else if (!st.last_check) { badge.textContent = t('Checking…'); badge.className = 'badge'; }
    else if (st.last_ok) { badge.textContent = t('Working'); badge.className = 'badge badge-allowed'; }
    else { badge.textContent = t('Not responding'); badge.className = 'badge badge-glow'; }
    $('pp-check').textContent = st.last_check
      ? (st.last_ok
        ? t('Last check {when}: answered in {ms} ms', { when: fmtRelative(st.last_check), ms: st.last_latency_ms })
        : t('Last check {when}: no answer ({n} in a row)', { when: fmtRelative(st.last_check), n: st.failures || 1 }))
      : t('Not checked yet');
    const sw = $('pp-switch');
    sw.classList.toggle('hidden', !st.last_switch);
    if (st.last_switch) sw.textContent = t('Switched to a faster proxy {when}', { when: fmtRelative(st.last_switch) });
  }
  $('btn-pp-refresh')?.addEventListener('click', async () => {
    const b = $('btn-pp-refresh');
    b.disabled = true;
    try {
      const r = await api('/api/proxy/public/refresh', { method: 'POST' });
      if (!r.ok) toast(t('No working proxy found: {msg}', { msg: r.error || '' }));
      else if (r.switched) toast(t('Switched to a working proxy'));
      else toast(t('The proxy works ({ms} ms)', { ms: r.latency_ms || 0 }));
      await loadConfig().catch(() => {});
    } catch (err) {
      toast(t('Check failed: {msg}', { msg: err.message }));
    } finally {
      b.disabled = false;
      loadPublicProxyStatus();
    }
  });

  $('vpn-subtab-bar')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-vpn-tab]');
    if (!btn) return;
    const tab = btn.dataset.vpnTab;
    document.querySelectorAll('#vpn-subtab-bar [data-vpn-tab]').forEach((b) =>
      b.classList.toggle('active', b === btn)
    );
    $('vpn-panel-profiles')?.classList.toggle('hidden', tab !== 'profiles');
    $('vpn-panel-discover')?.classList.toggle('hidden', tab !== 'discover');
    if (tab === 'discover') loadPublicProxyStatus();
    $('vpn-panel-options')?.classList.toggle('hidden', tab !== 'options');
  });

  $('btn-toggle-add-profile')?.addEventListener('click', () => {
    const wrap = $('vpn-add-form-wrap');
    if (!wrap) return;
    const willShow = wrap.classList.contains('hidden');
    wrap.classList.toggle('hidden', !willShow);
    if (willShow) $('nord-box')?.classList.add('hidden');
    if (willShow) $('prof-name')?.focus();
  });

  $('sni-subtab-bar')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-sni-tab]');
    if (!btn) return;
    const tab = btn.dataset.sniTab;
    document.querySelectorAll('#sni-subtab-bar [data-sni-tab]').forEach((b) =>
      b.classList.toggle('active', b === btn)
    );
    $('sni-panel-proxy')?.classList.toggle('hidden', tab !== 'proxy');
    $('sni-panel-spoof')?.classList.toggle('hidden', tab !== 'spoof');
  });

  state.sniProxyScope = 'all';
  state.sniProxySelectedUids = new Set();

  function renderSniProxyAppPicker() {
    const el = $('sni-proxy-app-list');
    if (!el) return;
    if ($('sni-proxy-app-count')) $('sni-proxy-app-count').textContent = state.sniProxySelectedUids.size;
    if (!state.apps) {
      el.innerHTML = `<p class="empty">${esc(t('Loading installed apps…'))}</p>`;
      return;
    }
    const q = ($('sni-proxy-app-search')?.value || '').trim().toLowerCase();
    const filtered = state.apps.filter((a) => matchesAppQuery(a, q));
    if (!filtered.length) {
      el.innerHTML = `<p class="empty">${esc(t('No matching apps.'))}</p>`;
      return;
    }
    el.innerHTML = filtered
      .slice(0, 80)
      .map((a) => `<label class="sni-app-item">
        <input type="checkbox" data-sni-proxy-uid="${Number(a.uid)}" ${state.sniProxySelectedUids.has(a.uid) ? 'checked' : ''}>
        ${renderAppIconHTML(a)}
      </label>`)
      .join('');
  }

  function setSniProxyScope(scope) {
    state.sniProxyScope = scope;
    document.querySelectorAll('#sni-proxy-scope-bar [data-sni-proxy-scope]').forEach((b) =>
      b.classList.toggle('active', b.dataset.sniProxyScope === scope)
    );
    $('sni-proxy-app-picker')?.classList.toggle('hidden', scope !== 'apps');
    if (scope === 'apps') {
      if (!state.apps) loadApps().then(() => renderSniProxyAppPicker()).catch(() => {});
      else renderSniProxyAppPicker();
    }
  }

  $('sni-proxy-scope-bar')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-sni-proxy-scope]');
    if (btn) setSniProxyScope(btn.dataset.sniProxyScope);
  });
  $('sni-proxy-app-search')?.addEventListener('input', debounce(renderSniProxyAppPicker, 120));
  $('sni-proxy-app-list')?.addEventListener('change', (e) => {
    const uid = e.target.dataset.sniProxyUid;
    if (uid === undefined) return;
    if (e.target.checked) state.sniProxySelectedUids.add(Number(uid));
    else state.sniProxySelectedUids.delete(Number(uid));
    if ($('sni-proxy-app-count')) $('sni-proxy-app-count').textContent = state.sniProxySelectedUids.size;
  });

  async function applySniProxyPreset(name, pkg, domains) {
    if ($('sni-proxy-name')) $('sni-proxy-name').value = name;
    if ($('sni-proxy-domains')) $('sni-proxy-domains').value = domains;
    if (!state.apps) await loadApps().catch(() => {});
    const app = (state.apps || []).find((a) => a.package === pkg);
    state.sniProxySelectedUids.clear();
    if (app) {
      state.sniProxySelectedUids.add(app.uid);
      setSniProxyScope('apps');
      toast(t('{name} pre-filled — enter Target SNI Proxy IP', { name }));
    } else {
      setSniProxyScope('all');
      toast(t('{name} pre-filled ({pkg} not found, set to All Apps)', { name, pkg }));
    }
    $('sni-proxy-ip')?.focus();
  }

  $('btn-sni-proxy-yt')?.addEventListener('click', () =>
    applySniProxyPreset(
      t('YouTube SNI Proxy'),
      'com.google.android.youtube',
      'youtubei.googleapis.com, googlevideo.com, www.youtube.com, m.youtube.com, youtube.com'
    )
  );
  $('btn-sni-proxy-reddit')?.addEventListener('click', () =>
    applySniProxyPreset(
      t('Reddit SNI Proxy'),
      'com.reddit.frontpage',
      'www.reddit.com, gql-fed.reddit.com'
    )
  );

  function updateCombinedSniPill() {
    const pill = $('sni-spoof-pill');
    if (!pill) return;
    const proxyRules = state.sniProxyRules || [];
    const spoofRules = state.sniSpoofRules || [];
    const total = proxyRules.length + spoofRules.length;
    const activeCnt =
      proxyRules.filter((r) => r.enabled !== false).length +
      spoofRules.filter((r) => r.enabled !== false).length;
    pill.textContent = total ? t('{on}/{total} active', { on: activeCnt, total }) : t('{n} rules', { n: 0 });
    pill.className = activeCnt ? 'badge badge-glow' : 'badge';
  }

  function renderSniProxyRules() {
    const el = $('sni-proxy-list');
    const rules = state.sniProxyRules || [];
    if ($('sni-proxy-tab-count')) $('sni-proxy-tab-count').textContent = rules.length;
    updateCombinedSniPill();
    if (!el) return;
    if (!rules.length) {
      el.innerHTML = `<p class="empty">${esc(t('No SNI proxy rules configured yet.'))}</p>`;
      return;
    }
    el.innerHTML = rules
      .map((r, idx) => {
        const on = r.enabled !== false;
        const label = r.name || t('SNI Proxy');
        const addr = `${r.target_ip}:${r.target_port || 443}`;
        let scopeTxt = t('All Apps');
        if (Array.isArray(r.uids) && r.uids.length) {
          if (state.apps) {
            const names = r.uids.map((u) => appsByUid.get(Number(u))?.label || `UID ${u}`);
            scopeTxt = names.length <= 2 ? names.join(', ') : t('{first} +{n} more', { first: names[0], n: names.length - 1 });
          } else {
            scopeTxt = t('{n} apps', { n: r.uids.length });
          }
        }
        const doms = Array.isArray(r.domains) ? r.domains : [];
        const domChips = doms.slice(0, 3).map((d) => `<span class="badge">${esc(d)}</span>`).join('') +
          (doms.length > 3 ? `<span class="badge">+${doms.length - 3}</span>` : '');
        return `<div class="sni-rule-card${on ? '' : ' off'}">
          <div class="sni-rule-left">
            <span class="sni-dot${on ? ' on' : ''}" aria-hidden="true"></span>
            <div class="list-info">
              <div class="sni-rule-flow">
                <span>${esc(label)}</span>
                <span class="sni-spoof-pill">${esc(addr)}</span>
              </div>
              <div class="sni-rule-meta">
                <span class="badge">${esc(scopeTxt)}</span>
                ${domChips}
              </div>
            </div>
          </div>
          <div class="list-controls">
            <label class="switch switch-sm">
              <input type="checkbox" role="switch" aria-label="${esc(t('Toggle SNI proxy rule'))}" data-sni-proxy-toggle="${idx}" ${on ? 'checked' : ''}>
              <span class="slider"></span>
            </label>
            <button type="button" class="btn-trash" data-sni-proxy-del="${idx}" aria-label="${esc(t('Delete SNI proxy rule'))}">${TRASH_SVG}</button>
          </div>
        </div>`;
      })
      .join('');
  }

  $('sni-proxy-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = ($('sni-proxy-name')?.value || '').trim();
    const rawIp = ($('sni-proxy-ip')?.value || '').trim();
    if (!rawIp) {
      toast(t('Enter a Target SNI Proxy IP'));
      return;
    }
    let target_ip = rawIp;
    let target_port = 443;
    const colonIdx = rawIp.lastIndexOf(':');
    if (colonIdx > 0 && !rawIp.includes(']')) {
      const maybePort = parseInt(rawIp.slice(colonIdx + 1), 10);
      if (Number.isFinite(maybePort) && maybePort >= 1 && maybePort <= 65535) {
        target_ip = rawIp.slice(0, colonIdx).trim();
        target_port = maybePort;
      }
    }
    const uids = state.sniProxyScope === 'apps' ? [...state.sniProxySelectedUids].sort((a, b) => a - b) : [];
    if (state.sniProxyScope === 'apps' && !uids.length) {
      toast(t('Select at least one app or switch to All Apps'));
      return;
    }
    const domains = ($('sni-proxy-domains')?.value || '')
      .split(/[\s,]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const next = [
      ...(state.sniProxyRules || []),
      { name: name || t('SNI Proxy ({ip})', { ip: target_ip }), target_ip, target_port, domains, uids, enabled: true },
    ];
    try {
      await savePartialConfig({ sni_proxy_rules: next }, t('SNI Proxy saved: {addr}', { addr: `${target_ip}:${target_port}` }));
      $('sni-proxy-form').reset();
      state.sniProxySelectedUids.clear();
      setSniProxyScope('all');
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('sni-proxy-list')?.addEventListener('change', async (e) => {
    const idx = e.target.dataset.sniProxyToggle;
    if (idx === undefined) return;
    const next = (state.sniProxyRules || []).map((r, i) =>
      i === Number(idx) ? { ...r, enabled: e.target.checked } : r
    );
    try {
      await savePartialConfig({ sni_proxy_rules: next }, t('SNI Proxy rule updated'));
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('sni-proxy-list')?.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-sni-proxy-del]');
    if (!btn) return;
    const idx = Number(btn.dataset.sniProxyDel);
    const next = (state.sniProxyRules || []).filter((_, i) => i !== idx);
    try {
      await savePartialConfig({ sni_proxy_rules: next }, t('SNI Proxy rule removed'));
    } catch (err) {
      toast(t('Delete failed: {msg}', { msg: err.message }));
    }
  });

  function countryFlag(cc) {
    const s = String(cc || '').trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(s)) return '🌐';
    return String.fromCodePoint(...s.split('').map((c) => 127397 + c.charCodeAt(0)));
  }

  function pingBadgeClass(ms) {
    if (ms <= 120) return 'ping-good';
    if (ms <= 300) return 'ping-mid';
    return 'ping-slow';
  }

  let discoveredSni = [];
  let discoveredProxies = [];

  // Live scan: start a background scan on the daemon, then poll it and show each working
  // server as soon as it passes (fastest first), with a live counter. One scan at a time.
  const SCAN_POLL_MS = 700;
  const SCAN_CLIENT_LIMIT_MS = 40000;
  let liveScan = null; // { id, stop: bool }

  function scanStatusText(s) {
    if (!s || s.phase === 'fetching') return t('Downloading proxy lists…');
    const v = { found: s.found_count || 0, checked: s.checked || 0, total: s.total || 0 };
    if (s.state === 'stopped') return t('Stopped: {found} found, {checked} checked', v);
    if (s.state === 'done') return t('Done: {found} found, {checked} checked', v);
    return t('Testing… {found} found, {checked}/{total} checked', v);
  }

  function sniRows(items) {
    return items
      .map((p, idx) => {
        const flag = countryFlag(p.country);
        const loc = [p.city, p.country].filter(Boolean).join(', ') || t('Public');
        const spd = p.speed_kbps ? fmtUnit(p.speed_kbps, 'kilobyte-per-second') : '';
        return `<div class="discover-row">
            <div class="discover-info">
              <div class="discover-addr">${flag} ${esc(p.ip)}:${esc(p.port || 443)}</div>
              <div class="discover-meta">
                <span>${esc(loc)}</span>
                <span class="badge ${pingBadgeClass(p.ping_ms)}">${fmtUnit(p.ping_ms, 'millisecond')}</span>
                ${spd ? `<span>${esc(spd)}</span>` : ''}
              </div>
            </div>
            <button type="button" class="btn btn-primary btn-xs" data-use-sni="${idx}">${esc(t('Use'))}</button>
          </div>`;
      })
      .join('');
  }

  function proxyRows(items) {
    return items
      .map((p, idx) => {
        const flag = countryFlag(p.country);
        const spd = p.speed_kbps ? fmtUnit(p.speed_kbps, 'kilobyte-per-second') : '';
        return `<div class="discover-row">
            <div class="discover-info">
              <div class="discover-addr">${flag} ${esc(p.ip)}:${esc(p.port)}</div>
              <div class="discover-meta">
                <span class="badge ${pingBadgeClass(p.ping_ms)}">${fmtUnit(p.ping_ms, 'millisecond')}</span>
                ${spd ? `<span>${esc(spd)}</span>` : ''}
                ${p.source ? `<span class="badge">${esc(p.source)}</span>` : ''}
              </div>
            </div>
            <button type="button" class="btn btn-primary btn-xs" data-use-proxy="${idx}">${esc(t('Use'))}</button>
          </div>`;
      })
      .join('');
  }

  // opts: { mode, country, btn, lbl, list, status, busyLabel, idleLabel, rows, setItems, emptyText }
  async function runLiveScan(opts) {
    const { btn, lbl, list, status } = opts;
    if (liveScan) {
      // Second tap while scanning = Stop (keeps what was found).
      liveScan.stop = true;
      try { await api('/api/proxies/scan/stop', { method: 'POST' }); } catch {}
      return;
    }
    const me = { id: 0, stop: false };
    liveScan = me;
    let lastSig = '';
    let snap = null;
    const render = (s) => {
      snap = s || snap;
      const items = Array.isArray(snap?.proxies) ? snap.proxies : [];
      if (status) {
        status.classList.remove('hidden');
        status.textContent = scanStatusText(snap);
      }
      const sig = items.map((p) => `${p.ip}:${p.port}`).join(',');
      if (sig !== lastSig || !items.length) {
        lastSig = sig;
        opts.setItems(items);
        if (items.length) list.innerHTML = opts.rows(items);
        else if (snap && snap.state && snap.state !== 'running') {
          list.innerHTML = `<p class="empty">${esc(opts.emptyText(snap))}</p>`;
        } else list.innerHTML = `<p class="empty">${esc(opts.busyText)}</p>`;
      }
    };
    if (lbl) lbl.textContent = `⏹ ${t('Stop')}`;
    btn.classList.add('spinning');
    list.classList.remove('hidden');
    list.innerHTML = `<p class="empty">${esc(opts.busyText)}</p>`;
    if (status) { status.classList.remove('hidden'); status.textContent = scanStatusText(null); }
    const t0 = Date.now();
    try {
      const res = await api(
        `/api/proxies/scan?mode=${encodeURIComponent(opts.mode)}&country=${encodeURIComponent(opts.country)}`,
        { method: 'POST', timeout: 10000 }
      );
      if (!res || !res.scan) throw new Error(t('Scan failed: {msg}', { msg: 'no scan' }));
      me.id = res.scan.id;
      render(res.scan);
      while (snap.state === 'running' && Date.now() - t0 < SCAN_CLIENT_LIMIT_MS) {
        await new Promise((r) => setTimeout(r, SCAN_POLL_MS));
        let r;
        try {
          r = await api('/api/proxies/scan', { timeout: 5000 });
        } catch {
          continue; // a missed poll is retried; the client limit still ends the loop
        }
        if (!r || !r.scan || r.scan.id !== me.id) {
          // Another scan replaced this one: keep what we have and finish.
          render({ ...snap, state: 'stopped' });
          break;
        }
        render(r.scan);
      }
      if (snap.state === 'running') render({ ...snap, state: 'done' });
    } catch (err) {
      list.innerHTML = `<p class="empty">${esc(t('Scan failed: {msg}', { msg: err.message }))}</p>`;
      if (status) status.classList.add('hidden');
    } finally {
      if (liveScan === me) liveScan = null;
      btn.classList.remove('spinning');
      if (lbl) lbl.textContent = opts.idleLabel();
    }
  }

  $('btn-discover-sni')?.addEventListener('click', () => {
    const list = $('sni-discover-list');
    if (!list) return;
    runLiveScan({
      mode: 'sni',
      country: $('sni-discover-country')?.value || 'ADFREE',
      btn: $('btn-discover-sni'),
      lbl: $('discover-sni-label'),
      list,
      status: $('sni-discover-status'),
      busyText: t('Probing live SNI servers…'),
      idleLabel: () => t('Find Live SNI'),
      rows: sniRows,
      setItems: (items) => { discoveredSni = items; },
      emptyText: (s) => t('No working SNI server found ({checked} checked). Public lists rarely include real SNI servers; enter your own SNI server address above.', { checked: s.checked || 0 }),
    });
  });

  $('sni-discover-list')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-use-sni]');
    if (!btn) return;
    const p = discoveredSni[Number(btn.dataset.useSni)];
    if (!p) return;
    const addr = `${p.ip}:${p.port || 443}`;
    if ($('sni-proxy-ip')) $('sni-proxy-ip').value = addr;
    toast(t('Selected {addr} ({ms} ms)', { addr, ms: p.ping_ms }));
  });

  $('btn-discover-proxy')?.addEventListener('click', () => {
    const list = $('proxy-discover-list');
    if (!list) return;
    runLiveScan({
      mode: $('discover-proto')?.value || 'socks5',
      country: $('discover-country')?.value || 'ALL',
      btn: $('btn-discover-proxy'),
      lbl: $('discover-proxy-label'),
      list,
      status: $('proxy-discover-status'),
      busyText: t('Testing live proxies (ping & speed)…'),
      idleLabel: () => `🔍 ${t('Scan Live')}`,
      rows: proxyRows,
      setItems: (items) => { discoveredProxies = items; },
      emptyText: () => t('No live servers responded — tap Scan to retry.'),
    });
  });

  $('proxy-discover-list')?.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-use-proxy]');
    if (!btn) return;
    const p = discoveredProxies[Number(btn.dataset.useProxy)];
    if (!p) return;
    btn.disabled = true;
    try {
      const flag = countryFlag(p.country);
      const proto = p.protocol || 'socks5';
      const id = `pub-${proto}-${String(p.ip).replace(/[^a-zA-Z0-9]/g, '_')}-${p.port}`;
      const prof = {
        id,
        name: `${p.country || t('Public')}${p.city ? ' · ' + p.city : ''} (${proto.toUpperCase()})`,
        country: p.country || '',
        flag,
        provider: p.source || 'Public',
        protocol: proto,
        host: p.ip,
        port: p.port,
        username: '',
        password: '',
        wg_config: '',
      };
      const nextProfiles = [...(state.proxyProfiles || []).filter((x) => x.id !== id), prof];
      const proxyCfg = {
        enabled: true,
        protocol: proto,
        host: p.ip,
        port: p.port,
        username: '',
        password: '',
        wg_config: '',
        route_dns: true,
        route_https: true,
      };
      await savePartialConfig(
        { proxy_profiles: nextProfiles, active_proxy_id: id, proxy: proxyCfg },
        t('Connected to {name} proxy ({ms} ms)', { name: `${flag} ${p.country || t('Public')}`, ms: p.ping_ms })
      );
    } catch (err) {
      toast(t('Connect failed: {msg}', { msg: err.message }));
    } finally {
      btn.disabled = false;
    }
  });

  $('sni-presets')?.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-sni-add-dom]');
    if (!btn) return;
    const dom = (btn.dataset.sniAddDom || '').trim().toLowerCase();
    const spoof = (btn.dataset.sniAddSpoof || '').trim().toLowerCase();
    if (!dom || !spoof) return;
    const exists = (state.sniSpoofRules || []).some(
      (r) => String(r.domain || '').toLowerCase() === dom && String(r.spoof_sni || '').toLowerCase() === spoof
    );
    if (exists) {
      toast(t('{rule} already added', { rule: `${dom} → ${spoof}` }));
      return;
    }
    btn.disabled = true;
    try {
      const next = [...(state.sniSpoofRules || []), { domain: dom, spoof_sni: spoof, enabled: true, uids: [] }];
      await savePartialConfig({ sni_spoof_rules: next }, t('Added {rule}', { rule: `${dom} → ${spoof}` }));
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    } finally {
      btn.disabled = false;
    }
  });

  $('sni-scope-bar')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-sni-scope]');
    if (!btn) return;
    state.sniScope = btn.dataset.sniScope;
    document.querySelectorAll('#sni-scope-bar [data-sni-scope]').forEach((b) =>
      b.classList.toggle('active', b === btn)
    );
    const picker = $('sni-app-picker');
    if (picker) picker.classList.toggle('hidden', state.sniScope !== 'apps');
    if (state.sniScope === 'apps') {
      if (!state.apps) loadApps().then(() => renderSniAppPicker()).catch(() => {});
      else renderSniAppPicker();
    }
  });

  $('sni-app-search')?.addEventListener('input', debounce(renderSniAppPicker, 120));
  $('sni-app-list')?.addEventListener('change', (e) => {
    const uid = e.target.dataset.sniUid;
    if (uid === undefined) return;
    if (e.target.checked) state.sniSelectedUids.add(Number(uid));
    else state.sniSelectedUids.delete(Number(uid));
    if ($('sni-app-count')) $('sni-app-count').textContent = state.sniSelectedUids.size;
  });

  function renderSniSpoofRules() {
    const el = $('sni-spoof-list');
    const pill = $('sni-spoof-pill');
    const rules = state.sniSpoofRules || [];
    if ($('sni-rules-tab-count')) $('sni-rules-tab-count').textContent = rules.length;
    document.querySelectorAll('#sni-presets [data-sni-add-dom]').forEach((btn) => {
      const dom = (btn.dataset.sniAddDom || '').toLowerCase();
      const spoof = (btn.dataset.sniAddSpoof || '').toLowerCase();
      const added = rules.some(
        (r) => String(r.domain || '').toLowerCase() === dom && String(r.spoof_sni || '').toLowerCase() === spoof
      );
      btn.textContent = added ? `✓ ${t('Added')}` : t('Add');
      btn.classList.toggle('btn-added', added);
    });
    updateCombinedSniPill();
    if (!el) return;
    if (!rules.length) {
      el.innerHTML = `<p class="empty">${esc(t('No SNI spoof rules configured yet.'))}</p>`;
      return;
    }
    el.innerHTML = rules
      .map((r, idx) => {
        const on = r.enabled !== false;
        let scopeTxt = t('All MITM Apps');
        if (Array.isArray(r.uids) && r.uids.length) {
          if (state.apps) {
            const names = r.uids.map((u) => appsByUid.get(Number(u))?.label || `UID ${u}`);
            scopeTxt = names.length <= 2 ? names.join(', ') : t('{first} +{n} more', { first: names[0], n: names.length - 1 });
          } else {
            scopeTxt = t('{n} apps', { n: r.uids.length });
          }
        }
        return `<div class="sni-rule-card${on ? '' : ' off'}">
          <div class="sni-rule-left">
            <span class="sni-dot${on ? ' on' : ''}" aria-hidden="true"></span>
            <div class="list-info">
              <div class="sni-rule-flow">
                <span>${esc(r.domain)}</span>
                <span class="sni-arrow">→</span>
                <span class="sni-spoof-pill">${esc(r.spoof_sni)}</span>
              </div>
              <div class="sni-rule-meta">
                <span class="badge">${esc(scopeTxt)}</span>
              </div>
            </div>
          </div>
          <div class="list-controls">
            <label class="switch switch-sm">
              <input type="checkbox" role="switch" aria-label="${esc(t('Toggle SNI rule'))}" data-sni-toggle="${idx}" ${on ? 'checked' : ''}>
              <span class="slider"></span>
            </label>
            <button type="button" class="btn-trash" data-sni-del="${idx}" aria-label="${esc(t('Delete SNI rule'))}">${TRASH_SVG}</button>
          </div>
        </div>`;
      })
      .join('');
  }

  $('sni-spoof-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const dom = ($('sni-domain-input').value || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    const spoof = ($('sni-spoof-input').value || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    const uids = state.sniScope === 'apps' ? [...state.sniSelectedUids].sort((a, b) => a - b) : [];
    if (!dom || !spoof) {
      toast(t('Enter both Target Domain and Spoof SNI'));
      return;
    }
    if (state.sniScope === 'apps' && !uids.length) {
      toast(t('Select at least one app or switch to All MITM Apps'));
      return;
    }
    const next = [...(state.sniSpoofRules || []), { domain: dom, spoof_sni: spoof, enabled: true, uids }];
    try {
      await savePartialConfig({ sni_spoof_rules: next }, t('SNI spoof: {rule}', { rule: `${dom} → ${spoof}` }));
      $('sni-spoof-form').reset();
      state.sniSelectedUids.clear();
      state.sniScope = 'all';
      document.querySelectorAll('#sni-scope-bar [data-sni-scope]').forEach((b) =>
        b.classList.toggle('active', b.dataset.sniScope === 'all')
      );
      $('sni-app-picker')?.classList.add('hidden');
      if ($('sni-app-count')) $('sni-app-count').textContent = '0';
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('sni-spoof-list')?.addEventListener('change', async (e) => {
    const idx = e.target.dataset.sniToggle;
    if (idx === undefined) return;
    const next = (state.sniSpoofRules || []).map((r, i) =>
      i === Number(idx) ? { ...r, enabled: e.target.checked } : r
    );
    try {
      await savePartialConfig({ sni_spoof_rules: next }, t('SNI rule updated'));
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  $('sni-spoof-list')?.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-sni-del]');
    if (!btn) return;
    const idx = Number(btn.dataset.sniDel);
    const next = (state.sniSpoofRules || []).filter((_, i) => i !== idx);
    try {
      await savePartialConfig({ sni_spoof_rules: next }, t('SNI rule removed'));
    } catch (err) {
      toast(t('Delete failed: {msg}', { msg: err.message }));
    }
  });

  document.querySelectorAll('[data-jump-tab]').forEach((el) =>
    el.addEventListener('click', () => {
      if (el.dataset.historyFilter) {
        $('log-search').value = '';
        state.logApp = '';
        syncLogAppFilter();
        if (state.logSelect) setLogSelect(false);
        document.querySelector('[data-log-filter="' + el.dataset.historyFilter + '"]').click();
        $('log-list').scrollTop = 0;
      }
      const popup = el.dataset.jumpSheet || (swissPopups() && el.dataset.swissPopup);
      if (state.tab !== el.dataset.jumpTab && !(popup && swissPopups())) switchTab(el.dataset.jumpTab);
      if (el.dataset.historyFilter) {
        window.scrollTo(0, 0);
        updateLogsScrollPause();
      }
      if (popup) {
        openSheet(popup, pageRows.get(popup)?.dataset.sheetTitle || popup.toUpperCase());
        if (el.dataset.dnsSection) setDnsSubTab(el.dataset.dnsSection);
      }
    })
  );
  document.querySelectorAll('[data-jump-apps]').forEach((el) =>
    el.addEventListener('click', () => {
      switchTab('https');
      if (typeof switchAppsMode === 'function') switchAppsMode(el.dataset.jumpApps);
    })
  );
  $('btn-topbar-refresh')?.addEventListener('click', async () => {
    const btn = $('btn-topbar-refresh');
    btn.classList.add('spinning');
    try {
      await refreshDashboard();
      toast(t('Refreshed'));
    } catch {
      toast(t('Refresh failed'));
    } finally {
      btn.classList.remove('spinning');
    }
  });

  // ===========================================================================
  // Issue #15: per-app DNS log, AdGuard-style action menus, stats reset/retention
  // ===========================================================================
  const AM_ICO = {
    allow: '<svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg>',
    block: '<svg viewBox="0 0 24 24"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zM4 12c0-4.42 3.58-8 8-8 1.85 0 3.55.63 4.9 1.69L5.69 16.9A7.902 7.902 0 014 12zm8 8c-1.85 0-3.55-.63-4.9-1.69L18.31 7.1A7.902 7.902 0 0120 12c0 4.42-3.58 8-8 8z"/></svg>',
    app: '<svg viewBox="0 0 24 24"><path d="M4 8h4V4H4v4zm6 12h4v-4h-4v4zm-6 0h4v-4H4v4zm0-6h4v-4H4v4zm6 0h4v-4h-4v4zm6-10v4h4V4h-4zm-6 4h4V4h-4v4zm6 6h4v-4h-4v4zm0 6h4v-4h-4v4z"/></svg>',
    copy: '<svg viewBox="0 0 24 24"><path d="M16 1H4c-1.1 0-2 .9-2 2v14h2V3h12V1zm3 4H8c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h11c1.1 0 2-.9 2-2V7c0-1.1-.9-2-2-2zm0 16H8V7h11v14z"/></svg>',
    list: '<svg viewBox="0 0 24 24"><path d="M3 13h2v-2H3v2zm0 4h2v-2H3v2zm0-8h2V7H3v2zm4 4h14v-2H7v2zm0 4h14v-2H7v2zM7 7v2h14V7H7z"/></svg>',
    undo: '<svg viewBox="0 0 24 24"><path d="M12.5 8c-2.65 0-5.05.99-6.9 2.6L2 7v9h9l-3.62-3.62c1.39-1.16 3.16-1.88 5.12-1.88 3.54 0 6.55 2.31 7.6 5.5l2.37-.78C21.08 11.03 17.15 8 12.5 8z"/></svg>',
    shield: '<svg viewBox="0 0 24 24"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/></svg>',
    wifi: '<svg viewBox="0 0 24 24"><path d="M1 9l2 2c4.97-4.97 13.03-4.97 18 0l2-2C16.93 2.93 7.08 2.93 1 9zm8 8l3 3 3-3a4.237 4.237 0 00-6 0zm-4-4l2 2a7.074 7.074 0 0110 0l2-2C15.14 9.14 8.87 9.14 5 13z"/></svg>',
    cell: '<svg viewBox="0 0 24 24"><path d="M2 22h20V2L2 22z"/></svg>',
    reset: '<svg viewBox="0 0 24 24"><path d="M17.65 6.35A7.958 7.958 0 0012 4c-4.42 0-7.99 3.58-7.99 8s3.57 8 7.99 8c3.73 0 6.84-2.55 7.73-6h-2.08A5.99 5.99 0 0112 18c-3.31 0-6-2.69-6-6s2.69-6 6-6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z"/></svg>',
    filter: '<svg viewBox="0 0 24 24"><path d="M10 18h4v-2h-4v2zM3 6v2h18V6H3zm3 7h12v-2H6v2z"/></svg>',
  };

  state.logApps = state.logApps || {};
  state.logApp = '';
  try { state.logGroup = localStorage.getItem('ihateads_log_group') === '1'; } catch { state.logGroup = false; }

  function appInfo(uid) {
    const u = String(uid);
    const fromLogs = state.logApps[u];
    const fromList = appsByUid.get(Number(uid));
    const label = (fromList && fromList.label) || (fromLogs && fromLogs.label) || `UID ${uid}`;
    const pkg = (fromList && fromList.package) || (fromLogs && fromLogs.package) || '';
    return { uid: Number(uid), label, package: pkg.startsWith('uid.') ? '' : pkg };
  }

  // An app icon that cannot load gives way to its letter avatar (the next element). One
  // capture listener instead of inline onerror attributes, which the page's CSP blocks.
  // The icons are loading="lazy", so they only load (and fail) once they are in the page.
  document.addEventListener('error', (e) => {
    const img = e.target;
    if (!img || img.tagName !== 'IMG' || !img.hasAttribute('data-ico-fallback')) return;
    img.classList.add('hidden');
    if (img.nextElementSibling) img.nextElementSibling.classList.remove('hidden');
  }, true);

  // `iv` = icon source version: bumped when the daemon's icons change (#25: icons now come
  // from Android's PackageManager), so the WebView does not keep a cached wrong image.
  // `k` = the daemon's icon key (from /api/status or /api/apps): icon URLs never carry the API
  // token, and the cached icons stay valid when the token changes. The token is the fallback
  // until the key is known.
  function appIconUrl(pkg) {
    const auth = state.iconKey ? `k=${encodeURIComponent(state.iconKey)}` : `t=${encodeURIComponent(window.__WEBUI_TOKEN || '')}`;
    return `${API_BASE}/api/app-icon?pkg=${encodeURIComponent(pkg)}&iv=2&${auth}`;
  }

  function appIconHtml(info, cls = 'top-app-ico') {
    const hue = appAvatarHue(info.package || String(info.uid));
    const initial = esc((info.label.trim()[0] || '?').toUpperCase());
    if (!info.package) return `<span class="${cls} letter" style="background:hsl(${hue},58%,32%)">${initial}</span>`;
    const url = appIconUrl(info.package);
    return `<img class="${cls}" loading="lazy" src="${url}" alt="" data-ico-fallback><span class="${cls} letter hidden" style="background:hsl(${hue},58%,32%)">${initial}</span>`;
  }

  // ---- generic action menu -------------------------------------------------
  let amItems = [];
  function openActionMenu({ title, sub, iconHtml, items }) {
    amDismissed();
    $('am-title').textContent = title || '';
    $('am-icon').innerHTML = iconHtml || '';
    $('am-icon').classList.toggle('hidden', !iconHtml);
    refreshActionMenu({ sub, items });
    $('action-menu').classList.remove('hidden');
    overlayPush('am');
  }
  // New text and actions for the open menu (no new history entry).
  function refreshActionMenu({ sub, items }) {
    amItems = items.filter(Boolean);
    $('am-sub').textContent = sub || '';
    $('am-list').innerHTML = amItems
      .map((it, i) => `<button type="button" class="am-item${it.danger ? ' am-danger' : ''}${it.tone ? ` am-${it.tone}` : ''}" data-am="${i}">
          <span class="am-ico">${it.icon || ''}</span>
          <span class="am-text"><span class="am-label">${esc(it.label)}</span>${it.hint ? `<span class="am-hint">${esc(it.hint)}</span>` : ''}</span>
        </button>`)
      .join('');
  }
  // A question asked with askSheet() resolves false when the sheet closes without its action.
  let amOnDismiss = null;
  function amDismissed() { const f = amOnDismiss; amOnDismiss = null; if (f) f(); }
  function askSheet({ title, sub, label, icon, danger }) {
    return new Promise((resolve) => {
      openActionMenu({ title, sub, items: [{ icon: icon || AM_ICO.reset, danger: !!danger, label, run: () => resolve(true) }] });
      amOnDismiss = () => resolve(false);
    });
  }
  function closeActionMenu(fromPop = false) {
    amDismissed();
    const wasOpen = !$('action-menu').classList.contains('hidden');
    $('action-menu').classList.add('hidden');
    amItems = [];
    return wasOpen && fromPop !== true ? overlayPop('am') : Promise.resolve();
  }
  $('action-menu').addEventListener('click', async (e) => {
    if (e.target === $('action-menu')) return void closeActionMenu();
    const b = e.target.closest('[data-am]');
    if (!b) return;
    const it = amItems[Number(b.dataset.am)];
    if (it) amOnDismiss = null;
    await closeActionMenu();
    if (!it || !it.run) return;
    try {
      await it.run();
    } catch (err) {
      toast(t('Action failed: {msg}', { msg: err.message }));
    }
  });
  $('am-cancel').addEventListener('click', () => closeActionMenu());
  // One-tap deletes ask first in the in-app sheet (title names the item; Cancel closes).
  function confirmDanger(title, label, run) {
    openActionMenu({ title, items: [{ icon: AM_ICO.reset, danger: true, label, run }] });
  }

  async function configOps(ops, okMsg) {
    await savePartialConfig(ops, okMsg);
  }

  // ---- domain menu -----------------------------------------------------------
  async function openDomainMenu(domain, ctx = {}) {
    domain = String(domain || '').trim().toLowerCase().replace(/\.$/, '');
    if (!domain) return;
    // Repeat taps before the menu is on screen would open several menus in a row.
    if (state.domainMenuBusy) return;
    state.domainMenuBusy = true;
    let shown;
    try {
      // Saved rules are read once; a slow first config load does not hold the menu back long.
      if (!state.config) await Promise.race([loadConfig().catch(() => {}), new Promise((r) => setTimeout(r, 800))]);
      // The menu opens at once ("Checking…") from the saved rules and is filled in when the lookup answers.
      const first = domainMenuModel(domain, ctx, null, true);
      openActionMenu({ title: domain, sub: first.sub, items: first.items });
      shown = amItems;
    } finally {
      state.domainMenuBusy = false;
    }
    let info = null;
    try { info = await api(`/api/domain_info?domain=${encodeURIComponent(domain)}`); } catch {}
    // Only while this same menu is still open (closing it or opening another drops the late answer).
    if (amItems !== shown || $('action-menu').classList.contains('hidden')) return;
    const next = domainMenuModel(domain, ctx, info, false);
    refreshActionMenu({ sub: next.sub, items: next.items });
  }
  function domainMenuModel(domain, ctx, info, checking) {
    const app = ctx.uid ? appInfo(ctx.uid) : null;
    const appRules = (info && info.app_rules) || [];
    const myRule = app ? appRules.find((r) => Number(r.uid) === app.uid) : null;
    // Without an answer, the saved rules decide which actions make sense.
    const normRule = (r) => String(r).trim().replace(/^@@/, '').replace(/^\|\|/, '').replace(/\^$/, '').replace(/\.$/, '').toLowerCase();
    const hasLocal = (k) => ((state.config && state.config[k]) || []).some((r) => normRule(r) === domain);
    const inBlock = info ? !!info.custom_block : hasLocal('custom_block');
    const inAllow = info ? !!info.custom_allow : hasLocal('custom_allow');
    const parts = [];
    if (info) {
      parts.push(info.blocked_now ? t('Blocked now') : t('Allowed now'));
      if (info.apps && info.apps.length) parts.push(t('{n} apps', { n: info.apps.length }));
    } else if (checking) parts.push(t('Checking…'));
    else parts.push(t('Offline'));
    const items = [];
    if (inAllow) items.push({ icon: AM_ICO.undo, label: t('Remove from allowlist'), run: () => quickRule(domain, 'unallow') });
    else items.push({ icon: AM_ICO.allow, tone: 'good', label: t('Allow (add to allowlist)'), hint: t('For all apps'), run: () => quickRule(domain, 'allow') });
    if (inBlock) items.push({ icon: AM_ICO.undo, label: t('Remove block rule'), run: () => quickRule(domain, 'unblock') });
    else items.push({ icon: AM_ICO.block, tone: 'bad', label: t('Block (custom rule)'), hint: t('For all apps'), run: () => quickRule(domain, 'block') });
    if (app) {
      if (!myRule || myRule.action !== 'block') items.push({ icon: AM_ICO.block, tone: 'bad', label: t('Block only for {app}', { app: app.label }), run: () => configOps({ app_rule_add: { uid: app.uid, domain, action: 'block' } }, t('Blocked {domain} for {app}', { domain, app: app.label })) });
      if (!myRule || myRule.action !== 'allow') items.push({ icon: AM_ICO.allow, tone: 'good', label: t('Allow only for {app}', { app: app.label }), run: () => configOps({ app_rule_add: { uid: app.uid, domain, action: 'allow' } }, t('Allowed {domain} for {app}', { domain, app: app.label })) });
    }
    items.push({ icon: AM_ICO.copy, label: t('Copy domain'), run: async () => { if (await copyText(domain)) toast(t('Copied {domain}', { domain })); } });
    items.push({ icon: AM_ICO.list, label: t('View all requests for this domain'), run: () => openDomainLog(domain).catch(() => {}) });
    const nRules = (inBlock ? 1 : 0) + (inAllow ? 1 : 0) + appRules.length;
    if (nRules) {
      items.push({
        icon: AM_ICO.reset, danger: true,
        label: nRules > 1 ? t('Remove all {n} rules for this domain', { n: nRules }) : t('Remove existing rule'),
        hint: appRules.map((r) => `${r.action === 'block' ? '⛔' : '✅'} ${appInfo(r.uid).label}`).join(' · '),
        run: async () => {
          const norm = (r) => r.trim().replace(/^@@/, '').replace(/^\|\|/, '').replace(/\^$/, '').replace(/\.$/, '').toLowerCase();
          const block = (state.config.custom_block || []).filter((r) => norm(r) === domain);
          const allow = (state.config.custom_allow || []).filter((r) => norm(r) === domain);
          if (block.length || allow.length) await configOps({ custom_block_remove: block, custom_allow_remove: allow });
          for (const r of appRules) await configOps({ app_rule_remove: { uid: Number(r.uid), domain } });
          lastLogsSig = '';
          renderLogs();
          toast(t('Rules removed for {domain}', { domain }));
          if (state.appLogUid) loadAppLog(state.appLogUid).catch(() => {});
        },
      });
    }
    return { sub: parts.join(' · '), items };
  }

  // ---- app menu --------------------------------------------------------------
  async function openAppMenu(uid, labelHint) {
    uid = Number(uid);
    if (!uid) return;
    if (!state.config) await loadConfig().catch(() => {});
    const app = appInfo(uid);
    if (labelHint && app.label.startsWith('UID ')) app.label = labelHint;
    const cfg = state.config || {};
    const excluded = (cfg.excluded_uids || []).map(Number).includes(uid);
    const dnsDirect = (cfg.dns_direct_uids || []).map(Number).includes(uid);
    const fw = (cfg.firewall_rules || []).find((r) => Number(r.uid) === uid) || {};
    const setFw = (wifi, mobile, msg) => configOps({ firewall_set: { ...fw, uid, block_wifi: wifi, block_mobile: mobile } }, msg);
    openActionMenu({
      title: app.label,
      sub: app.package || `UID ${uid}`,
      iconHtml: appIconHtml(app, 'am-app-ico'),
      items: [
        { icon: AM_ICO.filter, label: t('Show only this app in Logs'), run: () => {
          state.logApp = String(uid);
          $('log-search').value = '';
          if (state.logSelect) setLogSelect(false);
          document.querySelector('[data-log-filter="all"]').click();
          syncLogAppFilter();
          switchTab('logs');
        } },
        excluded
          ? { icon: AM_ICO.shield, label: t('Remove from Bypass'), hint: t('IHateAds filters this app again'), run: () => configOps({ excluded_remove: uid }, t('{app} removed from Bypass', { app: app.label })) }
          : { icon: AM_ICO.shield, tone: 'warn', label: t('Add to Bypass'), hint: t('This app skips all IHateAds filtering'), run: () => configOps({ excluded_add: uid }, t('{app} added to Bypass', { app: app.label })) },
        dnsDirect
          ? { icon: AM_ICO.filter, label: t('Remove from Direct DNS'), hint: t('IHateAds resolves its DNS again'), run: () => configOps({ dns_direct_remove: uid }, t('{app} removed from Direct DNS', { app: app.label })) }
          : { icon: AM_ICO.filter, tone: 'warn', label: t('Add to Direct DNS'), hint: t('Its own DNS goes straight to the network'), run: () => configOps({ dns_direct_add: uid }, t('{app} added to Direct DNS', { app: app.label })) },
        fw.block_wifi
          ? { icon: AM_ICO.wifi, label: t('Firewall: allow Wi-Fi'), run: () => setFw(false, !!fw.block_mobile, t('Wi-Fi allowed for {app}', { app: app.label })) }
          : { icon: AM_ICO.wifi, tone: 'bad', label: t('Firewall: block Wi-Fi'), run: () => setFw(true, !!fw.block_mobile, t('Wi-Fi blocked for {app}', { app: app.label })) },
        fw.block_mobile
          ? { icon: AM_ICO.cell, label: t('Firewall: allow mobile data'), run: () => setFw(!!fw.block_wifi, false, t('Mobile data allowed for {app}', { app: app.label })) }
          : { icon: AM_ICO.cell, tone: 'bad', label: t('Firewall: block mobile data'), run: () => setFw(!!fw.block_wifi, true, t('Mobile data blocked for {app}', { app: app.label })) },
        { icon: AM_ICO.reset, danger: true, label: t('Reset its stats'), run: async () => {
          await api('/api/stats/reset', { method: 'POST', body: { uid } });
          toast(t('Stats reset for {app}', { app: app.label }));
          refreshDashboard().catch(() => {});
          if (state.appLogUid === uid) loadAppLog(uid).catch(() => {});
        } },
      ],
    });
  }

  // ---- per-app log sheet -----------------------------------------------------
  state.appLogUid = 0;
  state.appLog = null;
  state.alFilter = 'all';
  async function openAppLog(uid) {
    uid = Number(uid);
    const app = appInfo(uid);
    state.appLogUid = uid;
    state.appLog = null;
    state.alFilter = 'all';
    document.querySelectorAll('[data-al-filter]').forEach((b) => { b.classList.toggle('active', b.dataset.alFilter === 'all'); b.setAttribute('aria-pressed', String(b.dataset.alFilter === 'all')); });
    $('app-log-search').value = '';
    $('app-log-head').innerHTML = '';
    appLogHeadHtml = null;
    appLogHtml = null;
    $('app-log-list').innerHTML = loadingRows(t('Loading…'));
    $('applog-title').textContent = app.label;
    const sheet = $('category-sheet');
    if (sheet && !sheet.classList.contains('hidden')) {
      if (finder.open) finder.close();
      closeSheet(true);
      state.appReplaceHistory = true;
    }
    switchTab('applog');
    try {
      await loadAppLog(uid);
    } catch (err) {
      if (state.appLogUid === uid && !state.appLog) {
        appLogHtml = null;
        $('app-log-list').innerHTML = retryRow('appLog', err?.message || t('Failed to load'));
      }
    }
  }

  let appLogRequest = 0;
  async function loadAppLog(uid) {
    const request = ++appLogRequest;
    const data = await api(`/api/app_log?uid=${uid}`);
    if (state.appLogUid !== uid || request !== appLogRequest) return;
    if (data.app) state.logApps[String(uid)] = data.app;
    state.appLog = data;
    const app = appInfo(uid);
    $('applog-title').textContent = app.label;
    const chips = [];
    if (data.excluded) chips.push(`<span class="badge badge-warn">${esc(t('Bypass'))}</span>`);
    if (data.block_wifi) chips.push(`<span class="badge badge-rose">${esc(t('Wi-Fi blocked'))}</span>`);
    if (data.block_mobile) chips.push(`<span class="badge badge-rose">${esc(t('Mobile blocked'))}</span>`);
    (data.app_rules || []).forEach((r) => chips.push(`<span class="badge">${r.action === 'block' ? '⛔' : '✅'} ${esc(r.domain)}</span>`));
    const pct = data.total ? Math.round((data.blocked / data.total) * 100) : 0;
    const headHtml = `<div class="al-top">
        ${appIconHtml(app, 'al-ico')}
        <div class="al-id"><strong>${esc(app.label)}</strong><span class="muted">${esc(app.package || `UID ${uid}`)}</span></div>
      </div>
      <div class="al-stats">
        <div><b>${fmt(data.total || 0)}</b><span>${esc(t('Requests'))}</span></div>
        <div class="al-bad"><b>${fmt(data.blocked || 0)}</b><span>${esc(t('Blocked'))}</span></div>
        <div><b>${fmt((data.domains || []).length)}</b><span>${esc(t('Domains'))}</span></div>
        <div><b>${window.I18N ? window.I18N.pct(pct, 0) : `${pct}%`}</b><span>${esc(t('Block rate'))}</span></div>
      </div>
      ${chips.length ? `<div class="al-chips">${chips.join('')}</div>` : ''}`;
    if (headHtml !== appLogHeadHtml) {
      appLogHeadHtml = headHtml;
      $('app-log-head').innerHTML = headHtml;
    }
    renderAppLog();
  }

  // Last HTML written to the app page list: the 5 s refresh leaves the rows alone when nothing
  // changed (no row swapped under the finger, focus kept).
  let appLogHtml = null;
  let appLogHeadHtml = null;
  function setAppLogHtml(el, html) {
    if (html === appLogHtml) return;
    appLogHtml = html;
    el.innerHTML = html;
  }
  function renderAppLog() {
    const data = state.appLog;
    const el = $('app-log-list');
    if (!data) return;
    const rows = data.domains || [];
    const q = $('app-log-search').value.trim().toLowerCase();
    $('al-all').textContent = fmt(rows.length);
    $('al-blocked').textContent = fmt(rows.filter((r) => r.blocked > 0).length);
    $('al-allowed').textContent = fmt(rows.filter((r) => r.blocked < r.total).length);
    const list = rows.filter((r) => {
      if (state.alFilter === 'blocked' && !(r.blocked > 0)) return false;
      if (state.alFilter === 'allowed' && !(r.blocked < r.total)) return false;
      return !q || r.domain.includes(q);
    });
    if (!list.length) {
      setAppLogHtml(el, `<p class="empty">${esc(rows.length ? t('No entries match this filter.') : t('No DNS requests recorded for this app yet. Use the app, then pull to refresh.'))}</p>`);
      return;
    }
    setAppLogHtml(el, list.slice(0, 300).map((r) => {
      const st = r.last_blocked ? 'blocked' : 'allowed';
      const mixed = r.blocked > 0 && r.blocked < r.total;
      const reason = r.last_blocked && r.reason ? `<span class="lg-reason">${esc(reasonLabel(r.reason))}</span>` : '';
      return `<div class="lg-row lgr-${st} lg-tap" data-domain-menu="${esc(r.domain)}" data-uid="${esc(data.uid)}">
          <span class="lg-dot" aria-hidden="true"></span>
          <div class="lg-main">
            <div class="lg-top"><span class="lg-domain">${esc(r.domain)}</span><span class="lg-count">×${fmt(r.total)}</span></div>
            <div class="lg-meta">
              <span class="lg-st">${esc(r.last_blocked ? t('Blocked') : t('Allowed'))}</span>
              ${mixed ? `<span>${esc(t('{n} blocked', { n: r.blocked }))}</span>` : ''}
              <span>${esc(fmtRelative(r.last))}</span>
              ${reason}
            </div>
          </div>
          <span class="lg-chev" aria-hidden="true">›</span>
        </div>`;
    }).join(''));
  }

  document.querySelectorAll('[data-al-filter]').forEach((b) => b.addEventListener('click', () => {
    state.alFilter = b.dataset.alFilter;
    document.querySelectorAll('[data-al-filter]').forEach((x) => { x.classList.toggle('active', x === b); x.setAttribute('aria-pressed', String(x === b)); });
    renderAppLog();
  }));
  $('app-log-search').addEventListener('input', renderAppLog);
  $('applog-back').addEventListener('click', () => {
    if (history.state && history.state.ihTab === 'applog') history.back();
    else switchTab(state.appReturnTab || 'dashboard');
  });
  $('applog-more').addEventListener('click', () => { if (state.appLogUid) openAppMenu(state.appLogUid).catch(() => {}); });
  $('applog-refresh').addEventListener('click', () => { if (state.appLogUid) loadAppLog(state.appLogUid).then(() => toast(t('Refreshed'))).catch(() => toast(t('Refresh failed'))); });
  // Keep the open app page current (same 5 s rhythm as the live log), only while it is visible
  // and not while a finger is on the list (a row is about to be tapped or scrolled).
  let alTouching = false;
  let alTouchUntil = 0;
  const alList = $('app-log-list');
  if (alList) {
    ['touchstart', 'pointerdown'].forEach((ev) => alList.addEventListener(ev, () => { alTouching = true; }, { passive: true }));
    ['touchend', 'touchcancel', 'pointerup', 'pointercancel'].forEach((ev) => alList.addEventListener(ev, () => {
      alTouching = false;
      alTouchUntil = Date.now() + 1500;
    }, { passive: true }));
  }
  setInterval(() => {
    if (alTouching || Date.now() < alTouchUntil) return;
    if (state.tab === 'applog' && state.appLogUid && !document.hidden && $('action-menu').classList.contains('hidden')) {
      loadAppLog(state.appLogUid).catch(() => {});
    }
  }, 5000);

  // ---- one domain across apps ------------------------------------------------
  async function openDomainLog(domain) {
    $('domain-log-body').innerHTML = `<p class="empty">${esc(t('Loading…'))}</p>`;
    openSheet('domain-log', domain);
    let d;
    try {
      d = await api(`/api/domain_info?domain=${encodeURIComponent(domain)}`);
    } catch (err) {
      $('domain-log-body').innerHTML = `<p class="empty">${esc(err?.message || t('Failed to load'))}</p>`;
      return;
    }
    const rules = [];
    if (d.custom_block) rules.push(`<span class="badge badge-rose">${esc(t('Blocked by you'))}</span>`);
    if (d.custom_allow) rules.push(`<span class="badge">${esc(t('Allowed by you'))}</span>`);
    (d.app_rules || []).forEach((r) => rules.push(`<span class="badge">${r.action === 'block' ? '⛔' : '✅'} ${esc(appInfo(r.uid).label)}</span>`));
    (d.apps || []).forEach((a) => { if (a.app) state.logApps[String(a.uid)] = a.app; });
    const apps = (d.apps || []).map((a) => {
      const info = appInfo(a.uid);
      return `<div class="lg-row lg-tap" data-app-page="${Number(a.uid)}">
          ${appIconHtml(info, 'al-row-ico')}
          <div class="lg-main"><div class="lg-top"><span class="lg-domain lg-app-name">${esc(info.label)}</span><span class="lg-count">×${fmt(a.total)}</span></div>
          <div class="lg-meta">${a.blocked ? `<span class="lg-st lg-bad">${esc(t('{n} blocked', { n: a.blocked }))}</span>` : `<span class="lg-st">${esc(t('Allowed'))}</span>`}</div></div>
          <span class="lg-chev" aria-hidden="true">›</span>
        </div>`;
    }).join('');
    const recent = (d.recent || []).slice(0, 60).map((l) => {
      const info = l.uid ? appInfo(l.uid) : null;
      return `<div class="lg-row lgr-${l.blocked ? 'blocked' : l.cached ? 'cached' : 'allowed'}">
          <span class="lg-dot" aria-hidden="true"></span>
          <div class="lg-main"><div class="lg-meta">
            <span class="lg-st">${esc(l.blocked ? t('Blocked') : l.cached ? t('Cached') : t('Allowed'))}</span>
            <span>${esc((l.kind || 'dns').toUpperCase())}</span><span>${fmtTime(l.timestamp)}</span>
            ${info ? `<span class="lg-app">${esc(info.label)}</span>` : ''}
          </div></div>
        </div>`;
    }).join('');
    $('domain-log-body').innerHTML = `<div class="al-head">
        <div class="al-top"><div class="al-id"><strong class="mono">${esc(d.domain)}</strong>
          <span class="${d.blocked_now ? 'lg-bad' : 'lg-good'}">${esc(d.blocked_now ? t('Blocked now') : t('Allowed now'))}${d.blocked_now && d.reason ? ` · ${esc(reasonLabel(d.reason))}` : ''}</span></div>
          <button type="button" class="btn btn-xs" id="dl-more" aria-label="${esc(t('Actions'))}">⋯</button></div>
        ${rules.length ? `<div class="al-chips">${rules.join('')}</div>` : ''}
      </div>
      <div class="sub-label">${esc(t('Apps that looked it up'))}</div>
      <div class="log-list">${apps || `<p class="empty">${esc(t('No app attributed yet.'))}</p>`}</div>
      <div class="sub-label">${esc(t('Recent requests'))}</div>
      <div class="log-list">${recent || `<p class="empty">${esc(t('Not in the recent log.'))}</p>`}</div>`;
    $('dl-more').addEventListener('click', () => openDomainMenu(d.domain));
  }

  // Delegated taps: domain rows, app rows (sheet body + home lists)
  document.addEventListener('click', (e) => {
    if (e.target.closest('#action-menu')) return;
    const appEl = e.target.closest('[data-app-page]');
    if (appEl) {
      e.preventDefault();
      e.stopPropagation();
      const uid = Number(appEl.dataset.appPage);
      if (uid && appEl.dataset.appLabel && !state.logApps[String(uid)]) state.logApps[String(uid)] = { label: appEl.dataset.appLabel, package: '' };
      if (uid) openAppLog(uid).catch(() => {});
      return;
    }
    const domEl = e.target.closest('[data-domain-menu]');
    if (domEl && !e.target.closest('[data-quick]')) {
      e.preventDefault();
      openDomainMenu(domEl.dataset.domainMenu, { uid: Number(domEl.dataset.uid) || 0 }).catch(() => {});
    }
  });

  // ---- logs tab: select several domains, then block or allow them at once ------
  state.logSel = new Set();
  function updateLogBulk() {
    const on = !!state.logSelect;
    $('log-bulk')?.classList.toggle('hidden', !on);
    $('log-select-toggle')?.setAttribute('aria-pressed', String(on));
    $('log-select-toggle')?.classList.toggle('active', on);
    if ($('log-bulk-count')) $('log-bulk-count').textContent = t('{n} selected', { n: state.logSel.size });
    ['log-bulk-block', 'log-bulk-allow'].forEach((id) => { if ($(id)) $(id).disabled = !state.logSel.size; });
    lastLogsSig = '';
    renderLogs();
  }
  function setLogSelect(on) {
    state.logSelect = on;
    state.logSel = new Set();
    updateLogBulk();
  }
  $('log-select-toggle')?.addEventListener('click', () => setLogSelect(!state.logSelect));
  $('log-bulk-cancel')?.addEventListener('click', () => setLogSelect(false));
  $('log-bulk-all')?.addEventListener('click', () => {
    renderLogs();
    const vis = state.logVisibleDomains || [];
    const all = vis.length && vis.every((d) => state.logSel.has(d));
    state.logSel = all ? new Set() : new Set(vis);
    updateLogBulk();
  });
  async function logBulkApply(action) {
    const list = [...state.logSel];
    if (!list.length) return;
    const ops = action === 'block'
      ? { custom_block_add: list, custom_allow_remove: list }
      : { custom_allow_add: list, custom_block_remove: list };
    try {
      await savePartialConfig(ops, action === 'block'
        ? t('Blocked {n} domains', { n: list.length })
        : t('Allowed {n} domains', { n: list.length }));
      setLogSelect(false);
    } catch (err) {
      toast(t('Rule failed: {msg}', { msg: err.message }));
    }
  }
  $('log-bulk-block')?.addEventListener('click', () => logBulkApply('block'));
  $('log-bulk-allow')?.addEventListener('click', () => logBulkApply('allow'));
  // In select mode a tap on a row picks it instead of opening its menu.
  $('log-list').addEventListener('click', (e) => {
    if (!state.logSelect) return;
    const row = e.target.closest('[data-domain-menu]');
    if (!row) return;
    e.preventDefault();
    e.stopPropagation();
    const d = row.dataset.domainMenu;
    if (state.logSel.has(d)) state.logSel.delete(d); else state.logSel.add(d);
    updateLogBulk();
  }, true);

  // ---- logs tab: app filter + merge toggle ------------------------------------
  function syncLogAppFilter() {
    const sel = $('log-app-filter');
    if (!sel) return;
    const uids = new Set(Object.keys(state.logApps));
    (state.logs || []).forEach((l) => { if (l.uid) uids.add(String(l.uid)); });
    if (state.logApp) uids.add(state.logApp);
    const opts = [...uids].map((u) => ({ u, label: appInfo(u).label })).sort((a, b) => a.label.localeCompare(b.label));
    const sig = opts.map((o) => `${o.u}:${o.label}`).join('|') + `#${state.logApp}`;
    if (sel.dataset.sig !== sig) {
      sel.dataset.sig = sig;
      sel.innerHTML = `<option value="">${esc(t('All apps'))}</option>` + opts.map((o) => `<option value="${esc(o.u)}">${esc(o.label)}</option>`).join('');
    }
    sel.value = state.logApp || '';
  }
  $('log-app-filter').addEventListener('change', (e) => {
    state.logApp = e.target.value;
    setLogSelect(false);
    refreshLogs().catch(() => {});
  });
  function syncGroupBtn() {
    const b = $('log-group-toggle');
    b.classList.toggle('active', !!state.logGroup);
    b.setAttribute('aria-pressed', state.logGroup ? 'true' : 'false');
  }
  $('log-group-toggle').addEventListener('click', () => {
    state.logGroup = !state.logGroup;
    try { localStorage.setItem('ihateads_log_group', state.logGroup ? '1' : '0'); } catch {}
    syncGroupBtn();
    lastLogsSig = '';
    renderLogs();
  });
  syncGroupBtn();

  // ---- stats card: reset + retention -----------------------------------------
  $('btn-reset-stats').addEventListener('click', () => openActionMenu({
    title: t('Reset stats'),
    sub: t('Reset the statistics (totals, 24 h chart, top blocked domains, active apps)? The query log and your rules are kept.'),
    items: [{ icon: AM_ICO.reset, danger: true, label: t('Reset stats'), run: resetStats }],
  }));
  async function resetStats() {
    try {
      await api('/api/stats/reset', { method: 'POST', body: {} });
      lastTopSig = '';
      lastTopAppsSig = null;
      toast(t('Statistics reset'));
      refreshDashboard().catch(() => {});
    } catch (err) {
      toast(t('Reset failed: {msg}', { msg: err.message }));
    }
  }
  $('set-webui-idle')?.addEventListener('change', async (e) => {
    const min = Number(e.target.value);
    try {
      await savePartialConfig({ webui_idle_minutes: Number.isFinite(min) ? min : 15 }, t('Saved'));
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });
  $('stats-retention').addEventListener('change', async (e) => {
    const days = Number(e.target.value) || 0;
    try {
      await savePartialConfig({ stats_retention_days: days }, days ? t('Statistics kept for {n} days', { n: days }) : t('Statistics kept until you reset them'));
    } catch (err) {
      toast(t('Save failed: {msg}', { msg: err.message }));
    }
  });

  // Initial load
  try { applyUiTheme(localStorage.getItem('ihateads_ui_theme') || 'editorial'); } catch { applyUiTheme('editorial'); }
  applySwissMode(swissModePref(), false);
  try { applyAccent(localStorage.getItem('ihateads_accent') || 'emerald'); } catch { applyAccent('emerald'); }
  moveNavIndicator();
  try {
    const savedLive = localStorage.getItem('ihateads_logs_live');
    if (savedLive !== null && $('logs-autorefresh')) $('logs-autorefresh').checked = savedLive !== '0';
  } catch {}
  renderProviders();
  renderDnsBlockModes();
  syncProxyPanels();
  Promise.all([refreshDashboard(), loadConfig()]).catch(() => {});
  // Every WebUI open: one fresh update check (daemon cache <= 2 min); popup if one is available.
  checkForUpdates(false, true);
  // An update that was still downloading or installing when the WebUI closed: follow it.
  api('/api/update/status', { timeout: 5000 })
    .then((job) => {
      if (job && ['checking', 'downloading', 'installing'].includes(job.state)) applyUpdate(true);
      // A failure that happened while the WebUI was closed (e.g. an interrupted install) is
      // told once, not on every open.
      else if (job && job.state === 'failed' && !updateFailSeen(job)) {
        toast(/interrupted/i.test(job.message || '') ? t('The update was interrupted while installing. Please try again.')
          : t('Update failed: {msg}', { msg: job.message || t('unknown error') }), 5000);
      }
    })
    .catch(() => {});
})();

// Modal focus handling for the custom (non-<dialog>) overlays: move focus in on open,
// keep the page behind out of reach (inert), and give focus back to the opener on close.
(() => {
  const modals = [...document.querySelectorAll('[role="dialog"][aria-modal="true"]')].filter((m) => m.tagName !== 'DIALOG');
  if (!modals.length || typeof MutationObserver === 'undefined') return;
  const isOpen = (m) => !m.classList.contains('hidden');
  const stack = [];
  const FOCUSABLE = 'button:not([disabled]), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  const visible = (el) => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
  function syncInert() {
    const top = stack[stack.length - 1]?.modal;
    for (const el of document.body.children) {
      if (el.tagName === 'SCRIPT' || el.id === 'toast') continue;
      if (top && el !== top) el.setAttribute('inert', '');
      else el.removeAttribute('inert');
    }
  }
  function focusInto(m) {
    if (m.contains(document.activeElement)) return;
    const titleId = m.getAttribute('aria-labelledby');
    const title = titleId && document.getElementById(titleId);
    if (title && visible(title)) {
      if (!title.hasAttribute('tabindex')) title.setAttribute('tabindex', '-1');
      title.focus({ preventScroll: true });
      return;
    }
    const first = [...m.querySelectorAll(FOCUSABLE)].find(visible);
    if (first) first.focus({ preventScroll: true });
  }
  function onChange(m) {
    const idx = stack.findIndex((s) => s.modal === m);
    if (isOpen(m) && idx < 0) {
      stack.push({ modal: m, opener: document.activeElement });
      syncInert();
      focusInto(m);
    } else if (!isOpen(m) && idx >= 0) {
      const [{ opener }] = stack.splice(idx, 1);
      syncInert();
      const next = stack[stack.length - 1];
      if (opener && opener.isConnected && !opener.closest('[inert]') && visible(opener)) opener.focus({ preventScroll: true });
      else if (next) focusInto(next.modal);
    }
  }
  const mo = new MutationObserver((recs) => recs.forEach((r) => onChange(r.target)));
  modals.forEach((m) => mo.observe(m, { attributes: true, attributeFilter: ['class'] }));
  // Keep Tab inside the top-most modal even where inert is not supported.
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Tab' || !stack.length) return;
    const m = stack[stack.length - 1].modal;
    const items = [...m.querySelectorAll(FOCUSABLE)].filter(visible);
    if (!items.length) { e.preventDefault(); return; }
    const first = items[0], last = items[items.length - 1];
    if (!m.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
    else if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });
})();

// Tappable rows rendered as <div>/<span> (domain and app rows): make them reachable and
// usable from the keyboard, switch access and screen readers.
(() => {
  const SEL = '[data-domain-menu]:not(button):not(a), [data-app-page]:not(button):not(a)';
  const enhance = (root) => {
    const els = root.matches?.(SEL) ? [root] : [];
    root.querySelectorAll?.(SEL).forEach((el) => els.push(el));
    els.forEach((el) => {
      if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '0');
      if (!el.hasAttribute('role')) el.setAttribute('role', 'button');
    });
  };
  enhance(document.body);
  if (typeof MutationObserver !== 'undefined') {
    new MutationObserver((recs) => recs.forEach((r) => r.addedNodes.forEach((n) => n.nodeType === 1 && enhance(n))))
      .observe(document.body, { childList: true, subtree: true });
  }
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const el = e.target;
    if (!(el instanceof Element) || !el.matches(SEL)) return;
    e.preventDefault();
    el.click();
  });
})();
