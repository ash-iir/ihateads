(function(){
  try {
    if (window.__ihaUsInstallerLoaded) return;
    window.__ihaUsInstallerLoaded = true;
    var KEY = '@@IHATEADS-US-INSTALLER-KEY@@';
    try {
      var self = document.currentScript;
      if (self) self.textContent = '';
    } catch (e) {}

    var host = (location.hostname || '').toLowerCase();
    var DISMISS_PREFIX = '__iha_us_dismissed_:';
    var rootHost = null;
    var shadow = null;
    var activeUrl = null;
    var activeName = null;
    var countdownTimer = null;

    function isUserJsHref(href) {
      if (!href) return false;
      try {
        var u = new URL(href, location.href);
        if (u.protocol !== 'https:') return false;
        var path = (u.pathname || '').toLowerCase();
        return path.endsWith('.user.js');
      } catch (e) {
        return false;
      }
    }

    function nameFromUrl(url) {
      try {
        var u = new URL(url);
        var seg = u.pathname.split('/').filter(Boolean).pop() || 'UserScript';
        return decodeURIComponent(seg).replace(/\.user\.js$/i, '').replace(/[-_]+/g, ' ').trim() || 'UserScript';
      } catch (e) {
        return 'UserScript';
      }
    }

    function cleanTitle(el) {
      if (!el) return '';
      return (el.textContent || '').replace(/\s+/g, ' ').trim();
    }

    function wasDismissed(url) {
      try {
        return sessionStorage.getItem(DISMISS_PREFIX + url) === '1';
      } catch (e) {
        return false;
      }
    }

    function markDismissed(url) {
      if (!url) return;
      try {
        sessionStorage.setItem(DISMISS_PREFIX + url, '1');
      } catch (e) {}
    }

    function detectScript() {
      var link = null;
      var title = '';

      if (host === 'greasyfork.org' || host.endsWith('.greasyfork.org') ||
          host === 'sleazyfork.org' || host.endsWith('.sleazyfork.org')) {
        link = document.querySelector('a.install-link[href*=".user.js"]') ||
               document.querySelector('a[href*=".user.js"]');
        if (link && isUserJsHref(link.getAttribute('href'))) {
          title = cleanTitle(document.querySelector('#script-info header h2, header h2, h2'));
        } else {
          link = null;
        }
      } else if (host === 'openuserjs.org' || host.endsWith('.openuserjs.org')) {
        var ouLinks = document.querySelectorAll('a[href*=".user.js"]');
        for (var i = 0; i < ouLinks.length; i++) {
          if (isUserJsHref(ouLinks[i].getAttribute('href'))) {
            link = ouLinks[i];
            break;
          }
        }
        if (link) {
          title = cleanTitle(document.querySelector('.script-name, h2, h1'));
        }
      } else if (host === 'scriptcat.org' || host.endsWith('.scriptcat.org')) {
        var scLinks = document.querySelectorAll('a[href*=".user.js"]');
        for (var j = 0; j < scLinks.length; j++) {
          if (isUserJsHref(scLinks[j].getAttribute('href'))) {
            link = scLinks[j];
            break;
          }
        }
        if (link) {
          title = cleanTitle(document.querySelector('h1, h2'));
        }
      } else if (host === 'github.com' || host.endsWith('.github.com') ||
                 host === 'gist.github.com' || host.endsWith('.gist.github.com')) {
        var rawSel = [
          'a[data-testid="raw-button"][href*=".user.js"]',
          'a#raw-url[href*=".user.js"]',
          'a[href*="/raw/"][href*=".user.js"]',
          'a[href$=".user.js"]'
        ].join(',');
        var ghLinks = document.querySelectorAll(rawSel);
        for (var k = 0; k < ghLinks.length; k++) {
          if (isUserJsHref(ghLinks[k].getAttribute('href'))) {
            link = ghLinks[k];
            break;
          }
        }
        if (link) {
          title = cleanTitle(document.querySelector('#file-name-id, .final-path, strong.gist-header-meta a, h1'));
        }
      }

      if (!link) return null;
      var absUrl = '';
      try {
        absUrl = new URL(link.getAttribute('href'), location.href).href;
      } catch (e) {
        return null;
      }
      if (!isUserJsHref(absUrl)) return null;
      if (!title || title.length > 120) {
        title = nameFromUrl(absUrl);
      }
      return { name: title, url: absUrl };
    }

    function clearTimer() {
      if (countdownTimer) {
        clearInterval(countdownTimer);
        countdownTimer = null;
      }
    }

    function removeUi() {
      clearTimer();
      if (rootHost && rootHost.parentNode) {
        rootHost.parentNode.removeChild(rootHost);
      }
      rootHost = null;
      shadow = null;
      activeUrl = null;
      activeName = null;
    }

    function openModal(info, force) {
      if (!info || !info.url) return;
      if (!force && wasDismissed(info.url)) return;
      if (rootHost && activeUrl === info.url) return;
      removeUi();

      activeUrl = info.url;
      activeName = info.name || nameFromUrl(info.url);

      rootHost = document.createElement('div');
      rootHost.setAttribute('data-ihateads-ui', 'us-installer');
      rootHost.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;';
      shadow = rootHost.attachShadow({ mode: 'closed' });

      var style = document.createElement('style');
      style.textContent = [
        '*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}',
        '.shield{width:20px;height:20px;flex:0 0 auto;color:#5eead4;}',
        '.backdrop{position:fixed;inset:0;background:rgba(0,0,0,0.72);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:18px;}',
        '.modal{width:100%;max-width:390px;background:rgba(20,25,35,0.97);border:1px solid rgba(255,255,255,0.16);border-radius:20px;padding:18px;color:#f3f6fc;box-shadow:0 22px 54px rgba(0,0,0,0.65);}',
        '.m-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px;}',
        '.m-head-l{display:flex;align-items:center;gap:8px;}',
        '.m-title{font-size:16px;font-weight:700;margin:0;}',
        '.m-close{appearance:none;border:0;background:rgba(255,255,255,0.08);color:rgba(243,246,252,0.8);border-radius:999px;width:28px;height:28px;font-size:17px;line-height:1;cursor:pointer;display:flex;align-items:center;justify-content:center;}',
        '.m-meta{background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.08);border-radius:12px;padding:10px 12px;margin:10px 0;font-size:12px;}',
        '.m-row{margin-bottom:7px;}.m-row:last-child{margin-bottom:0;}',
        '.m-lbl{color:rgba(243,246,252,0.58);font-size:11px;display:block;margin-bottom:2px;}',
        '.m-val{color:#f3f6fc;font-weight:600;word-break:break-all;}',
        '.m-hint{font-size:11.5px;line-height:1.45;color:#fbbf24;background:rgba(251,191,36,0.1);border:1px solid rgba(251,191,36,0.25);border-radius:10px;padding:8px 10px;margin:10px 0 14px;}',
        '.m-status{font-size:12.5px;min-height:16px;margin-bottom:10px;color:#5eead4;font-weight:600;display:none;}',
        '.m-status.err{color:#fca5a5;}',
        '.m-actions{display:flex;gap:8px;justify-content:flex-end;}',
        '.m-btn{appearance:none;border-radius:10px;padding:9px 14px;font-size:13px;font-weight:600;cursor:pointer;border:1px solid rgba(255,255,255,0.14);background:rgba(255,255,255,0.08);color:#f3f6fc;}',
        '.m-btn-primary{border:0;background:linear-gradient(135deg,#14b8a6,#0ea5e9);color:#06121a;font-weight:700;}',
        '.m-btn-primary:disabled{opacity:0.5;cursor:not-allowed;}'
      ].join('');
      shadow.appendChild(style);

      var backdrop = document.createElement('div');
      backdrop.className = 'backdrop';

      var modal = document.createElement('div');
      modal.className = 'modal';

      var mHead = document.createElement('div');
      mHead.className = 'm-head';
      var mHeadL = document.createElement('div');
      mHeadL.className = 'm-head-l';
      mHeadL.innerHTML = '<svg class="shield" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>';
      var mTitle = document.createElement('h3');
      mTitle.className = 'm-title';
      mTitle.textContent = 'Install UserScript';
      mHeadL.appendChild(mTitle);

      var closeBtn = document.createElement('button');
      closeBtn.className = 'm-close';
      closeBtn.type = 'button';
      closeBtn.setAttribute('aria-label', 'Dismiss');
      closeBtn.textContent = '\u00d7';

      mHead.appendChild(mHeadL);
      mHead.appendChild(closeBtn);
      modal.appendChild(mHead);

      var mMeta = document.createElement('div');
      mMeta.className = 'm-meta';

      function addMetaRow(label, value) {
        var r = document.createElement('div');
        r.className = 'm-row';
        var l = document.createElement('span');
        l.className = 'm-lbl';
        l.textContent = label;
        var v = document.createElement('span');
        v.className = 'm-val';
        v.textContent = value;
        r.appendChild(l);
        r.appendChild(v);
        mMeta.appendChild(r);
      }

      var sourceHost = '';
      try { sourceHost = new URL(activeUrl).hostname; } catch (e) { sourceHost = host; }
      addMetaRow('Script Name', activeName);
      addMetaRow('Source Host', sourceHost);
      addMetaRow('Script URL', activeUrl);
      modal.appendChild(mMeta);

      // What the script asks for, read by IHateAds before installing.
      var inspectUrl = activeUrl;
      var listOf = function(a, none) {
        if (!a || !a.length) return none;
        var shown = a.slice(0, 6).join(', ');
        return a.length > 6 ? shown + ' (+' + (a.length - 6) + ')' : shown;
      };
      try {
        fetch('/__ihateads_us__/inspect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'omit',
          cache: 'no-store',
          body: JSON.stringify({ url: inspectUrl })
        })
          .then(function(r) { return r.json(); })
          .then(function(m) {
            if (!m || !m.ok || activeUrl !== inspectUrl || !shadow) return;
            if (m.version) addMetaRow('Version', m.version);
            addMetaRow('Runs on', listOf(m.sites, 'All sites'));
            var grants = (m.grants || []).filter(function(g) { return g && g !== 'none'; });
            addMetaRow('Permissions (@grant)', listOf(grants, 'None'));
            addMetaRow('Connects to (@connect)', listOf(m.connects, 'Only the site it runs on'));
            if (m.requires && m.requires.length) addMetaRow('Libraries (@require)', listOf(m.requires, ''));
          })
          .catch(function() {});
      } catch (e) {}

      var mHint = document.createElement('div');
      mHint.className = 'm-hint';
      mHint.textContent = 'UserScripts run with full page access on matching sites. Only install scripts from authors you trust.';
      modal.appendChild(mHint);

      var mStatus = document.createElement('div');
      mStatus.className = 'm-status';
      modal.appendChild(mStatus);

      var mActions = document.createElement('div');
      mActions.className = 'm-actions';

      var cancelBtn = document.createElement('button');
      cancelBtn.className = 'm-btn';
      cancelBtn.type = 'button';
      cancelBtn.textContent = 'Cancel';

      var confirmBtn = document.createElement('button');
      confirmBtn.className = 'm-btn m-btn-primary';
      confirmBtn.type = 'button';
      confirmBtn.disabled = true;
      var secs = 5;
      confirmBtn.textContent = 'Install in ' + secs + 's';

      mActions.appendChild(cancelBtn);
      mActions.appendChild(confirmBtn);
      modal.appendChild(mActions);
      backdrop.appendChild(modal);
      shadow.appendChild(backdrop);
      (document.body || document.documentElement).appendChild(rootHost);

      function dismissModal() {
        markDismissed(activeUrl);
        removeUi();
      }

      closeBtn.addEventListener('click', dismissModal);
      cancelBtn.addEventListener('click', dismissModal);
      backdrop.addEventListener('click', function(ev) {
        if (ev.target === backdrop) dismissModal();
      });

      countdownTimer = setInterval(function() {
        secs -= 1;
        if (secs > 0) {
          confirmBtn.textContent = 'Install in ' + secs + 's';
        } else {
          clearTimer();
          confirmBtn.disabled = false;
          confirmBtn.textContent = 'Install Script';
        }
      }, 1000);

      confirmBtn.addEventListener('click', function(ev) {
        // Only a real tap installs: the page cannot fake a trusted click.
        if (confirmBtn.disabled || !ev || !ev.isTrusted) return;
        confirmBtn.disabled = true;
        cancelBtn.disabled = true;
        closeBtn.disabled = true;
        confirmBtn.textContent = 'Installing\u2026';
        mStatus.style.display = 'none';
        mStatus.className = 'm-status';

        var postUrl = activeUrl;
        var postName = activeName;
        fetch('/__ihateads_us__/install', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-IHA-US': KEY, 'X-IHA-Gesture': '1' },
          body: JSON.stringify({ name: postName, url: postUrl })
        })
        .then(function(res) { return res.json().then(function(d) { return { ok: res.ok, data: d }; }); })
        .then(function(r) {
          if (r.ok && r.data && r.data.ok) {
            markDismissed(postUrl);
            mStatus.textContent = '\u2713 Installed in IHateAds!';
            mStatus.style.display = 'block';
            confirmBtn.textContent = 'Installed';
            setTimeout(removeUi, 2500);
          } else {
            throw new Error((r.data && r.data.error) || 'Install failed');
          }
        })
        .catch(function(err) {
          mStatus.textContent = (err && err.message) ? err.message : 'Install failed';
          mStatus.className = 'm-status err';
          mStatus.style.display = 'block';
          cancelBtn.disabled = false;
          closeBtn.disabled = false;
          confirmBtn.disabled = false;
          confirmBtn.textContent = 'Install Script';
        });
      });
    }

    function scan() {
      var info = detectScript();
      if (info) {
        openModal(info, false);
      } else if (rootHost) {
        removeUi();
      }
    }

    // Intercept clicks on the website's own .user.js install links to open the modal on demand.
    document.addEventListener('click', function(ev) {
      var t = ev.target;
      if (!t || !t.closest) return;
      var a = t.closest('a.install-link, a[href*=".user.js"]');
      if (!a) return;
      var href = a.getAttribute('href');
      if (!isUserJsHref(href)) return;
      var absUrl = '';
      try {
        absUrl = new URL(href, location.href).href;
      } catch (e) {
        return;
      }
      if (!isUserJsHref(absUrl)) return;
      ev.preventDefault();
      ev.stopPropagation();
      var detected = detectScript();
      var name = (detected && detected.url === absUrl)
        ? detected.name
        : (cleanTitle(a.getAttribute('data-script-name') ? a : null) || nameFromUrl(absUrl));
      openModal({ name: name, url: absUrl }, true);
    }, true);

    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', scan, { once: true });
    } else {
      scan();
    }

    var scanQueued = false;
    function scheduleScan() {
      if (scanQueued) return;
      scanQueued = true;
      setTimeout(function() {
        scanQueued = false;
        scan();
      }, 300);
    }

    if (typeof MutationObserver === 'function' && document.documentElement) {
      var obs = new MutationObserver(scheduleScan);
      obs.observe(document.documentElement, { childList: true, subtree: true });
    }
    window.addEventListener('popstate', scheduleScan);
    document.addEventListener('turbo:load', scheduleScan);
  } catch (e) {}
})();
