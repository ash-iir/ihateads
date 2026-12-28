(function(mask) {
  'use strict';
  if (self !== top || !mask) return;
  const nonce = document.currentScript && document.currentScript.nonce;
  const host = location.hostname.toLowerCase();
  const on = d => host === d || host.endsWith('.' + d);
  const yt = on('youtube.com'), ig = on('instagram.com'), fb = on('facebook.com');
  const sections = [
    yt ? 'ytd-reel-shelf-renderer,ytd-reel-item-renderer,ytm-reel-shelf-renderer,ytm-shorts-lockup-view-model,ytd-rich-item-renderer:has(a[href^="/shorts/"]),a[href="/shorts"],a[title="Shorts"]'
      : ig || fb ? 'a[href^="/reels/"],a[href^="/reel/"],[data-pagelet="Reels"]' : '',
    yt ? '#related,ytd-watch-next-secondary-results-renderer,ytm-item-section-renderer[section-identifier="related-items"],ytd-browse[page-subtype="home"] #contents,.ytp-endscreen-content'
      : fb ? '[data-pagelet="RightRail"],[data-pagelet^="FeedUnit_"]:has(a[href*="suggested_posts"])'
      : '.related-posts,.related-articles,.recommended-products,.product-recommendations,.you-may-also-like,[data-testid="sidebarColumn"]',
    yt ? 'ytd-comments,ytm-comment-section-renderer,ytm-comments-entry-point,ytm-comments-header-renderer' :
      '#disqus_thread,.comments-area,section#comments,shreddit-comment-tree,[data-testid="comments-section"]',
    '#onesignal-slidedown-container,.onesignal-bell-container,.pushcrew-chrome-style-notification,.webpush-prompt,.push-notification-prompt,.smart-app-banner,.install-app-banner'
  ];
  const style = document.createElement('style');
  if (nonce) style.nonce = nonce;
  const put = () => {
    style.textContent = sections.map((s, i) => s && mask & (1 << i) ? s.split(',').map(x => x + '{display:none!important}').join('') : '').join('');
    if (!style.isConnected && style.textContent) (document.head || document.documentElement).appendChild(style);
  };
  put();
  // HTML autoplay only. Manual play, calls and live streams are left alone.
  if (mask & 80) {
    const seen = new WeakSet();
    let gesture = -Infinity;
    const mark = e => { if (e.isTrusted) gesture = performance.now(); };
    document.addEventListener('pointerdown', mark, true);
    document.addEventListener('keydown', mark, true);
    document.addEventListener('play', e => {
      const m = e.target;
      if (!(mask & 16) || !(m instanceof HTMLMediaElement) || !m.autoplay || m.srcObject || m.duration === Infinity || seen.has(m)) return;
      seen.add(m);
      if (performance.now() - gesture < 2000) return;
      m.pause();
      m.controls = true;
    }, true);
  }
  // An optional reading break, independent of how each site appends its feed.
  let stopAt = innerHeight * 5, previous = 0;
  let resume;
  if (mask & 96) {
    const check = () => {
      if (!(mask & 32) || !resume || scrollY < stopAt || scrollY <= previous) { previous = scrollY; return; }
      previous = stopAt;
      if (!resume.hidden) return;
      resume.hidden = false;
      stopAt = scrollY + 5 * innerHeight;
    };
    addEventListener('scroll', check, { passive: true });
  }
  if (!(mask & 96)) return;
  function mount() {
    const shell = document.createElement('div');
    shell.setAttribute('data-ihateads','site-controls');
    shell.style.cssText = 'all:initial;position:fixed;inset:0 auto auto 0;z-index:2147483646;width:0;height:0';
    const root = shell.attachShadow({mode:'closed'});
    const css = document.createElement('style');
    if (nonce) css.nonce = nonce;
    css.textContent = '*{box-sizing:border-box;font:14px/1.35 system-ui;color:#fafafa}button{background:#1b222a;border:1px solid #ffffff25;border-radius:16px;min-height:44px;cursor:pointer;padding:9px 13px}button[aria-pressed=true]{color:#79e3bc;background:#14332b}button:focus-visible{outline:2px solid #79e3bc}.open,.break,section{position:fixed;left:12px;bottom:calc(84px + env(safe-area-inset-bottom,0px));box-shadow:0 6px 26px #0005}.open{border-radius:24px;width:46px;color:#79e3bc;font-weight:700;font-size:19px}.break{bottom:20px}section{border-radius:20px;padding:14px;background:#101419;max-height:70vh;overflow:auto;width:min(310px,calc(100vw - 24px))}section button{width:100%;margin-top:5px;text-align:start}strong{font-weight:bold;overflow-wrap:anywhere;display:block;margin-bottom:8px}small{color:#b3bcca;font-size:12px}';
    root.appendChild(css);
    const add = (parent, text, run) => {
      const b = document.createElement('button');
      b.type='button'; b.textContent = text;
      b.addEventListener('click', e => { if(e.isTrusted) { e.stopPropagation(); run(b); } });
      parent.appendChild(b);
      return b;
    };
    resume = add(root, 'Reading break · Continue', b => { b.hidden = true; stopAt = scrollY + 5 * innerHeight; });
    resume.className = 'break'; resume.hidden = true;
    if (mask & 64) {
      const box = document.createElement('section');
      box.hidden = true; box.setAttribute('role','dialog'); box.setAttribute('aria-label','Website controls');
      const name = document.createElement('strong'); name.textContent = host; box.appendChild(name);
      const note = document.createElement('small'); note.textContent='This page only · Save preferences in IHateAds'; box.appendChild(note);
      const open = add(root,'☰', b => { box.hidden = false; b.hidden = true; box.querySelector('button').focus(); });
      open.className='open'; open.setAttribute('aria-label','Website controls');
      function close(){ box.hidden = true; open.hidden = false; open.focus(); }
      box.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
      ['Hide Shorts & Reels','Hide recommendations','Hide comments','Hide app prompts','Stop autoplay','Reading breaks'].forEach((label, i) => {
        if (i===0 && !sections[0]) return;
        const bit=1<<i;
        const paint = b => { b.setAttribute('aria-pressed',String(!!(mask & bit))); b.textContent=(mask & bit ? '✓ ' : '○ ') + label; };
        paint(add(box,label,b => { mask ^= bit; put(); paint(b); if (!(mask & 32)) resume.hidden=true; }));
      });
      const cosmetic = document.querySelector('style[data-ihateads="1"]');
      if (cosmetic) add(box,'Reveal hidden elements', b => {
        cosmetic.disabled = !cosmetic.disabled;
        b.textContent = cosmetic.disabled ? 'Restore element hiding' : 'Reveal hidden elements';
      });
      add(box,'Close',close);
      root.appendChild(box);
    }
    document.documentElement.appendChild(shell);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded',mount,{once:true});
  else mount();
})
