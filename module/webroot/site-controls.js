"use strict";
// Website preferences apply to exact hosts. No URL or page history is saved here.
window.IhaSites = function ({root,api,t,esc,fmt,toast,savePartialConfig,state}) {
  const hide = label => t('Block') + ' · ' + label;
  const build = Object.freeze([
    ['panel',t('In-page menu')],['shorts',hide(t('Shorts & Reels'))],['feed',hide(t('Recommendations'))],
    ['comments',hide(t('Comments'))],['prompts',hide(t('App prompts'))],['autoplay',t('Stop autoplay')],
    ['scroll',t('Reading breaks')]
  ]);
  const off = [
    ['skip_ads',t('Page filter')],['skip_cookies',t('Auto-reject cookie banners')],
    ['skip_links',t('URL Tracking Stripper')],['skip_scripts',t('Userscripts')]
  ];
  const byId = id => root.querySelector('#iha-site-'+id);
  const own = (o,k) => Object.prototype.hasOwnProperty.call(o,k);
  const plain = o => o && typeof o === 'object' && !Array.isArray(o) ? o : {};
  const prefs = () => plain(state.config && state.config.site_controls);
  const hosts = () => plain(prefs().hosts);
  const epoch = () => Math.floor(Date.now()/1000);
  let host = '', pending = false, logRevision = 0;
  const stamp = {};
  root.ihaSiteStamp = stamp;
  const current = () => root.ihaSiteStamp === stamp;
  const error = err => toast(t('Save failed: {msg}', {msg:err.message}));
  const local = () => own(hosts(),host) ? plain(hosts()[host]) : {};
  function hostname(input) {
    const raw = input.trim();
    if (!raw || /[\s\\]/.test(raw)) return '';
    try {
      const u = new URL(/^https?:\/\//i.test(raw) ? raw : 'https://'+raw);
      const h = u.hostname.toLowerCase().replace(/\.$/,'');
      if (u.username || u.password || h.length > 253 || !h.includes('.') || /^\d+(?:\.\d+){3}$/.test(h)) return '';
      return h.split('.').every(p => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p)) ? h : '';
    } catch { return ''; }
  }
  const chip = (value,label,active) => '<button type="button" class="iha-site-chip" data-site="'+esc(value)+'" aria-pressed="'+active+'">'+esc(label)+'</button>';
  const tap = (act,label) => '<button type="button" class="iha-site-chip" data-op="'+act+'">'+esc(label)+'</button>';
  const toggle = ([k,label]) => {
    const setting = local();
    const invert = k.startsWith('skip_');
    const on = invert ? !setting[k] : (own(setting,k) ? setting[k] : prefs()[k]) === true;
    return '<label class="iha-site-toggle"><span>'+esc(label)+'</span><input type="checkbox" role="switch" data-setting="'+k+'" '+(on?'checked':'')+'></label>';
  };
  function render() {
    const listed = Object.keys(hosts()).filter(h => hostname(h)===h).sort();
    const until = Number(local().until) || 0;
    const paused = until > epoch();
    root.innerHTML = '<div class="iha-site">'+
      '<form id="iha-site-add"><label for="iha-site-domain">'+esc(t('Domain'))+'</label><div class="iha-site-pair">'+
      '<input id="iha-site-domain" type="text" inputmode="url" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="512" placeholder="www.example.com" required>'+
      '<button class="btn btn-primary" type="submit">'+esc(t('Add'))+'</button></div></form>'+
      '<nav class="iha-site-chips">'+chip('',t('All sites'),!host)+[...new Set(host ? [host,...listed] : listed)].map(h => chip(h,h,h===host)).join('')+'</nav>'+
      '<p class="iha-site-hint">'+esc(t('Reload the page in an HTTPS-filtered browser.'))+'</p>'+
      (host ? '<section><h3><bdi>'+esc(host)+'</bdi></h3>'+
      '<div class="iha-site-hint">'+esc(t('Pause page edits'))+' · '+esc(paused ? new Date(until*1000).toLocaleTimeString() : t('Off'))+'</div>'+
      '<div class="iha-site-chips">'+(paused ? tap('resume',t('Stop')) : tap('300',t('5 minutes'))+tap('900',t('15 minutes'))+tap('3600',t('1 hour')))+'</div>'+
      '<fieldset'+(paused?' disabled':'')+'>'+off.map(toggle).join('')+'</fieldset></section>' : '')+
      '<section><h3>'+esc(t('Distraction-free browsing'))+'</h3><fieldset'+(paused?' disabled':'')+'>'+build.map(toggle).join('')+'</fieldset>'+
      (host && own(hosts(),host) ? '<div class="iha-site-chips">'+tap('remove',t('Remove {domain}',{domain:host}))+'</div>' : '')+'</section>'+
      '<details id="iha-site-compare"><summary>'+esc(t('Compare page visits'))+'</summary>'+
      '<p class="iha-site-hint">'+esc(t('For each page: the scriptlets that ran or failed, how many hiding rules applied and how many elements they hid. Turns off by itself after 30 minutes.'))+'</p>'+
      '<div class="iha-site-chips">'+tap('refresh',t('Refresh'))+'<div id="iha-site-debug"></div></div>'+
      '<div id="iha-site-history" aria-live="polite"></div></details></div>';
    byId('compare').ontoggle = ev => { if(ev.target.open) compare(); };
    byId('add').onsubmit = ev => {
      ev.preventDefault();
      if (pending) return;
      const h=hostname(byId('domain').value);
      if(!h) { byId('domain').setCustomValidity(t('Enter a site like example.com')); byId('domain').reportValidity(); return; }
      host=h; render();
    };
    byId('domain').oninput = ev => ev.target.setCustomValidity('');
  }
  async function save(change,remove=false) {
    if (pending) return;
    pending=true;
    const details=root.querySelector('details').open;
    const next={...prefs()};
    if (host) {
      next.hosts={...hosts()};
      if(remove) delete next.hosts[host];
      else {
        if (!own(next.hosts,host) && Object.keys(next.hosts).length >= 128) {
          pending=false; toast(t('Domains')+' · 128/128'); render(); return;
        }
        next.hosts[host]={...local(),...change};
        if(!(Number(next.hosts[host].until)>epoch())) delete next.hosts[host].until;
      }
    } else Object.assign(next,change);
    root.querySelectorAll('button,input').forEach(el => {el.disabled=true;});
    try {
      await savePartialConfig({site_controls:next},t('Saved'));
      if (remove) host='';
    } catch (e) { error(e); }
    finally {
      pending=false;
      if(current()){ render(); byId('compare').open=details; }
    }
  }
  // Compare only repeated visits to the same origin + path. Never display query data.
  async function compare(action) {
    const rev = ++logRevision;
    const output=byId('history'), debug=byId('debug');
    const active=()=>current() && rev===logRevision && output===byId('history');
    output.textContent=t('Checking…'); debug.textContent='';
    try {
      const status = await api('/api/debug', action ? {method:'POST',body:{pages:action==='record'}} : {});
      if (!active()) return;
      debug.innerHTML = status.pages_on ? tap('stop',t('Stop')) : tap('record',t('Log filtered pages'));
      const {pages=[]}=await api('/api/debug/pages');
      if (!active()) return;
      const rows=new Map();
      for(const p of pages){
        let u;
        try {u=new URL(p.url);} catch {continue;}
        if(!/^https?:$/.test(u.protocol) || (host && host!==u.hostname)) continue;
        const key=u.origin+u.pathname;
        if(!rows.has(key))rows.set(key,[]);
        const visits=rows.get(key);
        if(visits.length<2)visits.push({domain:u.hostname,hidden:p.hidden,errors:(p.errors||[]).length,at:p.at_ms});
      }
      output.innerHTML=[...rows.values()].slice(0,8).map(([now,before])=>{
        const flag=now.errors>0 && (!before || now.errors>before.errors) || (before && before.hidden>0 && now.hidden===0);
        const count=p=>p.hidden==null ? '…' : fmt(p.hidden);
        return '<article'+(flag?' class="iha-site-warn"':'')+'><strong><bdi>'+esc(now.domain)+'</bdi></strong> · '+esc(new Date(now.at).toLocaleTimeString())+
          '<br>'+esc(t('{n} hidden',{n:(before?count(before)+' → ':'')+count(now)}))+
          ' · '+esc(t('Errors'))+' '+(before?fmt(before.errors)+' → ':'')+fmt(now.errors)+'</article>';
      }).join('') || esc(t('Open a page in an HTTPS-filtered browser, then come back here.'));
    } catch { if(active())output.textContent=t('Refresh failed'); }
  }
  root.onchange = e => {
    const key=e.target.dataset.setting;
    if(key && [...off,...build].some(x=>x[0]===key)) save({[key]:key.startsWith('skip_') ? !e.target.checked : e.target.checked});
  };
  root.onclick = e => {
    const b=e.target.closest('button');
    if(!b || pending) return;
    if (b.hasAttribute('data-site')) { host=b.dataset.site; render(); return; }
    const op=b.dataset.op;
    if (op==='remove') save({},true);
    if (op==='resume') save({until:0});
    if (['300','900','3600'].includes(op)) save({until:epoch()+Number(op)});
    if (['record','stop','refresh'].includes(op)) compare(op==='refresh'?null:op);
  };
  render();
};
