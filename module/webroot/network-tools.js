'use strict';
// On-demand network sheet. Only totals survive closing it, and only after explicit opt-in.
window.IhaNetwork = ({root,api,t,esc,fmt,toast,savePartialConfig,state,loadApps,askSheet,appInfo}) => {
  if (root.stopNetwork) root.stopNetwork();
  root.classList.add('iha-net');
  const sheet = root.closest('.sheet-panel');
  const backdrop = root.closest('#category-sheet');
  let tab = 'live', sample = {}, history = [], prev = null, period = 'day';
  let active = true, pending = false, writing = false, timer = null, revision = 0;
  let cfg = state.config?.network_tools || {};
  const labels = {live:t('Live'), apps:t('Apps'), list:t('Connections'), peers:t('Hotspot'), geo:t('Country')};
  const get = name => root.querySelector('[data-net="'+name+'"]');
  const text = s => esc(String(s));
  const arr = key => Array.isArray(cfg[key]) ? cfg[key] : [];
  const sum = row => Number(row?.rx||0) + Number(row?.tx||0);
  const bytes = n => {
    n = Math.max(0,Number(n)||0);
    const i = Math.min(4,Math.max(0,Math.floor(Math.log(n || 1) / Math.log(1024))));
    return (n/1024**i).toLocaleString(undefined,{maximumFractionDigits:1})+' '+['B','KiB','MiB','GiB','TiB'][i];
  };
  const button = (cmd,label,arg='',strong=false) => '<button type="button" class="nt-button'+(strong?' nt-em':'')+'" data-ncmd="'+text(cmd)+'" data-arg="'+text(arg)+'">'+text(label)+'</button>';
  const hint = msg => '<p class="nt-hint">'+text(msg)+'</p>';
  const val = name => get(name)?.value || '';
  const row = (title,sub,right) => '<div class="nt-row"><div><strong>'+text(title)+'</strong><small>'+text(sub)+'</small></div>'+right+'</div>';
  const name = uid => appInfo(Number(uid))?.label || 'UID '+uid;
  const empty = () => hint(t('No activity yet'));
  const app = uid => (state.apps||[]).find(a=>Number(a.uid)===Number(uid));
  const mi = s => { const [h,m] = s.split(':').map(Number); return h*60+m; };
  const clock = n => String(Math.floor(n/60)).padStart(2,'0')+':'+String(n%60).padStart(2,'0');
  const hasSheet = () => active && sheet.classList.contains('active') && !backdrop?.classList.contains('hidden');
  const observer = new MutationObserver(()=>{ if(!hasSheet()) stop(); });
  const visibility = () => { if (!document.hidden && hasSheet()) refresh(); };
  function stop(){
    active=false;
    observer.disconnect();
    clearTimeout(timer);
    root.removeEventListener('click',click);
    document.removeEventListener('visibilitychange',visibility);
    root.textContent='';
    history=[]; prev=null; sample={};
    delete root.stopNetwork;
  }
  root.stopNetwork=stop;
  observer.observe(sheet,{attributes:true,attributeFilter:['class']});
  if (backdrop) observer.observe(backdrop,{attributes:true,attributeFilter:['class']});
  root.addEventListener('click',click);
  document.addEventListener('visibilitychange',visibility);

  function header(){
    root.innerHTML='<div class="nt-head"><div><strong>'+text(t('Data usage'))+'</strong><small>'+text(t('Network'))+' · '+text(cfg.enabled?t('On'):t('Off'))+'</small></div>'+
      button('toggle',cfg.enabled?t('Stop'):t('On'),'',!cfg.enabled)+'</div><div role="status" data-net="status"></div><div data-net="body"></div>';
    if(!cfg.enabled){
      get('body').innerHTML=hint(t('Track byte totals locally. Turning this off clears them and stops limits.'));
      return;
    }
    get('body').innerHTML='<div class="nt-tabs">'+Object.entries(labels).map(([id,label])=>button('tab',label,id,tab===id).replace('<button','<button aria-pressed="'+(tab===id)+'"')).join('')+'</div><div data-net="main"></div><div data-net="edit"></div>';
    panel();
  }
  function chart(){
    const hi = Math.max(1,...history.flat());
    const series = i => history.map((pair,j)=>(300-(history.length-j-1)*10)+','+(70-66*pair[i]/hi)).join(' ');
    const [download,upload]=history[history.length-1]||[];
    return '<div class="nt-chart"><div class="nt-split"><b>↓ '+(download==null?'—':bytes(download)+'/s')+'</b><b>↑ '+(upload==null?'—':bytes(upload)+'/s')+'</b></div>'+
      '<svg viewBox="0 0 300 73" preserveAspectRatio="none" aria-hidden="true"><path d="M0 5H300M0 38H300M0 70H300" stroke="var(--border-hi)"/>'+
      [0,1].map(i=>'<polyline points="'+series(i)+'" fill="none" stroke="'+(i?'var(--sky)':'var(--accent)')+'" stroke-width="2.5" stroke-linejoin="round"/>').join('')+'</svg></div>';
  }
  function periodNav(){
    return '<div class="nt-split nt-period">'+button('period',t('Daily'),'day',period==='day')+button('period',t('Monthly'),'month',period==='month')+'</div>';
  }
  function ratio(current,limit){
    const percent=Math.max(0,Math.min(100,Math.floor(current*100/limit)));
    return '<progress value="'+percent+'" max="100" aria-label="'+percent+'%"></progress>';
  }
  function clients(){
    const devices=sample.clients||{};
    const seen=new Set(arr('devices').map(p=>p.mac));
    const list=Object.values(devices).map(c=>row(c.mac,(seen.has(c.mac)?'':'● ')+c.device+' · '+(c.ips||[]).join(' · '),button('peer',t('Details'),c.mac))).join('');
    return hint(t('Hotspot limits depend on kernel support and may be bypassed by hardware offload.'))+
      (list||(sample.tether?empty():hint(t('Unknown'))))+
      arr('devices').map(p=>row(p.mac,[p.until>Date.now()/1000?t('Paused')+' · '+new Date(p.until*1000).toLocaleTimeString():'',p.start!==p.end?clock(p.start)+'–'+clock(p.end):'',p.kbps?'↑ '+p.kbps+' KiB/s':''].filter(Boolean).join(' · '),button('removePeer',t('Remove'),p.mac))).join('');
  }
  function panel(){
    const slot=get('main');
    if(!slot) return;
    if (!sample.enabled){ slot.innerHTML=hint(t('Checking…')); return; }
    const usage=sample.usage||{};
    const apps=Object.keys(usage).filter(k=>/^\d+$/.test(k)).sort((a,b)=>sum(usage[b][period])-sum(usage[a][period]));
    const lines=limit=>apps.slice(0,limit).map(id=>{
      const p=usage[id][period];
      return row(name(id),'↓ '+bytes(p.rx)+' · ↑ '+bytes(p.tx),button('app',bytes(sum(p)),id));
    }).join('')||empty();
    const warnings=arr('limits').map(l=>{
      const now=sum(usage[l.uid]?.[l.monthly?'month':'day']);
      if(tab==='live' && now<l.mb*1048576*0.8)return '';
      return '<div class="nt-cap">'+row(name(l.uid),(l.monthly?t('Monthly'):t('Daily'))+' · '+(l.mobile?t('Mobile data'):t('All'))+' · '+bytes(now)+' / '+l.mb+' MiB',button('removeLimit',t('Remove'),l.uid))+ratio(now,l.mb*1048576)+'</div>';
    }).join('');
    const shows=sample.counters?'':hint(t('No per-app activity recorded yet.'));
    if(tab==='live'){
      const total=usage.all?.[period], mobile=usage.mobile?.[period];
      slot.innerHTML=chart()+periodNav()+row(t('All'),'↓ '+bytes(total?.rx)+' · ↑ '+bytes(total?.tx),'<b>'+bytes(sum(total))+'</b>')+
        row(t('Mobile data'),'↓ '+bytes(mobile?.rx)+' · ↑ '+bytes(mobile?.tx),'<b>'+bytes(sum(mobile))+'</b>')+warnings+
        row(t('Top Apps'),t('Data usage'),button('tab',t('All'),'apps'))+shows+lines(5);
    }
    if(tab==='apps'){
      slot.innerHTML=periodNav()+row(t('Limits'),t('Per-App Firewall'),button('addLimit',t('Add')))+warnings+shows+lines(500);
    }
    if(tab==='list'){
      const data=(sample.connections||[]).map(r=>row(name(r.uid),r.ip+' · '+r.port+(r.country?' · '+r.country:''),'<b>'+text(String(r.protocol).toUpperCase())+'</b>')).join('');
      slot.innerHTML=(data||empty());
    }
    if(tab==='peers')slot.innerHTML=clients();
    if(tab==='geo')slot.innerHTML=hint(t('Use your own country ranges. Blocking applies to direct app traffic only.'))+
      button('addGeo',t('Add'))+arr('regions').map(r=>row(r.code,r.cidr+' · '+(r.block?t('Block'):t('Details')),button('removeGeo',t('Remove'),r.cidr))).join('');
  }

  async function refresh(){
    if(!active||!cfg.enabled||pending||writing||document.hidden) return;
    clearTimeout(timer);
    pending=true;
    const token=revision;
    try{
      const data=await api('/api/network/activity',{timeout:12500});
      if(!active||token!==revision||data.refresh)return;
      if(!data.enabled){ get('status').innerHTML=hint(t('Off')); return; }
      if(prev && data.at>prev.at){
        const dt=data.at-prev.at;
        if(dt<20)history.push(['rx','tx'].map(k=>Math.max(0,(data.bytes[k]-prev.bytes[k])/dt)));else history=[];
        history=history.slice(-31);
      }
      prev={at:data.at,bytes:data.bytes};
      sample=data;
      get('status').innerHTML=data.rules_saved===false?hint(t('Save Failed')):!data.protection?hint(t('Protection paused')):'';
      if(!get('edit').children.length&&!get('main').contains(document.activeElement)) panel();
    }catch(err){
      if(active&&token===revision)get('status').innerHTML=hint(err.message)+button('retry',t('Retry'));
    }finally{
      pending=false;
      if(active&&cfg.enabled&&!document.hidden)timer=setTimeout(refresh,token===revision?3500:50);
    }
  }
  async function save(patch){
    if(writing)return;
    const next={...cfg,...patch};
    writing=true; revision++;
    try{
      await savePartialConfig({network_tools:next},t('Saved'));
      if(!active)return;
      cfg=state.config?.network_tools||next;
      if(!cfg.enabled){ sample={}; history=[]; prev=null; tab='live'; await api('/api/network/activity',{timeout:12500}); }
      if(!active)return;
      header();
    }finally{writing=false;}
    refresh();
  }
  function editor(html){
    const edit=get('edit');
    get('main').hidden=true;
    edit.innerHTML='<div class="nt-editor">'+html+'<div class="nt-split">'+button('cancel',t('Cancel'))+button('save',t('Save'),'',true)+'</div></div>';
    edit.querySelector('input,select')?.focus();
  }
  function limitEditor(uid){
    const l=arr('limits').find(v=>v.uid===+uid);
    const options=(state.apps||[]).filter(a=>a.uid>=10000&&a.uid<20000&&a.package).map(a=>'<option value="'+Number(a.uid)+'"'+(a.uid===+uid?' selected':'')+'>'+text(a.label||a.package)+' · '+text(a.package)+'</option>').join('');
    if(!options){toast(t('Failed to load installed apps.')); return;}
    editor('<label>'+text(t('Apps'))+'<select data-net="app">'+options+'</select></label>'+
      hint(t('All traffic counts. Choose which network to pause at the limit.'))+
      '<label>MiB<input data-net="mb" type="number" inputmode="numeric" min="1" max="1048576" required value="'+Number(l?.mb||500)+'"></label>'+
      '<select aria-label="'+text(t('Schedule'))+'" data-net="period"><option value="day">'+text(t('Daily'))+'</option><option value="month"'+(l?.monthly?' selected':'')+'>'+text(t('Monthly'))+'</option></select>'+
      '<select aria-label="'+text(t('Block'))+'" data-net="scope"><option value="all">'+text(t('Wi-Fi'))+' + '+text(t('Mobile data'))+'</option><option value="mobile"'+(l?.mobile?' selected':'')+'>'+text(t('Mobile data'))+'</option></select>');
  }
  function peerEditor(mac){
    const p=arr('devices').find(d=>d.mac===mac);
    editor('<strong data-net="mac">'+text(mac)+'</strong><label>'+text(t('Paused'))+
      '<select data-net="until"><option value="0">'+text(t('Off'))+'</option><option value="30">'+text(t('30 minutes'))+'</option><option value="60">'+text(t('1 hour'))+'</option><option value="120">'+text(t('2 hours'))+'</option></select></label>'+
      '<div>'+text(t('Schedule'))+'</div><div class="nt-split"><label>'+text(t('From'))+'<input data-net="start" type="time" required value="'+clock(p?.start||0)+'"></label>'+
      '<label>'+text(t('To'))+'<input data-net="end" type="time" required value="'+clock(p?.end||0)+'"></label></div>'+
      '<label>↑ KiB/s · 0 = '+text(t('Off'))+'<input type="number" data-net="rate" min="0" max="100000" required value="'+Number(p?.kbps||0)+'"></label>');
  }
  async function submit(){
    for(const input of get('edit').querySelectorAll('input')){if(!input.reportValidity())return;}
    if(get('app')){
      const uid=+val('app');
      const list=arr('limits').filter(l=>l.uid!==uid);
      const a=app(uid);
      if(!a||list.length>=24){toast(t('Limits')+' · 24');return;}
      if(!await askSheet({title:name(uid),sub:val('mb')+' MiB · '+get('scope').selectedOptions[0].textContent,label:t('Save')}))return;
      await save({limits:[...list,{uid,package:a.package,mb:+val('mb'),monthly:val('period')==='month',mobile:val('scope')==='mobile'}]});
    }else if(get('mac')){
      const mac=get('mac').textContent;
      const list=arr('devices').filter(d=>d.mac!==mac);
      if(list.length>=32){toast(t('Limits')+' · 32');return;}
      const start=mi(val('start')),end=mi(val('end')),kbps=+val('rate');
      if(kbps>0&&kbps<16){toast('16–100000 KiB/s');return;}
      const until=+val('until')?Math.floor(Date.now()/1000)+60*Number(val('until')):0;
      if(until||kbps||start!==end)list.push({mac,start,end,kbps,until});
      await save({devices:list});
    }else if(get('cidr')){
      const cidr=val('cidr').trim().toLowerCase(),code=val('country').toUpperCase();
      const list=arr('regions').filter(r=>r.cidr!==cidr);
      if(list.length>=64){toast(t('Limits')+' · 64');return;}
      if(!validCidr(cidr)){toast('CIDR · 203.0.113.0/24');return;}
      const block=val('regionRule')==='1';
      if(block&&!await askSheet({title:t('Block'),sub:code+' · '+cidr,label:t('Block'),danger:true}))return;
      await save({regions:[...list,{code,cidr,block}]});
    }
  }
  function validCidr(s){
    const [ip,bits]=s.split('/');
    const n=Number(bits);
    if(!/^[a-f0-9:.]+\/\d+$/.test(s))return false;
    if(ip.includes(':')){
      if(n<16||n>128||!/^[23][a-f0-9]{3}:/.test(ip))return false;
      try{new URL('http://['+ip+']/');}catch{return false;}
      const [a,b]=ip.split('::').map(part=>part?part.split(':'):[]);
      const parts=b?[...a,...Array(8-a.length-b.length).fill('0'),...b]:a;
      const v=parts.map(p=>parseInt(p,16).toString(2).padStart(16,'0')).join('');
      return !v.slice(n).includes('1');
    }
    const oct=ip.split('.').map(Number);
    if(n<8||n>32||oct.length!==4||oct.join('.')!==ip||oct.some(x=>x>255))return false;
    const [a,b]=oct;
    if([0,10,127].includes(a)||a>=224||(a===172&&b>=16&&b<=31)||(a===192&&b===168)||(a===169&&b===254))return false;
    return !oct.map(v=>v.toString(2).padStart(8,'0')).join('').slice(n).includes('1');
  }
  async function click(e){
    const el=e.target.closest('button[data-ncmd]');
    if(!el||writing||!active)return;
    const cmd=el.dataset.ncmd, arg=el.dataset.arg;
    try{
      if(cmd==='toggle'){
        if(cfg.enabled&&!await askSheet({title:t('Stop'),sub:t('Track byte totals locally. Turning this off clears them and stops limits.'),label:t('Stop'),danger:true}))return;
        if(!cfg.enabled&&!state.apps)loadApps().catch(()=>{});
        await save({enabled:!cfg.enabled});
      }else if(cmd==='tab'){tab=arg;header();refresh();}
      else if(cmd==='period'){period=arg;panel();}
      else if(cmd==='retry')refresh();
      else if(cmd==='cancel')header();
      else if(cmd==='save')await submit();
      else if(cmd==='app'||cmd==='addLimit'){
        if(!state.apps)await loadApps();
        if(active)limitEditor(arg);
      }else if(cmd==='peer')peerEditor(arg);
      else if(cmd==='removeLimit')await save({limits:arr('limits').filter(v=>v.uid!==+arg)});
      else if(cmd==='removePeer')await save({devices:arr('devices').filter(v=>v.mac!==arg)});
      else if(cmd==='removeGeo')await save({regions:arr('regions').filter(v=>v.cidr!==arg)});
      else if(cmd==='addGeo')editor('<label>'+text(t('Country'))+'<input type="text" data-net="country" maxlength="2" required pattern="[A-Za-z]{2}" placeholder="SE"></label>'+
        '<label>CIDR<input type="text" data-net="cidr" required maxlength="48" placeholder="203.0.113.0/24"></label>'+
        '<select data-net="regionRule" aria-label="'+text(t('Country'))+'"><option value="0">'+text(t('Details'))+'</option><option value="1">'+text(t('Block'))+'</option></select>');
    }catch(error){if(active)toast(t('Save failed: {msg}',{msg:error.message}));}
  }
  header();
  if(cfg.enabled){ if(!state.apps)loadApps().catch(()=>{}); refresh(); }
};
