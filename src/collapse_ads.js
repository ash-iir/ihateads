/* IHateAds: collapse the empty boxes that blocked ads leave behind.
   Injected by src/https.rs (Settings > Browser Shields > Collapse Empty Ad Space).
   Conservative by design: an element is collapsed only when it is ad-labelled (or wraps one)
   AND has no visible content left. Writes are batched after reads; work is time-budgeted. */
(function(){'use strict';try{
var W=window,D=document;
if(W.__ihaCollapse||!D||!D.documentElement)return;W.__ihaCollapse=1;
try{var lh=String(location.hostname||'').toLowerCase(),lp=String(location.pathname||'');if(/(^|\.)google\.[a-z.]+$/.test(lh)&&(lp==='/'||lp.indexOf('/search')===0))return;if(/(^|\.)(youtube|youtube-nocookie|youtubekids)\.com$/.test(lh))return;}catch(e){}
var MARK='data-iha-collapsed',MSG='__ihateads_blocked_frame__';
var BUDGET=6,DELAY=800,MAX_HIDE=400,MAX_DESC=150,UP=3;
var AD_HOST=/(?:^|[\/.])(?:doubleclick\.net|googlesyndication\.com|googleadservices\.com|adservice\.google\.[a-z.]+|pagead2\.|amazon-adsystem\.com|adnxs\.com|taboola\.com|outbrain\.com|criteo\.(?:com|net)|pubmatic\.com|rubiconproject\.com|openx\.net|casalemedia\.com|smartadserver\.com|adform\.net|yieldmo\.com|teads\.tv|sharethrough\.com|33across\.com|media\.net|moatads\.com|3lift\.com|indexww\.com|adsrvr\.org|revcontent\.com|mgid\.com|zergnet\.com|propellerads\.com|adsterra\.com|exoclick\.com|popads\.net|monetag\.com|hilltopads\.net|adskeeper\.(?:com|co\.uk)|connatix\.com|primis\.tech|adngin\.com|yieldlove\.com|seedtag\.com|ezoic\.net|adthrive\.com|mediavine\.com)(?:[\/:?#]|$)/i;
var SAFE_FRAME=/(?:youtube(?:-nocookie)?\.com\/embed|player\.vimeo\.com|dailymotion\.com\/embed|player\.twitch\.tv|open\.spotify\.com\/embed|w\.soundcloud\.com|platform\.twitter\.com|instagram\.com\/|facebook\.com\/plugins\/|google\.com\/maps|maps\.google\.|recaptcha|hcaptcha|challenges\.cloudflare\.com|disqus\.com|accounts\.google\.com|paypal\.com|stripe\.com|checkout)/i;
var SEG=/^(?:ads?|advert(?:s|isement|isements|ising|orial)?|adslots?|adunits?|adbox(?:es)?|adbanners?|adcontainers?|adwrappers?|adholders?|adplaceholders?|adspaces?|adzones?|adsense|adsbygoogle|dfp|taboola|outbrain|sponsored)\d*(?:x\d+)?$/;
var PROT_SEG=/^(?:comments?|disqus|player|captcha|recaptcha|hcaptcha|turnstile|consent|login|signin|checkout|cart|search)$/;
var BAIT=/(?:^|[\s])(?:adsbox|pub_300x250m?|pub_728x90|textads?|text-ads?|text_ads?|text-ad-links|afs_ads|ad-text)(?:$|[\s])/i;
var LABEL=/^(?:advertisements?|advertising|advertorial|ads?|ad choices|adchoices|sponsored(?: (?:content|ads?|links?|stories|posts?))?|promoted|paid (?:content|post|partner)|anzeige|werbung|publicit[ée]|publicidad|pubblicit[àa]|reklam|reklama|annonse|annons|mainos|advertentie|реклама|إعلان|اشتہار|اشتهار|広告|광고|广告|廣告|(?:advertisement\s*[-:|]?\s*)?scroll (?:down )?to continue(?: with content| reading)?|continue reading below|(?:story|article|content) continues below(?: this)?(?: ad| advertisement)?|close(?: ad)?|[x×✕✖]|report (?:this )?ad|why this ad\??|remove ads|hide ad|skip ad)$/i;
var STRUCT={HTML:1,BODY:1,HEAD:1,MAIN:1,ARTICLE:1,NAV:1,HEADER:1,FOOTER:1,FORM:1,DIALOG:1};
var STRUCT_ROLE={main:1,navigation:1,banner:1,contentinfo:1,search:1,dialog:1,alertdialog:1,form:1,feed:1,article:1,complementary:0};
var MEANING={VIDEO:1,AUDIO:1,CANVAS:1,INPUT:1,TEXTAREA:1,SELECT:1,FORM:1,MATH:1};
var SKIP={SCRIPT:1,STYLE:1,NOSCRIPT:1,TEMPLATE:1,LINK:1,META:1,BR:1,WBR:1,HR:1};
var IAB=['300x250','728x90','320x50','320x100','160x600','300x600','970x90','970x250','468x60','336x280','250x250','200x200','120x600','300x50','300x100','320x480','300x1050','180x150','234x60','88x31','120x240','125x125','240x400','250x360','580x400','750x100','750x200','750x300','980x120','980x90','930x180','300x75'];
var now=(W.performance&&performance.now)?function(){return performance.now();}:function(){return Date.now();};
var CAND='[class*="ad" i],[id*="ad" i],[class*="sponsor" i],[class*="taboola" i],[id*="taboola" i],[class*="outbrain" i],[id*="outbrain" i],[class*="dfp" i],[id*="dfp" i],[data-ad],[data-ad-slot],[data-ad-unit],[data-adunit],[data-adslot],[data-ad-client],[data-ad-placement],[data-ad-format],[data-ad-type],[data-ad-name],[data-google-query-id],[data-dfp],[aria-label*="advert" i],[aria-label*="sponsor" i],[aria-label="ad" i],[aria-label="ads" i],amp-ad,amp-embed,amp-sticky-ad';
try{D.querySelector(CAND);}catch(e){CAND=CAND.replace(/ i\]/g,']');}
var hidden=0,cos=null,cosRead=false,Q=[],tm=0,firstSeen=typeof WeakMap==='function'?new WeakMap():null;
var vh=function(){return W.innerHeight||D.documentElement.clientHeight||800;};
function cls(el){var c=el.getAttribute&&el.getAttribute('class');return c?String(c):'';}
function segs(s){return String(s||'').replace(/([a-z0-9])([A-Z])/g,'$1-$2').toLowerCase().split(/[^a-z0-9]+/);}
function anySeg(s,re){if(!s)return false;var a=segs(s);for(var i=0;i<a.length;i++){if(a[i]&&re.test(a[i]))return true;}return false;}
function adish(el){
 if(!el||el.nodeType!==1)return false;
 var tn=el.tagName||'';if(tn.indexOf('-')>0&&anySeg(tn,SEG))return true;
 if(anySeg(el.id,SEG)||anySeg(cls(el),SEG))return true;
 var at=el.attributes;if(at){for(var i=0;i<at.length&&i<40;i++){var n=at[i].name;if(n==='data-ad'||n==='data-google-query-id'||n==='data-dfp'||/^data-(?:ad[-_]|adslot|adunit)/.test(n))return true;}}
 var al=el.getAttribute('aria-label');if(al&&/^(?:advertisements?|ads?|sponsored(?: (?:content|ads?))?)$/i.test(al.trim()))return true;
 return false;
}
function protectedEl(el){
 if(!el||el.nodeType!==1)return true;
 if(STRUCT[el.tagName])return true;
 var r=el.getAttribute('role');if(r&&STRUCT_ROLE[r.toLowerCase()])return true;
 if(el.getAttribute('data-ihateads'))return true;
 if(el.isContentEditable)return true;
 var ae=D.activeElement;if(ae&&ae!==D.body&&el.contains(ae))return true;
 if(anySeg(el.id,PROT_SEG)||anySeg(cls(el),PROT_SEG))return true;
 return false;
}
function isHid(el,pend){
 if(el.hasAttribute(MARK)||(pend&&pend.has(el))||el.hidden)return true;
 var cs=W.getComputedStyle?getComputedStyle(el):null;
 return!!cs&&(cs.display==='none'||cs.visibility==='hidden'||cs.visibility==='collapse');
}
function srcOf(el){return String(el.getAttribute('src')||el.getAttribute('data')||el.src||'');}
function deadImg(img,ctxAd){
 var s=srcOf(img);
 if(img.hasAttribute('data-src')||img.hasAttribute('data-lazy-src')||img.hasAttribute('data-srcset')||img.getAttribute('loading')==='lazy'||/lazy/i.test(cls(img)))return AD_HOST.test(s);
 if(AD_HOST.test(s))return true;
 if(img.complete&&/^https?:/i.test(s)){var w=img.naturalWidth,h=img.naturalHeight;if(w===0&&h===0)return ctxAd;if(w<=2&&h<=2)return true;}
 var aw=img.getAttribute('width'),ah=img.getAttribute('height');if((aw==='1'||aw==='0')&&(ah==='1'||ah==='0'))return true;
 return false;
}
function adFrame(f){
 if(f.hasAttribute('data-iha-dead'))return true;
 var s=srcOf(f);if(SAFE_FRAME.test(s))return false;
 if(AD_HOST.test(s))return true;
 var id=String(f.id||''),nm=String(f.getAttribute('name')||''),ti=String(f.getAttribute('title')||'');
 if(/^(?:google_ads_iframe|aswift_|ad_iframe|adframe)/i.test(id)||/^(?:google_ads_iframe|aswift_)/i.test(nm)||anySeg(id,SEG)||anySeg(nm,SEG))return true;
 if(/^(?:advertisement|3rd party ad content|ad content|ads?|sponsored)$/i.test(ti.trim()))return true;
 var aw=f.getAttribute('width'),ah=f.getAttribute('height');if((aw==='0'||aw==='1')&&(ah==='0'||ah==='1'))return true;
 return false;
}
/* Returns 0 = has visible content, 1 = empty, 2 = empty except an ad label ("Advertisement"). */
function emptiness(root,pend){
 var ctxAd=adish(root),lbl=false,n=0,stack=[root],first=true;
 while(stack.length){
  var el=stack.pop();
  if(!first){
   if(++n>MAX_DESC)return 0;
   var tn=el.tagName;
   if(SKIP[tn])continue;
   if(isHid(el,pend))continue;
   if(MEANING[tn]||el.isContentEditable)return 0;
   if(tn==='IMG'){if(deadImg(el,ctxAd))continue;return 0;}
   if(tn==='IFRAME'||tn==='FRAME'||tn==='EMBED'||tn==='OBJECT'){if(adFrame(el))continue;return 0;}
   if(tn==='svg'||tn==='SVG'){if(ctxAd||(el.parentElement&&/^(?:BUTTON|A)$/.test(el.parentElement.tagName)))continue;return 0;}
   if(tn.indexOf('-')>0&&!anySeg(tn,SEG)&&!el.firstElementChild&&!(el.textContent||'').trim())return 0;
   if(el.shadowRoot&&el.shadowRoot.childNodes.length&&!adish(el))return 0;
  }
  if(W.getComputedStyle){var bg=getComputedStyle(el).backgroundImage;if(bg&&bg!=='none'&&!AD_HOST.test(bg)&&!(first&&ctxAd))return 0;}
  first=false;
  var ch=el.childNodes;
  for(var i=ch.length-1;i>=0;i--){
   var c=ch[i];
   if(c.nodeType===3){var t=String(c.nodeValue||'').replace(/[\s\u00a0\u200b-\u200d\ufeff]+/g,' ').trim();if(!t)continue;if(t.length<=60&&LABEL.test(t)){lbl=true;continue;}return 0;}
   if(c.nodeType===1)stack.push(c);
  }
 }
 return lbl?2:1;
}
function gridItem(el){var p=el.parentElement;if(!p||!W.getComputedStyle)return false;var d=getComputedStyle(p).display;return d==='grid'||d==='inline-grid';}
function baitLike(el){
 if(BAIT.test(' '+cls(el)+' ')||BAIT.test(' '+(el.id||'')+' '))return true;
 if(!W.getComputedStyle)return false;
 var cs=getComputedStyle(el);
 if(cs.position==='absolute'||cs.position==='fixed'){var l=parseFloat(cs.left),t=parseFloat(cs.top);if(l<-500||t<-500)return true;}
 return false;
}
function tooBig(el){var h=el.offsetHeight||0;return h>vh()*1.5;}
function hideLabels(el,pend,out){
 var sibs=[el.previousElementSibling,el.nextElementSibling];
 for(var i=0;i<2;i++){var s=sibs[i];if(!s||pend.has(s)||s.hasAttribute(MARK)||protectedEl(s)||s.children.length>3)continue;if(emptiness(s,pend)===2&&(s.offsetHeight||0)<80){pend.add(s);out.push(s);}}
}
function walkUp(el,pend,out){
 var p=el.parentElement;
 for(var d=0;d<UP&&p;d++){
  if(pend.has(p)||p.hasAttribute(MARK)){p=p.parentElement;continue;}
  if(protectedEl(p))break;
  var ad=adish(p);
  if(!ad&&(gridItem(p)||tooBig(p)))break;
  if(emptiness(p,pend)===0)break;
  pend.add(p);out.push(p);el=p;p=p.parentElement;
 }
 hideLabels(el,pend,out);
}
function consider(el,kind,pend,out){
 if(!el||el.nodeType!==1||!el.isConnected||el.hasAttribute(MARK)||pend.has(el))return;
 if(kind===2){walkUp(el,pend,out);return;}
 if(protectedEl(el))return;
 if(kind===3){pend.add(el);out.push(el);walkUp(el,pend,out);return;}
 if(!adish(el)||baitLike(el))return;
 if(isHid(el,pend)){walkUp(el,pend,out);return;}
 if(emptiness(el,pend)===0)return;
 pend.add(el);out.push(el);walkUp(el,pend,out);
}
function apply(out){
 for(var i=0;i<out.length&&hidden<MAX_HIDE;i++){var el=out[i];try{el.setAttribute(MARK,'');el.style.setProperty('display','none','important');hidden++;}catch(e){}}
}
function restore(el){try{el.removeAttribute(MARK);el.style.removeProperty('display');hidden=Math.max(0,hidden-1);}catch(e){}}
function getCos(){
 if(cosRead)return cos;cosRead=true;
 try{var out=[],ss=D.querySelectorAll('style[data-ihateads="1"]');for(var i=0;i<ss.length;i++){var sh=ss[i].sheet,rs=sh&&sh.cssRules;if(!rs)continue;for(var j=0;j<rs.length;j++){var r=rs[j];if(r.selectorText&&r.style&&r.style.getPropertyValue('display')==='none')out.push(r.selectorText);}}
  if(out.length){cos=out.join(',');D.querySelector(cos);}}catch(e){cos=null;}
 return cos;
}
function push(el,kind,ready){Q.push([el,kind,ready||0]);}
function collect(root,ready){
 if(!root||root.nodeType!==1)return;
 if(root.getAttribute&&root.getAttribute('data-ihateads'))return;
 var tn=root.tagName,i,l;
 try{
  if(tn==='IFRAME'){checkFrame(root,ready);return;}
  if(tn==='IMG'){if(AD_HOST.test(srcOf(root)))push(root,3,ready);return;}
  if(root.matches&&root.matches(CAND))push(root,1,ready);
  l=root.querySelectorAll(CAND);for(i=0;i<l.length&&i<400;i++)push(l[i],1,ready);
  l=root.getElementsByTagName('iframe');for(i=0;i<l.length&&i<100;i++)checkFrame(l[i],ready);
  l=root.getElementsByTagName('img');for(i=0;i<l.length&&i<300;i++){var im=l[i];if(AD_HOST.test(srcOf(im))||(im.complete&&im.naturalWidth===0&&/^https?:/i.test(srcOf(im))&&im.closest&&im.closest(CAND)))push(im,3,ready);}
  var c=getCos();if(c){if(root.matches(c))push(root,2,ready);l=root.querySelectorAll(c);for(i=0;i<l.length&&i<300;i++)push(l[i],2,ready);}
 }catch(e){}
}
function iab(f){var w=f.getAttribute('width')||'',h=f.getAttribute('height')||'';if(!w||!h){w=String(f.offsetWidth||'');h=String(f.offsetHeight||'');}return IAB.indexOf(w+'x'+h)!==-1;}
function blankBlocked(f){
 var s=srcOf(f);if(!/^https?:/i.test(s)||SAFE_FRAME.test(s))return false;
 try{var t=firstSeen&&firstSeen.get(f);if(!t){if(firstSeen)firstSeen.set(f,now());return false;}if(now()-t<4000)return false;
  var w=f.contentWindow;if(!w)return false;var href=String(w.location.href);var b=w.document&&w.document.body;
  if(href==='about:blank'&&(!b||!b.firstChild)){var p=f.parentElement,ctx=adish(f);for(var d=0;d<3&&p&&!ctx;d++){ctx=adish(p);p=p.parentElement;}return ctx||iab(f);}
 }catch(e){}
 return false;
}
function checkFrame(f,ready){if(adFrame(f)||blankBlocked(f))push(f,3,ready);}
function flush(){
 tm=0;var t0=now(),pend=typeof Set==='function'?new Set():null,out=[],later=[];
 if(!pend)return;
 while(Q.length){
  if(now()-t0>BUDGET)break;
  var it=Q.shift();
  if(it[2]&&it[2]>now()){later.push(it);continue;}
  try{consider(it[0],it[1],pend,out);}catch(e){}
 }
 apply(out);
 for(var i=0;i<later.length;i++)Q.push(later[i]);
 if(Q.length)sched(later.length===Q.length?DELAY:40);
}
var due=0;function sched(ms){ms=ms||0;var at=now()+ms;if(tm){if(at>=due)return;clearTimeout(tm);}due=at;tm=setTimeout(flush,ms);}
function scan(){collect(D.body||D.documentElement,0);sched(0);}
var added=[],mt=0,overflow=false;
function onMut(recs){
 for(var i=0;i<recs.length;i++){var a=recs[i].addedNodes;for(var j=0;j<a.length;j++){var n=a[j];if(n.nodeType!==1)continue;if(added.length<300)added.push(n);else overflow=true;}}
 if(!mt&&(added.length||overflow))mt=setTimeout(drain,120);
}
function drain(){
 mt=0;var t0=now(),ready=now()+DELAY,list=added;added=[];
 if(overflow){overflow=false;collect(D.body||D.documentElement,ready);}
 else{for(var i=0;i<list.length;i++){var n=list[i];if(!n.isConnected)continue;
  var col=n.closest&&n.closest('['+MARK+']');
  if(col&&emptiness(col,null)===0){restore(col);continue;}
  collect(n,ready);if(now()-t0>BUDGET*2){for(var k=i+1;k<list.length;k++)added.push(list[k]);mt=setTimeout(drain,60);break;}}}
 sched(DELAY);
}
W.addEventListener('message',function(e){
 try{if(e.data!==MSG)return;var w=e.source,hops=0;if(!w)return;
  while(w.parent&&w.parent!==W&&hops<4){var par=w.parent;try{void par.document.body;}catch(x){return;}w=par;hops++;}
  if(w.parent!==W)return;
  var fr=D.getElementsByTagName('iframe');
  for(var i=0;i<fr.length&&i<300;i++){if(fr[i].contentWindow===w){if(hops===0||adFrame(fr[i])||adish(fr[i].parentElement)){fr[i].setAttribute('data-iha-dead','');push(fr[i],3,0);sched(0);}break;}}
 }catch(x){}
},false);
D.addEventListener('error',function(e){
 var t=e.target;if(!t||t.tagName!=='IMG')return;
 var s=srcOf(t);if(AD_HOST.test(s)||(t.closest&&t.closest(CAND))){push(t,3,0);sched(60);}
},true);
D.addEventListener('load',function(e){
 var t=e.target;if(!t||t.tagName!=='IMG')return;
 if(AD_HOST.test(srcOf(t))&&t.naturalWidth<=2&&t.naturalHeight<=2){push(t,3,0);sched(60);}
},true);
function start(){
 scan();
 try{new MutationObserver(onMut).observe(D.documentElement,{childList:true,subtree:true});}catch(e){}
}
if(D.readyState==='loading')D.addEventListener('DOMContentLoaded',start,{once:true});else start();
W.addEventListener('load',function(){scan();setTimeout(scan,4500);setTimeout(scan,9000);},{once:true});
W.__ihaCollapseCount=function(){return hidden;};
}catch(e){}})();
