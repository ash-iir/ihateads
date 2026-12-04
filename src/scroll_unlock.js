/* IHateAds: scroll unlock.
   Cookie/consent and paywall popups (Didomi, Piano, OneTrust, Sourcepoint, ...) lock page scrolling with
   `overflow:hidden` / `position:fixed` on <html>/<body>. When our filters hide the popup, the lock stays and
   the page is stuck. This re-enables scrolling ONLY when the page is locked, has content to scroll, and no
   visible full-screen overlay is open (a real menu/modal the user opened keeps its lock). Injected by
   src/https.rs together with the cosmetic CSS / anti-adblock scriptlet. */
(function(){'use strict';try{
var W=window,D=document;
if(W.__ihaScroll||!D||!D.documentElement||W!==W.top)return;W.__ihaScroll=1;
try{if(/(^|\.)(youtube|youtube-nocookie|youtubekids)\.com$/i.test(String(location.hostname||'')))return;}catch(e){}
var MARK='data-iha-unlocked',tm=0,unlocked=false,savedTop=0,checks=0;
function cs(el){try{return getComputedStyle(el);}catch(e){return null;}}
function lockedBy(el){var s=el&&cs(el);if(!s)return false;var o=s.overflowY||s.overflow;return o==='hidden'||o==='clip';}
function bodyFixed(){var b=D.body,s=b&&cs(b);return!!s&&s.position==='fixed';}
function contentTall(){var de=D.documentElement,b=D.body,vh=W.innerHeight||de.clientHeight||0;if(!vh)return false;
 var h=Math.max(de.scrollHeight||0,b?b.scrollHeight||0:0);
 if(b){for(var i=0;i<b.children.length&&i<50;i++){var c=b.children[i];var r=c.getBoundingClientRect&&c.getBoundingClientRect();if(r&&r.height>h)h=r.height;}}
 return h>vh*1.25;}
function ours(el){return el&&el.getAttribute&&el.getAttribute('data-ihateads');}
function visibleOverlay(){
 var vw=W.innerWidth||0,vh=W.innerHeight||0;if(!vw||!vh||!D.elementsFromPoint)return false;
 var pts=[[0.5,0.5],[0.5,0.25],[0.5,0.75]];
 for(var p=0;p<pts.length;p++){var els=D.elementsFromPoint(vw*pts[p][0],vh*pts[p][1])||[];
  for(var i=0;i<els.length&&i<12;i++){var el=els[i];if(el===D.documentElement||el===D.body||ours(el))continue;
   var n=el,depth=0;
   while(n&&n!==D.body&&n!==D.documentElement&&depth<12){var s=cs(n);
    if(s&&(s.position==='fixed'||s.position==='sticky')){
     var r=n.getBoundingClientRect();
     if(r.width>=vw*0.6&&r.height>=vh*0.4&&s.visibility!=='hidden'&&parseFloat(s.opacity||'1')>0.05&&s.display!=='none'&&s.pointerEvents!=='none')return true;
     break;}
    n=n.parentElement;depth++;}
  }}
 var dl=D.querySelectorAll('dialog[open],[aria-modal="true"]');
 for(var k=0;k<dl.length&&k<20;k++){var d=dl[k];if(ours(d))continue;var ds=cs(d),dr=d.getBoundingClientRect();if(ds&&ds.display!=='none'&&ds.visibility!=='hidden'&&dr.width>40&&dr.height>40)return true;}
 return false;}
function setImp(el,k,v){try{el.style.setProperty(k,v,'important');}catch(e){}}
function unlock(){
 var de=D.documentElement,b=D.body;if(!b)return;
 if(bodyFixed()){var t=parseFloat(cs(b).top)||0;savedTop=t<0?-t:0;setImp(b,'position','static');setImp(b,'top','auto');}
 setImp(de,'overflow-y','auto');setImp(b,'overflow-y','visible');
 var tds=cs(de),tbs=cs(b);if(tds&&tds.touchAction==='none')setImp(de,'touch-action','auto');if(tbs&&tbs.touchAction==='none')setImp(b,'touch-action','auto');
 de.setAttribute(MARK,'');unlocked=true;
 if(savedTop){try{W.scrollTo(0,savedTop);}catch(e){}savedTop=0;}
}
function relock(){var de=D.documentElement,b=D.body;
 ['overflow-y','touch-action'].forEach(function(k){try{de.style.removeProperty(k);}catch(e){}});
 if(b)['overflow-y','position','top','touch-action'].forEach(function(k){try{b.style.removeProperty(k);}catch(e){}});
 de.removeAttribute(MARK);unlocked=false;}
function check(){tm=0;checks++;
 try{
  var b=D.body;if(!b)return;
  if(unlocked){if(visibleOverlay())relock();return;}
  if(!(lockedBy(D.documentElement)||lockedBy(b)||bodyFixed()))return;
  if(!contentTall()||visibleOverlay())return;
  unlock();
 }catch(e){}}
function sched(ms){if(!tm)tm=setTimeout(check,ms||250);}
function start(){
 check();
 try{var mo=new MutationObserver(function(){sched(250);});
  mo.observe(D.documentElement,{attributes:true,attributeFilter:['class','style']});
  if(D.body){mo.observe(D.body,{attributes:true,attributeFilter:['class','style'],childList:true});}}catch(e){}
 [800,2000,4000,8000].forEach(function(ms){setTimeout(check,ms);});
}
if(D.readyState==='loading')D.addEventListener('DOMContentLoaded',start,{once:true});else start();
W.addEventListener('load',function(){sched(300);},{once:true});
W.__ihaScrollState=function(){return{unlocked:unlocked,checks:checks};};
}catch(e){}})();
