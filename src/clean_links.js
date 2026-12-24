/* IHateAds: clean links.
   The URL Tracking Stripper already drops utm_*, fbclid, si, ... from page requests. This makes the
   links the user SEES and SHARES clean too: the address bar, links in the page (also for long-press
   "Copy link"), the site's own "Copy link" buttons (clipboard.writeText) and its Share button
   (navigator.share). Only the tracking parameters go; everything else in the link stays as it is.
   The list matches TRACKING_PARAMS in src/https.rs (checked by a Rust test).
   Injected by src/https.rs when the URL Tracking Stripper is on. */
(function(){'use strict';try{
var W=window,D=document;
if(W.__ihaClean||!D)return;W.__ihaClean=1;
var P=['utm_source','utm_medium','utm_campaign','utm_term','utm_content','utm_id','fbclid','gclid','dclid','gbraid','wbraid','msclkid','yclid','mc_cid','mc_eid','igshid','igsh','si','_hsenc','_hsmi','ref_src','ref_url','spm','ttclid','twclid','li_fat_id','mkt_tok','srsltid','gad_source'];
var SET={};for(var i=0;i<P.length;i++)SET[P[i]]=1;
var n=0;
function clean(u){if(typeof u!=='string'||u.length>8192)return u;var m=/^(https?:\/\/[^?#\s]*)\?([^#\s]*)(#\S*)?$/i.exec(u);if(!m)return u;
 var parts=m[2].split('&'),kept=[],ch=false;
 for(var k=0;k<parts.length;k++){var p=parts[k];if(!p)continue;var key=p.split('=')[0];var dk=key;try{dk=decodeURIComponent(key);}catch(e){}
  if(SET[dk.toLowerCase()]){ch=true;}else kept.push(p);}
 if(!ch)return u;n++;return m[1]+(kept.length?'?'+kept.join('&'):'')+(m[3]||'');}
function cleanText(t){if(typeof t!=='string')return t;var s=t.trim();return /^https?:\/\/\S+$/i.test(s)?t.replace(s,clean(s)):t;}
/* 1. Address bar (no reload, history entry replaced). */
try{var here=location.href,c=clean(here);if(c!==here&&W.history&&history.replaceState)history.replaceState(history.state,'',c);}catch(e){}
/* 2. Links in the page: cleaned just before they are used or long-pressed. */
function onLink(e){var a=e.target&&e.target.closest&&e.target.closest('a[href]');if(!a)return;var h=a.href;if(typeof h!=='string'||!/^https?:/i.test(h))return;var c=clean(h);if(c!==h){try{a.setAttribute('href',c);}catch(x){}}}
['click','auxclick','contextmenu','touchstart','dragstart'].forEach(function(t){try{D.addEventListener(t,onLink,{capture:true,passive:true});}catch(e){}});
/* 3. The site's "Copy link" and "Share" buttons. */
var nav=W.navigator;
try{var cb=nav&&nav.clipboard;if(cb&&typeof cb.writeText==='function'){var wt=cb.writeText;cb.writeText=function(t){return wt.call(this,cleanText(t));};}}catch(e){}
try{if(nav&&typeof nav.share==='function'){var sh=nav.share;nav.share=function(d){try{if(d&&typeof d==='object'){var o={};for(var k in d)o[k]=d[k];if(typeof o.url==='string')o.url=clean(o.url);if(typeof o.text==='string')o.text=cleanText(o.text);d=o;}}catch(e){}return sh.call(this,d);};}}catch(e){}
/* 4. Copying a selected link as text. */
try{D.addEventListener('copy',function(e){try{var s=W.getSelection&&String(W.getSelection()||'');if(!s||!e.clipboardData)return;var c=cleanText(s);if(c!==s){e.clipboardData.setData('text/plain',c);e.preventDefault();}}catch(x){}},true);}catch(e){}
W.__ihaCleanState=function(){return{cleaned:n};};
W.__ihaCleanUrl=clean;
}catch(e){}})();
