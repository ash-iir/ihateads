/* IHateAds: cookie banner auto-reject.
   Answers consent popups with "Reject all" (or "Only necessary") instead of just hiding them, so
   the site stores a "no" and stops asking. Known consent tools first (by their own ids/APIs), then
   a careful text match that only looks inside cookie/consent containers. It never clicks a button
   whose text also says accept/agree, never follows a link to another page, clicks each banner at
   most once and stops after 20 s. Injected by src/https.rs when "Auto-reject cookie banners" is on. */
(function(){'use strict';try{
var W=window,D=document;
if(W.__ihaCookie||!D||!D.documentElement)return;W.__ihaCookie=1;
var TOP=W===W.top,done={},clicks=[],hitEls=[],t0=Date.now(),LIMIT=20000,mo=null,tm=0;
var host=(location.hostname||'').toLowerCase();
/* In frames only consent hosts (Sourcepoint, Google consent, ...) are handled. */
if(!TOP&&!/consent|cmp|privacy-?mgmt|privacy-center|sourcepoint|cookie|gdpr/.test(host))return;
var KNOWN=[
 ['onetrust','#onetrust-reject-all-handler,.ot-pc-refuse-all-handler'],
 ['cookiebot','#CybotCookiebotDialogBodyButtonDecline,#CybotCookiebotDialogBodyLevelButtonLevelOptinDeclineAll'],
 ['didomi','#didomi-notice-disagree-button,.didomi-continue-without-agreeing'],
 ['usercentrics','[data-testid="uc-deny-all-button"]'],
 ['complianz','.cmplz-btn.cmplz-deny'],
 ['cookieyes','.cky-btn-reject'],
 ['iubenda','.iubenda-cs-reject-btn'],
 ['klaro','.cm-btn-decline,.cn-decline'],
 ['borlabs','._brlbs-refuse-btn,[data-cookie-refuse]'],
 ['cookielaw','.cc-deny,.cc-btn.cc-deny'],
 ['axeptio','#axeptio_btn_dismiss'],
 ['termly','[data-tid="banner-decline"]'],
 ['moove','.moove-gdpr-infobar-reject-btn'],
 ['sourcepoint','button.sp_choice_type_REJECT_ALL,button[title="Reject all"].message-button'],
 ['google','form[action*="consent."] input[name="set_eom"][value="true"]~button,form[action*="consent."] input[name="set_eom"][value="true"]~div button']
];
var NO=/^(reject|reject all|reject all cookies|decline|decline all|deny|deny all|refuse|refuse all|disagree|i disagree|do not accept|don't accept|only necessary|necessary only|only essential|essential only|use necessary cookies only|only required|continue without accepting|alle ablehnen|ablehnen|nur notwendige|nur essenzielle|nur erforderliche|tout refuser|refuser|refuser tout|continuer sans accepter|rechazar|rechazar todo|rechazar todas|rifiuta|rifiuta tutto|rifiuta tutti|continua senza accettare|weigeren|alles weigeren|alleen noodzakelijk|avvisa|avvisa alla|neka|neka alla|endast nödvändiga|afvis|afvis alle|kun nødvendige|avvis|avvis alle|hylkää|hylkää kaikki|odrzuć|odrzuć wszystkie|odmítnout|odmítnout vše|elutasítás|összes elutasítása|rejeitar|rejeitar tudo|recusar|recusar tudo|respinge|respinge tot|απόρριψη|απόρριψη όλων|reddet|tümünü reddet|отклонить|отклонить все|відхилити|відхилити все)$/;
var YES=/accept|agree|allow|akzept|zustimm|erlauben|accepter|aceptar|accett|acceptera|godkänn|tillåt|принять|kabul|zaakceptuj|přijmout/;
var CONTAINER=/cookie|consent|gdpr|cmp|privacy|cc-window|cc-banner|tracking-?notice/i;
function visible(el){try{if(!el||el.disabled)return false;var s=W.getComputedStyle(el);if(!s||s.visibility==='hidden')return false;
 for(var n=el,d=0;n&&n.nodeType===1&&d<30;n=n.parentElement,d++){var ns=n===el?s:W.getComputedStyle(n);if(!ns||ns.display==='none'||parseFloat(ns.opacity||'1')<0.05)return false;}
 var r=el.getBoundingClientRect&&el.getBoundingClientRect();return!r||(r.width>0&&r.height>0);}catch(e){return false;}}
function txt(el){return((el.innerText||el.textContent||el.value||el.getAttribute('aria-label')||'')+'').replace(/\s+/g,' ').trim().toLowerCase();}
function navLink(el){if(!el||el.tagName!=='A')return false;var h=(el.getAttribute('href')||'').trim();return!!h&&h!=='#'&&!/^javascript:/i.test(h)&&h.charAt(0)!=='#';}
function click(el,why){if(!el||done[why]||hitEls.indexOf(el)>=0)return false;if(navLink(el))return false;var t=txt(el);if(t&&YES.test(t)&&!NO.test(t))return false;
 done[why]=1;clicks.push(why);hitEls.push(el);try{el.click();}catch(e){}return true;}
function inContainer(el){var n=el,d=0;while(n&&n!==D.body&&d<12){var id=(n.id||'')+' '+(typeof n.className==='string'?n.className:'')+' '+((n.getAttribute&&n.getAttribute('aria-label'))||'');
  if(CONTAINER.test(id))return true;if(n.getAttribute&&n.getAttribute('role')==='dialog'&&/cookie|consent|privacy|datenschutz|confidentialit/i.test(txt(n).slice(0,600)))return true;n=n.parentElement;d++;}return false;}
function roots(){var out=[D],hosts=D.querySelectorAll('#usercentrics-root,#usercentrics-cmp-ui,[id*="consent" i],[id*="cookie" i]');
 for(var i=0;i<hosts.length&&i<10;i++){if(hosts[i].shadowRoot)out.push(hosts[i].shadowRoot);}return out;}
function known(){var hit=false,rs=roots();for(var k=0;k<KNOWN.length;k++){var name=KNOWN[k][0];if(done[name])continue;
  for(var r=0;r<rs.length;r++){var el=null;try{el=rs[r].querySelector(KNOWN[k][1]);}catch(e){}if(el&&visible(el)&&click(el,name)){hit=true;break;}}}
 if(!done.didomiapi&&W.Didomi&&typeof W.Didomi.setUserDisagreeToAll==='function'&&W.Didomi.notice&&W.Didomi.notice.isVisible&&W.Didomi.notice.isVisible()){done.didomiapi=1;clicks.push('didomiapi');try{W.Didomi.setUserDisagreeToAll();}catch(e){}hit=true;}
 return hit;}
function generic(){if(done.generic)return false;var rs=roots();for(var r=0;r<rs.length;r++){var bs=rs[r].querySelectorAll('button,[role="button"],a,input[type="button"],input[type="submit"]');
  for(var i=0;i<bs.length&&i<400;i++){var b=bs[i],t=txt(b);if(!t||t.length>48||!NO.test(t))continue;if(!visible(b)||!inContainer(b))continue;if(click(b,'generic'))return true;}}return false;}
function run(){if(Date.now()-t0>LIMIT){stop();return;}if(!D.body)return;var k=known();if(!k)generic();}
function stop(){if(mo){try{mo.disconnect();}catch(e){}mo=null;}if(tm){clearTimeout(tm);tm=0;}}
function later(){if(tm)return;tm=setTimeout(function(){tm=0;run();},250);}
W.__ihaCookieState=function(){return{clicks:clicks.slice()};};
if(D.readyState==='loading')D.addEventListener('DOMContentLoaded',run,{once:true});else run();
W.addEventListener('load',run,{once:true});
try{mo=new MutationObserver(later);mo.observe(D.documentElement,{childList:true,subtree:true});}catch(e){}
setTimeout(stop,LIMIT+50);
}catch(e){}})();
