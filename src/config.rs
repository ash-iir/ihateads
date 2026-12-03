use serde::{Deserialize, Serialize};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use tokio::sync::RwLock;

pub const DEFAULT_DATA_DIR: &str = "/data/adb/ihateads";
pub const DEFAULT_CONFIG_PATH: &str = "/data/adb/ihateads/config.json";

pub type SharedConfig = Arc<RwLock<Config>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterList {
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Category: "dns" | "cosmetic" | "annoyances" | "privacy" | "custom"
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub last_updated: u64,
    #[serde(default)]
    pub rule_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Upstream proxy/VPN protocol: "wireguard" | "socks5" | "http"
    #[serde(default = "default_proxy_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_proxy_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub wg_config: String,
    #[serde(default = "default_true")]
    pub route_dns: bool,
    #[serde(default = "default_true")]
    pub route_https: bool,
    #[serde(default)]
    pub kill_switch: bool,
    /// VPN routing mode: "exclude" (all except excluded_uids) | "include" (only vpn_include_uids)
    #[serde(default = "default_vpn_mode")]
    pub vpn_mode: String,
    #[serde(default)]
    pub vpn_include_uids: Vec<u32>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: default_proxy_protocol(),
            host: String::new(),
            port: default_proxy_port(),
            username: String::new(),
            password: String::new(),
            wg_config: String::new(),
            route_dns: true,
            route_https: true,
            kill_switch: false,
            vpn_mode: default_vpn_mode(),
            vpn_include_uids: Vec::new(),
        }
    }
}

fn default_vpn_mode() -> String {
    "exclude".to_string()
}

fn default_proxy_protocol() -> String {
    "wireguard".to_string()
}

fn default_proxy_port() -> u16 {
    1080
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyProfile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub flag: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default = "default_proxy_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_proxy_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub wg_config: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuningConfig {
    #[serde(default = "default_wg_mtu")]
    pub wg_mtu: u16,
    #[serde(default = "default_true")]
    pub tcp_bbr: bool,
    #[serde(default = "default_true")]
    pub tcp_fastopen: bool,
    #[serde(default = "default_true")]
    pub tcp_low_latency: bool,
    #[serde(default = "default_true")]
    pub block_ipv6_on_v4_vpn: bool,
    #[serde(default = "default_dns_timeout_ms")]
    pub dns_timeout_ms: u32,
}

impl Default for TuningConfig {
    fn default() -> Self {
        Self {
            wg_mtu: default_wg_mtu(),
            tcp_bbr: true,
            tcp_fastopen: true,
            tcp_low_latency: true,
            block_ipv6_on_v4_vpn: true,
            dns_timeout_ms: default_dns_timeout_ms(),
        }
    }
}

impl TuningConfig {
    pub fn clamp_bounds(&mut self) {
        self.wg_mtu = self.wg_mtu.clamp(1280, 1500);
        self.dns_timeout_ms = self.dns_timeout_ms.clamp(1000, 8000);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TuningStatus {
    pub bbr_available: bool,
    pub congestion_control: String,
    pub tcp_fastopen: u32,
}

fn default_wg_mtu() -> u16 {
    1420
}

fn default_dns_timeout_ms() -> u32 {
    2500
}

fn default_dns_block_mode() -> String {
    "null_ip".to_string()
}

pub fn normalize_dns_block_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "nxdomain" => "nxdomain".to_string(),
        "refused" => "refused".to_string(),
        "nodata" => "nodata".to_string(),
        _ => "null_ip".to_string(),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallRule {
    pub uid: u32,
    #[serde(default)]
    pub block_wifi: bool,
    #[serde(default)]
    pub block_mobile: bool,
}

fn default_443() -> u16 {
    443
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SniSpoofRule {
    pub domain: String,
    pub spoof_sni: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub uids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SniProxyRule {
    #[serde(default)]
    pub name: String,
    pub target_ip: String,
    #[serde(default = "default_443")]
    pub target_port: u16,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub uids: Vec<u32>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserScript {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub code: String,
    /// Upstream `.user.js` URL for remote scripts (empty = inline `code`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_url: String,
    /// Who publishes a remote script (shown in the WebUI, e.g. "AdGuard").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Last downloaded `@version` of a remote script.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// Unix time of the last successful remote download.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub updated: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn remote_userscript(id: &str, name: &str, source: &str, url: &str) -> UserScript {
    UserScript {
        id: id.to_string(),
        name: name.to_string(),
        enabled: false,
        domains: vec!["*".to_string()],
        code: String::new(),
        source_url: url.to_string(),
        source: source.to_string(),
        version: String::new(),
        updated: 0,
    }
}

pub fn default_userscripts() -> Vec<UserScript> {
    vec![
        UserScript {
            id: "ad-space-cleaner".to_string(),
            name: "Ad-Space & Scroll Cleaner".to_string(),
            enabled: true,
            domains: vec!["*".to_string()],
            code: "const s=document.createElement('style');s.textContent='ins.adsbygoogle,[id^=\"google_ads_iframe\"],[data-ad-slot],[data-ad-unit],.adsbygoogle{display:none!important;height:0!important;min-height:0!important;margin:0!important;padding:0!important}html.sp-message-open,body.sp-message-open{overflow:auto!important;position:static!important;}.sp_veil,.sp-veil,.didomi-popup-backdrop,.qc-cmp2-backdrop{display:none!important;opacity:0!important;pointer-events:none!important;}';(document.head||document.documentElement).appendChild(s);const adTxtRx=/^(advertisement|advertising|sponsored|ad|ads)$/i;const labelRx=/^(advertisement|advertising)$/i;const cookieRx=/\\b(cookies?|kakor|gdpr|cookie\\s+consent|we\\s+value\\s+your\\s+privacy|privacy\\s+(?:settings|preferences|choices)|store\\s+and\\/or\\s+access\\s+information|partners?\\s+(?:use|process|store))\\b/i;const cookieBtnRx=/\\b(accept|agree|allow|reject|decline|manage|preferences|settings|customize|continue|got\\s+it|ok|godk[äa]nn|avvisa|inst[äa]llningar)\\b/i;const safeTxtRx=/\\b(terms\\s+and\\s+conditions|terms\\s+of\\s+service|terms\\s+of\\s+use|user\\s+agreement|create\\s+account|sign\\s+in|log\\s+in|sign\\s+up|verify\\s+you\\s+are\\s+human|captcha|cloudflare)\\b/i;const knownCmpSel='#onetrust-consent-sdk,#CybotCookiebotDialog,.sp_message_container,.fc-consent-root,#didomi-host,.qc-cmp2-container';const cmpFrameRx=/privacy[-_]?mgmt|sp_message|consent|cookie|gdpr|onetrust|didomi|quantcast/i;const protectSel='input,textarea,select,[contenteditable=\"true\"],form[role=\"search\"],[role=\"search\"],[role=\"combobox\"],iframe[src*=\"challenges.cloudflare.com\"],iframe[src*=\"hcaptcha\"],iframe[src*=\"recaptcha\"],.cf-turnstile,.g-recaptcha,.h-captcha';const isGoogleSearch=()=>{const lh=location.hostname.toLowerCase(),lp=location.pathname||'';return/(^|\\.)google\\.[a-z.]+$/i.test(lh)&&(lp==='/'||lp.indexOf('/search')===0);};const bad=el=>!el||el===document.documentElement||el===document.body||el.id==='screen-root'||el.id==='root'||el.id==='__next'||/^(MAIN|ARTICLE|HEADER|NAV|FOOTER|FORM|INPUT|TEXTAREA|SELECT|SHREDDIT-APP)$/.test(el.tagName)||el.getAttribute('role')==='feed'||el.hasAttribute('data-ihateads')||(el.matches&&el.matches(protectSel))||!!el.querySelector('main,article,header,nav,footer,[role=\"feed\"],shreddit-app,#screen-root,#root,#__next,[data-ihateads],video,canvas,p,h1,h2,h3,form,'+protectSel);const cookieBad=el=>!el||el===document.documentElement||el===document.body||el.id==='screen-root'||el.id==='root'||el.id==='__next'||/^(MAIN|ARTICLE|HEADER|NAV|FOOTER|FORM|INPUT|TEXTAREA|SELECT|SHREDDIT-APP)$/.test(el.tagName)||el.getAttribute('role')==='feed'||el.hasAttribute('data-ihateads')||(el.matches&&el.matches(protectSel))||!!el.querySelector('main,article,[role=\"feed\"],shreddit-app,#screen-root,#root,#__next,[data-ihateads],video,'+protectSel);const hasRealMedia=el=>!!el.querySelector('video,canvas')||Array.from(el.querySelectorAll('img')).some(i=>i.naturalWidth>2&&i.naturalHeight>2);const hideBox=el=>{el.style.setProperty('display','none','important');el.style.setProperty('height','0','important');el.style.setProperty('min-height','0','important');el.style.setProperty('margin','0','important');el.style.setProperty('padding','0','important');};const collapse=el=>{hideBox(el);let cur=el;for(let i=0;i<2;i++){const p=cur.parentElement;if(!p||bad(p)||hasRealMedia(p))break;const pt=(p.innerText||'').trim();if(pt&&!adTxtRx.test(pt))break;hideBox(p);cur=p;}};const c=()=>{if(isGoogleSearch())return;document.querySelectorAll('ins.adsbygoogle,[id^=\"google_ads_iframe\"],[data-ad-slot],[data-ad-unit],.adsbygoogle,.ad-unit,[class*=\"ad-unit\"],[class*=\"ad-slot\"],[class*=\"ad-container\"],[class*=\"ad-wrapper\"],[class*=\"ads-footer\"]').forEach(el=>{if(bad(el)||hasRealMedia(el))return;const t=(el.innerText||'').trim();if(!t||adTxtRx.test(t))collapse(el);});document.querySelectorAll('div,aside,section,figure').forEach(el=>{if(bad(el)||hasRealMedia(el))return;const t=(el.innerText||'').trim();if(labelRx.test(t))collapse(el);});let hidCookie=false;document.querySelectorAll('div,section,aside,dialog,[role=\"dialog\"],[role=\"alertdialog\"]').forEach(el=>{if(cookieBad(el)||el.style.display==='none')return;const cs=getComputedStyle(el);if(cs.position!=='fixed'&&cs.position!=='sticky')return;if(el.offsetWidth<=180||el.offsetHeight<=40)return;const txt=(el.innerText||'').trim();if(!txt||txt.length>1400||!cookieRx.test(txt))return;const knownCmp=el.matches&&el.matches(knownCmpSel);if(!knownCmp&&safeTxtRx.test(txt))return;const hasBtn=Array.from(el.querySelectorAll('button,a,[role=\"button\"],input[type=\"button\"],input[type=\"submit\"]')).some(b=>cookieBtnRx.test((b.innerText||b.value||'').trim()));if(hasBtn){el.style.setProperty('display','none','important');el.style.setProperty('pointer-events','none','important');hidCookie=true;}});document.querySelectorAll('iframe').forEach(f=>{if(f.style.display==='none'||f.hasAttribute('data-ihateads'))return;const meta=[f.title,f.id,f.name,f.getAttribute('src')].join(' ');if(!cmpFrameRx.test(meta))return;let t=f,isFixed=getComputedStyle(f).position==='fixed';for(let i=0;i<3&&!isFixed;i++){const p=t.parentElement;if(!p||cookieBad(p))break;t=p;if(getComputedStyle(p).position==='fixed'){isFixed=true;break;}}if(!isFixed||t.offsetWidth<=180||t.offsetHeight<=40)return;t.style.setProperty('display','none','important');t.style.setProperty('pointer-events','none','important');hidCookie=true;});if(hidCookie){document.documentElement.style.removeProperty('overflow');if(document.body){document.body.style.removeProperty('overflow');document.body.style.removeProperty('position');}document.querySelectorAll('div,aside').forEach(el=>{if(el===document.documentElement||el===document.body||el.hasAttribute('data-ihateads')||el.children.length>0||(el.innerText||'').trim())return;const cs=getComputedStyle(el);if(cs.position==='fixed'&&Number(cs.zIndex)>=100&&el.offsetWidth>=innerWidth*0.8&&el.offsetHeight>=innerHeight*0.8){el.style.setProperty('display','none','important');el.style.setProperty('pointer-events','none','important');}});}};c();document.addEventListener('DOMContentLoaded',c);setTimeout(c,800);let tm=0;new MutationObserver(()=>{if(tm)return;tm=setTimeout(()=>{tm=0;c();},150);}).observe(document.documentElement,{childList:true,subtree:true});if(!/(^|\\.)(facebook|reddit|instagram|x|twitter)\\.com$/i.test(location.hostname)){if(getComputedStyle(document.documentElement).overflow==='hidden')document.documentElement.style.setProperty('overflow','auto','important');if(document.body&&getComputedStyle(document.body).overflow==='hidden')document.body.style.setProperty('overflow','auto','important');}['copy','cut','selectstart','contextmenu'].forEach(ev=>window.addEventListener(ev,e=>e.stopImmediatePropagation(),true));".to_string(),
            ..Default::default()
        },
        UserScript {
            id: "social-web-clean".to_string(),
            name: "Social Web Clean (FB / IG / X / TikTok)".to_string(),
            enabled: true,
            domains: vec![
                "facebook.com".to_string(),
                "m.facebook.com".to_string(),
                "www.facebook.com".to_string(),
                "messenger.com".to_string(),
                "m.messenger.com".to_string(),
                "instagram.com".to_string(),
                "www.instagram.com".to_string(),
                "x.com".to_string(),
                "twitter.com".to_string(),
                "mobile.twitter.com".to_string(),
                "tiktok.com".to_string(),
                "www.tiktok.com".to_string(),
                "m.tiktok.com".to_string(),
            ],
            code: "const h=location.hostname.toLowerCase();const s=document.createElement('style');if(/(^|\\.)(facebook|messenger)\\.com$/.test(h)){s.textContent='[data-sigil*=\"m-smart-banner\"],a[href*=\"fb-messenger://\"],a[href*=\"intent://\"],a[href*=\"play.google.com/store/apps/details?id=com.facebook\"]{display:none!important}';(document.head||document.documentElement).appendChild(s);const rx=/install messenger|get the messenger app|open in messenger|open messenger|get the facebook app|install the app|continue in app|switch to the app/i;const btnRx=/^(open app|open facebook|get messenger|switch over to messenger|use app)$/i;const bad=el=>!el||el===document.documentElement||el===document.body||el.id==='screen-root'||el.id==='root'||el.id==='__next'||el.tagName==='MAIN'||el.tagName==='ARTICLE'||!!el.querySelector('main,article,[role=\"feed\"],video,#screen-root,#root,#__next')||(el.getAttribute('role')!=='dialog'&&el.querySelectorAll('a,button,p,img,video,article').length>8)||Array.from(el.querySelectorAll('img')).some(i=>(Number(i.getAttribute('width'))>200||i.getBoundingClientRect().width>200));const hide=el=>{el.style.setProperty('display','none','important');el.style.setProperty('pointer-events','none','important');};const c=()=>{let modal=false;document.querySelectorAll('div,section,aside,[role=\"dialog\"],[role=\"banner\"]').forEach(el=>{if(bad(el)||el.style.display==='none')return;const txt=(el.innerText||'').trim();if(!txt||txt.length>150||!(rx.test(txt)||btnRx.test(txt)))return;const cs=getComputedStyle(el);const r=el.getBoundingClientRect();if((cs.position==='fixed'||cs.position==='sticky')&&r.height>0&&r.height<=150){hide(el);if(el.getAttribute('role')==='dialog')modal=true;}});document.querySelectorAll('a,button,[role=\"button\"]').forEach(el=>{if(el.style.display==='none')return;const txt=(el.innerText||'').trim();if(!btnRx.test(txt))return;let t=el;for(let i=0;i<2;i++){const p=t.parentElement;if(!p||bad(p))break;const pcs=getComputedStyle(p);const pr=p.getBoundingClientRect();if((pcs.position==='fixed'||pcs.position==='sticky')&&pr.height>0&&pr.height<=150){t=p;}else break;}if(!bad(t)){const tr=t.getBoundingClientRect();if(t===el||(tr.height>0&&tr.height<=150))hide(t);}});document.querySelectorAll('a[href*=\"intent://\"],a[href*=\"fb-messenger://\"],a[href^=\"fb://\"],a[href*=\"play.google.com/store/apps/details?id=com.facebook\"]').forEach(a=>{hide(a);const box=a.closest('[role=\"dialog\"],[data-sigil*=\"banner\"]');if(box&&!bad(box)&&box.getBoundingClientRect().height<=150){hide(box);if(box.getAttribute('role')==='dialog')modal=true;}});if((/switch over to messenger/i.test(document.body?document.body.innerText:''))&&!sessionStorage.getItem('iha_fb_msg_redir')){sessionStorage.setItem('iha_fb_msg_redir','1');location.assign('https://www.facebook.com/messages/t/');return;}if(modal){document.documentElement.style.removeProperty('overflow');if(document.body)document.body.style.removeProperty('overflow');}};c();let tm=0;new MutationObserver(()=>{if(tm)return;tm=setTimeout(()=>{tm=0;c();},120);}).observe(document.documentElement,{childList:true,subtree:true});document.addEventListener('click',e=>{const a=e.target&&e.target.closest&&e.target.closest('a[href]');if(!a)return;const h=a.getAttribute('href')||'';if(/^(fb-messenger|fb|intent):\\/\\//i.test(h)||h.includes('play.google.com/store/apps/details?id=com.facebook')){e.preventDefault();e.stopImmediatePropagation();}},true);}else if(/(^|\\.)instagram\\.com$/.test(h)){s.textContent='[role=\"dialog\"] a[href*=\"/accounts/login\"],div[style*=\"bottom: 0\"] a[href*=\"instagram.com\"],._ab1y,._a9-z{display:none!important}';(document.head||document.documentElement).appendChild(s);const c=()=>{let hid=false;document.querySelectorAll('[role=\"dialog\"]').forEach(d=>{if(d.style.display==='none')return;const txt=(d.innerText||'').trim();if(txt.length<=400&&/log in|open in|get the.*app/i.test(txt)){d.style.setProperty('display','none','important');d.style.setProperty('pointer-events','none','important');hid=true;}});if(hid){document.documentElement.style.removeProperty('overflow');if(document.body){document.body.style.removeProperty('overflow');document.body.style.removeProperty('position');}}};c();let tm=0;new MutationObserver(()=>{if(tm)return;tm=setTimeout(()=>{tm=0;c();},150);}).observe(document.documentElement,{childList:true,subtree:true});}else if(/(^|\\.)(x|twitter)\\.com$/.test(h)){const bad=el=>!el||el===document.documentElement||el===document.body||el.id==='root'||el.tagName==='MAIN'||!!el.querySelector('main,[role=\"feed\"],article');const c=()=>{let hid=false;document.querySelectorAll('article').forEach(a=>{if(/\\bPromoted\\b|\\bAd\\b/.test(a.innerText||'')&&a.querySelector('[data-testid=\"placementTracking\"]'))a.style.setProperty('display','none','important');});document.querySelectorAll('[data-testid=\"sheetDialog\"],[data-testid=\"BottomBar\"]').forEach(el=>{if(bad(el)||el.style.display==='none')return;const txt=(el.innerText||'').trim();const r=el.getBoundingClientRect();if(txt.length<=200&&r.height>0&&r.height<=160&&/sign in|open in app|use app/i.test(txt)){el.style.setProperty('display','none','important');el.style.setProperty('pointer-events','none','important');hid=true;}});if(hid)document.documentElement.style.removeProperty('overflow');};c();let tm=0;new MutationObserver(()=>{if(tm)return;tm=setTimeout(()=>{tm=0;c();},150);}).observe(document.documentElement,{childList:true,subtree:true});}else if(/(^|\\.)tiktok\\.com$/.test(h)){s.textContent='[class*=\"DivOpenApp\"],[class*=\"BannerContainer\"],[id*=\"login-modal\"]{display:none!important;pointer-events:none!important}';(document.head||document.documentElement).appendChild(s);} ".to_string(),
            ..Default::default()
        },
        UserScript {
            id: "youtube-clean".to_string(),
            name: "YouTube Shorts & Nag Hider".to_string(),
            enabled: true,
            domains: vec!["youtube.com".to_string(), "m.youtube.com".to_string()],
            code: "const s=document.createElement('style');s.textContent='ytd-rich-shelf-renderer[is-shorts],ytd-reel-shelf-renderer,ytm-reel-shelf-renderer,a[title=\"Shorts\"],ytm-pivot-bar-item-renderer:has(.pivot-shorts),ytm-mealbar-promo-renderer,yt-mealbar-promo-renderer{display:none!important}';(document.head||document.documentElement).appendChild(s);".to_string(),
            ..Default::default()
        },
        UserScript {
            id: "reddit-web-clean".to_string(),
            name: "Reddit & Q&A Nag Remover".to_string(),
            enabled: true,
            domains: vec![
                "reddit.com".to_string(),
                "www.reddit.com".to_string(),
                "old.reddit.com".to_string(),
                "quora.com".to_string(),
                "www.quora.com".to_string(),
                "pinterest.com".to_string(),
                "www.pinterest.com".to_string(),
            ],
            code: "const h=location.hostname.toLowerCase();const s=document.createElement('style');if(/(^|\\.)reddit\\.com$/.test(h)){s.textContent='shreddit-experience-tree,xpromo-app-selector,xpromo-nsfw-blocking-modal,xpromo-nsfw-blocking-modal-desktop,shreddit-async-loader[bundlename=\"xpromo\"],.XPromoPopup,.XPromoBanner{display:none!important;pointer-events:none!important}';(document.head||document.documentElement).appendChild(s);const c=()=>{const gates=document.querySelectorAll('shreddit-experience-tree,xpromo-app-selector,xpromo-nsfw-blocking-modal,xpromo-nsfw-blocking-modal-desktop,shreddit-async-loader[bundlename=\"xpromo\"],.XPromoPopup,.XPromoBanner');gates.forEach(g=>{g.style.setProperty('display','none','important');g.style.setProperty('pointer-events','none','important');});if(gates.length>0){[document.documentElement,document.body,document.querySelector('shreddit-app')].forEach(el=>{if(!el)return;el.removeAttribute('inert');const cs=getComputedStyle(el);if(cs.overflow==='hidden'||el.style.overflow==='hidden')el.style.setProperty('overflow','auto','important');if(cs.position==='fixed'||el.style.position==='fixed')el.style.setProperty('position','static','important');if(cs.touchAction==='none'||el.style.touchAction==='none')el.style.setProperty('touch-action','auto','important');if(cs.pointerEvents==='none'||el.style.pointerEvents==='none')el.style.setProperty('pointer-events','auto','important');});}};c();let tm=0;new MutationObserver(()=>{if(tm)return;tm=setTimeout(()=>{tm=0;c();},150);}).observe(document.documentElement,{childList:true,subtree:true});}else{s.textContent='.q-box[class*=\"SignupWall\"],[data-test-id=\"giftWrap\"],[data-test-id=\"signup-wall\"]{display:none!important;pointer-events:none!important}';(document.head||document.documentElement).appendChild(s);const c=()=>{if(document.querySelector('.q-box[class*=\"SignupWall\"],[data-test-id=\"giftWrap\"],[data-test-id=\"signup-wall\"]')&&document.body){document.body.style.removeProperty('overflow');document.body.style.removeProperty('position');}};c();let tm=0;new MutationObserver(()=>{if(tm)return;tm=setTimeout(()=>{tm=0;c();},150);}).observe(document.documentElement,{childList:true,subtree:true});}".to_string(),
            ..Default::default()
        },
        // Remote, verified upstream scripts (official AdGuard userscripts). Off by default;
        // downloaded + cached by the daemon when enabled, refreshed with filter list updates.
        remote_userscript(
            "adguard-extra",
            "AdGuard Extra (anti ad-reinsertion)",
            "AdGuard",
            "https://userscripts.adtidy.org/release/adguard-extra/1.0/adguard-extra.user.js",
        ),
        remote_userscript(
            "adguard-popup-blocker",
            "AdGuard Popup Blocker",
            "AdGuard",
            "https://userscripts.adtidy.org/release/popup-blocker/2.5/popupblocker.user.js",
        ),
        remote_userscript(
            "adguard-disable-amp",
            "AdGuard Disable AMP",
            "AdGuard",
            "https://userscripts.adtidy.org/release/disable-amp/1.0/disable-amp.user.js",
        ),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_dns_port")]
    pub dns_port: u16,
    #[serde(default = "default_dns6_port")]
    pub dns6_port: u16,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    /// Upstream DNS transport: "doh" | "dot" | "plain"
    #[serde(default = "default_upstream_mode")]
    pub upstream_mode: String,
    #[serde(default = "default_upstream_dns")]
    pub upstream_dns: String,
    #[serde(default = "default_fallback_dns")]
    pub fallback_dns: String,
    #[serde(default = "default_true")]
    pub https_mitm_enabled: bool,
    #[serde(default = "default_true")]
    pub anti_adblock_enabled: bool,
    #[serde(default = "default_true")]
    pub privacy_shield_enabled: bool,
    #[serde(default = "default_true")]
    pub strip_tracking_params: bool,
    #[serde(default)]
    pub element_picker_enabled: bool,
    #[serde(default = "default_true")]
    pub query_logging_enabled: bool,
    /// In-app update channel: "stable" (GitHub latest release) or "canary"
    /// (newest release including pre-releases such as v1.0.92-canary.1).
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
    #[serde(default = "default_true")]
    pub dns_rebinding_protection: bool,
    #[serde(default)]
    pub safe_search_enabled: bool,
    /// DNS blocking response mode: "null_ip" | "nxdomain" | "refused" | "nodata"
    #[serde(default = "default_dns_block_mode")]
    pub dns_block_mode: String,
    #[serde(default)]
    pub https_uids: Vec<u32>,
    /// App UIDs completely excluded from IHateAds (bypass DNS, HTTPS MITM & WireGuard VPN).
    #[serde(default)]
    pub excluded_uids: Vec<u32>,
    /// Per-app Wi-Fi / Mobile firewall rules.
    #[serde(default)]
    pub firewall_rules: Vec<FirewallRule>,
    /// Gaming low-latency UIDs that bypass HTTPS MITM inspection.
    #[serde(default)]
    pub gaming_uids: Vec<u32>,
    /// Domains (exact or parent suffix) that bypass HTTPS MITM and stream directly.
    #[serde(default)]
    pub https_skip_domains: Vec<String>,
    /// Per-domain / per-app SNI spoofing rules for DPI bypass.
    #[serde(default)]
    pub sni_spoof_rules: Vec<SniSpoofRule>,
    /// Per-app / per-domain SNI proxy routing rules (zero-VPN, zero-MITM TCP/443 forwarding).
    #[serde(default)]
    pub sni_proxy_rules: Vec<SniProxyRule>,
    /// UserScripts injected into matching text/html responses.
    #[serde(default = "default_userscripts")]
    pub userscripts: Vec<UserScript>,
    /// Set to `true` once the user manually edits `https_uids` or `https_mitm_enabled`
    /// so startup auto-discovery never overrides manual choices.
    #[serde(default)]
    pub https_uids_customized: bool,
    #[serde(default = "default_filter_lists")]
    pub filter_lists: Vec<FilterList>,
    #[serde(default)]
    pub custom_block: Vec<String>,
    #[serde(default)]
    pub custom_allow: Vec<String>,
    #[serde(default = "default_cache_size")]
    pub cache_size: usize,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub proxy_profiles: Vec<ProxyProfile>,
    #[serde(default)]
    pub active_proxy_id: String,
    #[serde(default)]
    pub tuning: TuningConfig,
}

fn default_update_channel() -> String {
    "stable".to_string()
}

/// Normalise the update channel to one of the supported values.
pub fn normalize_update_channel(v: &str) -> String {
    match v.trim().to_ascii_lowercase().as_str() {
        "canary" | "dev" | "developer" | "beta" => "canary".to_string(),
        _ => "stable".to_string(),
    }
}

fn default_true() -> bool {
    true
}
fn default_dns_port() -> u16 {
    15353
}
fn default_dns6_port() -> u16 {
    15355
}
fn default_http_port() -> u16 {
    15354
}
fn default_api_port() -> u16 {
    15380
}
fn default_upstream_mode() -> String {
    "doh".to_string()
}
fn default_upstream_dns() -> String {
    "https://dns.google/dns-query".to_string()
}
fn default_fallback_dns() -> String {
    "8.8.8.8:53".to_string()
}
fn default_cache_size() -> usize {
    4096
}

fn default_filter_lists() -> Vec<FilterList> {
    let mk = |name: &str, url: &str, enabled: bool, category: &str| FilterList {
        name: name.to_string(),
        url: url.to_string(),
        enabled,
        category: category.to_string(),
        last_updated: 0,
        rule_count: 0,
    };
    vec![
        // DNS & Ad Blocking (7)
        mk(
            "AdGuard DNS Filter",
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            true,
            "dns",
        ),
        mk(
            "HaGeZi Multi Normal",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt",
            true,
            "dns",
        ),
        mk(
            "HaGeZi Multi Pro",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
            false,
            "dns",
        ),
        mk(
            "HaGeZi Multi Ultimate",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/ultimate.txt",
            false,
            "dns",
        ),
        mk(
            "OISD Small",
            "https://small.oisd.nl/domainswild2",
            false,
            "dns",
        ),
        mk(
            "OISD Big",
            "https://big.oisd.nl/domainswild2",
            false,
            "dns",
        ),
        mk(
            "StevenBlack Unified Hosts",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            false,
            "dns",
        ),
        // Cosmetic & Mobile (4)
        mk(
            "AdGuard Mobile Ads Filter",
            "https://filters.adtidy.org/android/filters/11_optimized.txt",
            true,
            "cosmetic",
        ),
        mk(
            "AdGuard Base Filter",
            "https://filters.adtidy.org/android/filters/2_optimized.txt",
            true,
            "cosmetic",
        ),
        mk(
            "AdGuard Social Media Filter",
            "https://filters.adtidy.org/android/filters/4_optimized.txt",
            false,
            "cosmetic",
        ),
        mk(
            "AdGuard Experimental Filter",
            "https://filters.adtidy.org/android/filters/5_optimized.txt",
            false,
            "cosmetic",
        ),
        // Annoyances & Popups (5)
        mk(
            "AdGuard Cookie Notices",
            "https://filters.adtidy.org/android/filters/18_optimized.txt",
            true,
            "annoyances",
        ),
        mk(
            "EasyList Cookie",
            "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt",
            true,
            "annoyances",
        ),
        mk(
            "AdGuard Popups Filter",
            "https://filters.adtidy.org/android/filters/19_optimized.txt",
            true,
            "annoyances",
        ),
        mk(
            "AdGuard Mobile App Banners",
            "https://filters.adtidy.org/android/filters/20_optimized.txt",
            false,
            "annoyances",
        ),
        mk(
            "AdGuard Annoyances (Full)",
            "https://filters.adtidy.org/android/filters/14_optimized.txt",
            false,
            "annoyances",
        ),
        // Privacy & Security (3)
        mk(
            "AdGuard Tracking Protection",
            "https://filters.adtidy.org/android/filters/3_optimized.txt",
            false,
            "privacy",
        ),
        mk(
            "HaGeZi Threat Intelligence Feeds (TIF)",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt",
            false,
            "privacy",
        ),
        mk(
            "Peter Lowe Ad & Tracking",
            "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
            false,
            "privacy",
        ),
        // ── v1.0.93: more verified upstream lists (all checked live 2026-12-02) ──
        mk(
            "HaGeZi Light",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt",
            false,
            "dns",
        ),
        mk(
            "HaGeZi Pro++",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt",
            false,
            "dns",
        ),
        mk(
            "HaGeZi Pop-Up Ads",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/popupads.txt",
            true,
            "dns",
        ),
        mk(
            "EasyList",
            "https://easylist.to/easylist/easylist.txt",
            false,
            "cosmetic",
        ),
        mk(
            "uBlock Origin Filters",
            "https://ublockorigin.github.io/uAssets/filters/filters.txt",
            false,
            "cosmetic",
        ),
        mk(
            "uBlock Origin Quick Fixes",
            "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt",
            false,
            "cosmetic",
        ),
        mk(
            "uBlock Origin Unbreak",
            "https://ublockorigin.github.io/uAssets/filters/unbreak.txt",
            false,
            "cosmetic",
        ),
        mk(
            "AdGuard Other Annoyances",
            "https://filters.adtidy.org/android/filters/21_optimized.txt",
            false,
            "annoyances",
        ),
        mk(
            "AdGuard Widgets",
            "https://filters.adtidy.org/android/filters/22_optimized.txt",
            false,
            "annoyances",
        ),
        mk(
            "Fanboy Annoyances",
            "https://easylist.to/easylist/fanboy-annoyance.txt",
            false,
            "annoyances",
        ),
        mk(
            "EasyPrivacy",
            "https://easylist.to/easylist/easyprivacy.txt",
            false,
            "privacy",
        ),
        mk(
            "AdGuard URL Tracking",
            "https://filters.adtidy.org/android/filters/17_optimized.txt",
            false,
            "privacy",
        ),
        mk(
            "uBlock Origin Privacy",
            "https://ublockorigin.github.io/uAssets/filters/privacy.txt",
            false,
            "privacy",
        ),
        mk(
            "uBlock Origin Badware Risks",
            "https://ublockorigin.github.io/uAssets/filters/badware.txt",
            true,
            "privacy",
        ),
        mk(
            "HaGeZi Badware Hoster",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/hoster.txt",
            false,
            "privacy",
        ),
        mk(
            "HaGeZi Native Tracker: Xiaomi",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.xiaomi.txt",
            false,
            "privacy",
        ),
        mk(
            "HaGeZi Native Tracker: Samsung",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.samsung.txt",
            false,
            "privacy",
        ),
        mk(
            "HaGeZi Native Tracker: OPPO / Realme / OnePlus",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.oppo-realme.txt",
            false,
            "privacy",
        ),
    ]
}

pub fn infer_filter_category(name: &str, url: &str) -> String {
    let u = url.trim().to_ascii_lowercase();
    for preset in default_filter_lists() {
        if preset.url.trim().eq_ignore_ascii_case(&u) {
            return preset.category;
        }
    }
    let n = name.to_ascii_lowercase();
    if n.contains("cookie") || n.contains("popup") || n.contains("banner") || n.contains("annoyance")
        || u.contains("/filters/14_") || u.contains("/filters/18_")
        || u.contains("/filters/19_") || u.contains("/filters/20_")
    {
        "annoyances".to_string()
    } else if n.contains("cosmetic") || n.contains("mobile") || n.contains("base filter")
        || n.contains("social") || n.contains("experimental")
        || u.contains("/filters/2_") || u.contains("/filters/4_")
        || u.contains("/filters/5_") || u.contains("/filters/11_")
    {
        "cosmetic".to_string()
    } else if n.contains("tracking") || n.contains("privacy") || n.contains("threat")
        || n.contains("tif") || n.contains("peter lowe") || u.contains("/filters/3_")
    {
        "privacy".to_string()
    } else if n.contains("dns") || n.contains("hagezi") || n.contains("oisd")
        || n.contains("stevenblack") || n.contains("hosts")
    {
        "dns".to_string()
    } else {
        "custom".to_string()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            dns_port: default_dns_port(),
            dns6_port: default_dns6_port(),
            http_port: default_http_port(),
            api_port: default_api_port(),
            upstream_mode: default_upstream_mode(),
            upstream_dns: default_upstream_dns(),
            fallback_dns: default_fallback_dns(),
            https_mitm_enabled: default_true(),
            anti_adblock_enabled: default_true(),
            privacy_shield_enabled: default_true(),
            strip_tracking_params: default_true(),
            element_picker_enabled: false,
            query_logging_enabled: default_true(),
            update_channel: default_update_channel(),
            dns_rebinding_protection: default_true(),
            safe_search_enabled: false,
            dns_block_mode: default_dns_block_mode(),
            https_uids: Vec::new(),
            excluded_uids: Vec::new(),
            firewall_rules: Vec::new(),
            gaming_uids: Vec::new(),
            https_skip_domains: Vec::new(),
            sni_spoof_rules: Vec::new(),
            sni_proxy_rules: Vec::new(),
            userscripts: default_userscripts(),
            https_uids_customized: false,
            filter_lists: default_filter_lists(),
            custom_block: Vec::new(),
            custom_allow: Vec::new(),
            cache_size: default_cache_size(),
            proxy: ProxyConfig::default(),
            proxy_profiles: Vec::new(),
            active_proxy_id: String::new(),
            tuning: TuningConfig::default(),
        }
    }
}

pub fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("IHATEADS_CONFIG") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

/// WebUI API token: 32 random hex chars, persisted in the data dir with 0600 perms.
/// Every /api/* request must present this token (header or ?t= query parameter).
static WEBUI_TOKEN: OnceLock<String> = OnceLock::new();

pub fn webui_token() -> String {
    if let Some(t) = WEBUI_TOKEN.get() {
        return t.clone();
    }
    let path = data_dir().join("webui_token");
    let token = match std::fs::read_to_string(&path) {
        Ok(s) => {
            let t = s.trim().to_string();
            if t.len() == 32 && t.chars().all(|c| c.is_ascii_hexdigit()) {
                t
            } else {
                regenerate_webui_token(&path)
            }
        }
        Err(_) => regenerate_webui_token(&path),
    };
    let _ = WEBUI_TOKEN.set(token.clone());
    token
}

fn regenerate_webui_token(path: &Path) -> String {
    let t = generate_webui_token();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
    {
        use std::io::Write;
        let _ = writeln!(f, "{}", t);
    }
    t
}

fn generate_webui_token() -> String {
    use std::io::Read;
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{:02x}", b)).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:032x}", nanos)
}

pub fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("IHATEADS_DATA_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    config_path()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR))
}

impl Config {
    pub fn load() -> Self {
        let path = config_path();
        match Self::load_from(&path) {
            Ok(mut cfg) => {
                let norm_mode = normalize_dns_block_mode(&cfg.dns_block_mode);
                let changed_mode = cfg.dns_block_mode != norm_mode;
                cfg.dns_block_mode = norm_mode;
                let changed_lists = cfg.merge_default_lists();
                let changed_scripts = cfg.merge_default_userscripts();
                if changed_lists || changed_scripts || changed_mode {
                    if let Err(e) = cfg.save_to(&path) {
                        eprintln!(
                            "[config] could not persist merged defaults to {}: {}",
                            path.display(),
                            e
                        );
                    }
                }
                cfg
            }
            Err(_) => {
                let cfg = Self::default();
                if let Err(e) = cfg.save_to(&path) {
                    eprintln!("[config] could not write default config to {}: {}", path.display(), e);
                }
                cfg
            }
        }
    }

    /// Merge any new built-in default filter lists (matched by URL) into this config
    /// without duplicating or overwriting existing user entries, and backfill missing categories.
    pub fn merge_default_lists(&mut self) -> bool {
        let mut changed = false;
        // Migrate list URLs that went dead upstream (matched exactly, user lists untouched).
        const MOVED: &[(&str, &str)] = &[(
            "https://easylist.to/easylist/easylist-cookie.txt",
            "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt",
        )];
        for l in &mut self.filter_lists {
            if let Some((_, new)) = MOVED.iter().find(|(old, _)| l.url == *old) {
                l.url = (*new).to_string();
                changed = true;
            }
        }
        for existing in &mut self.filter_lists {
            if existing.category.trim().is_empty() {
                existing.category = infer_filter_category(&existing.name, &existing.url);
                changed = true;
            }
        }
        for preset in default_filter_lists() {
            let exists = self
                .filter_lists
                .iter()
                .any(|existing| existing.url.trim().eq_ignore_ascii_case(preset.url.trim()));
            if !exists {
                self.filter_lists.push(preset);
                changed = true;
            }
        }
        changed
    }

    /// Merge any new built-in UserScript presets (by `id`), migrate away legacy 9-script IDs,
    /// and refresh existing built-in scripts' name/domains/code while preserving user `enabled` toggles.
    pub fn merge_default_userscripts(&mut self) -> bool {
        const LEGACY_IDS: &[&str] = &[
            "yt-shorts-hider",
            "reddit-nag-remover",
            "scroll-unlock",
            "empty-ad-collapser",
            "instagram-web-unlock",
            "x-twitter-clean",
            "tiktok-web-clean",
            "facebook-web-clean",
            "quora-pinterest-unlock",
        ];
        let before_len = self.userscripts.len();
        self.userscripts
            .retain(|u| !LEGACY_IDS.contains(&u.id.as_str()));
        let mut changed = self.userscripts.len() != before_len;

        for preset in default_userscripts() {
            if let Some(existing) = self.userscripts.iter_mut().find(|u| u.id == preset.id) {
                if existing.name != preset.name
                    || existing.domains != preset.domains
                    || existing.code != preset.code
                    || existing.source_url != preset.source_url
                    || existing.source != preset.source
                {
                    existing.name = preset.name;
                    existing.domains = preset.domains;
                    existing.code = preset.code;
                    existing.source_url = preset.source_url;
                    existing.source = preset.source;
                    changed = true;
                }
            } else {
                self.userscripts.push(preset);
                changed = true;
            }
        }
        changed
    }

    pub fn load_from(path: &Path) -> io::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn save(&self) -> io::Result<()> {
        self.save_to(&config_path())
    }

    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SAVE_SEQ: AtomicU64 = AtomicU64::new(1);

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.tmp.{}.{}", std::process::id(), seq));
        let write_res = (|| -> io::Result<()> {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }

    /// Merge a partial JSON object into this config cleanly.
    pub fn merge_json(&mut self, patch: &serde_json::Value) -> Result<(), String> {
        let mut current = serde_json::to_value(&*self).map_err(|e| e.to_string())?;
        if let (Some(curr_obj), Some(patch_obj)) = (current.as_object_mut(), patch.as_object()) {
            for (k, v) in patch_obj {
                if k == "proxy" || k == "tuning" {
                    if let (Some(curr_sub), Some(patch_sub)) = (
                        curr_obj.get_mut(k).and_then(|x| x.as_object_mut()),
                        v.as_object(),
                    ) {
                        for (pk, pv) in patch_sub {
                            curr_sub.insert(pk.clone(), pv.clone());
                        }
                        continue;
                    }
                }
                curr_obj.insert(k.clone(), v.clone());
            }
        } else {
            return Err("config payload must be a JSON object".to_string());
        }
        let mut updated: Config = serde_json::from_value(current).map_err(|e| e.to_string())?;
        updated.tuning.clamp_bounds();
        updated.dns_block_mode = normalize_dns_block_mode(&updated.dns_block_mode);
        updated.update_channel = normalize_update_channel(&updated.update_channel);
        *self = updated;
        Ok(())
    }

    /// Reset DNS, cache, protection toggles, privacy shield, anti-adblock, and tuning
    /// to optimal defaults while optionally preserving saved VPN profiles and filter metadata.
    pub fn reset_to_defaults(&mut self, keep_profiles: bool) {
        let old_lists = self.filter_lists.clone();
        let old_profiles = self.proxy_profiles.clone();
        let old_active_id = self.active_proxy_id.clone();
        let old_proxy = self.proxy.clone();

        let mut fresh = Config::default();
        // Preserve downloaded rule counts & timestamps for matching default lists
        for item in &mut fresh.filter_lists {
            if let Some(prev) = old_lists
                .iter()
                .find(|l| l.url.trim().eq_ignore_ascii_case(item.url.trim()))
            {
                item.last_updated = prev.last_updated;
                item.rule_count = prev.rule_count;
            }
        }
        if keep_profiles {
            fresh.proxy_profiles = old_profiles;
            fresh.active_proxy_id = old_active_id;
            fresh.proxy = old_proxy;
        }
        *self = fresh;
    }

    /// Auto-discover installed Android browser UIDs when `https_uids` is empty and
    /// the user has not manually customized it yet (`!https_uids_customized`).
    /// Returns the list of `(package, uid)` pairs discovered.
    pub fn auto_populate_browser_uids(&mut self) -> Vec<(String, u32)> {
        if !self.https_uids.is_empty() || self.https_uids_customized {
            return Vec::new();
        }
        let found = discover_default_browser_uids();
        if found.is_empty() {
            return found;
        }
        self.https_uids = found.iter().map(|(_, uid)| *uid).collect();
        self.https_mitm_enabled = true;
        let _ = self.save();
        found
    }
}

/// Curated list of verified Android browsers for safe HTTPS MITM filtering
/// (aligned with BlockAds `assets/preset/browsers.txt` + popular Android browsers).
pub const DEFAULT_BROWSER_PACKAGES: &[&str] = &[
    "com.android.chrome",
    "com.chrome.beta",
    "com.chrome.canary",
    "com.chrome.dev",
    "org.chromium.chrome",
    "com.google.android.apps.searchlite",
    "com.brave.browser",
    "com.brave.browser_beta",
    "com.brave.browser_nightly",
    "com.microsoft.emmx",
    "com.microsoft.emmx.canary",
    "com.microsoft.emmx.beta",
    "com.microsoft.emmx.dev",
    "org.mozilla.firefox",
    "org.mozilla.firefox_beta",
    "org.mozilla.fenix",
    "org.mozilla.fenix.nightly",
    "org.mozilla.fennec",
    "org.mozilla.fennec_fdroid",
    "cn.mozilla.firefox",
    "org.ironfoxoss.ironfox",
    "io.github.forkmaintainers.iceraven",
    "com.sec.android.app.sbrowser",
    "com.sec.android.app.sbrowser.beta",
    "com.opera.browser",
    "com.opera.browser.beta",
    "com.opera.mini.native",
    "com.opera.touch",
    "com.duckduckgo.mobile.android",
    "com.kiwibrowser.browser",
    "com.vivaldi.browser",
    "com.vivaldi.browser.snapshot",
    "org.bromite.bromite",
    "org.cromite.cromite",
    "app.vanadium.browser",
    "net.quetta.browser",
    "mark.via.gp",
    "mark.via",
    "acr.browser.barebones",
    "acr.browser.lightning",
    "acr.browser.lightningpro",
    "com.yandex.browser",
    "com.yandex.browser.alpha",
    "com.yandex.browser.beta",
    "com.yandex.browser.lite",
    "com.huawei.browser",
    "com.mi.globalbrowser",
    "com.coloros.browser",
    "com.heytap.browser",
    "com.vivo.browser",
    "org.torproject.torbrowser",
    "org.torproject.torbrowser_alpha",
    "jp.co.fenrir.android.sleipnir",
    "jp.hazuki.yuzubrowser",
    "com.fevdev.nakedbrowser",
    "com.fevdev.nakedbrowserpro",
    "com.ghostery.android.ghostery",
    "com.hsv.freeadblockerbrowser",
    "org.adblockplus.browser",
    "com.UCMobile.intl",
    "com.soul.browser",
];

pub fn discover_default_browser_uids() -> Vec<(String, u32)> {
    let mut query_pkgs: Vec<String> = Vec::new();
    if let Ok(out) = std::process::Command::new("cmd")
        .args([
            "package",
            "query-activities",
            "--brief",
            "-a",
            "android.intent.action.VIEW",
            "-d",
            "https://example.com",
        ])
        .output()
    {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let t = line.trim();
                if let Some((pkg, _act)) = t.split_once('/') {
                    if !pkg.is_empty() && pkg.contains('.') && !pkg.contains(' ') {
                        query_pkgs.push(pkg.to_string());
                    }
                }
            }
        }
    }

    let pm_out = match std::process::Command::new("pm")
        .args(["list", "packages", "-U"])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return Vec::new(),
    };

    match_browser_uids(&pm_out, &query_pkgs)
}

fn match_browser_uids(pm_list_output: &str, extra_pkgs: &[String]) -> Vec<(String, u32)> {
    let mut seen_uids = std::collections::HashSet::new();
    let mut found: Vec<(String, u32)> = Vec::new();

    for line in pm_list_output.lines() {
        let mut pkg = None;
        let mut uid = None;
        for tok in line.split_whitespace() {
            if let Some(p) = tok.strip_prefix("package:") {
                pkg = Some(p);
            } else if let Some(u) = tok.strip_prefix("uid:") {
                uid = u.split(',').next().and_then(|s| s.parse::<u32>().ok());
            }
        }
        if let (Some(p), Some(u)) = (pkg, uid) {
            let is_known = DEFAULT_BROWSER_PACKAGES.contains(&p)
                || extra_pkgs.iter().any(|ep| ep == p);
            if is_known && seen_uids.insert(u) {
                found.push((p.to_string(), u));
            }
        }
    }
    found.sort_by_key(|(_, u)| *u);
    found
}

pub const DEFAULT_MODULE_PROP_PATH: &str = "/data/adb/modules/ihateads/module.prop";
pub const DEFAULT_MODULES_UPDATE_PROP_PATH: &str = "/data/adb/modules_update/ihateads/module.prop";

pub fn module_prop_path() -> PathBuf {
    if let Ok(p) = std::env::var("IHATEADS_MODULE_PROP") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(DEFAULT_MODULE_PROP_PATH)
}

/// Update ONLY the `description=` line of `module.prop` with live daemon status,
/// preserving all other lines verbatim. Also updates `/data/adb/modules_update/ihateads/module.prop`
/// if it exists (KernelSU Manager reads `modules_update` after an in-app update until reboot).
pub fn update_module_prop_status(
    running: bool,
    enabled: bool,
    https_mitm: bool,
    total_rules: usize,
    rss_kb: u64,
) {
    let path = module_prop_path();
    let _ = update_module_prop_status_at(&path, running, enabled, https_mitm, total_rules, rss_kb);
    if std::env::var("IHATEADS_MODULE_PROP")
        .map(|v| v.trim().is_empty())
        .unwrap_or(true)
    {
        let upd_path = Path::new(DEFAULT_MODULES_UPDATE_PROP_PATH);
        if upd_path.is_file() {
            let _ = update_module_prop_status_at(
                upd_path,
                running,
                enabled,
                https_mitm,
                total_rules,
                rss_kb,
            );
        }
    }
}

pub fn update_module_prop_status_at(
    path: &Path,
    running: bool,
    enabled: bool,
    https_mitm: bool,
    total_rules: usize,
    rss_kb: u64,
) -> io::Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let raw = std::fs::read_to_string(path)?;
    let desc_line = format_module_description(running, enabled, https_mitm, total_rules, rss_kb);

    let mut out = String::with_capacity(raw.len() + 64);
    let mut replaced = false;
    for line in raw.lines() {
        if line.starts_with("description=") {
            out.push_str(&desc_line);
            out.push('\n');
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        out.push_str(&desc_line);
        out.push('\n');
    }

    let tmp = path.with_extension("prop.tmp");
    if std::fs::write(&tmp, &out).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(path, out)
}

fn format_module_description(
    running: bool,
    enabled: bool,
    https_mitm: bool,
    total_rules: usize,
    rss_kb: u64,
) -> String {
    let rss_mb = (rss_kb + 512) / 1024;
    let blocked = crate::stats::LIVE_BLOCKED.load(std::sync::atomic::Ordering::Relaxed);
    let fmt_k = |n: u64| -> String {
        if n >= 1_000_000 {
            format!("{:.1}M", (n as f64) / 1_000_000.0)
        } else if n >= 1000 {
            format!("{}k", (n + 500) / 1000)
        } else {
            n.to_string()
        }
    };
    let blocked_part = if blocked > 0 {
        format!("{} blocked • ", fmt_k(blocked))
    } else {
        String::new()
    };
    if !running {
        "description=[🔴 Stopped] Daemon stopped | Ultra-lightweight Rust AdBlocker with WebUI"
            .to_string()
    } else if !enabled {
        format!(
            "description=[⏸️ Paused] Protection paused • {}{}MB RAM | Ultra-lightweight Rust AdBlocker with WebUI",
            blocked_part, rss_mb
        )
    } else {
        let mode = if https_mitm { "DNS+HTTPS" } else { "DNS" };
        let rules_str = if total_rules >= 1_000_000 {
            format!("{:.1}M", (total_rules as f64) / 1_000_000.0)
        } else if total_rules >= 1000 {
            format!("{}k", (total_rules + 500) / 1000)
        } else {
            total_rules.to_string()
        };
        format!(
            "description=[🟢 Running] {} • {}{} rules • {}MB RAM | Ultra-lightweight Rust AdBlocker with WebUI",
            mode, blocked_part, rules_str, rss_mb
        )
    }
}

pub fn read_tuning_status() -> TuningStatus {
    let avail = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default();
    let bbr_available = avail.split_whitespace().any(|w| w == "bbr");
    let congestion_control = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let tcp_fastopen = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_fastopen")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    TuningStatus {
        bbr_available,
        congestion_control,
        tcp_fastopen,
    }
}

/// Apply safe kernel TCP/network sysctl tuning when running as root (`uid 0`).
/// Silently skips unsupported sysctls without failing.
pub fn apply_network_tuning(t: &TuningConfig) -> TuningStatus {
    if unsafe { libc::geteuid() } != 0 {
        return read_tuning_status();
    }
    let avail = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default();
    let bbr_available = avail.split_whitespace().any(|w| w == "bbr");

    // Leave stock pfifo_fast (if previously set to fq_codel, restore pfifo_fast so
    // Qualcomm 5G HARQ jitter doesn't drop forwarded hotspot packets).
    if std::fs::read_to_string("/proc/sys/net/core/default_qdisc")
        .map(|s| s.trim() == "fq_codel")
        .unwrap_or(false)
    {
        let _ = std::fs::write("/proc/sys/net/core/default_qdisc", "pfifo_fast");
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for ent in entries.flatten() {
                if let Some(dev) = ent.file_name().to_str() {
                    if dev.starts_with("rmnet_data") {
                        let _ = std::process::Command::new("tc")
                            .args(["qdisc", "replace", "dev", dev, "root", "pfifo_fast"])
                            .output();
                    }
                }
            }
        }
    }

    if t.tcp_bbr && bbr_available {
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_congestion_control", "bbr");
    } else {
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_congestion_control", "cubic");
    }

    let _ = std::fs::write(
        "/proc/sys/net/ipv4/tcp_fastopen",
        if t.tcp_fastopen { "1" } else { "0" },
    );

    // Always keep tcp_low_latency=0, tcp_mtu_probing=0, and tcp_slow_start_after_idle=1
    // for Qualcomm 5G hotspot + CGNAT stability, leaving native rmem/wmem untouched.
    let _ = std::fs::write("/proc/sys/net/ipv4/tcp_low_latency", "0");
    let _ = std::fs::write("/proc/sys/net/ipv4/tcp_mtu_probing", "0");
    let _ = std::fs::write("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "1");

    if t.tcp_low_latency {
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_timestamps", "1");
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_sack", "1");
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_window_scaling", "1");
        let _ = std::fs::write("/proc/sys/net/core/netdev_max_backlog", "4096");
    }

    read_tuning_status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merge_default_lists_preserves_user_entries_without_duplicates() {
        let mut cfg = Config {
            filter_lists: vec![
                FilterList {
                    name: "My Custom AdGuard DNS".to_string(),
                    url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
                        .to_string(),
                    enabled: false, // user explicitly disabled
                    category: String::new(),
                    last_updated: 12345,
                    rule_count: 999,
                },
                FilterList {
                    name: "Custom List".to_string(),
                    url: "https://example.com/custom.txt".to_string(),
                    enabled: true,
                    category: String::new(),
                    last_updated: 0,
                    rule_count: 0,
                },
            ],
            ..Config::default()
        };

        assert!(cfg.merge_default_lists());
        // Second merge is a no-op
        assert!(!cfg.merge_default_lists());

        // Existing entry was preserved untouched
        let adg: Vec<&FilterList> = cfg
            .filter_lists
            .iter()
            .filter(|l| l.url.contains("AdGuardSDNSFilter"))
            .collect();
        assert_eq!(adg.len(), 1);
        assert_eq!(adg[0].name, "My Custom AdGuard DNS");
        assert!(!adg[0].enabled);

        // New defaults (e.g. HaGeZi Multi Normal, AdGuard Mobile Ads) were added
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("hagezi/dns-blocklists@latest/adblock/multi.txt") && l.enabled));
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("filters/11_optimized.txt") && l.enabled));
    }

    #[test]
    fn test_match_browser_uids_and_customized_guard() {
        let pm_out = "\
package:com.android.chrome uid:10189
package:com.brave.browser uid:10431
package:com.example.bank uid:10999
package:org.mozilla.firefox uid:10485
package:com.custom.browser uid:10500
";
        let extra = vec!["com.custom.browser".to_string()];
        let matched = match_browser_uids(pm_out, &extra);
        let pkgs: Vec<&str> = matched.iter().map(|(p, _)| p.as_str()).collect();
        let uids: Vec<u32> = matched.iter().map(|(_, u)| *u).collect();
        assert_eq!(
            pkgs,
            vec![
                "com.android.chrome",
                "com.brave.browser",
                "org.mozilla.firefox",
                "com.custom.browser"
            ]
        );
        assert_eq!(uids, vec![10189, 10431, 10485, 10500]);

        // Guard: when https_uids_customized is true, auto_populate_browser_uids is a no-op
        let mut cfg = Config {
            https_uids: Vec::new(),
            https_uids_customized: true,
            ..Config::default()
        };
        assert!(cfg.auto_populate_browser_uids().is_empty());
        assert!(cfg.https_uids.is_empty());
    }

    #[test]
    fn test_update_module_prop_status_preserves_fields() {
        let tmp = std::env::temp_dir().join("ihateads_test_module.prop");
        let initial = "\
id=ihateads
name=IHateAds
version=v1.0.10
versionCode=110
author=ihateads
description=[⚡ Ready] Ultra-lightweight Rust DNS + HTTPS AdBlocker with WebUI
";
        std::fs::write(&tmp, initial).unwrap();

        update_module_prop_status_at(&tmp, true, true, true, 442_220, 37_888).unwrap();
        let running = std::fs::read_to_string(&tmp).unwrap();
        assert!(running.contains("id=ihateads\n"));
        assert!(running.contains("version=v1.0.10\n"));
        assert!(running.contains("versionCode=110\n"));
        assert!(running.contains(
            "description=[🟢 Running] DNS+HTTPS • 442k rules • 37MB RAM | Ultra-lightweight Rust AdBlocker with WebUI\n"
        ));

        update_module_prop_status_at(&tmp, true, false, true, 442_220, 36_864).unwrap();
        let paused = std::fs::read_to_string(&tmp).unwrap();
        assert!(paused.contains(
            "description=[⏸️ Paused] Protection paused • 36MB RAM | Ultra-lightweight Rust AdBlocker with WebUI\n"
        ));

        update_module_prop_status_at(&tmp, false, true, true, 442_220, 0).unwrap();
        let stopped = std::fs::read_to_string(&tmp).unwrap();
        assert!(stopped.contains(
            "description=[🔴 Stopped] Daemon stopped | Ultra-lightweight Rust AdBlocker with WebUI\n"
        ));
        assert!(stopped.contains("author=ihateads\n"));

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_excluded_uids_and_proxy_deep_merge() {
        let mut cfg = Config::default();
        cfg.proxy.host = "127.0.0.1".to_string();
        cfg.proxy.port = 1080;

        let patch = serde_json::json!({
            "excluded_uids": [10189, 10431],
            "proxy": { "enabled": true, "protocol": "socks5" }
        });
        cfg.merge_json(&patch).unwrap();
        assert_eq!(cfg.excluded_uids, vec![10189, 10431]);
        assert!(cfg.proxy.enabled);
        assert_eq!(cfg.proxy.protocol, "socks5");
        assert_eq!(cfg.proxy.host, "127.0.0.1");
        assert_eq!(cfg.proxy.port, 1080);
    }

    #[test]
    fn test_tuning_defaults_clamping_and_reset() {
        let mut cfg = Config::default();
        assert_eq!(cfg.tuning.wg_mtu, 1420);
        assert!(cfg.tuning.tcp_bbr);
        assert!(cfg.tuning.tcp_fastopen);
        assert!(cfg.tuning.tcp_low_latency);
        assert!(cfg.tuning.block_ipv6_on_v4_vpn);
        assert_eq!(cfg.tuning.dns_timeout_ms, 2500);

        // Out-of-range values clamp cleanly on merge
        let patch = serde_json::json!({
            "tuning": { "wg_mtu": 900, "dns_timeout_ms": 99999, "tcp_bbr": false }
        });
        cfg.merge_json(&patch).unwrap();
        assert_eq!(cfg.tuning.wg_mtu, 1280);
        assert_eq!(cfg.tuning.dns_timeout_ms, 8000);
        assert!(!cfg.tuning.tcp_bbr);
        assert!(cfg.tuning.tcp_fastopen); // untouched by partial merge

        // Reset preserves saved VPN profiles when keep_profiles=true
        cfg.proxy_profiles.push(ProxyProfile {
            id: "us1".to_string(),
            name: "US NordVPN".to_string(),
            ..ProxyProfile::default()
        });
        cfg.active_proxy_id = "us1".to_string();
        cfg.cache_size = 1024;
        cfg.reset_to_defaults(true);
        assert_eq!(cfg.tuning.wg_mtu, 1420);
        assert!(cfg.tuning.tcp_bbr);
        assert_eq!(cfg.cache_size, 4096);
        assert_eq!(cfg.proxy_profiles.len(), 1);
        assert_eq!(cfg.active_proxy_id, "us1");

        cfg.reset_to_defaults(false);
        assert!(cfg.proxy_profiles.is_empty());
        assert!(cfg.strip_tracking_params);
        assert!(cfg.dns_rebinding_protection);
        assert!(!cfg.safe_search_enabled);
        assert_eq!(cfg.userscripts.len(), default_userscripts().len());
    }

    #[test]
    fn test_v1_0_37_firewall_userscripts_and_proxy_modes() {
        let mut cfg = Config {
            userscripts: vec![
                UserScript {
                    id: "yt-shorts-hider".to_string(),
                    name: "YT".to_string(),
                    enabled: true,
                    domains: vec!["youtube.com".to_string()],
                    code: "/* legacy */".to_string(),
                    ..Default::default()
                },
                UserScript {
                    id: "my-custom-script".to_string(),
                    name: "Custom".to_string(),
                    enabled: true,
                    domains: vec!["example.com".to_string()],
                    code: "console.log(1);".to_string(),
                    ..Default::default()
                },
            ],
            ..Config::default()
        };
        assert!(cfg.merge_default_userscripts());
        assert!(!cfg.merge_default_userscripts());
        assert_eq!(cfg.userscripts.len(), default_userscripts().len() + 1);
        assert!(cfg.userscripts.iter().any(|u| u.id == "my-custom-script"));
        assert!(!cfg.userscripts.iter().any(|u| u.id == "yt-shorts-hider"));
        let yt = cfg.userscripts.iter().find(|u| u.id == "youtube-clean").unwrap();
        assert!(yt.enabled);
        assert_eq!(yt.name, "YouTube Shorts & Nag Hider");
        assert!(cfg.userscripts.iter().find(|u| u.id == "ad-space-cleaner").unwrap().enabled);
        let social = cfg.userscripts.iter().find(|u| u.id == "social-web-clean").unwrap();
        assert!(social.domains.iter().any(|d| d == "messenger.com"));

        let patch = serde_json::json!({
            "firewall_rules": [{ "uid": 10189, "block_wifi": true, "block_mobile": false }],
            "gaming_uids": [10555],
            "proxy": { "kill_switch": true, "vpn_mode": "include", "vpn_include_uids": [10189] }
        });
        cfg.merge_json(&patch).unwrap();
        assert_eq!(cfg.firewall_rules.len(), 1);
        assert!(cfg.firewall_rules[0].block_wifi);
        assert!(!cfg.firewall_rules[0].block_mobile);
        assert_eq!(cfg.gaming_uids, vec![10555]);
        assert!(cfg.proxy.kill_switch);
        assert_eq!(cfg.proxy.vpn_mode, "include");
        assert_eq!(cfg.proxy.vpn_include_uids, vec![10189]);

        assert_eq!(cfg.dns_block_mode, "null_ip");
        cfg.merge_json(&serde_json::json!({ "dns_block_mode": "NXDOMAIN" })).unwrap();
        assert_eq!(cfg.dns_block_mode, "nxdomain");
        cfg.merge_json(&serde_json::json!({ "dns_block_mode": "invalid" })).unwrap();
        assert_eq!(cfg.dns_block_mode, "null_ip");
        cfg.merge_json(&serde_json::json!({ "dns_block_mode": "nodata" })).unwrap();
        assert_eq!(cfg.dns_block_mode, "nodata");
        cfg.reset_to_defaults(true);
        assert_eq!(cfg.dns_block_mode, "null_ip");
    }

    #[test]
    fn test_webui_token_is_stable_and_valid() {
        let t1 = webui_token();
        let t2 = webui_token();
        assert_eq!(t1, t2);
        assert_eq!(t1.len(), 32);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
