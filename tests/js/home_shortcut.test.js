// WebUI home-screen shortcut checks (MMRL createShortcut / KernelSU+APatch long-press hint, icon files).
// Run: npm i --no-save jsdom@24 && node tests/js/home_shortcut.test.js
'use strict';
const { JSDOM, VirtualConsole } = require('jsdom'); const fs=require('fs'); const P=require('path').join(__dirname,'..','..','module','webroot')+'/';
async function run(withWx, lang){
  const html=fs.readFileSync(P+'index.html','utf8').replace(/<script src="[^"]+"><\/script>/g,'');
  const dom=new JSDOM(html,{runScripts:'outside-only',pretendToBeVisual:true,url:'https://mui.kernelsu.org/',virtualConsole:new VirtualConsole()});
  const w=dom.window; let created=0;
  if (w.document.readyState !== 'complete') await new Promise((r) => w.addEventListener('load', r));
  Object.defineProperty(w.navigator,'languages',{value:[lang],configurable:true});
  w.fetch=()=>Promise.reject(new Error('offline'));
  if(withWx) w['$ihateads']={createShortcut(){created++;},hasShortcut(){return false;}};
  for(const f of ['locales/en.js','locales/'+lang+'.js','i18n.js']) w.eval(fs.readFileSync(P+f,'utf8'));
  w.eval('window.I18N && I18N.init();');
  try { w.eval(fs.readFileSync(P+'app.js','utf8')); } catch(e){ console.log('app.js err', e.message); }
  await new Promise(r=>setTimeout(r,300));
  const b=w.document.getElementById('btn-home-shortcut'); const h=w.document.getElementById('home-shortcut-hint'); const s=w.document.getElementById('home-shortcut-sub');
  if(withWx) b.click();
  const r={btnHidden:b.classList.contains('hidden'),hintHidden:h.classList.contains('hidden'),subHidden:s.classList.contains('hidden'),created,hint:h.textContent,btn:b.textContent};
  w.close(); return r;
}
let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };
(async () => {
  let r = await run(false, 'en');
  check('no manager shortcut API: button hidden', r.btnHidden, JSON.stringify(r));
  check('no manager shortcut API: long-press hint shown', !r.hintHidden && r.subHidden, JSON.stringify(r));
  r = await run(true, 'en');
  check('MMRL window.$ihateads: button shown, hint hidden', !r.btnHidden && r.hintHidden && !r.subHidden, JSON.stringify(r));
  check('MMRL window.$ihateads: tap calls createShortcut() once', r.created === 1, JSON.stringify(r));
  r = await run(false, 'ur');
  check('hint translated (ur)', r.hint && !/Long-press/.test(r.hint), r.hint);
  const cfg = JSON.parse(fs.readFileSync(P + 'config.mmrl.json', 'utf8'));
  check('config.mmrl.json: title + icon in webroot', cfg.title === 'IHateAds' && fs.existsSync(P + cfg.icon), JSON.stringify(cfg));
  const png = fs.readFileSync(P + 'icon.png');
  check('icon.png is a 512x512 PNG', png.readUInt32BE(16) === 512 && png.readUInt32BE(20) === 512 && png.toString('latin1', 1, 4) === 'PNG');
  for (const prop of ['module.prop', 'module/module.prop']) {
    const t = fs.readFileSync(require('path').join(__dirname, '..', '..', prop), 'utf8');
    check(prop + ': webuiIcon/actionIcon -> webroot/icon.png', /^webuiIcon=webroot\/icon\.png$/m.test(t) && /^actionIcon=webroot\/icon\.png$/m.test(t));
  }
  console.log(failed ? `${failed} check(s) failed` : 'all home shortcut checks passed');
  process.exit(failed ? 1 : 0);
})();
