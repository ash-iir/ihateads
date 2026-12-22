// GM_registerMenuCommand / GM_unregisterMenuCommand: one shared on-page menu button for all
// scripts on the page, shown only while a command is registered, built without innerHTML.
// Run: npm i --no-save jsdom@24 && node tests/js/us_menu.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };

const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'userscripts.rs'), 'utf8');
const start = src.indexOf('const GM_SHIM: &str = r#"') + 'const GM_SHIM: &str = r#"'.length;
const shim = src.slice(start, src.indexOf('"#;', start));

const dom = new JSDOM('<!doctype html><html><head></head><body><p>page</p></body></html>', { runScripts: 'outside-only', url: 'https://example.com/' });
const w = dom.window;
w.fetch = () => Promise.resolve({});
w.eval('window.__ihateadsUS={};');
const load = (id) => w.eval(`(function(){var __P='iha_gm_${id}_',__ID='${id}',__RES={};\n${shim}\nwindow['api_${id}']={reg:GM_registerMenuCommand,unreg:GM_unregisterMenuCommand,menu:__ihaMenu};})();`);
load('a');
load('b');
const A = w.api_a, B = w.api_b;
const hosts = () => w.document.querySelectorAll('[data-ihateads="menu"]');
check('no menu button before any command', hosts().length === 0);
let ran = [];
const id1 = A.reg('Download video', (ev) => ran.push('a1'));
const id2 = A.reg('Settings', () => ran.push('a2'));
B.reg('Other script', () => { ran.push('b1'); throw new Error('cb fails'); });
check('one shared menu for all scripts', hosts().length === 1);
const m = A.menu();
check('three commands listed', m.items.length === 3 && m.box.children.length === 3);
check('box hidden until the button is tapped', m.box.style.display === 'none');
m.btn.dispatchEvent(new w.MouseEvent('click', { bubbles: true }));
check('button opens the list', m.box.style.display === 'flex');
m.box.children[0].dispatchEvent(new w.MouseEvent('click', { bubbles: true }));
check('tapping a command runs it and closes the list', ran.join() === 'a1' && m.box.style.display === 'none');
m.box.children[2].dispatchEvent(new w.MouseEvent('click', { bubbles: true }));
check('a throwing command does not break the menu', ran.join() === 'a1,b1' && m.box.children.length === 3);
check('ids are per script', id1 === 1 && id2 === 2);
A.reg('Settings (on)', () => ran.push('a2b'), { id: 'cfg' });
A.reg('Settings (off)', () => ran.push('a2c'), { id: 'cfg' });
check('same id updates instead of adding', m.items.filter((x) => /Settings \(/.test(x.name)).length === 1 && m.items.some((x) => x.name === 'Settings (off)'));
A.unreg('cfg');
A.unreg(id1);
A.unreg(id2);
check('unregister removes only that script\'s command', m.items.length === 1 && m.items[0].name === 'Other script');
B.unreg(1);
check('menu removed when no command is left', hosts().length === 0 && !m.host);
check('page content untouched', w.document.body.querySelector('p').textContent === 'page');
console.log(failed ? `${failed} FAILED` : 'all menu command checks passed');
process.exit(failed ? 1 : 0);
