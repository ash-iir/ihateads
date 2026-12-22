// Userscript shim: error reports go to the same-origin /__ihateads_us__/err endpoint (no
// cookies, query strings stripped, at most 10 per page), and GM_addElement uses the
// `ihateads-us` Trusted Types policy for script text / src on Trusted Types pages.
// Run: node tests/js/us_errors.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };

const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'userscripts.rs'), 'utf8');
const start = src.indexOf('const GM_SHIM: &str = r#"') + 'const GM_SHIM: &str = r#"'.length;
const shim = src.slice(start, src.indexOf('"#;', start));

function sandbox(withTT) {
  const posts = [];
  const listeners = {};
  const policies = [];
  const appended = [];
  const ctx = {
    location: new URL('https://github.com/a/b?tab=1'), URL, console, setTimeout, clearTimeout, Promise, JSON, Blob,
    localStorage: { length: 0, key() { return null; } }, sessionStorage: { getItem() { return null; }, setItem() {} },
    addEventListener(t, f) { (listeners[t] = listeners[t] || []).push(f); },
    fetch: (u, init) => { posts.push({ u, init }); return Promise.resolve({}); },
    __ihateadsUS: {},
    document: {
      createElement: (t) => ({ tagName: t, style: {}, click() {}, remove() {}, setAttribute(k, v) { this[k] = v; } }),
      head: { appendChild(e) { appended.push(e); } }, documentElement: { appendChild(e) { appended.push(e); } }, body: { appendChild(e) { appended.push(e); } },
    },
  };
  if (withTT) ctx.trustedTypes = { createPolicy(name, r) { if (policies.includes(name)) throw new Error('dup'); policies.push(name); return { createScript: (s) => ({ tt: 'script', s: r.createScript(s) }), createHTML: (s) => ({ tt: 'html', s: r.createHTML(s) }), createScriptURL: (s) => ({ tt: 'url', s: r.createScriptURL(s) }) }; } };
  ctx.window = ctx;
  vm.createContext(ctx);
  const run = (id) => vm.runInContext(`(function(){var __P='iha_gm_${id}_',__ID='${id}',__RES={};\n${shim}\nthis.api={report:__ihaReport,addElement:GM_addElement,TT:__TT,download:GM_download};}).call(this);`, ctx);
  return { ctx, posts, listeners, policies, appended, run };
}

(async () => {
  const s = sandbox(true);
  s.run('demo');
  const api = s.ctx.api;
  api.report(new Error('boom at https://github.com/x?token=secret'));
  check('report POSTs to the err endpoint', s.posts.length === 1 && s.posts[0].u === '/__ihateads_us__/err' && s.posts[0].init.method === 'POST');
  check('report sends no cookies', s.posts[0].init.credentials === 'omit');
  const body = JSON.parse(s.posts[0].init.body);
  check('report carries script id + message', body.id === 'demo' && /boom/.test(body.message));
  check('query strings are stripped', !/secret|token=/.test(body.message), body.message);
  for (let i = 0; i < 20; i++) api.report('x' + i);
  check('at most 10 reports per page and script', s.posts.length === 10, String(s.posts.length));
  // window error events from this script's own file are reported, others are not
  const before = s.posts.length;
  const s2 = sandbox(true); s2.run('other');
  s2.listeners.error.forEach((f) => f({ filename: 'https://github.com/__ihateads_us__/other.js?v=1.w8', error: new Error('late') }));
  s2.listeners.error.forEach((f) => f({ filename: 'https://github.com/app.js', error: new Error('page') }));
  check('own uncaught errors reported, page errors ignored', s2.posts.length === 1 && /late/.test(JSON.parse(s2.posts[0].init.body).message));
  check('first count unchanged', s.posts.length === before);
  // Trusted Types: one shared policy, used for script text and src
  check('policy created once as ihateads-us', s.policies.length === 1 && s.policies[0] === 'ihateads-us');
  s.run('second');
  check('second script reuses the policy (no duplicate error)', s.policies.length === 1 && s.ctx.api.TT === api.TT && !!api.TT);
  const el = api.addElement('script', { textContent: 'window.x=1', src: 'https://cdn/x.js' });
  check('script text goes through the policy', el.textContent && el.textContent.tt === 'script' && el.textContent.s === 'window.x=1');
  check('script src goes through the policy', el.src && el.src.tt === 'url');
  const st = api.addElement('style', { textContent: 'a{}' });
  check('style text stays a plain string', st.textContent === 'a{}');
  // no Trusted Types: plain strings
  const n = sandbox(false); n.run('plain');
  const el2 = n.ctx.api.addElement('script', { textContent: 'y=1' });
  check('without Trusted Types script text is a plain string', el2.textContent === 'y=1' && n.ctx.api.TT === null);
  // GM_download: https files go to the daemon's Download-folder endpoint first
  const d = sandbox(false); d.run('dl');
  d.ctx.fetch = (u, init) => { d.posts.push({ u, init }); return Promise.resolve({ json: () => Promise.resolve({ ok: true, name: 'v.mp4', bytes: 5 }) }); };
  let got = null;
  d.ctx.api.download({ url: '/media/v.mp4', name: 'v.mp4', headers: { Referer: 'https://github.com/' }, onload: (x) => { got = x; } });
  await new Promise((r) => setTimeout(r, 10));
  const dlBody = d.posts[0] && JSON.parse(d.posts[0].init.body);
  check('GM_download posts to /__ihateads_us__/dl without cookies', d.posts[0].u === '/__ihateads_us__/dl' && d.posts[0].init.credentials === 'omit');
  check('GM_download sends absolute url, name, headers, id', dlBody.url === 'https://github.com/media/v.mp4' && dlBody.name === 'v.mp4' && dlBody.id === 'dl' && dlBody.headers[0][0] === 'Referer');
  check('GM_download onload gets the saved name', got && got.name === 'v.mp4');
  // daemon refuses (e.g. file type): falls back to the browser download path
  const f = sandbox(false); f.run('dl2');
  f.ctx.fetch = (u, init) => { f.posts.push({ u, init }); return Promise.resolve({ json: () => Promise.resolve({ ok: false, error: 'file type not allowed' }) }); };
  f.ctx.api.download({ url: '/file.bin', name: 'file.bin' });
  await new Promise((r) => setTimeout(r, 10));
  check('refused download falls back to the browser', f.posts.length === 1 && f.appended.length === 1 && f.appended[0].download === 'file.bin');
  console.log(failed ? `${failed} FAILED` : 'all userscript error/TT checks passed');
  process.exit(failed ? 1 : 0);
})();
