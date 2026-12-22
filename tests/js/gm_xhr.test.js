// GM_xmlhttpRequest shim: cross-origin requests go to the same-origin daemon endpoint
// (no cookies, script id, binary flag), same-origin requests stay a plain fetch, and the
// response object follows Tampermonkey (status, headers, text / json / blob, onload/onloadend).
// Run: node tests/js/gm_xhr.test.js
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'userscripts.rs'), 'utf8');
const start = src.indexOf('const GM_SHIM: &str = r#"') + 'const GM_SHIM: &str = r#"'.length;
const shim = src.slice(start, src.indexOf('"#;', start));

function sandbox(handler, kv) {
  const calls = [];
  const kvGets = [];
  function XHR() {}
  XHR.prototype.open = function (m, u, a) { this.m = m; this.u = u; this.async = a; };
  XHR.prototype.send = function () { kvGets.push(this.u); if (kv === undefined) { this.status = 0; throw new Error('no xhr'); } this.status = 200; this.responseText = JSON.stringify(kv); };
  const ctx = {
    location: new URL('https://www.tiktok.com/@a/video/1'),
    URL, Response, Blob, AbortController, atob, btoa, escape, unescape, console, setTimeout, clearTimeout, Promise, JSON,
    XMLHttpRequest: XHR,
    sessionStorage: { _m: {}, getItem(k) { return this._m[k] ?? null; }, setItem(k, v) { this._m[k] = String(v); } },
    localStorage: { _m: {}, getItem(k) { return this._m[k] ?? null; }, setItem(k, v) { this._m[k] = String(v); if (!this._k.includes(k)) this._k.push(k); }, removeItem(k) { delete this._m[k]; this._k = this._k.filter((x) => x !== k); }, _k: [], key(i) { return this._k[i] ?? null; }, get length() { return this._k.length; } },
    document: { createElement: () => ({ style: {}, click() {}, remove() {} }), head: { appendChild() {} }, documentElement: { appendChild() {} }, body: { appendChild() {} } },
    fetch: async (u, init) => { calls.push({ u, init }); return handler(u, init); },
  };
  ctx.window = ctx;
  vm.createContext(ctx);
  vm.runInContext("var __P='iha_gm_t_',__ID='demo-script',__RES={};\n" + shim, ctx);
  return { ctx, calls, kvGets };
}

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');

(async () => {
  // Cross-origin JSON through the daemon endpoint.
  const a = sandbox(async () => new Response('{"ok":1}', { status: 200, headers: { 'X-Iha-Status': '201', 'X-Iha-Status-Text': 'Created', 'X-Iha-Final-Url': 'https://api.tikwm.com/x', 'X-Iha-Headers': b64('content-type: application/json\r\n') } }));
  let got = null, ended = 0;
  a.ctx.GM_xmlhttpRequest({ url: 'https://api.tikwm.com/x?y=1', method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: 'a' }, data: '{"q":1}', responseType: 'json', onload: (x) => { got = x; }, onloadend: () => { ended++; } });
  await sleep(50);
  const c0 = a.calls[0];
  check('cross-origin goes to the same-origin endpoint', c0 && c0.u === '/__ihateads_us__/xhr', c0 && c0.u);
  check('no browser cookies on the endpoint call', c0 && c0.init.credentials === 'omit');
  const env = c0 ? JSON.parse(c0.init.body) : {};
  check('envelope carries script id, url, method, data', env.id === 'demo-script' && env.url === 'https://api.tikwm.com/x?y=1' && env.method === 'POST' && env.data === '{"q":1}' && env.big === false, JSON.stringify(env));
  check('response status / final URL / headers', got && got.status === 201 && got.statusText === 'Created' && got.finalUrl === 'https://api.tikwm.com/x' && /content-type: application\/json/.test(got.responseHeaders), JSON.stringify(got));
  check('responseType json parsed', got && got.response && got.response.ok === 1);
  check('onloadend once', ended === 1, String(ended));

  // Binary response asks for the big slot and returns a typed Blob.
  const b = sandbox(async () => new Response(Buffer.from([1, 2, 3]), { status: 200, headers: { 'X-Iha-Status': '200', 'X-Iha-Headers': b64('Content-Type: video/mp4\r\n') } }));
  let blob = null;
  b.ctx.GM_xmlhttpRequest({ url: 'https://v16.tiktokcdn.com/v.mp4', responseType: 'blob', onload: (x) => { blob = x.response; } });
  await sleep(50);
  check('binary request sets big', JSON.parse(b.calls[0].init.body).big === true);
  check('blob response with its type', blob && blob.size === 3 && blob.type === 'video/mp4', blob && `${blob.size} ${blob.type}`);

  // Daemon refusal is an onerror with its message.
  const c = sandbox(async () => new Response('{"ok":false,"error":"example.com is not in the script\'s @connect list"}', { status: 403 }));
  let err = null;
  c.ctx.GM_xmlhttpRequest({ url: 'https://example.com/', onerror: (x) => { err = x; } });
  await sleep(50);
  check('refusal reaches onerror', err && err.status === 0 && /@connect/.test(err.error), JSON.stringify(err));

  // Same-origin stays a direct fetch with the page's cookies.
  const d = sandbox(async () => new Response('hi', { status: 200 }));
  let txt = null;
  d.ctx.GM_xmlhttpRequest({ url: '/api/item', onload: (x) => { txt = x.responseText; } });
  await sleep(50);
  check('same-origin is a direct fetch', d.calls[0].u === 'https://www.tiktok.com/api/item' && d.calls[0].init.credentials === 'include');
  check('same-origin text', txt === 'hi');

  // GM.xmlHttpRequest promise form.
  const e = sandbox(async () => new Response('ok', { status: 200, headers: { 'X-Iha-Status': '200' } }));
  const r = await e.ctx.GM.xmlHttpRequest({ url: 'https://api.tikwm.com/' });
  check('GM.xmlHttpRequest resolves', r && r.responseText === 'ok');

  // Timeout fires ontimeout, never onload.
  const f = sandbox((u, init) => new Promise((res, rej) => { init.signal.addEventListener('abort', () => { const er = new Error('aborted'); er.name = 'AbortError'; rej(er); }); }));
  let to = 0, ol = 0;
  f.ctx.GM_xmlhttpRequest({ url: 'https://api.tikwm.com/', timeout: 30, ontimeout: () => { to++; }, onload: () => { ol++; } });
  await sleep(120);
  check('timeout', to === 1 && ol === 0, `${to} ${ol}`);

  // Shared values: loaded once from the daemon, written back in one batched POST.
  const g = sandbox(async () => new Response('{"ok":true}', { status: 200 }), { seen: 3, cfg: { a: 1 } });
  check('value from daemon store', g.ctx.GM_getValue('seen') === 3 && g.ctx.GM_getValue('nope', 'd') === 'd');
  check('store loaded once', g.kvGets.length === 1 && g.kvGets[0] === '/__ihateads_us__/kv?id=demo-script', JSON.stringify(g.kvGets));
  const cfg = g.ctx.GM_getValue('cfg'); cfg.a = 9;
  check('returned objects are copies', g.ctx.GM_getValue('cfg').a === 1);
  let changed = null;
  g.ctx.GM_addValueChangeListener('seen', (k, o, n, remote) => { changed = [k, o, n, remote]; });
  g.ctx.GM_setValue('seen', 4); g.ctx.GM_setValue('x', 'y'); g.ctx.GM_deleteValue('cfg');
  check('listener fires', changed && changed[0] === 'seen' && changed[1] === 3 && changed[2] === 4 && changed[3] === false, JSON.stringify(changed));
  check('listValues', JSON.stringify(g.ctx.GM_listValues().sort()) === '["seen","x"]', JSON.stringify(g.ctx.GM_listValues()));
  await sleep(20);
  const posts = g.calls.filter((c) => c.u === '/__ihateads_us__/kv');
  const pb = posts[0] ? JSON.parse(posts[0].init.body) : {};
  check('one batched POST without cookies', posts.length === 1 && posts[0].init.credentials === 'omit' && pb.id === 'demo-script' && pb.set.seen === 4 && pb.set.x === 'y' && pb.del[0] === 'cfg', JSON.stringify(pb));
  const gv = await g.ctx.GM.getValue('seen');
  check('GM.getValue promise', gv === 4);

  // Daemon store unreachable: falls back to the page's storage, values still work.
  const h = sandbox(async () => new Response('', { status: 200 }));
  h.ctx.GM_setValue('k', { v: 1 });
  check('fallback storage', h.ctx.GM_getValue('k').v === 1 && h.ctx.localStorage.getItem('iha_gm_t_k') === '{"v":1}');

  // Other GM functions.
  const t = g.ctx.GM_openInTab('https://example.com/');
  check('GM_openInTab returns a tab object', t && typeof t.close === 'function');
  g.ctx.GM_saveTab({ a: 1 });
  check('GM_getTab / saveTab', g.ctx.GM_getTab().a === 1);
  let ck = null; g.ctx.GM_cookie.list({}, (r, e) => { ck = e; });
  check('GM_cookie is refused', ck instanceof Error || (ck && ck.message === 'not supported'));

  console.log(failed ? `${failed} FAILED` : 'all passed');
  process.exit(failed ? 1 : 0);
})();
