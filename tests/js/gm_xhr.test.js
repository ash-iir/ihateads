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

function sandbox(handler) {
  const calls = [];
  const ctx = {
    location: new URL('https://www.tiktok.com/@a/video/1'),
    URL, Response, Blob, AbortController, atob, btoa, escape, unescape, console, setTimeout, clearTimeout, Promise, JSON,
    localStorage: { getItem: () => null, setItem() {}, removeItem() {}, key: () => null, length: 0 },
    document: { createElement: () => ({ style: {}, click() {}, remove() {} }), head: { appendChild() {} }, documentElement: { appendChild() {} }, body: { appendChild() {} } },
    fetch: async (u, init) => { calls.push({ u, init }); return handler(u, init); },
  };
  ctx.window = ctx;
  vm.createContext(ctx);
  vm.runInContext("var __P='iha_gm_t_',__ID='demo-script';\n" + shim, ctx);
  return { ctx, calls };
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

  console.log(failed ? `${failed} FAILED` : 'all passed');
  process.exit(failed ? 1 : 0);
})();
