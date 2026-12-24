// Issue #30: with a root bridge, the page never calls the blocking exec(cmd) when the async
// exec(cmd, options, callback) works; the sync form is only a fallback.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const read = file => fs.readFileSync(path.join(__dirname, '../../module/webroot', file), 'utf8');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
async function run(asyncWorks) {
  const { window: w } = new JSDOM(read('index.html'), { url: 'https://mui.kernelsu.org/', runScripts: 'outside-only', pretendToBeVisual: true });
  const calls = { sync: 0, async: [] };
  let seenToken = null;
  w.scrollTo = () => {};
  w.ResizeObserver = class { observe() {} };
  w.ksu = {
    exec(cmd, opts, cb) {
      if (cb === undefined) { calls.sync++; return 'abcdefabcdefabcdefabcdefabcdef12'; }
      if (!asyncWorks) throw new Error('no async exec');
      calls.async.push(cmd);
      setTimeout(() => w[cb] && w[cb](0, cmd.includes('webui_token') ? 'abcdefabcdefabcdefabcdefabcdef12\n' : '', ''), 5);
    },
  };
  w.fetch = async (url, opts = {}) => {
    const h = opts.headers || {};
    seenToken = h['X-WebUI-Token'] || (h.get && h.get('X-WebUI-Token')) || seenToken;
    const u = new URL(url);
    let data = {};
    if (u.pathname === '/api/config') data = { filter_lists: [], userscripts: [], firewall_rules: [], proxy: {} };
    else if (u.pathname === '/api/status') data = { enabled: true, rules: {}, web_filter: {}, lists_update: {}, proxy: {} };
    else if (u.pathname === '/api/logs') data = { logs: [], apps: {} };
    return { ok: true, status: 200, json: async () => data };
  };
  w.eval(read('app.js'));
  await wait(250);
  w.close();
  return { calls, seenToken };
}
(async () => {
  const a = await run(true);
  assert.equal(a.calls.sync, 0, 'no blocking exec when async works');
  assert.ok(a.calls.async.some(c => c.includes('webui_token')), 'token read through async exec');
  assert.equal(a.seenToken, 'abcdefabcdefabcdefabcdefabcdef12');
  const b = await run(false);
  assert.ok(b.calls.sync >= 1, 'sync exec is the fallback');
  assert.equal(b.seenToken, 'abcdefabcdefabcdefabcdefabcdef12');
  console.log('root bridge passed');
})().catch((e) => { console.error(e); process.exit(1); });
