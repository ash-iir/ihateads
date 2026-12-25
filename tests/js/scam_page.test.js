// Scam warning page setting (Settings → Shields): on by default, follows the config, saves.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const read = file => fs.readFileSync(path.join(__dirname, '../../module/webroot', file), 'utf8');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const issues = [];
const check = (name, ok) => { console.log(ok ? 'ok' : 'FAIL', name); if (!ok) issues.push(name); };

async function boot(cfgExtra) {
  const { window: w } = new JSDOM(read('index.html'), {
    url: 'https://mui.kernelsu.org/', runScripts: 'outside-only', pretendToBeVisual: true
  });
  const posts = [];
  let config = Object.assign({ filter_lists: [], proxy: {}, userscripts: [], firewall_rules: [] }, cfgExtra);
  const status = Object.assign({ enabled: true, rules: {}, web_filter: {}, lists_update: {}, proxy: {} }, cfgExtra);
  w.scrollTo = () => {};
  w.__WEBUI_TOKEN = 'fixture';
  w.ResizeObserver = class { observe() {} };
  w.fetch = async (url, opts = {}) => {
    const u = new URL(url);
    let data = {};
    if (u.pathname === '/api/config' && opts.method === 'POST') {
      const body = JSON.parse(opts.body);
      posts.push(body);
      config = Object.assign({}, config, body);
      data = { ok: true, config };
    } else if (u.pathname === '/api/config') data = config;
    else if (u.pathname === '/api/status') data = status;
    else if (u.pathname === '/api/apps') data = { apps: [] };
    else if (u.pathname === '/api/stats') data = { hourly: [] };
    else if (u.pathname === '/api/logs') data = { logs: [], apps: {} };
    return { ok: true, status: 200, json: async () => data };
  };
  w.eval(read('app.js'));
  await wait(250);
  return { w, posts };
}

(async () => {
  try {
    const html = read('index.html');
    const shields = html.slice(html.indexOf('id="sheet-shields"'), html.indexOf('id="settings-element-picker-toggle"'));
    check('row lives in the Shields sheet', shields.includes('id="settings-scam-page-toggle"'));
    check('row sits right after cookie auto-reject',
      shields.indexOf('settings-cookie-reject-toggle') < shields.indexOf('settings-scam-page-toggle') &&
      shields.indexOf('settings-scam-page-toggle') < shields.indexOf('settings-tracking-toggle'));
    check('switch is on in the markup (default on)', /id="settings-scam-page-toggle" checked/.test(html));

    // Config from before 1.0.150 has no key: shown on.
    let { w, posts } = await boot({});
    const sw = () => w.document.getElementById('settings-scam-page-toggle');
    check('missing key shows on', sw().checked === true);
    check('shields pill counts six switches', /total: 6 \}/.test(read('app.js')) && /shieldsOn\}\/6\)/.test(read('app.js')));
    sw().checked = false;
    sw().dispatchEvent(new w.Event('change', { bubbles: true }));
    await wait(60);
    check('turning off saves scam_warning_page:false', posts.some(p => p.scam_warning_page === false));
    sw().checked = true;
    sw().dispatchEvent(new w.Event('change', { bubbles: true }));
    await wait(60);
    check('turning on saves scam_warning_page:true', posts.at(-1).scam_warning_page === true);
    w.close();

    // Saved off: shown off.
    ({ w } = await boot({ scam_warning_page: false }));
    check('saved off shows off', w.document.getElementById('settings-scam-page-toggle').checked === false);
    w.close();

    // Every locale has the strings.
    const keys = ['Scam warning page', 'Shows a warning page instead of an error when a browser opens a site on a scam or phishing list.',
      'Toggle Scam warning page', 'Scam warning page enabled', 'Scam warning page disabled'];
    const dir = path.join(__dirname, '../../module/webroot/locales');
    for (const f of fs.readdirSync(dir).filter(f => f.endsWith('.js'))) {
      const src = fs.readFileSync(path.join(dir, f), 'utf8');
      check(`${f} has all strings`, keys.every(k => src.includes(JSON.stringify(k) + ':')));
    }
    // Backup puts the setting with the other blocking rules.
    check('backup part rules has the key', /rules:\s*\[[^\]]*'scam_warning_page'/.test(read('app.js')));
  } catch (err) {
    console.log('FAIL exception', err && err.stack);
    issues.push('exception');
  }
  assert.equal(issues.length, 0, issues.join(', '));
  process.exit(0);
})();
