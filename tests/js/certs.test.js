// WebUI "Certificates" page (v1.0.127): its place in Settings -> Protection, the warning, the
// custom CA list (details, remove), adding a file / paste with preview, password and non-CA
// confirmation, the "Trust user certificates" switch, Apply now, and translations.
// Run: npm i --no-save jsdom@24 && node tests/js/certs.test.js
'use strict';
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const path = require('path');
const P = path.join(__dirname, '..', '..', 'module', 'webroot') + '/';

let failed = 0;
const check = (n, c, extra) => { console.log(`${c ? 'ok  ' : 'FAIL'} ${n}${!c && extra ? ' -> ' + extra : ''}`); if (!c) failed++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const NOW = Math.floor(new Date(2026, 11, 20, 1, 0, 0).getTime() / 1000);

const CA = {
  file: 'dca42597.0', hash: 'dca42597', name: 'Test Root A', subject: 'C=US, O=Lab, CN=Test Root A', issuer: 'C=US, O=Lab, CN=Test Root A',
  not_before: NOW - 86400, not_after: NOW + 3650 * 86400, expired: false, sha256: 'AA:BB', serial: '01',
  is_ca: true, has_basic_constraints: true, self_signed: true, trusted_now: true,
};
const USER = { ...CA, file: '94bbfafb.0', hash: '94bbfafb', name: 'Proxy Tool CA', user: 0, trusted_now: false };

function status(over = {}) {
  return {
    ok: true, trust_user_certs: false, system_ca_trust: true, ca_trust_effective: true,
    custom: [CA], user: [USER], injected: ['dca42597.0'], applying: false, last_apply: { at: NOW - 60, ok: true }, max_custom: 64,
    ...over,
  };
}

async function boot(lang = 'en') {
  const html = fs.readFileSync(P + 'index.html', 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://mui.kernelsu.org/', virtualConsole: new VirtualConsole() });
  const w = dom.window;
  if (w.document.readyState !== 'complete') await new Promise((r) => w.addEventListener('load', r));
  Object.defineProperty(w.navigator, 'languages', { value: [lang], configurable: true });
  w.__WEBUI_TOKEN = 'test-token';
  const srv = { cfg: { enabled: true, trust_user_certs: false, filter_lists: [], custom_block: [], custom_allow: [] }, st: status(), posts: [], confirms: [] };
  w.confirm = (msg) => { srv.confirms.push(msg); return true; };
  w.fetch = async (url, init = {}) => {
    const u = new URL(url, 'http://127.0.0.1:15380');
    const method = (init.method || 'GET').toUpperCase();
    const body = method === 'POST' && init.body ? JSON.parse(init.body) : {};
    if (method === 'POST') srv.posts.push({ path: u.pathname, body });
    let code = 200;
    let data = { ok: true };
    if (u.pathname === '/api/config' && method === 'GET') data = srv.cfg;
    else if (u.pathname === '/api/config') { Object.assign(srv.cfg, body); srv.st.trust_user_certs = !!srv.cfg.trust_user_certs; data = { ok: true, config: srv.cfg }; }
    else if (u.pathname === '/api/certs') data = srv.st;
    else if (u.pathname === '/api/certs/preview') {
      if (body.b64 && !body.password) { code = 422; data = { ok: false, code: 'needs_password', error: 'this file is protected by a password' }; }
      else if (body.text === 'junk') { code = 422; data = { ok: false, code: 'invalid', error: 'not a valid certificate: no certificate' }; }
      else if (body.text === 'leaf') data = { ok: true, format: 'pem', certs: [{ ...CA, name: 'leaf.example', is_ca: false, self_signed: false, already_installed: false }], skipped_non_ca: 0, needs_confirm_non_ca: true };
      else data = { ok: true, format: body.b64 ? 'pkcs12' : 'pem', certs: [{ ...CA, name: 'New Root', file: undefined, already_installed: false }], skipped_non_ca: body.b64 ? 1 : 0, needs_confirm_non_ca: false };
    } else if (u.pathname === '/api/certs/install') {
      data = { ok: true, added: 1, installed: [{ file: 'abcd1234.0', name: 'New Root', already_installed: false }] };
      srv.st = status({ custom: [CA, { ...CA, file: 'abcd1234.0', name: 'New Root', trusted_now: false }], applying: true });
    } else if (u.pathname === '/api/certs/remove') {
      srv.st = status({ custom: [] });
    }
    return { ok: code < 400, status: code, json: async () => data, text: async () => JSON.stringify(data) };
  };
  for (const f of ['locales/en.js', ...(lang === 'en' ? [] : ['locales/' + lang + '.js']), 'i18n.js']) w.eval(fs.readFileSync(P + f, 'utf8'));
  w.eval('window.I18N && I18N.init();');
  w.eval(`(function(){const R=Date;const fixed=${NOW * 1000};class D extends R{constructor(...a){if(a.length===0){super(fixed);}else{super(...a);}} static now(){return fixed;}};window.Date=D;})();`);
  try { w.eval(fs.readFileSync(P + 'app.js', 'utf8')); } catch (e) { console.log('app.js err', e.message); }
  await sleep(300);
  return { w, d: w.document, srv };
}

(async () => {
  let { w, d, srv } = await boot('en');
  // 1) Place: a row in Settings -> Protection, right after HTTPS Filtering, opening its own sheet.
  const labels = [...d.querySelectorAll('#tab-settings .cat-section-label')];
  const prot = labels.find((l) => l.textContent.trim() === 'Protection');
  const group = prot && prot.nextElementSibling;
  const rows = group ? [...group.querySelectorAll('.cat-row')].map((r) => r.dataset.openSheet) : [];
  check('Certificates row in Settings -> Protection, after HTTPS Filtering', rows.indexOf('certs') === rows.indexOf('https') + 1, rows.join(','));
  const sheet = d.getElementById('sheet-certs');
  check('controls live only in the Certificates sheet', !!sheet && !d.querySelector('#tab-settings #certs-user-toggle') && !!sheet.querySelector('#certs-user-toggle'));
  check('warning about trusted CAs is shown first', sheet.firstElementChild.classList.contains('cert-warn') && /read the HTTPS traffic/.test(sheet.firstElementChild.textContent));

  // 2) Row subtitle + open.
  d.querySelector('.nav-btn[data-tab="settings"]').click();
  await sleep(150);
  check('row subtitle counts custom certificates', d.getElementById('certs-summary').textContent === 'Your certificates: 1', d.getElementById('certs-summary').textContent);
  d.getElementById('row-certs').click();
  await sleep(200);
  check('row opens the sheet', !d.getElementById('category-sheet').classList.contains('hidden') && sheet.classList.contains('active'));
  check('sheet title "Certificates"', d.getElementById('category-sheet-title').textContent === 'Certificates');
  const item = d.querySelector('#certs-custom-list .cert-item');
  check('custom CA listed with name + Trusted chip', !!item && /Test Root A/.test(item.textContent) && /Trusted/.test(item.textContent));
  check('details: subject, issuer, expiry, fingerprint', /Subject/.test(item.textContent) && /Valid until/.test(item.textContent) && /AA:BB/.test(item.textContent));
  check('user-store cert listed, not trusted while the switch is off', /Proxy Tool CA/.test(d.getElementById('certs-user-list').textContent) && /Not trusted by apps/.test(d.getElementById('certs-user-list').textContent));
  check('user-store certs have no remove button', !d.querySelector('#certs-user-list [data-cert-remove]'));
  check('system store count', d.getElementById('certs-injected').textContent === '1');

  // 3) Add by paste: invalid -> clear error; valid -> preview -> install.
  d.getElementById('btn-cert-add').click();
  await sleep(50);
  check('add panel opens, add button hides', !d.getElementById('cert-add-panel').classList.contains('hidden') && d.getElementById('btn-cert-add').classList.contains('hidden'));
  d.querySelector('[data-cert-mode="paste"]').click();
  d.getElementById('cert-paste').value = 'junk';
  d.getElementById('btn-cert-check').click();
  await sleep(150);
  check('invalid text: clear error', /not a valid certificate file/.test(d.getElementById('cert-add-error').textContent) && !d.getElementById('cert-add-error').classList.contains('hidden'));
  d.getElementById('cert-paste').value = '-----BEGIN CERTIFICATE-----';
  d.getElementById('cert-paste').dispatchEvent(new w.Event('input'));
  d.getElementById('btn-cert-check').click();
  await sleep(150);
  check('preview shows the certificate', /New Root/.test(d.getElementById('cert-preview').textContent) && /Certificates found: 1 \(PEM\)/.test(d.getElementById('cert-preview').textContent));
  check('button becomes "Trust this certificate"', d.getElementById('btn-cert-check').textContent === 'Trust this certificate');
  d.getElementById('btn-cert-check').click();
  await sleep(200);
  const inst = srv.posts.find((p) => p.path === '/api/certs/install');
  check('install posts the pasted text', !!inst && inst.body.text === '-----BEGIN CERTIFICATE-----' && inst.body.allow_non_ca === false);
  check('new cert listed as Pending, panel closed', /New Root/.test(d.getElementById('certs-custom-list').textContent) && /Pending/.test(d.getElementById('certs-custom-list').textContent) && d.getElementById('cert-add-panel').classList.contains('hidden'));
  check('Apply now shows progress while applying', d.getElementById('btn-certs-apply').disabled && /Applying/.test(d.getElementById('certs-apply-label').textContent));

  // 4) Non-CA certificate: warning + "Add anyway" sends allow_non_ca.
  srv.st = status();
  d.getElementById('btn-cert-add').click();
  d.querySelector('[data-cert-mode="paste"]').click();
  d.getElementById('cert-paste').value = 'leaf';
  d.getElementById('btn-cert-check').click();
  await sleep(150);
  check('non-CA: warning shown', /Not marked as a CA/.test(d.getElementById('cert-preview').textContent));
  check('non-CA: button says "Add anyway"', d.getElementById('btn-cert-check').textContent === 'Add anyway');
  d.getElementById('btn-cert-check').click();
  await sleep(150);
  check('non-CA: install with allow_non_ca', srv.posts.filter((p) => p.path === '/api/certs/install').pop().body.allow_non_ca === true);

  // 5) Upload a PKCS#12 without password -> asks for it.
  d.getElementById('btn-cert-add').click();
  const file = new w.File([new Uint8Array([0x30, 0x82, 0x01, 0x00])], 'client.p12', { type: 'application/x-pkcs12' });
  Object.defineProperty(d.getElementById('cert-file-input'), 'files', { value: [file], configurable: true });
  d.getElementById('cert-file-input').dispatchEvent(new w.Event('change'));
  await sleep(150);
  check('.p12 file shows the password field', !d.getElementById('cert-pass-row').classList.contains('hidden') && d.getElementById('cert-file-name').textContent === 'client.p12');
  d.getElementById('btn-cert-check').click();
  await sleep(150);
  const pv = srv.posts.filter((p) => p.path === '/api/certs/preview').pop();
  check('file sent as base64', pv.body.b64 === 'MIIBAA==');
  check('needs_password -> message', /protected by a password/.test(d.getElementById('cert-add-error').textContent));
  d.getElementById('cert-password').value = 'secret';
  d.getElementById('btn-cert-check').click();
  await sleep(150);
  check('password sent, preview says PKCS#12 + left-out leaf', srv.posts.filter((p) => p.path === '/api/certs/preview').pop().body.password === 'secret' && /PKCS#12/.test(d.getElementById('cert-preview').textContent) && /Left out/.test(d.getElementById('cert-preview').textContent));
  d.getElementById('btn-cert-cancel').click();
  await sleep(50);
  check('cancel closes and clears the panel', d.getElementById('cert-add-panel').classList.contains('hidden') && d.getElementById('cert-password').value === '');

  // 6) Remove (with confirmation).
  d.querySelector('#certs-custom-list [data-cert-remove="dca42597.0"]').click();
  await sleep(150);
  check('remove asks first, then posts the file', srv.confirms.some((m) => /Test Root A/.test(m)) && srv.posts.some((p) => p.path === '/api/certs/remove' && p.body.file === 'dca42597.0'));
  check('empty state after removal', !d.getElementById('certs-custom-empty').classList.contains('hidden'));

  // 7) Trust user certificates switch (confirm) saves the config key; Apply now posts.
  const tg = d.getElementById('certs-user-toggle');
  tg.checked = true;
  tg.dispatchEvent(new w.Event('change'));
  await sleep(200);
  check('switch on: warning confirm + trust_user_certs=true saved', srv.confirms.some((m) => /Android Settings/.test(m)) && srv.posts.some((p) => p.path === '/api/config' && p.body.trust_user_certs === true));
  check('row subtitle mentions trusted user certificates', /User certificates trusted/.test(d.getElementById('certs-summary').textContent));
  srv.st.applying = false;
  d.getElementById('btn-certs-apply').disabled = false;
  d.getElementById('btn-certs-apply').click();
  await sleep(100);
  check('Apply now posts /api/certs/apply', srv.posts.some((p) => p.path === '/api/certs/apply'));
  // v1.0.128: real progress while the run goes through the app namespaces
  srv.st = status({ applying: true, progress: { done: 37, total: 118 } });
  await sleep(1700);
  check('Apply shows namespace progress', /Applying… 37\/118/.test(d.getElementById('certs-last-apply').textContent), d.getElementById('certs-last-apply').textContent);
  // ...and never stays on "Applying…": a run still "applying" long after Apply is shown as failed
  const realNow = w.Date.now;
  w.Date.now = () => realNow() + 200000;
  await sleep(1700);
  check('stuck Apply ends in a failed state', d.getElementById('certs-apply-label').textContent === 'Apply now' && !d.getElementById('btn-certs-apply').disabled && /Failed/.test(d.getElementById('certs-last-apply').textContent), d.getElementById('certs-last-apply').textContent);
  d.getElementById('row-certs').click();
  await sleep(100);
  check('another poll does not restart the same timed-out run', /Failed/.test(d.getElementById('certs-last-apply').textContent));
  w.Date.now = realNow;
  srv.st = status();
  d.getElementById('row-certs').click();
  await sleep(100);
  srv.st = status({ applying: true });
  d.getElementById('row-certs').click();
  await sleep(100);
  check('background Apply starts after idle', d.getElementById('btn-certs-apply').disabled);
  w.Date.now = () => realNow() + 200000;
  d.getElementById('row-certs').click();
  await sleep(100);
  check('background Apply also times out', /Failed/.test(d.getElementById('certs-last-apply').textContent));
  w.Date.now = realNow;
  srv.st = status();
  w.close();

  // 8) Translated (de, ar).
  ({ w, d, srv } = await boot('de'));
  d.querySelector('.nav-btn[data-tab="settings"]').click();
  await sleep(150);
  check('de: row title', /Zertifikate/.test(d.getElementById('row-certs').textContent), d.getElementById('row-certs').textContent);
  d.getElementById('row-certs').click();
  await sleep(150);
  check('de: warning translated', /vertraust/.test(d.querySelector('#sheet-certs .cert-warn').textContent));
  check('de: Apply now translated', d.getElementById('certs-apply-label').textContent === 'Jetzt anwenden');
  w.close();
  ({ w, d, srv } = await boot('ar'));
  d.querySelector('.nav-btn[data-tab="settings"]').click();
  await sleep(150);
  check('ar: RTL + row title', d.documentElement.getAttribute('dir') === 'rtl' && /الشهادات/.test(d.getElementById('row-certs').textContent));
  w.close();

  console.log(failed ? `${failed} check(s) failed` : 'all certificates page checks passed');
  process.exit(failed ? 1 : 0);
})();
