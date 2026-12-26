#!/usr/bin/env node
// Minifies a STAGED copy of module/webroot in place (release workflow and build_module.sh).
// The sources in git stay readable; only the packaged files are minified.
//
//   node minify.js <staged webroot dir>
//
// - *.js  : esbuild, ES2020 output (the WebUI already needs Chrome 80: ?. and ??), no lowering
//           of the source's own syntax, top-level names kept (scripts share window globals).
// - *.css : esbuild, no target (nothing is rewritten for older engines).
// - *.html: whitespace between tags is reduced to one newline and comments are dropped.
//           <script>, <style>, <pre> and <textarea> are kept byte for byte, so the inline
//           script hashes in the Content-Security-Policy stay valid.
// Every output is checked (JS parses, locales keep every string, HTML keeps its tags, ids,
// text and inline scripts); any
// failure exits non-zero so a broken WebUI is never packaged.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const esbuild = require('esbuild');

const root = process.argv[2];
if (!root || !fs.statSync(root, { throwIfNoEntry: false })?.isDirectory()) {
  console.error('usage: minify.js <staged webroot dir>');
  process.exit(2);
}

function walk(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p));
    else if (e.isFile()) out.push(p);
  }
  return out.sort();
}

// ---- HTML -----------------------------------------------------------------------------
const RAW = new Set(['script', 'style', 'pre', 'textarea']);

// Splits HTML into comments, tags (quotes respected), raw-text elements and text.
function tokenize(html) {
  const toks = [];
  let i = 0;
  const n = html.length;
  while (i < n) {
    if (html.startsWith('<!--', i)) {
      const end = html.indexOf('-->', i + 4);
      if (end < 0) throw new Error('unterminated comment at ' + i);
      toks.push({ t: 'comment', v: html.slice(i, end + 3) });
      i = end + 3;
      continue;
    }
    if (html[i] === '<' && /[A-Za-z/!]/.test(html[i + 1] || '')) {
      let j = i + 1;
      let q = '';
      for (; j < n; j++) {
        const c = html[j];
        if (q) { if (c === q) q = ''; } else if (c === '"' || c === "'") q = c; else if (c === '>') break;
      }
      if (j >= n) throw new Error('unterminated tag at ' + i);
      const tag = html.slice(i, j + 1);
      toks.push({ t: 'tag', v: tag });
      i = j + 1;
      const m = /^<([A-Za-z][A-Za-z0-9-]*)/.exec(tag);
      const name = m && m[1].toLowerCase();
      if (name && RAW.has(name) && !tag.endsWith('/>')) {
        const close = html.toLowerCase().indexOf('</' + name, i);
        if (close < 0) throw new Error('unterminated <' + name + '> at ' + i);
        toks.push({ t: 'raw', v: html.slice(i, close) });
        i = close;
      }
      continue;
    }
    let j = html.indexOf('<', i + 1);
    if (j < 0) j = n;
    toks.push({ t: 'text', v: html.slice(i, j) });
    i = j;
  }
  return toks;
}

// Collapses whitespace between attributes; quoted values are kept as they are.
function squeezeTag(tag) {
  let out = '';
  let q = '';
  let ws = false;
  for (const c of tag) {
    if (q) { out += c; if (c === q) q = ''; continue; }
    if (/\s/.test(c)) { ws = true; continue; }
    if (ws) { if (c !== '>' && !(c === '/' && out.endsWith('"'))) out += ' '; ws = false; }
    if (c === '"' || c === "'") q = c;
    out += c;
  }
  return out;
}

function minifyHtml(html) {
  let out = '';
  for (const tok of tokenize(html)) {
    if (tok.t === 'comment') continue;
    if (tok.t === 'tag') out += squeezeTag(tok.v);
    else if (tok.t === 'raw') out += tok.v;
    // Whitespace that contains a line break renders as one space (white-space: normal):
    // keep exactly one line break so inline layout and text nodes stay the same.
    else out += tok.v.replace(/[ \t\r\n\f]*\n[ \t\r\n\f]*/g, '\n');
  }
  return out;
}

function htmlFacts(html) {
  const toks = tokenize(html);
  const tags = toks.filter((x) => x.t === 'tag').map((x) => (/^<\/?([A-Za-z][A-Za-z0-9-]*)/.exec(x.v) || [, '!'])[1].toLowerCase());
  const raws = toks.filter((x) => x.t === 'raw').map((x) => x.v);
  const ids = [...html.matchAll(/\sid="([^"]*)"/g)].map((m) => m[1]);
  const text = toks.filter((x) => x.t === 'text').map((x) => x.v).join('').replace(/\s+/g, ' ').trim();
  return JSON.stringify({ tags, raws, ids, text });
}

// Sorted-key JSON, so two catalogs compare equal whatever their key order.
function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  return JSON.stringify(v === undefined ? null : v);
}

// Packed locales need the shared key file (locales/_k.js) in the same context.
let keysCode = '';
function localeOf(code) {
  const window = {};
  if (keysCode) vm.runInNewContext(keysCode, { window }, { timeout: 5000 });
  vm.runInNewContext(code, { window }, { timeout: 5000 });
  return canon(window.IHA_LOCALES || null);
}

// ---- locale packing -------------------------------------------------------------------
// Every locale file repeats all English keys. Packed: locales/_k.js holds the keys once plus
// the decoder, each locale holds only its values in key order (1 = same as the key,
// 0 = missing) and an object for keys en.js does not have. i18n.js loads _k.js first when
// PACKED_LOCALES is true. Every packed file is checked to decode to exactly its source catalog.
const DECODER = 'window.IHA_L=function(c,a,x){var K=window.IHA_KEYS,o={},i,v;' +
  'for(i=0;i<K.length;i++){v=a[i];if(v===0||v===void 0)continue;o[K[i]]=v===1?K[i]:v}' +
  'if(x)for(i in x)o[i]=x[i];(window.IHA_LOCALES=window.IHA_LOCALES||{})[c]=o};';
const FLAG_OFF = 'var PACKED_LOCALES = false;';

function catalogOf(code) {
  const window = {};
  vm.runInNewContext(code, { window }, { timeout: 5000 });
  return window.IHA_LOCALES || {};
}

function packLocales() {
  const dir = path.join(root, 'locales');
  const enFile = path.join(dir, 'en.js');
  const i18nFile = path.join(root, 'i18n.js');
  if (!fs.existsSync(enFile) || !fs.existsSync(i18nFile)) return;
  const i18n = fs.readFileSync(i18nFile, 'utf8');
  if (i18n.split(FLAG_OFF).length !== 2) throw new Error('i18n.js: PACKED_LOCALES flag not found exactly once');
  const keys = Object.keys(catalogOf(fs.readFileSync(enFile, 'utf8')).en || {});
  if (keys.length < 100) throw new Error('en.js: too few keys');
  const kcode = 'window.IHA_KEYS=' + JSON.stringify(keys) + ';' + DECODER + '\n';
  const files = fs.readdirSync(dir).filter((f) => /^[A-Za-z-]+\.js$/.test(f)).sort();
  const packed = {};
  for (const f of files) {
    const src = fs.readFileSync(path.join(dir, f), 'utf8');
    const cat = catalogOf(src);
    const codes = Object.keys(cat);
    if (codes.length !== 1) throw new Error(`locales/${f}: expected one catalog`);
    const code = codes[0];
    const obj = cat[code];
    const vals = keys.map((k) => (!Object.prototype.hasOwnProperty.call(obj, k) ? 0 : obj[k] === k ? 1 : obj[k]));
    while (vals.length && vals[vals.length - 1] === 0) vals.pop();
    const extra = {};
    for (const k of Object.keys(obj)) if (!keys.includes(k)) extra[k] = obj[k];
    let out = 'window.IHA_L(' + JSON.stringify(code) + ',' + JSON.stringify(vals) +
      (Object.keys(extra).length ? ',' + JSON.stringify(extra) : '') + ');\n' +
      'if(window.I18N&&window.I18N._late)window.I18N._late(' + JSON.stringify(code) + ');\n';
    const w = {};
    vm.runInNewContext(kcode, { window: w }, { timeout: 5000 });
    vm.runInNewContext(out, Object.assign(w, { window: w }), { timeout: 5000 });
    if (canon(w.IHA_LOCALES) !== canon(cat)) throw new Error(`locales/${f}: packed catalog differs`);
    packed[f] = out;
  }
  fs.writeFileSync(path.join(dir, '_k.js'), kcode);
  for (const f of files) fs.writeFileSync(path.join(dir, f), packed[f]);
  fs.writeFileSync(i18nFile, i18n.replace(FLAG_OFF, 'var PACKED_LOCALES = true;'));
  keysCode = kcode;
  console.log(`locales packed: ${files.length} catalogs, ${keys.length} shared keys`);
}

// ---- main -----------------------------------------------------------------------------
(async () => {
  try {
    packLocales();
  } catch (e) {
    console.error(`ERROR: locale packing: ${e.message}`);
    process.exit(1);
  }
  let before = 0;
  let after = 0;
  let failed = 0;
  for (const file of walk(root)) {
    const ext = path.extname(file).toLowerCase();
    if (!['.js', '.css', '.html'].includes(ext)) continue;
    const src = fs.readFileSync(file, 'utf8');
    const rel = path.relative(root, file);
    let out;
    try {
      if (ext === '.js') {
        out = (await esbuild.transform(src, {
          loader: 'js', minify: true, target: 'es2020', charset: 'utf8', legalComments: 'none',
        })).code;
        new vm.Script(out, { filename: rel }); // parse check
        // Locale catalogs are plain data: the minified file must define exactly the same strings.
        if (/^locales[\\/]/.test(rel) && localeOf(out) !== localeOf(src)) throw new Error('locale strings changed');
      } else if (ext === '.css') {
        out = (await esbuild.transform(src, { loader: 'css', minify: true, charset: 'utf8', legalComments: 'none' })).code;
      } else {
        out = minifyHtml(src);
        if (htmlFacts(out) !== htmlFacts(src.replace(/<!--[\s\S]*?-->/g, ''))) throw new Error('HTML structure changed');
      }
    } catch (e) {
      console.error(`ERROR: ${rel}: ${e.message}`);
      failed++;
      continue;
    }
    if (Buffer.byteLength(out) >= Buffer.byteLength(src)) out = src;
    fs.writeFileSync(file, out);
    const b = Buffer.byteLength(src);
    const a = Buffer.byteLength(out);
    before += b;
    after += a;
    console.log(`${rel}: ${b} -> ${a} bytes`);
  }
  if (failed) process.exit(1);
  console.log(`WebUI minified: ${before} -> ${after} bytes (-${before ? Math.round((1 - after / before) * 100) : 0}%)`);
})().catch((e) => {
  console.error('ERROR:', e && e.stack ? e.stack : e);
  process.exit(1);
});
