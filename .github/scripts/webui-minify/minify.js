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

function localeOf(code) {
  const window = {};
  vm.runInNewContext(code, { window }, { timeout: 5000 });
  return JSON.stringify(window.IHA_LOCALES || null);
}

// ---- main -----------------------------------------------------------------------------
(async () => {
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
