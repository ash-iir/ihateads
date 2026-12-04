// Regenerates src/brave_ubo_scriptlets.json.gz ({web_accessible, scriptlets}) the same way Brave does it
// (brave-core-crx-packager lib/adBlockRustUtils.js `generateResources`): every uBO
// `builtinScriptlets` entry becomes an adblock-rust Resource
// {name, aliases, kind:{mime:'application/javascript'}, content: base64(fn.toString()), dependencies},
// plus `permission` from uBO's own `requiresTrust` flag.
// Brave's own resources (adblock-resources dist/resources.json) are NOT embedded: the daemon
// downloads them at runtime next to the filter lists.
//
// usage: node tools/gen_brave_scriptlets.mjs <path-to-uBlock-checkout> [out.json.gz]
// Use the uBlock commit Brave pins in brave-core-crx-packager/submodules/uBlock.
import path from 'path';
import fs from 'fs';
import zlib from 'zlib';
import { pathToFileURL } from 'url';

const root = process.argv[2];
const out = process.argv[3] || path.join(import.meta.dirname, '..', 'src', 'brave_ubo_scriptlets.json.gz');
const { builtinScriptlets } = await import(pathToFileURL(path.join(root, 'src/js/resources/scriptlets.js')).href);
const names = new Set(builtinScriptlets.map(s => s.name));
for (const s of builtinScriptlets) {
  for (const d of s.dependencies ?? []) {
    if (!names.has(d)) console.warn(`uBO scriptlet ${s.name} is missing dependency ${d}`);
  }
}
const resources = builtinScriptlets.map(s => ({
  name: s.name,
  aliases: s.aliases ?? [],
  kind: { mime: 'application/javascript' },
  content: Buffer.from(s.fn.toString()).toString('base64'),
  dependencies: s.dependencies ?? [],
  // adblock-rust PermissionMask bit 0 (Brave: "uBO resource permission"): scriptlets uBO marks
  // `requiresTrust` (trusted-*) only run from lists granted that bit in Brave's list catalog
  // (permission_mask) or from the user's own rules.
  permission: s.requiresTrust ? 1 : 0,
}));

// uBO web-accessible resources, as adblock-rust's `assemble_web_accessible_resources` builds
// them from `src/js/redirect-resources.js` (Brave's `uBlockResources(...)`, minus
// google-ima-dai.js like Brave). Only the JavaScript ones are kept: they are the ones a
// `+js(...)` rule can inject (e.g. noeval, nofab, popads-dummy); redirect-only media/html
// resources are not used by the daemon.
const { default: redirectMap } = await import(pathToFileURL(path.join(root, 'src/js/redirect-resources.js')).href);
const war = [];
for (const [name, props] of redirectMap) {
  if (!name.endsWith('.js') || name === 'google-ima-dai.js') continue;
  const alias = props.alias === undefined ? [] : (Array.isArray(props.alias) ? props.alias : [props.alias]);
  const text = fs.readFileSync(path.join(root, 'src/web_accessible_resources', name), 'utf8').replace(/\r/g, '');
  war.push({ name, aliases: alias, kind: { mime: 'application/javascript' }, content: Buffer.from(text).toString('base64') });
}
fs.writeFileSync(out, zlib.gzipSync(JSON.stringify({ web_accessible: war, scriptlets: resources }), { level: 9 }));
console.log(`${war.length} uBO web-accessible JS + ${resources.length} uBO scriptlet resources -> ${out}`);
