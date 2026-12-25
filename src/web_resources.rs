//! Scriptlet and resource library for the HTTPS filter engine (`src/webfilter.rs`).
//!
//! The scriptlets that filter lists call with `##+js(...)` are third-party code under their
//! own licence, so nothing of them ships in this repository. They are downloaded at run time,
//! like a filter list, and turned into the engine's resource format (`adblock::resources::Resource`):
//!
//! * the scriptlet library: a set of JavaScript modules (`resources/scriptlets.js` and the
//!   modules it imports). Every injectable function is registered there with
//!   `registerScriptlet(fn, { name, aliases, dependencies, requiresTrust })` (or pushed on
//!   `builtinScriptlets` with an `fn:` field). Each registration becomes one resource whose
//!   content is the function's (or class's) source text.
//! * a ready-made resources JSON (already in the engine's format) with extra scriptlets.
//!
//! The combined library is cached as `web-resources.json` next to the filter lists and kept
//! when a download fails.

use adblock::resources::{MimeType, PermissionMask, Resource, ResourceType};
use base64::Engine as _;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

/// Base URL of the scriptlet library modules (`<base>resources/scriptlets.js` is the root).
pub const SCRIPTLET_LIBRARY_BASE: &str =
    "https://raw.githubusercontent.com/gorhill/uBlock/master/src/js/";
/// Root module of the scriptlet library, relative to `SCRIPTLET_LIBRARY_BASE`.
const SCRIPTLET_LIBRARY_ROOT: &str = "resources/scriptlets.js";
/// Extra resources already in the engine's JSON format.
pub const EXTRA_RESOURCES_URL: &str =
    "https://raw.githubusercontent.com/brave/adblock-resources/master/dist/resources.json";

/// Name of the library in list-update results.
pub const LIBRARY_NAME: &str = "Scriptlet library";

/// Permission bit the trusted scriptlets (`requiresTrust`) need; only the built-in web lists
/// carry it (`webfilter::TRUSTED_LIST_PERMISSION`).
pub const TRUSTED_PERMISSION: u8 = 1;

const MAX_MODULES: usize = 96;
const MAX_MODULE_BYTES: usize = 1024 * 1024;
const MAX_EXTRA_BYTES: usize = 8 * 1024 * 1024;
/// A library with fewer scriptlets than this is treated as a broken download.
const MIN_SCRIPTLETS: usize = 40;

pub fn cache_path() -> PathBuf {
    crate::filter::FilterEngine::lists_dir().join("web-resources.json")
}

/// Loads the cached library (empty when there is none or it cannot be read).
pub fn load_cached(path: &Path) -> Vec<Resource> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// Result of a library refresh.
#[derive(Debug, Clone)]
pub struct RefreshResult {
    /// Resources in the library now on disk.
    pub count: usize,
    /// The file on disk changed.
    pub changed: bool,
}

/// Downloads the scriptlet library and the extra resources, converts them and writes the
/// cache when the result differs from it. On any failure the cached copy stays untouched.
pub async fn refresh(path: &Path) -> Result<RefreshResult, String> {
    let mut modules: BTreeMap<String, String> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::from([SCRIPTLET_LIBRARY_ROOT.to_string()]);
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(rel) = queue.pop_front() {
        if !seen.insert(rel.clone()) {
            continue;
        }
        if seen.len() > MAX_MODULES {
            return Err("scriptlet library: too many modules".into());
        }
        let url = format!("{}{}", SCRIPTLET_LIBRARY_BASE, rel);
        let src = crate::filter::fetch_url_limited(&url, 3, MAX_MODULE_BYTES)
            .await
            .map_err(|e| format!("{}: {}", rel, e))?;
        for dep in module_imports(&rel, &src) {
            if !seen.contains(&dep) {
                queue.push_back(dep);
            }
        }
        modules.insert(rel, src);
    }
    let mut resources = convert_modules(&modules)?;
    if resources.len() < MIN_SCRIPTLETS {
        return Err(format!(
            "scriptlet library: only {} scriptlets found",
            resources.len()
        ));
    }
    let extra = crate::filter::fetch_url_limited(EXTRA_RESOURCES_URL, 3, MAX_EXTRA_BYTES)
        .await
        .map_err(|e| format!("resources.json: {}", e))?;
    let extra: Vec<Resource> =
        serde_json::from_str(&extra).map_err(|e| format!("resources.json: {}", e))?;
    merge_resources(&mut resources, extra);
    let data = serde_json::to_vec(&resources).map_err(|e| e.to_string())?;
    let count = resources.len();
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        if std::fs::read(&path).ok().as_deref() == Some(&data[..]) {
            return Ok(RefreshResult {
                count,
                changed: false,
            });
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &data).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
        Ok(RefreshResult {
            count,
            changed: true,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Adds `extra` to `base`; a name or alias that `base` already has is not taken twice.
pub fn merge_resources(base: &mut Vec<Resource>, extra: Vec<Resource>) {
    let mut names: HashSet<String> = HashSet::new();
    for r in base.iter() {
        names.insert(r.name.clone());
        names.extend(r.aliases.iter().cloned());
    }
    for mut r in extra {
        if names.contains(&r.name) {
            continue;
        }
        r.aliases.retain(|a| !names.contains(a));
        names.insert(r.name.clone());
        names.extend(r.aliases.iter().cloned());
        base.push(r);
    }
}

/// Module paths (relative to the library base) that `src` (at `rel`) imports.
pub fn module_imports(rel: &str, src: &str) -> Vec<String> {
    let dir = match rel.rfind('/') {
        Some(i) => &rel[..i],
        None => "",
    };
    let mut out = Vec::new();
    for line in src.lines() {
        let l = line.trim();
        let spec = if l.starts_with("import ") || l.starts_with("} from ") {
            quoted_after(l, " from ").or_else(|| {
                // `import './x.js';`
                l.strip_prefix("import ").and_then(first_quoted)
            })
        } else {
            None
        };
        let Some(spec) = spec else { continue };
        if !spec.ends_with(".js") {
            continue;
        }
        if let Some(p) = join_module_path(dir, spec) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

fn quoted_after<'a>(l: &'a str, marker: &str) -> Option<&'a str> {
    let i = l.find(marker)?;
    first_quoted(&l[i + marker.len()..])
}

fn first_quoted(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let q = s.chars().next()?;
    if q != '\'' && q != '"' {
        return None;
    }
    let rest = &s[1..];
    let end = rest.find(q)?;
    Some(&rest[..end])
}

/// `dir` + relative `spec` (`./x.js`, `../x.js`), refusing anything that leaves the base.
fn join_module_path(dir: &str, spec: &str) -> Option<String> {
    let mut parts: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    if !spec.starts_with("./") && !spec.starts_with("../") {
        return None;
    }
    for seg in spec.split('/') {
        match seg {
            "." | "" => {}
            ".." => {
                parts.pop()?;
            }
            s if s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') =>
            {
                parts.push(s)
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// One `registerScriptlet(...)` / `builtinScriptlets.push(...)` entry.
#[derive(Debug, Default)]
struct Registration {
    fn_ident: String,
    name: String,
    aliases: Vec<String>,
    /// Dependency names (`'x.fn'`) or function identifiers.
    deps: Vec<Dep>,
    trusted: bool,
}

#[derive(Debug)]
enum Dep {
    Name(String),
    Ident(String),
}

/// Turns the library modules into resources.
///
/// The modules follow a strict layout (every top-level declaration starts in column 0 and its
/// closing brace is a lone `}` in column 0; every registration ends with a lone `});`), which
/// is what this relies on. Declarations: `function f(`, `async function f(`, `class C {`, each
/// optionally `export`ed. Aliases: `export const A = B;` and `import { B as A }`.
pub fn convert_modules(modules: &BTreeMap<String, String>) -> Result<Vec<Resource>, String> {
    let mut decls: HashMap<String, String> = HashMap::new();
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut regs: Vec<Registration> = Vec::new();
    for src in modules.values() {
        scan_module(src, &mut decls, &mut aliases, &mut regs);
    }
    let resolve = |ident: &str| -> String {
        let mut cur = ident.to_string();
        for _ in 0..8 {
            match aliases.get(&cur) {
                Some(next) if next != &cur => cur = next.clone(),
                _ => break,
            }
        }
        cur
    };
    // Function identifier -> registered name, for dependencies given as identifiers.
    let mut ident_name: HashMap<String, String> = HashMap::new();
    for r in &regs {
        ident_name.insert(resolve(&r.fn_ident), r.name.clone());
    }
    let mut out = Vec::new();
    let mut names: HashSet<String> = HashSet::new();
    for r in regs {
        let ident = resolve(&r.fn_ident);
        let Some(code) = decls.get(&ident) else {
            continue;
        };
        if r.name.is_empty() || !names.insert(r.name.clone()) {
            continue;
        }
        let mut deps = Vec::new();
        for d in &r.deps {
            let n = match d {
                Dep::Name(n) => Some(n.clone()),
                Dep::Ident(i) => ident_name.get(&resolve(i)).cloned(),
            };
            if let Some(n) = n {
                if !deps.contains(&n) {
                    deps.push(n);
                }
            }
        }
        out.push(Resource {
            name: r.name,
            aliases: r.aliases,
            kind: ResourceType::Mime(MimeType::ApplicationJavascript),
            content: base64::engine::general_purpose::STANDARD.encode(code.as_bytes()),
            dependencies: deps,
            permission: if r.trusted {
                PermissionMask::from_bits(TRUSTED_PERMISSION)
            } else {
                PermissionMask::default()
            },
        });
    }
    // Drop dependencies that are not in the library, so one missing helper cannot make the
    // engine refuse a scriptlet with an unrelated error later; a scriptlet whose helper is
    // missing simply fails at run time inside its own try block.
    let all: HashSet<String> = out.iter().map(|r| r.name.clone()).collect();
    for r in &mut out {
        r.dependencies.retain(|d| all.contains(d));
    }
    if out.is_empty() {
        return Err("scriptlet library: no scriptlets found".into());
    }
    Ok(out)
}

fn decl_ident(line: &str) -> Option<&str> {
    let l = line.strip_prefix("export ").unwrap_or(line);
    let l = l.strip_prefix("default ").unwrap_or(l);
    let rest = l
        .strip_prefix("async function ")
        .or_else(|| l.strip_prefix("function "))
        .or_else(|| l.strip_prefix("class "))?;
    let rest = rest.trim_start_matches('*').trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
        .unwrap_or(rest.len());
    if end == 0 {
        None
    } else {
        Some(&rest[..end])
    }
}

fn scan_module(
    src: &str,
    decls: &mut HashMap<String, String>,
    aliases: &mut HashMap<String, String>,
    regs: &mut Vec<Registration>,
) {
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if let Some(ident) = decl_ident(line) {
            // Block ends at the first lone `}` in column 0 (or a one-line body ending in `}`).
            let start = i;
            let mut end = None;
            if line.trim_end().ends_with('}') && line.contains('{') && balanced_braces(line) {
                end = Some(i);
            } else {
                for (j, l) in lines.iter().enumerate().skip(i + 1) {
                    if l.trim_end() == "}" {
                        end = Some(j);
                        break;
                    }
                }
            }
            let Some(end) = end else { break };
            let first = line.strip_prefix("export ").unwrap_or(line);
            let first = first.strip_prefix("default ").unwrap_or(first);
            let mut text = String::from(first);
            for l in &lines[start + 1..=end] {
                text.push('\n');
                text.push_str(l);
            }
            if start == end {
                text = first.trim_end().to_string();
            } else {
                // Trailing whitespace after the closing brace is not part of the source text.
                let t = text.trim_end().len();
                text.truncate(t);
            }
            decls.insert(ident.to_string(), text);
            i = end + 1;
            continue;
        }
        let t = line.trim();
        if let Some(rest) = line.strip_prefix("export const ") {
            // `export const A = B;`
            if let Some((a, b)) = rest.trim_end().trim_end_matches(';').split_once('=') {
                let (a, b) = (a.trim(), b.trim());
                if is_ident(a) && is_ident(b) {
                    aliases.insert(a.to_string(), b.to_string());
                }
            }
        }
        if t.starts_with("import ")
            || t.starts_with('{')
            || t.starts_with("} from")
            || is_import_item(t)
        {
            // `import { B as A } from ...` and multi-line import lists.
            for part in t.trim_start_matches("import").split([',', '{', '}']) {
                let p = part.trim();
                if let Some((b, a)) = p.split_once(" as ") {
                    let (a, b) = (a.trim(), b.trim());
                    if is_ident(a) && is_ident(b) {
                        aliases.insert(a.to_string(), b.to_string());
                    }
                }
            }
        }
        let reg_fn = if let Some(rest) = line.strip_prefix("registerScriptlet(") {
            rest.split(',').next().map(|s| s.trim().to_string())
        } else if line.starts_with("builtinScriptlets.push({") {
            Some(String::new())
        } else {
            None
        };
        if let Some(fn_ident) = reg_fn {
            let mut body = String::new();
            let mut j = i;
            while j < lines.len() {
                body.push_str(lines[j]);
                body.push('\n');
                if lines[j].trim_end() == "});" {
                    break;
                }
                j += 1;
            }
            let mut reg = parse_registration(&body);
            if !fn_ident.is_empty() {
                reg.fn_ident = fn_ident;
            }
            if is_ident(&reg.fn_ident) {
                regs.push(reg);
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
}

fn is_import_item(t: &str) -> bool {
    // A line inside a multi-line `import { ... }` list: `name,` or `name as alias,`.
    let t = t.trim_end_matches(',');
    t.split(" as ").all(|p| is_ident(p.trim())) && t.contains(" as ")
}

fn balanced_braces(s: &str) -> bool {
    s.matches('{').count() == s.matches('}').count()
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// Reads `name`, `aliases`, `dependencies`, `requiresTrust` and `fn` from a registration's
/// object literal. Values are string literals, identifiers, booleans or arrays of those.
fn parse_registration(body: &str) -> Registration {
    let mut reg = Registration::default();
    let obj = match body.find('{') {
        Some(i) => &body[i + 1..],
        None => return reg,
    };
    let toks = tokenize(obj);
    let mut k = 0;
    while k + 2 < toks.len() + 1 {
        let Some(Tok::Ident(key)) = toks.get(k) else {
            k += 1;
            continue;
        };
        if toks.get(k + 1) != Some(&Tok::Colon) {
            k += 1;
            continue;
        }
        let key = key.clone();
        k += 2;
        match toks.get(k) {
            Some(Tok::OpenBracket) => {
                let mut items = Vec::new();
                k += 1;
                while let Some(t) = toks.get(k) {
                    match t {
                        Tok::CloseBracket => break,
                        Tok::Str(s) => items.push(Dep::Name(s.clone())),
                        Tok::Ident(s) => items.push(Dep::Ident(s.clone())),
                        _ => {}
                    }
                    k += 1;
                }
                match key.as_str() {
                    "aliases" => {
                        reg.aliases = items
                            .into_iter()
                            .filter_map(|d| match d {
                                Dep::Name(s) => Some(s),
                                Dep::Ident(_) => None,
                            })
                            .collect()
                    }
                    "dependencies" => reg.deps = items,
                    _ => {}
                }
            }
            Some(Tok::Str(s)) => {
                if key == "name" {
                    reg.name = s.clone();
                }
            }
            Some(Tok::Ident(s)) => match key.as_str() {
                "fn" => reg.fn_ident = s.clone(),
                "requiresTrust" => reg.trusted = s == "true",
                _ => {}
            },
            _ => {}
        }
        k += 1;
    }
    reg
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Colon,
    OpenBracket,
    CloseBracket,
    Other,
}

fn tokenize(s: &str) -> Vec<Tok> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        if c == b'\'' || c == b'"' || c == b'`' {
            let q = c;
            let mut val = Vec::new();
            i += 1;
            while i < b.len() && b[i] != q {
                if b[i] == b'\\' && i + 1 < b.len() {
                    val.push(b[i + 1]);
                    i += 2;
                    continue;
                }
                val.push(b[i]);
                i += 1;
            }
            i += 1;
            out.push(Tok::Str(String::from_utf8_lossy(&val).into_owned()));
            continue;
        }
        if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' {
            let st = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            out.push(Tok::Ident(s[st..i].to_string()));
            continue;
        }
        match c {
            b':' => out.push(Tok::Colon),
            b'[' => out.push(Tok::OpenBracket),
            b']' => out.push(Tok::CloseBracket),
            b' ' | b'\n' | b'\r' | b'\t' => {}
            _ => out.push(Tok::Other),
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(r: &Resource) -> String {
        String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(&r.content)
                .unwrap(),
        )
        .unwrap()
    }

    // Synthetic modules in the library's layout (no third-party code).
    fn fixture() -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert(
            "resources/scriptlets.js".to_string(),
            "/* header */\nimport './one.js';\nimport {\n    helperFn,\n} from './util.js';\nimport { registeredScriptlets } from './base.js';\n\nexport const builtinScriptlets = registeredScriptlets;\n\nbuiltinScriptlets.push({\n    name: 'pushed.js',\n    aliases: [ 'pushed', ],\n    fn: pushedOne,\n    dependencies: [\n        'helper.fn',\n    ],\n    requiresTrust: true,\n});\nfunction pushedOne(a = '') {\n    if ( a ) { return helperFn(a); }\n}\n"
                .to_string(),
        );
        m.insert(
            "resources/one.js".to_string(),
            "import { registerScriptlet } from './base.js';\nimport { helperFn } from './util.js';\nimport { Klass } from './shared.js';\n\nexport function oneScriptlet(\n    x = '',\n) {\n    const s = `}\n`;\n    return helperFn(x, s);\n}\nregisterScriptlet(oneScriptlet, {\n    name: 'one.js', // comment, with: colon\n    aliases: [\n        'one',\n        'o1.js',\n    ],\n    dependencies: [\n        helperFn,\n        Klass,\n        'missing.fn',\n    ],\n    world: 'ISOLATED',\n});\n"
                .to_string(),
        );
        m.insert(
            "resources/util.js".to_string(),
            "import { registerScriptlet } from './base.js';\n\nexport async function helperFn(a) {\n    return a;\n}\nregisterScriptlet(helperFn, {\n    name: 'helper.fn',\n});\n"
                .to_string(),
        );
        m.insert(
            "resources/shared.js".to_string(),
            "import { Klass as __Klass__ } from '../klass.js';\nimport { registerScriptlet } from './base.js';\n\nexport const Klass = __Klass__;\n\nregisterScriptlet(Klass, {\n    name: 'klass.fn',\n});\n"
                .to_string(),
        );
        m.insert(
            "klass.js".to_string(),
            "export class Klass {\n    static create() { return new Klass(); }\n}\n".to_string(),
        );
        m
    }

    #[test]
    fn v131_imports_are_followed_inside_the_base() {
        let src = "import './a.js';\nimport { x } from './b.js';\nimport {\n  y,\n} from '../c.js';\nimport z from 'https://evil/x.js';\nimport w from '../../../etc.js';\n";
        assert_eq!(
            module_imports("resources/scriptlets.js", src),
            vec!["resources/a.js", "resources/b.js", "c.js"]
        );
    }

    #[test]
    fn v131_library_modules_become_engine_resources() {
        let res = convert_modules(&fixture()).unwrap();
        let by: HashMap<&str, &Resource> = res.iter().map(|r| (r.name.as_str(), r)).collect();
        let one = by["one.js"];
        assert_eq!(one.aliases, vec!["one", "o1.js"]);
        // Identifier dependencies resolve to registered names; unknown ones are dropped.
        assert_eq!(one.dependencies, vec!["helper.fn", "klass.fn"]);
        assert!(one.permission.to_bits() == 0);
        assert_eq!(
            decode(one),
            "function oneScriptlet(\n    x = '',\n) {\n    const s = `}\n`;\n    return helperFn(x, s);\n}"
        );
        assert_eq!(
            decode(by["helper.fn"]),
            "async function helperFn(a) {\n    return a;\n}"
        );
        assert_eq!(
            decode(by["klass.fn"]),
            "class Klass {\n    static create() { return new Klass(); }\n}"
        );
        let pushed = by["pushed.js"];
        assert_eq!(pushed.aliases, vec!["pushed"]);
        assert_eq!(pushed.dependencies, vec!["helper.fn"]);
        assert!(pushed.permission.to_bits() == TRUSTED_PERMISSION);
    }

    #[test]
    fn v131_extra_resources_never_shadow_library_names() {
        let mut base = convert_modules(&fixture()).unwrap();
        let n = base.len();
        let extra: Vec<Resource> = serde_json::from_str(
            r#"[{"name":"one.js","aliases":[],"kind":{"mime":"application/javascript"},"content":""},
                {"name":"new.js","aliases":["one","new"],"kind":{"mime":"application/javascript"},"content":""}]"#,
        )
        .unwrap();
        merge_resources(&mut base, extra);
        assert_eq!(base.len(), n + 1);
        assert_eq!(base.last().unwrap().aliases, vec!["new"]);
    }

    /// Downloads the real library (network; `cargo test -- --ignored v131_real_library`).
    #[tokio::test]
    #[ignore]
    async fn v131_real_library_downloads_and_converts() {
        let path = std::env::temp_dir().join(format!("iha-web-res-{}.json", std::process::id()));
        let r = refresh(&path).await.unwrap();
        assert!(r.changed && r.count > 150, "{r:?}");
        let lib = load_cached(&path);
        for name in [
            "json-prune.js",
            "set-constant.js",
            "trusted-replace-xhr-response.js",
            "safe-self.fn",
        ] {
            assert!(lib.iter().any(|x| x.name == name), "{name}");
        }
        assert!(!refresh(&path).await.unwrap().changed);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn v131_converted_library_runs_in_the_engine() {
        let mut fs = adblock::lists::FilterSet::new(false);
        fs.add_filter_list(
            "example.com##+js(one, a)\nexample.com##+js(pushed, b)\n".to_string(),
            adblock::lists::ParseOptions {
                permissions: PermissionMask::from_bits(TRUSTED_PERMISSION),
                ..Default::default()
            },
        );
        let mut e = adblock::Engine::new_with_filter_set(fs);
        e.use_resources(convert_modules(&fixture()).unwrap());
        let js = e
            .url_cosmetic_resources("https://example.com/")
            .injected_script;
        assert!(js.contains("oneScriptlet(\"a\")"), "{}", js);
        assert!(js.contains("pushedOne(\"b\")"), "{}", js);
        assert!(js.contains("async function helperFn"), "{}", js);
        assert!(js.contains("class Klass"), "{}", js);
    }
}
