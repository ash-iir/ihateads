//! Filter-list `+js(...)` scriptlets through Brave's own adblock engine (`adblock` crate,
//! github.com/brave/adblock-rust, MPL-2.0) with Brave's own scriptlet resources.
//!
//! Resources are assembled the way Brave's component packager does it
//! (brave-core-crx-packager `lib/adBlockRustUtils.js`):
//! * uBO's `builtinScriptlets` (at the uBlock commit Brave pins), converted to adblock-rust
//!   resources by `tools/gen_brave_scriptlets.mjs` and embedded as `brave_ubo_scriptlets.json.gz`;
//! * Brave's own resources, `brave/adblock-resources/dist/resources.json`, downloaded next to
//!   the filter lists and cached on disk.
//!
//! Only the `+js(...)` lines of each enabled list (and of the user's custom rules) are given to
//! the engine; CSS hiding and network rules stay with the existing filter engine, so the extra
//! memory is just the scriptlet rules plus the resources.

use adblock::lists::{FilterSet, ParseOptions, RuleTypes};
use adblock::resources::{PermissionMask, Resource};
use adblock::Engine;
use std::io::Read;

/// Brave's published resources (the non-uBO part of what Brave ships).
pub const BRAVE_RESOURCES_URL: &str =
    "https://raw.githubusercontent.com/brave/adblock-resources/master/dist/resources.json";
/// File name of the cached copy inside the lists directory.
pub const BRAVE_RESOURCES_FILE: &str = "brave-adblock-resources.json";

/// uBO scriptlets in Brave's resource format (see tools/gen_brave_scriptlets.mjs).
const UBO_SCRIPTLETS_GZ: &[u8] = include_bytes!("brave_ubo_scriptlets.json.gz");

/// `scriptletGlobals` exactly as Brave defines it for uBO scriptlets (brave-core
/// components/cosmetic_filters/common/scriptlet_constants.cc, MPL-2.0), with Brave's
/// non-debug values (`new Map()`, `deAmpEnabled = false`).
const BRAVE_SCRIPTLET_GLOBALS: &str = r#"
  const scriptletGlobals = (() => {
    const forwardedMapMethods = ["has", "get", "set"];
    const handler = {
      get(target, prop) {
        if (forwardedMapMethods.includes(prop)) {
          return Map.prototype[prop].bind(target)
        }
        return target.get(prop);
      },
      set(target, prop, value) {
        if (!forwardedMapMethods.includes(prop)) {
          target.set(prop, value);
        }
      }
    };
    return new Proxy(new Map(), handler);
  })();
  let deAmpEnabled = false;
"#;

/// Permission the user's own rules get (all bits, as the user trusts their own filters).
pub const CUSTOM_RULES_PERMISSION: u8 = 0xff;

/// A scriptlet filter line (`##+js(...)`, `#@#+js(...)`) as adblock-rust understands it.
pub fn is_scriptlet_line(line: &str) -> bool {
    let l = line.trim_start();
    !l.starts_with('!') && l.contains("#+js(")
}

/// Collects scriptlet lines from every enabled list before the engine is built.
pub struct ScriptletLists {
    set: FilterSet,
    lines: usize,
}

impl Default for ScriptletLists {
    fn default() -> Self {
        Self {
            set: FilterSet::new(false),
            lines: 0,
        }
    }
}

impl ScriptletLists {
    /// Adds the `+js` lines of one list, with that list's adblock-rust permission bits.
    pub fn add_list(&mut self, content: &str, permission: u8) {
        let lines: Vec<&str> = content.lines().filter(|l| is_scriptlet_line(l)).map(str::trim).collect();
        self.add_lines(&lines, permission);
    }

    pub fn add_lines(&mut self, lines: &[&str], permission: u8) {
        if lines.is_empty() {
            return;
        }
        self.lines += lines.len();
        let mut text = String::with_capacity(lines.iter().map(|l| l.len() + 1).sum());
        for l in lines {
            text.push_str(l);
            text.push('\n');
        }
        self.set.add_filter_list(
            text,
            ParseOptions {
                rule_types: RuleTypes::CosmeticOnly,
                permissions: PermissionMask::from_bits(permission),
                ..ParseOptions::default()
            },
        );
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn line_count(&self) -> usize {
        self.lines
    }

    /// Builds Brave's engine and loads the resources. `None` when there is nothing to run.
    pub fn build(self, brave_resources_json: Option<&str>) -> Option<BraveScriptlets> {
        if self.lines == 0 {
            return None;
        }
        let resources = load_resources(brave_resources_json);
        let resource_count = resources.len();
        let mut engine = Engine::new_with_filter_set(self.set);
        engine.use_resources(resources);
        Some(BraveScriptlets {
            engine,
            rules: self.lines,
            resources: resource_count,
        })
    }
}

/// The embedded uBO resources: web-accessible JS resources and `builtinScriptlets`.
#[derive(serde::Deserialize, Default)]
struct EmbeddedUbo {
    #[serde(default)]
    web_accessible: Vec<Resource>,
    #[serde(default)]
    scriptlets: Vec<Resource>,
}

/// All scriptlet resources in Brave's order: uBO web-accessible resources, Brave's own
/// resources (cached download), uBO scriptlets.
pub fn load_resources(brave_resources_json: Option<&str>) -> Vec<Resource> {
    let mut ubo = String::new();
    let embedded: EmbeddedUbo = if flate2::read::GzDecoder::new(UBO_SCRIPTLETS_GZ)
        .read_to_string(&mut ubo)
        .is_ok()
    {
        serde_json::from_str(&ubo).unwrap_or_default()
    } else {
        EmbeddedUbo::default()
    };
    let mut out = embedded.web_accessible;
    if let Some(json) = brave_resources_json {
        if let Ok(mut v) = serde_json::from_str::<Vec<Resource>>(json) {
            out.append(&mut v);
        }
    }
    let mut s = embedded.scriptlets;
    out.append(&mut s);
    out
}

/// Brave's engine loaded with the enabled lists' scriptlet rules and the resources.
pub struct BraveScriptlets {
    engine: Engine,
    /// Scriptlet filter lines given to the engine.
    pub rules: usize,
    /// Scriptlet resources available.
    pub resources: usize,
}

impl BraveScriptlets {
    /// The page script for `host` as adblock-rust returns it in `injected_script`, wrapped in
    /// a function scope and made safe for an inline `<script>`. `None` when nothing applies.
    pub fn script_for_host(&self, host: &str) -> Option<String> {
        let url = format!("https://{}/", host);
        let res = self.engine.url_cosmetic_resources(&url);
        let js = res.injected_script;
        if js.trim().is_empty() {
            return None;
        }
        // Same page script Brave builds (brave-core cosmetic_filters_js_handler.cc
        // `kScriptletInitScript`): `(function() {` + scriptletGlobals + injected_script + `})()`.
        Some(format!(
            "(function() {{\n{}\n{}}})();",
            BRAVE_SCRIPTLET_GLOBALS,
            escape_inline_script(&js)
        ))
    }
}

/// Keeps scriptlet code / arguments from closing the inline `<script>` early.
fn escape_inline_script(js: &str) -> String {
    let mut out = String::with_capacity(js.len());
    let bytes = js.as_bytes();
    let mut i = 0usize;
    while i < js.len() {
        if bytes[i] == b'<' {
            let rest = &bytes[i + 1..];
            let closes_script = rest.len() >= 7 && rest[0] == b'/' && rest[1..7].eq_ignore_ascii_case(b"script");
            let opens_comment = rest.starts_with(b"!--");
            if closes_script {
                out.push_str("<\\/");
                i += 2;
                continue;
            }
            if opens_comment {
                out.push_str("<\\!--");
                i += 4;
                continue;
            }
        }
        let ch = js[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8().max(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(lines: &str, permission: u8) -> BraveScriptlets {
        let mut l = ScriptletLists::default();
        l.add_list(lines, permission);
        l.build(None).expect("engine")
    }

    #[test]
    fn test_engine_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<BraveScriptlets>();
    }

    #[test]
    fn test_embedded_ubo_resources_load() {
        let res = load_resources(None);
        assert!(res.len() > 100, "uBO scriptlets missing: {}", res.len());
        let names: Vec<&str> = res.iter().map(|r| r.name.as_str()).collect();
        for n in [
            "set-constant.js",
            "json-prune.js",
            "abort-on-property-read.js",
            "prevent-setTimeout.js",
            "prevent-fetch.js",
            "trusted-replace-fetch-response.js",
        ] {
            assert!(names.contains(&n), "missing {}", n);
        }
        // uBO's requiresTrust is carried as adblock-rust permission bit 0.
        let t = res.iter().find(|r| r.name == "trusted-replace-fetch-response.js").unwrap();
        assert_eq!(t.permission.to_bits(), 1);
    }

    #[test]
    fn test_only_scriptlet_lines_are_taken() {
        assert!(is_scriptlet_line("example.com##+js(set, a, 1)"));
        assert!(is_scriptlet_line("example.com#@#+js()"));
        assert!(is_scriptlet_line("##+js(nowoif)"));
        assert!(!is_scriptlet_line("! comment ##+js(x)"));
        assert!(!is_scriptlet_line("example.com##.ad"));
        assert!(!is_scriptlet_line("||ads.example^"));
        let mut l = ScriptletLists::default();
        l.add_list("example.com##.ad\n||x.example^\nexample.com##+js(set, a, 1)\n", 0);
        assert_eq!(l.line_count(), 1);
        assert!(ScriptletLists::default().build(None).is_none());
    }

    #[test]
    fn test_host_selection_aliases_exceptions_entity_negation() {
        let e = engine(
            "\
example.com##+js(set, iha.a, true)
sub.example.com##+js(aopr, iha_b)
example.com,~skip.example.com##+js(nostif, iha_c)
google.*##+js(set, iha.ent, 1)
off.example.com#@#+js()
example.com#@#+js(aopr, iha_b)
",
            0,
        );
        let js = e.script_for_host("www.example.com").unwrap();
        assert!(js.contains("iha.a"));
        assert!(js.contains("setConstant"));
        assert!(js.contains("iha_c"));
        assert!(!js.contains("iha_b"), "exception must win");
        let skip = e.script_for_host("skip.example.com").unwrap();
        assert!(!skip.contains("iha_c"));
        assert!(e.script_for_host("off.example.com").is_none());
        assert!(e.script_for_host("www.google.co.uk").unwrap().contains("iha.ent"));
        assert!(e.script_for_host("unrelated.org").is_none());
        // Brave's code, no hardcoded site logic of ours: the script is the uBO function.
        assert!(js.starts_with("(function() {"));
        assert!(js.contains("const scriptletGlobals"));
    }

    #[test]
    fn test_trusted_scriptlets_need_permission() {
        let line = "example.com##+js(trusted-rpfr, iha_ads, x)";
        assert!(engine(line, 0).script_for_host("example.com").is_none());
        let js = engine(line, 1).script_for_host("example.com").unwrap();
        assert!(js.contains("iha_ads"));
    }

    #[test]
    fn test_inline_script_escape() {
        let e = engine("example.com##+js(set, iha.x, '</script><!--')", 0x01);
        if let Some(js) = e.script_for_host("example.com") {
            assert!(!js.to_ascii_lowercase().contains("</script"));
            assert!(!js.contains("<!--"));
        }
        assert_eq!(escape_inline_script("a</SCRIPT>b<!--c"), "a<\\/SCRIPT>b<\\!--c");
    }

    /// Writes the script Brave's engine produces for a host, for the jsdom test.
    /// Run: IHA_BRAVE_JS_OUT=/tmp/x.js cargo test brave::tests::test_dump -- --nocapture
    #[test]
    fn test_dump_script_for_jsdom() {
        let Ok(out) = std::env::var("IHA_BRAVE_JS_OUT") else {
            return;
        };
        let rules = std::env::var("IHA_BRAVE_JS_RULES").unwrap_or_default();
        let host = std::env::var("IHA_BRAVE_JS_HOST").unwrap_or_else(|_| "m.example.com".into());
        let e = engine(&rules.replace("\\n", "\n"), 1);
        std::fs::write(out, e.script_for_host(&host).unwrap_or_default()).unwrap();
    }

    /// Parses local copies of uBO lists when available (not shipped in the repo) and reports
    /// how many `+js` rules there are and which scriptlet names no resource provides.
    #[test]
    fn test_real_ubo_lists_when_present() {
        let Ok(dir) = std::env::var("IHA_UBO_LISTS") else {
            return;
        };
        let res = load_resources(std::fs::read_to_string(format!("{}/brave-resources.json", dir)).ok().as_deref());
        let mut known = std::collections::HashSet::new();
        for r in &res {
            known.insert(r.name.trim_end_matches(".js").to_string());
            for a in &r.aliases {
                known.insert(a.trim_end_matches(".js").to_string());
            }
        }
        let mut l = ScriptletLists::default();
        let mut unknown: std::collections::HashMap<String, usize> = Default::default();
        let mut total = 0usize;
        for f in ["ubo_filters.txt", "ubo_quick-fixes.txt"] {
            let Ok(c) = std::fs::read_to_string(format!("{}/{}", dir, f)) else {
                continue;
            };
            l.add_list(&c, 1);
            for line in c.lines().filter(|x| is_scriptlet_line(x)) {
                total += 1;
                let Some(p) = line.find("#+js(") else { continue };
                let inner = &line[p + 5..];
                let name = inner.split([',', ')']).next().unwrap_or("").trim().trim_end_matches(".js");
                if !name.is_empty() && !known.contains(name) {
                    *unknown.entry(name.to_string()).or_default() += 1;
                }
            }
        }
        let before = rss_kb();
        let e = l.build(Some(&std::fs::read_to_string(format!("{}/brave-resources.json", dir)).unwrap_or_default()));
        let after = rss_kb();
        let mut u: Vec<_> = unknown.into_iter().collect();
        u.sort_by(|a, b| b.1.cmp(&a.1));
        eprintln!(
            "[ubo] +js lines={} engine_rules={} resources={} unknown_rules={} rss_kb_before={} after={}",
            total,
            e.as_ref().map(|x| x.rules).unwrap_or(0),
            e.as_ref().map(|x| x.resources).unwrap_or(0),
            u.iter().map(|x| x.1).sum::<usize>(),
            before,
            after
        );
        for (n, c) in u.iter().take(15) {
            eprintln!("[ubo] unknown {} x{}", n, c);
        }
        assert!(total > 1000);
    }

    fn rss_kb() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("VmRSS:"))
                    .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
            })
            .unwrap_or(0)
    }
}
