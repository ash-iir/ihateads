//! Website controls use exact hosts. No site receives the user's settings, other
//! host names, API token, permissions to write rules, or debug history.
use serde_json::Value;

#[derive(Default, Debug)]
pub(super) struct Controls {
    pub(super) pause: bool,
    pub(super) skip_ads: bool,
    pub(super) skip_cookies: bool,
    pub(super) skip_links: bool,
    pub(super) skip_scripts: bool,
    pub(super) mask: u8,
}

impl Controls {
    pub(super) fn read(options: Option<&Value>, host: &str) -> Self {
        let Some(options) = options else {
            return Self::default();
        };
        let empty = Value::Null;
        let local = options
            .get("hosts")
            .and_then(|v| v.get(host.trim_end_matches('.')))
            .unwrap_or(&empty);
        let pause = local
            .get("until")
            .and_then(Value::as_u64)
            .is_some_and(|until| until > crate::stats::unix_now());
        let flag = |name| local.get(name).and_then(Value::as_bool) == Some(true);
        let mut mask = 0;
        for (i, key) in [
            "shorts", "feed", "comments", "prompts", "autoplay", "scroll", "panel",
        ]
        .iter()
        .enumerate()
        {
            if local
                .get(*key)
                .or_else(|| options.get(*key))
                .and_then(Value::as_bool)
                == Some(true)
            {
                mask |= 1 << i;
            }
        }
        Self {
            pause,
            skip_ads: pause || flag("skip_ads"),
            skip_cookies: pause || flag("skip_cookies"),
            skip_links: pause || flag("skip_links"),
            skip_scripts: pause || flag("skip_scripts"),
            mask: if pause { 0 } else { mask },
        }
    }
}

pub(super) fn script(mask: u8) -> String {
    format!(
        "<script data-ihateads=\"site-controls\">({})({mask});</script>",
        include_str!("site_controls.js")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn exact_hosts_and_expiring_controls() {
        let options = json!({"panel":true,"feed":true,"hosts":{
            "m.example.org":{"feed":false,"comments":true,"skip_links":true,"until":1},
            "news.example.org":{"until":crate::stats::unix_now()+60},
            "example.org":{"skip_ads":true}
        }});
        let read = |host| Controls::read(Some(&options), host);
        let m = read("m.example.org.");
        assert_eq!(m.mask, 68);
        assert!(m.skip_links && !m.pause && !m.skip_ads);
        assert!(read("example.org").skip_ads);
        assert!(!read("evil-example.org").skip_ads);
        assert_eq!(read("news.example.org").mask, 0);
        let n = read("news.example.org");
        assert!(n.pause && n.skip_ads && n.skip_cookies && n.skip_links && n.skip_scripts);
        assert_eq!(Controls::read(None, "example.org").mask, 0);
        let payload = script(65);
        assert_eq!(payload.matches("</script>").count(), 1);
        assert!(payload.ends_with(")(65);</script>"));
    }
}
