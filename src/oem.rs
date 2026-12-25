//! Phone maker detection for the "Block {brand}'s built-in trackers" suggestion (v1.0.147).
//! Reads `ro.product.manufacturer` / `ro.product.brand` once and maps them to the matching
//! HaGeZi native tracker preset. Nothing leaves the phone; a failed read just hides the card.

use std::time::Duration;
use tokio::sync::OnceCell;

/// A phone maker with a native-tracker preset list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Oem {
    pub name: &'static str,
    pub list_url: &'static str,
}

const HAGEZI: &str = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/";

pub const XIAOMI_URL: &str =
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.xiaomi.txt";
pub const SAMSUNG_URL: &str =
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.samsung.txt";
pub const OPPO_URL: &str =
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.oppo-realme.txt";
pub const HUAWEI_URL: &str =
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.huawei.txt";
pub const VIVO_URL: &str =
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.vivo.txt";

/// Maps the build properties to a maker. Sub-brands share their parent's list.
pub fn for_props(manufacturer: &str, brand: &str) -> Option<Oem> {
    let m = manufacturer.trim().to_ascii_lowercase();
    let b = brand.trim().to_ascii_lowercase();
    let any = |names: &[&str]| names.iter().any(|n| m == *n || b == *n);
    let (name, list_url) = if any(&["xiaomi", "redmi", "poco"]) {
        ("Xiaomi", XIAOMI_URL)
    } else if any(&["samsung"]) {
        ("Samsung", SAMSUNG_URL)
    } else if any(&["oppo", "realme", "oneplus"]) {
        (
            if any(&["oneplus"]) {
                "OnePlus"
            } else if any(&["realme"]) {
                "Realme"
            } else {
                "OPPO"
            },
            OPPO_URL,
        )
    } else if any(&["huawei", "honor"]) {
        (if any(&["honor"]) { "Honor" } else { "Huawei" }, HUAWEI_URL)
    } else if any(&["vivo", "iqoo"]) {
        (if any(&["iqoo"]) { "iQOO" } else { "vivo" }, VIVO_URL)
    } else {
        return None;
    };
    debug_assert!(list_url.starts_with(HAGEZI));
    Some(Oem { name, list_url })
}

static DETECTED: OnceCell<Option<Oem>> = OnceCell::const_new();

async fn getprop(key: &str) -> String {
    match crate::proc_run::output(
        crate::proc_run::cmd("getprop", [key]),
        Duration::from_secs(2),
    )
    .await
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => String::new(),
    }
}

/// The phone's maker, read once per daemon run.
pub async fn detect() -> Option<Oem> {
    DETECTED
        .get_or_init(|| async {
            let m = getprop("ro.product.manufacturer").await;
            let b = getprop("ro.product.brand").await;
            for_props(&m, &b)
        })
        .await
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_makers_and_sub_brands() {
        assert_eq!(for_props("Xiaomi", "Redmi").unwrap().list_url, XIAOMI_URL);
        assert_eq!(for_props("Xiaomi", "POCO").unwrap().name, "Xiaomi");
        assert_eq!(
            for_props("samsung", "samsung").unwrap().list_url,
            SAMSUNG_URL
        );
        let op = for_props("OnePlus", "OnePlus").unwrap();
        assert_eq!((op.name, op.list_url), ("OnePlus", OPPO_URL));
        assert_eq!(for_props("realme", "realme").unwrap().name, "Realme");
        assert_eq!(for_props("HONOR", "HONOR").unwrap().list_url, HUAWEI_URL);
        assert_eq!(for_props("vivo", "iQOO").unwrap().name, "iQOO");
        assert!(for_props("Google", "google").is_none());
        assert!(for_props("", "").is_none());
        assert!(
            for_props("Xiaomi-like", "fake").is_none(),
            "exact names only"
        );
    }

    #[test]
    fn every_maker_list_is_a_preset() {
        let presets = crate::config::Config::default().filter_lists;
        for url in [XIAOMI_URL, SAMSUNG_URL, OPPO_URL, HUAWEI_URL, VIVO_URL] {
            assert!(
                presets.iter().any(|l| l.url == url),
                "{} missing from presets",
                url
            );
        }
    }
}
