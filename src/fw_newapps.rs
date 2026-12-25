//! "Block new apps": apps installed after the option is on get a firewall rule right away.
//!
//! `packages.list` is checked every 20 s (one `stat`, the file is read only when it changed).
//! The app ids seen so far are kept in `known_apps` next to the config, so only apps that
//! were really installed later are blocked, never the ones already on the phone.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const PACKAGES_LIST: &str = "/data/system/packages.list";

fn known_path() -> PathBuf {
    crate::config::data_dir().join("known_apps")
}

/// App ids (10000–19999, user 0) listed in `packages.list` content.
fn parse_app_ids(list: &str) -> BTreeSet<u32> {
    list.lines()
        .filter_map(|l| l.split_whitespace().nth(1)?.parse::<u32>().ok())
        .filter(|u| (10_000..20_000).contains(u))
        .collect()
}

fn read_known(path: &Path) -> Option<BTreeSet<u32>> {
    let s = std::fs::read_to_string(path).ok()?;
    Some(
        s.split_whitespace()
            .filter_map(|x| x.parse().ok())
            .collect(),
    )
}

fn write_known(path: &Path, ids: &BTreeSet<u32>) {
    let body: String = ids.iter().map(|u| format!("{}\n", u)).collect();
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// Adds rules for `new_ids` that have none yet. Returns true when the config changed.
fn add_rules(cfg: &mut crate::config::Config, new_ids: &BTreeSet<u32>) -> bool {
    if !(cfg.fw_new_apps_wifi || cfg.fw_new_apps_mobile) {
        return false;
    }
    let mut changed = false;
    for &uid in new_ids {
        if cfg.firewall_rules.iter().any(|r| r.uid == uid) {
            continue;
        }
        cfg.firewall_rules.push(crate::config::FirewallRule {
            uid,
            block_wifi: cfg.fw_new_apps_wifi,
            block_mobile: cfg.fw_new_apps_mobile,
            ..Default::default()
        });
        changed = true;
    }
    changed
}

pub fn spawn(config: crate::config::SharedConfig) {
    tokio::spawn(async move {
        let mut last_mtime = None;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(20)).await;
            let mtime = std::fs::metadata(PACKAGES_LIST)
                .and_then(|m| m.modified())
                .ok();
            if mtime.is_none() || mtime == last_mtime {
                continue;
            }
            last_mtime = mtime;
            let Ok(list) = std::fs::read_to_string(PACKAGES_LIST) else {
                continue;
            };
            let now = parse_app_ids(&list);
            if now.is_empty() {
                continue;
            }
            let path = known_path();
            let Some(known) = read_known(&path) else {
                // First run: everything installed now counts as known.
                write_known(&path, &now);
                continue;
            };
            let new_ids: BTreeSet<u32> = now.difference(&known).copied().collect();
            if !new_ids.is_empty() {
                let changed = {
                    let mut cfg = config.write().await;
                    let c = add_rules(&mut cfg, &new_ids);
                    if c {
                        let _ = cfg.save();
                    }
                    c
                };
                if changed {
                    eprintln!("[firewall] blocked {} new app(s)", new_ids.len());
                    crate::api::trigger_iptables_reload();
                }
            }
            // Removed apps leave the known set too, so a reinstall counts as new.
            write_known(&path, &now);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_apps_get_rules_only_when_enabled() {
        let ids =
            parse_app_ids("com.a 10100 0 /data/a\ncom.sys 1000 0 /x\ncom.b 10200 1 /data/b\n");
        assert_eq!(ids.iter().copied().collect::<Vec<_>>(), vec![10100, 10200]);
        let mut cfg = crate::config::Config::default();
        assert!(!add_rules(&mut cfg, &ids));
        cfg.fw_new_apps_mobile = true;
        cfg.firewall_rules.push(crate::config::FirewallRule {
            uid: 10100,
            block_wifi: true,
            ..Default::default()
        });
        assert!(add_rules(&mut cfg, &ids));
        let r = cfg.firewall_rules.iter().find(|r| r.uid == 10200).unwrap();
        assert!(r.block_mobile && !r.block_wifi);
        // The existing rule is left as the user set it.
        assert!(
            cfg.firewall_rules
                .iter()
                .find(|r| r.uid == 10100)
                .unwrap()
                .block_wifi
        );
        assert_eq!(cfg.firewall_rules.len(), 2);
    }
}
