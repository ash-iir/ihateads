//! "Block new apps": apps installed after the option is on get a firewall rule right away.
//!
//! `packages.list` is checked every 20 s (one `stat`, the file is read only when it changed).
//! The app ids seen so far are kept in `known_apps` next to the config (`<uid> <package>` per
//! line), so only apps that were really installed later are blocked, never the ones already on
//! the phone. Android reuses the uid of an uninstalled app for the next install, so per-app
//! settings of an app that is gone are dropped (firewall rules follow their package).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const PACKAGES_LIST: &str = "/data/system/packages.list";

/// App id (10000–19999) → packages using it (several for a shared uid).
type AppMap = BTreeMap<u32, BTreeSet<String>>;

fn known_path() -> PathBuf {
    crate::config::data_dir().join("known_apps")
}

/// App ids (10000–19999, user 0) and their packages listed in `packages.list` content.
fn parse_apps(list: &str) -> AppMap {
    let mut m = AppMap::new();
    for l in list.lines() {
        let mut it = l.split_whitespace();
        let (Some(pkg), Some(uid)) = (it.next(), it.next()) else {
            continue;
        };
        let Ok(uid) = uid.parse::<u32>() else {
            continue;
        };
        if (10_000..20_000).contains(&uid) {
            m.entry(uid).or_default().insert(pkg.to_string());
        }
    }
    m
}

/// Package of `uid`'s app id right now (first one for a shared uid); None off Android.
pub fn package_of(uid: u32) -> Option<String> {
    let list = std::fs::read_to_string(PACKAGES_LIST).ok()?;
    parse_apps(&list)
        .remove(&(uid % 100_000))?
        .into_iter()
        .next()
}

/// Old files hold only ids (packages unknown = empty set).
fn read_known(path: &Path) -> Option<AppMap> {
    let s = std::fs::read_to_string(path).ok()?;
    let mut m = AppMap::new();
    for l in s.lines() {
        let mut it = l.split_whitespace();
        let Some(Ok(uid)) = it.next().map(|u| u.parse::<u32>()) else {
            continue;
        };
        let e = m.entry(uid).or_default();
        if let Some(pkg) = it.next() {
            e.insert(pkg.to_string());
        }
    }
    Some(m)
}

fn write_known(path: &Path, apps: &AppMap) {
    let mut body = String::new();
    for (uid, pkgs) in apps {
        for p in pkgs {
            body.push_str(&format!("{} {}\n", uid, p));
        }
    }
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// Changes between two scans: `new` = app ids installed since (or reused by another app),
/// `gone` = app ids whose app was uninstalled (or reused by another app).
fn diff(known: &AppMap, now: &AppMap) -> (BTreeSet<u32>, BTreeSet<u32>) {
    let mut new = BTreeSet::new();
    let mut gone = BTreeSet::new();
    for (uid, pkgs) in now {
        match known.get(uid) {
            None => {
                new.insert(*uid);
            }
            // Same uid, entirely different packages: the uid was recycled.
            Some(k) if !k.is_empty() && k.is_disjoint(pkgs) => {
                new.insert(*uid);
                gone.insert(*uid);
            }
            Some(_) => {}
        }
    }
    gone.extend(known.keys().filter(|u| !now.contains_key(u)));
    (new, gone)
}

/// Keeps firewall rules with the app they were made for: records the package of rules that
/// have none, moves a rule to its package's new uid, drops rules whose package is gone.
/// `known` (the previous scan) names the owner of an unpinned rule whose uid was recycled.
/// Returns true when the config changed.
fn reconcile_firewall(cfg: &mut crate::config::Config, known: &AppMap, now: &AppMap) -> bool {
    let mut by_pkg: BTreeMap<&str, u32> = BTreeMap::new();
    for (uid, pkgs) in now {
        for p in pkgs {
            by_pkg.insert(p.as_str(), *uid);
        }
    }
    let before = cfg.firewall_rules.clone();
    // (rule, moved to another uid)
    let mut kept: Vec<(crate::config::FirewallRule, bool)> = Vec::with_capacity(before.len());
    let mut dropped = 0usize;
    for mut r in before.iter().cloned() {
        let app = r.uid % 100_000;
        let user = r.uid - app;
        if !(10_000..20_000).contains(&app) {
            kept.push((r, false));
            continue;
        }
        if r.pkg.is_empty() {
            let owner = known
                .get(&app)
                .filter(|k| !k.is_empty())
                .or_else(|| now.get(&app));
            match owner.and_then(|p| p.iter().next()) {
                Some(p) => r.pkg = p.clone(),
                // No owner on record: the app is gone.
                None => {
                    dropped += 1;
                    continue;
                }
            }
        }
        if let Some(&new_app) = by_pkg.get(r.pkg.as_str()) {
            let moved = new_app != app;
            r.uid = user + new_app;
            kept.push((r, moved));
            continue;
        }
        // Package gone, but its shared uid still serves packages it served before (not a
        // recycled uid): the rule stays on the uid with one of them.
        let same_uid = match (known.get(&app), now.get(&app)) {
            (Some(k), Some(n)) => k.intersection(n).next().cloned(),
            _ => None,
        };
        if let Some(p) = same_uid {
            r.pkg = p;
            kept.push((r, false));
            continue;
        }
        dropped += 1; // uninstalled
    }
    // Guard against a partial `packages.list` read: never drop most rules in one scan.
    if dropped > 5 && dropped * 4 > before.len() {
        eprintln!(
            "[firewall] {} of {} app rules look stale; kept for now",
            dropped,
            before.len()
        );
        return false;
    }
    // One rule per uid: a rule already on that uid wins over one moved onto it.
    let mut out: Vec<crate::config::FirewallRule> = Vec::with_capacity(kept.len());
    for (r, moved) in &kept {
        let clash = kept.iter().any(|(o, m)| !m && o.uid == r.uid);
        if (*moved && clash) || out.iter().any(|o| o.uid == r.uid) {
            continue;
        }
        out.push(r.clone());
    }
    if out != before {
        cfg.firewall_rules = out;
        true
    } else {
        false
    }
}

/// Adds rules for `new_ids` that have none yet. Returns true when the config changed.
fn add_rules(cfg: &mut crate::config::Config, new_ids: &BTreeSet<u32>, now: &AppMap) -> bool {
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
            pkg: now
                .get(&uid)
                .and_then(|p| p.iter().next())
                .cloned()
                .unwrap_or_default(),
            block_wifi: cfg.fw_new_apps_wifi,
            block_mobile: cfg.fw_new_apps_mobile,
            ..Default::default()
        });
        changed = true;
    }
    changed
}

/// One scan against the previous one. Returns whether the config changed and the app set
/// to keep as known for the next scan.
fn apply_scan(cfg: &mut crate::config::Config, known: &AppMap, now: &AppMap) -> (bool, AppMap) {
    let (new, gone) = diff(known, now);
    // A scan that lost a large part of the apps is not trusted for removals (partial read).
    let trust_gone = gone.len() <= 5 || gone.len() * 4 <= known.len();
    // Nor is one where a large part of the apps looks new (a partial earlier scan): those
    // apps were on the phone already, so they get no rules.
    let trust_new = new.len() <= 5 || new.len() * 4 <= now.len();
    let mut changed = false;
    if trust_gone {
        changed |= cfg.forget_app_ids(&gone);
        changed |= reconcile_firewall(cfg, known, now);
    }
    if trust_new {
        changed |= add_rules(cfg, &new, now);
    } else {
        eprintln!(
            "[firewall] {} of {} apps look new at once; no rules added",
            new.len(),
            now.len()
        );
    }
    let next_known = if trust_gone {
        // Removed apps leave the known set too, so a reinstall counts as new.
        now.clone()
    } else {
        // Keep the apps this scan missed, or the next full scan would see them as new.
        let mut merged = known.clone();
        merged.extend(now.iter().map(|(u, p)| (*u, p.clone())));
        merged
    };
    (changed, next_known)
}

pub fn spawn(config: crate::config::SharedConfig) {
    tokio::spawn(crate::supervise("new-apps", move || watch(config.clone())));
}

async fn watch(config: crate::config::SharedConfig) {
    {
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
            crate::api::invalidate_app_cache();
            let Ok(list) = std::fs::read_to_string(PACKAGES_LIST) else {
                continue;
            };
            let now = parse_apps(&list);
            if now.is_empty() {
                continue;
            }
            let path = known_path();
            // First run: everything installed now counts as known (rules only get pinned).
            let known = read_known(&path).unwrap_or_else(|| now.clone());
            let (changed, next_known) = {
                let mut cfg = config.write().await;
                let (c, next) = apply_scan(&mut cfg, &known, &now);
                if c {
                    let _ = cfg.save();
                }
                (c, next)
            };
            if changed {
                eprintln!("[firewall] app rules updated after app changes");
                crate::api::trigger_iptables_reload();
            }
            write_known(&path, &next_known);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apps(list: &str) -> AppMap {
        parse_apps(list)
    }

    #[test]
    fn new_apps_get_rules_only_when_enabled() {
        let now = apps("com.a 10100 0 /data/a\ncom.sys 1000 0 /x\ncom.b 10200 1 /data/b\n");
        let ids: BTreeSet<u32> = now.keys().copied().collect();
        assert_eq!(ids.iter().copied().collect::<Vec<_>>(), vec![10100, 10200]);
        let mut cfg = crate::config::Config::default();
        assert!(!add_rules(&mut cfg, &ids, &now));
        cfg.fw_new_apps_mobile = true;
        cfg.firewall_rules.push(crate::config::FirewallRule {
            uid: 10100,
            block_wifi: true,
            ..Default::default()
        });
        assert!(add_rules(&mut cfg, &ids, &now));
        let r = cfg.firewall_rules.iter().find(|r| r.uid == 10200).unwrap();
        assert!(r.block_mobile && !r.block_wifi);
        assert_eq!(r.pkg, "com.b");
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

    #[test]
    fn known_file_reads_old_and_new_format() {
        let dir = std::env::temp_dir().join(format!("ihateads-known-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("known_apps");
        std::fs::write(&p, "10100\n10200\n").unwrap();
        let k = read_known(&p).unwrap();
        assert!(k[&10100].is_empty() && k.len() == 2);
        let now = apps("com.a 10100 0 /a\ncom.c 10300 0 /c\n");
        write_known(&p, &now);
        assert_eq!(read_known(&p).unwrap(), now);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recycled_uid_does_not_inherit_rules_and_new_app_block_applies() {
        let known = apps("com.old 10150 0 /a\ncom.keep 10160 0 /b\n");
        let mut cfg = crate::config::Config {
            fw_new_apps_wifi: true,
            ..Default::default()
        };
        // Old config: rule without a package, made for com.old.
        cfg.firewall_rules.push(crate::config::FirewallRule {
            uid: 10150,
            block_mobile: true,
            ..Default::default()
        });
        cfg.firewall_rules.push(crate::config::FirewallRule {
            uid: 10160,
            block_wifi: true,
            ..Default::default()
        });
        cfg.excluded_uids = vec![10150, 10160];
        cfg.https_uids = vec![1010150];
        // com.old uninstalled, com.new installed and got the same uid before the next scan.
        let now = apps("com.new 10150 0 /n\ncom.keep 10160 0 /b\n");
        assert!(apply_scan(&mut cfg, &known, &now).0);
        let r = cfg.firewall_rules.iter().find(|r| r.uid == 10150).unwrap();
        assert_eq!(r.pkg, "com.new");
        assert!(
            r.block_wifi && !r.block_mobile,
            "new-app block, not the old rule"
        );
        let keep = cfg.firewall_rules.iter().find(|r| r.uid == 10160).unwrap();
        assert_eq!(keep.pkg, "com.keep");
        assert!(keep.block_wifi);
        assert_eq!(cfg.excluded_uids, vec![10160]);
        assert!(cfg.https_uids.is_empty());
        // Nothing changes on a scan without app changes.
        assert!(!apply_scan(&mut cfg, &now, &now).0);
    }

    #[test]
    fn uninstalled_app_rule_dropped_and_reinstall_moves_rule() {
        let known = apps("com.x 10170 0 /x\ncom.y 10180 0 /y\n");
        let mut cfg = crate::config::Config::default();
        cfg.firewall_rules.push(crate::config::FirewallRule {
            uid: 10170,
            pkg: "com.x".into(),
            block_wifi: true,
            ..Default::default()
        });
        cfg.firewall_rules.push(crate::config::FirewallRule {
            uid: 10180,
            pkg: "com.y".into(),
            block_lan: true,
            ..Default::default()
        });
        // com.x moved to another uid (reinstall), com.y uninstalled.
        let now = apps("com.x 10190 0 /x\n");
        assert!(apply_scan(&mut cfg, &known, &now).0);
        assert_eq!(cfg.firewall_rules.len(), 1);
        assert_eq!(cfg.firewall_rules[0].uid, 10190);
        assert!(cfg.firewall_rules[0].block_wifi);
        // Another user's copy keeps its user part; system uids are untouched.
        let mut cfg = crate::config::Config::default();
        for uid in [1010170, 1000] {
            cfg.firewall_rules.push(crate::config::FirewallRule {
                uid,
                pkg: "com.x".into(),
                block_wifi: true,
                ..Default::default()
            });
        }
        apply_scan(&mut cfg, &known, &now);
        let uids: Vec<u32> = cfg.firewall_rules.iter().map(|r| r.uid).collect();
        assert_eq!(uids, vec![1010190, 1000]);
    }

    #[test]
    fn shared_uid_rule_stays_while_the_uid_lives() {
        let known = apps("com.s1 10300 0 /a\ncom.s2 10300 0 /b\n");
        let mut cfg = crate::config::Config::default();
        cfg.firewall_rules.push(crate::config::FirewallRule {
            uid: 10300,
            pkg: "com.s1".into(),
            block_wifi: true,
            ..Default::default()
        });
        let now = apps("com.s2 10300 0 /b\n");
        assert!(apply_scan(&mut cfg, &known, &now).0);
        assert_eq!(cfg.firewall_rules.len(), 1);
        assert_eq!(cfg.firewall_rules[0].pkg, "com.s2");
        assert_eq!(cfg.firewall_rules[0].uid, 10300);
    }

    #[test]
    fn partial_scan_never_wipes_rules() {
        let mut list = String::new();
        for i in 0..40 {
            list.push_str(&format!("com.p{} {} 0 /p\n", i, 10100 + i));
        }
        let known = apps(&list);
        let mut cfg = crate::config::Config::default();
        cfg.firewall_rules.push(crate::config::FirewallRule {
            uid: 10105,
            pkg: "com.p5".into(),
            block_wifi: true,
            ..Default::default()
        });
        let now = apps("com.p0 10100 0 /p\n");
        assert!(!apply_scan(&mut cfg, &known, &now).0);
        assert_eq!(cfg.firewall_rules.len(), 1);
    }

    #[test]
    fn partial_scan_keeps_missing_apps_known() {
        let mut list = String::new();
        for i in 0..40 {
            list.push_str(&format!("com.p{} {} 0 /p\n", i, 10100 + i));
        }
        let full = apps(&list);
        let mut cfg = crate::config::Config {
            fw_new_apps_wifi: true,
            ..Default::default()
        };
        // A partial read: the apps it missed stay known.
        let partial = apps("com.p0 10100 0 /p\ncom.p1 10101 0 /p\n");
        let (changed, next) = apply_scan(&mut cfg, &full, &partial);
        assert!(!changed);
        assert_eq!(next, full);
        // The next full scan finds nothing new, so no app gets blocked.
        let (changed, next) = apply_scan(&mut cfg, &next, &full);
        assert!(!changed);
        assert!(cfg.firewall_rules.is_empty());
        assert_eq!(next, full);
    }

    #[test]
    fn many_apps_new_at_once_get_no_rules() {
        let mut list = String::new();
        for i in 0..40 {
            list.push_str(&format!("com.p{} {} 0 /p\n", i, 10100 + i));
        }
        let full = apps(&list);
        let known = apps("com.p0 10100 0 /p\n");
        let mut cfg = crate::config::Config {
            fw_new_apps_mobile: true,
            ..Default::default()
        };
        let (changed, next) = apply_scan(&mut cfg, &known, &full);
        assert!(!changed);
        assert!(cfg.firewall_rules.is_empty());
        assert_eq!(next, full);
        // A few real installs still get blocked.
        let mut more = full.clone();
        more.entry(10500).or_default().insert("com.fresh".into());
        let (changed, _) = apply_scan(&mut cfg, &full, &more);
        assert!(changed);
        assert_eq!(cfg.firewall_rules.len(), 1);
        assert_eq!(cfg.firewall_rules[0].uid, 10500);
    }
}
