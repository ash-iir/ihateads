# Code review notes — branch `qa-fixes`

First-pass review (Nov 30, 2026): all module shell scripts, `main.rs`, targeted
passes over the Rust sources. Full line-by-line read of `dns.rs` / `https.rs` /
`filter.rs` / `api.rs` still pending.

## Bugs found

1. **main.rs `detect_active_net_table()` picked the wrong rule (FIXED here).**
   It parsed the `32000: from all unreachable` policy rule and returned its last
   token (`unreachable`) as the "table name". `last_table` therefore never
   changed, so the 8s network watcher never fired and WireGuard routes were
   never refreshed on a wifi <-> 5G switch. Mirrored the correct logic from
   `wireguard.sh get_active_net_table()` (`fwmark 0x0/0xffff lookup <table>`,
   skipping `unreachable` / `local_network` / table 198, plus a default-route
   fallback).

2. **iptables.sh: silent no-filter window for IPv6.** If a kernel has neither
   `ip6table_nat` nor `ip6table_mangle`, `start_dns_v6` does nothing and IPv6
   DNS (5G) goes through unfiltered with no log line. Should log a clear warning
   (and ideally set module.prop status accordingly).

3. **iptables.sh IPv6 TPROXY path covers UDP 53 only.** The no-nat mangle path
   redirects IPv6 UDP 53 but not TCP 53. Rare on carriers, but it is a gap
   Android Private DNS fallback can hit.

4. **cacert.sh skips `*zygote_next*|*_zygote_native*` processes.** Anything
   spawning out of those namespaces never gets the mounted CA until a full
   restart, which shows up as "MITM works everywhere except app X".

5. **uninstall.sh deletes `/data/adb/ihateads` wholesale.** That takes the
   user's WireGuard `.conf` (private keys), custom lists, and config.json with
   it, with no backup or export step. Data-loss trap for a settings mistake.

6. **service.sh stale-PID edge.** If the daemon dies 2s after start (port
   conflict, missing lists dir), the PID file lingers and later `kill -0` checks
   in action.sh against a recycled PID are only guarded by boot_id, which is
   fine across reboots but not within one.

7. **customize.sh zero-reboot sync replaces the running binary.** `rm -rf`
   + `cp -af` on `LIVE_MOD/bin` happens before the old daemon is killed in the
   new service.sh run. Linux keeps the old inode for the running process so it
   works, but it is order-dependent; killing first, then syncing, is safer.

## Improvement ideas

- **Task supervision:** the DNS/HTTPS/API tokio tasks are spawned without any
  JoinHandle monitoring; a panic in the DNS engine silently kills filtering
  until reboot. Restart-with-backoff wrapper is cheap and high value.
- **CI:** add `cargo clippy -- -D warnings` and `cargo fmt --check` to the
  release workflow, plus a `cargo test` step (proxy.rs already has unit tests
  worth keeping green).
- **Filter engine benchmark:** with 440k+ rules, worth a micro-benchmark of the
  match path before/after any refactor (RAM/CPU is the product's headline).
- **WebUI:** `app.js` is one 72 KB file; splitting it by panel would make the
  WebUI maintainable.
- **Uninstall UX:** offer a config/keys backup export before wiping data.
