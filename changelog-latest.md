## [1.0.163]

- **Security**: websites can no longer add a userscript through the 1-click installer; only its own confirm dialog can. Filter-list scriptlet arguments can no longer break out of their script tag, and websites can no longer add element picker rules or detect installed userscripts.
- **Home network names** (router, NAS, printer) keep working after their DNS cache entry refreshes and are no longer sent to the public DNS server; right after a network switch they are no longer sent to the previous network's DNS.
- **Block ECH** stays in effect for frequently visited sites after their DNS answers refresh.
- **Updates**: the automatic return to the previous version after a failed update now really starts it.
- **Per-app rules follow the app**: a new app that gets an old app's ID starts clean, and "Block new apps" applies to it.
- **Faster**: quicker DNS and HTTPS rule checks and list loading, DNS filtering starts sooner after start-up, faster first visits to new sites, and page rewriting no longer runs on the network threads.
- **Less memory** for large pages, userscript downloads, open connections, SNI blocking and imported NordVPN configs.
- **DNS**: lookups give up within about 5 s on a dead network instead of about 10 s; Bypass apps and per-app DNS rules also apply to DNS over TCP; IPv6 privacy address changes no longer flush the DNS cache or reconnect the VPN.
- **Scam warning page** also shows for dangerous subdomains of domains already blocked by ad lists.
- **URL rules** like `||host*` now match the way filter lists expect.
- **WebUI**: Firewall and Bypass lists react instantly to chip taps and keep focus; Site Scripts and the app page no longer reload unchanged data; faster start in languages other than English.
- **Fixes**: lowering a performance limit while pages load can no longer leave filtering stuck; a settings change that fails is no longer partly applied; userscript values are saved less often and safely; non-UTF-8 file names and cookies are no longer garbled; crafted certificate files can no longer keep the CPU busy; uninstall removes the DNS redirect before stopping the service.
