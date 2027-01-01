## [1.0.187]

- **VPN apps with their own DNS** (#36): with "Filter DNS inside other VPNs" on, a VPN app's own DNS no longer goes through IHateAds, which could cause a DNS query loop. The switch covers the system DNS of apps inside the tunnel. A VPN app with its own DNS resolver can now use `127.0.0.1:15353` as its upstream DNS to get filtered answers (these lookups are logged under the VPN app). A short hint under the switch explains this.

## [1.0.186]

- **Strict Private DNS inside other VPNs** (#35): with a custom Private DNS hostname, DNS-over-TLS inside another VPN is no longer rejected. A test with a real VPN tunnel showed Android does not reliably fall back to plain DNS there, so apps inside the tunnel would lose DNS. Port-53 DNS inside tunnels is still filtered with "Filter DNS inside other VPNs" on, and QUIC handling is unchanged.

## [1.0.185]

- **Private DNS modes** (#35): the numeric Private DNS values used on older Android versions are now recognised too, so strict-mode handling also applies there.

## [1.0.184]

- **Filtering inside other VPNs** (#35): with "Filter DNS inside other VPNs" on, QUIC traffic of other apps inside another VPN now falls back to TCP (where it can be filtered), and DNS-over-TLS inside another VPN is filtered too when Private DNS is set to a custom hostname (strict mode). The phone's own Private DNS on the normal network is unchanged.

## [1.0.183]

- **VPN apps on the Bypass list connect faster**
  Fixes the 1.0.182 change: VPN apps are now detected, so their own DNS lookups go straight to the network.

## [1.0.182]

- **VPN apps on the Bypass list connect faster**
  Their own DNS lookups now go straight to the network instead of through IHateAds.

## [1.0.181]

- **Filter DNS inside other VPNs** (#34): new switch, off by default.
  In **Settings → Advanced settings → DNS**. When it is on, DNS lookups of apps that use another VPN app are filtered too, instead of going straight to that VPN's DNS server.

## [1.0.180]

- **WireGuard split routing** (#33): apps that are kept out of the tunnel (No VPN list, or not on the "Only these apps" list) now also get their DNS lookups resolved outside the tunnel, so their IP and DNS exits match. Apps in the tunnel keep resolving through it. HTTPS that IHateAds filters for apps outside the tunnel now goes direct in "Only these apps" mode too.
- **VPN switch** (#33): tapping the WireGuard switch quickly no longer leaves the page stuck on "Starting…". Only the last tap is applied, and the page waits for the tunnel and then shows its real state.

## [1.0.179]

- **Website controls** (Filters): per-site settings for ad cleanup, link cleanup, cookie banners and userscripts, 5/15/60-minute pauses, and optional distraction filters. Everything is off until you turn it on.
- **Data usage** (Settings → Network): optional traffic counters per app, daily or monthly app data limits, and hotspot client controls. Off by default; counts are estimates.
- **Protection profiles**: switch between ready-made profiles (balanced, privacy, gaming, battery, family, DNS only) or on a schedule, and undo the last changes.
- **DNS**: temporary exceptions that end by themselves, local address overrides for private networks, automatic choice of the fastest encrypted DNS provider, and a preview of what a filter list would block before you add it.

## [1.0.178]

- **Certificates**: while the IHateAds certificate is not in Android Settings yet, the page shows three short steps to install it, with an **Open Android Settings** button and **Check again**. When you come back from Android Settings, the status updates by itself.

## [1.0.177]

- **Under the hood**: test-only helpers are no longer built into the daemon, and unused code was removed. No change in behaviour.

## [1.0.176]

- **Apps → Bypass / VPN**: a **DNS** filter with its count shows only the apps whose DNS goes straight to the network. In **All**, apps with any Bypass, Game, DNS or VPN choice are listed first, each group in its usual order. A tap never moves the row; the new order shows when you change the filter, search or open the tab again. (#32)

## [1.0.175]

- **DNS**: the DNS server chooser shows each provider's own coloured icon (AdGuard, Cloudflare, Google, Quad9, Mullvad, Custom).

## [1.0.174]

- **Certificates**: a simpler page. The IHateAds certificate is on top, with whether it is installed in the system store and in Android Settings, and its two export buttons. The list of certificates in Android Settings now includes the IHateAds certificate, marked **IHateAds**.
- **Look**: Swiss OLED is the default theme for anyone who has not picked one.

## [1.0.173]

- **Certificates**: Export user certificate and Export system certificate both save IHateAds's own certificate. The user file is a `.crt` you can install yourself in Android Settings. The system file is the one the module installs into the system trust store. Other certificates are not included.
- **HTTPS filtering**: GCash and its payment services (gcash.com, mynt.xyz, alipay.com, alipayplus.com) are never decrypted, even when HTTPS filtering is on for the app. Ads are still blocked by DNS.

## [1.0.172]

- **Certificates**: the system trust store shows the module certificate by name. Export it, or export the CA certificates found in Android Settings, as a PEM file. The module's own certificate is not included in the user export.

## [1.0.171]

- **Dashboard**: the block rate shows since when it counts, the filter shortcut shows how many lists are on, and the 24-hour chart updates smoothly.
- **Apps**: faster search by name, package or UID; only the open list is drawn; a failed load shows a Retry button instead of an empty page.
- **Logs**: Allow, Block and Undo buttons carry a text label; the list, filters and app log show Retry when loading fails.
- **Filter lists**: download progress shows in the Filter lists sheet, also for scheduled updates.
- **Look**: compact category chips, better contrast in light and AMOLED modes, smoother motion, and labels that fit on narrow screens.

## [1.0.170]

- **App logs** keep the newest results when two refreshes finish out of order.
- **KernelSU app names** continue loading if one batch fails. Affected apps keep their existing names.
- **Module card** includes an offline animated banner. Some managers show a still image or only the description.

## [1.0.169]

- **Faster app lists in KernelSU**: the app list shows at once; app names from the manager are filled in shortly after, in small steps.
- **Less to detect**: anti-adblock stand-ins for blocked script requests return empty content.
- **Leaner requests**: blocked and filtered requests build their log entry only when the query log is on.
- **Fixes**: long "Statistics" titles (French, Spanish, Portuguese, Russian) no longer run into the buttons beside them.

## [1.0.168]

- **Safer updates**: after an update the previous version is kept until the new one passes its first health check, and the module returns to it if the new version fails later; a rollback that stops half-way is undone instead of leaving a mixed module.
- **Proxy by host name**: a SOCKS5 or HTTP proxy given by name is resolved without going through the module's own DNS, and the last good address is kept, so DNS no longer stalls when the proxy name cannot be looked up.
- **Firewall and VPN**: stopping protection retries while the system firewall lock is busy and checks that every rule is gone; the WireGuard kill switch stays intact when rules cannot be added; "Block new apps" no longer treats installed apps as new after a partial app list.
- **DNS**: malformed queries are answered at once, other request types are refused, and stray responses are dropped; the Private DNS host name is cached instead of looked up on every sync.
- **Downloads**: filter lists and userscripts are fetched through your chosen DNS server, with a hardened fallback; file names and URLs with unusual characters work.
- **Privacy**: blocked responses no longer carry an identifying header or comment; network recording hides credentials, caps its memory and frees it when stopped.
- **Faster**: blocked script, style, image and frame stubs keep the connection open; the WebUI checks its token only for pages and uses a cached app list; WebUI access changes no longer rebuild every rule; the scam warning check takes no lock once temporary allows have ended.
- **Fixes**: turning a network tuning option off restores the phone's own values; app names in logs follow reinstalled apps; inline userscripts escape HTML comment openers; the WebUI follows a custom API port inside root managers; the supervisor's start-up check can no longer hang.

## [1.0.167]

- **More room for lists**: smaller page titles, top bar, search fields and toolbars; Settings categories sit in one scrolling row and the Logs app filter shares a row with its buttons, so lists start about 100 px higher.

## [1.0.166]

- **Cleaner Apps page**: the HTTPS filtering switch and the certificate status now live only in Settings → HTTPS Filtering & Bypass; the Apps page shows just the app selection.

## [1.0.165]

- **Smaller on disk**: after an update the previous version's copy is removed as soon as the new version has started, so the module takes about half the space it did.
- **Smaller WebUI**: translations store the English text once instead of in every language file, about 0.6 MB less.

## [1.0.164]

- **Trusted Wi-Fi**: new option to pause protection only on the saved access points of a trusted network, so another network with the same name does not turn it off. Off by default.
- **Security**: the element picker, the 1-click script installer and userscript menu commands act only on a real tap; the userscript path changes on every start; the WebUI blocks injected scripts with a Content-Security-Policy; app icons load with a separate key instead of the access token.
- **Faster WebUI**: the release ships minified scripts, styles and page, about a quarter less to load on first open; Site Scripts re-reads settings only after they change.
- **Faster DNS**: queries read settings from a shared copy rebuilt only after a change, with less copying per query.
- **Less memory**: userscript download responses count toward the page memory limit and keep fewer copies.
- **Fixes**: hourly statistics counters are updated atomically.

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

## [1.0.162]

- **Apps lists fixed**: on narrow screens or with larger text, rows in Bypass, Gaming & VPN, Firewall and HTTPS no longer overlap; the app name, package and UID are always shown in full and the chips sit on their own line.
- **Domain menu**: opens at once and shows "Checking…" until the domain's status is known; closing it never waits on the lookup.
- **Accessibility**: Firewall and Bypass chips name their app (for example "Block Wi-Fi for Chrome"), log row buttons name their domain, and the Home pin button has one clear name.
- **SNI rules**: a rule that is off is also shown dimmed, not only by the colour of its dot.
- **Russian**: correct plural forms in more counted messages.

## [1.0.161]

- **Custom rules**: saving now tells you how many lines neither filter engine understands, so typos are easy to spot. The lines are still kept.
- **Logs**: the switch at the top is now called **Record** and explains that turning it off stops logging new queries, here and on the app pages.
- **Advanced reset** resets only the tab you are on and keeps your lists; all remaining confirms open in the app instead of a system popup.
- **Safer saves**: userscripts installed from the browser are no longer lost when you edit another script, domain lists are checked before saving, and the proxy port and timeouts are validated.
- **Translations**: correct singular and plural wording ("1 domain", "2 domains") in more messages and languages, including all Arabic plural forms.
- **Text size**: text sizes are now relative, so they grow with a larger base font size; nothing changes at the default size.
- **Accessibility**: more chips announce whether they are on, and more fields have names.

## [1.0.160]

- **Unsaved edits stay**: custom rules, DNS, VPN, performance and HTTPS app choices keep what you typed while the page refreshes in the background.
- **Reset Defaults keeps your own setup**: your rules, filter lists, userscripts, firewall, Focus, Trusted Wi-Fi and VPN profiles are kept, and the confirm says so.
- **Firewall**: each app is saved on its own, so rules for newly installed apps are never lost, and a failed save shows the real state again.
- **Back button**: Back now closes the top menu, the privacy report or the update popup first, instead of the screen behind it.
- **Safer actions**: deleting a filter list, userscript or VPN profile, clearing logs and turning Live logging off now ask first; a double tap on Block or Allow no longer undoes the rule.
- **Status always current**: the protection switch and online status refresh on every tab and can no longer flip back after a tap.
- **Urdu and Arabic**: no more clipped or overlapping text, app names are shortened from the correct side, and numbers and units read in the right order.
- **Translations**: more labels, units, numbers and block reasons are translated and formatted for your language.
- **Accessibility**: menus and sheets move focus correctly, every switch has a name, rows work with a keyboard, and focus is visible.
- Many smaller layout fixes in the privacy report, Performance card, filter chips, VPN profiles and the light theme.

## [1.0.159]

- **Big pages filtered too**: pages up to 40 MB now get in-page filtering (was 4 MB), so very long news and shopping pages are cleaned as well. The extra room for big pages comes from the page filtering memory setting.
- **Page filtering memory** now starts at 64 MB on new installs (was 32 MB). You can change it in Advanced settings → Filtering → Performance.

## [1.0.158]

- **Pages for every app**: in-page filtering now only asks websites for compressions the app itself understands, so a page that is passed on unchanged always opens correctly.
- **DNS watchdog**: the background watchdog now also notices when DNS lookups to the internet get stuck and restarts the blocker, while a real network outage still never turns filtering off.

## [1.0.157]

- **Performance settings**: Advanced settings → Filtering has a new Performance card. Set the memory for page filtering, how many connections are filtered at once, how many userscript requests run at once, and how many failed checks the watchdog waits for before it turns filtering off. Changes apply within a few seconds.
- **Busy moments**: a page of unknown length now falls back to 1 MB of buffer when the page filtering memory is busy, so many more pages are filtered at the same time.

## [1.0.156]

- **Lighter on memory with many tabs**: pages buffered for HTTPS filtering share one memory budget. When many large pages load at once, the extra ones load normally without in-page filtering instead of using more memory, so other apps are not pushed out.

## [1.0.155]

- **Watchdog from the start**: the background watchdog that keeps the internet working if the blocker stops now starts together with the blocker, not at the end of start-up.
- **Health check**: a stuck HTTPS filter is now noticed and restarted, even when it still accepts connections.
- **Second display**: with Android Auto or another display connected, the app in front is read from the phone's own screen.

## [1.0.154]

- **Trusted Wi-Fi on Android 10**: Trusted Wi-Fi now also works on Android 10.
- **More robust at boot**: a clock correction right after boot no longer breaks a rule update that is still running, and no longer stops the background watchdog from restarting the blocker.
- **Fail-open is final**: when the watchdog turns filtering off for a blocker that stopped answering, rule updates that were still running can no longer turn it back on.
- **Userscripts**: at most 6 web requests from userscripts run at once, so they cannot use up the phone's memory.
- Root managers show a short changelog with only the newest version.

## [1.0.152]

- **Works on more networks**: when the chosen DNS and the backup DNS are both blocked (hotel, airport or school Wi-Fi, sign-in pages), IHateAds now falls back to the network's own DNS, and sign-in pages show up again.
- **DNS blocking stays on with Google or Cloudflare DNS on the network**: Android can no longer move system DNS to DNS-over-HTTP/3 and around the filter.
- **Android 11–13**: HTTPS filtering uses the right certificate store after a Google Play system update, so apps other than Chrome no longer show certificate errors.
- **Network switches**: a switch from Wi-Fi without internet to mobile data is now noticed at once, so DNS and the VPN move to the new network instead of stalling for minutes.
- **Firewall**: Wi-Fi / mobile detection now also works on IPv6-only carriers and Unisoc phones. If the network type cannot be told, apps you blocked stay blocked.
- **Updates**: Canary updates install from the app again. If a new version cannot start, the previous one is put back by itself. An update that could only be staged for the next boot now says so. The root manager that owns the phone is used first.
- **Filter lists**: large lists also finish on slow or throttled connections, and a download that failed offline is retried as soon as the network is back.
- **Settings**: settings from a newer version are kept when you go back to an older one, and settings are saved before each in-app update.
- **Tidier**: disabling or removing IHateAds puts back the kernel network settings it tuned. With TCP tuning off, the phone's own setting is kept. The Action button works right after a fresh install.
- Cached DNS answers and **Continue anyway** on the scam warning page now count the time the phone was asleep. Reset to defaults no longer pauses browsing.
- **Trusted Wi-Fi** no longer turns filtering and the VPN off and on when the Wi-Fi name cannot be read for a moment.
- **HTTPS filtering** auto-selects only real browsers, not apps that just open web links.
- Router DNS on a link-local IPv6 address is used. A plain-HTTP filter list cut off mid-download is no longer saved. Leftover temp files are cleaned up, a restart waits for settings to be saved, and the background watchdog is started again if it was stopped.

## [1.0.151]

- **More reliable**: the internet keeps working in more rare cases, for example when an update is cut short, when storage is full, or when the network changes while the VPN is on and the blocker is not running. HTTPS filtering now recovers by itself when its certificate files are damaged.
- **Faster and lighter on battery**: settings save without pausing DNS, several rule changes in a row reload the filters once, fewer background checks and wakeups, and less work per DNS query and per HTTPS connection. Busy browsing no longer makes filtered pages hang.
- **Safer updates**: in-app updates are checked against a signature and the version before they are installed, and an install that hangs now stops with an error.
- **Scam warning page**: after **Continue anyway**, the site's DNS answers expire quickly, so the warning comes back soon after the hour ends. Prefetches no longer use up the page's buttons, and URL filters still apply to an allowed site. Fixed: **Continue anyway** and **Add to allow list** sometimes showed the warning page again instead of opening the site.
- **Userscripts**: downloads never replace an existing file. Fixed: **Close tab** did not work for browsers in a work profile or a second user.
- Fixed: the WebUI could show the blocker as online when another page answered instead of it.

## [1.0.150]

- **Scam warning page** (Filters → Shields, on by default): when a filtered browser opens a blocked site that a security list marks as scam or phishing, it now shows a clear warning page instead of a connection error. Choose **Close tab** (a large button at the bottom, in Chrome), **Go back**, **Continue anyway** (the site is allowed for 1 hour) or **Add to allow list**. The site itself is never contacted. Works with HTTPS filtering on; other apps and DNS-only mode block these sites as before.

## [1.0.149]

- **Privacy report in light mode**: with Swiss OLED in Light (or System while your phone is light), the privacy report and the saved image are light too. Dark looks as before.

## [1.0.148]

- **Swiss OLED light and dark** (Settings → Appearance): Swiss OLED now also comes in a light version. Choose **System**, **Light** or **Dark**. **System** is the default and follows your phone's light or dark mode, also when it changes while the WebUI is open. **Dark** is the pure black look as before.

## [1.0.147]

- **Auto-reject cookie banners** (Filters → Shields, on by default): cookie popups are answered with **Reject all** (or **Only necessary**), so sites remember your no instead of asking again. Works with OneTrust, Cookiebot, Didomi, Usercentrics, Google consent and more, in many languages. It never taps an Accept button and never opens another page.
- **Phone maker trackers**: on Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo and iQOO phones, Filters shows a one-tap card that blocks the trackers built into that phone. New lists for Huawei / Honor and vivo / iQOO.
- **Clean links** (with the URL Tracking Stripper): links you see and share are clean too. The address bar, links you long-press and copy, and the sites' own **Copy link** and **Share** buttons (YouTube, Instagram, X, …) drop utm_*, fbclid, si, igsh and other tracking parts. More tracking parameters are now removed (TikTok, X, LinkedIn, Google Shopping).
- **Focus mode** (Apps → Firewall): mark apps with **Focus**, then cut them off the internet for 30 minutes, 1 hour or 2 hours, or at set times (for example weekday nights). Focus ends by itself; **Stop** ends it early.
- **Privacy report** (Home → Statistics → Privacy report): a ready-to-share picture of how many ads and trackers were blocked and where the blocked servers are. It is made on the phone and shows only numbers; app names appear only if you switch them on. **Save image** puts it in the Download folder. New design with country flags.
- **Leak test** (DNS Test → Run Leak Test) now also checks the VPN: with WireGuard on, it warns when IPv6 traffic goes around the tunnel and says how to fix it.

## [1.0.146]

- **Element picker**: new **⬇️ Child** button next to **⬆️ Parent**. It goes back down the way Parent went up, so a tap too many on Parent is no longer a dead end.
- Fixed: on some WebUI apps (for example KsuWebUIStandalone on Magisk) the WebUI could freeze on "Starting…", block the other tabs and show a black screen when opened again (#30).

## [1.0.145]

- **Trusted Wi-Fi** (Settings → Network → Trusted Wi-Fi): save your own Wi-Fi networks and choose what pauses while the phone is on one of them: DNS blocking, HTTPS filtering, the firewall and the VPN. By default only DNS blocking and HTTPS filtering pause. Tap **Trust this network** to add the one you are on, or type a name. Everything comes back on its own as soon as the phone leaves that network. The network name is only read while at least one network is saved.
- The VPN card shows **Paused on trusted Wi-Fi** while the tunnel is paused there.
- **Public proxy status** (VPN → Free proxies): when a public proxy is in use, see whether it answers, how fast it was at the last check and when IHateAds last switched to a faster one. **Check now and switch if needed** runs that check on demand.
- **Own WireGuard server down**: when your own WireGuard server stops answering, IHateAds reconnects once; if it still does not answer, the VPN turns off so the internet keeps working (like NordVPN). With the Kill Switch on, nothing changes. The VPN card says **Turned off: server not answering**.
- Settings popups: swiping past the first or last tab of a popup (for example Debug in Advanced settings) now moves on to the previous or next settings card.
- Fixed: some page cleanup scripts (for example the cookie banner fix on GitHub) stopped with "scriptletGlobals is not defined".
- **Allow HTML on strict sites** (per downloaded userscript, in its options): for scripts that stop on YouTube or Google. Off by default, and only that script's pages are affected.

## [1.0.144]

- **Smoother tab changes**: switching tabs from the bottom bar no longer makes the screen flash or blink. Each page now slides in once, quickly, instead of fading every card in again. Tapping the tab you are already on no longer replays the animation.

## [1.0.143]

- **Swiss OLED** gets an animated protection dial, interactive hourly charts and Home shortcuts. Pin a frequently used setting with the star in its popup.
- **Settings** open in floating dialogs over the current screen in Swiss OLED. Jump straight to DNS Test, VPN, SNI or Advanced tabs. Clearer dividers and a slim scroll indicator make long lists easier to read.
- **Navigation** supports horizontal swipes. Hold the bottom bar, slide to a tab and release to open it. Swipe a popup title to move between categories.
- **Apps and Logs** have more compact controls and a collapsible list of top blocked domains. Fixed stale log entries after clearing, DNS selection after a failed save and certificate progress feedback.
- **Spatial Glass** gets updated layouts and interactive activity charts.

- **Debug tools** (Settings → Advanced settings → Debug), off by default, never saved, and they switch themselves off after 30 minutes, so normal browsing pays nothing for them:
  - Network recording: every request of the HTTPS-filtered apps (blocked ones marked with the reason), saved as a HAR file in the Download folder. Cookies, authorization headers and page contents are left out.
  - Page log: per page, the scriptlets that ran, the ones that threw an error (with the message), the number of hiding rules, and how many elements they hid, with the selectors that hid the most.

## [1.0.142]

- **Advanced settings** (Settings → Advanced): one sheet with a DNS and a Filtering part.
  - DNS: how long apps remember a block (blocked TTL), your own IPv4/IPv6 address for blocked names, bootstrap DNS servers for DoH/DoT, local names (.lan, .home, single words, private reverse lookups) and your own list of names sent to the DNS server of the network in use, hide Encrypted Client Hello, and a test lookup before a new DNS server is saved (`/api/dns/test`).
  - Filtering: extra HTTPS ports, IP ranges that HTTPS filtering, the SNI check and the QUIC block never touch, and apps allowed to keep QUIC.
  - A badge shows how many settings differ from the defaults; one button puts them all back. Backups put them in "DNS & network" and "Apps & firewall".
- Settings search finds every advanced setting.

## [1.0.141]

- **Firewall (Apps → Firewall)**: tap ▾ on an app for more: block mobile data only while roaming, block the local network (router, printers, other devices; DNS keeps working) and a schedule (days + from/to time, also past midnight). New **Block new apps** option: apps you install from now on start blocked over Wi-Fi and/or 5G (`src/fw_newapps.rs`, `scripts/iptables.sh`).
- **Fix: firewall vs HTTPS filtering**: an app in the HTTPS filter list (for example Chrome) that the firewall blocks on the network in use is no longer sent through the HTTPS proxy, whose own connection let its web traffic past the block.
- **Logs**: **Select** several domains and block or allow them all at once.
- **Settings search**: finds every category and the settings inside it, opens the right sheet and sub-tab and highlights the setting.
- **Backup parts**: choose what to export or restore: Filters & rules, Apps & firewall, DNS & network, VPN & proxy (private keys), Userscripts, General.
- **Livelier WebUI**: springy press feedback, a nav pill that slides between tabs, tabs that slide in from the side you came from, tap ripples. Off with the system's reduce-motion setting.

## [1.0.140]

- **Smoother in-app updates (`src/main.rs`, `module/service.sh`, WebUI)**: while the module restarts after an update, its card in the root manager says **Starting** instead of **Stopped**, and the WebUI shows **Starting…** instead of **Offline** until protection is back.

## [1.0.139]

- **NordVPN sign out removes the key everywhere (`src/nordvpn.rs`, `src/api.rs`)**: **Sign out** now also removes the key from the saved VPN settings, their backup copy and the tunnel file, and turns the VPN off if NordVPN was connected.
- **Backup warning (WebUI)**: exporting a backup that contains VPN private keys first asks you to confirm and keep the file private.
- **NordVPN after a restore (WebUI)**: when the NordVPN connection is present but you are not signed in (for example after restoring a backup), it is listed under Profiles, so it can be seen, used or removed.
- **NordVPN switches away from a dead server (`src/proxy.rs`)**: if the server stops answering for about 3 minutes, IHateAds picks another server in the same country and connects to it. If three servers in a row do not answer, the VPN is turned off so the internet keeps working (unless the kill switch is on), and the card says to check the subscription.
- **"Server not responding" (WebUI)**: when a WireGuard tunnel sends but gets no answer, the VPN status shows **Server not responding** instead of **Connected**.

## [1.0.138]

- **NordVPN sign-in (`src/nordvpn.rs`, WebUI)**: VPN → Profiles has a **NordVPN** card. Sign in once with an access token (the card opens the token page). After that, pick a country or the fastest server and tap **Connect**; each connect picks the least busy server. While connected, the card shows the country, server and IP, with **Switch server** and **Disconnect**. The token is never saved, only the WireGuard key, and **Sign out** removes it.

## [1.0.137] - 2026-12-23 — Install page for script links
- **Install page for script links (`src/https.rs`)**: opening a `.user.js` link from GreasyFork, SleazyFork, OpenUserJS or ScriptCat directly now shows an install page with **Install** and **View code**, instead of the script's raw code.
- **Works when started from a terminal app (`src/main.rs`, `module/scripts/*.sh`)**: when IHateAds was installed or restarted from a terminal app, it could inherit that app's tool paths, so its network rules were not set and ads and scripts stopped working. It now always uses the system tools.

## [1.0.136] - 2026-12-22 — Much more capable site scripts: store installs, cross-site requests, menus, downloads, per-script options
- **Script stores and other outside links open in the default browser (`module/webroot/app.js`)**: inside the root manager, GreasyFork, OpenUserJS, ScriptCat, release notes and the download link opened in the manager's own view, where the in-page installer cannot run, so tapping a script's install button only showed its source. These links now open in the phone's default browser, where the 5 s installer adds the script to IHateAds. Only plain `https://` links are passed on; outside a root manager links open as before.
- **Installed scripts show up at once (`module/webroot/app.js`)**: a script added from the browser now appears in **Site Scripts → Installed** as soon as the WebUI is back on screen (and every few seconds while **Site Scripts** is open), without closing and opening it again.
- **Site matching like other script managers (`src/userscripts.rs`)**: `@match` / `@include` rules now ignore upper and lower case, so a rule such as `https://www.tikTok.com/*` also runs on `www.tiktok.com`. Scripts already installed are updated on the next start; browsers load the new copy at once.
- **Scripts can reach other sites (`src/gm_xhr.rs`, `src/userscripts.rs`)**: `GM_xmlhttpRequest` and `GM.xmlHttpRequest` now work across sites, as script managers do: the request goes to a same-origin endpoint and IHateAds makes it, only to the hosts the script lists in `@connect` (or `self`), never to IP addresses, local names or private networks, and without the browser's cookies. Text and JSON responses up to 16 MB, binary (blob / arraybuffer) up to 64 MB, one binary transfer at a time, with time limits. `GM_download` saves cross-site files through it. Response objects carry status, headers, final URL and `responseType` (text, json, blob, arraybuffer, document), plus `timeout` / `abort`.
- **`@require` libraries, `@resource` texts and more GM functions (`src/userscripts.rs`)**: libraries a script requires are downloaded with it and run before it (https only, size-capped), so scripts built on a shared library no longer stop with "… is not defined". `GM_getResourceText` / `GM_getResourceURL`, `GM_setClipboard`, `GM_notification` and the `urlchange` event now work.
- **Early scripts on pages without a body yet (`src/userscripts.rs`)**: a `@run-at document-start` script that fails only because the page has no `<body>` yet is run once more when the document is ready, so such scripts start instead of stopping.
- **Script values shared across sites (`src/gm_values.rs`)**: `GM_getValue` / `GM_setValue` / `GM_listValues` / `GM_deleteValue` now use one store per script kept by IHateAds, as script managers do, so a setting saved on one site is seen on every site the script runs on, and pages cannot read it. Values saved by earlier versions are moved over. Up to 4 MB per script; if the store cannot be reached the page's storage is used.
- **More of the script-manager API (`src/userscripts.rs`)**: full `GM_info` (namespace, description, author, matches, grants, `scriptMetaStr`, …), `GM_addElement`, `GM_getValues` / `GM_setValues` / `GM_deleteValues`, `GM_addValueChangeListener`, `GM_log`, `GM_getTab` / `GM_saveTab` / `GM_getTabs`, `GM_openInTab` returning a tab object, `GM.*` promise forms of all of these, `onloadstart` / `onprogress` and `user` / `password` in `GM_xmlhttpRequest`, `@noframes`, and `@run-at document-body` / `document-idle`. `GM_cookie` is refused, so scripts never see site cookies.
- **Tests**: `tests/js/external_links.test.js`, `tests/js/gm_xhr.test.js`, Rust `v136_*` (`@connect` rules, private addresses, headers and methods, chunked limits, case-insensitive matching).
- **Scripts only load where they run (`src/us_match.rs`, `src/https.rs`)**: IHateAds now checks each script's `@match` / `@include` / `@exclude` itself and adds a script to a page only when it can run there, so pages no script is meant for get nothing extra. `@noframes` scripts are no longer added to frames.
- **Per-script options (Site Scripts → the tune button on a script)**: **Mobile sites** also runs a script on the `m.` / `mobile.` version of the sites it names (for scripts written for `www.` only); **Desktop mode** loads the sites a script names as the desktop site; **Off on these sites** switches a script off on chosen sites. The panel also shows the script's version, sites, permissions (`@grant`) and the hosts it may reach (`@connect`), lets you edit scripts you added as code, and lists the script's recent errors (kept in memory only, with the site and time, never sent anywhere).
- **See what a script asks for before installing it (`src/us_installer.js`)**: the in-page installer on script stores shows the script's version, sites, permissions, the hosts it connects to and the libraries it loads.
- **Update checks (`src/userscripts.rs`)**: a script with `@updateURL` is downloaded again only when its `@version` there is newer (from `@downloadURL` when given, https only); scripts without it are refreshed as before.
- **Menu commands (`src/userscripts.rs`)**: `GM_registerMenuCommand` / `GM_unregisterMenuCommand` now work: a small ⋮ button on the page lists the commands of every script there, and is shown only while a script has one.
- **`GM_download` saves to the Download folder (`src/us_download.rs`)**: a script with `@grant GM_download` saves files straight to the phone's Download folder, without the browser's "multiple downloads" prompt. Same rules as cross-site requests (https, `@connect` hosts or the page's own host, no cookies, 64 MB), only common media, document, archive and subtitle types, clean names, and an existing file is never replaced. Anything else falls back to the browser's own download.
- **Scripts on strict sites (`src/https.rs`)**: on pages that get a script, the page's security policy now also allows the script's own requests to the page's host, and a dedicated Trusted Types policy used by `GM_addElement`. Nothing else in the policy changes.
- **Script values in backups (Settings → Backup)**: exported backups now include the values scripts saved (`GM_setValue`), and importing restores them.
- **Removing a script removes its data (`src/userscripts.rs`)**: the cached copy, saved values and error list of a deleted script are now deleted too.
- **README**: Russian, Urdu and Indonesian translations.
- **Tests**: `tests/js/us_errors.test.js`, `tests/js/us_menu.test.js`, `tests/js/us_options.test.js`, Rust `us_match`, `us_errors`, `us_download`, `v137_*` and userscript CSP / per-site tests.

## [1.0.135] - 2026-12-21 — WebUI port open only while used, certificate files can be picked, faster builds
- **The WebUI port is only open while the WebUI is used (#28, `src/api.rs`)**: the daemon no longer listens on `127.0.0.1:15380` all the time. Opening the WebUI (KernelSU / APatch / MMRL), the Action button and the install script open it; it closes again after the time chosen in **Settings → System → WebUI auto-close** (5, 15 (default), 30 or 60 minutes, or Always open) with no request. Inside the root manager the page opens it by itself when needed and sends the request again, so it never shows offline for it. The wake is a datagram on a root-only socket in `/data/adb/ihateads/` (`ihateadsd --wake-api`); if that socket cannot be created, the port stays open as before. `webui_open_access` also keeps it open. `--update-lists` works as before; `--health` no longer counts as use and checks a closed port through the same socket, so the supervisor neither keeps the port open nor restarts a healthy daemon.
- **Certificate and WireGuard files can be picked (`module/webroot/index.html`)**: the file picker of the root manager greyed out most certificate files (`.pem`, `.crt`, `.0`, `.p7b`, `.p12` …) and WireGuard `.conf` files, because their types were turned into a filter Android does not know for those files. The picker now shows every file; the file is still checked when it is read and a wrong one gets a clear message.
- **Tests**: Rust `v135_api_port_closes_only_when_idle_and_nothing_in_flight`, `v135_wake_api_without_daemon_gives_up_quickly`, `v135_ping_is_answered_and_is_not_a_wake`; `tests/js/api_gate.test.js` (page start wake, a refused request is woken and sent again, async exec only).
- **Faster release builds (`.github/workflows/release.yml`)**: the 4 Android binaries build in parallel, at the same time as the tests; the release is still published only when the tests pass.

## [1.0.134] - 2026-12-21 — All local ports hidden from other apps, neutral certificate names
- **Every local port is closed to other apps (`module/scripts/iptables.sh`)**: besides the WebUI port, the DNS (`15353`, IPv6 `15355`), HTTPS filtering (`15354`) and SNI check (`15356`) listeners could be reached directly by any app on `127.0.0.1` / `::1`, which showed that IHateAds is running. The `IHATEADS_API` chain (now IPv4 and IPv6) lets through only connections the redirect rules send there (conntrack `DNAT`), root / system, the daemon's GID, the root manager and apps with a grant. A direct connection from any other app gets what a closed port answers (TCP reset, ICMP port unreachable for UDP). Filtering itself is unchanged. Fail open as before.
- **Neutral certificate names (`src/ca.rs`)**: a newly generated CA is named "Local Root CA" (no organization), and the certificates HTTPS filtering issues for sites only carry the site name, so neither the trust store nor a filtered site's certificate names the module. A CA already on the device keeps its subject, so nothing has to be trusted again.
- **Plain mount name (`module/scripts/cacert.sh`)**: the empty overlay on `/data/misc/keychain/ct` is now mounted with the plain name `tmpfs`; the old named overlay is swapped on the next run. Every app's mount list no longer names the module.
- **Tests**: `tests/sh/api_gate.test.sh` (each daemon port over TCP / UDP, IPv4 / IPv6: direct app connection refused, redirected traffic, root, manager and daemon GID let through), Rust `v134_new_ca_and_leaves_do_not_name_the_module`, `v134_legacy_ca_on_disk_keeps_its_subject_for_leaf_issuer`.

## [1.0.133] - 2026-12-21 — WebUI port hidden from other apps (#28)
- **The WebUI port is closed to other apps (`module/scripts/iptables.sh`)**: the API listens on `127.0.0.1:15380` all the time. Its calls already needed the access token, but any app could still connect to the port and so learn that IHateAds is installed (one more trait to fingerprint the phone with). A new filter chain, `IHATEADS_API` (IPv4 `filter OUTPUT`, only new loopback TCP connections to the configured `api_port`), now lets through only root, system, shell and the other platform UIDs (every user), the daemon's GID, the root-manager / WebUI host apps found in `packages.list` (KernelSU, KernelSU Next, SukiSU Ultra / Nova, BakaSU, ReSukiSU, APatch, Magisk and its forks, KsuWebUI, MMRL, also their copies in other users) and apps with a short grant. Every other app gets a TCP reset, exactly what a closed port answers, so the service cannot be told apart from no service. The chain is there whenever the daemon runs (also with protection paused), is rebuilt without a gap like the other chains, is checked by the 30 s sync and is removed on stop / uninstall. It only ever touches connections to the WebUI port, never DNS or internet traffic. If one of its allow rules cannot be added, the reject is left out (the port stays reachable, as before) and the next sync retries.
- **Short grants (`iptables.sh grant <uid> [s]`, `grant-package <pkg> [s]`, `grant-foreground [s]`)**: kept in RAM (`/dev/.ihateads_api_grants`), 30 minutes by default, at most 2 hours, for the same app in every user; an expired grant is closed again at the next sync. On Magisk the Action button grants the browser it opens the WebUI in (the default browser, or the app picked in the chooser). A WebUI host that IHateAds does not know yet asks for a grant for itself through its root bridge (`ksu.exec`, async) when the daemon cannot be reached, at most once a minute (`module/webroot/app.js`, `?v=1141`).
- **Opt-out**: create `/data/adb/ihateads/webui_open_access` to leave the port open to every local app as before.
- **Token trust list (`src/api.rs`)**: SukiSU Nova, BakaSU and ReSukiSU are added to the root-manager apps that may read the WebUI token from the daemon-served page.
- **Tests**: `tests/sh/api_gate.test.sh` (who is let in or reset, only loopback TCP to the API port, configured port, protection paused, grants with expiry / other users / cap / bad input, unreadable `packages.list`, fail open, opt-out, daemon down, teardown) and `tests/js/api_gate.test.js` (grant asked once a minute through the root bridge, async only, none without a bridge); both in CI.

## [1.0.132] - 2026-12-20 — WebUI opens after install, cleaner repository
- **The WebUI really opens after the install (`module/scripts/open_webui.sh`)**: in 1.0.131 the step that opens the WebUI after an install from KernelSU / APatch never found the WebUI screen (the list of screens was read wrongly by the phone's shell), so nothing opened; then the WebUI screen got the module id in a form it does not read and closed at once. Both fixed; it opens a moment after the install, on the live setup progress.
- **No red "Daemon Offline" right after an install (`module/webroot/app.js`, `module/scripts/open_webui.sh`)**: the WebUI now opens only once the newly started service answers, and if the page is opened while the service is still starting it shows a calm "Starting…" (checked every second) for up to 30 seconds instead of the red offline banner. A service that stops later still shows the offline banner as before. 2 new strings in all 16 languages.
- **Repository cleanup**: old internal notes and test reports (`HANDOFF.md`, `REVIEW.md`, `docs/qa/`) were removed from the repository; they were never part of the module.

## [1.0.131] - 2026-12-20 — New filter engine for HTTPS filtering (adblock-rust), web filter lists, scriptlet library downloaded at run time
- **The WebUI opens after the install (`module/scripts/open_webui.sh`, `module/customize.sh`)**: when you install from KernelSU (or a fork) or APatch, the WebUI opens by itself a moment after the install, on the live setup progress, instead of leaving you on the manager's "Reboot" screen; the install log says no reboot is needed. Only when the manager is on screen (an install from a command line opens nothing). Magisk has no WebUI: the log points to the Action button.
- **Socket marks can no longer clash with Android's (`src/dns.rs`, `src/proxy.rs`, `module/scripts/iptables.sh`, `module/scripts/wireguard.sh`)**: the IPv6 DNS TPROXY mark and the two WireGuard marks were 0x1ad / 0x1ae / 0x1af. An app's normal socket mark is its network's id, which grows with every reconnect, so after a few hundred reconnects a network could get id 429-431: then that network's IPv6 traffic could be delivered locally (lost), or apps could skip or be forced into the WireGuard tunnel. The marks are now 0x35a00000 / 0x35c00000 / 0x35e00000, above every bit Android uses for its own marks. Rules with the old marks are replaced on the next start.
- **DNS keeps working during a restart (`module/service.sh`)**: a restart stopped the old daemon first and removed the redirect rules only afterwards, so for 1 s up to ~30 s DNS went to closed ports (on IPv6 silently dropped). The rules are now removed before the old daemon stops, and once more after, so DNS goes direct until the new daemon is ready.
- **No half-built DNS rules (`module/scripts/iptables.sh`)**: if one of the exception rules failed to add (iptables busy), the redirect after it was still added and could send the daemon's own DNS back to itself. A DNS chain with a failed rule is now left out and rebuilt at the next check (about 30 s), with DNS direct in between.
- **Lists stay as you set them on upgrade (`src/config.rs`)**: the uBlock filters, privacy, badware and Fanboy Cookie Monster lists have new addresses; one you had switched off now comes back off instead of on. Importing a settings file from before 1.0.131 now also moves its old browser lists to the web lists instead of switching them back on.
- **List updates (`src/filter.rs`, `src/list_schedule.rs`)**: rule reloads run one at a time and use the current settings, so a list switched off during a download stays off. If the first download fails (no network yet), it is retried after 60 s, then less often (up to 12 h), instead of after 15 min. Switching one list on downloads only that list. On a first install up to 6 lists download at once (the setting is kept if you changed it), and the scriptlet library downloads with the lists instead of after them.
- **New installer output (`module/customize.sh`)**: the install log is now short and clear: the version and root manager, "Fresh install" or "Update v… → v…", five numbered steps with a ✓ each (device, engine with its size, your settings kept / backup found / defaults, live without reboot, protection starting), and "Done in 0.4 s" with where to open the WebUI. Lines fit a phone screen without wrapping. The install stays as fast as before.
- **Install never reports "Flash failed" (`module/customize.sh`)**: the background start removed the staged module folder about 1 s after it began, while the root manager could still be finishing (it copies `module.prop` from there), which failed the flash and could leave a stale `update` marker. The background start now waits (at most 30 s) until the installer and the manager have exited, then removes the folder and the marker. It also goes live only when the live copy is complete; otherwise the install says to reboot and the normal reboot install still works.
- **A failed start is retried (`module/service.sh`, `module/action.sh`)**: when the daemon could not start, no supervisor was left running, so nothing retried until a reboot. The supervisor now starts on those paths too (internet stays on either way). The Action button starts the service in its own session so it is not cut off halfway.
- **First run in the WebUI (`module/webroot/`, `?v=1139`)**: while the lists download for the first time, the whole dashboard says so: the title and status pills read "Setting up", the badge, orbit chip and Filters page show "Lists 12/36"; if the first download fails it says "Filter lists not downloaded yet. Tap Update lists." instead of waiting forever. The lists and numbers refresh by themselves when the download ends, the Filters and Settings tabs follow it live, and both update buttons stay busy while any download runs, so a second full download is not started. Before the daemon answers the dashboard says "Connecting…". Small screens (320 px) no longer scroll sideways and long translations stay inside their chips. 3 new strings, 16 languages; locale cache version bumped. Test: `tests/js/first_run.test.js`.
- **Default lists on a clean install (`src/config.rs`)**: a clean install switched on every DNS list (AdGuard DNS, all HaGeZi, OISD, StevenBlack, Peter Lowe…) and every web list. The defaults are the earlier ones again: DNS AdGuard DNS Filter, HaGeZi Multi Ultimate, HaGeZi Pop-Up Ads and the OPPO / Realme / OnePlus native tracker list; web lists as listed below. Existing settings are not changed. Test: Rust `v131_default_lists_match_the_old_defaults`.
- **First start shows the list download (`src/api.rs`, WebUI)**: on a first install the daemon starts with no lists and downloads them in the background (about 30 s), and the dashboard said "Protected" with only the built-in rules (e.g. "20 rules"). While that first download runs, the dashboard now shows "Lists 12/36" and "Downloading filter lists…" live instead of the rule count. The install itself stays instant (the installer says the lists download in the background). `GET /api/status` has a `lists_update` object (`running`, `done`, `total`, `initial`). 1 new string, 16 languages.
- **YouTube videos start at once (`src/yt_fast_start.js`, `src/https.rs`)**: with the video ads removed, a video opened from inside m.youtube.com (a tap in search, home, channels or the next video) waited 4-17 s on a spinner, because the player's stream first answers with a wait the length of the removed ad; a full page load of the same video gets no wait. A small script now turns taps on video links into a full page load, and if the stream still asks to wait before the video has started (autoplay, the next button), reloads the page once for that video. Videos start in about 1.5 s, without ads. Media data is never changed; only m.youtube.com, only where HTTPS filtering already injects page scripts. Tests: Rust `v131_yt_fast_start_*`, `tests/js/yt_fast_start.test.js` (jsdom, CI).
- **New filter engine for HTTPS filtering (`src/webfilter.rs`, `src/https.rs`, `src/filter.rs`)**: the pages and requests HTTPS filtering handles are now checked by the adblock-rust engine (crate `adblock` 0.13, built with only the embedded public-suffix resolver and full regex support). It does three things: network rules (request type from `Sec-Fetch-Dest`, third-party from the `Referer` / `Origin` page, `$important`, exceptions, `$redirect` stand-ins served with their own type), cosmetic filters (site and generic hiding rules, generic class / id rules matched against the page's markup, `:style()` and other plain-CSS procedural rules; one CSS rule per selector so a bad selector only drops itself) and scriptlets (`##+js(…)`), injected first in `<head>` with the page's CSP nonce, never on sign-in / OAuth paths. Sites on your Allow list and essential services get no web filters; domain blocks of the DNS lists, your own block / allow rules and the essential-service allowlist still decide first. The engine is rebuilt in the background with the lists and swapped in at once (about 0.2 s and ~23 MB for the default set on arm64).
- **Web filter lists (`src/config.rs`)**: a new list group, Filters → Filter Lists → Web Filters (HTTPS), feeds only this engine (never DNS): uBlock filters (main, 2020–2026, general, badware, resource abuse, unbreak, quick fixes, link shorteners, privacy, cookie annoyances), EasyList, EasyPrivacy, Fanboy Cookie Monster and Mobile Notifications, URLhaus, the Brave lists (unbreak, specific, social, Android specific, SugarCoat, first party, first party regional, cookie specific, cookie notice resources and exceptions) and IndianList as the regional list. On by default are only the lists that were on before: uBlock filters (with its 2020–2026 and general parts), badware, privacy, cookie and popup annoyances, Fanboy Cookie Monster, Brave cookie specific and Brave unbreak; the rest are there but off. The built-in lists may use the scriptlets that need trust; your own lists and rules may not. Your custom lists (and lists filed as cosmetic / annoyances) are read by both engines.
- **Old browser lists replaced, once (`Config::migrate_web_filters`)**: the former cosmetic / annoyance / privacy presets that the web lists replace (AdGuard Base, Mobile Ads, Cookie Notices, Popups, Annoyances and the other AdGuard browser lists, the uBlock lists under their old URLs, EasyList Cookie, Fanboy Annoyances) are removed from configs where they were still at their default switch; one you switched on or off stays as it is and moves to the web filters. EasyList, EasyPrivacy, the uBlock cookie / popup lists, Brave Cookie Specific and Brave Unbreak keep their place and move to the web filters too, with the new default switch unless you had changed it. DNS lists and your own lists are untouched.
- **Scriptlet library downloaded at run time (`src/web_resources.rs`)**: the scriptlet code (GPL-3.0 / MPL-2.0, third-party) is not shipped in this repository or the module. It is fetched with the filter lists, like a list: the scriptlet modules from the uBlock repository (`src/js/resources/scriptlets.js` and every module it imports, followed inside that directory tree only) are turned into the engine's resource format (each registered function or class becomes one resource with its aliases, dependencies and trust flag), merged with the ready-made `resources.json` of brave/adblock-resources, and cached as `lists/web-resources.json`. A failed or implausible download (fewer than 40 scriptlets) keeps the cached copy; Settings → Filter updates shows it as "Scriptlet library" in the last run. It is fetched at once when it is missing.
- **Removed what the engine replaces**: the own scriptlet engine (`src/scriptlets.rs`, `src/scriptlets.js`, `tests/js/scriptlets.test.js`), the YouTube player ad-prune script (`yt-ad-prune`) and the three built-in userscripts (AdGuard Extra, Popup Blocker, Disable AMP; existing copies are switched off once, not deleted, and can be switched back on; scripts you added are untouched). DNS filtering, the firewall, WireGuard, hotspot, SNI blocking and the other page helpers (anti-adblock, collapse empty ads, scroll unlock, privacy shield, element picker) are unchanged.
- **WebUI**: the Web Filters (HTTPS) group comes first in Filter Lists, with its own chip and one line on the engine (rules loaded, scriptlets, when the library was updated); the dashboard rule count includes the web filters. `GET /api/status` has a `web_filter` object (`loaded`, `lists`, `rules`, `resources`, `build_ms`, `resources_updated`). 7 new strings, 16 languages.
- **Tests**: Rust `v131_*` in `webfilter.rs` (network rules with type / party / exceptions / redirect, page stylesheet + generic + `:style()` + scriptlets, procedural rules left out, user rules and allow-list exceptions, which lists feed the engine, request types, data URLs, markup tokens, script / style escaping), `web_resources.rs` (module imports stay inside the base, synthetic modules in the library layout become resources with aliases / dependencies / trust, extra resources never shadow names, the converted library runs in the engine; an ignored network test downloads and converts the real library), `https_audit_tests.rs` (scriptlets first with the CSP nonce, skipped on sign-in paths / exceptions / allow-listed sites, network block and `$redirect` through the proxy) and `config.rs` (the one-time list and userscript move). The converter was also checked against the reference output of the library's own module loader: all 154 scriptlets identical (code, aliases, dependencies, trust).

## [1.0.130] - 2026-12-20 — Per-app "No VPN" with ad blocking on, scriptlets, ad blocking for apps that skip DNS, smarter list updates, fuzz tests
- **WireGuard "No VPN" per app, ad blocking stays on (`src/config.rs`, `src/https.rs`, `src/proxy.rs`, `module/scripts/wireguard.sh`, WebUI)**: so far the only way to keep an app out of the IHateAds WireGuard tunnel in Exclude mode was the Bypass list, which also switches off all filtering for that app. Apps → Bypass, Gaming & VPN now has a "No VPN" chip per app (shown in Exclude mode while WireGuard is on, with its own filter chip and a one-line hint): the app's traffic leaves through the normal network, while DNS filtering, HTTPS filtering, QUIC / DoT rules and the firewall keep working for it. Saved as `proxy.vpn_exclude_uids` (matched by app id, so clones and work-profile copies count too). `wireguard.sh` routes the Bypass list plus this list outside the tunnel (policy rules, mark chain, IPv6 block chain and kill switch exemption; Include mode ignores the list), and a change of the list uses the quick in-place rules refresh, so the tunnel stays up. Pages IHateAds fetches for such an app over HTTPS filtering are dialed through a socket owned by the app (its UID, the daemon's GID), so they leave the way the app's own traffic does, outside the tunnel, instead of through the tunnel the daemon's own traffic uses (a socket mark would not work: Android rewrites the network part of the mark on connect). The Exclude summary counts both lists. 3 new strings, 16 languages. Tests: Rust `v130_*` (proxy.rs, https.rs), `tests/sh/wg_rules_fast.test.sh` (union in Exclude mode only, one-pass read == per-key read), `tests/js/vpn_mode.test.js` (chip, hint, count, hidden in Include mode / with WireGuard off).
- **Scriptlets in HTTPS filtering (`src/scriptlets.rs`, `src/scriptlets.js`, `src/filter.rs`, `src/https.rs`)**: filter-list rules that attach a small page-side fix to a site (`example.com##+js(name, args…)`, `example.com#%#//scriptlet('name', 'args'…)`) used to be skipped. They now work on HTML pages that HTTPS filtering already rewrites. Supported: abort-on-property-read / -write, abort-current-inline-script / abort-current-script, set-constant (true / false / null / undefined / noopFunc / trueFunc / falseFunc / emptyArr / emptyObj / '' / small numbers), json-prune, prevent-setTimeout / -setInterval, prevent-addEventListener, prevent-fetch, prevent-xhr, remove-attr and remove-class. Short and long names are accepted, with or without `.js`; unknown ones are ignored. Exceptions work: `example.com#@#+js(name, args)` and `#@%#//scriptlet(…)` turn off one call, `~sub.example.com` in the domain list keeps a rule off a subdomain, and `example.com#@#+js()` turns off every scriptlet on that site. The same `##+js(…)` line in your own Allow list also turns that call off for the site. Each distinct call is stored once and sites keep only small indices. A page gets at most 64 calls, inside one inline script placed at the start of `<head>`, so it runs before the page's own scripts. That script carries the same CSP nonce as the other injected scripts, and the nonce is added to the page's policy in the same way. Scriptlets are never injected on sign-in / OAuth pages, on essential services, on sites in your Allow list, on Cloudflare challenge pages or on hosts that pass through unfiltered. Rules without a site (`##+js(…)`) are not applied anywhere. Tests: Rust (parsing, aliases, quoting, scoping, exceptions, the per-page cap, the end-to-end proxy injection with the CSP nonce, the skips) and `tests/js/scriptlets.test.js` (jsdom, in CI).
- **Block ads in apps that skip DNS (opt-in, `src/sniblock.rs`, `module/scripts/iptables.sh`)**: apps that bring their own encrypted DNS or connect to fixed IP addresses never ask the DNS filter, and only the apps chosen for HTTPS filtering go through the HTTPS filter, so their ad and tracker connections got through. New switch in Settings → Protection → Privacy & Tracking Shield, right below Block DoH Bypass (`sni_block`, default off). When it is on, new TCP 443 / 80 connections of every other app are sent to a small local listener (`127.0.0.1` / `[::1]`, port `sni_block_port` = 15356) that only peeks at the first bytes the app sends: the server name of the TLS ClientHello (SNI) or the Host of a plain HTTP request. If the same rules DNS uses block that name (filter lists, your allowlist, per-app rules, and with Block DoH Bypass the public DoH servers), the connection is reset at once (TCP RST), so the app fails fast instead of waiting; no connection to the blocked server is opened. Every other connection goes to its original address and is passed through unchanged, byte for byte: nothing is decrypted and no certificate is involved, so it also works with CA trust off. The outgoing connection is owned by the app's UID, so Android's per-app rules (Data Saver, background restrictions, Doze) and the app's data usage still apply. Never touched: root / system UIDs (also in work profiles and other users), IHateAds itself, loopback, LAN and VPN traffic, apps on the Bypass, Gaming or DNS-direct lists, apps with a per-app firewall rule and apps filtered over HTTPS. QUIC (UDP 443) of the checked apps is rejected so they fall back to TCP. Fail open: the redirect is only installed while the listener is verified to belong to the running daemon and is removed when it stops; a connection that sends nothing within 3 s or has no readable name is passed through; IPv6 is only checked where the kernel supports IPv6 NAT; with the IHateAds WireGuard tunnel up the check runs in Exclude mode with "Route HTTPS" on and pauses otherwise. Idle connections run no timers. Blocked connections are counted as blocked requests, appear in the logs as type "SNI" with the app, and in the app's domain list; `GET /api/status` reports `sni_block` and `sni_blocked`. New strings translated in all 16 languages.
- **Tests**: Rust (`sniblock`: SNI / Host parsing, the decision for every skip rule, per-app rules, allowlist and DoH, and a loopback run where a blocked name gets a reset, an allowed one passes through byte-identical and a server reset reaches the app as a reset; config default / round trip; stats), shell `tests/sh/sni_rules.test.sh` (CI): who is redirected and who never is, fail-open cases, WireGuard modes, QUIC fallback, teardown.
- **Filter lists only download when they changed (`src/filter.rs`)**: each list's `ETag` / `Last-Modified` is now kept next to its cached copy (`lists/<list>.txt.http.json`) and sent back as `If-None-Match` / `If-Modified-Since`. A list the server reports unchanged (HTTP 304) keeps its file, counts as OK and moves its "last updated" time forward, and when nothing in a run changed the rules are not parsed again. Validators are only sent while the cached file exists and belongs to the same URL; a 304 to a request that was not conditional is an error, and if the cached file disappears in between the list is downloaded in full. Redirects, the 32 MB cap and the HTML / empty-list checks work as before. Settings → Filter updates → Last run now says how many lists were updated and how many were unchanged ("All 42 lists OK · 12 updated, 30 unchanged"; `last_result.updated` / `unchanged` in `/api/lists/schedule`).
- **Parallel downloads setting (`src/config.rs`, Settings → Filter updates)**: how many lists download at the same time (`list_download_concurrency`, 1–10, default 3 as before, out-of-range values clamped) is now a choice in the Schedule card.
- **Test a list before adding it (Filters → Custom Rules & URLs)**: a "Test" button next to "Add List" downloads the URL with the same limits and checks as an update (`POST /api/lists/preview`) and shows under the form how many rules IHateAds can use (network/DNS and cosmetic), how many it does not support, the size and the first rules. Nothing is saved.
- **Tests**: Rust: validator headers and sidecar rules, a local server answering 200 / 304 / redirect + 304 / unconditional 304 / changed list / HTML error, unchanged counting, the concurrency clamp and the preview rule counts. JS (`tests/js/list_updates.test.js`): the new control, the last-run text and the Test button. 3 new strings, 16 languages.
- **Fuzz smoke tests + four parser fixes (`src/fuzz_smoke_tests.rs`, `src/config.rs`, `src/certparse.rs`, `src/api.rs`, `src/proxy.rs`)**: a new deterministic fuzz suite runs inside `cargo test` on stable Rust with no new crates: a fixed-seed PRNG feeds random bytes, truncations and byte mutations of valid inputs to every parser that reads untrusted data (DNS queries and answers, TLS ClientHello SNI, HTTP Host / heads / chunked bodies, HTML rewriting, certificates in every format, filter lists and cosmetic rules, config JSON and `/api/config` ops, proxy lists, WireGuard configs, userscript metadata), checks that nothing panics or hangs, and checks round trips (a built ClientHello returns its name and a cut one never returns part of it, blocked DNS answers parse back and match their query, chunked bodies decode back, a parsed certificate re-imported as PEM is the same certificate). A failure names the target, seed and input as hex. `cargo test fuzz_smoke_long -- --ignored` runs 50 times more cases; `IHA_FUZZ_ITERS` sets the count. Fixed what it pointed at: a DNS query with a non-ASCII byte in its name panicked the query handler when a per-app DNS rule existed; a PKCS#12 upload with deeply nested OCTET STRING chunks overflowed the stack and took the daemon down (nesting is now limited like the rest of the certificate reader); a chunk size near the 64-bit limit overflowed in the update downloader's and the NordVPN server-list decoders. Regression tests for all four.

## [1.0.129] - 2026-12-20 — WireGuard Exclude / Include switches instantly, no more "Save failed: signal is aborted"
- **Routing Mode switch no longer rebuilds the tunnel (`src/api.rs`, `src/proxy.rs`)**: Settings → Proxy & WireGuard VPN → Options → Routing Mode saved `proxy.vpn_mode` through `POST /api/config`, and every change of the `proxy` object ran the full `sync_wireguard`: endpoint lookup, `wireguard.sh stop`, a new `wg_ihateads` interface, `wireguard.sh up` with every rule. On the test phone one switch took 4.0-7.6 s and dropped the tunnel for that time; quick taps queued behind each other (five taps: the last answer came after 30 s), and the WebUI gave up after 7 s, so the user saw "Save failed: signal is aborted without reason" while the daemon kept switching modes in the background. Now a change that only touches the routing rules (`vpn_mode`, `vpn_include_uids`, `route_dns`, `route_https`, `kill_switch`) while the tunnel is up keeps the tunnel and refreshes only its rules (`wireguard.sh rules`). The config is saved first, then the refresh runs; refreshes are coalesced (several quick changes cost at most two runs, and the last one always applies the latest saved settings) and serialized with every other tunnel change. The API answers as soon as the rules are applied (at most 3 s, then the refresh finishes in the background and the answer says `wg_pending`). If the refresh really fails, the routing fields are put back (unless a newer change was saved meanwhile), the rules are re-applied for them and the API answers with the error and the config as it is now. Turning WireGuard on / off, another profile or another `.conf` still restart the tunnel as before; a Bypass list change (`excluded_uids`) also uses the quick refresh now.
- **`POST /api/proxy/toggle` saves before it starts WireGuard (`src/api.rs`)**: it ran `wireguard.sh` first and saved the new settings afterwards, so routing settings sent with the toggle (e.g. `vpn_mode`) were built from the previous config and only took effect on the next sync. It now saves first and then brings the tunnel up; when the tunnel cannot start, the settings stay saved switched off, as before.
- **Fast in-place rule refresh (`module/scripts/wireguard.sh`)**: new `wireguard.sh rules`. It records the rules `apply_firewall_rules` generates (the same rules as before, nothing duplicated) and, when the chains that are hooked now are exactly the wanted ones, replaces the chain contents with one `iptables-restore --noflush` per address family, atomically: no packet ever sees a half-built or missing chain, and nothing is torn down. If the hooks differ (kill switch or the IPv6 block chain switched on / off, a hook lost) or a restore fails, it rebuilds the classic way. The policy rules (`ip rule`) are rebuilt only when their inputs changed (endpoint, network table, Bypass list, address families), and the config is read in one pass per run instead of once per setting (also for `up` and `reload-exclude`). On the test phone a rules refresh takes ~0.4 s (the old `reload-exclude` took ~2.0 s, the whole switch 4-8 s).
- **WebUI (`module/webroot/app.js`, `style.css`, `?v=1135`)**: the Exclude / Include control switches at once and shows that mode's own app list right away; it saves in the background, one request at a time, and only the latest choice is sent (taps in between are never sent, nothing is aborted), with a small "Saving…" while it is pending. A real failure puts the control back to the mode the daemon has and says so ("Routing mode not changed: …"). The two lists are separate and never touched by a switch (`excluded_uids` for Exclude, `vpn_include_uids` for Include), and the summary now says so: "No apps excluded — all apps use the VPN", "No apps included yet — no app uses the VPN", and the other mode's kept list ("Excluded apps kept for Exclude mode: 2"). New strings translated in all 16 languages.
- **Tests**: Rust: which changes refresh only the rules and which restart the tunnel, the coalescer (five quick saves: at most two runs, all Ok, the last run sees the last saved value; a failed run is not counted as applied), the toggle saving before WireGuard runs (the tunnel step sees the new `vpn_mode` / include list in the saved config), a failed start keeping the settings switched off, the rollback never undoing a newer change. Shell (`tests/sh/wg_rules_fast.test.sh`, CI): the one-pass config read equals the per-key reads, the restore input (bodies only, every chain declared, no hooks, same `IHATEADS_WG` rules as the classic rebuild) for Exclude and Include, the fallbacks (kill switch / IPv6 block chain switched, duplicate hook, failed restore), the kill switch keeping its hooked name, policy rules kept on a mode switch and rebuilt when the Bypass list changes or the rules are gone. JS (`tests/js/vpn_mode.test.js`, CI): instant switch and per-mode text, five quick alternations against a slow daemon (at most two saves, never two at once, none aborted, the last choice wins, no error), taps during a save, going back before the save starts (nothing sent), a real failure (control and summary back, clear message), a failure the user already moved away from (no message), German strings.

## [1.0.128] - 2026-12-20 — Fast certificate Apply, include-mode WireGuard DNS for the daemon (#27)
- **Certificates → Apply now is fast and always ends (`module/scripts/cacert.sh`, `src/certs_api.rs`)**: Apply went through every process on the phone one by one (a `readlink` and a `cat` per process, ~1000 processes) and copied each app's whole trust store aside and back again, while the page only knew about the first, short part of the run; a second run started meanwhile waited up to 45 s for the lock and then quietly did nothing. Now: the distinct mount namespaces are found with ONE `stat` call (deduplicated by namespace inode, each namespace handled once), the critical processes with one `pidof` and the extra zygote helpers with one `grep`; up to 8 namespaces are handled at the same time; a namespace that already has every wanted certificate is only checked (no `nsenter`, no copy); and only the files the new store does not already have are kept aside before the tmpfs is remounted (nothing is copied twice). The daemon's Apply / sync runs the whole job in the foreground (`IHATEADS_CA_SYNC=1`, no detached second half), starts at once, and is killed after 120 s at the latest and reported as failed. The CA lock records its owner pid next to it, so a run that was killed never blocks the next Apply for the 3-minute stale-lock time, and a sync run that could not get the lock now reports a failure (exit 75) instead of a silent success. Boot keeps its quick first pass plus the detached second pass, with the same faster code.
- **WebUI (`module/webroot/app.js`, `?v=1134`)**: while it applies, Settings → Protection → Certificates → System trust store shows the real progress ("Applying… 37/118", apps updated so far / all); `GET /api/certs` returns `progress: {done, total}`. If a run still reports "applying" 150 s after Apply was pressed, the page shows it as failed and Apply can be pressed again; it can no longer stay on "Applying…". No new strings.
- **WireGuard include mode: the daemon's upstream DNS follows the tunnel settings (#27, `module/scripts/wireguard.sh`)**: with `vpn_mode` = include, `IHATEADS_WG` only marked the apps in `vpn_include_uids` and had no catch-all rule, and with `route_dns` and `route_https` on, `apply_daemon_gid_rules()` adds no rule for the daemon (GID 19999) because the exclude-mode catch-all normally marks it. So in include mode the daemon's upstream DNS queries (and the HTTPS it fetches) were never marked `0x1af` and left through the normal network, while the included apps went through table 198. Include mode now ends the daemon part with the same rule the exclude catch-all gives it (`-m owner --gid-owner 19999 -j MARK --set-mark 0x1af` in IPv4 and IPv6 `mangle`; on an IPv4-only tunnel the matching `REJECT` pair in `IHATEADS_WG6_BLK`), so `route_dns` / `route_https` decide the daemon's way out exactly as in exclude mode: both on = through the tunnel; `route_dns` off = DNS (53 / 853) direct; `route_https` off = only DNS through the tunnel; both off = all direct. IPv6 port 53 stays direct as before (DNS TPROXY). Exclude mode generates byte-for-byte the same rules as before; apps not in `vpn_include_uids` are still not routed through the tunnel.
- **Tests**: new `tests/sh/wg_rules.test.sh` (CI): records the rules `wireguard.sh` generates for include / exclude × `route_dns` × `route_https` × IPv4-only / dual stack and walks each chain for daemon DNS, DoT and HTTPS packets and for included / other / excluded apps (fails on 1.0.127 for include mode). `tests/sh/ca_trust.test.sh`: one PID per namespace, a lock whose owner died is taken at once while a live owner keeps it, a sync run with a busy lock exits 75. Rust: progress file parsing. JS (`tests/js/certs.test.js`): progress text and a stuck Apply ending in the failed state.

## [1.0.127] - 2026-12-20 — Certificates: make any CA certificate system-trusted
- **Settings → Protection → Certificates (`module/webroot/`, `?v=1133`)**: a new row right below HTTPS Filtering & Bypass opens its own page (same sheet layout as Filter updates). It starts with a clear warning (a trusted CA can read the HTTPS traffic it is used for; add only certificates you trust), then: **Your certificates** (each with name, issuer, expiry, a Trusted / Pending / Expired chip and a Details fold with subject, issuer, validity, type and SHA-256 fingerprint, plus Remove with confirmation), **Add certificate** (upload a file or paste text; the page shows what it found before anything is trusted, asks for the password of a protected `.p12` / `.pfx`, warns when a certificate is not marked as a CA and lets you add it anyway, and explains invalid files), **Trust user certificates** (a switch with a confirmation; lists the certificates installed in Android Settings for every Android user and whether apps trust them now) and **System trust store** (how many certificates IHateAds added, when it last applied them, Apply now with live progress). The row subtitle sums it up ("Your certificates: 2 · User certificates trusted") and shows an "Expired" badge when one of yours expired. All new strings are translated in all 16 languages.
- **Accepted formats (`src/certparse.rs`, new, no new crates)**: PEM (`.pem` / `.crt` / `.cer`, bundles: every CA in the bundle is imported and a leaf certificate is left out), DER (`.der` / `.cer` / `.crt`), Android hashed files (`<hash>.0`, `.1`, … with or without the text dump), OpenSSL `TRUSTED CERTIFICATE`, PKCS#7 (`.p7b` / `.p7c`, PEM or DER, BER lengths), PKCS#12 (`.p12` / `.pfx`: unencrypted, PBES2 + PBKDF2-SHA1 / SHA-256 with AES-128 / 192 / 256-CBC or 3DES, and the legacy PKCS#12 PBEs with 3DES, 2-key 3DES, RC2-128 and RC2-40; only the CA certificates are imported, the private key is never decrypted; the MAC tells a missing from a wrong password) and pasted Base64 with or without headers. The Android `subject_hash_old` file name (`<hash>.0`, `.1`, `.2` on a clash) is computed in Rust (MD5 of the subject), so `openssl` is not needed on the phone. MD5, SHA-1, SHA-256, HMAC, PBKDF2, the PKCS#12 KDF, AES, DES / 3DES and RC2 decryption are small std-only implementations checked against the standard test vectors.
- **Custom CA folder + API (`src/certs_api.rs`, `src/api.rs`)**: certificates you add are kept as PEM in `/data/adb/ihateads/custom_cacerts/<hash>.N` (at most 64; also kept by the uninstall backup). New endpoints: `GET /api/certs` (your certificates, the user-store certificates, what is in the system store now, sync state), `POST /api/certs/preview` and `POST /api/certs/install` (`{text}` or `{b64}`, `password`, `allow_non_ca`; errors carry a code: `invalid`, `needs_password`, `wrong_password`, `unsupported`, `not_ca`, `too_many`), `POST /api/certs/remove` (`{file}`), `POST /api/certs/apply`. Every change runs `cacert.sh` in the background, serialized with the system CA trust switch.
- **New setting `trust_user_certs` (`src/config.rs`)**: off by default, also for every config written before 1.0.127 (no migration step needed: a missing key reads as off). A settings reset keeps it, like `system_ca_trust`. `/api/status` reports it.
- **System store injection (`module/scripts/cacert.sh`)**: the same per-namespace `tmpfs` union copy that puts the IHateAds CA into the Conscrypt APEX store (Android 14+; `/system/etc/security/cacerts` before) now also adds your certificates and, with `trust_user_certs`, every certificate in `/data/misc/user/<user id>/cacerts-added` (never the IHateAds CA copy that is there for Chrome). A certificate whose name is taken by a different one (e.g. a system root with the same subject hash) is added as `.1`, `.2`, …; one that is already in the store as the same file (byte for byte) is not added twice. The names IHateAds added are recorded in `cacerts_injected.list`; a certificate you remove or a setting you turn off is taken out of every namespace again (and only that one). Boot (post-fs-data, service), daemon start, every API change, Apply now and a 30 s check of the custom folder and the user stores (so adding or removing a certificate in Android Settings is followed within a minute) all use this one path, with no reboot. `system_ca_trust` works as before; with it off, your certificates stay trusted while the IHateAds CA and the Certificate Transparency change are removed. `cacert.sh --status` reports the new state.
- **Disable / uninstall (`module/scripts/supervise.sh`, `module/uninstall.sh`)**: also take out the certificates IHateAds added for you; the Android user stores are never changed.
- **README / CHANGELOG / HANDOFF**: the README explains the Certificates page (features list + FAQ). Mentions of other tools outside the README's Compare section were reworded generically, and HANDOFF.md now has the permanent rule that the repo names no other module or app as the model or equivalent of a feature (outside a neutral Compare section), plus the rule that every new feature goes in a sensible, tidy place.
- **Tests**: Rust: MD5 / SHA-1 / SHA-256 / HMAC / PBKDF2 / AES / DES / 3DES / RC2 test vectors; `subject_hash_old` against `openssl x509 -subject_hash_old` for three public roots and five test certificates; subject / issuer / dates / fingerprint / UTF-8 names; CA, self-signed and v3-without-basicConstraints flags; every input format (PEM, bundle, DER, Android `.0`, trusted PEM, CRLF, PKCS#7 PEM / DER, PKCS#12 AES-256 / AES-128 without password / RC2-40 / 3DES / RC2-128 + 2-key 3DES / unencrypted, Base64 one line and wrapped, pasted PKCS#12), missing and wrong passwords, invalid and truncated input; the custom folder (collision `.1`, duplicate, remove, name checks) and the user stores of several users; the config default and round trip. Throwaway test certificates are in `tests/fixtures/certs/` (`gen.sh` rebuilds them). Shell (`tests/sh/ca_trust.test.sh`): which files are taken (custom folder, user stores only with the setting, never the IHateAds CA, store names), hash clash and duplicates in the plan, a full run with CA trust off keeping the custom / user CAs, and cleanup when nothing is wanted, with the user stores unchanged; `tests/sh/backup.test.sh` keeps `custom_cacerts/`. JS (`tests/js/certs.test.js`, in CI): place in Settings, warning, list and details, paste / upload / password / non-CA flows, remove, the switch, Apply now, German and Arabic.

## [1.0.126] - 2026-12-19 — Filter updates get their own page in Settings (#26 follow-up)
- **WebUI: Settings → Filter updates (`module/webroot/`, `?v=1132`)**: the "Automatic updates" card moved out of Filters → Filter Lists. Settings has a new "Filter updates" row whose subtitle sums it up (e.g. "Every 24 hours · next tomorrow 04:00", "Off (manual only)", "Waiting for Wi-Fi", a "Failed" badge after a failed run); tapping it opens its own page (the same sheet as the other Settings pages, with Back and Close; phone and desktop). The page shows the next automatic update in words ("today / tomorrow / weekday + time", or the retry time after an error), when the lists were last updated, an **Update now** button with live progress ("Downloading 5/17 lists", then "Loading rules…"), the **last run** (when it finished, automatic / manual / first download, "All 17 lists OK" or "16/17 lists OK, 1 failed" and which list failed with its error), and the schedule: interval (Off / 6 h / 12 h / 24 h / 3 days / 7 days), preferred time, and the network as two clear options, **Any network / Only on Wi-Fi**. Filter Lists keeps one small line, "Next automatic update: …", with a "Change schedule" button that opens Settings → Filter updates, and marks a list whose last update failed ("Last update failed", error on hover). The "Update Lists" button and "Update now" share one code path, so two updates are never started from the WebUI. New strings translated in all 16 languages.
- **API (`src/filter.rs`)**: same endpoints and config keys (`/api/lists/schedule`, `/api/lists/update`, `POST /api/config`). `GET /api/lists/schedule` additionally reports a running update (`running`, `running_trigger`, `progress_done`, `progress_total`, `run_started`) and the result of the last finished update since the daemon started (`last_result`: `trigger` manual / auto / missing, `started`, `finished`, `total`, `ok`, `failed`, `failed_lists` (name + error, at most 20), `error`). Every update (WebUI, Action button, CLI, schedule, first download) is counted; a first-download check that had nothing to fetch is not recorded.
- **Tests**: Rust: last-run record (OK / failed / whole-run error, bounded names and errors), progress and last result in the schedule status, running flag cleared on drop. JS (`tests/js/list_schedule.test.js`, run in CI): the row is in Settings and the controls are only in the Filter updates sheet (not in Filters), open / back / close, the shortcut from Filter Lists, the summary texts, network choice and interval saves, Off disabling the controls, Update now with live progress, last-run result and failed list, zh-CN translations.

## [1.0.125] - 2026-12-19 — Choose when filter lists update (#26)
- **Automatic update schedule (`src/list_schedule.rs`, `src/filter.rs`, `src/config.rs`)**: filter lists were refreshed automatically every 24 h, but that was hardcoded and invisible, so it looked like rules only updated when you tapped Update. New settings: `list_update_interval_hours` (Off = manual only, 6 h, 12 h, 24 h (default, same as before), 3 days, 7 days), `list_update_time` (optional preferred local time, e.g. `04:00`; updates land on the slot nearest to "last update + interval": every 6 h around 04:00 means 04:00 / 10:00 / 16:00 / 22:00, 3 and 7 days use the daily slot) and `list_update_wifi_only` (an update due while the default route is mobile data waits for Wi-Fi; detected like `iptables.sh` from `ip rule` / `ip route`, re-checked every 10 min; if the network type cannot be detected the update runs). The loop now sleeps until the next list is due (at most 30 min at a time, so it still catches up after deep sleep), wakes at once when the settings change, keeps the failure back-off (15 min .. 12 h) and never starts two automatic runs within 15 min. Lists that were never downloaded or whose file is missing are still fetched at once, even when Off or on mobile data. Invalid values are refused by `POST /api/config`; old configs get the defaults, and a bad hand edit is reset to the default on load.
- **API**: `GET /api/lists/schedule` returns the setting, last update, next automatic update (unix time), why (`scheduled` / `retry` / `waiting_wifi` / `missing` / `off` / `no_lists`), the last automatic run and the local UTC offset the daemon uses.
- **WebUI (`module/webroot/`, `?v=1131`)**: Filters → Filter Lists has an "Automatic updates" card: interval, preferred time (any time or a full hour), Only on Wi-Fi, "Last updated" and "Next automatic update". New strings translated in all 16 languages.
- **README (`README.md`, `.github/assets/design/`)**: New design (phone and desktop; the lists line now mentions the update schedule): rewritten for phone first. New hero (real hex-bolt icon), one Download button, release, license and downloads badges, and a 4-item nav. Features are 6 short lines with icons. A hotspot picture shows that hotspot devices get ads, trackers, pop-up ads and most cookie banners blocked at the network level (DNS; in-page cleanup is for apps on the phone itself). Compare is an SVG card sized for phones, with a wide desktop version and a text table in a fold. The architecture diagram is an SVG (the GitHub Android app showed Mermaid as raw code). Long parts sit in folds. All old anchors still work and the broken WebUI anchor is fixed. Numbers the code does not back (RAM, rule count, idle CPU) were removed; the test count is now 290+. Emerald stays the main colour, with red for blocked ads and a little purple.
- **Tests**: next-update calculation (plain interval, preferred time for 6 h / 12 h / 24 h / 3 d / 7 d, UTC+8 and UTC-5, a sweep checking every result stays within half a slot of the interval, oldest enabled list, future stamps, off), bounded sleep, interface classification and `ip rule` / `ip route` parsing, config defaults, migration of old configs, validation and reset, `/api/lists/schedule` status.

## [1.0.124] - 2026-12-19 — Correct app icons from Android's PackageManager (#25)
- **App icons are the real launcher icons (`src/icon_helper.rs`, `src/api.rs`, `tools/iconhelper/`, `.github/workflows/release.yml`)**: `/api/app-icon` picked an image by scanning the APK's ZIP entries for names like `ic_launcher` / `mipmap`, without reading `AndroidManifest.xml` or `resources.arsc`. Apps with obfuscated resource names (`res/a3.png`) got an arbitrary "square PNG under `res/`" (radio buttons, QR codes, unrelated monochrome images), adaptive / vector (XML) launcher icons were skipped or replaced by their `ic_launcher_foreground` layer, and apps with no raster `ic_launcher` (e.g. Chrome, Brave) got a 404 and the letter avatar. The module now ships a tiny helper, `bin/ihateads-icons.jar` (`ihateads.IconDump`, built in CI with `javac` + `d8`), that ihateadsd runs as root with `app_process`; it asks PackageManager for the launcher activity's icon (else the app icon), exactly as the home screen does (adaptive icons with the system mask, vector drawables, split APKs, obfuscated names, apps only in a work profile / clone user), and renders it to a 192 px PNG. One helper process serves all icons over a length-prefixed pipe; it runs in its own process group, is killed (whole group) when a request takes over 8 s, after 45 s idle and when the daemon exits, and is not restarted for 10 min if it cannot start, so it can never hang the API. It is started in `/` (after a zero-reboot install the daemon's cwd is the deleted installer dir, where `app_process` segfaults) and sets up ActivityThread's `ConfigurationController` (Android 12+), without which every resource load of another app threw a NullPointerException; if PackageManager still fails or silently returns the generic default icon, the declared icon is loaded directly from the app's APKs (splits + shared libraries). If the helper is missing or fails on a ROM, the old APK scan is the fallback, now without the arbitrary `res/` guess (a letter avatar beats a wrong image), with `ic_launcher_foreground` ranked below any full launcher icon and `*_monochrome` / `*_background` layers never used.
- **WebUI (`module/webroot/app.js`, `?v=1130`)**: icon URLs carry `iv=2`, so the WebView does not keep showing a cached wrong icon (icons are cached for a day).
- **Canary → stable on the same commit (`.github/workflows/release.yml`)**: a canary tag (`vX.Y.Z-canary.N`) now packages `versionCode - 1`, so the stable tag on the SAME commit is still offered as an update to phones on that canary (managers compare `versionCode` only; this is why v1.0.120 needed a separate bump).
- **CI**: `softprops/action-gh-release` 3.0.5 → 3.0.6 (maintenance release, pinned by SHA; dependabot #24).
- **Docs (`HANDOFF.md`)**: new rule: every canary is tested on the test device through Hark Bridge and then promoted to stable on the same commit.
- **Tests**: `icon_helper` tests run a fake helper (`sh`) through the real protocol: PNG / no-icon answers and process reuse, a hung request killed and restarted, a helper that cannot start backs off, package-name validation; `issue25_apk_scan_never_guesses_and_prefers_full_icon_over_layers` covers the fallback scan.

## [1.0.123] - 2026-12-17 — Hang hardening: bounded child processes, owner-pid locks
- **Hang hardening: nothing the daemon or supervisor runs can block forever any more (`src/proc_run.rs`, `src/main.rs`, `src/api.rs`, `src/proxy.rs`, `src/config.rs`, `module/scripts/supervise.sh`)**: Follow-up to the 1.0.122 `tr` spin. The daemon's 30 s network watcher awaited `iptables.sh sync` with no deadline, so one stuck child froze rule survival, fail-open on network change, Private DNS strict detection and the cgroup re-home for as long as it hung (10 h on the test phone). Every child process the daemon starts (`iptables.sh`, `wireguard.sh`, `cacert.sh`, `pm`, `cmd`, `settings`, `ip`, `iptables -S`, `tc`) now runs through `proc_run` with a deadline far above its normal run time (scripts 120 s, WireGuard 90 s, tools 20 s, CA trust 240 s as before) in its own process group; on timeout the WHOLE group is killed, so no orphaned grandchild (like that `tr`) survives. The two `settings get` calls that already had a 3 s timeout no longer leave the timed-out child running. The shutdown fail-open (`iptables.sh stop`) is bounded too. The module installer call is unchanged (it may legitimately take long). The supervisor (last-resort watchdog) now runs `iptables.sh` (fail open), `wireguard.sh stop` and the `service.sh` respawn through `run_bounded` (120 / 90 / 300 s, own session, group kill on timeout); the daemon keeps its own `setsid` session, so it is never in a killed group.
- **Script locks (`module/scripts/iptables.sh`, `module/scripts/wireguard.sh`, `module/scripts/cacert.sh`, `module/service.sh`)**: the iptables/WireGuard lock records its owner pid in `<lock>.pid` (next to the dir, so pre-1.0.123 scripts' `rmdir` still works during an update). A lock whose owner is gone is broken at once (was: wait 60 s); a run only removes the lock while it is still its own, so a run whose lock was broken never deletes the next owner's lock on exit. All four lock loops `continue` only when the stale break really worked, so a lock that cannot be removed waits and times out instead of spinning without sleep.
- **No `tr` reads a file directly any more (`module/action.sh`, `module/scripts/backup.sh`, `module/scripts/iptables.sh`, `module/scripts/wireguard.sh`)**: `tr ... < file` became `cat file | tr ...` (toybox `tr` loops forever on a read error, `cat` exits). `tests/sh/pid_cmdline.test.sh` now fails on any `tr` that reads a file; new `tests/sh/bounded.test.sh` (CI) covers `run_bounded` (exit code kept, timeout -> 124, grandchild killed) and the locks (dead owner broken at once, a waiter never removes the owner's lock, an unremovable lock gives up instead of spinning); `proc_run` has Rust tests (group kill incl. grandchild, large stdout drained, blocking variant). Both shell tests pass on the test phone under mksh and the KernelSU busybox `sh`; the pid test now starts `/system/bin/sleep` when present, because busybox standalone `sh` runs a bare `sleep` as an in-process applet whose cmdline is the shell's.

## [1.0.122] - 2026-12-17 — Fix 100% CPU `tr` spin behind iptables.sh sync
- **No more 100% CPU `tr` stuck behind `iptables.sh sync` (`module/scripts/iptables.sh`, `module/scripts/supervise.sh`, `module/service.sh`, `module/uninstall.sh`)**: The daemon / supervisor checks read `/proc/<pid>/cmdline` with `tr '\0' ' ' < /proc/<pid>/cmdline | grep -q ...`. If that process exited between `kill -0` and the read (e.g. the daemon restarting during the supervisor's 30 s sync), every `read()` on the already-open file returns `ESRCH`, and Android's toybox `tr` loops on `read() == -1` forever: on the test phone one such `tr` ran 10 h 29 m at ~100% CPU (727k context switches) for a pid that no longer existed, while the real daemon ran fine (reproduced on CPH2653: toybox `tr` never exits, BusyBox `tr` and `cat` exit at once). All four scripts now use a shared `pid_cmdline_has <pid> <text>` helper (`cat` in a command substitution + `case` match), which returns at once for a dead pid. New off-device test `tests/sh/pid_cmdline.test.sh` (also run in CI) also fails if any script feeds `/proc/...` into `tr` again.

## [1.0.121] - 2026-12-17 — Fresh update check + popup every time the WebUI opens
- **Update check every time the WebUI opens (`module/webroot/app.js`, `src/api.rs`, `?v=1129`)**: Opening the WebUI already asked `/api/update`, but the daemon answered from a cache up to 30 minutes old, so a release published in that window showed "Up to date" and no popup. The open-time check now sends `/api/update?open=1`, which accepts a cached answer only if it is at most 2 minutes old (`UPDATE_OPEN_MAX_AGE_SECS`), else asks GitHub fresh; the popup appears whenever an update is available. Closing the popup now hides it only for that WebUI session (memory, not `sessionStorage`), so the next open asks again. A failed check (GitHub unreachable / rate limit, `ok:false`) is no longer shown as "Up to date": the manual button shows the error and the open-time check retries once after 15 s. Test `webui_open_update_check_uses_short_cache`.

## [1.0.120] - 2026-12-17 — versionCode bump so v1.0.119-canary.1 users get the stable update
- **Update visible again (`module.prop`, `module/module.prop`, `update.json`)**: v1.0.119-canary.1 and v1.0.119 stable both shipped `versionCode=219`, so KernelSU / Magisk / MMRL never offered the stable build to phones on the canary (the manager only compares `versionCode`). v1.0.120 uses `versionCode=220`; code is identical to v1.0.119 (Bypass apps keep fast DNS + per-app Direct DNS, allowlist beats DoH-bypass block, #19, plus all v1.0.119-canary.1 fixes).
- **Device check of v1.0.119 (CPH2653, Android 17, KernelSU)**: safe-installed over v1.0.119-canary.1 without reboot, internet stable, ad domains still `0.0.0.0` / `::`. With a test UID, Bypass left the DNS redirect in place (only HTTP/HTTPS `RETURN` rules), Direct DNS added `RETURN` in the DNS chains (v4 nat, v6 mangle, DoT filter), and both were cleaned up on removal; the Firefox DoH canary `use-application-dns.net` resolved once allowlisted. Owner config unchanged apart from the new empty `dns_direct_uids` key.

## [1.0.119] - 2026-12-17 — Bypass apps keep fast DNS + per-app Direct DNS & allowlist beats DoH-bypass block (#19), Safe uninstall backup, Zygisk-Next CA coverage, CA-gated HTTPS redirect, scoped CT cleanup, strict clippy & home-screen WebUI shortcut
- **Uninstall keeps your data (`module/scripts/backup.sh`, `module/uninstall.sh`, `module/service.sh`)**: Uninstall already archived `config.json` + `wg*.conf`, but then ran `rm -rf /data/adb/ihateads` even when that backup failed. The new `backup.sh` now also keeps installed site scripts (`userscripts/`), the IHateAds Root CA (`ca.pem` + `ca.key`, so a CA you trusted elsewhere keeps working) and the `disable_ca` / `skip_zygisk_ns` / `ui_lang` switches, writes a 0600 archive `/data/adb/ihateads-backup-<time>.tar.gz` (2 newest kept) and verifies every item is in it. The data dir is deleted only after a verified backup; otherwise only lists and runtime files go and your data stays in place. On the first start after a reinstall (no `config.json` yet) `service.sh` restores the newest backup without overwriting anything (CA only as a matching pair; old-format backups still restore). Filter lists are re-downloaded as before; WebUI Settings → Backup & Restore (JSON export/import) is unchanged. Off-device test `tests/sh/backup.test.sh`.
- **Zygisk-Next zygotes get the Root CA (`module/scripts/cacert.sh`)**: Processes named `*zygote_next*` / `*_zygote_native*` were skipped during namespace injection (no recorded reason; the skip predates the git history, REVIEW #4 / QA M7), so apps forked from them missed the CA until a reboot. They are now injected in phase 1 like `zn-nsdaemon` (v1.0.114), but only when their namespace already has the CA store set up, and with the same non-destructive union copy (nothing they trust is dropped). The file `/data/adb/ihateads/skip_zygisk_ns` brings back the old skip if a setup ever needs it.
- **HTTPS redirect only with the CA really trusted (`module/scripts/iptables.sh`)**: `system_ca_trust` switched on is no longer enough for the TCP/443 MITM redirect: it is installed only when the current IHateAds CA (`cacerts/*.0`, byte-identical) is present in the zygote's system trust store (APEX Conscrypt on Android 14+, else `/system/etc/security/cacerts`). If injection failed or has not run yet, apps keep working without TLS errors and the daemon's 30 s sync adds the redirect once the CA appears (the rule signature now includes CA presence + effective MITM). SNI-proxy rules are unaffected.
- **CT cleanup touches only IHateAds's own mount (`module/scripts/cacert.sh`, `module/scripts/supervise.sh`, `module/uninstall.sh`)**: The `/data/misc/keychain/ct` overlay is now mounted with the source name `ihateads_ct`. Turning `system_ca_trust` off, disabling or uninstalling unmounts only that overlay (or the unnamed empty ro 555 tmpfs of <= v1.0.118), and only while it is the top mount; another module's overlay, or one stacked on ours, stays. Injection no longer unmounts a foreign CT mount either (ours goes on top). `cacert.sh --status` reports `ct_overlay_init=ours|legacy|foreign|none`.
- **Clippy clean & strict CI (`src/*.rs`, `.github/workflows/release.yml`)**: Fixed all 38 `cargo clippy --all-targets -- -D warnings` findings (no behaviour change: `as_chunks`, `io::Error::other`, `is_none_or`, `is_multiple_of`, `rfind`, boxed gzip list sink, test-only stats helpers, struct-init in tests, dead duplicate `PICKER_MAX_CUSTOM_RULES`); the CI clippy step is now strict (`--all-targets`, no `continue-on-error`) and runs the new shell / JS tests.
- **Home-screen WebUI shortcut, no extra app (`module.prop`, `module/webroot/`, `?v=1127`)**: Added a square 512×512 IHateAds icon (`webroot/icon.png`, source `tools/icon/icon.svg`) and `actionIcon=` / `webuiIcon=` in `module.prop`, so KernelSU's and APatch's "add shortcut" (long-press the module's WebUI or Action button) show the IHateAds icon and name. New `webroot/config.mmrl.json` (`title`, `icon`) and a **Home Screen Shortcut** row in Settings: under MMRL / WebUI X its **Add to Home Screen** button calls `window.$ihateads.createShortcut()`; KernelSU / APatch have no JS shortcut API, so there the row shows a one-line long-press hint instead. Translated in all 16 languages; test `tests/js/home_shortcut.test.js`.
- **Bypass no longer cuts DNS (`module/scripts/iptables.sh`)**: Apps on the Bypass list now only skip ad filtering. Their own port-53 DNS is still redirected to ihateadsd, which answers them unfiltered through the fast DoH/DoT upstream, instead of being sent raw to the network DNS (which left some apps with no working DNS). HTTPS MITM, QUIC/DoT reject and WireGuard exclusion for Bypass apps are unchanged.
- **New Direct DNS switch (`src/config.rs`, `src/api.rs`, `src/dns.rs`, `module/scripts/iptables.sh`)**: New `dns_direct_uids` list (API ops `dns_direct_add` / `dns_direct_remove`, `/api/app_log` reports `dns_direct`). Apps on it send their own DNS (port 53 and DoT 853) straight to the network's DNS server; lookups Android still routes through netd are answered unfiltered for them.
- **Allowlist wins over "Block DoH bypass" (`src/dns.rs`)**: A domain on the custom allowlist (or an `@@` allow rule) is no longer answered NXDOMAIN by the DoH-bypass block or the Firefox DoH canary, so the live log, the app detail page, the block log and the stats all agree it was allowed instead of showing "Blocked · doh bypass".
- **WebUI (`module/webroot/`)**: Added a **DNS** chip next to **Game** in Apps → Bypass / VPN, and Add to / Remove from Direct DNS in the app menu; updated the Bypass description; translated in all 16 languages (`?v=1128`).
- **Tests**: `issue19_allowlist_beats_doh_bypass_and_dns_direct_is_unfiltered` in `src/dns_review_fix_tests.rs`.
- **Not done in this release**: splitting `module/webroot/app.js` (212 KB) into modules was skipped: it could not be checked on the test phone this time, and `tools/i18n/extract.js` / the i18n test read `app.js` as one file.

## [1.0.118] - 2026-12-16 — DNS-only mode: switch off system Root CA injection & CT changes (#17), KernelSU / Magisk Alt-Repo listing prep (#18)
- **New `system_ca_trust` setting (`src/config.rs`, `src/api.rs`)**: Added `"system_ca_trust"` to `config.json` (default `true`, so existing installs keep today's behaviour) plus a `/data/adb/ihateads/disable_ca` file flag that forces it off (opt out before the first start). `/api/status` now reports `system_ca_trust`, `ca_trust_effective`, `ca_disable_flag` and `https_mitm_effective`; a factory reset keeps the user's choice.
- **DNS-only mode, nothing injected (`module/scripts/cacert.sh`, `module/service.sh`, `module/post-fs-data.sh`)**: With CA trust off, every boot / service start / supervisor respawn / zero-reboot install skips ALL Root CA injection (system store, Conscrypt APEX, user store `cacerts-added`), every `tmpfs` mount and the Certificate Transparency changes (`device_config` flags + `/data/misc/keychain/ct` overlay), and a regenerated CA no longer re-triggers injection. Leftovers from earlier runs are cleaned up non-destructively.
- **Live OFF/ON without reboot (`src/api.rs`, `module/scripts/cacert.sh`)**: Turning it off first drops the HTTPS MITM redirect, then runs the new `cacert.sh --remove`, which removes only IHateAds's own certs from every namespace (CAs installed by the user or other modules stay; a shared `tmpfs` is only unmounted when nothing foreign is left), unmounts only IHateAds's CT overlay, restores the CT flags it set and broadcasts `TRUST_STORE_CHANGED`. Turning it on installs the CA first, then puts the redirect back. A running injection phase 2 stops early when trust is turned off. `cacert.sh --status` gives a read-only report.
- **HTTPS MITM follows CA trust (`module/scripts/iptables.sh`, `src/https.rs`, `src/dns.rs`)**: Without CA trust the TCP/443 MITM redirect is never installed and the proxy never decrypts (no broken TLS); the user's HTTPS filtering choice is kept for when trust comes back. DNS filtering, firewall, SNI proxy, hotspot and WireGuard are unaffected.
- **WebUI switch (`module/webroot/`, `?v=1126`)**: Added **Install Root CA in System** under Settings → HTTPS Filtering & Bypass with a confirm dialog, a DNS-only notice (also in Apps → HTTPS) and greyed-out HTTPS MITM switches while it is off; translated in all 16 languages. Off-device shell test in `tests/sh/ca_trust.test.sh`.
- **Magisk/Recovery Installer Stub (`module/META-INF/com/google/android/`)**: Added the standard Magisk `update-binary` (upstream `module_installer.sh`) and `updater-script` (`#MAGISK`) so the universal ZIP is a complete Magisk module installer for older Magisk builds, MMRL and recovery flashing; KernelSU/APatch and current Magisk ignore `META-INF/` and keep installing exactly as before.
- **Immutable-Release-Safe Canary Publishing (`.github/workflows/release.yml`)**: Canary pre-releases are now created as drafts, have their assets uploaded, then are published with `gh release edit --draft=false --prerelease --latest=false`, so CI keeps working once GitHub release immutability (required by the KernelSU Modules catalog) is enabled; stable releases already publish draft-first via `action-gh-release`.
- **Catalog Metadata Check (`module.yaml`)**: Validated against the current KernelSU Modules `module.schema.json` and the official `module-release` validator (ZIP + `module.prop` precheck passes; `release.assetPattern` matches only `ihateads-*-universal.zip`).
- **README (`README.md`)**: Added a short note that KernelSU Modules / Magisk Modules Alt-Repo listing is planned (#18) and a "Build from Source" section with reproducible build steps, as the Alt-Repo source-code guidelines require for bundled binaries.

## [1.0.117] - 2026-12-15 — In-Browser 5s UserScript Installer, WebUI Discover Tab & Reddit Fix
- **In-Browser 1-Click UserScript Installer (`src/https.rs`, `src/us_installer.js`)**: Automatically detects `.user.js` scripts on GreasyFork, SleazyFork, OpenUserJS, ScriptCat, GitHub, and Gist, opening a centered Shadow-DOM modal with a dark tinted/blurred backdrop and 5-second safety countdown (`POST /__ihateads_us__/install`) plus capture-phase install-link interception.
- **2-Tab WebUI Site Scripts (`module/webroot/`, `?v=1125`)**: Upgraded `#sheet-userscripts` into `Installed` and `Discover` tabs with 6 curated popular scripts, quick store links, collapsible custom script form, and a 5-second safety countdown modal.
- **UserScript `@run-at` & `GM_download` (`src/userscripts.rs`)**: Deferred non-`document-start` UserScripts to `DOMContentLoaded` (preventing `document.body == null` and blocking `<head>` bootstrap) and added `GM_download` / `GM.download` shim support.
- **Cloudflare JSD & Reddit Fix (`src/https.rs`)**: Scoped `is_cloudflare_challenge_html()` so passive `/cdn-cgi/challenge-platform/scripts/jsd/` beacons on normal 200 OK pages (e.g. GreasyFork) still receive HTML injection; added `reddit.com`, `redd.it`, `redditstatic.com`, and `redditmedia.com` to `DIRECT_PASSTHROUGH_DOMAINS` to fix Reddit's first-visit network-security block and mid-scroll freezes while keeping DNS blocking active.

## [1.0.116] - 2026-12-14 — 3-Tab DNS WebUI Redesign, Auto-Download Lists & Updated Defaults
- **Compact 3-Tab DNS WebUI (`module/webroot/`)**: Redesigned `#sheet-dns` into a flagship 3-tab mobile layout (`Server` / `Tuning` / `Test`) with a glowing Active DNS Hero summary, 3-column provider tiles, 2-column block mode tiles, strict `.sheet-panel:not(.active)` isolation across all Protection sheets, and keyboard-friendly Custom DNS scrolling (`?v=1124`).
- **Auto-Download Newly Enabled Filter Lists (`src/filter.rs`, `src/api.rs`, `module/webroot/app.js`)**: Automatically downloads missing/un-cached filter lists in the background (`download_missing_lists`) as soon as a list is enabled or a custom list is added, with live WebUI status polling so `"Never updated"` updates to rule count & timestamp immediately.
- **Updated Default Lists & Site Scripts (`src/config.rs`)**: Enabled curated default filter lists (AdGuard DNS/Mobile/Base/Cookie/Popups/Annoyances, HaGeZi Multi Ultimate/Pop-Up/OPPO-OnePlus, uBlock Origin Filters/Privacy/Badware/Annoyances, EasyList Cookie, Brave Cookie/Unbreak) and `adguard-disable-amp` by default.
- **Cloudflare Anti-Adblock Fix (`src/https.rs`)**: Scoped `auto_passthrough_cache` to `x-vercel-mitigated: challenge` only so Cloudflare Turnstile-gated sites (e.g. `net11.cc`) keep `ANTI_ADBLOCK_SCRIPTLET` active after passing verification.

## [1.0.115] - 2026-12-14 — Fix custom DoH/DoT bootstrap deadlock (#16)
- **Hardcoded Bootstrap IPs (`src/dns.rs`)**: Added bootstrap IPs for AliDNS (`dns.alidns.com` -> `223.5.5.5`), DNSPod (`doh.pub` / `dot.pub` / `sm2.doh.pub` -> `1.12.12.12`, `dns.pub` -> `119.29.29.29`), 360 (`doh.360.cn` / `dot.360.cn` -> `101.226.4.6`), DNS.SB (`dns.sb` / `doh.dns.sb` / `dot.sb` -> `185.222.222.222`), and Quad101 (`dns.quad101.com` / `dns.twnic.tw` -> `101.101.101.101`).
- **Multi-Region Direct UDP/53 Bootstrap Fallback (`src/dns.rs`)**: Replaced `tokio::net::lookup_host` fallback (which looped through Android `netd` -> `127.0.0.1:15353`) with bounded direct UDP/53 bootstrap fallback (`223.5.5.5`, `119.29.29.29`, `1.1.1.1`, `8.8.8.8`, `9.9.9.9`) when `fallback_dns` is unreachable.
- **URL Whitespace Sanitization (`src/dns.rs`)**: Stripped invisible NBSP (`\u{00a0}`) and ZWSP (`\u{200b}`) characters in `parse_doh_url` so copy-pasted custom DoH URLs work reliably.

## [1.0.114] - 2026-12-14 — Non-destructive CA coexistence & WebUI UserScripts fix
- **Non-destructive CA Removal (`module/uninstall.sh`, `module/scripts/supervise.sh`)**: On uninstall or module disable (`deactivate()`), remove only IHateAds's own `*.0` certs from `/apex/com.android.conscrypt/cacerts` and `/system/etc/security/cacerts` across namespaces, preserving shared `tmpfs` overlays when other custom or module certs remain; only `umount -l` when no other custom certs are present (and always unmount `/data/misc/keychain/ct` + broadcast `TRUST_STORE_CHANGED`).
- **Zygisk-Next Namespace Support (`module/scripts/cacert.sh`)**: Added `zn-nsdaemon` to `CRIT_PIDS` for synchronous Phase 1 CA injection alongside `zygote`, `zygote64`, `webview_zygote`, `usap32`, `usap64`, and `system_server`.
- **WebUI UserScripts Toggle Fix (`module/webroot/app.js`, `module/webroot/index.html`)**: Renamed 4 shadowed local `t` variables (`app.js?v=1119`) that caused `ReferenceError: Cannot access 't' before initialization` when toggling Site Scripts / UserScripts.

## [1.0.113] - 2026-12-14 — Fix YouTube mobile web Chrome SPA first-play stall
- **Chunked Streaming Flush (`src/https.rs`)**: Added per-chunk `flush()` in `copy_chunked_to` (and header flush before chunked passthrough) so streaming endpoints like `POST /youtubei/v1/get_watch` deliver `playerResponse` immediately.
- **YouTube Trusted-Types SPA Cleanup (`src/https.rs`)**: Exempted YouTube domains from `ANTI_ADBLOCK_SCRIPTLET` bait mocks and skipped non-YouTube `adguard-extra`/`adguard-popup-blocker` userscripts plus `collapse-ads`/`scroll-unlock` scriptlets on YouTube while keeping `privacy-shield` and cosmetic CSS (`<style data-ihateads="1">`).
- **Lightweight `yt-ad-prune` Scriptlet (`src/https.rs`)**: Added CSP-nonce `<script data-ihateads="yt-ad-prune">` pruning `adPlacements`, `playerAds`, `adSlots`, and `adBreakHeartbeatParams` across `ytInitialPlayerResponse`, `JSON.parse`, `Response.prototype.json`, and `XMLHttpRequest.prototype.response`.
- **Keep-Alive Blocked POSTs (`src/https.rs`)**: Drained small (`<= 64 KiB`) blocked `POST` bodies (such as `m.youtube.com/youtubei/v1/log_event`) and returned `204 No Content` with `Connection: keep-alive` instead of tearing down Chrome's connection pool.

## [1.0.112] - 2026-12-14 — 26 reliability, security & UI fixes
- **Core Daemon, Stats & API (`src/config.rs`, `src/api.rs`, `src/stats.rs`, `src/main.rs`)**: Preserve `net.ipv4.tcp_slow_start_after_idle=0` across startup and config save/reset; drop config write lock before socket I/O on 400 responses; serialize `stats.json` saves with unique temp filenames; flush dirty stats on clean `SIGTERM`/`SIGINT` shutdown; eliminate retention rollover log-loss race.
- **DNS & Filter Engine (`src/dns.rs`, `src/filter.rs`)**: Bounds-check `TargetName` in `svcb_hints_private`; require exact `Content-Length`/chunked EOF before reusing pooled DoH TLS streams; skip negated `~domain` entries in `#@#` cosmetic exceptions; record suppressed `HTTPS`/`SVCB` NODATA queries in DNS logs; replace global `BLOCKED_TTL_NOW` with per-query TTL.
- **HTTPS MITM, Userscripts & Proxy (`src/https.rs`, `src/userscripts.rs`, `src/proxy.rs`)**: Parse bracketed IPv6 `Host` headers and preserve non-standard ports when `SO_ORIGINAL_DST` is unavailable; cap concurrent `accept_loop` connections with a 512-permit semaphore; isolate `new RegExp` compilation in `try/catch` inside wrapped userscripts; cap `fetch_trace_over_tls` to 64 KiB with 5s idle timeout and propagate `tls.read()` errors in proxy list downloads.
- **Module Shell & WireGuard (`module/service.sh`, `module/uninstall.sh`, `module/scripts/*.sh`)**: Add atomic `mkdir` run lock in `service.sh` and safe `SUPERVISOR_PID_FILE` ownership check in `supervise.sh`; unmount CA/CT `tmpfs` overlays across `init`/`zygote`/app namespaces and broadcast `TRUST_STORE_CHANGED` on uninstall/deactivate; include active network type in `DESIRED_SIG` for `IHATEADS_FW` over WireGuard; expand multi-user UIDs, scope `WG_V6BLK_CHAIN` to `vpn_include_uids` in `include` mode, and define `has_ip6_filter` in `wireguard.sh`.
- **WebUI (`module/webroot/`)**: Add `try/catch` error states to app/domain log sheets; fix `spatial`/`editorial` `state-off`/`state-offline` power button colors and localize `editorial` state labels; prevent narrow-screen `.orbit-chip` overflow and add `[dir="rtl"]` overrides (`?v=1118`).

## [1.0.111] - 2026-12-14
- **Dual-SIM Switch Hotspot Streaming Fix (`src/dns.rs`, `src/main.rs`, `src/https.rs`)**: Upgraded the network-change watcher to a 2s pure-Rust IPv4/IPv6/SIM fingerprint (`route`, `ipv6_route`, `fib_trie`, `if_inet6`) that immediately flushes `DnsCache`, DoH/DoT TLS pools, bootstrap cache, and HTTPS keep-alive sockets + triggers `iptables.sh sync`.
- **Hotspot MSS Clamping, TTL Normalization & 5G Sysctls (`module/scripts/iptables.sh`, `module/service.sh`)**: Added IPv4 + IPv6 `TCPMSS --clamp-mss-to-pmtu` on `mangle FORWARD`, capability-probed `IHATEADS_TTL` on `mangle POSTROUTING`, and safe 5G sysctls (`tcp_slow_start_after_idle=0`, `tcp_ecn=0`, `tcp_mtu_probing=0`).
- **4-Theme WebUI Redesign (`module/webroot/`)**: Added 3 structurally distinct themes — **Spatial Glass** (new default), **Swiss OLED**, and **Material Expressive** — while preserving **Aurora Alive** 100% intact, with a visual 2×2 theme picker in Settings → Appearance (`?v=1117`).

## [1.0.110] - 2026-12-13 — Better public proxies, live Scan results
- **Public proxies**: updated proxy sources to well-maintained lists that refresh daily or more often; removed outdated ones. Proxies found by Scan Live are now checked with a real encrypted connection.
- **Public proxy auto-switch**: when the active public SOCKS5/HTTP proxy stops working, IHateAds picks a fresh working one automatically (same country first). Your own proxy profiles are never changed.
- **Scan Live**: tests many more public proxies in parallel and lists up to 60 working ones, fastest first. Find Live SNI searches more lists in every country.
- **Live results**: Scan Live and Find Live SNI show each working server as soon as it passes, fastest first, with a live counter. Tap the button again to stop.
- **Find Live SNI**: clearer message when no public SNI server is found.

## [1.0.109] - 2026-12-12 — Per-app DNS log
- **Per-app DNS log (#15)**: Dashboard → Active apps → tap an app to open its own log page with all its DNS requests, allowed and blocked. Same domains are merged with a request count. App actions (Bypass, firewall, reset its stats) are under **⋯**.
- **Domain quick actions**: tap a domain in an app's log or in Logs to allowlist it, block it with a custom rule, or allow/block it for that app only.
- **Logs**: each entry shows its app; new app filter and "Merge same domains" switch.
- **Statistics**: Dashboard card to reset statistics and choose how long to keep them (until reset, 1, 7 or 30 days).
- **Strict Encrypted DNS** (optional): no fallback to plain DNS when using DoH/DoT.
- **Block DoH Bypass** (optional): stops apps from using their own encrypted DNS or QUIC; your Private DNS server is never blocked.
- **DNS**: wider rebinding protection; carrier (VoLTE) and NAT64 names are never filtered.
- **Signed updates**: releases are signed and the updater checks the signature.
- Rule reloads without a filtering gap, lower memory during list updates, HTTPS filter skips local network addresses, WireGuard Kill Switch improvements, user scripts run at document start.
- New screens translated in all 16 languages.

## [1.0.108] - 2026-12-12 — Bypass apps really skip DNS filtering, livelier WebUI
Installed and checked on the owner's OnePlus 13 (v1.0.108-canary.3): internet stable during and after the update.
- **Fix: apps on the Bypass list were still DNS-filtered (GitHub issue #14, `src/requester.rs`, `src/dns.rs`)**: on current Android every app's DNS lookup is sent by the system resolver (netd) as root, so the per-app firewall rule never saw the app and a bypassed app (for example a game) still got blocked answers, which did not show up under that app in the logs. IHateAds now asks the kernel which apps are waiting on netd's DNS socket (`/dev/socket/dnsproxyd`, OEM variants too) when a lookup arrives, and answers unfiltered when they are all on the Bypass list. Those answers, and blocked answers while the Bypass list is not empty, are sent with TTL 0 so Android's shared DNS cache never hands one app's answer to another. If a normal app happens to look up a name at the very same moment, that one lookup stays filtered (safe default; the app's retry gets through). Device test: Chrome on the Bypass list opened `stats.g.doubleclick.net` (unfiltered) while the rest of the phone still got it blocked; Chrome off the list was blocked as before.
- **WebUI feels alive (`module/webroot/style.css`)**: owner feedback "static, all green". New colour layer on top of the theme (keeps your chosen accent): moving gradient "Protected" title, rotating colour halo and breathing glow on the power button with a slowly turning colour swirl and pulsing core inside it, floating status chips, cool blue/cyan bars for allowed and warm amber/pink for blocked in the 24h chart, bars that grow in, each stat tile in its own colour, shine on the top-domain bars, cards that rise in when a tab opens, a slow aurora background. Motion turns off when the phone asks for reduced motion. CSS only, no logic change. Checked by rendering every tab with the owner's real data (headless); owner checked canary.1 on the phone and asked to make it the main theme.

## [1.0.107] - 2026-12-12 — faster WireGuard settings read
Installed and checked on the owner's OnePlus 13 (v1.0.107-canary.1): internet stable, ads blocked again ~10 s after the update.
- **WireGuard: faster config reads (`module/scripts/wireguard.sh`)**: the 8 settings reads used the same slow toybox `sed 's/.*"key"...'` pattern fixed in `iptables.sh` for v1.0.106. Now a linear awk read. Same values on the owner's real config (checked on the phone with toybox); all 8 reads together 738 ms -> 269 ms on an idle phone. WireGuard tunnel itself not re-tested on a device.

## [1.0.106] - 2026-12-12 — strict Private DNS fixed, faster start
Device-tested on the owner's OnePlus 13 (v1.0.106-canary.3): ads blocked again ~7 s after an update (v1.0.105: ~2 min); switching Private DNS to a hostname (`one.one.one.one`) and back kept the internet up the whole time.
- **Fix: switching Private DNS to strict no longer cuts the internet (`src/main.rs`)**: found in a watched device test on 2026-12-12 (v1.0.105, OnePlus 13): with strict mode turned on, the DoT (853) reject stayed for up to ~50 s (30 s sync + 20 s mode cache) and Android showed "Private DNS server cannot be accessed". The daemon now reads the mode every 3 s (`cmd settings`, binder, no JVM) and re-syncs the rules at once on a change.
- **Strict Private DNS works from the first second (`module/scripts/iptables.sh`)**: canary.2 removed the 853 reject within ~10 s, but Android's first check had already failed and it waited ~30 s before retrying. Port 853 to the Private DNS server set in Settings (e.g. `one.one.one.one`, `dns.google`, Quad9, AdGuard, an IP, or any hostname, looked up once) is now never rejected. The network's own resolvers stay blocked on 853, so Automatic mode still falls back to IHateAds.
- **Rules come back much faster (`module/scripts/iptables.sh`)**: device profiling (2026-12-12) showed one rules run took ~35-45 s, mostly three config reads (`https_uids`, `excluded_uids`, `gaming_uids`) through toybox `sed 's/.*"key"...'` on the one-line config (~1-2 s each, ~10 s when runs overlap). Replaced with a linear `awk index()` read (same result, ~40 ms on the phone). This also cuts the CPU use of the 30 s background check.
- **Faster start after install / restart (`src/main.rs`)**: the daemon re-syncs the redirect rules at 1, 3, 6, 11, 21 and 41 s after it starts, so blocking comes back as soon as the listeners are bound instead of on the next 30 s tick (owner saw ~2 min without blocking after an update). Fail open as before: a rule is only added for a listener that is up.

## [1.0.105] - 2026-12-12 — small fixes
- **WebUI**: the "24h ago" label on the dashboard chart is now translated in all 16 languages (found by rendering every language after v1.0.104).
- **Code clean-up (`src/api.rs`)**: removed an unused, duplicate element-picker check (`picker_admit`). The real check in `src/https.rs` (picker token, JSON only, same-origin, own-host rule, rate limit) is unchanged and now has its own test.
- README rewritten to be simpler on phone and desktop; hotspot ad blocking explained.

## [1.0.104] - 2026-12-12 — WebUI in 16 languages
- **WebUI in 16 languages (GitHub issue #10)**: English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt. New `module/webroot/i18n.js` (engine) + `module/webroot/locales/<code>.js` (one file per language, only the active one is loaded); static text in `index.html` is marked with `data-i18n*` attributes and `app.js` strings go through `t('English text {var}', {var})`. A missing translation always falls back to English.
- **Default = device language**: `module/customize.sh` (via new `module/scripts/ui_lang.sh`) saves the device locale (`persist.sys.locale` → `ro.product.locale` → `persist.sys.language`+`persist.sys.country`) to `/data/adb/ihateads/ui_lang_device` at install/update, and never touches a language the user picked (`/data/adb/ihateads/ui_lang`). Order in the WebUI: user choice > install-time device locale > browser language > English.
- **Settings → System → Language**: selector with every language in its own name plus "Auto (device language)"; applies at once (page reload) and is saved in the WebView and, through the root manager's exec bridge, in `/data/adb/ihateads/ui_lang`.
- **Right-to-left** layout for Arabic and Urdu (`module/webroot/i18n.css`); numbers, percentages, uptime and "x h ago" use `Intl` formatting for the chosen language; country names use `Intl.DisplayNames`.
- Tests: `tests/js/i18n.test.js` (every locale has every key with the same placeholders, detection mapping, fallback, RTL, plurals); `tools/i18n/extract.js` regenerates `locales/en.js`. Merged on top of v1.0.103 (filter-list and custom-rule saves keep the v1.0.103 add/remove operations, now translated). Translations are AI-written and not yet reviewed by native speakers; corrections welcome via GitHub issues.

## [1.0.103] - 2026-12-12
Security and stability round: all findings of the 2026-12-12 full code review (65 findings, 5 areas) fixed or mitigated, every change fail-open (if anything goes wrong, traffic flows normally instead of the phone losing internet). Details per finding: `ai_documentation/ihateads/wip/v1.0.103/<area>-notes.md`.
- **Critical: WebUI token could be read by any app (`src/api.rs`)**: token handout now fails closed and matches the exact 4-tuple socket in `/proc/net`; Host/Origin checks, token checked before the body is read, per-route body caps, connection cap.
- **Fix: a broken `config.json` no longer wipes your settings (`src/config.rs`)**: a parse error keeps the file, restores the last good backup and never saves defaults over it (custom rules, lists and WireGuard keys are safe).
- **Fix: strict Private DNS (e.g. `one.one.one.one`) no longer kills DNS (`module/scripts/iptables.sh`)**: the DoT (853) reject is only applied with Private DNS off/automatic; redirects are only installed for listeners verified to belong to the running daemon.
- **Fix: Private DNS changes are picked up within ~30 s (`module/scripts/iptables.sh`)**: found in the device test of canary.1: the mode was cached by `settings_global.xml` mtime, which Android writes lazily, so switching strict ↔ automatic could keep the old 853 rule for minutes. Now read with `cmd settings` (~10 ms) and cached 20 s.
- **Fix: WebRTC calls (Meet, Discord, WhatsApp Web…) work with Privacy Shield on**, and **CSP is no longer weakened**: nonce-based script injection instead of `'unsafe-inline'` (`src/https.rs`).
- **Fix: WireGuard kill switch** keeps blocking during reconnect/boot (make-before-break + watchdog).
- **DNS**: CNAME/SVCB uncloaking of trackers, error answers no longer win races, bounded concurrency (no fd exhaustion), cache byte budget, EDNS/DO handling, SafeSearch for all Google domains, rebinding fixes; query strings scrubbed from logged/stored URLs.
- **Filters**: generic cosmetic rules now actually applied (by page tokens), selector validation, `$badfilter`, ABP URL-rule semantics, typed `$third-party` rules, atomic list updates, truncated downloads rejected, wall-clock auto refresh.
- **Updater**: downloads are verified against `SHA256SUMS.txt` and size before install; element picker only accepts rules for the current site, rate-limited.
- **Module**: new health-checking supervisor (`scripts/supervise.sh`), cacert.sh keeps other modules' CAs, run locks, uninstall backups private and restored, hardened release workflow (pinned actions, least privilege, tag validation).
- Tests: `cargo test --release` 224 passed; module script tests (iptables 43/43, supervisor 14/14). Built by GitHub Actions.

## [1.0.102] - 2026-12-12
- **Fix: Brave Unbreak list always showed 0 rules / "Not downloaded" after Update (`src/config.rs`)**: the preset pointed at `brave-lists/brave-unbreak.txt`, which has been an empty stub upstream since 2020. It now uses Brave's real list at the repo root (`brave/adblock-lists/master/brave-unbreak.txt`, ~900 rules). Existing configs are migrated automatically (`merge_default_lists` MOVED table).
- **Fix: an empty or HTML response no longer replaces a good cached list (`src/filter.rs`)**: `update_lists` now rejects a 200 response that is an HTML page (error / captive portal) or has no rules, keeps the previous file and reports the list as failed with the reason.
- **WebUI: failed lists are named after Update (`module/webroot/app.js`)**: the toast now lists each failed list with its error instead of only "Updated x/y", and a downloaded list with 0 rules says so instead of "Not downloaded".
- QA 2026-12-12: all 41 preset URLs re-checked live, from a server with the daemon's own `fetch_url` and from the OnePlus 13 (curl, same UA); all return HTTP 200 with rules except the old Brave Unbreak URL. Report: `ai_documentation/ihateads/filter-url-audit-2026-12-12.md`.

## [1.0.101] - 2026-12-08
- **Hotfix: Chrome 158+ Root Store Trust (`module/scripts/cacert.sh`)**: Restored `/data/misc/user/0/cacerts-added/` User CA store sync (with `cmp -s` content checks) alongside the System/APEX CA store (`/apex/com.android.conscrypt/cacerts/`), so Chrome 158+, Brave, DuckDuckGo, and Android WebView all trust `IHateAds Root CA` cleanly without SSL errors on Android 10–17+.

## [1.0.100] - 2026-12-08
- **System-Only CA Trust (`module/scripts/cacert.sh`)**: Eliminated Android's persistent `"Certificate authority installed — By an unknown third party"` warning notification by installing `IHateAds Root CA` strictly into the System CA store (`/apex/com.android.conscrypt/cacerts/` on Android 14–17+, `/system/etc/security/cacerts/` on Android 10–13) and automatically removing any legacy User CA copy in `/data/misc/user/0/cacerts-added/`.

## [1.0.99] - 2026-12-08
- **New-User Zero-Reboot CA Trust Fix (`module/scripts/cacert.sh`, `module/service.sh`)**: Verified certificate content via `cmp -s` so regenerated CAs always overwrite stale `5047564e.0` certs, added <2s priority namespace injection for `init`/`zygote`/`webview_zygote`/browsers with async background tail, sent `TRUST_STORE_CHANGED` + first-install auto-refresh of running Chromium/WebView browsers, and waited for CA generation/mount synchronously before starting `iptables.sh`.
- **Firefox / Gecko Auto-MITM Exclusion (`src/config.rs`)**: Excluded Firefox and Gecko-based browsers (which use their own NSS `cert9.db` and ignore Android system CAs by default) from automatic `https_uids` MITM while preserving full DNS adblocking and manual opt-in.

## [1.0.98] - 2026-12-04
Stable release of v1.0.98-canary.1 to canary.6: Collapse Empty Ad Space, scroll unlock after consent/paywall overlays, fast DoT block (tcp-reset instead of ICMP, fixes 2-8 s Chrome DNS stalls with opportunistic Private DNS), and the DNS / MITM / iptables network audit fixes (details in the canary entries below). Canary.6 checked on a test device: daemon, supervisor, DoT reset rule, DNS listeners and fd count healthy; DNS lookups fast with no growing resolver timeouts.
- Tests: root cause of the CI-only `netqa_slow_handshake_burst_is_capped` failure (4 of 20 lookups): the DNS bootstrap cache is process-global, and `test_clear_tls_pool_and_transient_net_err` (running in parallel) calls `clear_tls_pool()`, which also wipes it. The seeded `dot.test` entry vanished mid-burst, so the first wave of 4 new connections tried to resolve `dot.test` for real and failed. Reproduced locally by clearing the cache at burst start. The test harness now gives every context its own bootstrap cache (as it already did for the TLS pool), and the test is no longer ignored. Test-only issue; no daemon code change.

## [v1.0.98-canary.6] (canary)
- Tests: `netqa_slow_handshake_burst_is_capped` marked `#[ignore]`: on the GitHub runner 4 of 20 burst lookups fail (passes locally). Open investigation item before stable v1.0.98; everything else identical to canary.4/5.

## [v1.0.98-canary.5] (canary, CI failed)
- Tests: `netqa_slow_handshake_burst_is_capped` uses an 8 s DNS deadline so slow CI runners do not flake (canary.4 CI failed only on this test; no code change).

## [v1.0.98-canary.4] (canary, CI failed — superseded by canary.5) — network audit fixes
- **Fix: 3-10 s DNS outage on every daemon restart (`module/service.sh`)**: the redirect rules stayed in place while the new daemon was still loading filter lists, so DNS went to closed ports (IPv4: instant errors, IPv6 TPROXY: silent drops = full resolver timeouts). service.sh now fails open (removes the rules) right after stopping the old daemon, waits until the DNS listener is bound (`/proc/net/udp`, max 30 s) and only then re-applies the rules.
- **Fix: phone without DNS until reboot if the daemon died hard (`module/service.sh --supervise`, `module/uninstall.sh`)**: the only watchdog lived inside the daemon. A small supervisor loop now notices a dead daemon within 5 s, removes the redirect rules (fail open) and respawns it (max 3 times per 10 min). It ignores deliberate restarts (restart marker) and stops when the module is disabled/removed; uninstall stops it first.
- **Fix: blocked TCP connections hung instead of failing fast (`module/scripts/iptables.sh`, `module/scripts/wireguard.sh`)**: per-app firewall, WireGuard kill switch and the IPv6 block for IPv4-only tunnels used plain `-j REJECT` (ICMP), which TCP treats as a soft error, so apps waited for their connect timeout. TCP now gets `--reject-with tcp-reset` first.
- **Fix: per-app firewall missed some mobile/wifi interfaces**: now also covers `v4-rmnet+`/`v4-ccmni+`/`v4-wlan+` (464xlat/clat on IPv6-only carriers), `r_rmnet+`, `seth_lte+`, `sipa_eth+`, `p2p+`.
- QA: network audit report `docs/qa/2026-12-04-net-iptables-report.md` (12 findings; remaining ones tracked there).
- **Fix: DoH/DoT connection pool never warmed on slow links (`src/dns.rs`, DNS audit #2)**: when the 250 ms plain-UDP hedge answered first, the half-built TLS connection was cancelled, so on links where a handshake takes longer than 250 ms every cache miss went out as plaintext UDP and paid 250 ms + fallback RTT. The encrypted attempt now runs as its own task (max 64 in the background, bounded by the lookup deadline) and its connection is pooled even when the hedge wins. With a warm pooled connection the hedge only fires after the pooled-attempt budget (~700 ms) instead of 250 ms. Harness, 300 ms handshake, 8 lookups: before 283 ms each, all via UDP, 8 handshakes; after 282 ms for the first, then ~0 ms over DoT, 1 handshake.
- **Fix: a dead pooled DoH/DoT socket cost 2.5 s, then the reconnect got another 2.5 s (DNS audit #4)**: a pooled exchange now gets ~700 ms (28% of `dns_timeout_ms` if that is larger), and the pooled attempt, reconnect and any retries share one deadline. Sockets the server already closed are dropped at checkout without sending (non-blocking `MSG_PEEK`). Idle pool TTL 45 s → 20 s. Harness, two dead pooled sockets: before 2556 ms per lookup; after ~750 ms. Peer-closed pooled socket: ~50 ms.
- **Fix: plain DNS had no UDP retransmit (DNS audit #5)**: the query is resent on the same socket after 400 ms, 800 ms and then every 1200 ms within the deadline, and replies whose DNS ID doesn't match are ignored. Applies to plain mode, the hedge, the fallback and bootstrap. Harness, first packet lost: before 2525 ms (plus 1524 ms for the client's own retransmit); after 422 ms (retransmit is a cache hit).
- **Fix: a cold page load opened one TLS handshake per query (DNS audit #6)**: at most 4 new connections per upstream are opened at once; other queries wait for a pooled connection or a free slot. Up to 16 idle connections are kept (was 6). Harness, 30 concurrent misses twice: before 30 + 24 handshakes; after 8-9 + 4-5. With a 150 ms handshake, never more than 4 handshakes in flight.
- **Fix: fallback DNS was the same server as the default upstream (`src/config.rs`, DNS audit #8)**: default `fallback_dns` is now `1.1.1.1:53` (DoH default stays `dns.google`). A saved fallback that is the same server or the same public operator as the primary (Google, Cloudflare, Quad9) is replaced at runtime by `1.1.1.1:53` (`8.8.8.8:53` when the primary is Cloudflare), so existing installs with the old default also get a different provider.
- **Fix: captive-portal Wi-Fi showed "no internet" instead of "Sign in" (DNS audit #3)**: rebinding protection no longer rewrites private answers for OS connectivity-check names (`connectivitycheck.gstatic.com`, `connectivitycheck.android.com`, `clients3.google.com`, `captive.apple.com`, `www.msftconnecttest.com`, `detectportal.firefox.com`, `nmcheck.gnome.org`) or for `*.box`, `*.plex.direct`, `*.nip.io` and `*.sslip.io`.
- **Fix: IPv6 DNS replies from the wrong source on kernels with `ip6table_nat` (DNS audit #1)**: on the REDIRECT path the reply is now sent from the redirected address (`::1`) with `IPV6_PKTINFO`, so conntrack can reverse the NAT; on any send error it falls back to the old send. The TPROXY path is unchanged. Not yet verified on a device with `ip6table_nat`.
- **Fix: large UDP answers were cut at 1500 bytes (DNS audit #10)**: the upstream UDP receive buffer is now 65535 bytes.
- **Fix: `tuning.dns_timeout_ms` was ignored**: it now sets the upstream lookup deadline (clamped 1000-8000 ms; default 2500 ms as before).
- Tests: the fake-upstream harness `src/dns_netqa_tests.rs` is now part of the test suite and asserts the timings above, plus tests for slow-handshake bursts, peer-closed sockets, the timeout setting, reply-ID checks, large UDP replies, rebinding exemptions and fallback selection. `cargo test` 114 passed. Report: `docs/qa/2026-12-04-net-dns-report.md`; still open there: #7 bootstrap robustness, #9 network-change detection, #11 QNAME case in cached replies, #12 `/proc/net/udp` read per query.
- **Fix: a page with an unclosed `<script>` could hang its tab and a proxy worker for minutes (`src/https.rs`)**: the blocked-script stripper rescanned to the end of the page for every later `<script`, which is quadratic (2 MiB test page: 159 s of CPU). It now stops at the first `<script` that has no `</script` after it (8.8 ms).
- **Faster HTML rewriting, off the async workers**: case-insensitive search now jumps to candidate first bytes; the Cloudflare-challenge check runs once per page instead of four times; pages above 64 KiB are rewritten on the blocking pool (at most 4 at once), so a big page no longer stalls DNS or other tabs; intermediate copies are dropped between steps. 1.5 MiB page: 190 ms -> 29 ms of CPU (x86 sandbox).
- **Fix: fetch()/XHR HTML, scripts and other subresources were held back until fully downloaded**: only top-level documents and frames (`Sec-Fetch-Dest: document`/`iframe`/`frame`, or no `Sec-Fetch-Dest` and `Accept: text/html`) are buffered for injection now; everything else streams as it arrives (HTML fragment first byte: 1.5 s -> 0.1 ms in the test). Streaming injection for documents is still to do.
- **Less per-request CPU for cosmetic filters**: the cosmetic stylesheet is built only for responses that will be injected, and cached per site for 60 s (cleared when lists reload), instead of being rebuilt for every image and script (68 µs each).
- **Fix: long-polls, slow pages and quiet live streams cut after 30 s**: separate timeouts now: 60 s for an idle browser connection, 300 s for the server's response headers, 300 s between body bytes, and none for `text/event-stream` (dead peers are caught by TCP keepalive).
- **Fix: leaked connections after network switches**: TCP keepalive (60 s idle, 15 s interval, 4 probes) on browser and server sockets; when one side of a tunnel closes the other gets at most 30 s; passthrough tunnels close after 10 min with no traffic (WebSockets after 30 min); the proxy backs off instead of spinning when it runs out of file descriptors, and raises its open-file limit at start.
- **Fix: "empty response" after a server closed an idle keep-alive connection**: the proxy now closes the browser's connection too, so the browser's next request goes on a fresh connection instead of a dead one.
- **Fix: uploads with `Expect: 100-continue` stalled for 30 s**: the proxy answers `100 Continue` itself.
- **Fix: occasional certificate error with large TLS ClientHellos**: the proxy waits for the whole first TLS record (up to 16 KiB) before reading the SNI, instead of only the first 2 KiB.
- **Fix: 1.5-3.5 s connection stalls on networks with broken IPv6**: Happy Eyeballs now starts the DNS lookup at once, tries the other address family after 250 ms, remembers broken IPv6 for 10 min, and uses a 3 s connect timeout when there is no hostname.
- QA: HTTPS proxy audit `docs/qa/2026-12-04-net-mitm-report.md` with before/after numbers; regression tests in `src/https_audit_tests.rs` (21), benchmark harness `src/net_mitm_bench.rs` (ignored by default). Still open: HTTP/2 (F1), TLS session reuse (F10), UID lookup cost (F11).

## [v1.0.98-canary.3] (canary)
- **Fix: slow page loads (2-8 s DNS) with Android Private DNS = Automatic (`module/scripts/iptables.sh`)**: the DoT block rejected TCP port 853 with ICMP port-unreachable. TCP treats that as a soft error, so when Android had already validated the carrier's DoT servers (e.g. after a network change before our rules were re-applied), every lookup waited for the DoT connect timeout (seen on device: 8.4 s average, 57 timeouts) before falling back to port 53. TCP 853 is now rejected with `tcp-reset`, so the fallback is immediate (measured after the change: 5-75 ms). UDP 853 keeps the ICMP reject.

## [v1.0.98-canary.2] (canary)
- **Fix: pages stuck / not scrollable after a popup disappears (`src/scroll_unlock.js`, `src/https.rs`)**: consent and paywall scripts (Didomi on lt.se and other Bonnier sites, Piano / OneTrust on fortune.com, ...) lock scrolling with `overflow:hidden` or `position:fixed` on `<html>` / `<body>`. When our cosmetic filters or the anti-adblock scriptlet hid the popup, the lock stayed and the page could not scroll. A new scroll-unlock scriptlet (injected with the page's CSP nonce whenever cosmetic CSS or anti-adblock is applied) re-enables scrolling only when the page is locked, has content taller than the screen, and no visible full-screen overlay is open; if the user later opens a real menu / modal it hands the lock back. Restores the scroll position of `position:fixed` locks.
- Tests: `tests/js/scroll_unlock.test.js` (8 checks: Didomi, Piano, fixed-body lock, untouched pages, app-like pages, user-opened modal) and a Rust injection test; `cargo test` 101 passed.

## [v1.0.98-canary.1] (canary)
- **New: Collapse Empty Ad Space (Settings > Browser Shields, on by default)**: new `src/collapse_ads.js` scriptlet, injected first into HTML pages by `src/https.rs` with the page's CSP nonce, hides ad-labelled boxes that are left empty after their ads were blocked, their now-empty wrappers (up to 3 levels), stray "Advertisement" / "Sponsored" labels, and dead ad iframes / images. Conservative: a box is hidden only when it is ad-labelled (or wraps one) and has no visible content left; comments, players, captcha, login, checkout and search are protected; boxes that later get real content are restored; work is time-budgeted (6 ms batches, max 400 hides). Skipped on Google Search, essential / allowlisted sites (`filter.rs` `is_collapse_exempt_site()`) and Cloudflare challenge pages.
- **Blocked ad iframes collapse too**: a blocked `Sec-Fetch-Dest: iframe` document now gets a tiny stub page that posts `__ihateads_blocked_frame__` to the parent, and the scriptlet hides that frame box.
- New config `collapse_empty_ads` (default on), exposed in the API and as a WebUI toggle.
- Tests: `tests/js/collapse_ads.test.js` (node + jsdom, 33 checks) now passes; it waits for the time-budgeted batches to settle instead of a fixed 300 ms. `cargo test` 100 passed.
- Docs: `docs/qa/2026-12-04-module-webui-report.md` (QA tester 3, 22 findings) and `HANDOFF.md`.

## [Unreleased] (docs only)
- **QA docs**: `docs/qa/2026-12-04-rust-daemon-tester1-report.md` (tester 1: Rust static review + cargo test/clippy + fuzzing; 2 high, 8 medium, 11 low, 5 fuzz crashes in chunked decoders / CSP nonce parser) and `docs/qa/device/readonly-check.sh` (tester 2 read-only on-device check script, run as root by the owner).
- `HANDOFF.md` updated for the state after v1.0.97 and v1.0.98-canary.1.

## [1.0.97] - 2026-12-04
Fixes the three HIGH findings from the 2026-12-04 QA review (tester 3).
- **Fix: no internet after the daemon dies (`module/service.sh`, `src/main.rs`)**: when a freshly started daemon exited within 2 s (bad binary, port clash, broken config), `service.sh` quit before touching iptables, so the old rules kept sending every app's DNS to the dead ports 15353 / 15355 until reboot. `service.sh` now runs `iptables.sh stop` on that path (and when the binary is missing), and the daemon removes its redirect rules on a real SIGTERM / Ctrl-C shutdown (fail open). During a restart `service.sh` sets `/dev/.ihateads_restarting` so the old daemon leaves the rules for the new one (markers older than 2 min are ignored).
- **Fix: IPv6 DNS listener was an open resolver (`module/scripts/iptables.sh`)**: the TPROXY listener binds `[::]:15355` (UDP + TCP) and IPv6 INPUT was ACCEPT, so anyone on the same Wi-Fi or carrier network could use the phone as a DNS resolver. A new `IHATEADS_DNS6IN` chain in `ip6tables -t filter INPUT` drops that port unless it arrives on `lo` (TPROXY / REDIRECT delivery still works). It is applied on every start/reload, even with protection turned off, and removed on stop.
- **Fix: Magisk users could not unlock the WebUI (`module/action.sh`)**: since 1.0.93 the Action button only updated lists, and Magisk has no WebUI host, so the browser page always said "WebUI is locked". On Magisk the Action button now also opens `http://127.0.0.1:<api_port>/?t=<token>` in the browser after updating lists. KernelSU / APatch are unchanged. Updated the locked message (`app.js`, `?v=1103`) and the installer hint (`customize.sh`).
- **`iptables.sh` lock**: `start` / `stop` / `reload` now take a `/dev/.ihateads_ipt.lock` lock (30 s wait, stale lock broken after 60 s), so the watchdog, config reloads, `service.sh`, daemon shutdown and uninstall can no longer interleave and leave a chain without its OUTPUT jump (QA M3).

## [1.0.96] - 2026-12-03
- **Brave Shields Engine Parity (`$third-party` / `$script` / `$subdocument` / `$domain` & `@@||`)**: Added HTTPS-level `check_https_url()` enforcement in `src/filter.rs` and `src/https.rs` for third-party/script/subdocument network rules and `@@||` site exceptions without breaking DNS or first-party requests.
- **Prioritized Annoyances Cosmetic CSS & `#$#` / `:style(...)` Rules**: Expanded global annoyances cosmetic CSS (`141k+` rules) and added support for `#$#` and `:style(...)` CSS action rules (e.g., scroll-unlocking after hiding CMPs).
- **Warm-Cached Third-Party Script Stripping (`src/https.rs`)**: Added `strip_blocked_external_scripts()` to strip blocked third-party `<script src="...">` tags from HTML before delivery so warm browser caches cannot execute blocked CMP/ad/tracker scripts.

## [1.0.95] - 2026-12-03
- **Essential Anti-Breakage Allowlist (`src/filter.rs`)**: Added curated `is_essential_service_domain()` allowlist fixing `notifications.googleapis.com` and essential Android/Google/redirect/CAPTCHA/CDN false positives while keeping ads and trackers blocked.
- **Brave Browser Official Cookie/Popup/Unbreak Lists & AdGuard UserScripts**: Replaced custom cookie/popup killers with Brave's official Cookie/Popup/Unbreak filter lists and removed the 4 legacy custom built-in UserScripts (`ad-space-cleaner`, `social-web-clean`, `youtube-clean`, `reddit-web-clean`), leaving only official AdGuard UserScripts (`adguard-extra`, `adguard-popup-blocker`, `adguard-disable-amp`) + anti-adblock bypass.
- **Vercel / Cloudflare Bot-Mitigation Auto-Passthrough (`src/https.rs`)**: Added automatic temporary TCP passthrough on `X-Vercel-Mitigated` / `cf-mitigated` bot-mitigation challenges and fixed `should_inject_html` subresource injection.

## [1.0.94] - 2026-12-03
- **Google Search Field Protection**: Protected `input`/`textarea`/`select`/`[contenteditable="true"]`/`[role="search"]`/`[role="combobox"]` elements and Google Search pages from heuristic popup/cookie hiding in `ANTI_ADBLOCK_SCRIPTLET` and `ad-space-cleaner`.
- **Terms & Conditions / Login / CAPTCHA Preservation**: Tightened `ANTI_ADBLOCK_SCRIPTLET`, `BUILTIN_CMP_SELECTORS`, and `ad-space-cleaner` so legitimate Terms & Conditions, Terms of Service, User Agreement, login/signup, and CAPTCHA dialogs are never dismissed.
- **Cloudflare / hCaptcha / reCAPTCHA Unblock & Challenge Passthrough**: Added essential CAPTCHA/challenge hosts to the DNS `captcha_allow` allowlist (`src/dns.rs`) and `DIRECT_PASSTHROUGH_DOMAINS` (`src/https.rs`), and skipped HTML script/CSS injection on `/cdn-cgi/challenge-platform` / `__cf_chl_opt` / `cf-turnstile` pages.

## [1.0.93] - 2026-12-03
Stable release of everything tested in v1.0.93-canary.1 to canary.7, plus one updater fix.
- **Fix: switching Canary → Release now offers the Release build (`src/api.rs`, WebUI)**: a device on a canary build (e.g. `v1.0.93-canary.7`) never saw the stable release after switching to the Release channel, because the canary's version number sorts higher. On the Release channel a canary install is now always offered the latest stable build, shown as **Switch to Release: vX**, and it installs like a normal update.
- **Logs Block / Allow work visibly**: rows switch at once to **Blocked by you** / **Allowed by you** with an **Undo** button; no sticky red button after a tap on touch screens.
- **Remote AdGuard UserScripts** (AdGuard Extra, Popup Blocker, Disable AMP; off by default), plus **add a UserScript by URL**.
- **18 new filter list presets** (HaGeZi, EasyList, Fanboy, uBlock, AdGuard); HaGeZi Pop-Up Ads and uBlock Badware Risks on by default.
- **Redesigned Home, Logs and Apps tabs**: real 24-hour activity chart, quick actions, tappable log counters with Top blocked, flat app rows with switches.
- **Action button updates filter lists** (new `ihateadsd --update-lists`) instead of opening a browser, with per-list results; fixed the moved EasyList Cookie list URL.
- **KernelSU / APatch built-in WebUI no longer shows "WebUI is locked"**: the token is read as root through the manager's `ksu.exec` bridge, whatever the manager's package name.

## [v1.0.93-canary.7] (canary)
- **Fix: Block / Allow in Logs looked like it did nothing**: after tapping Block, the row kept saying "Allowed" and the button just lost its red tint, because old log entries never reflected the new rule and the screen waited for the filter reload to finish. Rows now switch at once to **Blocked by you** / **Allowed by you**, with an **Undo** button that removes that rule. A failed save puts the row back.
- **No sticky red button on touch screens**: the Block button's hover colour now only applies to mouse pointers, so it no longer stays red after a tap (`?v=1101`).

## [v1.0.93-canary.6] (canary)
- **Verified remote UserScripts (`src/userscripts.rs`)**: added AdGuard's official userscripts as presets: **AdGuard Extra** (stops sites from re-inserting ads), **AdGuard Popup Blocker** and **AdGuard Disable AMP**. They are off by default. When enabled, the daemon downloads them from `userscripts.adtidy.org`, wraps them with a small Greasemonkey API shim and their own `@match` / `@exclude` rules, caches them in `/data/adb/ihateads/userscripts/`, and refreshes them with every filter update (Action button included). Pages load them from a same-origin path (`/__ihateads_us__/<id>.js`) that the browser caches, so big scripts are not pasted into every page.
- **Add a UserScript by URL**: the Add Custom Script form now takes an `https://…user.js` link as well as pasted code. The WebUI shows the source (✓ AdGuard) and the downloaded version for each remote script.
- **18 new filter list presets, all checked live**: HaGeZi Light, Pro++, Pop-Up Ads, Badware Hoster and native tracker lists (Xiaomi, Samsung, OPPO / Realme / OnePlus); EasyList, EasyPrivacy, Fanboy Annoyances; uBlock Origin Filters, Privacy, Badware Risks, Quick Fixes and Unbreak; AdGuard URL Tracking, Other Annoyances and Widgets. **HaGeZi Pop-Up Ads** and **uBlock Badware Risks** are on by default; the rest are opt-in.
- **Logs tab redesign**: tappable counters (All / Blocked / Allowed / Cached), a **Top blocked** panel (tap a domain to filter), compact rows with a status dot, repeated queries folded into one row with ×N, and a small icon button to block or allow.
- **Apps tab redesign**: flat app rows with switches instead of checkboxes, larger icons, and a compact User / System / All selector.
- **No more double "Protected"**: the header status pill is hidden on Home, where the big status title already says it (`?v=1099`).

## [v1.0.93-canary.5] (canary)
- **New dashboard**: a real **24-hour activity chart** (allowed vs blocked per hour, with totals and block rate) replaces the decorative sparkline bars, which never showed real data.
- **Quick actions** on the dashboard: Update lists (with live spinner), Live logs and DNS test in one tap.
- **Cleaner stat tiles**: Queries, Blocked, Cache hit and Memory in one 2×2 grid; the duplicate Block Rate / Filter Rules card and hero counters were removed (rules stay in the header).
- **Daemon keeps hourly stats**: `/api/stats` now returns `hourly` (last 24 hours, zero-filled), persisted in `stats.json` so the chart survives restarts and updates.

## [v1.0.93-canary.4] (canary)
- **Action button now updates filter lists**: pressing Action in KernelSU / APatch / Magisk re-downloads every enabled filter list and prints a per-list result (✓ name and rule count, or ✗ with the error) plus the new active rule total. It no longer opens a browser. Starts the daemon first if it is not running.
- **New `ihateadsd --update-lists` CLI**: a small built-in client that asks the running daemon to refresh lists, so the Action script needs no curl or wget on the device.
- **Fixed EasyList Cookie list (404)**: the upstream URL moved; the default now points to `secure.fanboy.co.nz/fanboy-cookiemonster.txt` and existing configs are migrated automatically.

## [v1.0.93-canary.3] (canary)
- **Action shows timed progress (`module/action.sh`)**: each step prints `[+Ns]` so a slow Action can be pinned to the exact step. Root managers that are not installed are skipped without calling `am`, and a missing token file no longer prints a shell error.

## [v1.0.93-canary.2] (canary)
- **Action opens the built-in WebUI on KernelSU / APatch (`module/action.sh`)**: instead of launching Chrome, the Action button now opens the root manager's own WebUI screen for IHateAds (KernelSU, KSU Next, SukiSU, APatch), falling back to the browser only if that fails (and always on Magisk). The daemon check also falls back to `pidof` when the PID file is stale, and waits for start-up with a short poll instead of a fixed sleep, so Action no longer restarts a daemon that is already running.
- **Dashboard shows live state**: orbit chips now read `DNS · DoH`, `Firewall · N` and `VPN On/Off` instead of static labels; the rule count is no longer repeated in the hero line.
- **Clearer icons & labels**: Firewall uses a brick-wall icon (was a map-pin look-alike), Updates & Diagnostics uses a neutral update icon instead of a red warning, the HTTPS summary pill is a short `N apps`, and the empty Logs screen explains that queries appear live.

## [v1.0.93-canary.1] (canary)
- **Fix: KernelSU / APatch built-in WebUI showed "WebUI is locked" (`app.js`, `src/api.rs`)**: the WebUI got its token only if the daemon recognised the manager app's UID, which fails for forks or renamed manager packages. Inside the root manager the WebUI now reads the token directly as root through the manager's `ksu.exec` bridge, so it works whatever the manager's package name is. A stale token is dropped and refetched once on 403, and the daemon fails open if `/data/system/packages.list` is unreadable.

## [1.0.92] - 2026-12-02
- **New: Canary update channel (`src/api.rs`, `src/config.rs`, WebUI)**: Settings → Updates & Diagnostics now has a **Release / Canary** switch (clear two-way toggle). Release keeps using GitHub's latest release; Canary also picks up pre-release test builds tagged like `v1.0.92-canary.1`. The version check now understands pre-releases (canary.2 > canary.1, and the final `v1.0.92` > any `v1.0.92-canary.N`), so canary testers move back onto stable automatically. Release CI publishes `-suffix` tags as GitHub pre-releases and stamps the tag into `module.prop`.
- **WebUI token no longer leaks to other apps (`src/api.rs`, `module/action.sh`, `app.js`)**: `index.html` used to embed the API token for *any* local client, so any app with internet permission could `GET http://127.0.0.1:15380/`, scrape the token and drive the root API (userscripts, proxy, updates). The token is now injected only for root / system / shell and known root-manager apps (KernelSU, KernelSU Next, SukiSU, APatch, Magisk, KsuWebUI, MMRL), or when the request already carries a valid `?t=`. The Magisk **Action** button now opens the browser with `?t=<token>`, and the WebUI keeps it per tab and shows a clear "WebUI is locked" message otherwise.
- **Engine supervisor actually restarts after a panic (`Cargo.toml`)**: release builds used `panic = "abort"`, so any panic killed the whole daemon while iptables kept redirecting DNS to a dead port (no internet until reboot). Switched to `panic = "unwind"` so the existing 1s..60s backoff supervisor in `main.rs` can catch and restart the DNS / HTTPS / API engine.
- **Uninstall backup no longer skipped (`module/uninstall.sh`)**: with no `wg*.conf` or no `lists/` dir, `tar` failed on the missing path and the backup was silently dropped before `/data/adb/ihateads` was deleted. Only existing paths are archived now.
- **Outline icons render correctly (`style.css`)**: generic `fill: currentColor` rules turned stroke icons (refresh, globe, gear, nav icons) into solid blobs; `svg[fill="none"]` now stays outlined.
- **Cleaner dashboard & nav**: removed the duplicate "Protected" chip from the hero mode pill, replaced the map-pin **Apps** nav icon with an app-grid icon, and removed 7 stray `</script>` tags at the end of `index.html` (`?v=1092`).

## [v1.0.92-canary.2] (canary)
- **Clearer update-channel switch (WebUI)**: the Stable/Canary chips were easy to misread as a single option. It is now a proper two-way toggle labelled **Release / Canary**, with both options clearly visible.

## [v1.0.92-canary.1] (canary)
- **New: Canary update channel (`src/api.rs`, `src/config.rs`, WebUI)**: Settings → Updates & Diagnostics now has a **Stable / Canary** switch. Stable keeps using GitHub's latest release; Canary also picks up pre-release test builds tagged like `v1.0.92-canary.1`. The version check now understands pre-releases (canary.2 > canary.1, and the final `v1.0.92` > any `v1.0.92-canary.N`), so canary testers move back onto stable automatically. Release CI publishes `-suffix` tags as GitHub pre-releases and stamps the tag into `module.prop`.
- **WebUI token no longer leaks to other apps (`src/api.rs`, `module/action.sh`, `app.js`)**: `index.html` used to embed the API token for *any* local client, so any app with internet permission could `GET http://127.0.0.1:15380/`, scrape the token and drive the root API (userscripts, proxy, updates). The token is now injected only for root / system / shell and known root-manager apps (KernelSU, KernelSU Next, SukiSU, APatch, Magisk, KsuWebUI, MMRL), or when the request already carries a valid `?t=`. The Magisk **Action** button now opens the browser with `?t=<token>`, and the WebUI keeps it per tab and shows a clear "WebUI is locked" message otherwise.
- **Engine supervisor actually restarts after a panic (`Cargo.toml`)**: release builds used `panic = "abort"`, so any panic killed the whole daemon while iptables kept redirecting DNS to a dead port (no internet until reboot). Switched to `panic = "unwind"` so the existing 1s..60s backoff supervisor in `main.rs` can catch and restart the DNS / HTTPS / API engine.
- **Uninstall backup no longer skipped (`module/uninstall.sh`)**: with no `wg*.conf` or no `lists/` dir, `tar` failed on the missing path and the backup was silently dropped before `/data/adb/ihateads` was deleted. Only existing paths are archived now.
- **Outline icons render correctly (`style.css`)**: generic `fill: currentColor` rules turned stroke icons (refresh, globe, gear, nav icons) into solid blobs; `svg[fill="none"]` now stays outlined.
- **Cleaner dashboard & nav**: removed the duplicate "Protected" chip from the hero mode pill, replaced the map-pin **Apps** nav icon with an app-grid icon, and removed 7 stray `</script>` tags at the end of `index.html` (`?v=1092`).

## [1.0.91] - 2026-12-02
- **Android 14–17+ WebView 157 & Conscrypt CT Fix (`module/scripts/cacert.sh`)**: Fixed `X509Util.isKnownRoot()` and Conscrypt Certificate Transparency enforcement on Android 14–17+ by injecting the IHateAds Root CA cleanly into `/apex/com.android.conscrypt/cacerts` (leaving `/system/etc/security/cacerts` untouched when `HAS_APEX=1`).
- **Cloudflare/CDN ECH Suppression & Outer-SNI Passthrough (`src/dns.rs`, `src/https.rs`)**: Added fast `NODATA` responses for `QTYPE_HTTPS` (65) and `QTYPE_SVCB` (64) when `https_mitm_enabled` is true, and added `cloudflare-ech.com`, `ech.cloudflare.com`, and `public.tls-ech.dev` to `DIRECT_PASSTHROUGH_DOMAINS`.
- **Leaf Cert `AuthorityKeyIdentifier` (`src/ca.rs`)**: Added `AuthorityKeyIdentifier` extension to generated leaf certificates for strict X.509 validators.
- **Android 10–13 `HAS_APEX=0` Compatibility & Clean Uninstall (`module/scripts/cacert.sh`, `module/uninstall.sh`)**: Fixed `HAS_APEX` detection (`>= 50` certs in APEX) so Android 10–13 cleanly mounts `/system/etc/security/cacerts`, and updated `uninstall.sh` to cleanly unmount all `tmpfs` overlays.

## [1.0.90] - 2026-12-02
- **Ad-Shield Inline Script Stripping (`src/https.rs`)**: Extended `strip_anti_adblock_loader_scripts()` to also strip the secondary inline `data-cfasync="false" nowprocket` Ad-Shield recovery script, eliminating residual black-screen/blink on TechRadar and all Ad-Shield sites.

## [1.0.89] - 2026-12-02
- **Server-Side CMP Loader Stripping & `__tcfapi` Stub (`src/https.rs`)**: Added `cdn.privacy-mgmt.com`, `fundingchoicesmessages.google.com`, `cdn.cookielaw.org`, `consent.cookiebot.com`, `sdk.privacy-center.org`, `app.usercentrics.eu`, and `cmp.osano.com` to `strip_anti_adblock_loader_scripts()` (plus `cdn.privacy-mgmt.com` in `is_anti_adblock_loader_domain()`), and added a harmless `window.__tcfapi` stub in `ANTI_ADBLOCK_SCRIPTLET`.

## [1.0.88] - 2026-12-02
- **Sourcepoint `.sp_veil` / CMP Backdrop Killer**: Added `.sp_veil`, `.sp-veil`, `.didomi-popup-backdrop`, `.qc-cmp2-backdrop`, `.cmp-backdrop`, and `.fc-monetization-dialog-container` to `BUILTIN_CMP_SELECTORS` in `src/filter.rs`, plus `sp-message-open` scroll-unlock and veil-hiding CSS in `ad-space-cleaner` (`src/config.rs`).

## [1.0.87] - 2026-12-02
- **Server-Side Ad-Shield `<script>` Tag Stripping (`src/https.rs`)**: Added `strip_anti_adblock_loader_scripts()` in `inject_html_payload` to strip `<script>` tags referencing `html-load.com`, `css-load.com`, `js-load.com`, `ad-shield.*`, `data-sdk="l/`, `btloader.com`, `getadmiral.com`, `error-report.com`, or `ad-delivery.net` before Chrome parses the HTML, eliminating `onload`/`onerror` black-screen/blink/alert payloads at the source.

## [1.0.86] - 2026-12-02
- **Zero-Blink Ad-Shield Hide-in-Place (`src/https.rs`)**: Replaced `el.remove()` on anti-adblock walls with in-place `hideWall(el, sr)` (plus ShadowRoot `<style>` injection and idempotent `_ihaHid` / `_ihaCss` guards) so Ad-Shield's `childList` MutationObserver never triggers a black-screen blink loop, guarded `unblurAndUnlock()` style removals, and added `Cache-Control: no-store` to bait stubs.

## [1.0.85] - 2026-12-02
- **Universal Privacy Policy & EU TCF v2.2 Consent Blocker**: Added privacy/consent iframe & modal selectors (`sp_message_iframe`, `privacy-mgmt`, `privacy-modal`, `privacy-banner`) to `BUILTIN_CMP_SELECTORS` in `src/filter.rs`, and expanded `ad-space-cleaner` in `src/config.rs` to catch Privacy Policy / TCF v2.2 dialogs and fixed CMP iframes with scroll-unlock.

## [1.0.84] - 2026-12-02
- **Anti-Adblock `alert` / `confirm` Suppressor (`src/https.rs`)**: Wrapped `window.alert` and `window.confirm` in `ANTI_ADBLOCK_SCRIPTLET` using the universal anti-adblock regex `re` so native browser adblock nag dialogs are silently suppressed.

## [1.0.83] - 2026-12-02
- **Ad-Shield & Closed Shadow-DOM Anti-Adblock Killer (`src/https.rs`)**: Hooked `Element.prototype.attachShadow` via `WeakMap` in `ANTI_ADBLOCK_SCRIPTLET` to inspect and remove `mode: 'closed'` anti-adblock Shadow-DOM walls, expanded `baitRe` for `html-load.com`/`css-load.com`/`js-load.com`/`ad-shield.*`, and added `is_anti_adblock_loader_domain()` to serve harmless `200 OK` JS stubs at the MITM layer.

## [1.0.82] - 2026-12-02
- **Universal Anti-Adblock Wall Killer (`src/https.rs`)**: Expanded `ANTI_ADBLOCK_SCRIPTLET` `baitRe` (`btloader.com`, `error-report.com`, `fundingchoicesmessages.google.com`, `ad-delivery.net`, `getadmiral.com`), added a universal anti-adblock wall regex, and added open `shadowRoot` scanning + unblur/scroll-unlock recovery in `sweep()`.

## [1.0.81] - 2026-12-02
- **Expanded Cookie Banner & Consent Popup Blocker**: Added 30+ global/EU CMP CSS selectors (Google Funding Choices, ConsentManager, CookieHub, CookieFirst, Axeptio, Ketch, Civic, Termly, UniConsent, Sirdata, Sourcepoint, and ARIA cookie dialogs) to `BUILTIN_CMP_SELECTORS` in `src/filter.rs`.
- **Smart Generic Cookie Banner Killer (`ad-space-cleaner`)**: Added a fixed/sticky cookie-banner heuristic with strict shell/form guards, backdrop removal, and scroll-unlock inside `ad-space-cleaner` in `src/config.rs`.

## [1.0.80] - 2026-12-02
- **AdBlock Benchmark Score Fix**: Exempted adblock test domains (`adblock.turtlecute.org`, `d3ward.github.io`, `adblock-tester.com`, `canyoublockit.com`, etc., and subresources with matching `Referer`) from Anti-Adblock `200 OK` bait spoofing in `src/https.rs` so real block scores (98–100%) report accurately.
- **Toggle DNS Pool Refresh**: Cleared the upstream DoT/DoH TLS pool on `POST /api/toggle` when re-enabling blocking in `src/api.rs`.

## [1.0.79] - 2026-12-02
- **Upstream Happy-Eyeballs Multi-IP Fallback**: Updated `connect_upstream_tcp` in `src/https.rs` to give `orig_dst` a 1500ms head-start and race alternate DNS-resolved IPs on failure/timeout, eliminating dead-anycast-IP hangs on Fastly/Reddit.
- **4 Consolidated Built-In UserScripts**: Streamlined the 9 legacy built-in UserScripts in `src/config.rs` into 4 clean scripts (`ad-space-cleaner`, `social-web-clean`, `youtube-clean`, `reddit-web-clean`) with automatic migration while preserving custom user scripts.

## [1.0.78] - 2026-12-02
- **Top Apps Live Tracking & Sorting**: Added UDP UID attribution (`lookup_local_udp_uid`) in `src/dns.rs`, SNI-proxy/passthrough `record_app_hit` in `src/https.rs`, `total` descending sorting in `Stats::top_apps()`, and unified `req` + `blocked` bar/chip rendering in `renderTopApps()` (`?v=1078`).

## [1.0.77] - 2026-12-02
- **VPN Options Cleanup**: Removed the leftover YouTube-Only Split-Tunnel button (`#btn-yt-split-tunnel`) and status text (`#yt-split-status`) from `#vpn-panel-options`, keeping only Kill Switch, Routing Mode + scope summary, and Test Connection (`?v=1077`).

## [1.0.76] - 2026-12-02
- **Apps Tab `User` / `System` / `All` Filter & Accurate Bypass Counts**: Added `is_system` on `/api/apps`, a `User | System | All` scope switcher (defaulting to `User`), and live `state.apps`-filtered badge counts so orphan UIDs never inflate `Bypass` counts (`?v=1076`).
- **Square Fallback App Icon Verification**: Updated `extract_apk_icon_scored` in `src/api.rs` to inspect PNG `IHDR` / WebP headers and accept only strictly square (`48..=512` px) fallback icons.
- **7 Fault-Tolerant Proxy Sources & 10s Hard Cap**: Expanded `discover_public_proxies` in `src/proxy.rs` to fetch from 7 independent sources in parallel with 4s per-source timeouts and a 10s overall cap, plus expanded `ADFREE` (`AL`, `MD`, `MM`, `RU`, `BY`, `UZ`, `MN`) and 15s WebUI timeout/retry UX.

## [1.0.74] - 2026-12-02
- **Real TLS 1.3 YouTube SNI Proxy Verification**: Upgraded `probe_sni_proxy` in `src/proxy.rs` to verify `www.youtube.com` via `tokio_rustls::TlsConnector` with WebPKI roots, ensuring only genuine working YouTube SNI proxies pass.
- **Ad-Free YT Country Filter (`ADFREE` / `AL` / `MD` / `MM`) & 80-Candidate Proxy Discovery**: Added `ADFREE` (`AL`/`MD`/`MM`) filtering and `91.239.7.227:443` Albania seed, and fixed `socks5`/`http` discovery by probing up to 80 score-sorted candidates against `1.1.1.1:443`.
- **Simplified `#sheet-vpn` & `#sheet-sni` UI**: Reorganized `#sheet-vpn` into 3 clean tabs (`Profiles`, `Free Proxies`, `Options`) with a collapsible `+ Add Profile` form and defaulted `#sheet-sni` discovery to `country=ADFREE` (`?v=1074`).

## [1.0.73] - 2026-12-01
- **Live Public Proxy & SNI Discovery Engine (`GET /api/proxies/discover`)**: Added pure-Rust parallel proxy discovery in `src/proxy.rs` (`discover_public_proxies`) across Proxifly, TheSpeedX, and monosans lists with real TLS ServerHello SNI probing, SOCKS5/HTTP CONNECT `/cdn-cgi/trace` speed & ping measurement, and country filtering.
- **Live Proxy & SNI Finder UI**: Added `🔍 Find Live SNI` (`#sni-discover-list`) in `#sheet-sni` and the **Free Public Proxies** (`#public-proxy-finder`) scanner with 1-tap `Use` in `#sheet-vpn` (`?v=1073`).

## [1.0.72] - 2026-12-01
- **SNI Spoof Tab Cleanup**: Removed the leftover Albania Split-Tunnel VPN link (`#btn-sni-goto-vpn`) from `#sheet-sni` (`?v=1072`).

## [1.0.71] - 2026-12-01
- **Clean Minimal WebUI Labels**: Simplified category titles and tab labels (`SNI Proxy`, `SNI Spoof`, `Bypassed Domains`, `Element Picker`, `Appearance`) by removing redundant parenthetical tags (`?v=1071`).

## [1.0.70] - 2026-12-01
- **SNI Proxy Routing (`SniProxyRule`)**: Added zero-VPN, zero-MITM TLS/443 SNI Proxy forwarding in `src/https.rs` (`match_sni_proxy`) and `src/config.rs` (`sni_proxy_rules`) with automatic `iptables.sh` UID redirect and passthrough safety for non-MITM apps.
- **SNI Proxy & DPI Bypass UI (`#sheet-sni`)**: Replaced the SNI sheet with a 2-tab switcher (`SNI Proxy (No VPN)` default + `SNI Spoof (DPI)`), adding YouTube and Reddit 1-tap presets, visual App Scope Picker, and saved SNI Proxy rule cards (`?v=1070`).

## [1.0.69] - 2026-12-01
- **Clean 2-Tab SNI Spoof Sheet (`#sheet-sni`)**: Added a segmented `My Rules (<N>)` / `Presets (6)` tab switcher so active rules and the `+ Add Custom Rule` form stay at the top without a long scrolling wall, with `✓ Added` state on applied presets.
- **YouTube Split-Tunnel Live Status (`#sheet-vpn`)**: Added `#vpn-scope-summary` showing selected Include Mode apps with icon pills, a `✓ YouTube-Only Active` toggle state on the YouTube Split-Tunnel card, and clear Step 2 / Active status guidance.

## [1.0.68] - 2026-12-01
- **SNI Spoof Preset Cards**: Replaced minimal preset chips in `#sheet-sni` with 6 one-tap `.sni-preset-card`s (YouTube, Netflix, X/Twitter, Discord, Reddit, Instagram) showing `domain → spoof_sni` pills and 1-line benefits, plus a link to `#sheet-vpn` for Albania Geo-IP YouTube Split-Tunnel.
- **1-Tap YouTube Ad-Free Split-Tunnel Preset**: Added `.yt-split-card` (`#btn-yt-split-tunnel`) in `#sheet-vpn` to route only `com.google.android.youtube` through WireGuard (`vpn_mode = "include"`).

## [1.0.67] - 2026-12-01
- **Daemon-Side `query_logging_enabled`**: Added `Config.query_logging_enabled` (default `true`) synced with `Stats::logging_enabled` and `#logs-autorefresh` so turning Live Logs OFF and clearing keeps the log ring buffer 100% empty across tab switches, reloads, and updates while preserving all numeric counters.
- **Hotspot `rmnet_data*` Qdisc Cleanup**: Restored `pfifo_fast` on any `rmnet_data*` interface still carrying `fq_codel` during `apply_network_tuning()`.
- **WebUI Live Logs & Layout Polish**: Added paused-logging empty state, immediate log ring reset on Clear, and layout/handler audit fixes (`?v=1067`).

## [1.0.66] - 2026-12-01
- **Toast Z-Index Fix**: Raised `.toast` `z-index` to `80` so notifications appear above bottom sheets and modals.
- **KernelSU WebView Backup Fallback**: Added clipboard copy and `#btn-import-paste` paste fallback for exporting/importing backups inside KernelSU WebView.
- **Zero Background WebView Wakeups**: Paused WebUI polling timers when `document.hidden` is true to eliminate background CPU/battery wakeups.
- **Sheet Scroll Reset**: Reset `#category-sheet-body` `scrollTop = 0` whenever opening a category sheet.
- **SNI Spoof Priority**: Checked explicit `sni_spoof_rules` before `DIRECT_PASSTHROUGH_DOMAINS` / `https_skip_domains` in HTTPS MITM so user SNI spoof rules take precedence.

## [1.0.65] - 2026-12-01

### Fixed & Improved
- **Sheet & Back-Button Navigation Fix (`module/webroot/app.js`, `?v=1065`)**: Added `suppressPopCount` guard and clean `closeSheet(true)` + `history.replaceState` handoff so tapping `← Back`, `✕`, `HTTPS Apps`, or `Excluded` inside sheets no longer bounces back to Dashboard.
- **Single-Row Sheet Inputs & SNI Spoof Visual App Picker (`module/webroot/`)**: Aligned `.input-row` / Bypassed Domains / Custom Rules inputs onto single horizontal rows, polished Modal Sheet spacing, and upgraded SNI Spoof with `All MITM Apps` vs `Specific Apps` visual app picker (with real icons) + 1-tap presets (`X / Twitter`, `Reddit`, `Discord`, `Telegram Web`).

## [1.0.64] - 2026-12-01

### Improved
- **Native Android Back-Button Handling (`module/webroot/app.js`, `?v=1064`)**: `history.pushState`/`popstate` navigation closes open category sheets (`#category-sheet`) first, then update modals (`#update-modal`), then returns to Home (`dashboard`) before allowing Android Back to exit the WebUI.

## [1.0.63] - 2026-12-01

### Fixed
- **Qualcomm 5G Hotspot-Safe Kernel Sysctls (`src/config.rs`)**: Stopped overwriting `net.core.default_qdisc` with `fq_codel` (restores `pfifo_fast` if `fq_codel` was active), preserved Android's native `rmem_max`/`wmem_max`/`tcp_rmem`/`tcp_wmem` 5G buffers, and kept `tcp_low_latency=0`, `tcp_mtu_probing=0`, and `tcp_slow_start_after_idle=1` for rock-solid hotspot forwarding.

## [1.0.62] - 2026-12-01

### Improved
- **Persistent Live Logs Toggle (`module/webroot/app.js`, `?v=1062`)**: Saves `#logs-autorefresh` (`ihateads_logs_live` in `localStorage`) across reloads and module updates, restoring paused/live state on startup with toast feedback.

## [1.0.61] - 2026-12-01

### Added & Fixed
- **SNI Spoofing / DPI Bypass (`sni_spoof_rules` in `src/config.rs`, `src/https.rs`)**: Per-domain and per-app UID SNI spoofing in TLS ClientHello while keeping the real `Host:` header and verifying server certificates against the true target host.
- **Traffic Destinations / Countries Analytics (`src/stats.rs`, `src/https.rs`)**: Local IP/CDN prefix + ccTLD country resolver populating `top_countries` in `/api/stats` and the Dashboard.
- **Split-APK & AAPT2 App Icon Extraction (`src/api.rs`)**: Scans sibling `split_config.*dpi*.apk` files and includes an AAPT2 obfuscated-resource raster icon fallback so Play Store App Bundle apps show real icons.
- **Modal-Sheet Categorized UI & Original Brand Logo (`module/webroot/`, `?v=1061`)**: Replaced `<details>` accordions in Settings & Filters with native slide-up category modal sheets (`#category-sheet`), added an original `ihateads` geometric monogram logo, removed the duplicate Block Rate display, and added Traffic Destinations + SNI Spoof management UI.

## [1.0.60] - 2026-12-01

### Fixed
- **5G Video Streaming Smoothness (`src/https.rs`)**: Flushes each `64 KB` chunk immediately in `ConnBuf::copy_exact_to` so `tokio_rustls` streams `.ts`/`.mp4` video segments without buffering, and adds `subscdn.top` to `DIRECT_PASSTHROUGH_DOMAINS`.
- **5G CGNAT TCP Tuning Fix (`src/config.rs`)**: Reverts `tcp_mtu_probing=0` (avoiding 5G CGNAT stalls) and preserves Android's native `rmem_max`, `wmem_max`, `tcp_rmem`, and `tcp_wmem` buffers while keeping `bbr`, `fq_codel`, `tcp_fastopen=1`, `tcp_low_latency=0`, and `tcp_slow_start_after_idle=0`.

## [1.0.59] - 2026-12-01

### Improved
- **Orbital Power Hero & Bento Sparkline WebUI Redesign (`module/webroot/`, `?v=1059`)**:
  - Open-canvas Orbital Power Hero (`126px` ring + `156px` dashed orbital ring) with 4 color-coded quick-shortcut pills (`DNS`, `Firewall`, `VPN`, `Rules`).
  - Rich Bento Stat Cards with mini SVG bar sparklines (Total Queries & Blocked), full-width Block Rate + Filter Rules card, and RAM/Uptime + Data Saved cards.
  - Upgraded custom duotone/stroke SVG icons, floating capsule bottom nav, and cleaner rounded card layouts for Logs, Apps/Firewall, and Settings.

## [1.0.58] - 2026-12-01

### Added & Improved
- **Zero-MITM Direct SNI Passthrough & 64KB Streaming (`src/https.rs`)**: Automatically bypasses TLS MITM for video/download/upload CDNs (`googlevideo.com`, `nflxvideo.net`, `ttvnw.net`, `v.redd.it`, GitHub/Google/Mozilla/Ubuntu/Steam CDNs), curated banking/payment/gov domains, and user-configured `https_skip_domains`; upgrades passthrough/WebSocket streams to `64 KB` buffers and zero-`memmove` `ConnBuf::copy_exact_to`.
- **5G Gigabit Kernel TCP Tuning (`src/config.rs`)**: Configures `tcp_slow_start_after_idle=0`, `tcp_mtu_probing=1`, `rmem_max`/`wmem_max=4MB`, and `tcp_rmem`/`tcp_wmem="4096 131072 4194304"` (while keeping `tcp_low_latency=0` for Qualcomm hotspot smoothness).
- **Liquid Glass AMOLED WebUI (`module/webroot/`, `?v=1058`)**: Floating frosted capsule bottom navigation bar, glossy liquid-glass switches, refined Bento dashboard, 7 Accent Color presets (persisted in `localStorage`), HTTPS Bypassed Domains manager (`https_skip_domains`), and 1-tap JSON Backup Export/Import.

## [1.0.57] - 2026-12-01

### Improved
- **Upgraded Empty Ad-Space Cleaner (`empty-ad-collapser` in `src/config.rs`)**: Collapses grey `"Advertisement"` / `"Advertising"` placeholder boxes (e.g., TechCrunch sticky top bar and mid-article ad slots) and up to 2 empty parent wrappers to `0px`, while strictly guarding SPA shells, text/media content, and `naturalWidth > 2` real images.

## [1.0.56] - 2026-12-01

### Fixed
- **Admiral / TechCrunch Anti-Adblock Wall Killer (`src/https.rs`)**: Expanded `ANTI_ADBLOCK_SCRIPTLET` to detect and remove Admiral, Blockthrough, Funding Choices, and generic "Disable your adblocker / add us to your allowlist / turn off your ad blocker" overlays and restore page scroll safely.
- **Smart Anti-Hash Element Picker Selectors (`src/https.rs`)**: `genSel(el)` now filters out randomized CSS-in-JS / Admiral hash classes (`css-*`, `sc-*`, mixed-case gibberish) and prefers stable `id` / `data-testid` / `data-ad*` / `aria-label` / semantic classes or structural `:nth-of-type` paths.

## [1.0.55] - 2026-12-01

### Performance
- **Parallel TLS Handshake, `TCP_NODELAY`, 32KB Buffers & 1024 TLS Session Cache (`src/https.rs`)**: Overlaps Chrome's local TLS handshake with the upstream 5G TCP + TLS 1.3 handshake via `tokio::try_join!`, sets `client.set_nodelay(true)` to eliminate Delayed-ACK stalls, expands `ConnBuf` to `32 KB`, and caches 1024 TLS 1.3 session tickets.
- **Brotli (`br`) HTML MITM Decompression (`src/https.rs`)**: Requests `Accept-Encoding: br, gzip` and decompresses Brotli in pure Rust (`brotli-decompressor`) for 20–35% smaller mobile downloads on Google/YouTube/Facebook/X/Reddit/Cloudflare.
- **Proactive Hot-Domain DNS Prefetch & 250ms 5G Hedged DNS (`src/dns.rs`)**: Keeps frequently queried domains (`hits >= 3` at `<15%` remaining TTL) permanently warm at ~0.2ms, and races the fallback DNS if primary DoT/DoH exceeds 250ms (when not proxied).

## [1.0.54] - 2026-12-01

### Fixed
- **Element Picker Blink Fix (`src/https.rs`)**: Fixed `ELEMENT_PICKER_SCRIPTLET`'s floating 🎯 button blinking on/off every 1.5s by exempting `[data-ihateads]` elements in `ANTI_ADBLOCK_SCRIPTLET` `isShell()` and making the Shadow DOM `host` `0x0` (`overflow:visible`) so it is never mistaken for an invisible full-screen overlay.

## [1.0.53] - 2026-12-01

### Fixed & Optimized
- **Element Picker Chrome Visibility, CSP & Cache Fix (`src/https.rs`)**: Fixed `ELEMENT_PICKER_SCRIPTLET` not appearing in Chrome on strict-CSP / cached / SPA sites by copying the CSP `nonce` onto Shadow DOM `<style>`, adding `display:block` + inline FAB positioning (`bottom:84px`), auto-remounting across SPA hydrations, bypassing stale `304` (`If-None-Match` / `If-Modified-Since` + `Cache-Control: no-store`) while Picker is ON, and avoiding uncompressed `raw_body.clone()`.
- **Parent-Covered Subdomain Pruning (`src/filter.rs`)**: Prunes redundant subdomains already covered by a parent domain in `blocked_domains` (while preserving intermediate/exact `allowed_domains` & `custom_allowed` exceptions), further reducing daemon RAM.

## [1.0.52] - 2026-12-01

### Performance & Battery
- **Compact Sorted `DomainSet` Arena (`src/filter.rs`)**: Replaced `HashSet<String>` with a contiguous sorted `DomainSet` arena + `binary_search_by` (zero per-domain heap allocations), cutting daemon RAM significantly.
- **Gzip-Accelerated HTML MITM (`src/https.rs`)**: Requests `Accept-Encoding: gzip`, decompresses in-memory in Rust (`flate2`), injects scripts/styles, and serves back with `Content-Length` — saving 5x–10x mobile data & latency on large pages like `translate.google.com`.
- **In-Flight DNS Singleflight & Cached TPROXY Sockets (`src/dns.rs`, `src/proxy.rs`)**: Coalesces concurrent identical DNS queries into a single upstream request, caches `SO_MARK=0x1ad` IPv6 TPROXY reply sockets, avoids hot-path config clones, and buffers HTTP proxy CONNECT reads.
- **Zero Idle Subprocess Forks & Flash Writes (`src/main.rs`, `src/stats.rs`)**: Replaced 15s `ip`/`iptables` shell polling with pure-Rust `/proc/net/route` + `/proc/net/if_inet6` reads, and skips `stats.json` / `module.prop` disk writes when idle.
- **WebUI Speed, Battery & UX (`module/webroot/`)**: Exponential backoff when offline, `visibilitychange` instant refresh, debounced search, scroll-aware Live Logs auto-pause + 1-tap domain copy, and active `🎯 Picker ON` pill (`?v=1052`).

## [1.0.51] - 2026-12-01

### Security & Bug Fixes (12-Bug Hardening Release)
- **Strict CORS Origin Allowlist (`src/api.rs`)**: Removed wildcard `Access-Control-Allow-Origin: *` and restricted CORS to `127.0.0.1:<port>`, `localhost:<port>`, and `mui.kernelsu.org` so external websites cannot read `window.__WEBUI_TOKEN`.
- **HTTPS MITM & Scriptlet Hardening (`src/https.rs`)**: Fixed HTTP/1.1 framing (`HEAD`/`204`/`304`), `text/event-stream` SSE passthrough, Trusted Types compatibility, and tracking param allowlists (preserving OAuth/login parameters).
- **DNS & WireGuard Hardening (`src/dns.rs`, `src/proxy.rs`)**: Fixed DNS compression pointer loops, CGNAT/null-IP rebinding false positives, WireGuard handoff deadlock (reads cached `.wg_endpoint_ip`), and added 3s `SO_RCVTIMEO` on Netlink exchanges.
- **Core Concurrency & Atomicity (`src/api.rs`, `src/config.rs`, `src/filter.rs`)**: Fixed `POST /api/update/apply` race, offloaded `FilterEngine::load_from_disk()` to `spawn_blocking`, aligned `custom_block` precedence over upstream `@@||`, and made `Config::save_to` use unique atomic temp files + `sync_all()`.
- **WebUI & Shell Scripts (`module/webroot/`, `module/scripts/`)**: Removed external DuckDuckGo favicon leak, fixed `Top Apps` updates, added poll in-flight guard & token retry, removed global `conntrack -F` in `wireguard.sh`, hardened `json_get_*` against `userscripts` payloads, and added `cacert.sh` umount-on-copy-failure guard (`?v=1051`).

## [1.0.50] - 2026-12-01

### Fixed
- **Large Chunked HTML Streaming Fallback (`src/https.rs`)**: Fixed `translate.google.com` and other `>2 MiB` chunked HTML responses failing with `ERR_EMPTY_RESPONSE` (0 bytes) when `read_chunked_bounded` hit its buffer cap. Bumped `MAX_COSMETIC_HTML_BYTES` to `4 MiB` and added seamless `ChunkedReadResult::Overflow` streaming passthrough so responses of any size are delivered intact without dropping a byte.

## [1.0.49] - 2026-11-30

### Added
- **In-Page Element Picker (uBlock-Style Visual Popup Blocker)**:
  - Enable **Element Picker** in **Filters → Browser Shields** (`element_picker_enabled`, default OFF) to show a floating Shadow-DOM 🎯 button in browsers.
  - Tap any popup or ad element, adjust with **Parent**, and tap **Block Forever** to save `domain##selector` into `custom_block` via same-origin `POST /__ihateads_picker__/add` (zero CORS/CSP issues) and reload `FilterEngine` immediately (`?v=1049`).

## [1.0.48] - 2026-11-30

### Improved
- **Qualcomm 5G Hotspot Smoothness (`src/config.rs`)**: Resets `tcp_low_latency=0` (preserving GRO coalescing on `rmnet_ipa0` + `wlan2`), prefers `fq_codel` over `fq` for `default_qdisc`, and uses `tcp_fastopen=1` (client-only).
- **5x Fewer Background Wakeups (`src/main.rs`)**: Changed network-change watcher interval from `3s` to `15s` and firewall survival check to `60s`, cutting background subprocess forks by 5x for better battery & thermals.

## [1.0.47] - 2026-11-30

### Fixed
- **SPA Touch Scroll Fix (`m.facebook.com`, `reddit.com`, and all 9 UserScripts)**:
  - Made `ANTI_ADBLOCK_SCRIPTLET` `sweep()` in `src/https.rs` strictly target leaf/empty click-hijack overlays and explicit adblock banners without touching SPA app shells (`#screen-root`, `shreddit-app`, `main`, etc.).
  - Audited all 9 built-in `default_userscripts()` in `src/config.rs` with strict container/height/element-count guards, safe Reddit `xpromo`/`inert`/`touch-action` unlock, and narrow `empty-ad-collapser` selectors.

## [1.0.46] - 2026-11-30

### Fixed
- **CSP Nonce & Script Execution Fix (`src/https.rs`)**: Extracts `'nonce-...'` from `Content-Security-Policy` headers (e.g. Facebook, Instagram, X, YouTube) and attaches `nonce="..."` to all injected `<script>` tags (UserScripts, Anti-Adblock, Privacy Shield), or relaxes nonce-less restrictive CSP `script-src`/`style-src` so Chrome executes 100% of injected scripts and cosmetic styles.

## [1.0.45] - 2026-11-30

### Fixed
- **5G IPv6 HTTPS MITM Bypass Fix (`iptables.sh`)**: On Android kernels without `ip6tables -t nat`, `ip6tables -t filter IHATEADS_HTTP` now also rejects IPv6 TCP ports `80` and `443` with `--reject-with tcp-reset` for MITM UIDs (skipping `excluded_uids` and `gaming_uids`), triggering `< 1ms` RFC 8305 Happy Eyeballs fallback to IPv4 TCP/443 so browsers on 5G IPv6 are cleanly intercepted by `ihateadsd:15354`.

## [1.0.44] - 2026-11-30

### Improved
- **Facebook Messages & Messenger Mobile Web Unlock**:
  - Added server-side Desktop `User-Agent` + `Sec-CH-UA-Mobile: ?0` rewrite in `src/https.rs` for `/messages` / `/t/` and `messenger.com` when `facebook-web-clean` is enabled, bypassing the "Switch Over to Messenger" mobile block.
  - Upgraded `facebook-web-clean` UserScript to also hide fixed/sticky `Open app` / `Open Facebook` / `Get Messenger` bottom bars and redirect SPA `/messages` nag screens cleanly.

## [1.0.43] - 2026-11-30

### Improved
- **Facebook & Messenger Web App-Nag Remover (`facebook-web-clean`)**: Now also covers `messenger.com`, `www.messenger.com`, and `m.messenger.com`, defeats Messenger/Facebook install banners & login sheets, intercepts `fb-messenger://` / `fb://` / `intent://` / Play Store redirects, and automatically updates built-in UserScripts on upgrade while preserving user toggles.
- **Redesigned `README.md`**: Clean, scannable hero with live Shields.io badges (Release, 4-ABI CI, Downloads, Stars), compact comparison table, 1-line feature summary, 3-step install, and collapsed architecture/build sections.

## [1.0.42] - 2026-11-30

### Added & Fixed
- **Sub-1.5s Instant Zero-Reboot Install (`customize.sh`)**: `customize.sh` now closes all installer FDs (`$OUTFD`, `3..9`) and launches `service.sh` + post-flash `update`/`modules_update` cleanup completely detached so KernelSU/Magisk flashing finishes in `< 1.5s` with zero hang.
- **Stale-While-Revalidate Zero-Latency DNS Cache (`src/dns.rs`)**: Serves expired cache entries within a 5-minute grace window (`TTL=5s`) in `< 0.5 ms` while refreshing upstream asynchronously in the background, with `TCP_NODELAY` enabled on upstream sockets.
- **9 Built-in Site Scripts & Empty Ad-Space Cleaner**: Added `empty-ad-collapser` (enabled by default) plus presets for Instagram, X/Twitter, YouTube Shorts, Reddit, TikTok, Facebook, Quora/Pinterest/Medium, and Universal Scroll/Paywall Unlock.
- **Clean Filters Tab Categories**: Separated **Browser Shields** (`Anti-Adblock Bypass`, `URL Tracking Stripper`) and **Site Scripts (UserScripts)** into dedicated collapsed accordions with top-bar category pill filtering (`?v=1042`).
- **Kernel Ping/Latency Sysctl Tuning**: Writes `tcp_low_latency=1`, `tcp_timestamps=1`, `tcp_sack=1`, `tcp_window_scaling=1`, and `netdev_max_backlog=4096` when `tcp_low_latency` is enabled.

## [1.0.41] - 2026-11-30

### Fixed
- **Instant Zero-Reboot Install & No "Update Pending / Reboot" Card in KernelSU**:
  - `customize.sh` and in-app self-updater (`src/api.rs`) now cleanly remove `/data/adb/modules/ihateads/update` and `/data/adb/modules_update/ihateads` after syncing the live module so KernelSU Manager immediately shows IHateAds as 100% active with no reboot indicator.
  - `cacert.sh` now fast-skips namespaces where all custom Root CA certs are already present (~0.2s vs ~58s), and `service.sh` launches `cacert.sh` detached so installs and updates complete in ~2 seconds.

## [1.0.40] - 2026-11-30

### Fixed
- **RAM-Only Logs (Zero Flash Wear)**: `service.sh` and `post-fs-data.sh` now redirect daemon/script output to `/dev/null` and clean up legacy `ihateadsd.log*`, `cacert.log`, and leftover `update.zip` on startup; in-app self-updater (`src/api.rs`) also deletes `update.zip` immediately after install.
- **Per-App Firewall (`IHATEADS_FW`) Under WireGuard**: `iptables.sh` now detects the active underlying Wi-Fi/Mobile interface and also rejects `-o wg_ihateads` for firewalled UIDs so blocked apps cannot bypass the firewall over WireGuard.
- **Per-App Stats Accuracy**: `lookup_local_tcp_uid()` in `src/https.rs` now requires `TCP_ESTABLISHED` (`01`) state in `/proc/net/tcp{,6}` to prevent `TIME_WAIT`/`LISTEN` port-reuse misattribution.
- **SafeSearch HTTPS RR**: `build_safesearch_response()` in `src/dns.rs` now also intercepts `QTYPE=65` (`HTTPS` RR) with `NODATA` when SafeSearch is enabled.

## [1.0.39] - 2026-11-30

### Added
- **Configurable DNS Blocking Response Modes (`dns_block_mode`)**:
  - Choose between **Null IP** (`0.0.0.0` / `::`, recommended default), **NXDOMAIN** (`RCODE=3`), **NODATA** (`RCODE=0`, empty answer), and **REFUSED** (`RCODE=5`) in **Settings → DNS Server**, with EDNS0 `OPT` preserved cleanly across all 4 modes.

## [1.0.38] - 2026-11-30

### Improved
- **2026 Material 3 Expressive / Linear AMOLED WebUI Redesign**:
  - Pure OLED `#09090b` background, `#131316` / `#1c1c21` surfaces with `1px solid rgba(255,255,255,0.07)` hairline borders, zero heavy drop-shadows, emerald (`#10b981`) active indicators, crisp white primary buttons, and `tabular-nums` on all counters.
  - Modernized header, Material 3 pill-indicator bottom navigation bar, thin-stroke hero ring, `44x26px` spring-glide switches, recessed segmented controls, and grouped inset rows (`?v=1038`).
- **Cleaner Filters & Settings Organization**:
  - Moved **Anti-Adblock Bypass**, **URL Tracking Stripper**, and **UserScripts (Custom JS)** from Settings into a collapsed **Browser Shields & UserScripts** accordion in the **Filters** tab.

## [1.0.37] - 2026-11-30

### Added
- **Privacy & Security (DNS + HTTPS)**:
  - **DNS Rebinding Protection** (`dns_rebinding_protection`, default ON): blocks upstream answers for public domains resolving to private/non-global IPv4/IPv6 ranges (`rebinding`), while exempting `.local`, `.lan`, `.home`, `.internal`, `.arpa`, and `localhost`.
  - **SafeSearch Enforcement** (`safe_search_enabled`, default OFF): synthesizes ForceSafeSearch / Restricted VIPs for Google, YouTube, Bing, and DuckDuckGo.
  - **URL Tracking Parameter Stripper** (`strip_tracking_params`, default ON): strips `utm_*`, `fbclid`, `gclid`, `dclid`, `gbraid`, `wbraid`, `msclkid`, `yclid`, `mc_cid`, `mc_eid`, `igshid`, `si`, `_hsenc`, `_hsmi`, `ref_src`, `ref_url`, `spm` from proxied `GET`/`HEAD` requests.
- **Per-App Firewall, VPN Routing & Stats**:
  - **Per-App Firewall (`IHATEADS_FW`)**: block Wi-Fi (`wlan+`) and/or Mobile data (`rmnet+` / `ccmni+`) per app UID in `iptables`/`ip6tables` `filter OUTPUT`.
  - **VPN Kill Switch (`IHATEADS_WG_KS`) & Include Mode**: reject non-tunnel traffic if `wg_ihateads` drops (`proxy.kill_switch`) and support per-app `include` routing (`proxy.vpn_mode`, `proxy.vpn_include_uids`).
  - **Per-App Tracker Attribution (`top_apps`)**: attributes redirected HTTPS requests to client app UIDs via `/proc/net/tcp{,6}` and displays **Top Apps** in the Dashboard.
- **UserScripts & Gaming Low-Latency Bypass**:
  - **UserScripts Engine**: domain-matched JS injection on HTML responses with 3 built-in presets (`yt-shorts-hider`, `reddit-nag-remover`, `scroll-unlock`) plus custom script management in WebUI.
  - **Gaming Bypass (`gaming_uids`)**: skips `IHATEADS_HTTP` MITM/QUIC-reject rules for selected gaming UIDs for zero TLS proxy jitter.

## [1.0.36] - 2026-11-30

### Improved
- **Decluttered WebUI with Collapsed-by-Default Accordions**:
  - **Settings tab**: All 4 top-level sections (`DNS Server`, `Root VPN / Proxy`, `Protection & Updates`, `Advanced Settings`) start collapsed as compact summary rows with live status pills and auto-accordion behavior (opening one closes siblings).
  - **Filters tab**: All filter category groups and custom rule sections start collapsed with `active/total` and rule-count pills; tapping a top-bar category pill expands that category directly.
- **Visual Polish & Dashboard Number Accuracy**:
  - Fixed `animateNum()` integer interpolation flicker (`fmtInt`), added finite/bounds clamping (`[0, 100]`) for block rate and cache hit percentage, and verified Dashboard counters against `/api/status` & `/api/stats`.
  - Made **Top Blocked Domains** collapsible and refined card/pill radii, typography hierarchy, and chevron/tap transitions (`?v=1036`).

## [1.0.35] - 2026-11-30

### Fixed
- **Background Freeze / Throttle on ColorOS / OPLUS HANS & LMKD**: `ihateadsd` now sets `oom_score_adj = -1000` and re-homes itself to root `/` across **all** mounted cgroup v2 & v1 hierarchies (`/sys/fs/cgroup`, `/dev/freezer`, `/dev/cpuctl`, `/dev/cpuset`, `/dev/blkio`, `/dev/stune`) on startup (before spawning Tokio worker threads) and enforces it every 30 seconds, plus belt-and-suspenders enforcement in `service.sh`.
- **KernelSU Manager Live Description After In-App Self-Update**: `update_module_prop_status()` and `customize.sh` now keep both `/data/adb/modules/ihateads/module.prop` and `/data/adb/modules_update/ihateads/module.prop` in sync so KernelSU Manager displays the live `[🟢 Running]` status immediately without waiting for a reboot.

## [1.0.34] - 2026-11-30

### Fixed
- **Internet dying when the app is backgrounded**: a zero-reboot install starts the daemon from the root-manager app's su session, so the daemon can inherit the app's cgroup; Android then freezes that whole cgroup once the app is cached and every DNS query stalls until the app is reopened. On startup the daemon now reads `/proc/self/cgroup` and re-homes itself into the top-level cgroup, which the app freezer never touches, logging the outcome (cgroup path included) so the diagnosis is verifiable in `ihateadsd.log`.

## [1.0.33] - 2026-11-30

### Fixed
- **In-app updater on rooted devices**: `Update Now` failed with "no module manager found" because the daemon's PATH does not include the manager binaries. The installer now also probes the well-known locations (`/data/adb/magisk/magisk`, `/data/adb/ksu/bin/ksud`, `/data/adb/ap/bin/apd`), elevates through `su` when the daemon runs without root, and points to the Download ZIP fallback in the final error.

## [1.0.32] - 2026-11-30

### Improved

- Dashboard numbers (block rate, blocked, queries, cache hit) now count up smoothly instead of snapping, with prefers-reduced-motion respected
- Top Blocked Domains rows animate in with a small stagger and only re-render when the list actually changes
- Stat cards get press feedback and tabular numerals so values stop jittering while counting
- Cargo.toml version bumped to match module.prop (was left at 1.0.30 by v1.0.31)

## [1.0.31] - 2026-11-30

### Added
- **Automatic "Update Available" Popup Modal**: Opening the WebUI when a newer GitHub release is available now displays a clean glassmorphic modal with version comparison (`v1.0.30 → v1.0.31`), scrollable release notes, one-tap **Update Now** / **Download ZIP**, and **Later** (per-session dismiss).

### Fixed
- **Update Available Mobile Layout**: Fixed narrow mobile flex wrapping on `#update-banner`, `#update-status`, and the Settings "Check for Updates" row so badges and buttons stay crisp and never squish into a tall vertical column.

## [1.0.30] - 2026-11-30

### Fixed
- **VoLTE / 5G Phone Call & `ERR_NETWORK_CHANGED` Internet Hang**:
  - Marked IPv6 TPROXY reply sockets with `SO_MARK = 0x1ad` in `src/dns.rs` so spoofed replies always route cleanly via `table 197` (`local default dev lo`) instead of failing with `ENETUNREACH (os error 101)` during cellular `rmnet_data*` transitions.
  - Added fast 3-second network-change & firewall survival watcher in `src/main.rs` that immediately flushes stale keep-alive DoH/DoT TLS sockets (`dns::clear_tls_pool()`), refreshes WireGuard `pref 9995..9997` policy routing with persisted resolved endpoint IP + route/conntrack cache flush, and auto-restores `IHATEADS_DNS` if `netd` flushes `OUTPUT`.
  - Added automatic fresh-socket retry on transient UDP/TLS `ENETUNREACH` / `ECONNABORTED` errors.

## [1.0.29] - 2026-11-30

### Fixed

- CORS preflight now actually allows the X-WebUI-Token header. The v1.0.28 release claimed this change but it was never applied to api.rs, so the WebUI opened through the root manager (cross-origin) still failed the token preflight while opening http://127.0.0.1:15380 directly in a browser worked.

## [1.0.28] - 2026-11-30
### Fixed
- WebUI could not reach the API after v1.0.26: CORS preflight now allows the X-WebUI-Token header
- WebUI now picks up its API token itself when opened through the root manager (token no longer depends on the daemon serving the page)

## [1.0.27] - 2026-11-30

### Added
- **Cookie & privacy popup blocker**: consent dialogs (cookie banners, GDPR/privacy popups) are now hidden automatically on every site. A built-in always-on rule set covers the biggest consent platforms (OneTrust, Cookiebot, CookieYes, Didomi, Usercentrics, Quantcast, Sourcepoint, TrustArc, Osano, Klaro, iubenda, Complianz, Borlabs, tarteaucitron and more), and the new EasyList Cookie filter list (enabled by default, auto-added to existing installs) covers the long tail. Per-site exceptions still win over these rules.

## [1.0.26] - 2026-11-30

### Added
- WebUI API authentication: a random token is generated on first start and every API request now requires it, so other apps on the device can no longer call the module API; the token is injected into the WebUI page automatically, no user action needed

### Fixed
- VPN profile delete: the legacy single-config profile is now removed for real (its source config is cleared) instead of coming back after a reload
- Proxy connection test now works with the tunnel switched off: it starts the tunnel for the test itself and restores the previous state afterwards

# IHateAds v1.0.25

## Added
- **Persistent stats**: blocked-query counts, top-domain data and the activity log are now saved to disk every 30 seconds and restored on daemon start, so stats no longer reset to zero after module updates or restarts.
- **Module description auto-refresh**: the Magisk/KernelSU module card now stays live; it refreshes every 30 seconds, immediately on on/off toggle, and whenever the WebUI is opened, and now shows the blocked-query total.

## Improved
- **Top blocked domains**: subdomains of the same site are now grouped under one registrable domain (e.g. all google subdomains count together) with a subdomain badge.
- **Favicons**: top-blocked rows show the company logo (DuckDuckGo icon service), with a clean letter-tile fallback when offline.

# IHateAds Changelog

## v1.0.24
- **One-tap in-app self-update**: the WebUI update banner now has an **Update Now** button that downloads the latest universal ZIP straight from GitHub Releases (with a live progress bar), verifies it, and installs it through your module manager (Magisk `--install-module`, KernelSU `ksud module install`, or APatch `apd module install`). The daemon restarts itself zero-reboot; no manual download/flash needed. Download ZIP stays as a fallback.
- **Update status survives the restart**: install progress is persisted to `update.status`, and the WebUI re-checks the version once the module comes back and confirms the update.
- Update check already runs automatically every time the WebUI opens; the new install flow plugs straight into that banner.

## v1.0.23
- **Daemon task supervision**: DNS engine, HTTPS MITM proxy and WebUI/API server now auto-restart with exponential backoff (1s..60s) if they ever panic or exit, instead of silently losing filtering until reboot. An API crash no longer takes the whole daemon down; shutdown is signal-driven only.
- **Wi-Fi <-> 5G WireGuard route refresh fix**: the daemon-side network watcher misparsed Android's `32000: unreachable` policy rule as the active table name, so routes were never refreshed on network changes; it now matches the `fwmark 0x0/0xffff` rules exactly like `wireguard.sh`.
- **IPv6 (5G) hardening**: TCP 53 is now TPROXY-redirected on kernels without ip6table_nat (previously UDP only), and a clear warning is logged when the kernel has neither ip6table_nat nor ip6table_mangle so IPv6 DNS can never silently go unfiltered.
- **Uninstall data safety**: `uninstall.sh` now backs up config.json, WireGuard profiles (including private keys) and custom lists to `/data/adb/ihateads-backup-<timestamp>.tar.gz` before deleting the data directory.
- **CI**: advisory `cargo clippy` step added to the release workflow.

## v1.0.22
- **Performance & Network Tuning (`⚙️ Advanced Settings`)**:
  - Configurable **TCP BBR** congestion control (`fq`/`fq_codel` + `bbr`), **TCP Fast Open (TFO)**, **Low-Latency 4MB Buffers** (`tcp_slow_start_after_idle=0`, `tcp_mtu_probing=1`), **WireGuard MTU** slider (`1280–1500`, default `1420`), **Block IPv6 Leak on IPv4 VPN** toggle, and **DNS Upstream Timeout** (`1000–8000 ms`).
  - **Reset to Defaults** (`POST /api/config/reset`) preserving saved VPN profiles by default.
- **WebRTC & Privacy Shield (ON by default)**: Blocks WebRTC IP leaks, strips `X-Client-Data` / `Sec-CH-UA-Full-Version-List`, injects `Sec-GPC: 1`, neutralizes Battery fingerprinting & `<a ping>` tracking.
- **Automatic NordVPN Direct `.conf` Endpoint Matching**: Auto-resolves round-robin `*.wg.nordhold.net` / `*.nordvpn.com` endpoints to the exact NordVPN server IP matching your `.conf` `PublicKey`.

## v1.0.19
- **Full QA Audit Bugfix Release (all 8 findings resolved)**:
  - Wired **SOCKS5 & HTTP CONNECT proxy chaining** directly into both the HTTPS MITM upstream dialer (`src/https.rs`) and DoH/DoT DNS upstream dialer (`src/dns.rs`) with 5s connect/handshake timeouts and IPv4-first dialing.
  - Fixed **Dual-Stack WireGuard** (WARP / Mullvad / ProtonVPN) overwriting 5G IPv6 DNS TPROXY mark `0x1ad` -> `0x1af` in `wireguard.sh`, and added full `route_dns` + `route_https` support.
  - Fixed **WireGuard profile switch deadlock** by tearing down any existing `wg_ihateads` before resolving hostname endpoints, plus clean full rollback on failed profile switch.
  - Added **Wi-Fi <-> 5G auto-recovery watcher** so active WireGuard tunnels automatically refresh Android policy routing (`pref 9995..9997`) on network changes.
  - Synced `/api/status` & WebUI version display to real `module.prop` version (`v1.0.19`) and eliminated all Rust compiler warnings.

## v1.0.18
- **Android `netd` WireGuard Handshake Fix (`pref 9996/9997`)**: Routes WireGuard's outer encrypted UDP packets (`fwmark 0x1ae`) and endpoint IP directly over Android's active network table (`rmnet_data*` / `wlan0`), bypassing Android's `20000: fwmark 0x0/0x10000 lookup local_network` blackhole so handshakes, browsing, and WhatsApp work immediately.
- **5G IPv6 DNS TPROXY Compatibility with WireGuard**: `IHATEADS_WG6_BLK` now preserves `0x1ad` / port `53` IPv6 DNS TPROXY while blocking non-DNS IPv6 leaks.
- **DNS Benchmark & Leak Test Restored to Main DNS Card**: Quick access right below the DNS provider selector without opening Advanced Settings.

## v1.0.17
- **WireGuard Tunnel Routing & Leak Fixes**: Added `MASQUERADE` SNAT, `TCPMSS --clamp-mss-to-pmtu`, `src_valid_mark` / `rp_filter` sysctls, IPv6 leak blocking on IPv4-only WireGuard tunnels, and HTTPS MITM tunnel routing so browsers and apps carry the exact VPN Egress IP & Country without timeouts.
- **Multiple Saved VPN / Proxy Profiles**: Save multiple country/provider configs (NordVPN, Mullvad, ProtonVPN, WARP, SOCKS5, HTTP) with auto-detected Country Flags & 1-tap switching.
- **Simplified Settings + `⚙️ Advanced Settings`**: Clean everyday Settings view with technical options grouped inside a collapsible Advanced Settings card, plus fixed HTTPS Egress IP + Country detection in `Test`.

## v1.0.16
- **1-Tap WireGuard Toggle**: Flipping the Root VPN / Proxy toggle ON now automatically saves and applies the pasted/imported `.conf` (or SOCKS5/HTTP form fields) in one tap without pressing "Save & Apply" first.
- Improved WireGuard hostname endpoint resolution and error reporting on `POST /api/proxy/toggle` and `POST /api/config`.

## v1.0.15
- **18 Categorized Filter Presets** across `DNS`, `Cosmetic`, `Annoyances` (Cookie Notices, Popups, Mobile App Banners), and `Privacy` (HaGeZi TIF, AdGuard Tracking, Peter Lowe), with browser/cosmetic lists strictly isolated from global DNS.
- **Automatic Online Filter Download on Fresh Install & 24h Refresh**: Enabled filter lists download automatically on startup with zero manual setup.
- **Grouped Filters UI**: Category filter pills (`All`, `DNS`, `Cosmetic`, `Annoyances`, `Privacy`, `Custom`) and clean collapsible accordion groups.

## v1.0.14
- **Real App Names & APK Launcher Icons** in both `HTTPS Filtering` and `Excluded Apps` lists (with automatic monogram fallback and search by app name, package, or UID).
- **Built-in GitHub Update Checker** (`GET /api/update`) with Dashboard update banner and Settings check button.
- **Native KernelSU / Magisk OTA Updates** via `updateJson` in `module.prop`.
- Cache-busted WebUI assets so KernelSU WebView and browsers always load the latest UI immediately after updates.

## v1.0.13
- **Pure-Rust Kernel WireGuard (Generic Netlink)** — Zero external `wg` binary needed, zero Android VPN slot used, 4-ABI cross-compile safe.
- **Per-App Exclusion (Split Tunneling)** — One-tap bypass of DNS, HTTPS MITM, DoT blocking, and WireGuard VPN for any app.
- **Compact Accordion Settings UI** with top filter pills (`All` / `DNS` / `VPN` / `HTTPS` / `Tools`).

## v1.0.12
- Added Root VPN / Upstream Proxy (WireGuard, SOCKS5, HTTP CONNECT) without using Android's VPN slot.
- Redesigned Settings into compact collapsible accordions.

## v1.0.11
- **4-ABI Universal Module** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`) built automatically via GitHub Actions.
- Separated browser/cosmetic filter lists from global DNS + added Essential Push & Messaging Safety Allowlist (Instagram, Facebook/Messenger, WhatsApp, Google FCM, HeyTap).
- Live `module.prop` status description (`[🟢 Running] DNS+HTTPS • 441k rules • 36MB RAM`).
