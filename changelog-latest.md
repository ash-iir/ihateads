## [1.0.168]

- **Safer updates**: after an update the previous version is kept until the new one passes its first health check, and the module returns to it if the new version fails later; a rollback that stops half-way is undone instead of leaving a mixed module.
- **Proxy by host name**: a SOCKS5 or HTTP proxy given by name is resolved without going through the module's own DNS, and the last good address is kept, so DNS no longer stalls when the proxy name cannot be looked up.
- **Firewall and VPN**: stopping protection retries while the system firewall lock is busy and checks that every rule is gone; the WireGuard kill switch stays intact when rules cannot be added; "Block new apps" no longer treats installed apps as new after a partial app list.
- **DNS**: malformed queries are answered at once, other request types are refused, and stray responses are dropped; the Private DNS host name is cached instead of looked up on every sync.
- **Downloads**: filter lists and userscripts are fetched through your chosen DNS server, with a hardened fallback; file names and URLs with unusual characters work.
- **Privacy**: blocked responses no longer carry an identifying header or comment; network recording hides credentials, caps its memory and frees it when stopped.
- **Faster**: blocked script, style, image and frame stubs keep the connection open; the WebUI checks its token only for pages and uses a cached app list; WebUI access changes no longer rebuild every rule; the scam warning check takes no lock once temporary allows have ended.
- **Fixes**: turning a network tuning option off restores the phone's own values; app names in logs follow reinstalled apps; inline userscripts escape HTML comment openers; the WebUI follows a custom API port inside root managers; the supervisor's start-up check can no longer hang.
