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

