## [1.0.154]

- **Trusted Wi-Fi on Android 10**: Trusted Wi-Fi now also works on Android 10.
- **More robust at boot**: a clock correction right after boot no longer breaks a rule update that is still running, and no longer stops the background watchdog from restarting the blocker.
- **Fail-open is final**: when the watchdog turns filtering off for a blocker that stopped answering, rule updates that were still running can no longer turn it back on.
- **Userscripts**: at most 6 web requests from userscripts run at once, so they cannot use up the phone's memory.
- Root managers show a short changelog with only the newest version.
