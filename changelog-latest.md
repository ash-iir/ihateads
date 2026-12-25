## [1.0.158]

- **Pages for every app**: in-page filtering now only asks websites for compressions the app itself understands, so a page that is passed on unchanged always opens correctly.
- **DNS watchdog**: the background watchdog now also notices when DNS lookups to the internet get stuck and restarts the blocker, while a real network outage still never turns filtering off.
