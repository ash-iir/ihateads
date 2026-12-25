## [1.0.155]

- **Watchdog from the start**: the background watchdog that keeps the internet working if the blocker stops now starts together with the blocker, not at the end of start-up.
- **Health check**: a stuck HTTPS filter is now noticed and restarted, even when it still accepts connections.
- **Second display**: with Android Auto or another display connected, the app in front is read from the phone's own screen.
