## [1.0.187]

- **VPN apps with their own DNS** (#36): with "Filter DNS inside other VPNs" on, a VPN app's own DNS no longer goes through IHateAds, which could cause a DNS query loop. The switch covers the system DNS of apps inside the tunnel. A VPN app with its own DNS resolver can now use `127.0.0.1:15353` as its upstream DNS to get filtered answers (these lookups are logged under the VPN app). A short hint under the switch explains this.
