## [1.0.184]

- **Filtering inside other VPNs** (#35): with "Filter DNS inside other VPNs" on, QUIC traffic of other apps inside another VPN now falls back to TCP (where it can be filtered), and DNS-over-TLS inside another VPN is filtered too when Private DNS is set to a custom hostname (strict mode). The phone's own Private DNS on the normal network is unchanged.
