## [1.0.186]

- **Strict Private DNS inside other VPNs** (#35): with a custom Private DNS hostname, DNS-over-TLS inside another VPN is no longer rejected. A test with a real VPN tunnel showed Android does not reliably fall back to plain DNS there, so apps inside the tunnel would lose DNS. Port-53 DNS inside tunnels is still filtered with "Filter DNS inside other VPNs" on, and QUIC handling is unchanged.
