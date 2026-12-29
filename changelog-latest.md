## [1.0.180]

- **WireGuard split routing** (#33): apps that are kept out of the tunnel (No VPN list, or not on the "Only these apps" list) now also get their DNS lookups resolved outside the tunnel, so their IP and DNS exits match. Apps in the tunnel keep resolving through it. HTTPS that IHateAds filters for apps outside the tunnel now goes direct in "Only these apps" mode too.
- **VPN switch** (#33): tapping the WireGuard switch quickly no longer leaves the page stuck on "Starting…". Only the last tap is applied, and the page waits for the tunnel and then shows its real state.
