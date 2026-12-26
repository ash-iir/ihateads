## [1.0.164]

- **Trusted Wi-Fi**: new option to pause protection only on the saved access points of a trusted network, so another network with the same name does not turn it off. Off by default.
- **Security**: the element picker, the 1-click script installer and userscript menu commands act only on a real tap; the userscript path changes on every start; the WebUI blocks injected scripts with a Content-Security-Policy; app icons load with a separate key instead of the access token.
- **Faster WebUI**: the release ships minified scripts, styles and page, about a quarter less to load on first open; Site Scripts re-reads settings only after they change.
- **Faster DNS**: queries read settings from a shared copy rebuilt only after a change, with less copying per query.
- **Less memory**: userscript download responses count toward the page memory limit and keep fewer copies.
- **Fixes**: hourly statistics counters are updated atomically.
