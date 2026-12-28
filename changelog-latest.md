## [1.0.173]

- **Certificates**: Export user certificate and Export system certificate both save IHateAds's own certificate. The user file is a `.crt` you can install yourself in Android Settings. The system file is the one the module installs into the system trust store. Other certificates are not included.
- **HTTPS filtering**: GCash and its payment services (gcash.com, mynt.xyz, alipay.com, alipayplus.com) are never decrypted, even when HTTPS filtering is on for the app. Ads are still blocked by DNS.
