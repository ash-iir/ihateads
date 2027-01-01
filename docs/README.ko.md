<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <b>한국어</b> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: Android용 루트 광고 차단기. 재부팅 없이, VPN 슬롯을 차지하지 않고, 핫스팟에서도 광고를 차단합니다.">
</picture>

<p><b>hosts 파일 그 이상의 Android 광고 차단기.</b><br>
KernelSU, Magisk, APatch용 루트 모듈입니다. DNS 및 페이지 내 HTTPS 필터링, 앱별 방화벽, 핫스팟 연결 기기를 위한 네트워크 수준 차단을 하나의 Rust 데몬으로 제공합니다. VPN 슬롯은 그대로 비워 둡니다.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="최신 IHateAds ZIP 다운로드"></a>

<sub>모든 휴대폰에 ZIP 하나 · Android 10–17+ · 서명 및 검증된 업데이트 · <a href="https://github.com/ash-iir/ihateads/releases">전체 릴리스</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[설치](#install) · [기능](#features) · [비교](#compare) · [FAQ](#faq) · [문제 해결](#troubleshooting) · [제거](#uninstall)

</div>

## <a name="install"></a>설치

**KernelSU**, **APatch** 또는 **Magisk**로 루팅된 **Android 10–17+** 휴대폰이 필요합니다.

1. [Releases](https://github.com/ash-iir/ihateads/releases/latest)에서 `ihateads-…-universal.zip`(arm64-v8a, armeabi-v7a, x86_64, x86)을 다운로드합니다.
2. 루트 관리자 앱에서 **Modules → Install from storage**를 열고 ZIP 파일을 선택합니다.
3. 끝입니다. **재부팅 없이** 약 2초 만에 보호가 시작됩니다.

**WebUI 열기:** KernelSU 또는 APatch에서 IHateAds 옆의 **WebUI**를 탭합니다. Magisk에서는 KsuWebUI 또는 MMRL을 사용하세요.

<a name="verify"></a>
<details>
<summary><b>다운로드 검증(선택)</b></summary>

각 릴리스에는 `SHA256SUMS.txt`와 그 Ed25519 서명인 `SHA256SUMS.txt.sig`가 있습니다. 두 파일을 ZIP 옆에 두고 실행하세요:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

`ihateads-v…-universal.zip: OK`와 `Signature Verified Successfully`가 보이면 됩니다(OpenSSL 3.0 이상 필요). 앱 내 업데이터도 업데이트를 설치하기 전에 같은 검사를 합니다.

</details>

## <a name="features"></a>기능

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>휴대폰과 핫스팟에서 광고 제거.</b> 휴대폰의 모든 앱은 물론, 핫스팟을 공유하는 노트북과 TV까지.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>깔끔한 웹과 YouTube.</b> YouTube 광고, 쿠키 배너, 팝업, 광고 차단 방지 장벽을 제거합니다.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>탭 한 번으로 무엇이든 숨기기.</b> 끈질긴 배너를 페이지에서 선택하면 영구히 사라집니다.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>각 앱이 어디에 접속하는지 확인.</b> 탭 한 번으로 허용 또는 차단할 수 있는 실시간 앱별 DNS 로그와 앱별 방화벽을 제공합니다.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>VPN 슬롯 없이 쓰는 WireGuard.</b> 커널 WireGuard, 프록시, Kill Switch를 지원하며, 다른 VPN 앱도 계속 작동합니다.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>장애 시 개방, 인터넷이 끊기는 일 없음.</b> 무언가 멈추면 규칙이 해제되며, 로그는 RAM에만 남습니다.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="휴대폰이 TV, 노트북, 태블릿과 핫스팟을 공유합니다. IHateAds는 각 기기에 아무것도 설치하지 않고도 네트워크 수준에서 광고, 트래커, 팝업 광고와 대부분의 쿠키 배너를 차단합니다.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>전체 기능</b></summary>

**암호화 DNS 엔진 (DoH / DoT / IPv6)**
- DoH 및 DoT 연결 풀링을 갖춘 LRU 캐시로, Wi-Fi / 모바일 / 듀얼 SIM 전환 시 자동으로 비워집니다.
- 4가지 차단 모드: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- DNS 속도 테스트, DNS 유출 테스트(WireGuard가 켜져 있으면 IPv6 트래픽이 터널을 우회할 때도 경고합니다), DNS 리바인딩 보호 기능이 내장되어 있으며, SafeSearch(Google, YouTube, Bing, DuckDuckGo)를 선택적으로 사용할 수 있습니다.
- **Trusted Wi-Fi**: 내 Wi-Fi 네트워크에서는 선택한 보호 기능(DNS 차단, HTTPS 필터링, 방화벽, VPN)을 일시 중지합니다. 네트워크를 벗어나면 자동으로 다시 켜집니다.
- **Settings → Advanced settings**: 차단 기억 시간, 직접 지정하는 차단 주소, 부트스트랩 DNS, Wi-Fi 자체 DNS로 보낼 이름(공유기, 인트라넷), Encrypted Client Hello 숨기기, 새 DNS 서버 저장 전 테스트, 추가 HTTPS 포트, 필터링하지 않을 IP 범위, QUIC 사용을 허용할 앱을 설정합니다. Debug 탭에서는 필터링된 트래픽의 HAR 파일과 페이지별 스크립틀릿, 오류, 숨긴 요소 로그를 기록합니다.
- **Phone maker trackers**: Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo, iQOO 휴대폰에서는 Filters에 카드가 표시되어, 휴대폰에 내장된 추적기를 한 번의 탭으로 차단합니다.
- HaGeZi, OISD, AdGuard, StevenBlack, Peter Lowe의 엄선된 DNS 목록을 원하는 일정(6시간~7일 간격, 기본 24시간, 시각 지정 및 Wi-Fi 전용 옵션)에 따라 자동으로, 또는 수동으로 갱신합니다.

**선택적 HTTPS 필터링**
- 사용자가 선택한 브라우저와 앱에서만 작동합니다(Chrome, DuckDuckGo, Brave는 자동 설정, Firefox/Gecko는 기본적으로 제외). 뱅킹, 결제, 동영상 스트림, 다운로드는 항상 그대로 통과합니다.
- 필터링 대상 브라우저용 필터 엔진(adblock-rust): 웹 필터 목록(빠른 수정, 오류 해제, 개인정보 보호, 악성 소프트웨어용 uBlock 필터, EasyList, EasyPrivacy, Fanboy, URLhaus, Brave 목록, 지역 목록)의 네트워크 규칙, 외형 필터, 스크립틀릿을 적용합니다. YouTube 광고, 쿠키 동의 배너, 트래커 요청을 제거하며, 스크립틀릿 라이브러리는 필터 목록처럼 실행 시점에 다운로드됩니다.
- 광고 차단 방지 장벽도 숨기고 빈 광고 영역을 접습니다.
- **Auto-reject cookie banners**(Filters → Shields, 기본으로 켜짐): 쿠키 팝업에 **Reject all** 또는 **Only necessary**로 응답하므로 사이트가 거부 의사를 기억합니다. 동의 버튼을 누르거나 다른 페이지를 여는 일은 없습니다.
- **Scam warning page**(Filters → Shields, 기본으로 켜짐): 필터링되는 브라우저가 보안 목록에서 사기 또는 피싱으로 표시된 사이트를 열면 연결 오류 대신 명확한 경고 페이지를 보여 주며, **Close tab** (Chrome), **Go back**, **Continue anyway**(1시간 허용), **Add to allow list**를 선택할 수 있습니다. 해당 사이트에는 절대 연결하지 않습니다. 켜 둔 보안 목록을 사용합니다(기본은 uBO Badware Risks, HaGeZi TIF와 Badware Hoster는 켰을 때).
- 페이지 내 요소 선택기: 배너를 탭하면 영구히 숨깁니다. **Parent**와 **Child**로 선택 범위를 세밀하게 조정할 수 있습니다.
- 표준 `GM_*` 스크립트 API로 사용자가 직접 만든 UserScript를 실행합니다: 스크립트 스토어에서 한 번에 설치(설치 전 요청 권한 표시), 스크립트의 `@connect` 호스트로만 제한된 교차 사이트 요청, 메뉴 명령, Download 폴더로 다운로드, 업데이트 확인, 최근 오류, 그리고 스크립트별 옵션(선택한 사이트에서 끄기, 모바일 `m.` 사이트에서 실행, 대상 사이트를 데스크톱 사이트로 열기).
- CAPTCHA(Cloudflare Turnstile, hCaptcha, reCAPTCHA), 로그인/OAuth 대화상자, 검색창은 건드리지 않습니다.

**Privacy Shield**
- 요청이 휴대폰을 떠나기 전에 추적 매개변수(`utm_*`, `fbclid`, `gclid`, `si`, `igsh` 등)를 제거합니다.
- **Clean links**: 주소창, 길게 눌러 복사한 링크, 사이트 자체의 **Copy link** 및 **Share** 버튼에서도 깔끔한 링크를 얻을 수 있습니다.
- **Privacy report**(Home → Statistics): 차단된 광고와 추적기 수, 차단된 서버의 위치를 보여 주는 공유용 이미지입니다. 휴대폰에서 만들어지며 숫자만 담기고, 앱 이름은 직접 켠 경우에만 표시됩니다.
- Google Meet, Discord, WhatsApp Web 통화는 그대로 작동하면서 WebRTC 로컬 IP 유출을 차단합니다.
- Global Privacy Control(GPC) 헤더를 전송하고 배터리 핑거프린팅을 차단합니다.

**WireGuard, 프록시 및 방화벽**
- Android의 VPN 슬롯 없이 커널 WireGuard(`wg0.conf`), SOCKS5 및 HTTP 프록시 프로필과 엄격한 IPv4 + IPv6 Kill Switch를 제공합니다.
- Scan Live가 작동하는 공개 프록시를 찾아 주고, 오프라인이 된 프록시는 교체합니다. 프록시 카드에는 응답 여부, 속도, **Check now** 버튼이 표시됩니다.
- 직접 운영하는 WireGuard 서버가 응답하지 않으면 IHateAds가 한 번 다시 연결한 뒤 VPN을 꺼서 인터넷이 계속 작동하게 합니다(Kill Switch가 켜져 있으면 트래픽은 계속 차단됩니다).
- 업무 프로필과 앱 복제를 지원하는 포함/제외 방식 분할 터널링.
- 앱별 방화벽(Wi-Fi / 모바일 / 둘 다, 로밍 중에만, 로컬 네트워크, 예약, 새 앱은 처음부터 차단), Gaming Bypass, 전체 App Bypass 목록. 도메인 또는 앱별 SNI/DPI 우회 규칙.
- **Focus mode**(Apps → Firewall): 표시한 앱의 인터넷을 30분, 1시간 또는 2시간 동안, 혹은 정해진 시간에 차단합니다. 자동으로 끝나며, **Stop**으로 일찍 끝낼 수 있습니다.

**5G 및 듀얼 SIM 핫스팟**
- 핫스팟 연결 기기는 아무것도 설치하지 않아도 네트워크 수준에서 광고, 트래커, 팝업 광고와 대부분의 쿠키 배너가 차단됩니다.
- 네트워크 또는 SIM 전환 후 빠르게 복구하며, 오래된 소켓과 DNS를 자동으로 비웁니다.
- IPv4 + IPv6 MSS 클램핑으로 핫스팟을 통한 동영상 스트리밍이 끊기지 않습니다.

**문제없이 공존하는 CA 신뢰**
- Conscrypt APEX와 사용자 CA 저장소에 재부팅 없이 CA 신뢰를 적용하며, Certificate Transparency도 처리합니다.
- **Settings → Protection → Certificates**에서 어떤 CA 인증서든 시스템 신뢰 인증서로 만들 수 있습니다. PEM, DER, CRT / CER, P7B / P7C, P12 / PFX 또는 Android `<hash>.0` 파일을 업로드하거나 붙여 넣거나, **Trust user certificates**를 켜서 Android 설정에 설치된 모든 인증서를 신뢰하세요. 다른 모듈은 필요 없습니다.
- 사용자가 설치한 다른 CA 인증서는 그대로 유지되며, 비활성화 및 제거 시에는 IHateAds가 추가한 항목만 제거됩니다.
- DNS만 필요하신가요? Root CA를 끄세요([FAQ](#faq) 참고).

</details>

## <a name="compare"></a>비교

IHateAds는 여덟 가지를 모두 MIT 라이선스로 무료 제공합니다. hosts 파일 차단기, VPN 기반 앱, 개인 DNS와 비교하면 다음과 같습니다.

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="비교 차트: IHateAds는 여덟 가지 기능을 모두 갖추고 있습니다. AdAway, AdGuard, 개인 DNS는 각각 여러 기능이 없거나 제약이 있습니다. 전체 표는 아래 텍스트 버전에 있습니다.">
</picture>

<details>
<summary><b>비교표 텍스트 버전</b></summary>

| 기능 | IHateAds | AdAway (hosts, 루트) | AdGuard (Android 앱) | 개인 DNS (기본 제공) |
| :--- | :---: | :---: | :---: | :---: |
| 재부팅 없이 설치 및 업데이트 | ✅ 예, 약 2초 | ⚠️ 재부팅이 필요할 수 있음 | ✅ 예 | ✅ 예 |
| VPN 슬롯을 비워 둠 | ✅ 예 | ✅ 예 | ⚠️ 모드에 따라 다름, 루트 프록시 모드는 VPN 미사용 | ✅ 예 |
| 핫스팟 기기의 광고, 트래커, 팝업 차단 | ✅ 예, 대부분의 쿠키 배너 포함 | ⚠️ 부분 지원 | ❌ 아니요 | ❌ 아니요 |
| 페이지 내 외형, 쿠키, YouTube 필터링 | ✅ 예 | ❌ 아니요 | ✅ 예, 유료 | ❌ 아니요 |
| 앱별 Wi-Fi / 모바일 방화벽 | ✅ 예 | ❌ 아니요 | ✅ 예, 유료 | ❌ 아니요 |
| 실시간 앱별 DNS 로그, 탭 한 번으로 허용/차단 | ✅ 예 | ❌ 아니요 | ✅ 예 | ⚠️ 앱 식별 불가 |
| 루트 WireGuard, 프록시, DPI 우회 | ✅ 예 | ❌ 아니요 | ❌ 아니요 | ❌ 아니요 |
| 오픈 소스 및 무료 | ✅ 예, MIT | ✅ 예 | ❌ 아니요 | ⚠️ 호스팅 서비스 |

<sub>AdAway = 루트 모드의 hosts 파일 차단 · AdGuard = Android 앱 · 개인 DNS = Android 기본 설정.</sub>

</details>

<details>
<summary><b>한 줄 요약</b></summary>

- **AdAway(루트)와 비교:** 설치나 업데이트에 재부팅이 필요 없고, 핫스팟 기기의 광고, 트래커, 팝업을 차단하며, HTTPS 외형 필터링, 앱별 방화벽, 실시간 앱별 DNS 로그도 제공합니다.
- **AdGuard(앱)와 비교:** 앱별 방화벽과 페이지 내 HTTPS 필터링을 무료 오픈 소스로 제공하며(AdGuard에서는 유료), 핫스팟 기기의 광고, 트래커, 팝업 차단과 루트 WireGuard도 지원합니다.
- **개인 DNS와 비교:** 앱 이름이 표시되는 로그와 함께 앱별로 차단하고, 페이지 내부를 필터링하며, 방화벽과 핫스팟 기기 차단 기능을 더합니다.

</details>

## <a name="webui"></a>WebUI

강조 색상만 다른 것이 아니라 완전히 다른 네 가지 디자인을 **Settings → Appearance**에서 탭 한 번으로 전환할 수 있습니다. AMOLED에 최적화되어 있으며, 완전한 RTL을 포함해 **16개 언어**를 지원합니다.

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="홈: 보호 상태, 차단 비율, 최근 24시간"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="필터 목록: 규칙 수와 마지막 업데이트가 표시된 DNS 목록"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="실시간 DNS 로그: 각 조회와 해당 앱, 차단 또는 허용, 한 번 탭으로 허용 또는 차단"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="설정: DNS 서버, HTTPS 필터링, 인증서, 개인정보 보호"></picture>
</div>

<div align="center"><sub>홈 · 필터 목록 · 실시간 쿼리 로그 · 설정, Swiss OLED 테마(GitHub 테마에 따라 라이트 또는 다크). 예시 데이터입니다.</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="네 가지 WebUI 테마의 색상 견본: Spatial Glass, Swiss OLED, Material Expressive, Aurora Alive."></div>

<sub>견본에는 WebUI에 쓰인 각 테마 고유의 색상이 사용되었습니다. 탭: <b>홈</b> · <b>필터</b> · <b>앱</b> · <b>로그</b> · <b>설정</b></sub>

<details>
<summary><b>4가지 테마와 16개 언어</b></summary>

- **Spatial Glass**(기본값): 분할형 히어로 카드, 반투명 글래스 표면, 떠 있는 알약형 독.
- **Swiss OLED**: 라이트 또는 순수 `#000` 다크(기본적으로 휴대폰 설정을 따르며 **라이트** / **다크** 선택 가능) 바탕에 움직이는 보호 다이얼, 인터랙티브 시간별 차트, 즐겨 쓰는 설정으로 가는 홈 바로가기, 떠 있는 팝업으로 열리는 설정.
- **Material Expressive**: 모양이 변하는 전원 버튼을 갖춘 Material 3 톤 컨테이너.
- **Aurora Alive**: 궤도형 상태 칩이 있는 애니메이션 앰비언트 히어로.

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>내부 구조

하나의 Rust 바이너리(`ihateadsd`)가 iptables / ip6tables 규칙 뒤에서 동작하므로 Android의 VPN 슬롯이 전혀 필요하지 않습니다. 감시 프로세스(`supervise.sh`)는 데몬이 멈추면 장애 시 개방 방식으로 동작합니다.

<details>
<summary><b>아키텍처 다이어그램</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="앱과 핫스팟 기기의 트래픽은 iptables 규칙(VPN 슬롯 없음)을 거쳐 ihateadsd Rust 데몬으로 전달되고, 데몬은 DNS(DoH/DoT), 사용자가 선택한 앱의 HTTPS 필터링, WireGuard/프록시를 처리해 깨끗한 인터넷을 제공합니다. 데몬이 멈추면 감시 프로세스가 장애 시 개방 방식으로 동작합니다.">
</picture>

</details>

<details>
<summary><b>보안 및 소스에서 빌드하기</b></summary>

- 메모리 안전 언어인 **Rust**로 작성되었으며, 290개 이상의 자동화된 Rust 테스트와 JS 및 셸 테스트, **4-ABI GitHub Actions CI**(`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`)를 갖추고 있습니다.
- 모든 릴리스에는 **Ed25519로 서명된 `SHA256SUMS.txt` 파일**이 함께 게시되며, 앱 내 업데이터가 설치 전에 이를 검증합니다.
- 로그는 RAM에만 저장됩니다. 설정은 `/data/adb/ihateads/`에 보관되며 제거 시 자동으로 백업됩니다.
- CA 제거는 비파괴적입니다. 사용자가 설치한 다른 CA 인증서는 비활성화나 제거 후에도 그대로 남습니다.

모듈 ZIP은 이 저장소에서만 빌드됩니다(Rust 데몬은 `src/`, 스크립트와 WebUI는 `module/`). 공식 빌드 절차는 [`.github/workflows/release.yml`](../.github/workflows/release.yml)이며, 로컬에서는 다음과 같습니다.

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh`는 `target/release/ihateadsd`로 단일 아키텍처 arm64 ZIP을 패키징합니다.

</details>

## <a name="faq"></a>FAQ

<details>
<summary><b>인터넷이 끊길 수도 있나요?</b></summary>

아니요. 감시 프로세스(`supervise.sh`)가 데몬을 지켜보다가 무언가 멈추면 장애 시 개방 방식으로 동작합니다. 리디렉션 규칙이 해제되고 인터넷은 평소처럼 계속 작동합니다.

</details>

<details>
<summary><b>뱅킹 앱, 게임, CAPTCHA, 영상 통화가 오작동하지 않나요?</b></summary>

아니요. 뱅킹, 결제, 정부 기관, CAPTCHA 도메인은 절대 가로채지 않습니다. 영상 통화(Google Meet, Discord, WhatsApp Web)는 Privacy Shield를 켠 상태에서도 작동합니다. 게임은 **Gaming Bypass**에 추가하거나, 어떤 앱이든 **Bypass** 목록에 넣으면 해당 트래픽을 필터링하지 않습니다.

</details>

<details>
<summary><b>개인 DNS나 다른 VPN 앱을 쓰고 있습니다. 함께 사용할 수 있나요?</b></summary>

네. IHateAds는 Android의 VPN 슬롯을 사용하지 않으므로 어떤 VPN 앱이든 함께 실행됩니다. 개인 DNS가 사용자 지정 호스트 이름으로 설정되어 있으면 Android가 로컬 DNS를 우회합니다(인터넷은 정상 작동). DNS 광고 차단을 온전히 사용하려면 개인 DNS를 **Off** 또는 **Automatic**으로 설정하세요. 다른 VPN 앱을 쓰는 앱의 DNS 조회는 기본적으로 그 VPN의 DNS 서버로 갑니다. 이것도 필터링하려면 **Settings → Advanced settings → DNS → Filter DNS inside other VPNs**를 켜세요(#34). VPN 앱의 연결이 오래 걸리면 **Apps → Bypass / VPN**에 추가하세요. 그 앱 자체의 DNS 조회가 네트워크로 바로 갑니다. 이 스위치는 터널 안 앱의 시스템 DNS에 적용됩니다. 자체 DNS 리졸버가 있는 VPN 앱(예: fake-IP)은 그 조회에 직접 응답합니다. 이를 필터링하려면 해당 앱의 업스트림 DNS를 `127.0.0.1:15353`으로 설정하세요(스위치가 켜져 있는 동안 VPN 앱에 열리며, 조회는 VPN 앱 이름으로 기록됩니다) (#36).

</details>

<details>
<summary><b>내 핫스팟에 연결된 기기의 광고도 차단되나요?</b></summary>

네. 핫스팟에 연결된 노트북, 태블릿, 스마트 TV는 아무것도 설치하지 않아도 네트워크 수준에서 광고, 트래커, 팝업 광고와 대부분의 쿠키 배너가 차단되며, IPv4 + IPv6 MSS 클램핑과 빠른 듀얼 SIM 전환 복구도 적용됩니다. 빈 광고 영역 숨기기나 YouTube 필터링 같은 페이지 내 정리는 휴대폰 자체의 앱에만 적용됩니다. 자체적으로 "보안 DNS"가 고정 설정된 기기는 휴대폰의 DNS를 거치지 않습니다.

</details>

<details>
<summary><b>Android 14–17+에서도 작동하나요? 다른 CA 인증서는 어떻게 되나요?</b></summary>

네. Conscrypt APEX(`/apex/com.android.conscrypt/cacerts`)와 사용자 CA 저장소(Chrome 158+ Root Store용)를 모두 재부팅 없이 처리합니다. 사용자가 설치한 다른 CA 인증서는 IHateAds를 설치, 업데이트, 비활성화, 제거할 때 전혀 건드리지 않습니다.

</details>

<details>
<summary><b>앱이 내 CA 인증서를 신뢰하게 할 수 있나요? (디버깅 프록시, 홈 서버, 업무용)</b></summary>

네, 추가 모듈 없이 가능합니다. **Settings → Protection → Certificates**를 여세요.

- **Add certificate**: PEM, DER, CRT / CER, P7B / P7C, P12 / PFX(비밀번호 입력 필요) 또는 Android `<hash>.0` 파일을 업로드하거나 붙여 넣습니다. IHateAds가 인증서를 검사해 주체, 발급자, 만료일, SHA-256 지문을 보여 주고, 재부팅 없이 시스템 저장소(Android 14+에서는 Conscrypt APEX, 그 이전 버전은 `/system/etc/security/cacerts`)에 추가합니다. CA로 표시되지 않은 인증서에는 경고가 표시되며, 추가 여부는 사용자가 결정합니다.
- **Trust user certificates**: Android 설정에 설치한 모든 CA(모든 사용자 및 업무 프로필)도 신뢰하며, 그곳에서 인증서를 추가하거나 삭제하면 그대로 반영합니다.

신뢰하는 인증서만 추가하세요. 신뢰된 CA는 해당 CA가 사용되는 HTTPS 트래픽을 읽을 수 있습니다. 인증서를 삭제하거나, 이 설정을 끄거나, IHateAds를 비활성화 또는 제거하면 IHateAds가 추가한 항목만 제거되며, Android 설정에 있는 사용자 인증서는 절대 변경되지 않습니다.

</details>

<details>
<summary><b>DNS 필터링만 쓰고 싶습니다. Root CA를 건너뛸 수 있나요?</b></summary>

네. **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System**을 끄세요(설정 키 `"system_ca_trust": false`). 그러면 IHateAds는 부팅 시와 업데이트 후에도 시스템, Conscrypt, 사용자 저장소에 CA를 주입하지 않고, `tmpfs`를 마운트하지 않으며, Certificate Transparency도 건드리지 않습니다. 실행 중에 끄면 IHateAds가 추가한 항목이 제거됩니다(다른 모듈의 CA는 유지). HTTPS 필터링은 일시 중지되지만 DNS 필터링, 방화벽, 핫스팟, WireGuard는 계속 작동합니다. 처음 시작하기 전에 해제하려면 `/data/adb/ihateads/disable_ca` 파일을 만드세요.

</details>

<details>
<summary><b>KernelSU Modules나 MMRL에 등록되어 있나요?</b></summary>

아직은 아닙니다. [KernelSU Modules](https://modules.kernelsu.org) 카탈로그와 [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo)(MMRL에서 탐색 가능) 등록이 계획되어 있습니다([#18](https://github.com/ash-iir/ihateads/issues/18)). 그때까지는 [Releases](https://github.com/ash-iir/ihateads/releases/latest)에서 ZIP을 받아 설치하세요.

</details>

## <a name="troubleshooting"></a>문제 해결

- **사이트나 앱이 제대로 동작하지 않음.** **로그**에서 차단된 항목을 찾아 **허용**를 탭하세요. 필터링 중인 브라우저에서 사이트 하나만 문제라면 **설정 → 보호 → HTTPS 필터링 및 우회 → 우회 도메인**에 추가하세요. HTTPS 필터링을 켠 뒤 앱이 동작하지 않으면 **앱 → HTTPS**에서 끄고 **앱 저장**를 탭하세요. 앱을 전혀 필터링하지 않으려면 **앱 → 우회 / VPN**에 추가하세요.
- **광고가 계속 보임.** 보호가 켜져 있는지 확인하고(**홈**) 모듈의 **Action** 버튼을 탭해 필터 목록을 업데이트하세요. Android의 비공개 DNS가 호스트 이름으로 설정되어 있다면 **사용 안함** 또는 **자동**으로 바꾸세요.
- **Magisk에 WebUI 버튼이 없음.** 모듈의 **Action** 버튼을 탭하세요. 목록을 업데이트하고 브라우저에서 WebUI를 엽니다. KsuWebUI와 MMRL도 사용할 수 있습니다. WebUI가 잠겨 있다고 나오면 루트 관리자에서 다시 여세요.
- **DNS 차단만 사용.** **설정 → 보호 → HTTPS 필터링 및 우회 → 시스템에 루트 CA 설치**를 끄세요. 인증서가 설치되지 않고 HTTPS 필터링은 일시 중지됩니다([FAQ](#faq) 참고).
- **로그.** IHateAds는 로그 파일을 쓰지 않으며 로그는 RAM에만 남습니다. **로그**에서 각 조회와 해당 앱을 볼 수 있습니다. 페이지 문제는 **설정 → 고급 설정 → 디버그**에서 필터링된 요청(**HAR 파일 저장**은 파일을 Download에 저장)과 페이지별 로그를 기록할 수 있습니다.
- **문제 신고.** 휴대폰, Android 버전, 루트 관리자, IHateAds 버전을 적어 [버그 신고를 작성](https://github.com/ash-iir/ihateads/issues/new/choose)하세요. HAR 파일이나 **로그** 스크린샷이 도움이 되며, 개인 정보는 먼저 지우세요. 보호를 끄면 기다리는 동안에도 인터넷은 정상 동작합니다.

## <a name="uninstall"></a>제거

루트 관리자(**모듈**)에서 IHateAds를 제거하세요. 정리 작업은 관리자가 모듈을 제거할 때 실행되며, 대부분의 관리자에서는 다음 재부팅 때입니다.

**제거되는 것:**
- 리디렉션 및 방화벽 규칙(iptables / ip6tables), WireGuard 인터페이스와 그 경로
- IHateAds Root CA와 IHateAds로 추가한 CA 인증서(시스템 및 사용자 저장소에서 제거, 다른 CA 인증서는 유지), Certificate Transparency는 기본값으로 복원
- 데이터 폴더 `/data/adb/ihateads/`(설정, 다운로드한 목록, 통계)

**남는 것:**
- 백업 하나, `/data/adb/ihateads-backup-<날짜>.tar.gz`(루트만 읽기 가능): 설정과 사용자 규칙, WireGuard 프로필(키 포함), 사용자 스크립트, 직접 추가한 CA 인증서와 IHateAds Root CA. IHateAds를 다시 설치하면 첫 시작 때 복원됩니다. 가장 최신 백업만 보관하며, 30일이 지난 백업은 복원하지 않고 삭제합니다.
- 이 백업을 쓸 수 없으면 설정은 `/data/adb/ihateads/`에 남습니다(목록과 실행 파일만 삭제).

모두 지우려면 백업도 삭제하세요: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Rust로 제작 · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">변경 내역</a> · <a href="https://github.com/ash-iir/ihateads/issues">문제 신고</a><br>IHateAds 덕분에 휴대폰이 깔끔해졌다면, ⭐ 하나가 다른 사람들이 이 프로젝트를 찾는 데 도움이 됩니다.</sub></div>
