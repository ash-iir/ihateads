<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <b>繁體中文</b> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds：Android root 廣告攔截器。無需重新開機，不佔用 VPN 插槽，熱點裝置同樣能攔截廣告。">
</picture>

<p><b>不只是 hosts 檔案的 Android 廣告攔截器。</b><br>
一款適用於 KernelSU、Magisk 和 APatch 的 root 模組：DNS 與頁面內 HTTPS 過濾、個別 App 防火牆，以及為熱點裝置提供的網路層攔截，全部整合在一個 Rust 常駐程式中。你的 VPN 插槽始終空閒。</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="下載最新的 IHateAds ZIP"></a>

<sub>一個 ZIP 適用所有手機 · Android 10–17+ · 經簽章驗證的更新 · <a href="https://github.com/ash-iir/ihateads/releases">所有版本</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[安裝](#install) · [功能](#features) · [比較](#compare) · [常見問題](#faq) · [疑難排解](#troubleshooting) · [解除安裝](#uninstall)

</div>

## <a name="install"></a>安裝

需要一部已 root 的手機，執行 **Android 10–17+**，並裝有 **KernelSU**、**APatch** 或 **Magisk**。

1. 從 [Releases](https://github.com/ash-iir/ihateads/releases/latest) 下載 `ihateads-…-universal.zip`（arm64-v8a、armeabi-v7a、x86_64、x86）。
2. 在 root 管理器中開啟 **Modules → Install from storage**，選擇該 ZIP。
3. 完成。保護約 2 秒後即生效，**無需重新開機**。

**開啟 WebUI**：在 KernelSU 或 APatch 中輕觸 IHateAds 旁邊的 **WebUI**。使用 Magisk 時，請透過 KsuWebUI 或 MMRL 開啟。

<a name="verify"></a>
<details>
<summary><b>驗證下載（選用）</b></summary>

每個版本都附有 `SHA256SUMS.txt` 及其 Ed25519 簽章 `SHA256SUMS.txt.sig`。把兩者放在 ZIP 旁邊，然後執行：

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

應看到 `ihateads-v…-universal.zip: OK` 和 `Signature Verified Successfully`（需要 OpenSSL 3.0 或更新版本）。應用程式內更新在安裝更新前也會做相同的驗證。

</details>

## <a name="features"></a>功能

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>手機和熱點都告別廣告。</b>手機上的每個 App，以及共享你熱點的筆記型電腦和電視，全部覆蓋。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>清爽的網頁和 YouTube。</b>移除 YouTube 廣告、Cookie 橫幅、彈出視窗和反廣告攔截牆。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>點一下，想隱藏什麼都行。</b>在頁面中選中頑固的橫幅，它就永遠消失。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>看清每個 App 在聯絡誰。</b>即時的個別 App DNS 記錄，一鍵允許或攔截，另有個別 App 防火牆。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>使用 WireGuard，無需佔用 VPN 插槽。</b>核心級 WireGuard、代理和 Kill Switch；其他 VPN App 照常可用。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>故障時自動放行，絕不會把你鎖在網外。</b>一旦有任何元件停止，規則即被清除；記錄只儲存在記憶體中。</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="你的手機把熱點共享給一台電視、一台筆記型電腦和一台平板。IHateAds 在網路層為每台裝置攔截廣告、追蹤器、彈出式廣告和大部分 Cookie 橫幅，這些裝置上無需安裝任何東西。">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>全部功能</b></summary>

**加密 DNS 引擎（DoH / DoT / IPv6）**
- LRU 快取，配合 DoH 和 DoT 連線池；在 Wi-Fi / 行動數據 / 雙卡切換時自動清空。
- 4 種攔截模式：`Null IP (0.0.0.0)`、`NXDOMAIN`、`NODATA`、`REFUSED`。
- 內建 DNS 測速、DNS 外洩檢測（開啟 WireGuard 時，IPv6 流量繞過通道也會發出警告）、DNS 重新綁定防護，以及可選的安全搜尋（Google、YouTube、Bing、DuckDuckGo）。
- **Trusted Wi-Fi**：在你自己的 Wi-Fi 網路中，暫停你選擇的防護（DNS 攔截、HTTPS 過濾、防火牆、VPN）；離開後會自動恢復。
- **Settings → Advanced settings**：攔截記錄的保留時間、自訂攔截位址、引導（bootstrap）DNS、交給 Wi-Fi 本身 DNS 解析的名稱（路由器、內部網路）、隱藏 Encrypted Client Hello、儲存新 DNS 伺服器前先測試、額外的 HTTPS 連接埠、永不過濾的 IP 範圍，以及允許繼續使用 QUIC 的 App。其中的 Debug 分頁可錄製已過濾流量的 HAR 檔案，並按頁面記錄 scriptlet、錯誤和被隱藏元素的日誌。
- **Phone maker trackers**：在 Xiaomi、Samsung、OPPO、Realme、OnePlus、Huawei、Honor、vivo 和 iQOO 手機上，Filters 會顯示一張卡片，一鍵攔截該手機內建的追蹤器。
- 精選來自 HaGeZi、OISD、AdGuard、StevenBlack 和 Peter Lowe 的 DNS 清單，可依你設定的排程自動更新（每 6 小時至 7 天，預設 24 小時，可選指定時間和僅限 Wi-Fi），也可手動更新。

**選擇性 HTTPS 過濾**
- 僅對你選擇的瀏覽器和 App 生效（Chrome、DuckDuckGo 和 Brave 自動設定；Firefox/Gecko 預設排除）。銀行、付款、影音串流和下載始終直接放行。
- 為已過濾的瀏覽器提供過濾引擎（adblock-rust）：使用網頁過濾清單中的網路規則、元素隱藏過濾器和 scriptlet（uBlock filters 及其 quick fixes、unbreak、privacy 和 badware 清單，EasyList、EasyPrivacy、Fanboy、URLhaus、Brave 清單以及一份地區清單）。可移除 YouTube 廣告、Cookie 同意橫幅和追蹤器請求；scriptlet 函式庫會像過濾清單一樣在執行時下載。
- 還能隱藏反廣告攔截牆，並摺疊空白的廣告容器。
- **Auto-reject cookie banners**（Filters → Shields，預設開啟）：以 **Reject all** 或 **Only necessary** 回應 Cookie 彈出視窗，讓網站記住你的拒絕。它從不輕觸「接受」按鈕，也從不開啟其他頁面。
- **Scam warning page**（Filters → Shields，預設開啟）：受過濾的瀏覽器開啟被安全清單標為詐騙或網路釣魚的網站時，會顯示清楚的警告頁，而不是連線錯誤，並提供 **Close tab**（Chrome）、**Go back**、**Continue anyway**（允許 1 小時）和 **Add to allow list**。絕不會連線到該網站本身。使用你已開啟的安全清單（預設 uBO Badware Risks；開啟後也包括 HaGeZi TIF 和 Badware Hoster）。
- 頁面內元素選擇器：輕觸橫幅即可永久隱藏；用 **Parent** 和 **Child** 微調選取的範圍。
- 以標準 `GM_*` 腳本 API 執行你自己的 UserScripts：從腳本商店一鍵安裝（安裝前顯示腳本所需權限），跨站請求僅限腳本的 `@connect` 主機，選單指令，下載到 Download 資料夾，更新檢查，最近錯誤，以及每個腳本的選項：在指定網站關閉、在行動版（`m.`）網站執行，或以桌面版載入其網站。
- 不干擾 CAPTCHA（Cloudflare Turnstile、hCaptcha、reCAPTCHA）、登入/OAuth 對話方塊和搜尋列。

**隱私護盾（Privacy Shield）**
- 在請求離開手機之前剝離追蹤參數（`utm_*`、`fbclid`、`gclid`、`si`、`igsh` 等）。
- **Clean links**：網址列、長按複製的連結，以及網站本身的 **Copy link** 和 **Share** 按鈕，也都會提供乾淨的連結。
- **Privacy report**（Home → Statistics）：一張可直接分享的圖片，顯示攔截了多少廣告和追蹤器，以及被攔截的伺服器位於何處。在手機上產生，只含數字；只有你開啟後才會顯示 App 名稱。
- 阻止 WebRTC 本機 IP 外洩，同時 Google Meet、Discord 和 WhatsApp Web 通話照常可用。
- 傳送全球隱私控制（GPC）標頭，並遮蔽電池指紋辨識。

**WireGuard、代理與防火牆**
- 核心 WireGuard（`wg0.conf`）、SOCKS5 和 HTTP 代理設定檔，帶嚴格的 IPv4 + IPv6 Kill Switch，且無需佔用 Android 的 VPN 插槽。
- Scan Live 會尋找可用的公用代理，並替換掉已離線的代理；代理卡片會顯示它是否有回應、速度，並提供 **Check now** 按鈕。
- 如果你自己的 WireGuard 伺服器不再回應，IHateAds 會重新連線一次，然後關閉 VPN，讓網路維持可用（開啟 Kill Switch 時，流量仍維持攔截）。
- 包含/排除式分流，支援工作設定檔和 App 分身。
- 個別 App 防火牆（Wi-Fi / 行動數據 / 兩者、僅漫遊時、區域網路、依排程，以及新 App 一開始就被封鎖）、遊戲繞過（Gaming Bypass）以及完整的 App 繞過清單。可按網域或 App 設定 SNI/DPI 繞過規則。
- **Focus mode**（Apps → Firewall）：讓你標記的 App 斷網 30 分鐘、1 小時或 2 小時，或在設定的時段斷網。時間到會自動結束；點 **Stop** 可提前結束。

**5G 與雙卡熱點**
- 熱點裝置可在網路層攔截廣告、追蹤器、彈出式廣告和大部分 Cookie 橫幅，裝置上無需安裝任何東西。
- 網路或 SIM 卡切換後快速恢復，自動清除失效的socket和 DNS。
- IPv4 + IPv6 MSS 鉗制，熱點上的影片播放不會卡頓。

**和諧共處的 CA 信任**
- 為 Conscrypt APEX 和使用者 CA 儲存提供零重新開機 CA 信任，並妥善處理憑證透明度（Certificate Transparency）。
- 在 **Settings → Protection → Certificates** 中可將任意 CA 憑證設為系統信任：上傳或貼上 PEM、DER、CRT / CER、P7B / P7C、P12 / PFX 或 Android `<hash>.0` 檔案，或開啟 **Trust user certificates**，信任 Android 設定中已安裝的全部憑證。無需其他模組。
- 你安裝的其他 CA 憑證不受影響；停用和解除安裝只會移除 IHateAds 新增的內容。
- 只想用 DNS？關閉 Root CA 即可（參見[常見問題](#faq)）。

</details>

## <a name="compare"></a>比較

這八項 IHateAds 全都能做到，基於 MIT 授權免費提供。以下是 hosts 檔案攔截器、基於 VPN 的 App 和私人 DNS 的比較。

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="比較圖：IHateAds 具備全部八項能力。AdAway、AdGuard 和私人 DNS 各自缺少若干項，或存在限制。完整表格見下方文字版。">
</picture>

<details>
<summary><b>比較的文字版</b></summary>

| 能力 | IHateAds | AdAway（hosts，root） | AdGuard（Android App） | 私人 DNS（系統內建） |
| :--- | :---: | :---: | :---: | :---: |
| 安裝和更新無需重新開機 | ✅ 是，約 2 秒 | ⚠️ 可能需要重新開機 | ✅ 是 | ✅ 是 |
| 不佔用 VPN 插槽 | ✅ 是 | ✅ 是 | ⚠️ 取決於模式；root 代理模式可避開 VPN | ✅ 是 |
| 為熱點裝置攔截廣告、追蹤器和彈出視窗 | ✅ 是，還包括大部分 Cookie 橫幅 | ⚠️ 部分 | ❌ 否 | ❌ 否 |
| 頁面內元素隱藏、Cookie 和 YouTube 過濾 | ✅ 是 | ❌ 否 | ✅ 是，付費 | ❌ 否 |
| 個別 App 的 Wi-Fi / 行動數據防火牆 | ✅ 是 | ❌ 否 | ✅ 是，付費 | ❌ 否 |
| 即時個別 App DNS 記錄，一鍵允許/攔截 | ✅ 是 | ❌ 否 | ✅ 是 | ⚠️ 無 App 識別碼 |
| Root WireGuard、代理和 DPI 繞過 | ✅ 是 | ❌ 否 | ❌ 否 | ❌ 否 |
| 開源且免費 | ✅ 是，MIT | ✅ 是 | ❌ 否 | ⚠️ 託管服務 |

<sub>AdAway = root 模式下的 hosts 檔案攔截 · AdGuard = Android App · 私人 DNS = Android 的內建設定。</sub>

</details>

<details>
<summary><b>一句話比較</b></summary>

- **相較於 AdAway（root）**：安裝或更新無需重新開機，可為熱點裝置攔截廣告、追蹤器和彈出視窗，另有 HTTPS 元素隱藏過濾、個別 App 防火牆和即時個別 App DNS 記錄。
- **相較於 AdGuard（App）**：個別 App 防火牆和頁面內 HTTPS 過濾在這裡免費且開源（在 AdGuard 中需付費），另外還能為熱點裝置攔截廣告、追蹤器和彈出視窗，並提供 root WireGuard。
- **相較於私人 DNS**：個別 App 攔截並提供標註 App 的記錄，可在頁面內過濾，還增加了防火牆和熱點裝置攔截。

</details>

## <a name="webui"></a>WebUI

四套截然不同的設計，而不只是換個強調色，在 **Settings → Appearance** 中一鍵切換。適合 AMOLED，支援 **16 種語言**，完整支援 RTL。

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="首頁：防護狀態、封鎖比例和最近 24 小時"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="過濾清單：DNS 清單及其規則數和上次更新時間"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="即時 DNS 記錄：每筆查詢及其應用程式、已封鎖或已放行，一鍵放行或封鎖"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="設定：DNS 伺服器、HTTPS 過濾、憑證和隱私"></picture>
</div>

<div align="center"><sub>首頁 · 過濾清單 · 即時查詢記錄 · 設定，Swiss OLED 主題（淺色或深色，跟隨你的 GitHub 主題）。範例資料。</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="以色塊展示的四款 WebUI 主題：Spatial Glass、Swiss OLED、Material Expressive 和 Aurora Alive。"></div>

<sub>色塊均採用 WebUI 中各主題自身的配色。分頁：<b>首頁</b> · <b>過濾</b> · <b>應用程式</b> · <b>記錄</b> · <b>設定</b></sub>

<details>
<summary><b>4 款主題與 16 種語言</b></summary>

- **Spatial Glass**（預設）：分欄式主卡片、半透明玻璃質感介面、懸浮膠囊式底欄。
- **Swiss OLED**：淺色或純 `#000` 深色（預設跟隨手機，也可選擇**淺色** / **深色**），搭配動畫防護錶盤、可互動的每小時圖表、首頁上常用設定的捷徑，以及以浮動彈出視窗開啟的設定。
- **Material Expressive**：Material 3 色調容器，搭配可變形的電源按鈕。
- **Aurora Alive**：動態氛圍主卡片，配有環繞式狀態標籤。

語言（自動偵測）：English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>運作原理

單個 Rust 二進位檔（`ihateadsd`）執行在 iptables / ip6tables 規則之後，因此從不需要佔用 Android 的 VPN 插槽。看門狗（`supervise.sh`）會在它意外停止時自動放行。

<details>
<summary><b>架構圖</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="App 和熱點裝置經由 iptables 規則（不佔用 VPN 插槽）進入 ihateadsd Rust 常駐程式，由它執行 DNS（DoH/DoT）、為選擇加入的 App 提供 HTTPS 過濾以及 WireGuard/代理，帶來乾淨的網路。常駐程式停止時，看門狗會自動放行。">
</picture>

</details>

<details>
<summary><b>安全性與從原始碼建置</b></summary>

- 採用記憶體安全的 **Rust** 編寫，擁有 290 多項自動化 Rust 測試以及 JS 和 shell 測試，並透過 **4-ABI GitHub Actions CI**（`arm64-v8a`、`armeabi-v7a`、`x86_64`、`x86`）建置。
- 每個版本都會發布**經 Ed25519 簽章的 `SHA256SUMS.txt`**，App 內更新程式會在安裝前進行驗證。
- 記錄僅儲存在記憶體中。設定儲存在 `/data/adb/ihateads/`，解除安裝時會自動備份。
- CA 移除是非破壞性的：停用或解除安裝時，你安裝的其他 CA 憑證都會保留。

模組 ZIP 僅從本儲存庫建置（Rust 常駐程式位於 `src/`，腳本和 WebUI 位於 `module/`）。權威建置流程見 [`.github/workflows/release.yml`](../.github/workflows/release.yml)；本機建置方法如下：

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` 會從 `target/release/ihateadsd` 打包一個僅含 arm64 單架構的 ZIP。

</details>

## <a name="faq"></a>常見問題

<details>
<summary><b>它會不會讓我斷網？</b></summary>

不會。看門狗（`supervise.sh`）會監控常駐程式，一旦有任何元件停止就自動放行：重定向規則被清除，你的網路照常工作。

</details>

<details>
<summary><b>銀行 App、遊戲、CAPTCHA 或視訊通話會受影響嗎？</b></summary>

不會。銀行、付款、政府和 CAPTCHA 相關網域絕不會被截獲。開啟隱私護盾時，視訊通話（Google Meet、Discord、WhatsApp Web）照常可用。可以把遊戲加入 **Gaming Bypass**，或把任意 App 加入 **Bypass** 清單，使其流量不經過濾。

</details>

<details>
<summary><b>我在用私人 DNS 或其他 VPN App，能一起使用嗎？</b></summary>

可以。IHateAds 從不佔用 Android 的 VPN 插槽，因此任何 VPN App 都能與它同時執行。如果私人 DNS 設定為自訂主機名稱，Android 會繞過本機 DNS（網路仍可正常使用）；要獲得完整的 DNS 廣告攔截，請將私人 DNS 設為 **Off** 或 **Automatic**。使用其他 VPN App 的應用程式，其 DNS 查詢預設送往該 VPN 自己的 DNS 伺服器；如需同樣過濾，請開啟 **Settings → Advanced settings → DNS → Filter DNS inside other VPNs**（#34）。如果某個 VPN 應用程式連線很慢，請把它加到 **Apps → Bypass / VPN**：它自己的 DNS 查詢會直接送往網路。 此開關作用於通道內應用程式的系統 DNS。自帶 DNS 解析器的 VPN 應用程式（例如 fake-IP）會自行回應這些查詢；如需過濾，請把該應用程式的上游 DNS 設為 `127.0.0.1:15353`（開關開啟期間對 VPN 應用程式開放；查詢記錄在該 VPN 應用程式名下）(#36)。

</details>

<details>
<summary><b>它能為連線到我熱點的裝置攔截廣告嗎？</b></summary>

能。連線你熱點的筆記型電腦、平板和智慧電視可在網路層攔截廣告、追蹤器、彈出式廣告和大部分 Cookie 橫幅，裝置上無需安裝任何東西，此外還有 IPv4 + IPv6 MSS 鉗制和雙卡切換快速恢復。頁面內清理（例如隱藏空白廣告位和過濾 YouTube）僅適用於手機本身的 App。自帶寫死的「安全 DNS」的裝置會繞過手機的 DNS。

</details>

<details>
<summary><b>它支援 Android 14–17+ 嗎？我的其他 CA 憑證會怎樣？</b></summary>

支援。它同時處理 Conscrypt APEX（`/apex/com.android.conscrypt/cacerts`）和使用者 CA 儲存（用於 Chrome 158+ 根憑證儲存），且無需重新開機。IHateAds 在安裝、更新、停用或解除安裝時，都不會改動你安裝的其他 CA 憑證。

</details>

<details>
<summary><b>能讓 App 信任我自己的 CA 憑證嗎（用於除錯代理、家庭伺服器或工作）？</b></summary>

可以，而且無需額外模組。開啟 **Settings → Protection → Certificates**：

- **Add certificate**：上傳或貼上 PEM、DER、CRT / CER、P7B / P7C、P12 / PFX（會要求輸入密碼）或 Android `<hash>.0` 檔案。IHateAds 會對其進行檢查，顯示其主體、簽發者、有效期和 SHA-256 指紋，並將其寫入系統儲存（Android 14+ 上為 Conscrypt APEX，更早版本為 `/system/etc/security/cacerts`），無需重新開機。未標記為 CA 的憑證會顯示警告，由你決定是否繼續。
- **Trust user certificates**：同時信任你在 Android 設定中安裝的每一個 CA（涵蓋所有使用者和工作設定檔），並在你於該處新增或移除憑證時同步更新。

請只新增你信任的憑證：受信任的 CA 能夠讀取經由它的 HTTPS 流量。移除憑證、關閉該設定、停用或解除安裝 IHateAds，都只會移除 IHateAds 新增的內容；你在 Android 設定中的憑證永遠不會被更改。

</details>

<details>
<summary><b>我只想要 DNS 過濾，可以不裝 Root CA 嗎？</b></summary>

可以。關閉 **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System**（設定鍵 `"system_ca_trust": false`）。此後無論是開機時還是更新後，IHateAds 都不會把它的 CA 注入系統、Conscrypt 或使用者儲存，不掛載任何 `tmpfs`，也不觸碰憑證透明度。在執行期間關閉此項會移除 IHateAds 新增的內容（其他模組的 CA 保持不變）。HTTPS 過濾將暫停；DNS 過濾、防火牆、熱點和 WireGuard 照常工作。若想在首次啟動前就選擇退出，請建立檔案 `/data/adb/ihateads/disable_ca`。

</details>

<details>
<summary><b>它上架 KernelSU Modules 或 MMRL 了嗎？</b></summary>

還沒有。上架 [KernelSU Modules](https://modules.kernelsu.org) 目錄和 [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo)（可在 MMRL 中瀏覽）已在規劃中（[#18](https://github.com/ash-iir/ihateads/issues/18)）。在此之前，請從 [Releases](https://github.com/ash-iir/ihateads/releases/latest) 安裝 ZIP。

</details>

## <a name="troubleshooting"></a>疑難排解

- **網站或應用程式異常。** 在 **記錄** 中找到被封鎖的項目並點 **放行**。如果只是某個網站在已過濾的瀏覽器中異常，把它加到 **設定 → 防護 → HTTPS 過濾與繞過 → 繞過的網域**。如果某個應用程式在開啟 HTTPS 過濾後異常，在 **應用程式 → HTTPS** 中關閉它並點 **儲存應用程式**；想讓某個應用程式完全不被過濾，把它加到 **應用程式 → 繞過 / VPN**。
- **仍然有廣告。** 確認防護已開啟（**首頁**），並點模組的 **Action** 按鈕更新過濾清單。如果 Android 的私人 DNS 設成了主機名稱，請改為 **關閉** 或 **自動**。
- **Magisk 上沒有 WebUI 按鈕。** 點模組的 **Action** 按鈕：它會更新清單並在瀏覽器中開啟 WebUI。KsuWebUI 和 MMRL 也可以。如果 WebUI 顯示已鎖定，請從 root 管理器重新開啟。
- **只要 DNS 封鎖。** 關閉 **設定 → 防護 → HTTPS 過濾與繞過 → 在系統中安裝根憑證**：不會安裝任何憑證，HTTPS 過濾暫停（見[常見問題](#faq)）。
- **記錄。** IHateAds 不寫記錄檔，記錄只保存在記憶體中。**記錄** 顯示每筆查詢及其應用程式。頁面出問題時，**設定 → 進階設定 → 除錯** 會記錄被過濾的請求（**儲存 HAR 檔案** 把檔案存到 Download）和每個頁面的記錄。
- **回報問題。** 請[提交錯誤回報](https://github.com/ash-iir/ihateads/issues/new/choose)，寫明手機、Android 版本、root 管理器和 IHateAds 版本。附上 HAR 檔案或 **記錄** 截圖會很有幫助；請先移除個人資訊。等待期間關閉防護，網路仍可正常使用。

## <a name="uninstall"></a>解除安裝

在 root 管理器（**模組**）中移除 IHateAds。清理會在管理器移除模組時執行，大多數管理器是在下次重新開機時。

**會移除：**
- 重新導向和防火牆規則（iptables / ip6tables）、WireGuard 介面及其路由；
- IHateAds Root CA 以及你透過 IHateAds 加入的 CA 憑證，從系統和使用者憑證庫中移除（其他 CA 憑證保留）；Certificate Transparency 恢復預設；
- 資料資料夾 `/data/adb/ihateads/`（設定、已下載的清單、統計）。

**會保留：**
- 一個備份 `/data/adb/ihateads-backup-<日期>.tar.gz`（僅 root 可讀）：設定和自訂規則、WireGuard 設定檔（含金鑰）、使用者腳本、你自己的 CA 憑證和 IHateAds Root CA。重新安裝 IHateAds 後，首次啟動時自動還原。只保留最新的一個備份，超過 30 天的備份會被刪除而不會還原。
- 如果無法寫入該備份，你的設定會保留在 `/data/adb/ihateads/`（只刪除清單和執行期檔案）。

要徹底刪除，請同時刪除備份：`su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`。

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>使用 Rust 建置 · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">更新紀錄</a> · <a href="https://github.com/ash-iir/ihateads/issues">回報問題</a><br>如果 IHateAds 讓你的手機更清爽，點一個 ⭐ 能幫助更多人發現它。</sub></div>
