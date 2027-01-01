<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <b>简体中文</b> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds：Android root 广告拦截器。无需重启，不占用 VPN 槽位，热点设备同样能拦截广告。">
</picture>

<p><b>不只是 hosts 文件的 Android 广告拦截器。</b><br>
一款适用于 KernelSU、Magisk 和 APatch 的 root 模块：DNS 与页面内 HTTPS 过滤、按应用防火墙，以及为热点设备提供的网络层拦截，全部集成在一个 Rust 守护进程中。你的 VPN 槽位始终空闲。</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="下载最新的 IHateAds ZIP"></a>

<sub>一个 ZIP 适配所有手机 · Android 10–17+ · 经签名校验的更新 · <a href="https://github.com/ash-iir/ihateads/releases">所有版本</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[安装](#install) · [功能](#features) · [对比](#compare) · [常见问题](#faq) · [故障排除](#troubleshooting) · [卸载](#uninstall)

</div>

## <a name="install"></a>安装

需要一部已 root 的手机，运行 **Android 10–17+**，并装有 **KernelSU**、**APatch** 或 **Magisk**。

1. 从 [Releases](https://github.com/ash-iir/ihateads/releases/latest) 下载 `ihateads-…-universal.zip`（arm64-v8a、armeabi-v7a、x86_64、x86）。
2. 在 root 管理器中打开 **Modules → Install from storage**，选择该 ZIP。
3. 完成。保护约 2 秒后即生效，**无需重启**。

**打开 WebUI**：在 KernelSU 或 APatch 中点按 IHateAds 旁边的 **WebUI**。使用 Magisk 时，请通过 KsuWebUI 或 MMRL 打开。

<a name="verify"></a>
<details>
<summary><b>校验下载（可选）</b></summary>

每个版本都附带 `SHA256SUMS.txt` 及其 Ed25519 签名 `SHA256SUMS.txt.sig`。把两者放在 ZIP 旁边，然后运行：

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

应看到 `ihateads-v…-universal.zip: OK` 和 `Signature Verified Successfully`（需要 OpenSSL 3.0 或更新版本）。应用内更新在安装更新前也会做同样的校验。

</details>

## <a name="features"></a>功能

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>手机和热点都告别广告。</b>手机上的每个应用，以及共享你热点的笔记本电脑和电视，全部覆盖。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>清爽的网页和 YouTube。</b>移除 YouTube 广告、Cookie 横幅、弹窗和反广告拦截墙。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>点一下，想隐藏什么都行。</b>在页面中选中顽固的横幅，它就永远消失。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>看清每个应用在联系谁。</b>实时的按应用 DNS 日志，一键允许或拦截，另有按应用防火墙。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>使用 WireGuard，无需占用 VPN 槽位。</b>内核级 WireGuard、代理和 Kill Switch；其他 VPN 应用照常可用。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>故障时自动放行，绝不会把你锁在网外。</b>一旦有任何组件停止，规则即被清除；日志只保存在内存中。</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="你的手机把热点共享给一台电视、一台笔记本电脑和一台平板。IHateAds 在网络层为每台设备拦截广告、跟踪器、弹出式广告和大部分 Cookie 横幅，这些设备上无需安装任何东西。">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>全部功能</b></summary>

**加密 DNS 引擎（DoH / DoT / IPv6）**
- LRU 缓存，配合 DoH 和 DoT 连接池；在 Wi-Fi / 移动数据 / 双卡切换时自动清空。
- 4 种拦截模式：`Null IP (0.0.0.0)`、`NXDOMAIN`、`NODATA`、`REFUSED`。
- 内置 DNS 测速、DNS 泄露检测（开启 WireGuard 时，IPv6 流量绕过隧道也会发出警告）、DNS 重绑定防护，以及可选的安全搜索（Google、YouTube、Bing、DuckDuckGo）。
- **Trusted Wi-Fi**：在你自己的 Wi-Fi 网络中，暂停你选择的防护（DNS 拦截、HTTPS 过滤、防火墙、VPN）；离开后会自动恢复。
- **Settings → Advanced settings**：拦截记录的保留时长、自定义拦截地址、引导（bootstrap）DNS、交给 Wi-Fi 自身 DNS 解析的名称（路由器、内网）、隐藏 Encrypted Client Hello、保存新 DNS 服务器前先测试、额外的 HTTPS 端口、永不过滤的 IP 段，以及允许继续使用 QUIC 的应用。其中的 Debug 标签页可录制已过滤流量的 HAR 文件，并按页面记录 scriptlet、错误和被隐藏元素的日志。
- **Phone maker trackers**：在 Xiaomi、Samsung、OPPO、Realme、OnePlus、Huawei、Honor、vivo 和 iQOO 手机上，Filters 会显示一张卡片，一键拦截该手机内置的跟踪器。
- 精选来自 HaGeZi、OISD、AdGuard、StevenBlack 和 Peter Lowe 的 DNS 列表，可按你设定的计划自动更新（每 6 小时至 7 天，默认 24 小时，可选指定时间和仅限 Wi-Fi），也可手动更新。

**选择性 HTTPS 过滤**
- 仅对你选择的浏览器和应用生效（Chrome、DuckDuckGo 和 Brave 自动配置；Firefox/Gecko 默认排除）。银行、支付、视频流和下载始终直接放行。
- 为已过滤的浏览器提供过滤引擎（adblock-rust）：使用网页过滤列表中的网络规则、元素隐藏过滤器和 scriptlet（uBlock filters 及其 quick fixes、unbreak、privacy 和 badware 列表，EasyList、EasyPrivacy、Fanboy、URLhaus、Brave 列表以及一份地区列表）。可移除 YouTube 广告、Cookie 同意横幅和跟踪器请求；scriptlet 库会像过滤列表一样在运行时下载。
- 还能隐藏反广告拦截墙，并折叠空白的广告容器。
- **Auto-reject cookie banners**（Filters → Shields，默认开启）：用 **Reject all** 或 **Only necessary** 回应 Cookie 弹窗，让网站记住你的拒绝。它从不点按“接受”按钮，也从不打开其他页面。
- **Scam warning page**（Filters → Shields，默认开启）：受过滤的浏览器打开被安全列表标为诈骗或钓鱼的网站时，会显示清晰的警告页，而不是连接错误，并提供 **Close tab**（Chrome）、**Go back**、**Continue anyway**（允许 1 小时）和 **Add to allow list**。绝不会连接该网站本身。使用你已开启的安全列表（默认 uBO Badware Risks；开启后也包括 HaGeZi TIF 和 Badware Hoster）。
- 页面内元素选择器：点按横幅即可永久隐藏；用 **Parent** 和 **Child** 微调选中的范围。
- 以标准 `GM_*` 脚本 API 运行你自己的 UserScripts：从脚本商店一键安装（安装前显示脚本所需权限），跨站请求仅限脚本的 `@connect` 主机，菜单命令，下载到 Download 文件夹，更新检查，最近错误，以及每个脚本的选项：在指定网站关闭、在移动版（`m.`）网站运行，或以桌面版加载其网站。
- 不干扰 CAPTCHA（Cloudflare Turnstile、hCaptcha、reCAPTCHA）、登录/OAuth 对话框和搜索栏。

**隐私护盾（Privacy Shield）**
- 在请求离开手机之前剥离跟踪参数（`utm_*`、`fbclid`、`gclid`、`si`、`igsh` 等）。
- **Clean links**：地址栏、长按复制的链接，以及网站自带的 **Copy link** 和 **Share** 按钮，也都会给出干净的链接。
- **Privacy report**（Home → Statistics）：一张可直接分享的图片，展示拦截了多少广告和跟踪器，以及被拦截的服务器位于何处。在手机上生成，只含数字；只有你开启后才会显示应用名称。
- 阻止 WebRTC 本地 IP 泄露，同时 Google Meet、Discord 和 WhatsApp Web 通话照常可用。
- 发送全球隐私控制（GPC）标头，并屏蔽电池指纹识别。

**WireGuard、代理与防火墙**
- 内核 WireGuard（`wg0.conf`）、SOCKS5 和 HTTP 代理配置，带严格的 IPv4 + IPv6 Kill Switch，且无需占用 Android 的 VPN 槽位。
- Scan Live 会查找可用的公共代理，并替换掉已离线的代理；代理卡片会显示它是否有响应、速度，并提供 **Check now** 按钮。
- 如果你自己的 WireGuard 服务器不再响应，IHateAds 会重连一次，然后关闭 VPN，让网络保持可用（开启 Kill Switch 时，流量仍保持拦截）。
- 包含/排除式分流，支持工作资料和应用分身。
- 按应用防火墙（Wi-Fi / 移动数据 / 两者、仅漫游时、本地网络、按计划，以及新应用一开始就被拦截）、游戏绕过（Gaming Bypass）以及完整的应用绕过列表。可按域名或应用设置 SNI/DPI 绕过规则。
- **Focus mode**（Apps → Firewall）：让你标记的应用断网 30 分钟、1 小时或 2 小时，或在设定的时段断网。到时自动结束；点 **Stop** 可提前结束。

**5G 与双卡热点**
- 热点设备可在网络层拦截广告、跟踪器、弹出式广告和大部分 Cookie 横幅，设备上无需安装任何东西。
- 网络或 SIM 卡切换后快速恢复，自动清除失效的套接字和 DNS。
- IPv4 + IPv6 MSS 钳制，热点上的视频播放不会卡顿。

**和谐共处的 CA 信任**
- 为 Conscrypt APEX 和用户 CA 存储提供零重启 CA 信任，并妥善处理证书透明度（Certificate Transparency）。
- 在 **Settings → Protection → Certificates** 中可将任意 CA 证书设为系统信任：上传或粘贴 PEM、DER、CRT / CER、P7B / P7C、P12 / PFX 或 Android `<hash>.0` 文件，或开启 **Trust user certificates**，信任 Android 设置中已安装的全部证书。无需其他模块。
- 你安装的其他 CA 证书不受影响；停用和卸载只会移除 IHateAds 添加的内容。
- 只想用 DNS？关闭 Root CA 即可（参见[常见问题](#faq)）。

</details>

## <a name="compare"></a>对比

这八项 IHateAds 全都能做到，基于 MIT 协议免费提供。下面是 hosts 文件拦截器、基于 VPN 的应用和私人 DNS 的对比情况。

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="对比图：IHateAds 具备全部八项能力。AdAway、AdGuard 和私人 DNS 各自缺少若干项，或存在限制。完整表格见下方文字版。">
</picture>

<details>
<summary><b>对比的文字版</b></summary>

| 能力 | IHateAds | AdAway（hosts，root） | AdGuard（Android 应用） | 私人 DNS（系统内置） |
| :--- | :---: | :---: | :---: | :---: |
| 安装和更新无需重启 | ✅ 是，约 2 秒 | ⚠️ 可能需要重启 | ✅ 是 | ✅ 是 |
| 不占用 VPN 槽位 | ✅ 是 | ✅ 是 | ⚠️ 取决于模式；root 代理模式可避开 VPN | ✅ 是 |
| 为热点设备拦截广告、跟踪器和弹窗 | ✅ 是，还包括大部分 Cookie 横幅 | ⚠️ 部分 | ❌ 否 | ❌ 否 |
| 页面内元素隐藏、Cookie 和 YouTube 过滤 | ✅ 是 | ❌ 否 | ✅ 是，付费 | ❌ 否 |
| 按应用的 Wi-Fi / 移动数据防火墙 | ✅ 是 | ❌ 否 | ✅ 是，付费 | ❌ 否 |
| 实时按应用 DNS 日志，一键允许/拦截 | ✅ 是 | ❌ 否 | ✅ 是 | ⚠️ 无应用标识 |
| Root WireGuard、代理和 DPI 绕过 | ✅ 是 | ❌ 否 | ❌ 否 | ❌ 否 |
| 开源且免费 | ✅ 是，MIT | ✅ 是 | ❌ 否 | ⚠️ 托管服务 |

<sub>AdAway = root 模式下的 hosts 文件拦截 · AdGuard = Android 应用 · 私人 DNS = Android 的内置设置。</sub>

</details>

<details>
<summary><b>一句话对比</b></summary>

- **对比 AdAway（root）**：安装或更新无需重启，可为热点设备拦截广告、跟踪器和弹窗，另有 HTTPS 元素隐藏过滤、按应用防火墙和实时按应用 DNS 日志。
- **对比 AdGuard（应用）**：按应用防火墙和页面内 HTTPS 过滤在这里免费且开源（在 AdGuard 中需付费），另外还能为热点设备拦截广告、跟踪器和弹窗，并提供 root WireGuard。
- **对比私人 DNS**：按应用拦截并提供标注应用的日志，可在页面内过滤，还增加了防火墙和热点设备拦截。

</details>

## <a name="webui"></a>WebUI

四套截然不同的设计，而不只是换个强调色，在 **Settings → Appearance** 中一键切换。适配 AMOLED，支持 **16 种语言**，完整支持 RTL。

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="首页：防护状态、拦截比例和最近 24 小时"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="过滤列表：DNS 列表及其规则数和上次更新时间"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="实时 DNS 日志：每条查询及其应用、已拦截或已放行，一键放行或拦截"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="设置：DNS 服务器、HTTPS 过滤、证书和隐私"></picture>
</div>

<div align="center"><sub>首页 · 过滤列表 · 实时查询日志 · 设置，Swiss OLED 主题（浅色或深色，跟随你的 GitHub 主题）。示例数据。</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="以色块展示的四款 WebUI 主题：Spatial Glass、Swiss OLED、Material Expressive 和 Aurora Alive。"></div>

<sub>色块均采用 WebUI 中各主题自身的配色。标签页：<b>首页</b> · <b>过滤</b> · <b>应用</b> · <b>日志</b> · <b>设置</b></sub>

<details>
<summary><b>4 款主题与 16 种语言</b></summary>

- **Spatial Glass**（默认）：分栏式主卡片、半透明玻璃质感界面、悬浮胶囊式底栏。
- **Swiss OLED**：浅色或纯 `#000` 深色（默认跟随手机，也可选择**浅色** / **深色**），配有动画防护表盘、可交互的每小时图表、首页上常用设置的快捷入口，以及以浮动弹窗打开的设置。
- **Material Expressive**：Material 3 色调容器，搭配可变形的电源按钮。
- **Aurora Alive**：动态氛围主卡片，配有环绕式状态标签。

语言（自动检测）：English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>技术原理

单个 Rust 二进制文件（`ihateadsd`）运行在 iptables / ip6tables 规则之后，因此从不需要占用 Android 的 VPN 槽位。看门狗（`supervise.sh`）会在它意外停止时自动放行。

<details>
<summary><b>架构图</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="应用和热点设备经由 iptables 规则（不占用 VPN 槽位）进入 ihateadsd Rust 守护进程，由它运行 DNS（DoH/DoT）、为选择加入的应用提供 HTTPS 过滤以及 WireGuard/代理，带来干净的网络。守护进程停止时，看门狗会自动放行。">
</picture>

</details>

<details>
<summary><b>安全性与从源码构建</b></summary>

- 采用内存安全的 **Rust** 编写，拥有 290 多项自动化 Rust 测试以及 JS 和 shell 测试，并通过 **4-ABI GitHub Actions CI**（`arm64-v8a`、`armeabi-v7a`、`x86_64`、`x86`）构建。
- 每个版本都会发布**经 Ed25519 签名的 `SHA256SUMS.txt`**，应用内更新程序会在安装前进行校验。
- 日志仅保存在内存中。设置保存在 `/data/adb/ihateads/`，卸载时会自动备份。
- CA 移除是非破坏性的：停用或卸载时，你安装的其他 CA 证书都会保留。

模块 ZIP 仅从本仓库构建（Rust 守护进程位于 `src/`，脚本和 WebUI 位于 `module/`）。权威构建流程见 [`.github/workflows/release.yml`](../.github/workflows/release.yml)；本地构建方法如下：

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` 会从 `target/release/ihateadsd` 打包一个仅含 arm64 单架构的 ZIP。

</details>

## <a name="faq"></a>常见问题

<details>
<summary><b>它会不会让我断网？</b></summary>

不会。看门狗（`supervise.sh`）会监控守护进程，一旦有任何组件停止就自动放行：重定向规则被清除，你的网络照常工作。

</details>

<details>
<summary><b>银行应用、游戏、CAPTCHA 或视频通话会受影响吗？</b></summary>

不会。银行、支付、政府和 CAPTCHA 相关域名绝不会被截获。开启隐私护盾时，视频通话（Google Meet、Discord、WhatsApp Web）照常可用。可以把游戏加入 **Gaming Bypass**，或把任意应用加入 **Bypass** 列表，使其流量不经过滤。

</details>

<details>
<summary><b>我在用私人 DNS 或其他 VPN 应用，能一起使用吗？</b></summary>

可以。IHateAds 从不占用 Android 的 VPN 槽位，因此任何 VPN 应用都能与它同时运行。如果私人 DNS 设置为自定义主机名，Android 会绕过本地 DNS（网络仍可正常使用）；要获得完整的 DNS 广告拦截，请将私人 DNS 设为 **Off** 或 **Automatic**。使用其他 VPN 应用的应用，其 DNS 查询默认发往该 VPN 自己的 DNS 服务器；如需同样过滤，请开启 **Settings → Advanced settings → DNS → Filter DNS inside other VPNs**（#34）。如果某个 VPN 应用连接很慢，请把它加到 **Apps → Bypass / VPN**：它自己的 DNS 查询会直接发往网络。 该开关作用于隧道内应用的系统 DNS。自带 DNS 解析器的 VPN 应用（例如 fake-IP）会自行应答这些查询；如需过滤，请把该应用的上游 DNS 设为 `127.0.0.1:15353`（开关开启期间对 VPN 应用开放；查询记录在该 VPN 应用名下）(#36)。

</details>

<details>
<summary><b>它能为连接到我热点的设备拦截广告吗？</b></summary>

能。连接你热点的笔记本电脑、平板和智能电视可在网络层拦截广告、跟踪器、弹出式广告和大部分 Cookie 横幅，设备上无需安装任何东西，此外还有 IPv4 + IPv6 MSS 钳制和双卡切换快速恢复。页面内清理（例如隐藏空白广告位和过滤 YouTube）仅适用于手机本身的应用。自带硬编码“安全 DNS”的设备会绕过手机的 DNS。

</details>

<details>
<summary><b>它支持 Android 14–17+ 吗？我的其他 CA 证书会怎样？</b></summary>

支持。它同时处理 Conscrypt APEX（`/apex/com.android.conscrypt/cacerts`）和用户 CA 存储（用于 Chrome 158+ 根证书存储），且无需重启。IHateAds 在安装、更新、停用或卸载时，都不会改动你安装的其他 CA 证书。

</details>

<details>
<summary><b>能让应用信任我自己的 CA 证书吗（用于调试代理、家庭服务器或工作）？</b></summary>

可以，而且无需额外模块。打开 **Settings → Protection → Certificates**：

- **Add certificate**：上传或粘贴 PEM、DER、CRT / CER、P7B / P7C、P12 / PFX（会要求输入密码）或 Android `<hash>.0` 文件。IHateAds 会对其进行检查，显示其主体、颁发者、有效期和 SHA-256 指纹，并将其写入系统存储（Android 14+ 上为 Conscrypt APEX，更早版本为 `/system/etc/security/cacerts`），无需重启。未标记为 CA 的证书会显示警告，由你决定是否继续。
- **Trust user certificates**：同时信任你在 Android 设置中安装的每一个 CA（涵盖所有用户和工作资料），并在你于该处添加或移除证书时同步更新。

请只添加你信任的证书：受信任的 CA 能够读取其所用于的 HTTPS 流量。移除证书、关闭该设置、停用或卸载 IHateAds，都只会移除 IHateAds 添加的内容；你在 Android 设置中的证书永远不会被更改。

</details>

<details>
<summary><b>我只想要 DNS 过滤，可以不装 Root CA 吗？</b></summary>

可以。关闭 **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System**（配置项 `"system_ca_trust": false`）。此后无论是开机时还是更新后，IHateAds 都不会把它的 CA 注入系统、Conscrypt 或用户存储，不挂载任何 `tmpfs`，也不触碰证书透明度。在运行中关闭此项会移除 IHateAds 添加的内容（其他模块的 CA 保持不变）。HTTPS 过滤将暂停；DNS 过滤、防火墙、热点和 WireGuard 照常工作。若想在首次启动前就选择退出，请创建文件 `/data/adb/ihateads/disable_ca`。

</details>

<details>
<summary><b>它上架 KernelSU Modules 或 MMRL 了吗？</b></summary>

还没有。上架 [KernelSU Modules](https://modules.kernelsu.org) 目录和 [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo)（可在 MMRL 中浏览）已在计划中（[#18](https://github.com/ash-iir/ihateads/issues/18)）。在此之前，请从 [Releases](https://github.com/ash-iir/ihateads/releases/latest) 安装 ZIP。

</details>

## <a name="troubleshooting"></a>故障排除

- **网站或应用异常。** 在 **日志** 中找到被拦截的条目并点 **放行**。如果只是某个网站在已过滤的浏览器中异常，把它加到 **设置 → 防护 → HTTPS 过滤与绕过 → 绕过的域名**。如果某个应用在开启 HTTPS 过滤后异常，在 **应用 → HTTPS** 中关闭它并点 **保存应用**；想让某个应用完全不被过滤，把它加到 **应用 → 绕过 / VPN**。
- **仍然有广告。** 确认防护已开启（**首页**），并点模块的 **Action** 按钮更新过滤列表。如果 Android 的私人 DNS 设成了主机名，请改为 **关闭** 或 **自动**。
- **Magisk 上没有 WebUI 按钮。** 点模块的 **Action** 按钮：它会更新列表并在浏览器中打开 WebUI。KsuWebUI 和 MMRL 也可以。如果 WebUI 提示已锁定，请从 root 管理器重新打开。
- **只要 DNS 拦截。** 关闭 **设置 → 防护 → HTTPS 过滤与绕过 → 在系统中安装根证书**：不会安装任何证书，HTTPS 过滤暂停（见[常见问题](#faq)）。
- **日志。** IHateAds 不写日志文件，日志只保存在内存中。**日志** 显示每条查询及其应用。页面出问题时，**设置 → 高级设置 → 调试** 会记录被过滤的请求（**保存 HAR 文件** 把文件存到 Download）和每个页面的日志。
- **报告问题。** 请[提交错误报告](https://github.com/ash-iir/ihateads/issues/new/choose)，写明手机、Android 版本、root 管理器和 IHateAds 版本。附上 HAR 文件或 **日志** 截图会很有帮助；请先删除个人信息。等待期间关闭防护，网络仍可正常使用。

## <a name="uninstall"></a>卸载

在 root 管理器（**模块**）中移除 IHateAds。清理会在管理器移除模块时运行，大多数管理器是在下次重启时。

**会移除：**
- 重定向和防火墙规则（iptables / ip6tables）、WireGuard 接口及其路由；
- IHateAds Root CA 以及你通过 IHateAds 添加的 CA 证书，从系统和用户证书库中移除（其他 CA 证书保留）；Certificate Transparency 恢复默认；
- 数据目录 `/data/adb/ihateads/`（设置、已下载的列表、统计）。

**会保留：**
- 一个备份 `/data/adb/ihateads-backup-<日期>.tar.gz`（仅 root 可读）：设置和自定义规则、WireGuard 配置（含密钥）、用户脚本、你自己的 CA 证书和 IHateAds Root CA。重新安装 IHateAds 后，首次启动时自动恢复。只保留最新的一个备份，超过 30 天的备份会被删除而不会恢复。
- 如果无法写入该备份，你的设置会保留在 `/data/adb/ihateads/`（只删除列表和运行时文件）。

要彻底删除，请同时删除备份：`su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`。

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>使用 Rust 构建 · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">更新日志</a> · <a href="https://github.com/ash-iir/ihateads/issues">报告问题</a><br>如果 IHateAds 让你的手机更清爽，点一个 ⭐ 能帮助更多人发现它。</sub></div>
