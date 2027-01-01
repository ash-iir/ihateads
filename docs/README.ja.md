<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <b>日本語</b> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds：Android 向け root 広告ブロッカー。再起動不要、VPN スロットを使わず、テザリング先でも広告をブロック。">
</picture>

<p><b>hosts ファイルだけでは終わらない Android 広告ブロッカー。</b><br>
KernelSU・Magisk・APatch 向けの root モジュールです。DNS フィルタリングとページ内 HTTPS フィルタリング、アプリごとのファイアウォール、テザリング接続機器へのネットワークレベルのブロックを、ひとつの Rust デーモンで実現します。VPN スロットは空いたままです。</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="最新の IHateAds ZIP をダウンロード"></a>

<sub>すべての端末に対応する 1 つの ZIP · Android 10–17+ · 署名・検証済みのアップデート · <a href="https://github.com/ash-iir/ihateads/releases">すべてのリリース</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[インストール](#install) · [機能](#features) · [比較](#compare) · [FAQ](#faq) · [トラブルシューティング](#troubleshooting) · [アンインストール](#uninstall)

</div>

## <a name="install"></a>インストール

**Android 10–17+** で、**KernelSU**・**APatch**・**Magisk** のいずれかにより root 化された端末が必要です。

1. [Releases](https://github.com/ash-iir/ihateads/releases/latest) から `ihateads-…-universal.zip`（arm64-v8a、armeabi-v7a、x86_64、x86）をダウンロードします。
2. root マネージャーで **Modules → Install from storage** を開き、ZIP を選択します。
3. これで完了です。**再起動なし**で、約 2 秒後に保護が始まります。

**WebUI を開く：** KernelSU または APatch で、IHateAds の横にある **WebUI** をタップします。Magisk の場合は KsuWebUI か MMRL を使います。

<a name="verify"></a>
<details>
<summary><b>ダウンロードの検証（任意）</b></summary>

各リリースには `SHA256SUMS.txt` とその Ed25519 署名 `SHA256SUMS.txt.sig` があります。両方を ZIP と同じ場所に置いて実行します：

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

`ihateads-v…-universal.zip: OK` と `Signature Verified Successfully` が表示されれば OK です（OpenSSL 3.0 以降が必要）。アプリ内のアップデーターも、更新をインストールする前に同じ検証を行います。

</details>

## <a name="features"></a>機能

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>スマホでもテザリングでも広告なし。</b> 端末上のすべてのアプリに加え、接続を共有しているノート PC やテレビにも効きます。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>すっきりした Web と YouTube。</b> YouTube 広告、Cookie バナー、ポップアップ、広告ブロック対策の壁を取り除きます。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>タップで何でも非表示に。</b> しつこいバナーをページ上で選ぶだけで、二度と表示されません。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>各アプリの通信先がひと目でわかる。</b> アプリごとのリアルタイム DNS ログからワンタップで許可・ブロックでき、アプリごとのファイアウォールも備えています。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>VPN スロットを使わない WireGuard。</b> カーネル WireGuard、プロキシ、Kill Switch を搭載。ほかの VPN アプリもそのまま使えます。</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>フェイルオープン設計で、通信が遮断されることはありません。</b> 何かが停止してもルールは解除され、ログは RAM 上にのみ保持されます。</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="スマホがテレビ、ノート PC、タブレットとテザリングを共有しています。IHateAds は各機器に何もインストールすることなく、広告、トラッカー、ポップアップ広告、ほとんどの Cookie バナーをネットワークレベルでブロックします。">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>すべての機能</b></summary>

**暗号化 DNS エンジン（DoH / DoT / IPv6）**
- DoH・DoT のコネクションプーリングに対応した LRU キャッシュ。Wi-Fi / モバイル / デュアル SIM の切り替え時に自動でフラッシュされます。
- 4 つのブロックモード：`Null IP (0.0.0.0)`、`NXDOMAIN`、`NODATA`、`REFUSED`。
- DNS 速度テスト、DNS リークテスト（WireGuard がオンのときは、IPv6 通信がトンネルを迂回している場合にも警告します）、DNS リバインディング保護を内蔵し、SafeSearch（Google、YouTube、Bing、DuckDuckGo）も任意で利用できます。
- **Trusted Wi-Fi**：自分の Wi-Fi ネットワークでは、選んだ保護機能（DNS ブロック、HTTPS フィルタリング、ファイアウォール、VPN）を一時停止します。ネットワークを離れると自動で元に戻ります。
- **Settings → Advanced settings**：ブロックを記憶する期間、独自のブロック用アドレス、ブートストラップ DNS、Wi-Fi 自体の DNS に送る名前（ルーター、イントラネット）、Encrypted Client Hello の非表示、新しい DNS サーバーを保存する前のテスト、追加の HTTPS ポート、フィルタリングしない IP 範囲、QUIC の使用を許可するアプリを設定できます。Debug タブでは、フィルタリングした通信の HAR ファイルと、ページごとのスクリプトレット・エラー・非表示にした要素のログを記録できます。
- **Phone maker trackers**：Xiaomi、Samsung、OPPO、Realme、OnePlus、Huawei、Honor、vivo、iQOO の端末では、Filters にカードが表示され、端末に組み込まれたトラッカーをワンタップでブロックできます。
- HaGeZi、OISD、AdGuard、StevenBlack、Peter Lowe の厳選 DNS リストを、設定したスケジュール（6 時間ごと〜7 日ごと、既定は 24 時間。時刻指定や Wi-Fi 接続時のみも選択可）で自動更新、または手動で更新します。

**選択型 HTTPS フィルタリング**
- 指定したブラウザーとアプリにのみ適用されます（Chrome、DuckDuckGo、Brave は自動設定。Firefox/Gecko は既定で対象外）。銀行、決済、動画ストリーム、ダウンロードは常にそのまま通過します。
- フィルター対象のブラウザー向けフィルターエンジン（adblock-rust）：Web フィルターリスト（quick fixes・unbreak・privacy・badware を含む uBlock フィルター、EasyList、EasyPrivacy、Fanboy、URLhaus、Brave のリスト、地域別リスト）に基づくネットワークルール、コスメティックフィルター、スクリプトレットを適用します。YouTube 広告、Cookie 同意バナー、トラッカーへのリクエストを取り除きます。スクリプトレットライブラリは、フィルターリストと同様に実行時にダウンロードされます。
- 広告ブロック対策の壁も非表示にし、空になった広告枠を詰めて表示します。
- **Auto-reject cookie banners**（Filters → Shields、既定でオン）：Cookie のポップアップに **Reject all** または **Only necessary** で応答するため、サイトは拒否したことを記憶します。同意ボタンを押すことも、別のページを開くこともありません。
- **Scam warning page**（Filters → Shields、既定でオン）：フィルター対象のブラウザーが、セキュリティリストで詐欺・フィッシングとされるサイトを開くと、接続エラーではなく分かりやすい警告ページを表示します。**Close tab**（Chrome）、**Go back**、**Continue anyway**（1 時間許可）、**Add to allow list** を選べます。そのサイト自体には一切接続しません。オンにしているセキュリティリストを使います（既定は uBO Badware Risks。HaGeZi TIF と Badware Hoster はオンにしたとき）。
- ページ内要素ピッカー：バナーをタップすれば、ずっと非表示にできます。**Parent** と **Child** で選択範囲を細かく調整できます。
- 独自の UserScript を標準の `GM_*` スクリプト API で実行できます: スクリプトストアからワンタップでインストール（先に要求内容を表示）、スクリプトの `@connect` ホストに限ったクロスサイト通信、メニューコマンド、Download フォルダーへのダウンロード、更新チェック、最近のエラー表示、そしてスクリプトごとのオプション（指定サイトでオフ、モバイル版 `m.` サイトでも実行、対象サイトをデスクトップ版で表示）。
- CAPTCHA（Cloudflare Turnstile、hCaptcha、reCAPTCHA）、ログイン/OAuth ダイアログ、検索バーには手を加えません。

**Privacy Shield**
- リクエストが端末から送信される前に、トラッキングパラメーター（`utm_*`、`fbclid`、`gclid`、`si`、`igsh` など）を除去します。
- **Clean links**：アドレスバー、長押ししてコピーしたリンク、サイト自身の **Copy link** や **Share** ボタンからも、クリーンなリンクが得られます。
- **Privacy report**（Home → Statistics）：ブロックした広告とトラッカーの数、ブロックしたサーバーの所在地をまとめた、そのまま共有できる画像です。端末上で作成され、含まれるのは数値だけです。アプリ名はオンにした場合にのみ表示されます。
- WebRTC によるローカル IP の漏えいをブロックしつつ、Google Meet、Discord、WhatsApp Web の通話は引き続き利用できます。
- Global Privacy Control（GPC）ヘッダーを送信し、バッテリー情報によるフィンガープリンティングを防ぎます。

**WireGuard、プロキシ、ファイアウォール**
- カーネル WireGuard（`wg0.conf`）、SOCKS5・HTTP プロキシプロファイルに、IPv4 + IPv6 対応の厳格な Kill Switch を組み合わせ、Android の VPN スロットを使わずに動作します。
- Scan Live が利用可能な公開プロキシを見つけ、オフラインになったものを自動で入れ替えます。プロキシのカードには、応答の有無、速度、**Check now** ボタンが表示されます。
- 自分の WireGuard サーバーが応答しなくなると、IHateAds は一度だけ再接続し、その後 VPN をオフにしてインターネットを使える状態に保ちます（Kill Switch がオンのときは、通信はブロックされたままです）。
- 包含/除外方式のスプリットトンネリングに対応し、仕事用プロファイルとクローンアプリもサポートします。
- アプリごとのファイアウォール（Wi-Fi / モバイル / 両方、ローミング時のみ、ローカルネットワーク、スケジュール、新しいアプリを最初からブロック）、Gaming Bypass、完全な App Bypass リスト。ドメインまたはアプリごとの SNI/DPI 回避ルールも設定できます。
- **Focus mode**（Apps → Firewall）：指定したアプリのインターネット接続を 30 分、1 時間、2 時間、または決まった時間帯に遮断します。自動で終了し、**Stop** で早めに終えることもできます。

**5G・デュアル SIM テザリング**
- テザリング接続機器では、何もインストールすることなく、広告、トラッカー、ポップアップ広告、ほとんどの Cookie バナーがネットワークレベルでブロックされます。
- ネットワークや SIM の切り替え後は高速復旧機能が働き、古いソケットと DNS を自動でフラッシュします。
- IPv4 + IPv6 の MSS クランプにより、テザリング経由の動画ストリーミングが止まりません。

**ほかと共存できる CA 信頼設定**
- Conscrypt APEX とユーザー CA ストアに対して再起動不要で CA を信頼させ、Certificate Transparency にも対応します。
- **Settings → Protection → Certificates** から、任意の CA 証明書をシステムで信頼させられます。PEM、DER、CRT / CER、P7B / P7C、P12 / PFX、または Android の `<hash>.0` ファイルをアップロードまたは貼り付けるか、**Trust user certificates** をオンにして Android の設定にインストール済みのものをすべて信頼させます。ほかのモジュールは必要ありません。
- ご自身でインストールしたほかの CA 証明書には一切触れません。無効化やアンインストールで削除されるのは、IHateAds が追加したものだけです。
- DNS だけを使いたい場合は、Root CA をオフにしてください（[FAQ](#faq) を参照）。

</details>

## <a name="compare"></a>比較

IHateAds は 8 項目すべてに対応し、MIT ライセンスで無料です。hosts ファイル型ブロッカー、VPN 型アプリ、プライベート DNS との比較は以下のとおりです。

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="比較表：IHateAds は 8 つの機能すべてを備えています。AdAway、AdGuard、プライベート DNS は、それぞれいくつかの機能が欠けているか、制約があります。完全な表は下のテキスト版にあります。">
</picture>

<details>
<summary><b>比較表（テキスト版）</b></summary>

| 機能 | IHateAds | AdAway（hosts、root） | AdGuard（Android アプリ） | プライベート DNS（標準搭載） |
| :--- | :---: | :---: | :---: | :---: |
| 再起動なしでインストール・更新 | ✅ はい、約 2 秒 | ⚠️ 再起動が必要な場合あり | ✅ はい | ✅ はい |
| VPN スロットを空けたまま使える | ✅ はい | ✅ はい | ⚠️ モードによる。root プロキシモードなら VPN 不使用 | ✅ はい |
| テザリング接続機器の広告・トラッカー・ポップアップをブロック | ✅ はい、ほとんどの Cookie バナーも | ⚠️ 一部のみ | ❌ いいえ | ❌ いいえ |
| ページ内のコスメティック・Cookie・YouTube フィルタリング | ✅ はい | ❌ いいえ | ✅ はい（有料） | ❌ いいえ |
| アプリごとの Wi-Fi / モバイル ファイアウォール | ✅ はい | ❌ いいえ | ✅ はい（有料） | ❌ いいえ |
| アプリごとのリアルタイム DNS ログ、ワンタップで許可/ブロック | ✅ はい | ❌ いいえ | ✅ はい | ⚠️ アプリの識別なし |
| root WireGuard、プロキシ、DPI 回避 | ✅ はい | ❌ いいえ | ❌ いいえ | ❌ いいえ |
| オープンソースかつ無料 | ✅ はい、MIT | ✅ はい | ❌ いいえ | ⚠️ ホスト型サービス |

<sub>AdAway = root モードでの hosts ファイルによるブロック · AdGuard = Android アプリ版 · プライベート DNS = Android 標準の設定。</sub>

</details>

<details>
<summary><b>ひとことで比較</b></summary>

- **AdAway（root）との違い：** インストールや更新に再起動が不要で、テザリング接続機器の広告・トラッカー・ポップアップもブロック。さらに HTTPS コスメティックフィルタリング、アプリごとのファイアウォール、アプリごとのリアルタイム DNS ログを備えています。
- **AdGuard（アプリ）との違い：** アプリごとのファイアウォールとページ内 HTTPS フィルタリングを無料・オープンソースで提供（AdGuard では有料）。さらにテザリング接続機器の広告・トラッカー・ポップアップのブロックと root WireGuard も備えています。
- **プライベート DNS との違い：** アプリ名付きのログでアプリごとにブロックし、ページ内までフィルタリング。さらにファイアウォールとテザリング接続機器のブロックも加わります。

</details>

## <a name="webui"></a>WebUI

アクセントカラーの違いにとどまらない 4 つの独立したデザインを、**Settings → Appearance** からワンタップで切り替えられます。AMOLED に最適化され、完全な RTL 対応の **16 言語**で利用できます。

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="ホーム：保護の状態、ブロック率、直近 24 時間"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="フィルターリスト：ルール数と最終更新つきの DNS リスト"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="ライブ DNS ログ：各クエリとそのアプリ、ブロックか許可か、ワンタップで許可またはブロック"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="設定：DNS サーバー、HTTPS フィルタリング、証明書、プライバシー"></picture>
</div>

<div align="center"><sub>ホーム · フィルターリスト · ライブ クエリログ · 設定（Swiss OLED テーマ、GitHub のテーマに合わせてライトまたはダーク）。サンプルデータです。</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="WebUI の 4 つのテーマのカラースウォッチ：Spatial Glass、Swiss OLED、Material Expressive、Aurora Alive。"></div>

<sub>スウォッチには、WebUI の各テーマ固有の色を使用しています。タブ：<b>ホーム</b> · <b>フィルター</b> · <b>アプリ</b> · <b>ログ</b> · <b>設定</b></sub>

<details>
<summary><b>4 つのテーマと 16 の言語</b></summary>

- **Spatial Glass**（既定）：分割型ヒーローカード、半透明のガラス調サーフェス、フローティングするピル型ドック。
- **Swiss OLED**：ライト、または純黒 `#000` のダーク（標準ではスマホの設定に従い、**ライト** / **ダーク** も選べます）に、アニメーションする保護ダイヤル、操作できる時間別グラフ、お気に入りの設定へのホームのショートカット、フローティングのポップアップで開く設定を備えています。
- **Material Expressive**：Material 3 のトーナルコンテナーと、形が変化する電源ボタン。
- **Aurora Alive**：アニメーションするアンビエントなヒーロー部と、周回するステータスチップ。

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>内部の仕組み

ひとつの Rust バイナリ（`ihateadsd`）が iptables / ip6tables ルールの背後で動作するため、Android の VPN スロットを必要としません。万一停止した場合は、ウォッチドッグ（`supervise.sh`）がフェイルオープンで通信を維持します。

<details>
<summary><b>アーキテクチャ図</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="アプリとテザリング接続機器の通信は、iptables ルール（VPN スロット不使用）を経由して Rust デーモン ihateadsd に届きます。ihateadsd は DNS（DoH/DoT）、オプトインしたアプリ向けの HTTPS フィルタリング、WireGuard/プロキシを担い、クリーンなインターネットを提供します。デーモンが停止した場合は、ウォッチドッグがフェイルオープンで通信を維持します。">
</picture>

</details>

<details>
<summary><b>セキュリティとソースからのビルド</b></summary>

- メモリ安全な **Rust** で書かれており、290 件以上の自動 Rust テストと JS・シェルのテスト、**4 ABI 対応の GitHub Actions CI**（`arm64-v8a`、`armeabi-v7a`、`x86_64`、`x86`）を備えています。
- 各リリースでは **Ed25519 で署名された `SHA256SUMS.txt`** を公開しており、アプリ内アップデーターはインストール前にこれを検証します。
- ログは RAM 上にのみ保持されます。設定は `/data/adb/ihateads/` に保存され、アンインストール時に自動でバックアップされます。
- CA の削除は非破壊的です。ご自身でインストールしたほかの CA 証明書は、無効化やアンインストールの際もそのまま残ります。

モジュール ZIP は、このリポジトリのみからビルドされます（Rust デーモンは `src/`、スクリプトと WebUI は `module/`）。正式な手順は [`.github/workflows/release.yml`](../.github/workflows/release.yml) です。ローカルでは次のとおりです。

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` は、`target/release/ihateadsd` から arm64 単一アーキテクチャの ZIP を作成します。

</details>

## <a name="faq"></a>FAQ

<details>
<summary><b>インターネットが切断されることはありますか？</b></summary>

ありません。ウォッチドッグ（`supervise.sh`）がデーモンを監視しており、何かが停止した場合はフェイルオープンで動作します。リダイレクトルールが解除され、インターネットは通常どおり使い続けられます。

</details>

<details>
<summary><b>銀行アプリ、ゲーム、CAPTCHA、ビデオ通話が動かなくなることはありますか？</b></summary>

ありません。銀行、決済、行政機関、CAPTCHA のドメインは一切傍受されません。ビデオ通話（Google Meet、Discord、WhatsApp Web）は Privacy Shield をオンにしたままでも使えます。ゲームは **Gaming Bypass** に追加するか、任意のアプリを **Bypass** リストに入れれば、その通信はフィルタリングされません。

</details>

<details>
<summary><b>プライベート DNS やほかの VPN アプリを使っています。併用できますか？</b></summary>

はい。IHateAds は Android の VPN スロットを一切使わないため、どの VPN アプリとも併用できます。プライベート DNS にカスタムのホスト名を設定している場合、Android はローカル DNS を経由しません（インターネットは引き続き使えます）。DNS による広告ブロックを完全に機能させるには、プライベート DNS を **Off** または **Automatic** に設定してください。他の VPN アプリを使うアプリの DNS 問い合わせは、既定ではその VPN の DNS サーバーに送られます。これもフィルターするには **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** をオンにしてください（#34）。VPN アプリの接続に時間がかかる場合は、**Apps → Bypass / VPN** に追加してください。そのアプリ自身の DNS 問い合わせがネットワークへ直接送られます。 このスイッチの対象はトンネル内アプリのシステム DNS です。独自の DNS リゾルバーを持つ VPN アプリ（fake-IP など）はその問い合わせに自分で応答します。フィルタリングするには、そのアプリの上流 DNS を `127.0.0.1:15353` に設定してください（スイッチがオンの間は VPN アプリに開放され、問い合わせは VPN アプリとしてログに記録されます）(#36)。

</details>

<details>
<summary><b>テザリングに接続した機器でも広告をブロックできますか？</b></summary>

はい。テザリングに接続したノート PC、タブレット、スマートテレビでは、何もインストールすることなく、広告、トラッカー、ポップアップ広告、ほとんどの Cookie バナーがネットワークレベルでブロックされます。さらに IPv4 + IPv6 の MSS クランプと、デュアル SIM 切り替え時の高速復旧にも対応しています。空の広告枠の非表示や YouTube のフィルタリングといったページ内のクリーンアップは、端末本体のアプリのみが対象です。独自の「セキュア DNS」がハードコードされている機器は、端末の DNS を経由しません。

</details>

<details>
<summary><b>Android 14–17+ で動作しますか？ ほかの CA 証明書はどうなりますか？</b></summary>

はい。Conscrypt APEX（`/apex/com.android.conscrypt/cacerts`）とユーザー CA ストア（Chrome 158+ の Root Store 向け）の両方に、再起動なしで対応しています。IHateAds のインストール、更新、無効化、アンインストールの際も、ご自身でインストールしたほかの CA 証明書には一切触れません。

</details>

<details>
<summary><b>自分の CA 証明書をアプリに信頼させられますか？（デバッグ用プロキシ、自宅サーバー、仕事用など）</b></summary>

はい。追加のモジュールは必要ありません。**Settings → Protection → Certificates** を開きます。

- **Add certificate**：PEM、DER、CRT / CER、P7B / P7C、P12 / PFX（パスワードの入力を求められます）、または Android の `<hash>.0` ファイルをアップロードするか貼り付けます。IHateAds が証明書を検証し、サブジェクト、発行者、有効期限、SHA-256 フィンガープリントを表示したうえで、再起動なしでシステムストア（Android 14+ では Conscrypt APEX、それ以前は `/system/etc/security/cacerts`）に追加します。CA として指定されていない証明書には警告が表示され、追加するかどうかはご自身で判断できます。
- **Trust user certificates**：Android の設定でインストールしたすべての CA（全ユーザーおよび仕事用プロファイル）も信頼させ、そこでの追加や削除にも自動で追従します。

追加するのは信頼できる証明書だけにしてください。信頼された CA は、それが使われる HTTPS 通信を読み取ることができます。証明書の削除、この設定のオフ、IHateAds の無効化やアンインストールで取り除かれるのは、IHateAds が追加したものだけです。Android の設定にある証明書が変更されることはありません。

</details>

<details>
<summary><b>DNS フィルタリングだけを使いたいです。Root CA を使わずに済みますか？</b></summary>

はい。**Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** をオフにしてください（設定キー `"system_ca_trust": false`）。これにより IHateAds は、起動時もアップデート後も、システム・Conscrypt・ユーザーのいずれのストアにも自身の CA を挿入せず、`tmpfs` もマウントせず、Certificate Transparency にも手を加えません。動作中にオフにすると、IHateAds が追加したものが削除されます（ほかのモジュールの CA は残ります）。HTTPS フィルタリングは一時停止しますが、DNS フィルタリング、ファイアウォール、テザリング、WireGuard は引き続き動作します。初回起動前から無効にしておくには、`/data/adb/ihateads/disable_ca` ファイルを作成してください。

</details>

<details>
<summary><b>KernelSU Modules や MMRL で入手できますか？</b></summary>

まだです。[KernelSU Modules](https://modules.kernelsu.org) カタログと [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo)（MMRL で閲覧可能）への掲載を予定しています（[#18](https://github.com/ash-iir/ihateads/issues/18)）。それまでは、[Releases](https://github.com/ash-iir/ihateads/releases/latest) から ZIP をインストールしてください。

</details>

## <a name="troubleshooting"></a>トラブルシューティング

- **サイトやアプリが正しく動かない。** **ログ** でブロックされた項目を探し、**許可** をタップします。フィルタリング中のブラウザーで特定のサイトだけ動かない場合は、**設定 → 保護 → HTTPS フィルタリングとバイパス → バイパスするドメイン** に追加します。HTTPS フィルタリングをオンにしたアプリが動かなくなった場合は、**アプリ → HTTPS** でオフにして **アプリを保存** をタップします。アプリをまったくフィルタリングしないなら **アプリ → バイパス / VPN** に追加します。
- **まだ広告が表示される。** 保護がオンか確認し（**ホーム**）、モジュールの **Action** ボタンでフィルターリストを更新します。Android のプライベート DNS にホスト名が設定されている場合は、**オフ** または **自動** にします。
- **Magisk に WebUI ボタンがない。** モジュールの **Action** ボタンをタップすると、リストを更新してブラウザーで WebUI を開きます。KsuWebUI や MMRL でも使えます。WebUI がロックされていると表示されたら、root マネージャーから開き直してください。
- **DNS ブロックだけ使いたい。** **設定 → 保護 → HTTPS フィルタリングとバイパス → システムにルート CA をインストール** をオフにします。証明書はインストールされず、HTTPS フィルタリングは一時停止します（[FAQ](#faq) を参照）。
- **ログ。** IHateAds はログファイルを書きません。ログは RAM にのみ保持されます。**ログ** には各クエリとそのアプリが表示されます。ページの問題は **設定 → 詳細設定 → デバッグ** で、フィルタリングしたリクエスト（**HARファイルを保存** でファイルを Download に保存）とページごとのログを記録できます。
- **問題を報告する。** スマートフォン、Android のバージョン、root マネージャー、IHateAds のバージョンを添えて[バグ報告を作成](https://github.com/ash-iir/ihateads/issues/new/choose)してください。HAR ファイルや **ログ** のスクリーンショットがあると助かります。個人情報は先に削除してください。保護をオフにしても、その間インターネットは使えます。

## <a name="uninstall"></a>アンインストール

root マネージャー（**モジュール**）で IHateAds を削除します。後片付けはマネージャーがモジュールを削除するときに実行され、多くのマネージャーでは次回の再起動時です。

**削除されるもの：**
- リダイレクトとファイアウォールのルール（iptables / ip6tables）、WireGuard インターフェースとそのルート
- IHateAds Root CA と、IHateAds で追加した CA 証明書（システムとユーザーのストアから。ほかの CA 証明書は残ります）。Certificate Transparency は既定に戻ります
- データフォルダー `/data/adb/ihateads/`（設定、ダウンロードしたリスト、統計）

**残るもの：**
- バックアップ 1 つ `/data/adb/ihateads-backup-<日付>.tar.gz`（root のみ読み取り可）：設定と独自ルール、WireGuard プロファイル（鍵を含む）、ユーザースクリプト、自分で追加した CA 証明書、IHateAds Root CA。IHateAds を再インストールすると、初回起動時に復元されます。最新のバックアップだけが残り、30 日より古いものは復元されずに削除されます。
- このバックアップを書き込めなかった場合、設定は `/data/adb/ihateads/` に残ります（リストと実行時ファイルのみ削除）。

すべて削除するには、バックアップも消してください：`su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Rust 製 · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">変更履歴</a> · <a href="https://github.com/ash-iir/ihateads/issues">問題を報告</a><br>IHateAds でスマホがすっきりしたら、⭐ を付けて、ほかの人が見つけやすくなるよう応援してください。</sub></div>
