<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <b>Tiếng Việt</b></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: trình chặn quảng cáo root cho Android. Không cần khởi động lại, không chiếm khe VPN, chặn quảng cáo cả trên điểm phát sóng của bạn.">
</picture>

<p><b>Trình chặn quảng cáo Android không chỉ là một tệp hosts.</b><br>
Một module root cho KernelSU, Magisk và APatch: lọc DNS và lọc HTTPS ngay trong trang, tường lửa theo từng ứng dụng và chặn ở cấp mạng cho các thiết bị kết nối điểm phát sóng, tất cả trong một daemon Rust duy nhất. Khe VPN của bạn vẫn được để trống.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="Tải tệp ZIP IHateAds mới nhất"></a>

<sub>Một tệp ZIP cho mọi điện thoại · Android 10–17+ · bản cập nhật được ký và xác minh · <a href="https://github.com/ash-iir/ihateads/releases">tất cả bản phát hành</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[Cài đặt](#install) · [Tính năng](#features) · [So sánh](#compare) · [Câu hỏi thường gặp](#faq) · [Khắc phục sự cố](#troubleshooting) · [Gỡ cài đặt](#uninstall)

</div>

## <a name="install"></a>Cài đặt

Cần một điện thoại đã root chạy **Android 10–17+** với **KernelSU**, **APatch** hoặc **Magisk**.

1. Tải `ihateads-…-universal.zip` (arm64-v8a, armeabi-v7a, x86_64, x86) từ [Releases](https://github.com/ash-iir/ihateads/releases/latest).
2. Trong trình quản lý root, mở **Modules → Install from storage** và chọn tệp ZIP.
3. Xong. Tính năng bảo vệ bắt đầu sau khoảng 2 giây, **không cần khởi động lại**.

**Mở WebUI:** chạm vào **WebUI** bên cạnh IHateAds trong KernelSU hoặc APatch. Trên Magisk, hãy dùng KsuWebUI hoặc MMRL.

<a name="verify"></a>
<details>
<summary><b>Kiểm tra bản tải về (không bắt buộc)</b></summary>

Mỗi bản phát hành có `SHA256SUMS.txt` và chữ ký Ed25519 của nó, `SHA256SUMS.txt.sig`. Đặt cả hai cạnh tệp ZIP rồi chạy:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

Bạn sẽ thấy `ihateads-v…-universal.zip: OK` và `Signature Verified Successfully` (cần OpenSSL 3.0 trở lên). Trình cập nhật trong ứng dụng cũng kiểm tra như vậy trước khi cài bản cập nhật.

</details>

## <a name="features"></a>Tính năng

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Sạch quảng cáo trên điện thoại và điểm phát sóng.</b> Mọi ứng dụng trên điện thoại, cùng với laptop và TV bạn chia sẻ kết nối.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Web và YouTube sạch sẽ.</b> Loại bỏ quảng cáo YouTube, banner cookie, cửa sổ bật lên và các bức tường chống chặn quảng cáo.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Chạm để ẩn bất cứ thứ gì.</b> Chọn một banner cứng đầu trong trang và nó sẽ biến mất vĩnh viễn.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Xem từng ứng dụng kết nối tới đâu.</b> Nhật ký DNS trực tiếp theo từng ứng dụng, cho phép hoặc chặn chỉ bằng một chạm, cùng tường lửa theo từng ứng dụng.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>WireGuard mà không chiếm khe VPN.</b> WireGuard ở cấp kernel, proxy và Kill Switch; các ứng dụng VPN khác vẫn hoạt động.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Gặp sự cố vẫn giữ kết nối, không bao giờ khiến bạn mất mạng.</b> Nếu có gì dừng lại, các quy tắc sẽ được gỡ bỏ; nhật ký chỉ nằm trong RAM.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="Điện thoại của bạn chia sẻ điểm phát sóng với một TV, một laptop và một máy tính bảng. IHateAds chặn quảng cáo, trình theo dõi, quảng cáo bật lên và hầu hết banner cookie ở cấp mạng cho từng thiết bị, mà không cần cài gì lên chúng.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>Tất cả tính năng</b></summary>

**Công cụ DNS mã hóa (DoH / DoT / IPv6)**
- Bộ nhớ đệm LRU với gộp kết nối DoH và DoT, tự động được xóa khi chuyển đổi Wi-Fi / Di động / Hai SIM.
- 4 chế độ chặn: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Tích hợp sẵn Kiểm tra tốc độ DNS, Kiểm tra rò rỉ DNS (khi bật WireGuard, công cụ này còn cảnh báo nếu lưu lượng IPv6 đi vòng ra ngoài đường hầm), Bảo vệ chống DNS Rebinding và SafeSearch tùy chọn (Google, YouTube, Bing, DuckDuckGo).
- **Trusted Wi-Fi**: trên các mạng Wi-Fi của chính bạn, tạm dừng các lớp bảo vệ bạn chọn (chặn DNS, lọc HTTPS, tường lửa, VPN); chúng tự bật lại khi bạn rời đi.
- **Settings → Advanced settings**: thời gian ghi nhớ các lượt chặn, địa chỉ chặn của riêng bạn, DNS khởi động (bootstrap), các tên được gửi tới DNS của chính mạng Wi-Fi (router, mạng nội bộ), ẩn Encrypted Client Hello, kiểm tra trước khi lưu máy chủ DNS mới, cổng HTTPS bổ sung, các dải IP không bao giờ bị lọc và các ứng dụng được phép giữ QUIC. Tab Debug ghi tệp HAR của lưu lượng đã lọc và nhật ký theo từng trang về scriptlet, lỗi và phần tử bị ẩn.
- **Phone maker trackers**: trên điện thoại Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo và iQOO, Filters hiển thị một thẻ chặn bằng một chạm các trình theo dõi được cài sẵn trong máy.
- Danh sách DNS chọn lọc từ HaGeZi, OISD, AdGuard, StevenBlack và Peter Lowe, được làm mới tự động theo lịch của bạn (mỗi 6 giờ đến 7 ngày, mặc định 24 giờ, tùy chọn giờ trong ngày và chỉ qua Wi-Fi) hoặc thủ công.

**Lọc HTTPS có chọn lọc**
- Chỉ chạy trên các trình duyệt và ứng dụng bạn chọn (Chrome, DuckDuckGo và Brave được thiết lập tự động; Firefox/Gecko mặc định bị loại trừ). Ngân hàng, thanh toán, luồng video và tải xuống luôn được cho đi thẳng.
- Công cụ lọc (adblock-rust) cho các trình duyệt được lọc: quy tắc mạng, bộ lọc giao diện và scriptlet từ các danh sách bộ lọc web (bộ lọc uBlock với các bản sửa nhanh, unbreak, quyền riêng tư và phần mềm độc hại, EasyList, EasyPrivacy, Fanboy, URLhaus, các danh sách của Brave và một danh sách theo khu vực). Loại bỏ quảng cáo YouTube, banner đồng ý cookie và yêu cầu của trình theo dõi; thư viện scriptlet được tải xuống khi chạy giống như một danh sách bộ lọc.
- Đồng thời ẩn các bức tường chống chặn quảng cáo và thu gọn các khung quảng cáo trống.
- **Auto-reject cookie banners** (Filters → Shields, bật theo mặc định): các cửa sổ cookie được trả lời bằng **Reject all** hoặc **Only necessary**, để trang web ghi nhớ lựa chọn từ chối của bạn. Không bao giờ chạm vào nút đồng ý và không bao giờ mở trang khác.
- **Scam warning page** (Filters → Shields, bật theo mặc định): khi trình duyệt được lọc mở trang mà danh sách bảo mật đánh dấu là lừa đảo hoặc phishing, một trang cảnh báo rõ ràng hiện ra thay cho lỗi kết nối, với **Close tab** (Chrome), **Go back**, **Continue anyway** (cho phép 1 giờ) và **Add to allow list**. Không bao giờ kết nối tới chính trang đó. Dùng các danh sách bảo mật bạn đã bật (mặc định uBO Badware Risks; HaGeZi TIF và Badware Hoster khi bạn bật).
- Bộ chọn phần tử ngay trong trang: chạm vào một banner để ẩn nó vĩnh viễn; **Parent** và **Child** giúp tinh chỉnh phần được chọn.
- Chạy UserScript của riêng bạn với API script `GM_*` tiêu chuẩn: cài một chạm từ các kho script (hiện trước những gì script yêu cầu), yêu cầu liên trang chỉ tới các host `@connect` của script, lệnh menu, tải về thư mục Download, kiểm tra cập nhật, lỗi gần đây, và tùy chọn cho từng script: tắt trên các trang chọn, chạy trên trang di động (`m.`) hoặc tải các trang của nó ở phiên bản máy tính.
- Không can thiệp vào CAPTCHA (Cloudflare Turnstile, hCaptcha, reCAPTCHA), hộp thoại đăng nhập/OAuth và thanh tìm kiếm.

**Privacy Shield**
- Loại bỏ tham số theo dõi (`utm_*`, `fbclid`, `gclid`, `si`, `igsh` và nhiều hơn nữa) trước khi yêu cầu rời khỏi điện thoại của bạn.
- **Clean links**: thanh địa chỉ, các liên kết bạn nhấn giữ để sao chép, cùng các nút **Copy link** và **Share** của chính trang web cũng cho ra liên kết sạch.
- **Privacy report** (Home → Statistics): một hình ảnh sẵn sàng để chia sẻ, cho biết đã chặn bao nhiêu quảng cáo và trình theo dõi, và các máy chủ bị chặn nằm ở đâu. Được tạo ngay trên điện thoại, chỉ có số liệu; tên ứng dụng chỉ hiện khi bạn bật lên.
- Chặn rò rỉ IP cục bộ qua WebRTC trong khi các cuộc gọi Google Meet, Discord và WhatsApp Web vẫn hoạt động.
- Gửi header Global Privacy Control (GPC) và che giấu dấu vân tay pin.

**WireGuard, proxy và tường lửa**
- WireGuard ở cấp kernel (`wg0.conf`), hồ sơ proxy SOCKS5 và HTTP với Kill Switch IPv4 + IPv6 nghiêm ngặt, mà không cần khe VPN của Android.
- Scan Live tìm các proxy công khai đang hoạt động và thay thế proxy nào bị ngoại tuyến; thẻ proxy cho biết proxy có phản hồi không, tốc độ và có nút **Check now**.
- Nếu máy chủ WireGuard của riêng bạn ngừng phản hồi, IHateAds kết nối lại một lần rồi tắt VPN để internet vẫn hoạt động (khi bật Kill Switch, lưu lượng vẫn bị chặn).
- Chia đường hầm theo kiểu bao gồm/loại trừ, hỗ trợ Hồ sơ công việc và Ứng dụng nhân bản.
- Tường lửa theo từng ứng dụng (Wi-Fi / Di động / Cả hai, chỉ khi chuyển vùng, mạng cục bộ, theo lịch và chặn ứng dụng mới ngay từ đầu), Gaming Bypass và danh sách App Bypass đầy đủ. Quy tắc vượt SNI/DPI theo từng tên miền hoặc ứng dụng.
- **Focus mode** (Apps → Firewall): ngắt internet của các ứng dụng bạn đánh dấu trong 30 phút, 1 giờ hoặc 2 giờ, hoặc vào khung giờ đã đặt. Tự kết thúc; **Stop** để kết thúc sớm.

**Điểm phát sóng 5G và Hai SIM**
- Thiết bị kết nối điểm phát sóng được chặn quảng cáo, trình theo dõi, quảng cáo bật lên và hầu hết banner cookie ở cấp mạng, mà không cần cài gì lên chúng.
- Khôi phục nhanh sau khi chuyển mạng hoặc SIM, tự động xóa các socket và DNS cũ.
- Kẹp MSS IPv4 + IPv6, để phát video qua điểm phát sóng không bị khựng.

**Tin cậy CA hoạt động hài hòa**
- Tin cậy CA không cần khởi động lại cho Conscrypt APEX và kho CA người dùng, có xử lý Certificate Transparency.
- Biến bất kỳ chứng chỉ CA nào thành chứng chỉ được hệ thống tin cậy từ **Settings → Protection → Certificates**: tải lên hoặc dán tệp PEM, DER, CRT / CER, P7B / P7C, P12 / PFX hoặc tệp Android `<hash>.0`, hoặc bật **Trust user certificates** để tin cậy mọi chứng chỉ đã cài trong Cài đặt Android. Không cần module nào khác.
- Các chứng chỉ CA khác bạn đã cài vẫn được giữ nguyên; việc tắt và gỡ cài đặt chỉ xóa những gì IHateAds đã thêm.
- Chỉ cần DNS? Hãy tắt Root CA (xem [Câu hỏi thường gặp](#faq)).

</details>

## <a name="compare"></a>So sánh

IHateAds làm được cả tám điều, miễn phí theo giấy phép MIT. Dưới đây là so sánh với trình chặn dùng tệp hosts, ứng dụng dựa trên VPN và DNS riêng tư.

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="Biểu đồ so sánh: IHateAds có đủ cả tám khả năng. AdAway, AdGuard và DNS riêng tư đều thiếu một vài khả năng hoặc có hạn chế. Bảng đầy đủ nằm trong phiên bản văn bản bên dưới.">
</picture>

<details>
<summary><b>Phiên bản văn bản của bảng so sánh</b></summary>

| Khả năng | IHateAds | AdAway (hosts, root) | AdGuard (ứng dụng Android) | DNS riêng tư (tích hợp sẵn) |
| :--- | :---: | :---: | :---: | :---: |
| Cài đặt và cập nhật không cần khởi động lại | ✅ Có, khoảng 2 giây | ⚠️ Có thể cần khởi động lại | ✅ Có | ✅ Có |
| Để trống khe VPN | ✅ Có | ✅ Có | ⚠️ Tùy chế độ; chế độ proxy root không dùng VPN | ✅ Có |
| Chặn quảng cáo, trình theo dõi và cửa sổ bật lên cho thiết bị kết nối điểm phát sóng | ✅ Có, kèm hầu hết banner cookie | ⚠️ Một phần | ❌ Không | ❌ Không |
| Lọc giao diện, cookie và YouTube ngay trong trang | ✅ Có | ❌ Không | ✅ Có, trả phí | ❌ Không |
| Tường lửa Wi-Fi / Di động theo từng ứng dụng | ✅ Có | ❌ Không | ✅ Có, trả phí | ❌ Không |
| Nhật ký DNS trực tiếp theo ứng dụng, cho phép/chặn bằng 1 chạm | ✅ Có | ❌ Không | ✅ Có | ⚠️ Không nhận diện ứng dụng |
| WireGuard root, proxy và vượt DPI | ✅ Có | ❌ Không | ❌ Không | ❌ Không |
| Mã nguồn mở và miễn phí | ✅ Có, MIT | ✅ Có | ❌ Không | ⚠️ Dịch vụ lưu trữ bên ngoài |

<sub>AdAway = chặn bằng tệp hosts ở chế độ root · AdGuard = ứng dụng Android · DNS riêng tư = cài đặt tích hợp sẵn của Android.</sub>

</details>

<details>
<summary><b>Tóm gọn trong một dòng</b></summary>

- **So với AdAway (root):** không cần khởi động lại khi cài đặt hay cập nhật, chặn quảng cáo, trình theo dõi và cửa sổ bật lên cho thiết bị kết nối điểm phát sóng, cùng với lọc giao diện HTTPS, tường lửa theo từng ứng dụng và nhật ký DNS trực tiếp theo từng ứng dụng.
- **So với AdGuard (ứng dụng):** tường lửa theo từng ứng dụng và lọc HTTPS ngay trong trang ở đây miễn phí và mã nguồn mở (AdGuard thu phí), cùng với chặn quảng cáo, trình theo dõi và cửa sổ bật lên cho thiết bị kết nối điểm phát sóng và WireGuard root.
- **So với DNS riêng tư:** chặn theo từng ứng dụng với nhật ký có gắn nhãn ứng dụng, lọc bên trong trang, đồng thời bổ sung tường lửa và tính năng chặn cho thiết bị kết nối điểm phát sóng.

</details>

## <a name="webui"></a>WebUI

Bốn thiết kế khác biệt thực sự, không chỉ là màu nhấn, chuyển đổi chỉ bằng một chạm trong **Settings → Appearance**. Thân thiện với AMOLED, có **16 ngôn ngữ** với hỗ trợ RTL đầy đủ.

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="Trang chủ: trạng thái bảo vệ, tỷ lệ truy vấn bị chặn và 24 giờ qua"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="Danh sách bộ lọc: các danh sách DNS kèm số quy tắc và lần cập nhật gần nhất"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="Nhật ký DNS trực tiếp: mỗi truy vấn kèm ứng dụng, bị chặn hay được cho phép, Cho phép hoặc Chặn chỉ với một chạm"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="Cài đặt: máy chủ DNS, lọc HTTPS, chứng chỉ và quyền riêng tư"></picture>
</div>

<div align="center"><sub>Trang chủ · Danh sách bộ lọc · Nhật ký truy vấn trực tiếp · Cài đặt, giao diện Swiss OLED (sáng hoặc tối theo giao diện GitHub của bạn). Dữ liệu mẫu.</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="Bốn chủ đề WebUI dưới dạng mẫu màu: Spatial Glass, Swiss OLED, Material Expressive và Aurora Alive."></div>

<sub>Các mẫu màu dùng chính màu sắc của từng chủ đề trong WebUI. Các tab: <b>Trang chủ</b> · <b>Bộ lọc</b> · <b>Ứng dụng</b> · <b>Nhật ký</b> · <b>Cài đặt</b></sub>

<details>
<summary><b>4 chủ đề và 16 ngôn ngữ</b></summary>

- **Spatial Glass** (mặc định): thẻ hero chia đôi, bề mặt kính mờ trong suốt, thanh dock hình viên thuốc nổi.
- **Swiss OLED**: sáng hoặc tối với nền `#000` thuần (mặc định theo điện thoại của bạn, hoặc chọn **Sáng** / **Tối**), cùng vòng bảo vệ chuyển động, biểu đồ theo giờ có thể tương tác, lối tắt trên Trang chủ tới các cài đặt yêu thích và các cài đặt mở dưới dạng cửa sổ nổi.
- **Material Expressive**: các vùng chứa tông màu Material 3 với nút nguồn biến đổi hình dạng.
- **Aurora Alive**: phần hero nền chuyển động với các chip trạng thái dạng quỹ đạo.

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>Bên trong

Một tệp nhị phân Rust duy nhất (`ihateadsd`) hoạt động phía sau các quy tắc iptables / ip6tables, nên không bao giờ cần đến khe VPN của Android. Một tiến trình giám sát (`supervise.sh`) sẽ giữ kết nối thông suốt nếu daemon dừng lại.

<details>
<summary><b>Sơ đồ kiến trúc</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="Ứng dụng và thiết bị kết nối điểm phát sóng đi qua các quy tắc iptables (không dùng khe VPN) tới daemon Rust ihateadsd, nơi xử lý DNS (DoH/DoT), lọc HTTPS cho các ứng dụng được chọn và WireGuard/proxy, mang lại internet sạch. Nếu daemon dừng, một tiến trình giám sát sẽ giữ kết nối thông suốt.">
</picture>

</details>

<details>
<summary><b>Bảo mật và tự build từ mã nguồn</b></summary>

- Viết bằng **Rust** an toàn bộ nhớ, với hơn 290 bài kiểm thử Rust tự động cùng các bài kiểm thử JS và shell, và **CI GitHub Actions cho 4 ABI** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Mỗi bản phát hành đều công bố một tệp **`SHA256SUMS.txt` được ký bằng Ed25519**, mà trình cập nhật trong ứng dụng sẽ kiểm tra trước khi cài đặt.
- Nhật ký chỉ lưu trong RAM. Cài đặt nằm trong `/data/adb/ihateads/` và được sao lưu tự động khi gỡ cài đặt.
- Việc gỡ CA không gây hại: các chứng chỉ CA khác bạn đã cài vẫn còn nguyên khi tắt hoặc gỡ cài đặt.

Tệp ZIP của module chỉ được build từ kho mã này (daemon Rust trong `src/`, script và WebUI trong `module/`). Quy trình chuẩn là [`.github/workflows/release.yml`](../.github/workflows/release.yml); trên máy cục bộ:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` đóng gói một tệp ZIP arm64 đơn kiến trúc từ `target/release/ihateadsd`.

</details>

## <a name="faq"></a>Câu hỏi thường gặp

<details>
<summary><b>Nó có bao giờ làm mất kết nối internet của tôi không?</b></summary>

Không. Một tiến trình giám sát (`supervise.sh`) theo dõi daemon và giữ kết nối thông suốt nếu có gì dừng lại: các quy tắc chuyển hướng được gỡ bỏ và internet của bạn vẫn hoạt động bình thường.

</details>

<details>
<summary><b>Ứng dụng ngân hàng, game, CAPTCHA hay cuộc gọi video có bị lỗi không?</b></summary>

Không. Các tên miền ngân hàng, thanh toán, cơ quan nhà nước và CAPTCHA không bao giờ bị chặn bắt. Cuộc gọi video (Google Meet, Discord, WhatsApp Web) vẫn hoạt động khi bật Privacy Shield. Hãy thêm game vào **Gaming Bypass**, hoặc đưa bất kỳ ứng dụng nào vào danh sách **Bypass** để lưu lượng của nó không bị lọc.

</details>

<details>
<summary><b>Tôi dùng DNS riêng tư hoặc một ứng dụng VPN khác. Chúng có hoạt động cùng nhau không?</b></summary>

Có. IHateAds không bao giờ chiếm khe VPN của Android, nên mọi ứng dụng VPN đều chạy song song được. Nếu DNS riêng tư được đặt thành một tên máy chủ tùy chỉnh, Android sẽ bỏ qua DNS cục bộ (internet vẫn hoạt động); hãy đặt DNS riêng tư thành **Off** hoặc **Automatic** để chặn quảng cáo qua DNS đầy đủ. Truy vấn DNS của các ứng dụng dùng ứng dụng VPN khác mặc định đi tới máy chủ DNS của VPN đó; để lọc cả chúng, hãy bật **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** (#34). Nếu một ứng dụng VPN kết nối lâu, hãy thêm nó vào **Apps → Bypass / VPN**: khi đó các truy vấn DNS của chính nó đi thẳng ra mạng. Công tắc áp dụng cho DNS hệ thống của ứng dụng trong đường hầm. Ứng dụng VPN có trình phân giải DNS riêng (ví dụ fake-IP) tự trả lời các truy vấn đó; để lọc chúng, đặt DNS thượng nguồn của ứng dụng đó thành `127.0.0.1:15353` (mở cho ứng dụng VPN khi công tắc bật; truy vấn được ghi nhật ký dưới tên ứng dụng VPN) (#36).

</details>

<details>
<summary><b>Nó có chặn quảng cáo trên các thiết bị kết nối với điểm phát sóng của tôi không?</b></summary>

Có. Laptop, máy tính bảng và smart TV kết nối điểm phát sóng của bạn được chặn quảng cáo, trình theo dõi, quảng cáo bật lên và hầu hết banner cookie ở cấp mạng, mà không cần cài gì lên chúng, kèm theo kẹp MSS IPv4 + IPv6 và khôi phục nhanh khi chuyển đổi Hai SIM. Việc dọn dẹp ngay trong trang, như ẩn các khung quảng cáo trống và lọc YouTube, chỉ áp dụng cho ứng dụng trên chính điện thoại. Các thiết bị có "DNS an toàn" được cài cố định sẵn sẽ bỏ qua DNS của điện thoại.

</details>

<details>
<summary><b>Nó có hoạt động trên Android 14–17+ không? Còn các chứng chỉ CA khác của tôi thì sao?</b></summary>

Có. Nó xử lý cả Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`) lẫn kho CA người dùng (cho Chrome 158+ Root Store) mà không cần khởi động lại. Các chứng chỉ CA khác bạn đã cài vẫn được giữ nguyên khi IHateAds cài đặt, cập nhật, tắt hoặc gỡ cài đặt.

</details>

<details>
<summary><b>Ứng dụng có thể tin cậy chứng chỉ CA của riêng tôi không (cho proxy gỡ lỗi, máy chủ tại nhà hoặc công việc)?</b></summary>

Có, không cần module bổ sung. Mở **Settings → Protection → Certificates**:

- **Add certificate**: tải lên hoặc dán tệp PEM, DER, CRT / CER, P7B / P7C, P12 / PFX (sẽ hỏi mật khẩu) hoặc tệp Android `<hash>.0`. IHateAds kiểm tra chứng chỉ, hiển thị chủ thể, tổ chức phát hành, ngày hết hạn và dấu vân tay SHA-256, rồi đưa nó vào kho hệ thống (Conscrypt APEX trên Android 14+, `/system/etc/security/cacerts` trên các phiên bản trước) mà không cần khởi động lại. Chứng chỉ không được đánh dấu là CA sẽ có cảnh báo, và bạn là người quyết định.
- **Trust user certificates**: tin cậy thêm mọi CA bạn đã cài trong Cài đặt Android (tất cả người dùng và hồ sơ công việc), và tự cập nhật theo khi bạn thêm hoặc xóa chứng chỉ ở đó.

Chỉ thêm những chứng chỉ bạn tin tưởng: một CA được tin cậy có thể đọc lưu lượng HTTPS mà nó được dùng cho. Việc xóa chứng chỉ, tắt cài đặt này, tắt hoặc gỡ cài đặt IHateAds chỉ loại bỏ những gì IHateAds đã thêm; các chứng chỉ của bạn trong Cài đặt Android không bao giờ bị thay đổi.

</details>

<details>
<summary><b>Tôi chỉ muốn lọc DNS. Có thể bỏ qua Root CA không?</b></summary>

Có. Tắt **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** (khóa cấu hình `"system_ca_trust": false`). Khi đó IHateAds không bao giờ chèn CA của nó vào kho hệ thống, Conscrypt hay kho người dùng, không mount `tmpfs` và không can thiệp vào Certificate Transparency, cả khi khởi động lẫn sau khi cập nhật. Tắt tùy chọn này khi đang chạy sẽ gỡ những gì IHateAds đã thêm (CA của các module khác vẫn được giữ). Lọc HTTPS tạm dừng; lọc DNS, tường lửa, điểm phát sóng và WireGuard vẫn tiếp tục hoạt động. Để không dùng tính năng này ngay từ lần khởi động đầu tiên, hãy tạo tệp `/data/adb/ihateads/disable_ca`.

</details>

<details>
<summary><b>Nó có trên KernelSU Modules hoặc MMRL không?</b></summary>

Chưa có. Việc đưa lên danh mục [KernelSU Modules](https://modules.kernelsu.org) và [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (có thể duyệt trong MMRL) đã được lên kế hoạch ([#18](https://github.com/ash-iir/ihateads/issues/18)). Trong thời gian chờ đợi, hãy cài tệp ZIP từ [Releases](https://github.com/ash-iir/ihateads/releases/latest).

</details>

## <a name="troubleshooting"></a>Khắc phục sự cố

- **Trang web hoặc ứng dụng bị lỗi.** Trong **Nhật ký**, tìm mục bị chặn và chạm **Cho phép**. Nếu chỉ một trang lỗi trong trình duyệt được lọc, thêm trang đó vào **Cài đặt → Bảo vệ → Lọc HTTPS & bỏ qua → Tên miền bỏ qua**. Nếu một ứng dụng lỗi sau khi bạn bật lọc HTTPS cho nó, tắt nó trong **Ứng dụng → HTTPS** rồi chạm **Lưu ứng dụng**; để ứng dụng hoàn toàn không bị lọc, thêm nó vào **Ứng dụng → Bỏ qua / VPN**.
- **Vẫn còn quảng cáo.** Kiểm tra bảo vệ đang bật (**Trang chủ**) và chạm nút **Action** của mô-đun để cập nhật danh sách bộ lọc. Nếu DNS riêng của Android đặt theo tên máy chủ, hãy chuyển sang **Tắt** hoặc **Tự động**.
- **Không có nút WebUI trên Magisk.** Chạm nút **Action** của mô-đun: nút này cập nhật danh sách và mở WebUI trong trình duyệt. KsuWebUI và MMRL cũng dùng được. Nếu WebUI báo đang bị khóa, hãy mở lại từ trình quản lý root.
- **Chỉ chặn DNS.** Tắt **Cài đặt → Bảo vệ → Lọc HTTPS & bỏ qua → Cài CA gốc vào hệ thống**: không cài chứng chỉ nào và lọc HTTPS tạm dừng (xem [Câu hỏi thường gặp](#faq)).
- **Nhật ký.** IHateAds không ghi tệp nhật ký; nhật ký chỉ nằm trong RAM. **Nhật ký** hiển thị mỗi truy vấn kèm ứng dụng. Khi một trang có vấn đề, **Cài đặt → Cài đặt nâng cao → Gỡ lỗi** ghi lại các yêu cầu được lọc (**Lưu tệp HAR** lưu tệp vào Download) và nhật ký theo từng trang.
- **Báo lỗi.** [Mở một báo cáo lỗi](https://github.com/ash-iir/ihateads/issues/new/choose) kèm điện thoại, phiên bản Android, trình quản lý root và phiên bản IHateAds. Tệp HAR hoặc ảnh chụp **Nhật ký** sẽ giúp ích; hãy xóa mọi thông tin cá nhân trước. Tắt bảo vệ vẫn giữ internet hoạt động trong lúc chờ.

## <a name="uninstall"></a>Gỡ cài đặt

Gỡ IHateAds trong trình quản lý root (**Mô-đun**). Việc dọn dẹp chạy khi trình quản lý gỡ mô-đun, với hầu hết trình quản lý là ở lần khởi động lại kế tiếp.

**Bị xóa:**
- các quy tắc chuyển hướng và tường lửa (iptables / ip6tables), giao diện WireGuard và các tuyến của nó;
- IHateAds Root CA và các chứng chỉ CA bạn thêm qua IHateAds, khỏi kho hệ thống và kho người dùng (các chứng chỉ CA khác vẫn giữ nguyên); Certificate Transparency trở về mặc định;
- thư mục dữ liệu `/data/adb/ihateads/` (cài đặt, danh sách đã tải, thống kê).

**Được giữ lại:**
- một bản sao lưu, `/data/adb/ihateads-backup-<ngày>.tar.gz` (chỉ root đọc được): cài đặt và quy tắc riêng, hồ sơ WireGuard (kèm khóa), userscript, chứng chỉ CA của riêng bạn và IHateAds Root CA. Khi cài lại IHateAds, bản sao lưu được khôi phục ở lần khởi động đầu tiên. Chỉ giữ bản mới nhất, và bản cũ hơn 30 ngày sẽ bị xóa thay vì khôi phục.
- nếu không ghi được bản sao lưu đó, cài đặt của bạn vẫn nằm trong `/data/adb/ihateads/` (chỉ danh sách và tệp lúc chạy bị xóa).

Để xóa sạch, hãy xóa cả bản sao lưu: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Được xây dựng bằng Rust · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">Nhật ký thay đổi</a> · <a href="https://github.com/ash-iir/ihateads/issues">Báo cáo sự cố</a><br>Nếu IHateAds giúp điện thoại của bạn sạch sẽ hơn, một ⭐ sẽ giúp người khác tìm thấy nó.</sub></div>
