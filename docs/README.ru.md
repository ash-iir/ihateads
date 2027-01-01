<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <b>Русский</b> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: блокировщик рекламы для Android с root. Без перезагрузки, без занятого слота VPN, блокировка рекламы и в точке доступа.">
</picture>

<p><b>Блокировщик рекламы для Android, который больше, чем файл hosts.</b><br>
Root-модуль для KernelSU, Magisk и APatch: фильтрация DNS и HTTPS прямо на страницах, файрвол для каждого приложения и блокировка на уровне сети для устройств в вашей точке доступа — всё в одном демоне на Rust. Слот VPN остаётся свободным.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="Скачать последний ZIP IHateAds"></a>

<sub>Один ZIP для любого телефона · Android 10–17+ · подписанные и проверенные обновления · <a href="https://github.com/ash-iir/ihateads/releases">все релизы</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[Установка](#install) · [Возможности](#features) · [Сравнение](#compare) · [FAQ](#faq) · [Решение проблем](#troubleshooting) · [Удаление](#uninstall)

</div>

## <a name="install"></a>Установка

Нужен телефон с root на **Android 10–17+** и **KernelSU**, **APatch** или **Magisk**.

1. Скачайте `ihateads-…-universal.zip` (arm64-v8a, armeabi-v7a, x86_64, x86) из [Releases](https://github.com/ash-iir/ihateads/releases/latest).
2. В root-менеджере откройте **Modules → Install from storage** и выберите ZIP.
3. Готово. Защита включается примерно через 2 секунды, **без перезагрузки**.

**Как открыть WebUI:** в KernelSU или APatch нажмите **WebUI** рядом с IHateAds. В Magisk используйте KsuWebUI или MMRL.

<a name="verify"></a>
<details>
<summary><b>Проверка загрузки (необязательно)</b></summary>

В каждом релизе есть `SHA256SUMS.txt` и его подпись Ed25519 `SHA256SUMS.txt.sig`. Положите оба файла рядом с ZIP и выполните:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

Вы увидите `ihateads-v…-universal.zip: OK` и `Signature Verified Successfully` (нужен OpenSSL 3.0 или новее). Встроенный механизм обновления делает ту же проверку перед установкой обновления.

</details>

## <a name="features"></a>Возможности

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Нет рекламы на телефоне и в точке доступа.</b> Во всех приложениях на телефоне, а также на ноутбуках и телевизорах, с которыми вы делитесь интернетом.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Чистый веб и YouTube.</b> Убирает рекламу YouTube, баннеры cookie, всплывающие окна и стены анти-блокировщиков.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Скройте что угодно одним касанием.</b> Выберите надоедливый баннер прямо на странице, и он исчезнет навсегда.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Видно, куда обращается каждое приложение.</b> Живой журнал DNS по приложениям с разрешением или блокировкой в одно касание, плюс файрвол для каждого приложения.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>WireGuard без слота VPN.</b> WireGuard в ядре, прокси и Kill Switch; другие VPN-приложения продолжают работать.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>При сбое интернет не пропадает.</b> Если что-то остановится, правила снимаются; журналы хранятся только в RAM.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="Телефон раздаёт точку доступа телевизору, ноутбуку и планшету. IHateAds блокирует для каждого из них рекламу, трекеры, всплывающую рекламу и большинство баннеров cookie на уровне сети, ничего не устанавливая на сами устройства.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>Все возможности</b></summary>

**Движок зашифрованного DNS (DoH / DoT / IPv6)**
- LRU-кэш с пулом соединений DoH и DoT, который сам очищается при переключении Wi-Fi / мобильной сети / SIM-карты.
- 4 режима блокировки: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Встроенные тест скорости DNS, тест утечки DNS (при включённом WireGuard он также предупреждает, если трафик IPv6 идёт в обход туннеля), защита от DNS Rebinding и необязательный SafeSearch (Google, YouTube, Bing, DuckDuckGo).
- **Trusted Wi-Fi**: в ваших собственных сетях Wi-Fi выбранные защиты (блокировка DNS, фильтрация HTTPS, файрвол, VPN) ставятся на паузу; когда вы уходите из сети, они включаются сами.
- **Settings → Advanced settings**: сколько помнить блокировки, свой адрес для блокировки, bootstrap DNS, имена, которые отправляются на DNS вашей сети Wi-Fi (роутер, интранет), скрытие Encrypted Client Hello, проверка нового DNS-сервера перед сохранением, дополнительные порты HTTPS, диапазоны IP, которые никогда не фильтруются, и приложения, которым разрешено оставить QUIC. Вкладка Debug записывает HAR-файл отфильтрованного трафика и журнал по каждой странице: скриптлеты, ошибки и скрытые элементы.
- **Phone maker trackers**: на телефонах Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo и iQOO в Filters есть карточка, которая одним нажатием блокирует трекеры, встроенные в телефон.
- Отобранные списки DNS от HaGeZi, OISD, AdGuard, StevenBlack и Peter Lowe обновляются автоматически по вашему расписанию (от каждых 6 ч до 7 дней, по умолчанию 24 ч, по желанию в заданное время и только по Wi-Fi) или вручную.

**Выборочная фильтрация HTTPS**
- Работает только в выбранных вами браузерах и приложениях (Chrome, DuckDuckGo и Brave настраиваются автоматически; Firefox/Gecko по умолчанию исключён). Банки, платежи, видеопотоки и загрузки всегда проходят напрямую.
- Движок фильтров (adblock-rust) для фильтруемых браузеров: сетевые правила, косметические фильтры и скриптлеты из веб-списков фильтров (фильтры uBlock с быстрыми исправлениями, unbreak, приватностью и badware, EasyList, EasyPrivacy, Fanboy, URLhaus, списки Brave и региональный список). Убирает рекламу YouTube, баннеры согласия на cookie и запросы трекеров; библиотека скриптлетов загружается во время работы, как список фильтров.
- Также скрывает стены анти-блокировщиков и убирает пустые рекламные блоки.
- **Auto-reject cookie banners** (Filters → Shields, включено по умолчанию): на окна cookie отвечает **Reject all** или **Only necessary**, чтобы сайты запомнили ваш отказ. Никогда не нажимает кнопку согласия и не открывает другие страницы.
- **Scam warning page** (Filters → Shields, включено по умолчанию): если фильтруемый браузер открывает сайт, который список безопасности отмечает как мошеннический или фишинговый, вместо ошибки соединения появляется понятная страница-предупреждение с кнопками **Close tab** (Chrome), **Go back**, **Continue anyway** (разрешено на 1 час) и **Add to allow list**. К самому сайту подключения нет. Использует включённые списки безопасности (по умолчанию uBO Badware Risks; HaGeZi TIF и Badware Hoster, если их включить).
- Выбор элемента на странице: нажмите на баннер, чтобы скрыть его навсегда; **Parent** и **Child** помогают точно настроить выбор.
- Запускает ваши UserScripts со стандартным API скриптов `GM_*`: установка в одно касание из каталогов скриптов (сначала показывает, что скрипт запрашивает), межсайтовые запросы только к хостам `@connect` скрипта, команды меню, загрузки в папку Download, проверка обновлений, последние ошибки и настройки для каждого скрипта: выключить его на выбранных сайтах, запускать на мобильных (`m.`) сайтах или открывать его сайты в версии для ПК.
- Не трогает CAPTCHA (Cloudflare Turnstile, hCaptcha, reCAPTCHA), окна входа/OAuth и строки поиска.

**Privacy Shield**
- Удаляет параметры отслеживания (`utm_*`, `fbclid`, `gclid`, `si`, `igsh` и другие) ещё до того, как запросы покинут телефон.
- **Clean links**: чистые ссылки дают также адресная строка, ссылки, скопированные долгим нажатием, и собственные кнопки сайтов **Copy link** и **Share**.
- **Privacy report** (Home → Statistics): готовая к отправке картинка о том, сколько рекламы и трекеров заблокировано и где находятся заблокированные серверы. Создаётся на телефоне и содержит только цифры; названия приложений появляются, только если вы их включите.
- Блокирует утечки локального IP через WebRTC, при этом звонки в Google Meet, Discord и WhatsApp Web продолжают работать.
- Отправляет заголовки Global Privacy Control (GPC) и скрывает отпечаток батареи.

**WireGuard, прокси и файрвол**
- WireGuard в ядре (`wg0.conf`), профили прокси SOCKS5 и HTTP со строгим Kill Switch для IPv4 + IPv6, без слота VPN в Android.
- Scan Live находит рабочие публичные прокси и заменяет тот, что перестал отвечать; карточка прокси показывает, отвечает ли он, его скорость и кнопку **Check now**.
- Если ваш собственный сервер WireGuard перестаёт отвечать, IHateAds один раз переподключается, а затем выключает VPN, чтобы интернет продолжал работать (при включённом Kill Switch трафик остаётся заблокированным).
- Раздельное туннелирование с включением или исключением приложений, с поддержкой рабочего профиля и клонов приложений.
- Файрвол для каждого приложения (Wi-Fi / мобильная сеть / обе, только в роуминге, локальная сеть, по расписанию и блокировка новых приложений с самого начала), Gaming Bypass и полный список App Bypass. Правила обхода SNI/DPI для домена или приложения.
- **Focus mode** (Apps → Firewall): отключает отмеченные приложения от интернета на 30 минут, 1 час или 2 часа либо в заданное время. Режим завершается сам; **Stop** завершает его раньше.

**Точка доступа 5G и Dual-SIM**
- Для устройств в точке доступа реклама, трекеры, всплывающая реклама и большинство баннеров cookie блокируются на уровне сети, без установки чего-либо на них.
- Быстрое восстановление после смены сети или SIM-карты автоматически сбрасывает устаревшие сокеты и DNS.
- MSS clamping для IPv4 + IPv6, чтобы видео через точку доступа не зависало.

**Аккуратная работа с доверием к CA**
- Доверие к CA без перезагрузки для Conscrypt APEX и пользовательского хранилища CA, с учётом Certificate Transparency.
- Сделайте любой сертификат CA системным в **Settings → Protection → Certificates**: загрузите или вставьте файл PEM, DER, CRT / CER, P7B / P7C, P12 / PFX или Android `<hash>.0`, либо включите **Trust user certificates**, чтобы доверять всему, что установлено в настройках Android. Другие модули не нужны.
- Другие установленные вами сертификаты CA не затрагиваются; отключение и удаление убирают только то, что добавил IHateAds.
- Нужен только DNS? Отключите Root CA (см. [FAQ](#faq)).

</details>

## <a name="compare"></a>Сравнение

IHateAds умеет все восемь пунктов, бесплатно под лицензией MIT. Вот как с ним сравниваются блокировщик на основе файла hosts, приложение на основе VPN и Частный DNS.

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="Сравнительная диаграмма: у IHateAds есть все восемь возможностей. У AdAway, AdGuard и Частного DNS нескольких нет или есть оговорки. Полная таблица — в текстовой версии ниже.">
</picture>

<details>
<summary><b>Текстовая версия сравнения</b></summary>

| Возможность | IHateAds | AdAway (hosts, root) | AdGuard (приложение для Android) | Частный DNS (встроенный) |
| :--- | :---: | :---: | :---: | :---: |
| Установка и обновление без перезагрузки | ✅ Да, около 2 с | ⚠️ Может потребоваться перезагрузка | ✅ Да | ✅ Да |
| Оставляет слот VPN свободным | ✅ Да | ✅ Да | ⚠️ Зависит от режима; режим root-прокси обходится без VPN | ✅ Да |
| Блокировка рекламы, трекеров и всплывающих окон для устройств в точке доступа | ✅ Да, плюс большинство баннеров cookie | ⚠️ Частично | ❌ Нет | ❌ Нет |
| Косметическая фильтрация, cookie и YouTube на страницах | ✅ Да | ❌ Нет | ✅ Да, платно | ❌ Нет |
| Файрвол Wi-Fi / мобильной сети для каждого приложения | ✅ Да | ❌ Нет | ✅ Да, платно | ❌ Нет |
| Живой журнал DNS по приложениям, разрешение/блокировка в 1 касание | ✅ Да | ❌ Нет | ✅ Да | ⚠️ Без привязки к приложению |
| Root WireGuard, прокси и обход DPI | ✅ Да | ❌ Нет | ❌ Нет | ❌ Нет |
| Открытый код и бесплатно | ✅ Да, MIT | ✅ Да | ❌ Нет | ⚠️ Внешний сервис |

<sub>AdAway = блокировка через файл hosts в режиме root · AdGuard = приложение для Android · Частный DNS = встроенная настройка Android.</sub>

</details>

<details>
<summary><b>Коротко о каждом</b></summary>

- **По сравнению с AdAway (root):** без перезагрузки при установке и обновлении, блокировка рекламы, трекеров и всплывающих окон для устройств в точке доступа, а также косметическая фильтрация HTTPS, файрвол для каждого приложения и живой журнал DNS по приложениям.
- **По сравнению с AdGuard (приложение):** файрвол для каждого приложения и фильтрация HTTPS на страницах здесь бесплатны и с открытым кодом (в AdGuard они платные), плюс блокировка рекламы, трекеров и всплывающих окон для устройств в точке доступа и root WireGuard.
- **По сравнению с Частным DNS:** блокирует по приложениям с журналом, где указано приложение, фильтрует внутри страниц и добавляет файрвол и блокировку для устройств в точке доступа.

</details>

## <a name="webui"></a>WebUI

Четыре разных дизайна, а не просто другие акцентные цвета, переключаются одним касанием в **Settings → Appearance**. Подходит для AMOLED, **16 языков** с полной поддержкой RTL.

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="Главная: статус защиты, доля заблокированных запросов и последние 24 часа"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="Списки фильтров: DNS-списки с числом правил и временем обновления"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="Журнал DNS в реальном времени: каждый запрос с приложением, заблокирован или разрешён, Разрешить или Заблокировать одним касанием"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="Настройки: DNS-сервер, фильтрация HTTPS, сертификаты и конфиденциальность"></picture>
</div>

<div align="center"><sub>Главная · Списки фильтров · Журнал запросов в реальном времени · Настройки в теме Swiss OLED (светлая или тёмная, как ваша тема GitHub). Пример данных.</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="Четыре темы WebUI в виде цветовых образцов: Spatial Glass, Swiss OLED, Material Expressive и Aurora Alive."></div>

<sub>Образцы используют собственные цвета каждой темы из WebUI. Вкладки: <b>Главная</b> · <b>Фильтры</b> · <b>Приложения</b> · <b>Журналы</b> · <b>Настройки</b></sub>

<details>
<summary><b>4 темы и 16 языков</b></summary>

- **Spatial Glass** (по умолчанию): разделённая главная карточка, полупрозрачные стеклянные поверхности, плавающая панель-капсула.
- **Swiss OLED**: светлая или тёмная на чистом `#000` (по умолчанию как на телефоне, или выберите **Светлая** / **Тёмная**), с анимированным индикатором защиты, интерактивными почасовыми графиками, ярлыками любимых настроек на главной и настройками во всплывающих окнах.
- **Material Expressive**: тональные контейнеры Material 3 и кнопка питания, меняющая форму.
- **Aurora Alive**: анимированный фон главного экрана и вращающиеся значки статуса.

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>Как это устроено

Один бинарный файл на Rust (`ihateadsd`) работает за правилами iptables / ip6tables, поэтому ему никогда не нужен слот VPN в Android. Сторожевой процесс (`supervise.sh`) снимает правила и оставляет интернет работать, если демон остановится.

<details>
<summary><b>Схема архитектуры</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="Приложения и устройства в точке доступа проходят через правила iptables (без слота VPN) к демону ihateadsd на Rust, который обрабатывает DNS (DoH/DoT), фильтрацию HTTPS для выбранных приложений и WireGuard/прокси, давая чистый интернет. Если демон остановится, сторожевой процесс оставит интернет работать без фильтрации.">
</picture>

</details>

<details>
<summary><b>Безопасность и сборка из исходников</b></summary>

- Написан на безопасном по памяти **Rust**, более 290 автотестов на Rust плюс тесты JS и shell, и **CI в GitHub Actions для 4 ABI** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Каждый релиз публикует **`SHA256SUMS.txt` с подписью Ed25519**, который встроенное обновление проверяет перед установкой.
- Журналы хранятся только в RAM. Настройки лежат в `/data/adb/ihateads/` и автоматически сохраняются при удалении.
- Удаление CA ничего не ломает: другие установленные вами сертификаты CA остаются при отключении или удалении.

ZIP модуля собирается только из этого репозитория (демон на Rust в `src/`, скрипты и WebUI в `module/`). Эталонный рецепт сборки — [`.github/workflows/release.yml`](../.github/workflows/release.yml); локально:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` собирает ZIP только для arm64 из `target/release/ihateadsd`.

</details>

## <a name="faq"></a>FAQ

<details>
<summary><b>Может ли он оставить меня без интернета?</b></summary>

Нет. Сторожевой процесс (`supervise.sh`) следит за демоном и, если что-то остановится, снимает правила перенаправления, а интернет продолжает работать как обычно.

</details>

<details>
<summary><b>Не сломаются ли банковские приложения, игры, CAPTCHA или видеозвонки?</b></summary>

Нет. Домены банков, платёжных и государственных сервисов и CAPTCHA никогда не перехватываются. Видеозвонки (Google Meet, Discord, WhatsApp Web) работают при включённом Privacy Shield. Добавьте игры в **Gaming Bypass** или внесите любое приложение в список **Bypass**, чтобы его трафик не фильтровался.

</details>

<details>
<summary><b>Я пользуюсь Частным DNS или другим VPN-приложением. Они будут работать вместе?</b></summary>

Да. IHateAds никогда не занимает слот VPN в Android, поэтому любое VPN-приложение работает параллельно. Если в Частном DNS указано своё имя хоста, Android обходит локальный DNS (интернет при этом работает); для полной блокировки рекламы через DNS установите Частный DNS в **Off** или **Automatic**. DNS-запросы приложений, работающих через другое VPN-приложение, по умолчанию идут на DNS-сервер этого VPN; чтобы фильтровать и их, включите **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** (#34). Если VPN-приложение долго подключается, добавьте его в **Apps → Bypass / VPN**: тогда его собственные DNS-запросы идут напрямую в сеть. Переключатель действует на системный DNS приложений внутри туннеля. VPN-приложение со своим DNS-резолвером (например, fake-IP) отвечает на эти запросы само; чтобы фильтровать их, укажите в этом приложении `127.0.0.1:15353` как вышестоящий DNS (доступно VPN-приложениям, пока переключатель включён; запросы записываются в журнал под VPN-приложением) (#36).

</details>

<details>
<summary><b>Блокирует ли он рекламу на устройствах, подключённых к моей точке доступа?</b></summary>

Да. На ноутбуках, планшетах и смарт-ТВ в вашей точке доступа реклама, трекеры, всплывающая реклама и большинство баннеров cookie блокируются на уровне сети, без установки чего-либо на них, плюс MSS clamping для IPv4 + IPv6 и быстрое восстановление при смене SIM-карты. Очистка внутри страниц, например скрытие пустых рекламных блоков и фильтрация YouTube, работает для приложений на самом телефоне. Устройства со своим жёстко заданным «Безопасным DNS» обходят DNS телефона.

</details>

<details>
<summary><b>Работает ли он на Android 14–17+? А что с моими другими сертификатами CA?</b></summary>

Да. Он поддерживает и Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`), и пользовательское хранилище CA (для Root Store в Chrome 158+), без перезагрузки. Другие установленные вами сертификаты CA не затрагиваются, когда IHateAds устанавливается, обновляется, отключается или удаляется.

</details>

<details>
<summary><b>Могут ли приложения доверять моему собственному сертификату CA (для отладочного прокси, домашнего сервера или работы)?</b></summary>

Да, без дополнительного модуля. Откройте **Settings → Protection → Certificates**:

- **Add certificate**: загрузите или вставьте файл PEM, DER, CRT / CER, P7B / P7C, P12 / PFX (запросит пароль) или Android `<hash>.0`. IHateAds проверяет его, показывает субъект, издателя, срок действия и отпечаток SHA-256 и помещает его в системное хранилище (Conscrypt APEX на Android 14+, раньше — `/system/etc/security/cacerts`) без перезагрузки. Если сертификат не помечен как CA, появится предупреждение, и решение за вами.
- **Trust user certificates**: также доверяет каждому CA, установленному вами в настройках Android (для всех пользователей и рабочих профилей), и учитывает, когда вы добавляете или удаляете их там.

Добавляйте только сертификаты, которым доверяете: доверенный CA может читать HTTPS-трафик, для которого он используется. Удаление сертификата, выключение настройки, отключение или удаление IHateAds убирают только то, что добавил IHateAds; ваши сертификаты в настройках Android никогда не меняются.

</details>

<details>
<summary><b>Мне нужна только фильтрация DNS. Можно обойтись без Root CA?</b></summary>

Да. Выключите **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** (ключ конфигурации `"system_ca_trust": false`). Тогда IHateAds никогда не добавляет свой CA в системное хранилище, Conscrypt или пользовательское хранилище, не монтирует `tmpfs` и не трогает Certificate Transparency — ни при загрузке, ни после обновлений. Если выключить её на ходу, IHateAds уберёт то, что добавил (CA других модулей останутся). Фильтрация HTTPS приостанавливается; фильтрация DNS, файрвол, точка доступа и WireGuard продолжают работать. Чтобы отказаться ещё до первого запуска, создайте файл `/data/adb/ihateads/disable_ca`.

</details>

<details>
<summary><b>Он есть в KernelSU Modules или MMRL?</b></summary>

Пока нет. Добавление в каталог [KernelSU Modules](https://modules.kernelsu.org) и в [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (доступен для просмотра в MMRL) запланировано ([#18](https://github.com/ash-iir/ihateads/issues/18)). А пока устанавливайте ZIP из [Releases](https://github.com/ash-iir/ihateads/releases/latest).

</details>

## <a name="troubleshooting"></a>Решение проблем

- **Сайт или приложение работает неправильно.** В разделе **Журналы** найдите заблокированную запись и нажмите **Разрешить**. Если не работает один сайт в фильтруемом браузере, добавьте его в **Настройки → Защита → Фильтрация HTTPS и исключения → Исключённые домены**. Если приложение перестало работать после включения для него фильтрации HTTPS, отключите его в **Приложения → HTTPS** и нажмите **Сохранить приложения**; чтобы приложение совсем не фильтровалось, добавьте его в **Приложения → Обход / VPN**.
- **Реклама всё ещё видна.** Проверьте, что защита включена (**Главная**), и нажмите кнопку **Action** модуля, чтобы обновить списки фильтров. Если в Android для частного DNS указано имя хоста, выберите **Отключено** или **Автоматически**.
- **Нет кнопки WebUI в Magisk.** Нажмите кнопку **Action** модуля: она обновляет списки и открывает WebUI в браузере. KsuWebUI и MMRL тоже подходят. Если WebUI пишет, что она заблокирована, откройте её заново из root-менеджера.
- **Только DNS-блокировка.** Отключите **Настройки → Защита → Фильтрация HTTPS и исключения → Установить корневой CA в систему**: сертификат не устанавливается, фильтрация HTTPS приостанавливается (см. [FAQ](#faq)).
- **Журналы.** IHateAds не пишет файл журнала; журналы хранятся только в RAM. **Журналы** показывает каждый запрос с приложением. При проблеме со страницей **Настройки → Расширенные настройки → Отладка** записывает фильтруемые запросы (**Сохранить HAR-файл** сохраняет файл в Download) и журнал по страницам.
- **Сообщить о проблеме.** [Создайте отчёт об ошибке](https://github.com/ash-iir/ihateads/issues/new/choose), указав телефон, версию Android, root-менеджер и версию IHateAds. Поможет HAR-файл или снимок экрана **Журналы**; сначала уберите всё личное. Если отключить защиту, интернет пока продолжит работать.

## <a name="uninstall"></a>Удаление

Удалите IHateAds в root-менеджере (**Модули**). Очистка выполняется, когда менеджер удаляет модуль, у большинства менеджеров — при следующей перезагрузке.

**Удаляется:**
- правила перенаправления и брандмауэра (iptables / ip6tables), интерфейс WireGuard и его маршруты;
- IHateAds Root CA и CA-сертификаты, добавленные через IHateAds, из системного и пользовательского хранилищ (другие CA-сертификаты остаются); Certificate Transparency возвращается к значению по умолчанию;
- папка данных `/data/adb/ihateads/` (настройки, загруженные списки, статистика).

**Остаётся:**
- одна резервная копия, `/data/adb/ihateads-backup-<дата>.tar.gz` (только для root): настройки и свои правила, профили WireGuard (с ключами), пользовательские скрипты, ваши CA-сертификаты и IHateAds Root CA. При повторной установке IHateAds она восстанавливается при первом запуске. Хранится только самая новая копия; копия старше 30 дней удаляется, а не восстанавливается.
- если эту копию записать не удалось, настройки остаются в `/data/adb/ihateads/` (удаляются только списки и рабочие файлы).

Чтобы удалить всё, удалите и резервную копию: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Сделано на Rust · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">Changelog</a> · <a href="https://github.com/ash-iir/ihateads/issues">Сообщить о проблеме</a><br>Если IHateAds сделал ваш телефон чище, ⭐ поможет другим найти его.</sub></div>
