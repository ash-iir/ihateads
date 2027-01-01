<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <b>Español</b> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: bloqueador de anuncios root para Android. Sin reinicio, sin ocupar la ranura de VPN y con bloqueo de anuncios también en tu punto de acceso.">
</picture>

<p><b>El bloqueador de anuncios para Android que va más allá de un archivo hosts.</b><br>
Un módulo root para KernelSU, Magisk y APatch: filtrado DNS y HTTPS dentro de las páginas, un firewall por aplicación y bloqueo a nivel de red para los dispositivos conectados a tu punto de acceso, todo en un único daemon escrito en Rust. Tu ranura de VPN queda libre.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="Descargar el ZIP más reciente de IHateAds"></a>

<sub>Un solo ZIP para todos los teléfonos · Android 10–17+ · actualizaciones firmadas y verificadas · <a href="https://github.com/ash-iir/ihateads/releases">todas las versiones</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[Instalación](#install) · [Funciones](#features) · [Comparativa](#compare) · [Preguntas frecuentes](#faq) · [Solución de problemas](#troubleshooting) · [Desinstalar](#uninstall)

</div>

## <a name="install"></a>Instalación

Necesitas un teléfono rooteado con **Android 10–17+** y **KernelSU**, **APatch** o **Magisk**.

1. Descarga `ihateads-…-universal.zip` (arm64-v8a, armeabi-v7a, x86_64, x86) desde [Releases](https://github.com/ash-iir/ihateads/releases/latest).
2. En tu gestor de root, abre **Modules → Install from storage** y selecciona el ZIP.
3. Listo. La protección se activa en unos 2 segundos, **sin reiniciar**.

**Abrir la WebUI:** toca **WebUI** junto a IHateAds en KernelSU o APatch. En Magisk, usa KsuWebUI o MMRL.

<a name="verify"></a>
<details>
<summary><b>Verificar una descarga (opcional)</b></summary>

Cada versión incluye `SHA256SUMS.txt` y su firma Ed25519 `SHA256SUMS.txt.sig`. Pon ambos junto al ZIP y ejecuta:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

Deberías ver `ihateads-v…-universal.zip: OK` y `Signature Verified Successfully` (requiere OpenSSL 3.0 o posterior). El actualizador integrado hace la misma comprobación antes de instalar una actualización.

</details>

## <a name="features"></a>Funciones

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Adiós a los anuncios en tu teléfono y tu punto de acceso.</b> En todas las aplicaciones del teléfono y también en los portátiles y televisores con los que lo compartes.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Web y YouTube sin basura.</b> Elimina los anuncios de YouTube, los avisos de cookies, las ventanas emergentes y los muros anti-adblock.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Toca para ocultar lo que quieras.</b> Selecciona en la página un banner que se resiste y desaparecerá para siempre.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Descubre con quién se conecta cada aplicación.</b> Registro DNS en vivo por aplicación con permitir o bloquear en un toque, además de un firewall por aplicación.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>WireGuard sin ocupar la ranura de VPN.</b> WireGuard en el kernel, proxies y un Kill Switch; las demás aplicaciones de VPN siguen funcionando.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Si falla, se abre: nunca te deja sin conexión.</b> Si algo se detiene, las reglas se eliminan; los registros se quedan en la RAM.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="Tu teléfono comparte su punto de acceso con un televisor, un portátil y una tableta. IHateAds bloquea a nivel de red los anuncios, los rastreadores, los anuncios emergentes y la mayoría de los avisos de cookies en cada uno de ellos, sin instalar nada en esos dispositivos.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>Todas las funciones</b></summary>

**Motor DNS cifrado (DoH / DoT / IPv6)**
- Caché LRU con agrupación de conexiones DoH y DoT, que se vacía automáticamente al cambiar entre Wi-Fi, datos móviles o Dual-SIM.
- 4 modos de bloqueo: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Prueba de velocidad DNS, prueba de fugas DNS (con WireGuard activado, también avisa si el tráfico IPv6 sale por fuera del túnel), protección contra DNS rebinding y SafeSearch opcional (Google, YouTube, Bing, DuckDuckGo) integrados.
- **Trusted Wi-Fi**: en tus propias redes Wi-Fi, pausa las protecciones que elijas (bloqueo DNS, filtrado HTTPS, firewall, VPN); se reactivan solas cuando te vas.
- **Settings → Advanced settings**: cuánto tiempo se recuerdan los bloqueos, tu propia dirección de bloqueo, DNS de arranque (bootstrap), nombres que van al DNS de tu propia Wi-Fi (router, intranet), ocultar Encrypted Client Hello, una prueba antes de guardar un nuevo servidor DNS, puertos HTTPS adicionales, rangos de IP que nunca se filtran y aplicaciones que pueden seguir usando QUIC. Su pestaña Debug graba un archivo HAR del tráfico filtrado y un registro por página de scriptlets, errores y elementos ocultos.
- **Phone maker trackers**: en teléfonos Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo e iQOO, Filters muestra una tarjeta que bloquea con un toque los rastreadores integrados en el teléfono.
- Listas DNS seleccionadas de HaGeZi, OISD, AdGuard, StevenBlack y Peter Lowe, que se actualizan automáticamente según tu calendario (cada 6 h a 7 días, 24 h por defecto, con hora del día y solo Wi-Fi opcionales) o de forma manual.

**Filtrado HTTPS selectivo**
- Solo actúa en los navegadores y aplicaciones que elijas (Chrome, DuckDuckGo y Brave se configuran automáticamente; Firefox/Gecko queda excluido por defecto). La banca, los pagos, las transmisiones de vídeo y las descargas siempre pasan directamente.
- Motor de filtrado (adblock-rust) para los navegadores filtrados: reglas de red, filtros cosméticos y scriptlets de las listas de filtros web (filtros de uBlock con correcciones rápidas, unbreak, privacidad y badware, EasyList, EasyPrivacy, Fanboy, URLhaus, las listas de Brave y una lista regional). Elimina los anuncios de YouTube, los avisos de consentimiento de cookies y las solicitudes de rastreadores; la biblioteca de scriptlets se descarga en tiempo de ejecución, igual que una lista de filtros.
- También oculta los muros anti-adblock y contrae los contenedores de anuncios vacíos.
- **Auto-reject cookie banners** (Filters → Shields, activado por defecto): los avisos de cookies se responden con **Reject all** u **Only necessary**, para que los sitios recuerden tu negativa. Nunca pulsa un botón de aceptar y nunca abre otra página.
- **Scam warning page** (Filters → Shields, activado por defecto): cuando un navegador filtrado abre un sitio que una lista de seguridad marca como estafa o phishing, muestra una página de aviso clara en lugar de un error de conexión, con **Close tab** (Chrome), **Go back**, **Continue anyway** (permitido 1 hora) y **Add to allow list**. Nunca se contacta con el sitio. Usa las listas de seguridad que tengas activadas (uBO Badware Risks por defecto; HaGeZi TIF y Badware Hoster si las activas).
- Selector de elementos en la página: toca un banner para ocultarlo para siempre; **Parent** y **Child** ajustan con precisión lo que se selecciona.
- Ejecuta tus propios UserScripts con la API estándar `GM_*`: instalación con un toque desde las tiendas de scripts (muestra antes lo que pide el script), peticiones entre sitios limitadas a los hosts `@connect` del script, comandos de menú, descargas a la carpeta Download, comprobación de actualizaciones, errores recientes y opciones por script para desactivarlo en sitios elegidos, ejecutarlo en sitios móviles (`m.`) o cargar sus sitios en versión de escritorio.
- No interfiere con los CAPTCHA (Cloudflare Turnstile, hCaptcha, reCAPTCHA), los diálogos de inicio de sesión/OAuth ni las barras de búsqueda.

**Escudo de privacidad**
- Elimina los parámetros de seguimiento (`utm_*`, `fbclid`, `gclid`, `si`, `igsh` y más) antes de que las solicitudes salgan de tu teléfono.
- **Clean links**: la barra de direcciones, los enlaces que mantienes pulsados y copias, y los propios botones **Copy link** y **Share** de los sitios también dan enlaces limpios.
- **Privacy report** (Home → Statistics): una imagen lista para compartir con cuántos anuncios y rastreadores se han bloqueado y dónde están los servidores bloqueados. Se crea en el teléfono y solo contiene cifras; los nombres de las aplicaciones solo aparecen si los activas.
- Bloquea las fugas de IP local por WebRTC sin afectar a las llamadas de Google Meet, Discord y WhatsApp Web.
- Envía encabezados Global Privacy Control (GPC) y enmascara la huella digital basada en la batería.

**WireGuard, proxy y firewall**
- WireGuard en el kernel (`wg0.conf`), perfiles de proxy SOCKS5 y HTTP con un Kill Switch estricto para IPv4 + IPv6, sin usar la ranura de VPN de Android.
- Scan Live encuentra proxies públicos que funcionan y sustituye el que deje de estar disponible; la tarjeta del proxy muestra si responde, su velocidad y un botón **Check now**.
- Si tu propio servidor WireGuard deja de responder, IHateAds se reconecta una vez y después desactiva la VPN para que internet siga funcionando (con el Kill Switch activado, el tráfico sigue bloqueado).
- Túnel dividido con inclusión/exclusión y compatibilidad con perfil de trabajo y aplicaciones clonadas.
- Firewall por aplicación (Wi-Fi / Datos móviles / Ambos, solo en roaming, red local, con horario y aplicaciones nuevas bloqueadas desde el principio), Gaming Bypass y una lista completa de App Bypass. Reglas de evasión SNI/DPI por dominio o aplicación.
- **Focus mode** (Apps → Firewall): desconecta de internet las aplicaciones que marques durante 30 minutos, 1 hora o 2 horas, o a horas fijas. Termina solo; **Stop** lo termina antes.

**Punto de acceso 5G y Dual-SIM**
- Los dispositivos conectados al punto de acceso tienen bloqueados a nivel de red los anuncios, los rastreadores, los anuncios emergentes y la mayoría de los avisos de cookies, sin instalar nada en ellos.
- La recuperación rápida tras un cambio de red o de SIM vacía automáticamente los sockets obsoletos y la caché DNS.
- Ajuste de MSS (MSS clamping) para IPv4 + IPv6, para que el vídeo en streaming a través del punto de acceso no se congele.

**Confianza en CA sin conflictos**
- Confianza en CA sin reiniciar para Conscrypt APEX y el almacén de CA de usuario, con Certificate Transparency resuelto.
- Convierte cualquier certificado de CA en uno de confianza del sistema desde **Settings → Protection → Certificates**: sube o pega un archivo PEM, DER, CRT / CER, P7B / P7C, P12 / PFX o un archivo Android `<hash>.0`, o activa **Trust user certificates** para confiar en todo lo instalado en los Ajustes de Android. No necesitas ningún otro módulo.
- Los demás certificados de CA que hayas instalado no se tocan; al desactivar o desinstalar solo se elimina lo que añadió IHateAds.
- ¿Solo quieres DNS? Desactiva la CA raíz (consulta las [preguntas frecuentes](#faq)).

</details>

## <a name="compare"></a>Comparativa

IHateAds hace las ocho cosas, gratis y bajo licencia MIT. Así se comparan un bloqueador basado en archivo hosts, una aplicación basada en VPN y el DNS privado.

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="Gráfico comparativo: IHateAds tiene las ocho capacidades. A AdAway, AdGuard y el DNS privado les faltan varias o tienen alguna pega. La tabla completa está en la versión de texto más abajo.">
</picture>

<details>
<summary><b>Versión de texto de la comparativa</b></summary>

| Capacidad | IHateAds | AdAway (hosts, root) | AdGuard (app de Android) | DNS privado (integrado) |
| :--- | :---: | :---: | :---: | :---: |
| Instalación y actualización sin reiniciar | ✅ Sí, unos 2 s | ⚠️ Puede requerir reinicio | ✅ Sí | ✅ Sí |
| Deja libre la ranura de VPN | ✅ Sí | ✅ Sí | ⚠️ Depende del modo; el modo proxy root evita la VPN | ✅ Sí |
| Bloqueo de anuncios, rastreadores y ventanas emergentes en dispositivos del punto de acceso | ✅ Sí, y también la mayoría de los avisos de cookies | ⚠️ Parcial | ❌ No | ❌ No |
| Filtrado cosmético, de cookies y de YouTube dentro de la página | ✅ Sí | ❌ No | ✅ Sí, de pago | ❌ No |
| Firewall Wi-Fi / datos móviles por aplicación | ✅ Sí | ❌ No | ✅ Sí, de pago | ❌ No |
| Registro DNS en vivo por aplicación, permitir/bloquear en 1 toque | ✅ Sí | ❌ No | ✅ Sí | ⚠️ Sin identificar la app |
| WireGuard root, proxy y evasión de DPI | ✅ Sí | ❌ No | ❌ No | ❌ No |
| Código abierto y gratuito | ✅ Sí, MIT | ✅ Sí | ❌ No | ⚠️ Servicio alojado |

<sub>AdAway = bloqueo mediante archivo hosts en modo root · AdGuard = la aplicación de Android · DNS privado = el ajuste integrado de Android.</sub>

</details>

<details>
<summary><b>En una línea cada uno</b></summary>

- **frente a AdAway (root):** sin reiniciar para instalar ni actualizar, bloqueo de anuncios, rastreadores y ventanas emergentes en los dispositivos del punto de acceso, además de filtrado cosmético HTTPS, un firewall por aplicación y un registro DNS en vivo por aplicación.
- **frente a AdGuard (app):** el firewall por aplicación y el filtrado HTTPS dentro de las páginas son gratuitos y de código abierto aquí (de pago en AdGuard), además del bloqueo de anuncios, rastreadores y ventanas emergentes en los dispositivos del punto de acceso y WireGuard root.
- **frente al DNS privado:** bloquea por aplicación con un registro que identifica cada app, filtra dentro de las páginas y añade un firewall y bloqueo para los dispositivos del punto de acceso.

</details>

## <a name="webui"></a>WebUI

Cuatro diseños realmente distintos, no solo colores de acento, que se cambian con un toque en **Settings → Appearance**. Apta para AMOLED, en **16 idiomas** con soporte RTL completo.

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="Inicio: estado de la protección, porcentaje de consultas bloqueadas y las últimas 24 horas"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="Listas de filtros: listas DNS con número de reglas y última actualización"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="Registro DNS en vivo: cada consulta con su app, bloqueada o permitida, con Permitir o Bloquear en un toque"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="Ajustes: servidor DNS, filtrado HTTPS, certificados y privacidad"></picture>
</div>

<div align="center"><sub>Inicio · Listas de filtros · Registro de consultas en vivo · Ajustes, con el tema Swiss OLED (claro u oscuro, como tu tema de GitHub). Datos de ejemplo.</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="Los cuatro temas de la WebUI como muestras de color: Spatial Glass, Swiss OLED, Material Expressive y Aurora Alive."></div>

<sub>Las muestras usan los colores propios de cada tema en la WebUI. Pestañas: <b>Inicio</b> · <b>Filtros</b> · <b>Apps</b> · <b>Registros</b> · <b>Ajustes</b></sub>

<details>
<summary><b>Los 4 temas y los 16 idiomas</b></summary>

- **Spatial Glass** (predeterminado): tarjeta principal dividida, superficies de cristal translúcido y un dock flotante en forma de píldora.
- **Swiss OLED**: claro u oscuro en `#000` puro (sigue a tu teléfono por defecto, o elige **Claro** / **Oscuro**), con un indicador de protección animado, gráficos por horas interactivos, accesos directos en Inicio a tus ajustes favoritos y ajustes que se abren como ventanas flotantes.
- **Material Expressive**: contenedores tonales de Material 3 con un botón de encendido que cambia de forma.
- **Aurora Alive**: cabecera ambiental animada con indicadores de estado en órbita.

Idiomas (detección automática): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>Cómo funciona por dentro

Un único binario de Rust (`ihateadsd`) trabaja detrás de reglas de iptables / ip6tables, por lo que nunca necesita la ranura de VPN de Android. Un watchdog (`supervise.sh`) deja pasar el tráfico sin filtrar si alguna vez se detiene.

<details>
<summary><b>Diagrama de arquitectura</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="Las aplicaciones y los dispositivos del punto de acceso pasan por reglas de iptables (sin ranura de VPN) hasta el daemon de Rust ihateadsd, que gestiona el DNS (DoH/DoT), el filtrado HTTPS para las aplicaciones elegidas y WireGuard/proxy, y ofrece una conexión a internet limpia. Un watchdog deja pasar el tráfico sin filtrar si el daemon se detiene.">
</picture>

</details>

<details>
<summary><b>Seguridad y compilación desde el código fuente</b></summary>

- Escrito en **Rust**, un lenguaje con seguridad de memoria, con más de 290 pruebas automatizadas de Rust, además de pruebas de JS y de shell, y **CI de GitHub Actions para 4 ABI** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Cada versión publica un **`SHA256SUMS.txt` firmado con Ed25519**, que el actualizador integrado verifica antes de instalar.
- Los registros se guardan solo en la RAM. La configuración se encuentra en `/data/adb/ihateads/` y se guarda una copia de seguridad automáticamente al desinstalar.
- La eliminación de la CA no es destructiva: los demás certificados de CA que hayas instalado se conservan al desactivar o desinstalar.

El ZIP del módulo se compila únicamente a partir de este repositorio (el daemon de Rust en `src/`, los scripts y la WebUI en `module/`). La receta oficial es [`.github/workflows/release.yml`](../.github/workflows/release.yml); en local:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` empaqueta un ZIP arm64 de una sola arquitectura a partir de `target/release/ihateadsd`.

</details>

## <a name="faq"></a>Preguntas frecuentes

<details>
<summary><b>¿Puede dejarme sin internet?</b></summary>

No. Un watchdog (`supervise.sh`) vigila el daemon y, si algo se detiene, deja pasar el tráfico sin filtrar: las reglas de redirección se eliminan y tu conexión a internet sigue funcionando con normalidad.

</details>

<details>
<summary><b>¿Dejarán de funcionar las apps bancarias, los juegos, los CAPTCHA o las videollamadas?</b></summary>

No. Los dominios de banca, pagos, administraciones públicas y CAPTCHA nunca se interceptan. Las videollamadas (Google Meet, Discord, WhatsApp Web) funcionan con el escudo de privacidad activado. Añade los juegos a **Gaming Bypass** o incluye cualquier aplicación en la lista **Bypass** para que su tráfico no se filtre.

</details>

<details>
<summary><b>Uso DNS privado u otra aplicación de VPN. ¿Funcionan juntos?</b></summary>

Sí. IHateAds nunca ocupa la ranura de VPN de Android, así que cualquier aplicación de VPN funciona a la vez. Si el DNS privado está configurado con un nombre de host personalizado, Android omite el DNS local (internet sigue funcionando); configura el DNS privado en **Off** o **Automatic** para disfrutar del bloqueo de anuncios por DNS completo. Las consultas de las apps que usan otra app de VPN van por defecto al servidor DNS de esa VPN; para filtrarlas también, activa **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** (#34). Si una app de VPN tarda en conectarse, añádela en **Apps → Bypass / VPN**: sus propias consultas DNS irán directamente a la red. El interruptor cubre el DNS del sistema de las apps dentro del túnel. Una app VPN con su propio resolvedor DNS (por ejemplo fake-IP) responde esas consultas ella misma; para filtrarlas, configura `127.0.0.1:15353` como DNS de origen en esa app (abierto para apps VPN mientras el interruptor está activado; las consultas se registran bajo la app VPN) (#36).

</details>

<details>
<summary><b>¿Bloquea anuncios en los dispositivos conectados a mi punto de acceso?</b></summary>

Sí. Los portátiles, las tabletas y los televisores inteligentes conectados a tu punto de acceso tienen bloqueados a nivel de red los anuncios, los rastreadores, los anuncios emergentes y la mayoría de los avisos de cookies, sin instalar nada en ellos, además de ajuste de MSS para IPv4 + IPv6 y recuperación rápida al cambiar de SIM en Dual-SIM. La limpieza dentro de las páginas, como ocultar huecos publicitarios vacíos y filtrar YouTube, es para las aplicaciones del propio teléfono. Los dispositivos con su propio "DNS seguro" configurado de forma fija omiten el DNS del teléfono.

</details>

<details>
<summary><b>¿Funciona en Android 14–17+? ¿Qué pasa con mis otros certificados de CA?</b></summary>

Sí. Gestiona tanto Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`) como el almacén de CA de usuario (para el Root Store de Chrome 158+) sin reiniciar. Los demás certificados de CA que hayas instalado no se tocan cuando IHateAds se instala, se actualiza, se desactiva o se desinstala.

</details>

<details>
<summary><b>¿Pueden las aplicaciones confiar en mi propio certificado de CA (para un proxy de depuración, un servidor doméstico o el trabajo)?</b></summary>

Sí, sin ningún módulo adicional. Abre **Settings → Protection → Certificates**:

- **Add certificate**: sube o pega un archivo PEM, DER, CRT / CER, P7B / P7C, P12 / PFX (te pedirá su contraseña) o un archivo Android `<hash>.0`. IHateAds lo comprueba, muestra su sujeto, emisor, fecha de caducidad y huella SHA-256, y lo añade al almacén del sistema (Conscrypt APEX en Android 14+, `/system/etc/security/cacerts` en versiones anteriores) sin reiniciar. Si un certificado no está marcado como CA, recibirás una advertencia y la decisión será tuya.
- **Trust user certificates**: confía también en todas las CA que hayas instalado en los Ajustes de Android (todos los usuarios y perfiles de trabajo) y se mantiene al día cuando añades o eliminas alguna allí.

Añade solo certificados en los que confíes: una CA de confianza puede leer el tráfico HTTPS para el que se utiliza. Al eliminar un certificado, desactivar el ajuste, o desactivar o desinstalar IHateAds, solo se retira lo que añadió IHateAds; tus certificados en los Ajustes de Android nunca se modifican.

</details>

<details>
<summary><b>Solo quiero filtrado DNS. ¿Puedo prescindir de la CA raíz?</b></summary>

Sí. Desactiva **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** (clave de configuración `"system_ca_trust": false`). Así, IHateAds nunca inyecta su CA en los almacenes del sistema, de Conscrypt ni de usuario, no monta ningún `tmpfs` y no toca Certificate Transparency, ni al arrancar ni tras las actualizaciones. Si lo desactivas en caliente, se elimina lo que añadió IHateAds (las CA de otros módulos se mantienen). El filtrado HTTPS se pausa; el filtrado DNS, el firewall, el punto de acceso y WireGuard siguen funcionando. Para desactivarlo antes del primer inicio, crea el archivo `/data/adb/ihateads/disable_ca`.

</details>

<details>
<summary><b>¿Está en KernelSU Modules o en MMRL?</b></summary>

Todavía no. Está previsto incluirlo en el catálogo de [KernelSU Modules](https://modules.kernelsu.org) y en el [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (que se puede explorar en MMRL) ([#18](https://github.com/ash-iir/ihateads/issues/18)). Hasta entonces, instala el ZIP desde [Releases](https://github.com/ash-iir/ihateads/releases/latest).

</details>

## <a name="troubleshooting"></a>Solución de problemas

- **Un sitio o una app falla.** En **Registros**, busca la entrada bloqueada y toca **Permitir**. Si falla un solo sitio en un navegador filtrado, añádelo en **Ajustes → Protección → Filtrado HTTPS y omisiones → Dominios omitidos**. Si una app falla desde que activaste su filtrado HTTPS, desactívala en **Apps → HTTPS** y toca **Guardar apps**; para no filtrar nunca una app, añádela en **Apps → Omitir / VPN**.
- **Siguen saliendo anuncios.** Comprueba que la protección está activada (**Inicio**) y toca el botón **Action** del módulo para actualizar las listas de filtros. Si el DNS privado de Android tiene un nombre de host, ponlo en **Desactivado** o **Automático**.
- **No hay botón WebUI en Magisk.** Toca el botón **Action** del módulo: actualiza las listas y abre la WebUI en tu navegador. KsuWebUI y MMRL también funcionan. Si la WebUI dice que está bloqueada, ábrela de nuevo desde el gestor root.
- **Solo bloqueo DNS.** Desactiva **Ajustes → Protección → Filtrado HTTPS y omisiones → Instalar CA raíz en el sistema**: no se instala ningún certificado y el filtrado HTTPS se pausa (consulta las [preguntas frecuentes](#faq)).
- **Registros.** IHateAds no escribe ningún archivo de registro; los registros se quedan en la RAM. **Registros** muestra cada consulta con su app. Para un problema en una página, **Ajustes → Ajustes avanzados → Depuración** graba las peticiones filtradas (**Guardar archivo HAR** guarda el archivo en Download) y un registro por página.
- **Informar de un problema.** [Abre un informe de error](https://github.com/ash-iir/ihateads/issues/new/choose) con tu teléfono, versión de Android, gestor root y versión de IHateAds. Ayuda un archivo HAR o una captura de **Registros**; quita antes cualquier dato personal. Si desactivas la protección, internet sigue funcionando mientras tanto.

## <a name="uninstall"></a>Desinstalar

Elimina IHateAds en tu gestor root (**Módulos**). La limpieza se ejecuta cuando el gestor quita el módulo; en la mayoría, en el siguiente reinicio.

**Se elimina:**
- las reglas de redirección y de cortafuegos (iptables / ip6tables), la interfaz WireGuard y sus rutas;
- la IHateAds Root CA y los certificados CA que añadiste con IHateAds, de los almacenes del sistema y del usuario (los demás certificados CA se quedan); Certificate Transparency vuelve a su valor predeterminado;
- la carpeta de datos `/data/adb/ihateads/` (ajustes, listas descargadas, estadísticas).

**Se conserva:**
- una copia de seguridad, `/data/adb/ihateads-backup-<fecha>.tar.gz` (solo root): ajustes y reglas propias, perfiles WireGuard (con sus claves), userscripts, tus propios certificados CA y la IHateAds Root CA. Si vuelves a instalar IHateAds, se restaura en el primer inicio. Solo se guarda la copia más reciente, y una de más de 30 días se borra en lugar de restaurarse.
- si esa copia no se puede escribir, tus ajustes se quedan en `/data/adb/ihateads/` (solo se borran las listas y los archivos de ejecución).

Para quitarlo todo, borra también la copia: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Hecho con Rust · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">Registro de cambios</a> · <a href="https://github.com/ash-iir/ihateads/issues">Informar de un problema</a><br>Si IHateAds ha dejado tu teléfono más limpio, una ⭐ ayuda a que otros lo encuentren.</sub></div>
