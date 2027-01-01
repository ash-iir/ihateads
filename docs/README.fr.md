<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <b>Français</b> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds : bloqueur de publicités root pour Android. Sans redémarrage, sans occuper l'emplacement VPN, avec blocage des publicités sur votre point d'accès aussi.">
</picture>

<p><b>Le bloqueur de publicités Android qui va bien au-delà d'un fichier hosts.</b><br>
Un module root pour KernelSU, Magisk et APatch : filtrage DNS et HTTPS au sein des pages, pare-feu par application et blocage au niveau du réseau pour les appareils connectés à votre point d'accès, le tout dans un seul démon Rust. Votre emplacement VPN reste libre.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="Télécharger le dernier ZIP d'IHateAds"></a>

<sub>Un seul ZIP pour tous les téléphones · Android 10–17+ · mises à jour signées et vérifiées · <a href="https://github.com/ash-iir/ihateads/releases">toutes les versions</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[Installation](#install) · [Fonctionnalités](#features) · [Comparatif](#compare) · [FAQ](#faq) · [Dépannage](#troubleshooting) · [Désinstaller](#uninstall)

</div>

## <a name="install"></a>Installation

Nécessite un téléphone rooté sous **Android 10–17+** avec **KernelSU**, **APatch** ou **Magisk**.

1. Téléchargez `ihateads-…-universal.zip` (arm64-v8a, armeabi-v7a, x86_64, x86) depuis les [Releases](https://github.com/ash-iir/ihateads/releases/latest).
2. Dans votre gestionnaire root, ouvrez **Modules → Install from storage** et sélectionnez le ZIP.
3. C'est tout. La protection démarre en 2 secondes environ, **sans redémarrage**.

**Ouvrir la WebUI :** touchez **WebUI** à côté d'IHateAds dans KernelSU ou APatch. Sous Magisk, utilisez KsuWebUI ou MMRL.

<a name="verify"></a>
<details>
<summary><b>Vérifier un téléchargement (facultatif)</b></summary>

Chaque version contient `SHA256SUMS.txt` et sa signature Ed25519 `SHA256SUMS.txt.sig`. Placez les deux à côté du ZIP puis lancez :

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

Vous devez voir `ihateads-v…-universal.zip: OK` et `Signature Verified Successfully` (OpenSSL 3.0 ou plus récent). Le module fait la même vérification avant d'installer une mise à jour.

</details>

## <a name="features"></a>Fonctionnalités

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Plus de publicités sur votre téléphone ni sur votre point d'accès.</b> Toutes les applications du téléphone, ainsi que les ordinateurs portables et téléviseurs avec lesquels vous partagez sa connexion.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Un Web et un YouTube épurés.</b> Supprime les publicités YouTube, les bannières de cookies, les pop-ups et les murs anti-bloqueurs de publicités.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Touchez pour masquer n'importe quoi.</b> Sélectionnez une bannière récalcitrante dans la page et elle disparaît définitivement.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Voyez ce que contacte chaque application.</b> Journal DNS en direct par application, avec autorisation ou blocage en un geste, et un pare-feu par application.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>WireGuard sans occuper l'emplacement VPN.</b> WireGuard noyau, proxys et Kill Switch ; les autres applications VPN continuent de fonctionner.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>En cas d'échec, la connexion reste ouverte : jamais de blocage.</b> Si quoi que ce soit s'arrête, les règles sont levées ; les journaux restent en RAM.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="Votre téléphone partage son point d'accès avec un téléviseur, un ordinateur portable et une tablette. IHateAds bloque au niveau du réseau les publicités, les traqueurs, les publicités pop-up et la plupart des bannières de cookies pour chacun d'eux, sans rien installer sur ces appareils.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>Toutes les fonctionnalités</b></summary>

**Moteur DNS chiffré (DoH / DoT / IPv6)**
- Cache LRU avec mutualisation des connexions DoH et DoT, vidé automatiquement lors des basculements Wi-Fi / données mobiles / double SIM.
- 4 modes de blocage : `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Test de vitesse DNS, test de fuite DNS (avec WireGuard actif, il signale aussi le trafic IPv6 qui contourne le tunnel) et protection contre le DNS rebinding intégrés, ainsi que SafeSearch en option (Google, YouTube, Bing, DuckDuckGo).
- **Trusted Wi-Fi** : sur vos propres réseaux Wi-Fi, les protections que vous choisissez (blocage DNS, filtrage HTTPS, pare-feu, VPN) sont mises en pause ; elles se réactivent d'elles-mêmes quand vous partez.
- **Settings → Advanced settings** : durée de mémorisation des blocages, votre propre adresse de blocage, DNS d'amorçage, noms envoyés au DNS de votre propre Wi-Fi (routeur, intranet), masquage d'Encrypted Client Hello, test avant l'enregistrement d'un nouveau serveur DNS, ports HTTPS supplémentaires, plages d'IP jamais filtrées et applications autorisées à garder QUIC. Son onglet Debug enregistre un fichier HAR du trafic filtré et un journal par page des scriptlets, des erreurs et des éléments masqués.
- **Phone maker trackers** : sur les téléphones Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo et iQOO, Filters affiche une carte qui bloque d'une touche les traqueurs intégrés au téléphone.
- Listes DNS sélectionnées issues de HaGeZi, OISD, AdGuard, StevenBlack et Peter Lowe, actualisées automatiquement selon votre planning (de toutes les 6 h à tous les 7 jours, 24 h par défaut, heure de la journée et Wi-Fi uniquement en option) ou manuellement.

**Filtrage HTTPS sélectif**
- S'applique uniquement aux navigateurs et applications de votre choix (Chrome, DuckDuckGo et Brave configurés automatiquement ; Firefox/Gecko exclus par défaut). Les services bancaires, les paiements, les flux vidéo et les téléchargements passent toujours directement.
- Moteur de filtrage (adblock-rust) pour les navigateurs filtrés : règles réseau, filtres cosmétiques et scriptlets issus des listes de filtres Web (filtres uBlock avec quick fixes, unbreak, privacy et badware, EasyList, EasyPrivacy, Fanboy, URLhaus, les listes Brave et une liste régionale). Supprime les publicités YouTube, les bannières de consentement aux cookies et les requêtes des traqueurs ; la bibliothèque de scriptlets est téléchargée à l'exécution, comme une liste de filtres.
- Masque également les murs anti-bloqueurs de publicités et réduit les emplacements publicitaires vides.
- **Auto-reject cookie banners** (Filters → Shields, activé par défaut) : les fenêtres de cookies reçoivent la réponse **Reject all** ou **Only necessary**, pour que les sites retiennent votre refus. Aucun bouton d'acceptation n'est jamais touché et aucune autre page n'est ouverte.
- **Scam warning page** (Filters → Shields, activé par défaut) : quand un navigateur filtré ouvre un site qu’une liste de sécurité classe comme arnaque ou hameçonnage, une page d’alerte claire s’affiche au lieu d’une erreur de connexion, avec **Close tab** (Chrome), **Go back**, **Continue anyway** (autorisé 1 heure) et **Add to allow list**. Le site n’est jamais contacté. Utilise les listes de sécurité activées (uBO Badware Risks par défaut ; HaGeZi TIF et Badware Hoster si tu les actives).
- Sélecteur d'éléments dans la page : touchez une bannière pour la masquer définitivement ; **Parent** et **Child** affinent la sélection.
- Exécute vos propres UserScripts avec l’API de script standard `GM_*` : installation en un geste depuis les stores de scripts (avec ce que le script demande, avant), requêtes inter-sites limitées aux hôtes `@connect` du script, commandes de menu, téléchargements dans le dossier Download, vérification des mises à jour, erreurs récentes et options par script pour le désactiver sur certains sites, l’exécuter sur les sites mobiles (`m.`) ou charger ses sites en version ordinateur.
- Ne touche pas aux CAPTCHA (Cloudflare Turnstile, hCaptcha, reCAPTCHA), aux fenêtres de connexion/OAuth ni aux barres de recherche.

**Privacy Shield**
- Supprime les paramètres de suivi (`utm_*`, `fbclid`, `gclid`, `si`, `igsh` et d'autres) avant que les requêtes ne quittent votre téléphone.
- **Clean links** : la barre d'adresse, les liens copiés par appui long et les boutons **Copy link** et **Share** des sites donnent eux aussi des liens propres.
- **Privacy report** (Home → Statistics) : une image prête à partager qui montre combien de publicités et de traqueurs ont été bloqués et où se trouvent les serveurs bloqués. Créée sur le téléphone, uniquement des chiffres ; les noms des applications n'apparaissent que si vous les activez.
- Bloque les fuites d'adresse IP locale via WebRTC tout en laissant fonctionner les appels Google Meet, Discord et WhatsApp Web.
- Envoie les en-têtes Global Privacy Control (GPC) et masque l'empreinte liée à la batterie.

**WireGuard, proxy et pare-feu**
- WireGuard noyau (`wg0.conf`), profils de proxy SOCKS5 et HTTP avec un Kill Switch strict IPv4 + IPv6, sans utiliser l'emplacement VPN d'Android.
- Scan Live trouve des proxys publics fonctionnels et remplace celui qui se déconnecte ; la carte du proxy indique s'il répond, sa vitesse et propose un bouton **Check now**.
- Si votre propre serveur WireGuard ne répond plus, IHateAds se reconnecte une fois, puis désactive le VPN pour qu'Internet continue de fonctionner (avec le Kill Switch activé, le trafic reste bloqué).
- Split tunneling par inclusion/exclusion, compatible avec le profil professionnel et les applications clonées.
- Pare-feu par application (Wi-Fi / données mobiles / les deux, en itinérance uniquement, réseau local, selon un horaire, et nouvelles applications bloquées dès le départ), Gaming Bypass et une liste App Bypass complète. Règles de contournement SNI/DPI par domaine ou par application.
- **Focus mode** (Apps → Firewall) : coupe l'accès à Internet des applications que vous marquez pendant 30 minutes, 1 heure ou 2 heures, ou à des heures fixes. Il s'arrête tout seul ; **Stop** y met fin plus tôt.

**Point d'accès 5G et double SIM**
- Les appareils connectés au point d'accès bénéficient du blocage, au niveau du réseau, des publicités, des traqueurs, des publicités pop-up et de la plupart des bannières de cookies, sans rien installer sur ces appareils.
- La récupération rapide après un changement de réseau ou de SIM vide automatiquement les sockets obsolètes et le cache DNS.
- MSS clamping IPv4 + IPv6, pour que le streaming vidéo via le point d'accès ne se bloque pas.

**Une gestion des autorités de certification sans conflit**
- Confiance des AC sans redémarrage pour Conscrypt APEX et le magasin d'AC utilisateur, Certificate Transparency compris.
- Rendez n'importe quel certificat d'AC approuvé par le système depuis **Settings → Protection → Certificates** : importez ou collez un fichier PEM, DER, CRT / CER, P7B / P7C, P12 / PFX ou un fichier Android `<hash>.0`, ou activez **Trust user certificates** pour approuver tout ce qui est installé dans les paramètres Android. Aucun autre module n'est nécessaire.
- Les autres certificats d'AC que vous avez installés restent intacts ; la désactivation et la désinstallation ne retirent que ce qu'IHateAds a ajouté.
- Vous ne voulez que le DNS ? Désactivez la Root CA (voir la [FAQ](#faq)).

</details>

## <a name="compare"></a>Comparatif

IHateAds offre les huit fonctionnalités, gratuitement et sous licence MIT. Voici comment s'en sortent un bloqueur à fichier hosts, une application basée sur un VPN et le DNS privé.

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="Tableau comparatif : IHateAds possède les huit fonctionnalités. AdAway, AdGuard et le DNS privé en manquent chacun plusieurs ou présentent une contrepartie. Le tableau complet figure dans la version texte ci-dessous.">
</picture>

<details>
<summary><b>Version texte du comparatif</b></summary>

| Fonctionnalité | IHateAds | AdAway (hosts, root) | AdGuard (application Android) | DNS privé (intégré) |
| :--- | :---: | :---: | :---: | :---: |
| Installation et mise à jour sans redémarrage | ✅ Oui, en 2 s environ | ⚠️ Redémarrage parfois nécessaire | ✅ Oui | ✅ Oui |
| Laisse l'emplacement VPN libre | ✅ Oui | ✅ Oui | ⚠️ Selon le mode ; le mode proxy root évite le VPN | ✅ Oui |
| Blocage des publicités, traqueurs et pop-ups pour les appareils du point d'accès | ✅ Oui, ainsi que la plupart des bannières de cookies | ⚠️ Partiel | ❌ Non | ❌ Non |
| Filtrage cosmétique, des cookies et de YouTube dans les pages | ✅ Oui | ❌ Non | ✅ Oui, payant | ❌ Non |
| Pare-feu Wi-Fi / données mobiles par application | ✅ Oui | ❌ Non | ✅ Oui, payant | ❌ Non |
| Journal DNS en direct par application, autoriser/bloquer en un geste | ✅ Oui | ❌ Non | ✅ Oui | ⚠️ Sans identification de l'application |
| WireGuard root, proxy et contournement DPI | ✅ Oui | ❌ Non | ❌ Non | ❌ Non |
| Open source et gratuit | ✅ Oui, MIT | ✅ Oui | ❌ Non | ⚠️ Service hébergé |

<sub>AdAway = blocage par fichier hosts en mode root · AdGuard = l'application Android · DNS privé = le paramètre intégré d'Android.</sub>

</details>

<details>
<summary><b>En une ligne chacun</b></summary>

- **Face à AdAway (root) :** aucun redémarrage pour l'installation ou les mises à jour, blocage des publicités, traqueurs et pop-ups pour les appareils du point d'accès, ainsi que filtrage cosmétique HTTPS, pare-feu par application et journal DNS en direct par application.
- **Face à AdGuard (application) :** le pare-feu par application et le filtrage HTTPS dans les pages sont ici gratuits et open source (payants dans AdGuard), avec en plus le blocage des publicités, traqueurs et pop-ups pour les appareils du point d'accès et WireGuard root.
- **Face au DNS privé :** bloque par application avec un journal indiquant l'application, filtre l'intérieur des pages et ajoute un pare-feu ainsi que le blocage pour les appareils du point d'accès.

</details>

## <a name="webui"></a>WebUI

Quatre designs véritablement distincts, et pas seulement des couleurs d'accentuation, à changer d'un geste dans **Settings → Appearance**. Adaptée aux écrans AMOLED, disponible en **16 langues** avec prise en charge complète de l'écriture de droite à gauche (RTL).

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="Accueil : état de la protection, part des requêtes bloquées et les dernières 24 heures"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="Listes de filtres : listes DNS avec nombre de règles et dernière mise à jour"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="Journal DNS en direct : chaque requête avec son appli, bloquée ou autorisée, avec Autoriser ou Bloquer en un geste"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="Réglages : serveur DNS, filtrage HTTPS, certificats et confidentialité"></picture>
</div>

<div align="center"><sub>Accueil · Listes de filtres · Journal des requêtes en direct · Réglages, avec le thème Swiss OLED (clair ou sombre, comme votre thème GitHub). Données d'exemple.</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="Les quatre thèmes de la WebUI sous forme de nuanciers : Spatial Glass, Swiss OLED, Material Expressive et Aurora Alive."></div>

<sub>Les nuanciers reprennent les couleurs propres à chaque thème de la WebUI. Onglets : <b>Accueil</b> · <b>Filtres</b> · <b>Applis</b> · <b>Journaux</b> · <b>Réglages</b></sub>

<details>
<summary><b>Les 4 thèmes et les 16 langues</b></summary>

- **Spatial Glass** (par défaut) : carte d'en-tête scindée, surfaces en verre translucide, dock flottant en forme de pilule.
- **Swiss OLED** : clair ou sombre en `#000` pur (suit votre téléphone par défaut, ou choisissez **Clair** / **Sombre**), avec un cadran de protection animé, des graphiques horaires interactifs, des raccourcis sur l'accueil vers vos réglages favoris et des réglages qui s'ouvrent en fenêtres flottantes.
- **Material Expressive** : conteneurs tonaux Material 3 avec un bouton d'alimentation qui change de forme.
- **Aurora Alive** : en-tête d'ambiance animé avec des puces d'état en orbite.

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>Sous le capot

Un seul binaire Rust (`ihateadsd`) fonctionne derrière des règles iptables / ip6tables, de sorte qu'il n'a jamais besoin de l'emplacement VPN d'Android. Un watchdog (`supervise.sh`) laisse la connexion ouverte s'il venait à s'arrêter.

<details>
<summary><b>Schéma d'architecture</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="Les applications et les appareils du point d'accès passent par des règles iptables (sans emplacement VPN) jusqu'au démon Rust ihateadsd, qui assure le DNS (DoH/DoT), le filtrage HTTPS pour les applications choisies et WireGuard/proxy, pour un Internet épuré. Un watchdog laisse la connexion ouverte si le démon s'arrête.">
</picture>

</details>

<details>
<summary><b>Sécurité et compilation depuis les sources</b></summary>

- Écrit en **Rust**, un langage sûr en mémoire, avec plus de 290 tests Rust automatisés ainsi que des tests JS et shell, et une **CI GitHub Actions sur 4 ABI** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Chaque version publie un **`SHA256SUMS.txt` signé Ed25519**, que le système de mise à jour intégré vérifie avant l'installation.
- Les journaux restent uniquement en RAM. Les paramètres sont stockés dans `/data/adb/ihateads/` et sauvegardés automatiquement lors de la désinstallation.
- Le retrait des AC est non destructif : les autres certificats d'AC que vous avez installés sont conservés lors de la désactivation ou de la désinstallation.

Le ZIP du module est compilé uniquement à partir de ce dépôt (démon Rust dans `src/`, scripts et WebUI dans `module/`). La procédure de référence est [`.github/workflows/release.yml`](../.github/workflows/release.yml) ; en local :

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` crée un ZIP arm64 mono-architecture à partir de `target/release/ihateadsd`.

</details>

## <a name="faq"></a>FAQ

<details>
<summary><b>Peut-il couper ma connexion Internet ?</b></summary>

Non. Un watchdog (`supervise.sh`) surveille le démon et laisse la connexion ouverte si quoi que ce soit s'arrête : les règles de redirection sont levées et votre connexion Internet continue de fonctionner normalement.

</details>

<details>
<summary><b>Les applications bancaires, les jeux, les CAPTCHA ou les appels vidéo risquent-ils de ne plus fonctionner ?</b></summary>

Non. Les domaines bancaires, de paiement, des administrations et des CAPTCHA ne sont jamais interceptés. Les appels vidéo (Google Meet, Discord, WhatsApp Web) fonctionnent avec Privacy Shield activé. Ajoutez vos jeux à **Gaming Bypass**, ou placez n'importe quelle application dans la liste **Bypass** pour que son trafic ne soit pas filtré.

</details>

<details>
<summary><b>J'utilise le DNS privé ou une autre application VPN. Sont-ils compatibles ?</b></summary>

Oui. IHateAds n'occupe jamais l'emplacement VPN d'Android : n'importe quelle application VPN peut donc fonctionner en parallèle. Si le DNS privé est réglé sur un nom d'hôte personnalisé, Android contourne le DNS local (Internet fonctionne toujours) ; réglez le DNS privé sur **Off** ou **Automatic** pour bénéficier du blocage complet des publicités au niveau DNS. Les requêtes des applis qui passent par une autre appli VPN vont par défaut au serveur DNS de ce VPN ; pour les filtrer aussi, activez **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** (#34). Si une appli VPN met longtemps à se connecter, ajoutez-la dans **Apps → Bypass / VPN** : ses propres requêtes DNS partent alors directement sur le réseau. L'interrupteur couvre le DNS système des apps dans le tunnel. Une app VPN avec son propre résolveur DNS (par exemple fake-IP) répond elle-même à ces requêtes ; pour les filtrer, définissez `127.0.0.1:15353` comme DNS amont dans cette app (ouvert aux apps VPN tant que l'interrupteur est activé ; les requêtes sont journalisées sous l'app VPN) (#36).

</details>

<details>
<summary><b>Bloque-t-il les publicités sur les appareils connectés à mon point d'accès ?</b></summary>

Oui. Les ordinateurs portables, tablettes et téléviseurs connectés à votre point d'accès bénéficient du blocage, au niveau du réseau, des publicités, des traqueurs, des publicités pop-up et de la plupart des bannières de cookies, sans rien installer sur ces appareils, ainsi que du MSS clamping IPv4 + IPv6 et d'une récupération rapide lors des basculements double SIM. Le nettoyage au sein des pages, comme le masquage des emplacements publicitaires vides et le filtrage de YouTube, est réservé aux applications du téléphone lui-même. Les appareils disposant de leur propre « DNS sécurisé » codé en dur contournent le DNS du téléphone.

</details>

<details>
<summary><b>Fonctionne-t-il sous Android 14–17+ ? Et mes autres certificats d'AC ?</b></summary>

Oui. Il prend en charge à la fois Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`) et le magasin d'AC utilisateur (pour le Root Store de Chrome 158+), sans redémarrage. Les autres certificats d'AC que vous avez installés restent intacts lorsqu'IHateAds est installé, mis à jour, désactivé ou désinstallé.

</details>

<details>
<summary><b>Les applications peuvent-elles approuver mon propre certificat d'AC (pour un proxy de débogage, un serveur domestique ou le travail) ?</b></summary>

Oui, sans module supplémentaire. Ouvrez **Settings → Protection → Certificates** :

- **Add certificate** : importez ou collez un fichier PEM, DER, CRT / CER, P7B / P7C, P12 / PFX (son mot de passe vous sera demandé) ou un fichier Android `<hash>.0`. IHateAds le vérifie, affiche son sujet, son émetteur, sa date d'expiration et son empreinte SHA-256, puis l'ajoute au magasin système (Conscrypt APEX sous Android 14+, `/system/etc/security/cacerts` auparavant), sans redémarrage. Un certificat qui n'est pas marqué comme AC déclenche un avertissement, et c'est vous qui décidez.
- **Trust user certificates** : approuve également toutes les AC que vous avez installées dans les paramètres Android (tous les utilisateurs et profils professionnels), et suit les ajouts et suppressions que vous y effectuez.

N'ajoutez que des certificats de confiance : une AC approuvée peut lire le trafic HTTPS pour lequel elle est utilisée. Retirer un certificat, désactiver ce paramètre, ou désactiver ou désinstaller IHateAds ne retire que ce qu'IHateAds a ajouté ; vos certificats dans les paramètres Android ne sont jamais modifiés.

</details>

<details>
<summary><b>Je veux uniquement le filtrage DNS. Puis-je me passer de la Root CA ?</b></summary>

Oui. Désactivez **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** (clé de configuration `"system_ca_trust": false`). IHateAds n'injecte alors jamais son AC dans les magasins système, Conscrypt ou utilisateur, ne monte aucun `tmpfs` et ne touche pas à Certificate Transparency, au démarrage comme après les mises à jour. La désactivation à chaud retire ce qu'IHateAds a ajouté (les AC des autres modules sont conservées). Le filtrage HTTPS est suspendu ; le filtrage DNS, le pare-feu, le point d'accès et WireGuard continuent de fonctionner. Pour refuser dès avant le premier démarrage, créez le fichier `/data/adb/ihateads/disable_ca`.

</details>

<details>
<summary><b>Est-il disponible sur KernelSU Modules ou MMRL ?</b></summary>

Pas encore. Le référencement dans le catalogue [KernelSU Modules](https://modules.kernelsu.org) et dans le [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (consultable dans MMRL) est prévu ([#18](https://github.com/ash-iir/ihateads/issues/18)). D'ici là, installez le ZIP depuis les [Releases](https://github.com/ash-iir/ihateads/releases/latest).

</details>

## <a name="troubleshooting"></a>Dépannage

- **Un site ou une appli ne fonctionne plus.** Dans **Journaux**, trouvez l'entrée bloquée et touchez **Autoriser**. Si un seul site ne fonctionne plus dans un navigateur filtré, ajoutez-le dans **Réglages → Protection → Filtrage HTTPS et contournements → Domaines contournés**. Si une appli ne fonctionne plus depuis que vous avez activé son filtrage HTTPS, désactivez-la dans **Applis → HTTPS** et touchez **Enregistrer les applis** ; pour ne jamais filtrer une appli, ajoutez-la dans **Applis → Contournement / VPN**.
- **Des pubs s'affichent encore.** Vérifiez que la protection est active (**Accueil**) et touchez le bouton **Action** du module pour mettre à jour les listes de filtres. Si le DNS privé d'Android est réglé sur un nom d'hôte, réglez-le sur **Désactivé** ou **Automatique**.
- **Pas de bouton WebUI sous Magisk.** Touchez le bouton **Action** du module : il met à jour les listes et ouvre la WebUI dans votre navigateur. KsuWebUI et MMRL fonctionnent aussi. Si la WebUI indique qu'elle est verrouillée, rouvrez-la depuis le gestionnaire root.
- **Blocage DNS uniquement.** Désactivez **Réglages → Protection → Filtrage HTTPS et contournements → Installer l’AC racine dans le système** : aucun certificat n'est installé et le filtrage HTTPS est mis en pause (voir la [FAQ](#faq)).
- **Journaux.** IHateAds n'écrit aucun fichier journal ; les journaux restent en RAM. **Journaux** affiche chaque requête avec son appli. Pour un problème de page, **Réglages → Réglages avancés → Débogage** enregistre les requêtes filtrées (**Enregistrer le fichier HAR** place le fichier dans Download) et un journal par page.
- **Signaler un problème.** [Ouvrez un rapport de bug](https://github.com/ash-iir/ihateads/issues/new/choose) avec votre téléphone, la version d'Android, le gestionnaire root et la version d'IHateAds. Un fichier HAR ou une capture de **Journaux** aide ; retirez d'abord toute donnée personnelle. Désactiver la protection garde Internet fonctionnel en attendant.

## <a name="uninstall"></a>Désinstaller

Supprimez IHateAds dans votre gestionnaire root (**Modules**). Le nettoyage s'exécute quand le gestionnaire retire le module, au prochain redémarrage pour la plupart des gestionnaires.

**Supprimé :**
- les règles de redirection et de pare-feu (iptables / ip6tables), l'interface WireGuard et ses routes ;
- l'IHateAds Root CA et les certificats CA que vous avez ajoutés via IHateAds, des magasins système et utilisateur (les autres certificats CA restent) ; Certificate Transparency revient au réglage par défaut ;
- le dossier de données `/data/adb/ihateads/` (réglages, listes téléchargées, statistiques).

**Conservé :**
- une sauvegarde, `/data/adb/ihateads-backup-<date>.tar.gz` (lisible par root uniquement) : réglages et règles perso, profils WireGuard (avec leurs clés), userscripts, vos propres certificats CA et l'IHateAds Root CA. En réinstallant IHateAds, elle est restaurée au premier démarrage. Seule la sauvegarde la plus récente est gardée ; une sauvegarde de plus de 30 jours est supprimée au lieu d'être restaurée.
- si cette sauvegarde ne peut pas être écrite, vos réglages restent dans `/data/adb/ihateads/` (seuls les listes et les fichiers d'exécution sont supprimés).

Pour tout supprimer, effacez aussi la sauvegarde : `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Développé en Rust · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">Journal des modifications</a> · <a href="https://github.com/ash-iir/ihateads/issues">Signaler un problème</a><br>Si IHateAds a rendu votre téléphone plus propre, une ⭐ aide d'autres personnes à le découvrir.</sub></div>
