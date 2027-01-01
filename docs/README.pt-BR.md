<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <b>Português</b> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: bloqueador de anúncios root para Android. Sem reiniciar, sem ocupar o slot de VPN e com bloqueio de anúncios também no seu hotspot.">
</picture>

<p><b>O bloqueador de anúncios para Android que vai além de um arquivo hosts.</b><br>
Um módulo root para KernelSU, Magisk e APatch: filtragem DNS e HTTPS dentro das páginas, um firewall por app e bloqueio em nível de rede para os dispositivos do seu hotspot, tudo em um único daemon em Rust. Seu slot de VPN continua livre.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="Baixar o ZIP mais recente do IHateAds"></a>

<sub>Um único ZIP para todos os celulares · Android 10–17+ · atualizações assinadas e verificadas · <a href="https://github.com/ash-iir/ihateads/releases">todas as versões</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[Instalação](#install) · [Recursos](#features) · [Comparativo](#compare) · [Perguntas frequentes](#faq) · [Solução de problemas](#troubleshooting) · [Desinstalar](#uninstall)

</div>

## <a name="install"></a>Instalação

Requer um celular com root no **Android 10–17+** com **KernelSU**, **APatch** ou **Magisk**.

1. Baixe `ihateads-…-universal.zip` (arm64-v8a, armeabi-v7a, x86_64, x86) em [Releases](https://github.com/ash-iir/ihateads/releases/latest).
2. No seu gerenciador de root, abra **Modules → Install from storage** e escolha o ZIP.
3. Pronto. A proteção começa em cerca de 2 segundos, **sem reiniciar**.

**Abrir a WebUI:** toque em **WebUI** ao lado do IHateAds no KernelSU ou no APatch. No Magisk, use o KsuWebUI ou o MMRL.

<a name="verify"></a>
<details>
<summary><b>Verificar um download (opcional)</b></summary>

Cada versão traz `SHA256SUMS.txt` e a assinatura Ed25519 dele, `SHA256SUMS.txt.sig`. Coloque os dois ao lado do ZIP e execute:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

Você deve ver `ihateads-v…-universal.zip: OK` e `Signature Verified Successfully` (requer OpenSSL 3.0 ou mais recente). O atualizador do app faz a mesma verificação antes de instalar uma atualização.

</details>

## <a name="features"></a>Recursos

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Anúncios eliminados no celular e no hotspot.</b> Em todos os apps do celular e também nos notebooks e TVs com que você compartilha a conexão.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Web e YouTube limpos.</b> Remove anúncios do YouTube, banners de cookies, pop-ups e bloqueios anti-adblock.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Toque para ocultar qualquer coisa.</b> Selecione na página aquele banner teimoso e ele some de vez.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Veja com quem cada app se conecta.</b> Log de DNS ao vivo por app, com permitir ou bloquear em um toque, além de um firewall por app.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>WireGuard sem ocupar o slot de VPN.</b> WireGuard no kernel, proxies e um Kill Switch; outros apps de VPN continuam funcionando.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Em caso de falha, libera tudo: você nunca fica sem conexão.</b> Se algo parar, as regras são removidas; os logs ficam na RAM.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="Seu celular compartilha o hotspot com uma TV, um notebook e um tablet. O IHateAds bloqueia anúncios, rastreadores, anúncios pop-up e a maioria dos banners de cookies em nível de rede para cada um deles, sem precisar instalar nada nesses dispositivos.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>Todos os recursos</b></summary>

**Mecanismo de DNS criptografado (DoH / DoT / IPv6)**
- Cache LRU com pool de conexões DoH e DoT, limpo automaticamente ao alternar entre Wi-Fi, dados móveis ou Dual-SIM.
- 4 modos de bloqueio: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Teste de velocidade de DNS, teste de vazamento de DNS (com o WireGuard ativo, também avisa quando o tráfego IPv6 passa por fora do túnel), proteção contra DNS rebinding e SafeSearch opcional (Google, YouTube, Bing, DuckDuckGo) integrados.
- **Trusted Wi-Fi**: nas suas próprias redes Wi-Fi, pausa as proteções que você escolher (bloqueio de DNS, filtragem HTTPS, firewall, VPN); elas voltam sozinhas quando você sai.
- **Settings → Advanced settings**: por quanto tempo os bloqueios ficam guardados, seu próprio endereço de bloqueio, DNS de bootstrap, nomes que vão para o DNS do seu próprio Wi-Fi (roteador, intranet), ocultar o Encrypted Client Hello, um teste antes de salvar um novo servidor DNS, portas HTTPS extras, faixas de IP que nunca são filtradas e apps que podem continuar usando QUIC. A aba Debug grava um arquivo HAR do tráfego filtrado e um log por página de scriptlets, erros e elementos ocultos.
- **Phone maker trackers**: em celulares Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo e iQOO, a aba Filters mostra um card que bloqueia com um toque os rastreadores embutidos no aparelho.
- Listas de DNS selecionadas de HaGeZi, OISD, AdGuard, StevenBlack e Peter Lowe, atualizadas automaticamente na frequência que você definir (a cada 6 h até 7 dias, padrão de 24 h, com horário do dia e somente Wi-Fi opcionais) ou manualmente.

**Filtragem HTTPS seletiva**
- Atua apenas nos navegadores e apps que você escolher (Chrome, DuckDuckGo e Brave são configurados automaticamente; Firefox/Gecko fica excluído por padrão). Bancos, pagamentos, streams de vídeo e downloads sempre passam direto.
- Mecanismo de filtragem (adblock-rust) para os navegadores filtrados: regras de rede, filtros cosméticos e scriptlets das listas de filtros da web (filtros do uBlock com correções rápidas, unbreak, privacidade e badware, EasyList, EasyPrivacy, Fanboy, URLhaus, as listas do Brave e uma lista regional). Remove anúncios do YouTube, banners de consentimento de cookies e requisições de rastreadores; a biblioteca de scriptlets é baixada em tempo de execução, como uma lista de filtros.
- Também oculta bloqueios anti-adblock e recolhe contêineres de anúncios vazios.
- **Auto-reject cookie banners** (Filters → Shields, ativado por padrão): os pop-ups de cookies são respondidos com **Reject all** ou **Only necessary**, para que os sites lembrem a sua recusa. Nunca toca em um botão de aceitar e nunca abre outra página.
- **Scam warning page** (Filters → Shields, ativado por padrão): quando um navegador filtrado abre um site que uma lista de segurança marca como golpe ou phishing, aparece uma página de aviso clara em vez de um erro de conexão, com **Close tab** (Chrome), **Go back**, **Continue anyway** (liberado por 1 hora) e **Add to allow list**. O site nunca é contatado. Usa as listas de segurança que você ativou (uBO Badware Risks por padrão; HaGeZi TIF e Badware Hoster quando ativadas).
- Seletor de elementos na página: toque em um banner para ocultá-lo de vez; **Parent** e **Child** ajustam com precisão o que é selecionado.
- Executa seus próprios UserScripts com a API padrão `GM_*`: instalação com um toque pelas lojas de scripts (mostrando antes o que o script pede), requisições entre sites limitadas aos hosts `@connect` do script, comandos de menu, downloads para a pasta Download, verificação de atualizações, erros recentes e opções por script para desativá-lo em sites escolhidos, executá-lo em sites móveis (`m.`) ou carregar seus sites na versão desktop.
- Não interfere em CAPTCHAs (Cloudflare Turnstile, hCaptcha, reCAPTCHA), janelas de login/OAuth nem barras de pesquisa.

**Escudo de privacidade**
- Remove parâmetros de rastreamento (`utm_*`, `fbclid`, `gclid`, `si`, `igsh` e outros) antes que as requisições saiam do seu celular.
- **Clean links**: a barra de endereço, os links que você mantém pressionados e copia, e os próprios botões **Copy link** e **Share** dos sites também geram links limpos.
- **Privacy report** (Home → Statistics): uma imagem pronta para compartilhar mostrando quantos anúncios e rastreadores foram bloqueados e onde ficam os servidores bloqueados. Gerada no celular, só com números; os nomes dos apps só aparecem se você ativá-los.
- Bloqueia vazamentos de IP local via WebRTC, enquanto as chamadas do Google Meet, Discord e WhatsApp Web continuam funcionando.
- Envia cabeçalhos Global Privacy Control (GPC) e mascara o fingerprinting baseado na bateria.

**WireGuard, proxy e firewall**
- WireGuard no kernel (`wg0.conf`), perfis de proxy SOCKS5 e HTTP com um Kill Switch rigoroso para IPv4 + IPv6, sem usar o slot de VPN do Android.
- O Scan Live encontra proxies públicos que funcionam e substitui aquele que ficar offline; o card do proxy mostra se ele responde, a velocidade e um botão **Check now**.
- Se o seu próprio servidor WireGuard parar de responder, o IHateAds reconecta uma vez e depois desliga a VPN para a internet continuar funcionando (com o Kill Switch ativo, o tráfego continua bloqueado).
- Split tunneling com inclusão/exclusão e suporte a Perfil de trabalho e apps clonados.
- Firewall por app (Wi-Fi / Dados móveis / Ambos, só em roaming, rede local, por horário e apps novos bloqueados desde o início), Gaming Bypass e uma lista completa de App Bypass. Regras de contorno de SNI/DPI por domínio ou app.
- **Focus mode** (Apps → Firewall): desconecta da internet os apps que você marcar por 30 minutos, 1 hora ou 2 horas, ou em horários definidos. Termina sozinho; **Stop** encerra antes.

**Hotspot 5G e Dual-SIM**
- Os dispositivos do hotspot têm anúncios, rastreadores, anúncios pop-up e a maioria dos banners de cookies bloqueados em nível de rede, sem precisar instalar nada neles.
- A recuperação rápida após uma troca de rede ou de SIM limpa automaticamente sockets obsoletos e o DNS.
- MSS clamping para IPv4 + IPv6, para que o streaming de vídeo pelo hotspot não trave.

**Confiança em CA que não causa conflitos**
- Confiança em CA sem reiniciar para o Conscrypt APEX e o repositório de CAs do usuário, com o Certificate Transparency resolvido.
- Torne qualquer certificado de CA confiável pelo sistema em **Settings → Protection → Certificates**: envie ou cole um arquivo PEM, DER, CRT / CER, P7B / P7C, P12 / PFX ou um arquivo Android `<hash>.0`, ou ative **Trust user certificates** para confiar em tudo o que estiver instalado nas Configurações do Android. Nenhum outro módulo é necessário.
- Outros certificados de CA que você instalou permanecem intactos; desativar ou desinstalar remove apenas o que o IHateAds adicionou.
- Quer só o DNS? Desative a CA raiz (veja as [perguntas frequentes](#faq)).

</details>

## <a name="compare"></a>Comparativo

O IHateAds faz as oito coisas, de graça e sob a licença MIT. Veja como se comparam um bloqueador por arquivo hosts, um app baseado em VPN e o DNS privado.

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="Gráfico comparativo: o IHateAds tem os oito recursos. AdAway, AdGuard e DNS privado deixam de ter vários deles ou têm alguma ressalva. A tabela completa está na versão em texto abaixo.">
</picture>

<details>
<summary><b>Versão em texto do comparativo</b></summary>

| Recurso | IHateAds | AdAway (hosts, root) | AdGuard (app para Android) | DNS privado (nativo) |
| :--- | :---: | :---: | :---: | :---: |
| Instala e atualiza sem reiniciar | ✅ Sim, cerca de 2 s | ⚠️ Pode exigir reinicialização | ✅ Sim | ✅ Sim |
| Deixa o slot de VPN livre | ✅ Sim | ✅ Sim | ⚠️ Depende do modo; o modo proxy root evita a VPN | ✅ Sim |
| Bloqueio de anúncios, rastreadores e pop-ups para dispositivos do hotspot | ✅ Sim, além da maioria dos banners de cookies | ⚠️ Parcial | ❌ Não | ❌ Não |
| Filtragem cosmética, de cookies e do YouTube dentro da página | ✅ Sim | ❌ Não | ✅ Sim, pago | ❌ Não |
| Firewall Wi-Fi / dados móveis por app | ✅ Sim | ❌ Não | ✅ Sim, pago | ❌ Não |
| Log de DNS ao vivo por app, permitir/bloquear em 1 toque | ✅ Sim | ❌ Não | ✅ Sim | ⚠️ Sem identificação do app |
| WireGuard root, proxy e contorno de DPI | ✅ Sim | ❌ Não | ❌ Não | ❌ Não |
| Código aberto e gratuito | ✅ Sim, MIT | ✅ Sim | ❌ Não | ⚠️ Serviço hospedado |

<sub>AdAway = bloqueio por arquivo hosts no modo root · AdGuard = o app para Android · DNS privado = a configuração nativa do Android.</sub>

</details>

<details>
<summary><b>Em uma linha cada</b></summary>

- **vs. AdAway (root):** sem reiniciar para instalar ou atualizar, bloqueio de anúncios, rastreadores e pop-ups para dispositivos do hotspot, além de filtragem cosmética HTTPS, firewall por app e log de DNS ao vivo por app.
- **vs. AdGuard (app):** o firewall por app e a filtragem HTTPS dentro das páginas são gratuitos e de código aberto aqui (pagos no AdGuard), além do bloqueio de anúncios, rastreadores e pop-ups para dispositivos do hotspot e do WireGuard root.
- **vs. DNS privado:** bloqueia por app com um log que identifica cada app, filtra dentro das páginas e adiciona firewall e bloqueio para dispositivos do hotspot.

</details>

## <a name="webui"></a>WebUI

Quatro designs realmente diferentes, não apenas cores de destaque, alternados com um toque em **Settings → Appearance**. Ideal para AMOLED, em **16 idiomas** com suporte completo a RTL.

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="Início: status da proteção, parcela de consultas bloqueadas e as últimas 24 horas"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="Listas de filtros: listas DNS com número de regras e última atualização"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="Log de DNS ao vivo: cada consulta com o app, bloqueada ou permitida, com Permitir ou Bloquear em um toque"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="Configurações: servidor DNS, filtragem HTTPS, certificados e privacidade"></picture>
</div>

<div align="center"><sub>Início · Listas de filtros · Logs de consultas ao vivo · Configurações, no tema Swiss OLED (claro ou escuro, como o seu tema do GitHub). Dados de exemplo.</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="Os quatro temas da WebUI como amostras de cores: Spatial Glass, Swiss OLED, Material Expressive e Aurora Alive."></div>

<sub>As amostras usam as cores de cada tema na própria WebUI. Abas: <b>Início</b> · <b>Filtros</b> · <b>Apps</b> · <b>Logs</b> · <b>Configurações</b></sub>

<details>
<summary><b>Os 4 temas e os 16 idiomas</b></summary>

- **Spatial Glass** (padrão): cartão principal dividido, superfícies de vidro translúcido e dock flutuante em formato de pílula.
- **Swiss OLED**: claro ou escuro em `#000` puro (segue o seu celular por padrão, ou escolha **Claro** / **Escuro**), com um indicador de proteção animado, gráficos por hora interativos, atalhos no Início para suas configurações favoritas e configurações que abrem em pop-ups flutuantes.
- **Material Expressive**: contêineres tonais do Material 3 com um botão de energia que muda de forma.
- **Aurora Alive**: destaque ambiente animado com chips de status em órbita.

Idiomas (detecção automática): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>Por dentro

Um único binário em Rust (`ihateadsd`) opera por trás de regras de iptables / ip6tables, então nunca precisa do slot de VPN do Android. Um watchdog (`supervise.sh`) libera o tráfego sem filtragem caso ele pare.

<details>
<summary><b>Diagrama da arquitetura</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="Apps e dispositivos do hotspot passam por regras de iptables (sem slot de VPN) até o daemon em Rust ihateadsd, que executa DNS (DoH/DoT), filtragem HTTPS para os apps escolhidos e WireGuard/proxy, entregando uma internet limpa. Um watchdog libera o tráfego sem filtragem se o daemon parar.">
</picture>

</details>

<details>
<summary><b>Segurança e compilação a partir do código-fonte</b></summary>

- Escrito em **Rust**, uma linguagem com segurança de memória, com mais de 290 testes automatizados em Rust, além de testes em JS e shell, e **CI no GitHub Actions para 4 ABIs** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Cada versão publica um **`SHA256SUMS.txt` assinado com Ed25519**, que o atualizador do app verifica antes de instalar.
- Os logs ficam apenas na RAM. As configurações ficam em `/data/adb/ihateads/` e recebem backup automático na desinstalação.
- A remoção da CA não é destrutiva: outros certificados de CA que você instalou permanecem ao desativar ou desinstalar.

O ZIP do módulo é gerado somente a partir deste repositório (daemon em Rust em `src/`, scripts e WebUI em `module/`). A receita oficial é [`.github/workflows/release.yml`](../.github/workflows/release.yml); localmente:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` empacota um ZIP arm64 de arquitetura única a partir de `target/release/ihateadsd`.

</details>

## <a name="faq"></a>Perguntas frequentes

<details>
<summary><b>Ele pode derrubar minha internet?</b></summary>

Não. Um watchdog (`supervise.sh`) monitora o daemon e libera o tráfego sem filtragem se algo parar: as regras de redirecionamento são removidas e sua internet continua funcionando normalmente.

</details>

<details>
<summary><b>Apps de banco, jogos, CAPTCHAs ou chamadas de vídeo vão parar de funcionar?</b></summary>

Não. Domínios de bancos, pagamentos, governo e CAPTCHA nunca são interceptados. Chamadas de vídeo (Google Meet, Discord, WhatsApp Web) funcionam com o Escudo de privacidade ativado. Adicione jogos ao **Gaming Bypass** ou coloque qualquer app na lista **Bypass** para deixar o tráfego dele sem filtragem.

</details>

<details>
<summary><b>Uso DNS privado ou outro app de VPN. Eles funcionam juntos?</b></summary>

Sim. O IHateAds nunca ocupa o slot de VPN do Android, então qualquer app de VPN funciona ao mesmo tempo. Se o DNS privado estiver definido com um nome de host personalizado, o Android ignora o DNS local (a internet continua funcionando); defina o DNS privado como **Off** ou **Automatic** para ter o bloqueio de anúncios por DNS completo. As consultas de apps que usam outro app de VPN vão, por padrão, para o servidor DNS dessa VPN; para filtrá-las também, ative **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** (#34). Se um app de VPN demorar para conectar, adicione-o em **Apps → Bypass / VPN**: as consultas DNS do próprio app passam a ir direto para a rede. O botão cobre o DNS do sistema dos apps dentro do túnel. Um app de VPN com resolvedor DNS próprio (por exemplo fake-IP) responde essas consultas sozinho; para filtrá-las, defina `127.0.0.1:15353` como DNS upstream nesse app (liberado para apps de VPN enquanto o botão estiver ligado; as consultas aparecem no log sob o app de VPN) (#36).

</details>

<details>
<summary><b>Ele bloqueia anúncios nos dispositivos conectados ao meu hotspot?</b></summary>

Sim. Notebooks, tablets e smart TVs conectados ao seu hotspot têm anúncios, rastreadores, anúncios pop-up e a maioria dos banners de cookies bloqueados em nível de rede, sem precisar instalar nada neles, além de MSS clamping para IPv4 + IPv6 e recuperação rápida na troca de SIM em Dual-SIM. A limpeza dentro das páginas, como ocultar espaços de anúncio vazios e filtrar o YouTube, vale para os apps do próprio celular. Dispositivos com "DNS seguro" próprio e fixo ignoram o DNS do celular.

</details>

<details>
<summary><b>Funciona no Android 14–17+? E os meus outros certificados de CA?</b></summary>

Sim. Ele lida tanto com o Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`) quanto com o repositório de CAs do usuário (para o Root Store do Chrome 158+), sem reiniciar. Outros certificados de CA que você instalou permanecem intactos quando o IHateAds é instalado, atualizado, desativado ou desinstalado.

</details>

<details>
<summary><b>Os apps podem confiar no meu próprio certificado de CA (para um proxy de depuração, um servidor doméstico ou o trabalho)?</b></summary>

Sim, sem nenhum módulo extra. Abra **Settings → Protection → Certificates**:

- **Add certificate**: envie ou cole um arquivo PEM, DER, CRT / CER, P7B / P7C, P12 / PFX (pede a senha dele) ou Android `<hash>.0`. O IHateAds verifica o arquivo, mostra o titular, o emissor, a validade e a impressão digital SHA-256, e o coloca no repositório do sistema (Conscrypt APEX no Android 14+, `/system/etc/security/cacerts` nas versões anteriores) sem reiniciar. Um certificado que não esteja marcado como CA recebe um aviso, e a decisão é sua.
- **Trust user certificates**: também confia em todas as CAs que você instalou nas Configurações do Android (todos os usuários e perfis de trabalho) e acompanha quando você adiciona ou remove alguma por lá.

Adicione apenas certificados em que você confia: uma CA confiável pode ler o tráfego HTTPS para o qual é usada. Remover um certificado, desativar a configuração ou desativar ou desinstalar o IHateAds retira apenas o que o IHateAds adicionou; seus certificados nas Configurações do Android nunca são alterados.

</details>

<details>
<summary><b>Só quero filtragem DNS. Posso dispensar a CA raiz?</b></summary>

Sim. Desative **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** (chave de configuração `"system_ca_trust": false`). Assim, o IHateAds nunca injeta sua CA nos repositórios do sistema, do Conscrypt ou do usuário, não monta nenhum `tmpfs` e não mexe no Certificate Transparency, nem na inicialização nem após atualizações. Desativar com o módulo em execução remove o que o IHateAds adicionou (as CAs de outros módulos permanecem). A filtragem HTTPS é pausada; a filtragem DNS, o firewall, o hotspot e o WireGuard continuam funcionando. Para desativar antes da primeira execução, crie o arquivo `/data/adb/ihateads/disable_ca`.

</details>

<details>
<summary><b>Ele está no KernelSU Modules ou no MMRL?</b></summary>

Ainda não. A inclusão no catálogo do [KernelSU Modules](https://modules.kernelsu.org) e no [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (que pode ser navegado no MMRL) está planejada ([#18](https://github.com/ash-iir/ihateads/issues/18)). Até lá, instale o ZIP a partir de [Releases](https://github.com/ash-iir/ihateads/releases/latest).

</details>

## <a name="troubleshooting"></a>Solução de problemas

- **Um site ou app quebrou.** Em **Logs**, encontre a entrada bloqueada e toque em **Permitir**. Se só um site quebra em um navegador filtrado, adicione-o em **Configurações → Proteção → Filtragem HTTPS e exceções → Domínios ignorados**. Se um app quebrou depois que você ativou a filtragem HTTPS para ele, desative-o em **Apps → HTTPS** e toque em **Salvar apps**; para nunca filtrar um app, adicione-o em **Apps → Ignorar / VPN**.
- **Ainda aparecem anúncios.** Confira se a proteção está ativada (**Início**) e toque no botão **Action** do módulo para atualizar as listas de filtros. Se o DNS privado do Android estiver com um nome de host, mude para **Desativado** ou **Automático**.
- **Sem botão WebUI no Magisk.** Toque no botão **Action** do módulo: ele atualiza as listas e abre a WebUI no navegador. KsuWebUI e MMRL também funcionam. Se a WebUI disser que está bloqueada, abra-a de novo pelo gerenciador root.
- **Só bloqueio de DNS.** Desative **Configurações → Proteção → Filtragem HTTPS e exceções → Instalar CA raiz no sistema**: nenhum certificado é instalado e a filtragem HTTPS fica pausada (veja as [perguntas frequentes](#faq)).
- **Logs.** O IHateAds não grava arquivo de log; os logs ficam na RAM. **Logs** mostra cada consulta com o app. Para um problema em uma página, **Configurações → Configurações avançadas → Depuração** grava as requisições filtradas (**Salvar arquivo HAR** salva o arquivo em Download) e um log por página.
- **Relatar um problema.** [Abra um relatório de bug](https://github.com/ash-iir/ihateads/issues/new/choose) com seu celular, versão do Android, gerenciador root e versão do IHateAds. Um arquivo HAR ou uma captura de **Logs** ajuda; remova antes qualquer dado pessoal. Desativar a proteção mantém a internet funcionando enquanto isso.

## <a name="uninstall"></a>Desinstalar

Remova o IHateAds no seu gerenciador root (**Módulos**). A limpeza roda quando o gerenciador remove o módulo; na maioria, na próxima reinicialização.

**É removido:**
- as regras de redirecionamento e de firewall (iptables / ip6tables), a interface WireGuard e suas rotas;
- a IHateAds Root CA e os certificados CA que você adicionou pelo IHateAds, dos repositórios do sistema e do usuário (outros certificados CA continuam); o Certificate Transparency volta ao padrão;
- a pasta de dados `/data/adb/ihateads/` (configurações, listas baixadas, estatísticas).

**Fica:**
- um backup, `/data/adb/ihateads-backup-<data>.tar.gz` (só root): configurações e regras próprias, perfis WireGuard (com as chaves), userscripts, seus próprios certificados CA e a IHateAds Root CA. Ao instalar o IHateAds de novo, ele é restaurado na primeira inicialização. Só o backup mais recente é mantido, e um com mais de 30 dias é apagado em vez de restaurado.
- se esse backup não puder ser gravado, suas configurações ficam em `/data/adb/ihateads/` (só as listas e os arquivos de execução são apagados).

Para remover tudo, apague também o backup: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Feito com Rust · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">Changelog</a> · <a href="https://github.com/ash-iir/ihateads/issues">Relatar um problema</a><br>Se o IHateAds deixou seu celular mais limpo, uma ⭐ ajuda outras pessoas a encontrá-lo.</sub></div>
