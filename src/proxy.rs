use crate::config::{data_dir, ProxyConfig};
use flate2::read::GzDecoder;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

const WIREGUARD_IFACE: &str = "wg_ihateads";
const WIREGUARD_SCRIPT: &str = "/data/adb/modules/ihateads/scripts/wireguard.sh";
/// Above Android's socket-mark bits (0-20), so no app's netId mark can equal them.
const WIREGUARD_FWMARK: u32 = 0x35c0_0000;
const WIREGUARD_ROUTE_MARK: u32 = 0x35e0_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgAllowedIp {
    pub ip: IpAddr,
    pub cidr: u8,
}

#[derive(Debug, Clone)]
pub struct ParsedWgConfig {
    pub private_key: [u8; 32],
    pub listen_port: u16,
    #[allow(dead_code)]
    pub addresses: Vec<String>,
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub allowed_ips: Vec<WgAllowedIp>,
    pub persistent_keepalive: u16,
}

pub fn decode_wg_key_base64(input: &str) -> Result<[u8; 32], String> {
    let bytes = base64_decode(input.trim())?;
    if bytes.len() != 32 {
        return Err(format!(
            "expected 32-byte WireGuard key, got {} bytes",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 character '{}'", b as char)),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

pub fn parse_wg_config(raw: &str) -> Result<ParsedWgConfig, String> {
    let mut section = "";
    let mut private_key: Option<[u8; 32]> = None;
    let mut listen_port: u16 = 0;
    let mut addresses: Vec<String> = Vec::new();
    let mut public_key: Option<[u8; 32]> = None;
    let mut preshared_key: Option<[u8; 32]> = None;
    let mut endpoint_raw: Option<String> = None;
    let mut allowed_ips: Vec<WgAllowedIp> = Vec::new();
    let mut persistent_keepalive: u16 = 0;

    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            section = stripped[1..stripped.len() - 1].trim();
            continue;
        }
        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if section.eq_ignore_ascii_case("interface") {
            match key.as_str() {
                "privatekey" => private_key = Some(decode_wg_key_base64(val)?),
                "listenport" => listen_port = val.parse().unwrap_or(0),
                "address" => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            addresses.push(p.to_string());
                        }
                    }
                }
                _ => {}
            }
        } else if section.eq_ignore_ascii_case("peer") {
            match key.as_str() {
                "publickey" => public_key = Some(decode_wg_key_base64(val)?),
                "presharedkey" => preshared_key = Some(decode_wg_key_base64(val)?),
                "endpoint" => endpoint_raw = Some(val.to_string()),
                "persistentkeepalive" => persistent_keepalive = val.parse().unwrap_or(0),
                "allowedips" => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if p.is_empty() {
                            continue;
                        }
                        if let Some((ip_s, cidr_s)) = p.split_once('/') {
                            if let (Ok(ip), Ok(cidr)) =
                                (ip_s.trim().parse::<IpAddr>(), cidr_s.trim().parse::<u8>())
                            {
                                allowed_ips.push(WgAllowedIp { ip, cidr });
                            }
                        } else if let Ok(ip) = p.parse::<IpAddr>() {
                            let cidr = match ip {
                                IpAddr::V4(_) => 32,
                                IpAddr::V6(_) => 128,
                            };
                            allowed_ips.push(WgAllowedIp { ip, cidr });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let private_key = private_key.ok_or_else(|| "missing [Interface] PrivateKey".to_string())?;
    if addresses.is_empty() {
        return Err("missing [Interface] Address".to_string());
    }
    let public_key = public_key.ok_or_else(|| "missing [Peer] PublicKey".to_string())?;
    let ep = endpoint_raw.ok_or_else(|| "missing [Peer] Endpoint".to_string())?;
    let (endpoint_host, endpoint_port) = parse_endpoint_host_port(&ep)?;

    if allowed_ips.is_empty() {
        allowed_ips.push(WgAllowedIp {
            ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            cidr: 0,
        });
    }

    Ok(ParsedWgConfig {
        private_key,
        listen_port,
        addresses,
        public_key,
        preshared_key,
        endpoint_host,
        endpoint_port,
        allowed_ips,
        persistent_keepalive,
    })
}

fn parse_endpoint_host_port(ep: &str) -> Result<(String, u16), String> {
    let ep = ep.trim();
    if let Some(rest) = ep.strip_prefix('[') {
        let (h, p_part) = rest
            .split_once("]:")
            .ok_or_else(|| format!("invalid IPv6 Endpoint '{}'", ep))?;
        let port = p_part
            .parse::<u16>()
            .map_err(|_| format!("invalid Endpoint port '{}'", p_part))?;
        Ok((h.to_string(), port))
    } else {
        let (h, p_part) = ep
            .rsplit_once(':')
            .ok_or_else(|| format!("invalid Endpoint '{}' (expected host:port)", ep))?;
        let port = p_part
            .parse::<u16>()
            .map_err(|_| format!("invalid Endpoint port '{}'", p_part))?;
        if h.is_empty() {
            return Err("empty Endpoint host".to_string());
        }
        Ok((h.to_string(), port))
    }
}

static WG_SUPPORTED_CACHE: OnceLock<bool> = OnceLock::new();

#[derive(Debug, Clone, Serialize)]
pub struct ProxyTestResult {
    pub ok: bool,
    pub protocol: String,
    pub latency_ms: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Pure-Rust async TCP dialer through SOCKS5 (RFC 1928/1929) or HTTP CONNECT proxy.
pub async fn connect_via_proxy(
    cfg: &ProxyConfig,
    target_host: &str,
    target_port: u16,
) -> io::Result<TcpStream> {
    let host = cfg.host.trim();
    if host.is_empty() || cfg.port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "proxy host or port is empty",
        ));
    }
    match cfg.protocol.to_ascii_lowercase().as_str() {
        "socks5" => {
            connect_socks5(
                host,
                cfg.port,
                &cfg.username,
                &cfg.password,
                target_host,
                target_port,
            )
            .await
        }
        "http" => {
            connect_http_proxy(
                host,
                cfg.port,
                &cfg.username,
                &cfg.password,
                target_host,
                target_port,
            )
            .await
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported TCP proxy protocol: {}", other),
        )),
    }
}

/// How long a resolved proxy address is used before it is looked up again.
const PROXY_HOST_FRESH: Duration = Duration::from_secs(600);
/// Last good address of the proxy server, kept across restarts (`host ip`).
const PROXY_HOST_IP_FILE: &str = ".proxy_host_ip";

/// Proxy host name -> (address, when it was resolved; `None` = loaded from disk, not fresh).
type ProxyHostIps = std::collections::HashMap<String, (IpAddr, Option<Instant>)>;

fn proxy_host_ips() -> &'static std::sync::Mutex<ProxyHostIps> {
    static IPS: OnceLock<std::sync::Mutex<ProxyHostIps>> = OnceLock::new();
    IPS.get_or_init(|| std::sync::Mutex::new(ProxyHostIps::new()))
}

fn proxy_host_cached(key: &str) -> Option<(IpAddr, Option<Instant>)> {
    proxy_host_ips()
        .lock()
        .ok()
        .and_then(|m| m.get(key).copied())
}

fn proxy_host_store(key: &str, ip: IpAddr, at: Option<Instant>) {
    if let Ok(mut m) = proxy_host_ips().lock() {
        m.insert(key.to_string(), (ip, at));
    }
}

fn parse_proxy_host_ip_line(text: &str, key: &str) -> Option<IpAddr> {
    let mut it = text.split_whitespace();
    let host = it.next()?;
    let ip = it.next()?.parse::<IpAddr>().ok()?;
    host.eq_ignore_ascii_case(key).then_some(ip)
}

async fn load_proxy_host_ip(key: &str) -> Option<IpAddr> {
    if cfg!(test) {
        return None;
    }
    let text = tokio::fs::read_to_string(data_dir().join(PROXY_HOST_IP_FILE))
        .await
        .ok()?;
    parse_proxy_host_ip_line(&text, key)
}

async fn save_proxy_host_ip(key: &str, ip: IpAddr) {
    if cfg!(test) {
        return;
    }
    let _ = tokio::fs::write(
        data_dir().join(PROXY_HOST_IP_FILE),
        format!("{} {}\n", key, ip),
    )
    .await;
}

/// Address of a proxy server given by host name, found without the system resolver.
///
/// The system resolver (netd) is redirected to IHateAds' own DNS, which may itself be routed
/// through this proxy, so asking it would make DNS depend on itself. Order: a fresh cached
/// address, a direct lookup (`direct`), then the last good address (memory, then disk).
async fn resolve_proxy_host_with<F, Fut>(host: &str, direct: F) -> Option<IpAddr>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Option<IpAddr>>,
{
    let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let cached = proxy_host_cached(&key);
    let now = crate::dns::boot_now();
    if let Some((ip, Some(at))) = cached {
        if now.saturating_duration_since(at) < PROXY_HOST_FRESH {
            return Some(ip);
        }
    }
    let looked_up = tokio::time::timeout(Duration::from_secs(3), direct(key.clone()))
        .await
        .ok()
        .flatten();
    if let Some(ip) = looked_up {
        proxy_host_store(&key, ip, Some(now));
        if cached.map(|(old, _)| old) != Some(ip) {
            save_proxy_host_ip(&key, ip).await;
        }
        return Some(ip);
    }
    if let Some((ip, _)) = cached {
        return Some(ip);
    }
    let ip = load_proxy_host_ip(&key).await?;
    proxy_host_store(&key, ip, None);
    Some(ip)
}

/// Dial the SOCKS5/HTTP proxy server. A host name is resolved with the daemon's direct
/// bootstrap resolver (never through netd, the local DNS listener or the proxy itself).
/// Names only the system knows (`localhost`, hosts file, local network names) go to the
/// system resolver, and the address that worked is kept as the last good one.
async fn connect_proxy_server(host: &str, port: u16) -> io::Result<TcpStream> {
    let name = host.trim().trim_end_matches('.');
    if name.parse::<IpAddr>().is_ok() || is_localhost_name(name) {
        return connect_proxy_tcp_ipv4_first(name, port).await;
    }
    if let Some(ip) = resolve_proxy_host_with(name, crate::dns::resolve_direct).await {
        return connect_proxy_tcp_ipv4_first(&ip.to_string(), port).await;
    }
    let stream = connect_proxy_tcp_ipv4_first(name, port).await?;
    if let Ok(peer) = stream.peer_addr() {
        let key = name.to_ascii_lowercase();
        proxy_host_store(&key, peer.ip(), Some(crate::dns::boot_now()));
        save_proxy_host_ip(&key, peer.ip()).await;
    }
    Ok(stream)
}

fn is_localhost_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

/// Dial proxy server preferring IPv4 addresses with a 5s connect timeout.
async fn connect_proxy_tcp_ipv4_first(host: &str, port: u16) -> io::Result<TcpStream> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let stream = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect(std::net::SocketAddr::new(ip, port)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy TCP connect timed out"))??;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let mut addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy DNS lookup timed out"))??
    .collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no addresses resolved for {}:{}", host, port),
        ));
    }
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });

    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect timeout {}", addr),
                ))
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("proxy connect failed")))
}

pub async fn connect_socks5(
    proxy_host: &str,
    proxy_port: u16,
    username: &str,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> io::Result<TcpStream> {
    tokio::time::timeout(Duration::from_secs(5), async {
        connect_socks5_inner(
            proxy_host,
            proxy_port,
            username,
            password,
            target_host,
            target_port,
        )
        .await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timed out (5s)"))?
}

async fn connect_socks5_inner(
    proxy_host: &str,
    proxy_port: u16,
    username: &str,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> io::Result<TcpStream> {
    let mut stream = connect_proxy_server(proxy_host, proxy_port).await?;

    let has_auth = !username.is_empty() || !password.is_empty();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 server version",
        ));
    }
    match greeting[1] {
        0x00 => {}
        0x02 => {
            // RFC 1929 username/password subnegotiation
            let u = username.as_bytes();
            let p = password.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 credentials too long",
                ));
            }
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(0x01);
            auth.push(u.len() as u8);
            auth.extend_from_slice(u);
            auth.push(p.len() as u8);
            auth.extend_from_slice(p);
            stream.write_all(&auth).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 authentication failed",
                ));
            }
        }
        0xFF => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 server rejected authentication methods",
            ));
        }
        m => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported SOCKS5 auth method: {}", m),
            ));
        }
    }

    // Build CONNECT request
    let mut req = Vec::with_capacity(6 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = target_host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target hostname too long",
            ));
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT failed (rep={})", hdr[1]),
        ));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 ATYP",
            ));
        }
    }
    Ok(stream)
}

pub async fn connect_http_proxy(
    proxy_host: &str,
    proxy_port: u16,
    username: &str,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> io::Result<TcpStream> {
    tokio::time::timeout(Duration::from_secs(5), async {
        connect_http_proxy_inner(
            proxy_host,
            proxy_port,
            username,
            password,
            target_host,
            target_port,
        )
        .await
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP CONNECT handshake timed out (5s)",
        )
    })?
}

async fn connect_http_proxy_inner(
    proxy_host: &str,
    proxy_port: u16,
    username: &str,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> io::Result<TcpStream> {
    let mut stream = connect_proxy_server(proxy_host, proxy_port).await?;

    let auth_header = if !username.is_empty() || !password.is_empty() {
        let cred = format!("{}:{}", username, password);
        format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(cred.as_bytes())
        )
    } else {
        String::new()
    };

    let target = if target_host.contains(':') {
        format!("[{}]:{}", target_host, target_port)
    } else {
        format!("{}:{}", target_host, target_port)
    };
    let req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n{}Proxy-Connection: Keep-Alive\r\n\r\n",
        target, target, auth_header
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.peek(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP proxy closed connection",
            ));
        }
        let prev_len = buf.len();
        let search_start = prev_len.saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(rel) = buf[search_start..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            let header_end = search_start + rel + 4;
            let to_consume = header_end - prev_len;
            stream.read_exact(&mut chunk[..to_consume]).await?;
            buf.truncate(header_end);
            break;
        }
        stream.read_exact(&mut chunk[..n]).await?;
        if buf.len() >= 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP proxy headers too large",
            ));
        }
    }
    let header_str = String::from_utf8_lossy(&buf);
    let status_line = header_str.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("HTTP CONNECT rejected: {}", status_line.trim()),
        ));
    }
    Ok(stream)
}

pub fn wg_config_path() -> PathBuf {
    data_dir().join("wg0.conf")
}

pub fn write_wg_config(wg_config: &str) -> io::Result<PathBuf> {
    let path = wg_config_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, wg_config)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

pub fn is_wg_active() -> bool {
    Path::new("/sys/class/net").join(WIREGUARD_IFACE).exists()
}

pub async fn is_wg_supported() -> bool {
    if let Some(&cached) = WG_SUPPORTED_CACHE.get() {
        return cached;
    }
    let supported = if Path::new("/sys/module/wireguard").exists() || is_wg_active() {
        true
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    } else if unsafe { libc::geteuid() } == 0 {
        let add_ok = crate::proc_run::output(
            crate::proc_run::cmd(
                "ip",
                ["link", "add", "dev", "wg_ih_probe", "type", "wireguard"],
            ),
            crate::proc_run::TOOL_TIMEOUT,
        )
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);
        if add_ok {
            let _ = crate::proc_run::output(
                crate::proc_run::cmd("ip", ["link", "del", "wg_ih_probe"]),
                crate::proc_run::TOOL_TIMEOUT,
            )
            .await;
            true
        } else {
            false
        }
    } else {
        false
    };
    let _ = WG_SUPPORTED_CACHE.set(supported);
    supported
}

/// Serializes every WireGuard (re)configuration: the WebUI/API, the boot start and the
/// watchdog must never run `wireguard.sh stop/up` concurrently.
fn wg_sync_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// True while the tunnel or its routing rules are being changed (the WebUI shows it and waits
/// instead of treating a slow switch as an unreachable daemon, issue #33).
pub fn wg_busy() -> bool {
    wg_sync_lock().try_lock().is_err()
}

/// Bumped by every `sync_wireguard` call, so the watchdog can tell that the API changed the
/// tunnel while it was waiting and must not act on its older config snapshot.
static WG_SYNC_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Brings the WireGuard tunnel in line with `cfg` (up, reconfigured or down).
///
/// Kill-switch behaviour (v1.0.103, review finding 2) — owner rule: the phone's internet must
/// never stop:
/// - **Make-before-break:** the endpoint (and the NordVPN server match) is resolved *before*
///   the old tunnel and its kill switch are torn down, so the unprotected window on a
///   reconfigure is only the few hundred ms of `wireguard.sh stop` + `up`, not a DNS lookup.
/// - **Fail open, then heal:** if bringing the tunnel up fails (typically at boot before
///   Wi-Fi/mobile data is up), no kill switch is left behind without a tunnel (that would cut
///   the phone's internet until the user notices), but `spawn_wireguard_watchdog` retries with
///   backoff until the tunnel and its kill switch are back.
pub async fn sync_wireguard(cfg: &ProxyConfig) -> Result<(), String> {
    WG_SYNC_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    NORD_REPICKS.store(0, std::sync::atomic::Ordering::SeqCst);
    NORD_GAVE_UP.store(false, std::sync::atomic::Ordering::SeqCst);
    MANUAL_RECONNECTED.store(false, std::sync::atomic::Ordering::SeqCst);
    VPN_GAVE_UP.store(false, std::sync::atomic::Ordering::SeqCst);
    let _guard = wg_sync_lock().lock().await;
    sync_wireguard_locked(cfg).await
}

/// A tunnel that has sent for this long without receiving anything is treated as not answering
/// (WireGuard re-handshakes at least every ~2.5 min while keepalives are sent).
pub const WG_STALL_SECS: u64 = 200;

struct WgHealth {
    rx: u64,
    tx: u64,
    since: Instant,
}

static WG_HEALTH: std::sync::Mutex<Option<WgHealth>> = std::sync::Mutex::new(None);
/// Automatic NordVPN server changes since the tunnel last answered (or the user last changed it).
static NORD_REPICKS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
const NORD_MAX_REPICKS: u32 = 3;
/// Set when NordVPN was turned off because no server answered; cleared by the next user change.
static NORD_GAVE_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Own (non-NordVPN) WireGuard server: one reconnect was tried since it last answered.
static MANUAL_RECONNECTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// Set when an own WireGuard server stopped answering and the VPN was turned off (no kill switch).
static VPN_GAVE_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// True when the VPN was turned off because its own server stopped answering.
pub fn vpn_gave_up() -> bool {
    VPN_GAVE_UP.load(std::sync::atomic::Ordering::SeqCst)
}

/// True when the VPN was turned off because NordVPN stopped answering.
pub fn nord_gave_up() -> bool {
    NORD_GAVE_UP.load(std::sync::atomic::Ordering::SeqCst)
}

fn wg_iface_stat(name: &str) -> Option<u64> {
    std::fs::read_to_string(
        Path::new("/sys/class/net")
            .join(WIREGUARD_IFACE)
            .join("statistics")
            .join(name),
    )
    .ok()?
    .trim()
    .parse()
    .ok()
}

fn reset_wg_health() {
    if let Ok(mut g) = WG_HEALTH.lock() {
        *g = None;
    }
}

/// Pure stall bookkeeping: seconds the tunnel kept sending without receiving anything.
fn wg_stall_step(h: &mut Option<WgHealth>, rx: u64, tx: u64, now: Instant) -> (u64, bool) {
    match h {
        None => {
            *h = Some(WgHealth { rx, tx, since: now });
            (0, false)
        }
        Some(cur) if cur.rx != rx => {
            *cur = WgHealth { rx, tx, since: now };
            (0, true)
        }
        Some(cur) if tx == cur.tx => {
            // Nothing sent since the last look: nothing to wait an answer for.
            cur.since = now;
            (0, false)
        }
        Some(cur) => {
            cur.tx = tx;
            (now.saturating_duration_since(cur.since).as_secs(), false)
        }
    }
}

/// Seconds the WireGuard tunnel has been sending without any answer (0 when healthy or down).
pub fn wg_stalled_secs() -> u64 {
    if !is_wg_active() {
        reset_wg_health();
        return 0;
    }
    let (Some(rx), Some(tx)) = (wg_iface_stat("rx_bytes"), wg_iface_stat("tx_bytes")) else {
        return 0;
    };
    let Ok(mut g) = WG_HEALTH.lock() else {
        return 0;
    };
    let (stalled, answered) = wg_stall_step(&mut g, rx, tx, Instant::now());
    if answered {
        NORD_REPICKS.store(0, std::sync::atomic::Ordering::SeqCst);
        MANUAL_RECONNECTED.store(false, std::sync::atomic::Ordering::SeqCst);
    }
    stalled
}

/// Automatic NordVPN server changes made since the tunnel last answered.
pub fn nord_repicks() -> u32 {
    NORD_REPICKS.load(std::sync::atomic::Ordering::SeqCst)
}

/// True once the automatic server changes are used up (the account, not the server, is the
/// likely cause: an ended subscription or a key that was reset).
pub fn nord_repicks_exhausted() -> bool {
    nord_repicks() >= NORD_MAX_REPICKS
}

/// The NordVPN tunnel stopped answering: take it down (so the phone and the lookup have
/// internet), pick another server in the same country and connect to it.
/// An own WireGuard server stopped answering: reconnect once (new handshake, endpoint looked up
/// again). If it still does not answer, turn the VPN off so the internet keeps working, unless
/// the kill switch is on (then the user asked for no traffic outside the VPN).
async fn manual_stall(config: &crate::config::SharedConfig, gen_before: u64) {
    use std::sync::atomic::Ordering;
    let proxy = {
        let c = config.read().await;
        if !c.proxy.enabled || c.active_proxy_id == crate::nordvpn::PROFILE_ID {
            return;
        }
        c.proxy.clone()
    };
    let _guard = wg_sync_lock().lock().await;
    if WG_SYNC_GEN.load(Ordering::SeqCst) != gen_before {
        return;
    }
    if !MANUAL_RECONNECTED.swap(true, Ordering::SeqCst) {
        eprintln!("[proxy] WireGuard server is not answering; reconnecting once");
        if let Err(e) = sync_wireguard_locked(&proxy).await {
            eprintln!(
                "[proxy] WireGuard reconnect failed ({}); the watchdog retries",
                e
            );
        }
        return;
    }
    if proxy.kill_switch {
        return;
    }
    let off = {
        let mut c = config.write().await;
        if !c.proxy.enabled
            || c.active_proxy_id == crate::nordvpn::PROFILE_ID
            || c.proxy.wg_config != proxy.wg_config
        {
            return;
        }
        c.proxy.enabled = false;
        let _ = c.save();
        c.proxy.clone()
    };
    VPN_GAVE_UP.store(true, Ordering::SeqCst);
    eprintln!("[proxy] WireGuard server still not answering; VPN turned off so the internet keeps working");
    let _ = sync_wireguard_locked(&off).await;
}

async fn nord_repick(config: &crate::config::SharedConfig, gen_before: u64) {
    use std::sync::atomic::Ordering;
    let Some(key) = crate::nordvpn::saved_key() else {
        return;
    };
    let (proxy, country) = {
        let c = config.read().await;
        if c.active_proxy_id != crate::nordvpn::PROFILE_ID
            || !c.proxy.enabled
            || !c.proxy.wg_config.contains(&key)
        {
            return;
        }
        if nord_repicks_exhausted() {
            if c.proxy.kill_switch {
                // The user asked for no traffic outside the VPN: leave it as it is.
                return;
            }
            drop(c);
            // No server answers: the account is the likely cause. Turn the VPN off rather
            // than leave the phone without internet.
            let _guard = wg_sync_lock().lock().await;
            if WG_SYNC_GEN.load(Ordering::SeqCst) != gen_before {
                return;
            }
            let off = {
                let mut c = config.write().await;
                if c.active_proxy_id != crate::nordvpn::PROFILE_ID || !c.proxy.enabled {
                    return;
                }
                c.proxy.enabled = false;
                let _ = c.save();
                c.proxy.clone()
            };
            NORD_GAVE_UP.store(true, Ordering::SeqCst);
            eprintln!(
                "[proxy] NordVPN: no server answers; VPN turned off so the internet keeps working"
            );
            let _ = sync_wireguard_locked(&off).await;
            return;
        }
        let country = c
            .proxy_profiles
            .iter()
            .find(|p| p.id == crate::nordvpn::PROFILE_ID)
            .map(|p| p.country.clone())
            .unwrap_or_default();
        (c.proxy.clone(), country)
    };
    let current_station = parse_wg_config(&proxy.wg_config)
        .ok()
        .map(|p| p.endpoint_host.clone());
    let _guard = wg_sync_lock().lock().await;
    if WG_SYNC_GEN.load(Ordering::SeqCst) != gen_before {
        return;
    }
    let n = NORD_REPICKS.fetch_add(1, Ordering::SeqCst) + 1;
    eprintln!(
        "[proxy] NordVPN server is not answering; picking another one ({}/{})",
        n, NORD_MAX_REPICKS
    );
    let mut down = proxy.clone();
    down.enabled = false;
    let _ = sync_wireguard_locked(&down).await;
    let picked = async {
        let id = if country.is_empty() {
            None
        } else {
            crate::nordvpn::country_id(&country).await
        };
        crate::nordvpn::best_server_excluding(id, current_station.as_deref()).await
    };
    let next = match tokio::time::timeout(Duration::from_secs(30), picked).await {
        Ok(Ok(srv)) => {
            let text = crate::nordvpn::wg_config(&key, &srv);
            let mut c = config.write().await;
            if c.active_proxy_id != crate::nordvpn::PROFILE_ID
                || c.proxy.wg_config != proxy.wg_config
            {
                // Changed meanwhile: the watchdog brings up whatever is configured now.
                return;
            }
            c.proxy.wg_config = text.clone();
            if let Some(p) = c
                .proxy_profiles
                .iter_mut()
                .find(|p| p.id == crate::nordvpn::PROFILE_ID)
            {
                p.wg_config = text;
            }
            let _ = c.save();
            eprintln!("[proxy] NordVPN: switched to {}", srv.hostname);
            c.proxy.clone()
        }
        Ok(Err(e)) => {
            eprintln!(
                "[proxy] NordVPN: no other server ({}); keeping the current one",
                e
            );
            proxy
        }
        Err(_) => {
            eprintln!("[proxy] NordVPN: server lookup timed out; keeping the current one");
            proxy
        }
    };
    if let Err(e) = sync_wireguard_locked(&next).await {
        eprintln!(
            "[proxy] NordVPN reconnect failed ({}); the watchdog retries",
            e
        );
    }
}

/// Resolves the WireGuard endpoint: NordVPN round-robin hostnames are matched to the exact
/// server by public key first, everything else through DNS.
async fn resolve_wg_endpoint(parsed: &ParsedWgConfig) -> Result<std::net::SocketAddr, String> {
    let host_lower = parsed.endpoint_host.to_ascii_lowercase();
    if host_lower.ends_with(".nordhold.net") || host_lower.ends_with(".nordvpn.com") {
        let pubkey_b64 = base64_encode(&parsed.public_key);
        if let Some(addr) = resolve_nordvpn_endpoint_by_pubkey(
            &parsed.endpoint_host,
            parsed.endpoint_port,
            &pubkey_b64,
        )
        .await
        {
            return Ok(addr);
        }
    }
    resolve_endpoint_addr(&parsed.endpoint_host, parsed.endpoint_port).await
}

/// How long the make-before-break pre-resolve may take before we fall back to resolving after
/// the teardown (an old tunnel that is already dead can swallow DNS).
const WG_PRE_RESOLVE_TIMEOUT: Duration = Duration::from_secs(6);

/// Keeps a wanted WireGuard tunnel up: retries `sync_wireguard` with backoff whenever the
/// config wants WireGuard but `wg_ihateads` is missing (boot before the network is up, a failed
/// reconnect, an interface removed behind our back). Replaces the single boot attempt, which
/// left the phone without tunnel *and* kill switch for the whole session (finding 2).
/// Wakes the idle proxy watchdogs (a trusted Wi-Fi change can turn the VPN on or off
/// without a config save).
pub fn wake_watchdogs() {
    watchdog_wake().notify_waiters();
}

fn watchdog_wake() -> &'static tokio::sync::Notify {
    static WAKE: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    WAKE.get_or_init(tokio::sync::Notify::new)
}

/// Longest sleep of a watchdog whose feature is not configured (a safety net; it normally
/// wakes on the next config save or `wake_watchdogs`).
const IDLE_WATCHDOG_MAX: Duration = Duration::from_secs(600);

/// Park an idle watchdog until the config is saved, `wake_watchdogs` is called or `max`
/// passes (perf #11: no 30 s wakeups while WireGuard / a public proxy is not configured).
async fn idle_until_change(rx: &mut tokio::sync::watch::Receiver<u64>, max: Duration) {
    let wake = watchdog_wake().notified();
    tokio::pin!(wake);
    tokio::select! {
        _ = rx.changed() => {}
        _ = &mut wake => {}
        _ = tokio::time::sleep(max) => {}
    }
}

pub fn spawn_wireguard_watchdog(config: crate::config::SharedConfig) {
    tokio::spawn(async move {
        const MIN_BACKOFF: Duration = Duration::from_secs(10);
        const MAX_BACKOFF: Duration = Duration::from_secs(300);
        const HEALTHY_POLL: Duration = Duration::from_secs(30);
        let mut backoff = MIN_BACKOFF;
        let mut first = true;
        let mut saved = crate::config::config_saved_events();
        loop {
            let delay = if first { Duration::ZERO } else { backoff };
            first = false;
            tokio::time::sleep(delay).await;
            // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
            if unsafe { libc::geteuid() } != 0 {
                return;
            }
            let gen_before = WG_SYNC_GEN.load(std::sync::atomic::Ordering::SeqCst);
            let snapshot = config.read().await.proxy.clone();
            let want = snapshot.enabled
                && snapshot.protocol.eq_ignore_ascii_case("wireguard")
                && !crate::trusted_wifi::vpn_paused();
            // The boot attempt always (re)applies the config, as before, even if a tunnel from
            // the previous daemon run is still up; later rounds only act when it is missing.
            let boot_round = delay.is_zero();
            if !want {
                // Not configured (or paused on trusted Wi-Fi): sleep until something changes,
                // then look again after MIN_BACKOFF (the API brings a new tunnel up itself).
                backoff = MIN_BACKOFF;
                saved.borrow_and_update();
                idle_until_change(&mut saved, IDLE_WATCHDOG_MAX).await;
                continue;
            }
            if !boot_round && is_wg_active() {
                backoff = MIN_BACKOFF;
                if want && wg_stalled_secs() >= WG_STALL_SECS {
                    let nord = config.read().await.active_proxy_id == crate::nordvpn::PROFILE_ID;
                    if nord {
                        nord_repick(&config, gen_before).await;
                    } else {
                        manual_stall(&config, gen_before).await;
                    }
                }
                tokio::time::sleep(HEALTHY_POLL.saturating_sub(MIN_BACKOFF)).await;
                continue;
            }
            let result = {
                let _guard = wg_sync_lock().lock().await;
                // The API reconfigured (or stopped) the tunnel while we waited: our snapshot
                // is stale, look again next round instead of undoing the user's change.
                if WG_SYNC_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen_before
                    || (!boot_round && is_wg_active())
                {
                    None
                } else {
                    Some(sync_wireguard_locked(&snapshot).await)
                }
            };
            match result {
                None => backoff = MIN_BACKOFF,
                Some(Ok(())) => {
                    eprintln!(
                        "[proxy] WireGuard watchdog: tunnel (and kill switch, if enabled) is up"
                    );
                    backoff = MIN_BACKOFF;
                }
                Some(Err(e)) => {
                    if !boot_round {
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                    }
                    eprintln!(
                        "[proxy] WireGuard watchdog: start failed ({}); internet stays on without the tunnel, retrying in {:?}",
                        e, backoff
                    );
                }
            }
        }
    });
}

async fn sync_wireguard_locked(cfg: &ProxyConfig) -> Result<(), String> {
    reset_wg_health();
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } != 0 {
        return Err("WireGuard requires root (uid 0)".to_string());
    }
    let script = Path::new(WIREGUARD_SCRIPT);
    // Trusted Wi-Fi may pause the tunnel; it comes back when the phone leaves that network.
    let want_wg = cfg.enabled
        && cfg.protocol.eq_ignore_ascii_case("wireguard")
        && !crate::trusted_wifi::vpn_paused();
    if !want_wg {
        if script.exists() {
            let _ = crate::proc_run::output(
                crate::proc_run::cmd("sh", [WIREGUARD_SCRIPT, "stop"]),
                crate::proc_run::WG_SCRIPT_TIMEOUT,
            )
            .await;
        } else {
            let _ = crate::proc_run::output(
                crate::proc_run::cmd("ip", ["link", "del", WIREGUARD_IFACE]),
                crate::proc_run::WG_SCRIPT_TIMEOUT,
            )
            .await;
        }
        return Ok(());
    }

    // 1. Validate & parse WireGuard .conf BEFORE touching any interface or route!
    let parsed = parse_wg_config(&cfg.wg_config)?;

    // 2. Make-before-break: resolve the endpoint while the old tunnel and its kill switch are
    // still in place, so reconfiguring does not leak traffic for the length of a DNS lookup /
    // NordVPN API call. Bounded, because an old tunnel that is already dead can swallow DNS;
    // in that case we fall back to resolving after the teardown (old behaviour).
    let pre_resolved =
        match tokio::time::timeout(WG_PRE_RESOLVE_TIMEOUT, resolve_wg_endpoint(&parsed)).await {
            Ok(Ok(addr)) => Some(addr),
            Ok(Err(e)) => {
                eprintln!(
                    "[proxy] WireGuard endpoint pre-resolve failed ({}); retrying after teardown",
                    e
                );
                None
            }
            Err(_) => {
                eprintln!(
                    "[proxy] WireGuard endpoint pre-resolve timed out; retrying after teardown"
                );
                None
            }
        };

    // 3. Tear down any previous wg_ihateads (and its rules) before creating the new one.
    // With the endpoint already known, the kill switch stays hooked through the rebuild
    // (`stop keep-ks`, review https #2); every failure below removes it (fail open).
    let keep_ks = pre_resolved.is_some();
    if script.exists() {
        let stop_args: &[&str] = if keep_ks {
            &[WIREGUARD_SCRIPT, "stop", "keep-ks"]
        } else {
            &[WIREGUARD_SCRIPT, "stop"]
        };
        let _ = crate::proc_run::output(
            crate::proc_run::cmd("sh", stop_args),
            crate::proc_run::TOOL_TIMEOUT,
        )
        .await;
    }
    let _ = crate::proc_run::output(
        crate::proc_run::cmd("ip", ["link", "del", WIREGUARD_IFACE]),
        crate::proc_run::WG_SCRIPT_TIMEOUT,
    )
    .await;

    // 4. Endpoint IP (prefer IPv4). For NordVPN round-robin hostnames the exact server IP is
    // matched by WireGuard PublicKey so handshakes never hit a mismatched server. If the
    // pre-resolve failed, resolve now over the bare network. On failure the phone stays online
    // without the tunnel (fail open) and the watchdog retries.
    let res = bring_up_wg(cfg, &parsed, pre_resolved, script).await;
    if res.is_err() && keep_ks && script.exists() {
        // Never leave a kill switch hooked without a tunnel.
        let _ = crate::proc_run::output(
            crate::proc_run::cmd("sh", [WIREGUARD_SCRIPT, "stop"]),
            crate::proc_run::WG_SCRIPT_TIMEOUT,
        )
        .await;
    }
    res
}

async fn bring_up_wg(
    cfg: &ProxyConfig,
    parsed: &ParsedWgConfig,
    pre_resolved: Option<std::net::SocketAddr>,
    script: &Path,
) -> Result<(), String> {
    let endpoint_addr = match pre_resolved {
        Some(addr) => addr,
        None => resolve_wg_endpoint(parsed).await?,
    };

    let add_out = crate::proc_run::output(
        crate::proc_run::cmd(
            "ip",
            ["link", "add", "dev", WIREGUARD_IFACE, "type", "wireguard"],
        ),
        crate::proc_run::WG_SCRIPT_TIMEOUT,
    )
    .await
    .map_err(|e| format!("failed to run ip link add: {}", e))?;
    if !add_out.status.success() {
        return Err(format!(
            "ip link add {} failed: {}",
            WIREGUARD_IFACE,
            String::from_utf8_lossy(&add_out.stderr).trim()
        ));
    }

    // 5. Configure WireGuard interface directly in kernel via Generic Netlink (NO `wg` binary needed!)
    if let Err(e) = configure_wg_netlink(WIREGUARD_IFACE, parsed, endpoint_addr) {
        let _ = crate::proc_run::output(
            crate::proc_run::cmd("ip", ["link", "del", WIREGUARD_IFACE]),
            crate::proc_run::WG_SCRIPT_TIMEOUT,
        )
        .await;
        return Err(format!("WireGuard netlink configuration failed: {}", e));
    }

    // 6. Persist wg0.conf (0600) and invoke wireguard.sh up (assigns IP/MTU + policy routing)
    write_wg_config(&cfg.wg_config).map_err(|e| format!("failed to write wg0.conf: {}", e))?;
    if script.exists() {
        let up_out = crate::proc_run::output(
            crate::proc_run::cmd(
                "sh",
                [WIREGUARD_SCRIPT, "up", &endpoint_addr.ip().to_string()],
            ),
            crate::proc_run::WG_SCRIPT_TIMEOUT,
        )
        .await
        .map_err(|e| format!("failed to run wireguard.sh up: {}", e))?;
        if !up_out.status.success() {
            let _ = crate::proc_run::output(
                crate::proc_run::cmd("sh", [WIREGUARD_SCRIPT, "stop"]),
                crate::proc_run::WG_SCRIPT_TIMEOUT,
            )
            .await;
            return Err(format!(
                "wireguard.sh up failed: {}",
                String::from_utf8_lossy(&up_out.stderr).trim()
            ));
        }
    }
    eprintln!(
        "[proxy] WireGuard {} configured via Generic Netlink (endpoint={})",
        WIREGUARD_IFACE, endpoint_addr
    );
    Ok(())
}

/// What a change of the proxy settings needs from a running WireGuard tunnel (v1.0.129).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WgChange {
    /// Nothing the tunnel or its routing rules use changed.
    None,
    /// Only routing rules changed (`vpn_mode`, `vpn_include_uids`, `vpn_exclude_uids`, `route_dns`, `route_https`,
    /// `kill_switch`): the tunnel stays up, `wireguard.sh rules` refreshes the rules in place.
    Rules,
    /// The tunnel itself changes (on / off, protocol, profile, `.conf`) or is not up yet.
    Full,
}

fn wants_wireguard(cfg: &ProxyConfig) -> bool {
    cfg.enabled && cfg.protocol.eq_ignore_ascii_case("wireguard")
}

/// True when the fields `wireguard.sh` builds its routing rules from are equal.
pub fn wg_rule_fields_eq(a: &ProxyConfig, b: &ProxyConfig) -> bool {
    a.vpn_mode == b.vpn_mode
        && a.vpn_include_uids == b.vpn_include_uids
        && a.vpn_exclude_uids == b.vpn_exclude_uids
        && a.route_dns == b.route_dns
        && a.route_https == b.route_https
        && a.kill_switch == b.kill_switch
}

/// Copies the routing-rule fields (see `wg_rule_fields_eq`) from `src` into `dst`.
pub fn copy_wg_rule_fields(dst: &mut ProxyConfig, src: &ProxyConfig) {
    dst.vpn_mode = src.vpn_mode.clone();
    dst.vpn_include_uids = src.vpn_include_uids.clone();
    dst.vpn_exclude_uids = src.vpn_exclude_uids.clone();
    dst.route_dns = src.route_dns;
    dst.route_https = src.route_https;
    dst.kill_switch = src.kill_switch;
}

/// Decides how a saved proxy change reaches the tunnel. A routing-mode or app-list switch
/// used to tear the tunnel down and build it again (endpoint lookup, new interface, every
/// rule), 4-8 s per switch on the test phone, while rapid switches queued behind each other.
pub fn classify_wg_change(prev: &ProxyConfig, next: &ProxyConfig, tunnel_up: bool) -> WgChange {
    if !wants_wireguard(next) {
        // Stop path (or a non-WireGuard proxy): as before, `sync_wireguard` takes care of it.
        return WgChange::Full;
    }
    if !wants_wireguard(prev) || prev.wg_config != next.wg_config || !tunnel_up {
        return WgChange::Full;
    }
    if wg_rule_fields_eq(prev, next) {
        WgChange::None
    } else {
        WgChange::Rules
    }
}

/// Latest-wins runner for "re-apply what is saved" jobs (v1.0.129). Callers save their change
/// first, then call `run`; a run reads the saved state when it starts, so it covers every
/// change saved before it started. A caller whose change a later-started successful run
/// already covered returns at once, so N rapid changes cost at most two runs, never N.
pub struct ApplyCoalescer {
    requested: std::sync::atomic::AtomicU64,
    applied: std::sync::atomic::AtomicU64,
}

impl ApplyCoalescer {
    pub const fn new() -> Self {
        Self {
            requested: std::sync::atomic::AtomicU64::new(0),
            applied: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Call only AFTER the change is saved. Returns Ok(true) when this call ran `apply`,
    /// Ok(false) when a run that started after the save already applied it.
    pub async fn run<F, Fut>(&self, lock: &tokio::sync::Mutex<()>, apply: F) -> Result<bool, String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), String>>,
    {
        use std::sync::atomic::Ordering::SeqCst;
        let ticket = self.requested.fetch_add(1, SeqCst) + 1;
        let _guard = lock.lock().await;
        if self.applied.load(SeqCst) >= ticket {
            return Ok(false);
        }
        let covers = self.requested.load(SeqCst);
        apply().await?;
        self.applied.fetch_max(covers, SeqCst);
        Ok(true)
    }
}

impl Default for ApplyCoalescer {
    fn default() -> Self {
        Self::new()
    }
}

static WG_RULES_APPLY: ApplyCoalescer = ApplyCoalescer::new();

/// Re-applies the WireGuard routing rules from the SAVED config with the tunnel kept up
/// (`wireguard.sh rules`, v1.0.129). Save first, then call this. Serialized with every other
/// tunnel change; rapid calls are coalesced (latest saved state wins).
pub async fn apply_wireguard_rules() -> Result<(), String> {
    WG_RULES_APPLY
        .run(wg_sync_lock(), || async {
            // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
            if unsafe { libc::geteuid() } != 0 || !is_wg_active() {
                return Ok(());
            }
            if !Path::new(WIREGUARD_SCRIPT).exists() {
                return Ok(());
            }
            let started = Instant::now();
            let out = crate::proc_run::output(
                crate::proc_run::cmd("sh", [WIREGUARD_SCRIPT, "rules"]),
                crate::proc_run::WG_SCRIPT_TIMEOUT,
            )
            .await
            .map_err(|e| format!("failed to run wireguard.sh rules: {}", e))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(if err.is_empty() {
                    format!("wireguard.sh rules failed ({})", out.status)
                } else {
                    format!("wireguard.sh rules failed: {}", err)
                });
            }
            eprintln!(
                "[proxy] WireGuard routing rules refreshed in {} ms ({})",
                started.elapsed().as_millis(),
                String::from_utf8_lossy(&out.stdout).trim()
            );
            Ok(())
        })
        .await
        .map(|_| ())
}

pub async fn reload_wireguard_exclude(cfg: &ProxyConfig) {
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } != 0 || !is_wg_active() {
        return;
    }
    let script = Path::new(WIREGUARD_SCRIPT);
    if !script.exists() {
        return;
    }
    // Prefer the already-resolved endpoint IP persisted by wireguard.sh so
    // Wi-Fi <-> 5G handoffs never stall on netd DNS while the old tunnel is dead.
    let cached_ip = data_dir()
        .join(".wg_endpoint_ip")
        .to_str()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok());

    if let Some(ip) = cached_ip {
        let _ = crate::proc_run::output(
            crate::proc_run::cmd("sh", [WIREGUARD_SCRIPT, "up", &ip.to_string()]),
            crate::proc_run::WG_SCRIPT_TIMEOUT,
        )
        .await;
        return;
    }

    if let Ok(parsed) = parse_wg_config(&cfg.wg_config) {
        if let Ok(ep) = resolve_endpoint_addr(&parsed.endpoint_host, parsed.endpoint_port).await {
            let _ = crate::proc_run::output(
                crate::proc_run::cmd("sh", [WIREGUARD_SCRIPT, "up", &ep.ip().to_string()]),
                crate::proc_run::WG_SCRIPT_TIMEOUT,
            )
            .await;
        }
    }
}

async fn resolve_endpoint_addr(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, port));
    }
    let mut addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| format!("DNS timeout resolving WireGuard endpoint {}", host))?
    .map_err(|e| format!("DNS error resolving WireGuard endpoint {}: {}", host, e))?
    .collect();
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| format!("no IP resolved for WireGuard endpoint {}", host))
}

#[derive(Deserialize)]
struct NordMeta {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
struct NordTech {
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    metadata: Vec<NordMeta>,
}

#[derive(Deserialize)]
struct NordServer {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    station: String,
    #[serde(default)]
    technologies: Vec<NordTech>,
}

/// Largest server-list response read (compressed as sent) and largest decoded list parsed.
const NORD_BODY_MAX: u64 = 8 * 1024 * 1024;
const NORD_JSON_MAX: u64 = 48 * 1024 * 1024;
/// How long a public key -> server match is reused for reconnects.
const NORD_MATCH_TTL: Duration = Duration::from_secs(2 * 3600);

type NordMatchCache = std::sync::Mutex<Option<(String, String, IpAddr, Instant)>>;
static NORD_MATCH: NordMatchCache = std::sync::Mutex::new(None);

/// Match a NordVPN server's exact station IP from its WireGuard PublicKey using
/// NordVPN's public servers API (fixes round-robin `*.wg.nordhold.net` mismatches).
async fn resolve_nordvpn_endpoint_by_pubkey(
    _host: &str,
    port: u16,
    pubkey_b64: &str,
) -> Option<std::net::SocketAddr> {
    let cached = NORD_MATCH.lock().ok().and_then(|g| {
        g.as_ref()
            .filter(|(k, _, _, at)| k == pubkey_b64 && at.elapsed() < NORD_MATCH_TTL)
            .map(|(_, h, ip, _)| (h.clone(), *ip))
    });
    let (hostname, ip) = match cached {
        Some(hit) => hit,
        None => {
            let (body, gzip) =
                tokio::time::timeout(Duration::from_secs(5), fetch_nordvpn_servers_body())
                    .await
                    .ok()?
                    .ok()?;
            let key = pubkey_b64.to_string();
            // Streamed parse on the blocking pool: the decoded list is never held in memory.
            let found = tokio::task::spawn_blocking(move || {
                if gzip {
                    find_nordvpn_station_in(GzDecoder::new(&body[..]).take(NORD_JSON_MAX), &key)
                } else {
                    find_nordvpn_station_in(&body[..], &key)
                }
            })
            .await
            .ok()??;
            if let Ok(mut g) = NORD_MATCH.lock() {
                *g = Some((
                    pubkey_b64.to_string(),
                    found.0.clone(),
                    found.1,
                    Instant::now(),
                ));
            }
            found
        }
    };
    let addr = std::net::SocketAddr::new(ip, port);
    eprintln!(
        "[proxy] NordVPN PublicKey matched server {} ({})",
        hostname, addr
    );
    Some(addr)
}

#[cfg(test)]
fn find_nordvpn_station_by_pubkey(json_bytes: &[u8], pubkey_b64: &str) -> Option<(String, IpAddr)> {
    find_nordvpn_station_in(json_bytes, pubkey_b64)
}

impl NordServer {
    fn station_for(&self, pubkey_b64: &str) -> Option<IpAddr> {
        let has_key = self.technologies.iter().any(|t| {
            t.identifier == "wireguard_udp"
                && t.metadata
                    .iter()
                    .any(|m| m.name == "public_key" && m.value.trim() == pubkey_b64)
        });
        if has_key {
            self.station.trim().parse::<IpAddr>().ok()
        } else {
            None
        }
    }
}

/// Walks the server list one entry at a time and stops at the first match.
fn find_nordvpn_station_in<R: Read>(reader: R, pubkey_b64: &str) -> Option<(String, IpAddr)> {
    use serde::de::{Deserializer as _, SeqAccess, Visitor};
    struct Find<'a> {
        key: &'a str,
        found: &'a mut Option<(String, IpAddr)>,
    }
    impl<'de> Visitor<'de> for Find<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a list of servers")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while let Some(srv) = seq.next_element::<NordServer>()? {
                if let Some(ip) = srv.station_for(self.key) {
                    *self.found = Some((srv.hostname, ip));
                    // Stop reading: the rest of the list is not needed.
                    return Err(serde::de::Error::custom("found"));
                }
            }
            Ok(())
        }
    }
    let mut found = None;
    let mut de = serde_json::Deserializer::from_reader(std::io::BufReader::new(reader));
    let _ = (&mut de).deserialize_seq(Find {
        key: pubkey_b64,
        found: &mut found,
    });
    found
}

/// The server list as sent (`true` when gzip-compressed), capped at `NORD_BODY_MAX`.
async fn fetch_nordvpn_servers_body() -> Result<(Vec<u8>, bool), String> {
    let tcp = connect_proxy_tcp_ipv4_first("api.nordvpn.com", 443)
        .await
        .map_err(|e| format!("connect api.nordvpn.com: {}", e))?;
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from("api.nordvpn.com".to_string())
        .map_err(|_| "invalid SNI".to_string())?;
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("tls api.nordvpn.com: {}", e))?;

    let req = "GET /v1/servers?filters[servers_technologies][identifier]=wireguard_udp&fields[servers.station]=1&fields[servers.hostname]=1&fields[servers.technologies]=1&limit=0 HTTP/1.1\r\nHost: api.nordvpn.com\r\nUser-Agent: ihateadsd/1.0\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n";
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write error: {}", e))?;
    tls.flush()
        .await
        .map_err(|e| format!("flush error: {}", e))?;

    let mut raw = Vec::with_capacity(600 * 1024);
    (&mut tls)
        .take(NORD_BODY_MAX)
        .read_to_end(&mut raw)
        .await
        .map_err(|e| format!("read error: {}", e))?;

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let is_chunked = hdr_str.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let is_gzip = hdr_str.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("content-encoding:")
            && l.to_ascii_lowercase().contains("gzip")
    });

    let body = if is_chunked {
        decode_chunked_bytes(&raw[hdr_end + 4..])
    } else {
        raw.drain(..hdr_end + 4);
        raw
    };
    Ok((body, is_gzip))
}

fn decode_chunked_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let Some(rel) = data[i..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_s = String::from_utf8_lossy(&data[i..i + rel]);
        let Ok(len) = usize::from_str_radix(sz_s.split(';').next().unwrap_or("").trim(), 16) else {
            break;
        };
        i += rel + 2;
        // checked_add: a 16-digit chunk size must not overflow (fuzz smoke suite).
        let end = match i.checked_add(len) {
            Some(end) if len != 0 && end <= data.len() => end,
            _ => break,
        };
        out.extend_from_slice(&data[i..end]);
        i = end;
        if data.get(i..i + 2) == Some(b"\r\n") {
            i += 2;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Pure-Rust Linux Generic Netlink (NETLINK_GENERIC -> "wireguard" WG_CMD_SET_DEVICE)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", target_os = "android"))]
fn configure_wg_netlink(
    ifname: &str,
    cfg: &ParsedWgConfig,
    endpoint: std::net::SocketAddr,
) -> Result<(), String> {
    const NETLINK_GENERIC: libc::c_int = 16;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_ACK: u16 = 0x04;
    const GENL_ID_CTRL: u16 = 0x10;
    const CTRL_CMD_GETFAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;

    const WG_CMD_SET_DEVICE: u8 = 1;
    // include/uapi/linux/wireguard.h -> enum wgdevice_attribute
    const WGDEVICE_A_IFNAME: u16 = 2;
    const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
    const WGDEVICE_A_FLAGS: u16 = 5;
    const WGDEVICE_A_LISTEN_PORT: u16 = 6;
    const WGDEVICE_A_FWMARK: u16 = 7;
    const WGDEVICE_A_PEERS: u16 = 8;
    const WGDEVICE_F_REPLACE_PEERS: u32 = 1;

    // include/uapi/linux/wireguard.h -> enum wgpeer_attribute
    const WGPEER_A_PUBLIC_KEY: u16 = 1;
    const WGPEER_A_PRESHARED_KEY: u16 = 2;
    const WGPEER_A_FLAGS: u16 = 3;
    const WGPEER_A_ENDPOINT: u16 = 4;
    const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
    const WGPEER_A_ALLOWEDIPS: u16 = 9;
    const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;

    // include/uapi/linux/wireguard.h -> enum wgallowedip_attribute
    const WGALLOWEDIP_A_FAMILY: u16 = 1;
    const WGALLOWEDIP_A_IPADDR: u16 = 2;
    const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

    // SAFETY: `socket` has no preconditions; it returns a fresh fd (or -1), which the code checks below.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_GENERIC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "socket(AF_NETLINK) failed: {}",
            io::Error::last_os_error()
        ));
    }

    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            // SAFETY: closes exactly the fd this guard owns, once, in drop.
            unsafe {
                libc::close(self.0);
            }
        }
    }
    let _guard = FdGuard(fd);

    // Bind netlink socket
    // SAFETY: an all-zero bit pattern is valid for this plain C struct; every field is set before use.
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let bind_rc = unsafe {
        libc::bind(
            fd,
            (&sa as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bind_rc != 0 {
        return Err(format!(
            "bind(AF_NETLINK) failed: {}",
            io::Error::last_os_error()
        ));
    }

    // 1. Resolve "wireguard" Generic Netlink family ID
    let mut fam_attrs = Vec::new();
    put_nla(&mut fam_attrs, CTRL_ATTR_FAMILY_NAME, b"wireguard\0");
    let get_fam_msg = build_genl_msg(
        GENL_ID_CTRL,
        NLM_F_REQUEST,
        1,
        CTRL_CMD_GETFAMILY,
        1,
        &fam_attrs,
    );
    let fam_reply = netlink_exchange(fd, &get_fam_msg)?;
    let wg_family_id = parse_genl_family_id(&fam_reply, CTRL_ATTR_FAMILY_ID)
        .ok_or_else(|| "kernel did not return wireguard genl family ID".to_string())?;

    // 2. Build WG_CMD_SET_DEVICE payload
    let mut allowed_list = Vec::new();
    for (idx, aip) in cfg.allowed_ips.iter().enumerate() {
        let mut entry = Vec::new();
        match aip.ip {
            IpAddr::V4(v4) => {
                put_nla(
                    &mut entry,
                    WGALLOWEDIP_A_FAMILY,
                    &(libc::AF_INET as u16).to_ne_bytes(),
                );
                put_nla(&mut entry, WGALLOWEDIP_A_IPADDR, &v4.octets());
            }
            IpAddr::V6(v6) => {
                put_nla(
                    &mut entry,
                    WGALLOWEDIP_A_FAMILY,
                    &(libc::AF_INET6 as u16).to_ne_bytes(),
                );
                put_nla(&mut entry, WGALLOWEDIP_A_IPADDR, &v6.octets());
            }
        }
        put_nla(&mut entry, WGALLOWEDIP_A_CIDR_MASK, &[aip.cidr]);
        put_nla_nested(&mut allowed_list, idx as u16, &entry);
    }

    let mut peer = Vec::new();
    put_nla(&mut peer, WGPEER_A_PUBLIC_KEY, &cfg.public_key);
    if let Some(psk) = &cfg.preshared_key {
        put_nla(&mut peer, WGPEER_A_PRESHARED_KEY, psk);
    }
    put_nla(
        &mut peer,
        WGPEER_A_FLAGS,
        &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes(),
    );
    let ep_bytes = encode_sockaddr(endpoint);
    put_nla(&mut peer, WGPEER_A_ENDPOINT, &ep_bytes);
    if cfg.persistent_keepalive > 0 {
        put_nla(
            &mut peer,
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
            &cfg.persistent_keepalive.to_ne_bytes(),
        );
    }
    put_nla_nested(&mut peer, WGPEER_A_ALLOWEDIPS, &allowed_list);

    let mut peers_list = Vec::new();
    put_nla_nested(&mut peers_list, 0, &peer);

    let mut dev_attrs = Vec::new();
    let mut ifname_nul = ifname.as_bytes().to_vec();
    ifname_nul.push(0);
    put_nla(&mut dev_attrs, WGDEVICE_A_IFNAME, &ifname_nul);
    put_nla(
        &mut dev_attrs,
        WGDEVICE_A_FLAGS,
        &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes(),
    );
    put_nla(&mut dev_attrs, WGDEVICE_A_PRIVATE_KEY, &cfg.private_key);
    if cfg.listen_port > 0 {
        put_nla(
            &mut dev_attrs,
            WGDEVICE_A_LISTEN_PORT,
            &cfg.listen_port.to_ne_bytes(),
        );
    }
    put_nla(
        &mut dev_attrs,
        WGDEVICE_A_FWMARK,
        &WIREGUARD_FWMARK.to_ne_bytes(),
    );
    put_nla_nested(&mut dev_attrs, WGDEVICE_A_PEERS, &peers_list);

    let set_msg = build_genl_msg(
        wg_family_id,
        NLM_F_REQUEST | NLM_F_ACK,
        2,
        WG_CMD_SET_DEVICE,
        1,
        &dev_attrs,
    );
    let _ack = netlink_exchange(fd, &set_msg)?;
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn configure_wg_netlink(
    _ifname: &str,
    _cfg: &ParsedWgConfig,
    _endpoint: std::net::SocketAddr,
) -> Result<(), String> {
    Err("WireGuard netlink is only supported on Linux/Android".to_string())
}

fn put_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    let nla_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = (4 - (buf.len() % 4)) % 4;
    for _ in 0..pad {
        buf.push(0);
    }
}

fn put_nla_nested(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    const NLA_F_NESTED: u16 = 0x8000;
    put_nla(buf, nla_type | NLA_F_NESTED, payload);
}

fn build_genl_msg(
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    genl_cmd: u8,
    genl_version: u8,
    attrs: &[u8],
) -> Vec<u8> {
    let total_len = (16 + 4 + attrs.len()) as u32;
    let mut msg = Vec::with_capacity(total_len as usize);
    msg.extend_from_slice(&total_len.to_ne_bytes());
    msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
    msg.extend_from_slice(&nlmsg_flags.to_ne_bytes());
    msg.extend_from_slice(&nlmsg_seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
    msg.push(genl_cmd);
    msg.push(genl_version);
    msg.extend_from_slice(&0u16.to_ne_bytes()); // reserved
    msg.extend_from_slice(attrs);
    msg
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn encode_sockaddr(addr: std::net::SocketAddr) -> Vec<u8> {
    match addr {
        std::net::SocketAddr::V4(v4) => {
            // SAFETY: an all-zero bit pattern is valid for this plain C struct; every field is set before use.
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            // SAFETY: the slice covers exactly `size_of::<sockaddr_..>()` bytes of the fully initialised struct created just above; both live only within this statement.
            let slice = unsafe {
                std::slice::from_raw_parts(
                    (&sa as *const libc::sockaddr_in).cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_in>(),
                )
            };
            slice.to_vec()
        }
        std::net::SocketAddr::V6(v6) => {
            // SAFETY: an all-zero bit pattern is valid for this plain C struct; every field is set before use.
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            // SAFETY: the slice covers exactly `size_of::<sockaddr_..>()` bytes of the fully initialised struct created just above; both live only within this statement.
            let slice = unsafe {
                std::slice::from_raw_parts(
                    (&sa as *const libc::sockaddr_in6).cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_in6>(),
                )
            };
            slice.to_vec()
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn netlink_exchange(fd: libc::c_int, msg: &[u8]) -> Result<Vec<u8>, String> {
    let rcv_timeout = libc::timeval {
        tv_sec: 3,
        tv_usec: 0,
    };
    // SAFETY: the option argument is a valid pointer to an initialised value we own that outlives the call.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&rcv_timeout as *const libc::timeval).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    // SAFETY: an all-zero bit pattern is valid for this plain C struct; every field is set before use.
    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            fd,
            msg.as_ptr().cast::<libc::c_void>(),
            msg.len(),
            0,
            (&dst as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(format!(
            "netlink sendto failed: {}",
            io::Error::last_os_error()
        ));
    }

    let mut buf = vec![0u8; 4096];
    // SAFETY: the buffer pointers come from an owned, fully allocated buffer that stays valid for the duration of the call.
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0) };
    if n < 16 {
        return Err(format!(
            "netlink recv failed: {}",
            io::Error::last_os_error()
        ));
    }
    let n = n as usize;
    buf.truncate(n);

    let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    if nlmsg_type == 2 {
        // NLMSG_ERROR
        if n >= 20 {
            let err_code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
            if err_code != 0 {
                return Err(format!(
                    "netlink error: {}",
                    io::Error::from_raw_os_error(-err_code)
                ));
            }
        }
    }
    Ok(buf)
}

fn parse_genl_family_id(reply: &[u8], target_attr: u16) -> Option<u16> {
    if reply.len() < 20 {
        return None;
    }
    let mut off = 20usize;
    while off + 4 <= reply.len() {
        let nla_len = u16::from_ne_bytes([reply[off], reply[off + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([reply[off + 2], reply[off + 3]]) & 0x3FFF;
        if nla_len < 4 || off + nla_len > reply.len() {
            break;
        }
        if nla_type == target_attr && nla_len >= 6 {
            return Some(u16::from_ne_bytes([reply[off + 4], reply[off + 5]]));
        }
        off += (nla_len + 3) & !3;
    }
    None
}

pub async fn test_proxy_connection(cfg: &ProxyConfig) -> ProxyTestResult {
    let proto = cfg.protocol.to_ascii_lowercase();
    let started = Instant::now();

    if proto == "wireguard" {
        let wg_supported = is_wg_supported().await;
        if !wg_supported {
            return ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: 0,
                egress_ip: None,
                country: None,
                error: Some("Kernel does not support WireGuard".to_string()),
            };
        }
        if cfg.wg_config.trim().is_empty() {
            return ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: 0,
                egress_ip: None,
                country: None,
                error: Some("WireGuard .conf is empty".to_string()),
            };
        }
        if let Err(e) = parse_wg_config(&cfg.wg_config) {
            return ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: 0,
                egress_ip: None,
                country: None,
                error: Some(e),
            };
        }
        // Test works with the tunnel OFF too: bring it up for this check only,
        // then restore the previous state once the test is done.
        let tunnel_was_active = is_wg_active();
        if !tunnel_was_active {
            let mut up_cfg = cfg.clone();
            up_cfg.enabled = true;
            if let Err(e) = sync_wireguard(&up_cfg).await {
                return ProxyTestResult {
                    ok: false,
                    protocol: proto,
                    latency_ms: 0,
                    egress_ip: None,
                    country: None,
                    error: Some(format!("Could not start tunnel for test: {}", e)),
                };
            }
        }
        let result =
            match tokio::time::timeout(Duration::from_secs(6), fetch_trace_via_wireguard()).await {
                Ok(Ok((ip, country))) => ProxyTestResult {
                    ok: true,
                    protocol: proto,
                    latency_ms: started.elapsed().as_millis().max(1) as u32,
                    egress_ip: Some(ip),
                    country,
                    error: None,
                },
                Ok(Err(e)) => ProxyTestResult {
                    ok: false,
                    protocol: proto,
                    latency_ms: started.elapsed().as_millis() as u32,
                    egress_ip: None,
                    country: None,
                    error: Some(e),
                },
                Err(_) => ProxyTestResult {
                    ok: false,
                    protocol: proto,
                    latency_ms: 6000,
                    egress_ip: None,
                    country: None,
                    error: Some("WireGuard tunnel handshake/traffic timed out (6s)".to_string()),
                },
            };

        // Restore the previous tunnel state: the test may have brought the tunnel
        // up just for this check, so tear it down again if it was OFF before.
        if !tunnel_was_active {
            let mut down_cfg = cfg.clone();
            down_cfg.enabled = false;
            let _ = sync_wireguard(&down_cfg).await;
        }

        result
    } else {
        let res = tokio::time::timeout(Duration::from_secs(5), async {
            let stream = connect_via_proxy(cfg, "1.1.1.1", 443)
                .await
                .map_err(|e| e.to_string())?;
            fetch_trace_over_tls(stream).await
        })
        .await;
        match res {
            Ok(Ok((ip, country))) => ProxyTestResult {
                ok: true,
                protocol: proto,
                latency_ms: started.elapsed().as_millis().max(1) as u32,
                egress_ip: Some(ip),
                country,
                error: None,
            },
            Ok(Err(e)) => ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: started.elapsed().as_millis() as u32,
                egress_ip: None,
                country: None,
                error: Some(e),
            },
            Err(_) => ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: 5000,
                egress_ip: None,
                country: None,
                error: Some("Proxy connection timed out (5s)".to_string()),
            },
        }
    }
}

/// Connect to 1.1.1.1:443 with `SO_MARK = WIREGUARD_ROUTE_MARK` so the test socket routes through
/// `wg_ihateads` (`table 198`) instead of being bypassed by `ihateadsd`'s GID 19999!
async fn fetch_trace_via_wireguard() -> Result<(String, Option<String>), String> {
    let sock = TcpSocket::new_v4().map_err(|e| format!("socket error: {}", e))?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::io::AsRawFd;
        let mark: u32 = WIREGUARD_ROUTE_MARK;
        // SAFETY: the option argument is a valid pointer to an initialised value we own that outlives the call.
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            );
        }
    }
    let target: std::net::SocketAddr = "1.1.1.1:443".parse().expect("hardcoded probe address");
    let stream = sock
        .connect(target)
        .await
        .map_err(|e| format!("connect via WireGuard failed: {}", e))?;
    let _ = stream.set_nodelay(true);
    fetch_trace_over_tls(stream).await
}

async fn fetch_trace_over_tls(stream: TcpStream) -> Result<(String, Option<String>), String> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from("cloudflare.com".to_string())
        .map_err(|_| "invalid SNI".to_string())?;
    let mut tls = connector
        .connect(sni, stream)
        .await
        .map_err(|e| format!("TLS handshake failed: {}", e))?;

    let req = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nUser-Agent: ihateadsd/0.1\r\nConnection: close\r\n\r\n";
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("TLS write error: {}", e))?;
    tls.flush()
        .await
        .map_err(|e| format!("TLS flush error: {}", e))?;

    const MAX_TRACE_BYTES: usize = 64 * 1024;
    const TRACE_READ_TIMEOUT: Duration = Duration::from_secs(5);
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while buf.len() < MAX_TRACE_BYTES {
        match tokio::time::timeout(TRACE_READ_TIMEOUT, tls.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let take = n.min(MAX_TRACE_BYTES - buf.len());
                buf.extend_from_slice(&chunk[..take]);
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }
    let body = String::from_utf8_lossy(&buf);
    parse_trace_ip_and_loc(&body)
        .ok_or_else(|| "could not parse egress IP from HTTPS trace response".to_string())
}

fn parse_trace_ip_and_loc(body: &str) -> Option<(String, Option<String>)> {
    let mut found_ip: Option<String> = None;
    let mut found_loc: Option<String> = None;
    for line in body.lines() {
        let t = line.trim();
        if let Some(ip) = t.strip_prefix("ip=") {
            let clean = ip.trim();
            if clean.parse::<IpAddr>().is_ok() {
                found_ip = Some(clean.to_string());
            }
        } else if let Some(loc) = t.strip_prefix("loc=") {
            let clean = loc.trim().to_ascii_uppercase();
            if clean.len() >= 2
                && clean.len() <= 4
                && clean.chars().all(|c| c.is_ascii_alphabetic())
            {
                found_loc = Some(clean);
            }
        }
    }
    found_ip.map(|ip| (ip, found_loc))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Test-only entry points into this module's private parsers for `crate::fuzz_smoke_tests`.
#[cfg(test)]
pub(crate) mod fuzz_hooks {
    pub(crate) fn decode_chunked_bytes(data: &[u8]) -> Vec<u8> {
        super::decode_chunked_bytes(data)
    }

    /// `(ip, port)` of every candidate in a text proxy list.
    pub(crate) fn parse_text_proxy_list(
        text: &str,
        only_port: Option<u16>,
        scheme: Option<&str>,
    ) -> Vec<(String, u16)> {
        super::parse_text_proxy_list(text, "us", "fuzz", only_port, scheme)
            .into_iter()
            .map(|c| (c.ip, c.port))
            .collect()
    }

    pub(crate) fn parse_trace_ip_and_loc(body: &str) -> Option<(String, Option<String>)> {
        super::parse_trace_ip_and_loc(body)
    }

    pub(crate) fn find_nordvpn_station_by_pubkey(
        json: &[u8],
        pubkey: &str,
    ) -> Option<(String, std::net::IpAddr)> {
        super::find_nordvpn_station_by_pubkey(json, pubkey)
    }
}

#[cfg(test)]
mod tests {
    // ---- v1.0.129: routing-mode switches ----
    fn wg_cfg(mode: &str) -> ProxyConfig {
        ProxyConfig {
            enabled: true,
            protocol: "wireguard".to_string(),
            wg_config: "[Interface]\nAddress = 10.5.0.2/16\n".to_string(),
            vpn_mode: mode.to_string(),
            ..ProxyConfig::default()
        }
    }

    #[test]
    fn v129_mode_or_list_switch_only_refreshes_rules() {
        let prev = wg_cfg("exclude");
        let mut next = wg_cfg("include");
        assert_eq!(classify_wg_change(&prev, &next, true), WgChange::Rules);
        next.vpn_mode = "exclude".to_string();
        next.vpn_include_uids = vec![10189];
        assert_eq!(classify_wg_change(&prev, &next, true), WgChange::Rules);
        let mut ks = wg_cfg("exclude");
        ks.kill_switch = true;
        assert_eq!(classify_wg_change(&prev, &ks, true), WgChange::Rules);
        let mut rd = wg_cfg("exclude");
        rd.route_dns = false;
        assert_eq!(classify_wg_change(&prev, &rd, true), WgChange::Rules);
        assert_eq!(
            classify_wg_change(&prev, &wg_cfg("exclude"), true),
            WgChange::None
        );
    }

    #[test]
    fn v129_tunnel_changes_still_rebuild() {
        let prev = wg_cfg("exclude");
        // tunnel not up yet (or dropped): full start
        assert_eq!(
            classify_wg_change(&prev, &wg_cfg("include"), false),
            WgChange::Full
        );
        // other profile / .conf
        let mut other = wg_cfg("include");
        other.wg_config.push_str("MTU = 1280\n");
        assert_eq!(classify_wg_change(&prev, &other, true), WgChange::Full);
        // switched on
        let mut off = wg_cfg("exclude");
        off.enabled = false;
        assert_eq!(
            classify_wg_change(&off, &wg_cfg("exclude"), true),
            WgChange::Full
        );
        // switched off / other protocol: the stop path
        assert_eq!(classify_wg_change(&prev, &off, true), WgChange::Full);
        let mut socks = wg_cfg("exclude");
        socks.protocol = "socks5".to_string();
        assert_eq!(classify_wg_change(&prev, &socks, true), WgChange::Full);
    }

    #[test]
    fn v129_copy_rule_fields_keeps_tunnel_fields() {
        let mut dst = wg_cfg("include");
        dst.vpn_include_uids = vec![10189];
        let mut src = wg_cfg("exclude");
        src.wg_config = "other".to_string();
        src.kill_switch = true;
        copy_wg_rule_fields(&mut dst, &src);
        assert!(wg_rule_fields_eq(&dst, &src));
        assert_eq!(dst.wg_config, wg_cfg("x").wg_config);
    }

    #[test]
    fn v130_vpn_exclude_list_is_a_rules_only_change() {
        let prev = wg_cfg("exclude");
        let mut next = wg_cfg("exclude");
        next.vpn_exclude_uids = vec![10189];
        assert!(!wg_rule_fields_eq(&prev, &next));
        assert_eq!(classify_wg_change(&prev, &next, true), WgChange::Rules);
        let mut dst = wg_cfg("exclude");
        copy_wg_rule_fields(&mut dst, &next);
        assert_eq!(dst.vpn_exclude_uids, vec![10189]);
    }

    /// Five rapid switches, each saved before it asks for a re-apply: at most two runs, every
    /// caller gets Ok, and the last run sees the last saved mode.
    #[tokio::test]
    async fn v129_coalescer_runs_latest_saved_state_only() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        let co = Arc::new(ApplyCoalescer::new());
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let saved = Arc::new(AtomicU64::new(0));
        let runs = Arc::new(AtomicUsize::new(0));
        let applied = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::new();
        for i in 1..=5u64 {
            let (co, lock, saved, runs, applied) = (
                co.clone(),
                lock.clone(),
                saved.clone(),
                runs.clone(),
                applied.clone(),
            );
            saved.store(i, Ordering::SeqCst); // the save happens before the apply request
            handles.push(tokio::spawn(async move {
                co.run(&lock, || async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                    let seen = saved.load(Ordering::SeqCst); // the script reads config.json
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    applied.store(seen, Ordering::SeqCst);
                    Ok(())
                })
                .await
            }));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for h in handles {
            assert!(h.await.unwrap().is_ok());
        }
        assert!(
            runs.load(Ordering::SeqCst) <= 2,
            "runs = {}",
            runs.load(Ordering::SeqCst)
        );
        assert_eq!(applied.load(Ordering::SeqCst), 5);
    }

    /// A failed run does not mark anything as applied: the next caller runs again.
    #[tokio::test]
    async fn v129_coalescer_failure_is_not_applied() {
        let co = ApplyCoalescer::new();
        let lock = tokio::sync::Mutex::new(());
        let r = co.run(&lock, || async { Err("boom".to_string()) }).await;
        assert_eq!(r, Err("boom".to_string()));
        let r = co.run(&lock, || async { Ok(()) }).await;
        assert_eq!(r, Ok(true));
        // a call made after that successful run started is covered only by a later run
        let r = co.run(&lock, || async { Ok(()) }).await;
        assert_eq!(r, Ok(true));
    }

    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn test_parse_trace_ip_and_base64() {
        let sample =
            "HTTP/1.1 200 OK\r\n\r\nfl=123\nh=cloudflare.com\nip=203.0.113.42\nts=12345\nloc=SE\n";
        assert_eq!(
            parse_trace_ip_and_loc(sample),
            Some(("203.0.113.42".to_string(), Some("SE".to_string())))
        );
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_decode("dXNlcjpwYXNz").unwrap(), b"user:pass");
    }

    #[test]
    fn test_parse_wg_config_and_key_decode() {
        let key_a = base64_encode(&[0x11u8; 32]);
        let key_b = base64_encode(&[0x22u8; 32]);
        let psk = base64_encode(&[0x33u8; 32]);
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.66.0.2/32, fd00::2/128\nListenPort = 51820\n\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = 162.159.192.1:2408\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
            key_a, key_b, psk
        );
        let parsed = parse_wg_config(&conf).unwrap();
        assert_eq!(parsed.private_key, [0x11u8; 32]);
        assert_eq!(parsed.public_key, [0x22u8; 32]);
        assert_eq!(parsed.preshared_key, Some([0x33u8; 32]));
        assert_eq!(parsed.listen_port, 51820);
        assert_eq!(parsed.endpoint_host, "162.159.192.1");
        assert_eq!(parsed.endpoint_port, 2408);
        assert_eq!(parsed.persistent_keepalive, 25);
        assert_eq!(parsed.allowed_ips.len(), 2);

        // Missing PrivateKey must fail cleanly
        assert!(parse_wg_config("[Interface]\nAddress = 10.0.0.2/32\n").is_err());

        // NordVPN-style CRLF + hostname endpoint + inline comment + spaces around '='
        let nord_conf = format!(
            "[Interface]\r\nPrivateKey   =   {} # my key\r\nAddress = 10.5.0.2/16\r\n\r\n[Peer]\r\nPublicKey = {}\r\nEndpoint = stockholm.se.wg.nordhold.net:51820 # SE\r\nAllowedIPs = 0.0.0.0/0\r\n",
            key_a, key_b
        );
        let nord = parse_wg_config(&nord_conf).unwrap();
        assert_eq!(nord.endpoint_host, "stockholm.se.wg.nordhold.net");
        assert_eq!(nord.endpoint_port, 51820);
        assert_eq!(nord.addresses, vec!["10.5.0.2/16".to_string()]);
    }

    #[test]
    fn wg_stall_needs_sending_without_answers() {
        let t0 = Instant::now();
        let mut h = None;
        assert_eq!(wg_stall_step(&mut h, 100, 100, t0), (0, false));
        // Idle (nothing sent): never a stall.
        assert_eq!(
            wg_stall_step(&mut h, 100, 100, t0 + Duration::from_secs(400)).0,
            0
        );
        // Sending, no answer.
        assert_eq!(
            wg_stall_step(&mut h, 100, 200, t0 + Duration::from_secs(600)).0,
            200
        );
        // An answer clears it.
        assert_eq!(
            wg_stall_step(&mut h, 150, 300, t0 + Duration::from_secs(610)),
            (0, true)
        );
    }

    #[test]
    fn test_find_nordvpn_station_by_pubkey() {
        let sample = br#"[
            {"hostname":"uk765.nordvpn.com","station":"89.35.28.131","technologies":[
                {"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"AAAA"}]}
            ]},
            {"hostname":"us8347.nordvpn.com","station":"138.199.52.20","technologies":[
                {"identifier":"openvpn_udp","metadata":[]},
                {"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"MATCH_KEY_123="}]}
            ]}
        ]"#;
        let matched = find_nordvpn_station_by_pubkey(sample, "MATCH_KEY_123=").unwrap();
        assert_eq!(matched.0, "us8347.nordvpn.com");
        assert_eq!(matched.1, "138.199.52.20".parse::<IpAddr>().unwrap());
        assert!(find_nordvpn_station_by_pubkey(sample, "UNKNOWN").is_none());
        // Streamed from gzip, unknown fields skipped, and the rest of the list after the
        // match is never read (here it is cut off).
        let mut list = br#"[{"id":1,"hostname":"a.nordvpn.com","station":"10.0.0.1","load":3,
            "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"K="}]}]},
            {"hostname":"b.nordvpn"#
            .to_vec();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &list).unwrap();
        let packed = gz.finish().unwrap();
        let hit = find_nordvpn_station_in(GzDecoder::new(&packed[..]).take(NORD_JSON_MAX), "K=");
        assert_eq!(hit.unwrap().0, "a.nordvpn.com");
        list.truncate(10);
        assert!(find_nordvpn_station_in(&list[..], "K=").is_none());
    }

    #[tokio::test]
    async fn test_socks5_auth_and_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 4];
            s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x02, 0x00, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();

            let mut ulen = [0u8; 2];
            s.read_exact(&mut ulen).await.unwrap();
            assert_eq!(ulen[0], 0x01);
            let mut u = vec![0u8; ulen[1] as usize];
            s.read_exact(&mut u).await.unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.unwrap();
            let mut p = vec![0u8; plen[0] as usize];
            s.read_exact(&mut p).await.unwrap();
            assert_eq!(u, b"alice");
            assert_eq!(p, b"secret");
            s.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x01]);
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            s.write_all(b"HELLO_SOCKS5").await.unwrap();
        });

        let mut client = connect_socks5("127.0.0.1", port, "alice", "secret", "1.1.1.1", 80)
            .await
            .unwrap();
        let mut resp = [0u8; 12];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"HELLO_SOCKS5");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn test_http_connect_with_basic_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            let txt = String::from_utf8_lossy(&buf[..n]);
            assert!(txt.starts_with("CONNECT 1.1.1.1:80 HTTP/1.1"));
            assert!(txt.contains("Proxy-Authorization: Basic dXNlcjpwYXNz"));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nOK_HTTP")
                .await
                .unwrap();
        });

        let mut client = connect_http_proxy("127.0.0.1", port, "user", "pass", "1.1.1.1", 80)
            .await
            .unwrap();
        let mut resp = [0u8; 7];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"OK_HTTP");
        srv.await.unwrap();
    }

    #[test]
    fn test_parse_text_proxy_lists() {
        let txt = "\
# comment line
192.0.2.10:1080
socks5://198.51.100.2:9050
http://203.0.113.5:443
https://[2001:db8::1]:443
bad_line
91.239.7.227:443
";
        let all_txt = parse_text_proxy_list(txt, "MD", "speedx", None, None);
        assert_eq!(all_txt.len(), 5);
        assert_eq!(all_txt[0].ip, "192.0.2.10");
        assert_eq!(all_txt[0].port, 1080);
        assert_eq!(all_txt[1].ip, "198.51.100.2");
        assert_eq!(all_txt[1].port, 9050);
        assert_eq!(all_txt[3].ip, "2001:db8::1");
        assert_eq!(all_txt[3].port, 443);

        // Filter by port 443 (SNI mode)
        let sni_only = parse_text_proxy_list(txt, "AL", "proxifly", Some(443), None);
        assert_eq!(sni_only.len(), 3);
        assert!(sni_only.iter().all(|c| c.port == 443));

        // Filter by socks5 scheme (allows bare ip:port or socks5://)
        let socks_only = parse_text_proxy_list(txt, "DE", "proxifly", None, Some("socks5"));
        assert_eq!(socks_only.len(), 3); // 192.0.2.10, 198.51.100.2, 91.239.7.227
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust Live Public Proxy & SNI Discovery Engine (v1.0.73)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredProxy {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub country: String,
    pub city: String,
    pub source: String,
    pub ping_ms: u32,
    pub speed_kbps: u32,
}

#[derive(Debug, Clone)]
struct ProxyCandidate {
    ip: String,
    port: u16,
    country: String,
    city: String,
    source: String,
}

fn parse_text_proxy_list(
    text: &str,
    default_country: &str,
    source: &str,
    only_port: Option<u16>,
    expected_scheme: Option<&str>,
) -> Vec<ProxyCandidate> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (scheme, rest) = match line.split_once("://") {
            Some((s, r)) => (Some(s.trim().to_ascii_lowercase()), r.trim()),
            None => (None, line),
        };
        if let (Some(exp), Some(got)) = (expected_scheme, scheme.as_deref()) {
            if got != exp {
                continue;
            }
        }
        let host_port = rest
            .split('/')
            .next()
            .unwrap_or(rest)
            .split_whitespace()
            .next()
            .unwrap_or("");
        let Some((ip_str, port)) = split_list_host_port(host_port) else {
            continue;
        };
        if port == 0 || ip_str.parse::<IpAddr>().is_err() {
            continue;
        }
        if let Some(req_p) = only_port {
            if port != req_p {
                continue;
            }
        }
        out.push(ProxyCandidate {
            ip: ip_str,
            port,
            country: default_country.to_ascii_uppercase(),
            city: String::new(),
            source: source.to_string(),
        });
    }
    out
}

async fn fetch_raw_list(url: &str) -> Result<Vec<u8>, String> {
    tokio::time::timeout(Duration::from_secs(4), fetch_raw_list_inner(url))
        .await
        .map_err(|_| format!("timeout fetching {}", url))?
}

async fn fetch_raw_list_inner(url: &str) -> Result<Vec<u8>, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "only https:// URLs supported".to_string())?;
    let (host, path) = rest
        .split_once('/')
        .map(|(h, p)| (h, format!("/{}", p)))
        .unwrap_or((rest, "/".to_string()));

    let tcp = connect_proxy_tcp_ipv4_first(host, 443)
        .await
        .map_err(|e| format!("connect {}: {}", host, e))?;

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni =
        ServerName::try_from(host.to_string()).map_err(|_| format!("invalid SNI {}", host))?;
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("tls {}: {}", host, e))?;

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ihateadsd/1.0\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        path, host
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write: {}", e))?;
    tls.flush().await.map_err(|e| format!("flush: {}", e))?;

    let mut raw = Vec::with_capacity(64 * 1024);
    let mut buf = [0u8; 8192];
    loop {
        let n = tls
            .read(&mut buf)
            .await
            .map_err(|e| format!("read {}: {}", host, e))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() >= MAX_LIST_DOWNLOAD_BYTES {
            break;
        }
    }

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let status_ok = hdr_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .map(|c| (200..300).contains(&c))
        .unwrap_or(false);
    if !status_ok {
        return Err(format!("non-200 HTTP response from {}", url));
    }

    let is_chunked = hdr_str.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("transfer-encoding:") && low.contains("chunked")
    });
    let is_gzip = hdr_str.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("content-encoding:") && low.contains("gzip")
    });

    let body_slice = &raw[hdr_end + 4..];
    let body = if is_chunked {
        decode_chunked_bytes(body_slice)
    } else {
        body_slice.to_vec()
    };

    if is_gzip {
        let gz = GzDecoder::new(&body[..]);
        let mut out = Vec::new();
        gz.take(MAX_LIST_DOWNLOAD_BYTES as u64)
            .read_to_end(&mut out)
            .map_err(|e| format!("gzip decode: {}", e))?;
        Ok(out)
    } else {
        Ok(body)
    }
}

fn build_sni_tls_connector() -> TlsConnector {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(tls_cfg))
}

async fn probe_sni_candidate(
    cand: ProxyCandidate,
    connector: TlsConnector,
) -> Option<DiscoveredProxy> {
    tokio::time::timeout(Duration::from_millis(3500), async move {
        let addr: std::net::SocketAddr = format!("{}:{}", cand.ip, cand.port).parse().ok()?;
        let t0 = Instant::now();
        let stream = TcpStream::connect(addr).await.ok()?;
        let _ = stream.set_nodelay(true);
        let ping_ms = t0.elapsed().as_millis().max(1) as u32;

        // Real TLS handshake verifying `www.youtube.com` against WebPKI roots:
        // random webservers on :443 fail cert verification; only genuine YouTube SNI proxies pass!
        let sni = ServerName::try_from("www.youtube.com".to_string()).ok()?;
        let _tls = connector.connect(sni, stream).await.ok()?;

        let total_ms = (t0.elapsed().as_millis() as u32).max(1);
        let speed_kbps = ((4096u32 * 8) / total_ms).max(1);

        Some(DiscoveredProxy {
            ip: cand.ip,
            port: cand.port,
            protocol: "sni".to_string(),
            country: cand.country,
            city: cand.city,
            source: cand.source,
            ping_ms,
            speed_kbps,
        })
    })
    .await
    .ok()
    .flatten()
}

async fn probe_tcp_proxy_candidate(cand: ProxyCandidate, proto: &str) -> Option<DiscoveredProxy> {
    let pcfg = ProxyConfig {
        enabled: true,
        protocol: proto.to_string(),
        host: cand.ip.clone(),
        port: cand.port,
        ..Default::default()
    };
    let ping_ms = check_proxy_alive(&pcfg, Duration::from_millis(4500)).await?;
    let speed_kbps = ((2048u32 * 8) / ping_ms).max(1);
    Some(DiscoveredProxy {
        ip: cand.ip,
        port: cand.port,
        protocol: proto.to_string(),
        country: cand.country,
        city: cand.city,
        source: cand.source,
        ping_ms,
        speed_kbps,
    })
}

/// End-to-end check of a SOCKS5/HTTP proxy: through it, finish a verified TLS handshake with
/// Cloudflare (by IP, 1.1.1.1) and with Google (by host name, so the proxy must resolve names
/// like it does for real browsing). Many public proxies accept CONNECT but do not relay data,
/// or only reach some networks; only both handshakes prove the proxy really carries traffic.
/// Returns the slower of the two times in ms, or `None` when the proxy is dead or too slow.
pub async fn check_proxy_alive(pcfg: &ProxyConfig, limit: Duration) -> Option<u32> {
    let connector = build_sni_tls_connector();
    tokio::time::timeout(limit, async move {
        let (a, b) = tokio::join!(
            tls_through_proxy(pcfg, &connector, "1.1.1.1", "one.one.one.one"),
            tls_through_proxy(pcfg, &connector, "www.google.com", "www.google.com"),
        );
        Some(a?.max(b?))
    })
    .await
    .ok()
    .flatten()
}

async fn tls_through_proxy(
    pcfg: &ProxyConfig,
    connector: &TlsConnector,
    target: &str,
    sni: &str,
) -> Option<u32> {
    let t0 = Instant::now();
    let stream = connect_via_proxy(pcfg, target, 443).await.ok()?;
    let name = ServerName::try_from(sni.to_string()).ok()?;
    let _tls = connector.connect(name, stream).await.ok()?;
    Some((t0.elapsed().as_millis() as u32).max(1))
}

fn dedup_candidates(raw: Vec<ProxyCandidate>) -> Vec<ProxyCandidate> {
    let mut map: std::collections::HashMap<(String, u16), ProxyCandidate> =
        std::collections::HashMap::new();
    let mut order: Vec<(String, u16)> = Vec::new();
    for c in raw {
        let key = (c.ip.clone(), c.port);
        if let Some(existing) = map.get_mut(&key) {
            if existing.country.is_empty() && !c.country.is_empty() {
                existing.country = c.country;
            }
            if existing.city.is_empty() && !c.city.is_empty() {
                existing.city = c.city;
            }
        } else {
            order.push(key.clone());
            map.insert(key, c);
        }
    }
    order.into_iter().filter_map(|k| map.remove(&k)).collect()
}

const ADFREE_COUNTRIES: &[&str] = &["AL", "MD", "MM", "RU", "BY", "UZ", "MN"];

fn matches_country_filter(cand_cc: &str, filter_cc: &str) -> bool {
    if filter_cc == "ALL" {
        true
    } else if filter_cc == "ADFREE" {
        ADFREE_COUNTRIES.contains(&cand_cc)
    } else {
        cand_cc == filter_cc
    }
}

/// Overall time budget of one discovery run (list download + probing). Results found by then
/// are returned; probes still running are dropped.
const DISCOVERY_BUDGET: Duration = Duration::from_secs(14);
/// Probes running at the same time (each SOCKS5/HTTP probe opens two connections).
const PROBE_CONCURRENCY: usize = 96;
/// Stop probing once this many working proxies are found.
const MAX_LISTED_PROXIES: usize = 60;
/// At most this many SNI candidates (entries on port 443) are probed per run.
const MAX_SNI_PROBED: usize = 400;

/// Live-discover and parallel-benchmark working public SNI, SOCKS5, or HTTP proxies.
/// Bounded by `DISCOVERY_BUDGET` (plus a small safety margin) so the WebUI never hangs;
/// whatever was verified before the budget ends is returned, best (fastest) first.
pub async fn discover_public_proxies(mode: &str, country: &str) -> Vec<DiscoveredProxy> {
    let progress = ScanProgress::new(0, mode, country);
    run_discovery(&progress).await;
    progress.found()
}

/// Run one discovery into `progress` (bounded by the budget plus a safety margin). Hits are
/// published to `progress` as soon as each one is verified.
async fn run_discovery(progress: &Arc<ScanProgress>) {
    let deadline = Instant::now() + DISCOVERY_BUDGET;
    let mode = progress.mode.clone();
    let country = progress.country.clone();
    let _ = tokio::time::timeout(
        DISCOVERY_BUDGET + Duration::from_secs(3),
        discover_public_proxies_inner(&mode, &country, deadline, progress.clone()),
    )
    .await;
}

/// Live state of one discovery run: counters, verified hits (fastest first, at most
/// `MAX_LISTED_PROXIES`) and a stop flag. Shared between the scan task and the API.
#[derive(Debug)]
pub struct ScanProgress {
    pub id: u64,
    pub mode: String,
    pub country: String,
    started: Instant,
    cancel: std::sync::atomic::AtomicBool,
    inner: std::sync::Mutex<ScanInner>,
}

#[derive(Debug, Default)]
struct ScanInner {
    phase: &'static str,
    total: usize,
    checked: usize,
    found: Vec<DiscoveredProxy>,
    done: bool,
    stopped: bool,
    elapsed_ms: u64,
}

/// What the WebUI polls while a scan runs.
#[derive(Debug, Clone, Serialize)]
pub struct ScanSnapshot {
    pub id: u64,
    pub mode: String,
    pub country: String,
    /// "running", "done" or "stopped".
    pub state: &'static str,
    /// "fetching" (downloading lists), "testing" or "done".
    pub phase: &'static str,
    pub total: usize,
    pub checked: usize,
    pub found_count: usize,
    pub elapsed_ms: u64,
    pub proxies: Vec<DiscoveredProxy>,
}

impl ScanProgress {
    pub fn new(id: u64, mode: &str, country: &str) -> Arc<Self> {
        Arc::new(Self {
            id,
            mode: mode.to_string(),
            country: country.to_string(),
            started: Instant::now(),
            cancel: std::sync::atomic::AtomicBool::new(false),
            inner: std::sync::Mutex::new(ScanInner {
                phase: "fetching",
                ..Default::default()
            }),
        })
    }
    fn with<R>(&self, f: impl FnOnce(&mut ScanInner) -> R) -> Option<R> {
        self.inner.lock().ok().map(|mut g| f(&mut g))
    }
    fn set_total(&self, n: usize) {
        self.with(|i| {
            i.total = n;
            i.phase = "testing";
        });
    }
    fn on_checked(&self, hit: Option<DiscoveredProxy>) -> usize {
        self.with(|i| {
            i.checked += 1;
            if let Some(p) = hit {
                if i.found.len() < MAX_LISTED_PROXIES {
                    let at = i.found.partition_point(|x| x.ping_ms <= p.ping_ms);
                    i.found.insert(at, p);
                }
            }
            i.found.len()
        })
        .unwrap_or(0)
    }
    pub fn stop(&self) {
        self.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn is_stopped(&self) -> bool {
        self.cancel.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn finish(&self) {
        let stopped = self.is_stopped();
        let ms = self.started.elapsed().as_millis() as u64;
        self.with(|i| {
            i.done = true;
            i.stopped = stopped;
            i.phase = "done";
            i.elapsed_ms = ms;
        });
    }
    pub fn is_done(&self) -> bool {
        self.with(|i| i.done).unwrap_or(true)
    }
    pub fn found(&self) -> Vec<DiscoveredProxy> {
        self.with(|i| i.found.clone()).unwrap_or_default()
    }
    pub fn snapshot(&self) -> ScanSnapshot {
        let live_ms = self.started.elapsed().as_millis() as u64;
        self.with(|i| ScanSnapshot {
            id: self.id,
            mode: self.mode.clone(),
            country: self.country.clone(),
            state: if !i.done {
                "running"
            } else if i.stopped {
                "stopped"
            } else {
                "done"
            },
            phase: i.phase,
            total: i.total,
            checked: i.checked,
            found_count: i.found.len(),
            elapsed_ms: if i.done { i.elapsed_ms } else { live_ms },
            proxies: i.found.clone(),
        })
        .unwrap_or(ScanSnapshot {
            id: self.id,
            mode: self.mode.clone(),
            country: self.country.clone(),
            state: "done",
            phase: "done",
            total: 0,
            checked: 0,
            found_count: 0,
            elapsed_ms: live_ms,
            proxies: Vec::new(),
        })
    }
}

fn scan_slot() -> &'static std::sync::Mutex<Option<Arc<ScanProgress>>> {
    static S: OnceLock<std::sync::Mutex<Option<Arc<ScanProgress>>>> = OnceLock::new();
    S.get_or_init(|| std::sync::Mutex::new(None))
}

/// Start a background scan and return its first snapshot right away. Only one scan runs at a
/// time: a running scan with the same mode and country is reused, any other one is stopped.
pub fn start_public_scan(mode: &str, country: &str) -> ScanSnapshot {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut slot = match scan_slot().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(cur) = slot.as_ref() {
        if !cur.is_done() && !cur.is_stopped() {
            if cur.mode == mode && cur.country == country {
                return cur.snapshot();
            }
            cur.stop();
        }
    }
    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let progress = ScanProgress::new(id, mode, country);
    *slot = Some(progress.clone());
    drop(slot);
    let snap = progress.snapshot();
    tokio::spawn(async move {
        run_discovery(&progress).await;
        progress.finish();
    });
    snap
}

/// Snapshot of the current (or last) scan, if any.
pub fn public_scan_snapshot() -> Option<ScanSnapshot> {
    scan_slot()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|p| p.snapshot()))
}

/// Ask the running scan to stop; hits found so far are kept.
pub fn stop_public_scan() -> Option<ScanSnapshot> {
    let cur = scan_slot().lock().ok().and_then(|g| g.clone())?;
    if !cur.is_done() {
        cur.stop();
    }
    Some(cur.snapshot())
}

/// Run `probe` over `cands` with at most `concurrency` probes in flight, keep every hit and
/// stop at `max_ok` hits, when the candidates run out, at `deadline` or when the scan is
/// stopped (hits found so far are kept). Each result is published to `progress` as it
/// arrives. Returns the hits sorted by ping, fastest first.
async fn probe_progressively<F, Fut>(
    cands: Vec<ProxyCandidate>,
    concurrency: usize,
    max_ok: usize,
    deadline: Instant,
    progress: &ScanProgress,
    probe: F,
) -> Vec<DiscoveredProxy>
where
    F: Fn(ProxyCandidate) -> Fut,
    Fut: std::future::Future<Output = Option<DiscoveredProxy>> + Send + 'static,
{
    progress.set_total(cands.len());
    let mut set = tokio::task::JoinSet::new();
    let mut pending = cands.into_iter();
    let mut ok = Vec::new();
    loop {
        if progress.is_stopped() {
            break;
        }
        while set.len() < concurrency.max(1) {
            match pending.next() {
                Some(c) => {
                    set.spawn(probe(c));
                }
                None => break,
            }
        }
        if set.is_empty() {
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        // Wake at least every 250 ms so a stop request is seen quickly.
        let wait = left.min(Duration::from_millis(250));
        match tokio::time::timeout(wait, set.join_next()).await {
            Ok(Some(Ok(Some(p)))) => {
                ok.push(p.clone());
                progress.on_checked(Some(p));
                if ok.len() >= max_ok {
                    break;
                }
            }
            Ok(Some(_)) => {
                progress.on_checked(None);
            }
            Ok(None) => break,
            Err(_) => {}
        }
    }
    set.abort_all();
    ok.sort_by_key(|p: &DiscoveredProxy| p.ping_ms);
    ok
}

/// Lists searched for SNI candidates (entries on port 443). An SNI proxy is only listed after
/// a verified TLS handshake for `www.youtube.com` straight to it, so plain HTTP proxies that
/// happen to use port 443 are filtered out by the probe.
const SNI_CANDIDATE_LISTS: &[(&str, &str)] = &[
    ("proxifly", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.txt"),
    ("dpangestuw", "https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/http_proxies.txt"),
    ("proxifly", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt"),
    ("kangproxy", "https://raw.githubusercontent.com/officialputuid/KangProxy/main/http/http.txt"),
    ("monosans", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"),
    ("aliilapro", "https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt"),
    ("iplocate", "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/http.txt"),
];

/// Country codes whose proxifly per-country list is fetched for a country filter.
fn filter_country_codes(norm_cc: &str) -> Vec<String> {
    match norm_cc {
        "ALL" => Vec::new(),
        "ADFREE" => ADFREE_COUNTRIES.iter().map(|s| (*s).to_string()).collect(),
        cc => vec![cc.to_string()],
    }
}

async fn discover_public_proxies_inner(
    mode: &str,
    country: &str,
    deadline: Instant,
    progress: Arc<ScanProgress>,
) -> Vec<DiscoveredProxy> {
    let norm_mode = match mode.trim().to_ascii_lowercase().as_str() {
        "socks5" => "socks5",
        "http" => "http",
        _ => "sni",
    };
    let norm_cc = {
        let c = country.trim().to_ascii_uppercase();
        if c.is_empty() || c == "ALL" {
            "ALL".to_string()
        } else {
            c
        }
    };

    if norm_mode == "sni" {
        let mut fetch_set = tokio::task::JoinSet::new();
        for (rank, (name, url)) in SNI_CANDIDATE_LISTS.iter().enumerate() {
            fetch_set.spawn(async move {
                let body = fetch_raw_list(url).await.ok()?;
                let text = String::from_utf8_lossy(&body);
                Some((
                    rank + 1,
                    parse_text_proxy_list(&text, "", name, Some(443), None),
                ))
            });
        }
        for cc in filter_country_codes(&norm_cc) {
            fetch_set.spawn(async move {
                let url = format!(
                    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/{}/data.txt",
                    cc
                );
                let body = fetch_raw_list(&url).await.ok()?;
                let text = String::from_utf8_lossy(&body);
                Some((0, parse_text_proxy_list(&text, &cc, "proxifly", Some(443), None)))
            });
        }
        let mut per_source: Vec<(usize, Vec<ProxyCandidate>)> = vec![(
            0,
            vec![ProxyCandidate {
                ip: "91.239.7.227".to_string(),
                port: 443,
                country: "AL".to_string(),
                city: "Tirana".to_string(),
                source: "albania-sni".to_string(),
            }],
        )];
        while let Some(res) = fetch_set.join_next().await {
            if let Ok(Some(entry)) = res {
                per_source.push(entry);
            }
        }
        per_source.sort_by_key(|(rank, _)| *rank);
        let mut unique = dedup_candidates(interleave_sources(
            per_source.into_iter().map(|(_, l)| l).collect(),
        ));
        unique.retain(|c| matches_country_filter(&c.country, &norm_cc));
        unique.truncate(MAX_SNI_PROBED);

        let connector = build_sni_tls_connector();
        if progress.is_stopped() {
            return Vec::new();
        }
        return probe_progressively(
            unique,
            PROBE_CONCURRENCY,
            MAX_LISTED_PROXIES,
            deadline,
            &progress,
            move |c| probe_sni_candidate(c, connector.clone()),
        )
        .await;
    }

    // SOCKS5 or HTTP mode: fetch the maintained GitHub lists in parallel (4 s timeout and
    // 1 MiB cap each; a dead source just contributes nothing).
    let mut fetch_set = tokio::task::JoinSet::new();
    let proto_owned = norm_mode.to_string();
    for (rank, src) in PUBLIC_PROXY_SOURCES
        .iter()
        .filter(|s| s.protocol == proto_owned)
        .enumerate()
    {
        let p = proto_owned.clone();
        fetch_set.spawn(async move {
            let body = fetch_raw_list(src.url).await.ok()?;
            let text = String::from_utf8_lossy(&body);
            let mut list = parse_text_proxy_list(&text, "", src.name, None, Some(&p));
            list.truncate(MAX_CANDIDATES_PER_SOURCE);
            Some((rank, list))
        });
    }
    // proxifly per-country lists carry the country code, needed for a country filter.
    for cc in filter_country_codes(&norm_cc) {
        let p = proto_owned.clone();
        fetch_set.spawn(async move {
            let url = format!(
                "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/{}/data.txt",
                cc
            );
            let body = fetch_raw_list(&url).await.ok()?;
            let text = String::from_utf8_lossy(&body);
            let mut list = parse_text_proxy_list(&text, &cc, "proxifly", None, Some(&p));
            list.truncate(MAX_CANDIDATES_PER_SOURCE);
            Some((0, list))
        });
    }

    let mut per_source: Vec<(usize, Vec<ProxyCandidate>)> = Vec::new();
    while let Some(res) = fetch_set.join_next().await {
        if let Ok(Some(entry)) = res {
            per_source.push(entry);
        }
    }
    per_source.sort_by_key(|(rank, _)| *rank);
    let candidates = interleave_sources(per_source.into_iter().map(|(_, l)| l).collect());

    let mut unique = dedup_candidates(candidates);
    unique.retain(|c| matches_country_filter(&c.country, &norm_cc));
    unique.truncate(MAX_PROBED_CANDIDATES);

    if progress.is_stopped() {
        return Vec::new();
    }
    probe_progressively(
        unique,
        PROBE_CONCURRENCY,
        MAX_LISTED_PROXIES,
        deadline,
        &progress,
        move |c| {
            let p = proto_owned.clone();
            async move { probe_tcp_proxy_candidate(c, &p).await }
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// Public proxy sources + auto-refresh of the active public profile (v1.0.110)
// ---------------------------------------------------------------------------

/// One maintained, auto-updated free proxy list on GitHub (or a live API).
#[derive(Debug, Clone, Copy)]
pub struct PublicProxySource {
    pub name: &'static str,
    pub protocol: &'static str,
    pub url: &'static str,
}

/// Lists used for SOCKS5/HTTP discovery, best first: they are interleaved in this order,
/// so the probe budget goes to the lists whose entries most often work. Every entry was
/// checked to be updated within the last day and to serve real proxies (2026-12-12).
pub const PUBLIC_PROXY_SOURCES: &[PublicProxySource] = &[
    PublicProxySource { name: "monosans", protocol: "socks5", url: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt" },
    PublicProxySource { name: "kangproxy", protocol: "socks5", url: "https://raw.githubusercontent.com/officialputuid/KangProxy/main/socks5/socks5.txt" },
    PublicProxySource { name: "dpangestuw", protocol: "socks5", url: "https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/socks5_proxies.txt" },
    PublicProxySource { name: "hideip", protocol: "socks5", url: "https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks5.txt" },
    PublicProxySource { name: "iplocate", protocol: "socks5", url: "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/socks5.txt" },
    PublicProxySource { name: "aliilapro", protocol: "socks5", url: "https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks5.txt" },
    PublicProxySource { name: "proxifly", protocol: "socks5", url: "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt" },
    PublicProxySource { name: "monosans", protocol: "http", url: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt" },
    PublicProxySource { name: "kangproxy", protocol: "http", url: "https://raw.githubusercontent.com/officialputuid/KangProxy/main/http/http.txt" },
    PublicProxySource { name: "proxyscrape", protocol: "http", url: "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=5000&country=all" },
    PublicProxySource { name: "dpangestuw", protocol: "http", url: "https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/http_proxies.txt" },
    PublicProxySource { name: "hideip", protocol: "http", url: "https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt" },
    PublicProxySource { name: "iplocate", protocol: "http", url: "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/http.txt" },
    PublicProxySource { name: "openproxylist", protocol: "http", url: "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt" },
    PublicProxySource { name: "aliilapro", protocol: "http", url: "https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt" },
    PublicProxySource { name: "proxifly", protocol: "http", url: "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt" },
];

/// Per-list download cap (bytes, also applied after gzip): keeps memory bounded.
const MAX_LIST_DOWNLOAD_BYTES: usize = 1024 * 1024;
/// At most this many entries are kept from one list.
const MAX_CANDIDATES_PER_SOURCE: usize = 300;
/// At most this many candidates are probed per discovery run.
const MAX_PROBED_CANDIDATES: usize = 400;

/// `ip:port`, `[v6]:port`, and `ip:port:anything` (some lists append the country).
fn split_list_host_port(s: &str) -> Option<(String, u16)> {
    if s.starts_with('[') {
        return parse_endpoint_host_port(s).ok();
    }
    let mut parts = s.splitn(3, ':');
    let host = parts.next()?;
    let port = parts.next()?;
    if parts.next().is_some() && host.parse::<std::net::Ipv4Addr>().is_err() {
        // Bare IPv6 without brackets: not a usable proxy line.
        return None;
    }
    let port = port.trim().parse::<u16>().ok()?;
    Some((host.trim().to_string(), port))
}

/// Round-robin merge: one entry from each list in turn, so no single (possibly stale) list
/// fills the whole probe budget.
fn interleave_sources(lists: Vec<Vec<ProxyCandidate>>) -> Vec<ProxyCandidate> {
    let total: usize = lists.iter().map(Vec::len).sum();
    let mut iters: Vec<std::vec::IntoIter<ProxyCandidate>> =
        lists.into_iter().map(Vec::into_iter).collect();
    let mut out = Vec::with_capacity(total);
    loop {
        let mut any = false;
        for it in iters.iter_mut() {
            if let Some(c) = it.next() {
                out.push(c);
                any = true;
            }
        }
        if !any {
            break;
        }
    }
    out
}

pub const PUBLIC_PROFILE_PREFIX: &str = "pub-";

pub fn is_public_profile_id(id: &str) -> bool {
    id.starts_with(PUBLIC_PROFILE_PREFIX)
}

/// Same id scheme as the WebUI "Use" button: `pub-<proto>-<ip with non-alnum as _>-<port>`.
pub fn public_profile_id(protocol: &str, ip: &str, port: u16) -> String {
    let ip_part: String = ip
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("{}{}-{}-{}", PUBLIC_PROFILE_PREFIX, protocol, ip_part, port)
}

fn country_flag(cc: &str) -> String {
    let cc = cc.trim().to_ascii_uppercase();
    if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
        return String::new();
    }
    cc.chars()
        .filter_map(|c| char::from_u32(0x1F1E6 + (c as u32 - 'A' as u32)))
        .collect()
}

pub fn public_profile_from(p: &DiscoveredProxy) -> crate::config::ProxyProfile {
    let country_label = if p.country.is_empty() {
        "Public"
    } else {
        p.country.as_str()
    };
    let city = if p.city.is_empty() {
        String::new()
    } else {
        format!(" · {}", p.city)
    };
    crate::config::ProxyProfile {
        id: public_profile_id(&p.protocol, &p.ip, p.port),
        name: format!(
            "{}{} ({})",
            country_label,
            city,
            p.protocol.to_ascii_uppercase()
        ),
        country: p.country.clone(),
        flag: country_flag(&p.country),
        provider: if p.source.is_empty() {
            "Public".to_string()
        } else {
            p.source.clone()
        },
        protocol: p.protocol.clone(),
        host: p.ip.clone(),
        port: p.port,
        username: String::new(),
        password: String::new(),
        wg_config: String::new(),
    }
}

/// The active public profile as the watchdog sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePublicProxy {
    pub id: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub country: String,
}

/// `Some` only when a public SOCKS5/HTTP profile is the active, enabled proxy (what the
/// watchdog keeps alive).
pub fn active_public_proxy(cfg: &crate::config::Config) -> Option<ActivePublicProxy> {
    if !cfg.proxy.enabled {
        return None;
    }
    selected_public_proxy(cfg)
}

/// `Some` when a public SOCKS5/HTTP profile is the selected proxy, connected or not (a
/// manual refresh may replace it while the proxy is switched off).
pub fn selected_public_proxy(cfg: &crate::config::Config) -> Option<ActivePublicProxy> {
    let proto = cfg.proxy.protocol.to_ascii_lowercase();
    if !(proto == "socks5" || proto == "http") || !is_public_profile_id(&cfg.active_proxy_id) {
        return None;
    }
    let country = cfg
        .proxy_profiles
        .iter()
        .find(|p| p.id == cfg.active_proxy_id)
        .map(|p| p.country.trim().to_ascii_uppercase())
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
        .unwrap_or_default();
    Some(ActivePublicProxy {
        id: cfg.active_proxy_id.clone(),
        protocol: proto,
        host: cfg.proxy.host.trim().to_string(),
        port: cfg.proxy.port,
        country,
    })
}

/// Replace the active public profile `old` with `new`. Does nothing (returns false) when the
/// user changed the proxy in the meantime. The old public profile is removed so dead entries
/// do not pile up; user-made profiles are never touched.
pub fn apply_public_switch(
    cfg: &mut crate::config::Config,
    old: &ActivePublicProxy,
    new: &DiscoveredProxy,
) -> bool {
    if selected_public_proxy(cfg).as_ref() != Some(old) {
        return false;
    }
    let prof = public_profile_from(new);
    cfg.proxy_profiles
        .retain(|p| p.id != old.id && p.id != prof.id);
    cfg.proxy.protocol = prof.protocol.clone();
    cfg.proxy.host = prof.host.clone();
    cfg.proxy.port = prof.port;
    cfg.proxy.username.clear();
    cfg.proxy.password.clear();
    cfg.active_proxy_id = prof.id.clone();
    cfg.proxy_profiles.push(prof);
    true
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PublicProxyStatus {
    /// Unix seconds of the last liveness check (0 = none yet).
    pub last_check: u64,
    pub last_ok: bool,
    pub last_latency_ms: u32,
    pub failures: u32,
    /// Unix seconds of the last automatic or manual switch.
    pub last_switch: u64,
    pub last_switch_from: String,
    pub last_switch_to: String,
    pub last_error: String,
}

fn public_status() -> &'static std::sync::Mutex<PublicProxyStatus> {
    static S: OnceLock<std::sync::Mutex<PublicProxyStatus>> = OnceLock::new();
    S.get_or_init(|| std::sync::Mutex::new(PublicProxyStatus::default()))
}

pub fn public_proxy_status() -> PublicProxyStatus {
    public_status()
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default()
}

fn update_public_status(f: impl FnOnce(&mut PublicProxyStatus)) {
    if let Ok(mut s) = public_status().lock() {
        f(&mut s);
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn public_refresh_lock() -> &'static tokio::sync::Mutex<()> {
    static L: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    L.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicRefreshResult {
    pub ok: bool,
    pub switched: bool,
    pub active_proxy_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

const LIVENESS_LIMIT: Duration = Duration::from_secs(8);

/// Discover fresh proxies for the selected public profile's protocol (and country, if it has
/// one), re-check the best ones end to end and switch to the first that works. On any
/// failure the current proxy is kept as is (nothing else changes).
pub async fn refresh_public_proxy(config: &crate::config::SharedConfig) -> PublicRefreshResult {
    let _guard = public_refresh_lock().lock().await;
    let Some(old) = selected_public_proxy(&*config.read().await) else {
        return PublicRefreshResult {
            ok: false,
            switched: false,
            active_proxy_id: config.read().await.active_proxy_id.clone(),
            latency_ms: None,
            error: Some("no public SOCKS5/HTTP proxy is selected".to_string()),
        };
    };
    // Same country first (if the profile has one), then any country: a working proxy
    // elsewhere is better than a dead one (the new profile's name shows its country).
    let mut found = Vec::new();
    for country in refresh_country_order(&old.country) {
        found = discover_public_proxies(&old.protocol, country)
            .await
            .into_iter()
            .filter(|p| !(p.ip == old.host && p.port == old.port))
            .collect();
        if !found.is_empty() {
            break;
        }
    }
    for cand in found.into_iter().take(5) {
        let pcfg = ProxyConfig {
            enabled: true,
            protocol: cand.protocol.clone(),
            host: cand.ip.clone(),
            port: cand.port,
            ..Default::default()
        };
        let Some(ms) = check_proxy_alive(&pcfg, LIVENESS_LIMIT).await else {
            continue;
        };
        let switched = {
            let mut cfg = config.write().await;
            let ok = apply_public_switch(&mut cfg, &old, &cand);
            if ok {
                let _ = cfg.save();
            }
            ok
        };
        let new_id = public_profile_id(&cand.protocol, &cand.ip, cand.port);
        if switched {
            eprintln!(
                "[proxy] public proxy: switched {} -> {} ({} ms)",
                old.id, new_id, ms
            );
            update_public_status(|s| {
                s.last_switch = unix_now();
                s.last_switch_from = old.id.clone();
                s.last_switch_to = new_id.clone();
                s.last_ok = true;
                s.last_latency_ms = ms;
                s.failures = 0;
                s.last_error.clear();
            });
        }
        return PublicRefreshResult {
            ok: switched,
            switched,
            active_proxy_id: config.read().await.active_proxy_id.clone(),
            latency_ms: Some(ms),
            error: if switched {
                None
            } else {
                Some("proxy settings changed meanwhile".to_string())
            },
        };
    }
    let err = "no working public proxy found; keeping the current one".to_string();
    update_public_status(|s| s.last_error = err.clone());
    PublicRefreshResult {
        ok: false,
        switched: false,
        active_proxy_id: old.id,
        latency_ms: None,
        error: Some(err),
    }
}

fn refresh_country_order(country: &str) -> Vec<&str> {
    if country.is_empty() {
        vec!["ALL"]
    } else {
        vec![country, "ALL"]
    }
}

/// Next action of the public proxy watchdog after a liveness check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchStep {
    /// Healthy (or nothing to watch): check again after the normal interval.
    Idle,
    /// Failed, but not often enough yet: re-check soon.
    Recheck,
    /// Dead: look for a replacement now.
    Replace,
}

const PUBLIC_CHECK_INTERVAL: Duration = Duration::from_secs(60);
const PUBLIC_RECHECK_INTERVAL: Duration = Duration::from_secs(15);
const PUBLIC_FAILS_BEFORE_SWITCH: u32 = 3;
const PUBLIC_MIN_SEARCH_GAP: Duration = Duration::from_secs(5 * 60);

fn watch_step(alive: bool, failures: u32) -> WatchStep {
    if alive {
        WatchStep::Idle
    } else if failures >= PUBLIC_FAILS_BEFORE_SWITCH {
        WatchStep::Replace
    } else {
        WatchStep::Recheck
    }
}

/// Keeps an active *public* SOCKS5/HTTP profile working: checks it every minute (end-to-end
/// TLS through the proxy); after 3 failed checks in a row (~30 s) it looks for a fresh proxy
/// in the maintained lists and switches to it. Searches are at most every 5 minutes. Only
/// touches `proxy` / `active_proxy_id` / the old `pub-` profile, and only while that public
/// profile is still the active one. User-made profiles and WireGuard are never touched.
pub fn spawn_public_proxy_watchdog(config: crate::config::SharedConfig) {
    tokio::spawn(async move {
        let mut failures: u32 = 0;
        let mut last_search: Option<Instant> = None;
        let mut delay = Duration::from_secs(30);
        let mut saved = crate::config::config_saved_events();
        loop {
            tokio::time::sleep(delay).await;
            delay = PUBLIC_CHECK_INTERVAL;
            let (active, pcfg) = {
                let cfg = config.read().await;
                (active_public_proxy(&cfg), cfg.proxy.clone())
            };
            let Some(active) = active else {
                failures = 0;
                // No public proxy in use: park until the settings change.
                saved.borrow_and_update();
                idle_until_change(&mut saved, IDLE_WATCHDOG_MAX).await;
                delay = Duration::from_secs(1);
                continue;
            };
            let latency = check_proxy_alive(&pcfg, LIVENESS_LIMIT).await;
            failures = if latency.is_some() { 0 } else { failures + 1 };
            update_public_status(|s| {
                s.last_check = unix_now();
                s.last_ok = latency.is_some();
                s.last_latency_ms = latency.unwrap_or(0);
                s.failures = failures;
            });
            match watch_step(latency.is_some(), failures) {
                WatchStep::Idle => {}
                WatchStep::Recheck => delay = PUBLIC_RECHECK_INTERVAL,
                WatchStep::Replace => {
                    if last_search.is_some_and(|t| t.elapsed() < PUBLIC_MIN_SEARCH_GAP) {
                        continue;
                    }
                    last_search = Some(Instant::now());
                    eprintln!(
                        "[proxy] public proxy {} failed {} checks; looking for a fresh one",
                        active.id, failures
                    );
                    let res = refresh_public_proxy(&config).await;
                    if res.switched {
                        failures = 0;
                    } else if let Some(e) = res.error {
                        eprintln!("[proxy] public proxy refresh: {}", e);
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod public_proxy_tests {
    use super::*;

    fn cfg_with_public(id: &str, host: &str, port: u16) -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        cfg.proxy.enabled = true;
        cfg.proxy.protocol = "socks5".to_string();
        cfg.proxy.host = host.to_string();
        cfg.proxy.port = port;
        cfg.active_proxy_id = id.to_string();
        cfg.proxy_profiles.push(crate::config::ProxyProfile {
            id: id.to_string(),
            protocol: "socks5".to_string(),
            host: host.to_string(),
            port,
            ..Default::default()
        });
        cfg.proxy_profiles.push(crate::config::ProxyProfile {
            id: "my-own".to_string(),
            protocol: "wireguard".to_string(),
            ..Default::default()
        });
        cfg
    }

    fn found(ip: &str, port: u16) -> DiscoveredProxy {
        DiscoveredProxy {
            ip: ip.to_string(),
            port,
            protocol: "socks5".to_string(),
            country: "DE".to_string(),
            city: String::new(),
            source: "monosans".to_string(),
            ping_ms: 120,
            speed_kbps: 100,
        }
    }

    #[test]
    fn sources_are_https_unique_and_cover_both_protocols() {
        let mut seen = std::collections::HashSet::new();
        for s in PUBLIC_PROXY_SOURCES {
            assert!(s.url.starts_with("https://"), "{}", s.url);
            assert!(s.protocol == "socks5" || s.protocol == "http");
            assert!(seen.insert(s.url), "duplicate {}", s.url);
            // stale (not updated for months) or mirror-only lists must not come back
            assert!(
                !s.url.contains("vakhov/")
                    && !s.url.contains("hookzof/")
                    && !s.url.contains("jetkai/")
            );
        }
        assert!(
            PUBLIC_PROXY_SOURCES
                .iter()
                .filter(|s| s.protocol == "socks5")
                .count()
                >= 5
        );
        assert!(
            PUBLIC_PROXY_SOURCES
                .iter()
                .filter(|s| s.protocol == "http")
                .count()
                >= 5
        );
    }

    #[test]
    fn parses_lines_with_country_suffix_and_schemes() {
        let txt = "208.102.51.6:58208:United States\nsocks5://178.158.196.154:1080\n1.2.3.4:80 # c\nfe80::1:80\n";
        let l = parse_text_proxy_list(txt, "", "x", None, Some("socks5"));
        let got: Vec<(String, u16)> = l.into_iter().map(|c| (c.ip, c.port)).collect();
        assert_eq!(
            got,
            vec![
                ("208.102.51.6".to_string(), 58208),
                ("178.158.196.154".to_string(), 1080),
                ("1.2.3.4".to_string(), 80)
            ]
        );
    }

    #[test]
    fn interleave_takes_one_from_each_list_in_turn() {
        let mk = |ip: &str| ProxyCandidate {
            ip: ip.to_string(),
            port: 1,
            country: String::new(),
            city: String::new(),
            source: String::new(),
        };
        let out = interleave_sources(vec![
            vec![mk("a1"), mk("a2"), mk("a3")],
            vec![mk("b1")],
            vec![mk("c1"), mk("c2")],
        ]);
        let ips: Vec<&str> = out.iter().map(|c| c.ip.as_str()).collect();
        assert_eq!(ips, vec!["a1", "b1", "c1", "a2", "c2", "a3"]);
    }

    #[test]
    fn profile_id_matches_webui_scheme() {
        assert_eq!(
            public_profile_id("socks5", "5.255.117.250", 1080),
            "pub-socks5-5_255_117_250-1080"
        );
        let p = public_profile_from(&found("1.2.3.4", 1080));
        assert_eq!(p.id, "pub-socks5-1_2_3_4-1080");
        assert_eq!(p.flag, "🇩🇪");
        assert_eq!(p.name, "DE (SOCKS5)");
    }

    #[test]
    fn only_enabled_public_socks_or_http_is_watched() {
        let mut cfg = cfg_with_public("pub-socks5-5_255_117_250-1080", "5.255.117.250", 1080);
        assert!(active_public_proxy(&cfg).is_some());
        cfg.proxy.enabled = false;
        assert!(active_public_proxy(&cfg).is_none());
        cfg.proxy.enabled = true;
        cfg.active_proxy_id = "my-own".to_string();
        assert!(active_public_proxy(&cfg).is_none());
        cfg.active_proxy_id = "pub-socks5-5_255_117_250-1080".to_string();
        cfg.proxy.protocol = "wireguard".to_string();
        assert!(active_public_proxy(&cfg).is_none());
    }

    #[test]
    fn switch_replaces_old_public_profile_and_keeps_user_profiles() {
        let mut cfg = cfg_with_public("pub-socks5-5_255_117_250-1080", "5.255.117.250", 1080);
        cfg.proxy.route_dns = false;
        let old = active_public_proxy(&cfg).unwrap();
        assert!(apply_public_switch(
            &mut cfg,
            &old,
            &found("9.9.9.10", 1081)
        ));
        assert_eq!(cfg.active_proxy_id, "pub-socks5-9_9_9_10-1081");
        assert_eq!(cfg.proxy.host, "9.9.9.10");
        assert_eq!(cfg.proxy.port, 1081);
        assert!(cfg.proxy.enabled);
        assert!(!cfg.proxy.route_dns, "other proxy settings are kept");
        let ids: Vec<&str> = cfg.proxy_profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["my-own", "pub-socks5-9_9_9_10-1081"]);
    }

    #[test]
    fn switch_while_proxy_off_keeps_it_off() {
        let mut cfg = cfg_with_public("pub-socks5-5_255_117_250-1080", "5.255.117.250", 1080);
        cfg.proxy.enabled = false;
        assert!(
            active_public_proxy(&cfg).is_none(),
            "watchdog ignores a switched-off proxy"
        );
        let old = selected_public_proxy(&cfg).unwrap();
        assert!(apply_public_switch(
            &mut cfg,
            &old,
            &found("9.9.9.10", 1081)
        ));
        assert!(!cfg.proxy.enabled);
        assert_eq!(cfg.active_proxy_id, "pub-socks5-9_9_9_10-1081");
    }

    #[test]
    fn switch_is_skipped_when_user_changed_proxy_meanwhile() {
        let mut cfg = cfg_with_public("pub-socks5-5_255_117_250-1080", "5.255.117.250", 1080);
        let old = active_public_proxy(&cfg).unwrap();
        cfg.active_proxy_id = "my-own".to_string();
        assert!(!apply_public_switch(
            &mut cfg,
            &old,
            &found("9.9.9.10", 1081)
        ));
        assert_eq!(cfg.active_proxy_id, "my-own");
        assert_eq!(cfg.proxy_profiles.len(), 2);
    }

    #[test]
    fn refresh_prefers_same_country_then_any() {
        assert_eq!(refresh_country_order("NL"), vec!["NL", "ALL"]);
        assert_eq!(refresh_country_order(""), vec!["ALL"]);
    }

    #[test]
    fn watchdog_switches_only_after_three_failures() {
        assert_eq!(watch_step(true, 0), WatchStep::Idle);
        assert_eq!(watch_step(false, 1), WatchStep::Recheck);
        assert_eq!(watch_step(false, 2), WatchStep::Recheck);
        assert_eq!(watch_step(false, 3), WatchStep::Replace);
    }

    fn cand(i: u16) -> ProxyCandidate {
        ProxyCandidate {
            ip: format!("192.0.2.{}", i % 250 + 1),
            port: 1000 + i,
            country: String::new(),
            city: String::new(),
            source: "t".to_string(),
        }
    }

    fn hit(c: &ProxyCandidate, ms: u32) -> DiscoveredProxy {
        DiscoveredProxy {
            ip: c.ip.clone(),
            port: c.port,
            protocol: "socks5".to_string(),
            country: String::new(),
            city: String::new(),
            source: c.source.clone(),
            ping_ms: ms,
            speed_kbps: 1,
        }
    }

    #[tokio::test]
    async fn progressive_probe_keeps_hits_when_budget_ends() {
        // Even candidates answer quickly, odd ones hang forever: the hits found before the
        // deadline must be returned (an overall timeout used to discard all of them).
        let cands: Vec<_> = (0..40).map(cand).collect();
        let t0 = Instant::now();
        let found = probe_progressively(
            cands,
            64,
            60,
            Instant::now() + Duration::from_millis(400),
            &ScanProgress::new(0, "socks5", "ALL"),
            |c| async move {
                if c.port % 2 == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Some(hit(&c, (c.port % 97) as u32 + 1))
                } else {
                    std::future::pending::<()>().await;
                    None
                }
            },
        )
        .await;
        assert_eq!(found.len(), 20);
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert!(found.windows(2).all(|w| w[0].ping_ms <= w[1].ping_ms));
    }

    #[tokio::test]
    async fn progressive_probe_lists_more_than_a_dozen_and_stops_at_cap() {
        let cands: Vec<_> = (0..200).map(cand).collect();
        let found = probe_progressively(
            cands,
            16,
            60,
            Instant::now() + Duration::from_secs(5),
            &ScanProgress::new(0, "socks5", "ALL"),
            |c| async move { Some(hit(&c, 5)) },
        )
        .await;
        assert_eq!(found.len(), 60);
    }

    #[tokio::test]
    async fn progressive_probe_respects_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let live = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let cands: Vec<_> = (0..50).map(cand).collect();
        let (l, pk) = (live.clone(), peak.clone());
        let found = probe_progressively(
            cands,
            8,
            100,
            Instant::now() + Duration::from_secs(5),
            &ScanProgress::new(0, "socks5", "ALL"),
            move |c| {
                let (l, pk) = (l.clone(), pk.clone());
                async move {
                    let n = l.fetch_add(1, Ordering::SeqCst) + 1;
                    pk.fetch_max(n, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    l.fetch_sub(1, Ordering::SeqCst);
                    if c.port % 5 == 0 {
                        Some(hit(&c, 1))
                    } else {
                        None
                    }
                }
            },
        )
        .await;
        assert_eq!(found.len(), 10);
        assert!(peak.load(Ordering::SeqCst) <= 8);
    }

    #[tokio::test]
    async fn scan_progress_publishes_hits_while_probing() {
        // Hits must be visible in the snapshot before the run ends, sorted by ping and
        // with growing counters.
        let progress = ScanProgress::new(7, "socks5", "ALL");
        let cands: Vec<_> = (0..30).map(cand).collect();
        let pr = progress.clone();
        let run = tokio::spawn(async move {
            probe_progressively(
                cands,
                2,
                60,
                Instant::now() + Duration::from_secs(10),
                &pr,
                |c| async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    if c.port % 3 == 0 {
                        Some(hit(&c, 300 - (c.port % 100) as u32))
                    } else {
                        None
                    }
                },
            )
            .await
        });
        let mut seen = Vec::new();
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let s = progress.snapshot();
            assert_eq!(s.state, "running");
            assert!(s.proxies.windows(2).all(|w| w[0].ping_ms <= w[1].ping_ms));
            assert_eq!(s.found_count, s.proxies.len());
            seen.push((s.checked, s.found_count));
            if s.checked >= 30 {
                break;
            }
        }
        let found = run.await.unwrap();
        assert_eq!(found.len(), 10);
        assert!(seen
            .windows(2)
            .all(|w| w[0].0 <= w[1].0 && w[0].1 <= w[1].1));
        assert!(
            seen.iter().any(|(c, f)| *f > 0 && *c < 30),
            "no partial result seen: {seen:?}"
        );
        assert_eq!(progress.snapshot().total, 30);
        progress.finish();
        let s = progress.snapshot();
        assert_eq!((s.state, s.phase, s.found_count), ("done", "done", 10));
    }

    #[tokio::test]
    async fn scan_stop_ends_probing_quickly_and_keeps_hits() {
        let progress = ScanProgress::new(1, "http", "ALL");
        let cands: Vec<_> = (0..20).map(cand).collect();
        let pr = progress.clone();
        let t0 = Instant::now();
        let run = tokio::spawn(async move {
            probe_progressively(
                cands,
                20,
                60,
                Instant::now() + Duration::from_secs(30),
                &pr,
                |c| async move {
                    if c.port % 2 == 0 {
                        Some(hit(&c, 10))
                    } else {
                        std::future::pending::<()>().await;
                        None
                    }
                },
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        progress.stop();
        let found = run.await.unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert_eq!(found.len(), 10);
        progress.finish();
        assert_eq!(progress.snapshot().state, "stopped");
    }

    #[test]
    fn scan_progress_keeps_at_most_the_listed_cap() {
        let progress = ScanProgress::new(1, "socks5", "ALL");
        for i in 0..(MAX_LISTED_PROXIES as u16 + 25) {
            progress.on_checked(Some(hit(&cand(i), 1000 - i as u32)));
        }
        let s = progress.snapshot();
        assert_eq!(s.checked, MAX_LISTED_PROXIES + 25);
        assert_eq!(s.proxies.len(), MAX_LISTED_PROXIES);
        assert!(s.proxies.windows(2).all(|w| w[0].ping_ms <= w[1].ping_ms));
    }

    #[tokio::test]
    async fn only_one_scan_runs_at_a_time() {
        // Same mode/country reuses the running scan; another mode stops it.
        let a = start_public_scan("socks5", "ZZ");
        let b = start_public_scan("socks5", "ZZ");
        assert_eq!(a.id, b.id);
        let c = start_public_scan("http", "ZZ");
        assert_ne!(c.id, a.id);
        assert_eq!(public_scan_snapshot().unwrap().id, c.id);
        let s = stop_public_scan().unwrap();
        assert_eq!(s.id, c.id);
    }

    #[test]
    fn sni_candidates_are_port_443_from_any_list() {
        let txt = "1.2.3.4:443\n5.6.7.8:8080\nhttp://9.9.9.9:443\n10.0.0.1:443:US\n";
        let c = parse_text_proxy_list(txt, "", "proxifly", Some(443), None);
        assert_eq!(c.len(), 3);
        assert!(c.iter().all(|x| x.port == 443));
        assert!(matches_country_filter("", "ALL"));
        assert!(!matches_country_filter("", "ADFREE"));
        assert_eq!(filter_country_codes("ALL"), Vec::<String>::new());
        assert_eq!(filter_country_codes("NL"), vec!["NL".to_string()]);
        assert_eq!(filter_country_codes("ADFREE").len(), ADFREE_COUNTRIES.len());
        assert!(SNI_CANDIDATE_LISTS
            .iter()
            .all(|(_, u)| u.starts_with("https://")));
    }

    /// Live network check of the real lists: `cargo test live_discovery -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn live_discovery_finds_working_proxies() {
        for proto in ["socks5", "http", "sni"] {
            let t0 = Instant::now();
            let found = discover_public_proxies(proto, "ALL").await;
            eprintln!("{proto}: {:?}", t0.elapsed());
            eprintln!("{proto}: {} working", found.len());
            for p in found.iter().take(5) {
                eprintln!("  {}:{} {} ms via {}", p.ip, p.port, p.ping_ms, p.source);
            }
            if proto != "sni" {
                assert!(!found.is_empty(), "no working {proto} proxy found");
            }
        }
    }

    #[tokio::test]
    async fn dead_proxy_is_not_alive() {
        // Nothing listens on this port: the check must fail fast, not hang.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let pcfg = ProxyConfig {
            enabled: true,
            protocol: "socks5".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            ..Default::default()
        };
        assert!(check_proxy_alive(&pcfg, Duration::from_secs(2))
            .await
            .is_none());
    }
}

#[cfg(test)]
mod proxy_host_resolve_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Lookups made by `found` and `counted_failure` (used by one test only).
    static CALLS: AtomicUsize = AtomicUsize::new(0);

    async fn found(_host: String) -> Option<IpAddr> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Some("203.0.113.7".parse().unwrap())
    }

    async fn counted_failure(_host: String) -> Option<IpAddr> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        None
    }

    async fn failed(_host: String) -> Option<IpAddr> {
        None
    }

    #[tokio::test]
    async fn proxy_host_is_resolved_directly_and_cached() {
        let host = "Proxy-A.example.";
        let before = CALLS.load(Ordering::SeqCst);
        let ip = resolve_proxy_host_with(host, found).await;
        assert_eq!(ip, Some("203.0.113.7".parse().unwrap()));
        // A fresh address is reused without another lookup.
        let again = resolve_proxy_host_with("proxy-a.example", counted_failure).await;
        assert_eq!(again, ip);
        assert_eq!(CALLS.load(Ordering::SeqCst), before + 1);
    }

    #[tokio::test]
    async fn stale_proxy_address_is_kept_when_lookup_fails() {
        let key = "proxy-b.example";
        let old = crate::dns::boot_now()
            .checked_sub(PROXY_HOST_FRESH + Duration::from_secs(1))
            .unwrap_or_else(crate::dns::boot_now);
        proxy_host_store(key, "198.51.100.9".parse().unwrap(), Some(old));
        let ip = resolve_proxy_host_with(key, failed).await;
        assert_eq!(ip, Some("198.51.100.9".parse().unwrap()));
    }

    #[tokio::test]
    async fn unknown_proxy_host_without_lookup_gives_none() {
        assert_eq!(
            resolve_proxy_host_with("proxy-c.example", failed).await,
            None
        );
    }

    #[test]
    fn localhost_names_use_the_system_resolver() {
        assert!(is_localhost_name("localhost"));
        assert!(is_localhost_name("LocalHost"));
        assert!(is_localhost_name("proxy.localhost"));
        assert!(!is_localhost_name("localhost.example"));
        assert!(!is_localhost_name("mylocalhost"));
    }

    #[test]
    fn persisted_line_matches_only_its_host() {
        let line = "proxy.example 192.0.2.4\n";
        assert_eq!(
            parse_proxy_host_ip_line(line, "proxy.example"),
            Some("192.0.2.4".parse().unwrap())
        );
        assert_eq!(parse_proxy_host_ip_line(line, "other.example"), None);
        assert_eq!(parse_proxy_host_ip_line("garbage", "proxy.example"), None);
    }
}
