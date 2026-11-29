use crate::config::{data_dir, ProxyConfig};
use serde::Serialize;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WIREGUARD_IFACE: &str = "wg_ihateads";
const WIREGUARD_SCRIPT: &str = "/data/adb/modules/ihateads/scripts/wireguard.sh";

static WG_SUPPORTED_CACHE: OnceLock<bool> = OnceLock::new();

#[derive(Debug, Clone, Serialize)]
pub struct ProxyTestResult {
    pub ok: bool,
    pub protocol: String,
    pub latency_ms: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_ip: Option<String>,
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

pub async fn connect_socks5(
    proxy_host: &str,
    proxy_port: u16,
    username: &str,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect((proxy_host, proxy_port)).await?;
    let _ = stream.set_nodelay(true);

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
    let mut stream = TcpStream::connect((proxy_host, proxy_port)).await?;
    let _ = stream.set_nodelay(true);

    let auth_header = if !username.is_empty() || !password.is_empty() {
        let cred = format!("{}:{}", username, password);
        format!("Proxy-Authorization: Basic {}\r\n", base64_encode(cred.as_bytes()))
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
    let mut byte = [0u8; 1];
    while buf.len() < 8192 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP proxy closed connection",
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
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
    Path::new("/sys/class/net")
        .join(WIREGUARD_IFACE)
        .exists()
}

pub async fn is_wg_supported() -> bool {
    if let Some(&cached) = WG_SUPPORTED_CACHE.get() {
        return cached;
    }
    let supported = if Path::new("/sys/module/wireguard").exists() || is_wg_active() {
        true
    } else if unsafe { libc::geteuid() } == 0 {
        let add_ok = tokio::process::Command::new("ip")
            .args(["link", "add", "dev", "wg_ih_probe", "type", "wireguard"])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);
        if add_ok {
            let _ = tokio::process::Command::new("ip")
                .args(["link", "del", "wg_ih_probe"])
                .output()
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

pub async fn sync_wireguard(cfg: &ProxyConfig) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let script = Path::new(WIREGUARD_SCRIPT);
    if !script.exists() {
        return;
    }
    let want_wg = cfg.enabled
        && cfg.protocol.eq_ignore_ascii_case("wireguard")
        && !cfg.wg_config.trim().is_empty();
    if want_wg {
        if let Err(e) = write_wg_config(&cfg.wg_config) {
            eprintln!("[proxy] failed to write wg0.conf: {}", e);
            return;
        }
        let _ = tokio::process::Command::new("sh")
            .args([WIREGUARD_SCRIPT, "start"])
            .output()
            .await;
    } else {
        let _ = tokio::process::Command::new("sh")
            .args([WIREGUARD_SCRIPT, "stop"])
            .output()
            .await;
    }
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
                error: Some("Kernel does not support WireGuard".to_string()),
            };
        }
        if cfg.wg_config.trim().is_empty() {
            return ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: 0,
                egress_ip: None,
                error: Some("WireGuard .conf is empty".to_string()),
            };
        }
        if !is_wg_active() {
            return ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: 0,
                egress_ip: None,
                error: Some("WireGuard interface wg_ihateads is not active yet — enable & save first".to_string()),
            };
        }
        match tokio::time::timeout(Duration::from_secs(4), fetch_trace_ip_direct()).await {
            Ok(Ok(ip)) => ProxyTestResult {
                ok: true,
                protocol: proto,
                latency_ms: started.elapsed().as_millis().max(1) as u32,
                egress_ip: Some(ip),
                error: None,
            },
            Ok(Err(e)) => ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: started.elapsed().as_millis() as u32,
                egress_ip: None,
                error: Some(e),
            },
            Err(_) => ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: 4000,
                egress_ip: None,
                error: Some("WireGuard connectivity test timed out (4s)".to_string()),
            },
        }
    } else {
        let res = tokio::time::timeout(Duration::from_secs(4), async {
            let mut stream = connect_via_proxy(cfg, "1.1.1.1", 80)
                .await
                .map_err(|e| e.to_string())?;
            fetch_trace_ip_over_stream(&mut stream).await
        })
        .await;
        match res {
            Ok(Ok(ip)) => ProxyTestResult {
                ok: true,
                protocol: proto,
                latency_ms: started.elapsed().as_millis().max(1) as u32,
                egress_ip: Some(ip),
                error: None,
            },
            Ok(Err(e)) => ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: started.elapsed().as_millis() as u32,
                egress_ip: None,
                error: Some(e),
            },
            Err(_) => ProxyTestResult {
                ok: false,
                protocol: proto,
                latency_ms: 4000,
                egress_ip: None,
                error: Some("Proxy connection timed out (4s)".to_string()),
            },
        }
    }
}

async fn fetch_trace_ip_direct() -> Result<String, String> {
    let mut stream = TcpStream::connect("1.1.1.1:80")
        .await
        .map_err(|e| format!("connect 1.1.1.1:80: {}", e))?;
    fetch_trace_ip_over_stream(&mut stream).await
}

async fn fetch_trace_ip_over_stream(stream: &mut TcpStream) -> Result<String, String> {
    let req = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: ihateadsd/0.1\r\nConnection: close\r\n\r\n";
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write error: {}", e))?;
    let mut buf = Vec::with_capacity(1024);
    let _ = stream.read_to_end(&mut buf).await;
    let body = String::from_utf8_lossy(&buf);
    parse_trace_ip(&body).ok_or_else(|| "could not parse egress IP from trace response".to_string())
}

fn parse_trace_ip(body: &str) -> Option<String> {
    for line in body.lines() {
        if let Some(ip) = line.trim().strip_prefix("ip=") {
            let clean = ip.trim();
            if clean.parse::<IpAddr>().is_ok() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn test_parse_trace_ip_and_base64() {
        let sample = "HTTP/1.1 200 OK\r\n\r\nfl=123\nh=1.1.1.1\nip=203.0.113.42\nts=12345\n";
        assert_eq!(parse_trace_ip(sample).as_deref(), Some("203.0.113.42"));
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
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
}
