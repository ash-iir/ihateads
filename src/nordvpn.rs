//! NordVPN sign-in with an access token: builds a WireGuard (NordLynx) config.
//!
//! The token is used once to read the account's NordLynx private key and is never stored.
//! The server comes from NordVPN's public recommendation list (lowest load first).

use base64::Engine;
use serde_json::Value;

const API: &str = "https://api.nordvpn.com/v1";
/// Page where a NordVPN user creates an access token.
pub const TOKEN_PAGE: &str = "https://my.nordaccount.com/dashboard/nordvpn/access-tokens/";
const MAX_BYTES: usize = 4 * 1024 * 1024;
/// Profile id the WebUI gives the NordVPN connection.
pub const PROFILE_ID: &str = "nordvpn";

/// Access tokens are hex/alphanumeric; anything else is rejected before it reaches a header.
pub fn valid_token(t: &str) -> bool {
    (16..=256).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn valid_key(k: &str) -> bool {
    k.len() == 44
        && k.ends_with('=')
        && base64::engine::general_purpose::STANDARD
            .decode(k)
            .map(|d| d.len() == 32)
            .unwrap_or(false)
}

/// Reads the NordLynx private key of the account the token belongs to.
pub async fn private_key(token: &str) -> Result<String, String> {
    if !valid_token(token) {
        return Err("invalid token".to_string());
    }
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("token:{}", token))
    );
    let body = crate::filter::fetch_url_with_headers(
        &format!("{}/users/services/credentials", API),
        0,
        64 * 1024,
        &[("Authorization", &auth), ("Accept", "application/json")],
    )
    .await
    .map_err(|e| {
        if e.contains("HTTP 401") || e.contains("HTTP 403") {
            "token rejected".to_string()
        } else {
            e
        }
    })?;
    parse_private_key(&body)
}

fn parse_private_key(body: &str) -> Result<String, String> {
    let v: Value = serde_json::from_str(body).map_err(|_| "unexpected answer".to_string())?;
    let k = v
        .get("nordlynx_private_key")
        .and_then(|k| k.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if valid_key(&k) {
        Ok(k)
    } else {
        Err("no NordLynx key on this account".to_string())
    }
}

fn key_path() -> std::path::PathBuf {
    crate::config::data_dir().join("nordvpn.key")
}

/// The saved NordLynx key (root-only file next to config.json), if signed in.
pub fn saved_key() -> Option<String> {
    let k = std::fs::read_to_string(key_path()).ok()?;
    let k = k.trim().to_string();
    valid_key(&k).then_some(k)
}

pub fn save_key(key: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if !valid_key(key) {
        return Err("invalid key".to_string());
    }
    let path = key_path();
    let tmp = path.with_extension("key.tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    f.write_all(key.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

pub fn forget_key() {
    let _ = std::fs::remove_file(key_path());
}

#[derive(Debug, Clone, PartialEq)]
pub struct Country {
    pub id: u32,
    pub code: String,
    pub name: String,
}

pub async fn countries() -> Result<Vec<Country>, String> {
    let body =
        crate::filter::fetch_url_limited(&format!("{}/servers/countries", API), 2, MAX_BYTES)
            .await?;
    parse_countries(&body)
}

fn parse_countries(body: &str) -> Result<Vec<Country>, String> {
    let v: Value = serde_json::from_str(body).map_err(|_| "unexpected answer".to_string())?;
    let mut out: Vec<Country> = v
        .as_array()
        .ok_or("unexpected answer")?
        .iter()
        .filter_map(|c| {
            Some(Country {
                id: u32::try_from(c.get("id")?.as_u64()?).ok()?,
                code: c.get("code")?.as_str()?.to_string(),
                name: c.get("name")?.as_str()?.to_string(),
            })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Server {
    pub hostname: String,
    pub station: String,
    pub public_key: String,
    pub country: String,
    pub country_code: String,
}

/// Lowest-load WireGuard server, in `country_id` when given.
pub async fn best_server(country_id: Option<u32>) -> Result<Server, String> {
    best_server_excluding(country_id, None).await
}

/// Like `best_server`, but never `exclude_station` (a server that stopped answering).
pub async fn best_server_excluding(
    country_id: Option<u32>,
    exclude_station: Option<&str>,
) -> Result<Server, String> {
    let mut url = format!(
        "{}/servers/recommendations?filters%5Bservers_technologies%5D%5Bidentifier%5D=wireguard_udp&limit={}",
        API,
        if exclude_station.is_some() { 5 } else { 1 }
    );
    if let Some(id) = country_id {
        url.push_str(&format!("&filters%5Bcountry_id%5D={}", id));
    }
    let body = crate::filter::fetch_url_limited(&url, 2, MAX_BYTES).await?;
    parse_server_excluding(&body, exclude_station)
}

/// NordVPN's id for a two-letter country code.
pub async fn country_id(code: &str) -> Option<u32> {
    countries()
        .await
        .ok()?
        .into_iter()
        .find(|c| c.code.eq_ignore_ascii_case(code))
        .map(|c| c.id)
}

/// Removes every copy of the NordLynx `key` from the config: the NordVPN profile, any
/// profile built from the key, and the live tunnel config. Returns true when the
/// tunnel was using it (the caller then turns the tunnel off).
pub fn scrub_config(cfg: &mut crate::config::Config, key: &str) -> bool {
    let live = !key.is_empty() && cfg.proxy.wg_config.contains(key);
    if live {
        cfg.proxy.wg_config.clear();
        cfg.proxy.enabled = false;
    }
    cfg.proxy_profiles
        .retain(|p| p.id != PROFILE_ID && (key.is_empty() || !p.wg_config.contains(key)));
    if !cfg
        .proxy_profiles
        .iter()
        .any(|p| p.id == cfg.active_proxy_id)
    {
        cfg.active_proxy_id = cfg
            .proxy_profiles
            .first()
            .map(|p| p.id.clone())
            .unwrap_or_default();
    }
    live
}

#[cfg(test)]
fn parse_server(body: &str) -> Result<Server, String> {
    parse_server_excluding(body, None)
}

fn parse_server_excluding(body: &str, exclude_station: Option<&str>) -> Result<Server, String> {
    let v: Value = serde_json::from_str(body).map_err(|_| "unexpected answer".to_string())?;
    let list = v.as_array().ok_or("no server available")?;
    list.iter()
        .filter_map(|s| server_from(s).ok())
        .find(|s| Some(s.station.as_str()) != exclude_station)
        .ok_or_else(|| "no server available".to_string())
}

fn server_from(s: &Value) -> Result<Server, String> {
    let public_key = s
        .get("technologies")
        .and_then(|t| t.as_array())
        .and_then(|t| {
            t.iter()
                .find(|x| x.get("identifier").and_then(|i| i.as_str()) == Some("wireguard_udp"))
        })
        .and_then(|t| t.get("metadata"))
        .and_then(|m| m.as_array())
        .and_then(|m| {
            m.iter()
                .find(|x| x.get("name").and_then(|n| n.as_str()) == Some("public_key"))
        })
        .and_then(|x| x.get("value"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let station = s
        .get("station")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if !valid_key(&public_key) || station.parse::<std::net::IpAddr>().is_err() {
        return Err("no server available".to_string());
    }
    let loc = s
        .get("locations")
        .and_then(|l| l.as_array())
        .and_then(|l| l.first())
        .and_then(|l| l.get("country"));
    Ok(Server {
        hostname: s
            .get("hostname")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        station,
        public_key,
        country: loc
            .and_then(|c| c.get("name"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        country_code: loc
            .and_then(|c| c.get("code"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

/// WireGuard config for NordLynx (fixed client address and NordVPN DNS).
pub fn wg_config(private_key: &str, s: &Server) -> String {
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.5.0.2/32\nDNS = 103.86.96.100, 103.86.99.100\n\n[Peer]\n# {}\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {}:51820\nPersistentKeepalive = 25\n",
        private_key, s.hostname, s.public_key, s.station
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "DG0WM3ALwZ2yK8UfhYwhm9QGOi4wJGyFRzlFOGYAj3A=";

    #[test]
    fn token_check() {
        assert!(valid_token("0123456789abcdef0123456789abcdef"));
        assert!(!valid_token("short"));
        assert!(!valid_token("0123456789abcdef\r\nX-Evil: 1aaaaaaa"));
    }

    #[test]
    fn parses_key_server_and_countries() {
        assert_eq!(
            parse_private_key(&format!(
                r#"{{"username":"u","nordlynx_private_key":"{}"}}"#,
                KEY
            )),
            Ok(KEY.to_string())
        );
        assert!(parse_private_key(r#"{"nordlynx_private_key":"bad"}"#).is_err());
        let srv = format!(
            r#"[{{"hostname":"ie272.nordvpn.com","station":"187.40.36.190","locations":[{{"country":{{"name":"Ireland","code":"IE"}}}}],
            "technologies":[{{"identifier":"openvpn_udp","metadata":[]}},{{"identifier":"wireguard_udp","metadata":[{{"name":"public_key","value":"{}"}}]}}]}}]"#,
            KEY
        );
        let s = parse_server(&srv).unwrap();
        assert_eq!(s.station, "187.40.36.190");
        assert_eq!(s.country_code, "IE");
        let cfg = wg_config(KEY, &s);
        assert!(cfg.contains("Endpoint = 187.40.36.190:51820"));
        assert!(cfg.contains(&format!("PublicKey = {}", KEY)));
        assert!(crate::proxy::parse_wg_config(&cfg).is_ok());
        assert!(parse_server("[]").is_err());
        assert!(parse_server_excluding(&srv, Some("187.40.36.190")).is_err());
        assert_eq!(
            parse_server_excluding(&srv, Some("1.2.3.4"))
                .unwrap()
                .station,
            "187.40.36.190"
        );
        let c = parse_countries(
            r#"[{"id":2,"name":"Zambia","code":"ZM"},{"id":1,"name":"Albania","code":"AL"}]"#,
        )
        .unwrap();
        assert_eq!(c[0].code, "AL");
    }

    #[test]
    fn sign_out_scrubs_every_copy_of_the_key() {
        let mut cfg = crate::config::Config::default();
        let nord_cfg = format!("[Interface]\nPrivateKey = {}\n", KEY);
        cfg.proxy.enabled = true;
        cfg.proxy.wg_config = nord_cfg.clone();
        cfg.proxy_profiles = vec![
            crate::config::ProxyProfile {
                id: PROFILE_ID.into(),
                wg_config: nord_cfg.clone(),
                ..Default::default()
            },
            crate::config::ProxyProfile {
                id: "copy".into(),
                wg_config: nord_cfg,
                ..Default::default()
            },
            crate::config::ProxyProfile {
                id: "mine".into(),
                wg_config: "[Interface]\nPrivateKey = other\n".into(),
                ..Default::default()
            },
        ];
        cfg.active_proxy_id = PROFILE_ID.into();
        assert!(scrub_config(&mut cfg, KEY));
        assert!(!cfg.proxy.enabled);
        assert!(cfg.proxy.wg_config.is_empty());
        assert_eq!(cfg.proxy_profiles.len(), 1);
        assert_eq!(cfg.active_proxy_id, "mine");
        assert!(!serde_json::to_string(&cfg).unwrap().contains(KEY));
    }
}
