use crate::config::data_dir;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, ServerSessionMemoryCache};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::ServerConfig;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};

const LEAF_CACHE_CAPACITY: usize = 512;
/// TLS sessions kept for resumption, shared by every filtered site.
const SESSION_CACHE_SIZE: usize = 4096;
/// Server configs kept for hosts reached without a usable SNI name (IP addresses).
const IP_CONFIG_CAPACITY: usize = 64;
/// Subject of a newly generated Root CA: a neutral name, so the CA in the trust store and the
/// issuer of every filtered site's certificate do not name the module (issue #28).
const CA_COMMON_NAME: &str = "Local Root CA";
/// Subject of CAs generated before v1.0.133. A CA on disk keeps its own subject: leaf
/// certificates must name exactly the issuer that devices already trust.
const LEGACY_CA_COMMON_NAME: &str = "IHateAds Root CA";
const LEGACY_CA_ORG_NAME: &str = "IHateAds";

/// LRU of leaf certificates (or configs). A hit only pushes a (host, generation) mark onto `order`; stale marks
/// are skipped on eviction and dropped when the queue is compacted, so `get` is O(1).
struct LruCertCache<V: Clone> {
    capacity: usize,
    map: HashMap<Arc<str>, (V, u64)>,
    order: VecDeque<(Arc<str>, u64)>,
    gen: u64,
}

impl<V: Clone> LruCertCache<V> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            map: HashMap::with_capacity(capacity.min(64)),
            order: VecDeque::with_capacity(capacity.min(64)),
            gen: 0,
        }
    }

    fn touch(&mut self, key: Arc<str>) -> u64 {
        self.gen += 1;
        self.order.push_back((key, self.gen));
        if self.order.len() > self.capacity.saturating_mul(4).max(16) {
            self.compact();
        }
        self.gen
    }

    /// Drops stale marks, keeping the live ones in use order.
    fn compact(&mut self) {
        let map = &self.map;
        self.order
            .retain(|(k, g)| map.get(k).is_some_and(|(_, live)| live == g));
    }

    fn get(&mut self, host: &str) -> Option<V> {
        let (key_arc, (cfg, _)) = self.map.get_key_value(host)?;
        let (key_arc, cfg) = (key_arc.clone(), cfg.clone());
        let g = self.touch(key_arc);
        if let Some(e) = self.map.get_mut(host) {
            e.1 = g;
        }
        Some(cfg)
    }

    fn insert(&mut self, host: &str, cfg: V) {
        if let Some(existing_key) = self.map.get_key_value(host).map(|(k, _)| k.clone()) {
            let g = self.touch(existing_key.clone());
            self.map.insert(existing_key, (cfg, g));
            return;
        }
        while self.map.len() >= self.capacity {
            match self.order.pop_front() {
                Some((k, g)) => {
                    if self.map.get(&k).is_some_and(|(_, live)| *live == g) {
                        self.map.remove(&k);
                    }
                }
                None => break,
            }
        }
        let key: Arc<str> = Arc::from(host);
        let g = self.touch(key.clone());
        self.map.insert(key, (cfg, g));
    }

    #[allow(dead_code)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

pub struct CaAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_der: CertificateDer<'static>,
    #[allow(dead_code)]
    ca_pem: String,
    subject_hash_old: String,
    cacert_path: PathBuf,
    cache: Mutex<LruCertCache<Arc<CertifiedKey>>>,
    /// One key pair for every leaf of this run: a new host only needs a signature.
    leaf_key: KeyPair,
    /// `leaf_key` as rustls signs with it, shared by every leaf.
    leaf_signer: Arc<dyn SigningKey>,
    /// Held while a leaf is made, so parallel first connections to a host make it once.
    signing: Mutex<()>,
    /// One server config for every host with an SNI name: the leaf is picked from the SNI
    /// during the handshake, and all sites share one session cache.
    shared: Arc<ServerConfig>,
    /// Hosts reached without a usable SNI name (IP addresses) get a config of their own.
    ip_configs: Mutex<LruCertCache<Arc<ServerConfig>>>,
}

/// Picks the leaf for the SNI name of a handshake on the shared config.
#[derive(Debug)]
struct SniResolver(std::sync::Weak<CaAuthority>);

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let ca = self.0.upgrade()?;
        ca.certified_key(hello.server_name()?).ok()
    }
}

/// Always the same leaf (a host without an SNI name).
#[derive(Debug)]
struct FixedResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// A server config for the filtered connections: HTTP/1.1 only, so clients never upgrade
/// to H2 over the filtered TLS.
fn mitm_server_config(resolver: Arc<dyn ResolvesServerCert>) -> ServerConfig {
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg
}

/// Whether a handshake for `host` carries it as its SNI name (rustls ignores an IP address
/// or a malformed name there), so the shared config can find the leaf.
fn has_sni_name(host: &str) -> bool {
    host.parse::<IpAddr>().is_err() && rustls::pki_types::DnsName::try_from(host).is_ok()
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl CaAuthority {
    /// Load persistent Root CA from `<data_dir>/ca.pem` & `ca.key`, or generate a new one.
    /// Also exports the Android-compatible `<subject_hash_old>.0` cert to `<data_dir>/cacerts/`.
    pub fn load_or_generate() -> Result<Arc<Self>, String> {
        Self::load_or_generate_in(&data_dir())
    }

    /// Load or generate Root CA inside an explicit directory (useful for tests).
    pub fn load_or_generate_in(dir: &Path) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create CA dir {}: {}", dir.display(), e))?;

        let ca_pem_path = dir.join("ca.pem");
        let ca_key_path = dir.join("ca.key");

        let existing = if ca_pem_path.exists() && ca_key_path.exists() {
            let pem_str = std::fs::read_to_string(&ca_pem_path)
                .map_err(|e| format!("failed to read {}: {}", ca_pem_path.display(), e))?;
            let key_str = std::fs::read_to_string(&ca_key_path)
                .map_err(|e| format!("failed to read {}: {}", ca_key_path.display(), e))?;
            match parse_ca_pair(&pem_str, &key_str) {
                Ok(pair) => Some(pair),
                Err(e) => {
                    // Files that can be read but do not form a working CA (cut write, disk
                    // error, key and certificate from different runs) would disable HTTPS
                    // filtering for good. Keep them as `*.corrupt` and make a new CA; the
                    // trust store is synced to the new certificate by the module scripts.
                    eprintln!(
                        "[ca] warning: Root CA files are damaged ({}); making a new Root CA",
                        e
                    );
                    set_aside_corrupt(&ca_key_path)?;
                    set_aside_corrupt(&ca_pem_path)?;
                    None
                }
            }
        } else {
            None
        };
        let (ca_cert, ca_key, ca_der, ca_pem) = match existing {
            Some(pair) => pair,
            None => {
                let key_pair =
                    KeyPair::generate().map_err(|e| format!("failed to generate CA key: {}", e))?;
                let params = build_ca_params(false);
                let cert = params
                    .self_signed(&key_pair)
                    .map_err(|e| format!("failed to self-sign CA cert: {}", e))?;

                let pem_str = cert.pem();
                let key_str = key_pair.serialize_pem();
                let ca_der = cert.der().clone();

                // Key first, then the certificate, each through a temp file + fsync + rename: a cut
                // write never leaves a truncated pair behind (a missing file regenerates both).
                write_atomic(&ca_key_path, key_str.as_bytes(), 0o600)?;
                write_atomic(&ca_pem_path, pem_str.as_bytes(), 0o644)?;

                (cert, key_pair, ca_der, pem_str)
            }
        };

        let subject_hash_old = x509_subject_hash_old(ca_der.as_ref())
            .ok_or_else(|| "failed to compute X.509 subject_hash_old from CA DER".to_string())?;

        let cacerts_dir = dir.join("cacerts");
        std::fs::create_dir_all(&cacerts_dir)
            .map_err(|e| format!("failed to create {}: {}", cacerts_dir.display(), e))?;
        let cacert_path = cacerts_dir.join(format!("{}.0", subject_hash_old));

        // Write Android system-trust-store compatible <hash>.0 file if missing or outdated.
        let needs_write = match std::fs::read_to_string(&cacert_path) {
            Ok(existing) => existing != ca_pem,
            Err(_) => true,
        };
        if needs_write {
            std::fs::write(&cacert_path, ca_pem.as_bytes())
                .map_err(|e| format!("failed to write {}: {}", cacert_path.display(), e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ =
                    std::fs::set_permissions(&cacert_path, std::fs::Permissions::from_mode(0o644));
            }
        }

        let leaf_key =
            KeyPair::generate().map_err(|e| format!("failed to generate leaf key: {}", e))?;
        let leaf_signer = rustls::crypto::ring::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        ))
        .map_err(|e| format!("failed to load leaf key: {}", e))?;
        Ok(Arc::new_cyclic(|me| {
            let mut shared = mitm_server_config(Arc::new(SniResolver(me.clone())));
            shared.session_storage = ServerSessionMemoryCache::new(SESSION_CACHE_SIZE);
            Self {
                ca_cert,
                ca_key,
                ca_der,
                ca_pem,
                subject_hash_old,
                cacert_path,
                cache: Mutex::new(LruCertCache::new(LEAF_CACHE_CAPACITY)),
                leaf_key,
                leaf_signer,
                signing: Mutex::new(()),
                shared: Arc::new(shared),
                ip_configs: Mutex::new(LruCertCache::new(IP_CONFIG_CAPACITY)),
            }
        }))
    }

    pub fn subject_hash_old(&self) -> &str {
        &self.subject_hash_old
    }

    pub fn cacert_path(&self) -> &Path {
        &self.cacert_path
    }

    #[allow(dead_code)]
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    #[allow(dead_code)]
    pub fn ca_der(&self) -> &CertificateDer<'static> {
        &self.ca_der
    }

    #[allow(dead_code)]
    pub fn cache_len(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// The `rustls::ServerConfig` to accept a filtered connection to `host` (DNS name or IP)
    /// with. The leaf is signed here when it is not cached yet, so a host that cannot get one
    /// is known before the handshake. Hosts with an SNI name share one config.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        let norm = normalize_host(host);
        if has_sni_name(&norm) {
            self.certified_key(&norm)?;
            return Ok(self.shared.clone());
        }
        if let Some(cfg) = self
            .ip_configs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&norm)
        {
            return Ok(cfg);
        }
        let leaf = self.certified_key(&norm)?;
        let cfg = Arc::new(mitm_server_config(Arc::new(FixedResolver(leaf))));
        self.ip_configs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(&norm, cfg.clone());
        Ok(cfg)
    }

    /// The cached or freshly signed leaf (with the CA) for `host`. Signing is single-flight:
    /// parallel first connections to a host make one leaf.
    fn certified_key(&self, host: &str) -> Result<Arc<CertifiedKey>, String> {
        let norm = normalize_host(host);
        if norm.is_empty() {
            return Err("empty hostname for leaf certificate".to_string());
        }
        if let Ok(mut cache) = self.cache.lock() {
            if let Some(k) = cache.get(&norm) {
                return Ok(k);
            }
        }
        let _signing = self.signing.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(mut cache) = self.cache.lock() {
            if let Some(k) = cache.get(&norm) {
                return Ok(k);
            }
        }
        let leaf_der = self.sign_leaf_der(&norm)?;
        let key = Arc::new(CertifiedKey::new(
            vec![leaf_der, self.ca_der.clone()],
            self.leaf_signer.clone(),
        ));
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(&norm, key.clone());
        }
        Ok(key)
    }

    /// Dynamically sign a leaf X.509 certificate for `host` (DNS or IP).
    #[cfg(test)]
    pub fn sign_leaf_cert(
        &self,
        host: &str,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), String> {
        let leaf_der = self.sign_leaf_der(host)?;
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        Ok((leaf_der, key_der))
    }

    /// Signs a leaf certificate for `host` (DNS or IP) with the shared leaf key.
    fn sign_leaf_der(&self, host: &str) -> Result<CertificateDer<'static>, String> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.use_authority_key_identifier_extension = true;
        // ECDSA P-256 leaf certs MUST use DigitalSignature (RFC 5480 / BoringSSL strict mode).
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(365);

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;

        let san = if let Ok(ip) = host.parse::<IpAddr>() {
            SanType::IpAddress(ip)
        } else {
            let ia5 = host
                .try_into()
                .map_err(|e| format!("invalid DNS SAN '{}': {}", host, e))?;
            SanType::DnsName(ia5)
        };
        params.subject_alt_names = vec![san];

        let leaf_cert = params
            .signed_by(&self.leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| format!("failed to sign leaf cert for {}: {}", host, e))?;

        Ok(leaf_cert.der().clone())
    }
}

/// True when the CA certificate carries the pre-1.0.133 subject (CN "IHateAds Root CA").
fn is_legacy_ca(der: &[u8]) -> bool {
    let n = LEGACY_CA_COMMON_NAME.as_bytes();
    der.windows(n.len()).any(|w| w == n)
}

fn build_ca_params(legacy: bool) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let mut dn = DistinguishedName::new();
    if legacy {
        dn.push(DnType::CommonName, LEGACY_CA_COMMON_NAME);
        dn.push(DnType::OrganizationName, LEGACY_CA_ORG_NAME);
    } else {
        dn.push(DnType::CommonName, CA_COMMON_NAME);
    }
    params.distinguished_name = dn;

    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(3650);
    params
}

/// Computes OpenSSL's `X509_NAME_hash_old` (used by Android `/system/etc/security/cacerts/<hash>.0`):
/// MD5 of the DER-encoded Subject Name TLV, first 4 bytes as little-endian u32, 8 lowercase hex chars.
pub fn x509_subject_hash_old(cert_der: &[u8]) -> Option<String> {
    let subject_der = extract_x509_subject_der(cert_der)?;
    let digest = md5_digest(subject_der);
    let val = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    Some(format!("{:08x}", val))
}

/// Navigates ASN.1 DER of an X.509 Certificate and returns the raw TLV slice of `tbsCertificate.subject`.
fn extract_x509_subject_der(cert_der: &[u8]) -> Option<&[u8]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tag, cert_body, _) = parse_der_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }

    // tbsCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, ... }
    let (tbs_tag, mut rest, _) = parse_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional [0] EXPLICIT version (tag 0xA0)
    if let Some((t, _, next)) = parse_der_tlv(rest) {
        if t == 0xA0 {
            rest = next;
        }
    } else {
        return None;
    }

    // Skip serialNumber, signature, issuer, validity (4 elements)
    for _ in 0..4 {
        let (_, _, next) = parse_der_tlv(rest)?;
        rest = next;
    }

    // Next element is `subject` (SEQUENCE, tag 0x30). We need its FULL TLV slice (tag + len + value).
    let (subj_tag, _, next) = parse_der_tlv(rest)?;
    if subj_tag != 0x30 {
        return None;
    }
    let tlv_len = rest.len() - next.len();
    Some(&rest[..tlv_len])
}

/// Parses one ASN.1 DER TLV. Returns `(tag, value_slice, remaining_slice)`.
fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

/// Pure-Rust RFC 1321 MD5 implementation (zero external dependencies).
fn md5_digest(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = data.to_vec();
    let orig_bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&orig_bits.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

type CaPair = (Certificate, KeyPair, CertificateDer<'static>, String);

/// Parses a Root CA pair read from disk. Any error means the files do not form a working CA.
fn parse_ca_pair(pem_str: &str, key_str: &str) -> Result<CaPair, String> {
    let key_pair =
        KeyPair::from_pem(key_str).map_err(|e| format!("failed to parse CA private key: {}", e))?;

    let mut reader = std::io::Cursor::new(pem_str.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse CA PEM cert: {}", e))?;
    let ca_der = certs
        .into_iter()
        .next()
        .ok_or_else(|| "ca.pem contains no certificate".to_string())?;
    // The key must belong to the certificate: leaves signed with another key would not
    // chain to the CA that devices trust.
    let spki = key_pair.public_key_der();
    if spki.is_empty()
        || !ca_der
            .as_ref()
            .windows(spki.len())
            .any(|w| w == spki.as_slice())
    {
        return Err("CA private key does not match ca.pem".to_string());
    }

    // Reconstruct rcgen::Certificate with identical Subject DN + KeyPair for leaf signing.
    let params = build_ca_params(is_legacy_ca(ca_der.as_ref()));
    let signer_cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("failed to rebuild CA signer: {}", e))?;

    Ok((signer_cert, key_pair, ca_der, pem_str.to_string()))
}

/// Renames a damaged CA file to `<name>.corrupt` (replacing an older one).
fn set_aside_corrupt(path: &Path) -> Result<(), String> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".corrupt");
    std::fs::rename(path, path.with_file_name(name))
        .map_err(|e| format!("failed to move aside {}: {}", path.display(), e))
}

/// Writes `bytes` to `path` via `path.tmp`: write, fsync, set the mode, rename, fsync the dir.
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write;
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    let res = (|| -> std::io::Result<()> {
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    })();
    res.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed to write {}: {}", path.display(), e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("ihateads_ca_{}_{}", tag, nanos));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn test_md5_rfc1321() {
        let hex =
            |bytes: [u8; 16]| -> String { bytes.iter().map(|b| format!("{:02x}", b)).collect() };
        assert_eq!(hex(md5_digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(md5_digest(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn test_ca_generation_persistence_and_android_hash() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = temp_dir("persist");

        let ca1 = CaAuthority::load_or_generate_in(&dir).expect("generate CA");
        assert!(dir.join("ca.pem").exists());
        assert!(dir.join("ca.key").exists());
        assert_eq!(ca1.subject_hash_old().len(), 8);
        assert!(ca1.cacert_path().exists());
        assert!(ca1
            .cacert_path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".0"));

        // Reloading from disk must keep exact same CA PEM and subject hash.
        let ca2 = CaAuthority::load_or_generate_in(&dir).expect("reload CA");
        assert_eq!(ca1.ca_pem(), ca2.ca_pem());
        assert_eq!(ca1.subject_hash_old(), ca2.subject_hash_old());

        // Leaf signing works after reload for both DNS and IP SANs.
        let cfg_dns = ca2
            .server_config_for_host("example.com")
            .expect("sign DNS leaf");
        let cfg_dns_cached = ca2
            .server_config_for_host("EXAMPLE.COM.")
            .expect("cached DNS leaf");
        assert!(Arc::ptr_eq(&cfg_dns, &cfg_dns_cached));

        let _cfg_ip = ca2.server_config_for_host("1.1.1.1").expect("sign IP leaf");
        assert_eq!(ca2.cache_len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v134_new_ca_and_leaves_do_not_name_the_module() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = temp_dir("neutral");
        let ca = CaAuthority::load_or_generate_in(&dir).expect("generate CA");
        let has = |der: &[u8], s: &str| der.windows(s.len()).any(|w| w == s.as_bytes());
        assert!(has(ca.ca_der().as_ref(), CA_COMMON_NAME));
        assert!(!has(ca.ca_der().as_ref(), "IHateAds"));
        assert!(!is_legacy_ca(ca.ca_der().as_ref()));
        let (leaf, _) = ca.sign_leaf_cert("example.com").expect("sign leaf");
        assert!(!has(leaf.as_ref(), "IHateAds"));
        assert!(
            has(leaf.as_ref(), CA_COMMON_NAME),
            "issuer must be the CA subject"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v134_legacy_ca_on_disk_keeps_its_subject_for_leaf_issuer() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = temp_dir("legacy");
        // A CA generated before v1.0.133 (old subject), persisted like load_or_generate does.
        let key = KeyPair::generate().unwrap();
        let cert = build_ca_params(true).self_signed(&key).unwrap();
        std::fs::write(dir.join("ca.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("ca.key"), key.serialize_pem()).unwrap();
        let old_der = cert.der().clone();
        assert!(is_legacy_ca(old_der.as_ref()));

        let ca = CaAuthority::load_or_generate_in(&dir).expect("load legacy CA");
        assert_eq!(
            ca.ca_der().as_ref(),
            old_der.as_ref(),
            "the CA on disk is kept"
        );
        let server_cfg = ca.server_config_for_host("legacy.example").expect("leaf");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(old_der).expect("add root");
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let name = rustls::pki_types::ServerName::try_from("legacy.example").unwrap();
        let mut client = rustls::ClientConnection::new(client_cfg, name).unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();
        let mut buf = Vec::new();
        for _ in 0..16 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            buf.clear();
            client.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                server.read_tls(&mut std::io::Cursor::new(&buf)).unwrap();
                server.process_new_packets().unwrap();
            }
            buf.clear();
            server.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                client.read_tls(&mut std::io::Cursor::new(&buf)).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        assert!(
            !client.is_handshaking(),
            "leaf of a legacy CA must still verify"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_lru_cert_cache_eviction() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = temp_dir("lru");
        let ca = CaAuthority::load_or_generate_in(&dir).expect("generate CA");

        // Directly test LruCertCache with small capacity = 2
        let mut lru = LruCertCache::new(2);
        let c1 = ca.server_config_for_host("a.example").unwrap();
        let c2 = ca.server_config_for_host("b.example").unwrap();
        let c3 = ca.server_config_for_host("c.example").unwrap();

        lru.insert("a.example", c1.clone());
        lru.insert("b.example", c2.clone());
        assert_eq!(lru.len(), 2);

        // Touch a.example so b.example becomes LRU
        assert!(Arc::ptr_eq(&lru.get("a.example").unwrap(), &c1));

        // Insert c.example -> b.example should be evicted
        lru.insert("c.example", c3.clone());
        assert_eq!(lru.len(), 2);
        assert!(lru.get("b.example").is_none());
        assert!(lru.get("a.example").is_some());
        assert!(lru.get("c.example").is_some());

        // Many hits keep the mark queue bounded and the order right.
        for _ in 0..1000 {
            lru.get("a.example");
        }
        assert!(lru.order.len() <= 16 + 1, "{}", lru.order.len());
        lru.insert("d.example", c1.clone());
        assert!(lru.get("c.example").is_none());
        assert!(lru.get("a.example").is_some());
        assert!(lru.get("d.example").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_reloaded_ca_leaf_verifies_against_original_ca_pem() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = temp_dir("verify_tls");

        // 1. Generate CA and persist ca.pem + ca.key
        let ca1 = CaAuthority::load_or_generate_in(&dir).expect("generate CA");
        let original_ca_der = ca1.ca_der().clone();

        // 2. Reload CA from disk (simulating daemon restart) and sign leaf for net11.cc
        let ca2 = CaAuthority::load_or_generate_in(&dir).expect("reload CA");
        let server_cfg = ca2
            .server_config_for_host("net11.cc")
            .expect("sign leaf for net11.cc");

        // 3. Build rustls ClientConfig trusting ONLY the original persisted ca.pem
        let mut roots = rustls::RootCertStore::empty();
        roots.add(original_ca_der).expect("add root CA");
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        // 4. Perform full in-memory TLS handshake and verify leaf cert chain succeeds
        let server_name = rustls::pki_types::ServerName::try_from("net11.cc").unwrap();
        let mut client = rustls::ClientConnection::new(client_cfg, server_name).unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();

        let mut buf = Vec::new();
        for _ in 0..16 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            buf.clear();
            client.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                let mut rd = std::io::Cursor::new(&buf);
                server.read_tls(&mut rd).unwrap();
                server.process_new_packets().unwrap();
            }
            buf.clear();
            server.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                let mut rd = std::io::Cursor::new(&buf);
                client.read_tls(&mut rd).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        assert!(
            !client.is_handshaking(),
            "client handshake did not complete"
        );
        assert!(
            !server.is_handshaking(),
            "server handshake did not complete"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_leaf_cert_has_authority_key_identifier() {
        let dir = temp_dir("aki_check");
        let ca = CaAuthority::load_or_generate_in(&dir).expect("generate CA");
        let (leaf_der, _) = ca.sign_leaf_cert("smailpro.com").expect("sign leaf");

        // OID 2.5.29.35 (AuthorityKeyIdentifier) = DER bytes [0x55, 0x1d, 0x23]
        let aki_oid = [0x55u8, 0x1d, 0x23];
        assert!(
            leaf_der
                .as_ref()
                .windows(aki_oid.len())
                .any(|w| w == aki_oid),
            "leaf certificate must include AuthorityKeyIdentifier (2.5.29.35)"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn damaged_ca_files_are_set_aside_and_replaced() {
        let dir = temp_dir("corrupt");
        let ca1 = CaAuthority::load_or_generate_in(&dir).unwrap();
        let good_pem = ca1.ca_pem().to_string();
        drop(ca1);
        // A working pair is kept as it is.
        let ca2 = CaAuthority::load_or_generate_in(&dir).unwrap();
        assert_eq!(ca2.ca_pem(), good_pem);
        assert!(!dir.join("ca.pem.corrupt").exists());
        drop(ca2);
        // Truncated key → set aside, new CA.
        let key = std::fs::read_to_string(dir.join("ca.key")).unwrap();
        std::fs::write(dir.join("ca.key"), &key[..key.len() / 2]).unwrap();
        let ca3 = CaAuthority::load_or_generate_in(&dir).unwrap();
        assert_ne!(ca3.ca_pem(), good_pem);
        assert!(dir.join("ca.key.corrupt").exists() && dir.join("ca.pem.corrupt").exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("ca.pem.corrupt")).unwrap(),
            good_pem
        );
        assert!(ca3.server_config_for_host("example.com").is_ok());
        let new_pem = ca3.ca_pem().to_string();
        drop(ca3);
        // The new pair loads again unchanged.
        assert_eq!(
            CaAuthority::load_or_generate_in(&dir).unwrap().ca_pem(),
            new_pem
        );
        // Key of another CA → mismatch → replaced.
        let other = KeyPair::generate().unwrap();
        std::fs::write(dir.join("ca.key"), other.serialize_pem()).unwrap();
        let ca4 = CaAuthority::load_or_generate_in(&dir).unwrap();
        assert_ne!(ca4.ca_pem(), new_pem);
        drop(ca4);
        // Empty / garbage certificate → replaced.
        std::fs::write(dir.join("ca.pem"), "not a pem").unwrap();
        assert!(CaAuthority::load_or_generate_in(&dir).is_ok());
        assert!(parse_ca_pair(
            &std::fs::read_to_string(dir.join("ca.pem")).unwrap(),
            &std::fs::read_to_string(dir.join("ca.key")).unwrap()
        )
        .is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ca_files_are_written_atomically() {
        let dir = std::env::temp_dir().join(format!("iha-ca-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = CaAuthority::load_or_generate_in(&dir).unwrap();
        assert!(!dir.join("ca.key.tmp").exists() && !dir.join("ca.pem.tmp").exists());
        let b = CaAuthority::load_or_generate_in(&dir).unwrap();
        assert_eq!(a.ca_der().as_ref(), b.ca_der().as_ref());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dir.join("ca.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(m, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Full in-memory handshake; returns the leaf the server presented.
    fn handshake_leaf(
        server_cfg: Arc<ServerConfig>,
        root: CertificateDer<'static>,
        name: &str,
    ) -> Vec<u8> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let sn = rustls::pki_types::ServerName::try_from(name.to_string()).unwrap();
        let mut client = rustls::ClientConnection::new(client_cfg, sn).unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();
        let mut buf = Vec::new();
        for _ in 0..16 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            buf.clear();
            client.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                server.read_tls(&mut std::io::Cursor::new(&buf)).unwrap();
                server.process_new_packets().unwrap();
            }
            buf.clear();
            server.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                client.read_tls(&mut std::io::Cursor::new(&buf)).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        assert!(!client.is_handshaking(), "handshake with {} failed", name);
        client.peer_certificates().unwrap()[0].as_ref().to_vec()
    }

    #[test]
    fn named_hosts_share_one_config_and_get_their_own_leaf() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = temp_dir("shared_cfg");
        let ca = CaAuthority::load_or_generate_in(&dir).expect("generate CA");
        let a = ca.server_config_for_host("a.example").unwrap();
        let b = ca.server_config_for_host("B.Example.").unwrap();
        assert!(Arc::ptr_eq(&a, &b), "one config for every SNI name");
        let has = |der: &[u8], s: &str| der.windows(s.len()).any(|w| w == s.as_bytes());
        let leaf_a = handshake_leaf(a.clone(), ca.ca_der().clone(), "a.example");
        let leaf_b = handshake_leaf(b, ca.ca_der().clone(), "b.example");
        assert!(has(&leaf_a, "a.example") && !has(&leaf_a, "b.example"));
        assert!(has(&leaf_b, "b.example") && !has(&leaf_b, "a.example"));
        // A name whose leaf was never made beforehand (or was evicted) is signed on demand.
        let leaf_c = handshake_leaf(a, ca.ca_der().clone(), "c.example");
        assert!(has(&leaf_c, "c.example"));
        // The leaf is made once per host.
        let k1 = ca.certified_key("a.example").unwrap();
        let k2 = ca.certified_key("A.EXAMPLE").unwrap();
        assert!(Arc::ptr_eq(&k1, &k2));
        // An IP address is never an SNI name: it gets its own config, reused while cached.
        let ip1 = ca.server_config_for_host("1.1.1.1").unwrap();
        let ip2 = ca.server_config_for_host("1.1.1.1").unwrap();
        assert!(Arc::ptr_eq(&ip1, &ip2));
        assert!(!Arc::ptr_eq(
            &ip1,
            &ca.server_config_for_host("x.example").unwrap()
        ));
        assert!(has_sni_name("a.example") && has_sni_name("under_score.example"));
        assert!(!has_sni_name("1.1.1.1") && !has_sni_name("::1") && !has_sni_name("bad name"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
