//! Custom CA certificates (v1.0.127): turns whatever the user uploads or pastes into X.509 DER
//! certificates, and keeps the module-managed custom CA folder (`<data_dir>/custom_cacerts`).
//!
//! Accepted input: PEM (single or bundle, `CERTIFICATE` / `X509 CERTIFICATE` /
//! `TRUSTED CERTIFICATE` / `PKCS7` blocks, text around them is ignored, so Android's hashed
//! `<hash>.N` files work too), DER, PKCS#7 (`.p7b` / `.p7c`, PEM or DER, BER lengths too),
//! PKCS#12 (`.p12` / `.pfx`: unencrypted, PBES2 + PBKDF2 with AES-CBC or 3DES, and the legacy
//! PKCS#12 PBEs with 3DES / 2-key 3DES / RC2) and pasted Base64 with or without PEM headers.
//!
//! Std only on purpose (no new crates): a small DER reader, Base64, MD5 for Android's
//! `subject_hash_old` file names, SHA-1 / SHA-256, HMAC, PBKDF2, the PKCS#12 KDF and the three
//! block ciphers PKCS#12 files use. Nothing here needs `openssl` on the device.

use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertError {
    /// Nothing in the input looks like a certificate (or it is damaged).
    Invalid(String),
    /// A PKCS#12 file that is protected by a password the user did not give.
    NeedsPassword,
    /// A PKCS#12 file whose password does not match.
    WrongPassword,
    /// A format we recognise but cannot read (e.g. a public-key encrypted PKCS#12).
    Unsupported(String),
}

impl CertError {
    /// Stable machine code for the API / WebUI.
    pub fn code(&self) -> &'static str {
        match self {
            CertError::Invalid(_) => "invalid",
            CertError::NeedsPassword => "needs_password",
            CertError::WrongPassword => "wrong_password",
            CertError::Unsupported(_) => "unsupported",
        }
    }
}

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CertError::Invalid(m) => write!(f, "not a valid certificate: {}", m),
            CertError::NeedsPassword => write!(f, "this file is protected by a password"),
            CertError::WrongPassword => write!(f, "wrong password for this file"),
            CertError::Unsupported(m) => write!(f, "unsupported certificate file: {}", m),
        }
    }
}

fn invalid(msg: &str) -> CertError {
    CertError::Invalid(msg.to_string())
}

// ---------------------------------------------------------------------------------------------
// DER / BER reader
// ---------------------------------------------------------------------------------------------

/// One TLV: tag byte, content, and the whole encoding (header + content [+ EOC]).
#[derive(Clone, Copy, Debug)]
struct Tlv<'a> {
    tag: u8,
    body: &'a [u8],
    raw: &'a [u8],
}

const MAX_DEPTH: usize = 32;

/// Reads one TLV from the front of `input` and returns it with the rest. Definite lengths up to
/// 4 bytes; BER indefinite lengths (constructed only) are followed to their end-of-contents.
fn read_tlv(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    read_tlv_depth(input, 0)
}

fn read_tlv_depth(input: &[u8], depth: usize) -> Option<(Tlv<'_>, &[u8])> {
    if depth > MAX_DEPTH {
        return None;
    }
    let tag = *input.first()?;
    if tag & 0x1f == 0x1f {
        return None; // high tag numbers never appear in certificate structures
    }
    let len_byte = *input.get(1)?;
    if len_byte == 0x80 {
        if tag & 0x20 == 0 {
            return None;
        }
        // Indefinite length: children until 00 00.
        let mut rest = &input[2..];
        let mut used = 2usize;
        loop {
            if rest.len() >= 2 && rest[0] == 0 && rest[1] == 0 {
                let body = &input[2..used];
                let raw = &input[..used + 2];
                return Some((Tlv { tag, body, raw }, &input[used + 2..]));
            }
            let (child, next) = read_tlv_depth(rest, depth + 1)?;
            used += child.raw.len();
            rest = next;
        }
    }
    let (len, hdr) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | b as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((
        Tlv {
            tag,
            body: &input[hdr..end],
            raw: &input[..end],
        },
        &input[end..],
    ))
}

/// All TLVs inside a constructed value.
fn children(body: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (t, next) = read_tlv(rest)?;
        out.push(t);
        rest = next;
    }
    Some(out)
}

/// The bytes of an OCTET STRING, also when BER splits it into constructed chunks
/// (tag 0x24, or a context tag with the constructed bit, as in `[0] IMPLICIT OCTET STRING`).
fn octets(t: &Tlv<'_>) -> Option<Vec<u8>> {
    octets_depth(t, 0)
}

/// `octets` with a nesting limit: definite-length constructed chunks nested thousands of
/// levels deep would otherwise recurse until the stack overflows.
fn octets_depth(t: &Tlv<'_>, depth: usize) -> Option<Vec<u8>> {
    if t.tag & 0x20 == 0 {
        return Some(t.body.to_vec());
    }
    if depth >= MAX_DEPTH {
        return None;
    }
    let mut out = Vec::new();
    for c in children(t.body)? {
        out.extend_from_slice(&octets_depth(&c, depth + 1)?);
    }
    Some(out)
}

/// Dotted text of an OBJECT IDENTIFIER body.
fn oid_str(body: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut v: u64 = 0;
    for &b in body {
        v = (v << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let first = if v < 40 {
                    0
                } else if v < 80 {
                    1
                } else {
                    2
                };
                parts.push(first);
                parts.push(v - first * 40);
            } else {
                parts.push(v);
            }
            v = 0;
        }
    }
    parts
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn int_value(t: &Tlv<'_>) -> Option<u64> {
    if t.tag != 0x02 || t.body.is_empty() || t.body.len() > 8 {
        return None;
    }
    if t.body[0] & 0x80 != 0 {
        return None;
    }
    Some(t.body.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b)))
}

// ---------------------------------------------------------------------------------------------
// Base64 / PEM
// ---------------------------------------------------------------------------------------------

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Base64 (standard or URL-safe alphabet), whitespace ignored, padding optional.
/// None for any other character or a truncated final group.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut seen_pad = false;
    let mut n = 0usize;
    for &c in text.as_bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return None;
        }
        let v = b64_val(c)?;
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        n += 1;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if n % 4 == 1 {
        return None;
    }
    Some(out)
}

pub fn base64_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let v = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(A[(v >> 18) as usize & 63] as char);
        out.push(A[(v >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            A[(v >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            A[v as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// PEM text of one certificate (64-column lines), the form the custom CA folder stores.
pub fn to_pem(der: &[u8]) -> String {
    let b = base64_encode(der);
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap_or(""));
        s.push('\n');
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

/// `(label, decoded bytes)` of every PEM block in `text`.
fn pem_blocks(text: &str) -> Result<Vec<(String, Vec<u8>)>, CertError> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + 11..];
        let Some(lab_end) = after.find("-----") else {
            break;
        };
        let label = after[..lab_end].trim().to_string();
        let body_start = &after[lab_end + 5..];
        let end_marker = format!("-----END {}-----", label);
        let Some(end) = body_start.find(&end_marker) else {
            return Err(invalid("a PEM block has no END line"));
        };
        let mut body = String::new();
        for line in body_start[..end].lines() {
            // RFC 1421 headers (Proc-Type, DEK-Info) carry a ':'; they are never Base64.
            if line.contains(':') {
                continue;
            }
            body.push_str(line.trim());
        }
        let bytes =
            base64_decode(&body).ok_or_else(|| invalid("a PEM block is not valid Base64"))?;
        out.push((label, bytes));
        rest = &body_start[end + end_marker.len()..];
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Hashes: MD5 (subject_hash_old), SHA-1, SHA-256; HMAC; PBKDF2; PKCS#12 KDF
// ---------------------------------------------------------------------------------------------

/// RFC 1321 MD5.
pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const MD5_K: [u32; 64] = [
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
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let mut st: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    for chunk in msg.chunks(64) {
        let m: Vec<u32> = chunk
            .chunks(4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
            .collect();
        let (mut a, mut b, mut c, mut d) = (st[0], st[1], st[2], st[3]);
        for i in 0..64usize {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, w) in st.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn md_pad_be(data: &[u8]) -> Vec<u8> {
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    msg
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    for chunk in md_pad_be(data).chunks(64) {
        let mut w = [0u32; 80];
        for (i, c) in chunk.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    for chunk in md_pad_be(data).chunks(64) {
        let mut w = [0u32; 64];
        for (i, c) in chunk.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for (ki, wi) in K.iter().zip(w.iter()) {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*ki)
                .wrapping_add(*wi);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for (hi, vi) in h.iter_mut().zip(v.iter()) {
            *hi = hi.wrapping_add(*vi);
        }
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashAlg {
    Sha1,
    Sha256,
}

impl HashAlg {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha1 => sha1(data).to_vec(),
            HashAlg::Sha256 => sha256(data).to_vec(),
        }
    }
    fn out_len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 => 32,
        }
    }
}

const HASH_BLOCK: usize = 64;

fn hmac(alg: HashAlg, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = if key.len() > HASH_BLOCK {
        alg.digest(key)
    } else {
        key.to_vec()
    };
    k.resize(HASH_BLOCK, 0);
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(msg);
    let ih = alg.digest(&inner);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&ih);
    alg.digest(&outer)
}

/// Highest key-derivation iteration count accepted (real files use 2,048 to 600,000).
const MAX_KDF_ITERATIONS: u64 = 1_000_000;
/// Key-derivation iterations one parse may spend in total (all passwords, MAC and bags).
const KDF_WORK_BUDGET: u64 = 8_000_000;

thread_local! {
    static KDF_WORK_LEFT: std::cell::Cell<u64> = const { std::cell::Cell::new(KDF_WORK_BUDGET) };
}

/// Takes `n` iterations from this parse's budget; false once it is spent.
fn kdf_work(n: u64) -> bool {
    KDF_WORK_LEFT.with(|w| match w.get().checked_sub(n) {
        Some(left) => {
            w.set(left);
            true
        }
        None => false,
    })
}

/// RFC 8018 PBKDF2 with HMAC-`alg`.
fn pbkdf2(alg: HashAlg, password: &[u8], salt: &[u8], iterations: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let Some(iters) = std::num::NonZeroU32::new(iterations) else {
        return out;
    };
    let algo = match alg {
        HashAlg::Sha1 => ring::pbkdf2::PBKDF2_HMAC_SHA1,
        HashAlg::Sha256 => ring::pbkdf2::PBKDF2_HMAC_SHA256,
    };
    ring::pbkdf2::derive(algo, iters, salt, password, &mut out);
    out
}

/// RFC 7292 appendix B.2 key derivation. `id` 1 = key, 2 = IV, 3 = MAC key.
fn pkcs12_kdf(
    alg: HashAlg,
    password: &[u8],
    salt: &[u8],
    id: u8,
    iterations: u32,
    n: usize,
) -> Vec<u8> {
    let v = HASH_BLOCK;
    let u = alg.out_len();
    let d = vec![id; v];
    let fill = |src: &[u8]| -> Vec<u8> {
        if src.is_empty() {
            return Vec::new();
        }
        let len = v * src.len().div_ceil(v);
        src.iter().cycle().take(len).copied().collect()
    };
    let mut i_buf = fill(salt);
    i_buf.extend_from_slice(&fill(password));
    let c = n.div_ceil(u);
    let mut out = Vec::with_capacity(c * u);
    for round in 0..c {
        let mut a = d.clone();
        a.extend_from_slice(&i_buf);
        let algo = match alg {
            HashAlg::Sha1 => &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
            HashAlg::Sha256 => &ring::digest::SHA256,
        };
        let mut h = ring::digest::digest(algo, &a);
        for _ in 1..iterations {
            h = ring::digest::digest(algo, h.as_ref());
        }
        let h = h.as_ref();
        out.extend_from_slice(h);
        if round + 1 < c {
            let b: Vec<u8> = h.iter().cycle().take(v).copied().collect();
            for chunk in i_buf.chunks_mut(v) {
                // chunk = (chunk + b + 1) mod 2^(8v)
                let mut carry: u16 = 1;
                for k in (0..v).rev() {
                    let s = u16::from(chunk[k]) + u16::from(b[k]) + carry;
                    chunk[k] = s as u8;
                    carry = s >> 8;
                }
            }
        }
    }
    out.truncate(n);
    out
}

// ---------------------------------------------------------------------------------------------
// Block ciphers (decryption only): AES, DES / 3DES, RC2; CBC + PKCS#7 padding
// ---------------------------------------------------------------------------------------------

trait BlockDecrypt {
    fn block_size(&self) -> usize;
    fn decrypt_block(&self, block: &mut [u8]);
}

fn cbc_decrypt(cipher: &dyn BlockDecrypt, iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let bs = cipher.block_size();
    if data.is_empty() || !data.len().is_multiple_of(bs) || iv.len() != bs {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = iv.to_vec();
    for chunk in data.chunks(bs) {
        let mut blk = chunk.to_vec();
        cipher.decrypt_block(&mut blk);
        for (b, p) in blk.iter_mut().zip(prev.iter()) {
            *b ^= p;
        }
        out.extend_from_slice(&blk);
        prev = chunk.to_vec();
    }
    let pad = *out.last()? as usize;
    if pad == 0
        || pad > bs
        || out.len() < pad
        || out[out.len() - pad..].iter().any(|&b| b as usize != pad)
    {
        return None; // wrong key (or damaged data)
    }
    out.truncate(out.len() - pad);
    Some(out)
}

// AES (FIPS 197), decryption with 128/192/256-bit keys.
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];
const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

fn xtime(a: u8) -> u8 {
    if a & 0x80 != 0 {
        (a << 1) ^ 0x1b
    } else {
        a << 1
    }
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    r
}

struct Aes {
    rounds: usize,
    /// (rounds + 1) round keys of 16 bytes, in encryption order.
    keys: Vec<[u8; 16]>,
}

impl Aes {
    fn new(key: &[u8]) -> Option<Self> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return None,
        };
        let rounds = nk + 6;
        let total = 4 * (rounds + 1);
        let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
        let mut rcon: u8 = 1;
        for i in nk..total {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = [
                    AES_SBOX[t[1] as usize],
                    AES_SBOX[t[2] as usize],
                    AES_SBOX[t[3] as usize],
                    AES_SBOX[t[0] as usize],
                ];
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                t = [
                    AES_SBOX[t[0] as usize],
                    AES_SBOX[t[1] as usize],
                    AES_SBOX[t[2] as usize],
                    AES_SBOX[t[3] as usize],
                ];
            }
            let p = w[i - nk];
            w.push([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]]);
        }
        let keys = w
            .chunks(4)
            .map(|c| {
                let mut k = [0u8; 16];
                for (j, word) in c.iter().enumerate() {
                    k[j * 4..j * 4 + 4].copy_from_slice(word);
                }
                k
            })
            .collect();
        Some(Aes { rounds, keys })
    }
}

impl BlockDecrypt for Aes {
    fn block_size(&self) -> usize {
        16
    }
    fn decrypt_block(&self, block: &mut [u8]) {
        let mut s = [0u8; 16];
        s.copy_from_slice(&block[..16]);
        let add = |s: &mut [u8; 16], k: &[u8; 16]| {
            for (a, b) in s.iter_mut().zip(k.iter()) {
                *a ^= b;
            }
        };
        add(&mut s, &self.keys[self.rounds]);
        for round in (0..self.rounds).rev() {
            // InvShiftRows (state is column-major: s[col * 4 + row])
            let t = s;
            for c in 0..4 {
                for r in 0..4 {
                    s[((c + r) % 4) * 4 + r] = t[c * 4 + r];
                }
            }
            for b in s.iter_mut() {
                *b = AES_INV_SBOX[*b as usize];
            }
            add(&mut s, &self.keys[round]);
            if round > 0 {
                for c in 0..4 {
                    let a = [s[c * 4], s[c * 4 + 1], s[c * 4 + 2], s[c * 4 + 3]];
                    s[c * 4] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
                    s[c * 4 + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
                    s[c * 4 + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
                    s[c * 4 + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
                }
            }
        }
        block[..16].copy_from_slice(&s);
    }
}

// DES (FIPS 46-3) and 3DES-EDE.
const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];
const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const DES_SHIFTS: [u8; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const DES_S: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// Bit permutation; `table` holds 1-based positions counted from the MSB of an `in_bits` word.
fn permute(x: u64, in_bits: u32, table: &[u8]) -> u64 {
    table.iter().fold(0u64, |r, &p| {
        (r << 1) | ((x >> (in_bits - u32::from(p))) & 1)
    })
}

struct Des {
    subkeys: [u64; 16],
}

impl Des {
    fn new(key: &[u8]) -> Self {
        let mut kb = [0u8; 8];
        kb.copy_from_slice(&key[..8]);
        let cd = permute(u64::from_be_bytes(kb), 64, &DES_PC1);
        let (mut c, mut d) = (cd >> 28, cd & 0x0fff_ffff);
        let mut subkeys = [0u64; 16];
        for (sk, &s) in subkeys.iter_mut().zip(DES_SHIFTS.iter()) {
            c = ((c << s) | (c >> (28 - s))) & 0x0fff_ffff;
            d = ((d << s) | (d >> (28 - s))) & 0x0fff_ffff;
            *sk = permute((c << 28) | d, 56, &DES_PC2);
        }
        Des { subkeys }
    }

    fn feistel(r: u64, k: u64) -> u64 {
        let x = permute(r, 32, &DES_E) ^ k;
        let mut o = 0u64;
        for (i, sbox) in DES_S.iter().enumerate() {
            let b = ((x >> (42 - 6 * i)) & 63) as usize;
            let row = ((b >> 4) & 2) | (b & 1);
            let col = (b >> 1) & 15;
            o = (o << 4) | u64::from(sbox[row * 16 + col]);
        }
        permute(o, 32, &DES_P)
    }

    fn crypt(&self, block: u64, decrypt: bool) -> u64 {
        let x = permute(block, 64, &DES_IP);
        let (mut l, mut r) = (x >> 32, x & 0xffff_ffff);
        for i in 0..16 {
            let k = if decrypt {
                self.subkeys[15 - i]
            } else {
                self.subkeys[i]
            };
            let nr = l ^ Self::feistel(r, k);
            l = r;
            r = nr;
        }
        let pre = (r << 32) | l;
        // Final permutation = inverse of IP.
        let mut out = 0u64;
        for (i, &p) in DES_IP.iter().enumerate() {
            let bit = (pre >> (63 - i)) & 1;
            out |= bit << (64 - u32::from(p));
        }
        out
    }
}

/// 3DES-EDE with a 24-byte key (K1 K2 K3) or a 16-byte key (K1 K2 K1).
struct TripleDes {
    k: [Des; 3],
}

impl TripleDes {
    fn new(key: &[u8]) -> Option<Self> {
        let (k1, k2, k3) = match key.len() {
            24 => (&key[0..8], &key[8..16], &key[16..24]),
            16 => (&key[0..8], &key[8..16], &key[0..8]),
            _ => return None,
        };
        Some(TripleDes {
            k: [Des::new(k1), Des::new(k2), Des::new(k3)],
        })
    }
}

impl BlockDecrypt for TripleDes {
    fn block_size(&self) -> usize {
        8
    }
    fn decrypt_block(&self, block: &mut [u8]) {
        let mut b = [0u8; 8];
        b.copy_from_slice(&block[..8]);
        let x = u64::from_be_bytes(b);
        let x = self.k[2].crypt(x, true);
        let x = self.k[1].crypt(x, false);
        let x = self.k[0].crypt(x, true);
        block[..8].copy_from_slice(&x.to_be_bytes());
    }
}

// RC2 (RFC 2268).
const RC2_PITABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

struct Rc2 {
    k: [u16; 64],
}

impl Rc2 {
    /// `effective_bits` is T1 of RFC 2268 (40 or 128 for the PKCS#12 PBEs).
    fn new(key: &[u8], effective_bits: usize) -> Option<Self> {
        let t = key.len();
        if t == 0 || t > 128 || effective_bits == 0 || effective_bits > 1024 {
            return None;
        }
        let mut l = [0u8; 128];
        l[..t].copy_from_slice(key);
        for i in t..128 {
            l[i] = RC2_PITABLE[(l[i - 1].wrapping_add(l[i - t])) as usize];
        }
        let t8 = effective_bits.div_ceil(8);
        let tm: u8 = (0xffu32 >> (8 * t8 - effective_bits)) as u8;
        l[128 - t8] = RC2_PITABLE[(l[128 - t8] & tm) as usize];
        for i in (0..128 - t8).rev() {
            l[i] = RC2_PITABLE[(l[i + 1] ^ l[i + t8]) as usize];
        }
        let mut k = [0u16; 64];
        for (i, kw) in k.iter_mut().enumerate() {
            *kw = u16::from(l[2 * i]) | (u16::from(l[2 * i + 1]) << 8);
        }
        Some(Rc2 { k })
    }
}

impl BlockDecrypt for Rc2 {
    fn block_size(&self) -> usize {
        8
    }
    fn decrypt_block(&self, block: &mut [u8]) {
        const S: [u32; 4] = [1, 2, 3, 5];
        let mut r = [0u16; 4];
        for (i, w) in r.iter_mut().enumerate() {
            *w = u16::from(block[2 * i]) | (u16::from(block[2 * i + 1]) << 8);
        }
        let mut j: i32 = 63;
        let k = &self.k;
        let r_mix = |r: &mut [u16; 4], j: &mut i32| {
            for i in (0..4).rev() {
                r[i] = r[i].rotate_right(S[i]);
                r[i] = r[i]
                    .wrapping_sub(k[*j as usize])
                    .wrapping_sub(r[(i + 3) % 4] & r[(i + 2) % 4])
                    .wrapping_sub(!r[(i + 3) % 4] & r[(i + 1) % 4]);
                *j -= 1;
            }
        };
        let r_mash = |r: &mut [u16; 4]| {
            for i in (0..4).rev() {
                r[i] = r[i].wrapping_sub(k[(r[(i + 3) % 4] & 63) as usize]);
            }
        };
        for _ in 0..5 {
            r_mix(&mut r, &mut j);
        }
        r_mash(&mut r);
        for _ in 0..6 {
            r_mix(&mut r, &mut j);
        }
        r_mash(&mut r);
        for _ in 0..5 {
            r_mix(&mut r, &mut j);
        }
        for (i, w) in r.iter().enumerate() {
            block[2 * i] = *w as u8;
            block[2 * i + 1] = (*w >> 8) as u8;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// X.509 facts
// ---------------------------------------------------------------------------------------------

/// What the WebUI shows about one certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    /// Android `subject_hash_old` (8 lowercase hex), the `<hash>` of `<hash>.N`.
    pub hash: String,
    pub subject: String,
    pub issuer: String,
    /// Short name for lists: CN, else O, else OU, else the subject.
    pub name: String,
    pub not_before: i64,
    pub not_after: i64,
    /// SHA-256 of the DER, `AA:BB:..`.
    pub sha256: String,
    pub serial: String,
    /// basicConstraints cA = TRUE.
    pub is_ca: bool,
    pub has_basic_constraints: bool,
    /// Subject == issuer (a root).
    pub self_signed: bool,
}

const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_ENVELOPED_DATA: &str = "1.2.840.113549.1.7.3";
const OID_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";

fn attr_name(oid: &str) -> String {
    match oid {
        "2.5.4.3" => "CN".into(),
        "2.5.4.6" => "C".into(),
        "2.5.4.7" => "L".into(),
        "2.5.4.8" => "ST".into(),
        "2.5.4.9" => "STREET".into(),
        "2.5.4.10" => "O".into(),
        "2.5.4.11" => "OU".into(),
        "2.5.4.5" => "serialNumber".into(),
        "2.5.4.12" => "title".into(),
        "2.5.4.97" => "organizationIdentifier".into(),
        "1.2.840.113549.1.9.1" => "emailAddress".into(),
        "0.9.2342.19200300.100.1.25" => "DC".into(),
        "0.9.2342.19200300.100.1.1" => "UID".into(),
        other => other.to_string(),
    }
}

fn der_string(t: &Tlv<'_>) -> String {
    let s = match t.tag {
        // BMPString (UTF-16BE)
        0x1e => {
            let units: Vec<u16> = t
                .body
                .chunks(2)
                .filter(|c| c.len() == 2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        // UniversalString (UTF-32BE)
        0x1c => t
            .body
            .chunks(4)
            .filter(|c| c.len() == 4)
            .filter_map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
            .collect(),
        // T61String: treat as Latin-1
        0x14 => t.body.iter().map(|&b| b as char).collect(),
        _ => String::from_utf8_lossy(t.body).into_owned(),
    };
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `(display string, [(attr, value)])` of an X.501 Name.
fn name_text(name: &Tlv<'_>) -> (String, Vec<(String, String)>) {
    let mut attrs = Vec::new();
    for rdn in children(name.body).unwrap_or_default() {
        for atv in children(rdn.body).unwrap_or_default() {
            let kids = children(atv.body).unwrap_or_default();
            if kids.len() >= 2 && kids[0].tag == 0x06 {
                attrs.push((attr_name(&oid_str(kids[0].body)), der_string(&kids[1])));
            }
        }
    }
    let text = attrs
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join(", ");
    (text, attrs)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// UTCTime / GeneralizedTime (Z form) to Unix seconds.
fn der_time(t: &Tlv<'_>) -> Option<i64> {
    let s = std::str::from_utf8(t.body).ok()?;
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    let num = |a: usize, b: usize| -> Option<i64> { digits.get(a..b)?.parse().ok() };
    let (year, rest) = match t.tag {
        0x17 => {
            let yy = num(0, 2)?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, 2)
        }
        0x18 => (num(0, 4)?, 4),
        _ => return None,
    };
    let mon = num(rest, rest + 2)?;
    let day = num(rest + 2, rest + 4)?;
    let hh = num(rest + 4, rest + 6)?;
    let mm = num(rest + 6, rest + 8)?;
    let ss = num(rest + 8, rest + 10).unwrap_or(0);
    if !(1..=12).contains(&mon) || !(1..=31).contains(&day) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    Some(days_from_civil(year, mon, day) * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn hex_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// Android's `subject_hash_old` of a raw Name TLV: MD5, first 4 bytes little-endian.
pub fn name_hash_old(name_der: &[u8]) -> String {
    let d = md5(name_der);
    format!("{:08x}", u32::from_le_bytes([d[0], d[1], d[2], d[3]]))
}

/// Parses and checks one DER certificate (its first TLV; trailing data such as OpenSSL's
/// "trusted certificate" aux block is ignored). Returns the facts and the certificate's DER.
pub fn parse_x509(input: &[u8]) -> Result<(CertInfo, Vec<u8>), CertError> {
    let bad = || invalid("the X.509 structure is damaged");
    let (cert, _) = read_tlv(input).ok_or_else(bad)?;
    if cert.tag != 0x30 {
        return Err(bad());
    }
    let top = children(cert.body).ok_or_else(bad)?;
    if top.len() != 3 || top[0].tag != 0x30 || top[1].tag != 0x30 || top[2].tag != 0x03 {
        return Err(invalid("this is not an X.509 certificate"));
    }
    let tbs = children(top[0].body).ok_or_else(bad)?;
    let mut i = 0;
    if tbs.first().map(|t| t.tag) == Some(0xa0) {
        i = 1;
    }
    if tbs.len() < i + 6 {
        return Err(bad());
    }
    let (serial, sig, issuer, validity, subject, spki) = (
        &tbs[i],
        &tbs[i + 1],
        &tbs[i + 2],
        &tbs[i + 3],
        &tbs[i + 4],
        &tbs[i + 5],
    );
    if serial.tag != 0x02
        || sig.tag != 0x30
        || issuer.tag != 0x30
        || validity.tag != 0x30
        || subject.tag != 0x30
        || spki.tag != 0x30
    {
        return Err(bad());
    }
    let times = children(validity.body).ok_or_else(bad)?;
    if times.len() != 2 {
        return Err(bad());
    }
    let not_before = der_time(&times[0]).ok_or_else(bad)?;
    let not_after = der_time(&times[1]).ok_or_else(bad)?;

    let mut has_bc = false;
    let mut is_ca = false;
    for ext_wrap in tbs[i + 6..].iter().filter(|t| t.tag == 0xa3) {
        let exts = children(ext_wrap.body)
            .and_then(|v| v.first().map(|s| children(s.body)))
            .flatten()
            .ok_or_else(bad)?;
        for ext in exts {
            let parts = children(ext.body).ok_or_else(bad)?;
            if parts.first().map(|p| p.tag) != Some(0x06)
                || oid_str(parts[0].body) != OID_BASIC_CONSTRAINTS
            {
                continue;
            }
            has_bc = true;
            let value = parts.iter().rev().find(|p| p.tag == 0x04).ok_or_else(bad)?;
            let (bc, _) = read_tlv(value.body).ok_or_else(bad)?;
            if let Some(first) = children(bc.body).ok_or_else(bad)?.first() {
                if first.tag == 0x01 {
                    is_ca = first.body.first().is_some_and(|&b| b != 0);
                }
            }
        }
    }

    let (subject_text, subject_attrs) = name_text(subject);
    let (issuer_text, _) = name_text(issuer);
    let pick = |k: &str| {
        subject_attrs
            .iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.clone())
    };
    let name = pick("CN")
        .or_else(|| pick("O"))
        .or_else(|| pick("OU"))
        .unwrap_or_else(|| subject_text.clone());
    let der = cert.raw.to_vec();
    let info = CertInfo {
        hash: name_hash_old(subject.raw),
        subject: subject_text,
        issuer: issuer_text,
        name,
        not_before,
        not_after,
        sha256: hex_colon(&sha256(&der)),
        serial: serial.body.iter().map(|b| format!("{:02x}", b)).collect(),
        is_ca,
        has_basic_constraints: has_bc,
        self_signed: subject.raw == issuer.raw,
    };
    Ok((info, der))
}

// ---------------------------------------------------------------------------------------------
// Containers: PEM, DER, PKCS#7, PKCS#12, bare Base64
// ---------------------------------------------------------------------------------------------

/// Result of reading one upload / paste.
#[derive(Clone, Debug)]
pub struct Parsed {
    /// "pem", "der", "pkcs7", "pkcs12", "base64"
    pub format: &'static str,
    /// Certificates to install (CA / self-signed ones of a bundle), DER, no duplicates.
    pub certs: Vec<(CertInfo, Vec<u8>)>,
    /// Certificates of a bundle that were left out because they are not CAs (e.g. the leaf
    /// certificate of a PKCS#12 file).
    pub skipped_non_ca: usize,
}

/// Reads an uploaded file or pasted text. `password` is only used for PKCS#12.
pub fn parse_input(data: &[u8], password: Option<&str>) -> Result<Parsed, CertError> {
    if data.is_empty() {
        return Err(invalid("the file is empty"));
    }
    KDF_WORK_LEFT.with(|w| w.set(KDF_WORK_BUDGET));
    let (format, ders) = extract(data, password)?;
    finish(format, ders)
}

fn extract(data: &[u8], password: Option<&str>) -> Result<(&'static str, Vec<Vec<u8>>), CertError> {
    let text = std::str::from_utf8(data).ok();
    if let Some(t) = text.filter(|t| t.contains("-----BEGIN ")) {
        let mut out = Vec::new();
        let mut format = "pem";
        for (label, bytes) in pem_blocks(t)? {
            match label.as_str() {
                "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => {
                    out.push(first_tlv(&bytes)?)
                }
                "PKCS7" | "PKCS #7 SIGNED DATA" | "CMS" => {
                    format = "pkcs7";
                    let (_, certs) = binary(&bytes, password)?;
                    out.extend(certs);
                }
                _ => {} // keys, CSRs, CRLs: never trusted, ignored
            }
        }
        if out.is_empty() {
            return Err(invalid("the PEM text holds no certificate"));
        }
        return Ok((format, out));
    }
    if data[0] == 0x30 {
        return binary(data, password);
    }
    if let Some(t) = text {
        if let Some(bytes) = base64_decode(t).filter(|b| b.first() == Some(&0x30)) {
            let (fmt, certs) = binary(&bytes, password)?;
            return Ok((if fmt == "der" { "base64" } else { fmt }, certs));
        }
    }
    Err(invalid(
        "this is not a certificate file (PEM, DER, PKCS#7, PKCS#12 or Base64)",
    ))
}

fn first_tlv(bytes: &[u8]) -> Result<Vec<u8>, CertError> {
    read_tlv(bytes)
        .map(|(t, _)| t.raw.to_vec())
        .ok_or_else(|| invalid("the X.509 structure is damaged"))
}

fn binary(der: &[u8], password: Option<&str>) -> Result<(&'static str, Vec<Vec<u8>>), CertError> {
    let bad = || invalid("the file is damaged or not a certificate");
    let (top, _) = read_tlv(der).ok_or_else(bad)?;
    if top.tag != 0x30 {
        return Err(bad());
    }
    let kids = children(top.body).ok_or_else(bad)?;
    if kids.len() >= 2
        && kids[0].tag == 0x02
        && int_value(&kids[0]) == Some(3)
        && kids[1].tag == 0x30
    {
        return Ok(("pkcs12", pkcs12_certs(&kids, password)?));
    }
    if kids.first().map(|k| k.tag) == Some(0x06) {
        let oid = oid_str(kids[0].body);
        if oid != OID_SIGNED_DATA {
            return Err(CertError::Unsupported(format!("content type {}", oid)));
        }
        return Ok(("pkcs7", pkcs7_certs(&kids)?));
    }
    if kids.len() == 3 && kids[0].tag == 0x30 && kids[1].tag == 0x30 && kids[2].tag == 0x03 {
        return Ok(("der", vec![top.raw.to_vec()]));
    }
    Err(bad())
}

/// Certificates of a PKCS#7 / CMS SignedData ContentInfo (children of the outer SEQUENCE).
fn pkcs7_certs(ci: &[Tlv<'_>]) -> Result<Vec<Vec<u8>>, CertError> {
    let bad = || invalid("the PKCS#7 data is damaged");
    let content = ci.get(1).filter(|t| t.tag == 0xa0).ok_or_else(bad)?;
    let (sd, _) = read_tlv(content.body).ok_or_else(bad)?;
    let fields = children(sd.body).ok_or_else(bad)?;
    let mut out = Vec::new();
    for f in fields.iter().filter(|f| f.tag == 0xa0) {
        for c in children(f.body).ok_or_else(bad)? {
            if c.tag == 0x30 {
                out.push(c.raw.to_vec());
            }
        }
    }
    if out.is_empty() {
        return Err(invalid("the PKCS#7 file holds no certificate"));
    }
    Ok(out)
}

/// Password forms to try: (BMPString + terminator for the PKCS#12 PBEs/MAC, UTF-8 for PBES2).
fn password_candidates(password: Option<&str>) -> Vec<(Vec<u8>, Vec<u8>)> {
    match password.filter(|p| !p.is_empty()) {
        Some(p) => {
            let mut bmp: Vec<u8> = p.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
            bmp.extend_from_slice(&[0, 0]);
            vec![(bmp, p.as_bytes().to_vec())]
        }
        // No password: OpenSSL writes either the empty BMPString (two zero bytes) or nothing.
        None => vec![(vec![0, 0], Vec::new()), (Vec::new(), Vec::new())],
    }
}

fn pkcs12_certs(pfx: &[Tlv<'_>], password: Option<&str>) -> Result<Vec<Vec<u8>>, CertError> {
    let bad = || invalid("the PKCS#12 file is damaged");
    let auth = children(pfx[1].body).ok_or_else(bad)?;
    if auth.first().map(|t| t.tag) != Some(0x06) {
        return Err(bad());
    }
    let auth_oid = oid_str(auth[0].body);
    if auth_oid != OID_DATA {
        return Err(CertError::Unsupported(
            "PKCS#12 with public-key integrity".into(),
        ));
    }
    let wrapped = auth.get(1).filter(|t| t.tag == 0xa0).ok_or_else(bad)?;
    let (octet, _) = read_tlv(wrapped.body).ok_or_else(bad)?;
    let safe = octets(&octet).ok_or_else(bad)?;

    let mut cands = password_candidates(password);
    let no_password = password.is_none_or(|p| p.is_empty());
    let mut mac_checked = false;
    if let Some(mac) = pfx.get(2).filter(|t| t.tag == 0x30) {
        if let Some(ok) = verify_mac(mac, &safe, &cands) {
            mac_checked = true;
            match ok {
                Some(idx) => cands = vec![cands[idx].clone()],
                None if no_password => return Err(CertError::NeedsPassword),
                None => return Err(CertError::WrongPassword),
            }
        }
    }

    let (seq, _) = read_tlv(&safe).ok_or_else(bad)?;
    let infos = children(seq.body).ok_or_else(bad)?;
    let mut last_err = None;
    'cand: for cand in &cands {
        let mut out = Vec::new();
        for ci in &infos {
            let parts = children(ci.body).ok_or_else(bad)?;
            let oid = parts
                .first()
                .filter(|t| t.tag == 0x06)
                .map(|t| oid_str(t.body))
                .ok_or_else(bad)?;
            let content = parts.get(1).filter(|t| t.tag == 0xa0).ok_or_else(bad)?;
            let bags = match oid.as_str() {
                OID_DATA => {
                    let (o, _) = read_tlv(content.body).ok_or_else(bad)?;
                    octets(&o).ok_or_else(bad)?
                }
                OID_ENCRYPTED_DATA => {
                    let (ed, _) = read_tlv(content.body).ok_or_else(bad)?;
                    let f = children(ed.body).ok_or_else(bad)?;
                    let eci = children(f.get(1).ok_or_else(bad)?.body).ok_or_else(bad)?;
                    if eci.len() < 3 {
                        // Nothing encrypted in it.
                        continue;
                    }
                    let enc = octets(&eci[2]).ok_or_else(bad)?;
                    match pbe_decrypt(&eci[1], &enc, cand)? {
                        Some(p) => p,
                        None => {
                            last_err = Some(if mac_checked {
                                bad()
                            } else if no_password {
                                CertError::NeedsPassword
                            } else {
                                CertError::WrongPassword
                            });
                            continue 'cand;
                        }
                    }
                }
                OID_ENVELOPED_DATA => {
                    return Err(CertError::Unsupported(
                        "PKCS#12 with public-key encryption".into(),
                    ))
                }
                _ => continue,
            };
            match safe_bags_certs(&bags, 0) {
                Some(c) => out.extend(c),
                None => {
                    // Garbage after "successful" unpadding: a wrong key 1 time in 256.
                    last_err = Some(if mac_checked {
                        bad()
                    } else if no_password {
                        CertError::NeedsPassword
                    } else {
                        CertError::WrongPassword
                    });
                    continue 'cand;
                }
            }
        }
        if out.is_empty() {
            return Err(invalid("the PKCS#12 file holds no certificate"));
        }
        return Ok(out);
    }
    Err(last_err.unwrap_or_else(bad))
}

/// Verifies the PKCS#12 MacData against each candidate. None = MAC algorithm not supported
/// (decryption decides); Some(None) = no candidate matches; Some(Some(i)) = candidate i.
fn verify_mac(mac: &Tlv<'_>, safe: &[u8], cands: &[(Vec<u8>, Vec<u8>)]) -> Option<Option<usize>> {
    let f = children(mac.body)?;
    let di = children(f.first()?.body)?;
    let alg_id = children(di.first()?.body)?;
    let alg = match oid_str(alg_id.first()?.body).as_str() {
        "1.3.14.3.2.26" => HashAlg::Sha1,
        "2.16.840.1.101.3.4.2.1" => HashAlg::Sha256,
        _ => return None,
    };
    let digest = di.get(1)?.body;
    let salt = f.get(1)?.body;
    let iter = f.get(2).and_then(int_value).unwrap_or(1);
    if iter == 0 || iter > MAX_KDF_ITERATIONS {
        return None;
    }
    for (i, (bmp, _)) in cands.iter().enumerate() {
        if !kdf_work(iter) {
            return None;
        }
        let key = pkcs12_kdf(alg, bmp, salt, 3, iter as u32, alg.out_len());
        if hmac(alg, &key, safe) == digest {
            return Some(Some(i));
        }
    }
    Some(None)
}

/// Decrypts a PKCS#12 / PKCS#5 encrypted blob. Ok(None) = wrong key (bad padding).
fn pbe_decrypt(
    alg: &Tlv<'_>,
    data: &[u8],
    cand: &(Vec<u8>, Vec<u8>),
) -> Result<Option<Vec<u8>>, CertError> {
    let bad = || invalid("the PKCS#12 encryption parameters are damaged");
    let parts = children(alg.body).ok_or_else(bad)?;
    let oid = parts
        .first()
        .filter(|t| t.tag == 0x06)
        .map(|t| oid_str(t.body))
        .ok_or_else(bad)?;
    let params = parts.get(1).ok_or_else(bad)?;
    let iter_ok = |n: u64| -> Result<u32, CertError> {
        if n == 0 || n > MAX_KDF_ITERATIONS || !kdf_work(n.saturating_mul(2)) {
            Err(CertError::Unsupported("PKCS#12 iteration count".into()))
        } else {
            Ok(n as u32)
        }
    };
    let legacy = |key_len: usize| -> Result<(Vec<u8>, Vec<u8>), CertError> {
        let p = children(params.body).ok_or_else(bad)?;
        let salt = p.first().filter(|t| t.tag == 0x04).ok_or_else(bad)?.body;
        let iter = iter_ok(p.get(1).and_then(int_value).ok_or_else(bad)?)?;
        Ok((
            pkcs12_kdf(HashAlg::Sha1, &cand.0, salt, 1, iter, key_len),
            pkcs12_kdf(HashAlg::Sha1, &cand.0, salt, 2, iter, 8),
        ))
    };
    let out = match oid.as_str() {
        "1.2.840.113549.1.12.1.3" | "1.2.840.113549.1.12.1.4" => {
            let (key, iv) = legacy(if oid.ends_with(".3") { 24 } else { 16 })?;
            cbc_decrypt(&TripleDes::new(&key).ok_or_else(bad)?, &iv, data)
        }
        "1.2.840.113549.1.12.1.5" | "1.2.840.113549.1.12.1.6" => {
            let bits = if oid.ends_with(".5") { 128 } else { 40 };
            let (key, iv) = legacy(bits / 8)?;
            cbc_decrypt(&Rc2::new(&key, bits).ok_or_else(bad)?, &iv, data)
        }
        "1.2.840.113549.1.5.13" => {
            let p = children(params.body).ok_or_else(bad)?;
            let kdf = children(p.first().ok_or_else(bad)?.body).ok_or_else(bad)?;
            let kdf_oid = kdf.first().map(|t| oid_str(t.body)).ok_or_else(bad)?;
            if kdf_oid != "1.2.840.113549.1.5.12" {
                return Err(CertError::Unsupported(format!(
                    "key derivation {}",
                    kdf_oid
                )));
            }
            let kp = children(kdf.get(1).ok_or_else(bad)?.body).ok_or_else(bad)?;
            let salt = kp.first().filter(|t| t.tag == 0x04).ok_or_else(bad)?.body;
            let iter = iter_ok(kp.get(1).and_then(int_value).ok_or_else(bad)?)?;
            let mut prf = HashAlg::Sha1;
            if let Some(prf_alg) = kp.iter().skip(2).find(|t| t.tag == 0x30) {
                let po = children(prf_alg.body)
                    .and_then(|v| v.first().map(|t| oid_str(t.body)))
                    .ok_or_else(bad)?;
                prf = match po.as_str() {
                    "1.2.840.113549.2.7" => HashAlg::Sha1,
                    "1.2.840.113549.2.9" => HashAlg::Sha256,
                    other => return Err(CertError::Unsupported(format!("PBKDF2 hash {}", other))),
                };
            }
            let enc = children(p.get(1).ok_or_else(bad)?.body).ok_or_else(bad)?;
            let enc_oid = enc.first().map(|t| oid_str(t.body)).ok_or_else(bad)?;
            let iv = enc.get(1).filter(|t| t.tag == 0x04).ok_or_else(bad)?.body;
            let key_len = match enc_oid.as_str() {
                "2.16.840.1.101.3.4.1.2" => 16,
                "2.16.840.1.101.3.4.1.22" => 24,
                "2.16.840.1.101.3.4.1.42" => 32,
                "1.2.840.113549.3.7" => 24,
                other => return Err(CertError::Unsupported(format!("cipher {}", other))),
            };
            let key = pbkdf2(prf, &cand.1, salt, iter, key_len);
            if enc_oid == "1.2.840.113549.3.7" {
                cbc_decrypt(&TripleDes::new(&key).ok_or_else(bad)?, iv, data)
            } else {
                cbc_decrypt(&Aes::new(&key).ok_or_else(bad)?, iv, data)
            }
        }
        other => return Err(CertError::Unsupported(format!("encryption {}", other))),
    };
    Ok(out)
}

/// X.509 certificates in a SafeContents (certBags, also inside nested safeContentsBags).
fn safe_bags_certs(safe_contents: &[u8], depth: usize) -> Option<Vec<Vec<u8>>> {
    if depth > 4 {
        return None;
    }
    let (seq, _) = read_tlv(safe_contents)?;
    if seq.tag != 0x30 {
        return None;
    }
    let mut out = Vec::new();
    for bag in children(seq.body)? {
        let parts = children(bag.body)?;
        let oid = oid_str(parts.first()?.body);
        let value = parts.get(1).filter(|t| t.tag == 0xa0)?;
        match oid.as_str() {
            // certBag
            "1.2.840.113549.1.12.10.1.3" => {
                let (cb, _) = read_tlv(value.body)?;
                let cf = children(cb.body)?;
                if oid_str(cf.first()?.body) != "1.2.840.113549.1.9.22.1" {
                    continue; // SDSI certificates
                }
                let (o, _) = read_tlv(cf.get(1)?.body)?;
                out.push(octets(&o)?);
            }
            // safeContentsBag
            "1.2.840.113549.1.12.10.1.6" => out.extend(safe_bags_certs(value.body, depth + 1)?),
            _ => {}
        }
    }
    Some(out)
}

/// Parses every certificate, drops duplicates and, for a bundle, leaves out non-CA
/// certificates (a PKCS#12's own leaf certificate) unless nothing else is left.
fn finish(format: &'static str, ders: Vec<Vec<u8>>) -> Result<Parsed, CertError> {
    let mut all: Vec<(CertInfo, Vec<u8>)> = Vec::new();
    for d in ders {
        let (info, der) = parse_x509(&d)?;
        if !all.iter().any(|(_, x)| *x == der) {
            all.push((info, der));
        }
    }
    if all.is_empty() {
        return Err(invalid("no certificate found"));
    }
    let total = all.len();
    let mut certs = all.clone();
    if total > 1 {
        certs.retain(|(i, _)| i.is_ca || i.self_signed);
        if certs.is_empty() {
            certs = all;
        }
    }
    let skipped_non_ca = total - certs.len();
    Ok(Parsed {
        format,
        certs,
        skipped_non_ca,
    })
}

// ---------------------------------------------------------------------------------------------
// The custom CA folder and the Android user stores
// ---------------------------------------------------------------------------------------------

/// Folder (under the data dir) with the CAs the user added in the WebUI; cacert.sh injects it.
pub const CUSTOM_DIR: &str = "custom_cacerts";
/// Most certificates one folder may hold (and one upload may add).
pub const MAX_CUSTOM: usize = 64;

/// `<8 hex>.<n>`: the only file names the store reads or deletes.
pub fn valid_store_name(name: &str) -> bool {
    let Some((h, n)) = name.split_once('.') else {
        return false;
    };
    h.len() == 8
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && !n.is_empty()
        && n.len() <= 3
        && n.bytes().all(|b| b.is_ascii_digit())
}

/// One certificate file of a store.
#[derive(Clone, Debug)]
pub struct StoredCert {
    pub file: String,
    pub info: CertInfo,
    pub der: Vec<u8>,
}

fn read_cert_file(path: &Path) -> Option<(CertInfo, Vec<u8>)> {
    let data = std::fs::read(path).ok()?;
    if data.len() > 256 * 1024 {
        return None;
    }
    let parsed = parse_input(&data, None).ok()?;
    parsed.certs.into_iter().next()
}

/// Certificates of one `<hash>.N` folder, sorted by file name. Unreadable files are skipped.
pub fn list_dir(dir: &Path) -> Vec<StoredCert> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let file = e.file_name().to_string_lossy().into_owned();
        if !valid_store_name(&file) {
            continue;
        }
        if let Some((info, der)) = read_cert_file(&e.path()) {
            out.push(StoredCert { file, info, der });
        }
    }
    out.sort_by(|a, b| a.file.cmp(&b.file));
    out
}

/// Stores `der` as `<hash>.N` (PEM) in `dir`, N = first free index (hash collisions get .1,
/// .2, ...). Returns the file name and whether the same certificate was already there.
pub fn install_into(dir: &Path, info: &CertInfo, der: &[u8]) -> Result<(String, bool), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
    for idx in 0..1000 {
        let file = format!("{}.{}", info.hash, idx);
        let path = dir.join(&file);
        if path.exists() {
            if read_cert_file(&path).is_some_and(|(_, d)| d == der) {
                return Ok((file, true));
            }
            continue;
        }
        let tmp = dir.join(format!(".{}.tmp", file));
        std::fs::write(&tmp, to_pem(der))
            .map_err(|e| format!("cannot write {}: {}", tmp.display(), e))?;
        set_mode_644(&tmp);
        std::fs::rename(&tmp, &path)
            .map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
        return Ok((file, false));
    }
    Err("too many certificates with this subject".into())
}

/// Deletes `<dir>/<name>`. Ok(false) when it was not there.
pub fn remove_from(dir: &Path, name: &str) -> Result<bool, String> {
    if !valid_store_name(name) {
        return Err("invalid certificate name".into());
    }
    let path: PathBuf = dir.join(name);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot remove {}: {}", path.display(), e)),
    }
}

/// Certificates in Android's user stores (`<root>/<user id>/cacerts-added`), with the user id,
/// leaving out any whose DER is in `exclude` (IHateAds's own CA, synced there for Chrome).
pub fn list_user_stores(root: &Path, exclude: &[Vec<u8>]) -> Vec<(u32, StoredCert)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(root) else {
        return out;
    };
    let mut users: Vec<u32> = rd
        .flatten()
        .filter_map(|e| e.file_name().to_string_lossy().parse().ok())
        .collect();
    users.sort_unstable();
    for u in users {
        for c in list_dir(&root.join(u.to_string()).join("cacerts-added")) {
            if !exclude.contains(&c.der) {
                out.push((u, c));
            }
        }
    }
    out
}

fn set_mode_644(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!("testdata/certs/", $name)).as_slice()
        };
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hashes(p: &Parsed) -> Vec<String> {
        p.certs.iter().map(|(i, _)| i.hash.clone()).collect()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("iha_certparse_{}_{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    // ---- primitives ----

    #[test]
    fn kdf_work_is_capped_per_parse() {
        KDF_WORK_LEFT.with(|w| w.set(KDF_WORK_BUDGET));
        assert!(kdf_work(MAX_KDF_ITERATIONS));
        let mut n = 1;
        while kdf_work(MAX_KDF_ITERATIONS) {
            n += 1;
        }
        assert_eq!(n as u64, KDF_WORK_BUDGET / MAX_KDF_ITERATIONS);
        // A new parse starts with a full budget.
        let _ = parse_input(b"x", None);
        assert!(kdf_work(MAX_KDF_ITERATIONS));
    }

    #[test]
    fn digests_match_reference_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // RFC 4231 test case 2
        assert_eq!(
            hex(&hmac(
                HashAlg::Sha256,
                b"Jefe",
                b"what do ya want for nothing?"
            )),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 6070 / RFC 7914
        assert_eq!(
            hex(&pbkdf2(HashAlg::Sha1, b"password", b"salt", 2, 20)),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );
        assert_eq!(
            hex(&pbkdf2(HashAlg::Sha256, b"passwd", b"salt", 1, 64)),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        );
    }

    #[test]
    fn base64_round_trip_and_rejects_garbage() {
        for n in 0..20usize {
            let data: Vec<u8> = (0..n as u8).map(|b| b.wrapping_mul(37)).collect();
            assert_eq!(base64_decode(&base64_encode(&data)).unwrap(), data);
        }
        assert_eq!(base64_decode("aGVs\nbG8").unwrap(), b"hello");
        assert_eq!(base64_decode("-_8").unwrap(), vec![0xfb, 0xff]);
        assert!(base64_decode("not base64!").is_none());
        assert!(base64_decode("A").is_none());
    }

    #[test]
    fn aes_decrypts_fips197_vectors() {
        let pt = "00112233445566778899aabbccddeeff";
        for (key, ct) in [
            (
                "000102030405060708090a0b0c0d0e0f",
                "69c4e0d86a7b0430d8cdb78070b4c55a",
            ),
            (
                "000102030405060708090a0b0c0d0e0f1011121314151617",
                "dda97ca4864cdfe06eaf70a0ec0d7191",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "8ea2b7ca516745bfeafc49904b496089",
            ),
        ] {
            let mut b = unhex(ct);
            Aes::new(&unhex(key)).unwrap().decrypt_block(&mut b);
            assert_eq!(hex(&b), pt, "AES-{}", key.len() * 4);
        }
    }

    #[test]
    fn des_and_3des_decrypt_reference_vectors() {
        let des = Des::new(&unhex("133457799bbcdff1"));
        assert_eq!(des.crypt(0x0123456789abcdef, false), 0x85e813540f0ab405);
        assert_eq!(des.crypt(0x85e813540f0ab405, true), 0x0123456789abcdef);
        // openssl enc -des-ede3-cbc -K 0001..17 -iv 0102030405060708 <<< "0123456789abcdef"
        let td =
            TripleDes::new(&unhex("000102030405060708090a0b0c0d0e0f1011121314151617")).unwrap();
        let ct = unhex("904aafeb95e273a91fa77fe769d6a4fcc18118b343fba0af");
        assert_eq!(
            cbc_decrypt(&td, &unhex("0102030405060708"), &ct).unwrap(),
            b"0123456789abcdef"
        );
        // A wrong key fails the padding check instead of returning garbage (almost always).
        let wrong =
            TripleDes::new(&unhex("100102030405060708090a0b0c0d0e0f1011121314151617")).unwrap();
        assert!(cbc_decrypt(&wrong, &unhex("0102030405060708"), &ct).is_none());
    }

    #[test]
    fn rc2_decrypts_rfc2268_and_openssl_vectors() {
        for (key, bits, pt, ct) in [
            (
                "0000000000000000",
                63,
                "0000000000000000",
                "ebb773f993278eff",
            ),
            (
                "ffffffffffffffff",
                64,
                "ffffffffffffffff",
                "278b27e42e2f0d49",
            ),
            (
                "3000000000000000",
                64,
                "1000000000000001",
                "30649edf9be7d2c2",
            ),
        ] {
            let mut b = unhex(ct);
            Rc2::new(&unhex(key), bits).unwrap().decrypt_block(&mut b);
            assert_eq!(hex(&b), pt);
        }
        let iv = unhex("0001020304050607");
        let c40 = Rc2::new(&unhex("0102030405"), 40).unwrap();
        assert_eq!(
            cbc_decrypt(
                &c40,
                &iv,
                &unhex("39286680924c1c6d9b59b88ac9613421df1c173f40c8aafd")
            )
            .unwrap(),
            b"0123456789abcdef"
        );
        let c128 = Rc2::new(&unhex("000102030405060708090a0b0c0d0e0f"), 128).unwrap();
        assert_eq!(
            cbc_decrypt(
                &c128,
                &iv,
                &unhex("d1d4fbc323309b036ac1bdc52f2d5f9645f1ddeb2e4400b6")
            )
            .unwrap(),
            b"0123456789abcdef"
        );
    }

    // ---- subject_hash_old (expected values from `openssl x509 -subject_hash_old`) ----

    #[test]
    fn subject_hash_old_matches_openssl() {
        for (data, want) in [
            (fixture!("isrg_root_x1.pem"), "6187b673"),
            (fixture!("digicert_global_root_g2.pem"), "c90bc37d"),
            (fixture!("globalsign_root_ca.pem"), "b0f3e76e"),
            (fixture!("ca1.pem"), "dca42597"),
            (fixture!("ca2.pem"), "94bbfafb"),
            (fixture!("leaf.pem"), "ffba108b"),
            (fixture!("selfsigned_notca.pem"), "abb9cb14"),
            (fixture!("v1_root.pem"), "9986c87b"),
        ] {
            let p = parse_input(data, None).unwrap();
            assert_eq!(hashes(&p), vec![want.to_string()]);
        }
    }

    #[test]
    fn cert_facts_are_read() {
        let p = parse_input(fixture!("isrg_root_x1.pem"), None).unwrap();
        let i = &p.certs[0].0;
        assert_eq!(
            i.subject,
            "C=US, O=Internet Security Research Group, CN=ISRG Root X1"
        );
        assert_eq!(i.issuer, i.subject);
        assert_eq!(i.name, "ISRG Root X1");
        assert_eq!(i.not_after, 2_064_567_878); // Jun  4 11:04:38 2035 GMT
        assert!(i.is_ca && i.has_basic_constraints && i.self_signed);
        let c = parse_input(fixture!("ca1.pem"), None).unwrap();
        assert_eq!(c.certs[0].0.not_after, 2_113_086_810);
        assert_eq!(
            c.certs[0].0.sha256,
            "41:0B:52:44:A9:2D:DC:CF:C4:3E:2F:B5:36:AD:9C:C2:72:31:53:D1:7F:19:E7:4D:19:70:27:A4:65:9F:2C:31"
        );
        // UTF-8 subject (the 'é' survives)
        let b = parse_input(fixture!("ca2.pem"), None).unwrap();
        assert_eq!(b.certs[0].0.name, "IHateAds Test Root B é");
        assert_eq!(
            b.certs[0].0.subject,
            "O=IHateAds Test, OU=Lab, CN=IHateAds Test Root B é"
        );
    }

    #[test]
    fn ca_and_self_signed_flags() {
        let leaf = parse_input(fixture!("leaf.pem"), None).unwrap();
        let l = &leaf.certs[0].0;
        assert!(
            !l.is_ca && l.has_basic_constraints && !l.self_signed,
            "single leaf: allowed, flagged"
        );
        let ss = &parse_input(fixture!("selfsigned_notca.pem"), None)
            .unwrap()
            .certs[0]
            .0;
        assert!(!ss.is_ca && ss.has_basic_constraints && ss.self_signed);
        let v1 = &parse_input(fixture!("v1_root.pem"), None).unwrap().certs[0].0;
        assert!(!v1.is_ca && !v1.has_basic_constraints && v1.self_signed);
    }

    // ---- formats ----

    #[test]
    fn pem_der_and_android_hashed_files() {
        let pem = parse_input(fixture!("ca1.pem"), None).unwrap();
        assert_eq!(pem.format, "pem");
        let der = parse_input(fixture!("ca1.der"), None).unwrap();
        assert_eq!(der.format, "der");
        assert_eq!(der.certs[0].1, pem.certs[0].1);
        // Android system store layout: PEM followed by `openssl x509 -text` output
        let hashed = parse_input(fixture!("android_hashed.0"), None).unwrap();
        assert_eq!(hashes(&hashed), vec!["94bbfafb"]);
        // OpenSSL "TRUSTED CERTIFICATE" (certificate + trust settings)
        let trusted = parse_input(fixture!("trusted.pem"), None).unwrap();
        assert_eq!(trusted.certs[0].1, pem.certs[0].1);
        // CRLF line endings are fine
        let crlf = String::from_utf8(fixture!("ca1.pem").to_vec())
            .unwrap()
            .replace('\n', "\r\n");
        assert_eq!(
            parse_input(crlf.as_bytes(), None).unwrap().certs[0].1,
            pem.certs[0].1
        );
    }

    #[test]
    fn pem_bundle_imports_each_ca_and_skips_the_leaf() {
        let p = parse_input(fixture!("bundle.pem"), None).unwrap();
        assert_eq!(hashes(&p), vec!["dca42597", "94bbfafb"]);
        assert_eq!(p.skipped_non_ca, 1);
        // A bundle of the same certificate twice is one certificate.
        let twice = [fixture!("ca1.pem"), fixture!("ca1.pem")].concat();
        assert_eq!(parse_input(&twice, None).unwrap().certs.len(), 1);
    }

    #[test]
    fn pkcs7_pem_and_der() {
        for (data, fmt) in [
            (fixture!("bundle.p7b"), "pkcs7"),
            (fixture!("bundle_der.p7c"), "pkcs7"),
        ] {
            let p = parse_input(data, None).unwrap();
            assert_eq!(p.format, fmt);
            let mut h = hashes(&p);
            h.sort();
            assert_eq!(h, vec!["94bbfafb", "dca42597"]);
            assert_eq!(p.skipped_non_ca, 1);
        }
    }

    #[test]
    fn pkcs12_every_encryption() {
        for (data, pw, want) in [
            (fixture!("modern_aes256.p12"), Some("test123"), "dca42597"),
            (fixture!("legacy_rc2.p12"), Some("test123"), "dca42597"),
            (fixture!("des3.pfx"), Some("test123"), "dca42597"),
            (fixture!("rc2_128_2des.p12"), Some("test123"), "dca42597"),
            (fixture!("nopass_aes128.p12"), None, "94bbfafb"),
            (fixture!("nopass_aes128.p12"), Some(""), "94bbfafb"),
            (fixture!("plain.p12"), None, "94bbfafb"),
        ] {
            let p = parse_input(data, pw).unwrap_or_else(|e| panic!("{:?}: {}", pw, e));
            assert_eq!(p.format, "pkcs12");
            assert_eq!(
                hashes(&p),
                vec![want.to_string()],
                "only the CA, not the leaf"
            );
            assert_eq!(p.skipped_non_ca, 1);
        }
    }

    #[test]
    fn pkcs12_password_errors() {
        assert_eq!(
            parse_input(fixture!("modern_aes256.p12"), None).unwrap_err(),
            CertError::NeedsPassword
        );
        assert_eq!(
            parse_input(fixture!("legacy_rc2.p12"), Some("nope")).unwrap_err(),
            CertError::WrongPassword
        );
        assert_eq!(
            parse_input(fixture!("des3.pfx"), Some("")).unwrap_err(),
            CertError::NeedsPassword
        );
        assert_eq!(CertError::NeedsPassword.code(), "needs_password");
    }

    #[test]
    fn pasted_base64_with_and_without_headers() {
        let want = parse_input(fixture!("ca1.der"), None).unwrap().certs[0]
            .1
            .clone();
        let one_line = parse_input(fixture!("ca1.b64"), None).unwrap();
        assert_eq!(one_line.format, "base64");
        assert_eq!(one_line.certs[0].1, want);
        assert_eq!(
            hashes(&parse_input(fixture!("ca2_wrapped.b64"), None).unwrap()),
            vec!["94bbfafb"]
        );
        // a pasted PKCS#12 as Base64 works too
        let p12 = base64_encode(fixture!("modern_aes256.p12"));
        assert_eq!(
            parse_input(p12.as_bytes(), Some("test123")).unwrap().format,
            "pkcs12"
        );
        // surrounding whitespace
        let padded = format!(
            "\n  {}  \n",
            String::from_utf8(fixture!("ca1.b64").to_vec()).unwrap()
        );
        assert_eq!(
            parse_input(padded.as_bytes(), None).unwrap().certs[0].1,
            want
        );
    }

    #[test]
    fn invalid_input_is_a_clear_error() {
        for data in [
            fixture!("invalid.txt"),
            b"".as_slice(),
            b"\x30\x03\x02\x01".as_slice(),
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".as_slice(),
            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".as_slice(),
        ] {
            let e = parse_input(data, None).unwrap_err();
            assert_eq!(e.code(), "invalid", "{:?}", e);
        }
        // truncated DER certificate
        let der = fixture!("ca1.der");
        assert_eq!(
            parse_input(&der[..der.len() - 10], None)
                .unwrap_err()
                .code(),
            "invalid"
        );
    }

    // ---- store ----

    #[test]
    fn store_install_collision_duplicate_and_remove() {
        let dir = temp_dir("store");
        let (a, a_der) = parse_input(fixture!("ca1.pem"), None)
            .unwrap()
            .certs
            .remove(0);
        let (b, b_der) = parse_input(fixture!("ca2.pem"), None)
            .unwrap()
            .certs
            .remove(0);
        assert_eq!(
            install_into(&dir, &a, &a_der).unwrap(),
            ("dca42597.0".to_string(), false)
        );
        assert_eq!(
            install_into(&dir, &a, &a_der).unwrap(),
            ("dca42597.0".to_string(), true)
        );
        // Another certificate whose subject hashes the same lands on .1
        let fake = CertInfo {
            hash: "dca42597".into(),
            ..b.clone()
        };
        assert_eq!(
            install_into(&dir, &fake, &b_der).unwrap(),
            ("dca42597.1".to_string(), false)
        );
        let listed = list_dir(&dir);
        assert_eq!(
            listed.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(),
            vec!["dca42597.0", "dca42597.1"]
        );
        assert_eq!(listed[0].der, a_der);
        let stored = std::fs::read_to_string(dir.join("dca42597.0")).unwrap();
        assert!(stored.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(remove_from(&dir, "dca42597.0").unwrap());
        assert!(!remove_from(&dir, "dca42597.0").unwrap());
        assert!(remove_from(&dir, "../config.json").is_err());
        assert!(remove_from(&dir, "DCA42597.0").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_names() {
        assert!(valid_store_name("5047564e.0"));
        assert!(valid_store_name("dca42597.12"));
        for bad in [
            "5047564e",
            "5047564e.",
            "5047564g.0",
            "504756.0",
            "5047564e.0.bak",
            ".5047564e.0.tmp",
            "5047564e.1234",
        ] {
            assert!(!valid_store_name(bad), "{}", bad);
        }
    }

    #[test]
    fn user_stores_of_every_user_without_our_own_ca() {
        let root = temp_dir("users");
        let ours = parse_input(fixture!("ca2.pem"), None).unwrap().certs[0]
            .1
            .clone();
        std::fs::create_dir_all(root.join("0/cacerts-added")).unwrap();
        std::fs::create_dir_all(root.join("10/cacerts-added")).unwrap();
        std::fs::write(root.join("0/cacerts-added/dca42597.0"), fixture!("ca1.der")).unwrap();
        std::fs::write(root.join("0/cacerts-added/94bbfafb.0"), fixture!("ca2.pem")).unwrap();
        std::fs::write(
            root.join("10/cacerts-added/6187b673.0"),
            fixture!("isrg_root_x1.pem"),
        )
        .unwrap();
        std::fs::write(root.join("10/cacerts-added/notes.txt"), b"x").unwrap();
        let got: Vec<(u32, String)> = list_user_stores(&root, &[ours])
            .into_iter()
            .map(|(u, c)| (u, c.file))
            .collect();
        assert_eq!(
            got,
            vec![
                (0, "dca42597.0".to_string()),
                (10, "6187b673.0".to_string())
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
