//! Deterministic fuzz smoke suite (stable Rust, std only, part of `cargo test`).
//!
//! Every parser that reads untrusted bytes (DNS packets, TLS ClientHello, HTTP heads and
//! bodies, HTML, certificates, filter lists, config JSON, API and proxy inputs) is fed random
//! bytes, truncations of valid seeds and byte-level mutations of valid seeds (flip, overwrite,
//! insert, delete, duplicate, dictionary token). The PRNG is a SplitMix64 with a fixed seed set,
//! so every run sees exactly the same inputs and a failure reproduces from its report (target,
//! seed, case number and the input as hex). A case passes when the parser returns without
//! panicking inside its time budget; several targets also check round-trip invariants.
//!
//! Quick run: `cargo test fuzz_smoke`. Long run (50x cases):
//! `cargo test fuzz_smoke_long -- --ignored`. `IHA_FUZZ_ITERS=<n>` sets the cases per seed and
//! target of the quick run (the long run uses 50 times that).

use crate::config::{AppRule, Config, ProxyConfig};
use crate::filter::FilterEngine;
use crate::{api, certparse, config, dns, filter, https, proxy, stats, userscripts};
use serde_json::Value;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Fixed PRNG seeds: every run generates the same inputs.
const SEEDS: [u64; 4] = [
    0x1A2B_3C4D_5E6F_7081,
    0xDEAD_BEEF_0BAD_F00D,
    0x0123_4567_89AB_CDEF,
    0x5EED_0000_0000_0001,
];
/// Case multiplier of the `#[ignore]` long run.
const LONG_SCALE: usize = 50;
/// Upper bound for one parser call (catches runaway loops and quadratic blowups).
const CASE_BUDGET: Duration = Duration::from_secs(5);
/// Certificate parsing may run key derivation when a mutation raises an iteration count.
const CERT_CASE_BUDGET: Duration = Duration::from_secs(60);

// ------------------------------------------------------------------------------------------
// Harness
// ------------------------------------------------------------------------------------------

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-ish value in `0..n` (0 when `n` is 0).
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    /// A random element; `items` must not be empty.
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 0x0F)] as char);
    }
    s
}

/// Bytes that often sit on parser decision points (lengths, pointers, delimiters).
const INTERESTING: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x0A, 0x0C, 0x0D, 0x20, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x29, 0x2C, 0x2E, 0x2F, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x5B, 0x5D, 0x5E, 0x7B, 0x7C,
    0x7D, 0x7F, 0x80, 0x81, 0xA0, 0xC0, 0xC1, 0xC3, 0xE9, 0xFE, 0xFF,
];

/// Cases per PRNG seed: `IHA_FUZZ_ITERS` (when set) or the target's base, times `scale`.
fn iterations(base: usize, scale: usize) -> usize {
    let per_seed = std::env::var("IHA_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(base);
    per_seed.saturating_mul(scale)
}

fn insert_at(data: &mut Vec<u8>, at: usize, bytes: &[u8]) {
    let tail = data.split_off(at);
    data.extend_from_slice(bytes);
    data.extend_from_slice(&tail);
}

/// Applies one random mutation to `data`.
fn mutate(rng: &mut Rng, data: &mut Vec<u8>, dict: &[&[u8]]) {
    let op = rng.below(8);
    if data.is_empty() && op < 6 {
        let b = rng.byte();
        data.push(b);
        return;
    }
    match op {
        0 => {
            let i = rng.below(data.len());
            data[i] ^= 1u8 << rng.below(8);
        }
        1 => {
            let i = rng.below(data.len());
            data[i] = *rng.pick(INTERESTING);
        }
        2 => {
            let i = rng.below(data.len());
            data[i] = rng.byte();
        }
        3 => {
            let at = rng.below(data.len() + 1);
            let b = if rng.one_in(2) {
                rng.byte()
            } else {
                *rng.pick(INTERESTING)
            };
            data.insert(at, b);
        }
        4 => {
            let i = rng.below(data.len());
            data.remove(i);
        }
        5 => {
            let i = rng.below(data.len());
            let n = 1 + rng.below((data.len() - i).min(32));
            if rng.one_in(2) {
                data.drain(i..i + n);
            } else {
                let chunk = data[i..i + n].to_vec();
                let at = rng.below(data.len() + 1);
                insert_at(data, at, &chunk);
            }
        }
        _ => {
            if dict.is_empty() {
                let b = rng.byte();
                data.push(b);
            } else {
                let token = *rng.pick(dict);
                let at = rng.below(data.len() + 1);
                if rng.one_in(3) && at < data.len() {
                    // Overwrite instead of insert.
                    let end = (at + token.len()).min(data.len());
                    data.drain(at..end);
                }
                insert_at(data, at, token);
            }
        }
    }
}

/// One generated input: random bytes, a truncated seed, or a seed with a few mutations.
fn gen_case(rng: &mut Rng, seeds: &[Vec<u8>], dict: &[&[u8]], max_random: usize) -> Vec<u8> {
    if seeds.is_empty() || rng.one_in(8) {
        let len = rng.below(max_random + 1);
        return (0..len).map(|_| rng.byte()).collect();
    }
    let seed = rng.pick(seeds);
    if rng.one_in(6) {
        let cut = rng.below(seed.len() + 1);
        return seed[..cut].to_vec();
    }
    let mut data = seed.clone();
    let rounds = if rng.one_in(3) { 1 + rng.below(8) } else { 1 };
    for _ in 0..rounds {
        mutate(rng, &mut data, dict);
    }
    if rng.one_in(8) {
        let cut = rng.below(data.len() + 1);
        data.truncate(cut);
    }
    data
}

/// One fuzz target: its name (also salts the PRNG), cases per seed, valid seed inputs,
/// dictionary tokens for mutations, the longest random input and the time budget per case.
struct Spec<'a> {
    name: &'a str,
    base: usize,
    seeds: &'a [Vec<u8>],
    dict: &'a [&'a [u8]],
    max_random: usize,
    budget: Duration,
}

fn run_case<F: Fn(&[u8])>(spec: &Spec<'_>, seed: u64, case: usize, input: &[u8], check: &F) {
    let started = Instant::now();
    let result = catch_unwind(AssertUnwindSafe(|| check(input)));
    let took = started.elapsed();
    if let Err(e) = result {
        let msg = e
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        panic!(
            "fuzz target `{}` panicked (seed {:#018x}, case {}, {} bytes): {}\ninput hex: {}",
            spec.name,
            seed,
            case,
            input.len(),
            msg,
            hex(input)
        );
    }
    assert!(
        took <= spec.budget,
        "fuzz target `{}` took {:?} (seed {:#018x}, case {}, {} bytes)\ninput hex: {}",
        spec.name,
        took,
        seed,
        case,
        input.len(),
        hex(input)
    );
}

/// Runs `check` on every seed as is, then on the generated cases of every PRNG seed.
fn fuzz<F: Fn(&[u8])>(spec: &Spec<'_>, scale: usize, check: F) {
    for (i, s) in spec.seeds.iter().enumerate() {
        run_case(spec, 0, i, s, &check);
    }
    let n = iterations(spec.base, scale);
    let salt = fnv1a(spec.name.as_bytes());
    for &seed in SEEDS.iter() {
        let mut rng = Rng::new(seed ^ salt);
        for case in 0..n {
            let input = gen_case(&mut rng, spec.seeds, spec.dict, spec.max_random);
            run_case(spec, seed, case, &input, &check);
        }
    }
}

/// A valid host name derived from arbitrary bytes (labels of 1..=63 chars, <= 204 chars).
fn name_from_bytes(b: &[u8]) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    let mut name = String::new();
    let mut label_len = 0usize;
    for &x in b.iter().take(200) {
        if x.is_multiple_of(11) && label_len > 0 {
            name.push('.');
            label_len = 0;
            continue;
        }
        if label_len == 63 {
            name.push('.');
            label_len = 0;
        }
        name.push(ALPHABET[usize::from(x) % ALPHABET.len()] as char);
        label_len += 1;
    }
    if name.is_empty() || name.ends_with('.') {
        name.push('x');
    }
    name
}

fn to_seeds(items: &[&[u8]]) -> Vec<Vec<u8>> {
    items.iter().map(|s| s.to_vec()).collect()
}

/// Text fragments for text-based parsers (filter rules, URLs, headers, HTML, JSON).
const TEXT_DICT: &[&[u8]] = &[
    b"##",
    b"#@#",
    b"#$#",
    b"#?#",
    b"||",
    b"^",
    b"$third-party",
    b"$domain=",
    b"$important",
    b"$badfilter",
    b"@@",
    b"*",
    b"|",
    b"://",
    b"https://",
    b"?",
    b"#",
    b"&",
    b"=",
    b"%",
    b"%zz",
    b"%41",
    b"[",
    b"]",
    b"(",
    b")",
    b":not(",
    b":style(",
    b":nth-child(",
    b"{",
    b"}",
    b"<script>",
    b"</script>",
    b"<script src=",
    b"<style>",
    b"<head>",
    b"</head>",
    b"<body",
    b"<meta http-equiv=\"Content-Security-Policy\" content=\"",
    b"'nonce-",
    b"\"",
    b"'",
    b"\\",
    b"\n",
    b"\r\n",
    b"\r\n\r\n",
    b" ",
    b"\t",
    b"\xc3\xa9",
    b"\xe2\x82\xac",
    b"\xf0\x9f\x98\x80",
    b"\xff",
    b".",
    b"..",
    b"0.0.0.0 ",
    b"localhost",
    b"*.",
    b"~",
    b",",
    b";",
    b":",
    b"[::1]",
    b"utm_source=",
    b"Host: ",
    b"ffffffffffffffff",
    b"-----BEGIN ",
    b"// ==UserScript==",
    b"// @match ",
    b"null",
    b"true",
    b"-1",
    b"18446744073709551616",
];

// ------------------------------------------------------------------------------------------
// DNS
// ------------------------------------------------------------------------------------------

fn push_name(p: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
}

fn wire_name(name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    push_name(&mut v, name);
    v
}

/// A DNS query; `edns` = (UDP payload size, DO bit).
fn dns_query(id: u16, name: &str, qtype: u16, edns: Option<(u16, bool)>) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&0x0100u16.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0]);
    p.extend_from_slice(&u16::from(edns.is_some()).to_be_bytes());
    push_name(&mut p, name);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    if let Some((size, do_bit)) = edns {
        p.push(0);
        p.extend_from_slice(&41u16.to_be_bytes());
        p.extend_from_slice(&size.to_be_bytes());
        p.extend_from_slice(&[0, 0, if do_bit { 0x80 } else { 0 }, 0]);
        p.extend_from_slice(&0u16.to_be_bytes());
    }
    p
}

fn rr(p: &mut Vec<u8>, name: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) {
    p.extend_from_slice(name);
    p.extend_from_slice(&rtype.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&ttl.to_be_bytes());
    p.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    p.extend_from_slice(rdata);
}

/// Response with CNAME, A (private), AAAA, HTTPS (with address hints), SOA and OPT records.
fn dns_response_seed() -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 4, 0, 1, 0, 1];
    push_name(&mut p, "www.example.com");
    p.extend_from_slice(&[0, 1, 0, 1]);
    let ptr = [0xC0, 0x0C];
    rr(&mut p, &ptr, 5, 300, &wire_name("cdn.example.net"));
    rr(&mut p, &ptr, 1, 60, &[10, 0, 0, 1]);
    rr(
        &mut p,
        &ptr,
        28,
        60,
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    );
    let mut svcb = vec![0, 1, 0];
    svcb.extend_from_slice(&[0, 4, 0, 4, 192, 168, 1, 1]);
    svcb.extend_from_slice(&[
        0, 6, 0, 16, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ]);
    rr(&mut p, &ptr, 65, 60, &svcb);
    let mut soa = vec![0, 0];
    for v in [1u32, 3600, 600, 86400, 60] {
        soa.extend_from_slice(&v.to_be_bytes());
    }
    rr(&mut p, &ptr, 6, 60, &soa);
    p.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
    p
}

/// Response whose answers alias the name (DNAME, HTTPS AliasMode) plus a TXT record.
fn dns_alias_seed() -> Vec<u8> {
    let mut p = vec![0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
    push_name(&mut p, "Alias.Example.ORG");
    p.extend_from_slice(&[0, 65, 0, 1]);
    let ptr = [0xC0, 0x0C];
    rr(&mut p, &ptr, 39, 30, &wire_name("dname.example.net"));
    let mut alias = vec![0, 0];
    alias.extend_from_slice(&wire_name("svc.example.org"));
    rr(&mut p, &ptr, 65, 30, &alias);
    rr(&mut p, &ptr, 16, 30, b"\x0b203.0.113.9\x0a\"10.0.0.1\"");
    p
}

const DNS_DICT: &[&[u8]] = &[
    &[0xC0, 0x0C],
    &[0xC0, 0x00],
    &[0xC0],
    &[0x3F],
    &[0x40],
    &[0x00, 0x29, 0x10, 0x00],
    &[0x00, 0x41],
    &[0x00, 0x05],
    &[0x00, 0x01, 0x00, 0x01],
    &[0x00, 0x1C, 0x00, 0x01],
    &[0xFF, 0xFF],
    &[0x00, 0x00, 0x00, 0x00],
    &[0x00, 0x04, 0x00, 0x04],
    &[0x00, 0x06, 0x00, 0x10],
];

fn dns_wire(scale: usize) {
    let seed_query = dns_query(0x1111, "www.Example.com", 1, None);
    let seed_parsed = dns::parse_dns_query(&seed_query).expect("seed query parses");
    let seeds = [
        seed_query.clone(),
        dns_query(0x2222, "ads.example.com", 28, Some((4096, true))),
        dns_query(0x3333, "google.com", 1, Some((512, false))),
        dns_query(0x4444, "x.y", 65, None),
        // Self-referencing compression pointer in the question.
        vec![
            0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0xC0, 0x0C, 0, 1, 0, 1,
        ],
        dns_response_seed(),
        dns_alias_seed(),
    ];
    let app_rule = AppRule {
        uid: 10_123,
        domain: "ads.com".to_string(),
        action: "block".to_string(),
    };
    let spec = Spec {
        name: "dns_wire",
        base: 1500,
        seeds: &seeds,
        dict: DNS_DICT,
        max_random: 300,
        budget: CASE_BUDGET,
    };
    fuzz(&spec, scale, |input| {
        // Query side.
        if let Ok(q) = dns::parse_dns_query(input) {
            assert!(q.question_end <= input.len());
            for mode in ["null_ip", "nxdomain", "refused", "nodata", "bogus"] {
                let r = dns::build_blocked_response(input, &q, mode);
                let _ = dns::fuzz_hooks::finalize_for_client(r.clone(), input, &q, false);
                let _ = dns::fuzz_hooks::finalize_for_client(r, input, &q, true);
            }
            let _ = dns::build_servfail_response(input, &q);
            let _ = dns::build_safesearch_response(input, &q);
            let _ = dns::fuzz_hooks::query_do_bit(input, &q);
            let _ = app_rule.matches(&q.qname);
            let _ = config::domain_matches(&q.qname, "example.com");
            let _ = dns::is_local_or_private_domain(&q.qname);
            let _ = dns::is_never_filtered_name(&q.qname);
            let _ = dns::is_known_doh_host(&q.qname);
            let _ = dns::is_doh_canary(&q.qname);
            let _ = dns::qtype_name(q.qtype);
        }
        let _ = dns::decode_dns_name(input, 12);
        let _ = dns::decode_dns_name(input, input.len() / 2);
        // Response side.
        let _ = dns::response_alias_targets(input);
        let _ = dns::has_dns_rebinding_answer(input);
        let _ = dns::extract_response_ttl(input);
        let _ = dns::fuzz_hooks::extract_first_a_record(input);
        let _ = dns::fuzz_hooks::is_soft_fail(input);
        let _ = dns::fuzz_hooks::response_matches_query(input, &seed_query);
        let _ = dns::fuzz_hooks::response_matches_query(&seed_query, input);
        let _ =
            dns::fuzz_hooks::finalize_for_client(input.to_vec(), &seed_query, &seed_parsed, false);
        let mut zeroed = input.to_vec();
        dns::zero_response_ttls(&mut zeroed);
        assert_eq!(zeroed.len(), input.len());
        for fixed in [None, Some(5)] {
            let patched =
                dns::fuzz_hooks::patch_cached_response(input.to_vec(), 0x4242, 0x0100, 30, fixed);
            if input.len() >= 12 {
                assert_eq!(patched[..2], [0x42u8, 0x42]);
            }
        }
        let _ = filter::fuzz_hooks::parse_udp_a_answers(input);
        let _ = api::fuzz_hooks::extract_txt_ips(input);
    });
}

fn dns_roundtrip(scale: usize) {
    let seeds = to_seeds(&[b"www.Example.com", b"a", b"\x00\x0b\x16", &[0x41; 150]]);
    let spec = Spec {
        name: "dns_roundtrip",
        base: 400,
        seeds: &seeds,
        dict: &[],
        max_random: 220,
        budget: CASE_BUDGET,
    };
    fuzz(&spec, scale, |input| {
        let name = name_from_bytes(input);
        let want = name.to_ascii_lowercase();
        let id = u16::from_be_bytes([
            input.first().copied().unwrap_or(0),
            input.get(1).copied().unwrap_or(0),
        ]);
        let qtype = [1u16, 28, 65, 64, 16, 15, 255, 12][input.len() % 8];
        let edns = if input.len().is_multiple_of(2) {
            Some((
                600 + (input.len() % 3000) as u16,
                input.len().is_multiple_of(4),
            ))
        } else {
            None
        };
        let query = dns_query(id, &name, qtype, edns);
        let q =
            dns::parse_dns_query(&query).unwrap_or_else(|e| panic!("valid query rejected: {e}"));
        assert_eq!(q.qname, want);
        assert_eq!(q.qtype, qtype);
        assert_eq!(q.id, id);
        assert_eq!(q.edns_udp_size.is_some(), edns.is_some());
        if let Some((_, do_bit)) = edns {
            assert_eq!(dns::fuzz_hooks::query_do_bit(&query, &q), do_bit);
        }
        for mode in ["null_ip", "nxdomain", "refused", "nodata", "bogus"] {
            let r = dns::build_blocked_response(&query, &q, mode);
            let p = dns::parse_dns_query(&r)
                .unwrap_or_else(|e| panic!("{mode} response rejected: {e}"));
            assert_eq!(p.qname, want);
            assert!(
                dns::fuzz_hooks::response_matches_query(&r, &query),
                "{mode}"
            );
            assert_eq!(dns::fuzz_hooks::is_soft_fail(&r), mode == "refused");
            let new_id = id ^ 0xFFFF;
            let patched =
                dns::fuzz_hooks::patch_cached_response(r.clone(), new_id, 0x0100, 5, None);
            assert_eq!(patched[..2], new_id.to_be_bytes());
            let fin = dns::fuzz_hooks::finalize_for_client(r, &query, &q, false);
            assert!(dns::parse_dns_query(&fin).is_ok());
        }
        let servfail = dns::build_servfail_response(&query, &q);
        assert!(dns::fuzz_hooks::is_soft_fail(&servfail));
    });
}

// ------------------------------------------------------------------------------------------
// TLS ClientHello SNI and HTTP Host
// ------------------------------------------------------------------------------------------

/// A TLS 1.2/1.3 ClientHello with an SNI extension (after two other extensions).
fn client_hello(sni: &str, grease: &[u8]) -> Vec<u8> {
    let host = sni.as_bytes();
    let mut ext = vec![0x00, 0x17, 0x00, 0x00];
    if !grease.is_empty() {
        ext.extend_from_slice(&[0x0a, 0x0a]);
        ext.extend_from_slice(&(grease.len() as u16).to_be_bytes());
        ext.extend_from_slice(grease);
    }
    let mut sni_body = Vec::new();
    sni_body.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(host);
    ext.extend_from_slice(&[0, 0]);
    ext.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni_body);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x11; 32]);
    body.push(32);
    body.extend_from_slice(&[0x22; 32]);
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let len = body.len();
    let mut hs = vec![0x01, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    hs.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

const TLS_DICT: &[&[u8]] = &[
    &[0x00, 0x00],
    &[0xFF, 0xFF],
    &[0x16, 0x03, 0x01],
    &[0x01, 0x00, 0x00],
    &[0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00],
    &[0x00, 0x00, 0xFF, 0xFF],
    &[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04],
];

fn tls_and_host(scale: usize) {
    let seeds = [
        client_hello("www.Example.com", b""),
        client_hello("a.b", &[0x55; 40]),
        b"GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\nAccept: */*\r\n\r\n".to_vec(),
        b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\nhost: [2001:DB8::1]:443\r\n\r\n".to_vec(),
    ];
    let spec = Spec {
        name: "tls_and_host",
        base: 1500,
        seeds: &seeds,
        dict: TLS_DICT,
        max_random: 400,
        budget: CASE_BUDGET,
    };
    fuzz(&spec, scale, |input| {
        if let Some(name) = https::parse_tls_sni(input) {
            assert!(
                !name.bytes().any(|b| b.is_ascii_uppercase()),
                "SNI not lower-cased: {name:?}"
            );
        }
        let _ = https::is_tls_client_hello(input);
        let _ = https::is_http_request(input);
        let raw_host = https::fuzz_hooks::extract_host_from_raw_http(input);
        let text = String::from_utf8_lossy(input);
        let (host, _) = https::parse_host_header(raw_host.as_deref().unwrap_or(&text));
        let _ = https::is_direct_passthrough_sni(&host, &[]);
        let _ = https::is_youtube_domain(&host);
        let _ = https::is_adblock_test_domain(&host);
    });
}

fn sni_roundtrip(scale: usize) {
    let seeds = to_seeds(&[b"www.Example.com", b"x", &[0x30; 120]]);
    let spec = Spec {
        name: "sni_roundtrip",
        base: 400,
        seeds: &seeds,
        dict: &[],
        max_random: 220,
        budget: CASE_BUDGET,
    };
    fuzz(&spec, scale, |input| {
        let name = name_from_bytes(input);
        let want = name.to_ascii_lowercase();
        let hello = client_hello(&name, &input[..input.len().min(64)]);
        assert!(https::is_tls_client_hello(&hello));
        assert_eq!(https::parse_tls_sni(&hello).as_deref(), Some(want.as_str()));
        // A truncated ClientHello yields no name or the whole name, never a part of it.
        let step = 1 + hello.len() / 64;
        let mut cut = 0;
        while cut < hello.len() {
            if let Some(got) = https::parse_tls_sni(&hello[..cut]) {
                assert_eq!(got, want, "prefix of {cut} bytes");
            }
            cut += step;
        }
        let port = u16::from_be_bytes([
            input.first().copied().unwrap_or(1),
            input.last().copied().unwrap_or(2),
        ]);
        assert_eq!(
            https::parse_host_header(&format!("{name}:{port}")),
            (want.clone(), Some(port))
        );
        assert_eq!(https::parse_host_header(&format!(" {name} ")), (want, None));
    });
}

// ------------------------------------------------------------------------------------------
// Text inputs: URLs, headers, CSP, picker rules, userscript metadata, proxy and API inputs
// ------------------------------------------------------------------------------------------

fn text_inputs(scale: usize) {
    let seeds = to_seeds(&[
        b"https://user:pw@www.example.com:8443/path/a.js?utm_source=x&id=1&fbclid=2#frag",
        b"/search?q=1&gclid=abc&utm_medium=e#top",
        b"[2001:db8::1]:8443",
        b"example.com:80\nnews.example",
        b"HTTP/1.1 302 Found\r\nLocation: /next\r\nTransfer-Encoding: chunked\r\nContent-Length: 12\r\n",
        b"default-src 'self'; script-src 'self' 'nonce-QUJD+/=' 'strict-dynamic'; style-src 'unsafe-inline'\nscript-src-elem 'none'",
        b"{\"rule\":\"bank.example##.ad-box > div[id^=\\\"x\\\"]\"}",
        b".adsbox, .ad-banner, div[class*=\"a,b\"], .ok:not(.x,.y) { display: none !important; }",
        b"// ==UserScript==\n// @name Test\n// @match *://*.example.com/*\n// @include /^https?:\\/\\/x\\./\n// @exclude-match https://example.com/login*\n// @run-at document-start\n// @grant GM_setValue\n// ==/UserScript==\nconsole.log(1);",
        b"[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32, fd00::2/128\nListenPort = 51820\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
        b"fl=1f1\nh=www.cloudflare.com\nip=203.0.113.7\nts=1\nloc=DE\n",
        b"socks5://1.2.3.4:1080\nhttp://[2001:db8::2]:8080 x\n5.6.7.8:3128\n# c\n",
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  *dist/ihateads-v1.0.129.zip\n",
        b"v1.0.129-canary.3",
        b"12:30",
        b"https://dns.google/dns-query",
        b"tls://[2606:4700::1111]:853/x",
        b"a%20b+c%zz%4",
        b"mode=socks5&country=de-x&t=abc",
        b"@@||Example.com^$important",
        b"https://greasyfork.org/scripts/1/code/x.user.js",
        b"http://127.0.0.1:8080",
    ]);
    let spec = Spec {
        name: "text_inputs",
        base: 600,
        seeds: &seeds,
        dict: TEXT_DICT,
        max_random: 300,
        budget: CASE_BUDGET,
    };
    fuzz(&spec, scale, |input| {
        let owned = String::from_utf8_lossy(input);
        let s: &str = &owned;
        let (a, b) = s.split_once('\n').unwrap_or((s, ""));
        let odd = !input.len().is_multiple_of(2);

        // https.rs
        let _ = https::parse_host_header(s);
        let _ = https::strip_tracking_params_from_target(s);
        let _ = https::sanitize_cosmetic_css_for_anti_adblock(s);
        let _ = https::build_blocked_response(s, Some(b), odd);
        let redacted = https::fuzz_hooks::redact_url_for_log(s);
        assert!(!redacted.contains('#'), "fragment kept: {redacted:?}");
        let _ = https::compute_is_third_party(a, Some(b), None);
        let _ = https::compute_is_third_party(a, Some(b), Some("same-site"));
        let _ = https::validate_userscript_install_url(s);
        if let Ok(rule) = https::parse_and_validate_picker_body(input, "bank.example") {
            assert!(rule.starts_with("bank.example##"), "{rule:?}");
        }
        let headers = [
            ("Content-Security-Policy".to_string(), a.to_string()),
            (
                "content-security-policy-report-only".to_string(),
                b.to_string(),
            ),
            ("Retry-After".to_string(), s.to_string()),
        ];
        let _ = https::extract_csp_nonce(&headers);
        let plan = https::plan_csp_injection(&headers);
        let mut patched = headers.clone();
        https::apply_csp_injection_plan(&mut patched, &plan, true, odd);
        let _ = https::is_challenge_response_headers(&headers);
        let _ = https::is_bot_mitigation_challenge_response(403, &headers);
        let _ = https::fuzz_hooks::parse_chunk_size_line(input);
        let _ = https::is_cloudflare_challenge_target(s);

        // stats.rs
        let logged = stats::sanitize_logged_url(s);
        assert!(logged.chars().count() <= 201, "{logged:?}");
        let _ = stats::registrable_domain(s);

        // userscripts.rs
        let meta = userscripts::parse_meta(s);
        let _ = userscripts::wrap_script("fuzz", s, &meta);
        let _ = userscripts::safe_id(a);

        // proxy.rs
        let _ = proxy::parse_wg_config(s);
        let _ = proxy::decode_wg_key_base64(a);
        let _ = proxy::fuzz_hooks::parse_trace_ip_and_loc(s);
        for (ip, port) in proxy::fuzz_hooks::parse_text_proxy_list(s, None, None) {
            assert!(port != 0 && ip.parse::<IpAddr>().is_ok(), "{ip:?}:{port}");
        }
        let _ = proxy::fuzz_hooks::parse_text_proxy_list(s, Some(1080), Some("socks5"));
        let _ = proxy::fuzz_hooks::find_nordvpn_station_by_pubkey(input, a);

        // api.rs (request line / query / Host / Origin and updater inputs)
        let _ = api::fuzz_hooks::url_decode(s);
        let _ = api::fuzz_hooks::parse_query_str(Some(s), "t");
        let (mode, country) = api::fuzz_hooks::discover_params(Some(s));
        assert!(
            matches!(mode.as_str(), "sni" | "socks5" | "http"),
            "{mode:?}"
        );
        assert!(
            country == "ALL"
                || (country.len() <= 8 && country.bytes().all(|c| c.is_ascii_uppercase())),
            "{country:?}"
        );
        let _ = api::fuzz_hooks::host_header_allowed(Some(s), 8080);
        if let Some(origin) = api::fuzz_hooks::allowed_cors_origin(Some(s), 8080) {
            assert_eq!(origin, s.trim());
        }
        let _ = api::fuzz_hooks::parse_semver_tuple(s);
        if let Some(d) = api::fuzz_hooks::custom_rule_domain(s) {
            assert!(
                d.bytes().all(|c| c.is_ascii_lowercase()
                    || c.is_ascii_digit()
                    || matches!(c, b'.' | b'-' | b'_')),
                "{d:?}"
            );
        }
        if let Some(h) = api::fuzz_hooks::expected_sha256_for(s, "ihateads-v1.0.129.zip") {
            assert_eq!(h.len(), 64);
        }
        let _ = api::fuzz_hooks::parse_http_head(s);
        let _ = api::fuzz_hooks::resolve_redirect(a, b);
        let _ = api::fuzz_hooks::parse_https_url(s);

        // filter.rs (list download URLs and bodies, selectors)
        let _ = filter::fuzz_hooks::parse_http_url(s);
        let _ = filter::fuzz_hooks::resolve_redirect(odd, a, 443, "/x/y.txt", b);
        let _ = filter::fuzz_hooks::validate_list_body(s);
        let _ = filter::fuzz_hooks::is_safe_css_selector(s);

        // dns.rs (upstream settings)
        let _ = dns::fuzz_hooks::parse_doh_url(s);
        let _ = dns::fuzz_hooks::parse_dot_target(s);

        // config.rs
        if let Some(Some(minutes)) = config::parse_list_update_time(s) {
            assert!(minutes < 24 * 60);
        }
        let norm = config::normalize_list_update_time(s);
        assert_eq!(config::normalize_list_update_time(&norm), norm);
        let _ = config::normalize_update_channel(s);
        let _ = config::normalize_dns_block_mode(s);
        let _ = config::domain_matches(a, b);
        let _ = config::domain_matches(b, a);
        let _ = config::infer_filter_category(a, b);
    });
}

// ------------------------------------------------------------------------------------------
// HTML rewriting
// ------------------------------------------------------------------------------------------

/// Filter list used by the HTML, script-stripping and filter targets.
const SAMPLE_LIST: &str = "! comment
[list header]
||ads.example.com^
||tracker.example.net^$important
@@||good.example.com^
@@||cdn.example.org^$domain=news.example
||cdn.example.org^$third-party
||img.example.org^$third-party,image
||*.sub.example.com^
0.0.0.0 hosts.example.com # c
127.0.0.1 a.example b.example
*.wild.example
/banner/ads.js
|https://x.example/ad*
||x.example/path^$script,third-party,domain=a.example|~b.example
example.com##.ad-banner
~news.example##.promo
##.adsbygoogle
###sponsor
news.example#@#.ad-banner
news.example#$#.sticky { position: static !important; }
news.example##.x:style(display: none)
##div[id^=\"div-gpt-ad\"]
##a:not(.b) > span:nth-child(2n+1)
||bad.example^$badfilter
||bad.example^
example.*##.entity
";

fn html(scale: usize) {
    let engine = filter::fuzz_hooks::engine_from_rules(SAMPLE_LIST, false, &[], &[]);
    // Enough generic selectors that pages are scanned for class / id tokens.
    let mut big_list = String::from(SAMPLE_LIST);
    for i in 0..300 {
        big_list.push_str(&format!("##.gtok{i}\n###gid{i}\n"));
    }
    big_list.push_str("news.example#@#.gtok7\n");
    let big = filter::fuzz_hooks::engine_from_rules(&big_list, false, &[], &[]);
    let host_css = big.cosmetic_css("news.example");

    let seeds = to_seeds(&[
        b"<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'self' 'nonce-abc123'; style-src 'self'\"><title>t</title><script src=\"https://ads.example.com/a.js\"></script><script>var s=\"</head>\";</script><style>.x{}</style></head><body><div class=\"ad-banner gtok1 gtok2\" id=gid3><ins class='adsbygoogle'></ins></div><script data-sdk=\"l/1\" src=\"//html-load.com/x.js\" onload=\"x()\"></script></body></html>",
        b"<html><HEAD lang=en><header>x</header><body><p class=gtok7 id=\"gid8\">no head close",
        b"<meta http-equiv=content-security-policy content=default-src&#32;'none'>",
        b"<html><head><script>window._cf_chl_opt={}</script></head><body class=\"cf-turnstile\"></body></html>",
        b"<body><script>unterminated",
        b"<html><head><script src=/local.js></script><SCRIPT\tsrc='https://tracker.example.net/t.js?a=1&amp;b=2'></SCRIPT ></head></html>",
    ]);
    let spec = Spec {
        name: "html",
        base: 300,
        seeds: &seeds,
        dict: TEXT_DICT,
        max_random: 600,
        budget: CASE_BUDGET,
    };
    let css = ".ad-banner, .adsbox { display: none !important; }";
    fuzz(&spec, scale, |input| {
        // Without the anti-adblock pass nothing is ever removed from the page.
        let out = https::inject_cosmetic_css(input, css);
        assert!(out.len() >= input.len());
        let out =
            https::inject_html_payload(input, Some(css), false, true, &[], Some("abc123"), true);
        assert!(out.len() >= input.len());
        let _ = https::inject_html_payload(input, Some(css), true, true, &[], None, false);
        let stripped = https::strip_anti_adblock_loader_scripts(input);
        assert!(stripped.len() <= input.len());
        let stripped = https::strip_blocked_external_scripts(input, "news.example", &engine);
        assert!(stripped.len() <= input.len());
        let _ = https::patch_meta_csp(input.to_vec(), "n0nce", true, true);
        let _ = https::patch_meta_csp(input.to_vec(), "n0nce", false, true);
        let _ = https::inject_collapse_scriptlet(input, Some("n0nce"));
        let _ = https::is_cloudflare_challenge_html(input);
        if let Some(page_css) = big.page_cosmetic_css("news.example", host_css.as_deref(), input) {
            assert!(
                !page_css.contains('<'),
                "markup in stylesheet: {page_css:?}"
            );
        }
    });
}

// ------------------------------------------------------------------------------------------
// Chunked transfer coding and compressed bodies
// ------------------------------------------------------------------------------------------

/// Chunked encoding of `payload`; chunk sizes come from `sizes`.
fn chunk_encode(payload: &[u8], sizes: &[u8], upper: bool, ext: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut k = 0usize;
    while pos < payload.len() {
        let want = 1 + usize::from(sizes.get(k % sizes.len().max(1)).copied().unwrap_or(7));
        let n = want.min(payload.len() - pos);
        let size = if upper {
            format!("{n:X}")
        } else {
            format!("{n:x}")
        };
        out.extend_from_slice(size.as_bytes());
        if ext && k.is_multiple_of(2) {
            out.extend_from_slice(b";name=v");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&payload[pos..pos + n]);
        out.extend_from_slice(b"\r\n");
        pos += n;
        k += 1;
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).expect("gzip write");
    enc.finish().expect("gzip finish")
}

const CHUNK_DICT: &[&[u8]] = &[
    b"\r\n",
    b"0\r\n\r\n",
    b";ext=1",
    b"ffffffffffffffff",
    b"ffffffffffffffed",
    b"7fffffffffffffff",
    b"FFFFFFFF",
    b"10000",
    b"-1",
    b"+5",
    b" ",
];

fn chunked(scale: usize) {
    let seeds = [
        b"5\r\nhello\r\n0\r\n\r\n".to_vec(),
        b"3;ext=1\r\nabc\r\nA\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\n".to_vec(),
        chunk_encode(&[0xAB; 300], &[16, 200, 3], true, true),
        gzip(b"<html><head></head><body>hello hello hello</body></html>"),
    ];
    let spec = Spec {
        name: "chunked",
        base: 800,
        seeds: &seeds,
        dict: CHUNK_DICT,
        max_random: 300,
        budget: CASE_BUDGET,
    };
    fuzz(&spec, scale, |input| {
        let _ = dns::fuzz_hooks::decode_http_chunked_exact(input);
        let _ = filter::fuzz_hooks::decode_chunked(input);
        let cuts = [
            input.len() / 3,
            input.len() / 2,
            input.len().saturating_sub(1),
        ];
        let _ = filter::fuzz_hooks::chunked_decoder(input, &cuts);
        let _ = api::fuzz_hooks::decode_http_chunked(input);
        let _ = proxy::fuzz_hooks::decode_chunked_bytes(input);
        let first_line = input.split(|&b| b == b'\n').next().unwrap_or(input);
        let _ = https::fuzz_hooks::parse_chunk_size_line(first_line);
        if let Some(out) = https::try_decompress_gzip_bounded(input, 64 * 1024) {
            assert!(out.len() <= 64 * 1024);
        }
        if let Some(out) = https::try_decompress_br_bounded(input, 64 * 1024) {
            assert!(out.len() <= 64 * 1024);
        }
    });
}

fn chunked_roundtrip(scale: usize) {
    let seeds = to_seeds(&[
        b"hello world",
        b"",
        &[0x0D; 40],
        &[0x0A, 0x0D, 0x30, 0x0D, 0x0A],
    ]);
    let spec = Spec {
        name: "chunked_roundtrip",
        base: 300,
        seeds: &seeds,
        dict: CHUNK_DICT,
        max_random: 1200,
        budget: CASE_BUDGET,
    };
    fuzz(&spec, scale, |input| {
        let sizes: Vec<u8> = input.iter().rev().take(8).copied().collect();
        let upper = input.len().is_multiple_of(2);
        let ext = input.len().is_multiple_of(3);
        let enc = chunk_encode(input, &sizes, upper, ext);
        assert_eq!(
            dns::fuzz_hooks::decode_http_chunked_exact(&enc),
            Some((input.to_vec(), true))
        );
        assert_eq!(
            filter::fuzz_hooks::decode_chunked(&enc).as_deref(),
            Ok(input)
        );
        assert_eq!(
            api::fuzz_hooks::decode_http_chunked(&enc).as_deref(),
            Ok(input)
        );
        assert_eq!(proxy::fuzz_hooks::decode_chunked_bytes(&enc), input);
        let cuts = [enc.len() / 5, enc.len() / 2, enc.len() - 3];
        assert_eq!(
            filter::fuzz_hooks::chunked_decoder(&enc, &cuts),
            Ok((input.to_vec(), true))
        );
    });
}

// ------------------------------------------------------------------------------------------
// Certificates
// ------------------------------------------------------------------------------------------

macro_rules! cert_fixture {
    ($name:literal) => {
        include_bytes!(concat!("../tests/fixtures/certs/", $name)).as_slice()
    };
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![n as u8];
    }
    let bytes = n.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count();
    let mut out = vec![0x80 | (bytes.len() - skip) as u8];
    out.extend_from_slice(&bytes[skip..]);
    out
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

/// `(header length, body length)` of a definite-length TLV.
fn tlv_header(input: &[u8]) -> Option<(usize, usize)> {
    let l = *input.get(1)?;
    if l < 0x80 {
        return Some((2, usize::from(l)));
    }
    let n = usize::from(l & 0x7f);
    if n == 0 || n > 4 || input.len() < 2 + n {
        return None;
    }
    let len = input[2..2 + n]
        .iter()
        .fold(0usize, |a, &b| (a << 8) | usize::from(b));
    Some((2 + n, len))
}

/// The PFX without its MacData, so decryption runs on mutated inputs too.
fn without_mac(pfx: &[u8]) -> Option<Vec<u8>> {
    let (h, l) = tlv_header(pfx)?;
    let body = pfx.get(h..h + l)?;
    let (h1, l1) = tlv_header(body)?;
    let version_end = h1 + l1;
    let (h2, l2) = tlv_header(body.get(version_end..)?)?;
    Some(der(0x30, body.get(..version_end + h2 + l2)?))
}

/// The PKCS#12 fixtures use 2048 KDF iterations (`02 02 08 00`); 1 keeps fuzz cases cheap.
fn cheap_kdf(p12: &[u8]) -> Vec<u8> {
    let mut v = p12.to_vec();
    let mut i = 0;
    while i + 4 <= v.len() {
        if v[i..i + 4] == [0x02u8, 0x02, 0x08, 0x00] {
            v[i + 2] = 0x00;
            v[i + 3] = 0x01;
            i += 4;
        } else {
            i += 1;
        }
    }
    v
}

/// SEQUENCE { INTEGER 3, SEQUENCE { OID data, [0] { constructed OCTET STRING nested `depth` deep } } }
fn nested_octets_pfx(depth: usize) -> Vec<u8> {
    let inner = der(0x04, b"A");
    let mut headers: Vec<Vec<u8>> = Vec::with_capacity(depth);
    let mut len = inner.len();
    for _ in 0..depth {
        let mut h = vec![0x24];
        h.extend_from_slice(&der_len(len));
        len += h.len();
        headers.push(h);
    }
    let mut nested = Vec::with_capacity(len);
    for h in headers.iter().rev() {
        nested.extend_from_slice(h);
    }
    nested.extend_from_slice(&inner);
    let oid_data = der(
        0x06,
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01],
    );
    let auth = der(0x30, &[oid_data, der(0xA0, &nested)].concat());
    der(0x30, &[der(0x02, &[3]), auth].concat())
}

const CERT_DICT: &[&[u8]] = &[
    b"-----BEGIN CERTIFICATE-----\n",
    b"-----END CERTIFICATE-----\n",
    b"-----BEGIN PKCS7-----\n",
    &[0x30, 0x80],
    &[0x24, 0x80],
    &[0x00, 0x00],
    &[0x30, 0x82, 0xFF, 0xFF],
    &[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF],
    &[0xA0, 0x80],
    &[0x02, 0x01, 0x03],
    &[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
    ],
    &[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
    ],
    &[0x06, 0x03, 0x55, 0x1D, 0x13],
    &[0x17, 0x0D],
    &[0x18, 0x0F],
    &[0x1E, 0x02, 0xD8, 0x00],
];

fn certs(scale: usize) {
    let mut seeds = to_seeds(&[
        cert_fixture!("ca1.der"),
        cert_fixture!("ca1.pem"),
        cert_fixture!("ca1.b64"),
        cert_fixture!("ca2_wrapped.b64"),
        cert_fixture!("trusted.pem"),
        cert_fixture!("v1_root.pem"),
        cert_fixture!("leaf.pem"),
        cert_fixture!("bundle.p7b"),
        cert_fixture!("bundle_der.p7c"),
        cert_fixture!("android_hashed.0"),
    ]);
    for p12 in [
        cert_fixture!("plain.p12"),
        cert_fixture!("nopass_aes128.p12"),
        cert_fixture!("modern_aes256.p12"),
        cert_fixture!("legacy_rc2.p12"),
        cert_fixture!("des3.pfx"),
        cert_fixture!("rc2_128_2des.p12"),
    ] {
        let cheap = cheap_kdf(p12);
        if let Some(no_mac) = without_mac(&cheap) {
            seeds.push(no_mac);
        }
        seeds.push(cheap);
    }
    seeds.push(nested_octets_pfx(40));
    let spec = Spec {
        name: "certs",
        base: 300,
        seeds: &seeds,
        dict: CERT_DICT,
        max_random: 400,
        budget: CERT_CASE_BUDGET,
    };
    fuzz(&spec, scale, |input| {
        let password = if input.len().is_multiple_of(2) {
            None
        } else {
            Some("test123")
        };
        if let Ok(parsed) = certparse::parse_input(input, password) {
            assert!(!parsed.certs.is_empty());
            for (info, der) in &parsed.certs {
                assert_eq!(info.hash.len(), 8);
                assert!(certparse::parse_x509(der).is_ok());
            }
        }
        if let Ok((info, der)) = certparse::parse_x509(input) {
            // Re-imported as PEM, the same certificate comes back.
            let again = certparse::parse_input(certparse::to_pem(&der).as_bytes(), None)
                .unwrap_or_else(|e| panic!("PEM of a parsed certificate rejected: {e}"));
            assert_eq!(again.certs.len(), 1);
            assert_eq!(again.certs[0].1, der);
            assert_eq!(again.certs[0].0.hash, info.hash);
        }
        assert_eq!(
            certparse::base64_decode(&certparse::base64_encode(input)).as_deref(),
            Some(input)
        );
        if let Ok(text) = std::str::from_utf8(input) {
            let _ = certparse::base64_decode(text);
            let _ = certparse::valid_store_name(text);
        }
    });
}

// ------------------------------------------------------------------------------------------
// Filter lists
// ------------------------------------------------------------------------------------------

const FILTER_HOSTS: &[&str] = &[
    "ads.example.com",
    "x.ads.example.com",
    "news.example",
    "good.example.com",
    "cdn.example.org",
    "img.example.org",
    "a.sub.example.com",
    "hosts.example.com",
    "example.com",
    "example.de",
    "bad.example",
    "e\u{e9}.example",
    "",
    ".",
    "localhost",
];

fn check_engine(engine: &Arc<FilterEngine>, host: &str) {
    let url = format!("https://{host}/banner/ads.js?x=1");
    let _ = engine.check_domain(host);
    let _ = engine.check_url(host, &url);
    let _ = engine.check_https_url(host, &url, Some("news.example"), true);
    let _ = engine.check_https_url(host, &format!("https://{host}/a/b.png"), Some(host), false);
    let _ = engine.is_collapse_exempt_site(host);
    if let Some(css) = engine.cosmetic_css(host) {
        assert!(
            !css.contains('<'),
            "markup in stylesheet for {host:?}: {css:?}"
        );
    }
    let _ = engine.cosmetic_css_cached(host);
}

fn filter_rules(scale: usize) {
    let seeds = [
        SAMPLE_LIST.as_bytes().to_vec(),
        b"##.a, .b:not(.c), [data-x=\"1,2\"]\n~a.com,b.com##.d\nexample.*#@#.e\n@@/path/x.js$domain=a.com\n".to_vec(),
        b"||a.com^$third-party,script,domain=x.com|~y.com\n@@||a.com^$third-party,document\n|http://b.com/ad|\n/re(g)ex/\n".to_vec(),
    ];
    let spec = Spec {
        name: "filter_rules",
        base: 250,
        seeds: &seeds,
        dict: TEXT_DICT,
        max_random: 400,
        budget: CASE_BUDGET,
    };
    fuzz(&spec, scale, |input| {
        let text = String::from_utf8_lossy(input);
        let lines: Vec<&str> = text.lines().collect();
        let half = lines.len() / 2;
        let custom_block: Vec<String> = lines[..half]
            .iter()
            .take(20)
            .map(|l| l.to_string())
            .collect();
        let custom_allow: Vec<String> = lines[half..]
            .iter()
            .take(20)
            .map(|l| l.to_string())
            .collect();
        let cosmetic_only = input.len().is_multiple_of(5);
        let engine = filter::fuzz_hooks::engine_from_rules(
            &text,
            cosmetic_only,
            &custom_block,
            &custom_allow,
        );
        for host in FILTER_HOSTS {
            check_engine(&engine, host);
        }
        let tokens = text
            .split([' ', '\n', '|', '^', '$', '#', ',', '/', '~'])
            .filter(|t| !t.is_empty())
            .take(8);
        for token in tokens {
            check_engine(&engine, token);
            let _ = filter::fuzz_hooks::is_safe_css_selector(token);
        }
        let _ = engine.page_cosmetic_css("news.example", None, input);
    });
}

// ------------------------------------------------------------------------------------------
// Config JSON
// ------------------------------------------------------------------------------------------

const CONFIG_KEYS: &[&str] = &[
    "enabled",
    "dns_port",
    "cache_size",
    "dns_block_mode",
    "list_update_interval_hours",
    "list_update_time",
    "update_channel",
    "custom_block",
    "custom_allow",
    "proxy",
    "tuning",
    "app_rules",
    "firewall_rules",
    "excluded_uids",
    "filter_lists",
    "userscripts",
    "sni_spoof_rules",
    "sni_proxy_rules",
    "proxy_profiles",
    "https_skip_domains",
    "custom_block_add",
    "custom_allow_remove",
    "app_rule_add",
    "app_rule_remove",
    "excluded_add",
    "dns_direct_add",
    "firewall_set",
    "filter_list_set",
    "filter_list_remove",
    "filter_list_add",
    "unknown_key",
];

const CONFIG_SUBKEYS: &[&str] = &[
    "uid",
    "domain",
    "action",
    "url",
    "name",
    "enabled",
    "block_wifi",
    "block_mobile",
    "wg_mtu",
    "dns_timeout_ms",
    "vpn_mode",
    "vpn_include_uids",
    "port",
    "protocol",
    "id",
    "code",
    "spoof_sni",
    "target_ip",
];

const CONFIG_STRINGS: &[&str] = &[
    "",
    "12:30",
    "24:00",
    "7:5",
    "nxdomain",
    "REFUSED",
    "canary",
    "wireguard",
    "include",
    "exclude",
    "block",
    "allow",
    "https://x.example/l.txt",
    "\u{e9}.com",
    "a\u{0}b",
    "||ads.example^",
    "\u{202e}",
    "99999999999999999999999",
];

fn json_value(rng: &mut Rng, depth: usize) -> Value {
    let kinds = if depth >= 3 { 5 } else { 8 };
    match rng.below(kinds) {
        0 => Value::Null,
        1 => Value::Bool(rng.one_in(2)),
        2 => {
            const INTS: &[i64] = &[
                0,
                1,
                -1,
                7,
                24,
                72,
                1500,
                9000,
                10_123,
                65_535,
                65_536,
                i64::MAX,
                i64::MIN,
            ];
            if rng.one_in(8) {
                Value::from(u64::MAX)
            } else {
                Value::from(*rng.pick(INTS))
            }
        }
        3 => Value::from(1.5f64),
        4 => Value::from(*rng.pick(CONFIG_STRINGS)),
        5 => {
            let n = rng.below(4);
            Value::Array((0..n).map(|_| json_value(rng, depth + 1)).collect())
        }
        _ => {
            let mut map = serde_json::Map::new();
            for _ in 0..rng.below(5) {
                let key = if depth == 0 {
                    *rng.pick(CONFIG_KEYS)
                } else {
                    *rng.pick(CONFIG_SUBKEYS)
                };
                let v = json_value(rng, depth + 1);
                map.insert(key.to_string(), v);
            }
            Value::Object(map)
        }
    }
}

/// A config patch: an object of real config / op keys with random values.
fn random_patch(rng: &mut Rng) -> Value {
    let mut map = serde_json::Map::new();
    for _ in 0..1 + rng.below(6) {
        let key = *rng.pick(CONFIG_KEYS);
        let v = json_value(rng, 1);
        map.insert(key.to_string(), v);
    }
    Value::Object(map)
}

fn exercise_config(patch: &Value, lenient: bool) {
    let mut cfg = Config::default();
    if cfg.merge_json(patch).is_ok() {
        assert!((1280..=1500).contains(&cfg.tuning.wg_mtu));
        assert!((1000..=8000).contains(&cfg.tuning.dns_timeout_ms));
        assert!(matches!(
            cfg.dns_block_mode.as_str(),
            "null_ip" | "nxdomain" | "refused" | "nodata"
        ));
        assert!(cfg.update_channel == "stable" || cfg.update_channel == "canary");
        assert!(config::parse_list_update_time(&cfg.list_update_time).is_some());
    }
    let mut ops_patch = patch.clone();
    let mut cfg2 = Config::default();
    let _ = api::fuzz_hooks::apply_config_ops(&mut cfg2, &mut ops_patch);
    let _ = api::fuzz_hooks::merge_proxy_patch(
        &ProxyConfig::default(),
        patch.get("proxy").unwrap_or(patch),
    );
    let small = patch.as_object().is_none_or(|o| o.len() <= 16);
    if lenient && small {
        let _ = config::lenient_config_from_value(patch);
    }
}

fn config_json(scale: usize) {
    let default_json = serde_json::to_vec(&Config::default()).expect("default config serializes");
    let seeds = [
        br#"{"cache_size": 2048, "dns_block_mode": "NXDOMAIN", "proxy": {"vpn_mode": "include", "vpn_include_uids": [10123]}, "tuning": {"wg_mtu": 9000}}"#.to_vec(),
        br#"{"list_update_interval_hours": 12, "list_update_time": "03:30", "custom_block_add": ["||ads.example^"], "app_rule_add": {"uid": 10123, "domain": "ads.example.com", "action": "block"}}"#.to_vec(),
        br#"{"filter_list_add": {"name": "X", "url": "https://x.example/list.txt", "enabled": true}, "firewall_set": {"uid": 10200, "block_wifi": true}, "excluded_add": 10300}"#.to_vec(),
        br#"{"userscripts": [{"id": "a", "name": "A", "enabled": true, "code": "1"}], "sni_spoof_rules": [{"domain": "x.com", "spoof_sni": "y.com"}], "app_rules": [{"uid": 1, "domain": "\u00e9.com", "action": "block"}]}"#.to_vec(),
        default_json,
    ];
    let spec = Spec {
        name: "config_json",
        base: 60,
        seeds: &seeds,
        dict: TEXT_DICT,
        max_random: 200,
        budget: CASE_BUDGET,
    };
    fuzz(&spec, scale, |input| {
        let _ = serde_json::from_slice::<Config>(input);
        let lenient = input.len().is_multiple_of(4);
        if let Ok(v) = serde_json::from_slice::<Value>(input) {
            exercise_config(&v, lenient);
        }
        let mut rng = Rng::new(fnv1a(input));
        exercise_config(&random_patch(&mut rng), lenient);
    });
}

// ------------------------------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------------------------------

#[test]
fn fuzz_smoke_dns_wire() {
    dns_wire(1);
}

#[test]
fn fuzz_smoke_dns_roundtrip() {
    dns_roundtrip(1);
}

#[test]
fn fuzz_smoke_tls_and_host() {
    tls_and_host(1);
}

#[test]
fn fuzz_smoke_sni_roundtrip() {
    sni_roundtrip(1);
}

#[test]
fn fuzz_smoke_text_inputs() {
    text_inputs(1);
}

#[test]
fn fuzz_smoke_html() {
    html(1);
}

#[test]
fn fuzz_smoke_chunked() {
    chunked(1);
}

#[test]
fn fuzz_smoke_chunked_roundtrip() {
    chunked_roundtrip(1);
}

#[test]
fn fuzz_smoke_certs() {
    certs(1);
}

#[test]
fn fuzz_smoke_filter_rules() {
    filter_rules(1);
}

#[test]
fn fuzz_smoke_config_json() {
    config_json(1);
}

const ALL_TARGETS: &[fn(usize)] = &[
    dns_wire,
    dns_roundtrip,
    tls_and_host,
    sni_roundtrip,
    text_inputs,
    html,
    chunked,
    chunked_roundtrip,
    certs,
    filter_rules,
    config_json,
];

#[test]
#[ignore = "long fuzz run (50x cases): cargo test fuzz_smoke_long -- --ignored"]
fn fuzz_smoke_long_all_targets() {
    for target in ALL_TARGETS {
        target(LONG_SCALE);
    }
}

#[test]
fn fuzz_harness_is_deterministic() {
    let seeds = to_seeds(&[b"abc", b"hello world"]);
    let run = || {
        let mut rng = Rng::new(SEEDS[0]);
        (0..64)
            .map(|_| gen_case(&mut rng, &seeds, TEXT_DICT, 32))
            .collect::<Vec<_>>()
    };
    assert_eq!(run(), run());
    assert_eq!(name_from_bytes(b""), "x");
    assert!(name_from_bytes(&[0x41; 200])
        .split('.')
        .all(|l| !l.is_empty() && l.len() <= 63));
}

// ------------------------------------------------------------------------------------------
// Regressions for bugs the fuzz suite found
// ------------------------------------------------------------------------------------------

/// A per-app DNS rule compared the qname tail by `str` slicing: a qname with a byte >= 0x80
/// (decoded as a 2-byte char) made the cut land inside a character and panicked.
#[test]
fn regression_app_rule_non_ascii_qname_does_not_panic() {
    assert!(!config::domain_matches("ads.com", "\u{e9}ds.com"));
    assert!(config::domain_matches("ads.com", "\u{e9}.ads.com"));
    assert!(!config::domain_matches("ads.com", "x\u{e9}ads.com"));
    assert!(config::domain_matches("ADS.com", "ads.COM."));
    let mut query = vec![
        0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    query.extend_from_slice(&[3, 0xE9, b'd', b's', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
    let q = dns::parse_dns_query(&query).expect("query parses");
    assert_eq!(q.qname, "\u{e9}ds.com");
    let rule = AppRule {
        uid: 10_123,
        domain: "ads.com".to_string(),
        action: "block".to_string(),
    };
    assert!(!rule.matches(&q.qname));
}

/// A chunk size near `usize::MAX` overflowed `end + 2` in the updater's chunked decoder.
#[test]
fn regression_updater_chunked_huge_size_is_an_error() {
    let width = format!("{:x}", usize::MAX).len();
    for k in 0..4 {
        let len = usize::MAX - (width + 2) - k;
        let data = format!("{len:x}\r\nxy\r\n0\r\n\r\n");
        assert!(
            api::fuzz_hooks::decode_http_chunked(data.as_bytes()).is_err(),
            "k={k}"
        );
    }
    assert!(api::fuzz_hooks::decode_http_chunked(b"ffffffffffffffff\r\nxy").is_err());
}

/// A chunk size near `usize::MAX` overflowed `i + len` in the NordVPN API body decoder.
#[test]
fn regression_proxy_chunked_huge_size_stops() {
    let width = format!("{:x}", usize::MAX).len();
    for k in 0..4 {
        let len = usize::MAX - k;
        let data = format!("2\r\nok\r\n{len:x}\r\nxy\r\n");
        assert_eq!(
            proxy::fuzz_hooks::decode_chunked_bytes(data.as_bytes()),
            b"ok"
        );
    }
    let len = usize::MAX - (width + 2);
    let data = format!("{len:x}\r\nxy");
    assert!(proxy::fuzz_hooks::decode_chunked_bytes(data.as_bytes()).is_empty());
}

/// Constructed OCTET STRINGs nested thousands of levels deep recursed until the stack
/// overflowed (an abort, not a catchable panic). Now limited like the TLV reader.
#[test]
fn regression_pkcs12_deeply_nested_octets_is_an_error() {
    let pfx = nested_octets_pfx(20_000);
    assert!(certparse::parse_input(&pfx, None).is_err());
    let b64 = certparse::base64_encode(&pfx);
    assert!(certparse::parse_input(b64.as_bytes(), None).is_err());
}
