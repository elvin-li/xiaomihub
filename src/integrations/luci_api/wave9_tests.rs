//! Wave 9 regression & deterministic `xorshift64` fuzz tests covering Wave 8
//! security and reliability fixes in `luci_api`, `luci_auth`, and `HubStore`.

use super::*;
use hyper::header::{HeaderValue, CONTENT_TYPE};
use std::thread;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const FUZZ_ITERS: usize = 10_000;

const EDGE_BYTES: [u8; 20] = [
    0x00, 0x09, 0x0A, 0x0D, 0x20, 0x22, 0x25, 0x26, 0x2B, 0x3A, 0x3D, 0x5B, 0x5D, 0x7B, 0x7D,
    0x7F, 0x80, 0xC0, 0xFE, 0xFF,
];

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }

    fn mutate(&mut self, seeds: &[&[u8]], max_len: usize) -> Vec<u8> {
        let mode = self.next_usize(10);
        if mode < 2 {
            let len = self.next_usize(max_len + 1);
            let mut buf = vec![0u8; len];
            self.fill_bytes(&mut buf);
            return buf;
        }
        let seed = seeds[self.next_usize(seeds.len())];
        let mut buf = seed.to_vec();
        match mode {
            2 | 3 => {
                let cut = self.next_usize(buf.len() + 1);
                buf.truncate(cut);
            }
            4 | 5 => {
                if !buf.is_empty() {
                    let flips = 1 + self.next_usize(4);
                    for _ in 0..flips {
                        let idx = self.next_usize(buf.len());
                        let bit = 1u8 << self.next_usize(8);
                        buf[idx] ^= bit;
                    }
                }
            }
            6 | 7 => {
                if !buf.is_empty() {
                    let count = 1 + self.next_usize(3);
                    for _ in 0..count {
                        let idx = self.next_usize(buf.len());
                        buf[idx] = EDGE_BYTES[self.next_usize(EDGE_BYTES.len())];
                    }
                }
            }
            8 => {
                if buf.is_empty() {
                    let n = 1 + self.next_usize(16);
                    buf.resize(n, 0);
                    self.fill_bytes(&mut buf);
                } else {
                    let start = self.next_usize(buf.len());
                    let avail = buf.len() - start;
                    let take = 1 + self.next_usize(avail.min(16));
                    let chunk = buf[start..start + take].to_vec();
                    if buf.len() + chunk.len() <= max_len {
                        let pos = self.next_usize(buf.len() + 1);
                        buf.splice(pos..pos, chunk);
                    }
                }
            }
            _ => {
                if !buf.is_empty() {
                    let start = self.next_usize(buf.len());
                    let avail = buf.len() - start;
                    let drop_len = 1 + self.next_usize(avail);
                    buf.drain(start..start + drop_len);
                }
            }
        }
        if buf.len() > max_len {
            buf.truncate(max_len);
        }
        buf
    }
}

#[test]
fn stok_store_consume_nonce_bounds_eviction_and_clear_preserves_nonces() {
    let mut store = StokStore::new();

    // Basic bounds and immediate replay rejection.
    assert!(!store.consume_nonce(""));
    assert!(!store.consume_nonce(&"x".repeat(257)));
    let max_nonce = "n".repeat(256);
    assert!(store.consume_nonce(&max_nonce));
    assert!(!store.consume_nonce(&max_nonce));

    // Fresh nonce table to verify exact eviction past MAX_USED_NONCES (512).
    let mut ev = StokStore::new();
    assert!(ev.consume_nonce("nonce-0"));
    assert!(!ev.consume_nonce("nonce-0"));

    // Ensure nonce-0 has a strictly older expiry than nonces 1..=512.
    thread::sleep(Duration::from_millis(2));
    for i in 1..512 {
        assert!(ev.consume_nonce(&format!("nonce-{i}")), "failed on nonce-{i}");
    }
    // At exact capacity (512), nonce-0 is still retained and rejected.
    assert!(!ev.consume_nonce("nonce-0"));

    // The 513th unique nonce evicts the oldest entry (nonce-0).
    assert!(ev.consume_nonce("nonce-512"));
    assert!(!ev.consume_nonce("nonce-512"));
    assert!(ev.consume_nonce("nonce-0"));

    // clear() revokes all issued `;stok=` tokens while keeping consumed nonces rejected.
    let t1 = store.issue();
    let t2 = store.issue();
    assert!(store.is_valid(&t1));
    assert!(store.is_valid(&t2));
    assert!(store.consume_nonce("post-clear-a"));
    assert!(store.consume_nonce("post-clear-b"));

    store.clear();

    assert!(!store.is_valid(&t1));
    assert!(!store.is_valid(&t2));
    assert!(!store.consume_nonce("post-clear-a"));
    assert!(!store.consume_nonce("post-clear-b"));
    assert!(!store.consume_nonce(&max_nonce));

    let t3 = store.issue();
    assert!(store.is_valid(&t3));
}

#[test]
fn normalize_did_strips_leading_zeros_cleanly() {
    assert_eq!(normalize_did("000100000001"), "100000001");
    assert_eq!(normalize_did("0000"), "0");
    assert_eq!(normalize_did("012345"), "12345");
    assert_eq!(normalize_did(""), "0");
    assert_eq!(normalize_did("0"), "0");
    assert_eq!(normalize_did("100000001"), "100000001");
}

#[tokio::test]
async fn parse_esphome_host_port_cases_and_control_char_rejection() {
    let valid_cases = [
        ("192.168.1.10", "192.168.1.10", 6053),
        ("192.168.1.10:6053", "192.168.1.10", 6053),
        ("[fe80::1]:6053", "fe80::1", 6053),
        ("[::1]", "::1", 6053),
        ("fe80::1", "fe80::1", 6053),
        ("my-node.local:1234", "my-node.local", 1234),
    ];
    for (input, exp_host, exp_port) in valid_cases {
        let got = parse_esphome_host_port(input).unwrap_or_else(|e| panic!("{input}: {e}"));
        assert_eq!(got, (exp_host.to_string(), exp_port), "input={input}");
    }

    let invalid_cases = [
        "192.168.1.10:0",
        "192.168.1.10:65536",
        "192.168.1.10:abc",
        "[::1]:0",
        "[::1]:65536",
        "[::1]:abc",
        "[::1",
        "[]",
        "[::1]extra",
    ];
    for bad in invalid_cases {
        assert!(parse_esphome_host_port(bad).is_err(), "expected Err for {bad:?}");
    }

    // Control characters are rejected by valid_clean_str in handle_save_ble_gateway
    // (parse_esphome_host_port itself leaves character validation to the caller).
    let root = std::env::temp_dir().join(format!("xh_wave9_esp_ctrl_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let cfg_path = root.join("config.toml");
    let mut cfg = NativeConfig::default();
    cfg.core.data_dir = root.clone();
    cfg.save_atomic(&cfg_path).unwrap();
    let cfg_rw = Arc::new(RwLock::new(cfg));
    let sup = Arc::new(Supervisor::new(CancellationToken::new()));
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let ble_stats = BleStats::new();

    for ctrl_line in [
        "192.168.1.10\0:6053",
        "my\x07node.local:6053",
        "my\rnode.local:6053",
        "my\x7fnode.local:6053",
    ] {
        let mut body = Map::new();
        body.insert("enabled".into(), Value::Bool(true));
        body.insert("esphome_enabled".into(), Value::Bool(true));
        body.insert("esphome_proxies_text".into(), Value::String(ctrl_line.into()));
        let resp = handle_save_ble_gateway(&cfg_rw, &cfg_path, &sup, &role, &ble_stats, &body).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "ctrl_line={ctrl_line:?}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fuzz_parse_esphome_host_port_never_panics_and_bounds_port() {
    let seeds: [&[u8]; 9] = [
        b"192.168.1.10",
        b"192.168.1.10:6053",
        b"[fe80::1]:6053",
        b"[::1]",
        b"fe80::1",
        b"my-node.local:1234",
        b"[::1",
        b"host:0",
        b"host:65536",
    ];
    let mut rng = XorShift64::new(0xE594_0E00_2026_0009);
    for _ in 0..FUZZ_ITERS {
        let raw = rng.mutate(&seeds, 128);
        let s = String::from_utf8_lossy(&raw);
        if let Ok((_host, port)) = parse_esphome_host_port(&s) {
            assert!((1..=65535).contains(&port), "out-of-range port {port} for {s:?}");
        }
    }
}

#[test]
fn parse_json_or_form_whitespace_json_and_pair_limit() {
    let empty_hdrs = HeaderMap::new();
    let parsed = parse_json_or_form(&empty_hdrs, b"  \n\t {\"a\":1}").unwrap();
    assert_eq!(parsed.get("a"), Some(&json!(1)));

    let mut form_hdrs = HeaderMap::new();
    form_hdrs.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    let ws_json = parse_json_or_form(&form_hdrs, b"  \r\n\t {\"k\":\"v\"}").unwrap();
    assert_eq!(ws_json.get("k"), Some(&json!("v")));

    let mut json_hdrs = HeaderMap::new();
    json_hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    assert!(parse_json_or_form(&json_hdrs, b"").unwrap().is_empty());
    assert!(parse_json_or_form(&json_hdrs, b"[1,2,3]").is_err());

    let form_128 = (0..128)
        .map(|i| format!("k{i}=v{i}"))
        .collect::<Vec<_>>()
        .join("&");
    let ok_128 = parse_json_or_form(&form_hdrs, form_128.as_bytes()).unwrap();
    assert_eq!(ok_128.len(), 128);

    // Empty segments between/around '&' do not count toward MAX_FORM_PAIRS.
    let padded_128 = format!("&{form_128}&&");
    assert_eq!(
        parse_json_or_form(&form_hdrs, padded_128.as_bytes()).unwrap().len(),
        128
    );

    let form_129 = (0..129)
        .map(|i| format!("k{i}=v{i}"))
        .collect::<Vec<_>>()
        .join("&");
    assert!(parse_json_or_form(&form_hdrs, form_129.as_bytes()).is_err());
}

#[test]
fn fuzz_parse_json_or_form_never_panics() {
    let seeds: [&[u8]; 7] = [
        b"  \n\t {\"a\":1,\"b\":\"ok\"}",
        b"a=1&b=hello+world&c=%E4%B8%AD%E6%9E%A2",
        b"k=%ZZ&bad=%2&onlykey",
        b"[]",
        b"",
        b"&&&=&=",
        b"{unterminated",
    ];
    let mut json_hdrs = HeaderMap::new();
    json_hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let mut form_hdrs = HeaderMap::new();
    form_hdrs.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    let empty_hdrs = HeaderMap::new();

    let mut rng = XorShift64::new(0x1504_F084_2026_0009);
    for i in 0..FUZZ_ITERS {
        let raw = rng.mutate(&seeds, 512);
        let (hdrs, is_json_ct) = match i % 3 {
            0 => (&json_hdrs, true),
            1 => (&form_hdrs, false),
            _ => (&empty_hdrs, false),
        };
        if let Ok(map) = parse_json_or_form(hdrs, &raw) {
            let looks_json = raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
            if !is_json_ct && !looks_json {
                assert!(map.len() <= MAX_FORM_PAIRS);
            }
        }
    }
}

#[test]
fn valid_hex32_and_valid_clean_str_boundaries() {
    assert!(valid_hex32("0123456789abcdef0123456789abcdef"));
    assert!(valid_hex32("0123456789ABCDEF0123456789ABCDEF"));
    assert!(valid_hex32("aAbBcCdDeEfF00112233445566778899"));
    assert!(!valid_hex32(""));
    assert!(!valid_hex32("0123456789abcdef0123456789abcde")); // 31 chars
    assert!(!valid_hex32("0123456789abcdef0123456789abcdef0")); // 33 chars
    assert!(!valid_hex32("0123456789abcdef0123456789abcdeg")); // non-hex
    assert!(!valid_hex32("0123456789abcdef0123456789abcd-f")); // hyphen

    assert!(valid_clean_str("", 256));
    assert!(valid_clean_str(&"a".repeat(256), 256));
    assert!(!valid_clean_str(&"a".repeat(257), 256));
    assert!(valid_clean_str(" ~printable~ ", 256));
    assert!(valid_clean_str("中枢", 6));
    assert!(!valid_clean_str("中枢", 5));
    for bad in ["a\0b", "a\rb", "a\nb", "a\tb", "a\x1fb", "a\x7fb"] {
        assert!(!valid_clean_str(bad, 256), "expected rejection for {bad:?}");
    }
}

#[test]
fn hub_store_update_offline_keys_concurrent_no_lost_updates() {
    let dir = std::env::temp_dir().join(format!("xh_wave9_okeys_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = HubStore::open(&dir).unwrap();

    const THREADS: usize = 8;
    const ITERS_PER_THREAD: usize = 20;
    let mut handles = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let s = store.clone();
        handles.push(thread::spawn(move || {
            for iter in 0..ITERS_PER_THREAD {
                s.update_offline_keys(|keys| {
                    keys.mesh_iv_index = keys.mesh_iv_index.checked_add(1).unwrap();
                    keys.catalog
                        .insert(format!("t{tid}_i{iter}"), json!(iter));
                    Ok(())
                })
                .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let final_keys = store.load_offline_keys().unwrap();
    let expected_total = THREADS * ITERS_PER_THREAD;
    assert_eq!(final_keys.mesh_iv_index as usize, expected_total);
    assert_eq!(final_keys.catalog.len(), expected_total);
    for tid in 0..THREADS {
        for iter in 0..ITERS_PER_THREAD {
            assert_eq!(
                final_keys.catalog.get(&format!("t{tid}_i{iter}")),
                Some(&json!(iter))
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}
