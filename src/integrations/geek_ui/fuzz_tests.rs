//! Deterministic, zero-dependency `xorshift64` PRNG malformed-input fuzz unit tests
//! for Geek Web UI WebSocket frame, header, and same-origin parsers.

use super::{geek_same_origin_ok, parse_ws_headers, try_parse_ws_frame, MAX_WS_FRAME_BYTES};
use bytes::BytesMut;
use hyper::header::{HeaderValue, HOST, ORIGIN, REFERER};
use hyper::HeaderMap;

const ITERS: usize = 10_000;

const EDGE_BYTES: [u8; 16] = [
    0x00, 0x01, 0x08, 0x09, 0x0A, 0x0D, 0x3A, 0x7D, 0x7E, 0x7F, 0x80, 0x81, 0x88, 0x89, 0xFE, 0xFF,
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
fn fuzz_geek_ui_ws_frame_parser() {
    let short_masked: [u8; 8] = [0x81, 0x82, 0x11, 0x22, 0x33, 0x44, 0x6A, 0x59];
    let short_unmasked: [u8; 4] = [0x89, 0x02, b'o', b'k'];
    let mut ext16 = vec![0x81, 0xFE, 0x00, 0x80, 0xAA, 0xBB, 0xCC, 0xDD];
    ext16.resize(ext16.len() + 128, 0x42);
    let mut ext64_ok = vec![0x82, 0x7F];
    ext64_ok.extend_from_slice(&16u64.to_be_bytes());
    ext64_ok.resize(ext64_ok.len() + 16, 0x5A);
    let mut ext64_over = vec![0x81, 0x7F];
    ext64_over.extend_from_slice(&((MAX_WS_FRAME_BYTES as u64) + 1).to_be_bytes());
    let mut ext64_max = vec![0x81, 0xFF];
    ext64_max.extend_from_slice(&u64::MAX.to_be_bytes());
    let empty_masked_close: [u8; 6] = [0x88, 0x80, 0x01, 0x02, 0x03, 0x04];
    let mut concat = short_unmasked.to_vec();
    concat.extend_from_slice(&short_masked);
    concat.extend_from_slice(&empty_masked_close);

    let seeds: [&[u8]; 8] = [
        &short_masked,
        &short_unmasked,
        ext16.as_slice(),
        ext64_ok.as_slice(),
        ext64_over.as_slice(),
        ext64_max.as_slice(),
        &empty_masked_close,
        concat.as_slice(),
    ];

    let mut rng = XorShift64::new(0x6EEF_0001_6455_0001);
    for _ in 0..ITERS {
        let raw = rng.mutate(&seeds, 512);
        let mut bm = BytesMut::from(raw.as_slice());
        for _ in 0..16 {
            let prev_len = bm.len();
            match try_parse_ws_frame(&mut bm) {
                Ok(Some(_)) => assert!(bm.len() < prev_len),
                Ok(None) | Err(_) => break,
            }
        }
    }
}

#[test]
fn fuzz_geek_ui_ws_headers_and_same_origin() {
    let hdr_seeds: [&[u8]; 5] = [
        b"Host: 127.0.0.1:18086\r\nOrigin: http://127.0.0.1:18086\r\nSec-WebSocket-Key: abc==\r\nX-XH-Geek-Handoff: deadbeef",
        b"Host: [::1]:18086\r\nReferer: http://[::1]:18086/app\r\nOrigin: http://[::1]:18086",
        b"Origin: https://evil.example\r\nOrigin: http://127.0.0.1:18086",
        b"Sec-WebSocket-Key: one\r\nSec-WebSocket-Key: two\r\nno-colon-line",
        b"X-XH-Geek-Handoff: a\r\nX-XH-Geek-Handoff: b\r\nReferer: null",
    ];
    let origin_seeds: [&[u8]; 12] = [
        b"",
        b"null",
        b"NULL",
        b"http://127.0.0.1:18086",
        b"https://localhost:443/path",
        b"http://[::1]:18086/foo",
        b"http://[::1",
        b"http://[::1]junk",
        b"http://127.0.0.1:99999",
        b"http://user:pass@127.0.0.1:18086",
        b"ftp://127.0.0.1:18086",
        b"http://192.168.1.10:18086?evil=1",
    ];
    let host_seeds: [&[u8]; 5] = [
        b"127.0.0.1:18086",
        b"localhost:80",
        b"[::1]:18086",
        b"192.168.1.10:18086",
        b"",
    ];
    let ports: [u16; 5] = [0, 80, 443, 18086, u16::MAX];

    let mut rng = XorShift64::new(0x6EEF_0002_1808_6002);
    for i in 0..ITERS {
        let hraw = rng.mutate(&hdr_seeds, 320);
        let hstr = String::from_utf8_lossy(&hraw);
        let _ = parse_ws_headers(hstr.lines());

        let mut map = HeaderMap::new();
        let o_raw = rng.mutate(&origin_seeds, 128);
        let h_raw = rng.mutate(&host_seeds, 96);
        let hv_opt = if i % 8 == 0 {
            HeaderValue::from_bytes(&o_raw).ok()
        } else {
            let s = String::from_utf8_lossy(&o_raw);
            HeaderValue::from_str(&s).ok()
        };
        if let Some(hv) = hv_opt {
            if i % 3 == 0 {
                map.insert(REFERER, hv);
            } else {
                map.insert(ORIGIN, hv);
            }
        }
        if let Ok(hv) = HeaderValue::from_bytes(&h_raw) {
            map.insert(HOST, hv);
        }
        let port = ports[rng.next_usize(ports.len())];
        let _ = geek_same_origin_ok(&map, port);
    }
}
