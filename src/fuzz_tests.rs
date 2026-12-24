//! Deterministic, zero-dependency `xorshift64` PRNG malformed-input fuzz unit tests
//! across the native gateway's wire, storage, discovery, and automation parsers.

use crate::ble::linux_hci::parse_hci_le_adv_packet;
use crate::cloud_ot::{
    decode_miio_udp_packet, decode_ots_frame, encode_miio_udp_packet, encode_ots_frame,
    encode_otu_hello, parse_key16, OTS_MSG_KPLV, OTS_MSG_LOGIN, OTS_MSG_RPC_UP, OTS_MSG_SYNC,
};
use crate::integrations::unihome_link::{
    dec_uvarint, decode_frame_inner, decode_value, derive_session_mac_keys, encode_frame,
    strip_frame_length, try_decode_frame, try_decode_raw_frame, unwrap_auth_frame, wrap_auth_frame,
    LinkVal, FT_AUTH, FT_GET, FT_HELLO, FT_PING, FT_PROPS, FT_SUB, LINK_VERSION, MAC_DIR_C2S,
    MAC_DIR_S2C, MAC_OVERHEAD, MAX_FRAME, NONCE_LEN, PRE_AUTH_MAX_FRAME,
};
use crate::mdns::{
    build_mdns_announce, build_ptr_query, encode_profile_txt, pack_ot_beacon, parse_mdns_packet,
    parse_ot_beacon, parse_txt_records, CentralProfile, ROLE_PRIMARY,
};
use crate::primary::automation::{
    decode_jsonz, eval_in_time_range, eval_number_logic, load_graphs_from_dir_report,
    AutomationEngine, AutomationGraph, MAX_JSONZ_BYTES,
};
use flate2::{write::DeflateEncoder, Compression};
use serde_json::Value;
use std::io::Write;
use std::net::Ipv4Addr;

const ITERS: usize = 10_000;

const EDGE_BYTES: [u8; 20] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x0D, 0x10, 0x11, 0x16, 0x20, 0x3E, 0x3F, 0x40, 0x7E, 0x7F,
    0x80, 0x95, 0xC0, 0xFE, 0xFF,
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

fn pack_jsonz(plain: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(plain).unwrap();
    let defl = enc.finish().unwrap();
    let mut out = (plain.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(&defl);
    out
}

#[test]
fn fuzz_automation_jsonz_decoder_and_graph_loader() {
    let graph_a = br#"{"id":"g1","nodes":[
        {"id":"p","type":"property","props":{"did":"1001","siid":2,"piid":1},"outputs":{"output":["l.in"]}},
        {"id":"l","type":"legacyNumberLogic","props":{"operator":"eq","v1":1},"outputs":{"next":["r.in"]}},
        {"id":"r","type":"legacyRPC","props":{"method":"noop"}}
    ]}"#;
    let graph_b = br#"{"id":"g2","nodes":[
        {"id":"h","type":"hyperLinkTarget","props":{"signature":"sig"},"outputs":{"next":["t.in"]}},
        {"id":"t","type":"inTimeRange","props":{"offset":-480,"w":[0,1,2,3,4,5,6],"start":{"h":0,"m":0,"s":0},"end":{"h":23,"m":59,"s":59}},"outputs":{"output":["d.in"]}},
        {"id":"d","type":"delay","props":{"ms":5000},"outputs":{"next":["c.in"]}},
        {"id":"c","type":"condition","outputs":{"met":["r.in"]}},
        {"id":"r","type":"legacyRPC","props":{"method":"ok"}}
    ]}"#;
    let z_a = pack_jsonz(graph_a);
    let z_b = pack_jsonz(graph_b);
    let mut z_huge_hdr = ((MAX_JSONZ_BYTES as u32) + 1).to_le_bytes().to_vec();
    z_huge_hdr.extend_from_slice(&[0x03, 0x00]);
    let mut z_u32_max = u32::MAX.to_le_bytes().to_vec();
    z_u32_max.extend_from_slice(&[0xFF, 0xFF]);

    let jsonz_seeds: [&[u8]; 6] = [
        z_a.as_slice(),
        z_b.as_slice(),
        z_huge_hdr.as_slice(),
        z_u32_max.as_slice(),
        b"",
        &[0x00, 0x00, 0x00, 0x00, 0x03, 0x00],
    ];
    let deep_nested = "[".repeat(160) + &"]".repeat(160);
    let graph_seeds: [&[u8]; 6] = [
        graph_a.as_slice(),
        graph_b.as_slice(),
        deep_nested.as_bytes(),
        br#"{"id":"x","nodes":[{"id":"n","type":"duration","props":{"delay":1e30}}]}"#,
        br#"{"id":"","nodes":[]}"#,
        b"{}",
    ];

    let mut rng = XorShift64::new(0xA070_2026_0001_0001);
    for i in 0..ITERS {
        let mut raw = rng.mutate(&jsonz_seeds, 512);
        if i % 64 == 0 && raw.len() >= 4 {
            let claimed = match (i / 64) % 4 {
                0 => 0u32,
                1 => MAX_JSONZ_BYTES as u32,
                2 => (MAX_JSONZ_BYTES as u32).saturating_add(1),
                _ => u32::MAX,
            };
            raw[..4].copy_from_slice(&claimed.to_le_bytes());
        }
        if let Ok(plain) = decode_jsonz(&raw) {
            if let Ok(g) = serde_json::from_slice::<AutomationGraph>(&plain) {
                let eng = AutomationEngine::new(vec![g]);
                let _ = eng.on_property_change("1001", 2, 1, &Value::Bool(true), 1_700_000_000);
            }
        }
    }

    for i in 0..ITERS {
        let raw = rng.mutate(&graph_seeds, 512);
        if let Ok(g) = serde_json::from_slice::<AutomationGraph>(&raw) {
            let eng = AutomationEngine::new(vec![g]);
            let now = match i % 4 {
                0 => i64::MIN,
                1 => i64::MAX,
                2 => 0,
                _ => 1_700_000_000,
            };
            let _ = eng.on_property_change("1001", 2, 1, &Value::Bool(i % 2 == 0), now);
            let _ = eng.on_hyperlink("sig", now);
            let _ = eng.poll_due(now);
        }
        if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
            let _ = eval_number_logic(&v, &v);
            let _ = eval_in_time_range(&v, i as i64);
        }
    }

    let dir = std::env::temp_dir().join(format!("xh_fuzz_auto_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _ = std::fs::write(dir.join("valid.jsonz"), &z_a);
    let _ = std::fs::write(dir.join("short.jsonz"), b"ab");
    let _ = std::fs::write(dir.join("bad_deflate.jsonz"), &z_u32_max);
    let _ = std::fs::write(dir.join("bad.json"), b"{not-json");
    let _ = std::fs::write(dir.join("deep.json"), deep_nested.as_bytes());
    let _ = std::fs::write(dir.join("non_utf8.json"), [0xFF, 0xFE, 0xFD]);
    let rep = load_graphs_from_dir_report(&dir);
    assert_eq!(rep.graphs.len(), 1);
    assert!(rep.error_count >= 5);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fuzz_unihome_link_frame_decode_and_auth_unwrap() {
    let key = b"unihome-fuzz-key-0123456789abcdef";
    let cnonce = [0x11u8; NONCE_LEN];
    let snonce = [0x22u8; NONCE_LEN];
    let (c2s_key, s2c_key) = derive_session_mac_keys(key, &cnonce, &snonce);

    let f_hello = encode_frame(
        FT_HELLO,
        0,
        Some(&LinkVal::List(vec![
            LinkVal::Int(LINK_VERSION as i64),
            LinkVal::Str("fuzz".into()),
            LinkVal::Bytes(cnonce.to_vec()),
        ])),
    )
    .unwrap();
    let f_auth = encode_frame(
        FT_AUTH,
        1,
        Some(&LinkVal::List(vec![LinkVal::Bytes(vec![0xAA; 32])])),
    )
    .unwrap();
    let f_props = encode_frame(
        FT_PROPS,
        2,
        Some(&LinkVal::Map(vec![
            ("i".into(), LinkVal::Int(-42)),
            ("fix".into(), LinkVal::Int(7)),
            ("f".into(), LinkVal::Float(12.5)),
            ("b".into(), LinkVal::Bool(true)),
            ("n".into(), LinkVal::Null),
            ("s".into(), LinkVal::Str("ok".into())),
            ("raw".into(), LinkVal::Bytes(vec![1, 2, 3])),
            ("l".into(), LinkVal::List(vec![LinkVal::Bool(false)])),
        ])),
    )
    .unwrap();
    let f_get = encode_frame(FT_GET, 3, Some(&LinkVal::List(vec![LinkVal::Int(0)]))).unwrap();
    let f_sub = encode_frame(FT_SUB, 4, None).unwrap();
    let f_ping = encode_frame(FT_PING, 5, None).unwrap();

    let inner_ping = strip_frame_length(&f_ping).unwrap();
    let inner_props = strip_frame_length(&f_props).unwrap();
    let wrapped_c2s = wrap_auth_frame(&c2s_key, MAC_DIR_C2S, 1, inner_ping).unwrap();
    let wrapped_s2c = wrap_auth_frame(&s2c_key, MAC_DIR_S2C, 2, inner_props).unwrap();
    let auth_payload_c2s = strip_frame_length(&wrapped_c2s).unwrap().to_vec();
    let auth_payload_s2c = strip_frame_length(&wrapped_s2c).unwrap().to_vec();
    let varint_overflow = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    let varint_cont = [0x80u8; 10];

    let frame_seeds: [&[u8]; 10] = [
        f_hello.as_slice(),
        f_auth.as_slice(),
        f_props.as_slice(),
        f_get.as_slice(),
        f_sub.as_slice(),
        f_ping.as_slice(),
        wrapped_c2s.as_slice(),
        wrapped_s2c.as_slice(),
        &varint_overflow,
        &varint_cont,
    ];
    let inner_seeds: [&[u8]; 4] = [inner_ping, inner_props, b"", &[0x05, 0x80, 0x80]];
    let auth_seeds: [&[u8]; 3] = [
        auth_payload_c2s.as_slice(),
        auth_payload_s2c.as_slice(),
        &[MAC_DIR_C2S; 42],
    ];

    let mut rng = XorShift64::new(0x1145_1419_1981_0002);
    for i in 0..ITERS {
        let buf = rng.mutate(&frame_seeds, 512);
        let max_len = if i % 2 == 0 {
            PRE_AUTH_MAX_FRAME
        } else {
            MAX_FRAME
        };
        let _ = try_decode_frame(&buf, max_len);
        let _ = try_decode_raw_frame(&buf, MAX_FRAME + MAC_OVERHEAD);
        let _ = strip_frame_length(&buf);
        let _ = dec_uvarint(&buf, 0, buf.len());
        let _ = decode_value(&buf, 0, 0, buf.len());

        let inner = rng.mutate(&inner_seeds, 256);
        let _ = decode_frame_inner(&inner);

        let ap = rng.mutate(&auth_seeds, 256);
        let (k, dir, last_seq) = match i % 3 {
            0 => (&c2s_key, MAC_DIR_C2S, 0u64),
            1 => (&s2c_key, MAC_DIR_S2C, 1u64),
            _ => (&c2s_key, MAC_DIR_S2C, u64::MAX),
        };
        let _ = unwrap_auth_frame(k, dir, last_seq, &ap);
    }

    // Tampered valid auth payload must always be rejected
    let mut tampered = auth_payload_c2s.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    assert!(unwrap_auth_frame(&c2s_key, MAC_DIR_C2S, 0, &tampered).is_err());
    assert!(unwrap_auth_frame(&c2s_key, MAC_DIR_C2S, 1, &auth_payload_c2s).is_err());
}

#[test]
fn fuzz_mdns_packet_and_beacon_parsers() {
    let prof = CentralProfile {
        ver: 1,
        online: 1,
        bit0: 0,
        did: 200_000_001,
        mid: [1, 2, 3, 4, 5, 6, 7, 8],
        priority: [192, 0, 0],
        role: ROLE_PRIMARY,
        link_type: 0,
        signed_b21: -5,
        flags_b22: 2,
    };
    let txt = encode_profile_txt(&prof);
    let announce = build_mdns_announce(
        "xiaomi-gateway-hub1-0001",
        "MiWiFi-RD08-0000",
        Ipv4Addr::new(10, 0, 0, 2),
        18883,
        &txt,
        120,
    );
    let query = build_ptr_query("_miot-central._tcp.local.");
    let ptr_loop: [u8; 18] = [
        0x00, 0x00, 0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00,
        0x0C, 0x00, 0x01,
    ];
    let mut query_ka = announce.clone();
    query_ka[2] = 0x00;
    let huge_counts: [u8; 12] = [
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    let beacon = pack_ot_beacon(&prof, 18883);
    let bad_tlv: [u8; 6] = [0x01, 0x00, 0x03, 0x10, 0xFF, 0x00];
    let b64 = prof.to_b64();

    let mdns_seeds: [&[u8]; 5] = [
        announce.as_slice(),
        query.as_slice(),
        &ptr_loop,
        query_ka.as_slice(),
        &huge_counts,
    ];
    let beacon_seeds: [&[u8]; 4] = [
        beacon.as_slice(),
        &bad_tlv,
        &[0x01, 0xFF, 0xFF, 0x10, 0x17],
        b"",
    ];
    let txt_seeds: [&[u8]; 3] = [txt.as_slice(), &[0xFF, b'a', b'=', b'b'], &[0x00]];
    let b64_seeds: [&[u8]; 3] = [b64.as_bytes(), b"====", b""];

    let mut rng = XorShift64::new(0x0D05_5353_5353_0003);
    for _ in 0..ITERS {
        let pkt = rng.mutate(&mdns_seeds, 512);
        let _ = parse_mdns_packet(&pkt);

        let bcn = rng.mutate(&beacon_seeds, 128);
        let _ = parse_ot_beacon(&bcn);
        let _ = CentralProfile::unpack(&bcn);

        let t = rng.mutate(&txt_seeds, 256);
        let _ = parse_txt_records(&t);

        let s = rng.mutate(&b64_seeds, 160);
        let lossy = String::from_utf8_lossy(&s);
        let _ = CentralProfile::from_b64(&lossy);
    }
}

#[test]
fn fuzz_cloud_ot_miio_udp_and_ots_decoders() {
    let token = *b"0123456789abcdef";
    let miio_pkt = encode_miio_udp_packet(
        200_000_002,
        1_700_000_000,
        &token,
        br#"{"id":7,"method":"miIO.info","params":[]}"#,
    )
    .unwrap();
    let hello = encode_otu_hello();
    let mut len_edge_31 = hello;
    len_edge_31[2..4].copy_from_slice(&31u16.to_be_bytes());
    let mut len_edge_max = hello;
    len_edge_max[2..4].copy_from_slice(&u16::MAX.to_be_bytes());
    let mut len_edge_48 = vec![0x21, 0x31, 0x00, 0x30];
    len_edge_48.resize(48, 0xAA);

    let ots_login = encode_ots_frame(1, OTS_MSG_LOGIN, b"\x04demo").unwrap();
    let ots_kplv = encode_ots_frame(2, OTS_MSG_KPLV, &[]).unwrap();
    let ots_sync = encode_ots_frame(3, OTS_MSG_SYNC, &[0u8; 16]).unwrap();
    let ots_rpc = encode_ots_frame(4, OTS_MSG_RPC_UP, br#"{"id":1,"method":"m"}"#).unwrap();
    let ots_huge: [u8; 8] = [0x01, 0x00, 0x01, 0x00, 0x00, 0x06, 0xFF, 0xFF];

    let miio_seeds: [&[u8]; 5] = [
        miio_pkt.as_slice(),
        &hello,
        &len_edge_31,
        &len_edge_max,
        len_edge_48.as_slice(),
    ];
    let ots_seeds: [&[u8]; 6] = [
        ots_login.as_slice(),
        ots_kplv.as_slice(),
        ots_sync.as_slice(),
        ots_rpc.as_slice(),
        &ots_huge,
        b"",
    ];
    let key_seeds: [&[u8]; 4] = [
        b"30313233343536373839616263646566",
        b"0123456789abcdef",
        b"zzzz",
        b"",
    ];

    let mut rng = XorShift64::new(0x2131_0750_0000_0004);
    for _ in 0..ITERS {
        let miio_raw = rng.mutate(&miio_seeds, 256);
        let _ = decode_miio_udp_packet(&miio_raw, &token);

        let ots_raw = rng.mutate(&ots_seeds, 256);
        let _ = decode_ots_frame(&ots_raw);

        let key_raw = rng.mutate(&key_seeds, 64);
        let lossy = String::from_utf8_lossy(&key_raw);
        let _ = parse_key16(&lossy);
    }
}

#[test]
fn fuzz_ble_linux_hci_adv_parser() {
    let ad_legacy = [
        0x02, 0x01, 0x06, 0x07, 0x16, 0x95, 0xFE, 0x58, 0x50, 0x5B, 0x05, 0x03, 0x09, b'X', b'H',
    ];
    let mut legacy = vec![
        0x04,
        0x3E,
        (11 + ad_legacy.len() + 1) as u8,
        0x02,
        0x01,
        0x00,
        0x01,
    ];
    legacy.extend_from_slice(&[0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
    legacy.push(ad_legacy.len() as u8);
    legacy.extend_from_slice(&ad_legacy);
    legacy.push((-58i8) as u8);

    let ad_ext = [
        0x0C, 0x16, 0x28, 0x18, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 0x03, 0x2A, 0x01, 0x02, 0x03, 0x2B,
        0x01, 0x02, 0x03, 0x03, 0x95, 0xFE,
    ];
    let mut ext = vec![0x04, 0x3E, (26 + ad_ext.len()) as u8, 0x0D, 0x01];
    ext.extend_from_slice(&[0x00, 0x00, 0x01]);
    ext.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    ext.extend_from_slice(&[
        0x01,
        0x00,
        0xFF,
        0x7F,
        (-62i8) as u8,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    ext.push(ad_ext.len() as u8);
    ext.extend_from_slice(&ad_ext);

    let zero_plen: [u8; 5] = [0x04, 0x3E, 0x00, 0x02, 0x01];
    let max_legacy: [u8; 14] = [
        0x04, 0x3E, 0xFF, 0x02, 0xFF, 0x00, 0x01, 1, 2, 3, 4, 5, 6, 0xFF,
    ];
    let max_ext: [u8; 29] = [
        0x04, 0x3E, 0xFF, 0x0D, 0xFF, 0, 0, 1, 1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0xFF,
    ];

    let seeds: [&[u8]; 5] = [
        legacy.as_slice(),
        ext.as_slice(),
        &zero_plen,
        &max_legacy,
        &max_ext,
    ];

    let mut rng = XorShift64::new(0x043E_B1E0_0000_0005);
    for _ in 0..ITERS {
        let pkt = rng.mutate(&seeds, 280);
        let _ = parse_hci_le_adv_packet(&pkt);
    }
}
