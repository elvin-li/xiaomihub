//! Thin adapter re-exporting `mesh_core::mibeacon` and mapping EID updates to `LinkVal`.

use crate::integrations::unihome_link::{
    LinkVal, PIID_HUMIDITY, PIID_NO_MOTION_SECONDS, PIID_OCCUPANCY, PIID_TEMPERATURE, SENSOR_SIID,
};
pub use mesh_core::mibeacon::{
    decrypt_mibeacon_frame, decrypt_mibeacon_ref_with_cipher, expand_legacy_beaconkey,
    extract_fe95_dedup_fields, extract_mibeacon_full_counter_ref, is_placeholder_beaconkey,
    mac_le_to_u64, parse_beaconkey_hex, parse_mac_le, parse_mac_u64, parse_mibeacon,
    parse_mibeacon_objects, parse_mibeacon_objects_ref, parse_mibeacon_ref, MiBeaconFrame,
    MiBeaconReplayWindow,
};

fn decode_uint_le_strict(edata: &[u8]) -> Option<u32> {
    match edata.len() {
        1 => Some(edata[0] as u32),
        2 => Some(u16::from_le_bytes([edata[0], edata[1]]) as u32),
        4 => Some(u32::from_le_bytes([edata[0], edata[1], edata[2], edata[3]])),
        _ => None,
    }
}

/// Returns `true` for legacy MiBeacon or MIoT Spec v2 BLE event EIDs (must push live, never cache).
pub fn is_mibeacon_event_eid(eid: u32) -> bool {
    matches!(
        eid,
        0x0003 | 0x0006 | 0x0007 | 0x000B | 0x000F | 0x0010 | 0x1001 | 0x3003
    ) || ((0x4800..=0x7FFF).contains(&eid) && (eid & 0x0200) != 0)
}

fn is_zero_payload_event_eid(eid: u16) -> bool {
    matches!(
        eid,
        0x4A0C..=0x4A0E
            | 0x4E0C..=0x4E0E
            | 0x560C..=0x560E
            | 0x4E01
            | 0x4E02
            | 0x4A1C
            | 0x561C
            | 0x5606
            | 0x5A06
            | 0x5E06
    )
}

/// Map decoded MiBeacon EID TLV objects into `(SENSOR_SIID=90, piid, LinkVal)` tuples.
pub fn decode_mibeacon_eid_to_props(eid: u16, edata: &[u8]) -> Vec<(u32, u32, LinkVal)> {
    let mut out: Vec<(u32, u32, LinkVal)> = mesh_core::mibeacon::decode_mibeacon_eid_to_props(eid, edata)
        .into_iter()
        .map(|(s, p, v)| (s, p, LinkVal::from(v)))
        .collect();
    if !out.is_empty() {
        return out;
    }
    let n = edata.len();
    match eid {
        0x5C01 if n >= 4 => {
            let v = f32::from_le_bytes(edata[..4].try_into().unwrap()) as f64;
            if v.is_finite() && (-60.0..=125.0).contains(&v) {
                out.push((SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float((v * 10.0).round() / 10.0)));
            }
        }
        0x5C02 if n == 1 || n >= 4 => {
            let v = if n == 1 {
                edata[0] as f64
            } else {
                f32::from_le_bytes(edata[..4].try_into().unwrap()) as f64
            };
            if v.is_finite() && (0.0..=100.0).contains(&v) {
                out.push((SENSOR_SIID, PIID_HUMIDITY, LinkVal::Float((v * 10.0).round() / 10.0)));
            }
        }
        0x484F => {
            if let Some(mins) = decode_uint_le_strict(edata) {
                if mins <= 100_000 {
                    out.push((SENSOR_SIID, PIID_NO_MOTION_SECONDS, LinkVal::Int((mins * 60) as i64)));
                    if mins > 0 {
                        out.push((SENSOR_SIID, PIID_OCCUPANCY, LinkVal::Bool(false)));
                    }
                }
            }
        }
        0x4850 => {
            if let Some(mins) = decode_uint_le_strict(edata) {
                if mins > 0 && mins <= 100_000 {
                    out.push((SENSOR_SIID, PIID_OCCUPANCY, LinkVal::Bool(true)));
                }
            }
        }
        _ => {}
    }
    out
}

/// Map a MiBeacon EID TLV object for UniHome Link:
/// - Known `SENSOR_SIID=90` readings keep their mapped form.
/// - EIDs with richer UniHome `objects.py` mappings (`0x484F`, `0x4850`, `0x5412`, `0x5413`)
///   and any EID not handled by `mesh_core` are passed through as raw `(0, eid, hex)`.
/// - Zero-length authenticated event TLVs (button/reset/doorbell) emit `"00"` so UniHome's
///   `_decode_siid0` (which requires non-empty bytes) decodes them.
pub fn decode_mibeacon_eid_for_link(eid: u16, edata: &[u8]) -> Vec<(u32, u32, LinkVal)> {
    if eid == 0 {
        return Vec::new();
    }
    if matches!(eid, 0x484F | 0x4850 | 0x5412 | 0x5413) {
        return if edata.is_empty() {
            Vec::new()
        } else {
            vec![(0, eid as u32, LinkVal::Str(hex::encode(edata)))]
        };
    }
    let mapped = decode_mibeacon_eid_to_props(eid, edata);
    if !mapped.is_empty() {
        return mapped;
    }
    if !edata.is_empty() {
        vec![(0, eid as u32, LinkVal::Str(hex::encode(edata)))]
    } else if is_zero_payload_event_eid(eid) {
        vec![(0, eid as u32, LinkVal::Str("00".to_string()))]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aes128_ccm_encrypt;

    #[test]
    fn parse_decrypt_and_map_mibeacon_v5_to_link_val() {
        let key: [u8; 16] = [0x11; 16];
        let mac_le = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        let pdid = 0x0AA1u16;
        let fctrl = 0x5878u16; // version 5 (bits 12..15 = 5), encrypted | mac | cap | object
        let obj = vec![0x0A, 0x10, 0x01, 0x5A]; // EID 0x100A battery=90
        let mut nonce = Vec::new();
        nonce.extend_from_slice(&mac_le);
        nonce.extend_from_slice(&pdid.to_le_bytes());
        nonce.push(7);
        nonce.extend_from_slice(&[0x01, 0x00, 0x00]);
        let (ct, tag) = aes128_ccm_encrypt(&key, &nonce, &[0x11], &obj, 4).unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(&fctrl.to_le_bytes());
        raw.extend_from_slice(&pdid.to_le_bytes());
        raw.push(7);
        raw.extend_from_slice(&mac_le);
        raw.push(0x00); // cap
        raw.extend_from_slice(&ct);
        raw.extend_from_slice(&[0x01, 0x00, 0x00]);
        raw.extend_from_slice(&tag);

        let frame = parse_mibeacon(&raw, None).unwrap();
        let (pt, full_cnt) = decrypt_mibeacon_frame(&frame, &key).unwrap();
        assert_eq!(full_cnt, 0x0000_0107);
        let objs = parse_mibeacon_objects(&pt, true);
        let props = decode_mibeacon_eid_to_props(objs[0].0, &objs[0].1);
        assert_eq!(
            props,
            vec![(
                crate::integrations::unihome_link::SENSOR_SIID,
                crate::integrations::unihome_link::PIID_BATTERY,
                LinkVal::Int(90),
            )]
        );
    }

    #[test]
    fn extended_decoders_and_raw_link_passthrough() {
        let temp_bytes = 23.4f32.to_le_bytes();
        assert_eq!(
            decode_mibeacon_eid_to_props(0x5C01, &temp_bytes),
            vec![(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(23.4))]
        );
        assert_eq!(
            decode_mibeacon_eid_to_props(0x5C02, &[58]),
            vec![(SENSOR_SIID, PIID_HUMIDITY, LinkVal::Float(58.0))]
        );
        let humi_bytes = 62.5f32.to_le_bytes();
        assert_eq!(
            decode_mibeacon_eid_to_props(0x5C02, &humi_bytes),
            vec![(SENSOR_SIID, PIID_HUMIDITY, LinkVal::Float(62.5))]
        );

        assert_eq!(
            decode_mibeacon_eid_to_props(0x484F, &[2]),
            vec![
                (SENSOR_SIID, PIID_NO_MOTION_SECONDS, LinkVal::Int(120)),
                (SENSOR_SIID, PIID_OCCUPANCY, LinkVal::Bool(false)),
            ]
        );
        assert_eq!(
            decode_mibeacon_eid_to_props(0x484F, &[0]),
            vec![(SENSOR_SIID, PIID_NO_MOTION_SECONDS, LinkVal::Int(0))]
        );
        assert_eq!(
            decode_mibeacon_eid_to_props(0x4850, &[5]),
            vec![(SENSOR_SIID, PIID_OCCUPANCY, LinkVal::Bool(true))]
        );
        assert!(decode_mibeacon_eid_to_props(0x4850, &[0]).is_empty());

        // Richer UniHome objects.py mappings pass through raw as (0, eid, hex)
        assert_eq!(
            decode_mibeacon_eid_for_link(0x5413, &[0x01]),
            vec![(0, 0x5413, LinkVal::Str("01".into()))]
        );
        assert_eq!(
            decode_mibeacon_eid_for_link(0x484F, &[0x02]),
            vec![(0, 0x484F, LinkVal::Str("02".into()))]
        );
        assert_eq!(
            decode_mibeacon_eid_for_link(0x4850, &[0x05]),
            vec![(0, 0x4850, LinkVal::Str("05".into()))]
        );
        assert!(decode_mibeacon_eid_for_link(0x5413, &[]).is_empty());

        // Button, custom event, reset passthrough (both 1-byte and 0-byte payloads)
        assert_eq!(
            decode_mibeacon_eid_for_link(0x560C, &[0x01]),
            vec![(0, 0x560C, LinkVal::Str("01".into()))]
        );
        assert_eq!(
            decode_mibeacon_eid_for_link(0x560E, &[]),
            vec![(0, 0x560E, LinkVal::Str("00".into()))]
        );
        assert_eq!(
            decode_mibeacon_eid_for_link(0x5661, &[0x03]),
            vec![(0, 0x5661, LinkVal::Str("03".into()))]
        );
        assert_eq!(
            decode_mibeacon_eid_for_link(0x561C, &[]),
            vec![(0, 0x561C, LinkVal::Str("00".into()))]
        );
        assert!(decode_mibeacon_eid_for_link(0x0000, &[0x01]).is_empty());

        // Event EID classification
        assert!(is_mibeacon_event_eid(0x1001));
        assert!(is_mibeacon_event_eid(0x560C));
        assert!(is_mibeacon_event_eid(0x560E));
        assert!(is_mibeacon_event_eid(0x5661));
        assert!(is_mibeacon_event_eid(0x561C));
        assert!(is_mibeacon_event_eid(0x4A14));
        assert!(is_mibeacon_event_eid(0x4E14));
        assert!(!is_mibeacon_event_eid(0x5413));
        assert!(!is_mibeacon_event_eid(0x484F));
        assert!(!is_mibeacon_event_eid(0x4C1D));
        assert!(!is_mibeacon_event_eid(0x5C01));
    }
}
