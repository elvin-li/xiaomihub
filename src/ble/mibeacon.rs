//! Thin adapter re-exporting `mesh_core::mibeacon` and mapping EID updates to `LinkVal`.

use crate::integrations::unihome_link::LinkVal;
#[cfg(test)]
use crate::integrations::unihome_link::{
    PIID_ACTION, PIID_HUMIDITY, PIID_NO_MOTION_SECONDS, PIID_OCCUPANCY, PIID_TEMPERATURE,
    SENSOR_SIID,
};
pub use mesh_core::mibeacon::{
    decrypt_mibeacon_frame, decrypt_mibeacon_ref_with_cipher, expand_legacy_beaconkey,
    extract_fe95_dedup_fields, extract_mibeacon_full_counter_ref, is_mibeacon_event_eid,
    is_placeholder_beaconkey, is_valid_empty_mibeacon_eid, is_zero_payload_event_eid,
    mac_le_to_u64, parse_beaconkey_hex, parse_mac_le, parse_mac_u64, parse_mibeacon,
    parse_mibeacon_objects, parse_mibeacon_objects_ref, parse_mibeacon_ref, MiBeaconFrame,
    MiBeaconReplayEntry, MiBeaconReplaySnapshot, MiBeaconReplayWindow,
};

/// Parse TLV objects from decrypted MiBeacon payload, preserving valid zero-length
/// event/status TLVs across v2–v5 while truncating `00 00 00` zero-padding.
pub fn parse_live_mibeacon_objects_ref(pt: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    for (eid, edata) in parse_mibeacon_objects_ref(pt, false) {
        if eid == 0 && edata.is_empty() {
            break;
        }
        out.push((eid, edata));
    }
    out
}

/// Map decoded MiBeacon EID TLV objects into `(SENSOR_SIID=90, piid, LinkVal)` tuples
/// via the unified zero-panic `mesh_core::mibeacon` decoder.
pub fn decode_mibeacon_eid_to_props(eid: u16, edata: &[u8]) -> Vec<(u32, u32, LinkVal)> {
    #[cfg(test)]
    EID_DECODE_CALLS.with(|calls| calls.set(calls.get() + 1));
    mesh_core::mibeacon::decode_mibeacon_eid_to_props(eid, edata)
        .into_iter()
        .map(|(s, p, v)| (s, p, LinkVal::from(v)))
        .collect()
}

#[cfg(test)]
thread_local! {
    static EID_DECODE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default)]
pub(crate) struct MiBeaconEidViews {
    pub(crate) bus: Vec<(u32, u32, LinkVal)>,
    pub(crate) link: Vec<(u32, u32, LinkVal)>,
}

/// Decode one EID once and derive both the synthetic bus properties and UniHome's raw/mapped
/// view. The common mapped path previously called the mesh-core decoder separately for each view.
pub(crate) fn decode_mibeacon_eid_views(
    eid: u16,
    edata: &[u8],
    include_bus: bool,
) -> MiBeaconEidViews {
    if eid == 0 {
        return MiBeaconEidViews::default();
    }
    let raw_link = matches!(eid, 0x484F | 0x4850 | 0x5412 | 0x5413);
    let zero_event = is_zero_payload_event_eid(eid);
    let mapped = if include_bus || (!raw_link && !zero_event) {
        decode_mibeacon_eid_to_props(eid, edata)
    } else {
        Vec::new()
    };
    let bus = if include_bus {
        mapped.clone()
    } else {
        Vec::new()
    };
    let link = if raw_link {
        if edata.is_empty() {
            Vec::new()
        } else {
            vec![(0, eid as u32, LinkVal::Str(hex::encode(edata)))]
        }
    } else if zero_event {
        let hex_s = if edata.is_empty() {
            "00".to_string()
        } else {
            hex::encode(edata)
        };
        vec![(0, eid as u32, LinkVal::Str(hex_s))]
    } else if !mapped.is_empty() {
        mapped
    } else if !edata.is_empty() {
        vec![(0, eid as u32, LinkVal::Str(hex::encode(edata)))]
    } else {
        Vec::new()
    };
    MiBeaconEidViews { bus, link }
}

/// Map a MiBeacon EID TLV object for UniHome Link:
/// - Known `SENSOR_SIID=90` readings keep their mapped form.
/// - EIDs with richer UniHome `objects.py` mappings (`0x484F`, `0x4850`, `0x5412`, `0x5413`),
///   zero-payload button/doorbell/reset event EIDs (`is_zero_payload_event_eid`), and any EID not
///   handled by `mesh_core` are passed through as raw `(0, eid, hex)`.
/// - Zero-length authenticated event TLVs (button/reset/doorbell) emit `"00"` so UniHome's
///   `_decode_siid0` (which requires non-empty bytes) decodes them.
pub fn decode_mibeacon_eid_for_link(eid: u16, edata: &[u8]) -> Vec<(u32, u32, LinkVal)> {
    decode_mibeacon_eid_views(eid, edata, false).link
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
        assert!(is_valid_empty_mibeacon_eid(0x560C));
    }

    #[test]
    fn shared_bus_and_link_views_decode_each_eid_once() {
        EID_DECODE_CALLS.with(|calls| calls.set(0));
        let views = decode_mibeacon_eid_views(0x100A, &[90], true);
        assert_eq!(
            views.bus,
            vec![(SENSOR_SIID, crate::integrations::unihome_link::PIID_BATTERY, LinkVal::Int(90))]
        );
        assert_eq!(views.link, views.bus);
        EID_DECODE_CALLS.with(|calls| assert_eq!(calls.get(), 1));

        EID_DECODE_CALLS.with(|calls| calls.set(0));
        let raw = decode_mibeacon_eid_views(0x5413, &[1], true);
        assert_eq!(raw.link, vec![(0, 0x5413, LinkVal::Str("01".into()))]);
        EID_DECODE_CALLS.with(|calls| assert_eq!(calls.get(), 1));
    }

    #[test]
    fn zero_len_ks2bb_buttons_decode_to_action_props_and_truncate_padding() {
        for (eid, expected) in [(0x560Cu16, "single"), (0x560D, "double"), (0x560E, "long")] {
            assert_eq!(
                decode_mibeacon_eid_to_props(eid, &[]),
                vec![(SENSOR_SIID, PIID_ACTION, LinkVal::Str(expected.into()))]
            );
            assert_eq!(
                decode_mibeacon_eid_for_link(eid, &[]),
                vec![(0, eid as u32, LinkVal::Str("00".into()))]
            );
        }
        let padded = [0x0C, 0x56, 0x00, 0x00, 0x00, 0x00, 0x0A, 0x10, 0x01, 0x50];
        assert_eq!(
            parse_live_mibeacon_objects_ref(&padded),
            vec![(0x560C, &[][..])]
        );
    }
}
