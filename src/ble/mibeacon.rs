//! Thin adapter re-exporting `mesh_core::mibeacon` and mapping EID updates to `LinkVal`.

use crate::integrations::unihome_link::LinkVal;
pub use mesh_core::mibeacon::{
    decrypt_mibeacon_frame, decrypt_mibeacon_ref_with_cipher, expand_legacy_beaconkey,
    extract_fe95_dedup_fields, extract_mibeacon_full_counter_ref, is_placeholder_beaconkey,
    mac_le_to_u64, parse_beaconkey_hex, parse_mac_le, parse_mac_u64, parse_mibeacon,
    parse_mibeacon_objects, parse_mibeacon_objects_ref, parse_mibeacon_ref, MiBeaconFrame,
    MiBeaconReplayWindow,
};

/// Map decoded MiBeacon EID TLV objects into `(SENSOR_SIID=90, piid, LinkVal)` tuples.
pub fn decode_mibeacon_eid_to_props(eid: u16, edata: &[u8]) -> Vec<(u32, u32, LinkVal)> {
    mesh_core::mibeacon::decode_mibeacon_eid_to_props(eid, edata)
        .into_iter()
        .map(|(s, p, v)| (s, p, LinkVal::from(v)))
        .collect()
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
}
