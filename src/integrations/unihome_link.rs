//! Byte-exact UniHome Link v1 binary server (`lib/unihome_link.py` & `docs/link-protocol.md v1`).
//!
//! Speaks `[uvarint body_len][u8 ftype][uvarint seq][LinkVal body]` over TCP (`:18089`)
//! and Unix domain socket (`/tmp/xiaomihub/link.sock`) with optional HMAC-SHA256 auth.

use crate::ble::mesh_proxy::{MeshCommandBus, MeshOp};
use crate::bus::MipsBus;
use crate::config::NativeConfig;
use crate::crypto::{hmac_sha256_parts, random_bytes};
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::HubStore;
use crate::util::write_all_timed;
use anyhow::{bail, Result};
use bytes::Bytes;
pub use protocols_core::unihome_link::*;

// ---------------------------------------------------------------------------
// LINK-01: Frame Auth & Feature-Bound Proof (byte-exact with UniHome v0.6.18)
// ---------------------------------------------------------------------------

pub const FEATURE_FRAME_AUTH: u64 = 0x01;
pub const MAC_DIR_C2S: u8 = 0x01;
pub const MAC_DIR_S2C: u8 = 0x02;
pub const CTX_MAC_C2S: &[u8] = b"xhl1-mac-c2s";
pub const CTX_MAC_S2C: &[u8] = b"xhl1-mac-s2c";
pub const MAC_TAG_LEN: usize = 32;
pub const MAC_HDR_LEN: usize = 9; // direction (1B) + uint64 BE seq (8B)
pub const MAC_OVERHEAD: usize = MAC_HDR_LEN + MAC_TAG_LEN; // 41

pub fn link_server_proof_features(key: &[u8], cnonce: &[u8], snonce: &[u8], features: u64) -> [u8; 32] {
    if (features & 0xFFFF_FFFF) == 0 {
        hmac_sha256_parts(key, &[b"xhl1-server", cnonce, snonce])
    } else {
        let fbytes = (features as u32).to_be_bytes();
        hmac_sha256_parts(key, &[b"xhl1-server", cnonce, snonce, &fbytes])
    }
}

pub fn link_client_proof_features(key: &[u8], cnonce: &[u8], snonce: &[u8], features: u64) -> [u8; 32] {
    if (features & 0xFFFF_FFFF) == 0 {
        hmac_sha256_parts(key, &[b"xhl1-client", snonce, cnonce])
    } else {
        let fbytes = (features as u32).to_be_bytes();
        hmac_sha256_parts(key, &[b"xhl1-client", snonce, cnonce, &fbytes])
    }
}

pub fn derive_session_mac_keys(key: &[u8], cnonce: &[u8], snonce: &[u8]) -> ([u8; 32], [u8; 32]) {
    let c2s_key = hmac_sha256_parts(key, &[CTX_MAC_C2S, cnonce, snonce]);
    let s2c_key = hmac_sha256_parts(key, &[CTX_MAC_S2C, snonce, cnonce]);
    (c2s_key, s2c_key)
}

pub fn strip_frame_length(frame: &[u8]) -> Result<&[u8]> {
    let (_, pos) = dec_uvarint(frame, 0, frame.len())?;
    Ok(&frame[pos..])
}

pub fn wrap_auth_frame(key: &[u8; 32], direction: u8, seq: u64, inner: &[u8]) -> Result<Vec<u8>> {
    if direction != MAC_DIR_C2S && direction != MAC_DIR_S2C {
        bail!("bad auth direction");
    }
    if seq == 0 {
        bail!("bad auth seq");
    }
    let payload_len = MAC_HDR_LEN
        .checked_add(inner.len())
        .and_then(|v| v.checked_add(MAC_TAG_LEN))
        .ok_or_else(|| anyhow::anyhow!("auth frame length overflow"))?;
    if payload_len > MAX_FRAME + MAC_OVERHEAD {
        bail!("frame too large");
    }
    let mut hdr = [0u8; MAC_HDR_LEN];
    hdr[0] = direction;
    hdr[1..9].copy_from_slice(&seq.to_be_bytes());
    let tag = hmac_sha256_parts(key, &[&hdr, inner]);

    let mut out = Vec::with_capacity(5 + payload_len);
    enc_uvarint_into(payload_len as u64, &mut out);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(inner);
    out.extend_from_slice(&tag);
    Ok(out)
}

pub fn unwrap_auth_frame<'a>(
    key: &[u8; 32],
    expected_direction: u8,
    last_seq: u64,
    payload: &'a [u8],
) -> Result<(u64, &'a [u8])> {
    if payload.len() < MAC_OVERHEAD + 1 {
        bail!("truncated auth frame");
    }
    if payload[0] != expected_direction {
        bail!("auth direction mismatch");
    }
    let seq = u64::from_be_bytes(payload[1..9].try_into().unwrap());
    if seq <= last_seq {
        bail!("auth replay or out-of-order frame");
    }
    let body_end = payload.len() - MAC_TAG_LEN;
    let inner = &payload[MAC_HDR_LEN..body_end];
    let tag = &payload[body_end..];
    let expected_tag = hmac_sha256_parts(key, &[&payload[..body_end]]);
    if !mesh_core::crypto::ct_eq(tag, &expected_tag) {
        bail!("auth tag mismatch");
    }
    Ok((seq, inner))
}

fn decode_uvarint_streaming(buf: &[u8]) -> Result<Option<(u64, usize)>> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        if i == 9 {
            if b > 0x01 {
                bail!("varint overflow");
            }
            return Ok(Some((val | ((b as u64) << 63), 10)));
        }
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(Some((val, i + 1)));
        }
        shift += 7;
    }
    if buf.len() >= 10 {
        bail!("varint too long");
    }
    Ok(None)
}

pub fn try_decode_raw_frame(buf: &[u8], max_frame: usize) -> Result<Option<(&[u8], usize)>> {
    if buf.is_empty() {
        return Ok(None);
    }
    let Some((len_u, hdr_end)) = decode_uvarint_streaming(buf)? else {
        return Ok(None);
    };
    let len = usize::try_from(len_u).map_err(|_| anyhow::anyhow!("bad frame length"))?;
    if len == 0 || len > max_frame {
        bail!("bad frame length {len}");
    }
    let Some(limit) = hdr_end.checked_add(len) else {
        bail!("frame length overflow");
    };
    if buf.len() < limit {
        return Ok(None);
    }
    Ok(Some((&buf[hdr_end..limit], limit)))
}

pub fn decode_frame_inner(inner: &[u8]) -> Result<(u8, u64, Option<LinkVal>)> {
    if inner.is_empty() {
        bail!("truncated inner frame");
    }
    let ftype = inner[0];
    let (seq, pos) = dec_uvarint(inner, 1, inner.len())?;
    let body = if pos == inner.len() {
        None
    } else {
        let (v, end_pos) = decode_value(inner, pos, 0, inner.len())?;
        if end_pos != inner.len() {
            bail!("trailing bytes after frame value");
        }
        Some(v)
    };
    Ok((ftype, seq, body))
}
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize)]
pub struct LinkDeviceEntry {
    pub r#ref: i64,
    pub did: String,
    pub model: String,
    pub name: String,
    pub protocol: String,
    pub online: bool,
    pub mesh_capable: bool,
    pub writable: bool,
    pub room: String,
    pub urn: String,
    pub pdid: u32,
    pub rssi: Option<i32>,
    #[serde(skip_serializing)]
    pub props: BTreeMap<(u32, u32), LinkVal>,
}

impl LinkDeviceEntry {
    pub fn to_link_record(&self) -> LinkVal {
        let mut extra = Vec::with_capacity(5);
        extra.push(("writable".to_string(), LinkVal::Bool(self.writable)));
        if !self.room.is_empty() {
            extra.push(("room".to_string(), LinkVal::Str(self.room.clone())));
        }
        if !self.urn.is_empty() {
            extra.push(("urn".to_string(), LinkVal::Str(self.urn.clone())));
        }
        if self.pdid > 0 {
            extra.push(("pdid".to_string(), LinkVal::Int(self.pdid as i64)));
        }
        if let Some(r) = self.rssi {
            extra.push(("rssi".to_string(), LinkVal::Int(r as i64)));
        }
        LinkVal::List(vec![
            LinkVal::Int(self.r#ref),
            LinkVal::Str(self.did.clone()),
            LinkVal::Str(self.model.clone()),
            LinkVal::Str(self.name.clone()),
            LinkVal::Str(self.protocol.clone()),
            LinkVal::Bool(self.online),
            LinkVal::Map(extra),
        ])
    }
}

const MAX_LINK_DEVICES: usize = 2048;
const MAX_PROPS_PER_DEVICE: usize = 256;

#[derive(Debug, Default)]
struct LinkTable {
    next_ref: i64,
    devices: Vec<LinkDeviceEntry>,
    by_did: HashMap<String, usize>,
    by_ref: HashMap<i64, usize>,
}

/// Shared UniHome Link v1 state backed by real `HubStore` + live BLE/Mesh updates.
pub struct UniHomeLinkHub {
    table: RwLock<LinkTable>,
    broadcast_tx: broadcast::Sender<Bytes>,
    mesh_bus: RwLock<Option<Arc<MeshCommandBus>>>,
    last_is_primary: AtomicBool,
    pub clients_count: AtomicUsize,
    pub subscribed_count: AtomicUsize,
    pub tx_frames: AtomicU64,
    pub rx_cmds: AtomicU64,
}

impl UniHomeLinkHub {
    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(512);
        Arc::new(Self {
            table: RwLock::new(LinkTable::default()),
            broadcast_tx: tx,
            mesh_bus: RwLock::new(None),
            last_is_primary: AtomicBool::new(false),
            clients_count: AtomicUsize::new(0),
            subscribed_count: AtomicUsize::new(0),
            tx_frames: AtomicU64::new(0),
            rx_cmds: AtomicU64::new(0),
        })
    }

    pub fn attach_mesh_bus(&self, bus: Arc<MeshCommandBus>) {
        *self.mesh_bus.write().unwrap_or_else(|e| e.into_inner()) = Some(bus);
    }

    /// Recompute `writable` capabilities after role transitions and broadcast `FT_DEVICES` to subscribers.
    pub fn sync_role_capabilities(&self, role_state: &HubRoleState) {
        let is_primary = role_state.get() == ROLE_PRIMARY;
        self.last_is_primary.store(is_primary, Ordering::Relaxed);
        let has_subs = self.subscribed_count.load(Ordering::Relaxed) > 0;
        let recs_opt = {
            let mut g = self.table.write().unwrap_or_else(|e| e.into_inner());
            let mut changed = false;
            for d in &mut g.devices {
                let want = d.mesh_capable && is_primary;
                if d.writable != want {
                    d.writable = want;
                    changed = true;
                }
            }
            if changed && has_subs {
                Some(g.devices.iter().map(LinkDeviceEntry::to_link_record).collect::<Vec<_>>())
            } else {
                None
            }
        };
        if let Some(recs) = recs_opt {
            if let Ok(frame) = encode_frame(FT_DEVICES, 0, Some(&LinkVal::List(recs))) {
                self.tx_frames.fetch_add(1, Ordering::Relaxed);
                let _ = self.broadcast_tx.send(Bytes::from(frame));
            }
        }
    }

    pub fn set_device_availability(&self, did: &str, online: bool) {
        if did.is_empty() {
            return;
        }
        let has_subs = self.subscribed_count.load(Ordering::Relaxed) > 0;
        let avail_recs = {
            let mut g = self.table.write().unwrap_or_else(|e| e.into_inner());
            let Some(&idx) = g.by_did.get(did) else {
                return;
            };
            let dev = &mut g.devices[idx];
            if dev.online == online {
                return;
            }
            dev.online = online;
            if has_subs {
                Some(LinkVal::List(vec![LinkVal::List(vec![
                    LinkVal::Int(dev.r#ref),
                    LinkVal::Bool(online),
                ])]))
            } else {
                None
            }
        };
        if let Some(av) = avail_recs {
            if let Ok(frame) = encode_frame(FT_AVAIL, 0, Some(&av)) {
                self.tx_frames.fetch_add(1, Ordering::Relaxed);
                let _ = self.broadcast_tx.send(Bytes::from(frame));
            }
        }
    }

    pub fn publish_mesh_props(&self, did: &str, props: &[(u32, u32, LinkVal)]) {
        if did.is_empty() || props.is_empty() {
            return;
        }
        let is_primary = self.last_is_primary.load(Ordering::Relaxed);
        let has_subs = self.subscribed_count.load(Ordering::Relaxed) > 0;
        let mut updates = Vec::new();
        let mut dev_recs = None;
        let mut avail_recs = None;
        {
            let mut g = self.table.write().unwrap_or_else(|e| e.into_inner());
            let prev_online = g.by_did.get(did).map(|&i| g.devices[i].online).unwrap_or(false);
            let Some((idx, is_new)) = Self::upsert_entry_locked(
                &mut g,
                did,
                "mesh",
                true,
                is_primary,
                true,
                String::new(),
                String::new(),
                0,
                true,
                || ("miot.mesh.dev".into(), did.to_string()),
            ) else {
                return;
            };
            let was_offline = !prev_online;
            let dev_ref;
            {
                let dev = &mut g.devices[idx];
                dev.online = true;
                dev_ref = dev.r#ref;
                for (siid, piid, val) in props {
                    let key = (*siid, *piid);
                    if !dev.props.contains_key(&key) && dev.props.len() >= MAX_PROPS_PER_DEVICE {
                        continue;
                    }
                    let changed = dev.props.get(&key) != Some(val);
                    dev.props.insert(key, val.clone());
                    if has_subs && changed {
                        updates.push(LinkVal::List(vec![
                            LinkVal::Int(dev_ref),
                            LinkVal::Int(*siid as i64),
                            LinkVal::Int(*piid as i64),
                            val.clone(),
                        ]));
                    }
                }
            }
            if is_new && has_subs {
                dev_recs = Some(g.devices.iter().map(LinkDeviceEntry::to_link_record).collect());
            } else if was_offline && has_subs {
                avail_recs = Some(LinkVal::List(vec![LinkVal::List(vec![
                    LinkVal::Int(dev_ref),
                    LinkVal::Bool(true),
                ])]));
            }
        }
        if let Some(recs) = dev_recs {
            if let Ok(frame) = encode_frame(FT_DEVICES, 0, Some(&LinkVal::List(recs))) {
                self.tx_frames.fetch_add(1, Ordering::Relaxed);
                let _ = self.broadcast_tx.send(Bytes::from(frame));
            }
        } else if let Some(av) = avail_recs {
            if let Ok(frame) = encode_frame(FT_AVAIL, 0, Some(&av)) {
                self.tx_frames.fetch_add(1, Ordering::Relaxed);
                let _ = self.broadcast_tx.send(Bytes::from(frame));
            }
        }
        if !updates.is_empty() {
            if let Ok(frame) = encode_frame(FT_PROPS, 0, Some(&LinkVal::List(updates))) {
                self.tx_frames.fetch_add(1, Ordering::Relaxed);
                let _ = self.broadcast_tx.send(Bytes::from(frame));
            }
        }
    }

    pub fn device_count(&self) -> usize {
        self.table.read().unwrap_or_else(|e| e.into_inner()).devices.len()
    }

    pub fn snapshot_devices_json(&self) -> Vec<serde_json::Value> {
        let g = self.table.read().unwrap_or_else(|e| e.into_inner());
        g.devices
            .iter()
            .map(|d| {
                let props: BTreeMap<String, serde_json::Value> = d
                    .props
                    .iter()
                    .map(|((s, p), v)| (format!("{s}.{p}"), v.to_json()))
                    .collect();
                serde_json::json!({
                    "did": d.did,
                    "name": d.name,
                    "model": d.model,
                    "protocol": d.protocol,
                    "room": d.room,
                    "online": d.online,
                    "writable": d.writable,
                    "pdid": d.pdid,
                    "rssi": d.rssi,
                    "props": props,
                })
            })
            .collect()
    }

    /// Seed initial BLE / Mesh devices from SQLite `devInfo.db` and `offline-keys.json`.
    pub fn seed_from_store(&self, store: &HubStore, role_state: &HubRoleState) {
        let mesh_writable = role_state.get() == ROLE_PRIMARY;
        self.last_is_primary.store(mesh_writable, Ordering::Relaxed);
        let devs = store.list_devices().unwrap_or_default();
        let keys = store.load_offline_keys().unwrap_or_default();

        let mut g = self.table.write().unwrap_or_else(|e| e.into_inner());
        for d in devs {
            if d.did.is_empty() {
                continue;
            }
            let ct = d.connect_type.as_str();
            let (proto, mesh_capable, writable) = match ct {
                "6" => ("ble", false, false),
                "16" => ("mesh", true, mesh_writable),
                _ => continue,
            };
            let pdid = d.pdid.parse::<u32>().unwrap_or(0);
            let db_online = d.online != "0" && d.online != "false";
            let online = if !db_online && proto == "ble" {
                g.by_did
                    .get(&d.did)
                    .map(|&idx| {
                        let e = &g.devices[idx];
                        e.online && (e.rssi.is_some() || !e.props.is_empty())
                    })
                    .unwrap_or(false)
            } else {
                db_online
            };
            Self::upsert_entry_locked(
                &mut g,
                &d.did,
                proto,
                mesh_capable,
                writable,
                online,
                d.room_name,
                d.urn,
                pdid,
                false,
                || (
                    if d.model.is_empty() { format!("miot.{proto}.{pdid}") } else { d.model },
                    if d.dev_name.is_empty() { d.did.clone() } else { d.dev_name },
                ),
            );
        }
        for b in keys.all_ble_devices() {
            if b.did.is_empty() {
                continue;
            }
            let online = g
                .by_did
                .get(&b.did)
                .map(|&idx| g.devices[idx].online)
                .unwrap_or(false);
            Self::upsert_entry_locked(
                &mut g,
                &b.did,
                "ble",
                false,
                false,
                online,
                b.room.clone(),
                String::new(),
                b.pdid,
                false,
                || (
                    if b.model.is_empty() { format!("miot.ble.{}", b.pdid) } else { b.model.clone() },
                    if b.name.is_empty() { format!("BLE {}", b.pdid) } else { b.name.clone() },
                ),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_entry_locked(
        g: &mut LinkTable,
        did: &str,
        protocol: &str,
        mesh_capable: bool,
        writable: bool,
        online: bool,
        room: String,
        urn: String,
        pdid: u32,
        preserve_existing_identity: bool,
        mk_model_name: impl FnOnce() -> (String, String),
    ) -> Option<(usize, bool)> {
        if let Some(&idx) = g.by_did.get(did) {
            let e = &mut g.devices[idx];
            if !preserve_existing_identity {
                let (model, name) = mk_model_name();
                if !model.is_empty() {
                    e.model = model;
                }
                if !name.is_empty() {
                    e.name = name;
                }
                if !room.is_empty() {
                    e.room = room;
                }
                if !urn.is_empty() {
                    e.urn = urn;
                }
                if pdid > 0 {
                    e.pdid = pdid;
                }
                e.mesh_capable = mesh_capable;
                e.writable = writable;
            } else {
                if e.model.trim().is_empty() || e.name.trim().is_empty() {
                    let (model, name) = mk_model_name();
                    if e.model.trim().is_empty() && !model.is_empty() {
                        e.model = model;
                    }
                    if e.name.trim().is_empty() && !name.is_empty() {
                        e.name = name;
                    }
                }
                if e.pdid == 0 && pdid > 0 {
                    e.pdid = pdid;
                }
            }
            e.online = online;
            return Some((idx, false));
        }
        if g.devices.len() >= MAX_LINK_DEVICES {
            tracing::warn!(limit = MAX_LINK_DEVICES, did = %did, "UniHome Link device table cap reached; ignoring new device");
            return None;
        }
        let (model, name) = mk_model_name();
        let r = g.next_ref;
        g.next_ref += 1;
        let idx = g.devices.len();
        g.devices.push(LinkDeviceEntry {
            r#ref: r,
            did: did.to_string(),
            model,
            name,
            protocol: protocol.to_string(),
            online,
            mesh_capable,
            writable,
            room,
            urn,
            pdid,
            rssi: None,
            props: BTreeMap::new(),
        });
        g.by_did.insert(did.to_string(), idx);
        g.by_ref.insert(r, idx);
        Some((idx, true))
    }

    /// Push decrypted MiBeacon properties + RSSI into cache and broadcast `PROPS` / `DEVICES` live.
    pub fn publish_mibeacon(&self, did: &str, pdid: u32, rssi: i32, props: &[(u32, u32, LinkVal)]) {
        if did.is_empty() {
            return;
        }
        let has_subs = self.subscribed_count.load(Ordering::Relaxed) > 0;
        let mut updates = Vec::new();
        let mut dev_rec_to_bcast = None;
        let mut avail_to_bcast = None;

        {
            let mut g = self.table.write().unwrap_or_else(|e| e.into_inner());
            let prev_online = g.by_did.get(did).map(|&i| g.devices[i].online).unwrap_or(false);
            let Some((idx, is_new)) = Self::upsert_entry_locked(
                &mut g,
                did,
                "ble",
                false,
                false,
                true,
                String::new(),
                String::new(),
                pdid,
                true,
                || (format!("miot.ble.{pdid}"), format!("BLE {pdid}")),
            ) else {
                return;
            };
            let was_offline = !prev_online;
            let dev_ref;
            {
                let d = &mut g.devices[idx];
                d.online = true;
                d.rssi = Some(rssi);
                dev_ref = d.r#ref;
                for (siid, piid, val) in props {
                    let key = (*siid, *piid);
                    let is_live_event = key == (SENSOR_SIID, PIID_ACTION)
                        || (*siid == 0 && crate::ble::mibeacon::is_mibeacon_event_eid(*piid));
                    if is_live_event {
                        if has_subs {
                            updates.push(LinkVal::List(vec![
                                LinkVal::Int(dev_ref),
                                LinkVal::Int(*siid as i64),
                                LinkVal::Int(*piid as i64),
                                val.clone(),
                            ]));
                        }
                        continue;
                    }
                    if !d.props.contains_key(&key) && d.props.len() >= MAX_PROPS_PER_DEVICE {
                        continue;
                    }
                    let changed = d.props.get(&key) != Some(val);
                    d.props.insert(key, val.clone());
                    if has_subs && changed {
                        updates.push(LinkVal::List(vec![
                            LinkVal::Int(dev_ref),
                            LinkVal::Int(*siid as i64),
                            LinkVal::Int(*piid as i64),
                            val.clone(),
                        ]));
                    }
                }
                let rssi_key = (SENSOR_SIID, PIID_RSSI);
                let rssi_val = LinkVal::Int(rssi as i64);
                if (d.props.contains_key(&rssi_key) || d.props.len() < MAX_PROPS_PER_DEVICE)
                    && d.props.get(&rssi_key) != Some(&rssi_val)
                {
                    d.props.insert(rssi_key, rssi_val.clone());
                    if has_subs {
                        updates.push(LinkVal::List(vec![
                            LinkVal::Int(dev_ref),
                            LinkVal::Int(SENSOR_SIID as i64),
                            LinkVal::Int(PIID_RSSI as i64),
                            rssi_val,
                        ]));
                    }
                }
                if is_new && has_subs {
                    dev_rec_to_bcast = Some(g.devices.iter().map(LinkDeviceEntry::to_link_record).collect());
                } else if was_offline && has_subs {
                    avail_to_bcast = Some(LinkVal::List(vec![LinkVal::List(vec![
                        LinkVal::Int(dev_ref),
                        LinkVal::Bool(true),
                    ])]));
                }
            }
        }

        if let Some(recs) = dev_rec_to_bcast {
            if let Ok(frame) = encode_frame(FT_DEVICES, 0, Some(&LinkVal::List(recs))) {
                self.tx_frames.fetch_add(1, Ordering::Relaxed);
                let _ = self.broadcast_tx.send(Bytes::from(frame));
            }
        } else if let Some(av) = avail_to_bcast {
            if let Ok(frame) = encode_frame(FT_AVAIL, 0, Some(&av)) {
                self.tx_frames.fetch_add(1, Ordering::Relaxed);
                let _ = self.broadcast_tx.send(Bytes::from(frame));
            }
        }

        if !updates.is_empty() {
            if let Ok(frame) = encode_frame(FT_PROPS, 0, Some(&LinkVal::List(updates))) {
                self.tx_frames.fetch_add(1, Ordering::Relaxed);
                let _ = self.broadcast_tx.send(Bytes::from(frame));
            }
        }
    }

    fn build_sub_snapshot(&self, role_state: &HubRoleState) -> LinkVal {
        let is_primary = role_state.get() == ROLE_PRIMARY;
        let mut g = self.table.write().unwrap_or_else(|e| e.into_inner());
        for d in &mut g.devices {
            d.writable = d.mesh_capable && is_primary;
        }
        let devs: Vec<LinkVal> = g.devices.iter().map(LinkDeviceEntry::to_link_record).collect();
        let mut props = Vec::new();
        for d in &g.devices {
            for ((siid, piid), val) in &d.props {
                props.push(LinkVal::List(vec![
                    LinkVal::Int(d.r#ref),
                    LinkVal::Int(*siid as i64),
                    LinkVal::Int(*piid as i64),
                    val.clone(),
                ]));
            }
        }
        LinkVal::Map(vec![
            ("bridge_online".to_string(), LinkVal::Bool(true)),
            ("devices".to_string(), LinkVal::List(devs)),
            ("props".to_string(), LinkVal::List(props)),
        ])
    }

    fn resolve_idx(g: &LinkTable, ref_or_did: &LinkVal) -> Option<usize> {
        match ref_or_did {
            LinkVal::Int(r) => g.by_ref.get(r).copied(),
            LinkVal::Str(d) => g.by_did.get(d).copied(),
            _ => None,
        }
    }

    fn handle_get(&self, records: &[LinkVal]) -> LinkVal {
        let g = self.table.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(records.len());
        for rec in records {
            let Some(arr) = rec.as_list() else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_NOT_FOUND)]));
                continue;
            };
            if arr.len() < 3 {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_NOT_FOUND)]));
                continue;
            }
            let Some(idx) = Self::resolve_idx(&g, &arr[0]) else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_NOT_FOUND)]));
                continue;
            };
            let (Some(siid), Some(piid)) = (arr[1].as_i64(), arr[2].as_i64()) else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_UNREADABLE)]));
                continue;
            };
            if let Some(val) = g.devices[idx].props.get(&(siid as u32, piid as u32)) {
                out.push(LinkVal::List(vec![val.clone(), LinkVal::Int(0)]));
            } else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_UNREADABLE)]));
            }
        }
        LinkVal::List(out)
    }

    async fn handle_set(&self, records: &[LinkVal], role_state: &HubRoleState) -> LinkVal {
        type PendingSetOp = (usize, Option<(String, u8, u8, serde_json::Value)>);
        let is_primary = role_state.get() == ROLE_PRIMARY;
        let mesh_bus = self.mesh_bus.read().unwrap_or_else(|e| e.into_inner()).clone();
        let mut parsed_ops: Vec<PendingSetOp> = Vec::with_capacity(records.len());
        let mut pre_codes = Vec::with_capacity(records.len());
        {
            let g = self.table.read().unwrap_or_else(|e| e.into_inner());
            for (pos, rec) in records.iter().enumerate() {
                let Some(arr) = rec.as_list() else {
                    pre_codes.push(LinkVal::Int(ERR_NOT_FOUND));
                    continue;
                };
                if arr.len() < 4 {
                    pre_codes.push(LinkVal::Int(ERR_NOT_FOUND));
                    continue;
                }
                let Some(idx) = Self::resolve_idx(&g, &arr[0]) else {
                    pre_codes.push(LinkVal::Int(ERR_NOT_FOUND));
                    continue;
                };
                let dev = &g.devices[idx];
                if !dev.mesh_capable || !is_primary {
                    pre_codes.push(LinkVal::Int(ERR_READONLY));
                } else {
                    let siid = arr[1].as_i64().unwrap_or(0) as u8;
                    let piid = arr[2].as_i64().unwrap_or(0) as u8;
                    let val = arr[3].to_json();
                    parsed_ops.push((pos, Some((dev.did.clone(), siid, piid, val))));
                    pre_codes.push(LinkVal::Int(0));
                }
            }
        }
        if let Some(mb) = mesh_bus {
            for (pos, op_opt) in parsed_ops {
                if let Some((did, siid, piid, value)) = op_opt {
                    if mb
                        .dispatch(MeshOp::Set {
                            did,
                            siid,
                            piid,
                            value,
                            ack: true,
                        })
                        .await
                        .is_err()
                    {
                        pre_codes[pos] = LinkVal::Int(ERR_UNREADABLE);
                    }
                }
            }
        } else {
            for (pos, op_opt) in parsed_ops {
                if op_opt.is_some() {
                    pre_codes[pos] = LinkVal::Int(ERR_UNREADABLE);
                }
            }
        }
        self.rx_cmds.fetch_add(records.len() as u64, Ordering::Relaxed);
        LinkVal::List(pre_codes)
    }

    async fn handle_action(&self, body: Option<&LinkVal>, role_state: &HubRoleState) -> Result<LinkVal, (i64, String)> {
        if role_state.get() != ROLE_PRIMARY {
            return Err((ERR_READONLY, "ERR_READONLY".into()));
        }
        let Some(arr) = body.and_then(|v| v.as_list()) else {
            return Err((E_BAD_REQUEST, "invalid action params".into()));
        };
        if arr.len() < 3 {
            return Err((E_BAD_REQUEST, "missing action target".into()));
        }
        let did = {
            let g = self.table.read().unwrap_or_else(|e| e.into_inner());
            let Some(idx) = Self::resolve_idx(&g, &arr[0]) else {
                return Err((ERR_NOT_FOUND, "device not found".into()));
            };
            if !g.devices[idx].mesh_capable {
                return Err((ERR_READONLY, "ERR_READONLY".into()));
            }
            g.devices[idx].did.clone()
        };
        let siid = arr[1].as_i64().unwrap_or(0) as u8;
        let aiid = arr[2].as_i64().unwrap_or(0) as u8;
        let in_params: Vec<serde_json::Value> = arr
            .get(3)
            .and_then(|v| v.as_list())
            .map(|l| l.iter().map(LinkVal::to_json).collect())
            .unwrap_or_default();
        let mesh_bus_opt = { self.mesh_bus.read().unwrap_or_else(|e| e.into_inner()).clone() };
        let Some(mb) = mesh_bus_opt else {
            return Err((ERR_UNREADABLE, "mesh command bus unavailable".into()));
        };
        mb.dispatch(MeshOp::Action {
            did,
            siid,
            aiid,
            in_params,
        })
        .await
        .map_err(|e| (ERR_UNREADABLE, e.to_string()))?;
        self.rx_cmds.fetch_add(1, Ordering::Relaxed);
        Ok(LinkVal::List(vec![LinkVal::Int(0)]))
    }
}

const MAX_LINK_CLIENTS: usize = 32;

/// Run UniHome Link v1 TCP (`:18089`) & Unix domain socket server cleanly.
pub async fn run_unihome_link_server(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    cancel: CancellationToken,
) -> Result<()> {
    let (data_dir, bind_host_cfg, tcp_port, sock_path, auth_key, req_unix_auth, allow_unframed_tcp_auth, server_name) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            g.core.data_dir.clone(),
            g.unihome_link.host.clone(),
            g.ports.unihome_link_tcp,
            g.ports.unihome_link_sock.clone(),
            g.unihome_link.key.as_bytes().to_vec(),
            g.unihome_link.require_auth_on_unix,
            g.unihome_link.allow_unframed_tcp_auth,
            g.unihome_link.server_name.clone(),
        )
    };
    let dd_c = data_dir.clone();
    let trimmed = bind_host_cfg.trim().to_string();
    let bind_host = if !trimmed.is_empty() && trimmed != "0.0.0.0" {
        trimmed
    } else {
        tokio::task::spawn_blocking(move || {
            let json_host = std::fs::read_to_string(dd_c.join("local/unihome-link.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v.get("host").and_then(|x| x.as_str()).map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty());
            json_host.unwrap_or_else(|| if trimmed.is_empty() { "0.0.0.0".to_string() } else { trimmed })
        })
        .await
        .unwrap_or_else(|_| "0.0.0.0".to_string())
    };

    {
        let lh = Arc::clone(&link_hub);
        let st = Arc::clone(&store);
        let rs = Arc::clone(&role_state);
        let _ = tokio::task::spawn_blocking(move || lh.seed_from_store(&st, &rs)).await;
    }
    let mut role_rx = bus.subscribe("local/central/selfRoleChange");

    let tcp_listener = if tcp_port > 0 {
        let l = TcpListener::bind((bind_host.as_str(), tcp_port)).await?;
        tracing::info!(host = %bind_host, port = tcp_port, devices = link_hub.device_count(), "UniHome Link v1 TCP listening");
        Some(l)
    } else {
        None
    };

    let unix_listener = if !sock_path.as_os_str().is_empty() {
        let sp = sock_path.clone();
        let std_opt = tokio::task::spawn_blocking(move || prepare_std_unix_listener(&sp))
            .await
            .unwrap_or(None);
        std_opt.and_then(|std_l| UnixListener::from_std(std_l).ok())
    } else {
        None
    };
    if unix_listener.is_some() {
        tracing::info!(path = %sock_path.display(), "UniHome Link v1 Unix socket listening");
    }

    let client_sem = Arc::new(tokio::sync::Semaphore::new(MAX_LINK_CLIENTS));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            Some(_) = role_rx.recv() => {
                link_hub.sync_role_capabilities(&role_state);
            }
            res = async {
                match tcp_listener {
                    Some(ref l) => l.accept().await.map(|(s, _)| s),
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok(stream) => {
                        let Ok(permit) = Arc::clone(&client_sem).try_acquire_owned() else {
                            tracing::warn!("UniHome Link client cap ({MAX_LINK_CLIENTS}) reached; dropping TCP peer");
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let hub = Arc::clone(&link_hub);
                        let rs = Arc::clone(&role_state);
                        let key = auth_key.clone();
                        let sname = server_name.clone();
                        let tok = cancel.child_token();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = serve_link_client(stream, false, hub, rs, key, false, allow_unframed_tcp_auth, sname, tok).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "UniHome Link TCP accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            res = async {
                match unix_listener {
                    Some(ref l) => l.accept().await.map(|(s, _)| s),
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok(stream) => {
                        let Ok(permit) = Arc::clone(&client_sem).try_acquire_owned() else {
                            tracing::warn!("UniHome Link client cap ({MAX_LINK_CLIENTS}) reached; dropping Unix peer");
                            drop(stream);
                            continue;
                        };
                        let hub = Arc::clone(&link_hub);
                        let rs = Arc::clone(&role_state);
                        let key = auth_key.clone();
                        let sname = server_name.clone();
                        let tok = cancel.child_token();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = serve_link_client(stream, true, hub, rs, key, req_unix_auth, allow_unframed_tcp_auth, sname, tok).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "UniHome Link Unix accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    if unix_listener.is_some() {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_file(&sock_path);
        })
        .await;
    }
    Ok(())
}

fn prepare_std_unix_listener(path: &Path) -> Option<std::os::unix::net::UnixListener> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return None;
        }
        let _ = std::fs::remove_file(path);
    }
    let listener = std::os::unix::net::UnixListener::bind(path).ok()?;
    listener.set_nonblocking(true).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
    }
    Some(listener)
}

#[derive(PartialEq, Eq)]
enum ClientStage {
    Hello,
    Auth,
    Ready,
}

struct LinkClientGuard {
    hub: Arc<UniHomeLinkHub>,
    subscribed: bool,
}

impl LinkClientGuard {
    fn new(hub: Arc<UniHomeLinkHub>) -> Self {
        hub.clients_count.fetch_add(1, Ordering::Relaxed);
        Self {
            hub,
            subscribed: false,
        }
    }

    fn mark_subscribed(&mut self) {
        if !self.subscribed {
            self.subscribed = true;
            self.hub.subscribed_count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for LinkClientGuard {
    fn drop(&mut self) {
        if self.subscribed {
            self.hub.subscribed_count.fetch_sub(1, Ordering::Relaxed);
        }
        self.hub.clients_count.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn link_write_timed<S: AsyncWrite + Unpin>(stream: &mut S, buf: &[u8]) -> Result<()> {
    write_all_timed(stream, buf, Duration::from_secs(5), "unihome link").await
}

struct FrameAuthSession {
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
    tx_seq: u64,
    rx_seq: u64,
}

async fn write_link_wire<S: AsyncWrite + Unpin>(
    stream: &mut S,
    raw_frame: &[u8],
    auth: &mut Option<FrameAuthSession>,
) -> Result<()> {
    if let Some(ref mut fa) = auth {
        fa.tx_seq = fa.tx_seq.checked_add(1).ok_or_else(|| anyhow::anyhow!("auth tx seq overflow"))?;
        let inner = strip_frame_length(raw_frame)?;
        let wrapped = wrap_auth_frame(&fa.s2c_key, MAC_DIR_S2C, fa.tx_seq, inner)?;
        link_write_timed(stream, &wrapped).await
    } else {
        link_write_timed(stream, raw_frame).await
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_link_client<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    is_unix: bool,
    hub: Arc<UniHomeLinkHub>,
    role_state: Arc<HubRoleState>,
    key_bytes: Vec<u8>,
    req_unix_auth: bool,
    allow_unframed_tcp_auth: bool,
    server_name: String,
    cancel: CancellationToken,
) -> Result<()> {
    let mut guard = LinkClientGuard::new(Arc::clone(&hub));
    let mut bcast_rx: Option<broadcast::Receiver<Bytes>> = None;
    let mut rx_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let mut stage = ClientStage::Hello;
    let mut cnonce = [0u8; NONCE_LEN];
    let mut snonce = [0u8; NONCE_LEN];
    let mut need_auth = false;
    let mut server_features: u64 = 0;
    let mut frame_auth: Option<FrameAuthSession> = None;
    let handshake_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut last_rx = tokio::time::Instant::now();

    loop {
        let max_len = if stage == ClientStage::Ready {
            if frame_auth.is_some() { MAX_FRAME + MAC_OVERHEAD } else { MAX_FRAME }
        } else {
            PRE_AUTH_MAX_FRAME
        };
        while let Some((ftype, seq, body)) = if stage == ClientStage::Ready && frame_auth.is_some() {
            match try_decode_raw_frame(&rx_buf, max_len)? {
                Some((payload, used)) => {
                    let fa = frame_auth.as_mut().unwrap();
                    let (new_seq, inner) = unwrap_auth_frame(&fa.c2s_key, MAC_DIR_C2S, fa.rx_seq, payload)?;
                    fa.rx_seq = new_seq;
                    let dec = decode_frame_inner(inner)?;
                    if used == rx_buf.len() {
                        rx_buf.clear();
                    } else {
                        rx_buf.drain(..used);
                    }
                    Some(dec)
                }
                None => None,
            }
        } else {
            match try_decode_frame(&rx_buf, max_len)? {
                Some((ft, sq, bd, used)) => {
                    if used == rx_buf.len() {
                        rx_buf.clear();
                    } else {
                        rx_buf.drain(..used);
                    }
                    Some((ft, sq, bd))
                }
                None => None,
            }
        } {
            match stage {
                ClientStage::Hello => {
                    if ftype != FT_HELLO {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_PROTOCOL), LinkVal::Str("expected HELLO".into())])))?).await;
                        return Ok(());
                    }
                    let Some(arr) = body.as_ref().and_then(|v| v.as_list()) else {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_VERSION), LinkVal::Str("need HELLO v1".into())])))?).await;
                        return Ok(());
                    };
                    if arr.len() < 3 || arr[0].as_i64() != Some(LINK_VERSION as i64) {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_VERSION), LinkVal::Str("need HELLO v1".into())])))?).await;
                        return Ok(());
                    }
                    let Some(cn) = arr[2].as_bytes() else {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_PROTOCOL), LinkVal::Str("bad nonce".into())])))?).await;
                        return Ok(());
                    };
                    if cn.len() != NONCE_LEN {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_PROTOCOL), LinkVal::Str("bad nonce".into())])))?).await;
                        return Ok(());
                    }
                    let client_features: u64 = if arr.len() >= 4 {
                        match arr[3].as_i64() {
                            Some(n) if n >= 0 => n as u64,
                            _ => {
                                let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_PROTOCOL), LinkVal::Str("bad client features".into())])))?).await;
                                return Ok(());
                            }
                        }
                    } else {
                        0
                    };
                    cnonce.copy_from_slice(cn);
                    random_bytes(&mut snonce);
                    if is_unix && req_unix_auth && key_bytes.is_empty() {
                        let _ = link_write_timed(
                            &mut stream,
                            &encode_frame(
                                FT_ERROR,
                                0,
                                Some(&LinkVal::List(vec![
                                    LinkVal::Int(E_AUTH),
                                    LinkVal::Str("require_auth_on_unix enabled but auth key is empty".into()),
                                ])),
                            )?,
                        )
                        .await;
                        return Ok(());
                    }
                    let client_wants_frame_auth = (client_features & FEATURE_FRAME_AUTH) != 0;
                    if !key_bytes.is_empty() && !is_unix && !client_wants_frame_auth && !allow_unframed_tcp_auth {
                        let _ = link_write_timed(
                            &mut stream,
                            &encode_frame(
                                FT_ERROR,
                                0,
                                Some(&LinkVal::List(vec![
                                    LinkVal::Int(E_AUTH),
                                    LinkVal::Str("frame auth required on keyed TCP link".into()),
                                ])),
                            )?,
                        )
                        .await;
                        return Ok(());
                    }
                    let use_frame_auth = !key_bytes.is_empty() && client_wants_frame_auth;
                    server_features = if use_frame_auth { FEATURE_FRAME_AUTH } else { 0 };
                    need_auth = (!key_bytes.is_empty() && (!is_unix || req_unix_auth)) || use_frame_auth;
                    let sproof_val = if !key_bytes.is_empty() {
                        LinkVal::Bytes(link_server_proof_features(&key_bytes, &cnonce, &snonce, server_features).to_vec())
                    } else {
                        LinkVal::Null
                    };
                    stage = ClientStage::Auth;
                    let welcome = encode_frame(
                        FT_WELCOME,
                        0,
                        Some(&LinkVal::List(vec![
                            LinkVal::Int(LINK_VERSION as i64),
                            LinkVal::Str(server_name.clone()),
                            LinkVal::Bytes(snonce.to_vec()),
                            LinkVal::Bool(need_auth),
                            sproof_val,
                            LinkVal::Int(server_features as i64),
                        ])),
                    )?;
                    link_write_timed(&mut stream, &welcome).await?;
                }
                ClientStage::Auth => {
                    let mut ok = ftype == FT_AUTH;
                    if ok && need_auth {
                        let supplied = body
                            .as_ref()
                            .and_then(|v| v.as_list())
                            .and_then(|arr| arr.first())
                            .and_then(|v| v.as_bytes());
                        let expected = link_client_proof_features(&key_bytes, &cnonce, &snonce, server_features);
                        ok = supplied
                            .map(|b| b.len() == 32 && mesh_core::crypto::ct_eq(b, &expected))
                            .unwrap_or(false);
                    }
                    if !ok {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_AUTH), LinkVal::Str("auth failed".into())])))?).await;
                        return Ok(());
                    }
                    let ready_flags = if (server_features & FEATURE_FRAME_AUTH) != 0 {
                        let (c2s_key, s2c_key) = derive_session_mac_keys(&key_bytes, &cnonce, &snonce);
                        frame_auth = Some(FrameAuthSession {
                            c2s_key,
                            s2c_key,
                            tx_seq: 0,
                            rx_seq: 0,
                        });
                        FEATURE_FRAME_AUTH as i64
                    } else {
                        0
                    };
                    stage = ClientStage::Ready;
                    link_write_timed(&mut stream, &encode_frame(FT_READY, 0, Some(&LinkVal::List(vec![LinkVal::Int(ready_flags)])))?).await?;
                }
                ClientStage::Ready => match ftype {
                    FT_BYE => return Ok(()),
                    FT_PING => {
                        let raw = encode_frame(FT_PONG, seq, None)?;
                        write_link_wire(&mut stream, &raw, &mut frame_auth).await?;
                    }
                    FT_PONG => {}
                    FT_SUB => {
                        guard.mark_subscribed();
                        if bcast_rx.is_none() {
                            bcast_rx = Some(hub.broadcast_tx.subscribe());
                        }
                        let snap = hub.build_sub_snapshot(&role_state);
                        let reply = encode_frame(FT_RESULT, seq, Some(&snap))?;
                        write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                    }
                    FT_GET => {
                        let vals = body.as_ref().and_then(|v| v.as_list()).unwrap_or(&[]);
                        let res_val = hub.handle_get(vals);
                        let reply = encode_frame(FT_RESULT, seq, Some(&res_val))?;
                        write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                    }
                    FT_SET => {
                        let vals = body.as_ref().and_then(|v| v.as_list()).unwrap_or(&[]);
                        let res_val = hub.handle_set(vals, &role_state).await;
                        let reply = encode_frame(FT_RESULT, seq, Some(&res_val))?;
                        write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                    }
                    FT_ACTION => {
                        match hub.handle_action(body.as_ref(), &role_state).await {
                            Ok(val) => {
                                let reply = encode_frame(FT_RESULT, seq, Some(&val))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                            Err((code, msg)) => {
                                let err = LinkVal::List(vec![LinkVal::Int(code), LinkVal::Str(msg)]);
                                let reply = encode_frame(FT_ERROR, seq, Some(&err))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                        }
                    }
                    _ => {
                        let err = LinkVal::List(vec![LinkVal::Int(E_UNKNOWN_TYPE), LinkVal::Str(format!("type {ftype}"))]);
                        let reply = encode_frame(FT_ERROR, seq, Some(&err))?;
                        write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                    }
                },
            }
        }
        if rx_buf.is_empty() && rx_buf.capacity() > 65536 {
            rx_buf.shrink_to(16384);
        }

        let rx_cap = if stage == ClientStage::Ready {
            if frame_auth.is_some() { MAX_FRAME + MAC_OVERHEAD } else { MAX_FRAME }
        } else {
            PRE_AUTH_MAX_FRAME
        };
        let idle_deadline = if stage == ClientStage::Ready {
            last_rx + Duration::from_secs(300)
        } else {
            handshake_deadline
        };
        tokio::select! {
            _ = cancel.cancelled() => {
                if stage == ClientStage::Ready {
                    if let Ok(bye) = encode_frame(FT_BYE, 0, None) {
                        let wire = if let Some(ref mut fa) = frame_auth {
                            fa.tx_seq = fa.tx_seq.wrapping_add(1).max(1);
                            strip_frame_length(&bye)
                                .ok()
                                .and_then(|inner| wrap_auth_frame(&fa.s2c_key, MAC_DIR_S2C, fa.tx_seq, inner).ok())
                                .unwrap_or(bye)
                        } else {
                            bye
                        };
                        let _ = write_all_timed(&mut stream, &wire, Duration::from_millis(200), "unihome link bye").await;
                    }
                }
                return Ok(());
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                tracing::debug!(ready = (stage == ClientStage::Ready), "UniHome Link client handshake/idle timeout");
                return Ok(());
            }
            bcast_res = async {
                match bcast_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if guard.subscribed => {
                match bcast_res {
                    Ok(frame) => {
                        write_link_wire(&mut stream, &frame, &mut frame_auth).await?;
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(lagged = n, "UniHome Link client lagged; disconnecting cleanly for resync");
                        return Ok(());
                    }
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                }
            }
            n_res = stream.read(&mut tmp) => {
                let n = n_res?;
                if n == 0 {
                    return Ok(());
                }
                last_rx = tokio::time::Instant::now();
                if rx_buf.len() + n > rx_cap {
                    bail!("unihome link rx buffer overflow");
                }
                rx_buf.extend_from_slice(&tmp[..n]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn invalid_hello_closes_cleanly_and_guard_prevents_refcount_leak() {
        let hub = UniHomeLinkHub::new();
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let (mut cli, srv) = tokio::io::duplex(4096);
        let tok = CancellationToken::new();
        let h = tokio::spawn({
            let hub_c = Arc::clone(&hub);
            let role_c = Arc::clone(&role);
            let tok_c = tok.clone();
            async move {
                serve_link_client(srv, false, hub_c, role_c, Vec::new(), false, false, "test".into(), tok_c).await
            }
        });
        // Send FT_PING instead of FT_HELLO with a HELLO-shaped list -> must reject & close!
        let bad_hello = encode_frame(
            FT_PING,
            0,
            Some(&LinkVal::List(vec![
                LinkVal::Int(1),
                LinkVal::Str("bad".into()),
                LinkVal::Bytes(vec![0x11; 16]),
            ])),
        )
        .unwrap();
        cli.write_all(&bad_hello).await.unwrap();
        let mut buf = Vec::new();
        cli.read_to_end(&mut buf).await.unwrap();
        let (ft, _, _, _) = try_decode_frame(&buf, PRE_AUTH_MAX_FRAME).unwrap().unwrap();
        assert_eq!(ft, FT_ERROR);
        assert!(h.await.unwrap().is_ok());
        assert_eq!(hub.clients_count.load(Ordering::Relaxed), 0);
        assert_eq!(hub.subscribed_count.load(Ordering::Relaxed), 0);

        // Now connect properly, subscribe, then drop client mid-session -> counts must return to 0!
        let (mut cli2, srv2) = tokio::io::duplex(4096);
        let h2 = tokio::spawn({
            let hub_c = Arc::clone(&hub);
            let role_c = Arc::clone(&role);
            let tok_c = tok.clone();
            async move {
                serve_link_client(srv2, false, hub_c, role_c, Vec::new(), false, false, "test".into(), tok_c).await
            }
        });
        cli2.write_all(&encode_frame(FT_HELLO, 0, Some(&LinkVal::List(vec![LinkVal::Int(1), LinkVal::Str("ok".into()), LinkVal::Bytes(vec![0x11; 16])]))).unwrap()).await.unwrap();
        cli2.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Null]))).unwrap()).await.unwrap();
        cli2.write_all(&encode_frame(FT_SUB, 1, None).unwrap()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hub.clients_count.load(Ordering::Relaxed), 1);
        assert_eq!(hub.subscribed_count.load(Ordering::Relaxed), 1);
        cli2.write_all(&encode_frame(FT_BYE, 0, None).unwrap()).await.unwrap();
        let _ = h2.await;
        assert_eq!(hub.clients_count.load(Ordering::Relaxed), 0);
        assert_eq!(hub.subscribed_count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn lagged_subscriber_disconnects_cleanly_for_resync() {
        let hub = UniHomeLinkHub::new();
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let (mut cli, srv) = tokio::io::duplex(4096);
        let tok = CancellationToken::new();
        let h = tokio::spawn({
            let hub_c = Arc::clone(&hub);
            let role_c = Arc::clone(&role);
            let tok_c = tok.clone();
            async move {
                serve_link_client(srv, false, hub_c, role_c, Vec::new(), false, false, "test".into(), tok_c).await
            }
        });
        cli.write_all(&encode_frame(FT_HELLO, 0, Some(&LinkVal::List(vec![LinkVal::Int(1), LinkVal::Str("ok".into()), LinkVal::Bytes(vec![0x22; 16])]))).unwrap()).await.unwrap();
        cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Null]))).unwrap()).await.unwrap();
        cli.write_all(&encode_frame(FT_SUB, 1, None).unwrap()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hub.subscribed_count.load(Ordering::Relaxed), 1);

        // Overflow the 512-slot broadcast channel without draining `cli`
        for i in 0..700 {
            hub.publish_mibeacon(
                "blt.3.lag",
                2038,
                -50,
                &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Int(i))],
            );
        }
        assert!(tokio::time::timeout(Duration::from_secs(2), h).await.unwrap().is_ok());
        assert_eq!(hub.clients_count.load(Ordering::Relaxed), 0);
        assert_eq!(hub.subscribed_count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn piid_action_broadcasts_without_dedup_and_is_excluded_from_snapshots() {
        let hub = UniHomeLinkHub::new();
        let role = HubRoleState::new(ROLE_PRIMARY);
        let mut rx = hub.broadcast_tx.subscribe();
        hub.subscribed_count.store(1, Ordering::Relaxed);

        for _ in 0..2 {
            hub.publish_mibeacon(
                "blt.3.btn",
                2038,
                -55,
                &[
                    (SENSOR_SIID, PIID_BATTERY, LinkVal::Int(88)),
                    (SENSOR_SIID, PIID_ACTION, LinkVal::Str("single".into())),
                ],
            );
        }

        let mut action_pushes = 0usize;
        let mut battery_pushes = 0usize;
        while let Ok(frame) = rx.try_recv() {
            if let Ok(Some((ft, _, Some(body), _))) = try_decode_frame(&frame, MAX_FRAME) {
                if ft == FT_PROPS {
                    if let Some(items) = body.as_list() {
                        for item in items {
                            if let Some(arr) = item.as_list() {
                                if arr.len() >= 4 {
                                    let siid = arr[1].as_i64().unwrap_or(-1) as u32;
                                    let piid = arr[2].as_i64().unwrap_or(-1) as u32;
                                    if siid == SENSOR_SIID && piid == PIID_ACTION {
                                        action_pushes += 1;
                                    } else if siid == SENSOR_SIID && piid == PIID_BATTERY {
                                        battery_pushes += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(action_pushes, 2, "repeated PIID_ACTION must push every time");
        assert_eq!(battery_pushes, 1, "stateful PIID_BATTERY should still dedup");

        let snap = hub.build_sub_snapshot(&role);
        let LinkVal::Map(snap_entries) = &snap else {
            panic!("expected LinkVal::Map for snapshot");
        };
        let snap_props = snap_entries
            .iter()
            .find(|(k, _)| k == "props")
            .and_then(|(_, v)| v.as_list())
            .expect("snapshot props list");
        let mut has_battery = false;
        let mut has_action = false;
        for item in snap_props {
            if let Some(arr) = item.as_list() {
                let siid = arr[1].as_i64().unwrap_or(-1) as u32;
                let piid = arr[2].as_i64().unwrap_or(-1) as u32;
                if siid == SENSOR_SIID && piid == PIID_BATTERY {
                    has_battery = true;
                }
                if siid == SENSOR_SIID && piid == PIID_ACTION {
                    has_action = true;
                }
            }
        }
        assert!(has_battery);
        assert!(!has_action, "PIID_ACTION must not persist into SUB snapshot");

        let devs = hub.snapshot_devices_json();
        let props_obj = devs[0]["props"].as_object().unwrap();
        assert_eq!(props_obj.get("90.3").and_then(|v| v.as_i64()), Some(88));
        assert!(!props_obj.contains_key("90.10"));
    }

    #[test]
    fn raw_siid0_event_eid_pushes_every_time_and_prop_eid_persists() {
        let hub = UniHomeLinkHub::new();
        let role = HubRoleState::new(ROLE_PRIMARY);
        let mut rx = hub.broadcast_tx.subscribe();
        hub.subscribed_count.store(1, Ordering::Relaxed);

        for _ in 0..2 {
            hub.publish_mibeacon(
                "blt.3.raw",
                2001,
                -52,
                &[
                    (0, 0x560C, LinkVal::Str("01".into())),
                    (0, 0x5413, LinkVal::Str("01".into())),
                ],
            );
        }

        let mut btn_pushes = 0usize;
        let mut occ_pushes = 0usize;
        while let Ok(raw) = rx.try_recv() {
            if let Ok(Some((ft, _, Some(LinkVal::List(items)), _))) = try_decode_frame(&raw, MAX_FRAME) {
                if ft == FT_PROPS {
                    for rec in items {
                        if let Some(arr) = rec.as_list() {
                            if arr.len() >= 4 {
                                let siid = arr[1].as_i64().unwrap_or(-1) as u32;
                                let piid = arr[2].as_i64().unwrap_or(-1) as u32;
                                if (siid, piid) == (0, 0x560C) {
                                    btn_pushes += 1;
                                } else if (siid, piid) == (0, 0x5413) {
                                    occ_pushes += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(btn_pushes, 2, "raw event EID 0x560C must push every time");
        assert_eq!(occ_pushes, 1, "raw stateful EID 0x5413 should dedup");

        let snap = hub.build_sub_snapshot(&role);
        let LinkVal::Map(snap_entries) = &snap else {
            panic!("expected LinkVal::Map for snapshot");
        };
        let snap_props = snap_entries
            .iter()
            .find(|(k, _)| k == "props")
            .and_then(|(_, v)| v.as_list())
            .expect("snapshot props list");
        let mut has_btn = false;
        let mut has_occ = false;
        for item in snap_props {
            if let Some(arr) = item.as_list() {
                let siid = arr[1].as_i64().unwrap_or(-1) as u32;
                let piid = arr[2].as_i64().unwrap_or(-1) as u32;
                if (siid, piid) == (0, 0x560C) {
                    has_btn = true;
                }
                if (siid, piid) == (0, 0x5413) {
                    has_occ = true;
                }
            }
        }
        assert!(!has_btn, "raw event EID 0x560C must not persist in SUB snapshot");
        assert!(has_occ, "raw stateful EID 0x5413 must persist in SUB snapshot");
    }

    fn drain_avail_frames(rx: &mut broadcast::Receiver<Bytes>) -> Vec<(i64, bool)> {
        let mut out = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            if let Ok(Some((ft, _, Some(body), _))) = try_decode_frame(&frame, MAX_FRAME) {
                if ft == FT_AVAIL {
                    if let Some(items) = body.as_list() {
                        for item in items {
                            if let Some(arr) = item.as_list() {
                                if arr.len() >= 2 {
                                    if let (Some(r), LinkVal::Bool(on)) = (arr[0].as_i64(), &arr[1]) {
                                        out.push((r, *on));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        out
    }

    #[test]
    fn seed_from_store_preserves_offline_ble_status_and_live_heard_state() {
        let dir = std::env::temp_dir().join(format!(
            "xiaomihub_unihome_link_seed_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = crate::store::HubStore::open(&dir).expect("open HubStore");
        store
            .upsert_device(&crate::store::DeviceRecord {
                did: "blt.3.off".into(),
                dev_name: "Offline Sensor".into(),
                connect_type: "6".into(),
                pdid: "1371".into(),
                model: "miaomiaoce.sensor_ht.t2".into(),
                online: "false".into(),
                ..Default::default()
            })
            .expect("upsert offline");
        store
            .upsert_device(&crate::store::DeviceRecord {
                did: "blt.3.on".into(),
                dev_name: "Online Sensor".into(),
                connect_type: "6".into(),
                pdid: "1371".into(),
                model: "miaomiaoce.sensor_ht.t2".into(),
                online: "true".into(),
                ..Default::default()
            })
            .expect("upsert online");
        store
            .upsert_device(&crate::store::DeviceRecord {
                did: "blt.3.reheard".into(),
                dev_name: "Reheard Sensor".into(),
                connect_type: "6".into(),
                pdid: "1371".into(),
                model: "miaomiaoce.sensor_ht.t2".into(),
                online: "0".into(),
                ..Default::default()
            })
            .expect("upsert reheard");
        let keys = crate::store::OfflineKeys {
            ble_devices: vec![
                crate::store::OfflineBleKey {
                    did: "blt.3.off".into(),
                    pdid: 1371,
                    name: "Offline Sensor".into(),
                    model: "miaomiaoce.sensor_ht.t2".into(),
                    ..Default::default()
                },
                crate::store::OfflineBleKey {
                    did: "blt.3.on".into(),
                    pdid: 1371,
                    name: "Online Sensor".into(),
                    model: "miaomiaoce.sensor_ht.t2".into(),
                    ..Default::default()
                },
                crate::store::OfflineBleKey {
                    did: "blt.3.keyonly".into(),
                    pdid: 2038,
                    name: "KeyOnly Sensor".into(),
                    model: "yeelink.light.nl1".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        store.save_offline_keys(&keys).expect("save offline keys");

        let hub = UniHomeLinkHub::new();
        let role = HubRoleState::new(ROLE_PRIMARY);
        // Simulate live BLE reading already heard before re-seed
        hub.publish_mibeacon(
            "blt.3.reheard",
            1371,
            -55,
            &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(24.5))],
        );

        hub.seed_from_store(&store, &role);

        let g = hub.table.read().unwrap();
        let is_online = |did: &str| g.by_did.get(did).map(|&i| g.devices[i].online);
        assert_eq!(is_online("blt.3.off"), Some(false));
        assert_eq!(is_online("blt.3.on"), Some(true));
        assert_eq!(is_online("blt.3.keyonly"), Some(false));
        assert_eq!(is_online("blt.3.reheard"), Some(true));
        drop(g);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_from_offline_broadcasts_ft_avail_once_for_ble_and_mesh() {
        let dir = std::env::temp_dir().join(format!(
            "xiaomihub_unihome_link_avail_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = crate::store::HubStore::open(&dir).expect("open HubStore");
        store
            .upsert_device(&crate::store::DeviceRecord {
                did: "blt.3.rec".into(),
                dev_name: "Recover BLE".into(),
                connect_type: "6".into(),
                pdid: "1371".into(),
                model: "miaomiaoce.sensor_ht.t2".into(),
                online: "false".into(),
                ..Default::default()
            })
            .unwrap();
        store
            .upsert_device(&crate::store::DeviceRecord {
                did: "mesh.rec.1".into(),
                dev_name: "Recover Mesh".into(),
                connect_type: "16".into(),
                pdid: "100".into(),
                model: "yeelink.light.mesh1".into(),
                online: "false".into(),
                ..Default::default()
            })
            .unwrap();

        let hub = UniHomeLinkHub::new();
        let role = HubRoleState::new(ROLE_PRIMARY);
        hub.seed_from_store(&store, &role);

        let mut rx = hub.broadcast_tx.subscribe();
        hub.subscribed_count.store(1, Ordering::Relaxed);

        hub.publish_mibeacon(
            "blt.3.rec",
            1371,
            -60,
            &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(22.0))],
        );
        let avail_ble = drain_avail_frames(&mut rx);
        assert_eq!(avail_ble.len(), 1);
        assert_eq!(avail_ble[0].1, true);

        // Second packet when already online must not re-emit FT_AVAIL
        hub.publish_mibeacon(
            "blt.3.rec",
            1371,
            -59,
            &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(22.1))],
        );
        assert!(drain_avail_frames(&mut rx).is_empty());

        hub.publish_mesh_props("mesh.rec.1", &[(2, 1, LinkVal::Bool(true))]);
        let avail_mesh = drain_avail_frames(&mut rx);
        assert_eq!(avail_mesh.len(), 1);
        assert_eq!(avail_mesh[0].1, true);

        // Second mesh update when already online must not re-emit FT_AVAIL
        hub.publish_mesh_props("mesh.rec.1", &[(2, 1, LinkVal::Bool(false))]);
        assert!(drain_avail_frames(&mut rx).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unix_require_auth_with_empty_key_fails_closed() {
        let (srv, mut cli) = tokio::io::duplex(4096);
        let hub = UniHomeLinkHub::new();
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let task = tokio::spawn(serve_link_client(
            srv,
            true,
            hub,
            role,
            Vec::new(),
            true,
            false,
            "test-hub".into(),
            CancellationToken::new(),
        ));

        let hello = encode_frame(
            FT_HELLO,
            0,
            Some(&LinkVal::List(vec![
                LinkVal::Int(LINK_VERSION as i64),
                LinkVal::Str("unihome".into()),
                LinkVal::Bytes(vec![7u8; NONCE_LEN]),
            ])),
        )
        .unwrap();
        cli.write_all(&hello).await.unwrap();

        let mut buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), cli.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (ft, _, body, _) = try_decode_frame(&buf[..n], PRE_AUTH_MAX_FRAME).unwrap().unwrap();
        assert_eq!(ft, FT_ERROR);
        let arr = body.unwrap();
        assert_eq!(arr.as_list().unwrap()[0].as_i64(), Some(E_AUTH));
        let _ = task.await;
    }

    async fn read_one_plain_frame<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut Vec<u8>) -> (u8, u64, Option<LinkVal>) {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some((ft, seq, body, used)) = try_decode_frame(buf, MAX_FRAME).unwrap() {
                buf.drain(..used);
                return (ft, seq, body);
            }
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .expect("read timeout")
                .expect("read err");
            assert!(n > 0, "unexpected EOF");
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_one_auth_frame<S: AsyncRead + Unpin>(
        stream: &mut S,
        buf: &mut Vec<u8>,
        s2c_key: &[u8; 32],
        last_seq: &mut u64,
    ) -> (u8, u64, Option<LinkVal>) {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some((payload, used)) = try_decode_raw_frame(buf, MAX_FRAME + MAC_OVERHEAD).unwrap() {
                let payload_owned = payload.to_vec();
                buf.drain(..used);
                let (new_seq, inner) = unwrap_auth_frame(s2c_key, MAC_DIR_S2C, *last_seq, &payload_owned).unwrap();
                *last_seq = new_seq;
                return decode_frame_inner(inner).unwrap();
            }
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .expect("read timeout")
                .expect("read err");
            assert!(n > 0, "unexpected EOF");
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    #[tokio::test]
    async fn link01_frame_auth_handshake_roundtrip_and_broadcast_framing() {
        let key = b"super-secret-link-key-012345".to_vec();
        let cnonce = [0x42u8; NONCE_LEN];
        let hub = UniHomeLinkHub::new();
        hub.publish_mibeacon(
            "blt.3.fa",
            1371,
            -55,
            &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(23.5))],
        );
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let (mut cli, srv) = tokio::io::duplex(16384);
        let tok = CancellationToken::new();
        let task = tokio::spawn(serve_link_client(
            srv,
            false,
            Arc::clone(&hub),
            role,
            key.clone(),
            false,
            false,
            "test-hub".into(),
            tok.clone(),
        ));

        let hello = encode_frame(
            FT_HELLO,
            0,
            Some(&LinkVal::List(vec![
                LinkVal::Int(LINK_VERSION as i64),
                LinkVal::Str("unihome".into()),
                LinkVal::Bytes(cnonce.to_vec()),
                LinkVal::Int(FEATURE_FRAME_AUTH as i64),
            ])),
        )
        .unwrap();
        cli.write_all(&hello).await.unwrap();

        let mut rx = Vec::new();
        let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
        assert_eq!(ft, FT_WELCOME);
        let w = body.unwrap();
        let w_arr = w.as_list().unwrap();
        assert_eq!(w_arr.len(), 6, "WELCOME must have 6 elements");
        let snonce = w_arr[2].as_bytes().unwrap().to_vec();
        assert_eq!(w_arr[3], LinkVal::Bool(true));
        let sproof = w_arr[4].as_bytes().unwrap();
        assert_eq!(w_arr[5].as_i64(), Some(FEATURE_FRAME_AUTH as i64));
        assert_eq!(
            sproof,
            &link_server_proof_features(&key, &cnonce, &snonce, FEATURE_FRAME_AUTH)
        );
        // Feature-bound proof must differ from legacy un-featured proof
        assert_ne!(sproof, &link_server_proof(&key, &cnonce, &snonce));

        let cproof = link_client_proof_features(&key, &cnonce, &snonce, FEATURE_FRAME_AUTH);
        cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Bytes(cproof.to_vec())]))).unwrap())
            .await
            .unwrap();

        let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
        assert_eq!(ft, FT_READY);
        assert_eq!(body.unwrap().as_list().unwrap()[0].as_i64(), Some(FEATURE_FRAME_AUTH as i64));

        let (c2s_key, s2c_key) = derive_session_mac_keys(&key, &cnonce, &snonce);
        let mut rx_seq = 0u64;
        let mut tx_seq = 0u64;

        let mut send_auth = |ftype: u8, seq: u64, b: Option<&LinkVal>| {
            tx_seq += 1;
            let raw = encode_frame(ftype, seq, b).unwrap();
            let inner = strip_frame_length(&raw).unwrap();
            wrap_auth_frame(&c2s_key, MAC_DIR_C2S, tx_seq, inner).unwrap()
        };

        // SUB
        cli.write_all(&send_auth(FT_SUB, 1, None)).await.unwrap();
        let (ft, sq, body) = read_one_auth_frame(&mut cli, &mut rx, &s2c_key, &mut rx_seq).await;
        assert_eq!(ft, FT_RESULT);
        assert_eq!(sq, 1);
        assert!(body.is_some());

        // GET
        let get_req = LinkVal::List(vec![LinkVal::List(vec![
            LinkVal::Int(0),
            LinkVal::Int(SENSOR_SIID as i64),
            LinkVal::Int(PIID_TEMPERATURE as i64),
        ])]);
        cli.write_all(&send_auth(FT_GET, 2, Some(&get_req))).await.unwrap();
        let (ft, sq, body) = read_one_auth_frame(&mut cli, &mut rx, &s2c_key, &mut rx_seq).await;
        assert_eq!(ft, FT_RESULT);
        assert_eq!(sq, 2);
        assert_eq!(
            body.unwrap().as_list().unwrap()[0].as_list().unwrap()[0],
            LinkVal::Float(23.5)
        );

        // PING
        cli.write_all(&send_auth(FT_PING, 3, None)).await.unwrap();
        let (ft, sq, _) = read_one_auth_frame(&mut cli, &mut rx, &s2c_key, &mut rx_seq).await;
        assert_eq!(ft, FT_PONG);
        assert_eq!(sq, 3);

        // Broadcast must also be wrapped with MAC_DIR_S2C & monotonic seq!
        hub.publish_mibeacon(
            "blt.3.fa",
            1371,
            -50,
            &[(SENSOR_SIID, PIID_TEMPERATURE, LinkVal::Float(24.0))],
        );
        let (ft, _, body) = read_one_auth_frame(&mut cli, &mut rx, &s2c_key, &mut rx_seq).await;
        assert_eq!(ft, FT_PROPS);
        assert!(body.is_some());
        assert_eq!(rx_seq, 4);

        tok.cancel();
        let _ = task.await;
    }

    #[tokio::test]
    async fn link01_keyed_tcp_rejects_downgrade_unless_opted_in() {
        let key = b"downgrade-test-key".to_vec();
        let hub = UniHomeLinkHub::new();
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let (mut cli, srv) = tokio::io::duplex(4096);
        let task = tokio::spawn(serve_link_client(
            srv,
            false,
            hub,
            role,
            key,
            false,
            false,
            "test-hub".into(),
            CancellationToken::new(),
        ));
        // 3-element HELLO (no FEATURE_FRAME_AUTH) on keyed TCP must be rejected with E_AUTH
        let downgrade_hello = encode_frame(
            FT_HELLO,
            0,
            Some(&LinkVal::List(vec![
                LinkVal::Int(LINK_VERSION as i64),
                LinkVal::Str("mitm".into()),
                LinkVal::Bytes(vec![0x55; NONCE_LEN]),
            ])),
        )
        .unwrap();
        cli.write_all(&downgrade_hello).await.unwrap();
        let mut rx = Vec::new();
        let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
        assert_eq!(ft, FT_ERROR);
        assert_eq!(body.unwrap().as_list().unwrap()[0].as_i64(), Some(E_AUTH));
        let _ = task.await;
    }

    #[tokio::test]
    async fn link01_rejects_tampered_mac_and_replayed_seq() {
        let key = b"mac-tamper-key".to_vec();
        let cnonce = [0x33u8; NONCE_LEN];
        for tamper_mode in ["mac", "replay"] {
            let hub = UniHomeLinkHub::new();
            let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
            let (mut cli, srv) = tokio::io::duplex(8192);
            let task = tokio::spawn(serve_link_client(
                srv,
                false,
                hub,
                role,
                key.clone(),
                false,
                false,
                "test-hub".into(),
                CancellationToken::new(),
            ));
            let hello = encode_frame(
                FT_HELLO,
                0,
                Some(&LinkVal::List(vec![
                    LinkVal::Int(LINK_VERSION as i64),
                    LinkVal::Str("u".into()),
                    LinkVal::Bytes(cnonce.to_vec()),
                    LinkVal::Int(FEATURE_FRAME_AUTH as i64),
                ])),
            )
            .unwrap();
            cli.write_all(&hello).await.unwrap();
            let mut rx = Vec::new();
            let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
            assert_eq!(ft, FT_WELCOME);
            let snonce = body.unwrap().as_list().unwrap()[2].as_bytes().unwrap().to_vec();
            let cproof = link_client_proof_features(&key, &cnonce, &snonce, FEATURE_FRAME_AUTH);
            cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Bytes(cproof.to_vec())]))).unwrap())
                .await
                .unwrap();
            let (ft, _, _) = read_one_plain_frame(&mut cli, &mut rx).await;
            assert_eq!(ft, FT_READY);

            let (c2s_key, s2c_key) = derive_session_mac_keys(&key, &cnonce, &snonce);
            let raw_ping = encode_frame(FT_PING, 1, None).unwrap();
            let inner = strip_frame_length(&raw_ping).unwrap();

            if tamper_mode == "mac" {
                let mut bad = wrap_auth_frame(&c2s_key, MAC_DIR_C2S, 1, inner).unwrap();
                let last = bad.len() - 1;
                bad[last] ^= 0xFF;
                cli.write_all(&bad).await.unwrap();
                let res = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap();
                assert!(res.unwrap().is_err(), "tampered MAC must abort session");
            } else {
                let f1 = wrap_auth_frame(&c2s_key, MAC_DIR_C2S, 2, inner).unwrap();
                cli.write_all(&f1).await.unwrap();
                let mut rx_seq = 0u64;
                let (ft, _, _) = read_one_auth_frame(&mut cli, &mut rx, &s2c_key, &mut rx_seq).await;
                assert_eq!(ft, FT_PONG);
                // Replayed / out-of-order seq=1 after seq=2 must be rejected
                let f_replay = wrap_auth_frame(&c2s_key, MAC_DIR_C2S, 1, inner).unwrap();
                cli.write_all(&f_replay).await.unwrap();
                let res = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap();
                assert!(res.unwrap().is_err(), "out-of-order/replayed seq must abort session");
            }
        }
    }

    #[tokio::test]
    async fn link01_unkeyed_unix_socket_stays_compatible() {
        let hub = UniHomeLinkHub::new();
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let (mut cli, srv) = tokio::io::duplex(4096);
        let task = tokio::spawn(serve_link_client(
            srv,
            true,
            hub,
            role,
            Vec::new(),
            false,
            false,
            "unix-hub".into(),
            CancellationToken::new(),
        ));
        let hello = encode_frame(
            FT_HELLO,
            0,
            Some(&LinkVal::List(vec![
                LinkVal::Int(LINK_VERSION as i64),
                LinkVal::Str("local".into()),
                LinkVal::Bytes(vec![0x11; NONCE_LEN]),
            ])),
        )
        .unwrap();
        cli.write_all(&hello).await.unwrap();
        let mut rx = Vec::new();
        let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
        assert_eq!(ft, FT_WELCOME);
        let w = body.unwrap();
        let w_arr = w.as_list().unwrap();
        assert_eq!(w_arr[3], LinkVal::Bool(false));
        assert_eq!(w_arr[5].as_i64(), Some(0));

        cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Null]))).unwrap())
            .await
            .unwrap();
        let (ft, _, body) = read_one_plain_frame(&mut cli, &mut rx).await;
        assert_eq!(ft, FT_READY);
        assert_eq!(body.unwrap().as_list().unwrap()[0].as_i64(), Some(0));

        cli.write_all(&encode_frame(FT_PING, 9, None).unwrap()).await.unwrap();
        let (ft, sq, _) = read_one_plain_frame(&mut cli, &mut rx).await;
        assert_eq!(ft, FT_PONG);
        assert_eq!(sq, 9);

        cli.write_all(&encode_frame(FT_BYE, 0, None).unwrap()).await.unwrap();
        assert!(task.await.unwrap().is_ok());
    }
}
