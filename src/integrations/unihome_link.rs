//! Byte-exact UniHome Link v1 binary server (`lib/unihome_link.py` & `docs/link-protocol.md v1`).
//!
//! Speaks `[uvarint body_len][u8 ftype][uvarint seq][LinkVal body]` over TCP (`:18089`)
//! and Unix domain socket (`/tmp/xiaomihub/link.sock`) with optional HMAC-SHA256 auth.
#![allow(unused_imports)]

use crate::ble::mesh_proxy::{MeshCommandBus, MeshOp};
use crate::bus::MipsBus;
use crate::config::NativeConfig;
use crate::crypto::random_bytes;
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::HubStore;
use crate::util::write_all_timed;
use anyhow::{bail, Result};
use bytes::Bytes;
pub use protocols_core::unihome_link::*;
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

const MAX_LINK_DEVICES: usize = 2048;
const MAX_PROPS_PER_DEVICE: usize = 256;

#[derive(Debug, Default)]
struct LinkTable {
    next_ref: i64,
    devices: Vec<LinkDeviceEntry>,
    by_did: HashMap<String, usize>,
    by_ref: HashMap<i64, usize>,
}

#[derive(Debug, Clone, Default)]
pub struct HubSelfIdentity {
    pub did: String,
    pub model: String,
    pub mac: String,
    pub name: String,
    pub room: String,
}

/// Shared UniHome Link v1 state backed by real `HubStore` + live BLE/Mesh updates.
pub struct UniHomeLinkHub {
    table: RwLock<LinkTable>,
    hub_identity: RwLock<HubSelfIdentity>,
    broadcast_tx: broadcast::Sender<Bytes>,
    mesh_bus: RwLock<Option<Arc<MeshCommandBus>>>,
    last_is_primary: AtomicBool,
    pub clients_count: AtomicUsize,
    pub subscribed_count: AtomicUsize,
    pub tx_frames: AtomicU64,
    pub rx_cmds: AtomicU64,
}

const MAX_TCP_LINK_CLIENTS: usize = 24;
const MAX_UNIX_LINK_CLIENTS: usize = 8;
const MAX_BATCH_OPS: usize = 64;
pub(crate) const LINK_BROADCAST_CAP: usize = 2048;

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

struct FrameAuthSession {
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
    tx_seq: u64,
    rx_seq: u64,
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

impl UniHomeLinkHub {
    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(LINK_BROADCAST_CAP);
        Arc::new(Self {
            table: RwLock::new(LinkTable::default()),
            hub_identity: RwLock::new(HubSelfIdentity::default()),
            broadcast_tx: tx,
            mesh_bus: RwLock::new(None),
            last_is_primary: AtomicBool::new(false),
            clients_count: AtomicUsize::new(0),
            subscribed_count: AtomicUsize::new(0),
            tx_frames: AtomicU64::new(0),
            rx_cmds: AtomicU64::new(0),
        })
    }

    pub fn set_hub_identity(&self, identity: HubSelfIdentity) {
        *self.hub_identity.write().unwrap_or_else(|e| e.into_inner()) = identity;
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

    fn snapshot_devices_and_props(&self, role_state: &HubRoleState) -> (bool, Vec<LinkVal>, Vec<LinkVal>) {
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
        (is_primary, devs, props)
    }

    fn build_sub_snapshot(&self, role_state: &HubRoleState) -> LinkVal {
        let (is_primary, devs, props) = self.snapshot_devices_and_props(role_state);
        let mut map = vec![
            ("bridge_online".to_string(), LinkVal::Bool(true)),
            ("devices".to_string(), LinkVal::List(devs)),
            ("props".to_string(), LinkVal::List(props)),
        ];
        let hid = self.hub_identity.read().unwrap_or_else(|e| e.into_inner()).clone();
        let did = hid.did.trim();
        if !did.is_empty() && did != "0" && did != "100000001" {
            map.push(("hub_did".to_string(), LinkVal::Str(did.to_string())));
            if !hid.model.trim().is_empty() {
                map.push(("hub_model".to_string(), LinkVal::Str(hid.model.trim().to_string())));
            }
            if !hid.mac.trim().is_empty() {
                map.push(("hub_mac".to_string(), LinkVal::Str(hid.mac.trim().to_string())));
            }
            if !hid.name.trim().is_empty() {
                map.push(("hub_name".to_string(), LinkVal::Str(hid.name.trim().to_string())));
            }
            if !hid.room.trim().is_empty() {
                map.push(("hub_room".to_string(), LinkVal::Str(hid.room.trim().to_string())));
            }
            map.push((
                "hub_role".to_string(),
                LinkVal::Str(if is_primary { "primary" } else { "secondary" }.to_string()),
            ));
        }
        LinkVal::Map(map)
    }
}


impl UniHomeLinkHub {
    fn resolve_idx(g: &LinkTable, ref_or_did: &LinkVal) -> Option<usize> {
        match ref_or_did {
            LinkVal::Int(r) => g.by_ref.get(r).copied(),
            LinkVal::Str(d) => g.by_did.get(d).copied(),
            _ => None,
        }
    }

    fn handle_get(&self, records: &[LinkVal]) -> Result<LinkVal, (i64, String)> {
        if records.len() > MAX_BATCH_OPS {
            return Err((
                E_BAD_REQUEST,
                format!("batch size {} exceeds limit {MAX_BATCH_OPS}", records.len()),
            ));
        }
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
            let (Some(siid_i), Some(piid_i)) = (arr[1].as_i64(), arr[2].as_i64()) else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_UNREADABLE)]));
                continue;
            };
            let (Ok(siid), Ok(piid)) = (u32::try_from(siid_i), u32::try_from(piid_i)) else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_UNREADABLE)]));
                continue;
            };
            let Some(dev) = g.devices.get(idx) else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_NOT_FOUND)]));
                continue;
            };
            if let Some(val) = dev.props.get(&(siid, piid)) {
                out.push(LinkVal::List(vec![val.clone(), LinkVal::Int(0)]));
            } else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_UNREADABLE)]));
            }
        }
        Ok(LinkVal::List(out))
    }

    async fn handle_set(
        &self,
        records: &[LinkVal],
        role_state: &HubRoleState,
        cancel: &CancellationToken,
    ) -> Result<LinkVal, (i64, String)> {
        if records.len() > MAX_BATCH_OPS {
            return Err((
                E_BAD_REQUEST,
                format!("batch size {} exceeds limit {MAX_BATCH_OPS}", records.len()),
            ));
        }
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
                let Some(dev) = g.devices.get(idx) else {
                    pre_codes.push(LinkVal::Int(ERR_NOT_FOUND));
                    continue;
                };
                if !dev.mesh_capable || !is_primary {
                    pre_codes.push(LinkVal::Int(ERR_READONLY));
                } else {
                    let (Some(siid_i), Some(piid_i)) = (arr[1].as_i64(), arr[2].as_i64()) else {
                        pre_codes.push(LinkVal::Int(ERR_UNREADABLE));
                        continue;
                    };
                    let (Ok(siid), Ok(piid)) = (u8::try_from(siid_i), u8::try_from(piid_i)) else {
                        pre_codes.push(LinkVal::Int(ERR_UNREADABLE));
                        continue;
                    };
                    let val = arr[3].to_json();
                    parsed_ops.push((pos, Some((dev.did.clone(), siid, piid, val))));
                    pre_codes.push(LinkVal::Int(0));
                }
            }
        }
        if let Some(mb) = mesh_bus {
            let mut cancelled = false;
            for (pos, op_opt) in parsed_ops {
                if let Some((did, siid, piid, value)) = op_opt {
                    if cancelled || cancel.is_cancelled() {
                        cancelled = true;
                        if let Some(slot) = pre_codes.get_mut(pos) {
                            *slot = LinkVal::Int(ERR_UNREADABLE);
                        }
                        continue;
                    }
                    let dispatch_fut = mb.dispatch(MeshOp::Set {
                        did,
                        siid,
                        piid,
                        value,
                        ack: true,
                    });
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            cancelled = true;
                            if let Some(slot) = pre_codes.get_mut(pos) {
                                *slot = LinkVal::Int(ERR_UNREADABLE);
                            }
                        }
                        res = dispatch_fut => {
                            if res.is_err() {
                                if let Some(slot) = pre_codes.get_mut(pos) {
                                    *slot = LinkVal::Int(ERR_UNREADABLE);
                                }
                            }
                        }
                    }
                }
            }
        } else {
            for (pos, op_opt) in parsed_ops {
                if op_opt.is_some() {
                    if let Some(slot) = pre_codes.get_mut(pos) {
                        *slot = LinkVal::Int(ERR_UNREADABLE);
                    }
                }
            }
        }
        self.rx_cmds.fetch_add(records.len() as u64, Ordering::Relaxed);
        Ok(LinkVal::List(pre_codes))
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
            let Some(dev) = g.devices.get(idx) else {
                return Err((ERR_NOT_FOUND, "device not found".into()));
            };
            if !dev.mesh_capable {
                return Err((ERR_READONLY, "ERR_READONLY".into()));
            }
            dev.did.clone()
        };
        let (Some(siid_i), Some(aiid_i)) = (arr[1].as_i64(), arr[2].as_i64()) else {
            return Err((E_BAD_REQUEST, "invalid action siid/aiid".into()));
        };
        let (Ok(siid), Ok(aiid)) = (u8::try_from(siid_i), u8::try_from(aiid_i)) else {
            return Err((E_BAD_REQUEST, "action siid/aiid out of u8 range".into()));
        };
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

/// Run UniHome Link v1 TCP (`:18089`) & Unix domain socket server cleanly.
pub async fn run_unihome_link_server(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    cancel: CancellationToken,
) -> Result<()> {
    let (
        data_dir,
        id_dir,
        cfg_did,
        cfg_model,
        cfg_mac,
        cfg_disp,
        bind_host_cfg,
        tcp_port,
        sock_path,
        cfg_key,
        req_unix_auth,
        allow_unframed_tcp_auth,
        server_name,
    ) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            g.core.data_dir.clone(),
            g.core.identity_dir.clone(),
            g.identity.did.trim().to_string(),
            g.identity.model.trim().to_string(),
            g.identity.mac.trim().to_string(),
            g.identity.display_name.trim().to_string(),
            g.unihome_link.host.clone(),
            g.ports.unihome_link_tcp,
            g.ports.unihome_link_sock.clone(),
            g.unihome_link.key.trim().to_string(),
            g.unihome_link.require_auth_on_unix,
            g.unihome_link.allow_unframed_tcp_auth,
            g.unihome_link.server_name.clone(),
        )
    };
    let dd_c = data_dir.clone();
    let trimmed = bind_host_cfg.trim().to_string();
    let (raw_host, auth_key, hub_id) = tokio::task::spawn_blocking(move || {
        let read_json = |p: std::path::PathBuf| -> Option<serde_json::Value> {
            std::fs::read_to_string(p).ok().and_then(|s| serde_json::from_str(&s).ok())
        };
        let jstr = |v: Option<&serde_json::Value>, k: &str| -> String {
            v.and_then(|o| o.get(k))
                .map(|x| match x {
                    serde_json::Value::String(s) => s.trim().to_string(),
                    serde_json::Value::Number(n) => n.to_string(),
                    _ => String::new(),
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_default()
        };
        let file_val = read_json(dd_c.join("local/unihome-link.json"));
        let dinfo = read_json(id_dir.join("current/dinfo.json"));
        let basegw = read_json(dd_c.join("local/basegw_state.json"));
        let offk = read_json(dd_c.join("local/offline-keys.json"));
        let did = [cfg_did, jstr(dinfo.as_ref(), "did"), jstr(basegw.as_ref(), "did")]
            .into_iter()
            .find(|s| !s.is_empty() && s != "0")
            .unwrap_or_default();
        let cat_entry = offk
            .as_ref()
            .and_then(|v| v.get("catalog"))
            .and_then(|c| if did.is_empty() { None } else { c.get(&did) });
        let pick = |items: &[String]| -> String {
            items.iter().find(|s| !s.trim().is_empty()).cloned().unwrap_or_default()
        };
        let disp_fallback = if cfg_disp == "XiaomiHub Native" { String::new() } else { cfg_disp };
        let hub_id = HubSelfIdentity {
            did,
            model: pick(&[jstr(cat_entry, "model"), jstr(dinfo.as_ref(), "model"), cfg_model]),
            mac: pick(&[jstr(dinfo.as_ref(), "mac"), cfg_mac, jstr(cat_entry, "mac")]),
            name: pick(&[
                jstr(cat_entry, "name"),
                jstr(dinfo.as_ref(), "routername"),
                disp_fallback,
                jstr(dinfo.as_ref(), "displayName"),
            ]),
            room: jstr(cat_entry, "room"),
        };
        let json_host = file_val
            .as_ref()
            .and_then(|v| v.get("host").and_then(|x| x.as_str()).map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty());
        let json_key = file_val
            .as_ref()
            .and_then(|v| v.get("key").and_then(|x| x.as_str()).map(|s| s.trim().to_string()))
            .unwrap_or_default();
        let eff_key = if !cfg_key.is_empty() { cfg_key } else { json_key };
        let eff_host = if !trimmed.is_empty() && !matches!(trimmed.as_str(), "0.0.0.0" | "127.0.0.1") {
            trimmed
        } else {
            json_host.unwrap_or_else(|| if trimmed.is_empty() { "127.0.0.1".to_string() } else { trimmed })
        };
        (eff_host, eff_key.into_bytes(), hub_id)
    })
    .await
    .unwrap_or_else(|_| ("127.0.0.1".to_string(), Vec::new(), HubSelfIdentity::default()));
    link_hub.set_hub_identity(hub_id);

    let bind_host = if auth_key.is_empty() && !raw_host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false) {
        tracing::warn!(
            requested_host = %raw_host,
            "UniHome Link key is empty; clamping TCP listener to 127.0.0.1 to prevent unauthenticated LAN exposure"
        );
        "127.0.0.1".to_string()
    } else {
        raw_host
    };
    if !auth_key.is_empty() && allow_unframed_tcp_auth && tcp_port > 0 {
        tracing::warn!(
            host = %bind_host,
            port = tcp_port,
            "unihome_link.allow_unframed_tcp_auth is enabled on a keyed TCP listener; post-handshake frames from legacy clients lack per-frame HMAC"
        );
    }

    {
        let lh = Arc::clone(&link_hub);
        let st = Arc::clone(&store);
        let rs = Arc::clone(&role_state);
        let _ = tokio::task::spawn_blocking(move || lh.seed_from_store(&st, &rs)).await;
    }
    let (mut role_rx, role_drops) = bus.subscribe_tracked("local/central/selfRoleChange", 64);
    let mut last_role_drops = 0u64;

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

    let tcp_sem = Arc::new(tokio::sync::Semaphore::new(MAX_TCP_LINK_CLIENTS));
    let unix_sem = Arc::new(tokio::sync::Semaphore::new(MAX_UNIX_LINK_CLIENTS));

    loop {
        let drop_delta = sync_role_if_lagged(&role_drops, &mut last_role_drops, &link_hub, &role_state);
        if drop_delta > 0 {
            tracing::warn!(
                dropped = drop_delta,
                role = role_state.get(),
                "UniHome Link missed selfRoleChange event(s); resynced role capabilities"
            );
        }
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
                        let Ok(permit) = Arc::clone(&tcp_sem).try_acquire_owned() else {
                            tracing::warn!("UniHome Link TCP client cap ({MAX_TCP_LINK_CLIENTS}) reached; dropping TCP peer");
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
                        let Ok(permit) = Arc::clone(&unix_sem).try_acquire_owned() else {
                            tracing::warn!("UniHome Link Unix client cap ({MAX_UNIX_LINK_CLIENTS}) reached; dropping Unix peer");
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

fn sync_role_if_lagged(
    role_drops: &std::sync::atomic::AtomicU64,
    last_drops: &mut u64,
    link_hub: &UniHomeLinkHub,
    role_state: &HubRoleState,
) -> u64 {
    let cur = role_drops.load(std::sync::atomic::Ordering::Relaxed);
    let delta = cur.saturating_sub(*last_drops);
    *last_drops = cur;
    if delta > 0 {
        link_hub.sync_role_capabilities(role_state);
    }
    delta
}

fn prepare_std_unix_listener(path: &Path) -> Option<std::os::unix::net::UnixListener> {
    if let Some(parent) = path.parent() {
        let mut to_create = Vec::new();
        let mut cur = Some(parent);
        while let Some(d) = cur {
            if d.as_os_str().is_empty() || d.exists() {
                break;
            }
            to_create.push(d.to_path_buf());
            cur = d.parent();
        }
        if std::fs::create_dir_all(parent).is_err() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in to_create {
                if d != Path::new("/tmp") && d != Path::new("/var/tmp") {
                    let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
                }
            }
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return None;
            }
        }
    }
    let file_name = path.file_name()?.to_string_lossy();
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if tmp_path.as_os_str().as_bytes().len() > 103 {
            return None;
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(&tmp_path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return None;
            }
        }
        #[cfg(not(unix))]
        if meta.file_type().is_symlink() {
            return None;
        }
        let _ = std::fs::remove_file(&tmp_path);
    }
    let listener = std::os::unix::net::UnixListener::bind(&tmp_path).ok()?;
    if listener.set_nonblocking(true).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600)).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return None;
        }
    }
    if std::fs::rename(&tmp_path, path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return None;
    }
    Some(listener)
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
    let handshake_deadline = tokio::time::Instant::now()
        + if is_unix {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(5)
        };
    let mut last_rx = tokio::time::Instant::now();

    loop {
        let max_len = if stage == ClientStage::Ready {
            if frame_auth.is_some() { MAX_FRAME + MAC_OVERHEAD } else { MAX_FRAME }
        } else {
            PRE_AUTH_MAX_FRAME
        };
        while let Some((ftype, seq, body)) = if let (ClientStage::Ready, Some(ref mut fa)) = (&stage, &mut frame_auth) {
            match try_decode_raw_frame(&rx_buf, max_len)? {
                Some((payload, used)) => {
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
                    if !key_bytes.is_empty() && !is_unix && !client_wants_frame_auth {
                        if !allow_unframed_tcp_auth {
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
                        tracing::warn!("accepting legacy unframed TCP UniHome Link session due to allow_unframed_tcp_auth=true");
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
                        match hub.handle_get(vals) {
                            Ok(res_val) => {
                                let reply = encode_frame(FT_RESULT, seq, Some(&res_val))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                            Err((code, msg)) => {
                                let err = LinkVal::List(vec![LinkVal::Int(code), LinkVal::Str(msg)]);
                                let reply = encode_frame(FT_ERROR, seq, Some(&err))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                        }
                    }
                    FT_SET => {
                        let vals = body.as_ref().and_then(|v| v.as_list()).unwrap_or(&[]);
                        match hub.handle_set(vals, &role_state, &cancel).await {
                            Ok(res_val) => {
                                let reply = encode_frame(FT_RESULT, seq, Some(&res_val))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                            Err((code, msg)) => {
                                let err = LinkVal::List(vec![LinkVal::Int(code), LinkVal::Str(msg)]);
                                let reply = encode_frame(FT_ERROR, seq, Some(&err))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                        }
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
                        let wire_opt = if let Some(ref mut fa) = frame_auth {
                            fa.tx_seq.checked_add(1).and_then(|next_seq| {
                                let inner = strip_frame_length(&bye).ok()?;
                                let wrapped = wrap_auth_frame(&fa.s2c_key, MAC_DIR_S2C, next_seq, inner).ok()?;
                                fa.tx_seq = next_seq;
                                Some(wrapped)
                            })
                        } else {
                            Some(bye)
                        };
                        if let Some(wire) = wire_opt {
                            let _ = write_all_timed(&mut stream, &wire, Duration::from_millis(200), "unihome link bye").await;
                        }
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
mod tests;
#[cfg(test)]
mod tests_wave2;
