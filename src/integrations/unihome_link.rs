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
        let (tx, _) = broadcast::channel(512);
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
        let mut map = vec![
            ("bridge_online".to_string(), LinkVal::Bool(true)),
            ("devices".to_string(), LinkVal::List(devs)),
            ("props".to_string(), LinkVal::List(props)),
        ];
        drop(g);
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

mod part_1;
pub use self::part_1::run_unihome_link_server;
#[allow(unused_imports)]
use self::part_1::prepare_std_unix_listener;
#[allow(unused_imports)]
use self::part_1::link_write_timed;
#[allow(unused_imports)]
use self::part_1::write_link_wire;

mod part_2;
#[allow(unused_imports)]
use self::part_2::serve_link_client;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_wave2;
