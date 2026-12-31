//! MiBeacon object (EID) to MIoT-spec mapping for BLE devices.
//!
//! The official hub reports a BLE device's readings with the real spec ids of its MIoT spec
//! instance (`notify/iot/<did>/property/<siid>.<piid>` and `.../event/<siid>.<eiid>`), and the
//! Geek engine's `deviceInput` nodes are built from those ids. Native publishes BLE values as
//! synthetic `siid 90` properties for UniHome and HA (`mibeacon.rs`), so this module adds the
//! spec-native view next to them. Two sources feed it, as on the official hub:
//!
//! * **Spec objects (EID `0x4000..=0x7FFF`).** Newer devices send objects whose id carries the
//!   spec id: bits 13..10 are the `siid`, bit 9 marks an event, and the low nine bits plus 1000
//!   are the `piid` or `eiid` (`0x4C01` is property 3.1001, `0x560C` is event 5.1012, `0x4A1C`
//!   is event 2.1028). Value types and event arguments come from the per-product
//!   `ble_spec_query_prod` answer that the hub caches in `bt_service_rpc.db`
//!   (`pidrule` / `eidrule`); without it the payload length decides (`float` for the known float
//!   ids, otherwise an unsigned integer).
//! * **Legacy objects (EID below `0x4000`).** Older devices map per model through the rules table
//!   of `appMsgDictionary.db` (`prop.<eid>` / `event.<eid>` to `prop.S.P` / `event.S.E` with a
//!   value expression), evaluated by [`expr`]. Without that file a small built-in table covers
//!   temperature, humidity and battery.
//!
//! Both data files are read from the synced data dir (`share/custom/...`) once at engine start.

mod expr;
#[cfg(test)]
mod tests;

use expr::{Expr, V};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

/// `origin` marker of spec-native bus messages. Consumers that already show the `siid 90`
/// view of the same reading (HA MQTT) skip messages that carry it.
pub const SPEC_ORIGIN: &str = "mibeacon";

/// First spec-object EID and one past the last.
const SPEC_EID_START: u16 = 0x4000;
const SPEC_EID_END: u16 = 0x8000;

/// One spec-native notification for a device.
#[derive(Debug, Clone, PartialEq)]
pub enum SpecMsg {
    Prop { siid: u32, piid: u32, value: Value },
    Event { siid: u32, eiid: u32, args: Vec<(u32, Value)> },
}

impl SpecMsg {
    /// Bus payload published on `local/appMsg/notify/iot/<did>` (official shapes, plus `origin`).
    pub fn to_payload(&self, did: &str) -> Value {
        match self {
            SpecMsg::Prop { siid, piid, value } => {
                json!({"did": did, "siid": siid, "piid": piid, "value": value, "type": "property", "origin": SPEC_ORIGIN})
            }
            SpecMsg::Event { siid, eiid, args } => {
                let arguments: Vec<Value> = args.iter().map(|(p, v)| json!({"piid": p, "value": v})).collect();
                json!({"did": did, "siid": siid, "eiid": eiid, "arguments": arguments, "type": "event", "origin": SPEC_ORIGIN})
            }
        }
    }
}

/// Spec id carried by a spec-object EID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpecId {
    pub is_event: bool,
    pub siid: u32,
    /// `piid` or `eiid`.
    pub id: u32,
}

/// Decode the spec id out of an EID in `0x4000..0x8000`; `None` for any other EID.
pub fn spec_id_of_eid(eid: u16) -> Option<SpecId> {
    if !(SPEC_EID_START..SPEC_EID_END).contains(&eid) {
        return None;
    }
    let siid = u32::from((eid >> 10) & 0x0F);
    if siid == 0 {
        return None;
    }
    Some(SpecId { is_event: eid & 0x0200 != 0, siid, id: 1000 + u32::from(eid & 0x01FF) })
}

// ---------------------------------------------------------------- value types

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ty {
    Bool,
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    Float,
    Double,
}

fn parse_ty(s: &str) -> Option<Ty> {
    Some(match s.to_ascii_lowercase().as_str() {
        "bool" | "boolean" => Ty::Bool,
        "uint8" => Ty::U8,
        "int8" => Ty::I8,
        "uint16" => Ty::U16,
        "int16" => Ty::I16,
        "uint32" => Ty::U32,
        "int32" => Ty::I32,
        "uint64" => Ty::U64,
        "int64" => Ty::I64,
        "float" => Ty::Float,
        "double" => Ty::Double,
        _ => return None,
    })
}

fn ty_len(t: Ty) -> usize {
    match t {
        Ty::Bool | Ty::U8 | Ty::I8 => 1,
        Ty::U16 | Ty::I16 => 2,
        Ty::U32 | Ty::I32 | Ty::Float => 4,
        Ty::U64 | Ty::I64 | Ty::Double => 8,
    }
}

fn f32_json(v: f32) -> Option<Value> {
    if !v.is_finite() {
        return None;
    }
    // Shortest decimal of the f32, so 23.4 stays 23.4 rather than 23.399999618530273.
    v.to_string().parse::<f64>().ok().map(|f| json!(f))
}

/// Decode one little-endian value of type `t` from the start of `d`.
fn decode_ty(t: Ty, d: &[u8]) -> Option<Value> {
    let n = ty_len(t);
    let b = d.get(..n)?;
    Some(match t {
        Ty::Bool => json!(b[0] != 0),
        Ty::U8 => json!(b[0]),
        Ty::I8 => json!(b[0] as i8),
        Ty::U16 => json!(u16::from_le_bytes([b[0], b[1]])),
        Ty::I16 => json!(i16::from_le_bytes([b[0], b[1]])),
        Ty::U32 => json!(u32::from_le_bytes(b.try_into().ok()?)),
        Ty::I32 => json!(i32::from_le_bytes(b.try_into().ok()?)),
        Ty::U64 => json!(u64::from_le_bytes(b.try_into().ok()?)),
        Ty::I64 => json!(i64::from_le_bytes(b.try_into().ok()?)),
        Ty::Float => f32_json(f32::from_le_bytes(b.try_into().ok()?))?,
        Ty::Double => {
            let v = f64::from_le_bytes(b.try_into().ok()?);
            if !v.is_finite() {
                return None;
            }
            json!(v)
        }
    })
}

/// Property ids that carry a 4-byte float when the product rule is not known: temperature,
/// humidity (both encodings), illuminance.
const FLOAT_PIIDS: [u32; 5] = [1001, 1002, 1005, 1007, 1008];

/// Decode `d` by its length when no product rule names the type.
fn decode_by_len(piid: u32, d: &[u8]) -> Option<Value> {
    match d.len() {
        1 => decode_ty(Ty::U8, d),
        2 => decode_ty(Ty::U16, d),
        3 => Some(json!(u32::from(d[0]) | u32::from(d[1]) << 8 | u32::from(d[2]) << 16)),
        4 if FLOAT_PIIDS.contains(&piid) => decode_ty(Ty::Float, d).or_else(|| decode_ty(Ty::U32, d)),
        4 => decode_ty(Ty::U32, d),
        8 => decode_ty(Ty::U64, d),
        _ => None,
    }
}

// ---------------------------------------------------------------- per-product spec rules

/// Types the cached `ble_spec_query_prod` answer gives for one product.
#[derive(Default)]
struct ProductRules {
    props: HashMap<(u32, u32), Ty>,
    events: HashMap<(u32, u32), Vec<(u32, Ty)>>,
}

fn parse_product_rules(ack: &str) -> Option<ProductRules> {
    let v: Value = serde_json::from_str(ack).ok()?;
    let res = v.get("result")?;
    let mut out = ProductRules::default();
    for r in res.get("pidrule").and_then(Value::as_array).into_iter().flatten() {
        let (Some(siid), Some(piid)) = (r.get("siid").and_then(Value::as_u64), r.get("piid").and_then(Value::as_u64)) else {
            continue;
        };
        if let Some(t) = r.get("type").and_then(Value::as_str).and_then(parse_ty) {
            out.props.insert((siid as u32, piid as u32), t);
        }
    }
    for r in res.get("eidrule").and_then(Value::as_array).into_iter().flatten() {
        let (Some(siid), Some(eiid)) = (r.get("siid").and_then(Value::as_u64), r.get("eiid").and_then(Value::as_u64)) else {
            continue;
        };
        let mut args = Vec::new();
        for p in r.get("piids").and_then(Value::as_array).into_iter().flatten() {
            let (Some(piid), Some(t)) =
                (p.get("piid").and_then(Value::as_u64), p.get("type").and_then(Value::as_str).and_then(parse_ty))
            else {
                args.clear();
                break;
            };
            args.push((piid as u32, t));
        }
        let declared = r.get("piids").and_then(Value::as_array).map_or(0, Vec::len);
        if args.len() != declared {
            // A malformed argument list: an event without its arguments would silently miss
            // every argument filter, so the rule is dropped.
            tracing::debug!(siid, eiid, "BLE spec event rule with malformed arguments skipped");
            continue;
        }
        out.events.insert((siid as u32, eiid as u32), args);
    }
    Some(out)
}

// ---------------------------------------------------------------- legacy dictionary rules

struct LegacyRule {
    /// Fixed target (`prop.2.1`), or `None` when `target_expr` chooses it.
    target: Option<String>,
    target_expr: Option<Expr>,
    /// `None` passes the source value through.
    value: Option<Expr>,
}

#[derive(Default)]
struct ModelRules {
    /// By source key, e.g. `prop.4100`.
    rules: HashMap<String, LegacyRule>,
    /// Argument piids of a spec event (`event.2.1`), from `spec_event_arguments`.
    event_args: HashMap<String, Vec<u32>>,
}

const DEFAULT_LEGACY: [(&str, &str, &str); 3] = [
    ("prop.4100", "prop.2.1", r#"printf("%d",parseInt(reverseBytes(subStr(srcValue, 0, 4)), 16, 16))/10"#),
    ("prop.4102", "prop.2.2", r#"printf("%d",parseInt(reverseBytes(subStr(srcValue, 0, 4)), 16, 64))/10"#),
    ("prop.4106", "prop.3.1", "parseInt(subStr(srcValue, 0, 2), 16, 64)"),
];

fn default_rules() -> &'static ModelRules {
    static D: OnceLock<ModelRules> = OnceLock::new();
    D.get_or_init(|| {
        let mut m = ModelRules::default();
        for (src, target, e) in DEFAULT_LEGACY {
            if let Ok(value) = Expr::parse(e) {
                m.rules.insert(src.into(), LegacyRule { target: Some(target.into()), target_expr: None, value: Some(value) });
            }
        }
        m
    })
}

/// Legacy source key `prop.<n>` / `event.<n>` (a single numeric part).
fn is_legacy_src(k: &str) -> bool {
    k.split_once('.').is_some_and(|(kind, n)| matches!(kind, "prop" | "event") && !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

fn load_model_rules(conn: &Connection, model: &str) -> rusqlite::Result<ModelRules> {
    let mut out = ModelRules::default();
    let mut st = conn.prepare(
        "SELECT srcKey, targetKey, targetKeyExpression, valueExpression, valueTranslationType FROM rules \
         WHERE model = ?1 AND (srcKey GLOB 'prop.[0-9]*' OR srcKey GLOB 'event.[0-9]*')",
    )?;
    let rows = st.query_map([model], |r| {
        Ok((
            r.get::<_, Option<String>>(0).ok().flatten(),
            r.get::<_, Option<String>>(1).ok().flatten(),
            r.get::<_, Option<String>>(2).ok().flatten(),
            r.get::<_, Option<String>>(3).ok().flatten(),
            r.get::<_, Option<i64>>(4).ok().flatten(),
        ))
    })?;
    // One bad row is skipped instead of dropping the whole model.
    for row in rows {
        let Ok((Some(src), target, target_expr, value_expr, kind)) = row else { continue };
        if !is_legacy_src(&src) {
            continue;
        }
        let target = target.filter(|t| !t.is_empty());
        let target_expr = match (&target, target_expr.filter(|e| !e.trim().is_empty())) {
            (None, Some(e)) => match Expr::parse(&e) {
                Ok(x) => Some(x),
                Err(_) => continue,
            },
            _ => None,
        };
        if target.is_none() && target_expr.is_none() {
            continue;
        }
        let value = match (kind.unwrap_or(0), value_expr.filter(|e| !e.trim().is_empty())) {
            (4, Some(e)) => match Expr::parse(&e) {
                Ok(x) => Some(x),
                Err(_) => continue,
            },
            (0, _) => None,
            _ => continue,
        };
        out.rules.insert(src, LegacyRule { target, target_expr, value });
    }
    let mut st = conn.prepare("SELECT topic, arguments FROM spec_event_arguments WHERE model = ?1")?;
    let rows = st.query_map([model], |r| Ok((r.get::<_, Option<String>>(0).ok().flatten(), r.get::<_, Option<String>>(1).ok().flatten())))?;
    for row in rows {
        let Ok((Some(topic), Some(args))) = row else { continue };
        if let Ok(p) = serde_json::from_str::<Vec<u32>>(&args) {
            out.event_args.insert(topic, p);
        }
    }
    Ok(out)
}

fn v_to_json(v: &V) -> Option<Value> {
    match v {
        V::Undef => None,
        V::Bool(b) => Some(json!(b)),
        V::Str(s) => Some(json!(s)),
        V::Num(n) if !n.is_finite() => None,
        V::Num(n) if n.fract() == 0.0 && n.abs() < 9e15 => Some(json!(*n as i64)),
        V::Num(n) => Some(json!(n)),
        V::List(l) => l.iter().map(v_to_json).collect::<Option<Vec<_>>>().map(Value::Array),
    }
}

fn parse_target(t: &str) -> Option<(bool, u32, u32)> {
    let mut it = t.split('.');
    let is_event = match it.next()? {
        "prop" => false,
        "event" => true,
        _ => return None,
    };
    let siid = it.next()?.parse().ok()?;
    let id = it.next()?.parse().ok()?;
    it.next().is_none().then_some((is_event, siid, id))
}

impl ModelRules {
    /// Translate one profile message (`prop.<eid>` with a hex string, `event.<eid>` with a
    /// one-element list), the way the official Translator does.
    fn translate_one(&self, kind: &str, eid: u32, src: &V) -> Option<SpecMsg> {
        let rule = self.rules.get(&format!("{kind}.{eid}"))?;
        let target = match (&rule.target, &rule.target_expr) {
            (Some(t), _) => t.clone(),
            (None, Some(e)) => match e.eval(src, None).ok()? {
                V::Str(s) => s,
                _ => return None,
            },
            (None, None) => return None,
        };
        let value = match &rule.value {
            Some(e) => e.eval(src, Some(&target)).ok()?,
            None => src.clone(),
        };
        let (is_event, siid, id) = parse_target(&target)?;
        if !is_event {
            return Some(SpecMsg::Prop { siid, piid: id, value: v_to_json(&value)? });
        }
        let mut args = Vec::new();
        match &value {
            V::Undef => return None,
            V::List(items) if !items.is_empty() => {
                let piids = self.event_args.get(&target)?;
                if piids.len() != items.len() {
                    return None;
                }
                for (p, it) in piids.iter().zip(items) {
                    args.push((*p, v_to_json(it)?));
                }
            }
            _ => {}
        }
        Some(SpecMsg::Event { siid, eiid: id, args })
    }

    fn translate_eid(&self, eid: u16, edata: &[u8]) -> Vec<SpecMsg> {
        let hex = hex::encode(edata);
        let eid = u32::from(eid);
        let is_event = eid <= 4097 || eid >= 12288;
        let mut out = Vec::new();
        if is_event {
            out.extend(self.translate_one("event", eid, &V::List(vec![V::Str(hex)])));
        } else {
            out.extend(self.translate_one("prop", eid, &V::Str(hex)));
        }
        if eid == 15 {
            // The official feed also resets the idle-time properties on this event.
            for p in [4119, 4123] {
                out.extend(self.translate_one("prop", p, &V::Str("00000000".into())));
            }
        }
        out
    }
}

// ---------------------------------------------------------------- catalog

/// Translation data for the authenticated BLE devices, loaded once at engine start.
#[derive(Default)]
pub struct SpecCatalog {
    products: HashMap<u32, ProductRules>,
    /// Per-model legacy rules; `None` when `appMsgDictionary.db` is missing (built-in table).
    legacy: Option<HashMap<String, ModelRules>>,
}

impl SpecCatalog {
    /// Catalog without data files: spec objects decode by length, legacy EIDs use the built-in table.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Read the data files under `data_dir/share/custom` for `models`. Missing or unreadable
    /// files leave the matching part empty.
    pub fn load(data_dir: &Path, models: &HashSet<String>) -> Self {
        let share = data_dir.join("share/custom");
        let mut cat = Self::empty();
        let ro = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let rpc = share.join("bt_service/bt_service_rpc.db");
        if rpc.is_file() {
            match Connection::open_with_flags(&rpc, ro).and_then(|c| load_products(&c)) {
                Ok(p) => cat.products = p,
                Err(e) => tracing::debug!(error = %e, "BLE spec rules unreadable"),
            }
        }
        let dict = share.join("appMsg/appMsgDictionary.db");
        if dict.is_file() {
            match Connection::open_with_flags(&dict, ro) {
                Ok(c) => {
                    let mut map = HashMap::new();
                    for m in models.iter().filter(|m| !m.is_empty()) {
                        match load_model_rules(&c, m) {
                            Ok(r) => {
                                map.insert(m.clone(), r);
                            }
                            Err(e) => tracing::debug!(model = %m, error = %e, "BLE dictionary rules unreadable"),
                        }
                    }
                    cat.legacy = Some(map);
                }
                Err(e) => tracing::debug!(error = %e, "BLE dictionary unreadable"),
            }
        }
        tracing::info!(
            products = cat.products.len(),
            legacy_models = cat.legacy.as_ref().map_or(0, HashMap::len),
            "BLE spec map loaded"
        );
        cat
    }

    /// Spec-native messages for one MiBeacon object of `model` / product `pdid`.
    pub fn translate(&self, model: &str, pdid: u32, eid: u16, edata: &[u8]) -> Vec<SpecMsg> {
        if eid == 0 {
            return Vec::new();
        }
        if let Some(id) = spec_id_of_eid(eid) {
            return self.translate_spec_object(pdid, id, edata).into_iter().collect();
        }
        if eid >= SPEC_EID_END {
            return Vec::new();
        }
        // A model the dictionary has no rules for still gets the built-in sensor table.
        let rules = match &self.legacy {
            Some(map) => map.get(model).filter(|r| !r.rules.is_empty()).unwrap_or_else(|| default_rules()),
            None => default_rules(),
        };
        rules.translate_eid(eid, edata)
    }

    fn translate_spec_object(&self, pdid: u32, id: SpecId, edata: &[u8]) -> Option<SpecMsg> {
        let prod = self.products.get(&pdid);
        if !id.is_event {
            let value = match prod.and_then(|p| p.props.get(&(id.siid, id.id))) {
                Some(t) => decode_ty(*t, edata)?,
                None => decode_by_len(id.id, edata)?,
            };
            return Some(SpecMsg::Prop { siid: id.siid, piid: id.id, value });
        }
        let mut args = Vec::new();
        match prod.and_then(|p| p.events.get(&(id.siid, id.id))) {
            Some(piids) => {
                let mut rest = edata;
                for (piid, t) in piids {
                    // Zero-length objects (button presses) carry no arguments and still fire;
                    // a payload that stops part-way through the declared arguments is dropped.
                    if edata.is_empty() {
                        break;
                    }
                    let v = decode_ty(*t, rest)?;
                    rest = &rest[ty_len(*t)..];
                    args.push((*piid, v));
                }
            }
            None => {
                if let Some(v) = decode_by_len(1, edata) {
                    args.push((1, v));
                }
            }
        }
        Some(SpecMsg::Event { siid: id.siid, eiid: id.id, args })
    }
}

fn load_products(c: &Connection) -> rusqlite::Result<HashMap<u32, ProductRules>> {
    let mut out = HashMap::new();
    let mut st = c.prepare("SELECT req, ack FROM _sync_ble_spec_query_prod")?;
    // A NULL / BLOB cell in one row must not drop every product: read cells as optional text.
    let rows = st.query_map([], |r| Ok((r.get::<_, Option<String>>(0).ok().flatten(), r.get::<_, Option<String>>(1).ok().flatten())))?;
    for row in rows {
        let Ok((Some(req), Some(ack))) = row else { continue };
        if let (Ok(pdid), Some(rules)) = (req.trim().parse::<u32>(), parse_product_rules(&ack)) {
            out.insert(pdid, rules);
        }
    }
    Ok(out)
}

/// Publish `msgs` for `did` on `topic`, one bus message each.
pub fn publish_spec_msgs(bus: &crate::bus::MipsBus, topic: &str, did: &str, msgs: &[SpecMsg]) {
    for m in msgs {
        if let Ok(bytes) = serde_json::to_vec(&m.to_payload(did)) {
            bus.publish(topic, bytes);
        }
    }
}
