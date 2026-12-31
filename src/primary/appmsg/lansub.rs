//! LAN push subscriptions for Wi-Fi / Ethernet devices, taken only when no other central holds
//! them (see `WIFI_REPORTS.md`, "Subscribing without competing").
//!
//! The official `lan_service` sends a HELLO to every device every 10-50 s. The 32-byte reply
//! carries the device's subscription status (`MSUB <update_ts> PUB <state> <0xFE wildcard>`): the
//! device holds ONE subscription, identified by the `update_ts` the last subscriber chose. The
//! official central re-subscribes (`miIO.sub {version:"2.0", did, update_ts, sub_method:"."}`)
//! whenever that `update_ts` differs from its own, never sends `miIO.unsub` on demotion, and the
//! device then pushes `properties_changed` / `event_occured` to the socket the subscription came
//! from.
//!
//! So two centrals that both followed the official rule would take the device from each other
//! on every HELLO. This module follows a stricter rule so that the native hub never fights:
//!
//! | state | action |
//! |---|---|
//! | not primary (the production central owns the devices) | never runs |
//! | primary for less than [`SubConfig::hold_off`] | HELLO only, no subscription (fast polling covers it) |
//! | device subscribed by someone **after** we became primary | another central is alive: never take it |
//! | device holds an older (stale) subscription, or none | subscribe once |
//! | a device we subscribed now shows a different `update_ts` | someone took it back: let go for good |
//! | a subscribed device changes without pushing (poll watchdog) | let go, keep polling |
//! | role or epoch lost / engine stops | stop at once, no `miIO.unsub` (as official) |
//!
//! Pushes are decrypted with the device token, de-duplicated by request id, acknowledged with
//! `{id, result:{code:0}}` as official, and republished in the official notify shapes on
//! `local/appMsg/notify/iot/<did>` (`origin:"lanPush"`). Only devices a loaded graph listens to
//! are probed.

use super::miio::{next_id, LanTarget, MIIO_PORT};
use super::poll::TOPIC_NOTIFY_PREFIX;
use super::{is_fenced_primary, AppMsgRouter};
use crate::bus::MipsBus;
use crate::secondary::HubRoleState;
use protocols_core::miio::MiioCrypto;
use protocols_core::miio_session::{build_miio_probe, parse_miio_hello_reply, sanitize_miio_json_bytes};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// `origin` of payloads that came from a device push.
pub const ORIGIN: &str = "lanPush";
/// Subscription states in which a wildcard `miIO.sub` is accepted (official `PUB_TYPE` 0, 1, 4).
const SUBSCRIBABLE: [u8; 3] = [0, 1, 4];
const MAX_DEDUPE: usize = 64;
const MAX_PACKET: usize = 4096;
/// Do not subscribe before the host clock has reached a sane post-2023 value.
const MIN_SANE_UNIX: u64 = 1_700_000_000;

/// Subscriber settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubConfig {
    /// How long the primary role must have been held before the first subscription. Longer than
    /// the short outages of the production central (about 30 s seen on 2026-12-01).
    pub hold_off: Duration,
    /// HELLO period per probed device (the official range is 10-50 s).
    pub keepalive: Duration,
    /// Wait for the `miIO.sub` reply.
    pub sub_timeout: Duration,
    /// Most devices probed.
    pub max_devices: usize,
    /// Device UDP port (tests use another).
    pub device_port: u16,
    /// Slack when deciding whether a subscription was made after we became primary.
    pub clock_slack: Duration,
}

impl Default for SubConfig {
    fn default() -> Self {
        Self {
            hold_off: Duration::from_secs(90),
            keepalive: Duration::from_secs(20),
            sub_timeout: Duration::from_secs(5),
            max_devices: 32,
            device_port: MIIO_PORT,
            clock_slack: Duration::from_secs(120),
        }
    }
}

impl SubConfig {
    /// Defaults with `XH_LAN_SUB_HOLD_SECS` (hold-off, 30..=3600; `0` turns subscribing off and
    /// gives `None`).
    pub fn from_env() -> Option<Self> {
        Self::from_var(std::env::var("XH_LAN_SUB_HOLD_SECS").ok().as_deref())
    }

    /// [`SubConfig::from_env`] over an explicit value.
    pub fn from_var(hold: Option<&str>) -> Option<Self> {
        let mut c = Self::default();
        if let Some(s) = hold.and_then(|s| s.trim().parse::<u64>().ok()) {
            if s == 0 {
                return None;
            }
            c.hold_off = Duration::from_secs(s.clamp(30, 3600));
        }
        Some(c)
    }
}

/// State shared between the subscriber and the LAN poller: which devices push, and the last
/// value published for each property (so a push and a poll never report the same change twice).
#[derive(Default)]
pub struct LanPushState {
    inner: Mutex<PushInner>,
}

#[derive(Default)]
struct PushInner {
    pushing: HashSet<String>,
    demoted: HashSet<String>,
    values: HashMap<(String, u32, u32), Value>,
    /// Last subscription timestamp this hub sent, retained to recover a lost reply.
    sent_ts: HashMap<String, u32>,
    /// Confirmed subscription timestamps, retained across graph edits.
    owned_ts: HashMap<String, u32>,
    /// Monotonic count of property pushes per device, used to close the poll/push race.
    push_seq: HashMap<String, u64>,
}

impl LanPushState {
    /// Fresh shared state.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Devices that currently push their state.
    pub fn pushing(&self) -> HashSet<String> {
        self.lock().pushing.clone()
    }

    /// `did` pushes its state.
    pub fn is_pushing(&self, did: &str) -> bool {
        self.lock().pushing.contains(did)
    }

    /// Record `v` as the latest value of `(did, siid, piid)`; `true` when it differs from the
    /// value recorded before (a first value counts as a change only when `first_is_change`).
    pub fn record(&self, did: &str, siid: u32, piid: u32, v: &Value, first_is_change: bool) -> bool {
        let mut g = self.lock();
        match g.values.insert((did.to_string(), siid, piid), v.clone()) {
            Some(old) => old != *v,
            None => first_is_change,
        }
    }

    /// Record a property push and advance its generation. Pushes are forwarded even when the
    /// value is unchanged; the generation only lets a watchdog read wait for a late push.
    pub fn record_push(&self, did: &str, siid: u32, piid: u32, v: &Value) {
        let mut g = self.lock();
        g.values.insert((did.to_string(), siid, piid), v.clone());
        let seq = g.push_seq.entry(did.to_string()).or_default();
        *seq = seq.wrapping_add(1);
    }

    /// Number of property pushes observed for `did` in this primary term.
    pub fn push_seq(&self, did: &str) -> u64 {
        self.lock().push_seq.get(did).copied().unwrap_or(0)
    }

    fn sent_ts(&self, did: &str) -> Option<u32> {
        self.lock().sent_ts.get(did).copied()
    }

    fn remember_sent_ts(&self, did: &str, ts: u32) {
        const MAX_SENT_TS: usize = 256;
        let mut g = self.lock();
        if !g.sent_ts.contains_key(did) && g.sent_ts.len() >= MAX_SENT_TS {
            if let Some(old) = g.sent_ts.keys().next().cloned() {
                g.sent_ts.remove(&old);
            }
        }
        g.sent_ts.insert(did.to_string(), ts);
    }

    fn owned_ts(&self, did: &str) -> Option<u32> {
        self.lock().owned_ts.get(did).copied()
    }

    fn remember_owned_ts(&self, did: &str, ts: u32) {
        const MAX_OWNED_TS: usize = 256;
        let mut g = self.lock();
        if !g.owned_ts.contains_key(did) && g.owned_ts.len() >= MAX_OWNED_TS {
            if let Some(old) = g.owned_ts.keys().next().cloned() {
                g.owned_ts.remove(&old);
            }
        }
        g.owned_ts.insert(did.to_string(), ts);
    }

    fn forget_sent_ts(&self, did: &str) {
        let mut g = self.lock();
        g.sent_ts.remove(did);
        g.owned_ts.remove(did);
    }

    /// Stop treating `did` as a pushing device for the rest of this primary term.
    pub fn demote(&self, did: &str) {
        let mut g = self.lock();
        if g.pushing.remove(did) {
            tracing::warn!(did, "LAN push: device changed without pushing; back to polling");
        }
        g.demoted.insert(did.to_string());
    }

    fn was_demoted(&self, did: &str) -> bool {
        self.lock().demoted.contains(did)
    }

    pub(super) fn set_pushing(&self, did: &str, on: bool) {
        let mut g = self.lock();
        if on {
            g.pushing.insert(did.to_string());
        } else {
            g.pushing.remove(did);
        }
    }

    fn clear_pushing(&self) {
        self.lock().pushing.clear();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PushInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What we know about one probed device.
struct Dev {
    did: String,
    target: LanTarget,
    crypto: MiioCrypto,
    dev_id: Option<u64>,
    stamp: Option<(u32, Instant)>,
    /// `update_ts` of our own subscription, once the device accepted it.
    ours: Option<u32>,
    /// A `miIO.sub` in flight: `(request id, update_ts, sent at)`.
    pending: Option<(u32, u32, Instant)>,
    /// Another central holds it, or it stopped pushing: never subscribe again this term.
    hands_off: bool,
    next_hello: Instant,
    seen: VecDeque<u64>,
}

impl Dev {
    fn stamp_now(&self) -> u32 {
        match self.stamp {
            Some((s, at)) => s.saturating_add(u32::try_from(at.elapsed().as_secs()).unwrap_or(u32::MAX)),
            None => 0,
        }
    }

    fn send_packet(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.crypto.pack(self.dev_id?, self.stamp_now(), plain).ok()
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Decision on one HELLO subscription status.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Ours and live.
    Ours,
    /// Not pushable (Gen 1, unavailable) or not our turn yet.
    Wait,
    /// Someone else subscribed while we were primary, or took ours back.
    HandsOff,
    /// Stale or empty subscription: take it.
    Subscribe,
}

fn verdict(
    status_ts: u32,
    state: u8,
    wildcard: bool,
    ours: Option<u32>,
    held_for: Duration,
    cfg: &SubConfig,
    now_unix: u64,
) -> Verdict {
    if !wildcard || !SUBSCRIBABLE.contains(&state) {
        return Verdict::Wait;
    }
    if now_unix < MIN_SANE_UNIX {
        return Verdict::Wait;
    }
    if let Some(o) = ours {
        return if o == status_ts { Verdict::Ours } else { Verdict::HandsOff };
    }
    // `update_ts` is the subscriber's own wall-clock second. A value newer than the start of our
    // primary term means another central subscribed it while we already were primary: it is alive.
    let term_start = now_unix.saturating_sub(held_for.as_secs()).saturating_sub(cfg.clock_slack.as_secs());
    if status_ts != 0 && u64::from(status_ts) >= term_start {
        return Verdict::HandsOff;
    }
    if held_for < cfg.hold_off {
        return Verdict::Wait;
    }
    Verdict::Subscribe
}

/// Translate one decrypted device push into notify payloads.
pub fn push_payloads(did: &str, msg: &Value) -> Vec<Value> {
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params");
    let u = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64);
    match method {
        "properties_changed" => params
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|it| {
                        let (s, p, v) = (u(it, "siid")?, u(it, "piid")?, it.get("value")?);
                        Some(json!({"did": did, "siid": s, "piid": p, "value": v, "type": "property", "origin": ORIGIN}))
                    })
                    .collect()
            })
            .unwrap_or_default(),
        "event_occured" => {
            let Some(e) = params.filter(|p| p.is_object()) else { return Vec::new() };
            let (Some(s), Some(ei)) = (u(e, "siid"), u(e, "eiid")) else { return Vec::new() };
            let args = e.get("arguments").cloned().filter(Value::is_array).unwrap_or_else(|| json!([]));
            vec![json!({"did": did, "siid": s, "eiid": ei, "arguments": args, "type": "event", "origin": ORIGIN})]
        }
        _ => Vec::new(),
    }
}

/// The subscriber. One UDP socket for HELLOs, subscriptions and pushes (devices push to the
/// address the subscription came from).
pub struct LanSubscriber {
    router: Arc<AppMsgRouter>,
    bus: Arc<MipsBus>,
    shared: Arc<LanPushState>,
    cfg: SubConfig,
    self_did: u64,
    sock: UdpSocket,
    term_start: Instant,
    devs: HashMap<String, Dev>,
    by_ip: HashMap<IpAddr, String>,
}

impl LanSubscriber {
    /// Bind the socket. `self_did` is this hub's device id (the `did` of `miIO.sub`); `0` means
    /// "use [`super::self_did`] when it is known".
    pub async fn new(
        router: Arc<AppMsgRouter>,
        bus: Arc<MipsBus>,
        shared: Arc<LanPushState>,
        cfg: SubConfig,
        self_did: u64,
        bind: Ipv4Addr,
    ) -> std::io::Result<Self> {
        let sock = UdpSocket::bind((bind, 0)).await?;
        Ok(Self {
            router,
            bus,
            shared,
            cfg,
            self_did,
            sock,
            term_start: Instant::now(),
            devs: HashMap::new(),
            by_ip: HashMap::new(),
        })
    }

    /// Track exactly the LAN devices of `dids` (capped).
    async fn refresh(&mut self, mut dids: Vec<String>) {
        dids.sort();
        dids.dedup();
        dids.truncate(self.cfg.max_devices);
        let want: HashSet<String> = dids.iter().cloned().collect();
        self.devs.retain(|d, _| want.contains(d));
        for did in dids {
            if self.devs.contains_key(&did) {
                continue;
            }
            let Some(target) = self.router.lan_target(&did).await else { continue };
            let Ok(crypto) = MiioCrypto::new(&target.token) else { continue };
            let ours = self.shared.owned_ts(&did);
            self.devs.insert(
                did.clone(),
                Dev {
                    did,
                    target,
                    crypto,
                    dev_id: None,
                    stamp: None,
                    ours,
                    pending: None,
                    hands_off: false,
                    next_hello: Instant::now(),
                    seen: VecDeque::new(),
                },
            );
        }
        self.by_ip = self.devs.values().map(|d| (IpAddr::V4(d.target.ip), d.did.clone())).collect();
        let tracked: HashSet<&String> = self.devs.keys().collect();
        for d in self.shared.pushing() {
            if !tracked.contains(&d) {
                self.shared.set_pushing(&d, false);
            }
        }
    }

    async fn send_hellos(&mut self, now: Instant) {
        let probe = build_miio_probe(None);
        let port = self.cfg.device_port;
        let keep = self.cfg.keepalive;
        for d in self.devs.values_mut() {
            if d.next_hello <= now {
                let _ = self.sock.send_to(&probe, (d.target.ip, port)).await;
                d.next_hello = now + keep;
            }
            if let Some((_, _, at)) = d.pending {
                if at.elapsed() > self.cfg.sub_timeout {
                    d.pending = None;
                }
            }
        }
    }

    async fn on_packet(&mut self, buf: &[u8], from: SocketAddr) {
        let Some(did) = self.by_ip.get(&from.ip()).cloned() else { return };
        if buf.len() == 32 {
            self.on_hello(&did, buf).await;
        } else {
            self.on_encrypted(&did, buf, from).await;
        }
    }

    async fn on_hello(&mut self, did: &str, buf: &[u8]) {
        let Some(r) = parse_miio_hello_reply(buf) else { return };
        let held_for = self.term_start.elapsed();
        let now_unix = unix_now();
        let hands_off_prior = self.shared.was_demoted(did);
        let cfg = self.cfg.clone();
        let Some(d) = self.devs.get_mut(did) else { return };
        d.dev_id = Some(r.did);
        d.stamp = Some((r.stamp, Instant::now()));
        let Some(st) = r.sub_status else { return };
        if hands_off_prior {
            d.hands_off = true;
        }
        // A lost `miIO.sub` reply is recovered from the next HELLO carrying the timestamp we sent.
        if d.ours.is_none() && self.shared.sent_ts(did) == Some(st.update_ts) {
            d.ours = Some(st.update_ts);
            self.shared.remember_owned_ts(did, st.update_ts);
        }
        match verdict(st.update_ts, st.state, st.wildcard, d.ours, held_for, &cfg, now_unix) {
            // A device the poll watchdog demoted stays polled for the rest of the term, even
            // though it still carries our subscription.
            Verdict::Ours if !d.hands_off => self.shared.set_pushing(did, true),
            Verdict::Ours => {}
            Verdict::Wait => {}
            Verdict::HandsOff => {
                if !d.hands_off {
                    tracing::info!(did, "LAN push: another central holds this device; not subscribing, polling instead");
                }
                d.hands_off = true;
                d.ours = None;
                self.shared.forget_sent_ts(did);
                self.shared.set_pushing(did, false);
            }
            Verdict::Subscribe if !d.hands_off && d.pending.is_none() => {
                // The hub DID may be imported after start; without one there is nothing to send.
                let Some(self_did) = Some(self.self_did).filter(|d| *d != 0).or_else(super::self_did) else {
                    return;
                };
                let ts = u32::try_from(now_unix).unwrap_or(u32::MAX);
                let id = next_id();
                let plain = json!({"id": id, "method": "miIO.sub", "params": {
                    "version": "2.0", "did": self_did.to_string(), "update_ts": ts, "sub_method": "."
                }})
                .to_string();
                if let Some(pkt) = d.send_packet(plain.as_bytes()) {
                    let _ = self.sock.send_to(&pkt, (d.target.ip, cfg.device_port)).await;
                    self.shared.remember_sent_ts(did, ts);
                    d.pending = Some((id, ts, Instant::now()));
                }
            }
            Verdict::Subscribe => {}
        }
    }

    async fn on_encrypted(&mut self, did: &str, buf: &[u8], from: SocketAddr) {
        let Some(d) = self.devs.get_mut(did) else { return };
        let Ok((_, _, plain)) = d.crypto.unpack(buf) else { return };
        let clean = sanitize_miio_json_bytes(&plain);
        let Ok(msg) = serde_json::from_slice::<Value>(&clean) else { return };
        let id = msg.get("id").and_then(Value::as_u64);
        // Reply to our `miIO.sub`.
        if msg.get("method").is_none() {
            if let (Some((pid, ts, _)), Some(id)) = (d.pending, id) {
                if id == u64::from(pid) {
                    d.pending = None;
                    if msg.pointer("/result/code").and_then(Value::as_i64) == Some(0) {
                        d.ours = Some(ts);
                        self.shared.remember_owned_ts(did, ts);
                        self.shared.set_pushing(did, true);
                        tracing::info!(did, "LAN push: subscribed");
                    }
                }
            }
            return;
        }
        // A push. Acknowledge every one (duplicates included), handle each id once.
        let Some(id) = id else { return };
        let ack = json!({"id": id, "result": {"code": 0}}).to_string();
        if let Some(pkt) = d.send_packet(ack.as_bytes()) {
            let _ = self.sock.send_to(&pkt, from).await;
        }
        if d.seen.contains(&id) {
            return;
        }
        if d.seen.len() >= MAX_DEDUPE {
            d.seen.pop_front();
        }
        d.seen.push_back(id);
        for p in push_payloads(did, &msg) {
            if p["type"] == "property" {
                let (s, pi) = (p["siid"].as_u64().unwrap_or(0) as u32, p["piid"].as_u64().unwrap_or(0) as u32);
                self.shared.record_push(did, s, pi, &p["value"]);
            }
            self.bus.publish(&format!("{TOPIC_NOTIFY_PREFIX}{did}"), p.to_string().into_bytes());
        }
    }

    /// Local UDP address (tests).
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.sock.local_addr()
    }
}

/// Run the subscriber until `cancel` or until the role fence is lost. `listened` returns the
/// devices the loaded graphs listen to (properties and events).
pub async fn run_lan_subscriber<F>(
    mut sub: LanSubscriber,
    listened: F,
    fence: Option<(Arc<HubRoleState>, u64)>,
    cancel: CancellationToken,
) where
    F: Fn() -> Vec<String> + Send,
{
    tracing::info!(hold_off_s = sub.cfg.hold_off.as_secs(), "LAN push subscriber armed");
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_refresh: Option<Instant> = None;
    let mut buf = vec![0u8; MAX_PACKET];
    loop {
        if cancel.is_cancelled() || !is_fenced_primary(&fence) {
            break;
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tick.tick() => {
                if last_refresh.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
                    sub.refresh(listened()).await;
                    last_refresh = Some(Instant::now());
                }
                sub.send_hellos(Instant::now()).await;
            }
            r = sub.sock.recv_from(&mut buf) => {
                if let Ok((n, from)) = r {
                    if !is_fenced_primary(&fence) {
                        break;
                    }
                    let pkt = buf[..n].to_vec();
                    sub.on_packet(&pkt, from).await;
                }
            }
        }
    }
    // As official: no `miIO.unsub`. The returning central re-subscribes on its next HELLO.
    sub.shared.clear_pushing();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> SubConfig {
        SubConfig { hold_off: Duration::from_secs(90), ..SubConfig::default() }
    }

    #[test]
    fn verdict_never_takes_a_device_from_a_live_central() {
        let c = cfg();
        let now = 1_800_000_000u64;
        let held = Duration::from_secs(300);
        // Subscribed 10 s ago, while we were primary: someone else is alive.
        assert_eq!(verdict((now - 10) as u32, 0, true, None, held, &c, now), Verdict::HandsOff);
        // Subscribed long before our term: stale owner, take it.
        assert_eq!(verdict((now - 3600) as u32, 0, true, None, held, &c, now), Verdict::Subscribe);
        // Never subscribed.
        assert_eq!(verdict(0, 1, true, None, held, &c, now), Verdict::Subscribe);
        // Ours.
        assert_eq!(verdict(42, 0, true, Some(42), held, &c, now), Verdict::Ours);
        // Ours replaced by someone: let go.
        assert_eq!(verdict(43, 0, true, Some(42), held, &c, now), Verdict::HandsOff);
    }

    #[test]
    fn verdict_waits_through_the_hold_off_and_for_unsupported_devices() {
        let c = cfg();
        let now = 1_800_000_000u64;
        assert_eq!(verdict(0, 1, true, None, Duration::from_secs(30), &c, now), Verdict::Wait);
        assert_eq!(verdict(0, 1, true, None, Duration::from_secs(300), &c, MIN_SANE_UNIX - 1), Verdict::Wait, "unsynchronised clock");
        assert_eq!(verdict(0, 1, false, None, Duration::from_secs(300), &c, now), Verdict::Wait, "Gen 1");
        assert_eq!(verdict(0, 5, true, None, Duration::from_secs(300), &c, now), Verdict::Wait, "unavailable");
        // A subscription made inside the hold-off is also another central's.
        assert_eq!(verdict((now - 5) as u32, 0, true, None, Duration::from_secs(30), &c, now), Verdict::HandsOff);
    }

    #[test]
    fn pushes_become_official_notify_payloads() {
        let p = push_payloads("d1", &json!({"id": 1, "method": "properties_changed", "params": [
            {"did": "d1", "siid": 2, "piid": 1, "value": true}, {"did": "d1", "siid": 3}
        ]}));
        assert_eq!(p, vec![json!({"did":"d1","siid":2,"piid":1,"value":true,"type":"property","origin":ORIGIN})]);
        let e = push_payloads("d1", &json!({"id": 2, "method": "event_occured", "params":
            {"did": "d1", "siid": 5, "eiid": 1, "arguments": [{"piid": 1, "value": 3}]}}));
        assert_eq!(e[0]["type"], "event");
        assert_eq!(e[0]["arguments"][0]["value"], 3);
        assert!(push_payloads("d1", &json!({"id": 3, "method": "props", "params": {}})).is_empty());
    }

    #[test]
    fn hold_off_config_from_env_values() {
        assert_eq!(SubConfig::from_var(None).unwrap().hold_off, Duration::from_secs(90));
        assert_eq!(SubConfig::from_var(Some("10")).unwrap().hold_off, Duration::from_secs(30));
        assert!(SubConfig::from_var(Some("0")).is_none());
    }

    #[test]
    fn shared_state_dedupes_and_demotes() {
        let s = LanPushState::new();
        assert!(s.record("d", 2, 1, &json!(1), true));
        assert!(!s.record("d", 2, 1, &json!(1), true));
        assert!(s.record("d", 2, 1, &json!(2), true));
        s.set_pushing("d", true);
        assert!(s.is_pushing("d"));
        s.demote("d");
        assert!(!s.is_pushing("d"));
        assert!(s.was_demoted("d"));
        s.remember_sent_ts("d", 123);
        assert_eq!(s.sent_ts("d"), Some(123), "lost reply timestamp is retained");
        s.remember_owned_ts("d", 123);
        assert_eq!(s.owned_ts("d"), Some(123), "confirmed subscription survives a graph refresh");
        s.record_push("d", 2, 1, &json!(2));
        let seq = s.push_seq("d");
        s.record_push("d", 2, 1, &json!(2));
        assert_eq!(s.push_seq("d"), seq + 1, "equal pushes still advance the generation");
    }
}
