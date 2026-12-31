//! LAN property poller: Wi-Fi / Ethernet device state as geek-engine triggers.
//!
//! The official central learns LAN device changes by push: its `lan_service` subscribes each
//! device with the miIO `miIO.sub` command and the device then sends `properties_changed` /
//! `event_occured` to the central over UDP (see `WIFI_REPORTS.md` next to this file). The native
//! hub subscribes only when no other central holds a device (`lansub.rs`); otherwise, and for the
//! first minutes of a primary term, this module polls:
//!
//! * the property set comes from the listeners of the loaded graphs (`(did, siid, piid)`),
//!   re-read every [`PollConfig::idle`]; with no listener nothing is polled;
//! * only devices the router sends over miIO (`connect_type` 0, 8, 12, 23 with ip + token) are
//!   read, with one batched `get_properties` per device every [`PollConfig::interval`] (jittered),
//!   at most [`PollConfig::max_devices`] devices;
//! * the first read is the baseline; afterwards a payload is published on
//!   `local/appMsg/notify/iot/<did>` only when a value changed, in the official notify shape
//!   `{did, siid, piid, value, type:"property"}` (plus `origin:"lanPoll"`);
//! * a device that does not answer is retried with exponential back-off up to
//!   [`PollConfig::max_backoff`];
//! * legacy miIO devices (no MIoT spec, `get_properties` answers `unknown_method`) cannot be
//!   mapped to `siid`/`piid` and are skipped with one log line, then re-checked every
//!   [`PollConfig::recheck`]. Events cannot be polled at all.
//!
//! The poller runs inside the primary geek engine daemon, so it has the same role/epoch fence and
//! ends with it; it also re-checks the fence before every round.

use super::lansub::LanPushState;
use super::miio::{LanTarget, CODE_METHOD_NOT_FOUND};
use super::{is_fenced_primary, AppMsgRouter, PropKey, MAX_BATCH};
use crate::bus::MipsBus;
use crate::secondary::HubRoleState;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Bus topic prefix of device reports (`<prefix><did>`).
pub const TOPIC_NOTIFY_PREFIX: &str = "local/appMsg/notify/iot/";
/// `origin` of the payloads this poller publishes.
pub const ORIGIN: &str = "lanPoll";

/// Poller settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollConfig {
    /// Period between two reads of one device.
    pub interval: Duration,
    /// Spread of each period, in percent of `interval` (both directions).
    pub jitter_pct: u32,
    /// Most devices polled; the others (by `did` order) are left out with a warning.
    pub max_devices: usize,
    /// Time limit of one device read.
    pub timeout: Duration,
    /// Longest back-off after repeated failures.
    pub max_backoff: Duration,
    /// Re-check period of legacy (non-MIoT) devices.
    pub recheck: Duration,
    /// Re-check period of devices that are not LAN routed (the device table may change).
    pub not_lan_recheck: Duration,
    /// Longest sleep between two rounds (also how fast a new listener is picked up).
    pub idle: Duration,
    /// Read period of a device that pushes its state (a watchdog for missed pushes).
    pub watchdog: Duration,
    /// First back-off after a failed read (doubles per failure up to `max_backoff`).
    pub backoff_base: Duration,
}

impl Default for PollConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(2),
            jitter_pct: 20,
            max_devices: 16,
            timeout: Duration::from_secs(3),
            max_backoff: Duration::from_secs(300),
            recheck: Duration::from_secs(1800),
            not_lan_recheck: Duration::from_secs(60),
            idle: Duration::from_secs(2),
            watchdog: Duration::from_secs(60),
            backoff_base: Duration::from_secs(10),
        }
    }
}

impl PollConfig {
    /// Defaults with `XH_LAN_POLL_SECS` (period, 2..=3600 s; `0` turns polling off and gives
    /// `None`) and `XH_LAN_POLL_MAX_DEVICES` (1..=256) applied.
    pub fn from_env() -> Option<Self> {
        Self::from_vars(
            std::env::var("XH_LAN_POLL_SECS").ok().as_deref(),
            std::env::var("XH_LAN_POLL_MAX_DEVICES").ok().as_deref(),
        )
    }

    /// [`PollConfig::from_env`] over explicit values.
    pub fn from_vars(secs: Option<&str>, max_devices: Option<&str>) -> Option<Self> {
        let mut c = Self::default();
        if let Some(s) = secs.and_then(|s| s.trim().parse::<u64>().ok()) {
            if s == 0 {
                return None;
            }
            c.interval = Duration::from_secs(s.clamp(2, 3600));
        }
        if let Some(n) = max_devices.and_then(|s| s.trim().parse::<usize>().ok()) {
            c.max_devices = n.clamp(1, 256);
        }
        Some(c)
    }

    fn jittered(&self, base: Duration, did: &str, seq: u64) -> Duration {
        let span = base.as_millis() as u64 * u64::from(self.jitter_pct.min(90)) / 100;
        if span == 0 {
            return base;
        }
        let h = xxhash_rust::xxh3::xxh3_64(format!("{did}/{seq}").as_bytes());
        let off = h % (2 * span + 1);
        Duration::from_millis((base.as_millis() as u64 + off).saturating_sub(span))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Not read yet.
    New,
    /// Answers MIoT `get_properties`.
    Miot,
    /// Legacy miIO firmware (`unknown_method`).
    Legacy,
    /// Not routed over the LAN.
    NotLan,
}

struct DevState {
    next_due: Instant,
    failures: u32,
    kind: Kind,
    seq: u64,
    last: HashMap<(u32, u32), Value>,
}

enum Outcome {
    NotLan,
    Read(Result<Vec<Value>, crate::primary::geek::node::NodeError>),
}

/// Result of one device read: `did`, the properties asked for and what happened.
type Polled = (String, Vec<(u32, u32)>, Outcome);

/// Poll state of all listened LAN devices.
pub struct LanPoller {
    router: Arc<AppMsgRouter>,
    cfg: PollConfig,
    devs: HashMap<String, DevState>,
    capped: bool,
    shared: Option<Arc<LanPushState>>,
}

impl LanPoller {
    /// Poller over `router` (its device table and miIO client).
    pub fn new(router: Arc<AppMsgRouter>, cfg: PollConfig) -> Self {
        Self { router, cfg, devs: HashMap::new(), capped: false, shared: None }
    }

    /// Share push state with the LAN subscriber: devices that push are read only every
    /// [`PollConfig::watchdog`].
    pub fn with_push_state(mut self, shared: Arc<LanPushState>) -> Self {
        self.shared = Some(shared);
        self
    }

    /// Settings in use.
    pub fn config(&self) -> &PollConfig {
        &self.cfg
    }

    /// Earliest time a device is due again (`None` with nothing to poll).
    pub fn next_due(&self) -> Option<Instant> {
        self.devs.values().map(|d| d.next_due).min()
    }

    /// Number of devices tracked (polled, backed off or skipped).
    pub fn tracked(&self) -> usize {
        self.devs.len()
    }

    /// Read every device of `listened` that is due at `now`; returns the notify payloads of the
    /// values that changed since the previous read.
    pub async fn poll_due(&mut self, listened: &[PropKey], now: Instant) -> Vec<Value> {
        let mut want: BTreeMap<&str, BTreeSet<(u32, u32)>> = BTreeMap::new();
        for (did, s, p) in listened {
            if !did.is_empty() {
                want.entry(did.as_str()).or_default().insert((*s, *p));
            }
        }
        if want.len() > self.cfg.max_devices {
            if !self.capped {
                tracing::warn!(
                    listened = want.len(),
                    max = self.cfg.max_devices,
                    "LAN poller: more listened devices than allowed; the rest are not polled"
                );
                self.capped = true;
            }
            let keep: Vec<&str> = want.keys().take(self.cfg.max_devices).copied().collect();
            want.retain(|d, _| keep.contains(d));
        } else {
            self.capped = false;
        }
        self.devs.retain(|d, _| want.contains_key(d.as_str()));
        let mut tasks: JoinSet<Polled> = JoinSet::new();
        for (did, props) in &want {
            let st = self.devs.entry(did.to_string()).or_insert_with(|| DevState {
                next_due: now,
                failures: 0,
                kind: Kind::New,
                seq: 0,
                last: HashMap::new(),
            });
            st.last.retain(|k, _| props.contains(k));
            if st.next_due > now {
                continue;
            }
            let (router, did, props, timeout) = (Arc::clone(&self.router), did.to_string(), props.iter().copied().collect::<Vec<_>>(), self.cfg.timeout);
            tasks.spawn(async move {
                let Some(t) = router.lan_target(&did).await else { return (did, props, Outcome::NotLan) };
                let r = read_all(&router, &t, &did, &props, timeout).await;
                (did, props, Outcome::Read(r))
            });
        }
        let mut out = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            let Ok((did, props, outcome)) = joined else { continue };
            let Some(st) = self.devs.get_mut(&did) else { continue };
            st.seq = st.seq.wrapping_add(1);
            match outcome {
                Outcome::NotLan => {
                    st.kind = Kind::NotLan;
                    st.last.clear();
                    st.next_due = now + self.cfg.not_lan_recheck;
                }
                Outcome::Read(Err(e)) if e.code == CODE_METHOD_NOT_FOUND => {
                    if st.kind != Kind::Legacy {
                        tracing::info!(
                            did = %did,
                            "LAN poller: legacy miIO device (no MIoT get_properties); its state cannot trigger graphs"
                        );
                    }
                    st.kind = Kind::Legacy;
                    st.last.clear();
                    st.next_due = now + self.cfg.recheck;
                }
                Outcome::Read(Err(e)) => {
                    st.failures = st.failures.saturating_add(1);
                    if st.failures == 1 {
                        tracing::info!(did = %did, code = e.code, "LAN poller: device read failed; backing off");
                    }
                    let back = self.cfg.backoff_base.saturating_mul(1u32 << st.failures.min(10)).min(self.cfg.max_backoff);
                    st.next_due = now + self.cfg.jittered(back, &did, st.seq);
                }
                Outcome::Read(Ok(items)) => {
                    if st.failures > 0 {
                        tracing::info!(did = %did, "LAN poller: device answers again");
                    }
                    st.failures = 0;
                    st.kind = Kind::Miot;
                    for it in items {
                        let code = it.get("code").and_then(Value::as_i64).unwrap_or(0);
                        let (Some(s), Some(p), Some(v)) = (u32_of(&it, "siid"), u32_of(&it, "piid"), it.get("value")) else {
                            continue;
                        };
                        if code != 0 || !props.contains(&(s, p)) {
                            continue;
                        }
                        match st.last.insert((s, p), v.clone()) {
                            Some(old) if old != *v => out.push(json!({
                                "did": did, "siid": s, "piid": p, "value": v, "type": "property", "origin": ORIGIN,
                            })),
                            _ => {}
                        }
                    }
                    let pushing = self.shared.as_ref().is_some_and(|s| s.is_pushing(&did));
                    let base = if pushing { self.cfg.watchdog } else { self.cfg.interval };
                    st.next_due = now + self.cfg.jittered(base, &did, st.seq);
                }
            }
        }
        out
    }
}

fn u32_of(v: &Value, k: &str) -> Option<u32> {
    v.get(k).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok())
}

async fn read_all(
    router: &AppMsgRouter,
    t: &LanTarget,
    did: &str,
    props: &[(u32, u32)],
    timeout: Duration,
) -> Result<Vec<Value>, crate::primary::geek::node::NodeError> {
    let mut out = Vec::with_capacity(props.len());
    for chunk in props.chunks(MAX_BATCH) {
        out.extend(router.lan_read(t, did, chunk, timeout).await?);
    }
    Ok(out)
}

/// Run the poller until `cancel` or until the role fence is lost. `listened` returns the
/// `(did, siid, piid)` the loaded graphs listen to.
pub async fn run_lan_poller<F>(
    router: Arc<AppMsgRouter>,
    bus: Arc<MipsBus>,
    listened: F,
    fence: Option<(Arc<HubRoleState>, u64)>,
    cfg: PollConfig,
    cancel: CancellationToken,
) where
    F: Fn() -> Vec<PropKey> + Send,
{
    run_lan_poller_shared(router, bus, listened, fence, cfg, None, cancel).await
}

/// [`run_lan_poller`] sharing push state with the LAN subscriber: a polled change already
/// published by a push is not published again, and a change a pushing device did not push makes
/// it a polled device again.
pub async fn run_lan_poller_shared<F>(
    router: Arc<AppMsgRouter>,
    bus: Arc<MipsBus>,
    listened: F,
    fence: Option<(Arc<HubRoleState>, u64)>,
    cfg: PollConfig,
    shared: Option<Arc<LanPushState>>,
    cancel: CancellationToken,
) where
    F: Fn() -> Vec<PropKey> + Send,
{
    let idle = cfg.idle;
    let mut poller = LanPoller::new(router, cfg);
    if let Some(s) = &shared {
        poller = poller.with_push_state(Arc::clone(s));
    }
    tracing::info!(interval_s = poller.config().interval.as_secs(), max_devices = poller.config().max_devices, "LAN property poller armed");
    loop {
        if cancel.is_cancelled() || !is_fenced_primary(&fence) {
            break;
        }
        let keys = listened();
        let round = poller.poll_due(&keys, Instant::now());
        let changed = tokio::select! {
            _ = cancel.cancelled() => break,
            c = round => c,
        };
        if !is_fenced_primary(&fence) {
            break;
        }
        for p in changed {
            let did = p["did"].as_str().unwrap_or_default().to_string();
            if let Some(s) = &shared {
                let (si, pi) = (p["siid"].as_u64().unwrap_or(0) as u32, p["piid"].as_u64().unwrap_or(0) as u32);
                let push_seq = s.push_seq(&did);
                if !s.record(&did, si, pi, &p["value"], true) {
                    continue;
                }
                if s.is_pushing(&did) {
                    // A correct push can arrive just after this watchdog read. Give it one second;
                    // its generation changes even when the reported value is identical.
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                    if s.push_seq(&did) != push_seq {
                        continue;
                    }
                    s.demote(&did);
                }
            }
            bus.publish(&format!("{TOPIC_NOTIFY_PREFIX}{did}"), p.to_string().into_bytes());
        }
        let wait = poller
            .next_due()
            .map_or(idle, |d| d.saturating_duration_since(Instant::now()))
            .min(idle)
            .max(Duration::from_millis(10));
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(wait) => {}
        }
    }
}
