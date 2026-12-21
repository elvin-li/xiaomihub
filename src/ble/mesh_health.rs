//! Power-aware three-state BLE Mesh health monitor and Lifeguard observer.
//!
//! Mirrors UniHome Phase-2 `unihome/transports/esphome_mesh/health.py`:
//! - Strict power classification (`Mains`, `Battery`, `Sleepy`, `EventOnly`, `Unknown`).
//! - Passive beacon vs trusted decrypted traffic separation (probes never pollute EMA).
//! - Adaptive EMA/p75 silence timeout and p90 RTT probe timeout with bounded ring buffers.
//! - Generation & trusted-timestamp race protection against delayed probe outcomes.
//! - Lifeguard TX/RX fault isolation, canary checks, and circuit breaker protection.
//! - Per-device learned probe command verification (unverified commands never offline a node).
//! - Hardwired wall-switch vs Flex switch (`灵动开关`) supply bindings.
//! - Shadow Mode and bounded offline-reason diagnostics.

#![allow(dead_code)]

use mesh_core::health::{compute_probe_timeout, compute_silence_timeout, RingBool, RingF64};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
const MAX_PROBE_COMMANDS: usize = 8;
const MAX_DIAG_REASONS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PowerSource {
    Mains,
    Battery,
    Sleepy,
    EventOnly,
    Unknown,
}

impl PowerSource {
    pub fn is_passive_only(self) -> bool {
        matches!(self, Self::Battery | Self::Sleepy | Self::EventOnly)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mains => "mains",
            Self::Battery => "battery",
            Self::Sleepy => "sleepy",
            Self::EventOnly => "event_only",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HealthState {
    Online,
    Suspect,
    Offline,
}

impl HealthState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Suspect => "suspect",
            Self::Offline => "offline",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficSource {
    PassiveBeacon,
    PassivePropEvent,
    ProbeReply,
    ControlAck,
    CachedOrReplay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeOutcome {
    Responded,
    NoResponse,
    TxFailed,
    ProxyDisconnected,
    ScannerUnhealthy,
    Congested,
    CancelledByFreshTraffic,
    UnverifiedCommand,
}

impl ProbeOutcome {
    pub fn is_non_failure(self) -> bool {
        matches!(
            self,
            Self::TxFailed
                | Self::ProxyDisconnected
                | Self::ScannerUnhealthy
                | Self::Congested
                | Self::CancelledByFreshTraffic
                | Self::UnverifiedCommand
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupplyBindingMode {
    ExplicitHardwired,
    FlexSwitch,
    Inferred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthDimensions {
    pub alive: bool,
    pub reachable: bool,
    pub controllable: bool,
    pub fresh: bool,
}

impl HealthDimensions {
    pub fn all(val: bool) -> Self {
        Self {
            alive: val,
            reachable: val,
            controllable: val,
            fresh: val,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCommand {
    pub siid: u32,
    pub piid: u32,
    pub verified: bool,
    pub success_count: u32,
    pub fail_count: u32,
}

impl ProbeCommand {
    pub fn success_rate(&self) -> f64 {
        let total = self.success_count + self.fail_count;
        if total == 0 {
            0.0
        } else {
            self.success_count as f64 / total as f64
        }
    }
}

#[derive(Debug, Clone)]
pub struct PowerSupplyBinding {
    pub switch_did: String,
    pub switch_siid: u32,
    pub light_dids: Vec<String>,
    pub mode: SupplyBindingMode,
}

#[derive(Debug, Clone)]
pub struct HealthMonitorConfig {
    pub min_silence_timeout_s: f64,
    pub max_silence_timeout_s: f64,
    pub fallback_silence_timeout_s: f64,
    pub unknown_silence_timeout_s: f64,
    pub ema_alpha: f64,
    pub ema_min_interval_s: f64,
    pub ema_max_interval_s: f64,
    pub silence_multiplier: f64,
    pub direct_jitter_max_s: f64,
    pub fallback_jitter_max_s: f64,
    pub probe_timeout_s: f64,
    pub min_probe_timeout_s: f64,
    pub max_probe_timeout_s: f64,
    pub probe_max_retries: u32,
    pub retry_backoff_base_s: f64,
    pub offline_backoff_s: f64,
    pub unverified_offline_timeout_s: f64,
    pub battery_timeout_s: f64,
    pub probe_min_interval_s: f64,
    pub startup_grace_min_s: f64,
    pub avalanche_suspect_threshold: usize,
    pub scanner_stale_timeout_s: f64,
    pub breaker_cooldown_s: f64,
    pub tx_fail_breaker_threshold: u32,
    pub shadow_mode: bool,
}

impl Default for HealthMonitorConfig {
    fn default() -> Self {
        Self {
            min_silence_timeout_s: 15.0,
            max_silence_timeout_s: 180.0,
            fallback_silence_timeout_s: 60.0,
            unknown_silence_timeout_s: 180.0,
            ema_alpha: 0.25,
            ema_min_interval_s: 5.0,
            ema_max_interval_s: 90.0,
            silence_multiplier: 3.0,
            direct_jitter_max_s: 5.0,
            fallback_jitter_max_s: 15.0,
            probe_timeout_s: 2.5,
            min_probe_timeout_s: 1.2,
            max_probe_timeout_s: 4.5,
            probe_max_retries: 2,
            retry_backoff_base_s: 0.6,
            offline_backoff_s: 180.0,
            unverified_offline_timeout_s: 900.0,
            battery_timeout_s: 24.0 * 3600.0,
            probe_min_interval_s: 0.5,
            startup_grace_min_s: 30.0,
            avalanche_suspect_threshold: 5,
            scanner_stale_timeout_s: 120.0,
            breaker_cooldown_s: 30.0,
            tx_fail_breaker_threshold: 3,
            shadow_mode: false,
        }
    }
}

pub const WIFI_OVERRIDE_MODELS: &[&str] = &[
    "jdjz.light.grf2",
    "xiaomi.light.bar2",
    "xiaomi.light.lamp34",
];

pub fn is_wifi_override_model(model: &str) -> bool {
    let m = model.trim().to_ascii_lowercase();
    WIFI_OVERRIDE_MODELS.contains(&m.as_str())
}

pub fn classify_power_source(
    model: &str,
    category: &str,
    has_battery_service: bool,
    has_ac_service: bool,
    is_event_only: bool,
) -> PowerSource {
    let m = model.trim().to_ascii_lowercase();
    let cat = category.trim().to_ascii_lowercase();
    const MAINS_OCCUPANCY_MODELS: &[&str] = &[
        "090615.sensor_occupy.mw",
        "090615.sensor_occupy.xw",
        "ainice.sensor_occupy.rd",
        "izq.sensor_occupy.24",
        "izq.sensor_occupy.24n",
        "linp.sensor_occupy.es4b",
        "linp.sensor_occupy.hb01",
        "lumi.motion.ac01",
        "lumi.sensor_occupy.acn01",
        "lumi.sensor_occupy.agl1",
        "rhj.sensor_occupy.l730a",
        "yeelink.sensor_occupy.a",
    ];
    const MAINS_OCCUPANCY_PREFIXES: &[&str] = &[
        "linp.sensor_occupy.",
        "isa.sensor_occupy.",
        "rhj.sensor_occupy.",
    ];
    const EVENT_CATS: &[&str] = &["remote", "button", "knob", "wireless_switch", "doorbell"];
    const EVENT_TOKS: &[&str] = &["wireless_switch", "remote", "button", "knob", "doorbell", ".switch.b"];
    const MAINS_CATS: &[&str] = &[
        "light", "curtain", "cover", "relay", "plug", "outlet", "climate", "gateway", "fan", "heater",
    ];
    const MAINS_TOKS: &[&str] = &[
        "light",
        "bulb",
        "lamp",
        "ceiling",
        "curtain",
        "plug",
        "outlet",
        "relay",
        "aircondition",
        "thermostat",
        "mesh_gateway",
    ];
    const BAT_CATS: &[&str] = &["sensor", "binary_sensor", "lock"];
    const BAT_TOKS: &[&str] = &[".sensor_", ".magnet.", ".motion.", ".lock.", "door_lock", "cateye"];

    if is_event_only || EVENT_CATS.contains(&cat.as_str()) {
        return PowerSource::EventOnly;
    }
    if EVENT_TOKS.iter().any(|t| m.contains(t)) && !MAINS_CATS.contains(&cat.as_str()) {
        return PowerSource::EventOnly;
    }
    if MAINS_OCCUPANCY_MODELS.contains(&m.as_str())
        || MAINS_OCCUPANCY_PREFIXES.iter().any(|p| m.starts_with(p))
    {
        return PowerSource::Mains;
    }
    if BAT_CATS.contains(&cat.as_str())
        || m.starts_with("lock.")
        || (BAT_TOKS.iter().any(|t| m.contains(t)) && !MAINS_TOKS.iter().any(|t| m.contains(t)))
    {
        return PowerSource::Battery;
    }
    if MAINS_CATS.contains(&cat.as_str()) || MAINS_TOKS.iter().any(|t| m.contains(t)) {
        return PowerSource::Mains;
    }
    if cat == "switch" && !EVENT_TOKS.iter().any(|t| m.contains(t)) {
        return PowerSource::Mains;
    }
    if has_battery_service && !has_ac_service {
        return PowerSource::Battery;
    }
    if has_ac_service {
        return PowerSource::Mains;
    }
    PowerSource::Unknown
}



#[derive(Debug, Default)]
pub struct LifeguardObserver {
    pub proxy_connected: bool,
    pub subscription_conflict: bool,
    pub last_any_rx: Option<Instant>,
    pub tx_fail_streak: u32,
    pub consec_congestion: u32,
    pub breaker_open_until: Option<Instant>,
    pub breaker_reason: &'static str,
    pub canary_checks: u64,
    pub canary_failures: u64,
    pub breaker_trips: u64,
    pub last_canary_ok: Option<Instant>,
}

impl LifeguardObserver {
    pub fn record_rx(&mut self, now: Instant) {
        self.last_any_rx = Some(match self.last_any_rx {
            Some(prev) if prev > now => prev,
            _ => now,
        });
    }

    pub fn record_tx_result(&mut self, ok: bool, now: Instant, threshold: u32, cooldown_s: f64) {
        if ok {
            self.tx_fail_streak = 0;
            return;
        }
        self.tx_fail_streak += 1;
        if self.tx_fail_streak >= threshold.max(1) {
            self.trip_breaker(now, "tx_fail_streak", cooldown_s);
        }
    }

    pub fn is_rx_healthy(&self, now: Instant, stale_timeout_s: f64, has_active: bool) -> bool {
        if !self.proxy_connected || self.subscription_conflict {
            return false;
        }
        if !has_active {
            return true;
        }
        match self.last_any_rx {
            None => true,
            Some(ts) => now.saturating_duration_since(ts).as_secs_f64() < stale_timeout_s.max(5.0),
        }
    }

    pub fn is_breaker_open(&self, now: Instant) -> bool {
        matches!(self.breaker_open_until, Some(until) if now < until)
    }

    pub fn trip_breaker(&mut self, now: Instant, reason: &'static str, cooldown_s: f64) {
        let until = now + Duration::from_secs_f64(cooldown_s.max(1.0));
        if matches!(self.breaker_open_until, Some(prev) if prev >= until) {
            return;
        }
        self.breaker_open_until = Some(until);
        self.breaker_reason = reason;
        self.breaker_trips += 1;
    }

    pub fn select_canary(&self, tracker: &MeshHealthTracker, exclude_did: &str) -> Option<String> {
        tracker
            .records
            .values()
            .filter(|r| {
                r.did != exclude_did
                    && !r.power_source.is_passive_only()
                    && r.state == HealthState::Online
                    && r.last_trusted.is_some()
            })
            .max_by_key(|r| r.last_trusted)
            .map(|r| r.did.clone())
    }
}

#[derive(Debug, Clone)]
pub struct DeviceHealthRecord {
    pub did: String,
    pub power_source: PowerSource,
    pub state: HealthState,
    pub shadow_state: HealthState,
    pub last_seen: Instant,
    pub last_trusted: Option<Instant>,
    pub last_beacon: Option<Instant>,
    pub generation: u64,
    pub ema_interval_s: Option<f64>,
    pub retry_count: u32,
    pub next_probe_at: Option<Instant>,
    pub grace_until: Instant,
    pub jitter_s: f64,
    pub has_periodic_traffic: bool,
    pub dimensions: HealthDimensions,
    pub passive_intervals: RingF64,
    pub rtt_samples_ms: RingF64,
    pub probe_outcomes: RingBool,
    pub probe_commands: Vec<ProbeCommand>,
    pub best_proxy: String,
    pub probe_inflight: bool,
    pub offline_reason: &'static str,
    pub suspect_reason: &'static str,
}

impl DeviceHealthRecord {
    pub fn packet_loss_rate(&self) -> f64 {
        self.probe_outcomes.loss_rate()
    }
}

pub struct MeshHealthTracker {
    pub config: HealthMonitorConfig,
    pub records: HashMap<String, DeviceHealthRecord>,
    supply_bindings: HashMap<(String, u32), Vec<PowerSupplyBinding>>,
    outcome_counts: HashMap<ProbeOutcome, u64>,
    pub shadow_deltas: u64,
    offline_reasons: VecDeque<(String, &'static str)>,
}

impl MeshHealthTracker {
    pub fn new(config: HealthMonitorConfig) -> Self {
        Self {
            config,
            records: HashMap::new(),
            supply_bindings: HashMap::new(),
            outcome_counts: HashMap::new(),
            shadow_deltas: 0,
            offline_reasons: VecDeque::with_capacity(MAX_DIAG_REASONS),
        }
    }

    pub fn register(&mut self, did: &str, power_source: PowerSource, now: Instant, initial_online: bool) {
        let cfg = &self.config;
        let grace = now + Duration::from_secs_f64(cfg.startup_grace_min_s.max(0.0));
        let state = if initial_online { HealthState::Online } else { HealthState::Offline };
        self.records.insert(
            did.to_string(),
            DeviceHealthRecord {
                did: did.to_string(),
                power_source,
                state,
                shadow_state: state,
                last_seen: now,
                last_trusted: if initial_online { Some(now) } else { None },
                last_beacon: None,
                generation: 0,
                ema_interval_s: None,
                retry_count: 0,
                next_probe_at: if initial_online {
                    None
                } else {
                    Some(now + Duration::from_secs_f64(cfg.offline_backoff_s.max(0.0)))
                },
                grace_until: grace,
                jitter_s: 0.0,
                has_periodic_traffic: false,
                dimensions: HealthDimensions::all(initial_online),
                passive_intervals: RingF64::default(),
                rtt_samples_ms: RingF64::default(),
                probe_outcomes: RingBool::default(),
                probe_commands: Vec::new(),
                best_proxy: String::new(),
                probe_inflight: false,
                offline_reason: "",
                suspect_reason: "",
            },
        );
    }

    pub fn register_probe_candidate(&mut self, did: &str, siid: u32, piid: u32, verified: bool) {
        let Some(rec) = self.records.get_mut(did) else {
            return;
        };
        if let Some(existing) = rec.probe_commands.iter_mut().find(|c| c.siid == siid && c.piid == piid) {
            if verified {
                existing.verified = true;
            }
            return;
        }
        if rec.probe_commands.len() >= MAX_PROBE_COMMANDS {
            let idx = rec
                .probe_commands
                .iter()
                .position(|c| !c.verified)
                .unwrap_or(rec.probe_commands.len() - 1);
            rec.probe_commands.remove(idx);
        }
        rec.probe_commands.push(ProbeCommand {
            siid,
            piid,
            verified,
            success_count: 0,
            fail_count: 0,
        });
    }

    pub fn select_probe_command(&self, did: &str) -> Option<ProbeCommand> {
        let rec = self.records.get(did)?;
        if rec.probe_commands.is_empty() {
            return None;
        }
        let has_verified = rec.probe_commands.iter().any(|c| c.verified);
        rec.probe_commands
            .iter()
            .filter(|c| !has_verified || c.verified)
            .max_by(|a, b| {
                a.verified
                    .cmp(&b.verified)
                    .then_with(|| a.success_rate().partial_cmp(&b.success_rate()).unwrap_or(std::cmp::Ordering::Equal))
                    .then_with(|| a.success_count.cmp(&b.success_count))
                    .then_with(|| b.fail_count.cmp(&a.fail_count))
            })
            .cloned()
    }

    pub fn register_supply_binding(&mut self, binding: PowerSupplyBinding) {
        self.supply_bindings
            .entry((binding.switch_did.clone(), binding.switch_siid))
            .or_default()
            .push(binding);
    }

    pub fn on_switch_state_change(
        &mut self,
        switch_did: &str,
        switch_siid: u32,
        is_on: bool,
        is_flex_mode: bool,
        now: Instant,
    ) -> Vec<String> {
        if is_flex_mode {
            return Vec::new();
        }
        let Some(bindings) = self.supply_bindings.get(&(switch_did.to_string(), switch_siid)).cloned() else {
            return Vec::new();
        };
        let mut affected = Vec::new();
        for binding in bindings {
            if binding.mode == SupplyBindingMode::FlexSwitch {
                continue;
            }
            let reason = if binding.mode == SupplyBindingMode::ExplicitHardwired {
                "switch_power_off"
            } else {
                "inferred_switch_off"
            };
            for light_did in &binding.light_dids {
                if !is_on {
                    if self.submit_suspect_evidence(light_did, reason, now, None) {
                        affected.push(light_did.clone());
                    }
                } else if binding.mode == SupplyBindingMode::ExplicitHardwired {
                    if let Some(rec) = self.records.get_mut(light_did) {
                        if rec.state == HealthState::Offline {
                            rec.next_probe_at = Some(now);
                            affected.push(light_did.clone());
                        }
                    }
                }
            }
        }
        affected
    }

    fn push_offline_reason(&mut self, did: &str, reason: &'static str) {
        self.offline_reasons.retain(|(d, _)| d != did);
        if self.offline_reasons.len() >= MAX_DIAG_REASONS {
            self.offline_reasons.pop_front();
        }
        self.offline_reasons.push_back((did.to_string(), reason));
    }

    /// Returns `true` ONLY on an immediate `Offline -> Online` transition from trusted traffic.
    pub fn record_seen(
        &mut self,
        did: &str,
        source: TrafficSource,
        now: Instant,
        rtt_ms: Option<f64>,
        proxy: Option<&str>,
        cmd_key: Option<(u32, u32)>,
    ) -> bool {
        if source == TrafficSource::CachedOrReplay {
            return false;
        }
        let cfg = self.config.clone();
        let Some(rec) = self.records.get_mut(did) else {
            return false;
        };
        if let Some(ms) = rtt_ms {
            if ms.is_finite() && ms >= 0.0 {
                rec.rtt_samples_ms.push(ms);
            }
        }
        if let Some(p) = proxy {
            if !p.is_empty() {
                rec.best_proxy = p.to_string();
            }
        }
        if source == TrafficSource::PassiveBeacon {
            if let Some(prev) = rec.last_beacon {
                let dt = now.saturating_duration_since(prev).as_secs_f64();
                if dt >= 1.0 {
                    let clamped = dt.clamp(cfg.ema_min_interval_s, cfg.ema_max_interval_s);
                    rec.passive_intervals.push(clamped);
                    rec.ema_interval_s = Some(match rec.ema_interval_s {
                        None => clamped,
                        Some(ema) => (cfg.ema_alpha * clamped + (1.0 - cfg.ema_alpha) * ema)
                            .clamp(cfg.ema_min_interval_s, cfg.ema_max_interval_s),
                    });
                    rec.has_periodic_traffic = true;
                }
            }
            rec.last_beacon = Some(now);
            rec.last_seen = now;
            rec.dimensions.alive = true;
            rec.dimensions.fresh = true;
            if rec.state == HealthState::Offline {
                if rec.power_source.is_passive_only() {
                    rec.state = HealthState::Online;
                    rec.shadow_state = HealthState::Online;
                    rec.offline_reason = "";
                    rec.generation = rec.generation.wrapping_add(1);
                    rec.last_trusted = Some(now);
                    return true;
                }
                rec.state = HealthState::Suspect;
                rec.suspect_reason = "beacon_seen_after_offline";
                rec.retry_count = 0;
                rec.next_probe_at = Some(now);
                return false;
            }
            if rec.state == HealthState::Suspect && rec.dimensions.controllable {
                rec.state = HealthState::Online;
                rec.shadow_state = HealthState::Online;
                rec.suspect_reason = "";
                rec.retry_count = 0;
                rec.next_probe_at = None;
            }
            return false;
        }

        rec.generation = rec.generation.wrapping_add(1);
        rec.last_trusted = Some(now);
        rec.last_seen = now;
        rec.retry_count = 0;
        rec.suspect_reason = "";
        rec.offline_reason = "";
        rec.next_probe_at = None;
        rec.dimensions = HealthDimensions::all(true);
        let prev = rec.state;
        rec.state = HealthState::Online;
        rec.shadow_state = HealthState::Online;
        if let Some((si, pi)) = cmd_key {
            self.register_probe_candidate(did, si, pi, true);
        }
        prev == HealthState::Offline
    }

    pub fn submit_suspect_evidence(
        &mut self,
        did: &str,
        reason: &'static str,
        now: Instant,
        generation: Option<u64>,
    ) -> bool {
        let Some(rec) = self.records.get_mut(did) else {
            return false;
        };
        if rec.power_source.is_passive_only() {
            return false;
        }
        if let Some(g) = generation {
            if g != rec.generation {
                *self.outcome_counts.entry(ProbeOutcome::CancelledByFreshTraffic).or_insert(0) += 1;
                return false;
            }
        }
        match rec.state {
            HealthState::Online => {
                rec.state = HealthState::Suspect;
                rec.suspect_reason = reason;
                rec.retry_count = 0;
                rec.next_probe_at = Some(now);
                true
            }
            HealthState::Suspect => {
                rec.next_probe_at = Some(match rec.next_probe_at {
                    Some(prev) if prev < now => prev,
                    _ => now,
                });
                if rec.suspect_reason.is_empty() {
                    rec.suspect_reason = reason;
                }
                true
            }
            HealthState::Offline => false,
        }
    }

    pub fn silence_timeout_s(&self, rec: &DeviceHealthRecord) -> f64 {
        let cfg = &self.config;
        compute_silence_timeout(
            rec.has_periodic_traffic,
            rec.ema_interval_s,
            rec.passive_intervals.percentile(0.75),
            rec.power_source == PowerSource::Unknown,
            rec.packet_loss_rate(),
            rec.jitter_s,
            cfg.min_silence_timeout_s,
            cfg.max_silence_timeout_s,
            cfg.fallback_silence_timeout_s,
            cfg.unknown_silence_timeout_s,
            cfg.silence_multiplier,
            cfg.direct_jitter_max_s,
            cfg.fallback_jitter_max_s,
        )
    }

    pub fn probe_timeout_s(&self, rec: &DeviceHealthRecord) -> f64 {
        let cfg = &self.config;
        compute_probe_timeout(
            rec.rtt_samples_ms.percentile(0.90),
            rec.packet_loss_rate(),
            cfg.probe_timeout_s,
            cfg.min_probe_timeout_s,
            cfg.max_probe_timeout_s,
        )
    }

    pub fn evaluate_due(&mut self, now: Instant) -> (Vec<String>, Vec<String>) {
        let cfg = self.config.clone();
        let mut suspect_due = Vec::new();
        let mut offline_due = Vec::new();
        let mut newly_offline = Vec::new();
        let keys: Vec<String> = self.records.keys().cloned().collect();
        for did in keys {
            let (action, silent_t) = {
                let rec = &self.records[&did];
                (rec.power_source, self.silence_timeout_s(rec))
            };
            if action == PowerSource::EventOnly {
                continue;
            }
            if matches!(action, PowerSource::Battery | PowerSource::Sleepy) {
                let expired = {
                    let rec = &self.records[&did];
                    rec.state == HealthState::Online
                        && now.saturating_duration_since(rec.last_seen).as_secs_f64() > cfg.battery_timeout_s
                };
                if expired {
                    if let Some(rec) = self.records.get_mut(&did) {
                        rec.shadow_state = HealthState::Offline;
                        if cfg.shadow_mode {
                            self.shadow_deltas += 1;
                        } else {
                            rec.state = HealthState::Offline;
                            rec.offline_reason = "battery_timeout";
                            rec.dimensions = HealthDimensions::all(false);
                            self.push_offline_reason(&did, "battery_timeout");
                            newly_offline.push(did);
                        }
                    }
                }
                continue;
            }
            let rec = self.records.get_mut(&did).unwrap();
            if rec.probe_inflight {
                continue;
            }
            match rec.state {
                HealthState::Online => {
                    if now >= rec.grace_until
                        && now.saturating_duration_since(rec.last_seen).as_secs_f64() > silent_t
                    {
                        rec.state = HealthState::Suspect;
                        rec.suspect_reason = "silence_timeout";
                        rec.retry_count = 0;
                        rec.next_probe_at = Some(now);
                        suspect_due.push(did);
                    }
                }
                HealthState::Suspect => {
                    let has_verified = rec.probe_commands.iter().any(|c| c.verified);
                    let max_retries = cfg.probe_max_retries.max(1);
                    let all_exhausted = rec.probe_commands.is_empty()
                        || rec.probe_commands.iter().all(|c| c.fail_count >= max_retries);
                    let unv_timeout = cfg.unverified_offline_timeout_s.max(silent_t * 3.0);
                    if !has_verified
                        && all_exhausted
                        && cfg.unverified_offline_timeout_s > 0.0
                        && now.saturating_duration_since(rec.last_seen).as_secs_f64() > unv_timeout
                    {
                        rec.shadow_state = HealthState::Offline;
                        let backoff = Duration::from_secs_f64(cfg.offline_backoff_s.max(0.0));
                        rec.next_probe_at = Some(now + backoff);
                        if cfg.shadow_mode {
                            self.shadow_deltas += 1;
                        } else {
                            rec.state = HealthState::Offline;
                            rec.offline_reason = "unverified_silence_timeout";
                            rec.dimensions = HealthDimensions::all(false);
                            self.push_offline_reason(&did, "unverified_silence_timeout");
                            newly_offline.push(did);
                        }
                    } else if matches!(rec.next_probe_at, Some(at) if now >= at) {
                        suspect_due.push(did);
                    }
                }
                HealthState::Offline => {
                    if cfg.offline_backoff_s > 0.0 && matches!(rec.next_probe_at, Some(at) if now >= at) {
                        offline_due.push(did);
                    }
                }
            }
        }
        suspect_due.extend(offline_due);
        (suspect_due, newly_offline)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_probe_result(
        &mut self,
        did: &str,
        outcome: ProbeOutcome,
        start_generation: Option<u64>,
        start_trusted: Option<Instant>,
        rtt_ms: Option<f64>,
        proxy: Option<&str>,
        cmd_key: Option<(u32, u32)>,
        cmd_verified: bool,
        now: Instant,
    ) -> Option<bool> {
        let cfg = self.config.clone();
        {
            let rec = self.records.get(did)?;
            if outcome != ProbeOutcome::Responded {
                let stale_gen = start_generation.is_some_and(|g| rec.generation != g);
                let newer_trusted = matches!((start_trusted, rec.last_trusted), (Some(st), Some(lt)) if lt > st);
                if stale_gen || newer_trusted {
                    *self.outcome_counts.entry(ProbeOutcome::CancelledByFreshTraffic).or_insert(0) += 1;
                    return None;
                }
            }
        }
        *self.outcome_counts.entry(outcome).or_insert(0) += 1;
        if outcome == ProbeOutcome::Responded {
            if let Some(rec) = self.records.get_mut(did) {
                rec.probe_outcomes.push(true);
                if let Some((si, pi)) = cmd_key {
                    if let Some(c) = rec.probe_commands.iter_mut().find(|c| c.siid == si && c.piid == pi) {
                        c.verified = true;
                        c.success_count += 1;
                    }
                }
            }
            let woke = self.record_seen(did, TrafficSource::ProbeReply, now, rtt_ms, proxy, cmd_key);
            return if woke { Some(true) } else { None };
        }
        if outcome.is_non_failure() {
            if let Some(rec) = self.records.get_mut(did) {
                match rec.state {
                    HealthState::Suspect => {
                        let delay = cfg.retry_backoff_base_s * 1.5_f64.powi(rec.retry_count.min(4) as i32);
                        rec.next_probe_at = Some(now + Duration::from_secs_f64(delay));
                    }
                    HealthState::Offline => {
                        rec.next_probe_at = Some(now + Duration::from_secs_f64(cfg.offline_backoff_s.max(0.0)));
                    }
                    HealthState::Online => {}
                }
            }
            return None;
        }
        if !cmd_verified {
            *self.outcome_counts.entry(ProbeOutcome::UnverifiedCommand).or_insert(0) += 1;
            if let Some(rec) = self.records.get_mut(did) {
                if let Some((si, pi)) = cmd_key {
                    if let Some(c) = rec.probe_commands.iter_mut().find(|c| c.siid == si && c.piid == pi) {
                        c.fail_count += 1;
                    }
                }
                match rec.state {
                    HealthState::Suspect => {
                        let has_untried = rec.probe_commands.iter().any(|c| c.fail_count == 0);
                        let delay = if has_untried {
                            cfg.retry_backoff_base_s
                        } else {
                            let min_fails = rec.probe_commands.iter().map(|c| c.fail_count).min().unwrap_or(1);
                            let exp = (min_fails.saturating_sub(1)).min(12) as i32;
                            let raw_delay = cfg.retry_backoff_base_s * 1.5_f64.powi(exp);
                            if cfg.offline_backoff_s > 0.0 {
                                raw_delay.min(cfg.offline_backoff_s.max(cfg.retry_backoff_base_s))
                            } else {
                                raw_delay
                            }
                        };
                        rec.next_probe_at = Some(now + Duration::from_secs_f64(delay.max(0.0)));
                    }
                    HealthState::Offline => {
                        rec.next_probe_at = Some(now + Duration::from_secs_f64(cfg.offline_backoff_s.max(0.0)));
                    }
                    HealthState::Online => {}
                }
            }
            return None;
        }
        let mut mark_offline = false;
        let mut reason = "probe_timeout";
        if let Some(rec) = self.records.get_mut(did) {
            rec.probe_outcomes.push(false);
            if let Some((si, pi)) = cmd_key {
                if let Some(c) = rec.probe_commands.iter_mut().find(|c| c.siid == si && c.piid == pi) {
                    c.fail_count += 1;
                }
            }
            match rec.state {
                HealthState::Suspect => {
                    rec.retry_count += 1;
                    if rec.retry_count >= cfg.probe_max_retries.max(1) {
                        rec.shadow_state = HealthState::Offline;
                        if cfg.shadow_mode {
                            self.shadow_deltas += 1;
                            rec.next_probe_at = Some(now + Duration::from_secs_f64(cfg.offline_backoff_s.max(0.0)));
                        } else {
                            reason = if rec.suspect_reason.is_empty() { "probe_timeout" } else { rec.suspect_reason };
                            rec.state = HealthState::Offline;
                            rec.offline_reason = reason;
                            rec.dimensions = HealthDimensions::all(false);
                            rec.next_probe_at = Some(now + Duration::from_secs_f64(cfg.offline_backoff_s.max(0.0)));
                            mark_offline = true;
                        }
                    } else {
                        let delay = cfg.retry_backoff_base_s * 1.5_f64.powi((rec.retry_count - 1) as i32);
                        rec.next_probe_at = Some(now + Duration::from_secs_f64(delay));
                    }
                }
                HealthState::Offline => {
                    rec.next_probe_at = Some(now + Duration::from_secs_f64(cfg.offline_backoff_s.max(0.0)));
                }
                HealthState::Online => {}
            }
        }
        if mark_offline {
            self.push_offline_reason(did, reason);
            Some(false)
        } else {
            None
        }
    }

    pub fn suspect_count(&self) -> usize {
        self.records.values().filter(|r| r.state == HealthState::Suspect).count()
    }

    pub fn avalanche_detected(&self) -> bool {
        self.suspect_count() > self.config.avalanche_suspect_threshold
    }

    pub fn has_active_devices(&self) -> bool {
        self.records.values().any(|r| !r.power_source.is_passive_only())
    }

    pub fn is_device_offline_authoritative(&self, did: &str, proxy_up: bool) -> bool {
        if !proxy_up || did.starts_with("blt.") || did.starts_with("proxy.") {
            return false;
        }
        self.records
            .get(did)
            .is_some_and(|rec| rec.state == HealthState::Offline && !rec.power_source.is_passive_only())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_power_sources() {
        assert_eq!(classify_power_source("lemesh.light.wy0c15", "light", false, false, false), PowerSource::Mains);
        assert_eq!(classify_power_source("miaomiaoce.sensor_ht.t2", "sensor", true, false, false), PowerSource::Battery);
        assert_eq!(classify_power_source("lumi.remote.b186acn01", "remote", true, false, false), PowerSource::EventOnly);
        assert_eq!(classify_power_source("vendor.unknown.x1", "", false, false, false), PowerSource::Unknown);
    }

    #[test]
    fn three_state_ema_isolation_and_generation_race() {
        let mut cfg = HealthMonitorConfig::default();
        cfg.startup_grace_min_s = 0.0;
        cfg.probe_max_retries = 2;
        cfg.retry_backoff_base_s = 0.5;
        let t0 = Instant::now();
        let mut tracker = MeshHealthTracker::new(cfg);
        tracker.register("spot1", PowerSource::Mains, t0, true);
        tracker.register_probe_candidate("spot1", 2, 1, true);

        for i in 1..=4 {
            assert!(!tracker.record_seen("spot1", TrafficSource::PassiveBeacon, t0 + Duration::from_secs(i * 5), None, None, None));
        }
        let ema_before = tracker.records["spot1"].ema_interval_s;
        // Probe reply must not pollute passive EMA.
        tracker.record_seen("spot1", TrafficSource::ProbeReply, t0 + Duration::from_secs(90), Some(1200.0), Some("px1"), Some((2, 1)));
        assert_eq!(tracker.records["spot1"].ema_interval_s, ema_before);
        assert!(tracker.probe_timeout_s(&tracker.records["spot1"]) > tracker.config.probe_timeout_s);

        // Generation race cancels stale probe.
        let gen0 = tracker.records["spot1"].generation;
        let trusted0 = tracker.records["spot1"].last_trusted;
        assert!(tracker.submit_suspect_evidence("spot1", "set_timeout", t0 + Duration::from_secs(91), None));
        tracker.record_seen("spot1", TrafficSource::PassivePropEvent, t0 + Duration::from_secs(92), None, None, None);
        assert_eq!(
            tracker.record_probe_result("spot1", ProbeOutcome::NoResponse, Some(gen0), trusted0, None, None, Some((2, 1)), true, t0 + Duration::from_secs(93)),
            None
        );
        assert_eq!(tracker.records["spot1"].state, HealthState::Online);

        // Cached replay ignored.
        let gen1 = tracker.records["spot1"].generation;
        assert!(!tracker.record_seen("spot1", TrafficSource::CachedOrReplay, t0 + Duration::from_secs(94), None, None, None));
        assert_eq!(tracker.records["spot1"].generation, gen1);
    }

    #[test]
    fn battery_event_only_supply_binding_and_shadow_mode() {
        let mut cfg = HealthMonitorConfig::default();
        cfg.startup_grace_min_s = 0.0;
        cfg.probe_max_retries = 1;
        cfg.shadow_mode = true;
        let t0 = Instant::now();
        let mut tracker = MeshHealthTracker::new(cfg);
        tracker.register("bat", PowerSource::Battery, t0, true);
        tracker.register("evt", PowerSource::EventOnly, t0, true);
        tracker.register("hw", PowerSource::Mains, t0, true);
        tracker.register("flex", PowerSource::Mains, t0, true);
        tracker.register_probe_candidate("hw", 2, 1, true);
        tracker.register_supply_binding(PowerSupplyBinding {
            switch_did: "sw1".into(),
            switch_siid: 2,
            light_dids: vec!["hw".into()],
            mode: SupplyBindingMode::ExplicitHardwired,
        });
        tracker.register_supply_binding(PowerSupplyBinding {
            switch_did: "sw2".into(),
            switch_siid: 2,
            light_dids: vec!["flex".into()],
            mode: SupplyBindingMode::FlexSwitch,
        });

        let (due, off) = tracker.evaluate_due(t0 + Duration::from_secs(25 * 3600));
        assert!(!due.contains(&"bat".to_string()));
        assert!(!due.contains(&"evt".to_string()));
        assert!(off.is_empty()); // shadow mode suppresses real offline
        assert_eq!(tracker.records["evt"].state, HealthState::Online);

        assert!(tracker.on_switch_state_change("sw2", 2, false, false, t0).is_empty());
        assert!(tracker.on_switch_state_change("sw1", 2, false, true, t0).is_empty());
        assert_eq!(tracker.on_switch_state_change("sw1", 2, false, false, t0), vec!["hw".to_string()]);
        assert_eq!(tracker.records["hw"].state, HealthState::Suspect);
    }

    #[test]
    fn unverified_cmd_and_tx_rx_faults_never_offline() {
        let mut cfg = HealthMonitorConfig::default();
        cfg.startup_grace_min_s = 0.0;
        cfg.probe_max_retries = 1;
        let t0 = Instant::now();
        let mut tracker = MeshHealthTracker::new(cfg);
        tracker.register("l1", PowerSource::Mains, t0, true);
        tracker.submit_suspect_evidence("l1", "set_timeout", t0, None);
        assert_eq!(
            tracker.record_probe_result("l1", ProbeOutcome::ScannerUnhealthy, None, None, None, None, Some((2, 1)), true, t0),
            None
        );
        assert_eq!(
            tracker.record_probe_result("l1", ProbeOutcome::NoResponse, None, None, None, None, Some((2, 1)), false, t0),
            None
        );
        assert_eq!(tracker.records["l1"].state, HealthState::Suspect);
        assert_eq!(
            tracker.record_probe_result("l1", ProbeOutcome::NoResponse, None, None, None, None, Some((2, 1)), true, t0),
            Some(false)
        );
        assert_eq!(tracker.records["l1"].state, HealthState::Offline);
        // MAC-only beacon moves Offline -> Suspect (not Online).
        assert!(!tracker.record_seen("l1", TrafficSource::PassiveBeacon, t0 + Duration::from_secs(2), None, None, None));
        assert_eq!(tracker.records["l1"].state, HealthState::Suspect);
        // Trusted frame restores Online immediately.
        assert!(!tracker.record_seen("l1", TrafficSource::PassivePropEvent, t0 + Duration::from_secs(3), None, None, Some((2, 1))));
        assert_eq!(tracker.records["l1"].state, HealthState::Online);
    }

    #[test]
    fn wifi_override_and_mains_occupancy_classification() {
        assert!(is_wifi_override_model("jdjz.light.grf2"));
        assert!(is_wifi_override_model("xiaomi.light.bar2"));
        assert!(is_wifi_override_model("XIAOMI.LIGHT.LAMP34"));
        assert!(!is_wifi_override_model("lemesh.light.wy0c15"));

        assert_eq!(
            classify_power_source("090615.sensor_occupy.mw", "sensor", false, false, false),
            PowerSource::Mains
        );
        assert_eq!(
            classify_power_source("linp.sensor_occupy.hb01", "sensor", false, false, false),
            PowerSource::Mains
        );
        assert_eq!(
            classify_power_source("linp.sensor_occupy.es4b", "sensor", false, false, false),
            PowerSource::Mains
        );
        assert_eq!(
            classify_power_source("rhj.sensor_occupy.l730a", "sensor", false, false, false),
            PowerSource::Mains
        );
        assert_eq!(
            classify_power_source("lock.foo.v1", "", true, false, false),
            PowerSource::Battery
        );
        assert_eq!(
            classify_power_source("madv.cateye.1", "", true, false, false),
            PowerSource::Battery
        );
    }

    #[test]
    fn offline_authoritative_requires_active_proxy_and_non_passive_offline() {
        let mut cfg = HealthMonitorConfig::default();
        cfg.startup_grace_min_s = 0.0;
        cfg.probe_max_retries = 1;
        let t0 = Instant::now();
        let mut tracker = MeshHealthTracker::new(cfg);
        tracker.register("l1", PowerSource::Mains, t0, false);
        tracker.register("b1", PowerSource::Battery, t0, false);
        tracker.register("blt.3.abc", PowerSource::Mains, t0, false);
        tracker.register("proxy.3.abc", PowerSource::Mains, t0, false);

        assert!(!tracker.is_device_offline_authoritative("l1", false));
        assert!(tracker.is_device_offline_authoritative("l1", true));
        assert!(!tracker.is_device_offline_authoritative("b1", true));
        assert!(!tracker.is_device_offline_authoritative("blt.3.abc", true));
        assert!(!tracker.is_device_offline_authoritative("proxy.3.abc", true));
    }

    #[test]
    fn offline_non_failure_probe_advances_backoff() {
        let mut cfg = HealthMonitorConfig::default();
        cfg.startup_grace_min_s = 0.0;
        cfg.offline_backoff_s = 180.0;
        let t0 = Instant::now();
        let mut tracker = MeshHealthTracker::new(cfg);
        tracker.register("spot_off", PowerSource::Mains, t0, false);
        tracker.records.get_mut("spot_off").unwrap().next_probe_at = Some(t0);

        assert_eq!(
            tracker.record_probe_result("spot_off", ProbeOutcome::TxFailed, None, None, None, None, Some((2, 1)), true, t0),
            None
        );
        assert_eq!(
            tracker.records["spot_off"].next_probe_at,
            Some(t0 + Duration::from_secs(180))
        );

        tracker.records.get_mut("spot_off").unwrap().next_probe_at = Some(t0);
        assert_eq!(
            tracker.record_probe_result("spot_off", ProbeOutcome::NoResponse, None, None, None, None, Some((2, 1)), false, t0),
            None
        );
        assert_eq!(
            tracker.records["spot_off"].next_probe_at,
            Some(t0 + Duration::from_secs(180))
        );
    }

    #[test]
    fn unverified_probe_rotation_backoff_and_silence_offline_convergence() {
        let mut cfg = HealthMonitorConfig::default();
        cfg.startup_grace_min_s = 0.0;
        cfg.fallback_silence_timeout_s = 20.0;
        cfg.fallback_jitter_max_s = 0.0;
        cfg.retry_backoff_base_s = 1.0;
        cfg.probe_max_retries = 2;
        cfg.offline_backoff_s = 60.0;
        cfg.unverified_offline_timeout_s = 120.0;

        let t0 = Instant::now();
        let mut tracker = MeshHealthTracker::new(cfg);
        tracker.register("lamp_unv", PowerSource::Mains, t0, true);
        tracker.register_probe_candidate("lamp_unv", 2, 1, false);
        tracker.register_probe_candidate("lamp_unv", 2, 2, false);

        let t1 = t0 + Duration::from_secs(25);
        let (due, newly_off) = tracker.evaluate_due(t1);
        assert_eq!(due, vec!["lamp_unv".to_string()]);
        assert!(newly_off.is_empty());

        let c1 = tracker.select_probe_command("lamp_unv").unwrap();
        let first_pair = (c1.siid, c1.piid);
        tracker.record_probe_result("lamp_unv", ProbeOutcome::NoResponse, None, None, None, None, Some(first_pair), false, t1);

        let c2 = tracker.select_probe_command("lamp_unv").unwrap();
        let second_pair = (c2.siid, c2.piid);
        assert_ne!(first_pair, second_pair, "must rotate to untried candidate");
        tracker.record_probe_result("lamp_unv", ProbeOutcome::NoResponse, None, None, None, None, Some(second_pair), false, t1 + Duration::from_secs(1));

        for step in 0..2 {
            let cx = tracker.select_probe_command("lamp_unv").unwrap();
            tracker.record_probe_result(
                "lamp_unv",
                ProbeOutcome::NoResponse,
                None,
                None,
                None,
                None,
                Some((cx.siid, cx.piid)),
                false,
                t1 + Duration::from_secs(5 + step * 5),
            );
        }

        let (_due2, newly_off2) = tracker.evaluate_due(t0 + Duration::from_secs(130));
        assert_eq!(newly_off2, vec!["lamp_unv".to_string()]);
        assert_eq!(tracker.records["lamp_unv"].state, HealthState::Offline);
        assert_eq!(tracker.records["lamp_unv"].offline_reason, "unverified_silence_timeout");
    }
}
