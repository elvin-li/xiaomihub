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
#![allow(unused_imports)]

pub use mesh_core::classify::{
    classify_mesh_power_source, is_wifi_override_model, ClassifiedPower as PowerSource,
    WIFI_OVERRIDE_MODELS,
};
use mesh_core::health::{
    compute_probe_timeout, compute_silence_timeout, LifeguardObserver as CoreLifeguardObserver,
    RingBool, RingF64,
};
pub use mesh_core::health::{PowerSupplyBinding, SupplyBindingMode};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
const MAX_PROBE_COMMANDS: usize = 8;
const MAX_DIAG_REASONS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HealthState {
    Online,
    Suspect,
    Offline,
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


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthDimensions {
    pub alive: bool,
    pub reachable: bool,
    pub controllable: bool,
    pub fresh: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCommand {
    pub siid: u32,
    pub piid: u32,
    pub verified: bool,
    pub success_count: u32,
    pub fail_count: u32,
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

/// Monotonic `Instant`-anchored adapter around `mesh_core::health::LifeguardObserver`.
#[derive(Debug)]
pub struct LifeguardObserver {
    epoch: Instant,
    pub proxy_connected: bool,
    pub subscription_conflict: bool,
    inner: CoreLifeguardObserver,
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

pub struct MeshHealthTracker {
    pub config: HealthMonitorConfig,
    pub records: HashMap<String, DeviceHealthRecord>,
    supply_bindings: HashMap<(String, u32), Vec<PowerSupplyBinding>>,
    outcome_counts: HashMap<ProbeOutcome, u64>,
    pub shadow_deltas: u64,
    offline_reasons: VecDeque<(String, &'static str)>,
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

#[inline]
pub fn classify_power_source(
    model: &str,
    category: &str,
    has_battery_service: bool,
    has_ac_service: bool,
    is_event_only: bool,
) -> PowerSource {
    classify_mesh_power_source(
        model,
        category,
        "",
        has_battery_service,
        has_ac_service,
        is_event_only,
    )
}

impl Default for LifeguardObserver {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            proxy_connected: false,
            subscription_conflict: false,
            inner: CoreLifeguardObserver::default(),
        }
    }
}

impl LifeguardObserver {
    #[inline]
    fn to_secs(&self, now: Instant) -> f64 {
        now.saturating_duration_since(self.epoch).as_secs_f64()
    }

    pub fn record_rx(&mut self, now: Instant) {
        let s = self.to_secs(now);
        self.inner.record_rx(s);
    }

    pub fn record_tx_result(&mut self, ok: bool, now: Instant, threshold: u32, cooldown_s: f64) {
        self.inner.proxy_connected = self.proxy_connected;
        self.inner.subscription_conflict = self.subscription_conflict;
        let s = self.to_secs(now);
        self.inner.record_tx_result(ok, s, threshold, cooldown_s);
    }

    pub fn is_rx_healthy(&self, now: Instant, stale_timeout_s: f64, has_active: bool) -> bool {
        let mut tmp = self.inner.clone();
        tmp.proxy_connected = self.proxy_connected;
        tmp.subscription_conflict = self.subscription_conflict;
        tmp.is_rx_healthy(self.to_secs(now), stale_timeout_s, has_active)
    }

    pub fn is_breaker_open(&self, now: Instant) -> bool {
        self.inner.is_breaker_open(self.to_secs(now))
    }

    pub fn trip_breaker(&mut self, now: Instant, reason: &'static str, cooldown_s: f64) {
        let s = self.to_secs(now);
        self.inner.trip_breaker(s, reason, cooldown_s);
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

impl DeviceHealthRecord {
    pub fn packet_loss_rate(&self) -> f64 {
        self.probe_outcomes.loss_rate()
    }
}

mod part_1;

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests;
