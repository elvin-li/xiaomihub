#![allow(unused_imports)]
use super::*;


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

    pub(super) fn push_offline_reason(&mut self, did: &str, reason: &'static str) {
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
        rec.probe_inflight = false;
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
            let Some((action, silent_t)) = self
                .records
                .get(&did)
                .map(|rec| (rec.power_source, self.silence_timeout_s(rec)))
            else {
                continue;
            };
            if action == PowerSource::EventOnly {
                continue;
            }
            if matches!(action, PowerSource::Battery | PowerSource::Sleepy) {
                let expired = self.records.get(&did).is_some_and(|rec| {
                    rec.state == HealthState::Online
                        && now.saturating_duration_since(rec.last_seen).as_secs_f64() > cfg.battery_timeout_s
                });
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
            let Some(rec) = self.records.get_mut(&did) else {
                continue;
            };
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
}

impl MeshHealthTracker {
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
                rec.probe_inflight = false;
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
                rec.probe_inflight = false;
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
            rec.probe_inflight = false;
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
