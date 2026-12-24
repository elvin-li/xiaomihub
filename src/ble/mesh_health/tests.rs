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

#[test]
fn probe_inflight_cleared_on_reply_conclusion_and_trusted_traffic() {
    let mut cfg = HealthMonitorConfig::default();
    cfg.startup_grace_min_s = 0.0;
    cfg.fallback_silence_timeout_s = 15.0;
    cfg.fallback_jitter_max_s = 0.0;
    cfg.probe_max_retries = 2;

    let t0 = Instant::now();
    let mut tracker = MeshHealthTracker::new(cfg);
    tracker.register("lamp1", PowerSource::Mains, t0, true);
    tracker.register_probe_candidate("lamp1", 2, 1, true);

    // 1. Responded clears probe_inflight so subsequent silence triggers evaluate_due().
    tracker.submit_suspect_evidence("lamp1", "silence_timeout", t0, None);
    let gen1 = tracker.records["lamp1"].generation;
    let tr1 = tracker.records["lamp1"].last_trusted;
    tracker.records.get_mut("lamp1").unwrap().probe_inflight = true;
    tracker.record_probe_result(
        "lamp1",
        ProbeOutcome::Responded,
        Some(gen1),
        tr1,
        Some(40.0),
        None,
        Some((2, 1)),
        true,
        t0 + Duration::from_secs(1),
    );
    assert!(!tracker.records["lamp1"].probe_inflight);
    assert_eq!(tracker.records["lamp1"].state, HealthState::Online);
    let (due, _) = tracker.evaluate_due(t0 + Duration::from_secs(20));
    assert_eq!(due, vec!["lamp1".to_string()]);

    // 2. Non-failure outcome clears probe_inflight.
    tracker.records.get_mut("lamp1").unwrap().probe_inflight = true;
    let gen2 = tracker.records["lamp1"].generation;
    let tr2 = tracker.records["lamp1"].last_trusted;
    tracker.record_probe_result(
        "lamp1",
        ProbeOutcome::TxFailed,
        Some(gen2),
        tr2,
        None,
        None,
        Some((2, 1)),
        true,
        t0 + Duration::from_secs(21),
    );
    assert!(!tracker.records["lamp1"].probe_inflight);

    // 3. Unverified NoResponse clears probe_inflight.
    tracker.records.get_mut("lamp1").unwrap().probe_inflight = true;
    tracker.record_probe_result(
        "lamp1",
        ProbeOutcome::NoResponse,
        Some(gen2),
        tr2,
        None,
        None,
        Some((2, 1)),
        false,
        t0 + Duration::from_secs(22),
    );
    assert!(!tracker.records["lamp1"].probe_inflight);

    // 4. Verified NoResponse clears probe_inflight.
    tracker.records.get_mut("lamp1").unwrap().probe_inflight = true;
    tracker.record_probe_result(
        "lamp1",
        ProbeOutcome::NoResponse,
        Some(gen2),
        tr2,
        None,
        None,
        Some((2, 1)),
        true,
        t0 + Duration::from_secs(23),
    );
    assert!(!tracker.records["lamp1"].probe_inflight);

    // 5. PassivePropEvent trusted traffic clears probe_inflight.
    tracker.records.get_mut("lamp1").unwrap().probe_inflight = true;
    tracker.record_seen(
        "lamp1",
        TrafficSource::PassivePropEvent,
        t0 + Duration::from_secs(24),
        None,
        None,
        Some((2, 1)),
    );
    assert!(!tracker.records["lamp1"].probe_inflight);

    // 6. Stale CancelledByFreshTraffic must NOT clear a newer inflight probe.
    tracker.records.get_mut("lamp1").unwrap().probe_inflight = true;
    assert_eq!(
        tracker.record_probe_result(
            "lamp1",
            ProbeOutcome::NoResponse,
            Some(gen2),
            tr2,
            None,
            None,
            Some((2, 1)),
            true,
            t0 + Duration::from_secs(25),
        ),
        None
    );
    assert!(tracker.records["lamp1"].probe_inflight);
}
