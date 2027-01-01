use super::*;

#[test]
fn failover_tracker_ignores_pending_and_promotes_after_threshold() {
    let mut tr = FailoverTracker::new(2);
    assert!(!tr.record(ProbeState::Failed));
    assert!(!tr.record(ProbeState::Pending));
    assert!(tr.record(ProbeState::Failed));
    assert!(!tr.record(ProbeState::Healthy));
}

#[test]
fn live_23byte_profile_and_udp_beacon_match_xiaomi_wire() {
    let mid = compute_mid("1000000001", "200000000001");
    let pri = CentralProfile {
        ver: 1,
        online: 1,
        bit0: 0,
        did: 200000001,
        mid,
        priority: [192, 0, 0],
        role: ROLE_PRIMARY,
        link_type: 0,
        signed_b21: 0,
        flags_b22: 2,
    };
    let b64 = pri.to_b64();
    let raw = base64::engine::general_purpose::STANDARD.decode(&b64).unwrap();
    assert_eq!(raw.len(), 23);
    assert_eq!(raw[0], 0x14);
    let p = CentralProfile::from_b64(&b64).unwrap();
    assert_eq!(p.ver, 1);
    assert_eq!(p.online, 1);
    assert_eq!(p.did, 200000001);
    assert_eq!(hex::encode(p.mid), "98884de7ec5a902e");
    assert_eq!(p.priority, [192, 0, 0]);
    assert_eq!(p.role, ROLE_PRIMARY);
    assert_eq!(p.to_b64(), b64);

    let pkt = pack_ot_beacon(&p, 18883);
    assert_eq!(pkt.len(), 32);
    let (p2, port) = parse_ot_beacon(&pkt).unwrap();
    assert_eq!(p2, p);
    assert_eq!(port, 18883);

    let sec = CentralProfile {
        did: 200000002,
        mid: p.mid,
        priority: [160, 0, 0],
        role: ROLE_SECONDARY,
        ..Default::default()
    };
    assert_eq!(compare_profiles(&p, &sec), std::cmp::Ordering::Greater);
}

#[test]
fn linux_mdns_announce_parse_and_goodbye_roundtrip() {
    let prof = CentralProfile {
        ver: 1,
        online: 1,
        bit0: 0,
        did: 200000001,
        mid: [1, 2, 3, 4, 5, 6, 7, 8],
        priority: [192, 0, 0],
        role: ROLE_PRIMARY,
        link_type: 0,
        signed_b21: 0,
        flags_b22: 2,
    };
    let txt = encode_profile_txt(&prof);
    let pkt = build_mdns_announce("xiaomi-gateway-hub1-0001", "MiWiFi-RD08-0000", Ipv4Addr::new(10, 0, 0, 2), 18883, &txt, 120);
    let parsed = parse_mdns_packet(&pkt);
    assert_eq!(parsed.services.len(), 1);
    let svc = &parsed.services[0];
    assert_eq!(svc.instance, "xiaomi-gateway-hub1-0001");
    assert_eq!(svc.ip, Some(Ipv4Addr::new(10, 0, 0, 2)));
    assert_eq!(svc.port, Some(18883));
    assert_eq!(svc.ttl, 120);
    assert_eq!(svc.profile_b64.as_deref().and_then(CentralProfile::from_b64), Some(prof));

    let q = build_ptr_query(SERVICE_MIOT_CENTRAL);
    assert!(parse_mdns_packet(&q).has_miot_query);

    let bye = build_mdns_announce("xiaomi-gateway-hub1-0001", "MiWiFi-RD08-0000", Ipv4Addr::new(10, 0, 0, 2), 18883, &txt, 0);
    assert_eq!(parse_mdns_packet(&bye).services[0].ttl, 0);
}

#[test]
fn mdns_ptr_only_preserves_peer_query_known_answers_ignored_and_expired_pruned() {
    let p = CentralProfile {
        did: 42,
        role: ROLE_PRIMARY,
        mid: [1; 8],
        ..Default::default()
    };
    let ip = Ipv4Addr::new(192, 0, 2, 3);
    let pkt = build_mdns_announce("demo", "test", ip, 20001, &encode_profile_txt(&p), 120);

    // Construct PTR-only response referencing the same instance.
    let mut ptr_only = pkt.clone();
    ptr_only[6..8].copy_from_slice(&1u16.to_be_bytes());
    let (_, pos) = read_dns_name(&ptr_only, 12).unwrap();
    let end = pos + 10 + u16::from_be_bytes([ptr_only[pos + 8], ptr_only[pos + 9]]) as usize;
    ptr_only.truncate(end);

    // Also test Query (QR=0) carrying a known-answer section: must be ignored.
    let mut query_ka = pkt.clone();
    query_ka[2] = 0x00;

    let db = PeerDiscoveryStore::new();
    for svc in parse_mdns_packet(&pkt).services {
        db.merge_mdns_service(&svc, ip);
    }
    assert_eq!(db.best_primary_for_home(&p.mid, 99, Ipv4Addr::LOCALHOST).map(|d| d.profile.did), Some(42));
    assert_eq!(db.list()[0].port, 20001);

    for svc in parse_mdns_packet(&ptr_only).services {
        db.merge_mdns_service(&svc, ip);
    }
    assert_eq!(db.best_primary_for_home(&p.mid, 99, Ipv4Addr::LOCALHOST).map(|d| d.profile.did), Some(42));
    assert_eq!(db.list()[0].port, 20001);

    assert!(parse_mdns_packet(&query_ka).services.is_empty());

    // Expired peers pruned & active peers capped at MAX_PEERS.
    let stale_db = PeerDiscoveryStore::new();
    for i in 0..1000u32 {
        stale_db.upsert(
            i.to_string(),
            DiscoveredPeer {
                instance: i.to_string(),
                host: "demo".into(),
                ip,
                port: 20001,
                profile: p.clone(),
                last_seen: Instant::now() - Duration::from_secs(200),
            },
        );
    }
    assert_eq!(stale_db.list().len(), 0);
    for i in 0..300u32 {
        stale_db.upsert(
            format!("live-{i}"),
            DiscoveredPeer {
                instance: format!("live-{i}"),
                host: "demo".into(),
                ip,
                port: 20001,
                profile: p.clone(),
                last_seen: Instant::now(),
            },
        );
    }
    assert_eq!(stale_db.list().len(), MAX_PEERS);
}

#[test]
fn utf8_safe_last_n_chars() {
    assert_eq!(last_n_chars("123456", 4), Some("3456"));
    assert_eq!(last_n_chars("123", 4), None);
    assert_eq!(last_n_chars("a中b", 4), None);
    assert_eq!(last_n_chars("ab中cd", 4), Some("b中cd"));
    assert_eq!(last_n_chars("中", 1), Some("中"));
}

#[test]
fn beacon_quota_cannot_evict_mdns_peers() {
    let db = PeerDiscoveryStore::new();
    let mid = [7u8; 8];
    let mdns_peer = DiscoveredPeer {
        instance: "legit-primary".into(),
        host: "primary.local".into(),
        ip: Ipv4Addr::new(192, 168, 1, 10),
        port: 18883,
        profile: CentralProfile {
            did: 1001,
            mid,
            online: 1,
            role: ROLE_PRIMARY,
            priority: [192, 0, 0],
            ..Default::default()
        },
        last_seen: Instant::now() - Duration::from_secs(60),
    };
    db.upsert("legit@192.168.1.10".into(), mdns_peer);

    // Flood 300 unauthenticated beacons — must stay capped at MAX_BEACON_PEERS and never evict mDNS peer.
    for i in 0..300u64 {
        db.upsert_beacon(
            format!("udp:{i}@192.168.1.50"),
            DiscoveredPeer {
                instance: format!("beacon-{i}"),
                host: "192.168.1.50".into(),
                ip: Ipv4Addr::new(192, 168, 1, 50),
                port: 18883,
                profile: CentralProfile {
                    did: 5000 + i,
                    mid,
                    online: 1,
                    role: ROLE_PRIMARY,
                    ..Default::default()
                },
                last_seen: Instant::now(),
            },
        );
    }
    assert_eq!(db.list().len(), 1 + MAX_BEACON_PEERS);
    assert_eq!(
        db.best_primary_for_home(&mid, 9999, Ipv4Addr::new(192, 168, 1, 20))
            .map(|p| p.profile.did),
        Some(1001)
    );
}

#[test]
fn best_primary_filters_online_port_and_zero_mid() {
    let db = PeerDiscoveryStore::new();
    let mid = [9u8; 8];
    let ip = Ipv4Addr::new(192, 168, 2, 10);

    // Zero-port beacon rejected at upsert_beacon.
    db.upsert_beacon(
        "udp:0".into(),
        DiscoveredPeer {
            instance: "zero-port".into(),
            host: "192.168.2.10".into(),
            ip,
            port: 0,
            profile: CentralProfile {
                did: 2001,
                mid,
                online: 1,
                role: ROLE_PRIMARY,
                priority: [250, 0, 0],
                ..Default::default()
            },
            last_seen: Instant::now(),
        },
    );
    assert!(db.list().is_empty());

    // Offline peer must not be elected.
    db.upsert(
        "offline".into(),
        DiscoveredPeer {
            instance: "offline-pri".into(),
            host: "off.local".into(),
            ip,
            port: 18883,
            profile: CentralProfile {
                did: 2002,
                mid,
                online: 0,
                role: ROLE_PRIMARY,
                priority: [250, 0, 0],
                ..Default::default()
            },
            last_seen: Instant::now(),
        },
    );
    assert!(db.best_primary_for_home(&mid, 9999, Ipv4Addr::new(192, 168, 2, 20)).is_none());

    // Zero self_mid must return None instead of matching foreign homes.
    db.upsert(
        "foreign".into(),
        DiscoveredPeer {
            instance: "foreign-pri".into(),
            host: "f.local".into(),
            ip,
            port: 18883,
            profile: CentralProfile {
                did: 2003,
                mid,
                online: 1,
                role: ROLE_PRIMARY,
                priority: [200, 0, 0],
                ..Default::default()
            },
            last_seen: Instant::now(),
        },
    );
    assert!(db.best_primary_for_home(&[0u8; 8], 9999, Ipv4Addr::new(192, 168, 2, 20)).is_none());
    assert_eq!(
        db.best_primary_for_home(&mid, 9999, Ipv4Addr::new(192, 168, 2, 20))
            .map(|p| p.profile.did),
        Some(2003)
    );
}

#[test]
fn direct_best_primary_matches_full_ranking_with_duplicate_endpoints() {
    let db = PeerDiscoveryStore::new();
    let mid = [4u8; 8];
    let now = Instant::now();
    for i in 1..=64u8 {
        let ip = Ipv4Addr::new(198, 51, 100, i);
        db.upsert(
            format!("mdns-{i}"),
            DiscoveredPeer {
                instance: format!("peer-{i}"),
                host: "peer.example".into(),
                ip,
                port: 18_883,
                profile: CentralProfile {
                    did: u64::from(i),
                    mid,
                    online: 1,
                    role: ROLE_PRIMARY,
                    priority: [i % 8, i, 0],
                    ..Default::default()
                },
                last_seen: now,
            },
        );
    }
    // A beacon for an existing endpoint must win endpoint deduplication before ranking.
    db.upsert_beacon(
        "beacon-duplicate".into(),
        DiscoveredPeer {
            instance: "peer-10-beacon".into(),
            host: "peer.example".into(),
            ip: Ipv4Addr::new(198, 51, 100, 10),
            port: 18_883,
            profile: CentralProfile {
                did: 10_010,
                mid,
                online: 1,
                role: ROLE_PRIMARY,
                priority: [255, 0, 0],
                ..Default::default()
            },
            last_seen: now,
        },
    );

    let ranked = db.ranked_primaries_for_home(
        &mid,
        999_999,
        Ipv4Addr::new(198, 51, 100, 200),
        None,
        None,
    );
    let direct = db
        .best_primary_for_home(&mid, 999_999, Ipv4Addr::new(198, 51, 100, 200))
        .unwrap();
    assert_eq!(direct.profile.did, ranked[0].profile.did);
    assert_eq!((direct.ip, direct.port), (ranked[0].ip, ranked[0].port));
    assert_eq!(direct.profile.did, 10_010);
}

#[test]
fn merge_mdns_service_normalizes_port_zero() {
    let db = PeerDiscoveryStore::new();
    let ip = Ipv4Addr::new(192, 168, 3, 10);
    let svc_zero = MdnsServiceRecord {
        instance: "gw-zero".into(),
        host: Some("gw.local".into()),
        ip: Some(ip),
        port: Some(0),
        profile_b64: None,
        ttl: 120,
    };
    let merged = db.merge_mdns_service(&svc_zero, ip).unwrap();
    assert_eq!(merged.port, DEFAULT_MQTT_PORT);

    let svc_real = MdnsServiceRecord {
        instance: "gw-zero".into(),
        host: None,
        ip: None,
        port: Some(20002),
        profile_b64: None,
        ttl: 120,
    };
    assert_eq!(db.merge_mdns_service(&svc_real, ip).unwrap().port, 20002);
    // Subsequent SRV with port=0 must NOT clobber valid port 20002.
    assert_eq!(db.merge_mdns_service(&svc_zero, ip).unwrap().port, 20002);
}

#[test]
fn role_drift_and_lag_self_heals_from_secondary() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let drops = AtomicU64::new(0);
    let mut last_drops = 0u64;

    // Steady SECONDARY with no drops requires no resync.
    assert_eq!(
        should_resync_role(ROLE_SECONDARY, ROLE_SECONDARY, &drops, &mut last_drops),
        (false, 0)
    );

    // Missed promotion edge (dropped selfRoleChange): live role drifted SECONDARY -> PRIMARY and drops > 0.
    drops.store(3, Ordering::Relaxed);
    assert_eq!(
        should_resync_role(ROLE_PRIMARY, ROLE_SECONDARY, &drops, &mut last_drops),
        (true, 3)
    );
    assert_eq!(last_drops, 3);

    // Subsequent check with same role reports zero new drops and no drift.
    assert_eq!(
        should_resync_role(ROLE_PRIMARY, ROLE_PRIMARY, &drops, &mut last_drops),
        (false, 0)
    );

    // Even if role is still SECONDARY when an unrelated event was dropped, drop delta is surfaced once.
    drops.fetch_add(2, Ordering::Relaxed);
    assert_eq!(
        should_resync_role(ROLE_PRIMARY, ROLE_PRIMARY, &drops, &mut last_drops),
        (false, 2)
    );
    assert_eq!(last_drops, 5);
}
