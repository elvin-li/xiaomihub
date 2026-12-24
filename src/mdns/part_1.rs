#![allow(unused_imports)]
use super::*;


pub(super) fn read_dns_name(pkt: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut out = String::with_capacity(48);
    let mut end_off: Option<usize> = None;
    let mut jumps = 0usize;
    let mut max_ptr = usize::MAX;

    loop {
        if off >= pkt.len() || jumps > 16 {
            return None;
        }
        let b = pkt[off];
        if b == 0 {
            if end_off.is_none() {
                end_off = Some(off + 1);
            }
            break;
        }
        if (b & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((b & 0x3F) as usize) << 8) | (pkt[off + 1] as usize);
            if ptr >= off || ptr >= max_ptr {
                return None;
            }
            if end_off.is_none() {
                end_off = Some(off + 2);
            }
            max_ptr = ptr;
            off = ptr;
            jumps += 1;
            continue;
        }
        let l = (b & 0x3F) as usize;
        off += 1;
        if off + l > pkt.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        match std::str::from_utf8(&pkt[off..off + l]) {
            Ok(s) => out.push_str(s),
            Err(_) => out.push_str(&String::from_utf8_lossy(&pkt[off..off + l])),
        }
        off += l;
    }
    out.make_ascii_lowercase();
    Some((out, end_off.unwrap_or(off)))
}

/// Decode RFC 6762 DNS-SD mDNS packet (Questions + Response PTR/SRV/TXT/A records).
pub fn parse_mdns_packet(pkt: &[u8]) -> ParsedMdns {
    let mut res = ParsedMdns::default();
    if pkt.len() < 12 {
        return res;
    }
    res.is_response = (pkt[2] & 0x80) != 0;
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let ns = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let ar = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;
    let mut off = 12usize;

    for _ in 0..qd {
        let Some((qname, next)) = read_dns_name(pkt, off) else {
            return res;
        };
        if next + 4 > pkt.len() {
            return res;
        }
        off = next + 4;
        if qname.contains("_miot-central._tcp") {
            res.has_miot_query = true;
        }
    }

    // RFC 6762 Section 7: Answer records on queries are Known-Answers from the querier's cache,
    // NOT authoritative service announcements. Ignore RRs when QR=0.
    if !res.is_response {
        return res;
    }

    let mut ptr_insts: Vec<(String, u32)> = Vec::new();
    let mut srvs: HashMap<String, (String, u16, u32)> = HashMap::new();
    let mut txts: HashMap<String, (String, u32)> = HashMap::new();
    let mut a_recs: HashMap<String, Ipv4Addr> = HashMap::new();

    for _ in 0..(an + ns + ar) {
        let Some((name, next)) = read_dns_name(pkt, off) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rstart = next + 10;
        let Some(rend) = rstart.checked_add(rlen) else {
            break;
        };
        if rend > pkt.len() {
            break;
        }
        let rdata = &pkt[rstart..rend];
        off = rend;

        match rtype {
            12 if name.contains("_miot-central._tcp") => {
                if let Some((target, _)) = read_dns_name(pkt, rstart) {
                    ptr_insts.push((target, ttl));
                }
            }
            33 if rdata.len() >= 6 && name.contains("_miot-central._tcp") => {
                let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                if let Some((target, _)) = read_dns_name(pkt, rstart + 6) {
                    srvs.insert(name, (target, port, ttl));
                }
            }
            16 if name.contains("_miot-central._tcp") => {
                let kv = parse_txt_records(rdata);
                if let Some(prof) = kv.get("profile") {
                    txts.insert(name, (prof.clone(), ttl));
                }
            }
            1 if rdata.len() == 4 => {
                a_recs.insert(name, Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
            }
            _ => {}
        }
    }

    let mut inst_keys: Vec<String> = ptr_insts.iter().map(|(s, _)| s.clone()).collect();
    for k in srvs.keys().chain(txts.keys()) {
        if !inst_keys.contains(k) {
            inst_keys.push(k.clone());
        }
    }
    for full in inst_keys {
        let short_inst = full
            .strip_suffix("._miot-central._tcp.local")
            .unwrap_or(&full)
            .to_string();
        let (host, port, srv_ttl) = match srvs.get(&full) {
            Some((h, p, t)) => (Some(h.clone()), Some(*p), Some(*t)),
            None => (None, None, None),
        };
        let (prof_b64, txt_ttl) = match txts.get(&full) {
            Some((b, t)) => (Some(b.clone()), Some(*t)),
            None => (None, None),
        };
        let ptr_ttl = ptr_insts.iter().find(|(k, _)| k == &full).map(|(_, t)| *t);
        let ttl = [ptr_ttl, srv_ttl, txt_ttl]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(120);
        let ip = host.as_deref().and_then(|h| a_recs.get(h).copied());
        res.services.push(MdnsServiceRecord {
            instance: short_inst,
            host,
            ip,
            port,
            profile_b64: prof_b64,
            ttl,
        });
    }
    res
}

pub(super) fn last_n_chars(s: &str, n: usize) -> Option<&str> {
    if n == 0 {
        return Some("");
    }
    let (start, _) = s.char_indices().rev().nth(n - 1)?;
    Some(&s[start..])
}

/// Supervised mDNS / Bonjour discovery + UDP `53535` OT beacon task.
pub async fn run_mdns_discovery(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    role_state: Arc<HubRoleState>,
    peers: Arc<PeerDiscoveryStore>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let (offline, lan_ip, did_str, prod_did, uid, homeid, prio_str, mqtt_port, mdns_inst, host_name) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        let did = g.identity.did.clone();
        let prod_did = g.core.production_did.trim().to_string();
        let inst = if !g.core.mdns_instance.trim().is_empty() {
            g.core.mdns_instance.trim().to_string()
        } else if let Some(suf) = last_n_chars(did.trim(), 4) {
            format!("xiaomi-gateway-hub1-{suf}")
        } else {
            "xiaomihub-native".to_string()
        };
        (
            g.offline_barrier(),
            g.effective_lan_ip(),
            did,
            prod_did,
            g.identity.uid.clone(),
            g.identity.homeid.clone(),
            g.identity.priority.clone(),
            g.ports.central_mqtt_tls,
            inst,
            g.core.miwifi_hostname.clone(),
        )
    };
    let prod_inst = last_n_chars(&prod_did, 4).map(|suf| format!("xiaomi-gateway-hub1-{suf}"));
    if offline {
        cancel.cancelled().await;
        return Ok(());
    }

    let did: u64 = did_str.trim().parse().unwrap_or(0);
    let mid = compute_mid(&uid, &homeid);
    let priority = parse_priority(&prio_str);

    let build_profile = |role: u8| -> CentralProfile {
        CentralProfile {
            ver: if role == ROLE_PRIMARY { 1 } else { 0 },
            online: 1,
            bit0: 0,
            did,
            mid,
            priority,
            role,
            link_type: 0,
            signed_b21: 0,
            flags_b22: 2,
        }
    };

    let init_role = role_state.get();
    let init_txt = encode_profile_txt(&build_profile(init_role));

    #[cfg(target_os = "macos")]
    {
        if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
            macos_dnssd_ffi::start(
                &mdns_inst,
                mqtt_port,
                &init_txt,
                Arc::clone(&peers),
                Arc::clone(&bus),
            );
            tracing::info!(instance = %mdns_inst, port = mqtt_port, "Bonjour _miot-central._tcp active");
        }
    }
    #[cfg(not(target_os = "macos"))]
    let mdns_udp = bind_mdns_multicast_socket(lan_ip).await.ok();
    #[cfg(target_os = "macos")]
    let mdns_udp: Option<UdpSocket> = None;

    #[cfg(not(target_os = "macos"))]
    if let Some(ref ms) = mdns_udp {
        let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT));
        let query = build_ptr_query(SERVICE_MIOT_CENTRAL);
        let _ = ms.send_to(&query, target).await;
        if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
            let ann = build_mdns_announce(&mdns_inst, &host_name, lan_ip, mqtt_port, &init_txt, 120);
            let _ = ms.send_to(&ann, target).await;
        }
        tracing::info!(instance = %mdns_inst, port = mqtt_port, "Linux native mDNS _miot-central._tcp active");
    }
    #[cfg(target_os = "macos")]
    let _ = (&host_name, &init_txt);

    // UDP :53535 OT election beacon listener/sender (best-effort)
    let udp_sock = bind_ot_beacon_socket(lan_ip).await.ok();
    let (mut role_rx, role_drops) = bus.subscribe_tracked("local/central/selfRoleChange", 64);
    let mut last_role_drops = 0u64;
    let mut buf = [0u8; 1024];
    let mut mdns_buf = [0u8; 2048];
    let mut last_role = init_role;
    let mut beacon_tick = tokio::time::interval(Duration::from_secs(15));
    let mut mdns_tick = tokio::time::interval(Duration::from_secs(30));

    loop {
        let drop_delta = check_role_lag(&role_drops, &mut last_role_drops);
        if drop_delta > 0 {
            tracing::warn!(dropped = drop_delta, cur_role = role_state.get(), "mDNS role subscriber lagged; resyncing advertisements");
            sync_role_advertisements(
                role_state.get(),
                &mut last_role,
                &build_profile,
                &mdns_udp,
                &mdns_inst,
                &prod_inst,
                &host_name,
                lan_ip,
                mqtt_port,
                &udp_sock,
                &mut beacon_tick,
            )
            .await;
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            Some(_) = role_rx.recv() => {
                sync_role_advertisements(
                    role_state.get(),
                    &mut last_role,
                    &build_profile,
                    &mdns_udp,
                    &mdns_inst,
                    &prod_inst,
                    &host_name,
                    lan_ip,
                    mqtt_port,
                    &udp_sock,
                    &mut beacon_tick,
                )
                .await;
            }
            _ = beacon_tick.tick() => {
                let cur_role = role_state.get();
                sync_role_advertisements(
                    cur_role,
                    &mut last_role,
                    &build_profile,
                    &mdns_udp,
                    &mdns_inst,
                    &prod_inst,
                    &host_name,
                    lan_ip,
                    mqtt_port,
                    &udp_sock,
                    &mut beacon_tick,
                )
                .await;
                if let Some(ref s) = udp_sock {
                    if cur_role == ROLE_PRIMARY || cur_role == ROLE_UNKNOWN {
                        let pkt = pack_ot_beacon(&build_profile(cur_role), mqtt_port);
                        let _ = s.send_to(&pkt, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, OT_BEACON_PORT))).await;
                    }
                }
            }
            _ = mdns_tick.tick(), if mdns_udp.is_some() => {
                sync_role_advertisements(
                    role_state.get(),
                    &mut last_role,
                    &build_profile,
                    &mdns_udp,
                    &mdns_inst,
                    &prod_inst,
                    &host_name,
                    lan_ip,
                    mqtt_port,
                    &udp_sock,
                    &mut beacon_tick,
                )
                .await;
                #[cfg(not(target_os = "macos"))]
                if let Some(ref ms) = mdns_udp {
                    let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT));
                    let _ = ms.send_to(&build_ptr_query(SERVICE_MIOT_CENTRAL), target).await;
                    if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
                        let txt = encode_profile_txt(&build_profile(role_state.get()));
                        let ann = build_mdns_announce(&mdns_inst, &host_name, lan_ip, mqtt_port, &txt, 120);
                        let _ = ms.send_to(&ann, target).await;
                    }
                }
            }
            mres = async {
                match mdns_udp {
                    Some(ref ms) => ms.recv_from(&mut mdns_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                #[cfg(not(target_os = "macos"))]
                if let Ok((n, SocketAddr::V4(v4))) = mres {
                    let parsed = parse_mdns_packet(&mdns_buf[..n]);
                    if parsed.has_miot_query && !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
                        if let Some(ref ms) = mdns_udp {
                            let txt = encode_profile_txt(&build_profile(role_state.get()));
                            let ann = build_mdns_announce(&mdns_inst, &host_name, lan_ip, mqtt_port, &txt, 120);
                            let _ = ms.send_to(&ann, SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT))).await;
                        }
                    }
                    for svc in parsed.services {
                        if svc.instance.eq_ignore_ascii_case(&mdns_inst) {
                            continue;
                        }
                        if let Some(peer) = peers.merge_mdns_service(&svc, *v4.ip()) {
                            let payload = serde_json::json!({
                                "instance": peer.instance,
                                "ip": peer.ip.to_string(),
                                "port": peer.port,
                                "did": peer.profile.did,
                                "role": peer.profile.role,
                            });
                            if let Ok(bytes) = serde_json::to_vec(&payload) {
                                bus.publish("local/mdns/peer", bytes);
                            }
                        }
                    }
                }
                #[cfg(target_os = "macos")]
                let _ = mres;
            }
            res = async {
                match udp_sock {
                    Some(ref s) => s.recv_from(&mut buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, peer_addr)) = res {
                    if let (Some((prof, port)), SocketAddr::V4(v4)) = (parse_ot_beacon(&buf[..n]), peer_addr) {
                        let ip = *v4.ip();
                        if port == 0
                            || ip == lan_ip
                            || ip.is_loopback()
                            || ip.is_unspecified()
                            || (did != 0 && prof.did == did)
                        {
                            continue;
                        }
                        peers.upsert_beacon(
                            format!("udp:{}@{ip}", prof.did),
                            DiscoveredPeer {
                                instance: format!("beacon-{}", prof.did),
                                host: ip.to_string(),
                                ip,
                                port,
                                profile: prof,
                                last_seen: Instant::now(),
                            },
                        );
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    macos_dnssd_ffi::stop();
    #[cfg(not(target_os = "macos"))]
    if let Some(ref ms) = mdns_udp {
        if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst.as_str()) {
            let txt = encode_profile_txt(&build_profile(role_state.get()));
            let bye = build_mdns_announce(&mdns_inst, &host_name, lan_ip, mqtt_port, &txt, 0);
            let _ = ms.send_to(&bye, SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT))).await;
        }
    }
    Ok(())
}

pub(super) fn check_role_lag(
    role_drops: &std::sync::atomic::AtomicU64,
    last_drops: &mut u64,
) -> u64 {
    let cur = role_drops.load(std::sync::atomic::Ordering::Relaxed);
    let delta = cur.saturating_sub(*last_drops);
    *last_drops = cur;
    delta
}

#[cfg(test)]
pub(super) fn should_resync_role(
    cur_role: u8,
    last_role: u8,
    role_drops: &std::sync::atomic::AtomicU64,
    last_drops: &mut u64,
) -> (bool, u64) {
    let drop_delta = check_role_lag(role_drops, last_drops);
    (cur_role != last_role, drop_delta)
}

#[allow(clippy::too_many_arguments)]
async fn sync_role_advertisements(
    cur_role: u8,
    last_role: &mut u8,
    build_profile: &impl Fn(u8) -> CentralProfile,
    mdns_udp: &Option<UdpSocket>,
    mdns_inst: &str,
    prod_inst: &Option<String>,
    host_name: &str,
    lan_ip: Ipv4Addr,
    mqtt_port: u16,
    udp_sock: &Option<UdpSocket>,
    beacon_tick: &mut tokio::time::Interval,
) -> bool {
    if cur_role == *last_role {
        return false;
    }
    *last_role = cur_role;
    let prof = build_profile(cur_role);
    let txt = encode_profile_txt(&prof);
    #[cfg(target_os = "macos")]
    {
        let _ = (mdns_udp, mdns_inst, prod_inst, host_name, lan_ip);
        macos_dnssd_ffi::update_txt(&txt);
    }
    #[cfg(not(target_os = "macos"))]
    if let Some(ref ms) = mdns_udp {
        if !mdns_inst.is_empty() && prod_inst.as_deref() != Some(mdns_inst) {
            let ann = build_mdns_announce(mdns_inst, host_name, lan_ip, mqtt_port, &txt, 120);
            let _ = ms.send_to(&ann, SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT))).await;
        }
    }
    if cur_role == ROLE_PRIMARY || cur_role == ROLE_UNKNOWN {
        beacon_tick.reset();
        if let Some(ref s) = udp_sock {
            let pkt = pack_ot_beacon(&prof, mqtt_port);
            let _ = s.send_to(&pkt, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, OT_BEACON_PORT))).await;
        }
    }
    true
}

#[cfg(not(target_os = "macos"))]
pub(super) async fn bind_mdns_multicast_socket(lan_ip: Ipv4Addr) -> anyhow::Result<UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT)).into())?;
    let _ = sock.join_multicast_v4(&MDNS_MULTICAST, &lan_ip);
    Ok(UdpSocket::from_std(sock.into())?)
}

pub(super) async fn bind_ot_beacon_socket(_lan_ip: Ipv4Addr) -> anyhow::Result<UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    let _ = sock.set_broadcast(true);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, OT_BEACON_PORT)).into())?;
    Ok(UdpSocket::from_std(sock.into())?)
}

/// Bind UDP `:5353` multicast socket best-effort for Linux environments without Avahi.
pub async fn probe_loop(
    lan_ip: Ipv4Addr,
    cancel: CancellationToken,
    mut on_query: impl FnMut(&[u8], SocketAddr) + Send,
) -> anyhow::Result<()> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT)).into())?;
    let _ = sock.join_multicast_v4(&MDNS_MULTICAST, &lan_ip);

    let udp = UdpSocket::from_std(sock.into())?;
    let query = build_ptr_query("_miot-central._tcp.local.");
    let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST, MDNS_PORT));
    let mut buf = [0u8; 2048];
    let mut tick = tokio::time::interval(Duration::from_secs(15));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tick.tick() => {
                let _ = udp.send_to(&query, target).await;
            }
            res = udp.recv_from(&mut buf) => {
                if let Ok((n, peer)) = res {
                    on_query(&buf[..n], peer);
                }
            }
        }
    }
    Ok(())
}
