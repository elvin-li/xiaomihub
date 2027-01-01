//! Native Xiaomi Cloud OT client (`ots` TLS-PSK :443, `otu` UDP :8053, LAN :54321).

use crate::bus::MipsBus;
use crate::config::NativeConfig;
use crate::crypto::random_bytes;
use crate::secondary::HubRoleState;
use crate::tls_psk::PskSession;
use crate::util::{stop_task_grace, unix_now_millis, unix_now_secs};
use anyhow::{bail, Result};
pub use protocols_core::cloud_ot::{
    compute_ots_login_sign, decode_miio_udp_packet, decode_ots_frame, encode_miio_udp_packet,
    encode_ots_frame, encode_ots_psk_login, encode_ots_sync_payload, encode_otu_hello, parse_key16,
    resolve_ot_host, resolve_otu_host, OTS_MSG_KPLV, OTS_MSG_KPLV_ACK, OTS_MSG_LOGIN,
    OTS_MSG_LOGIN_ACK, OTS_MSG_RPC_ACK, OTS_MSG_RPC_UP, OTS_MSG_SYNC, OTS_MSG_SYNC_ACK,
    OTS_VERSION,
};
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

mod replay;
pub mod rpc;
use self::replay::{
    bind_udp_for_peer, build_miio_rpc_response, replay_key_for_payload, UdpReplayGuard,
    MAX_REPLAY_ENTRIES, MAX_UDP_STAMP_SKEW_SECS,
};

/// Run Cloud OT (`ots` + LAN UDP `:54321` discovery responder) until cancelled.
pub async fn run_cloud_ot(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    role_state: Arc<HubRoleState>,
    cancel: CancellationToken,
) -> Result<()> {
    let (lan_port, model, hw_raw, mac_str, did_str, prod_did, token_str, key_str, country, offline, lan_ip) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            g.ports.miio_udp,
            g.identity.model.clone(),
            g.identity.hardware.clone(),
            g.identity.mac.clone(),
            g.identity.did.clone(),
            g.core.production_did.clone(),
            g.identity.token.clone(),
            g.identity.miot_key.clone(),
            g.identity.country.clone(),
            g.offline_barrier(),
            g.effective_lan_ip(),
        )
    };
    let hw = if hw_raw.trim().is_empty() {
        "RD08".to_string()
    } else {
        hw_raw
    };

    role_state.cloud_connected.store(false, Ordering::Relaxed);

    // Spawn local UDP :54321 responder when configured
    let lan_tok = cancel.child_token();
    let lan_tok_c = lan_tok.clone();
    let model_lan = model.clone();
    let did_lan = did_str.clone();
    let tok_lan = token_str.clone();
    let lan_handle = if lan_port > 0 {
        Some(tokio::spawn(async move {
            if let Err(e) = run_lan_miio_udp(lan_port, did_lan, tok_lan, model_lan, lan_ip, lan_tok_c).await {
                tracing::debug!(error = %e, "lan miio udp exited");
            }
        }))
    } else {
        None
    };

    let (mut rpc_rx, rpc_drops) = bus.subscribe_tracked("local/ot/#", 512);
    let mut last_rpc_drops = 0u64;

    let did_num: u64 = did_str.trim().parse().unwrap_or(0);
    let matches_prod = !prod_did.trim().is_empty() && prod_did.trim() != "0" && did_str.trim() == prod_did.trim();
    let psk = parse_key16(&key_str);

    let psk_bytes = match psk {
        Some(k) if !offline && did_num > 0 && !matches_prod => Some(k),
        _ => None,
    };

    if let Some(psk_bytes) = psk_bytes {
        let host = resolve_ot_host(&country);
        let otu_host = resolve_otu_host(&country);
        let psk_id = format!("DID={did_num}");
        let mut backoff = Duration::from_secs(2);
        let mut ots_consec_fails = 0u32;

        while !cancel.is_cancelled() {
            let ots_res = run_ots_session(
                &host,
                did_num,
                &psk_id,
                &psk_bytes,
                &model,
                &hw,
                &mac_str,
                &token_str,
                lan_ip,
                &bus,
                &role_state,
                &mut rpc_rx,
                &rpc_drops,
                &mut last_rpc_drops,
                cancel.clone(),
            )
            .await;
            take_rpc_drop_delta("ots_exit", &rpc_drops, &mut last_rpc_drops, true);
            match ots_res
            {
                Ok(was_stable) => {
                    role_state.cloud_connected.store(false, Ordering::Relaxed);
                    if was_stable {
                        ots_consec_fails = 0;
                        backoff = Duration::from_secs(2);
                    } else {
                        ots_consec_fails = ots_consec_fails.saturating_add(1);
                        tracing::warn!(
                            host = %host,
                            fails = ots_consec_fails,
                            "ots session closed before stability threshold; advancing backoff"
                        );
                    }
                    if cancel.is_cancelled() {
                        break;
                    }
                }
                Err(e) => {
                    role_state.cloud_connected.store(false, Ordering::Relaxed);
                    ots_consec_fails = ots_consec_fails.saturating_add(1);
                    tracing::warn!(host = %host, fails = ots_consec_fails, error = %e, "ots session disconnected");
                }
            }

            if ots_consec_fails >= 3 && !cancel.is_cancelled() {
                let lookup_res = tokio::select! {
                    _ = cancel.cancelled() => break,
                    r = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((otu_host.as_str(), 8053))) => r,
                };
                if let Ok(Ok(addrs)) = lookup_res {
                    let addrs_vec: Vec<SocketAddr> = addrs.collect();
                    let otu_addr = addrs_vec
                        .iter()
                        .copied()
                        .find(|a| a.is_ipv4())
                        .or_else(|| addrs_vec.first().copied());
                    if let Some(otu_addr) = otu_addr {
                        tracing::info!(host = %otu_host, addr = %otu_addr, "falling back to cloud otu UDP :8053");
                        take_rpc_drop_delta("otu_enter", &rpc_drops, &mut last_rpc_drops, true);
                        let otu_ok = match run_otu_session(
                            otu_addr,
                            did_num,
                            &psk_bytes,
                            &model,
                            &hw,
                            &mac_str,
                            &token_str,
                            lan_ip,
                            &bus,
                            &role_state,
                            &mut rpc_rx,
                            Duration::from_secs(300),
                            cancel.clone(),
                        )
                        .await
                        {
                            Ok(()) => true,
                            Err(e) => {
                                tracing::debug!(error = %e, "otu UDP :8053 fallback ended");
                                false
                            }
                        };
                        take_rpc_drop_delta("otu_exit", &rpc_drops, &mut last_rpc_drops, true);
                        role_state.cloud_connected.store(false, Ordering::Relaxed);
                        if otu_ok {
                            ots_consec_fails = 0;
                            backoff = Duration::from_secs(2);
                        }
                    }
                }
            }

            let jitter_seed = did_num
                ^ u64::from(ots_consec_fails)
                ^ unix_now_millis();
            let sleep_dur = jitter_ot_backoff(backoff, jitter_seed);
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(sleep_dur) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
    } else {
        tracing::info!(
            offline,
            has_did = did_num > 0,
            has_psk = psk.is_some(),
            matches_prod,
            "cloud_ot running in local-only standby mode"
        );
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                Some(msg) = rpc_rx.recv() => {
                    take_rpc_drop_delta("offline_standby", &rpc_drops, &mut last_rpc_drops, false);
                    tracing::trace!(topic = %msg.topic, "cloud_ot offline absorbed upstream msg");
                }
            }
        }
        // Reset cleanly on offline standby exit so standby overflow never triggers active-session warnings.
        take_rpc_drop_delta("offline_standby_exit", &rpc_drops, &mut last_rpc_drops, false);
    }

    role_state.cloud_connected.store(false, Ordering::Relaxed);
    if let Some(h) = lan_handle {
        stop_task_grace(lan_tok, h, Duration::from_millis(500)).await;
    } else {
        lan_tok.cancel();
    }
    Ok(())
}

async fn ots_write_timed(
    sess: &mut PskSession<TcpStream>,
    frame: &[u8],
    cancel: &CancellationToken,
) -> Result<bool> {
    tokio::select! {
        _ = cancel.cancelled() => Ok(false),
        r = tokio::time::timeout(Duration::from_secs(10), sess.write_all_app(frame)) => {
            r.map_err(|_| anyhow::anyhow!("ots TLS-PSK write timeout"))??;
            Ok(true)
        }
    }
}

#[inline]
fn is_ots_session_stable(
    logged_in: bool,
    rx_app_frames: u64,
    authed_at: Option<tokio::time::Instant>,
) -> bool {
    logged_in
        && (rx_app_frames > 0
            || authed_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(30)))
}

async fn send_ots_sync_timed(
    sess: &mut PskSession<TcpStream>,
    seq: &mut u16,
    cancel: &CancellationToken,
) -> Result<bool> {
    let ms = unix_now_millis();
    let sync_frame = encode_ots_frame(*seq, OTS_MSG_SYNC, &encode_ots_sync_payload(ms))?;
    if !ots_write_timed(sess, &sync_frame, cancel).await? {
        let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
        return Ok(false);
    }
    *seq = seq.wrapping_add(1);
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn run_ots_session(
    host: &str,
    did: u64,
    psk_id: &str,
    psk: &[u8; 16],
    model: &str,
    hw: &str,
    mac: &str,
    token: &str,
    lan_ip: Ipv4Addr,
    bus: &Arc<MipsBus>,
    role_state: &Arc<HubRoleState>,
    up_rx: &mut tokio::sync::mpsc::Receiver<crate::bus::BusMessage>,
    rpc_drops: &std::sync::atomic::AtomicU64,
    last_rpc_drops: &mut u64,
    cancel: CancellationToken,
) -> Result<bool> {
    run_ots_session_port(
        host,
        443,
        did,
        psk_id,
        psk,
        model,
        hw,
        mac,
        token,
        lan_ip,
        bus,
        role_state,
        up_rx,
        rpc_drops,
        last_rpc_drops,
        cancel,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_ots_session_port(
    host: &str,
    port: u16,
    did: u64,
    psk_id: &str,
    psk: &[u8; 16],
    model: &str,
    hw: &str,
    mac: &str,
    token: &str,
    lan_ip: Ipv4Addr,
    bus: &Arc<MipsBus>,
    role_state: &Arc<HubRoleState>,
    up_rx: &mut tokio::sync::mpsc::Receiver<crate::bus::BusMessage>,
    rpc_drops: &std::sync::atomic::AtomicU64,
    last_rpc_drops: &mut u64,
    cancel: CancellationToken,
) -> Result<bool> {
    take_rpc_drop_delta("ots_enter", rpc_drops, last_rpc_drops, true);
    tracing::debug!(host, port, psk_id, "connecting ots TCP");
    let tcp = tokio::select! {
        _ = cancel.cancelled() => return Ok(false),
        r = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port))) => r??,
    };
    let _ = tcp.set_nodelay(true);
    {
        let sock_ref = socket2::SockRef::from(&tcp);
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10));
        let _ = sock_ref.set_tcp_keepalive(&ka);
    }
    let mut sess = tokio::select! {
        _ = cancel.cancelled() => return Ok(false),
        r = tokio::time::timeout(Duration::from_secs(10), PskSession::connect(tcp, psk_id, psk, Some(host))) => r??,
    };
    tracing::debug!(host, "ots TLS-PSK handshake finished; sending login");

    let mut rand_raw = [0u8; 16];
    random_bytes(&mut rand_raw);
    let device_random = hex::encode(rand_raw);

    let mut seq: u16 = 1;
    let did_s = did.to_string();
    let login_req = encode_ots_psk_login(model);
    tracing::debug!(len = login_req.len(), model, "ots tx psk login");
    let login_frame = encode_ots_frame(seq, OTS_MSG_LOGIN, &login_req)?;
    if !ots_write_timed(&mut sess, &login_frame, &cancel).await? {
        let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
        return Ok(false);
    }
    seq = seq.wrapping_add(1);

    let mut rx_buf = Vec::new();
    let mut logged_in = false;
    let mut authed_at: Option<tokio::time::Instant> = None;
    let mut rx_app_frames: u64 = 0;
    let mut kplv_tick = tokio::time::interval(Duration::from_secs(45));
    kplv_tick.tick().await;
    let mut last_rx = tokio::time::Instant::now();

    loop {
        while let Some((pkt_seq, mtype, payload, used)) = decode_ots_frame(&rx_buf)? {
            rx_buf.drain(..used);
            match mtype {
                OTS_MSG_LOGIN | OTS_MSG_LOGIN_ACK => {
                    tracing::debug!(
                        mtype,
                        pkt_seq,
                        len = payload.len(),
                        body = %String::from_utf8_lossy(&payload),
                        "ots rx login/ack frame"
                    );
                    if payload.len() == 1 {
                        if payload[0] == 0 {
                            logged_in = true;
                            authed_at.get_or_insert_with(tokio::time::Instant::now);
                            role_state.cloud_connected.store(true, Ordering::Relaxed);
                            bus.publish("local/ot/cloudStatus", br#"{"status":"cloud_connected"}"#.to_vec());
                            if !send_ots_sync_timed(&mut sess, &mut seq, &cancel).await? {
                                return Ok(is_ots_session_stable(logged_in, rx_app_frames, authed_at));
                            }
                            tracing::info!(host, did, "native ots TLS-PSK session online");
                        } else {
                            bail!("ots TLS-PSK login rejected with status byte 0x{:02x}", payload[0]);
                        }
                    } else if let Ok(v) = serde_json::from_slice::<Value>(&payload) {
                        if let Some(cr) = v.get("cloud_random").and_then(|x| x.as_str()) {
                            let sign = compute_ots_login_sign(psk, &device_random, cr);
                            let verify = serde_json::to_vec(&json!({
                                "did": did_s,
                                "sign": sign,
                            }))?;
                            let verify_frame = encode_ots_frame(seq, OTS_MSG_LOGIN, &verify)?;
                            if !ots_write_timed(&mut sess, &verify_frame, &cancel).await? {
                                let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
                                return Ok(is_ots_session_stable(logged_in, rx_app_frames, authed_at));
                            }
                            seq = seq.wrapping_add(1);
                            if !send_ots_sync_timed(&mut sess, &mut seq, &cancel).await? {
                                return Ok(is_ots_session_stable(logged_in, rx_app_frames, authed_at));
                            }
                            tracing::debug!(host, did, "ots challenge verify & sync sent; awaiting server ack");
                        } else if v.get("code").and_then(|x| x.as_i64()) == Some(0)
                            || v.get("status").and_then(|x| x.as_str()) == Some("ok")
                        {
                            logged_in = true;
                            authed_at.get_or_insert_with(tokio::time::Instant::now);
                            role_state.cloud_connected.store(true, Ordering::Relaxed);
                            bus.publish("local/ot/cloudStatus", br#"{"status":"cloud_connected"}"#.to_vec());
                            tracing::info!(host, did, "native ots session online");
                        } else if !logged_in {
                            tracing::warn!(mtype, body = %String::from_utf8_lossy(&payload), "ots login ack rejected/unknown");
                        }
                    } else if !logged_in {
                        tracing::warn!(mtype, len = payload.len(), "ots login ack unexpected binary payload");
                    }
                }
                OTS_MSG_RPC_UP | OTS_MSG_RPC_ACK => {
                    if !logged_in {
                        tracing::warn!(mtype, pkt_seq, "ignoring OTS RPC before explicit login acknowledgement");
                        continue;
                    }
                    rx_app_frames = rx_app_frames.saturating_add(1);
                    if let Ok(v) = serde_json::from_slice::<Value>(&payload) {
                        if let Some(method) = v.get("method").and_then(|x| x.as_str()) {
                            let topic = format!("local/ot/rpcDown/{method}");
                            bus.publish(&topic, payload.clone());
                            let resp = build_miio_rpc_response(
                                &v,
                                method,
                                json!(pkt_seq),
                                did,
                                model,
                                token,
                                mac,
                                hw,
                                lan_ip,
                                Some(role_state.role_name()),
                                false,
                            );
                            let ack = serde_json::to_vec(&resp)?;
                            let ack_frame = encode_ots_frame(pkt_seq, OTS_MSG_RPC_ACK, &ack)?;
                            if !ots_write_timed(&mut sess, &ack_frame, &cancel).await? {
                                let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
                                return Ok(is_ots_session_stable(logged_in, rx_app_frames, authed_at));
                            }
                        } else {
                            bus.publish("local/ot/rpcAck", payload.clone());
                        }
                    }
                }
                OTS_MSG_KPLV | OTS_MSG_KPLV_ACK | OTS_MSG_SYNC | OTS_MSG_SYNC_ACK => {
                    tracing::trace!(mtype, pkt_seq, len = payload.len(), "ots rx kplv/sync");
                    if logged_in {
                        rx_app_frames = rx_app_frames.saturating_add(1);
                    } else {
                        tracing::warn!(mtype, pkt_seq, "ignoring OTS keepalive/sync before explicit login acknowledgement");
                    }
                }
                _ => {
                    tracing::debug!(mtype, pkt_seq, len = payload.len(), "ots rx other frame");
                }
            }
        }
        if rx_buf.is_empty() && rx_buf.capacity() > 32768 {
            rx_buf.shrink_to(8192);
        }
        let session_stable = is_ots_session_stable(logged_in, rx_app_frames, authed_at);

        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
                return Ok(session_stable);
            }
            _ = tokio::time::sleep_until(last_rx + Duration::from_secs(120)) => {
                role_state.cloud_connected.store(false, Ordering::Relaxed);
                let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
                bail!("ots session stale (no rx >120s)");
            }
            chunk_res = sess.read_app_chunk(8192) => {
                let chunk = chunk_res?;
                if chunk.is_empty() {
                    if session_stable {
                        return Ok(true);
                    }
                    if logged_in {
                        return Ok(false);
                    }
                    bail!("ots TLS-PSK closed by remote");
                }
                last_rx = tokio::time::Instant::now();
                if rx_buf.len() + chunk.len() > 256 * 1024 {
                    bail!("ots receive buffer exceeded 256 KiB bound");
                }
                rx_buf.extend_from_slice(&chunk);
            }
            Some(up) = up_rx.recv() => {
                take_rpc_drop_delta("ots_recv", rpc_drops, last_rpc_drops, true);
                if logged_in
                    && !up.topic.starts_with("local/ot/cloudStatus")
                    && !up.topic.starts_with("local/ot/rpcDown")
                    && !up.topic.starts_with("local/ot/rpcAck")
                {
                    match encode_ots_frame(seq, OTS_MSG_RPC_UP, &up.payload) {
                        Ok(frame) => {
                            if !ots_write_timed(&mut sess, &frame, &cancel).await? {
                                let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
                                return Ok(is_ots_session_stable(logged_in, rx_app_frames, authed_at));
                            }
                            seq = seq.wrapping_add(1);
                        }
                        Err(e) => {
                            tracing::warn!(topic = %up.topic, bytes = up.payload.len(), error = %e, "dropping oversized Cloud OT upstream frame");
                        }
                    }
                }
            }
            _ = kplv_tick.tick() => {
                take_rpc_drop_delta("ots_keepalive", rpc_drops, last_rpc_drops, true);
                if logged_in {
                    let kplv_frame = encode_ots_frame(seq, OTS_MSG_KPLV, &[])?;
                    if !ots_write_timed(&mut sess, &kplv_frame, &cancel).await? {
                        let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
                        return Ok(is_ots_session_stable(logged_in, rx_app_frames, authed_at));
                    }
                    seq = seq.wrapping_add(1);
                }
            }
        }
    }
}

/// Run `otu` UDP `:8053` encrypted miIO cloud fallback session until `max_duration` or error.
#[allow(clippy::too_many_arguments)]
pub async fn run_otu_session(
    addr: SocketAddr,
    did: u64,
    psk: &[u8; 16],
    model: &str,
    hw: &str,
    mac: &str,
    token: &str,
    lan_ip: Ipv4Addr,
    bus: &Arc<MipsBus>,
    role_state: &Arc<HubRoleState>,
    up_rx: &mut tokio::sync::mpsc::Receiver<crate::bus::BusMessage>,
    max_duration: Duration,
    cancel: CancellationToken,
) -> Result<()> {
    let sock = bind_udp_for_peer(addr).await?;
    sock.connect(addr).await?;

    let mut hello_buf = [0u8; 2048];
    let hello = encode_otu_hello();
    let mut srv_stamp = None;
    for _ in 0..3 {
        sock.send(&hello).await?;
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut hello_buf)).await {
            if let Ok((_, st, _)) = decode_miio_udp_packet(&hello_buf[..n], psk) {
                srv_stamp = Some(st);
                break;
            }
        }
    }
    let Some(base_stamp) = srv_stamp else {
        bail!("otu UDP hello probe failed");
    };
    let probe_at = tokio::time::Instant::now();
    let did32 = match u32::try_from(did) {
        Ok(v) => v,
        Err(_) => {
            tracing::debug!(did, "64-bit DID exceeds 32-bit miIO header; carrying full DID in _otc.info JSON");
            u32::MAX
        }
    };
    let did_str = did.to_string();
    let tok_key = parse_key16(token).unwrap_or(*psk);

    let send_info = |seq_id: u32| {
        let elapsed = probe_at.elapsed().as_secs() as u32;
        let stamp = base_stamp.wrapping_add(elapsed);
        let payload = serde_json::to_vec(&json!({
            "id": seq_id,
            "method": "_otc.info",
            "params": {
                "did": did_str,
                "life": 600,
                "token": token,
                "mac": mac,
                "fw_ver": env!("CARGO_PKG_VERSION"),
                "hw_ver": hw,
                "model": model,
                "netif": { "localIp": lan_ip.to_string(), "mask": "255.255.255.0" }
            }
        }))
        .unwrap_or_default();
        encode_miio_udp_packet(did32, stamp, &tok_key, &payload)
    };

    let mut req_id = 1u32;
    sock.send(&send_info(req_id)?).await?;
    req_id = req_id.wrapping_add(1);

    let mut confirmed = false;
    let mut replay_guard = UdpReplayGuard::new(MAX_UDP_STAMP_SKEW_SECS, MAX_REPLAY_ENTRIES);
    let mut last_rx = tokio::time::Instant::now();
    let confirm_deadline = last_rx + Duration::from_secs(6).min(max_duration);
    let stale_timeout = Duration::from_secs(95);
    let mut ka_tick = tokio::time::interval(Duration::from_secs(45));
    ka_tick.tick().await;
    let deadline = last_rx + max_duration;

    loop {
        let now = tokio::time::Instant::now();
        if !confirmed && now >= confirm_deadline {
            role_state.cloud_connected.store(false, Ordering::Relaxed);
            bail!("otu UDP session unconfirmed (no encrypted server reply)");
        }
        if confirmed && now.saturating_duration_since(last_rx) >= stale_timeout {
            role_state.cloud_connected.store(false, Ordering::Relaxed);
            bus.publish(
                "local/ot/cloudStatus",
                br#"{"status":"cloud_disconnected","transport":"otu"}"#.to_vec(),
            );
            bail!("otu UDP session expired (stale)");
        }
        if now >= deadline {
            if !confirmed {
                role_state.cloud_connected.store(false, Ordering::Relaxed);
                bail!("otu UDP session unconfirmed before max_duration");
            }
            return Ok(());
        }
        let next_guard = if !confirmed {
            confirm_deadline.min(deadline)
        } else {
            (last_rx + stale_timeout).min(deadline)
        };
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::sleep_until(next_guard) => continue,
            _ = ka_tick.tick() => {
                let pkt = send_info(req_id)?;
                req_id = req_id.wrapping_add(1);
                sock.send(&pkt).await?;
            }
            Some(up) = up_rx.recv() => {
                if !up.topic.starts_with("local/ot/cloudStatus")
                    && !up.topic.starts_with("local/ot/rpcDown")
                    && !up.topic.starts_with("local/ot/rpcAck")
                {
                    let stamp = base_stamp.wrapping_add(probe_at.elapsed().as_secs() as u32);
                    if let Ok(pkt) = encode_miio_udp_packet(did32, stamp, &tok_key, &up.payload) {
                        let _ = sock.send(&pkt).await;
                    }
                }
            }
            r = sock.recv(&mut hello_buf) => {
                let n = r?;
                if let Ok((_, pkt_stamp, Some(pt))) = decode_miio_udp_packet(&hello_buf[..n], &tok_key) {
                    if let Ok(v) = serde_json::from_slice::<Value>(&pt) {
                        let expected_stamp = base_stamp.wrapping_add(probe_at.elapsed().as_secs() as u32);
                        let rkey = replay_key_for_payload(&v, &pt);
                        if !replay_guard.check_and_record(pkt_stamp, expected_stamp, rkey) {
                            tracing::debug!(addr = %addr, pkt_stamp, expected_stamp, "dropping stale or replayed otu UDP packet");
                            continue;
                        }
                        last_rx = tokio::time::Instant::now();
                        if !confirmed {
                            confirmed = true;
                            role_state.cloud_connected.store(true, Ordering::Relaxed);
                            bus.publish(
                                "local/ot/cloudStatus",
                                br#"{"status":"cloud_connected","transport":"otu"}"#.to_vec(),
                            );
                            tracing::info!(addr = %addr, did, "cloud otu UDP :8053 fallback online");
                        }
                        if let Some(method) = otu_route_rx(bus, &v, &pt) {
                            let resp = build_miio_rpc_response(
                                &v,
                                method,
                                json!(1),
                                did,
                                model,
                                "",
                                mac,
                                hw,
                                lan_ip,
                                Some(role_state.role_name()),
                                false,
                            );
                            let ack = serde_json::to_vec(&resp)?;
                            if let Ok(wire) = encode_miio_udp_packet(did32, pkt_stamp, &tok_key, &ack) {
                                let _ = sock.send(&wire).await;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Route one decoded OTU payload onto the bus, like the OTS path: a cloud request (`method`)
/// goes to `local/ot/rpcDown/<method>` and its name is returned so the caller can ack it; a
/// reply to our own request (no `method`) goes to `local/ot/rpcAck` for [`rpc::CloudRpc`].
fn otu_route_rx<'a>(bus: &MipsBus, v: &'a Value, pt: &[u8]) -> Option<&'a str> {
    match v.get("method").and_then(|x| x.as_str()) {
        Some(method) => {
            bus.publish(&format!("local/ot/rpcDown/{method}"), pt.to_vec());
            Some(method)
        }
        None => {
            bus.publish("local/ot/rpcAck", pt.to_vec());
            None
        }
    }
}

async fn run_lan_miio_udp(
    port: u16,
    did_str: String,
    token_str: String,
    model: String,
    lan_ip: Ipv4Addr,
    cancel: CancellationToken,
) -> Result<()> {
    let Some(tok) = parse_key16(&token_str) else {
        tracing::warn!(port, "identity.token is empty or invalid; refusing to bind LAN miIO UDP socket (fail-closed)");
        bail!("invalid or empty miIO LAN token");
    };
    let sock = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))).await?;
    let did: u64 = did_str.trim().parse::<u64>().unwrap_or(0);
    serve_lan_miio_sock(sock, did, tok, token_str, model, lan_ip, cancel).await
}

async fn serve_lan_miio_sock(
    sock: UdpSocket,
    did: u64,
    tok: [u8; 16],
    token_str: String,
    model: String,
    lan_ip: Ipv4Addr,
    cancel: CancellationToken,
) -> Result<()> {
    let mut buf = [0u8; 2048];
    let did32 = u32::try_from(did).unwrap_or_else(|_| {
        tracing::warn!(did, "64-bit LAN miIO DID exceeds 32-bit UDP header; clamping header DID to u32::MAX");
        u32::MAX
    });
    let mut replay_guard = UdpReplayGuard::new(MAX_UDP_STAMP_SKEW_SECS, MAX_REPLAY_ENTRIES);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            recv_res = sock.recv_from(&mut buf) => {
                let (n, peer) = recv_res?;
                if n < 32 || buf[..2] != [0x21, 0x31] {
                    continue;
                }
                let stamp = unix_now_secs() as u32;
                let is_hello = n == 32 && buf[8..12] == [0xff, 0xff, 0xff, 0xff];
                if is_hello {
                    let mut reply = [0xffu8; 32];
                    reply[0..2].copy_from_slice(&0x2131u16.to_be_bytes());
                    reply[2..4].copy_from_slice(&32u16.to_be_bytes());
                    reply[4..8].copy_from_slice(&0u32.to_be_bytes());
                    reply[8..12].copy_from_slice(&did32.to_be_bytes());
                    reply[12..16].copy_from_slice(&stamp.to_be_bytes());
                    let _ = sock.send_to(&reply, peer).await;
                } else if let Ok((_, pkt_stamp, Some(pt))) = decode_miio_udp_packet(&buf[..n], &tok) {
                    if let Ok(req) = serde_json::from_slice::<Value>(&pt) {
                        let rkey = replay_key_for_payload(&req, &pt);
                        if !replay_guard.check_and_record(pkt_stamp, stamp, rkey) {
                            tracing::debug!(peer = %peer, pkt_stamp, stamp, "dropping stale or replayed LAN miIO UDP packet");
                            continue;
                        }
                        if let Some(method) = req.get("method").and_then(|v| v.as_str()) {
                            let resp_val = build_miio_rpc_response(
                                &req,
                                method,
                                json!(1),
                                did,
                                &model,
                                &token_str,
                                "",
                                "",
                                lan_ip,
                                None,
                                true,
                            );
                            if let Ok(resp) = serde_json::to_vec(&resp_val) {
                                if let Ok(wire) = encode_miio_udp_packet(did32, stamp, &tok, &resp) {
                                    let _ = sock.send_to(&wire, peer).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn take_rpc_drop_delta(
    stage: &str,
    rpc_drops: &std::sync::atomic::AtomicU64,
    last_drops: &mut u64,
    warn: bool,
) -> u64 {
    let cur = rpc_drops.load(Ordering::Relaxed);
    let delta = cur.saturating_sub(*last_drops);
    *last_drops = cur;
    if warn && delta > 0 {
        tracing::warn!(
            stage,
            dropped = delta,
            total_dropped = cur,
            "cloud_ot upstream bus subscriber lagged"
        );
    }
    delta
}

pub(crate) fn jitter_ot_backoff(base: Duration, jitter_seed: u64) -> Duration {
    let raw_ms = base.as_millis() as u64;
    if raw_ms == 0 {
        return Duration::ZERO;
    }
    let mut z = jitter_seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let span = raw_ms / 5; // ±20%
    let offset = if span > 0 { z % (span * 2 + 1) } else { 0 };
    Duration::from_millis(raw_ms.saturating_sub(span).saturating_add(offset).max(200))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
