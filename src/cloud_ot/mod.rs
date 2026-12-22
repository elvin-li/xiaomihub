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

    let mut rpc_rx = bus.subscribe("local/ot/#");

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
            match run_ots_session(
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
                cancel.clone(),
            )
            .await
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
                if let Ok(Ok(mut addrs)) = lookup_res {
                    if let Some(otu_addr) = addrs.next() {
                        tracing::info!(host = %otu_host, addr = %otu_addr, "falling back to cloud otu UDP :8053");
                        if let Err(e) = run_otu_session(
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
                            tracing::debug!(error = %e, "otu UDP :8053 fallback ended");
                        }
                        role_state.cloud_connected.store(false, Ordering::Relaxed);
                        ots_consec_fails = 0;
                    }
                }
            }

            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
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
                    tracing::trace!(topic = %msg.topic, "cloud_ot offline absorbed upstream msg");
                }
            }
        }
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
    cancel: CancellationToken,
) -> Result<bool> {
    tracing::debug!(host, psk_id, "connecting ots TCP :443");
    let tcp = tokio::select! {
        _ = cancel.cancelled() => return Ok(false),
        r = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, 443))) => r??,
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
                            let ms = unix_now_millis();
                            let sync_frame = encode_ots_frame(
                                seq,
                                OTS_MSG_SYNC,
                                &encode_ots_sync_payload(ms),
                            )?;
                            if !ots_write_timed(&mut sess, &sync_frame, &cancel).await? {
                                let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
                                return Ok(logged_in);
                            }
                            seq = seq.wrapping_add(1);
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
                                return Ok(logged_in);
                            }
                            seq = seq.wrapping_add(1);
                            logged_in = true;
                            authed_at.get_or_insert_with(tokio::time::Instant::now);
                            let ms = unix_now_millis();
                            let sync_frame = encode_ots_frame(
                                seq,
                                OTS_MSG_SYNC,
                                &encode_ots_sync_payload(ms),
                            )?;
                            if !ots_write_timed(&mut sess, &sync_frame, &cancel).await? {
                                let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
                                return Ok(logged_in);
                            }
                            seq = seq.wrapping_add(1);
                            role_state.cloud_connected.store(true, Ordering::Relaxed);
                            bus.publish("local/ot/cloudStatus", br#"{"status":"cloud_connected"}"#.to_vec());
                            tracing::info!(host, did, "native ots session authenticated");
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
                    logged_in = true;
                    authed_at.get_or_insert_with(tokio::time::Instant::now);
                    rx_app_frames = rx_app_frames.saturating_add(1);
                    role_state.cloud_connected.store(true, Ordering::Relaxed);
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
                                return Ok(logged_in);
                            }
                        } else {
                            bus.publish("local/ot/rpcAck", payload.clone());
                        }
                    }
                }
                OTS_MSG_KPLV | OTS_MSG_KPLV_ACK | OTS_MSG_SYNC | OTS_MSG_SYNC_ACK => {
                    tracing::trace!(mtype, pkt_seq, len = payload.len(), "ots rx kplv/sync");
                    rx_app_frames = rx_app_frames.saturating_add(1);
                    if !logged_in {
                        logged_in = true;
                        authed_at.get_or_insert_with(tokio::time::Instant::now);
                        role_state.cloud_connected.store(true, Ordering::Relaxed);
                        bus.publish("local/ot/cloudStatus", br#"{"status":"cloud_connected"}"#.to_vec());
                        tracing::info!(host, did, "native ots session authenticated via sync/kplv");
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
        let session_stable = logged_in
            && (rx_app_frames > 0
                || authed_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(30)));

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
                if logged_in && !up.topic.starts_with("local/ot/cloudStatus") && !up.topic.starts_with("local/ot/rpcDown") {
                    match encode_ots_frame(seq, OTS_MSG_RPC_UP, &up.payload) {
                        Ok(frame) => {
                            if !ots_write_timed(&mut sess, &frame, &cancel).await? {
                                let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
                                return Ok(logged_in);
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
                if logged_in {
                    let kplv_frame = encode_ots_frame(seq, OTS_MSG_KPLV, &[])?;
                    if !ots_write_timed(&mut sess, &kplv_frame, &cancel).await? {
                        let _ = tokio::time::timeout(Duration::from_millis(500), sess.close()).await;
                        return Ok(logged_in);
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
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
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
                if !up.topic.starts_with("local/ot/cloudStatus") && !up.topic.starts_with("local/ot/rpcDown") {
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
                        if let Some(method) = v.get("method").and_then(|x| x.as_str()) {
                            bus.publish(&format!("local/ot/rpcDown/{method}"), pt.clone());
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

#[allow(clippy::too_many_arguments)]
fn build_miio_rpc_response(
    req: &Value,
    method: &str,
    fallback_id: Value,
    did: u64,
    model: &str,
    token: &str,
    mac: &str,
    hw: &str,
    lan_ip: Ipv4Addr,
    role_name: Option<&str>,
    lan_mode: bool,
) -> Value {
    let id = req.get("id").cloned().unwrap_or(fallback_id);
    let result_val = match method {
        "miIO.info" | "_otc.info" => {
            let mut info = json!({
                "life": 600,
                "cfg_time": 0,
                "fw_ver": env!("CARGO_PKG_VERSION"),
                "model": model,
                "netif": { "localIp": lan_ip.to_string(), "mask": "255.255.255.0" }
            });
            if !token.is_empty() {
                info["token"] = json!(token);
            }
            if !mac.is_empty() {
                info["mac"] = json!(mac);
            }
            if !hw.is_empty() {
                info["hw_ver"] = json!(hw);
            }
            info
        }
        "local.status" => json!([{
            "role": role_name.unwrap_or("secondary"),
            "model": model,
            "did": did.to_string()
        }]),
        "get_properties" | "set_properties" => {
            let did_s = did.to_string();
            let items: Vec<Value> = req
                .get("params")
                .and_then(|p| p.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|item| {
                            json!({
                                "did": item.get("did").cloned().unwrap_or_else(|| json!(did_s)),
                                "siid": item.get("siid").cloned().unwrap_or(json!(0)),
                                "piid": item.get("piid").cloned().unwrap_or(json!(0)),
                                "code": -4001
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Value::Array(items)
        }
        "action" => {
            let params = req.get("params");
            json!({
                "did": params.and_then(|p| p.get("did")).cloned().unwrap_or_else(|| json!(did.to_string())),
                "siid": params.and_then(|p| p.get("siid")).cloned().unwrap_or(json!(0)),
                "aiid": params.and_then(|p| p.get("aiid")).cloned().unwrap_or(json!(0)),
                "code": -4001,
                "out": []
            })
        }
        _ if lan_mode => {
            return json!({
                "id": id,
                "error": { "code": -32601, "message": "Method not found" }
            });
        }
        _ => json!(["ok"]),
    };
    json!({
        "id": id,
        "result": result_val
    })
}

async fn run_lan_miio_udp(
    port: u16,
    did_str: String,
    token_str: String,
    model: String,
    lan_ip: Ipv4Addr,
    cancel: CancellationToken,
) -> Result<()> {
    let sock = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))).await?;
    let did: u64 = did_str.trim().parse::<u64>().unwrap_or(0);
    let tok = parse_key16(&token_str).unwrap_or([0xffu8; 16]);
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
    let did32 = did as u32;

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
                } else if let Ok((_, _, Some(pt))) = decode_miio_udp_packet(&buf[..n], &tok) {
                    if let Ok(req) = serde_json::from_slice::<Value>(&pt) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ots_frame_and_login_sign_roundtrip() {
        let frame = encode_ots_frame(42, OTS_MSG_LOGIN, br#"{"code":1}"#).unwrap();
        let (seq, ty, pl, used) = decode_ots_frame(&frame).unwrap().unwrap();
        assert_eq!(seq, 42);
        assert_eq!(ty, OTS_MSG_LOGIN);
        assert_eq!(pl, br#"{"code":1}"#);
        assert_eq!(used, frame.len());

        let sign = compute_ots_login_sign(b"0123456789abcdef", "dev_rand_32", "cloud_rand_32");
        assert!(!sign.is_empty());
        assert_eq!(resolve_ot_host("cn"), "ots.io.mi.com");
        assert_eq!(resolve_ot_host("de"), "de.ots.io.mi.com");

        let psk_login = encode_ots_psk_login("xiaomi.router.rd08");
        assert_eq!(psk_login.len(), 19);
        assert_eq!(psk_login[0], 18);
        assert_eq!(&psk_login[1..], b"xiaomi.router.rd08");

        let truncated = encode_ots_psk_login("123456789012345678901234567890");
        assert_eq!(truncated.len(), 24);
        assert_eq!(truncated[0], 23);
        assert_eq!(&truncated[1..], b"12345678901234567890123");
    }

    #[test]
    fn miio_udp_0x2131_roundtrip() {
        let tok = *b"0123456789abcdef";
        let payload = br#"{"id":7,"method":"miIO.info","params":{}}"#;
        let wire = encode_miio_udp_packet(200000002, 1700000000, &tok, payload).unwrap();
        let (did, stamp, pt) = decode_miio_udp_packet(&wire, &tok).unwrap();
        assert_eq!(did, 200000002);
        assert_eq!(stamp, 1700000000);
        assert_eq!(pt.unwrap(), payload);
        assert_eq!(resolve_otu_host("cn"), "ot.io.mi.com");
        assert_eq!(resolve_otu_host("de"), "de.ot.io.mi.com");
    }

    #[tokio::test]
    async fn cloud_otu_udp_8053_fallback_roundtrip() {
        let tok = *b"0123456789abcdef";
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = srv.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 32);
            let mut hello_ack = [0u8; 32];
            hello_ack[..2].copy_from_slice(&0x2131u16.to_be_bytes());
            hello_ack[2..4].copy_from_slice(&32u16.to_be_bytes());
            hello_ack[8..12].copy_from_slice(&200000002u32.to_be_bytes());
            hello_ack[12..16].copy_from_slice(&1700000100u32.to_be_bytes());
            srv.send_to(&hello_ack, peer).await.unwrap();

            // Receive _otc.info packet
            let (n2, _) = srv.recv_from(&mut buf).await.unwrap();
            let (_, _, pt) = decode_miio_udp_packet(&buf[..n2], &tok).unwrap();
            let req: Value = serde_json::from_slice(&pt.unwrap()).unwrap();
            assert_eq!(req["method"], "_otc.info");

            // Send downstream RPC local.status and wait for reply
            let rpc = encode_miio_udp_packet(
                200000002,
                1700000105,
                &tok,
                br#"{"id":99,"method":"local.status","params":[]}"#,
            )
            .unwrap();
            srv.send_to(&rpc, peer).await.unwrap();

            let (n3, _) = srv.recv_from(&mut buf).await.unwrap();
            let (_, _, ack_pt) = decode_miio_udp_packet(&buf[..n3], &tok).unwrap();
            let ack: Value = serde_json::from_slice(&ack_pt.unwrap()).unwrap();
            assert_eq!(ack["id"], 99);
            assert!(ack["result"][0]["did"].is_string());
        });

        let bus = Arc::new(MipsBus::new());
        let role = Arc::new(HubRoleState::new(crate::secondary::ROLE_SECONDARY));
        let (_tx, mut rx) = tokio::sync::mpsc::channel(4);
        let cancel = CancellationToken::new();

        run_otu_session(
            addr,
            200000002,
            &tok,
            "xiaomi.router.rd08",
            "RD08",
            "00:11:22:33:44:55",
            "30313233343536373839616263646566",
            Ipv4Addr::new(127, 0, 0, 1),
            &bus,
            &role,
            &mut rx,
            Duration::from_millis(250),
            cancel,
        )
        .await
        .unwrap();

        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn cloud_otu_unconfirmed_probe_does_not_mark_connected() {
        let tok = *b"0123456789abcdef";
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (_, peer) = srv.recv_from(&mut buf).await.unwrap();
            let mut hello_ack = [0u8; 32];
            hello_ack[..2].copy_from_slice(&0x2131u16.to_be_bytes());
            hello_ack[2..4].copy_from_slice(&32u16.to_be_bytes());
            hello_ack[8..12].copy_from_slice(&200000002u32.to_be_bytes());
            hello_ack[12..16].copy_from_slice(&1700000100u32.to_be_bytes());
            srv.send_to(&hello_ack, peer).await.unwrap();
            // Intentionally ignore subsequent _otc.info request.
            let _ = srv.recv_from(&mut buf).await.unwrap();
        });

        let bus = Arc::new(MipsBus::new());
        let mut status_rx = bus.subscribe("local/ot/cloudStatus");
        let role = Arc::new(HubRoleState::new(crate::secondary::ROLE_SECONDARY));
        let (_tx, mut rx) = tokio::sync::mpsc::channel(4);

        let res = run_otu_session(
            addr,
            200000002,
            &tok,
            "xiaomi.router.rd08",
            "RD08",
            "00:11:22:33:44:55",
            "30313233343536373839616263646566",
            Ipv4Addr::new(127, 0, 0, 1),
            &bus,
            &role,
            &mut rx,
            Duration::from_millis(180),
            CancellationToken::new(),
        )
        .await;
        assert!(res.is_err());
        assert!(!role.cloud_connected.load(Ordering::Relaxed));
        assert!(status_rx.try_recv().is_err());
        srv_task.await.unwrap();
    }

    #[test]
    fn miio_rpc_response_handles_get_set_action_and_unknown_methods() {
        let ip = Ipv4Addr::new(192, 168, 1, 206);
        let get_req = json!({
            "id": 11,
            "method": "get_properties",
            "params": [
                { "did": "729061043", "siid": 2, "piid": 1 },
                { "siid": 5, "piid": 1 }
            ]
        });
        let get_resp = build_miio_rpc_response(&get_req, "get_properties", json!(1), 729061043, "xiaomi.router.rd08", "", "", "", ip, None, true);
        assert_eq!(get_resp["id"], 11);
        assert_eq!(get_resp["result"][0], json!({ "did": "729061043", "siid": 2, "piid": 1, "code": -4001 }));
        assert_eq!(get_resp["result"][1], json!({ "did": "729061043", "siid": 5, "piid": 1, "code": -4001 }));

        let set_req = json!({
            "id": 12,
            "method": "set_properties",
            "params": [{ "did": "729061043", "siid": 5, "piid": 1, "value": true }]
        });
        let set_resp = build_miio_rpc_response(&set_req, "set_properties", json!(1), 729061043, "xiaomi.router.rd08", "", "", "", ip, None, true);
        assert_eq!(set_resp["id"], 12);
        assert_eq!(set_resp["result"][0]["code"], -4001);

        let act_req = json!({
            "id": 13,
            "method": "action",
            "params": { "did": "729061043", "siid": 7, "aiid": 1, "in": [] }
        });
        let act_resp = build_miio_rpc_response(&act_req, "action", json!(1), 729061043, "xiaomi.router.rd08", "", "", "", ip, None, true);
        assert_eq!(act_resp["result"], json!({ "did": "729061043", "siid": 7, "aiid": 1, "code": -4001, "out": [] }));

        let info_req = json!({ "id": 14, "method": "miIO.info", "params": [] });
        let info_resp = build_miio_rpc_response(&info_req, "miIO.info", json!(1), 729061043, "xiaomi.router.rd08", "abc", "aa:bb", "RD08", ip, None, true);
        assert_eq!(info_resp["result"]["model"], "xiaomi.router.rd08");
        assert_eq!(info_resp["result"]["token"], "abc");
        assert_eq!(info_resp["result"]["netif"]["localIp"], "192.168.1.206");

        let unk_req = json!({ "id": 15, "method": "unknown.cmd", "params": [] });
        let unk_lan = build_miio_rpc_response(&unk_req, "unknown.cmd", json!(1), 729061043, "xiaomi.router.rd08", "", "", "", ip, None, true);
        assert_eq!(unk_lan["error"]["code"], -32601);
        let unk_ot = build_miio_rpc_response(&unk_req, "unknown.cmd", json!(1), 729061043, "xiaomi.router.rd08", "", "", "", ip, None, false);
        assert_eq!(unk_ot["result"], json!(["ok"]));
    }

    #[tokio::test]
    async fn miio_lan_udp_replies_to_get_properties() {
        let tok = *b"0123456789abcdef";
        let tok_hex = "30313233343536373839616263646566".to_string();
        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let srv_task = tokio::spawn(serve_lan_miio_sock(
            srv_sock,
            729061043,
            tok,
            tok_hex,
            "xiaomi.router.rd08".into(),
            Ipv4Addr::new(192, 168, 1, 206),
            cancel.clone(),
        ));

        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let req = serde_json::to_vec(&json!({
            "id": 42,
            "method": "get_properties",
            "params": [{ "did": "729061043", "siid": 2, "piid": 1 }]
        }))
        .unwrap();
        let pkt = encode_miio_udp_packet(729061043, 1700000123, &tok, &req).unwrap();
        cli.send_to(&pkt, srv_addr).await.unwrap();

        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (_, _, pt) = decode_miio_udp_packet(&buf[..n], &tok).unwrap();
        let resp: Value = serde_json::from_slice(&pt.unwrap()).unwrap();
        assert_eq!(resp["id"], 42);
        assert_eq!(resp["result"][0]["did"], "729061043");
        assert_eq!(resp["result"][0]["code"], -4001);

        cancel.cancel();
        let _ = srv_task.await;
    }
}
