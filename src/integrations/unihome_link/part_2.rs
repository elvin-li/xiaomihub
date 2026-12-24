#![allow(unused_imports)]
use super::*;


#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_link_client<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    is_unix: bool,
    hub: Arc<UniHomeLinkHub>,
    role_state: Arc<HubRoleState>,
    key_bytes: Vec<u8>,
    req_unix_auth: bool,
    allow_unframed_tcp_auth: bool,
    server_name: String,
    cancel: CancellationToken,
) -> Result<()> {
    let mut guard = LinkClientGuard::new(Arc::clone(&hub));
    let mut bcast_rx: Option<broadcast::Receiver<Bytes>> = None;
    let mut rx_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let mut stage = ClientStage::Hello;
    let mut cnonce = [0u8; NONCE_LEN];
    let mut snonce = [0u8; NONCE_LEN];
    let mut need_auth = false;
    let mut server_features: u64 = 0;
    let mut frame_auth: Option<FrameAuthSession> = None;
    let handshake_deadline = tokio::time::Instant::now()
        + if is_unix {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(5)
        };
    let mut last_rx = tokio::time::Instant::now();

    loop {
        let max_len = if stage == ClientStage::Ready {
            if frame_auth.is_some() { MAX_FRAME + MAC_OVERHEAD } else { MAX_FRAME }
        } else {
            PRE_AUTH_MAX_FRAME
        };
        while let Some((ftype, seq, body)) = if let (ClientStage::Ready, Some(ref mut fa)) = (&stage, &mut frame_auth) {
            match try_decode_raw_frame(&rx_buf, max_len)? {
                Some((payload, used)) => {
                    let (new_seq, inner) = unwrap_auth_frame(&fa.c2s_key, MAC_DIR_C2S, fa.rx_seq, payload)?;
                    fa.rx_seq = new_seq;
                    let dec = decode_frame_inner(inner)?;
                    if used == rx_buf.len() {
                        rx_buf.clear();
                    } else {
                        rx_buf.drain(..used);
                    }
                    Some(dec)
                }
                None => None,
            }
        } else {
            match try_decode_frame(&rx_buf, max_len)? {
                Some((ft, sq, bd, used)) => {
                    if used == rx_buf.len() {
                        rx_buf.clear();
                    } else {
                        rx_buf.drain(..used);
                    }
                    Some((ft, sq, bd))
                }
                None => None,
            }
        } {
            match stage {
                ClientStage::Hello => {
                    if ftype != FT_HELLO {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_PROTOCOL), LinkVal::Str("expected HELLO".into())])))?).await;
                        return Ok(());
                    }
                    let Some(arr) = body.as_ref().and_then(|v| v.as_list()) else {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_VERSION), LinkVal::Str("need HELLO v1".into())])))?).await;
                        return Ok(());
                    };
                    if arr.len() < 3 || arr[0].as_i64() != Some(LINK_VERSION as i64) {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_VERSION), LinkVal::Str("need HELLO v1".into())])))?).await;
                        return Ok(());
                    }
                    let Some(cn) = arr[2].as_bytes() else {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_PROTOCOL), LinkVal::Str("bad nonce".into())])))?).await;
                        return Ok(());
                    };
                    if cn.len() != NONCE_LEN {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_PROTOCOL), LinkVal::Str("bad nonce".into())])))?).await;
                        return Ok(());
                    }
                    let client_features: u64 = if arr.len() >= 4 {
                        match arr[3].as_i64() {
                            Some(n) if n >= 0 => n as u64,
                            _ => {
                                let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_PROTOCOL), LinkVal::Str("bad client features".into())])))?).await;
                                return Ok(());
                            }
                        }
                    } else {
                        0
                    };
                    cnonce.copy_from_slice(cn);
                    random_bytes(&mut snonce);
                    if is_unix && req_unix_auth && key_bytes.is_empty() {
                        let _ = link_write_timed(
                            &mut stream,
                            &encode_frame(
                                FT_ERROR,
                                0,
                                Some(&LinkVal::List(vec![
                                    LinkVal::Int(E_AUTH),
                                    LinkVal::Str("require_auth_on_unix enabled but auth key is empty".into()),
                                ])),
                            )?,
                        )
                        .await;
                        return Ok(());
                    }
                    let client_wants_frame_auth = (client_features & FEATURE_FRAME_AUTH) != 0;
                    if !key_bytes.is_empty() && !is_unix && !client_wants_frame_auth && !allow_unframed_tcp_auth {
                        let _ = link_write_timed(
                            &mut stream,
                            &encode_frame(
                                FT_ERROR,
                                0,
                                Some(&LinkVal::List(vec![
                                    LinkVal::Int(E_AUTH),
                                    LinkVal::Str("frame auth required on keyed TCP link".into()),
                                ])),
                            )?,
                        )
                        .await;
                        return Ok(());
                    }
                    let use_frame_auth = !key_bytes.is_empty() && client_wants_frame_auth;
                    server_features = if use_frame_auth { FEATURE_FRAME_AUTH } else { 0 };
                    need_auth = (!key_bytes.is_empty() && (!is_unix || req_unix_auth)) || use_frame_auth;
                    let sproof_val = if !key_bytes.is_empty() {
                        LinkVal::Bytes(link_server_proof_features(&key_bytes, &cnonce, &snonce, server_features).to_vec())
                    } else {
                        LinkVal::Null
                    };
                    stage = ClientStage::Auth;
                    let welcome = encode_frame(
                        FT_WELCOME,
                        0,
                        Some(&LinkVal::List(vec![
                            LinkVal::Int(LINK_VERSION as i64),
                            LinkVal::Str(server_name.clone()),
                            LinkVal::Bytes(snonce.to_vec()),
                            LinkVal::Bool(need_auth),
                            sproof_val,
                            LinkVal::Int(server_features as i64),
                        ])),
                    )?;
                    link_write_timed(&mut stream, &welcome).await?;
                }
                ClientStage::Auth => {
                    let mut ok = ftype == FT_AUTH;
                    if ok && need_auth {
                        let supplied = body
                            .as_ref()
                            .and_then(|v| v.as_list())
                            .and_then(|arr| arr.first())
                            .and_then(|v| v.as_bytes());
                        let expected = link_client_proof_features(&key_bytes, &cnonce, &snonce, server_features);
                        ok = supplied
                            .map(|b| b.len() == 32 && mesh_core::crypto::ct_eq(b, &expected))
                            .unwrap_or(false);
                    }
                    if !ok {
                        let _ = link_write_timed(&mut stream, &encode_frame(FT_ERROR, 0, Some(&LinkVal::List(vec![LinkVal::Int(E_AUTH), LinkVal::Str("auth failed".into())])))?).await;
                        return Ok(());
                    }
                    let ready_flags = if (server_features & FEATURE_FRAME_AUTH) != 0 {
                        let (c2s_key, s2c_key) = derive_session_mac_keys(&key_bytes, &cnonce, &snonce);
                        frame_auth = Some(FrameAuthSession {
                            c2s_key,
                            s2c_key,
                            tx_seq: 0,
                            rx_seq: 0,
                        });
                        FEATURE_FRAME_AUTH as i64
                    } else {
                        0
                    };
                    stage = ClientStage::Ready;
                    link_write_timed(&mut stream, &encode_frame(FT_READY, 0, Some(&LinkVal::List(vec![LinkVal::Int(ready_flags)])))?).await?;
                }
                ClientStage::Ready => match ftype {
                    FT_BYE => return Ok(()),
                    FT_PING => {
                        let raw = encode_frame(FT_PONG, seq, None)?;
                        write_link_wire(&mut stream, &raw, &mut frame_auth).await?;
                    }
                    FT_PONG => {}
                    FT_SUB => {
                        guard.mark_subscribed();
                        if bcast_rx.is_none() {
                            bcast_rx = Some(hub.broadcast_tx.subscribe());
                        }
                        let snap = hub.build_sub_snapshot(&role_state);
                        let reply = encode_frame(FT_RESULT, seq, Some(&snap))?;
                        write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                    }
                    FT_GET => {
                        let vals = body.as_ref().and_then(|v| v.as_list()).unwrap_or(&[]);
                        match hub.handle_get(vals) {
                            Ok(res_val) => {
                                let reply = encode_frame(FT_RESULT, seq, Some(&res_val))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                            Err((code, msg)) => {
                                let err = LinkVal::List(vec![LinkVal::Int(code), LinkVal::Str(msg)]);
                                let reply = encode_frame(FT_ERROR, seq, Some(&err))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                        }
                    }
                    FT_SET => {
                        let vals = body.as_ref().and_then(|v| v.as_list()).unwrap_or(&[]);
                        match hub.handle_set(vals, &role_state, &cancel).await {
                            Ok(res_val) => {
                                let reply = encode_frame(FT_RESULT, seq, Some(&res_val))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                            Err((code, msg)) => {
                                let err = LinkVal::List(vec![LinkVal::Int(code), LinkVal::Str(msg)]);
                                let reply = encode_frame(FT_ERROR, seq, Some(&err))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                        }
                    }
                    FT_ACTION => {
                        match hub.handle_action(body.as_ref(), &role_state).await {
                            Ok(val) => {
                                let reply = encode_frame(FT_RESULT, seq, Some(&val))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                            Err((code, msg)) => {
                                let err = LinkVal::List(vec![LinkVal::Int(code), LinkVal::Str(msg)]);
                                let reply = encode_frame(FT_ERROR, seq, Some(&err))?;
                                write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                            }
                        }
                    }
                    _ => {
                        let err = LinkVal::List(vec![LinkVal::Int(E_UNKNOWN_TYPE), LinkVal::Str(format!("type {ftype}"))]);
                        let reply = encode_frame(FT_ERROR, seq, Some(&err))?;
                        write_link_wire(&mut stream, &reply, &mut frame_auth).await?;
                    }
                },
            }
        }
        if rx_buf.is_empty() && rx_buf.capacity() > 65536 {
            rx_buf.shrink_to(16384);
        }

        let rx_cap = if stage == ClientStage::Ready {
            if frame_auth.is_some() { MAX_FRAME + MAC_OVERHEAD } else { MAX_FRAME }
        } else {
            PRE_AUTH_MAX_FRAME
        };
        let idle_deadline = if stage == ClientStage::Ready {
            last_rx + Duration::from_secs(300)
        } else {
            handshake_deadline
        };
        tokio::select! {
            _ = cancel.cancelled() => {
                if stage == ClientStage::Ready {
                    if let Ok(bye) = encode_frame(FT_BYE, 0, None) {
                        let wire_opt = if let Some(ref mut fa) = frame_auth {
                            fa.tx_seq.checked_add(1).and_then(|next_seq| {
                                let inner = strip_frame_length(&bye).ok()?;
                                let wrapped = wrap_auth_frame(&fa.s2c_key, MAC_DIR_S2C, next_seq, inner).ok()?;
                                fa.tx_seq = next_seq;
                                Some(wrapped)
                            })
                        } else {
                            Some(bye)
                        };
                        if let Some(wire) = wire_opt {
                            let _ = write_all_timed(&mut stream, &wire, Duration::from_millis(200), "unihome link bye").await;
                        }
                    }
                }
                return Ok(());
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                tracing::debug!(ready = (stage == ClientStage::Ready), "UniHome Link client handshake/idle timeout");
                return Ok(());
            }
            bcast_res = async {
                match bcast_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if guard.subscribed => {
                match bcast_res {
                    Ok(frame) => {
                        write_link_wire(&mut stream, &frame, &mut frame_auth).await?;
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(lagged = n, "UniHome Link client lagged; disconnecting cleanly for resync");
                        return Ok(());
                    }
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                }
            }
            n_res = stream.read(&mut tmp) => {
                let n = n_res?;
                if n == 0 {
                    return Ok(());
                }
                last_rx = tokio::time::Instant::now();
                if rx_buf.len() + n > rx_cap {
                    bail!("unihome link rx buffer overflow");
                }
                rx_buf.extend_from_slice(&tmp[..n]);
            }
        }
    }
}
