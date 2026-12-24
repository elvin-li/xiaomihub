#![allow(unused_imports)]
use super::*;


pub(super) fn geek_same_origin_ok(headers: &hyper::HeaderMap, listen_port: u16) -> bool {
    let raw = headers
        .get(hyper::header::ORIGIN)
        .or_else(|| headers.get(hyper::header::REFERER))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if raw.is_empty() {
        return true;
    }
    if raw.eq_ignore_ascii_case("null") {
        return false;
    }
    let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    else {
        return false;
    };
    let is_https = raw.starts_with("https://");
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port_opt) = if let Some(after) = authority.strip_prefix('[') {
        let Some((h, tail)) = after.split_once(']') else {
            return false;
        };
        let p = if tail.is_empty() {
            None
        } else if let Some(ps) = tail.strip_prefix(':') {
            let Ok(parsed) = ps.parse::<u16>() else {
                return false;
            };
            Some(parsed)
        } else {
            return false;
        };
        (h, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let Ok(p) = p_str.parse::<u16>() else {
            return false;
        };
        (h, Some(p))
    } else {
        (authority, None)
    };
    let effective = port_opt.unwrap_or(if is_https { 443 } else { 80 });
    if let Some(host_hdr) = headers.get(hyper::header::HOST).and_then(|v| v.to_str().ok()) {
        if authority.eq_ignore_ascii_case(host_hdr.trim()) && effective == listen_port {
            return true;
        }
    }
    let hl = host.to_ascii_lowercase();
    matches!(hl.as_str(), "127.0.0.1" | "localhost" | "::1") && effective == listen_port
}

pub(super) fn extract_query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name && !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

pub(super) async fn handle_geek_http(
    req: Request<Incoming>,
    peer: SocketAddr,
    listen_port: u16,
    cfg: Arc<RwLock<NativeConfig>>,
    role_state: Arc<HubRoleState>,
    geek_state: Arc<GeekUiState>,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return Ok(geek_resp(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"method not allowed"),
            &[],
        ));
    }

    if role_state.get() != ROLE_PRIMARY {
        return Ok(geek_resp(
            StatusCode::OK,
            "text/html; charset=utf-8",
            Bytes::from_static(GEEK_SECONDARY_HTML.as_bytes()),
            &[],
        ));
    }

    let req_path = req.uri().path();
    let req_query = req.uri().query().unwrap_or("");
    let wants_gzip = req
        .headers()
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false);

    if req_path == "/__xh_geek_passcode" {
        if !geek_same_origin_ok(req.headers(), listen_port) {
            return Ok(geek_resp(
                StatusCode::FORBIDDEN,
                "application/json; charset=utf-8",
                Bytes::from_static(br#"{"code":403,"error":"cross-origin request rejected"}"#),
                &[("cache-control", "no-store")],
            ));
        }
        let handoff_tok = req
            .headers()
            .get("x-xh-geek-handoff")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| extract_query_param(req_query, "handoff"));
        let valid_handoff = handoff_tok.is_some_and(|t| geek_state.consume_handoff(t));
        if !valid_handoff && !peer.ip().to_canonical().is_loopback() {
            return Ok(geek_resp(
                StatusCode::UNAUTHORIZED,
                "application/json; charset=utf-8",
                Bytes::from_static(br#"{"code":401,"error":"authenticated handoff token required"}"#),
                &[("cache-control", "no-store")],
            ));
        }
        let (data_dir, lan_ip, geek_port) = {
            let g = cfg.read().unwrap_or_else(|e| e.into_inner());
            (
                g.core.data_dir.clone(),
                g.effective_lan_ip().to_string(),
                g.ports.geek_ui,
            )
        };
        if !valid_handoff {
            let auto_on = tokio::task::spawn_blocking(move || geek_auto_login_enabled(&data_dir))
                .await
                .unwrap_or(false);
            if !auto_on {
                return Ok(geek_resp(
                    StatusCode::FORBIDDEN,
                    "application/json; charset=utf-8",
                    Bytes::from_static(br#"{"code":403,"error":"geek auto login disabled"}"#),
                    &[("cache-control", "no-store")],
                ));
            }
        }
        let body = serde_json::to_vec(&json!({
            "code": 0,
            "passcode": geek_state.passcode(),
            "url": format!("http://{lan_ip}:{geek_port}/"),
        }))
        .unwrap_or_default();
        return Ok(geek_resp(
            StatusCode::OK,
            "application/json; charset=utf-8",
            body,
            &[("cache-control", "no-store")],
        ));
    }

    let (data_dir, offline) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (g.core.data_dir.clone(), g.offline_barrier())
    };

    let Some(asset_path) = sanitize_asset_path(req_path) else {
        return Ok(geek_resp(
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"invalid path"),
            &[],
        ));
    };

    let mut chosen = geek_state.lookup_cache(&asset_path).await;
    let is_fresh = chosen
        .as_ref()
        .is_some_and(|c| c.fetched_at.elapsed() < FDS_ASSET_TTL);

    if !offline && !is_fresh {
        if let Ok(fds_permit) = Arc::clone(&geek_state.fds_sem).try_acquire_owned() {
            let upstream_url = format!("https://{UPSTREAM_HOST}{UPSTREAM_PREFIX}{asset_path}");
            let mut hdrs = vec![("User-Agent".into(), "XiaomiHub-Native/0.9.0".into())];
            if let Some(ref c) = chosen {
                if !c.etag.is_empty() {
                    hdrs.push(("If-None-Match".into(), c.etag.clone()));
                }
            }
            let fetch_res = tokio::task::spawn_blocking(move || {
                let _permit = fds_permit;
                send_http_sync(HttpRequest {
                    method: "GET",
                    url: &upstream_url,
                    headers: hdrs,
                    timeout: Duration::from_secs(10),
                    max_body: MAX_SINGLE_ASSET_BYTES,
                    allow_hosts: Some(&[UPSTREAM_HOST]),
                    follow_redirects: 0,
                    ..Default::default()
                })
            })
            .await;
            if let Ok(Ok(resp)) = fetch_res {
                if resp.status == 200 {
                    let ctype = resp
                        .header("content-type")
                        .filter(|s| HeaderValue::from_str(s).is_ok())
                        .unwrap_or_else(|| guess_content_type(&asset_path))
                        .to_string();
                    let etag = resp.header("etag").unwrap_or("").to_string();
                    let cached = geek_state
                        .cache_put(&asset_path, &ctype, &etag, resp.body)
                        .await;
                    chosen = Some(cached);
                } else if resp.status == 304 {
                    if let Some(ref mut c) = chosen {
                        geek_state.touch_revalidated(&asset_path, c).await;
                    }
                }
            }
        }
    }

    let asset = chosen.unwrap_or_else(|| CachedAsset {
        content_type: "text/html; charset=utf-8".into(),
        etag: String::new(),
        body: Bytes::from_static(PRIMARY_OFFLINE_HTML.as_bytes()),
        fetched_at: Instant::now(),
    });

    let is_html = asset.content_type.to_ascii_lowercase().starts_with("text/html");
    let final_body = if is_html {
        let dd = data_dir.clone();
        let auto_on = tokio::task::spawn_blocking(move || geek_auto_login_enabled(&dd))
            .await
            .unwrap_or(false);
        if auto_on {
            Bytes::from(inject_auto_login(&asset.body))
        } else {
            asset.body
        }
    } else {
        asset.body
    };

    let ctype_hdr = HeaderValue::from_str(&asset.content_type)
        .unwrap_or_else(|_| HeaderValue::from_static(guess_content_type(&asset_path)));
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", ctype_hdr)
        .header("x-mijia-geek-version", "2.0.0")
        .header("cache-control", "no-store");

    let wire_bytes = if *req.method() == Method::HEAD {
        Bytes::new()
    } else if wants_gzip && final_body.len() > 256 {
        let body_c = final_body.clone();
        let gz_opt = tokio::task::spawn_blocking(move || {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&body_c).ok()?;
            enc.finish().ok()
        })
        .await
        .ok()
        .flatten();
        if let Some(gz) = gz_opt {
            builder = builder.header("content-encoding", "gzip");
            Bytes::from(gz)
        } else {
            final_body
        }
    } else {
        final_body
    };

    Ok(builder
        .body(Full::new(wire_bytes))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust RFC 6455 WebSocket Handler (`/centrallinkws/`)
// ---------------------------------------------------------------------------

pub(super) fn is_trusted_ws_unix_socket(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if !meta.file_type().is_socket() {
            return false;
        }
        extern "C" {
            fn geteuid() -> u32;
        }
        let euid = unsafe { geteuid() };
        let owner = meta.uid();
        owner == euid || owner == 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

async fn pump_ws_dir<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut r: R,
    mut w: W,
    idle: Duration,
) {
    let mut buf = [0u8; 8192];
    loop {
        match tokio::time::timeout(idle, r.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                if tokio::time::timeout(Duration::from_secs(5), w.write_all(&buf[..n]))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), w.shutdown()).await;
}

async fn copy_ws_bidi_with_idle(
    tcp: TcpStream,
    unix: UnixStream,
    idle: Duration,
    max_total: Duration,
    cancel: &CancellationToken,
) {
    let (tcp_r, tcp_w) = tokio::io::split(tcp);
    let (unix_r, unix_w) = tokio::io::split(unix);
    let up = pump_ws_dir(tcp_r, unix_w, idle);
    let down = pump_ws_dir(unix_r, tcp_w, idle);
    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = tokio::time::sleep(max_total) => {}
        _ = async { tokio::join!(up, down); } => {}
    }
}

pub(super) fn parse_ws_headers(head_lines: std::str::Lines<'_>) -> std::result::Result<(hyper::HeaderMap, String, Option<String>), ()> {
    let mut ws_headers = hyper::HeaderMap::new();
    let mut ws_key = String::new();
    let mut handoff_hdr: Option<String> = None;
    for line in head_lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let kt = k.trim();
        let vt = v.trim();
        if kt.eq_ignore_ascii_case("sec-websocket-key") {
            if !ws_key.is_empty() {
                return Err(());
            }
            ws_key = vt.to_string();
        } else if kt.eq_ignore_ascii_case("origin") {
            if ws_headers.contains_key(hyper::header::ORIGIN) {
                return Err(());
            }
            let hv = HeaderValue::from_str(vt).map_err(|_| ())?;
            ws_headers.insert(hyper::header::ORIGIN, hv);
        } else if kt.eq_ignore_ascii_case("referer") {
            if ws_headers.contains_key(hyper::header::REFERER) {
                return Err(());
            }
            let hv = HeaderValue::from_str(vt).map_err(|_| ())?;
            ws_headers.insert(hyper::header::REFERER, hv);
        } else if kt.eq_ignore_ascii_case("host") {
            if ws_headers.contains_key(hyper::header::HOST) {
                return Err(());
            }
            let hv = HeaderValue::from_str(vt).map_err(|_| ())?;
            ws_headers.insert(hyper::header::HOST, hv);
        } else if kt.eq_ignore_ascii_case("x-xh-geek-handoff") && !vt.is_empty() {
            if handoff_hdr.is_some() {
                return Err(());
            }
            handoff_hdr = Some(vt.to_string());
        }
    }
    Ok((ws_headers, ws_key, handoff_hdr))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_ws_connection(
    mut tcp: TcpStream,
    peer: SocketAddr,
    hdr_buf: Vec<u8>,
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    geek_state: Arc<GeekUiState>,
    cancel: CancellationToken,
) -> Result<()> {
    let (data_dir, listen_port) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (g.core.data_dir.clone(), g.ports.geek_ui)
    };

    let head_end = hdr_buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(hdr_buf.len());
    let req_head = String::from_utf8_lossy(&hdr_buf[..head_end]);
    let mut head_lines = req_head.lines();
    let req_line = head_lines.next().unwrap_or("");
    let req_target = req_line.split_whitespace().nth(1).unwrap_or("/");
    if !is_centrallink_ws_path(req_target) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tcp.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        return Ok(());
    }
    let req_query = req_target.split_once('?').map(|(_, q)| q).unwrap_or("");

    let Ok((ws_headers, ws_key, handoff_hdr)) = parse_ws_headers(head_lines) else {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tcp.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        return Ok(());
    };
    if !geek_same_origin_ok(&ws_headers, listen_port) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tcp.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        return Ok(());
    }

    let handoff_tok = handoff_hdr.as_deref().or_else(|| extract_query_param(req_query, "handoff"));
    let valid_handoff = handoff_tok.is_some_and(|t| geek_state.consume_handoff(t));
    let is_loopback = peer.ip().to_canonical().is_loopback();
    let auto_on = if is_loopback && !valid_handoff {
        let dd_auth = data_dir.clone();
        tokio::task::spawn_blocking(move || geek_auto_login_enabled(&dd_auth))
            .await
            .unwrap_or(false)
    } else {
        false
    };
    let mut authed = role_state.get() == ROLE_PRIMARY && (valid_handoff || (is_loopback && auto_on));

    // Proxy to local UNIX socket ONLY when Primary and authenticated, verifying socket type & ownership.
    if authed {
        let sp = data_dir.join("local/centrallinkws.sock");
        let sp_chk = sp.clone();
        let trusted = tokio::task::spawn_blocking(move || is_trusted_ws_unix_socket(&sp_chk))
            .await
            .unwrap_or(false);
        if trusted {
            if let Ok(Ok(mut unix)) = tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(&sp)).await {
                if tokio::time::timeout(Duration::from_secs(5), unix.write_all(&hdr_buf)).await.is_ok() {
                    copy_ws_bidi_with_idle(
                        tcp,
                        unix,
                        Duration::from_secs(300),
                        Duration::from_secs(600),
                        &cancel,
                    )
                    .await;
                }
                return Ok(());
            }
        }
    }

    if ws_key.is_empty() {
        return Ok(());
    }

    let mut sha1 = Sha1::new();
    sha1.update(ws_key.as_bytes());
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64::engine::general_purpose::STANDARD.encode(sha1.finalize());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_secs(5), tcp.write_all(resp.as_bytes())).await??;

    let expected_code = geek_state.passcode();
    let mut bus_rx = authed.then(|| bus.subscribe("local/appMsg/#"));

    let hello_msg = json!({
        "type": "welcome",
        "role": role_state.role_name(),
        "auth_required": !authed,
        "devices": link_hub.device_count(),
    })
    .to_string();
    ws_write_frame(&mut tcp, 0x1, hello_msg.as_bytes()).await?;

    let mut rx_buf = BytesMut::with_capacity(4096);
    if head_end < hdr_buf.len() {
        rx_buf.extend_from_slice(&hdr_buf[head_end..]);
    }
    let auth_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut last_rx = tokio::time::Instant::now();

    loop {
        while let Some((opcode, payload)) = try_parse_ws_frame(&mut rx_buf)? {
            match opcode {
                0x8 => {
                    let _ = ws_write_frame(&mut tcp, 0x8, &[]).await;
                    return Ok(());
                }
                0x9 => ws_write_frame(&mut tcp, 0xA, &payload).await?,
                0x1 | 0x2 => {
                    if let Ok(req_v) = serde_json::from_slice::<Value>(&payload) {
                        let cmd = req_v.get("type").or_else(|| req_v.get("method")).and_then(|x| x.as_str()).unwrap_or("");
                        if !authed && cmd == "auth" {
                            if role_state.get() != ROLE_PRIMARY {
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":403,"error":"secondary role"}"#).await?;
                                continue;
                            }
                            let given = req_v.get("passcode").and_then(|x| x.as_str()).unwrap_or("");
                            let peer_ip = peer.ip().to_canonical();
                            let mut thr = geek_state.ws_throttle.lock().await;
                            if thr.check(peer_ip) {
                                drop(thr);
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":429,"error":"too many failed attempts"}"#).await?;
                            } else if !expected_code.is_empty() && mesh_core::crypto::ct_eq(given.as_bytes(), expected_code.as_bytes()) {
                                thr.reset(peer_ip);
                                drop(thr);
                                authed = true;
                                if bus_rx.is_none() {
                                    bus_rx = Some(bus.subscribe("local/appMsg/#"));
                                }
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":0}"#).await?;
                            } else {
                                thr.record_fail(peer_ip);
                                drop(thr);
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":401}"#).await?;
                            }
                        } else if !authed {
                            ws_write_frame(&mut tcp, 0x1, br#"{"code":401,"error":"passcode required"}"#).await?;
                        } else if matches!(cmd, "list_devices" | "devices") {
                            let devs = link_hub.snapshot_devices_json();
                            let out = json!({"type":"devices","devices":devs}).to_string();
                            ws_write_frame(&mut tcp, 0x1, out.as_bytes()).await?;
                        } else if cmd == "list_automations" {
                            let st_c = Arc::clone(&store);
                            let rules = tokio::task::spawn_blocking(move || st_c.hot_dump("automation").unwrap_or_default())
                                .await
                                .unwrap_or_default();
                            let out = json!({"type":"automations","count":rules.len()}).to_string();
                            ws_write_frame(&mut tcp, 0x1, out.as_bytes()).await?;
                        } else if cmd == "set_property" {
                            if role_state.get() != ROLE_PRIMARY {
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"set_result","code":-4003,"error":"secondary role"}"#).await?;
                                continue;
                            }
                            let did = req_v.get("did").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                            let siid_opt = match req_v.get("siid") {
                                None => Some(2u8),
                                Some(x) => x.as_u64().and_then(|n| u8::try_from(n).ok()).filter(|&n| n >= 1),
                            };
                            let piid_opt = match req_v.get("piid") {
                                None => Some(1u8),
                                Some(x) => x.as_u64().and_then(|n| u8::try_from(n).ok()).filter(|&n| n >= 1),
                            };
                            let (Some(siid), Some(piid)) = (siid_opt, piid_opt) else {
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"set_result","code":-4001}"#).await?;
                                continue;
                            };
                            if did.is_empty() {
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"set_result","code":-4001}"#).await?;
                                continue;
                            }
                            let value = req_v.get("value").cloned().unwrap_or(Value::Null);
                            let ok = mesh_cmd_bus.dispatch(MeshOp::Set { did, siid, piid, value, ack: true }).await.is_ok();
                            let out = json!({"type":"set_result","code": if ok {0} else {-4001}}).to_string();
                            ws_write_frame(&mut tcp, 0x1, out.as_bytes()).await?;
                        }
                    }
                }
                _ => {}
            }
        }
        if rx_buf.is_empty() && rx_buf.capacity() > 16384 {
            rx_buf = BytesMut::with_capacity(4096);
        }

        let idle_deadline = if authed {
            last_rx + Duration::from_secs(300)
        } else {
            auth_deadline
        };
        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = ws_write_frame(&mut tcp, 0x8, &[]).await;
                break;
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                tracing::debug!(authed, "Geek WS auth/idle timeout");
                let _ = ws_write_frame(&mut tcp, 0x8, &[]).await;
                break;
            }
            Some(msg) = async {
                match bus_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if authed {
                    if let Ok(ev_bytes) = serde_json::to_vec(&json!({"type": "event", "topic": &*msg.topic, "data": String::from_utf8_lossy(&msg.payload)})) {
                        ws_write_frame(&mut tcp, 0x1, &ev_bytes).await?;
                    }
                }
            }
            r = tcp.read_buf(&mut rx_buf) => {
                let n = r?;
                if n == 0 {
                    break;
                }
                last_rx = tokio::time::Instant::now();
                if rx_buf.len() > MAX_WS_FRAME_BYTES + 16 {
                    anyhow::bail!("WebSocket rx buffer exceeded 1 MiB bound");
                }
            }
        }
    }
    Ok(())
}

pub(super) async fn ws_write_frame(tcp: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<()> {
    let mut hdr = [0u8; 10];
    hdr[0] = 0x80 | (opcode & 0x0F);
    let hdr_len = if payload.len() < 126 {
        hdr[1] = payload.len() as u8;
        2
    } else if payload.len() <= u16::MAX as usize {
        hdr[1] = 126;
        hdr[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        4
    } else {
        hdr[1] = 127;
        hdr[2..10].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        10
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tcp.write_all(&hdr[..hdr_len]).await?;
        if !payload.is_empty() {
            tcp.write_all(payload).await?;
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("Geek WS write timeout"))??;
    Ok(())
}

pub(super) fn try_parse_ws_frame(buf: &mut BytesMut) -> Result<Option<(u8, Vec<u8>)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    let len0 = (b1 & 0x7F) as usize;
    let mut off = 2usize;

    let len: usize = if len0 < 126 {
        len0
    } else if len0 == 126 {
        if buf.len() < off + 2 {
            return Ok(None);
        }
        let v = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
        off += 2;
        v
    } else {
        if buf.len() < off + 8 {
            return Ok(None);
        }
        let v64 = u64::from_be_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]);
        off += 8;
        if v64 > MAX_WS_FRAME_BYTES as u64 {
            anyhow::bail!("WebSocket frame length {v64} exceeds {MAX_WS_FRAME_BYTES}");
        }
        v64 as usize
    };
    if len > MAX_WS_FRAME_BYTES {
        anyhow::bail!("WebSocket frame length {len} exceeds {MAX_WS_FRAME_BYTES}");
    }

    let mask_len = if masked { 4 } else { 0 };
    let total = off + mask_len + len;
    if buf.len() < total {
        return Ok(None);
    }

    let mut mask = [0u8; 4];
    if masked {
        mask.copy_from_slice(&buf[off..off + 4]);
    }
    let mut payload = buf[off + mask_len..total].to_vec();
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    let _ = buf.split_to(total);
    Ok(Some((opcode, payload)))
}

#[cfg(test)]
pub(super) async fn ws_read_frame(tcp: &mut TcpStream) -> Result<Option<(u8, Vec<u8>)>> {
    let mut buf = BytesMut::with_capacity(256);
    loop {
        if let Some(frame) = try_parse_ws_frame(&mut buf)? {
            return Ok(Some(frame));
        }
        if tcp.read_buf(&mut buf).await? == 0 {
            return Ok(None);
        }
    }
}
