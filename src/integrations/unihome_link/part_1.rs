#![allow(unused_imports)]
use super::*;


impl UniHomeLinkHub {
    pub(super) fn resolve_idx(g: &LinkTable, ref_or_did: &LinkVal) -> Option<usize> {
        match ref_or_did {
            LinkVal::Int(r) => g.by_ref.get(r).copied(),
            LinkVal::Str(d) => g.by_did.get(d).copied(),
            _ => None,
        }
    }

    pub(super) fn handle_get(&self, records: &[LinkVal]) -> Result<LinkVal, (i64, String)> {
        if records.len() > MAX_BATCH_OPS {
            return Err((
                E_BAD_REQUEST,
                format!("batch size {} exceeds limit {MAX_BATCH_OPS}", records.len()),
            ));
        }
        let g = self.table.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(records.len());
        for rec in records {
            let Some(arr) = rec.as_list() else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_NOT_FOUND)]));
                continue;
            };
            if arr.len() < 3 {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_NOT_FOUND)]));
                continue;
            }
            let Some(idx) = Self::resolve_idx(&g, &arr[0]) else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_NOT_FOUND)]));
                continue;
            };
            let (Some(siid_i), Some(piid_i)) = (arr[1].as_i64(), arr[2].as_i64()) else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_UNREADABLE)]));
                continue;
            };
            let (Ok(siid), Ok(piid)) = (u32::try_from(siid_i), u32::try_from(piid_i)) else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_UNREADABLE)]));
                continue;
            };
            let Some(dev) = g.devices.get(idx) else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_NOT_FOUND)]));
                continue;
            };
            if let Some(val) = dev.props.get(&(siid, piid)) {
                out.push(LinkVal::List(vec![val.clone(), LinkVal::Int(0)]));
            } else {
                out.push(LinkVal::List(vec![LinkVal::Null, LinkVal::Int(ERR_UNREADABLE)]));
            }
        }
        Ok(LinkVal::List(out))
    }

    pub(super) async fn handle_set(
        &self,
        records: &[LinkVal],
        role_state: &HubRoleState,
        cancel: &CancellationToken,
    ) -> Result<LinkVal, (i64, String)> {
        if records.len() > MAX_BATCH_OPS {
            return Err((
                E_BAD_REQUEST,
                format!("batch size {} exceeds limit {MAX_BATCH_OPS}", records.len()),
            ));
        }
        type PendingSetOp = (usize, Option<(String, u8, u8, serde_json::Value)>);
        let is_primary = role_state.get() == ROLE_PRIMARY;
        let mesh_bus = self.mesh_bus.read().unwrap_or_else(|e| e.into_inner()).clone();
        let mut parsed_ops: Vec<PendingSetOp> = Vec::with_capacity(records.len());
        let mut pre_codes = Vec::with_capacity(records.len());
        {
            let g = self.table.read().unwrap_or_else(|e| e.into_inner());
            for (pos, rec) in records.iter().enumerate() {
                let Some(arr) = rec.as_list() else {
                    pre_codes.push(LinkVal::Int(ERR_NOT_FOUND));
                    continue;
                };
                if arr.len() < 4 {
                    pre_codes.push(LinkVal::Int(ERR_NOT_FOUND));
                    continue;
                }
                let Some(idx) = Self::resolve_idx(&g, &arr[0]) else {
                    pre_codes.push(LinkVal::Int(ERR_NOT_FOUND));
                    continue;
                };
                let Some(dev) = g.devices.get(idx) else {
                    pre_codes.push(LinkVal::Int(ERR_NOT_FOUND));
                    continue;
                };
                if !dev.mesh_capable || !is_primary {
                    pre_codes.push(LinkVal::Int(ERR_READONLY));
                } else {
                    let (Some(siid_i), Some(piid_i)) = (arr[1].as_i64(), arr[2].as_i64()) else {
                        pre_codes.push(LinkVal::Int(ERR_UNREADABLE));
                        continue;
                    };
                    let (Ok(siid), Ok(piid)) = (u8::try_from(siid_i), u8::try_from(piid_i)) else {
                        pre_codes.push(LinkVal::Int(ERR_UNREADABLE));
                        continue;
                    };
                    let val = arr[3].to_json();
                    parsed_ops.push((pos, Some((dev.did.clone(), siid, piid, val))));
                    pre_codes.push(LinkVal::Int(0));
                }
            }
        }
        if let Some(mb) = mesh_bus {
            let mut cancelled = false;
            for (pos, op_opt) in parsed_ops {
                if let Some((did, siid, piid, value)) = op_opt {
                    if cancelled || cancel.is_cancelled() {
                        cancelled = true;
                        if let Some(slot) = pre_codes.get_mut(pos) {
                            *slot = LinkVal::Int(ERR_UNREADABLE);
                        }
                        continue;
                    }
                    let dispatch_fut = mb.dispatch(MeshOp::Set {
                        did,
                        siid,
                        piid,
                        value,
                        ack: true,
                    });
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            cancelled = true;
                            if let Some(slot) = pre_codes.get_mut(pos) {
                                *slot = LinkVal::Int(ERR_UNREADABLE);
                            }
                        }
                        res = dispatch_fut => {
                            if res.is_err() {
                                if let Some(slot) = pre_codes.get_mut(pos) {
                                    *slot = LinkVal::Int(ERR_UNREADABLE);
                                }
                            }
                        }
                    }
                }
            }
        } else {
            for (pos, op_opt) in parsed_ops {
                if op_opt.is_some() {
                    if let Some(slot) = pre_codes.get_mut(pos) {
                        *slot = LinkVal::Int(ERR_UNREADABLE);
                    }
                }
            }
        }
        self.rx_cmds.fetch_add(records.len() as u64, Ordering::Relaxed);
        Ok(LinkVal::List(pre_codes))
    }

    pub(super) async fn handle_action(&self, body: Option<&LinkVal>, role_state: &HubRoleState) -> Result<LinkVal, (i64, String)> {
        if role_state.get() != ROLE_PRIMARY {
            return Err((ERR_READONLY, "ERR_READONLY".into()));
        }
        let Some(arr) = body.and_then(|v| v.as_list()) else {
            return Err((E_BAD_REQUEST, "invalid action params".into()));
        };
        if arr.len() < 3 {
            return Err((E_BAD_REQUEST, "missing action target".into()));
        }
        let did = {
            let g = self.table.read().unwrap_or_else(|e| e.into_inner());
            let Some(idx) = Self::resolve_idx(&g, &arr[0]) else {
                return Err((ERR_NOT_FOUND, "device not found".into()));
            };
            let Some(dev) = g.devices.get(idx) else {
                return Err((ERR_NOT_FOUND, "device not found".into()));
            };
            if !dev.mesh_capable {
                return Err((ERR_READONLY, "ERR_READONLY".into()));
            }
            dev.did.clone()
        };
        let (Some(siid_i), Some(aiid_i)) = (arr[1].as_i64(), arr[2].as_i64()) else {
            return Err((E_BAD_REQUEST, "invalid action siid/aiid".into()));
        };
        let (Ok(siid), Ok(aiid)) = (u8::try_from(siid_i), u8::try_from(aiid_i)) else {
            return Err((E_BAD_REQUEST, "action siid/aiid out of u8 range".into()));
        };
        let in_params: Vec<serde_json::Value> = arr
            .get(3)
            .and_then(|v| v.as_list())
            .map(|l| l.iter().map(LinkVal::to_json).collect())
            .unwrap_or_default();
        let mesh_bus_opt = { self.mesh_bus.read().unwrap_or_else(|e| e.into_inner()).clone() };
        let Some(mb) = mesh_bus_opt else {
            return Err((ERR_UNREADABLE, "mesh command bus unavailable".into()));
        };
        mb.dispatch(MeshOp::Action {
            did,
            siid,
            aiid,
            in_params,
        })
        .await
        .map_err(|e| (ERR_UNREADABLE, e.to_string()))?;
        self.rx_cmds.fetch_add(1, Ordering::Relaxed);
        Ok(LinkVal::List(vec![LinkVal::Int(0)]))
    }
}

/// Run UniHome Link v1 TCP (`:18089`) & Unix domain socket server cleanly.
pub async fn run_unihome_link_server(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    cancel: CancellationToken,
) -> Result<()> {
    let (
        data_dir,
        id_dir,
        cfg_did,
        cfg_model,
        cfg_mac,
        cfg_disp,
        bind_host_cfg,
        tcp_port,
        sock_path,
        cfg_key,
        req_unix_auth,
        allow_unframed_tcp_auth,
        server_name,
    ) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            g.core.data_dir.clone(),
            g.core.identity_dir.clone(),
            g.identity.did.trim().to_string(),
            g.identity.model.trim().to_string(),
            g.identity.mac.trim().to_string(),
            g.identity.display_name.trim().to_string(),
            g.unihome_link.host.clone(),
            g.ports.unihome_link_tcp,
            g.ports.unihome_link_sock.clone(),
            g.unihome_link.key.trim().to_string(),
            g.unihome_link.require_auth_on_unix,
            g.unihome_link.allow_unframed_tcp_auth,
            g.unihome_link.server_name.clone(),
        )
    };
    let dd_c = data_dir.clone();
    let trimmed = bind_host_cfg.trim().to_string();
    let (raw_host, auth_key, hub_id) = tokio::task::spawn_blocking(move || {
        let read_json = |p: std::path::PathBuf| -> Option<serde_json::Value> {
            std::fs::read_to_string(p).ok().and_then(|s| serde_json::from_str(&s).ok())
        };
        let jstr = |v: Option<&serde_json::Value>, k: &str| -> String {
            v.and_then(|o| o.get(k))
                .map(|x| match x {
                    serde_json::Value::String(s) => s.trim().to_string(),
                    serde_json::Value::Number(n) => n.to_string(),
                    _ => String::new(),
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_default()
        };
        let file_val = read_json(dd_c.join("local/unihome-link.json"));
        let dinfo = read_json(id_dir.join("current/dinfo.json"));
        let basegw = read_json(dd_c.join("local/basegw_state.json"));
        let offk = read_json(dd_c.join("local/offline-keys.json"));
        let did = [cfg_did, jstr(dinfo.as_ref(), "did"), jstr(basegw.as_ref(), "did")]
            .into_iter()
            .find(|s| !s.is_empty() && s != "0")
            .unwrap_or_default();
        let cat_entry = offk
            .as_ref()
            .and_then(|v| v.get("catalog"))
            .and_then(|c| if did.is_empty() { None } else { c.get(&did) });
        let pick = |items: &[String]| -> String {
            items.iter().find(|s| !s.trim().is_empty()).cloned().unwrap_or_default()
        };
        let disp_fallback = if cfg_disp == "XiaomiHub Native" { String::new() } else { cfg_disp };
        let hub_id = HubSelfIdentity {
            did,
            model: pick(&[jstr(cat_entry, "model"), jstr(dinfo.as_ref(), "model"), cfg_model]),
            mac: pick(&[jstr(dinfo.as_ref(), "mac"), cfg_mac, jstr(cat_entry, "mac")]),
            name: pick(&[
                jstr(cat_entry, "name"),
                jstr(dinfo.as_ref(), "routername"),
                disp_fallback,
                jstr(dinfo.as_ref(), "displayName"),
            ]),
            room: jstr(cat_entry, "room"),
        };
        let json_host = file_val
            .as_ref()
            .and_then(|v| v.get("host").and_then(|x| x.as_str()).map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty());
        let json_key = file_val
            .as_ref()
            .and_then(|v| v.get("key").and_then(|x| x.as_str()).map(|s| s.trim().to_string()))
            .unwrap_or_default();
        let eff_key = if !cfg_key.is_empty() { cfg_key } else { json_key };
        let eff_host = if !trimmed.is_empty() && !matches!(trimmed.as_str(), "0.0.0.0" | "127.0.0.1") {
            trimmed
        } else {
            json_host.unwrap_or_else(|| if trimmed.is_empty() { "127.0.0.1".to_string() } else { trimmed })
        };
        (eff_host, eff_key.into_bytes(), hub_id)
    })
    .await
    .unwrap_or_else(|_| ("127.0.0.1".to_string(), Vec::new(), HubSelfIdentity::default()));
    link_hub.set_hub_identity(hub_id);

    let bind_host = if auth_key.is_empty() && !raw_host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false) {
        tracing::warn!(
            requested_host = %raw_host,
            "UniHome Link key is empty; clamping TCP listener to 127.0.0.1 to prevent unauthenticated LAN exposure"
        );
        "127.0.0.1".to_string()
    } else {
        raw_host
    };

    {
        let lh = Arc::clone(&link_hub);
        let st = Arc::clone(&store);
        let rs = Arc::clone(&role_state);
        let _ = tokio::task::spawn_blocking(move || lh.seed_from_store(&st, &rs)).await;
    }
    let (mut role_rx, role_drops) = bus.subscribe_tracked("local/central/selfRoleChange", 64);
    let mut last_role_drops = 0u64;

    let tcp_listener = if tcp_port > 0 {
        let l = TcpListener::bind((bind_host.as_str(), tcp_port)).await?;
        tracing::info!(host = %bind_host, port = tcp_port, devices = link_hub.device_count(), "UniHome Link v1 TCP listening");
        Some(l)
    } else {
        None
    };

    let unix_listener = if !sock_path.as_os_str().is_empty() {
        let sp = sock_path.clone();
        let std_opt = tokio::task::spawn_blocking(move || prepare_std_unix_listener(&sp))
            .await
            .unwrap_or(None);
        std_opt.and_then(|std_l| UnixListener::from_std(std_l).ok())
    } else {
        None
    };
    if unix_listener.is_some() {
        tracing::info!(path = %sock_path.display(), "UniHome Link v1 Unix socket listening");
    }

    let tcp_sem = Arc::new(tokio::sync::Semaphore::new(MAX_TCP_LINK_CLIENTS));
    let unix_sem = Arc::new(tokio::sync::Semaphore::new(MAX_UNIX_LINK_CLIENTS));

    loop {
        let drop_delta = sync_role_if_lagged(&role_drops, &mut last_role_drops, &link_hub, &role_state);
        if drop_delta > 0 {
            tracing::warn!(
                dropped = drop_delta,
                role = role_state.get(),
                "UniHome Link missed selfRoleChange event(s); resynced role capabilities"
            );
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            Some(_) = role_rx.recv() => {
                link_hub.sync_role_capabilities(&role_state);
            }
            res = async {
                match tcp_listener {
                    Some(ref l) => l.accept().await.map(|(s, _)| s),
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok(stream) => {
                        let Ok(permit) = Arc::clone(&tcp_sem).try_acquire_owned() else {
                            tracing::warn!("UniHome Link TCP client cap ({MAX_TCP_LINK_CLIENTS}) reached; dropping TCP peer");
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let hub = Arc::clone(&link_hub);
                        let rs = Arc::clone(&role_state);
                        let key = auth_key.clone();
                        let sname = server_name.clone();
                        let tok = cancel.child_token();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = serve_link_client(stream, false, hub, rs, key, false, allow_unframed_tcp_auth, sname, tok).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "UniHome Link TCP accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            res = async {
                match unix_listener {
                    Some(ref l) => l.accept().await.map(|(s, _)| s),
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok(stream) => {
                        let Ok(permit) = Arc::clone(&unix_sem).try_acquire_owned() else {
                            tracing::warn!("UniHome Link Unix client cap ({MAX_UNIX_LINK_CLIENTS}) reached; dropping Unix peer");
                            drop(stream);
                            continue;
                        };
                        let hub = Arc::clone(&link_hub);
                        let rs = Arc::clone(&role_state);
                        let key = auth_key.clone();
                        let sname = server_name.clone();
                        let tok = cancel.child_token();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = serve_link_client(stream, true, hub, rs, key, req_unix_auth, allow_unframed_tcp_auth, sname, tok).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "UniHome Link Unix accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    if unix_listener.is_some() {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_file(&sock_path);
        })
        .await;
    }
    Ok(())
}

pub(super) fn sync_role_if_lagged(
    role_drops: &std::sync::atomic::AtomicU64,
    last_drops: &mut u64,
    link_hub: &UniHomeLinkHub,
    role_state: &HubRoleState,
) -> u64 {
    let cur = role_drops.load(std::sync::atomic::Ordering::Relaxed);
    let delta = cur.saturating_sub(*last_drops);
    *last_drops = cur;
    if delta > 0 {
        link_hub.sync_role_capabilities(role_state);
    }
    delta
}

pub(super) fn prepare_std_unix_listener(path: &Path) -> Option<std::os::unix::net::UnixListener> {
    if let Some(parent) = path.parent() {
        let mut to_create = Vec::new();
        let mut cur = Some(parent);
        while let Some(d) = cur {
            if d.as_os_str().is_empty() || d.exists() {
                break;
            }
            to_create.push(d.to_path_buf());
            cur = d.parent();
        }
        if std::fs::create_dir_all(parent).is_err() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in to_create {
                if d != Path::new("/tmp") && d != Path::new("/var/tmp") {
                    let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
                }
            }
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return None;
            }
        }
    }
    let file_name = path.file_name()?.to_string_lossy();
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if tmp_path.as_os_str().as_bytes().len() > 103 {
            return None;
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(&tmp_path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return None;
            }
        }
        #[cfg(not(unix))]
        if meta.file_type().is_symlink() {
            return None;
        }
        let _ = std::fs::remove_file(&tmp_path);
    }
    let listener = std::os::unix::net::UnixListener::bind(&tmp_path).ok()?;
    if listener.set_nonblocking(true).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600)).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return None;
        }
    }
    if std::fs::rename(&tmp_path, path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return None;
    }
    Some(listener)
}

impl LinkClientGuard {
    pub(super) fn new(hub: Arc<UniHomeLinkHub>) -> Self {
        hub.clients_count.fetch_add(1, Ordering::Relaxed);
        Self {
            hub,
            subscribed: false,
        }
    }

    pub(super) fn mark_subscribed(&mut self) {
        if !self.subscribed {
            self.subscribed = true;
            self.hub.subscribed_count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for LinkClientGuard {
    fn drop(&mut self) {
        if self.subscribed {
            self.hub.subscribed_count.fetch_sub(1, Ordering::Relaxed);
        }
        self.hub.clients_count.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) async fn link_write_timed<S: AsyncWrite + Unpin>(stream: &mut S, buf: &[u8]) -> Result<()> {
    write_all_timed(stream, buf, Duration::from_secs(5), "unihome link").await
}

pub(super) async fn write_link_wire<S: AsyncWrite + Unpin>(
    stream: &mut S,
    raw_frame: &[u8],
    auth: &mut Option<FrameAuthSession>,
) -> Result<()> {
    if let Some(ref mut fa) = auth {
        fa.tx_seq = fa.tx_seq.checked_add(1).ok_or_else(|| anyhow::anyhow!("auth tx seq overflow"))?;
        let inner = strip_frame_length(raw_frame)?;
        let wrapped = wrap_auth_frame(&fa.s2c_key, MAC_DIR_S2C, fa.tx_seq, inner)?;
        link_write_timed(stream, &wrapped).await
    } else {
        link_write_timed(stream, raw_frame).await
    }
}
