#![allow(unused_imports)]
use super::*;


pub(super) async fn sync_filesync_psk_internal(
    primary_ip: &str,
    port: u16,
    psk_id: &str,
    psk: &[u8],
    store: &HubStore,
    #[cfg(test)] fault: Option<FileSyncFault>,
) -> Result<FileSyncOutcome> {
    if psk.is_empty() {
        bail!("fileSync PSK cannot be empty");
    }
    let guard = store.filesync_lock.clone().lock_owned().await;
    let st_rec = store.clone();
    let (guard, rec_res) = tokio::task::spawn_blocking(move || {
        let r = recover_filesync_txn(&st_rec);
        (guard, r)
    })
    .await
    .map_err(|e| anyhow::anyhow!("fileSync recover task panicked: {e}"))?;
    rec_res?;

    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((primary_ip, port))).await??;
    let mut sess = tokio::time::timeout(
        Duration::from_secs(10),
        PskSession::connect(tcp, psk_id, psk, None),
    )
    .await??;
    let resp = tokio::time::timeout(Duration::from_secs(30), async {
        sess.write_all_app(br#"{"cmd":"list"}"#).await?;

        let mut resp = Vec::new();
        loop {
            let chunk = tokio::time::timeout(Duration::from_secs(5), sess.read_app_chunk(65536)).await??;
            if chunk.is_empty() {
                break;
            }
            if resp.len() + chunk.len() > MAX_FILESYNC_WIRE_BYTES {
                sess.close().await;
                bail!("fileSync payload exceeds 12 MiB wire limit");
            }
            resp.extend_from_slice(&chunk);
        }
        sess.close().await;
        Ok::<_, anyhow::Error>(resp)
    })
    .await??;

    let st_apply = store.clone();
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        apply_filesync_payload(
            &st_apply,
            &resp,
            #[cfg(test)]
            fault,
        )
    })
    .await
    .map_err(|e| anyhow::anyhow!("fileSync apply task panicked: {e}"))?
}

pub(super) fn finalize_rollback_txn_dir(txn_dir: &Path, rollback_res: Result<()>) -> bool {
    match rollback_res {
        Ok(()) => {
            let _ = std::fs::remove_dir_all(txn_dir);
            true
        }
        Err(rb_err) => {
            tracing::error!(
                error = %rb_err,
                txn_dir = %txn_dir.display(),
                "fileSync rollback failed; retaining txn journal for recovery"
            );
            false
        }
    }
}

pub(super) fn apply_filesync_payload(
    store: &HubStore,
    resp: &[u8],
    #[cfg(test)] fault: Option<FileSyncFault>,
) -> Result<FileSyncOutcome> {
    let v: Value = serde_json::from_slice(resp)?;
    let Some(root_obj) = v.as_object() else {
        bail!("fileSync payload is not a JSON object");
    };

    if root_obj.get("ok").and_then(|x| x.as_bool()) == Some(false) {
        let err = root_obj
            .get("error")
            .and_then(|x| x.as_str())
            .unwrap_or("primary reported failure");
        bail!("fileSync rejected by primary: {err}");
    }
    if let Some(err_val) = root_obj.get("error") {
        if !err_val.is_null() {
            let err = err_val.as_str().unwrap_or("primary reported error");
            bail!("fileSync error from primary: {err}");
        }
    }
    if root_obj.get("complete").and_then(|x| x.as_bool()) == Some(false) {
        bail!("fileSync snapshot marked incomplete by primary");
    }

    let version = root_obj.get("version").and_then(|x| x.as_u64()).unwrap_or(1);
    let has_v2_complete = version >= 2
        && root_obj.get("ok").and_then(|x| x.as_bool()) == Some(true)
        && root_obj.get("complete").and_then(|x| x.as_bool()) == Some(true);

    let mut dir_specs: BTreeMap<&'static str, DirSpec> = BTreeMap::from([
        (
            "cloudGraphs",
            if has_v2_complete { DirSpec::NotProvided } else { DirSpec::LegacyNoPrune },
        ),
        (
            "autoLocal",
            if has_v2_complete { DirSpec::NotProvided } else { DirSpec::LegacyNoPrune },
        ),
    ]);

    if let Some(raw_dirs) = root_obj.get("dirs") {
        let Some(dirs_obj) = raw_dirs.as_object() else {
            bail!("fileSync dirs field is not an object");
        };
        for dir_tag in ["cloudGraphs", "autoLocal"] {
            if let Some(info) = dirs_obj.get(dir_tag) {
                let Some(info_obj) = info.as_object() else {
                    bail!("fileSync dirs.{dir_tag} is not an object");
                };
                match info_obj.get("status").and_then(|x| x.as_str()) {
                    Some("complete") => {
                        let Some(cnt) = info_obj.get("count").and_then(|x| x.as_u64()) else {
                            bail!("fileSync dirs.{dir_tag} missing count");
                        };
                        let cnt_usize = usize::try_from(cnt)
                            .map_err(|_| anyhow::anyhow!("fileSync dirs.{dir_tag} count out of range: {cnt}"))?;
                        dir_specs.insert(dir_tag, DirSpec::Complete(cnt_usize));
                    }
                    Some("not_provided") => {
                        dir_specs.insert(dir_tag, DirSpec::NotProvided);
                    }
                    Some("error") => {
                        let msg = info_obj
                            .get("error")
                            .and_then(|x| x.as_str())
                            .unwrap_or("directory read error");
                        bail!("fileSync dirs.{dir_tag} incomplete: {msg}");
                    }
                    other => {
                        bail!("fileSync dirs.{dir_tag} invalid status: {other:?}");
                    }
                }
            } else if has_v2_complete {
                bail!("fileSync v2 payload missing dirs.{dir_tag} status");
            }
        }
    } else if has_v2_complete {
        bail!("fileSync v2 payload missing dirs manifest");
    }

    // Stage and validate every automation file BEFORE computing diff or mutating disk/DB.
    let mut staged_incoming: Vec<(&'static str, String, String, Vec<u8>)> = Vec::new();
    let mut expected_cloud: HashSet<String> = HashSet::new();
    let mut expected_local: HashSet<String> = HashSet::new();
    let mut seen_pairs: HashSet<(&'static str, String)> = HashSet::new();
    let mut total_raw_bytes = 0usize;

    if let Some(raw_files) = root_obj.get("files") {
        let Some(arr) = raw_files.as_array() else {
            bail!("fileSync files field is not an array");
        };
        for entry in arr {
            let dir_tag = match entry.get("dir").and_then(|x| x.as_str()) {
                Some("cloudGraphs") => "cloudGraphs",
                Some("autoLocal") => "autoLocal",
                _ => bail!("fileSync invalid dir tag"),
            };
            if dir_specs.get(dir_tag) == Some(&DirSpec::NotProvided) {
                bail!("fileSync received entry for directory marked not_provided: {dir_tag}");
            }
            let Some(name) = entry.get("name").and_then(|x| x.as_str()).filter(|n| safe_sync_filename(n)) else {
                bail!("fileSync invalid filename");
            };
            if !seen_pairs.insert((dir_tag, name.to_string())) {
                bail!("fileSync duplicate entry {dir_tag}/{name}");
            }
            let Some(want_sha) = entry.get("sha256").and_then(|x| x.as_str()) else {
                bail!("fileSync missing sha256 for {name}");
            };
            let Some(b64) = entry.get("data_b64").and_then(|x| x.as_str()) else {
                bail!("fileSync missing data_b64 for {name}");
            };
            let bytes = base64::engine::general_purpose::STANDARD.decode(b64)?;
            if bytes.len() > MAX_JSONZ_BYTES {
                bail!("fileSync entry {name} exceeds 4 MiB guard");
            }
            total_raw_bytes = total_raw_bytes.saturating_add(bytes.len());
            if total_raw_bytes > MAX_FILESYNC_TOTAL_BYTES {
                bail!("fileSync total rule bytes exceed 6 MiB limit");
            }
            let actual_sha = hex::encode(Sha256::digest(&bytes));
            if !actual_sha.eq_ignore_ascii_case(want_sha) {
                bail!("fileSync SHA-256 mismatch for {name}");
            }
            let plain = if name.ends_with(".jsonz") {
                decode_jsonz(&bytes)?
            } else {
                bytes.clone()
            };
            let _: AutomationGraph = serde_json::from_slice(&plain)?;
            if dir_tag == "cloudGraphs" {
                expected_cloud.insert(name.to_string());
            } else {
                expected_local.insert(name.to_string());
            }
            staged_incoming.push((dir_tag, name.to_string(), actual_sha, bytes));
        }
    } else if has_v2_complete {
        bail!("fileSync v2 payload missing files array");
    }

    if dir_specs.get("cloudGraphs") == Some(&DirSpec::Complete(0)) && !expected_cloud.is_empty() {
        bail!("fileSync cloudGraphs count mismatch");
    }
    if let Some(DirSpec::Complete(want)) = dir_specs.get("cloudGraphs") {
        if expected_cloud.len() != *want {
            bail!(
                "fileSync cloudGraphs incomplete: expected {want}, received {}",
                expected_cloud.len()
            );
        }
    }
    if let Some(DirSpec::Complete(want)) = dir_specs.get("autoLocal") {
        if expected_local.len() != *want {
            bail!(
                "fileSync autoLocal incomplete: expected {want}, received {}",
                expected_local.len()
            );
        }
    }

    let mut incoming_cfg: BTreeMap<String, String> = BTreeMap::new();
    let has_cfg = root_obj.contains_key("config");
    if let Some(raw_cfg) = root_obj.get("config") {
        let Some(cfg) = raw_cfg.as_object() else {
            bail!("fileSync config field is not an object");
        };
        for (k, val) in cfg {
            let Some(s) = val.as_str() else {
                bail!("fileSync config entry {k} is not a string");
            };
            incoming_cfg.insert(k.clone(), s.to_string());
        }
    }

    // Compute diff against current on-disk state so unchanged items cause ZERO writes/inodes/DB ops.
    let config_complete = has_v2_complete
        && has_cfg
        && root_obj.get("config_complete").and_then(|x| x.as_bool()) == Some(true);
    let current_cfg = store.hot_dump("config")?;
    let mut cfg_upserts: BTreeMap<String, String> = BTreeMap::new();
    let mut cfg_deletes: Vec<String> = Vec::new();
    let mut old_cfg_snap: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut new_cfg_snap: BTreeMap<String, Option<String>> = BTreeMap::new();

    if has_cfg {
        for (k, new_val) in &incoming_cfg {
            let prev = current_cfg.get(k);
            if prev != Some(new_val) {
                old_cfg_snap.insert(k.clone(), prev.cloned());
                new_cfg_snap.insert(k.clone(), Some(new_val.clone()));
                cfg_upserts.insert(k.clone(), new_val.clone());
            }
        }
        if config_complete {
            for (k, old_val) in &current_cfg {
                if !incoming_cfg.contains_key(k) {
                    old_cfg_snap.insert(k.clone(), Some(old_val.clone()));
                    new_cfg_snap.insert(k.clone(), None);
                    cfg_deletes.push(k.clone());
                }
            }
        }
    }
    let config_changes = cfg_upserts.len() + cfg_deletes.len();
    let config_changed = config_changes > 0;

    let mut writes: Vec<(TxnWriteEntry, Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    for (dir_tag, name, sha256, bytes) in staged_incoming {
        let dir = live_rule_dir(&store.data_dir, dir_tag)?;
        let target = dir.join(&name);
        match std::fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                writes.push((
                    TxnWriteEntry {
                        dir: dir_tag.to_string(),
                        name,
                        sha256,
                        had_prev: false,
                    },
                    bytes,
                    None,
                ));
            }
            Err(e) => return Err(e.into()),
            Ok(meta) if meta.is_file() => {
                let existing = std::fs::read(&target)?;
                if existing == bytes {
                    continue;
                }
                writes.push((
                    TxnWriteEntry {
                        dir: dir_tag.to_string(),
                        name,
                        sha256,
                        had_prev: true,
                    },
                    bytes,
                    Some(existing),
                ));
            }
            Ok(_) => {
                // Non-regular file (e.g. occupied directory): include in plan so batch fails atomically.
                writes.push((
                    TxnWriteEntry {
                        dir: dir_tag.to_string(),
                        name,
                        sha256,
                        had_prev: false,
                    },
                    bytes,
                    None,
                ));
            }
        }
    }

    let mut deletes: Vec<(TxnDeleteEntry, Option<Vec<u8>>)> = Vec::new();
    for (dir_tag, keep_set) in [("cloudGraphs", &expected_cloud), ("autoLocal", &expected_local)] {
        if !matches!(dir_specs.get(dir_tag), Some(DirSpec::Complete(_))) {
            continue;
        }
        let dir = live_rule_dir(&store.data_dir, dir_tag)?;
        match std::fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let mut names_to_delete: Vec<String> = Vec::new();
        for ent_res in std::fs::read_dir(&dir)? {
            let ent = ent_res?;
            let raw_name = ent.file_name();
            let Some(name) = raw_name.to_str() else {
                continue;
            };
            if safe_sync_filename(name) && !keep_set.contains(name) {
                names_to_delete.push(name.to_string());
            }
        }
        names_to_delete.sort();
        for name in names_to_delete {
            let target = dir.join(&name);
            let meta = std::fs::symlink_metadata(&target)?;
            let prev = if meta.is_file() {
                Some(std::fs::read(&target)?)
            } else {
                None
            };
            deletes.push((
                TxnDeleteEntry {
                    dir: dir_tag.to_string(),
                    name,
                    backed_up: prev.is_some(),
                },
                prev,
            ));
        }
    }

    let fs_root = store.data_dir.join("local/filesync");
    let cur_state = read_filesync_state(&fs_root);
    if !config_changed && writes.is_empty() && deletes.is_empty() {
        return Ok(FileSyncOutcome {
            generation: cur_state.generation,
            config_changes: 0,
            files_written: 0,
            files_deleted: 0,
        });
    }

    let db_gen = store.hot_user_version()?;
    let next_gen = cur_state.generation.max(db_gen).saturating_add(1);
    let manifest = FileSyncTxnManifest {
        generation: next_gen,
        prev_generation: cur_state.generation,
        config_changed,
        old_config: old_cfg_snap,
        new_config: new_cfg_snap,
        writes: writes.iter().map(|(w, _, _)| w.clone()).collect(),
        deletes: deletes.iter().map(|(d, _)| d.clone()).collect(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

    // Phase 0: Prepare durable staging & backup journal in txn.tmp -> txn.
    ensure_private_dir(&fs_root)?;
    let txn_tmp = fs_root.join("txn.tmp");
    let txn_dir = fs_root.join("txn");
    if txn_tmp.exists() {
        std::fs::remove_dir_all(&txn_tmp)?;
    }
    ensure_private_dir(&txn_tmp)?;
    for (w, new_bytes, prev_opt) in &writes {
        ensure_private_dir(&txn_tmp.join("stage").join(&w.dir))?;
        sync_write_file(&txn_tmp.join("stage").join(&w.dir).join(&w.name), new_bytes, 0o600)?;
        if let Some(prev_bytes) = prev_opt {
            ensure_private_dir(&txn_tmp.join("backup").join(&w.dir))?;
            sync_write_file(&txn_tmp.join("backup").join(&w.dir).join(&w.name), prev_bytes, 0o600)?;
        }
    }
    for (d, prev_opt) in &deletes {
        if let Some(prev_bytes) = prev_opt {
            ensure_private_dir(&txn_tmp.join("backup").join(&d.dir))?;
            sync_write_file(&txn_tmp.join("backup").join(&d.dir).join(&d.name), prev_bytes, 0o600)?;
        }
    }
    sync_write_file(&txn_tmp.join("manifest.json"), &manifest_bytes, 0o600)?;
    sync_dir_best_effort(&txn_tmp);
    std::fs::rename(&txn_tmp, &txn_dir)?;
    sync_dir_best_effort(&fs_root);

    #[cfg(test)]
    if fault == Some(FileSyncFault::AfterPrepare) {
        bail!("injected crash fault AfterPrepare");
    }

    // Phase A: Apply rule writes and deletions; on ANY I/O error, undo immediately.
    let apply_files_res: Result<()> = (|| {
        let mut touched_dirs: HashSet<PathBuf> = HashSet::new();
        for (idx, (w, new_bytes, _)) in writes.iter().enumerate() {
            let dir = live_rule_dir(&store.data_dir, &w.dir)?;
            let target = dir.join(&w.name);
            write_live_atomic(&target, new_bytes, next_gen)?;
            touched_dirs.insert(dir);
            #[cfg(test)]
            if idx == 0 && fault == Some(FileSyncFault::AfterFirstFileWrite) {
                bail!("injected crash fault AfterFirstFileWrite");
            }
            let _ = idx;
        }
        for (d, _) in &deletes {
            let dir = live_rule_dir(&store.data_dir, &d.dir)?;
            let target = dir.join(&d.name);
            std::fs::remove_file(&target)?;
            if std::fs::symlink_metadata(&target).is_ok() {
                bail!("failed to verify deletion of {}/{}", d.dir, d.name);
            }
            touched_dirs.insert(dir);
        }
        for d in touched_dirs {
            sync_dir_best_effort(&d);
        }
        Ok(())
    })();

    if let Err(e) = apply_files_res {
        #[cfg(test)]
        if fault == Some(FileSyncFault::AfterFirstFileWrite) {
            return Err(e);
        }
        let rb = rollback_live_from_txn(&store.data_dir, &txn_dir, &manifest);
        finalize_rollback_txn_dir(&txn_dir, rb);
        return Err(e);
    }

    #[cfg(test)]
    if fault == Some(FileSyncFault::AfterAllFilesBeforeCommit) {
        bail!("injected crash fault AfterAllFilesBeforeCommit");
    }

    // Phase B: Single Commit Point (config TXN + user_version when config_changed, else state.json).
    let commit_res: Result<()> = if config_changed {
        store
            .hot_apply_config_txn(&cfg_upserts, &cfg_deletes, next_gen)
            .map(|_| ())
    } else {
        write_filesync_state(
            &fs_root,
            &FileSyncState {
                generation: next_gen,
                prev_generation: cur_state.generation,
            },
        )
    };

    if let Err(e) = commit_res {
        let rb = rollback_live_from_txn(&store.data_dir, &txn_dir, &manifest);
        finalize_rollback_txn_dir(&txn_dir, rb);
        return Err(e);
    }

    #[cfg(test)]
    if fault == Some(FileSyncFault::AfterCommitBeforeCleanup) {
        bail!("injected crash fault AfterCommitBeforeCleanup");
    }

    // Phase C: Persist state.json (if DB commit came first), archive prev_gen, and delete txn/.
    if config_changed {
        let _ = write_filesync_state(
            &fs_root,
            &FileSyncState {
                generation: next_gen,
                prev_generation: cur_state.generation,
            },
        );
    }
    let _ = archive_prev_gen(&fs_root, &txn_dir, &manifest_bytes);
    let _ = std::fs::remove_dir_all(&txn_dir);
    sync_dir_best_effort(&fs_root);

    Ok(FileSyncOutcome {
        generation: next_gen,
        config_changes,
        files_written: writes.len(),
        files_deleted: deletes.len(),
    })
}

/// Strictly true only when `peer` outranks `self_prof` (prevents equal-priority oscillation).
pub fn peer_outranks_self(peer: &CentralProfile, self_prof: &CentralProfile) -> bool {
    compare_profiles(peer, self_prof) == std::cmp::Ordering::Greater
}

pub(super) async fn tls_write_timed<S: tokio::io::AsyncWrite + Unpin>(tls: &mut S, buf: &[u8]) -> Result<()> {
    write_all_timed(tls, buf, Duration::from_secs(5), "mTLS").await
}

/// Actively probe a candidate Primary via mTLS + MQTT `CONNECT` / `CONNACK(0)` before abdicating.
pub async fn verify_primary_mtls_mqtt(
    host: &str,
    port: u16,
    client_id: &str,
    connector: &TlsConnector,
) -> Result<()> {
    let tcp = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect((host, port))).await??;
    let sni_str = if host.parse::<std::net::Ipv4Addr>().is_ok() {
        "localhost".to_string()
    } else {
        host.to_string()
    };
    let sni = ServerName::try_from(sni_str)?;
    let mut tls = tokio::time::timeout(Duration::from_secs(3), connector.connect(sni, tcp)).await??;
    let connect = encode_mqtt_packet(&MqttPacket::Connect {
        client_id: client_id.to_string(),
        username: None,
        password: None,
        keepalive: 15,
    })?;
    tls_write_timed(&mut tls, &connect).await?;

    let mut rx_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 256];
    let res = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            while let Some((pkt, used)) = decode_mqtt_packet(&rx_buf)? {
                rx_buf.drain(..used);
                if let MqttPacket::ConnAck { code } = pkt {
                    if code == 0 {
                        if let Ok(disc) = encode_mqtt_packet(&MqttPacket::Disconnect) {
                            let _ = tls_write_timed(&mut tls, &disc).await;
                        }
                        return Ok(());
                    }
                    bail!("primary probe CONNACK rejected: code={code}");
                }
            }
            let n = tls.read(&mut tmp).await?;
            if n == 0 {
                bail!("primary probe EOF before CONNACK");
            }
            if rx_buf.len() + n > 4096 {
                bail!("primary probe response overflow");
            }
            rx_buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await?;
    res
}

pub(super) fn write_gw_role_file(data_dir: &std::path::Path, role_name: &str) {
    let p = data_dir.join("local/gw_role");
    let _ = atomic_write_bytes(&p, format!("{role_name}\n").as_bytes(), 0o644);
}

pub(super) async fn persist_role_change_async(
    data_dir: &Path,
    props: &Arc<PropertyStore>,
    role_name: &'static str,
) {
    let dd = data_dir.to_path_buf();
    let pr = Arc::clone(props);
    let _ = tokio::task::spawn_blocking(move || {
        write_gw_role_file(&dd, role_name);
        let _ = pr.set("persist.central.role", role_name);
    })
    .await;
}
