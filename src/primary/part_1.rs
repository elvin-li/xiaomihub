#![allow(unused_imports)]
use super::*;


pub fn collect_filesync_snapshot_filtered(
    store: &HubStore,
    only_dirs: Option<&[String]>,
) -> Value {
    let cfg_dump = match store.hot_dump("config") {
        Ok(c) => c,
        Err(e) => {
            return json!({
                "version": 2,
                "ok": false,
                "complete": false,
                "config_complete": false,
                "error": format!("config dump failed: {e}"),
                "dirs": {},
                "files": Value::Null,
            });
        }
    };
    let cfg_wire_len = match serde_json::to_vec(&cfg_dump) {
        Ok(b) => b.len(),
        Err(e) => {
            return json!({
                "version": 2,
                "ok": false,
                "complete": false,
                "config_complete": false,
                "error": format!("config serialize failed: {e}"),
                "dirs": {},
                "files": Value::Null,
            });
        }
    };
    if cfg_wire_len > MAX_FILESYNC_WIRE_BYTES {
        return json!({
            "version": 2,
            "ok": false,
            "complete": false,
            "config_complete": false,
            "error": format!("config payload ({cfg_wire_len} bytes) exceeds 12 MiB wire limit"),
            "dirs": {},
            "files": Value::Null,
        });
    }

    let mut entries = Vec::new();
    let mut total_bytes = 0usize;
    let mut dirs_meta = serde_json::Map::new();
    let mut overall_err: Option<String> = None;

    let dirs = [
        ("cloudGraphs", store.data_dir.join("share/custom/automation/cloudGraphs")),
        ("autoLocal", store.data_dir.join("share/custom/autoLocal/graphs")),
    ];

    for (dir_tag, path) in dirs {
        if let Some(wanted) = only_dirs {
            if !wanted.is_empty() && !wanted.iter().any(|d| d == dir_tag) {
                dirs_meta.insert(
                    dir_tag.to_string(),
                    json!({"status": "not_provided", "count": 0}),
                );
                continue;
            }
        }
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                dirs_meta.insert(
                    dir_tag.to_string(),
                    json!({"status": "not_provided", "count": 0}),
                );
                continue;
            }
            Err(e) => {
                let msg = format!("stat {dir_tag} failed: {e}");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            Ok(m) if m.file_type().is_symlink() => {
                let msg = format!("{dir_tag} must not be a symlink");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => {
                let msg = format!("{dir_tag} is not a directory");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
        }

        let rd = match std::fs::read_dir(&path) {
            Ok(rd) => rd,
            Err(e) => {
                let msg = format!("read_dir {dir_tag} failed: {e}");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
        };

        let mut candidates: Vec<(String, std::path::PathBuf)> = Vec::new();
        for ent_res in rd {
            let ent = match ent_res {
                Ok(ent) => ent,
                Err(e) => {
                    let msg = format!("read_dir entry in {dir_tag} failed: {e}");
                    dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                    overall_err = Some(msg);
                    break;
                }
            };
            let p = ent.path();
            let raw_name = ent.file_name();
            let name = match raw_name.to_str() {
                Some(s) => s,
                None => {
                    let lossy = raw_name.to_string_lossy();
                    if lossy.ends_with(".json") || lossy.ends_with(".jsonz") {
                        let msg = format!("non-UTF-8 rule filename in {dir_tag}");
                        dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                        overall_err = Some(msg);
                        break;
                    }
                    continue;
                }
            };
            if name.starts_with('.') {
                continue;
            }
            if !(name.ends_with(".jsonz") || name.ends_with(".json")) {
                continue;
            }
            if !crate::secondary::safe_sync_filename(name) {
                let msg = format!("invalid rule filename {name} in {dir_tag}");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            candidates.push((name.to_string(), p));
        }
        if overall_err.is_some() {
            break;
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let mut dir_count = 0usize;
        for (name, p) in candidates {
            let meta = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) => {
                    let msg = format!("stat {dir_tag}/{name} failed: {e}");
                    dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                    overall_err = Some(msg);
                    break;
                }
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                let msg = format!("{dir_tag}/{name} is not a regular file");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            if meta.len() > automation::MAX_JSONZ_BYTES as u64 {
                let msg = format!("{dir_tag}/{name} exceeds 4 MiB limit");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            if total_bytes as u64 + meta.len() > MAX_FILESYNC_TOTAL_BYTES as u64 {
                let msg = format!("total fileSync payload exceeds 6 MiB limit at {dir_tag}/{name}");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }

            let (file, _) = match crate::secondary::open_nofollow_read(&p) {
                Ok(pair) => pair,
                Err(e) => {
                    let msg = format!("open {dir_tag}/{name} failed: {e}");
                    dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                    overall_err = Some(msg);
                    break;
                }
            };
            let mut bytes = Vec::with_capacity(meta.len() as usize);
            if let Err(e) = file.take((automation::MAX_JSONZ_BYTES + 1) as u64).read_to_end(&mut bytes) {
                let msg = format!("read {dir_tag}/{name} failed: {e}");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            if bytes.len() > automation::MAX_JSONZ_BYTES {
                let msg = format!("{dir_tag}/{name} exceeds 4 MiB limit during read");
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }
            if total_bytes + bytes.len() > MAX_FILESYNC_TOTAL_BYTES {
                let msg = "total fileSync payload exceeds 6 MiB limit during read".to_string();
                dirs_meta.insert(dir_tag.to_string(), json!({"status": "error", "error": &msg}));
                overall_err = Some(msg);
                break;
            }

            total_bytes += bytes.len();
            dir_count += 1;
            let digest = hex::encode(Sha256::digest(&bytes));
            let data_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            entries.push(json!({
                "dir": dir_tag,
                "name": name,
                "sha256": digest,
                "data_b64": data_b64,
            }));
        }
        if overall_err.is_some() {
            break;
        }
        dirs_meta.insert(
            dir_tag.to_string(),
            json!({"status": "complete", "count": dir_count}),
        );
    }

    if let Some(err_msg) = overall_err {
        return json!({
            "version": 2,
            "ok": false,
            "complete": false,
            "config_complete": false,
            "error": err_msg,
            "dirs": Value::Object(dirs_meta),
            "files": Value::Null,
        });
    }

    let snap = json!({
        "version": 2,
        "ok": true,
        "complete": true,
        "config_complete": true,
        "error": Value::Null,
        "config": cfg_dump,
        "dirs": Value::Object(dirs_meta.clone()),
        "files": entries,
    });
    match serde_json::to_vec(&snap) {
        Ok(wire) if wire.len() <= MAX_FILESYNC_WIRE_BYTES => snap,
        Ok(wire) => json!({
            "version": 2,
            "ok": false,
            "complete": false,
            "config_complete": false,
            "error": format!("serialized fileSync snapshot ({} bytes) exceeds 12 MiB wire limit", wire.len()),
            "dirs": Value::Object(dirs_meta),
            "files": Value::Null,
        }),
        Err(e) => json!({
            "version": 2,
            "ok": false,
            "complete": false,
            "config_complete": false,
            "error": format!("serialize fileSync snapshot failed: {e}"),
            "dirs": Value::Object(dirs_meta),
            "files": Value::Null,
        }),
    }
}

pub(super) async fn run_primary_filesync_server(
    port: u16,
    psk: Vec<u8>,
    store: Arc<HubStore>,
    cancel: CancellationToken,
) -> Result<()> {
    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))).await?;
    let fs_sem = Arc::new(tokio::sync::Semaphore::new(MAX_FILESYNC_CONCURRENT));
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            res = listener.accept() => {
                let (tcp, _) = match res {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "Primary fileSync listener accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&fs_sem).try_acquire_owned() else {
                    tracing::warn!("primary fileSync concurrency cap ({MAX_FILESYNC_CONCURRENT}) reached");
                    drop(tcp);
                    continue;
                };
                let psk_c = psk.clone();
                let st_c = Arc::clone(&store);
                let conn_tok = cancel.child_token();
                tokio::spawn(async move {
                    let _permit = permit;
                    let accept_res = tokio::select! {
                        _ = conn_tok.cancelled() => return,
                        r = tokio::time::timeout(
                            Duration::from_secs(6),
                            PskSession::accept(tcp, |_| Some(psk_c.clone())),
                        ) => r,
                    };
                    if let Ok(Ok((mut sess, _id))) = accept_res {
                        let req_dirs: Option<Vec<String>> = tokio::select! {
                            _ = conn_tok.cancelled() => {
                                let _ = tokio::time::timeout(Duration::from_secs(1), sess.close()).await;
                                return;
                            }
                            r = tokio::time::timeout(Duration::from_secs(5), sess.read_app_chunk(1024)) => match r {
                                Ok(Ok(chunk)) if !chunk.is_empty() => serde_json::from_slice::<Value>(&chunk)
                                    .ok()
                                    .and_then(|v| v.get("dirs")?.as_array().cloned())
                                    .map(|arr| {
                                        arr.into_iter()
                                            .filter_map(|x| x.as_str().map(str::to_string))
                                            .collect::<Vec<_>>()
                                    })
                                    .filter(|v| !v.is_empty()),
                                _ => None,
                            }
                        };
                        let body = tokio::select! {
                            _ = conn_tok.cancelled() => {
                                let _ = tokio::time::timeout(Duration::from_secs(1), sess.close()).await;
                                return;
                            }
                            r = tokio::task::spawn_blocking(move || {
                                serde_json::to_vec(&collect_filesync_snapshot_filtered(&st_c, req_dirs.as_deref()))
                                    .unwrap_or_default()
                            }) => r.unwrap_or_default(),
                        };
                        if conn_tok.is_cancelled() {
                            let _ = tokio::time::timeout(Duration::from_secs(1), sess.close()).await;
                            return;
                        }
                        tokio::select! {
                            _ = conn_tok.cancelled() => {}
                            _ = tokio::time::timeout(Duration::from_secs(15), sess.write_all_app(&body)) => {}
                        }
                        let _ = tokio::time::timeout(Duration::from_secs(2), sess.close()).await;
                    }
                });
            }
        }
    }
    Ok(())
}
