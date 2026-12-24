use super::*;
use crate::secondary::ROLE_SECONDARY;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn wave2_batch_limit_rejects_oversized_get_and_set() {
    let hub = UniHomeLinkHub::new();
    let role = HubRoleState::new(ROLE_PRIMARY);
    let cancel = CancellationToken::new();

    let too_many: Vec<LinkVal> = (0..(MAX_BATCH_OPS + 1))
        .map(|i| {
            LinkVal::List(vec![
                LinkVal::Int(i as i64),
                LinkVal::Int(2),
                LinkVal::Int(1),
                LinkVal::Bool(true),
            ])
        })
        .collect();
    assert_eq!(hub.handle_get(&too_many).unwrap_err().0, E_BAD_REQUEST);
    assert_eq!(
        hub.handle_set(&too_many, &role, &cancel).await.unwrap_err().0,
        E_BAD_REQUEST
    );

    let ok_batch: Vec<LinkVal> = (0..MAX_BATCH_OPS)
        .map(|i| LinkVal::List(vec![LinkVal::Int(i as i64), LinkVal::Int(2), LinkVal::Int(1)]))
        .collect();
    assert!(hub.handle_get(&ok_batch).is_ok());
}

async fn read_plain_frame_w2<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> (u8, Option<LinkVal>) {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some((ft, _, body, used)) = try_decode_frame(buf, MAX_FRAME).unwrap() {
            buf.drain(..used);
            return (ft, body);
        }
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[tokio::test]
async fn wave2_shutdown_ft_bye_does_not_wrap_or_downgrade_plaintext() {
    let key = b"bye-no-downgrade-key-0123".to_vec();
    let cnonce = [0x77u8; NONCE_LEN];
    let hub = UniHomeLinkHub::new();
    let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
    let (mut cli, srv) = tokio::io::duplex(4096);
    let tok = CancellationToken::new();
    let task = tokio::spawn(serve_link_client(
        srv,
        false,
        hub,
        role,
        key.clone(),
        false,
        false,
        "test-hub".into(),
        tok.clone(),
    ));

    let hello = encode_frame(
        FT_HELLO,
        0,
        Some(&LinkVal::List(vec![
            LinkVal::Int(LINK_VERSION as i64),
            LinkVal::Str("u".into()),
            LinkVal::Bytes(cnonce.to_vec()),
            LinkVal::Int(FEATURE_FRAME_AUTH as i64),
        ])),
    )
    .unwrap();
    cli.write_all(&hello).await.unwrap();

    let mut rx = Vec::new();
    let (ft, body) = read_plain_frame_w2(&mut cli, &mut rx).await;
    assert_eq!(ft, FT_WELCOME);
    let snonce = body.unwrap().as_list().unwrap()[2].as_bytes().unwrap().to_vec();
    let cproof = link_client_proof_features(&key, &cnonce, &snonce, FEATURE_FRAME_AUTH);
    cli.write_all(&encode_frame(FT_AUTH, 0, Some(&LinkVal::List(vec![LinkVal::Bytes(cproof.to_vec())]))).unwrap())
        .await
        .unwrap();
    let (ft, _) = read_plain_frame_w2(&mut cli, &mut rx).await;
    assert_eq!(ft, FT_READY);

    tok.cancel();
    let mut bye_buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), cli.read_to_end(&mut bye_buf))
        .await
        .unwrap()
        .unwrap();
    let (_, s2c_key) = derive_session_mac_keys(&key, &cnonce, &snonce);
    let (payload, _) = try_decode_raw_frame(&bye_buf, MAX_FRAME + MAC_OVERHEAD)
        .unwrap()
        .expect("shutdown FT_BYE must be sent as raw auth frame");
    let (seq, inner) = unwrap_auth_frame(&s2c_key, MAC_DIR_S2C, 0, payload)
        .expect("shutdown FT_BYE must be MAC-authenticated");
    assert_eq!(seq, 1);
    let (ft, _, _) = decode_frame_inner(inner).unwrap();
    assert_eq!(ft, FT_BYE);
    assert!(task.await.unwrap().is_ok());
}

#[cfg(unix)]
#[test]
fn wave2_prepare_std_unix_listener_refuses_regular_file_and_keeps_existing_parent_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("xh_ul_prep_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Refuse to overwrite an existing regular file
    let reg = dir.join("existing.sock");
    std::fs::write(&reg, b"keep-me").unwrap();
    assert!(prepare_std_unix_listener(&reg).is_none());
    assert_eq!(std::fs::read(&reg).unwrap(), b"keep-me");
    // Pre-existing parent directory permissions must NOT be rewritten to 0o700
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755);

    // Newly created child directory gets 0o700
    let child_sock = dir.join("sub/test.sock");
    let l = prepare_std_unix_listener(&child_sock);
    assert!(l.is_some());
    let sub_mode = std::fs::metadata(dir.join("sub")).unwrap().permissions().mode() & 0o777;
    assert_eq!(sub_mode, 0o700);
    drop(l);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wave2_handle_set_respects_cancel_immediately() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let hub = UniHomeLinkHub::new();
        let role = HubRoleState::new(ROLE_PRIMARY);
        hub.publish_mesh_props("mesh.c1", &[(2, 1, LinkVal::Bool(false))]);
        let mesh_bus = MeshCommandBus::new();
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        mesh_bus.attach(Some(tx));
        hub.attach_mesh_bus(mesh_bus);

        let cancel = CancellationToken::new();
        cancel.cancel();
        let recs = vec![LinkVal::List(vec![
            LinkVal::Int(0),
            LinkVal::Int(2),
            LinkVal::Int(1),
            LinkVal::Bool(true),
        ])];
        let res = hub.handle_set(&recs, &role, &cancel).await.unwrap();
        assert_eq!(res.as_list().unwrap()[0].as_i64(), Some(ERR_UNREADABLE));
    });
}

#[test]
fn wave5_sync_role_if_lagged_updates_writable_capabilities() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let hub = UniHomeLinkHub::new();
    let role = HubRoleState::new(ROLE_SECONDARY);
    hub.publish_mesh_props("mesh.lag1", &[(2, 1, LinkVal::Bool(false))]);
    hub.sync_role_capabilities(&role);
    assert_eq!(hub.snapshot_devices_json()[0]["writable"], false);

    // Promote live role without delivering bus event, then simulate a subscriber drop.
    role.set(ROLE_PRIMARY);
    let drops = AtomicU64::new(0);
    let mut last = 0u64;
    assert_eq!(part_1::sync_role_if_lagged(&drops, &mut last, &hub, &role), 0);
    assert_eq!(hub.snapshot_devices_json()[0]["writable"], false);

    drops.store(2, Ordering::Relaxed);
    assert_eq!(part_1::sync_role_if_lagged(&drops, &mut last, &hub, &role), 2);
    assert_eq!(last, 2);
    assert_eq!(hub.snapshot_devices_json()[0]["writable"], true);
}
