//! fileSync `.cfg` capability: round trip, validation, pruning and mixed-version shapes.
use super::*;
use crate::primary::geek::jsonz;
use crate::primary::{collect_filesync_snapshot_filtered, parse_filesync_request};
use serde_json::json;

fn graph(id: &str) -> Vec<u8> {
    jsonz::encode(&json!({"id": id, "nodes": [
        {"id": "1", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["2.in"]}},
        {"id": "2", "type": "legacyRPC", "props": {"method": id}}
    ]}))
}

fn cfg(id: &str, enable: bool) -> Vec<u8> {
    jsonz::encode(&json!({"id": id, "enable": enable, "uiType": "t", "userData": {"name": id}}))
}

fn entry(dir: &str, name: &str, bytes: &[u8]) -> Value {
    json!({
        "dir": dir,
        "name": name,
        "sha256": hex::encode(Sha256::digest(bytes)),
        "data_b64": base64::engine::general_purpose::STANDARD.encode(bytes),
    })
}

fn payload(files: Vec<Value>, caps: bool) -> Vec<u8> {
    let mut v = json!({
        "version": 2, "ok": true, "complete": true, "config_complete": true, "error": null,
        "config": {},
        "dirs": {"cloudGraphs": {"status": "not_provided", "count": 0},
                 "autoLocal": {"status": "complete", "count": files.len()}},
        "files": files,
    });
    if caps {
        v["caps"] = json!(["cfg"]);
    }
    serde_json::to_vec(&v).unwrap()
}

fn tmp(tag: &str) -> (std::path::PathBuf, HubStore) {
    let d = std::env::temp_dir().join(format!("xh_fs_cfg_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let st = HubStore::open(&d).unwrap();
    (d, st)
}

fn local(d: &std::path::Path) -> std::path::PathBuf {
    d.join("share/custom/autoLocal/graphs")
}

#[test]
fn request_caps_parse() {
    assert_eq!(parse_filesync_request(br#"{"cmd":"list"}"#), (None, false));
    assert_eq!(parse_filesync_request(br#"{"cmd":"list","caps":["cfg"]}"#), (None, true));
    assert_eq!(
        parse_filesync_request(br#"{"cmd":"list","dirs":["autoLocal"],"caps":["x"]}"#),
        (Some(vec!["autoLocal".to_string()]), false)
    );
    assert_eq!(parse_filesync_request(b"junk"), (None, false));
}

#[test]
fn round_trip_new_primary_new_secondary_and_prune() {
    let (pd, pst) = tmp("rt_p");
    let (sd, sst) = tmp("rt_s");
    std::fs::create_dir_all(local(&pd)).unwrap();
    let pcloud = pd.join("share/custom/automation/cloudGraphs");
    std::fs::create_dir_all(&pcloud).unwrap();
    std::fs::write(local(&pd).join("g1.jsonz"), graph("g1")).unwrap();
    std::fs::write(local(&pd).join("g1.cfg"), cfg("g1", false)).unwrap();
    // A stray cfg under cloudGraphs is never sent.
    std::fs::write(pcloud.join("x.cfg"), cfg("x", true)).unwrap();

    let (dirs, with_cfg) = parse_filesync_request(br#"{"cmd":"list","caps":["cfg"]}"#);
    let snap = collect_filesync_snapshot_filtered(&pst, dirs.as_deref(), with_cfg);
    assert_eq!(snap["caps"], json!(["cfg"]));
    assert_eq!(snap["dirs"]["autoLocal"]["count"], 2);
    assert_eq!(snap["dirs"]["cloudGraphs"]["count"], 0);
    let out = apply_filesync_payload(&sst, &serde_json::to_vec(&snap).unwrap(), None).unwrap();
    assert_eq!(out.files_written, 2);
    assert_eq!(std::fs::read(local(&sd).join("g1.cfg")).unwrap(), cfg("g1", false));

    // Prune: the cfg disappears on the primary, so the standby deletes it too.
    std::fs::remove_file(local(&pd).join("g1.cfg")).unwrap();
    let snap = collect_filesync_snapshot_filtered(&pst, None, true);
    let out = apply_filesync_payload(&sst, &serde_json::to_vec(&snap).unwrap(), None).unwrap();
    assert_eq!(out.files_deleted, 1);
    assert!(!local(&sd).join("g1.cfg").exists());
    assert!(local(&sd).join("g1.jsonz").exists());
    let _ = std::fs::remove_dir_all(&pd);
    let _ = std::fs::remove_dir_all(&sd);
}

#[test]
fn new_primary_old_secondary_gets_no_cfg() {
    // An old standby sends `{"cmd":"list"}` and rejects `.cfg` names.
    let (pd, pst) = tmp("old_s");
    std::fs::create_dir_all(local(&pd)).unwrap();
    std::fs::write(local(&pd).join("g1.jsonz"), graph("g1")).unwrap();
    std::fs::write(local(&pd).join("g1.cfg"), cfg("g1", false)).unwrap();
    let (dirs, with_cfg) = parse_filesync_request(br#"{"cmd":"list"}"#);
    let snap = collect_filesync_snapshot_filtered(&pst, dirs.as_deref(), with_cfg);
    assert!(snap.get("caps").is_none());
    assert_eq!(snap["dirs"]["autoLocal"]["count"], 1);
    let names: Vec<&str> = snap["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["g1.jsonz"]);
    let _ = std::fs::remove_dir_all(&pd);
}

#[test]
fn old_primary_new_secondary_keeps_local_cfg() {
    // A 0.9.27 primary sends no `.cfg` and no caps: local `.cfg` files must survive.
    let (sd, sst) = tmp("old_p");
    std::fs::create_dir_all(local(&sd)).unwrap();
    std::fs::write(local(&sd).join("g1.cfg"), cfg("g1", false)).unwrap();
    std::fs::write(local(&sd).join("old.jsonz"), graph("old")).unwrap();
    let p = payload(vec![entry("autoLocal", "g1.jsonz", &graph("g1"))], false);
    let out = apply_filesync_payload(&sst, &p, None).unwrap();
    assert_eq!(out.files_written, 1);
    assert_eq!(out.files_deleted, 1, "unlisted rule files are still pruned");
    assert!(!local(&sd).join("old.jsonz").exists());
    assert!(local(&sd).join("g1.cfg").exists(), "cfg must not be pruned without caps");

    // A 0.9.28-0.9.30 primary sends `.cfg` without caps: accepted, still no cfg pruning.
    std::fs::write(local(&sd).join("g2.cfg"), cfg("g2", true)).unwrap();
    let p = payload(
        vec![entry("autoLocal", "g1.jsonz", &graph("g1")), entry("autoLocal", "g1.cfg", &cfg("g1", true))],
        false,
    );
    apply_filesync_payload(&sst, &p, None).unwrap();
    assert_eq!(std::fs::read(local(&sd).join("g1.cfg")).unwrap(), cfg("g1", true));
    assert!(local(&sd).join("g2.cfg").exists());
    let _ = std::fs::remove_dir_all(&sd);
}

#[test]
fn cfg_without_or_with_wrong_id_rejected() {
    let (sd, sst) = tmp("bad_id");
    let no_id = jsonz::encode(&json!({"enable": true}));
    let p = payload(vec![entry("autoLocal", "g1.cfg", &no_id)], true);
    let e = apply_filesync_payload(&sst, &p, None).unwrap_err().to_string();
    assert!(e.contains("has no id"), "{e}");
    let p = payload(vec![entry("autoLocal", "g1.cfg", &cfg("other", true))], true);
    let e = apply_filesync_payload(&sst, &p, None).unwrap_err().to_string();
    assert!(e.contains("mismatched id"), "{e}");
    assert!(!local(&sd).join("g1.cfg").exists());
    let _ = std::fs::remove_dir_all(&sd);
}
