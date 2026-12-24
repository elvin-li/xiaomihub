use super::*;

#[test]
fn guardrails_reject_production_did_and_xiaoqiang() {
    let mut cfg = NativeConfig::default();
    cfg.identity.did = "100000001".into();
    assert!(cfg.validate().is_err());

    cfg.core.production_did = "200000001".into();
    cfg.identity.did = "200000001".into();
    assert!(cfg.validate().is_err());

    cfg.identity.did = "200000002".into();
    assert!(cfg.validate().is_ok());

    cfg.core.miwifi_hostname = "XiaoQiang-bad".into();
    assert!(cfg.validate().is_err());
}

#[test]
fn config_roundtrip_atomic() {
    let dir = std::env::temp_dir().join(format!("xh_cfg_{}", std::process::id()));
    let path = dir.join("config.toml");
    let cfg = NativeConfig::default();
    cfg.save_atomic(&path).unwrap();
    let loaded = NativeConfig::load(&path).unwrap();
    assert_eq!(cfg, loaded);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn haos_options_json_overlay_preserves_identity_and_applies_switches() {
    let dir = std::env::temp_dir().join(format!("xh_haos_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let opts_path = dir.join("options.json");
    fs::write(
        &opts_path,
        serde_json::json!({
            "lan_ip": "192.0.2.55",
            "production_host": "192.0.2.1",
            "production_did": "200000001",
            "miwifi_hostname": "MiWiFi-RD08-0099",
            "offline_floor": true,
            "luci_port": 18088,
            "geek_ui_port": 18086,
            "unihome_link_port": 18089,
            "mqtt_lan_port": 18883,
            "enable_cloud_ot": false,
            "enable_secondary": true,
            "enable_primary_failover": false,
            "enable_primary_automation": true,
            "enable_ble_gateway": true,
            "enable_ble_mesh": true,
            "enable_esphome_proxies": false,
            "enable_host_ble": true,
            "enable_unihome_link": true,
            "enable_ha_mqtt": true,
            "enable_geek_ui": false,
            "ble_mode": "parallel"
        })
        .to_string(),
    )
    .unwrap();

    let mut cfg = NativeConfig::default();
    cfg.identity.did = "200000002".into();
    cfg.identity.token = "0123456789abcdef0123456789abcdef".into();
    cfg.apply_haos_options(&opts_path).unwrap();
    cfg.validate().unwrap();

    assert_eq!(cfg.core.data_dir, PathBuf::from("/data"));
    assert_eq!(cfg.core.identity_dir, PathBuf::from("/data/identity"));
    assert_eq!(cfg.identity.did, "200000002");
    assert_eq!(cfg.identity.token, "0123456789abcdef0123456789abcdef");
    assert_eq!(cfg.core.lan_ip, "192.0.2.55");
    assert!(cfg.core.offline_floor);
    assert!(!cfg.features.cloud_ot);
    assert!(cfg.features.ble_mesh);
    assert!(cfg.features.host_ble);
    assert!(cfg.features.ha_mqtt);
    assert!(!cfg.features.geek_ui);
    assert_eq!(cfg.ble.mode, "parallel");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn default_password_is_empty_and_first_boot_generates_0600_random_password() {
    let dir = std::env::temp_dir().join(format!("xh_pw_gen_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = NativeConfig::default();
    cfg.core.identity_dir = dir.join("identity");
    assert!(cfg.identity.admin_password.is_empty());

    let generated = cfg.ensure_admin_password().unwrap();
    assert!(generated);
    assert!(cfg.identity.admin_password.len() >= 20);
    assert_ne!(cfg.identity.admin_password, "XiaomiHub");

    let pw_path = cfg.core.identity_dir.join("current/luci_password");
    assert!(pw_path.is_file());
    let saved = fs::read_to_string(&pw_path).unwrap();
    assert_eq!(saved.trim(), cfg.identity.admin_password);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&pw_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Second call preserves existing password without regenerating
    let first_pw = cfg.identity.admin_password.clone();
    cfg.identity.admin_password.clear();
    let regen = cfg.ensure_admin_password().unwrap();
    assert!(!regen);
    assert_eq!(cfg.identity.admin_password, first_pw);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn haos_options_honors_luci_password_and_luci_bind() {
    let dir = std::env::temp_dir().join(format!("xh_haos_pw_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let opts_path = dir.join("options.json");
    fs::write(
        &opts_path,
        serde_json::json!({
            "luci_password": "StrongOptionPassword!9",
            "luci_bind": "127.0.0.1"
        })
        .to_string(),
    )
    .unwrap();
    let mut cfg = NativeConfig::default();
    cfg.apply_haos_options(&opts_path).unwrap();
    assert_eq!(cfg.identity.admin_password, "StrongOptionPassword!9");
    assert_eq!(cfg.core.luci_bind, "127.0.0.1");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn debug_redacts_secret_fields_in_config_structs() {
    let mut cfg = NativeConfig::default();
    cfg.unihome_link.key = "super-secret-link-key".into();
    cfg.identity.token = "super-secret-token".into();
    cfg.identity.miot_key = "super-secret-miot-key".into();
    cfg.identity.bind_key = "super-secret-bind-key".into();
    cfg.identity.admin_password = "super-secret-admin-pw".into();
    cfg.ha_mqtt.password = "super-secret-mqtt-pw".into();

    let dbg = format!("{cfg:?}");
    for secret in [
        "super-secret-link-key",
        "super-secret-token",
        "super-secret-miot-key",
        "super-secret-bind-key",
        "super-secret-admin-pw",
        "super-secret-mqtt-pw",
    ] {
        assert!(!dbg.contains(secret), "Debug leaked secret: {secret}");
    }
    assert!(dbg.contains("<redacted>"));

    let empty_dbg = format!("{:?}", NativeConfig::default());
    assert!(!empty_dbg.contains("<redacted>"));
}
