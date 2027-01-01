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

fn write_opts(tag: &str, body: serde_json::Value) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("xh_haos_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("options.json");
    fs::write(&path, body.to_string()).unwrap();
    (dir, path)
}

#[test]
fn toml_rejects_unknown_keys_in_every_section() {
    for body in [
        "typo_top = 1\n",
        "[core]\nofline_floor = true\n",
        "[identity]\nddi = \"1\"\n",
        "[ports]\nluci = 1\n",
        "[features]\nsecondry = true\n",
        "[ble]\nrssi = -70\n",
        "[ha_mqtt]\nbroker = \"x\"\n",
        "[unihome_link]\nhostname = \"x\"\n",
    ] {
        let r: Result<NativeConfig, _> = toml::from_str(body);
        assert!(r.is_err(), "unknown key accepted: {body}");
    }
    let ok: NativeConfig = toml::from_str("[core]\nallow_non_private_lan_ip = true\n").unwrap();
    assert!(ok.core.allow_non_private_lan_ip);
}

#[test]
fn shipped_example_config_parses_strictly() {
    let cfg: NativeConfig = toml::from_str(include_str!("../config.example.toml"))
        .expect("config.example.toml must parse with deny_unknown_fields");
    assert!(!cfg.core.allow_non_private_lan_ip);
}

#[test]
fn haos_options_reject_unknown_keys_and_wrong_types() {
    for (tag, body) in [
        ("unk", serde_json::json!({"enable_secondry": true})),
        ("bool", serde_json::json!({"enable_secondary": "yes"})),
        ("port_range", serde_json::json!({"luci_port": 70000})),
        ("port_neg", serde_json::json!({"geek_ui_port": -1})),
        ("port_zero", serde_json::json!({"luci_port": 0})),
        ("mqtt_zero", serde_json::json!({"mqtt_lan_port": 0})),
        ("mode", serde_json::json!({"ble_mode": "turbo"})),
        ("host_empty", serde_json::json!({"miwifi_hostname": "  "})),
        ("not_obj", serde_json::json!([1, 2])),
    ] {
        let (dir, path) = write_opts(tag, body);
        let mut cfg = NativeConfig::default();
        let before = cfg.clone();
        assert!(cfg.apply_haos_options(&path).is_err(), "accepted {tag}");
        if tag != "port_zero" && tag != "mqtt_zero" && tag != "mode" && tag != "host_empty" {
            assert_eq!(cfg, before, "partial apply on {tag}");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn haos_options_allow_non_private_and_empty_optional_host() {
    let (dir, path) = write_opts(
        "optin",
        serde_json::json!({"allow_non_private_lan_ip": true, "production_host": ""}),
    );
    let mut cfg = NativeConfig::default();
    let default_host = cfg.core.production_host.clone();
    cfg.apply_haos_options(&path).unwrap();
    assert!(cfg.core.allow_non_private_lan_ip);
    assert_eq!(cfg.core.production_host, default_host);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn proc_net_route_picks_longest_prefix_then_metric() {
    // Little-endian hex as printed by Linux: 0101A8C0 = 192.168.1.1, 0001A8C0 = 192.168.1.0.
    let ne = |ip: Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(ip.octets()));
    let row = |dev: &str, dst: Ipv4Addr, mask: Ipv4Addr, flags: u32, metric: u32| {
        format!(
            "{dev}\t{}\t00000000\t{flags:04X}\t0\t0\t{metric}\t{}\t0\t0\t0\n",
            ne(dst),
            ne(mask)
        )
    };
    let any = Ipv4Addr::UNSPECIFIED;
    let mut t = String::from(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n",
    );
    t += &row("wg0", any, any, 0x3, 0); // VPN default route
    t += &row("eth0", any, any, 0x3, 100);
    t += &row("end0", Ipv4Addr::new(192, 168, 1, 0), Ipv4Addr::new(255, 255, 255, 0), 0x1, 100);
    t += &row("tun9", Ipv4Addr::new(192, 168, 1, 0), Ipv4Addr::new(255, 255, 255, 0), 0x0, 0);
    let lan = Ipv4Addr::new(192, 168, 1, 1);
    assert_eq!(proc_net_route_iface(&t, lan).as_deref(), Some("end0"));
    assert_eq!(
        proc_net_route_iface(&t, Ipv4Addr::new(8, 8, 8, 8)).as_deref(),
        Some("wg0")
    );
    assert_eq!(proc_net_route_iface("Iface\n", lan), None);
}

#[test]
fn lan_source_policy_rejects_tunnel_public_cgnat_unless_opted_in() {
    let lan = Ipv4Addr::new(192, 168, 1, 20);
    let cgnat = Ipv4Addr::new(100, 64, 3, 4);
    let public = Ipv4Addr::new(203, 0, 113, 7);
    assert!(accept_lan_source("end0", lan, true, false));
    assert!(!accept_lan_source("end0", lan, false, false), "down/no-multicast iface");
    assert!(!accept_lan_source("wg0", lan, true, false));
    assert!(!accept_lan_source("tailscale0", lan, true, true));
    assert!(!accept_lan_source("eth0", cgnat, true, false));
    assert!(!accept_lan_source("eth0", public, true, false));
    assert!(accept_lan_source("eth0", cgnat, true, true));
    assert!(accept_lan_source("eth0", public, true, true));
    for bad in [
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(169, 254, 1, 1),
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(224, 0, 0, 251),
    ] {
        assert!(!accept_lan_source("eth0", bad, true, true), "{bad}");
    }
    // up | broadcast | multicast (typical ethernet 0x1003) passes; point-to-point / loopback fail.
    assert!(linux_iface_flags_ok(0x1003));
    assert!(!linux_iface_flags_ok(0x1002));
    assert!(!linux_iface_flags_ok(0x1091));
    assert!(!linux_iface_flags_ok(0x1009));
    assert!(!linux_iface_flags_ok(0x0003));
}
