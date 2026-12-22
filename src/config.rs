//! TOML configuration, secret permission hygiene, and production router guardrails.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct NativeConfig {
    pub core: CoreConfig,
    pub identity: IdentityConfig,
    pub ports: PortsConfig,
    pub features: FeatureFlags,
    pub ble: BleConfig,
    pub ha_mqtt: HaMqttConfig,
    pub unihome_link: UniHomeLinkConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UniHomeLinkConfig {
    pub host: String,
    pub key: String,
    pub require_auth_on_unix: bool,
    pub allow_unframed_tcp_auth: bool,
    pub server_name: String,
}

impl Default for UniHomeLinkConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            key: String::new(),
            require_auth_on_unix: false,
            allow_unframed_tcp_auth: false,
            server_name: "xiaomihub".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CoreConfig {
    pub lan_ip: String,
    pub luci_bind: String,
    pub production_host: String,
    pub production_did: String,
    pub production_port: u16,
    pub miwifi_hostname: String,
    pub mdns_instance: String,
    pub failover_timeout_secs: u64,
    pub data_dir: PathBuf,
    pub identity_dir: PathBuf,
    pub offline_floor: bool,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            lan_ip: String::new(),
            luci_bind: String::new(),
            production_host: "192.168.1.1".to_string(),
            production_did: "0".to_string(),
            production_port: 0,
            miwifi_hostname: "MiWiFi-RD08-0000".to_string(),
            mdns_instance: String::new(),
            failover_timeout_secs: 60,
            data_dir: PathBuf::from("./data"),
            identity_dir: PathBuf::from("./identity"),
            offline_floor: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct IdentityConfig {
    pub did: String,
    pub uid: String,
    pub homeid: String,
    pub mac: String,
    pub token: String,
    pub miot_key: String,
    pub partner_id: String,
    pub bind_key: String,
    pub country: String,
    pub model: String,
    pub sn: String,
    pub hardware: String,
    pub display_name: String,
    pub priority: String,
    pub admin_password: String,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            did: String::new(),
            uid: String::new(),
            homeid: String::new(),
            mac: String::new(),
            token: String::new(),
            miot_key: String::new(),
            partner_id: String::new(),
            bind_key: String::new(),
            country: "cn".to_string(),
            model: "xiaomi.router.rd08".to_string(),
            sn: String::new(),
            hardware: "RD08".to_string(),
            display_name: "XiaomiHub Native".to_string(),
            priority: "160.0.0".to_string(),
            admin_password: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PortsConfig {
    pub luci_http: u16,
    pub geek_ui: u16,
    pub unihome_link_tcp: u16,
    pub unihome_link_sock: PathBuf,
    pub central_mqtt_tls: u16,
    pub filesync_tls_psk: u16,
    pub miio_udp: u16,
}

impl Default for PortsConfig {
    fn default() -> Self {
        Self {
            luci_http: 18088,
            geek_ui: 18086,
            unihome_link_tcp: 18089,
            unihome_link_sock: PathBuf::from("/tmp/xiaomihub/link.sock"),
            central_mqtt_tls: 18883,
            filesync_tls_psk: 18873,
            miio_udp: 54321,
        }
    }
}

/// Zero-cost feature switches: disabled modules allocate 0 Tokio tasks, 0 sockets, 0 buffers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FeatureFlags {
    pub cloud_ot: bool,
    pub secondary: bool,
    pub primary_failover: bool,
    pub primary_automation: bool,
    pub ble_gateway: bool,
    pub ble_mesh: bool,
    pub esphome_proxies: bool,
    pub host_ble: bool,
    pub unihome_link: bool,
    pub ha_mqtt: bool,
    pub geek_ui: bool,
    pub web_console: bool,
}

impl Default for FeatureFlags {
    fn default() -> Self {
        Self {
            cloud_ot: true,
            secondary: true,
            primary_failover: true,
            primary_automation: true,
            ble_gateway: true,
            ble_mesh: false,
            esphome_proxies: true,
            host_ble: false,
            unihome_link: true,
            ha_mqtt: false,
            geek_ui: true,
            web_console: true,
        }
    }
}

impl FeatureFlags {
    /// Disable all optional features (minimal core footprint).
    pub fn minimal() -> Self {
        Self {
            cloud_ot: false,
            secondary: false,
            primary_failover: false,
            primary_automation: false,
            ble_gateway: false,
            ble_mesh: false,
            esphome_proxies: false,
            host_ble: false,
            unihome_link: false,
            ha_mqtt: false,
            geek_ui: false,
            web_console: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BleConfig {
    pub mode: String,
    pub rssi_threshold: i32,
    pub offline_timeout_secs: u64,
    pub esphome_nodes: Vec<String>,
}

impl Default for BleConfig {
    fn default() -> Self {
        Self {
            mode: "auto".to_string(),
            rssi_threshold: -92,
            offline_timeout_secs: 600,
            esphome_nodes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct HaMqttConfig {
    pub broker_host: String,
    pub broker_port: u16,
    pub username: String,
    pub password: String,
    pub discovery_prefix: String,
}

impl Default for HaMqttConfig {
    fn default() -> Self {
        Self {
            broker_host: "127.0.0.1".to_string(),
            broker_port: 1883,
            username: String::new(),
            password: String::new(),
            discovery_prefix: "homeassistant".to_string(),
        }
    }
}

impl NativeConfig {
    /// Load configuration from TOML file (up to 512 KiB) and validate guardrails.
    pub fn load(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)
            .with_context(|| format!("failed to stat config {}", path.display()))?;
        if meta.len() > 512 * 1024 {
            bail!("config {} exceeds 512 KiB limit", path.display());
        }
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let mut cfg: Self = toml::from_str(&text)
            .with_context(|| format!("failed to parse TOML {}", path.display()))?;
        cfg.hydrate_from_legacy_dirs();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Hydrate unset identity/runtime fields from existing container `identity/` and `data/` files.
    pub fn hydrate_from_legacy_dirs(&mut self) {
        let cur_dir = self.core.identity_dir.join("current");
        if let Ok(raw) = fs::read_to_string(cur_dir.join("dinfo.json")) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                fill_if_empty(&mut self.identity.did, v.get("did").and_then(|x| x.as_str()));
                fill_if_empty(&mut self.identity.mac, v.get("mac").and_then(|x| x.as_str()));
                fill_if_empty(&mut self.identity.sn, v.get("sn").and_then(|x| x.as_str()));
                fill_if_empty(&mut self.identity.hardware, v.get("hardware").and_then(|x| x.as_str()));
                fill_if_empty(&mut self.identity.display_name, v.get("displayName").and_then(|x| x.as_str()));
                if self.identity.model == "xiaomi.router.rd08" || self.identity.model.is_empty() {
                    if let Some(m) = v.get("model").and_then(|x| x.as_str()) {
                        if !m.trim().is_empty() {
                            self.identity.model = m.trim().to_string();
                        }
                    }
                }
            }
        }
        if let Ok(raw) = fs::read_to_string(cur_dir.join("secrets.json")) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                fill_if_empty(&mut self.identity.token, v.get("token").and_then(|x| x.as_str()));
                fill_if_empty(&mut self.identity.miot_key, v.get("miot_key").and_then(|x| x.as_str()));
                fill_if_empty(&mut self.identity.partner_id, v.get("partner_id").and_then(|x| x.as_str()));
                fill_if_empty(&mut self.identity.bind_key, v.get("bind_key").and_then(|x| x.as_str()));
                if self.identity.country.is_empty() || self.identity.country == "cn" {
                    if let Some(c) = v.get("country").and_then(|x| x.as_str()) {
                        if !c.trim().is_empty() {
                            self.identity.country = c.trim().to_string();
                        }
                    }
                }
            }
        }
        if let Ok(env_pw) = std::env::var("LUCI_PASSWORD") {
            let t = env_pw.trim();
            if !t.is_empty() {
                self.identity.admin_password = t.to_string();
            }
        }
        if self.identity.admin_password.is_empty() {
            if let Ok(pw) = fs::read_to_string(cur_dir.join("luci_password")) {
                let t = pw.trim();
                if !t.is_empty() {
                    self.identity.admin_password = t.to_string();
                }
            }
        }
        if self.core.luci_bind.trim().is_empty() {
            if let Ok(b) = std::env::var("LUCI_BIND") {
                let t = b.trim();
                if !t.is_empty() {
                    self.core.luci_bind = t.to_string();
                }
            }
        }
        if let Ok(raw) = fs::read_to_string(self.core.data_dir.join("local/basegw_state.json")) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                fill_if_empty(&mut self.identity.uid, v.get("uid").and_then(|x| x.as_str()));
                fill_if_empty(&mut self.identity.homeid, v.get("homeid").and_then(|x| x.as_str()));
                fill_if_empty(&mut self.identity.did, v.get("did").and_then(|x| x.as_str()));
            }
        }
        if let Ok(raw) = fs::read_to_string(self.core.data_dir.join("local/unihome-link.json")) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(h) = v.get("host").and_then(|x| x.as_str()) {
                    if !h.trim().is_empty() && matches!(self.unihome_link.host.as_str(), "127.0.0.1" | "0.0.0.0") {
                        self.unihome_link.host = h.trim().to_string();
                    }
                }
                fill_if_empty(&mut self.unihome_link.key, v.get("key").and_then(|x| x.as_str()));
                if let Some(sn) = v.get("server_name").and_then(|x| x.as_str()) {
                    if !sn.trim().is_empty() && self.unihome_link.server_name == "xiaomihub" {
                        self.unihome_link.server_name = sn.trim().to_string();
                    }
                }
                if let Some(ra) = v.get("require_auth_on_unix").and_then(|x| x.as_bool()) {
                    self.unihome_link.require_auth_on_unix = ra;
                }
                if let Some(au) = v.get("allow_unframed_tcp_auth").and_then(|x| x.as_bool()) {
                    self.unihome_link.allow_unframed_tcp_auth = au;
                }
                if let Some(p) = v.get("tcp_port").and_then(|x| x.as_u64()) {
                    if self.ports.unihome_link_tcp == 18089 && p > 0 && p <= 65535 {
                        self.ports.unihome_link_tcp = p as u16;
                    }
                }
                if let Some(sp) = v.get("socket_path").and_then(|x| x.as_str()) {
                    if !sp.trim().is_empty()
                        && self.ports.unihome_link_sock == Path::new("/tmp/xiaomihub/link.sock")
                    {
                        self.ports.unihome_link_sock = PathBuf::from(sp.trim());
                    }
                }
            }
        }
    }

    /// Ensure a strong non-empty admin password exists on first boot, generating and
    /// persisting a random password to `identity/current/luci_password` (`0600`) when unset.
    /// Returns `Ok(true)` if a new random password was generated and persisted.
    pub fn ensure_admin_password(&mut self) -> Result<bool> {
        if let Ok(env_pw) = std::env::var("LUCI_PASSWORD") {
            let t = env_pw.trim();
            if !t.is_empty() {
                self.identity.admin_password = t.to_string();
                return Ok(false);
            }
        }
        if !self.identity.admin_password.trim().is_empty() {
            return Ok(false);
        }
        let pw_path = self.core.identity_dir.join("current/luci_password");
        if let Ok(pw) = fs::read_to_string(&pw_path) {
            let t = pw.trim();
            if !t.is_empty() {
                self.identity.admin_password = t.to_string();
                return Ok(false);
            }
        }
        use base64::Engine;
        let mut raw = [0u8; 18];
        crate::crypto::random_bytes(&mut raw);
        let generated = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        atomic_write_bytes(&pw_path, format!("{generated}\n").as_bytes(), 0o600)?;
        self.identity.admin_password = generated;
        Ok(true)
    }

    /// Ensure a strong random 32-byte (`64` hex chars) `LINK-01` shared key exists on first boot,
    /// persisting to `<data_dir>/local/unihome-link.json` (`0600`) unless `clear_key: true` was explicitly saved.
    /// If `clear_key: true` is active and key is empty, clamps TCP host to `127.0.0.1`.
    pub fn ensure_unihome_link_key(&mut self) -> Result<bool> {
        if let Ok(env_k) = std::env::var("UNIHOME_LINK_KEY") {
            let t = env_k.trim();
            if !t.is_empty() {
                self.unihome_link.key = t.to_string();
                return Ok(false);
            }
        }
        if !self.unihome_link.key.trim().is_empty() {
            return Ok(false);
        }
        let link_path = self.core.data_dir.join("local/unihome-link.json");
        let mut obj = fs::read_to_string(&link_path)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        if let Some(existing) = obj.get("key").and_then(|v| v.as_str()).map(str::trim) {
            if !existing.is_empty() {
                self.unihome_link.key = existing.to_string();
                return Ok(false);
            }
        }
        if obj.get("clear_key").and_then(|v| v.as_bool()) == Some(true) {
            if matches!(self.unihome_link.host.trim(), "" | "0.0.0.0" | "::") {
                self.unihome_link.host = "127.0.0.1".to_string();
            }
            return Ok(false);
        }
        let mut raw = [0u8; 32];
        crate::crypto::random_bytes(&mut raw);
        let generated = hex::encode(raw);
        obj.insert("key".into(), serde_json::Value::String(generated.clone()));
        obj.entry("enabled")
            .or_insert_with(|| serde_json::Value::Bool(self.features.unihome_link));
        obj.entry("host")
            .or_insert_with(|| serde_json::Value::String(self.unihome_link.host.clone()));
        obj.entry("tcp_port")
            .or_insert_with(|| serde_json::Value::Number(self.ports.unihome_link_tcp.into()));
        obj.entry("socket_path").or_insert_with(|| {
            serde_json::Value::String(self.ports.unihome_link_sock.to_string_lossy().into_owned())
        });
        obj.entry("server_name")
            .or_insert_with(|| serde_json::Value::String(self.unihome_link.server_name.clone()));
        let bytes = serde_json::to_vec_pretty(&serde_json::Value::Object(obj))?;
        atomic_write_bytes(&link_path, &bytes, 0o600)?;
        self.unihome_link.key = generated;
        Ok(true)
    }

    /// Persist configuration atomically with `0600` permissions on Unix.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let body = toml::to_string_pretty(self)?;
        atomic_write_bytes(path, body.as_bytes(), 0o600)
    }

    /// Overlay Home Assistant OS App `/data/options.json` settings while preserving
    /// any existing identity/credentials in `config.local.toml`.
    pub fn apply_haos_options(&mut self, path: &Path) -> Result<()> {
        if self.core.data_dir == Path::new("./data") {
            self.core.data_dir = PathBuf::from("/data");
        }
        if self.core.identity_dir == Path::new("./identity") {
            self.core.identity_dir = PathBuf::from("/data/identity");
        }
        if !path.is_file() {
            return Ok(());
        }
        let meta = fs::metadata(path)
            .with_context(|| format!("failed to stat HAOS options {}", path.display()))?;
        if meta.len() > 64 * 1024 {
            bail!("HAOS options {} exceeds 64 KiB limit", path.display());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read HAOS options {}", path.display()))?;
        let val: serde_json::Value = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse HAOS options JSON {}", path.display()))?;
        let Some(obj) = val.as_object() else {
            bail!("HAOS options {} must be a JSON object", path.display());
        };

        if let Some(s) = obj.get("lan_ip").and_then(|v| v.as_str()) {
            self.core.lan_ip = s.trim().to_string();
        }
        if let Some(s) = obj.get("luci_bind").and_then(|v| v.as_str()) {
            self.core.luci_bind = s.trim().to_string();
        }
        if let Some(s) = obj.get("luci_password").and_then(|v| v.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                self.identity.admin_password = t.to_string();
            }
        }
        if let Some(s) = obj.get("production_host").and_then(|v| v.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                self.core.production_host = t.to_string();
            }
        }
        if let Some(s) = obj.get("production_did").and_then(|v| v.as_str()) {
            self.core.production_did = s.trim().to_string();
        }
        if let Some(s) = obj.get("miwifi_hostname").and_then(|v| v.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                self.core.miwifi_hostname = t.to_string();
            }
        }
        if let Some(b) = obj.get("offline_floor").and_then(|v| v.as_bool()) {
            self.core.offline_floor = b;
        }
        if let Some(p) = obj.get("luci_port").and_then(|v| v.as_u64()) {
            if (1..=65535).contains(&p) {
                self.ports.luci_http = p as u16;
            }
        }
        if let Some(p) = obj.get("geek_ui_port").and_then(|v| v.as_u64()) {
            if p <= 65535 {
                self.ports.geek_ui = p as u16;
            }
        }
        if let Some(p) = obj.get("unihome_link_port").and_then(|v| v.as_u64()) {
            if p <= 65535 {
                self.ports.unihome_link_tcp = p as u16;
            }
        }
        if let Some(p) = obj.get("mqtt_lan_port").and_then(|v| v.as_u64()) {
            if p <= 65535 {
                self.ports.central_mqtt_tls = p as u16;
            }
        }
        if let Some(b) = obj.get("enable_cloud_ot").and_then(|v| v.as_bool()) {
            self.features.cloud_ot = b;
        }
        if let Some(b) = obj.get("enable_secondary").and_then(|v| v.as_bool()) {
            self.features.secondary = b;
        }
        if let Some(b) = obj.get("enable_primary_failover").and_then(|v| v.as_bool()) {
            self.features.primary_failover = b;
        }
        if let Some(b) = obj.get("enable_primary_automation").and_then(|v| v.as_bool()) {
            self.features.primary_automation = b;
        }
        if let Some(b) = obj.get("enable_ble_gateway").and_then(|v| v.as_bool()) {
            self.features.ble_gateway = b;
        }
        if let Some(b) = obj.get("enable_ble_mesh").and_then(|v| v.as_bool()) {
            self.features.ble_mesh = b;
        }
        if let Some(b) = obj.get("enable_esphome_proxies").and_then(|v| v.as_bool()) {
            self.features.esphome_proxies = b;
        }
        if let Some(b) = obj.get("enable_host_ble").and_then(|v| v.as_bool()) {
            self.features.host_ble = b;
        }
        if let Some(b) = obj.get("enable_unihome_link").and_then(|v| v.as_bool()) {
            self.features.unihome_link = b;
        }
        if let Some(b) = obj.get("enable_ha_mqtt").and_then(|v| v.as_bool()) {
            self.features.ha_mqtt = b;
        }
        if let Some(b) = obj.get("enable_geek_ui").and_then(|v| v.as_bool()) {
            self.features.geek_ui = b;
        }
        if let Some(m) = obj.get("ble_mode").and_then(|v| v.as_str()) {
            let mode = m.trim().to_ascii_lowercase();
            if matches!(mode.as_str(), "auto" | "central_slave" | "parallel") {
                self.ble.mode = mode;
            }
        }
        Ok(())
    }

    /// Enforce production router DID/IP/hostname guardrails and parameter bounds.
    pub fn validate(&self) -> Result<()> {
        let did = self.identity.did.trim();
        let prod_did = self.core.production_did.trim();
        if !did.is_empty() {
            if did == "100000001" {
                bail!("refusing well-known test DID 100000001 in live config");
            }
            if !prod_did.is_empty() && prod_did != "0" && did == prod_did {
                bail!("identity.did ({did}) must not match core.production_did ({prod_did})");
            }
        }
        if self
            .core
            .miwifi_hostname
            .trim()
            .to_ascii_lowercase()
            .starts_with("xiaoqiang")
        {
            bail!("core.miwifi_hostname must not start with XiaoQiang");
        }
        if !matches!(self.ble.mode.as_str(), "auto" | "central_slave" | "parallel") {
            bail!("ble.mode must be auto | central_slave | parallel");
        }
        Ok(())
    }

    /// Effective LAN IPv4 address (auto-detected if `core.lan_ip` is empty).
    pub fn effective_lan_ip(&self) -> Ipv4Addr {
        if let Ok(ip) = self.core.lan_ip.trim().parse::<Ipv4Addr>() {
            return ip;
        }
        detect_primary_lan_ip().unwrap_or(Ipv4Addr::LOCALHOST)
    }

    /// True when process-wide `XH_OFFLINE` environment barrier disables all cloud requests.
    pub fn env_offline_barrier() -> bool {
        std::env::var("XH_OFFLINE")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false)
    }

    /// True when offline barrier blocks all non-loopback network egress.
    pub fn offline_barrier(&self) -> bool {
        self.core.offline_floor || Self::env_offline_barrier()
    }
}

/// Detect the host's default outbound LAN IPv4 using a connectionless UDP route probe.
pub fn detect_primary_lan_ip() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.168.1.1:5353").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() => Some(v4),
        _ => None,
    }
}

/// Write `bytes` atomically via sibling temp file + `rename` with restricted mode on Unix,
/// skipping disk I/O and `fsync` when the existing regular file already has identical content and mode.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    atomic_write_bytes_inner(path, bytes, mode, true)
}

/// Write `bytes` atomically via sibling temp file + `rename` without `fsync` (for ephemeral caches).
pub fn atomic_write_bytes_nosync(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    atomic_write_bytes_inner(path, bytes, mode, false)
}

fn atomic_write_bytes_inner(path: &Path, bytes: &[u8], mode: u32, sync: bool) -> Result<()> {
    mesh_core::persist::atomic_write_if_changed(path, bytes, Some(mode), sync)?;
    Ok(())
}

fn fill_if_empty(slot: &mut String, val: Option<&str>) {
    if slot.trim().is_empty() {
        if let Some(s) = val {
            let t = s.trim();
            if !t.is_empty() {
                *slot = t.to_string();
            }
        }
    }
}

#[cfg(test)]
mod tests {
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
}
