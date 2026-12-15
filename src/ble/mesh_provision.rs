//! Xiaomi `0xFE95` BLE Mesh GATT RDT Provisioning (`prov_mesh_secure`).

use crate::ble::esphome::EsphomeProxyPool;
use crate::ble::mesh_proxy::MeshKeySet;
use crate::ble::BleStats;
use anyhow::{bail, Result};
pub use mesh_core::mesh_provision::*;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Drive a complete `0xFE95` Mible RDT provisioning write sequence over ESPHome GATT Proxy.
pub async fn provision_via_gatt_proxy(
    pool: &EsphomeProxyPool,
    mac: &str,
    static_oob: &[u8; 16],
    device_key: &[u8; 16],
    keys: &MeshKeySet,
    unicast: u16,
    ble_stats: &BleStats,
) -> Result<()> {
    *ble_stats.mesh_prov_stage.write().unwrap_or_else(|e| e.into_inner()) = "connecting".into();
    let gatt = pool.connect_gatt(mac, Duration::from_secs(12)).await?;
    let res = async {
        let c_ctrl = gatt
            .find_char(SVC_MIBLE, CHAR_MIBLE_CTRL)
            .ok_or_else(|| anyhow::anyhow!("missing 0x0010 control char"))?
            .clone();
        let c_rdt = gatt
            .find_char(SVC_MIBLE, CHAR_MIBLE_RDT)
            .ok_or_else(|| anyhow::anyhow!("missing 0x0016 RDT char"))?
            .clone();

        if let Some(c_ver) = gatt.find_char(SVC_MIBLE, CHAR_MIBLE_VER) {
            let _ = gatt.read_char(c_ver.handle).await;
        }
        let mut ctrl_rx = gatt.start_notify(c_ctrl.handle, c_ctrl.cccd_handle()).await?;
        let _rdt_rx = gatt.start_notify(c_rdt.handle, c_rdt.cccd_handle()).await?;

        *ble_stats.mesh_prov_stage.write().unwrap_or_else(|e| e.into_inner()) = "binding".into();
        gatt.write_char(c_ctrl.handle, &CTRL_START_BIND, false).await?;

        let tlv = compose_provision_tlv(device_key, keys, unicast, 0, 0, 0, &[(0, 0x038F0001)])?;
        let enc = encrypt_provision_data(static_oob, &tlv)?;
        for frame in rdt_pack_frames(RDT_TYPE_PROV_DATA, &enc, gatt.mtu as usize) {
            gatt.write_char(c_rdt.handle, &frame, false).await?;
            tokio::time::sleep(Duration::from_millis(12)).await;
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                bail!("timeout waiting for 0x0010 CTRL_PROV_SUCCESS");
            }
            match tokio::time::timeout(rem, ctrl_rx.recv()).await {
                Ok(Some(pkt)) => {
                    if pkt.starts_with(&CTRL_PROV_SUCCESS) {
                        ble_stats.mesh_prov_count.fetch_add(1, Ordering::Relaxed);
                        *ble_stats.mesh_prov_stage.write().unwrap_or_else(|e| e.into_inner()) = "idle".into();
                        return Ok(());
                    }
                    if pkt.starts_with(&CTRL_PROV_FAILED) {
                        bail!("device returned CTRL_PROV_FAILED");
                    }
                }
                _ => bail!("control channel closed during provisioning"),
            }
        }
    }
    .await;

    if res.is_err() {
        *ble_stats.mesh_prov_stage.write().unwrap_or_else(|e| e.into_inner()) = "idle".into();
    }
    gatt.disconnect().await;
    res
}
