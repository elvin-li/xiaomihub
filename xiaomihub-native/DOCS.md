# XiaomiHub Native (小米中枢原生 Rust 版)

超轻量单文件原生 Rust 小米中枢备网关 HAOS App（约 14 MB 常驻内存），无需 Python、无需 `qemu-arm`、无需自备外部二进制包，全部子系统支持按需开关。

## 快速上手

1. 安装并启动 **XiaomiHub Native** 后，点击 **打开 Web UI**（或访问 `http://<HAOS-IP>:18088/identity`）。
2. 按需在控制台完成配置：
   - **纯本地离线 / 独立升主**：可在控制台一键扫码拉取离线 BLE/Mesh 密钥，或导入离线 JSON / ESPHome YAML，开启独立升主并接管本地自动化。
   - **备用路由器 / 主备同步**：导入闲置备用路由器的 DID、Token、`miot_key` 与 `production_did` 防冲突保护后，自动作为备中枢通过 mTLS (`:18883`) 与 `fileSync` (`:18873`) 同步状态，主中枢离线时自动接管、回归后自动让权。
3. 联动 Home Assistant：
   - **UniHome Link v1**：默认监听 `:18089` 与 `/tmp/xiaomihub/link.sock`。
   - **HA MQTT 自动发现**：可在 App 配置或管理台中开启 `enable_ha_mqtt` 并填入 Mosquitto 地址。
4. 极客版页面默认位于 `http://<HAOS-IP>:18086`。
