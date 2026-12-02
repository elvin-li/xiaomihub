# 离线解密 miio UnQLite `ot_config_*` 数据库

本工具（[`scripts/decrypt-unqlite-ot.py`](../scripts/decrypt-unqlite-ot.py)）用于**离线解析**从你合法拥有的路由器本地提取出来的小米 miio `config.db`（UnQLite `ot_config_*` 记录）。

> **能力边界**：本工具**不是**小米/OpenWrt 固件 `.bin` 镜像解包器，**不是** `cab_meshd` 握手解码器，也**无法爆破或找回未知密钥**——没有对应 DID 的 `device_key`（`miot_key`）时，密文不会被破解。

## 密钥派生与加密算法

对于已知设备密钥 `device_key`（即对应 DID 的 `miot_key`）：

```text
aes_key   = MD5(device_key)              # 16 bytes
aes_iv    = MD5(aes_key || device_key)   # 16 bytes
plaintext = AES-128-CBC-decrypt(aes_key, aes_iv, ciphertext) + PKCS#7 unpad
```

解密步骤依赖 `pycryptodome`（`pip install pycryptodome`）；若未安装，参数校验、UnQLite 文件头检查以及明文字段提取仍可正常运行。

## UnQLite 存储格式与已知字段

在 `config.db` 中，`ot_config_*` 记录并非裸 AES 密文，常见排列为：

```text
<keyname><value><4字节校验><uint32 BE next_key_len>...
```

工具会扫描以下已知键名并剥离前缀对齐 16 字节块后尝试候选密钥解密（短明文片段直接按明文读取）：

- `ot_config_did`、`ot_config_mac`、`ot_config_model`、`ot_config_vendor`、`ot_config_country`
- `ot_config_miio_client_ver`、`ot_config_app_auto_ota_ability`、`ot_config_offline_info`
- `ot_config_token`、`ot_config_bind_key`、`ot_config_uid`

## 使用示例

```sh
# 1. 从合法的自用备用设备采集 config.db（切勿对现网主路由 DID 100000001 / 192.168.1.202 操作）
# 2. 提供包含候选密钥的 JSON 文件（[{src, field, value}]）或单密钥文件：
python3 scripts/decrypt-unqlite-ot.py path/to/config.db \
  --keys-json /tmp/xh_cfg_decrypt/all_cands.json \
  --extra-key-file /path/to/miot_key \
  --out /tmp/xh_cfg_decrypt/decrypt_report.json
```

不提供候选密钥时也可直接运行，仅提取并以明文方式展示未加密字段（此时报告中 `decrypt_ok` 为 `false`，`attempts_count` 为 `0`）；当最佳候选密钥命中规则评分达到 `>= 5`（如正确解出合法 `mac` / `model` / `vendor`）时，`decrypt_ok` 为 `true`。

## 安全与脱敏规则

- **无默认现网路径**：数据库路径为必填位置参数，工具不会自行读取任何固定目录或现网设备。
- **防软链与权限隔离**：输出报告默认以 `0600` 权限创建，并对输出文件及其父目录强制启用 `O_NOFOLLOW`，拒绝写入符号链接或目录。
- **分级脱敏**：`token`、`bind_key`、`uid` 等敏感字段在标准输出（stdout）仅打印字段长度（`PRESENT len=16`），在 `0600` 报告文件中最多保留 3 字符前缀用于核对；非敏感字段（`mac`、`model`、`vendor`、`did`）完整输出。
- **输入边界校验**：对空文件、缺失/非普通文件、超过 64 MiB 的文件、非 `unqlite` 魔数文件以及超限候选密钥文件立即拒绝并给出清晰退出码（`0` 写入报告、`1` 拒绝执行、`2` 参数错误）。
