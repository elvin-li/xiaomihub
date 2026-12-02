# XiaomiHub — 小米中枢备网关与容灾网关（HAOS Add-on / ARM Docker / macOS）

> **许可声明 / License**：本项目为 **源码公开・仅限个人非商用原样自用**（Source-Available, Personal Non-Commercial, No-Derivatives），非开源软件。未经 `elvin-li` 书面许可，禁止复制代码、修改衍生、再分发及任何商业用途。详见 [LICENSE](LICENSE)。

小米中枢备网关、BLE/Mesh 2.0 网关与局域网工具链（纯原生侧车模式约 **27 MB 内存**；加载去壳优化的完整官方 `central_software_pack` 约 **95 MB PSS 内存**，支持官方主备实时同步与独立主中枢故障接管、BLE 广播与 Mesh 2.0 GATT Proxy、Home Assistant MQTT 自动发现、零 nginx 极客版 Web UI、LuCI/身份导入面板与原地验签 OTA）。

主备选举用官方逻辑：加载官方 `central_software_pack` 时，由官方 `central_service`（和小米云）决定本机的角色。平时本机是备中枢；只有本机在局域网上看不到主中枢时（主中枢离线，或本机自己断网；看的是局域网 mDNS），官方选举才可能让本机接管；主中枢回来后，本机按官方逻辑交还，退回备中枢。
The primary/backup election is the official one: with the official pack, this box is normally a backup hub, takes over only when it can no longer see the primary hub on the LAN (the primary is off, or this box lost its own network), and hands back when that hub returns.

## 快速部署

### 1. Home Assistant OS (HAOS) 加载项（推荐）

支持 `aarch64`（树莓派 4/5、ARM 盒子、Apple Silicon VM）、`armv7`、`amd64`：

1. 进入 Home Assistant **设置 → 加载项 → 加载项商店 → 右上角菜单 → 仓库**，添加仓库地址：
   ```text
   https://github.com/elvin-li/xiaomihub
   ```
2. 刷新商店并安装 **XiaomiHub (小米中枢备网关)**。
3. 启动后访问 `http://<HAOS-IP>:18088/identity` 导入你的**备用**路由器身份信息（切勿导入正在服役的主路由 DID），极客版页面位于 `http://<HAOS-IP>:18086`。
4. （可选）如需真实小米云 OT 或官方中枢包 OTA，请自行从合法拥有的路由器提取对应架构的 `miio_client` 或 `armv7_image.tar` 放入 HAOS Samba 目录 `/share/xiaomihub/`（公开镜像不包含任何私有固件或二进制文件）。

详细说明见 [xiaomihub/DOCS.md](xiaomihub/DOCS.md)。

### 2. 通用 ARM 盒子 / Linux Docker（N1 / 树莓派 / Armbian / OpenWrt / x86）

```sh
docker compose -f docker-compose.linux.yml up -d
```

或直接使用 `docker run`（建议内存上限 `256m`，兼容纯原生模式与完整官方中枢包模式）：

```sh
docker run -d \
  --name xiaomihub \
  --restart unless-stopped \
  --network host \
  --memory 256m \
  -v ./data:/data \
  ghcr.io/elvin-li/xiaomihub:latest
```

常用环境变量（均可选，`XH_LAN_IP` 留空自动探测本机局域网 IP）：
- `XH_LAN_IP` / `XH_PRODUCTION_HOST` / `XH_PRODUCTION_DID` / `XH_MIWIFI_HOSTNAME`
- `XH_GEEK_PORT=18086`（填 `0` 关闭内置极客版服务）、`XH_LUCI_PORT=18088`、`XH_MQTT_PORT=18883`（填 `0` 关闭透传）
- `XH_ENABLE_SECONDARY=true`、`XH_ENABLE_MDNS=true`、`XH_ENABLE_CLOUD_OT=false`、`XH_ENABLE_MESH_RE=false`

启动后打开 `http://<盒子IP>:18088/identity` 导入备用路由器身份信息。如需自定义 `hub.yaml`，可直接编辑持久化目录 `./data/hub.yaml`。

### 3. macOS Apple `container`

本仓库同时提供面向 macOS Apple Silicon `container` CLI 的去壳完整中枢方案（`2 CPU / 384 MiB`，实测常驻约 `95 MiB` PSS）：将个人配置放在被 `.gitignore` 忽略的 `hub.local.yaml` 中，运行 `scripts/apple-up.sh up`。

---

## Architecture & Tooling

Python sidecar tooling for a Xiaomi/MiWiFi (Xiaoqiang RD08) gateway: a local
LuCI-compatible shim, a miio UDP responder, mDNS advertisement/negotiation,
and WHC cable-mesh (`cab_meshd`) helpers. Everything is stdlib-only Python 3
(`cryptography` is optional, only for encrypted miio frames).

Each `lan_plane.*` gate in `hub.yaml` is committed on or off individually.
`lanplane.open_gate()` needs the master `lan_plane.enabled` gate **and** the
per-feature key; a closed gate keeps its process on loopback. The production
gateway identity (placeholder DID `100000001` / `192.168.1.202`, override via
`hub.local.yaml` or `/data/hub.yaml`) is refused.

## Layout

| Path | What it is |
| --- | --- |
| `hub.yaml` | Single source of truth. Scripts read it; nothing rewrites it. |
| `lib/` | Core library: `hubconf` (config), `lanplane` (gates), `identity_store`, miio frame/discover/info, `mesh_role`, `mesh_view`, `device_list`. |
| `lan/` | LAN plane: miio UDP 54321 responder, mDNS advertiser, read-only probe/scan. |
| `luci/luci_shim.py` | Minimal Xiaoqiang LuCI surface (`init_info`, `login`, identity panel at `/identity`, mesh views). Loopback `:18088` by default. |
| `mesh/` | `meshctl` CLI + backends (`xiaomi_cab` WHC, `openwrt_11s` stub). |
| `ot/mock_ot.py` | Loopback stand-in for the router-host `miio_client` OT ports. |
| `scripts/xh` | One entry point for the planes (`up`, `status`, `lan`, `mesh`, …). |
| `scripts/decrypt-unqlite-ot.py` | Offline decrypt of miio UnQLite `ot_config_*` (user KDF). See [docs/ot-unqlite-decrypt.md](docs/ot-unqlite-decrypt.md). |
| `docker-compose.yml` | `luci_shim` / `ot_host` / `miot_central` by default; the LAN plane is compose profile `lan` and is **not** started by `up`. |

## Running the tests

Three independent offline suites; none touches the LAN, the production
gateway, or Docker (external commands are faked where needed), and none
imports or depends on the others:

```sh
sh scripts/test.sh          # python unit suite (five roots, stdlib unittest)
sh scripts/test.sh -j 1     # the same suite, one plain `unittest discover` per root
bash scripts/test-shell.sh  # shell/CLI entrypoints (gates, refusals, exit codes)
bash scripts/test-init.sh   # init/boot scripts (up/clean, gw_runlevel, S98/S99)
```

What each suite covers:

- **`scripts/test.sh` — python unit suite.** Runs stdlib `unittest`
  discovery over `lib/`, `mesh/`, `lan/`, `ot/` and `scripts/` (`test_*.py` in
  each): config parsing
  (`hubconf`), the `lanplane` gates, `identity_store`, miio
  frame/discover/probe/scan/info, mDNS advertisement, the LuCI shim (including
  its security tests), `mesh_role`/`mesh_view`, `device_list`, `mock_ot`, and
  the `meshctl` CLI with its CAB frame/socket backends.

  **Parallel by module (`-j N`).** Each root runs one process per test
  module, `N` at a time (`scripts/test-parallel.py`, stdlib only). The default
  is half the cores, at least 1 and at most 6 (5 on a 10-core Mac, 1 on a
  2-core CI runner); `-j N`, `-jN` and `--jobs N` override it, and `-j 1` runs
  each root as the plain `unittest discover` this script used to run, which
  is the escape hatch when a failure needs a serial reproduction. Half the
  cores, not all of them, because many cases depend on 0.05–1.0 s windows that
  an oversubscribed machine misses. Every root runs even when an earlier one
  fails; the exit status is the first non-zero one. A module passes only with
  exit status 0 and a `Ran N tests` line, so a module that exits quietly is a
  failure, and a module that hangs is killed after 600 s with the processes
  its tests started. Output is printed in module order whatever finished
  first: one `ok` line per passing module and the full output of a failing
  one under a `--- FAIL` header. The progress chatter passing modules used to
  print is dropped; `scripts/test-parallel.py -v` keeps it.
- **`scripts/test-shell.sh` — shell/CLI entrypoints.** Exercises the
  operator-facing scripts (`lan.sh`, `status.sh`, `luci-shim.sh`,
  `identity-panel.sh`, `ingest-identity.sh`, `activate-identity.sh`,
  `miio_bind_local.sh`, `lan-ip.sh`, `role.sh`, `lib.sh`, the `xh` dispatcher,
  `peers.py`, `decrypt-unqlite-ot.py`) in throwaway sandboxes with their own
  `hub.yaml`. Asserts gate refusals and exit codes, production-identity
  guards, loopback pinning, injection resistance, and graceful behaviour when
  docker/python3/ssh tooling fails or is absent; docker/curl/sshpass are
  shadowed by fakes so nothing can arm the LAN plane.
- **`scripts/test-init.sh` — init/boot path.** Covers `up.sh` and `clean.sh`
  against a fake docker (compose argv, `role-policy` generation, LAN profile
  never started, orphan handling), `gw_runlevel.local` against a fake perp
  tree (role selection, production-DID refusal, policy parsed-not-sourced),
  and the `S98property-service` / `S99local-overrides` init scripts' argument
  handling plus the two fixed `/tmp` paths they own (a symlink planted at the
  watcher pidfile or at the `property_service` log is refused rather than read
  or written through, and the pid read out of the pidfile is one bounded line).

The python suite by hand:

```sh
PYTHONPATH=lib:. python3 -m unittest discover -s lib -p 'test_*.py'
PYTHONPATH=lib:. python3 -m unittest discover -s mesh -p 'test_*.py'
```

Add `-v` to `scripts/test-shell.sh` to print each passing case.

## hub.yaml gates and what they cost

`hub.yaml` is read-only for all code in this repo. Every `lan_plane.*` key is
a gate; each is committed on or off individually, and `lanplane.open_gate()`
requires the master `lan_plane.enabled` *and* the per-feature key. While a
gate is closed, the matching process stays on `127.0.0.1` or idles.

Flip keys by hand, one at a time, and know the cost (`lan_plane_risk` in
`hub.yaml` keeps the list):

| Gate | Risk when enabled |
| --- | --- |
| `miio_udp_54321` | A second miio responder on the LAN; the Mijia App may reach this box. |
| `mdns_miot_central` | Two `_miot-central._tcp` hubs advertised; hub election gets a choice. |
| `miwifi_discovery` | mDNS A record for `MiWiFi-{HW}-srv.local` points at this box. |
| `allow_primary` | Local priority competes with the production CAP in election. |
| `allow_production_identity` | Duplicate DID in the cloud can unbind the live gateway. Keep `identity.refuse_production: true`. |
| `mosquitto_18883` | Competing MQTT broker for the same device topics. |
| `cab_meshd_join` | RE join mutates the live WHC mesh on the production CAP. |
| `cab_meshd_cap` | CAP cab_meshd TLS listen (manage a satellite). Loopback default; gated off. |

Each key is committed on or off individually; a closed gate keeps its
process on loopback.

## Two operator modes

This box can sit on the live CAP as a cable-mesh RE, or be the family hub
by itself. Neither mode rewrites `hub.yaml`.

**Mesh RE of the primary CAP.** Spare identity DID (never production `100000001`). Set
`lan_plane.cab_meshd_join` by hand, then `xh mesh up` — tbus netapi on 784
plus optional WHC MQTT TLS on the CAP's **8883** (not 18883), then cab join,
then serve until SIGTERM. MQTT username/password come from `XH_MQTT_USER` /
`XH_MQTT_SECRET` or optional handshake-profile keys `mqtt_username` /
`mqtt_secret` in owner-only `.xgg-private/cab_meshd/handshake.json` (same
file as `hmac_seed`). If those keys are missing the process stays tbus-only
and says so; it does not invent a password. Check CAP topo for your configured
`local.host` (default example `192.168.1.206`). TLS to WHC MQTT uses the same
unauthenticated `CERT_NONE` / `@SECLEVEL=0` context as `cab_meshd`.

**Standalone hub (no other Xiaomi device).** Same spare DID and 16-byte
factory token already in `identity/current`. Set `lan_plane.miio_udp_54321`
and `lan_plane.mdns_miot_central`, then `xh lan start`. The App finds the
box via miio UDP 54321 and `_miot-central._tcp`. Do not set
`allow_production_identity`. Do not enable `mosquitto_18883` while another
primary hub is still active on the LAN (e.g., if Home Assistant already uses
the primary hub's `:18883`). Bind a local broker only when *this* box is the hub.

WHC MQTT (`tls 8883`, cert CN=`xiaoqiang`) is the CAP mesh bus.
Central-hub MQTT (`tls 18883`, cert O=`MIOT CENTRAL GATEWAY`) is a
different plane. `lan_plane.mosquitto_18883` stays false while a primary hub is up.

`xh lan status` prints one row per gate and, for a gate that is **ON**, the
matching `lan_plane_risk` note beside it. That note is the only free text
`lanplane` hands back, and it is hand-edited, so it is stripped of control
characters and clamped to `MAX_RISK_CHARS` before it reaches a terminal: an
`\x1b[2J` typed into that value would otherwise clear the screen and rewrite
the rest of the table the operator is reading to decide whether this box is
armed. `hub.yaml` is capped at 1 MiB, so a single note of four thousand
characters is a legal file too. Same two bounds `scripts/peers.py` puts on
`local.priority` before reporting it.

## Identity

Local identity lives in `identity/current/` (git-ignored; the checked-in
`identity/*.example.json` files are placeholders). Fill it via the panel at
`http://127.0.0.1:18088/identity` or `scripts/ingest-identity.sh`. Writes are
atomic with mode `0600` and fsynced before and after the rename, tokens are
never logged or echoed, and the production DID/host are refused unless
`lan_plane.allow_production_identity` is deliberately enabled — do not do
that.

The refusal compares canonical forms, not strings. A DID is normalized the
same way `response_dinfo` emits it (`int()`, so `+100000001`, `0100000001`
and `100_000_001` all fold onto `100000001`), and a host through the full
`inet_aton` grammar plus IPv6 (`192.168.1.202.:80`, `0xc0a801ca`,
`3232235978`, `0300.0250.01.0312` all fold onto `192.168.1.202`), so no
alternate spelling of the production gateway's identity can be smuggled into the store.

`$IDENTITY_DIR` is pinned when the store opens: made absolute, and refused if
it contains `..`. The store reads only its own fixed leaf names, with
`O_NOFOLLOW` and a size cap, so a symlink or an oversized file left where
`dinfo.json`/`secrets.json` belong is quarantined as `*.corrupt` (mode
`0600`) rather than read or renamed outside the root. Values read back off
disk are re-typed to bounded strings, so a hand-edited `dinfo.json` cannot
push a list or a dict into a miio reply or a `uci` line.

A field the body **carries** is a write; a field it omits is not. `{"mac":
""}` clears the stored mac and `{}` keeps it, and the two encodings the shim
accepts for the same POST now agree about which of those a submitted-but-empty
box is. `application/x-www-form-urlencoded` went through `parse_qs` with its
default `keep_blank_values`, which drops a blank value entirely, so `mac=`
arrived as no key at all — and an HTML form submits every one of its boxes,
empty ones included. Clearing a box and pressing 写入 was answered with
`已写入 identity/current` and left the old value stored. The secrets keep the
panel's documented 留空保持原值 under both encodings, because the store writes
a secret only when it is truthy: a blank `miot_key` or `token` is no write
rather than an erasure.

## Decrypting firmware OT config (UnQLite)

This is **not** a vendor flash-image unpacker. The only decrypt method in
this tree is the user KDF on a captured miio `config.db`:

```
aes_key = MD5(device_key)
aes_iv  = MD5(aes_key || device_key)
AES-128-CBC + PKCS#7
```

`device_key` is the `miot_key` for that DID. The database path is a required
operand (no default production path). Secrets in the report stay redacted.
Full framing, CLI, and guards: [docs/ot-unqlite-decrypt.md](docs/ot-unqlite-decrypt.md).

```sh
python3 scripts/decrypt-unqlite-ot.py path/to/config.db \
  --extra-key-file /path/to/miot_key
```

Needs `pycryptodome` only for the AES step. Input checks and the 0600 report
writer run without it. Shell coverage lives in `scripts/test-shell.sh`.

## Remaining caveats

Known limits that the gates do not remove:

- **Identity locking is advisory.** `identity_store` serializes readers and
  writers with `fcntl.flock`, which only binds processes that take the same
  lock. Anything that writes `identity/current/*` directly (an editor, a
  stray script) bypasses it. Both holders of the lock —
  `identity_store` and `scripts/activate-identity.sh` — open
  `identity/current/identity.lock` with `O_NOFOLLOW | O_NONBLOCK` and refuse
  it unless it is a plain file, so a symlink or a fifo left at that path
  stops the write cycle instead of locking some other inode.
- **The init scripts' two `/tmp` paths are fixed names in a world-writable
  directory.** `S99local-overrides` keeps its watcher pid in
  `/tmp/S99local-overrides.watch.pid` and `S98property-service` logs to
  `/tmp/property_service.log`, both as root out of the init sequence. Neither
  path can be trusted, so a symlink at either is unlinked and refused rather
  than read or written through, the pid is read as one bounded line and is
  still refused unless it is a plain non-zero decimal number, and the pidfile
  is (re)created with `O_CREAT | O_EXCL` — which fails on a symlink whether or
  not its target exists — after being unlinked. What plain `sh` cannot close is
  the window between testing the path and opening it: a value that arrives
  through that race is still bounded and still has to look like a pid, but a
  local user who wins it can name a pid `stop` will signal. There is no
  ownership test because `test -O` is not in every BusyBox build these scripts
  run under, and a guard that errors on the router is worse than the race.
- **The `xiaomi_cab` handshake comes from an authorized RD08/RP02 live
  capture.** The backend implements the observed 8-byte header, 36-byte common
  area and message sequence `AUTH_REQ(4) / AUTH_REPLY(5) / SYNC_REQ(6) /
  SYNC_REPLY(7)`. Credential-bearing payloads are not committed: join loads
  them from owner-only `.xgg-private/cab_meshd/handshake.json`, which is
  ignored by Git, and refuses a missing, oversized, malformed or group/world-
  readable profile. The `cab_meshd_join` gate remains off by default.
- **CAP cab_meshd listen exists and is gated.** `python3 -m mesh.meshctl cap`
  inverts the RE join handshake on this host's loopback `:19553` by default
  (`XH_CAB_CAP_BIND` / `XH_CAB_CAP_PORT`). It stays off until
  `lan_plane.cab_meshd_cap` is set by hand; it does not apply SYNC_REQ to
  radio and is not tbus/MQTT CAP.
- **TLS to `cab_meshd` is unauthenticated.** The backend uses
  `ssl.CERT_NONE`, no hostname check, and `@SECLEVEL=0` because the
  Xiaoqiang runs OpenWrt 18 / OpenSSL 1.1 with a self-signed cert. The
  connection is encrypted but the peer is not verified, so a successful
  `xh detect` means *something answered TLS on that address:port*, never
  *the CAP answered*. Detect writes no frame. Join sends credential-bearing
  auth material only after the explicit gate and offline checks, then pins the
  stable CAP identity slot while validating the fresh Base64 HMAC structure.
  This is not certificate verification; keep the channel untrusted.

  Because the peer is not authenticated it does not get to decide how long we
  wait for it, and both waits are bounded. `join` bounds the whole reply frame
  against one monotonic deadline, so a peer feeding a byte at a time cannot
  hold the socket open indefinitely. The TLS handshake is bounded by the
  socket timeout itself: CPython's `_ssl` builds one deadline for a whole
  `do_handshake()` call and recomputes what is left of it before each select,
  so `timeout` is a ceiling on the handshake rather than an idle timer per
  record fragment. Measured against a loopback peer that answers a
  ClientHello with a record header claiming 16 KiB and then one body byte
  every 20ms, `wrap_socket` gives up after 0.201s at `timeout=0.2` and 0.501s
  at `timeout=0.5`, and a peer dribbling endless tiny *complete* records — one
  that keeps OpenSSL making progress — is cut off at the same numbers. The
  handshake timeout is re-raised naming the address and the budget, because
  `_ssl.c:983: The handshake operation timed out` names neither and it is what
  `xh detect` reports. What holds the ceiling up is that the socket always has
  a positive timeout: 0 and `None` are how the socket API spells
  "non-blocking" and "block forever", CPython builds no deadline for either,
  and `safe_timeout` refuses both.
- **Device-list `refresh` talks to the configured CAP.** `xh devices` (and
  the shim's device list) attempts a read-only HTTP GET of `topo_graph` —
  plus `devicelist` when an stok is present — against the host from
  `hub.yaml` (`production.host`, default `192.168.1.202`), even with every
  `lan_plane` gate closed. That is a request to the live gateway, not to
  the cloud: the GETs never follow a redirect and ignore `http_proxy`, so a
  hostile answer cannot bounce the read (or the stok in its URL path)
  off-LAN. It falls back to the cached inventory when the CAP is
  unreachable.

  The `--timeout` is the whole request, not one recv of it. A socket timeout
  is armed per recv, and one request is many — the status line, up to a
  hundred header lines of up to 64 KiB each, then the body — so a peer
  answering with one byte per timeout used to hold a GET for as many timeouts
  as it cared to keep sending. The caps on the body bounded memory; nothing
  bounded the clock. Both LAN GET paths take one monotonic deadline before the
  connect, arm every recv against what is left of it (`_DeadlineReader`, the
  client-side shape of `luci_shim`'s `_RequestReader`) and read the body
  against it as well, so a peer that trickles is dropped as an unusable
  answer instead of held on to. `lib/device_list.py` and
  `lib/miio_discover.py` carry the same three pieces on purpose.

  The body cap is a memory bound again, too. `_read_bounded` kept each recv's
  bytes as its own object, and `read1()` returns exactly what one recv brought,
  so a peer sending a byte per segment — trickling, but fast enough to stay
  inside the deadline — cost about ninety bytes of Python object per body byte:
  178 MB against a 2 MiB cap, 22 MB against the init_info GET's 256 KiB. The
  bytes go into one `bytearray` now, so the body's own size is what it costs
  however many pieces it arrives in.

  The name lookup is inside that budget too. `socket.create_connection()`
  resolves the host itself and then tries every address it gets back with the
  full timeout apiece, and `getaddrinfo` takes no timeout at all, so a
  `production.host` written as a name pointed at a resolver that drops queries
  sat outside the budget entirely and then opened the connection anyway.
  `_connect_bounded()` charges the lookup the way `miio_discover.resolve()`
  charges the hello's: checked before it and again before each connect, and
  what is left is what the connect gets. The init_info GET needs none of that —
  its target has already been reduced to one IPv4 literal.

  What the body *expands into* is bounded as well, and not only its bytes. A
  `devicelist` item is about forty bytes on the wire and an eleven-key row
  here, so one answer at exactly `MAX_BODY_BYTES` used to become 53774 rows —
  a hundred megabytes of dicts on the shim's request path, and then a 13 MB
  `data/local/device_list.json`, which is past the ceiling `load()` reads that
  file under. The shim therefore found no CAP row on every later request,
  re-ran the refresh `RefreshGate` exists to avoid, and served the empty list
  the snapshot was written to prevent, until somebody deleted the file. Every
  source now stops at `MAX_SOURCE_ROWS`, the ceiling the topo walk
  (`MAX_TOPO_NODES`) and `merge`'s alias cap were already sized against, and so
  does the render the shim's response is built from — a snapshot written before
  the cap existed is still read, and nothing would have shrunk it.

  What comes back is also checked for something we sent. The `devicelist`
  request carries the stok in its request line, so a reply that quotes the URI
  back — an error page naming what it refused, a proxy's `X-Echo`, a `name`
  copied out of the query — carried the token into every field the row
  builders render. That put a live LuCI session credential in
  `data/local/device_list.json`, which the shim serves on its `devicelist`
  route, so a LAN client with no route to `production.host` was handed a
  credential for it; and in the `ip  name  source` summary `xh devices` writes
  to stderr, which is what ends up pasted into a bug report. `_http_json` now
  scrubs both spellings out of every parsed body before any caller sees it —
  the `;stok=…` pattern (whatever token it holds, including a stale one or
  another host's) and the literal token the request carried, at any depth. The
  redaction replaces rather than drops, so the device the peer reported is
  still in the list at the address it gave. A token shorter than
  `_MIN_STOK_ECHO` is left to the pattern alone: a literal replace that short
  mangles every name in the list instead of protecting anything, which is the
  line `mock_ot`'s `_MIN_SECRET_LEN` already draws.

  Set **`XH_OFFLINE=1`** (the same switch `xh peers` honours) or the
  narrower **`XH_DEVICE_LIST_OFFLINE=1`**, or pass `--offline` to
  `xh devices`, and `refresh` opens no socket at all: no `topo_graph`, no
  `devicelist`, no miio discover even with `--scan`, and no stok is read.
  The list is then built from `inventory.json` alone and the payload
  carries `"offline": true`. The env vars are a floor — in-process callers
  asking for an online refresh cannot override them — which is what makes
  them safe for CI. With neither set, behaviour is exactly as before.
- **The shim's mesh view broadcasts a miio hello.** When a devicelist GET
  finds no CAP row, `luci_shim` falls back to `mesh_view.live_devices()` →
  `miio_discover.discover()`, which sends a UDP hello to `255.255.255.255`,
  to the local `/24` broadcast and to `production.host` on 54321.
  **`XH_OFFLINE=1`** stops that too, as do the narrower
  **`XH_MESH_VIEW_OFFLINE=1`** and **`XH_MIIO_DISCOVER_OFFLINE=1`**:
  `live_devices` returns an empty list without calling `discover`,
  `discover` returns `[]` without opening a socket, and the view is built
  from `inventory.json` alone. Like the device-list switch these are a floor
  — an in-process `live_devices(offline=False)` cannot re-enable the
  broadcast — and they leave any list a previous online scan cached intact.

  The shim reads the same switches itself, plus a shim-scoped
  **`XH_LUCI_OFFLINE=1`**, and acts on them one call earlier: while any of
  them is set a devicelist GET asks `refresh` for an offline build
  explicitly and the mesh fallback never calls `live_devices()`, so
  `devicelist`, `wifi_connect_devices`, `scan_mesh_node`, `mesh_node_list`,
  `get_mesh_info` and `topo_graph` are answered from the stored list plus
  `inventory.json` without a socket and without waiting out a discover
  timeout. A corrupt store or `inventory.json` degrades those GETs to an
  empty (or local-row-only) answer instead of failing the request.
- **`xh peers` probes `production.host` by default.** It is read-only
  (outbound TCP connect / HTTP status checks only, never writes a file),
  but it does touch the live gateway unless you pass `--offline` or set
  **`XH_OFFLINE=1`** / the narrower **`XH_PEERS_OFFLINE=1`**. Like the
  device-list and mesh-view switches these are a floor: no command-line
  flag and no in-process `peers(offline=False)` can re-enable the probe.
  Argv that the command does not understand — an unknown flag, a stray
  word, a truncated flag, a `--host` missing its value or carrying a port,
  userinfo or a path — is a usage error (exit 2) that opens no socket, so a
  typo can never become a probe of the live gateway.

  A caller that cannot see the command line is told about the egress it did
  not ask for. With no `--host` and nothing interactive on stdin — not a
  TTY, closed, or absent altogether, which covers scripts, CI and cron — the
  command prints a warning to stderr naming the `production.host` it is
  about to probe before it probes it. The probe is unchanged: same stdout
  JSON, same exit code, so `xh status` and `scripts/role.sh` keep reading it
  the way they always have. Set **`XH_ALLOW_DEFAULT_PEER=1`** to acknowledge
  the default target and silence the warning, or pass `--host` explicitly.

  That warning also says where the address came from, which is not the same
  question as what it is. `hubconf.get()` answers an absent key with the
  caller's default, so a `hub.yaml` naming no `production.host` at all was
  reported as "probing default production.host 192.168.1.202 **from
  hub.yaml**" — a file that says no such thing, about the one address this
  project is careful never to reach by accident. Grepping `hub.yaml` for it,
  which is exactly what the message invites, found nothing. The two cases now
  read differently: `production.host …, as hub.yaml sets it`, versus
  `hub.yaml names no production.host, so this probes the built-in default …`.
  A key that is present but blank is neither — it is refused (exit 2, nothing
  probed) before any warning is reached.

  Each of the three checks costs the wall clock it advertises. The `1.5s`
  and `2s` were socket timeouts, and a socket timeout bounds one connect
  attempt and one `recv` rather than the check, so three waits escaped
  them: `getaddrinfo` takes no timeout at all (so a `production.host`
  written as a name — the key accepts one — pointed at a resolver that drops
  queries sat for glibc's 5s per nameserver, tried twice, per `resolv.conf`
  entry), `create_connection` then tried every address it got back with the
  full timeout apiece, and `http.client` read the status line and headers
  with the timeout handed over per `recv` (so a peer trickling one byte just
  inside each one held the geek-UI check open indefinitely). All three now
  run against one monotonic deadline per check — the lookup is charged
  against it rather than interrupted, since it cannot be interrupted — which
  is the bound `lib/device_list.py` already had on the shim's device-list
  GET and `lib/miio_discover.py` on the UDP side.

  The geek-UI status check uses the same no-redirect, no-proxy opener the
  device list does. `safe_host` already keeps argv and `hub.yaml` from
  naming someone else's server, but the probe itself used to follow a 3xx
  anywhere and to honour an inherited `http_proxy`, either of which would
  have reported another machine's status as `production.host`'s. A refused
  redirect is now reported as the 3xx it is, which is never 200, so it
  cannot satisfy `checks_ok`.
- **The mDNS advertiser joins a multicast group once its gate is open.**
  With `lan_plane.mdns_miot_central` or `lan_plane.miwifi_discovery` flipped
  on, `lan/mdns_advertise.py` joins `224.0.0.251:5353`, announces and answers
  queries. **`XH_OFFLINE=1`** or the narrower
  **`XH_MDNS_ADVERTISE_OFFLINE=1`** keeps it idle even then — no join, no
  announcement, no answer — and like the other switches it is a floor: it can
  silence the advertiser, never arm one. What it publishes is validated
  first, so a hand-edited value degrades to the safe default instead of
  crashing the advertiser or advertising a host nobody configured: the A
  record is a canonical unicast address or absent (never the octal reading of
  `010.1.2.3`), each name is a single sanitized label and never
  `production.mdns_instance`, the SRV port fits u16, and TXT strings are
  bounded, one-line and carry no production DID. That last refusal reads
  `production.mdns_instance` through `production_instance()`, which falls back
  to the documented `xiaomi-gateway-hub1-0001` for a key that is absent *or*
  present with no value — the same reading `identity_store` gives
  `production.did`/`production.host`. A blank line there is a config that
  forgot to name the live CAP, not permission to publish its instance name,
  and `xh status` and `xh peers` report the key the same way so the report
  cannot name a different hub than the guard refuses. The local half of that
  `xh status` line is the label `instance_name()` would publish, asked of the
  advertiser rather than re-read from `lan_plane.mdns_instance`: the raw key
  reported `xiaomi-gateway-hub1-0001.local` as this box's instance while the
  collision guard had already refused it and published `xiaomihub-local`, and a
  configuration where every candidate collides is reported as publishing no
  `_miot-central` records at all rather than as a name.
- **The miio responder answers on the LAN once its gate is open.** With
  `lan_plane.miio_udp_54321` flipped on, `lan/miio_lan.py` binds
  `lan_plane.miio_bind` on UDP 54321 and answers hellos and the App's local
  handshake. **`XH_OFFLINE=1`** or the narrower **`XH_MIIO_LAN_OFFLINE=1`** pins
  the socket back to `127.0.0.1`; like the other switches it is a floor that can
  only silence. Everything it reads is validated where it is read, so a
  hand-edited value degrades instead of taking the unit down: a `MIIO_LAN_PORT`
  that is not a u16 falls back to 54321 (`bind()` answers junk with an
  `OverflowError` no caller can catch), a `lan_plane.miio_bind` that is not a
  canonical IPv4 degrades to loopback, and an unreadable `identity/current` —
  that directory is mounted read-only in this unit, and the store takes an
  `flock` inside it — degrades to answering without a did or token. The
  `netif.gw` this responder hands the App is `production.host` read the way the
  dialers read it: the documented `192.168.1.202` for a key that is *absent*,
  and `0.0.0.0` — the field's own "no default route" — for one that is present
  and names no gateway. A blank line is a config that stopped naming the live
  CAP, not an instruction to publish its address to the App.

  The identity read is cached against the store files' `stat()`. Answering one
  hello used to take three store cycles — `hello_checksum` reads `dinfo` and
  `secrets`, then `build` reads `dinfo` again for the did — each taking the
  cross-process `flock` and reading both JSON files, so an unauthenticated UDP
  packet from the LAN bought the sender six filesystem round-trips plus
  contention with whichever process was writing identity. It was also
  incoherent: a reply's did and token came from two different instants. Now
  each packet takes one snapshot, a frame that does not parse as miio is
  dropped before the read happens at all, and a writer's `os.replace` changes
  the inode so the next packet sees the new identity with no staleness window.

  A datagram cannot buy a reply larger than itself. The reply goes to whatever
  source address the request claimed, and a UDP source address costs nothing to
  forge, so the request-to-reply ratio is the whole of the reflection available
  here. Every field of the `miIO.info` body is bounded — `did`/`model`/`mac` at
  128 characters, `fw_ver` at 32, the three `netif` addresses to dotted quads —
  except the correlation `id`, which is the one field the *sender* chooses, and
  which `miio_info.message_id()` had been made safe for type (`Infinity`, `NaN`
  and containers fold to the documented `1`) but not for length. `recvfrom`
  caps the request at 4096 bytes, but `json.dumps` re-encodes a non-ASCII
  character as `\uXXXX` and an astral one as a 12-byte surrogate pair, so 4080
  bytes of `U+1F600` came back as 12304 bytes — 3.02x, measured end to end
  through the responder over a real socket. An over-long `id` now falls back to
  the same documented `1`, for the reason the `Infinity` case already gives: a
  prefix of a correlation id correlates no better than the default. Nor was
  this gated on being a bound App — `hello_checksum` hands the token to
  whoever sends a 32-byte hello while the store holds an unbound identity,
  which is the documented miio behaviour for a factory device and unchanged
  here, and the token is the whole of what the encrypted path checks.

  The read-only tools are gated the same way, one layer below `xh lan`, so
  running them directly behaves like running them through it: `lan/miio_probe.py`
  refuses a non-loopback target (exit 3) while the master gate is closed or an
  offline switch is set, and `lan/miio_scan.py` refuses to broadcast at all
  (exit 3), reporting `"offline": true` and the gate or switch that kept the
  scan off the wire. A loopback probe is always allowed — it is how the box
  checks its own responder — and an offline scan is a success, not an error, so
  a CI job can run the command unchanged.

  `miio_scan --luci` follows a hello reply with an `init_info` GET
  (`miio_discover.luci_init_info`), which means an HTTP read against whoever
  answered a broadcast. It is built like the device-list GETs: no redirects,
  no proxy, a body capped at 256 KiB, a target that must canonicalize to a
  unicast IPv4 literal (no name, no port, no path, no multicast) before it is
  interpolated into a URL, and one monotonic deadline for the whole request.
  Previously a device that replied to the hello could 302 the read to any
  host, stream an unbounded body, ride an inherited `http_proxy` off-box, or
  — since a socket timeout bounds one recv rather than one request — hold a
  1s `LUCI_TIMEOUT_S` lookup for hours by trickling its answer a byte at a
  time, headers included. `_enrich_luci` only re-checks its budget between
  devices, so that overrun was the whole `--luci` phase's.
- **`xh detect` probes `production.host` by default** — the same read-only
  posture, and the same argv rule. `xh detect` is
  `python3 -m mesh.meshctl detect`, whose `--host` reaches
  `socket.create_connection` and TLS SNI, so a value that is not a bare
  hostname, IPv4 or IPv6 literal is a usage error (exit 2) before any connect
  or name lookup: userinfo, a glued port, a scheme, a path, a query, spaces or
  an empty string are all refused, and a bad host is refused ahead of the
  `cab_meshd_join` gate. IPv6 literals may be written `fd00::1` or `[fd00::1]`.
  `--host`/`--port` belong to `meshctl` itself, so they come **before** the
  subcommand; after it they are a usage error that probes nothing. Help at
  every level (`--help`, `detect --help`, `join --help`) answers on stdout
  without opening a socket.

  **`XH_OFFLINE=1`** or the narrower **`XH_MESH_OFFLINE=1`** keeps the probe
  off the wire, and like every other switch here it is a floor no flag and no
  in-process `detect(offline=False)` can lift. `detect` then opens no socket
  and reports `"offline": true` with a reason naming the switch — but still
  **exits 1**, because "nobody answered" is a claim about the network and we
  did not look; a caller must not read a skipped probe as a found controller.
  `join` is refused (exit 2) before the backend, and `mesh_role.sync()` (that
  is `role.sh sync`, `xh mesh sync`) records the reason `offline_not_probed`
  instead of `no_cap`, so a state file written on a pinned box does not read
  as "the LAN has no CAP". This closed the last gap in the switch: the
  `cab_meshd` probe used to dial `production.host` with `XH_OFFLINE=1` set.

  A `production.host` that fails the host grammar two sections down is the
  other way not to have looked, and reads `bad_host_not_probed` for the same
  reason. That check is in the backend, at the `create_connection`, so
  `mesh_role`'s probe and `join` inherit it rather than each carrying (or
  missing) their own.

  Having no `cab_meshd` backend to dial *with* is the third, and it read as
  `no_cap` until it was given `no_backend_not_probed`. `lib/` is importable
  from a tree with no `mesh/` alongside it, and the backend imports `ssl` at
  module scope, which OpenWrt's `python3-light` does not ship — so a router on
  the light interpreter recorded a verdict about its own LAN from a probe that
  never opened a socket. A probe that *did* run and found nothing still reads
  `no_cap`: that one is evidence.

## Resource limits on the listeners

Every service here answers unauthenticated traffic on at least one socket, so
each one bounds what a peer can spend. These are limits, not gates: they never
put anything on the LAN that `hub.yaml` had closed.

- **Threads.** `luci_shim` and `mock_ot` both ran on a threading server that
  starts a thread per accept and counts none of them, so a peer opening
  sockets in a loop bought a thread (and its stack) each. Both now refuse
  connections past a ceiling before the thread exists. The shim keeps its
  last `LOOPBACK_RESERVED` slots for `127.0.0.1`, so a flood — only reachable
  with a non-loopback `LUCI_BIND` — cannot take the identity panel away from
  the operator on this box. `mock_ot` additionally drops a peer that connects
  without sending a request (`_HANDSHAKE_TIMEOUT`); the timeout is cleared the
  moment the peer speaks, because the real `miio_client` helper keeps one
  long-lived, mostly idle connection per port.
- **Wall clock.** A socket timeout is a ceiling on one operation, and an HTTP
  exchange is many. `luci_shim` armed `Handler.timeout` once and socketserver
  re-spent it per recv, so a peer sending one byte per pass held a handler
  thread for 30s per byte across the request line, up to a hundred header
  lines of 64 KiB each and then the body. The read half spends one monotonic
  deadline for the whole request instead (`REQUEST_READ_BUDGET`,
  `_RequestReader` — the server side of the `_DeadlineReader` the LAN GETs
  read with). The write half had the same hole pointing the other way:
  CPython builds one deadline inside a `sendall()` call, but a reply is the
  header block and then the body, so a peer that completed its request and
  then stopped reading collected the full timeout twice, after the read
  budget had already been spent in full. It now spends one deadline per reply
  (`REPLY_WRITE_BUDGET`, `_ReplyWriter`), and that budget starts at
  `send_response_only()` rather than at the first write: `Expect:
  100-continue` is answered with a reply of its own *before* the body is
  read, curl sends that header for any body over 1 KiB, and charging the
  trickled body to the answer's budget would leave such a client with the
  interim line and nothing else.
- **The LAN in front of us.** `mdns_advertise` answers to `224.0.0.251`, not
  to the querier, so every listener on the segment pays for each answer.
  Records now carry the once-per-second budget RFC 6762 §6 requires
  (`RecordRateLimit`), charged by the startup announcements as well; a reply
  whose records are all spent is not sent at all.
- **Logs.** A hello needs no token, an mDNS query needs nothing at all, and an
  HTTP request line is somebody else's to write, so one log line per packet
  made the log file a peer's decision. `lib/loglimit.py` keeps the first lines
  of each window — what an operator actually reads — and replaces the rest
  with a count, so suppression is never silent. `miio_lan`, `mdns_advertise`,
  `luci_shim` (its access log) and `mock_ot` all use it. Values taken from a
  packet go through a `_safe()` first, so a newline in a method name cannot
  forge a log line.

  A count is emitted by the *next* line, which is what lets that class run
  without a thread — and left the last window reported by nothing. A flood that
  stops, and a worker stopped while one is running, both showed the first
  `burst` lines and never said how big it was, which is the only question worth
  asking of a peer that filled the window. Each worker's shutdown `finally`
  calls `flush_all()`, which reports every limiter *that module* built;
  registration happens in the constructor, so a limiter added later is included
  without anyone remembering to add it. Per module rather than per process
  because `lan/run.py` runs both LAN workers as threads in one interpreter, and
  one of them stopping is not the other one stopping — a process-wide flush
  reported the advertiser's still-filling window as final.

  `mock_ot` also scrubs every line it prints against the live store secrets,
  and that set is cached against a digest of `secrets.json` rather than
  against its `stat()`. A token rotation is a *same-length* rewrite —
  `_internal.update_dtoken` swaps 32 characters for 32 characters — and a
  filesystem timestamp is only as granular as the kernel's coarse clock, so
  neither `st_size` nor `st_mtime_ns` had to move: the scrubber went on
  replacing the previous token and printed the live one, out of the `bad json`
  line that quotes the front of a request. `lib/mesh_view.py`'s
  `inventory.json` index was moved off `stat()` for the same measurement.
- **Repeated work.** `mesh_view.live_devices` holds a scan lock: the shim
  answers on a thread per connection, so concurrent devicelist GETs that miss
  the cache produce one UDP broadcast instead of one each, and a scan that
  fails keeps the previous list rather than pinning an empty one for the rest
  of the TTL. The shim's live device-list refresh runs behind `RefreshGate`:
  one at a time, with a cooldown measured from completion. Without a CAP on
  the LAN — the checked-in default — that refresh used to run on every single
  devicelist GET while the app polls the endpoint. Skipping it costs the
  response nothing: the stored list and the inventory-plus-mesh fallback
  already answer. The offline refresh opens no socket and is not gated.

  Files the shim reads on the request path are cached against the file
  itself rather than against a clock — `hub.yaml` (in `lib/hubconf.py`),
  `platform.conf`, `luci_profile.json`, `inventory.json`, `luci_password`,
  `mesh_role.json` and the identity store. All seven sit on routes that need
  no stok, so
  without it an anonymous peer decides how often this process opens, reads
  and parses a file, and for the identity store how often it takes a lock the
  LAN responder and `xh mesh sync` also wait on.

  For the six this repo writes, the key is their `stat()`: those writers land
  every one of them by `os.replace`, so a new inode is guaranteed and is what
  tells the next reader to look again. `hub.yaml` is the exception, and it is
  keyed on a digest of its bytes instead, because that guarantee is exactly
  what it does not have — `hub.yaml` is the operator's file, nothing in this
  repo rewrites it, and an in-place edit of the same length (a `>` redirect,
  an editor with `backupcopy=yes`, `sed -i` on a value of the same width,
  which `enabled: true ` → `enabled: false` is) leaves every field of a stat
  key untouched. Nor does a filesystem timestamp resolve it: 400 successive
  replacements of one file here produced ten distinct `st_mtime_ns` values,
  and inode numbers are recycled the moment the file holding them is
  unlinked, so 4000 rename-replaces cycled between two of them. Measured
  against the old key, 991 of 2000 same-length rewrites were invisible — and
  a stale gate reads as whatever the process last parsed, so a `lan_plane`
  key the operator had just closed kept reading open for the life of the
  shim. Reading the file every time is what closes that; the digest is what
  still keeps the parse from being repeated, which is the expensive half
  (9 µs to read and digest the checked-in 3767-byte file, against 25 µs to
  parse it). There is no staleness window to tune in either case.

  Every one of the seven is read as a *file* and not as a path: the type is
  checked before the open and again on the descriptor that comes back, and
  the size cap is applied to the bytes read rather than to what `stat()`
  reported. A FIFO left where one of them belongs would otherwise park the
  open with no timeout — under `lib/hubconf.py`'s cache lock, which would
  take every other reader in the process with it — and a character device
  reports `st_size` 0 and then yields content until the reader is out of
  memory.

  Two of the seven are also *minted* on the request path — `luci_password`
  and `luci_profile.json` are generated on first use — and a store that
  refuses that write is what both are pinned against. `identity/current` is
  mounted read-only in more than one unit, so the write raises, and a refusal
  that only returns leaves the next request to mint again from the same empty
  file. For the password that meant a different credential per login attempt,
  so no login could ever succeed; for the profile it meant a fresh `uuid4`
  and a fresh `50422/LOCAL…` per request, on `init_info` — which needs no stok
  and which the App polls for exactly the two fields it uses to tell one
  router from another, while `misystem/status` reported the same SN churning
  underneath it. Each of those requests also spent another mkstemp/fsync
  cycle on a directory that had already said no, scheduled by an anonymous
  peer. So a refused write pins what it could not store for the life of the
  process; a restart is what tries again, and a file that appears on disk
  meanwhile still wins, because the file is read first.

## One grammar for a port

Ports arrive from `hub.yaml`, from the environment and from argv, and they end
up in `bind()`, in `connect()` and interpolated into URLs an operator is told
to open. Every reader applies the same grammar: **ascii decimal digits, at
most five of them, in range** — `luci/luci_shim.py`, `lan/miio_lan.py`,
`lan/miio_scan.py`, `lan/miio_probe.py`, `lib/miio_discover.py`,
`lib/mesh_role.py`, `mesh/meshctl.py`, `ot/mock_ot.py`, `scripts/peers.py`,
`scripts/status.sh` and `xh_port` in `scripts/lib.sh`. Hosts and addresses get
the same treatment one and two sections down.

`int()` is not that grammar and neither is `str.isdigit()`:

- `int()` accepts a leading `+`, PEP 515 underscores and non-ascii decimal
  digits, so `+18088`, `1_8088` and `１８０８８` all fold onto 18088 and `８０`
  onto 80 — a port nobody wrote, bound or dialed on `production.host` from a
  value the CLI reported as accepted.
- `isdigit()` bounds the alphabet and not the count, and python refuses to
  convert a digit string longer than
  `sys.int_info.str_digits_check_threshold`, so a long run put the `ValueError`
  back on the `int()` line inside the guard written to prevent it. At import
  time that is a container crash-looping on a traceback.
- In the shell, `[0-9]` and `[A-Za-z0-9._-]` are **collation** ranges. glibc's
  UTF-8 collation sorts the fullwidth forms inside them, so under bash — which
  is what `/bin/sh` is on macOS, the box this sidecar runs on — a `case
  "$PORT" in *[!0-9]*)` guard accepted `１８０８８` and printed it into a URL.
  dash compares bytes and refused it, so those guards only failed on the
  platform they were written for. The sets are spelled out one character at a
  time (`XH_DIGITS` / `XH_HOSTCHARS` / `XH_HEXCOLON` in `scripts/lib.sh`), and
  both shells then match identically.

A value that fails the grammar falls back to the documented default and says
so, except where there is no safe default: `xh status` reports the production
geek probe as skipped rather than probing the live gateway on a port nobody
wrote. The shell and the listener bound the digit count the same way, so the
URL `scripts/luci-shim.sh`, `scripts/identity-panel.sh` and `scripts/status.sh`
print is the port `luci_shim` is actually on.

`production.cab_meshd_port` is the other key with no safe default, and both its
readers had the grammar without the refusal. `mesh/meshctl.py` `_numeric_port()`
already folded `+19553`, `1_9553` and `９５５３` out of `--port` as usage errors
(exit 2), but the copy that comes from `hub.yaml` answered the same values with
the compiled-in 19553: `production.cab_meshd_port: 70000` had `xh detect` open a
socket on a port nobody wrote and come back exit 1, which this CLI's epilog
reads as "detect found no controller" — a fact about the LAN. `lib/mesh_role.py`
`_cab_port()` did the same on the probe `xh role sync` runs on a timer, and then
recorded `no_cap` plus a `cap_address` on that invented port. `scripts/peers.py`
`_port()` had always exited 2 for exactly this key, so one line of `hub.yaml`
had two answers. Both readers now refuse it by name — `meshctl` as a usage error
before any dispatch, with `--port` as the documented way past it, and
`mesh_role` as `bad_port_not_probed` with an empty `cap_address`, the same shape
`bad_host_not_probed` already had for the other half of the same address. An
absent key, or one written with no value at all, stays the documented 19553,
which is how `peers.py` reads it and what the checked-in file carries.
Resolving it after `parse_args` rather than as the parser's `default=` also
means `meshctl --help` no longer reads a `hub.yaml` it would refuse.

`local.ot_ports` had the reverse split: a key with a safe default, read by two
processes and given the grammar by only one of them. `ot/mock_ot.py` binds
those ports and reads the key through `_parse_ports()`, so it drops what it
cannot use and falls back to `54322,54323` when nothing is left. The `miio_ot`
route in `luci/luci_shim.py` reports them to the App — also inside
`misystem/status`, and it is what `xh luci login` prints — and it echoed the
raw line. So `local.ot_ports: "54322, 70000, ８０, abc"` had `ot_host` log
three refusals and listen on 54322 while the App was told this box had four OT
ports, two of which are not ports; `ot_ports:` written with no value reported
the empty string while `ot_host` bound its two defaults. The route now applies
`_parse_ports()`'s grammar to the same key and falls back the same way, so the
field names ports something is actually listening on. It is a deliberate copy
rather than an import, for the reason `mock_ot`'s own copy of `_dotted_quad`
gives: the two run in separate containers and neither imports the other, and a
test loads both and compares them line for line. `MOCK_OT_PORTS` is not
consulted by the shim — that is an environment value on the `ot_host` service,
and this container is handed `hub.yaml` and not that variable. The refusal goes
through the rate-limited access log, because unlike the import-time constants
above it this one is reached per request.

The same reasoning covers `gw_runlevel.local`, which has no python3 to ask:
`norm_did` is sed and cannot fold what `int()` folds, so a DID that is not a
run of ascii decimal digits after folding is refused rather than compared, and
the role stays `unbind`.

## And one grammar for a host

The port is half of `http://{host}:{port}/`, and refusing `80@evil.example` on
one side of the colon does nothing while the other side is unchecked.
`production.host` is a bare hostname, an IPv4 literal or a bracketed IPv6
literal — the grammar `safe_host()` in `scripts/peers.py` and `_safe_host()` in
`lib/device_list.py` already applied, now also `xh_host` in `scripts/lib.sh`
for the shell readers, with the character sets spelled out for the collation
reason above so bash and dash agree.

Three readers took the value straight out of `hub.yaml`:

- `lib/mesh_role.py` runs the `cab_meshd` probe `role.sh sync` / `xh role
  sync` re-evaluates the role from, and it built the backend with
  `production.host` exactly as written. `mesh/meshctl.py` refuses that same
  key as a usage error before any lookup, so `xh detect` said "not a
  hostname or IP" while `xh role sync` resolved it and dialled whatever
  answered — a DNS query for someone else's domain out of a probe documented
  as read-only and LAN-local. The grammar now lives in
  `mesh/backends/xiaomi_cab.py`, next to the `socket.create_connection` and
  the TLS SNI that consume the value, so both callers get it and a third one
  cannot be written without it. An unusable host is a refusal naming the key
  (with a bounded excerpt), and the role state records
  `bad_host_not_probed`, not `no_cap`: "the LAN has no CAP" is a claim about
  the network, and this run declined to look. Nothing was dialled, so
  `cap_address` stays empty rather than carrying a value the box refused.
- The same file's `join` read neither key. `XiaomiCabBackend()` with no
  arguments takes the dataclass defaults — `192.168.1.202:19553`, the live
  gateway — so with `production.host: 10.0.0.7` in `hub.yaml`, `sync()`
  probed 10.0.0.7 and `xh role join` mutated the production CAP's WHC mesh
  instead. That is exactly the risk `lan_plane.cab_meshd_join` is documented
  as carrying, landing on the operator who had pointed the file at their own
  spare router; `meshctl`'s `join` reads both keys, so the two join entry
  points disagreed about which box they were joining. Both now dial the
  configured pair, and a host that fails the grammar refuses the join before
  the transient `joining` state is written, the way the offline switch
  already does.

- `scripts/status.sh` interpolates it into the one `curl` in that command that
  is allowed to leave the box. `production.host: "192.168.1.202@evil.example"`
  reached curl as `http://192.168.1.202@evil.example:8086/`, which is a request
  to `evil.example` — reported as `production.host`'s status code, out of the
  section headed "production geek (untouched)". A refused host is now a skipped
  probe naming the key, like a refused port: there is no safer default, since
  probing `192.168.1.202` because `hub.yaml` named something else is not one.
- `scripts/lan-ip.sh` hands it to `route -n get` / `ip route get` to find the
  parent interface when `mac_host` is on no NIC, and both resolve a name before
  they answer. That made a DNS lookup — egress — out of a read path documented
  as touching nothing but the NIC, and a leading `-` an option to `route`
  rather than a target. An unusable value now drops the route hint (and says
  so) instead of being looked up.

## And a stricter one for a value that *is* an address

`local.host` and `local.mac_host` are not halves of a URL. They are assigned to
a NIC, handed to a command as a target, and compared against the address the
NIC reports, so `xh_host`'s grammar is not enough for them: a bare hostname is
a legitimate spelling in a URL and a DNS lookup in `ping`. `xh_ipv4` in
`scripts/lib.sh` is the shell twin of `advertisable()` in
`lan/mdns_advertise.py` and `_bindable()` in `lan/miio_lan.py` — **a canonical
unicast dotted quad**, four decimal fields, no leading zeros, first octet
`1..223` — the same rule those two already apply to the values that reach
`socket.inet_aton()`.

Canonical matters as much as well-formed, because two of those uses are
comparisons. `inet_aton()` reads `192.168.001.206` as a *different* host than
the one an operator typed, and `192.168.1.206.`, `0xc0.0xa8.0x1.0xce` and
`3232235982` as the *same* one. This is the reasoning the identity refusal
already applies to a DID and a host: fold, then compare, or the comparison
answers about the string.

`scripts/lan-ip.sh` was the reader that did neither, on the one key that
reaches `sudo`:

- **`local.host` reached `ping`, `arp` and root.** `cmd_status` — the no-arg
  default — hands it to `ping -c1 -W <n> $HUB_IP` and `arp -n $HUB_IP`, and
  `up`/`down` hand it to `sudo ifconfig <if> inet $HUB_IP netmask
  255.255.255.0 alias` and `sudo ip addr add $HUB_IP/24 dev <if>`, which
  `run_privileged` also echoes verbatim for the operator to paste when
  `sudo -n` has nothing cached. `production.host` in this same script was
  guarded for the DNS-lookup and leading-`-` reasons above; `local.host` was
  the more dangerous half and had no check at all.
- **The `mac_host` guard was a string compare.** The header of that script says
  it never removes `mac_host`, and `cmd_down` has a branch for it — but the
  branch was `[ "$HUB_IP" = "$MAC_HOST" ]`. Any alternate spelling of the same
  address compares unequal to a canonical `local.host`, so `down` walked past
  *refusing to remove mac_host* and issued `sudo ifconfig en0 inet
  192.168.1.206 -alias` against the Mac's own primary LAN address, and `up`
  aliased it.

Both keys now fold through `xh_ipv4` before either is used. There is no safer
default — aliasing `192.168.1.206` because `hub.yaml` named something else is
not one — so an unusable value is a refusal that names the key (exit 1,
bounded, before any command sees it), exactly like the refused port and host in
`scripts/status.sh`. An **unset** `mac_host` stays optional, as `hub.yaml`
documents it; a *set but unusable* one means we cannot tell whether
`local.host` is the primary, and the answer to that is not to touch the NIC.

`scripts/status.sh` reads the same two keys and answers the same question from
the same compare, so the two commands disagreed on the same input: an
uncanonical `mac_host` read there as *not on this Mac* — indistinguishable from
a genuinely absent alias — while `lan-ip.sh` went on to alias or remove the
primary. It folds them the same way now, and reports an unusable value as one.

Sharing the grammar made the *comparison* one decision. The **read** was still
two, and that was the other half of the same disagreement. `lan-ip.sh` takes
BSD `ifconfig` or Linux iproute2 and preflights both (exit 127, *nothing was
changed*); the advertise line in `status.sh` ran a bare `ifconfig` piped into
`awk` and knew nothing else. On a box with `ip` and no net-tools — every
current Linux distribution, and the container this repo's tests run in — the
binary is simply not found, `awk` gets no input and exits 1, and the section
announced

```
advertise 192.168.1.204 not on this Mac (alias not required for .206 primary)
```

about a NIC nothing had looked at, in the same words a genuinely absent alias
gets. `xh ip status` on that same box, at that same moment, read the same NIC
through `ip -4 -o addr show` and printed `alias=up` — for the alias it had
added itself. A bare `ifconfig` was wrong one flag further on too: net-tools
lists only interfaces that are **up** without `-a`, which `lan-ip.sh` has
always passed, so an alias on a down interface was *not on this Mac* as well.

The parse now lives once, in `xh_iface_holding` / `xh_net_tool` in
`scripts/lib.sh`, and both commands go through it — `lan-ip.sh` handing down
the `$NET_TOOL` its preflight already resolved. Neither tool on `PATH` is a
third answer and is said as one (*the NIC was not read*) rather than resolved
to either verdict, the way every other paragraph of that report says it:
*gates unknown*, *identity unreadable*, *role unknown*.

`LUCI_BIND` is the same kind of value and was the last reader without the
check. `luci/luci_shim.py` put its port through a grammar and then took the
other half of the same `bind()` straight out of the environment:

- **An empty value is not the default, it is the wildcard.**
  `socket.bind(("", 18088))` is `INADDR_ANY`, so `LUCI_BIND= xh luci start` —
  or the far more ordinary `LUCI_BIND="$SOME_UNSET_VAR"` — served `/identity`,
  the route that writes `identity/current`, and the login route beside it on
  every interface of the box, with all of `lan_plane.*` still false.
  `docker-compose.yml` writes the same variable as `${LUCI_BIND:-127.0.0.1}`,
  and `:-` substitutes for an empty value as well as an unset one, so the
  compose file and the module disagreed about what a blank `LUCI_BIND` means —
  in the direction that opens the LAN.
- **`0`, `127.1` and `0x7f.1` are addresses to `inet_aton()` and to nothing
  else.** The first is the wildcard again out of a value that does not look
  like one; the other two are the loopback the operator meant, arriving
  through a spelling `bind_is_loopback()` — and so the LAN warning at
  startup — does not recognise.
- **`127.0.0.1 ` was a crash loop.** A trailing space out of an env file or a
  CI variable is a `gaierror`, which is an `OSError`, which `main()` reports as
  a failed bind and exits 1. The same stray space in `LUCI_PASSWORD` and in
  `XH_OFFLINE` was already worth stripping.

`_bind_host()` is `_bindable()`'s rule with the loopback names added, since the
listener is `AF_INET` and `::1` was never bindable through that socket. Every
refusal lands on `127.0.0.1` with a line naming the value, which is both
`_port()`'s policy — `scripts/luci-shim.sh`, `scripts/identity-panel.sh` and
`scripts/status.sh` all print a loopback URL for this shim — and the
fail-closed direction: values are refused *towards* loopback, never away from
it. `LUCI_BIND=0.0.0.0` stays the documented opt-in, and a concrete NIC address
still works; a name other than the loopback ones does not, because which NIC
serves the identity panel must not be a DNS lookup.

## And one for the token that becomes a URL path

The session token is the third value that gets interpolated into a request,
after the host and the port, and it lands in the *path* rather than the
authority. `lib/device_list.py` has spelled its grammar all along —
`_clean_stok()`, an alnum token of at most 128 characters — because it builds
`http://{host}/cgi-bin/luci/;stok={stok}/api/misystem/devicelist` against a
gateway.

`scripts/luci-shim.sh login` builds the same shape of URL and had no check on
it. It takes `token` out of the login reply and asks for
`;stok=<t>/api/xqsystem/miio_ot`, and the reply comes from whatever is
listening on `local.luci_port` — a thing that block already reasons about
twice, once with `MAX_BODY` and once with the `HTTPException` clause that
exists because an ssh banner or a captive portal answers there while the shim
is down. A reply that happens to be JSON is not a reason to stop checking the
one field out of it that is about to become a URL:

- **`?` ends the path.** `token: "AAAA?q=1"` turned the rest —
  `/api/xqsystem/miio_ot` — into a query string, so the request went to the
  login route with a query on it and whatever came back printed as `miio_ot`.
- **`/../` moves it.** The shim normalizes with `posixpath.normpath` in
  `_split()`, so `token: "x/../../../../api/xqsystem/init_info"` reached a
  different handler entirely.
- **A non-ascii token was a traceback.** `http.client` encodes the request
  line as ascii, and the `UnicodeEncodeError` is a `ValueError` — neither an
  `OSError` nor an `HTTPException` — so it walked straight past the handler on
  that `fetch`, out of the one command whose stated job there is to print a
  message instead.

`luci_shim.new_stok()` mints `secrets.token_hex(16)`, so every token the shim
itself issues is 32 hex characters and passes. A reply with no token is
unchanged: the login output is printed and the command exits 0. Only a token
that is not one is refused, before the second request is made at all.

## Exit codes are claims, and a report must not make one it cannot

`1` and `2` are not interchangeable in this repo: `2` is *nothing happened*
and `1` is *something ran and did not work*. Two commands got that backwards
in the same direction, and one fed the other.

- **`scripts/peers.py` exited 1 for a `hub.yaml` value it refused.** Its own
  epilog documents `1` as "a check failed" — a verdict about the live hub —
  and `2` as "nothing is probed". A `production.host` or port it will not dial
  is the second case: no socket was opened, so there is no verdict. It gave
  one anyway, and `--offline`, documented as exiting 0 and as touching
  nothing, came back as a failed check. `mesh/meshctl.py` reads the same
  `production.host` for the same probe and has always answered `p.error()`
  (exit 2) for it, so one key in one file had two different numbers depending
  on which command read it.
- **`scripts/role.sh gw` returned that verdict as its own.** `cmd_gw` ended
  with a bare `python3 scripts/peers.py`, so the peer probe's status became
  the script's — and `role.sh` documents `1` as "join ran but did not reach
  re". `gw` never joins. On any box that is not sharing a segment with
  `192.168.1.202`, which is every development box, it printed its whole report
  and then reported a failed join; under `set -e` a `peers.py` that refuses
  `hub.yaml` outright did the same before the payload was printed. The
  reachability answer is in the JSON, where a reader can act on it; the exit
  status is `role.sh`'s own again, and a probe that did not pass is one extra
  line naming what happened.

A report also has to survive the line that warns about it. Without `--host`,
`peers.py` warns on stderr that it is about to probe `production.host` from
`hub.yaml` unless something interactive is on stdin — and it asked
`sys.stdin.isatty()`, which stdin cannot always answer. `xh peers 0<&-`, or any
service manager that closes the descriptor rather than pointing it at
`/dev/null`, leaves `sys.stdin` as `None`; a stream closed under the process
raises. Either one was a traceback out of the branch written for exactly those
callers, before anything was probed. All of them now read as headless: warn,
and produce the report.

### A refused value is not a quieter run

`xh devices` had the same confusion one layer down, and its own epilog is what
makes it a wrong answer rather than a missing one: `0` there reads "a device
list was built (it may be empty when the LAN is unreachable)". All three of its
value-taking flags land in the request — two halves of the authority and a path
segment — and all three were refused by *returning a default*, so the command
ran on something other than what was typed:

- **`--host`** went through `_safe_host()`, which refuses by returning `""`.
  `fetch_topo` then skipped the GET, and `_cli` printed an empty list and
  exited 0 — so `xh devices --host http://192.168.1.202/` (or
  `192.168.1.202@evil.example`, or a value with a path, a query or a space) was
  indistinguishable from a gateway with nothing on it. `scripts/peers.py` and
  `mesh/meshctl.py` answer exit 2 for that same spelling from that same flag
  before any lookup, and `scripts/lan.sh` already spends twenty lines making a
  `--host` with no value one; this was the third reader of a host out of argv
  and the only one that answered quietly.
- **`--stok`** was dropped by `_clean_stok()` and `resolve_stok` walked on to
  `XQ_STOK` and `identity/incoming/xq_stok`, so the request went out under a
  *different* session token than the one on the command line. Overriding the
  stored token is the only reason to pass the flag, and this was the one input
  where passing it could silently do the opposite.
- **`--timeout`** fell back to 2.0s for `abc`, for `nan`, for `1e400` and for
  `0`. `lan/miio_scan.py` `_timeout()` already states the rule: the value was
  typed, so a silent substitution runs for a length nobody asked for.

All three are argparse types now, so a refused value is exit 2 with nothing
queried and no substitution — and `--host` keeps the `host:port` form, which is
legal here and nowhere else because this is the one reader whose target is a
full HTTP authority. `_clamp_timeout()` is unchanged: falling back is the right
reading for `refresh(timeout=...)`, where the value is a caller's default
rather than something somebody typed.

That closed the value out of argv. The *same* value reaches the *same* URL
builder from `hub.yaml` whenever `--host` is absent, which is the ordinary
invocation, and that copy stayed on the old reading: `_production_host()` handed
`production.host` to `_safe_host()`, `_safe_host()` refused it by returning
`""`, `fetch_topo` skipped the GET, `fetch_cap_devicelist` skipped its own, and
`xh devices` printed `{"count": 0, "devices": []}` and exited 0. So with
`production.host: "192.168.1.202@evil.example"` in `hub.yaml`, `xh peers` said
exit 2 and named the key, `python3 -m mesh.meshctl detect` said exit 2 and named
the key, `xh status` printed `skipped (production.host is not a hostname or IP
address)`, `xh lan discover` printed `not probing production.host: ...`, `xh
role sync` recorded `bad_host_not_probed` — and `xh devices` reported the
gateway as having no devices on it. `config_host()` now answers for that key by
name, and the CLI exits 2 without querying anything; `--host` remains the
documented way past it. `--offline` is untouched, because that path never
resolves a host at all and an inventory-only list is exactly what the flag
promises. `refresh()` is untouched too, and deliberately: `luci_shim` calls it
on a request thread inside `except Exception`, and a `SystemExit` is not one —
degrading to the stored list is right for a request, and the exit code is the
CLI's answer to give.

`cmd_gw` also read the DID with `DID="$(xh_dinfo_did ...)"` and dropped the
status, which is the shape `scripts/miio_bind_local.sh` and
`scripts/activate-identity.sh` both check for on the same helper: a read that
failed after parsing looked exactly like a `dinfo.json` with no DID in it, and
this command reports no DID as `state: unbind` — the report the gates on the
box would disagree with. Under `set -e` it was worse, because the failing
substitution aborted `cmd_gw` before its first line and the report vanished
entirely.

The production pair that same report *names* was the other half of that
disagreement, and it reached past one command. `xh_prod_did` and
`xh_prod_host` in `scripts/lib.sh` were `xh_py production.did 100000001` and
`xh_py production.host 192.168.1.202`, and `hubconf.get()` honours the caller
default only for an **absent** key — so `production.did:` written with no
value, which is what a hand edit that removes the number and leaves the key
produces, came back as the empty string. Empty is not the documented default
here; it is "there is no production DID", and for this key that is the one
answer that must never be inferred. Every reader that *acts* on it says so
already: `identity_store._hub_get` falls back because "an unset value here
would disable `refuse_if_production`", `refuse_target()` in `scripts/up.sh`
falls back for the role-policy the router init reads, and `load_policy()` in
`scripts/gw_runlevel.local` falls back on the router itself, on the grounds
that a key present but empty is a policy that forgot to name the production
DID rather than one that permits it. So one blank line had `xh role gw` print
its `production:` line with both halves missing, and
`scripts/ingest-identity.sh` refuse with `refusing production DID` and nothing
after it — one line away from a `state:` verdict that reaches `identity_store`
and went on refusing 100000001. `luci/luci_shim.py` reported that same empty
pair on `api/xqsystem/miio_ot` and `/api/state`, where the identity panel
prints the DID as the one this box refuses by default, and
`_has_cap_ip_row()` carried its own inline `or "192.168.1.202"` and so kept
looking for the CAP at an address the module had just reported as absent. All
three now read the pair through
`identity_store.production_did()` / `production_host()` or its shell twin, so
the identity named is the identity refused.

Those helpers name a host; they do not dial one, and that is why the split is
not a single fallback everywhere. `scripts/status.sh` and `scripts/lan-ip.sh`
read `production.host` from the key and put it through `xh_host`, and
`scripts/peers.py`, `mesh/meshctl.py`, `lib/device_list.py` and
`lib/mesh_role.py` each refuse a blank one by name — a host nobody wrote must
not be probed on the strength of a fallback, which is the same reading that
makes a refused host a skipped probe above rather than a probe of
`192.168.1.202`. The read's exit status survives the fallback too, so a caller
under `set -e` still aborts on a `python3` that could not answer instead of
quietly taking the built-in value.

`local.priority` was the same disagreement with no key read at all. The number
is what the native election compares — `gw_runlevel.local` says "higher
`ro.sys.priority` wins (primary=192, local=160 → backup)" — and
`lan/mdns_advertise.py` `txt_rdata()` publishes whatever `hub.yaml` says as the
`version=` value in the `_miot-central` TXT record, with `platform.conf`
carrying the same value as `ro.sys.priority` for the container init. The two
places that *report* it wrote it out as a literal instead: `scripts/peers.py`
put `"priority_local": "160.0.0"` and `"election": "local stays backup if it
ever joins (160 < 192)"` in its JSON, and `scripts/role.sh gw` opened with
`intended: secondary (priority 160 < production 192)` one screen above that
same JSON. So `local.priority: 200.0.0` had both halves of one command assert
that this box loses an election its own advertisement would win. Both now read
the key — report-only, through `xh_hub_named` on the shell side, with the
control-character strip and 128-character clamp `_txt_value()` applies before
the value reaches the wire — and the `election` sentence is derived from the
two numbers it names rather than written out, because the whole reason to read
the key is that the claim stops being true when the key changes. An absent or
blank key stays `160.0.0`, which is what the advertiser falls back to and what
the checked-in file carries; a value that is not a dotted run of ascii decimal
fields is reported as one this command will not rank, rather than folded onto a
number nobody wrote.

The MiWiFi hostname was the same shape in the one command that hands you a way
to check it. `xh lan status` closed its `MiWiFi-{HW}-srv` paragraph with
`verify: dns-sd -G v4 MiWiFi-RD08-srv.local`, written out, and that name is not
the script's to state: `lan/mdns_advertise.py` `miwifi_hostname()` is what
publishes the A record, and it takes `$MIWIFI_HOSTNAME` first, then `hub.yaml`
`lan_plane.miwifi_hostname`, then the hardware token of the identity model
(`xiaomi.router.rp03` → `MiWiFi-RP03-srv`). So `lan_plane.miwifi_hostname:
MiWiFi-LIVINGROOM-srv` — the key `hub.yaml` documents as "override" one line
under the gate that same paragraph tells you to flip — had the only command that
names the record hand you a query for a name this box does not answer for, and
`dns-sd` returning nothing while the advertiser is publishing normally reads as
the gate having failed to arm. The advertiser's own idle line already logs the
label it would publish; only the report disagreed with it. `xh lan status` now
asks that module through `xh_local_miwifi_hostname`, the twin of
`xh_local_mdns_instance` added for the `_miot-central` instance in `xh status`
and for the same reason: the label grammar — the `.local` strip, dots to dashes
so an override cannot graft extra labels on, the charset, the hardware token —
stays in the module that publishes it and is not reimplemented in shell. A tree
that cannot answer is reported as an unknown name rather than ending a run whose
remaining sections are the container and listener state. The documented
`MiWiFi-RD08-srv` is still what an unconfigured key and an RD08 identity
produce; stating it unconditionally was the defect.

`xh devices` had the same split inside one module. `coalesce_ap_pairs()` joins
the topo row for a gateway — which `topo_graph` reports as an address with no
DID — with the inventory row for the same box, which carries the DID and no
address. Its last resort, the one the CAP itself needs, compared against the
literal `192.168.1.202` and the literal hardware token `rd08`, while the topo
row it was pairing came from whatever `config_host()` resolved out of
`production.host`, and `hub.yaml` carries the CAP's model right beside that key
as `production.model` — with no reader anywhere in the repo. So
`production.host: 192.168.1.5` had this command query `.5`, receive both halves
of that gateway, then look for a leftover at `.202`: one gateway on two rows,
one with no DID and one with no address, in the list the LuCI shim also serves
to the App. A `production.model: xiaomi.router.rp03` CAP never paired either, at
any address. Both keys are read now, and `--host` moves the address one as well,
because the row being paired came from that authority rather than from the file.
A blank `production.host` pairs nothing rather than falling back — the same
refusal `config_host()` gives it, since merging two rows on the strength of an
address nobody wrote asserts that a gateway this command will not query is the
one the inventory DID belongs to — and a `production.model` that is not a model
yields a token no row carries, which leaves the rows apart instead of merging
the wrong pair.

### A blank word is a word

Seven entrypoints refuse a stray argument, and every one of them decided
whether there *was* an argument with `case "${1:-}" in "") ;;`. That expansion
cannot tell a blank word from no word at all, so the work each guard exists to
stop still happened for `""` — the one spelling of "the value I meant to pass
is missing", which is what an unquoted-then-quoted variable, a `$1` forwarded
from a wrapper, or a shell loop over an empty list produces:

- **`xh lan probe ""` sent the hello to `127.0.0.1`** and reported the reply
  under a target nobody typed, because `target="${1:-127.0.0.1}"` read the
  blank as an absent argument. `python3 lan/miio_probe.py ""` answers `bad host
  ''` and exit 2, and that module's docstring says `scripts/lan.sh` "refuses
  the same targets one layer earlier".
- **`xh role sync ""` ran a real sync** — the `cab_meshd` TLS probe of
  `production.host` and a rewrite of the persisted role — `xh role gw ""` ended
  in the `peers.py` probe, and `xh role join ""` reached the join path.
  `lib/mesh_role.py` `parse_argv()` refuses all of it by name, down to a branch
  for the bare blank ("empty command"), so the two readers of one command line
  disagreed for exactly this spelling.
- **`xh up ""` wrote `data/local/role-policy` and composed the core three up**,
  `xh clean ""` did that and then took the LAN plane down, and `xh lan stop ""`
  took it down on its own.
- **`xh status ""` ran the full status**, including the production geek probe —
  the only section of that command allowed to leave the box, and the thing the
  note above its guard says help must never reach.
- **`scripts/luci-shim.sh start ""` and `scripts/identity-panel.sh start ""`
  composed the shim up**, while `xh luci start ""` and `xh identity start ""`
  are usage errors one layer above.

All seven count their arguments now, which is what `scripts/lan-ip.sh` already
did (`[ $# -gt 1 ]`, added for this same guard and pointing at `argless` in
`scripts/lan.sh` for the reason) and what `xh devices` already did one flag at a
time, where an empty `--host`/`--stok`/`--timeout` has been a usage error since
the section above. Nothing else narrows: an absent argument still means the
documented default, and `-h`/`--help`/`help` still answer first, in plain shell,
before any docker or python call.

Those guards read the words *after* a subcommand. Two slots that hold a value
were still spelled as a default, and read a blank word the same way:

- **`scripts/luci-shim.sh ""` and `scripts/identity-panel.sh ""` composed the
  shim up**, because the subcommand slot itself was `sub="${1:-start}"` — the
  same work `start ""` is refused for one line below, out of the same argv and
  in the same script. `xh luci ""` and `xh identity ""` did it for a second
  reason on top: the dispatcher forwarded `"${1:-start}"`, so the blank word was
  rewritten into `start` before either script could see it. Both slots count
  now, the dispatcher forwards `"$@"`, and a *missing* subcommand still means
  `start`. `scripts/role.sh` reads its own slot this way already, for the case
  where `role.sh ""` ran `show`.
- **`gw_runlevel.local -s ""` applied a role** — sticky bits across the whole
  perp tree, a `perphup`, and `gw_role` rewritten, reported as exit 0 — because
  `""` sat beside `auto` in `start_level`. `-s` with no operand at all was
  already the usage error; a blank operand is one too, the way
  `scripts/ingest-identity.sh` and `scripts/miio_bind_local.sh` refuse a blank
  `--host`/`--uid`, and `-s bogus` keeps its own exit 1.

## A sidecar that cannot start is not a safe sidecar

`XIAOMIHUB_LIB` is read at import by six modules, and three of them read it in
a way that turned a wrong value into a `ModuleNotFoundError` before any of
their own code ran. Under compose that is a container crash-looping on a
traceback, which is the one outcome none of the guards above can do anything
about.

`lan/miio_lan.py`, `lan/miio_scan.py` and `lan/miio_probe.py` already kept the
module's own `ROOT/lib` on the path behind the environment value, with the
comment saying why: *a stale value in the environment is not a bare
ImportError*. The other three did not.

- **`luci/luci_shim.py` and `lan/mdns_advertise.py` used the value alone.**
  `XIAOMIHUB_LIB=/work` — a slip for `/work/lib` — or a renamed volume, or a
  compose file edited without the mount, and neither module started.
  `lan/run.py` names this exact hazard in its docstring and imports
  `mdns_advertise` and `miio_lan` in one `try`, so the worker without the guard
  took down the worker with it: the whole LAN plane exited 1 rather than one
  unit degrading.
- **`ot/mock_ot.py` checked `is_dir()`, which is the right idea read off the
  wrong value.** `os.environ.get(name, default)` returns `""` for a set-but-
  blank variable, `Path("")` is `Path(".")`, and `is_dir()` is true for
  whatever the cwd happens to be — so `XIAOMIHUB_LIB=` put the cwd on
  `sys.path` and skipped the fallback the check exists to reach. This is the
  same "empty is not unset" reading that let a blank `LUCI_BIND` bind every
  interface, two sections up. A value that *is* a directory but not this one
  passed the check too, so the candidates are now tested for the module they
  have to supply.

- **`ot/mock_ot.py` accepted a bind address it could not bind.** `MOCK_OT_HOST`
  may name loopback as `127.0.0.0/8`, `localhost`, `::1` or `[::1]` — anything
  else needs `lan_plane.enabled` — but the listener took
  `socketserver.TCPServer`'s `AF_INET`, so the two IPv6 spellings answered
  "Address family for hostname not supported" and `serve_tcp()` turned that
  into `SystemExit(1)`. The one value in that list an operator is most likely
  to write by hand was the one that stopped the sidecar from starting at all.
  The family now follows the address, and `[::1]` is unbracketed first,
  because `bind()` takes an address rather than a URL.

`lib/test_entrypoint_lib_path.py` runs all six under each of those values with
`PYTHONPATH` scrubbed, since `scripts/test.sh` exports `PYTHONPATH=lib:ROOT`
and every one of these imports succeeds under it no matter what `sys.path` the
module builds for itself.

### The same variable's siblings

That test pins `XIAOMIHUB_ROOT=str(ROOT)` in every subprocess it starts, so it
could not see that `XIAOMIHUB_ROOT` itself — plus `IDENTITY_DIR`,
`EXTERNAL_DIR` and `PLATFORM_CONF` — were read the way `XIAOMIHUB_LIB` used to
be. All four are compose `environment:` values, which is where a blank comes
from: an env file written with a bare `NAME=`, or a `${VAR-}` where `${VAR:-}`
was meant.

- **Five modules derived `ROOT` from it.** `luci/luci_shim.py`,
  `lan/mdns_advertise.py`, `lan/miio_lan.py`, `lan/miio_scan.py` and
  `lan/miio_probe.py` all wrote `Path(os.environ.get("XIAOMIHUB_ROOT",
  Path(__file__).resolve().parents[1]))`, so `XIAOMIHUB_ROOT=` made `ROOT` the
  cwd. `ROOT / "lib"` was then a relative `lib`, which left the
  `XIAOMIHUB_LIB` fallback behind it pointing at nothing — the exact
  `ModuleNotFoundError` the section above exists to prevent, from any
  directory but the checkout.
- **Where the import survived it was worse than the crash.** From a cwd that
  happens to hold a `lib/`, `CURRENT`, `PLATFORM` and `inventory.json` moved
  there silently, so the `/identity` panel wrote an identity and the miio
  responder answered hellos out of a store nothing else reads.
- **`ot/mock_ot.py` has no `ROOT`, and only has the quiet version.**
  `IDENTITY_DIR=` put its whole store in the cwd, so the helper's `ntoken`
  persisted to a `dinfo.json`/`secrets.json` `miot_central` never reads while
  it kept reading `./identity/current`; `EXTERNAL_DIR=` put the two stub unix
  sockets there too.

`lib/mesh_role.py` `repo_root()` and `state_path()` already read their two
path variables as `(os.environ.get(name) or "").strip()`, and that is now the
reading in all seven — so a padded but usable path (`IDENTITY_DIR=`
`" /work/identity/current"`, out of a file or a paste) names the directory it
meant to, the same way `xh_offline` in `scripts/lib.sh` trims `XH_OFFLINE`.
`lib/test_entrypoint_env_paths.py` asserts both halves: the fallback, and that
no one of these paths can resolve inside the cwd.

### And the value that was refused rather than blank

`IDENTITY_DIR` has a second reader in the same module bodies, and it does not
fall back — it raises. `IdentityStore` pins its root at construction and
refuses one with a `..` component outright rather than collapsing it, which is
right: that is a traversal attempt, not a config value, and the store is the
one place a `..` in this variable must not reach. But
`luci/luci_shim.py`, `lan/miio_lan.py`, `lan/mdns_advertise.py` and
`ot/mock_ot.py` all build their store *in the module body*, so the refusal was
never a message an operator could read. It was `ValueError: identity store root
must not contain '..'` out of an import, before any of the module's own code
ran — under compose a container crash-looping on a traceback, and for the two
LAN workers the whole plane, because `lan/run.py` imports them in one `try`.

The reachable spelling is ordinary, and both halves of it are things people
write: `IDENTITY_DIR=/work/identity/../current` in a hand-edited compose file,
or a relative `../identity/current` from a wrapper that `cd`'d first. A NUL is
refused too but cannot arrive this way, since environment strings are
NUL-terminated.

`identity_store.usable_root()` is the same grammar without the raise. Each of
the four asks it and falls back to the in-repo default with one bounded line
naming the variable — the same directory a blank value already falls back to,
and the direction `_port()` and `_bind_host()` refuse towards for the two other
values `luci_shim` resolves at import. The store's own refusal is unchanged, so
an in-process caller that wants it as an error still constructs `IdentityStore`
directly; `lib/test_entrypoint_env_paths.py` asserts both that the four come up
and that the store still refuses the root they were handed.

## Non-goals

- No Xiaomi cloud calls.
- No active probing or configuration of the production gateway
  (`192.168.1.202`) beyond explicit read-only commands (`xh detect`,
  `xh peers`).
- No mesh join unless `lan_plane.cab_meshd_join` is flipped by hand.

## License / 许可协议

Copyright (c) 2026 elvin-li. All rights reserved.

本项目为 **源码公开・仅限个人非商用原样自用**（Source-Available, Personal Non-Commercial, No-Derivatives），**并非开源软件**。未经著作权人书面许可，禁止复制代码、修改衍生、再分发、发布第三方镜像/加载项仓库或用于任何商业用途（含硬件预装与收费代装）。完整条款见 [LICENSE](LICENSE)。
