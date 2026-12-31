# Wi-Fi / Ethernet device state as geek triggers

How the official central learns that a LAN (miIO) device changed, and what the native hub does
instead. Sources: the official `appmsg_service` v1.6.1 (`AppMsg.js`, `LanGWClient.js`, lifted
pseudo-JS) and `lan_service` v2.1.3 (`Lan.js`, lifted from `usr/bin/lan_service` of the central
firmware image with the QuickJS reading tools). Nothing below was copied into the native code.

## Official mechanism: device push after a miIO subscription

1. **Engine to appMsg.** The first listener of a device parameter makes autoLocal call
   `local/appMsg/addListener {did, siid, piid|eiid, type}` (ENGINE_SPEC §5.2).
2. **appMsg to lan.** `AppMsg.addListener` looks up the device's `connect_type`; for the LAN
   gateway types (0 wifiOnly, 8 bleWifi, 12 wireline, 23 wireline2) it calls
   `LanGWClient.addListener` = `local/lan/addListener` with the same params. For every other type it
   only records the listener (those gateways push without being asked).
3. **lan service keeps devices alive.** `lan_service` sends the 32-byte miIO HELLO ("probe") to
   each known device on UDP `OT_PORT` (54321) every 10 s to 50 s (`KA_INTERVAL_MIN` 10000,
   `KA_INTERVAL_MAX` 50000, `FAST_PING_INTERVAL` 5000). Its socket is bound to an ephemeral port on
   each LAN interface. A device's HELLO reply carries a subscription status in bytes 16..29:
   `"MSUB"`, a 4-byte `subTs`, `"PUB"`, a `PUB_TYPE` (`NOT_SUBSCRIBED_AVAILABLE`,
   `SUBSCRIBED_AVAILABLE`, `SUBSCRIBED_UNAVAILABLE`, `NOT_SUBSCRIBED_UNAVAILABLE`) and a
   `SUPPORT_WILDCARD_SUB` flag (`LanClass.rawMsgHandler`).
4. **Subscribe.** When the device supports wildcard subscription and its `subTs` differs from the
   one the central holds, `LanDevice.subscribe` sends the encrypted miIO request
   `{"method":"miIO.sub","params":{"version":"2.0","did":<central did>,"update_ts":<now>,"sub_method":"."}}`
   (all properties and events). Older ("Gen 1") firmware gets one `miIO.sub` per listened item with
   `sub_method` `prop.<siid>.<piid>` / `event.<siid>.<eiid>` (`version` "3.0" for `iid` items),
   and `miIO.unsub` when the last listener goes (`addSubscriptionGen1`, `#f`, `#g`).
5. **Push.** The subscribed device sends encrypted miIO messages to the central's UDP socket:
   `properties_changed`, `event_occured`, `properties_changed_v3`, `event_occurred_v3`, legacy
   `prop.<name>` / `event.<name>` / `props`. `LanClass.msgHandler` de-duplicates by id, replies
   `{code:0}` and broadcasts each item as `local/lan/devMsg` (with `noCache` when not subscribed).
6. **appMsg to engine.** `AppMsg` listens on `local/+/devMsg/#` (`deviceMessageHandler`) and
   republishes `properties_changed` items as `local/appMsg/notify/iot/<did>/property/<siid>.<piid>`
   `{...item, type:"property"}` and `event_occured` as `.../event/<siid>.<eiid>`
   `{...params, type:"event"}`; legacy `prop.*` messages go through the spec translator when the
   model has a translation. autoLocal's ParameterManager receives these.

So the official central does not poll at all, and the cloud plays no part. Checked:
`ot_service` and `central_service` contain no `devMsg`, `properties_changed` or `event_occured`
strings, and `bridge_service` only has `master/bridge/devMsg` for bridged sub-devices. The cloud OT
downlink (`local/ot/rpcDown/<method>`) carries methods addressed to the central's own DID. The MIPS
broker (`etc/mips/mosquitto.conf`) listens only on a unix socket and `localhost:8884`, so LAN
devices do not publish to it.

## What the native hub does

* **Nothing to translate.** The native process receives no device push for Wi-Fi devices.
  `cloud_ot` publishes `local/ot/rpcDown/<method>` for hub-addressed RPCs only, and no native
  component listens for miIO pushes from devices.
* **Subscribing without competing** (`lansub.rs`). See the next section.
* **Polling fallback** (`poll.rs`, runs inside the primary geek engine daemon):
  * Work list: the `(did, siid, piid)` property listeners of the loaded graphs
    (`ParameterManager::property_keys`), re-read every 2 s. With no listeners nothing is polled.
  * Only devices the appMsg router sends over miIO (connect types 0/8/12/23 with a private IP
    and a 32-hex token) are polled. Mesh, BLE, Zigbee, groups and unknown devices are skipped, and
    the device table is re-checked every 60 s.
  * One batched `get_properties` per device (up to 64 items per request), every 2 s ± 20 % (60 s watchdog while the device pushes)
    (`XH_LAN_POLL_SECS`, 2..=3600, `0` turns it off), with at most 16 devices
    (`XH_LAN_POLL_MAX_DEVICES`, 1..=256). Each read has a 3 s limit.
  * The first read only sets the baseline. After that the poller publishes
    `{did, siid, piid, value, type:"property", origin:"lanPoll"}` on
    `local/appMsg/notify/iot/<did>`, but only when the value changed. A per-property error code
    keeps the last value.
  * Offline devices back off to 20 s, 40 s, 80 s and so on, capped at 300 s (all ± 20 %). The
    first successful read resets the period.
  * Legacy miIO firmware (no MIoT spec) answers `get_properties` with the result
    `"unknown_method"`. The miIO client now turns that into error `-32601` ("Method not found",
    the code current firmware returns). The poller logs the device once and re-checks it every
    30 min. Legacy `prop.*` values have no `siid`/`piid` without the official translator tables,
    so they cannot trigger graphs.
  * Events (`eiid` listeners) cannot be polled and are not covered.
  * Role fence: the poller starts only in the fenced primary geek daemon, re-checks the fence
    every round, and stops when the daemon ends.

Limits compared with the official push: about 2 s latency while polling, short pulses between two reads are
missed, events are not covered, and legacy devices are not covered.

## Real-device check (read-only)

`roborock.vacuum.s5` (fw `3.5.8_002034`, `connect_type` 0). Only `miIO.info`, `get_status` and
`get_properties` were sent (a one-off read-only probe, not kept in the tree):

* `miIO.info` answered (`model`, `fw_ver`, `hw_ver`) and `get_status` answered
  (`state=8` charging, `battery=100`, `fan_power=103`, `in_cleaning=0`).
* `get_properties [{siid:2,piid:1}]` answered with the result `"unknown_method"`, which the
  client now reports as error `-32601`. The poller classified the device as legacy and set the next
  read to 30 min later.
* Found during the check: the device does not answer request ids it answered shortly before. The
  client counter used to start at 1 in every process, so the first requests after a restart went
  unanswered and looked like "device offline". Ids now start from a clock-derived point in
  1..=9999. Two runs a few seconds apart then answered every request.

## Subscribing without competing

Evidence from `lan_service` v2.1.3 (`Lan.js`, `LanClass.rawMsgHandler`, `LanDevice.subscribe`,
`LanDevice.onDelete`, class constants):

* `PUB_TYPE = {SUBSCRIBED_AVAILABLE: 0, NOT_SUBSCRIBED_AVAILABLE: 1, SUBSCRIBED_UNAVAILABLE: 4,
  NOT_SUBSCRIBED_UNAVAILABLE: 5}`, `SUPPORT_WILDCARD_SUB = 254`, HELLO reply length 32.
* The device holds ONE subscription: the HELLO reply carries a single `update_ts` (bytes 20..24).
* The official central calls `subscribe()` whenever the device supports wildcard subscription,
  the state is 0, 1 or 4, and the device's `update_ts` differs from its own `subTs`. It sets
  `update_ts = Date.now()/1000` (its own wall clock).
* A wildcard `miIO.unsub` exists (`LanDevice.#m`) but nothing calls it; on demotion the official
  central only stops (`deinit` -> `onDelete` clears timers). A returning primary takes the device
  back on its next HELLO (every 10-50 s) because the `update_ts` differs.
* Pushes are acknowledged with `{id, result:{code:0}}` (`properties_changed_v3`: one
  `{did, iid, code:0}` per item) and de-duplicated by id.

So two centrals that both followed the official rule would take the device from each other on
every HELLO. The native hub follows a stricter rule:

| state | native hub |
|---|---|
| secondary (normal) | never subscribes (the geek engine does not run) |
| primary < hold-off (90 s, `XH_LAN_SUB_HOLD_SECS`) | HELLO only; listened properties polled every 2 s |
| device `update_ts` newer than the start of our primary term | another central is alive: never take it, keep polling |
| device `update_ts` older (stale) or none | subscribe once (`did` = hub did, `update_ts` = now) |
| our subscription replaced by someone | let go for the rest of the term, back to polling |
| pushing device changed without a push (60 s watchdog read) | let go, back to polling |
| role/epoch lost, engine stop | stop at once, no `miIO.unsub` (as official) |

Devices without `MSUB` in their HELLO (Gen 1 / legacy firmware such as the `roborock.vacuum.s5`
checked read-only on 2026-12-30: no `MSUB`) are never subscribed and stay polled.
`properties_changed_v3` / `event_occurred_v3` are acknowledged but not translated yet (their
`iid` items need the spec mapping).
