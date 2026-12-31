//! Async runtime around the synchronous [`Engine`]: device operation tasks, the timer driver,
//! the async API surface and the primary-only daemon fed from the local bus.
//!
//! One `std::sync::Mutex<Engine>` serialises everything, like the single QuickJS thread of the
//! official service. The lock is never held across an `.await`; device I/O runs in spawned
//! tasks that re-enter the engine through [`GeekEngine::with`] when the reply arrives.
//!
//! [`current`] returns the running engine to the Geek UI central link, which routes its graph,
//! variable and log APIs to the async methods below.

use super::api::{ApiError, ApiResult};
use super::clock::{Clock, SystemClock};
use super::device::{DeviceIo, UnavailableDeviceIo, RPC_TIMEOUT};
use super::engine::{DeviceRequest, Engine, EngineParts};
use super::holiday::{run_holiday_sync, HolidayManager, SyncTimings};
use super::hotkv::HotKv;
use super::logger::RuleLogger;
use super::node::NodeError;
use super::storage::Storage;
use crate::bus::MipsBus;
use crate::primary::appmsg::lansub::{run_lan_subscriber, LanPushState, LanSubscriber, SubConfig};
use crate::primary::appmsg::poll::{run_lan_poller_shared, PollConfig};
use crate::cloud_ot::rpc::CloudRpc;
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::HubStore;
use anyhow::Result;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// Topic filter of device property reports on the native bus.
pub const NOTIFY_FILTER: &str = "local/appMsg/notify/iot/#";
/// Longest sleep of the driver (also the timezone/DST check period, official 10 s).
pub const MAX_IDLE: Duration = Duration::from_secs(10);
/// Role fence re-check period.
const FENCE_CHECK: Duration = Duration::from_secs(5);

/// Engine plus its device backend and timer wake-up.
pub struct GeekEngine {
    core: Mutex<Engine>,
    dev: Arc<dyn DeviceIo>,
    wake: Notify,
    stopped: AtomicBool,
    fence: RwLock<Option<(Arc<HubRoleState>, u64)>>,
}

impl GeekEngine {
    /// Wrap an engine. Call [`GeekEngine::startup`] before serving requests.
    pub fn new(engine: Engine, dev: Arc<dyn DeviceIo>) -> Arc<Self> {
        Arc::new(Self {
            core: Mutex::new(engine),
            dev,
            wake: Notify::new(),
            stopped: AtomicBool::new(false),
            fence: RwLock::new(None),
        })
    }

    fn set_fence(&self, fence: Option<(Arc<HubRoleState>, u64)>) {
        *self.fence.write().unwrap_or_else(|e| e.into_inner()) = fence;
    }

    fn may_run(&self) -> bool {
        !self.stopped.load(Ordering::Acquire)
            && is_fenced_primary(&self.fence.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Stop all rule work before the primary role is handed away.
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.core.lock().unwrap_or_else(|e| e.into_inner()).cancel_all();
        self.wake.notify_waiters();
    }

    /// Run `f` on the engine under the lock, then start the device operations it queued and
    /// wake the timer driver.
    pub fn with<R>(self: &Arc<Self>, f: impl FnOnce(&mut Engine) -> R) -> R {
        self.with_wake(f, true)
    }

    /// [`GeekEngine::with`] for the driver itself, which must not wake itself up again.
    fn with_wake<R>(self: &Arc<Self>, f: impl FnOnce(&mut Engine) -> R, wake: bool) -> R {
        let (r, reqs) = {
            let mut g = self.core.lock().unwrap_or_else(|e| e.into_inner());
            let r = f(&mut g);
            (r, g.take_device_requests())
        };
        if self.may_run() {
            for req in reqs {
                self.spawn_device(req);
            }
        }
        if wake && self.may_run() {
            self.wake.notify_one();
        }
        r
    }

    fn spawn_device(self: &Arc<Self>, req: DeviceRequest) {
        if !self.may_run() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            let r = Err(NodeError::with_code(-10001, "No async runtime for device I/O"));
            let me = Arc::clone(self);
            me.with(|e| e.complete_device(&req, r));
            return;
        };
        let me = Arc::clone(self);
        handle.spawn(async move {
            if !me.may_run() {
                return;
            }
            let call = me.dev.call(req.op.clone());
            let res = match tokio::time::timeout(RPC_TIMEOUT + Duration::from_secs(1), call).await {
                Ok(r) => r,
                Err(_) => Err(NodeError::with_code(-10006, "Timeout: api call")),
            };
            if me.may_run() {
                me.with(|e| e.complete_device(&req, res));
            }
        });
    }

    /// Official startup sequence (blocking file I/O runs off the async workers).
    pub async fn startup(self: &Arc<Self>, home_id: String) {
        let me = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || me.with(|e| e.startup(&home_id))).await;
    }

    async fn api(self: &Arc<Self>, f: impl FnOnce(&mut Engine) -> ApiResult + Send + 'static) -> ApiResult {
        let me = Arc::clone(self);
        tokio::task::spawn_blocking(move || me.with(f))
            .await
            .unwrap_or_else(|_| Err(ApiError::internal("engine task failed")))
    }

    // ------------------------------------------------------------------ async API

    /// `setGraph`.
    pub async fn set_graph(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_set_graph(&params)).await
    }

    /// `getGraph`.
    pub async fn get_graph(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_get_graph(&params)).await
    }

    /// `deleteGraph`.
    pub async fn delete_graph(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_delete_graph(&params)).await
    }

    /// `changeGraphConfig`.
    pub async fn change_graph_config(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_change_graph_config(&params)).await
    }

    /// `getGraphList`.
    pub async fn get_graph_list(self: &Arc<Self>) -> ApiResult {
        self.api(|e| e.api_get_graph_list()).await
    }

    /// `getNodeVersion`.
    pub async fn get_node_version(self: &Arc<Self>) -> ApiResult {
        self.api(|e| e.api_get_node_version()).await
    }

    /// `getLogPath`.
    pub async fn get_log_path(self: &Arc<Self>) -> ApiResult {
        self.api(|e| e.api_get_log_path()).await
    }

    /// `getLog {num}`.
    pub async fn get_log(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_get_log(&params)).await
    }

    /// `getVarScopeList`.
    pub async fn get_var_scope_list(self: &Arc<Self>) -> ApiResult {
        self.api(|e| e.api_get_var_scope_list()).await
    }

    /// `getVarList`.
    pub async fn get_var_list(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_get_var_list(&params)).await
    }

    /// `createVar`.
    pub async fn create_var(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_create_var(&params)).await
    }

    /// `deleteVar`.
    pub async fn delete_var(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_delete_var(&params)).await
    }

    /// `setVarConfig`.
    pub async fn set_var_config(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_set_var_config(&params)).await
    }

    /// `getVarConfig`.
    pub async fn get_var_config(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_get_var_config(&params)).await
    }

    /// `setVarValue`.
    pub async fn set_var_value(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_set_var_value(&params)).await
    }

    /// `getVarValue`.
    pub async fn get_var_value(self: &Arc<Self>, params: Value) -> ApiResult {
        self.api(move |e| e.api_get_var_value(&params)).await
    }

    /// `(did, siid, piid)` the loaded graphs listen to (the LAN poller's work list). Does not
    /// wake the timer driver.
    pub fn listened_properties(&self) -> Vec<(String, u32, u32)> {
        self.core.lock().unwrap_or_else(|e| e.into_inner()).params().property_keys()
    }

    /// Devices the loaded graphs listen to (properties or events): the LAN subscriber's work list.
    pub fn listened_devices(&self) -> Vec<String> {
        self.core.lock().unwrap_or_else(|e| e.into_inner()).params().device_ids()
    }

    /// Route an appMsg notification payload (`{did,siid,piid,value}` or an event) to listeners.
    pub fn notify(self: &Arc<Self>, payload: &Value) -> bool {
        self.with(|e| e.on_device_notification(payload))
    }

    // ------------------------------------------------------------------ timer driver

    /// Timer / backup / timezone driver. Returns when `cancel` fires (after a final flush).
    pub async fn run_driver(self: Arc<Self>, cancel: CancellationToken) {
        let mut last_tz_check = std::time::Instant::now();
        loop {
            let wait = {
                let g = self.core.lock().unwrap_or_else(|e| e.into_inner());
                g.next_wake_ms().map_or(MAX_IDLE, Duration::from_millis).min(MAX_IDLE)
            };
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
            let check_tz = last_tz_check.elapsed() >= MAX_IDLE;
            if check_tz {
                last_tz_check = std::time::Instant::now();
            }
            let pending = self.with_wake(
                |e| {
                    e.fire_due();
                    if check_tz {
                        e.check_time_change();
                    }
                    if e.backup_due_in_ms() == Some(0) {
                        Some((e.take_pending_backup(), e.kv.clone()))
                    } else {
                        None
                    }
                },
                false,
            );
            if let Some((p, Some(kv))) = pending {
                let _ = tokio::task::spawn_blocking(move || p.write(&*kv)).await;
            }
        }
        let me = Arc::clone(&self);
        let _ = tokio::task::spawn_blocking(move || me.with(|e| e.flush_backups())).await;
    }
}

// ---------------------------------------------------------------------- process-wide slots

static CURRENT: RwLock<Option<Arc<GeekEngine>>> = RwLock::new(None);
static DEVICE_IO: RwLock<Option<Arc<dyn DeviceIo>>> = RwLock::new(None);

/// The engine of this process while it is primary (for the central-link handlers).
pub fn current() -> Option<Arc<GeekEngine>> {
    CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone()
}

fn set_current(e: Option<Arc<GeekEngine>>) {
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = e;
}

/// Install the device backend the daemon uses (called once from `main`, before the primary
/// role can start). Without it device nodes fail with `Device IO unavailable`.
pub fn install_device_io(io: Arc<dyn DeviceIo>) {
    *DEVICE_IO.write().unwrap_or_else(|e| e.into_inner()) = Some(io);
}

fn device_io() -> Arc<dyn DeviceIo> {
    DEVICE_IO.read().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_else(|| Arc::new(UnavailableDeviceIo))
}

/// What the hub knows about its home (`local/basegw_state.json`, written by the base gateway
/// service): the official `BaseGWClient` `did`, `homeId` and `homeLocation`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HomeInfo {
    /// The hub's own device id (empty when unknown).
    pub did: String,
    /// Home id (empty when unknown).
    pub home_id: String,
    /// `(longitude, latitude)` of the home.
    pub location: Option<(f64, f64)>,
}

impl HomeInfo {
    /// Read `<data_dir>/local/basegw_state.json`; a missing or unreadable file gives the empty info.
    pub fn read(data_dir: &std::path::Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(data_dir.join("local/basegw_state.json")) else {
            return Self::default();
        };
        let Ok(v) = serde_json::from_str::<Value>(&raw) else { return Self::default() };
        let text = |k: &str| match v.get(k) {
            Some(Value::String(s)) => s.trim().to_string(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        };
        let location = match (v.get("homeLongitude").and_then(Value::as_f64), v.get("homeLatitude").and_then(Value::as_f64)) {
            (Some(lon), Some(lat)) => Some((lon, lat)),
            _ => None,
        };
        Self { did: text("did"), home_id: text("homeid"), location }
    }

    /// Official `getHomeLocation` result `{longitude, latitude}`; `{}` while the hub does not know
    /// its home location (official throws `Home location is not available`; the UI never asks).
    pub fn location_json(&self) -> Value {
        match self.location {
            Some((longitude, latitude)) => serde_json::json!({"longitude": longitude, "latitude": latitude}),
            None => serde_json::json!({}),
        }
    }
}

/// Rule log directory below the data dir.
pub fn log_dir(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("local/autoLocal/log")
}

fn is_fenced_primary(fence: &Option<(Arc<HubRoleState>, u64)>) -> bool {
    match fence {
        Some((rs, ep)) => rs.get() == ROLE_PRIMARY && rs.epoch() == *ep,
        None => true,
    }
}

/// Primary-only geek engine daemon. Started next to `run_automation_daemon_fenced` with the same
/// role/epoch fence: it loads graphs, consumes `local/appMsg/notify/iot/#` and drives timers,
/// and ends (cancelling every timer) as soon as the fence is lost.
pub async fn run_geek_engine_fenced(
    store: Arc<HubStore>,
    bus: Arc<MipsBus>,
    role_fence: Option<(Arc<HubRoleState>, u64)>,
    cancel: CancellationToken,
) -> Result<()> {
    if !is_fenced_primary(&role_fence) {
        return Ok(());
    }
    let data_dir = store.data_dir.clone();
    let logger = tokio::task::spawn_blocking({
        let d = log_dir(&data_dir);
        move || RuleLogger::open(&d)
    })
    .await?;
    let engine = Engine::new(EngineParts {
        clock: SystemClock::shared() as Arc<dyn Clock>,
        storage: Storage::for_data_dir(&data_dir),
        kv: Some(Arc::clone(&store) as Arc<dyn HotKv>),
        logger,
    });
    let geek = GeekEngine::new(engine, device_io());
    geek.set_fence(role_fence.clone());
    // Spec §1.2 step 4: the stored `config.jsonz` homeId must match the hub's home id (a mismatch
    // clears the autoLocal storage). Unknown home id (no base gateway state) skips the check.
    let home = tokio::task::spawn_blocking({
        let d = data_dir.clone();
        move || HomeInfo::read(&d)
    })
    .await?;
    geek.startup(home.home_id.clone()).await;
    if !is_fenced_primary(&role_fence) {
        geek.stop();
        return Ok(());
    }
    set_current(Some(Arc::clone(&geek)));
    let (mut iot_rx, iot_drops) = bus.subscribe_tracked(NOTIFY_FILTER, 1024);
    let (mut role_rx, _role_drops) = bus.subscribe_tracked("local/central/selfRoleChange", 64);
    let driver_tok = cancel.child_token();
    let driver = tokio::spawn(Arc::clone(&geek).run_driver(driver_tok.clone()));
    // Cloud holiday sync (spec §5.5): needs the cloud session flag of the role state.
    let holiday_task = role_fence.as_ref().map(|(rs, _)| {
        let rs = Arc::clone(rs);
        let mgr = Arc::new(HolidayManager::new(Storage::for_data_dir(&data_dir).root().join("holiday/settings.jsonz")));
        tokio::spawn(run_holiday_sync(
            mgr,
            CloudRpc::new(Arc::clone(&bus)),
            Arc::clone(&bus),
            move || rs.cloud_connected.load(std::sync::atomic::Ordering::Relaxed),
            SystemClock::shared() as Arc<dyn Clock>,
            SyncTimings::default(),
            driver_tok.child_token(),
        ))
    });
    // Wi-Fi / Ethernet devices do not push their state to the native hub; poll the properties
    // the graphs listen to so they can trigger (`appmsg::poll`, `XH_LAN_POLL_SECS=0` turns it off).
    // When this hub has held the primary role long enough, it also takes the LAN push
    // subscription of devices nobody else holds (`appmsg::lansub`, `XH_LAN_SUB_HOLD_SECS=0` off),
    // so their changes arrive at once; until then and for the rest, polling.
    let push_state = LanPushState::new();
    let sub_task = match (crate::primary::appmsg::router(), SubConfig::from_env()) {
        (Some(router), Some(cfg)) => {
            let did = crate::primary::appmsg::self_did().unwrap_or(0);
            match LanSubscriber::new(router, Arc::clone(&bus), Arc::clone(&push_state), cfg, did, std::net::Ipv4Addr::UNSPECIFIED).await {
                Ok(sub) => {
                    let g = Arc::clone(&geek);
                    Some(tokio::spawn(run_lan_subscriber(sub, move || g.listened_devices(), role_fence.clone(), driver_tok.child_token())))
                }
                Err(e) => {
                    tracing::warn!(error = %e, "LAN push subscriber not started");
                    None
                }
            }
        }
        _ => None,
    };
    let poll_task = match (crate::primary::appmsg::router(), PollConfig::from_env()) {
        (Some(router), Some(cfg)) => {
            let g = Arc::clone(&geek);
            Some(tokio::spawn(run_lan_poller_shared(
                router,
                Arc::clone(&bus),
                move || g.listened_properties(),
                role_fence.clone(),
                cfg,
                Some(Arc::clone(&push_state)),
                driver_tok.child_token(),
            )))
        }
        _ => None,
    };
    tracing::info!(graphs = geek.with(|e| e.graph_ids().len()), "geek graph engine armed");

    let mut fence_tick = tokio::time::interval(FENCE_CHECK);
    let mut last_drops = 0u64;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = fence_tick.tick() => {
                if !is_fenced_primary(&role_fence) {
                    break;
                }
            }
            Some(_) = role_rx.recv() => {
                if !is_fenced_primary(&role_fence) {
                    break;
                }
            }
            Some(msg) = iot_rx.recv() => {
                let d = iot_drops.load(std::sync::atomic::Ordering::Relaxed);
                if d > last_drops {
                    tracing::warn!(dropped = d - last_drops, "geek engine lagged on IoT notifications; triggers lost");
                    last_drops = d;
                }
                if let Ok(v) = serde_json::from_slice::<Value>(&msg.payload) {
                    geek.notify(&v);
                }
            }
        }
    }
    geek.stop();
    set_current(None);
    driver_tok.cancel();
    let _ = driver.await;
    if let Some(t) = holiday_task {
        let _ = t.await;
    }
    if let Some(t) = sub_task {
        let _ = t.await;
    }
    if let Some(t) = poll_task {
        let _ = t.await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::clock::FixedClock;
    use super::super::device::{DeviceFuture, DeviceOp, MockDeviceIo};
    use std::sync::atomic::AtomicUsize;
    use super::super::hotkv::MemKv;
    use super::super::harness::{node, T0_MS, UTC8_MS};
    use super::*;
    use serde_json::json;

    /// The published engine slot is process-wide, so tests that run the daemon take turns.
    static DAEMON_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn make() -> (Arc<GeekEngine>, Arc<FixedClock>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("geek-rt-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        let clock = FixedClock::new(T0_MS, UTC8_MS);
        let engine = Engine::new(EngineParts {
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
            storage: Storage::new(dir.join("al")),
            kv: Some(MemKv::shared() as Arc<dyn HotKv>),
            logger: RuleLogger::open(&dir.join("log")),
        });
        (GeekEngine::new(engine, MockDeviceIo::shared()), clock, dir)
    }

    struct DelayedIo {
        calls: AtomicUsize,
        release: Arc<Notify>,
    }

    impl DeviceIo for DelayedIo {
        fn call(&self, _op: DeviceOp) -> DeviceFuture {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let release = Arc::clone(&self.release);
            Box::pin(async move {
                release.notified().await;
                Ok(json!({"result":[{"code":0}]}))
            })
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stop_drops_a_late_device_reply_and_its_followup_chain() {
        let dir = std::env::temp_dir().join(format!("geek-stop-{}", std::process::id()));
        let clock = FixedClock::new(T0_MS, UTC8_MS);
        let io = Arc::new(DelayedIo { calls: AtomicUsize::new(0), release: Arc::new(Notify::new()) });
        let engine = Engine::new(EngineParts {
            clock: clock as Arc<dyn Clock>,
            storage: Storage::new(dir.join("al")),
            kv: Some(MemKv::shared() as Arc<dyn HotKv>),
            logger: RuleLogger::open(&dir.join("log")),
        });
        let g = GeekEngine::new(engine, Arc::clone(&io) as Arc<dyn DeviceIo>);
        g.startup(String::new()).await;
        g.set_graph(json!({"id":"g","cfg":{"id":"g","enable":true,"uiType":"t"},"nodes":[
            node("load","onLoad",json!({}),json!({}),json!({"output":["o1.trigger"]})),
            node("o1","deviceOutput",json!({"did":"d1","siid":2,"piid":1,"value":true}),json!({"trigger":null}),json!({"output":["o2.trigger"]})),
            node("o2","deviceOutput",json!({"did":"d2","siid":2,"piid":1,"value":true}),json!({"trigger":null}),json!({"output":[]}))
        ]})).await.unwrap();
        for _ in 0..100 {
            if io.calls.load(Ordering::SeqCst) == 1 { break; }
            tokio::task::yield_now().await;
        }
        assert_eq!(io.calls.load(Ordering::SeqCst), 1, "first device call never started");
        g.stop();
        io.release.notify_waiters();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(io.calls.load(Ordering::SeqCst), 1, "late reply started a second device call");
        assert!(g.with(|e| e.graph_ids().is_empty()), "stopped engine kept live graphs");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn async_api_round_trip_and_error_codes() {
        let (g, _c, dir) = make();
        g.startup(String::new()).await;
        let graph = json!({"id":"g1","cfg":{"id":"g1","enable":true,"uiType":"t"},"nodes":[
            node("a","onLoad",json!({}),json!({}),json!({"output":["b.input"]})),
            node("b","nop",json!({}),json!({"input":null}),json!({}))]});
        assert_eq!(g.set_graph(graph.clone()).await.unwrap(), json!({}));
        assert_eq!(g.get_graph(json!({"id":"g1"})).await.unwrap()["nodes"].as_array().unwrap().len(), 2);
        assert_eq!(g.get_graph_list().await.unwrap().as_array().unwrap().len(), 1);
        assert_eq!(g.get_node_version().await.unwrap()["version"], "2.0.4");
        let e = g.set_graph(json!({"id": 5})).await.unwrap_err();
        assert_eq!((e.code, e.message.as_str()), (-10002, "Invalid id"));
        assert_eq!(e.to_json()["error"]["code"], -10002);
        let e = g.get_graph(json!({"id":"zz"})).await.unwrap_err();
        assert_eq!(e.code, -10004);
        g.create_var(json!({"scope":"global","id":"x","type":"number","value":1})).await.unwrap();
        assert_eq!(g.get_var_value(json!({"scope":"global","id":"x"})).await.unwrap(), json!({"value":1}));
        assert_eq!(g.get_var_scope_list().await.unwrap(), json!({"scopes":["global"]}));
        assert!(g.get_log(json!({"num":0})).await.unwrap().as_str().unwrap().contains("|r|g1|"));
        g.delete_graph(json!({"id":"g1"})).await.unwrap();
        assert_eq!(g.get_graph_list().await.unwrap(), json!([]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn driver_fires_zero_delay_timers_and_stops() {
        let (g, _c, dir) = make();
        g.startup(String::new()).await;
        let tok = CancellationToken::new();
        let drv = tokio::spawn(Arc::clone(&g).run_driver(tok.clone()));
        g.set_graph(json!({"id":"g1","cfg":{"id":"g1","enable":true,"uiType":"t"},"nodes":[
            node("c","condition",json!({}),json!({"trigger":null,"condition":null}),json!({"met":["x.input"],"unmet":["x.input"]})),
            node("x","nop",json!({}),json!({"input":null}),json!({}))]}))
        .await
        .unwrap();
        g.with(|e| e.set_state("g1", "c", "trigger", super::super::signal::Val::SIGNAL, 0));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(g.with(|e| e.timer_count()), 0, "the zero-delay timer fired");
        tok.cancel();
        let _ = drv.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn daemon_runs_only_while_fenced_primary() {
        let _g = DAEMON_LOCK.lock().await;
        let dir = std::env::temp_dir().join(format!("geek-daemon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(HubStore::open(&dir).unwrap());
        let bus = Arc::new(MipsBus::new());
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let epoch = role.epoch();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run_geek_engine_fenced(
            Arc::clone(&store),
            Arc::clone(&bus),
            Some((Arc::clone(&role), epoch)),
            cancel.clone(),
        ));
        let mut engine = None;
        for _ in 0..100 {
            engine = current();
            if engine.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let engine = engine.expect("engine armed while primary");
        // Graph files land below `<data_dir>/share/custom/autoLocal`, the same tree fileSync mirrors.
        engine
            .set_graph(json!({"id":"g1","cfg":{"id":"g1","enable":true,"uiType":"t"},"nodes":[
                node("o","onlyNTimes",json!({"n":1}),json!({"input":null,"zero":null}),json!({"output":[]}))]}))
            .await
            .unwrap();
        assert!(dir.join("share/custom/autoLocal/graphs/g1.jsonz").exists());
        // Bus traffic is consumed without complaint (nobody listens to this parameter).
        bus.publish("local/appMsg/notify/iot/d1", br#"{"did":"d1","siid":2,"piid":1,"value":true}"#.to_vec());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(engine.get_log(json!({"num":0})).await.unwrap().as_str().unwrap().contains("|r|g1|"));
        // Losing the role stops the daemon and unpublishes the engine.
        role.set(crate::secondary::ROLE_SECONDARY);
        bus.publish("local/central/selfRoleChange", b"{}".to_vec());
        tokio::time::timeout(Duration::from_secs(5), task).await.expect("daemon ends").unwrap().unwrap();
        assert!(current().is_none());
        assert_eq!(engine.with(|e| e.timer_count()), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn seed_home(dir: &std::path::Path, basegw: &str) {
        std::fs::create_dir_all(dir.join("local")).unwrap();
        std::fs::write(dir.join("local/basegw_state.json"), basegw).unwrap();
        let root = dir.join("share/custom/autoLocal");
        std::fs::create_dir_all(root.join("graphs")).unwrap();
        super::super::jsonz::save(&root.join("config.jsonz"), &json!({"homeId": "782"})).unwrap();
        super::super::jsonz::save(&root.join("graphs/g1.cfg"), &json!({"id":"g1","enable":false,"uiType":"t"})).unwrap();
        super::super::jsonz::save(&root.join("graphs/g1.jsonz"), &json!({"id":"g1","nodes":[]})).unwrap();
    }

    async fn run_daemon(dir: &std::path::Path, role: &Arc<HubRoleState>) -> (tokio::task::JoinHandle<Result<()>>, CancellationToken, Arc<MipsBus>) {
        let store = Arc::new(HubStore::open(dir).unwrap());
        let bus = Arc::new(MipsBus::new());
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run_geek_engine_fenced(store, Arc::clone(&bus), Some((Arc::clone(role), role.epoch())), cancel.clone()));
        for _ in 0..100 {
            if current().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (task, cancel, bus)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn startup_checks_the_home_id_of_the_base_gateway_state_and_syncs_holidays_when_connected() {
        // The engine slot is process-wide: serialise with the other daemon test.
        let _g = DAEMON_LOCK.lock().await;
        let base = std::env::temp_dir().join(format!("geek-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // Same home id: the stored graph files stay.
        let same = base.join("same");
        seed_home(&same, r#"{"did":"1","homeid":"782"}"#);
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let (task, cancel, bus) = run_daemon(&same, &role).await;
        assert!(same.join("share/custom/autoLocal/graphs/g1.cfg").exists());
        // Cloud connected: the holiday table is fetched through the bus and saved below the autoLocal root.
        let cloud = crate::cloud_ot::rpc::testing::fake_cloud(&bus, |req| {
            Some(json!({"id": req["id"], "result": {"freeday": ["20260101"], "workday": []}}))
        });
        role.cloud_connected.store(true, std::sync::atomic::Ordering::Relaxed);
        let file = same.join("share/custom/autoLocal/holiday/settings.jsonz");
        for _ in 0..400 {
            if file.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(file.exists(), "holiday table synced");
        assert!(super::super::jsonz::load(&file, "x").unwrap().as_object().is_some_and(|o| !o.is_empty()));
        cancel.cancel();
        task.await.unwrap().unwrap();
        cloud.abort();

        // Different home id: official clears the storage and writes the new config.
        let other = base.join("other");
        seed_home(&other, r#"{"did":"1","homeid":"999"}"#);
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let (task, cancel, _bus) = run_daemon(&other, &role).await;
        assert!(!other.join("share/custom/autoLocal/graphs/g1.cfg").exists());
        assert_eq!(
            super::super::jsonz::load(&other.join("share/custom/autoLocal/config.jsonz"), "x").unwrap(),
            json!({"homeId": "999"})
        );
        cancel.cancel();
        task.await.unwrap().unwrap();

        // Unknown home id (no base gateway state): nothing is touched.
        let none = base.join("none");
        seed_home(&none, "{}");
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let (task, cancel, _bus) = run_daemon(&none, &role).await;
        assert!(none.join("share/custom/autoLocal/graphs/g1.cfg").exists());
        cancel.cancel();
        task.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn home_info_reads_the_base_gateway_state() {
        let dir = std::env::temp_dir().join(format!("geek-homeinfo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(HomeInfo::read(&dir), HomeInfo::default());
        assert_eq!(HomeInfo::default().location_json(), json!({}));
        std::fs::create_dir_all(dir.join("local")).unwrap();
        std::fs::write(dir.join("local/basegw_state.json"), r#"{"did":" 5 ","homeid":782,"homeLongitude":1.5}"#).unwrap();
        let h = HomeInfo::read(&dir);
        assert_eq!((h.did.as_str(), h.home_id.as_str(), h.location), ("5", "782", None));
        std::fs::write(dir.join("local/basegw_state.json"), r#"{"homeLongitude":1.5,"homeLatitude":2.5}"#).unwrap();
        assert_eq!(HomeInfo::read(&dir).location_json(), json!({"longitude": 1.5, "latitude": 2.5}));
        std::fs::write(dir.join("local/basegw_state.json"), "not json").unwrap();
        assert_eq!(HomeInfo::read(&dir), HomeInfo::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
