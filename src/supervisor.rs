//! Extreme-stability structured Tokio task supervisor.
//!
//! Guarantees zero resource allocation (0 tasks, 0 sockets, 0 buffers) for
//! disabled `[features]` switches, panic-isolated restarts with exponential backoff
//! + jitter, dynamic hot-toggle start/stop, and bounded graceful drain on exit.

use crate::config::FeatureFlags;
use futures_like_ret::BoxFut;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod futures_like_ret {
    use std::future::Future;
    use std::pin::Pin;
    pub type BoxFut = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModuleState {
    Disabled,
    Starting,
    Running,
    Backoff,
    Stopped,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleStatus {
    pub name: &'static str,
    pub enabled: bool,
    pub state: ModuleState,
    pub restarts: u64,
    pub last_error: Option<String>,
    pub uptime_secs: u64,
}

pub type ModuleRunner = Arc<dyn Fn(CancellationToken) -> BoxFut + Send + Sync>;

struct ManagedModule {
    name: &'static str,
    is_enabled: Box<dyn Fn(&FeatureFlags) -> bool + Send + Sync>,
    fingerprint: Box<dyn Fn(&FeatureFlags) -> u64 + Send + Sync>,
    last_fingerprint: Option<u64>,
    runner: ModuleRunner,
    cancel: Option<CancellationToken>,
    handle: Option<JoinHandle<()>>,
}

struct StatusEntry {
    state: ModuleState,
    enabled: bool,
    restarts: u64,
    last_error: Option<String>,
    started_at: Option<Instant>,
}

pub struct Supervisor {
    root_cancel: CancellationToken,
    stop_grace: Duration,
    modules: Mutex<Vec<ManagedModule>>,
    statuses: Arc<RwLock<BTreeMap<&'static str, StatusEntry>>>,
}

impl Supervisor {
    pub fn new(root_cancel: CancellationToken) -> Self {
        Self {
            root_cancel,
            stop_grace: Duration::from_secs(5),
            modules: Mutex::new(Vec::new()),
            statuses: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub fn with_stop_grace(mut self, stop_grace: Duration) -> Self {
        self.stop_grace = stop_grace;
        self
    }

    /// Register a subsystem with its feature switch predicate and async entry function.
    pub async fn register<P, F, Fut>(
        &self,
        name: &'static str,
        predicate: P,
        factory: F,
    ) where
        P: Fn(&FeatureFlags) -> bool + Send + Sync + 'static,
        F: Fn(CancellationToken) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        self.register_versioned(name, predicate, |_| 0, factory).await;
    }

    /// Register a subsystem that restarts cleanly whenever `fingerprint(flags)` changes.
    pub async fn register_versioned<P, V, F, Fut>(
        &self,
        name: &'static str,
        predicate: P,
        fingerprint: V,
        factory: F,
    ) where
        P: Fn(&FeatureFlags) -> bool + Send + Sync + 'static,
        V: Fn(&FeatureFlags) -> u64 + Send + Sync + 'static,
        F: Fn(CancellationToken) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let runner: ModuleRunner = Arc::new(move |tok| Box::pin(factory(tok)));
        {
            let mut st = self.statuses.write().unwrap_or_else(|e| e.into_inner());
            st.insert(
                name,
                StatusEntry {
                    state: ModuleState::Disabled,
                    enabled: false,
                    restarts: 0,
                    last_error: None,
                    started_at: None,
                },
            );
        }
        let mut mods = self.modules.lock().await;
        mods.push(ManagedModule {
            name,
            is_enabled: Box::new(predicate),
            fingerprint: Box::new(fingerprint),
            last_fingerprint: None,
            runner,
            cancel: None,
            handle: None,
        });
    }

    async fn stop_managed_module(m: &mut ManagedModule, statuses: &Arc<RwLock<BTreeMap<&'static str, StatusEntry>>>) {
        if let Some(tok) = m.cancel.take() {
            tok.cancel();
        }
        if let Some(jh) = m.handle.take() {
            let _ = jh.await;
        }
        m.last_fingerprint = None;
        let mut st = statuses.write().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = st.get_mut(m.name) {
            e.enabled = false;
            e.state = ModuleState::Disabled;
            e.started_at = None;
        }
    }

    fn spawn_managed_module(
        m: &mut ManagedModule,
        root_cancel: &CancellationToken,
        statuses: &Arc<RwLock<BTreeMap<&'static str, StatusEntry>>>,
        stop_grace: Duration,
        fp: Option<u64>,
    ) {
        let child_tok = root_cancel.child_token();
        let tok_for_task = child_tok.clone();
        let name = m.name;
        let runner = Arc::clone(&m.runner);
        let statuses_c = Arc::clone(statuses);

        {
            let mut st = statuses.write().unwrap_or_else(|e| e.into_inner());
            if let Some(e) = st.get_mut(name) {
                e.enabled = true;
                e.state = ModuleState::Starting;
                e.last_error = None;
            }
        }

        let jh = tokio::spawn(async move {
            run_with_backoff(name, tok_for_task, stop_grace, runner, statuses_c).await;
        });
        m.cancel = Some(child_tok);
        m.handle = Some(jh);
        m.last_fingerprint = fp;
    }

    /// Reconcile active tasks against `flags`: start newly enabled modules, stop disabled ones,
    /// and restart modules whose `fingerprint(flags)` changed, always awaiting full task teardown.
    pub async fn reconcile(&self, flags: &FeatureFlags) {
        let mut mods = self.modules.lock().await;
        for m in mods.iter_mut() {
            let want = (m.is_enabled)(flags) && !self.root_cancel.is_cancelled();
            let fp = if want { Some((m.fingerprint)(flags)) } else { None };
            let running = m.handle.is_some();

            if running && (!want || m.last_fingerprint != fp) {
                Self::stop_managed_module(m, &self.statuses).await;
            }

            if want && m.handle.is_none() {
                Self::spawn_managed_module(
                    m,
                    &self.root_cancel,
                    &self.statuses,
                    self.stop_grace,
                    fp,
                );
            }
        }
    }

    /// Restart an actively running module cleanly (used after offline-key updates).
    pub async fn restart(&self, name: &str) {
        let mut mods = self.modules.lock().await;
        for m in mods.iter_mut() {
            if m.name == name && m.handle.is_some() && !self.root_cancel.is_cancelled() {
                let fp = m.last_fingerprint;
                Self::stop_managed_module(m, &self.statuses).await;
                Self::spawn_managed_module(
                    m,
                    &self.root_cancel,
                    &self.statuses,
                    self.stop_grace,
                    fp,
                );
                break;
            }
        }
    }

    /// Stop all running modules cleanly on shutdown and wait for every task to exit or abort in parallel.
    pub async fn shutdown_all(&self) {
        self.root_cancel.cancel();
        let handles = {
            let mut mods = self.modules.lock().await;
            let mut out = Vec::new();
            let mut st = self.statuses.write().unwrap_or_else(|e| e.into_inner());
            for m in mods.iter_mut() {
                if let Some(tok) = m.cancel.take() {
                    tok.cancel();
                }
                m.last_fingerprint = None;
                if let Some(jh) = m.handle.take() {
                    out.push((m.name, jh));
                } else if let Some(e) = st.get_mut(m.name) {
                    e.state = ModuleState::Stopped;
                    e.started_at = None;
                }
            }
            out
        };
        let mut js = tokio::task::JoinSet::new();
        for (name, jh) in handles {
            js.spawn(async move {
                let _ = jh.await;
                name
            });
        }
        while let Some(res) = js.join_next().await {
            if let Ok(name) = res {
                let mut st = self.statuses.write().unwrap_or_else(|e| e.into_inner());
                if let Some(e) = st.get_mut(name) {
                    e.state = ModuleState::Stopped;
                    e.started_at = None;
                }
            }
        }
    }

    /// Snapshot live health of every registered subsystem.
    pub fn snapshot(&self) -> Vec<ModuleStatus> {
        let st = self.statuses.read().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        st.iter()
            .map(|(name, e)| ModuleStatus {
                name,
                enabled: e.enabled,
                state: e.state,
                restarts: e.restarts,
                last_error: e.last_error.clone(),
                uptime_secs: e
                    .started_at
                    .map(|t| now.saturating_duration_since(t).as_secs())
                    .unwrap_or(0),
            })
            .collect()
    }
}

async fn run_with_backoff(
    name: &'static str,
    cancel: CancellationToken,
    stop_grace: Duration,
    runner: ModuleRunner,
    statuses: Arc<RwLock<BTreeMap<&'static str, StatusEntry>>>,
) {
    let mut backoff_ms: u64 = 500;
    loop {
        if cancel.is_cancelled() {
            break;
        }
        let run_start = Instant::now();
        {
            let mut st = statuses.write().unwrap_or_else(|e| e.into_inner());
            if let Some(e) = st.get_mut(name) {
                e.state = ModuleState::Running;
                e.started_at = Some(run_start);
            }
        }

        let child = cancel.child_token();
        let mut inner_jh = tokio::spawn((runner)(child));
        let res = tokio::select! {
            r = &mut inner_jh => r,
            _ = cancel.cancelled() => {
                match tokio::time::timeout(stop_grace, &mut inner_jh).await {
                    Ok(_) => {}
                    Err(_) => {
                        tracing::warn!(module = name, grace_ms = stop_grace.as_millis() as u64, "module did not stop within grace; aborting task");
                        inner_jh.abort();
                        let _ = inner_jh.await;
                    }
                }
                break;
            }
        };

        if cancel.is_cancelled() {
            break;
        }

        // Healthy run > 30s resets backoff ceiling.
        if run_start.elapsed() > Duration::from_secs(30) {
            backoff_ms = 500;
        }

        let err_msg = match res {
            Ok(Ok(())) => "exited unexpectedly".to_string(),
            Ok(Err(e)) => format!("{e:#}"),
            Err(join_err) => format!("panic/abort: {join_err}"),
        };
        tracing::warn!(module = name, error = %err_msg, backoff_ms, "module restarting with backoff");

        {
            let mut st = statuses.write().unwrap_or_else(|e| e.into_inner());
            if let Some(e) = st.get_mut(name) {
                e.state = ModuleState::Backoff;
                e.restarts += 1;
                e.last_error = Some(err_msg);
                e.started_at = None;
            }
        }

        let mut rb = [0u8; 8];
        crate::crypto::random_bytes(&mut rb);
        let jitter = u64::from_le_bytes(rb) % (backoff_ms / 4 + 1);
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_millis(backoff_ms + jitter)) => {}
        }
        backoff_ms = (backoff_ms * 2).min(30_000);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn zero_cost_toggle_and_panic_isolation() {
        let sup = Supervisor::new(CancellationToken::new());
        let starts = Arc::new(AtomicUsize::new(0));
        let s2 = Arc::clone(&starts);

        sup.register(
            "demo",
            |f| f.ha_mqtt,
            move |tok| {
                let s = Arc::clone(&s2);
                async move {
                    let n = s.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        panic!("simulated module panic");
                    }
                    tok.cancelled().await;
                    Ok(())
                }
            },
        )
        .await;

        let mut flags = FeatureFlags::minimal();
        sup.reconcile(&flags).await;
        assert_eq!(starts.load(Ordering::SeqCst), 0);

        flags.ha_mqtt = true;
        sup.reconcile(&flags).await;
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(starts.load(Ordering::SeqCst) >= 2);

        flags.ha_mqtt = false;
        sup.reconcile(&flags).await;
        let snap = sup.snapshot();
        assert_eq!(snap[0].state, ModuleState::Disabled);
        sup.shutdown_all().await;
    }

    #[tokio::test]
    async fn supervisor_slow_stop_and_stuck_abort_never_leaves_duplicate_tasks() {
        struct DropDec(Arc<AtomicUsize>);
        impl Drop for DropDec {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let sup = Supervisor::new(CancellationToken::new()).with_stop_grace(Duration::from_millis(120));
        let live = Arc::new(AtomicUsize::new(0));
        let l2 = Arc::clone(&live);
        sup.register(
            "stuck",
            |f| f.cloud_ot,
            move |_tok| {
                let l = Arc::clone(&l2);
                async move {
                    l.fetch_add(1, Ordering::SeqCst);
                    let _guard = DropDec(l);
                    std::future::pending::<()>().await;
                    Ok(())
                }
            },
        )
        .await;

        let mut flags = FeatureFlags::minimal();
        flags.cloud_ot = true;
        sup.reconcile(&flags).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(live.load(Ordering::SeqCst), 1);

        // Disable must abort stuck task after stop_grace and await drop before returning.
        flags.cloud_ot = false;
        sup.reconcile(&flags).await;
        assert_eq!(live.load(Ordering::SeqCst), 0);

        flags.cloud_ot = true;
        sup.reconcile(&flags).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(live.load(Ordering::SeqCst), 1);

        sup.shutdown_all().await;
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }
}
