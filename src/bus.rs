//! Zero-copy in-process MIPS publish/subscribe and RPC bus.
//!
//! Replaces both `/opt/miot_rootfs/tmp/mosquitto.sock` and `LocalMipsBroker`
//! with bounded in-process channels, MQTT `+`/`#` wildcard matching, and
//! timeout-guarded request/reply RPCs.

use anyhow::{bail, Result};
use bytes::Bytes;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Clone)]
pub struct BusMessage {
    pub topic: Arc<str>,
    pub payload: Bytes,
}

struct SubscriberEntry {
    id: u64,
    filter: String,
    tx: mpsc::Sender<BusMessage>,
    dropped: Arc<AtomicU64>,
}

type RpcRequest = (Vec<u8>, oneshot::Sender<Vec<u8>>);

const DROP_WARN_INTERVAL_MS: u64 = 5_000;

/// Thread-safe in-process MIPS message & RPC bus.
pub struct MipsBus {
    next_sub_id: AtomicU64,
    pub dropped_messages: AtomicU64,
    last_drop_warn_ms: AtomicU64,
    drops_since_warn: AtomicU64,
    subscribers: RwLock<Vec<SubscriberEntry>>,
    rpc_handlers: RwLock<HashMap<String, mpsc::Sender<RpcRequest>>>,
}

impl Default for MipsBus {
    fn default() -> Self {
        Self::new()
    }
}

impl MipsBus {
    pub fn new() -> Self {
        Self {
            next_sub_id: AtomicU64::new(1),
            dropped_messages: AtomicU64::new(0),
            last_drop_warn_ms: AtomicU64::new(0),
            drops_since_warn: AtomicU64::new(0),
            subscribers: RwLock::new(Vec::new()),
            rpc_handlers: RwLock::new(HashMap::new()),
        }
    }

    pub fn dropped_messages(&self) -> u64 {
        self.dropped_messages.load(Ordering::Relaxed)
    }

    /// Subscribe to an MQTT-style topic filter (`+` single-level, `#` multi-level).
    /// Returns a bounded receiver (`256` frames) that cleanly disconnects when dropped.
    pub fn subscribe(&self, filter: impl Into<String>) -> mpsc::Receiver<BusMessage> {
        self.subscribe_tracked(filter, 256).0
    }

    /// Subscribe with explicit bounded queue capacity and a per-subscriber overflow drop counter.
    pub fn subscribe_tracked(
        &self,
        filter: impl Into<String>,
        cap: usize,
    ) -> (mpsc::Receiver<BusMessage>, Arc<AtomicU64>) {
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(cap.max(1));
        let dropped = Arc::new(AtomicU64::new(0));
        let mut guard = self.subscribers.write().unwrap_or_else(|e| e.into_inner());
        guard.retain(|sub| !sub.tx.is_closed());
        guard.push(SubscriberEntry {
            id,
            filter: filter.into(),
            tx,
            dropped: Arc::clone(&dropped),
        });
        (rx, dropped)
    }

    /// Publish a message without blocking slow consumers (`try_send` with O(1) `Bytes` refcount
    /// sharing and explicit drop accounting on bounded queue saturation).
    /// Closed subscribers are pruned regardless of topic match.
    pub fn publish(&self, topic: &str, payload: impl Into<Bytes>) {
        let payload: Bytes = payload.into();
        let mut topic_arc: Option<Arc<str>> = None;
        let mut drop_ids = Vec::new();
        let mut drop_warn: Option<(String, u64, u64, u64)> = None;
        {
            let guard = self.subscribers.read().unwrap_or_else(|e| e.into_inner());
            for sub in guard.iter() {
                if sub.tx.is_closed() {
                    drop_ids.push(sub.id);
                    continue;
                }
                if topic_matches(&sub.filter, topic) {
                    let t = topic_arc.get_or_insert_with(|| Arc::from(topic));
                    let msg = BusMessage {
                        topic: Arc::clone(t),
                        payload: payload.clone(),
                    };
                    match sub.tx.try_send(msg) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            let total = self.dropped_messages.fetch_add(1, Ordering::Relaxed) + 1;
                            let sub_total = sub.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                            self.drops_since_warn.fetch_add(1, Ordering::Relaxed);
                            let now_ms = crate::util::unix_now_millis();
                            let last_ms = self.last_drop_warn_ms.load(Ordering::Relaxed);
                            if now_ms.saturating_sub(last_ms) >= DROP_WARN_INTERVAL_MS
                                && self
                                    .last_drop_warn_ms
                                    .compare_exchange(last_ms, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                                    .is_ok()
                            {
                                let dropped_in_window = self.drops_since_warn.swap(0, Ordering::Relaxed);
                                drop_warn = Some((sub.filter.clone(), sub_total, total, dropped_in_window));
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            drop_ids.push(sub.id);
                        }
                    }
                }
            }
        }
        if let Some((filter, sub_dropped, total_dropped, dropped_in_window)) = drop_warn {
            tracing::warn!(
                filter = %filter,
                topic,
                sub_dropped,
                total_dropped,
                dropped_in_window,
                "MIPS bus dropped message for slow subscriber"
            );
        }
        if !drop_ids.is_empty() {
            let mut guard = self.subscribers.write().unwrap_or_else(|e| e.into_inner());
            guard.retain(|sub| !drop_ids.contains(&sub.id));
        }
    }

    /// Return true if at least one active (non-closed) subscriber matches `topic`.
    pub fn has_subscribers(&self, topic: &str) -> bool {
        let guard = self.subscribers.read().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .any(|sub| !sub.tx.is_closed() && topic_matches(&sub.filter, topic))
    }

    /// Register a request/reply handler for an exact topic (`local/<svc>/<method>`).
    pub fn register_rpc(
        &self,
        topic: impl Into<String>,
    ) -> mpsc::Receiver<RpcRequest> {
        let (tx, rx) = mpsc::channel(128);
        let mut guard = self.rpc_handlers.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(topic.into(), tx);
        rx
    }

    /// Unregister an RPC handler cleanly when its owning subsystem turns off.
    pub fn unregister_rpc(&self, topic: &str) {
        let mut guard = self.rpc_handlers.write().unwrap_or_else(|e| e.into_inner());
        guard.remove(topic);
    }

    /// Invoke an in-process MIPS RPC with a single total deadline spanning enqueue + reply.
    pub async fn call_rpc(
        &self,
        topic: &str,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + timeout;
        let tx = {
            let guard = self.rpc_handlers.read().unwrap_or_else(|e| e.into_inner());
            guard.get(topic).cloned()
        };
        let Some(tx) = tx else {
            bail!("no MIPS RPC handler registered for {topic}");
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        tokio::time::timeout_at(deadline, tx.send((payload, reply_tx)))
            .await
            .map_err(|_| anyhow::anyhow!("MIPS RPC enqueue timeout for {topic}"))?
            .map_err(|_| anyhow::anyhow!("MIPS RPC handler closed for {topic}"))?;
        let resp = tokio::time::timeout_at(deadline, reply_rx)
            .await
            .map_err(|_| anyhow::anyhow!("MIPS RPC timeout for {topic}"))?
            .map_err(|_| anyhow::anyhow!("MIPS RPC responder dropped for {topic}"))?;
        Ok(resp)
    }

    /// Prune closed subscribers explicitly.
    pub fn prune_closed(&self) {
        let mut guard = self.subscribers.write().unwrap_or_else(|e| e.into_inner());
        guard.retain(|sub| !sub.tx.is_closed());
    }

    /// Current live subscriber & handler counts (for observability).
    pub fn counts(&self) -> (usize, usize) {
        let s = self
            .subscribers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|sub| !sub.tx.is_closed())
            .count();
        let r = self
            .rpc_handlers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        (s, r)
    }
}

/// MQTT 3.1.1 topic filter matching (`+` and `#`) with zero heap allocations.
pub fn topic_matches(filter: &str, topic: &str) -> bool {
    if filter == "#" || filter == topic {
        return true;
    }
    let mut f_it = filter.split('/');
    let mut t_it = topic.split('/');
    loop {
        match f_it.next() {
            Some("#") => return f_it.next().is_none(),
            Some(fp) => {
                let Some(tp) = t_it.next() else {
                    return false;
                };
                if fp != "+" && fp != tp {
                    return false;
                }
            }
            None => return t_it.next().is_none(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mqtt_wildcard_matching() {
        assert!(topic_matches("local/+/devMsg/#", "local/123/devMsg/2.1"));
        assert!(topic_matches("local/appMsg/#", "local/appMsg"));
        assert!(!topic_matches("local/+/reboot", "local/a/b/reboot"));
        assert!(topic_matches("#", "a/b/c"));
    }

    #[tokio::test]
    async fn bus_pubsub_and_rpc_roundtrip() {
        let bus = MipsBus::new();
        let mut rx = bus.subscribe("local/devInfo/+");
        bus.publish("local/devInfo/devAdd", br#"{"did":"123"}"#.to_vec());
        let msg = rx.recv().await.unwrap();
        assert_eq!(&*msg.topic, "local/devInfo/devAdd");

        let mut rpc_rx = bus.register_rpc("local/central/getServiceStatus");
        tokio::spawn(async move {
            if let Some((_req, reply)) = rpc_rx.recv().await {
                let _ = reply.send(br#"{"version":"v1.1.1","resourceSynced":true}"#.to_vec());
            }
        });
        let out = bus
            .call_rpc(
                "local/central/getServiceStatus",
                b"{}".to_vec(),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert!(std::str::from_utf8(&out).unwrap().contains("v1.1.1"));
        bus.unregister_rpc("local/central/getServiceStatus");
    }

    #[tokio::test]
    async fn bus_tracks_overflow_drops_and_shares_bytes() {
        let bus = MipsBus::new();
        let (_rx, sub_drops) = bus.subscribe_tracked("iot/#", 4);
        let mut rx_fast = bus.subscribe("iot/#");
        for i in 0..10u32 {
            bus.publish("iot/dev1", format!("payload-{i}").into_bytes());
        }
        assert_eq!(bus.dropped_messages(), 6);
        assert_eq!(sub_drops.load(Ordering::Relaxed), 6);
        let first_warn = bus.last_drop_warn_ms.load(Ordering::Relaxed);
        assert!(first_warn > 0);
        // Subsequent drops within the cooldown window accumulate without resetting last_drop_warn_ms.
        assert_eq!(bus.drops_since_warn.load(Ordering::Relaxed), 5);
        bus.publish("iot/dev1", b"payload-extra".to_vec());
        assert_eq!(bus.last_drop_warn_ms.load(Ordering::Relaxed), first_warn);
        assert_eq!(bus.drops_since_warn.load(Ordering::Relaxed), 6);
        assert_eq!(&rx_fast.recv().await.unwrap().payload[..], b"payload-0");
    }

    #[tokio::test]
    async fn rpc_total_deadline_and_prunes_idle_dropped_subscribers() {
        let bus = Arc::new(MipsBus::new());
        let rx = bus.register_rpc("full_rpc");
        for _ in 0..128 {
            let b = Arc::clone(&bus);
            tokio::spawn(async move {
                let _ = b.call_rpc("full_rpc", vec![], Duration::from_secs(4)).await;
            });
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(rx.len(), 128);

        let started = std::time::Instant::now();
        let err = bus
            .call_rpc("full_rpc", vec![1], Duration::from_millis(20))
            .await;
        assert!(err.is_err());
        assert!(
            started.elapsed() < Duration::from_millis(120),
            "full RPC enqueue ignored caller deadline: {:?}",
            started.elapsed()
        );
        drop(rx);

        for _ in 0..1000 {
            drop(bus.subscribe("idle/#"));
        }
        bus.publish("other/topic", vec![]);
        assert_eq!(bus.counts().0, 0);
        assert!(!bus.has_subscribers("local/appMsg/notify/iot/d1"));
        let sub = bus.subscribe("local/appMsg/#");
        assert!(bus.has_subscribers("local/appMsg/notify/iot/d1"));
        assert!(!bus.has_subscribers("local/other/topic"));
        drop(sub);
        assert!(!bus.has_subscribers("local/appMsg/notify/iot/d1"));
    }
}
