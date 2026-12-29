//! Pending node timers: relative (`setTimeout`, monotonic) and absolute (`Alarm`, wall clock).

use super::clock::Clock;
use super::node::TimerAt;

/// Owner of a timer: one node-local key of one graph instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerKey {
    /// Graph id.
    pub graph: String,
    /// Graph instance generation (a re-added graph never sees old timers).
    pub gen: u64,
    /// Node id.
    pub node: String,
    /// Node-local key.
    pub key: u32,
}

#[derive(Debug, Clone, Copy)]
enum Deadline {
    Mono(u64),
    Wall(i64),
}

#[derive(Debug)]
struct Entry {
    k: TimerKey,
    at: Deadline,
    seq: u64,
}

/// Small timer set (linear scans; graphs hold few timers).
#[derive(Debug, Default)]
pub struct TimerQueue {
    entries: Vec<Entry>,
    seq: u64,
}

impl TimerQueue {
    /// Arm `k`, replacing a previous timer with the same key.
    pub fn set(&mut self, k: TimerKey, at: TimerAt, clock: &dyn Clock) {
        self.cancel(&k);
        let at = match at {
            TimerAt::After(ms) => Deadline::Mono(clock.mono_ms().saturating_add(ms)),
            TimerAt::At(ts) => Deadline::Wall(ts),
        };
        self.seq += 1;
        self.entries.push(Entry { k, at, seq: self.seq });
    }

    /// Cancel `k` (no-op when not armed).
    pub fn cancel(&mut self, k: &TimerKey) {
        self.entries.retain(|e| e.k != *k);
    }

    /// Cancel every timer of graph `graph` (all generations).
    pub fn cancel_graph(&mut self, graph: &str) {
        self.entries.retain(|e| e.k.graph != graph);
    }

    /// Cancel everything.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    fn remaining(at: Deadline, clock: &dyn Clock) -> i64 {
        match at {
            Deadline::Mono(m) => m as i64 - clock.mono_ms() as i64,
            Deadline::Wall(w) => w - clock.now_ms(),
        }
    }

    /// Milliseconds until the next timer is due (0 = due now), `None` when idle.
    pub fn next_delay_ms(&self, clock: &dyn Clock) -> Option<u64> {
        self.entries.iter().map(|e| Self::remaining(e.at, clock).max(0) as u64).min()
    }

    /// Remove and return the earliest due timer (ties: arming order).
    pub fn pop_due(&mut self, clock: &dyn Clock) -> Option<TimerKey> {
        let idx = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| Self::remaining(e.at, clock) <= 0)
            .min_by_key(|(_, e)| (Self::remaining(e.at, clock), e.seq))
            .map(|(i, _)| i)?;
        Some(self.entries.remove(idx).k)
    }

    /// Owners of pending wall-clock alarms (for timezone/DST change callbacks).
    pub fn wall_alarm_owners(&self) -> Vec<(String, u64, String)> {
        let mut out: Vec<(String, u64, String)> = Vec::new();
        for e in &self.entries {
            if matches!(e.at, Deadline::Wall(_)) {
                let o = (e.k.graph.clone(), e.k.gen, e.k.node.clone());
                if !out.contains(&o) {
                    out.push(o);
                }
            }
        }
        out
    }

    /// Whether node timer `k` is armed.
    pub fn is_armed(&self, k: &TimerKey) -> bool {
        self.entries.iter().any(|e| e.k == *k)
    }

    /// Number of armed timers.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// No armed timers.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::super::clock::FixedClock;
    use super::*;

    fn k(n: &str, key: u32) -> TimerKey {
        TimerKey { graph: "g".into(), gen: 1, node: n.into(), key }
    }

    #[test]
    fn order_replace_cancel() {
        let c = FixedClock::new(10_000, 0);
        let mut q = TimerQueue::default();
        q.set(k("a", 0), TimerAt::After(100), &*c);
        q.set(k("b", 0), TimerAt::At(10_050), &*c);
        q.set(k("c", 0), TimerAt::After(0), &*c);
        assert_eq!(q.next_delay_ms(&*c), Some(0));
        assert_eq!(q.pop_due(&*c), Some(k("c", 0)));
        assert_eq!(q.pop_due(&*c), None);
        assert_eq!(q.next_delay_ms(&*c), Some(50));
        c.advance(100);
        assert_eq!(q.pop_due(&*c), Some(k("b", 0)), "wall alarm was due first");
        assert_eq!(q.pop_due(&*c), Some(k("a", 0)));
        q.set(k("a", 0), TimerAt::After(10), &*c);
        q.set(k("a", 0), TimerAt::After(20), &*c);
        assert_eq!(q.len(), 1);
        q.cancel(&k("a", 0));
        assert!(q.is_empty());
        q.set(k("x", 1), TimerAt::At(1), &*c);
        assert_eq!(q.wall_alarm_owners(), vec![("g".into(), 1, "x".into())]);
        q.cancel_graph("g");
        assert!(q.is_empty());
    }
}
