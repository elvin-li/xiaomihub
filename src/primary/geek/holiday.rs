//! Holiday table (spec §5.5, official `HolidayManager`).
//!
//! The table is `<root>/holiday/settings.jsonz` (official JSONZ):
//! `{"<year>": {"holiday": ["YYYYMMDD", …], "workday": ["YYYYMMDD", …]}}`.
//!
//! Lookups: the manager re-reads the file whenever its modification time or size changes
//! (checked on every lookup, one `stat`), so a file refreshed by fileSync from a real primary
//! or by the cloud sync below is picked up. A file that disappears or becomes unreadable after a
//! good load keeps the last good table, like official keeps its in-memory copy; before any good
//! load every lookup fails with `Holiday setting not synced`.
//!
//! Cloud sync ([`run_holiday_sync`]): while the cloud is connected, `_sync.get_weekday_info
//! {year, country:"cn"}` is called over `local/ot/rpcReq` (this year, plus next year from
//! December), 3 attempts, and the result replaces the file only when it is newer
//! ([`is_newer`], official `#g`). The sync runs at (re)connect and then every 1–6 h at random.
//!
//! Deviations from official: after a failed round (3 attempts) the next round runs in 15 minutes
//! instead of waiting for the next scheduled one; the file is replaced through a temp file and
//! rename so a concurrent reader never sees a half-written table; the midnight `onHolidayChange`
//! notification is not implemented (no autoLocal node listens to it).

use super::clock::{local_civil, Clock};
use super::jsonz;
use crate::bus::MipsBus;
use crate::cloud_ot::rpc::{CloudRpc, CLOUD_STATUS_TOPIC};
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio_util::sync::CancellationToken;

/// Error text when no table was ever loaded.
pub const ERR_NOT_SYNCED: &str = "Holiday setting not synced";

#[derive(Default)]
struct Cache {
    stamp: Option<(SystemTime, u64)>,
    table: Option<Value>,
}

/// Holiday lookups over the cached table.
pub struct HolidayManager {
    path: PathBuf,
    cache: Mutex<Cache>,
}

impl HolidayManager {
    /// Manager over `<root>/holiday/settings.jsonz` (loaded lazily).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), cache: Mutex::new(Cache::default()) }
    }

    /// Reload the file when its stamp changed (a corrupt replacement keeps the old table).
    fn refresh(&self, c: &mut Cache) {
        let Ok(meta) = std::fs::metadata(&self.path) else { return };
        let stamp = (meta.modified().unwrap_or(SystemTime::UNIX_EPOCH), meta.len());
        if c.stamp == Some(stamp) {
            return;
        }
        c.stamp = Some(stamp);
        match jsonz::load(&self.path, "holiday/settings.jsonz") {
            Ok(v) => c.table = Some(v),
            Err(e) => tracing::warn!(error = %e, "geek holiday: table not loaded"),
        }
    }

    /// `isInHoliday(ts)`: `holiday.includes(d) || (!workday.includes(d) && (Sunday || Saturday))`
    /// for the local calendar date of `ts_ms`.
    pub fn is_in_holiday(&self, ts_ms: i64, clock: &dyn Clock) -> Result<bool, String> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh(&mut c);
        let Some(table) = c.table.as_ref() else {
            return Err(ERR_NOT_SYNCED.into());
        };
        let d = local_civil(clock, ts_ms);
        let Some(year) = table.get(d.year.to_string()) else {
            return Err(format!("Does not have setting for year {}", d.year));
        };
        let key = format!("{:04}{:02}{:02}", d.year, d.month, d.day);
        let has = |list: &str| -> Result<bool, String> {
            match year.get(list) {
                Some(Value::Array(a)) => Ok(a.iter().any(|x| x.as_str() == Some(key.as_str()))),
                // Official: `undefined.includes` is a TypeError.
                _ => Err(format!("Cannot read property 'includes' of undefined ({list})")),
            }
        };
        let holiday = has("holiday")?;
        let workday = has("workday")?;
        let weekend = d.weekday == 0 || d.weekday == 6;
        Ok(holiday || (!workday && weekend))
    }
}

impl HolidayManager {
    /// File this manager reads and writes.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// The table currently in memory (after a stamp check), if one was ever loaded.
    pub fn table(&self) -> Option<Value> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh(&mut c);
        c.table.clone()
    }

    /// Save `new` as the table when it is newer than the one in memory ([`is_newer`]).
    /// Returns whether the file was replaced.
    pub fn save_if_newer(&self, new: Value) -> std::io::Result<bool> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh(&mut c);
        if !is_newer(&new, c.table.as_ref()) {
            return Ok(false);
        }
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("jsonz.tmp");
        jsonz::save(&tmp, &new)?;
        std::fs::rename(&tmp, &self.path)?;
        if let Ok(meta) = std::fs::metadata(&self.path) {
            c.stamp = Some((meta.modified().unwrap_or(SystemTime::UNIX_EPOCH), meta.len()));
        }
        c.table = Some(new);
        Ok(true)
    }
}

fn max_year(t: &Value) -> Option<i64> {
    t.as_object()?.keys().filter_map(|k| k.parse::<i64>().ok()).max()
}

fn day_list<'a>(year: &'a Value, key: &str) -> &'a [Value] {
    year.get(key).and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

/// Official `HolidayManager.#g(new, old)`: is `new` worth saving over `old`?
///
/// No old table → yes. Higher max year → yes, lower → no. Same max year: different list
/// lengths or any entry missing from the old lists → yes. Otherwise more years than the old
/// table → yes. A new table without any year is never newer.
pub fn is_newer(new: &Value, old: Option<&Value>) -> bool {
    let Some(i) = max_year(new) else { return false };
    let Some(old) = old else { return true };
    let Some(a) = max_year(old) else { return true };
    if i != a {
        return i > a;
    }
    let (s, n) = (&new[i.to_string()], &old[a.to_string()]);
    for key in ["holiday", "workday"] {
        let (ns, os) = (day_list(s, key), day_list(n, key));
        if ns.len() != os.len() || ns.iter().any(|d| !os.contains(d)) {
            return true;
        }
    }
    new.as_object().map_or(0, Map::len) > old.as_object().map_or(0, Map::len)
}

/// Official `OTClient.getHolidayList({year})`: `{holiday, workday}` of one year.
async fn get_holiday_list(rpc: &CloudRpc, year: i64, timeout: Duration) -> Result<Value, String> {
    let failed = || format!("Get holiday of year {year} failed");
    let r = rpc
        .call("_sync.get_weekday_info", json!({"year": year, "country": "cn"}), timeout)
        .await
        .map_err(|e| format!("{}: {e}", failed()))?;
    let (free, work) = (r.get("freeday"), r.get("workday"));
    if !r.is_object() || (!free.is_some_and(Value::is_array) && !work.is_some_and(Value::is_array)) {
        return Err(failed());
    }
    let list = |v: Option<&Value>| v.filter(|x| x.is_array()).cloned().unwrap_or_else(|| json!([]));
    Ok(json!({"holiday": list(free), "workday": list(work)}))
}

/// Attempts per sync round (official).
pub const SYNC_ATTEMPTS: usize = 3;

/// One sync round: fetch this year (and next year from December, best effort), 3 attempts, save
/// if newer. `Ok(true)` = the file was replaced.
pub async fn sync_holidays(
    mgr: &Arc<HolidayManager>,
    rpc: &CloudRpc,
    clock: &dyn Clock,
    rpc_timeout: Duration,
) -> Result<bool, String> {
    for attempt in 1..=SYNC_ATTEMPTS {
        let now = local_civil(clock, clock.now_ms());
        let res: Result<Value, String> = async {
            let mut table = Map::new();
            table.insert(now.year.to_string(), get_holiday_list(rpc, now.year, rpc_timeout).await?);
            if now.month == 12 {
                if let Ok(next) = get_holiday_list(rpc, now.year + 1, rpc_timeout).await {
                    table.insert((now.year + 1).to_string(), next);
                }
            }
            Ok(Value::Object(table))
        }
        .await;
        match res {
            Ok(table) => {
                let m = Arc::clone(mgr);
                let saved = tokio::task::spawn_blocking(move || m.save_if_newer(table))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| format!("Save holiday settings failed: {e}"))?;
                if saved {
                    tracing::info!("geek holiday: new holiday settings set");
                } else {
                    tracing::debug!("geek holiday: no new holiday settings");
                }
                return Ok(saved);
            }
            Err(e) => tracing::warn!(attempt, error = %e, "geek holiday: error in holiday sync"),
        }
    }
    Err(format!("Retry failed for {SYNC_ATTEMPTS} times, abort."))
}

/// Timing knobs of [`run_holiday_sync`] (tests shrink them).
#[derive(Debug, Clone, Copy)]
pub struct SyncTimings {
    /// Timeout of one cloud call (official 5 s).
    pub rpc_timeout: Duration,
    /// How often the connection state is polled (a `cloudStatus` message wakes it sooner).
    pub poll: Duration,
    /// Shortest delay between rounds while connected (official 1 h).
    pub interval_min: Duration,
    /// Longest delay between rounds while connected (official 6 h).
    pub interval_max: Duration,
    /// Delay before the next round after a failed one.
    pub failure_retry: Duration,
}

impl Default for SyncTimings {
    fn default() -> Self {
        Self {
            rpc_timeout: Duration::from_secs(5),
            poll: Duration::from_secs(5),
            interval_min: Duration::from_secs(3600),
            interval_max: Duration::from_secs(6 * 3600),
            failure_retry: Duration::from_secs(900),
        }
    }
}

fn random_between(min: Duration, max: Duration) -> Duration {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 8];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    let frac = (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64;
    min + max.saturating_sub(min).mul_f64(frac)
}

/// Keep the holiday file in sync with the cloud while it is connected.
///
/// A round starts as soon as `connected()` turns true (startup with a live session counts), then
/// every 1–6 h at random while it stays true. Ends when `cancel` fires.
pub async fn run_holiday_sync(
    mgr: Arc<HolidayManager>,
    rpc: CloudRpc,
    bus: Arc<MipsBus>,
    connected: impl Fn() -> bool + Send,
    clock: Arc<dyn Clock>,
    timings: SyncTimings,
    cancel: CancellationToken,
) {
    let (mut status_rx, _drops) = bus.subscribe_tracked(CLOUD_STATUS_TOPIC, 16);
    let mut poll = tokio::time::interval(timings.poll);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut was_connected = false;
    let mut next_round: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = poll.tick() => {}
            Some(_) = status_rx.recv() => {}
        }
        let now_connected = connected();
        if now_connected && !was_connected {
            next_round = Some(tokio::time::Instant::now());
        } else if !now_connected {
            next_round = None;
        }
        was_connected = now_connected;
        if !next_round.is_some_and(|t| tokio::time::Instant::now() >= t) {
            continue;
        }
        let round = sync_holidays(&mgr, &rpc, &*clock, timings.rpc_timeout);
        let result = tokio::select! {
            _ = cancel.cancelled() => return,
            r = round => r,
        };
        let delay = match result {
            Ok(_) => random_between(timings.interval_min, timings.interval_max),
            Err(e) => {
                tracing::warn!(error = %e, "geek holiday: sync failed");
                timings.failure_retry
            }
        };
        next_round = Some(tokio::time::Instant::now() + delay);
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::primary::geek::clock::FixedClock;
    use serde_json::json;

    const H8: i64 = 8 * 3_600_000;
    /// 2026-01-01 00:00 UTC+8.
    const T0: i64 = 1_767_196_800_000;

    fn mgr(name: &str, table: Option<&Value>) -> (HolidayManager, PathBuf) {
        let dir = std::env::temp_dir().join(format!("geek-holiday-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("settings.jsonz");
        if let Some(t) = table {
            jsonz::save(&p, t).unwrap();
        }
        (HolidayManager::new(p), dir)
    }

    fn day(n: i64) -> i64 {
        T0 + n * 86_400_000
    }

    #[test]
    fn rules_follow_official() {
        let t = json!({"2026": {"holiday": ["20260101", "20260105"], "workday": ["20260104", "20260110"]}});
        let (m, dir) = mgr("rules", Some(&t));
        let c = FixedClock::new(T0, H8);
        // 2026-01-01 Thu listed holiday.
        assert_eq!(m.is_in_holiday(day(0), &*c), Ok(true));
        // 01-02 Fri plain workday.
        assert_eq!(m.is_in_holiday(day(1), &*c), Ok(false));
        // 01-03 Sat weekend.
        assert_eq!(m.is_in_holiday(day(2), &*c), Ok(true));
        // 01-04 Sun but listed workday.
        assert_eq!(m.is_in_holiday(day(3), &*c), Ok(false));
        // 01-05 Mon listed holiday.
        assert_eq!(m.is_in_holiday(day(4), &*c), Ok(true));
        // 01-10 Sat listed workday.
        assert_eq!(m.is_in_holiday(day(9), &*c), Ok(false));
        // Late evening is still the same local date.
        assert_eq!(m.is_in_holiday(day(0) + 86_399_000, &*c), Ok(true));
        assert_eq!(m.is_in_holiday(day(0) - 1, &*c), Err("Does not have setting for year 2025".into()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_table_and_year_errors() {
        let (m, dir) = mgr("missing", None);
        let c = FixedClock::new(T0, H8);
        assert_eq!(m.is_in_holiday(T0, &*c), Err("Holiday setting not synced".into()));
        jsonz::save(&dir.join("settings.jsonz"), &json!({"2027": {"holiday": [], "workday": []}})).unwrap();
        assert_eq!(m.is_in_holiday(T0, &*c), Err("Does not have setting for year 2026".into()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reloads_when_the_file_changes_and_keeps_last_good_table() {
        let (m, dir) = mgr("reload", Some(&json!({"2026": {"holiday": [], "workday": []}})));
        let c = FixedClock::new(T0, H8);
        let p = dir.join("settings.jsonz");
        assert_eq!(m.is_in_holiday(T0, &*c), Ok(false));
        // A longer replacement is picked up (size differs even within one mtime tick).
        jsonz::save(&p, &json!({"2026": {"holiday": ["20260101"], "workday": []}})).unwrap();
        assert_eq!(m.is_in_holiday(T0, &*c), Ok(true));
        // Corrupt file: last good table stays.
        std::fs::write(&p, b"garbage-garbage-garbage").unwrap();
        assert_eq!(m.is_in_holiday(T0, &*c), Ok(true));
        std::fs::remove_file(&p).unwrap();
        assert_eq!(m.is_in_holiday(T0, &*c), Ok(true));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_date_uses_the_clock_offset() {
        let t = json!({"2026": {"holiday": ["20260101"], "workday": []}, "2025": {"holiday": [], "workday": []}});
        let (m, dir) = mgr("offset", Some(&t));
        // 2026-01-01 00:30 UTC+8 is still 2025-12-31 in UTC.
        let at = T0 + 30 * 60_000;
        assert_eq!(m.is_in_holiday(at, &*FixedClock::new(T0, H8)), Ok(true));
        assert_eq!(m.is_in_holiday(at, &*FixedClock::new(T0, 0)), Ok(false));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn year_without_lists_is_a_type_error() {
        let (m, dir) = mgr("typeerr", Some(&json!({"2026": {}})));
        let c = FixedClock::new(T0, H8);
        assert!(m.is_in_holiday(T0, &*c).unwrap_err().starts_with("Cannot read property 'includes'"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn real_table_copy_loads() {
        let dir = std::env::temp_dir().join(format!("geek-holiday-{}-real", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("settings.jsonz");
        std::fs::write(&p, include_bytes!("testdata/holiday_settings.jsonz")).unwrap();
        let m = HolidayManager::new(p);
        let c = FixedClock::new(T0, H8);
        // 2026-10-01 National Day, 2026-10-10 adjusted workday (Saturday), 2027-01-31 workday (Sunday).
        let oct1 = T0 + 273 * 86_400_000;
        assert_eq!(m.is_in_holiday(oct1, &*c), Ok(true));
        assert_eq!(m.is_in_holiday(oct1 + 9 * 86_400_000, &*c), Ok(false));
        assert_eq!(m.is_in_holiday(T0 + 365 * 86_400_000 + 30 * 86_400_000, &*c), Ok(false));
        std::fs::remove_dir_all(dir).unwrap();
    }

    // ------------------------------------------------------------------ cloud sync

    use crate::cloud_ot::rpc::testing::fake_cloud;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn year_entry(holiday: &[&str], workday: &[&str]) -> Value {
        json!({"holiday": holiday, "workday": workday})
    }

    #[test]
    fn newer_rules_follow_official() {
        let old = json!({"2026": year_entry(&["20260101"], &["20260104"])});
        // Higher max year wins even with fewer entries; a lower one never does.
        assert!(is_newer(&json!({"2027": year_entry(&[], &[])}), Some(&old)));
        assert!(!is_newer(&json!({"2025": year_entry(&["20250101", "20250102"], &[])}), Some(&old)));
        // Same year: identical content is not newer, any list difference is.
        assert!(!is_newer(&old, Some(&old)));
        assert!(is_newer(&json!({"2026": year_entry(&["20260101", "20260102"], &["20260104"])}), Some(&old)));
        assert!(is_newer(&json!({"2026": year_entry(&["20260102"], &["20260104"])}), Some(&old)));
        assert!(is_newer(&json!({"2026": year_entry(&["20260101"], &[])}), Some(&old)));
        // More years with the same top year content is newer; fewer years is not.
        let two = json!({"2026": year_entry(&["20260101"], &["20260104"]), "2025": year_entry(&[], &[])});
        assert!(is_newer(&two, Some(&old)));
        assert!(!is_newer(&old, Some(&two)));
        // No old table: anything with a year is newer; an empty table never is.
        assert!(is_newer(&old, None));
        assert!(!is_newer(&json!({}), None));
        assert!(!is_newer(&json!({}), Some(&old)));
    }

    fn cloud_mgr(name: &str) -> (Arc<HolidayManager>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("geek-holiday-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // The `holiday/` sub directory does not exist yet: the first save creates it.
        (Arc::new(HolidayManager::new(dir.join("holiday/settings.jsonz"))), dir)
    }

    /// Fake cloud answering `_sync.get_weekday_info`; the first `fail_first` requests get an error.
    fn weekday_cloud(bus: &Arc<MipsBus>, fail_first: usize, reqs: Arc<AtomicUsize>, extra_holiday: bool) -> tokio::task::JoinHandle<()> {
        fake_cloud(bus, move |req| {
            assert_eq!(req["method"], "_sync.get_weekday_info");
            assert_eq!(req["params"]["country"], "cn");
            let n = reqs.fetch_add(1, Ordering::SeqCst);
            if n < fail_first {
                return Some(json!({"id": req["id"], "error": {"code": -1, "message": "busy"}}));
            }
            let y = req["params"]["year"].as_i64().unwrap();
            let mut free = vec![format!("{y}0101")];
            if extra_holiday {
                free.push(format!("{y}0102"));
            }
            Some(json!({"id": req["id"], "result": {"freeday": free, "workday": [format!("{y}0104")]}}))
        })
    }

    #[tokio::test]
    async fn sync_retries_three_times_saves_only_newer_and_fetches_next_year_in_december() {
        let bus = Arc::new(MipsBus::new());
        let rpc = CloudRpc::new(Arc::clone(&bus));
        let (m, dir) = cloud_mgr("sync");
        let t = Duration::from_millis(200);
        let reqs = Arc::new(AtomicUsize::new(0));
        let cloud = weekday_cloud(&bus, 2, Arc::clone(&reqs), false);

        // October: this year only. Two failures, the third attempt succeeds.
        let oct = FixedClock::new(T0 + 273 * 86_400_000, H8);
        assert_eq!(sync_holidays(&m, &rpc, &*oct, t).await, Ok(true));
        assert_eq!(reqs.load(Ordering::SeqCst), 3);
        let saved = jsonz::load(m.path(), "x").unwrap();
        assert_eq!(saved, json!({"2026": year_entry(&["20260101"], &["20260104"])}));
        assert!(!m.path().with_extension("jsonz.tmp").exists(), "temp file renamed away");

        // Same content again: nothing is rewritten.
        let before = std::fs::read(m.path()).unwrap();
        assert_eq!(sync_holidays(&m, &rpc, &*oct, t).await, Ok(false));
        assert_eq!(std::fs::read(m.path()).unwrap(), before);

        // December: next year is fetched too, which makes the table newer.
        let dec = FixedClock::new(T0 + 348 * 86_400_000, H8);
        reqs.store(100, Ordering::SeqCst);
        assert_eq!(sync_holidays(&m, &rpc, &*dec, t).await, Ok(true));
        let saved = jsonz::load(m.path(), "x").unwrap();
        assert_eq!(saved.as_object().unwrap().keys().collect::<Vec<_>>(), ["2026", "2027"]);
        // A fresh manager (and the engine's own one) reads the very same file.
        assert!(HolidayManager::new(m.path()).is_in_holiday(T0 + 365 * 86_400_000, &*oct).unwrap());
        cloud.abort();

        // Changed list on the same year is newer.
        let reqs2 = Arc::new(AtomicUsize::new(100));
        let cloud = weekday_cloud(&bus, 0, reqs2, true);
        assert_eq!(sync_holidays(&m, &rpc, &*dec, t).await, Ok(true));
        assert_eq!(m.table().unwrap()["2026"]["holiday"], json!(["20260101", "20260102"]));
        cloud.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn sync_gives_up_after_three_failures_and_keeps_the_old_file() {
        let bus = Arc::new(MipsBus::new());
        let rpc = CloudRpc::new(Arc::clone(&bus));
        let (m, dir) = cloud_mgr("giveup");
        let reqs = Arc::new(AtomicUsize::new(0));
        let r2 = Arc::clone(&reqs);
        let cloud = fake_cloud(&bus, move |req| {
            let n = r2.fetch_add(1, Ordering::SeqCst);
            // Malformed result, error, then silence (timeout).
            match n {
                0 => Some(json!({"id": req["id"], "result": {"freeday": "x", "workday": null}})),
                1 => Some(json!({"id": req["id"], "error": {"code": 1}})),
                _ => None,
            }
        });
        let c = FixedClock::new(T0, H8);
        assert_eq!(
            sync_holidays(&m, &rpc, &*c, Duration::from_millis(60)).await,
            Err("Retry failed for 3 times, abort.".to_string())
        );
        assert_eq!(reqs.load(Ordering::SeqCst), 3);
        assert!(!m.path().exists());
        cloud.abort();
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn holiday_list_accepts_one_missing_list_like_official() {
        let bus = Arc::new(MipsBus::new());
        let rpc = CloudRpc::new(Arc::clone(&bus));
        let cloud = fake_cloud(&bus, |req| Some(json!({"id": req["id"], "result": {"freeday": ["20260101"]}})));
        assert_eq!(
            get_holiday_list(&rpc, 2026, Duration::from_millis(200)).await,
            Ok(json!({"holiday": ["20260101"], "workday": []}))
        );
        cloud.abort();
    }

    #[tokio::test]
    async fn driver_syncs_on_connect_and_again_on_reconnect_only() {
        let bus = Arc::new(MipsBus::new());
        let rpc = CloudRpc::new(Arc::clone(&bus));
        let (m, dir) = cloud_mgr("driver");
        let reqs = Arc::new(AtomicUsize::new(0));
        let cloud = weekday_cloud(&bus, 0, Arc::clone(&reqs), false);
        let up = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let timings = SyncTimings {
            rpc_timeout: Duration::from_millis(200),
            poll: Duration::from_millis(10),
            interval_min: Duration::from_secs(3600),
            interval_max: Duration::from_secs(7200),
            failure_retry: Duration::from_secs(3600),
        };
        let up2 = Arc::clone(&up);
        let task = tokio::spawn(run_holiday_sync(
            Arc::clone(&m),
            rpc,
            Arc::clone(&bus),
            move || up2.load(Ordering::SeqCst),
            FixedClock::new(T0 + 273 * 86_400_000, H8),
            timings,
            cancel.clone(),
        ));
        let wait_for = |n: usize| {
            let reqs = Arc::clone(&reqs);
            async move {
                for _ in 0..200 {
                    if reqs.load(Ordering::SeqCst) >= n {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                false
            }
        };
        // Offline: nothing happens.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(reqs.load(Ordering::SeqCst), 0);
        // Connect: one round (October asks for this year only).
        up.store(true, Ordering::SeqCst);
        bus.publish(CLOUD_STATUS_TOPIC, br#"{"status":"cloud_connected"}"#.to_vec());
        assert!(wait_for(1).await);
        let saved = tokio::time::timeout(Duration::from_secs(2), async {
            while !m.path().exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            saved.is_ok(),
            "holiday sync request completed without saving its result"
        );
        // Still connected: the next round is hours away.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(reqs.load(Ordering::SeqCst), 1);
        // Drop and reconnect: another round right away.
        up.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        up.store(true, Ordering::SeqCst);
        assert!(wait_for(2).await);
        cancel.cancel();
        task.await.unwrap();
        cloud.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn random_interval_stays_in_range() {
        let (lo, hi) = (Duration::from_secs(3600), Duration::from_secs(6 * 3600));
        for _ in 0..50 {
            let d = random_between(lo, hi);
            assert!(d >= lo && d <= hi, "{d:?}");
        }
        assert_eq!(random_between(lo, lo), lo);
    }
}
