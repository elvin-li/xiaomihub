//! Holiday table (spec §5.5, official `HolidayManager`), read-only.
//!
//! The table is `<root>/holiday/settings.jsonz` (official JSONZ):
//! `{"<year>": {"holiday": ["YYYYMMDD", …], "workday": ["YYYYMMDD", …]}}`.
//!
//! Deviation from official: the cloud sync (`_sync.get_weekday_info` over `local/ot/rpcReq`),
//! its retry/schedule and the midnight `onHolidayChange` notification (no autoLocal node
//! listens to it) do not exist here. The file is only *read*. A real primary keeps it fresh
//! through fileSync, so the manager re-reads it whenever its modification time or size
//! changes (checked on every lookup, one `stat`). A file that disappears or becomes
//! unreadable after a good load keeps the last good table, like official keeps its in-memory
//! copy; before any good load every lookup fails with `Holiday setting not synced`.

use super::clock::{local_civil, Clock};
use super::jsonz;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;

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
}
