//! Time source for the engine: wall clock (`Date.now()`), a monotonic clock for relative
//! timers (`os.setTimeout`), and the local UTC offset (`-getTimezoneOffset()`).

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Milliseconds per day.
pub const DAY_MS: i64 = 86_400_000;

/// Engine clock.
pub trait Clock: Send + Sync {
    /// Wall clock, Unix epoch milliseconds (`Date.now()`).
    fn now_ms(&self) -> i64;
    /// Monotonic milliseconds (only differences are meaningful).
    fn mono_ms(&self) -> u64;
    /// Local offset from UTC in milliseconds at wall time `at_ms` (UTC+8 → `28_800_000`).
    fn utc_offset_ms(&self, at_ms: i64) -> i64;

    /// Local wall time in ms (`at + offset`), handy for day/second-of-day math.
    fn local_ms(&self, at_ms: i64) -> i64 {
        at_ms + self.utc_offset_ms(at_ms)
    }
}

/// Calendar fields of a local wall time (what `new Date(ts)` getters report).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Civil {
    /// Full year (`getFullYear`).
    pub year: i64,
    /// Month 1–12 (`getMonth() + 1`).
    pub month: u32,
    /// Day of month 1–31 (`getDate`).
    pub day: u32,
    /// Day of week, 0 = Sunday (`getDay`).
    pub weekday: u32,
    /// `3600 * getHours() + 60 * getMinutes() + getSeconds()`.
    pub sec_of_day: i64,
}

/// Calendar fields of local time `local_ms` (milliseconds since the epoch, already offset).
pub fn civil_from_local_ms(local_ms: i64) -> Civil {
    let days = local_ms.div_euclid(DAY_MS);
    let sec_of_day = local_ms.rem_euclid(DAY_MS) / 1000;
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    Civil { year, month, day, weekday: (days + 4).rem_euclid(7) as u32, sec_of_day }
}

/// Calendar fields of wall time `at_ms` in the clock's local zone.
pub fn local_civil(clock: &dyn Clock, at_ms: i64) -> Civil {
    civil_from_local_ms(clock.local_ms(at_ms))
}

/// Real system clock.
pub struct SystemClock {
    base: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self { base: Instant::now() }
    }
}

impl SystemClock {
    /// Shared system clock.
    pub fn shared() -> Arc<dyn Clock> {
        Arc::new(Self::default())
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    fn mono_ms(&self) -> u64 {
        self.base.elapsed().as_millis() as u64
    }

    fn utc_offset_ms(&self, at_ms: i64) -> i64 {
        local_utc_offset_secs(at_ms.div_euclid(1000)) * 1000
    }
}

/// `struct tm` layout shared by glibc, musl and Darwin (`tm_gmtoff` follows `tm_isdst`).
#[repr(C)]
struct Tm {
    tm_sec: i32,
    tm_min: i32,
    tm_hour: i32,
    tm_mday: i32,
    tm_mon: i32,
    tm_year: i32,
    tm_wday: i32,
    tm_yday: i32,
    tm_isdst: i32,
    tm_gmtoff: std::ffi::c_long,
    tm_zone: *const std::ffi::c_char,
}

/// Local UTC offset in seconds at Unix time `t` via `localtime_r` (0 when unavailable).
#[cfg(unix)]
pub fn local_utc_offset_secs(t: i64) -> i64 {
    extern "C" {
        fn localtime_r(t: *const std::ffi::c_long, out: *mut Tm) -> *mut Tm;
    }
    let mut tm = Tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 0,
        tm_mon: 0,
        tm_year: 0,
        tm_wday: 0,
        tm_yday: 0,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: std::ptr::null(),
    };
    // `time_t` is `long` on the targets we build for.
    let tt = t as std::ffi::c_long;
    // SAFETY: `localtime_r` is thread-safe, reads one time_t and fills the caller's struct.
    let r = unsafe { localtime_r(&tt, &mut tm) };
    if r.is_null() {
        return 0;
    }
    tm.tm_gmtoff as i64
}

/// Non-unix fallback: UTC.
#[cfg(not(unix))]
pub fn local_utc_offset_secs(_t: i64) -> i64 {
    0
}

/// Test clock: wall time, monotonic time and UTC offset are set explicitly.
#[derive(Debug)]
pub struct FixedClock {
    wall: AtomicI64,
    mono: AtomicU64,
    offset: AtomicI64,
}

impl FixedClock {
    /// New clock at wall time `now_ms` with UTC offset `offset_ms`.
    pub fn new(now_ms: i64, offset_ms: i64) -> Arc<Self> {
        Arc::new(Self {
            wall: AtomicI64::new(now_ms),
            mono: AtomicU64::new(1_000_000),
            offset: AtomicI64::new(offset_ms),
        })
    }

    /// Advance both wall and monotonic time.
    pub fn advance(&self, ms: u64) {
        self.wall.fetch_add(ms as i64, Ordering::SeqCst);
        self.mono.fetch_add(ms, Ordering::SeqCst);
    }

    /// Jump the wall clock only (NTP step); monotonic time is unchanged.
    pub fn set_wall(&self, now_ms: i64) {
        self.wall.store(now_ms, Ordering::SeqCst);
    }

    /// Change the UTC offset (timezone / DST change).
    pub fn set_offset(&self, offset_ms: i64) {
        self.offset.store(offset_ms, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.wall.load(Ordering::SeqCst)
    }

    fn mono_ms(&self) -> u64 {
        self.mono.load(Ordering::SeqCst)
    }

    fn utc_offset_ms(&self, _at_ms: i64) -> i64 {
        self.offset.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_advances() {
        let c = FixedClock::new(1_000, 8 * 3_600_000);
        c.advance(500);
        assert_eq!(c.now_ms(), 1_500);
        assert_eq!(c.local_ms(0), 28_800_000);
        c.set_wall(10);
        assert_eq!(c.now_ms(), 10);
        assert_eq!(c.mono_ms(), 1_000_500);
    }

    #[test]
    fn civil_fields() {
        // 2026-01-01 00:00 UTC+8 is a Thursday.
        let c = civil_from_local_ms(1_767_196_800_000 + 8 * 3_600_000);
        assert_eq!((c.year, c.month, c.day, c.weekday, c.sec_of_day), (2026, 1, 1, 4, 0));
        let c = civil_from_local_ms(-1);
        assert_eq!((c.year, c.month, c.day, c.weekday, c.sec_of_day), (1969, 12, 31, 3, 86_399));
        let c = civil_from_local_ms(951_782_400_000 + 86_399_000); // 2000-02-29 23:59:59
        assert_eq!((c.year, c.month, c.day, c.weekday), (2000, 2, 29, 2));
        assert_eq!(c.sec_of_day, 86_399);
    }

    #[test]
    fn system_offset_is_sane() {
        let c = SystemClock::default();
        let off = c.utc_offset_ms(c.now_ms());
        assert!(off.abs() <= 14 * 3_600_000, "offset {off}");
        assert_eq!(off % 60_000, 0);
    }
}
