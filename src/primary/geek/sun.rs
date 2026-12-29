//! Sunrise / sunset times (spec §5.6, official `SunsetCalculator`).
//!
//! The algorithm is the well-known SunCalc one (Agafonkin): Julian day constants, solar mean
//! anomaly, equation of centre, solar transit and the hour angle at the horizon
//! `h0 = -0.833°` for an observer at height 0. Sunrise is mirrored around the solar transit:
//! `Jrise = Jnoon - (Jset - Jnoon)`.
//!
//! Instants are epoch milliseconds as `f64` so that "no sunrise/sunset today" is a real `NaN`
//! like official (`new Date(NaN).getTime()`).

use super::js;

const DAY_MS: f64 = 86_400_000.0;
const J1970: f64 = 2_440_588.0;
const J2000: f64 = 2_451_545.0;
const J0: f64 = 0.0009;
const TAU: f64 = 2.0 * std::f64::consts::PI;

const RAD: f64 = std::f64::consts::PI / 180.0;

/// Sunrise and sunset of one day (epoch ms, `NaN` when the sun does not rise/set).
#[derive(Debug, Clone, Copy)]
pub struct SunTimes {
    /// Sunset instant.
    pub sunset: f64,
    /// Sunrise instant.
    pub sunrise: f64,
}

/// `new Date(x).getTime()`: truncation to whole milliseconds, `NaN` outside the Date range.
fn time_clip(x: f64) -> f64 {
    if !x.is_finite() || x.abs() > 8.64e15 {
        f64::NAN
    } else {
        x.trunc() + 0.0
    }
}

fn from_julian(j: f64) -> f64 {
    time_clip((j + 0.5 - J1970) * DAY_MS)
}

fn to_days(ms: f64) -> f64 {
    ms / DAY_MS - 0.5 + J1970 - J2000
}

fn solar_mean_anomaly(d: f64) -> f64 {
    RAD * (357.5291 + 0.985_600_28 * d)
}

fn ecliptic_longitude(m: f64) -> f64 {
    let c = RAD * (1.9148 * m.sin() + 0.02 * (2.0 * m).sin() + 0.0003 * (3.0 * m).sin());
    m + c + RAD * 102.9372 + std::f64::consts::PI
}

fn declination(l: f64) -> f64 {
    ((RAD * 23.4397).sin() * l.sin()).asin()
}

fn julian_cycle(d: f64, lw: f64) -> f64 {
    // JS `Math.round`: ties go up.
    (d - J0 - lw / TAU + 0.5).floor()
}

fn approx_transit(ht: f64, lw: f64, n: f64) -> f64 {
    J0 + (ht + lw) / TAU + n
}

fn solar_transit_j(ds: f64, m: f64, l: f64) -> f64 {
    J2000 + ds + 0.0053 * m.sin() - 0.0069 * (2.0 * l).sin()
}

fn hour_angle(h: f64, phi: f64, d: f64) -> f64 {
    ((h.sin() - phi.sin() * d.sin()) / (phi.cos() * d.cos())).acos()
}

/// Sunrise and sunset of the day that `date_ms` falls into, at latitude/longitude in degrees
/// (east positive).
pub fn sun_times(date_ms: f64, lat: f64, lon: f64) -> SunTimes {
    let lw = RAD * -lon;
    let phi = RAD * lat;
    let d = to_days(date_ms);
    let n = julian_cycle(d, lw);
    let ds = approx_transit(0.0, lw, n);
    let m = solar_mean_anomaly(ds);
    let l = ecliptic_longitude(m);
    let dec = declination(l);
    let jnoon = solar_transit_j(ds, m, l);
    let h0 = -0.833 * RAD;
    let w = hour_angle(h0, phi, dec);
    let jset = solar_transit_j(approx_transit(w, lw, n), m, l);
    let jrise = jnoon - (jset - jnoon);
    SunTimes { sunset: from_julian(jset), sunrise: from_julian(jrise) }
}

fn next_event(now_ms: i64, lat: f64, lon: f64, offset_ms: f64, sunset: bool) -> Result<i64, String> {
    let base = time_clip(now_ms as f64 + offset_ms);
    for i in 0..=366 {
        let t = sun_times(base + DAY_MS * f64::from(i), lat, lon);
        let s = if sunset { t.sunset } else { t.sunrise };
        if !s.is_nan() && s > base {
            return Ok(s as i64);
        }
    }
    let what = if sunset { "Sunset" } else { "Sunrise" };
    Err(format!(
        "{what} algorithm error: {},{},{}",
        js::number_to_string(base),
        js::number_to_string(lat),
        js::number_to_string(lon)
    ))
}

/// `getNextSunset({latitude, longitude, offset})`: the first sunset after `now_ms + offset_ms`
/// (looking at 367 consecutive days). Error text matches official when there is none.
pub fn next_sunset(now_ms: i64, lat: f64, lon: f64, offset_ms: f64) -> Result<i64, String> {
    next_event(now_ms, lat, lon, offset_ms, true)
}

/// `getNextSunrise(...)`, see [`next_sunset`].
pub fn next_sunrise(now_ms: i64, lat: f64, lon: f64, offset_ms: f64) -> Result<i64, String> {
    next_event(now_ms, lat, lon, offset_ms, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-MM-DD 12:00 at UTC+8 (a point inside the Beijing local day).
    fn noon_cst(m: u32, d: u32) -> f64 {
        // days from 1970-01-01 to 2026-01-01 = 20454
        let cum = [0u32, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
        let days = 20_454 + cum[(m - 1) as usize] + d - 1;
        f64::from(days) * DAY_MS + 4.0 * 3_600_000.0
    }

    /// Minutes after local midnight (UTC+8) of an epoch-ms instant.
    fn minutes_cst(ms: f64) -> f64 {
        (ms + 8.0 * 3_600_000.0).rem_euclid(DAY_MS) / 60_000.0
    }

    fn assert_close(label: &str, got: f64, want_h: u32, want_m: f64) {
        let want = f64::from(want_h) * 60.0 + want_m;
        assert!((got - want).abs() <= 2.0, "{label}: got {got:.2} min, want {want:.2} (±2)");
    }

    #[test]
    fn beijing_known_days() {
        // (date, SunCalc reference (rise, set), NOAA solar calculator (rise, set)), minutes after
        // local midnight at UTC+8 for Beijing 39.9N 116.4E. The SunCalc reference is an
        // independent port of Agafonkin's reference code; the Rust output must match it to
        // 3 s. NOAA (zenith 90.833°) is the published-times proxy: SunCalc drifts by 1-2.5 min
        // from it (equation-of-time and declination approximations, worst near an equinox).
        let cases = [
            ((3, 20), (380.17, 1106.53), (378.56, 1105.96)),
            ((6, 21), (287.22, 1187.44), (285.98, 1186.34)),
            ((9, 23), (363.58, 1093.04), (362.53, 1090.61)),
            ((12, 21), (453.43, 1013.55), (452.16, 1012.46)),
            ((1, 1), (457.15, 1020.57), (455.93, 1019.84)),
        ];
        for ((m, d), (sc_rise, sc_set), (noaa_rise, noaa_set)) in cases {
            let t = sun_times(noon_cst(m, d), 39.9, 116.4);
            let (rise, set) = (minutes_cst(t.sunrise), minutes_cst(t.sunset));
            assert!((rise - sc_rise).abs() < 0.05, "sunrise {m}-{d}: {rise:.2} vs SunCalc {sc_rise}");
            assert!((set - sc_set).abs() < 0.05, "sunset {m}-{d}: {set:.2} vs SunCalc {sc_set}");
            assert!((rise - noaa_rise).abs() <= 2.0, "sunrise {m}-{d}: {rise:.2} vs NOAA {noaa_rise}");
            assert!((set - noaa_set).abs() <= 2.5, "sunset {m}-{d}: {set:.2} vs NOAA {noaa_set}");
        }
    }

    #[test]
    fn southern_hemisphere() {
        // Sydney 33.87S 151.21E, 2026-01-15, UTC+11: SunCalc reference 06:00:31 / 20:10:20,
        // NOAA 05:59:30 / 20:09:00.
        let t = sun_times(noon_cst(1, 15) + 3.0 * 3_600_000.0, -33.87, 151.21);
        let local = |ms: f64| (ms + 11.0 * 3_600_000.0).rem_euclid(DAY_MS) / 60_000.0;
        assert!((local(t.sunrise) - 360.51).abs() < 0.05, "{}", local(t.sunrise));
        assert!((local(t.sunset) - 1210.34).abs() < 0.05, "{}", local(t.sunset));
        assert!((local(t.sunrise) - 359.49).abs() <= 2.0 && (local(t.sunset) - 1209.0).abs() <= 2.0);
    }

    #[test]
    fn polar_night_has_no_sunrise_that_day() {
        // 80N, 2026-12-21: the sun never rises.
        let t = sun_times(noon_cst(12, 21), 80.0, 0.0);
        assert!(t.sunrise.is_nan() && t.sunset.is_nan());
    }

    #[test]
    fn next_event_skips_to_following_day_and_applies_offset() {
        // 2026-06-21 20:00 CST (after the 19:46 sunset): next sunset is on the 22nd.
        let now = (noon_cst(6, 21) + 8.0 * 3_600_000.0) as i64;
        let s = next_sunset(now, 39.9, 116.4, 0.0).unwrap();
        let day = (s as f64 + 8.0 * 3_600_000.0).div_euclid(DAY_MS);
        assert_eq!(day, (noon_cst(6, 22) + 8.0 * 3_600_000.0).div_euclid(DAY_MS));
        assert!(s > now);
        // Before sunrise the next sunrise is the same day.
        let early = (noon_cst(6, 21) - 10.0 * 3_600_000.0) as i64; // 02:00 CST
        let r = next_sunrise(early, 39.9, 116.4, 0.0).unwrap();
        assert_close("same-day sunrise", minutes_cst(r as f64), 4, 46.0);
        assert!(r > early);
        // An offset shifts the search window, not the event: the caller re-adds it.
        let off = -30.0 * 60_000.0;
        let r2 = next_sunrise(early, 39.9, 116.4, off).unwrap();
        assert_eq!(r2, r);
        // 30 minutes after sunrise, with "30 minutes after" (offset -30 min in the search):
        // the instant 04:50 is before 04:46 + 30 min, so the event is still today's.
        let at_0450 = r + 4 * 60_000;
        let r3 = next_sunrise(at_0450, 39.9, 116.4, off).unwrap();
        assert_eq!(r3, r, "event + 30 min = 05:16 is still in the future");
    }

    #[test]
    fn no_event_in_a_year_reports_official_error() {
        let e = next_sunset(0, 90.0, 0.0, 0.0).unwrap_err();
        assert_eq!(e, "Sunset algorithm error: 0,90,0");
        let e = next_sunrise(0, 90.0, 0.5, 0.0).unwrap_err();
        assert_eq!(e, "Sunrise algorithm error: 0,90,0.5");
    }
}
