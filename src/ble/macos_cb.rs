//! macOS CoreBluetooth FFI bridge (`src/ble/macos_cb.m`) with zero-alloc
//! 65-minute UUID↔MAC correlation across `0xFE95` and Xiaomi `0x038F` frames.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub type RawAdvMsg = super::BleAdvMsg;

const CORR_CACHE_MAX: usize = 512;
const CORR_CACHE_TTL: Duration = Duration::from_secs(3_900);
const MFR_XIAOMI: u16 = 0x038F;
#[cfg(any(target_os = "macos", test))]
const ORDER_COMPACT_SLACK: usize = 64;

static CB_STATE: AtomicI32 = AtomicI32::new(0);
static CB_TX: OnceLock<RwLock<Option<mpsc::Sender<RawAdvMsg>>>> = OnceLock::new();
static CB_CTRL: Mutex<()> = Mutex::new(());
#[cfg(any(target_os = "macos", test))]
static CB_CORR: OnceLock<Mutex<CbUuidMacCache>> = OnceLock::new();

pub fn current_cb_state() -> i32 {
    CB_STATE.load(Ordering::Relaxed)
}

#[cfg(any(target_os = "macos", test))]
struct CbUuidMacCache {
    map: HashMap<u128, ([u8; 6], Instant)>,
    order: VecDeque<(u128, Instant)>,
}

#[cfg(any(target_os = "macos", test))]
impl CbUuidMacCache {
    fn new() -> Self {
        Self {
            map: HashMap::with_capacity(64),
            order: VecDeque::with_capacity(64),
        }
    }

    fn put(&mut self, uuid: u128, mac_le: [u8; 6], now: Instant) {
        if mac_le == [0; 6] {
            return;
        }
        while let Some(&(old_u, ts)) = self.order.front() {
            let expired = now.saturating_duration_since(ts) > CORR_CACHE_TTL;
            let over_cap = self.map.len() >= CORR_CACHE_MAX && !self.map.contains_key(&uuid);
            if !expired && !over_cap {
                break;
            }
            self.order.pop_front();
            if let Some(&(_, cur_ts)) = self.map.get(&old_u) {
                if cur_ts == ts {
                    self.map.remove(&old_u);
                }
            }
        }
        self.map.insert(uuid, (mac_le, now));
        self.order.push_back((uuid, now));
        // Refreshing a UUID leaves its older order entries stale; drop them once the
        // queue outgrows the live map so high-rate advertisers cannot grow it unbounded.
        if self.order.len() > ORDER_COMPACT_SLACK + 2 * self.map.len() {
            let map = &self.map;
            self.order
                .retain(|&(u, ts)| map.get(&u).is_some_and(|&(_, cur)| cur == ts));
        }
    }

    fn get(&mut self, uuid: u128, now: Instant) -> Option<[u8; 6]> {
        let &(mac_le, ts) = self.map.get(&uuid)?;
        if now.saturating_duration_since(ts) <= CORR_CACHE_TTL {
            Some(mac_le)
        } else {
            self.map.remove(&uuid);
            None
        }
    }

    /// Resolve `(effective_uuid16, fallback_mac_le)` or `None` for identity-only `0x038F` beacons.
    fn resolve(
        &mut self,
        cb_uuid: Option<u128>,
        uuid16: u16,
        data: &[u8],
        now: Instant,
    ) -> Option<(u16, Option<[u8; 6]>)> {
        if uuid16 == MFR_XIAOMI {
            let mac_le = extract_mibeacon_mac_le(data)?;
            if let Some(u) = cb_uuid {
                self.put(u, mac_le, now);
            }
            // Object-bearing Xiaomi 0x038F MiBeacon frames (e.g. SJWS01LM/RTCGQ02LM/MCCGQ02HL)
            // share the 0xFE95 frame layout and can be decrypted directly when objects are present.
            if (data[0] & 0x40) != 0 && data.len() > 11 {
                return Some((0xFE95, Some(mac_le)));
            }
            return None;
        }
        if uuid16 == 0xFE95 {
            if let Some(mac_le) = extract_mibeacon_mac_le(data) {
                if let Some(u) = cb_uuid {
                    self.put(u, mac_le, now);
                }
                return Some((0xFE95, Some(mac_le)));
            }
        }
        let cached = cb_uuid.and_then(|u| self.get(u, now));
        Some((uuid16, cached))
    }
}

#[cfg(any(target_os = "macos", test))]
#[inline]
fn extract_mibeacon_mac_le(data: &[u8]) -> Option<[u8; 6]> {
    if data.len() < 11 || (data[0] & 0x10) == 0 {
        return None;
    }
    let ver = (data[1] >> 4) & 0x0F;
    let pid = u16::from_le_bytes([data[2], data[3]]);
    if !(2..=5).contains(&ver) && !(ver == 0 && pid == 0x0153) {
        return None;
    }
    let mut mac_le = [0u8; 6];
    mac_le.copy_from_slice(&data[5..11]);
    (mac_le != [0; 6]).then_some(mac_le)
}

#[cfg(any(target_os = "macos", test))]
#[inline]
fn parse_cb_uuid_u128(bytes: &[u8]) -> Option<u128> {
    if bytes.is_empty() || bytes.len() > 40 {
        return None;
    }
    let mut acc: u128 = 0;
    let mut nibbles = 0u32;
    for &b in bytes {
        if b == b'-' {
            continue;
        }
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        if nibbles >= 32 {
            return None;
        }
        acc = (acc << 4) | (v as u128);
        nibbles += 1;
    }
    (nibbles == 32 && acc != 0).then_some(acc)
}

#[cfg(target_os = "macos")]
mod ffi {
    use super::*;
    use std::ffi::{c_char, CStr};

    type AdvFn = extern "C" fn(u16, *const u8, usize, i32, *const c_char);
    type StateFn = extern "C" fn(i32);

    extern "C" {
        fn xh_macos_cb_start(on_adv: AdvFn, on_state: StateFn) -> i32;
        fn xh_macos_cb_stop();
    }

    extern "C" fn on_adv(
        uuid16: u16,
        data: *const u8,
        len: usize,
        rssi: i32,
        uuid_cstr: *const c_char,
    ) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if data.is_null() || len == 0 || len > 512 {
                return;
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let cb_uuid = if uuid_cstr.is_null() {
                None
            } else {
                parse_cb_uuid_u128(unsafe { CStr::from_ptr(uuid_cstr) }.to_bytes())
            };
            let corr = CB_CORR.get_or_init(|| Mutex::new(CbUuidMacCache::new()));
            let resolved = corr.lock().unwrap_or_else(|e| e.into_inner()).resolve(
                cb_uuid,
                uuid16,
                slice,
                Instant::now(),
            );
            let Some((eff_uuid16, mac)) = resolved else {
                return;
            };
            if let Some(lock) = CB_TX.get() {
                if let Ok(g) = lock.try_read() {
                    if let Some(ref tx) = *g {
                        let _ = tx.try_send(RawAdvMsg {
                            mac,
                            uuid16: eff_uuid16,
                            rssi: rssi.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                            data: slice.to_vec(),
                        });
                    }
                }
            }
        }));
    }

    extern "C" fn on_state(state: i32) {
        let _ = std::panic::catch_unwind(|| {
            CB_STATE.store(state, Ordering::Relaxed);
        });
    }

    pub fn start_scan(tx: mpsc::Sender<RawAdvMsg>) -> bool {
        let _ctrl = CB_CTRL.lock().unwrap_or_else(|e| e.into_inner());
        let cell = CB_TX.get_or_init(|| RwLock::new(None));
        *cell.write().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        let ok = unsafe { xh_macos_cb_start(on_adv, on_state) == 0 };
        if !ok {
            *cell.write().unwrap_or_else(|e| e.into_inner()) = None;
        }
        ok
    }

    pub fn stop_scan() {
        let _ctrl = CB_CTRL.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            xh_macos_cb_stop();
        }
        if let Some(cell) = CB_TX.get() {
            *cell.write().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod ffi {
    use super::*;
    pub fn start_scan(tx: mpsc::Sender<RawAdvMsg>) -> bool {
        let _ctrl = CB_CTRL.lock().unwrap_or_else(|e| e.into_inner());
        let _ = CB_TX.get_or_init(|| RwLock::new(Some(tx)));
        false
    }
    pub fn stop_scan() {}
}

pub use ffi::{start_scan, stop_scan};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cb_uuid_correlates_038f_to_frameless_fe95_over_65_minutes() {
        let mut cache = CbUuidMacCache::new();
        let u = parse_cb_uuid_u128(b"11111111-2222-3333-4444-555555555555").unwrap();
        let t0 = Instant::now();
        // Pure 11-byte 0x038F identity frame learns MAC [0x17, 0x33, 0x05, 0x07, 0xC1, 0xA4] without emitting
        let mfr_id = [
            0x10u8, 0x59, 0x0B, 0x52, 0x01, 0x17, 0x33, 0x05, 0x07, 0xC1, 0xA4,
        ];
        assert_eq!(cache.resolve(Some(u), MFR_XIAOMI, &mfr_id, t0), None);

        // 40 minutes later (< 65 min TTL), frameless 0xFE95 frame resolves cached MAC
        let frameless = [0x48u8, 0x59, 0x0B, 0x52, 0x02, 0xAB, 0xCD, 0xEF];
        let res = cache.resolve(Some(u), 0xFE95, &frameless, t0 + Duration::from_secs(2_400));
        assert_eq!(
            res,
            Some((0xFE95, Some([0x17, 0x33, 0x05, 0x07, 0xC1, 0xA4])))
        );

        // Object-bearing 0x038F frame forwards directly as 0xFE95 with MAC
        let mfr_obj = [
            0x50u8, 0x50, 0x0B, 0x52, 0x03, 0x17, 0x33, 0x05, 0x07, 0xC1, 0xA4, 0x04, 0x10, 0x02,
            0xE6, 0x00,
        ];
        assert_eq!(
            cache.resolve(
                Some(u),
                MFR_XIAOMI,
                &mfr_obj,
                t0 + Duration::from_secs(2_401)
            ),
            Some((0xFE95, Some([0x17, 0x33, 0x05, 0x07, 0xC1, 0xA4])))
        );

        // Past 65 min after last refresh (2401 + 3901), correlation expires cleanly
        assert_eq!(
            cache.resolve(
                Some(u),
                0xFE95,
                &frameless,
                t0 + Duration::from_secs(2_401 + 3_901)
            ),
            Some((0xFE95, None))
        );
    }

    #[test]
    fn cb_uuid_order_queue_stays_bounded_under_high_rate_refresh() {
        let mut cache = CbUuidMacCache::new();
        let t0 = Instant::now();
        let mac = [0x17, 0x33, 0x05, 0x07, 0xC1, 0xA4];
        for i in 0..100_000u64 {
            let u = 1 + (i % 4) as u128;
            cache.put(u, mac, t0 + Duration::from_millis(i));
        }
        assert_eq!(cache.map.len(), 4);
        assert!(
            cache.order.len() <= ORDER_COMPACT_SLACK + 2 * CORR_CACHE_MAX,
            "order grew to {}",
            cache.order.len()
        );
        assert!(cache.order.len() <= ORDER_COMPACT_SLACK + 2 * cache.map.len() + 1);
        // Live entries still resolve after compaction
        assert_eq!(cache.get(3, t0 + Duration::from_secs(200)), Some(mac));
    }
}
