//! macOS CoreBluetooth FFI bridge (`src/ble/macos_cb.m`).

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use tokio::sync::mpsc;

pub type RawAdvMsg = super::BleAdvMsg;

static CB_STATE: AtomicI32 = AtomicI32::new(0);
static CB_TX: OnceLock<RwLock<Option<mpsc::Sender<RawAdvMsg>>>> = OnceLock::new();
static CB_CTRL: Mutex<()> = Mutex::new(());

pub fn current_cb_state() -> i32 {
    CB_STATE.load(Ordering::Relaxed)
}

#[cfg(target_os = "macos")]
mod ffi {
    use super::*;
    use std::ffi::c_char;

    type AdvFn = extern "C" fn(u16, *const u8, usize, i32, *const c_char);
    type StateFn = extern "C" fn(i32);

    extern "C" {
        fn xh_macos_cb_start(on_adv: AdvFn, on_state: StateFn) -> i32;
        fn xh_macos_cb_stop();
    }

    extern "C" fn on_adv(uuid16: u16, data: *const u8, len: usize, rssi: i32, _name: *const c_char) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if data.is_null() || len == 0 || len > 512 {
                return;
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            if let Some(lock) = CB_TX.get() {
                if let Ok(g) = lock.try_read() {
                    if let Some(ref tx) = *g {
                        let _ = tx.try_send(RawAdvMsg {
                            mac: None,
                            uuid16,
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
