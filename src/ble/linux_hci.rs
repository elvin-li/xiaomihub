//! Pure-Rust Linux raw HCI (`AF_BLUETOOTH = 31`, `BTPROTO_HCI = 1`) passive LE scanner.
//!
//! Zero external crates or C toolchains required; falls back gracefully when
//! `CAP_NET_RAW` or Bluetooth hardware is absent.

use crate::ble::esphome::extract_ble_service_data;

pub type HciAdvReport = ([u8; 6], i16, Vec<(u16, Vec<u8>)>);

/// Parse an HCI LE Meta Event (`0x04, 0x3E, ...`) into `(mac_le, rssi, Vec<(uuid16, data)>)`.
pub fn parse_hci_le_adv_packet(pkt: &[u8]) -> Vec<HciAdvReport> {
    if pkt.len() < 5 || pkt[0] != 0x04 || pkt[1] != 0x3E {
        return Vec::new();
    }
    let plen = pkt[2] as usize;
    if plen == 0 || 3 + plen > pkt.len() {
        return Vec::new();
    }
    let body = &pkt[3..3 + plen];
    let subevent = body[0];
    let mut out = Vec::new();

    match subevent {
        // LE Advertising Report (0x02)
        0x02 if body.len() >= 2 => {
            let num = body[1] as usize;
            let mut pos = 2usize;
            for _ in 0..num {
                if pos + 9 > body.len() {
                    break;
                }
                let addr_le = &body[pos + 2..pos + 8];
                let dlen = body[pos + 8] as usize;
                let dstart = pos + 9;
                let dend = dstart + dlen;
                if dend >= body.len() {
                    break;
                }
                let ad = &body[dstart..dend];
                let rssi = (body[dend] as i8) as i16;
                let clean_rssi = if (-127..0).contains(&rssi) { rssi } else { -75 };
                let svcs = extract_ble_service_data(ad);
                if !svcs.is_empty() {
                    if let Ok(mac_le) = <[u8; 6]>::try_from(addr_le) {
                        out.push((mac_le, clean_rssi, svcs));
                    }
                }
                pos = dend + 1;
            }
        }
        // LE Extended Advertising Report (0x0D)
        0x0D if body.len() >= 2 => {
            let num = body[1] as usize;
            let mut pos = 2usize;
            for _ in 0..num {
                if pos + 24 > body.len() {
                    break;
                }
                let addr_le = &body[pos + 3..pos + 9];
                let rssi = (body[pos + 13] as i8) as i16;
                let clean_rssi = if (-127..0).contains(&rssi) { rssi } else { -75 };
                let dlen = body[pos + 23] as usize;
                let dstart = pos + 24;
                let dend = dstart + dlen;
                if dend > body.len() {
                    break;
                }
                let svcs = extract_ble_service_data(&body[dstart..dend]);
                if !svcs.is_empty() {
                    if let Ok(mac_le) = <[u8; 6]>::try_from(addr_le) {
                        out.push((mac_le, clean_rssi, svcs));
                    }
                }
                pos = dend;
            }
        }
        _ => {}
    }

    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn should_retry_hci_io_err(kind: std::io::ErrorKind) -> bool {
    kind == std::io::ErrorKind::Interrupted
}

#[cfg(target_os = "linux")]
mod sys {
    use super::{parse_hci_le_adv_packet, should_retry_hci_io_err};
    use std::os::raw::{c_int, c_short, c_ulong, c_void};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    const AF_BLUETOOTH: c_int = 31;
    const SOCK_RAW: c_int = 3;
    const BTPROTO_HCI: c_int = 1;
    const SOL_HCI: c_int = 0;
    const HCI_FILTER_OPT: c_int = 2;
    const POLLIN: c_short = 0x0001;
    const POLLERR: c_short = 0x0008;
    const POLLHUP: c_short = 0x0010;
    const POLLNVAL: c_short = 0x0020;

    #[repr(C)]
    struct SockAddrHci {
        hci_family: u16,
        hci_dev: u16,
        hci_channel: u16,
    }

    #[repr(C)]
    struct HciFilter {
        type_mask: u32,
        event_mask: [u32; 2],
        opcode: u16,
    }

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }

    extern "C" {
        fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        fn bind(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
        fn setsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
        fn eventfd(initval: u32, flags: c_int) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    struct WakeFd(c_int);

    impl Drop for WakeFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    close(self.0);
                }
            }
        }
    }

    struct ScanningDropGuard(Option<Arc<crate::ble::BleStats>>);

    impl Drop for ScanningDropGuard {
        fn drop(&mut self) {
            if let Some(ref stats) = self.0 {
                stats.scanning.store(false, Ordering::Relaxed);
            }
        }
    }

    fn write_all_hci(fd: c_int, buf: &[u8]) -> std::io::Result<()> {
        let mut off = 0usize;
        while off < buf.len() {
            let n = unsafe { write(fd, buf[off..].as_ptr().cast::<c_void>(), buf.len() - off) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if should_retry_hci_io_err(err.kind()) {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "short HCI write",
                ));
            }
            off += n as usize;
        }
        Ok(())
    }

    /// Start Linux raw HCI passive LE scan thread (`hci0`). Returns join handle if opened.
    pub fn spawn_linux_hci_scan(
        adv_tx: mpsc::Sender<crate::ble::BleAdvMsg>,
        cancel: CancellationToken,
    ) -> Option<std::thread::JoinHandle<()>> {
        spawn_linux_hci_scan_tracked(adv_tx, cancel, None)
    }

    /// Start Linux raw HCI passive LE scan thread (`hci0`), clearing `ble_stats.scanning` on exit.
    pub fn spawn_linux_hci_scan_tracked(
        adv_tx: mpsc::Sender<crate::ble::BleAdvMsg>,
        cancel: CancellationToken,
        ble_stats: Option<Arc<crate::ble::BleStats>>,
    ) -> Option<std::thread::JoinHandle<()>> {
        let fd = unsafe { socket(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI) };
        if fd < 0 {
            tracing::debug!("Linux HCI socket unavailable (non-fatal)");
            return None;
        }
        let addr = SockAddrHci {
            hci_family: AF_BLUETOOTH as u16,
            hci_dev: 0,
            hci_channel: 0,
        };
        let brc = unsafe {
            bind(
                fd,
                (&addr as *const SockAddrHci).cast::<c_void>(),
                std::mem::size_of::<SockAddrHci>() as u32,
            )
        };
        if brc < 0 {
            unsafe {
                close(fd);
            }
            tracing::debug!("Linux HCI hci0 bind unavailable (need CAP_NET_RAW or adapter)");
            return None;
        }

        // Accept HCI Event (0x04), LE Meta Event (0x3E)
        let flt = HciFilter {
            type_mask: 1u32 << 4,
            event_mask: [0u32, 1u32 << (0x3Eu32 - 32)],
            opcode: 0,
        };
        let src = unsafe {
            setsockopt(
                fd,
                SOL_HCI,
                HCI_FILTER_OPT,
                (&flt as *const HciFilter).cast::<c_void>(),
                std::mem::size_of::<HciFilter>() as u32,
            )
        };
        if src < 0 {
            tracing::warn!(error = %std::io::Error::last_os_error(), "Linux HCI setsockopt HCI_FILTER failed");
            unsafe {
                close(fd);
            }
            return None;
        }

        // LE Set Scan Parameters: passive (0x00), interval=0x0060, window=0x0030
        let scan_params: [u8; 11] = [0x01, 0x0B, 0x20, 0x07, 0x00, 0x60, 0x00, 0x30, 0x00, 0x00, 0x00];
        if let Err(e) = write_all_hci(fd, &scan_params) {
            tracing::warn!(error = %e, "Linux HCI LE Set Scan Parameters failed");
            unsafe {
                close(fd);
            }
            return None;
        }
        // LE Set Scan Enable: enable=1, filter_dup=0
        let scan_on: [u8; 6] = [0x01, 0x0C, 0x20, 0x02, 0x01, 0x00];
        if let Err(e) = write_all_hci(fd, &scan_on) {
            tracing::warn!(error = %e, "Linux HCI LE Set Scan Enable failed");
            unsafe {
                close(fd);
            }
            return None;
        }
        let scan_enabled = true;

        let wake_opt: Option<Arc<WakeFd>> = if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let efd = unsafe { eventfd(0, 0) };
            if efd >= 0 {
                let wake = Arc::new(WakeFd(efd));
                let wake_c = Arc::clone(&wake);
                let cancel_c = cancel.clone();
                rt.spawn(async move {
                    cancel_c.cancelled().await;
                    let val: u64 = 1;
                    unsafe {
                        let _ = write(wake_c.0, (&val as *const u64).cast::<c_void>(), 8);
                    }
                });
                Some(wake)
            } else {
                None
            }
        } else {
            None
        };

        let scanning_guard = ScanningDropGuard(ble_stats);
        match std::thread::Builder::new()
            .name("xh-linux-hci".into())
            .spawn(move || {
                let _scan_guard = scanning_guard;
                let mut buf = [0u8; 512];
                while !cancel.is_cancelled() {
                    let prc = if let Some(ref wake) = wake_opt {
                        let mut pfds = [
                            PollFd {
                                fd,
                                events: POLLIN,
                                revents: 0,
                            },
                            PollFd {
                                fd: wake.0,
                                events: POLLIN,
                                revents: 0,
                            },
                        ];
                        let rc = unsafe { poll(pfds.as_mut_ptr(), 2, -1) };
                        if rc < 0 {
                            if should_retry_hci_io_err(std::io::Error::last_os_error().kind()) {
                                continue;
                            }
                            break;
                        }
                        if (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0
                            || cancel.is_cancelled()
                        {
                            let mut val = 0u64;
                            let _ = unsafe { read(wake.0, (&mut val as *mut u64).cast::<c_void>(), 8) };
                            break;
                        }
                        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
                            break;
                        }
                        if (pfds[0].revents & POLLIN) == 0 {
                            continue;
                        }
                        rc
                    } else {
                        let mut pfd = PollFd {
                            fd,
                            events: POLLIN,
                            revents: 0,
                        };
                        let rc = unsafe { poll(&mut pfd, 1, 200) };
                        if rc < 0 {
                            if should_retry_hci_io_err(std::io::Error::last_os_error().kind()) {
                                continue;
                            }
                            break;
                        }
                        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
                            break;
                        }
                        if rc == 0 || (pfd.revents & POLLIN) == 0 {
                            continue;
                        }
                        rc
                    };
                    if prc <= 0 {
                        continue;
                    }
                    let n = loop {
                        let rc = unsafe { read(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
                        if rc < 0 && should_retry_hci_io_err(std::io::Error::last_os_error().kind()) {
                            if cancel.is_cancelled() {
                                break 0;
                            }
                            continue;
                        }
                        break rc;
                    };
                    if n <= 0 {
                        if n < 0 {
                            tracing::warn!(error = %std::io::Error::last_os_error(), "Linux HCI read failed; exiting scanner thread");
                        }
                        break;
                    }
                    for (mac_le, rssi, svcs) in parse_hci_le_adv_packet(&buf[..n as usize]) {
                        for (uuid16, payload) in svcs {
                            let _ = adv_tx.try_send(crate::ble::BleAdvMsg {
                                mac: Some(mac_le),
                                uuid16,
                                rssi,
                                data: payload,
                            });
                        }
                    }
                }
                if scan_enabled {
                    let scan_off: [u8; 6] = [0x01, 0x0C, 0x20, 0x02, 0x00, 0x00];
                    let _ = write_all_hci(fd, &scan_off);
                }
                unsafe {
                    close(fd);
                }
                drop(wake_opt);
            }) {
            Ok(jh) => Some(jh),
            Err(e) => {
                tracing::warn!(error = %e, "failed to spawn Linux HCI scanner thread");
                if scan_enabled {
                    let scan_off: [u8; 6] = [0x01, 0x0C, 0x20, 0x02, 0x00, 0x00];
                    let _ = write_all_hci(fd, &scan_off);
                }
                unsafe {
                    close(fd);
                }
                None
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod sys {
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    pub fn spawn_linux_hci_scan(
        _adv_tx: mpsc::Sender<crate::ble::BleAdvMsg>,
        _cancel: CancellationToken,
    ) -> Option<std::thread::JoinHandle<()>> {
        None
    }

    pub fn spawn_linux_hci_scan_tracked(
        _adv_tx: mpsc::Sender<crate::ble::BleAdvMsg>,
        _cancel: CancellationToken,
        ble_stats: Option<Arc<crate::ble::BleStats>>,
    ) -> Option<std::thread::JoinHandle<()>> {
        if let Some(stats) = ble_stats {
            stats.scanning.store(false, Ordering::Relaxed);
        }
        None
    }
}

pub use sys::{spawn_linux_hci_scan, spawn_linux_hci_scan_tracked};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_legacy_and_extended_hci_le_adv_packets() {
        // Legacy LE Meta Event 0x02 carrying 0xFE95 service data
        let ad = [0x02, 0x01, 0x06, 0x07, 0x16, 0x95, 0xFE, 0x58, 0x50, 0x5B, 0x05];
        let mut legacy = vec![0x04, 0x3E, (11 + ad.len() + 1) as u8, 0x02, 0x01, 0x00, 0x01];
        legacy.extend_from_slice(&[0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
        legacy.push(ad.len() as u8);
        legacy.extend_from_slice(&ad);
        legacy.push((-58i8) as u8);

        let r1 = parse_hci_le_adv_packet(&legacy);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].0, [0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
        assert_eq!(r1[0].1, -58);
        assert_eq!(r1[0].2[0].0, 0xFE95);

        // Extended LE Meta Event 0x0D carrying 0x1828 Mesh Proxy service data
        let ext_ad = [0x0C, 0x16, 0x28, 0x18, 0x00, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut ext = vec![0x04, 0x3E, (26 + ext_ad.len()) as u8, 0x0D, 0x01];
        ext.extend_from_slice(&[0x00, 0x00, 0x01]); // evt_type(2) + addr_type(1)
        ext.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]); // addr_le
        ext.extend_from_slice(&[0x01, 0x00, 0xFF, 0x7F, (-62i8) as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        ext.push(ext_ad.len() as u8);
        ext.extend_from_slice(&ext_ad);

        let r2 = parse_hci_le_adv_packet(&ext);
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].0, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(r2[0].1, -62);
        assert_eq!(r2[0].2[0].0, 0x1828);
    }

    #[test]
    fn parse_hci_le_adv_rejects_zero_plen_and_truncated_packets() {
        // plen == 0 with >= 5 bytes previously panicked indexing body[0]
        assert!(parse_hci_le_adv_packet(&[0x04, 0x3E, 0x00, 0x02, 0x01]).is_empty());
        // plen exceeding pkt.len()
        assert!(parse_hci_le_adv_packet(&[0x04, 0x3E, 0x10, 0x02, 0x01]).is_empty());
        // short packet
        assert!(parse_hci_le_adv_packet(&[0x04, 0x3E, 0x01, 0x02]).is_empty());
    }
}
