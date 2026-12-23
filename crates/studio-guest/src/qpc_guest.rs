//! Guest-side QueryPerformanceCounter + boot epoch identity for the WS7 four-timestamp handshake.

use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QpcSnapshot {
    pub ticks: u64,
    pub freq_hz: u64,
}

#[cfg(windows)]
mod imp {
    use super::QpcSnapshot;
    use std::sync::OnceLock;

    #[link(name = "kernel32")]
    extern "system" {
        fn QueryPerformanceCounter(lp_performance_count: *mut i64) -> i32;
        fn QueryPerformanceFrequency(lp_frequency: *mut i64) -> i32;
        fn GetTickCount64() -> u64;
    }

    static FREQ: OnceLock<Result<u64, String>> = OnceLock::new();

    pub fn frequency() -> Result<u64, String> {
        FREQ.get_or_init(|| {
            let mut f: i64 = 0;
            let ok = unsafe { QueryPerformanceFrequency(&mut f) };
            if ok == 0 || f <= 0 {
                Err("QueryPerformanceFrequency failed".to_string())
            } else {
                Ok(f as u64)
            }
        }).clone()
    }

    pub fn now() -> Result<QpcSnapshot, String> {
        let freq_hz = frequency()?;
        let mut t: i64 = 0;
        let ok = unsafe { QueryPerformanceCounter(&mut t) };
        if ok == 0 || t < 0 { return Err("QueryPerformanceCounter failed".to_string()); }
        Ok(QpcSnapshot { ticks: t as u64, freq_hz })
    }

    pub fn uptime_ms() -> u64 { unsafe { GetTickCount64() } }
}

#[cfg(not(windows))]
mod imp {
    use super::QpcSnapshot;
    use std::sync::OnceLock;
    use std::time::Instant;

    static START: OnceLock<Instant> = OnceLock::new();
    pub fn frequency() -> Result<u64, String> { Ok(1_000_000_000) }
    pub fn now() -> Result<QpcSnapshot, String> {
        let start = START.get_or_init(Instant::now);
        let ticks = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        Ok(QpcSnapshot { ticks, freq_hz: 1_000_000_000 })
    }
    pub fn uptime_ms() -> u64 {
        let start = START.get_or_init(Instant::now);
        start.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
}

pub fn now() -> Result<QpcSnapshot, String> { imp::now() }
pub fn frequency() -> Result<u64, String> { imp::frequency() }
pub fn now_ticks() -> Result<u64, String> { now().map(|s| s.ticks) }

/// Stable identity for the current QPC epoch (a boot/snapshot lineage). The epoch combines the
/// estimated boot instant with the QPC frequency; callers must reject cross-epoch tick mapping.
pub fn epoch_and_boot_id() -> Result<(String, String), String> {
    static EPOCH: OnceLock<Result<(String, String), String>> = OnceLock::new();
    EPOCH.get_or_init(|| {
        let freq = frequency()?;
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let uptime_ns = imp::uptime_ms().saturating_mul(1_000_000);
        let boot_secs = now_ns.saturating_sub(uptime_ns) / 1_000_000_000;
        let boot_id = format!("boot-{}-qpc{}", boot_secs, freq);
        let epoch = format!("qpc-epoch-{}-{}", boot_secs, freq);
        Ok((epoch, boot_id))
    }).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpc_snapshot_is_monotonic_and_has_positive_frequency() {
        let a = now().expect("qpc now");
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = now().expect("qpc now second");
        assert!(a.freq_hz > 0);
        assert!(b.ticks >= a.ticks);
        let (epoch, boot) = epoch_and_boot_id().expect("epoch");
        assert!(!epoch.is_empty() && !boot.is_empty());
    }
}
