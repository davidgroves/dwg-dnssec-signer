use anyhow::{ensure, Context, Result};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const ENFORCE_FROM: usize = 1 << 30;

// /proc reports both fields in KiB, independent of the system page size.
#[cfg(not(target_os = "macos"))]
fn status_bytes(field: &str) -> Result<usize> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let mut value = status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .with_context(|| format!("missing {field} in /proc/self/status"))?
        .split_whitespace();
    let kib = value
        .next()
        .context("missing RSS value")?
        .parse::<usize>()?;
    ensure!(value.next() == Some("kB"), "unexpected RSS unit");
    Ok(kib.saturating_mul(1024))
}

/// Sample current RSS in bytes.
#[cfg(not(target_os = "macos"))]
pub fn current_rss() -> usize {
    status_bytes("VmRSS:").unwrap_or(0)
}

/// Sample current RSS in bytes. Sampling is best effort; enforcement uses getrusage.
#[cfg(target_os = "macos")]
pub fn current_rss() -> usize {
    let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
    let size = size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: PROC_PIDTASKINFO writes a proc_taskinfo into the supplied buffer.
    // Only read it if proc_pidinfo returned the full structure.
    unsafe {
        let written = libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        );
        if written != size {
            return 0;
        }
        info.assume_init().pti_resident_size as usize
    }
}

#[cfg(target_os = "macos")]
fn process_usage() -> std::io::Result<libc::rusage> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: getrusage initializes the provided rusage on success.
    unsafe {
        if libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(usage.assume_init())
    }
}

#[cfg(target_os = "macos")]
fn peak_rss() -> Result<usize> {
    // Darwin reports ru_maxrss in bytes, not KiB.
    usize::try_from(process_usage()?.ru_maxrss).context("invalid ru_maxrss")
}

#[cfg(not(target_os = "macos"))]
fn peak_rss() -> Result<usize> {
    status_bytes("VmHWM:")
}

fn high_water(limit: usize, peak: Result<usize>) -> Result<usize> {
    if limit < ENFORCE_FROM || !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Ok(peak.unwrap_or(0));
    }
    // A sampled peak alone cannot rule out a transient overshoot.
    let peak = peak.context("cannot enforce --memory-limit without high-water RSS")?;
    ensure!(
        peak > 0,
        "cannot enforce --memory-limit with zero high-water RSS"
    );
    Ok(peak)
}

fn admit(limit: usize, peak: usize) -> Result<()> {
    ensure!(
        limit < ENFORCE_FROM || peak <= limit,
        "peak RSS {peak} bytes exceeded --memory-limit {limit} bytes"
    );
    Ok(())
}

/// Fail at a pipeline checkpoint even if a transient peak has already receded.
pub fn check_rss(limit: usize) -> anyhow::Result<()> {
    if limit >= ENFORCE_FROM {
        admit(limit, high_water(limit, peak_rss())?)?;
    }
    Ok(())
}

/// Fail when **current** RSS is over `limit`.
///
/// Process `VmHWM` never falls, so a long-lived daemon must not use
/// [`check_rss`] after an earlier zone has already peaked.
pub fn check_current_rss(limit: usize) -> anyhow::Result<()> {
    if limit >= ENFORCE_FROM {
        admit(limit, current_rss())?;
    }
    Ok(())
}

/// Process CPU time (user + system) in seconds from `/proc/self/stat`.
#[cfg(not(target_os = "macos"))]
pub fn cpu_time_seconds() -> f64 {
    let Ok(s) = std::fs::read_to_string("/proc/self/stat") else {
        return 0.0;
    };
    // comm may contain spaces/parens; fields resume after the last ')'.
    let Some(end) = s.rfind(')') else { return 0.0 };
    let toks: Vec<&str> = s[end + 1..].split_whitespace().collect();
    // toks[0] is field 3 (state); utime is field 14, stime field 15.
    let parse = |i: usize| toks.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let ticks = parse(11) + parse(12);
    // USER_HZ is 100 on Linux x86_64/aarch64 in practice.
    ticks as f64 / 100.0
}

/// Process CPU time (user + system) in seconds from Darwin's getrusage.
#[cfg(target_os = "macos")]
pub fn cpu_time_seconds() -> f64 {
    let Ok(usage) = process_usage() else {
        return 0.0;
    };
    let seconds = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1_000_000.0;
    seconds(usage.ru_utime) + seconds(usage.ru_stime)
}

/// Background sampler that tracks peak RSS.
pub struct RssWatchdog {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
    hard_limit: usize,
}

impl RssWatchdog {
    pub fn start(hard_limit: usize) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicUsize::new(current_rss()));
        let stop_c = stop.clone();
        let peak_c = peak.clone();
        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                let rss = current_rss();
                peak_c.fetch_max(rss, Ordering::Relaxed);
                thread::park_timeout(Duration::from_millis(100));
            }
            let rss = current_rss();
            peak_c.fetch_max(rss, Ordering::Relaxed);
        });
        Self {
            stop,
            peak,
            handle: Some(handle),
            hard_limit,
        }
    }

    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }

    pub fn hard_limit(&self) -> usize {
        self.hard_limit
    }

    /// Join the sampler and admit the run against the process lifetime peak.
    pub fn stop(&mut self) -> Result<usize> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            h.thread().unpark();
            h.join()
                .map_err(|_| anyhow::anyhow!("RSS sampler panicked"))?;
        }
        let kernel_peak = high_water(self.hard_limit, peak_rss())?;
        self.peak.fetch_max(kernel_peak, Ordering::Relaxed);
        let peak = self.peak();
        admit(self.hard_limit, peak)?;
        Ok(peak)
    }
}

impl Drop for RssWatchdog {
    fn drop(&mut self) {
        if self.handle.is_some() {
            let _ = self.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforce_only_supported_limits_and_allow_equality() {
        assert!(admit((1 << 30) - 1, usize::MAX).is_ok());
        assert!(admit(1 << 30, 1 << 30).is_ok());
        assert!(admit(1 << 30, (1 << 30) + 1).is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn enforcement_requires_nonzero_kernel_peak() {
        let missing = || Err(anyhow::anyhow!("missing measurement"));
        assert!(high_water(ENFORCE_FROM, missing()).is_err());
        assert!(high_water(ENFORCE_FROM, Ok(0)).is_err());
        assert_eq!(high_water(ENFORCE_FROM - 1, missing()).unwrap(), 0);
        assert_eq!(high_water(ENFORCE_FROM - 1, Ok(0)).unwrap(), 0);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn stop_includes_kernel_and_sampled_peaks() {
        let mut watchdog = RssWatchdog::start(usize::MAX);
        let hwm = peak_rss().unwrap();
        assert!(hwm > 0 && watchdog.stop().unwrap() >= hwm);

        let mut watchdog = RssWatchdog::start(1 << 30);
        watchdog.peak.store((1 << 30) + 1, Ordering::Relaxed);
        assert!(watchdog.stop().is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_reports_resident_bytes_and_process_seconds() {
        assert!(current_rss() > 0);
        let before = process_usage().unwrap();
        let peak = peak_rss().unwrap();
        let cpu = cpu_time_seconds();
        let after = process_usage().unwrap();
        // Other tests may be running concurrently; bracket both readings.
        assert!((before.ru_maxrss as usize..=after.ru_maxrss as usize).contains(&peak));
        let micros = |r: libc::rusage| {
            (r.ru_utime.tv_sec + r.ru_stime.tv_sec) * 1_000_000
                + i64::from(r.ru_utime.tv_usec)
                + i64::from(r.ru_stime.tv_usec)
        };
        assert!(cpu > 0.0);
        assert!((micros(before)..=micros(after)).contains(&((cpu * 1e6).round() as i64)));
    }
}
