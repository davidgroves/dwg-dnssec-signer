use anyhow::{bail, Result};

/// Parse a human memory limit: `auto`, `8G`, `512M`, `1048576`, etc.
pub fn parse_memory_limit(s: &str) -> Result<usize> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("auto") {
        return Ok(auto_limit());
    }
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        bail!("empty memory limit");
    }
    let (num, suffix) = match bytes.last().copied() {
        Some(b @ (b'K' | b'k' | b'M' | b'm' | b'G' | b'g' | b'T' | b't')) => {
            (&s[..s.len() - 1], Some(b))
        }
        _ => (s, None),
    };
    let value: f64 = num
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid memory limit number: {num}"))?;
    if !value.is_finite() || value <= 0.0 {
        bail!("memory limit must be positive");
    }
    let mul = match suffix {
        None => 1.0,
        Some(b'K' | b'k') => 1024.0,
        Some(b'M' | b'm') => 1024.0 * 1024.0,
        Some(b'G' | b'g') => 1024.0 * 1024.0 * 1024.0,
        Some(b'T' | b't') => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => unreachable!(),
    };
    let bytes = (value * mul).round();
    if bytes > usize::MAX as f64 {
        bail!("memory limit too large");
    }
    Ok(bytes as usize)
}

fn auto_limit() -> usize {
    // Prefer cgroup limit when present, else half of physical RAM.
    #[cfg(target_os = "linux")]
    if let Some(limit) = cgroup_memory_limit() {
        return (limit / 2).max(64 * 1024 * 1024);
    }
    let phys = physical_memory().unwrap_or(8 * 1024 * 1024 * 1024);
    (phys / 2).max(64 * 1024 * 1024)
}

#[cfg(target_os = "macos")]
fn physical_memory() -> Option<usize> {
    let mut bytes = 0u64;
    let mut len = size_of::<u64>();
    // SAFETY: hw.memsize is a uint64_t. Pass its actual buffer length and
    // a null new-value pointer for a read-only sysctl.
    let rc = unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            std::ptr::from_mut(&mut bytes).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len != size_of::<u64>() || bytes == 0 {
        return None;
    }
    usize::try_from(bytes).ok()
}

#[cfg(not(target_os = "macos"))]
fn physical_memory() -> Option<usize> {
    let s = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: usize = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn cgroup_memory_limit() -> Option<usize> {
    // cgroup v2
    if let Ok(s) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
        let t = s.trim();
        if t != "max" {
            if let Ok(v) = t.parse::<usize>() {
                return Some(v);
            }
        }
    }
    // cgroup v1
    if let Ok(s) = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
        if let Ok(v) = s.trim().parse::<usize>() {
            // Ignore absurdly large "unlimited" values
            if v < (1usize << 60) {
                return Some(v);
            }
        }
    }
    None
}

pub fn format_bytes(n: usize) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n}{}", UNITS[i])
    } else {
        format!("{v:.2}{}", UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_suffixes() {
        assert_eq!(parse_memory_limit("1024").unwrap(), 1024);
        assert_eq!(parse_memory_limit("1K").unwrap(), 1024);
        assert_eq!(parse_memory_limit("8M").unwrap(), 8 * 1024 * 1024);
        assert_eq!(parse_memory_limit("8G").unwrap(), 8 * 1024 * 1024 * 1024);
        assert!(parse_memory_limit("auto").unwrap() >= 64 * 1024 * 1024);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_auto_uses_half_of_hw_memsize() {
        let bytes = physical_memory().expect("hw.memsize");
        assert!(bytes > 0);
        assert_eq!(parse_memory_limit("auto").unwrap(), bytes / 2);
    }
}
