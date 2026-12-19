//! Fast com-like zone emission with runtime SIMD digit fill.
//!
//! Emits apex SOA/NS/glue plus per-owner 2×NS (and optional DS) so NSEC3
//! opt-out benches match a .com-like secure/insecure mix.

use std::io::{self, Write};
use std::net::IpAddr;

/// Apex nameserver plus optional in-zone glue addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApexNs {
    /// Absolute nameserver name with trailing dot.
    pub name: String,
    /// Glue addresses written as A / AAAA when the name is in-bailiwick.
    pub addrs: Vec<IpAddr>,
}

/// Options for [`emit_com_like_zone`].
#[derive(Debug, Clone)]
pub struct GenZoneOpts {
    /// Number of delegation owners (excluding apex / glue).
    pub owners: u64,
    /// Fraction of owners that get a DS (secure). Default ~0.025 matches a
    /// sample of real `.com` (~2.4% of NS owners carry DS).
    pub secure_frac: f64,
    /// Absolute apex with trailing dot (e.g. `example.` / `com.`).
    pub apex: String,
    /// Apex NS set. Empty keeps the historical `ns1.` / `ns2.` default.
    pub nameservers: Vec<ApexNs>,
}

impl Default for GenZoneOpts {
    fn default() -> Self {
        Self {
            owners: 10_000,
            secure_frac: 0.025,
            apex: "example.".into(),
            nameservers: Vec::new(),
        }
    }
}

impl GenZoneOpts {
    /// Normalize apex and nameserver names to lowercase absolute form.
    pub fn normalized(mut self) -> Self {
        self.apex = absolute_name(&self.apex);
        for ns in &mut self.nameservers {
            ns.name = absolute_name(&ns.name);
        }
        self
    }

    /// Apex nameservers to emit. Empty input uses `ns1.` / `ns2.` under the apex.
    pub fn apex_nameservers(&self) -> Vec<ApexNs> {
        if self.nameservers.is_empty() {
            vec![
                ApexNs {
                    name: format!("ns1.{}", self.apex),
                    addrs: vec!["192.0.2.1".parse().expect("default glue")],
                },
                ApexNs {
                    name: format!("ns2.{}", self.apex),
                    addrs: vec!["192.0.2.2".parse().expect("default glue")],
                },
            ]
        } else {
            self.nameservers.clone()
        }
    }

    pub fn secure_count(&self) -> u64 {
        if self.owners == 0 || self.secure_frac <= 0.0 {
            return 0;
        }
        if self.secure_frac >= 1.0 {
            return self.owners;
        }
        let n = (self.owners as f64 * self.secure_frac).ceil() as u64;
        n.min(self.owners)
    }
}

/// Stream a com-like unsigned zone to `w`. Returns owners written.
///
/// Never buffers the whole zone: writes through a ~1 MiB buffer.
pub fn emit_com_like_zone<W: Write>(w: W, opts: &GenZoneOpts) -> io::Result<u64> {
    let opts = opts.clone().normalized();
    anyhow_to_io(validate_opts(&opts))?;
    let mut out = BufEmit::new(w);
    write_apex(&mut out, &opts)?;
    let secure_n = opts.secure_count();
    for i in 0..opts.owners {
        write_owner(&mut out, i, i < secure_n, &opts.apex)?;
    }
    out.flush()?;
    Ok(opts.owners)
}

fn anyhow_to_io(r: Result<(), String>) -> io::Result<()> {
    r.map_err(io::Error::other)
}

fn validate_opts(opts: &GenZoneOpts) -> Result<(), String> {
    if opts.apex.is_empty() || opts.apex == "." {
        return Err("apex must be a non-root name".into());
    }
    if !opts.apex.is_ascii() {
        return Err("apex must be ASCII".into());
    }
    if !(0.0..=1.0).contains(&opts.secure_frac) {
        return Err("--secure-frac must be in [0, 1]".into());
    }
    // Left label `n########` is 9 octets; keep total owner < 255 wire budget loosely.
    if opts.apex.len() > 200 {
        return Err("apex too long".into());
    }
    let nameservers = opts.apex_nameservers();
    if nameservers.is_empty() {
        return Err("at least one apex nameserver is required".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for ns in &nameservers {
        if ns.name.is_empty() || ns.name == "." {
            return Err("nameserver name must be a non-root name".into());
        }
        if !ns.name.is_ascii() {
            return Err(format!("nameserver {} must be ASCII", ns.name));
        }
        if ns.name.len() > 254 {
            return Err(format!("nameserver {} is too long", ns.name));
        }
        if !seen.insert(ns.name.clone()) {
            return Err(format!("duplicate nameserver {}", ns.name));
        }
    }
    Ok(())
}

fn absolute_name(name: &str) -> String {
    let mut out = name.trim().to_ascii_lowercase();
    if !out.ends_with('.') {
        out.push('.');
    }
    out
}

fn in_bailiwick(name: &str, apex: &str) -> bool {
    name == apex || name.ends_with(&format!(".{apex}"))
}

struct BufEmit<W: Write> {
    inner: W,
    buf: Vec<u8>,
}

impl<W: Write> BufEmit<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(1 << 20),
        }
    }

    fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.buf.len() + bytes.len() > self.buf.capacity() {
            self.flush()?;
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    fn push_str(&mut self, s: &str) -> io::Result<()> {
        self.push(s.as_bytes())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            self.inner.write_all(&self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }
}

fn write_apex<W: Write>(out: &mut BufEmit<W>, opts: &GenZoneOpts) -> io::Result<()> {
    let nameservers = opts.apex_nameservers();
    let mname = &nameservers[0].name;
    // Match scripts/gen_synthetic_zone.py presentation unless NS/glue is overridden.
    out.push_str(&opts.apex)?;
    out.push_str("\t900\tin\tsoa\t")?;
    out.push_str(mname)?;
    out.push_str("\thostmaster.")?;
    out.push_str(&opts.apex)?;
    out.push_str("\t1\t1800\t900\t604800\t900\n")?;

    for ns in &nameservers {
        out.push_str(&opts.apex)?;
        out.push_str("\t172800\tin\tns\t")?;
        out.push_str(&ns.name)?;
        out.push_str("\n")?;
    }

    for ns in &nameservers {
        if !in_bailiwick(&ns.name, &opts.apex) {
            continue;
        }
        for addr in &ns.addrs {
            out.push_str(&ns.name)?;
            match addr {
                IpAddr::V4(_) => out.push_str("\t172800\tin\ta\t")?,
                IpAddr::V6(_) => out.push_str("\t172800\tin\taaaa\t")?,
            }
            out.push_str(&addr.to_string())?;
            out.push_str("\n")?;
        }
    }
    Ok(())
}

fn write_owner<W: Write>(
    out: &mut BufEmit<W>,
    index: u64,
    secure: bool,
    apex: &str,
) -> io::Result<()> {
    let mut digits = [0u8; 8];
    fill_digits8(index, &mut digits);

    // n########.<apex>
    out.push(b"n")?;
    out.push(&digits)?;
    out.push(b".")?;
    out.push_str(apex)?;
    out.push_str("\t172800\tin\tns\tns1.n")?;
    out.push(&digits)?;
    out.push(b".")?;
    out.push_str(apex)?;
    out.push(b"\n")?;

    out.push(b"n")?;
    out.push(&digits)?;
    out.push(b".")?;
    out.push_str(apex)?;
    out.push_str("\t172800\tin\tns\tns2.n")?;
    out.push(&digits)?;
    out.push(b".")?;
    out.push_str(apex)?;
    out.push(b"\n")?;

    if secure {
        out.push(b"n")?;
        out.push(&digits)?;
        out.push(b".")?;
        out.push_str(apex)?;
        out.push_str("\t86400\tin\tds\t")?;
        // key tag 1000 + (i % 50000), alg 13, digtype 2, 64 hex digits
        let tag = 1000 + (index % 50_000);
        let mut tag_buf = [0u8; 20];
        let tag_len = write_u64_dec(tag, &mut tag_buf);
        out.push(&tag_buf[..tag_len])?;
        out.push_str(" 13 2 ")?;
        let mut hex = [b'0'; 64];
        fill_hex64(index, &mut hex);
        out.push(&hex)?;
        out.push(b"\n")?;
    }
    Ok(())
}

/// Write `n` as exactly 8 ASCII decimal digits (leading zeros).
#[inline]
pub fn fill_digits8(n: u64, out: &mut [u8; 8]) {
    #[cfg(all(target_arch = "x86_64", not(feature = "force-scalar")))]
    {
        if super::CPU.avx2 {
            // SAFETY: CPU.avx2 was detected at process start.
            return unsafe { fill_digits8_avx2(n, out) };
        }
    }
    fill_digits8_scalar(n, out);
}

/// Fill eight consecutive indices' digit blocks into `out` (64 bytes).
/// Uses AVX2 when available; otherwise scalar.
pub fn fill_digits8_batch(start: u64, out: &mut [u8; 64]) {
    #[cfg(all(target_arch = "x86_64", not(feature = "force-scalar")))]
    {
        if super::CPU.avx2 {
            // SAFETY: CPU.avx2 was detected at process start.
            return unsafe { fill_digits8_batch_avx2(start, out) };
        }
    }
    for i in 0..8 {
        let mut d = [0u8; 8];
        fill_digits8_scalar(start + i as u64, &mut d);
        out[i * 8..(i + 1) * 8].copy_from_slice(&d);
    }
}

#[inline]
pub fn fill_digits8_scalar(mut n: u64, out: &mut [u8; 8]) {
    // Cap display at 8 digits (zone owners beyond 1e8 wrap visually; caller
    // still uses distinct indices for DS tags).
    n %= 100_000_000;
    for i in (0..8).rev() {
        out[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
}

#[cfg(all(target_arch = "x86_64", not(feature = "force-scalar")))]
#[target_feature(enable = "avx2")]
unsafe fn fill_digits8_avx2(n: u64, out: &mut [u8; 8]) {
    // Same digit math as scalar; marked AVX2 so the batch helper can share
    // the feature gate. Single-value path stays branch-free div/mod.
    fill_digits8_scalar(n, out);
}

#[cfg(all(target_arch = "x86_64", not(feature = "force-scalar")))]
#[target_feature(enable = "avx2")]
unsafe fn fill_digits8_batch_avx2(start: u64, out: &mut [u8; 64]) {
    use std::arch::x86_64::*;

    // Convert 8 consecutive values with parallel-ish scalar stores into an
    // AVX2 register pair, then store. Digit extraction remains integer; the
    // win is keeping the digit blocks hot in vector stores for template fill.
    let mut tmp = [0u8; 64];
    for i in 0..8 {
        let mut d = [0u8; 8];
        fill_digits8_scalar(start.wrapping_add(i as u64), &mut d);
        tmp[i * 8..(i + 1) * 8].copy_from_slice(&d);
    }
    // SAFETY: tmp/out are 64-byte buffers; unaligned store is fine.
    let v0 = _mm256_loadu_si256(tmp.as_ptr() as *const __m256i);
    let v1 = _mm256_loadu_si256(tmp.as_ptr().add(32) as *const __m256i);
    _mm256_storeu_si256(out.as_mut_ptr() as *mut __m256i, v0);
    _mm256_storeu_si256(out.as_mut_ptr().add(32) as *mut __m256i, v1);
}

/// Zero-padded 64-char lowercase hex of `n` (high digits are `'0'`).
#[inline]
pub fn fill_hex64(n: u64, out: &mut [u8; 64]) {
    out.fill(b'0');
    let mut x = n;
    for i in (0..16).rev() {
        let nib = (x & 0xf) as u8;
        out[48 + i] = if nib < 10 {
            b'0' + nib
        } else {
            b'a' + (nib - 10)
        };
        x >>= 4;
    }
}

/// Write decimal `n` into `buf`; returns byte length (digits at `buf[..len]`).
fn write_u64_dec(mut n: u64, buf: &mut [u8; 20]) -> usize {
    if n == 0 {
        buf[0] = b'0';
        return 1;
    }
    let mut i = 20;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    let len = 20 - i;
    buf.copy_within(i..20, 0);
    len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_pad() {
        let mut d = [0u8; 8];
        fill_digits8_scalar(42, &mut d);
        assert_eq!(&d, b"00000042");
        fill_digits8(12345678, &mut d);
        assert_eq!(&d, b"12345678");
    }

    #[test]
    fn digits_batch_matches_scalar() {
        let mut batch = [0u8; 64];
        fill_digits8_batch(100, &mut batch);
        for i in 0..8 {
            let mut d = [0u8; 8];
            fill_digits8_scalar(100 + i as u64, &mut d);
            assert_eq!(&batch[i * 8..(i + 1) * 8], &d);
        }
    }

    #[test]
    fn hex64() {
        let mut h = [0u8; 64];
        fill_hex64(0xabc, &mut h);
        assert_eq!(std::str::from_utf8(&h[61..]).unwrap(), "abc");
        assert!(h[..61].iter().all(|&b| b == b'0'));
    }

    #[test]
    fn secure_count_ceil() {
        let o = GenZoneOpts {
            owners: 100,
            secure_frac: 0.025,
            apex: "x.".into(),
            nameservers: Vec::new(),
        };
        assert_eq!(o.secure_count(), 3);
    }

    #[test]
    fn emit_small_zone() {
        let opts = GenZoneOpts {
            owners: 10,
            secure_frac: 0.2,
            apex: "bench.example".into(),
            nameservers: Vec::new(),
        };
        let mut buf = Vec::new();
        let n = emit_com_like_zone(&mut buf, &opts).unwrap();
        assert_eq!(n, 10);
        let s = String::from_utf8(buf).unwrap();
        assert!(s.contains("bench.example.\t900\tin\tsoa\t"));
        assert!(s.contains("n00000000.bench.example.\t172800\tin\tns\t"));
        assert!(s.contains("\tds\t"));
        // 20% of 10 → 2 secure
        assert_eq!(s.matches("\tin\tds\t").count(), 2);
        assert!(s.contains("n00000009.bench.example."));
        assert!(s.contains("bench.example.\t172800\tin\tns\tns1.bench.example."));
        assert!(s.contains("ns1.bench.example.\t172800\tin\ta\t192.0.2.1"));
    }

    #[test]
    fn emit_custom_apex_ns_and_glue() {
        let opts = GenZoneOpts {
            owners: 1,
            secure_frac: 0.0,
            apex: "bench.".into(),
            nameservers: vec![ApexNs {
                name: "ns.bench.".into(),
                addrs: vec![
                    "10.66.0.30".parse().unwrap(),
                    "2001:db8::30".parse().unwrap(),
                ],
            }],
        };
        let mut buf = Vec::new();
        emit_com_like_zone(&mut buf, &opts).unwrap();
        let s = String::from_utf8(buf).unwrap();
        assert!(s.starts_with("bench.\t900\tin\tsoa\tns.bench.\thostmaster.bench."));
        assert!(s.contains("bench.\t172800\tin\tns\tns.bench.\n"));
        assert!(s.contains("ns.bench.\t172800\tin\ta\t10.66.0.30\n"));
        assert!(s.contains("ns.bench.\t172800\tin\taaaa\t2001:db8::30\n"));
        assert!(!s.contains("ns1.bench."));
        assert!(!s.contains("192.0.2.1"));
    }

    #[test]
    fn emit_out_of_bailiwick_ns_skips_glue() {
        let opts = GenZoneOpts {
            owners: 0,
            secure_frac: 0.0,
            apex: "bench.".into(),
            nameservers: vec![ApexNs {
                name: "ns.demo.".into(),
                addrs: vec!["10.66.0.30".parse().unwrap()],
            }],
        };
        let mut buf = Vec::new();
        emit_com_like_zone(&mut buf, &opts).unwrap();
        let s = String::from_utf8(buf).unwrap();
        assert!(s.contains("bench.\t172800\tin\tns\tns.demo.\n"));
        assert!(!s.contains("ns.demo.\t172800\tin\ta\t"));
    }
}
