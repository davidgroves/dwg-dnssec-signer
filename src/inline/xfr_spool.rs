//! On-disk spool for a full upstream AXFR so ingest does not hold the zone in RAM.

use crate::inline::view::WireRr;
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

/// On-disk AXFR/IXFR record cap. The 25M-owner IXFR stress zone is ~50M
/// unsigned records; 50M owners is ~100M. Keep this well above that and
/// well below a runaway transfer. Override with `[daemon].xfr_spool_record_cap`.
pub const MAX_SPOOL_XFR_RECORDS: usize = 250_000_000;

pub fn spool_record_cap() -> usize {
    crate::tune::xfr_spool_record_cap()
}

/// Finished AXFR spool. The file is removed when this value is dropped.
#[derive(Debug)]
pub struct AxfrSpool {
    path: tempfile::TempPath,
}

impl AxfrSpool {
    pub fn path(&self) -> &Path {
        self.path.as_ref()
    }
}

/// Sequential writer for [`AxfrSpool`].
pub struct AxfrSpoolWriter {
    path: tempfile::TempPath,
    writer: BufWriter<File>,
    records: usize,
}

impl AxfrSpoolWriter {
    /// Create a spool under `dir` when set, otherwise the process temp dir.
    pub fn create(dir: Option<&Path>) -> Result<Self> {
        let dir = dir
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create AXFR spool dir {}", dir.display()))?;
        let tmp = tempfile::Builder::new()
            .prefix("dwg-axfr-")
            .suffix(".spool")
            .tempfile_in(&dir)
            .with_context(|| format!("create AXFR spool in {}", dir.display()))?;
        let (file, path) = tmp.into_parts();
        Ok(Self {
            path,
            writer: BufWriter::new(file),
            records: 0,
        })
    }

    pub fn push(&mut self, rr: &WireRr) -> Result<()> {
        write_rr(&mut self.writer, rr)?;
        self.records = self.records.saturating_add(1);
        if self.records > spool_record_cap() {
            bail!("AXFR too large");
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<AxfrSpool> {
        self.writer.flush().context("flush AXFR spool")?;
        Ok(AxfrSpool { path: self.path })
    }
}

fn write_rr(w: &mut impl Write, rr: &WireRr) -> Result<()> {
    let owner = rr.owner.as_bytes();
    if owner.len() > u16::MAX as usize {
        bail!("AXFR owner name too long");
    }
    if rr.rdata.len() > u16::MAX as usize {
        bail!("AXFR rdata too long");
    }
    w.write_all(&(owner.len() as u16).to_be_bytes())?;
    w.write_all(owner)?;
    w.write_all(&rr.rtype.to_be_bytes())?;
    w.write_all(&rr.ttl.to_be_bytes())?;
    w.write_all(&(rr.rdata.len() as u16).to_be_bytes())?;
    w.write_all(&rr.rdata)?;
    Ok(())
}

fn read_rr(r: &mut impl Read) -> Result<Option<WireRr>> {
    let mut lenb = [0u8; 2];
    match r.read_exact(&mut lenb) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let olen = u16::from_be_bytes(lenb) as usize;
    let mut owner = vec![0u8; olen];
    r.read_exact(&mut owner)?;
    let mut tb = [0u8; 2];
    r.read_exact(&mut tb)?;
    let rtype = u16::from_be_bytes(tb);
    let mut ttlb = [0u8; 4];
    r.read_exact(&mut ttlb)?;
    let ttl = u32::from_be_bytes(ttlb);
    r.read_exact(&mut lenb)?;
    let rlen = u16::from_be_bytes(lenb) as usize;
    let mut rdata = vec![0u8; rlen];
    r.read_exact(&mut rdata)?;
    let owner = String::from_utf8(owner).context("AXFR spool owner utf-8")?;
    Ok(Some(WireRr {
        owner,
        rtype,
        ttl,
        rdata,
    }))
}

/// Walk every RR in a finished spool.
pub fn for_each_spool_rr(path: &Path, mut f: impl FnMut(WireRr) -> Result<()>) -> Result<()> {
    let file = File::open(path).with_context(|| format!("open AXFR spool {}", path.display()))?;
    let mut reader = BufReader::new(file);
    while let Some(rr) = read_rr(&mut reader)? {
        f(rr)?;
    }
    Ok(())
}

/// Collect a spool into RAM. Tests and small fixtures only.
pub fn load_spool(path: &Path) -> Result<Vec<WireRr>> {
    let mut out = Vec::new();
    for_each_spool_rr(path, |rr| {
        out.push(rr);
        Ok(())
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::view::WireRr;

    #[test]
    fn spool_roundtrip_and_drop_removes_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut w = AxfrSpoolWriter::create(Some(dir.path())).unwrap();
        w.push(&WireRr {
            owner: "example.com.".into(),
            rtype: 1,
            ttl: 300,
            rdata: vec![192, 0, 2, 1],
        })
        .unwrap();
        let spool = w.finish().unwrap();
        let path = spool.path().to_path_buf();
        assert!(path.exists());
        let rrs = load_spool(&path).unwrap();
        assert_eq!(rrs.len(), 1);
        assert_eq!(rrs[0].owner, "example.com.");
        drop(spool);
        assert!(!path.exists(), "spool file should be removed on drop");
    }
}
