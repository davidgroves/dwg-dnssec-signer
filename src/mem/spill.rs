//! Sequential scratch files. Direct and ordinary files have identical contents:
//! the file length, not an in-band header, records the logical end of the spill.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

/// Reserve this many bytes per live direct reader or writer before opening it.
/// Ordinary streams delegate to `File` and allocate no transport buffer.
pub const SPILL_BUFFER_BYTES: usize = 16 * 1024;

fn unsupported(reason: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("--direct-io (O_DIRECT) unsupported for spill file: {reason}"),
    )
}

fn open(path: &Path, write: bool, direct_io: bool) -> io::Result<File> {
    if !direct_io {
        return if write {
            File::create(path)
        } else {
            File::open(path)
        };
    }
    #[cfg(target_os = "linux")]
    return direct::open(path, write);
    #[cfg(not(target_os = "linux"))]
    Err(unsupported("requires Linux"))
}

/// Call `flush` and check its result before passing the spill to a reader.
pub struct SpillWriter {
    file: File,
    #[cfg(target_os = "linux")]
    buffer: Option<direct::WriteBuffer>,
}

impl SpillWriter {
    pub fn create(path: &Path, direct_io: bool) -> io::Result<Self> {
        Ok(Self {
            file: open(path, true, direct_io)?,
            #[cfg(target_os = "linux")]
            buffer: direct_io.then(direct::WriteBuffer::default),
        })
    }
}

impl Write for SpillWriter {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if let Some(buf) = &mut self.buffer {
            return buf.write(&self.file, src);
        }
        self.file.write(src)
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(buf) = &mut self.buffer {
            return buf.flush(&self.file);
        }
        self.file.flush()
    }
}

impl Drop for SpillWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

pub struct SpillReader {
    file: File,
    #[cfg(target_os = "linux")]
    buffer: Option<direct::ReadBuffer>,
}

impl SpillReader {
    pub fn open(path: &Path, direct_io: bool) -> io::Result<Self> {
        let file = open(path, false, direct_io)?;
        Ok(Self {
            #[cfg(target_os = "linux")]
            buffer: if direct_io {
                Some(direct::ReadBuffer::new(file.metadata()?.len()))
            } else {
                None
            },
            file,
        })
    }
}

impl Read for SpillReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if let Some(buf) = &mut self.buffer {
            return buf.read(&self.file, dst);
        }
        self.file.read(dst)
    }
}

#[cfg(target_os = "linux")]
mod direct {
    use super::*;
    use rustix::fs::{self, AtFlags, IFlags, Mode, OFlags, StatxFlags};
    use rustix::io::{pread, pwrite, retry_on_intr, Errno};

    #[repr(align(4096))]
    struct Block([u8; SPILL_BUFFER_BYTES]);

    const ALIGN: usize = std::mem::align_of::<Block>();
    const _: () = assert!(std::mem::size_of::<Block>() == SPILL_BUFFER_BYTES);

    impl Default for Block {
        fn default() -> Self {
            Self([0; SPILL_BUFFER_BYTES])
        }
    }

    fn direct_error(err: Errno) -> io::Error {
        match err {
            Errno::INVAL | Errno::OPNOTSUPP => unsupported(err),
            _ => err.into(),
        }
    }

    pub(super) fn open(path: &Path, write: bool) -> io::Result<File> {
        let access = if write {
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC
        } else {
            OFlags::RDONLY
        };
        let flags = access | OFlags::DIRECT | OFlags::CLOEXEC;
        let file =
            File::from(fs::open(path, flags, Mode::RUSR | Mode::WUSR).map_err(direct_error)?);
        // Some kernels accept O_DIRECT on tmpfs but use the page cache anyway.
        const TMPFS_MAGIC: u32 = 0x0102_1994;
        const BTRFS_SUPER_MAGIC: u32 = 0x9123_683e;
        let fs_info = fs::fstatfs(&file)?;
        match fs_info.f_type as u32 {
            TMPFS_MAGIC => return Err(unsupported("tmpfs has no direct I/O")),
            BTRFS_SUPER_MAGIC if write => {
                // Since Linux 6.14, checksummed Btrfs writes silently go through
                // the page cache. Set NOCOW while the scratch inode is empty.
                let flags = fs::ioctl_getflags(&file).map_err(unsupported)?;
                if !flags.contains(IFlags::NOCOW) {
                    fs::ioctl_setflags(&file, flags | IFlags::NOCOW).map_err(unsupported)?;
                    if !fs::ioctl_getflags(&file)
                        .map_err(unsupported)?
                        .contains(IFlags::NOCOW)
                    {
                        return Err(unsupported("Btrfs requires NOCOW"));
                    }
                }
            }
            _ => {}
        }

        // STATX_DIOALIGN is optional. Older filesystems may require a full
        // filesystem block; never submit a known misaligned request.
        let (mem, offset) = match fs::statx(&file, "", AtFlags::EMPTY_PATH, StatxFlags::DIOALIGN) {
            Ok(s) if s.stx_mask & StatxFlags::DIOALIGN.bits() != 0 => (
                s.stx_dio_mem_align as usize,
                s.stx_dio_offset_align as usize,
            ),
            Ok(_) | Err(Errno::NOSYS) => (ALIGN, fs_info.f_bsize as usize),
            Err(err) => return Err(direct_error(err)),
        };
        if mem == 0 || offset == 0 || !ALIGN.is_multiple_of(mem) || !ALIGN.is_multiple_of(offset) {
            return Err(unsupported(format!(
                "incompatible DIO alignment {mem}/{offset}"
            )));
        }
        Ok(file)
    }

    #[derive(Default)]
    pub(super) struct WriteBuffer {
        block: Box<Block>,
        start: u64,
        used: usize,
        dirty: bool,
    }

    impl WriteBuffer {
        pub(super) fn write(&mut self, file: &File, src: &[u8]) -> io::Result<usize> {
            if src.is_empty() {
                return Ok(0);
            }
            // Drain before accepting new bytes so an error never loses the
            // count of bytes consumed from this call.
            if self.used == SPILL_BUFFER_BYTES {
                self.flush(file)?;
            }
            let n = src.len().min(SPILL_BUFFER_BYTES - self.used);
            self.block.0[self.used..self.used + n].copy_from_slice(&src[..n]);
            self.used += n;
            self.dirty = true;
            Ok(n)
        }

        pub(super) fn flush(&mut self, file: &File) -> io::Result<()> {
            if !self.dirty {
                return Ok(());
            }
            let padded = self.used.next_multiple_of(ALIGN);
            self.block.0[self.used..padded].fill(0);
            let n = retry_on_intr(|| pwrite(file, &self.block.0[..padded], self.start))
                .map_err(direct_error)?;
            if n != padded {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short O_DIRECT spill write",
                ));
            }
            if padded != self.used {
                file.set_len(self.start + self.used as u64)?;
            }
            // Retain a partial block across flushes. Subsequent appends
            // rewrite it at the original aligned offset, never at logical EOF.
            if self.used == SPILL_BUFFER_BYTES {
                self.start += self.used as u64;
                self.used = 0;
            }
            self.dirty = false;
            Ok(())
        }
    }

    pub(super) struct ReadBuffer {
        block: Box<Block>,
        offset: u64,
        len: u64,
        pos: usize,
        end: usize,
    }

    impl ReadBuffer {
        pub(super) fn new(len: u64) -> Self {
            Self {
                block: Box::default(),
                offset: 0,
                len,
                pos: 0,
                end: 0,
            }
        }

        pub(super) fn read(&mut self, file: &File, dst: &mut [u8]) -> io::Result<usize> {
            if dst.is_empty() {
                return Ok(0);
            }
            if self.pos == self.end {
                if self.offset == self.len {
                    return Ok(0);
                }
                let expected = (self.len - self.offset).min(SPILL_BUFFER_BYTES as u64);
                let n = retry_on_intr(|| pread(file, &mut self.block.0[..], self.offset))
                    .map_err(direct_error)?;
                if (n as u64) < expected {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short O_DIRECT spill read",
                    ));
                }
                self.offset += expected;
                self.pos = 0;
                self.end = expected as usize;
            }
            let n = dst.len().min(self.end - self.pos);
            dst[..n].copy_from_slice(&self.block.0[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parity(dir: &Path, direct: bool) -> io::Result<()> {
        let path = dir.join("spill");
        let data: Vec<u8> = (0..2 * SPILL_BUFFER_BYTES + 17)
            .map(|i| (i % 251) as u8)
            .collect();
        let mut writer = SpillWriter::create(&path, direct)?;
        writer.flush()?;
        assert_eq!(path.metadata()?.len(), 0);
        let mut start = 0;
        for end in [1, 4095, 4096, SPILL_BUFFER_BYTES, data.len()] {
            for chunk in data[start..end].chunks(713) {
                writer.write_all(chunk)?;
            }
            writer.flush()?;
            writer.flush()?;
            assert_eq!(std::fs::read(&path)?, &data[..end]);
            start = end;
        }
        drop(writer);
        let mut reader = SpillReader::open(&path, direct)?;
        #[cfg(target_os = "linux")]
        assert_eq!(
            rustix::fs::fcntl_getfl(&reader.file)?.contains(rustix::fs::OFlags::DIRECT),
            direct
        );
        let mut got = vec![0; data.len()];
        for chunk in got.chunks_mut(509) {
            assert_eq!(reader.read(&mut [])?, 0);
            reader.read_exact(chunk)?;
        }
        assert_eq!(reader.read(&mut [0])?, 0);
        assert_eq!(got, data);
        Ok(())
    }

    #[test]
    fn ordinary_spill_preserves_bytes() -> io::Result<()> {
        parity(tempfile::tempdir()?.path(), false)
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn direct_spill_preserves_bytes_when_supported() -> io::Result<()> {
        // /tmp is often tmpfs. Also exercise the build filesystem if writable.
        for dir in [tempfile::tempdir(), tempfile::tempdir_in(".")] {
            let Ok(dir) = dir else { continue };
            match SpillWriter::create(&dir.path().join("probe"), true) {
                Err(e) if e.kind() == io::ErrorKind::Unsupported => continue,
                Err(e) => return Err(e),
                Ok(writer) => assert!(
                    rustix::fs::fcntl_getfl(&writer.file)?.contains(rustix::fs::OFlags::DIRECT)
                ),
            }
            return parity(dir.path(), true);
        }
        eprintln!("skipping direct spill parity: no supported writable filesystem");
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn direct_buffer_rejects_early_eof_even_without_direct_mount() -> io::Result<()> {
        let mut file = tempfile::tempfile()?;
        file.write_all(b"short")?;
        let mut buffer = direct::ReadBuffer::new(6);
        let err = buffer.read(&file, &mut [0; 6]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        Ok(())
    }

    #[test]
    fn unsupported_direct_io_never_reopens_buffered() {
        #[cfg(target_os = "linux")]
        let path = Path::new("/dev/null");
        #[cfg(not(target_os = "linux"))]
        let path = Path::new("unsupported");
        for error in [
            SpillReader::open(path, true).err().unwrap(),
            SpillWriter::create(path, true).err().unwrap(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(error.to_string().contains("O_DIRECT"));
        }
    }
}
