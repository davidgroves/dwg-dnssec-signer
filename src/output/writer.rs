use anyhow::{ensure, Context, Result};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{BufWriter, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use tempfile::NamedTempFile;

/// The pipeline opens `path()` for writing. Keep the original descriptor
/// until publication so any earlier error removes the temporary sibling.
pub(crate) struct StagedOutput<'a> {
    file: NamedTempFile,
    destination: &'a Path,
    permissions: Permissions,
}

impl StagedOutput<'_> {
    pub(crate) fn path(&self) -> &Path {
        self.file.path()
    }

    pub(crate) fn sync(&self) -> Result<()> {
        // Confirm the pathname still refers to our inode after the pipeline
        // and optional verification have both reopened it by name.
        self.file.reopen().context("checking staged output")?;
        self.file
            .as_file()
            .set_permissions(self.permissions.clone())?;
        self.file
            .as_file()
            .sync_all()
            .context("syncing staged output")
    }

    pub(crate) fn publish(self) -> Result<()> {
        self.file
            .persist(self.destination)
            .map_err(|e| e.error)
            .with_context(|| format!("publishing {}", self.destination.display()))?;
        Ok(())
    }
}

pub struct OutputWriter<W: Write = File> {
    file: BufWriter<W>,
    path: std::path::PathBuf,
}

impl OutputWriter {
    pub(crate) fn stage(destination: &Path) -> Result<StagedOutput<'_>> {
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut builder = tempfile::Builder::new();
        builder.prefix(".dwg-signed-");
        let permissions = match fs::symlink_metadata(destination) {
            Ok(meta) => {
                ensure!(
                    meta.is_file(),
                    "output must be a regular file, not a symlink or special file"
                );
                ensure!(!meta.permissions().readonly(), "output is read-only");
                // A rename needs only directory permissions; don't bypass
                // the write access that replacing this file used to require.
                let mut options = OpenOptions::new();
                #[cfg(unix)]
                options.custom_flags(
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
                );
                options.write(true).open(destination).with_context(|| {
                    format!("checking write access to {}", destination.display())
                })?;
                #[cfg(unix)]
                let mode = Permissions::from_mode(meta.permissions().mode() & 0o777);
                #[cfg(not(unix))]
                let mode = meta.permissions();
                Some(mode)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Match File::create for a new destination, including umask.
                #[cfg(unix)]
                builder.permissions(Permissions::from_mode(0o666));
                None
            }
            Err(e) => return Err(e.into()),
        };
        let file = builder
            .tempfile_in(parent)
            .with_context(|| format!("staging output beside {}", destination.display()))?;
        let permissions = match permissions {
            Some(mode) => mode,
            None => {
                let mode = file.as_file().metadata()?.permissions();
                // Capture umask above, but keep the contents private while
                // writing and verifying, just as for an existing destination.
                #[cfg(unix)]
                file.as_file()
                    .set_permissions(Permissions::from_mode(0o600))?;
                mode
            }
        };
        Ok(StagedOutput {
            file,
            destination,
            permissions,
        })
    }

    pub fn create(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        let file = options
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        Ok(Self {
            file: BufWriter::with_capacity(1024 * 1024, file),
            path: path.to_path_buf(),
        })
    }

    pub fn position(&mut self) -> Result<u64> {
        self.file.flush()?;
        Ok(self.file.get_mut().stream_position()?)
    }

    pub fn pwrite_at(&mut self, pos: u64, data: &[u8]) -> Result<()> {
        self.file.flush()?;
        self.file.seek(SeekFrom::Start(pos))?;
        self.file.write_all(data)?;
        Ok(())
    }

    pub fn seek_end(&mut self) -> Result<()> {
        self.file.flush()?;
        self.file.seek(SeekFrom::End(0))?;
        Ok(())
    }
}

impl OutputWriter<crate::mem::SpillWriter> {
    pub(crate) fn scratch(path: &Path, direct: bool) -> Result<Self> {
        Ok(Self {
            file: BufWriter::with_capacity(
                1024 * 1024,
                crate::mem::SpillWriter::create(path, direct)?,
            ),
            path: path.to_owned(),
        })
    }
}

impl<W: Write> OutputWriter<W> {
    pub fn write_line(&mut self, line: &str) -> Result<()> {
        self.file.write_all(line.as_bytes())?;
        if !line.ends_with('\n') {
            self.file.write_all(b"\n")?;
        }
        Ok(())
    }

    pub fn write_raw(&mut self, data: &[u8]) -> Result<()> {
        self.file.write_all(data)?;
        Ok(())
    }

    /// Stream-copy from a reader without loading it into memory.
    pub fn write_from(&mut self, src: &mut dyn std::io::Read) -> Result<u64> {
        Ok(std::io::copy(src, &mut self.file)?)
    }

    pub fn flush(&mut self) -> Result<()> {
        self.file.flush()?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}
