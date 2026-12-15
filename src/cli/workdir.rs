//! Temporary work directory for spill files.

use anyhow::{bail, Context, Result};
use std::path::{Component, Path, PathBuf};
use tempfile::TempDir;

/// Call before `WorkDir::create`, which may immediately empty the directory.
/// Pass input, output, key directories and both filenames of explicit pairs.
pub fn check_scratch_paths(tmpdir: Option<&Path>, protected: &[&Path]) -> Result<()> {
    let Some(dir) = tmpdir else {
        // Auto-created subdirectories are new and never cleaned on entry.
        return Ok(());
    };
    let scratch = resolve_path(dir, None, 0)
        .with_context(|| format!("resolving --tmpdir {}", dir.display()))?;
    if scratch.parent().is_none() || same_location(&scratch, Path::new("/"))? {
        bail!("--tmpdir cannot be the filesystem root");
    }
    let check = |path: &Path| -> Result<()> {
        let target = resolve_path(path, Some(&scratch), 0).with_context(|| {
            format!(
                "checking {} against --tmpdir {}",
                path.display(),
                dir.display()
            )
        })?;
        // The forward check ran component by component in resolve_path.
        // Also refuse scratch nested under e.g. an aliased key directory.
        for ancestor in scratch.ancestors() {
            if same_location(ancestor, &target)? {
                bail!(
                    "--tmpdir {} overlaps protected path {}",
                    dir.display(),
                    path.display()
                );
            }
        }
        Ok(())
    };
    for &path in protected {
        check(path)?;
        // A separate key directory can itself contain links into scratch.
        if path.is_dir() {
            for entry in std::fs::read_dir(path)? {
                let entry = entry?;
                if entry.file_type()?.is_symlink()
                    && entry.path().extension().is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("key")
                            || ext.eq_ignore_ascii_case("private")
                            || ext.eq_ignore_ascii_case("pem")
                            || ext.eq_ignore_ascii_case("p8")
                    })
                {
                    check(&entry.path())?;
                }
            }
        }
    }
    Ok(())
}

// Spelling isn't identity on case-insensitive or normalization-insensitive
// volumes. Compare existing entries by device and inode; for not-yet-created
// paths, peel off matching names until we reach an existing ancestor.
fn same_location(a: &Path, b: &Path) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (mut a, mut b) = (a, b);
        let id = |path: &Path| match std::fs::symlink_metadata(path) {
            Ok(meta) => Ok(Some((meta.dev(), meta.ino()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        };
        while a != b {
            match (id(a)?, id(b)?) {
                (Some(left), Some(right)) => return Ok(left == right),
                (None, None) if a.file_name() == b.file_name() => {
                    let (Some(left), Some(right)) = (a.parent(), b.parent()) else {
                        return Ok(false);
                    };
                    (a, b) = (left, right);
                }
                _ => return Ok(false),
            }
        }
        Ok(true)
    }
    #[cfg(not(unix))]
    Ok(a == b)
}

// Resolve components in filesystem order, including '..' after a symlink.
// canonicalize alone misses not-yet-created outputs and links *in* scratch
// pointing out of it: removing such a link also loses the caller's path.
fn resolve_path(path: &Path, scratch: Option<&Path>, depth: usize) -> Result<PathBuf> {
    if depth > 40 {
        bail!("too many symbolic links resolving {}", path.display());
    }
    let mut resolved = PathBuf::new();
    for part in std::path::absolute(path)?.components() {
        match part {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                if let Some(dir) = scratch {
                    if same_location(&resolved, dir)? {
                        bail!("protected path overlaps --tmpdir at {}", resolved.display());
                    }
                }
                match std::fs::symlink_metadata(&resolved) {
                    Ok(meta) if meta.is_symlink() => {
                        let target = std::fs::read_link(&resolved)?;
                        resolved.pop();
                        resolved = resolve_path(&resolved.join(target), scratch, depth + 1)?;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            _ => resolved.push(part),
        }
    }
    Ok(resolved)
}

/// Spill directory for one sign/verify run.
///
/// - With `--tmpdir`: uses that path directly. Refuses if non-empty unless
///   `--start-clean`. Empties the directory on drop unless `--skip-clean`.
/// - Without `--tmpdir`: creates a unique directory under the process temp
///   dir and removes it on drop unless `--skip-clean`.
pub struct WorkDir {
    path: PathBuf,
    /// Owned auto temp dir (when `--tmpdir` was omitted).
    temp: Option<TempDir>,
    /// User-supplied `--tmpdir` (empty contents on clean; do not remove the dir).
    user_owned: bool,
    skip_clean: bool,
    /// Set after [`Self::cleanup`] so Drop is a no-op.
    cleaned: bool,
}

impl WorkDir {
    pub fn create(
        tmpdir: Option<&Path>,
        prefix: &str,
        start_clean: bool,
        skip_clean: bool,
    ) -> Result<Self> {
        match tmpdir {
            Some(dir) => {
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("creating tmpdir {}", dir.display()))?;
                if dir_non_empty(dir)? {
                    if start_clean {
                        empty_dir(dir)
                            .with_context(|| format!("--start-clean {}", dir.display()))?;
                    } else {
                        bail!(
                            "tmpdir {} is not empty; pass --start-clean to remove its contents, or choose an empty directory",
                            dir.display()
                        );
                    }
                }
                Ok(Self {
                    path: dir.to_path_buf(),
                    temp: None,
                    user_owned: true,
                    skip_clean,
                    cleaned: false,
                })
            }
            None => {
                let parent = std::env::temp_dir();
                let guard = tempfile::Builder::new()
                    .prefix(prefix)
                    .tempdir_in(&parent)
                    .with_context(|| {
                        format!("creating work directory under {}", parent.display())
                    })?;
                let path = guard.path().to_path_buf();
                Ok(Self {
                    path,
                    temp: Some(guard),
                    user_owned: false,
                    skip_clean,
                    cleaned: false,
                })
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn path_buf(&self) -> PathBuf {
        self.path.clone()
    }

    /// Remove all contents, keeping the directory itself.
    pub fn clear(&self) -> Result<()> {
        empty_dir(&self.path).with_context(|| format!("clearing tmpdir {}", self.path.display()))
    }

    /// Finish-of-run cleanup with a progress-friendly call site. Idempotent;
    /// Drop becomes a no-op afterwards so `--stats` can print and exit promptly.
    pub fn cleanup(&mut self) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        if self.skip_clean {
            if let Some(temp) = self.temp.take() {
                let _ = temp.keep();
            }
            eprintln!("tmpdir retained (--skip-clean): {}", self.path.display());
            self.cleaned = true;
            return Ok(());
        }
        if self.user_owned {
            empty_dir(&self.path)
                .with_context(|| format!("clearing tmpdir {}", self.path.display()))?;
        } else if let Some(temp) = self.temp.take() {
            drop(temp);
        }
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        if self.skip_clean {
            if let Some(temp) = self.temp.take() {
                // Persist the auto-created directory for debugging.
                let _ = temp.keep();
            }
            eprintln!("tmpdir retained (--skip-clean): {}", self.path.display());
            return;
        }
        if self.user_owned {
            let _ = empty_dir(&self.path);
        } else if let Some(temp) = self.temp.take() {
            drop(temp);
        }
    }
}

fn dir_non_empty(dir: &Path) -> Result<bool> {
    let mut entries =
        std::fs::read_dir(dir).with_context(|| format!("reading tmpdir {}", dir.display()))?;
    Ok(entries.next().is_some())
}

fn empty_dir(dir: &Path) -> Result<()> {
    for ent in
        std::fs::read_dir(dir).with_context(|| format!("reading tmpdir {}", dir.display()))?
    {
        let ent = ent?;
        let path = ent.path();
        let ft = ent.file_type()?;
        if ft.is_dir() {
            std::fs::remove_dir_all(&path)
                .with_context(|| format!("removing {}", path.display()))?;
        } else {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_and_protected_paths_must_be_disjoint_before_creation() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("spill");
        let new_out = dir.join("future").join("signed");
        assert!(check_scratch_paths(Some(&dir), &[&new_out]).is_err());
        assert!(check_scratch_paths(Some(&dir), &[&dir]).is_err());
        assert!(check_scratch_paths(Some(&dir), &[root.path()]).is_err());
        assert!(check_scratch_paths(Some(&dir), &[&root.path().join("spill2")]).is_ok());
        assert!(check_scratch_paths(None, &[&new_out]).is_ok());
        assert!(!dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn scratch_checks_follow_links_without_losing_the_link_itself() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let scratch = root.path().join("scratch");
        let keys = root.path().join("keys");
        std::fs::create_dir(&scratch).unwrap();
        std::fs::create_dir(&keys).unwrap();
        let alias = root.path().join("alias");
        symlink("scratch", &alias).unwrap();
        let input = scratch.join("input");
        std::fs::write(&input, b"zone").unwrap();
        symlink("../scratch/input", keys.join("Kexample.private")).unwrap();
        symlink("../keys", scratch.join("outbound")).unwrap();
        assert!(check_scratch_paths(Some(&alias), &[&input]).is_err());
        assert!(check_scratch_paths(Some(&scratch), &[&alias.join("missing")]).is_err());
        assert!(check_scratch_paths(Some(&scratch), &[&keys]).is_err());
        assert!(check_scratch_paths(Some(&scratch), &[&scratch.join("outbound/key")]).is_err());
        assert!(check_scratch_paths(Some(&alias.join("outbound/..")), &[&input]).is_err());
        assert_eq!(std::fs::read(input).unwrap(), b"zone");
    }

    #[cfg(unix)]
    #[test]
    fn scratch_checks_existing_ancestors_by_identity() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Scratch");
        let alias = root.path().join("scratch");
        std::fs::create_dir(&dir).unwrap();
        if !alias.exists() {
            // Case-sensitive volumes must not conflate distinct names.
            std::fs::create_dir(&alias).unwrap();
            assert!(check_scratch_paths(Some(&dir), &[&alias.join("output")]).is_ok());
            return;
        }
        let outside = root.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("outbound")).unwrap();
        assert!(check_scratch_paths(Some(&dir), &[&alias.join("outbound/key")]).is_err());
        assert!(check_scratch_paths(Some(&dir), &[&alias.join("future/output")]).is_err());
        assert!(check_scratch_paths(Some(&dir.join("new")), &[&alias]).is_err());
        assert!(check_scratch_paths(Some(&dir.join("new")), &[&alias.join("new/out")]).is_err());
        assert!(check_scratch_paths(Some(&dir.join("new")), &[&alias.join("other")]).is_ok());
    }

    #[test]
    fn auto_workdir_removed_on_drop() {
        let path = {
            let work = WorkDir::create(None, "test-", false, false).unwrap();
            let path = work.path_buf();
            assert!(path.is_dir());
            std::fs::write(path.join("spill.bin"), b"x").unwrap();
            path
        };
        assert!(!path.exists(), "auto work dir should be removed on drop");
    }

    #[test]
    fn user_tmpdir_emptied_on_drop() {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("spill");
        std::fs::create_dir_all(&dir).unwrap();
        {
            let work = WorkDir::create(Some(&dir), "test-", false, false).unwrap();
            std::fs::write(work.path().join("spill.bin"), b"x").unwrap();
        }
        assert!(dir.is_dir());
        assert!(!dir_non_empty(&dir).unwrap());
    }

    #[test]
    fn refuses_non_empty_tmpdir() {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("spill");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stale.bin"), b"x").unwrap();
        let err = match WorkDir::create(Some(&dir), "test-", false, false) {
            Ok(_) => panic!("expected non-empty tmpdir to fail"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("not empty"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn start_clean_empties_tmpdir() {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("spill");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stale.bin"), b"x").unwrap();
        let work = WorkDir::create(Some(&dir), "test-", true, true).unwrap();
        assert!(!dir_non_empty(work.path()).unwrap());
        std::fs::write(work.path().join("new.bin"), b"y").unwrap();
        drop(work);
        assert!(dir.join("new.bin").exists(), "--skip-clean should retain");
    }

    #[test]
    fn cleanup_empties_before_drop() {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("spill");
        std::fs::create_dir_all(&dir).unwrap();
        let mut work = WorkDir::create(Some(&dir), "test-", false, false).unwrap();
        std::fs::write(work.path().join("spill.bin"), b"x").unwrap();
        work.cleanup().unwrap();
        assert!(!dir_non_empty(&dir).unwrap());
        // Drop must not recreate or error after an explicit cleanup.
        drop(work);
        assert!(dir.is_dir());
        assert!(!dir_non_empty(&dir).unwrap());
    }
}
