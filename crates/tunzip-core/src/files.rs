//! Portable owner-only file primitives (`0600`/`0700` on Unix) and common helpers.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current Unix epoch timestamp in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Client agent string sent in `POST /v1/hello` and `POST /v1/names/status`.
pub fn client_agent() -> String {
    format!("tunzip/{}", env!("CARGO_PKG_VERSION"))
}

/// Create `path` and any missing parents with owner-only permissions (`0700` on Unix).
pub fn private_dir(path: &Path) -> io::Result<()> {
    imp::private_dir(path)
}

/// Atomically write `bytes` to `path` with owner-only permissions (`0600` on Unix).
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        private_dir(dir)?;
    }
    let tmp = unique_tmp(path);
    imp::create(&tmp, false, bytes)?;
    imp::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Create a new owner-only file at `path` (`AlreadyExists` if present).
pub fn create_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        private_dir(dir)?;
    }
    imp::create(path, true, bytes)
}

/// Atomically write `bytes` to `path` with standard permissions (e.g. public cert chain / CSR).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = unique_tmp(path);
    let written = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_data()?;
        Ok(())
    })();
    written
        .and_then(|()| imp::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

fn unique_tmp(path: &Path) -> std::path::PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    path.with_file_name(name)
}

#[cfg(unix)]
mod imp {
    use std::io::{self, Write as _};
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    use std::path::Path;

    pub fn create(path: &Path, new: bool, bytes: &[u8]) -> io::Result<()> {
        let mut open = std::fs::OpenOptions::new();
        open.write(true).mode(0o600);
        if new {
            open.create_new(true);
        } else {
            open.create(true).truncate(true);
        }
        let mut f = open.open(path)?;
        f.write_all(bytes)?;
        f.sync_data()
    }

    pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    pub fn private_dir(path: &Path) -> io::Result<()> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
}

#[cfg(not(unix))]
mod imp {
    use std::io::{self, Write as _};
    use std::path::Path;

    pub fn create(path: &Path, new: bool, bytes: &[u8]) -> io::Result<()> {
        let mut open = std::fs::OpenOptions::new();
        open.write(true);
        if new {
            open.create_new(true);
        } else {
            open.create(true).truncate(true);
        }
        let mut f = open.open(path)?;
        f.write_all(bytes)?;
        f.sync_data()
    }

    pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    pub fn private_dir(path: &Path) -> io::Result<()> {
        std::fs::create_dir_all(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_dir_and_file_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("priv");
        let file = dir.join("secret.key");
        write_private(&file, b"top-secret").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"top-secret");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dmode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let fmode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(dmode, 0o700);
            assert_eq!(fmode, 0o600);
        }
    }
}
