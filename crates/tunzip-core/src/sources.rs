//! Local share sources: loopback `port` guard (re-checked per upstream connect) and
//! race-free `dir` containment (`DirPin`, opened without following symlinks).

use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use tokio::net::TcpStream;

/// Ports `tunzip` itself listens on (e.g. its MCP HTTP server).
pub trait OwnPorts: Send + Sync {
    /// Returns `true` when `port` is one of `tunzip`'s own listeners.
    fn is_own(&self, port: u16) -> bool;
}

/// No registry wired: nothing is known to be own.
pub struct NoOwnPorts;

impl OwnPorts for NoOwnPorts {
    fn is_own(&self, _: u16) -> bool {
        false
    }
}

static OWN_LISTENERS: parking_lot::RwLock<std::collections::BTreeSet<u16>> =
    parking_lot::RwLock::new(std::collections::BTreeSet::new());

/// Record a TCP port this process listens on so `PortGuard` refuses to expose it.
pub fn register_own_port(port: u16) {
    OWN_LISTENERS.write().insert(port);
}

/// [`OwnPorts`] backed by [`register_own_port`].
pub struct OwnListeners;

impl OwnPorts for OwnListeners {
    fn is_own(&self, port: u16) -> bool {
        OWN_LISTENERS.read().contains(&port)
    }
}

/// Process-tree check: verifies whether the listening socket's owning PID is `tunzip` or a child.
pub trait ProcessCheck: Send + Sync {
    /// `Some(true)` when the listener on loopback `port` belongs to `tunzip` or a descendant;
    /// `None` when unknown (fail closed).
    fn owned_by_self(&self, port: u16) -> Option<bool>;
}

/// No socket-table lookup wired: every owner is unknown, so every port is refused.
pub struct NoProcessCheck;

impl ProcessCheck for NoProcessCheck {
    fn owned_by_self(&self, _: u16) -> Option<bool> {
        None
    }
}

/// Test helper: treats every listener as belonging to another process (allows in-process test
/// servers such as an embedded axum upstream).
pub struct AllowExternalPorts;

impl ProcessCheck for AllowExternalPorts {
    fn owned_by_self(&self, _: u16) -> Option<bool> {
        Some(false)
    }
}

/// [`ProcessCheck`] over the OS socket table (`listeners`: `proc_pidfdinfo` on macOS, `/proc` on
/// Linux): refuses any TCP socket in `LISTEN` on `port` whose owner is this process or a descendant.
#[cfg(feature = "process-guard")]
pub struct ProcessTree;

#[cfg(feature = "process-guard")]
impl ProcessCheck for ProcessTree {
    fn owned_by_self(&self, port: u16) -> Option<bool> {
        let all = listeners::get_all().ok()?;
        let me = std::process::id();
        Some(
            all.iter()
                .filter(|l| {
                    l.protocol == listeners::Protocol::TCP
                        && l.state == listeners::SocketState::Listen
                        && l.socket.port() == port
                })
                .any(|l| descends_from(l.process.pid, me)),
        )
    }
}

#[cfg(feature = "process-guard")]
const TREE_DEPTH: usize = 64;

#[cfg(feature = "process-guard")]
fn descends_from(mut pid: u32, root: u32) -> bool {
    for _ in 0..TREE_DEPTH {
        if pid == root {
            return true;
        }
        match parent_pid(pid) {
            Some(p) if p != pid && p > 1 => pid = p,
            _ => return false,
        }
    }
    false
}

#[cfg(all(feature = "process-guard", target_os = "macos"))]
fn parent_pid(pid: u32) -> Option<u32> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` is `size` writable bytes for the struct `proc_pidinfo` fills.
    let n = unsafe {
        libc::proc_pidinfo(
            i32::try_from(pid).ok()?,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if n != size {
        return None;
    }
    // SAFETY: `proc_pidinfo` returned `size` bytes, initializing `info`.
    Some(unsafe { info.assume_init() }.pbi_ppid)
}

#[cfg(all(feature = "process-guard", unix, not(target_os = "macos")))]
fn parent_pid(pid: u32) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = s.get(s.rfind(')')? + 2..)?;
    rest.split_ascii_whitespace().nth(1)?.parse().ok()
}

#[cfg(all(feature = "process-guard", not(unix)))]
fn parent_pid(_pid: u32) -> Option<u32> {
    None
}

/// Why a `port` source is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PortRefused {
    /// Port 0.
    #[error("port 0 is not a valid port")]
    Zero,
    /// In the own-listener registry or owned by `tunzip`'s process tree.
    #[error("that port belongs to tunzip itself")]
    Own,
    /// Nothing listens on loopback.
    #[error("nothing is listening on localhost:{0}")]
    NotListening(u16),
}

/// Guard checked before every upstream connect to a local TCP port.
#[derive(Clone)]
pub struct PortGuard {
    /// Own-listener registry.
    pub own: Arc<dyn OwnPorts>,
    /// Process-tree check.
    pub process: Arc<dyn ProcessCheck>,
}

impl Default for PortGuard {
    fn default() -> Self {
        #[cfg(feature = "process-guard")]
        let process: Arc<dyn ProcessCheck> = Arc::new(ProcessTree);
        #[cfg(not(feature = "process-guard"))]
        let process: Arc<dyn ProcessCheck> = Arc::new(NoProcessCheck);
        Self {
            own: Arc::new(OwnListeners),
            process,
        }
    }
}

impl PortGuard {
    /// Static refusals: port 0 and own ports. Fails closed when process ownership is unknown.
    pub fn check(&self, port: u16) -> Result<(), PortRefused> {
        if port == 0 {
            return Err(PortRefused::Zero);
        }
        if self.own.is_own(port) || self.process.owned_by_self(port) != Some(false) {
            return Err(PortRefused::Own);
        }
        Ok(())
    }

    /// Re-check `port`, then connect to `127.0.0.1:port`, falling back to `[::1]:port`.
    pub async fn connect(&self, port: u16) -> Result<TcpStream, PortRefused> {
        let g = self.clone();
        tokio::task::spawn_blocking(move || g.check(port))
            .await
            .unwrap_or(Err(PortRefused::Own))?;
        for ip in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ] {
            if let Ok(s) = TcpStream::connect(ip).await {
                return Ok(s);
            }
        }
        Err(PortRefused::NotListening(port))
    }
}

/// Why a `dir` root is refused at publish.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DirRefused {
    /// Not absolute.
    #[error("the directory must be an absolute path")]
    Relative,
    /// Missing or not a directory.
    #[error("not a directory: {0}")]
    NotDir(String),
    /// `tunzip`'s data directory or one of its ancestors, or `$HOME` itself.
    #[error("{0} cannot be shared")]
    Protected(String),
    /// A dot-segment component (`.ssh`, `..`, etc.).
    #[error("a path with a hidden or dot component cannot be shared")]
    Dot,
}

fn has_dot(p: &Path) -> bool {
    p.components().any(|c| match c {
        Component::Normal(s) => s.to_string_lossy().starts_with('.'),
        Component::ParentDir | Component::CurDir => true,
        _ => false,
    })
}

/// Validate a `dir` root at publish and return its canonical path.
pub fn check_root(
    root: &Path,
    data_dir: &Path,
    home: Option<&Path>,
) -> Result<PathBuf, DirRefused> {
    if !root.is_absolute() {
        return Err(DirRefused::Relative);
    }
    if has_dot(root) {
        return Err(DirRefused::Dot);
    }
    let canon = root
        .canonicalize()
        .ok()
        .filter(|c| c.is_dir())
        .ok_or_else(|| DirRefused::NotDir(root.display().to_string()))?;
    if has_dot(&canon) {
        return Err(DirRefused::Dot);
    }
    let data = data_dir
        .canonicalize()
        .unwrap_or_else(|_| data_dir.to_owned());
    if data.starts_with(&canon) || canon.starts_with(&data) {
        return Err(DirRefused::Protected(canon.display().to_string()));
    }
    if let Some(h) = home {
        let h = h.canonicalize().unwrap_or_else(|_| h.to_owned());
        if canon == h || h.starts_with(&canon) {
            return Err(DirRefused::Protected(canon.display().to_string()));
        }
    }
    Ok(canon)
}

/// A `dir` root pinned by canonical path, device, and inode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirPin {
    /// Canonical root path.
    pub canon: PathBuf,
    dev: u64,
    ino: u64,
}

/// Validate `root` via [`check_root`] and pin its device + inode.
pub fn pin_root(root: &Path, data_dir: &Path, home: Option<&Path>) -> Result<DirPin, DirRefused> {
    let canon = check_root(root, data_dir, home)?;
    let meta = std::fs::symlink_metadata(&canon)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_dir())
        .ok_or_else(|| DirRefused::NotDir(root.display().to_string()))?;
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt as _;
        (meta.dev(), meta.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = {
        let _ = meta;
        (0u64, 0u64)
    };
    Ok(DirPin { canon, dev, ino })
}

impl DirPin {
    /// Construct a pin from saved parts.
    pub fn from_parts(canon: PathBuf, dev: u64, ino: u64) -> Self {
        Self { canon, dev, ino }
    }

    /// Pinned device ID.
    pub fn dev(&self) -> u64 {
        self.dev
    }

    /// Pinned inode number.
    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// Verify the pinned directory has not been swapped out.
    #[cfg(all(unix, feature = "process-guard"))]
    pub fn check(&self) -> io::Result<()> {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let d = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | libc::O_DIRECTORY)
            .open(&self.canon)?;
        let m = d.metadata()?;
        if m.dev() != self.dev || m.ino() != self.ino || !m.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the shared folder was replaced after approval",
            ));
        }
        Ok(())
    }

    /// Verify the canonical root is still a real directory at the same canonical path.
    #[cfg(not(all(unix, feature = "process-guard")))]
    pub fn check(&self) -> io::Result<()> {
        let m = std::fs::symlink_metadata(&self.canon)?;
        if m.file_type().is_symlink()
            || !m.is_dir()
            || std::fs::canonicalize(&self.canon)? != self.canon
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the shared folder was replaced after approval",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if m.dev() != self.dev || m.ino() != self.ino {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the shared folder was replaced after approval",
                ));
            }
        }
        Ok(())
    }

    /// Resolve and open `url_path` safely inside the pinned root.
    pub fn open(&self, url_path: &str) -> Option<(PathBuf, File)> {
        self.check().ok()?;
        let canon = resolve(&self.canon, url_path)?;
        let f = open_nofollow(&canon).ok()?;
        self.check().ok()?;
        Some((canon, f))
    }
}

#[cfg(all(feature = "process-guard", target_os = "macos"))]
const NOFOLLOW: i32 = libc::O_NOFOLLOW_ANY;
#[cfg(all(feature = "process-guard", unix, not(target_os = "macos")))]
const NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// Per-request resolution of `url_path` below a canonical root. `None` → 404.
pub fn resolve(root: &Path, url_path: &str) -> Option<PathBuf> {
    let decoded = percent_decode(url_path)?;
    let mut p = root.to_path_buf();
    for seg in decoded.split('/').filter(|s| !s.is_empty()) {
        if seg.starts_with('.') || seg.contains('\\') || seg.contains('\0') {
            return None;
        }
        p.push(seg);
    }
    let mut canon = p.canonicalize().ok()?;
    if canon.is_dir() {
        canon = canon.join("index.html").canonicalize().ok()?;
    }
    let rel = canon.strip_prefix(root).ok()?;
    if has_dot(rel) {
        return None;
    }
    canon.is_file().then_some(canon)
}

/// Open a canonical path without following symlinks and verify `fstat` matches `lstat`.
#[cfg(all(unix, feature = "process-guard"))]
pub fn open_nofollow(canon: &Path) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW)
        .open(canon)?;
    let opened = f.metadata()?;
    let named = std::fs::symlink_metadata(canon)?;
    if opened.dev() != named.dev() || opened.ino() != named.ino() || !opened.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "path changed under the share",
        ));
    }
    Ok(f)
}

/// Open a canonical path without following reparse points on Windows.
#[cfg(windows)]
pub fn open_nofollow(canon: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(canon)?;
    let opened = f.metadata()?;
    let named = std::fs::symlink_metadata(canon)?;
    if opened.file_type().is_symlink()
        || named.file_type().is_symlink()
        || !opened.is_file()
        || std::fs::canonicalize(canon)? != canon
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "path changed under the share",
        ));
    }
    Ok(f)
}

/// Open a canonical path verifying metadata matches `symlink_metadata` when `process-guard` is disabled.
#[cfg(not(any(all(unix, feature = "process-guard"), windows)))]
pub fn open_nofollow(canon: &Path) -> io::Result<File> {
    let named = std::fs::symlink_metadata(canon)?;
    if named.file_type().is_symlink() || !named.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "path changed under the share",
        ));
    }
    let f = std::fs::OpenOptions::new().read(true).open(canon)?;
    let opened = f.metadata()?;
    if !opened.is_file() || std::fs::canonicalize(canon)? != canon {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "path changed under the share",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if opened.dev() != named.dev() || opened.ino() != named.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path changed under the share",
            ));
        }
    }
    Ok(f)
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn dir_containment_refuses_symlink_escape_and_dots() {
        let tmp = tempfile::Builder::new().prefix("tunzip").tempdir().unwrap();
        let root = tmp.path().join("site");
        let secret = tmp.path().join("secret");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(root.join("index.html"), "hi").unwrap();
        std::fs::write(root.join("sub/a.txt"), "a").unwrap();
        std::fs::write(root.join(".env"), "x").unwrap();
        std::fs::write(secret.join("key"), "k").unwrap();
        std::os::unix::fs::symlink(&secret, root.join("aws")).unwrap();
        std::os::unix::fs::symlink(secret.join("key"), root.join("k.txt")).unwrap();
        let data = tmp.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let root = check_root(&root, &data, None).unwrap();

        assert!(resolve(&root, "/").unwrap().ends_with("index.html"));
        assert!(resolve(&root, "/sub/a.txt").is_some());
        assert!(resolve(&root, "/aws/key").is_none());
        assert!(resolve(&root, "/k.txt").is_none());
        assert!(resolve(&root, "/.env").is_none());
        assert!(resolve(&root, "/%2e%2e/secret/key").is_none());
        assert!(resolve(&root, "/sub/../../secret/key").is_none());
        let f = resolve(&root, "/sub/a.txt").unwrap();
        assert!(open_nofollow(&f).is_ok());
        assert!(open_nofollow(&root.join("k.txt")).is_err());
    }

    #[test]
    fn dir_root_refusals() {
        let tmp = tempfile::Builder::new().prefix("tunzip").tempdir().unwrap();
        let data = tmp.path().join("d");
        std::fs::create_dir_all(data.join("x")).unwrap();
        assert!(matches!(
            check_root(tmp.path(), &data, None),
            Err(DirRefused::Protected(_))
        ));
        assert!(matches!(
            check_root(&data.join("x"), &data, None),
            Err(DirRefused::Protected(_))
        ));
        assert_eq!(
            check_root(Path::new("rel/dir"), &data, None),
            Err(DirRefused::Relative)
        );
        assert_eq!(
            check_root(Path::new("/a/.ssh"), &data, None),
            Err(DirRefused::Dot)
        );
        assert!(matches!(
            check_root(tmp.path(), Path::new("/nonexistent"), Some(tmp.path())),
            Err(DirRefused::Protected(_))
        ));
    }

    #[tokio::test]
    async fn port_guard_checks_own_and_zero() {
        struct Own(u16);
        impl OwnPorts for Own {
            fn is_own(&self, p: u16) -> bool {
                p == self.0
            }
        }
        let g = PortGuard {
            own: Arc::new(Own(9999)),
            process: Arc::new(AllowExternalPorts),
        };
        assert_eq!(g.check(9999), Err(PortRefused::Own));
        assert_eq!(g.check(0), Err(PortRefused::Zero));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(g.connect(port).await.is_ok());
        drop(l);
        assert_eq!(
            g.connect(port).await.err(),
            Some(PortRefused::NotListening(port))
        );
    }

    #[cfg(unix)]
    #[test]
    fn swapped_root_is_refused() {
        let tmp = tempfile::Builder::new().prefix("tunzip").tempdir().unwrap();
        let data = tmp.path().join("data");
        let site = tmp.path().join("site");
        let secrets = tmp.path().join(".secrets");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&site).unwrap();
        std::fs::create_dir_all(&secrets).unwrap();
        std::fs::write(site.join("index.html"), "hi").unwrap();
        std::fs::write(secrets.join("index.html"), "token").unwrap();

        let pin = pin_root(&site, &data, None).unwrap();
        assert!(pin.open("/").is_some());
        std::fs::rename(&site, tmp.path().join("old")).unwrap();
        std::os::unix::fs::symlink(&secrets, &site).unwrap();
        assert!(pin.check().is_err());
        assert!(pin.open("/").is_none());
    }
}
