//! Persistent local runtime state (`<data_dir>/state.json`, `0600`).
//!
//! Tracks promoted edge pins (`welcome.retire`), preferred primary name, recent share
//! metadata snapshots, and the active daemon IPC socket path.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use share_proto::EdgePins;

use crate::contract::ShareRecord;
use crate::files;

/// Persisted local engine state stored at `<data_dir>/state.json` (`0600`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalState {
    /// Edge key pin state updated whenever a promoted standby sends `welcome.retire`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<EdgePins>,
    /// Local primary/default name override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_name: Option<String>,
    /// Active or recent share snapshots (passwords always redacted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<ShareRecord>,
    /// Local daemon IPC socket/pipe path when a daemon is running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipc_socket: Option<PathBuf>,
}

impl LocalState {
    /// Canonical path to `state.json` inside `data_dir`.
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("state.json")
    }

    /// Load `state.json`, returning [`LocalState::default`] if absent.
    pub fn load(data_dir: &Path) -> anyhow::Result<Self> {
        let p = Self::path(data_dir);
        let raw = match std::fs::read(&p) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e.into()),
        };
        if raw.is_empty() {
            return Ok(Self::default());
        }
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Atomically persist `state.json` with `0600` permissions.
    pub fn save(&self, data_dir: &Path) -> anyhow::Result<()> {
        let mut sanitized = self.clone();
        for s in &mut sanitized.shares {
            s.password = None;
        }
        let json = serde_json::to_vec_pretty(&sanitized)?;
        files::write_private(&Self::path(data_dir), &json)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use share_proto::SecretKey;

    #[test]
    fn state_roundtrip_and_0600_perms() {
        let tmp = tempfile::tempdir().unwrap();
        let live = SecretKey::generate().public();
        let standby = SecretKey::generate().public();
        let st = LocalState {
            pins: Some(EdgePins::new(live, Some(standby))),
            primary_name: Some("sky".into()),
            shares: Vec::new(),
            ipc_socket: Some(tmp.path().join("daemon.sock")),
        };
        st.save(tmp.path()).unwrap();
        let loaded = LocalState::load(tmp.path()).unwrap();
        assert_eq!(loaded, st);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(LocalState::path(tmp.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
