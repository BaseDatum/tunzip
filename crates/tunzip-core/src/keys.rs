//! Local Ed25519 identity (`mesh.key` + `engine.key`), MCP bearer token, and per-name P-256
//! TLS key/CSR/certificate storage.
//!
//! Private keys are written atomically with `0600` permissions and never leave this machine.

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use share_proto::{PublicKey, SecretKey};

use crate::files;

/// Local standalone identity: two distinct Ed25519 keys.
///
/// The blind edge requires `delegation.mesh != delegation.engine`: `mesh_key` owns names and
/// signs 24-hour delegations for `engine_key`, which authenticates the QUIC tunnel.
#[derive(Clone)]
pub struct Identity {
    /// Owner identity key (`keys/mesh.key`, 0600).
    pub mesh_key: SecretKey,
    /// Tunnel endpoint key (`keys/engine.key`, 0600).
    pub engine_key: SecretKey,
}

impl Identity {
    /// Load or generate `mesh.key` and `engine.key` under `<data_dir>/keys/`.
    ///
    /// Asserts that `mesh_key.public() != engine_key.public()`.
    pub fn load_or_create(data_dir: &Path) -> anyhow::Result<Self> {
        let keys_dir = data_dir.join("keys");
        files::private_dir(&keys_dir)
            .with_context(|| format!("create private dir {}", keys_dir.display()))?;
        let mesh_path = keys_dir.join("mesh.key");
        let engine_path = keys_dir.join("engine.key");

        let mesh_key = load_or_create_ed25519(&mesh_path)?;
        let engine_key = match read_ed25519(&engine_path) {
            Ok(Some(k)) => k,
            Ok(None) => {
                let mut k = SecretKey::generate();
                while k.public() == mesh_key.public() {
                    k = SecretKey::generate();
                }
                files::write_private(&engine_path, &k.to_bytes())
                    .with_context(|| format!("write {}", engine_path.display()))?;
                k
            }
            Err(e) => return Err(e),
        };

        anyhow::ensure!(
            mesh_key.public() != engine_key.public(),
            "mesh.key and engine.key must be distinct Ed25519 keys"
        );
        Ok(Self {
            mesh_key,
            engine_key,
        })
    }

    /// Public mesh ID (`mesh_key.public()`).
    pub fn mesh_id(&self) -> PublicKey {
        self.mesh_key.public()
    }

    /// Public engine ID (`engine_key.public()`).
    pub fn engine_id(&self) -> PublicKey {
        self.engine_key.public()
    }
}

fn read_ed25519(path: &Path) -> anyhow::Result<Option<SecretKey>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("{}: expected 32 raw key bytes", path.display()))?;
            Ok(Some(SecretKey::from_bytes(&arr)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn load_or_create_ed25519(path: &Path) -> anyhow::Result<SecretKey> {
    if let Some(k) = read_ed25519(path)? {
        return Ok(k);
    }
    let k = SecretKey::generate();
    files::write_private(path, &k.to_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    Ok(k)
}

/// Load or generate the bearer token for `tunzip mcp --http` (`<data_dir>/keys/mcp.token`, 0600).
pub fn load_or_create_mcp_token(data_dir: &Path) -> anyhow::Result<String> {
    let path = data_dir.join("keys").join("mcp.token");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        let tok = raw.trim().to_owned();
        if !tok.is_empty() {
            return Ok(tok);
        }
    }
    let mut b = uuid::Uuid::new_v4().into_bytes().to_vec();
    b.extend(uuid::Uuid::new_v4().into_bytes());
    let tok = data_encoding::BASE32_NOPAD.encode(&b).to_ascii_lowercase();
    files::write_private(&path, tok.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    Ok(tok)
}

/// The two DNS SANs required by the edge for `<name>` under `<domain>`: `[<name>.D, *.<name>.D]`.
pub fn sans(name: &str, domain: &str) -> Vec<String> {
    share_proto::expected_sans(name, domain).to_vec()
}

/// Generate a fresh P-256 ECDSA key (PKCS#8 PEM) and DER PKCS#10 CSR for `name` under `domain`.
pub fn name_key(name: &str, domain: &str) -> anyhow::Result<(String, Vec<u8>)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(sans(name, domain))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&key)?;
    Ok((key.serialize_pem(), csr.der().to_vec()))
}

/// Local on-disk storage for per-name P-256 keys, CSRs, and issued certificate chains.
///
/// Layout: `<data_dir>/certs/<domain>/<name>/{key.pem (0600), csr.der, chain.pem}`.
#[derive(Clone, Debug)]
pub struct CertStore {
    root: PathBuf,
}

/// Local key and CSR pair for a held name.
#[derive(Clone, Debug)]
pub struct LocalNameKey {
    /// PKCS#8 PEM private key (0600, never leaves disk).
    pub key_pem: String,
    /// DER PKCS#10 CSR matching `key_pem`.
    pub csr_der: Vec<u8>,
}

impl CertStore {
    /// Create a cert store rooted at `<data_dir>/certs`.
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("certs"),
        }
    }

    fn dir(&self, domain: &str, name: &str) -> PathBuf {
        self.root
            .join(domain.to_ascii_lowercase())
            .join(name.to_ascii_lowercase())
    }

    /// Path to the private key (`key.pem`).
    pub fn key_path(&self, domain: &str, name: &str) -> PathBuf {
        self.dir(domain, name).join("key.pem")
    }

    /// Path to the CSR (`csr.der`).
    pub fn csr_path(&self, domain: &str, name: &str) -> PathBuf {
        self.dir(domain, name).join("csr.der")
    }

    /// Path to the installed certificate chain (`chain.pem`).
    pub fn chain_path(&self, domain: &str, name: &str) -> PathBuf {
        self.dir(domain, name).join("chain.pem")
    }

    /// Read the existing local key + CSR for `(domain, name)`, if both exist.
    pub fn load_key(&self, domain: &str, name: &str) -> anyhow::Result<Option<LocalNameKey>> {
        let kp = self.key_path(domain, name);
        let cp = self.csr_path(domain, name);
        let key_pem = match std::fs::read_to_string(&kp) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("read {}", kp.display())),
        };
        let csr_der = match std::fs::read(&cp) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Rebuild CSR from the existing private key.
                let key = rcgen::KeyPair::from_pem(&key_pem)?;
                let mut params = rcgen::CertificateParams::new(sans(name, domain))?;
                params.distinguished_name = rcgen::DistinguishedName::new();
                let csr = params.serialize_request(&key)?.der().to_vec();
                files::write_atomic(&cp, &csr)?;
                csr
            }
            Err(e) => return Err(e).with_context(|| format!("read {}", cp.display())),
        };
        Ok(Some(LocalNameKey { key_pem, csr_der }))
    }

    /// Load or create a P-256 keypair + CSR for `(domain, name)`.
    pub fn ensure_key(&self, domain: &str, name: &str) -> anyhow::Result<LocalNameKey> {
        if let Some(existing) = self.load_key(domain, name)? {
            return Ok(existing);
        }
        let (key_pem, csr_der) = name_key(name, domain)?;
        self.save_key(domain, name, &key_pem, &csr_der)?;
        Ok(LocalNameKey { key_pem, csr_der })
    }

    /// Save a keypair + CSR atomically (`key.pem` at `0600`, `csr.der` beside it).
    pub fn save_key(
        &self,
        domain: &str,
        name: &str,
        key_pem: &str,
        csr_der: &[u8],
    ) -> anyhow::Result<()> {
        let dir = self.dir(domain, name);
        files::private_dir(&dir)?;
        files::write_private(&self.key_path(domain, name), key_pem.as_bytes())?;
        files::write_atomic(&self.csr_path(domain, name), csr_der)?;
        Ok(())
    }

    /// Read the cached certificate chain PEM if present.
    pub fn load_chain(&self, domain: &str, name: &str) -> anyhow::Result<Option<String>> {
        let p = self.chain_path(domain, name);
        match std::fs::read_to_string(&p) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("read {}", p.display())),
        }
    }

    /// Persist a validated certificate chain PEM (`chain.pem`).
    pub fn save_chain(&self, domain: &str, name: &str, chain_pem: &str) -> anyhow::Result<()> {
        let dir = self.dir(domain, name);
        files::private_dir(&dir)?;
        files::write_atomic(&self.chain_path(domain, name), chain_pem.as_bytes())?;
        Ok(())
    }

    /// Delete local key/CSR/cert files for a released name.
    pub fn remove(&self, domain: &str, name: &str) {
        let _ = std::fs::remove_dir_all(self.dir(domain, name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_creates_two_distinct_0600_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let id1 = Identity::load_or_create(tmp.path()).unwrap();
        assert_ne!(id1.mesh_id(), id1.engine_id());

        // Reloading returns the exact same keys.
        let id2 = Identity::load_or_create(tmp.path()).unwrap();
        assert_eq!(id1.mesh_id(), id2.mesh_id());
        assert_eq!(id1.engine_id(), id2.engine_id());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for name in ["mesh.key", "engine.key"] {
                let p = tmp.path().join("keys").join(name);
                let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{name} must be 0600");
            }
        }
    }

    #[test]
    fn identity_rejects_identical_mesh_and_engine_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let k = SecretKey::generate();
        let keys = tmp.path().join("keys");
        files::write_private(&keys.join("mesh.key"), &k.to_bytes()).unwrap();
        files::write_private(&keys.join("engine.key"), &k.to_bytes()).unwrap();
        assert!(Identity::load_or_create(tmp.path()).is_err());
    }

    #[test]
    fn csr_passes_share_proto_check_and_key_perms() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CertStore::new(tmp.path());
        let nk = store.ensure_key("tun.zip", "sky").unwrap();
        let info = share_proto::check_csr(&nk.csr_der, "sky", "tun.zip").unwrap();
        assert_eq!(info.spki.0.len(), 32);
        assert!(share_proto::check_csr(&nk.csr_der, "other", "tun.zip").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let kp = store.key_path("tun.zip", "sky");
            let mode = std::fs::metadata(&kp).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "key.pem must be 0600");
        }
    }
}
