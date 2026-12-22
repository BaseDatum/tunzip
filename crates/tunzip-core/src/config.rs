//! YAML configuration for `tunzip` (`config.yaml`), default path resolution, and pinned `tun.zip` edges.
//!
//! Zero secrets are ever stored in YAML; keys and tokens live under [`Config::data_dir`] with `0600`
//! permissions.

use std::collections::BTreeMap;
#[cfg(feature = "yaml-config")]
use std::fs;
#[cfg(feature = "yaml-config")]
use std::io::Write;
#[cfg(feature = "yaml-config")]
use std::path::Path;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use share_proto::ShareEdgeTicket;

use crate::contract::{Expiry, TunzipError};

/// Environment variable overriding the `config.yaml` file path.
pub const ENV_CONFIG_PATH: &str = "TUNZIP_CONFIG";

/// Pinned default `tun.zip` edge tickets: live key first (`72f4d775…`), offline cold standby second
/// (`8dc34c54…`), home relay `https://iroh.relay.theuth.io`.
pub const DEFAULT_EDGE_TICKETS: [&str; 2] = [
    "theuthedgeabzpjv3v4geij2u6gslbt42qbetwihld3nt3fofa5yests3j3dqdqaiadvuhi5dqom5c6l3jojxwqltsmvwgc6joorugk5lunaxgs3zpaa",
    "theuthedgeacg4gtcusxihsfl3al7ydxn5i7pgrnqo7h2xt2dlxdk7wrwgocqhkaiadvuhi5dqom5c6l3jojxwqltsmvwgc6joorugk5lunaxgs3zpaa",
];

/// Parses the pinned [`DEFAULT_EDGE_TICKETS`].
pub fn default_edges() -> Vec<ShareEdgeTicket> {
    DEFAULT_EDGE_TICKETS
        .iter()
        .filter_map(|t| t.parse().ok())
        .collect()
}

/// Parsed edge target from [`Config::edge`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum EdgeChoice {
    /// The pinned `tun.zip` default edge (live + standby).
    #[default]
    Default,
    /// A custom `theuthedge...` ticket.
    Ticket(Box<ShareEdgeTicket>),
}

impl EdgeChoice {
    /// Parses `"default"` (or empty) or a `theuthedge...` ticket string.
    pub fn parse(raw: &str) -> Result<Self, TunzipError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
            return Ok(EdgeChoice::Default);
        }
        let ticket: ShareEdgeTicket = trimmed
            .parse()
            .map_err(|e| TunzipError::Config(format!("invalid edge ticket: {e}")))?;
        Ok(EdgeChoice::Ticket(Box::new(ticket)))
    }

    /// Returns the ordered list of edge tickets to dial (preferred first).
    pub fn tickets(&self) -> Vec<ShareEdgeTicket> {
        match self {
            EdgeChoice::Default => default_edges(),
            EdgeChoice::Ticket(t) => vec![(**t).clone()],
        }
    }
}

/// Persistent YAML configuration for `tunzip` (`$XDG_CONFIG_HOME/tunzip/config.yaml` on Unix,
/// `%APPDATA%\tunzip\config.yaml` on Windows, override via `TUNZIP_CONFIG`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Config {
    /// Edge selector: `"default"` (pinned `tun.zip` live + standby) or a `"theuthedge..."` ticket.
    pub edge: String,
    /// Preferred held name used by default for `tunzip share` (e.g. `"sky"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_name: Option<String>,
    /// Default share lifetime (`1h`, `8h`, `24h`, `7d`).
    pub default_expiry: Expiry,
    /// Whether visitor interstitial warning pages are enabled by default (forced `true` on open edges).
    pub interstitial: bool,
    /// Maximum concurrent live shares allowed locally.
    pub max_live: u32,
    /// Directory for private keys, TLS certificates, and runtime state (`0700` dir, `0600` files).
    pub data_dir: PathBuf,
    /// Accepted edge terms revisions keyed by edge public key ID (`"<edge_id>": "<terms_rev>"`).
    pub accepted_terms: BTreeMap<String, String>,
    /// Loopback bind address for `tunzip mcp --http`.
    pub mcp_http_addr: String,
    /// Whether the MCP server elicits interactive user confirmation for terms/reserve/release/transfer.
    pub mcp_elicit_consent: bool,
    /// Tracing log filter level (e.g. `"info"`, `"debug"`).
    pub log_level: String,
}

impl Default for Config {
    fn default() -> Self {
        #[cfg(feature = "yaml-config")]
        let data_dir = default_data_dir();
        #[cfg(not(feature = "yaml-config"))]
        let data_dir = PathBuf::from("tunzip-data");
        Self {
            edge: "default".to_owned(),
            default_name: None,
            default_expiry: Expiry::H8,
            interstitial: true,
            max_live: 8,
            data_dir,
            accepted_terms: BTreeMap::new(),
            mcp_http_addr: "127.0.0.1:7799".to_owned(),
            mcp_elicit_consent: true,
            log_level: "info".to_owned(),
        }
    }
}

impl Config {
    /// Resolves the default `config.yaml` path, honoring `TUNZIP_CONFIG`, then `$XDG_CONFIG_HOME`
    /// on Unix (`~/.config/tunzip/config.yaml` fallback) and `%APPDATA%\tunzip\config.yaml` on Windows.
    #[cfg(feature = "yaml-config")]
    pub fn default_path() -> PathBuf {
        resolve_config_path_with(
            std::env::var_os(ENV_CONFIG_PATH),
            std::env::var_os("XDG_CONFIG_HOME"),
            dirs::config_dir(),
            dirs::home_dir(),
            cfg!(windows),
        )
    }

    /// Loads configuration from `explicit_path` (if provided) or [`Config::default_path`].
    ///
    /// - When `explicit_path` is `Some(p)`, a missing file returns [`TunzipError::Config`].
    /// - When `explicit_path` is `None`, a missing file at the default path returns [`Config::default`].
    #[cfg(feature = "yaml-config")]
    pub fn load(explicit_path: Option<&Path>) -> Result<Self, TunzipError> {
        match explicit_path {
            Some(path) => Self::load_from_path(path),
            None => {
                let path = Self::default_path();
                if path.exists() {
                    Self::load_from_path(&path)
                } else {
                    Ok(Self::default())
                }
            }
        }
    }

    /// Loads and validates a YAML configuration file from `path`.
    #[cfg(feature = "yaml-config")]
    pub fn load_from_path(path: &Path) -> Result<Self, TunzipError> {
        let raw = fs::read_to_string(path).map_err(|e| {
            TunzipError::Config(format!("failed to read config {}: {e}", path.display()))
        })?;
        let cfg = Self::from_yaml_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parses YAML text into a [`Config`], filling omitted keys with defaults.
    #[cfg(feature = "yaml-config")]
    pub fn from_yaml_str(raw: &str) -> Result<Self, TunzipError> {
        if raw.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_yaml::from_str(raw)
            .map_err(|e| TunzipError::Config(format!("invalid YAML configuration: {e}")))
    }

    /// Serializes this [`Config`] to YAML.
    #[cfg(feature = "yaml-config")]
    pub fn to_yaml_string(&self) -> Result<String, TunzipError> {
        serde_yaml::to_string(self)
            .map_err(|e| TunzipError::Config(format!("failed to serialize configuration: {e}")))
    }

    /// Atomically saves this [`Config`] as YAML to `path`, creating parent directories as needed.
    #[cfg(feature = "yaml-config")]
    pub fn save(&self, path: &Path) -> Result<(), TunzipError> {
        self.validate()?;
        let yaml = self.to_yaml_string()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.yaml");
        let tmp_name = format!(".{file_name}.tmp.{}", std::process::id());
        let tmp_path = path.with_file_name(tmp_name);

        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(yaml.as_bytes())?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Validates configuration invariants (edge selector, `max_live`, etc.).
    pub fn validate(&self) -> Result<(), TunzipError> {
        let _ = EdgeChoice::parse(&self.edge)?;
        if self.max_live == 0 {
            return Err(TunzipError::Config("max_live must be at least 1".into()));
        }
        Ok(())
    }

    /// Parses [`Config::edge`] into an [`EdgeChoice`].
    pub fn edge_choice(&self) -> Result<EdgeChoice, TunzipError> {
        EdgeChoice::parse(&self.edge)
    }

    /// Returns [`Config::data_dir`] with any leading `~` or `~/` expanded against the home directory.
    pub fn expanded_data_dir(&self) -> PathBuf {
        #[cfg(feature = "yaml-config")]
        {
            expand_tilde(&self.data_dir, dirs::home_dir().as_deref())
        }
        #[cfg(not(feature = "yaml-config"))]
        {
            self.data_dir.clone()
        }
    }
}

/// Computes the default `data_dir`: `$XDG_DATA_HOME/tunzip` (`~/.local/share/tunzip`) on Unix,
/// or the OS local data dir (`%LOCALAPPDATA%\tunzip`) on Windows.
#[cfg(feature = "yaml-config")]
pub fn default_data_dir() -> PathBuf {
    resolve_data_dir_with(
        std::env::var_os("XDG_DATA_HOME"),
        dirs::data_local_dir(),
        dirs::home_dir(),
        cfg!(windows),
    )
}

#[cfg(feature = "yaml-config")]
fn resolve_config_path_with(
    tunzip_config: Option<std::ffi::OsString>,
    xdg_config_home: Option<std::ffi::OsString>,
    os_config_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    is_windows: bool,
) -> PathBuf {
    if let Some(override_path) = tunzip_config
        && !override_path.is_empty()
    {
        return expand_tilde(&PathBuf::from(override_path), home_dir.as_deref());
    }
    if !is_windows {
        if let Some(xdg) = xdg_config_home
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("tunzip").join("config.yaml");
        }
        if let Some(home) = home_dir {
            return home.join(".config").join("tunzip").join("config.yaml");
        }
    }
    if let Some(cfg) = os_config_dir {
        return cfg.join("tunzip").join("config.yaml");
    }
    PathBuf::from("tunzip.yaml")
}

#[cfg(feature = "yaml-config")]
fn resolve_data_dir_with(
    xdg_data_home: Option<std::ffi::OsString>,
    os_data_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    is_windows: bool,
) -> PathBuf {
    if !is_windows {
        if let Some(xdg) = xdg_data_home
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("tunzip");
        }
        if let Some(home) = home_dir {
            return home.join(".local").join("share").join("tunzip");
        }
    }
    if let Some(data) = os_data_dir {
        return data.join("tunzip");
    }
    PathBuf::from(".tunzip")
}

#[cfg(feature = "yaml-config")]
fn expand_tilde(path: &Path, home: Option<&Path>) -> PathBuf {
    let Some(home) = home else {
        return path.to_path_buf();
    };
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    if s == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
        return home.join(rest);
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "yaml-config")]
    use std::ffi::OsString;

    use super::*;

    #[test]
    fn defaults_match_architecture_plan() {
        let cfg = Config::default();
        assert_eq!(cfg.edge, "default");
        assert_eq!(cfg.default_name, None);
        assert_eq!(cfg.default_expiry, Expiry::H8);
        assert!(cfg.interstitial);
        assert_eq!(cfg.max_live, 8);
        assert!(cfg.accepted_terms.is_empty());
        assert_eq!(cfg.mcp_http_addr, "127.0.0.1:7799");
        assert!(cfg.mcp_elicit_consent);
        assert_eq!(cfg.log_level, "info");
        cfg.validate().unwrap();
    }

    #[test]
    fn default_edge_tickets_parse() {
        let edges = default_edges();
        assert_eq!(edges.len(), 2);
        assert_eq!(
            edges[0].addr.id.to_string(),
            "72f4d775e18884ea9e349619f3500927641d63db67b2b8a0ee0929cb69d8e038"
        );
        assert_eq!(
            edges[1].addr.id.to_string(),
            "8dc34c5495d079157b02ff81ddbd47de68b60ef9f579e86bb8d5fb46c670a075"
        );
        assert_eq!(EdgeChoice::parse("default").unwrap(), EdgeChoice::Default);
        assert!(EdgeChoice::parse("theuthedgeNOPE").is_err());
    }

    #[cfg(feature = "yaml-config")]
    #[test]
    fn yaml_roundtrip_and_partial_defaults() {
        let partial = r#"
default_name: sky
default_expiry: 24h
max_live: 4
accepted_terms:
  edge123: rev-2026-11
"#;
        let cfg = Config::from_yaml_str(partial).unwrap();
        assert_eq!(cfg.edge, "default");
        assert_eq!(cfg.default_name.as_deref(), Some("sky"));
        assert_eq!(cfg.default_expiry, Expiry::H24);
        assert!(cfg.interstitial);
        assert_eq!(cfg.max_live, 4);
        assert_eq!(
            cfg.accepted_terms.get("edge123").map(String::as_str),
            Some("rev-2026-11")
        );
        assert_eq!(cfg.mcp_http_addr, "127.0.0.1:7799");
        assert!(cfg.mcp_elicit_consent);
        assert_eq!(cfg.log_level, "info");

        let yaml = cfg.to_yaml_string().unwrap();
        let reloaded = Config::from_yaml_str(&yaml).unwrap();
        assert_eq!(reloaded, cfg);
    }

    #[cfg(feature = "yaml-config")]
    #[test]
    fn save_and_load_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("config.yaml");

        let mut cfg = Config {
            default_name: Some("demo".into()),
            default_expiry: Expiry::D7,
            ..Config::default()
        };
        cfg.accepted_terms
            .insert("edge-1".into(), "2026-11-01".into());
        cfg.save(&path).unwrap();

        let loaded = Config::load(Some(&path)).unwrap();
        assert_eq!(loaded, cfg);

        let missing = dir.path().join("does-not-exist.yaml");
        assert!(Config::load(Some(&missing)).is_err());
    }

    #[cfg(feature = "yaml-config")]
    #[test]
    fn rejects_invalid_config() {
        assert!(Config::from_yaml_str("max_live: not-a-number").is_err());

        let zero_live = Config::from_yaml_str("max_live: 0").unwrap();
        assert!(zero_live.validate().is_err());

        let bad_edge = Config::from_yaml_str("edge: not-a-ticket").unwrap();
        assert!(bad_edge.validate().is_err());
    }

    #[cfg(feature = "yaml-config")]
    #[test]
    fn path_resolution_honors_env_xdg_and_windows() {
        // TUNZIP_CONFIG always wins (with tilde expansion).
        let p = resolve_config_path_with(
            Some(OsString::from("~/custom/tunzip.yaml")),
            Some(OsString::from("/xdg")),
            Some(PathBuf::from("/appdata")),
            Some(PathBuf::from("/home/alice")),
            false,
        );
        assert_eq!(p, PathBuf::from("/home/alice/custom/tunzip.yaml"));

        // Unix XDG_CONFIG_HOME.
        let p = resolve_config_path_with(
            None,
            Some(OsString::from("/home/alice/.xdg")),
            Some(PathBuf::from("/ignored")),
            Some(PathBuf::from("/home/alice")),
            false,
        );
        assert_eq!(p, PathBuf::from("/home/alice/.xdg/tunzip/config.yaml"));

        // Unix fallback ~/.config/tunzip/config.yaml.
        let p = resolve_config_path_with(
            None,
            None,
            Some(PathBuf::from("/Users/alice/Library/Application Support")),
            Some(PathBuf::from("/Users/alice")),
            false,
        );
        assert_eq!(p, PathBuf::from("/Users/alice/.config/tunzip/config.yaml"));

        // Windows %APPDATA%\tunzip\config.yaml.
        let p = resolve_config_path_with(
            None,
            Some(OsString::from("/ignored-on-windows")),
            Some(PathBuf::from(r"C:\Users\Alice\AppData\Roaming")),
            Some(PathBuf::from(r"C:\Users\Alice")),
            true,
        );
        assert_eq!(
            p,
            PathBuf::from(r"C:\Users\Alice\AppData\Roaming")
                .join("tunzip")
                .join("config.yaml")
        );

        // Data dir tilde expansion.
        let expanded = expand_tilde(Path::new("~/.local/share/tunzip"), Some(Path::new("/h")));
        assert_eq!(expanded, PathBuf::from("/h/.local/share/tunzip"));
    }
}
