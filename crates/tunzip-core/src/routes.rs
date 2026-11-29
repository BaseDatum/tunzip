//! Local visitor routing table: `host → [(path prefix, mount)]`, longest prefix wins;
//! an unrouted host answers `421 Misdirected Request`, a host without a `/` mount answers 404.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio_util::sync::CancellationToken;

use crate::contract::ShareTarget;
use crate::sources::DirPin;

/// Visitor access policy for a mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Open to any visitor (subject to interstitial when enabled).
    Public,
    /// Requires a password via the local argon2id gate.
    Password,
}

/// One share as the visitor proxy serves it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// Stable local share identifier.
    pub share: String,
    /// Public host (`<name>.D` or `<sub>.<name>.D`).
    pub host: String,
    /// `""` for `/`, else `/app1` (no trailing slash).
    pub prefix: String,
    /// Local target (TCP port or static directory).
    pub target: ShareTarget,
    /// Access policy (`Public` or `Password`).
    pub access: Access,
    /// Whether the interstitial warning page is enabled.
    pub interstitial: bool,
    /// Edge domain `D` (names are `<name>.D`).
    pub domain: String,
    /// Pinned directory root for `ShareTarget::Dir`, or `None` for `ShareTarget::Port`.
    pub dir: Option<DirPin>,
}

impl Mount {
    /// The name host (`<name>.D`) `host` belongs to under this mount's domain, lowercased;
    /// `None` when `host` is not below the domain.
    pub fn name_of(&self, host: &str) -> Option<String> {
        let host = normalize_host(host);
        let domain = self.domain.trim_end_matches('.').to_ascii_lowercase();
        let below = host.strip_suffix(&domain)?.strip_suffix('.')?;
        let name = below.rsplit('.').next().filter(|n| !n.is_empty())?;
        Some(format!("{name}.{domain}"))
    }

    /// `https://{host}{prefix}`, without trailing slash.
    pub fn origin_with_prefix(&self) -> String {
        format!("https://{}{}", self.host, self.prefix)
    }
}

/// Result of a route table lookup.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    /// This engine does not route the host: `421 Misdirected Request`.
    Misdirected,
    /// Host is routed, but no mount matches the path: `404 Not Found`.
    NotFound,
    /// Matched mount and the path below its prefix (always starts with `/`).
    Found(Arc<Mount>, String),
}

/// Lock-free routing table read per request, swapped on publish and stop.
#[derive(Default)]
pub struct Table {
    map: ArcSwap<HashMap<String, Vec<Arc<Mount>>>>,
    stops: parking_lot::Mutex<HashMap<String, CancellationToken>>,
}

impl Table {
    /// Add or replace a mount. Remounting an existing share preserves its stop token.
    pub fn insert(&self, m: Mount) {
        self.stops.lock().entry(m.share.clone()).or_default();
        self.map.rcu(|cur| {
            let mut next = (**cur).clone();
            for v in next.values_mut() {
                v.retain(|x| x.share != m.share);
            }
            let list = next.entry(m.host.to_ascii_lowercase()).or_default();
            list.push(Arc::new(m.clone()));
            list.sort_by_key(|x| std::cmp::Reverse(x.prefix.len()));
            next.retain(|_, v| !v.is_empty());
            next
        });
    }

    /// Stop token for a routed share, or an already-cancelled token if no longer routed.
    pub fn stop_token(&self, share: &str) -> CancellationToken {
        self.stops.lock().get(share).cloned().unwrap_or_else(|| {
            let t = CancellationToken::new();
            t.cancel();
            t
        })
    }

    /// Returns `true` if `share` is currently routed.
    pub fn routes(&self, share: &str) -> bool {
        self.stops.lock().contains_key(share)
    }

    /// Remove a share, cancelling its stop token. Returns whether it was routed.
    pub fn remove(&self, share: &str) -> bool {
        let mut hit = false;
        self.map.rcu(|cur| {
            let mut next = (**cur).clone();
            hit = false;
            for v in next.values_mut() {
                let n = v.len();
                v.retain(|x| x.share != share);
                hit |= v.len() != n;
            }
            next.retain(|_, v| !v.is_empty());
            next
        });
        if let Some(t) = self.stops.lock().remove(share) {
            t.cancel();
        }
        hit
    }

    /// Remove every share and cancel all stop tokens.
    pub fn clear(&self) {
        self.map.store(Arc::new(HashMap::new()));
        let mut stops = self.stops.lock();
        for (_, t) in stops.drain() {
            t.cancel();
        }
    }

    /// Sorted list of all routed hosts for `PUT /v1/routes`.
    pub fn hosts(&self) -> Vec<String> {
        let mut h: Vec<String> = self.map.load().keys().cloned().collect();
        h.sort();
        h
    }

    /// Look up `host` (port and trailing dot ignored) and `path`.
    pub fn lookup(&self, host: &str, path: &str) -> Lookup {
        let host = normalize_host(host);
        let map = self.map.load();
        let Some(list) = map.get(&host) else {
            return Lookup::Misdirected;
        };
        for m in list {
            if m.prefix.is_empty() {
                return Lookup::Found(m.clone(), path.to_owned());
            }
            if let Some(rest) = path.strip_prefix(&m.prefix)
                && (rest.is_empty() || rest.starts_with('/'))
            {
                let rest = if rest.is_empty() { "/" } else { rest };
                return Lookup::Found(m.clone(), rest.to_owned());
            }
        }
        Lookup::NotFound
    }
}

/// Lowercase host with optional `:port` and trailing `.` stripped.
pub fn normalize_host(host: &str) -> String {
    let h = match host.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !h.contains(':') => h,
        _ => host,
    };
    h.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn m(share: &str, host: &str, prefix: &str) -> Mount {
        Mount {
            share: share.into(),
            host: host.into(),
            prefix: prefix.into(),
            target: ShareTarget::Dir(PathBuf::from("/srv")),
            access: Access::Public,
            interstitial: false,
            domain: "tun.zip".into(),
            dir: None,
        }
    }

    #[test]
    fn name_of_host() {
        let mt = m("a", "app.sky.tun.zip", "");
        assert_eq!(mt.name_of("sky.tun.zip").as_deref(), Some("sky.tun.zip"));
        assert_eq!(
            mt.name_of("APP.sky.tun.zip.:443").as_deref(),
            Some("sky.tun.zip")
        );
        assert_eq!(
            mt.name_of("other.tun.zip").as_deref(),
            Some("other.tun.zip")
        );
        assert_eq!(mt.name_of("tun.zip"), None);
        assert_eq!(mt.name_of("sky.example.org"), None);
        assert_eq!(mt.name_of("xtun.zip"), None);
    }

    #[test]
    fn longest_prefix_421_and_404() {
        let t = Table::default();
        t.insert(m("a", "sky.tun.zip", "/app1"));
        t.insert(m("b", "sky.tun.zip", "/app10"));
        t.insert(m("c", "app.sky.tun.zip", ""));
        match t.lookup("SKY.tun.zip:443", "/app1/x") {
            Lookup::Found(mt, rest) => assert_eq!((mt.share.as_str(), rest.as_str()), ("a", "/x")),
            o => panic!("{o:?}"),
        }
        match t.lookup("sky.tun.zip", "/app10") {
            Lookup::Found(mt, rest) => assert_eq!((mt.share.as_str(), rest.as_str()), ("b", "/")),
            o => panic!("{o:?}"),
        }
        assert_eq!(t.lookup("sky.tun.zip", "/app2"), Lookup::NotFound);
        assert_eq!(t.lookup("docs.sky.tun.zip", "/"), Lookup::Misdirected);
        assert!(t.remove("c"));
        assert_eq!(t.lookup("app.sky.tun.zip", "/"), Lookup::Misdirected);
        assert_eq!(t.hosts(), vec!["sky.tun.zip".to_owned()]);
    }

    #[test]
    fn stop_token_survives_remount_and_fires_on_remove() {
        let t = Table::default();
        t.insert(m("a", "app.sky.tun.zip", ""));
        t.insert(m("b", "docs.sky.tun.zip", ""));
        let a = t.stop_token("a");
        t.insert(m("a", "app.sky.tun.zip", ""));
        assert!(!a.is_cancelled());
        assert!(t.remove("a"));
        assert!(a.is_cancelled());
        assert!(!t.stop_token("b").is_cancelled());
        assert!(t.stop_token("a").is_cancelled());
    }
}
