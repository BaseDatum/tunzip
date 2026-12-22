//! Core contract, configuration, and standalone blind-edge engine for `tunzip`.
//!
//! Phase 0 freezes [`contract`] and [`config`] so parallel lanes can build the core engine,
//! CLI, and MCP server against the same public API without coordination conflicts.

pub mod config;
pub mod contract;
pub mod edge;
pub mod engine;
pub mod files;
pub mod gate;
#[cfg(feature = "ipc")]
pub mod ipc;
pub mod keys;
pub mod page;
pub mod proxy;
pub mod routes;
pub mod sources;
pub mod state;
pub mod visitor;

#[cfg(feature = "mock")]
pub mod mock;

pub use config::{Config, DEFAULT_EDGE_TICKETS, EdgeChoice, default_edges};
pub use contract::{
    CertState, CoreEvent, EdgeState, Expiry, NameAvailability, NameKind, NameRecord,
    NameReleaseResult, NameTransferResult, ProgressSink, ProgressUpdate, QueueInfo, ShareRecord,
    ShareSpec, ShareState, ShareTarget, StatusSnapshot, Target, TermsInfo, TunzipError,
    TunzipService,
};
pub use engine::{CoreOptions, TunzipCore};
#[cfg(feature = "ipc")]
pub use ipc::{DaemonServer, ProxyService, default_socket_path};
pub use keys::{Identity, load_or_create_mcp_token};
pub use sources::register_own_port;
