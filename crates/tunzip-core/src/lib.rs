//! Core contract, configuration, and standalone blind-edge engine for `tunzip`.
//!
//! Phase 0 freezes [`contract`] and [`config`] so parallel lanes can build the core engine,
//! CLI, and MCP server against the same public API without coordination conflicts.

pub mod config;
pub mod contract;

#[cfg(feature = "mock")]
pub mod mock;

pub use config::{Config, DEFAULT_EDGE_TICKETS, EdgeChoice, default_edges};
pub use contract::{
    CertState, CoreEvent, EdgeState, Expiry, NameAvailability, NameKind, NameRecord,
    NameReleaseResult, NameTransferResult, ProgressSink, ProgressUpdate, QueueInfo, ShareRecord,
    ShareSpec, ShareState, ShareTarget, StatusSnapshot, Target, TermsInfo, TunzipError,
    TunzipService,
};
