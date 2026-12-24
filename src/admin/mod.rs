//! Admin server (issue #25).
//!
//! A length-prefixed JSON codec over a Unix domain socket, the
//! request/response schema, and a dispatcher, driven by the operator's
//! `arcticwolfctl` (see [`client`]). The commands are those of
//! [`AdminRequest`]: `status`, `version`, `log-level` get and set,
//! `exports` list, add, remove and update, `config show`, `locks` list
//! and clear, and `metrics`.
//! There is no command to stop the server: it stops on a signal
//! (`crate::shutdown`).

pub mod audit;
pub mod client;
pub mod commands;
pub mod context;
pub mod protocol;
pub mod request;
pub mod response;
pub mod server;

pub use audit::{AuditEvent, AuditWriter, FileAuditWriter, NoopAuditWriter, PeerCreds};
pub use context::{AdminContext, LogFilter, ServerMetadata};
pub use request::AdminRequest;
pub use response::AdminResponse;
pub use server::serve_with_shutdown;

/// Default filesystem path for the admin Unix domain socket.
///
/// Shared by [`AdminConfig::default`](crate::config::AdminConfig) and the
/// `arcticwolfctl --socket` flag so the daemon and the operator CLI agree
/// on the socket location without writing the literal path in two places.
pub const DEFAULT_ADMIN_SOCKET_PATH: &str = "/run/arcticwolf/admin.sock";

#[cfg(test)]
mod tests;
