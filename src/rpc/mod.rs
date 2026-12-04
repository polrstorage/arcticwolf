// RPC server module
//
// Provides TCP server with RPC record marking protocol

pub mod auth;
pub mod connections;
pub(crate) mod duplicates;
pub(crate) mod record;
pub mod server;
