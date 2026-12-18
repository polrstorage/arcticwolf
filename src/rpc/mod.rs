// RPC server module
//
// Provides TCP server with RPC record marking protocol

pub mod auth;
pub mod connections;
pub mod outbound;
pub mod peer;
pub mod programs;
pub(crate) mod record;
pub(crate) mod reply_cache;
pub mod server;

#[cfg(test)]
mod door_canary;
