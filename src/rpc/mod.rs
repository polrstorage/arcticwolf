// RPC server module
//
// Provides TCP server with RPC record marking protocol, and the UDP
// loop of a server with locks on (`datagram`)

pub mod auth;
pub(crate) mod closing;
pub mod connections;
pub mod datagram;
pub mod outbound;
pub mod peer;
pub mod programs;
pub(crate) mod record;
pub(crate) mod reply_cache;
pub mod server;

#[cfg(test)]
mod door_canary;
