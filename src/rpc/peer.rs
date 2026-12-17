//! Who a call came from: the address and port at the other end of its
//! connection.
//!
//! Known where a connection is accepted
//! (`crate::rpc::connections::accept_until_shutdown`), kept with the
//! connection, and given with every call to `crate::rpc::server`'s
//! routing and from there to each program's dispatcher, which is where a
//! program decides what the caller may do: an export's list of clients
//! and its rule on ports (NFS, MOUNT), a lock owner's host (NLM, whose
//! client is its address with its `caller_name`).
//!
//! An IPv4 peer is held in its IPv4 form, also when it arrives on a
//! listener of both families as an IPv4-mapped IPv6 address
//! (`::ffff:a.b.c.d`, RFC 4291 section 2.5.5.2): one host is one address,
//! whichever socket it reached. nfsd keeps the other form, every IPv4
//! address mapped into IPv6 (net/sunrpc/svcauth_unix.c,
//! `svcauth_unix_set_client`: `ipv6_addr_set_v4mapped`, v6.12), for the
//! same end: one form to look up.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The address and port a call came from, and the server's address it
/// came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Peer {
    address: IpAddr,
    port: u16,
    reached: IpAddr,
}

impl Peer {
    /// What a call made in the process itself, over no connection, is
    /// given as its peer (the tests, `crate::measure`): the loopback
    /// address, port 0, having reached the loopback address.
    pub const IN_PROCESS: Peer = Peer {
        address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
        reached: IpAddr::V4(Ipv4Addr::LOCALHOST),
    };

    /// The peer at `address`, an IPv4-mapped IPv6 address held as the
    /// IPv4 address it maps. Where it reached the server is not known
    /// (the unspecified address) until [`Peer::reached_at`] says.
    pub fn new(address: SocketAddr) -> Self {
        Self {
            address: address.ip().to_canonical(),
            port: address.port(),
            reached: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        }
    }

    /// The same peer, having reached the server at `local`, the local
    /// address of its connection: the address a callback to it goes out
    /// from, and the one its lock manager knows the server by
    /// (`crate::nlm::reach`).
    pub fn reached_at(self, local: IpAddr) -> Self {
        Self {
            reached: local.to_canonical(),
            ..self
        }
    }

    /// The server's address the call came to.
    pub fn reached(&self) -> IpAddr {
        self.reached
    }

    /// Its address; an IPv4 one always in its IPv4 form.
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// The port it sent from.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl From<Peer> for crate::clients::Client {
    /// The peer as an export's rules see it.
    fn from(peer: Peer) -> Self {
        Self::new(peer.address(), peer.port())
    }
}

impl From<SocketAddr> for Peer {
    fn from(address: SocketAddr) -> Self {
        Self::new(address)
    }
}

impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        SocketAddr::new(self.address, self.port).fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn an_ipv4_peer_is_one_address_on_either_kind_of_socket() {
        let v4 = Peer::new("192.0.2.7:801".parse().unwrap());
        let mapped = Peer::new("[::ffff:192.0.2.7]:801".parse().unwrap());
        assert_eq!(mapped, v4);
        assert_eq!(mapped.address(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        assert_eq!(mapped.port(), 801);
        assert_eq!(mapped.to_string(), "192.0.2.7:801");
    }

    #[test]
    fn an_ipv6_peer_is_kept_as_it_came() {
        let v6 = Peer::new("[2001:db8::7]:2049".parse().unwrap());
        assert_eq!(v6.address(), IpAddr::V6("2001:db8::7".parse().unwrap()));
        assert_eq!(v6.to_string(), "[2001:db8::7]:2049");
        // The IPv4-compatible form (`::a.b.c.d`, deprecated) is not an
        // IPv4 address: only the mapped form is folded.
        let compatible = Peer::new(SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_compatible()),
            1,
        ));
        assert!(matches!(compatible.address(), IpAddr::V6(_)));
        let loopback = Peer::new(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1));
        assert_eq!(loopback.address(), IpAddr::V6(Ipv6Addr::LOCALHOST));
    }
}
