//! Which hosts may use an export, and from which ports: an export's
//! `clients` and `insecure_ports`, and the one question they answer.
//!
//! Linux nfsd with mountd is the model (`exports(5)`), narrowed to what
//! needs no resolver: an address, a prefix of addresses, or `*` for
//! everyone. Host names, wildcards and netgroups are not taken; they are
//! looked up at match time, which can be slow, absent or lied to.
//!
//! The answer is nfsd's, rule by rule, in its order (`Access::admits`):
//! an export whose list does not name the caller is one the caller does
//! not have (fs/nfsd/nfsfh.c, `nfsd_set_fh_dentry`: `rqst_exp_find` finds
//! no export for the client's domain, NFS3ERR_STALE); then a call from a
//! port of [`RESERVED_PORTS`] or more is refused unless the export takes
//! them (`nfsd_setuser_and_check_port`: `nfsd_originating_port_ok`,
//! NFS3ERR_PERM; `svc_port_is_privileged`, net/sunrpc/svc_xprt.c: a port
//! below `PROT_SOCK`, for IPv4 and IPv6 alike; v6.12 and v7.0).
//!
//! NFSv4 asks the same question of the same lists: an export a client may
//! not use is one its pseudo-filesystem does not show, and the port rule
//! is nfsd's for every version.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// The first port that is not reserved: a call from it or above is from
/// a process any user may run, unless the export takes such ports
/// (`IPPORT_RESERVED`, `PROT_SOCK` in Linux).
pub const RESERVED_PORTS: u16 = 1024;

/// A caller as an export's rules see it: the address it calls from,
/// always in its IPv4 form when it is an IPv4 address (an IPv4-mapped
/// IPv6 address, `::ffff:a.b.c.d`, is folded: what a listener of both
/// families reports for an IPv4 peer), and its port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Client {
    address: IpAddr,
    port: u16,
}

impl Client {
    /// What a call made in the process itself is asked as
    /// (`crate::rpc::peer::Peer::IN_PROCESS`): the loopback address,
    /// port 0. It is asked like any caller: an export that does not list
    /// 127.0.0.1 refuses it, and port 0, being below [`RESERVED_PORTS`],
    /// passes the port rule.
    pub const IN_PROCESS: Client = Client {
        address: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        port: 0,
    };

    /// The caller at `address`, from `port`.
    pub fn new(address: IpAddr, port: u16) -> Self {
        Self {
            address: address.to_canonical(),
            port,
        }
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        std::net::SocketAddr::new(self.address, self.port).fmt(f)
    }
}

/// The hosts an export serves: everyone (`"*"`), or those of a list of
/// addresses and prefixes. Written in the configuration as a list of
/// strings, and read back as the same strings, which EXPORT answers as
/// the export's groups (`get_exportlist`, nfs-utils utils/mountd/mountd.c:
/// each client spec as written).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub enum ClientList {
    Everyone,
    /// Never empty.
    Listed(Vec<Prefix>),
}

/// Addresses that share their first `length` bits with `network`, whose
/// bits past them are zero. A single address is a prefix of its full
/// length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    network: IpAddr,
    length: u8,
}

/// Why a caller may not use an export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The export's list does not name it.
    NotListed,
    /// It calls from a port of [`RESERVED_PORTS`] or more, and the export
    /// does not take those.
    PortNotReserved,
}

/// An export's two rules on its callers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub clients: ClientList,
    /// Whether a call may come from a port of [`RESERVED_PORTS`] or more
    /// (`insecure` in `exports(5)`).
    pub insecure_ports: bool,
}

impl Access {
    /// Whether `client` may use the export: the list first, then the port,
    /// as nfsd asks them (above).
    pub fn admits(&self, client: Client) -> Result<(), Refusal> {
        if !self.clients.names(client.address()) {
            return Err(Refusal::NotListed);
        }
        if !self.insecure_ports && client.port() >= RESERVED_PORTS {
            return Err(Refusal::PortNotReserved);
        }
        Ok(())
    }
}

impl ClientList {
    /// Whether the list names `address`, which an IPv4-mapped address
    /// names as the IPv4 address it maps.
    pub fn names(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        match self {
            Self::Everyone => true,
            Self::Listed(prefixes) => prefixes.iter().any(|prefix| prefix.contains(address)),
        }
    }

    /// The list as written: the groups EXPORT answers.
    pub fn specs(&self) -> Vec<String> {
        match self {
            Self::Everyone => vec!["*".to_string()],
            Self::Listed(prefixes) => prefixes.iter().map(Prefix::to_string).collect(),
        }
    }
}

impl Prefix {
    /// The one host at `address`.
    pub fn host(address: IpAddr) -> Self {
        let network = address.to_canonical();
        let length = if network.is_ipv4() { 32 } else { 128 };
        Self { network, length }
    }

    /// Whether `address` is one of the prefix's.
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = mask32(self.length);
                (u32::from(network) ^ u32::from(address)) & mask == 0
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = mask128(self.length);
                (u128::from(network) ^ u128::from(address)) & mask == 0
            }
            _ => false,
        }
    }

    /// The prefix `spec` writes: `a.b.c.d`, `a.b.c.d/n`, an IPv6 address
    /// with or without `/n` (no brackets, as `exports(5)` writes it), or
    /// why it is none.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (address, length) = match spec.split_once('/') {
            Some((address, length)) => (address, Some(length)),
            None => (spec, None),
        };
        let address: IpAddr = address.parse().map_err(|_| {
            format!(
                "{spec:?} is not an address or a prefix of addresses: write an IPv4 or IPv6 \
                 address (\"192.0.2.7\", \"2001:db8::7\"), a prefix (\"10.0.0.0/8\", \
                 \"fd00::/8\"), or \"*\" for every host; host names are not taken"
            )
        })?;
        let bits = if address.is_ipv4() { 32 } else { 128 };
        let length = match length {
            None => bits,
            Some(length) => length.parse::<u8>().map_err(|_| {
                format!("{spec:?}: the prefix length must be a number of bits, 0 to {bits}")
            })?,
        };
        if length > bits {
            return Err(format!(
                "{spec:?}: a prefix of {length} bits is too long for an IPv{} address, which \
                 has {bits}",
                if bits == 32 { 4 } else { 6 }
            ));
        }
        // An IPv4-mapped prefix names IPv4 addresses, and is held as such:
        // a caller's address is folded the same way.
        let (address, length) = match address {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) if length >= 96 => (IpAddr::V4(v4), length - 96),
                Some(_) => {
                    return Err(format!(
                        "{spec:?}: an IPv4-mapped prefix shorter than 96 bits names IPv6 \
                         addresses that are not IPv4 ones; write the IPv4 prefix"
                    ));
                }
                None => (address, length),
            },
            IpAddr::V4(_) => (address, length),
        };
        let prefix = Self {
            network: address,
            length,
        };
        let network = prefix.network();
        if network != address {
            return Err(format!(
                "{spec:?} has bits set past its prefix of {length}: write \"{network}/{length}\" \
                 for the network, or \"{address}\" for the one host"
            ));
        }
        Ok(prefix)
    }

    /// The address with every bit past the prefix cleared.
    fn network(&self) -> IpAddr {
        match self.network {
            IpAddr::V4(address) => IpAddr::V4((u32::from(address) & mask32(self.length)).into()),
            IpAddr::V6(address) => IpAddr::V6((u128::from(address) & mask128(self.length)).into()),
        }
    }
}

/// The first `length` bits of 32 set; none for 0, which no shift of 32
/// bits gives (in C, `~0 << 32` is undefined).
fn mask32(length: u8) -> u32 {
    u32::MAX
        .checked_shl(32u32.saturating_sub(u32::from(length)))
        .unwrap_or(0)
}

/// The first `length` bits of 128 set; none for 0.
fn mask128(length: u8) -> u128 {
    u128::MAX
        .checked_shl(128u32.saturating_sub(u32::from(length)))
        .unwrap_or(0)
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let full = if self.network.is_ipv4() { 32 } else { 128 };
        if self.length == full {
            write!(f, "{}", self.network)
        } else {
            write!(f, "{}/{}", self.network, self.length)
        }
    }
}

impl TryFrom<Vec<String>> for ClientList {
    type Error = String;

    fn try_from(specs: Vec<String>) -> Result<Self, String> {
        if specs.is_empty() {
            return Err(
                "clients = [] names no host, and the export could serve nobody: \
                        write the addresses or prefixes of the hosts that may use it, or \
                        [\"*\"] for every host"
                    .to_string(),
            );
        }
        if specs.iter().any(|spec| spec == "*") {
            if specs.len() > 1 {
                return Err(format!(
                    "clients = {specs:?}: \"*\" already names every host; write it alone, or \
                     the addresses and prefixes without it"
                ));
            }
            return Ok(Self::Everyone);
        }
        specs
            .iter()
            .map(|spec| Prefix::parse(spec))
            .collect::<Result<Vec<_>, _>>()
            .map(Self::Listed)
    }
}

impl From<ClientList> for Vec<String> {
    fn from(list: ClientList) -> Self {
        list.specs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(specs: &[&str]) -> Result<ClientList, String> {
        ClientList::try_from(specs.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    fn names(specs: &[&str], address: &str) -> bool {
        list(specs).unwrap().names(address.parse().unwrap())
    }

    #[test]
    fn a_prefix_names_its_addresses_to_the_last_bit_at_both_ends() {
        // /24: the first and last addresses of the network, and the two
        // beside it.
        assert!(names(&["192.0.2.0/24"], "192.0.2.0"));
        assert!(names(&["192.0.2.0/24"], "192.0.2.255"));
        assert!(!names(&["192.0.2.0/24"], "192.0.1.255"));
        assert!(!names(&["192.0.2.0/24"], "192.0.3.0"));
        // An odd length: /23 holds .2.x and .3.x, not .4.0 nor .1.255.
        assert!(names(&["192.0.2.0/23"], "192.0.3.255"));
        assert!(!names(&["192.0.2.0/23"], "192.0.4.0"));
        assert!(!names(&["192.0.2.0/23"], "192.0.1.255"));
        // IPv6, the same at a bit inside a word.
        assert!(names(&["2001:db8::/33"], "2001:db8:7fff::1"));
        assert!(!names(&["2001:db8::/33"], "2001:db8:8000::"));
        assert!(!names(&["2001:db8::/33"], "2001:db7:ffff::"));
    }

    #[test]
    fn whole_lengths_name_one_host_and_zero_lengths_one_family() {
        assert!(names(&["192.0.2.7/32"], "192.0.2.7"));
        assert!(!names(&["192.0.2.7/32"], "192.0.2.6"));
        assert!(!names(&["192.0.2.7"], "192.0.2.8"));
        assert!(names(&["2001:db8::7/128"], "2001:db8::7"));
        assert!(!names(&["2001:db8::7"], "2001:db8::6"));
        assert!(names(&["0.0.0.0/0"], "203.0.113.9"));
        assert!(!names(&["0.0.0.0/0"], "2001:db8::1"));
        assert!(names(&["::/0"], "2001:db8::1"));
        assert!(!names(&["::/0"], "203.0.113.9"));
        assert!(names(&["*"], "2001:db8::1"));
        assert!(names(&["*"], "203.0.113.9"));
    }

    #[test]
    fn an_ipv4_mapped_address_is_its_ipv4_address() {
        // The caller as a dual-stack listener reports it.
        assert!(names(&["192.0.2.0/24"], "::ffff:192.0.2.7"));
        assert!(!names(&["192.0.2.0/24"], "::ffff:192.0.3.7"));
        // A mapped spec is the IPv4 one.
        assert_eq!(list(&["::ffff:192.0.2.0/120"]), list(&["192.0.2.0/24"]));
        assert_eq!(list(&["::ffff:192.0.2.7"]), list(&["192.0.2.7"]));
        assert!(list(&["::ffff:0.0.0.0/95"]).is_err());
        let client = Client::new("::ffff:192.0.2.7".parse().unwrap(), 700);
        assert_eq!(client.address(), "192.0.2.7".parse::<IpAddr>().unwrap());
        // Said as a socket address, the IPv4 one folded, IPv6 bracketed.
        assert_eq!(client.to_string(), "192.0.2.7:700");
        let v6 = Client::new("2001:db8::7".parse().unwrap(), 2049);
        assert_eq!(v6.to_string(), "[2001:db8::7]:2049");
    }

    #[test]
    fn every_bad_list_is_refused_with_its_own_reason() {
        let refused = |specs: &[&str], words: &str| {
            let error = list(specs).unwrap_err();
            assert!(error.contains(words), "{specs:?}: {error}");
        };
        refused(&[], "names no host");
        refused(&["*", "10.0.0.0/8"], "already names every host");
        refused(&["nfs-client.example"], "host names are not taken");
        refused(&["10.0.0.0/255.0.0.0"], "number of bits");
        refused(&["10.0.0.0/33"], "too long for an IPv4");
        refused(&["fd00::/129"], "too long for an IPv6");
        refused(&["[fd00::1]"], "not an address");
        refused(
            &["10.0.0.7/8"],
            "write \"10.0.0.0/8\" for the network, or \"10.0.0.7\" for the one host",
        );
        refused(&["fd00::1/8"], "\"fd00::/8\"");
    }

    #[test]
    fn a_list_is_written_back_as_its_specs() {
        let specs = ["192.0.2.7", "10.0.0.0/8", "fd00::/8", "2001:db8::7"];
        assert_eq!(list(&specs).unwrap().specs(), specs);
        assert_eq!(list(&["*"]).unwrap().specs(), ["*"]);
        assert_eq!(list(&["192.0.2.7/32"]).unwrap().specs(), ["192.0.2.7"]);
    }

    #[test]
    fn the_list_is_asked_before_the_port_and_1024_is_not_reserved() {
        let access = Access {
            clients: list(&["192.0.2.0/24"]).unwrap(),
            insecure_ports: false,
        };
        let at = |address: &str, port| Client::new(address.parse().unwrap(), port);
        assert_eq!(access.admits(at("192.0.2.7", 1023)), Ok(()));
        assert_eq!(access.admits(at("192.0.2.7", 0)), Ok(()));
        assert_eq!(
            access.admits(at("192.0.2.7", 1024)),
            Err(Refusal::PortNotReserved)
        );
        assert_eq!(
            access.admits(at("198.51.100.7", 40000)),
            Err(Refusal::NotListed)
        );
        let insecure = Access {
            insecure_ports: true,
            ..access
        };
        assert_eq!(insecure.admits(at("192.0.2.7", 40000)), Ok(()));
        assert_eq!(
            insecure.admits(at("198.51.100.7", 700)),
            Err(Refusal::NotListed)
        );
        assert_eq!(
            Access {
                clients: ClientList::Everyone,
                insecure_ports: false
            }
            .admits(Client::IN_PROCESS),
            Ok(())
        );
    }
}
