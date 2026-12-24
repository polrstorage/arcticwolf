//! The edge between NLM's types and the lock books': an `nlm4_lock` made
//! into the books' client, owner and range, and what the books name in
//! the way made back into an `nlm4_holder`.
//!
//! Everything here is a pure function of its arguments: no backend, no
//! books, no clock. What it refuses is answered with an NLM status by the
//! caller, never at the RPC level (`super`, "No RPC-level refusal").
//!
//! - **The range.** `l_offset` and `l_len` as nfsd's lockd takes them
//!   (fs/lockd/svc4proc.c, `nlm4svc_retrieve_args`, v6.12 and v7.0): an
//!   offset past `OFFSET_MAX` (`i64::MAX`), or a length whose last byte
//!   would be past it, is NLM4_FBIG; a length of 0 is "to the end of the
//!   file" (XNFS chapter 10, `l_len`; fs/lockd/xdr4.c,
//!   `nlm4svc_set_file_lock_range`). A range whose last byte is
//!   `OFFSET_MAX` is "to the end" too: no byte after it can be locked,
//!   and Linux keeps both as one `fl_end == OFFSET_MAX`, which it answers
//!   in a holder as length 0 (xdr4.c, `svcxdr_encode_holder`). So an
//!   UNLOCK or a TEST of either form meets a lock of the other.
//! - **The client.** The address the call came from with `caller_name`
//!   (design 4.2: several hosts behind one address differ by name; cloned
//!   hosts with one name differ by address). The port is left out: a
//!   Linux client's lockd calls from a reserved port it picks again for
//!   each connection (design 1.3, measured: 731, 906, 898).
//! - **The owner.** `svid` and `oh` together, the strictest reading
//!   (design 4.2); Linux sends both from one counter
//!   (fs/lockd/clntproc.c, `nlmclnt_setlockargs`: `oh` is
//!   "<svid>@<nodename>"). nfsd's lockd goes by `svid` alone within a
//!   host (`nlmsvc_locks_init_private`), Ganesha by both
//!   (`nlm_process_parameters`).
//! - **Back.** A lock of one of the books' NLM owners is answered with its
//!   `svid` and `oh`; one the books cannot name (a foreign holder, or an
//!   owner of another front end) with `svid` 0 and an empty `oh`, as nfsd
//!   answers a lock held by a process on the server: it sends no `oh`
//!   ("don't return OH info") and the holder's pid as `svid`
//!   (fs/lockd/svclock.c, `nlmsvc_testlock`), where this server has no
//!   process to name.

use std::net::IpAddr;

use crate::fsal::FileHandle;
use crate::fsal::locks::{Mode, Range};
use crate::fsal::name::Escaped;
use crate::locks::offers::Ticket;
use crate::locks::{ClientName, Conflict, Contact, Front, Owner};
use crate::protocol::v3::nlm::{netobj, nlm4_holder, nlm4_lock};
use crate::rpc::peer::Peer;

use super::arbiter::NotGranted;

/// The last byte a lock may cover: Linux's `OFFSET_MAX`, `i64::MAX`
/// (include/linux/fs.h), past which lockd answers NLM4_FBIG.
pub const LAST_BYTE: u64 = i64::MAX as u64;

/// The range `length` bytes from `offset` name, a length of 0 being "to
/// the end of the file"; NLM4_FBIG ([`NotGranted::TooBig`]) when the
/// offset, or the last byte, is past [`LAST_BYTE`]. A range that ends at
/// [`LAST_BYTE`] is "to the end" (the module's doc).
pub fn range(offset: u64, length: u64) -> Result<Range, NotGranted> {
    let room = LAST_BYTE.checked_sub(offset).ok_or(NotGranted::TooBig)?;
    let last = match length.checked_sub(1) {
        None => return Ok(Range::from_offset(offset, 0)),
        Some(more) if more > room => return Err(NotGranted::TooBig),
        Some(more) => offset.saturating_add(more),
    };
    Ok(if last == LAST_BYTE {
        Range::from_offset(offset, 0)
    } else {
        Range::from_offset(offset, length)
    })
}

/// The mode of a lock asked `exclusive` or not.
pub fn mode(exclusive: bool) -> Mode {
    if exclusive {
        Mode::Exclusive
    } else {
        Mode::Shared
    }
}

/// The bytes of an NLM client: the address family (4 or 6), the address
/// (4 or 16 bytes, so the family says where it ends), then `caller_name`.
/// An IPv4 address a dual-stack socket gives as IPv6 (`::ffff:a.b.c.d`)
/// is the IPv4 one, so one host is one client whichever socket it came
/// through.
fn client_bytes(peer: IpAddr, caller_name: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(17 + caller_name.len());
    address_bytes(peer, &mut bytes);
    bytes.extend_from_slice(caller_name);
    bytes
}

/// The bytes of an address: its family (4 or 6), then its 4 or 16 bytes.
fn address_bytes(address: IpAddr, bytes: &mut Vec<u8>) {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            bytes.push(4);
            bytes.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            bytes.push(6);
            bytes.extend_from_slice(&v6.octets());
        }
    }
}

/// The address `bytes` begin with ([`address_bytes`]), and what follows.
fn address_from(bytes: &[u8]) -> Option<(IpAddr, &[u8])> {
    match bytes.split_first()? {
        (4, rest) => {
            let (octets, after) = rest.split_first_chunk::<4>()?;
            Some((IpAddr::from(*octets), after))
        }
        (6, rest) => {
            let (octets, after) = rest.split_first_chunk::<16>()?;
            Some((IpAddr::from(*octets), after))
        }
        _ => None,
    }
}

/// The contact of a call from `peer`: the server address it reached
/// (`crate::locks::Contact`), five or seventeen bytes.
pub fn contact(peer: Peer) -> Contact {
    let mut bytes = Vec::with_capacity(17);
    address_bytes(peer.reached(), &mut bytes);
    // At most 17 bytes, under `MOST_CONTACT_BYTES`: never empty.
    Contact::new(&bytes).unwrap_or_else(Contact::empty)
}

/// The server address a contact names; `None` for bytes that are not an
/// NLM contact.
pub fn reached_of(contact: &Contact) -> Option<IpAddr> {
    match address_from(contact.bytes())? {
        (address, []) => Some(address),
        _ => None,
    }
}

/// What a GRANTED needs of a LOCK from `peer` beside its owner, range and
/// mode: the server address the call reached, and the file handle as the
/// client sent it. The Linux client matches a GRANTED by these and the
/// lock's `svid`, first and last byte (fs/lockd/clntlock.c,
/// `nlmclnt_grant`), which [`holder`] gives back.
pub fn ticket(peer: Peer, handle: &FileHandle) -> Ticket {
    let mut bytes = Vec::with_capacity(17 + handle.len());
    address_bytes(peer.reached(), &mut bytes);
    bytes.extend_from_slice(handle);
    // At most 17 bytes and a handle of this server's (`NFS3_FHSIZE`, 64),
    // which the call was let through with: never empty.
    Ticket::new(&bytes).unwrap_or_else(Ticket::empty)
}

/// The server address and the file handle of an NLM ticket.
pub fn from_ticket(ticket: &Ticket) -> Option<(IpAddr, FileHandle)> {
    address_from(ticket.bytes()).map(|(address, handle)| (address, handle.to_vec()))
}

/// The address an NLM client called from, out of its name; `None` for a
/// client of another front end, or bytes that are not an NLM client's.
pub fn address_of(client: &ClientName) -> Option<IpAddr> {
    address_and_name(client).map(|(address, _)| address)
}

/// The address and the `caller_name` of an NLM client; `None` as
/// [`address_of`].
pub fn address_and_name(client: &ClientName) -> Option<(IpAddr, &[u8])> {
    if client.front() != Front::Nlm {
        return None;
    }
    address_from(client.bytes())
}

/// How an operator is shown an NLM client and names it back
/// (`arcticwolfctl locks`): `<address>/<caller_name>`, both, since two
/// hosts may share either. The name is the client's to choose, and the
/// operator pastes it into a shell: every byte of it but an ASCII letter
/// or digit, `.`, `_` and `-` is written `%NN`, so that it is one word
/// which no shell reads anything in, and two names never look the same.
/// [`from_operator`] reads it back. `None` as [`address_of`].
pub fn for_operator(client: &ClientName) -> Option<String> {
    let (address, name) = address_and_name(client)?;
    let mut shown = format!("{address}/");
    for byte in name {
        if byte.is_ascii_alphanumeric() || b"._-".contains(byte) {
            shown.push(char::from(*byte));
        } else {
            shown.push_str(&format!("%{byte:02X}"));
        }
    }
    Some(shown)
}

/// The client `named` as [`for_operator`] writes one; `None` for anything
/// that names none.
pub fn from_operator(named: &str) -> Option<ClientName> {
    let (address, name) = named.split_once('/')?;
    let mut bytes = Vec::with_capacity(name.len());
    let mut rest = name.as_bytes().iter();
    while let Some(byte) = rest.next() {
        bytes.push(if *byte == b'%' {
            let mut digit = || char::from(*rest.next()?).to_digit(16);
            u8::try_from(digit()? * 16 + digit()?).ok()?
        } else {
            *byte
        });
    }
    client(address.parse().ok()?, &bytes)
}

/// The bytes of an NLM owner: `svid`, four bytes big-endian, then `oh`.
/// The `svid` being of a fixed length, two pairs never give the same
/// bytes, and the pair is read back from them ([`holder`]).
fn owner_bytes(svid: i32, oh: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4 + oh.len());
    bytes.extend_from_slice(&svid.to_be_bytes());
    bytes.extend_from_slice(oh);
    bytes
}

/// The client at `peer` that gives its name as `name`: in a LOCK its
/// `caller_name`, in a notice that it restarted (`crate::nsm::notify`) and
/// in a FREE_ALL the same name, a Linux host's `uname -n` (measured, the
/// first two). `None` for a name the books refuse as too long.
pub fn client(peer: IpAddr, name: &[u8]) -> Option<ClientName> {
    ClientName::new(Front::Nlm, &client_bytes(peer, name))
}

/// The client and the owner of `lock`, sent from `peer`. NLM4_DENIED_NOLOCKS
/// ([`NotGranted::NoLocks`]) when the books refuse their bytes as too
/// long (`crate::locks::MOST_NAME_BYTES`): a `caller_name` near NLM's
/// limit of 1024 bytes with the address before it, or an `oh` of more
/// than 1020. No Linux client sends either (a host name of at most 64
/// bytes, an `oh` of "<svid>@<host name>"); nfsd answers a host it cannot
/// make the same way (svc4proc.c, `nlm4svc_retrieve_args`: `no_locks`).
pub fn owner(peer: IpAddr, lock: &nlm4_lock) -> Result<Owner, NotGranted> {
    let client = client(peer, &lock.caller_name.0).ok_or(NotGranted::NoLocks)?;
    Owner::new(client, &owner_bytes(lock.svid, &lock.oh.0)).ok_or(NotGranted::NoLocks)
}

/// What TEST answers for `conflict` (the module's doc, "Back").
pub fn holder(conflict: &Conflict) -> nlm4_holder {
    let (svid, oh, range, mode) = match conflict {
        Conflict::Ours(owner, range, mode) => {
            let (svid, oh) = svid_and_oh(owner).unwrap_or((0, Vec::new()));
            (svid, oh, *range, *mode)
        }
        Conflict::Foreign(range, mode) => (0, Vec::new(), *range, *mode),
    };
    let l_len = if range.to_end() {
        0
    } else {
        range.end().saturating_sub(range.start()).saturating_add(1)
    };
    nlm4_holder {
        exclusive: mode == Mode::Exclusive,
        svid,
        oh: netobj(oh),
        l_offset: range.start(),
        l_len,
    }
}

/// How the log names `client` ([`crate::locks::records::Namer`]): an NLM
/// client as "NLM client <address> <caller_name>", the name escaped as
/// this tree's logs show a client's bytes ([`Escaped`]: a newline in a
/// `caller_name` does not start a second line, and what is not UTF-8 in
/// it is written byte by byte); a client of another front end, or bytes
/// that are not an NLM client's, by its bytes, escaped alike.
pub fn shown(client: &ClientName) -> String {
    let bytes = client.bytes();
    let address = match client.front() {
        Front::Nlm => address_from(bytes),
        Front::Nfs4 => None,
    };
    match address {
        Some((address, name)) => format!("NLM client {address} {}", Escaped(name)),
        None => format!("{:?} client {}", client.front(), Escaped(bytes)),
    }
}

/// The `svid` of an NLM owner.
pub fn svid(owner: &Owner) -> Option<i32> {
    svid_and_oh(owner).map(|(svid, _)| svid)
}

/// The `svid` and `oh` an NLM owner was made of; `None` for an owner of
/// another front end.
fn svid_and_oh(owner: &Owner) -> Option<(i32, Vec<u8>)> {
    if owner.client().front() != Front::Nlm {
        return None;
    }
    let bytes = owner.bytes();
    let svid = bytes.get(..4)?.try_into().ok().map(i32::from_be_bytes)?;
    Some((svid, bytes.get(4..)?.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locks::MOST_NAME_BYTES;
    use crate::protocol::v3::nlm::lm_name;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 64, 7));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 64, 8));

    /// A lock as the Linux client sends one (design 1.3): `caller_name`
    /// the host name, `oh` "<svid>@<host name>".
    fn sent(host: &str, svid: i32, offset: u64, length: u64) -> nlm4_lock {
        nlm4_lock {
            caller_name: lm_name(host.as_bytes().to_vec()),
            fh: netobj(vec![1; 36]),
            oh: netobj(format!("{svid}@{host}").into_bytes()),
            svid,
            l_offset: offset,
            l_len: length,
        }
    }

    fn whole(start: u64, end: u64) -> Range {
        Range::new(start, end).unwrap()
    }

    /// The log names an NLM client by its address and its `caller_name`,
    /// escaped: a newline or a quote in the name stays on one line.
    #[test]
    fn a_client_is_shown_on_one_line() {
        let lock = sent("host\nInjected: line \"x\"", 1, 0, 0);
        let owner = owner(A, &lock).unwrap();
        let line = shown(owner.client());
        assert_eq!(
            line,
            "NLM client 192.168.64.7 \"host\\nInjected: line \\\"x\\\"\""
        );
        assert!(!line.contains('\n'));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(shown(owner_named(v6, "h").client()), "NLM client ::1 \"h\"");
        let other = ClientName::new(Front::Nfs4, b"id\n").unwrap();
        assert_eq!(shown(&other), "Nfs4 client \"id\\n\"");
    }

    /// An operator names a client back by what it was shown, whatever
    /// bytes the client chose, and none of them is one a shell reads.
    #[test]
    fn an_operator_names_a_client_by_what_it_was_shown() {
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let shown = |at, name: &[u8]| for_operator(&client(at, name).unwrap()).unwrap();
        assert_eq!(shown(A, b"node-1.x_y"), "192.168.64.7/node-1.x_y");
        assert_eq!(
            shown(v6, b"$(a b)/%\n\xff"),
            "::1/%24%28a%20b%29%2F%25%0A%FF"
        );
        assert_eq!(shown(A, b""), "192.168.64.7/");
        let every: Vec<u8> = (0..=255).collect();
        for (at, name) in [(A, &every[..]), (v6, b"h"), (A, b"")] {
            let client = client(at, name).unwrap();
            assert_eq!(from_operator(&for_operator(&client).unwrap()), Some(client));
        }
        for wrong in ["", "h", "h/h", "192.168.64.7", "::1/%", "::1/%4", "::1/%+1"] {
            assert_eq!(from_operator(wrong), None, "{wrong}");
        }
        let long = format!("::1/{}", "a".repeat(MOST_NAME_BYTES));
        assert_eq!(from_operator(&long), None);
        let other = ClientName::new(Front::Nfs4, b"id").unwrap();
        assert_eq!(for_operator(&other), None);
    }

    fn owner_named(peer: IpAddr, host: &str) -> Owner {
        owner(peer, &sent(host, 1, 0, 0)).unwrap()
    }

    /// A length of 0 runs to the end of the file, from any offset: it is
    /// not an empty range, nor one byte.
    #[test]
    fn a_length_of_zero_runs_to_the_end_of_the_file() {
        assert_eq!(range(0, 0), Ok(Range::WHOLE));
        assert_eq!(range(10, 0), Ok(whole(10, u64::MAX)));
        assert_eq!(range(LAST_BYTE, 0), Ok(whole(LAST_BYTE, u64::MAX)));
        assert!(range(10, 0).unwrap().to_end());
    }

    /// Any other length ends at the byte before offset + length.
    #[test]
    fn a_length_ends_at_the_byte_before_offset_plus_length() {
        assert_eq!(range(0, 1), Ok(whole(0, 0)));
        assert_eq!(range(10, 5), Ok(whole(10, 14)));
        assert_eq!(
            range(LAST_BYTE - 1, 1),
            Ok(whole(LAST_BYTE - 1, LAST_BYTE - 1))
        );
    }

    /// A range whose last byte is Linux's `OFFSET_MAX` is the range to
    /// the end, as Linux keeps it: from offset 0, length 2^63 is the whole
    /// file, and one byte at `OFFSET_MAX` runs to the end.
    #[test]
    fn a_range_that_ends_at_the_last_byte_runs_to_the_end() {
        assert_eq!(range(0, LAST_BYTE + 1), Ok(Range::WHOLE));
        assert_eq!(range(5, LAST_BYTE - 4), Ok(whole(5, u64::MAX)));
        assert_eq!(range(LAST_BYTE, 1), Ok(whole(LAST_BYTE, u64::MAX)));
        assert_eq!(range(0, LAST_BYTE), Ok(whole(0, LAST_BYTE - 1)));
    }

    /// An offset past `OFFSET_MAX`, or a last byte past it, is NLM4_FBIG,
    /// at the first byte too many and at the largest numbers, as
    /// `nlm4svc_retrieve_args` answers them.
    #[test]
    fn past_the_last_byte_is_too_big() {
        let too_big = Err(NotGranted::TooBig);
        assert_eq!(range(LAST_BYTE + 1, 0), too_big);
        assert_eq!(range(LAST_BYTE + 1, 1), too_big);
        assert_eq!(range(u64::MAX, 0), too_big);
        assert_eq!(range(0, LAST_BYTE + 2), too_big);
        assert_eq!(range(1, LAST_BYTE + 1), too_big);
        assert_eq!(range(LAST_BYTE, 2), too_big);
        assert_eq!(range(5, u64::MAX), too_big);
        assert_eq!(
            NotGranted::TooBig.status(),
            crate::protocol::v3::nlm::nlm4_stats::NLM4_FBIG
        );
    }

    #[test]
    fn exclusive_is_exclusive_and_the_rest_is_shared() {
        assert_eq!(mode(true), Mode::Exclusive);
        assert_eq!(mode(false), Mode::Shared);
    }

    /// One owner is one `svid` and `oh` of one host name at one address:
    /// the same lock sent again is the same owner, and a change of any of
    /// the four is another.
    #[test]
    fn an_owner_is_its_svid_and_oh_of_its_name_at_its_address() {
        let one = owner(A, &sent("client-a", 0, 0, 0)).unwrap();
        assert_eq!(owner(A, &sent("client-a", 0, 5, 9)).unwrap(), one);
        let mut other_svid = sent("client-a", 0, 0, 0);
        other_svid.svid = 1;
        let mut other_oh = sent("client-a", 0, 0, 0);
        other_oh.oh = netobj(b"1@client-a".to_vec());
        let others = [
            owner(A, &other_svid).unwrap(),
            owner(A, &other_oh).unwrap(),
            owner(A, &sent("client-b", 0, 0, 0)).unwrap(),
            owner(B, &sent("client-a", 0, 0, 0)).unwrap(),
        ];
        for other in &others {
            assert_ne!(*other, one);
            assert_ne!(other.token(), one.token());
        }
        assert_ne!(others[2].client(), one.client());
        assert_ne!(others[3].client(), one.client());
        assert_eq!(others[0].client(), one.client());
    }

    /// Two different (`svid`, `oh`) pairs never give the same bytes, where
    /// the bytes of one run into the other's: an `svid` whose last byte
    /// is a byte of the other's `oh`.
    #[test]
    fn two_pairs_never_give_the_same_owner() {
        let pairs = [
            (0x0000_0001, b"2".to_vec()),
            (0x0000_0102, Vec::new()),
            (0x0001_0203, b"".to_vec()),
            (0x0000_0001, b"\x02".to_vec()),
            (1, b"1@a".to_vec()),
            (-1, Vec::new()),
        ];
        for (i, (svid, oh)) in pairs.iter().enumerate() {
            for (j, (other_svid, other_oh)) in pairs.iter().enumerate() {
                let same = owner_bytes(*svid, oh) == owner_bytes(*other_svid, other_oh);
                assert_eq!(same, i == j, "{i} {j}");
            }
        }
        assert_eq!(owner_bytes(1, b"x"), [0, 0, 0, 1, b'x']);
    }

    /// The address and the name never run into each other: the family
    /// says how long the address is. The port is not part of it, and an
    /// IPv4 address seen through an IPv6 socket is the IPv4 one.
    #[test]
    fn a_client_is_its_address_and_its_name() {
        assert_eq!(client_bytes(A, b"h"), [4, 192, 168, 64, 7, b'h']);
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 64, 7).to_ipv6_mapped());
        assert_eq!(client_bytes(mapped, b"h"), client_bytes(A, b"h"));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let v6_bytes = client_bytes(v6, b"");
        assert_eq!(v6_bytes.len(), 17);
        assert_eq!(v6_bytes.first(), Some(&6));
        // Four bytes of an address and a name that begins like the rest
        // of a longer one are still two clients.
        assert_ne!(client_bytes(A, &[0; 12]), client_bytes(v6, b""));
    }

    /// A name or an owner the books cannot hold is "no locks available",
    /// which a Linux client turns into ENOLCK: the longest names an NLM
    /// call can carry are refused, the longest the books hold are not.
    #[test]
    fn names_too_long_for_the_books_are_no_locks() {
        // The address takes five bytes of the client's, and the `oh` is
        // kept short so that only the name is long.
        let named = |name: String| {
            let mut lock = sent(&name, 0, 0, 0);
            lock.oh = netobj(b"0@x".to_vec());
            owner(A, &lock)
        };
        assert!(named("n".repeat(MOST_NAME_BYTES - 5)).is_ok());
        let too_long = named("n".repeat(MOST_NAME_BYTES - 4));
        assert_eq!(too_long, Err(NotGranted::NoLocks));
        let mut long_oh = sent("h", 0, 0, 0);
        long_oh.oh = netobj(vec![7; MOST_NAME_BYTES - 4]);
        assert!(owner(A, &long_oh).is_ok());
        long_oh.oh = netobj(vec![7; MOST_NAME_BYTES - 3]);
        assert_eq!(owner(A, &long_oh), Err(NotGranted::NoLocks));
        assert_eq!(
            NotGranted::NoLocks.status(),
            crate::protocol::v3::nlm::nlm4_stats::NLM4_DENIED_NOLOCKS
        );
    }

    /// A conflict with one of the books' NLM owners is answered with that
    /// owner's `svid` and `oh`, its mode and its range, field by field.
    #[test]
    fn a_holder_of_ours_is_answered_with_its_svid_and_oh() {
        let holder_owner = owner(B, &sent("client-b", 7, 0, 0)).unwrap();
        let ours = Conflict::Ours(holder_owner.clone(), whole(100, 199), Mode::Exclusive);
        assert_eq!(
            holder(&ours),
            nlm4_holder {
                exclusive: true,
                svid: 7,
                oh: netobj(b"7@client-b".to_vec()),
                l_offset: 100,
                l_len: 100,
            }
        );
        let shared = Conflict::Ours(holder_owner, whole(0, 0), Mode::Shared);
        let answered = holder(&shared);
        assert!(!answered.exclusive);
        assert_eq!((answered.l_offset, answered.l_len), (0, 1));
    }

    /// A range to the end of the file is answered as length 0, whatever
    /// its first byte; a negative `svid` comes back as it went.
    #[test]
    fn a_holder_to_the_end_is_answered_with_length_zero() {
        let mut lock = sent("client-b", -2, 0, 0);
        lock.oh = netobj(Vec::new());
        let holder_owner = owner(B, &lock).unwrap();
        let to_end = Conflict::Ours(holder_owner, range(40, 0).unwrap(), Mode::Shared);
        let answered = holder(&to_end);
        assert_eq!((answered.svid, answered.oh.0.len()), (-2, 0));
        assert_eq!((answered.l_offset, answered.l_len), (40, 0));
        let whole_file = Conflict::Foreign(range(0, LAST_BYTE + 1).unwrap(), Mode::Shared);
        assert_eq!(holder(&whole_file).l_len, 0);
    }

    /// A holder the books cannot name is answered as nfsd answers a lock
    /// a process on the server holds: no `oh`, and `svid` 0 where nfsd
    /// gives that process's pid. So is an owner of another front end,
    /// whose bytes are not an `svid` and an `oh`.
    #[test]
    fn a_holder_nobody_can_name_has_no_svid_and_no_oh() {
        let foreign = Conflict::Foreign(whole(3, 4), Mode::Exclusive);
        assert_eq!(
            holder(&foreign),
            nlm4_holder {
                exclusive: true,
                svid: 0,
                oh: netobj(Vec::new()),
                l_offset: 3,
                l_len: 2,
            }
        );
        let nfs4 = ClientName::new(Front::Nfs4, b"client-id").unwrap();
        let nfs4 = Owner::new(nfs4, &owner_bytes(9, b"9@x")).unwrap();
        let answered = holder(&Conflict::Ours(nfs4, whole(3, 4), Mode::Exclusive));
        assert_eq!(answered, holder(&foreign));
    }

    /// What a GRANTED is to carry comes back from the books as the LOCK
    /// had it, read as a Linux client reads it: `svid` and `oh`, the first
    /// and the last byte (a length of 0, or a last byte at `OFFSET_MAX`,
    /// being the same "to the end"), and from the ticket the handle and
    /// the server's address, of either family.
    #[test]
    fn what_a_grant_carries_is_as_the_lock_came() {
        // fs/lockd/xdr4.c, `nlm4svc_set_file_lock_range`.
        let last_byte = |offset: u64, length: u64| match length {
            0 => LAST_BYTE,
            _ => (offset + length - 1).min(LAST_BYTE),
        };
        let asked = [
            (0, 0),
            (7, 0),
            (0, 1),
            (9, 91),
            (0, LAST_BYTE + 1),
            (5, LAST_BYTE - 4),
        ];
        for (offset, length) in asked {
            let lock = sent("client-a", 12, offset, length);
            let made = owner(A, &lock).unwrap();
            let range = range(offset, length).unwrap();
            let carried = holder(&Conflict::Ours(made, range, mode(true)));
            assert_eq!((carried.svid, carried.oh), (lock.svid, lock.oh));
            assert_eq!(carried.l_offset, offset);
            let last = last_byte(carried.l_offset, carried.l_len);
            assert_eq!(last, last_byte(offset, length), "{offset} {length}");
        }
        let from = std::net::SocketAddr::new(B, 801);
        for server in [A, IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let handle = vec![7; 64];
            let made = ticket(Peer::new(from).reached_at(server), &handle);
            assert_eq!(from_ticket(&made), Some((server, handle)));
        }
        assert_eq!(from_ticket(&Ticket::empty()), None);
    }

    /// The edge and back again: what a lock is made into is what TEST
    /// shows of it, for locks as Linux sends them.
    #[test]
    fn a_lock_made_into_the_books_is_answered_as_it_was_sent() {
        for (offset, length) in [(0, 0), (0, 1), (17, 4096), (LAST_BYTE, 0), (5, 1 << 40)] {
            let lock = sent("client-a", 3, offset, length);
            let made = owner(A, &lock).unwrap();
            let range = range(offset, length).unwrap();
            let answered = holder(&Conflict::Ours(made, range, mode(true)));
            assert_eq!(answered.svid, lock.svid);
            assert_eq!(answered.oh, lock.oh);
            assert_eq!((answered.l_offset, answered.l_len), (offset, length));
            assert!(answered.exclusive);
        }
    }
}
