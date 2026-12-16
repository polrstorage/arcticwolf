//! `filename3` (RFC 1813 section 2.5), the name of an entry a request
//! gives: written by hand, and put by build.rs in place of the type
//! xdrgen generates from `xdr/v3/nfs.x`, which is a `Vec<u8>` of any
//! length anyone can make.
//!
//! A name holds at most [`MAX_NAME`] bytes, 255, or says that the one the
//! request gave was longer and how long it claimed to be. Its bytes are
//! whatever the client sent: `filename3` is an `opaque` in `nfs.x`, the
//! same bytes on the wire as the RFC's `string` (RFC 4506 sections 4.10
//! and 4.11), so a name that is not UTF-8 is a name, as nfsd's
//! `svcxdr_decode_filename3` takes it (fs/nfsd/nfs3xdr.c, which looks at
//! no byte but NUL and `/`). Its decoder is
//! the only way to make one outside the tests: a longer name is read past
//! and kept nowhere, so a name of a whole record costs nothing beside the
//! record, and no handler can be given its bytes. The one way to the bytes
//! of a name is [`filename3::name`], whose `Err` the procedure answers
//! NFS3ERR_NAMETOOLONG (`crate::nfs::error::entry_name` and
//! `lookup_name`, which every procedure that takes a name asks before it
//! looks at the handle, the export or the caller's permission; checks of
//! its other arguments keep their place). Its `Display`, for the log, is
//! the name quoted and escaped, never the name itself.
//!
//! RFC 1813 gives `filename3` no maximum, and NFS3ERR_NAMETOOLONG to
//! every procedure that takes one (section 3.2, item 4: with PATHCONF's
//! `no_trunc` TRUE, which this server reports, an operation on a name too
//! long "will fail with the error, NFS3ERR_NAMETOOLONG"). 255 bytes is
//! the most a name of Linux holds (`NAME_MAX`), the most ext4, XFS and
//! btrfs take, and what nfsd allows: its decoder refuses a name of more
//! than `NFS3_MAXNAMLEN`, 255, before it looks at the bytes, as it refuses
//! an empty name or one with a `/` or a NUL, and the request is answered
//! GARBAGE_ARGS (fs/nfsd/nfs3xdr.c, `svcxdr_decode_filename3`, v6.12:
//! `size == 0 || size > NFS3_MAXNAMLEN`). Here the RFC's status is taken,
//! as for the other names nfsd refuses while decoding: a client is told
//! what is wrong with the name, which it shows its user as
//! `ENAMETOOLONG`, where GARBAGE_ARGS fails the call as an I/O error
//! after two retries (`rpc::GarbageArgs`). It is the answer a client got
//! before the bound, from the filesystem. PATHCONF tells a client the
//! same bound (`crate::nfs::pathconf`).
//!
//! What a name over the bound still has to be: there, whole, padding
//! included, and followed by the rest of the arguments, which are decoded
//! as before. Arguments cut short or malformed anywhere, the long name
//! included, are GARBAGE_ARGS, as before. Its bytes are not looked at:
//! a long name that is no UTF-8 or holds a `/` or a NUL is answered
//! NFS3ERR_NAMETOOLONG, the length first, as nfsd tells it first.
//!
//! NFSv4: `component4` (RFC 7530 section 3.2, a `utf8str_cs`) has no
//! maximum of its own either, and the same status, NFS4ERR_NAMETOOLONG,
//! which nfsd answers while decoding the operation, the length checked
//! after emptiness and before `.`, `..` and `/` (`check_filename`,
//! fs/nfsd/nfs4xdr.c, v6.12). There a decode failure of one operation is
//! that operation's status, not the COMPOUND's GARBAGE_ARGS, so the
//! shape carries over as it is: a name and its decoder that keep nothing
//! of a name too long and leave the status to the operation.

use std::fmt;

use xdr_codec::{Pack, Unpack};

use crate::fsal::name::Escaped;
use crate::limits::MAX_NAME;

/// The name of an entry a request gives: at most [`MAX_NAME`] bytes,
/// whatever they are, or how long a longer one claimed to be. See the
/// module.
#[expect(
    non_camel_case_types,
    reason = "the name xdr/v3/nfs.x gives it, which the generated types use"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct filename3(Sent);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Sent {
    /// At most [`MAX_NAME`] bytes.
    Name(Vec<u8>),
    /// Longer: the length it claimed. Its bytes were read past.
    TooLong(u32),
}

/// A name was longer than [`MAX_NAME`] bytes: the length it claimed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLong(pub u32);

impl filename3 {
    /// The name, or [`TooLong`] when the request's was longer than any
    /// name is.
    pub fn name(&self) -> Result<&[u8], TooLong> {
        match &self.0 {
            Sent::Name(name) => Ok(name),
            Sent::TooLong(claimed) => Err(TooLong(*claimed)),
        }
    }

    /// `name`, for a test to send. It has to be a name: at most
    /// [`MAX_NAME`] bytes. A longer one is sent by hand.
    #[cfg(test)]
    pub fn new(name: impl AsRef<[u8]>) -> Self {
        let name = name.as_ref();
        assert!(name.len() <= MAX_NAME, "a name of {} bytes", name.len());
        Self(Sent::Name(name.to_vec()))
    }
}

impl fmt::Display for filename3 {
    /// For the log: the name quoted and escaped as the FSAL writes a name
    /// ([`Escaped`]: what is UTF-8 as `{:?}` writes a `str`, every other
    /// byte as `\xNN`), or what a name too long claimed. Never the name
    /// itself, so that it cannot pass for one (a handler that took it
    /// would fail every test of an ordinary name), and never a client's
    /// control bytes or more than [`MAX_NAME`] bytes of what it sent.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Sent::Name(name) => Escaped(name).fmt(f),
            Sent::TooLong(claimed) => write!(f, "<a name of {claimed} bytes>"),
        }
    }
}

impl<In: xdr_codec::Read> Unpack<In> for filename3 {
    fn unpack(input: &mut In) -> xdr_codec::Result<(Self, usize)> {
        let (sent, read) = crate::protocol::xdr::unpack_opaque_or_length(input, MAX_NAME)?;
        let sent = match sent {
            Ok(name) => Sent::Name(name),
            Err(claimed) => Sent::TooLong(claimed),
        };
        Ok((Self(sent), read))
    }
}

impl<Out: xdr_codec::Write> Pack<Out> for filename3 {
    /// The name as XDR sends it. A name too long has no bytes to send:
    /// the error the generated encoder gives for a field over its
    /// maximum.
    fn pack(&self, out: &mut Out) -> xdr_codec::Result<usize> {
        match &self.0 {
            Sent::Name(name) => xdr_codec::pack_opaque_flex(name, Some(MAX_NAME), out),
            Sent::TooLong(_) => Err(xdr_codec::Error::invalidlen(MAX_NAME)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_allocations::largest_allocation_in;
    use std::io::Cursor;

    /// A name as XDR sends it: its length, its bytes, its padding, and a
    /// word after it, which is left where it is.
    fn wire(claimed: u32, bytes: &[u8]) -> Vec<u8> {
        let mut wire = claimed.to_be_bytes().to_vec();
        wire.extend_from_slice(bytes);
        wire.resize(wire.len().next_multiple_of(4), 0);
        wire.extend_from_slice(&[9, 9, 9, 9]);
        wire
    }

    fn decoded(wire: &[u8]) -> xdr_codec::Result<(filename3, usize)> {
        filename3::unpack(&mut Cursor::new(wire))
    }

    /// Up to 255 bytes a name is kept as it was sent, of every padding,
    /// and the empty one too (the procedure refuses that, NFS3ERR_ACCES);
    /// from 256 bytes it is a length, and its bytes and padding are read
    /// all the same: the decoder stops where the field does.
    #[test]
    fn a_name_is_kept_up_to_255_bytes_and_measured_beyond() {
        for length in [0, 1, 3, 4, 5, 254, 255] {
            let name = "n".repeat(length);
            let bytes = wire(length as u32, name.as_bytes());
            let (got, read) = decoded(&bytes).unwrap();
            assert_eq!(got.name(), Ok(name.as_bytes()), "{length}");
            assert_eq!(got.to_string(), format!("\"{name}\""));
            assert_eq!(read, bytes.len() - 4, "{length}");
            let mut packed = Vec::new();
            assert_eq!(got.pack(&mut packed).unwrap(), read);
            assert_eq!(packed, &bytes[..read], "{length}");
        }
        for length in [256u32, 257, 258, 259, 260, 1 << 20] {
            let bytes = wire(length, &vec![b'n'; length as usize]);
            let (got, read) = decoded(&bytes).unwrap();
            assert_eq!(got.name(), Err(TooLong(length)));
            assert_eq!(got.to_string(), format!("<a name of {length} bytes>"));
            assert_eq!(read, bytes.len() - 4, "{length}");
            assert!(got.pack(&mut Vec::new()).is_err(), "{length}");
        }
    }

    /// A name over the bound is not looked at: bytes that are no UTF-8,
    /// a `/` or a NUL make it no less too long. Within the bound, a name
    /// is its bytes, UTF-8 or not, every byte value of them, as nfsd's
    /// decoder takes it; what the procedure makes of a `/` or a NUL is
    /// the procedure's (`crate::nfs::error::entry_name`).
    #[test]
    fn a_name_too_long_is_too_long_whatever_its_bytes() {
        for byte in [0xFF, b'/', 0] {
            let bytes = wire(256, &[byte; 256]);
            assert_eq!(decoded(&bytes).unwrap().0.name(), Err(TooLong(256)));
        }
        let invalid: [&[u8]; 4] = [&[0xC3, 0x28], b"caf\xe9", b"\x83e\x83X\x83g", &[0xE9; 255]];
        for name in invalid {
            let bytes = wire(name.len() as u32, name);
            let (got, read) = decoded(&bytes).unwrap();
            assert_eq!(got.name(), Ok(name));
            let mut packed = Vec::new();
            assert_eq!(got.pack(&mut packed).unwrap(), read);
            assert_eq!(packed, &bytes[..read]);
        }
        for byte in 0..=u8::MAX {
            let (got, _) = decoded(&wire(1, &[byte])).unwrap();
            assert_eq!(got.name(), Ok(&[byte][..]), "{byte:#04x}");
        }
    }

    /// What the log shows of a name: quoted and escaped, a client's
    /// control bytes included, so never the text itself.
    #[test]
    fn a_name_is_shown_quoted_and_escaped() {
        let (got, _) = decoded(&wire(4, b"a\nb\x1b")).unwrap();
        assert_eq!(got.to_string(), r#""a\nb\u{1b}""#);
        assert_ne!(got.to_string().as_bytes(), got.name().unwrap());
        let (got, _) = decoded(&wire(5, b"\xe9\n\x1b\"\\")).unwrap();
        assert_eq!(got.to_string(), r#""\xe9\n\u{1b}\"\\""#);
    }

    /// A name that is not there whole, of any length, padding included,
    /// fails: so does a claim of 4 GiB in a request of a few bytes, and
    /// one of one byte more than the record holds.
    #[test]
    fn a_name_cut_short_fails_whatever_its_length() {
        for length in [5u32, 255, 256, 257, 1000] {
            let bytes = wire(length, &vec![b'n'; length as usize]);
            let whole = bytes.len() - 4;
            for cut in 0..whole {
                assert!(decoded(&bytes[..cut]).is_err(), "{length} cut at {cut}");
            }
        }
        assert!(decoded(&wire(u32::MAX, b"abcd")).is_err());
        let record = crate::limits::MAX_RECORD;
        let claimed = (record + 1) as u32;
        assert!(decoded(&wire(claimed, &vec![b'n'; record - 4])).is_err());
    }

    /// A name over the bound allocates nothing of its size, sent whole
    /// (1 MiB) or claimed and not sent (4 GiB); a name of the bound
    /// allocates its own bytes and little more.
    #[test]
    fn a_name_too_long_costs_nothing_of_its_size() {
        let long = wire(1 << 20, &vec![b'n'; 1 << 20]);
        let (got, largest) = largest_allocation_in(|| decoded(&long).map(|(name, _)| name));
        assert_eq!(got.unwrap().name(), Err(TooLong(1 << 20)));
        assert!(largest < 1024, "{largest} bytes for a name of 1 MiB");
        let claimed = wire(u32::MAX, b"abcd");
        let (got, largest) = largest_allocation_in(|| decoded(&claimed).is_err());
        assert!(got);
        assert!(largest < 1024, "{largest} bytes for a claim of 4 GiB");
        let longest = wire(255, &[b'n'; 255]);
        let (got, largest) = largest_allocation_in(|| decoded(&longest).map(|(name, _)| name));
        assert_eq!(got.unwrap().name().map(<[u8]>::len), Ok(255));
        assert!(largest < 1024, "{largest} bytes for a name of 255");
    }
}
