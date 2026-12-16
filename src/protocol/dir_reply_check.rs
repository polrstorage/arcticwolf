//! For the tests of the handlers: the reply of a READDIR or a READDIRPLUS, held
//! to the code generated from `xdr/v3/nfs.x`, and taken apart.
//!
//! `crate::nfs::dir_reply` writes these replies by hand; here each is
//! read by the generated decoder, whole, and what that read is written
//! again by the generated encoder, to the same bytes. A reply cut short
//! fails there (`super::xdr`). The few replies too long for the generated
//! decoder, which reads each entry inside the one before it, are read by
//! hand, as strictly ([`raw_names`]).
//!
//! It is here, with what else decodes XDR (`tests/test_architecture.rs`),
//! and is test code only.

use std::io::Cursor;

use xdr_codec::{Pack, Unpack};

use super::v3::nfs::{
    READDIR3resfail, READDIR3resok, READDIRPLUS3resfail, READDIRPLUS3resok, entry3, entryplus3,
    fattr3, nfsstat3, post_op_attr, post_op_fh3,
};
use super::v3::rpc::RpcMessage;

/// What follows the status in `reply`, the reply to `xid`, read as a
/// `T` by the generated decoder: all of it, and written again by the
/// generated encoder to the very bytes it was read from. With the
/// status.
fn held<T>(xid: u32, reply: &[u8]) -> (u32, T)
where
    T: for<'a> Unpack<Cursor<&'a [u8]>> + Pack<Vec<u8>>,
{
    let header = RpcMessage::create_success_reply_with_data(xid, bytes::BytesMut::new());
    let header = header.unwrap();
    assert_eq!(&reply[..header.len()], &header[..], "the RPC header");
    let body = &reply[header.len()..];
    let status = u32::from_be_bytes(body[..4].try_into().unwrap());
    let result = &body[4..];
    let mut bytes = Cursor::new(result);
    let (read, length) = T::unpack(&mut bytes).expect("the generated decoder reads it");
    assert_eq!(length, result.len(), "the generated decoder reads all");
    let mut written = Vec::new();
    read.pack(&mut written).unwrap();
    assert_eq!(written, result, "the generated encoder writes the same");
    (status, read)
}

/// The status of `reply`.
pub(crate) fn status(reply: &[u8]) -> u32 {
    u32::from_be_bytes(reply[24..28].try_into().unwrap())
}

/// The result of a READDIR that answered NFS3_OK.
pub(crate) fn readdir_ok(xid: u32, reply: &[u8]) -> READDIR3resok {
    let (status, result) = held::<READDIR3resok>(xid, reply);
    assert_eq!(status, nfsstat3::NFS3_OK as u32);
    result
}

/// The status of a READDIR that failed, and the attributes it sent.
pub(crate) fn readdir_failed(xid: u32, reply: &[u8]) -> (u32, post_op_attr) {
    let (status, result) = held::<READDIR3resfail>(xid, reply);
    assert_ne!(status, nfsstat3::NFS3_OK as u32);
    (status, result.dir_attributes)
}

/// The result of a READDIRPLUS that answered NFS3_OK.
pub(crate) fn readdirplus_ok(xid: u32, reply: &[u8]) -> READDIRPLUS3resok {
    let (status, result) = held::<READDIRPLUS3resok>(xid, reply);
    assert_eq!(status, nfsstat3::NFS3_OK as u32);
    result
}

/// The status of a READDIRPLUS that failed, and the attributes it
/// sent.
pub(crate) fn readdirplus_failed(xid: u32, reply: &[u8]) -> (u32, post_op_attr) {
    let (status, result) = held::<READDIRPLUS3resfail>(xid, reply);
    assert_ne!(status, nfsstat3::NFS3_OK as u32);
    (status, result.dir_attributes)
}

/// One entry of a READDIRPLUS's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Plus {
    pub fileid: u64,
    pub name: String,
    pub cookie: u64,
    pub attributes: Option<fattr3>,
    pub handle: Option<Vec<u8>>,
}

impl Plus {
    /// The bytes the entry has in a reply, as RFC 1813 3.3.17 has
    /// them, said again here.
    pub(crate) fn size(&self) -> usize {
        let name = 4 + 8 + (4 + self.name.len().next_multiple_of(4)) + 8;
        let attributes = self.attributes.map_or(4, |_| 4 + 84);
        let handle = self
            .handle
            .as_ref()
            .map_or(4, |handle| 4 + 4 + handle.len().next_multiple_of(4));
        name + attributes + handle
    }
}

/// `entries`, without the times their objects were last read at:
/// listing a directory is reading it, so `.` has another in every
/// reply.
pub(crate) fn but_atime(entries: &[Plus]) -> Vec<Plus> {
    let mut entries = entries.to_vec();
    for entry in &mut entries {
        if let Some(attributes) = &mut entry.attributes {
            attributes.atime.seconds = 0;
            attributes.atime.nseconds = 0;
        }
    }
    entries
}

/// The entries of a READDIRPLUS's result, in order.
pub(crate) fn plus(result: &READDIRPLUS3resok) -> Vec<Plus> {
    let mut entries = Vec::new();
    let mut next: &Option<Box<entryplus3>> = &result.reply.entries;
    while let Some(entry) = next {
        entries.push(Plus {
            fileid: entry.fileid,
            name: String::from_utf8(entry.name.name().unwrap().to_vec()).unwrap(),
            cookie: entry.cookie,
            attributes: match entry.name_attributes {
                post_op_attr::ATTRIBUTES_FOLLOW(attributes) => Some(attributes),
                post_op_attr::NO_ATTRIBUTES => None,
            },
            handle: match &entry.name_handle {
                post_op_fh3::HANDLE_FOLLOWS(handle) => Some(handle.0.clone()),
                post_op_fh3::NO_HANDLE => None,
            },
        });
        next = &entry.nextentry;
    }
    entries
}

/// A reply being read by hand, which fails the test at anything a
/// reply may not have: an xid other than the one sent, a discriminant
/// that is neither 0 nor 1, padding that is not zero, a length out of
/// its bounds, an end too early or too late. It is laxer than the
/// generated decoder in one place, knowingly: a name may be any bytes,
/// where `filename3` (`super::v3::filename`) holds a `String` and
/// refuses what is not UTF-8.
struct Walk<'a>(&'a [u8]);

impl<'a> Walk<'a> {
    fn bytes(&mut self, length: usize) -> &'a [u8] {
        assert!(length <= self.0.len(), "the reply ends early");
        let (taken, left) = self.0.split_at(length);
        self.0 = left;
        taken
    }

    fn word(&mut self) -> u32 {
        u32::from_be_bytes(self.bytes(4).try_into().unwrap())
    }

    fn long(&mut self) -> u64 {
        u64::from_be_bytes(self.bytes(8).try_into().unwrap())
    }

    /// A boolean, or the discriminant of an optional arm.
    fn follows(&mut self, what: &str) -> bool {
        match self.word() {
            0 => false,
            1 => true,
            other => panic!("{what}: {other}"),
        }
    }

    /// Bytes of a length within `lengths`, with their length before
    /// them and zeros after, to a multiple of four.
    fn opaque(&mut self, what: &str, lengths: std::ops::RangeInclusive<usize>) -> Vec<u8> {
        let length = self.word() as usize;
        assert!(lengths.contains(&length), "{what} of {length} bytes");
        let bytes = self.bytes(length).to_vec();
        let padding = self.bytes(length.next_multiple_of(4) - length);
        assert!(padding.iter().all(|byte| *byte == 0), "{what}: {padding:?}");
        bytes
    }

    /// A `post_op_attr`, what it carries read by the generated
    /// decoder.
    fn attributes(&mut self, what: &str) -> Option<fattr3> {
        self.follows(what).then(|| {
            let mut bytes = Cursor::new(self.bytes(84));
            let (attributes, length) = fattr3::unpack(&mut bytes).expect(what);
            assert_eq!(length, 84, "{what}");
            attributes
        })
    }

    /// What every result begins with, after the RPC header of a reply
    /// to `xid` and NFS3_OK: the directory's attributes, and a verifier
    /// of zeros.
    fn begun(xid: u32, reply: &'a [u8]) -> Self {
        let header = RpcMessage::create_success_reply_with_data(xid, bytes::BytesMut::new());
        let header = header.unwrap();
        let mut walk = Self(reply);
        assert_eq!(walk.bytes(header.len()), &header[..], "the RPC header");
        assert_eq!(walk.word(), nfsstat3::NFS3_OK as u32, "the status");
        let dir = walk.attributes("the directory's attributes");
        assert!(dir.is_some(), "no attributes of the directory");
        assert_eq!(walk.bytes(8), [0; 8], "the verifier");
        walk
    }

    /// What every result ends with, once no entry follows: `eof`, and
    /// nothing after it.
    fn ended(mut self) -> bool {
        let eof = self.follows("eof");
        assert!(self.0.is_empty(), "{} bytes after eof", self.0.len());
        eof
    }
}

/// One entry of a reply read by hand; of a READDIR's, with neither
/// attributes nor handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Raw {
    pub fileid: u64,
    pub name: Vec<u8>,
    pub cookie: u64,
    pub attributes: Option<fattr3>,
    pub handle: Option<Vec<u8>>,
}

/// The entries of a READDIR reply to `xid` that answered NFS3_OK, and
/// its `eof`, read by hand ([`raw`]).
pub(crate) fn raw_names(xid: u32, reply: &[u8]) -> (Vec<Raw>, bool) {
    raw(xid, reply, false)
}

/// The entries of a reply to `xid` that answered NFS3_OK, a READDIR's
/// or, with `plus`, a READDIRPLUS's, and its `eof`, read by hand: for a
/// reply of more entries than the generated decoder, which reads each
/// entry inside the one before it, has stack for. As strict as that one:
/// every byte of the reply is accounted for, a name has 1 to 255
/// bytes and a handle 1 to 64 ([`Walk`] has the rest).
pub(crate) fn raw(xid: u32, reply: &[u8], plus: bool) -> (Vec<Raw>, bool) {
    let mut walk = Walk::begun(xid, reply);
    let mut entries = Vec::new();
    while walk.follows("whether an entry follows") {
        let fileid = walk.long();
        let name = walk.opaque("a name", 1..=255);
        let cookie = walk.long();
        let (mut attributes, mut handle) = (None, None);
        if plus {
            attributes = walk.attributes("an entry's attributes");
            if walk.follows("whether a handle follows") {
                handle = Some(walk.opaque("a handle", 1..=64));
            }
        }
        entries.push(Raw {
            fileid,
            name,
            cookie,
            attributes,
            handle,
        });
    }
    (entries, walk.ended())
}

/// The entries of a READDIR's result, in order: fileid, name, cookie.
pub(crate) fn names(result: &READDIR3resok) -> Vec<(u64, String, u64)> {
    let mut entries = Vec::new();
    let mut next: &Option<Box<entry3>> = &result.reply.entries;
    while let Some(entry) = next {
        entries.push((
            entry.fileid,
            String::from_utf8(entry.name.name().unwrap().to_vec()).unwrap(),
            entry.cookie,
        ));
        next = &entry.nextentry;
    }
    entries
}
