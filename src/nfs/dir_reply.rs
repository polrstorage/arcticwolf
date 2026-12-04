// The reply of READDIR, written as the directory is listed
//
// A listing is offered entry by entry (`crate::fsal::listing`), and each
// entry taken is written straight into the one buffer the reply is sent
// from: no list of entries is built, and the buffer is as large as the
// reply may be and no larger. An entry is taken only when it fits, so the
// request's own limit bounds what the reply holds, what is read of the
// directory for it, and what the request makes the server allocate.
//
// The limit. RFC 1813 3.3.16: `count` is "The maximum size of the
// READDIR3resok structure, in bytes. The size must include all XDR
// overhead. The server is free to return less than count bytes of data."
// So everything after the status counts: the directory's attributes, the
// verifier, every entry, and the two words that close the list. (nfsd
// counts the entries and those two words alone, 96 bytes fewer:
// fs/nfsd/nfs3proc.c, `nfsd3_init_dirlist_pages`. The Linux client gives
// the entries `count` bytes of pages, fs/nfs/nfs3xdr.c,
// `nfs3_xdr_enc_readdir3args`, so both fit it.) Whatever is asked, a reply
// holds no more than `limits::MAX_DIR_REPLY`.
//
// When not even the first entry fits, the answer is NFS3ERR_TOOSMALL
// ("Buffer or request is too small", RFC 1813 2.6), which the RFC lists
// for the procedure: a reply with no entry and no end would tell a client
// nothing it could go on from. nfsd v3 answers just that, NFS3_OK with no
// entries and `eof` false (fs/nfsd/vfs.c, `nfsd_readdir` turns
// `nfserr_toosmall` into `nfs_ok`; fs/nfsd/nfs3xdr.c,
// `nfs3svc_encode_readdirres`); the Linux client then asks again for
// twice as much (fs/nfs/dir.c, `nfs_grow_dtsize`). It never asks for less
// than 1024 bytes (`NFS_MIN_FILE_IO_SIZE`), which the longest entry fits.
//
// The directory's attributes are those the caller was let in by
// (`access_check::require`), had before any entry is read, and a reply is
// begun with them: there is none without. Before, on purpose: a directory
// changed between that and the reading of its entries has a newer listing
// than these attributes say, so a client that keeps listings by the
// directory's times finds its copy out of date at its next look and reads
// again. Read after the entries, a change in between would leave it a
// stale listing under the new times, which nothing would make it drop.
// (nfsd reads them after: fs/nfsd/nfs3xdr.c, `nfs3svc_encode_readdirres`,
// `svcxdr_encode_post_op_attr`.)
//
// The cookie of an entry is the position after it, as the backend gave
// it; the cookie verifier is zero and is never looked at. RFC 1813 3.3.16:
// "Servers in which directory cookies are always valid are free to use
// zero as the verifier always"; a position stays good while the directory
// changes (`crate::fsal::listing` says what is promised and what is not).
// nfsd checks none either ("This implementation ignores the NFSv3/4
// verifier cookie", fs/nfsd/vfs.c, `nfsd_readdir`), and sends back the one
// the request carried, which a client that got its verifier from the
// server never sees differ from this. A verifier that changed with the
// directory would cost a client that removes what it lists the whole
// listing again for every reply: on NFS3ERR_BAD_COOKIE the Linux client
// drops what it has and reads from the start (fs/nfs/dir.c,
// `find_and_lock_cache_page`).
//
// A name that is not UTF-8 cannot be sent as it is yet (names are text
// here until the change that makes them bytes): it is sent with what is
// not UTF-8 replaced (U+FFFD), a name no LOOKUP finds. Replaced, a name
// can pass 255 bytes, and the Linux client refuses the whole reply a
// longer name is in (fs/nfs/nfs3xdr.c, `decode_inline_filename3`:
// `NFS3_MAXNAMLEN`), so such an entry is left out, and the listing goes
// on.
//
// The reply is written by hand, not through the types generated from
// `xdr/v3/nfs.x`, which would have every entry built and boxed before
// one byte is written. The tests hold it to them: every reply a test of
// the handlers gets, but the few too long for it, is read by the
// generated decoder, whole, and what that read is written again by the
// generated encoder, to the same bytes
// (`crate::protocol::dir_reply_check`). The few too long (the generated
// decoder reads each entry inside the one before it, and has stack for
// some thousands) are read by hand, as strictly.

use bytes::{BufMut, BytesMut};

use crate::fsal::FileAttributes;
use crate::fsal::listing::{self, DirSink, Ended, Entry, Look, Taken};
use crate::limits::MAX_DIR_REPLY;
use crate::protocol::v3::nfs::{COOKIEVERFSIZE, NfsMessage, fattr3, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;

/// The bytes of a `post_op_attr` that carries attributes: its
/// discriminant and a `fattr3`, which has no part of variable length.
const ATTRIBUTES: usize = 4 + 84;

/// The bytes of what closes a list of entries: the word that says no
/// entry follows, and `eof`.
const CLOSING: usize = 4 + 4;

/// The bytes of a `READDIR3resok` with no entry: the directory's
/// attributes, the verifier and the closing words. A `count` below it has
/// no reply at all.
const EMPTY: usize = ATTRIBUTES + COOKIEVERFSIZE as usize + CLOSING;

/// The bytes of an `entry3` but for its name's own: the word that says an
/// entry follows, the fileid, the length of the name and the cookie.
const ENTRY: usize = 4 + 8 + 4 + 8;

/// The longest name a reply carries, in bytes: `NFS3_MAXNAMLEN`, the
/// longest the Linux client takes (the top of this file).
const MAX_NAME: usize = 255;

/// `length` bytes, as XDR sends them: to a multiple of four.
fn padded(length: usize) -> usize {
    length.next_multiple_of(4)
}

/// The reply of a READDIR, being written: a [`DirSink`].
pub(super) struct DirReply {
    /// The whole reply: the RPC header, NFS3_OK, and the result so far.
    reply: BytesMut,
    /// Where the result begins in `reply`: what the limit counts from.
    resok_at: usize,
    /// The most bytes the result may have.
    limit: usize,
    /// The entries written.
    entries: usize,
    /// The entries left out for their names.
    left_out: usize,
}

impl DirReply {
    /// The reply to the READDIR `xid` of the directory whose attributes
    /// are `dir`, whose result may have `count` bytes; `None` when that
    /// is less than a result with no entry has.
    pub(super) fn names(
        xid: u32,
        count: u32,
        dir: &FileAttributes,
    ) -> anyhow::Result<Option<Self>> {
        let limit = count.min(MAX_DIR_REPLY) as usize;
        if limit < EMPTY {
            return Ok(None);
        }
        let header = RpcMessage::serialize_reply(&RpcMessage::create_null_reply(xid))?;
        let mut reply = BytesMut::with_capacity(header.len() + 4 + limit);
        reply.put_slice(&header);
        reply.put_u32(nfsstat3::NFS3_OK as u32);
        let resok_at = reply.len();
        // What every result begins with: the directory's attributes, and
        // the verifier, which is zero.
        put_attributes(&mut reply, Some(dir));
        reply.put_slice(&[0; COOKIEVERFSIZE as usize]);
        Ok(Some(Self {
            resok_at,
            reply,
            limit,
            entries: 0,
            left_out: 0,
        }))
    }

    /// The bytes an entry may still take: what is left of the limit once
    /// the closing words are kept aside.
    fn left(&self) -> usize {
        let used = self.reply.len() - self.resok_at;
        self.limit.saturating_sub(used + CLOSING)
    }

    /// How many entries were written, and how many left out for their
    /// names.
    pub(super) fn counts(&self) -> (usize, usize) {
        (self.entries, self.left_out)
    }

    /// The reply, closed, for a listing that ended as `ended` says; or
    /// NFS3ERR_TOOSMALL when there was no room for the first entry.
    pub(super) fn finish(mut self, ended: Ended) -> Result<BytesMut, nfsstat3> {
        if ended == Ended::NoRoom && self.entries == 0 {
            return Err(nfsstat3::NFS3ERR_TOOSMALL);
        }
        self.reply.put_u32(0);
        self.reply
            .put_u32(u32::from(ended == Ended::EndOfDirectory));
        Ok(self.reply)
    }
}

impl DirSink for DirReply {
    fn room(&self) -> usize {
        self.left()
    }

    fn entry(&mut self, entry: &Entry<'_>, _: &mut Look<'_>) -> Taken {
        let name = String::from_utf8_lossy(entry.name);
        if name.len() > MAX_NAME {
            self.left_out += 1;
            return Taken::Yes;
        }
        if ENTRY + padded(name.len()) > self.left() {
            return Taken::NoRoom;
        }
        self.reply.put_u32(1);
        self.reply.put_u64(entry.fileid);
        // A name is at most `MAX_NAME` bytes here.
        self.reply.put_u32(name.len() as u32);
        self.reply.put_slice(name.as_bytes());
        self.reply.put_bytes(0, padded(name.len()) - name.len());
        self.reply.put_u64(entry.next.to_wire());
        self.entries += 1;
        Taken::Yes
    }
}

/// A `post_op_attr` (RFC 1813 2.6): the attributes `of`, or the word that
/// says there are none.
fn put_attributes(to: &mut BytesMut, of: Option<&FileAttributes>) {
    let Some(attributes) = of else {
        to.put_u32(0);
        return;
    };
    // Every field, by name: one added to `fattr3` is one this does not
    // compile without.
    let fattr3 {
        type_,
        mode,
        nlink,
        uid,
        gid,
        size,
        used,
        rdev,
        fsid,
        fileid,
        atime,
        mtime,
        ctime,
    } = NfsMessage::fsal_to_fattr3(attributes);
    to.put_u32(1);
    to.put_u32(type_ as u32);
    for word in [mode, nlink, uid, gid] {
        to.put_u32(word);
    }
    for long in [size, used, rdev, fsid, fileid] {
        to.put_u64(long);
    }
    for time in [atime, mtime, ctime] {
        to.put_u32(time.seconds);
        to.put_u32(time.nseconds);
    }
}

/// The reply to the READDIR `xid` that failed with `status`: the status
/// and the directory's attributes, when the request got as far as having
/// them (`READDIR3resfail`).
pub(super) fn failed(
    xid: u32,
    status: nfsstat3,
    dir: Option<&FileAttributes>,
) -> anyhow::Result<BytesMut> {
    let mut reply = RpcMessage::serialize_reply(&RpcMessage::create_null_reply(xid))?;
    reply.put_u32(status as u32);
    put_attributes(&mut reply, dir);
    Ok(reply)
}

/// The status of a listing the backend failed, by the error itself: of
/// those RFC 1813 lists for READDIR.
///
/// - A position the backend cannot take: NFS3ERR_BAD_COOKIE, "READDIR or
///   READDIRPLUS cookie is stale" (RFC 1813 2.6). For the local backend
///   that is one the kernel refuses to seek to, where nfsd answers
///   NFS3ERR_INVAL (fs/nfsd/vfs.c, `nfsd_readdir`: `nfserrno` of
///   `vfs_llseek`'s `-EINVAL`), which the RFC does not list for the
///   procedure.
/// - A handle that reaches no object, or whose directory was removed
///   while it was listed: NFS3ERR_BADHANDLE or NFS3ERR_STALE
///   (`super::error::handle_status`).
/// - Any other: by the OS error the listing failed with, through the one
///   mapping there is (`super::error::os_error_status`), of which a
///   listing answers what RFC 1813 lists for the two procedures. What is
///   no directory: NFS3ERR_NOTDIR. A refusal by the operating system:
///   NFS3ERR_ACCES, EPERM too, which the mapping tells apart
///   (NFS3ERR_PERM) and the RFC does not list here. Anything else, and a
///   failure with no OS error in it: NFS3ERR_IO.
pub(super) fn status_of(error: &anyhow::Error) -> nfsstat3 {
    if listing::cookie_refused(error) {
        return nfsstat3::NFS3ERR_BAD_COOKIE;
    }
    if let Some(status) = super::error::handle_status(error) {
        return status;
    }
    match super::error::os_error_status(error) {
        Some(nfsstat3::NFS3ERR_NOTDIR) => nfsstat3::NFS3ERR_NOTDIR,
        Some(nfsstat3::NFS3ERR_ACCES | nfsstat3::NFS3ERR_PERM) => nfsstat3::NFS3ERR_ACCES,
        _ => nfsstat3::NFS3ERR_IO,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::FileType;
    use crate::fsal::listing::{DirCookie, Looked, NotLooked, Which};
    use crate::protocol::dir_reply_check as check;

    #[test]
    fn the_sizes_are_those_of_the_wire() {
        // attributes_follow and the thirteen fields of fattr3; the
        // verifier; two closing words.
        assert_eq!(ATTRIBUTES, 4 + 5 * 4 + 5 * 8 + 3 * 8);
        assert_eq!(EMPTY, 88 + 8 + 8);
        assert_eq!(
            [0, 1, 3, 4, 5, 255].map(padded),
            [0, 4, 4, 4, 8, 256],
            "XDR pads to four bytes"
        );
    }

    fn attributes(fileid: u64) -> FileAttributes {
        let time = crate::fsal::FileTime {
            seconds: 1,
            nseconds: 2,
        };
        FileAttributes {
            ftype: FileType::RegularFile,
            mode: 0o644,
            nlink: 1,
            uid: 3,
            gid: 4,
            size: 5,
            used: 6,
            rdev: (0, 0),
            fsid: 7,
            fileid,
            atime: time,
            mtime: time,
            ctime: time,
        }
    }

    /// Offers `sink` an entry named `name`, with a look that gives a
    /// handle of `handle` bytes (or nothing, for none) and counts itself.
    fn offer(
        sink: &mut DirReply,
        which: Which,
        name: &[u8],
        handle: Option<usize>,
        looks: &mut usize,
    ) -> Taken {
        let entry = Entry {
            which,
            name,
            fileid: 9,
            next: DirCookie::from_wire(11),
        };
        let mut look = || {
            *looks += 1;
            handle
                .map(|length| Looked {
                    handle: vec![0xab; length],
                    attributes: attributes(9),
                })
                .ok_or(NotLooked::Gone)
        };
        sink.entry(&entry, &mut look)
    }

    /// `reply` with the byte at `at` made `to`.
    fn with(reply: &[u8], at: usize, to: u8) -> Vec<u8> {
        let mut changed = reply.to_vec();
        assert_ne!(changed[at], to, "no change at {at}");
        changed[at] = to;
        changed
    }

    /// Whether the reading by hand refuses `reply`.
    fn refused(reply: &[u8]) -> bool {
        let reply = reply.to_vec();
        std::panic::catch_unwind(move || check::raw_names(1, &reply)).is_err()
    }

    /// The reading by hand, which the replies too long for the generated
    /// decoder are held to, reads what that one reads in a reply both can
    /// read, and refuses a reply changed in any one place: an xid, a
    /// status, the directory's attributes absent or of no type, a
    /// verifier, a discriminant that is neither 0 nor 1, a name of no byte
    /// or of 256, padding that is not zero, an end too early or too late.
    #[test]
    fn the_reading_by_hand_refuses_what_is_no_readdir_reply() {
        let mut names = DirReply::names(1, 4096, &attributes(8)).unwrap().unwrap();
        let mut looks = 0;
        for name in [&b"abcde"[..], b"x"] {
            assert_eq!(
                offer(&mut names, Which::Entry, name, None, &mut looks),
                Taken::Yes
            );
        }
        let reply = names.finish(Ended::EndOfDirectory).unwrap().to_vec();
        // The header and the status, the attributes, the verifier; then
        // an entry of 4 + 8 + (4 + 8) + 8 bytes and one of 4 + 8 + (4 + 4)
        // + 8; no entry follows, eof.
        assert_eq!(reply.len(), 124 + 32 + 28 + 8);

        let (entries, eof) = check::raw_names(1, &reply);
        assert!(eof);
        let read: Vec<(u64, String, u64)> = entries
            .iter()
            .map(|entry| {
                let name = String::from_utf8(entry.name.clone()).unwrap();
                (entry.fileid, name, entry.cookie)
            })
            .collect();
        assert_eq!(read, check::names(&check::readdir_ok(1, &reply)));
        assert_eq!(read[0], (9, "abcde".to_string(), 11));

        for (at, to, what) in [
            (3, 2, "a reply to another xid"),
            (27, 1, "a status that is not NFS3_OK"),
            (31, 0, "no attributes of the directory"),
            (31, 2, "a discriminant of 2 for them"),
            (35, 9, "attributes of no type"),
            (123, 1, "a verifier that is not zero"),
            (127, 2, "a discriminant of 2 for an entry"),
            (139, 0, "a name of no byte"),
            (138, 1, "a name of 261 bytes"),
            (147, 1, "padding that is not zero"),
            (159, 2, "a discriminant of 2 for the second entry"),
            (187, 2, "a discriminant of 2 for the end of the list"),
            (191, 2, "an eof of 2"),
        ] {
            assert!(refused(&with(&reply, at, to)), "{what}");
        }
        assert!(refused(&reply[..reply.len() - 1]), "a byte short");
        assert!(refused(&reply[..reply.len() - 4]), "no eof");
        assert!(refused(&[&reply[..], &[0]].concat()), "a byte more");
        assert!(refused(&[&reply[..], &[0; 4]].concat()), "a word more");
        assert!(!refused(&reply));
    }

    /// A listing's failure is answered by the OS error it failed with,
    /// through the mapping every procedure shares, and with one of the
    /// statuses RFC 1813 lists for READDIR and READDIRPLUS: what the
    /// mapping answers otherwise for other procedures (NFS3ERR_PERM,
    /// NFS3ERR_NOENT, NFS3ERR_INVAL, NFS3ERR_JUKEBOX, NFS3ERR_NOSPC,
    /// NFS3ERR_NOTSUPP) is NFS3ERR_ACCES for EPERM and NFS3ERR_IO for the
    /// rest here.
    #[test]
    fn a_listings_failure_is_answered_by_its_os_error() {
        let os = |errno: i32| {
            let error = std::io::Error::from_raw_os_error(errno);
            status_of(&anyhow::Error::new(error).context("Failed to read directory"))
        };
        for (errno, status) in [
            (libc::ENOTDIR, nfsstat3::NFS3ERR_NOTDIR),
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
            (libc::EPERM, nfsstat3::NFS3ERR_ACCES),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
            (libc::ENOENT, nfsstat3::NFS3ERR_IO),
            (libc::EINVAL, nfsstat3::NFS3ERR_IO),
            (libc::ENOMEM, nfsstat3::NFS3ERR_IO),
            (libc::ENOSPC, nfsstat3::NFS3ERR_IO),
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_IO),
            (libc::EMFILE, nfsstat3::NFS3ERR_IO),
        ] {
            assert_eq!(os(errno), status, "errno {errno}");
        }
        let no_os_error = anyhow::anyhow!("Permission denied, in words alone");
        assert_eq!(status_of(&no_os_error), nfsstat3::NFS3ERR_IO);
        let refused = listing::CookieRefused(listing::DirCookie::from_wire(5));
        let refused = anyhow::Error::new(refused).context("Failed to read directory");
        assert_eq!(status_of(&refused), nfsstat3::NFS3ERR_BAD_COOKIE);
    }
}
