// The reply of READDIR and of READDIRPLUS, written as the directory is
// listed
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
// READDIRPLUS has two limits (RFC 1813 3.3.17). `maxcount` is `count`
// under another name, "The maximum size of the READDIRPLUS3resok
// structure, in bytes", and is counted the same way. `dircount` is "The
// maximum number of bytes of directory information returned. This number
// should not include the size of the attributes and file handle portions
// of the result", and is not looked at: a reply is bounded by `maxcount`
// and the server's own limit alone. That is nfsd's reading ("dircount is
// ignored", fs/nfsd/nfs3xdr.c, `nfs3svc_decode_readdirplusargs`), chosen
// over the RFC's wording for what clients send. The Linux client has one
// buffer for a reply and sends its size as `maxcount`; as `dircount` it
// sends an eighth of that from v4.18 to v5.17 (`args->count >> 3`; v4.18
// is the oldest read, and the kernel RHEL 8 is built from, as v5.4 and
// v5.15 are those of Ubuntu 20.04 and 22.04) and the same number from
// v5.18 (fs/nfs/nfs3xdr.c, `encode_readdirplus3args`). A server that held
// the entries' names and numbers to an eighth of the buffer would send
// those clients replies part full: by the sizes in this file and a handle
// of 36 bytes, 58% for names of 12 bytes and 18% for names of 255, so
// from under twice to over five times the calls nfsd answers the same
// listing in. To a client from v5.18 it makes no difference, for what the
// names take is always less than the whole.
//
// An entry of a READDIRPLUS is looked at (its handle and attributes
// had, which costs the backend what a LOOKUP does) only once it is known
// to fit without them; when it does not fit with them, the listing ends
// before it, and that one look is the only one a reply throws away. An
// entry the look gives nothing for is sent with neither, as the two
// optional arms allow and nfsd does (fs/nfsd/nfs3xdr.c,
// `svcxdr_encode_entry3_plus`, `out_noattrs`): one that is gone by then,
// one whose name leads to another object by then, a mount point, and
// `..`, which a listing does not look at (`listing::NotLooked` has each).
// What has attributes has those of the very object its handle names.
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
// A name is sent as the directory has it, its bytes as they are, UTF-8
// or not, as nfsd sends it (`svcxdr_encode_entry3_common`,
// fs/nfsd/nfs3xdr.c): the name a LOOKUP then finds. A name longer than
// 255 bytes, which no filesystem served here makes (ext4, XFS and btrfs
// stop at 255), is left out and counted, and the listing goes on: the
// Linux client refuses the whole reply a longer name is in
// (fs/nfs/nfs3xdr.c, `decode_inline_filename3`: `NFS3_MAXNAMLEN`), and
// nfsd's way, the name cut to 255 bytes, sends a name no LOOKUP finds.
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
use crate::fsal::listing::{self, DirSink, Ended, Entry, Look, Looked, Taken, Which};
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

// The longest name a reply carries, in bytes: `NFS3_MAXNAMLEN`, the
// longest the Linux client takes (the top of this file), and the longest
// a request may give.
use crate::limits::MAX_NAME;

/// `length` bytes, as XDR sends them: to a multiple of four.
fn padded(length: usize) -> usize {
    length.next_multiple_of(4)
}

/// The bytes of a `post_op_attr` or a `post_op_fh3` that carries
/// nothing: its discriminant.
const ABSENT: usize = 4;

/// About how many bytes an entry takes in a READDIRPLUS reply for each
/// byte it takes in the directory, when it has a handle and attributes
/// (some 160 bytes more than its name and numbers): what the reading of
/// the directory is sized by.
const PLUS_FOR_ONE: usize = 5;

/// What READDIRPLUS has beyond READDIR.
struct Plus {
    /// Whether the entries are looked at: whether the caller may search
    /// the directory, without which only `.` is.
    looks: bool,
    /// The looks asked for.
    looked: usize,
}

/// The reply of a READDIR or a READDIRPLUS, being written: a [`DirSink`].
pub(super) struct DirReply {
    /// The whole reply: the RPC header, NFS3_OK, and the result so far.
    reply: BytesMut,
    /// Where the result begins in `reply`: what the limit counts from.
    resok_at: usize,
    /// The most bytes the result may have.
    limit: usize,
    /// The entries written.
    entries: usize,
    /// The entries left out for their names: names longer than
    /// `MAX_NAME` bytes, which no client could take (the top of this
    /// file). Every other name is sent, whatever its bytes.
    left_out: usize,
    /// What a READDIRPLUS has; `None` for a READDIR.
    plus: Option<Plus>,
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
        Self::begin(xid, count, dir, None)
    }

    /// The reply to the READDIRPLUS `xid` of the directory whose
    /// attributes are `dir`, whose result may have `maxcount` bytes;
    /// `None` when that is less than a result with no entry has. The
    /// request's `dircount` is not asked for: it bounds nothing (the top
    /// of this file). `looks` says whether the caller may search the
    /// directory: only then do the entries get handles and attributes, as
    /// with nfsd, whose lookup of each entry checks that permission
    /// (fs/namei.c, `lookup_one_common`: `inode_permission(...,
    /// MAY_EXEC)`, from `compose_entry_fh`), but for `.`, which it does
    /// not look up.
    pub(super) fn plus(
        xid: u32,
        maxcount: u32,
        dir: &FileAttributes,
        looks: bool,
    ) -> anyhow::Result<Option<Self>> {
        let plus = Plus { looks, looked: 0 };
        Self::begin(xid, maxcount, dir, Some(plus))
    }

    fn begin(
        xid: u32,
        count: u32,
        dir: &FileAttributes,
        plus: Option<Plus>,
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
            plus,
        }))
    }

    /// The bytes an entry may still take: what is left of the limit once
    /// the closing words are kept aside.
    fn left(&self) -> usize {
        let used = self.reply.len() - self.resok_at;
        self.limit.saturating_sub(used + CLOSING)
    }

    /// How many entries were written, how many left out for their names,
    /// and how many looked at.
    pub(super) fn counts(&self) -> (usize, usize, usize) {
        let looked = self.plus.as_ref().map_or(0, |plus| plus.looked);
        (self.entries, self.left_out, looked)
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
        match &self.plus {
            Some(plus) if plus.looks => self.left() / PLUS_FOR_ONE,
            _ => self.left(),
        }
    }

    fn entry(&mut self, entry: &Entry<'_>, look: &mut Look<'_>) -> Taken {
        let name = entry.name;
        if name.len() > MAX_NAME {
            self.left_out += 1;
            return Taken::Yes;
        }
        let named = ENTRY + padded(name.len());
        let left = self.left();
        let looked = match &mut self.plus {
            None if named > left => return Taken::NoRoom,
            None => None,
            Some(plus) => {
                // Whether the entry fits with nothing but its name: only
                // then is it looked at.
                if named + 2 * ABSENT > left {
                    return Taken::NoRoom;
                }
                let looked = if plus.looks || entry.which == Which::Itself {
                    plus.looked += 1;
                    // Why a look gave nothing is the backend's to count
                    // (`Listing::looks_failed`): the entry is sent bare
                    // whichever it was.
                    look().ok()
                } else {
                    None
                };
                // What a look gave has to fit too: the attributes, and
                // the handle with its discriminant and its length.
                if let Some(looked) = &looked {
                    let given = ATTRIBUTES + 4 + 4 + padded(looked.handle.len());
                    if named + given > left {
                        return Taken::NoRoom;
                    }
                }
                Some(looked)
            }
        };
        self.reply.put_u32(1);
        self.reply.put_u64(entry.fileid);
        // A name is at most `MAX_NAME` bytes here.
        self.reply.put_u32(name.len() as u32);
        self.reply.put_slice(name);
        self.reply.put_bytes(0, padded(name.len()) - name.len());
        self.reply.put_u64(entry.next.to_wire());
        if let Some(looked) = looked {
            put_looked(&mut self.reply, looked.as_ref());
        }
        self.entries += 1;
        Taken::Yes
    }
}

/// The `post_op_attr` and the `post_op_fh3` of a READDIRPLUS entry: the
/// attributes and the handle a look gave, or the two words that say there
/// are neither.
fn put_looked(to: &mut BytesMut, looked: Option<&Looked>) {
    put_attributes(to, looked.map(|looked| &looked.attributes));
    let Some(Looked { handle, .. }) = looked else {
        to.put_u32(0);
        return;
    };
    to.put_u32(1);
    // A handle is at most 64 bytes.
    to.put_u32(handle.len() as u32);
    to.put_slice(handle);
    to.put_bytes(0, padded(handle.len()) - handle.len());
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

/// The reply to the READDIR or READDIRPLUS `xid` that failed with
/// `status`: the status and the directory's attributes, when the request
/// got as far as having them (`READDIR3resfail`, and
/// `READDIRPLUS3resfail`, which is the same).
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
/// those RFC 1813 lists for READDIR and for READDIRPLUS, and
/// NFS3ERR_JUKEBOX, which its section 2.6 has for any procedure.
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
///   NFS3ERR_ACCES, EPERM and ENOKEY too, which the mapping answers
///   NFS3ERR_PERM and the RFC does not list here. A server short of
///   memory, or a device that did not answer in time (ENOMEM, ETIMEDOUT):
///   NFS3ERR_JUKEBOX, and the client asks for the same position again, as
///   nfsd (`nfsd_buffered_readdir`: `nfserrno` of what `iterate_dir`
///   gave) and as the check of the handle just before
///   (`super::error::classify_handle_error`, which says why these two
///   alone). Anything else, EAGAIN (NFS3ERR_JUKEBOX in the mapping, and
///   nothing a listing here is told) among them, and a failure with no OS
///   error in it: NFS3ERR_IO.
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
        _ => match super::error::classify_handle_error(error) {
            nfsstat3::NFS3ERR_JUKEBOX => nfsstat3::NFS3ERR_JUKEBOX,
            _ => nfsstat3::NFS3ERR_IO,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::FileType;
    use crate::fsal::listing::{DirCookie, NotLooked};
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
            fsid: crate::fsal::Fsid { major: 7, minor: 0 },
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

    /// A READDIRPLUS reply of `maxcount` bytes at most.
    fn plus(maxcount: u32, looks: bool) -> DirReply {
        let reply = DirReply::plus(1, maxcount, &attributes(8), looks);
        reply.unwrap().unwrap()
    }

    /// `reply` with the byte at `at` made `to`.
    fn with(reply: &[u8], at: usize, to: u8) -> Vec<u8> {
        let mut changed = reply.to_vec();
        assert_ne!(changed[at], to, "no change at {at}");
        changed[at] = to;
        changed
    }

    /// Whether the reading by hand refuses `reply`.
    fn refused(reply: &[u8], plus: bool) -> bool {
        let reply = reply.to_vec();
        std::panic::catch_unwind(move || check::raw(1, &reply, plus)).is_err()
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
            assert!(refused(&with(&reply, at, to), false), "{what}");
        }
        assert!(refused(&reply[..reply.len() - 1], false), "a byte short");
        assert!(refused(&reply[..reply.len() - 4], false), "no eof");
        assert!(refused(&[&reply[..], &[0]].concat(), false), "a byte more");
        assert!(
            refused(&[&reply[..], &[0; 4]].concat(), false),
            "a word more"
        );
        assert!(!refused(&reply, false));
    }

    /// The same of a READDIRPLUS's reply, with what it has more: an
    /// entry's attributes and its handle, each there or not, a handle of
    /// 1 to 64 bytes.
    #[test]
    fn the_reading_by_hand_refuses_what_is_no_readdirplus_reply() {
        let mut sink = plus(4096, true);
        let mut looks = 0;
        let taken = offer(&mut sink, Which::Entry, b"abcde", Some(33), &mut looks);
        assert_eq!(taken, Taken::Yes);
        let taken = offer(&mut sink, Which::Entry, b"x", None, &mut looks);
        assert_eq!(taken, Taken::Yes);
        let reply = sink.finish(Ended::NoRoom).unwrap().to_vec();
        // The first entry: 32 bytes as in a READDIR's reply, attributes
        // (4 + 84) and a handle (4 + 4 + 36); the second, 28 and two
        // words.
        assert_eq!(reply.len(), 124 + (32 + 88 + 44) + (28 + 8) + 8);

        let (entries, eof) = check::raw(1, &reply, true);
        assert!(!eof);
        let read: Vec<check::Plus> = entries
            .iter()
            .map(|entry| check::Plus {
                fileid: entry.fileid,
                name: String::from_utf8(entry.name.clone()).unwrap(),
                cookie: entry.cookie,
                attributes: entry.attributes,
                handle: entry.handle.clone(),
            })
            .collect();
        assert_eq!(read, check::plus(&check::readdirplus_ok(1, &reply)));
        assert_eq!(read[0].handle, Some(vec![0xab; 33]));
        assert_eq!(read[0].attributes.unwrap().fileid, 9);
        assert_eq!((read[1].attributes, read[1].handle.clone()), (None, None));

        for (at, to, what) in [
            (3, 2, "a reply to another xid"),
            (127, 2, "a discriminant of 2 for an entry"),
            (147, 1, "padding of a name that is not zero"),
            (159, 2, "a discriminant of 2 for an entry's attributes"),
            (163, 9, "an entry's attributes of no type"),
            (247, 2, "a discriminant of 2 for a handle"),
            (251, 0, "a handle of no byte"),
            (251, 65, "a handle of 65 bytes"),
            (287, 1, "padding of a handle that is not zero"),
            (291, 2, "a discriminant of 2 for the second entry"),
            (319, 2, "a discriminant of 2 where it has no attributes"),
            (323, 2, "a discriminant of 2 where it has no handle"),
            (327, 2, "a discriminant of 2 for the end of the list"),
            (331, 2, "an eof of 2"),
        ] {
            assert!(refused(&with(&reply, at, to), true), "{what}");
        }
        assert!(refused(&reply[..reply.len() - 1], true), "a byte short");
        assert!(refused(&[&reply[..], &[0]].concat(), true), "a byte more");
        // Read as a READDIR's reply it is none, nor a READDIR's as this.
        assert!(refused(&reply, false));
        assert!(!refused(&reply, true));
    }

    /// An entry of a READDIRPLUS is looked at only when it fits with
    /// nothing but its name, and is taken only when it fits with what the
    /// look gave: so a reply looks at the entries it holds and at most one
    /// more, and none at all once nothing can fit.
    #[test]
    fn an_entry_is_looked_at_only_when_it_can_fit() {
        // Named "abcd": 28 bytes; with neither handle nor attributes 36;
        // with attributes and a handle of 32 bytes, 28 + 88 + 40 = 156.
        let (bare, full) = (36, 156);
        for (maxcount, taken, looked) in [
            // Not even the name: not looked at.
            (EMPTY + bare - 1, 0, 0),
            // The name, but not what the look gives: looked at, left.
            (EMPTY + bare, 0, 1),
            (EMPTY + full - 1, 0, 1),
            // All of it.
            (EMPTY + full, 1, 1),
            (EMPTY + full + bare - 1, 1, 1),
            (EMPTY + full + bare, 1, 2),
            (EMPTY + 2 * full - 1, 1, 2),
            (EMPTY + 2 * full, 2, 2),
        ] {
            let mut sink = plus(maxcount as u32, true);
            let mut looks = 0;
            let mut entries = 0;
            while entries < 10
                && offer(&mut sink, Which::Entry, b"abcd", Some(32), &mut looks) == Taken::Yes
            {
                entries += 1;
            }
            assert_eq!((entries, looks), (taken, looked), "{maxcount}");
            assert_eq!(sink.counts(), (taken, 0, looked), "{maxcount}");
            let ended = sink.finish(Ended::NoRoom);
            match taken {
                0 => assert_eq!(ended.unwrap_err(), nfsstat3::NFS3ERR_TOOSMALL),
                _ => assert_eq!(ended.unwrap().len(), 28 + EMPTY + taken * full),
            }
        }
        // What a look gives nothing for takes its name and two words.
        let mut sink = plus((EMPTY + 2 * bare) as u32, true);
        let mut looks = 0;
        for wanted in [Taken::Yes, Taken::Yes, Taken::NoRoom] {
            let taken = offer(&mut sink, Which::Entry, b"abcd", None, &mut looks);
            assert_eq!(taken, wanted);
        }
        assert_eq!(looks, 2);
        let reply = sink.finish(Ended::NoRoom).unwrap();
        assert_eq!(reply.len(), 28 + EMPTY + 2 * bare);
    }

    /// Who is looked at: every entry when the caller may search the
    /// directory; without that, the directory itself and nothing else. A
    /// name that is not UTF-8 is looked at as any other: what is sent is
    /// its name.
    #[test]
    fn only_what_may_be_looked_at_is() {
        let cases: [(bool, Which, &[u8], usize); 8] = [
            (true, Which::Entry, b"name", 1),
            (true, Which::Itself, b".", 1),
            (true, Which::Parent, b"..", 1),
            (false, Which::Entry, b"name", 0),
            (false, Which::Itself, b".", 1),
            (false, Which::Parent, b"..", 0),
            (true, Which::Entry, b"na\xffme", 1),
            (false, Which::Entry, b"na\xffme", 0),
        ];
        for (looks, which, name, wanted) in cases {
            let mut sink = plus(4096, looks);
            let mut looked = 0;
            let taken = offer(&mut sink, which, name, Some(32), &mut looked);
            assert_eq!(taken, Taken::Yes);
            assert_eq!(looked, wanted, "{looks} {which:?}");
            let handle = if wanted == 1 { 88 + 40 } else { 8 };
            let reply = sink.finish(Ended::EndOfDirectory).unwrap();
            assert_eq!(reply.len(), 28 + EMPTY + 24 + padded(name.len()) + handle);
            // The name is in the reply as it is.
            assert_eq!(&reply[28 + EMPTY - 8 + 16..][..name.len()], name);
        }
    }

    /// An entry whose name cannot be sent (longer than 255 bytes, which
    /// no filesystem served makes) is left out, counted, and takes no
    /// room; the listing goes on past it. Up to 255 bytes, any bytes are
    /// sent.
    #[test]
    fn a_name_too_long_to_send_is_left_out_and_counted() {
        let count = (EMPTY + 28) as u32;
        let mut names = DirReply::names(1, count, &attributes(8)).unwrap().unwrap();
        let mut looks = 0;
        for left_out in 1..=3 {
            let taken = offer(&mut names, Which::Entry, &[0xff; 256], None, &mut looks);
            assert_eq!(taken, Taken::Yes);
            assert_eq!(names.counts(), (0, left_out, 0));
        }
        // The room is all there for the entry that can be sent.
        let taken = offer(&mut names, Which::Entry, b"abcd", None, &mut looks);
        assert_eq!(taken, Taken::Yes);
        assert_eq!(names.counts(), (1, 3, 0));
        let reply = names.finish(Ended::EndOfDirectory).unwrap();
        assert_eq!(reply.len(), 28 + EMPTY + 28);

        let mut names = DirReply::names(1, 4096, &attributes(8)).unwrap().unwrap();
        let taken = offer(&mut names, Which::Entry, &[0xff; 255], None, &mut looks);
        assert_eq!(taken, Taken::Yes);
        assert_eq!(names.counts(), (1, 0, 0));
        let reply = names.finish(Ended::EndOfDirectory).unwrap();
        assert_eq!(&reply[28 + EMPTY - 8 + 16..][..255], &[0xff; 255]);
    }

    /// How far ahead the directory is read: by the room left for a
    /// READDIR; for a READDIRPLUS whose entries are looked at, a fifth of
    /// it.
    #[test]
    fn the_room_said_is_what_the_entries_to_come_take_in_the_directory() {
        let mut names = DirReply::names(1, 1000, &attributes(8)).unwrap().unwrap();
        assert_eq!(names.room(), 1000 - EMPTY);
        let mut looks = 0;
        offer(&mut names, Which::Entry, b"abcd", None, &mut looks);
        assert_eq!((names.room(), looks), (1000 - EMPTY - 28, 0));

        let mut looked = plus(1000, true);
        assert_eq!(looked.room(), (1000 - EMPTY) / 5);
        offer(&mut looked, Which::Entry, b"abcd", Some(32), &mut looks);
        assert_eq!(looked.room(), (1000 - EMPTY - 156) / 5);
        let mut bare = plus(1000, false);
        assert_eq!(bare.room(), 1000 - EMPTY);
        offer(&mut bare, Which::Entry, b"abcd", Some(32), &mut looks);
        assert_eq!((bare.room(), looks), (1000 - EMPTY - 36, 1));
    }

    /// A listing's failure is answered by the OS error it failed with,
    /// through the mapping every procedure shares, and with one of the
    /// statuses RFC 1813 lists for READDIR and READDIRPLUS, or
    /// NFS3ERR_JUKEBOX for the two failures that pass by themselves: what
    /// the mapping answers otherwise for other procedures (NFS3ERR_PERM,
    /// NFS3ERR_NOENT, NFS3ERR_INVAL, EAGAIN's NFS3ERR_JUKEBOX,
    /// NFS3ERR_NOSPC, NFS3ERR_NOTSUPP) is NFS3ERR_ACCES for EPERM and
    /// NFS3ERR_IO for the rest here.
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
            (libc::ENOKEY, nfsstat3::NFS3ERR_ACCES),
            (libc::EAGAIN, nfsstat3::NFS3ERR_IO),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
            (libc::ENOENT, nfsstat3::NFS3ERR_IO),
            (libc::EINVAL, nfsstat3::NFS3ERR_IO),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ETIMEDOUT, nfsstat3::NFS3ERR_JUKEBOX),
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
