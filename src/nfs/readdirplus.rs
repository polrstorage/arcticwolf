// NFS READDIRPLUS Procedure (17)
//
// READDIR, with the handle and the attributes of each entry: what a
// client would otherwise ask a LOOKUP an entry for. `dir_reply` has what
// the reply holds and why (its two limits, which entries are looked at
// and what is sent for one that cannot be), `readdir` what the two
// procedures share.

use anyhow::Result;
use bytes::BytesMut;
use tracing::{debug, warn};

use crate::fsal::listing::{self, DirCookie};
use crate::fsal::{NfsBackend, Requires};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;
use super::dir_reply::{self, DirReply};

/// Handle NFS READDIRPLUS request
///
/// # Arguments
/// * `xid` - Transaction ID from RPC call
/// * `args_data` - Serialized READDIRPLUS3args
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply with READDIRPLUS3res
pub async fn handle_readdirplus(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS READDIRPLUS: xid={}", xid);

    // Parse arguments
    let args = NfsMessage::deserialize_readdirplus3args(args_data)?;

    debug!(
        "  dir handle: {} bytes, cookie: {:#x}, dircount: {}, maxcount: {}",
        args.dir.0.len(),
        args.cookie,
        args.dircount,
        args.maxcount
    );

    // Listing needs a directory, and read permission on it, as READDIR
    // does. Handing out the entries' handles and attributes is what
    // LOOKUP does, so that part also needs search permission: without it
    // the reply carries the names, and reading an entry still has to go
    // through LOOKUP, which refuses. nfsd comes to the same: it lists
    // with `NFSD_MAY_READ` and looks each entry up as the caller
    // (`dir_reply::DirReply::plus`).
    let (dir, on) = match super::access_check::require_seen(
        filesystem,
        &args.dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Serves,
        super::perm::READ,
    )
    .await
    {
        Ok(dir) => dir,
        Err(status) => {
            debug!("READDIRPLUS denied: {:?}", status);
            return dir_reply::failed(xid, status, None);
        }
    };
    let who = super::access_check::identity_for(filesystem, &args.dir.0, cred);
    let looks = crate::fsal::access::allows(&on, &who, super::perm::EXEC);

    // `args.dircount` bounds nothing: `dir_reply` says why.
    let Some(reply) = DirReply::plus(xid, args.maxcount, &dir, looks)? else {
        debug!("READDIRPLUS: no reply fits a maxcount of {}", args.maxcount);
        return dir_reply::failed(xid, nfsstat3::NFS3ERR_TOOSMALL, Some(&dir));
    };
    let from = DirCookie::from_wire(args.cookie);
    let listing = match listing::list(filesystem, &args.dir.0, from, reply).await {
        Ok(listing) => listing,
        Err(e) => {
            let status = dir_reply::status_of(&e);
            warn!("READDIRPLUS failed: {:?}: {:#}", status, e);
            return dir_reply::failed(xid, status, Some(&dir));
        }
    };

    // One line for the request, whatever the directory holds. A look
    // that failed is in it, and counted for the export
    // (`ExportMetrics::listing_looks_failed`), not logged an entry: its
    // entry went out with neither handle nor attributes, and a server
    // short of something fails them all.
    let (entries, left_out, looked) = listing.sink.counts();
    debug!(
        "READDIRPLUS: {} entries, {} looked at ({} of the looks failed), \
         {} left out for their names, {:?}",
        entries, looked, listing.looks_failed, left_out, listing.ended
    );
    match listing.sink.finish(listing.ended) {
        Ok(reply) => Ok(reply),
        Err(status) => {
            debug!("READDIRPLUS: no entry fits a maxcount of {}", args.maxcount);
            dir_reply::failed(xid, status, Some(&dir))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    use tempfile::TempDir;

    use super::*;
    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{Filesystem, HandleKey, Unusable};
    use crate::limits::MAX_DIR_REPLY;
    use crate::protocol::dir_reply_check::{self as check, Plus};
    use crate::protocol::v3::nfs::{READDIRPLUS3resok, ftype3, post_op_attr};

    /// The bytes of a READDIRPLUS3resok with no entry: as RFC 1813 3.3.17
    /// has them, said again here.
    const EMPTY: usize = (4 + 84) + 8 + (4 + 4);

    fn export(path: &Path) -> LocalFilesystem {
        LocalFilesystem::new(path, 1, HandleKey::for_test()).unwrap()
    }

    fn touch(dir: &Path, name: &str) {
        std::fs::write(dir.join(name), b"").unwrap();
    }

    fn ino(path: &Path) -> u64 {
        std::fs::symlink_metadata(path).unwrap().ino()
    }

    /// READDIRPLUS3args.
    fn args(dir: &[u8], cookie: u64, dircount: u32, maxcount: u32) -> Vec<u8> {
        let mut args = (dir.len() as u32).to_be_bytes().to_vec();
        args.extend_from_slice(dir);
        args.resize(args.len().next_multiple_of(4), 0);
        args.extend_from_slice(&cookie.to_be_bytes());
        args.extend_from_slice(&[0xcd; 8]);
        args.extend_from_slice(&dircount.to_be_bytes());
        args.extend_from_slice(&maxcount.to_be_bytes());
        args
    }

    /// The reply to a READDIRPLUS of `dir` by `who`.
    async fn reply_to(
        fs: &dyn NfsBackend,
        who: &Credentials,
        dir: &[u8],
        cookie: u64,
        (dircount, maxcount): (u32, u32),
    ) -> Vec<u8> {
        let args = args(dir, cookie, dircount, maxcount);
        let reply = handle_readdirplus(7, &args, fs, who).await;
        reply.unwrap().to_vec()
    }

    /// The result of a READDIRPLUS by the superuser that has to answer
    /// NFS3_OK, held to the generated code, and how many bytes it has.
    /// `dircount` is `maxcount`, as the Linux client sends it from v5.18.
    async fn listed(
        fs: &dyn NfsBackend,
        dir: &[u8],
        cookie: u64,
        maxcount: u32,
    ) -> (READDIRPLUS3resok, usize) {
        let counts = (maxcount, maxcount);
        let reply = reply_to(fs, &Credentials::root(), dir, cookie, counts).await;
        let result = check::readdirplus_ok(7, &reply);
        assert_eq!(result.cookieverf.0, [0; 8]);
        (result, reply.len() - 28)
    }

    /// The status of a READDIRPLUS by the superuser that has to fail, and
    /// whether its reply carries the directory's attributes.
    async fn refused(fs: &dyn NfsBackend, dir: &[u8], cookie: u64, maxcount: u32) -> (u32, bool) {
        let counts = (maxcount, maxcount);
        let reply = reply_to(fs, &Credentials::root(), dir, cookie, counts).await;
        let (status, attributes) = check::readdirplus_failed(7, &reply);
        (
            status,
            matches!(attributes, post_op_attr::ATTRIBUTES_FOLLOW(_)),
        )
    }

    fn named<'a>(entries: &'a [Plus], name: &str) -> &'a Plus {
        let found: Vec<&Plus> = entries.iter().filter(|entry| entry.name == name).collect();
        assert_eq!(found.len(), 1, "{name}");
        found[0]
    }

    /// Every entry comes with the handle LOOKUP gives for its name and
    /// the attributes of the entry itself, a link as a link; `.` with the
    /// directory's; `..` with neither. The directory's attributes and a
    /// zero verifier come with the list.
    #[tokio::test]
    async fn every_entry_has_its_handle_and_its_attributes() {
        let tree = TempDir::new().unwrap();
        let t = tree.path();
        std::fs::write(t.join("file"), b"content").unwrap();
        std::fs::create_dir(t.join("dir")).unwrap();
        std::os::unix::fs::symlink("dir", t.join("to-dir")).unwrap();
        std::os::unix::fs::symlink("nothing", t.join("dangling")).unwrap();
        let fs = export(t);
        let root = fs.root_file_handle();

        let (result, length) = listed(&fs, &root, 0, 8192).await;
        assert!(result.reply.eof);
        let post_op_attr::ATTRIBUTES_FOLLOW(dir) = result.dir_attributes else {
            panic!("no attributes of the directory");
        };
        assert_eq!(dir.fileid, ino(t));
        let entries = check::plus(&result);
        assert_eq!(entries.len(), 6);
        assert_eq!(
            length,
            EMPTY + entries.iter().map(Plus::size).sum::<usize>()
        );

        let itself = named(&entries, ".");
        assert_eq!(itself.fileid, ino(t));
        assert_eq!(itself.handle.as_ref(), Some(&root));
        assert_eq!(itself.attributes.unwrap().fileid, ino(t));
        let parent = named(&entries, "..");
        assert_eq!(parent.fileid, ino(t));
        assert_eq!((parent.attributes, parent.handle.clone()), (None, None));
        for (name, ftype, size) in [
            ("file", ftype3::NF3REG, 7),
            (
                "dir",
                ftype3::NF3DIR,
                std::fs::metadata(t.join("dir")).unwrap().len(),
            ),
            ("to-dir", ftype3::NF3LNK, 3),
            ("dangling", ftype3::NF3LNK, 7),
        ] {
            let entry = named(&entries, name);
            let found = fs.lookup(&root, &checked_lookup(name)).await.unwrap();
            assert_eq!(entry.handle.as_ref(), Some(&found), "{name}");
            let attributes = entry.attributes.unwrap();
            assert_eq!(attributes.type_, ftype, "{name}");
            assert_eq!(attributes.size, size, "{name}");
            assert_eq!(attributes.fileid, ino(&t.join(name)), "{name}");
            assert_eq!(entry.fileid, attributes.fileid, "{name}");
        }
        let mut cookies: Vec<u64> = entries.iter().map(|entry| entry.cookie).collect();
        assert!(!cookies.contains(&0));
        cookies.sort_unstable();
        cookies.dedup();
        assert_eq!(cookies.len(), 6);
    }

    /// `maxcount` bounds the bytes of the result, all of them, and a
    /// reply holds every entry that fits it and no more: for names of
    /// every length, with handles and attributes and without, and for
    /// every count from none to a few entries' worth. Not even the first
    /// entry fitting is NFS3ERR_TOOSMALL. Every reply is held to the
    /// generated code.
    #[tokio::test]
    async fn a_reply_holds_what_fits_maxcount_and_no_more() {
        let tree = TempDir::new().unwrap();
        for length in 1..=255 {
            touch(tree.path(), &"n".repeat(length));
        }
        std::fs::set_permissions(tree.path(), PermissionsExt::from_mode(0o744)).unwrap();
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        let owner = std::fs::metadata(tree.path()).unwrap().uid();
        // The owner gets handles and attributes; a stranger, who may read
        // the directory and not search it, names.
        let stranger = Credentials::sys(owner.wrapping_add(1).max(1), 65000);
        for (who, looked_at) in [(Credentials::sys(owner, 65000), 256), (stranger, 1)] {
            let reply = reply_to(&fs, &who, &root, 0, (1 << 20, 1 << 20)).await;
            let all = check::readdirplus_ok(7, &reply);
            assert!(all.reply.eof);
            let all = check::plus(&all);
            assert_eq!(all.len(), 257);
            let sizes: Vec<usize> = all.iter().map(Plus::size).collect();
            assert_eq!(reply.len() - 28, EMPTY + sizes.iter().sum::<usize>());
            let with_handles = all.iter().filter(|entry| entry.handle.is_some()).count();
            assert_eq!(with_handles, looked_at);

            for (from, counts) in [(0, 0..=1500), (120, 0..=900), (230, 0..=900)] {
                let cookie = if from == 0 { 0 } else { all[from - 1].cookie };
                for count in counts {
                    let mut fit = 0;
                    let mut bytes = EMPTY;
                    while fit < 257 - from && bytes + sizes[from + fit] <= count {
                        bytes += sizes[from + fit];
                        fit += 1;
                    }
                    let counts = (count as u32, count as u32);
                    let reply = reply_to(&fs, &who, &root, cookie, counts).await;
                    if fit == 0 {
                        let (status, attributes) = check::readdirplus_failed(7, &reply);
                        assert_eq!(status, nfsstat3::NFS3ERR_TOOSMALL as u32, "{count}");
                        assert!(matches!(attributes, post_op_attr::ATTRIBUTES_FOLLOW(_)));
                        continue;
                    }
                    let result = check::readdirplus_ok(7, &reply);
                    assert_eq!(reply.len() - 28, bytes, "{count} bytes from {from}");
                    assert!(!result.reply.eof);
                    assert_eq!(
                        check::but_atime(&check::plus(&result)),
                        check::but_atime(&all[from..from + fit])
                    );
                }
            }
        }
    }

    /// `dircount` is not looked at: whatever it says, a reply is the one
    /// `maxcount` alone makes it, full to within an entry. That is
    /// nfsd's reading, chosen over RFC 1813's wording: `dir_reply` says
    /// why. Among what is sent here is what a Linux client before v5.18
    /// sends, an eighth of `maxcount`: less than the names and numbers of
    /// these replies take, so held to it they would be shorter.
    #[tokio::test]
    async fn dircount_changes_nothing_of_a_reply() {
        let tree = TempDir::new().unwrap();
        for at in 0..20 {
            touch(tree.path(), &format!("entry-{at:02}"));
        }
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        for maxcount in [1024, 2048, 1 << 20] {
            let (whole, length) = listed(&fs, &root, 0, maxcount).await;
            let eof = whole.reply.eof;
            let whole = check::plus(&whole);
            assert_eq!(eof, maxcount == 1 << 20);
            assert_eq!(eof, whole.len() == 22);
            if !eof {
                // Full to within an entry, which has at most 32 + 88 + 48
                // bytes here; and its names and numbers alone take more
                // than an eighth of `maxcount`.
                assert!(length <= maxcount as usize && length + 168 > maxcount as usize);
                let names: usize = whole
                    .iter()
                    .map(|entry| 4 + 8 + 4 + entry.name.len().next_multiple_of(4) + 8)
                    .sum();
                assert!(names > (maxcount >> 3) as usize, "{names} of {maxcount}");
            }
            for dircount in [0, 1, 36, maxcount >> 3, maxcount - 1, u32::MAX] {
                let counts = (dircount, maxcount);
                let reply = reply_to(&fs, &Credentials::root(), &root, 0, counts).await;
                assert_eq!(reply.len() - 28, length, "{dircount} of {maxcount}");
                let result = check::readdirplus_ok(7, &reply);
                assert_eq!(result.reply.eof, eof, "{dircount} of {maxcount}");
                assert_eq!(
                    check::but_atime(&check::plus(&result)),
                    check::but_atime(&whole),
                    "{dircount} of {maxcount}"
                );
            }
        }
    }

    /// A reply holds no more than the server's own limit, whatever
    /// maxcount asks: of a directory that has more, as much as fits it.
    #[tokio::test]
    async fn a_reply_is_never_longer_than_the_servers_limit() {
        let tree = TempDir::new().unwrap();
        // 3200 names of 255 bytes: more than 400 bytes an entry.
        for at in 0..3200 {
            touch(tree.path(), &format!("{at:0>255}"));
        }
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        for maxcount in [u32::MAX, MAX_DIR_REPLY + 1, MAX_DIR_REPLY] {
            let counts = (u32::MAX, maxcount);
            let reply = reply_to(&fs, &Credentials::root(), &root, 0, counts).await;
            assert_eq!(check::status(&reply), nfsstat3::NFS3_OK as u32);
            let length = reply.len() - 28;
            let limit = MAX_DIR_REPLY as usize;
            // An entry here has at most 280 + 88 + 72 bytes.
            assert!(length <= limit && length > limit - 440, "{length}");
            // Too many entries for the generated decoder: read by hand.
            let (entries, eof) = check::raw(7, &reply, true);
            assert!(!eof);
            let mut bytes = EMPTY;
            for entry in &entries {
                let dots = entry.name == b"." || entry.name == b"..";
                assert!(dots || entry.name.len() == 255, "{:?}", entry.name);
                let looked = entry.attributes.is_some() && entry.handle.is_some();
                assert!(looked || entry.name == b"..", "{:?}", entry.name);
                bytes += 4 + 8 + 4 + entry.name.len().next_multiple_of(4) + 8;
                bytes += entry.attributes.map_or(4, |_| 4 + 84);
                let handle = entry.handle.as_ref();
                bytes += handle.map_or(4, |handle| 4 + 4 + handle.len().next_multiple_of(4));
            }
            assert_eq!(length, bytes);
            assert!(entries.len() > 2400, "{}", entries.len());
        }
    }

    /// A directory of 100,000 entries, listed whole by each procedure in
    /// replies of 8 KiB and of the most a reply may be: every entry once,
    /// in as many replies as its bytes fill and no more. What a listing
    /// reads of the directory for each reply is held to that reply's size
    /// where the directory is read (`fsal::local::handles::calls`), so
    /// the time grows with the entries and not with their square; what
    /// the time is, `make measure` says (`crate::measure`).
    #[tokio::test]
    async fn a_large_directory_is_listed_in_as_many_replies_as_its_bytes_fill() {
        const ENTRIES: usize = 100_000;
        let tree = TempDir::new().unwrap();
        for at in 0..ENTRIES {
            touch(tree.path(), &format!("entry-{at:06}"));
        }
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        // An entry named so has 36 bytes in a READDIR reply, and at most
        // 88 for its attributes and 72 for its handle more in a
        // READDIRPLUS reply.
        for (plus, count, most) in [
            (false, 8192, 36),
            (false, MAX_DIR_REPLY, 36),
            (true, 8192, 196),
            (true, MAX_DIR_REPLY, 196),
        ] {
            let (mut cookie, mut replies, mut entries, mut bytes) = (0, 0, 0, 0);
            loop {
                let reply = if plus {
                    reply_to(&fs, &Credentials::root(), &root, cookie, (count, count)).await
                } else {
                    // READDIR3args: the same, less the second count.
                    let mut args = args(&root, cookie, count, 0);
                    args.truncate(args.len() - 4);
                    let who = Credentials::root();
                    let reply = super::super::readdir::handle_readdir(7, &args, &fs, &who);
                    reply.await.unwrap().to_vec()
                };
                assert_eq!(check::status(&reply), nfsstat3::NFS3_OK as u32);
                assert!(reply.len() - 28 <= count as usize);
                let (listed, eof) = check::raw(7, &reply, plus);
                replies += 1;
                assert!(replies < 10_000, "a listing that does not end");
                entries += listed.len();
                bytes += reply.len() - 28 - EMPTY;
                if let Some(last) = listed.last() {
                    cookie = last.cookie;
                }
                if eof {
                    break;
                }
            }
            assert_eq!(entries, ENTRIES + 2, "{plus} {count}");
            // Every reply but the last is full to within an entry.
            let fills = count as usize - EMPTY - most;
            assert!(replies <= bytes / fills + 1, "{replies} replies");
        }
    }

    /// A listing made in many replies gives every entry once, in the
    /// order of the whole, while entries already listed are removed: one
    /// pass of "list a reply, remove what it listed" empties a directory.
    #[tokio::test]
    async fn a_listing_is_taken_up_by_its_cookie_while_entries_go() {
        let tree = TempDir::new().unwrap();
        let t = tree.path();
        for at in 0..300 {
            touch(t, &format!("entry-{at:03}"));
        }
        let fs = export(t);
        let root = fs.root_file_handle();
        let (all, _) = listed(&fs, &root, 0, 1 << 20).await;
        let all = check::plus(&all);
        assert_eq!(all.len(), 302);

        let mut joined = Vec::new();
        let (mut cookie, mut calls) = (0, 0);
        loop {
            let (result, length) = listed(&fs, &root, cookie, 2048).await;
            assert!(length <= 2048);
            calls += 1;
            assert!(calls < 10_000, "a listing that does not end");
            for entry in check::plus(&result) {
                cookie = entry.cookie;
                if entry.name != "." && entry.name != ".." {
                    std::fs::remove_file(t.join(&entry.name)).unwrap();
                }
                joined.push(entry.name);
            }
            if result.reply.eof {
                break;
            }
        }
        assert!(calls > 20, "{calls}");
        let names: Vec<String> = all.into_iter().map(|entry| entry.name).collect();
        assert_eq!(joined, names);
        assert_eq!(std::fs::read_dir(t).unwrap().count(), 0);
    }

    /// An entry that is gone, or whose name leads to another object, by
    /// the time it is looked at is listed, by the number the directory
    /// had for it, with neither handle nor attributes; the entries around
    /// it have theirs.
    #[tokio::test]
    async fn an_entry_that_cannot_be_looked_at_is_listed_without_handle_or_attributes() {
        let tree = TempDir::new().unwrap();
        let t = tree.path().to_path_buf();
        for name in ["gone", "kept", "replaced"] {
            touch(&t, name);
        }
        let (gone, replaced) = (ino(&t.join("gone")), ino(&t.join("replaced")));
        let fs = FaultyBackend::new(export(&t));
        let root = fs.inner().root_file_handle();
        let at = t.clone();
        fs.as_listed(move |entry| match entry.name {
            b"gone" => std::fs::remove_file(at.join("gone")).unwrap(),
            b"replaced" => {
                std::fs::remove_file(at.join("replaced")).unwrap();
                std::fs::create_dir(at.join("replaced")).unwrap();
            }
            _ => {}
        });
        let (result, _) = listed(&fs, &root, 0, 8192).await;
        let entries = check::plus(&result);
        assert_eq!(entries.len(), 5);
        for (name, fileid) in [("gone", gone), ("replaced", replaced)] {
            let entry = named(&entries, name);
            assert_eq!(entry.fileid, fileid, "{name}");
            assert_eq!((entry.attributes, entry.handle.clone()), (None, None));
        }
        assert_ne!(ino(&t.join("replaced")), replaced);
        let kept = named(&entries, "kept");
        assert_eq!(kept.attributes.unwrap().fileid, kept.fileid);
        assert!(kept.handle.is_some());
    }

    /// A caller who may read the directory and not search it gets the
    /// names: no entry has a handle or attributes but the directory
    /// itself. One who may search it gets them.
    #[tokio::test]
    async fn without_search_permission_the_entries_are_names_only() {
        let tree = TempDir::new().unwrap();
        let dir = tree.path().join("listonly");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("f"), b"secret").unwrap();
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o744)).unwrap();
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        let handle = fs.lookup(&root, &checked_lookup("listonly")).await.unwrap();
        let owner = std::fs::metadata(&dir).unwrap().uid();
        let stranger = Credentials::sys(owner.wrapping_add(1).max(1), 65000);

        let counts = (8192, 8192);
        let who = Credentials::sys(owner, 65000);
        let reply = reply_to(&fs, &who, &handle, 0, counts).await;
        let entries = check::plus(&check::readdirplus_ok(7, &reply));
        let f = named(&entries, "f");
        assert!(f.attributes.is_some() && f.handle.is_some());

        let reply = reply_to(&fs, &stranger, &handle, 0, counts).await;
        let entries = check::plus(&check::readdirplus_ok(7, &reply));
        assert_eq!(entries.len(), 3);
        for entry in &entries {
            let itself = entry.name == ".";
            assert_eq!(entry.attributes.is_some(), itself, "{}", entry.name);
            assert_eq!(entry.handle.is_some(), itself, "{}", entry.name);
        }
        assert_eq!(named(&entries, ".").handle.as_ref(), Some(&handle));
    }

    /// A name that is not UTF-8 is listed as it is, byte for byte, with
    /// the handle and the attributes of the entry it names, as nfsd lists
    /// it; the longest, 255 bytes, too. The listing does not fail.
    #[tokio::test]
    async fn a_name_that_is_not_utf8_is_listed_as_it_is() {
        let tree = TempDir::new().unwrap();
        let t = tree.path();
        touch(t, "plain");
        let odd = |bytes: &[u8]| t.join(std::ffi::OsStr::from_bytes(bytes));
        let made: [&[u8]; 4] = [b"caf\xe9", &[0xff; 85], &[0xfe; 255], b"\x80"];
        for name in made {
            std::fs::write(odd(name), b"").unwrap();
        }
        let fs = export(t);
        let root = fs.root_file_handle();
        let counts = (1 << 20, 1 << 20);
        let sent = reply_to(&fs, &Credentials::root(), &root, 0, counts).await;
        // Held to the generated decoder all the same.
        check::readdirplus_ok(7, &sent);
        let (entries, eof) = check::raw(7, &sent, true);
        assert!(eof);
        let mut names: Vec<(&[u8], bool)> = entries
            .iter()
            .map(|entry| (&entry.name[..], entry.handle.is_some()))
            .collect();
        names.sort();
        let mut wanted: Vec<(&[u8], bool)> = made.iter().map(|name| (*name, true)).collect();
        wanted.extend([
            (&b"."[..], true),
            (&b".."[..], false),
            (&b"plain"[..], true),
        ]);
        wanted.sort();
        assert_eq!(names, wanted);
        for entry in &entries {
            assert_eq!(entry.attributes.is_some(), entry.handle.is_some());
            if made.contains(&&entry.name[..]) {
                let attributes = entry.attributes.as_ref().unwrap();
                assert_eq!(attributes.fileid, ino(&odd(&entry.name)));
                let found = fs
                    .lookup(&root, &checked_lookup(&entry.name))
                    .await
                    .unwrap();
                assert_eq!(entry.handle.as_ref(), Some(&found));
            }
        }
    }

    /// What is not listed, and what it is answered: a handle that is no
    /// directory's, a caller who may not read the directory, a cookie
    /// that is no position, a maxcount nothing fits, a directory that
    /// cannot be read or is gone. A failure after the directory was held
    /// carries its attributes.
    #[tokio::test]
    async fn what_is_not_listed_has_its_status() {
        let tree = TempDir::new().unwrap();
        let t = tree.path();
        touch(t, "file");
        std::fs::create_dir(t.join("private")).unwrap();
        std::fs::set_permissions(t.join("private"), PermissionsExt::from_mode(0o700)).unwrap();
        let fs = FaultyBackend::new(export(t));
        let root = fs.inner().root_file_handle();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
        let private = fs.lookup(&root, &checked_lookup("private")).await.unwrap();

        assert_eq!(
            refused(&fs, &file, 0, 4096).await,
            (nfsstat3::NFS3ERR_NOTDIR as u32, false)
        );

        let owner = std::fs::metadata(t.join("private")).unwrap().uid();
        let stranger = Credentials::sys(owner.wrapping_add(1).max(1), 65000);
        let reply = reply_to(&fs, &stranger, &private, 0, (4096, 4096)).await;
        let (status, _) = check::readdirplus_failed(7, &reply);
        assert_eq!(status, nfsstat3::NFS3ERR_ACCES as u32);

        for cookie in [u64::MAX, 1 << 63] {
            assert_eq!(
                refused(&fs, &root, cookie, 4096).await,
                (nfsstat3::NFS3ERR_BAD_COOKIE as u32, true),
                "{cookie:#x}"
            );
        }

        // The first entry here has a name of one or two bytes, a handle
        // and attributes: more than a result with nothing but its name.
        for maxcount in [0, EMPTY as u32 - 1, EMPTY as u32, EMPTY as u32 + 36] {
            assert_eq!(
                refused(&fs, &root, 0, maxcount).await,
                (nfsstat3::NFS3ERR_TOOSMALL as u32, true),
                "{maxcount}"
            );
        }

        fs.fail(Op::Readdir, std::io::ErrorKind::Other);
        assert_eq!(
            refused(&fs, &root, 0, 4096).await,
            (nfsstat3::NFS3ERR_IO as u32, true)
        );
        fs.refuse(Op::Readdir, Unusable::Gone);
        assert_eq!(
            refused(&fs, &root, 0, 4096).await,
            (nfsstat3::NFS3ERR_STALE as u32, true)
        );
    }

    /// A directory that cannot be read for want of memory is asked again,
    /// as READDIR's is. An entry that cannot be held for it is not: it
    /// goes out with neither handle nor attributes, in a listing that is
    /// NFS3_OK, as nfsd sends it (`svcxdr_encode_entry3_plus`,
    /// fs/nfsd/nfs3xdr.c: `out_noattrs` for whatever `compose_entry_fh`
    /// failed with), and the client asks for that entry alone.
    #[tokio::test]
    async fn want_of_memory_fails_a_listing_and_not_one_for_its_entries() {
        use crate::test_refused_calls::{Call, refused as with_refused};
        let tree = TempDir::new().unwrap();
        for name in ["one", "two", "three"] {
            touch(tree.path(), name);
        }
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        let (all, _) = listed(&fs, &root, 0, 4096).await;
        let all = check::plus(&all);

        let (looked, _) = with_refused(Call::Hold, libc::ENOMEM, || listed(&fs, &root, 0, 4096));
        assert!(looked.reply.eof);
        let looked = check::plus(&looked);
        assert_eq!(looked.len(), all.len());
        for (entry, whole) in looked.iter().zip(&all) {
            assert_eq!((&entry.name, entry.cookie), (&whole.name, whole.cookie));
            if !matches!(entry.name.as_str(), "." | "..") {
                assert!(whole.handle.is_some() && whole.attributes.is_some());
                assert!(entry.handle.is_none() && entry.attributes.is_none());
            }
        }

        let answered = [libc::ENOMEM, libc::ETIMEDOUT, libc::EIO]
            .map(|errno| with_refused(Call::ReadDirectory, errno, || refused(&fs, &root, 0, 4096)));
        assert_eq!(
            answered,
            [
                (nfsstat3::NFS3ERR_JUKEBOX as u32, true),
                (nfsstat3::NFS3ERR_JUKEBOX as u32, true),
                (nfsstat3::NFS3ERR_IO as u32, true),
            ]
        );
        let (again, _) = listed(&fs, &root, 0, 4096).await;
        assert_eq!(
            check::but_atime(&check::plus(&again)),
            check::but_atime(&all)
        );
    }
}
