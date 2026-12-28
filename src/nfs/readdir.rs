// NFS READDIR Procedure (16)
//
// Lists a directory from a position, into a reply of at most `count`
// bytes: `dir_reply` has what the reply holds and why (the limit, the
// cookie and its verifier, NFS3ERR_TOOSMALL, names that are not UTF-8),
// `crate::fsal::listing` what a position is and what it promises.
//
// `.` and `..` are listed with the rest, where the directory has them:
// RFC 1813 does not ask for them, nfsd sends them (it encodes whatever
// the filesystem gives, fs/nfsd/nfs3xdr.c, `nfs3svc_encode_entry3`), and
// the Linux NFSv3 client makes up neither, so a raw readdir (opendir and
// readdir, as the check in ci/nfstest.sh does) shows what the server
// sent; an `ls -a` may add them itself.

use anyhow::Result;
use bytes::BytesMut;
use tracing::{debug, warn};

use crate::fsal::listing::{self, DirCookie};
use crate::fsal::{NfsBackend, Requires};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;
use super::dir_reply::{self, DirReply};

/// Handle NFS READDIR request
///
/// # Arguments
/// * `xid` - Transaction ID from RPC call
/// * `args_data` - Serialized READDIR3args
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply with READDIR3res
pub async fn handle_readdir(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS READDIR: xid={}", xid);

    // Parse arguments
    let args = NfsMessage::deserialize_readdir3args(args_data)?;

    debug!(
        "  dir handle: {} bytes, cookie: {:#x}, count: {}",
        args.dir.0.len(),
        args.cookie,
        args.count
    );

    // Listing needs a directory, and read permission on it: nfsd's
    // `nfsd_open` of the directory with `NFSD_MAY_READ`, for which the
    // owner has no override (fs/nfsd/vfs.c, `nfsd_readdir`, `nfsd_open`).
    let dir = match super::access_check::require(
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
            debug!("READDIR denied: {:?}", status);
            return dir_reply::failed(xid, status, None);
        }
    };

    let Some(reply) = DirReply::names(xid, args.count, &dir)? else {
        debug!("READDIR: no reply fits a count of {}", args.count);
        return dir_reply::failed(xid, nfsstat3::NFS3ERR_TOOSMALL, Some(&dir));
    };
    let from = DirCookie::from_wire(args.cookie);
    let listing = match listing::list(filesystem, &args.dir.0, from, reply).await {
        Ok(listing) => listing,
        Err(e) => {
            let status = dir_reply::status_of(&e);
            warn!("READDIR failed: {:?}: {:#}", status, e);
            return dir_reply::failed(xid, status, Some(&dir));
        }
    };

    // One line for the request, whatever the directory holds: a
    // directory full of names that cannot be sent must not fill the log.
    let (entries, left_out, _) = listing.sink.counts();
    debug!(
        "READDIR: {} entries, {} left out for their names, {:?}",
        entries, left_out, listing.ended
    );
    match listing.sink.finish(listing.ended) {
        Ok(reply) => Ok(reply),
        Err(status) => {
            debug!("READDIR: no entry fits a count of {}", args.count);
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
    use crate::protocol::dir_reply_check as check;
    use crate::protocol::v3::nfs::{READDIR3resok, post_op_attr};

    /// The bytes of a READDIR3resok with no entry, and of an entry named
    /// `name`: as RFC 1813 3.3.16 has them, said again here.
    const EMPTY: usize = (4 + 84) + 8 + (4 + 4);
    fn entry_size(name: &str) -> usize {
        4 + 8 + (4 + name.len().next_multiple_of(4)) + 8
    }

    fn export(path: &Path) -> LocalFilesystem {
        LocalFilesystem::new(path, 1, HandleKey::for_test()).unwrap()
    }

    fn touch(dir: &Path, name: &str) {
        std::fs::write(dir.join(name), b"").unwrap();
    }

    fn ino(path: &Path) -> u64 {
        std::fs::symlink_metadata(path).unwrap().ino()
    }

    /// READDIR3args.
    fn args(dir: &[u8], cookie: u64, verifier: [u8; 8], count: u32) -> Vec<u8> {
        let mut args = (dir.len() as u32).to_be_bytes().to_vec();
        args.extend_from_slice(dir);
        args.resize(args.len().next_multiple_of(4), 0);
        args.extend_from_slice(&cookie.to_be_bytes());
        args.extend_from_slice(&verifier);
        args.extend_from_slice(&count.to_be_bytes());
        args
    }

    /// The reply to a READDIR of `dir` by the superuser.
    async fn reply(fs: &dyn NfsBackend, dir: &[u8], cookie: u64, count: u32) -> Vec<u8> {
        let args = args(dir, cookie, [0; 8], count);
        let reply = handle_readdir(7, &args, fs, &Credentials::root()).await;
        reply.unwrap().to_vec()
    }

    /// The result of a READDIR that has to answer NFS3_OK, held to the
    /// generated code, and how many bytes it has.
    async fn listed(
        fs: &dyn NfsBackend,
        dir: &[u8],
        cookie: u64,
        count: u32,
    ) -> (READDIR3resok, usize) {
        let reply = reply(fs, dir, cookie, count).await;
        (check::readdir_ok(7, &reply), reply.len() - 28)
    }

    /// The status of a READDIR that has to fail, and whether its reply
    /// carries the directory's attributes.
    async fn refused(fs: &dyn NfsBackend, dir: &[u8], cookie: u64, count: u32) -> (u32, bool) {
        let reply = reply(fs, dir, cookie, count).await;
        let (status, attributes) = check::readdir_failed(7, &reply);
        (
            status,
            matches!(attributes, post_op_attr::ATTRIBUTES_FOLLOW(_)),
        )
    }

    /// The whole of `dir`, `count` bytes a call: every entry in the order
    /// given, and how many calls it took.
    async fn whole(
        fs: &dyn NfsBackend,
        dir: &[u8],
        count: u32,
    ) -> (Vec<(u64, String, u64)>, usize) {
        let mut all = Vec::new();
        let mut cookie = 0;
        for calls in 1.. {
            let (result, length) = listed(fs, dir, cookie, count).await;
            assert!(length <= count as usize, "{length} bytes for {count}");
            let entries = check::names(&result);
            if let Some((_, _, last)) = entries.last() {
                cookie = *last;
            }
            all.extend(entries);
            if result.reply.eof {
                return (all, calls);
            }
            assert!(calls < 10_000, "a listing that does not end");
        }
        unreachable!()
    }

    /// A directory is listed with `.` and `..` among its entries, each
    /// with its number (`..` of the export's root with the root's own,
    /// though the export is a directory of a larger filesystem), a cookie
    /// that is the position after it, a zero verifier, and the
    /// attributes of the directory.
    #[tokio::test]
    async fn a_directory_is_listed_with_itself_and_its_parent() {
        let base = TempDir::new().unwrap();
        let at = base.path().join("export");
        std::fs::create_dir_all(at.join("sub")).unwrap();
        for name in ["a", "b"] {
            touch(&at, name);
        }
        touch(&at.join("sub"), "inside");
        let fs = export(&at);
        let root = fs.root_file_handle();
        assert_ne!(ino(base.path()), ino(&at));

        let (result, length) = listed(&fs, &root, 0, 4096).await;
        let mut entries = check::names(&result);
        assert_eq!(
            length,
            EMPTY
                + entries
                    .iter()
                    .map(|(_, name, _)| entry_size(name))
                    .sum::<usize>()
        );
        assert!(result.reply.eof);
        assert_eq!(result.cookieverf.0, [0; 8]);
        let post_op_attr::ATTRIBUTES_FOLLOW(dir) = result.dir_attributes else {
            panic!("no attributes of the directory");
        };
        assert_eq!(dir.fileid, ino(&at));
        let mut cookies: Vec<u64> = entries.iter().map(|(_, _, cookie)| *cookie).collect();
        assert!(!cookies.contains(&0));
        cookies.sort_unstable();
        cookies.dedup();
        assert_eq!(cookies.len(), 5);
        entries.sort_by(|a, b| a.1.cmp(&b.1));
        let numbered: Vec<(u64, &str)> = entries
            .iter()
            .map(|(fileid, name, _)| (*fileid, name.as_str()))
            .collect();
        assert_eq!(
            numbered,
            [
                (ino(&at), "."),
                (ino(&at), ".."),
                (ino(&at.join("a")), "a"),
                (ino(&at.join("b")), "b"),
                (ino(&at.join("sub")), "sub"),
            ]
        );

        // Below the root, `..` is the parent.
        let sub = fs.lookup(&root, &checked_lookup("sub")).await.unwrap();
        let (result, _) = listed(&fs, &sub, 0, 4096).await;
        let mut entries = check::names(&result);
        entries.sort_by(|a, b| a.1.cmp(&b.1));
        let numbered: Vec<(u64, &str)> = entries
            .iter()
            .map(|(fileid, name, _)| (*fileid, name.as_str()))
            .collect();
        assert_eq!(
            numbered,
            [
                (ino(&at.join("sub")), "."),
                (ino(&at), ".."),
                (ino(&at.join("sub/inside")), "inside"),
            ]
        );
    }

    /// `count` bounds the bytes of the result, all of them, and a reply
    /// holds every entry that fits it and no more: for names of every
    /// length a name has, 1 to 255 bytes, and so every padding, and for
    /// every count from none to a few entries' worth. Not even the first
    /// entry fitting is NFS3ERR_TOOSMALL, with the directory's
    /// attributes. Every reply is held to the generated code.
    #[tokio::test]
    async fn a_reply_holds_what_fits_its_count_and_no_more() {
        let tree = TempDir::new().unwrap();
        for length in 1..=255 {
            touch(tree.path(), &"n".repeat(length));
        }
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        let (all, length) = listed(&fs, &root, 0, 1 << 20).await;
        assert!(all.reply.eof);
        let all = check::names(&all);
        assert_eq!(all.len(), 257);
        let sizes: Vec<usize> = all.iter().map(|(_, name, _)| entry_size(name)).collect();
        assert_eq!(length, EMPTY + sizes.iter().sum::<usize>());
        let mut lengths: Vec<usize> = all.iter().map(|(_, name, _)| name.len()).collect();
        lengths.sort_unstable();
        assert_eq!(lengths, [vec![1, 1, 2], (2..=255).collect()].concat());

        // From the start, every count up to a few entries' worth; and
        // from the middle of the directory, where the names differ.
        for (from, counts) in [(0, 0..=1300), (100, 0..=700), (200, 0..=700)] {
            let cookie = if from == 0 { 0 } else { all[from - 1].2 };
            for count in counts {
                // How many of the entries from there fit.
                let mut fit = 0;
                let mut bytes = EMPTY;
                while fit < 257 - from && bytes + sizes[from + fit] <= count {
                    bytes += sizes[from + fit];
                    fit += 1;
                }
                if fit == 0 {
                    assert_eq!(
                        refused(&fs, &root, cookie, count as u32).await,
                        (nfsstat3::NFS3ERR_TOOSMALL as u32, true),
                        "{count} bytes from {from}"
                    );
                    continue;
                }
                let (result, length) = listed(&fs, &root, cookie, count as u32).await;
                assert_eq!(length, bytes, "{count} bytes from {from}");
                assert!(!result.reply.eof);
                assert_eq!(check::names(&result), all[from..from + fit]);
            }
        }
    }

    /// The end of the directory is told with its last entry and not
    /// before: a reply that the last entry does not fit says there is
    /// more, and a listing taken up after the last entry is empty and at
    /// the end.
    #[tokio::test]
    async fn the_end_is_told_with_the_last_entry() {
        let tree = TempDir::new().unwrap();
        for name in ["one", "two", "three"] {
            touch(tree.path(), name);
        }
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        let (all, length) = listed(&fs, &root, 0, 4096).await;
        let entries = check::names(&all);
        assert_eq!(entries.len(), 5);

        // Exactly full: everything, and the end. And the reply is the one
        // buffer it was written into, made as large as the count allows
        // and no larger: full, it has no room left and was never grown.
        let (result, exact) = listed(&fs, &root, 0, length as u32).await;
        assert_eq!(exact, length);
        assert!(result.reply.eof);
        assert_eq!(check::names(&result), entries);
        let args = args(&root, 0, [0; 8], length as u32);
        let reply = handle_readdir(7, &args, &fs, &Credentials::root()).await;
        let reply = reply.unwrap();
        assert_eq!((reply.len(), reply.capacity()), (28 + length, 28 + length));

        // One byte less: all but the last, and more to come.
        let (result, _) = listed(&fs, &root, 0, length as u32 - 1).await;
        assert!(!result.reply.eof);
        assert_eq!(check::names(&result), entries[..4]);
        let (result, _) = listed(&fs, &root, entries[3].2, 4096).await;
        assert!(result.reply.eof);
        assert_eq!(check::names(&result), entries[4..]);

        // After the last: nothing, and the end, in a result of no entry.
        let (result, length) = listed(&fs, &root, entries[4].2, EMPTY as u32).await;
        assert!(result.reply.eof);
        assert_eq!(check::names(&result), []);
        assert_eq!(length, EMPTY);
        assert_eq!(
            refused(&fs, &root, entries[4].2, EMPTY as u32 - 1).await,
            (nfsstat3::NFS3ERR_TOOSMALL as u32, true)
        );
    }

    /// A reply holds no more than the server's own limit, whatever count
    /// asks: of a directory that has more, as much as fits it.
    #[tokio::test]
    async fn a_reply_is_never_longer_than_the_servers_limit() {
        let tree = TempDir::new().unwrap();
        // 4000 names of 255 bytes: 280 bytes an entry, more than 1 MiB.
        for at in 0..4000 {
            touch(tree.path(), &format!("{at:0>255}"));
        }
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        for count in [u32::MAX, MAX_DIR_REPLY + 1, MAX_DIR_REPLY] {
            let reply = reply(&fs, &root, 0, count).await;
            assert_eq!(check::status(&reply), nfsstat3::NFS3_OK as u32);
            let (entries, eof) = check::raw_names(7, &reply);
            assert!(!eof);
            let length = reply.len() - 28;
            let sum: usize = entries
                .iter()
                .map(|entry| 4 + 8 + 4 + entry.name.len().next_multiple_of(4) + 8)
                .sum();
            assert_eq!(length, EMPTY + sum);
            let limit = MAX_DIR_REPLY as usize;
            assert!(length <= limit && length > limit - 280, "{length}");
        }
    }

    /// A listing made in many replies gives every entry once, in the
    /// order of the whole, and a cookie's verifier is not looked at: the
    /// reply's is zero whatever the request's.
    #[tokio::test]
    async fn a_listing_is_taken_up_by_its_cookie_whatever_the_verifier() {
        let tree = TempDir::new().unwrap();
        for at in 0..200 {
            touch(tree.path(), &format!("entry-{at:03}"));
        }
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        let (all, calls) = whole(&fs, &root, 1 << 20).await;
        assert_eq!((all.len(), calls), (202, 1));
        for count in [EMPTY as u32 + 36, 512, 1024, 4096] {
            let (joined, calls) = whole(&fs, &root, count).await;
            assert_eq!(joined, all, "{count}");
            assert!(calls > 1, "{count}");
        }
        for verifier in [[0; 8], [0xab; 8]] {
            let args = args(&root, all[100].2, verifier, 1 << 20);
            let reply = handle_readdir(7, &args, &fs, &Credentials::root()).await;
            let result = check::readdir_ok(7, &reply.unwrap());
            assert_eq!(result.cookieverf.0, [0; 8]);
            assert_eq!(check::names(&result), all[101..]);
        }
    }

    /// Entries removed, added and renamed while a directory is listed in
    /// many replies: every entry there throughout is listed exactly once,
    /// and one pass of "list a reply, remove what it listed" leaves the
    /// directory empty.
    #[tokio::test]
    async fn a_listing_holds_while_the_directory_changes() {
        let tree = TempDir::new().unwrap();
        let t = tree.path();
        for at in 0..300 {
            touch(t, &format!("kept-{at:03}"));
            touch(t, &format!("doomed-{at:03}"));
        }
        let fs = export(t);
        let root = fs.root_file_handle();
        let mut seen: Vec<String> = Vec::new();
        let (mut cookie, mut calls) = (0, 0);
        loop {
            let (result, _) = listed(&fs, &root, cookie, 700).await;
            let entries = check::names(&result);
            calls += 1;
            assert!(calls < 10_000, "a listing that does not end");
            cookie = entries.last().map_or(cookie, |(_, _, cookie)| *cookie);
            for (_, name, _) in &entries {
                // What was listed goes, where it is doomed ...
                if name.starts_with("doomed") {
                    std::fs::remove_file(t.join(name)).unwrap();
                }
            }
            seen.extend(entries.into_iter().map(|(_, name, _)| name));
            if result.reply.eof {
                break;
            }
            // ... and so does some of what was not, while others come
            // and one changes its name.
            let _ = std::fs::remove_file(t.join(format!("doomed-{:03}", 299 - calls)));
            touch(t, &format!("added-{calls:03}"));
            if calls == 1 {
                std::fs::rename(t.join("kept-000"), t.join("renamed")).unwrap();
            }
        }
        assert!(calls > 10, "{calls}");
        for at in 1..300 {
            let name = format!("kept-{at:03}");
            assert_eq!(
                seen.iter().filter(|seen| **seen == name).count(),
                1,
                "{name}"
            );
        }
        for dot in [".", ".."] {
            assert_eq!(seen.iter().filter(|seen| *seen == dot).count(), 1, "{dot}");
        }

        // One pass of list and remove.
        let emptied = t.join("emptied");
        std::fs::create_dir(&emptied).unwrap();
        for at in 0..500 {
            touch(&emptied, &format!("entry-{at:03}"));
        }
        let dir = fs.lookup(&root, &checked_lookup("emptied")).await.unwrap();
        let mut cookie = 0;
        for calls in 0.. {
            assert!(calls < 10_000, "a listing that does not end");
            let (result, _) = listed(&fs, &dir, cookie, 1024).await;
            for (_, name, last) in check::names(&result) {
                if name != "." && name != ".." {
                    std::fs::remove_file(emptied.join(name)).unwrap();
                }
                cookie = last;
            }
            if result.reply.eof {
                break;
            }
        }
        assert_eq!(std::fs::read_dir(&emptied).unwrap().count(), 0);
    }

    /// A name that is not UTF-8 is listed as it is, byte for byte, as
    /// nfsd lists it, and each such name is its own (128 names of one
    /// byte from 0x80 up are 128 names, not one); the longest, 255 bytes,
    /// too. The listing does not fail, and every name it gives is one a
    /// LOOKUP finds.
    #[tokio::test]
    async fn a_name_that_is_not_utf8_is_listed_as_it_is() {
        let tree = TempDir::new().unwrap();
        let t = tree.path();
        touch(t, "plain");
        let odd = |bytes: &[u8]| t.join(std::ffi::OsStr::from_bytes(bytes));
        let mut made: Vec<Vec<u8>> = vec![b"caf\xe9".to_vec(), vec![0xff; 85], vec![0xfe; 255]];
        made.extend((0x80..=0xff).map(|byte: u8| vec![byte]));
        for name in &made {
            std::fs::write(odd(name), b"").unwrap();
        }
        let fs = export(t);
        let root = fs.root_file_handle();
        let sent = reply(&fs, &root, 0, 1 << 20).await;
        // Held to the generated decoder all the same.
        check::readdir_ok(7, &sent);
        let (entries, eof) = check::raw_names(7, &sent);
        assert!(eof);
        let mut names: Vec<Vec<u8>> = entries.into_iter().map(|entry| entry.name).collect();
        names.sort();
        let mut wanted = made.clone();
        wanted.extend([b".".to_vec(), b"..".to_vec(), b"plain".to_vec()]);
        wanted.sort();
        assert_eq!(names, wanted);
        for name in &made {
            let found = fs.lookup(&root, &checked_lookup(name)).await.unwrap();
            assert_eq!(fs.getattr(&found).await.unwrap().fileid, ino(&odd(name)));
        }
        // A count the entries fill exactly holds them all.
        let fitting = EMPTY
            + names
                .iter()
                .map(|name| 4 + 8 + (4 + name.len().next_multiple_of(4)) + 8)
                .sum::<usize>();
        let (result, length) = listed(&fs, &root, 0, fitting as u32).await;
        assert_eq!(length, fitting);
        assert!(result.reply.eof);
    }

    /// What is not listed, and what it is answered: a handle that is no
    /// directory's, a caller who may not read the directory, a cookie
    /// that is no position, a count nothing fits, a directory that cannot
    /// be read or is gone. A failure after the directory was held carries
    /// its attributes.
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
        let args = args(&private, 0, [0; 8], 4096);
        let reply = handle_readdir(7, &args, &fs, &stranger).await.unwrap();
        let (status, _) = check::readdir_failed(7, &reply);
        assert_eq!(status, nfsstat3::NFS3ERR_ACCES as u32);
        let reply = handle_readdir(7, &args, &fs, &Credentials::sys(owner, 65000)).await;
        check::readdir_ok(7, &reply.unwrap());

        for cookie in [u64::MAX, 1 << 63] {
            assert_eq!(
                refused(&fs, &root, cookie, 4096).await,
                (nfsstat3::NFS3ERR_BAD_COOKIE as u32, true),
                "{cookie:#x}"
            );
        }

        for count in [0, EMPTY as u32 - 1, EMPTY as u32, EMPTY as u32 + 27] {
            assert_eq!(
                refused(&fs, &root, 0, count).await,
                (nfsstat3::NFS3ERR_TOOSMALL as u32, true),
                "{count}"
            );
        }
        let (result, _) = listed(&fs, &root, 0, EMPTY as u32 + 28).await;
        assert_eq!(check::names(&result).len(), 1);

        fs.fail(Op::Readdir, std::io::ErrorKind::Other);
        assert_eq!(
            refused(&fs, &root, 0, 4096).await,
            (nfsstat3::NFS3ERR_IO as u32, true)
        );
        fs.fail(Op::Readdir, std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            refused(&fs, &root, 0, 4096).await,
            (nfsstat3::NFS3ERR_ACCES as u32, true)
        );
        fs.fail(Op::Readdir, std::io::ErrorKind::NotADirectory);
        assert_eq!(
            refused(&fs, &root, 0, 4096).await,
            (nfsstat3::NFS3ERR_NOTDIR as u32, true)
        );
        fs.refuse(Op::Readdir, Unusable::Gone);
        assert_eq!(
            refused(&fs, &root, 0, 4096).await,
            (nfsstat3::NFS3ERR_STALE as u32, true)
        );
        fs.refuse(Op::Readdir, Unusable::Malformed);
        assert_eq!(
            refused(&fs, &root, 0, 4096).await,
            (nfsstat3::NFS3ERR_BADHANDLE as u32, true)
        );

        // The directory not had for the gate to judge, for want of memory
        // and for want of a descriptor.
        for (errno, status) in [
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EMFILE, nfsstat3::NFS3ERR_IO),
        ] {
            fs.fail_with(Op::Look, errno);
            let answered = refused(&fs, &root, 0, 4096).await;
            assert_eq!(answered, (status as u32, false), "{errno}");
        }
    }

    /// The local backend's own read of the directory, refused by the
    /// kernel half-way through a listing: for want of memory, or by a
    /// device that did not answer in time, it is asked again, as nfsd has
    /// it (`nfsd_buffered_readdir`, fs/nfsd/vfs.c: `nfserrno` of what
    /// `iterate_dir` gave), with the directory's attributes; for anything
    /// else it is NFS3ERR_IO. Asked again, the listing goes on from the
    /// client's cookie: what it gives in all is what one that met no
    /// failure gives.
    #[tokio::test]
    async fn a_directory_not_read_for_want_of_memory_is_asked_again() {
        use crate::test_refused_calls::Call;
        let tree = TempDir::new().unwrap();
        for n in 0..40 {
            touch(tree.path(), &format!("entry-{n:02}"));
        }
        let fs = export(tree.path());
        let root = fs.root_file_handle();
        let (all, _) = whole(&fs, &root, 4096).await;
        let (first, _) = listed(&fs, &root, 0, 512).await;
        let mut got = check::names(&first);
        assert!(!got.is_empty() && !first.reply.eof);
        let cookie = got[got.len() - 1].2;

        let mut answered = Vec::new();
        let mut wanted = Vec::new();
        for (errno, status) in [
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ETIMEDOUT, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EAGAIN, nfsstat3::NFS3ERR_IO),
            (libc::ENFILE, nfsstat3::NFS3ERR_IO),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
        ] {
            let (fs, root) = (&fs, &root);
            let answer = crate::test_refused_calls::refused(Call::ReadDirectory, errno, || {
                refused(fs, root, cookie, 4096)
            });
            answered.push((errno, answer));
            wanted.push((errno, (status as u32, true)));
        }
        assert_eq!(answered, wanted);

        let (rest, _) = listed(&fs, &root, cookie, 4096).await;
        assert!(rest.reply.eof);
        got.extend(check::names(&rest));
        assert_eq!(got, all);
    }
}
