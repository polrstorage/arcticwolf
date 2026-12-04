// Listing a directory
//
// A directory is listed from a position, entry by entry, into a sink the
// front end owns ([`Filesystem::readdir`]). The backend offers each entry
// with the position after it; the sink takes it or says it has no room,
// which ends the listing before that entry. Nothing else ends one: there
// is no count of entries, and no list of them is ever built. What a reply
// may hold is the front end's to say, in its own protocol's bytes, so the
// backend knows no limit and cannot pass one.
//
// The position ([`DirCookie`]) is the backend's own. For the local backend
// it is the kernel's: the `d_off` `getdents64(2)` gives with every entry,
// which `lseek(2)` on the directory takes back (`local::handles::calls`).
// That is what Linux nfsd sends as an NFS cookie (fs/nfsd/vfs.c,
// `nfsd_readdir`: `vfs_llseek` to the cookie, then `iterate_dir`;
// fs/nfsd/nfs3xdr.c, `nfs3svc_encode_cookie3`). Each filesystem makes it
// of something that stays true of an entry while other entries come and
// go: ext4 the hash of the name (fs/ext4/dir.c, `hash2pos`), XFS the
// entry's place in its data block (fs/xfs/xfs_dir2_readdir.c), btrfs the
// entry's index key (fs/btrfs/inode.c, `btrfs_real_readdir`), tmpfs the
// offset the entry was given when it was made (fs/libfs.c,
// `offset_readdir`). So a listing taken up at the position an earlier one
// ended with goes on with the entries that followed, whatever was added,
// removed or renamed meanwhile: an entry that is in the directory from
// the first call of a listing to its last is given exactly once (tested
// on ext4, XFS, btrfs and tmpfs, `local::listing_tests`).
//
// What is not promised, by this server or by nfsd, which reads the same
// positions:
//
// - an entry renamed while the directory is listed may be given under
//   both names, under one, or under neither: to the filesystem it is an
//   entry removed and another added (POSIX `readdir`: "If a file is
//   removed from or added to the directory after the most recent call to
//   opendir() or rewinddir(), whether a subsequent call to readdir()
//   returns an entry for that file is unspecified");
// - on ext4, two names with one hash have one position, and the kernel
//   keeps its place between them only in the open directory
//   (fs/ext4/dir.c, `call_filldir`: `extra_fname`). A listing that ends
//   between the two, and is taken up in another request, gives the first
//   again. The hash has 63 bits;
// - on ext4, `.` and `..` of a directory of one block are at the hashes
//   of their names, and at the two lowest positions once the directory
//   has an index (fs/ext4/namei.c, `ext4_htree_fill_tree`). A listing
//   under way while the directory grows past one block may miss them, or
//   give them twice. Every other entry keeps its position;
// - a position no listing gave is not told from one that a listing did
//   give: the listing starts wherever the kernel lands for it. Only a
//   position the kernel cannot take at all is refused
//   ([`CookieRefused`]).
//
// `.` and `..` are entries like any other, offered where the directory
// has them, which need not be first ([`Which`]). NFSv3 sends them (nfsd
// does, and the Linux NFSv3 client does not make them up); an NFSv4 front
// end leaves them out (RFC 8881 18.23.3: they "SHOULD NOT be returned"),
// and keeps the rest of this as it is: the position is its `cookie4`, an
// entry's number in the directory its `mounted_on_fileid`, and what a
// look gives is what its attribute bitmap is answered from. One thing
// more is its own to see to: the same section reserves the cookies 0, 1
// and 2 ("for READDIR results, cookie values of zero, one, and two SHOULD
// NOT be returned"), and a filesystem gives them: `.` has 1 on tmpfs and
// on btrfs, and `..` 2 on btrfs (measured, Linux 7.0). Those are the
// entries an NFSv4 listing leaves out, and nothing here promises that no
// other entry has one. (nfsd answers a request that carries 1 or 2
// NFS4ERR_BAD_COOKIE: fs/nfsd/nfs4proc.c, `nfsd4_readdir`.)

use std::any::Any;

use anyhow::Result;

use super::{FileAttributes, FileHandle, Filesystem};

/// A position in a directory: its start, or what a listing gave with an
/// entry ([`Entry::next`]), which takes the listing up after that entry.
/// It is the backend's to make and to read. A front end carries it to
/// and from its protocol as the number it is ([`from_wire`](Self::from_wire),
/// [`to_wire`](Self::to_wire): NFSv3's `cookie3`, NFSv4's `nfs_cookie4`)
/// and does nothing else with it: an entry has no number of its own in
/// the directory, and no position is one more than another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DirCookie(u64);

impl DirCookie {
    /// The start of a directory: what a protocol sends as 0 in its first
    /// request (RFC 1813 3.3.16: "This should be set to 0 in the first
    /// request to read the directory").
    pub const START: DirCookie = DirCookie(0);

    /// The position a client sent, or a backend read.
    pub const fn from_wire(cookie: u64) -> Self {
        Self(cookie)
    }

    /// The position, as a client is sent it and a backend seeks to it.
    pub const fn to_wire(self) -> u64 {
        self.0
    }
}

/// A position the backend cannot take a listing up from at all: the error
/// of a [`Filesystem::readdir`] given one ([`cookie_refused`] finds it).
/// For the local backend, one the kernel refuses to seek to. A position
/// that no listing gave, and that the kernel takes, is not refused: see
/// the top of this file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CookieRefused(pub DirCookie);

impl std::fmt::Display for CookieRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Refused as a position in a directory: {:#x}",
            self.0.to_wire()
        )
    }
}

impl std::error::Error for CookieRefused {}

/// Whether `error` is a listing refusing the position it was given
/// ([`CookieRefused`], anywhere in its chain).
pub fn cookie_refused(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<CookieRefused>().is_some())
}

/// What an entry of a listing is: the directory itself, its parent, or
/// an entry of its own. A front end says what it does with each: there is
/// no listing without the first two, and a protocol that does not send
/// them has to leave them out itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// `.`: the directory listed.
    Itself,
    /// `..`: its parent.
    Parent,
    /// An entry of the directory.
    Entry,
}

/// One entry, as the directory has it, offered to a [`DirSink`].
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    /// What it is.
    pub which: Which,
    /// Its name, as the directory has it: bytes, which need not be UTF-8
    /// (they come from the directory, not from a client).
    pub name: &'a [u8],
    /// The number the directory gives for it. For an entry that is a
    /// mount point it is the number of the directory mounted on, not of
    /// what is mounted there (NFSv4's `mounted_on_fileid`); nfsd sends
    /// the same number (fs/nfsd/nfs3xdr.c, `nfs3svc_encode_entry3`: the
    /// `ino` its `filldir` is given). For `..` of an export's root it is
    /// the root's own number: LOOKUP of `..` answers the root there
    /// ([`super::Boundary::ExportRoot`]), and the number of the directory
    /// above an export's root is not told. (nfsd sends it.) That is said
    /// of the root alone: `..` of a directory moved out of the export
    /// while a client holds its handle has the number of whatever
    /// directory it is in by then, as with nfsd (`local::handles::kernel`
    /// has the case, with what else such a handle still reaches).
    pub fileid: u64,
    /// The position after this entry: where a listing that ended with it
    /// is taken up.
    pub next: DirCookie,
}

/// What a look at an entry gives: its handle and its attributes, of one
/// object, held once for both.
#[derive(Clone, Debug)]
pub struct Looked {
    pub handle: FileHandle,
    pub attributes: FileAttributes,
}

/// Why a look at an entry gave nothing. NFSv3 answers all of them alike,
/// an entry with no attributes and no handle (the arms `post_op_attr` and
/// `post_op_fh3` have for it), as nfsd does (fs/nfsd/nfs3xdr.c,
/// `svcxdr_encode_entry3_plus`: `out_noattrs`); an NFSv4 front end tells
/// them apart (`rdattr_error`, RFC 8881 5.8.1.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotLooked {
    /// `..`: a listing does not look at the parent. Holding it means a
    /// walk up to the export root, a step and two system calls for each
    /// directory between, and one more descriptor than a request may hold
    /// (`local::DESCRIPTORS_PER_REQUEST`), to answer what LOOKUP of `..`
    /// answers when asked. nfsd gives the parent's handle and attributes
    /// (`compose_entry_fh`), but for an export's or a filesystem's root;
    /// the Linux client reads neither for `.` or `..` (fs/nfs/dir.c,
    /// `nfs_prime_dcache`).
    Parent,
    /// The entry was gone by the time it was looked at.
    Gone,
    /// The name led to another object than the one listed: one put at
    /// the name since the directory was read, or what is mounted there.
    /// nfsd's check (`compose_entry_fh`: `dchild->d_inode->i_ino != ino`).
    Another,
    /// What the name leads to is on another mounted filesystem
    /// ([`super::Boundary::OtherFilesystem`]): as nfsd, which gives a
    /// mount point no handle (`compose_entry_fh`: `d_mountpoint`).
    Elsewhere,
    /// The look failed, with an OS error of this kind.
    Failed(std::io::ErrorKind),
}

/// A look at the entry being offered: its handle and attributes, or why
/// there are none. A sink asks only for an entry it has room for: each
/// look costs the backend what a LOOKUP does (the local backend: four
/// system calls).
pub type Look<'a> = dyn FnMut() -> Result<Looked, NotLooked> + 'a;

/// What a sink did with the entry it was offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It has it: the listing goes on.
    Yes,
    /// It has no room for it. The listing ends before this entry, which
    /// the next listing, from the position of the last entry taken, is
    /// offered again.
    NoRoom,
}

/// Where the entries of a listing go: a front end's reply, being written.
/// The backend calls it from wherever it reads the directory (the local
/// backend, on the blocking pool), hence `Send` and no borrow.
pub trait DirSink: Any + Send {
    /// About how many bytes of entries, as a directory holds them (a
    /// name and some twenty bytes each), the sink still has room for:
    /// what the backend sizes its next read of the directory by, so that
    /// it reads little more than is taken. Any answer is safe.
    fn room(&self) -> usize;

    /// The next entry, and a way to look at it.
    fn entry(&mut self, entry: &Entry<'_>, look: &mut Look<'_>) -> Taken;
}

/// How a listing ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// Every entry from the position to the end of the directory was
    /// taken: there is nothing after the last one.
    EndOfDirectory,
    /// The sink had no room for an entry.
    NoRoom,
}

/// A listing made.
///
/// Nothing of the directory itself is in it. A front end whose answer
/// carries the directory's attributes (NFSv3's does, NFSv4's does not)
/// has them before it asks, from the check that let the caller list, and
/// builds its sink with them: so a sink has nothing to be told first, and
/// a backend nothing to forget.
pub struct Listing<S = Box<dyn DirSink>> {
    /// How it ended.
    pub ended: Ended,
    /// How many times the backend read the directory for it: what
    /// [`DirSink::room`] is there to keep few and small.
    pub reads: usize,
    /// How many looks the backend failed ([`NotLooked::Failed`]): entries
    /// that are there and could not be held, each sent without what the
    /// look was for. Not those that were gone, another object by then or
    /// across a mount point, which is how a directory is; one failure
    /// here is the server's (out of descriptors, say), and when every
    /// look fails a READDIRPLUS is a READDIR that nobody asked for.
    pub looks_failed: usize,
    /// The sink, given back.
    pub sink: S,
}

/// [`Filesystem::readdir`] with a sink of a type of the caller's, given
/// back as that type.
pub async fn list<S: DirSink>(
    backend: &(impl Filesystem + ?Sized),
    dir: &FileHandle,
    from: DirCookie,
    sink: S,
) -> Result<Listing<S>> {
    let listing = backend.readdir(dir, from, Box::new(sink)).await?;
    let sink: Box<dyn Any + Send> = listing.sink;
    let sink = sink
        .downcast::<S>()
        .map_err(|_| anyhow::anyhow!("a backend gave back another sink than it was given"))?;
    Ok(Listing {
        ended: listing.ended,
        reads: listing.reads,
        looks_failed: listing.looks_failed,
        sink: *sink,
    })
}

/// For tests: a sink that keeps what it is offered.
#[cfg(test)]
pub mod collect {
    use super::*;

    /// One entry a [`Collector`] took.
    #[derive(Clone, Debug)]
    pub struct Seen {
        pub which: Which,
        pub name: Vec<u8>,
        pub fileid: u64,
        pub next: DirCookie,
        /// What a look gave, when the collector looks.
        pub looked: Option<Result<Looked, NotLooked>>,
    }

    impl Seen {
        /// The name, which a test made and knows to be UTF-8.
        pub fn name(&self) -> String {
            String::from_utf8(self.name.clone()).unwrap()
        }
    }

    /// Takes up to `take` entries, looking at each when `look`.
    pub struct Collector {
        pub take: usize,
        pub look: bool,
        /// What `room` answers.
        pub room: usize,
        pub seen: Vec<Seen>,
        /// What to do just before an entry is looked at.
        pub before_look: Option<Box<dyn FnMut(&Entry<'_>) + Send>>,
    }

    impl Collector {
        /// Takes up to `take` entries, looking at none.
        pub fn taking(take: usize) -> Self {
            Self {
                take,
                look: false,
                room: 64 * 1024,
                seen: Vec::new(),
                before_look: None,
            }
        }

        /// Takes up to `take` entries, looking at each.
        pub fn looking(take: usize) -> Self {
            Self {
                look: true,
                ..Self::taking(take)
            }
        }
    }

    impl DirSink for Collector {
        fn room(&self) -> usize {
            self.room
        }

        fn entry(&mut self, entry: &Entry<'_>, look: &mut Look<'_>) -> Taken {
            if self.seen.len() >= self.take {
                return Taken::NoRoom;
            }
            let looked = self.look.then(|| {
                if let Some(before) = self.before_look.as_mut() {
                    before(entry);
                }
                look()
            });
            self.seen.push(Seen {
                which: entry.which,
                name: entry.name.to_vec(),
                fileid: entry.fileid,
                next: entry.next,
                looked,
            });
            Taken::Yes
        }
    }

    /// The whole of the directory `dir`, `at_a_time` entries a call: every
    /// entry, in the order given, and how many calls it took.
    pub async fn whole(
        backend: &(impl Filesystem + ?Sized),
        dir: &FileHandle,
        at_a_time: usize,
    ) -> Result<(Vec<Seen>, usize)> {
        let mut seen = Vec::new();
        let mut from = DirCookie::START;
        let mut calls = 0;
        loop {
            let listing = list(backend, dir, from, Collector::taking(at_a_time)).await?;
            calls += 1;
            if let Some(last) = listing.sink.seen.last() {
                from = last.next;
            }
            seen.extend(listing.sink.seen);
            if listing.ended == Ended::EndOfDirectory {
                return Ok((seen, calls));
            }
            assert!(calls < 20_000, "a listing that does not end");
        }
    }

    /// The names of the entries of `dir`, `.` and `..` left out, sorted.
    pub async fn names(
        backend: &(impl Filesystem + ?Sized),
        dir: &FileHandle,
    ) -> Result<Vec<String>> {
        let (seen, _) = whole(backend, dir, 1000).await?;
        let mut names: Vec<String> = seen
            .iter()
            .filter(|entry| entry.which == Which::Entry)
            .map(Seen::name)
            .collect();
        names.sort();
        Ok(names)
    }
}
