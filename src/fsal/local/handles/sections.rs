// Sections: what makes the attributes read around a change vouch for it
//
// A reply that carries an object's attributes from before a change and
// from after it (NFSv3's `wcc_data`, NFSv4's `change_info4`) tells the
// client that nothing else changed the object between the two reads.
// RFC 1813 2.6: "the server will need to be able to get the pre-operation
// attributes of the object, perform the intended modify operation, and
// then get the post-operation attributes atomically." nfsd does it under
// the inode's lock (`nfsd_unlink`, fs/nfsd/vfs.c: `inode_lock_nested`,
// `fh_fill_pre_attrs`, `vfs_unlink`, `fh_fill_post_attrs`, unlock, then
// `commit_metadata`). User space cannot hold the kernel's inode lock, so
// the server holds one of its own, which every change the server makes
// takes: a section.
//
// The rule. An operation takes the stripe of the object whose attributes
// before it answers with, and of every object whose content it changes or
// whose mode, owner or times it sets:
//
// - a change of a directory's entries (CREATE in its three modes, MKDIR,
//   SYMLINK, MKNOD, REMOVE, RMDIR, RENAME, LINK): that directory,
//   exclusive; RENAME both of its directories, in one call ([`Pair`]);
// - SETATTR's calls (the size, the mode, the owner, the times): the
//   object, exclusive; and the same calls where a creating procedure
//   sets the rest of what it was sent on what it made, or CREATE
//   UNCHECKED the size of a file it found at its name: that object, in a
//   section of its own taken once the directory's is given up;
// - WRITE's `pwrite`: the file, shared ([`Shared`]). WRITE answers no
//   attributes from before (nfsd and NFS-Ganesha send none either; the
//   Linux client makes them up from its cache, `nfs_post_op_update_inode_
//   force_wcc_locked`, fs/nfs/inode.c), but it must not fall inside a
//   SETATTR's section; writers of one file do not wait for one another,
//   the kernel orders them.
//
// Not locked, and why:
//
// - An object that only loses or gains a name: what REMOVE, RMDIR or a
//   RENAME onto a name takes away (a directory a RENAME replaces among
//   them), what RENAME moves, what LINK names again, a directory an RMDIR
//   takes away while a CREATE in it waits for its stripe. Its link count
//   and its ctime move, and a moved directory's ".." is rewritten, which
//   moves its ctime alone. What a client keeps on a matching pair of
//   attributes is a directory's names and access cache, or a file's pages
//   and access cache; a link count, a mode and an owner always come from
//   the attributes after. So no cache depends on what such a change moves
//   beyond what the reply's attributes after tell it (the protocol sends
//   no attributes before for that object). Its identity could be read:
//   once the parents' stripes are held, the name's object cannot change
//   through the server. What is hard is a third stripe: taken after the
//   others it breaks the index order, so it would need a try-lock, or
//   giving all up and taking them again in order. nfsd is looser on one
//   side and stricter on the other: since v6.8 a rename within one parent
//   does not lock the moved directory (`vfs_rename`, fs/namei.c v6.8,
//   lines 4842-4846), so nfsd sends such pairs itself; `vfs_unlink` and
//   `vfs_link` do lock the object (lines 4327 and 4599), with no
//   consequence found for a client. A directory moved to another parent
//   (which `vfs_rename` locks, `lock_old_subdir`) is the one whose own
//   attributes a vouched pair of another request can span: a CREATE in it
//   whose section our rename of it falls inside answers a pair that
//   credits the client's CREATE with the rename's ctime too. What that
//   pair lets a Linux client keep is the directory's entries and access
//   cache (`nfs_wcc_update_inode`, fs/nfs/inode.c; its listing is dropped
//   on every directory reply, `nfs_post_op_update_inode_locked`), and the
//   rename changes neither: only its `..`, which a client keeps as the
//   dentry's parent, judged by the two parents' own pairs, which are
//   vouched; its mode and owner do not change, and every attribute after
//   is whole. So nothing kept is stale. NFSv4: a directory's own rename has
//   to move its change attribute (RFC 8881 5.8.1.4), so then either the
//   rename takes that directory's stripe, or `atomic` pairs may span it:
//   to be decided with NFSv4.
// - The times CREATE EXCLUSIVE sets on the file it has just made (its
//   verifier): the file's identity is not known before it is made, a
//   second set of stripes is never taken inside a first, and the client
//   that made it has no handle before the reply. Another client that
//   finds the new name in between (a READDIR, a LOOKUP) can send a
//   SETATTR of the file whose section the `futimens` falls inside: that
//   SETATTR's pair would then not see the verifier's times come in.
// - The canary (`crate::fsal::durable::Canary`): an unnamed file of the
//   server's own, never handed out, whose size its confirm changes.
// - A change made behind the server, by a process on the host: nothing
//   here can hold one off. NFS-Ganesha has the same gap, wider (it reads
//   the attributes from its cache, under no lock); nfsd has none.
//
// The stripes: two tables of 1024 `RwLock<()>` each, for the process,
// since two exports can reach one directory: one for directories, one for
// every other kind of object, the table chosen by the kind the `fstat(2)`
// the object was held with gave (an inode never changes its kind). Two
// tables because what waits under a stripe is not of one length: a WRITE
// holds its file's stripe across a `pwrite`, which the kernel can
// throttle for tens to hundreds of milliseconds under its dirty limits,
// and an `unlinkat` or a create can wait for the journal with its
// directory's stripe exclusive; in one table an unrelated file and
// directory on one stripe would wait for each other (one pair in 1024;
// with 20 files written and 200 directories changed at once, about
// four). An object's stripe in its table is chosen by its device and
// inode number (`ObjectId`). A section holds stripes of one table only
// (RENAME's two directories; one object otherwise), and one call takes
// everything an operation needs, in index order, each stripe once (two
// directories on one stripe, one directory given twice), so that two
// sections cannot wait for each other. A stripe asked for twice is
// refused rather than waited for ([`once_each`]): a thread that waits for
// a lock it holds would hang, and every change of the object with it. No
// second set is taken while a first is held on the thread (a count kept
// beside the syncs', `crate::fsal::durable::sections_held`). A poisoned
// stripe is taken all the same: the `()` it guards holds nothing.
//
// The order of the locks of these paths: a section is taken holding no
// other lock, neither the table of open files (`open_files::OpenFiles`)
// nor a file's turn to sync (`open_files::Turns`) nor the canary's; and
// inside a section none of them is taken. Inside a section the backend
// makes the system calls of its change and reads attributes, nothing
// else: no sync (`durable` refuses one while a section is held), no wait
// for another request's sync, no note to the handle scheme.
//
// A section lives on one thread of the blocking pool, inside one trip:
// never across an `.await`, never handed to another thread (`!Send`).
// It reads the object's attributes as it is taken, by `fstat(2)` of the
// descriptor held, and those after when it ends ([`Section::ended`]),
// which gives it up: what was read before is had only by ending it, so
// a section cannot be kept into the sync that follows its change.
//
// NFSv4: `change_info4` (RFC 8881 3.3.8) of CREATE, LINK, OPEN, REMOVE
// and RENAME is answered from the same sections. Its change attribute
// cannot be the ctime at the kernel's coarse clock (RFC 8881 5.8.1.4) and
// user space cannot read `i_version`; a counter advanced inside the
// section is where that would come from.

use std::fs;
use std::io;
use std::marker::PhantomData;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::{ObjectId, Pinned};
use crate::fsal::durable;

/// How many stripes a table has: a power of two, so that the top bits of
/// a mixed identity choose one ([`stripe_of`]).
const STRIPES: usize = 1024;

/// The bits of a mixed identity that choose a stripe: 64 less these leave
/// ten, 0 to 1023.
const SHIFT: u32 = 64 - STRIPES.trailing_zeros();

/// The stripes of directories, for the whole process.
static DIRECTORIES: [RwLock<()>; STRIPES] = [const { RwLock::new(()) }; STRIPES];

/// The stripes of every other kind of object, for the whole process.
static OTHERS: [RwLock<()>; STRIPES] = [const { RwLock::new(()) }; STRIPES];

/// Which object a stripe is asked for: its identity, and whether it is a
/// directory, which chooses the table. Both as the `fstat(2)` it was held
/// with gave them: an inode never changes its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::fsal::local) struct Key {
    id: ObjectId,
    directory: bool,
}

impl Key {
    /// The key of the object `object` holds.
    pub(in crate::fsal::local) fn of(object: &Pinned) -> Self {
        Self {
            id: object.id(),
            directory: object.meta().is_dir(),
        }
    }

    /// The key of the regular file `id` names (a file kept open for I/O:
    /// `open_files::OpenFile`, which only ever holds one).
    pub(in crate::fsal::local) fn file(id: ObjectId) -> Self {
        Self {
            id,
            directory: false,
        }
    }

    /// The table of the key's kind.
    fn table(self) -> &'static [RwLock<()>; STRIPES] {
        if self.directory {
            &DIRECTORIES
        } else {
            &OTHERS
        }
    }
}

/// The stripe of the object `id` names, in its table: its device and inode
/// number, mixed (Fibonacci hashing), so that the inode numbers of one
/// directory's entries, which a filesystem gives close together, spread.
pub(in crate::fsal::local) fn stripe_of(id: ObjectId) -> usize {
    let mixed = (id.ino ^ id.dev.rotate_left(29)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (mixed >> SHIFT) as usize
}

/// The stripe at `index` of the table `table`, which [`stripe_of`] gave.
fn stripe(table: &'static [RwLock<()>; STRIPES], index: usize) -> io::Result<&'static RwLock<()>> {
    table
        .get(index)
        .ok_or_else(|| io::Error::other(format!("no stripe {index}")))
}

/// Refused: a section taken while one is held on this thread.
fn not_inside() -> io::Result<()> {
    if durable::sections_held() == 0 {
        Ok(())
    } else {
        Err(io::Error::other(
            "a section was asked for inside another one, which could wait for it",
        ))
    }
}

/// The stripes a section holds, given up when it is dropped.
struct Held {
    /// The stripe of lower index, then the other, if any: held for their
    /// drop, which gives them up.
    _first: Guard,
    _second: Option<Guard>,
    /// For tests: the first object asked for, and whether the stripes are
    /// held exclusive ([`leaving`]).
    #[cfg(test)]
    first: ObjectId,
    #[cfg(test)]
    exclusive: bool,
    /// Neither `Send` nor `Sync`: given up on the thread that took it.
    _on_this_thread: PhantomData<*const ()>,
}

/// One stripe held, exclusive or shared (one of the two is there): held
/// for its drop.
struct Guard {
    _exclusive: Option<RwLockWriteGuard<'static, ()>>,
    _shared: Option<RwLockReadGuard<'static, ()>>,
}

impl Guard {
    /// The stripe `lock`, had, exclusive or shared.
    fn of(lock: &'static RwLock<()>, exclusive: bool) -> Self {
        if exclusive {
            Guard {
                _exclusive: Some(lock.write().unwrap_or_else(PoisonError::into_inner)),
                _shared: None,
            }
        } else {
            Guard {
                _exclusive: None,
                _shared: Some(lock.read().unwrap_or_else(PoisonError::into_inner)),
            }
        }
    }
}

/// The stripes of `first` and `second` (if any), each once, lower index
/// first.
fn in_order(first: usize, second: Option<usize>) -> (usize, Option<usize>) {
    match second {
        Some(other) if other == first => (first, None),
        Some(other) => (first.min(other), Some(first.max(other))),
        None => (first, None),
    }
}

/// `(low, high)`, refused where it would have one stripe taken twice: a
/// thread that takes a `RwLock` it holds waits for itself, and every
/// change of the object after it would wait behind it. So an order that
/// went wrong fails the request instead of hanging the server.
fn once_each((low, high): (usize, Option<usize>)) -> io::Result<(usize, Option<usize>)> {
    if high == Some(low) {
        return Err(io::Error::other(format!(
            "stripe {low} asked for twice, which would wait for itself"
        )));
    }
    Ok((low, high))
}

impl Held {
    /// The stripes of `first` and `second`, of one table, each once, in
    /// index order, exclusive or shared as `exclusive` says. Never inside
    /// another section.
    fn take(first: Key, second: Option<Key>, exclusive: bool) -> io::Result<Self> {
        // A section is taken on a thread that may wait (the blocking
        // pool), never on one that runs the runtime's tasks: refused on
        // a worker that makes a read-only call itself, in every build.
        durable::refused_on_a_worker("a section")?;
        #[cfg(test)]
        durable::never_on_a_worker();
        not_inside()?;
        let table = first.table();
        if second.is_some_and(|second| second.directory != first.directory) {
            return Err(io::Error::other(
                "a section of two objects of two tables, whose order is not kept",
            ));
        }
        let (low, high) = once_each(in_order(
            stripe_of(first.id),
            second.map(|key| stripe_of(key.id)),
        ))?;
        let low = stripe(table, low)?;
        let high = high.map(|high| stripe(table, high)).transpose()?;
        let low = Guard::of(low, exclusive);
        let high = high.map(|high| Guard::of(high, exclusive));
        durable::section_taken();
        let held = Self {
            _first: low,
            _second: high,
            #[cfg(test)]
            first: first.id,
            #[cfg(test)]
            exclusive,
            _on_this_thread: PhantomData,
        };
        #[cfg(test)]
        if exclusive {
            inside::now(first.id);
        }
        Ok(held)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // Still held: the guards go after this.
        #[cfg(test)]
        if self.exclusive {
            leaving::now(self.first);
        }
        durable::section_left();
    }
}

/// What a section read of its object: before, as it was taken, and after,
/// as it ended, each by `fstat(2)` of the descriptor held. Read only: only
/// a section makes one.
pub(in crate::fsal::local) struct Ends {
    before: fs::Metadata,
    after: io::Result<fs::Metadata>,
}

impl Ends {
    /// The object as the section read it once its stripe was had.
    pub(in crate::fsal::local) fn before(&self) -> &fs::Metadata {
        &self.before
    }

    /// The object as the section read it before its stripe was given up.
    pub(in crate::fsal::local) fn after(&self) -> Result<&fs::Metadata, &io::Error> {
        self.after.as_ref()
    }
}

/// An exclusive section over one object held: what every call of `calls`
/// that changes that object, or an entry of that directory, is given, and
/// acts on (`Section::object`). Only [`Section::of`] makes one.
pub(in crate::fsal::local) struct Section<'a> {
    object: &'a Pinned,
    before: fs::Metadata,
    held: Held,
}

impl<'a> Section<'a> {
    /// The section of `object`: its stripe, exclusive, and its attributes
    /// read once it is had.
    pub(in crate::fsal::local) fn of(object: &'a Pinned) -> io::Result<Self> {
        let held = Held::take(Key::of(object), None, true)?;
        let before = object.meta_now()?;
        Ok(Self {
            object,
            before,
            held,
        })
    }

    /// The object the section is of: for the calls of `calls`, which act
    /// on it alone.
    pub(in crate::fsal::local) fn object(&self) -> &'a Pinned {
        self.object
    }

    /// The object as the section read it once its stripe was had: lent,
    /// for what has to be judged on the object as no other change of the
    /// server can make it until the section ends (REMOVE's and RMDIR's
    /// gate, judged again; the sticky rule).
    pub(in crate::fsal::local) fn before(&self) -> &fs::Metadata {
        &self.before
    }

    /// The section ended: the object's attributes now, read before its
    /// stripe is given up, with those from before.
    pub(in crate::fsal::local) fn ended(self) -> Ends {
        let after = self.object.meta_now();
        drop(self.held);
        Ends {
            before: self.before,
            after,
        }
    }
}

/// An exclusive section over RENAME's two directories, taken in one call:
/// one stripe when they are one directory or share a stripe. Only
/// [`Pair::of`] makes one.
pub(in crate::fsal::local) struct Pair<'a> {
    from: &'a Pinned,
    to: &'a Pinned,
    before_from: fs::Metadata,
    /// `None` when the two are one directory.
    before_to: Option<fs::Metadata>,
    held: Held,
}

impl<'a> Pair<'a> {
    /// The section of `from` and `to`.
    pub(in crate::fsal::local) fn of(from: &'a Pinned, to: &'a Pinned) -> io::Result<Self> {
        let one = from.id() == to.id();
        let held = Held::take(Key::of(from), (!one).then(|| Key::of(to)), true)?;
        let before_from = from.meta_now()?;
        let before_to = if one { None } else { Some(to.meta_now()?) };
        Ok(Self {
            from,
            to,
            before_from,
            before_to,
            held,
        })
    }

    /// The two directories, for `calls::rename`.
    pub(super) fn directories(&self) -> (&'a Pinned, &'a Pinned) {
        (self.from, self.to)
    }

    /// Whether the two directories are one object, as held: one section,
    /// one stripe, one read of each side.
    pub(in crate::fsal::local) fn is_one(&self) -> bool {
        self.before_to.is_none()
    }

    /// `from` as the section read it once its stripe was had: lent, for
    /// what has to be judged on it as no other change of the server can
    /// make it until the section ends (RENAME's gate, judged again; the
    /// sticky rule).
    pub(in crate::fsal::local) fn before_from(&self) -> &fs::Metadata {
        &self.before_from
    }

    /// `to` as the section read it once its stripe was had: `from`'s read
    /// when the two are one directory.
    pub(in crate::fsal::local) fn before_to(&self) -> &fs::Metadata {
        self.before_to.as_ref().unwrap_or(&self.before_from)
    }

    /// The section ended: what it read of `from`, and of `to` when it is
    /// another directory.
    pub(in crate::fsal::local) fn ended(self) -> (Ends, Option<Ends>) {
        let from_after = self.from.meta_now();
        let to_after = self.before_to.as_ref().map(|_| self.to.meta_now());
        drop(self.held);
        let from = Ends {
            before: self.before_from,
            after: from_after,
        };
        let to = match (self.before_to, to_after) {
            (Some(before), Some(after)) => Some(Ends { before, after }),
            _ => None,
        };
        (from, to)
    }
}

/// A shared section over a regular file: what its `pwrite` is made
/// under, so that it does not fall inside a SETATTR's section. Reads no
/// attributes. Made by the open file for its own identity
/// (`open_files::OpenFile`), so it cannot be another file's.
pub(in crate::fsal::local) struct Shared {
    _held: Held,
}

impl Shared {
    /// The shared section of the regular file `id` names.
    pub(in crate::fsal::local) fn of(id: ObjectId) -> io::Result<Self> {
        Ok(Self {
            _held: Held::take(Key::file(id), None, false)?,
        })
    }
}

/// For tests: whether no stripe of either table is held by anyone, as each
/// is tried for writing. Only for a test that runs alone in its process:
/// another test's section would answer `false`.
#[cfg(test)]
pub(in crate::fsal::local) fn all_free() -> bool {
    DIRECTORIES
        .iter()
        .chain(OTHERS.iter())
        .all(|stripe| !matches!(stripe.try_write(), Err(std::sync::TryLockError::WouldBlock)))
}

/// For tests: whether the stripe of `key` is held, exclusive or shared,
/// by anyone. Another test's section on the same stripe (1 in 1024 of its
/// table for each section held at that moment) answers `true` too.
#[cfg(test)]
pub(in crate::fsal::local) fn is_held(key: Key) -> bool {
    matches!(
        key.table()[stripe_of(key.id)].try_write(),
        Err(std::sync::TryLockError::WouldBlock)
    )
}

/// For tests: the hooks of one place of the backend ([`inside`],
/// [`leaving`], `crate::fsal::local::before_making`), each test's its own.
/// The tests of a process run at once, on threads of their own: so a test
/// adds its hook and holds what it is given back ([`Added`]), which takes
/// that hook, and only that one, out when it is dropped. No test can take
/// another's away, as one slot that each test set and cleared did: a test
/// that cleared its hook between another's setting of its own and that
/// other's section took it away. Every hook is called at the place, with
/// the first object of the section: each acts only on its own objects.
#[cfg(test)]
pub(in crate::fsal::local) mod hooks {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    use super::ObjectId;

    /// Called with the first object the section is of.
    pub(in crate::fsal::local) type Hook = Arc<dyn Fn(ObjectId) + Send + Sync>;

    /// The hooks of one place, by the number each was added under.
    pub(in crate::fsal::local) struct Hooks {
        added: AtomicU64,
        each: Mutex<Vec<(u64, Hook)>>,
    }

    impl Hooks {
        pub(in crate::fsal::local) const fn new() -> Self {
            Hooks {
                added: AtomicU64::new(0),
                each: Mutex::new(Vec::new()),
            }
        }

        /// `hook`, called from now on until what this gives back is
        /// dropped.
        pub(in crate::fsal::local) fn add(&'static self, hook: Hook) -> Added {
            let number = self.added.fetch_add(1, Ordering::Relaxed);
            self.each
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((number, hook));
            Added { from: self, number }
        }

        /// Every hook there is, with `first`: taken out of the lock first,
        /// since a hook may wait (for its test to let it go on).
        pub(in crate::fsal::local) fn call(&self, first: ObjectId) {
            let each: Vec<Hook> = self
                .each
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|(_, hook)| Arc::clone(hook))
                .collect();
            for hook in each {
                hook(first);
            }
        }
    }

    /// A hook added ([`Hooks::add`]): taken out when this is dropped.
    #[must_use = "the hook is taken out again when this is dropped"]
    pub(in crate::fsal::local) struct Added {
        from: &'static Hooks,
        number: u64,
    }

    impl Drop for Added {
        fn drop(&mut self) {
            self.from
                .each
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|(number, _)| *number != self.number);
        }
    }
}

/// For tests: what a test does inside each exclusive section, the moment
/// its stripes are had and before the object is read, on the thread that
/// holds them. Every hook added is called ([`hooks`]): each acts only on
/// its own objects.
#[cfg(test)]
pub(in crate::fsal::local) mod inside {
    use super::ObjectId;
    pub(in crate::fsal::local) use super::hooks::Hook;
    use super::hooks::{Added, Hooks};

    static HOOKS: Hooks = Hooks::new();

    /// Do `hook` inside each exclusive section until what this gives back
    /// is dropped.
    pub(in crate::fsal::local) fn add(hook: Hook) -> Added {
        HOOKS.add(hook)
    }

    pub(super) fn now(first: ObjectId) {
        HOOKS.call(first);
    }
}

/// For tests: what a test does as each exclusive section ends, once the
/// object is read after and while its stripes are still held, on the
/// thread that holds them. As [`inside`], every hook added is called.
#[cfg(test)]
pub(in crate::fsal::local) mod leaving {
    use super::ObjectId;
    use super::hooks::{Added, Hook, Hooks};

    static HOOKS: Hooks = Hooks::new();

    /// Do `hook` as each exclusive section ends until what this gives back
    /// is dropped.
    pub(in crate::fsal::local) fn add(hook: Hook) -> Added {
        HOOKS.add(hook)
    }

    pub(super) fn now(first: ObjectId) {
        HOOKS.call(first);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// The key of a file (not a directory) of the identity `(dev, ino)`.
    fn file(dev: u64, ino: u64) -> Key {
        Key::file(ObjectId { dev, ino })
    }

    /// The key of a directory of the identity `(dev, ino)`.
    fn directory(dev: u64, ino: u64) -> Key {
        Key {
            id: ObjectId { dev, ino },
            directory: true,
        }
    }

    /// A key of the same table and kind as `key`, on another stripe.
    /// Bounded: a mix that put everything on one stripe would find none.
    fn on_another_stripe(key: Key) -> Key {
        (1..10_000)
            .map(|step| Key {
                id: ObjectId {
                    dev: key.id.dev,
                    ino: key.id.ino + step,
                },
                ..key
            })
            .find(|other| stripe_of(other.id) != stripe_of(key.id))
            .expect("an object on another stripe")
    }

    /// A key of the same table and kind as `key`, on the same stripe.
    /// Bounded, as [`on_another_stripe`].
    fn on_the_same_stripe(key: Key) -> Key {
        (1..1_000_000)
            .map(|step| Key {
                id: ObjectId {
                    dev: key.id.dev,
                    ino: key.id.ino + step,
                },
                ..key
            })
            .find(|other| stripe_of(other.id) == stripe_of(key.id))
            .expect("an object on the same stripe")
    }

    /// `work`, on a thread of its own, its answer within ten seconds: a
    /// stripe that waits for itself fails the test instead of hanging it.
    fn within_a_while<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(work());
        });
        receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the work answered (a stripe taken twice waits for itself)")
    }

    /// Every identity falls on a stripe there is.
    #[test]
    fn every_object_has_a_stripe() {
        for dev in [0, 1, 0xfd00, u64::MAX] {
            for ino in [0, 1, 2, 12345, u64::MAX] {
                assert!(stripe_of(ObjectId { dev, ino }) < STRIPES);
            }
        }
    }

    /// The mix, pinned: the device's bits, turned, are folded into the
    /// inode number's by exclusive or, so that a device and an inode
    /// number with the same bits there cancel out (0, stripe 0), where an
    /// inclusive or would keep them.
    #[test]
    fn the_device_is_folded_in_by_exclusive_or() {
        let all = u64::MAX;
        assert_eq!(stripe_of(ObjectId { dev: all, ino: all }), 0);
        let one = ObjectId {
            dev: 1,
            ino: 1 << 29,
        };
        assert_eq!(stripe_of(one), 0);
        assert_eq!(stripe_of(ObjectId { dev: 0, ino: 1 }), 632);
    }

    /// Two stripes are taken lower index first, whichever is given first;
    /// one given twice is taken once; and an order that would take one
    /// twice is refused, not waited for.
    #[test]
    fn stripes_are_taken_in_index_order_each_once() {
        assert_eq!(in_order(5, Some(3)), (3, Some(5)));
        assert_eq!(in_order(3, Some(5)), (3, Some(5)));
        assert_eq!(in_order(4, Some(4)), (4, None));
        assert_eq!(in_order(4, None), (4, None));
        assert_eq!(once_each(in_order(5, Some(3))).unwrap(), (3, Some(5)));
        assert_eq!(once_each(in_order(4, Some(4))).unwrap(), (4, None));
    }

    /// An order that would take one stripe twice is refused, not waited
    /// for; two stripes, or one, pass.
    #[test]
    fn an_order_that_takes_a_stripe_twice_is_refused() {
        assert!(once_each((4, Some(4))).is_err());
        assert_eq!(once_each((3, Some(5))).unwrap(), (3, Some(5)));
        assert_eq!(once_each((4, None)).unwrap(), (4, None));
    }

    /// Two objects on two stripes: a section of both holds both.
    #[test]
    fn a_section_of_two_stripes_holds_both() {
        let a = directory(3, 1);
        let b = on_another_stripe(a);
        let both = within_a_while(move || {
            let held = Held::take(a, Some(b), true).unwrap();
            let both = std::thread::spawn(move || (is_held(a), is_held(b)))
                .join()
                .unwrap();
            drop(held);
            both
        });
        assert_eq!(both, (true, true));
    }

    /// The two tables are apart: a file and a directory of one identity,
    /// or on one stripe, do not wait for each other; and one section of
    /// both is refused, its order not being kept across the tables.
    #[test]
    fn a_file_and_a_directory_are_in_two_tables() {
        let (dir, file) = (directory(5, 77), file(5, 77));
        let apart = within_a_while(move || {
            let held = Held::take(dir, None, true).unwrap();
            let other = std::thread::spawn(move || (is_held(file), Shared::of(file.id).is_ok()))
                .join()
                .unwrap();
            drop(held);
            other
        });
        assert_eq!(apart, (false, true));
        assert!(Held::take(dir, Some(file), true).is_err());
        assert_eq!(durable::sections_held(), 0);
    }

    /// RENAME's pair: of two directories, both are held and each is read
    /// before and after; of one directory given twice, one is.
    #[test]
    fn a_pair_reads_each_of_two_directories_and_one_once() {
        let tree = tempfile::TempDir::new().unwrap();
        for name in ["from", "to"] {
            std::fs::create_dir(tree.path().join(name)).unwrap();
        }
        let held = |name: &str| {
            Pinned::open_for_test(&tree.path().join(name), crate::fsal::Requires::Directory)
                .unwrap()
        };
        let (from, to) = (held("from"), held("to"));
        let pair = Pair::of(&from, &to).unwrap();
        assert!(is_held(Key::of(&from)) && is_held(Key::of(&to)));
        std::fs::write(tree.path().join("to/new"), b"").unwrap();
        let (from_ends, to_ends) = pair.ended();
        let to_ends = to_ends.expect("the second directory read");
        assert_eq!(from_ends.before().ino(), from.id().ino);
        assert_eq!(to_ends.before().ino(), to.id().ino);
        assert_ne!(to_ends.after().unwrap().size(), 0);
        assert!(!is_held(Key::of(&from)) && !is_held(Key::of(&to)));

        let again = held("from");
        let (once, none) = Pair::of(&from, &again).unwrap().ended();
        assert!(none.is_none());
        assert_eq!(once.before().ino(), from.id().ino);
    }

    /// The entries of one directory, numbered one after the other, fall
    /// on many stripes.
    #[test]
    fn neighbouring_inode_numbers_spread() {
        let mut used = std::collections::HashSet::new();
        for ino in 1000..2000 {
            used.insert(stripe_of(ObjectId { dev: 2049, ino }));
        }
        assert!(used.len() > 500, "{}", used.len());
    }

    /// No section is taken inside another on one thread; the first given
    /// up, the next is had.
    #[test]
    fn no_section_is_taken_inside_another() {
        let (a, b) = (directory(1, 1), directory(1, 2));
        let first = Held::take(a, None, true).unwrap();
        assert!(Held::take(b, None, true).is_err());
        assert!(Shared::of(b.id).is_err());
        assert_eq!(durable::sections_held(), 1);
        drop(first);
        assert_eq!(durable::sections_held(), 0);
        drop(Held::take(b, None, true).unwrap());
    }

    /// On a runtime worker that makes a read-only call itself
    /// (`durable::on_a_worker`) no section is taken, exclusive or shared,
    /// in every build: refused, nothing held. The same section where a
    /// thread may wait is had.
    #[test]
    fn no_section_is_taken_on_a_worker() {
        let (a, b) = (directory(3, 1), file(3, 2));
        let refused = durable::on_a_worker(|| {
            (
                Held::take(a, None, true).map(drop),
                Shared::of(b.id).map(drop),
            )
        });
        for refused in [refused.0, refused.1] {
            let refused = refused.unwrap_err();
            assert!(refused.to_string().contains("runtime worker"), "{refused}");
        }
        assert_eq!(durable::sections_held(), 0);
        drop(Held::take(a, None, true).unwrap());
    }

    /// Two objects on one stripe, or one object given twice, take the
    /// stripe once: a second `write` of it would wait for ever.
    #[test]
    fn one_stripe_is_taken_once() {
        let a = directory(7, 1);
        let b = on_the_same_stripe(a);
        let answer = within_a_while(move || {
            let both = Held::take(a, Some(b), true).map(drop);
            let twice = Held::take(a, Some(a), true).map(drop);
            (both.is_ok(), twice.is_ok())
        });
        assert_eq!(answer, (true, true));
    }

    /// Writers of one file share its stripe; a SETATTR's section waits for
    /// them, and they for it.
    #[test]
    fn a_shared_section_excludes_an_exclusive_one() {
        let key = file(9, 99);
        let answer = within_a_while(move || {
            let first = Shared::of(key.id).unwrap();
            let other = std::thread::spawn(move || Shared::of(key.id).map(drop).is_ok())
                .join()
                .unwrap();
            let exclusive_now = OTHERS[stripe_of(key.id)].try_write().is_ok();
            drop(first);
            let exclusive_after = OTHERS[stripe_of(key.id)].try_write().is_ok();
            (other, exclusive_now, exclusive_after)
        });
        assert_eq!(answer, (true, false, true));
    }

    /// Each test's hook is its own: one test's hook is called at every
    /// section of its object while other tests add and drop theirs as
    /// fast as they can, and a hook dropped is called no more. (With one
    /// slot that each test set and cleared, the others took it away.)
    #[test]
    fn a_tests_hook_is_called_whatever_other_tests_add_and_drop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        const SECTIONS: usize = 20_000;
        let mine = ObjectId {
            dev: u64::MAX - 7,
            ino: 4242,
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let hook = inside::add(Arc::new(move |of| {
            if of == mine {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let others: Vec<_> = (0..4)
            .map(|_| {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut churned = 0usize;
                    while !stop.load(Ordering::SeqCst) {
                        drop(inside::add(Arc::new(|_| {})));
                        drop(leaving::add(Arc::new(|_| {})));
                        churned += 1;
                    }
                    churned
                })
            })
            .collect();
        for _ in 0..SECTIONS {
            inside::now(mine);
        }
        stop.store(true, Ordering::SeqCst);
        let churned: usize = others.into_iter().map(|other| other.join().unwrap()).sum();
        assert!(churned > 0, "the other hooks were added and dropped");
        assert_eq!(calls.load(Ordering::SeqCst), SECTIONS);
        drop(hook);
        inside::now(mine);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            SECTIONS,
            "called once dropped"
        );
    }
}
