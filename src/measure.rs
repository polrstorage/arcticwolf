//! What READ, WRITE and COMMIT cost, and what listing a large directory
//! does, measured through the NFS handlers: for `make measure`
//! (ci/measure.sh), which runs it whole and prints what it found.
//!
//! `make test` runs it too, small and on one filesystem, so that it keeps
//! working: it checks that every request it sends is answered NFS3_OK,
//! and that a listing ends, in no more replies than the directory has
//! entries, with as many entries as it has, each reply held to its wire
//! form and to the xid sent (`crate::protocol::dir_reply_check`). What it
//! measures, on a filesystem of its own of each kind (ext4, XFS, btrfs:
//! an image on a loop device, in the directory `ARCTICWOLF_MEASURE_DIR`
//! names, which decides what disk is measured):
//!
//! - a file written in order, 1 MiB a WRITE: every WRITE sent FILE_SYNC,
//!   against every WRITE sent UNSTABLE and one COMMIT at the end;
//! - a WRITE of 4 KiB, sent UNSTABLE and sent FILE_SYNC, and a READ of
//!   4 KiB, each many times over: the time one takes;
//! - one file written by several at once, on a filesystem of its own,
//!   each writer sending its WRITEs FILE_SYNC one after another: by 1, 4
//!   and 16 with WRITEs of 4 KiB, by 1, 8 and 16 with WRITEs of 1 MiB.
//!   The WRITEs answered a second, and the syncs made for each
//!   (`crate::fsal::durable::record::syncs_made`);
//! - a directory of 100,000 entries, on a filesystem of its own, listed
//!   whole by READDIR and by READDIRPLUS, in replies of 8 KiB and of the
//!   most a reply may be (`crate::limits::MAX_DIR_REPLY`, which FSINFO
//!   says as `dtpref`): the replies it takes and the time of them all,
//!   each request sent from the cookie the one before ended with, as a
//!   client lists.
//!
//! Every request goes through `crate::nfs::dispatch`, as one does once its
//! record is read: its arguments decoded, the caller checked, the backend
//! called, the reply packed. Not measured: the socket. `dispatch` copies
//! the arguments it is given once, where the server shares the record it
//! read (`crate::nfs::dispatch_record`); for a WRITE of 1 MiB that is one
//! copy the server does not make.
//!
//! With `ARCTICWOLF_MEASURE_SYSCALLS=<kind>:<n>` it sends `n` requests of
//! one kind (`read`, `write-unstable`, `write-stable`, `remove`, `rename`,
//! `rename-over`: onto a name that is taken) and nothing else, for
//! ci/measure.sh to count the system calls of, as the difference between
//! two runs.
//!
//! What is timed, and counted, is the code that ships but for this: it
//! is the tests' build of it (optimized as a release is), and the tests'
//! record of changes and syncs is switched off for the measurement
//! (`crate::fsal::durable::record::quiet`), so that no request makes a
//! system call the server would not make. What the tests' build still
//! adds to a request, none of it a system call: for a WRITE one atomic
//! read and two uncontended locks (the hooks a test may set); for a sync
//! two atomic reads, one atomic add (the count of syncs), three such
//! locks and two looks at which thread it is on;
//! for each handle a request uses, one such lock.
//!
//! The times of a virtual machine's disk vary several-fold between runs:
//! each figure is the least and the most of a few runs, and what is worth
//! reading is the ratio between two of them.

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use crate::fsal::name::checked_lookup;
    use crate::fsal::{Filesystem, HandleKey, LocalFilesystem};
    use crate::metrics::Metrics;
    use crate::protocol::v3::rpc::RpcMessage;
    use crate::rpc::auth::Credentials;
    use crate::test_volumes::{Volume, volume_test};

    /// The file the results are added to: set by ci/measure.sh. Unset, the
    /// run is a small one that keeps nothing.
    const RESULTS: &str = "ARCTICWOLF_MEASURE";
    /// The directory the filesystems' images are made in: unset, the
    /// tests' own (`TMPDIR`, a tmpfs under `make test`).
    const IMAGES: &str = "ARCTICWOLF_MEASURE_DIR";
    /// `<kind>:<n>`: only `n` requests of that kind.
    const SYSCALLS: &str = "ARCTICWOLF_MEASURE_SYSCALLS";

    const UNSTABLE: u32 = 0;
    const FILE_SYNC: u32 = 2;
    const MEGABYTE: usize = 1 << 20;

    /// How much is measured: whole, or small.
    struct Sizes {
        kinds: &'static [&'static str],
        /// The megabytes of the file written in order.
        megabytes: usize,
        /// How many 4 KiB requests are timed, sent unsynced or read; and
        /// sent FILE_SYNC, each of which waits for the disk.
        small: usize,
        small_synced: usize,
        /// How many 1 MiB requests each of several writers of one file
        /// sends FILE_SYNC.
        large_synced: usize,
        /// The entries of the directory listed.
        entries: usize,
        runs: usize,
    }

    const WHOLE: Sizes = Sizes {
        kinds: &["ext4", "xfs", "btrfs"],
        megabytes: 256,
        small: 2_000,
        small_synced: 200,
        large_synced: 16,
        entries: 100_000,
        runs: 3,
    };

    const SMALL: Sizes = Sizes {
        kinds: &["ext4"],
        megabytes: 2,
        small: 8,
        small_synced: 2,
        large_synced: 1,
        entries: 300,
        runs: 1,
    };

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_be_bytes()).collect()
    }

    fn opaque(bytes: &[u8]) -> Vec<u8> {
        let mut wire = words(&[bytes.len() as u32]);
        wire.extend_from_slice(bytes);
        wire.resize(wire.len().next_multiple_of(4), 0);
        wire
    }

    /// An export on a filesystem of the measurement's own, and a file in
    /// it to send requests of.
    struct Stage {
        fs: LocalFilesystem,
        metrics: Metrics,
        root: PathBuf,
    }

    impl Stage {
        /// One request of `procedure` with `arguments`, sent as root and
        /// answered NFS3_OK: the reply.
        async fn request(&self, procedure: u32, arguments: &[u8]) -> bytes::BytesMut {
            let header = words(&[1, 0, 2, 100_003, 3, procedure, 0, 0, 0, 0]);
            let call = RpcMessage::deserialize_call(&header).unwrap();
            let credentials = Credentials::root();
            let reply =
                crate::nfs::dispatch(&call, arguments, &self.fs, &self.metrics, &credentials)
                    .await
                    .unwrap();
            if reply[24..28] != [0, 0, 0, 0] {
                let room = rustix::fs::statvfs(&self.root).map(|at| at.f_bavail * at.f_frsize);
                panic!(
                    "procedure {procedure} was answered status {:?}, with {room:?} bytes free \
                     in {}",
                    &reply[24..28],
                    self.root.display()
                );
            }
            reply
        }

        /// A new file `name` of `size` zero bytes, synced: its handle, as
        /// a request carries it.
        async fn file(&self, name: &str, size: usize) -> Vec<u8> {
            let mut file = std::fs::File::create(self.root.join(name)).unwrap();
            file.write_all(&vec![0u8; size]).unwrap();
            file.sync_all().unwrap();
            let root = self.fs.root_file_handle();
            let handle = self.fs.lookup(&root, &checked_lookup(name)).await.unwrap();
            opaque(&handle)
        }

        /// The arguments of a WRITE of `length` bytes to `file`, asked
        /// `stable`, and where its offset is in them: one buffer for
        /// every WRITE of a series, the offset set in place.
        fn write_of(file: &[u8], length: usize, stable: u32) -> (Vec<u8>, usize) {
            let data = vec![b'w'; length];
            let head = words(&[0, 0, length as u32, stable]);
            ([file, &head[..], &opaque(&data)[..]].concat(), file.len())
        }

        /// `count` WRITEs with `arguments`, each `length` bytes after the
        /// last, starting over at `within`.
        async fn writes(&self, arguments: &mut [u8], at: usize, count: usize, within: usize) {
            let length = u32::from_be_bytes(arguments[at + 8..at + 12].try_into().unwrap());
            for number in 0..count {
                let offset = (number * length as usize % within) as u64;
                arguments[at..at + 8].copy_from_slice(&offset.to_be_bytes());
                self.request(7, arguments).await;
            }
        }

        /// `writers` writers of `file` at once, each sending `each`
        /// WRITEs of `length` bytes FILE_SYNC, one after another, to
        /// parts of the file of its own within the first `within` bytes:
        /// how long they all took, and how many syncs were made
        /// meanwhile. The requests of one writer wait for each other;
        /// those of different writers are in the backend together, as the
        /// requests of as many connections are.
        async fn together(
            &self,
            file: &[u8],
            writers: usize,
            each: usize,
            length: usize,
            within: usize,
        ) -> (Duration, u64) {
            use crate::fsal::durable::record::syncs_made;
            let written = |_| Stage::write_of(file, length, FILE_SYNC);
            let prepared: Vec<_> = (0..writers).map(written).collect();
            let syncs = syncs_made();
            let started = Instant::now();
            let all = prepared.into_iter().enumerate();
            let all = all.map(|(writer, (mut arguments, at))| async move {
                for number in 0..each {
                    let offset = ((number * writers + writer) * length % within) as u64;
                    arguments[at..at + 8].copy_from_slice(&offset.to_be_bytes());
                    self.request(7, &arguments).await;
                }
            });
            futures_util::future::join_all(all).await;
            (started.elapsed(), syncs_made() - syncs)
        }

        async fn commit(&self, file: &[u8]) {
            self.request(21, &[file, &words(&[0, 0, 0])[..]].concat())
                .await;
        }

        /// `count` READs of 4 KiB of `file`, each after the last, within
        /// its first `within` bytes.
        async fn reads(&self, file: &[u8], count: usize, within: usize) {
            let at = file.len();
            let mut arguments = [file, &words(&[0, 0, 4096])[..]].concat();
            for number in 0..count {
                let offset = (number * 4096 % within) as u64;
                arguments[at..at + 8].copy_from_slice(&offset.to_be_bytes());
                self.request(6, &arguments).await;
            }
        }
    }

    /// The least and the most of `times`, in `unit`s of a second.
    fn range(times: &[Duration], per: usize, unit: (&str, f64)) -> String {
        let each = |time: &Duration| time.as_secs_f64() * unit.1 / per as f64;
        let least = times.iter().map(each).fold(f64::INFINITY, f64::min);
        let most = times.iter().map(each).fold(0.0, f64::max);
        format!("{least:.2} to {most:.2} {}", unit.0)
    }

    /// The least and the most of `values`, to `places` decimal places.
    fn least_and_most(values: &[f64], places: usize) -> String {
        let least = values.iter().copied().fold(f64::INFINITY, f64::min);
        let most = values.iter().copied().fold(0.0, f64::max);
        format!("{least:.places$} to {most:.places$}")
    }

    /// The measurements of `sizes` on the export `stage`, of a `kind`
    /// filesystem: one line each.
    async fn measured(stage: &Stage, kind: &str, sizes: &Sizes) -> Vec<String> {
        let mut lines = Vec::new();
        let megabytes = sizes.megabytes;
        for (name, stable) in [
            ("FILE_SYNC", FILE_SYNC),
            ("UNSTABLE, then one COMMIT", UNSTABLE),
        ] {
            let mut times = Vec::new();
            for run in 0..sizes.runs {
                let written = format!("in-order-{stable}-{run}");
                let file = stage.file(&written, 0).await;
                let (mut arguments, at) = Stage::write_of(&file, MEGABYTE, stable);
                let started = Instant::now();
                stage
                    .writes(&mut arguments, at, megabytes, megabytes * MEGABYTE)
                    .await;
                stage.commit(&file).await;
                times.push(started.elapsed());
                let size = std::fs::metadata(stage.root.join(&written)).unwrap().len();
                assert_eq!(size, (megabytes * MEGABYTE) as u64);
                // Gone before the next run asks for as much room: removed
                // through the server, which lets go of the descriptor it
                // kept open for the file. (Removed behind its back, the
                // file would keep its blocks until the sweep of the files
                // kept open, which no test runs, saw it had no name.)
                let name = [
                    &opaque(&stage.fs.root_file_handle())[..],
                    &opaque(written.as_bytes()),
                ];
                stage.request(12, &name.concat()).await;
            }
            lines.push(format!(
                "{kind}: {megabytes} MiB in order, 1 MiB a WRITE sent {name}: {}",
                range(&times, 1, ("s", 1.0))
            ));
        }

        const WITHIN: usize = 4 * MEGABYTE;
        let file = stage.file("small", WITHIN).await;
        for (name, stable, count) in [
            ("WRITE of 4 KiB sent UNSTABLE", UNSTABLE, sizes.small),
            (
                "WRITE of 4 KiB sent FILE_SYNC",
                FILE_SYNC,
                sizes.small_synced,
            ),
        ] {
            let (mut arguments, at) = Stage::write_of(&file, 4096, stable);
            let mut times = Vec::new();
            for _ in 0..sizes.runs {
                let started = Instant::now();
                stage.writes(&mut arguments, at, count, WITHIN).await;
                times.push(started.elapsed());
                stage.commit(&file).await;
            }
            lines.push(format!(
                "{kind}: a {name}, {count} of them: {}",
                range(&times, count, ("us each", 1e6))
            ));
        }
        let mut times = Vec::new();
        for _ in 0..sizes.runs {
            let started = Instant::now();
            stage.reads(&file, sizes.small, WITHIN).await;
            times.push(started.elapsed());
        }
        lines.push(format!(
            "{kind}: a READ of 4 KiB, {} of them: {}",
            sizes.small,
            range(&times, sizes.small, ("us each", 1e6))
        ));
        lines
    }

    /// One file of the export `stage`, of a `kind` filesystem, written by
    /// several at once, every WRITE sent FILE_SYNC: by 1, 4 and 16 with
    /// WRITEs of 4 KiB, and by 1, 8 and 16 with WRITEs of 1 MiB, where
    /// what a writer waits for is the device taking its data and not the
    /// sync as such. One line each: the WRITEs answered a second and the
    /// syncs made for each WRITE.
    async fn writers_of_one_file(stage: &Stage, kind: &str, sizes: &Sizes) -> Vec<String> {
        // Each writer's WRITEs go to parts of the file no other writes.
        const WITHIN: usize = 16 * MEGABYTE;
        let file = stage.file("written-together", WITHIN).await;
        let mut lines = Vec::new();
        for (size, length, each, all) in [
            ("4 KiB", 4096, sizes.small_synced, [1, 4, 16]),
            ("1 MiB", MEGABYTE, sizes.large_synced, [1, 8, 16]),
        ] {
            for writers in all {
                let (mut rates, mut syncs) = (Vec::new(), Vec::new());
                for _ in 0..sizes.runs {
                    let together = stage.together(&file, writers, each, length, WITHIN);
                    let (took, made) = together.await;
                    let writes = (writers * each) as f64;
                    rates.push(writes / took.as_secs_f64());
                    syncs.push(made as f64 / writes);
                }
                lines.push(format!(
                    "{kind}: one file written by {writers} at once, {each} WRITEs of {size} \
                     sent FILE_SYNC each: {} writes a second, {} syncs a write",
                    least_and_most(&rates, 0),
                    least_and_most(&syncs, 2)
                ));
            }
        }
        lines
    }

    /// The directory `dir` of `stage`, of `entries` entries, listed whole
    /// by READDIR and by READDIRPLUS in replies of two sizes: one line
    /// each. What is timed is the requests; each reply is then read for
    /// the cookie to go on from, by what the handlers' tests read replies
    /// with (`crate::protocol::dir_reply_check`), which is not timed.
    async fn listings(stage: &Stage, kind: &str, dir: &[u8], sizes: &Sizes) -> Vec<String> {
        use crate::protocol::dir_reply_check::raw;
        let mut lines = Vec::new();
        for (name, procedure) in [("READDIR", 16), ("READDIRPLUS", 17)] {
            for count in [8192, crate::limits::MAX_DIR_REPLY] {
                // After the directory: the cookie, a verifier, and
                // `count`, or `dircount` and `maxcount`, sent alike as
                // the Linux client sends them from 5.18.
                let counts = if procedure == 17 {
                    words(&[count, count])
                } else {
                    words(&[count])
                };
                let mut arguments = [dir, &[0; 16][..], &counts[..]].concat();
                let mut times = Vec::new();
                let mut replies = 0;
                for _ in 0..sizes.runs {
                    let (mut cookie, mut entries, mut took) = (0u64, 0, Duration::ZERO);
                    replies = 0;
                    loop {
                        arguments[dir.len()..dir.len() + 8].copy_from_slice(&cookie.to_be_bytes());
                        let started = Instant::now();
                        let reply = stage.request(procedure, &arguments).await;
                        took += started.elapsed();
                        replies += 1;
                        let (listed, eof) = raw(1, &reply, procedure == 17);
                        entries += listed.len();
                        if eof {
                            break;
                        }
                        // A reply that is no end has an entry: a listing
                        // of more replies than entries is one that goes
                        // round, which must fail and not go on for ever.
                        assert!(replies <= sizes.entries + 2, "{kind}: {name} does not end");
                        cookie = listed.last().expect("no end, and no entry").cookie;
                    }
                    assert_eq!(entries, sizes.entries + 2, "{kind}: {name}");
                    times.push(took);
                }
                lines.push(format!(
                    "{kind}: {} entries by {name}, {count} bytes a reply, {replies} replies: {}",
                    sizes.entries,
                    range(&times, 1, ("ms", 1e3))
                ));
            }
        }
        lines
    }

    /// `count` requests of `kind` and nothing else, for their system
    /// calls to be counted.
    async fn only(stage: &Stage, kind: &str, count: usize) {
        const WITHIN: usize = 4 * MEGABYTE;
        let file = stage.file("counted", WITHIN).await;
        match kind {
            "read" => stage.reads(&file, count, WITHIN).await,
            "write-unstable" | "write-stable" => {
                let stable = if kind == "write-stable" {
                    FILE_SYNC
                } else {
                    UNSTABLE
                };
                let (mut arguments, at) = Stage::write_of(&file, 4096, stable);
                stage.writes(&mut arguments, at, count, WITHIN).await;
                // Once, whatever the count: nothing is left unsynced when
                // the export goes and its filesystem is unmounted.
                stage.commit(&file).await;
            }
            "remove" | "rename" | "rename-over" => {
                // As many files whatever the count, so that making them
                // costs two runs the same: `MOST` to act on, and for
                // `rename-over` as many names that are taken.
                const MOST: usize = 1500;
                assert!(count <= MOST, "{SYSCALLS}: at most {MOST} of {kind}");
                for number in 0..MOST {
                    std::fs::write(stage.root.join(format!("f{number}")), b"").unwrap();
                    if kind == "rename-over" {
                        std::fs::write(stage.root.join(format!("t{number}")), b"").unwrap();
                    }
                }
                let root = opaque(&stage.fs.root_file_handle());
                for number in 0..count {
                    let from = opaque(format!("f{number}").as_bytes());
                    let to = opaque(format!("t{number}").as_bytes());
                    if kind == "remove" {
                        stage.request(12, &[&root[..], &from].concat()).await;
                    } else {
                        let names = [&root[..], &from, &root, &to];
                        stage.request(14, &names.concat()).await;
                    }
                }
            }
            other => panic!("{SYSCALLS}: no such kind of request: {other}"),
        }
    }

    /// An export on a new `kind` filesystem under `images`, its image
    /// `name`, of room for `megabytes` of files: the volume, to outlive
    /// the export.
    fn stage(kind: &'static str, images: &Path, name: &str, megabytes: usize) -> (Volume, Stage) {
        // Room for the file written in order twice over, the small one,
        // and what a filesystem keeps for itself (XFS makes none under
        // 300 MiB).
        let room = (megabytes as u64 * 2 + 192).max(320);
        let volume = Volume::make_of(kind, images, name, room);
        let root = volume.at.join("export");
        std::fs::create_dir(&root).unwrap();
        let fs = LocalFilesystem::new(&root, 1, HandleKey::for_test()).unwrap();
        let metrics = Metrics::new();
        (volume, Stage { fs, metrics, root })
    }

    /// An export on a new `kind` filesystem under `images`, and in it a
    /// directory of `entries` empty files, made behind the server: the
    /// volume, the export, and the directory's handle as a request
    /// carries it. A filesystem of its own, of the size a test's is: ext4
    /// is told how many inodes to have, which it would otherwise count by
    /// the megabytes.
    async fn listed(kind: &'static str, images: &Path, entries: usize) -> (Volume, Stage, Vec<u8>) {
        let inodes = (entries + 1000).to_string();
        let asked = ["-N", inodes.as_str()];
        let mkfs: &[&str] = if kind == "ext4" { &asked } else { &[] };
        let volume = Volume::make_with(kind, images, &format!("{kind}-listed"), mkfs);
        let root = volume.at.join("export");
        std::fs::create_dir_all(root.join("many")).unwrap();
        for at in 0..entries {
            std::fs::write(root.join(format!("many/entry-{at:06}")), b"").unwrap();
        }
        let fs = LocalFilesystem::new(&root, 1, HandleKey::for_test()).unwrap();
        let many = checked_lookup("many");
        let dir = fs.lookup(&fs.root_file_handle(), &many).await.unwrap();
        let metrics = Metrics::new();
        (volume, Stage { fs, metrics, root }, opaque(&dir))
    }

    volume_test! {
    /// The measurement: whole when ci/measure.sh asks for it, small
    /// otherwise.
    fn the_cost_of_reads_and_writes_is_measured() {
        crate::fsal::durable::record::quiet();
        let results = std::env::var_os(RESULTS).map(PathBuf::from);
        let counted = std::env::var(SYSCALLS).ok();
        let sizes = if results.is_some() { WHOLE } else { SMALL };
        let images = match std::env::var_os(IMAGES) {
            Some(dir) => tempfile::TempDir::with_prefix_in("measure-", dir),
            None => tempfile::TempDir::with_prefix("measure-"),
        }
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut lines = Vec::new();
        for kind in sizes.kinds {
            let staged = |name: &str, megabytes| stage(kind, images.path(), name, megabytes);
            let (volume, stage) = staged(kind, sizes.megabytes);
            runtime.block_on(async {
                match counted.as_deref().and_then(|counted| counted.split_once(':')) {
                    Some((kind, count)) => only(&stage, kind, count.parse().unwrap()).await,
                    None => lines.extend(measured(&stage, kind, &sizes).await),
                }
            });
            // The export gone before its filesystem is unmounted.
            drop(stage);
            drop(volume);
            if counted.is_some() {
                break;
            }
            // On a filesystem of their own, so that what they are
            // answered does not depend on what was written before: on
            // the one the files written in order had taken the room of
            // and given it back, one of these WRITEs was answered
            // NFS3ERR_NOSPC with 600 MiB free (Linux 7.0, 2026-12-04).
            let (volume, stage) = staged(&format!("{kind}-writers"), sizes.megabytes);
            lines.extend(runtime.block_on(writers_of_one_file(&stage, kind, &sizes)));
            drop(stage);
            drop(volume);
            let (volume, stage, dir) =
                runtime.block_on(listed(kind, images.path(), sizes.entries));
            lines.extend(runtime.block_on(listings(&stage, kind, &dir, &sizes)));
            drop(stage);
            drop(volume);
        }
        if let Some(results) = results.filter(|_| counted.is_none()) {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(results)
                .unwrap();
            for line in &lines {
                writeln!(file, "{line}").unwrap();
            }
        }
    }
    }
}
