# Performance against NFS-Ganesha

One measurement, on 2026-12-19: arcticwolf at commit `9105fe5` against
NFS-Ganesha 15.13, each serving the same kind of volume to the Linux
kernel client on the same machine. Every figure below is measured; the
reading after the table says where it infers.

## What was measured, and how

- **Machine.** One virtual machine (Lima, 4 CPUs, Ubuntu 24.04 with
  Linux 6.8.0-155). Server and client ran on it side by side; the client
  mounted the server over loopback (127.0.0.1). The one other virtual
  machine on the same host was kept idle throughout.
- **arcticwolf.** Commit `9105fe5`, its image built with `make image`,
  run with `docker run --network host --cap-add DAC_READ_SEARCH`. Its
  configuration: `bind_address = "0.0.0.0"`, `nfs_port = 2049`,
  `mount_port = 20048`, a `handle_key_file`; one export `/data`, `uid =
  1`, `clients = ["127.0.0.1"]`, read-write, `squash = "none"`, backend
  `local`; the admin socket on; log level `info`; everything else at its
  default. No `state_dir`, so locks were off.
- **NFS-Ganesha.** nfs-ganesha 15.13-3 with libntirpc 15.11-2, Debian
  sid's packages of 2026-12-12, FSAL_VFS, in a container run with
  `--network host --privileged`. Its configuration: NFSv3 only, no UDP,
  no NLM, no RQUOTA, `NFS_Port = 2049`, `MNT_Port = 20048`; one export `/data`,
  TCP, read-write, `No_Root_Squash`, `sys` security; caches and threads
  at their defaults; log level EVENT.
- **Volume.** A fresh 12 GiB ext4 filesystem in a loop file on the
  machine's disk for each server in each pass, holding the same files
  each time (two 1 GiB files and sixteen of 64 MiB, random data).
- **Client.** The kernel's NFS client, in a container on the same
  machine, mounting with
  `vers=3,proto=tcp,nolock,hard,rsize=1048576,wsize=1048576`; the cells
  under "16 connections" add `nconnect=16`.
- **The cells.** fio, `ioengine=libaio`, `direct=1`, 20 seconds a cell,
  the page cache dropped before each:
  - 4 KiB random reads of one 1 GiB file, 1 or 32 in flight;
  - 4 KiB random writes with `sync=1` (each a stable WRITE), one in
    flight: one writer on a 1 GiB file; 16 writers on that one file; 16
    writers each on its own 64 MiB file;
  - 1 MiB sequential reads of a 1 GiB file, 8 in flight;
  - 1 MiB sequential writes with `sync=1`, 8 in flight;
  - a 4 GiB sequential write through the client's page cache
    (`ioengine=psync`, `direct=0`, 1 MiB, `end_fsync=1`): UNSTABLE
    WRITEs and a COMMIT; the figure is 4 GiB over the wall time.
  
  Metadata: a small C program on the client makes 20,000 files and
  times each phase from the moment all its threads start together, by
  one thread (20,000 files) or eight threads on one mount (2,500 each,
  one directory each): create (`open` with `O_CREAT|O_EXCL`, then
  `close`), stat by name, list (`readdir` and a `stat` of each entry, as
  `ls -l` does), remove; and, on a second set of files, chmod (the mode
  alone), rename in the same directory and link in the same directory.
- **Passes.** Three, the order of the servers rotated in each.
- **The figures.** Each value is the median of the three passes, with
  the lowest and highest in brackets. The ratio is the median of the
  three per-pass ratios arcticwolf / Ganesha, with their range: above 1,
  arcticwolf did more. CPU per operation is the CPU time of the server
  container's cgroup over the cell (`cpu.stat` `usage_usec`) divided by
  the operations. Flushes per operation are the flush requests the loop
  device received over the cell (`/sys/block/<loop>/stat`), divided by
  the operations.

## The table

One connection:

| Cell | unit | arcticwolf | Ganesha | arcticwolf / Ganesha | CPU µs per op, arcticwolf / Ganesha | flushes per op, arcticwolf / Ganesha |
|---|---|---|---|---|---|---|
| 4 KiB random read, 1 in flight | IOPS | 11,870 (11,800–11,910) | 12,670 (12,640–12,810) | 0.94 (0.92–0.94) | 31.3 / 26.7 | |
| 4 KiB random read, 32 in flight | IOPS | 114,300 (113,800–114,500) | 58,540 (58,010–58,580) | 1.95 (1.94–1.97) | 11.3 / 20.9 | |
| 4 KiB random stable write, 1 writer | IOPS | 3,539 (3,517–3,583) | 3,788 (3,663–4,001) | 0.93 (0.90–0.96) | 69.0 / 41.4 | 1.28 / 1.26 |
| 4 KiB random stable write, 16 writers on one file | IOPS | 16,760 (15,740–18,010) | 17,620 (14,690–20,000) | 1.02 (0.84–1.07) | 38.1 / 38.0 | 0.18 / 0.28 |
| 4 KiB random stable write, 16 writers on 16 files | IOPS | 10,820 (10,710–11,560) | 11,400 (11,300–11,550) | 0.95 (0.93–1.02) | 51.6 / 35.3 | 0.26 / 0.25 |
| 1 MiB sequential read, 8 in flight | MiB/s | 5,641 (5,634–5,787) | 6,320 (6,007–6,406) | 0.92 (0.88–0.94) | 332 / 270 | |
| 1 MiB sequential stable write, 8 in flight | MiB/s | 1,147 (1,138–1,175) | 1,159 (1,142–1,175) | 1.00 (0.99–1.00) | 623 / 633 | 0.48 / 0.51 |
| 4 GiB write through the page cache | MiB/s | 840 (683–875) | 873 (768–883) | 0.95 (0.89–1.00) | 1,169 / 1,093 | 0.01 / 0.01 |
| chmod, 1 thread | ops/s | 3,078 (3,058–3,123) | 16,030 (15,820–16,080) | 0.19 (0.19–0.20) | 68.2 / 29.2 | 2.11 / 0.00 |
| create, 1 thread | ops/s | 991 (922–1,058) | 1,260 (1,248–2,251) | 0.73 (0.47–0.79) | 153 / 83.1 | 4.11 / 2.11 |
| link, 1 thread | ops/s | 2,220 (2,172–2,305) | 2,866 (2,788–2,868) | 0.77 (0.76–0.83) | 111 / 68.8 | 3.11 / 2.12 |
| list, 1 thread | ops/s | 180,100 (178,800–180,200) | 199,900 (197,400–206,900) | 0.90 (0.87–0.91) | 3.7 / 3.2 | |
| remove, 1 thread | ops/s | 2,828 (2,739–2,882) | 3,144 (3,071–3,165) | 0.91 (0.87–0.92) | 74.0 / 52.7 | 2.12 / 2.12 |
| rename, 1 thread | ops/s | 2,694 (2,680–2,802) | 3,032 (3,016–3,094) | 0.89 (0.89–0.91) | 81.0 / 56.1 | 2.13 / 2.10 |
| stat, 1 thread | ops/s | 14,830 (14,810–15,770) | 15,500 (15,460–15,920) | 0.96 (0.93–1.02) | 35.7 / 30.2 | |
| chmod, 8 threads | ops/s | 13,150 (13,140–13,430) | 56,580 (55,980–56,610) | 0.23 (0.23–0.24) | 50.8 / 22.6 | 0.57 / 0.00 |
| create, 8 threads | ops/s | 4,856 (3,991–5,101) | 10,480 (10,070–10,590) | 0.46 (0.40–0.48) | 136 / 79.1 | 1.51 / 0.65 |
| link, 8 threads | ops/s | 9,130 (8,997–9,236) | 11,870 (11,140–11,970) | 0.76 (0.76–0.83) | 89.2 / 68.6 | 1.12 / 0.62 |
| list, 8 threads | ops/s | 447,000 (421,200–481,800) | 499,000 (484,700–539,700) | 0.92 (0.78–0.97) | 4.3 / 3.7 | |
| remove, 8 threads | ops/s | 11,790 (11,730–12,310) | 13,050 (12,570–13,070) | 0.94 (0.90–0.94) | 56.2 / 48.6 | 0.57 / 0.57 |
| rename, 8 threads | ops/s | 11,160 (11,060–11,670) | 12,830 (12,770–12,900) | 0.87 (0.87–0.90) | 62.2 / 53.2 | 0.60 / 0.55 |
| stat, 8 threads | ops/s | 64,910 (64,550–67,100) | 54,370 (54,150–54,430) | 1.19 (1.19–1.24) | 17.9 / 23.8 | |

16 connections (`nconnect=16`):

| Cell | unit | arcticwolf | Ganesha | arcticwolf / Ganesha | CPU µs per op, arcticwolf / Ganesha | flushes per op, arcticwolf / Ganesha |
|---|---|---|---|---|---|---|
| 4 KiB random read, 1 in flight | IOPS | 11,710 (11,680–11,770) | 12,590 (12,430–12,660) | 0.93 (0.92–0.95) | 32.2 / 26.8 | |
| 4 KiB random read, 32 in flight | IOPS | 139,400 (136,400–141,700) | 112,700 (111,000–116,300) | 1.23 (1.22–1.24) | 12.6 / 14.5 | |
| 4 KiB random stable write, 16 writers on one file | IOPS | 17,150 (16,930–17,960) | 17,710 (15,530–18,120) | 1.01 (0.93–1.10) | 40.1 / 35.4 | 0.18 / 0.27 |
| 4 KiB random stable write, 16 writers on 16 files | IOPS | 10,430 (10,240–10,900) | 10,930 (10,870–10,940) | 0.95 (0.94–1.00) | 52.4 / 34.2 | 0.25 / 0.25 |
| 1 MiB sequential read, 8 in flight | MiB/s | 7,904 (7,797–8,473) | 7,426 (7,303–7,644) | 1.05 (1.03–1.16) | 265 / 280 | |
| 1 MiB sequential stable write, 8 in flight | MiB/s | 780 (727–818) | 934 (928–935) | 0.83 (0.78–0.87) | 655 / 703 | 0.48 / 0.48 |
| 4 GiB write through the page cache | MiB/s | 652 (503–690) | 469 (460–648) | 1.07 (1.06–1.42) | 1,121 / 1,153 | 0.00 / 0.01 |

## Reading it

- **Ahead, with many requests in flight.** 4 KiB reads with 32 in
  flight (1.95 on one connection, 1.23 on sixteen) and stat by eight
  threads (1.19), at less CPU per operation than Ganesha's in each
  (11.3 against 20.9 µs, 12.6 against 14.5, 17.9 against 23.8). Also
  1 MiB reads on sixteen connections (1.05).
- **Level.** The stable 4 KiB writes with sixteen writers (0.95 to
  1.02), the stable 1 MiB writes on one connection (1.00), the write
  through the page cache (0.95 on one connection, 1.07 on sixteen; both
  vary widely from pass to pass), and stat by one thread (0.96).
- **A little behind, with one request in flight.** 4 KiB reads and
  writes one at a time (0.93 and 0.94), 1 MiB reads on one connection
  (0.92), and list, remove and rename (0.87 to 0.94). Here arcticwolf
  spends more CPU per operation than Ganesha (31.3 against 26.7 µs per
  4 KiB read; 35.7 against 30.2 per stat). The stable 1 MiB writes on
  sixteen connections are at 0.83; there the device took about 2 ms per
  flush for both servers.
- **Well behind: chmod, create and link** (0.19 to 0.77). In these
  cells arcticwolf sent the device more flushes per operation than
  Ganesha (measured: chmod by one thread 2.11 against 0.00, create 4.11
  against 2.11, link 3.11 against 2.12). arcticwolf puts each such
  change on stable storage before it answers
  ([What is on stable storage](support.md#what-is-on-stable-storage)).
  NFS-Ganesha's own history says what its VFS backend syncs: its commit
  [e7d608c3f7](https://github.com/nfs-ganesha/nfs-ganesha/commit/e7d608c3f75b710cefe893f82f94dca05fa07f60)
  ("FSAL_VFS: Sync parent directory after namespace changes",
  2026-10-24) syncs the parent directory after a create, a link, a
  rename or a remove and, in its own words, "does not also commit the
  new inode or SETATTR". That agrees with the counts above: no flush
  for a chmod, fewer than arcticwolf's for a create or a link. It is
  read in Ganesha's source and history, not tested here.

## Limits

- One virtual machine, with client and server on the same host over
  loopback: no network between them, and they share four CPUs.
- NFSv3 only, the Linux kernel client only, one version of each server,
  and Ganesha as configured above (another configuration may do
  otherwise).
- One volume type: ext4 in a loop file. Another disk, another
  filesystem, other hardware or another load can give other figures:
  this page says nothing about them.
- Memory use was not compared in this measurement.
