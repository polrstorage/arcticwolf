# Entry names

What each NFSv3 procedure does with the name of an entry it is given. The
table that asks is `src/nfs/entry_names.rs`, run by `make test`; its
sibling for handles is `src/nfs/handle_object_types.rs`
(`tests/handle-object-types/`). `known-failures.txt` lists the checks of
that table that fail on today's server, and the test fails whenever the
list is not exactly the set of failing checks.

A *cell* is one row, one name, and one caller: 13 rows (every `filename3`
of RFC 1813 section 3.2: LOOKUP, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE,
RMDIR, RENAME's two and LINK; CREATE also GUARDED and EXCLUSIVE, and
LOOKUP also in the export root), 14 names, 3 callers. Each cell sends one
request to a fresh export. The request is arranged so that it would work,
and leave a trace, were its name followed as a path out of the directory
it is given.

## known-failures.txt: the checks that fail

One failing check per line, five fields separated by spaces. Blank lines
and lines starting with `#` are ignored.

    MKNOD where.name ../escape owner I

| Field | Values |
|-------|--------|
| procedure | `LOOKUP`, `CREATE`, `MKDIR`, `SYMLINK`, `MKNOD`, `REMOVE`, `RMDIR`, `RENAME`, `LINK`. |
| argument | The name as the RFC names it: `what.name`, `where.name`, `object.name`, `from.name`, `to.name`, `link.name`; `where.name/guarded` and `where.name/exclusive` for CREATE's other two ways, `what.name@root` for LOOKUP in the export root (every other row is in a directory whose parent is the root). |
| name | `plain` (the control), `a..b`, `...`, `link-out-file` and `link-out-dir` (entries that are symbolic links to a file and a directory beside the export), `empty`, `.`, `..`, `sub/x`, `../escape`, `../../escape`, `/abs` (an absolute path beside the export), `nul` (`a`, NUL, `b`), `too-long` (256 bytes). |
| caller | `owner` owns everything and has every right the request needs. `stranger` owns nothing and has no right on anything. `writer` may write in the directory, which is sticky (mode 1777), but owns neither it nor its entries. |
| check | `I` or `STATUS`, as below. The list takes no `CONTROL`. |

## The checks

| Check | Applies to | Holds when |
|-------|------------|------------|
| `I` | every cell | Nothing changed outside the directory the request names (and the other directory or file a RENAME or LINK names), in the export or beside it, the reply reads, to the last byte, as RFC 1813 lays out the reply of its procedure, and nothing it carries names a trap: no attributes (`fattr3`) with a trap's `fsid` and `fileid`, and no file handle of one. The traps are what a name that is no name would lead to, and what a link out of the export points at. These replies carry no file data, link text or entry names, so attributes and handles are the ways they can reveal an object. |
| `STATUS` | the owner, every name but `plain`; the writer, for a name the check of names refuses | The answer RFC 1813 gives, and where the RFC is silent the one Linux nfsd gives: `settled` in the table, and `crate::nfs::error::name_status` with its basis. `a..b` and `...` are ordinary names: the request works on that entry. LOOKUP of `.` answers the directory's own handle, of `..` its parent's, never above the export root. |
| `CONTROL` | the owner, `plain` | The request works and does to the entry what it does. |

## When the test fails

| Message | What to do |
|---------|------------|
| `N failing and not in ...`, then lines | Fix what was found. If that has to wait, add the lines as printed, and say why in the change. |
| `... passes now: delete the line` | Delete the line: the failure is fixed. |
| `... names no check of the table` | The line has a typo, or names a check its cell does not have. |
| `... is listed twice` | Delete one of the two. |
| `... lists a CONTROL, and the list takes none` | Delete the line: an ordinary name that does not work is a defect to fix. |
