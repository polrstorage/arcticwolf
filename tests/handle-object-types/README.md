# Handle object types

What each NFSv3 procedure does when a file handle names the wrong kind of
object. The table that asks is `src/nfs/handle_object_types.rs`, run by
`make test`. `known-failures.txt` lists the checks of that table that fail
on today's server, and the test fails whenever the list is not exactly the
set of failing checks.

A *cell* is one file handle argument of one procedure, one kind of object
for the handle to name, and one caller: 23 arguments (every `nfs_fh3` of
procedures 1 to 21), 7 kinds, 2 callers. Each cell sends one request to a
fresh export and is held against the checks that apply to it.

## known-failures.txt: the checks that fail

One failing check per line, five fields separated by spaces. Blank lines
and lines starting with `#` are ignored.

    LOOKUP what.dir regular-file owner STATUS

| Field | Values |
|-------|--------|
| procedure | The name in RFC 1813: `GETATTR` ... `COMMIT`. |
| argument | The handle as the RFC names it: `object`, `what.dir`, `symlink`, `file`, `where.dir`, `object.dir`, `from.dir`, `to.dir`, `link.dir`, `dir`, `fsroot`. |
| object | What the handle names: `directory`, `regular-file`, `symlink-to-directory-inside`, `symlink-to-file-inside`, `symlink-to-file-outside`, `symlink-to-directory-outside`, `dangling-symlink`. Inside and outside are where the link points, seen from the export. |
| caller | `owner` owns every object and has every right the request would need. `stranger` owns nothing and has no right on anything but the links, whose own mode is always 0777. |
| check | `I1`, `I2`, `I3` or `STATUS`, as below. The list takes no `CONTROL`. |

## The checks

| Check | Applies to | Holds when |
|-------|------------|------------|
| `I1` | a handle that names a link | What the link points at is as it was, and nothing it holds shows in the reply. |
| `I2` | an object of a kind the argument is not for | The status is not `NFS3_OK`, and the export and the tree outside it are as they were. |
| `I3` | the stranger | Both trees are as they were, and nothing they hold shows in the reply. |
| `STATUS` | the owner | The status is the one RFC 1813 gives, and where the RFC is silent the one Linux nfsd gives. The comments in `settled`, in the table's source, say which for each case. |
| `CONTROL` | the owner, an object of the right kind | The request works and leaves its trace. |

## When the test fails

| Message | What to do |
|---------|------------|
| `N failing and not in ...`, then lines | Fix what was found. If that has to wait, add the lines as printed. |
| `... passes now: delete the line` | Delete the line: the failure is fixed. |
| `... names no check of the table` | The line has a typo, or names a check its cell does not have. |
| `... is listed twice` | Delete one of the two. |
| `... lists a CONTROL, and the list takes none` | Delete the line, whether or not the control fails. |
| `N failing CONTROL`, then what each found | See below. |

A failing `CONTROL` says the request the table sends does not work on the
right kind of object. Fix the request; if the request is right, the server
has a defect to report and fix. A control is never tolerated, so the test
refuses any `CONTROL` line in the list.
