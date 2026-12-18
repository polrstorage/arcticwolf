# RFC 1813 status coverage

Which of the status codes RFC 1813 lets each NFSv3 procedure return are
asserted by a test. `tests/test_rfc1813_coverage.rs`, run by `make test`,
reads the three files in this directory and fails when they disagree with
the handler tests.

A *cell* is one procedure paired with one status. `RMDIR NOTEMPTY` reads
"RMDIR may return `NFS3ERR_NOTEMPTY`". Statuses are written without the
`NFS3ERR_` prefix. In all three files, blank lines and lines starting with
`#` are ignored.

## errors.txt: every cell

One line per procedure: its name, then every status RFC 1813 lists for it
(the ERRORS list of sections 3.3.0 to 3.3.21).

    RMDIR NOENT IO ACCES INVAL EXIST NOTDIR NAMETOOLONG ROFS NOTEMPTY STALE BADHANDLE NOTSUPP SERVERFAULT

That line defines 13 cells: `RMDIR NOENT`, `RMDIR IO`, and so on. The file
is copied from the RFC, so it does not change.

## When a cell counts as tested

A cell is tested in one of two ways.

By the handler's own tests: `RMDIR NOTEMPTY` is tested when the
`#[cfg(test)]` module of `src/nfs/rmdir.rs` names `NFS3ERR_NOTEMPTY`
outside a comment. In practice that is an `assert_eq!` on the status the
handler returned.

By the table across procedures (`handle_table` in
`tests/test_rfc1813_coverage.rs`), for `BADHANDLE` and `STALE`: the
coverage test itself sends a request of every procedure whose line in
`errors.txt` lists the status, with handles that reach no object in every
place a handle goes (RENAME and LINK have two), to a real export, and
counts the cell only when every handle place got at least one reply and
every reply was the status:

- `BADHANDLE`: malformed handles: a uid alone, a uid and the version byte,
  a handle cut to the format's overhead, one of version 9, 64 bytes of
  0xAB after a uid, each under the export's uid and under two uids that
  name no export (so a malformed handle tells nothing of which uids are
  exports); an empty handle; one of three bytes;
- `STALE`: a handle whose object was removed, one whose signature does
  not verify, one whose uid names no export.

The handles of each status are of a fixed number, by type: a row deleted
does not build. The procedures come from `errors.txt` (a procedure's
number is its line's place there), so no list is kept by hand. A
procedure the table has no request for, or one that answers another
status, fails the test: it does not leave the cell open. Nothing can mark
a cell tested but a reply.

Every cell that is not tested has to be in exactly one of the two files
below.

## known-gaps.txt: tests still owed

One cell per line.

    RMDIR NOTEMPTY

## exempt.txt: no test expected

One cell per line, followed by the reason. `*` in place of the procedure
stands for every procedure that lists the status.

    CREATE NOTSUPP   the local backend supports the operation
    * SERVERFAULT    the catch-all for failures with no status of their own

A cell belongs here only when there is no situation that could be tested.
"Hard to set up" is a gap, not an exemption.

## When the test fails

| Message | What to do |
|---------|------------|
| `X Y: no test in src/nfs/<procedure>.rs asserts NFS3ERR_Y` | Add the test. If it has to wait, add `X Y` to `known-gaps.txt`. |
| `X Y: tested now, delete its line from tests/rfc1813/known-gaps.txt` | Delete that line: the gap is closed. |
| `X Y: the table ... has no request of X` | Add X's arguments to `arguments` in `handle_table`. |
| `X Y: no reply in some handle place, so not proven` | X's request in `arguments` has no handle: give it its handles. |
| `X Y: a handle ... in place N of M answered S, not T` | The handler answers a handle that reaches no object wrongly in that place: fix the handler, not the table. |
| `X Y: tested, so not exempt` | Delete that line from `exempt.txt`. |
| `X Y: listed in both known-gaps.txt and exempt.txt` | Keep it in one. |
| `...: expected ... naming a cell of errors.txt` | The line names a procedure or status the RFC does not pair; fix the typo. |
