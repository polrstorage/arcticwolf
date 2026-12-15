# NLM status coverage

Which of the statuses each lock procedure of NLM version 4 (TEST, LOCK,
CANCEL, UNLOCK) may answer are asserted by a test.
`tests/test_nlm4_coverage.rs`, run by `make test`, reads the three files
here and fails when they disagree with the handlers' tests. The files and
the rules are those of `tests/rfc1813/README.md`, with `NLM4_` for
`NFS3ERR_` and `src/nlm/<procedure>.rs` for `src/nfs/<procedure>.rs`;
there is no table across procedures.

`errors.txt` is not copied from one list: RFC 1813 gives NLM version 4's
statuses but no procedure's, and the XNFS gives each procedure's for
version 3 only. Its header says how each line was made. A status the
server answers where neither source lists it goes on the procedure's line,
with the nfsd function that answers it in a comment, so that it is held
against a test like the rest.
