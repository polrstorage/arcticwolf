/* Network Status Monitor, version 1 (The Open Group, XNFS Version 3W,
 * chapter 11; nfs-utils utils/statd/sm_inter.x). Only what the server
 * sends a client's status monitor: NULL, and SM_NOTIFY after a restart
 * (src/nlm/reach.rs). */
/* Program number: 100024 */

/* ===== Constants ===== */

const SM_PROG = 100024;
const SM_VERS = 1;
const SM_MAXSTRLEN = 1024;

/* ===== SM_NOTIFY (procedure 6) ===== */

/*
 * The site whose state changed, and its new state number (odd while it
 * is up). `mon_name` is a name or an address in text; declared opaque
 * here, the same bytes on the wire as the XNFS's `string`.
 */
struct stat_chge {
    opaque mon_name<SM_MAXSTRLEN>;
    int state;
};
