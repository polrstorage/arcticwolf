/* Network Status Monitor, version 1 (The Open Group, XNFS Version 3W,
 * chapter 11; nfs-utils support/nsm/sm_inter.x): what the server sends a
 * client's status monitor (NULL, and SM_NOTIFY after a restart:
 * src/nlm/reach.rs), and what it answers one (src/nsm/). */
/* Program number: 100024 */

/* ===== Constants ===== */

const SM_PROG = 100024;
const SM_VERS = 1;
const SM_MAXSTRLEN = 1024;

/* ===== SM_STAT to SM_UNMON_ALL (procedures 1 to 4) ===== */

enum sm_res {
    STAT_SUCC = 0,
    STAT_FAIL = 1
};

struct sm_name {
    opaque mon_name<SM_MAXSTRLEN>;
};

/* What the monitor would call when the host monitored changes state. */
struct my_id {
    opaque my_name<SM_MAXSTRLEN>;
    int my_prog;
    int my_vers;
    int my_proc;
};

struct mon_id {
    opaque mon_name<SM_MAXSTRLEN>;
    my_id caller;
};

struct mon {
    mon_id monitored;
    opaque private_data[16];
};

struct sm_stat_res {
    sm_res res_stat;
    int state;
};

struct sm_stat {
    int state;
};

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
