/* RFC 5531 - RPC: Remote Procedure Call Protocol Specification Version 2 */
/* Simplified version for fastxdr compatibility */

/* RPC Message Types */
enum msg_type {
    CALL  = 0,
    REPLY = 1
};

/* RPC Version */
const RPC_VERSION = 2;

/*
 * The longest record (RFC 5531 section 11) the server reads; a longer
 * one closes the connection. Its basis is in src/limits.rs, which reads
 * it from here. Every variable-length field has a maximum
 * (tests/test_xdr_bounds.rs).
 */
const RPC_MAXRECORD = 1052672;

/* Authentication flavor */
enum auth_flavor {
    AUTH_NONE  = 0,
    AUTH_SYS   = 1,
    AUTH_SHORT = 2,
    AUTH_DH    = 3,
    RPCSEC_GSS = 6
};

/*
 * Authentication data. The flavor is a number, not an `auth_flavor`: a
 * flavor the enum does not list (AUTH_TLS, 7; flavors registered since)
 * must decode, so that it is answered AUTH_ERROR / AUTH_BADCRED as nfsd
 * answers it (net/sunrpc/svcauth.c, `svc_authenticate`), not taken for a
 * header that does not decode.
 */
struct opaque_auth {
    unsigned int flavor;
    opaque body<400>;
};

/* AUTH_SYS credentials (RFC 5531 Appendix A) */
struct auth_sys_params {
    unsigned int stamp;
    string machinename<255>;
    unsigned int uid;
    unsigned int gid;
    unsigned int gids<16>;
};

/* Version mismatch info */
struct mismatch_info {
    unsigned int low;
    unsigned int high;
};

/* Accept status */
enum accept_stat {
    SUCCESS       = 0,
    PROG_UNAVAIL  = 1,
    PROG_MISMATCH = 2,
    PROC_UNAVAIL  = 3,
    GARBAGE_ARGS  = 4,
    SYSTEM_ERR    = 5
};

/* Reject status */
enum reject_stat {
    RPC_MISMATCH = 0,
    AUTH_ERROR   = 1
};

/* Auth error status */
enum auth_stat {
    AUTH_OK           = 0,
    AUTH_BADCRED      = 1,
    AUTH_REJECTEDCRED = 2,
    AUTH_BADVERF      = 3,
    AUTH_REJECTEDVERF = 4,
    AUTH_TOOWEAK      = 5,
    AUTH_INVALIDRESP  = 6,
    AUTH_FAILED       = 7
};

/* Reply status */
enum reply_stat {
    MSG_ACCEPTED = 0,
    MSG_DENIED   = 1
};

/* ===== RPC Call Message ===== */

/*
 * The call header, flattened: RFC 5531 section 9 has `rpc_msg` as the
 * xid and a union on `msg_type` whose CALL arm is `call_body`. A record
 * whose `mtype` is not CALL, or whose `rpcvers` is not 2, is told apart
 * from its first three words before this is decoded
 * (`protocol::v3::rpc::Header`).
 */
struct rpc_call_msg {
    unsigned int xid;
    msg_type mtype;          /* Must be CALL (0) */
    unsigned int rpcvers;    /* Must be 2 */
    unsigned int prog;
    unsigned int vers;
    unsigned int proc;
    opaque_auth cred;
    opaque_auth verf;
};

/* ===== RPC Reply Message (RFC 5531 section 9) ===== */

/*
 * `accepted_reply`'s `reply_data`, every arm written out: xdrgen cannot
 * encode a `default` arm. The SUCCESS arm's results are the procedure's,
 * which its handler appends after the header.
 */
union reply_data switch (accept_stat stat) {
    case SUCCESS:
        void;
    case PROG_UNAVAIL:
        void;
    case PROG_MISMATCH:
        mismatch_info mismatch_info;   /* the lowest and highest versions served */
    case PROC_UNAVAIL:
        void;
    case GARBAGE_ARGS:
        void;
    case SYSTEM_ERR:
        void;
};

struct accepted_reply {
    opaque_auth verf;
    reply_data reply_data;
};

union rejected_reply switch (reject_stat stat) {
    case RPC_MISMATCH:
        mismatch_info mismatch_info;   /* the lowest and highest RPC versions */
    case AUTH_ERROR:
        auth_stat auth_stat;
};

union reply_body switch (reply_stat stat) {
    case MSG_ACCEPTED:
        accepted_reply areply;
    case MSG_DENIED:
        rejected_reply rreply;
};

/*
 * The reply header: RFC 5531's `rpc_msg` with its REPLY arm, flattened
 * as the call is. What follows it, on SUCCESS, is the procedure's.
 */
struct rpc_reply_msg {
    unsigned int xid;
    msg_type mtype;            /* Must be REPLY (1) */
    reply_body body;
};
