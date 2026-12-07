/* Network Lock Manager, version 4 (RFC 1813 Appendix II section 6;
 * The Open Group, XNFS Version 3W, chapters 10 and 14) */
/* Program number: 100021 */

/* ===== Constants ===== */

const NLM_PROGRAM = 100021;
const NLM_V4 = 4;

/*
 * The XNFS's (chapter 10, "Data Types"): LM_MAXNAMELEN is given there
 * as LM_MAXSTRLEN+1, the most bytes of nlm_notify's name.
 */
const LM_MAXSTRLEN = 1024;
const LM_MAXNAMELEN = 1025;
const MAXNETOBJ_SZ = 1024;

/* ===== Basic Types ===== */

typedef opaque netobj<MAXNETOBJ_SZ>;
typedef unsigned hyper uint64;
typedef hyper int64;
typedef unsigned int uint32;
typedef int int32;

/*
 * The host names (caller_name, nlm4_notify's name) are `string` in the
 * RFC. They are declared opaque here: the same bytes on the wire, but a
 * name that is not UTF-8 decodes rather than being answered
 * GARBAGE_ARGS. A lock call that decodes is answered with an NLM status
 * (src/nlm/mod.rs says why), and nfsd takes any bytes there
 * (fs/lockd/xdr4.c, `svcxdr_decode_lock`, which calls
 * `svcxdr_decode_string`, fs/lockd/svcxdr.h).
 */
typedef opaque lm_name<LM_MAXSTRLEN>;

/* ===== Status ===== */

enum nlm4_stats {
    NLM4_GRANTED             = 0,
    NLM4_DENIED              = 1,
    NLM4_DENIED_NOLOCKS      = 2,
    NLM4_BLOCKED             = 3,
    NLM4_DENIED_GRACE_PERIOD = 4,
    NLM4_DEADLCK             = 5,
    NLM4_ROFS                = 6,
    NLM4_STALE_FH            = 7,
    NLM4_FBIG                = 8,
    NLM4_FAILED              = 9
};

struct nlm4_holder {
    bool     exclusive;
    int32    svid;
    netobj   oh;
    uint64   l_offset;
    uint64   l_len;
};

/*
 * The RFC's arm for every status but NLM4_DENIED is `default: void`.
 * Each is spelled out here, since a generated `default` arm forgets the
 * status it was decoded from and cannot be encoded; the wire form is
 * the same.
 */
union nlm4_testrply switch (nlm4_stats stat) {
    case NLM4_DENIED:
        nlm4_holder holder;
    case NLM4_GRANTED:
        void;
    case NLM4_DENIED_NOLOCKS:
        void;
    case NLM4_BLOCKED:
        void;
    case NLM4_DENIED_GRACE_PERIOD:
        void;
    case NLM4_DEADLCK:
        void;
    case NLM4_ROFS:
        void;
    case NLM4_STALE_FH:
        void;
    case NLM4_FBIG:
        void;
    case NLM4_FAILED:
        void;
};

struct nlm4_stat {
    nlm4_stats stat;
};

struct nlm4_res {
    netobj cookie;
    nlm4_stat stat;
};

struct nlm4_testres {
    netobj cookie;
    nlm4_testrply test_stat;
};

/* ===== Arguments ===== */

struct nlm4_lock {
    lm_name  caller_name;
    netobj   fh;
    netobj   oh;
    int32    svid;
    uint64   l_offset;
    uint64   l_len;
};

struct nlm4_lockargs {
    netobj    cookie;
    bool      block;
    bool      exclusive;
    nlm4_lock alock;
    bool      reclaim;
    int32     state;
};

struct nlm4_cancargs {
    netobj    cookie;
    bool      block;
    bool      exclusive;
    nlm4_lock alock;
};

struct nlm4_testargs {
    netobj    cookie;
    bool      exclusive;
    nlm4_lock alock;
};

struct nlm4_unlockargs {
    netobj    cookie;
    nlm4_lock alock;
};

/* ===== DOS file sharing (SHARE, UNSHARE) ===== */

enum fsh4_mode {
    fsm_DN  = 0,
    fsm_DR  = 1,
    fsm_DW  = 2,
    fsm_DRW = 3
};

enum fsh4_access {
    fsa_NONE = 0,
    fsa_R    = 1,
    fsa_W    = 2,
    fsa_RW   = 3
};

struct nlm4_share {
    lm_name     caller_name;
    netobj      fh;
    netobj      oh;
    fsh4_mode   mode;
    fsh4_access access;
};

struct nlm4_shareargs {
    netobj     cookie;
    nlm4_share share;
    bool       reclaim;
};

struct nlm4_shareres {
    netobj     cookie;
    nlm4_stats stat;
    int32      sequence;
};

/* ===== FREE_ALL ===== */

struct nlm4_notify {
    opaque name<LM_MAXNAMELEN>;
    int32  state;
};
