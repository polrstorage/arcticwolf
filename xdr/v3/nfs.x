/* NFS Protocol v3 (RFC 1813) */
/* Program number: 100003 */

/* ===== Constants ===== */

const FHSIZE3 = 64;
const NFS_PROGRAM = 100003;
const NFS_V3 = 3;

/* Maximum sizes */
const COOKIEVERFSIZE = 8;
const CREATEVERFSIZE = 8;
const WRITEVERFSIZE = 8;

/*
 * Every variable-length field has a maximum: the generated decoder
 * reserves the length a request claims before it reads a byte, and
 * refuses a claim above the maximum first (tests/test_xdr_bounds.rs
 * fails on a field without one). The values and their basis are in
 * src/limits.rs, which reads them from here.
 *
 * NFS3_MAXDATA: the most READ returns and WRITE writes, advertised as
 * FSINFO rtmax and wtmax (nfsd: NFSSVC_MAXBLKSIZE).
 * RPC_MAXRECORD: the longest record the server reads (rpc.x holds the
 * same number; src/limits.rs fails the build if they differ). No field
 * of a request can be longer than the record that carries it, so the
 * fields RFC 1813 gives no maximum of their own are bounded by it.
 * NFS3_MAXPATHLEN: the longest text of a symbolic link (nfsd:
 * NFS3_MAXPATHLEN, PATH_MAX). A SYMLINK that claims more is answered
 * NFS3ERR_NAMETOOLONG before this decoder is asked (src/nfs/symlink.rs).
 * NFS3_MAXNAMLEN: the longest name of an entry (nfsd: NFS3_MAXNAMLEN,
 * NAME_MAX). build.rs puts the hand-written filename3 of
 * src/protocol/v3/filename.rs in place of the generated one: a name
 * that claims more is read past, not kept, and answered
 * NFS3ERR_NAMETOOLONG.
 */
const NFS3_MAXDATA = 1048576;
const RPC_MAXRECORD = 1052672;
const NFS3_MAXPATHLEN = 4096;
const NFS3_MAXNAMLEN = 255;

/* ===== Common Types ===== */

typedef opaque fhandle3<FHSIZE3>;
typedef unsigned hyper uint64;
typedef hyper int64;
typedef unsigned int uint32;
typedef int int32;
/*
 * filename3 and nfspath3 are `string` in RFC 1813 section 2.5. They are
 * declared opaque here: the same bytes on the wire (RFC 4506 sections
 * 4.10 and 4.11), but a name or a link's text that is not UTF-8 decodes
 * rather than being answered GARBAGE_ARGS. nfsd takes any bytes in both
 * but a NUL and a `/` in a name (fs/nfsd/nfs3xdr.c,
 * `svcxdr_decode_filename3`) and a NUL in a link's text
 * (`svc_fill_symlink_pathname`, net/sunrpc/svc.c), and RFC 1813 section
 * 3.3.5 has a link's text "not interpreted".
 */
typedef opaque filename3<NFS3_MAXNAMLEN>;
typedef opaque nfspath3<NFS3_MAXPATHLEN>;
typedef unsigned hyper fileid3;
typedef unsigned hyper cookie3;
typedef opaque cookieverf3[COOKIEVERFSIZE];
typedef opaque createverf3[CREATEVERFSIZE];
typedef opaque writeverf3[WRITEVERFSIZE];

/* ===== NFS Status Codes ===== */

enum nfsstat3 {
    NFS3_OK             = 0,
    NFS3ERR_PERM        = 1,
    NFS3ERR_NOENT       = 2,
    NFS3ERR_IO          = 5,
    NFS3ERR_NXIO        = 6,
    NFS3ERR_ACCES       = 13,
    NFS3ERR_EXIST       = 17,
    NFS3ERR_XDEV        = 18,
    NFS3ERR_NODEV       = 19,
    NFS3ERR_NOTDIR      = 20,
    NFS3ERR_ISDIR       = 21,
    NFS3ERR_INVAL       = 22,
    NFS3ERR_FBIG        = 27,
    NFS3ERR_NOSPC       = 28,
    NFS3ERR_ROFS        = 30,
    NFS3ERR_MLINK       = 31,
    NFS3ERR_NAMETOOLONG = 63,
    NFS3ERR_NOTEMPTY    = 66,
    NFS3ERR_DQUOT       = 69,
    NFS3ERR_STALE       = 70,
    NFS3ERR_REMOTE      = 71,
    NFS3ERR_BADHANDLE   = 10001,
    NFS3ERR_NOT_SYNC    = 10002,
    NFS3ERR_BAD_COOKIE  = 10003,
    NFS3ERR_NOTSUPP     = 10004,
    NFS3ERR_TOOSMALL    = 10005,
    NFS3ERR_SERVERFAULT = 10006,
    NFS3ERR_BADTYPE     = 10007,
    NFS3ERR_JUKEBOX     = 10008
};

/* ===== File Types ===== */

enum ftype3 {
    NF3REG    = 1,  /* Regular file */
    NF3DIR    = 2,  /* Directory */
    NF3BLK    = 3,  /* Block device */
    NF3CHR    = 4,  /* Character device */
    NF3LNK    = 5,  /* Symbolic link */
    NF3SOCK   = 6,  /* Socket */
    NF3FIFO   = 7   /* FIFO */
};

/* ===== Time Specification ===== */

struct nfstime3 {
    uint32 seconds;
    uint32 nseconds;
};

/* ===== File Attributes ===== */

struct fattr3 {
    ftype3 type;
    uint32 mode;
    uint32 nlink;
    uint32 uid;
    uint32 gid;
    uint64 size;
    uint64 used;
    uint64 rdev;
    uint64 fsid;
    uint64 fileid;
    nfstime3 atime;
    nfstime3 mtime;
    nfstime3 ctime;
};

/* Attributes and a handle a result may leave out (RFC 1813 2.6,
 * post_op_attr and post_op_fh3). The RFC switches both on a bool; here
 * each is switched on an enum of the two values a bool has, as the
 * set_*3 unions below are and for the reason said there. The results of
 * READDIR and READDIRPLUS are written with them; those of the other
 * procedures still carry a bare fattr3 or fhandle3 where the RFC has one
 * of these, and their handlers write the discriminant by hand. */

enum attributes_follow3 {
    NO_ATTRIBUTES = 0,
    ATTRIBUTES_FOLLOW = 1
};

union post_op_attr switch (attributes_follow3 attributes_follow) {
    case ATTRIBUTES_FOLLOW:
        fattr3 attributes;
    case NO_ATTRIBUTES:
        void;
};

enum handle_follows3 {
    NO_HANDLE = 0,
    HANDLE_FOLLOWS = 1
};

union post_op_fh3 switch (handle_follows3 handle_follows) {
    case HANDLE_FOLLOWS:
        fhandle3 handle;
    case NO_HANDLE:
        void;
};

/* ===== GETATTR Procedure (1) ===== */

struct GETATTR3args {
    fhandle3 object;
};

struct GETATTR3resok {
    fattr3 obj_attributes;
};

union GETATTR3res switch (nfsstat3 status) {
    case NFS3_OK:
        GETATTR3resok resok;
    default:
        void;
};

/* ===== SETATTR Procedure (2) ===== */

enum time_how {
    DONT_CHANGE = 0,
    SET_TO_SERVER_TIME = 1,
    SET_TO_CLIENT_TIME = 2
};

/* Every arm of the unions of sattr3, and of sattrguard3, is a case of its
 * own, none `default`: what decodes a request then tells each arm from
 * the others (SET_TO_SERVER_TIME from DONT_CHANGE above all), and refuses
 * a discriminant that is none of them ("invalid union case"). RFC 1813
 * switches the set_*3 unions and sattrguard3 on a bool, which XDR defines
 * as the enum { FALSE = 0, TRUE = 1 } (RFC 4506 4.4): 2 is no bool. */

enum set_mode3_how {
    DONT_SET_MODE = 0,
    SET_MODE = 1
};

union set_mode3 switch (set_mode3_how set_it) {
    case SET_MODE:
        uint32 mode;
    case DONT_SET_MODE:
        void;
};

enum set_uid3_how {
    DONT_SET_UID = 0,
    SET_UID = 1
};

union set_uid3 switch (set_uid3_how set_it) {
    case SET_UID:
        uint32 uid;
    case DONT_SET_UID:
        void;
};

enum set_gid3_how {
    DONT_SET_GID = 0,
    SET_GID = 1
};

union set_gid3 switch (set_gid3_how set_it) {
    case SET_GID:
        uint32 gid;
    case DONT_SET_GID:
        void;
};

enum set_size3_how {
    DONT_SET_SIZE = 0,
    SET_SIZE = 1
};

union set_size3 switch (set_size3_how set_it) {
    case SET_SIZE:
        uint64 size;
    case DONT_SET_SIZE:
        void;
};

union set_atime switch (time_how set_it) {
    case SET_TO_CLIENT_TIME:
        nfstime3 atime;
    case SET_TO_SERVER_TIME:
        void;
    case DONT_CHANGE:
        void;
};

union set_mtime switch (time_how set_it) {
    case SET_TO_CLIENT_TIME:
        nfstime3 mtime;
    case SET_TO_SERVER_TIME:
        void;
    case DONT_CHANGE:
        void;
};

struct sattr3 {
    set_mode3 mode;
    set_uid3 uid;
    set_gid3 gid;
    set_size3 size;
    set_atime atime;
    set_mtime mtime;
};

enum sattrguard3_how {
    DONT_CHECK = 0,
    CHECK = 1
};

union sattrguard3 switch (sattrguard3_how check) {
    case CHECK:
        nfstime3 obj_ctime;
    case DONT_CHECK:
        void;
};

struct SETATTR3args {
    fhandle3 object;
    sattr3 new_attributes;
    sattrguard3 guard;
};

struct SETATTR3resok {
    fattr3 obj_wcc;
};

struct SETATTR3resfail {
    fattr3 obj_wcc;
};

union SETATTR3res switch (nfsstat3 status) {
    case NFS3_OK:
        SETATTR3resok resok;
    default:
        SETATTR3resfail resfail;
};

/* ===== LOOKUP Procedure (3) ===== */

struct LOOKUP3args {
    fhandle3 what_dir;
    filename3 name;
};

struct LOOKUP3resok {
    fhandle3 object;
    fattr3 obj_attributes;
    fattr3 dir_attributes;
};

struct LOOKUP3resfail {
    fattr3 dir_attributes;
};

union LOOKUP3res switch (nfsstat3 status) {
    case NFS3_OK:
        LOOKUP3resok resok;
    default:
        LOOKUP3resfail resfail;
};

/* ===== READ Procedure (6) ===== */

struct READ3args {
    fhandle3 file;
    uint64 offset;
    uint32 count;
};

struct READ3resok {
    fattr3 file_attributes;
    uint32 count;
    bool eof;
    opaque data<NFS3_MAXDATA>;
};

struct READ3resfail {
    fattr3 file_attributes;
};

union READ3res switch (nfsstat3 status) {
    case NFS3_OK:
        READ3resok resok;
    default:
        READ3resfail resfail;
};

/* ===== WRITE Procedure (7) ===== */

enum stable_how {
    UNSTABLE  = 0,
    DATA_SYNC = 1,
    FILE_SYNC = 2
};

struct WRITE3args {
    fhandle3 file;
    uint64 offset;
    uint32 count;
    stable_how stable;
    opaque data<RPC_MAXRECORD>;
};

struct WRITE3resok {
    fattr3 file_wcc_before;
    fattr3 file_wcc_after;
    uint32 count;
    stable_how committed;
    writeverf3 verf;
};

struct WRITE3resfail {
    fattr3 file_wcc;
};

union WRITE3res switch (nfsstat3 status) {
    case NFS3_OK:
        WRITE3resok resok;
    default:
        WRITE3resfail resfail;
};

/* ===== CREATE Procedure (8) ===== */

enum createmode3 {
    UNCHECKED = 0,
    GUARDED = 1,
    EXCLUSIVE = 2
};

union createhow3 switch (createmode3 mode) {
    case UNCHECKED:
    case GUARDED:
        sattr3 obj_attributes;
    case EXCLUSIVE:
        createverf3 verf;
};

struct CREATE3args {
    fhandle3 where_dir;
    filename3 name;
    createhow3 how;
};

struct CREATE3resok {
    fhandle3 object;
    fattr3 obj_attributes;
    fattr3 dir_wcc;
};

struct CREATE3resfail {
    fattr3 dir_wcc;
};

union CREATE3res switch (nfsstat3 status) {
    case NFS3_OK:
        CREATE3resok resok;
    default:
        CREATE3resfail resfail;
};

/* ===== REMOVE Procedure (12) ===== */

struct REMOVE3args {
    fhandle3 dir;
    filename3 name;
};

/* REMOVE3res is RemoveReply in src/protocol/v3/reply.rs: its wcc_data has
 * bool-discriminated unions, which xdrgen cannot generate. */

/* ===== MKDIR Procedure (9) ===== */

struct MKDIR3args {
    fhandle3 where_dir;
    filename3 name;
    sattr3 attributes;
};

struct MKDIR3resok {
    fhandle3 obj;            /* post_op_fh3 - new directory handle */
    fattr3 obj_attributes;   /* post_op_attr - new directory attributes */
    fattr3 dir_wcc;          /* wcc_data - parent directory wcc */
};

struct MKDIR3resfail {
    fattr3 dir_wcc;          /* wcc_data - parent directory wcc */
};

union MKDIR3res switch (nfsstat3 status) {
    case NFS3_OK:
        MKDIR3resok resok;
    default:
        MKDIR3resfail resfail;
};

/* ===== RMDIR Procedure (13) ===== */

struct RMDIR3args {
    fhandle3 dir;
    filename3 name;
};

/* RMDIR3res is RmdirReply in src/protocol/v3/reply.rs: its wcc_data has
 * bool-discriminated unions, which xdrgen cannot generate. */

/* ===== RENAME Procedure (14) ===== */

struct RENAME3args {
    fhandle3 from_dir;
    filename3 from_name;
    fhandle3 to_dir;
    filename3 to_name;
};

struct RENAME3resok {
    fattr3 fromdir_wcc;   /* wcc_data for source directory */
    fattr3 todir_wcc;     /* wcc_data for target directory */
};

struct RENAME3resfail {
    fattr3 fromdir_wcc;   /* wcc_data for source directory */
    fattr3 todir_wcc;     /* wcc_data for target directory */
};

union RENAME3res switch (nfsstat3 status) {
    case NFS3_OK:
        RENAME3resok resok;
    default:
        RENAME3resfail resfail;
};

/* ===== READLINK Procedure (5) ===== */

struct READLINK3args {
    fhandle3 symlink;
};

struct READLINK3resok {
    fattr3 symlink_attributes;  /* post_op_attr */
    nfspath3 data;              /* symlink target path */
};

struct READLINK3resfail {
    fattr3 symlink_attributes;  /* post_op_attr */
};

union READLINK3res switch (nfsstat3 status) {
    case NFS3_OK:
        READLINK3resok resok;
    default:
        READLINK3resfail resfail;
};

/* ===== SYMLINK Procedure (10) ===== */

struct symlinkdata3 {
    sattr3 symlink_attributes;
    nfspath3 symlink_data;      /* target path */
};

struct SYMLINK3args {
    fhandle3 where_dir;         /* directory handle */
    filename3 name;             /* symlink name */
    symlinkdata3 symlink;
};

struct SYMLINK3resok {
    fhandle3 obj;               /* post_op_fh3 - new symlink handle */
    fattr3 obj_attributes;      /* post_op_attr - new symlink attributes */
    fattr3 dir_wcc;             /* wcc_data - parent directory */
};

struct SYMLINK3resfail {
    fattr3 dir_wcc;             /* wcc_data - parent directory */
};

union SYMLINK3res switch (nfsstat3 status) {
    case NFS3_OK:
        SYMLINK3resok resok;
    default:
        SYMLINK3resfail resfail;
};

/* ===== MKNOD Procedure (11) ===== */

/* Device data for character and block devices */
struct devicedata3 {
    sattr3 dev_attributes;
    uint32 major;               /* major device number */
    uint32 minor;               /* minor device number */
};

/* MKNOD data - union based on file type */
union mknoddata3 switch (ftype3 type) {
    case NF3CHR:
        devicedata3 chr_device;
    case NF3BLK:
        devicedata3 blk_device;
    case NF3SOCK:
        sattr3 sock_attributes;
    case NF3FIFO:
        sattr3 pipe_attributes;
    /* Types MKNOD does not make: valid XDR, answered NFS3ERR_BADTYPE
       (RFC 1813 3.3.11; nfsd's nfs3svc_decode_mknodargs decodes them
       with no body, and nfsd3_proc_mknod answers nfserr_badtype). */
    case NF3REG:
        void;
    case NF3DIR:
        void;
    case NF3LNK:
        void;
};

struct MKNOD3args {
    fhandle3 where_dir;         /* directory handle */
    filename3 name;             /* name of special file to create */
    mknoddata3 what;
};

struct MKNOD3resok {
    fhandle3 obj;               /* post_op_fh3 - new object handle */
    fattr3 obj_attributes;      /* post_op_attr - new object attributes */
    fattr3 dir_wcc;             /* wcc_data - parent directory */
};

struct MKNOD3resfail {
    fattr3 dir_wcc;             /* wcc_data - parent directory */
};

union MKNOD3res switch (nfsstat3 status) {
    case NFS3_OK:
        MKNOD3resok resok;
    default:
        MKNOD3resfail resfail;
};

/* ===== LINK Procedure (15) ===== */

struct LINK3args {
    fhandle3 file;              /* source file handle */
    fhandle3 link_dir;          /* target directory handle */
    filename3 name;             /* new link name */
};

struct LINK3resok {
    fattr3 file_attributes;     /* post_op_attr - source file attributes */
    fattr3 linkdir_wcc;         /* wcc_data - target directory */
};

struct LINK3resfail {
    fattr3 file_attributes;     /* post_op_attr - source file attributes */
    fattr3 linkdir_wcc;         /* wcc_data - target directory */
};

union LINK3res switch (nfsstat3 status) {
    case NFS3_OK:
        LINK3resok resok;
    default:
        LINK3resfail resfail;
};

/* ===== ACCESS Procedure (4) ===== */

const ACCESS3_READ    = 0x0001;
const ACCESS3_LOOKUP  = 0x0002;
const ACCESS3_MODIFY  = 0x0004;
const ACCESS3_EXTEND  = 0x0008;
const ACCESS3_DELETE  = 0x0010;
const ACCESS3_EXECUTE = 0x0020;

struct ACCESS3args {
    fhandle3 object;
    uint32 access;
};

struct ACCESS3resok {
    fattr3 obj_attributes;
    uint32 access;
};

struct ACCESS3resfail {
    fattr3 obj_attributes;
};

union ACCESS3res switch (nfsstat3 status) {
    case NFS3_OK:
        ACCESS3resok resok;
    default:
        ACCESS3resfail resfail;
};

/* ===== FSSTAT Procedure (18) ===== */

struct FSSTAT3args {
    fhandle3 fsroot;
};

struct FSSTAT3resok {
    fattr3 obj_attributes;
    uint64 tbytes;
    uint64 fbytes;
    uint64 abytes;
    uint64 tfiles;
    uint64 ffiles;
    uint64 afiles;
    uint32 invarsec;
};

struct FSSTAT3resfail {
    fattr3 obj_attributes;
};

union FSSTAT3res switch (nfsstat3 status) {
    case NFS3_OK:
        FSSTAT3resok resok;
    default:
        FSSTAT3resfail resfail;
};

/* ===== FSINFO Procedure (19) ===== */

struct FSINFO3args {
    fhandle3 fsroot;
};

/* NOTE: RFC 1813 specifies post_op_attr (optional attributes with bool discriminator)
 * but xdrgen doesn't support bool discriminators. We handle this manually in Rust code.
 * These structures use fattr3 as placeholder - actual serialization is done manually. */

struct FSINFO3resok {
    fattr3 obj_attributes;
    uint32 rtmax;
    uint32 rtpref;
    uint32 rtmult;
    uint32 wtmax;
    uint32 wtpref;
    uint32 wtmult;
    uint32 dtpref;
    uint64 maxfilesize;
    nfstime3 time_delta;
    uint32 properties;
};

struct FSINFO3resfail {
    fattr3 obj_attributes;
};

union FSINFO3res switch (nfsstat3 status) {
    case NFS3_OK:
        FSINFO3resok resok;
    default:
        FSINFO3resfail resfail;
};

/* FSINFO properties */
const FSF3_LINK        = 0x0001;
const FSF3_SYMLINK     = 0x0002;
const FSF3_HOMOGENEOUS = 0x0008;
const FSF3_CANSETTIME  = 0x0010;

/* ===== READDIR Procedure (16) ===== */

struct READDIR3args {
    fhandle3 dir;
    cookie3 cookie;
    cookieverf3 cookieverf;
    uint32 count;
};

struct entry3 {
    fileid3 fileid;
    filename3 name;
    cookie3 cookie;
    entry3 *nextentry;
};

struct dirlist3 {
    entry3 *entries;
    bool eof;
};

struct READDIR3resok {
    post_op_attr dir_attributes;
    cookieverf3 cookieverf;
    dirlist3 reply;
};

struct READDIR3resfail {
    post_op_attr dir_attributes;
};

union READDIR3res switch (nfsstat3 status) {
    case NFS3_OK:
        READDIR3resok resok;
    default:
        READDIR3resfail resfail;
};

/* ===== READDIRPLUS Procedure (17) ===== */

struct READDIRPLUS3args {
    fhandle3 dir;
    cookie3 cookie;
    cookieverf3 cookieverf;
    uint32 dircount;
    uint32 maxcount;
};

struct entryplus3 {
    fileid3 fileid;
    filename3 name;
    cookie3 cookie;
    post_op_attr name_attributes;
    post_op_fh3 name_handle;
    entryplus3 *nextentry;
};

struct dirlistplus3 {
    entryplus3 *entries;
    bool eof;
};

struct READDIRPLUS3resok {
    post_op_attr dir_attributes;
    cookieverf3 cookieverf;
    dirlistplus3 reply;
};

struct READDIRPLUS3resfail {
    post_op_attr dir_attributes;
};

union READDIRPLUS3res switch (nfsstat3 status) {
    case NFS3_OK:
        READDIRPLUS3resok resok;
    default:
        READDIRPLUS3resfail resfail;
};

/* ===== PATHCONF Procedure (20) ===== */

struct PATHCONF3args {
    fhandle3 object;
};

struct PATHCONF3resok {
    fattr3 obj_attributes;
    uint32 linkmax;
    uint32 name_max;
    bool no_trunc;
    bool chown_restricted;
    bool case_insensitive;
    bool case_preserving;
};

struct PATHCONF3resfail {
    fattr3 obj_attributes;
};

union PATHCONF3res switch (nfsstat3 status) {
    case NFS3_OK:
        PATHCONF3resok resok;
    default:
        PATHCONF3resfail resfail;
};

/* ===== COMMIT Procedure (21) ===== */

struct COMMIT3args {
    fhandle3 file;
    uint64 offset;
    uint32 count;
};

struct COMMIT3resok {
    fattr3 file_wcc;           /* wcc_data for file */
    opaque writeverf[8];       /* write verifier */
};

struct COMMIT3resfail {
    fattr3 file_wcc;           /* wcc_data for file */
};

union COMMIT3res switch (nfsstat3 status) {
    case NFS3_OK:
        COMMIT3resok resok;
    default:
        COMMIT3resfail resfail;
};

/* ===== NULL Procedure (0) ===== */
/* Arguments: void */
/* Results: void */
