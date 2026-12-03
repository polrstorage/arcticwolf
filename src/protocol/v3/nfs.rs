// NFS Protocol Middleware
//
// Wraps xdrgen-generated NFS types and provides serialization helpers

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use std::io::Cursor;
use xdr_codec::{Pack, Unpack};

use crate::fsal;

// Include xdrgen-generated NFS types
#[allow(
    dead_code,
    deprecated,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    invalid_value,
    unused_assignments,
    clippy::all,
    clippy::restriction,
    reason = "xdrgen output"
)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/nfs_generated.rs"));
}

// Re-export generated types
pub use generated::*;

/// WRITE3args (RFC 1813 3.3.7) as the server takes them
/// ([`NfsMessage::deserialize_write3args`]): the fields of the generated
/// `WRITE3args`, with the data a share of the record it came in, not a
/// copy of it.
#[derive(Debug)]
pub struct WriteArgs {
    pub file: fhandle3,
    pub offset: u64,
    pub count: u32,
    pub stable: stable_how,
    pub data: Bytes,
}

/// Wrapper for NFS messages providing serialization helpers
pub struct NfsMessage;

/// The attributes a request asks to set, as the FSAL takes them; or,
/// when the server cannot store one of them, the status that refuses the
/// request (see [`NfsMessage::sattr3_to_fsal`]).
pub type Requested = std::result::Result<fsal::SetAttributes, nfsstat3>;

/// How CREATE makes its file (RFC 1813 3.3.8, `createhow3`), with what
/// each mode carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateHow {
    /// Made, or an existing file kept, with these attributes.
    Unchecked(fsal::SetAttributes),
    /// Made with these attributes, or refused if the name is taken.
    Guarded(fsal::SetAttributes),
    /// Made with no attributes, and the verifier.
    Exclusive([u8; 8]),
}

/// Raw XDR, read a word at a time and skipped over: what
/// [`NfsMessage::symlink3_target_length`] walks arguments with. It copies
/// nothing and allocates nothing.
struct Words<'a>(&'a [u8]);

impl Words<'_> {
    /// The next word, big-endian; `None` when fewer than four bytes are
    /// left.
    fn word(&mut self) -> Option<u32> {
        let (word, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*word))
    }

    /// Past the next `bytes` bytes; `None` when fewer are left.
    fn skip(&mut self, bytes: usize) -> Option<()> {
        self.0 = self.0.get(bytes..)?;
        Some(())
    }

    /// Past a field of `length` bytes and its padding to a whole word.
    fn skip_padded(&mut self, length: u32) -> Option<()> {
        let padded = usize::try_from(length).ok()?.checked_next_multiple_of(4)?;
        self.skip(padded)
    }
}

#[cfg(test)]
impl Default for sattr3 {
    /// A `sattr3` that sets nothing, for tests to set what they send.
    fn default() -> Self {
        sattr3 {
            mode: set_mode3::DONT_SET_MODE,
            uid: set_uid3::DONT_SET_UID,
            gid: set_gid3::DONT_SET_GID,
            size: set_size3::DONT_SET_SIZE,
            atime: set_atime::DONT_CHANGE,
            mtime: set_mtime::DONT_CHANGE,
        }
    }
}

impl NfsMessage {
    /// Deserialize GETATTR request
    pub fn deserialize_getattr3args(data: &[u8]) -> Result<GETATTR3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = GETATTR3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Serialize GETATTR response
    pub fn serialize_getattr3res(res: &GETATTR3res) -> Result<BytesMut> {
        let mut buf = Vec::new();
        res.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Deserialize LOOKUP request
    pub fn deserialize_lookup3args(data: &[u8]) -> Result<LOOKUP3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = LOOKUP3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Serialize LOOKUP response
    pub fn serialize_lookup3res(res: &LOOKUP3res) -> Result<BytesMut> {
        let mut buf = Vec::new();
        res.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Create a successful LOOKUP response
    pub fn create_lookup_ok(
        object: fhandle3,
        obj_attributes: fattr3,
        dir_attributes: fattr3,
    ) -> LOOKUP3res {
        LOOKUP3res::NFS3_OK(LOOKUP3resok {
            object,
            obj_attributes,
            dir_attributes,
        })
    }

    /// Create a LOOKUP error response
    ///
    /// LOOKUP error includes directory attributes in the failure case
    pub fn create_lookup_error_response(status: nfsstat3) -> Result<BytesMut> {
        // For LOOKUP error, we need status + post_op_attr (dir_attributes)
        // Since we don't have dir_attributes in error path, we use FALSE for post_op_attr
        let mut buf = Vec::new();
        (status as i32).pack(&mut buf)?;
        false.pack(&mut buf)?; // dir_attributes: post_op_attr = FALSE (no attributes)
        Ok(BytesMut::from(&buf[..]))
    }

    /// Deserialize READ request
    pub fn deserialize_read3args(data: &[u8]) -> Result<READ3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = READ3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Serialize READ response
    pub fn serialize_read3res(res: &READ3res) -> Result<BytesMut> {
        let mut buf = Vec::new();
        res.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Create a successful READ response
    pub fn create_read_ok(
        file_attributes: fattr3,
        count: u32,
        eof: bool,
        data: Vec<u8>,
    ) -> READ3res {
        READ3res::NFS3_OK(READ3resok {
            file_attributes,
            count,
            eof,
            data,
        })
    }

    /// Create a READ error response
    pub fn create_read_error_response(status: nfsstat3) -> Result<BytesMut> {
        // For READ error, we need status + post_op_attr (file_attributes)
        let mut buf = Vec::new();
        (status as i32).pack(&mut buf)?;
        false.pack(&mut buf)?; // file_attributes: post_op_attr = FALSE (no attributes)
        Ok(BytesMut::from(&buf[..]))
    }

    /// Create a successful GETATTR response
    pub fn create_getattr_ok(attrs: fattr3) -> GETATTR3res {
        GETATTR3res::NFS3_OK(GETATTR3resok {
            obj_attributes: attrs,
        })
    }

    /// Create a GETATTR error response
    ///
    /// Since the default variant can't be serialized, we manually create
    /// the error response by serializing just the status code
    pub fn create_getattr_error_response(status: nfsstat3) -> Result<BytesMut> {
        // For GETATTR error responses, we only need to serialize the nfsstat3 error code
        // The XDR union has 'default: void', so no additional data
        let mut buf = Vec::new();
        (status as i32).pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    // ===== WRITE Helpers =====

    /// Deserialize WRITE request, as nfsd decodes it
    /// (fs/nfsd/nfs3xdr.c, `nfs3svc_decode_writeargs`, v6.12 to master):
    ///
    /// - `count` other than the data's length word, greater or less:
    ///   undecodable ("request sanity", `args->count != args->len`);
    /// - `count` above `limits::MAX_DATA` (wtmax): cut to it, the data
    ///   too: a short write (RFC 1813 section 3.3.7);
    /// - fewer bytes of data in the request than that (cut) count:
    ///   undecodable (`xdr_stream_subsegment` fails); bytes past it are
    ///   not read.
    ///
    /// Undecodable is answered as any request the server cannot decode,
    /// today PROG_UNAVAIL; the next change to `src/rpc/server.rs` makes it
    /// GARBAGE_ARGS, nfsd's answer. The data is taken from the request
    /// directly, not through the generated decoder: nfsd takes no more of
    /// it than the count it has cut, and does not ask for its padding.
    /// Nothing is allocated or copied for it: what is kept, at most
    /// `MAX_DATA`, is a share of `data`, the record the request came in.
    pub fn deserialize_write3args(data: &Bytes) -> Result<WriteArgs> {
        let mut cursor = Cursor::new(&data[..]);
        let (file, _) = fhandle3::unpack(&mut cursor)?;
        let (offset, _) = u64::unpack(&mut cursor)?;
        let (count, _) = u32::unpack(&mut cursor)?;
        let (stable, _) = stable_how::unpack(&mut cursor)?;
        let (length, _) = u32::unpack(&mut cursor)?;
        if count != length {
            anyhow::bail!("WRITE3args: count {count} is not the data's length, {length}");
        }
        let count = count.min(crate::limits::MAX_DATA);
        let at = usize::try_from(cursor.position())
            .unwrap_or(usize::MAX)
            .min(data.len());
        let carried = data.len() - at;
        if carried < count as usize {
            anyhow::bail!("WRITE3args: {count} bytes of data claimed, {carried} carried");
        }
        Ok(WriteArgs {
            file,
            offset,
            count,
            stable,
            data: data.slice(at..at + count as usize),
        })
    }

    /// Create a WRITE error response
    pub fn create_write_error_response(status: nfsstat3) -> Result<BytesMut> {
        // For WRITE error, we need status + wcc_data (file_wcc)
        // wcc_data = pre_op_attr + post_op_attr
        let mut buf = Vec::new();
        (status as i32).pack(&mut buf)?;
        false.pack(&mut buf)?; // pre_op_attr = FALSE (no before attributes)
        false.pack(&mut buf)?; // post_op_attr = FALSE (no after attributes)
        Ok(BytesMut::from(&buf[..]))
    }

    /// How far a WRITE sent `stable` asks its data to get before it is
    /// answered (RFC 1813 3.3.7), in the FSAL's words.
    pub fn stability(stable: stable_how) -> fsal::Stability {
        match stable {
            stable_how::UNSTABLE => fsal::Stability::Unstable,
            stable_how::DATA_SYNC => fsal::Stability::DataSync,
            stable_how::FILE_SYNC => fsal::Stability::FileSync,
        }
    }

    /// The `committed` a WRITE answers for how far its data got. The one
    /// place a `stable_how` is made for a reply: the WRITE handler has it
    /// from the backend's answer (`fsal::Written::committed`), and names
    /// no level itself (`tests/test_architecture.rs`).
    pub fn committed(got: fsal::Stability) -> stable_how {
        match got {
            fsal::Stability::Unstable => stable_how::UNSTABLE,
            fsal::Stability::DataSync => stable_how::DATA_SYNC,
            fsal::Stability::FileSync => stable_how::FILE_SYNC,
        }
    }

    // ===== SETATTR Helpers =====

    /// Deserialize SETATTR request
    pub fn deserialize_setattr3args(data: &[u8]) -> Result<SETATTR3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = SETATTR3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Create a SETATTR error response
    pub fn create_setattr_error_response(status: nfsstat3) -> Result<BytesMut> {
        // For SETATTR error, we need status + wcc_data (obj_wcc)
        // wcc_data = pre_op_attr + post_op_attr
        let mut buf = Vec::new();
        (status as i32).pack(&mut buf)?;
        false.pack(&mut buf)?; // pre_op_attr = FALSE
        false.pack(&mut buf)?; // post_op_attr = FALSE
        Ok(BytesMut::from(&buf[..]))
    }

    // ===== CREATE Helpers =====

    /// Deserialize CREATE request
    pub fn deserialize_create3args(data: &[u8]) -> Result<CREATE3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = CREATE3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Create a CREATE error response
    pub fn create_create_error_response(status: nfsstat3) -> Result<BytesMut> {
        // For CREATE error, we need status + dir_wcc
        // dir_wcc = pre_op_attr + post_op_attr
        let mut buf = Vec::new();
        (status as i32).pack(&mut buf)?;
        false.pack(&mut buf)?; // pre_op_attr = FALSE
        false.pack(&mut buf)?; // post_op_attr = FALSE
        Ok(BytesMut::from(&buf[..]))
    }

    // ===== ACCESS Helpers =====

    /// Deserialize ACCESS request
    pub fn deserialize_access3args(data: &[u8]) -> Result<ACCESS3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = ACCESS3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Serialize ACCESS response
    pub fn serialize_access3res(res: &ACCESS3res) -> Result<BytesMut> {
        let mut buf = Vec::new();
        res.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Create a successful ACCESS response
    pub fn create_access_ok(obj_attributes: fattr3, access: u32) -> ACCESS3res {
        ACCESS3res::NFS3_OK(ACCESS3resok {
            obj_attributes,
            access,
        })
    }

    /// Create an ACCESS error response
    pub fn create_access_error_response(status: nfsstat3) -> Result<BytesMut> {
        let mut buf = Vec::new();
        (status as i32).pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    // ===== FSSTAT Helpers =====

    /// Deserialize FSSTAT request
    pub fn deserialize_fsstat3args(data: &[u8]) -> Result<FSSTAT3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = FSSTAT3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Serialize FSSTAT response
    pub fn serialize_fsstat3res(res: &FSSTAT3res) -> Result<BytesMut> {
        let mut buf = Vec::new();
        res.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Create a successful FSSTAT response
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per field of FSSTAT3resok"
    )]
    pub fn create_fsstat_ok(
        obj_attributes: fattr3,
        tbytes: u64,
        fbytes: u64,
        abytes: u64,
        tfiles: u64,
        ffiles: u64,
        afiles: u64,
        invarsec: u32,
    ) -> FSSTAT3res {
        FSSTAT3res::NFS3_OK(FSSTAT3resok {
            obj_attributes,
            tbytes,
            fbytes,
            abytes,
            tfiles,
            ffiles,
            afiles,
            invarsec,
        })
    }

    /// Create an FSSTAT error response
    pub fn create_fsstat_error_response(status: nfsstat3) -> Result<BytesMut> {
        let mut buf = Vec::new();
        (status as i32).pack(&mut buf)?;
        false.pack(&mut buf)?; // obj_attributes: post_op_attr = FALSE (no attributes)
        Ok(BytesMut::from(&buf[..]))
    }

    /// Deserialize PATHCONF request
    pub fn deserialize_pathconf3args(data: &[u8]) -> Result<PATHCONF3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = PATHCONF3args::unpack(&mut cursor)?;
        Ok(args)
    }

    // ===== FSINFO Helpers =====

    /// Deserialize FSINFO request
    pub fn deserialize_fsinfo3args(data: &[u8]) -> Result<FSINFO3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = FSINFO3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Serialize FSINFO response
    pub fn serialize_fsinfo3res(res: &FSINFO3res) -> Result<BytesMut> {
        let mut buf = Vec::new();
        res.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Create a successful FSINFO response with manual post_op_attr serialization
    ///
    /// RFC 1813 requires post_op_attr (bool discriminator + optional fattr3) but xdrgen
    /// doesn't support bool discriminators. We manually serialize the response here.
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per field of FSINFO3resok"
    )]
    pub fn create_fsinfo_ok(
        obj_attributes: fattr3,
        rtmax: u32,
        rtpref: u32,
        rtmult: u32,
        wtmax: u32,
        wtpref: u32,
        wtmult: u32,
        dtpref: u32,
        maxfilesize: u64,
        time_delta_seconds: u32,
        time_delta_nseconds: u32,
        properties: u32,
    ) -> Result<BytesMut> {
        // Manually serialize FSINFO response with proper post_op_attr format
        let mut buf = Vec::new();

        // 1. nfsstat3 status = NFS3_OK (0)
        (nfsstat3::NFS3_OK as i32).pack(&mut buf)?;

        // 2. post_op_attr: discriminator (bool TRUE = 1) + fattr3
        true.pack(&mut buf)?;
        obj_attributes.pack(&mut buf)?;

        // 3. FSINFO fields
        rtmax.pack(&mut buf)?;
        rtpref.pack(&mut buf)?;
        rtmult.pack(&mut buf)?;
        wtmax.pack(&mut buf)?;
        wtpref.pack(&mut buf)?;
        wtmult.pack(&mut buf)?;
        dtpref.pack(&mut buf)?;
        maxfilesize.pack(&mut buf)?;

        // 4. time_delta
        let time_delta = nfstime3 {
            seconds: time_delta_seconds,
            nseconds: time_delta_nseconds,
        };
        time_delta.pack(&mut buf)?;

        // 5. properties
        properties.pack(&mut buf)?;

        Ok(BytesMut::from(&buf[..]))
    }

    /// Create an FSINFO error response with manual post_op_attr serialization
    ///
    /// Error responses have post_op_attr with discriminator FALSE (no attributes)
    pub fn create_fsinfo_error_response(status: nfsstat3) -> Result<BytesMut> {
        let mut buf = Vec::new();

        // 1. nfsstat3 status (error code)
        (status as i32).pack(&mut buf)?;

        // 2. post_op_attr: discriminator (bool FALSE = 0, no fattr3 follows)
        false.pack(&mut buf)?;

        Ok(BytesMut::from(&buf[..]))
    }

    /// What a `sattr3` asks to set, as the FSAL takes it
    /// ([`fsal::SetAttributes`]): the one place a request's attributes are
    /// turned into what the server does, every field of it named, so none
    /// is left behind. Each arm of the request is told from the others by
    /// the generated decoder (xdr/v3/nfs.x gives each its own case).
    ///
    /// What the server cannot store is refused, before anything is done
    /// with the request:
    ///
    /// - a uid or gid of `u32::MAX`, which is `-1` to Linux, "leave it as
    ///   it is", and no id: `NFS3ERR_INVAL`, which RFC 1813 3.3.2 says
    ///   "may be returned if the server can not store a uid or gid in its
    ///   own representation". nfsd drops such an id from the request
    ///   instead (`uid_valid` in `svcxdr_decode_sattr3`, fs/nfsd/nfs3xdr.c);
    /// - a time whose nanoseconds are a second or more: `NFS3ERR_INVAL`.
    ///   nfsd passes those on unchecked; `utimensat(2)` refuses them.
    ///
    /// The mode keeps its permission bits, set-id and sticky (`0o7777`),
    /// as nfsd keeps `S_IALLUGO` of it (`nfsd_sanitize_attrs`). A size is
    /// taken as it is sent: one larger than a file can be is refused,
    /// NFS3ERR_FBIG, where nfsd refuses it, once the handle and the
    /// permissions are settled (`perm::check_setattr`).
    pub fn sattr3_to_fsal(attrs: &sattr3) -> Requested {
        let sattr3 {
            mode,
            uid,
            gid,
            size,
            atime,
            mtime,
        } = attrs;
        let id = |id: u32| {
            if id == u32::MAX {
                Err(nfsstat3::NFS3ERR_INVAL)
            } else {
                Ok(id)
            }
        };
        let time = |time: &nfstime3| {
            if time.nseconds >= 1_000_000_000 {
                Err(nfsstat3::NFS3ERR_INVAL)
            } else {
                Ok(fsal::SetTime::ClientTime(fsal::FileTime {
                    seconds: i64::from(time.seconds),
                    nseconds: time.nseconds,
                }))
            }
        };
        Ok(fsal::SetAttributes {
            mode: match mode {
                set_mode3::SET_MODE(mode) => Some(mode & 0o7777),
                set_mode3::DONT_SET_MODE => None,
            },
            uid: match uid {
                set_uid3::SET_UID(uid) => Some(id(*uid)?),
                set_uid3::DONT_SET_UID => None,
            },
            gid: match gid {
                set_gid3::SET_GID(gid) => Some(id(*gid)?),
                set_gid3::DONT_SET_GID => None,
            },
            size: match size {
                set_size3::SET_SIZE(size) => Some(*size),
                set_size3::DONT_SET_SIZE => None,
            },
            atime: match atime {
                set_atime::SET_TO_CLIENT_TIME(atime) => time(atime)?,
                set_atime::SET_TO_SERVER_TIME => fsal::SetTime::ServerTime,
                set_atime::DONT_CHANGE => fsal::SetTime::Keep,
            },
            mtime: match mtime {
                set_mtime::SET_TO_CLIENT_TIME(mtime) => time(mtime)?,
                set_mtime::SET_TO_SERVER_TIME => fsal::SetTime::ServerTime,
                set_mtime::DONT_CHANGE => fsal::SetTime::Keep,
            },
        })
    }

    /// How CREATE is to make its file, with the attributes an UNCHECKED or
    /// GUARDED create asks it to have; or the status that refuses one the
    /// server cannot store ([`Self::sattr3_to_fsal`]).
    pub fn create3_how(args: &CREATE3args) -> std::result::Result<CreateHow, nfsstat3> {
        Ok(match &args.how {
            createhow3::UNCHECKED(attrs) => CreateHow::Unchecked(Self::sattr3_to_fsal(attrs)?),
            createhow3::GUARDED(attrs) => CreateHow::Guarded(Self::sattr3_to_fsal(attrs)?),
            createhow3::EXCLUSIVE(verf) => CreateHow::Exclusive(verf.0),
        })
    }

    /// The `wcc_attr` of an object (RFC 1813 2.6): its size, mtime and
    /// ctime, from the same attributes [`fsal_to_fattr3`](Self::fsal_to_fattr3)
    /// converts.
    pub fn fsal_to_wcc_attr(attrs: &fsal::FileAttributes) -> super::reply::WccAttr {
        let fattr3 {
            size, mtime, ctime, ..
        } = Self::fsal_to_fattr3(attrs);
        super::reply::WccAttr { size, mtime, ctime }
    }

    /// A time of the FSAL as an `nfstime3`, whose seconds are 32 bits
    /// without a sign: their low 32 bits, what nfsd sends
    /// (`encode_nfstime3`, fs/nfsd/nfs3xdr.c, `(u32)time->tv_sec`), and
    /// what the Linux client reads back as the same time from 1970 to
    /// 2106. A time before 1970 or after 2106 comes out another time
    /// inside that range; NFSv3 has no way to say it.
    fn fsal_to_nfstime3(time: fsal::FileTime) -> nfstime3 {
        nfstime3 {
            seconds: time.seconds as u32,
            nseconds: time.nseconds,
        }
    }

    /// Convert FSAL FileAttributes to NFS fattr3: the one place that is
    /// done, for every procedure. Each field is the FSAL's own: `mode` is
    /// already its permission bits alone, and `rdev` its major and minor,
    /// which go out as `specdata1` and `specdata2` (here one `uint64`,
    /// major in its high word: the same eight bytes on the wire).
    pub fn fsal_to_fattr3(attrs: &fsal::FileAttributes) -> fattr3 {
        // Convert FileType to ftype3
        let ftype = match attrs.ftype {
            fsal::FileType::RegularFile => ftype3::NF3REG,
            fsal::FileType::Directory => ftype3::NF3DIR,
            fsal::FileType::BlockDevice => ftype3::NF3BLK,
            fsal::FileType::CharDevice => ftype3::NF3CHR,
            fsal::FileType::SymbolicLink => ftype3::NF3LNK,
            fsal::FileType::Socket => ftype3::NF3SOCK,
            fsal::FileType::NamedPipe => ftype3::NF3FIFO,
        };

        // Convert rdev tuple (u32, u32) to u64
        let rdev = ((attrs.rdev.0 as u64) << 32) | (attrs.rdev.1 as u64);

        fattr3 {
            type_: ftype,
            mode: attrs.mode,
            nlink: attrs.nlink,
            uid: attrs.uid,
            gid: attrs.gid,
            size: attrs.size,
            used: attrs.used,
            rdev,
            fsid: attrs.fsid,
            fileid: attrs.fileid,
            atime: Self::fsal_to_nfstime3(attrs.atime),
            mtime: Self::fsal_to_nfstime3(attrs.mtime),
            ctime: Self::fsal_to_nfstime3(attrs.ctime),
        }
    }

    /// Deserialize READDIR request
    pub fn deserialize_readdir3args(data: &[u8]) -> Result<READDIR3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = READDIR3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Serialize READDIR response
    pub fn serialize_readdir3res(res: &READDIR3res) -> Result<BytesMut> {
        let mut buf = Vec::new();
        res.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Create a successful READDIR response
    pub fn create_readdir_ok(
        dir_attributes: fattr3,
        cookieverf: cookieverf3,
        entries: Option<Box<entry3>>,
        eof: bool,
    ) -> READDIR3res {
        READDIR3res::NFS3_OK(READDIR3resok {
            dir_attributes,
            cookieverf,
            reply: dirlist3 { entries, eof },
        })
    }

    /// Create a READDIR error response
    pub fn create_readdir_error_response(status: nfsstat3) -> Result<BytesMut> {
        let mut buf = Vec::new();
        (status as i32).pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Deserialize READDIRPLUS3args from XDR bytes
    pub fn deserialize_readdirplus3args(data: &[u8]) -> Result<READDIRPLUS3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = READDIRPLUS3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Create a READDIRPLUS error response
    pub fn create_readdirplus_error_response(status: nfsstat3) -> Result<BytesMut> {
        let mut buf = Vec::new();
        (status as i32).pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Deserialize REMOVE3args from XDR bytes
    pub fn deserialize_remove3args(data: &[u8]) -> Result<REMOVE3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = REMOVE3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Deserialize MKDIR3args from XDR bytes
    pub fn deserialize_mkdir3args(data: &[u8]) -> Result<MKDIR3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = MKDIR3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Deserialize RMDIR3args from XDR bytes
    pub fn deserialize_rmdir3args(data: &[u8]) -> Result<RMDIR3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = RMDIR3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Deserialize RENAME3args from XDR bytes
    pub fn deserialize_rename3args(data: &[u8]) -> Result<RENAME3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = RENAME3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Deserialize READLINK3args from XDR bytes
    pub fn deserialize_readlink3args(data: &[u8]) -> Result<READLINK3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = READLINK3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Deserialize SYMLINK3args from XDR bytes
    pub fn deserialize_symlink3args(data: &[u8]) -> Result<SYMLINK3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = SYMLINK3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// The length the target of a SYMLINK claims, read from the raw
    /// SYMLINK3args `data` without decoding them: nothing is allocated,
    /// whatever the request claims. The SYMLINK handler asks this before
    /// it decodes, to refuse a target of no length or longer than
    /// `crate::limits::MAX_PATH` before anything is made of it, as nfsd
    /// does (`nfsd3_proc_symlink`, fs/nfsd/nfs3proc.c: `tlen` is looked at
    /// before the target is copied).
    ///
    /// It walks what comes before the target (xdr/v3/nfs.x, `SYMLINK3args`):
    /// the directory's handle, the name, and the six unions of `sattr3`,
    /// each a discriminant and, in its one arm that carries a value, that
    /// value. `None` for arguments it cannot walk (a handle longer than a
    /// handle is, a discriminant no arm has, arguments that end early),
    /// and for a target the arguments do not carry whole (nfsd refuses
    /// those as it decodes: `xdr_inline_decode` in
    /// `nfs3svc_decode_symlinkargs`, fs/nfsd/nfs3xdr.c): the generated
    /// decoder then answers them as it answers any other arguments.
    ///
    /// Written by hand, beside the generated decoder: this module's tests
    /// hold the two to the same length for every shape of `sattr3`.
    pub fn symlink3_target_length(data: &[u8]) -> Option<u32> {
        let mut words = Words(data);
        // where_dir, then name.
        let handle = words.word()?;
        if i64::from(handle) > FHSIZE3 {
            return None;
        }
        words.skip_padded(handle)?;
        let name = words.word()?;
        words.skip_padded(name)?;
        // mode, uid and gid carry a word when set; size, two.
        for value in [4, 4, 4, 8] {
            match words.word()? {
                0 => {}
                1 => words.skip(value)?,
                _ => return None,
            }
        }
        // atime and mtime carry an nfstime3 when set to the client's.
        for _ in 0..2 {
            match words.word()? {
                0 | 1 => {}
                2 => words.skip(8)?,
                _ => return None,
            }
        }
        let target = words.word()?;
        // Carried whole, padding included.
        words.skip_padded(target)?;
        Some(target)
    }

    /// Deserialize LINK3args from XDR bytes
    pub fn deserialize_link3args(data: &[u8]) -> Result<LINK3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = LINK3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Deserialize COMMIT3args from XDR bytes
    pub fn deserialize_commit3args(data: &[u8]) -> Result<COMMIT3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = COMMIT3args::unpack(&mut cursor)?;
        Ok(args)
    }

    /// Deserialize MKNOD3args from XDR bytes
    pub fn deserialize_mknod3args(data: &[u8]) -> Result<MKNOD3args> {
        let mut cursor = Cursor::new(data);
        let (args, _bytes_read) = MKNOD3args::unpack(&mut cursor)?;
        Ok(args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every shape a `sattr3` has: each of mode, uid, gid and size set or
    /// not, each time left, the server's or the client's (2^4 * 3^2).
    fn every_sattr3() -> Vec<sattr3> {
        let time = nfstime3 {
            seconds: 7,
            nseconds: 9,
        };
        let mut shapes = Vec::new();
        for bits in 0..16u32 {
            for atime in 0..3 {
                for mtime in 0..3 {
                    shapes.push(sattr3 {
                        mode: match bits & 1 {
                            0 => set_mode3::DONT_SET_MODE,
                            _ => set_mode3::SET_MODE(0o644),
                        },
                        uid: match bits & 2 {
                            0 => set_uid3::DONT_SET_UID,
                            _ => set_uid3::SET_UID(1000),
                        },
                        gid: match bits & 4 {
                            0 => set_gid3::DONT_SET_GID,
                            _ => set_gid3::SET_GID(100),
                        },
                        size: match bits & 8 {
                            0 => set_size3::DONT_SET_SIZE,
                            _ => set_size3::SET_SIZE(5),
                        },
                        atime: match atime {
                            0 => set_atime::DONT_CHANGE,
                            1 => set_atime::SET_TO_SERVER_TIME,
                            _ => set_atime::SET_TO_CLIENT_TIME(time),
                        },
                        mtime: match mtime {
                            0 => set_mtime::DONT_CHANGE,
                            1 => set_mtime::SET_TO_SERVER_TIME,
                            _ => set_mtime::SET_TO_CLIENT_TIME(time),
                        },
                    });
                }
            }
        }
        assert_eq!(shapes.len(), 144);
        shapes
    }

    /// SYMLINK3args of `attributes`, packed: the handle, the name and the
    /// target by hand, the `sattr3` by the generated encoder.
    fn packed(handle: &[u8], name: &str, attributes: &sattr3, target: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        xdr_codec::pack_opaque_flex(handle, None, &mut buf).unwrap();
        xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut buf).unwrap();
        attributes.pack(&mut buf).unwrap();
        xdr_codec::pack_opaque_flex(target.as_bytes(), None, &mut buf).unwrap();
        buf
    }

    /// The length read by hand is the length of the target the generated
    /// decoder decodes, for every shape of `sattr3`, handles and names of
    /// every padding, and targets up to the longest it takes; and where
    /// the arguments end, anywhere, neither gives one: the walk gives no
    /// length for arguments that end within the target, and the decoder
    /// refuses them, as nfsd does (`src/protocol/xdr.rs`).
    #[test]
    fn the_target_length_read_by_hand_is_the_generated_decoders() {
        let handles: [&[u8]; 3] = [&[], &[1; 33], &[2; 64]];
        let mut checked = 0;
        for (shape, attributes) in every_sattr3().iter().enumerate() {
            let handle = handles[shape % 3];
            let name = "name".repeat(shape % 7 + 1);
            let name = &name[..name.len() - shape % 4];
            let target = "t".repeat([1, 2, 3, 4, 255, 4095, 4096][shape % 7]);
            let args = packed(handle, name, attributes, &target);
            let decoded = NfsMessage::deserialize_symlink3args(&args).unwrap();
            assert_eq!(decoded.symlink.symlink_data.0, target);
            assert_eq!(
                NfsMessage::symlink3_target_length(&args),
                Some(target.len() as u32),
                "{attributes:?}"
            );
            // Cut anywhere: a byte at a time up to the target, then in
            // strides through it.
            let head = args.len() - target.len().next_multiple_of(4);
            for cut in (0..head).chain((head..args.len()).step_by(61)) {
                assert!(
                    NfsMessage::deserialize_symlink3args(&args[..cut]).is_err(),
                    "{attributes:?} cut at {cut}"
                );
                assert_eq!(
                    NfsMessage::symlink3_target_length(&args[..cut]),
                    None,
                    "{attributes:?} cut at {cut}"
                );
                checked += 1;
            }
        }
        assert!(checked > 10_000, "{checked}");
    }

    /// What the generated decoder refuses, the hand-written walk gives no
    /// length for: a handle longer than a handle is, and a discriminant no
    /// arm of a `sattr3` union has. A target of no length, or longer than
    /// the decoder takes, it does read: the handler answers those.
    #[test]
    fn the_walk_gives_no_length_for_arguments_the_decoder_refuses() {
        let args = |handle: &[u8], discriminants: [u32; 6], target: u32, carried: usize| {
            let mut buf = Vec::new();
            xdr_codec::pack_opaque_flex(handle, None, &mut buf).unwrap();
            xdr_codec::pack_opaque_flex(b"name", None, &mut buf).unwrap();
            for discriminant in discriminants {
                buf.extend_from_slice(&discriminant.to_be_bytes());
            }
            buf.extend_from_slice(&target.to_be_bytes());
            buf.resize(buf.len() + carried, b't');
            buf
        };
        let unset = [0u32; 6];
        let length = NfsMessage::symlink3_target_length;
        let refused = |args: &[u8]| NfsMessage::deserialize_symlink3args(args).is_err();

        assert_eq!(length(&args(&[1; 8], unset, 8, 8)), Some(8));
        assert!(!refused(&args(&[1; 8], unset, 8, 8)));
        // A handle of 65 bytes.
        assert_eq!(length(&args(&[1; 65], unset, 8, 8)), None);
        assert!(refused(&args(&[1; 65], unset, 8, 8)));
        // A discriminant of 2 where only 0 and 1 are, of 3 where 0 to 2.
        for at in 0..6 {
            let mut discriminants = unset;
            discriminants[at] = if at < 4 { 2 } else { 3 };
            assert_eq!(length(&args(&[1; 8], discriminants, 8, 8)), None, "{at}");
            assert!(refused(&args(&[1; 8], discriminants, 8, 8)), "{at}");
        }
        // No length, and more than the decoder takes: read, for the
        // handler; the decoder refuses the second.
        assert_eq!(length(&args(&[1; 8], unset, 0, 0)), Some(0));
        assert_eq!(length(&args(&[1; 8], unset, 4097, 4100)), Some(4097));
        assert!(refused(&args(&[1; 8], unset, 4097, 4100)));
        assert!(!refused(&args(&[1; 8], unset, 4096, 4096)));
        // A target the arguments do not carry whole, its padding included.
        assert_eq!(length(&args(&[1; 8], unset, 4097, 4099)), None);
        assert_eq!(length(&args(&[1; 8], unset, u32::MAX, 16)), None);
        assert_eq!(length(&args(&[1; 8], unset, 5, 7)), None);
    }
}
