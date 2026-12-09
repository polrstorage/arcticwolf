// NFSv3 procedure results as values
//
// A handler returns one of these and the dispatcher encodes it. What a
// procedure answers is then written down once, in the shape RFC 1813 gives
// it, and a test reads fields instead of bytes.

use anyhow::Result;
use bytes::BytesMut;
use xdr_codec::Pack;

use super::nfs::{fattr3, nfsstat3, nfstime3};
use super::rpc::RpcMessage;

/// A procedure result that knows its XDR encoding.
pub trait NfsReply {
    /// Append the result to `out`, starting with its `nfsstat3`.
    fn encode(&self, out: &mut Vec<u8>) -> Result<()>;
}

/// The accepted RPC reply that carries `reply` for the call `xid`.
pub fn to_rpc_reply(xid: u32, reply: &impl NfsReply) -> Result<BytesMut> {
    let mut body = Vec::new();
    reply.encode(&mut body)?;
    RpcMessage::create_success_reply_with_data(xid, BytesMut::from(body.as_slice()))
}

/// `wcc_attr` (RFC 1813 §2.6): what a client compares with its cache to
/// tell whether someone else changed the object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WccAttr {
    pub size: u64,
    pub mtime: nfstime3,
    pub ctime: nfstime3,
}

/// `wcc_data` (RFC 1813 §2.6): an object before and after the operation.
/// Either side may be missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WccData {
    pub before: Option<WccAttr>,
    pub after: Option<fattr3>,
}

impl WccData {
    /// Neither side: for a reply that has the object's attributes neither
    /// before nor after.
    pub fn none() -> Self {
        WccData {
            before: None,
            after: None,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match &self.before {
            Some(attr) => {
                true.pack(out)?;
                attr.size.pack(out)?;
                attr.mtime.pack(out)?;
                attr.ctime.pack(out)?;
            }
            None => {
                false.pack(out)?;
            }
        }
        match &self.after {
            Some(attr) => {
                true.pack(out)?;
                attr.pack(out)?;
            }
            None => {
                false.pack(out)?;
            }
        }
        Ok(())
    }
}

/// `REMOVE3res` (RFC 1813 §3.3.12). Its success and failure arms carry the
/// same data, so one struct covers both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoveReply {
    pub status: nfsstat3,
    pub dir_wcc: WccData,
}

impl NfsReply for RemoveReply {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        (self.status as i32).pack(out)?;
        self.dir_wcc.encode(out)
    }
}

/// `SETATTR3res` (RFC 1813 §3.3.2). Its success and failure arms carry the
/// same data, so one struct covers both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetattrReply {
    pub status: nfsstat3,
    pub obj_wcc: WccData,
}

impl NfsReply for SetattrReply {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        (self.status as i32).pack(out)?;
        self.obj_wcc.encode(out)
    }
}

/// `CREATE3resfail` (RFC 1813 §3.3.8): the status and `dir_wcc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateFailure {
    pub status: nfsstat3,
    pub dir_wcc: WccData,
}

impl NfsReply for CreateFailure {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        (self.status as i32).pack(out)?;
        self.dir_wcc.encode(out)
    }
}

/// What CREATE, MKDIR, SYMLINK and MKNOD answer (RFC 1813 §3.3.8 to
/// §3.3.11: `CREATE3res`, `MKDIR3res`, `SYMLINK3res`, `MKNOD3res`, one
/// shape): on success the new object's handle (`post_op_fh3`) and
/// attributes (`post_op_attr`), then the directory's `wcc_data`; on
/// failure the directory's `wcc_data` alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MadeReply {
    pub status: nfsstat3,
    /// The new object's handle, on success.
    pub obj: Option<Vec<u8>>,
    /// The new object's attributes, on success.
    pub obj_attributes: Option<fattr3>,
    pub dir_wcc: WccData,
}

impl MadeReply {
    /// A failure of `status`, with the directory's `wcc_data`.
    pub fn failed(status: nfsstat3, dir_wcc: WccData) -> Self {
        MadeReply {
            status,
            obj: None,
            obj_attributes: None,
            dir_wcc,
        }
    }
}

impl NfsReply for MadeReply {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        (self.status as i32).pack(out)?;
        if self.status == nfsstat3::NFS3_OK {
            match &self.obj {
                Some(handle) => {
                    true.pack(out)?;
                    xdr_codec::pack_opaque_flex(handle, None, out)?;
                }
                None => {
                    false.pack(out)?;
                }
            }
            match &self.obj_attributes {
                Some(attr) => {
                    true.pack(out)?;
                    attr.pack(out)?;
                }
                None => {
                    false.pack(out)?;
                }
            }
        }
        self.dir_wcc.encode(out)
    }
}

/// `RMDIR3res` (RFC 1813 §3.3.13). Its success and failure arms carry the
/// same data, so one struct covers both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RmdirReply {
    pub status: nfsstat3,
    pub dir_wcc: WccData,
}

impl NfsReply for RmdirReply {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        (self.status as i32).pack(out)?;
        self.dir_wcc.encode(out)
    }
}

/// `RENAME3res` (RFC 1813 §3.3.14): the status, then the `wcc_data` of
/// the directory the entry left and of the one it went to, in either arm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenameReply {
    pub status: nfsstat3,
    pub fromdir_wcc: WccData,
    pub todir_wcc: WccData,
}

impl NfsReply for RenameReply {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        (self.status as i32).pack(out)?;
        self.fromdir_wcc.encode(out)?;
        self.todir_wcc.encode(out)
    }
}

/// `LINK3res` (RFC 1813 §3.3.15): the status, the file's attributes
/// (`post_op_attr`), then the directory's `wcc_data`, in either arm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkReply {
    pub status: nfsstat3,
    pub file_attributes: Option<fattr3>,
    pub linkdir_wcc: WccData,
}

impl NfsReply for LinkReply {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        (self.status as i32).pack(out)?;
        match &self.file_attributes {
            Some(attr) => {
                true.pack(out)?;
                attr.pack(out)?;
            }
            None => {
                false.pack(out)?;
            }
        }
        self.linkdir_wcc.encode(out)
    }
}

#[cfg(test)]
mod tests {
    use super::super::nfs::ftype3;
    use super::*;

    fn encoded(reply: &impl NfsReply) -> Vec<u8> {
        let mut out = Vec::new();
        reply.encode(&mut out).unwrap();
        out
    }

    fn directory_attributes() -> fattr3 {
        let time = |seconds| nfstime3 {
            seconds,
            nseconds: 0,
        };
        fattr3 {
            type_: ftype3::NF3DIR,
            mode: 0o755,
            nlink: 2,
            uid: 10,
            gid: 20,
            size: 4096,
            used: 4096,
            rdev: 0,
            fsid: 7,
            fileid: 8,
            atime: time(1),
            mtime: time(2),
            ctime: time(3),
        }
    }

    #[test]
    fn remove_reply_without_attributes_is_the_status_and_two_absent_markers() {
        let reply = RemoveReply {
            status: nfsstat3::NFS3ERR_NOENT,
            dir_wcc: WccData {
                before: None,
                after: None,
            },
        };
        #[rustfmt::skip]
        assert_eq!(encoded(&reply), [
            0, 0, 0, 2, // NFS3ERR_NOENT
            0, 0, 0, 0, // before: absent
            0, 0, 0, 0, // after: absent
        ]);
    }

    /// What `dir_wcc` itself looks like is pinned by the `wcc_data_*` tests
    /// below; this one pins where REMOVE puts it.
    #[test]
    fn remove_reply_is_the_status_followed_by_dir_wcc() {
        let dir_wcc = WccData {
            before: Some(WccAttr {
                size: 4096,
                mtime: nfstime3 {
                    seconds: 2,
                    nseconds: 0,
                },
                ctime: nfstime3 {
                    seconds: 3,
                    nseconds: 0,
                },
            }),
            after: Some(directory_attributes()),
        };
        let mut expected = vec![0, 0, 0, 0]; // NFS3_OK
        dir_wcc.encode(&mut expected).unwrap();
        assert_eq!(expected.len(), 4 + (4 + 24) + (4 + 84));

        let reply = RemoveReply {
            status: nfsstat3::NFS3_OK,
            dir_wcc,
        };
        assert_eq!(encoded(&reply), expected);
    }

    #[test]
    fn rmdir_reply_without_attributes_is_the_status_and_two_absent_markers() {
        let reply = RmdirReply {
            status: nfsstat3::NFS3ERR_NOTEMPTY,
            dir_wcc: WccData {
                before: None,
                after: None,
            },
        };
        #[rustfmt::skip]
        assert_eq!(encoded(&reply), [
            0, 0, 0, 66, // NFS3ERR_NOTEMPTY
            0, 0, 0, 0,  // before: absent
            0, 0, 0, 0,  // after: absent
        ]);
    }

    #[test]
    fn wcc_data_before_is_size_then_mtime_then_ctime() {
        let reply = RmdirReply {
            status: nfsstat3::NFS3_OK,
            dir_wcc: WccData {
                before: Some(WccAttr {
                    size: 0x0102,
                    mtime: nfstime3 {
                        seconds: 3,
                        nseconds: 4,
                    },
                    ctime: nfstime3 {
                        seconds: 5,
                        nseconds: 6,
                    },
                }),
                after: None,
            },
        };
        #[rustfmt::skip]
        assert_eq!(encoded(&reply), [
            0, 0, 0, 0,             // NFS3_OK
            0, 0, 0, 1,             // before: present
            0, 0, 0, 0, 0, 0, 1, 2, // size
            0, 0, 0, 3, 0, 0, 0, 4, // mtime
            0, 0, 0, 5, 0, 0, 0, 6, // ctime
            0, 0, 0, 0,             // after: absent
        ]);
    }

    #[test]
    fn wcc_data_after_is_a_marker_and_the_whole_fattr3() {
        let attributes = directory_attributes();
        let mut fattr3_bytes = Vec::new();
        attributes.pack(&mut fattr3_bytes).unwrap();
        assert_eq!(fattr3_bytes.len(), 84, "fattr3 is 84 bytes on the wire");

        let reply = RmdirReply {
            status: nfsstat3::NFS3_OK,
            dir_wcc: WccData {
                before: None,
                after: Some(attributes),
            },
        };
        let mut expected = vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        expected.extend_from_slice(&fattr3_bytes);
        assert_eq!(encoded(&reply), expected);
    }

    /// A creating procedure's success is the status, the handle (a marker,
    /// its length, its bytes padded to four), the attributes (a marker and
    /// the whole `fattr3`) and `dir_wcc`; its failure is the status and
    /// `dir_wcc`, whatever else it holds.
    #[test]
    fn made_reply_is_the_handle_and_attributes_then_dir_wcc() {
        let attributes = directory_attributes();
        let mut fattr3_bytes = Vec::new();
        attributes.pack(&mut fattr3_bytes).unwrap();
        let reply = MadeReply {
            status: nfsstat3::NFS3_OK,
            obj: Some(vec![1, 2, 3, 4, 5]),
            obj_attributes: Some(attributes.clone()),
            dir_wcc: WccData::none(),
        };
        let mut expected = vec![0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 5, 1, 2, 3, 4, 5, 0, 0, 0];
        expected.extend_from_slice(&[0, 0, 0, 1]);
        expected.extend_from_slice(&fattr3_bytes);
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(encoded(&reply), expected);
        let bare = MadeReply {
            status: nfsstat3::NFS3_OK,
            obj: None,
            obj_attributes: None,
            dir_wcc: WccData::none(),
        };
        assert_eq!(encoded(&bare), [0u8; 20]);
        let failed = MadeReply {
            status: nfsstat3::NFS3ERR_EXIST,
            ..reply
        };
        #[rustfmt::skip]
        assert_eq!(encoded(&failed), [
            0, 0, 0, 17, // NFS3ERR_EXIST
            0, 0, 0, 0,  // before: absent
            0, 0, 0, 0,  // after: absent
        ]);
    }

    /// RENAME's reply is the status, the source directory's `wcc_data`,
    /// then the target directory's, in either arm.
    #[test]
    fn rename_reply_is_the_status_then_the_two_directories() {
        let from = WccData {
            before: Some(WccAttr {
                size: 1,
                mtime: nfstime3 {
                    seconds: 2,
                    nseconds: 3,
                },
                ctime: nfstime3 {
                    seconds: 4,
                    nseconds: 5,
                },
            }),
            after: None,
        };
        let to = WccData {
            before: None,
            after: Some(directory_attributes()),
        };
        for status in [nfsstat3::NFS3_OK, nfsstat3::NFS3ERR_NOENT] {
            let mut expected = Vec::new();
            (status as i32).pack(&mut expected).unwrap();
            from.encode(&mut expected).unwrap();
            to.encode(&mut expected).unwrap();
            let reply = RenameReply {
                status,
                fromdir_wcc: from.clone(),
                todir_wcc: to.clone(),
            };
            assert_eq!(encoded(&reply), expected, "{status:?}");
        }
        let bare = RenameReply {
            status: nfsstat3::NFS3ERR_XDEV,
            fromdir_wcc: WccData::none(),
            todir_wcc: WccData::none(),
        };
        #[rustfmt::skip]
        assert_eq!(encoded(&bare), [
            0, 0, 0, 18, // NFS3ERR_XDEV
            0, 0, 0, 0, 0, 0, 0, 0, // fromdir_wcc: neither side
            0, 0, 0, 0, 0, 0, 0, 0, // todir_wcc: neither side
        ]);
    }

    /// LINK's reply is the status, the file's attributes (a marker and the
    /// whole `fattr3`), then the directory's `wcc_data`, in either arm.
    #[test]
    fn link_reply_is_the_file_then_the_directory() {
        let attributes = directory_attributes();
        let mut fattr3_bytes = Vec::new();
        attributes.pack(&mut fattr3_bytes).unwrap();
        for status in [nfsstat3::NFS3_OK, nfsstat3::NFS3ERR_EXIST] {
            let reply = LinkReply {
                status,
                file_attributes: Some(attributes.clone()),
                linkdir_wcc: WccData {
                    before: None,
                    after: Some(attributes.clone()),
                },
            };
            let mut expected = Vec::new();
            (status as i32).pack(&mut expected).unwrap();
            expected.extend_from_slice(&[0, 0, 0, 1]);
            expected.extend_from_slice(&fattr3_bytes);
            expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
            expected.extend_from_slice(&fattr3_bytes);
            assert_eq!(encoded(&reply), expected, "{status:?}");
        }
        let bare = LinkReply {
            status: nfsstat3::NFS3ERR_ACCES,
            file_attributes: None,
            linkdir_wcc: WccData::none(),
        };
        #[rustfmt::skip]
        assert_eq!(encoded(&bare), [
            0, 0, 0, 13, // NFS3ERR_ACCES
            0, 0, 0, 0,  // file_attributes: absent
            0, 0, 0, 0, 0, 0, 0, 0, // linkdir_wcc: neither side
        ]);
    }

    #[test]
    fn rpc_reply_puts_the_result_after_the_24_byte_accepted_header() {
        let reply = RmdirReply {
            status: nfsstat3::NFS3ERR_NOENT,
            dir_wcc: WccData {
                before: None,
                after: None,
            },
        };
        let message = to_rpc_reply(0x0a0b0c0d, &reply).unwrap();
        assert_eq!(message[..4], [0x0a, 0x0b, 0x0c, 0x0d], "xid");
        assert_eq!(message[24..], encoded(&reply)[..]);
    }
}
