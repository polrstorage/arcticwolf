// NFS READDIR Procedure (16)
//
// Read directory entries

use anyhow::Result;
use bytes::BytesMut;
use tracing::{debug, warn};

use crate::fsal::listing::{self, DirCookie, DirSink, Ended, Entry, Look, Taken, Which};
use crate::fsal::{NfsBackend, Requires};
use crate::protocol::v3::nfs::{COOKIEVERFSIZE, NfsMessage, cookieverf3, fileid3, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Up to `count` entries of a listing, `.` and `..` left out, each with
/// its number, its name and the position after it: what READDIR and
/// READDIRPLUS send until they bound a reply by its bytes, which is the
/// next change to each.
pub(super) struct Counted {
    count: usize,
    pub(super) entries: Vec<(u64, String, DirCookie)>,
}

impl Counted {
    pub(super) fn up_to(count: u32) -> Self {
        Self {
            count: count as usize,
            entries: Vec::new(),
        }
    }
}

impl DirSink for Counted {
    fn room(&self) -> usize {
        (self.count - self.entries.len()).saturating_mul(64)
    }

    fn entry(&mut self, entry: &Entry<'_>, _: &mut Look<'_>) -> Taken {
        if entry.which != Which::Entry {
            return Taken::Yes;
        }
        if self.entries.len() >= self.count {
            return Taken::NoRoom;
        }
        let name = String::from_utf8_lossy(entry.name).into_owned();
        self.entries.push((entry.fileid, name, entry.next));
        Taken::Yes
    }
}

/// Handle NFS READDIR request
///
/// # Arguments
/// * `xid` - Transaction ID from RPC call
/// * `args_data` - Serialized READDIR3args
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply with READDIR3res
pub async fn handle_readdir(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS READDIR: xid={}", xid);

    // Parse arguments
    let args = NfsMessage::deserialize_readdir3args(args_data)?;

    debug!(
        "  dir handle: {} bytes, cookie: {}, count: {}",
        args.dir.0.len(),
        args.cookie,
        args.count
    );

    // Get directory attributes
    let dir_attr = match filesystem.getattr(&args.dir.0).await {
        Ok(attr) => NfsMessage::fsal_to_fattr3(&attr),
        Err(e) => {
            warn!("READDIR failed: getattr error: {}", e);
            let res_data = NfsMessage::create_readdir_error_response(nfsstat3::NFS3ERR_IO)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // Listing needs a directory, and read permission on it.
    if let Err(status) = super::access_check::require(
        filesystem,
        &args.dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Serves,
        super::perm::READ,
    )
    .await
    {
        debug!("READDIR denied: {:?}", status);
        let res_data = NfsMessage::create_readdir_error_response(status)?;
        return RpcMessage::create_success_reply_with_data(xid, res_data);
    }

    // Read directory entries
    let from = DirCookie::from_wire(args.cookie);
    let listed = listing::list(filesystem, &args.dir.0, from, Counted::up_to(args.count));
    let (entries, eof) = match listed.await {
        Ok(listing) => (listing.sink.entries, listing.ended == Ended::EndOfDirectory),
        Err(e) => {
            warn!("READDIR failed: {}", e);
            let res_data = NfsMessage::create_readdir_error_response(nfsstat3::NFS3ERR_IO)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    debug!("  Found {} entries, eof={}", entries.len(), eof);

    // Create READDIR response manually with post_op_attr format
    use xdr_codec::Pack;
    let mut buf = Vec::new();

    // 1. nfsstat3 status = NFS3_OK (0)
    (nfsstat3::NFS3_OK as i32).pack(&mut buf)?;

    // 2. post_op_attr (dir_attributes)
    // post_op_attr = bool (1 = present) + fattr3 (if present)
    true.pack(&mut buf)?; // attributes_follow = TRUE
    dir_attr.pack(&mut buf)?;

    // 3. cookieverf
    let cookieverf = cookieverf3([0u8; COOKIEVERFSIZE as usize]);
    cookieverf.pack(&mut buf)?;

    // 4. dirlist3 (entry list)
    // Serialize each entry with boolean discriminator pattern:
    // For each entry: true + entry3 data (fileid + name + cookie)
    // End of list: false
    for (fileid, name, next) in &entries {
        // Boolean discriminator: true = entry follows
        true.pack(&mut buf)?;

        // Serialize entry3 fields directly (without nextentry pointer)
        let fileid = *fileid as fileid3;
        fileid.pack(&mut buf)?;

        let name = crate::protocol::v3::nfs::filename3(name.clone());
        name.pack(&mut buf)?;

        // The position after the entry, as the backend gave it.
        next.to_wire().pack(&mut buf)?;
    }

    // End of list: false = no more entries
    false.pack(&mut buf)?;

    // 5. eof
    eof.pack(&mut buf)?;

    let res_data = BytesMut::from(&buf[..]);

    debug!(
        "READDIR OK: {} entries, eof={}, response size: {} bytes",
        entries.len(),
        eof,
        res_data.len()
    );

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, res_data)
}
