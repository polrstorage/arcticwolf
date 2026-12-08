// NFS WRITE Procedure (Procedure 7)
//
// Writes data to a file

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use tracing::debug;

use crate::fsal::{NfsBackend, Requires, Want, WriteAt};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS WRITE procedure (procedure 7)
///
/// Writes data to a file at a specified offset.
///
/// # Arguments
/// * `xid` - Transaction ID from the request
/// * `args_data` - Serialized WRITE3args (file handle + offset + count +
///   stable + data), as a share of the record they came in: the data is
///   handed to the backend as a share of it too, and is copied nowhere
///   between the record and the call that writes it
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply message with write status
pub async fn handle_write(
    xid: u32,
    args_data: &Bytes,
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS WRITE called (xid={})", xid);

    // Deserialize arguments
    let args = NfsMessage::deserialize_write3args(args_data)?;

    debug!(
        "WRITE: file_handle={} bytes, offset={}, count={}, stable={:?}",
        args.file.0.len(),
        args.offset,
        args.count,
        args.stable
    );

    // At most `limits::MAX_DATA` bytes (FSINFO's wtmax), a short write of
    // more (RFC 1813 section 3.3.7); and none past `limits::MAX_FILE_SIZE`
    // (FSINFO's maxfilesize), NFS3ERR_FBIG. Asked first, as nfsd does
    // (`nfsd3_proc_write` answers FBIG before it looks at the handle).
    //
    // `stable` is honoured (RFC 1813 3.3.7): the backend answers how far
    // the data got, which is what `committed` says below.
    let asked = NfsMessage::stability(args.stable);
    let at = match WriteAt::sharing(args.offset, args.data) {
        Ok(at) => at.asking(asked),
        Err(past) => {
            debug!("WRITE refused: {}", past);
            let res_data = NfsMessage::create_write_error_response(nfsstat3::NFS3ERR_FBIG)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // A regular file, in an export that is not read-only, and write
    // permission on it, with the owner override of RFC 1813 §4.4: asked
    // in that order, by the backend, on the file it writes, in the same
    // call.
    let gate = super::access_check::gate(
        filesystem,
        &args.file.0,
        cred,
        Requires::RegularFile,
        ReadOnly::Refuses,
        Want::Io(super::perm::WRITE),
    );
    let bytes_written = match filesystem.write_checked(&args.file.0, gate, at).await {
        Err(stopped) => {
            let status = super::access_check::stopped_status(&stopped);
            debug!("WRITE denied: {:?}", status);
            let res_data = NfsMessage::create_write_error_response(status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
        Ok(Ok(written)) => written,
        Ok(Err(e)) => {
            debug!("WRITE failed: {}", e);
            // By the kind of the error the write, or its sync, failed
            // with: a full filesystem is NFS3ERR_NOSPC, a quota
            // NFS3ERR_DQUOT, the filesystem's own limit NFS3ERR_FBIG.
            let error_status = super::error::io_error_status(&e);

            let res_data = NfsMessage::create_write_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    debug!(
        "WRITE success: wrote {} bytes (requested {})",
        bytes_written.count(),
        args.count
    );

    // The attributes after the write (`wcc_data`): the backend's answer
    // with the write, read from the descriptor the data went in through.
    // None from before it: the reply has always sent none.
    let nfs_after_attrs = NfsMessage::fsal_to_fattr3(bytes_written.after());

    // Create WRITE response manually with post_op_attr format
    use xdr_codec::Pack;
    let mut buf = Vec::new();

    // 1. nfsstat3 status = NFS3_OK (0), the data having got as far as
    // was asked, or further.
    let ok = match super::written_ok(&bytes_written, asked) {
        Ok(ok) => ok,
        Err(status) => {
            let res_data = NfsMessage::create_write_error_response(status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };
    (ok as i32).pack(&mut buf)?;

    // 2. file_wcc: wcc_data (weak cache consistency data)
    // For simplicity, we only provide post_op_attr (after)
    // pre_op_attr (before) is optional and set to FALSE
    false.pack(&mut buf)?; // pre_op_attr = FALSE (no before attributes)

    // post_op_attr (after attributes)
    true.pack(&mut buf)?; // attributes_follow = TRUE
    nfs_after_attrs.pack(&mut buf)?;

    // 3. count (bytes written)
    bytes_written.count().pack(&mut buf)?;

    // 4. committed: how far the data got, as the backend answered it.
    (NfsMessage::committed(bytes_written.committed()) as i32).pack(&mut buf)?;

    // 5. writeverf3: the write verifier of the file's filesystem, as the
    // backend answered it with the write (`crate::fsal::durable`).
    buf.extend_from_slice(&bytes_written.verifier().bytes());

    let res_data = BytesMut::from(&buf[..]);

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::name::{checked_entry, checked_lookup};
    use crate::fsal::{BackendConfig, Filesystem, LocalFilesystem};
    use std::fs;
    use tempfile::TempDir;

    /// The handler, given arguments nobody shares yet, as a test has them.
    async fn handle_write(
        xid: u32,
        args: &[u8],
        filesystem: &dyn NfsBackend,
        cred: &Credentials,
    ) -> Result<BytesMut> {
        super::handle_write(xid, &Bytes::copy_from_slice(args), filesystem, cred).await
    }

    #[tokio::test]
    async fn test_write_file() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Create a test file
        let test_file = temp_dir.path().join("writetest.txt");
        fs::write(&test_file, b"").unwrap();

        // Get file handle
        let root_handle = fs.root_file_handle();
        let file_handle = fs
            .lookup(&root_handle, &checked_lookup("writetest.txt"))
            .await
            .unwrap();

        // Serialize WRITE3args
        use crate::protocol::v3::nfs::{WRITE3args, fhandle3, stable_how};
        use xdr_codec::Pack;

        let test_data = b"Hello, NFS World!";
        let args = WRITE3args {
            file: fhandle3(file_handle),
            offset: 0,
            count: test_data.len() as u32,
            stable: stable_how::FILE_SYNC,
            data: test_data.to_vec(),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call WRITE
        let result = handle_write(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "WRITE should succeed");

        // Verify file content
        let content = fs::read_to_string(&test_file).unwrap();
        assert_eq!(content, "Hello, NFS World!");
    }

    #[tokio::test]
    async fn test_write_with_offset() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Create a test file with initial content
        let test_file = temp_dir.path().join("offset.txt");
        fs::write(&test_file, b"0123456789").unwrap();

        // Get file handle
        let root_handle = fs.root_file_handle();
        let file_handle = fs
            .lookup(&root_handle, &checked_lookup("offset.txt"))
            .await
            .unwrap();

        // Write at offset 5
        use crate::protocol::v3::nfs::{WRITE3args, fhandle3, stable_how};
        use xdr_codec::Pack;

        let test_data = b"ABCDE";
        let args = WRITE3args {
            file: fhandle3(file_handle),
            offset: 5,
            count: test_data.len() as u32,
            stable: stable_how::FILE_SYNC,
            data: test_data.to_vec(),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call WRITE
        let result = handle_write(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "WRITE with offset should succeed");

        // Verify file content
        let content = fs::read_to_string(&test_file).unwrap();
        assert_eq!(content, "01234ABCDE");
    }

    #[tokio::test]
    async fn test_write_nonexistent_handle() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Use invalid file handle
        use crate::protocol::v3::nfs::{WRITE3args, fhandle3, stable_how};
        use xdr_codec::Pack;

        let test_data = b"test";
        let args = WRITE3args {
            file: fhandle3(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            offset: 0,
            count: test_data.len() as u32,
            stable: stable_how::FILE_SYNC,
            data: test_data.to_vec(),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call WRITE
        let result = handle_write(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(
            result.is_ok(),
            "WRITE should return error response (not panic)"
        );
    }

    /// An export holding the file `file` with `content`, and its handle.
    async fn export_with_file(content: &[u8]) -> (TempDir, Box<LocalFilesystem>, Vec<u8>) {
        let temp_dir = TempDir::new().unwrap();
        fs::write(temp_dir.path().join("file"), content).unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let file = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("file"))
            .await
            .unwrap();
        (temp_dir, fs, file)
    }

    /// WRITE3args packed: `count` is sent as given, whatever `data` holds.
    fn write_args(file: Vec<u8>, offset: u64, count: u32, data: Vec<u8>) -> Vec<u8> {
        use crate::protocol::v3::nfs::{WRITE3args, fhandle3, stable_how};
        use xdr_codec::Pack;
        let mut args = Vec::new();
        WRITE3args {
            file: fhandle3(file),
            offset,
            count,
            stable: stable_how::FILE_SYNC,
            data,
        }
        .pack(&mut args)
        .unwrap();
        args
    }

    /// A reply's status, and for NFS3_OK the count written.
    fn status_and_count(reply: &[u8]) -> (i32, u32) {
        // RPC header (24), status, pre_op_attr FALSE, attributes_follow,
        // fattr3 (84), count.
        let word = |at: usize| u32::from_be_bytes(reply[at..at + 4].try_into().unwrap());
        let status = word(24) as i32;
        let count = if status == nfsstat3::NFS3_OK as i32 {
            word(120)
        } else {
            0
        };
        (status, count)
    }

    /// A `count` that is not the length of the data is undecodable, as
    /// nfsd has it (`nfs3svc_decode_writeargs`): nothing is written, and
    /// the handler fails, which the server answers as it answers any
    /// request it cannot decode.
    #[tokio::test]
    async fn a_count_other_than_the_data_length_is_not_decoded() {
        let (temp_dir, fs, file) = export_with_file(b"0123456789").await;

        for (count, data) in [(4, b"ABCDEFGH".to_vec()), (8, b"ABCD".to_vec())] {
            let args = write_args(file.clone(), 0, count, data);
            let result = handle_write(1, &args, fs.as_ref(), &Credentials::root()).await;
            assert!(result.is_err(), "count {count}: {result:?}");
        }
        // A length that claims more data than the request carries reads
        // short, and is refused the same way.
        let mut cut = write_args(file.clone(), 0, 100, vec![b'Z'; 100]);
        cut.truncate(cut.len() - 92);
        let result = handle_write(1, &cut, fs.as_ref(), &Credentials::root()).await;
        assert!(result.is_err(), "{result:?}");

        let content = fs::read(temp_dir.path().join("file")).unwrap();
        assert_eq!(content, b"0123456789");
    }

    /// WRITE3args as sent: `count`, then the data's length word as given,
    /// then `carried` bytes, whatever the length says.
    fn raw_write_args(file: &[u8], count: u32, length: u32, carried: usize) -> Vec<u8> {
        let mut args = Vec::new();
        args.extend_from_slice(&(file.len() as u32).to_be_bytes());
        args.extend_from_slice(file);
        args.resize(args.len().next_multiple_of(4), 0);
        args.extend_from_slice(&0u64.to_be_bytes()); // offset
        args.extend_from_slice(&count.to_be_bytes());
        args.extend_from_slice(&2u32.to_be_bytes()); // FILE_SYNC
        args.extend_from_slice(&length.to_be_bytes());
        args.resize(args.len() + carried, b'R');
        args
    }

    /// nfsd's cases (`nfs3svc_decode_writeargs`): `count` other than the
    /// data's length word is undecodable whatever the request carries
    /// (the reviewer's probe: count 4, length 8, four bytes carried); so
    /// is a request carrying fewer bytes than its count, cut to wtmax;
    /// a count above wtmax is cut to it, and needs no more bytes.
    #[tokio::test]
    async fn the_count_and_the_data_are_checked_as_nfsd_checks_them() {
        let max = crate::limits::MAX_DATA;
        let (temp_dir, fs, file) = export_with_file(b"").await;
        let write = |args: Vec<u8>| {
            let fs = &fs;
            async move { handle_write(1, &args, fs.as_ref(), &Credentials::root()).await }
        };

        for (count, length, carried) in [(4, 8, 4), (4, 8, 8), (8, 4, 4), (8, 4, 8), (100, 100, 8)]
        {
            let result = write(raw_write_args(&file, count, length, carried)).await;
            assert!(
                result.is_err(),
                "count {count}, length {length}, {carried} carried"
            );
        }
        let size = || fs::metadata(temp_dir.path().join("file")).unwrap().len();
        assert_eq!(size(), 0, "nothing was written");

        // Equal, and carried: written; padding past the data is not read.
        let reply = write(raw_write_args(&file, 5, 5, 5)).await.unwrap();
        assert_eq!(status_and_count(&reply), (nfsstat3::NFS3_OK as i32, 5));
        // Above wtmax, carried only up to it: a short write of wtmax.
        for count in [max + 8, u32::MAX] {
            let reply = write(raw_write_args(&file, count, count, max as usize)).await;
            assert_eq!(
                status_and_count(&reply.unwrap()),
                (nfsstat3::NFS3_OK as i32, max),
                "count {count}"
            );
        }
        // Above wtmax, carried one byte short of it: undecodable.
        let short = raw_write_args(&file, max + 8, max + 8, max as usize - 1);
        assert!(write(short).await.is_err());
        assert_eq!(size(), u64::from(max));
    }

    /// More data than wtmax (FSINFO, `limits::MAX_DATA`) is a short write
    /// of wtmax bytes (RFC 1813 section 3.3.7; nfsd's decoder cuts it).
    #[tokio::test]
    async fn data_above_wtmax_is_a_short_write_of_wtmax() {
        let max = crate::limits::MAX_DATA;
        let (temp_dir, fs, file) = export_with_file(b"").await;

        let args = write_args(file, 0, max + 8, vec![b'w'; max as usize + 8]);
        let reply = handle_write(1, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();

        assert_eq!(status_and_count(&reply), (nfsstat3::NFS3_OK as i32, max));
        let written = fs::metadata(temp_dir.path().join("file")).unwrap().len();
        assert_eq!(written, u64::from(max));
    }

    /// A WRITE the backend fails is answered by the kind of the OS error
    /// it failed with, as nfsd answers `nfserrno` of its write's error:
    /// the `pwrite` of a full filesystem, of a user over quota, past the
    /// largest file the filesystem holds, on a device that fails; a
    /// filesystem gone read-only, a file the daemon may not open; and a
    /// file that is gone, which is the handle's to answer for.
    #[tokio::test]
    async fn a_write_the_backend_fails_is_answered_by_the_kind_of_its_error() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        use std::io::ErrorKind;
        let (_temp_dir, fs, file) = export_with_file(b"abc").await;
        let backend = FaultyBackend::new(*fs);
        for (kind, status) in [
            (ErrorKind::StorageFull, nfsstat3::NFS3ERR_NOSPC),
            (ErrorKind::QuotaExceeded, nfsstat3::NFS3ERR_DQUOT),
            (ErrorKind::FileTooLarge, nfsstat3::NFS3ERR_FBIG),
            (ErrorKind::Other, nfsstat3::NFS3ERR_IO),
            (ErrorKind::ReadOnlyFilesystem, nfsstat3::NFS3ERR_ROFS),
            (ErrorKind::PermissionDenied, nfsstat3::NFS3ERR_ACCES),
            (ErrorKind::NotFound, nfsstat3::NFS3ERR_STALE),
        ] {
            backend.fail(Op::Write, kind);
            let args = write_args(file.clone(), 0, 4, b"WXYZ".to_vec());
            let reply = handle_write(1, &args, &backend, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_and_count(&reply).0, status as i32, "{kind:?}");
        }
    }

    /// A write that would end past maxfilesize (FSINFO,
    /// `limits::MAX_FILE_SIZE`) is NFS3ERR_FBIG, with nothing written,
    /// as nfsd answers (`nfsd3_proc_write`); one that ends there is not.
    #[tokio::test]
    async fn a_write_past_maxfilesize_is_fbig() {
        let max = crate::limits::MAX_FILE_SIZE;
        let (temp_dir, fs, file) = export_with_file(b"abc").await;

        for offset in [u64::MAX, max, max - 3] {
            let args = write_args(file.clone(), offset, 4, b"WXYZ".to_vec());
            let reply = handle_write(1, &args, fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(
                status_and_count(&reply).0,
                nfsstat3::NFS3ERR_FBIG as i32,
                "offset {offset}"
            );
        }
        assert_eq!(fs::read(temp_dir.path().join("file")).unwrap(), b"abc");

        // An empty write at the largest offset ends there: no FBIG.
        let args = write_args(file, max, 0, Vec::new());
        let reply = handle_write(1, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_ne!(status_and_count(&reply).0, nfsstat3::NFS3ERR_FBIG as i32);
    }

    /// `stable` is honoured, and `committed` says how far the data got
    /// (RFC 1813 3.3.7): UNSTABLE is answered UNSTABLE, and DATA_SYNC and
    /// FILE_SYNC both FILE_SYNC, the file having been synced. And the
    /// handler's own edge: a backend that answered less than was asked is
    /// not answered a success.
    #[tokio::test]
    async fn committed_says_how_far_the_data_got() {
        use crate::fsal::Stability;
        use crate::protocol::v3::nfs::{WRITE3args, fhandle3, stable_how};
        use xdr_codec::Pack;

        let (_temp_dir, fs, file) = export_with_file(b"").await;
        for (stable, committed) in [
            (stable_how::UNSTABLE, stable_how::UNSTABLE),
            (stable_how::DATA_SYNC, stable_how::FILE_SYNC),
            (stable_how::FILE_SYNC, stable_how::FILE_SYNC),
        ] {
            let mut args = Vec::new();
            WRITE3args {
                file: fhandle3(file.clone()),
                offset: 0,
                count: 4,
                stable,
                data: b"data".to_vec(),
            }
            .pack(&mut args)
            .unwrap();
            let reply = handle_write(1, &args, fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_and_count(&reply), (nfsstat3::NFS3_OK as i32, 4));
            // After the count: `committed`, then the verifier's 8 bytes.
            let answered = u32::from_be_bytes(reply[124..128].try_into().unwrap());
            assert_eq!(answered, committed as u32, "{stable:?}");
            assert_eq!(reply.len(), 136);
        }

        // Every level, both ways, in the protocol's words and the FSAL's.
        for (level, stable) in [
            (Stability::Unstable, stable_how::UNSTABLE),
            (Stability::DataSync, stable_how::DATA_SYNC),
            (Stability::FileSync, stable_how::FILE_SYNC),
        ] {
            assert_eq!(NfsMessage::stability(stable), level);
            assert_eq!(NfsMessage::committed(level), stable);
        }

        let unsynced = WriteAt::new(0, b"data")
            .unwrap()
            .asking(Stability::Unstable);
        let unsynced = fs.write(&file, unsynced).await.unwrap();
        let synced = fs
            .write(&file, WriteAt::new(0, b"data").unwrap())
            .await
            .unwrap();
        let ok = Ok(nfsstat3::NFS3_OK);
        let fault = Err(nfsstat3::NFS3ERR_SERVERFAULT);
        let written_ok = crate::nfs::written_ok;
        assert_eq!(written_ok(&unsynced, Stability::Unstable), ok);
        assert_eq!(written_ok(&unsynced, Stability::DataSync), fault);
        assert_eq!(written_ok(&unsynced, Stability::FileSync), fault);
        for asked in [
            Stability::Unstable,
            Stability::DataSync,
            Stability::FileSync,
        ] {
            assert_eq!(written_ok(&synced, asked), ok, "{asked:?}");
        }
    }

    /// What is neither a regular file, nor a directory, nor a link: a
    /// FIFO stands for it. It is the "invalid argument" nfsd answers too,
    /// answered without opening the FIFO, which would wait for a reader,
    /// and with nothing written into it.
    #[tokio::test]
    async fn a_fifo_is_inval_and_is_not_opened() {
        use crate::fsal::FileType;
        use crate::fsal::local::answer_without_opening;
        use crate::protocol::v3::nfs::{WRITE3args, fhandle3, stable_how};
        use xdr_codec::Pack;

        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let fifo = fs
            .mknod(
                &fs.root_file_handle(),
                &checked_entry("fifo"),
                FileType::NamedPipe,
                0o666,
                (0, 0),
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap();

        let data = b"into the pipe";
        let args = WRITE3args {
            file: fhandle3(fifo.into_inner()),
            offset: 0,
            count: data.len() as u32,
            stable: stable_how::FILE_SYNC,
            data: data.to_vec(),
        };
        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        let reply = answer_without_opening(
            &temp_dir.path().join("fifo"),
            handle_write(12345, &args_buf, fs.as_ref(), &Credentials::root()),
        )
        .await
        .unwrap();

        // The status follows the 24-byte accepted RPC header.
        let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());
        assert_eq!(status, nfsstat3::NFS3ERR_INVAL as i32);
    }
}
