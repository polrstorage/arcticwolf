// File Handles
//
// File handles are opaque identifiers used by NFS to reference files/directories.
// What a handle stands for is up to the backend that issued it (for the local
// backend, `local::handles`, where its layout is described); this module holds
// what every handle shares.
//
// Every handle starts with the export uid (big-endian u32, see issue #26), which
// the multi-export router dispatches by, and is at most `MAX_HANDLE_LEN` bytes
// long: the smallest limit of the protocols the server serves, so that one
// handle of an object is good in all of them.

/// File handle type (opaque bytes)
pub type FileHandle = Vec<u8>;

/// The most bytes a handle the server issues has: the smallest limit of the
/// protocols it serves. NFSv3 allows 64 (`NFS3_FHSIZE`, RFC 1813 2.4);
/// NFSv4 allows 128 (`NFS4_FHSIZE`, RFC 7530 and RFC 8881), so a handle
/// that fits NFSv3 fits NFSv4 as well, and an NFSv4 front end could use the
/// same handles as they are.
pub const MAX_HANDLE_LEN: usize = 64;
/// Length of the export-uid prefix.
pub const EXPORT_UID_LEN: usize = 4;

/// Extension trait for parsing the export-uid prefix from a [`FileHandle`].
///
/// Used in Phase 3 by the multi-export router to dispatch handles to the
/// owning backend; defined here, next to the layout it reads.
pub trait FileHandleExt {
    /// Decode the export uid stored in the first 4 bytes (big-endian).
    ///
    /// Returns `None` for slices shorter than [`EXPORT_UID_LEN`] so the
    /// Phase 3 router can feed untrusted wire bytes through this without
    /// panicking on malformed handles.
    fn export_uid(&self) -> Option<u32>;
}

impl FileHandleExt for [u8] {
    fn export_uid(&self) -> Option<u32> {
        self.first_chunk::<EXPORT_UID_LEN>()
            .copied()
            .map(u32::from_be_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_export_uid_extension_on_raw_bytes() {
        let mut bytes = [0u8; 32];
        bytes[..EXPORT_UID_LEN].copy_from_slice(&42u32.to_be_bytes());
        assert_eq!(bytes.export_uid().unwrap(), 42);
    }

    #[test]
    fn test_export_uid_short_slice_returns_none() {
        let short: &[u8] = &[0u8; 3];
        assert!(short.export_uid().is_none());
        let empty: &[u8] = &[];
        assert!(empty.export_uid().is_none());
    }
}
