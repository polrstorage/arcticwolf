// File Handles
//
// File handles are opaque identifiers used by NFS to reference files/directories.
// What a handle stands for is up to the backend that issued it (for the local
// backend, `local::handles`); this module holds what every handle shares.
//
// Handle layout (32 bytes):
//   bytes 0..4   : export uid (big-endian u32) — see issue #26
//   bytes 4..32  : random opaque id

/// File handle type (opaque bytes)
pub type FileHandle = Vec<u8>;

/// Total handle size in bytes.
pub const HANDLE_LEN: usize = 32;
/// Length of the export-uid prefix.
pub const EXPORT_UID_LEN: usize = 4;
/// Length of the random opaque tail.
pub const OPAQUE_LEN: usize = HANDLE_LEN - EXPORT_UID_LEN;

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
        let mut bytes = [0u8; HANDLE_LEN];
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
