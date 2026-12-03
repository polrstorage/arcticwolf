//! The reads and writes a backend is asked for, bounded by their types:
//! no backend can be asked to allocate more than [`MAX_DATA`] bytes for a
//! read, to write more than that, or to address past [`MAX_FILE_SIZE`].
//! The bounds and their basis are in `crate::limits`.

use bytes::Bytes;

use super::durable::Stability;
use crate::limits::{MAX_DATA, MAX_FILE_SIZE};

/// A read of at most [`MAX_DATA`] bytes that ends no further than
/// [`MAX_FILE_SIZE`]: what the server reads of the range a client asks
/// for, which may be shorter (a short read, RFC 1813 section 3.3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadRange {
    offset: u64,
    count: u32,
}

impl ReadRange {
    /// The part of `count` bytes from `offset` the server reads: at most
    /// [`MAX_DATA`] bytes, none past [`MAX_FILE_SIZE`]. An offset past it
    /// reads nothing, at the end, as nfsd does (`nfsd3_proc_read` clamps
    /// both to `OFFSET_MAX`).
    pub fn clamped(offset: u64, count: u32) -> Self {
        let offset = offset.min(MAX_FILE_SIZE);
        let room = MAX_FILE_SIZE - offset;
        let count = u64::from(count.min(MAX_DATA)).min(room) as u32;
        Self { offset, count }
    }

    pub fn offset(self) -> u64 {
        self.offset
    }

    /// At most [`MAX_DATA`].
    pub fn count(self) -> u32 {
        self.count
    }
}

/// A write of at most [`MAX_DATA`] bytes that ends no further than
/// [`MAX_FILE_SIZE`], and how far it is asked to get before it is
/// answered: to stable storage with the file's metadata
/// ([`Stability::FileSync`]) unless it says otherwise
/// ([`asking`](Self::asking)).
///
/// It holds its data as a share of whatever holds the bytes (for a
/// request, the record it came in), so that the data goes from there to
/// the call that writes it without being copied on the way, across the
/// thread a backend writes on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteAt {
    offset: u64,
    data: Bytes,
    how: Stability,
}

/// A write that would end past [`MAX_FILE_SIZE`]: NFS3ERR_FBIG, "the
/// operation would have caused a file to grow beyond the server's limit"
/// (RFC 1813 section 2.6), as nfsd answers it (`nfsd3_proc_write`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the write would end past the largest file offset the server writes to")]
pub struct PastMaxFileSize;

impl WriteAt {
    /// The write of a copy of `data` at `offset`: [`sharing`](Self::sharing)
    /// for bytes nobody shares yet, which this copies. A request's data is
    /// shared, not copied (`crate::nfs::write`).
    pub fn new(offset: u64, data: &[u8]) -> Result<Self, PastMaxFileSize> {
        let data = data.get(..MAX_DATA as usize).unwrap_or(data);
        Self::sharing(offset, Bytes::copy_from_slice(data))
    }

    /// The write of `data` at `offset` the server makes: the first
    /// [`MAX_DATA`] bytes of it (a short write, RFC 1813 section 3.3.7;
    /// nfsd's WRITE decoder cuts the data the same way), or
    /// [`PastMaxFileSize`] when those would end past [`MAX_FILE_SIZE`].
    /// Nothing is copied: the write shares the bytes with whoever gave
    /// them.
    pub fn sharing(offset: u64, mut data: Bytes) -> Result<Self, PastMaxFileSize> {
        data.truncate(MAX_DATA as usize);
        match offset.checked_add(data.len() as u64) {
            Some(end) if end <= MAX_FILE_SIZE => Ok(Self {
                offset,
                data,
                how: Stability::FileSync,
            }),
            _ => Err(PastMaxFileSize),
        }
    }

    /// This write, asked to get as far as `how` before it is answered: a
    /// backend may answer it having got further, never less far (RFC 1813
    /// 3.3.7).
    pub fn asking(self, how: Stability) -> Self {
        Self { how, ..self }
    }

    /// How far the write is asked to get before it is answered.
    pub fn how(&self) -> Stability {
        self.how
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// At most [`MAX_DATA`] bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The data, as a share of the bytes it was made from: what a backend
    /// takes to the thread it writes on, in place of a copy.
    pub fn shared(&self) -> Bytes {
        self.data.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_is_at_most_max_data() {
        assert_eq!(ReadRange::clamped(0, u32::MAX).count(), MAX_DATA);
        assert_eq!(ReadRange::clamped(0, MAX_DATA + 1).count(), MAX_DATA);
        assert_eq!(ReadRange::clamped(0, MAX_DATA).count(), MAX_DATA);
        assert_eq!(
            ReadRange::clamped(7, 100),
            ReadRange {
                offset: 7,
                count: 100
            }
        );
        // A write is asked to be on stable storage unless it says less.
        let write = WriteAt::new(0, b"w").unwrap();
        assert_eq!(write.how(), Stability::FileSync);
        assert_eq!(write.asking(Stability::Unstable).how(), Stability::Unstable);
        assert!(Stability::Unstable < Stability::DataSync);
        assert!(Stability::DataSync < Stability::FileSync);
        assert_eq!(ReadRange::clamped(7, 0).count(), 0);
    }

    #[test]
    fn a_read_ends_no_further_than_max_file_size() {
        let near = ReadRange::clamped(MAX_FILE_SIZE - 10, 100);
        assert_eq!((near.offset(), near.count()), (MAX_FILE_SIZE - 10, 10));
        let at = ReadRange::clamped(MAX_FILE_SIZE, 100);
        assert_eq!((at.offset(), at.count()), (MAX_FILE_SIZE, 0));
        let past = ReadRange::clamped(u64::MAX, u32::MAX);
        assert_eq!((past.offset(), past.count()), (MAX_FILE_SIZE, 0));
    }

    #[test]
    fn a_write_is_cut_to_max_data() {
        let data = vec![7u8; MAX_DATA as usize + 9];
        let write = WriteAt::new(0, &data).unwrap();
        assert_eq!(write.data().len(), MAX_DATA as usize);
        let exact = vec![7u8; MAX_DATA as usize];
        assert_eq!(WriteAt::new(0, &exact).unwrap().data().len(), exact.len());
        let short = WriteAt::new(5, b"abc").unwrap();
        assert_eq!((short.offset(), short.data()), (5, &b"abc"[..]));
        // Shared, the data is where it was: nothing is copied, cut or not.
        let held = Bytes::from(data);
        let cut = WriteAt::sharing(0, held.clone()).unwrap();
        assert_eq!(cut.data().len(), MAX_DATA as usize);
        assert_eq!(cut.data().as_ptr(), held.as_ptr());
        assert_eq!(cut.shared().as_ptr(), held.as_ptr());
        let rest = WriteAt::sharing(7, held.slice(MAX_DATA as usize..)).unwrap();
        assert_eq!((rest.offset(), rest.data().len()), (7, 9));
        assert!(std::ptr::eq(rest.data().as_ptr(), &held[MAX_DATA as usize]));
    }

    #[test]
    fn a_write_past_max_file_size_is_refused() {
        assert!(WriteAt::new(MAX_FILE_SIZE - 3, b"abc").is_ok());
        assert_eq!(
            WriteAt::new(MAX_FILE_SIZE - 2, b"abc"),
            Err(PastMaxFileSize)
        );
        let shared = Bytes::from_static(b"abc");
        assert!(WriteAt::sharing(MAX_FILE_SIZE - 3, shared.clone()).is_ok());
        assert_eq!(
            WriteAt::sharing(MAX_FILE_SIZE - 2, shared),
            Err(PastMaxFileSize)
        );
        assert_eq!(WriteAt::new(u64::MAX, b"a"), Err(PastMaxFileSize));
        // An empty write at the largest offset ends there.
        assert!(WriteAt::new(MAX_FILE_SIZE, b"").is_ok());
        assert_eq!(WriteAt::new(MAX_FILE_SIZE + 1, b""), Err(PastMaxFileSize));
    }
}
