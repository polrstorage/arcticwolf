// What a client holds: a kernel handle, with the export's uid, signed
//
// The layout of a handle of the local backend's kernel scheme, the key it
// is signed with, and the two ways across: sealing a kernel handle into the
// bytes a client is given, and opening those bytes again into the kernel
// handle, which nothing does before the signature verifies. Pure: no system
// call is made here. What the layout promises, and why every handle is
// signed, is in the description of the scheme (`super::kernel`).

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::fh::KernelFh;
use crate::fsal::handle::{EXPORT_UID_LEN, FileHandle, Format, HandleError, MAX_HANDLE_LEN};

/// The format version, in the byte after the uid: the FSAL's
/// [`Format::KERNEL`], where any other value is told malformed.
pub(super) const VERSION: u8 = Format::KERNEL.version;

/// The bytes of the format version.
const VERSION_LEN: usize = 1;
/// The bytes of the kernel's handle type, an `int`, big-endian.
const TYPE_LEN: usize = 4;
/// The bytes of the signature: HMAC-SHA256, its first 16 bytes.
pub(super) const SIGNATURE_LEN: usize = 16;
/// Every byte of a handle that is not the kernel's handle bytes.
pub(super) const OVERHEAD: usize = EXPORT_UID_LEN + VERSION_LEN + TYPE_LEN + SIGNATURE_LEN;
/// The most bytes of a kernel handle that fit: the most a handle may have
/// in every protocol served (`MAX_HANDLE_LEN`, 64, NFSv3's limit), less the
/// overhead (25).
pub(in crate::fsal::local) const MAX_KERNEL_LEN: usize = MAX_HANDLE_LEN - OVERHEAD;

// The layout here and the lengths the FSAL tells a handle of the format
// by (`Format::KERNEL`) are one: the build fails when they part.
const _: () = assert!(
    OVERHEAD + 1 == Format::KERNEL.shortest && OVERHEAD + MAX_KERNEL_LEN == Format::KERNEL.longest
);

/// The fewest bytes a handle key has.
pub const MIN_KEY_LEN: usize = 32;

/// The most bytes a key file may have: a key is 32 bytes or a few more,
/// and a file far larger is not a key.
pub const MAX_KEY_FILE_LEN: u64 = 4096;

/// The key every handle the server issues is signed with: one for the
/// server, read from the file `[server] handle_key_file` names when the
/// server starts. Held as HMAC-SHA256 keyed with it, ready to sign: the
/// bytes of the key are not kept, and nothing shows them, not a log, not
/// an error, not `Debug`.
#[derive(Clone)]
pub struct HandleKey(Arc<Hmac<Sha256>>);

impl fmt::Debug for HandleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HandleKey(..)")
    }
}

impl HandleKey {
    /// The key in the file at `path`: its bytes, as they are, at least
    /// [`MIN_KEY_LEN`] of them. Fails, saying so in words that never hold
    /// the key, when the file is missing or cannot be read, is not a
    /// regular file (a FIFO would hold the start up, a device could be
    /// read for ever: neither is opened to be read), is larger than
    /// [`MAX_KEY_FILE_LEN`], or is too short.
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let refuse = |why: String| {
            anyhow::anyhow!(
                "The handle key file {} cannot be used: {why}. The server signs every \
                 file handle with the key in that file; make one with \
                 `head -c 32 /dev/urandom > {}` and make it readable by the server alone",
                path.display(),
                path.display()
            )
        };
        let cannot = |error: io::Error| {
            refuse(if error.kind() == io::ErrorKind::NotFound {
                "there is no such file".to_string()
            } else {
                format!("it cannot be read: {error}")
            })
        };
        // Opened without waiting (a FIFO's open would wait for a writer),
        // and looked at before anything is read.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(cannot)?;
        let meta = file.metadata().map_err(cannot)?;
        if !meta.is_file() {
            return Err(refuse("it is not a regular file".to_string()));
        }
        if meta.len() > MAX_KEY_FILE_LEN {
            return Err(refuse(format!(
                "it holds {} bytes, more than a key file holds ({MAX_KEY_FILE_LEN} at most)",
                meta.len()
            )));
        }
        let mut bytes = Vec::new();
        file.take(MAX_KEY_FILE_LEN)
            .read_to_end(&mut bytes)
            .map_err(cannot)?;
        Self::new(bytes).map_err(|length| {
            anyhow::anyhow!(
                "The handle key file {} holds {length} bytes; a handle key is at least \
                 {MIN_KEY_LEN}. Make one with `head -c 32 /dev/urandom > {}`",
                path.display(),
                path.display()
            )
        })
    }

    /// The key `bytes`, or their length when that is too short.
    fn new(bytes: Vec<u8>) -> Result<Self, usize> {
        if bytes.len() < MIN_KEY_LEN {
            return Err(bytes.len());
        }
        // HMAC takes a key of any length: this does not fail.
        let keyed = <Hmac<Sha256> as KeyInit>::new_from_slice(&bytes).map_err(|_| bytes.len())?;
        Ok(Self(Arc::new(keyed)))
    }

    /// For tests: the key `bytes`, which have to be long enough.
    #[cfg(any(test, feature = "test-util"))]
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        Self::new(bytes.to_vec()).map_err(|length| anyhow::anyhow!("{length} bytes is too short"))
    }

    /// For tests: one key, the same every time.
    #[cfg(any(test, feature = "test-util"))]
    pub fn for_test() -> Self {
        Self(Arc::new(<Hmac<Sha256> as KeyInit>::new(&TEST_KEY.into())))
    }

    /// HMAC-SHA256 under this key, before it is finished, of: the length
    /// of `signed` (a byte) and `signed` (the bytes of a handle before its
    /// signature); the length of the export's filesystem identity (a byte)
    /// and the identity; the export root's kernel handle: its type (4
    /// bytes, big-endian), its length (a byte), its bytes. Each part of a
    /// variable length comes after its length, so that no two inputs read
    /// alike. Neither the identity nor the root is in the handle: they bind
    /// the signature to the export's own volume and directory, so that a
    /// uid given to another volume or directory refuses the handles issued
    /// for the old one.
    fn mac(&self, signed: &[u8], export: Export<'_>) -> Hmac<Sha256> {
        // A handle is at most 64 bytes, an identity 16 and a kernel handle
        // at most MAX_HANDLE_SZ (128): each length fits a byte.
        let length = |bytes: &[u8]| [u8::try_from(bytes.len()).unwrap_or(u8::MAX)];
        let mut mac = Hmac::clone(&self.0);
        mac.update(&length(signed));
        mac.update(signed);
        mac.update(&length(export.volume));
        mac.update(export.volume);
        mac.update(&export.root.handle_type.to_be_bytes());
        mac.update(&length(&export.root.bytes));
        mac.update(&export.root.bytes);
        mac
    }
}

/// For tests: the bytes of [`HandleKey::for_test`].
#[cfg(any(test, feature = "test-util"))]
const TEST_KEY: [u8; 64] = *b"arcticwolf: the handle key of the tests, the same every time. 64";

/// The export a handle is issued for: its uid, the identity of the
/// filesystem it is on, and the kernel handle of its root directory, all
/// three under the signature.
#[derive(Clone, Copy)]
pub(super) struct Export<'a> {
    pub(super) uid: u32,
    pub(super) volume: &'a [u8],
    pub(super) root: &'a KernelFh,
}

/// A kernel handle that does not fit: its length.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TooLong(pub(super) usize);

/// The handle a client is given for `fh`, an object of `export`, signed
/// with `key`; or [`TooLong`] when `fh` does not fit.
pub(super) fn seal(
    export: Export<'_>,
    fh: &KernelFh,
    key: &HandleKey,
) -> Result<FileHandle, TooLong> {
    if fh.bytes.len() > MAX_KERNEL_LEN || fh.bytes.is_empty() {
        return Err(TooLong(fh.bytes.len()));
    }
    let mut handle = Vec::with_capacity(OVERHEAD + fh.bytes.len());
    handle.extend_from_slice(&export.uid.to_be_bytes());
    handle.push(VERSION);
    handle.extend_from_slice(&fh.handle_type.to_be_bytes());
    handle.extend_from_slice(&fh.bytes);
    let signature = key.mac(&handle, export).finalize().into_bytes();
    let signature = signature
        .get(..SIGNATURE_LEN)
        .ok_or(TooLong(fh.bytes.len()))?;
    handle.extend_from_slice(signature);
    Ok(handle)
}

/// The kernel handle `handle` carries, if it is one this server issued
/// for `export` under `key`; otherwise why not. Nothing is asked of the
/// kernel here.
///
/// The checks come in Linux nfsd's order (`nfsd_set_fh_dentry`, nfsfh.c:
/// the version and the length are refused `nfserr_badhandle` before the
/// export is looked for, which is `nfserr_stale` when there is none):
///
/// - [`Unusable::Malformed`](crate::fsal::Unusable::Malformed), for what
///   needs no key and no export, as the FSAL's [`Format::of`] tells it (a
///   version byte no format has, a length no handle of the format has):
///   the same verdict the router gives before it looks the uid up;
/// - [`Unusable::NotOurs`](crate::fsal::Unusable::NotOurs), for a handle
///   of the format that was not issued for `export` under `key`: another
///   export's uid, or a signature that does not verify over the handle,
///   the export's filesystem identity and the export's root. nfsd's
///   opt-in `sign_fh` answers a signature that does not verify
///   NFS[34]ERR_STALE as well (`Documentation/filesystems/nfs/exporting.rst`,
///   "Signed Filehandles").
///
/// The signature is checked in constant time, and nothing after the
/// version byte is read before it verifies.
pub(super) fn open(
    handle: &[u8],
    export: Export<'_>,
    key: &HandleKey,
) -> Result<KernelFh, HandleError> {
    // The version and the length, told by the FSAL's list of formats
    // (`Format::of`) as the router tells them, before anything else. A
    // handle of another listed format is well formed, and not this
    // scheme's: not ours.
    let malformed = || HandleError::malformed("Invalid handle: not of this format");
    let not_ours = || HandleError::not_ours("Invalid handle: never issued by this export");
    if Format::of(handle)? != Format::KERNEL {
        return Err(not_ours());
    }
    let (signed, signature) = handle
        .split_at_checked(handle.len() - SIGNATURE_LEN)
        .ok_or_else(malformed)?;
    let (issued_for, rest) = signed
        .split_first_chunk::<EXPORT_UID_LEN>()
        .ok_or_else(malformed)?;
    let (_version, rest) = rest.split_first().ok_or_else(malformed)?;
    if u32::from_be_bytes(*issued_for) != export.uid {
        return Err(not_ours());
    }
    key.mac(signed, export)
        .verify_truncated_left(signature)
        .map_err(|_| not_ours())?;
    let (handle_type, bytes) = rest.split_first_chunk::<TYPE_LEN>().ok_or_else(malformed)?;
    Ok(KernelFh {
        handle_type: i32::from_be_bytes(*handle_type),
        bytes: bytes.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::Unusable;

    fn fh(length: usize) -> KernelFh {
        KernelFh {
            handle_type: 0x0102_0304,
            bytes: (0..length).map(|byte| byte as u8 ^ 0x5a).collect(),
        }
    }

    /// The kernel handle of an export root, for the tests.
    fn root() -> KernelFh {
        KernelFh {
            handle_type: 1,
            bytes: vec![0x11; 12],
        }
    }

    /// The identity of the tests' filesystem.
    const VOLUME: [u8; 16] = [0x22; 16];

    /// The export `uid` at `root`, on the tests' filesystem.
    fn at(uid: u32, root: &KernelFh) -> Export<'_> {
        Export {
            uid,
            volume: &VOLUME,
            root,
        }
    }

    fn key() -> HandleKey {
        HandleKey::for_test()
    }

    /// [`super::open`], with why a handle does not open.
    fn open(handle: &[u8], export: Export<'_>, key: &HandleKey) -> Result<KernelFh, Unusable> {
        super::open(handle, export, key).map_err(|error| error.why())
    }

    const MALFORMED: Result<KernelFh, Unusable> = Err(Unusable::Malformed);
    const NOT_OURS: Result<KernelFh, Unusable> = Err(Unusable::NotOurs);

    /// The layout, byte by byte: uid, version 1, type, the kernel's bytes,
    /// and the first 16 bytes of HMAC-SHA256 over all of that and the
    /// export root's kernel handle.
    #[test]
    fn a_handle_is_laid_out_as_described() {
        let kernel = fh(12);
        let handle = seal(at(0x0a0b_0c0d, &root()), &kernel, &key()).unwrap();
        assert_eq!(handle.len(), 25 + 12);
        assert_eq!(&handle[..4], &[0x0a, 0x0b, 0x0c, 0x0d]);
        assert_eq!(handle[4], 1);
        assert_eq!(&handle[5..9], &[1, 2, 3, 4]);
        assert_eq!(&handle[9..21], &kernel.bytes[..]);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&TEST_KEY).unwrap();
        // The length of the handle's signed part, then the part.
        mac.update(&[21]);
        mac.update(&handle[..21]);
        // The filesystem's identity: length, bytes; not in the handle.
        mac.update(&[16]);
        mac.update(&[0x22; 16]);
        // The export root's handle: type, length, bytes; not in the handle.
        mac.update(&[0, 0, 0, 1, 12]);
        mac.update(&[0x11; 12]);
        assert_eq!(&handle[21..], &mac.finalize().into_bytes()[..16]);
        assert_eq!(open(&handle, at(0x0a0b_0c0d, &root()), &key()), Ok(kernel));
    }

    /// What fits, and what does not: 1 to 39 bytes of the kernel's, so
    /// that a handle is at most 64 bytes long (`MAX_HANDLE_LEN`).
    #[test]
    fn a_kernel_handle_fits_in_up_to_39_bytes() {
        assert_eq!(MAX_KERNEL_LEN, 39);
        for length in [1, 8, 12, 20, 39] {
            let handle = seal(at(1, &root()), &fh(length), &key()).unwrap();
            assert_eq!(handle.len(), 25 + length);
            assert_eq!(
                open(&handle, at(1, &root()), &key()),
                Ok(fh(length)),
                "{length}"
            );
        }
        assert_eq!(seal(at(1, &root()), &fh(40), &key()), Err(TooLong(40)));
        assert_eq!(seal(at(1, &root()), &fh(0), &key()), Err(TooLong(0)));
    }

    /// Any byte changed, the handle cut short or made longer, another uid
    /// or another key: it does not open. Malformed where no key is needed
    /// to tell (the version byte, a length no handle has), not ours
    /// everywhere else.
    #[test]
    fn a_handle_that_was_not_issued_does_not_open() {
        let other = HandleKey::from_bytes(&[7; 32]).unwrap();
        let handle = seal(at(3, &root()), &fh(12), &key()).unwrap();
        for index in 0..handle.len() {
            for bit in 0..8 {
                let mut changed = handle.clone();
                changed[index] ^= 1 << bit;
                let why = if index == 4 { MALFORMED } else { NOT_OURS };
                assert_eq!(
                    open(&changed, at(3, &root()), &key()),
                    why,
                    "byte {index} bit {bit}"
                );
            }
        }
        for length in 0..handle.len() {
            let why = if length <= OVERHEAD {
                MALFORMED
            } else {
                NOT_OURS
            };
            assert_eq!(
                open(&handle[..length], at(3, &root()), &key()),
                why,
                "{length}"
            );
        }
        let mut longer = handle.clone();
        longer.push(0);
        assert_eq!(open(&longer, at(3, &root()), &key()), NOT_OURS);
        assert_eq!(open(&handle, at(4, &root()), &key()), NOT_OURS);
        assert_eq!(open(&handle, at(3, &root()), &other), NOT_OURS);
        let by_other = seal(at(3, &root()), &fh(12), &other).unwrap();
        assert_eq!(open(&by_other, at(3, &root()), &key()), NOT_OURS);
        assert!(open(&handle, at(3, &root()), &key()).is_ok());
    }

    /// The lengths a handle of the format can have: one byte of the
    /// kernel's at least (26 in all), `MAX_HANDLE_LEN` (64) at most. Any
    /// other is malformed, whatever its bytes say: the most NFSv3 carries
    /// (64) is a handle, the next (65) is not, nor are the lengths NFSv4
    /// carries beyond it (up to 128).
    #[test]
    fn a_length_no_handle_has_is_malformed() {
        let issued = seal(at(3, &root()), &fh(MAX_KERNEL_LEN), &key()).unwrap();
        assert_eq!(issued.len(), MAX_HANDLE_LEN);
        assert!(open(&issued, at(3, &root()), &key()).is_ok());
        for length in [65, 100, 128] {
            let mut longer = issued.clone();
            longer.resize(length, 0);
            assert_eq!(open(&longer, at(3, &root()), &key()), MALFORMED, "{length}");
        }
        let shortest = seal(at(3, &root()), &fh(1), &key()).unwrap();
        assert_eq!(shortest.len(), OVERHEAD + 1);
        assert!(open(&shortest, at(3, &root()), &key()).is_ok());
    }

    /// What needs no key is asked first, as nfsd asks the version and the
    /// length before it looks for the export: a malformed handle is
    /// malformed whatever uid it carries.
    #[test]
    fn malformed_comes_before_not_ours() {
        let mut handle = seal(at(3, &root()), &fh(12), &key()).unwrap();
        handle[..4].copy_from_slice(&9u32.to_be_bytes());
        assert_eq!(open(&handle, at(3, &root()), &key()), NOT_OURS);
        handle[4] = 2;
        assert_eq!(open(&handle, at(3, &root()), &key()), MALFORMED);
        assert_eq!(open(&9u32.to_be_bytes(), at(3, &root()), &key()), MALFORMED);
    }

    /// The words say which check refused a handle, for the log.
    #[test]
    fn the_words_say_which_check_refused() {
        let said = |handle: &[u8]| {
            super::open(handle, at(3, &root()), &key())
                .err()
                .unwrap()
                .to_string()
        };
        let handle = seal(at(3, &root()), &fh(12), &key()).unwrap();
        assert_eq!(
            said(&handle[..4]),
            "Invalid handle: 4 bytes long, too short to carry an export uid and a format version"
        );
        let mut version = handle.clone();
        version[4] = 7;
        assert_eq!(
            said(&version),
            "Invalid handle: format version 7, which no handle of this server has"
        );
        let mut other_uid = handle.clone();
        other_uid[3] = 4;
        assert_eq!(
            said(&other_uid),
            "Invalid handle: never issued by this export"
        );
    }

    /// A handle is bound to its export's volume and root: the same uid
    /// and root on another filesystem (another identity, or one of another
    /// length), or with another root (an export whose path was changed),
    /// refuses it, whether the root's type, length or bytes differ.
    #[test]
    fn a_handle_is_bound_to_the_root_of_its_export() {
        let handle = seal(at(3, &root()), &fh(12), &key()).unwrap();
        let mut other_type = root();
        other_type.handle_type = 2;
        let mut other_bytes = root();
        other_bytes.bytes[11] ^= 1;
        let mut longer = root();
        longer.bytes.push(0);
        for other in [other_type, other_bytes, longer] {
            assert_eq!(open(&handle, at(3, &other), &key()), NOT_OURS, "{other:?}");
        }
        let root = root();
        for volume in [&[0x23u8; 16][..], &[0x22; 15], &[0x22; 17], &[]] {
            let elsewhere = Export {
                uid: 3,
                volume,
                root: &root,
            };
            assert_eq!(open(&handle, elsewhere, &key()), NOT_OURS, "{volume:?}");
        }
    }

    /// A handle of another version, signed as the server signs, is
    /// malformed: the version byte leaves room for a later format, which
    /// this one does not read. (A server that issues a second format reads
    /// both, and this check becomes the choice between them.)
    #[test]
    fn a_handle_of_another_version_does_not_open() {
        for version in [0u8, 2, 0xff] {
            let mut handle = seal(at(3, &root()), &fh(12), &key()).unwrap();
            handle[4] = version;
            handle.truncate(handle.len() - SIGNATURE_LEN);
            let signature = key().mac(&handle, at(3, &root())).finalize().into_bytes();
            handle.extend_from_slice(&signature[..SIGNATURE_LEN]);
            assert_eq!(
                open(&handle, at(3, &root()), &key()),
                MALFORMED,
                "{version}"
            );
        }
    }

    /// The key is never shown, and a key file is refused, in words that
    /// say why, when it is missing or too short; at 32 bytes it is used.
    #[test]
    fn a_key_is_never_shown_and_has_at_least_32_bytes() {
        let key = HandleKey::from_bytes(b"0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(format!("{key:?}"), "HandleKey(..)");
        assert!(HandleKey::from_bytes(&[1; 31]).is_err());

        let dir = tempfile::TempDir::new().unwrap();
        let missing = dir.path().join("missing");
        let said = format!("{:#}", HandleKey::read(&missing).unwrap_err());
        assert!(said.contains("there is no such file"), "{said}");
        assert!(said.contains("head -c 32 /dev/urandom"), "{said}");

        let short = dir.path().join("short");
        std::fs::write(&short, b"SECRET-SHORT-KEY").unwrap();
        let said = format!("{:#}", HandleKey::read(&short).unwrap_err());
        assert!(said.contains("holds 16 bytes"), "{said}");
        assert!(!said.contains("SECRET"), "{said}");

        let said = format!("{:#}", HandleKey::read(dir.path()).unwrap_err());
        assert!(said.contains("it is not a regular file"), "{said}");

        // A FIFO is refused without waiting for a writer, a device without
        // being read, a large file by its size.
        let fifo = dir.path().join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let said = format!("{:#}", HandleKey::read(&fifo).unwrap_err());
        assert!(said.contains("it is not a regular file"), "{said}");
        let said = format!("{:#}", HandleKey::read(Path::new("/dev/zero")).unwrap_err());
        assert!(said.contains("it is not a regular file"), "{said}");
        let large = dir.path().join("large");
        std::fs::write(&large, vec![1u8; 4097]).unwrap();
        let said = format!("{:#}", HandleKey::read(&large).unwrap_err());
        assert!(said.contains("it holds 4097 bytes"), "{said}");
        std::fs::write(&large, vec![1u8; 4096]).unwrap();
        assert!(HandleKey::read(&large).is_ok());
        let unreadable = dir.path().join("unreadable");
        let said = format!("{:#}", HandleKey::read(&unreadable.join("x")).unwrap_err());
        assert!(said.contains("there is no such file"), "{said}");

        let good = dir.path().join("good");
        std::fs::write(&good, [9u8; 32]).unwrap();
        let read = HandleKey::read(&good).unwrap();
        let same = HandleKey::from_bytes(&[9u8; 32]).unwrap();
        let signed = |key: &HandleKey| key.mac(b"signed", at(1, &root())).finalize().into_bytes();
        assert_eq!(signed(&read), signed(&same));
        assert_ne!(signed(&read), signed(&key));
    }
}
