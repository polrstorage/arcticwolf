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

/// Where a handle's format version is: the byte after the export uid, in
/// every format the server issues.
pub const VERSION_AT: usize = EXPORT_UID_LEN;

/// The formats of handle the server issues, by the version byte each
/// carries after the uid: what can be told of a handle with no key and
/// no export, and so before the uid is looked up. The router asks
/// [`Format::of`] first, and so may a protocol front end (an NFSv4 PUTFH,
/// or the handles of a pseudo filesystem, which belong to no export).
///
/// A scheme that issues handles of a format not listed in [`Format::ALL`]
/// cannot serve: an export is refused when its root handle is not of a
/// listed format (`LocalFilesystem::with_handles`). So a second format is
/// registered here, or it does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    /// The version byte of a handle of this format.
    pub version: u8,
    /// The fewest bytes a handle of this format has.
    pub shortest: usize,
    /// The most bytes a handle of this format has.
    pub longest: usize,
}

impl Format {
    /// The local backend's kernel handles, sealed (`local::handles::wire`):
    /// uid (4), version 1, the kernel's handle type (4), 1 to 39 bytes of
    /// the kernel's handle, a signature (16).
    pub const KERNEL: Format = Format {
        version: 1,
        shortest: EXPORT_UID_LEN + 1 + 4 + 1 + 16,
        longest: MAX_HANDLE_LEN,
    };

    /// Every format the server issues.
    pub const ALL: [Format; 1] = [Format::KERNEL];

    /// Whether no two of `formats` have one version byte: [`Format::of`]
    /// takes the first of a version, so a second would never be told.
    const fn versions_unique(formats: &[Format]) -> bool {
        match formats {
            [] => true,
            [first, rest @ ..] => {
                !Format::has_version(rest, first.version) && Format::versions_unique(rest)
            }
        }
    }

    /// Whether one of `formats` has the version byte `version`.
    const fn has_version(formats: &[Format], version: u8) -> bool {
        match formats {
            [] => false,
            [first, rest @ ..] => first.version == version || Format::has_version(rest, version),
        }
    }
}

// Two formats of one version byte in `Format::ALL` do not build.
const _: () = assert!(
    Format::versions_unique(&Format::ALL),
    "two formats in Format::ALL have one version byte"
);

impl Format {
    /// The format of `handle`, by what needs no key and no export: or why
    /// it is malformed ([`Unusable::Malformed`]). In Linux nfsd's order
    /// (`nfsd_set_fh_dentry`, nfsfh.c:164-189: the version, then the
    /// length, all `nfserr_badhandle`, before `rqst_exp_find`), so a
    /// malformed handle is malformed whatever uid it carries, and the
    /// answer to one tells nothing of which uids are exports.
    ///
    /// For NFSv4: once a format is retired (no longer issued, its handles
    /// no longer served), a handle of its version is one the server once
    /// accepted, and has to be refused as not ours (STALE), not as
    /// malformed: NFS4ERR_BADHANDLE must never follow a handle the server
    /// once accepted (RFC 8881 15.1.2.1). A retired format stays known
    /// here, then, with a verdict of its own.
    pub fn of(handle: &[u8]) -> Result<Format, HandleError> {
        let version = handle.get(VERSION_AT).copied().ok_or_else(|| {
            HandleError::malformed(format!(
                "Invalid handle: {} bytes long, too short to carry an export uid and a \
                 format version",
                handle.len()
            ))
        })?;
        let format = Format::ALL
            .into_iter()
            .find(|format| format.version == version)
            .ok_or_else(|| {
                HandleError::malformed(format!(
                    "Invalid handle: format version {version}, which no handle of this \
                     server has"
                ))
            })?;
        if handle.len() < format.shortest || handle.len() > format.longest {
            return Err(HandleError::malformed(format!(
                "Invalid handle: {} bytes long, where a handle of format version {version} \
                 has {} to {}",
                handle.len(),
                format.shortest,
                format.longest
            )));
        }
        Ok(format)
    }
}

/// Why a handle reaches no object: the FSAL's word for it, which a
/// protocol front end answers as its protocol says. The three are told
/// apart because a client acts on them differently: a handle that is not
/// a handle at all is a bug to report; one that was a handle, and names
/// nothing now, is one to give up.
///
/// NFSv3 (`crate::nfs::error::handle_status`): [`Malformed`] is
/// NFS3ERR_BADHANDLE, "Illegal NFS file handle. The file handle failed
/// internal consistency checks" (RFC 1813 2.6); [`NotOurs`] and [`Gone`]
/// are NFS3ERR_STALE. NFSv4 has the same two words for the same cases
/// (NFS4ERR_BADHANDLE and NFS4ERR_STALE, RFC 8881 15.1.2.1 and 15.1.2.7).
///
/// [`Malformed`]: Unusable::Malformed
/// [`NotOurs`]: Unusable::NotOurs
/// [`Gone`]: Unusable::Gone
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// It fails a check that needs no key and no export: a length no
    /// handle of its format has, a version byte no format has, too short
    /// to carry an export uid. Said before anything is asked of the
    /// kernel.
    Malformed,
    /// It is well formed, and is not one the server issued for an export
    /// it has: its uid names no export, its signature does not verify, it
    /// is bound to another volume or export root.
    NotOurs,
    /// It is one the server issued, and the object it names is gone.
    Gone,
    /// It is one the server issued, of an export that takes calls from
    /// reserved ports only, and the call came from another
    /// (`crate::clients`): nfsd's `nfsd_setuser_and_check_port`,
    /// NFS3ERR_PERM. Said once the export is found, so a handle of an
    /// export that does not list the caller is [`NotOurs`](Self::NotOurs)
    /// first, whatever the port.
    PortNotReserved,
}

/// A handle that reaches no object, as an error: why ([`Unusable`]), in
/// words for the log, and the OS error underneath when there is one (an
/// object gone: `ESTALE`). A caller asks [`HandleError::of`], never the
/// words: the words are for people.
#[derive(Debug)]
pub struct HandleError {
    why: Unusable,
    words: String,
    cause: Option<std::io::Error>,
}

impl HandleError {
    /// A malformed handle ([`Unusable::Malformed`]), said in `words`.
    pub fn malformed(words: impl Into<String>) -> Self {
        Self {
            why: Unusable::Malformed,
            words: words.into(),
            cause: None,
        }
    }

    /// A handle that is not the server's ([`Unusable::NotOurs`]), said in
    /// `words`.
    pub fn not_ours(words: impl Into<String>) -> Self {
        Self {
            why: Unusable::NotOurs,
            words: words.into(),
            cause: None,
        }
    }

    /// A handle of an export the caller may not use from its port
    /// ([`Unusable::PortNotReserved`]), said in `words`.
    pub fn port_not_reserved(words: impl Into<String>) -> Self {
        Self {
            why: Unusable::PortNotReserved,
            words: words.into(),
            cause: None,
        }
    }

    /// A handle whose object is gone ([`Unusable::Gone`]), as `cause`
    /// says.
    pub fn gone(cause: std::io::Error) -> Self {
        Self {
            why: Unusable::Gone,
            words: "The object the handle names is gone".to_string(),
            cause: Some(cause),
        }
    }

    /// Why the handle reaches no object.
    pub fn why(&self) -> Unusable {
        self.why
    }

    /// Why a handle reached no object, if that is how `error` failed: the
    /// first [`HandleError`] in its chain; failing that, an OS error
    /// `ESTALE` (`StaleNetworkFileHandle`) anywhere in it, which is
    /// [`Unusable::Gone`]. `ESTALE` is the OS's own word for a handle
    /// whose object is gone, whatever call of a backend meets it (an
    /// operation on a descriptor held, as well as the open of a handle):
    /// this is the one place it becomes the FSAL's, for every backend and
    /// every front end that asks.
    pub fn of(error: &anyhow::Error) -> Option<Unusable> {
        let typed = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<HandleError>())
            .map(HandleError::why);
        typed.or_else(|| {
            error
                .chain()
                .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
                .any(|os| os.kind() == std::io::ErrorKind::StaleNetworkFileHandle)
                .then_some(Unusable::Gone)
        })
    }
}

impl std::fmt::Display for HandleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.words)
    }
}

impl std::error::Error for HandleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause
            .as_ref()
            .map(|cause| cause as &(dyn std::error::Error + 'static))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The build-time check of `Format::ALL`: two formats of one version
    /// byte are refused, wherever in the list; distinct ones are not.
    #[test]
    fn two_formats_of_one_version_are_refused() {
        let of = |version: u8| Format {
            version,
            ..Format::KERNEL
        };
        assert!(Format::versions_unique(&[]));
        assert!(Format::versions_unique(&[of(1), of(2), of(3)]));
        assert!(!Format::versions_unique(&[of(1), of(1)]));
        assert!(!Format::versions_unique(&[of(1), of(2), of(2)]));
        assert!(!Format::versions_unique(&[of(2), of(1), of(2)]));
        assert!(Format::has_version(&[of(1), of(2)], 2));
        assert!(!Format::has_version(&[of(1), of(2)], 3));
    }

    /// The format of a handle, told by its version byte and length alone,
    /// whatever uid it carries: an export's or none.
    #[test]
    fn a_format_is_told_without_the_uid() {
        let why = |handle: &[u8]| Format::of(handle).map_err(|error| error.why());
        for uid in [1u32, 999, 0] {
            let handle = |version: u8, length: usize| {
                let mut handle = uid.to_be_bytes().to_vec();
                handle.push(version);
                handle.resize(length, 0xAB);
                handle
            };
            assert_eq!(why(&handle(1, 26)), Ok(Format::KERNEL), "{uid}");
            assert_eq!(why(&handle(1, 64)), Ok(Format::KERNEL), "{uid}");
            for (version, length) in [(1, 25), (1, 65), (1, 128), (0, 37), (2, 37), (9, 64)] {
                assert_eq!(
                    why(&handle(version, length)),
                    Err(Unusable::Malformed),
                    "uid {uid}, version {version}, {length} bytes"
                );
            }
            assert_eq!(why(&uid.to_be_bytes()), Err(Unusable::Malformed), "{uid}");
        }
        for short in [&[][..], &[0, 0, 1], &[0, 0, 0, 1]] {
            assert_eq!(why(short), Err(Unusable::Malformed), "{short:?}");
        }
        assert_eq!(
            Format::KERNEL,
            Format {
                version: 1,
                shortest: 26,
                longest: 64
            }
        );
        let said = |handle: &[u8]| Format::of(handle).err().unwrap().to_string();
        assert_eq!(
            said(&[0, 0, 0, 1]),
            "Invalid handle: 4 bytes long, too short to carry an export uid and a format version"
        );
        assert_eq!(
            said(&[0, 0, 0, 1, 7]),
            "Invalid handle: format version 7, which no handle of this server has"
        );
        assert_eq!(
            said(&[0, 0, 0, 1, 1]),
            "Invalid handle: 5 bytes long, where a handle of format version 1 has 26 to 64"
        );
    }

    /// What a handle error says: why, by [`HandleError::of`], through any
    /// context put around it; its words, as given; the OS error under a
    /// gone object, as its cause. An error of another type says nothing.
    #[test]
    fn a_handle_error_says_why_through_context() {
        use anyhow::Context;
        let in_context = |error: HandleError| {
            Err::<(), _>(anyhow::Error::new(error))
                .context("Cannot do it")
                .unwrap_err()
        };
        let malformed = in_context(HandleError::malformed("too short"));
        assert_eq!(HandleError::of(&malformed), Some(Unusable::Malformed));
        assert_eq!(format!("{malformed:#}"), "Cannot do it: too short");
        let not_ours = in_context(HandleError::not_ours("not this export's"));
        assert_eq!(HandleError::of(&not_ours), Some(Unusable::NotOurs));
        assert_eq!(format!("{not_ours:#}"), "Cannot do it: not this export's");
        let estale = std::io::Error::from(std::io::ErrorKind::StaleNetworkFileHandle);
        let gone = in_context(HandleError::gone(estale));
        assert_eq!(HandleError::of(&gone), Some(Unusable::Gone));
        let kind = gone
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .map(std::io::Error::kind);
        assert_eq!(kind, Some(std::io::ErrorKind::StaleNetworkFileHandle));
        assert!(
            format!("{gone:#}").starts_with("Cannot do it: The object the handle names is gone: "),
            "{gone:#}"
        );
        assert_eq!(HandleError::of(&anyhow::anyhow!("Invalid handle")), None);
        // The OS's ESTALE, from whatever call, is a gone object; no other
        // OS error is anything of a handle.
        let os = |kind: std::io::ErrorKind| {
            anyhow::Error::from(std::io::Error::from(kind)).context("Cannot write")
        };
        let raw = os(std::io::ErrorKind::StaleNetworkFileHandle);
        assert_eq!(HandleError::of(&raw), Some(Unusable::Gone));
        assert_eq!(HandleError::of(&os(std::io::ErrorKind::NotFound)), None);
    }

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
