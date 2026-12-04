// The name of an entry of a directory
//
// Every procedure of NFSv3 that names an entry (LOOKUP, CREATE, MKDIR,
// SYMLINK, MKNOD, REMOVE, RMDIR, RENAME and LINK) gives a directory and a
// name in it. The name is the client's to choose, so it is checked once,
// by the rules here, where the NFS layer decodes the request and before it
// looks at any handle (`crate::nfs::error::entry_name` and `lookup_name`).
// Every method of `crate::fsal::Filesystem` that names an entry takes an
// [`EntryName`] (LOOKUP a [`LookupName`]), and the one way to get one is
// to pass the check: a handler that skipped it would have a `&str` where
// the backend takes a name, and would not compile; no backend ever sees a
// name that is none.

use std::fmt;

/// What makes a name no name of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The empty name. RFC 1813 section 3.2, item 1: "The filename must
    /// not be null nor may it be the null string. The server should
    /// return the error, NFS3ERR_ACCES". nfsd refuses it while decoding
    /// the arguments (`svcxdr_decode_filename3` in nfs3xdr.c), and
    /// `lookup_one_len` (fs/namei.c) with `EACCES`.
    Empty,
    /// A name with a `/` in it: a path, not a name, which would reach
    /// past the directory. RFC 1813 is silent on `/` itself; section 3.2,
    /// item 5, answers a name with characters the server cannot handle
    /// with NFS3ERR_ACCES. nfsd refuses it while decoding the arguments
    /// and in `lookup_one_len`, with `EACCES`.
    Slash,
    /// A name with a NUL byte in it, which no system call takes: the name
    /// would end there. As for `/`: RFC 1813 section 3.2, item 5; nfsd
    /// refuses it while decoding and in `lookup_one_len`, with `EACCES`.
    Nul,
    /// `.`, the directory itself (RFC 1813 section 3.2, item 2): never the
    /// name of an entry to make, remove or rename. What each procedure
    /// answers is up to the procedure; nfsd tells it by `isdotent`
    /// (nfsd.h).
    Dot,
    /// `..`, the parent of the directory (RFC 1813 section 3.2, item 3):
    /// as for `.`.
    DotDot,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refusal::Empty => "it is empty",
            Refusal::Slash => "it holds a slash",
            Refusal::Nul => "it holds a NUL byte",
            Refusal::Dot => "it is \".\"",
            Refusal::DotDot => "it is \"..\"",
        })
    }
}

/// A backend refused a name: the error an operation gives for it, which
/// the NFS layer finds in the chain and answers by [`Refusal`].
///
/// Its text names neither the name nor a status, and says none of the
/// words the NFS handlers look for in a message, so that no handler
/// takes it for something else by its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameRefused(pub Refusal);

impl fmt::Display for NameRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Refused as the name of an entry: {}", self.0)
    }
}

impl std::error::Error for NameRefused {}

/// The name of an entry of a directory: not empty, no `/`, no NUL byte,
/// neither `.` nor `..`. Any other name is one, dots and all (`a..b`,
/// `...`, `..x`). A name of more than 255 bytes from a client never
/// comes this far: the NFS layer refuses it from the length the request
/// claims (`crate::protocol::v3::filename`). Within that, how long a name
/// may be is the filesystem's to say: a name too long for it is refused
/// by the call that uses it (`ENAMETOOLONG`, NFS3ERR_NAMETOOLONG, RFC
/// 1813 section 3.2, item 4).
///
/// Being one name and never a path, it reaches no further than the
/// directory it is looked up in, whatever that directory's path is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryName(String);

impl EntryName {
    /// `name`, if it is the name of an entry.
    pub fn new(name: &str) -> Result<Self, NameRefused> {
        match Self::kind(name)? {
            Step::Entry => Ok(Self(name.to_string())),
            Step::Itself => Err(NameRefused(Refusal::Dot)),
            Step::Parent => Err(NameRefused(Refusal::DotDot)),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Where `name` leads from a directory, if anywhere: the one check
    /// of names.
    fn kind(name: &str) -> Result<Step, NameRefused> {
        if name.is_empty() {
            Err(NameRefused(Refusal::Empty))
        } else if name.contains('/') {
            Err(NameRefused(Refusal::Slash))
        } else if name.contains('\0') {
            Err(NameRefused(Refusal::Nul))
        } else if name == "." {
            Ok(Step::Itself)
        } else if name == ".." {
            Ok(Step::Parent)
        } else {
            Ok(Step::Entry)
        }
    }
}

/// Where a name looked up leads from a directory, without its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Itself,
    Parent,
    Entry,
}

/// What LOOKUP is asked for: the one procedure that gives `.` and `..` a
/// meaning (RFC 1813 section 3.2, items 2 and 3, and section 3.3.3: "The
/// name, ".", is an alias for the current directory and the name, "..",
/// is an alias for the parent directory"). nfsd's `nfsd_lookup_dentry`
/// (vfs.c) does the same, and answers `..` of the export root with the
/// root itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupName {
    /// `.`: the directory itself.
    Itself,
    /// `..`: the parent of the directory, which never goes above the
    /// export root.
    Parent,
    /// An entry of the directory.
    Entry(EntryName),
}

impl LookupName {
    /// What `name` asks LOOKUP for, if it is a name at all: refused as
    /// [`EntryName::new`] refuses it, but for `.` and `..`.
    pub fn new(name: &str) -> Result<Self, NameRefused> {
        Ok(match EntryName::kind(name)? {
            Step::Itself => LookupName::Itself,
            Step::Parent => LookupName::Parent,
            Step::Entry => LookupName::Entry(EntryName(name.to_string())),
        })
    }
}

/// For tests: `name`, which has to be the name of an entry. Panics on any
/// other, as a test that meant to send a refused name has to say so.
#[cfg(any(test, feature = "test-util"))]
pub fn checked_entry(name: impl AsRef<str>) -> EntryName {
    let name = name.as_ref();
    EntryName::new(name).unwrap_or_else(|refused| panic!("{name:?}: {refused}"))
}

/// For tests: what LOOKUP of `name` asks for, which has to be a name.
#[cfg(any(test, feature = "test-util"))]
pub fn checked_lookup(name: impl AsRef<str>) -> LookupName {
    let name = name.as_ref();
    LookupName::new(name).unwrap_or_else(|refused| panic!("{name:?}: {refused}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_the_name_of_an_entry() {
        for name in ["a", "a..b", "...", "..x", "x..", ".hidden", " ", "\u{e9}"] {
            assert_eq!(EntryName::new(name).map(|n| n.0), Ok(name.to_string()));
            assert_eq!(
                LookupName::new(name),
                Ok(LookupName::Entry(EntryName(name.to_string())))
            );
        }
        let refused = [
            ("", Refusal::Empty),
            ("/", Refusal::Slash),
            ("a/b", Refusal::Slash),
            ("../x", Refusal::Slash),
            ("/abs", Refusal::Slash),
            ("a/", Refusal::Slash),
            ("a\0b", Refusal::Nul),
            ("\0", Refusal::Nul),
            (".", Refusal::Dot),
            ("..", Refusal::DotDot),
        ];
        for (name, refusal) in refused {
            assert_eq!(EntryName::new(name), Err(NameRefused(refusal)), "{name:?}");
        }
        assert_eq!(LookupName::new("."), Ok(LookupName::Itself));
        assert_eq!(LookupName::new(".."), Ok(LookupName::Parent));
        for (name, refusal) in &refused[..7] {
            assert_eq!(
                LookupName::new(name),
                Err(NameRefused(*refusal)),
                "{name:?}"
            );
        }
    }

    #[test]
    fn a_refusal_says_neither_the_name_nor_a_word_a_handler_looks_for() {
        let words = [
            "not found",
            "no such",
            "invalid",
            "permission",
            "denied",
            "exist",
            "already",
            "read-only",
            "no space",
            "supported",
            "cross-device",
            "not empty",
            "is a directory",
            "not a directory",
            "not a file",
            "not a symbolic link",
            "argument",
        ];
        let mut texts = std::collections::BTreeSet::new();
        for refusal in [
            Refusal::Empty,
            Refusal::Slash,
            Refusal::Nul,
            Refusal::Dot,
            Refusal::DotDot,
        ] {
            let said = NameRefused(refusal).to_string().to_lowercase();
            assert!(
                said.starts_with("refused as the name of an entry: it "),
                "{said:?}"
            );
            for word in words {
                assert!(!said.contains(word), "{said:?} says {word:?}");
            }
            texts.insert(said);
        }
        // Each refusal says which it is.
        assert_eq!(texts.len(), 5, "{texts:?}");
    }
}
