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
//
// A name is bytes: what the client sent, stored and sent back as it is,
// with no encoding assumed (nfsd's `svcxdr_decode_filename3`, nfs3xdr.c,
// checks no byte but NUL and `/`; RFC 7530 section 12.8 asks a server
// that takes any bytes not to change them). The one way a name becomes
// text is a log line or an error's context, through [`Escaped`].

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
/// neither `.` nor `..`. Any other bytes are one, dots and all (`a..b`,
/// `...`, `..x`), UTF-8 or not. A name of more than 255 bytes from a
/// client never comes this far: the NFS layer refuses it from the length
/// the request claims (`crate::protocol::v3::filename`). Within that, how
/// long a name may be is the filesystem's to say: a name too long for it
/// is refused by the call that uses it (`ENAMETOOLONG`,
/// NFS3ERR_NAMETOOLONG, RFC 1813 section 3.2, item 4).
///
/// Being one name and never a path, it reaches no further than the
/// directory it is looked up in, whatever that directory's path is.
///
/// Written, with `{}` or `{:?}`, it is [`Escaped`]: a log line shows it
/// and never runs it.
#[derive(Clone, PartialEq, Eq)]
pub struct EntryName(Box<[u8]>);

impl EntryName {
    /// `name`, if it is the name of an entry.
    pub fn new(name: &[u8]) -> Result<Self, NameRefused> {
        match Self::kind(name)? {
            Step::Entry => Ok(Self(name.into())),
            Step::Itself => Err(NameRefused(Refusal::Dot)),
            Step::Parent => Err(NameRefused(Refusal::DotDot)),
        }
    }

    /// The name's bytes, as the client sent them.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Where `name` leads from a directory, if anywhere: the one check
    /// of names. Every byte but NUL and `/` is taken, as nfsd's
    /// `svcxdr_decode_filename3` (nfs3xdr.c) takes it.
    fn kind(name: &[u8]) -> Result<Step, NameRefused> {
        if name.is_empty() {
            Err(NameRefused(Refusal::Empty))
        } else if name.contains(&b'/') {
            Err(NameRefused(Refusal::Slash))
        } else if name.contains(&0) {
            Err(NameRefused(Refusal::Nul))
        } else if name == b"." {
            Ok(Step::Itself)
        } else if name == b".." {
            Ok(Step::Parent)
        } else {
            Ok(Step::Entry)
        }
    }
}

impl fmt::Display for EntryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Escaped(&self.0).fmt(f)
    }
}

impl fmt::Debug for EntryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EntryName({self})")
    }
}

/// Bytes a client chose, written so that a reader sees them and nothing
/// that reads the log runs them: in quotes, what is UTF-8 as `{:?}`
/// writes a `str` (so the line of a UTF-8 name reads as it did when names
/// were text), and every other byte as `\xNN`. No newline, escape or
/// quote of the client's is ever written as it is.
pub struct Escaped<'a>(pub &'a [u8]);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"")?;
        for chunk in self.0.utf8_chunks() {
            let text = format!("{:?}", chunk.valid());
            let inside = text
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .unwrap_or_default();
            f.write_str(inside)?;
            for byte in chunk.invalid() {
                write!(f, "\\x{byte:02x}")?;
            }
        }
        f.write_str("\"")
    }
}

/// The text a symbolic link holds: not empty, no NUL byte, any other
/// bytes as they are. RFC 1813 section 3.3.5: "the data in a symbolic
/// link is not interpreted when created, but is simply stored", and READLINK
/// sends it back as it is stored (nfsd: `nfs3svc_encode_readlinkres`,
/// fs/nfsd/nfs3xdr.c). Empty and NUL are what no `symlink(2)` takes:
/// nfsd answers both `nfserr_inval` (`nfsd3_proc_symlink`, and
/// `svc_fill_symlink_pathname` in net/sunrpc/svc.c for the NUL). How long
/// it may be is the protocol's to say (`crate::limits::MAX_PATH`) and the
/// filesystem's.
///
/// Written, it is [`Escaped`], as a name is.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkText(Box<[u8]>);

/// What makes bytes no text of a symbolic link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextRefused {
    /// No bytes at all.
    Empty,
    /// A NUL byte, where the text would end for the system call.
    Nul,
}

impl fmt::Display for TextRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TextRefused::Empty => "Refused as the text of a link: it is empty",
            TextRefused::Nul => "Refused as the text of a link: it holds a NUL byte",
        })
    }
}

impl std::error::Error for TextRefused {}

impl LinkText {
    /// `text`, if a symbolic link can hold it.
    pub fn new(text: &[u8]) -> Result<Self, TextRefused> {
        if text.is_empty() {
            Err(TextRefused::Empty)
        } else if text.contains(&0) {
            Err(TextRefused::Nul)
        } else {
            Ok(Self(text.into()))
        }
    }

    /// The text's bytes, as they were sent or are stored.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for LinkText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Escaped(&self.0).fmt(f)
    }
}

impl fmt::Debug for LinkText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LinkText({self})")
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
    pub fn new(name: &[u8]) -> Result<Self, NameRefused> {
        Ok(match EntryName::kind(name)? {
            Step::Itself => LookupName::Itself,
            Step::Parent => LookupName::Parent,
            Step::Entry => LookupName::Entry(EntryName(name.into())),
        })
    }
}

/// For tests: `name`, which has to be the name of an entry. Panics on any
/// other, as a test that meant to send a refused name has to say so.
#[cfg(any(test, feature = "test-util"))]
pub fn checked_entry(name: impl AsRef<[u8]>) -> EntryName {
    let name = name.as_ref();
    EntryName::new(name).unwrap_or_else(|refused| panic!("{}: {refused}", Escaped(name)))
}

/// For tests: what LOOKUP of `name` asks for, which has to be a name.
#[cfg(any(test, feature = "test-util"))]
pub fn checked_lookup(name: impl AsRef<[u8]>) -> LookupName {
    let name = name.as_ref();
    LookupName::new(name).unwrap_or_else(|refused| panic!("{}: {refused}", Escaped(name)))
}

/// For tests: `text`, which a symbolic link has to be able to hold.
#[cfg(any(test, feature = "test-util"))]
pub fn checked_text(text: impl AsRef<[u8]>) -> LinkText {
    let text = text.as_ref();
    LinkText::new(text).unwrap_or_else(|refused| panic!("{}: {refused}", Escaped(text)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_the_name_of_an_entry() {
        let taken: [&[u8]; 10] = [
            b"a",
            b"a..b",
            b"...",
            b"..x",
            b"x..",
            b".hidden",
            b" ",
            "\u{e9}".as_bytes(),
            b"caf\xe9",
            b"\xff.",
        ];
        for name in taken {
            assert_eq!(EntryName::new(name).map(|n| n.0), Ok(name.into()));
            assert_eq!(
                LookupName::new(name),
                Ok(LookupName::Entry(EntryName(name.into())))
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
            assert_eq!(
                EntryName::new(name.as_bytes()),
                Err(NameRefused(refusal)),
                "{name:?}"
            );
        }
        assert_eq!(LookupName::new(b"."), Ok(LookupName::Itself));
        assert_eq!(LookupName::new(b".."), Ok(LookupName::Parent));
        for (name, refusal) in &refused[..7] {
            assert_eq!(
                LookupName::new(name.as_bytes()),
                Err(NameRefused(*refusal)),
                "{name:?}"
            );
        }
    }

    /// Every byte but NUL and `/` is a name, alone and 255 times over (the
    /// longest name a request may give), as nfsd's
    /// `svcxdr_decode_filename3` takes it; `.` alone is the directory.
    #[test]
    fn every_byte_but_nul_and_slash_makes_a_name() {
        for byte in 0..=u8::MAX {
            for length in [1, 255] {
                let name = vec![byte; length];
                let wanted = match (byte, length) {
                    (0, _) => Err(NameRefused(Refusal::Nul)),
                    (b'/', _) => Err(NameRefused(Refusal::Slash)),
                    (b'.', 1) => Err(NameRefused(Refusal::Dot)),
                    _ => Ok(name.clone().into_boxed_slice()),
                };
                assert_eq!(
                    EntryName::new(&name).map(|n| n.0),
                    wanted,
                    "{byte:#04x} x {length}"
                );
                let looked = LookupName::new(&name);
                match (byte, length) {
                    (b'.', 1) => assert_eq!(looked, Ok(LookupName::Itself)),
                    _ => assert_eq!(
                        looked.map(|step| match step {
                            LookupName::Entry(entry) => Some(entry.0),
                            _ => None,
                        }),
                        wanted.map(Some),
                        "{byte:#04x} x {length}"
                    ),
                }
            }
        }
    }

    /// Two names that differ in one byte are two names, whatever the byte.
    #[test]
    fn names_are_told_apart_by_every_byte() {
        let (one, other) = (checked_entry(b"caf\xe9"), checked_entry(b"caf\xe8"));
        assert_ne!(one, other);
        assert_ne!(checked_entry(b"\x80"), checked_entry(b"\xff"));
        assert_ne!(checked_entry(b"caf\xe9"), checked_entry("caf\u{e9}"));
        assert_eq!(one.as_bytes(), b"caf\xe9");
    }

    /// A link's text is any bytes but none and a NUL; `/`, `.` and bytes
    /// that are not UTF-8 are taken as they are.
    #[test]
    fn a_link_text_is_any_bytes_but_none_and_nul() {
        assert_eq!(LinkText::new(b""), Err(TextRefused::Empty));
        for text in [&b"\0"[..], b"a\0", b"\0b", b"caf\xe9\0"] {
            assert_eq!(LinkText::new(text), Err(TextRefused::Nul), "{text:?}");
        }
        for byte in 1..=u8::MAX {
            let text = [b'/', byte, b'.', byte];
            assert_eq!(LinkText::new(&text).map(|t| t.0), Ok(Box::from(&text[..])));
        }
        for text in [&b"."[..], b"..", b"/", b"../x/y", b"caf\xe9", &[0xe9; 4096]] {
            assert_eq!(checked_text(text).as_bytes(), text);
        }
        assert_ne!(checked_text(b"caf\xe9"), checked_text(b"caf\xe8"));
        assert_ne!(TextRefused::Empty.to_string(), TextRefused::Nul.to_string());
    }

    /// A link's text is written as a name is: one line, whatever it holds.
    #[test]
    fn a_link_text_is_written_on_one_line() {
        let text = checked_text(b"a\nb\x1b[7mc\r\xe9");
        let said = format!("SYMLINK -> {text}");
        assert_eq!(said, r#"SYMLINK -> "a\nb\u{1b}[7mc\r\xe9""#);
        assert_eq!(said.lines().count(), 1);
        assert_eq!(format!("{text:?}"), r#"LinkText("a\nb\u{1b}[7mc\r\xe9")"#);
        let plain = checked_text("some/target");
        assert_eq!(plain.to_string(), format!("{:?}", "some/target"));
    }

    /// A name is written as `{:?}` writes a `str` while it is UTF-8, so a
    /// log line of an ordinary name reads as it did when names were text.
    #[test]
    fn a_utf8_name_is_written_as_its_text_is_debugged() {
        let texts = [
            "plain",
            "caf\u{e9}",
            "a\nb\u{1b}[7mc",
            "quote\"d",
            "back\\slash",
            "it's",
            "tab\there",
            "\u{301}accent first",
            "\u{7f}\u{80}\u{ffff}",
            "\u{1f600}",
        ];
        for text in texts {
            let name = checked_entry(text);
            assert_eq!(name.to_string(), format!("{text:?}"));
            assert_eq!(format!("{name:?}"), format!("EntryName({text:?})"));
        }
    }

    /// What is not UTF-8 is written `\xNN`, byte by byte, between what is;
    /// nothing a client sends reaches a log line as it is.
    #[test]
    fn a_name_that_is_not_utf8_is_written_byte_by_byte() {
        let written: [(&[u8], &str); 7] = [
            (b"caf\xe9", r#""caf\xe9""#),
            (b"\xff", r#""\xff""#),
            (b"\x80", r#""\x80""#),
            (b"\x83e\x83X\x83g", r#""\x83e\x83X\x83g""#),
            (b"\xe9\n\x1b\"", r#""\xe9\n\u{1b}\"""#),
            (b"\xc3", r#""\xc3""#),
            (b"\xc3\xa9\xc3", "\"\u{e9}\\xc3\""),
        ];
        for (bytes, wanted) in written {
            assert_eq!(Escaped(bytes).to_string(), wanted);
            assert_eq!(checked_entry(bytes).to_string(), wanted);
        }
        for byte in 0..=u8::MAX {
            let said = Escaped(&[b'a', byte, b'"', b'\n', b'\r', 0x1b]).to_string();
            let inside = said.trim_start_matches('"').trim_end_matches('"');
            assert!(!inside.contains(['\n', '\r', '\u{1b}']), "{said}");
            assert!(
                !inside.replace("\\\\", "").replace("\\\"", "").contains('"'),
                "{said}"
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
