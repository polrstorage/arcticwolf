//! The programs, versions and procedures the server serves, and what a
//! call of any other is answered.
//!
//! RFC 5531 section 9 has four answers for a call the server does not
//! execute, decided before any program's code runs, and this module
//! decides three of them for every program alike (the fourth, a call of
//! an RPC version other than 2, is decided from the call's first words,
//! `protocol::v3::rpc::Header`):
//!
//! - a program not served on the port: PROG_UNAVAIL;
//! - a version of a served program that is not served: PROG_MISMATCH,
//!   with the lowest and highest versions that are;
//! - a procedure of a served version that is not served: PROC_UNAVAIL.
//!
//! nfsd decides them in the same place for every program it serves
//! (net/sunrpc/svc.c, `svc_process_common` and
//! `svc_generic_init_request`). mountd's version range and PROC_UNAVAIL
//! come from nfs-utils' `rpc_dispatch` (support/nfs/rpcdispatch.c:
//! `svcerr_progvers`, `svcerr_noproc`), rpcbind's PROC_UNAVAIL for PMAP
//! from `pmap_service` (src/pmap_svc.c) and its unknown programs and
//! versions from libtirpc's `svc_getreq_common`. What a Linux client does
//! with each (net/sunrpc/clnt.c, `rpc_decode_header`): PROG_UNAVAIL
//! fails the call with EPFNOSUPPORT, PROG_MISMATCH with EPROTONOSUPPORT,
//! PROC_UNAVAIL with EOPNOTSUPP. `mount.nfs` with no `vers=` starts at
//! NFSv4 and steps down to v3 on EPROTONOSUPPORT, EINVAL, EACCES, ENOENT
//! or EPERM, not on EPFNOSUPPORT (nfs-utils utils/mount/stropts.c,
//! `nfs_autonegotiate`): PROG_UNAVAIL made it give up.
//!
//! [`PROGRAMS`] is the one table these answers come from. A call that
//! passes gets a [`Procedure`], one variant per program and version, each
//! carrying that version's own procedure type, and the server hands it to
//! the program's dispatcher, which matches on it with no catch-all arm: a
//! dispatcher cannot answer a procedure it does not serve, nor leave one
//! of its own unanswered. NFSv4 is one more line in [`PROGRAMS`] (version
//! 4 of program 100003, whose procedures are NULL and COMPOUND), one more
//! variant of [`Procedure`], and its dispatcher.
//!
//! What is served over UDP (`super::datagram`, on a server with locks on)
//! is a table of its own, [`DATAGRAM_PROGRAMS`], read the same way: no
//! program is served there for being served over TCP.

use std::fmt;

/// Declares the procedure type of a program version and the list of all
/// its procedures from one list of `Variant = number`, so that no
/// procedure can be left out of what `from_number` finds and the tests go
/// through. The dispatcher matches on the type with no catch-all arm.
macro_rules! procedure_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident { $($variant:ident = $number:expr),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        $vis enum $name {
            $($variant = $number as isize),+
        }

        impl $name {
            /// Every procedure, in the order declared.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The procedure numbered `number`, if it is one served.
            pub fn from_number(number: u32) -> Option<Self> {
                Self::ALL.iter().copied().find(|p| *p as u32 == number)
            }
        }
    };
}
pub(crate) use procedure_enum;

use crate::protocol::v3::nsm::{SM_PROGRAM, SM_VERSION};
use crate::protocol::v3::rpc::{RPC_VERSION_SERVED, mismatch_info, msg_type, reply_data};

/// A procedure the server serves, of the program and version it was
/// called with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Procedure {
    Portmap2(crate::portmap::Procedure),
    Mount3(crate::mount::Procedure),
    Nfs3(crate::nfs::Procedure),
    Nlm4(crate::nlm::Procedure),
}

/// A procedure the server serves over UDP (`super::datagram`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramProcedure {
    Portmap2(crate::portmap::DatagramProcedure),
    Nsm1(crate::nsm::Procedure),
}

/// Why a call is not executed, and what it is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The program is not served on this port.
    ProgUnavail,
    /// The program is, not this version of it: these are, `low` to
    /// `high`.
    ProgMismatch { low: u32, high: u32 },
    /// The program and version are, not this procedure of them.
    ProcUnavail,
}

impl Refusal {
    /// The accepted reply's `reply_data` that says it.
    pub fn reply_data(self) -> reply_data {
        match self {
            Self::ProgUnavail => reply_data::PROG_UNAVAIL,
            Self::ProgMismatch { low, high } => {
                reply_data::PROG_MISMATCH(mismatch_info { low, high })
            }
            Self::ProcUnavail => reply_data::PROC_UNAVAIL,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProgUnavail => write!(f, "PROG_UNAVAIL"),
            Self::ProgMismatch { low, high } => write!(f, "PROG_MISMATCH {low}..{high}"),
            Self::ProcUnavail => write!(f, "PROC_UNAVAIL"),
        }
    }
}

impl std::error::Error for Refusal {}

/// A version of a program, and which of its procedures are served.
///
/// `number` and `procedure` are not tied by type: `procedure` must make
/// the [`Procedure`] (`P`) variant of this very program and version (see
/// [`PROGRAMS`], one function per row), which the tests of each row's
/// numbers hold.
struct Version<P> {
    number: u32,
    procedure: fn(u32) -> Option<P>,
}

/// A program, and the versions of it that are served.
struct Program<P: 'static> {
    number: u32,
    versions: &'static [Version<P>],
}

/// Every program, version and procedure the server serves. A port
/// serves the programs it is given of these (`RpcServer::bind`).
///
/// MOUNT is served at version 3 only, as NFS is: `mount.nfs` for an
/// NFSv3 mount asks for MOUNT v3 alone (nfs-utils utils/mount/network.c,
/// `probe_mnt3_only`), and `showmount` asks for v3 first and steps down
/// only on PROG_MISMATCH (utils/showmount/showmount.c), which v3 never
/// gets. rpcbind versions 3 and 4 are not served: a call of either is
/// answered PROG_MISMATCH 2..2. On it libtirpc's address lookup goes on
/// to the next lower version, as it does on PROG_UNAVAIL, and from v3 to
/// a PMAP v2 GETPORT (libtirpc src/rpcb_clnt.c, `__rpcb_findaddr_timed`;
/// `rpcb_getmaps` goes from 4 to 3 only, and then fails); `rpcinfo`
/// lists the mappings through PMAPPROC_DUMP when told the highest
/// version is 2 (rpcbind src/rpcinfo.c, `rpcbdump`).
///
/// NLM is served at version 4 only, NFSv3's lock manager; versions 1 and
/// 3 (NFSv2's) are answered PROG_MISMATCH 4..4, which no Linux client
/// can be sent (`crate::nlm`, "Versions 1 and 3").
const PROGRAMS: [Program<Procedure>; 4] = [
    Program {
        number: crate::portmap::PORTMAP_PROGRAM,
        versions: &[Version {
            number: crate::portmap::PORTMAP_V2,
            procedure: portmap_v2,
        }],
    },
    Program {
        number: crate::mount::MOUNT_PROGRAM,
        versions: &[Version {
            number: crate::mount::MOUNT_V3,
            procedure: mount_v3,
        }],
    },
    Program {
        number: crate::nfs::NFS_PROGRAM,
        versions: &[Version {
            number: crate::nfs::NFS_V3,
            procedure: nfs_v3,
        }],
    },
    Program {
        number: crate::nlm::NLM_PROGRAM,
        versions: &[Version {
            number: crate::nlm::NLM_V4,
            procedure: nlm_v4,
        }],
    },
];

/// Every program, version and procedure served over UDP: of the
/// portmapper what `sm-notify` asks (nfs-utils 2.6.4 support/nsm/rpc.c,
/// `nsm_xmit_getport`), and NULL. Its DUMP is not served there: the list
/// is longer than the question. And the status monitor, where it then
/// says that its host restarted.
const DATAGRAM_PROGRAMS: [Program<DatagramProcedure>; 2] = [
    Program {
        number: crate::portmap::PORTMAP_PROGRAM,
        versions: &[Version {
            number: crate::portmap::PORTMAP_V2,
            procedure: |number| {
                crate::portmap::DatagramProcedure::from_number(number)
                    .map(DatagramProcedure::Portmap2)
            },
        }],
    },
    Program {
        number: SM_PROGRAM,
        versions: &[Version {
            number: SM_VERSION,
            procedure: |number| {
                crate::nsm::Procedure::from_number(number).map(DatagramProcedure::Nsm1)
            },
        }],
    },
];

fn portmap_v2(number: u32) -> Option<Procedure> {
    crate::portmap::Procedure::from_number(number).map(Procedure::Portmap2)
}

fn mount_v3(number: u32) -> Option<Procedure> {
    crate::mount::Procedure::from_number(number).map(Procedure::Mount3)
}

fn nfs_v3(number: u32) -> Option<Procedure> {
    crate::nfs::Procedure::from_number(number).map(Procedure::Nfs3)
}

fn nlm_v4(number: u32) -> Option<Procedure> {
    crate::nlm::Procedure::from_number(number).map(Procedure::Nlm4)
}

/// The procedure a call of `prog`, `vers`, `proc_` is, on a port that
/// serves the programs `served`; or why it is not executed.
pub fn resolve(served: &[u32], prog: u32, vers: u32, proc_: u32) -> Result<Procedure, Refusal> {
    resolve_in(&PROGRAMS, served, prog, vers, proc_)
}

/// [`resolve`], for a call over UDP.
pub fn resolve_datagram(
    served: &[u32],
    prog: u32,
    vers: u32,
    proc_: u32,
) -> Result<DatagramProcedure, Refusal> {
    resolve_in(&DATAGRAM_PROGRAMS, served, prog, vers, proc_)
}

/// [`resolve`], in the table `programs`.
fn resolve_in<P>(
    programs: &[Program<P>],
    served: &[u32],
    prog: u32,
    vers: u32,
    proc_: u32,
) -> Result<P, Refusal> {
    let program = programs
        .iter()
        .find(|program| program.number == prog && served.contains(&prog))
        .ok_or(Refusal::ProgUnavail)?;
    let Some(version) = program.versions.iter().find(|v| v.number == vers) else {
        // The lowest and highest versions served, as nfsd answers them:
        // a program's whole range (`svc_generic_init_request`:
        // `pg_lovers`, `pg_hivers`), and for NFS the lowest and highest
        // of the versions switched on (fs/nfsd/nfssvc.c,
        // `nfsd_init_request`).
        let numbers = program.versions.iter().map(|v| v.number);
        let (low, high) = (numbers.clone().min(), numbers.max());
        return Err(match (low, high) {
            (Some(low), Some(high)) => Refusal::ProgMismatch { low, high },
            _ => Refusal::ProgUnavail,
        });
    };
    (version.procedure)(proc_).ok_or(Refusal::ProcUnavail)
}

/// The NFSv3 procedure the record `record` calls, told from its call
/// header as the table tells it: a CALL of RPC version 2, of the program
/// and version served as NFSv3. What proves a peer
/// (`connections::shows_access`) and what the reply cache keys
/// (`reply_cache`) are told by this, so that a call of another version
/// (NFSv4's COMPOUND is procedure 1) is neither by its number alone.
pub(crate) fn nfs3_procedure_of(record: &[u8]) -> Option<crate::nfs::Procedure> {
    let word = |at: usize| {
        record
            .get(at..at + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_be_bytes)
    };
    if word(4)? != msg_type::CALL as u32 || word(8)? != RPC_VERSION_SERVED {
        return None;
    }
    match resolve(&[crate::nfs::NFS_PROGRAM], word(12)?, word(16)?, word(20)?) {
        Ok(Procedure::Nfs3(procedure)) => Some(procedure),
        _ => None,
    }
}

/// The NLM version 4 procedure a record calls, told as
/// [`nfs3_procedure_of`] tells an NFSv3 one: by the whole header.
pub(crate) fn nlm4_procedure_of(record: &[u8]) -> Option<crate::nlm::Procedure> {
    let word = |at: usize| {
        record
            .get(at..at + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_be_bytes)
    };
    if word(4)? != msg_type::CALL as u32 || word(8)? != RPC_VERSION_SERVED {
        return None;
    }
    match resolve(&[crate::nlm::NLM_PROGRAM], word(12)?, word(16)?, word(20)?) {
        Ok(Procedure::Nlm4(procedure)) => Some(procedure),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record is an NFSv3 call of a procedure only when every word of
    /// its header says so: the direction, the RPC version, the program
    /// and the version; NFSv4's COMPOUND (version 4, procedure 1) is not
    /// GETATTR.
    #[test]
    fn an_nfs3_call_is_told_by_its_whole_header() {
        let record = |w: &[u32]| -> Vec<u8> { w.iter().flat_map(|w| w.to_be_bytes()).collect() };
        let getattr = Some(crate::nfs::Procedure::Getattr);
        assert_eq!(
            nfs3_procedure_of(&record(&[1, 0, 2, 100003, 3, 1])),
            getattr
        );
        for (what, words) in [
            ("a reply", [1, 1, 2, 100003, 3, 1]),
            ("RPC version 3", [1, 0, 3, 100003, 3, 1]),
            ("MOUNT", [1, 0, 2, 100005, 3, 1]),
            ("NFSv4 COMPOUND", [1, 0, 2, 100003, 4, 1]),
            ("NFSv2", [1, 0, 2, 100003, 2, 1]),
            ("procedure 22", [1, 0, 2, 100003, 3, 22]),
        ] {
            assert_eq!(nfs3_procedure_of(&record(&words)), None, "{what}");
        }
        assert_eq!(nfs3_procedure_of(&record(&[1, 0, 2, 100003, 3])), None);
    }

    const ALL: [u32; 4] = [100000, 100005, 100003, 100021];

    /// The versions served, program by program: what a PROG_MISMATCH
    /// says, and so what a client steps down to.
    #[test]
    fn a_version_not_served_is_told_the_range_that_is() {
        for (prog, vers, low, high) in [
            (100003, 4, 3, 3),
            (100003, 2, 3, 3),
            (100005, 1, 3, 3),
            (100005, 2, 3, 3),
            (100000, 3, 2, 2),
            (100000, 4, 2, 2),
            (100021, 1, 4, 4),
            (100021, 3, 4, 4),
            (100021, 2, 4, 4),
        ] {
            assert_eq!(
                resolve(&ALL, prog, vers, 0),
                Err(Refusal::ProgMismatch { low, high }),
                "{prog} v{vers}"
            );
        }
    }

    /// What a refusal says in the log: its `accept_stat`, and the range
    /// of a PROG_MISMATCH.
    #[test]
    fn a_refusal_says_its_accept_stat() {
        let mismatch = Refusal::ProgMismatch { low: 3, high: 4 };
        assert_eq!(mismatch.to_string(), "PROG_MISMATCH 3..4");
        assert_eq!(Refusal::ProgUnavail.to_string(), "PROG_UNAVAIL");
        assert_eq!(Refusal::ProcUnavail.to_string(), "PROC_UNAVAIL");
    }

    /// A program served at versions 3 and 4 is told 3 to 4, low first,
    /// for a version below, between none, and above; and each version
    /// served finds its procedures.
    #[test]
    fn the_range_is_the_lowest_and_highest_version_served() {
        const TWO: [Program<Procedure>; 1] = [Program {
            number: 400000,
            versions: &[
                Version {
                    number: 4,
                    procedure: nfs_v3,
                },
                Version {
                    number: 3,
                    procedure: mount_v3,
                },
            ],
        }];
        for vers in [0, 2, 5, u32::MAX] {
            assert_eq!(
                resolve_in(&TWO, &[400000], 400000, vers, 0),
                Err(Refusal::ProgMismatch { low: 3, high: 4 }),
                "v{vers}"
            );
        }
        let nfs_null = Procedure::Nfs3(crate::nfs::Procedure::Null);
        assert_eq!(resolve_in(&TWO, &[400000], 400000, 4, 0), Ok(nfs_null));
        let mount_null = Procedure::Mount3(crate::mount::Procedure::Null);
        assert_eq!(resolve_in(&TWO, &[400000], 400000, 3, 0), Ok(mount_null));
    }

    /// What each refusal is on the wire, after the accepted header: its
    /// `accept_stat`, and for PROG_MISMATCH the low version, then the
    /// high one.
    #[test]
    fn a_refusal_is_its_accept_stat_and_range_on_the_wire() {
        use crate::protocol::v3::rpc::RpcMessage;
        let words = |refusal: Refusal| -> Vec<u32> {
            let reply = RpcMessage::create_accepted_reply(9, refusal.reply_data()).unwrap();
            reply
                .chunks_exact(4)
                .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
                .collect()
        };
        let mismatch = Refusal::ProgMismatch { low: 3, high: 4 };
        assert_eq!(words(mismatch), [9, 1, 0, 0, 0, 2, 3, 4]);
        assert_eq!(words(Refusal::ProgUnavail), [9, 1, 0, 0, 0, 1]);
        assert_eq!(words(Refusal::ProcUnavail), [9, 1, 0, 0, 0, 3]);
    }

    /// A program the port does not serve, known or not, is PROG_UNAVAIL:
    /// NSM, NFSACL, NFS on the MOUNT port, and NLM on the NFS port (it
    /// has a listener of its own).
    #[test]
    fn a_program_not_served_on_the_port_is_unavailable() {
        for prog in [100024, 100227, 0, u32::MAX] {
            assert_eq!(resolve(&ALL, prog, 1, 0), Err(Refusal::ProgUnavail));
        }
        assert_eq!(resolve(&[100005], 100003, 3, 0), Err(Refusal::ProgUnavail));
        assert_eq!(resolve(&[100003], 100021, 4, 2), Err(Refusal::ProgUnavail));
    }

    /// The procedures served, version by version; any other is
    /// PROC_UNAVAIL, the largest number there is among them.
    #[test]
    fn procedures_not_served_are_unavailable() {
        let nfs: Vec<u32> = (0..22).collect();
        let nlm: Vec<u32> = (0..16).chain(20..24).collect();
        let rows: [(u32, u32, &[u32], &[u32]); 4] = [
            (100003, 3, &nfs, &[22, 23, u32::MAX]),
            // NLM: NULL to GRANTED_RES and SHARE to FREE_ALL; not the four
            // numbers the RFC leaves out between them.
            (100021, 4, &nlm, &[16, 17, 18, 19, 24, u32::MAX]),
            // MOUNT: all six, NULL to EXPORT.
            (100005, 3, &[0, 1, 2, 3, 4, 5], &[6, u32::MAX]),
            // PORTMAP: NULL to DUMP; not CALLIT (5).
            (100000, 2, &[0, 1, 2, 3, 4], &[5, 6, u32::MAX]),
        ];
        for (prog, vers, served, not_served) in rows {
            for &proc_ in served {
                let resolved = resolve(&ALL, prog, vers, proc_);
                assert!(resolved.is_ok(), "{prog} v{vers} proc {proc_}");
            }
            for &proc_ in not_served {
                assert_eq!(
                    resolve(&ALL, prog, vers, proc_),
                    Err(Refusal::ProcUnavail),
                    "{prog} v{vers} proc {proc_}"
                );
            }
        }
    }
}
