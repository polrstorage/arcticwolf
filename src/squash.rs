//! The caller a request acts as inside an export: its RPC credential as
//! the export's squash policy leaves it. Every front end that asks the
//! FSAL's gate (`crate::fsal::access::Gate`) for a permission asks it
//! for this identity: NFSv3 (`crate::nfs::access_check`), NLM's lock
//! calls (`crate::nlm`), and NFSv4 to come. Here, and not in either,
//! so that neither front end imports the other.

use crate::fsal::access::Identity;
use crate::fsal::{ExportRegistry, FileHandle};
use crate::rpc::auth::Credentials;

/// The identity `cred` acts as inside the export that owns `handle`.
///
/// `AUTH_NONE` is always the export's anonymous identity. For `AUTH_SYS`,
/// `squash = "all"` maps everyone, `"root"` maps uid 0 / gid 0 (including
/// a 0 in the supplementary groups) to `anonuid` / `anongid`, and `"none"`
/// trusts the credential as sent.
///
/// Whatever the policy, a uid or gid of `0xFFFFFFFF` is no id ([`NO_ID`])
/// and acts as the anonymous one, and such a supplementary group is no
/// group: so no identity this gives has one, an export's `anonuid` and
/// `anongid` being of a type that cannot hold it
/// (`crate::config::AnonId`). That is nfsd's rule: "-1 uid or
/// gid is later mapped to the (export-specific) anonymous id by
/// nfsd_setuser. Supplementary gid's will be left alone"
/// (net/sunrpc/svcauth_unix.c, `svcauth_unix_accept`; fs/nfsd/auth.c,
/// `nfsd_setuser`), where a group left alone is one no object has.
pub fn identity_for(
    registry: &dyn ExportRegistry,
    handle: &FileHandle,
    cred: &Credentials,
) -> Identity {
    use crate::config::Squash;

    let policy = registry.squash_policy(handle);
    let (anonuid, anongid) = (policy.anonuid.get(), policy.anongid.get());
    let anonymous = || Identity::new(anonuid, anongid, []);
    let (uid, gid, gids) = match cred {
        Credentials::Anonymous => return anonymous(),
        Credentials::Sys { uid, gid, gids } => (*uid, *gid, gids),
    };
    // The groups are held in place, with no allocation: `fsal::access`
    // holds sixteen, which is all AUTH_SYS sends.
    let or_anonymous = |id: u32, anonymous: u32| if id == NO_ID { anonymous } else { id };
    let sent = gids.iter().copied().filter(|gid| *gid != NO_ID);
    match policy.squash {
        Squash::All => anonymous(),
        Squash::None => Identity::new(or_anonymous(uid, anonuid), or_anonymous(gid, anongid), sent),
        Squash::Root => {
            let map_uid = |id: u32| {
                if id == 0 {
                    anonuid
                } else {
                    or_anonymous(id, anonuid)
                }
            };
            let map_gid = |id: u32| {
                if id == 0 {
                    anongid
                } else {
                    or_anonymous(id, anongid)
                }
            };
            Identity::new(map_uid(uid), map_gid(gid), sent.map(map_gid))
        }
    }
}

/// The id that is none: `-1` as a `uid_t` or `gid_t`, which Linux takes
/// for "leave it as it is" wherever an id is set (`chown(2)`,
/// `setresuid(2)`) and gives no object. A caller that sends it acts as
/// the anonymous id ([`identity_for`]).
pub const NO_ID: u32 = u32::MAX;
