// The AppArmor profile the server runs under, and the one LINK it refuses
//
// A file the server opens by its kernel handle while the host's dentry
// cache does not have it is a dentry with no path to the root
// (`exportfs_decode_fh_raw` reconnects directories only, fs/exportfs/
// expfs.c v6.8; `d_obtain_alias` makes it IS_ROOT, fs/dcache.c). Under a
// profile with `attach_disconnected` AppArmor names it "/"
// (security/apparmor/path.c, `d_namespace_path`), and the link pair the
// rule `file,` compiles to takes no target that is "/" (apparmor parser
// 4.0.1, parser_regex.c: targets `/[^/].*`): the link is refused with
// EACCES, "target restricted" (security/apparmor/file.c,
// `profile_path_link`). The default profiles of Docker (`docker-default`,
// moby/profiles/apparmor v0.1.0), containerd (`cri-containerd.apparmor.d`,
// contrib/apparmor/template.go v2.3.4), CRI-O (`crio-default`) and Podman
// (`containers-default-<version>`, both from containers/common
// pkg/apparmor, v0.64.1) all have `attach_disconnected` and `file,`, and
// nothing more for links: so does every container run under one of them.
// The other calls the server makes by handle pass there (READ, WRITE,
// SETATTR): only LINK names the object itself as a path's target. The
// repository ships a profile that is the runtime's default and the one
// rule more (deploy/apparmor/arcticwolf, docs/container.md, "Running in a
// container").
//
// So: at startup, once per process and only for exports whose handles are
// the kernel's, the server says what it runs under (`check_once`); and a
// LINK refused for this cause says so, once at WARN, after that at DEBUG
// (`explain_refused_link`). Neither changes what the server does.
//
// Where the label is read. `/proc/self/attr/apparmor/current` is
// AppArmor's own, from Linux 5.8 (fs/proc/base.c: the `apparmor`
// directory, absent in v5.7) wherever AppArmor is built in; it answers
// EINVAL where AppArmor is built but not active (security/security.c v6.8,
// `security_getprocattr`: no hook of that LSM, `LSM_RET_DEFAULT`).
// `/proc/self/attr/current` is the first major LSM's: AppArmor's before
// 5.8 where it is the one, but SELinux's context
// (`system_u:system_r:container_t:s0:c1,c2`) on an SELinux host, or a
// Smack label. So the second is read only where the first does not
// exist, and whatever it says is taken as AppArmor's only in AppArmor's
// form (`confinement_of`): `unconfined`, or a name followed by a mode in
// parentheses, which neither an SELinux context nor a Smack label (no
// spaces) can be.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::{debug, info, warn};

use super::Pinned;
use super::proc_fd;

/// Where an operator reads what to do.
const THE_FIX: &str = "Run the server under the AppArmor profile shipped in \
     deploy/apparmor/arcticwolf, which allows such links (docs/container.md, \"Running in a \
     container\").";

/// What the process's AppArmor label says of it.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::fsal::local) enum Confinement {
    /// Unconfined, in complain or user mode, no AppArmor, or a label that
    /// is not AppArmor's: nothing to say.
    Free,
    /// A container runtime's default profile, enforcing: LINK of a file
    /// held by its handle alone is refused once the host's cache is cold.
    RuntimeDefault(String),
    /// Another profile, enforcing (the shipped one among them): its rules
    /// cannot be read from inside the container.
    Other(String),
}

/// Whether `name` is the default profile of a container runtime, all of
/// which have `attach_disconnected` and `file,` (see the head of this
/// file).
fn is_runtime_default(name: &str) -> bool {
    matches!(
        name,
        "docker-default" | "cri-containerd.apparmor.d" | "crio-default"
    ) || name.starts_with("containers-default-")
}

/// What the label `label` (as `/proc/self/attr/apparmor/current` or
/// `/proc/self/attr/current` reads) says. AppArmor writes the label and
/// one mode for all of it, then a newline (security/apparmor/procattr.c
/// v6.8, `aa_getprocattr`; label.c, `aa_label_snxprint` and
/// `label_modename`): `unconfined`, `name (enforce)`, a stack
/// `a//&b (enforce)`, `(mixed)` where its profiles' modes differ. A
/// profile of another namespace reads `:ns:name`. Modes: enforce,
/// complain, kill, unconfined, user (policy.c, `aa_profile_mode_names`),
/// mixed, and `-`. Enforce and kill refuse; mixed may (one of the stack
/// does); the others refuse nothing.
pub(in crate::fsal::local) fn confinement_of(label: &str) -> Confinement {
    let label = label.trim_end_matches(['\n', '\0']);
    let Some((names, mode)) = label
        .strip_suffix(')')
        .and_then(|rest| rest.rsplit_once(" ("))
    else {
        return Confinement::Free;
    };
    if names.is_empty() || !matches!(mode, "enforce" | "kill" | "mixed") {
        return Confinement::Free;
    }
    let profiles: Vec<&str> = names.split("//&").map(without_namespace).collect();
    match profiles.iter().find(|name| is_runtime_default(name)) {
        Some(name) => Confinement::RuntimeDefault((*name).to_string()),
        None => Confinement::Other(names.to_string()),
    }
}

/// The name of a profile without its namespace (`:ns:name`, `:ns://name`).
fn without_namespace(name: &str) -> &str {
    match name.strip_prefix(':').and_then(|rest| rest.split_once(':')) {
        Some((_, name)) => name.trim_start_matches('/'),
        None => name,
    }
}

/// AppArmor's own attribute, from Linux 5.8.
const APPARMOR_CURRENT: &str = "/proc/self/attr/apparmor/current";
/// The first major LSM's attribute.
const CURRENT: &str = "/proc/self/attr/current";

/// The process's label, as `read` reads the attribute AppArmor has (see
/// the head of this file): the second only where the first does not
/// exist. `None` where neither can be read, AppArmor's own refusing
/// (EINVAL: built but not active).
fn label(read: impl Fn(&str) -> io::Result<String>) -> Option<String> {
    match read(APPARMOR_CURRENT) {
        Ok(label) => Some(label),
        Err(error) if error.kind() == io::ErrorKind::NotFound => read(CURRENT).ok(),
        Err(_) => None,
    }
}

/// What the startup check says of `confinement`, and whether at WARN
/// (else INFO); `None` for nothing.
pub(in crate::fsal::local) fn said_at_startup(confinement: &Confinement) -> Option<(bool, String)> {
    match confinement {
        Confinement::Free => None,
        Confinement::RuntimeDefault(name) => Some((
            true,
            format!(
                "The server runs under the AppArmor profile {name}, a container runtime's \
                 default, in enforce mode. It refuses a hard link (LINK) of a file the server \
                 holds by its kernel handle once the host has dropped the file from its dentry \
                 cache: the client gets EACCES. {THE_FIX}"
            ),
        )),
        Confinement::Other(name) => Some((
            false,
            format!("The server runs under the AppArmor profile {name}, in enforce mode."),
        )),
    }
}

/// Say, once per process, what AppArmor profile the server runs under,
/// where it is one that refuses or may refuse (`said_at_startup`). Called
/// when an export whose handles are the kernel's is built, after tracing
/// is up (`startup::exports`, after `main` has initialised it).
pub(in crate::fsal::local) fn check_once() {
    static CHECKED: Once = Once::new();
    CHECKED.call_once(|| {
        let confinement = label(|path| std::fs::read_to_string(path))
            .map_or(Confinement::Free, |label| confinement_of(&label));
        match said_at_startup(&confinement) {
            Some((true, said)) => warn!("{said}"),
            Some((false, said)) => info!("{said}"),
            None => {}
        }
    });
}

/// Whether a link that failed with `error`, of an object whose
/// `/proc/self/fd` entry reads `name`, was refused for the cause above:
/// EACCES, and an object whose path reads "/". LINK never links a
/// directory (its object is held as `Requires::NotDirectory`), and a file
/// that is connected reads its path from the root of the process (fs/
/// d_path.c v6.8, `d_path`): only one with no path reads "/" (the
/// investigation of issue #73 read it so on 6.8 and 7.0).
pub(in crate::fsal::local) fn refused_as_disconnected(
    error: &io::Error,
    name: Option<&Path>,
) -> bool {
    error.raw_os_error() == Some(libc::EACCES) && name == Some(Path::new("/"))
}

/// What is said of a link that failed with `error`, if it was refused for
/// the cause above; `None` for any other failure. `name_of` reads what the
/// object's `/proc/self/fd` entry says, asked only for an EACCES;
/// `object` names the object, asked only once the cause is proven.
fn explanation(
    error: &io::Error,
    name_of: impl FnOnce() -> Option<PathBuf>,
    object: impl FnOnce() -> String,
) -> Option<String> {
    if error.raw_os_error() != Some(libc::EACCES) {
        return None;
    }
    let name = name_of();
    if !refused_as_disconnected(error, name.as_deref()) {
        return None;
    }
    let object = object();
    Some(format!(
        "LINK of {object} refused with EACCES by AppArmor: the server holds the file by its \
         kernel handle, the host's dentry cache had no path for it, so AppArmor names it \"/\", \
         and the profile the server runs under allows no link to \"/\". The client gets \
         EACCES. {THE_FIX}"
    ))
}

/// Whether this process has said, at WARN, that a LINK was refused for
/// the cause above.
static LINK_REFUSAL_SAID: AtomicBool = AtomicBool::new(false);

/// After the link of `held` failed with `error`: log what [`explanation`]
/// says of it, if anything (WARN the first time in this process, DEBUG
/// after). Reads `held`'s name only for an EACCES, after the failure.
pub(in crate::fsal::local) fn explain_refused_link(error: &io::Error, held: &Pinned) {
    let Some(said) = explanation(error, || proc_fd::name(held).ok(), || held.id().to_string())
    else {
        return;
    };
    if LINK_REFUSAL_SAID.swap(true, Ordering::Relaxed) {
        debug!("{said}");
    } else {
        warn!("{said}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default(name: &str) -> Confinement {
        Confinement::RuntimeDefault(name.to_string())
    }

    fn other(name: &str) -> Confinement {
        Confinement::Other(name.to_string())
    }

    #[test]
    fn the_runtimes_defaults_in_enforce_mode_are_named() {
        for name in [
            "docker-default",
            "cri-containerd.apparmor.d",
            "crio-default",
            "containers-default-0.64.1",
        ] {
            assert_eq!(
                confinement_of(&format!("{name} (enforce)\n")),
                default(name),
                "{name}"
            );
        }
        // Kill mode refuses as enforce does; a mixed stack may.
        assert_eq!(
            confinement_of("docker-default (kill)\n"),
            default("docker-default")
        );
        assert_eq!(
            confinement_of("docker-default//&other (mixed)\n"),
            default("docker-default")
        );
        assert_eq!(
            confinement_of(":k3s:cri-containerd.apparmor.d (enforce)\n"),
            default("cri-containerd.apparmor.d")
        );
    }

    #[test]
    fn another_profile_in_enforce_mode_is_named_as_another() {
        assert_eq!(
            confinement_of("arcticwolf (enforce)\n"),
            other("arcticwolf")
        );
        assert_eq!(confinement_of("arcticwolf (enforce)"), other("arcticwolf"));
        // Not a runtime's default: only a prefix of its name.
        assert_eq!(
            confinement_of("docker-default-ish (enforce)\n"),
            other("docker-default-ish")
        );
        assert_eq!(confinement_of("a//&b (enforce)\n"), other("a//&b"));
    }

    #[test]
    fn unconfined_complain_and_no_apparmor_say_nothing() {
        for label in [
            "unconfined\n",
            "unconfined",
            "docker-default (complain)\n",
            "docker-default (unconfined)\n",
            "docker-default (user)\n",
            "docker-default (-)\n",
            "arcticwolf (complain)\n",
            "",
            "\n",
            " (enforce)\n",
        ] {
            assert_eq!(confinement_of(label), Confinement::Free, "{label:?}");
        }
    }

    #[test]
    fn an_selinux_context_or_a_smack_label_is_no_profile() {
        for label in [
            "system_u:system_r:container_t:s0:c123,c456\0",
            "system_u:system_r:container_t:s0:c123,c456",
            "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\n",
            "_\0",
            "docker-default\n",
        ] {
            assert_eq!(confinement_of(label), Confinement::Free, "{label:?}");
        }
    }

    #[test]
    fn startup_warns_of_a_default_informs_of_another_and_says_nothing_else() {
        let (warned, said) = said_at_startup(&default("docker-default")).unwrap();
        assert!(warned);
        assert!(said.contains("docker-default"), "{said}");
        assert!(said.contains("deploy/apparmor/arcticwolf"), "{said}");
        let (warned, said) = said_at_startup(&other("arcticwolf")).unwrap();
        assert!(!warned);
        assert!(said.contains("arcticwolf"), "{said}");
        assert_eq!(said_at_startup(&Confinement::Free), None);
    }

    #[test]
    fn a_link_refused_for_a_file_with_no_path_is_this_cause_and_nothing_else_is() {
        let eacces = io::Error::from_raw_os_error(libc::EACCES);
        let eperm = io::Error::from_raw_os_error(libc::EPERM);
        let root = Path::new("/");
        assert!(refused_as_disconnected(&eacces, Some(root)));
        assert!(!refused_as_disconnected(&eacces, Some(Path::new("/x/f"))));
        assert!(!refused_as_disconnected(&eacces, None));
        assert!(!refused_as_disconnected(&eperm, Some(root)));
    }

    #[test]
    fn the_label_is_apparmors_own_attribute_and_the_first_lsms_only_where_that_is_absent() {
        let errno = |code| Err(io::Error::from_raw_os_error(code));
        // AppArmor's own, where it is there.
        let read = |path: &str| match path {
            APPARMOR_CURRENT => Ok("docker-default (enforce)\n".to_string()),
            _ => Ok("system_u:system_r:container_t:s0\0".to_string()),
        };
        assert_eq!(label(read).as_deref(), Some("docker-default (enforce)\n"));
        // Before 5.8, or AppArmor not built: the first LSM's.
        let read = |path: &str| match path {
            APPARMOR_CURRENT => errno(libc::ENOENT),
            _ => Ok("unconfined\n".to_string()),
        };
        assert_eq!(label(read).as_deref(), Some("unconfined\n"));
        // Built but not active (an SELinux host): nothing, and the SELinux
        // context in the other is never read.
        let read = |path: &str| match path {
            APPARMOR_CURRENT => errno(libc::EINVAL),
            _ => Ok("system_u:system_r:container_t:s0\0".to_string()),
        };
        assert_eq!(label(read), None);
        let read = |_: &str| errno(libc::ENOENT);
        assert_eq!(label(read), None);
    }

    #[test]
    fn only_a_link_refused_for_a_file_with_no_path_is_explained() {
        let eacces = io::Error::from_raw_os_error(libc::EACCES);
        let eperm = io::Error::from_raw_os_error(libc::EPERM);
        let asked = std::cell::Cell::new(0);
        let root = || {
            asked.set(asked.get() + 1);
            Some(PathBuf::from("/"))
        };
        let object = || "object 1:2".to_string();
        let never = || -> String { panic!("the object is named only once the cause is proven") };
        assert_eq!(explanation(&eperm, root, never), None);
        assert_eq!(asked.get(), 0);
        let said = explanation(&eacces, root, object).unwrap();
        assert_eq!(asked.get(), 1);
        assert!(said.contains("object 1:2"), "{said}");
        assert!(said.contains("deploy/apparmor/arcticwolf"), "{said}");
        let elsewhere = || Some(PathBuf::from("/x/f"));
        assert_eq!(explanation(&eacces, elsewhere, never), None);
        assert_eq!(explanation(&eacces, || None, never), None);
    }

    #[test]
    fn a_file_held_reads_its_path() {
        let tree = tempfile::TempDir::new().unwrap();
        let path = tree.path().join("f");
        std::fs::write(&path, b"").unwrap();
        let held = Pinned::open_for_test(&path, crate::fsal::Requires::Any).unwrap();
        assert_eq!(proc_fd::name(&held).unwrap(), path.canonicalize().unwrap());
    }
}
