//! The exports the server starts with, and what it says of them.
//!
//! What `main` does with the configuration's handle key file and its
//! `[[exports]]`, here in the library where tests see it: the key read,
//! every export built with it, and the lines the startup banner prints
//! about them.

use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

use anyhow::{Context, Result};

use crate::config::{BackendConfig, Config};
use crate::fsal::{ExportRegistry, MultiExportFilesystem};

/// The exports a server starts with, and the banner's lines about them.
pub struct Exports {
    pub filesystem: Arc<MultiExportFilesystem>,
    /// What to print, one line each, before the server binds its ports.
    pub said: Vec<String>,
    /// Warnings, one line each, for where the other startup warnings go
    /// (standard error).
    pub warnings: Vec<String>,
}

/// The exports of `config`, their handles signed with the key read from
/// its key file, and what to say of them. Fails, in plain words, when the
/// key file is missing, unreadable or too short, or when an export cannot
/// be served.
pub fn exports(config: &Config) -> Result<Exports> {
    let key = config.server.handle_key()?;
    let path = config.server.handle_key_path();
    let mut said = vec![format!(
        "  File handles: signed (hmac-sha256), key file {}, each bound to its export's \
         filesystem identity (shown with the export)",
        path.display()
    )];
    let server = nix::unistd::geteuid().as_raw();
    let mut warnings = std::fs::metadata(&path)
        .map(|meta| key_file_warnings(&path, meta.mode(), meta.uid(), server))
        .unwrap_or_default();
    let filesystem = Arc::new(MultiExportFilesystem::build_from_config(
        &config.exports,
        key,
    )?);
    for export in filesystem.list_exports() {
        // Backend type/path live in `config.exports` (the FSAL view via
        // `ExportInfo` is intentionally backend-agnostic). Cross-reference
        // by uid so the banner stays accurate as we add backends.
        let source = config
            .exports
            .iter()
            .find(|e| e.uid == export.uid)
            .with_context(|| format!("export uid {} has no config entry", export.uid))?;
        let (backend_path, handles) = match &source.backend {
            BackendConfig::Local { path, handles } => {
                (path.display().to_string(), handles.as_str())
            }
        };
        let volume = filesystem.volume_of(export.uid).unwrap_or_default();
        if let Some(warning) = filesystem.volume_warning_of(export.uid) {
            warnings.push(format!("Warning: export {}: {warning}", export.name));
        }
        said.push(format!(
            "  Export: {} (uid {}, {}, squash={}, anon={}:{}, backend={}, path={}, handles={}, \
             filesystem {volume})",
            export.name,
            export.uid,
            if export.read_only { "ro" } else { "rw" },
            export.squash.as_str(),
            export.anonuid,
            export.anongid,
            source.backend.name(),
            backend_path,
            handles,
        ));
    }
    Ok(Exports {
        filesystem,
        said,
        warnings,
    })
}

/// Warnings for the key file at `path`, of `mode` and owned by `owner`,
/// read by a server running as `server`: when anyone but its owner may
/// read or write it, and when its owner is not the server's user.
/// Suspicious, and usable, so the server says so and goes on (a mounted
/// Secret has the mode and owner its manifest gives it).
fn key_file_warnings(path: &std::path::Path, mode: u32, owner: u32, server: u32) -> Vec<String> {
    let mut warnings = Vec::new();
    if mode & 0o066 != 0 {
        warnings.push(format!(
            "Warning: the handle key file {} can be read or written by group or others \
             (mode {:03o}); anyone who reads it can sign a handle for any object on an \
             export's filesystem, and anyone who writes it can change the key. Make it \
             readable by the server alone (chmod 0400)",
            path.display(),
            mode & 0o777
        ));
    }
    if owner != server {
        warnings.push(format!(
            "Warning: the handle key file {} is owned by uid {owner}, not by uid {server} \
             the server runs as; whoever owns it can change the key. Give it to the \
             server's user",
            path.display()
        ));
    }
    warnings
}

/// Clear the process umask: the daemon runs with none, from the first
/// thing `main` does to its exit. This is the one place the umask is
/// set (`tests/test_architecture.rs` holds it so): it is process-global,
/// and a change made while requests are served cuts the modes of
/// whatever any thread is creating meanwhile.
///
/// Basis. RFC 1813 makes the mode of a new object the client's to give:
/// `sattr3` holds "the file attributes that can be set from the client"
/// (section 2.6), and CREATE, MKDIR, SYMLINK and MKNOD each take
/// a `sattr3` of "initial attributes" (sections 3.3.8 to 3.3.11); the
/// client has applied its own umask before it sends one. The RFC says
/// nothing of a server-side umask, so Linux nfsd decides: each nfsd
/// thread unshares its `fs_struct` from init and sets
/// `current->fs->umask = 0`, "to create files with the umask as defined
/// by the client instead of init's umask" (fs/nfsd/nfssvc.c, `nfsd()`,
/// line 937 in Linux master as of 2026-12).
///
/// What depends on it: the local backend makes each object with the mode
/// the client asked for, in the creating call, as nfsd does
/// (`fsal::local::handles::calls`, "The mode of a new object"), and the
/// audit log is made with its mode the same way; with a umask, both would
/// be cut. The admin socket does not depend on it (`admin::server::
/// bind_admin_socket`).
#[expect(
    clippy::disallowed_methods,
    reason = "the one place the umask is set: at startup, before anything is created or served"
)]
pub fn clear_umask() {
    rustix::process::umask(rustix::fs::Mode::empty());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ExportConfig, Handles, ServerConfig};
    use crate::test_volumes::volume_test;
    use std::path::Path;
    use tempfile::TempDir;

    fn config(export: &Path, server: ServerConfig) -> Config {
        Config {
            server,
            exports: vec![ExportConfig {
                name: "/data".to_string(),
                uid: 1,
                read_only: true,
                squash: Default::default(),
                anonuid: 65534,
                anongid: 65534,
                backend: BackendConfig::Local {
                    path: export.to_path_buf(),
                    handles: Handles::Kernel,
                },
            }],
            ..Config::default()
        }
    }

    /// The key file in effect is named (never anything of the key), and
    /// the export line names its handles; a key file that group or others
    /// can read is warned about (a warning of its own, for standard
    /// error), and still used.
    #[test]
    fn the_key_file_is_named_and_warned_about_when_others_can_read_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, b"SECRET-KEY-BYTES-SECRET-KEY-BYTES").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        let server = ServerConfig {
            handle_key_file: Some(key.clone()),
            ..ServerConfig::default()
        };
        let started = exports(&config(dir.path(), server.clone())).unwrap();
        let said = started.said.join("\n");
        assert_eq!(
            started.said[0],
            format!(
                "  File handles: signed (hmac-sha256), key file {}, each bound to its \
                 export's filesystem identity (shown with the export)",
                key.display()
            )
        );
        assert_eq!(started.said.len(), 2, "{said}");
        assert!(started.warnings.is_empty(), "{:?}", started.warnings);
        assert!(!said.contains("SECRET"), "{said}");
        // The identity the export got, as its filesystem gives it: on a
        // tmpfs, its `f_fsid`, with the UUID it folds where this kernel
        // gives that whole.
        let volume = started.filesystem.volume_of(1).unwrap();
        assert_eq!(volume, crate::test_volumes::tmpfs_shown(dir.path()));
        let fsid = rustix::fs::statvfs(dir.path()).unwrap().f_fsid;
        assert!(volume.starts_with(&format!("{fsid:016x} (statvfs f_fsid")));
        assert_eq!(started.filesystem.volume_of(2), None);
        assert_eq!(
            started.said[1],
            format!(
                "  Export: /data (uid 1, ro, squash=root, anon=65534:65534, backend=local, \
                 path={}, handles=kernel, filesystem {volume})",
                dir.path().display()
            )
        );
        assert_eq!(started.filesystem.list_exports().len(), 1);

        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let started = exports(&config(dir.path(), server)).unwrap();
        assert_eq!(started.said.len(), 2);
        assert_eq!(started.warnings.len(), 1, "{:?}", started.warnings);
        assert!(
            started.warnings[0].contains("mode 644"),
            "{:?}",
            started.warnings
        );
    }

    volume_test! {
    /// A btrfs export whose identity cannot be checked to be the volume's
    /// own (no `/sys/fs/btrfs` to read, as in a container without sysfs)
    /// is served, said so on its export line, and warned about once, where
    /// the other startup warnings go.
    fn a_btrfs_export_not_checked_for_a_temporary_identity_is_warned_about() {
        use crate::test_volumes::Volume;
        use std::os::unix::fs::PermissionsExt;
        let base = TempDir::with_prefix("loop-volume-").unwrap();
        let volume = Volume::make("btrfs", base.path(), "btrfs");
        let uuid = volume.blkid();
        // An empty directory where btrfs's sysfs was, in this namespace.
        let masked = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "none", "/sys/fs/btrfs"])
            .status()
            .unwrap();
        assert!(masked.success());
        let key = base.path().join("key");
        std::fs::write(&key, [7u8; 32]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        let server = ServerConfig {
            handle_key_file: Some(key),
            ..ServerConfig::default()
        };
        let started = exports(&config(&volume.at, server)).unwrap();
        assert_eq!(started.warnings.len(), 1, "{:?}", started.warnings);
        assert!(
            started.warnings[0].starts_with(&format!(
                "Warning: export /data: btrfs could not be asked whether the identity {uuid} \
                 is the volume's own"
            )),
            "{:?}",
            started.warnings
        );
        assert!(
            started.said[1].ends_with(&format!(
                "filesystem {uuid} (BTRFS_IOC_FS_INFO; not checked for a temporary identity, \
                 sysfs unread: compare with blkid))"
            )),
            "{}",
            started.said[1]
        );
    }
    }

    /// What is warned about: any read or write bit of group or others, and
    /// an owner other than the server's user.
    #[test]
    fn a_key_file_others_can_read_write_or_own_is_warned_about() {
        let path = Path::new("/k");
        for mode in [0o400, 0o600, 0o700, 0o100400] {
            assert!(key_file_warnings(path, mode, 0, 0).is_empty(), "{mode:o}");
        }
        for mode in [0o440, 0o404, 0o420, 0o402, 0o622, 0o644, 0o666, 0o100604] {
            let warned = key_file_warnings(path, mode, 0, 0);
            assert_eq!(warned.len(), 1, "{mode:o}");
            assert!(warned[0].contains("read or written by group or others"));
        }
        let warned = key_file_warnings(path, 0o400, 1000, 0);
        assert_eq!(warned.len(), 1);
        assert!(
            warned[0].contains("owned by uid 1000, not by uid 0"),
            "{warned:?}"
        );
        assert_eq!(key_file_warnings(path, 0o644, 1000, 0).len(), 2);
    }

    /// A missing key refuses to start, saying so.
    #[test]
    fn a_missing_key_refuses_to_start() {
        let dir = TempDir::new().unwrap();
        let server = ServerConfig {
            handle_key_file: Some(dir.path().join("missing")),
            ..ServerConfig::default()
        };
        let error = exports(&config(dir.path(), server)).err().unwrap();
        assert!(
            format!("{error:#}").contains("there is no such file"),
            "{error:#}"
        );
    }

    /// Started under a restrictive umask, the daemon runs with none once
    /// `clear_umask` has run: in a child started under 077, which
    /// `test_children::under_umasks` made sure of before it cleared it as
    /// `main` does; never in this process.
    #[test]
    fn the_daemon_runs_with_no_umask() {
        let test = "startup::tests::the_daemon_runs_with_no_umask";
        let Some(mask) = crate::test_children::under_umasks(test, &["077"]) else {
            return;
        };
        assert_eq!(mask, 0o077);
        assert_eq!(crate::test_children::umask_of_this_process(), 0);
    }
}
