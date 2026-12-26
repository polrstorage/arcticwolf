// MOUNT MNT Procedure Handler
//
// Procedure: 1 (MNT)
// Purpose: Mount a directory and return a file handle

use anyhow::Result;
use bytes::BytesMut;
use tracing::{debug, info, warn};

use crate::clients::Refusal;
use crate::fsal::name::Escaped;
use crate::fsal::{ExportRegistry, Unmountable};
use crate::protocol::v3::mount::{MNT3ERR_ACCES, MNT3ERR_NOENT, MountMessage};
use crate::protocol::v3::rpc::{RpcMessage, rpc_call_msg};
use crate::rpc::peer::Peer;

/// Handle MOUNT MNT procedure.
///
/// Resolves the client-supplied dirpath against the export registry, as
/// `peer` may mount it (`ExportRegistry::mount`). Returns the export's
/// root file handle; MNT3ERR_ACCES when the export does not list the
/// caller or does not take its port, as mountd answers both
/// (`get_rootfh`, nfs-utils utils/mountd/mountd.c: `auth_authenticate`
/// gave no export); MNT3ERR_NOENT when no export has the name.
///
/// For a path under no export, mountd answers MNT3ERR_ACCES
/// (`auth_authenticate`, support/export/auth.c, finds no export at the
/// path or any parent of it, and `get_rootfh` answers ACCES); NOENT is
/// kept here because EXPORT lists every name to every caller anyway, and
/// it tells an operator with a typo in the path from one missing in the
/// list.
///
/// A directory below an export, mountd mounts: `auth_authenticate` takes
/// the longest exported parent of the path, and `get_rootfh` opens the
/// rest below it and answers its handle (ACCES across a filesystem
/// without `crossmnt`). Here it is refused MNT3ERR_NOENT, as a name no
/// export has, and the line logged names the export it lies under
/// ([`not_exported`]); RFC 1813 section 5.2.1 lists NOENT and says no
/// more of a path below an export.
///
/// Every MNT is logged with the caller's address and the path, escaped
/// (what a client sends is any bytes): a refusal at warn, as mountd logs
/// "refused mount request from ...".
///
/// Arguments: dirpath (bytes, an `opaque` in xdr/v3/mount.x)
/// Returns: mountres3 (file handle + auth flavors on success, or status only)
pub async fn handle(
    call: &rpc_call_msg,
    args_data: &[u8],
    registry: &dyn ExportRegistry,
    peer: Peer,
) -> Result<BytesMut> {
    debug!(
        "MOUNT MNT: xid={}, prog={}, vers={}, proc={}",
        call.xid, call.prog, call.vers, call.proc_
    );

    let sent = MountMessage::deserialize_dirpath(args_data)?;
    let dirpath = Escaped(&sent);

    let rpc_reply = RpcMessage::create_null_reply(call.xid);
    let rpc_header = RpcMessage::serialize_reply(&rpc_reply)?;

    // The path is the bytes the client sent. An export's name is text,
    // from the configuration (a TOML string, UTF-8), so a path that is
    // not UTF-8 names no export, and is answered as any other name no
    // export has. (mountd answers it MNT3ERR_ACCES, as it answers every
    // MNT it refuses; NOENT is kept here as above.)
    let mounted = match std::str::from_utf8(&sent) {
        Ok(path) => registry.mount(path),
        Err(_) => Err(Unmountable::NotExported),
    };
    let mount_body = match mounted {
        Ok(handle) => {
            info!("MNT of {dirpath} from {peer}");
            let mount_res = MountMessage::create_mount_ok(handle);
            MountMessage::serialize_mountres3(&mount_res)?
        }
        Err(Unmountable::NotExported) => {
            let why = match std::str::from_utf8(&sent) {
                Ok(path) => not_exported(path, registry),
                Err(_) => NO_EXPORT.to_string(),
            };
            warn!("MNT of {dirpath} from {peer} refused: {why}");
            MountMessage::serialize_mount_status(MNT3ERR_NOENT)
        }
        Err(Unmountable::Refused(refusal)) => {
            let why = match refusal {
                Refusal::NotListed => "the export does not list the host",
                Refusal::PortNotReserved => {
                    "the export takes reserved ports only (insecure_ports = false)"
                }
            };
            warn!("MNT of {dirpath} from {peer} refused: {why}");
            MountMessage::serialize_mount_status(MNT3ERR_ACCES)
        }
    };

    let mut response = BytesMut::with_capacity(rpc_header.len() + mount_body.len());
    response.extend_from_slice(&rpc_header);
    response.extend_from_slice(&mount_body);
    debug!("MOUNT MNT response: {} bytes total", response.len());
    Ok(response)
}

/// Why an MNT is refused whose path lies under no export.
const NO_EXPORT: &str = "no export has that name";

/// Why an MNT of `path`, which no export has as its name, is refused, for
/// the line logged: the export it lies under, if one does, and what to do.
/// Only an export itself can be mounted (docs/support.md, "Mounting"); the deepest
/// export the path lies under is named, `/data/a` for `/data/a/b` when
/// `/data` is one too.
fn not_exported(path: &str, registry: &dyn ExportRegistry) -> String {
    let exports = registry.list_exports();
    let under = exports
        .iter()
        .map(|export| export.name.as_str())
        .filter(|name| lies_under(path, name))
        .max_by_key(|name| name.len());
    match under {
        Some(name) => {
            let name = Escaped(name.as_bytes());
            format!(
                "it lies under the export {name}, and only an export itself can be \
                 mounted: mount {name} and use the subdirectory in it"
            )
        }
        None => NO_EXPORT.to_string(),
    }
}

/// Whether `path` names something below the export named `export`.
fn lies_under(path: &str, export: &str) -> bool {
    match path.strip_prefix(export) {
        Some(rest) => rest.starts_with('/') || (export.ends_with('/') && !rest.is_empty()),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The length of the made-up root handles of `FakeRegistry`.
    const HANDLE_LEN: usize = 32;
    use crate::fsal::{ExportInfo, FileHandle, SquashPolicy};
    use std::collections::HashMap;

    /// Test-only `ExportRegistry` that lets each test pin the exact set of
    /// (name → root_handle) pairs it wants to exercise.
    struct FakeRegistry {
        roots: HashMap<String, FileHandle>,
    }

    impl FakeRegistry {
        fn with_exports(exports: &[(&str, u32)]) -> Self {
            let mut roots = HashMap::new();
            for (name, uid) in exports {
                let mut h = vec![0u8; HANDLE_LEN];
                h[..4].copy_from_slice(&uid.to_be_bytes());
                roots.insert((*name).to_string(), h);
            }
            Self { roots }
        }
    }

    impl ExportRegistry for FakeRegistry {
        fn root_handle_for(&self, name: &str) -> Option<FileHandle> {
            self.roots.get(name).cloned()
        }
        fn list_exports(&self) -> Vec<ExportInfo> {
            self.roots
                .iter()
                .map(|(name, handle)| ExportInfo {
                    name: name.clone(),
                    uid: u32::from_be_bytes(handle[..4].try_into().unwrap()),
                    read_only: false,
                    squash: crate::config::Squash::Root,
                    anonuid: crate::config::DEFAULT_ANON_ID,
                    anongid: crate::config::DEFAULT_ANON_ID,
                    fsal: "local".to_string(),
                    clients: vec!["*".to_string()],
                    insecure_ports: false,
                })
                .collect()
        }
        fn is_read_only(&self, _handle: &FileHandle) -> bool {
            false
        }

        fn squash_policy(&self, _handle: &FileHandle) -> SquashPolicy {
            SquashPolicy::NONE
        }
        fn export_for_handle(&self, _handle: &FileHandle) -> Option<u32> {
            None
        }
    }

    /// Build a MOUNT MNT RPC call by hand-rolling the wire bytes and then
    /// deserializing — keeps the test independent of xdrgen field naming.
    fn make_mnt_call(xid: u32) -> rpc_call_msg {
        let mut buf = Vec::with_capacity(48);
        buf.extend_from_slice(&xid.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes()); // mtype = CALL
        buf.extend_from_slice(&2u32.to_be_bytes()); // rpcvers
        buf.extend_from_slice(&super::super::MOUNT_PROGRAM.to_be_bytes());
        buf.extend_from_slice(&super::super::MOUNT_V3.to_be_bytes());
        buf.extend_from_slice(&super::super::procedures::MNT.to_be_bytes());
        // cred + verf: both AUTH_NONE with empty body
        for _ in 0..4 {
            buf.extend_from_slice(&0u32.to_be_bytes());
        }
        RpcMessage::deserialize_call(&buf).expect("synthetic call must deserialize")
    }

    /// Encode `path` as an XDR dirpath (4-byte length, bytes, zero padding).
    fn encode_dirpath(path: impl AsRef<[u8]>) -> Vec<u8> {
        let bytes = path.as_ref();
        let mut out = Vec::with_capacity(4 + bytes.len() + 4);
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
        let pad = (4 - (bytes.len() % 4)) % 4;
        out.extend(std::iter::repeat_n(0u8, pad));
        out
    }

    /// The MNT body sits right after the RPC reply header. Locate its start
    /// by re-serializing a known-good reply header for the same xid.
    fn mnt_body<'a>(response: &'a BytesMut, xid: u32) -> &'a [u8] {
        let reply = RpcMessage::create_null_reply(xid);
        let header = RpcMessage::serialize_reply(&reply).unwrap();
        assert!(
            response.starts_with(&header[..]),
            "response must begin with the RPC reply header"
        );
        &response[header.len()..]
    }

    #[tokio::test]
    async fn mnt_known_path_returns_root_handle() {
        let registry = FakeRegistry::with_exports(&[("/data", 7)]);
        let call = make_mnt_call(42);
        let args = encode_dirpath("/data");
        let response = super::handle(&call, &args, &registry, Peer::IN_PROCESS)
            .await
            .unwrap();

        let body = mnt_body(&response, 42);
        // MNT3_OK discriminator = 0, followed by fhandle3 (4-byte length + bytes).
        assert_eq!(&body[..4], &[0, 0, 0, 0], "expected MNT3_OK discriminator");
        let fh_len = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
        assert_eq!(fh_len, HANDLE_LEN);
        let fh = &body[8..8 + fh_len];
        assert_eq!(
            &fh[..4],
            &7u32.to_be_bytes(),
            "uid prefix must come through"
        );
    }

    #[tokio::test]
    async fn mnt_unknown_path_returns_noent() {
        let registry = FakeRegistry::with_exports(&[("/data", 1)]);
        let call = make_mnt_call(99);
        let args = encode_dirpath("/missing");
        let response = super::handle(&call, &args, &registry, Peer::IN_PROCESS)
            .await
            .unwrap();

        let body = mnt_body(&response, 99);
        // MNT3ERR_NOENT = 2, void payload → exactly 4 bytes.
        assert_eq!(body, &[0, 0, 0, 2]);
    }

    #[tokio::test]
    async fn mnt_empty_path_returns_noent() {
        // RFC 1813 doesn't define a wildcard path; treat empty input the
        // same as any other unknown name — NOENT.
        let registry = FakeRegistry::with_exports(&[("/data", 1)]);
        let call = make_mnt_call(7);
        let args = encode_dirpath("");
        let response = super::handle(&call, &args, &registry, Peer::IN_PROCESS)
            .await
            .unwrap();

        let body = mnt_body(&response, 7);
        assert_eq!(body, &[0, 0, 0, 2]);
    }

    /// A path that is not UTF-8 names no export, an export's name being
    /// text from the configuration: MNT3ERR_NOENT, as for any name no
    /// export has, not GARBAGE_ARGS. `/caf\xe9` (Latin-1) is not
    /// `/café`, nor `/data\xe9` `/data`.
    #[tokio::test]
    async fn mnt_path_that_is_not_utf8_returns_noent() {
        let registry = FakeRegistry::with_exports(&[("/data", 1), ("/caf\u{e9}", 2)]);
        let paths: [&[u8]; 4] = [b"/data\xe9", b"/caf\xe9", b"\xff", &[0xe9; 1024]];
        for (xid, path) in (1..).zip(paths) {
            let call = make_mnt_call(xid);
            let response = super::handle(&call, &encode_dirpath(path), &registry, Peer::IN_PROCESS)
                .await
                .unwrap();
            assert_eq!(mnt_body(&response, xid), &[0, 0, 0, 2], "{path:?}");
        }
        // The UTF-8 name is the export's.
        let call = make_mnt_call(9);
        let args = encode_dirpath("/caf\u{e9}");
        let response = super::handle(&call, &args, &registry, Peer::IN_PROCESS)
            .await
            .unwrap();
        assert_eq!(&mnt_body(&response, 9)[..4], &[0, 0, 0, 0]);
    }

    /// A subdirectory of an export is refused MNT3ERR_NOENT, as any name
    /// no export has; the reason logged names the export it lies under,
    /// the deepest, and what to do. A name that only begins as an export's
    /// does not lie under it.
    #[tokio::test]
    async fn mnt_of_a_subdirectory_names_its_export() {
        let registry = FakeRegistry::with_exports(&[("/data", 1), ("/data/a", 2)]);
        let call = make_mnt_call(5);
        let args = encode_dirpath("/data/sub");
        let response = super::handle(&call, &args, &registry, Peer::IN_PROCESS)
            .await
            .unwrap();
        assert_eq!(mnt_body(&response, 5), &[0, 0, 0, 2]);

        let why = not_exported("/data/sub", &registry);
        assert_eq!(
            why,
            "it lies under the export \"/data\", and only an export itself can be \
             mounted: mount \"/data\" and use the subdirectory in it"
        );
        assert!(not_exported("/data/a/b/c", &registry).contains("mount \"/data/a\" and"));
        for path in ["/database", "/dat", "/", "", "/other/data"] {
            assert_eq!(not_exported(path, &registry), NO_EXPORT, "{path}");
        }
        let root = FakeRegistry::with_exports(&[("/", 1)]);
        assert!(not_exported("/x", &root).contains("under the export \"/\","));
        assert_eq!(not_exported("/", &root), NO_EXPORT);
    }
}
