use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use vergen_gitcl::{CargoBuilder, Emitter, GitclBuilder, RustcBuilder};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Emit the VERGEN_* env vars first so build/version metadata is
    // available even if XDR codegen is short-circuited by a cached run.
    emit_build_metadata()?;
    generate_xdr_types()?;
    Ok(())
}

/// Emit the `VERGEN_*` compile-time env vars consumed by the admin
/// `version` command (`VERGEN_GIT_SHA`, `VERGEN_RUSTC_SEMVER`,
/// `VERGEN_CARGO_DEBUG`).
///
/// The `gitcl` backend shells out to the `git` CLI. When the build runs
/// without a `.git` directory available — as in the container build, which
/// copies only the sources — vergen cannot resolve the commit; it falls
/// back to a placeholder rather than failing, and the handler reports the
/// field as "unknown". A `VERGEN_GIT_SHA` in the build's environment is
/// taken in place of git's answer, git or no git (vergen-gitcl 9.1.0,
/// through `vergen_lib::add_default_map_entry`): the Earthfile sets it
/// from Earthly's `EARTHLY_GIT_HASH` (`src/build_info.rs`).
fn emit_build_metadata() -> Result<(), Box<dyn std::error::Error>> {
    // vergen reruns this script when build.rs or the git HEAD changes, not
    // when the override does: say so, or a build in the same target
    // directory keeps the commit of the one before.
    println!("cargo:rerun-if-env-changed=VERGEN_GIT_SHA");
    let cargo = CargoBuilder::all_cargo()?;
    let rustc = RustcBuilder::all_rustc()?;
    let gitcl = GitclBuilder::all_git()?;
    Emitter::default()
        .add_instructions(&cargo)?
        .add_instructions(&rustc)?
        .add_instructions(&gitcl)?
        .emit()?;
    Ok(())
}

/// Run `xdrgen` over the XDR v3 specs and write the generated Rust types
/// into `OUT_DIR`. A broken codegen step fails the build.
fn generate_xdr_types() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = env::var("OUT_DIR")?;
    let out_path = Path::new(&out_dir);

    // XDR v3 directory
    let xdr_v3 = PathBuf::from("xdr/v3");

    if Command::new("xdrgen").arg("--version").output().is_err() {
        return Err("xdrgen not found in PATH; install it with `cargo install xdrgen`".into());
    }

    // List of XDR specs to compile
    let xdr_specs = vec![
        ("rpc.x", "rpc_generated.rs"),
        ("portmap.x", "portmap_generated.rs"),
        ("mount.x", "mount_generated.rs"),
        ("nfs.x", "nfs_generated.rs"),
        ("nlm4.x", "nlm4_generated.rs"),
        ("nsm.x", "nsm_generated.rs"),
    ];

    for (spec_file, output_file) in xdr_specs {
        let spec_path = xdr_v3.join(spec_file);
        let output_path = out_path.join(output_file);

        // Tell cargo to rerun if the spec changes
        println!("cargo:rerun-if-changed={}", spec_path.display());

        // Run xdrgen to compile XDR spec (outputs to stdout)
        let output = Command::new("xdrgen")
            .arg(&spec_path)
            .output()
            .map_err(|e| format!("failed to run xdrgen: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("xdrgen failed for {spec_file}: {stderr}").into());
        }

        let mut generated_code = String::from_utf8(output.stdout)
            .map_err(|e| format!("invalid UTF-8 in code generated from {spec_file}: {e}"))?;

        // Fix Copy trait issue for union types with Box
        // Remove Copy from enums that contain Box<T> in any variant
        if spec_file == "nfs.x" {
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum ACCESS3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum ACCESS3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum FSINFO3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum FSINFO3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum FSSTAT3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum FSSTAT3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum PATHCONF3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum PATHCONF3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum WRITE3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum WRITE3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum SETATTR3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum SETATTR3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum CREATE3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum CREATE3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum MKDIR3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum MKDIR3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum RENAME3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum RENAME3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum READLINK3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum READLINK3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum SYMLINK3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum SYMLINK3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum LINK3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum LINK3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum COMMIT3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum COMMIT3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum MKNOD3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum MKNOD3res",
            );
            generated_code = with_bounded_names(&generated_code)
                .map_err(|e| format!("code generated from {spec_file}: {e}"))?;
        }

        let generated_code = with_strict_reads(&generated_code)
            .map_err(|e| format!("code generated from {spec_file}: {e}"))?;

        fs::write(&output_path, generated_code.as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", output_path.display()))?;

        println!("cargo:warning=Generated {} from {}", output_file, spec_file);
    }
    Ok(())
}

/// What xdrgen generates for `typedef opaque filename3<NFS3_MAXNAMLEN>`
/// (xdr/v3/nfs.x): the type, a `Vec<u8>` anyone can make of any length,
/// its encoder and its decoder, which refuses a name over the maximum as
/// it refuses a name cut short, GARBAGE_ARGS.
const GENERATED_FILENAME3: [&str; 3] = [
    "#[derive( Clone , Debug , Eq , PartialEq )] pub struct filename3 ( pub Vec < u8 > ) ;",
    "impl < Out : xdr_codec :: Write > xdr_codec :: Pack < Out > for filename3 { fn pack ( & self , out : & mut Out ) -> xdr_codec :: Result < usize > { Ok ( xdr_codec :: pack_opaque_flex ( & self . 0 , Some ( NFS3_MAXNAMLEN as usize ) , out ) ? ) } }",
    "impl < In : xdr_codec :: Read > xdr_codec :: Unpack < In > for filename3 { fn unpack ( input : & mut In ) -> xdr_codec :: Result < ( filename3 , usize ) > { let mut sz = 0 ; Ok ( ( { let ( v , usz ) = xdr_codec :: unpack_opaque_flex ( input , Some ( NFS3_MAXNAMLEN as usize ) ) ? ; sz = usz ; filename3 ( v ) } , sz ) ) } }",
];

/// `code`, with the generated `filename3` taken out and the hand-written
/// one of `src/protocol/v3/filename.rs` put in its place: a name that
/// holds at most `NFS3_MAXNAMLEN` bytes, or says that the request's was
/// longer, made only by its decoder, so that every procedure that takes
/// a name answers a long one NFS3ERR_NAMETOOLONG without keeping its
/// bytes. An error if xdrgen generated it another way: the replacement
/// is then to be redone, not skipped.
fn with_bounded_names(code: &str) -> Result<String, String> {
    let mut code = code.to_string();
    for (at, item) in GENERATED_FILENAME3.iter().enumerate() {
        if code.matches(item).count() != 1 {
            return Err(format!(
                "filename3 is generated in a form build.rs does not replace: {item}"
            ));
        }
        let instead = if at == 0 {
            "pub use crate :: protocol :: v3 :: filename :: filename3 ;"
        } else {
            ""
        };
        code = code.replace(item, instead);
    }
    Ok(code)
}

/// The functions of xdr-codec (0.4.4) that read the bytes of an opaque
/// or string field and misread input that ends early:
/// `unpack_opaque_array` waits for ever for a byte, the other two read
/// the field short. Every call the generated code makes to one is made
/// to the function of the same name and signature in
/// `src/protocol/xdr.rs`, which fails instead.
const REPLACED: [&str; 3] = ["unpack_opaque_array", "unpack_opaque_flex", "unpack_string"];

/// The other function of xdr-codec the generated decoder may call:
/// `unpack_flex` reads each element of a variable-length array with the
/// element's own `Unpack`, a word or more at a time (`read_exact`), so it
/// fails at the end of input.
const READ_WHOLE: [&str; 1] = ["unpack_flex"];

/// `code`, with each call to a function of [`REPLACED`] made to ours
/// instead, and each fixed-length opaque read into a zeroed buffer; an
/// error if it then still makes a value with `mem::uninitialized`, or
/// calls a function of xdr-codec
/// named `unpack_*` that is not in [`READ_WHOLE`]: a new xdrgen may read
/// a field another way, and what that way does at the end of input is
/// to be read before it is let through.
fn with_strict_reads(code: &str) -> Result<String, String> {
    let mut code = code.to_string();
    for function in REPLACED {
        code = code.replace(
            &format!("xdr_codec :: {function} ("),
            &format!("crate :: protocol :: xdr :: {function} ("),
        );
    }
    // The buffer a fixed-length opaque is read into, `[u8; N]`, starts
    // zeroed rather than `mem::uninitialized()` (undefined behaviour for
    // any type): `unpack_opaque_array` writes every byte of it or fails,
    // so what is decoded is the same.
    code = code.replace(
        "unsafe { :: std :: mem :: uninitialized ( ) }",
        "Default :: default ( )",
    );
    let compact: String = code.split_whitespace().collect();
    if compact.contains("uninitialized") {
        return Err(
            "it makes a value with mem::uninitialized in a form build.rs does not replace".into(),
        );
    }
    for after in compact.split("xdr_codec::unpack_").skip(1) {
        let name: String = after
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if !READ_WHOLE.contains(&format!("unpack_{name}").as_str()) {
            return Err(format!(
                "it calls xdr_codec::unpack_{name}, which build.rs neither replaces nor lets through"
            ));
        }
    }
    Ok(code)
}
