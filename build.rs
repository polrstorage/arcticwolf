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
/// field as "unknown".
fn emit_build_metadata() -> Result<(), Box<dyn std::error::Error>> {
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
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum REMOVE3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum REMOVE3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum MKDIR3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum MKDIR3res",
            );
            generated_code = generated_code.replace(
                "#[derive( Copy , Clone , Debug , Eq , PartialEq )] pub enum RMDIR3res",
                "#[derive( Clone , Debug , Eq , PartialEq )] pub enum RMDIR3res",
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
        }

        fs::write(&output_path, generated_code.as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", output_path.display()))?;

        println!("cargo:warning=Generated {} from {}", output_file, spec_file);
    }
    Ok(())
}
