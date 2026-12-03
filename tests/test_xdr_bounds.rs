//! Every variable-length field of the XDR specifications has a maximum,
//! no larger than the longest record the server reads, and the generated
//! decoder checks it.
//!
//! A variable-length array (xdr-codec's `unpack_flex`) is reserved for
//! the count it claims before an element is read, after the count is
//! checked against the field's maximum when the field has one: one
//! without lets a request of forty bytes reserve 4 GiB, and a failed
//! allocation aborts the daemon. A variable-length opaque or string is
//! read by `src/protocol/xdr.rs`, which reserves no more than has
//! arrived, but its maximum is still what refuses a claim before it is
//! read, as nfsd refuses it. So a field declared `<>` fails this
//! test, as does a maximum above `RPC_MAXRECORD` (src/limits.rs says why
//! that one), and generated code that decodes without a maximum.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Every XDR specification in the tree: each `.x` file under `xdr/`,
/// whether build.rs generates code from it or not, as paths from the
/// crate's root. A `.x` outside `xdr/` is not read here; if build.rs
/// generates code from one, the check of the generated decoder below
/// still sees it, since it reads every file build.rs names.
fn specs(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut dirs = vec![root.join("xdr")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|ext| ext == "x") {
                let shown = path.strip_prefix(root).unwrap();
                found.push(shown.display().to_string());
            }
        }
    }
    found.sort();
    found
}

/// What build.rs generates: each `("<spec>.x", "<file>.rs")` pair in it,
/// as the file it writes into OUT_DIR.
fn generated_files(build_rs: &str) -> Vec<String> {
    let strings: Vec<&str> = build_rs.split('"').skip(1).step_by(2).collect();
    strings
        .windows(2)
        .filter(|pair| pair[0].ends_with(".x") && pair[1].ends_with("_generated.rs"))
        .map(|pair| pair[1].to_string())
        .collect()
}

/// `source` without its `/* */` comments.
fn without_comments(source: &str) -> String {
    let mut kept = String::new();
    let mut rest = source;
    while let Some(start) = rest.find("/*") {
        kept.push_str(&rest[..start]);
        rest = match rest[start..].find("*/") {
            Some(end) => &rest[start + end + 2..],
            None => "",
        };
    }
    kept.push_str(rest);
    kept
}

/// The constants a specification defines, by name.
fn constants(spec: &str) -> HashMap<String, u64> {
    let mut found = HashMap::new();
    for statement in spec.split(';') {
        let statement = statement.trim();
        if let Some(definition) = statement.strip_prefix("const ") {
            if let Some((name, value)) = definition.split_once('=') {
                if let Ok(value) = value.trim().parse() {
                    found.insert(name.trim().to_string(), value);
                }
            }
        }
    }
    found
}

/// What is wrong with the variable-length fields of `spec` (comments
/// removed): one line per field with no maximum, a maximum that is no
/// number or constant, or one above `max`.
fn unbounded_fields(spec: &str, max: u64) -> Vec<String> {
    let constants = constants(spec);
    let mut wrong = Vec::new();
    for declaration in spec.split([';', '{', '}']) {
        let Some(open) = declaration.find('<') else {
            continue;
        };
        let Some(close) = declaration[open..].find('>') else {
            continue;
        };
        let bound = declaration[open + 1..open + close].trim();
        let declaration = declaration.split_whitespace().collect::<Vec<_>>().join(" ");
        let value = bound
            .parse::<u64>()
            .ok()
            .or_else(|| constants.get(bound).copied());
        match value {
            _ if bound.is_empty() => wrong.push(format!("`{declaration}` has no maximum")),
            None => wrong.push(format!(
                "`{declaration}`: `{bound}` is no number or constant"
            )),
            Some(value) if value > max => wrong.push(format!(
                "`{declaration}`: {value} is above the record maximum, {max}"
            )),
            Some(_) => {}
        }
    }
    wrong
}

fn record_maximum(root: &Path) -> u64 {
    let rpc = without_comments(&fs::read_to_string(root.join("xdr/v3/rpc.x")).unwrap());
    constants(&rpc)["RPC_MAXRECORD"]
}

#[test]
fn every_variable_length_field_has_a_maximum_within_a_record() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let max = record_maximum(root);
    let mut wrong = Vec::new();
    let specs = specs(root);
    assert!(specs.len() >= 4, "the specifications: {specs:?}");
    for spec in specs {
        let source = fs::read_to_string(root.join(&spec)).unwrap();
        for problem in unbounded_fields(&without_comments(&source), max) {
            wrong.push(format!("{spec}: {problem}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "\n{}\n\nGive each a maximum: the RFC's where it has one, else \
         RPC_MAXRECORD (src/limits.rs).\n",
        wrong.join("\n")
    );
}

/// The decoder generated from the specifications, as built: no call that
/// decodes a variable-length field goes without a maximum.
#[test]
fn the_generated_decoder_checks_a_maximum_for_every_field() {
    let generated = Path::new(env!("OUT_DIR"));
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = generated_files(&fs::read_to_string(root.join("build.rs")).unwrap());
    assert!(files.len() >= 4, "what build.rs generates: {files:?}");
    let mut wrong = Vec::new();
    for file in files {
        let code = fs::read_to_string(generated.join(&file)).unwrap();
        let compact: String = code.split_whitespace().collect();
        // xdr-codec's, or for the two build.rs replaces, ours
        // (`src/protocol/xdr.rs`), which checks the maximum as it does.
        for decoder in ["unpack_flex", "unpack_opaque_flex", "unpack_string"] {
            let unbounded = format!("::{decoder}(input,None)");
            let count = compact.matches(&unbounded).count();
            if count > 0 {
                wrong.push(format!("{file}: {count} x {decoder} without a maximum"));
            }
            assert!(
                compact.contains(&format!("::{decoder}(input,Some("))
                    || count > 0
                    || !code.contains(decoder),
                "{file}: {decoder} is called in a form this test does not know"
            );
        }
    }
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

/// The lists are build.rs's and the directory's, whatever they hold.
#[test]
fn the_lists_come_from_build_rs_and_the_directory() {
    let build_rs = r#"let xdr_specs = vec![("rpc.x", "rpc_generated.rs"), ("extra.x", "extra_generated.rs")];
        println!("cargo:warning=Generated {} from {}", a, b); let x = "y.x";"#;
    assert_eq!(
        generated_files(build_rs),
        ["rpc_generated.rs", "extra_generated.rs"]
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let specs = specs(root);
    for spec in [
        "xdr/v3/rpc.x",
        "xdr/v3/portmap.x",
        "xdr/v3/mount.x",
        "xdr/v3/nfs.x",
    ] {
        assert!(
            specs.iter().any(|found| found == spec),
            "{spec} in {specs:?}"
        );
    }
}

/// The check finds what it is for, and passes what it should.
#[test]
fn the_check_finds_a_field_without_a_maximum() {
    let spec = without_comments(
        "const N = 8; const BIG = 2000000; /* opaque c<>; */\n\
         typedef opaque a<>;\n\
         struct s { string b<N>; int d<16>; opaque e<BIG>; opaque f[4]; string g< >; \
         opaque h<M>; };",
    );
    let wrong = unbounded_fields(&spec, 1_052_672);
    assert_eq!(wrong.len(), 4, "{wrong:#?}");
    assert!(wrong[0].contains("typedef opaque a<>") && wrong[0].contains("no maximum"));
    assert!(wrong[1].contains("opaque e<BIG>") && wrong[1].contains("above"));
    assert!(wrong[2].contains("string g< >") && wrong[2].contains("no maximum"));
    assert!(wrong[3].contains("`M` is no number or constant"));
    assert_eq!(
        record_maximum(Path::new(env!("CARGO_MANIFEST_DIR"))),
        1_052_672
    );
}
