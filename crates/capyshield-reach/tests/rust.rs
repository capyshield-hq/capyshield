mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn rust_facts() {
    let dir = fixture(
        "rust",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\n\n[dependencies]\nserde = \"1\"\nunused-crate = \"1\"\nopenssl-sys = \"0.9\"\ntokio1 = { package = \"tokio\", version = \"1\" }\n\n[dev-dependencies]\ncriterion = \"0.5\"\n\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
            ),
            (
                "Cargo.lock",
                "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"itoa\"\nversion = \"1.0.0\"\n",
            ),
            ("src/main.rs", "use serde::Serialize;\nfn main() { let _ = libc::getpid(); }\n"),
            ("benches/b.rs", "use criterion::Criterion;\nuse unused_crate::X;\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(fact(&repo, Ecosystem::Rust, "serde"), (Scope::Direct, true, true));
    assert_eq!(
        fact(&repo, Ecosystem::Rust, "libc"),
        (Scope::Direct, true, true),
        "path call, target table"
    );
    assert_eq!(
        fact(&repo, Ecosystem::Rust, "unused-crate"),
        (Scope::Direct, false, true),
        "benches/ skipped"
    );
    assert_eq!(
        fact(&repo, Ecosystem::Rust, "openssl-sys"),
        (Scope::Direct, true, true),
        "-sys crates link in"
    );
    assert_eq!(
        fact(&repo, Ecosystem::Rust, "tokio"),
        (Scope::Direct, true, true),
        "renamed crate counts as used"
    );
    assert_eq!(fact(&repo, Ecosystem::Rust, "criterion"), (Scope::DevOnly, false, true));
    assert_eq!(fact(&repo, Ecosystem::Rust, "itoa"), (Scope::Transitive, false, true));
}

/// Cargo.lock has no dev markers: a dev-dependency a production crate also pulls in is transitive, not dev-only.
#[test]
fn rust_dev_dependency_pulled_in_by_prod() {
    let dir = fixture(
        "rust-graph",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\n\n[dependencies]\nreqwest = \"0.12\"\nmd-5 = \"0.10\"\n\n[dev-dependencies]\ntokio = \"1\"\ncriterion = \"0.5\"\n",
            ),
            (
                "Cargo.lock",
                "version = 3\n\n[[package]]\nname = \"app\"\ndependencies = [\"reqwest\", \"md-5\", \"tokio\", \"criterion\"]\n\n[[package]]\nname = \"reqwest\"\ndependencies = [\"tokio 1.40.0\"]\n\n[[package]]\nname = \"tokio\"\n\n[[package]]\nname = \"criterion\"\ndependencies = [\"plotters\"]\n\n[[package]]\nname = \"plotters\"\n\n[[package]]\nname = \"orphan\"\n\n[[package]]\nname = \"md-5\"\n",
            ),
            ("src/main.rs", "use reqwest::Client;\nfn main() { let _ = md5::compute(b\"x\"); }\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(
        fact(&repo, Ecosystem::Rust, "tokio").0,
        Scope::Transitive,
        "reqwest needs it at runtime"
    );
    assert_eq!(fact(&repo, Ecosystem::Rust, "criterion").0, Scope::DevOnly);
    assert_eq!(fact(&repo, Ecosystem::Rust, "plotters").0, Scope::DevOnly, "reached only from dev");
    assert_eq!(
        fact(&repo, Ecosystem::Rust, "orphan").0,
        Scope::Transitive,
        "reached by neither: undecided"
    );
    assert_eq!(fact(&repo, Ecosystem::Rust, "md-5"), (Scope::Direct, true, true), "used as md5::");
}
