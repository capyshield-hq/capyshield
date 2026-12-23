//! Shared helpers: fixture repos written to a temp dir, and fact lookups.
#![allow(dead_code)]

use capyshield_reach::*;
use std::path::PathBuf;

/// Writes `files` into a fresh temp dir named after the test and returns it.
pub fn fixture(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("capyshield-reach-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (path, body) in files {
        let p = dir.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    dir
}

/// Every ecosystem's `vex.ecosystems` name.
pub fn all() -> Vec<String> {
    Ecosystem::ALL.iter().map(|e| e.name().to_string()).collect()
}

/// (scope, imported_in_prod, import_check) for one package.
pub fn fact(repo: &Repo, eco: Ecosystem, package: &str) -> (Scope, bool, bool) {
    let f = repo.facts(eco, package);
    (f.dependency_scope, f.imported_in_prod, f.import_check)
}
