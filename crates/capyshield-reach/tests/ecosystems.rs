mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn ecosystems_filter() {
    let dir = fixture(
        "filter",
        &[
            ("go.mod", "module x\n\nrequire github.com/a/b v1.0.0\n"),
            ("main.go", "package main\n"),
        ],
    );
    let repo = analyze(&dir, &[], &["node".into()]).unwrap();
    assert_eq!(fact(&repo, Ecosystem::Go, "github.com/a/b").0, Scope::NotFound, "go not enabled");
}

/// `vendor/` is skipped only for the ecosystems that vendor there; first-party JavaScript in it still counts.
#[test]
fn vendor_dirs_are_per_ecosystem() {
    let dir = fixture(
        "vendor-scope",
        &[
            ("package.json", r#"{"dependencies":{"lodash":"4"}}"#),
            ("src/vendor/util.js", "import _ from 'lodash';\n"),
            ("go.mod", "module x\n\nrequire github.com/a/b v1.0.0\n"),
            ("vendor/github.com/a/b/b.go", "package b\n\nimport \"github.com/a/b\"\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert!(repo.facts(Ecosystem::Node, "lodash").imported_in_prod, "first-party src/vendor/");
    assert!(
        !repo.facts(Ecosystem::Go, "github.com/a/b").imported_in_prod,
        "Go's vendor/ is dependency code"
    );
}

/// One unparsable manifest is skipped with a warning; the rest of the repository is still analyzed.
#[test]
fn bad_manifest_is_a_warning_not_a_failure() {
    let dir = fixture(
        "bad-manifest",
        &[
            ("crates/tpl/Cargo.toml", "[package]\nname = {{ project_name }}\n"),
            ("go.mod", "module x\n\nrequire github.com/a/b v1.0.0\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(repo.warnings.len(), 1, "{:?}", repo.warnings);
    assert!(repo.warnings[0].starts_with("crates/tpl/Cargo.toml: "), "{:?}", repo.warnings);
    assert_eq!(repo.facts(Ecosystem::Go, "github.com/a/b").dependency_scope, Scope::Direct);
}

/// A symlinked source file inside the repository is read; a link pointing outside it is not.
#[cfg(unix)]
#[test]
fn file_symlinks_inside_the_repo_are_followed() {
    let outside = fixture("symlink-outside", &[("leak.js", "import x from 'outside-pkg';\n")]);
    let dir = fixture(
        "symlink",
        &[
            ("package.json", r#"{"dependencies":{"lodash":"4","outside-pkg":"1"}}"#),
            ("shared/real.js", "import _ from 'lodash';\n"),
        ],
    );
    std::os::unix::fs::symlink(dir.join("shared/real.js"), dir.join("index.js")).unwrap();
    std::os::unix::fs::symlink(outside.join("leak.js"), dir.join("leak.js")).unwrap();
    std::fs::remove_file(dir.join("shared/real.js")).ok();
    std::fs::write(dir.join("shared/real.js"), "import _ from 'lodash';\n").unwrap();
    let repo = analyze(&dir, &["shared/**".into()], &all()).unwrap();
    assert!(
        repo.facts(Ecosystem::Node, "lodash").imported_in_prod,
        "followed the link inside the repo"
    );
    assert!(
        !repo.facts(Ecosystem::Node, "outside-pkg").imported_in_prod,
        "never reads outside the checkout"
    );
}
