mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn go_facts() {
    let dir = fixture(
        "go",
        &[
            (
                "go.mod",
                "module example.com/app\n\ngo 1.23\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgithub.com/unused/x v1.0.0\n\tgithub.com/stretchr/testify v1.9.0\n\tgolang.org/x/text v0.14.0 // indirect\n)\n\nrequire github.com/single/dep v0.1.0\n",
            ),
            (
                "main.go",
                "package main\n\nimport (\n\t\"fmt\"\n\tb \"github.com/gin-gonic/gin/binding\"\n)\n\nimport \"github.com/single/dep\"\n",
            ),
            ("main_test.go", "package main\n\nimport \"github.com/stretchr/testify/assert\"\n"),
            ("vendor/github.com/unused/x/x.go", "package x\n\nimport \"github.com/unused/x\"\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(
        fact(&repo, Ecosystem::Go, "github.com/gin-gonic/gin"),
        (Scope::Direct, true, true),
        "subpackage import"
    );
    assert_eq!(fact(&repo, Ecosystem::Go, "github.com/single/dep"), (Scope::Direct, true, true));
    assert_eq!(
        fact(&repo, Ecosystem::Go, "github.com/unused/x"),
        (Scope::Direct, false, true),
        "vendor/ skipped"
    );
    assert_eq!(
        fact(&repo, Ecosystem::Go, "github.com/stretchr/testify"),
        (Scope::Direct, false, true),
        "_test.go skipped"
    );
    assert_eq!(fact(&repo, Ecosystem::Go, "golang.org/x/text"), (Scope::Transitive, false, true));
}
