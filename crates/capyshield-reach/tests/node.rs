mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn node_facts() {
    let dir = fixture(
        "node",
        &[
            (
                "package.json",
                r#"{"dependencies":{"lodash":"^4","@scope/ui":"1"},"devDependencies":{"jest":"29","unused-dev":"1"}}"#,
            ),
            (
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{},"node_modules/@scope/ui":{},"node_modules/jest":{"dev":true},"node_modules/minimist":{},"node_modules/jest/node_modules/chalk":{"dev":true}}}"#,
            ),
            (
                "src/index.ts",
                "import _ from 'lodash/fp';\nimport { Button } from \"@scope/ui/button\";\nconst x = require('./local');",
            ),
            ("test/a.test.js", "const minimist = require('minimist');"),
            ("src/b.spec.ts", "import jest from 'jest';"),
            ("docs/example.js", "require('chalk')"),
        ],
    );
    let repo = analyze(&dir, &["docs/**".into()], &["node".into()]).unwrap();
    let f = repo.facts(Ecosystem::Node, "lodash");
    assert_eq!(
        (f.dependency_scope, f.in_lockfile, f.imported_in_prod, f.matched_files_count),
        (Scope::Direct, true, true, 1)
    );
    assert!(repo.facts(Ecosystem::Node, "@scope/ui").imported_in_prod);
    let jest = repo.facts(Ecosystem::Node, "jest");
    assert_eq!((jest.dependency_scope, jest.imported_in_prod), (Scope::DevOnly, false));
    let chalk = repo.facts(Ecosystem::Node, "chalk");
    assert_eq!((chalk.dependency_scope, chalk.imported_in_prod), (Scope::DevOnly, false));
    let minimist = repo.facts(Ecosystem::Node, "minimist");
    assert_eq!((minimist.dependency_scope, minimist.imported_in_prod), (Scope::Transitive, false));
    assert_eq!(repo.facts(Ecosystem::Node, "left-pad").dependency_scope, Scope::NotFound);
}

#[test]
fn lockfile_name_parsing() {
    let node = ["node".to_string()];
    let dir = fixture(
        "pnpm",
        &[(
            "pnpm-lock.yaml",
            "packages:\n  /@babel/core@7.0.0:\n    dev: true\n  lodash@4.17.21: {}\n  /react/18.2.0: {}\n  '@x/y@1.0.0(react@18.2.0)': {}\n",
        )],
    );
    let repo = analyze(&dir, &[], &node).unwrap();
    assert_eq!(repo.facts(Ecosystem::Node, "@babel/core").dependency_scope, Scope::DevOnly);
    for p in ["lodash", "react", "@x/y"] {
        assert_eq!(repo.facts(Ecosystem::Node, p).dependency_scope, Scope::Transitive, "{p}");
    }
    let dir = fixture(
        "yarn",
        &[(
            "yarn.lock",
            "__metadata:\n  version: 6\n\"@types/node@^20\", \"@types/node@npm:^20\":\n  version 20\nleft-pad@^1.0.0:\n",
        )],
    );
    let repo = analyze(&dir, &[], &node).unwrap();
    for p in ["@types/node", "left-pad"] {
        assert_eq!(repo.facts(Ecosystem::Node, p).dependency_scope, Scope::Transitive, "{p}");
    }
    assert!(!repo.facts(Ecosystem::Node, "__metadata").in_lockfile);
}

#[test]
fn bun_lock() {
    let dir = fixture(
        "bun",
        &[
            ("package.json", r#"{"dependencies":{"hono":"^4"}}"#),
            (
                "bun.lock",
                "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": { \"\": { \"dependencies\": { \"hono\": \"^4\" } } },\n  \"packages\": {\n    \"hono\": [\"hono@4.6.0\", \"\", {}, \"sha512-x\"],\n    \"@types/node\": [\"@types/node@22.0.0\", \"\", {}, \"sha512-y\"],\n  }\n}\n",
            ),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(repo.facts(Ecosystem::Node, "hono").dependency_scope, Scope::Direct);
    assert_eq!(repo.facts(Ecosystem::Node, "@types/node").dependency_scope, Scope::Transitive);
}

#[test]
fn frameworks_load_packages_without_imports() {
    let dir = fixture(
        "next",
        &[
            (
                "package.json",
                r#"{"dependencies":{"next":"15","react":"19","react-dom":"19","sharp":"0.33","left-pad":"1"},"scripts":{"build":"next build"}}"#,
            ),
            ("app/page.tsx", "export default function Page() { return <main>hi</main>; }\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    for p in ["next", "react", "react-dom", "sharp"] {
        let f = repo.facts(Ecosystem::Node, p);
        assert!(f.imported_in_prod, "{p}");
    }
    assert!(!repo.facts(Ecosystem::Node, "left-pad").imported_in_prod);

    // JSX alone uses React, with no framework and no `import React`.
    let dir = fixture(
        "vite-react",
        &[
            ("package.json", r#"{"dependencies":{"react":"19"}}"#),
            ("src/App.jsx", "export const App = () => <div />;\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert!(repo.facts(Ecosystem::Node, "react").imported_in_prod);
}

#[test]
fn deno_npm_specifiers() {
    let dir = fixture(
        "deno",
        &[(
            "main.ts",
            "import _ from \"npm:lodash@4.17.21/fp\";\nimport { z } from \"npm:@scope/zod@3\";\nimport x from \"jsr:@std/path\";\n",
        )],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert!(repo.facts(Ecosystem::Node, "lodash").imported_in_prod);
    assert!(repo.facts(Ecosystem::Node, "@scope/zod").imported_in_prod);
    assert!(!repo.facts(Ecosystem::Node, "@std/path").imported_in_prod, "jsr isn't npm");
}
