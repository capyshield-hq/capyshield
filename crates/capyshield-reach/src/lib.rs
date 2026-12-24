//! Deterministic, package-level reachability facts. Manifests and lockfiles give the dependency scope; import
//! statements in production code (tests and excluded paths skipped) give `imported_in_prod`. Node.js/TypeScript,
//! Python, Go, Rust, PHP, Ruby and Dart check imports; .NET, Java/Kotlin and Elixir check scope only (their import
//! names don't map reliably to package names). OS packages (deb/rpm/apk, e.g. nginx) come from Dockerfiles: installed
//! or the base image gives the scope, `CMD`/`ENTRYPOINT` gives whether it runs.

use globset::{Glob, GlobSetBuilder};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

mod dart;
mod dotnet;
mod elixir;
mod go;
mod java;
mod node;
mod os;
mod php;
mod python;
mod ruby;
mod rust;

pub use python::pep503;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Node,
    Python,
    Go,
    Rust,
    Php,
    Ruby,
    Dotnet,
    Java,
    Dart,
    Elixir,
    /// OS packages (deb, rpm, apk) in a container image.
    Os,
}

impl Ecosystem {
    pub const ALL: [Ecosystem; 11] = [
        Ecosystem::Node,
        Ecosystem::Python,
        Ecosystem::Go,
        Ecosystem::Rust,
        Ecosystem::Php,
        Ecosystem::Ruby,
        Ecosystem::Dotnet,
        Ecosystem::Java,
        Ecosystem::Dart,
        Ecosystem::Elixir,
        Ecosystem::Os,
    ];

    /// The name used in `vex.ecosystems` (capyshield.yaml).
    pub fn name(self) -> &'static str {
        match self {
            Ecosystem::Node => "node",
            Ecosystem::Python => "python",
            Ecosystem::Go => "go",
            Ecosystem::Rust => "rust",
            Ecosystem::Php => "php",
            Ecosystem::Ruby => "ruby",
            Ecosystem::Dotnet => "dotnet",
            Ecosystem::Java => "java",
            Ecosystem::Dart => "dart",
            Ecosystem::Elixir => "elixir",
            Ecosystem::Os => "os",
        }
    }

    /// Whether an import that no production file makes is evidence the package is unused. False where import names
    /// don't map to package names, so a declared dependency there is never `not_affected` for lack of imports.
    fn checks_imports(self) -> bool {
        !matches!(self, Ecosystem::Dotnet | Ecosystem::Java | Ecosystem::Elixir | Ecosystem::Os)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Direct,
    Transitive,
    DevOnly,
    NotFound,
}

#[derive(Debug, Clone, Serialize)]
pub struct Facts {
    pub in_lockfile: bool,
    pub dependency_scope: Scope,
    pub imported_in_prod: bool,
    pub matched_files_count: usize,
    #[serde(skip)]
    pub matched_files: Vec<String>,
    /// False when `imported_in_prod = false` proves nothing (see `Ecosystem::checks_imports`, PHP packages with no
    /// namespace). Not synced: the cloud payload keeps its v0.1 shape.
    #[serde(skip)]
    pub import_check: bool,
}

#[derive(Default, Debug)]
pub(crate) struct Eco {
    pub(crate) prod: HashSet<String>,
    pub(crate) dev: HashSet<String>,
    pub(crate) locked_prod: HashSet<String>,
    pub(crate) locked_dev: HashSet<String>,
    /// Imported package/module name -> production files importing it.
    pub(crate) imports: BTreeMap<String, BTreeSet<String>>,
    /// PHP: package -> namespace prefixes from composer.lock autoload (`monolog\`).
    pub(crate) namespaces: HashMap<String, Vec<String>>,
    /// Packages loaded without an import: Ruby gems under `Bundler.require`, Laravel auto-discovered packages.
    pub(crate) auto_loaded: BTreeMap<String, String>,
    /// Gradle version catalog: accessor (`libs.okhttp`) -> `group:artifact`, and the accessors build files use
    /// (accessor -> dev only).
    pub(crate) catalog: HashMap<String, String>,
    pub(crate) catalog_refs: HashMap<String, bool>,
    /// Lockfiles that record dependency edges but no dev markers (Cargo.lock, Gemfile.lock, packages.lock.json):
    /// package -> its dependencies. `finish` keeps in `locked_prod` only what production dependencies reach.
    pub(crate) graph: HashMap<String, Vec<String>>,
    /// Set by a lockfile parser that can't tell dev from prod itself, so `finish` classifies through `graph`.
    pub(crate) lock_needs_graph: bool,
}

#[derive(Debug, Default)]
pub struct Repo {
    ecos: HashMap<Ecosystem, Eco>,
    /// Ruby: some file calls `Bundler.require`, which requires every default-group gem.
    bundler_require: bool,
    ruby_auto: HashSet<String>,
    pub files_scanned: usize,
    /// Files skipped because they were too large or didn't parse (the rest of the repository is still analyzed).
    pub warnings: Vec<String>,
}

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    "__pycache__",
    "venv",
    "site-packages",
    "target",
    "bower_components",
    "jspm_packages",
];
/// Files larger than this are skipped with a warning (generated bundles, minified code, data dumps).
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Vendored dependency sources and build output, skipped only for the ecosystem that puts them there, so a
/// first-party `src/vendor/` in another language still counts.
fn vendored(eco: Ecosystem, rel: &str) -> bool {
    let dirs: &[&str] = match eco {
        Ecosystem::Go | Ecosystem::Php | Ecosystem::Ruby => &["vendor"],
        Ecosystem::Elixir => &["deps", "_build"],
        Ecosystem::Dotnet => &["obj", "bin"],
        _ => &[],
    };
    rel.split('/').rev().skip(1).any(|d| dirs.contains(&d))
}
const TEST_DIRS: &[&str] = &["test", "tests", "__tests__", "__mocks__", "spec", "e2e", "testdata", "benches"];
const NODE_EXT: &[&str] = &["js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts", "vue", "svelte"];

pub fn analyze(root: &Path, exclude: &[String], ecosystems: &[String]) -> Result<Repo, String> {
    let mut gs = GlobSetBuilder::new();
    for pattern in exclude {
        gs.add(Glob::new(pattern).map_err(|e| format!("exclude_paths {pattern:?}: {e}"))?);
    }
    let excluded = gs.build().map_err(|e| e.to_string())?;
    let want: HashSet<Ecosystem> = Ecosystem::ALL
        .into_iter()
        .filter(|e| ecosystems.iter().any(|n| n == e.name()))
        .collect();

    let mut files = vec![];
    let canonical_root = root.canonicalize().map_err(|e| format!("{}: {e}", root.display()))?;
    walk(&canonical_root, root, &mut files).map_err(|e| format!("{}: {e}", root.display()))?;
    let mut repo = Repo::default();
    for path in files {
        let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        if excluded.is_match(&rel) || is_test_path(&rel) {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default();
        let Some(kind) = classify(name, ext, &rel).filter(|(eco, _)| want.contains(eco) && !vendored(*eco, &rel)) else {
            continue;
        };
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_FILE_BYTES) {
            repo.warnings
                .push(format!("{rel}: larger than {} MB, skipped", MAX_FILE_BYTES / 1024 / 1024));
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        // One unparsable manifest (a template, a syntax error) skips that file, not the whole analysis.
        if let Err(e) = repo.read(kind, name, &rel, &text) {
            repo.warnings.push(format!("{rel}: {e}, skipped"));
        }
    }
    repo.finish();
    Ok(repo)
}

/// One file run through the parser `analyze` would pick for its path, as if it were the whole repository. For the
/// `reach_manifest` fuzz target: repository files are untrusted input (the GitHub App scans checkouts it doesn't
/// control). `analyze` is the real entry point.
#[doc(hidden)]
pub fn analyze_file(rel: &str, text: &str) -> Result<Repo, String> {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
    let mut repo = Repo::default();
    if let Some(kind) = classify(name, ext, rel) {
        repo.read(kind, name, rel, text)?;
    }
    repo.finish();
    Ok(repo)
}

#[derive(Clone, Copy)]
enum Kind {
    Manifest,
    Source,
}

/// Which ecosystem a file feeds, and whether it is a manifest/lockfile or a source file.
fn classify(name: &str, ext: &str, rel: &str) -> Option<(Ecosystem, Kind)> {
    use Ecosystem::*;
    use Kind::*;
    let lower = name.to_ascii_lowercase();
    Some(match name {
        "package.json" | "package-lock.json" | "npm-shrinkwrap.json" | "pnpm-lock.yaml" | "yarn.lock" | "bun.lock" => (Node, Manifest),
        "poetry.lock" | "uv.lock" | "pdm.lock" | "pylock.toml" | "pyproject.toml" | "Pipfile" | "Pipfile.lock" | "setup.cfg"
        | "setup.py" | "environment.yml" | "environment.yaml" => (Python, Manifest),
        _ if name.starts_with("pylock.") && ext == "toml" => (Python, Manifest),
        // pip requirements and pip-tools inputs: `requirements*.txt`, `requirements/*.in`, ...
        _ if matches!(ext, "txt" | "in") && (name.starts_with("requirements") || rel.contains("requirements/")) => (Python, Manifest),
        "go.mod" => (Go, Manifest),
        "Cargo.toml" | "Cargo.lock" => (Rust, Manifest),
        "composer.json" | "composer.lock" => (Php, Manifest),
        "Gemfile" | "gems.rb" | "Gemfile.lock" | "gems.locked" => (Ruby, Manifest),
        _ if ext == "gemspec" => (Ruby, Manifest),
        "packages.config" | "packages.lock.json" => (Dotnet, Manifest),
        "pom.xml" | "build.gradle" | "build.gradle.kts" | "gradle.lockfile" | "build.sbt" => (Java, Manifest),
        _ if name.ends_with(".versions.toml") => (Java, Manifest),
        "pubspec.yaml" | "pubspec.lock" => (Dart, Manifest),
        "mix.exs" | "mix.lock" => (Elixir, Manifest),
        _ if lower == "dockerfile"
            || lower == "containerfile"
            || lower.starts_with("dockerfile.")
            || lower.ends_with(".dockerfile")
            || ((lower.starts_with("docker-compose") || lower.starts_with("compose")) && matches!(ext, "yml" | "yaml")) =>
        {
            (Os, Manifest)
        }
        _ if matches!(ext, "csproj" | "fsproj" | "vbproj") => (Dotnet, Manifest),
        _ if NODE_EXT.contains(&ext) => (Node, Source),
        _ => match ext {
            "py" => (Python, Source),
            "go" => (Go, Source),
            "rs" => (Rust, Source),
            "php" => (Php, Source),
            "rb" | "rake" | "ru" => (Ruby, Source),
            "cs" | "fs" | "vb" => (Dotnet, Source),
            "dart" => (Dart, Source),
            _ => return None,
        },
    })
}

impl Repo {
    /// Steps that need every file read first: Gradle catalog references, packages frameworks load themselves.
    fn finish(&mut self) {
        if let Some(e) = self.ecos.get_mut(&Ecosystem::Java) {
            java::resolve_catalog(e);
        }
        for e in self.ecos.values_mut().filter(|e| e.lock_needs_graph) {
            reachable_from_prod(e);
        }
        if let Some(e) = self.ecos.get_mut(&Ecosystem::Node) {
            node::implied(e);
        }
    }

    fn read(&mut self, (eco, kind): (Ecosystem, Kind), name: &str, rel: &str, text: &str) -> Result<(), String> {
        if let Kind::Source = kind {
            self.files_scanned += 1;
            if eco == Ecosystem::Ruby && text.contains("Bundler.require") {
                self.bundler_require = true;
            }
            let found: Vec<String> = match eco {
                Ecosystem::Node => node::imports(text),
                Ecosystem::Python => python::imports(text).into_iter().collect(),
                Ecosystem::Go => go::imports(text),
                Ecosystem::Rust => rust::imports(text),
                Ecosystem::Php => php::imports(text),
                Ecosystem::Ruby => ruby::imports(text),
                Ecosystem::Dotnet => dotnet::imports(text),
                Ecosystem::Dart => dart::imports(text),
                _ => vec![],
            };
            let e = self.ecos.entry(eco).or_default();
            let ext = name.rsplit('.').next().unwrap_or_default();
            if let Some(p) = node::implied_by_extension(ext).filter(|_| eco == Ecosystem::Node) {
                e.auto_loaded.entry(p.into()).or_insert_with(|| format!("{ext} files"));
            }
            for m in found {
                e.imports.entry(m).or_default().insert(rel.to_string());
            }
            return Ok(());
        }
        let e = self.ecos.entry(eco).or_default();
        match name {
            "package.json" => node::node_manifest(e, text),
            "package-lock.json" | "npm-shrinkwrap.json" => node::npm_lock(e, text),
            "pnpm-lock.yaml" => node::pnpm_lock(e, text),
            "bun.lock" => {
                node::bun_lock(e, text);
                Ok(())
            }
            "yarn.lock" => {
                node::yarn_lock(e, text);
                Ok(())
            }
            "poetry.lock" | "uv.lock" | "pdm.lock" => python::python_lock(e, text),
            _ if name.starts_with("pylock.") => python::python_lock(e, text),
            "pyproject.toml" => python::pyproject(e, text),
            "Pipfile" => python::pipfile(e, text),
            "Pipfile.lock" => python::pipfile_lock(e, text),
            "setup.cfg" => {
                python::setup_cfg(e, text);
                Ok(())
            }
            "setup.py" => {
                python::setup_py(e, text);
                Ok(())
            }
            "environment.yml" | "environment.yaml" => python::conda_env(e, text),
            _ if eco == Ecosystem::Python => {
                // Whole words of the name: `requirements-dev.txt`, `test.in`, not `requirements-docker.txt`.
                let dev = name
                    .split(['-', '_', '.', '/'])
                    .any(|w| matches!(w, "dev" | "develop" | "test" | "tests" | "lint" | "doc" | "docs"));
                python::requirements(e, text, dev);
                Ok(())
            }
            "go.mod" => {
                go::go_mod(e, text);
                Ok(())
            }
            "Cargo.toml" => rust::cargo_toml(e, text),
            "Cargo.lock" => rust::cargo_lock(e, text),
            "composer.json" => php::composer_json(e, text),
            "composer.lock" => php::composer_lock(e, text),
            "Gemfile" | "gems.rb" => {
                let auto = ruby::gemfile(e, text);
                self.ruby_auto.extend(auto);
                Ok(())
            }
            _ if name.ends_with(".gemspec") => {
                ruby::gemspec(e, text);
                Ok(())
            }
            "Gemfile.lock" | "gems.locked" => {
                ruby::gemfile_lock(e, text);
                Ok(())
            }
            "packages.lock.json" => dotnet::nuget_lock(e, text),
            "pom.xml" => {
                java::pom(e, text);
                Ok(())
            }
            "build.gradle" | "build.gradle.kts" => {
                java::gradle(e, text);
                Ok(())
            }
            "build.sbt" => {
                java::sbt(e, text);
                Ok(())
            }
            _ if name.ends_with(".versions.toml") => java::version_catalog(e, name, text),
            "gradle.lockfile" => {
                java::gradle_lock(e, text);
                Ok(())
            }
            "pubspec.yaml" => dart::pubspec(e, text),
            "pubspec.lock" => dart::pubspec_lock(e, text),
            "mix.exs" => {
                elixir::mix_exs(e, text);
                Ok(())
            }
            "mix.lock" => {
                elixir::mix_lock(e, text);
                Ok(())
            }
            _ if eco == Ecosystem::Dotnet => {
                dotnet::dotnet_project(e, text);
                Ok(())
            }
            _ if eco == Ecosystem::Os => {
                if name.ends_with(".yml") || name.ends_with(".yaml") {
                    os::compose(e, rel, text);
                } else {
                    os::dockerfile(e, rel, text);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn facts(&self, eco: Ecosystem, package: &str) -> Facts {
        let empty = Eco::default();
        let e = self.ecos.get(&eco).unwrap_or(&empty);
        let key = normalize(eco, package);
        let os_base = |set: &HashSet<String>| set.iter().any(|n| key == *n || key.starts_with(&format!("{n}-")));
        let dependency_scope = if eco == Ecosystem::Os {
            // Every OS package a scanner reports is in the image; installed or the base image means we chose it.
            if os_base(&e.prod) { Scope::Direct } else { Scope::Transitive }
        } else if e.prod.contains(&key) {
            Scope::Direct
        } else if e.dev.contains(&key) && !e.locked_prod.contains(&key) {
            // Declared for dev, and no production dependency pulls it in (else it's transitive below).
            Scope::DevOnly
        } else if e.locked_prod.contains(&key) {
            Scope::Transitive
        } else if e.locked_dev.contains(&key) {
            Scope::DevOnly
        } else {
            Scope::NotFound
        };
        let mut import_check = eco.checks_imports();
        let mut matched: BTreeSet<String> = match eco {
            Ecosystem::Python => python::module_candidates(&key)
                .iter()
                .filter_map(|n| e.imports.get(n))
                .flatten()
                .cloned()
                .collect(),
            Ecosystem::Go => e
                .imports
                .iter()
                .filter(|(m, _)| *m == &key || m.starts_with(&format!("{key}/")))
                .flat_map(|(_, f)| f.iter().cloned())
                .collect(),
            Ecosystem::Php => match e.namespaces.get(&key) {
                Some(prefixes) => e
                    .imports
                    .iter()
                    .filter(|(m, _)| prefixes.iter().any(|p| format!("{m}\\").starts_with(p.as_str())))
                    .flat_map(|(_, f)| f.iter().cloned())
                    .collect(),
                None => {
                    import_check = false;
                    BTreeSet::new()
                }
            },
            Ecosystem::Ruby => ruby::ruby_names(&key)
                .iter()
                .filter_map(|n| e.imports.get(n))
                .flatten()
                .cloned()
                .collect(),
            Ecosystem::Dotnet => e
                .imports
                .iter()
                .filter(|(ns, _)| *ns == &key || key.starts_with(&format!("{ns}.")) || ns.starts_with(&format!("{key}.")))
                .flat_map(|(_, f)| f.iter().cloned())
                .collect(),
            Ecosystem::Os => e
                .imports
                .iter()
                .filter(|(w, _)| w.len() > 2 && (key == **w || key.starts_with(&format!("{w}-"))))
                .flat_map(|(_, f)| f.iter().cloned())
                .collect(),
            // A crate's library name can differ from its package name: `md-5` is `md5::`, `sha-1` is `sha1::`.
            Ecosystem::Rust => e
                .imports
                .iter()
                .filter(|(m, _)| *m == &key || m.replace('_', "") == key.replace('_', ""))
                .flat_map(|(_, f)| f.iter().cloned())
                .collect(),
            _ => e.imports.get(&key).into_iter().flatten().cloned().collect(),
        };
        if let Some(why) = e.auto_loaded.get(&key) {
            matched.insert(why.clone());
        }
        if eco == Ecosystem::Ruby && self.bundler_require && self.ruby_auto.contains(&key) {
            matched.insert("Bundler.require".into());
        }
        // A `-sys` crate links native code into whichever crate depends on it, with or without a `use`.
        let linked = eco == Ecosystem::Rust && key.ends_with("_sys");
        Facts {
            in_lockfile: e.locked_prod.contains(&key) || e.locked_dev.contains(&key),
            dependency_scope,
            imported_in_prod: !matched.is_empty() || linked,
            matched_files_count: matched.len(),
            matched_files: matched.into_iter().collect(),
            import_check,
        }
    }
}

/// The key a package is stored under, the same for manifests, lockfiles and scanner reports.
pub(crate) fn normalize(eco: Ecosystem, name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match eco {
        Ecosystem::Python => python::pep503(name),
        Ecosystem::Rust => lower.replace('-', "_"),
        Ecosystem::Java => match lower.split_once(':') {
            Some((g, a)) => java::coord(g, a),
            None => lower,
        },
        _ => lower,
    }
}

/// Every regular file under `dir`. Directory symlinks are never followed (no loops, no escaping the checkout); a
/// file symlink is kept when its target is a file inside `root`.
fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let ty = entry.file_type()?;
        if ty.is_dir() {
            if !name.starts_with('.') && !SKIP_DIRS.contains(&name.as_ref()) {
                walk(root, &entry.path(), out)?;
            }
        } else if ty.is_file() || (ty.is_symlink() && entry.path().canonicalize().is_ok_and(|t| t.starts_with(root) && t.is_file())) {
            out.push(entry.path());
        }
    }
    Ok(())
}

/// Lockfiles without dev markers: a locked package is dev-only when the dev dependencies reach it (through `graph`)
/// and the production ones don't. Anything neither reaches stays in `locked_prod` (transitive, undecided): a
/// production manifest that wasn't read must never turn its dependencies into dev-only ones.
fn reachable_from_prod(e: &mut Eco) {
    let reach = |roots: &HashSet<String>| {
        let mut seen: HashSet<String> = HashSet::new();
        let mut stack: Vec<String> = roots.iter().cloned().collect();
        while let Some(p) = stack.pop() {
            if seen.insert(p.clone()) {
                stack.extend(e.graph.get(&p).into_iter().flatten().cloned());
            }
        }
        seen
    };
    let (from_prod, from_dev) = (reach(&e.prod), reach(&e.dev));
    let dev_only: Vec<String> = e
        .locked_prod
        .iter()
        .filter(|p| from_dev.contains(*p) && !from_prod.contains(*p))
        .cloned()
        .collect();
    for p in dev_only {
        e.locked_prod.remove(&p);
        e.locked_dev.insert(p);
    }
}

fn is_test_path(rel: &str) -> bool {
    let mut parts = rel.split('/').collect::<Vec<_>>();
    let file = parts.pop().unwrap_or_default();
    parts.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        // .NET test projects: `MyApp.Tests/`.
        TEST_DIRS.contains(&p.as_str()) || p.ends_with(".tests") || p.ends_with(".test")
    }) || file.contains(".spec.")
        || file.contains(".test.")
        || file.ends_with("_test.go")
        || file.ends_with("_spec.rb")
        || file.ends_with("_test.rb")
        || file.ends_with("_test.dart")
        || (file.ends_with(".py") && (file.starts_with("test_") || file.ends_with("_test.py") || file == "conftest.py"))
}
