// Reachability reads manifests, lockfiles, Dockerfiles and source files from the repository being scanned, which
// may be untrusted (the GitHub App scans checkouts it doesn't control). The first byte picks the file type, the rest
// is its contents; every fact lookup then runs on the result.
#![no_main]
use capyshield_reach::{Ecosystem, analyze_file};
use libfuzzer_sys::fuzz_target;

const FILES: &[&str] = &[
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "src/app.tsx",
    "pyproject.toml", "poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "Pipfile", "Pipfile.lock",
    "requirements.txt", "requirements/dev.in", "setup.cfg", "setup.py", "environment.yml", "app.py",
    "go.mod", "main.go", "Cargo.toml", "Cargo.lock", "main.rs", "composer.json", "composer.lock", "App.php",
    "Gemfile", "Gemfile.lock", "app.gemspec", "app.rb", "App.csproj", "packages.config", "packages.lock.json",
    "Program.cs", "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "gradle/libs.versions.toml",
    "build.sbt", "pubspec.yaml", "pubspec.lock", "main.dart", "mix.exs", "mix.lock", "Dockerfile",
    "docker-compose.yml",
];

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else { return };
    let Ok(text) = std::str::from_utf8(rest) else { return };
    if let Ok(repo) = analyze_file(FILES[pick as usize % FILES.len()], text) {
        for eco in Ecosystem::ALL {
            for package in ["", "x", "x-sys", "a:b", "a/b", "@a/b", "nginx", "linux-image-6"] {
                let _ = repo.facts(eco, package);
            }
        }
    }
});
