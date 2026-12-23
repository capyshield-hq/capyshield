use crate::Eco;
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Managed versions, build plugins and a dependency's `<exclusions>` (whose `groupId`/`artifactId` are not the
/// dependency's own).
static POM_STRIP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<dependencyManagement>.*?</dependencyManagement>|<build>.*?</build>|<exclusions>.*?</exclusions>").unwrap()
});
static POM_DEP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<dependency>(.*?)</dependency>").unwrap());
static POM_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<(groupId|artifactId|scope)>\s*([^<\s]+)").unwrap());
/// `implementation("g:a:v")`, `testImplementation 'g:a:v'`.
static GRADLE_DEP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b(\w+)\s*\(?\s*["']([^"':\s]+):([^"':\s$]+)(?::[^"']*)?["']"#).unwrap());
/// `implementation(kotlin("reflect"))` is `org.jetbrains.kotlin:kotlin-reflect`.
static GRADLE_KOTLIN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\b(\w+)\s*\(\s*kotlin\(\s*"([\w-]+)""#).unwrap());
/// `implementation(libs.androidx.core.ktx)`: a version-catalog library.
static GRADLE_CATALOG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(\w+)\s*\(?\s*(libs(?:\.\w+)+)").unwrap());
/// sbt: `"g" %% "a" % "v" % Test`.
static SBT_DEP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""([^"]+)"\s*%{1,3}\s*"([^"]+)"\s*%\s*"[^"]*"([^,\n)]*)"#).unwrap());
/// A test block's name at the start of a line: `test {`, `testFixtures {`, `commonTest.dependencies {`,
/// `val jvmTest by getting {`, `getByName("androidTest") {`. Not `if (useLatest) {`.
static TEST_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*(?:val\s+|getByName\(\s*"|named\(\s*")?(?:test\w*|\w+Test\w*)\b"#).unwrap());
/// sbt test configurations: `% Test`, `% "test"`, `% IntegrationTest`, `% "it"`.
static SBT_TEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"%\s*(?:Test\b|IntegrationTest\b|"test"|"it")"#).unwrap());
static SCALA_SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"_(2\.1[0-3]|3)$").unwrap());

/// `group:artifact`, lowercase, without the Scala version suffix (`akka-actor_2.13`), which sbt's `%%` adds and
/// scanners report.
pub(crate) fn coord(group: &str, artifact: &str) -> String {
    let artifact = artifact.to_ascii_lowercase();
    format!("{}:{}", group.to_ascii_lowercase(), SCALA_SUFFIX.replace(&artifact, ""))
}

/// Key `group:artifact`. Only `test` scope is dev: `provided` code still runs, supplied by the server.
pub(crate) fn pom(e: &mut Eco, text: &str) {
    let text = POM_STRIP.replace_all(text, "");
    for dep in POM_DEP.captures_iter(&text) {
        let tags: HashMap<&str, &str> = POM_TAG
            .captures_iter(&dep[1])
            .map(|t| (t.get(1).unwrap().as_str(), t.get(2).unwrap().as_str()))
            .collect();
        let (Some(g), Some(a)) = (tags.get("groupId"), tags.get("artifactId")) else {
            continue;
        };
        (if tags.get("scope") == Some(&"test") {
            &mut e.dev
        } else {
            &mut e.prod
        })
        .insert(coord(g, a));
    }
}

/// Configurations whose dependencies never reach a release build: tests, the build script's own classpath,
/// annotation processors (`kapt`, `ksp`) and debug-only builds (`debugImplementation`).
pub(crate) fn gradle_dev(configuration: &str) -> bool {
    let c = configuration.to_ascii_lowercase();
    c.contains("test") || c.contains("debug") || c == "classpath" || ["kapt", "ksp", "annotationprocessor"].iter().any(|p| c.starts_with(p))
}

/// Dependencies in `build.gradle` / `build.gradle.kts`. A dependency inside a test block (`testFixtures { }`,
/// Kotlin Multiplatform `commonTest { }`, `val jvmTest by getting { }`) is dev whatever its configuration.
/// Catalog references are recorded and resolved once every `*.versions.toml` has been read.
pub(crate) fn gradle(e: &mut Eco, text: &str) {
    let mut blocks: Vec<bool> = vec![];
    for line in text.lines() {
        let in_test = blocks.iter().any(|t| *t);
        let mut add = |config: &str, key: String| {
            let dev = in_test || gradle_dev(config);
            (if dev { &mut e.dev } else { &mut e.prod }).insert(key);
        };
        for c in GRADLE_DEP.captures_iter(line) {
            add(&c[1], coord(&c[2], &c[3]));
        }
        for c in GRADLE_KOTLIN.captures_iter(line) {
            add(&c[1], format!("org.jetbrains.kotlin:kotlin-{}", c[2].to_ascii_lowercase()));
        }
        for c in GRADLE_CATALOG.captures_iter(line) {
            let accessor = c[2].to_ascii_lowercase();
            if ["libs.versions.", "libs.plugins.", "libs.bundles."]
                .iter()
                .any(|p| accessor.starts_with(p))
            {
                continue;
            }
            let dev = in_test || gradle_dev(&c[1]);
            // Prod wins when one build file uses it in main and another only in tests.
            let entry = e.catalog_refs.entry(accessor).or_insert(dev);
            *entry &= dev;
        }
        let test_block = TEST_BLOCK.is_match(line);
        for ch in line.chars() {
            match ch {
                '{' => blocks.push(test_block),
                '}' => {
                    blocks.pop();
                }
                _ => {}
            }
        }
    }
}

/// Gradle version catalog (`gradle/libs.versions.toml`): `[libraries]` alias -> `group:artifact`, keyed by the
/// accessor build files use (`androidx-core-ktx` -> `libs.androidx.core.ktx`).
pub(crate) fn version_catalog(e: &mut Eco, name: &str, text: &str) -> Result<(), String> {
    let v: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    let catalog = name.split('.').next().unwrap_or("libs");
    for (alias, lib) in v.get("libraries").and_then(|l| l.as_table()).into_iter().flatten() {
        let module = match lib {
            toml::Value::String(s) => Some(s.clone()),
            t => t.get("module").and_then(|m| m.as_str()).map(str::to_string).or_else(|| {
                let (g, n) = (t.get("group")?.as_str()?, t.get("name")?.as_str()?);
                Some(format!("{g}:{n}"))
            }),
        };
        let Some(module) = module else { continue };
        let mut parts = module.split(':');
        let (Some(g), Some(a)) = (parts.next(), parts.next()) else {
            continue;
        };
        let accessor = format!("{catalog}.{}", alias.replace(['-', '_'], ".")).to_ascii_lowercase();
        e.catalog.insert(accessor, coord(g, a));
    }
    Ok(())
}

/// Turn the catalog references the build files made into scoped dependencies.
pub(crate) fn resolve_catalog(e: &mut Eco) {
    for (accessor, dev) in std::mem::take(&mut e.catalog_refs) {
        if let Some(key) = e.catalog.get(&accessor).cloned() {
            (if dev { &mut e.dev } else { &mut e.prod }).insert(key);
        }
    }
}

/// `g:a:v=compileClasspath,testRuntimeClasspath`: dev when every classpath is a test one.
pub(crate) fn gradle_lock(e: &mut Eco, text: &str) {
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.starts_with("empty=")) {
        let Some((c, confs)) = line.split_once('=') else { continue };
        let mut parts = c.split(':');
        let (Some(g), Some(a)) = (parts.next(), parts.next()) else {
            continue;
        };
        let dev = confs.split(',').all(gradle_dev);
        (if dev { &mut e.locked_dev } else { &mut e.locked_prod }).insert(coord(g, a));
    }
}

/// sbt `build.sbt`: `% Test` / `% "test"` / `% IntegrationTest` is dev.
pub(crate) fn sbt(e: &mut Eco, text: &str) {
    for c in SBT_DEP.captures_iter(text) {
        let dev = SBT_TEST.is_match(&c[3]);
        (if dev { &mut e.dev } else { &mut e.prod }).insert(coord(&c[1], &c[2]));
    }
}
