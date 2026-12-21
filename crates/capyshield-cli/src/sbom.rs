//! `capyshield sbom`: lockfile-based CycloneDX 1.6 / SPDX 2.3 generation, fully offline.
//! Supported lockfiles (in the given directory): `Cargo.lock`, `package-lock.json`,
//! `poetry.lock`, `requirements.txt`, `go.mod`. License fields are emitted only when the
//! lockfile records them (npm records them sometimes; the others normally do not).

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Component {
    pub name: String,
    pub version: String,
    /// package-url, e.g. `pkg:cargo/serde@1.0.0`
    pub purl: String,
    pub licenses: Vec<String>,
    /// Declared by the project itself (root package member / root deps), where known.
    pub direct: bool,
}

/// `(from_key, to_key)` where a key is `{name}@{version}`.
pub type Edge = (String, String);

pub fn key(c: &Component) -> String {
    format!("{}@{}", c.name, c.version)
}

fn purl(eco: &str, name: &str, version: &str) -> String {
    let name = match eco {
        "npm" => name.replace('@', "%40"),
        "pypi" => name.to_ascii_lowercase().replace(['-', '_', '.'], "-"),
        _ => name.to_string(),
    };
    format!("pkg:{eco}/{name}@{version}")
}

/// Components, dependency edges and the ecosystem names found.
pub type Inventory = (Vec<Component>, Vec<Edge>, Vec<String>);

/// Generate components (deduplicated, sorted) and dependency edges from every supported
/// lockfile in `root`.
pub fn generate(root: &Path) -> Result<Inventory, String> {
    let mut comps: Vec<Component> = vec![];
    let mut edges: Vec<Edge> = vec![];
    let mut ecos: Vec<String> = vec![];
    // Lockfiles go through the shared capped reader, and symlinks are skipped: `scan`/`report` run on
    // untrusted checkouts, where a symlinked "Cargo.lock" could point outside the repo (or at /dev/zero).
    let read = |name: &str| {
        let path = root.join(name);
        let link = path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink());
        if link { None } else { crate::scan::read_text(&path) }
    };
    if let Some(text) = read("Cargo.lock") {
        let (c, e) = parse_cargo_lock(&text)?;
        comps.extend(c);
        edges.extend(e);
        ecos.push("cargo".into());
    }
    if let Some(text) = read("package-lock.json") {
        let (c, e) = parse_package_lock(&text)?;
        comps.extend(c);
        edges.extend(e);
        ecos.push("npm".into());
    }
    if let Some(text) = read("poetry.lock") {
        let (c, e) = parse_poetry_lock(&text)?;
        comps.extend(c);
        edges.extend(e);
        ecos.push("pypi".into());
    }
    if let Some(text) = read("requirements.txt") {
        comps.extend(parse_requirements(&text));
        ecos.push("pypi".into());
    }
    if let Some(text) = read("go.mod") {
        comps.extend(parse_go_mod(&text));
        ecos.push("golang".into());
    }
    if ecos.is_empty() {
        return Err(format!(
            "{}: no supported lockfile found (looked for Cargo.lock, package-lock.json, poetry.lock, requirements.txt, go.mod)",
            root.display()
        ));
    }
    // One component per purl (e.g. poetry.lock `Django` plus requirements.txt `django`): duplicate
    // bom-refs/SPDXIDs make the document invalid.
    let mut by_purl: std::collections::BTreeMap<String, Component> = std::collections::BTreeMap::new();
    for c in comps {
        match by_purl.get_mut(&c.purl) {
            Some(seen) => {
                seen.direct |= c.direct;
                for l in c.licenses {
                    if !seen.licenses.contains(&l) {
                        seen.licenses.push(l);
                    }
                }
            }
            None => {
                by_purl.insert(c.purl.clone(), c);
            }
        }
    }
    let mut comps: Vec<Component> = by_purl.into_values().collect();
    comps.sort();
    edges.sort();
    edges.dedup();
    ecos.sort();
    ecos.dedup();
    Ok((comps, edges, ecos))
}

/// Parse error without the offending source line: a "lockfile" may be any file (or a secret).
fn toml_error(name: &str, text: &str, e: &toml::de::Error) -> String {
    match e.span() {
        Some(span) => format!("{name}: line {}: {}", text[..span.start].lines().count().max(1), e.message()),
        None => format!("{name}: {}", e.message()),
    }
}

pub fn parse_cargo_lock(text: &str) -> Result<(Vec<Component>, Vec<Edge>), String> {
    let doc: toml::Value = toml::from_str(text).map_err(|e| toml_error("Cargo.lock", text, &e))?;
    let pkgs = doc.get("package").and_then(toml::Value::as_array).cloned().unwrap_or_default();
    let mut comps = vec![];
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new(); // name -> versions
    for p in &pkgs {
        let (Some(name), Some(version)) = (
            p.get("name").and_then(toml::Value::as_str),
            p.get("version").and_then(toml::Value::as_str),
        ) else {
            continue;
        };
        let source = p.get("source").and_then(toml::Value::as_str).unwrap_or("");
        let direct = source.is_empty(); // workspace members carry no source
        comps.push(Component {
            name: name.into(),
            version: version.into(),
            purl: purl("cargo", name, version),
            licenses: vec![],
            direct,
        });
        by_name.entry(name.into()).or_default().push(version.into());
    }
    let mut edges = vec![];
    for p in &pkgs {
        let (Some(name), Some(version)) = (
            p.get("name").and_then(toml::Value::as_str),
            p.get("version").and_then(toml::Value::as_str),
        ) else {
            continue;
        };
        for dep in p.get("dependencies").and_then(toml::Value::as_array).cloned().unwrap_or_default() {
            let Some(dep) = dep.as_str() else { continue };
            // "name version (source)" | "name version" | "name"
            let parts: Vec<&str> = dep.split_whitespace().collect();
            let (dname, dver) = match parts.len() {
                0 => continue,
                1 => {
                    let vs = by_name.get(parts[0]).cloned().unwrap_or_default();
                    if vs.len() != 1 {
                        continue;
                    }
                    (parts[0], vs[0].clone())
                }
                _ => (parts[0], parts[1].trim_matches(|c| c == '(').to_string()),
            };
            if by_name.get(dname).is_some_and(|vs| vs.contains(&dver)) {
                edges.push((format!("{name}@{version}"), format!("{dname}@{dver}")));
            }
        }
    }
    Ok((comps, edges))
}

pub fn parse_package_lock(text: &str) -> Result<(Vec<Component>, Vec<Edge>), String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("package-lock.json: {e}"))?;
    // npm >=7: `packages` keyed by install path. Older: nested `dependencies`.
    let mut comps: Vec<Component> = vec![];
    let mut edges: Vec<Edge> = vec![];
    let mut by_key: BTreeMap<String, String> = BTreeMap::new(); // install path -> {name}@{version}
    if let Some(packages) = doc.get("packages").and_then(Value::as_object) {
        for (path, info) in packages {
            if path.is_empty() {
                continue; // the root project itself
            }
            let name = info
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| path.rsplit("node_modules/").next().unwrap_or(path).to_string());
            let version = info.get("version").and_then(Value::as_str).unwrap_or("").to_string();
            if version.is_empty() {
                continue;
            }
            let licenses = info
                .get("license")
                .and_then(Value::as_str)
                .map(|l| vec![l.to_string()])
                .or_else(|| {
                    info.get("licenses")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                })
                .unwrap_or_default();
            by_key.insert(path.clone(), format!("{name}@{version}"));
            let component_purl = purl("npm", &name, &version);
            comps.push(Component {
                name,
                version,
                purl: component_purl,
                licenses,
                direct: false,
            });
        }
        // Resolve each declared dependency against the install tree (nearest node_modules wins).
        let resolve = |from_path: &str, dep: &str| -> Option<String> {
            let mut cur = from_path.to_string();
            loop {
                let cand = if cur.is_empty() {
                    format!("node_modules/{dep}")
                } else {
                    format!("{cur}/node_modules/{dep}")
                };
                if by_key.contains_key(&cand) {
                    return by_key.get(&cand).cloned();
                }
                match cur.rsplit_once("/node_modules/") {
                    Some((parent, _)) => cur = parent.to_string(),
                    None => return by_key.get(&format!("node_modules/{dep}")).cloned(),
                }
            }
        };
        for (path, info) in packages {
            let Some(from) = by_key.get(path) else { continue };
            if let Some(deps) = info.get("dependencies").and_then(Value::as_object) {
                for dep in deps.keys() {
                    // Workspace links (file:…) are not registry keys; resolve() just misses them.
                    if let Some(to) = resolve(path, dep) {
                        edges.push((from.clone(), to));
                    }
                }
            }
        }
        if let Some(root) = packages.get("")
            && let Some(deps) = root.get("dependencies").and_then(Value::as_object)
        {
            for c in &mut comps {
                if deps.contains_key(&c.name) {
                    c.direct = true;
                }
            }
        }
    } else if let Some(deps) = doc.get("dependencies").and_then(Value::as_object) {
        fn walk(deps: &serde_json::Map<String, Value>, comps: &mut Vec<Component>, edges: &mut Vec<Edge>, parent: Option<String>) {
            for (name, info) in deps {
                let version = info.get("version").and_then(Value::as_str).unwrap_or("").to_string();
                if version.is_empty() {
                    continue;
                }
                let key = format!("{name}@{version}");
                comps.push(Component {
                    name: name.clone(),
                    version: version.clone(),
                    purl: purl("npm", name, &version),
                    licenses: info
                        .get("license")
                        .and_then(Value::as_str)
                        .map(|l| vec![l.to_string()])
                        .unwrap_or_default(),
                    direct: parent.is_none(),
                });
                if let Some(p) = &parent {
                    edges.push((p.clone(), key.clone()));
                }
                if let Some(sub) = info.get("dependencies").and_then(Value::as_object) {
                    walk(sub, comps, edges, Some(key));
                }
            }
        }
        walk(deps, &mut comps, &mut edges, None);
    }
    Ok((comps, edges))
}

pub fn parse_poetry_lock(text: &str) -> Result<(Vec<Component>, Vec<Edge>), String> {
    let doc: toml::Value = toml::from_str(text).map_err(|e| toml_error("poetry.lock", text, &e))?;
    let pkgs = doc.get("package").and_then(toml::Value::as_array).cloned().unwrap_or_default();
    let mut comps = vec![];
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for p in &pkgs {
        let (Some(name), Some(version)) = (
            p.get("name").and_then(toml::Value::as_str),
            p.get("version").and_then(toml::Value::as_str),
        ) else {
            continue;
        };
        by_name.entry(name.to_ascii_lowercase()).or_insert_with(|| version.into());
        comps.push(Component {
            name: name.into(),
            version: version.into(),
            purl: purl("pypi", name, version),
            licenses: p
                .get("license")
                .and_then(toml::Value::as_str)
                .map(|l| vec![l.to_string()])
                .unwrap_or_default(),
            direct: false,
        });
    }
    let mut edges = vec![];
    for p in &pkgs {
        let (Some(name), Some(version)) = (
            p.get("name").and_then(toml::Value::as_str),
            p.get("version").and_then(toml::Value::as_str),
        ) else {
            continue;
        };
        if let Some(deps) = p.get("dependencies").and_then(toml::Value::as_table) {
            for dep in deps.keys() {
                if let Some(dv) = by_name.get(&dep.to_ascii_lowercase()) {
                    edges.push((format!("{name}@{version}"), format!("{dep}@{dv}")));
                }
            }
        }
    }
    Ok((comps, edges))
}

pub fn parse_requirements(text: &str) -> Vec<Component> {
    let mut out = vec![];
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue; // options and VCS/URL references are not pinned components
        }
        // Only exact pins (`==`, `===`) name a version; ranges like `>=1.2` or `~=1.2` do not.
        let Some((name, rest)) = line.split_once("==") else {
            continue;
        };
        let version = rest.trim_start_matches('=').split([' ', ';', ',', '[']).next().unwrap_or("").trim();
        if name.trim().is_empty() || version.is_empty() {
            continue;
        }
        let name = name.trim().trim_end_matches('[').split('[').next().unwrap_or(name.trim());
        out.push(Component {
            name: name.into(),
            version: version.into(),
            purl: purl("pypi", name, version),
            licenses: vec![],
            direct: true,
        });
    }
    out
}

pub fn parse_go_mod(text: &str) -> Vec<Component> {
    let mut out = vec![];
    let mut in_require = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line == "require (" {
            in_require = true;
            continue;
        }
        if in_require && line == ")" {
            in_require = false;
            continue;
        }
        let body = if let Some(rest) = line.strip_prefix("require ") {
            rest
        } else if in_require {
            line
        } else {
            continue;
        };
        let mut parts = body.split_whitespace();
        let (Some(name), Some(version)) = (parts.next(), parts.next()) else {
            continue;
        };
        let direct = !body.contains("// indirect") && !raw.contains("// indirect");
        out.push(Component {
            name: name.into(),
            // Go module versions keep their `v` prefix (as in go.mod, purl and OSV).
            version: version.into(),
            purl: purl("golang", name, version),
            licenses: vec![],
            direct,
        });
    }
    out
}

// --- Serializers ----------------------------------------------------------

fn serial(content: &Value) -> String {
    let mut b: [u8; 16] = Sha256::digest(content.to_string()).as_slice()[..16].try_into().unwrap();
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!("urn:uuid:{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// CycloneDX `license.id` must be a single SPDX id; expressions and free text go elsewhere.
fn cdx_license(l: &str) -> Value {
    if l.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b)) {
        json!({ "license": { "id": l } })
    } else if [" OR ", " AND ", " WITH "].iter().any(|op| l.contains(op)) {
        json!({ "expression": l })
    } else {
        json!({ "license": { "name": l } })
    }
}

pub fn cyclonedx(comps: &[Component], edges: &[Edge], timestamp: &str) -> Value {
    let by_key: BTreeMap<String, &Component> = comps.iter().map(|c| (key(c), c)).collect();
    let components: Vec<Value> = comps
        .iter()
        .map(|c| {
            let mut v = json!({
                "type": "library", "bom-ref": c.purl, "name": c.name, "version": c.version, "purl": c.purl,
                "scope": "required",
            });
            if !c.licenses.is_empty() {
                v["licenses"] = json!(c.licenses.iter().map(|l| cdx_license(l)).collect::<Vec<_>>());
            }
            v
        })
        .collect();
    let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for c in comps {
        deps.entry(c.purl.clone()).or_default();
    }
    for (from, to) in edges {
        if let (Some(f), Some(t)) = (by_key.get(from), by_key.get(to)) {
            deps.entry(f.purl.clone()).or_default().insert(t.purl.clone());
        }
    }
    let dependencies: Vec<Value> = deps.into_iter().map(|(r, ds)| json!({ "ref": r, "dependsOn": ds })).collect();
    let body = json!({ "timestamp": timestamp, "components": components, "dependencies": dependencies });
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial(&body),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{ "type": "application", "name": "capyshield", "version": env!("CARGO_PKG_VERSION") }] },
        },
        "components": components,
        "dependencies": dependencies,
    })
}

pub fn spdx(comps: &[Component], edges: &[Edge], timestamp: &str, doc_name: &str) -> Value {
    let by_key: BTreeMap<String, &Component> = comps.iter().map(|c| (key(c), c)).collect();
    // SPDXID allows only `[A-Za-z0-9.-]`; purls may carry `_`, `%`, `+`, ...
    let id_of = |c: &Component| {
        let id: String = c.purl.chars().map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' }).collect();
        format!("SPDXRef-Package-{id}")
    };
    let packages: Vec<Value> = comps
        .iter()
        .map(|c| {
            let license = if c.licenses.is_empty() {
                "NOASSERTION".to_string()
            } else {
                c.licenses.join(" AND ")
            };
            let mut v = json!({
                "SPDXID": id_of(c),
                "name": c.name,
                "versionInfo": c.version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": false,
                "licenseConcluded": license.clone(),
                "licenseDeclared": license,
                "externalRefs": [{ "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c.purl }],
            });
            if c.direct {
                v["primaryPackagePurpose"] = json!("APPLICATION");
            }
            v
        })
        .collect();
    let mut relationships: Vec<Value> = comps
        .iter()
        .filter(|c| c.direct)
        .map(|c| json!({ "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": id_of(c) }))
        .collect();
    if relationships.is_empty() {
        // No known direct deps: the document describes every package.
        relationships = comps
            .iter()
            .map(|c| json!({ "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": id_of(c) }))
            .collect();
    }
    for (from, to) in edges {
        if let (Some(f), Some(t)) = (by_key.get(from), by_key.get(to)) {
            relationships.push(json!({ "spdxElementId": id_of(f), "relationshipType": "DEPENDS_ON", "relatedSpdxElement": id_of(t) }));
        }
    }
    let body = json!({ "packages": packages, "relationships": relationships });
    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": doc_name,
        "documentNamespace": format!("https://capyshield.com/sbom/{}", serial(&body)),
        "creationInfo": { "created": timestamp, "creators": [format!("Tool: capyshield-{}", env!("CARGO_PKG_VERSION"))] },
        "packages": packages,
        "relationships": relationships,
    })
}

/// Install commands for `capyshield pq` when none is given: one per ecosystem found at `root`, chosen by its lockfile.
/// Within an ecosystem the first lockfile in this order wins (`uv.lock` over an exported `requirements.txt`); the
/// others are returned as ignored, so the caller can say so. Symlinks don't count (an untrusted checkout).
pub fn install_commands(root: &Path) -> (Vec<(&'static str, &'static str)>, Vec<&'static str>) {
    const GROUPS: &[&[(&str, &str)]] = &[
        &[
            ("package-lock.json", "npm ci"),
            ("pnpm-lock.yaml", "pnpm install --frozen-lockfile"),
            ("yarn.lock", "yarn install --immutable"),
            ("bun.lock", "bun install --frozen-lockfile"),
            ("bun.lockb", "bun install --frozen-lockfile"),
        ],
        &[
            ("uv.lock", "uv sync --frozen"),
            ("poetry.lock", "poetry install --no-root"),
            ("Pipfile.lock", "pipenv sync"),
            ("requirements.txt", "pip install -r requirements.txt"),
        ],
        &[("Cargo.lock", "cargo fetch")],
        &[("go.mod", "go mod download")],
        &[("Gemfile.lock", "bundle install")],
        &[("composer.lock", "composer install")],
        &[
            ("pom.xml", "mvn -q dependency:resolve"),
            ("gradlew", "./gradlew dependencies"),
            ("build.gradle", "gradle dependencies"),
            ("build.gradle.kts", "gradle dependencies"),
        ],
    ];
    let here = |f: &str| root.join(f).symlink_metadata().is_ok_and(|m| m.is_file());
    let (mut picked, mut ignored) = (vec![], vec![]);
    for group in GROUPS {
        let found: Vec<_> = group.iter().filter(|(f, _)| here(f)).collect();
        if let Some(((file, cmd), rest)) = found.split_first() {
            picked.push((*file, *cmd));
            ignored.extend(rest.iter().map(|(f, _)| *f));
        }
    }
    (picked, ignored)
}
