//! Trivy/Grype/OSV-Scanner ingestion, reachability-based triage, local VEX rules and OpenVEX v0.2.0 output.

use capyshield_reach::{Ecosystem, Facts, Repo, Scope};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const OPENVEX_CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub vulnerability: String,
    pub package: String,
    pub version: String,
    pub fixed_version: Option<String>,
    /// Lowercase: critical, high, medium, low, negligible, unknown.
    pub severity: String,
    pub ecosystem: Option<Ecosystem>,
    pub purl: String,
    /// The report scanned a container image (Trivy `ArtifactType: container_image`, Grype `source.type: image`).
    #[serde(skip)]
    pub container_image: bool,
}

/// Rule types live in capyshield-policy so `vex.rules` in capyshield.yaml and the rules files share one shape.
pub use capyshield_policy::{VexJustification as Justification, VexRule as Rule, VexStatus as Status};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Analyzed {
    pub finding: Finding,
    pub facts: Option<Facts>,
    pub status: Status,
    pub justification: Option<Justification>,
    pub impact_statement: Option<String>,
    pub action_statement: Option<String>,
    /// `reachability`, `local_rule` or `cloud_rule`.
    pub decided_by: &'static str,
}

pub fn parse_rules(text: &str) -> Result<Vec<Rule>, String> {
    let file: RulesFile = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
    for r in &file.rules {
        r.check()?;
    }
    Ok(file.rules)
}

/// Several scanners' findings as one list (`vex --input a.json --input b.json`): one finding per vulnerability id and
/// package (purl), in first-seen order, with the highest severity any scanner gave it and the first fixed version any
/// named. ponytail: the same flaw under two ids (a CVE from one scanner, its GHSA from another) stays two findings;
/// join on advisory aliases once the parsers keep them.
pub fn merge_findings(lists: Vec<Vec<Finding>>) -> Vec<Finding> {
    const RANK: [&str; 6] = ["unknown", "negligible", "low", "medium", "high", "critical"];
    let rank = |s: &str| RANK.iter().position(|r| *r == s).unwrap_or(0);
    let mut out: Vec<Finding> = Vec::new();
    let mut at: std::collections::HashMap<(String, String), usize> = std::collections::HashMap::new();
    for f in lists.into_iter().flatten() {
        match at.get(&(f.vulnerability.clone(), f.purl.clone())) {
            Some(&i) => {
                let kept = &mut out[i];
                if rank(&f.severity) > rank(&kept.severity) {
                    kept.severity = f.severity;
                }
                if kept.fixed_version.is_none() {
                    kept.fixed_version = f.fixed_version;
                }
            }
            None => {
                at.insert((f.vulnerability.clone(), f.purl.clone()), out.len());
                out.push(f);
            }
        }
    }
    out
}

/// The scanner name a lookup in CapyShield's OSV mirror syncs as.
pub const OSV_MIRROR: &str = "capyshield-osv";

/// An OpenSSF malicious-packages report (`MAL-…` in OSV): the package itself is malware, not a flawed version of a
/// good one. Such reports carry no severity and no fixed version; every finding named by one is critical, and
/// reachability can't clear it, since its install scripts run whether or not any code imports it.
pub fn is_malicious(id: &str) -> bool {
    id.starts_with("MAL-")
}

/// The id a finding is named by: a malicious-package report first (so the finding reads as malware however the
/// database aliased it), then the CVE (what team rules and other scanners use), else the advisory's own id.
fn finding_id<'a>(mut ids: impl Iterator<Item = &'a str> + Clone) -> Option<&'a str> {
    let first = ids.clone().next();
    ids.clone()
        .find(|i| is_malicious(i))
        .or_else(|| ids.find(|i| i.starts_with("CVE-")))
        .or(first)
}

/// Findings from CapyShield's OSV mirror (`POST /v1/osv/query`: `{ results: [{ purl, vulns: [{ id, aliases, severity,
/// fixed }] }] }`), the same shape a Trivy report gives. The vulnerability is named by its CVE when it has one (what
/// team rules and other scanners use), so a GitHub and a PyPI advisory for one CVE become one finding.
pub fn from_osv(answer: &Value) -> Vec<Finding> {
    let mut out = vec![];
    for r in answer.get("results").and_then(Value::as_array).into_iter().flatten() {
        let Some(purl) = r.get("purl").and_then(Value::as_str) else {
            continue;
        };
        // pkg:<type>/<name>@<version>: the name may hold slashes (Go, npm scopes) and is percent-encoded.
        let Some((head, version)) = purl.rsplit_once('@') else { continue };
        let Some((ty, name)) = head.strip_prefix("pkg:").and_then(|h| h.split_once('/')) else {
            continue;
        };
        let name = name.replace("%40", "@").replace("%2F", "/").replace("%2f", "/");
        for v in r.get("vulns").and_then(Value::as_array).into_iter().flatten() {
            let Some(id) = v.get("id").and_then(Value::as_str) else { continue };
            let aliases = v.get("aliases").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
            let vid = finding_id(std::iter::once(id).chain(aliases.iter().filter_map(Value::as_str))).unwrap_or(id);
            let fixed = v
                .get("fixed")
                .and_then(Value::as_array)
                .and_then(|f| f.first())
                .and_then(Value::as_str)
                .map(str::to_string);
            let severity = v.get("severity").and_then(Value::as_str).unwrap_or("").to_string();
            let ty = match ty {
                "pypi" => "python",
                other => other,
            };
            out.push(finding(
                vid.to_string(),
                name.clone(),
                version.to_string(),
                fixed,
                severity,
                ty,
                Some(purl.to_string()),
            ));
        }
    }
    merge_findings(vec![out])
}

/// Parse a Trivy (`--format json`), Grype (`-o json`) or OSV-Scanner (`--format json`) report.
/// `scanner` = None auto-detects.
pub fn parse_report(text: &str, scanner: Option<&str>) -> Result<(&'static str, Vec<Finding>), String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
    let kind = match scanner {
        Some("trivy") => "trivy",
        Some("grype") => "grype",
        Some("osv") => "osv",
        Some(other) => return Err(format!("unknown scanner {other:?} (trivy, grype, osv)")),
        None if v.get("matches").is_some() => "grype",
        None if v.get("Results").is_some() || v.get("SchemaVersion").is_some() => "trivy",
        None if v.get("results").is_some() => "osv",
        None => return Err("cannot detect scanner format; pass --scanner".into()),
    };
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let mut out = vec![];
    if kind == "trivy" {
        for result in v.get("Results").and_then(Value::as_array).into_iter().flatten() {
            let ty = if s(result, "Class") == "os-pkgs" {
                "os".into()
            } else {
                s(result, "Type")
            };
            for vuln in result.get("Vulnerabilities").and_then(Value::as_array).into_iter().flatten() {
                let purl = vuln.pointer("/PkgIdentifier/PURL").and_then(Value::as_str).map(str::to_string);
                out.push(finding(
                    s(vuln, "VulnerabilityID"),
                    s(vuln, "PkgName"),
                    s(vuln, "InstalledVersion"),
                    Some(s(vuln, "FixedVersion")),
                    s(vuln, "Severity"),
                    &ty,
                    purl,
                ));
            }
        }
    } else if kind == "osv" {
        // One finding per alias group (GHSA + CVE of the same flaw), named by its CVE when it has one.
        for result in v.get("results").and_then(Value::as_array).into_iter().flatten() {
            for p in result.get("packages").and_then(Value::as_array).into_iter().flatten() {
                let pkg = p.get("package").unwrap_or(&Value::Null);
                let (name, version) = (s(pkg, "name"), s(pkg, "version"));
                let vulns: Vec<&Value> = p.get("vulnerabilities").and_then(Value::as_array).into_iter().flatten().collect();
                let groups: Vec<(Vec<String>, String)> = match p.get("groups").and_then(Value::as_array) {
                    Some(g) => g
                        .iter()
                        .map(|g| {
                            let mut ids: Vec<String> = strs(g, "ids").chain(strs(g, "aliases")).collect();
                            // A group may list only `ids`: each member's own `aliases` can still name a MAL- report.
                            let own: Vec<String> = vulns
                                .iter()
                                .filter(|v| ids.contains(&s(v, "id")))
                                .flat_map(|v| strs(v, "aliases"))
                                .collect();
                            ids.extend(own);
                            (ids, s(g, "max_severity"))
                        })
                        .collect(),
                    None => vulns
                        .iter()
                        .map(|v| (std::iter::once(s(v, "id")).chain(strs(v, "aliases")).collect(), String::new()))
                        .collect(),
                };
                for (ids, max_severity) in groups {
                    let id = finding_id(ids.iter().map(String::as_str)).unwrap_or_default().to_string();
                    let in_group: Vec<&&Value> = vulns.iter().filter(|v| ids.contains(&s(v, "id"))).collect();
                    let fixed = in_group.iter().find_map(|v| osv_fixed(v, &name));
                    let severity = osv_severity(&max_severity).map(str::to_string).unwrap_or_else(|| {
                        let ghsa = in_group.iter().find_map(|v| v.pointer("/database_specific/severity")?.as_str());
                        ghsa.map(|g| {
                            if g.eq_ignore_ascii_case("moderate") {
                                "medium".into()
                            } else {
                                g.into()
                            }
                        })
                        .unwrap_or_default()
                    });
                    let ecosystem = s(pkg, "ecosystem");
                    let ty = match ecosystem.as_str() {
                        "npm" => "npm",
                        "PyPI" => "pip",
                        "Go" => "golang",
                        "crates.io" => "cargo",
                        "Packagist" => "composer",
                        "RubyGems" => "gem",
                        "NuGet" => "nuget",
                        "Maven" => "maven",
                        "Pub" => "pub",
                        "Hex" => "hex",
                        // Distro ecosystems carry a release: `Debian:12`, `Alpine:v3.20`, `Ubuntu:24.04:LTS`.
                        e if OS_ECOSYSTEMS.iter().any(|d| e.starts_with(d)) => "os",
                        _ => "",
                    };
                    // OSV-Scanner v2 reports a purl with qualifiers (`?source=PUBLIC_REGISTRY`); v1 has none.
                    let purl = pkg
                        .get("purl")
                        .and_then(Value::as_str)
                        .map(|p| p.split('?').next().unwrap_or(p).to_string());
                    out.push(finding(id, name.clone(), version.clone(), fixed, severity, ty, purl));
                }
            }
        }
    } else {
        for m in v.get("matches").and_then(Value::as_array).into_iter().flatten() {
            let (vuln, art) = (
                m.get("vulnerability").unwrap_or(&Value::Null),
                m.get("artifact").unwrap_or(&Value::Null),
            );
            let fixed = vuln
                .pointer("/fix/versions")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .map(str::to_string);
            let purl = art.get("purl").and_then(Value::as_str).map(str::to_string);
            out.push(finding(
                s(vuln, "id"),
                s(art, "name"),
                s(art, "version"),
                fixed,
                s(vuln, "severity"),
                &s(art, "type"),
                purl,
            ));
        }
    }
    out.retain(|f| !f.vulnerability.is_empty() && !f.package.is_empty());
    // A VM disk image (Trivy `vm`) boots its own kernel, so only a container image counts here.
    let container = v.get("ArtifactType").and_then(Value::as_str) == Some("container_image")
        || v.pointer("/source/type").and_then(Value::as_str) == Some("image");
    for f in &mut out {
        f.container_image = container;
    }
    Ok((kind, out))
}

fn strs<'a>(v: &'a Value, k: &str) -> impl Iterator<Item = String> + 'a {
    v.get(k)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
}

/// OSV `max_severity` is a CVSS base score ("7.5"); bucket it like Trivy and Grype severities.
fn osv_severity(score: &str) -> Option<&'static str> {
    let s: f64 = score.parse().ok()?;
    Some(match s {
        s if s >= 9.0 => "critical",
        s if s >= 7.0 => "high",
        s if s >= 4.0 => "medium",
        s if s > 0.0 => "low",
        _ => return None,
    })
}

/// First `fixed` event in the OSV entry's affected ranges for this package.
fn osv_fixed(vuln: &Value, package: &str) -> Option<String> {
    vuln.get("affected")?
        .as_array()?
        .iter()
        .filter(|a| a.pointer("/package/name").and_then(Value::as_str).is_none_or(|n| n == package))
        .flat_map(|a| a.get("ranges").and_then(Value::as_array).into_iter().flatten())
        .flat_map(|r| r.get("events").and_then(Value::as_array).into_iter().flatten())
        .find_map(|e| e.get("fixed").and_then(Value::as_str).map(str::to_string))
}

fn finding(
    vulnerability: String,
    package: String,
    version: String,
    fixed: Option<String>,
    severity: String,
    ty: &str,
    purl: Option<String>,
) -> Finding {
    let purl = purl.filter(|p| !p.is_empty());
    // Scanner package types (Trivy `Type`, Grype `artifact.type`) and purl types, by ecosystem.
    let ecosystem = match ty {
        "npm" | "yarn" | "pnpm" | "bun" | "node-pkg" => Some(Ecosystem::Node),
        "pip" | "pipenv" | "poetry" | "uv" | "python" | "python-pkg" | "conda-pkg" => Some(Ecosystem::Python),
        "gomod" | "gobinary" | "go-module" | "golang" => Some(Ecosystem::Go),
        "cargo" | "rust-binary" | "rust-crate" => Some(Ecosystem::Rust),
        "composer" | "composer-vendor" | "php-composer" => Some(Ecosystem::Php),
        "bundler" | "gemspec" | "gem" => Some(Ecosystem::Ruby),
        "nuget" | "dotnet-core" | "dotnet-deps" | "packages-props" | "dotnet" => Some(Ecosystem::Dotnet),
        "jar" | "pom" | "gradle" | "sbt" | "java-archive" | "maven" => Some(Ecosystem::Java),
        "pub" | "dart-pub" => Some(Ecosystem::Dart),
        "hex" | "mix" => Some(Ecosystem::Elixir),
        "os" | "deb" | "rpm" | "apk" => Some(Ecosystem::Os),
        _ => purl.as_deref().and_then(|p| {
            let t = p.strip_prefix("pkg:")?.split('/').next()?;
            Some(match t {
                "npm" => Ecosystem::Node,
                "pypi" => Ecosystem::Python,
                "golang" => Ecosystem::Go,
                "cargo" => Ecosystem::Rust,
                "composer" => Ecosystem::Php,
                "gem" => Ecosystem::Ruby,
                "nuget" => Ecosystem::Dotnet,
                "maven" => Ecosystem::Java,
                "pub" => Ecosystem::Dart,
                "hex" => Ecosystem::Elixir,
                "deb" | "rpm" | "apk" => Ecosystem::Os,
                _ => return None,
            })
        }),
    };
    let purl = purl.unwrap_or_else(|| match ecosystem {
        Some(Ecosystem::Node) => format!("pkg:npm/{}@{version}", package.replace('@', "%40")),
        Some(Ecosystem::Python) => format!("pkg:pypi/{}@{version}", capyshield_reach::pep503(&package)),
        Some(Ecosystem::Java) => format!("pkg:maven/{}@{version}", package.replacen(':', "/", 1)),
        Some(
            e @ (Ecosystem::Go
            | Ecosystem::Rust
            | Ecosystem::Php
            | Ecosystem::Ruby
            | Ecosystem::Dotnet
            | Ecosystem::Dart
            | Ecosystem::Elixir),
        ) => {
            let ty = match e {
                Ecosystem::Go => "golang",
                Ecosystem::Rust => "cargo",
                Ecosystem::Php => "composer",
                Ecosystem::Ruby => "gem",
                Ecosystem::Dotnet => "nuget",
                Ecosystem::Dart => "pub",
                _ => "hex",
            };
            format!("pkg:{ty}/{package}@{version}")
        }
        Some(Ecosystem::Os) | None => format!("pkg:generic/{package}@{version}"),
    });
    let severity = if is_malicious(&vulnerability) {
        "critical".into()
    } else if severity.is_empty() {
        "unknown".into()
    } else {
        severity.to_ascii_lowercase()
    };
    Finding {
        vulnerability,
        package,
        version,
        fixed_version: fixed.filter(|f| !f.is_empty()),
        severity,
        ecosystem,
        purl,
        container_image: false,
    }
}

/// OSV ecosystem names of Linux distributions (before the `:release` suffix).
const OS_ECOSYSTEMS: &[&str] = &[
    "Debian",
    "Ubuntu",
    "Alpine",
    "Red Hat",
    "Rocky Linux",
    "AlmaLinux",
    "SUSE",
    "openSUSE",
    "Wolfi",
    "Chainguard",
    "Photon OS",
    "Azure Linux",
    "Mageia",
    "openEuler",
];

/// Packages that hold the Linux kernel (or its headers/modules) in deb, rpm and apk distributions.
fn is_kernel(package: &str) -> bool {
    let p = package.to_ascii_lowercase();
    matches!(
        p.as_str(),
        "kernel" | "linux-libc-dev" | "linux-lts" | "linux-virt" | "linux-firmware"
    ) || [
        "kernel-core",
        "kernel-modules",
        "kernel-headers",
        "kernel-devel",
        "kernel-default",
        "kernel-azure",
    ]
    .iter()
    .any(|k| p.starts_with(k))
        || [
            "linux-image-",
            "linux-headers-",
            "linux-modules-",
            "linux-kbuild-",
            "linux-firmware-",
        ]
        .iter()
        .any(|k| p.starts_with(k))
}

/// The name reachability keys a package by: Maven is `group:artifact`, which Grype only gives in the purl.
fn reach_name(f: &Finding) -> String {
    if f.ecosystem == Some(Ecosystem::Java)
        && let Some((group, artifact)) = f
            .purl
            .strip_prefix("pkg:maven/")
            // `pkg:maven/g/a@v?type=jar#sub`: drop version, qualifiers and subpath.
            .and_then(|p| p.split(['@', '?', '#']).next())
            .and_then(|p| p.split_once('/'))
    {
        return format!("{group}:{artifact}");
    }
    f.package.clone()
}

/// Triage every finding: rules first (local before cloud), then reachability facts.
pub fn evaluate(findings: Vec<Finding>, repo: &Repo, local: &[Rule], cloud: &[Rule]) -> Vec<Analyzed> {
    let mut seen = BTreeMap::new();
    for f in findings {
        seen.entry((f.vulnerability.clone(), f.purl.clone())).or_insert(f);
    }
    seen.into_values()
        .map(|f| {
            let facts = f.ecosystem.map(|eco| repo.facts(eco, &reach_name(&f)));
            let rule = [(local, "local_rule"), (cloud, "cloud_rule")]
                .into_iter()
                .find_map(|(rules, src)| rules.iter().find(|r| rule_matches(r, &f)).map(|r| (r, src)));
            if let Some((r, src)) = rule {
                let action = r
                    .action_statement
                    .clone()
                    .or_else(|| (r.status == Status::Affected).then(|| default_action(&f)));
                return Analyzed {
                    status: r.status,
                    justification: r.justification,
                    impact_statement: r.impact_statement.clone(),
                    action_statement: action,
                    decided_by: src,
                    facts,
                    finding: f,
                };
            }
            let kernel_in_container = f.ecosystem == Some(Ecosystem::Os) && f.container_image && is_kernel(&f.package);
            let (status, justification, impact) = match facts.as_ref() {
                // Installing it is the attack: dev-only or never imported changes nothing.
                _ if is_malicious(&f.vulnerability) => (
                    Status::Affected,
                    None,
                    Some("Malicious package: its code runs when it is installed, whether or not anything imports it.".to_string()),
                ),
                _ if kernel_in_container => (
                    Status::NotAffected,
                    Some(Justification::VulnerableCodeNotInExecutePath),
                    Some("Linux kernel package in a container image; containers run on the host's kernel, not the image's.".to_string()),
                ),
                None => (Status::UnderInvestigation, None, None),
                Some(x) => match (x.dependency_scope, x.imported_in_prod) {
                    (Scope::DevOnly, _) => (
                        Status::NotAffected,
                        Some(Justification::VulnerableCodeNotInExecutePath),
                        Some("Development-only dependency; not part of the production dependency graph.".to_string()),
                    ),
                    (Scope::Direct, false) if x.import_check => (
                        Status::NotAffected,
                        Some(Justification::VulnerableCodeNotInExecutePath),
                        Some("Declared dependency that no production source file imports (static import analysis).".to_string()),
                    ),
                    (_, true) => (Status::Affected, None, None),
                    // Scope-only ecosystems, OS packages and transitive dependencies: no evidence either way.
                    (_, false) => (Status::UnderInvestigation, None, None),
                },
            };
            let action = (status == Status::Affected).then(|| default_action(&f));
            Analyzed {
                status,
                justification,
                impact_statement: impact,
                action_statement: action,
                decided_by: "reachability",
                facts,
                finding: f,
            }
        })
        .collect()
}

fn rule_matches(r: &Rule, f: &Finding) -> bool {
    r.vulnerability.eq_ignore_ascii_case(&f.vulnerability)
        && r.package
            .as_deref()
            .is_none_or(|p| p == "*" || p.eq_ignore_ascii_case(&f.package) || p == f.purl)
}

fn default_action(f: &Finding) -> String {
    if is_malicious(&f.vulnerability) {
        return format!(
            "Malicious package: remove {} from your dependencies and lockfile, and rotate every credential on any machine or CI runner that installed it.",
            f.package
        );
    }
    match &f.fixed_version {
        Some(v) => format!("Upgrade {} to {v} or later.", f.package),
        None => format!("No fixed version published; remove {} or mitigate its use.", f.package),
    }
}

pub fn status_notes(f: &Facts) -> String {
    format!(
        "capyshield reachability: in_lockfile={} dependency_scope={} imported_in_prod={} matched_files_count={}",
        f.in_lockfile,
        serde_json::to_value(f.dependency_scope).unwrap().as_str().unwrap(),
        f.imported_in_prod,
        f.matched_files_count
    )
}

/// OpenVEX v0.2.0 document. Deterministic for a given input and timestamp.
pub fn openvex(items: &[Analyzed], author: &str, timestamp: &str) -> Value {
    let statements: Vec<Value> = items
        .iter()
        .map(|a| {
            let mut s = json!({
                "vulnerability": { "name": a.finding.vulnerability },
                "products": [{ "@id": a.finding.purl }],
                "status": a.status,
            });
            let o = s.as_object_mut().unwrap();
            if let Some(j) = a.justification {
                o.insert("justification".into(), json!(j));
            }
            if let Some(i) = &a.impact_statement {
                o.insert("impact_statement".into(), json!(i));
            }
            if let Some(x) = &a.action_statement {
                o.insert("action_statement".into(), json!(x));
            }
            if let Some(f) = &a.facts {
                o.insert("status_notes".into(), json!(status_notes(f)));
            }
            s
        })
        .collect();
    let digest = hex::encode(Sha256::digest(serde_json::to_vec(&statements).unwrap()));
    json!({
        "@context": OPENVEX_CONTEXT,
        "@id": format!("urn:capyshield:vex:sha256:{digest}"),
        "author": author,
        "timestamp": timestamp,
        "version": 1,
        "tooling": concat!("capyshield/", env!("CARGO_PKG_VERSION")),
        "statements": statements,
    })
}

/// Deterministic path hash for `--redact-paths`.
pub fn redact(path: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(path.as_bytes())))
}

/// Number of `affected` findings whose severity is in `fail_on`.
pub fn violations(items: &[Analyzed], fail_on: &[String]) -> usize {
    items
        .iter()
        .filter(|a| a.status == Status::Affected && fail_on.iter().any(|s| s.eq_ignore_ascii_case(&a.finding.severity)))
        .count()
}

pub fn status_str(s: Status) -> &'static str {
    match s {
        Status::NotAffected => "not_affected",
        Status::Affected => "affected",
        Status::Fixed => "fixed",
        Status::UnderInvestigation => "under_investigation",
    }
}

pub fn markdown(items: &[Analyzed], redact_paths: bool) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for a in items {
        *counts.entry(status_str(a.status)).or_default() += 1;
    }
    let mut md = String::from("# CapyShield VEX summary\n\n");
    md += &format!(
        "{} findings: {}\n\n",
        items.len(),
        counts.iter().map(|(k, v)| format!("{v} {k}")).collect::<Vec<_>>().join(", ")
    );
    md += "| Vulnerability | Package | Severity | Status | Scope | Imported in prod | Files |\n|---|---|---|---|---|---|---|\n";
    for a in items {
        let (scope, imported, files) = match &a.facts {
            Some(f) => {
                let files: Vec<String> = f
                    .matched_files
                    .iter()
                    .take(3)
                    .map(|p| if redact_paths { redact(p) } else { format!("`{p}`") })
                    .collect();
                let more = f.matched_files.len().saturating_sub(3);
                let files = if more > 0 {
                    format!("{} (+{more})", files.join(", "))
                } else {
                    files.join(", ")
                };
                (
                    serde_json::to_value(f.dependency_scope).unwrap().as_str().unwrap().to_string(),
                    f.imported_in_prod.to_string(),
                    files,
                )
            }
            None => ("-".into(), "-".into(), String::new()),
        };
        md += &format!(
            "| {} | {}@{} | {} | {}{} | {scope} | {imported} | {files} |\n",
            a.finding.vulnerability,
            a.finding.package,
            a.finding.version,
            a.finding.severity,
            status_str(a.status),
            if a.decided_by == "reachability" { "" } else { " (rule)" },
        );
    }
    md
}
