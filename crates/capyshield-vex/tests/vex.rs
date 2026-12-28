use capyshield_reach::{Ecosystem, Repo};
use capyshield_vex::*;

const TRIVY: &str = r#"{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Type":"npm","Vulnerabilities":[
    {"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash","InstalledVersion":"4.17.20","FixedVersion":"4.17.21","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:npm/lodash@4.17.20"}},
    {"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash","InstalledVersion":"4.17.20","FixedVersion":"4.17.21","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:npm/lodash@4.17.20"}},
    {"VulnerabilityID":"CVE-2022-0001","PkgName":"@scope/ui","InstalledVersion":"1.0.0","Severity":"LOW"}]}]}"#;

#[test]
fn parses_trivy_and_grype() {
    let (kind, f) = parse_report(TRIVY, None).unwrap();
    assert_eq!((kind, f.len()), ("trivy", 3));
    assert_eq!(f[2].purl, "pkg:npm/%40scope/ui@1.0.0");
    let grype = r#"{"matches":[{"vulnerability":{"id":"GHSA-x","severity":"Critical","fix":{"versions":["2.0"]}},"artifact":{"name":"PyYAML","version":"5.3","type":"python"}}]}"#;
    let (kind, f) = parse_report(grype, None).unwrap();
    assert_eq!(
        (kind, f[0].ecosystem, f[0].purl.as_str(), f[0].severity.as_str()),
        ("grype", Some(Ecosystem::Python), "pkg:pypi/pyyaml@5.3", "critical")
    );
}

#[test]
fn parses_osv_scanner() {
    // Trimmed `osv-scanner scan source --format json` (v2): one group per flaw, GHSA + CVE aliases.
    let osv = r#"{"results":[{"source":{"path":"/src/package-lock.json","type":"lockfile"},"packages":[
        {"package":{"name":"lodash","version":"4.17.20","ecosystem":"npm","purl":"pkg:npm/lodash@4.17.20?source=PUBLIC_REGISTRY"},
         "vulnerabilities":[{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],
           "affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}],
         "groups":[{"ids":["GHSA-35jh-r3h4-6jhm"],"aliases":["CVE-2021-23337","GHSA-35jh-r3h4-6jhm"],"max_severity":"7.2"}]},
        {"package":{"name":"PyYAML","version":"5.3","ecosystem":"PyPI"},
         "vulnerabilities":[{"id":"GHSA-x","database_specific":{"severity":"MODERATE"}}]}]}]}"#;
    let (kind, f) = parse_report(osv, None).unwrap();
    assert_eq!((kind, f.len()), ("osv", 2));
    assert_eq!(
        (
            f[0].vulnerability.as_str(),
            f[0].purl.as_str(),
            f[0].severity.as_str(),
            f[0].fixed_version.as_deref()
        ),
        ("CVE-2021-23337", "pkg:npm/lodash@4.17.20", "high", Some("4.17.21"))
    );
    // v1 reports: no groups and no purl; severity falls back to the GHSA rating.
    assert_eq!(
        (
            f[1].vulnerability.as_str(),
            f[1].ecosystem,
            f[1].purl.as_str(),
            f[1].severity.as_str()
        ),
        ("GHSA-x", Some(Ecosystem::Python), "pkg:pypi/pyyaml@5.3", "medium")
    );
    assert_eq!(parse_report(osv, Some("osv")).unwrap().1.len(), 2);
}

#[test]
fn rules_override_and_openvex_shape() {
    let (_, findings) = parse_report(TRIVY, Some("trivy")).unwrap();
    let rules = parse_rules("rules:\n  - vulnerability: cve-2022-0001\n    package: '@scope/ui'\n    status: not_affected\n    justification: inline_mitigations_already_exist\n").unwrap();
    let items = evaluate(findings, &Repo::default(), &rules, &[]);
    assert_eq!(items.len(), 2, "duplicates collapse");
    let ui = items.iter().find(|a| a.finding.package == "@scope/ui").unwrap();
    assert_eq!((ui.status, ui.decided_by), (Status::NotAffected, "local_rule"));
    let lodash = items.iter().find(|a| a.finding.package == "lodash").unwrap();
    assert_eq!(lodash.status, Status::UnderInvestigation); // not in this (empty) repo

    let doc = openvex(&items, "test", "2026-01-01T00:00:00Z");
    assert_eq!(doc["@context"], OPENVEX_CONTEXT);
    assert_eq!(doc["statements"].as_array().unwrap().len(), 2);
    assert_eq!(openvex(&items, "test", "2026-01-01T00:00:00Z")["@id"], doc["@id"], "deterministic");
    assert!(parse_rules("rules:\n  - vulnerability: X\n    status: not_affected\n").is_err());
}

#[test]
fn redaction_is_deterministic() {
    assert_eq!(redact("src/a.ts"), redact("src/a.ts"));
    assert!(redact("src/a.ts").starts_with("sha256:") && !redact("src/a.ts").contains("src"));
}

#[test]
fn merge_findings_one_per_vulnerability_and_package() {
    let (_, trivy) = parse_report(TRIVY, None).unwrap();
    let grype = r#"{"matches":[{"vulnerability":{"id":"CVE-2021-23337","severity":"Critical"},"artifact":{"name":"lodash","version":"4.17.20","type":"npm"}},{"vulnerability":{"id":"CVE-2021-23337","severity":"Low"},"artifact":{"name":"lodash","version":"4.17.19","type":"npm"}}]}"#;
    let (_, grype) = parse_report(grype, None).unwrap();
    let merged = merge_findings(vec![trivy, grype]);
    // Trivy's duplicate collapses; Grype's same CVE on the same version merges (highest severity, Trivy's fix kept);
    // the same CVE on another version stays its own finding.
    let keys: Vec<(&str, &str, &str)> = merged
        .iter()
        .map(|f| (f.vulnerability.as_str(), f.purl.as_str(), f.severity.as_str()))
        .collect();
    assert_eq!(
        keys,
        vec![
            ("CVE-2021-23337", "pkg:npm/lodash@4.17.20", "critical"),
            ("CVE-2022-0001", "pkg:npm/%40scope/ui@1.0.0", "low"),
            ("CVE-2021-23337", "pkg:npm/lodash@4.17.19", "low"),
        ]
    );
    assert_eq!(merged[0].fixed_version.as_deref(), Some("4.17.21"));
}

#[test]
fn osv_mirror_answer_becomes_findings_named_by_cve() {
    let answer = serde_json::json!({ "results": [
        { "purl": "pkg:npm/%40babel/traverse@7.22.0", "vulns": [
            { "id": "GHSA-67hx-6x53-jw92", "aliases": ["CVE-2023-45133"], "severity": "critical", "fixed": ["7.23.2"] }
        ] },
        { "purl": "pkg:pypi/django@3.2.0", "vulns": [
            // One CVE from two databases: one finding, at the higher severity.
            { "id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2021-1"], "severity": "medium", "fixed": ["3.2.1"] },
            { "id": "PYSEC-2021-9", "aliases": ["CVE-2021-1"], "severity": null, "fixed": [] },
            { "id": "MAL-2026-1", "aliases": [], "severity": null, "fixed": [] }
        ] },
        { "purl": "pkg:gem/rails@7", "error": "unsupported" }
    ]});
    let f = capyshield_vex::from_osv(&answer);
    let got: Vec<_> = f
        .iter()
        .map(|x| {
            (
                x.vulnerability.as_str(),
                x.package.as_str(),
                x.version.as_str(),
                x.severity.as_str(),
                x.fixed_version.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("CVE-2023-45133", "@babel/traverse", "7.22.0", "critical", Some("7.23.2")),
            ("CVE-2021-1", "django", "3.2.0", "medium", Some("3.2.1")),
            ("MAL-2026-1", "django", "3.2.0", "critical", None),
        ]
    );
    // Node and Python findings keep their ecosystem, so reachability still applies.
    assert!(f[0].ecosystem.is_some() && f[1].ecosystem.is_some());
}

#[test]
fn malicious_packages_are_critical_named_by_mal_and_never_cleared_by_reachability() {
    // Real shapes from api.osv.dev: MAL-2024-8846 is aliased to a GHSA; neither carries a severity or a fix.
    let answer = serde_json::json!({ "results": [
        { "purl": "pkg:npm/eslint-scope-util@7.2.3", "vulns": [
            { "id": "GHSA-hvm7-ch66-99ff", "aliases": ["MAL-2024-8846"], "severity": null, "fixed": [] }
        ] },
        { "purl": "pkg:npm/discord.dll@1.0.0", "vulns": [{ "id": "MAL-2025-18479", "aliases": [], "fixed": [] }] }
    ]});
    let f = from_osv(&answer);
    let got: Vec<_> = f.iter().map(|x| (x.vulnerability.as_str(), x.severity.as_str())).collect();
    assert_eq!(got, vec![("MAL-2024-8846", "critical"), ("MAL-2025-18479", "critical")]);

    // OSV-Scanner groups the MAL report with its GHSA: the finding is named by the MAL id, critical.
    let osv = r#"{"results":[{"packages":[{"package":{"name":"discord.dll","version":"1.0.0","ecosystem":"npm"},
        "vulnerabilities":[{"id":"MAL-2025-18479"}],"groups":[{"ids":["GHSA-aaaa-bbbb-cccc","MAL-2025-18479"],"max_severity":""}]}]}]}"#;
    let (_, g) = parse_report(osv, Some("osv")).unwrap();
    assert_eq!(
        (g[0].vulnerability.as_str(), g[0].severity.as_str()),
        ("MAL-2025-18479", "critical")
    );
    // A group with only `ids`: the MAL id is in the vulnerability's own `aliases`, and still names the finding.
    let osv = r#"{"results":[{"packages":[{"package":{"name":"eslint-scope-util","version":"7.2.3","ecosystem":"npm"},
        "vulnerabilities":[{"id":"GHSA-hvm7-ch66-99ff","aliases":["MAL-2024-8846"]}],"groups":[{"ids":["GHSA-hvm7-ch66-99ff"],"max_severity":""}]}]}]}"#;
    let (_, g) = parse_report(osv, Some("osv")).unwrap();
    assert_eq!((g[0].vulnerability.as_str(), g[0].severity.as_str()), ("MAL-2024-8846", "critical"));

    // A dev-only dependency that no code imports is still affected: installing it runs it.
    let dir = std::env::temp_dir().join(format!("capyshield-mal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"discord.dll":"1.0.0"},"devDependencies":{"eslint-scope-util":"7.2.3"}}"#,
    )
    .unwrap();
    let repo = capyshield_reach::analyze(&dir, &[], &[]).unwrap();
    std::fs::remove_dir_all(&dir).ok();
    let items = evaluate(f, &repo, &[], &[]);
    for a in &items {
        assert_eq!(a.status, Status::Affected, "{}", a.finding.package);
        let action = a.action_statement.as_deref().unwrap();
        assert!(action.starts_with("Malicious package: remove ") && action.contains("rotate every credential"));
    }
    assert_eq!(violations(&items, &["critical".into()]), 2, "--fail-on critical catches them");

    // A team's own rule still decides (it is a person's call, recorded with its reason).
    let rules =
        parse_rules("rules:\n  - vulnerability: MAL-2025-18479\n    status: not_affected\n    justification: component_not_present\n")
            .unwrap();
    let ruled = evaluate(from_osv(&answer), &Repo::default(), &[], &rules);
    let d = ruled.iter().find(|a| a.finding.package == "discord.dll").unwrap();
    assert_eq!((d.status, d.decided_by), (Status::NotAffected, "cloud_rule"));
}
