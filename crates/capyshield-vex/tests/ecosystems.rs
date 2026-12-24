//! Ecosystem detection, the container-kernel rule and the import-check guard.

use capyshield_reach::{Ecosystem, Repo};
use capyshield_vex::*;

fn os_report(artifact_type: &str) -> String {
    format!(
        r#"{{"SchemaVersion":2,"ArtifactType":"{artifact_type}","Results":[{{"Target":"app (debian 12)","Class":"os-pkgs","Type":"debian","Vulnerabilities":[
        {{"VulnerabilityID":"CVE-2024-1086","PkgName":"linux-libc-dev","InstalledVersion":"6.1.0","FixedVersion":"6.1.76","Severity":"HIGH","PkgIdentifier":{{"PURL":"pkg:deb/debian/linux-libc-dev@6.1.0"}}}},
        {{"VulnerabilityID":"CVE-2024-0727","PkgName":"libssl3","InstalledVersion":"3.0.11","Severity":"MEDIUM","PkgIdentifier":{{"PURL":"pkg:deb/debian/libssl3@3.0.11"}}}}]}}]}}"#
    )
}

#[test]
fn kernel_in_container_image_is_not_affected() {
    let (_, findings) = parse_report(&os_report("container_image"), None).unwrap();
    assert!(findings.iter().all(|f| f.ecosystem == Some(Ecosystem::Os) && f.container_image));
    let items = evaluate(findings, &Repo::default(), &[], &[]);
    let kernel = items.iter().find(|a| a.finding.package == "linux-libc-dev").unwrap();
    assert_eq!(
        (kernel.status, kernel.justification),
        (Status::NotAffected, Some(Justification::VulnerableCodeNotInExecutePath))
    );
    let ssl = items.iter().find(|a| a.finding.package == "libssl3").unwrap();
    assert_eq!(ssl.status, Status::UnderInvestigation, "other OS packages stay open");

    // A VM image boots its own kernel; a filesystem scan has no image at all.
    for kind in ["vm", "filesystem"] {
        let (_, findings) = parse_report(&os_report(kind), None).unwrap();
        let items = evaluate(findings, &Repo::default(), &[], &[]);
        let kernel = items.iter().find(|a| a.finding.package == "linux-libc-dev").unwrap();
        assert_eq!(kernel.status, Status::UnderInvestigation, "{kind}");
    }

    let grype = r#"{"source":{"type":"image"},"matches":[{"vulnerability":{"id":"CVE-1"},"artifact":{"name":"kernel-core","version":"5.14","type":"rpm"}}]}"#;
    let items = evaluate(parse_report(grype, None).unwrap().1, &Repo::default(), &[], &[]);
    assert_eq!(items[0].status, Status::NotAffected, "Grype image scan, rpm kernel");
}

#[test]
fn maps_every_ecosystem() {
    let grype = r#"{"matches":[
        {"vulnerability":{"id":"V1"},"artifact":{"name":"github.com/gin-gonic/gin","version":"1.9.0","type":"go-module"}},
        {"vulnerability":{"id":"V2"},"artifact":{"name":"openssl","version":"0.10.0","type":"rust-crate"}},
        {"vulnerability":{"id":"V3"},"artifact":{"name":"log4j-core","version":"2.14.1","type":"java-archive","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}},
        {"vulnerability":{"id":"V4"},"artifact":{"name":"Newtonsoft.Json","version":"12.0.0","type":"dotnet"}},
        {"vulnerability":{"id":"V5"},"artifact":{"name":"nokogiri","version":"1.13","type":"gem"}},
        {"vulnerability":{"id":"V6"},"artifact":{"name":"monolog/monolog","version":"2.0","type":"php-composer"}},
        {"vulnerability":{"id":"V7"},"artifact":{"name":"http","version":"0.13","type":"dart-pub"}},
        {"vulnerability":{"id":"V8"},"artifact":{"name":"plug","version":"1.0","type":"hex"}},
        {"vulnerability":{"id":"V9"},"artifact":{"name":"nginx","version":"1.24","type":"apk"}},
        {"vulnerability":{"id":"V10"},"artifact":{"name":"x","version":"1","type":"binary"}}]}"#;
    let (_, f) = parse_report(grype, None).unwrap();
    let ecos: Vec<_> = f.iter().map(|f| f.ecosystem).collect();
    assert_eq!(
        ecos,
        [
            Some(Ecosystem::Go),
            Some(Ecosystem::Rust),
            Some(Ecosystem::Java),
            Some(Ecosystem::Dotnet),
            Some(Ecosystem::Ruby),
            Some(Ecosystem::Php),
            Some(Ecosystem::Dart),
            Some(Ecosystem::Elixir),
            Some(Ecosystem::Os),
            None
        ]
    );
    assert_eq!(f[0].purl, "pkg:golang/github.com/gin-gonic/gin@1.9.0");
    assert_eq!(f[2].purl, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");

    let osv = r#"{"results":[{"packages":[
        {"package":{"name":"github.com/gin-gonic/gin","version":"1.9.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GO-1"}]},
        {"package":{"name":"org.apache.logging.log4j:log4j-core","version":"2.14.1","ecosystem":"Maven"},"vulnerabilities":[{"id":"GHSA-1"}]},
        {"package":{"name":"openssl","version":"3.0.11","ecosystem":"Debian:12"},"vulnerabilities":[{"id":"DSA-1"}]}]}]}"#;
    let (_, f) = parse_report(osv, None).unwrap();
    assert_eq!(
        f.iter().map(|f| f.ecosystem).collect::<Vec<_>>(),
        [Some(Ecosystem::Go), Some(Ecosystem::Java), Some(Ecosystem::Os)]
    );
    assert_eq!(f[1].purl, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
}

/// Scope-only ecosystems never hide a declared dependency for lack of imports; import-checked ones do.
#[test]
fn import_check_guards_not_affected() {
    let dir = std::env::temp_dir().join(format!("capyshield-vex-{}-import-check", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("go.mod"), "module x\n\nrequire github.com/unused/x v1.0.0\n").unwrap();
    std::fs::write(dir.join("main.go"), "package main\n").unwrap();
    std::fs::write(
        dir.join("pom.xml"),
        "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId></dependency><dependency><groupId>junit</groupId><artifactId>junit</artifactId><scope>test</scope></dependency></dependencies></project>",
    )
    .unwrap();
    let all: Vec<String> = Ecosystem::ALL.iter().map(|e| e.name().to_string()).collect();
    let repo = capyshield_reach::analyze(&dir, &[], &all).unwrap();
    let grype = r#"{"matches":[
        {"vulnerability":{"id":"CVE-A"},"artifact":{"name":"github.com/unused/x","version":"1.0.0","type":"go-module"}},
        {"vulnerability":{"id":"CVE-2021-44228"},"artifact":{"name":"log4j-core","version":"2.14.1","type":"java-archive","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}},
        {"vulnerability":{"id":"CVE-B"},"artifact":{"name":"junit","version":"4.12","type":"java-archive","purl":"pkg:maven/junit/junit@4.12"}}]}"#;
    let items = evaluate(parse_report(grype, None).unwrap().1, &repo, &[], &[]);
    let status = |id: &str| items.iter().find(|a| a.finding.vulnerability == id).unwrap().status;
    assert_eq!(status("CVE-A"), Status::NotAffected, "Go: declared, never imported");
    assert_eq!(
        status("CVE-2021-44228"),
        Status::UnderInvestigation,
        "Java: no import check, never hidden"
    );
    assert_eq!(status("CVE-B"), Status::NotAffected, "Java: test scope");
}

/// A Maven purl's qualifiers and subpath never leak into the `group:artifact` reachability looks up.
#[test]
fn maven_purl_qualifiers_are_dropped() {
    let dir = std::env::temp_dir().join(format!("capyshield-vex-{}-maven-purl", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("pom.xml"),
        "<project><dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId><scope>test</scope></dependency></dependencies></project>",
    )
    .unwrap();
    let all: Vec<String> = Ecosystem::ALL.iter().map(|e| e.name().to_string()).collect();
    let repo = capyshield_reach::analyze(&dir, &[], &all).unwrap();
    let grype = r#"{"matches":[{"vulnerability":{"id":"CVE-B"},"artifact":{"name":"junit","version":"4.12","type":"java-archive","purl":"pkg:maven/junit/junit@4.12?type=jar#sub"}}]}"#;
    let items = evaluate(parse_report(grype, None).unwrap().1, &repo, &[], &[]);
    assert_eq!(items[0].status, Status::NotAffected);
    let no_version = r#"{"matches":[{"vulnerability":{"id":"CVE-C"},"artifact":{"name":"junit","version":"","type":"java-archive","purl":"pkg:maven/junit/junit?type=jar"}}]}"#;
    let items = evaluate(parse_report(no_version, None).unwrap().1, &repo, &[], &[]);
    assert_eq!(items[0].status, Status::NotAffected, "no version, qualifiers only");
}
