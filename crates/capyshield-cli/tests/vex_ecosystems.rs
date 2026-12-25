//! `capyshield vex` end to end on a container image report: Go imports, OS packages from the Dockerfile, the
//! container-kernel rule, and a sync payload that keeps its v0.1 shape.

use serde_json::Value;
use std::process::Command;

const REPORT: &str = r#"{"SchemaVersion":2,"ArtifactType":"container_image","Results":[
{"Target":"app (debian 12)","Class":"os-pkgs","Type":"debian","Vulnerabilities":[
 {"VulnerabilityID":"CVE-2024-1086","PkgName":"linux-libc-dev","InstalledVersion":"6.1.0","FixedVersion":"6.1.76","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:deb/debian/linux-libc-dev@6.1.0"}},
 {"VulnerabilityID":"CVE-2024-7347","PkgName":"nginx","InstalledVersion":"1.27.0","FixedVersion":"1.27.1","Severity":"MEDIUM","PkgIdentifier":{"PURL":"pkg:deb/debian/nginx@1.27.0"}},
 {"VulnerabilityID":"CVE-2024-2398","PkgName":"curl","InstalledVersion":"7.88.1","Severity":"MEDIUM","PkgIdentifier":{"PURL":"pkg:deb/debian/curl@7.88.1"}}]},
{"Target":"go.mod","Class":"lang-pkgs","Type":"gomod","Vulnerabilities":[
 {"VulnerabilityID":"CVE-2023-29401","PkgName":"github.com/gin-gonic/gin","InstalledVersion":"1.9.0","FixedVersion":"1.9.1","Severity":"MEDIUM","PkgIdentifier":{"PURL":"pkg:golang/github.com/gin-gonic/gin@1.9.0"}},
 {"VulnerabilityID":"CVE-2099-0001","PkgName":"github.com/unused/x","InstalledVersion":"1.0.0","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:golang/github.com/unused/x@1.0.0"}}]}]}"#;

#[test]
fn container_report_triage_and_payload() {
    let dir = std::env::temp_dir().join(format!("capyshield-cli-{}-vex-ecosystems", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let write = |p: &str, body: &str| std::fs::write(dir.join(p), body).unwrap();
    write("report.json", REPORT);
    write(
        "Dockerfile",
        "FROM nginx:1.27\nRUN apt-get install -y curl\nCMD [\"nginx\", \"-g\", \"daemon off;\"]\n",
    );
    write(
        "go.mod",
        "module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgithub.com/unused/x v1.0.0\n)\n",
    );
    write("main.go", "package main\n\nimport \"github.com/gin-gonic/gin\"\n");

    let out = Command::new(env!("CARGO_BIN_EXE_capyshield"))
        .current_dir(&dir)
        .env_remove("CAPYSHIELD_TOKEN")
        .args(["vex", "--input", "report.json", "--repo", ".", "--output", "vex.json", "--dry-run"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let doc: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("vex.json")).unwrap()).unwrap();
    let status = |id: &str| -> String {
        let s = doc["statements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["vulnerability"]["name"] == id)
            .unwrap();
        s["status"].as_str().unwrap().to_string()
    };
    assert_eq!(status("CVE-2024-1086"), "not_affected", "kernel in a container image");
    assert_eq!(status("CVE-2024-7347"), "affected", "nginx runs from CMD");
    assert_eq!(status("CVE-2024-2398"), "under_investigation", "installed, not shown to run");
    assert_eq!(status("CVE-2023-29401"), "affected", "gin is imported");
    assert_eq!(status("CVE-2099-0001"), "not_affected", "declared, never imported");

    // The cloud reads exactly these four facts (CLI v0.1 contract); nothing new leaks into the payload.
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    for f in payload["findings"].as_array().unwrap() {
        let mut keys: Vec<&str> = f["reachability"]["facts"].as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["dependency_scope", "imported_in_prod", "in_lockfile", "matched_files_count"]);
    }
}

/// Report fields are untrusted: an escape sequence in an id or package name never reaches the terminal raw.
#[test]
fn summary_escapes_report_fields() {
    let dir = std::env::temp_dir().join(format!("capyshield-cli-{}-vex-escape", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("package.json"), r#"{"dependencies":{"evil":"1"}}"#).unwrap();
    std::fs::write(dir.join("index.js"), "require('evil');\n").unwrap();
    let report = r#"{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Type":"npm","Vulnerabilities":[
        {"VulnerabilityID":"CVE-1\u001b]8;;https://x.example\u0007","PkgName":"evil","InstalledVersion":"1\u001b[2J","FixedVersion":"2","Severity":"HIGH"}]}]}"#;
    std::fs::write(dir.join("report.json"), report).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_capyshield"))
        .current_dir(&dir)
        .args(["vex", "--input", "report.json", "--repo", ".", "--output", "vex.json"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Affected, worst first"), "{stderr}");
    assert!(!stderr.contains('\u{1b}') && !stderr.contains('\u{7}'), "{stderr:?}");
}

#[test]
fn vex_rules_from_capyshield_yaml_merge_with_the_legacy_file() {
    const HINT: &str = "capyshield: .capyshield/vex-rules.yaml still works, but move its rules to vex.rules: in capyshield.yaml";
    let dir = std::env::temp_dir().join(format!("capyshield-cli-{}-vex-yaml-rules", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".capyshield")).unwrap();
    let write = |p: &str, body: &str| std::fs::write(dir.join(p), body).unwrap();
    write("report.json", REPORT);
    write("Dockerfile", "FROM nginx:1.27\nRUN apt-get install -y curl\nCMD [\"nginx\"]\n");
    write(
        "capyshield.yaml",
        "vex:\n  rules:\n    - vulnerability: CVE-2024-7347\n      package: nginx\n      status: not_affected\n      justification: vulnerable_code_not_in_execute_path\n",
    );
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_capyshield"))
            .current_dir(&dir)
            .env_remove("CAPYSHIELD_TOKEN")
            .args(["vex", "--input", "report.json", "--repo", "."])
            .output()
            .unwrap()
    };
    let status = |out: &std::process::Output, id: &str| -> String {
        let doc: Value = serde_json::from_slice(&out.stdout).expect("stdout is OpenVEX JSON");
        let s = doc["statements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["vulnerability"]["name"] == id)
            .unwrap();
        s["status"].as_str().unwrap().to_string()
    };

    // capyshield.yaml alone: the rule applies, no hint.
    let out = run();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(status(&out, "CVE-2024-7347"), "not_affected");
    assert!(!String::from_utf8_lossy(&out.stderr).contains(HINT));

    // Plus the legacy file: both apply, capyshield.yaml wins a clash, one hint on stderr, stdout stays JSON.
    write(
        ".capyshield/vex-rules.yaml",
        "rules:\n  - vulnerability: CVE-2024-7347\n    status: affected\n  - vulnerability: CVE-2024-2398\n    status: fixed\n",
    );
    let out = run();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.matches(HINT).count(), 1, "{stderr}");
    assert_eq!(status(&out, "CVE-2024-7347"), "not_affected");
    assert_eq!(status(&out, "CVE-2024-2398"), "fixed");

    // A rule that fails validation stops the run with the field named.
    write(
        "capyshield.yaml",
        "vex:\n  rules:\n    - vulnerability: CVE-1\n      status: not_affected\n",
    );
    let out = run();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("vex.rules"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn init_no_longer_writes_a_vex_rules_file() {
    let dir = std::env::temp_dir().join(format!("capyshield-cli-{}-init", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_capyshield"))
        .current_dir(&dir)
        .args(["init", "--no-ca"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let yaml = std::fs::read_to_string(dir.join("capyshield.yaml")).unwrap();
    assert!(yaml.contains("rules: []"), "{yaml}");
    assert!(!dir.join(".capyshield/vex-rules.yaml").exists());
    std::fs::remove_dir_all(&dir).ok();
}
