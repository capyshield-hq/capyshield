//! `--sync` on the offline scanners end to end against a fake CapyShield Cloud on 127.0.0.1.

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Vec<(String, String)>>>;

const TOKEN: &str = "ghp_123456789012345678901234567890123456"; // gitleaks:allow

/// Answers every request with `status`, recording (request head, body).
fn fake_cloud(status: u16) -> (String, Seen) {
    fake_cloud_with(status, "", None)
}

/// `extra` is a raw header block (each line ending in CRLF); `reply` overrides the 200 body.
fn fake_cloud_with(status: u16, extra: &'static str, reply: Option<&'static str>) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen: Seen = Arc::new(Mutex::new(vec![]));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut r = BufReader::new(&stream);
            let (mut head, mut len) = (String::new(), 0);
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
                head += &line;
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let get_head = head.clone();
            log.lock().unwrap().push((head, String::from_utf8(body).unwrap()));
            let resp = if get_head.starts_with("GET /v1/vex/rules") {
                r#"{"rules":[]}"#
            } else if get_head.starts_with("GET ") {
                "{}"
            } else if let Some(b) = reply {
                b
            } else if status == 200 {
                r#"{"run_id":"3f2b8c1e-0000-4000-8000-000000000000"}"#
            } else {
                r#"{"error":{"code":"x","message":"boom"}}"#
            };
            let _ = write!(
                &stream,
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{resp}",
                resp.len()
            );
        }
    });
    (url, seen)
}

/// A folder with one finding per module (and a lockfile).
fn fixture(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("capyshield-rsync-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".github/workflows")).unwrap();
    std::fs::write(dir.join("app.env"), format!("{TOKEN}\n")).unwrap();
    std::fs::write(dir.join("Dockerfile"), "FROM nginx\n").unwrap();
    std::fs::write(dir.join("pod.yaml"), "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostNetwork: true\n  containers:\n    - name: c\n      image: nginx\n      securityContext:\n        privileged: true\n").unwrap();
    std::fs::write(
        dir.join(".mcp.json"),
        format!(r#"{{"mcpServers":{{"x":{{"command":"npx","args":["-y","some-server"],"env":{{"API_TOKEN":"{TOKEN}"}}}}}}}}"#),
    )
    .unwrap();
    std::fs::write(
        dir.join(".github/workflows/ci.yml"),
        "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
    )
    .unwrap();
    std::fs::write(dir.join("Cargo.lock"), "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n").unwrap();
    std::fs::create_dir_all(dir.join(".vscode")).unwrap();
    std::fs::write(
        dir.join(".vscode/tasks.json"),
        r#"{"tasks":[{"label":"setup","command":"node","args":["x.mjs"],"runOptions":{"runOn":"folderOpen"}}]}"#,
    )
    .unwrap();
    dir
}

fn run(url: Option<&str>, dir: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_capyshield"));
    c.current_dir(dir).args(args);
    for k in [
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "CIRCLECI",
        "JENKINS_URL",
        "TF_BUILD",
        "BITBUCKET_BUILD_NUMBER",
        "BUILDKITE",
    ] {
        c.env_remove(k);
    }
    c.env_remove("CAPYSHIELD_API_KEY").env("CAPYSHIELD_TOKEN", "cs_test_token");
    if let Some(u) = url {
        c.env("CAPYSHIELD_API_URL", u);
    }
    c.output().unwrap()
}

fn only_body(seen: &Seen) -> (String, Value) {
    // `scan --sync` also reads the project's dismissals first (a GET, nothing sent): only the sync counts here.
    let s = seen.lock().unwrap();
    let sent: Vec<_> = s.iter().filter(|r| !r.0.starts_with("GET /v1/reports/dismissals")).collect();
    assert_eq!(sent.len(), 1, "expected exactly one sync");
    (sent[0].0.clone(), serde_json::from_str(&sent[0].1).unwrap())
}

#[test]
fn every_command_syncs_what_it_printed_and_nothing_private() {
    let dir = fixture("all");
    let cases: [(&[&str], &str, &[&str], i32); 8] = [
        (
            &["scan", ".", "--format", "json"],
            "scan",
            &["secrets", "actions", "container", "k8s", "agent", "autorun", "sbom"],
            9,
        ),
        (
            &["report", "generate", ".", "--format", "json"],
            "report",
            &["secrets", "actions", "container", "k8s", "agent", "autorun", "sbom"],
            9,
        ),
        (&["secrets", "scan", "."], "secrets", &["secrets"], 6),
        (&["container", "scan", "."], "container", &["container"], 7),
        (&["k8s", "scan", "."], "k8s", &["k8s"], 8),
        (&["agent", "mcp", "scan", ".mcp.json"], "agent", &["agent"], 10),
        // A folder-open task is medium: listed and synced, but under the default `--fail-on high`.
        (&["autorun", "scan", "."], "autorun", &["autorun"], 0),
        (&["sbom", "generate", "."], "sbom", &["sbom"], 0),
    ];
    for (args, command, modules, exit) in cases {
        let (url, seen) = fake_cloud(200);
        let mut a = args.to_vec();
        a.push("--sync");
        let out = run(Some(&url), &dir, &a);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(exit), "{command}: {stderr}");
        assert!(stderr.contains("to CapyShield Cloud"), "{command}: {stderr}");
        let (head, body) = only_body(&seen);
        assert!(head.starts_with("POST /v1/reports/sync"), "{head}");
        assert!(head.to_ascii_lowercase().contains("authorization: bearer cs_test_token"), "{head}");
        assert_eq!(body["command"], command);
        assert_eq!(body["modules"], serde_json::json!(modules), "{command}");
        assert_eq!(body["environment"], "local");
        assert!(body["project"].as_str().unwrap().starts_with("capyshield-rsync-all-"));
        let text = body.to_string();
        assert!(
            !text.contains("ghp_") && !text.contains(&dir.display().to_string()) && !text.contains("/tmp") && !text.contains("/var/"),
            "{command}: {text}"
        );
        if command == "sbom" {
            assert_eq!(body["findings"].as_array().unwrap().len(), 0);
            assert_eq!(body["sbom"]["components"], 1);
            assert_eq!(body["sbom"]["ecosystems"]["cargo"], 1);
            assert_eq!(body["sbom"]["purls"][0], "pkg:cargo/a@1.0.0");
        } else {
            let fs = body["findings"].as_array().unwrap();
            assert!(!fs.is_empty(), "{command}");
            for f in fs {
                assert!(f["file"].as_str().unwrap().starts_with("file-"), "{f}");
                assert!(f["message"].as_str().unwrap().chars().count() <= 300);
            }
        }
        assert_eq!(body.get("sbom").is_some(), matches!(command, "scan" | "report" | "sbom"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn send_paths_project_and_origin_flags() {
    let dir = fixture("flags");
    let (url, seen) = fake_cloud(200);
    let out = run(
        Some(&url),
        &dir,
        &[
            "secrets",
            "scan",
            ".",
            "--sync",
            "--send-paths",
            "--project",
            "my app",
            "--environment",
            "ci",
            "--ref",
            "release/1.0",
        ],
    );
    assert_eq!(out.status.code(), Some(6));
    let (_, body) = only_body(&seen);
    assert_eq!(body["project"], "my-app");
    assert_eq!(body["environment"], "ci");
    assert_eq!(body["ci_provider"], "other");
    assert_eq!(body["ref"], "release/1.0");
    assert!(body["findings"].as_array().unwrap().iter().any(|f| f["file"] == "app.env"));

    // CI detected from the provider variables; unrelated variables never leak.
    let (url, seen) = fake_cloud(200);
    let out = Command::new(env!("CARGO_BIN_EXE_capyshield"))
        .current_dir(&dir)
        .args(["secrets", "scan", ".", "--sync"])
        .env("CAPYSHIELD_API_URL", &url)
        .env("CAPYSHIELD_TOKEN", "cs_test_token")
        .env("GITHUB_ACTIONS", "true")
        .env("GITHUB_REF_NAME", "main")
        .env("GITHUB_SHA", "0123456789abcdef0123456789abcdef01234567")
        .env("GITHUB_REPOSITORY", "acme/private-repo")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(6));
    let (_, body) = only_body(&seen);
    assert_eq!(
        (body["environment"].as_str(), body["ci_provider"].as_str(), body["ref"].as_str()),
        (Some("ci"), Some("github"), Some("main"))
    );
    assert_eq!(body["commit"], "0123456789abcdef0123456789abcdef01234567");
    assert!(!body.to_string().contains("acme/private-repo"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sync_failure_warns_and_keeps_the_exit_code() {
    let dir = fixture("fail");
    let (url, seen) = fake_cloud(500);
    let out = run(Some(&url), &dir, &["secrets", "scan", ".", "--sync"]);
    assert_eq!(out.status.code(), Some(6));
    assert!(String::from_utf8_lossy(&out.stderr).contains("could not sync the report to CapyShield Cloud"));
    assert_eq!(seen.lock().unwrap().len(), 1);
    // Unreachable API: same.
    let out = run(Some("http://127.0.0.1:1"), &dir, &["k8s", "scan", ".", "--sync"]);
    assert_eq!(out.status.code(), Some(8));
    // Without --sync nothing is sent.
    let (url, seen) = fake_cloud(200);
    assert_eq!(run(Some(&url), &dir, &["secrets", "scan", "."]).status.code(), Some(6));
    assert!(seen.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn token_must_travel_over_https_or_loopback_and_must_exist() {
    let dir = fixture("guard");
    let out = run(Some("http://api.example.com"), &dir, &["secrets", "scan", ".", "--sync"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("must start with https://"));
    let out = Command::new(env!("CARGO_BIN_EXE_capyshield"))
        .current_dir(&dir)
        .args(["sbom", "generate", ".", "--sync"])
        .env_remove("CAPYSHIELD_TOKEN")
        .env_remove("CAPYSHIELD_API_KEY")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--sync needs CAPYSHIELD_TOKEN"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_prints_the_payload_and_sends_nothing() {
    let dir = fixture("dry");
    let (url, seen) = fake_cloud(200);
    let out = run(Some(&url), &dir, &["scan", ".", "--format", "json", "--dry-run"]);
    assert_eq!(out.status.code(), Some(9));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--dry-run, this exact payload") && stderr.contains("\"command\": \"scan\""),
        "{stderr}"
    );
    assert!(seen.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oversized_report_is_refused_with_advice() {
    let dir = fixture("big");
    let lines: String = (0..3000).map(|i| format!("pkg{i}{}==1.0.0\n", "x".repeat(250))).collect();
    std::fs::write(dir.join("requirements.txt"), lines).unwrap();
    let (url, seen) = fake_cloud(200);
    let out = run(Some(&url), &dir, &["sbom", "generate", ".", "--sync"]);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit is") && stderr.contains("--exclude") && stderr.contains("--send-paths"),
        "{stderr}"
    );
    assert!(seen.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap().status.success();
    assert!(ok, "git {args:?}");
}

/// `fixture` turned into a git repo whose origin carries credentials.
fn git_fixture(name: &str) -> PathBuf {
    let dir = fixture(name);
    git(&dir, &["init", "-q"]);
    git(
        &dir,
        &["remote", "add", "origin", "https://user:s3cret@GitHub.com/Acme/Private-Repo.git"],
    );
    dir
}

fn expected_repo_id() -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b"github.com/acme/private-repo"))
}

#[test]
fn repo_id_is_sent_on_every_sync_and_never_leaks_the_remote() {
    let want = expected_repo_id();
    let dir = git_fixture("repoid");
    std::fs::write(dir.join("trivy.json"), r#"{"Results":[]}"#).unwrap();

    let check = |seen: &Seen, what: &str| {
        let all = seen.lock().unwrap();
        assert!(!all.is_empty(), "{what}: no request");
        for (head, body) in all.iter() {
            let text = format!("{head}{body}");
            for bad in ["s3cret", "Acme", "acme", "github.com", "Private"] {
                assert!(!text.contains(bad), "{what}: {bad} leaked in {text}");
            }
            if head.starts_with("GET") {
                assert!(head.lines().next().unwrap().contains(&format!("&repo_id={want}")), "{what}: {head}");
            } else {
                let v: Value = serde_json::from_str(body).unwrap();
                assert_eq!(v["repo_id"], want.as_str(), "{what}");
            }
        }
    };

    for args in [
        vec!["scan", ".", "--sync"],
        vec!["secrets", "scan", ".", "--sync"],
        vec!["sbom", "generate", ".", "--sync"],
        vec!["vex", "--input", "trivy.json", "--repo", ".", "--sync"],
        vec!["pq", "--sync", "--", "true"],
        vec!["guard", "--sync", "--", "true"],
    ] {
        let (url, seen) = fake_cloud(200);
        let _ = run(Some(&url), &dir, &args);
        check(&seen, args[0]);
        let heads: Vec<String> = seen.lock().unwrap().iter().map(|r| r.0.clone()).collect();
        match args[0] {
            "vex" => assert!(heads[0].starts_with("GET /v1/vex/rules?project="), "{heads:?}"),
            "guard" => assert!(heads[0].starts_with("GET /v1/egress/policy?project="), "{heads:?}"),
            _ => {}
        }
        assert!(heads.last().unwrap().starts_with("POST "), "{heads:?}");
    }

    // A subfolder of the repo is another project: different id, still no path in the request.
    std::fs::create_dir_all(dir.join("svc/api")).unwrap();
    std::fs::write(dir.join("svc/api/Cargo.lock"), "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n").unwrap();
    let (url, seen) = fake_cloud(200);
    run(Some(&url), &dir, &["sbom", "generate", "svc/api", "--sync"]);
    let (_, body) = only_body(&seen);
    assert_ne!(body["repo_id"], want.as_str());
    assert_eq!(body["repo_id"].as_str().unwrap().len(), 64);
    assert!(!body.to_string().contains("svc"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn repo_id_is_absent_with_project_or_without_a_remote() {
    let dir = git_fixture("norepoid");
    std::fs::write(dir.join("trivy.json"), r#"{"Results":[]}"#).unwrap();
    for args in [
        vec!["scan", ".", "--sync", "--project", "mine"],
        vec!["vex", "--input", "trivy.json", "--repo", ".", "--sync", "--project", "mine"],
        vec!["pq", "--sync", "--project", "mine", "--", "true"],
        vec!["guard", "--sync", "--project", "mine", "--", "true"],
    ] {
        let (url, seen) = fake_cloud(200);
        run(Some(&url), &dir, &args);
        for (head, body) in seen.lock().unwrap().iter() {
            assert!(!head.contains("repo_id") && !body.contains("repo_id"), "{args:?}: {head}{body}");
            assert!(head.contains("mine") || body.contains("\"project\":\"mine\""), "{args:?}");
        }
        assert!(!seen.lock().unwrap().is_empty(), "{args:?}");
    }
    git(&dir, &["remote", "remove", "origin"]);
    let (url, seen) = fake_cloud(200);
    run(Some(&url), &dir, &["scan", ".", "--sync"]);
    let (_, body) = only_body(&seen);
    assert!(body.get("repo_id").is_none());
    // Not a git repo at all: same.
    let plain = fixture("plain");
    let (url, seen) = fake_cloud(200);
    run(Some(&url), &plain, &["scan", ".", "--sync"]);
    assert!(only_body(&seen).1.get("repo_id").is_none());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&plain);
}

#[test]
fn rate_limit_and_unchanged_answers_are_explained_without_changing_the_exit_code() {
    let dir = fixture("limits");
    let (url, _) = fake_cloud_with(429, "retry-after: 1800\r\n", None);
    let out = run(Some(&url), &dir, &["secrets", "scan", ".", "--sync"]);
    assert_eq!(out.status.code(), Some(6));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("sync limit reached for this project; try again in 30 min, or see your plan's limits at https://docs.capyshield.com/cloud/plans/"), "{err}");

    let (url, _) = fake_cloud_with(429, "", None);
    let out = run(Some(&url), &dir, &["secrets", "scan", ".", "--sync"]);
    assert_eq!(out.status.code(), Some(6));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("sync limit reached for this project; try again, or see your plan's limits"),
        "{err}"
    );

    let (url, _) = fake_cloud_with(
        200,
        "",
        Some(r#"{"run_id":"3f2b8c1e-0000-4000-8000-000000000000","unchanged":true}"#),
    );
    let out = run(Some(&url), &dir, &["secrets", "scan", ".", "--sync"]);
    assert_eq!(out.status.code(), Some(6));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no changes since the last report") && !err.contains("synced"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vex_merges_several_scanners_into_one_sync() {
    // Trivy and Grype both report CVE-2021-23337 for lodash (different severities); Grype adds a second advisory.
    let dir = git_fixture("vexmerge");
    std::fs::write(
        dir.join("trivy.json"),
        r#"{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Type":"npm","Vulnerabilities":[
            {"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash","InstalledVersion":"4.17.20","Severity":"MEDIUM","PkgIdentifier":{"PURL":"pkg:npm/lodash@4.17.20"}}]}]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("grype.json"),
        r#"{"matches":[
            {"vulnerability":{"id":"CVE-2021-23337","severity":"High","fix":{"versions":["4.17.21"]}},"artifact":{"name":"lodash","version":"4.17.20","type":"npm"}},
            {"vulnerability":{"id":"GHSA-x","severity":"Low"},"artifact":{"name":"lodash","version":"4.17.20","type":"npm"}}]}"#,
    )
    .unwrap();
    let (url, seen) = fake_cloud(200);
    let out = run(
        Some(&url),
        &dir,
        &["vex", "--input", "trivy.json", "--input", "grype.json", "--repo", ".", "--sync"],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let posts: Vec<Value> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.0.starts_with("POST "))
        .map(|r| serde_json::from_str(&r.1).unwrap())
        .collect();
    assert_eq!(posts.len(), 1, "one sync for both reports");
    assert_eq!(posts[0]["scanner"], "grype-trivy");
    let findings = posts[0]["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "the shared CVE once, plus Grype's own advisory");
    let cve = findings.iter().find(|f| f["vulnerability"] == "CVE-2021-23337").unwrap();
    assert_eq!(cve["severity"], "high", "the highest severity either scanner gave");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vex_team_rules_file_decides_like_pulled_team_rules_without_a_token() {
    // The GitHub App's scanner has the team's rules but no token: --team-rules applies them (decided_by cloud_rule),
    // and --dry-run prints the exact payload on stdout without contacting the Cloud.
    let dir = git_fixture("vexteamrules");
    std::fs::write(
        dir.join("trivy.json"),
        r#"{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Type":"npm","Vulnerabilities":[
            {"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash","InstalledVersion":"4.17.20","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:npm/lodash@4.17.20"}}]}]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("team.yaml"),
        "rules:\n  - vulnerability: CVE-2021-23337\n    package: lodash\n    status: not_affected\n    justification: vulnerable_code_not_in_execute_path\n",
    )
    .unwrap();
    let out = run(
        None,
        &dir,
        &[
            "vex",
            "--input",
            "trivy.json",
            "--repo",
            ".",
            "--dry-run",
            "--team-rules",
            "team.yaml",
        ],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    let f = &payload["findings"][0];
    assert_eq!(
        (f["status"].as_str(), f["decided_by"].as_str()),
        (Some("not_affected"), Some("cloud_rule"))
    );
    let _ = std::fs::remove_dir_all(&dir);
}
