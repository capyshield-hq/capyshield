//! `capyshield pq` end to end, offline: probe-only targets on a closed local port, wrapped commands, exit codes,
//! outputs and `--sync` against a fake CapyShield Cloud.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};

fn closed_port() -> String {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    format!("127.0.0.1:{port}")
}

fn pq(args: &[&str]) -> (Option<i32>, String) {
    let out: Output = Command::new(env!("CARGO_BIN_EXE_capyshield"))
        .env_remove("CAPYSHIELD_TOKEN")
        .env_remove("CAPYSHIELD_API_KEY")
        .arg("pq")
        .args(args)
        .output()
        .unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn bad_fail_on_is_an_error() {
    let (code, err) = pq(&["--fail-on", "nope", "127.0.0.1:1"]);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("--fail-on \"nope\""), "{err}");
}

#[test]
fn needs_targets_or_a_command() {
    assert_eq!(pq(&[]).0, Some(1));
    assert_eq!(pq(&["example.com", "--", "true"]).0, Some(1));
}

#[test]
fn unreachable_target_is_unknown_and_can_fail_the_build() {
    let target = closed_port();
    let (code, err) = pq(&[&target]);
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("capyshield: 1 TLS host(s): 1 unknown"), "{err}");
    let (code, err) = pq(&["--fail-on", "server,unknown", &target]);
    assert_eq!(code, Some(5), "{err}");
}

#[test]
fn writes_cbom_summary_and_report() {
    let dir = std::env::temp_dir().join(format!("capyshield-pq-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cbom, md, report) = (dir.join("cbom.json"), dir.join("pq.md"), dir.join("pq.json"));
    let target = closed_port();
    let (code, err) = pq(&[
        "--cbom",
        cbom.to_str().unwrap(),
        "--summary",
        md.to_str().unwrap(),
        "--report",
        report.to_str().unwrap(),
        &target,
    ]);
    assert_eq!(code, Some(0), "{err}");
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&cbom).unwrap()).unwrap();
    assert_eq!(doc["specVersion"], "1.6");
    assert!(std::fs::read_to_string(&md).unwrap().starts_with("### Post-quantum readiness"));
    let r: serde_json::Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    assert_eq!(r["hosts"][0]["category"], "unknown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wrapped_command_exit_code_wins() {
    let (code, err) = pq(&["--", "true"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("capyshield: 0 TLS host(s)"), "{err}");
    let (code, err) = pq(&["--fail-on", "unknown", "--", "false"]);
    assert_eq!(code, Some(1), "{err}");
}

#[test]
fn sync_sends_the_contract_payload() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let stream = listener.incoming().next().unwrap().unwrap();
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
        let resp = r#"{"ok":true,"dropped":true}"#;
        write!(
            &stream,
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp}",
            resp.len()
        )
        .unwrap();
        (head, String::from_utf8(body).unwrap())
    });
    let target = closed_port();
    let out = Command::new(env!("CARGO_BIN_EXE_capyshield"))
        .env("CAPYSHIELD_API_URL", &url)
        .env("CAPYSHIELD_TOKEN", "cs_test_token")
        .args(["pq", "--sync", &target])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("post-quantum history is a Team feature"), "{err}");
    let (head, body) = server.join().unwrap();
    assert!(head.starts_with("POST /v1/pq/report "), "{head}");
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let mut keys: Vec<&str> = body.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    // `repo_id` (hash of the git remote) is present only when the working directory has an origin remote.
    keys.retain(|k| *k != "repo_id");
    assert_eq!(keys, ["cli_version", "generated_at", "hosts", "project"]);
    let (host, port) = target.split_once(':').unwrap();
    assert_eq!(
        body["hosts"],
        serde_json::json!([{
            "host": host, "port": port.parse::<u16>().unwrap(), "category": "unknown",
            "tls_version": null, "group": null, "cert_key": null, "connections": 0
        }])
    );
}
