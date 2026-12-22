//! `capyshield container`: offline Dockerfile and docker-compose checks (root user, unpinned
//! base images, shell-pipe installs, secrets baked into the image, privileged runtime config).
//! `--image` inspects an already-pulled local Docker image; no registry is contacted.

use crate::scan::{Finding, LineFinder, display_path, read_text, walk};
use capyshield_scanner::Scanner;
use serde_json::Value as Json;
use serde_yaml::Value as Yaml;
use std::path::Path;

fn finding(
    module: &'static str,
    severity: &'static str,
    rule: &str,
    file: &str,
    line: usize,
    message: String,
    remediation: &'static str,
) -> Finding {
    Finding {
        module,
        severity,
        rule: rule.into(),
        file: file.into(),
        line,
        message,
        remediation,
    }
}

struct Instr {
    op: String,
    arg: String,
    line: usize,
}

/// Logical Dockerfile instructions: continuations joined, comments/blank lines dropped.
fn instructions(text: &str) -> Vec<Instr> {
    let mut out = vec![];
    let mut logical = String::new();
    let mut start = 0usize;
    for (i, raw) in text.lines().enumerate() {
        let trimmed = raw.trim();
        if logical.is_empty() {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start = i + 1;
        }
        let cont = trimmed.ends_with('\\');
        logical.push_str(trimmed.trim_end_matches('\\').trim());
        if cont {
            logical.push(' ');
            continue;
        }
        let mut parts = logical.splitn(2, char::is_whitespace);
        let op = parts.next().unwrap_or("").to_ascii_uppercase();
        out.push(Instr {
            op,
            arg: parts.next().unwrap_or("").trim().to_string(),
            line: start,
        });
        logical.clear();
    }
    out
}

const SECRET_BASENAMES: &[&str] = &[
    ".env",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".npmrc",
    ".pypirc",
    "credentials",
    "service-account.json",
];

fn is_secret_source(src: &str) -> bool {
    let base = src.rsplit('/').next().unwrap_or(src);
    SECRET_BASENAMES.contains(&base)
        || base.starts_with(".env.")
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || base.ends_with(".pfx")
}

/// A stage's `AS` name, lowercased: `FROM golang:1.22 AS build` → `build`.
fn stage_name(from: &Instr) -> Option<String> {
    let toks: Vec<&str> = from.arg.split_whitespace().collect();
    toks.iter()
        .position(|t| t.eq_ignore_ascii_case("as"))
        .and_then(|p| toks.get(p + 1))
        .map(|s| s.to_ascii_lowercase())
}

pub fn audit_dockerfile(file: &str, text: &str, scanner: &Scanner) -> Vec<Finding> {
    let mut out = vec![];
    let instrs = instructions(text);
    let stages: Vec<&Instr> = instrs.iter().filter(|i| i.op == "FROM").collect();
    let stage_names: Vec<String> = stages.iter().filter_map(|f| stage_name(f)).collect();

    for from in &stages {
        let image = from.arg.split_whitespace().find(|t| !t.starts_with("--")).unwrap_or("");
        if image.eq_ignore_ascii_case("scratch") || stage_names.iter().any(|s| s == &image.to_ascii_lowercase()) {
            continue;
        }
        let (name, digest) = match image.split_once('@') {
            Some((n, d)) => (n, Some(d)),
            None => (image, None),
        };
        let tag = name
            .rsplit(':')
            .next()
            .filter(|_| name.contains(':') && !name.rsplit(':').next().is_some_and(|t| t.contains('/')));
        match (tag, digest) {
            (_, Some(_)) => {}
            (Some("latest"), None) | (None, None) => out.push(finding(
                "container",
                "medium",
                "base-image-latest",
                file,
                from.line,
                format!("base image `{image}` is not pinned (missing or `latest` tag); rebuilds silently change the base"),
                "Pin the base image by digest, e.g. `FROM nginx@sha256:<digest>`.",
            )),
            (Some(_), None) => out.push(finding(
                "container",
                "low",
                "base-image-unpinned",
                file,
                from.line,
                format!("base image `{image}` carries a tag but no digest pin"),
                "Pin the base image by digest (`@sha256:...`) so rebuilds are reproducible.",
            )),
        }
    }

    // Root user: only the final stage ships, so only its user counts. Build stages (compilers, tool images whose
    // output is `COPY --from`'d) run as root by default and never reach production. The final stage's user is its last
    // USER; without one it inherits from its base: an earlier stage (`FROM builder`) passes on that stage's user, an
    // external image is taken as root.
    let mut stage_users: Vec<(Option<String>, Option<&Instr>)> = vec![]; // (stage name, effective USER) per stage
    for (i, from) in stages.iter().enumerate() {
        let image = from
            .arg
            .split_whitespace()
            .find(|t| !t.starts_with("--"))
            .unwrap_or("")
            .to_ascii_lowercase();
        let next_line = stages.get(i + 1).map_or(usize::MAX, |f| f.line);
        let own = instrs
            .iter()
            .rev()
            .find(|x| x.op == "USER" && x.line > from.line && x.line < next_line);
        let inherited = || {
            stage_users
                .iter()
                .rev()
                .find(|(n, _)| n.as_deref() == Some(image.as_str()))
                .and_then(|(_, u)| *u)
        };
        let user = own.or_else(inherited);
        stage_users.push((stage_name(from), user));
    }
    if let (Some(last), Some((_, user))) = (stages.last(), stage_users.last()) {
        match user {
            None => out.push(finding(
                "container",
                "high",
                "runs-as-root",
                file,
                last.line,
                "the final stage sets no USER and runs as root by default".into(),
                "Add `USER <non-root>` (and create the user first) to the final stage; build stages may stay root.",
            )),
            Some(u) if ["root", "0", "0:0", "root:root"].contains(&u.arg.split_whitespace().next().unwrap_or("")) => out.push(finding(
                "container",
                "high",
                "runs-as-root",
                file,
                u.line,
                format!("the final stage explicitly runs as root (`USER {}`)", u.arg),
                "Run as a dedicated non-root user (`USER 10001` or similar).",
            )),
            Some(_) => {}
        }
    }
    for instr in &instrs {
        match instr.op.as_str() {
            "RUN" => {
                let a = instr.arg.to_ascii_lowercase();
                if (a.contains("curl") || a.contains("wget"))
                    && ["| sh", "|sh", "| bash", "|bash", "| zsh", "|zsh"].iter().any(|p| a.contains(p))
                {
                    out.push(finding(
                        "container",
                        "high",
                        "curl-pipe-shell",
                        file,
                        instr.line,
                        "RUN pipes a remote download straight into a shell".into(),
                        "Download to a file, verify a checksum/signature, then execute; or install from the verified base image packages.",
                    ));
                }
            }
            "COPY" | "ADD" => {
                let toks: Vec<&str> = instr.arg.split_whitespace().filter(|t| !t.starts_with("--")).collect();
                // Every token but the last (the destination) is a source: `COPY a .env /app/`.
                if let Some(src) = toks[..toks.len().saturating_sub(1)].iter().find(|s| is_secret_source(s)) {
                    out.push(finding(
                        "container",
                        "high",
                        "copy-secret-file",
                        file,
                        instr.line,
                        format!("`{src}` is copied into the image; anything in a layer is recoverable from the published image"),
                        "Use a build secret / mounted secret instead (e.g. `--mount=type=secret`) and keep credentials out of layers.",
                    ));
                }
                if instr.op == "ADD" && (instr.arg.contains("http://") || instr.arg.contains("https://")) {
                    out.push(finding(
                        "container",
                        "medium",
                        "add-remote-url",
                        file,
                        instr.line,
                        "ADD fetches a remote URL without checksum verification".into(),
                        "Pin and verify remote artifacts (checksum/signature), or COPY them from a pinned stage.",
                    ));
                }
            }
            "ENV" | "ARG" => {
                for pair in instr.arg.split_whitespace() {
                    if let Some((k, v)) = pair.split_once('=') {
                        let upper = k.to_ascii_uppercase();
                        if ["PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "APIKEY", "PRIVATE"]
                            .iter()
                            .any(|p| upper.contains(p))
                            && v.len() >= 4
                            && !v.starts_with('$')
                        {
                            out.push(finding(
                                "container",
                                "high",
                                "secret-in-env",
                                file,
                                instr.line,
                                format!("`{k}` is assigned a literal value in the image configuration (value not shown)"),
                                "Inject secrets at runtime (secret store / orchestrator secret), never as baked-in ENV/ARG defaults.",
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for mut f in crate::secrets::scan_bytes(file, text.as_bytes(), scanner, &[], None) {
        f.module = "container";
        f.rule = "secret-in-dockerfile".into();
        f.severity = "critical";
        out.push(f);
    }
    out
}

pub fn audit_compose(file: &str, text: &str, scanner: &Scanner) -> Result<Vec<Finding>, String> {
    let mut doc: Yaml = serde_yaml::from_str(text).map_err(|e| format!("{file}: {e}"))?;
    // Compose resolves `<<: *base` (x-* fragments); serde_yaml does not unless asked, and settings
    // hidden in a merged fragment would otherwise skip every check.
    doc.apply_merge().map_err(|e| format!("{file}: {e}"))?;
    let mut lines = LineFinder::new(text);
    let mut out = vec![];
    let Some(services) = doc.get("services").and_then(Yaml::as_mapping) else {
        return Ok(out);
    };
    for (name, svc) in services {
        let name = name.as_str().unwrap_or("?");
        let needle = |lines: &mut LineFinder, n: &str| lines.find(n);
        if svc.get("privileged").and_then(Yaml::as_bool) == Some(true) {
            out.push(finding(
                "container",
                "critical",
                "privileged-container",
                file,
                needle(&mut lines, "privileged"),
                format!("service `{name}` runs privileged"),
                "Remove `privileged: true`; grant only the specific capabilities the workload needs.",
            ));
        }
        if svc.get("network_mode").and_then(Yaml::as_str) == Some("host") {
            out.push(finding(
                "container",
                "high",
                "host-network",
                file,
                needle(&mut lines, "network_mode"),
                format!("service `{name}` uses the host network namespace"),
                "Use an isolated bridge/overlay network and publish only the needed ports.",
            ));
        }
        if let Some(caps) = svc.get("cap_add").and_then(Yaml::as_sequence) {
            for cap in caps.iter().filter_map(Yaml::as_str) {
                if ["SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "DAC_OVERRIDE"].contains(&cap) {
                    out.push(finding(
                        "container",
                        "high",
                        "risky-capability",
                        file,
                        needle(&mut lines, cap),
                        format!("service `{name}` adds capability `{cap}`"),
                        "Drop the capability; add back only what the workload provably needs.",
                    ));
                }
            }
        }
        if let Some(vols) = svc.get("volumes").and_then(Yaml::as_sequence) {
            for v in vols.iter().filter_map(Yaml::as_str) {
                if v.contains("docker.sock") || v.contains(":/proc") || v.starts_with("/dev") {
                    out.push(finding(
                        "container",
                        "high",
                        "host-path-volume",
                        file,
                        needle(&mut lines, v),
                        format!("service `{name}` mounts a sensitive host path (`{v}`)"),
                        "Do not mount docker.sock or host device/proc paths into containers.",
                    ));
                }
            }
        }
    }
    for mut f in crate::secrets::scan_bytes(file, text.as_bytes(), scanner, &[], None) {
        f.module = "container";
        f.rule = "secret-in-compose".into();
        f.severity = "critical";
        out.push(f);
    }
    Ok(out)
}

/// Audit `docker image inspect` JSON for an already-local image (no registry contact).
pub fn audit_image_inspect(image: &str, json_text: &str) -> Result<Vec<Finding>, String> {
    // `user:pass@registry/app` carries registry credentials; a digest (`app@sha256:..`) has no `/` after the `@`
    let image = match image.split_once('@') {
        Some((cred, rest)) if !cred.contains('/') && rest.contains('/') => rest,
        _ => image,
    };
    let doc: Json = serde_json::from_str(json_text).map_err(|e| format!("docker image inspect {image}: {e}"))?;
    let arr = doc
        .as_array()
        .ok_or_else(|| format!("docker image inspect {image}: unexpected output"))?;
    let mut out = vec![];
    for entry in arr {
        let user = entry.pointer("/Config/User").and_then(Json::as_str).unwrap_or("");
        if ["", "root", "0", "root:root", "0:0"].contains(&user) {
            out.push(finding(
                "container",
                "high",
                "image-runs-as-root",
                &format!("image:{image}"),
                1,
                format!(
                    "image `{image}` defaults to root (Config.User is {})",
                    if user.is_empty() { "unset" } else { user }
                ),
                "Set `USER <non-root>` in the Dockerfile and rebuild.",
            ));
        }
    }
    Ok(out)
}

/// Line of the first `COPY`/`ADD` whose source is the whole build context (`.` or `./`).
pub fn copies_whole_context(text: &str) -> Option<usize> {
    instructions(text).into_iter().find_map(|i| {
        if i.op != "COPY" && i.op != "ADD" {
            return None;
        }
        let toks: Vec<&str> = i.arg.split_whitespace().filter(|t| !t.starts_with("--")).collect();
        toks[..toks.len().saturating_sub(1)]
            .iter()
            .any(|s| *s == "." || *s == "./")
            .then_some(i.line)
    })
}

pub fn is_dockerfile_name(name: &str) -> bool {
    name == "Dockerfile" || name == "Containerfile" || name.starts_with("Dockerfile.") || name.starts_with("Containerfile.")
}

pub fn scan_path(root: &Path, scanner: &Scanner) -> Result<Vec<Finding>, String> {
    let mut out = vec![];
    for path in walk(root)? {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let rel = display_path(root, &path);
        if is_dockerfile_name(&name) {
            if let Some(text) = read_text(&path) {
                out.extend(audit_dockerfile(&rel, &text, scanner));
                // ponytail: assumes the build context is the Dockerfile's folder (the usual layout);
                // a compose `context:` elsewhere is not followed.
                let dir = path.parent().unwrap_or(root);
                let ignored = dir.join(".dockerignore").exists() || dir.join(format!("{name}.dockerignore")).exists();
                if !ignored && let Some(line) = copies_whole_context(&text) {
                    out.push(finding(
                        "container",
                        "medium",
                        "copy-context-without-dockerignore",
                        &rel,
                        line,
                        "the whole build context is copied and there is no `.dockerignore`, so `.env`, `.git` and local files land in the image".into(),
                        "Add a `.dockerignore` next to the Dockerfile excluding `.git`, `.env*`, secrets and build output, or copy only the files the image needs.",
                    ));
                }
            }
        } else if (name.starts_with("docker-compose") || name.starts_with("compose."))
            && (name.ends_with(".yml") || name.ends_with(".yaml"))
            && let Some(text) = read_text(&path)
        {
            // Same policy as k8s: one unparsable file must not abort a directory scan (or `report`).
            match audit_compose(&rel, &text, scanner) {
                Ok(f) => out.extend(f),
                Err(e) => eprintln!("capyshield: warning: skipping {}", crate::scan::term_safe(&e)),
            }
        }
    }
    Ok(out)
}
