//! `capyshield k8s`: offline Kubernetes manifest checks (privileged pods, host namespaces and
//! hostPath mounts, missing resource limits / non-root settings, overly permissive RBAC,
//! plaintext secrets, Ingress without TLS, workloads with no NetworkPolicy in the scanned set).

use crate::scan::{Finding, display_path, read_text, walk};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use capyshield_scanner::Scanner;
use serde_yaml::Value;
use std::path::Path;

fn finding(severity: &'static str, rule: &str, file: &str, line: usize, message: String, remediation: &'static str) -> Finding {
    Finding {
        module: "k8s",
        severity,
        rule: rule.into(),
        file: file.into(),
        line,
        message,
        remediation,
    }
}

fn dig<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |cur, k| cur.get(*k))
}

fn seq(v: Option<&Value>) -> Vec<&Value> {
    v.and_then(Value::as_sequence).map(|s| s.iter().collect()).unwrap_or_default()
}

fn pod_spec(doc: &Value) -> Option<&Value> {
    match doc.get("kind").and_then(Value::as_str)? {
        "Pod" => doc.get("spec"),
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "ReplicationController" | "Job" => {
            dig(doc, &["spec", "template", "spec"])
        }
        "CronJob" => dig(doc, &["spec", "jobTemplate", "spec", "template", "spec"]),
        _ => None,
    }
}

pub fn scan_path(root: &Path, scanner: &Scanner) -> Result<Vec<Finding>, String> {
    let mut files: Vec<(String, String)> = vec![];
    for path in walk(root)? {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if (ext == "yaml" || ext == "yml")
            && let Some(text) = read_text(&path)
        {
            files.push((display_path(root, &path), text));
        }
    }
    scan_texts(&files, scanner)
}

/// Audit in-memory `(file, text)` manifests. A `NetworkPolicy` anywhere in the set satisfies
/// the missing-policy check for every workload.
pub fn scan_texts(files: &[(String, String)], scanner: &Scanner) -> Result<Vec<Finding>, String> {
    // (file, document text, line offset of the document in the file, parsed value). Documents are split
    // here rather than by serde_yaml's stream reader so each finding's line is searched for only inside
    // its own document.
    let mut docs: Vec<(String, String, usize, Value)> = vec![];
    for (file, text) in files {
        let mut chunks: Vec<(usize, String)> = vec![(0, String::new())];
        for (i, l) in text.lines().enumerate() {
            if l.trim_end() == "---" || l.starts_with("--- ") {
                chunks.push((i + 1, String::new()));
            } else {
                let cur = &mut chunks.last_mut().expect("starts non-empty").1;
                cur.push_str(l);
                cur.push('\n');
            }
        }
        for (offset, chunk) in chunks {
            // `<<: *anchor` merges are honored by kubectl (go-yaml); resolve them so merged fields are audited.
            match serde_yaml::from_str::<Value>(&chunk).and_then(|mut v| v.apply_merge().map(|()| v)) {
                Ok(v) if !v.is_null() => docs.push((file.clone(), chunk, offset, v)),
                Ok(_) => {}
                // A directory scan walks every *.yaml, including files that are not
                // manifests (allowlists, app config). Skip those with a warning
                // instead of aborting the whole scan (and `report`, which aggregates us).
                Err(e) => {
                    eprintln!("capyshield: warning: skipping {}", crate::scan::term_safe(&format!("{file}: {e}")));
                    break;
                }
            }
        }
    }
    let has_netpol = docs
        .iter()
        .any(|(_, _, _, d)| d.get("kind").and_then(Value::as_str) == Some("NetworkPolicy"));
    let mut out = vec![];
    // Occurrence counters per (file, document, needle) so repeated needles map to successive lines.
    type Seen = std::collections::HashMap<(String, usize, String), usize>;
    let mut seen: Seen = Seen::new();
    let line = |seen: &mut Seen, file: &str, text: &str, offset: usize, needle: &str| {
        let n = seen.entry((file.to_string(), offset, needle.to_string())).or_default();
        let hit = text.lines().enumerate().filter(|(_, l)| l.contains(needle)).nth(*n);
        *n += 1;
        offset + hit.map_or(1, |(i, _)| i + 1)
    };

    for (file, text, offset, doc) in &docs {
        let kind = doc.get("kind").and_then(Value::as_str).unwrap_or("");
        let name = dig(doc, &["metadata", "name"]).and_then(Value::as_str).unwrap_or("?");
        let at = |seen: &mut Seen, needle: &str| line(seen, file, text, *offset, needle);
        // First line containing `needle` in this document, without advancing any counter: anchors
        // findings about a field that is missing (so has no line of its own).
        let anchor = |needle: &str| *offset + text.lines().position(|l| l.contains(needle)).map_or(1, |i| i + 1);

        if let Some(spec) = pod_spec(doc) {
            for (field, rule) in [
                ("hostNetwork", "k8s-host-network"),
                ("hostPID", "k8s-host-pid"),
                ("hostIPC", "k8s-host-ipc"),
            ] {
                if spec.get(field).and_then(Value::as_bool) == Some(true) {
                    out.push(finding(
                        "high",
                        rule,
                        file,
                        at(&mut seen, field),
                        format!("{kind}/{name} shares the host {field} namespace"),
                        "Remove host namespace sharing; keep the pod in its own network/IPC/PID namespace.",
                    ));
                }
            }
            for vol in seq(spec.get("volumes")) {
                if let Some(hp) = vol.get("hostPath") {
                    let p = hp.get("path").and_then(Value::as_str).unwrap_or("?");
                    out.push(finding(
                        "high",
                        "k8s-hostpath-volume",
                        file,
                        at(&mut seen, "hostPath"),
                        format!("{kind}/{name} mounts host path `{p}`"),
                        "Avoid hostPath volumes; use a PVC or CSI driver with scoped access.",
                    ));
                }
            }
            let pod_sc = spec.get("securityContext");
            let pod_nonroot = pod_sc.and_then(|sc| sc.get("runAsNonRoot")).and_then(Value::as_bool) == Some(true);
            let pod_user0 = pod_sc.and_then(|sc| sc.get("runAsUser")).and_then(Value::as_i64) == Some(0);
            if pod_user0 {
                out.push(finding(
                    "high",
                    "k8s-run-as-root",
                    file,
                    at(&mut seen, "runAsUser"),
                    format!("{kind}/{name} sets runAsUser: 0"),
                    "Run as a non-root UID with `runAsUser` and `runAsNonRoot: true`.",
                ));
            }
            let mut containers = seq(spec.get("containers"));
            containers.extend(seq(spec.get("initContainers")));
            for c in containers {
                let cname = c.get("name").and_then(Value::as_str).unwrap_or("?");
                let sc = c.get("securityContext");
                if sc.and_then(|s| s.get("privileged")).and_then(Value::as_bool) == Some(true) {
                    out.push(finding(
                        "critical",
                        "k8s-privileged",
                        file,
                        at(&mut seen, "privileged"),
                        format!("{kind}/{name} container `{cname}` runs privileged"),
                        "Never run privileged; drop ALL capabilities and add back only what is needed.",
                    ));
                }
                if sc.and_then(|s| s.get("allowPrivilegeEscalation")).and_then(Value::as_bool) == Some(true) {
                    out.push(finding(
                        "high",
                        "k8s-privilege-escalation",
                        file,
                        at(&mut seen, "allowPrivilegeEscalation"),
                        format!("{kind}/{name} container `{cname}` allows privilege escalation"),
                        "Set `allowPrivilegeEscalation: false`.",
                    ));
                }
                let null = Value::Null;
                let caps = dig(sc.unwrap_or(&null), &["capabilities", "add"]);
                for cap in seq(caps).iter().filter_map(|v| v.as_str()) {
                    if ["SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "DAC_OVERRIDE"].contains(&cap) {
                        out.push(finding(
                            "high",
                            "k8s-risky-capability",
                            file,
                            at(&mut seen, cap),
                            format!("{kind}/{name} container `{cname}` adds capability `{cap}`"),
                            "Drop the capability; add back only what the workload provably needs.",
                        ));
                    }
                }
                let c_user0 = sc.and_then(|s| s.get("runAsUser")).and_then(Value::as_i64) == Some(0);
                let c_nonroot = sc.and_then(|s| s.get("runAsNonRoot")).and_then(Value::as_bool) == Some(true);
                if c_user0 && !pod_nonroot {
                    out.push(finding(
                        "high",
                        "k8s-run-as-root",
                        file,
                        at(&mut seen, "runAsUser"),
                        format!("{kind}/{name} container `{cname}` sets runAsUser: 0"),
                        "Run as a non-root UID with `runAsUser` and `runAsNonRoot: true`.",
                    ));
                } else if !pod_nonroot && !c_nonroot {
                    out.push(finding(
                        "medium",
                        "k8s-missing-run-as-nonroot",
                        file,
                        anchor(&format!("name: {cname}")),
                        format!("{kind}/{name} container `{cname}` does not set runAsNonRoot"),
                        "Set `runAsNonRoot: true` (pod or container) so the image cannot silently run as root.",
                    ));
                }
                let limits = dig(c, &["resources", "limits"]);
                let has_cpu = limits.and_then(|l| l.get("cpu")).is_some();
                let has_mem = limits.and_then(|l| l.get("memory")).is_some();
                if !has_cpu || !has_mem {
                    out.push(finding(
                        "medium",
                        "k8s-missing-resource-limits",
                        file,
                        anchor(&format!("name: {cname}")),
                        format!(
                            "{kind}/{name} container `{cname}` is missing resource limits ({})",
                            match (has_cpu, has_mem) {
                                (false, false) => "cpu, memory",
                                (false, true) => "cpu",
                                _ => "memory",
                            }
                        ),
                        "Set resources.limits.cpu and resources.limits.memory so a runaway pod cannot starve the node.",
                    ));
                }
                if let Some(image) = c.get("image").and_then(Value::as_str) {
                    let bare = image.split('@').next().unwrap_or(image);
                    let tagged = bare.rsplit(':').next().is_some_and(|t| !t.contains('/') && bare.contains(':'));
                    // A digest pin (`image@sha256:...`) is pinned regardless of tag.
                    if !image.contains('@') && (!tagged || bare.ends_with(":latest")) {
                        out.push(finding(
                            "medium",
                            "k8s-unpinned-image",
                            file,
                            at(&mut seen, "image:"),
                            format!("{kind}/{name} container `{cname}` uses unpinned image `{image}`"),
                            "Pin images by digest (`@sha256:...`) for reproducible deploys.",
                        ));
                    }
                }
                for env in seq(c.get("env")) {
                    let ename = env.get("name").and_then(Value::as_str).unwrap_or("?");
                    if let Some(v) = env.get("value").and_then(Value::as_str) {
                        if !scanner.scan_matches(v.as_bytes()).is_empty() {
                            out.push(finding("high", "k8s-plain-secret-env", file, at(&mut seen, ename), format!("{kind}/{name} container `{cname}` sets env `{ename}` to a literal credential-looking value (not shown); use valueFrom.secretKeyRef"), "Inject secrets via `valueFrom.secretKeyRef` from a Kubernetes Secret, never literal env values."));
                        } else if ["PASSWORD", "PASSWD", "SECRET", "TOKEN"]
                            .iter()
                            .any(|p| ename.to_ascii_uppercase().contains(p))
                            && v.len() >= 8
                        {
                            out.push(finding(
                                "medium",
                                "k8s-plain-secret-env",
                                file,
                                at(&mut seen, ename),
                                format!("{kind}/{name} container `{cname}` sets sensitive env `{ename}` as a literal value (not shown)"),
                                "Inject secrets via `valueFrom.secretKeyRef`, never literal env values.",
                            ));
                        }
                    }
                }
                for p in seq(c.get("ports")) {
                    if p.get("hostPort").is_some() {
                        out.push(finding(
                            "high",
                            "k8s-host-port",
                            file,
                            at(&mut seen, "hostPort"),
                            format!("{kind}/{name} container `{cname}` publishes a hostPort"),
                            "Publish via a Service instead of hostPort.",
                        ));
                    }
                }
            }
            if !has_netpol {
                out.push(finding(
                    "low",
                    "k8s-missing-networkpolicy",
                    file,
                    at(&mut seen, &format!("kind: {kind}")),
                    format!("{kind}/{name} has no NetworkPolicy anywhere in the scanned set (default: pods can reach everything)"),
                    "Add a NetworkPolicy selecting this workload and admitting only the required traffic.",
                ));
            }
        }

        if kind == "Secret" {
            let mut blobs: Vec<String> = vec![];
            if let Some(m) = doc.get("stringData").and_then(Value::as_mapping) {
                blobs.extend(m.values().filter_map(Value::as_str).map(str::to_string));
            }
            if let Some(m) = doc.get("data").and_then(Value::as_mapping) {
                for v in m.values().filter_map(Value::as_str) {
                    if let Ok(decoded) = STANDARD.decode(v) {
                        blobs.push(String::from_utf8_lossy(&decoded).into_owned());
                    }
                }
            }
            for blob in &blobs {
                if !scanner.scan_matches(blob.as_bytes()).is_empty() {
                    out.push(finding("critical", "k8s-secret-value", file, at(&mut seen, "kind: Secret"), format!("Secret/{name} holds a credential-looking value (not shown)"), "Rotate the exposed credential and store it through your secret manager; treat anything committed to Git as compromised."));
                }
            }
        }

        if kind == "ClusterRole" || kind == "Role" {
            for rule_v in seq(doc.get("rules")) {
                let verbs = seq(rule_v.get("verbs"));
                let resources = seq(rule_v.get("resources"));
                let wild_verbs = verbs.iter().any(|v| v.as_str() == Some("*"));
                let wild_res = resources.iter().any(|v| v.as_str() == Some("*"));
                let dangerous: Vec<&str> = verbs
                    .iter()
                    .filter_map(|v| v.as_str())
                    .filter(|v| ["impersonate", "escalate", "bind", "deletecollection"].contains(v))
                    .collect();
                if wild_verbs || wild_res || !dangerous.is_empty() {
                    out.push(finding(
                        "high",
                        "k8s-overly-permissive-rbac",
                        file,
                        at(&mut seen, "verbs:"),
                        format!(
                            "{kind}/{name} grants overly broad permissions (verbs/resources: {})",
                            if wild_verbs || wild_res {
                                "*".to_string()
                            } else {
                                dangerous.join(", ")
                            }
                        ),
                        "Scope RBAC rules to the specific verbs and resources the controller needs.",
                    ));
                }
            }
        }

        if kind == "Ingress" && doc.get("spec").and_then(|s| s.get("tls")).is_none() {
            out.push(finding(
                "medium",
                "k8s-ingress-no-tls",
                file,
                at(&mut seen, "kind: Ingress"),
                format!("Ingress/{name} defines no TLS"),
                "Configure TLS on the Ingress (spec.tls) and redirect HTTP to HTTPS.",
            ));
        }

        if kind == "Service"
            && let Some(t) = dig(doc, &["spec", "type"]).and_then(Value::as_str)
            && (t == "NodePort" || t == "LoadBalancer")
        {
            out.push(finding(
                "low",
                "k8s-exposed-service",
                file,
                at(&mut seen, "type:"),
                format!("Service/{name} of type {t} exposes the workload externally"),
                "Confirm external exposure is intended; prefer ClusterIP + Ingress with TLS otherwise.",
            ));
        }
    }
    Ok(out)
}
