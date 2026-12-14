//! `capyshield actions`: offline checks for GitHub Actions workflows, the CI half of the egress story.
//! A deliberately small rule set (the zizmor findings that matter most); no network, no GitHub API.

use serde::Serialize;
use serde_yaml::Value;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// critical, high or medium.
    pub severity: &'static str,
    pub rule: &'static str,
    pub file: String,
    pub line: usize,
    pub message: String,
}

pub const SEVERITIES: [&str; 3] = ["critical", "high", "medium"];

/// Expressions an outside contributor controls; interpolated into `run:` they become shell injection.
const UNTRUSTED: &[&str] = &[
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_commit.message",
    "github.event.head_commit.author.",
    "github.event.commits",
    "github.event.pages",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.",
    "github.head_ref",
];

/// Audit every `.github/workflows/*.yml|yaml` under `repo`, sorted by file.
pub fn audit_repo(repo: &Path) -> Result<(usize, Vec<Finding>), String> {
    let dir = repo.join(".github/workflows");
    let mut files: Vec<_> = match std::fs::read_dir(&dir) {
        // Regular files only: a committed symlink (to /dev/zero, a FIFO, or a file outside the repo) is
        // skipped rather than read, as everywhere else that walks untrusted checkouts.
        Ok(rd) => rd
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .map(|e| e.path())
            .collect(),
        Err(_) => return Ok((0, vec![])),
    };
    files.retain(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")));
    files.sort();
    let mut out = vec![];
    for p in &files {
        // Capped read (and binary files skipped); oversized workflows are not audited.
        let Some(text) = crate::scan::read_text(p) else { continue };
        let name = p.strip_prefix(repo).unwrap_or(p).display().to_string();
        out.extend(audit(&name, &text)?);
    }
    Ok((files.len(), out))
}

/// Audit one workflow file. `file` is only used to label findings.
pub fn audit(file: &str, text: &str) -> Result<Vec<Finding>, String> {
    let wf: Value = serde_yaml::from_str(text).map_err(|e| format!("{file}: {e}"))?;
    let mut lines = Lines::new(text);
    let mut out = vec![];
    let mut push = |severity, rule, line, message: String| {
        out.push(Finding {
            severity,
            rule,
            file: file.to_string(),
            line,
            message,
        });
    };

    let triggers = triggers(wf.get("on"));
    let untrusted_checkout = triggers.contains("pull_request_target") || triggers.contains("workflow_run");
    let top_perms = wf.get("permissions");
    if is_write_all(top_perms) {
        push(
            "high",
            "write-all-permissions",
            lines.find("permissions:"),
            "workflow grants `permissions: write-all`".into(),
        );
    }

    let jobs = wf.get("jobs").and_then(Value::as_mapping).into_iter().flatten();
    let mut unscoped = vec![];
    for (job_id, job) in jobs {
        let job_id = job_id.as_str().unwrap_or("?");
        let perms = job.get("permissions");
        if is_write_all(perms) {
            push(
                "high",
                "write-all-permissions",
                lines.find("permissions:"),
                format!("job `{job_id}` grants `permissions: write-all`"),
            );
        }
        if top_perms.is_none() && perms.is_none() {
            unscoped.push(job_id.to_string());
        }
        // A job-level `uses:` calls a reusable workflow; pin it like an action.
        if let Some(u) = job.get("uses").and_then(Value::as_str)
            && let Some(msg) = unpinned(u)
        {
            push("high", "unpinned-uses", lines.find(u), msg);
        }
        for step in job.get("steps").and_then(Value::as_sequence).into_iter().flatten() {
            let with = step.get("with");
            if let Some(u) = step.get("uses").and_then(Value::as_str) {
                // One lookup per step: several rules report on the same `uses:` line.
                let line = lines.find(u);
                if let Some(msg) = unpinned(u) {
                    push("high", "unpinned-uses", line, msg);
                }
                if u.starts_with("actions/checkout@") {
                    let persist = with.and_then(|w| w.get("persist-credentials"));
                    let off = matches!(persist, Some(Value::Bool(false)))
                        || persist.and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("false"));
                    if !off {
                        push(
                            "medium",
                            "persist-credentials",
                            line,
                            format!("job `{job_id}`: checkout leaves the token in .git/config; set `persist-credentials: false`"),
                        );
                    }
                    let r#ref = with.and_then(|w| w.get("ref")).and_then(Value::as_str).unwrap_or_default();
                    if untrusted_checkout
                        && [
                            "github.event.pull_request.head",
                            "github.head_ref",
                            "github.event.workflow_run.head",
                            "refs/pull/",
                        ]
                        .iter()
                        .any(|n| r#ref.contains(n))
                    {
                        push(
                            "critical",
                            "untrusted-checkout",
                            lines.find(r#ref),
                            format!(
                                "job `{job_id}` checks out pull request code in a privileged `pull_request_target`/`workflow_run` workflow"
                            ),
                        );
                    }
                }
            }
            // Shell steps, and github-script, which evaluates `script:` as JavaScript.
            let scripts = [step.get("run"), with.and_then(|w| w.get("script"))];
            for script in scripts.into_iter().flatten().filter_map(Value::as_str) {
                for expr in expressions(script) {
                    if UNTRUSTED.iter().any(|u| expr.contains(u)) {
                        push(
                            "high",
                            "template-injection",
                            lines.find(&expr),
                            format!("job `{job_id}` interpolates `{expr}` into a script; pass it through `env:` instead"),
                        );
                    }
                }
            }
        }
    }
    if !unscoped.is_empty() {
        let line = lines.find("jobs:");
        out.push(Finding {
            severity: "medium",
            rule: "missing-permissions",
            file: file.to_string(),
            line,
            message: format!(
                "no `permissions:` for job(s) {}; the token gets the repository default, which can be write-all",
                unscoped.join(", ")
            ),
        });
    }
    out.sort_by_key(|f| f.line);
    Ok(out)
}

/// Findings at or above any of `fail_on` (e.g. `high` also matches `critical`).
pub fn violations(findings: &[Finding], fail_on: &[String]) -> usize {
    let rank = |s: &str| SEVERITIES.iter().position(|x| x.eq_ignore_ascii_case(s));
    let Some(threshold) = fail_on.iter().filter_map(|s| rank(s)).max() else {
        return 0;
    };
    findings.iter().filter(|f| rank(f.severity).is_some_and(|r| r <= threshold)).count()
}

fn unpinned(uses: &str) -> Option<String> {
    if uses.starts_with("./") || uses.starts_with("docker://") {
        return None;
    }
    let (action, r#ref) = uses.split_once('@').unwrap_or((uses, ""));
    let pinned = r#ref.len() == 40 && r#ref.bytes().all(|b| b.is_ascii_hexdigit());
    (!pinned).then(|| {
        format!(
            "`{action}` is pinned to `{}`, not a commit SHA; a moved tag changes what runs",
            if r#ref.is_empty() { "nothing" } else { r#ref }
        )
    })
}

fn is_write_all(perms: Option<&Value>) -> bool {
    perms.and_then(Value::as_str) == Some("write-all")
}

fn triggers(on: Option<&Value>) -> BTreeSet<String> {
    match on {
        Some(Value::String(s)) => [s.clone()].into(),
        Some(Value::Sequence(s)) => s.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        Some(Value::Mapping(m)) => m.keys().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => BTreeSet::new(),
    }
}

/// Every `${{ … }}` body in a script, trimmed.
fn expressions(script: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = script;
    while let Some(start) = rest.find("${{") {
        let after = &rest[start + 3..];
        let Some(end) = after.find("}}") else { break };
        out.push(after[..end].trim().to_string());
        rest = &after[end + 2..];
    }
    out
}

/// Maps a finding to a 1-based line: the next unused occurrence of its text, so repeated `uses:` lines each get their own.
struct Lines<'a> {
    text: &'a str,
    seen: HashMap<String, usize>,
}

impl<'a> Lines<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            seen: HashMap::new(),
        }
    }

    fn find(&mut self, needle: &str) -> usize {
        let n = self.seen.entry(needle.to_string()).or_default();
        let hit = self.text.lines().enumerate().filter(|(_, l)| l.contains(needle)).nth(*n);
        *n += 1;
        hit.map_or(0, |(i, _)| i + 1)
    }
}
