//! `capyshield secrets`: scan files, staged changes or Git history with the builtin credential
//! patterns plus optional custom regexes. Matched values are never printed or stored; findings
//! carry a sha256 fingerprint only.

use crate::scan::{Finding, MAX_FILE_BYTES, fingerprint, line_at, read_capped, short_fingerprint, walk};
use capyshield_scanner::Scanner;
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

pub type CustomPattern = (String, Regex);

pub fn parse_custom(patterns: &[String]) -> Result<Vec<CustomPattern>, String> {
    patterns
        .iter()
        .map(|p| {
            let Some((name, re)) = p.split_once('=') else {
                return Err(format!("--pattern {p:?}: expected NAME=REGEX"));
            };
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) {
                return Err(format!("--pattern {p:?}: NAME must be [a-zA-Z0-9_-]+"));
            }
            let re = RegexBuilder::new(re)
                .unicode(false)
                .build()
                .map_err(|e| format!("--pattern {p:?}: {e}"))?;
            Ok((name.to_string(), re))
        })
        .collect()
}

fn severity(rule: &str) -> &'static str {
    const CRITICAL: &[&str] = &[
        "private_key",
        "_uri",
        "service_account",
        "connection_string",
        "aws_secret_access_key",
        "azure_storage_account_key",
        "azure_service_bus_key",
        "azure_cosmosdb_key",
    ];
    if CRITICAL.iter().any(|s| rule.contains(s)) || rule.ends_with("_private_key") {
        "critical"
    } else {
        "high"
    }
}

/// Scan one blob attributed to `file`. Deduplicated by (rule, value fingerprint); first line wins.
pub fn scan_bytes(file: &str, data: &[u8], scanner: &Scanner, custom: &[CustomPattern], historical_commit: Option<&str>) -> Vec<Finding> {
    let mut hits: Vec<(String, usize, usize)> = scanner.scan_matches(data).into_iter().map(|m| (m.id, m.start, m.end)).collect();
    for (name, re) in custom {
        for m in re.find_iter(data).filter(|m| !m.is_empty()) {
            hits.push((name.clone(), m.start(), m.end()));
        }
    }
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut out = vec![];
    for (rule, start, end) in hits {
        let value = &data[start..end];
        if !seen.insert((rule.clone(), fingerprint(value))) {
            continue;
        }
        let prefix = historical_commit.map_or("", |_| "historical: ");
        let where_ = historical_commit.map_or(String::new(), |c| format!(" in commit {}", &c[..c.len().min(12)]));
        out.push(Finding {
            module: "secrets",
            severity: severity(&rule),
            message: format!(
                "{prefix}{rule} detected{where_} (value redacted, sha256:{})",
                short_fingerprint(value).trim_start_matches("sha256:")
            ),
            rule,
            file: file.to_string(),
            line: line_at(data, start),
            remediation: "Remove the secret, rotate it (assume it is compromised), and purge it from Git history (e.g. git filter-repo); commit only a placeholder or a reference to a secret store.",
        });
    }
    out
}

/// Scan a file or directory tree (working copy). Binary and oversized files are skipped.
pub fn scan_path(root: &Path, scanner: &Scanner, custom: &[CustomPattern], excludes: &[String]) -> Result<Vec<Finding>, String> {
    let mut out = vec![];
    for path in walk(root)? {
        let rel = crate::scan::display_path(root, &path);
        if excludes.iter().any(|g| crate::scan::glob_match(g, &rel)) {
            continue;
        }
        let Some(data) = read_capped(&path) else { continue };
        out.extend(scan_bytes(&rel, &data, scanner, custom, None));
    }
    Ok(out)
}

/// git in the scanned folder through `cloud::git_cmd`: a repository's own config (fsmonitor, hooks, …) can't run code.
fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    run_git(crate::cloud::git_cmd(root), root, args)
}

fn run_git(mut cmd: std::process::Command, root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = cmd
        .args(args)
        .output()
        .map_err(|e| format!("git: {e} (is git installed and {root:?} a repository?)"))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

/// Scan only staged changes, at their staged (index) contents and line numbers.
pub fn scan_staged(root: &Path, scanner: &Scanner, custom: &[CustomPattern]) -> Result<Vec<Finding>, String> {
    // Deleted paths have no index blob for `git show :path`.
    let names = git(root, &["diff", "--cached", "--name-only", "--diff-filter=d", "-z"])?;
    let mut out = vec![];
    for name in names.split(|&b| b == 0).filter(|n| !n.is_empty()) {
        let name = String::from_utf8_lossy(name).into_owned();
        let data = git(root, &["show", &format!(":{name}")])?;
        if data.len() as u64 > MAX_FILE_BYTES || data[..data.len().min(8192)].contains(&0) {
            continue;
        }
        out.extend(scan_bytes(&name, &data, scanner, custom, None));
    }
    Ok(out)
}

/// Scan added lines across all reachable history. Findings are deduplicated by
/// (rule, value fingerprint) keeping the first (oldest-seen in `git log` order) occurrence.
/// ponytail: the whole `git log -p` output is held in memory; add `--since`/shallow limits if a
/// monorepo history ever makes that untenable.
pub fn scan_history(root: &Path, scanner: &Scanner, custom: &[CustomPattern]) -> Result<Vec<Finding>, String> {
    // quotePath=false: otherwise git C-quotes non-ASCII paths (`+++ "b/caf\303\251.txt"`), the header is
    // missed and that file's added lines are dropped or credited to the previous file.
    let raw = git(
        root,
        // Explicit prefixes and no external diff/textconv: a user's diff.noprefix / diff.dstPrefix /
        // diff drivers would otherwise change the `+++ b/` headers and silently hide every finding.
        &[
            "-c",
            "core.quotePath=false",
            "log",
            "--all",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--format=%H",
            "-p",
            "-U0",
        ],
    )?;
    let mut out: Vec<Finding> = vec![];
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut commit = String::new();
    let mut file = String::new();
    let mut new_line: usize = 0;
    let mut in_header = false;
    for chunk in raw.split(|&b| b == b'\n') {
        let line = String::from_utf8_lossy(chunk);
        if line.len() == 40 && line.bytes().all(|b| b.is_ascii_hexdigit()) {
            commit = line.into_owned();
            continue;
        }
        if line.starts_with("diff --git ") {
            file.clear();
            in_header = true;
            continue;
        }
        if in_header {
            // Header lines up to the first hunk. Git appends a TAB to names containing spaces and still
            // quotes names with control characters or `"`.
            if let Some(rest) = line.strip_prefix("+++ b/") {
                file = rest.trim_end_matches('\t').to_string();
            } else if let Some(rest) = line.strip_prefix("+++ \"b/") {
                // Still quoted (a `"` or control character in the name): label it with the quoted
                // text rather than dropping the file's added lines.
                file = rest.trim_end_matches('\t').trim_end_matches('"').replace("\\\"", "\"");
            }
            if !line.starts_with("@@ ") {
                continue;
            }
            in_header = false;
        }
        if let Some(rest) = line.strip_prefix("@@ ") {
            // @@ -a,b +c,d @@
            if let Some((_, plus)) = rest.split_once('+') {
                new_line = plus.split([' ', ',']).next().and_then(|n| n.parse().ok()).unwrap_or(0);
            }
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            if file.is_empty() {
                continue;
            }
            for f in scan_bytes(&file, added.as_bytes(), scanner, custom, Some(&commit)) {
                if seen.insert((f.rule.clone(), finding_fingerprint(&f))) {
                    let mut f = f;
                    f.line = new_line;
                    out.push(f);
                }
            }
            new_line += 1;
        }
    }
    Ok(out)
}

// --- Allowlist & baseline -------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct Allowlist {
    /// Path globs.
    pub paths: Vec<String>,
    /// Rule ids (`rule:<id>` lines).
    pub rules: BTreeSet<String>,
    /// `sha256:<hex>` fingerprints (`fingerprint:<fp>` lines).
    pub fingerprints: BTreeSet<String>,
    /// A path glob with a line or an inclusive line range (`file.txt:12`, `file.txt:1-5`).
    pub lines: Vec<(String, usize, usize)>,
}

impl Allowlist {
    pub fn parse(text: &str) -> Result<Allowlist, String> {
        let mut a = Allowlist::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(r) = line.strip_prefix("rule:") {
                a.rules.insert(r.trim().to_string());
            } else if let Some(f) = line.strip_prefix("fingerprint:") {
                // Findings show a 12-hex short fingerprint; accept it or the full sha256, with
                // or without the `sha256:` prefix.
                let hex: String = f.trim().trim_start_matches("sha256:").chars().take(12).collect();
                a.fingerprints.insert(format!("sha256:{hex}"));
            } else if let Some((path, start, end)) = line_entry(line)? {
                a.lines.push((path, start, end));
            } else {
                a.paths.push(line.to_string());
            }
        }
        Ok(a)
    }
    pub fn allows(&self, f: &Finding) -> bool {
        self.rules.contains(&f.rule)
            || self.paths.iter().any(|g| crate::scan::glob_match(g, &f.file))
            || f.message.contains("sha256:") && self.fingerprints.contains(&finding_fingerprint(f))
            || self
                .lines
                .iter()
                .any(|(g, start, end)| (*start..=*end).contains(&f.line) && crate::scan::glob_match(g, &f.file))
    }
}

/// `path:12` or `path:1-5` → `(path, start, end)`; anything else is a plain path glob (`None`). A line number shifts
/// when lines are added above it, so a fingerprint is the steadier way to pin one secret.
fn line_entry(entry: &str) -> Result<Option<(String, usize, usize)>, String> {
    let Some((path, lines)) = entry.rsplit_once(':') else {
        return Ok(None);
    };
    if path.is_empty() || lines.is_empty() || !lines.chars().all(|c| c.is_ascii_digit() || c == '-') {
        return Ok(None);
    }
    let (start, end) = lines.split_once('-').unwrap_or((lines, lines));
    let num = |n: &str| n.parse::<usize>().ok().filter(|&n| n >= 1);
    match (num(start), num(end)) {
        (Some(a), Some(b)) if a <= b => Ok(Some((path.to_string(), a, b))),
        _ => Err(format!("`{entry}`: lines are 1 or more, a range is start-end with start <= end")),
    }
}

/// The short `sha256:<12 hex>` fingerprint embedded in a finding message (`... sha256:<hex>)`).
fn finding_fingerprint(f: &Finding) -> String {
    let tail = f.message.rsplit("sha256:").next().unwrap_or("");
    let hex: String = tail.chars().take_while(char::is_ascii_hexdigit).collect();
    format!("sha256:{hex}")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselineEntry {
    pub rule: String,
    pub file: String,
    pub fingerprint: String,
}

pub fn baseline_of(findings: &[Finding]) -> Vec<BaselineEntry> {
    let mut entries: Vec<BaselineEntry> = findings
        .iter()
        .map(|f| BaselineEntry {
            rule: f.rule.clone(),
            file: f.file.clone(),
            fingerprint: finding_fingerprint(f),
        })
        .collect();
    entries.sort_by(|a, b| (&a.rule, &a.file, &a.fingerprint).cmp(&(&b.rule, &b.file, &b.fingerprint)));
    entries.dedup();
    entries
}

pub fn parse_baseline(text: &str) -> Result<Vec<BaselineEntry>, String> {
    serde_json::from_str(text).map_err(|e| format!("baseline: {e}"))
}

/// Drop findings matched by the allowlist or listed in the baseline (rule + file + fingerprint,
/// so unrelated edits nearby do not resurrect a baselined finding and vice versa).
pub fn filter_findings(findings: Vec<Finding>, allow: &Allowlist, baseline: &[BaselineEntry]) -> Vec<Finding> {
    let base: BTreeSet<(String, String, String)> = baseline
        .iter()
        .map(|b| (b.rule.clone(), b.file.clone(), b.fingerprint.clone()))
        .collect();
    findings
        .into_iter()
        .filter(|f| !allow.allows(f) && !base.contains(&(f.rule.clone(), f.file.clone(), finding_fingerprint(f))))
        .collect()
}

/// Git hook installed by `capyshield init --git-hook`.
pub fn git_hook_script() -> &'static str {
    "#!/bin/sh\n# Installed by `capyshield init --git-hook`; remove this file to disable.\nexec capyshield secrets scan --staged\n"
}

/// Install the pre-commit hook. Respects `core.hooksPath` and refuses to replace an existing
/// hook it did not write.
pub fn install_git_hook(root: &Path) -> Result<std::path::PathBuf, String> {
    // Plain git: the user's own repository, and git_cmd's `core.hooksPath=/dev/null` would answer /dev/null here.
    let mut plain = std::process::Command::new("git");
    plain.arg("-C").arg(root);
    let rel = run_git(plain, root, &["rev-parse", "--git-path", "hooks/pre-commit"])?;
    let mut hook = std::path::PathBuf::from(String::from_utf8_lossy(&rel).trim());
    if hook.is_relative() {
        hook = root.join(hook);
    }
    // Anything already at the path (any bytes, or a dangling symlink) is someone else's hook unless it is
    // byte-for-byte ours, so rerunning stays idempotent.
    if hook.symlink_metadata().is_ok() && std::fs::read(&hook).ok().as_deref() != Some(git_hook_script().as_bytes()) {
        return Err(format!(
            "{} already exists; add `capyshield secrets scan --staged` to it yourself, or remove it and rerun",
            hook.display()
        ));
    }
    if let Some(parent) = hook.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(&hook, git_hook_script()).map_err(|e| format!("{}: {e}", hook.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).map_err(|e| format!("{}: {e}", hook.display()))?;
    }
    Ok(hook)
}
