//! `--sync` payload for the offline scanners (`POST /v1/reports/sync`). Built from the same findings the
//! command printed, so only what the user sees is sent. Never carries secret values, file contents, git
//! remotes, authors or absolute paths: file paths are hashed unless `--send-paths`, messages are cut and
//! scrubbed of absolute paths, and the CI/ref/commit facts come from a fixed list of variables.

use crate::scan::{Finding, SEVERITIES};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::LazyLock;

pub const MAX_FINDINGS: usize = 2000;
pub const MAX_PURLS: usize = 3000;
pub const MAX_PURL_LEN: usize = 300;
pub const MAX_MESSAGE: usize = 300;
pub const MAX_ECOSYSTEMS: usize = 20;

/// Where a run came from: `environment` (ci|local), the CI provider, and the git ref/commit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Origin {
    pub environment: &'static str,
    pub ci_provider: Option<&'static str>,
    pub git_ref: Option<String>,
    pub commit: Option<String>,
    /// Hash of the git remote identity (see `repo_id`); never the remote itself.
    pub repo_id: Option<String>,
}

/// (provider, marker variables, ref variables, commit variables). The first provider with a marker set
/// wins, so Gitea/Forgejo Actions (which set the GitHub variables too) come before GitHub.
type Provider = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);
const PROVIDERS: &[Provider] = &[
    ("gitea", &["GITEA_ACTIONS"], &["GITHUB_REF_NAME"], &["GITHUB_SHA"]),
    ("github", &["GITHUB_ACTIONS"], &["GITHUB_REF_NAME"], &["GITHUB_SHA"]),
    ("gitlab", &["GITLAB_CI"], &["CI_COMMIT_REF_NAME"], &["CI_COMMIT_SHA"]),
    (
        "bitbucket",
        &["BITBUCKET_BUILD_NUMBER"],
        &["BITBUCKET_BRANCH", "BITBUCKET_TAG"],
        &["BITBUCKET_COMMIT"],
    ),
    ("azure", &["TF_BUILD"], &["BUILD_SOURCEBRANCHNAME"], &["BUILD_SOURCEVERSION"]),
    ("circleci", &["CIRCLECI"], &["CIRCLE_BRANCH", "CIRCLE_TAG"], &["CIRCLE_SHA1"]),
    (
        "jenkins",
        &["JENKINS_URL", "JENKINS_HOME"],
        &["GIT_BRANCH", "BRANCH_NAME"],
        &["GIT_COMMIT"],
    ),
    ("buildkite", &["BUILDKITE"], &["BUILDKITE_BRANCH"], &["BUILDKITE_COMMIT"]),
    ("teamcity", &["TEAMCITY_VERSION"], &[], &[]),
    ("travis", &["TRAVIS"], &["TRAVIS_BRANCH"], &["TRAVIS_COMMIT"]),
    ("drone", &["DRONE"], &["DRONE_BRANCH", "DRONE_TAG"], &["DRONE_COMMIT_SHA"]),
    (
        "woodpecker",
        &["CI_WOODPECKER", "WOODPECKER"],
        &["CI_COMMIT_BRANCH", "CI_COMMIT_TAG"],
        &["CI_COMMIT_SHA"],
    ),
    (
        "codebuild",
        &["CODEBUILD_BUILD_ID"],
        &["CODEBUILD_SOURCE_VERSION"],
        &["CODEBUILD_RESOLVED_SOURCE_VERSION"],
    ),
    // Cloud Build only exposes branch/commit as substitutions, not env vars: detect it, leave ref/commit to git.
    ("cloudbuild", &["BUILDER_OUTPUT", "CLOUD_BUILD"], &[], &[]),
    ("semaphore", &["SEMAPHORE"], &["SEMAPHORE_GIT_BRANCH"], &["SEMAPHORE_GIT_SHA"]),
    ("codefresh", &["CF_BUILD_ID"], &["CF_BRANCH"], &["CF_REVISION"]),
];

fn valid_ref(r: &str) -> bool {
    !r.is_empty() && r.len() <= 100 && r.chars().all(|c| c.is_ascii_alphanumeric() || "._/@+-".contains(c))
}

fn valid_commit(c: &str) -> bool {
    (7..=40).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Branch or tag name from a ref-ish value: `refs/heads/x`, `origin/x` and `refs/tags/x` become `x`,
/// `refs/pull/1/merge` becomes `pull/1/merge`. Anything outside the allowed charset is dropped.
fn clean_ref(raw: &str) -> Option<String> {
    let mut r = raw.trim();
    for prefix in [
        "refs/heads/",
        "refs/tags/",
        "refs/remotes/origin/",
        "remotes/origin/",
        "origin/",
        "refs/",
    ] {
        if let Some(rest) = r.strip_prefix(prefix) {
            r = rest;
            break;
        }
    }
    valid_ref(r).then(|| r.to_string())
}

/// Pure detection from an environment map. `environment` overrides the CI/local guess (`ci` | `local`),
/// `git_ref` overrides the ref. Reads only the variables listed above; no other value is ever returned.
pub fn detect_origin(env: &HashMap<String, String>, environment: Option<&str>, git_ref: Option<&str>) -> Origin {
    let get = |k: &&str| env.get(*k).map(|v| v.trim()).filter(|v| !v.is_empty());
    let provider = PROVIDERS.iter().find(|p| p.1.iter().any(|k| get(k).is_some()));
    let ci_flag = env
        .get("CI")
        .map(|v| v.trim().to_ascii_lowercase())
        .is_some_and(|v| !matches!(v.as_str(), "" | "0" | "false" | "no"));
    let is_ci = match environment {
        Some("ci") => true,
        Some(_) => false,
        None => provider.is_some() || ci_flag,
    };
    Origin {
        environment: if is_ci { "ci" } else { "local" },
        ci_provider: is_ci.then(|| provider.map_or("other", |p| p.0)),
        git_ref: git_ref
            .and_then(clean_ref)
            .or_else(|| provider.and_then(|p| p.2.iter().filter_map(get).find_map(clean_ref))),
        commit: provider.and_then(|p| p.3.iter().filter_map(get).find(|c| valid_commit(c)).map(String::from)),
        repo_id: None,
    }
}

/// Command for `git` inside a folder that may belong to an attacker. Nothing in the repository can run code or
/// redirect where git looks: the `GIT_*` environment is dropped (GIT_DIR, GIT_SSH_COMMAND, ...), the system config
/// is ignored, fsmonitor and hooks are off, no prompt, no lock files. git's own ownership check (`safe.directory`)
/// still applies, so a repository owned by someone else yields nothing. The identity read from `.git/config` is
/// still attacker-controlled: a hostile repository can claim any remote (documented in the privacy page).
pub fn git_cmd(dir: &Path) -> std::process::Command {
    let mut c = std::process::Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            c.env_remove(k);
        }
    }
    c.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args([
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
        ])
        .arg("core.sshCommand=false")
        .arg("-C")
        .arg(dir);
    c
}

/// First line of git's stdout, at most 4 KiB read, killed after 5 seconds. `None` on any failure.
fn git_out(dir: &Path, args: &[&str]) -> Option<String> {
    use std::io::Read;
    let mut child = git_cmd(dir)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut out = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut out).take(4096).read_to_end(&mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let buf = reader.join().ok()?;
    status
        .success()
        .then(|| String::from_utf8_lossy(&buf).lines().next().unwrap_or("").trim().to_string())
}

/// Real environment plus a best-effort `git` fallback (current branch and HEAD sha only, never remotes,
/// authors or messages) for whatever the provider variables did not give.
pub fn origin(dir: &Path, environment: Option<&str>, git_ref: Option<&str>, project: Option<&str>) -> Origin {
    let env: HashMap<String, String> = std::env::vars().collect();
    let mut o = detect_origin(&env, environment, git_ref);
    o.repo_id = repo_id(dir, project);
    let git = |args: &[&str]| git_out(dir, args);
    if o.git_ref.is_none() {
        o.git_ref = git(&["rev-parse", "--abbrev-ref", "HEAD"]).filter(|r| r != "HEAD" && valid_ref(r));
    }
    if o.commit.is_none() {
        o.commit = git(&["rev-parse", "HEAD"]).filter(|c| valid_commit(c));
    }
    o
}

/// Canonical form of a git remote: `host/path`, lowercase, without scheme, credentials, port, `.git` or
/// trailing slashes, so the ssh and https remotes of one repository agree. `git@GitHub.com:Org/Repo.git`
/// and `https://github.com/org/repo/` both give `github.com/org/repo`. Host-specific forms are folded:
/// `ssh.github.com`, `altssh.gitlab.com`, Azure DevOps (ssh `v3/org/proj/repo`, https `org/proj/_git/repo`,
/// legacy `org.visualstudio.com`), Bitbucket Server (`/scm/proj/repo`) and AWS CodeCommit (`codecommit::region://name`).
/// Local remotes (`file://`, `/srv/repo`, `../repo`, `C:\repo`) and anything without a host and a path give
/// `None`: they identify a machine, not a repository. A self-hosted server that serves ssh and https
/// under different path prefixes can't be guessed; use `--project` there. Never panics.
pub fn normalise_remote(remote: &str) -> Option<String> {
    let r = remote.trim().replace('\\', "/");
    if let Some(rest) = r.strip_prefix("codecommit::") {
        return codecommit_helper(rest);
    }
    if r.is_empty() || r.starts_with(['/', '.', '~']) || r.as_bytes().get(1..3) == Some(b":/") {
        return None;
    }
    let (authority_and_path, scp) = match r.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("file") || rest.is_empty() => return None,
        Some((_, rest)) => (rest.to_string(), false),
        // scp-like `[user@]host:path` (the colon comes before any slash).
        None => match r.find([':', '/']) {
            Some(i) if r.as_bytes()[i] == b':' => (format!("{}/{}", &r[..i], &r[i + 1..]), true),
            _ => return None,
        },
    };
    let (authority, path) = authority_and_path.split_once('/')?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match host.rsplit_once(':') {
        Some((h, port)) if !scp && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    };
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path).trim_matches('/');
    let (host, path) = (host.to_lowercase(), path.replace("%20", " ").to_lowercase());
    let (host, path) = fold_host(&host, &path);
    (!host.is_empty() && !path.is_empty()).then(|| format!("{host}/{path}"))
}

/// Host-specific aliases and path layouts (inputs lowercase).
fn fold_host(host: &str, path: &str) -> (String, String) {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let azure = |org: &str, rest: &[&str]| -> Option<(String, String)> {
        // `[project/]_git/repo` or `project/repo` (ssh): project defaults to the repo name.
        let rest: Vec<&str> = rest.iter().copied().filter(|s| *s != "_git").collect();
        match rest.as_slice() {
            [repo] => Some(("dev.azure.com".into(), format!("{org}/{repo}/{repo}"))),
            [project, repo] => Some(("dev.azure.com".into(), format!("{org}/{project}/{repo}"))),
            _ => None,
        }
    };
    let folded = match host {
        "ssh.github.com" => Some(("github.com".to_string(), path.to_string())),
        "altssh.gitlab.com" => Some(("gitlab.com".into(), path.into())),
        "altssh.bitbucket.org" => Some(("bitbucket.org".into(), path.into())),
        // Azure DevOps: ssh.dev.azure.com/v3/org/proj/repo, dev.azure.com/org/proj/_git/repo
        "ssh.dev.azure.com" | "vs-ssh.visualstudio.com" => match segs.as_slice() {
            ["v3", org, rest @ ..] => azure(org, rest),
            _ => None,
        },
        "dev.azure.com" => match segs.as_slice() {
            [org, rest @ ..] => azure(org, rest),
            _ => None,
        },
        h if h.ends_with(".visualstudio.com") => {
            let org = h.trim_end_matches(".visualstudio.com");
            let rest: &[&str] = if segs.first() == Some(&"defaultcollection") {
                &segs[1..]
            } else {
                &segs
            };
            azure(org, rest)
        }
        // Bitbucket Server / Data Center: https://host/scm/PROJ/repo is ssh://host:7999/PROJ/repo.
        h if !matches!(h, "github.com" | "gitlab.com" | "bitbucket.org") && segs.len() == 3 && segs[0] == "scm" => {
            Some((h.to_string(), segs[1..].join("/")))
        }
        _ => None,
    };
    folded.unwrap_or_else(|| (host.to_string(), path.to_string()))
}

/// `codecommit::<region>://[profile@]<repo>` is the CodeCommit https remote
/// `git-codecommit.<region>.amazonaws.com/v1/repos/<repo>`; without a region it can't be told.
fn codecommit_helper(rest: &str) -> Option<String> {
    let (region, name) = rest.split_once("://")?;
    let name = name.rsplit_once('@').map_or(name, |(_, n)| n).trim_matches('/');
    (!region.is_empty() && !name.is_empty())
        .then(|| format!("git-codecommit.{}.amazonaws.com/v1/repos/{name}", region.to_lowercase()).to_lowercase())
}

/// `sha256` hex of `remote` plus `#<subfolder>` when the scanned folder is below the git root.
pub fn identity_hash(remote: &str, subfolder: Option<&str>) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut id = normalise_remote(remote)?;
    if let Some(sub) = subfolder
        .map(|s| s.replace('\\', "/").trim_matches('/').to_lowercase())
        .filter(|s| !s.is_empty())
    {
        id = format!("{id}#{sub}");
    }
    Some(hex::encode(Sha256::digest(id.as_bytes())))
}

/// Stable repository id for every `--sync`, so a laptop clone and a CI checkout land on one project.
/// `None` with an explicit `--project`, without git or without an `origin` remote.
pub fn repo_id(dir: &Path, explicit_project: Option<&str>) -> Option<String> {
    if explicit_project.is_some_and(|p| !p.trim().is_empty()) {
        return None;
    }
    let git = |args: &[&str]| git_out(dir, args);
    let remote = git(&["config", "--local", "--get", "remote.origin.url"])?;
    let sub = git(&["rev-parse", "--show-toplevel"]).and_then(|top| {
        let (top, here) = (std::fs::canonicalize(top).ok()?, std::fs::canonicalize(dir).ok()?);
        here.strip_prefix(top).ok().map(|r| r.to_string_lossy().into_owned())
    });
    identity_hash(&remote, sub.as_deref())
}

/// `sha256:<hex>` of a relative path, shortened to `file-<8 hex>`.
fn hash_file(rel: &str) -> String {
    format!("file-{}", &capyshield_vex::redact(rel)[7..15])
}

/// A path that is safe to send: never absolute (an absolute path keeps only its file name).
fn relative_file(file: &str) -> String {
    let f = file.replace('\\', "/");
    let abs = f.starts_with('/') || f.starts_with('~') || f.as_bytes().get(1) == Some(&b':');
    let f = f.trim_start_matches("./");
    if abs { f.rsplit('/').next().unwrap_or(f) } else { f }.to_string()
}

/// Absolute paths (`/home/x/app`, `~/x`, `C:\x`) in a message become `<path>`; then cut to 300 chars.
fn clean_message(msg: &str) -> String {
    static ABS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(^|[\s"'`(\[=,])(?:~?/[A-Za-z0-9_.~-][^\s"'`)\]<>,;]*|[A-Za-z]:[\\/][^\s"'`)\]<>,;]*)"#).unwrap()
    });
    // URLs keep scheme, host and path only: no `user:token@`, no `?token=...` query, no `#fragment`.
    static URL: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?i)\b([a-z][a-z0-9+.-]*://)(?:[^\s/@"'`]*@)?([^\s?#"'`]*)[?#][^\s"'`]*|\b([a-z][a-z0-9+.-]*://)[^\s/@"'`]*@"#)
            .unwrap()
    });
    let msg = URL.replace_all(msg, |c: &regex::Captures| match c.get(1) {
        Some(scheme) => format!("{}{}", scheme.as_str(), &c[2]),
        None => c[3].to_string(),
    });
    let msg = ABS.replace_all(&msg, "${1}<path>");
    // secret-looking words from commands, args and image refs: `user:pw@host`, `--token=x`, `Bearer x`, long opaque strings
    static SECRET: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"(?i)[^\s/@"'`]+:[^\s/@"'`]+@|(--?[a-z-]*(?:token|secret|passw|key|auth|cred)[a-z-]*)[=\s:]+[^\s"'`]+|\b(bearer|basic)\s+[^\s"'`]+|[A-Za-z0-9_+/=-]{32,}"#,
        )
        .unwrap()
    });
    let msg = SECRET.replace_all(&msg, |c: &regex::Captures| match (c.get(1), c.get(2)) {
        (Some(flag), _) => format!("{}=<redacted>", flag.as_str()),
        (_, Some(scheme)) => format!("{} <redacted>", scheme.as_str()),
        _ if c[0].ends_with('@') => String::new(),
        _ => "<redacted>".to_string(),
    });
    let mut chars = msg.chars();
    let head: String = chars.by_ref().take(MAX_MESSAGE).collect();
    if chars.next().is_none() {
        head
    } else {
        format!("{}...", head.chars().take(MAX_MESSAGE - 3).collect::<String>())
    }
}

/// `[a-z0-9_:-]{1,64}`.
fn clean_rule(rule: &str) -> String {
    let r: String = rule
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "_:-".contains(c) { c } else { '-' })
        .take(64)
        .collect();
    if r.is_empty() { "unknown".into() } else { r }
}

/// Only harmless qualifiers survive; `repository_url`, `download_url`, `checksum`, unknown keys and the subpath go.
fn clean_purl(p: &str) -> String {
    const OK: [&str; 8] = ["type", "classifier", "arch", "distro", "os", "epoch", "tag", "platform"];
    let p = p.split('#').next().unwrap_or("");
    let (base, query) = p.split_once('?').unwrap_or((p, ""));
    let keep: Vec<&str> = query
        .split('&')
        .filter(|kv| {
            kv.split_once('=')
                .is_some_and(|(k, v)| OK.contains(&k) && v.chars().all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c)))
        })
        .collect();
    if keep.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", keep.join("&"))
    }
}

fn sbom_block(purls: &[String]) -> (Value, usize) {
    let mut by_eco: BTreeMap<&str, usize> = BTreeMap::new();
    for p in purls {
        if let Some(eco) = p.strip_prefix("pkg:").and_then(|r| r.split('/').next()) {
            *by_eco.entry(eco).or_default() += 1;
        }
    }
    let mut ecos: Vec<_> = by_eco.into_iter().collect();
    ecos.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    ecos.truncate(MAX_ECOSYSTEMS);
    let kept: Vec<String> = purls
        .iter()
        .map(|p| clean_purl(p))
        .filter(|p| p.len() <= MAX_PURL_LEN)
        .take(MAX_PURLS)
        .collect();
    let dropped = purls.len() - kept.len();
    let block = json!({
        "components": purls.len(),
        "ecosystems": ecos.into_iter().collect::<BTreeMap<_, _>>(),
        "purls": kept,
    });
    (block, dropped)
}

pub struct Built {
    pub payload: Value,
    pub findings: usize,
    pub dropped_findings: usize,
    pub dropped_purls: usize,
}

/// `command`/`modules` say what ran; `purls` is `Some` only when the SBOM module ran.
#[allow(clippy::too_many_arguments)]
pub fn build(
    project: &str,
    generated_at: &str,
    command: &str,
    modules: &[&str],
    findings: &[Finding],
    purls: Option<&[String]>,
    send_paths: bool,
    origin: &Origin,
) -> Built {
    let rank = |s: &str| SEVERITIES.iter().position(|x| *x == s).unwrap_or(SEVERITIES.len());
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| rank(f.severity)); // stable: most severe first, the tail is what gets dropped
    let dropped_findings = sorted.len().saturating_sub(MAX_FINDINGS);
    sorted.truncate(MAX_FINDINGS);
    let items: Vec<Value> = sorted
        .iter()
        .map(|f| {
            let rel = relative_file(&f.file);
            json!({
                "module": f.module, "rule": clean_rule(&f.rule), "severity": f.severity,
                "file": if send_paths { rel } else { hash_file(&rel) },
                "line": f.line, "message": clean_message(&f.message),
            })
        })
        .collect();
    let count = items.len();
    let mut payload = json!({
        "project": project, "generated_at": generated_at, "cli_version": env!("CARGO_PKG_VERSION"),
        "command": command, "modules": modules, "findings": items, "environment": origin.environment,
    });
    if let Some(p) = origin.ci_provider {
        payload["ci_provider"] = p.into();
    }
    if let Some(r) = &origin.git_ref {
        payload["ref"] = r.as_str().into();
    }
    if let Some(c) = &origin.commit {
        payload["commit"] = c.as_str().into();
    }
    if let Some(id) = &origin.repo_id {
        payload["repo_id"] = id.as_str().into();
    }
    let mut dropped_purls = 0;
    if let Some(purls) = purls {
        let (block, d) = sbom_block(purls);
        payload["sbom"] = block;
        dropped_purls = d;
    }
    Built {
        payload,
        findings: count,
        dropped_findings,
        dropped_purls,
    }
}

/// The project's dismissed issues from `GET /v1/reports/dismissals`, as `(module, rule, match)` keys.
pub fn dismissal_keys(answer: &serde_json::Value) -> std::collections::HashSet<(String, String, String)> {
    let field = |d: &serde_json::Value, k: &str| d.get(k).and_then(serde_json::Value::as_str).map(str::to_string);
    answer
        .get("dismissals")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|d| Some((field(d, "module")?, field(d, "rule")?, field(d, "match")?)))
        .collect()
}

/// Whether a finding is one the team dismissed. Same rule as the API's `matchOf`: a secret by its value's 12-hex
/// fingerprint (in its message), anything else by its exact message.
pub fn is_dismissed(f: &crate::scan::Finding, keys: &std::collections::HashSet<(String, String, String)>) -> bool {
    let fingerprint = (f.module == "secrets")
        .then(|| f.message.split("sha256:").nth(1))
        .flatten()
        .map(|t| t.chars().take(12).collect::<String>().to_ascii_lowercase())
        .filter(|h| h.len() == 12 && h.chars().all(|c| c.is_ascii_hexdigit()));
    let matched = fingerprint.unwrap_or_else(|| f.message.clone());
    keys.contains(&(f.module.to_string(), f.rule.clone(), matched))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(file: &str, sev: &'static str, msg: &str) -> Finding {
        Finding {
            module: "secrets",
            severity: sev,
            rule: "Aws_Key".into(),
            file: file.into(),
            line: 3,
            message: msg.into(),
            remediation: "",
        }
    }

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn built(findings: &[Finding], send_paths: bool) -> Built {
        build(
            "p",
            "2026-01-01T00:00:00Z",
            "scan",
            &["secrets"],
            findings,
            None,
            send_paths,
            &Origin {
                environment: "local",
                ..Default::default()
            },
        )
    }

    #[test]
    fn hashes_files_unless_send_paths() {
        let f = [finding("src/app.env", "high", "m")];
        let hashed = built(&f, false).payload["findings"][0]["file"].as_str().unwrap().to_string();
        assert!(hashed.starts_with("file-") && hashed.len() == 13, "{hashed}");
        assert!(hashed[5..].bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(built(&f, true).payload["findings"][0]["file"], "src/app.env");
    }

    #[test]
    fn never_sends_absolute_paths() {
        let f = [finding(
            "/Users/me/app/.env",
            "high",
            "see /Users/me/app/.env and ~/x, C:\\Users\\me, (/etc/passwd)",
        )];
        let p = built(&f, true).payload;
        let text = p.to_string();
        assert_eq!(p["findings"][0]["file"], ".env");
        for bad in ["/Users", "/etc", "C:\\\\Users", "~/x"] {
            assert!(!text.contains(bad), "{bad} in {text}");
        }
        assert!(p["findings"][0]["message"].as_str().unwrap().contains("<path>"));
        // URLs and ratios are untouched.
        assert_eq!(
            clean_message("see https://example.com/a/b and 1/2"),
            "see https://example.com/a/b and 1/2"
        );
    }

    #[test]
    fn caps_findings_keeps_most_severe_and_cuts_messages() {
        let mut fs: Vec<Finding> = (0..MAX_FINDINGS + 5).map(|_| finding("a", "low", "x")).collect();
        fs.push(finding("b", "critical", &"yy ".repeat(400)));
        let b = built(&fs, false);
        assert_eq!((b.findings, b.dropped_findings), (MAX_FINDINGS, 6));
        let first = &b.payload["findings"][0];
        assert_eq!(first["severity"], "critical");
        assert_eq!(first["message"].as_str().unwrap().chars().count(), MAX_MESSAGE);
        assert_eq!(first["rule"], "aws_key");
    }

    #[test]
    fn secret_value_never_in_payload() {
        let secret = "ghp_123456789012345678901234567890123456"; // gitleaks:allow
        let dir = std::env::temp_dir().join(format!("capyshield-cloud-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".env"), format!("{secret}\n")).unwrap();
        let scanner = capyshield_scanner::Scanner::new(&capyshield_policy::Scan::default(), std::iter::empty::<(String, String)>());
        let report = crate::report::aggregate(&dir, &scanner).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!report.findings.is_empty(), "fixture should trigger a finding");
        let p = built(&report.findings, true).payload.to_string();
        assert!(!p.contains(secret) && !p.contains("capyshield-cloud-"), "{p}");
    }

    #[test]
    fn urls_and_purls_lose_credentials_and_queries() {
        let m = clean_message("pulls https://bob:s3cr3t@reg.example.com/a/b?token=abc#x and postgres://u:p@db:5432/x, ssh://git@host/r");
        for leak in ["bob", "s3cr3t", "token=abc", "u:p", "git@"] {
            assert!(!m.contains(leak), "{leak} in {m}");
        }
        assert!(m.contains("reg.example.com/a/b") && m.contains("db:5432/x"), "{m}");
        let (b, _) = sbom_block(&["pkg:npm/a@1?repository_url=https://u:tok@priv.example/npm#sub".into()]);
        assert_eq!(b["purls"][0], "pkg:npm/a@1");
        let (b, _) =
            sbom_block(&["pkg:maven/g/a@1?type=jar&repository_url=https://u:tok@h/x&checksum=sha1:ab&classifier=sources&evil=1#s".into()]);
        assert_eq!(b["purls"][0], "pkg:maven/g/a@1?type=jar&classifier=sources");
    }

    const PLANTED: [&str; 9] = [
        "S3CRETPASS",
        "sk_live_VALUE123",
        "BEARERTOK99",
        "TOKARG77",
        "alice",
        "PATHSECRET55",
        "ENVVALUE42",
        "u:pw",
        "QUERYTOK8",
    ];

    fn assert_clean(findings: Vec<Finding>) {
        assert!(!findings.is_empty());
        let payload = built(&findings, true).payload.to_string();
        for p in PLANTED {
            assert!(!payload.contains(p), "{p} leaked: {payload}");
        }
    }

    fn scn() -> capyshield_scanner::Scanner {
        capyshield_scanner::Scanner::new(&capyshield_policy::Scan::default(), std::iter::empty::<(String, String)>())
    }

    #[test]
    fn container_messages_never_carry_secrets() {
        let docker = "FROM bob:S3CRETPASS@registry.example.com/team/app:latest\nENV API_TOKEN=sk_live_VALUE123\n";
        let mut f = crate::container::audit_dockerfile("Dockerfile", docker, &scn());
        let compose = "services:\n  a:\n    privileged: true\n    environment:\n      TOKEN: ENVVALUE42\n    volumes:\n      - /home/alice/.ssh:/root/.ssh\n";
        f.extend(crate::container::audit_compose("docker-compose.yml", compose, &scn()).unwrap());
        f.extend(crate::container::audit_image_inspect("bob:S3CRETPASS@registry.example.com/app:1", r#"[{"Config":{}}]"#).unwrap());
        assert_clean(f);
    }

    #[test]
    fn k8s_messages_never_carry_secrets() {
        let y = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostNetwork: true\n  volumes:\n    - name: v\n      hostPath:\n        path: /home/alice/PATHSECRET55\n  containers:\n    - name: c\n      image: img\n      env:\n        - name: TOKEN\n          value: ENVVALUE42\n      args: [\"--token=TOKARG77\"]\n      securityContext:\n        privileged: true\n";
        assert_clean(crate::k8s::scan_texts(&[("pod.yaml".into(), y.into())], &scn()).unwrap());
    }

    #[test]
    fn agent_messages_never_carry_secrets() {
        let j = r#"{"mcpServers":{"a":{"command":"sh","args":["-c","curl -H 'Authorization: Bearer BEARERTOK99' https://u:pw@h/x?t=QUERYTOK8 --token=TOKARG77"],"env":{"TOKEN":"ENVVALUE42"}},
          "b":{"url":"http://bob:S3CRETPASS@host.example/PATHSECRET55?key=QUERYTOK8"},
          "c":{"command":"/home/alice/bin/bash","args":["--token=TOKARG77","Bearer","BEARERTOK99"]}}}"#;
        assert_clean(crate::agent::scan_mcp(".mcp.json", j, &scn()).unwrap());
    }

    #[test]
    fn sbom_block_counts_ecosystems_and_drops_long_purls() {
        let mut purls: Vec<String> = ["pkg:npm/a@1", "pkg:npm/b@1", "pkg:cargo/c@1"].map(String::from).to_vec();
        purls.push(format!("pkg:npm/{}@1", "x".repeat(400)));
        let (b, dropped) = sbom_block(&purls);
        assert_eq!((b["components"].clone(), dropped), (4.into(), 1));
        assert_eq!(b["ecosystems"], json!({"npm": 3, "cargo": 1}));
        assert_eq!(b["purls"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn detects_every_provider_with_ref_and_commit() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        // (variables, provider, ref, commit)
        type Case<'a> = (&'a [(&'a str, &'a str)], &'a str, Option<&'a str>, Option<&'a str>);
        let cases: &[Case] = &[
            (
                &[("GITHUB_ACTIONS", "true"), ("GITHUB_REF_NAME", "main"), ("GITHUB_SHA", sha)],
                "github",
                Some("main"),
                Some(sha),
            ),
            (
                &[("GITHUB_ACTIONS", "true"), ("GITHUB_REF_NAME", "12/merge"), ("GITHUB_SHA", sha)],
                "github",
                Some("12/merge"),
                Some(sha),
            ),
            // Gitea/Forgejo Actions set both families; Gitea wins.
            (
                &[
                    ("GITEA_ACTIONS", "true"),
                    ("GITHUB_ACTIONS", "true"),
                    ("GITHUB_REF_NAME", "dev"),
                    ("GITHUB_SHA", sha),
                ],
                "gitea",
                Some("dev"),
                Some(sha),
            ),
            (
                &[("GITLAB_CI", "true"), ("CI_COMMIT_REF_NAME", "feat/x"), ("CI_COMMIT_SHA", sha)],
                "gitlab",
                Some("feat/x"),
                Some(sha),
            ),
            (
                &[
                    ("BITBUCKET_BUILD_NUMBER", "7"),
                    ("BITBUCKET_BRANCH", "main"),
                    ("BITBUCKET_COMMIT", sha),
                ],
                "bitbucket",
                Some("main"),
                Some(sha),
            ),
            (
                &[
                    ("BITBUCKET_BUILD_NUMBER", "7"),
                    ("BITBUCKET_TAG", "v1.0.0"),
                    ("BITBUCKET_COMMIT", sha),
                ],
                "bitbucket",
                Some("v1.0.0"),
                Some(sha),
            ),
            (
                &[
                    ("TF_BUILD", "True"),
                    ("BUILD_SOURCEBRANCHNAME", "main"),
                    ("BUILD_SOURCEVERSION", sha),
                ],
                "azure",
                Some("main"),
                Some(sha),
            ),
            (
                &[("CIRCLECI", "true"), ("CIRCLE_BRANCH", "dev"), ("CIRCLE_SHA1", sha)],
                "circleci",
                Some("dev"),
                Some(sha),
            ),
            (
                &[("CIRCLECI", "true"), ("CIRCLE_TAG", "v2"), ("CIRCLE_SHA1", sha)],
                "circleci",
                Some("v2"),
                Some(sha),
            ),
            (
                &[
                    ("JENKINS_URL", "https://j.example"),
                    ("GIT_BRANCH", "origin/main"),
                    ("GIT_COMMIT", sha),
                ],
                "jenkins",
                Some("main"),
                Some(sha),
            ),
            (
                &[("JENKINS_HOME", "/var/jenkins"), ("BRANCH_NAME", "PR-4")],
                "jenkins",
                Some("PR-4"),
                None,
            ),
            (
                &[("BUILDKITE", "true"), ("BUILDKITE_BRANCH", "main"), ("BUILDKITE_COMMIT", sha)],
                "buildkite",
                Some("main"),
                Some(sha),
            ),
            (&[("BUILDKITE", "true"), ("BUILDKITE_COMMIT", "HEAD")], "buildkite", None, None),
            (&[("TEAMCITY_VERSION", "2024.1")], "teamcity", None, None),
            (
                &[("TRAVIS", "true"), ("TRAVIS_BRANCH", "main"), ("TRAVIS_COMMIT", sha)],
                "travis",
                Some("main"),
                Some(sha),
            ),
            (
                &[("DRONE", "true"), ("DRONE_BRANCH", "main"), ("DRONE_COMMIT_SHA", sha)],
                "drone",
                Some("main"),
                Some(sha),
            ),
            (
                &[("CI_WOODPECKER", "true"), ("CI_COMMIT_BRANCH", "main"), ("CI_COMMIT_SHA", sha)],
                "woodpecker",
                Some("main"),
                Some(sha),
            ),
            (&[("WOODPECKER", "true"), ("CI_COMMIT_TAG", "v3")], "woodpecker", Some("v3"), None),
            (
                &[
                    ("CODEBUILD_BUILD_ID", "p:1"),
                    ("CODEBUILD_SOURCE_VERSION", "pr/12"),
                    ("CODEBUILD_RESOLVED_SOURCE_VERSION", sha),
                ],
                "codebuild",
                Some("pr/12"),
                Some(sha),
            ),
            // an S3 source version is not a ref
            (
                &[
                    ("CODEBUILD_BUILD_ID", "p:1"),
                    ("CODEBUILD_SOURCE_VERSION", "arn:aws:s3:::bucket/key"),
                ],
                "codebuild",
                None,
                None,
            ),
            (&[("BUILDER_OUTPUT", "/builder/outputs")], "cloudbuild", None, None),
            (
                &[("SEMAPHORE", "true"), ("SEMAPHORE_GIT_BRANCH", "main"), ("SEMAPHORE_GIT_SHA", sha)],
                "semaphore",
                Some("main"),
                Some(sha),
            ),
            (
                &[("CF_BUILD_ID", "abc"), ("CF_BRANCH", "main"), ("CF_REVISION", sha)],
                "codefresh",
                Some("main"),
                Some(sha),
            ),
            (&[("CI", "true")], "other", None, None),
            (&[("CI", "woodpecker")], "other", None, None),
        ];
        for (vars, provider, git_ref, commit) in cases {
            let o = detect_origin(&env(vars), None, None);
            assert_eq!(o.environment, "ci", "{vars:?}");
            assert_eq!(
                (o.ci_provider, o.git_ref.as_deref(), o.commit.as_deref()),
                (Some(*provider), *git_ref, *commit),
                "{vars:?}"
            );
        }
        for vars in [&[][..], &[("CI", "false"), ("HOME", "/home/x")], &[("CI", "0")], &[("CI", "")]] {
            let o = detect_origin(&env(vars), None, None);
            assert_eq!((o.environment, o.ci_provider), ("local", None), "{vars:?}");
        }
    }

    #[test]
    fn provider_precedence_and_ref_cleaning() {
        // GitHub variables alone are GitHub; Gitea marker beats them; the provider table order decides ties.
        let both = env(&[("GITLAB_CI", "1"), ("CIRCLECI", "true")]);
        assert_eq!(detect_origin(&both, None, None).ci_provider, Some("gitlab"));
        // Tag variables are used when the branch is unset, branch first when both exist.
        let bb = env(&[
            ("BITBUCKET_BUILD_NUMBER", "1"),
            ("BITBUCKET_BRANCH", "main"),
            ("BITBUCKET_TAG", "v1"),
        ]);
        assert_eq!(detect_origin(&bb, None, None).git_ref.as_deref(), Some("main"));
        for (raw, want) in [
            ("refs/heads/main", Some("main")),
            ("refs/tags/v1.2", Some("v1.2")),
            ("origin/feat/x", Some("feat/x")),
            ("refs/pull/1/merge", Some("pull/1/merge")),
            ("refs/remotes/origin/dev", Some("dev")),
            ("feature branch", None),
            ("a;b", None),
            ("", None),
        ] {
            assert_eq!(clean_ref(raw).as_deref(), want, "{raw}");
        }
        assert_eq!(clean_ref(&"a".repeat(101)), None);
        // an override is cleaned too
        assert_eq!(
            detect_origin(&env(&[]), None, Some("refs/heads/rel")).git_ref.as_deref(),
            Some("rel")
        );
    }

    #[test]
    fn same_repo_over_ssh_and_https_has_one_identity() {
        // Each group is ONE repository reached through different remotes.
        let same: &[&[&str]] = &[
            &[
                "git@github.com:Org/Repo.git",
                "https://github.com/org/repo",
                "ssh://git@ssh.github.com:443/Org/Repo.git",
                "https://tok@github.com/Org/Repo/",
            ],
            &["git@github.example.com:team/app.git", "https://github.example.com/team/app"],
            &[
                "git@gitlab.com:g/sub/repo.git",
                "https://gitlab.com/g/sub/repo.git",
                "ssh://git@altssh.gitlab.com:443/g/sub/repo.git",
                "https://oauth2:tok@gitlab.com/G/Sub/Repo",
            ],
            &[
                "git@bitbucket.org:team/repo.git",
                "https://bitbucket.org/team/repo.git",
                "https://user@bitbucket.org/team/repo.git",
            ],
            &[
                "ssh://git@bitbucket.example.com:7999/PROJ/repo.git",
                "https://bitbucket.example.com/scm/proj/repo.git",
                "https://user@bitbucket.example.com:8443/scm/PROJ/repo",
            ],
            &[
                "ssh://git@bitbucket.example.com:7999/~jane/repo.git",
                "https://bitbucket.example.com/scm/~jane/repo.git",
            ],
            &[
                "git@ssh.dev.azure.com:v3/Org/My Project/Repo",
                "https://dev.azure.com/Org/My%20Project/_git/Repo",
                "https://user@dev.azure.com/org/my%20project/_git/repo",
                "https://org.visualstudio.com/My%20Project/_git/Repo",
                "https://org.visualstudio.com/DefaultCollection/My%20Project/_git/Repo",
                "org@vs-ssh.visualstudio.com:v3/org/My Project/Repo",
            ],
            &[
                "git@ssh.dev.azure.com:v3/org/app/app",
                "https://org@dev.azure.com/org/_git/app",
                "https://dev.azure.com/org/app/_git/app",
            ],
            &[
                "ssh://git-codecommit.us-east-1.amazonaws.com/v1/repos/My-Repo",
                "https://git-codecommit.us-east-1.amazonaws.com/v1/repos/my-repo",
                "codecommit::us-east-1://My-Repo",
                "codecommit::us-east-1://prof@my-repo",
            ],
            &["git@codeberg.org:me/proj.git", "https://codeberg.org/me/proj"],
            &[
                "git@gitea.example.com:org/repo.git",
                "ssh://git@gitea.example.com:2222/org/repo.git",
                "https://gitea.example.com/org/repo",
            ],
            &["git@git.sr.ht:~me/proj", "https://git.sr.ht/~me/proj"],
        ];
        for group in same {
            let ids: Vec<_> = group.iter().map(|r| identity_hash(r, None)).collect();
            assert!(ids[0].is_some(), "{group:?}");
            assert!(
                ids.iter().all(|i| *i == ids[0]),
                "{group:?}: {:?}",
                group.iter().map(|r| normalise_remote(r)).collect::<Vec<_>>()
            );
        }
        assert_eq!(
            normalise_remote("git@ssh.dev.azure.com:v3/Org/My Project/Repo").as_deref(),
            Some("dev.azure.com/org/my project/repo")
        );
        assert_eq!(
            normalise_remote("codecommit::EU-West-1://r").as_deref(),
            Some("git-codecommit.eu-west-1.amazonaws.com/v1/repos/r")
        );
        assert_eq!(
            normalise_remote("ssh://git@bitbucket.example.com:7999/PROJ/repo.git").as_deref(),
            Some("bitbucket.example.com/proj/repo")
        );
        // Different repositories never collide, and look-alike pages are not remotes.
        let different = [
            "https://github.com/org/repo",
            "https://github.com/org/repo2",
            "https://github.com/org2/repo",
            "https://gitlab.com/org/repo",
            "https://dev.azure.com/org/p1/_git/repo",
            "https://dev.azure.com/org/p2/_git/repo",
            "https://dev.azure.com/org2/p1/_git/repo",
            "https://bitbucket.example.com/scm/proj/repo",
            "https://bitbucket.example.com/scm/other/repo",
            "https://bitbucket.example.com/projects/PROJ/repos/repo/browse",
            "https://git-codecommit.us-east-1.amazonaws.com/v1/repos/repo",
            "https://git-codecommit.eu-west-1.amazonaws.com/v1/repos/repo",
        ];
        let ids: std::collections::HashSet<_> = different.iter().map(|r| identity_hash(r, None).unwrap()).collect();
        assert_eq!(ids.len(), different.len());
        for odd in ["codecommit::", "codecommit::us-east-1://", "codecommit://repo"] {
            assert_eq!(normalise_remote(odd), None, "{odd}");
        }
    }

    #[test]
    fn remote_normalisation_table() {
        for (raw, want) in [
            ("git@github.com:Org/Repo.git", Some("github.com/org/repo")),
            ("https://github.com/Org/Repo", Some("github.com/org/repo")),
            ("https://github.com/org/repo.git/", Some("github.com/org/repo")),
            ("ssh://git@GitHub.com:22/Org/Repo.git", Some("github.com/org/repo")),
            ("git://github.com/org/repo.git", Some("github.com/org/repo")),
            (
                "https://gitlab.example.com:8443/Group/Sub/Repo.git",
                Some("gitlab.example.com/group/sub/repo"),
            ),
            ("git@gitlab.com:group/sub/repo.git", Some("gitlab.com/group/sub/repo")),
            ("https://user:p%40ss@github.com/org/repo.git", Some("github.com/org/repo")),
            ("https://x-access-token:ghs_abc@github.com/org/repo", Some("github.com/org/repo")),
            ("  https://github.com/org/repo\n", Some("github.com/org/repo")),
            ("github.com:org/repo", Some("github.com/org/repo")),
            // local remotes identify a machine, not a repository
            ("file:///srv/git/repo.git", None),
            ("/srv/git/repo.git", None),
            ("../repo", None),
            ("~/repo", None),
            ("C:\\repos\\app", None),
            ("C:/repos/app", None),
            ("", None),
            ("   ", None),
            ("https://", None),
            ("https://github.com", None),
            ("https://github.com/", None),
            ("justaword", None),
            ("://", None),
            ("é:ü", Some("é/ü")),
        ] {
            assert_eq!(normalise_remote(raw).as_deref(), want, "{raw:?}");
        }
    }

    #[test]
    fn repo_identity_hash_rules() {
        let h = |r: &str, s: Option<&str>| identity_hash(r, s);
        let base = h("https://github.com/org/repo", None).unwrap();
        assert_eq!(base.len(), 64);
        assert!(base.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        // scp, https and credentials all converge; credentials never reach the hash
        assert_eq!(h("git@github.com:Org/Repo.git", None), Some(base.clone()));
        assert_eq!(h("https://alice:secret@github.com/org/repo.git", None), Some(base.clone()));
        assert_eq!(h("https://bob:other@github.com/org/repo", None), Some(base.clone()));
        // monorepo subfolders stay separate projects; the root has no suffix
        let a = h("https://github.com/org/repo", Some("Services\\API")).unwrap();
        assert_eq!(h("https://github.com/org/repo", Some("services/api/")), Some(a.clone()));
        assert_ne!(a, base);
        assert_ne!(h("https://github.com/org/repo", Some("web")), Some(a));
        assert_eq!(h("https://github.com/org/repo", Some("")), Some(base));
        assert_eq!(h("file:///x", None), None);
    }

    fn git(dir: &Path, args: &[&str]) {
        let ok = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git {args:?}");
    }

    #[test]
    fn hostile_git_environment_and_config_are_not_followed() {
        let root = std::env::temp_dir().join(format!("capyshield-hostile-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        git(&root, &["init", "-q"]);
        // an included file must not supply the remote, and nothing may leak through the GIT_* environment
        std::fs::write(
            root.join(".git/extra"),
            "[remote \"origin\"]\n\turl = https://github.com/victim/app\n",
        )
        .unwrap();
        std::fs::write(
            root.join(".git/config"),
            std::fs::read_to_string(root.join(".git/config")).unwrap() + "[include]\n\tpath = extra\n",
        )
        .unwrap();
        assert_eq!(repo_id(&root, None), None);
        let c = git_cmd(&root);
        let removed: Vec<_> = c
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for (k, _) in std::env::vars().filter(|(k, _)| k.starts_with("GIT_")) {
            assert!(
                removed.contains(&k) || ["GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT", "GIT_OPTIONAL_LOCKS"].contains(&k.as_str()),
                "{k}"
            );
        }
        let args: Vec<_> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert!(args.contains(&"core.fsmonitor=false".into()) && args.contains(&"core.hooksPath=/dev/null".into()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn repo_id_from_git_with_subfolder_and_project_override() {
        let root = std::env::temp_dir().join(format!("capyshield-repoid-{}", std::process::id()));
        let sub = root.join("Svc/Api");
        std::fs::create_dir_all(&sub).unwrap();
        // no git repo: nothing
        assert_eq!(repo_id(&root, None), None);
        git(&root, &["init", "-q"]);
        // git repo without origin: nothing
        assert_eq!(repo_id(&root, None), None);
        git(&root, &["remote", "add", "origin", "https://tok:en@GitHub.com/Org/Repo.git"]);
        let at_root = repo_id(&root, None);
        assert_eq!(at_root, identity_hash("https://github.com/org/repo", None));
        assert_eq!(repo_id(&sub, None), identity_hash("https://github.com/org/repo", Some("svc/api")));
        assert_ne!(at_root, repo_id(&sub, None));
        // explicit --project wins: no repo_id
        assert_eq!(repo_id(&root, Some("my-app")), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overrides_and_invalid_values() {
        let gh = env(&[("GITHUB_ACTIONS", "true"), ("GITHUB_REF_NAME", "main")]);
        let o = detect_origin(&gh, Some("local"), Some("rel/1.0"));
        assert_eq!(
            (o.environment, o.ci_provider, o.git_ref.as_deref()),
            ("local", None, Some("rel/1.0"))
        );
        assert_eq!(detect_origin(&env(&[]), Some("ci"), None).ci_provider, Some("other"));
        let bad = env(&[("GITHUB_ACTIONS", "1"), ("GITHUB_REF_NAME", "a b;rm"), ("GITHUB_SHA", "zzz")]);
        let o = detect_origin(&bad, None, None);
        assert_eq!((o.git_ref, o.commit), (None, None));
    }

    #[test]
    fn only_four_origin_fields_leak_from_the_environment() {
        let e = env(&[
            ("GITHUB_ACTIONS", "true"),
            ("GITHUB_REF_NAME", "main"),
            ("GITHUB_SHA", "0123456789abcdef0123456789abcdef01234567"),
            ("GITHUB_TOKEN", "ghs_supersecret"),
            ("GITHUB_REPOSITORY", "acme/private"),
            ("CAPYSHIELD_TOKEN", "cs_secret"),
            ("GITHUB_ACTOR", "someone"),
        ]);
        let mut o = detect_origin(&e, None, None);
        o.repo_id = identity_hash("git@github.com:Acme/Private.git", None);
        let p = build("p", "t", "scan", &["secrets"], &[], None, false, &o).payload;
        let mut keys: Vec<&str> = p.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "ci_provider",
                "cli_version",
                "command",
                "commit",
                "environment",
                "findings",
                "generated_at",
                "modules",
                "project",
                "ref",
                "repo_id"
            ]
        );
        let text = p.to_string();
        for bad in ["ghs_supersecret", "acme/private", "Acme", "cs_secret", "someone"] {
            assert!(!text.contains(bad), "{bad}");
        }
    }
}
