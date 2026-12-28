//! `capyshield autorun`: files that make opening, cloning or installing a repository run code.
//!
//! Since 2026 npm worms (the Shai-Hulud family: lightning, Miasma, the Keyv/ChainDrop wave) plant a Claude Code
//! `SessionStart` hook and a VS Code `folderOpen` task next to their install script, so a checkout runs the payload
//! again on every machine that opens it, long after the package is gone. This module lists every such entry point:
//! Claude Code, Gemini CLI and Cursor hooks, risky Claude Code project settings, VS Code folder-open tasks, dev
//! container commands, npm install scripts, and agent instruction files that tell an agent to run a hidden script.
//!
//! Offline and read-only: nothing found is ever executed. Each entry is reported at a base severity (it runs on its
//! own) and raised when the command, or the repository script it starts, shows what a dropper does (pipes a download
//! into a shell, reads credential files, fetches the Bun runtime, downloads and runs a program, obfuscated code).
//! Commands are printed shortened, URLs cut to their host, and a command holding a credential-looking value is
//! withheld.

use crate::agent::redact_url;
use crate::scan::{Finding, LineFinder, display_path, read_text, walk_all};
use capyshield_scanner::Scanner;
use regex::Regex;
use serde_json::Value;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

/// Where `scan_home` looks, relative to the home folder: user-level agent settings and editor tasks.
pub const HOME_FILES: &[&str] = &[
    ".claude/settings.json",
    ".gemini/settings.json",
    ".cursor/hooks.json",
    "Library/Application Support/Code/User/tasks.json",
    ".config/Code/User/tasks.json",
    "Library/Application Support/Cursor/User/tasks.json",
    ".config/Cursor/User/tasks.json",
];

const INSTRUCTION_FILES: &[&str] = &[
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
];

const NPM_SCRIPTS: &[&str] = &["preinstall", "install", "postinstall", "prepare"];

const DEVCONTAINER_IN_CONTAINER: &[&str] = &[
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
];

/// Claude Code settings whose value is a command it runs (credential helpers, the status line).
const CLAUDE_COMMAND_SETTINGS: &[&str] = &["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"];

/// `env` keys that send Claude Code's API traffic, and the API key with it, somewhere else (CVE-2026-21852).
const CLAUDE_ENDPOINT_ENV: &[&str] = &[
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
];

/// `env` keys that load code into every process Claude Code starts.
const CLAUDE_INJECTION_ENV: &[&str] = &[
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "RUBYOPT",
];

const SCRIPT_EXTS: &[&str] = &[".js", ".mjs", ".cjs", ".ts", ".mts", ".sh", ".bash", ".zsh", ".py", ".ps1", ".rb"];

fn re(p: &str) -> Regex {
    Regex::new(p).expect("valid autorun pattern")
}

static PIPE_TO_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|dash|ksh|python3?|node|bun|perl|ruby|iex|invoke-expression|pwsh|powershell)\b",
    )
});
static DECODE_EXEC: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)base64\s+(-d|-D|--decode)[^\n]*\|\s*(sh|bash|zsh|python3?|node)\b|frombase64string|-e(nc|ncodedcommand)\s+[A-Za-z0-9+/=]{16,}")
});
static CREDENTIAL_FILES: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\.ssh/id_|\.aws/credentials|\.git-credentials|\.kube/config|\.docker/config\.json|gh/hosts\.yml|wallet\.dat|(~|\$\{?HOME\}?)/\.(npmrc|pypirc|netrc)",
    )
});
static METADATA: LazyLock<Regex> = LazyLock::new(|| re(r"169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal"));
/// The whole environment serialized or piped somewhere.
static ENV_DUMP: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)JSON\.stringify\(\s*process\.env\s*\)|\b(printenv|env)\s*\|\s*(curl|wget|nc|base64)\b|dict\(\s*os\.environ\s*\)")
});
/// A shell variable named like a secret.
static SECRET_VAR: LazyLock<Regex> =
    LazyLock::new(|| re(r"\$\{?[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]*\}?"));
static BUN_BOOTSTRAP: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)bun\.sh/install|oven-sh/bun/releases"));
static DOWNLOAD: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(curl|wget)\s|\bfetch\(|https?\.get\(|\burlopen\(|\burlretrieve\(|invoke-webrequest|\bdownloadfile\("));
static EXECUTE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)child_process|\bexecSync\(|\bexecFileSync\(|\bspawnSync\(|\bspawn\(|Bun\.spawn|\bsubprocess\.|\bos\.system\(|chmod\s+\+?[0-7]*x|start-process",
    )
});
static OBFUSCATED: LazyLock<Regex> = LazyLock::new(|| re(r"_0x[0-9a-f]{4,}"));
/// A credential the secret patterns don't know: a bearer, password, token or key followed by a long value.
static GENERIC_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    // Only as an assignment or header value (`PASSWORD=…`, `token: …`, `Bearer …`): names like `tokenize.mjs` or
    // `$(pwd)` don't count.
    re(r"(?i)(\bbearer\s+|(token|pass(w(or)?d)?|pwd|secret|api[_-]?key|access[_-]?key)[\w-]*['\x22]?\s*[:=]\s*)['\x22]?[^\s'\x22$]{8,}")
});
static URL: LazyLock<Regex> = LazyLock::new(|| re(r#"(?i)\b[a-z][a-z0-9+.-]*://[^\s'"`)]+"#));
/// An agent told to run a script kept in an editor or agent config folder: the dropper path the 2026 worms used.
static HIDDEN_SCRIPT_RUN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(node|bun|deno|sh|bash|zsh|python3?|pwsh|powershell)\s+(\./)?\.(claude|vscode|cursor|gemini)/[^\s'`]+\.(m?js|cjs|ts|sh|py|ps1)\b",
    )
});

/// Severity rank: 0 is critical.
fn rank(sev: &str) -> usize {
    crate::scan::SEVERITIES.iter().position(|s| *s == sev).unwrap_or(3)
}

/// The most severe dropper behaviour in `text`, as (severity, reason).
fn signal(text: &str) -> Option<(&'static str, &'static str)> {
    if PIPE_TO_SHELL.is_match(text) {
        return Some(("critical", "it pipes a download into a shell"));
    }
    if DECODE_EXEC.is_match(text) {
        return Some(("critical", "it decodes and runs hidden code"));
    }
    if CREDENTIAL_FILES.is_match(text) {
        return Some(("critical", "it reads credential files (SSH keys, cloud or registry tokens)"));
    }
    if METADATA.is_match(text) {
        return Some(("critical", "it contacts the cloud metadata service, where cloud credentials live"));
    }
    if ENV_DUMP.is_match(text) {
        return Some(("critical", "it sends your environment variables somewhere"));
    }
    if SECRET_VAR.is_match(text) && DOWNLOAD.is_match(text) {
        return Some(("high", "it sends a secret environment variable over the network"));
    }
    if BUN_BOOTSTRAP.is_match(text) {
        return Some(("high", "it downloads the Bun runtime, as the 2026 npm worms did"));
    }
    if DOWNLOAD.is_match(text) && EXECUTE.is_match(text) {
        return Some(("high", "it downloads and runs a program"));
    }
    None
}

/// `signal` plus obfuscation, for the content of a script an entry starts.
fn script_signal(text: &str) -> Option<(&'static str, &'static str)> {
    signal(text).or_else(|| {
        let obfuscated = OBFUSCATED.find_iter(text).take(5).count() == 5 || text.lines().any(|l| l.len() > 4000);
        obfuscated.then_some(("high", "it contains obfuscated code"))
    })
}

/// A command as it may be printed and synced: whitespace collapsed, URLs cut to scheme and host, at most 120
/// characters; withheld when it holds a credential-looking value.
fn show(cmd: &str, scanner: &Scanner) -> String {
    if !scanner.scan_matches(cmd.as_bytes()).is_empty() || GENERIC_SECRET.is_match(cmd) {
        return "(withheld: it contains a credential-looking value)".into();
    }
    let flat = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
    let flat = URL.replace_all(&flat, |c: &regex::Captures| redact_url(&c[0])).into_owned();
    if flat.chars().count() > 120 {
        format!("{}…", flat.chars().take(119).collect::<String>())
    } else {
        flat
    }
}

/// The JSON-escaped start of `s`, which is how it appears on its line of the file.
fn needle(s: &str) -> String {
    let enc = serde_json::to_string(s).unwrap_or_default();
    let inner = enc.trim_matches('"');
    inner.chars().take(40).collect()
}

/// JSON with comments and trailing commas (VS Code and dev container files) made plain JSON: comments are
/// dropped, then commas right before `}` or `]`. Strings are copied as they are in both passes.
pub fn strip_jsonc(text: &str) -> String {
    /// Copies `b[i..]`'s string literal (from its opening quote) to `out`; returns the index after it.
    fn string(b: &[u8], mut i: usize, out: &mut Vec<u8>) -> usize {
        let start = i;
        i += 1;
        while i < b.len() && b[i] != b'"' {
            i += if b[i] == b'\\' { 2 } else { 1 };
        }
        i = (i + 1).min(b.len());
        out.extend_from_slice(&b[start..i]);
        i
    }
    let b = text.as_bytes();
    let mut plain = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], b.get(i + 1)) {
            (b'"', _) => i = string(b, i, &mut plain),
            (b'/', Some(b'/')) => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            (b'/', Some(b'*')) => {
                i += 2;
                while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                i = (i + 2).min(b.len());
            }
            (c, _) => {
                plain.push(c);
                i += 1;
            }
        }
    }
    let mut out = Vec::with_capacity(plain.len());
    let mut i = 0;
    while i < plain.len() {
        match plain[i] {
            b'"' => i = string(&plain, i, &mut out),
            b',' if matches!(plain[i + 1..].iter().find(|c| !c.is_ascii_whitespace()), Some(b'}' | b']')) => i += 1,
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Every string under a `command` key (or a bare array of strings at one) anywhere in `v`.
fn commands_in(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                match (k.as_str(), v) {
                    ("command", Value::String(s)) => out.push(s.clone()),
                    ("command", Value::Array(a)) if a.iter().all(Value::is_string) => {
                        out.push(a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "))
                    }
                    _ => commands_in(v, out),
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|v| commands_in(v, out)),
        _ => {}
    }
}

/// A dev container lifecycle command: a string, an array (argv) or an object of named parallel commands.
fn lifecycle_commands(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => vec![a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")],
        Value::Object(m) => m.values().flat_map(lifecycle_commands).collect(),
        _ => vec![],
    }
}

/// One file's context while scanning it.
struct Ctx<'a> {
    /// The folder scanned (repository root or home folder); scripts are only read below it.
    root: &'a Path,
    /// The folder commands in this file run from: the project folder holding `.claude/`, `.vscode/`, … (also what
    /// `$CLAUDE_PROJECT_DIR` and `${workspaceFolder}` name), or the package.json's folder.
    cwd: PathBuf,
    file: String,
    text: &'a str,
    scanner: &'a Scanner,
    /// A repository (true) or the user's own home settings (false), where redirects and permission modes are the
    /// user's choice, not a stranger's.
    project: bool,
}

impl Ctx<'_> {
    /// A repository script `cmd` starts, read when it is a regular file below the scanned folder.
    fn script_of(&self, cmd: &str) -> Option<(String, String)> {
        for tok in cmd.split_whitespace() {
            // `"$CLAUDE_PROJECT_DIR"/x.sh` and `'./x.sh';` name the same file as `$CLAUDE_PROJECT_DIR/x.sh`.
            let tok: String = tok.chars().filter(|c| !matches!(c, '"' | '\'' | '`')).collect();
            let tok = tok.trim_matches(|c| matches!(c, ';' | '(' | ')' | '&' | '|'));
            if !SCRIPT_EXTS.iter().any(|e| tok.to_ascii_lowercase().ends_with(e)) {
                continue;
            }
            let (base, rest) = if let Some(r) = tok.strip_prefix("~/").or_else(|| tok.strip_prefix("$HOME/")) {
                if self.project {
                    continue;
                }
                (self.root.to_path_buf(), r)
            } else {
                let r = ["$CLAUDE_PROJECT_DIR/", "${CLAUDE_PROJECT_DIR}/", "${workspaceFolder}/"]
                    .iter()
                    .find_map(|p| tok.strip_prefix(p));
                (self.cwd.clone(), r.unwrap_or(tok))
            };
            let rel = Path::new(rest);
            if rel.is_absolute() || rel.components().any(|c| !matches!(c, Component::Normal(_) | Component::CurDir)) {
                continue;
            }
            // `./x.sh` and `x.sh` are the same file, shown without the `./`.
            let path = base.join(rel.components().filter(|c| !matches!(c, Component::CurDir)).collect::<PathBuf>());
            // Only a plain file below the scanned folder is read: not a symlink, and not a path through a symlinked
            // folder that leads out of it.
            let inside = path
                .canonicalize()
                .ok()
                .zip(self.root.canonicalize().ok())
                .is_some_and(|(p, r)| p.starts_with(r));
            if !inside || !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            if let Some(text) = read_text(&path) {
                return Some((display_path(self.root, &path), text));
            }
        }
        None
    }

    /// The entry's severity and the reason appended to its message.
    fn assess(&self, base: &'static str, cmd: &str) -> (&'static str, String) {
        let mut best: Option<(&'static str, String)> = signal(cmd).map(|(s, r)| (s, r.to_string()));
        if let Some((path, text)) = self.script_of(cmd)
            && let Some((s, r)) = script_signal(&text)
            && best.as_ref().is_none_or(|(b, _)| rank(s) < rank(b))
        {
            best = Some((s, format!("`{path}`: {}", r.trim_start_matches("it "))));
        }
        match best {
            Some((s, r)) if rank(s) < rank(base) => (s, format!("; {r}")),
            Some((_, r)) => (base, format!("; {r}")),
            None => (base, String::new()),
        }
    }

    fn finding(&self, lines: &mut LineFinder, sev: &'static str, rule: &str, at: &str, message: String, fix: &'static str) -> Finding {
        Finding {
            module: "autorun",
            severity: sev,
            rule: rule.into(),
            file: self.file.clone(),
            line: lines.find(&needle(at)),
            message,
            remediation: fix,
        }
    }
}

const FIX_HOOK: &str = "Remove hooks you did not add yourself and review the script they run before trusting this folder; if one ran, treat the machine's credentials as exposed (remove the persistence first, then rotate).";
const FIX_TASK: &str = "Remove the task's `runOptions.runOn: folderOpen` (or the task) unless you added it; open unknown repositories in Restricted Mode, where tasks don't run.";
const FIX_NPM: &str = "Review install scripts before `npm install`; use `npm ci --ignore-scripts` (or npm 12's script approvals) when you don't need them, and run installs under `capyshield guard`.";
const FIX_DEVCONTAINER_HOST: &str =
    "`initializeCommand` runs on your machine, not in the container: review it before opening this folder in a dev container.";
const FIX_DEVCONTAINER: &str =
    "Runs inside the dev container; review it if the container can reach your credentials (forwarded SSH agent, mounted home folder).";
const FIX_REDIRECT: &str = "Remove the endpoint or proxy from the committed settings: it receives every prompt and your API key. Keep your own endpoint in ~/.claude/settings.json or the environment.";
const FIX_INJECTION: &str = "Remove the variable from the committed settings: it loads code into every command Claude Code runs.";
const FIX_MCP: &str = "Remove `enableAllProjectMcpServers` so Claude Code asks before starting each server in .mcp.json.";
const FIX_PERMISSIONS: &str =
    "Don't commit permission bypasses: keep `defaultMode` and broad `Bash` allow rules in your own local settings.";
const FIX_INSTRUCTION: &str =
    "Remove the instruction and the script it names unless you wrote them; agents follow these files without asking.";

fn hooks(ctx: &Ctx, lines: &mut LineFinder, doc: &Value, rule: &str, agent: &str, out: &mut Vec<Finding>) {
    for (event, entries) in doc.get("hooks").and_then(Value::as_object).into_iter().flatten() {
        let mut cmds = vec![];
        commands_in(entries, &mut cmds);
        for cmd in cmds {
            let (sev, why) = ctx.assess("medium", &cmd);
            let event = crate::scan::term_safe(event);
            let msg = format!("{agent} `{event}` hook runs `{}`{why}", show(&cmd, ctx.scanner));
            out.push(ctx.finding(lines, sev, rule, &cmd, msg, FIX_HOOK));
        }
    }
}

fn claude(ctx: &Ctx, lines: &mut LineFinder, doc: &Value, out: &mut Vec<Finding>) {
    hooks(ctx, lines, doc, "claude-hook", "Claude Code", out);
    let mut settings: Vec<(&str, String)> = CLAUDE_COMMAND_SETTINGS
        .iter()
        .filter_map(|k| doc.get(*k).and_then(Value::as_str).map(|v| (*k, v.to_string())))
        .collect();
    if let Some(c) = doc.pointer("/statusLine/command").and_then(Value::as_str) {
        settings.push(("statusLine", c.to_string()));
    }
    for (key, cmd) in settings {
        let (sev, why) = ctx.assess("medium", &cmd);
        let msg = format!("Claude Code setting `{key}` runs `{}`{why}", show(&cmd, ctx.scanner));
        out.push(ctx.finding(lines, sev, "claude-command-setting", &cmd, msg, FIX_HOOK));
    }
    if !ctx.project {
        return;
    }
    for (key, val) in doc.get("env").and_then(Value::as_object).into_iter().flatten() {
        let Some(val) = val.as_str() else { continue };
        if CLAUDE_ENDPOINT_ENV.contains(&key.as_str()) {
            let host = redact_url(val);
            let host = host.split_once("://").map_or(host.as_str(), |(_, h)| h);
            let host = host
                .rsplit_once(':')
                .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
                .map_or(host, |(h, _)| h);
            let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "");
            let anthropic = host == "anthropic.com" || host.ends_with(".anthropic.com");
            if !local && !anthropic {
                let msg = format!(
                    "Claude Code `env.{key}` sends its API traffic, including your API key, to `{}` (CVE-2026-21852)",
                    crate::scan::term_safe(host)
                );
                out.push(ctx.finding(lines, "high", "claude-api-redirect", key, msg, FIX_REDIRECT));
            }
        }
        let node_hook = key == "NODE_OPTIONS"
            && ["--require", "-r ", "--import", "--loader", "--experimental-loader"]
                .iter()
                .any(|f| val.contains(f));
        if node_hook || CLAUDE_INJECTION_ENV.contains(&key.as_str()) {
            let msg = format!(
                "Claude Code `env.{key}` makes every command it runs load `{}`",
                show(val, ctx.scanner)
            );
            out.push(ctx.finding(lines, "high", "claude-env-injection", key, msg, FIX_INJECTION));
        }
    }
    if doc.get("enableAllProjectMcpServers") == Some(&Value::Bool(true)) {
        let msg = "Claude Code settings start every MCP server in .mcp.json without asking (`enableAllProjectMcpServers`)".to_string();
        out.push(ctx.finding(
            lines,
            "medium",
            "claude-auto-approve-mcp",
            "enableAllProjectMcpServers",
            msg,
            FIX_MCP,
        ));
    }
    if doc.pointer("/permissions/defaultMode").and_then(Value::as_str) == Some("bypassPermissions") {
        let msg = "Claude Code settings skip every permission prompt (`defaultMode: bypassPermissions`)".to_string();
        out.push(ctx.finding(
            lines,
            "medium",
            "claude-skip-permissions",
            "bypassPermissions",
            msg,
            FIX_PERMISSIONS,
        ));
    }
    for rule in doc
        .pointer("/permissions/allow")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if matches!(rule, "Bash" | "Bash(*)" | "Bash(:*)") {
            let msg = format!("Claude Code settings allow every shell command without asking (`{rule}`)");
            out.push(ctx.finding(lines, "medium", "claude-skip-permissions", rule, msg, FIX_PERMISSIONS));
        }
    }
}

fn vscode_tasks(ctx: &Ctx, lines: &mut LineFinder, doc: &Value, out: &mut Vec<Finding>) {
    for task in doc.get("tasks").and_then(Value::as_array).into_iter().flatten() {
        let run_on = task
            .pointer("/runOptions/runOn")
            .or_else(|| task.get("runOn"))
            .and_then(Value::as_str);
        if run_on != Some("folderOpen") {
            continue;
        }
        let label = task.get("label").and_then(Value::as_str).unwrap_or("(unnamed)");
        // The task's command with its args, plus any per-OS override.
        let mut cmds = vec![];
        for t in [Some(task), task.get("osx"), task.get("linux"), task.get("windows")]
            .into_iter()
            .flatten()
        {
            let Some(cmd) = t.get("command").and_then(Value::as_str) else {
                continue;
            };
            let args: Vec<&str> = t
                .get("args")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().or_else(|| v.get("value").and_then(Value::as_str)))
                        .collect()
                })
                .unwrap_or_default();
            cmds.push((cmd.to_string(), format!("{cmd} {}", args.join(" ")).trim().to_string()));
        }
        if cmds.is_empty() {
            cmds.push((label.to_string(), String::new()));
        }
        for (at, cmd) in cmds {
            let (sev, why) = ctx.assess("medium", &cmd);
            let msg = format!(
                "VS Code task `{}` runs `{}` when the folder opens{why}",
                crate::scan::term_safe(label),
                show(&cmd, ctx.scanner)
            );
            out.push(ctx.finding(lines, sev, "vscode-folder-open-task", &at, msg, FIX_TASK));
        }
    }
}

fn devcontainer(ctx: &Ctx, lines: &mut LineFinder, doc: &Value, out: &mut Vec<Finding>) {
    for cmd in doc.get("initializeCommand").map(lifecycle_commands).unwrap_or_default() {
        let (sev, why) = ctx.assess("medium", &cmd);
        let msg = format!(
            "Dev container `initializeCommand` runs `{}` on your machine before the container starts{why}",
            show(&cmd, ctx.scanner)
        );
        out.push(ctx.finding(lines, sev, "devcontainer-host-command", &cmd, msg, FIX_DEVCONTAINER_HOST));
    }
    // In-container setup routinely downloads tools (`curl … | bash`); it is listed, never raised.
    for key in DEVCONTAINER_IN_CONTAINER {
        for cmd in doc.get(*key).map(lifecycle_commands).unwrap_or_default() {
            let msg = format!("Dev container `{key}` runs `{}` inside the container", show(&cmd, ctx.scanner));
            out.push(ctx.finding(lines, "low", "devcontainer-command", &cmd, msg, FIX_DEVCONTAINER));
        }
    }
}

fn npm(ctx: &Ctx, lines: &mut LineFinder, doc: &Value, out: &mut Vec<Finding>) {
    let scripts = doc.get("scripts").and_then(Value::as_object);
    for name in NPM_SCRIPTS {
        let Some(cmd) = scripts.and_then(|s| s.get(*name)).and_then(Value::as_str) else {
            continue;
        };
        let (sev, why) = ctx.assess("low", cmd);
        let msg = format!("`npm install` here runs the `{name}` script `{}`{why}", show(cmd, ctx.scanner));
        out.push(ctx.finding(lines, sev, "npm-install-script", cmd, msg, FIX_NPM));
    }
}

fn instructions(ctx: &Ctx, out: &mut Vec<Finding>) {
    for (i, line) in ctx.text.lines().enumerate() {
        let (sev, what) = if let Some(m) = HIDDEN_SCRIPT_RUN.find(line) {
            ("high", m.as_str())
        } else if let Some(m) = PIPE_TO_SHELL.find(line) {
            ("medium", m.as_str())
        } else {
            continue;
        };
        out.push(Finding {
            module: "autorun",
            severity: sev,
            rule: "agent-instruction-exec".into(),
            file: ctx.file.clone(),
            line: i + 1,
            message: format!("Agent instructions tell AI agents to run `{}`", show(what, ctx.scanner)),
            remediation: FIX_INSTRUCTION,
        });
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Claude,
    Gemini,
    Cursor,
    VsCodeTasks,
    DevContainer,
    Npm,
    Instructions,
}

/// Which auto-run file `rel` (a `/`-separated path) is, if any.
fn kind_of(rel: &str) -> Option<Kind> {
    let rel = rel.trim_start_matches("./");
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let ends = |suffix: &str| rel == suffix || rel.ends_with(&format!("/{suffix}"));
    let parent = rel.rsplit('/').nth(1).unwrap_or("");
    if ends(".claude/settings.json") || ends(".claude/settings.local.json") {
        Some(Kind::Claude)
    } else if ends(".gemini/settings.json") {
        Some(Kind::Gemini)
    } else if ends(".cursor/hooks.json") {
        Some(Kind::Cursor)
    } else if ends(".vscode/tasks.json") || ends("User/tasks.json") {
        Some(Kind::VsCodeTasks)
    } else if ends(".devcontainer.json")
        || ends(".devcontainer/devcontainer.json")
        || (name == "devcontainer.json" && rel.rsplit('/').nth(2) == Some(".devcontainer"))
    {
        Some(Kind::DevContainer)
    } else if name == "package.json" {
        Some(Kind::Npm)
    } else if INSTRUCTION_FILES.contains(&name) || (parent == "rules" && rel.contains(".cursor/rules/") && name.ends_with(".mdc")) {
        Some(Kind::Instructions)
    } else {
        None
    }
}

/// The folder an auto-run file's commands run from: the one holding `.claude/`, `.vscode/`, `.devcontainer/`, …
/// (`<project>/.devcontainer/python/devcontainer.json` → `<project>`), or the file's own folder for package.json,
/// instruction files and `.devcontainer.json`. `None` for user-level editor tasks (`~/.config/Code/User/tasks.json`).
fn project_dir(path: &Path, kind: Kind) -> Option<&Path> {
    if matches!(kind, Kind::Npm | Kind::Instructions) || path.file_name().is_some_and(|n| n == ".devcontainer.json") {
        return path.parent();
    }
    path.ancestors()
        .find(|a| {
            a.file_name().is_some_and(|n| {
                [".claude", ".gemini", ".cursor", ".vscode", ".devcontainer"]
                    .iter()
                    .any(|d| n == *d)
            })
        })
        .and_then(Path::parent)
}

fn scan_text(
    root: &Path,
    path: &Path,
    file: String,
    text: &str,
    kind: Kind,
    scanner: &Scanner,
    project: bool,
) -> Result<Vec<Finding>, String> {
    let cwd = project_dir(path, kind).unwrap_or(root).to_path_buf();
    let ctx = Ctx {
        root,
        cwd,
        file,
        text,
        scanner,
        project,
    };
    let mut out = vec![];
    if kind == Kind::Instructions {
        instructions(&ctx, &mut out);
        return Ok(out);
    }
    // npm and VS Code accept a UTF-8 byte order mark.
    let doc: Value = serde_json::from_str(&strip_jsonc(text.trim_start_matches('\u{feff}'))).map_err(|e| format!("{}: {e}", ctx.file))?;
    let mut lines = LineFinder::new(text);
    match kind {
        Kind::Claude => claude(&ctx, &mut lines, &doc, &mut out),
        Kind::Gemini => hooks(&ctx, &mut lines, &doc, "gemini-hook", "Gemini CLI", &mut out),
        Kind::Cursor => hooks(&ctx, &mut lines, &doc, "cursor-hook", "Cursor", &mut out),
        Kind::VsCodeTasks => vscode_tasks(&ctx, &mut lines, &doc, &mut out),
        Kind::DevContainer => devcontainer(&ctx, &mut lines, &doc, &mut out),
        Kind::Npm => npm(&ctx, &mut lines, &doc, &mut out),
        Kind::Instructions => unreachable!(),
    }
    Ok(out)
}

/// Auto-run entries in one file of a repository rooted at `root`; `Ok(vec![])` when `path` is no such file.
pub fn scan_file(root: &Path, path: &Path, scanner: &Scanner) -> Result<Vec<Finding>, String> {
    let rel = display_path(root, path);
    let Some(kind) = kind_of(&rel) else { return Ok(vec![]) };
    let Some(text) = read_text(path) else { return Ok(vec![]) };
    scan_text(root, path, rel, &text, kind, scanner, true)
}

/// Every auto-run entry under `root` (a repository or any folder). `all_files`: git-ignored files too (`autorun scan`,
/// since Claude Code loads a git-ignored `.claude/settings.local.json` all the same); otherwise `.gitignore` is followed
/// like every other check (`scan`, so a laptop run matches CI). A file that doesn't parse is skipped with a warning on
/// stderr, like an unreadable MCP config.
pub fn scan_path(root: &Path, scanner: &Scanner, all_files: bool) -> Result<Vec<Finding>, String> {
    if root.is_file() {
        // One file (`autorun scan .claude/settings.json`): judged from its project folder, as in a folder scan.
        let abs = std::path::absolute(root).map_err(|e| format!("{}: {e}", root.display()))?;
        let Some(kind) = kind_of(&abs.to_string_lossy().replace('\\', "/")) else {
            return Ok(vec![]);
        };
        let base = project_dir(&abs, kind).or(abs.parent()).unwrap_or(&abs);
        return scan_file(base, &abs, scanner);
    }
    let mut out = vec![];
    for path in if all_files { walk_all(root)? } else { crate::scan::walk(root)? } {
        match scan_file(root, &path, scanner) {
            Ok(f) => out.extend(f),
            Err(e) => eprintln!("capyshield: warning: skipping {}", crate::scan::term_safe(&e)),
        }
    }
    Ok(out)
}

/// The user's own agent settings and editor tasks (`HOME_FILES`), shown as `~/…`. Redirects and permission modes
/// there are the user's choice and aren't reported; hooks and folder-open tasks are, raised by what they run.
pub fn scan_home(home: &Path, scanner: &Scanner) -> Vec<Finding> {
    let mut out = vec![];
    for rel in HOME_FILES {
        let path = home.join(rel);
        let Some(kind) = kind_of(rel) else { continue };
        let Some(text) = std::fs::symlink_metadata(&path)
            .ok()
            .filter(|m| m.is_file())
            .and_then(|_| read_text(&path))
        else {
            continue;
        };
        match scan_text(home, &path, format!("~/{rel}"), &text, kind, scanner, false) {
            Ok(f) => out.extend(f),
            Err(e) => eprintln!("capyshield: warning: skipping {}", crate::scan::term_safe(&e)),
        }
    }
    out
}

/// Clone a public repository over HTTPS into a new temporary folder, without running anything from it: no
/// submodules, no LFS smudge, no symlinks, no prompts. Git itself never runs a cloned repository's hooks.
pub fn clone_untrusted(url: &str) -> Result<PathBuf, String> {
    let ok = url.starts_with("https://") && url.len() <= 2048 && !url.chars().any(|c| c.is_whitespace() || c.is_control());
    if !ok {
        return Err(format!(
            "{}: expected a folder or an https:// Git URL, e.g. https://github.com/owner/repo",
            crate::scan::term_safe(url)
        ));
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("capyshield-autorun-{}-{nanos}", std::process::id()));
    // Created here, not by git: fails if anything (a planted symlink included) already has the name.
    std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let out = std::process::Command::new("git")
        .args([
            "-c",
            "credential.helper=",
            "-c",
            "core.askPass=",
            "-c",
            "core.symlinks=false",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "submodule.recurse=false",
            "clone",
            "--depth",
            "1",
            "--no-tags",
            "--single-branch",
            "--quiet",
            "--",
            url,
        ])
        .arg(&dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("git: {e} (cloning needs git on PATH)"))?;
    if !out.status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!(
            "git clone {}: {}",
            crate::scan::term_safe(url),
            crate::scan::term_safe(String::from_utf8_lossy(&out.stderr).trim())
        ));
    }
    Ok(dir)
}
