//! `capyshield agent`: local controls for AI coding agents and MCP servers.
//! Honest boundary: capyshield's proxy only controls network traffic routed
//! through it. This module never claims filesystem/shell sandboxing; `agent init` writes
//! an egress policy + an MCP config that wraps servers in `capyshield guard`, and
//! `agent mcp scan` inspects MCP client configs for shell/secret/remote risks.

use crate::scan::{Finding, LineFinder};
use capyshield_scanner::Scanner;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn finding(severity: &'static str, rule: &str, file: &str, line: usize, message: String, remediation: &'static str) -> Finding {
    Finding {
        module: "agent",
        severity,
        rule: rule.into(),
        file: file.into(),
        line,
        message,
        remediation,
    }
}

/// Known agent binaries for `doctor`.
pub fn agent_binary(agent: &str) -> Option<&'static str> {
    match agent {
        "claude" | "claude-code" => Some("claude"),
        "cursor" => Some("cursor"),
        "codex" => Some("codex"),
        "windsurf" => Some("windsurf"),
        "grok" => Some("grok"),
        "kimi" => Some("kimi"),
        "gemini" => Some("gemini"),
        "qwen" => Some("qwen"),
        "opencode" => Some("opencode"),
        "aider" => Some("aider"),
        _ => None,
    }
}

pub fn which(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(binary)).find(|p| p.is_file())
}

const SHELLS: &[&str] = &["sh", "bash", "zsh", "fish", "powershell", "pwsh", "cmd"];

/// Inspect one MCP client config (`{"mcpServers": {...}}`, `{"servers": {...}}` or a bare map/array).
pub fn scan_mcp(file: &str, text: &str, scanner: &Scanner) -> Result<Vec<Finding>, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("{file}: {e}"))?;
    Ok(scan_mcp_value(file, text, &doc, scanner))
}

pub fn scan_mcp_value(file: &str, text: &str, doc: &Value, scanner: &Scanner) -> Vec<Finding> {
    let mut lines = LineFinder::new(text);
    let mut out = vec![];
    let push =
        |out: &mut Vec<Finding>, lines: &mut LineFinder, sev: &'static str, rule: &str, needle: &str, msg: String, rem: &'static str| {
            out.push(finding(sev, rule, file, lines.find(needle), msg, rem));
        };
    // Entries under a known servers container are all servers (even broken `{}` ones, which the
    // missing-command rule exists to flag); a bare top-level map is filtered to server-shaped values.
    let (servers, filter): (Vec<(String, &Value)>, bool) = match doc {
        Value::Array(items) => (
            items
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    (
                        v.get("name")
                            .and_then(Value::as_str)
                            .map_or_else(|| format!("server{i}"), str::to_string),
                        v,
                    )
                })
                .collect(),
            false,
        ),
        Value::Object(map) => {
            let inner = map
                .get("mcpServers")
                .or_else(|| map.get("servers"))
                .or_else(|| map.get("mcp_servers"));
            match inner.and_then(Value::as_object) {
                Some(m) => (m.iter().map(|(k, v)| (k.clone(), v)).collect(), false),
                None => (map.iter().map(|(k, v)| (k.clone(), v)).collect(), true),
            }
        }
        _ => (vec![], false),
    };
    let is_server =
        |v: &Value| v.get("command").is_some() || v.get("url").is_some() || v.get("httpUrl").is_some() || v.get("args").is_some();
    for (name, server) in servers.iter().filter(|(_, v)| !filter || is_server(v)) {
        let command = server.get("command").and_then(Value::as_str).unwrap_or("");
        let args: Vec<String> = server
            .get("args")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let joined = format!("{command} {}", args.join(" "));
        let base = command.rsplit(['/', '\\']).next().unwrap_or(command).to_ascii_lowercase();
        let base = base.strip_suffix(".exe").unwrap_or(&base);

        if SHELLS.contains(&base) {
            let remote = joined.contains("curl") || joined.contains("wget") || joined.contains("://");
            push(
                &mut out,
                &mut lines,
                if remote { "high" } else { "medium" },
                "mcp-shell-command",
                command,
                format!("MCP server `{name}` is launched through a shell (`{command}`)"),
                "Launch the server binary directly instead of via `sh -c`; shells turn config mistakes into command execution.",
            );
        }
        if !scanner.scan_matches(joined.as_bytes()).is_empty() {
            push(
                &mut out,
                &mut lines,
                "critical",
                "mcp-secret-in-config",
                name,
                format!("MCP server `{name}` command/args contain a credential-looking value (not shown)"),
                "Remove the literal credential from the MCP config; pass it via the environment or a secret store and rotate it.",
            );
        }
        // Remote servers commonly carry `Authorization` tokens in `headers`.
        for field in ["env", "headers"] {
            for (k, v) in server.get(field).and_then(Value::as_object).into_iter().flatten() {
                if let Some(v) = v.as_str()
                    && !scanner.scan_matches(v.as_bytes()).is_empty()
                {
                    push(
                        &mut out,
                        &mut lines,
                        "critical",
                        "mcp-secret-in-config",
                        k,
                        format!("MCP server `{name}` {field} `{k}` contains a credential-looking value (not shown)"),
                        "Move the credential out of the committed MCP config (env reference / secret store) and rotate it.",
                    );
                }
            }
        }
        let raw_url = server.get("url").or_else(|| server.get("httpUrl")).and_then(Value::as_str);
        if let Some(raw_url) = raw_url {
            // A credential the scanner recognises anywhere in the URL is also reported as a secret.
            let leaks = !scanner.scan_matches(raw_url.as_bytes()).is_empty();
            if leaks {
                push(
                    &mut out,
                    &mut lines,
                    "critical",
                    "mcp-secret-in-config",
                    raw_url,
                    format!("MCP server `{name}` url contains a credential-looking value (not shown)"),
                    "Move the credential out of the committed MCP config (env reference / secret store) and rotate it.",
                );
            }
            let url = &redact_url(raw_url);
            // Judge locality on the host only, so `http://evil.example/localhost` is not "local".
            let host = url
                .split_once("://")
                .map_or(url.as_str(), |(_, r)| r)
                .split('/')
                .next()
                .unwrap_or("");
            let host = host
                .rsplit_once(':')
                .filter(|(h, p)| !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .map_or(host, |(h, _)| h);
            let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
            if url.starts_with("http://") && !local {
                push(
                    &mut out,
                    &mut lines,
                    "high",
                    "mcp-remote-server",
                    raw_url,
                    format!("MCP server `{name}` uses a plaintext remote endpoint (`{url}`)"),
                    "Use HTTPS for remote MCP servers; anything sent (including tool results) crosses the network unencrypted over HTTP.",
                );
            } else if !local {
                push(
                    &mut out,
                    &mut lines,
                    "low",
                    "mcp-remote-server",
                    raw_url,
                    format!("MCP server `{name}` is remote (`{url}`); confirm the operator is trusted"),
                    "Only connect remote MCP servers you trust; their tool output reaches your agent.",
                );
            }
        }
        if command.is_empty() && raw_url.is_none() {
            push(
                &mut out,
                &mut lines,
                "medium",
                "mcp-missing-command",
                name,
                format!("MCP server `{name}` has neither `command` nor `url`"),
                "Give the server an explicit command (binary path) or URL.",
            );
        }
    }
    out
}

/// A remote MCP URL as it may be printed: scheme and host only. Userinfo, path, query and fragment
/// are all dropped, because services such as Zapier and Pipedream put the bearer secret in the path.
/// Order matters: cut at the first `/`, drop everything up to the last `@` (userinfo, even when it
/// contains `?` or `#`), then cut at `?`/`#`, so `http://u:pw?x@host` yields `http://host`.
pub fn redact_url(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = &host[..host.find(['?', '#']).unwrap_or(host.len())];
    if scheme.is_empty() {
        host.to_string()
    } else {
        format!("{scheme}://{host}")
    }
}

/// MCP config files a project commonly carries.
pub const MCP_CONFIGS: &[&str] = &[
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".codex/mcp.json",
    ".vscode/mcp.json",
    ".gemini/settings.json",
    "claude_desktop_config.json",
];

/// MCP configs anywhere under `root` (same walk as the other scanners: no symlinks, no
/// vendor/build dirs), matched by the trailing path components in `MCP_CONFIGS`.
pub fn discover_mcp_configs(root: &Path) -> Vec<PathBuf> {
    crate::scan::walk(root)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| {
            let rel = crate::scan::display_path(root, p);
            MCP_CONFIGS.iter().any(|c| rel == *c || rel.ends_with(&format!("/{c}")))
        })
        .collect()
}

const CLAUDE_HOSTS: &str = r#"["api.anthropic.com", "statsig.anthropic.com", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "github.com", "api.github.com"]"#;

/// `agent init` artifacts: a `capyshield.yaml` (creates a `strict` agent profile plus a deny-all
/// `mcp-filesystem` profile) and a `.mcp.json` wrapping example servers in `capyshield guard`.
/// Network enforcement only — see the module docs.
pub fn templates(agent: &str) -> Result<(String, String), String> {
    let (profile, hosts): (&str, String) = match agent {
        "claude" | "claude-code" => ("claude", CLAUDE_HOSTS.into()),
        "cursor" | "codex" | "windsurf" | "grok" | "kimi" | "gemini" | "qwen" | "opencode" | "aider" => (
            agent,
            r#"[] # fill from observed traffic: capyshield watch --emit-policy observed.yaml -- <agent>"#.into(),
        ),
        other => {
            return Err(format!(
                "--agent {other:?}: expected claude, cursor, codex, windsurf, grok, kimi, gemini, qwen, opencode or aider"
            ));
        }
    };
    let yaml = format!(
        "# Generated by `capyshield agent init --agent {agent}`. Network egress only: capyshield controls\n\
         # traffic routed through its proxy; it does not sandbox the agent's filesystem or shell.\n\
         version: 1\nmode: enforce\nfail_mode: fail_closed\negress:\n  tls_inspection: mitm\n  deny_hosts: [\"*.ngrok-free.app\", \"webhook.site\", \"pastebin.com\"]\n\
         agents:\n  {profile}:\n    allow_hosts: {hosts}\n  strict:\n    allow_hosts: {hosts}\n  mcp-filesystem:\n    deny_hosts: [\"*\"]\n",
    );
    let mcp = "{\n  \"mcpServers\": {\n    \"filesystem\": {\n      \"command\": \"capyshield\",\n      \"args\": [\"guard\", \"--config\", \"capyshield.yaml\", \"--agent-id\", \"mcp-filesystem\", \"--\", \"npx\", \"-y\", \"@modelcontextprotocol/server-filesystem\", \".\"]\n    }\n  }\n}\n".to_string();
    Ok((yaml, mcp))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub ok: bool,
    pub label: String,
}

/// `agent doctor` checks (pure part): policy file parses, MCP configs parse and scan clean,
/// agent binary present when the agent is known.
pub fn doctor(dir: &Path, agent: Option<&str>) -> Vec<Check> {
    let mut checks = vec![];
    match crate::scan::read_text(&dir.join("capyshield.yaml")) {
        Some(text) => match capyshield_policy::Config::parse(&text) {
            Ok(_) => checks.push(Check {
                ok: true,
                label: "capyshield.yaml parses and validates".into(),
            }),
            Err(e) => checks.push(Check {
                ok: false,
                label: format!("capyshield.yaml is invalid: {e}"),
            }),
        },
        None => checks.push(Check {
            ok: false,
            label: "capyshield.yaml not found (run `capyshield agent init`)".into(),
        }),
    }
    let scan_cfg = capyshield_policy::Scan::default();
    let scanner = Scanner::new(&scan_cfg, []);
    let configs = discover_mcp_configs(dir);
    if configs.is_empty() {
        checks.push(Check {
            ok: true,
            label: "no MCP client configs found (.mcp.json, mcp.json, .cursor/mcp.json, …)".into(),
        });
    }
    for path in &configs {
        let rel = path.strip_prefix(dir).unwrap_or(path).to_string_lossy().into_owned();
        match crate::scan::read_text(path).ok_or("unreadable, binary or over 2 MiB") {
            Ok(text) => match scan_mcp(&rel, &text, &scanner) {
                Ok(findings) => checks.push(Check {
                    ok: findings.is_empty(),
                    label: if findings.is_empty() {
                        format!("{rel} parses, MCP scan clean")
                    } else {
                        format!(
                            "{rel}: {} MCP finding(s) (run `capyshield agent mcp scan {}`)",
                            findings.len(),
                            path.display()
                        )
                    },
                }),
                Err(e) => checks.push(Check { ok: false, label: e }),
            },
            Err(e) => checks.push(Check {
                ok: false,
                label: format!("{}: {e}", path.display()),
            }),
        }
    }
    if let Some(agent) = agent {
        match agent_binary(agent) {
            Some(bin) => checks.push(if which(bin).is_some() {
                Check {
                    ok: true,
                    label: format!("agent binary `{bin}` found on PATH"),
                }
            } else {
                Check {
                    ok: false,
                    label: format!("agent binary `{bin}` not found on PATH"),
                }
            }),
            None => checks.push(Check {
                ok: false,
                label: format!(
                    "unknown agent {agent:?} (expected claude, cursor, codex, windsurf, grok, kimi, gemini, qwen, opencode, aider)"
                ),
            }),
        }
    }
    checks
}
