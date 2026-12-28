use capyshield::{blocked_report, parse_target, policy_from_events};
use capyshield_policy::{Config, FailMode, Mode, TlsInspection};
use capyshield_proxy::{Action, Ca, Event, Guard};
use capyshield_scanner::Scanner;
use clap::{Parser, Subcommand};
use colored::Colorize;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const EXIT_ERROR: u8 = 1;
const EXIT_EGRESS_VIOLATION: u8 = 2;
const EXIT_VULNERABLE: u8 = 3;
const EXIT_ACTIONS_FINDING: u8 = 4;
const EXIT_PQ: u8 = 5;
const EXIT_SECRETS: u8 = 6;
const EXIT_CONTAINER: u8 = 7;
const EXIT_K8S: u8 = 8;
const EXIT_REPORT: u8 = 9;
const EXIT_AGENT: u8 = 10;
const EXIT_AUTORUN: u8 = 11;

#[derive(Parser)]
#[command(
    name = "capyshield",
    version,
    about = "One security layer for your code, dependencies, infrastructure and AI agents: egress guard, secret scanning, OpenVEX reachability, auto-run detection, and CI, container, Kubernetes and MCP audits"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// `--sync` options shared by every offline scanner (CLI 0.4.1+).
#[derive(clap::Args, Clone)]
struct SyncOpts {
    /// Send the findings you see (counts, rules, hashed file names) to CapyShield Cloud (needs CAPYSHIELD_TOKEN)
    #[arg(long)]
    sync: bool,
    /// Print the exact sync payload on stderr instead of sending it
    #[arg(long)]
    dry_run: bool,
    /// Send real relative file paths instead of file-<hash> names (ignored when vex.redact_paths is set)
    #[arg(long)]
    send_paths: bool,
    /// Cloud project name; overrides the identity from your `origin` remote [default: shown as the folder name, identified by the git remote]
    #[arg(long)]
    project: Option<String>,
    /// Label the run `ci` or `local` [default: detected from the environment]
    #[arg(long, value_parser = ["ci", "local"])]
    environment: Option<String>,
    /// Branch or tag to record [default: from the CI provider or git]
    #[arg(long = "ref")]
    git_ref: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Zero-config egress audit: run a command and list every outbound destination
    Watch {
        /// Optional capyshield.yaml (mode is always forced to audit)
        #[arg(long)]
        config: Option<PathBuf>,
        /// TLS handling: sni (no decryption) or mitm (inspect HTTPS payloads with an ephemeral/local CA)
        #[arg(long)]
        tls: Option<String>,
        /// Write all connection events as JSON
        #[arg(long)]
        report: Option<PathBuf>,
        /// Write an enforce-mode capyshield.yaml whose allow_hosts are the hosts this run reached
        #[arg(long)]
        emit_policy: Option<PathBuf>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// List the host presets usable in egress.allow_presets
    Presets,
    /// Enforce capyshield.yaml egress policy on a command (exit 2 on blocked egress)
    Guard {
        /// Policy file (default: ./capyshield.yaml if present)
        #[arg(long)]
        config: Option<PathBuf>,
        /// audit | enforce | enforce_fail_open | enforce_fail_closed
        #[arg(long)]
        mode: Option<String>,
        /// fail_open | fail_closed
        #[arg(long)]
        fail_mode: Option<String>,
        /// sni | mitm
        #[arg(long)]
        tls: Option<String>,
        /// Agent identity for per-agent rules (the X-Agent-ID header wins when present)
        #[arg(long)]
        agent_id: Option<String>,
        /// Write all connection events as JSON
        #[arg(long)]
        report: Option<PathBuf>,
        /// Pull the team egress policy from and report blocked hosts to CapyShield Cloud (needs CAPYSHIELD_TOKEN)
        #[arg(long)]
        sync: bool,
        /// Cloud project name; overrides the identity from your `origin` remote [default: shown as the folder name, identified by the git remote]
        #[arg(long)]
        project: Option<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Triage Trivy, Grype or OSV-Scanner reports with local reachability and emit OpenVEX JSON
    Vex {
        /// trivy | grype | osv (auto-detected when omitted; applies to every --input)
        #[arg(long)]
        scanner: Option<String>,
        /// Scanner JSON report; repeat to merge several scanners' reports (one finding per vulnerability and package).
        /// Without it, the repository's lockfiles are looked up in CapyShield's OSV mirror (needs CAPYSHIELD_TOKEN;
        /// only package names and versions are sent)
        #[arg(long)]
        input: Vec<PathBuf>,
        /// Repository root to analyze
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// OpenVEX output file (stdout when omitted)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Also write a Markdown summary
        #[arg(long)]
        summary: Option<PathBuf>,
        /// Exit 3 when an affected finding has one of these severities, e.g. high,critical
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
        /// Replace file paths with sha256 hashes in reports and sync payloads
        #[arg(long)]
        redact_paths: bool,
        /// Pull team VEX rules from and push results to CapyShield Cloud (needs CAPYSHIELD_TOKEN)
        #[arg(long)]
        sync: bool,
        /// Print the exact sync payload instead of sending it
        #[arg(long)]
        dry_run: bool,
        /// Cloud project name; overrides the identity from your `origin` remote [default: shown as the folder name, identified by the git remote]
        #[arg(long)]
        project: Option<String>,
        /// Policy file (default: <repo>/capyshield.yaml if present)
        #[arg(long)]
        config: Option<PathBuf>,
        /// OpenVEX author
        #[arg(long, default_value = "capyshield")]
        author: String,
        /// Team VEX rules from a file (the GET /v1/vex/rules format) instead of pulling them with --sync; for a
        /// scanner that has the rules but no token (CapyShield's GitHub App)
        #[arg(long)]
        team_rules: Option<PathBuf>,
    },
    /// Audit .github/workflows for unpinned actions, token exposure and script injection (offline)
    Actions {
        /// Repository root
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Exit 4 when a finding is at or above this severity: critical, high or medium
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
        /// Print findings as JSON on stdout
        #[arg(long)]
        json: bool,
    },
    /// Post-quantum readiness: run a command (or probe hosts) and report which TLS connections use post-quantum key
    /// exchange (exit 5 with --fail-on)
    Pq {
        /// Optional capyshield.yaml (mode is always forced to audit)
        #[arg(long)]
        config: Option<PathBuf>,
        /// TLS handling for the wrapped command: sni (no decryption) or mitm
        #[arg(long)]
        tls: Option<String>,
        /// Write per-host results and all connection events as JSON
        #[arg(long)]
        report: Option<PathBuf>,
        /// Also write a Markdown summary
        #[arg(long)]
        summary: Option<PathBuf>,
        /// Write a CycloneDX 1.6 CBOM (cryptography bill of materials)
        #[arg(long)]
        cbom: Option<PathBuf>,
        /// Exit 5 when a host is in one of these categories, e.g. client,legacy (client, server, legacy, classical, unknown)
        #[arg(long)]
        fail_on: Option<String>,
        /// Send per-host results to CapyShield Cloud (needs CAPYSHIELD_TOKEN)
        #[arg(long)]
        sync: bool,
        /// Cloud project name; overrides the identity from your `origin` remote [default: shown as the folder name, identified by the git remote]
        #[arg(long)]
        project: Option<String>,
        /// Hosts to probe instead of running a command: host or host:port (default port 443)
        targets: Vec<String>,
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Scan a whole folder at once: secrets, Actions, containers, Kubernetes, MCP configs, auto-run files and lockfiles
    #[command(after_help = "Runs the same checks as `report generate`. Examples:\n  \
                            capyshield scan .\n  \
                            capyshield scan my-app/\n  \
                            capyshield scan my-app/ --fail-on critical\n  \
                            capyshield scan my-app/ --format sarif -o capyshield.sarif")]
    Scan {
        /// Folder to scan [default: current directory]
        #[arg(default_value = ".", hide_default_value = true)]
        path: PathBuf,
        /// Output format
        #[arg(long, default_value = "terminal", value_parser = ["terminal", "json", "sarif"])]
        format: String,
        /// Write to this file instead of stdout
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Exit 9 if any finding is at or above this severity: critical | high | medium | low [default: high]
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
        /// Also scan files Git ignores, e.g. a Docker build context (inside a Git repository, .gitignore is followed by default)
        #[arg(long)]
        include_ignored: bool,
        #[command(flatten)]
        sync: SyncOpts,
    },
    /// Scan files, staged changes or Git history for leaked secrets (matched values are never printed)
    Secrets {
        #[command(subcommand)]
        secrets: SecretsCmd,
    },
    /// Generate a CycloneDX or SPDX SBOM from lockfiles in a directory (offline)
    Sbom {
        #[command(subcommand)]
        sbom: SbomCmd,
    },
    /// Audit Dockerfiles and docker-compose files (or inspect a local image with --image)
    Container {
        #[command(subcommand)]
        container: ContainerCmd,
    },
    /// Audit Kubernetes YAML manifests (offline; no cluster contact)
    K8s {
        #[command(subcommand)]
        k8s: K8sCmd,
    },
    /// Local security controls for AI coding agents and MCP servers (egress enforcement only)
    Agent {
        #[command(subcommand)]
        agent: AgentCmd,
    },
    /// Find what runs code when a repository is opened, cloned or installed: agent hooks, folder-open tasks,
    /// dev container commands, install scripts (offline; nothing is executed)
    Autorun {
        #[command(subcommand)]
        autorun: AutorunCmd,
    },
    /// Write one offline report (terminal, JSON, HTML or SARIF) covering every scanner module
    Report {
        #[command(subcommand)]
        report: ReportCmd,
    },
    /// Write a capyshield.yaml template and a local root CA (~/.capyshield)
    Init {
        /// Overwrite an existing capyshield.yaml
        #[arg(long)]
        force: bool,
        /// Skip creating the local root CA
        #[arg(long)]
        no_ca: bool,
        /// Also install a pre-commit Git hook running `capyshield secrets scan --staged`
        #[arg(long)]
        git_hook: bool,
    },
}

#[derive(Subcommand)]
enum SecretsCmd {
    /// Scan a file or directory, staged changes, or Git history
    Scan {
        /// File or directory to scan
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Scan staged (index) contents instead of the working tree
        #[arg(long)]
        staged: bool,
        /// Scan lines added anywhere in Git history (findings are marked "historical")
        #[arg(long)]
        history: bool,
        /// Output format
        #[arg(long, default_value = "terminal", value_parser = ["terminal", "json", "sarif"])]
        format: String,
        /// Exit 6 if any finding is at or above this severity: critical | high | medium | low [default: high]
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
        /// Custom pattern NAME=REGEX (repeatable)
        #[arg(long = "pattern")]
        patterns: Vec<String>,
        /// Exclude path glob (repeatable), e.g. 'fixtures/**'
        #[arg(long)]
        exclude: Vec<String>,
        /// Allowlist file, one entry per line: a path glob, `rule:<id>` or `fingerprint:sha256:<hex>`
        #[arg(long)]
        allowlist: Option<PathBuf>,
        /// Suppress findings already recorded in this baseline JSON file
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Record current findings (before allowlist/baseline filtering) as a baseline JSON file
        #[arg(long)]
        write_baseline: Option<PathBuf>,
        /// Also scan files Git ignores, e.g. a Docker build context (inside a Git repository, .gitignore is followed by default)
        #[arg(long)]
        include_ignored: bool,
        #[command(flatten)]
        sync: SyncOpts,
    },
}

#[derive(Subcommand)]
enum SbomCmd {
    /// Generate an SBOM from lockfiles in a directory
    Generate {
        /// Directory holding the lockfile(s): Cargo.lock, package-lock.json, poetry.lock, requirements.txt, go.mod
        #[arg(default_value = ".")]
        path: PathBuf,
        /// SBOM format
        #[arg(long, default_value = "cyclonedx", value_parser = ["cyclonedx", "spdx"])]
        format: String,
        /// Write to this file instead of stdout
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[command(flatten)]
        sync: SyncOpts,
    },
}

#[derive(Subcommand)]
enum ContainerCmd {
    /// Audit Dockerfiles/compose in a directory, or a local image with --image
    Scan {
        /// File or directory to scan
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Inspect an already-pulled local Docker image instead of scanning files
        #[arg(long)]
        image: Option<String>,
        /// Output format
        #[arg(long, default_value = "terminal", value_parser = ["terminal", "json", "sarif"])]
        format: String,
        /// Exit 7 if any finding is at or above this severity: critical | high | medium | low [default: high]
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
        /// Also scan files Git ignores, e.g. a Docker build context (inside a Git repository, .gitignore is followed by default)
        #[arg(long)]
        include_ignored: bool,
        #[command(flatten)]
        sync: SyncOpts,
    },
}

#[derive(Subcommand)]
enum K8sCmd {
    /// Audit Kubernetes YAML manifests (offline)
    Scan {
        /// File or directory of manifests
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Output format
        #[arg(long, default_value = "terminal", value_parser = ["terminal", "json", "sarif"])]
        format: String,
        /// Exit 8 if any finding is at or above this severity: critical | high | medium | low [default: high]
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
        /// Also scan files Git ignores, e.g. a Docker build context (inside a Git repository, .gitignore is followed by default)
        #[arg(long)]
        include_ignored: bool,
        #[command(flatten)]
        sync: SyncOpts,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Write a capyshield.yaml agent egress policy and a wrapped .mcp.json (network enforcement only)
    Init {
        /// claude | cursor | codex | windsurf | grok | kimi | gemini | qwen | opencode | aider (claude-code is accepted as an alias for claude)
        #[arg(long, default_value = "claude")]
        agent: String,
        /// Directory to write into
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Overwrite existing files
        #[arg(long)]
        force: bool,
    },
    /// Check capyshield.yaml, MCP configs and the agent binary (exit 1 on any failed check)
    Doctor {
        /// Agent to check for on PATH: claude | cursor | codex | windsurf | grok | kimi | gemini | qwen | opencode | aider
        #[arg(long)]
        agent: Option<String>,
        /// Project directory
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
    /// Validate agent-related configuration
    Policy {
        #[command(subcommand)]
        policy: PolicyCmd,
    },
    /// Inspect MCP server configurations
    Mcp {
        #[command(subcommand)]
        mcp: McpCmd,
    },
    /// Run an agent binary through the egress guard under an agent profile (network enforcement only)
    Run {
        /// Agent profile name from capyshield.yaml `agents:` (e.g. strict, claude)
        #[arg(long)]
        profile: Option<String>,
        /// Policy file (default: ./capyshield.yaml if present)
        #[arg(long)]
        config: Option<PathBuf>,
        /// TLS handling: sni (no decryption) or mitm (inspect HTTPS payloads with a local CA)
        #[arg(long)]
        tls: Option<String>,
        /// Agent command to run, after `--` (e.g. -- claude)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Validate capyshield.yaml and any MCP configs in the directory
    Validate {
        /// Project directory
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Explicit policy file instead of <dir>/capyshield.yaml
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum McpCmd {
    /// Scan an MCP config file or a directory of them
    Scan {
        /// MCP config file, or a directory holding .mcp.json, .cursor/mcp.json, ...
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Output format
        #[arg(long, default_value = "terminal", value_parser = ["terminal", "json", "sarif"])]
        format: String,
        /// Exit 10 if any finding is at or above this severity: critical | high | medium | low [default: high]
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
        #[command(flatten)]
        sync: SyncOpts,
    },
}

#[derive(Subcommand)]
enum AutorunCmd {
    /// Scan a folder, an https:// Git URL (cloned to a temporary folder, nothing run), or your own settings (--home)
    #[command(after_help = "Examples:\n  \
                            capyshield autorun scan .\n  \
                            capyshield autorun scan https://github.com/owner/repo   # before you open it\n  \
                            capyshield autorun scan --home                          # ~/.claude, ~/.cursor, ~/.gemini, VS Code user tasks")]
    Scan {
        /// Folder, file or https:// Git URL [default: current directory]
        #[arg(default_value = ".", hide_default_value = true, conflicts_with = "home")]
        target: String,
        /// Scan your user-level agent settings and editor tasks instead (results stay on this machine)
        #[arg(long)]
        home: bool,
        /// Output format
        #[arg(long, default_value = "terminal", value_parser = ["terminal", "json", "sarif"])]
        format: String,
        /// Exit 11 if any finding is at or above this severity: critical | high | medium | low [default: high]
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
        #[command(flatten)]
        sync: SyncOpts,
    },
}

#[derive(Subcommand)]
enum ReportCmd {
    /// Generate the unified report
    Generate {
        /// Folder to scan [default: current directory]
        #[arg(default_value = ".", hide_default_value = true)]
        path: PathBuf,
        /// Output format
        #[arg(long, default_value = "terminal", value_parser = ["terminal", "json", "html", "sarif"])]
        format: String,
        /// Write to this file instead of stdout
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Exit 9 if any finding is at or above this severity: critical | high | medium | low [default: high]
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
        /// Also scan files Git ignores, e.g. a Docker build context (inside a Git repository, .gitignore is followed by default)
        #[arg(long)]
        include_ignored: bool,
        #[command(flatten)]
        sync: SyncOpts,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("CAPYSHIELD_LOG").unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .init();
    let result = match Cli::parse().cmd {
        Cmd::Watch {
            config,
            tls,
            report,
            emit_policy,
            command,
        } => watch(config, tls, report, emit_policy, command).await,
        Cmd::Presets => {
            for (name, hosts) in capyshield_policy::PRESETS.iter() {
                println!("{name:<20} {}", hosts.join(", "));
            }
            Ok(0)
        }
        Cmd::Guard {
            config,
            mode,
            fail_mode,
            tls,
            agent_id,
            report,
            sync,
            project,
            command,
        } => guard(config, mode, fail_mode, tls, agent_id, report, sync, project, command).await,
        Cmd::Vex {
            scanner,
            input,
            repo,
            output,
            summary,
            fail_on,
            redact_paths,
            sync,
            dry_run,
            project,
            config,
            author,
            team_rules,
        } => {
            vex(
                scanner,
                input,
                repo,
                output,
                summary,
                fail_on,
                redact_paths,
                sync,
                dry_run,
                project,
                config,
                author,
                team_rules,
            )
            .await
        }
        Cmd::Actions { repo, fail_on, json } => actions(repo, fail_on, json),
        Cmd::Pq {
            config,
            tls,
            report,
            summary,
            cbom,
            fail_on,
            sync,
            project,
            targets,
            command,
        } => pq(config, tls, report, summary, cbom, fail_on, sync, project, targets, command).await,
        // Shares the `report generate` code path; only the format set differs (no HTML).
        Cmd::Scan {
            path,
            format,
            output,
            fail_on,
            include_ignored,
            sync,
        } => {
            capyshield::scan::set_include_ignored(include_ignored);
            report_cmd("scan", path, &format, output, fail_on, sync).await
        }
        Cmd::Secrets { secrets } => match secrets {
            SecretsCmd::Scan {
                path,
                staged,
                history,
                format,
                fail_on,
                patterns,
                exclude,
                allowlist,
                baseline,
                write_baseline,
                include_ignored,
                sync,
            } => {
                capyshield::scan::set_include_ignored(include_ignored);
                secrets_cmd(
                    path,
                    staged,
                    history,
                    &format,
                    fail_on,
                    &patterns,
                    &exclude,
                    allowlist,
                    baseline,
                    write_baseline,
                    sync,
                )
                .await
            }
        },
        Cmd::Sbom { sbom } => match sbom {
            SbomCmd::Generate {
                path,
                format,
                output,
                sync,
            } => sbom_cmd(path, &format, output, sync).await,
        },
        Cmd::Container { container } => match container {
            ContainerCmd::Scan {
                path,
                image,
                format,
                fail_on,
                include_ignored,
                sync,
            } => {
                capyshield::scan::set_include_ignored(include_ignored);
                container_cmd(path, image, &format, fail_on, sync).await
            }
        },
        Cmd::K8s { k8s } => match k8s {
            K8sCmd::Scan {
                path,
                format,
                fail_on,
                include_ignored,
                sync,
            } => {
                capyshield::scan::set_include_ignored(include_ignored);
                k8s_cmd(path, &format, fail_on, sync).await
            }
        },
        Cmd::Agent { agent } => agent_cmd(agent).await,
        Cmd::Autorun { autorun } => match autorun {
            AutorunCmd::Scan {
                target,
                home,
                format,
                fail_on,
                sync,
            } => autorun_cmd(target, home, &format, fail_on, sync).await,
        },
        Cmd::Report { report } => match report {
            ReportCmd::Generate {
                path,
                format,
                output,
                fail_on,
                include_ignored,
                sync,
            } => {
                capyshield::scan::set_include_ignored(include_ignored);
                report_cmd("report", path, &format, output, fail_on, sync).await
            }
        },
        Cmd::Init { force, no_ca, git_hook } => init(force, no_ca, git_hook),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("{} {}", "capyshield: error:".red().bold(), capyshield::scan::term_safe(&e));
            ExitCode::from(EXIT_ERROR)
        }
    }
}

/// Explicit path must load; otherwise `<dir>/capyshield.yaml` if present, else None.
fn load_config(explicit: Option<PathBuf>, dir: &Path) -> Result<Option<Config>, String> {
    match explicit {
        Some(p) => Config::load(&p).map(Some),
        None if dir.join("capyshield.yaml").exists() => Config::load(&dir.join("capyshield.yaml")).map(Some),
        None => Ok(None),
    }
}

fn parse_tls(tls: Option<String>, cfg: &mut Config) -> Result<(), String> {
    match tls.as_deref() {
        None => {}
        Some("sni") => cfg.egress.tls_inspection = TlsInspection::Sni,
        Some("mitm") => cfg.egress.tls_inspection = TlsInspection::Mitm,
        Some(x) => return Err(format!("--tls {x:?}: expected sni or mitm")),
    }
    Ok(())
}

async fn watch(
    config: Option<PathBuf>,
    tls: Option<String>,
    report: Option<PathBuf>,
    emit_policy: Option<PathBuf>,
    command: Vec<String>,
) -> Result<u8, String> {
    let mut cfg = load_config(config, Path::new("."))?.unwrap_or_default();
    cfg.mode = Mode::Audit;
    cfg.fail_mode = FailMode::FailOpen;
    parse_tls(tls, &mut cfg)?;
    run_guarded(cfg, None, report, emit_policy, None, command).await
}

#[allow(clippy::too_many_arguments)]
async fn guard(
    config: Option<PathBuf>,
    mode: Option<String>,
    fail_mode: Option<String>,
    tls: Option<String>,
    agent_id: Option<String>,
    report: Option<PathBuf>,
    sync: bool,
    project: Option<String>,
    command: Vec<String>,
) -> Result<u8, String> {
    // Without a policy file, guard enforces the starter policy `capyshield init` writes (npm, PyPI and OpenAI allowed,
    // known exfiltration hosts denied) and says so: an empty allow list would let every other host through.
    let mut cfg = match load_config(config, Path::new("."))? {
        Some(cfg) => cfg,
        None => {
            eprintln!(
                "{} no capyshield.yaml: starter policy (npm, PyPI and OpenAI allowed, every other host blocked)\n            \
                 run `capyshield init` to write it and add your own hosts",
                "capyshield:".yellow().bold()
            );
            // Only its egress policy: the rest (e.g. `vex.redact_paths`, which names the --sync project) keeps the
            // defaults it had, so a team's guard reports stay on the same Cloud project.
            Config {
                mode: Mode::Enforce,
                egress: Config::parse(capyshield_policy::TEMPLATE)?.egress,
                ..Config::default()
            }
        }
    };
    match mode.as_deref() {
        None => {}
        Some("audit") => cfg.mode = Mode::Audit,
        Some("enforce") => cfg.mode = Mode::Enforce,
        Some("enforce_fail_open") => (cfg.mode, cfg.fail_mode) = (Mode::Enforce, FailMode::FailOpen),
        Some("enforce_fail_closed") => (cfg.mode, cfg.fail_mode) = (Mode::Enforce, FailMode::FailClosed),
        Some(x) => {
            return Err(format!(
                "--mode {x:?}: expected audit, enforce, enforce_fail_open or enforce_fail_closed"
            ));
        }
    }
    match fail_mode.as_deref() {
        None => {}
        Some("fail_open") => cfg.fail_mode = FailMode::FailOpen,
        Some("fail_closed") => cfg.fail_mode = FailMode::FailClosed,
        Some(x) => return Err(format!("--fail-mode {x:?}: expected fail_open or fail_closed")),
    }
    parse_tls(tls, &mut cfg)?;
    let cloud = if sync {
        let client = capyshield_sync::Client::from_env()?;
        // Same project identity as `vex --sync` / `pq --sync` (hashed when vex.redact_paths is set).
        let project_name = project_id(Path::new("."), cfg.vex.redact_paths, project.as_deref());
        let repo_id = capyshield::cloud::repo_id(Path::new("."), project.as_deref());
        match client.pull_egress_policy(&project_name, repo_id.as_deref()).await {
            Ok(t) => cfg.merge_team_egress(&t).map_err(|e| format!("cloud egress policy: {e}"))?,
            Err(e) => eprintln!("capyshield: could not pull the team egress policy ({e}); continuing with the local policy"),
        }
        Some((client, project_name, repo_id))
    } else {
        None
    };
    run_guarded(cfg, agent_id, report, None, cloud, command).await
}

/// Repo directory name as a URL-safe project id.
fn project_slug(dir: &Path) -> String {
    let name = std::fs::canonicalize(dir)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "repo".into());
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '-' })
        .collect()
}

/// Cloud project identity, shared by every `--sync`: `--project` (cleaned like a slug), else the folder
/// slug, or its hash when paths are redacted.
fn project_id(dir: &Path, redact: bool, explicit: Option<&str>) -> String {
    if let Some(p) = explicit.map(str::trim).filter(|p| !p.is_empty()) {
        return p
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '-' })
            .collect();
    }
    if !redact {
        return project_slug(dir);
    }
    let name = std::fs::canonicalize(dir)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "repo".into());
    capyshield_vex::redact(&name)
}

/// RFC 3339 UTC now, or SOURCE_DATE_EPOCH for reproducible output.
fn now_rfc3339() -> String {
    std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.parse().ok())
        .and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok())
        .unwrap_or_else(time::OffsetDateTime::now_utc)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn ca_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".capyshield"))
        .ok_or_else(|| "HOME is not set".to_string())
}

fn load_or_ephemeral_ca() -> Result<Ca, String> {
    let dir = ca_dir()?;
    let (cert, key) = (dir.join("ca.pem"), dir.join("ca.key"));
    if cert.exists() && key.exists() {
        let read = |p: &Path| std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
        return Ca::load(&read(&cert)?, &read(&key)?).map_err(|e| format!("local CA in {}: {e}", dir.display()));
    }
    eprintln!(
        "capyshield: no local CA found, using an ephemeral one (run `capyshield init` to create {})",
        cert.display()
    );
    Ca::generate().map_err(|e| e.to_string())
}

/// System trust store + our CA, for tools whose CA env var *replaces* the default bundle.
fn ca_bundle(ca_pem: &str) -> String {
    let system = std::env::var("SSL_CERT_FILE").ok().into_iter().chain(
        [
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/opt/homebrew/etc/openssl@3/cert.pem",
        ]
        .map(String::from),
    );
    let base = system.filter_map(|p| std::fs::read_to_string(p).ok()).next().unwrap_or_default();
    format!("{base}\n{ca_pem}")
}

async fn run_guarded(
    cfg: Config,
    agent_id: Option<String>,
    report: Option<PathBuf>,
    emit_policy: Option<PathBuf>,
    cloud: Option<(capyshield_sync::Client, String, Option<String>)>,
    command: Vec<String>,
) -> Result<u8, String> {
    let mitm = cfg.egress.tls_inspection == TlsInspection::Mitm;
    let (events, status) = run_proxied(cfg, agent_id, &command).await?;
    print_events(&events, mitm);
    if let Some((client, project, repo_id)) = cloud {
        let blocked = blocked_report(&events);
        let n: usize = blocked.iter().map(|r| r["count"].as_u64().unwrap_or(0) as usize).sum();
        let mut payload = json!({
            "project": project, "generated_at": now_rfc3339(),
            "cli_version": env!("CARGO_PKG_VERSION"), "blocked": blocked,
        });
        if let Some(id) = repo_id {
            payload["repo_id"] = id.into();
        }
        match client.push_egress_report(&payload).await {
            Ok(_) => eprintln!("capyshield: synced {n} blocked connection(s) to CapyShield Cloud"),
            Err(e) => eprintln!("capyshield: could not report blocked hosts to CapyShield Cloud ({e})"),
        }
    }
    if let Some(path) = report {
        let body = serde_json::to_string_pretty(&json!({ "events": events })).unwrap();
        std::fs::write(&path, body).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if let Some(path) = emit_policy {
        std::fs::write(&path, policy_from_events(&events)).map_err(|e| format!("{}: {e}", path.display()))?;
        eprintln!(
            "{} wrote {} (review it, then: capyshield guard --config {} -- ...)",
            "capyshield:".cyan().bold(),
            path.display(),
            path.display()
        );
    }
    if events.iter().any(|e| e.action == Action::Blocked) {
        return Ok(EXIT_EGRESS_VIOLATION);
    }
    Ok(exit_code(status))
}

fn exit_code(status: std::process::ExitStatus) -> u8 {
    status.code().map_or(EXIT_ERROR, |c| c.clamp(0, 255) as u8)
}

/// Starts the proxy, runs `command` through it, and returns every connection event plus the command's exit status.
async fn run_proxied(cfg: Config, agent_id: Option<String>, command: &[String]) -> Result<(Vec<Event>, std::process::ExitStatus), String> {
    let scanner = Scanner::new(&cfg.egress.scan, std::env::vars());
    let mitm = cfg.egress.tls_inspection == TlsInspection::Mitm;
    let ca = if mitm { Some(load_or_ephemeral_ca()?) } else { None };
    let tmp = std::env::temp_dir().join(format!("capyshield-{}", std::process::id()));
    let mut ca_env = vec![];
    if let Some(ca) = &ca {
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        let (pem, bundle) = (tmp.join("ca.pem"), tmp.join("bundle.pem"));
        std::fs::write(&pem, &ca.cert_pem)
            .and_then(|_| std::fs::write(&bundle, ca_bundle(&ca.cert_pem)))
            .map_err(|e| e.to_string())?;
        ca_env.push(("NODE_EXTRA_CA_CERTS", pem));
        for k in [
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "PIP_CERT",
            "GIT_SSL_CAINFO",
            "AWS_CA_BUNDLE",
            "CARGO_HTTP_CAINFO",
            "DENO_CERT",
        ] {
            ca_env.push((k, bundle.clone()));
        }
    }
    let (mode, fail_mode) = (cfg.mode, cfg.fail_mode);
    let fingerprints = scanner.env_fingerprint_count();
    let guard = Guard::new(cfg, scanner, ca, agent_id);
    let addr = match guard.listen(([127, 0, 0, 1], 0).into()).await {
        Ok(a) => Some(a),
        Err(e) if fail_mode == FailMode::FailOpen || mode == Mode::Audit => {
            eprintln!("capyshield: proxy failed to start ({e}); fail_open: running the command UNGUARDED");
            None
        }
        Err(e) => return Err(format!("proxy failed to start: {e} (fail_closed)")),
    };

    let mut cmd = tokio::process::Command::new(&command[0]);
    cmd.args(&command[1..]);
    // The Cloud token is ours alone: install scripts and agents never see it.
    for k in capyshield_sync::TOKEN_VARS {
        cmd.env_remove(k);
    }
    if let Some(addr) = addr {
        let url = format!("http://{addr}");
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
            cmd.env(k, &url);
        }
        cmd.env("NO_PROXY", "localhost,127.0.0.1,::1")
            .env("no_proxy", "localhost,127.0.0.1,::1");
        cmd.envs(ca_env);
        eprintln!(
            "{} {} mode, {} TLS, {fingerprints} sensitive ENV value(s) fingerprinted, proxy {url}",
            "capyshield:".cyan().bold(),
            if mode == Mode::Enforce { "enforce" } else { "audit" },
            if mitm { "mitm" } else { "sni" },
        );
    }
    // Ctrl-C reaches the child through the process group; we stay alive to print the summary.
    tokio::spawn(async {
        loop {
            let _ = tokio::signal::ctrl_c().await;
        }
    });
    let status = cmd.status().await.map_err(|e| format!("{}: {e}", command[0]))?;
    let _ = std::fs::remove_dir_all(&tmp);
    Ok((guard.events(), status))
}

fn human_bytes(n: u64) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

/// (host, port, protocol, pq, action, rule) -> (connections, bytes sent)
type EventRows<'a> = BTreeMap<(String, u16, &'a str, &'a str, &'a str, String), (usize, u64)>;

fn print_events(events: &[Event], mitm: bool) {
    let mut rows = EventRows::new();
    for e in events {
        let action = match e.action {
            Action::Allowed => "allowed",
            Action::Blocked => "blocked",
            Action::Audited => "audited",
        };
        let row = rows
            .entry((
                e.destination_host.clone(),
                e.port,
                e.protocol,
                e.tls.as_ref().map_or("-", |t| t.pq),
                action,
                e.rule_id.clone().unwrap_or_default(),
            ))
            .or_default();
        row.0 += 1;
        row.1 += e.bytes_sent;
    }
    eprintln!();
    if rows.is_empty() {
        eprintln!("{} no outbound connections", "capyshield:".cyan().bold());
        return;
    }
    let w = rows.keys().map(|k| k.0.len() + 6).max().unwrap_or(20).max(20);
    eprintln!(
        "{}",
        format!(
            "{:<8} {:<w$} {:<10} {:<9} {:>5} {:>10}  RULE",
            "ACTION", "DESTINATION", "PROTOCOL", "PQ", "CONNS", "SENT"
        )
        .bold()
    );
    for ((host, port, proto, pq, action, rule), (count, bytes)) in &rows {
        let a = match *action {
            "blocked" => action.red().bold(),
            "audited" => action.yellow().bold(),
            _ => action.green(),
        };
        eprintln!(
            "{a:<8} {:<w$} {proto:<10} {pq:<9} {count:>5} {:>10}  {rule}",
            format!("{host}:{port}"),
            human_bytes(*bytes)
        );
    }
    let hosts: std::collections::BTreeSet<_> = events.iter().map(|e| &e.destination_host).collect();
    eprintln!(
        "{} {} connection(s) to {} host(s)",
        "capyshield:".cyan().bold(),
        events.len(),
        hosts.len()
    );
    for e in events
        .iter()
        .filter(|e| e.rule_id.as_deref().is_some_and(|r| r.starts_with("secret_leak:env:")))
    {
        let name = e.rule_id.as_deref().unwrap().trim_start_matches("secret_leak:env:");
        eprintln!(
            "{} sensitive ENV value {} appeared in an outbound request to {} ({:?})",
            "WARNING:".red().bold(),
            name.bold(),
            e.destination_host,
            e.action
        );
    }
    if !mitm && events.iter().any(|e| e.protocol == "https-sni") {
        eprintln!(
            "{} HTTPS payloads were not decrypted; use --tls mitm to scan them for secrets",
            "note:".dimmed()
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn pq(
    config: Option<PathBuf>,
    tls: Option<String>,
    report: Option<PathBuf>,
    summary: Option<PathBuf>,
    cbom: Option<PathBuf>,
    fail_on: Option<String>,
    sync: bool,
    project: Option<String>,
    targets: Vec<String>,
    command: Vec<String>,
) -> Result<u8, String> {
    let fail_on = match fail_on {
        Some(s) => capyshield_pq::parse_fail_on(&s)?,
        None => vec![],
    };
    if !command.is_empty() && !targets.is_empty() {
        return Err("pq needs a command after -- or host[:port] targets to probe, not both".into());
    }
    // Neither: run the project's own install step(s), found from the lockfiles here (npm and Python in one project
    // run one after the other, as one observation and one report).
    let command = if command.is_empty() && targets.is_empty() {
        let (picked, ignored) = capyshield::sbom::install_commands(std::path::Path::new("."));
        if picked.is_empty() {
            return Err("pq found no lockfile here: pass your install command after --, e.g. capyshield pq -- make deps".into());
        }
        let list: Vec<String> = picked.iter().map(|(f, c)| format!("`{c}` ({f})")).collect();
        eprintln!("capyshield: using {}", list.join(", then "));
        if !ignored.is_empty() {
            eprintln!("capyshield: ignoring {} (pass a command after -- to choose)", ignored.join(", "));
        }
        let joined: Vec<&str> = picked.iter().map(|(_, c)| *c).collect();
        vec!["sh".to_string(), "-c".to_string(), joined.join(" && ")]
    } else {
        command
    };
    let targets = targets.iter().map(|t| parse_target(t)).collect::<Result<Vec<_>, _>>()?;
    let mut cfg = load_config(config, Path::new("."))?.unwrap_or_default();
    let cloud = if sync {
        let client = capyshield_sync::Client::from_env()?;
        Some((
            client,
            project_id(Path::new("."), cfg.vex.redact_paths, project.as_deref()),
            capyshield::cloud::repo_id(Path::new("."), project.as_deref()),
        ))
    } else {
        None
    };
    let (events, code) = if command.is_empty() {
        (vec![], 0)
    } else {
        cfg.mode = Mode::Audit;
        cfg.fail_mode = FailMode::FailOpen;
        parse_tls(tls, &mut cfg)?;
        let (events, status) = run_proxied(cfg, None, &command).await?;
        (events, exit_code(status))
    };

    let mut hosts = capyshield_pq::hosts_from_events(&events);
    for (h, p) in targets {
        if !hosts.iter().any(|x| x.0 == h && x.1 == p) {
            hosts.push((h, p, vec![]));
        }
    }
    if !hosts.is_empty() {
        eprintln!(
            "{} probing {} host(s): one TLS handshake each, certificate not validated, no data sent",
            "capyshield:".cyan().bold(),
            hosts.len()
        );
    }
    let probes = capyshield_pq::probe_all(hosts.iter().map(|(h, p, _)| (h.clone(), *p)).collect()).await;
    let mut results: Vec<capyshield_pq::HostResult> = hosts
        .into_iter()
        .map(|(h, p, conns)| {
            let probe = probes.get(&(h.clone(), p));
            capyshield_pq::summarize(h, p, &conns, probe)
        })
        .collect();
    results.sort_by(|a, b| (a.category, &a.host, a.port).cmp(&(b.category, &b.host, b.port)));
    print_pq(&results);

    let write = |p: &Path, body: String| std::fs::write(p, body).map_err(|e| format!("{}: {e}", p.display()));
    if let Some(p) = &report {
        write(
            p,
            serde_json::to_string_pretty(&json!({ "hosts": results, "events": events })).unwrap(),
        )?;
    }
    if let Some(p) = &summary {
        write(p, capyshield_pq::markdown(&results))?;
    }
    if let Some(p) = &cbom {
        write(
            p,
            serde_json::to_string_pretty(&capyshield_pq::cbom(&results, &now_rfc3339())).unwrap(),
        )?;
        eprintln!("{} wrote {}", "capyshield:".cyan().bold(), p.display());
    }
    if let Some((client, project, repo_id)) = cloud {
        // ponytail: the API takes up to 500 hosts; results are sorted most severe first, so the tail is what's cut.
        let hosts: Vec<_> = results
            .iter()
            .take(500)
            .map(|r| {
                json!({
                    "host": r.host, "port": r.port, "category": r.category, "tls_version": r.tls_version,
                    "group": r.group, "cert_key": r.cert_key, "connections": r.connections,
                })
            })
            .collect();
        let mut payload = json!({
            "project": project, "generated_at": now_rfc3339(),
            "cli_version": env!("CARGO_PKG_VERSION"), "hosts": hosts,
        });
        if let Some(id) = repo_id {
            payload["repo_id"] = id.into();
        }
        match client.push_pq_report(&payload).await {
            Ok(r) if r["dropped"] == true => {
                eprintln!("capyshield: post-quantum history is a Team feature; results were not stored")
            }
            Ok(_) => eprintln!("capyshield: synced {} host(s) to CapyShield Cloud", hosts.len()),
            Err(e) => eprintln!("capyshield: could not sync post-quantum results to CapyShield Cloud ({e})"),
        }
    }

    if code != 0 {
        return Ok(code);
    }
    let bad = results.iter().filter(|r| fail_on.contains(&r.category)).count();
    if bad > 0 {
        let names: Vec<&str> = fail_on.iter().map(|c| c.as_str()).collect();
        eprintln!("{} {bad} host(s) in {}", "capyshield: FAIL".red().bold(), names.join(","));
        return Ok(EXIT_PQ);
    }
    Ok(0)
}

fn print_pq(results: &[capyshield_pq::HostResult]) {
    let table = capyshield_pq::table(results);
    let mut lines = table.lines();
    eprintln!();
    if let Some(counts) = lines.next() {
        eprintln!("{} {}", "capyshield:".cyan().bold(), counts.trim_start_matches("capyshield: "));
    }
    if let Some(head) = lines.next() {
        eprintln!("{}", head.bold());
    }
    for l in lines {
        eprintln!("{l}");
    }
    for h in capyshield_pq::hints(results) {
        eprintln!("{} {h}", "hint:".dimmed());
    }
}

/// The repository's dependencies (its lockfiles, as `sbom` reads them) looked up in CapyShield's OSV mirror, 500
/// package URLs a request. Needs a token: a CLI token, or the GitHub App scanner's short-lived lookup token.
async fn osv_lookup(repo: &std::path::Path) -> Result<Vec<capyshield_vex::Finding>, String> {
    let (components, _, ecosystems) = capyshield::sbom::generate(repo)?;
    let purls: Vec<String> = components
        .into_iter()
        .map(|c| c.purl)
        .filter(|p| {
            ["pkg:npm/", "pkg:pypi/", "pkg:golang/", "pkg:cargo/", "pkg:maven/"]
                .iter()
                .any(|t| p.starts_with(t))
        })
        .collect();
    if purls.is_empty() {
        eprintln!("capyshield: no supported lockfile found (package-lock.json, poetry.lock, requirements.txt, go.mod, Cargo.lock)");
        return Ok(vec![]);
    }
    let client = capyshield_sync::Client::from_env().map_err(|e| {
        // The sync client's message names --sync, which this run didn't use.
        let e = e.replace("--sync needs", "looking dependencies up needs");
        format!("{e}, or pass --input with a scanner report")
    })?;
    let mut found = vec![];
    for chunk in purls.chunks(500) {
        let answer = client
            .osv_query(chunk)
            .await
            .map_err(|e| format!("dependency lookup failed: {e}"))?;
        found.extend(capyshield_vex::from_osv(&answer));
    }
    eprintln!(
        "capyshield: looked up {} packages ({}) in CapyShield's vulnerability database",
        purls.len(),
        ecosystems.join(", ")
    );
    Ok(capyshield_vex::merge_findings(vec![found]))
}

#[allow(clippy::too_many_arguments)]
async fn vex(
    scanner: Option<String>,
    input: Vec<PathBuf>,
    repo: PathBuf,
    output: Option<PathBuf>,
    summary: Option<PathBuf>,
    fail_on: Vec<String>,
    redact_paths: bool,
    sync: bool,
    dry_run: bool,
    project: Option<String>,
    config: Option<PathBuf>,
    author: String,
    team_rules: Option<PathBuf>,
) -> Result<u8, String> {
    let cfg = load_config(config, &repo)?.unwrap_or_default();
    // Several reports merge into one list, triaged and synced once; the scanner name lists each kind, sorted
    // ("grype-osv-trivy"), and stays "trivy" for one report, as before.
    let (mut kinds, mut lists) = (Vec::new(), Vec::new());
    if input.is_empty() {
        kinds.push(capyshield_vex::OSV_MIRROR);
        lists.push(osv_lookup(&repo).await?);
    }
    for p in &input {
        let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let (k, f) = capyshield_vex::parse_report(&text, scanner.as_deref()).map_err(|e| format!("{}: {e}", p.display()))?;
        kinds.push(k);
        lists.push(f);
    }
    kinds.sort_unstable();
    kinds.dedup();
    let kind = kinds.join("-");
    let findings = if lists.len() == 1 {
        lists.pop().unwrap_or_default()
    } else {
        capyshield_vex::merge_findings(lists)
    };
    let analysis = capyshield_reach::analyze(&repo, &cfg.vex.exclude_paths, &cfg.vex.ecosystems)?;
    for w in &analysis.warnings {
        eprintln!("{} {}", "capyshield: warning:".yellow(), capyshield::scan::term_safe(w));
    }
    // `vex.rules` in capyshield.yaml first, then the legacy rules file; both are local and beat team rules.
    let mut local_rules = cfg.vex.rules.clone();
    let rules_path = repo.join(&cfg.vex.local_rules_file);
    if let Ok(t) = std::fs::read_to_string(&rules_path) {
        local_rules.extend(capyshield_vex::parse_rules(&t).map_err(|e| format!("{}: {e}", rules_path.display()))?);
        // stderr keeps the OpenVEX JSON on stdout clean.
        eprintln!(
            "capyshield: {} still works, but move its rules to vex.rules: in capyshield.yaml",
            cfg.vex.local_rules_file
        );
    }
    let redact = redact_paths || cfg.vex.redact_paths;
    let repo_id = capyshield::cloud::repo_id(&repo, project.as_deref());
    let project = project_id(&repo, redact, project.as_deref());

    let client = if sync && !dry_run {
        Some(capyshield_sync::Client::from_env().map_err(|e| format!("{e}; use --dry-run to preview"))?)
    } else {
        None
    };
    let cloud_rules = match (&team_rules, &client) {
        (Some(p), _) => {
            let t = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            capyshield_vex::parse_rules(&t).map_err(|e| format!("{}: {e}", p.display()))?
        }
        (None, client) => match client {
            Some(c) => match c.pull_vex_rules(&project, repo_id.as_deref()).await {
                Ok(t) => capyshield_vex::parse_rules(&t).map_err(|e| format!("cloud rules: {e}"))?,
                Err(e) => {
                    eprintln!("capyshield: could not pull cloud VEX rules ({e}); continuing with local rules");
                    vec![]
                }
            },
            None => vec![],
        },
    };

    let items = capyshield_vex::evaluate(findings, &analysis, &local_rules, &cloud_rules);
    let ts = now_rfc3339();
    let doc = capyshield_vex::openvex(&items, &author, &ts);
    let doc_text = serde_json::to_string_pretty(&doc).unwrap();
    match &output {
        Some(p) => std::fs::write(p, &doc_text).map_err(|e| format!("{}: {e}", p.display()))?,
        None if !dry_run => println!("{doc_text}"),
        None => {}
    }
    let md = capyshield_vex::markdown(&items, redact);
    if let Some(p) = &summary {
        std::fs::write(p, &md).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    print_vex_summary(&kind, &items, analysis.files_scanned, output.as_deref());

    if sync || dry_run {
        let facts: Vec<_> = items
            .iter()
            .map(|a| {
                let mut v = json!({
                    "vulnerability": a.finding.vulnerability, "purl": a.finding.purl, "severity": a.finding.severity,
                    "status": a.status, "decided_by": a.decided_by,
                });
                if let Some(f) = &a.facts {
                    let files: Vec<String> = f
                        .matched_files
                        .iter()
                        .map(|p| if redact { capyshield_vex::redact(p) } else { p.clone() })
                        .collect();
                    v["reachability"] = json!({ "facts": f, "matched_files": files });
                }
                v
            })
            .collect();
        let mut payload = json!({
            "project": project, "scanner": kind, "generated_at": ts,
            "cli_version": env!("CARGO_PKG_VERSION"), "openvex": doc, "findings": facts,
        });
        if let Some(id) = &repo_id {
            payload["repo_id"] = id.as_str().into();
        }
        let size = capyshield_sync::check_size(&payload).map_err(|e| e.to_string())?.len();
        if dry_run {
            eprintln!("capyshield: --dry-run, this exact payload ({size} bytes) would be sent:");
            println!("{}", serde_json::to_string_pretty(&payload).unwrap());
        } else if let Some(c) = &client {
            c.push_vex(&payload).await.map_err(|e| format!("sync failed: {e}"))?;
            eprintln!("capyshield: synced {} statements ({size} bytes) to CapyShield Cloud", items.len());
        }
    }

    let bad = capyshield_vex::violations(&items, &fail_on);
    if bad > 0 {
        eprintln!(
            "{} {bad} affected finding(s) at severity {}",
            "capyshield: FAIL".red().bold(),
            fail_on.join(",")
        );
        return Ok(EXIT_VULNERABLE);
    }
    Ok(0)
}

fn print_vex_summary(kind: &str, items: &[capyshield_vex::Analyzed], files: usize, output: Option<&Path>) {
    use capyshield::report::{paint, severity_label};
    use capyshield_vex::Status;
    let t = capyshield::scan::term_safe;
    let color = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let count = |s: Status| items.iter().filter(|a| a.status == s).count();
    eprintln!(
        "{} {} {} finding(s), {files} source file(s) analyzed",
        "capyshield:".cyan().bold(),
        items.len(),
        t(kind)
    );
    eprintln!(
        "  {} · {} · {} · {}",
        paint(color, &format!("{} affected", count(Status::Affected)), |s| s.red().bold()),
        paint(color, &format!("{} not_affected", count(Status::NotAffected)), |s| s.green()),
        paint(color, &format!("{} under_investigation", count(Status::UnderInvestigation)), |s| s
            .yellow()),
        paint(color, &format!("{} fixed", count(Status::Fixed)), |s| s.dimmed()),
    );
    // Worst first; columns padded before painting (escape codes would count toward the width). Report fields are
    // untrusted input, so they go through term_safe.
    const RANK: [&str; 6] = ["critical", "high", "medium", "low", "negligible", "unknown"];
    let rank = |s: &str| RANK.iter().position(|r| *r == s).unwrap_or(RANK.len());
    let mut affected: Vec<_> = items.iter().filter(|a| a.status == Status::Affected).collect();
    affected
        .sort_by(|a, b| (rank(&a.finding.severity), &a.finding.vulnerability).cmp(&(rank(&b.finding.severity), &b.finding.vulnerability)));
    let id_w = affected
        .iter()
        .map(|a| t(&a.finding.vulnerability).chars().count())
        .max()
        .unwrap_or(0);
    let pkg = |a: &capyshield_vex::Analyzed| format!("{}@{}", t(&a.finding.package), t(&a.finding.version));
    let pkg_w = affected.iter().map(|a| pkg(a).chars().count()).max().unwrap_or(0);
    if !affected.is_empty() {
        eprintln!("\n{}", paint(color, "Affected, worst first", |s| s.bold().underline()));
    }
    for a in affected {
        let files = a.facts.as_ref().map_or(0, |f| f.matched_files_count);
        let used = if a.finding.ecosystem == Some(capyshield_reach::Ecosystem::Os) {
            "run by"
        } else {
            "imported in"
        };
        eprintln!(
            "  {}  {}  {:<pkg_w$}  {}",
            severity_label(&a.finding.severity, color),
            paint(color, &format!("{:<id_w$}", t(&a.finding.vulnerability)), |s| s.cyan()),
            pkg(a),
            paint(color, &format!("{used} {files} file(s)"), |s| s.dimmed()),
        );
        if let Some(action) = &a.action_statement {
            eprintln!("            {}", paint(color, &format!("→ {}", t(action)), |s| s.dimmed()));
        }
    }
    if let Some(p) = output {
        eprintln!("\n{} wrote {}", "capyshield:".cyan().bold(), p.display());
    }
}

fn actions(repo: PathBuf, fail_on: Vec<String>, json: bool) -> Result<u8, String> {
    use capyshield::actions;
    if let Some(bad) = fail_on
        .iter()
        .find(|s| !actions::SEVERITIES.contains(&s.to_ascii_lowercase().as_str()))
    {
        return Err(format!("--fail-on {bad:?}: expected critical, high or medium"));
    }
    let (files, findings) = actions::audit_repo(&repo)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&findings).unwrap());
    }
    let count = |s: &str| findings.iter().filter(|f| f.severity == s).count();
    eprintln!(
        "{} {} finding(s) in {files} workflow(s): {} critical, {} high, {} medium",
        "capyshield:".cyan().bold(),
        findings.len(),
        count("critical").to_string().red().bold(),
        count("high").to_string().red(),
        count("medium").to_string().yellow(),
    );
    let bad = actions::violations(&findings, &fail_on);
    if !json {
        let color = std::io::IsTerminal::is_terminal(&std::io::stderr());
        eprint!(
            "{}",
            capyshield::report::terminal_findings(&capyshield::report::actions_findings(findings), color)
        );
    }
    if bad > 0 {
        eprintln!(
            "{} {bad} finding(s) at or above {}",
            "capyshield: FAIL".red().bold(),
            fail_on.join(",")
        );
        return Ok(EXIT_ACTIONS_FINDING);
    }
    Ok(0)
}

fn local_scanner() -> Scanner {
    // No runtime ENV fingerprints for file scans: files are compared against builtin patterns only.
    Scanner::new(&capyshield_policy::Scan::default(), std::iter::empty::<(String, String)>())
}

fn fail_on_or_default(fail_on: Vec<String>) -> Result<Vec<String>, String> {
    if fail_on.is_empty() {
        Ok(vec!["high".into()])
    } else {
        capyshield::scan::parse_fail_on(&fail_on)
    }
}

fn emit_findings(findings: &[capyshield::scan::Finding], format: &str) -> Result<(), String> {
    match format {
        "terminal" => print!("{}", capyshield::report::terminal_findings(findings, true)),
        "json" => println!("{}", serde_json::to_string_pretty(findings).unwrap()),
        "sarif" => println!("{}", serde_json::to_string_pretty(&capyshield::scan::sarif(findings)).unwrap()),
        other => return Err(format!("--format {other:?}: expected terminal, json or sarif")),
    }
    Ok(())
}

fn report_findings(findings: &[capyshield::scan::Finding], fail_on: &[String], exit: u8, label: &str) -> u8 {
    let counts = capyshield::report::summary_counts(findings);
    let c = |sev: &str| counts.get(sev).copied().unwrap_or(0);
    // stderr: `colored` decides by stdout, so check stderr is a terminal too.
    let color = std::io::IsTerminal::is_terminal(&std::io::stderr());
    eprintln!(
        "\n{} {}",
        "capyshield:".cyan().bold(),
        capyshield::report::tally(color, findings.len(), [c("critical"), c("high"), c("medium"), c("low")])
    );
    let bad = capyshield::scan::violations(findings, fail_on);
    if bad > 0 {
        eprintln!(
            "{} {bad} {label} finding(s) at or above {}",
            "capyshield: FAIL".red().bold(),
            fail_on.join(",")
        );
        return exit;
    }
    0
}

/// Token check done before scanning (like `pq --sync`), so a missing token fails fast and `--dry-run` needs none.
fn sync_client(o: &SyncOpts) -> Result<Option<capyshield_sync::Client>, String> {
    if o.sync && !o.dry_run {
        capyshield_sync::Client::from_env()
            .map(Some)
            .map_err(|e| format!("{e}; use --dry-run to preview"))
    } else {
        Ok(None)
    }
}

/// Sends (or, with `--dry-run`, prints) what the command just showed. Never changes the exit code:
/// every failure is a warning on stderr.
#[allow(clippy::too_many_arguments)]
async fn sync_report(
    o: &SyncOpts,
    client: Option<&capyshield_sync::Client>,
    dir: &Path,
    command: &str,
    modules: &[&str],
    findings: &[capyshield::scan::Finding],
    purls: Option<&[String]>,
) {
    if !(o.sync || o.dry_run) {
        return;
    }
    let dir = if dir.is_file() {
        dir.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
    } else {
        dir
    };
    // A config that fails to load hashes everything: never leak a name the user may have wanted hidden.
    let redact = load_config(None, dir).map_or(true, |c| c.is_some_and(|c| c.vex.redact_paths));
    let origin = capyshield::cloud::origin(dir, o.environment.as_deref(), o.git_ref.as_deref(), o.project.as_deref());
    let built = capyshield::cloud::build(
        &project_id(dir, redact, o.project.as_deref()),
        &now_rfc3339(),
        command,
        modules,
        findings,
        purls,
        o.send_paths && !redact,
        &origin,
    );
    if built.dropped_findings > 0 {
        eprintln!(
            "capyshield: warning: sending the {} most severe of {} findings; {} dropped (the sync limit is {})",
            built.findings,
            built.findings + built.dropped_findings,
            built.dropped_findings,
            capyshield::cloud::MAX_FINDINGS
        );
    }
    if built.dropped_purls > 0 {
        eprintln!(
            "capyshield: warning: {} package URL(s) not sent (over the sync limit)",
            built.dropped_purls
        );
    }
    let size = match capyshield_sync::check_report_size(&built.payload) {
        Ok(b) => b.len(),
        Err(e) => return eprintln!("capyshield: could not sync the report to CapyShield Cloud ({e})"),
    };
    match client {
        None => {
            eprintln!("capyshield: --dry-run, this exact payload ({size} bytes) would be sent:");
            eprintln!("{}", serde_json::to_string_pretty(&built.payload).unwrap());
        }
        Some(c) => match c.push_report(&built.payload).await {
            Ok(r) if r["unchanged"] == true => eprintln!("capyshield: no changes since the last report"),
            Ok(_) => eprintln!(
                "capyshield: synced {} finding(s) ({size} bytes) to CapyShield Cloud",
                built.findings
            ),
            Err(e) => match e.downcast_ref::<capyshield_sync::ApiError>() {
                Some(api) if api.status == 429 => {
                    let wait = api
                        .retry_after
                        .map_or(String::new(), |s| format!(" in {} min", s.div_ceil(60).max(1)));
                    eprintln!(
                        "capyshield: sync limit reached for this project; try again{wait}, or see your plan's limits at https://docs.capyshield.com/cloud/plans/"
                    );
                }
                _ => eprintln!("capyshield: could not sync the report to CapyShield Cloud ({e})"),
            },
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn secrets_cmd(
    path: PathBuf,
    staged: bool,
    history: bool,
    format: &str,
    fail_on: Vec<String>,
    patterns: &[String],
    exclude: &[String],
    allowlist: Option<PathBuf>,
    baseline: Option<PathBuf>,
    write_baseline: Option<PathBuf>,
    sync: SyncOpts,
) -> Result<u8, String> {
    if staged && history {
        return Err("--staged and --history cannot be used together".into());
    }
    let client = sync_client(&sync)?;
    let fail_on = fail_on_or_default(fail_on)?;
    let custom = capyshield::secrets::parse_custom(patterns)?;
    let scanner = local_scanner();
    let mut findings = if staged {
        capyshield::secrets::scan_staged(&path, &scanner, &custom)?
    } else if history {
        capyshield::secrets::scan_history(&path, &scanner, &custom)?
    } else {
        capyshield::secrets::scan_path(&path, &scanner, &custom, exclude)?
    };
    // scan_path applies --exclude while walking; staged/history findings are filtered here.
    findings.retain(|f| !exclude.iter().any(|g| capyshield::scan::glob_match(g, &f.file)));
    if let Some(out) = &write_baseline {
        let body = serde_json::to_string_pretty(&capyshield::secrets::baseline_of(&findings)).unwrap();
        std::fs::write(out, body).map_err(|e| format!("{}: {e}", out.display()))?;
        eprintln!("{} wrote baseline {}", "capyshield:".cyan().bold(), out.display());
    }
    let allow = match &allowlist {
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            capyshield::secrets::Allowlist::parse(&text)?
        }
        None => capyshield::secrets::Allowlist::default(),
    };
    let base = match &baseline {
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            capyshield::secrets::parse_baseline(&text)?
        }
        None => vec![],
    };
    findings = capyshield::secrets::filter_findings(findings, &allow, &base);
    emit_findings(&findings, format)?;
    let code = report_findings(&findings, &fail_on, EXIT_SECRETS, "secret");
    sync_report(&sync, client.as_ref(), &path, "secrets", &["secrets"], &findings, None).await;
    Ok(code)
}

async fn sbom_cmd(path: PathBuf, format: &str, output: Option<PathBuf>, sync: SyncOpts) -> Result<u8, String> {
    if !matches!(format, "cyclonedx" | "spdx") {
        return Err(format!("--format {format:?}: expected cyclonedx or spdx"));
    }
    let client = sync_client(&sync)?;
    let (comps, edges, ecos) = capyshield::sbom::generate(&path)?;
    let ts = now_rfc3339();
    let doc = if format == "spdx" {
        capyshield::sbom::spdx(&comps, &edges, &ts, &project_slug(&path))
    } else {
        capyshield::sbom::cyclonedx(&comps, &edges, &ts)
    };
    let body = serde_json::to_string_pretty(&doc).unwrap();
    match &output {
        Some(p) => {
            std::fs::write(p, format!("{body}\n")).map_err(|e| format!("{}: {e}", p.display()))?;
            eprintln!(
                "{} wrote {} ({} components: {})",
                "capyshield:".cyan().bold(),
                p.display(),
                comps.len(),
                ecos.join(", ")
            );
        }
        None => println!("{body}"),
    }
    let purls: Vec<String> = comps.iter().map(|c| c.purl.clone()).collect();
    sync_report(&sync, client.as_ref(), &path, "sbom", &["sbom"], &[], Some(&purls)).await;
    Ok(0)
}

async fn container_cmd(path: PathBuf, image: Option<String>, format: &str, fail_on: Vec<String>, sync: SyncOpts) -> Result<u8, String> {
    let fail_on = fail_on_or_default(fail_on)?;
    let client = sync_client(&sync)?;
    let scanner = local_scanner();
    let findings = match &image {
        Some(img) => {
            let out = std::process::Command::new("docker")
                .args(["image", "inspect", "--", img])
                .output()
                .map_err(|e| format!("docker: {e} (--image needs a local Docker daemon; no registry is contacted)"))?;
            if !out.status.success() {
                return Err(format!(
                    "docker image inspect {img}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            capyshield::container::audit_image_inspect(img, &String::from_utf8_lossy(&out.stdout))?
        }
        None => capyshield::container::scan_path(&path, &scanner)?,
    };
    emit_findings(&findings, format)?;
    let code = report_findings(&findings, &fail_on, EXIT_CONTAINER, "container");
    sync_report(&sync, client.as_ref(), &path, "container", &["container"], &findings, None).await;
    Ok(code)
}

async fn k8s_cmd(path: PathBuf, format: &str, fail_on: Vec<String>, sync: SyncOpts) -> Result<u8, String> {
    let fail_on = fail_on_or_default(fail_on)?;
    let client = sync_client(&sync)?;
    let findings = capyshield::k8s::scan_path(&path, &local_scanner())?;
    emit_findings(&findings, format)?;
    let code = report_findings(&findings, &fail_on, EXIT_K8S, "kubernetes");
    sync_report(&sync, client.as_ref(), &path, "k8s", &["k8s"], &findings, None).await;
    Ok(code)
}

async fn autorun_cmd(target: String, home: bool, format: &str, fail_on: Vec<String>, sync: SyncOpts) -> Result<u8, String> {
    let fail_on = fail_on_or_default(fail_on)?;
    let remote = target.contains("://");
    if (home || remote) && (sync.sync || sync.dry_run) {
        return Err(format!(
            "--sync works on a folder in your project; {} results stay on this machine",
            if home { "--home" } else { "a cloned repository's" }
        ));
    }
    let scanner = local_scanner();
    let findings = if home {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .ok_or("--home: neither HOME nor USERPROFILE is set")?;
        capyshield::autorun::scan_home(&home, &scanner)
    } else if remote {
        let dir = capyshield::autorun::clone_untrusted(&target)?;
        let found = capyshield::autorun::scan_path(&dir, &scanner, true);
        let _ = std::fs::remove_dir_all(&dir);
        found?
    } else {
        let client = sync_client(&sync)?;
        let path = PathBuf::from(&target);
        let mut findings = capyshield::autorun::scan_path(&path, &scanner, true)?;
        // Your own folder's allowlist applies, as in `scan` and `report`. Never for `--home` (not a project) or a
        // cloned URL: an untrusted repository must not decide which of its own hooks are hidden.
        let allow = capyshield::report::repo_allowlist(&path)?;
        if let Some((allow, sources)) = &allow {
            let before = findings.len();
            capyshield::report::drop_allowed(&mut findings, allow, sources);
            if findings.len() < before {
                // The folder decided what's hidden: fine for your own project, not for a clone you're vetting.
                eprintln!(
                    "capyshield: warning: the allowlist is the folder's own; for a repository you didn't write, scan its \
                     URL instead (capyshield autorun scan https://...), which ignores it"
                );
            }
        }
        emit_findings(&findings, format)?;
        let code = report_findings(&findings, &fail_on, EXIT_AUTORUN, "auto-run");
        if sync.sync || sync.dry_run {
            // Files Git ignores are often personal (.claude/settings.local.json): shown here, never sent to the team.
            let mut shared = capyshield::autorun::scan_path(&path, &scanner, false)?;
            if let Some((allow, _)) = &allow {
                shared.retain(|f| !allow.allows(f));
            }
            let kept = findings.len() - shared.len();
            if kept > 0 {
                eprintln!("capyshield: {kept} finding(s) in files Git ignores stay on this machine (not synced)");
            }
            sync_report(&sync, client.as_ref(), &path, "autorun", &["autorun"], &shared, None).await;
        }
        return Ok(code);
    };
    emit_findings(&findings, format)?;
    Ok(report_findings(&findings, &fail_on, EXIT_AUTORUN, "auto-run"))
}

async fn report_cmd(
    command: &str,
    path: PathBuf,
    format: &str,
    output: Option<PathBuf>,
    fail_on: Vec<String>,
    sync: SyncOpts,
) -> Result<u8, String> {
    if !matches!(format, "terminal" | "json" | "html" | "sarif") {
        return Err(format!("--format {format:?}: expected terminal, json, html or sarif"));
    }
    let fail_on = fail_on_or_default(fail_on)?;
    let client = sync_client(&sync)?;
    let report = capyshield::report::aggregate(&path, &local_scanner())?;
    // Resolved folder name (e.g. `my-app`), never a bare `.`.
    let project = project_slug(&path);
    let body = match format {
        "terminal" => capyshield::report::to_terminal(&report, &project, output.is_none()),
        "json" => format!(
            "{}\n",
            serde_json::to_string_pretty(&capyshield::report::to_json(&report, &project, &now_rfc3339())).unwrap()
        ),
        "html" => capyshield::report::to_html(&report, &project, &path.display().to_string(), &now_rfc3339()),
        _ => {
            let mut sarif = capyshield::scan::sarif(&report.findings);
            sarif["runs"][0]["automationDetails"] = serde_json::json!({ "id": format!("capyshield/{project}/") });
            format!("{}\n", serde_json::to_string_pretty(&sarif).unwrap())
        }
    };
    match &output {
        Some(p) => {
            std::fs::write(p, &body).map_err(|e| format!("{}: {e}", p.display()))?;
            eprintln!("{} wrote {}", "capyshield:".cyan().bold(), p.display());
        }
        None => print!("{body}"),
    }
    // Issues the team dismissed in CapyShield Cloud (false positive, used in tests, accepted risk) don't fail the run;
    // they are still synced and listed there under "Dismissed". Needs --sync (a token); a failed pull counts them all.
    let mut gating = report.findings.clone();
    if let (Some(c), true) = (&client, sync.sync) {
        let redact = load_config(None, &path).map_or(true, |c| c.is_some_and(|c| c.vex.redact_paths));
        let project = project_id(&path, redact, sync.project.as_deref());
        let rid = capyshield::cloud::repo_id(&path, sync.project.as_deref());
        match c.pull_dismissals(&project, rid.as_deref()).await {
            Ok(answer) => {
                let keys = capyshield::cloud::dismissal_keys(&answer);
                gating.retain(|f| !capyshield::cloud::is_dismissed(f, &keys));
                let left = report.findings.len() - gating.len();
                if left > 0 {
                    eprintln!("capyshield: {left} finding(s) dismissed in CapyShield Cloud don't fail this run");
                }
            }
            Err(e) => eprintln!("capyshield: could not pull dismissals ({e}); every finding counts"),
        }
    }
    let code = report_findings(&gating, &fail_on, EXIT_REPORT, "report");
    let mut modules = vec!["secrets", "actions", "container", "k8s", "agent", "autorun"];
    let purls = report.sbom.as_ref().map(|s| s.purls.as_slice());
    if purls.is_some() {
        modules.push("sbom");
    }
    sync_report(&sync, client.as_ref(), &path, command, &modules, &report.findings, purls).await;
    Ok(code)
}

async fn agent_cmd(agent: AgentCmd) -> Result<u8, String> {
    // Local agent setups (.mcp.json, .cursor/mcp.json) are often git-ignored on purpose; the agent commands still read them.
    capyshield::scan::set_include_ignored(true);
    match agent {
        AgentCmd::Init { agent, dir, force } => {
            let (yaml, mcp) = capyshield::agent::templates(&agent)?;
            let say = |created: bool, p: &Path| {
                let verb = if created { "created".green() } else { "exists ".yellow() };
                eprintln!("  {verb} {}", p.display());
            };
            let cfg = dir.join("capyshield.yaml");
            say(write_new(&cfg, &yaml, force)?, &cfg);
            let mcp_path = dir.join(".mcp.json");
            say(write_new(&mcp_path, &mcp, force)?, &mcp_path);
            eprintln!(
                "Network egress only: wrap agents with `capyshield agent run --profile <name> -- <agent>` (see `capyshield agent --help`)."
            );
            Ok(0)
        }
        AgentCmd::Doctor { agent, dir } => {
            let checks = capyshield::agent::doctor(&dir, agent.as_deref());
            let mut failed = 0;
            for c in &checks {
                let mark = if c.ok { "ok  ".green() } else { "FAIL".red().bold() };
                if !c.ok {
                    failed += 1;
                }
                println!("  {mark} {}", capyshield::scan::term_safe(&c.label));
            }
            Ok(if failed > 0 { EXIT_ERROR } else { 0 })
        }
        AgentCmd::Policy { policy } => match policy {
            PolicyCmd::Validate { dir, config } => {
                let cfg_path = config.unwrap_or_else(|| dir.join("capyshield.yaml"));
                let text = std::fs::read_to_string(&cfg_path).map_err(|e| format!("{}: {e}", cfg_path.display()))?;
                Config::parse(&text).map_err(|e| format!("{}: {e}", cfg_path.display()))?;
                println!("{} {} is valid", "ok".green().bold(), cfg_path.display());
                let scanner = local_scanner();
                let mut findings = vec![];
                for path in capyshield::agent::discover_mcp_configs(&dir) {
                    let rel = path.strip_prefix(&dir).unwrap_or(&path).to_string_lossy().into_owned();
                    if let Ok(text) = std::fs::read_to_string(&path) {
                        findings.extend(capyshield::agent::scan_mcp(&rel, &text, &scanner)?);
                    }
                }
                emit_findings(&findings, "terminal")?;
                Ok(report_findings(&findings, &["high".into()], EXIT_AGENT, "MCP"))
            }
        },
        AgentCmd::Mcp { mcp } => match mcp {
            McpCmd::Scan {
                path,
                format,
                fail_on,
                sync,
            } => {
                let fail_on = fail_on_or_default(fail_on)?;
                let client = sync_client(&sync)?;
                let scanner = local_scanner();
                let mut findings = vec![];
                if path.is_dir() {
                    let configs = capyshield::agent::discover_mcp_configs(&path);
                    if configs.is_empty() {
                        return Err(format!(
                            "{}: no MCP config found (looked for {})",
                            path.display(),
                            capyshield::agent::MCP_CONFIGS.join(", ")
                        ));
                    }
                    for cfg in &configs {
                        let rel = cfg.strip_prefix(&path).unwrap_or(cfg).to_string_lossy().into_owned();
                        let text = std::fs::read_to_string(cfg).map_err(|e| format!("{}: {e}", cfg.display()))?;
                        findings.extend(capyshield::agent::scan_mcp(&rel, &text, &scanner)?);
                    }
                } else {
                    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                    findings = capyshield::agent::scan_mcp(&path.to_string_lossy(), &text, &scanner)?;
                }
                emit_findings(&findings, &format)?;
                let code = report_findings(&findings, &fail_on, EXIT_AGENT, "MCP");
                sync_report(&sync, client.as_ref(), &path, "agent", &["agent"], &findings, None).await;
                Ok(code)
            }
        },
        AgentCmd::Run {
            profile,
            config,
            tls,
            command,
        } => {
            let mut cfg = load_config(config, Path::new("."))?.unwrap_or_default();
            if let Some(p) = &profile
                && !cfg.agents.contains_key(p)
            {
                let known: Vec<&str> = cfg.agents.keys().map(String::as_str).collect();
                return Err(format!(
                    "--profile {p:?}: not defined in capyshield.yaml agents (available: {})",
                    known.join(", ")
                ));
            }
            cfg.mode = Mode::Enforce;
            cfg.fail_mode = FailMode::FailClosed;
            parse_tls(tls, &mut cfg)?;
            run_guarded(cfg, profile, None, None, None, command).await
        }
    }
}

fn write_new(path: &Path, body: &str, force: bool) -> Result<bool, String> {
    // Never write through a symlink: a committed (possibly dangling) link would make `init` create or
    // overwrite a file outside the repo. symlink_metadata also counts a dangling link as existing.
    match path.symlink_metadata() {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!("{} is a symlink; refusing to write through it", path.display()));
        }
        Ok(_) if !force => return Ok(false),
        _ => {}
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(path, body).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(true)
}

fn init(force: bool, no_ca: bool, git_hook: bool) -> Result<u8, String> {
    let say = |created: bool, p: &Path| {
        let verb = if created { "created".green() } else { "exists ".yellow() };
        eprintln!("  {verb} {}", p.display());
    };
    let cfg = Path::new("capyshield.yaml");
    say(write_new(cfg, capyshield_policy::TEMPLATE, force)?, cfg);
    if git_hook {
        let hook = capyshield::secrets::install_git_hook(Path::new("."))?;
        say(true, &hook);
    }
    if no_ca {
        return Ok(0);
    }
    let dir = ca_dir()?;
    let (cert, key) = (dir.join("ca.pem"), dir.join("ca.key"));
    if cert.exists() && key.exists() {
        say(false, &cert);
        return Ok(0);
    }
    let ca = Ca::generate().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        opts.open(&key)
            .and_then(|mut f| f.write_all(ca.key_pem.as_bytes()))
            .map_err(|e| format!("{}: {e}", key.display()))?;
    }
    std::fs::write(&cert, &ca.cert_pem).map_err(|e| format!("{}: {e}", cert.display()))?;
    say(true, &cert);
    say(true, &key);
    eprintln!(
        "\nThe local CA is only used for `tls_inspection: mitm`. capyshield injects it into the wrapped\n\
         process (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, ...); you do not\n\
         need to trust it system-wide. The private key never leaves {}.",
        dir.display()
    );
    Ok(0)
}
