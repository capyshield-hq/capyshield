//! `capyshield.yaml` model, parser and validator.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

/// Named host groups for `egress.allow_presets`, from `presets.yaml`.
pub static PRESETS: LazyLock<BTreeMap<String, Vec<String>>> =
    LazyLock::new(|| serde_yaml::from_str(include_str!("presets.yaml")).expect("presets.yaml is valid"));

/// Starter config written by `capyshield init`.
pub const TEMPLATE: &str = r#"version: 1
mode: enforce # audit | enforce
fail_mode: fail_closed # fail_open | fail_closed

egress:
  tls_inspection: sni # sni | mitm (mitm needs the local CA from `capyshield init`)
  tls_bypass_hosts:
    - "*.apple.com"
  # Named host groups maintained with capyshield (see `capyshield presets`):
  #   npm, nodejs, github*, gitlab*, bitbucket*, chrome-for-testing*, python, pytorch, rust, go, docker, anthropic, openai
  #   (* serve user-uploaded content, so only add them if your build needs them)
  # Or run `capyshield watch --emit-policy capyshield.allow.yaml -- <build>` to list what your build uses.
  allow_presets: ["npm", "python", "openai"]
  allow_hosts: [] # extra hosts, e.g. a private registry: "npm.pkg.example.com"
  deny_hosts:
    - "*.ngrok-free.app"
    - "webhook.site"
  max_outbound_bytes: 131072 # 128 KB, applies to hosts outside allow_hosts
  scan:
    builtin_secret_patterns: true
    runtime_env_fingerprints: true
    env_include: [] # extra ENV names to fingerprint besides *KEY*/*SECRET*/*TOKEN*/*PASSWORD*
    env_exclude: ["PATH", "HOME", "PWD", "LANG"]
    high_entropy: true
    pii_patterns: ["credit_card", "private_key"] # also: email, ssn, nik
    # A secret may only travel to the hosts listed for it.
    secret_allow:
      OPENAI_API_KEY: ["api.openai.com"]

# Per-agent overrides, selected by the X-Agent-ID header or --agent-id.
agents: {}
#  coding-agent:
#    allow_hosts: ["api.anthropic.com"]
#    max_outbound_bytes: 65536

vex:
  ecosystems: ["node", "python", "go", "rust", "php", "ruby", "dotnet", "java", "dart", "elixir", "os"]
  exclude_paths: ["tests/**", "**/__tests__/**", "docs/**"]
  redact_paths: true
  # Triage decisions, committed with your repo. They take precedence over reachability analysis.
  rules: []
  #  - vulnerability: CVE-2024-12345
  #    package: lodash            # name or purl; omit to match any package
  #    status: not_affected       # not_affected | affected | fixed | under_investigation
  #    justification: vulnerable_code_not_in_execute_path
  #    impact_statement: "We never call _.template with user-controlled input."

# Findings `capyshield scan` and `report` leave out: a path glob, path:line or path:start-end, rule:<id>, or
# fingerprint:sha256:<hex> (as printed in a finding). Say why next to each one; the list goes through code review.
allowlist: []
#  - tests/fixtures/**   # test data with fake credentials
#  - rule:base-image-latest
"#;

/// `vex.ecosystems` values (capyshield-reach `Ecosystem::name`).
pub const ECOSYSTEMS: &[&str] = &[
    "node", "python", "go", "rust", "php", "ruby", "dotnet", "java", "dart", "elixir", "os",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Audit,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    FailOpen,
    #[default]
    FailClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsInspection {
    #[default]
    Sni,
    Mitm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Pii {
    Email,
    CreditCard,
    Ssn,
    Nik,
    PrivateKey,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub version: u32,
    pub mode: Mode,
    pub fail_mode: FailMode,
    pub egress: Egress,
    pub agents: BTreeMap<String, AgentRules>,
    pub vex: Vex,
    /// Findings `capyshield scan` / `report` leave out, in the `.capyshield/allowlist` format (one entry each: a path
    /// glob, `rule:<id>` or `fingerprint:sha256:<hex>`). Merged with that file when both exist.
    pub allowlist: Vec<String>,
    /// Read by CapyShield Cloud's git host app, today the GitHub App (from the default branch only); the CLI only validates it.
    pub git_app: GitApp,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            version: 1,
            mode: Mode::default(),
            fail_mode: FailMode::default(),
            egress: Egress::default(),
            agents: BTreeMap::new(),
            vex: Vex::default(),
            allowlist: vec![],
            git_app: GitApp::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct GitApp {
    pub scan_on: ScanOn,
}

/// When the git host app scans a repository.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScanOn {
    /// Every pull request opened, updated or reopened.
    pub pull_requests: bool,
    /// Draft pull requests wait until they are marked ready for review.
    pub skip_drafts: bool,
    pub push: PushScope,
    /// Extra branches for `push: branches` (the default branch is always included). `*` matches any characters.
    pub branches: Vec<String>,
    /// Every pushed tag.
    pub tags: bool,
    /// Every published release.
    pub releases: bool,
}

impl Default for ScanOn {
    fn default() -> Self {
        ScanOn {
            pull_requests: true,
            skip_drafts: false,
            push: PushScope::default(),
            branches: vec![],
            tags: false,
            releases: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PushScope {
    None,
    /// Pushes to the default branch.
    #[default]
    Default,
    /// The default branch plus `branches`.
    Branches,
    All,
}

/// Most entries `git_app.scan_on.branches` may hold.
pub const MAX_SCAN_BRANCHES: usize = 20;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Egress {
    pub tls_inspection: TlsInspection,
    pub tls_bypass_hosts: Vec<String>,
    /// Names from `PRESETS`; expanded into `allow_hosts` when the config is parsed.
    pub allow_presets: Vec<String>,
    pub allow_hosts: Vec<String>,
    pub deny_hosts: Vec<String>,
    pub max_outbound_bytes: Option<u64>,
    pub scan: Scan,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Scan {
    pub builtin_secret_patterns: bool,
    pub runtime_env_fingerprints: bool,
    pub env_include: Vec<String>,
    pub env_exclude: Vec<String>,
    pub high_entropy: bool,
    pub entropy_threshold: f64,
    pub pii_patterns: Vec<Pii>,
    /// Secret id (ENV name or builtin pattern id) -> hosts it may be sent to.
    pub secret_allow: BTreeMap<String, Vec<String>>,
}

impl Default for Scan {
    fn default() -> Self {
        Scan {
            builtin_secret_patterns: true,
            runtime_env_fingerprints: true,
            env_include: vec![],
            env_exclude: vec![],
            high_entropy: true,
            entropy_threshold: 4.2,
            pii_patterns: vec![Pii::CreditCard, Pii::PrivateKey],
            secret_allow: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct AgentRules {
    /// Replaces the global allow list for this agent when set.
    pub allow_hosts: Option<Vec<String>>,
    /// Added to the global deny list.
    pub deny_hosts: Vec<String>,
    pub max_outbound_bytes: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Vex {
    pub ecosystems: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub redact_paths: bool,
    /// Triage decisions for `capyshield vex`, applied before team rules from CapyShield Cloud.
    pub rules: Vec<VexRule>,
    /// Legacy: a file holding more `rules:`, merged after `rules` when it exists.
    pub local_rules_file: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexStatus {
    NotAffected,
    Affected,
    Fixed,
    UnderInvestigation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexJustification {
    ComponentNotPresent,
    VulnerableCodeNotPresent,
    VulnerableCodeNotInExecutePath,
    VulnerableCodeCannotBeControlledByAdversary,
    InlineMitigationsAlreadyExist,
}

/// A triage decision: `vex.rules` in capyshield.yaml, the legacy `.capyshield/vex-rules.yaml`, or team rules from the
/// cloud. Re-exported by capyshield-vex as `Rule`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VexRule {
    pub vulnerability: String,
    /// Package name or purl; omitted or `*` matches any package.
    #[serde(default)]
    pub package: Option<String>,
    pub status: VexStatus,
    #[serde(default)]
    pub justification: Option<VexJustification>,
    #[serde(default)]
    pub impact_statement: Option<String>,
    #[serde(default)]
    pub action_statement: Option<String>,
}

impl VexRule {
    /// OpenVEX requires a reason for `not_affected`.
    pub fn check(&self) -> Result<(), String> {
        if self.status == VexStatus::NotAffected && self.justification.is_none() && self.impact_statement.is_none() {
            return Err(format!(
                "rule for {}: not_affected needs a justification or impact_statement",
                self.vulnerability
            ));
        }
        Ok(())
    }
}

impl Default for Vex {
    fn default() -> Self {
        Vex {
            ecosystems: ECOSYSTEMS.iter().map(|e| e.to_string()).collect(),
            exclude_paths: vec![],
            redact_paths: false,
            rules: vec![],
            local_rules_file: ".capyshield/vex-rules.yaml".into(),
        }
    }
}

/// Team egress policy from CapyShield Cloud (`GET /v1/egress/policy`). Unknown fields are rejected
/// so a newer server rule is never silently ignored.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TeamEgress {
    pub allow_presets: Vec<String>,
    pub allow_hosts: Vec<String>,
    pub deny_hosts: Vec<String>,
}

impl Config {
    /// Unions a team policy (JSON or YAML) into this config, expanding presets like `parse` does.
    pub fn merge_team_egress(&mut self, text: &str) -> Result<(), String> {
        let t: TeamEgress = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
        let mut check = Config::default();
        check.egress.allow_presets = t.allow_presets.clone();
        check.egress.allow_hosts = t.allow_hosts.clone();
        check.egress.deny_hosts = t.deny_hosts.clone();
        check.validate()?;
        for name in &t.allow_presets {
            self.egress.allow_hosts.extend(PRESETS[name].iter().cloned());
        }
        self.egress.allow_presets.extend(t.allow_presets);
        self.egress.allow_hosts.extend(t.allow_hosts);
        self.egress.deny_hosts.extend(t.deny_hosts);
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let mut cfg: Config = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
        cfg.validate()?;
        for name in &cfg.egress.allow_presets {
            cfg.egress.allow_hosts.extend(PRESETS[name].iter().cloned());
        }
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported version {} (expected 1)", self.version));
        }
        let e = &self.egress;
        if let Some(p) = e.allow_presets.iter().find(|p| !PRESETS.contains_key(*p)) {
            let known: Vec<&str> = PRESETS.keys().map(String::as_str).collect();
            return Err(format!("unknown allow_presets entry {p:?} (available: {})", known.join(", ")));
        }
        let agent_hosts = self
            .agents
            .values()
            .flat_map(|a| a.allow_hosts.iter().flatten().chain(&a.deny_hosts));
        let secret_hosts = e.scan.secret_allow.values().flatten();
        for h in e
            .allow_hosts
            .iter()
            .chain(&e.deny_hosts)
            .chain(&e.tls_bypass_hosts)
            .chain(agent_hosts)
            .chain(secret_hosts)
        {
            let rest = h.strip_prefix("*.").unwrap_or(h);
            if h != "*" && (rest.is_empty() || rest.contains(['*', ' ', '/', ':'])) {
                return Err(format!("invalid host pattern {h:?} (use \"host\", \"*.domain\" or \"*\")"));
            }
        }
        let limits = e
            .max_outbound_bytes
            .iter()
            .chain(self.agents.values().filter_map(|a| a.max_outbound_bytes.as_ref()));
        if limits.into_iter().any(|&n| n == 0) {
            return Err("max_outbound_bytes must be > 0".into());
        }
        if !(0.0..=8.0).contains(&e.scan.entropy_threshold) {
            return Err("entropy_threshold must be between 0 and 8".into());
        }
        if let Some(eco) = self.vex.ecosystems.iter().find(|x| !ECOSYSTEMS.contains(&x.as_str())) {
            return Err(format!("unsupported vex ecosystem {eco:?} ({})", ECOSYSTEMS.join(", ")));
        }
        for r in &self.vex.rules {
            r.check().map_err(|e| format!("vex.rules: {e}"))?;
        }
        let on = &self.git_app.scan_on;
        if !on.pull_requests && on.push == PushScope::None && !on.tags && !on.releases {
            return Err("git_app.scan_on turns every trigger off (pick at least one of pull_requests, push, tags, releases)".into());
        }
        if on.push == PushScope::Branches && on.branches.is_empty() {
            return Err("git_app.scan_on.push is \"branches\" but git_app.scan_on.branches is empty".into());
        }
        if on.branches.len() > MAX_SCAN_BRANCHES {
            return Err(format!(
                "git_app.scan_on.branches lists {} branches (max {MAX_SCAN_BRANCHES})",
                on.branches.len()
            ));
        }
        let bad_branch = |b: &&String| {
            b.is_empty()
                || b.starts_with(['-', '/'])
                || b.contains("..")
                || !b.chars().all(|c| c.is_ascii_alphanumeric() || "._-/*".contains(c))
        };
        if let Some(b) = on.branches.iter().find(bad_branch) {
            return Err(format!(
                "invalid git_app.scan_on.branches entry {b:?} (letters, digits, . _ - / and *; no \"..\", no leading - or /)"
            ));
        }
        Ok(())
    }
}

/// `*` matches everything, `*.example.com` matches subdomains, anything else is exact. Case-insensitive.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.');
    match pattern.strip_prefix("*.") {
        _ if pattern == "*" => true,
        Some(suffix) => {
            host.len() > suffix.len() + 1
                && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        }
        None => pattern.eq_ignore_ascii_case(host),
    }
}

pub fn any_host_matches(patterns: &[String], host: &str) -> bool {
    patterns.iter().any(|p| host_matches(p, host))
}
