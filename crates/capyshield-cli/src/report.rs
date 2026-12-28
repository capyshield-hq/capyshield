//! `capyshield report`: one unified, offline local report aggregating every scanner module.
//! Exports JSON, SARIF or a self-contained HTML page. Aggregates: secrets in the working tree,
//! GitHub Actions workflows, Dockerfiles/compose, Kubernetes manifests, MCP configs, auto-run files (agent
//! hooks, folder-open tasks, install scripts), and an SBOM component summary when a supported lockfile is present.

use crate::scan::{Finding, SEVERITIES, html_escape};
use capyshield_scanner::Scanner;
use colored::Colorize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, serde::Serialize)]
pub struct SbomSummary {
    pub components: usize,
    pub ecosystems: Vec<String>,
    /// Package URLs for `--sync` (not part of the JSON/HTML report).
    #[serde(skip)]
    pub purls: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub sbom: Option<SbomSummary>,
}

/// Workflow findings in the common shape, each with its remediation (`report` and `capyshield actions`).
pub fn actions_findings(found: Vec<crate::actions::Finding>) -> Vec<Finding> {
    found
        .into_iter()
        .map(|f| Finding {
            module: "actions",
            severity: match f.severity {
                "critical" => "critical",
                "high" => "high",
                _ => "medium",
            },
            remediation: actions_remediation(f.rule),
            rule: f.rule.to_string(),
            file: f.file,
            line: f.line,
            message: f.message,
        })
        .collect()
}

fn actions_remediation(rule: &str) -> &'static str {
    match rule {
        "unpinned-uses" => "Pin actions to full commit SHAs.",
        "write-all-permissions" | "missing-permissions" => "Set least-privilege top-level `permissions:` (contents: read).",
        "persist-credentials" => "Set `persist-credentials: false` on checkout.",
        "template-injection" => "Never interpolate untrusted `${{ }}` data into run scripts; pass it through env vars.",
        "untrusted-checkout" => "Do not check out untrusted PR code under pull_request_target/workflow_run with secrets available.",
        _ => "See the GitHub Actions hardening guidance in the finding message.",
    }
}

/// Printed to stderr when the older `.capyshield/allowlist` file is found and applied.
pub const LEGACY_ALLOWLIST_HINT: &str =
    "capyshield: .capyshield/allowlist still works, but move its entries to allowlist: in capyshield.yaml";

/// The repository's own decisions that keep test fixtures and false positives out of `report`, `scan`, `autorun scan`
/// and the sync: the `allowlist:` list in `capyshield.yaml` and the `.capyshield/allowlist` file, one entry each (path
/// globs, `rule:<id>`, `fingerprint:sha256:<hex>`, the `secrets scan --allowlist` format), merged when both exist.
/// Returns the allowlist and the files it came from, or `None` when neither exists. Only call it on a folder the user
/// chose to trust: a repository's own file must never decide what is hidden in a scan of that untrusted repository.
pub fn repo_allowlist(root: &Path) -> Result<Option<(crate::secrets::Allowlist, String)>, String> {
    let mut entries = String::new();
    let mut sources = vec![];
    let cfg_path = root.join("capyshield.yaml");
    if cfg_path.is_file() {
        let cfg = capyshield_policy::Config::load(&cfg_path).map_err(|e| format!("{}: {e}", cfg_path.display()))?;
        if !cfg.allowlist.is_empty() {
            entries.push_str(&cfg.allowlist.join("\n"));
            entries.push('\n');
            sources.push("capyshield.yaml");
        }
    }
    let allow_path = root.join(".capyshield").join("allowlist");
    if let Ok(text) = std::fs::read_to_string(&allow_path) {
        entries.push_str(&text);
        sources.push(".capyshield/allowlist");
        // Called once per command, so this prints once. stderr keeps `--format json`/`sarif` clean.
        eprintln!("{LEGACY_ALLOWLIST_HINT}");
    }
    if sources.is_empty() {
        return Ok(None);
    }
    let allow = crate::secrets::Allowlist::parse(&entries).map_err(|e| format!("{}: {e}", sources.join(" + ")))?;
    Ok(Some((allow, sources.join(" and "))))
}

/// Drops the findings `allow` matches and says how many on stderr.
pub fn drop_allowed(findings: &mut Vec<Finding>, allow: &crate::secrets::Allowlist, sources: &str) {
    let before = findings.len();
    findings.retain(|f| !allow.allows(f));
    let gone = before - findings.len();
    if gone > 0 {
        eprintln!("capyshield: {gone} finding(s) left out by {sources}");
    }
}

pub fn aggregate(root: &Path, scanner: &Scanner) -> Result<Report, String> {
    let mut findings: Vec<Finding> = vec![];
    findings.extend(crate::secrets::scan_path(root, scanner, &[], &[])?);
    let (_, actions) = crate::actions::audit_repo(root)?;
    findings.extend(actions_findings(actions));
    findings.extend(crate::container::scan_path(root, scanner)?);
    findings.extend(crate::k8s::scan_path(root, scanner)?);
    for path in crate::agent::discover_mcp_configs(root) {
        let rel = crate::scan::display_path(root, &path);
        if let Some(text) = crate::scan::read_text(&path) {
            match crate::agent::scan_mcp(&rel, &text, scanner) {
                Ok(f) => findings.extend(f),
                Err(e) => eprintln!("capyshield: warning: skipping {}", crate::scan::term_safe(&e)),
            }
        }
    }
    let autorun = crate::autorun::scan_path(root, scanner, false)?;
    // Auto-run files Git ignores still run (Claude Code loads .claude/settings.local.json): say where to see them.
    let ignored = crate::autorun::scan_path(root, scanner, true)?.len().saturating_sub(autorun.len());
    if ignored > 0 {
        eprintln!(
            "capyshield: {ignored} auto-run entr{} in files Git ignores not listed here; see them with `capyshield autorun scan`",
            if ignored == 1 { "y" } else { "ies" }
        );
    }
    findings.extend(autorun);
    if let Some((allow, sources)) = repo_allowlist(root)? {
        drop_allowed(&mut findings, &allow, &sources);
    }
    findings.sort_by(|a, b| {
        let key = |f: &Finding| {
            (
                sev_rank(f.severity),
                f.module == "secrets",
                f.module,
                f.file.clone(),
                f.line,
                f.rule.clone(),
            )
        };
        key(a).cmp(&key(b))
    });
    dedupe_secrets(&mut findings);
    let sbom = match crate::sbom::generate(root) {
        Ok((comps, _, ecos)) => Some(SbomSummary {
            components: comps.len(),
            ecosystems: ecos,
            purls: comps.iter().map(|c| c.purl.clone()).collect(),
        }),
        Err(e) if e.contains("no supported lockfile") => None,
        Err(e) => {
            eprintln!("capyshield: warning: skipping SBOM: {}", crate::scan::term_safe(&e));
            None
        }
    };
    Ok(Report { findings, sbom })
}

/// One secret on one line is often reported by several modules (a Dockerfile `ENV` hit by the secrets
/// scanner, `secret-in-env` and `secret-in-dockerfile`). Findings are already sorted (most severe first,
/// module-specific before the secrets module). Per file+line this keeps one module-specific secret
/// finding, and a secrets-module finding only when no kept finding covers the same value: same `sha256:`
/// fingerprint, or a fingerprint-less module finding on a line holding just that one value. A
/// `generic_*` hit is dropped when a specific rule reported the same line.
fn dedupe_secrets(findings: &mut Vec<Finding>) {
    use std::collections::{HashMap, HashSet};
    let is_secret = |f: &Finding| f.module == "secrets" || f.rule.contains("secret");
    let fp = |f: &Finding| {
        f.message
            .find("sha256:")
            .map(|i| f.message[i + 7..].chars().take_while(char::is_ascii_hexdigit).collect::<String>())
    };
    let mut values: HashMap<(String, usize), HashSet<String>> = HashMap::new();
    for f in findings.iter().filter(|f| f.module == "secrets") {
        values.entry((f.file.clone(), f.line)).or_default().extend(fp(f));
    }
    let mut kept: HashMap<(String, usize), Vec<Option<String>>> = HashMap::new();
    findings.retain(|f| {
        if !is_secret(f) {
            return true;
        }
        let key = (f.file.clone(), f.line);
        let mine = fp(f);
        let seen = kept.entry(key.clone()).or_default();
        let dup = if f.module != "secrets" {
            !seen.is_empty()
        } else {
            seen.iter().any(|s| s.is_some() && *s == mine)
                || (seen.iter().any(Option::is_none) && values.get(&key).is_none_or(|v| v.len() <= 1))
        };
        if !dup {
            seen.push(mine);
        }
        !dup
    });
    let mut per_line: HashMap<(String, usize), usize> = HashMap::new();
    for f in findings.iter().filter(|f| is_secret(f)) {
        *per_line.entry((f.file.clone(), f.line)).or_default() += 1;
    }
    findings.retain(|f| !(f.module == "secrets" && f.rule.starts_with("generic_") && per_line[&(f.file.clone(), f.line)] > 1));
}

pub fn summary_counts(findings: &[Finding]) -> BTreeMap<String, usize> {
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    for f in findings {
        *by.entry(f.severity.to_string()).or_default() += 1;
    }
    by
}

pub fn to_json(report: &Report, project: &str, timestamp: &str) -> Value {
    let mut by_module: BTreeMap<&str, usize> = BTreeMap::new();
    for f in &report.findings {
        *by_module.entry(f.module).or_default() += 1;
    }
    json!({
        "schemaVersion": 1,
        "tool": { "name": "capyshield", "version": env!("CARGO_PKG_VERSION") },
        "generated_at": timestamp,
        "project": project,
        "summary": {
            "total": report.findings.len(),
            "by_severity": summary_counts(&report.findings),
            "by_module": by_module,
            "sbom": report.sbom.as_ref().map(|s| json!({ "components": s.components, "ecosystems": s.ecosystems })),
        },
        "findings": report.findings,
    })
}

/// HTML skeleton lives in `templates/report.html` so styling/markup can be
/// edited without touching this logic. Tokens, each wrapped in `%%`:
/// CSS LOGO PROJECT TARGET GENERATED VERSION TOTAL VERDICT CARDS INSIGHTS
/// MODULE_OPTIONS SEV_CHIPS LIST FINDINGS_JSON. The template must not contain a stray `%%`.
const REPORT_TEMPLATE: &str = include_str!("../templates/report.html");
/// Compiled styles (source: templates/report.css), inlined so the report stays
/// a single self-contained file.
const REPORT_CSS: &str = include_str!("../templates/report-compiled.css");
/// CapyShield mark, 64px (docs/public/assets/mark.png downscaled).
const LOGO_PNG: &[u8] = include_bytes!("../templates/mark.png");

const ICON_CHEVRON: &str = "<svg class=\"chev\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"m9 18 6-6-6-6\"/></svg>";
const ICON_COPY: &str = "<svg class=\"i-copy\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"9\" y=\"9\" width=\"13\" height=\"13\" rx=\"2\"/><path d=\"M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1\"/></svg><svg class=\"i-check\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M20 6 9 17l-5-5\"/></svg>";
const ICON_WRENCH: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z\"/></svg>";
const ICON_OCTAGON: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M7.86 2h8.28L22 7.86v8.28L16.14 22H7.86L2 16.14V7.86z\"/><path d=\"M12 8v4M12 16h.01\"/></svg>";
const ICON_TRIANGLE: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z\"/><path d=\"M12 9v4M12 17h.01\"/></svg>";
const ICON_SHIELD_CHECK: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z\"/><path d=\"m9 12 2 2 4-4\"/></svg>";

fn sev_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(SEVERITIES.len())
}

fn sev_label(s: &str) -> &'static str {
    match s {
        "critical" => "Critical",
        "high" => "High",
        "medium" => "Medium",
        _ => "Low",
    }
}

fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

/// "7 critical, 3 high" (zero counts skipped).
fn breakdown(c: &[usize; 4]) -> String {
    SEVERITIES
        .iter()
        .zip(c)
        .filter(|(_, n)| **n > 0)
        .map(|(s, n)| format!("{n} {s}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Severity-stacked bar; `width` is a percentage of the track. Decorative:
/// callers render the numbers as text next to it.
fn stack_bar(c: &[usize; 4], width: usize) -> String {
    let segs: String = SEVERITIES
        .iter()
        .zip(c)
        .filter(|(_, n)| **n > 0)
        .map(|(s, n)| format!("<span class=\"seg-bar sev-{s}\" style=\"flex-grow:{n}\"></span>"))
        .collect();
    format!("<span class=\"stack\" style=\"width:{width}%\" aria-hidden=\"true\">{segs}</span>")
}

/// Top `n` keys by count (ties: most severe first, then name).
fn top<'a>(tally: &BTreeMap<&'a str, [usize; 4]>, n: usize) -> Vec<(&'a str, usize, &'static str)> {
    let mut v: Vec<_> = tally
        .iter()
        .map(|(k, c)| {
            let worst = c.iter().position(|x| *x > 0).unwrap_or(3);
            (*k, c.iter().sum::<usize>(), SEVERITIES[worst])
        })
        .collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(sev_rank(a.2).cmp(&sev_rank(b.2))).then(a.0.cmp(b.0)));
    v.truncate(n);
    v
}

/// `target` is the scan path as given on the command line.
pub fn to_html(report: &Report, project: &str, target: &str, timestamp: &str) -> String {
    use base64::Engine;
    let esc = html_escape;
    let findings = &report.findings;
    let total = findings.len();
    let counts = summary_counts(findings);
    let n = |sev: &str| counts.get(sev).copied().unwrap_or(0);
    let all: [usize; 4] = SEVERITIES.map(n);
    let logo = format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(LOGO_PNG)
    );

    let mut by_module: BTreeMap<&str, [usize; 4]> = BTreeMap::new();
    let mut by_rule: BTreeMap<&str, [usize; 4]> = BTreeMap::new();
    let mut by_file: BTreeMap<&str, [usize; 4]> = BTreeMap::new();
    for f in findings {
        let r = sev_rank(f.severity).min(3);
        by_module.entry(f.module).or_default()[r] += 1;
        by_rule.entry(&f.rule).or_default()[r] += 1;
        by_file.entry(&f.file).or_default()[r] += 1;
    }

    let mods = plural(by_module.len(), "module");
    let (tone, icon, title, detail) = match (n("critical"), n("high")) {
        (c, h) if c > 0 => (
            "critical",
            ICON_OCTAGON,
            format!("Action required — {c} critical"),
            format!(
                "{} across {mods}. Resolve critical issues before release{}.",
                plural(total, "finding"),
                if h > 0 {
                    format!(" and triage the {h} high")
                } else {
                    String::new()
                }
            ),
        ),
        (_, h) if h > 0 => (
            "high",
            ICON_TRIANGLE,
            format!("Action required — {h} high"),
            format!(
                "{} across {mods}. No critical issues; fix high-severity findings before release.",
                plural(total, "finding")
            ),
        ),
        _ if total > 0 => (
            "ok",
            ICON_SHIELD_CHECK,
            "No blocking issues".to_string(),
            format!(
                "No critical or high findings. {} medium and {} low to review when convenient.",
                n("medium"),
                n("low")
            ),
        ),
        _ => (
            "ok",
            ICON_SHIELD_CHECK,
            "No issues found".to_string(),
            "Every module ran cleanly: nothing to fix.".to_string(),
        ),
    };
    let dist = if total > 0 {
        format!(
            "<div class=\"verdict-dist\" role=\"img\" aria-label=\"Severity distribution: {}\"><div class=\"verdict-total\"><strong>{total}</strong><span>{}</span></div>{}</div>",
            breakdown(&all),
            if total == 1 { "finding" } else { "findings" },
            stack_bar(&all, 100)
        )
    } else {
        String::new()
    };
    let verdict = format!(
        "<section class=\"verdict sev-{tone}\" aria-labelledby=\"verdict-title\"><div class=\"verdict-icon\">{icon}</div><div><p class=\"verdict-kicker\">Overall status</p><h2 id=\"verdict-title\">{title}</h2><p class=\"verdict-detail\">{detail}</p></div>{dist}</section>"
    );

    let cards: String = SEVERITIES
        .iter()
        .zip(["Fix immediately", "Fix before release", "Plan a fix", "Hardening"])
        .map(|(s, hint)| {
            let c = n(s);
            let share = (c * 100 + total / 2).checked_div(total).unwrap_or(0);
            let dis = if c == 0 { " disabled" } else { "" };
            format!(
                "<button type=\"button\" class=\"kpi sev-{s}\" data-sev-card=\"{s}\" aria-pressed=\"false\"{dis}><span class=\"kpi-label\"><span class=\"dot\"></span>{}</span><span class=\"kpi-value\">{c}</span><span class=\"kpi-hint\">{hint} · {share}%</span></button>",
                sev_label(s)
            )
        })
        .collect();

    let mut insights = String::new();
    if total > 0 {
        let mut mod_rows: Vec<_> = by_module.iter().map(|(m, c)| (*m, c, c.iter().sum::<usize>())).collect();
        mod_rows.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(b.0)));
        let max = mod_rows.first().map_or(1, |r| r.2);
        let bars: String = mod_rows
            .iter()
            .map(|(m, c, sum)| {
                let m = esc(m);
                format!(
                    "<li><button type=\"button\" class=\"row-btn\" data-mod-filter=\"{m}\" title=\"Show {m} findings\"><span class=\"row-label\">{m}</span><span class=\"bar-track\">{}</span><span class=\"row-n\">{sum}</span><span class=\"sr-only\">: {}</span></button></li>",
                    stack_bar(c, sum * 100 / max),
                    breakdown(c)
                )
            })
            .collect();
        let ranked = |tally: &BTreeMap<&str, [usize; 4]>, mono: bool| -> String {
            top(tally, 5)
                .into_iter()
                .map(|(k, count, worst)| {
                    let k = esc(k);
                    let cls = if mono { "row-label mono" } else { "row-label" };
                    format!(
                        "<li><button type=\"button\" class=\"row-btn\" data-search=\"{k}\" title=\"Search for {k}\"><span class=\"dot sev-{worst}\"></span><span class=\"{cls}\">{k}</span><span class=\"row-n\">{count}</span></button></li>"
                    )
                })
                .collect()
        };
        insights = format!(
            "<section class=\"insights\" aria-label=\"Breakdown\"><div class=\"panel\"><h2 class=\"panel-title\">Findings by module</h2><ul class=\"panel-list bars\">{bars}</ul></div><div class=\"panel\"><h2 class=\"panel-title\">Top rules</h2><ul class=\"panel-list\">{}</ul></div><div class=\"panel\"><h2 class=\"panel-title\">Most affected files</h2><ul class=\"panel-list\">{}</ul></div></section>",
            ranked(&by_rule, true),
            ranked(&by_file, true)
        );
    }
    if let Some(s) = &report.sbom {
        let tags: String = s
            .ecosystems
            .iter()
            .map(|e| format!("<span class=\"tag\">{}</span>", esc(e)))
            .collect();
        insights.push_str(&format!(
            "<section class=\"panel panel-sbom\"><h2 class=\"panel-title\">Software bill of materials</h2><span class=\"sbom-stat\"><strong>{}</strong> components</span><span class=\"tags\">{tags}</span><span class=\"sbom-hint\">Full SBOM: <code class=\"inline-code\">capyshield sbom generate</code></span></section>",
            s.components
        ));
    }

    let mut module_options = format!("<option value=\"\">All modules ({total})</option>");
    for (m, c) in &by_module {
        let m = esc(m);
        module_options.push_str(&format!("<option value=\"{m}\">{m} ({})</option>", c.iter().sum::<usize>()));
    }
    let mut sev_chips = format!(
        "<button type=\"button\" class=\"chip\" data-sev-chip=\"\" aria-pressed=\"true\">All <span class=\"chip-n\">{total}</span></button>"
    );
    for s in SEVERITIES {
        let c = n(s);
        let dis = if c == 0 { " disabled" } else { "" };
        sev_chips.push_str(&format!(
            "<button type=\"button\" class=\"chip sev-{s}\" data-sev-chip=\"{s}\" aria-pressed=\"false\"{dis}><span class=\"dot\"></span>{} <span class=\"chip-n\">{c}</span></button>",
            sev_label(s)
        ));
    }

    // Markdown-ish `code` spans in messages render as inline <code>. Input is
    // already HTML-escaped first, so this cannot inject markup. Unbalanced
    // backticks are left literal.
    let inline_code = |s: String| -> String {
        let ticks = s.matches('`').count();
        if ticks < 2 || ticks % 2 == 1 {
            return s;
        }
        s.split('`')
            .enumerate()
            .map(|(i, p)| {
                if i % 2 == 1 {
                    format!("<code class=\"inline-code\">{p}</code>")
                } else {
                    p.to_owned()
                }
            })
            .collect()
    };
    let list: String = if findings.is_empty() {
        format!(
            "<div class=\"empty empty-state\"><img src=\"{logo}\" alt=\"\"><h3>No findings</h3><p>CapyShield checked secrets, GitHub Actions, containers, Kubernetes manifests and MCP configs in <code class=\"inline-code\">{}</code> and found nothing to report.</p></div>",
            esc(target)
        )
    } else {
        findings
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let sev = esc(f.severity);
                let (module, rule, file) = (esc(f.module), esc(&f.rule), esc(&f.file));
                let loc = if f.line > 0 { format!("{file}:{}", f.line) } else { file.clone() };
                format!(
                    "<div class=\"f\" data-sev=\"{sev}\" data-mod=\"{module}\" data-file=\"{file}\" data-i=\"{i}\"><div class=\"f-row\"><button type=\"button\" class=\"f-toggle\" aria-expanded=\"false\" aria-controls=\"fd{i}\">{ICON_CHEVRON}<span class=\"badge sev-{sev}\">{label}</span><span class=\"f-title\">{msg}</span></button><span class=\"f-meta\"><code class=\"f-rule\">{rule}</code><span class=\"f-mod\">{module}</span><span class=\"f-loc\" title=\"{loc}\"><code>{loc}</code><button type=\"button\" class=\"copy\" data-copy=\"{loc}\" aria-label=\"Copy location {loc}\">{ICON_COPY}</button></span></span></div><div class=\"f-detail\" id=\"fd{i}\"><p class=\"f-msg\">{msg}</p><div class=\"f-fix\"><p class=\"f-fix-title\">{ICON_WRENCH}Remediation</p><p>{fix}</p></div><dl class=\"f-facts\"><dt>Rule</dt><dd><code>{rule}</code></dd><dt>Module</dt><dd>{module}</dd><dt>Location</dt><dd><code>{loc}</code></dd></dl></div></div>",
                    label = sev_label(f.severity),
                    msg = inline_code(esc(&f.message)),
                    fix = inline_code(esc(f.remediation)),
                )
            })
            .collect()
    };

    // Embedded for the in-page JSON export: the same document as `--format json` (plus the
    // scan target), so an export carries tool/version/project metadata, not a bare array.
    // `<` is escaped so a finding message can never break out of the script tag.
    let mut doc = to_json(report, project, timestamp);
    doc["target"] = json!(target);
    let findings_json = doc.to_string().replace('<', "\\u003c");
    let total_s = total.to_string();
    let (project, target, generated) = (esc(project), esc(target), esc(timestamp));
    // Single pass over the template: chained `.replace` would re-expand a
    // `%%TOKEN%%` that appears inside an already-substituted finding message.
    REPORT_TEMPLATE
        .split("%%")
        .enumerate()
        .map(|(i, part)| {
            if i % 2 == 0 {
                return part;
            }
            match part {
                "CSS" => REPORT_CSS,
                "LOGO" => &logo,
                "PROJECT" => &project,
                "TARGET" => &target,
                "GENERATED" => &generated,
                "VERSION" => env!("CARGO_PKG_VERSION"),
                "TOTAL" => &total_s,
                "VERDICT" => &verdict,
                "CARDS" => &cards,
                "INSIGHTS" => &insights,
                "MODULE_OPTIONS" => &module_options,
                "SEV_CHIPS" => &sev_chips,
                "LIST" => &list,
                "FINDINGS_JSON" => &findings_json,
                _ => unreachable!("unknown report template token %%{part}%%"),
            }
        })
        .collect()
}

/// `project` is the scanned folder's name (see `to_json`), never a bare `.`. `color` adds ANSI styling (only for a
/// real terminal: never when writing `-o file`).
pub fn to_terminal(report: &Report, project: &str, color: bool) -> String {
    let counts = summary_counts(&report.findings);
    let c = |sev: &str| counts.get(sev).copied().unwrap_or(0);
    let project = crate::scan::term_safe(project);
    let mut out = format!(
        "{} {}\n",
        paint(color, &format!("{project}:"), |s| s.bold()),
        tally(color, report.findings.len(), [c("critical"), c("high"), c("medium"), c("low")])
    );
    if let Some(s) = &report.sbom {
        out.push_str(&format!("SBOM: {} components ({})\n", s.components, s.ecosystems.join(", ")));
    }
    out.push_str(&terminal_findings(&report.findings, color));
    out
}

/// `28 findings: 7 critical, 16 high, 4 medium, 1 low`, each count in its severity's color.
pub fn tally(color: bool, total: usize, [critical, high, medium, low]: [usize; 4]) -> String {
    format!(
        "{} finding(s): {}, {}, {}, {}",
        total,
        paint(color, &format!("{critical} critical"), |s| s.red().bold()),
        paint(color, &format!("{high} high"), |s| s.red()),
        paint(color, &format!("{medium} medium"), |s| s.yellow()),
        paint(color, &format!("{low} low"), |s| s.blue()),
    )
}

/// Findings for a terminal, grouped by file (worst file first), each as
/// `  HIGH      :3    curl-pipe-shell  RUN pipes a remote download straight into a shell`
/// with its fix on the next line. Scanned text goes through `term_safe`, so a file can't inject escape sequences.
pub fn terminal_findings(findings: &[Finding], color: bool) -> String {
    let t = crate::scan::term_safe;
    let mut files: Vec<&str> = vec![];
    for f in findings {
        if !files.contains(&f.file.as_str()) {
            files.push(&f.file);
        }
    }
    // `sev_rank`: 0 is critical, so the lowest rank is the worst.
    let worst = |file: &str| findings.iter().filter(|f| f.file == file).map(|f| sev_rank(f.severity)).min();
    files.sort_by_key(|file| worst(file));
    let mut out = String::new();
    for file in files {
        out.push_str(&format!("\n{}\n", paint(color, &t(file), |s| s.bold().underline())));
        let mut in_file: Vec<&Finding> = findings.iter().filter(|f| f.file == file).collect();
        in_file.sort_by_key(|f| (sev_rank(f.severity), f.line));
        for f in in_file {
            let label = severity_label(f.severity, color);
            out.push_str(&format!(
                "  {label}  {} {}  {}\n",
                // Pad before painting: escape codes would count toward the width.
                paint(color, &format!("{:<5}", format!(":{}", f.line)), |s| s.dimmed()),
                paint(color, &t(&f.rule), |s| s.cyan()),
                t(&f.message)
            ));
            if !f.remediation.is_empty() {
                out.push_str(&format!(
                    "            {}\n",
                    paint(color, &format!("→ {}", f.remediation), |s| s.dimmed())
                ));
            }
        }
    }
    out
}

/// `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` (others as given), padded to 8 columns and colored by severity.
pub fn severity_label(severity: &str, color: bool) -> String {
    let label = format!("{:<8}", crate::scan::term_safe(&severity.to_ascii_uppercase()));
    match severity {
        "critical" => paint(color, &label, |s| s.red().bold()),
        "high" => paint(color, &label, |s| s.red()),
        "medium" => paint(color, &label, |s| s.yellow()),
        "low" => paint(color, &label, |s| s.blue()),
        _ => paint(color, &label, |s| s.dimmed()),
    }
}

/// `text` styled by `style` when `color` is on (and `colored` agrees: a terminal, no NO_COLOR), plain otherwise.
pub fn paint(color: bool, text: &str, style: fn(colored::ColoredString) -> colored::ColoredString) -> String {
    if color {
        style(colored::ColoredString::from(text)).to_string()
    } else {
        text.to_string()
    }
}
