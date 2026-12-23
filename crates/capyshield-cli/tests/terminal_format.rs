//! The terminal finding list: grouped by file, worst first, with the fix underneath, and plain text without color.

use capyshield::report::{Report, terminal_findings, to_terminal};
use capyshield::scan::Finding;

fn finding(severity: &'static str, file: &str, line: usize, rule: &str) -> Finding {
    Finding {
        module: "container",
        severity,
        rule: rule.into(),
        file: file.into(),
        line,
        message: format!("{rule} message"),
        remediation: "Fix it.",
    }
}

#[test]
fn grouped_worst_first_with_fix_lines() {
    let findings = vec![
        finding("medium", "a/Dockerfile", 2, "base-image-latest"),
        finding("low", "b.yaml", 9, "exposed"),
        finding("critical", "a/Dockerfile", 5, "secret"),
        finding("high", "c.yaml", 1, "host-network"),
    ];
    let out = terminal_findings(&findings, false);
    let order: Vec<usize> = ["a/Dockerfile", "secret", "base-image-latest", "c.yaml", "b.yaml"]
        .iter()
        .map(|s| out.find(s).unwrap_or_else(|| panic!("{s} missing in {out}")))
        .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "worst file and finding first:\n{out}");
    assert!(
        out.contains("  CRITICAL  :5    secret  secret message\n            → Fix it.\n"),
        "{out}"
    );
    assert!(!out.contains('\u{1b}'), "no escape codes without color");

    let report = Report { findings, sbom: None };
    let head = to_terminal(&report, "demo", false);
    assert!(
        head.starts_with("demo: 4 finding(s): 1 critical, 1 high, 1 medium, 1 low\n"),
        "{head}"
    );
}

/// Scanned file names, rules and messages are untrusted: escape sequences and bidi overrides are shown escaped.
#[test]
fn untrusted_text_cannot_drive_the_terminal() {
    let mut f = finding("high", "a\u{1b}]8;;https://evil.example\u{7}.yaml", 1, "rule\u{202e}lmth.exe");
    f.message = "msg\u{1b}[2J".into();
    let out = terminal_findings(&[f], true);
    for c in ['\u{7}', '\u{202e}'] {
        assert!(!out.contains(c), "{out:?}");
    }
    // The only escape codes left are the formatter's own colors (`ESC[` + digits + `m`).
    let stripped = regex_free_strip(&out);
    assert!(!stripped.contains('\u{1b}'), "{out:?}");
}

/// Removes SGR color sequences (`ESC [ digits ; ... m`) so any remaining ESC must have come from the input.
fn regex_free_strip(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            let rest: String = chars.clone().take_while(|c| *c != 'm').collect();
            if rest[1..].chars().all(|c| c.is_ascii_digit() || c == ';') {
                for _ in 0..=rest.chars().count() {
                    chars.next();
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}
