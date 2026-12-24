//! Shared finding type, file walking, SARIF and fingerprint helpers for the local scanners
//! (`secrets`, `container`, `k8s`, `agent mcp`, `report`). Mirrors `actions::Finding`.

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Owning module: `secrets`, `container`, `k8s`, `actions`, `agent`.
    pub module: &'static str,
    /// critical, high, medium or low.
    pub severity: &'static str,
    pub rule: String,
    pub file: String,
    pub line: usize,
    pub message: String,
    pub remediation: &'static str,
}

pub const SEVERITIES: [&str; 4] = ["critical", "high", "medium", "low"];

/// Findings at or above any of `fail_on` (e.g. `high` also matches `critical`).
pub fn violations(findings: &[Finding], fail_on: &[String]) -> usize {
    let rank = |s: &str| SEVERITIES.iter().position(|x| x.eq_ignore_ascii_case(s));
    let Some(threshold) = fail_on.iter().filter_map(|s| rank(s)).max() else {
        return 0;
    };
    findings.iter().filter(|f| rank(f.severity).is_some_and(|r| r <= threshold)).count()
}

/// Validate a `--fail-on` list; returns the normalized (lowercase) values.
pub fn parse_fail_on(fail_on: &[String]) -> Result<Vec<String>, String> {
    for s in fail_on {
        if !SEVERITIES.contains(&s.to_ascii_lowercase().as_str()) {
            return Err(format!("--fail-on {s:?}: expected one of {}", SEVERITIES.join(", ")));
        }
    }
    Ok(fail_on.iter().map(|s| s.to_ascii_lowercase()).collect())
}

/// `sha256:<hex>` of raw bytes. Findings carry this instead of the matched value.
pub fn fingerprint(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

/// Short fingerprint for messages (first 12 hex chars).
pub fn short_fingerprint(data: &[u8]) -> String {
    fingerprint(data)[..7 + 12].to_string()
}

/// Glob match supporting `*` (any run except `/`), `**` (any run), `?`.
/// A pattern without `/` also matches any single path segment.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    fn inner(p: &[u8], s: &[u8]) -> bool {
        if p.is_empty() {
            return s.is_empty();
        }
        if p.starts_with(b"**") {
            let rest = &p[2..];
            let rest = if rest.first() == Some(&b'/') { &rest[1..] } else { rest };
            return (0..=s.len()).any(|i| inner(rest, &s[i..]));
        }
        match p[0] {
            b'*' => (0..=s.len())
                .take_while(|&i| i == 0 || s[i - 1] != b'/')
                .any(|i| inner(&p[1..], &s[i..])),
            b'?' => !s.is_empty() && s[0] != b'/' && inner(&p[1..], &s[1..]),
            b => !s.is_empty() && s[0] == b && inner(&p[1..], &s[1..]),
        }
    }
    let path = path.trim_start_matches("./");
    inner(pattern.as_bytes(), path.as_bytes())
        || (!pattern.contains('/') && path.rsplit('/').next().is_some_and(|seg| inner(pattern.as_bytes(), seg.as_bytes())))
}

/// Skip files larger than this (ponytail: generated dumps rarely hold the secret you planted;
/// raise the cap if a real repo disagrees).
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Read a scannable file: `None` for unreadable, oversized (> `MAX_FILE_BYTES`) or binary
/// (NUL in the first 8 KiB) files. The read itself is capped, so a file growing after the
/// size check cannot exhaust memory.
pub fn read_capped(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(path).ok()?;
    let mut data = vec![];
    f.take(MAX_FILE_BYTES + 1).read_to_end(&mut data).ok()?;
    (data.len() as u64 <= MAX_FILE_BYTES && !data[..data.len().min(8192)].contains(&0)).then_some(data)
}

/// `read_capped` for UTF-8 text files.
pub fn read_text(path: &Path) -> Option<String> {
    String::from_utf8(read_capped(path)?).ok()
}

/// Recursively list files under `root` (a file yields itself), skipping VCS/build/vendor dirs.
/// Symlinks below `root` are never followed. Errors only when `root` itself does not exist.
pub fn walk(root: &Path) -> Result<Vec<PathBuf>, String> {
    const SKIP: &[&str] = &[".git", "target", "node_modules", "venv", ".venv", "dist", "build", "__pycache__"];
    fn go(dir: &Path, skip: &[&str], out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let ft = e.file_type().ok();
            if ft.is_some_and(|f| f.is_symlink()) {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if ft.is_some_and(|f| f.is_dir()) {
                if !skip.contains(&name.as_str()) {
                    go(&e.path(), skip, out);
                }
            } else if ft.is_some_and(|f| f.is_file()) {
                out.push(e.path());
            }
        }
    }
    if !root.exists() {
        return Err(format!("{}: no such file or directory", root.display()));
    }
    if root.is_file() {
        return Ok(vec![root.to_path_buf()]);
    }
    let mut out = vec![];
    go(root, SKIP, &mut out);
    Ok(out)
}

/// Relative display path when under `root`, else the path as-is. Scanning a single file
/// (`path == root`) yields its file name rather than an empty string.
pub fn display_path(root: &Path, path: &Path) -> String {
    let rel = match path.strip_prefix(root) {
        Ok(rel) if rel.as_os_str().is_empty() => path.file_name().map_or(path, Path::new),
        Ok(rel) => rel,
        Err(_) => path,
    };
    rel.to_string_lossy().replace('\\', "/")
}

/// Maps a finding to a 1-based line: the next unused occurrence of its needle text.
pub struct LineFinder<'a> {
    text: &'a str,
    seen: BTreeMap<String, usize>,
}

impl<'a> LineFinder<'a> {
    pub fn new(text: &'a str) -> Self {
        Self {
            text,
            seen: BTreeMap::new(),
        }
    }
    pub fn find(&mut self, needle: &str) -> usize {
        let n = self.seen.entry(needle.to_string()).or_default();
        let hit = self.text.lines().enumerate().filter(|(_, l)| l.contains(needle)).nth(*n);
        *n += 1;
        hit.map_or(1, |(i, _)| i + 1)
    }
}

/// 1-based line number of byte offset `at` in `data`.
pub fn line_at(data: &[u8], at: usize) -> usize {
    1 + data[..at.min(data.len())].iter().filter(|&&b| b == b'\n').count()
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// SARIF 2.1.0 log for a set of findings. Messages must already be free of secret values.
pub fn sarif(findings: &[Finding]) -> Value {
    let mut rules: BTreeMap<&str, (u8, &str)> = BTreeMap::new(); // rule -> (level rank, remediation)
    for f in findings {
        let rank = SEVERITIES.iter().position(|s| *s == f.severity).unwrap_or(3) as u8;
        rules.entry(f.rule.as_str()).or_insert((rank, f.remediation));
    }
    let level = |rank: u8| match rank {
        0 | 1 => "error",
        2 => "warning",
        _ => "note",
    };
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "capyshield",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/capyshield-hq/capyshield",
                "rules": rules.iter().map(|(id, (rank, help))| json!({
                    "id": id,
                    "shortDescription": { "text": *id },
                    "fullDescription": { "text": *help },
                    "help": { "text": *help },
                    "defaultConfiguration": { "level": level(*rank) },
                })).collect::<Vec<_>>(),
            }},
            "results": findings.iter().map(|f| json!({
                "ruleId": f.rule,
                "level": level(SEVERITIES.iter().position(|s| *s == f.severity).unwrap_or(3) as u8),
                "message": { "text": f.message },
                "locations": [{ "physicalLocation": {
                    "artifactLocation": { "uri": f.file },
                    "region": { "startLine": f.line.max(1) },
                }}],
            })).collect::<Vec<_>>(),
        }],
    })
}

/// Unique cooperating-module names present.
pub fn modules(findings: &[Finding]) -> BTreeSet<&'static str> {
    findings.iter().map(|f| f.module).collect()
}

/// Text from scanned files (names, keys, paths) made safe for a terminal or CI log: control characters
/// (ESC, CR, LF, BEL, ...) are shown escaped, so a crafted value cannot inject ANSI/OSC sequences or start
/// a new line that a CI runner parses as a workflow command (`::error ...`). JSON/SARIF/HTML have their
/// own escaping and must not use this.
pub fn term_safe(s: &str) -> String {
    // Bidi overrides and isolates (U+202A–202E, U+2066–2069) aren't control characters, but they reorder what a
    // terminal shows ("Trojan Source"), so they are escaped too.
    let unsafe_char = |c: char| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c) || ('\u{2066}'..='\u{2069}').contains(&c);
    if !s.chars().any(unsafe_char) {
        return s.to_string();
    }
    s.chars()
        .flat_map(|c| -> Box<dyn Iterator<Item = char>> {
            if unsafe_char(c) {
                Box::new(c.escape_default())
            } else {
                Box::new(std::iter::once(c))
            }
        })
        .collect()
}
