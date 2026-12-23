use crate::Eco;
use regex::Regex;
use std::sync::LazyLock;

static MIX_DEP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\s*:(\w+)\s*,([^}]*)\}").unwrap());
static MIX_ONLY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"only:\s*(\[[^\]]*\]|:\w+)").unwrap());
static MIX_DEP_TUPLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{:(\w+),").unwrap());
static MIX_LOCK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?m)^\s*"(\w+)":\s*\{:(?:hex|git)"#).unwrap());

/// `{:dep, "~> 1.0", only: [:dev, :test]}` is dev; any other dep tuple is prod.
pub(crate) fn mix_exs(e: &mut Eco, text: &str) {
    for c in MIX_DEP.captures_iter(text) {
        let rest = &c[2];
        let is_dep = ["\"", "github:", "git:", "path:", "hex:", "only:", "override:"]
            .iter()
            .any(|t| rest.contains(t));
        if !is_dep {
            continue;
        }
        let dev = MIX_ONLY.captures(rest).is_some_and(|o| !o[1].contains(":prod"));
        (if dev { &mut e.dev } else { &mut e.prod }).insert(c[1].to_ascii_lowercase());
    }
}

/// `"plug": {:hex, :plug, "1.16.0", "…", [:mix], [{:mime, "~> 2.0", [hex: :mime, …]}, …], "hexpm", "…"}`: one
/// line per package, its dependencies as `{:name, ` tuples after the first.
pub(crate) fn mix_lock(e: &mut Eco, text: &str) {
    e.lock_needs_graph = true;
    for line in text.lines() {
        let Some(c) = MIX_LOCK.captures(line) else { continue };
        let name = c[1].to_ascii_lowercase();
        let deps = MIX_DEP_TUPLE
            .captures_iter(line)
            .map(|d| d[1].to_ascii_lowercase())
            .filter(|d| !matches!(d.as_str(), "hex" | "git" | "path"));
        e.graph.entry(name.clone()).or_default().extend(deps);
        e.locked_prod.insert(name);
    }
}
