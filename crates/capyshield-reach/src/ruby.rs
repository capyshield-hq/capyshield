use crate::Eco;
use regex::Regex;
use std::sync::LazyLock;

static RB_REQUIRE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\brequire\s*\(?\s*['"]([^'"]+)['"]"#).unwrap());

pub(crate) fn imports(text: &str) -> Vec<String> {
    RB_REQUIRE.captures_iter(text).flat_map(|c| ruby_names(&c[1])).collect()
}

/// Gems and their groups. Returns the gems `Bundler.require` loads: default group, not `require: false`.
pub(crate) fn gemfile(e: &mut Eco, text: &str) -> Vec<String> {
    let dev_groups = |spec: &str| {
        let groups: Vec<&str> = spec
            .split([',', ' ', '[', ']'])
            .map(|g| g.trim().trim_start_matches(':').trim_matches(['"', '\'']))
            .filter(|g| !g.is_empty() && *g != "do" && *g != "group" && *g != "groups")
            .collect();
        !groups.is_empty() && groups.iter().all(|g| matches!(*g, "development" | "test"))
    };
    let mut auto = vec![];
    let mut block_dev: Option<bool> = None;
    // `end # dev tools` still closes a group: drop comments (`#` never appears in a gem name or group).
    for line in text.lines().map(|l| l.split('#').next().unwrap_or("").trim()) {
        if let Some(spec) = line.strip_prefix("group ").filter(|_| line.ends_with(" do")) {
            block_dev = Some(dev_groups(spec.trim_end_matches(" do")));
            continue;
        }
        if line == "end" && block_dev.is_some() {
            block_dev = None;
            continue;
        }
        let Some(rest) = line.strip_prefix("gem ") else { continue };
        let Some(name) = rest.split(['\'', '"']).nth(1).map(str::to_ascii_lowercase) else {
            continue;
        };
        let inline = rest
            .split_once("group:")
            .or_else(|| rest.split_once("groups:"))
            .map(|(_, g)| dev_groups(g));
        if block_dev.unwrap_or(false) || inline.unwrap_or(false) {
            e.dev.insert(name);
        } else {
            // `Bundler.require(*Rails.groups)` loads the default group and the running environment's (production).
            if !rest.contains("require: false") && !rest.contains(":require => false") {
                auto.push(name.clone());
            }
            e.prod.insert(name);
        }
    }
    auto
}

pub(crate) fn gemfile_lock(e: &mut Eco, text: &str) {
    e.lock_needs_graph = true;
    let mut parent: Option<String> = None;
    for line in text.lines() {
        // `    name (version)`: four spaces for a locked gem, six for one of its dependencies (with or without a
        // version constraint).
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        let Some(name) = trimmed.split(' ').next().filter(|n| !n.is_empty()).map(str::to_ascii_lowercase) else {
            parent = None;
            continue;
        };
        match indent {
            4 if trimmed.contains(" (") => {
                e.locked_prod.insert(name.clone());
                parent = Some(name);
            }
            6 => {
                if let Some(p) = &parent {
                    e.graph.entry(p.clone()).or_default().push(name.clone());
                }
                e.locked_prod.insert(name);
            }
            _ => parent = None,
        }
    }
}

/// Names a `require "a/b-c"` (or a gem name) can match: letters and digits only, for the whole path and its first
/// segment, so `active_support` matches `activesupport` and `google/cloud/storage` matches `google-cloud-storage`.
// ponytail: name heuristic like Python's; add a table when a gem requires under an unrelated name.
pub(crate) fn ruby_names(name: &str) -> Vec<String> {
    let squash = |s: &str| {
        s.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let name = name.trim();
    let base = name.strip_prefix("ruby-").or_else(|| name.strip_suffix("-ruby")).unwrap_or(name);
    let mut out = vec![squash(name), squash(base), squash(name.split('/').next().unwrap_or(name))];
    out.retain(|s| !s.is_empty());
    out.dedup();
    out
}

static GEMSPEC_DEP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\.add_(runtime_|development_)?dependency\s*\(?\s*['"]([^'"]+)['"]"#).unwrap());

/// A gem library's `*.gemspec`: `add_dependency` / `add_runtime_dependency` are prod, `add_development_dependency`
/// dev.
pub(crate) fn gemspec(e: &mut Eco, text: &str) {
    for c in GEMSPEC_DEP.captures_iter(text) {
        let dev = c.get(1).is_some_and(|m| m.as_str() == "development_");
        (if dev { &mut e.dev } else { &mut e.prod }).insert(c[2].to_ascii_lowercase());
    }
}
