use crate::{Eco, Ecosystem, normalize};
use regex::Regex;
use std::sync::LazyLock;

static RS_PATH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*::").unwrap());
static RS_USE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:use|extern\s+crate)\s+(?:::)?(\w+)").unwrap());

pub(crate) fn imports(text: &str) -> Vec<String> {
    RS_PATH
        .captures_iter(text)
        .chain(RS_USE.captures_iter(text))
        .map(|c| c[1].to_ascii_lowercase())
        .collect()
}

pub(crate) fn cargo_toml(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut tables: Vec<&toml::Value> = vec![&v];
    tables.extend(v.get("target").and_then(|t| t.as_table()).into_iter().flat_map(|t| t.values()));
    for t in tables {
        for (field, dev) in [("dependencies", false), ("build-dependencies", false), ("dev-dependencies", true)] {
            for (key, spec) in t.get(field).and_then(|d| d.as_table()).into_iter().flatten() {
                // `alias = { package = "real-name" }`: the code `use`s the alias, scanners report the real name.
                let real = spec.get("package").and_then(|p| p.as_str()).unwrap_or(key);
                let set = if dev { &mut e.dev } else { &mut e.prod };
                set.insert(normalize(Ecosystem::Rust, real));
                // ponytail: a renamed crate counts as used; map alias -> real name if that hides too little.
                if real != key {
                    e.auto_loaded
                        .insert(normalize(Ecosystem::Rust, real), format!("Cargo.toml (renamed to {key})"));
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn cargo_lock(e: &mut Eco, text: &str) -> Result<(), String> {
    e.lock_needs_graph = true;
    let v: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    for p in v.get("package").and_then(|p| p.as_array()).into_iter().flatten() {
        if let Some(name) = p.get("name").and_then(|n| n.as_str()) {
            let name = normalize(Ecosystem::Rust, name);
            // `dependencies = ["serde", "syn 2.0.1"]`: the name is the first word.
            let deps = p.get("dependencies").and_then(|d| d.as_array()).into_iter().flatten();
            let deps = deps
                .filter_map(|d| d.as_str()?.split(' ').next())
                .map(|d| normalize(Ecosystem::Rust, d));
            e.graph.entry(name.clone()).or_default().extend(deps);
            e.locked_prod.insert(name);
        }
    }
    Ok(())
}
