use crate::Eco;
use regex::Regex;
use std::sync::LazyLock;

static DART_IMPORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\b(?:import|export)\s+['"]package:([a-z0-9_]+)/"#).unwrap());

pub(crate) fn imports(text: &str) -> Vec<String> {
    DART_IMPORT.captures_iter(text).map(|c| c[1].to_string()).collect()
}

pub(crate) fn pubspec(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
    for (field, dev) in [("dependencies", false), ("dev_dependencies", true)] {
        for k in v.get(field).and_then(|d| d.as_mapping()).into_iter().flat_map(|m| m.keys()) {
            if let Some(k) = k.as_str() {
                (if dev { &mut e.dev } else { &mut e.prod }).insert(k.to_ascii_lowercase());
            }
        }
    }
    Ok(())
}

pub(crate) fn pubspec_lock(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
    for (k, p) in v.get("packages").and_then(|d| d.as_mapping()).into_iter().flatten() {
        let Some(k) = k.as_str() else { continue };
        let dev = p.get("dependency").and_then(|d| d.as_str()) == Some("direct dev");
        (if dev { &mut e.locked_dev } else { &mut e.locked_prod }).insert(k.to_ascii_lowercase());
    }
    Ok(())
}
