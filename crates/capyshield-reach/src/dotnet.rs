use crate::Eco;
use regex::Regex;
use serde_json::Value as Json;
use std::sync::LazyLock;

static CS_USING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*(?:global\s+using\s+(?:static\s+)?|using\s+(?:static\s+)?|open\s+|Imports\s+)([A-Za-z_][\w.]*)|<Using\s+Include="([^"]+)""#)
        .unwrap()
});

static NUGET_REF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<(PackageReference|package)\b([^>]*?)(?:/>|>(.*?)</(?:PackageReference|package)>)"#).unwrap());
static XML_ATTR_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\b(?:Include|id)\s*=\s*"([^"]+)""#).unwrap());

/// `<PackageReference Include="X">` in project files and `<package id="X">` in packages.config. Only
/// `developmentDependency="true"` is dev: `PrivateAssets="all"` just stops the package flowing to projects that
/// reference this one, and its runtime assets still ship in this project's output.
pub(crate) fn dotnet_project(e: &mut Eco, text: &str) {
    for c in NUGET_REF.captures_iter(text) {
        let attrs = c.get(2).map_or("", |m| m.as_str());
        let Some(id) = XML_ATTR_ID.captures(attrs).map(|a| a[1].to_ascii_lowercase()) else {
            continue;
        };
        let body = format!("{attrs} {}", c.get(3).map_or("", |m| m.as_str())).to_ascii_lowercase();
        let dev = body.contains("developmentdependency=\"true\"");
        (if dev { &mut e.dev } else { &mut e.prod }).insert(id);
    }
    // `<Using Include="X" />` is an implicit `using` for every file in the project.
    for ns in imports(text) {
        e.imports.entry(ns).or_default().insert("project file <Using>".into());
    }
}

pub(crate) fn nuget_lock(e: &mut Eco, text: &str) -> Result<(), String> {
    e.lock_needs_graph = true;
    let v: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
    for framework in v.get("dependencies").and_then(Json::as_object).into_iter().flat_map(|o| o.values()) {
        for (name, p) in framework.as_object().into_iter().flatten() {
            if p.get("type").and_then(Json::as_str) != Some("Project") {
                let name = name.to_ascii_lowercase();
                let deps = p.get("dependencies").and_then(Json::as_object).into_iter().flat_map(|d| d.keys());
                e.graph
                    .entry(name.clone())
                    .or_default()
                    .extend(deps.map(|d| d.to_ascii_lowercase()));
                e.locked_prod.insert(name);
            }
        }
    }
    Ok(())
}

pub(crate) fn imports(text: &str) -> Vec<String> {
    CS_USING
        .captures_iter(text)
        .filter_map(|c| c.get(1).or(c.get(2)))
        .map(|m| m.as_str().to_ascii_lowercase())
        .collect()
}
