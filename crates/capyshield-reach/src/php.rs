use crate::Eco;
use regex::Regex;
use serde_json::Value as Json;
use std::sync::LazyLock;

static PHP_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([A-Za-z_]\w*(?:\\[A-Za-z_]\w*)+)").unwrap());

pub(crate) fn imports(text: &str) -> Vec<String> {
    PHP_NAME.captures_iter(text).map(|c| c[1].to_ascii_lowercase()).collect()
}

pub(crate) fn composer_json(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
    // `php`, `ext-*` and `lib-*` are platform requirements, not packages.
    let keys = |field: &str| -> Vec<String> {
        v.get(field)
            .and_then(Json::as_object)
            .into_iter()
            .flat_map(|o| o.keys())
            .filter(|k| k.contains('/'))
            .map(|k| k.to_ascii_lowercase())
            .collect()
    };
    e.prod.extend(keys("require"));
    e.dev.extend(keys("require-dev"));
    Ok(())
}

/// Locked packages, the namespaces each autoloads (how `use Vendor\Pkg\X` maps back to a package), and Laravel
/// packages that are auto-discovered (registered without any reference in app code).
pub(crate) fn composer_lock(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
    for (field, dev) in [("packages", false), ("packages-dev", true)] {
        for p in v.get(field).and_then(Json::as_array).into_iter().flatten() {
            let Some(name) = p.get("name").and_then(Json::as_str).map(str::to_ascii_lowercase) else {
                continue;
            };
            let prefixes: Vec<String> = ["psr-4", "psr-0"]
                .iter()
                .filter_map(|k| p.pointer(&format!("/autoload/{k}")).and_then(Json::as_object))
                .flat_map(|o| o.keys())
                .map(|ns| ns.trim_matches('\\').to_ascii_lowercase())
                .filter(|ns| !ns.is_empty())
                .map(|ns| format!("{ns}\\"))
                .collect();
            if !prefixes.is_empty() {
                e.namespaces.insert(name.clone(), prefixes);
            }
            if p.pointer("/extra/laravel").is_some() {
                e.auto_loaded.insert(name.clone(), "composer.lock (Laravel auto-discovery)".into());
            }
            // `autoload.files` are included on every request, whether or not code names the package.
            if p.pointer("/autoload/files").and_then(Json::as_array).is_some_and(|f| !f.is_empty()) {
                e.auto_loaded
                    .entry(name.clone())
                    .or_insert_with(|| "composer.lock (files autoload)".into());
            }
            (if dev { &mut e.locked_dev } else { &mut e.locked_prod }).insert(name);
        }
    }
    Ok(())
}
