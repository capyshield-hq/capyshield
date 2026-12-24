use crate::Eco;
use regex::Regex;
use serde_json::Value as Json;
use std::sync::LazyLock;

static JS_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:\bfrom|\bimport|\brequire(?:\.resolve)?)\s*\(?\s*['"]([^'"\s]+)['"]"#).unwrap());

pub(crate) fn imports(text: &str) -> Vec<String> {
    JS_IMPORT.captures_iter(text).filter_map(|c| node_package(&c[1])).collect()
}

pub(crate) fn node_manifest(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let keys = |field: &str| {
        v.get(field)
            .and_then(Json::as_object)
            .into_iter()
            .flat_map(|o| o.keys().map(|k| k.to_ascii_lowercase()))
    };
    e.prod.extend(
        keys("dependencies")
            .chain(keys("optionalDependencies"))
            .chain(keys("peerDependencies")),
    );
    e.dev.extend(keys("devDependencies"));
    // Packages executed through npm scripts (`next build`) run in prod without being imported.
    // ponytail: matches bin name == package name only; map package.json "bin" fields if that misses.
    let scripts = v.get("scripts").and_then(Json::as_object).into_iter().flatten();
    let prod_scripts = scripts.filter(|(name, _)| {
        !["test", "lint", "format", "pretest", "posttest"]
            .iter()
            .any(|p| name.starts_with(p))
    });
    for script in prod_scripts.filter_map(|(_, s)| s.as_str()) {
        for word in script
            .split(|c: char| c.is_whitespace() || ";&|()".contains(c))
            .filter(|w| !w.is_empty())
        {
            e.imports
                .entry(word.to_ascii_lowercase())
                .or_default()
                .insert("package.json#scripts".into());
        }
    }
    Ok(())
}

pub(crate) fn npm_lock(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let is_dev =
        |p: &Json| p.get("dev").and_then(Json::as_bool).unwrap_or(false) || p.get("devOptional").and_then(Json::as_bool).unwrap_or(false);
    if let Some(pkgs) = v.get("packages").and_then(Json::as_object) {
        for (path, p) in pkgs {
            if let Some((_, name)) = path.rsplit_once("node_modules/") {
                let set = if is_dev(p) { &mut e.locked_dev } else { &mut e.locked_prod };
                set.insert(name.to_ascii_lowercase());
            }
        }
    } else {
        // lockfileVersion 1: nested "dependencies" trees.
        let mut stack = vec![&v];
        while let Some(node) = stack.pop() {
            for (name, p) in node.get("dependencies").and_then(Json::as_object).into_iter().flatten() {
                let set = if is_dev(p) { &mut e.locked_dev } else { &mut e.locked_prod };
                set.insert(name.to_ascii_lowercase());
                stack.push(p);
            }
        }
    }
    Ok(())
}

pub(crate) fn pnpm_lock(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
    for (key, p) in v.get("packages").and_then(|p| p.as_mapping()).into_iter().flatten() {
        let Some(key) = key.as_str() else { continue };
        let k = key.trim_start_matches('/');
        let k = k.split('(').next().unwrap_or(k);
        // v6+/v9: name@version, v5: name/version
        let name = match k.get(1..).and_then(|r| r.find('@')) {
            Some(i) => &k[..=i],
            None => k.rsplit_once('/').map_or(k, |(n, _)| n),
        };
        let dev = p.get("dev").and_then(|d| d.as_bool()).unwrap_or(false);
        (if dev { &mut e.locked_dev } else { &mut e.locked_prod }).insert(name.to_ascii_lowercase());
    }
    Ok(())
}

pub(crate) fn yarn_lock(e: &mut Eco, text: &str) {
    for line in text.lines().filter(|l| !l.starts_with([' ', '\t', '#']) && l.ends_with(':')) {
        for spec in line.trim_end_matches(':').split(", ") {
            let spec = spec.trim_matches('"');
            if let Some(i) = spec
                .get(1..)
                .and_then(|r| r.find('@'))
                .map(|i| i + 1)
                .filter(|_| !spec.starts_with("__"))
            {
                e.locked_prod.insert(spec[..i].to_ascii_lowercase());
            }
        }
    }
}

/// `lodash/fp` -> `lodash`, `@scope/pkg/x` -> `@scope/pkg`; relative paths, URLs and `node:` builtins -> None.
pub(crate) fn node_package(spec: &str) -> Option<String> {
    // Deno: `npm:lodash@4/fp` is the npm package; `jsr:` packages aren't npm.
    let spec = spec.strip_prefix("npm:").unwrap_or(spec);
    if spec.starts_with(['.', '/', '#', '~']) || spec.starts_with("node:") || spec.starts_with("jsr:") || spec.contains("://") {
        return None;
    }
    let mut parts = spec.split('/');
    let first = parts.next()?;
    let name = if first.starts_with('@') {
        format!("{first}/{}", parts.next()?)
    } else {
        first.to_string()
    };
    // `name@version` (Deno specifiers): drop the version, keeping a scope's leading `@`.
    let name = match name.get(1..).and_then(|r| r.find('@')) {
        Some(i) => name[..=i].to_string(),
        None => name,
    };
    Some(name.to_ascii_lowercase())
}

static BUN_PACKAGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?m)^\s*"((?:@[^"/]+/)?[^"@/]+)":\s*\["#).unwrap());

/// Bun's text lockfile (`bun.lock`, JSONC): every `"name": [...]` entry under `packages`. The binary `bun.lockb` isn't
/// read; package.json still gives the direct and dev scope.
pub(crate) fn bun_lock(e: &mut Eco, text: &str) {
    let packages = text.split_once("\"packages\"").map_or("", |(_, rest)| rest);
    for c in BUN_PACKAGE.captures_iter(packages) {
        e.locked_prod.insert(c[1].to_ascii_lowercase());
    }
}

/// Packages a framework loads itself, so app code never imports them: Next.js renders with `react-dom` and resizes
/// images with `sharp`, Nuxt auto-imports `vue`. Counted as used when the framework is a production dependency.
// ponytail: a fixed table for the common frameworks; read the framework's own package.json if this misses.
const IMPLIED: &[(&str, &[&str])] = &[
    ("next", &["react", "react-dom", "sharp", "styled-jsx", "@next/env"]),
    ("gatsby", &["react", "react-dom"]),
    ("@remix-run/react", &["react", "react-dom"]),
    ("@react-router/dev", &["react", "react-dom"]),
    ("expo", &["react", "react-native"]),
    ("react-native", &["react"]),
    ("nuxt", &["vue", "vue-router"]),
    ("@sveltejs/kit", &["svelte"]),
    ("@angular/core", &["rxjs", "zone.js"]),
];

pub(crate) fn implied(e: &mut Eco) {
    for (framework, packages) in IMPLIED {
        if e.prod.contains(*framework) {
            for p in *packages {
                e.auto_loaded
                    .entry(p.to_string())
                    .or_insert_with(|| format!("loaded by {framework}"));
            }
        }
    }
}

/// Packages a source file uses by its file type alone: JSX compiles to `react/jsx-runtime` calls, `.vue` and
/// `.svelte` files to their framework's runtime.
pub(crate) fn implied_by_extension(ext: &str) -> Option<&'static str> {
    match ext {
        "jsx" | "tsx" => Some("react"),
        "vue" => Some("vue"),
        "svelte" => Some("svelte"),
        _ => None,
    }
}
