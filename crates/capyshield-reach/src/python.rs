use crate::Eco;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// PEP 503 normalized distribution name.
pub fn pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

pub(crate) fn pep508_name(req: &str) -> Option<String> {
    let end = req
        .trim()
        .find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c)))
        .unwrap_or(req.trim().len());
    let name = &req.trim()[..end];
    (!name.is_empty()).then(|| pep503(name))
}

pub(crate) fn requirements(e: &mut Eco, text: &str, dev: bool) {
    for line in text.lines().map(|l| l.split(" #").next().unwrap_or("").trim()) {
        if line.is_empty() || line.starts_with(['#', '-']) {
            continue;
        }
        if let Some(name) = pep508_name(line) {
            let (direct, locked) = if dev {
                (&mut e.dev, &mut e.locked_dev)
            } else {
                (&mut e.prod, &mut e.locked_prod)
            };
            direct.insert(name.clone());
            locked.insert(name);
        }
    }
}

/// poetry.lock, uv.lock, pdm.lock (`[[package]]`) and PEP 751 pylock.toml (`[[packages]]`).
pub(crate) fn python_lock(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    let packages = ["package", "packages"]
        .into_iter()
        .filter_map(|k| v.get(k).and_then(|p| p.as_array()));
    for p in packages.flatten() {
        let Some(name) = p.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        // uv.lock marks no package dev or prod; its `dependencies = [{ name = "x" }]` edges decide in `finish`.
        // Poetry's `[package.dependencies]` is a table of names.
        let deps: Vec<String> = match p.get("dependencies") {
            Some(toml::Value::Array(a)) => a.iter().filter_map(|d| d.get("name")?.as_str()).map(pep503).collect(),
            Some(toml::Value::Table(t)) => t.keys().map(|k| pep503(k)).collect(),
            _ => vec![],
        };
        e.graph.entry(pep503(name)).or_default().extend(deps);
        if p.get("category").is_none() && p.get("groups").is_none() {
            e.lock_needs_graph = true;
        }
        let category_dev = p.get("category").and_then(|c| c.as_str()) == Some("dev");
        let groups_dev = p
            .get("groups")
            .and_then(|g| g.as_array())
            // Poetry's main group is `main`, PDM's is `default`.
            .is_some_and(|g| !g.iter().any(|x| matches!(x.as_str(), Some("main" | "default"))));
        (if category_dev || groups_dev {
            &mut e.locked_dev
        } else {
            &mut e.locked_prod
        })
        .insert(pep503(name));
    }
    Ok(())
}

pub(crate) fn pyproject(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    let get = |path: &[&str]| path.iter().try_fold(&v, |cur, k| cur.get(k));
    let strings = |x: Option<&toml::Value>| -> Vec<String> {
        x.and_then(|a| a.as_array())
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str())
            .filter_map(pep508_name)
            .collect()
    };
    let keys = |x: Option<&toml::Value>| -> Vec<String> {
        x.and_then(|t| t.as_table())
            .into_iter()
            .flat_map(|t| t.keys())
            .filter(|k| *k != "python")
            .map(|k| pep503(k))
            .collect()
    };
    e.prod.extend(strings(get(&["project", "dependencies"])));
    for extra in get(&["project", "optional-dependencies"])
        .and_then(|t| t.as_table())
        .into_iter()
        .flat_map(|t| t.values())
    {
        e.prod.extend(strings(Some(extra)));
    }
    for group in get(&["dependency-groups"])
        .and_then(|t| t.as_table())
        .into_iter()
        .flat_map(|t| t.values())
    {
        e.dev.extend(strings(Some(group)));
    }
    e.dev.extend(strings(get(&["tool", "uv", "dev-dependencies"])));
    e.prod.extend(keys(get(&["tool", "poetry", "dependencies"])));
    e.dev.extend(keys(get(&["tool", "poetry", "dev-dependencies"])));
    for (name, group) in get(&["tool", "poetry", "group"]).and_then(|t| t.as_table()).into_iter().flatten() {
        let deps = keys(group.get("dependencies"));
        if name == "main" { e.prod.extend(deps) } else { e.dev.extend(deps) }
    }
    // Hatch environments (test, lint, docs, the default dev shell) never ship; the package's own deps are PEP 621.
    for env in get(&["tool", "hatch", "envs"])
        .and_then(|t| t.as_table())
        .into_iter()
        .flat_map(|t| t.values())
    {
        e.dev.extend(strings(env.get("dependencies")));
        e.dev.extend(strings(env.get("extra-dependencies")));
    }
    for group in get(&["tool", "pdm", "dev-dependencies"])
        .and_then(|t| t.as_table())
        .into_iter()
        .flat_map(|t| t.values())
    {
        e.dev.extend(strings(Some(group)));
    }
    e.dev.extend(strings(get(&["tool", "rye", "dev-dependencies"])));
    // Legacy Flit metadata.
    e.prod.extend(strings(get(&["tool", "flit", "metadata", "requires"])));
    for extra in get(&["tool", "flit", "metadata", "requires-extra"])
        .and_then(|t| t.as_table())
        .into_iter()
        .flat_map(|t| t.values())
    {
        e.prod.extend(strings(Some(extra)));
    }
    Ok(())
}

/// Pipenv: `[packages]` is prod, `[dev-packages]` dev.
pub(crate) fn pipfile(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    for (field, dev) in [("packages", false), ("dev-packages", true)] {
        for k in v.get(field).and_then(|t| t.as_table()).into_iter().flat_map(|t| t.keys()) {
            (if dev { &mut e.dev } else { &mut e.prod }).insert(pep503(k));
        }
    }
    Ok(())
}

/// Pipfile.lock: `default` is prod, `develop` dev.
pub(crate) fn pipfile_lock(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    for (field, dev) in [("default", false), ("develop", true)] {
        for k in v.get(field).and_then(|t| t.as_object()).into_iter().flat_map(|o| o.keys()) {
            (if dev { &mut e.locked_dev } else { &mut e.locked_prod }).insert(pep503(k));
        }
    }
    Ok(())
}

/// setuptools `setup.cfg`: `[options] install_requires` and `[options.extras_require]` are prod, `tests_require` and
/// `setup_requires` dev. Values are on the `key =` line or indented on the lines after it.
pub(crate) fn setup_cfg(e: &mut Eco, text: &str) {
    let (mut section, mut key) = (String::new(), String::new());
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(['#', ';']) {
            continue;
        }
        let value = if trimmed.starts_with('[') {
            section = trimmed.trim_matches(['[', ']']).trim().to_string();
            continue;
        } else if !line.starts_with([' ', '\t']) {
            let Some((k, v)) = trimmed.split_once('=') else { continue };
            key = k.trim().to_string();
            v.trim()
        } else {
            trimmed
        };
        let dev = match (section.as_str(), key.as_str()) {
            ("options", "install_requires") | ("options.extras_require", _) => false,
            ("options", "tests_require" | "setup_requires") => true,
            _ => continue,
        };
        if let Some(name) = pep508_name(value) {
            (if dev { &mut e.dev } else { &mut e.prod }).insert(name);
        }
    }
}

static SETUP_PY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\b(install_requires|tests_require|setup_requires)\s*=\s*\[(.*?)\]").unwrap());
static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"["']([^"']+)["']"#).unwrap());

/// setuptools `setup.py`: literal `install_requires=[...]` lists (prod) and `tests_require`/`setup_requires` (dev).
pub(crate) fn setup_py(e: &mut Eco, text: &str) {
    for c in SETUP_PY.captures_iter(text) {
        let dev = &c[1] != "install_requires";
        for q in QUOTED.captures_iter(&c[2]).filter_map(|q| pep508_name(&q[1])) {
            (if dev { &mut e.dev } else { &mut e.prod }).insert(q);
        }
    }
}

/// conda `environment.yml`: conda specs (`numpy=1.26`, `conda-forge::numpy`) and the nested `pip:` list, all prod.
pub(crate) fn conda_env(e: &mut Eco, text: &str) -> Result<(), String> {
    let v: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
    let specs = v.get("dependencies").and_then(|d| d.as_sequence()).into_iter().flatten();
    for spec in specs {
        let names: Vec<&str> = match spec.get("pip").and_then(|p| p.as_sequence()) {
            Some(pip) => pip.iter().filter_map(|p| p.as_str()).collect(),
            None => spec.as_str().into_iter().collect(),
        };
        for n in names {
            let n = n.rsplit("::").next().unwrap_or(n);
            if let Some(name) = pep508_name(n).filter(|n| n != "python" && n != "pip") {
                e.prod.insert(name);
            }
        }
    }
    Ok(())
}

/// Top-level module names from `import a.b, c` / `from a.b import c` lines (relative imports skipped).
pub(crate) fn imports(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines().map(str::trim_start) {
        let modules: Vec<&str> = if let Some(rest) = line.strip_prefix("import ") {
            rest.split(',').filter_map(|m| m.split_whitespace().next()).collect()
        } else if let Some(rest) = line.strip_prefix("from ") {
            rest.split_whitespace().next().into_iter().collect()
        } else {
            continue;
        };
        for m in modules.into_iter().filter(|m| !m.starts_with('.')) {
            let top = m.split('.').next().unwrap_or(m).trim_end_matches(['(', ';']);
            if !top.is_empty() {
                out.insert(top.to_ascii_lowercase());
            }
        }
    }
    out
}

/// Import names a distribution may be imported as.
// ponytail: name heuristics + a small table; read site-packages top_level.txt if this misses too often.
pub(crate) fn module_candidates(dist: &str) -> Vec<String> {
    const TABLE: &[(&str, &str)] = &[
        ("beautifulsoup4", "bs4"),
        ("pillow", "pil"),
        ("opencv-python", "cv2"),
        ("opencv-python-headless", "cv2"),
        ("opencv-contrib-python", "cv2"),
        ("scikit-learn", "sklearn"),
        ("scikit-image", "skimage"),
        ("pycryptodome", "crypto"),
        ("pycryptodomex", "cryptodome"),
        ("attrs", "attr"),
        ("gitpython", "git"),
        ("protobuf", "google"),
        ("grpcio", "grpc"),
        ("mysqlclient", "mysqldb"),
        ("pyzmq", "zmq"),
        ("pywin32", "win32api"),
        ("setuptools", "pkg_resources"),
        ("ruamel-yaml", "ruamel"),
        ("faiss-cpu", "faiss"),
        ("opensearch-py", "opensearchpy"),
        ("discord-py", "discord"),
        ("python-telegram-bot", "telegram"),
        ("pymupdf", "fitz"),
        ("pdfminer-six", "pdfminer"),
        ("google-api-python-client", "googleapiclient"),
        ("pymongo", "bson"),
        ("msgpack-python", "msgpack"),
        ("tensorflow-gpu", "tensorflow"),
        ("pyyaml", "yaml"),
    ];
    let mut out = vec![dist.replace('-', "_")];
    for (prefix_or_suffix, is_prefix) in [
        ("python-", true),
        ("py", true),
        ("-python", false),
        ("-binary", false),
        ("-py", false),
    ] {
        let stripped = if is_prefix {
            dist.strip_prefix(prefix_or_suffix)
        } else {
            dist.strip_suffix(prefix_or_suffix)
        };
        out.extend(stripped.filter(|s| !s.is_empty()).map(|s| s.replace('-', "_")));
    }
    for ns in ["google", "azure", "zope", "jaraco"] {
        if dist.starts_with(&format!("{ns}-")) {
            out.push(ns.into());
        }
    }
    out.extend(TABLE.iter().filter(|(d, _)| *d == dist).map(|(_, m)| m.to_string()));
    out
}
