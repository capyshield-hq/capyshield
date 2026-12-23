use crate::Eco;

/// `require` lines: `// indirect` modules are transitive, the rest direct. Go has no dev dependencies.
pub(crate) fn go_mod(e: &mut Eco, text: &str) {
    let mut in_block = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with("require (") || line == "require(" {
            in_block = true;
            continue;
        }
        if in_block && line.starts_with(')') {
            in_block = false;
            continue;
        }
        let spec = if in_block { Some(line) } else { line.strip_prefix("require ") };
        let Some(spec) = spec else { continue };
        let Some(name) = spec.split_whitespace().next().filter(|n| !n.starts_with("//")) else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        e.locked_prod.insert(name.clone());
        if !spec.contains("// indirect") {
            e.prod.insert(name);
        }
    }
}

/// Import paths from `import "a"` and `import ( alias "b" )` blocks.
pub(crate) fn imports(text: &str) -> Vec<String> {
    let quoted = |l: &str| {
        let s = l.find('"')?;
        let n = l[s + 1..].find('"')?;
        Some(l[s + 1..s + 1 + n].to_ascii_lowercase())
    };
    let mut out = vec![];
    let mut in_block = false;
    for line in text.lines().map(str::trim) {
        if in_block {
            if line.starts_with(')') {
                in_block = false;
            } else if !line.starts_with("//") {
                out.extend(quoted(line));
            }
        } else if let Some(rest) = line.strip_prefix("import").filter(|r| r.starts_with([' ', '\t', '(', '"'])) {
            let rest = rest.trim_start();
            if rest.starts_with('(') {
                in_block = true;
                out.extend(quoted(rest));
            } else {
                out.extend(quoted(rest));
            }
        }
    }
    out
}
