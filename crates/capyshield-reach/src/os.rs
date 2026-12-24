use crate::Eco;
use std::collections::HashSet;

const INSTALLERS: &[&[&str]] = &[
    &["apt-get", "install"],
    &["apt", "install"],
    &["apk", "add"],
    &["yum", "install"],
    &["dnf", "install"],
    &["microdnf", "install"],
    &["tdnf", "install"],
    &["zypper", "install"],
    &["zypper", "in"],
];

/// The image's name without registry, path, tag or digest: `docker.io/library/nginx:1.27-alpine` -> `nginx`.
pub(crate) fn image_name(image: &str) -> String {
    let image = image.split('@').next().unwrap_or(image);
    let last = image.rsplit('/').next().unwrap_or(image);
    last.split(':').next().unwrap_or(last).to_ascii_lowercase()
}

/// Program names a command runs: basenames of every word, `["/usr/sbin/nginx", "-g", ...]` -> `nginx`.
pub(crate) fn command_words(cmd: &str) -> Vec<String> {
    cmd.split(|c: char| c.is_whitespace() || "[]\",;&|()'".contains(c))
        .filter(|w| !w.is_empty() && !w.starts_with('-'))
        .map(|w| w.rsplit('/').next().unwrap_or(w).to_ascii_lowercase())
        .collect()
}

/// Installed packages (`apt-get install`, `apk add`, ...) and base images are `prod`; what the final stage runs
/// (`CMD`/`ENTRYPOINT`, or the base image's own program when the stage sets neither) goes into `imports`.
pub(crate) fn dockerfile(e: &mut Eco, rel: &str, text: &str) {
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut stages: HashSet<String> = HashSet::new();
    let (mut base, mut runs): (Option<String>, Vec<String>) = (None, vec![]);
    for line in joined.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let Some((instr, args)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        match instr.to_ascii_uppercase().as_str() {
            "FROM" => {
                let mut words = args.split_whitespace().filter(|w| !w.starts_with("--"));
                let image = words.next().unwrap_or_default();
                if let (Some(as_kw), Some(alias)) = (words.next(), words.next())
                    && as_kw.eq_ignore_ascii_case("as")
                {
                    stages.insert(alias.to_ascii_lowercase());
                }
                let name = image_name(image);
                base = (!stages.contains(&image.to_ascii_lowercase()) && name != "scratch").then(|| name.clone());
                if let Some(b) = &base {
                    e.prod.insert(b.clone());
                }
                runs.clear();
            }
            "RUN" => {
                for cmd in args.split([';', '|']).flat_map(|c| c.split("&&")) {
                    let words: Vec<&str> = cmd.split_whitespace().filter(|w| *w != "sudo").collect();
                    let Some(at) = INSTALLERS
                        .iter()
                        .find_map(|inst| words.windows(inst.len()).position(|w| w == *inst).map(|i| i + inst.len()))
                    else {
                        continue;
                    };
                    for pkg in words[at..].iter().filter(|w| !w.starts_with('-') && !w.starts_with('$')) {
                        let name = pkg.split(['=', '~']).next().unwrap_or(pkg).trim_matches(['"', '\'']);
                        if !name.is_empty() {
                            e.prod.insert(name.to_ascii_lowercase());
                        }
                    }
                }
            }
            "CMD" | "ENTRYPOINT" => runs.extend(command_words(args)),
            _ => {}
        }
    }
    let file = format!("{rel} (CMD/ENTRYPOINT)");
    if runs.is_empty() {
        runs.extend(base);
    }
    for w in runs {
        e.imports.entry(w).or_default().insert(file.clone());
    }
}

/// `image: nginx:1.27` in a Compose file: that image and its program run.
pub(crate) fn compose(e: &mut Eco, rel: &str, text: &str) {
    for line in text.lines().map(str::trim) {
        let Some(image) = line.strip_prefix("image:") else { continue };
        let name = image_name(image.trim().trim_matches(['"', '\'']));
        if !name.is_empty() {
            e.prod.insert(name.clone());
            e.imports.entry(name).or_default().insert(format!("{rel} (image)"));
        }
    }
}
