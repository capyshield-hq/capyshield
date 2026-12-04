//! Post-quantum readiness: classify hosts from observed TLS facts plus an active probe, gate CI, render outputs.

use capyshield_proxy::{TlsInfo, sni};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    // Most severe first: a host gets the minimum over its connections. Unknown sorts last on purpose.
    Legacy,
    Server,
    Classical,
    Client,
    Pq,
    Unknown,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Legacy => "legacy",
            Category::Server => "server",
            Category::Classical => "classical",
            Category::Client => "client",
            Category::Pq => "pq",
            Category::Unknown => "unknown",
        }
    }
}

/// Result of our own handshake to a host.
#[derive(Debug, Clone, PartialEq)]
pub enum Probe {
    Ok {
        version: &'static str,
        group: Option<String>,
        cert_key: Option<String>,
    },
    Failed,
}

impl Probe {
    fn is_pq(&self) -> bool {
        matches!(self, Probe::Ok { version: "1.3", group: Some(g), .. } if sni::is_pq_name(g))
    }
}

/// One host's category from its connections (TLS facts; None when the proxy saw none) and an optional probe.
pub fn categorize(conns: &[Option<TlsInfo>], probe: Option<&Probe>) -> Category {
    let worst = conns
        .iter()
        .flatten()
        .map(|t| {
            // ponytail: only MITM events carry cert_key (a handshake we made); add an explicit mode flag if that changes.
            let mitm = t.cert_key.is_some();
            match t.pq {
                "pq" if mitm && !t.client_offered_pq => Category::Client,
                "pq" => Category::Pq,
                "legacy" => Category::Legacy,
                "classical" if mitm => Category::Server,
                "classical" => match probe {
                    Some(p) if p.is_pq() => Category::Client,
                    Some(Probe::Ok { version: "1.3", .. }) => Category::Server,
                    _ => Category::Classical,
                },
                _ => Category::Unknown,
            }
        })
        .min();
    if let Some(c) = worst {
        return c;
    }
    // No TLS facts observed (probe-only mode, or no handshake reached the proxy): the probe decides.
    match probe {
        Some(p) if p.is_pq() => Category::Pq,
        Some(Probe::Ok { version: "1.3", .. }) => Category::Server,
        Some(Probe::Ok { .. }) => Category::Legacy,
        _ => Category::Unknown,
    }
}

/// `--fail-on` categories; anything else is an error so a typo can't make CI always pass.
pub fn parse_fail_on(s: &str) -> Result<Vec<Category>, String> {
    s.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(|x| match x {
            "client" => Ok(Category::Client),
            "server" => Ok(Category::Server),
            "legacy" => Ok(Category::Legacy),
            "classical" => Ok(Category::Classical),
            "unknown" => Ok(Category::Unknown),
            _ => Err(format!("--fail-on {x:?}: expected client, server, legacy, classical or unknown")),
        })
        .collect()
}
