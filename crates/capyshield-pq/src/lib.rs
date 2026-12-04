//! Post-quantum readiness: classify hosts from observed TLS facts plus an active probe, gate CI, render outputs.

mod cbom;

use capyshield_proxy::{Event, TlsInfo, sni};
pub use cbom::cbom;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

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

fn conn_category(t: &TlsInfo, probe: Option<&Probe>) -> Category {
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
}

/// One host's category from its connections (TLS facts; None when the proxy saw none) and an optional probe.
pub fn categorize(conns: &[Option<TlsInfo>], probe: Option<&Probe>) -> Category {
    if let Some(c) = conns.iter().flatten().map(|t| conn_category(t, probe)).min() {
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

/// One row of the report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostResult {
    pub host: String,
    pub port: u16,
    pub category: Category,
    pub tls_version: Option<String>,
    pub group: Option<String>,
    pub cert_key: Option<String>,
    pub connections: u64,
    /// An active probe completed a handshake with this host.
    pub verified: bool,
}

/// TLS connections (protocol `https-*`) grouped by (host, port), sorted.
pub fn hosts_from_events(events: &[Event]) -> Vec<(String, u16, Vec<Option<TlsInfo>>)> {
    let mut hosts: BTreeMap<(String, u16), Vec<Option<TlsInfo>>> = BTreeMap::new();
    for e in events.iter().filter(|e| e.protocol.starts_with("https")) {
        hosts.entry((e.destination_host.clone(), e.port)).or_default().push(e.tls.clone());
    }
    hosts.into_iter().map(|((h, p), c)| (h, p, c)).collect()
}

/// A host's row. Version and group come from a connection that set its category (so the row explains itself),
/// else from the probe; the certificate key from MITM traffic, else from the probe.
pub fn summarize(host: String, port: u16, conns: &[Option<TlsInfo>], probe: Option<&Probe>) -> HostResult {
    let category = categorize(conns, probe);
    let seen = conns.iter().flatten();
    let shown = seen.clone().find(|t| conn_category(t, probe) == category && t.version.is_some());
    let (p_version, p_group, p_key) = match probe {
        Some(Probe::Ok { version, group, cert_key }) => (Some(*version), group.clone(), cert_key.clone()),
        _ => (None, None, None),
    };
    let (tls_version, group) = match shown {
        Some(t) => (t.version, t.group.clone()),
        None => (p_version, p_group),
    };
    HostResult {
        host,
        port,
        category,
        tls_version: tls_version.map(String::from),
        group,
        cert_key: seen.filter_map(|t| t.cert_key.clone()).next().or(p_key),
        connections: conns.len() as u64,
        verified: matches!(probe, Some(Probe::Ok { .. })),
    }
}

/// Measuring only: accepts any certificate, so hosts behind a private CA can be measured too. The result is never
/// used to trust the server, and no application data is ever sent.
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// One TLS handshake to `host:port` (SNI = host) with the same post-quantum-preferring rustls as the proxy, then close.
/// Connects directly, not through any proxy settings. Any failure or timeout is `Probe::Failed`.
pub async fn probe(host: &str, port: u16, timeout: Duration) -> Probe {
    let attempt = async {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth();
        let name = ServerName::try_from(host.to_string()).ok()?;
        let tcp = TcpStream::connect((host, port)).await.ok()?;
        let mut tls = TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.ok()?;
        let info = TlsInfo::from_conn(tls.get_ref().1, true);
        let _ = tls.shutdown().await; // close_notify only; no application data
        Some(Probe::Ok {
            version: info.version?,
            group: info.group,
            cert_key: info.cert_key,
        })
    };
    tokio::time::timeout(timeout, attempt).await.ok().flatten().unwrap_or(Probe::Failed)
}

/// Probes every target, 8 at a time, 5 s each.
pub async fn probe_all(targets: Vec<(String, u16)>) -> HashMap<(String, u16), Probe> {
    let limit = Arc::new(Semaphore::new(8));
    let mut set = JoinSet::new();
    for (host, port) in targets {
        let limit = limit.clone();
        set.spawn(async move {
            let _permit = limit.acquire_owned().await;
            let p = probe(&host, port, Duration::from_secs(5)).await;
            ((host, port), p)
        });
    }
    set.join_all().await.into_iter().collect()
}

/// Display order for counts and hints: best first, unknown last.
const ORDER: [Category; 6] = [
    Category::Pq,
    Category::Client,
    Category::Classical,
    Category::Server,
    Category::Legacy,
    Category::Unknown,
];

fn counts(results: &[HostResult]) -> String {
    let mut out = format!("{} TLS host(s)", results.len());
    let parts: Vec<String> = ORDER
        .iter()
        .map(|c| (c, results.iter().filter(|r| r.category == *c).count()))
        .filter(|(_, n)| *n > 0)
        .map(|(c, n)| format!("{n} {}", c.as_str()))
        .collect();
    if !parts.is_empty() {
        out += &format!(": {}", parts.join(", "));
    }
    out
}

fn cells(r: &HostResult) -> [String; 7] {
    let dash = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".into());
    [
        r.host.clone(),
        r.port.to_string(),
        dash(&r.tls_version),
        dash(&r.group),
        dash(&r.cert_key),
        r.category.as_str().into(),
        r.connections.to_string(),
    ]
}

/// Terminal table: a counts line, then one aligned row per host.
pub fn table(results: &[HostResult]) -> String {
    let mut out = format!("capyshield: {}\n", counts(results));
    if results.is_empty() {
        return out;
    }
    let head = ["host", "port", "tls", "group", "cert", "pq", "conns"].map(String::from);
    let rows: Vec<[String; 7]> = std::iter::once(head).chain(results.iter().map(cells)).collect();
    let width = |i: usize| rows.iter().map(|r| r[i].len()).max().unwrap_or(0);
    let widths: Vec<usize> = (0..7).map(width).collect();
    for r in &rows {
        let line: Vec<String> = r.iter().zip(&widths).map(|(c, w)| format!("{c:<w$}")).collect();
        out += line.join("  ").trim_end();
        out.push('\n');
    }
    out
}

/// One line per category present (pq needs none).
pub fn hints(results: &[HostResult]) -> Vec<String> {
    ORDER
        .iter()
        .filter(|c| results.iter().any(|r| r.category == **c))
        .filter_map(|c| {
            let hint = match c {
                Category::Pq => return None,
                Category::Client => "the server supports post-quantum key exchange; update the TLS library your tools use",
                Category::Server => "the server doesn't offer post-quantum key exchange yet; nothing to change on your side",
                Category::Legacy => "TLS 1.2 or older: no post-quantum key exchange is possible; ask the operator to enable TLS 1.3",
                Category::Classical => "classical key exchange; the probe couldn't reach the host to tell whose side it is",
                Category::Unknown => "the handshake wasn't readable (not TLS, or split across records)",
            };
            Some(format!("{}: {hint}", c.as_str()))
        })
        .collect()
}

/// Markdown for a PR comment: counts, the table, hints.
pub fn markdown(results: &[HostResult]) -> String {
    let mut md = format!("### Post-quantum readiness\n\n{}\n\n", counts(results));
    if !results.is_empty() {
        md += "| Host | Port | TLS | Group | Certificate | PQ | Connections |\n|---|---|---|---|---|---|---|\n";
        for r in results {
            md += &format!("| {} |\n", cells(r).join(" | "));
        }
        md.push('\n');
    }
    for h in hints(results) {
        md += &format!("- {h}\n");
    }
    md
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
