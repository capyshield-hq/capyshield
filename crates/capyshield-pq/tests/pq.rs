use capyshield_pq::*;
use capyshield_proxy::TlsInfo;

fn tls(version: &'static str, group: &str, offered: bool, pq: &'static str) -> Option<TlsInfo> {
    Some(TlsInfo {
        version: Some(version),
        group: Some(group.into()),
        client_offered_pq: offered,
        cert_key: None,
        pq,
    })
}

fn probe(group: &str, version: &'static str) -> Probe {
    Probe::Ok {
        version,
        group: Some(group.into()),
        cert_key: Some("ECDSA P-256".into()),
    }
}

#[test]
fn categories() {
    let pq = probe("X25519MLKEM768", "1.3");
    assert_eq!(categorize(&[tls("1.3", "X25519MLKEM768", true, "pq")], None), Category::Pq);
    assert_eq!(categorize(&[tls("1.2", "", false, "legacy")], None), Category::Legacy);
    assert_eq!(categorize(&[tls("1.3", "x25519", false, "classical")], Some(&pq)), Category::Client);
    assert_eq!(
        categorize(&[tls("1.3", "x25519", true, "classical")], Some(&probe("x25519", "1.3"))),
        Category::Server
    );
    assert_eq!(
        categorize(&[tls("1.3", "x25519", false, "classical")], Some(&Probe::Failed)),
        Category::Classical
    );
    assert_eq!(categorize(&[None], None), Category::Unknown);
}

#[test]
fn mitm_upstream_leg_shows_server_readiness() {
    // MITM events carry the certificate key; their group is what the server chose for our post-quantum offer.
    let mitm = |group: &str, offered: bool, pq: &'static str| {
        let mut t = tls("1.3", group, offered, pq).unwrap();
        t.cert_key = Some("ECDSA P-256".into());
        Some(t)
    };
    assert_eq!(
        categorize(&[mitm("x25519", true, "classical")], Some(&Probe::Failed)),
        Category::Server
    );
    assert_eq!(categorize(&[mitm("X25519MLKEM768", false, "pq")], None), Category::Client);
    assert_eq!(categorize(&[mitm("X25519MLKEM768", true, "pq")], None), Category::Pq);
}

#[test]
fn worst_wins_and_unknown_only_when_alone() {
    let conns = [tls("1.3", "X25519MLKEM768", true, "pq"), tls("1.3", "x25519", false, "classical")];
    assert_eq!(categorize(&conns, Some(&probe("X25519MLKEM768", "1.3"))), Category::Client);
    let conns = [None, tls("1.3", "X25519MLKEM768", true, "pq")];
    assert_eq!(categorize(&conns, None), Category::Pq);
    let unreadable = Some(TlsInfo::new(None, None, true));
    assert_eq!(categorize(&[unreadable], Some(&probe("X25519MLKEM768", "1.3"))), Category::Unknown);
}

#[test]
fn probe_only() {
    assert_eq!(categorize(&[], Some(&probe("X25519MLKEM768", "1.3"))), Category::Pq);
    assert_eq!(categorize(&[], Some(&probe("x25519", "1.3"))), Category::Server);
    assert_eq!(categorize(&[], Some(&probe("x25519", "1.2"))), Category::Legacy);
    assert_eq!(categorize(&[], Some(&Probe::Failed)), Category::Unknown);
}

#[test]
fn fail_on_parsing() {
    assert_eq!(parse_fail_on("client,legacy").unwrap(), vec![Category::Client, Category::Legacy]);
    assert!(parse_fail_on("pq").is_err(), "pq is never a failure");
    assert!(parse_fail_on("clients").is_err(), "a typo is an error, not a silent pass");
}

fn event(host: &str, protocol: &'static str, tls: Option<TlsInfo>) -> capyshield_proxy::Event {
    capyshield_proxy::Event {
        timestamp: String::new(),
        destination_host: host.into(),
        port: 443,
        protocol,
        bytes_sent: 0,
        action: capyshield_proxy::Action::Allowed,
        rule_id: None,
        agent_id: None,
        tls,
    }
}

#[test]
fn hosts_group_tls_events_and_summary_explains_the_worst() {
    let events = [
        event("pypi.org", "https-sni", tls("1.3", "X25519MLKEM768", true, "pq")),
        event("a.example", "https-sni", tls("1.3", "X25519MLKEM768", true, "pq")),
        event("pypi.org", "https-sni", tls("1.3", "x25519", false, "classical")),
        event("plain.example", "http", None),
    ];
    let hosts = hosts_from_events(&events);
    assert_eq!(
        hosts.iter().map(|(h, p, c)| (h.as_str(), *p, c.len())).collect::<Vec<_>>(),
        [("a.example", 443, 1), ("pypi.org", 443, 2)]
    );
    let (host, port, conns) = hosts[1].clone();
    let r = summarize(host, port, &conns, Some(&probe("X25519MLKEM768", "1.3")));
    assert_eq!(r.category, Category::Client);
    assert_eq!(
        r.group.as_deref(),
        Some("x25519"),
        "the group shown is the one that set the category"
    );
    assert_eq!(r.cert_key.as_deref(), Some("ECDSA P-256"), "SNI mode gets the key from the probe");
    assert_eq!((r.connections, r.verified), (2, true));
    let r = summarize("gone.example".into(), 443, &[], Some(&Probe::Failed));
    assert_eq!((r.category, r.tls_version, r.verified), (Category::Unknown, None, false));
}

fn row(host: &str, category: Category, version: Option<&str>, group: Option<&str>, key: Option<&str>, conns: u64) -> HostResult {
    HostResult {
        host: host.into(),
        port: 443,
        category,
        tls_version: version.map(String::from),
        group: group.map(String::from),
        cert_key: key.map(String::from),
        connections: conns,
        verified: true,
    }
}

fn sample() -> Vec<HostResult> {
    vec![
        row("legacy.example.com", Category::Legacy, Some("1.2"), None, Some("RSA 2048"), 1),
        row(
            "slow.example.com",
            Category::Server,
            Some("1.3"),
            Some("secp256r1"),
            Some("ECDSA P-384"),
            1,
        ),
        row("pypi.org", Category::Client, Some("1.3"), Some("x25519"), Some("ECDSA P-256"), 3),
        row(
            "registry.npmjs.org",
            Category::Pq,
            Some("1.3"),
            Some("X25519MLKEM768"),
            Some("ECDSA P-256"),
            12,
        ),
        row("gone.example", Category::Unknown, None, None, None, 1),
    ]
}

#[test]
fn table_counts_and_rows() {
    let t = table(&sample());
    let lines: Vec<&str> = t.lines().collect();
    assert_eq!(lines[0], "capyshield: 5 TLS host(s): 1 pq, 1 client, 1 server, 1 legacy, 1 unknown");
    assert!(
        lines[1].starts_with("host") && lines[1].contains("cert") && lines[1].ends_with("conns"),
        "{t}"
    );
    let words = |host: &str| -> Vec<String> {
        let line = lines.iter().find(|l| l.starts_with(host)).unwrap();
        line.split_whitespace().map(String::from).collect()
    };
    assert_eq!(
        words("registry.npmjs.org"),
        ["registry.npmjs.org", "443", "1.3", "X25519MLKEM768", "ECDSA", "P-256", "pq", "12"]
    );
    assert_eq!(words("gone.example"), ["gone.example", "443", "-", "-", "-", "unknown", "1"]);
    assert_eq!(table(&[]), "capyshield: 0 TLS host(s)\n");
}

#[test]
fn one_hint_per_category_but_pq() {
    let h = hints(&sample());
    assert_eq!(h.len(), 4, "{h:?}");
    assert!(h.iter().any(|l| l.contains("update the TLS library your tools use")));
    assert!(h.iter().any(|l| l.contains("nothing to change on your side")));
    assert!(hints(&sample()[3..4]).is_empty());
}

#[test]
fn markdown_summary() {
    let md = markdown(&sample());
    assert!(md.starts_with("### Post-quantum readiness\n"), "{md}");
    assert!(md.contains("| Host | Port | TLS | Group | Certificate | PQ | Connections |"));
    assert!(md.contains("| registry.npmjs.org | 443 | 1.3 | X25519MLKEM768 | ECDSA P-256 | pq | 12 |"));
}

#[test]
fn cbom_is_cyclonedx_1_6_and_deterministic() {
    let doc = cbom(&sample(), "2026-12-04T10:00:00Z");
    assert_eq!(doc["bomFormat"], "CycloneDX");
    assert_eq!(doc["specVersion"], "1.6");
    assert!(doc["serialNumber"].as_str().unwrap().starts_with("urn:uuid:"));
    assert_eq!(doc["metadata"]["timestamp"], "2026-12-04T10:00:00Z");
    let comps = doc["components"].as_array().unwrap();
    let find = |r: &str| comps.iter().find(|c| c["bom-ref"] == r).unwrap_or_else(|| panic!("{r}: {doc:#}"));
    let kem = find("crypto/kex/X25519MLKEM768");
    assert_eq!(kem["type"], "cryptographic-asset");
    assert_eq!(kem["cryptoProperties"]["assetType"], "algorithm");
    assert_eq!(kem["cryptoProperties"]["algorithmProperties"]["primitive"], "kem");
    assert_eq!(kem["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 3);
    let x = find("crypto/kex/x25519");
    assert_eq!(x["cryptoProperties"]["algorithmProperties"]["primitive"], "key-agree");
    assert_eq!(x["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 0);
    assert_eq!(
        find("crypto/sig/RSA-2048")["cryptoProperties"]["algorithmProperties"]["primitive"],
        "signature"
    );
    let tls = find("crypto/protocol/tls-1.3");
    assert_eq!(tls["cryptoProperties"]["assetType"], "protocol");
    assert_eq!(tls["cryptoProperties"]["protocolProperties"]["type"], "tls");
    let svc = doc["services"].as_array().unwrap();
    assert_eq!(svc.len(), 5);
    let npm = svc.iter().find(|s| s["name"] == "registry.npmjs.org").unwrap();
    assert_eq!(npm["endpoints"], serde_json::json!(["https://registry.npmjs.org:443"]));
    let deps = doc["dependencies"].as_array().unwrap();
    let npm_deps = deps.iter().find(|d| d["ref"] == npm["bom-ref"]).unwrap();
    assert_eq!(
        npm_deps["dependsOn"],
        serde_json::json!(["crypto/kex/X25519MLKEM768", "crypto/protocol/tls-1.3", "crypto/sig/ECDSA-P-256"])
    );
    let mut reversed = sample();
    reversed.reverse();
    let again = cbom(&reversed, "2026-12-04T10:00:00Z");
    assert_eq!(serde_json::to_string(&doc).unwrap(), serde_json::to_string(&again).unwrap());
}
