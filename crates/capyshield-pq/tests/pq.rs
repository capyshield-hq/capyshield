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
    assert!(parse_fail_on("clinet").is_err());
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
