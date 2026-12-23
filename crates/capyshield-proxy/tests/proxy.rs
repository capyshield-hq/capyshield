use capyshield_policy::Config;
use capyshield_policy::Scan;
use capyshield_proxy::sni;
use capyshield_proxy::*;
use capyshield_scanner::Scanner;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

async fn upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });
    addr
}

async fn guard(yaml: &str) -> (Arc<Guard>, SocketAddr) {
    let cfg = Config::parse(yaml).unwrap();
    let scanner = Scanner::new(&Scan::default(), [("AWS_SECRET_ACCESS_KEY".to_string(), SECRET.to_string())]);
    let g = Guard::new(cfg, scanner, None, None);
    let addr = g.listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
    (g, addr)
}

async fn raw(proxy: SocketAddr, req: String) -> String {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
    out
}

fn post(up: SocketAddr, host: &str, body: &str) -> String {
    format!(
        "POST http://{up}/upload HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn enforce_blocks_env_secret_and_allows_clean_traffic() {
    let up = upstream().await;
    let (g, proxy) = guard("mode: enforce").await;
    let ok = raw(proxy, post(up, &up.to_string(), "hello")).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let leaked = raw(
        proxy,
        post(
            up,
            &up.to_string(),
            &format!("k={}", SECRET.replace('/', "%2F").replace('+', "%2B")),
        ),
    )
    .await;
    assert!(leaked.starts_with("HTTP/1.1 403"), "{leaked}");
    let ev = g.events();
    assert_eq!(ev[1].action, Action::Blocked);
    assert_eq!(ev[1].rule_id.as_deref(), Some("secret_leak:env:AWS_SECRET_ACCESS_KEY"));
}

#[tokio::test]
async fn allowlist_deny_and_audit_mode() {
    let up = upstream().await;
    let (g, proxy) = guard("mode: enforce\negress:\n  allow_hosts: ['registry.npmjs.org']").await;
    assert!(raw(proxy, post(up, &up.to_string(), "x")).await.starts_with("HTTP/1.1 403"));
    assert_eq!(g.events()[0].rule_id.as_deref(), Some("disallowed_host:not_in_allow_hosts"));
    let connect = raw(
        proxy,
        "CONNECT webhook.site:443 HTTP/1.1\r\nHost: webhook.site:443\r\nConnection: close\r\n\r\n".into(),
    )
    .await;
    assert!(connect.starts_with("HTTP/1.1 403"), "{connect}");

    let (g, proxy) = guard("mode: audit\negress:\n  allow_hosts: ['registry.npmjs.org']").await;
    assert!(raw(proxy, post(up, &up.to_string(), SECRET)).await.starts_with("HTTP/1.1 200"));
    assert_eq!(g.events()[0].action, Action::Audited);
}

#[tokio::test]
async fn payload_limit_applies_to_unknown_hosts() {
    let up = upstream().await;
    let (_, proxy) = guard("mode: enforce\negress:\n  max_outbound_bytes: 10").await;
    assert!(
        raw(proxy, post(up, &up.to_string(), &"a".repeat(11)))
            .await
            .starts_with("HTTP/1.1 403")
    );
    assert!(raw(proxy, post(up, &up.to_string(), "short")).await.starts_with("HTTP/1.1 200"));
}

/// A local TLS server (leaf for `localhost` from a fresh CA) that answers "ok"; `classical` limits it to X25519.
async fn tls_server(classical: bool) -> (SocketAddr, Ca) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = Ca::generate().unwrap();
    let (cert, key) = ca.leaf("localhost").unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if classical {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    }
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let a = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut t) = a.accept(s).await {
                    let _ = t.write_all(b"ok").await;
                    let _ = t.shutdown().await;
                }
            });
        }
    });
    (addr, ca)
}

/// CONNECT through the proxy, then a TLS handshake that trusts `ca`; returns what the server sent.
async fn tls_via_proxy(proxy: SocketAddr, target: SocketAddr, ca: &Ca) -> String {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).unwrap())
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = vec![];
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&head));
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect("localhost".try_into().unwrap(), s)
        .await
        .unwrap();
    let mut out = String::new();
    let _ = tls.read_to_string(&mut out).await;
    out
}

#[tokio::test]
async fn sni_tunnel_records_post_quantum_key_exchange() {
    let (up, ca) = tls_server(false).await;
    let (g, proxy) = guard("mode: audit").await;
    assert_eq!(tls_via_proxy(proxy, up, &ca).await, "ok");
    let ev = g.events();
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(
        ev[0].tls,
        Some(TlsInfo {
            version: Some("1.3"),
            group: Some("X25519MLKEM768".into()),
            client_offered_pq: true,
            cert_key: None,
            pq: "pq",
        })
    );
}

#[tokio::test]
async fn sni_tunnel_records_classical_server() {
    let (up, ca) = tls_server(true).await;
    let (g, proxy) = guard("mode: audit").await;
    assert_eq!(tls_via_proxy(proxy, up, &ca).await, "ok");
    let tls = g.events()[0].tls.clone().unwrap();
    assert_eq!(tls.group.as_deref(), Some("x25519"));
    assert_eq!((tls.pq, tls.client_offered_pq), ("classical", true));
}

#[tokio::test]
async fn plain_http_has_no_tls_facts() {
    let up = upstream().await;
    let (g, proxy) = guard("mode: audit").await;
    raw(proxy, post(up, &up.to_string(), "x")).await;
    assert_eq!(g.events()[0].tls, None);
}

#[test]
fn parses_real_client_hello() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let mut conn = rustls::ClientConnection::new(cfg, "example.com".try_into().unwrap()).unwrap();
    let mut hello = vec![];
    conn.write_tls(&mut hello).unwrap();
    assert_eq!(sni::parse(&hello), sni::Hello::Sni(Some("example.com".into())));
    assert_eq!(sni::client_groups(&hello).unwrap()[0], 0x11EC, "rustls offers X25519MLKEM768 first");
    assert_eq!(sni::parse(&hello[..3]), sni::Hello::NeedMore);
    assert_eq!(sni::parse(b"GET / HTTP/1.1\r\n"), sni::Hello::NotTls);
}

// Post-quantum key exchange: with the aws-lc-rs provider both sides offer and prefer the hybrid X25519MLKEM768, so a
// handshake between our own client and server configs (the proxy's upstream and MITM sides) must pick it.
#[test]
fn tls_negotiates_post_quantum_key_exchange() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = Ca::generate().unwrap();
    let (cert, key) = ca.leaf("example.com").unwrap();
    let server = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject;
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).unwrap())
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut c = rustls::ClientConnection::new(Arc::new(client), "example.com".try_into().unwrap()).unwrap();
    let mut s = rustls::ServerConnection::new(Arc::new(server)).unwrap();
    let mut server_flight = vec![];
    while c.is_handshaking() || s.is_handshaking() {
        let mut buf = vec![];
        c.write_tls(&mut buf).unwrap();
        s.read_tls(&mut buf.as_slice()).unwrap();
        s.process_new_packets().unwrap();
        let mut buf = vec![];
        s.write_tls(&mut buf).unwrap();
        c.read_tls(&mut buf.as_slice()).unwrap();
        c.process_new_packets().unwrap();
        if server_flight.is_empty() {
            server_flight = buf;
        }
    }
    let group = c.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);
    // What MITM mode records for its upstream leg.
    assert_eq!(
        TlsInfo::from_conn(&c, true),
        TlsInfo {
            version: Some("1.3"),
            group: Some("X25519MLKEM768".into()),
            client_offered_pq: true,
            cert_key: Some("ECDSA P-256".into()),
            pq: "pq",
        }
    );
    // The same handshake, read off the wire the way SNI mode does.
    assert_eq!(
        sni::parse_server_hello(&server_flight),
        sni::ServerHello::Hello {
            version: "1.3",
            group: Some(0x11EC)
        }
    );
}

#[test]
fn names_certificate_keys() {
    use rcgen::{CertificateParams, KeyPair, RsaKeySize};
    let name = |key: KeyPair| {
        let cert = CertificateParams::new(vec!["example.com".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        cert_key(cert.der())
    };
    assert_eq!(
        name(KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()).as_deref(),
        Some("ECDSA P-256")
    );
    assert_eq!(
        name(KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap()).as_deref(),
        Some("ECDSA P-384")
    );
    assert_eq!(
        name(KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap()).as_deref(),
        Some("Ed25519")
    );
    assert_eq!(
        name(KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, RsaKeySize::_2048).unwrap()).as_deref(),
        Some("RSA 2048")
    );
    assert_eq!(cert_key(b"not a certificate"), None);
}

// MITM: the client leg's offered groups are recorded per request. The upstream here is closed (a local server can't
// chain to the proxy's webpki roots), so the server side is "unknown"; `tls_negotiates_post_quantum_key_exchange`
// covers what a successful upstream handshake records.
#[tokio::test]
async fn mitm_records_client_offered_groups() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = Ca::generate().unwrap();
    let client_ca = Ca::load(&ca.cert_pem, &ca.key_pem).unwrap();
    let cfg = Config::parse("mode: audit\negress:\n  tls_inspection: mitm").unwrap();
    let g = Guard::new(cfg, Scanner::new(&Scan::default(), []), Some(ca), None);
    let proxy = g.listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();

    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_slice(client_ca.cert_pem.as_bytes()).unwrap())
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let target = format!("localhost:{}", closed.port());
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = vec![];
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.unwrap());
    }
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect("localhost".try_into().unwrap(), s)
        .await
        .unwrap();
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    let _ = tls.read_to_string(&mut out).await;
    assert!(out.starts_with("HTTP/1.1 502"), "{out}");
    let ev = g.events();
    assert_eq!(ev[0].protocol, "https-mitm");
    assert_eq!(ev[0].tls, Some(TlsInfo::new(None, None, true)));
}

#[test]
fn ca_issues_leaf_certs() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = Ca::generate().unwrap();
    let reloaded = Ca::load(&ca.cert_pem, &ca.key_pem).unwrap();
    let (a, _) = reloaded.leaf("example.com").unwrap();
    let (b, _) = reloaded.leaf("127.0.0.1").unwrap();
    assert_ne!(a, b);
}
