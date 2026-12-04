//! The active probe against local rustls servers: one post-quantum capable, one limited to X25519.

use capyshield_pq::{Probe, probe, probe_all};
use capyshield_proxy::Ca;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

/// A TLS server with a leaf for `localhost` from a fresh (untrusted) CA; `classical` limits it to X25519.
async fn tls_server(classical: bool) -> SocketAddr {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (cert, key) = Ca::generate().unwrap().leaf("localhost").unwrap();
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
                let _ = a.accept(s).await;
            });
        }
    });
    addr
}

fn ok(group: &str) -> Probe {
    Probe::Ok {
        version: "1.3",
        group: Some(group.into()),
        cert_key: Some("ECDSA P-256".into()),
    }
}

#[tokio::test]
async fn probes_pq_and_classical_servers_without_trusting_them() {
    let (pq, classical) = (tls_server(false).await, tls_server(true).await);
    let t = Duration::from_secs(5);
    assert_eq!(probe("127.0.0.1", pq.port(), t).await, ok("X25519MLKEM768"));
    assert_eq!(probe("localhost", classical.port(), t).await, ok("x25519"));
}

#[tokio::test]
async fn closed_port_fails_and_probe_all_covers_every_target() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    assert_eq!(probe("127.0.0.1", closed.port(), Duration::from_secs(5)).await, Probe::Failed);
    let pq = tls_server(false).await;
    let all = probe_all(vec![("127.0.0.1".into(), pq.port()), ("127.0.0.1".into(), closed.port())]).await;
    assert_eq!(all[&("127.0.0.1".to_string(), pq.port())], ok("X25519MLKEM768"));
    assert_eq!(all[&("127.0.0.1".to_string(), closed.port())], Probe::Failed);
}
