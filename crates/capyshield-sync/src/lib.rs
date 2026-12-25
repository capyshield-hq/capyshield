//! Optional CapyShield Cloud client. Only used when the user passes `--sync` and a token is set;
//! nothing here runs otherwise. Payloads are metadata only (ids, purls, reachability facts,
//! blocked host/port/rule counts, post-quantum readiness per host), never request bodies or ENV values.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Uri};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::sync::Arc;
use tokio::net::TcpStream;

/// ENV names that hold the Cloud token; `guard`/`watch` strip them from the wrapped command.
pub const TOKEN_VARS: [&str; 2] = ["CAPYSHIELD_TOKEN", "CAPYSHIELD_API_KEY"];
pub const DEFAULT_API: &str = "https://api.capyshield.com";

/// The token travels as a Bearer header, so the API URL must be https; plain http is allowed only for a
/// loopback host (a local API during development).
pub fn check_api_url(url: &str) -> Result<(), String> {
    // Judge the host the way the HTTP client will read it (`http://evil.example?@localhost` has host evil.example).
    let uri: Option<Uri> = url.parse().ok();
    let host = uri.as_ref().and_then(|u| u.host());
    let ok = match (uri.as_ref().and_then(|u| u.scheme_str()), host) {
        (Some("https"), Some(_)) => true,
        (Some("http"), Some(h)) => matches!(h, "localhost" | "127.0.0.1" | "[::1]"),
        _ => false,
    };
    if ok {
        return Ok(());
    }
    Err(
        "CAPYSHIELD_API_URL must start with https:// (plain http is only allowed for localhost), so the token is never sent unencrypted"
            .into(),
    )
}
/// A non-2xx answer from the API; `retry_after` is the `Retry-After` header in seconds (sent with `429`).
#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub retry_after: Option<u64>,
    pub body: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The body is server-controlled and ends up in a terminal or CI log: escape control characters, cap the length.
        let body: String = self
            .body
            .chars()
            .take(300)
            .map(|c| {
                if c.is_control() {
                    c.escape_default().to_string()
                } else {
                    c.to_string()
                }
            })
            .collect();
        write!(f, "{}: {body}", self.status)
    }
}

impl std::error::Error for ApiError {}

/// A reply bigger than this is dropped, and the whole exchange gets this long, so a hostile server cannot hang or flood the CLI.
const MAX_RESPONSE_BYTES: usize = 1 << 20;
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub const MAX_PAYLOAD_BYTES: usize = 500 * 1024;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub struct Client {
    base: String,
    token: String,
    timeout: std::time::Duration,
}

impl Client {
    /// `CAPYSHIELD_TOKEN` (or `CAPYSHIELD_API_KEY`), endpoint override via `CAPYSHIELD_API_URL`.
    pub fn from_env() -> Result<Client, String> {
        let token = TOKEN_VARS
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|t| !t.is_empty()))
            .ok_or("--sync needs CAPYSHIELD_TOKEN (or CAPYSHIELD_API_KEY)")?;
        let base = std::env::var("CAPYSHIELD_API_URL").unwrap_or_else(|_| DEFAULT_API.into());
        check_api_url(&base)?;
        Ok(Client {
            base: base.trim_end_matches('/').to_string(),
            token,
            timeout: REQUEST_TIMEOUT,
        })
    }

    /// Team VEX rules for a project, in the same YAML/JSON shape as `.capyshield/vex-rules.yaml` (a top-level `rules:` list).
    pub async fn pull_vex_rules(&self, project: &str, repo_id: Option<&str>) -> Result<String, BoxError> {
        let body = self
            .request(
                Method::GET,
                &format!("/v1/vex/rules?project={project}{}", repo_query(repo_id)),
                None,
            )
            .await?;
        Ok(String::from_utf8(body.to_vec())?)
    }

    /// The project's issues dismissed in CapyShield Cloud: `{dismissals: [{module, rule, match}]}`.
    pub async fn pull_dismissals(&self, project: &str, repo_id: Option<&str>) -> Result<serde_json::Value, BoxError> {
        let body = self
            .request(
                Method::GET,
                &format!("/v1/reports/dismissals?project={project}{}", repo_query(repo_id)),
                None,
            )
            .await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Team egress policy for a project: `{allow_presets, allow_hosts, deny_hosts}`.
    pub async fn pull_egress_policy(&self, project: &str, repo_id: Option<&str>) -> Result<String, BoxError> {
        let body = self
            .request(
                Method::GET,
                &format!("/v1/egress/policy?project={project}{}", repo_query(repo_id)),
                None,
            )
            .await?;
        Ok(String::from_utf8(body.to_vec())?)
    }

    pub async fn push_vex(&self, payload: &Value) -> Result<Value, BoxError> {
        self.post("/v1/vex/sync", payload).await
    }

    /// Known vulnerabilities of these package URLs from CapyShield's OSV mirror (`POST /v1/osv/query`, at most 500 a
    /// call). Only package names and versions are sent.
    pub async fn osv_query(&self, purls: &[String]) -> Result<Value, BoxError> {
        self.post("/v1/osv/query", &serde_json::json!({ "purls": purls })).await
    }

    pub async fn push_egress_report(&self, payload: &Value) -> Result<Value, BoxError> {
        self.post("/v1/egress/report", payload).await
    }

    /// `{project, generated_at, cli_version, hosts: [{host, port, category, tls_version, group, cert_key,
    /// connections}]}`, up to 500 hosts. Returns `{ok}`, plus `dropped: true` when the team plan doesn't store it.
    pub async fn push_pq_report(&self, payload: &Value) -> Result<Value, BoxError> {
        self.post("/v1/pq/report", payload).await
    }

    /// Offline scanner report (`scan`, `secrets`, `container`, `k8s`, `agent`, `sbom`, `report`); returns `{run_id}`.
    pub async fn push_report(&self, payload: &Value) -> Result<Value, BoxError> {
        check_report_size(payload)?;
        self.post("/v1/reports/sync", payload).await
    }

    async fn post(&self, path: &str, payload: &Value) -> Result<Value, BoxError> {
        let body = check_size(payload)?;
        let resp = self.request(Method::POST, path, Some(body)).await?;
        Ok(serde_json::from_slice(&resp).unwrap_or(Value::Null))
    }

    async fn request(&self, method: Method, path: &str, body: Option<Vec<u8>>) -> Result<Bytes, BoxError> {
        tokio::time::timeout(self.timeout, self.request_inner(method, path, body))
            .await
            .map_err(|_| "the API did not answer in time")?
    }

    async fn request_inner(&self, method: Method, path: &str, body: Option<Vec<u8>>) -> Result<Bytes, BoxError> {
        let uri: Uri = format!("{}{path}", self.base).parse()?;
        let host = uri.host().ok_or("API URL has no host")?.to_string();
        let https = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let req = Request::builder()
            .method(method)
            .uri(uri.path_and_query().map_or("/", |p| p.as_str()))
            .header("host", &host)
            .header("authorization", format!("Bearer {}", self.token))
            .header("content-type", "application/json")
            .header("user-agent", concat!("capyshield/", env!("CARGO_PKG_VERSION")))
            .body(Full::new(Bytes::from(body.unwrap_or_default())))?;
        let tcp = TcpStream::connect((host.as_str(), port)).await?;
        let resp = if https {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from(host.clone())?;
            let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await?;
            send(tls, req).await?
        } else {
            send(tcp, req).await?
        };
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let bytes = http_body_util::Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await?
            .to_bytes();
        if !status.is_success() {
            return Err(ApiError {
                status: status.as_u16(),
                retry_after,
                body: String::from_utf8_lossy(&bytes).into_owned(),
            }
            .into());
        }
        Ok(bytes)
    }
}

/// `&repo_id=<hash>` when the CLI computed one (a hash of the git remote, never the remote itself).
fn repo_query(repo_id: Option<&str>) -> String {
    repo_id.map(|r| format!("&repo_id={r}")).unwrap_or_default()
}

pub fn check_size(payload: &Value) -> Result<Vec<u8>, BoxError> {
    let body = serde_json::to_vec(payload)?;
    if body.len() > MAX_PAYLOAD_BYTES {
        return Err(format!("sync payload is {} bytes, limit is {MAX_PAYLOAD_BYTES}", body.len()).into());
    }
    Ok(body)
}

/// `check_size` with advice on how to shrink a report.
pub fn check_report_size(payload: &Value) -> Result<Vec<u8>, BoxError> {
    check_size(payload).map_err(|e| {
        format!("{e}; shrink the report by scanning a smaller folder, adding --exclude globs (secrets scan), or dropping --send-paths")
            .into()
    })
}

async fn send<S>(stream: S, req: Request<Full<Bytes>>) -> Result<hyper::Response<hyper::body::Incoming>, BoxError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(conn);
    Ok(sender.send_request(req).await?)
}

#[cfg(test)]
mod tests {
    use super::check_api_url;

    #[test]
    fn token_only_goes_over_https_or_loopback() {
        for ok in [
            "https://api.capyshield.com",
            "http://localhost:8799",
            "http://127.0.0.1/",
            "http://[::1]:8080/v1",
        ] {
            assert!(check_api_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://api.capyshield.com",
            "http://localhost.evil.example",
            "http://user@evil.example",
            "http://evil.example/localhost",
            "ftp://localhost",
            "http://evil.example?@localhost",
            "http://evil.example#@localhost",
            "http://localhost:80@evil.example",
            "http://evil.example\\@localhost",
            "https://",
            "https:///x",
            "api.capyshield.com",
        ] {
            assert!(check_api_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn api_error_body_cannot_inject_terminal_escapes() {
        let e = super::ApiError {
            status: 500,
            retry_after: None,
            body: "\u{1b}]0;pwn\u{7}\nok ::error x".into(),
        };
        let shown = e.to_string();
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert!(shown.starts_with("500: "));
    }

    async fn serve(body_len: Option<usize>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            match body_len {
                Some(n) => {
                    let _ = s
                        .write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n\r\n").as_bytes())
                        .await;
                    let _ = s.write_all(&vec![b'a'; n]).await;
                }
                None => std::future::pending::<()>().await, // accepts, then never answers
            }
        });
        url
    }

    #[tokio::test]
    async fn oversized_response_is_refused() {
        let base = serve(Some(2 << 20)).await;
        let c = super::Client {
            base,
            token: "t".into(),
            timeout: std::time::Duration::from_secs(10),
        };
        assert!(c.request(super::Method::GET, "/x", None).await.is_err());
        let base = serve(Some(1000)).await;
        let c = super::Client {
            base,
            token: "t".into(),
            timeout: std::time::Duration::from_secs(10),
        };
        assert_eq!(c.request(super::Method::GET, "/x", None).await.unwrap().len(), 1000);
    }

    #[tokio::test]
    async fn silent_server_times_out() {
        let base = serve(None).await;
        let c = super::Client {
            base,
            token: "t".into(),
            timeout: std::time::Duration::from_millis(300),
        };
        let e = c.request(super::Method::GET, "/x", None).await.unwrap_err();
        assert!(e.to_string().contains("in time"), "{e}");
    }
}
