//! Network rules of the updater: HTTPS only, a fixed list of GitHub hosts, at most 5
//! redirects (each checked against the list), short timeouts, a fixed User-Agent without
//! user or computer names, no cookies and no GitHub login.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;

/// The only hosts the updater talks to. `objects.githubusercontent.com` and
/// `release-assets.githubusercontent.com` are where release downloads redirect to
/// (checked against GitHub in December 2026: `release-assets.…`; `objects.…` is the
/// older target).
pub const HOSTS: &[&str] = &["api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"];
pub const MAX_REDIRECTS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Total time for one API request (release JSON, manifest, signature).
const API_TIMEOUT: Duration = Duration::from_secs(20);
/// Total time for one installer download (at most 200 MiB).
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// A download that receives nothing for this long has failed.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a waiting download looks at the cancel flag.
const CANCEL_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    /// The URL or a redirect leaves the allowed hosts, or is not HTTPS.
    Refused,
    /// The answer is larger than the limit of the request.
    TooLarge,
    /// The server answered with a non-success status.
    Status(u16),
    /// No connection, timeout, TLS failure, broken transfer.
    Network,
    /// The download was cancelled, or its receiver stopped it.
    Stopped,
}

/// Receives a download piece by piece; `false` stops the transfer ([`NetError::Stopped`]).
pub type Sink<'a> = dyn FnMut(&[u8]) -> bool + Send + 'a;

/// One GET of at most `limit` bytes. `HttpFetch` in the app, a fake in tests.
#[async_trait]
pub trait Fetch: Send + Sync {
    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, NetError>;
    /// One streamed GET of at most `limit` bytes, handed to `sink` as it arrives. `cancel`
    /// stops it also while no data arrives.
    async fn download(&self, url: &str, limit: u64, cancel: &AtomicBool, sink: &mut Sink<'_>) -> Result<(), NetError>;
}

/// May the updater send a request to `url`? HTTPS on the default port to one of
/// [`HOSTS`], without user info. Test builds (`update-test`) also allow plain HTTP to
/// `127.0.0.1`, for a local test server.
pub fn allowed(url: &reqwest::Url) -> bool {
    let no_user = url.username().is_empty() && url.password().is_none();
    #[cfg(feature = "update-test")]
    if url.scheme() == "http" && url.host_str() == Some("127.0.0.1") && no_user {
        return true;
    }
    // `port()` is `None` for the scheme's default port, also when written out (`:443`).
    url.scheme() == "https" && url.port().is_none() && no_user && url.host_str().is_some_and(|h| HOSTS.contains(&h))
}

/// `RAK-Updater/<version>`.
pub fn user_agent() -> String {
    format!("RAK-Updater/{}", env!("CARGO_PKG_VERSION"))
}

/// The real client: reqwest with rustls (ring, OS certificate store).
pub struct HttpFetch {
    client: reqwest::Client,
}

impl HttpFetch {
    /// Client for API calls (release JSON, manifest, signature): 20 s in total.
    pub fn new() -> Result<HttpFetch, NetError> {
        // reqwest is built without its own crypto provider (no aws-lc); use ring, which
        // russh and IronRDP use already. Installing fails harmlessly if one is set.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            // rustls 0.23.48 deprecates ring's provider because it has no post-quantum key
            // exchange. Kept on purpose (user decision 2026-12-09): an update is trusted
            // through the ed25519 signature of its manifest, not through TLS, and the
            // downloads are public, so the missing PQ key exchange costs no confidentiality
            // that matters here. aws-lc-rs would bring the aws-lc-sys C build back in.
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            let _ = provider.install_default();
        }
        let policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() > MAX_REDIRECTS {
                attempt.error("too many redirects")
            } else if !allowed(attempt.url()) {
                attempt.error("redirect leaves the allowed hosts")
            } else {
                attempt.follow()
            }
        });
        let client = reqwest::Client::builder()
            .user_agent(user_agent())
            .redirect(policy)
            .referer(false)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(API_TIMEOUT)
            .https_only(cfg!(not(feature = "update-test")))
            .build()
            .map_err(|_| NetError::Network)?;
        Ok(HttpFetch { client })
    }
}

fn net_error(e: reqwest::Error) -> NetError {
    if e.is_redirect() {
        NetError::Refused
    } else {
        NetError::Network
    }
}

/// The URL, if the updater may request it.
fn checked_url(url: &str) -> Result<reqwest::Url, NetError> {
    let url = reqwest::Url::parse(url).map_err(|_| NetError::Refused)?;
    if allowed(&url) {
        Ok(url)
    } else {
        Err(NetError::Refused)
    }
}

/// Returns once `cancel` is set.
async fn cancelled(cancel: &AtomicBool) {
    while !cancel.load(Ordering::SeqCst) {
        tokio::time::sleep(CANCEL_POLL).await;
    }
}

#[async_trait]
impl Fetch for HttpFetch {
    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, NetError> {
        let url = checked_url(url)?;
        let mut req = self.client.get(url.clone());
        if url.host_str() == Some("api.github.com") {
            req = req.header(reqwest::header::ACCEPT, "application/vnd.github+json").header("X-GitHub-Api-Version", "2022-11-28");
        }
        let mut resp = req.send().await.map_err(net_error)?;
        if !resp.status().is_success() {
            return Err(NetError::Status(resp.status().as_u16()));
        }
        if resp.content_length().is_some_and(|n| n > limit as u64) {
            return Err(NetError::TooLarge);
        }
        // Read in pieces and stop as soon as the answer passes the limit.
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(net_error)? {
            if body.len() + chunk.len() > limit {
                return Err(NetError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn download(&self, url: &str, limit: u64, cancel: &AtomicBool, sink: &mut Sink<'_>) -> Result<(), NetError> {
        let url = checked_url(url)?;
        // Same client and redirect rules; only the total time is longer than for the API.
        let send = self.client.get(url).timeout(DOWNLOAD_TIMEOUT).send();
        let mut resp = tokio::select! {
            r = send => r.map_err(net_error)?,
            () = cancelled(cancel) => return Err(NetError::Stopped),
        };
        if !resp.status().is_success() {
            return Err(NetError::Status(resp.status().as_u16()));
        }
        if resp.content_length().is_some_and(|n| n > limit) {
            return Err(NetError::TooLarge);
        }
        let mut received: u64 = 0;
        loop {
            let chunk = tokio::select! {
                c = tokio::time::timeout(STALL_TIMEOUT, resp.chunk()) => c.map_err(|_| NetError::Network)?.map_err(net_error)?,
                () = cancelled(cancel) => return Err(NetError::Stopped),
            };
            let Some(chunk) = chunk else { return Ok(()) };
            received += chunk.len() as u64;
            if received > limit {
                return Err(NetError::TooLarge);
            }
            if !sink(&chunk) {
                return Err(NetError::Stopped);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> bool {
        allowed(&reqwest::Url::parse(s).unwrap())
    }

    #[test]
    fn only_allowed_https_hosts() {
        for h in HOSTS {
            assert!(ok(&format!("https://{h}/x")), "{h}");
        }
        assert!(ok("https://api.github.com:443/repos"), "the default port written out");
        assert!(!ok("http://api.github.com/repos"));
        assert!(!ok("https://evil.example/x"));
        assert!(!ok("https://github.com.evil.example/x"));
        assert!(!ok("https://api.github.com:8443/x"));
        assert!(!ok("https://user@github.com/x"));
        assert!(!ok("ftp://github.com/x"));
        #[cfg(feature = "update-test")]
        assert!(ok("http://127.0.0.1:8787/repos/x"));
        #[cfg(not(feature = "update-test"))]
        assert!(!ok("http://127.0.0.1:8787/repos/x"));
        assert!(!ok("http://localhost:8787/repos/x"));
    }

    #[test]
    fn user_agent_names_only_the_updater_and_version() {
        assert_eq!(user_agent(), format!("RAK-Updater/{}", env!("CARGO_PKG_VERSION")));
    }

    /// Needs the internet: TLS (ring + OS certificate store), User-Agent and host rules
    /// against the real GitHub API. Run with `-- --ignored live_github`.
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn live_github_api_answers_over_tls() {
        let f = HttpFetch::new().unwrap();
        let body = f.get("https://api.github.com/repos/rust-lang/rust/releases/latest", 1024 * 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(v["tag_name"].is_string());
        // A release download redirects to GitHub's asset host, which must be on the list.
        let sums = f.get("https://github.com/cli/cli/releases/download/v2.40.0/gh_2.40.0_checksums.txt", 64 * 1024).await.unwrap();
        assert!(!sums.is_empty());
    }

    /// A tiny HTTP/1.1 server on 127.0.0.1 that answers every request with `reply`.
    #[cfg(feature = "update-test")]
    async fn serve(reply: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let reply = reply.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(&reply).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[cfg(feature = "update-test")]
    #[tokio::test]
    async fn http_fetch_reads_within_the_limit_and_refuses_more() {
        let body = vec![b'a'; 1000];
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n".to_vec();
        reply.extend_from_slice(&body);
        let base = serve(reply).await;
        let f = HttpFetch::new().unwrap();
        assert_eq!(f.get(&format!("{base}/a"), 1000).await.unwrap(), body);
        assert_eq!(f.get(&format!("{base}/a"), 999).await, Err(NetError::TooLarge));
    }

    #[cfg(feature = "update-test")]
    #[tokio::test]
    async fn http_fetch_stops_a_body_without_length_past_the_limit() {
        let mut reply = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        reply.extend(std::iter::repeat_n(b'b', 5000));
        let base = serve(reply).await;
        let f = HttpFetch::new().unwrap();
        assert_eq!(f.get(&format!("{base}/b"), 4096).await, Err(NetError::TooLarge));
    }

    #[cfg(feature = "update-test")]
    #[tokio::test]
    async fn http_download_streams_within_the_limit_and_stops_on_cancel() {
        let body = vec![b'd'; 3000];
        let mut reply = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        reply.extend_from_slice(&body);
        let base = serve(reply).await;
        let f = HttpFetch::new().unwrap();
        let no = AtomicBool::new(false);
        let mut got = Vec::new();
        f.download(&format!("{base}/d"), 3000, &no, &mut |c: &[u8]| {
            got.extend_from_slice(c);
            true
        })
        .await
        .unwrap();
        assert_eq!(got, body);
        // A body without length past the limit stops.
        assert_eq!(f.download(&format!("{base}/d"), 2999, &no, &mut |_: &[u8]| true).await, Err(NetError::TooLarge));
        // The receiver stops it.
        assert_eq!(f.download(&format!("{base}/d"), 3000, &no, &mut |_: &[u8]| false).await, Err(NetError::Stopped));
        // Cancelled before anything arrives.
        let yes = AtomicBool::new(true);
        assert_eq!(f.download(&format!("{base}/d"), 3000, &yes, &mut |_: &[u8]| true).await, Err(NetError::Stopped));
        // Same host rules as `get`.
        assert_eq!(f.download("https://evil.example/x.msi", 3000, &no, &mut |_: &[u8]| true).await, Err(NetError::Refused));
        let base = serve(
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        )
        .await;
        assert_eq!(f.download(&format!("{base}/r"), 3000, &no, &mut |_: &[u8]| true).await, Err(NetError::Refused));
        // A declared length above the limit is refused before reading.
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Length: 3000\r\nConnection: close\r\n\r\n".to_vec();
        reply.extend_from_slice(&body);
        let base = serve(reply).await;
        assert_eq!(f.download(&format!("{base}/l"), 100, &no, &mut |_: &[u8]| panic!("nothing read")).await, Err(NetError::TooLarge));
    }

    #[cfg(feature = "update-test")]
    #[tokio::test]
    async fn http_fetch_refuses_redirects_off_the_list_and_error_statuses() {
        let base = serve(
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        )
        .await;
        let f = HttpFetch::new().unwrap();
        assert_eq!(f.get(&format!("{base}/r"), 100).await, Err(NetError::Refused));
        let base = serve(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()).await;
        assert_eq!(f.get(&format!("{base}/n"), 100).await, Err(NetError::Status(404)));
        assert_eq!(f.get("https://evil.example/x", 100).await, Err(NetError::Refused));
    }

    /// Redirects `/0` -> `/1` -> ... -> `/last`, which answers 200. Counts the requests.
    #[cfg(feature = "update-test")]
    async fn serve_chain(last: usize) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let i: usize = req.split_whitespace().nth(1).and_then(|p| p.trim_start_matches('/').parse().ok()).unwrap_or(0);
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let reply = if i >= last {
                        "HTTP/1.1 200 OK
Content-Length: 2
Connection: close

ok"
                        .to_string()
                    } else {
                        format!(
                            "HTTP/1.1 302 Found
Location: http://{addr}/{}
Content-Length: 0
Connection: close

",
                            i + 1
                        )
                    };
                    let _ = s.write_all(reply.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), hits)
    }

    #[cfg(feature = "update-test")]
    #[tokio::test]
    async fn http_fetch_refuses_a_redirect_chain_longer_than_the_maximum() {
        use std::sync::atomic::Ordering;
        let f = HttpFetch::new().unwrap();
        // The longest allowed chain: MAX_REDIRECTS redirects, then the answer.
        let (base, hits) = serve_chain(MAX_REDIRECTS).await;
        assert_eq!(f.get(&format!("{base}/0"), 100).await.unwrap(), b"ok");
        assert_eq!(hits.load(Ordering::SeqCst), MAX_REDIRECTS + 1);
        // One redirect more is refused at the last hop, and the client stops following.
        let (base, hits) = serve_chain(MAX_REDIRECTS + 1).await;
        assert_eq!(f.get(&format!("{base}/0"), 100).await, Err(NetError::Refused));
        assert_eq!(hits.load(Ordering::SeqCst), MAX_REDIRECTS + 1);
        let no = AtomicBool::new(false);
        let (base, _) = serve_chain(MAX_REDIRECTS + 1).await;
        assert_eq!(f.download(&format!("{base}/0"), 100, &no, &mut |_: &[u8]| true).await, Err(NetError::Refused));
    }
}
