//! Fake RDP server for the connection tests: X.224 negotiation and TLS with generated
//! certificates. After TLS it only counts what the client sends (CredSSP would start
//! there) and closes. Enough to test the certificate policy and "no credentials before
//! the certificate is accepted"; the real login is tested against a Windows host.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What the server answers to the client's X.224 Connection Request.
#[derive(Clone, Copy)]
pub enum Select {
    /// PROTOCOL_HYBRID (CredSSP).
    Hybrid,
    /// PROTOCOL_SSL only.
    Ssl,
    /// RDP_NEG_FAILURE with this code.
    Failure(u32),
}

#[derive(Clone)]
pub struct TestCert {
    pub der: CertificateDer<'static>,
    key: Arc<PrivatePkcs8KeyDer<'static>>,
}

/// A self-signed certificate for `localhost`/127.0.0.1, different on every call.
pub fn self_signed() -> TestCert {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    TestCert {
        der: ck.cert.der().clone(),
        key: Arc::new(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der())),
    }
}

#[derive(Default)]
pub struct Counters {
    pub connections: AtomicUsize,
    pub tls_ok: AtomicUsize,
    pub bytes_after_tls: AtomicUsize,
}

pub struct FakeRdp {
    pub port: u16,
    pub counters: Arc<Counters>,
}

impl FakeRdp {
    pub fn connections(&self) -> usize {
        self.counters.connections.load(Ordering::SeqCst)
    }
    pub fn tls_ok(&self) -> usize {
        self.counters.tls_ok.load(Ordering::SeqCst)
    }
    /// The server task counts a TLS session a moment after the client is done with it.
    pub async fn tls_ok_eventually(&self, n: usize) -> usize {
        for _ in 0..100 {
            if self.tls_ok() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.tls_ok()
    }
    pub fn bytes_after_tls(&self) -> usize {
        self.counters.bytes_after_tls.load(Ordering::SeqCst)
    }
}

/// Start the server. Connection `n` uses `certs[n]` (the last one repeats).
pub async fn start(select: Select, certs: Vec<TestCert>) -> FakeRdp {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counters = Arc::new(Counters::default());
    let c = counters.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let n = c.connections.fetch_add(1, Ordering::SeqCst);
            let cert = certs[n.min(certs.len() - 1)].clone();
            tokio::spawn(serve(tcp, select, cert, c.clone()));
        }
    });
    FakeRdp { port, counters }
}

fn connection_confirm(select: Select) -> Vec<u8> {
    let (kind, value) = match select {
        Select::Hybrid => (0x02u8, 0x02u32),
        Select::Ssl => (0x02, 0x01),
        Select::Failure(code) => (0x03, code),
    };
    // TPKT (4) + X.224 Connection Confirm (7) + RDP_NEG_RSP/FAILURE (8) = 19 bytes.
    let mut v = vec![0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, kind, 0x00, 0x08, 0x00];
    v.extend_from_slice(&value.to_le_bytes());
    v
}

async fn serve(mut tcp: TcpStream, select: Select, cert: TestCert, c: Arc<Counters>) {
    let mut header = [0u8; 4];
    if tcp.read_exact(&mut header).await.is_err() {
        return;
    }
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let mut rest = vec![0u8; len.saturating_sub(4)];
    if tcp.read_exact(&mut rest).await.is_err() {
        return;
    }
    if tcp.write_all(&connection_confirm(select)).await.is_err() || !matches!(select, Select::Hybrid) {
        return;
    }
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der.clone()], PrivateKeyDer::Pkcs8(cert.key.as_ref().clone_key()))
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let Ok(mut tls) = acceptor.accept(tcp).await else { return };
    c.tls_ok.fetch_add(1, Ordering::SeqCst);
    let mut buf = [0u8; 4096];
    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(1500), tls.read(&mut buf)).await {
        c.bytes_after_tls.fetch_add(n, Ordering::SeqCst);
    }
}
