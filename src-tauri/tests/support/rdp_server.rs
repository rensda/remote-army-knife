//! Fake RDP server for the connection tests: X.224 negotiation and TLS with generated
//! certificates. After TLS it counts what the client sends and closes, or plays the server
//! side of CredSSP ([`Select::Credssp`]). Enough to test the certificate policy, "no
//! credentials before the certificate is accepted" and what RAK accepts of a CredSSP server;
//! the real login is tested against a Windows host.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sspi::credssp::{CredSspServer, CredentialsProxy, NStatusCode, ServerMode, ServerState, TsRequest};
use sspi::ntlm::NtlmConfig;
use sspi::{AuthIdentity, Username};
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
    /// PROTOCOL_HYBRID, and after TLS one CredSSP round for Kerberos: the client's first
    /// TSRequest is kept; to Kerberos the answer selects Kerberos (SPNEGO accept-incomplete,
    /// no token), an NTLM message is only kept and the connection closed.
    /// What the client sends after that is counted in `bytes_after_reply`.
    HybridKerberos,
    /// PROTOCOL_HYBRID, and after TLS a CredSSP server of this version. NTLM: signs in anyone
    /// with the password [`PASSWORD`]. Kerberos: as [`Select::HybridKerberos`].
    Credssp { version: u32 },
    /// As version 6 of [`Select::Credssp`], but the server's proof that it knows the certificate's
    /// key (pubKeyAuth) is cut to so many bytes.
    CutKeyProof(usize),
    /// PROTOCOL_HYBRID, and after TLS and the client's first TSRequest bytes that are no CredSSP
    /// message, as many as the client takes; they count as `flooded`.
    Flood,
}

/// The password the server of [`Select::Credssp`] knows.
pub const PASSWORD: &str = "correct";

#[derive(Clone)]
pub struct TestCert {
    pub der: CertificateDer<'static>,
    key: Arc<PrivatePkcs8KeyDer<'static>>,
    /// As CredSSP uses it: the bits of the subjectPublicKey.
    public_key: Vec<u8>,
}

/// A self-signed certificate for `localhost`/127.0.0.1, different on every call.
pub fn self_signed() -> TestCert {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    TestCert {
        der: ck.cert.der().clone(),
        key: Arc::new(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der())),
        public_key: ck.signing_key.public_key_raw().to_vec(),
    }
}

#[derive(Default)]
pub struct Counters {
    pub connections: AtomicUsize,
    pub tls_ok: AtomicUsize,
    pub bytes_after_tls: AtomicUsize,
    /// [`Select::HybridKerberos`]: the client's first TSRequest of each TLS session, and what
    /// came after the reply.
    pub first_requests: std::sync::Mutex<Vec<Vec<u8>>>,
    pub bytes_after_reply: AtomicUsize,
    /// [`Select::Credssp`] with NTLM: the messages of the client, and how many sign-ins went
    /// through to the end.
    pub credssp: std::sync::Mutex<Vec<TsRequest>>,
    pub signed_in: AtomicUsize,
    /// [`Select::Flood`]: the bytes sent.
    pub flooded: AtomicUsize,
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
    pub fn first_request(&self) -> Vec<u8> {
        self.first_requests().into_iter().next().unwrap_or_default()
    }
    pub fn first_requests(&self) -> Vec<Vec<u8>> {
        self.counters.first_requests.lock().unwrap().clone()
    }
    pub fn bytes_after_reply(&self) -> usize {
        self.counters.bytes_after_reply.load(Ordering::SeqCst)
    }
    pub fn credssp(&self) -> Vec<TsRequest> {
        self.counters.credssp.lock().unwrap().clone()
    }
    pub fn flooded(&self) -> usize {
        self.counters.flooded.load(Ordering::SeqCst)
    }
    pub fn signed_in(&self) -> usize {
        self.counters.signed_in.load(Ordering::SeqCst)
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
        Select::Hybrid | Select::HybridKerberos | Select::Credssp { .. } | Select::CutKeyProof(_) | Select::Flood => {
            (0x02u8, 0x02u32)
        }
        Select::Ssl => (0x02, 0x01),
        Select::Failure(code) => (0x03, code),
    };
    // TPKT (4) + X.224 Connection Confirm (7) + RDP_NEG_RSP/FAILURE (8) = 19 bytes.
    let mut v = vec![0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, kind, 0x00, 0x08, 0x00];
    v.extend_from_slice(&value.to_le_bytes());
    v
}

pub fn tls_acceptor(cert: &TestCert) -> tokio_rustls::TlsAcceptor {
    // ring, like the app (see update/net.rs); rustls 0.23.48 deprecates it for lacking PQ key exchange.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der.clone()], PrivateKeyDer::Pkcs8(cert.key.as_ref().clone_key()))
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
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
    if tcp.write_all(&connection_confirm(select)).await.is_err() || matches!(select, Select::Ssl | Select::Failure(_)) {
        return;
    }
    let Ok(mut tls) = tls_acceptor(&cert).accept(tcp).await else { return };
    c.tls_ok.fetch_add(1, Ordering::SeqCst);
    match select {
        Select::HybridKerberos => return credssp(tls, None, c).await,
        Select::Credssp { version } => return credssp(tls, Some((version, cert.public_key, usize::MAX)), c).await,
        Select::CutKeyProof(len) => return credssp(tls, Some((6, cert.public_key, len)), c).await,
        Select::Flood => return flood(tls, c).await,
        _ => {}
    }
    let mut buf = [0u8; 4096];
    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(1500), tls.read(&mut buf)).await {
        c.bytes_after_tls.fetch_add(n, Ordering::SeqCst);
    }
}

/// SPNEGO NegTokenResp: negState accept-incomplete, supportedMech MS Kerberos
/// (1.2.840.48018.1.2.2), no response token.
const NEG_TOKEN_RESP_KERBEROS: [u8; 22] = [
    0xa1, 0x14, 0x30, 0x12, 0xa0, 0x03, 0x0a, 0x01, 0x01, 0xa1, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02,
    0x02,
];

type Tls = tokio_rustls::server::TlsStream<TcpStream>;

/// The next TSRequest of the client.
async fn read_request(tls: &mut Tls) -> Option<Vec<u8>> {
    let mut got = Vec::new();
    loop {
        if TsRequest::read_length(&got[..]).is_ok_and(|len| got.len() >= len) {
            return Some(got);
        }
        // A client that wants no more hangs up. One on a busy machine may take a while to answer.
        match tokio::time::timeout(Duration::from_secs(20), tls.read_buf(&mut got)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => return None,
        }
    }
}

async fn write_reply(tls: &mut Tls, reply: &TsRequest) {
    let mut out = Vec::new();
    reply.encode_ts_request(&mut out).unwrap();
    let _ = tls.write_all(&out).await;
}

/// Sends bytes that are no CredSSP message until the client hangs up, at most 64 MB.
async fn flood(mut tls: Tls, c: Arc<Counters>) {
    if read_request(&mut tls).await.is_none() {
        return;
    }
    let junk = vec![0x41; 1 << 16];
    for _ in 0..1024 {
        if tls.write_all(&junk).await.is_err() {
            return;
        }
        c.flooded.fetch_add(junk.len(), Ordering::SeqCst);
    }
    let _ = tls.read(&mut [0u8; 1]).await;
}

/// One CredSSP round for Kerberos; with `ntlm` (version, public key, longest proof of it) also a
/// whole NTLM sign-in.
async fn credssp(mut tls: Tls, ntlm: Option<(u32, Vec<u8>, usize)>, c: Arc<Counters>) {
    let Some(got) = read_request(&mut tls).await else { return };
    let first = TsRequest::from_buffer(&got).unwrap();
    let is_ntlm = got.windows(7).any(|w| w == b"NTLMSSP");
    c.first_requests.lock().unwrap().push(got);
    let version = ntlm.as_ref().map_or(first.version, |n| n.0);
    if is_ntlm {
        // Without `ntlm` only recorded.
        if let Some(ntlm) = ntlm {
            ntlm_sign_in(tls, first, ntlm, c).await;
        }
        return;
    }
    write_reply(&mut tls, &TsRequest { version, nego_tokens: Some(NEG_TOKEN_RESP_KERBEROS.to_vec()), ..Default::default() }).await;
    let mut buf = [0u8; 4096];
    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(1500), tls.read(&mut buf)).await {
        c.bytes_after_reply.fetch_add(n, Ordering::SeqCst);
    }
}

/// Every user has the password [`PASSWORD`].
struct Users;

impl CredentialsProxy for Users {
    type AuthenticationData = AuthIdentity;
    fn auth_data_by_user(&mut self, username: &Username) -> std::io::Result<AuthIdentity> {
        Ok(AuthIdentity { username: username.clone(), password: PASSWORD.to_string().into() })
    }
    fn auth_data(&mut self) -> std::io::Result<Vec<AuthIdentity>> {
        Ok(Vec::new())
    }
}

async fn ntlm_sign_in(mut tls: Tls, first: TsRequest, ntlm: (u32, Vec<u8>, usize), c: Arc<Counters>) {
    let (version, public_key, proof_len) = ntlm;
    let mode = ServerMode::Ntlm(NtlmConfig::default());
    let mut server = CredSspServer::new_with_version(public_key, Users, version, mode).unwrap();
    let mut request = Some(first);
    while let Some(r) = request {
        c.credssp.lock().unwrap().push(r.clone());
        let result = server.process(r).resolve_to_result();
        let mut reply = match result {
            Ok(ServerState::ReplyNeeded(reply)) => reply,
            Ok(ServerState::Finished(_)) => {
                c.signed_in.fetch_add(1, Ordering::SeqCst);
                return;
            }
            // As Windows reports a wrong password.
            Err(_) => TsRequest { version, error_code: Some(NStatusCode::LOGON_FAILURE), ..Default::default() },
        };
        if let Some(proof) = &mut reply.pub_key_auth {
            proof.truncate(proof_len);
        }
        write_reply(&mut tls, &reply).await;
        request = read_request(&mut tls).await.map(|r| TsRequest::from_buffer(&r).unwrap());
    }
}
