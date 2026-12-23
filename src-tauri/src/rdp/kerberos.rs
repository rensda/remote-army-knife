//! Kerberos sign-in for RDP and the Hyper-V console, with NTLM as the fallback (plan 14).
//!
//! RAK talks to the KDC itself ([`KdcClient`]), so it works the same on Windows and macOS.
//! Kerberos is used only when the user name has a domain, the host is a name and a KDC
//! answers within [`KDC_CONNECT_TIMEOUT`]; otherwise NTLM as before. A KDC that rejects the
//! sign-in (wrong password, locked account, expired password) ends the attempt with that
//! error: no second try with NTLM, which would only lock accounts faster. Any other Kerberos
//! failure ([`CredsspFailure::Kerberos`]) makes the caller redo the attempt with NTLM on a
//! fresh connection with the same certificate. sspi cannot fall back by itself: once the
//! server picked Kerberos in SPNEGO, sspi has NTLM switched off.
//!
//! Everything here runs after the TLS certificate was accepted and a password exists, so a
//! rejected certificate sends neither Kerberos nor NTLM data.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ironrdp_connector::credssp::CredsspProcessGenerator;
use ironrdp_connector::sspi::credssp::{
    ClientMode, ClientState, CredSspClient, CredSspMode, EarlyUserAuthResult, NStatusCode, TsRequest, EARLY_USER_AUTH_RESULT_PDU_SIZE,
};
use ironrdp_connector::sspi::generator::{GeneratorState, NetworkRequest};
use ironrdp_connector::sspi::{self, NetworkProtocol};
use ironrdp_connector::{
    custom_err, general_err, ClientConnector, ClientConnectorState, ConnectorError, ConnectorErrorKind, ConnectorResult, Credentials,
};
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_tokio::{Framed, FramedRead, FramedWrite, NetworkClient as _};
use rm_vault::Protocol;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::connect::{check_credssp, credssp_err};

/// How long the KDC may take to accept a TCP connection before RAK uses NTLM.
pub const KDC_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// The DNS SRV lookup of the KDC (the system resolver; sspi asks with a 1 s timeout).
const SRV_TIMEOUT: Duration = Duration::from_secs(5);
/// One request and its reply.
const KDC_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest KDC reply accepted (tickets with a big PAC stay far below).
const MAX_KDC_REPLY: usize = 1024 * 1024;
/// Port of the KDC when the setting or the SRV record names none.
const KDC_PORT: u16 = 88;

// KRB-ERROR codes (RFC 4120 7.5.9) that mean the KDC refused this user's sign-in.
const KDC_ERR_CLIENT_REVOKED: u32 = 18;
const KDC_ERR_KEY_EXPIRED: u32 = 23;
const KDC_ERR_PREAUTH_FAILED: u32 = 24;

/// How the CredSSP exchange signs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthPlan {
    Kerberos { realm: String, kdc: SocketAddr, spn: String },
    Ntlm,
}

/// Decide between Kerberos and NTLM. `kdc_override` is the per-PC setting "Kerberos-Server"
/// (`host` or `host:port`); without it the KDC comes from DNS SRV `_kerberos._tcp.<realm>`.
/// Kerberos needs a user with a domain, a host name (not an IP) and a KDC that accepts a TCP
/// connection within [`KDC_CONNECT_TIMEOUT`]. The check sends no data to the KDC.
pub async fn plan_auth(user: &str, host: &str, protocol: Protocol, kdc_override: Option<&str>) -> AuthPlan {
    let host = host.trim();
    if host.is_empty() || is_ip(host) {
        return AuthPlan::Ntlm;
    }
    let Some(realm) = realm_of(user) else { return AuthPlan::Ntlm };
    let target = match kdc_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => parse_kdc(s),
        None => srv_kdc(&realm).await,
    };
    let Some((kdc_host, port)) = target else { return AuthPlan::Ntlm };
    match reachable(&kdc_host, port).await {
        Some(kdc) => AuthPlan::Kerberos { realm, kdc, spn: spn(protocol, host) },
        None => AuthPlan::Ntlm,
    }
}

/// The service the ticket is for: the Hyper-V console service or Remote Desktop.
pub fn spn(protocol: Protocol, host: &str) -> String {
    match protocol {
        Protocol::HyperV => format!("Microsoft Virtual Console Service/{host}"),
        _ => format!("TERMSRV/{host}"),
    }
}

/// The realm of `DOMAIN\name` or `name@domain.tld`, upper case; `None` without a domain.
fn realm_of(user: &str) -> Option<String> {
    let user = user.trim();
    if let Some((domain, name)) = user.split_once('\\') {
        return (!domain.is_empty() && !name.is_empty()).then(|| domain.to_uppercase());
    }
    let (name, domain) = user.rsplit_once('@')?;
    let dotted = domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.');
    (!name.is_empty() && dotted).then(|| domain.to_uppercase())
}

fn is_ip(host: &str) -> bool {
    host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().is_ok()
}

/// `host`, `host:port`, `[v6]:port` or `tcp://host:port`. Only TCP.
fn parse_kdc(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    let url = if s.contains("://") { url::Url::parse(s) } else { url::Url::parse(&format!("tcp://{s}")) }.ok()?;
    if url.scheme() != "tcp" {
        return None;
    }
    let host = url.host_str()?.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty()).then(|| (host.to_owned(), url.port().unwrap_or(KDC_PORT)))
}

/// The KDC from DNS SRV `_kerberos._tcp.<realm>` (sspi: the system resolver on Windows and
/// macOS; also its `SSPI_KDC_URL` variable and krb5.conf). sspi blocks, so it runs on its
/// own thread.
async fn srv_kdc(realm: &str) -> Option<(String, u16)> {
    let domain = realm.to_lowercase();
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = tx.send(sspi::detect_kdc_host(&domain));
    });
    let found = tokio::time::timeout(SRV_TIMEOUT, rx).await.ok()?.ok()??;
    parse_kdc(&found)
}

/// The first address of `host` that accepts a TCP connection within [`KDC_CONNECT_TIMEOUT`].
async fn reachable(host: &str, port: u16) -> Option<SocketAddr> {
    let probe = async {
        for addr in tokio::net::lookup_host((host, port)).await.ok()? {
            if TcpStream::connect(addr).await.is_ok() {
                return Some(addr);
            }
        }
        None
    };
    tokio::time::timeout(KDC_CONNECT_TIMEOUT, probe).await.ok().flatten()
}

/// TCP client for the KDC (RFC 4120 7.2.2: each message has a 4-byte length prefix, which sspi
/// puts in the request and expects in the reply). One connection per request.
///
/// A KRB-ERROR that refuses the user (wrong password, locked or disabled account, expired
/// password) comes back as a login error with its NTSTATUS, before sspi sees it (sspi would
/// report a locked account as unknown credentials, i.e. a wrong password). Other KRB-ERRORs
/// go to sspi. A KDC that cannot be reached is reported as
/// [`sspi::ErrorKind::NoAuthenticatingAuthority`] without NTSTATUS.
#[derive(Debug, Default)]
pub struct KdcClient;

impl ironrdp_tokio::NetworkClient for KdcClient {
    async fn send(&mut self, request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        if request.protocol != NetworkProtocol::Tcp {
            return Err(unreachable_err("only TCP to the KDC"));
        }
        let host = request.url.host_str().unwrap_or_default().trim_start_matches('[').trim_end_matches(']');
        let port = request.url.port().unwrap_or(KDC_PORT);
        let reply = tokio::time::timeout(KDC_EXCHANGE_TIMEOUT, exchange(host, port, &request.data))
            .await
            .map_err(|_| unreachable_err("KDC timeout"))?
            .map_err(|e| unreachable_err(&e.to_string()))?;
        if let Some(e) = rejection(&reply[4..]) {
            return Err(e);
        }
        Ok(reply)
    }
}

async fn exchange(host: &str, port: u16, data: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::{Error, ErrorKind};
    let mut stream = None;
    for addr in tokio::net::lookup_host((host, port)).await? {
        if let Ok(Ok(s)) = tokio::time::timeout(KDC_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            stream = Some(s);
            break;
        }
    }
    let mut s = stream.ok_or_else(|| Error::new(ErrorKind::ConnectionRefused, "KDC not reachable"))?;
    s.write_all(data).await?;
    read_reply(&mut s).await
}

/// One KDC reply: a 4-byte big-endian length and at most [`MAX_KDC_REPLY`] bytes. Returned with
/// its length prefix, as sspi expects.
pub(crate) async fn read_reply<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let len = r.read_u32().await? as usize;
    if len > MAX_KDC_REPLY {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "KDC reply too large"));
    }
    let mut reply = vec![0u8; 4 + len];
    reply[..4].copy_from_slice(&(len as u32).to_be_bytes());
    r.read_exact(&mut reply[4..]).await?;
    Ok(reply)
}

/// A KRB-ERROR that refuses the user, as the login error Windows reports for it.
pub(crate) fn rejection(reply: &[u8]) -> Option<ConnectorError> {
    let e: picky_krb::messages::KrbError = picky_asn1_der::from_bytes(reply).ok()?;
    let (kind, status, text) = match e.0.error_code.0 {
        KDC_ERR_PREAUTH_FAILED => (sspi::ErrorKind::LogonDenied, NStatusCode::WRONG_PASSWORD, "KDC: wrong password"),
        KDC_ERR_CLIENT_REVOKED => (sspi::ErrorKind::LogonDenied, NStatusCode::ACCOUNT_LOCKED_OUT, "KDC: account locked or disabled"),
        KDC_ERR_KEY_EXPIRED => (sspi::ErrorKind::LogonDenied, NStatusCode::PASSWORD_EXPIRED, "KDC: password expired"),
        _ => return None,
    };
    let mut err = sspi::Error::new(kind, text);
    err.nstatus = Some(status);
    Some(ConnectorError::new("Kerberos", ConnectorErrorKind::Credssp(err)))
}

fn unreachable_err(text: &str) -> ConnectorError {
    let err = sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, text);
    ConnectorError::new("Kerberos", ConnectorErrorKind::Credssp(err))
}

/// The KDC refused the login ([`rejection`]): a login error, never a reason for NTLM.
fn is_kdc_rejection(e: &ConnectorError) -> bool {
    matches!(e.kind(), ConnectorErrorKind::Credssp(s) if s.nstatus.is_some())
}

/// Why the Kerberos CredSSP step did not finish.
#[derive(Debug)]
pub enum CredsspFailure {
    /// Kerberos itself failed, not the login: another KRB-ERROR (unknown service, clock skew
    /// …), a KDC that is gone or answers nonsense, any other sspi error without NTSTATUS. The
    /// caller redoes the attempt with NTLM.
    Kerberos(String),
    /// As without Kerberos: a refused login (by the KDC or the server), I/O, protocol.
    Connector(ConnectorError),
}

impl From<ConnectorError> for CredsspFailure {
    fn from(e: ConnectorError) -> Self {
        CredsspFailure::Connector(e)
    }
}

/// CredSSP with Kerberos (SPNEGO). Replaces IronRDP's CredSSP step, which always asks for
/// `TERMSRV/<host>`; afterwards the connector is past CredSSP and the rest of the connection
/// goes on as with NTLM.
pub async fn credssp<S>(
    framed: &mut Framed<S>,
    connector: &mut ClientConnector,
    kdc: SocketAddr,
    spn: &str,
    server_public_key: Vec<u8>,
) -> Result<(), CredsspFailure>
where
    S: FramedRead + FramedWrite,
{
    let ClientConnectorState::Credssp { selected_protocol, .. } = connector.state else {
        return Err(general_err!("invalid connector state for CredSSP").into());
    };
    let Credentials::UsernamePassword { username, password } = &connector.config.credentials else {
        return Err(general_err!("Kerberos needs a user name and a password").into());
    };
    let username =
        sspi::Username::new(username, connector.config.domain.as_deref()).map_err(|e| custom_err!("invalid username", e))?;
    let identity = sspi::AuthIdentity { username, password: password.clone().into() };
    let kdc_url = url::Url::parse(&format!("tcp://{kdc}")).map_err(|e| custom_err!("KDC URL", e))?;
    let computer = connector.config.client_name.clone();
    let kerberos = sspi::KerberosConfig::new(sspi::KdcResolution::KdcUrl(Some(kdc_url)), computer.clone());
    let mode = ClientMode::Negotiate(sspi::NegotiateConfig::new(Box::new(kerberos), None, computer));
    let mut client = CredSspClient::new(server_public_key, identity.into(), CredSspMode::WithCredentials, mode, spn.to_owned())
        .map_err(credssp_err)?;

    let mut request = TsRequest::default();
    loop {
        let state = {
            let mut generator = client.process(request);
            resolve(&mut generator).await?
        };
        let (reply, last) = match state {
            ClientState::ReplyNeeded(r) => (r, false),
            ClientState::FinalMessage(r) => (r, true),
        };
        let len = reply.buffer_len().map_err(credssp_err)?;
        let mut out = Vec::with_capacity(usize::from(len));
        reply.encode_ts_request(&mut out).map_err(|e| custom_err!("TsRequest", e))?;
        framed.write_all(&out).await.map_err(|e| custom_err!("write all", e))?;
        if last {
            if selected_protocol.contains(SecurityProtocol::HYBRID_EX) {
                let pdu = framed.read_by_hint(&EarlyUserAuthHint).await.map_err(|e| custom_err!("read frame by hint", e))?;
                let result = EarlyUserAuthResult::from_buffer(&pdu[..]).map_err(|e| custom_err!("EarlyUserAuthResult", e))?;
                if let EarlyUserAuthResult::AccessDenied = result {
                    return Err(ConnectorError::new("CredSSP", ConnectorErrorKind::AccessDenied).into());
                }
            }
            break;
        }
        let pdu = framed.read_by_hint(&TsRequestHint).await.map_err(|e| custom_err!("read frame by hint", e))?;
        request = TsRequest::from_buffer(&pdu).map_err(|e| custom_err!("TsRequest", e))?;
        check_credssp(&request)?;
    }
    connector.mark_credssp_as_done();
    Ok(())
}

/// Run sspi until it has the next CredSSP message, sending its KDC requests. A refused login
/// (by the KDC, or reported by the server with an NTSTATUS) is a login error; any other
/// failure is [`CredsspFailure::Kerberos`].
async fn resolve(generator: &mut CredsspProcessGenerator<'_>) -> Result<ClientState, CredsspFailure> {
    let mut kdc = KdcClient;
    let mut state = guarded(|| generator.start())?;
    loop {
        match state {
            GeneratorState::Suspended(request) => match kdc.send(&request).await {
                Ok(reply) => state = guarded(|| generator.resume(Ok(reply)))?,
                Err(e) if is_kdc_rejection(&e) => return Err(CredsspFailure::Connector(e)),
                Err(e) => return Err(CredsspFailure::Kerberos(e.to_string())),
            },
            GeneratorState::Completed(Ok(s)) => return Ok(s),
            GeneratorState::Completed(Err(e)) if e.nstatus.is_some() => return Err(credssp_err(e).into()),
            GeneratorState::Completed(Err(e)) => return Err(CredsspFailure::Kerberos(e.to_string())),
        }
    }
}

/// One step of sspi. picky-krb panics on a KDC reply whose DES3 part is too short, whatever
/// encryption RAK asked for. That would end the task without a word to the tab, which would wait
/// for ever; so it counts as a KDC that answers nonsense.
fn guarded<T>(step: impl FnOnce() -> T) -> Result<T, CredsspFailure> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(step))
        .map_err(|_| CredsspFailure::Kerberos("the KDC reply cannot be read".into()))
}

/// Finds the end of a CredSSP message of the server. IronRDP's own hint takes any other bytes for
/// the beginning of one, and then every byte the server sends is kept until the attempt times out.
#[derive(Clone, Copy, Debug)]
pub(super) struct TsRequestHint;

/// The longest beginning of a CredSSP message that tells its length: tag, `0x82`, two bytes.
const TS_REQUEST_HEADER: usize = 4;

impl ironrdp_pdu::PduHint for TsRequestHint {
    fn find_size(&self, bytes: &[u8]) -> ironrdp_core::DecodeResult<Option<(bool, usize)>> {
        match TsRequest::read_length(bytes) {
            Ok(length) => Ok(Some((true, length))),
            // sspi reports every error as "more bytes are needed".
            Err(_) if bytes.len() < TS_REQUEST_HEADER => Ok(None),
            Err(e) => Err(ironrdp_core::other_err!("TsRequestHint", source: e)),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct EarlyUserAuthHint;

impl ironrdp_pdu::PduHint for EarlyUserAuthHint {
    fn find_size(&self, _: &[u8]) -> ironrdp_core::DecodeResult<Option<(bool, usize)>> {
        Ok(Some((true, EARLY_USER_AUTH_RESULT_PDU_SIZE)))
    }
}

/// DER of a KRB-ERROR (RFC 4120 5.9.1) with `code`, for tests and fuzz seeds.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn krb_error(code: u8) -> Vec<u8> {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        assert!(body.len() < 128);
        let mut v = vec![tag, body.len() as u8];
        v.extend_from_slice(body);
        v
    }
    let int = |n: u8| tlv(0x02, &[n]);
    let gs = |s: &str| tlv(0x1b, s.as_bytes());
    let mut seq = Vec::new();
    seq.extend(tlv(0xa0, &int(5)));
    seq.extend(tlv(0xa1, &int(30)));
    seq.extend(tlv(0xa4, &tlv(0x18, b"20261202120000Z")));
    seq.extend(tlv(0xa5, &int(0)));
    seq.extend(tlv(0xa6, &int(code)));
    seq.extend(tlv(0xa9, &gs("CORP")));
    let names = tlv(0x30, &[gs("krbtgt"), gs("CORP")].concat());
    seq.extend(tlv(0xaa, &tlv(0x30, &[tlv(0xa0, &int(2)), tlv(0xa1, &names)].concat())));
    tlv(0x7e, &tlv(0x30, &seq))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A listener that accepts connections (like a KDC port) and counts them.
    async fn kdc_port() -> (String, Arc<AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        tokio::spawn(async move {
            while let Ok((_s, _)) = l.accept().await {
                n2.fetch_add(1, Ordering::SeqCst);
            }
        });
        (addr, n)
    }

    #[tokio::test]
    async fn ip_host_uses_ntlm() {
        let (kdc, hits) = kdc_port().await;
        assert_eq!(plan_auth("CORP\\rene", "10.0.0.5", Protocol::Rdp, Some(&kdc)).await, AuthPlan::Ntlm);
        assert_eq!(plan_auth("CORP\\rene", "fe80::1", Protocol::Rdp, Some(&kdc)).await, AuthPlan::Ntlm);
        assert_eq!(plan_auth("CORP\\rene", "[::1]", Protocol::HyperV, Some(&kdc)).await, AuthPlan::Ntlm);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "no KDC contact for an IP host");
    }

    #[tokio::test]
    async fn user_without_domain_uses_ntlm() {
        let (kdc, hits) = kdc_port().await;
        for user in ["rene", "", "\\rene", "CORP\\", "rene@", "@corp.tld", "rene@corp"] {
            assert_eq!(plan_auth(user, "host.corp", Protocol::Rdp, Some(&kdc)).await, AuthPlan::Ntlm, "{user:?}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unreachable_kdc_falls_back_to_ntlm() {
        // 127.0.0.1:1 refuses: at once on macOS, after about 2 s of SYN retries on Windows.
        // 192.0.2.0/24 (TEST-NET-1) is never routed: the connect hangs until the timeout.
        // The timeout bounds each lookup, so each is timed on its own.
        for kdc in ["127.0.0.1:1", "192.0.2.1:88"] {
            let started = std::time::Instant::now();
            assert_eq!(plan_auth("CORP\\rene", "host.corp", Protocol::Rdp, Some(kdc)).await, AuthPlan::Ntlm, "{kdc}");
            let took = started.elapsed();
            assert!(took < KDC_CONNECT_TIMEOUT + Duration::from_secs(2), "{kdc}: {took:?}, bounded by the 3 s timeout");
        }
    }

    #[tokio::test]
    async fn spn_per_protocol() {
        let (kdc, _) = kdc_port().await;
        let addr: SocketAddr = kdc.parse().unwrap();
        assert_eq!(
            plan_auth("CORP\\rene", "host.corp", Protocol::Rdp, Some(&kdc)).await,
            AuthPlan::Kerberos { realm: "CORP".into(), kdc: addr, spn: "TERMSRV/host.corp".into() }
        );
        assert_eq!(
            plan_auth("rene@corp.example", "host.corp", Protocol::HyperV, Some(&kdc)).await,
            AuthPlan::Kerberos { realm: "CORP.EXAMPLE".into(), kdc: addr, spn: "Microsoft Virtual Console Service/host.corp".into() }
        );
    }

    #[tokio::test]
    async fn kdc_override_accepts_host_without_port_and_url_form() {
        let (kdc, _) = kdc_port().await;
        let port = kdc.rsplit(':').next().unwrap();
        let url = format!("tcp://127.0.0.1:{port}");
        assert!(matches!(plan_auth("CORP\\rene", "host.corp", Protocol::Rdp, Some(&url)).await, AuthPlan::Kerberos { .. }));
        assert!(matches!(
            plan_auth("CORP\\rene", "host.corp", Protocol::Rdp, Some(&format!("  localhost:{port} "))).await,
            AuthPlan::Kerberos { .. }
        ));
    }

    /// A KDC that reads one length-prefixed request per connection and answers `reply`.
    async fn fake_kdc(reply: Vec<u8>) -> (SocketAddr, Arc<AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut len = [0u8; 4];
                if s.read_exact(&mut len).await.is_err() {
                    continue;
                }
                let mut req = vec![0u8; u32::from_be_bytes(len) as usize];
                s.read_exact(&mut req).await.unwrap();
                n2.fetch_add(1, Ordering::SeqCst);
                let mut out = (reply.len() as u32).to_be_bytes().to_vec();
                out.extend_from_slice(&reply);
                s.write_all(&out).await.unwrap();
            }
        });
        (addr, n)
    }

    fn request(addr: SocketAddr) -> NetworkRequest {
        NetworkRequest {
            protocol: sspi::network_client::NetworkProtocol::Tcp,
            url: url::Url::parse(&format!("tcp://{addr}")).unwrap(),
            data: [&5u32.to_be_bytes()[..], b"hello"].concat(),
        }
    }

    #[tokio::test]
    async fn kdc_client_frames_the_exchange() {
        let (addr, n) = fake_kdc(b"world!".to_vec()).await;
        let reply = ironrdp_tokio::NetworkClient::send(&mut KdcClient, &request(addr)).await.unwrap();
        assert_eq!(reply, [&6u32.to_be_bytes()[..], b"world!"].concat(), "reply with its length prefix, as sspi expects");
        assert_eq!(n.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn kdc_rejection_is_a_login_error() {
        use super::super::connect::{login_error, LoginError};
        for (code, want) in [(24, LoginError::Retry), (18, LoginError::Account), (23, LoginError::Account)] {
            let (addr, _) = fake_kdc(krb_error(code)).await;
            let e = ironrdp_tokio::NetworkClient::send(&mut KdcClient, &request(addr)).await.unwrap_err();
            assert_eq!(login_error(&e), Some(want), "KDC error {code}");
            assert!(is_kdc_rejection(&e), "a rejection is never a reason for NTLM");
        }
    }

    #[tokio::test]
    async fn kdc_client_passes_other_krb_errors_to_sspi() {
        // PREAUTH_REQUIRED (25) is the normal first answer; sspi reads the salt from it.
        let (addr, _) = fake_kdc(krb_error(25)).await;
        let reply = ironrdp_tokio::NetworkClient::send(&mut KdcClient, &request(addr)).await.unwrap();
        assert_eq!(&reply[4..], &krb_error(25)[..]);
    }

    #[tokio::test]
    async fn unreachable_kdc_during_the_exchange_is_not_a_rejection() {
        let e = ironrdp_tokio::NetworkClient::send(&mut KdcClient, &request("127.0.0.1:1".parse().unwrap())).await.unwrap_err();
        assert!(!is_kdc_rejection(&e));
        assert_eq!(super::super::connect::login_error(&e), None, "not a wrong password");
    }

    #[test]
    fn ip_detection() {
        assert!(is_ip("10.0.0.5") && is_ip("::1") && is_ip("[fe80::1]"));
        assert!(!is_ip("host.corp") && !is_ip("localhost"));
    }
}
