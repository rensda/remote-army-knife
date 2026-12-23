//! Fake KDC for the Kerberos tests: reads length-prefixed requests over TCP (RFC 4120 7.2.2)
//! and answers each with a KRB-ERROR from a script. Counts connections (the reachability
//! check opens one without sending) and requests.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const KDC_ERR_S_PRINCIPAL_UNKNOWN: u8 = 7;
pub const KDC_ERR_CLIENT_REVOKED: u8 = 18;
pub const KDC_ERR_PREAUTH_FAILED: u8 = 24;
pub const KDC_ERR_PREAUTH_REQUIRED: u8 = 25;
pub const KRB_AP_ERR_SKEW: u8 = 37;
/// Script entry: read the request, then close without an answer.
pub const CLOSE: u8 = 0;
/// Script entry: an AS-REP whose encrypted part names DES3 and has only 20 bytes.
pub const SHORT_DES3: u8 = 255;

#[derive(Default)]
pub struct Counters {
    pub connections: AtomicUsize,
    pub requests: AtomicUsize,
}

pub struct FakeKdc {
    pub addr: SocketAddr,
    pub counters: Arc<Counters>,
}

impl FakeKdc {
    pub fn connections(&self) -> usize {
        self.counters.connections.load(Ordering::SeqCst)
    }
    pub fn requests(&self) -> usize {
        self.counters.requests.load(Ordering::SeqCst)
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = u8::try_from(body.len()).unwrap();
    let mut v = if len < 128 { vec![tag, len] } else { vec![tag, 0x81, len] };
    v.extend_from_slice(body);
    v
}

/// DER of an AS-REP (RFC 4120 5.4.2) for [`SHORT_DES3`].
pub fn short_des3_reply() -> Vec<u8> {
    let int = |n: u8| tlv(0x02, &[n]);
    let gs = |s: &str| tlv(0x1b, s.as_bytes());
    let field = |n: u8, body: &[u8]| tlv(0xa0 + n, body);
    let name = |kind: u8, parts: &[&str]| {
        let parts: Vec<u8> = parts.iter().flat_map(|p| gs(p)).collect();
        tlv(0x30, &[field(0, &int(kind)), field(1, &tlv(0x30, &parts))].concat())
    };
    // des3-cbc-sha1-kd.
    let encrypted = tlv(0x30, &[field(0, &int(16)), field(2, &tlv(0x04, &[0; 20]))].concat());
    let ticket = [field(0, &int(5)), field(1, &gs("CORP")), field(2, &name(2, &["krbtgt", "CORP"])), field(3, &encrypted)].concat();
    let reply = [
        field(0, &int(5)),
        field(1, &int(11)),
        field(3, &gs("CORP")),
        field(4, &name(1, &["rene"])),
        field(5, &tlv(0x61, &tlv(0x30, &ticket))),
        field(6, &encrypted),
    ]
    .concat();
    tlv(0x6b, &tlv(0x30, &reply))
}

/// DER of a KRB-ERROR (RFC 4120 5.9.1) with `code`.
pub fn krb_error(code: u8) -> Vec<u8> {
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

/// Request `n` is answered with the error code `script[n]` (the last one repeats); [`CLOSE`]
/// drops the connection instead.
pub async fn start(script: Vec<u8>) -> FakeKdc {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let counters = Arc::new(Counters::default());
    let c = counters.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            c.connections.fetch_add(1, Ordering::SeqCst);
            let mut len = [0u8; 4];
            if s.read_exact(&mut len).await.is_err() {
                continue;
            }
            let mut req = vec![0u8; u32::from_be_bytes(len) as usize];
            if s.read_exact(&mut req).await.is_err() {
                continue;
            }
            let n = c.requests.fetch_add(1, Ordering::SeqCst);
            let code = script[n.min(script.len() - 1)];
            if code == CLOSE {
                continue;
            }
            let reply = if code == SHORT_DES3 { short_des3_reply() } else { krb_error(code) };
            let mut out = (reply.len() as u32).to_be_bytes().to_vec();
            out.extend_from_slice(&reply);
            let _ = s.write_all(&out).await;
        }
    });
    FakeKdc { addr, counters }
}
