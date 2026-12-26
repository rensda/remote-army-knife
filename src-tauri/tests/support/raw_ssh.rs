//! A small SSH server that can sign a later key exchange with another host key: the server of russh
//! keeps its keys for the whole connection. It knows one algorithm of each kind, lets everybody in
//! and agrees to every request.

use std::collections::VecDeque;
use std::io;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use ed25519_dalek::{Signer, SigningKey};
use num_bigint::BigUint;
use russh::kex::dh::groups::DH_GROUP14;
use russh::keys::PublicKey;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const VERSION: &[u8] = b"SSH-2.0-raw";
const BLOCK: usize = 16;
const WINDOW: u32 = 2 << 20;

const DISCONNECT: u8 = 1;
const SERVICE_REQUEST: u8 = 5;
const SERVICE_ACCEPT: u8 = 6;
const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;
const KEXDH_INIT: u8 = 30;
const KEXDH_REPLY: u8 = 31;
const USERAUTH_REQUEST: u8 = 50;
const USERAUTH_SUCCESS: u8 = 52;
const CHANNEL_OPEN: u8 = 90;
const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const CHANNEL_DATA: u8 = 94;
const CHANNEL_REQUEST: u8 = 98;
const CHANNEL_SUCCESS: u8 = 99;

/// For one connection. Its host keys have numbers; it starts with number 1.
pub struct RawSsh {
    pub port: u16,
    rekey: mpsc::UnboundedSender<u8>,
    /// Key exchanges that are over.
    exchanges: watch::Receiver<u32>,
}

impl RawSsh {
    /// `greeting`: what the server says on a channel once it is open. If empty, it sends back what it gets.
    pub async fn start(greeting: Vec<u8>) -> RawSsh {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (rekey, orders) = mpsc::unbounded_channel();
        let (done, exchanges) = watch::channel(0);
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let conn =
                Conn { tcp, client: vec![], from: Side::default(), to: Side::default(), session: None, waiting: VecDeque::new() };
            // Ends with an error when the client is gone.
            let _ = conn.run(&greeting, orders, done).await;
        });
        RawSsh { port, rekey, exchanges }
    }

    /// Start another key exchange, with this host key. Before the client is there: right after the first one.
    pub fn rekey(&self, key: u8) {
        self.rekey.send(key).unwrap();
    }

    /// Wait until so many key exchanges are over, the first one included.
    pub async fn exchanged(&mut self, times: u32) {
        let wait = self.exchanges.wait_for(|n| *n >= times);
        tokio::time::timeout(std::time::Duration::from_secs(20), wait).await.expect("no key exchange").unwrap();
    }
}

pub fn host_key(number: u8) -> PublicKey {
    PublicKey::from_bytes(&key_blob(&signing_key(number))).unwrap()
}

fn signing_key(number: u8) -> SigningKey {
    SigningKey::from_bytes(&[number; 32])
}

fn key_blob(key: &SigningKey) -> Vec<u8> {
    [string(b"ssh-ed25519"), string(key.verifying_key().as_bytes())].concat()
}

fn string(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes(), bytes].concat()
}

fn mpint(n: &BigUint) -> Vec<u8> {
    let bytes = n.to_bytes_be();
    let sign: &[u8] = if bytes[0] & 0x80 != 0 { &[0] } else { &[] };
    string(&[sign, &bytes].concat())
}

fn hmac(key: &[u8; 32], text: &[u8]) -> [u8; 32] {
    let pad = |with: u8| {
        let mut block = [with; 64];
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        block
    };
    let inner = Sha256::digest([&pad(0x36), text].concat());
    Sha256::digest([&pad(0x5c)[..], &inner].concat()).into()
}

/// Reads the fields of a message.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        head
    }
    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take(4).try_into().unwrap())
    }
    fn string(&mut self) -> &'a [u8] {
        let len = self.u32() as usize;
        self.take(len)
    }
}

/// aes128-ctr and hmac-sha2-256 for one direction.
struct Keys {
    cipher: Aes128,
    counter: u128,
    mac: [u8; 32],
}

impl Keys {
    fn crypt(&mut self, blocks: &mut [u8]) {
        for block in blocks.chunks_mut(BLOCK) {
            let mut stream = self.counter.to_be_bytes().into();
            self.cipher.encrypt_block(&mut stream);
            block.iter_mut().zip(stream).for_each(|(b, s)| *b ^= s);
            self.counter = self.counter.wrapping_add(1);
        }
    }
}

#[derive(Default)]
struct Side {
    packets: u32,
    /// `None` until the first key exchange is over.
    keys: Option<Keys>,
}

struct Conn {
    tcp: TcpStream,
    /// The client's version line.
    client: Vec<u8>,
    from: Side,
    to: Side,
    /// The hash of the first key exchange.
    session: Option<Vec<u8>>,
    /// What came between the start of a key exchange and the client's part in it.
    waiting: VecDeque<Vec<u8>>,
}

impl Conn {
    async fn run(mut self, greeting: &[u8], mut orders: mpsc::UnboundedReceiver<u8>, done: watch::Sender<u32>) -> io::Result<()> {
        self.tcp.write_all(&[VERSION, b"\r\n"].concat()).await?;
        while !self.client.ends_with(b"\n") {
            self.client.push(self.tcp.read_u8().await?);
        }
        self.client.truncate(self.client.trim_ascii_end().len());
        self.exchange_keys(&signing_key(1)).await?;
        done.send_modify(|n| *n += 1);
        let mut next = [0];
        loop {
            while let Some(message) = self.waiting.pop_front() {
                self.answer(&message, greeting).await?;
            }
            tokio::select! {
                biased;
                Some(key) = orders.recv() => {
                    self.exchange_keys(&signing_key(key)).await?;
                    done.send_modify(|n| *n += 1);
                }
                ready = self.tcp.peek(&mut next) => {
                    ready?;
                    let message = self.read().await?;
                    self.answer(&message, greeting).await?;
                }
            }
        }
    }

    async fn read(&mut self) -> io::Result<Vec<u8>> {
        let mut packet = vec![0; BLOCK];
        self.tcp.read_exact(&mut packet).await?;
        if let Some(keys) = &mut self.from.keys {
            keys.crypt(&mut packet);
        }
        let len = Fields(&packet).u32() as usize;
        packet.resize(4 + len, 0);
        self.tcp.read_exact(&mut packet[BLOCK..]).await?;
        if let Some(keys) = &mut self.from.keys {
            keys.crypt(&mut packet[BLOCK..]);
            let mut mac = [0; 32];
            self.tcp.read_exact(&mut mac).await?;
            assert_eq!(mac, hmac(&keys.mac, &[&self.from.packets.to_be_bytes(), &packet[..]].concat()));
        }
        self.from.packets += 1;
        let padding = usize::from(packet[4]);
        let message = packet[5..4 + len - padding].to_vec();
        if message[0] == DISCONNECT {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(message)
    }

    async fn write(&mut self, message: &[u8]) -> io::Result<()> {
        let padding = BLOCK + BLOCK - 1 - (5 + message.len() + BLOCK - 1) % BLOCK;
        let len = (1 + message.len() + padding) as u32;
        let mut packet = [&len.to_be_bytes(), &[padding as u8][..], message, &vec![0; padding]].concat();
        if let Some(keys) = &mut self.to.keys {
            let mac = hmac(&keys.mac, &[&self.to.packets.to_be_bytes(), &packet[..]].concat());
            keys.crypt(&mut packet);
            packet.extend(mac);
        }
        self.to.packets += 1;
        self.tcp.write_all(&packet).await
    }

    /// The next message of this kind of a key exchange. Others wait.
    async fn expect(&mut self, kind: u8) -> io::Result<Vec<u8>> {
        loop {
            let message = self.read().await?;
            if message[0] == kind {
                return Ok(message);
            }
            self.waiting.push_back(message);
        }
    }

    /// diffie-hellman-group14-sha256, started by the server.
    async fn exchange_keys(&mut self, key: &SigningKey) -> io::Result<()> {
        let (cipher, mac): (&[u8], &[u8]) = (b"aes128-ctr", b"hmac-sha2-256");
        let lists: [&[u8]; 10] =
            [b"diffie-hellman-group14-sha256", b"ssh-ed25519", cipher, cipher, mac, mac, b"none", b"none", b"", b""];
        let ours = [&[KEXINIT][..], &[0; 16], &lists.map(string).concat(), &[0; 5]].concat();
        self.write(&ours).await?;
        let theirs = self.expect(KEXINIT).await?;
        let init = self.expect(KEXDH_INIT).await?;

        let prime = BigUint::from_bytes_be(&DH_GROUP14.prime);
        let secret = BigUint::from_bytes_be(&[7; 32]);
        let (e, f) = (BigUint::from_bytes_be(Fields(&init[1..]).string()), BigUint::from(2u8).modpow(&secret, &prime));
        let shared = mpint(&e.modpow(&secret, &prime));
        let blob = key_blob(key);
        let parts = [string(&self.client), string(VERSION), string(&theirs), string(&ours), string(&blob), mpint(&e), mpint(&f)];
        let hash = Sha256::digest([&parts.concat()[..], &shared].concat()).to_vec();
        let signature = [string(b"ssh-ed25519"), string(&key.sign(&hash).to_bytes())].concat();
        self.write(&[&[KEXDH_REPLY][..], &string(&blob), &mpint(&f), &string(&signature)].concat()).await?;

        let session = self.session.get_or_insert_with(|| hash.clone()).clone();
        let derive = |name: u8| -> [u8; 32] { Sha256::digest([&shared[..], &hash, &[name], &session].concat()).into() };
        let keys = |iv: u8, cipher: u8, mac: u8| Keys {
            cipher: Aes128::new_from_slice(&derive(cipher)[..16]).unwrap(),
            counter: u128::from_be_bytes(derive(iv)[..16].try_into().unwrap()),
            mac: derive(mac),
        };
        self.write(&[NEWKEYS]).await?;
        self.to.keys = Some(keys(b'B', b'D', b'F'));
        self.expect(NEWKEYS).await?;
        self.from.keys = Some(keys(b'A', b'C', b'E'));
        Ok(())
    }

    async fn answer(&mut self, message: &[u8], greeting: &[u8]) -> io::Result<()> {
        let mut fields = Fields(&message[1..]);
        match message[0] {
            SERVICE_REQUEST => self.write(&[&[SERVICE_ACCEPT][..], &string(fields.string())].concat()).await,
            USERAUTH_REQUEST => self.write(&[USERAUTH_SUCCESS]).await,
            CHANNEL_OPEN => {
                fields.string();
                // The same number for the channel on both sides.
                let id = fields.take(4);
                let limits = [WINDOW.to_be_bytes(), 32768u32.to_be_bytes()].concat();
                self.write(&[&[CHANNEL_OPEN_CONFIRMATION][..], id, id, &limits].concat()).await?;
                if !greeting.is_empty() {
                    self.write(&[&[CHANNEL_DATA][..], id, &string(greeting)].concat()).await?;
                }
                Ok(())
            }
            CHANNEL_REQUEST => {
                let id = fields.take(4);
                fields.string();
                if fields.take(1) == [1] {
                    self.write(&[&[CHANNEL_SUCCESS][..], id].concat()).await?;
                }
                Ok(())
            }
            // The exit status of a program, but the channel stays open.
            CHANNEL_DATA if message.ends_with(b"\0\0\0\x04exit") => {
                self.write(&[&[CHANNEL_REQUEST][..], fields.take(4), &string(b"exit-status"), &[0, 0, 0, 0, 5]].concat()).await
            }
            CHANNEL_DATA if greeting.is_empty() => self.write(message).await,
            _ => Ok(()),
        }
    }
}
