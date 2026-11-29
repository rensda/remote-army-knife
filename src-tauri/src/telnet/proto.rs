//! Telnet protocol engine (RFC 854/855 and the options a terminal needs). Pure: bytes in,
//! payload + replies out, no I/O, so it can be fuzzed.
//!
//! Option negotiation follows RFC 1143 in a simplified form: a reply is sent only when
//! an option's state changes, so a misbehaving server cannot start a reply loop.
//! Accepted: BINARY, SGA (both ways), ECHO (server side), TTYPE and NAWS (our side).
//! Everything else is refused once, explicitly including (NEW-)ENVIRON: no environment
//! variable ever leaves the machine.

pub const IAC: u8 = 255;
pub const DONT: u8 = 254;
pub const DO: u8 = 253;
pub const WONT: u8 = 252;
pub const WILL: u8 = 251;
pub const SB: u8 = 250;
pub const GA: u8 = 249;
pub const NOP: u8 = 241;
pub const SE: u8 = 240;

pub const BINARY: u8 = 0;
pub const ECHO: u8 = 1;
pub const SGA: u8 = 3;
pub const TTYPE: u8 = 24;
pub const NAWS: u8 = 31;

const TTYPE_SEND: u8 = 1;
const TTYPE_IS: u8 = 0;
/// Longest subnegotiation we keep; longer ones are dropped.
const MAX_SB: usize = 4096;

/// Option state (RFC 1143 without the queue bits; we never initiate turning an option off).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Q {
    #[default]
    No,
    Yes,
    WantYes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Data,
    Iac,
    /// After IAC WILL/WONT/DO/DONT, waiting for the option byte.
    Verb(u8),
    /// After IAC SB, waiting for the option byte.
    SbOption,
    Sb,
    SbIac,
}

/// Payload for the terminal and bytes to send back to the server.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Fed {
    pub data: Vec<u8>,
    pub reply: Vec<u8>,
}

pub struct Telnet {
    term: Vec<u8>,
    /// Options we perform (WILL side).
    us: [Q; 256],
    /// Options the server performs (DO side).
    him: [Q; 256],
    /// Unsupported options already refused (answered at most once).
    refused_us: [bool; 256],
    refused_him: [bool; 256],
    state: State,
    sb_option: u8,
    sb: Vec<u8>,
    sb_overflow: bool,
    after_cr: bool,
    size: Option<(u16, u16)>,
}

fn supported_us(o: u8) -> bool {
    matches!(o, BINARY | SGA | TTYPE | NAWS)
}

fn supported_him(o: u8) -> bool {
    matches!(o, BINARY | SGA | ECHO)
}

fn push_escaped(out: &mut Vec<u8>, b: u8) {
    out.push(b);
    if b == IAC {
        out.push(IAC);
    }
}

impl Telnet {
    /// `term`: what we answer to TTYPE SEND (e.g. `XTERM-256COLOR`).
    pub fn new(term: &str) -> Telnet {
        Telnet {
            term: term.as_bytes().to_vec(),
            us: [Q::No; 256],
            him: [Q::No; 256],
            refused_us: [false; 256],
            refused_him: [false; 256],
            state: State::Data,
            sb_option: 0,
            sb: Vec::new(),
            sb_overflow: false,
            after_cr: false,
            size: None,
        }
    }

    /// What we offer right after connecting.
    pub fn initial(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        for o in [TTYPE, NAWS, SGA, BINARY] {
            if self.us[o as usize] == Q::No {
                self.us[o as usize] = Q::WantYes;
                out.extend([IAC, WILL, o]);
            }
        }
        for o in [SGA, ECHO, BINARY] {
            if self.him[o as usize] == Q::No {
                self.him[o as usize] = Q::WantYes;
                out.extend([IAC, DO, o]);
            }
        }
        out
    }

    /// The server echoes what we type.
    pub fn remote_echo(&self) -> bool {
        self.him[ECHO as usize] == Q::Yes
    }

    /// Bytes buffered for the current subnegotiation.
    pub fn sb_len(&self) -> usize {
        self.sb.len()
    }

    fn naws_bytes(&self) -> Vec<u8> {
        let Some((cols, rows)) = self.size else { return Vec::new() };
        let mut out = vec![IAC, SB, NAWS];
        for v in [cols, rows] {
            let [hi, lo] = v.to_be_bytes();
            push_escaped(&mut out, hi);
            push_escaped(&mut out, lo);
        }
        out.extend([IAC, SE]);
        out
    }

    /// Remember the window size; returns the NAWS message if NAWS is agreed.
    pub fn resize(&mut self, cols: u16, rows: u16) -> Vec<u8> {
        self.size = Some((cols, rows));
        if self.us[NAWS as usize] == Q::Yes {
            self.naws_bytes()
        } else {
            Vec::new()
        }
    }

    /// Keyboard input → wire bytes: IAC doubled; Enter as CR LF unless we send binary.
    pub fn encode_input(&self, bytes: &[u8]) -> Vec<u8> {
        let binary = self.us[BINARY as usize] == Q::Yes;
        let mut out = Vec::with_capacity(bytes.len() + 4);
        for (i, &b) in bytes.iter().enumerate() {
            push_escaped(&mut out, b);
            if b == b'\r' && !binary && bytes.get(i + 1) != Some(&b'\n') {
                out.push(b'\n');
            }
        }
        out
    }

    fn enabled_us(&mut self, o: u8, reply: &mut Vec<u8>) {
        if o == NAWS {
            reply.extend(self.naws_bytes());
        }
    }

    fn negotiate(&mut self, verb: u8, o: u8, reply: &mut Vec<u8>) {
        let i = o as usize;
        match verb {
            WILL => match self.him[i] {
                Q::No if supported_him(o) => {
                    self.him[i] = Q::Yes;
                    reply.extend([IAC, DO, o]);
                }
                Q::No => {
                    if !self.refused_him[i] {
                        self.refused_him[i] = true;
                        reply.extend([IAC, DONT, o]);
                    }
                }
                Q::WantYes => self.him[i] = Q::Yes,
                Q::Yes => {}
            },
            WONT => match self.him[i] {
                Q::Yes => {
                    self.him[i] = Q::No;
                    reply.extend([IAC, DONT, o]);
                }
                Q::WantYes => self.him[i] = Q::No,
                Q::No => {}
            },
            DO => match self.us[i] {
                Q::No if supported_us(o) => {
                    self.us[i] = Q::Yes;
                    reply.extend([IAC, WILL, o]);
                    self.enabled_us(o, reply);
                }
                Q::No => {
                    if !self.refused_us[i] {
                        self.refused_us[i] = true;
                        reply.extend([IAC, WONT, o]);
                    }
                }
                Q::WantYes => {
                    self.us[i] = Q::Yes;
                    self.enabled_us(o, reply);
                }
                Q::Yes => {}
            },
            DONT => match self.us[i] {
                Q::Yes => {
                    self.us[i] = Q::No;
                    reply.extend([IAC, WONT, o]);
                }
                Q::WantYes => self.us[i] = Q::No,
                Q::No => {}
            },
            _ => {}
        }
    }

    fn subnegotiation(&mut self, reply: &mut Vec<u8>) {
        if self.sb_overflow {
            return;
        }
        if self.sb_option == TTYPE && self.us[TTYPE as usize] == Q::Yes && self.sb.first() == Some(&TTYPE_SEND) {
            reply.extend([IAC, SB, TTYPE, TTYPE_IS]);
            for &b in &self.term {
                push_escaped(reply, b);
            }
            reply.extend([IAC, SE]);
        }
        // Everything else (ENVIRON, NEW-ENVIRON, …) is ignored.
    }

    fn data_byte(&mut self, b: u8, data: &mut Vec<u8>) {
        let binary = self.him[BINARY as usize] == Q::Yes;
        if self.after_cr {
            self.after_cr = false;
            if b == 0 && !binary {
                return;
            }
        }
        if b == b'\r' {
            self.after_cr = true;
        }
        data.push(b);
    }

    /// Process bytes from the server.
    pub fn feed(&mut self, input: &[u8]) -> Fed {
        let mut f = Fed::default();
        for &b in input {
            self.state = match self.state {
                State::Data => {
                    if b == IAC {
                        State::Iac
                    } else {
                        self.data_byte(b, &mut f.data);
                        State::Data
                    }
                }
                State::Iac => match b {
                    IAC => {
                        self.data_byte(IAC, &mut f.data);
                        State::Data
                    }
                    WILL | WONT | DO | DONT => State::Verb(b),
                    SB => State::SbOption,
                    // NOP, GA, DM, BRK, … and anything unknown: ignored
                    _ => State::Data,
                },
                State::Verb(verb) => {
                    self.negotiate(verb, b, &mut f.reply);
                    State::Data
                }
                State::SbOption => {
                    self.sb_option = b;
                    self.sb.clear();
                    self.sb_overflow = false;
                    State::Sb
                }
                State::Sb => {
                    if b == IAC {
                        State::SbIac
                    } else {
                        self.sb_push(b);
                        State::Sb
                    }
                }
                State::SbIac => match b {
                    SE => {
                        self.subnegotiation(&mut f.reply);
                        self.sb.clear();
                        State::Data
                    }
                    IAC => {
                        self.sb_push(IAC);
                        State::Sb
                    }
                    // a protocol error: end the subnegotiation without acting on it
                    _ => {
                        self.sb.clear();
                        State::Data
                    }
                },
            };
        }
        f
    }

    fn sb_push(&mut self, b: u8) {
        if self.sb.len() < MAX_SB {
            self.sb.push(b);
        } else {
            self.sb_overflow = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Telnet {
        Telnet::new("XTERM-256COLOR")
    }

    fn cmd(verb: u8, opt: u8) -> Vec<u8> {
        vec![IAC, verb, opt]
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    fn count(hay: &[u8], needle: &[u8]) -> usize {
        hay.windows(needle.len()).filter(|w| *w == needle).count()
    }

    #[test]
    fn plain_data_passes_through() {
        let f = t().feed(b"hello");
        assert_eq!(f.data, b"hello");
        assert!(f.reply.is_empty());
    }

    #[test]
    fn iac_iac_is_a_data_byte() {
        assert_eq!(t().feed(&[b'a', IAC, IAC, b'b']).data, [b'a', 0xFF, b'b']);
    }

    #[test]
    fn input_doubles_iac() {
        assert_eq!(t().encode_input(&[0xFF]), [IAC, IAC]);
        assert_eq!(t().encode_input(&[b'x', 0xFF, b'y']), [b'x', IAC, IAC, b'y']);
    }

    #[test]
    fn enter_becomes_cr_lf_until_binary() {
        let mut tn = t();
        assert_eq!(tn.encode_input(b"ls\r"), b"ls\r\n");
        assert_eq!(tn.encode_input(b"a\r\nb"), b"a\r\nb", "an existing LF is not doubled");
        tn.feed(&cmd(DO, BINARY));
        assert_eq!(tn.encode_input(b"ls\r"), b"ls\r");
    }

    #[test]
    fn cr_nul_becomes_cr() {
        assert_eq!(t().feed(b"a\r\0b").data, b"a\rb");
        assert_eq!(t().feed(b"a\r\nb").data, b"a\r\nb");
        let mut tn = t();
        tn.feed(b"x\r");
        assert_eq!(tn.feed(b"\0y").data, b"y", "CR NUL split across reads");
    }

    #[test]
    fn known_options_are_accepted() {
        let mut tn = t();
        let f = tn.feed(&cmd(WILL, ECHO));
        assert_eq!(f.reply, cmd(DO, ECHO));
        assert!(tn.remote_echo());
        assert_eq!(tn.feed(&cmd(DO, TTYPE)).reply, cmd(WILL, TTYPE));
        assert_eq!(tn.feed(&cmd(DO, SGA)).reply, cmd(WILL, SGA));
        // already requested by us: the server's agreement needs no answer
        let mut tn = t();
        tn.initial();
        assert!(tn.feed(&cmd(WILL, ECHO)).reply.is_empty());
        assert!(tn.remote_echo());
        // server turns echo off again
        assert_eq!(tn.feed(&cmd(WONT, ECHO)).reply, cmd(DONT, ECHO));
        assert!(!tn.remote_echo());
    }

    #[test]
    fn unknown_options_are_refused() {
        assert_eq!(t().feed(&cmd(DO, 99)).reply, cmd(WONT, 99));
        assert_eq!(t().feed(&cmd(WILL, 99)).reply, cmd(DONT, 99));
        // the server asking for LINEMODE (34) is refused as well
        assert_eq!(t().feed(&cmd(DO, 34)).reply, cmd(WONT, 34));
    }

    #[test]
    fn environ_is_refused() {
        let mut tn = t();
        assert_eq!(tn.feed(&cmd(DO, 39)).reply, cmd(WONT, 39));
        assert_eq!(tn.feed(&cmd(DO, 36)).reply, cmd(WONT, 36));
        let f = tn.feed(&[IAC, SB, 39, 1, IAC, SE, b'z']);
        assert!(f.reply.is_empty(), "no environment is ever sent");
        assert_eq!(f.data, b"z");
    }

    #[test]
    fn repeated_requests_are_answered_once() {
        let mut tn = t();
        let mut replies = Vec::new();
        for _ in 0..100 {
            replies.extend(tn.feed(&cmd(DO, 99)).reply);
            replies.extend(tn.feed(&cmd(WILL, 98)).reply);
            replies.extend(tn.feed(&cmd(WILL, ECHO)).reply);
        }
        assert_eq!(count(&replies, &cmd(WONT, 99)), 1);
        assert_eq!(count(&replies, &cmd(DONT, 98)), 1);
        assert_eq!(count(&replies, &cmd(DO, ECHO)), 1);
        // DO/DONT ping-pong: every real state change is answered, but never in a loop
        let mut tn = t();
        let mut replies = Vec::new();
        for _ in 0..50 {
            replies.extend(tn.feed(&cmd(DO, SGA)).reply);
            replies.extend(tn.feed(&cmd(DO, SGA)).reply);
            replies.extend(tn.feed(&cmd(DONT, SGA)).reply);
            replies.extend(tn.feed(&cmd(DONT, SGA)).reply);
        }
        assert_eq!(count(&replies, &cmd(WILL, SGA)), 50);
        assert_eq!(count(&replies, &cmd(WONT, SGA)), 50);
    }

    #[test]
    fn ttype_send_answers_xterm() {
        let mut tn = t();
        // not agreed yet: ignored
        assert!(tn.feed(&[IAC, SB, TTYPE, 1, IAC, SE]).reply.is_empty());
        tn.feed(&cmd(DO, TTYPE));
        let mut want = vec![IAC, SB, TTYPE, 0];
        want.extend_from_slice(b"XTERM-256COLOR");
        want.extend_from_slice(&[IAC, SE]);
        assert_eq!(tn.feed(&[IAC, SB, TTYPE, 1, IAC, SE]).reply, want);
    }

    #[test]
    fn naws_waits_for_agreement_then_sends_current_size() {
        let mut tn = t();
        assert!(tn.resize(100, 30).is_empty());
        let f = tn.feed(&cmd(DO, NAWS));
        assert!(contains(&f.reply, &cmd(WILL, NAWS)));
        assert!(contains(&f.reply, &[IAC, SB, NAWS, 0, 100, 0, 30, IAC, SE]));
        assert_eq!(tn.resize(120, 40), [IAC, SB, NAWS, 0, 120, 0, 40, IAC, SE]);
        // after our own WILL (initial) the server's DO also triggers the size
        let mut tn = t();
        tn.resize(80, 24);
        tn.initial();
        assert_eq!(tn.feed(&cmd(DO, NAWS)).reply, [IAC, SB, NAWS, 0, 80, 0, 24, IAC, SE]);
    }

    #[test]
    fn naws_values_with_255_are_doubled() {
        let mut tn = t();
        tn.feed(&cmd(DO, NAWS));
        assert_eq!(tn.resize(255, 24), [IAC, SB, NAWS, 0, 255, 255, 0, 24, IAC, SE]);
        assert_eq!(tn.resize(511, 24), [IAC, SB, NAWS, 1, 255, 255, 0, 24, IAC, SE]);
    }

    #[test]
    fn unterminated_subnegotiation_is_bounded() {
        let mut tn = t();
        tn.feed(&cmd(DO, TTYPE));
        let mut garbage = vec![IAC, SB, TTYPE];
        garbage.extend(std::iter::repeat_n(b'x', 1024 * 1024));
        let f = tn.feed(&garbage);
        assert!(f.data.is_empty() && f.reply.is_empty());
        assert!(tn.sb_len() <= 4096);
        let f = tn.feed(&[IAC, SE, b'o', b'k']);
        assert_eq!(f.data, b"ok");
        assert!(f.reply.is_empty(), "an oversized subnegotiation is dropped, not answered");
    }

    #[test]
    fn other_commands_are_ignored() {
        let f = t().feed(&[b'a', IAC, NOP, b'b', IAC, GA, b'c', IAC, 242 /* DM */, b'd']);
        assert_eq!(f.data, b"abcd");
    }

    #[test]
    fn initial_offers() {
        let mut tn = t();
        let i = tn.initial();
        for c in [cmd(WILL, TTYPE), cmd(WILL, NAWS), cmd(DO, SGA), cmd(DO, ECHO), cmd(WILL, SGA)] {
            assert!(contains(&i, &c), "{c:?}");
        }
    }

    #[test]
    fn feeding_byte_by_byte_equals_feeding_at_once() {
        let mut input = Vec::new();
        input.extend_from_slice(b"login: ");
        input.extend(cmd(DO, TTYPE));
        input.extend(cmd(WILL, ECHO));
        input.extend([IAC, IAC, b'a', b'\r', 0, b'b']);
        input.extend([IAC, SB, TTYPE, 1, IAC, SE]);
        input.extend(cmd(DO, NAWS));
        input.extend(cmd(DO, 39));
        input.extend([IAC, SB, 39, 1, 0xFF, 0xFF, IAC, SE]);
        input.extend_from_slice(b"done\r\n");

        let whole = {
            let mut tn = t();
            tn.resize(80, 24);
            tn.feed(&input)
        };
        for split in 0..=input.len() {
            let mut tn = t();
            tn.resize(80, 24);
            let a = tn.feed(&input[..split]);
            let b = tn.feed(&input[split..]);
            assert_eq!([a.data, b.data].concat(), whole.data, "split at {split}");
            assert_eq!([a.reply, b.reply].concat(), whole.reply, "split at {split}");
        }
        let mut tn = t();
        tn.resize(80, 24);
        let (mut data, mut reply) = (Vec::new(), Vec::new());
        for byte in &input {
            let f = tn.feed(std::slice::from_ref(byte));
            data.extend(f.data);
            reply.extend(f.reply);
        }
        assert_eq!((data, reply), (whole.data, whole.reply));
    }
}
