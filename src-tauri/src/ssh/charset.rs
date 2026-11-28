//! Convert between the server's character set and the UTF-8 the terminal speaks.

pub use rm_vault::Charset;

/// Turns bytes from the server into UTF-8 for the terminal. UTF-8 passes through
/// untouched (xterm.js reassembles sequences split across packets itself); the
/// single-byte charsets map every byte on its own, so no state is needed.
pub struct Decoder {
    charset: Charset,
}

impl Decoder {
    pub fn new(charset: Charset) -> Self {
        Decoder { charset }
    }

    pub fn decode(&mut self, bytes: &[u8]) -> Vec<u8> {
        match self.charset {
            Charset::Utf8 => bytes.to_vec(),
            // ISO-8859-1 maps each byte to the same code point.
            Charset::Latin1 => bytes.iter().map(|&b| b as char).collect::<String>().into_bytes(),
            Charset::Windows1252 => {
                encoding_rs::WINDOWS_1252.decode_without_bom_handling(bytes).0.into_owned().into_bytes()
            }
        }
    }
}

/// Convert UTF-8 typed in the terminal to the server's charset; characters the charset
/// cannot represent become `?`.
pub fn encode(charset: Charset, utf8: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(utf8);
    match charset {
        Charset::Utf8 => utf8.to_vec(),
        Charset::Latin1 => text.chars().map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?')).collect(),
        Charset::Windows1252 => {
            let mut out = Vec::with_capacity(text.len());
            let mut buf = [0u8; 4];
            for c in text.chars() {
                let (bytes, _, unmappable) = encoding_rs::WINDOWS_1252.encode(c.encode_utf8(&mut buf));
                if unmappable {
                    out.push(b'?');
                } else {
                    out.extend_from_slice(&bytes);
                }
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_passes_through() {
        let mut d = Decoder::new(Charset::Utf8);
        assert_eq!(d.decode(&[0xc3]), vec![0xc3]);
        assert_eq!(d.decode(&[0xbc]), vec![0xbc]);
        assert_eq!(encode(Charset::Utf8, "ü".as_bytes()), "ü".as_bytes());
    }

    #[test]
    fn latin1_roundtrip() {
        let mut d = Decoder::new(Charset::Latin1);
        assert_eq!(d.decode(&[0x47, 0xfc, 0x6e]), "Gün".as_bytes());
        assert_eq!(encode(Charset::Latin1, "Gün€".as_bytes()), vec![0x47, 0xfc, 0x6e, b'?']);
    }

    #[test]
    fn windows1252_euro() {
        assert_eq!(Decoder::new(Charset::Windows1252).decode(&[0x80]), "€".as_bytes());
        assert_eq!(encode(Charset::Windows1252, "€".as_bytes()), vec![0x80]);
    }
}
