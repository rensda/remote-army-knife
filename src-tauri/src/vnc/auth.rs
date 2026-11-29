//! VNC authentication (security type 2): the server's 16-byte challenge encrypted with DES
//! under the password. Weak by design (8 characters, DES) — spec 7 warns about it.

use des::cipher::{BlockCipherEncrypt, KeyInit};
use des::Des;
use zeroize::Zeroizing;

/// The 16-byte answer to `challenge`. The key is the first 8 bytes of the password
/// (Latin-1, characters beyond Latin-1 as '?', zero-padded), each byte bit-reversed — the
/// historical VNC quirk.
pub fn vnc_response(password: &str, challenge: &[u8; 16]) -> [u8; 16] {
    let mut key = Zeroizing::new([0u8; 8]);
    for (k, c) in key.iter_mut().zip(password.chars()) {
        let b = u8::try_from(u32::from(c)).unwrap_or(b'?');
        *k = b.reverse_bits();
    }
    let des = Des::new_from_slice(key.as_slice()).expect("8-byte key");
    let mut out = *challenge;
    let (first, second) = out.split_at_mut(8);
    for block in [first, second] {
        des.encrypt_block(block.try_into().expect("8-byte block"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn challenge() -> [u8; 16] {
        std::array::from_fn(|i| i as u8)
    }

    /// Expected values computed independently with .NET's DES (ECB, bit-reversed key).
    #[test]
    fn vnc_response_matches_dotnet_vector() {
        assert_eq!(hex(&vnc_response("Geheim12", &challenge())), "f2fc20508bdc88180eb650aca295a6ce");
        assert_eq!(hex(&vnc_response("pw", &challenge())), "858600d9af143c9e6541d3dd92a835d0");
    }

    #[test]
    fn only_first_eight_characters_count() {
        assert_eq!(vnc_response("Geheim12XYZ", &challenge()), vnc_response("Geheim12", &challenge()));
    }
}
