//! HOTP (RFC 4226) / TOTP (RFC 6238) mit HMAC-SHA1 – wie pam_google_authenticator.

use hmac::{Hmac, KeyInit, Mac};
use zeroize::Zeroize;

/// Base32-Secret dekodieren (tolerant gegenüber Leerzeichen, Kleinbuchstaben, Padding).
pub fn decode_secret(input: &str) -> Result<Vec<u8>, String> {
    let s: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let mut spec = data_encoding::BASE32_NOPAD.specification();
    spec.check_trailing_bits = false;
    let enc = spec.encoding().map_err(|e| e.to_string())?;
    let bytes = enc
        .decode(s.as_bytes())
        .map_err(|_| "Secret ist kein gültiges Base32 (A–Z, 2–7)".to_string())?;
    if bytes.is_empty() {
        return Err("Secret ist leer".into());
    }
    Ok(bytes)
}

pub fn encode_secret(bytes: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(bytes)
}

pub fn hotp(key: &[u8], counter: u64, digits: u32) -> String {
    let mut m =
        <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(key).expect("beliebige Schlüssellänge");
    m.update(&counter.to_be_bytes());
    let mut h = m.finalize().into_bytes().to_vec();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    h.zeroize();
    format!(
        "{:0w$}",
        bin as u64 % 10u64.pow(digits),
        w = digits as usize
    )
}

/// 6-stelliger Code für ein Base32-Secret und einen Zähler (wie pam_google_authenticator).
pub fn code(secret: &str, counter: u64) -> String {
    match decode_secret(secret) {
        Ok(mut key) => {
            let c = hotp(&key, counter, 6);
            key.zeroize();
            c
        }
        Err(_) => "------".into(),
    }
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_vectors() {
        // RFC 4226 Anhang D
        let k = b"12345678901234567890";
        let exp = ["755224", "287082", "359152", "969429", "338314"];
        for (i, e) in exp.iter().enumerate() {
            assert_eq!(hotp(k, i as u64, 6), *e);
        }
        // RFC 6238 Anhang B (SHA1, 8 Stellen)
        assert_eq!(hotp(k, 59 / 30, 8), "94287082");
        assert_eq!(hotp(k, 1111111109 / 30, 8), "07081804");
        assert_eq!(hotp(k, 20000000000 / 30, 8), "65353130");
    }

    #[test]
    fn base32() {
        let s = encode_secret(b"12345678901234567890");
        assert_eq!(s, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            decode_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(),
            b"12345678901234567890"
        );
        assert_eq!(code(&s, 1), "287082");
        assert!(decode_secret("189!").is_err());
        assert!(decode_secret(" ").is_err());
    }
}
