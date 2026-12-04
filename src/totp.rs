//! TOTP (RFC 6238) / HOTP (RFC 4226) und `otpauth://`-URIs.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Algorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    pub const ALL: [Algorithm; 3] = [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512];

    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Some(Algorithm::Sha1),
            "SHA256" => Some(Algorithm::Sha256),
            "SHA512" => Some(Algorithm::Sha512),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Account {
    pub name: String,
    #[serde(default)]
    pub issuer: String,
    /// Base32, normalisiert (Großbuchstaben, ohne Leerzeichen/Padding).
    pub secret: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub algorithm: Algorithm,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
}

fn default_digits() -> u32 {
    6
}
fn default_period() -> u64 {
    30
}

/// Normalisiert und prüft ein Base32-Secret. Gibt das normalisierte Secret zurück.
pub fn normalize_secret(input: &str) -> Result<String, String> {
    let s: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if s.is_empty() {
        return Err("Secret ist leer".into());
    }
    decode_base32(&s)?;
    Ok(s)
}

fn decode_base32(s: &str) -> Result<Vec<u8>, String> {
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

fn hmac_digest(alg: Algorithm, key: &[u8], msg: &[u8]) -> Vec<u8> {
    macro_rules! run {
        ($h:ty) => {{
            let mut m = <Hmac<$h> as KeyInit>::new_from_slice(key)
                .expect("HMAC akzeptiert jede Schlüssellänge");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }};
    }
    match alg {
        Algorithm::Sha1 => run!(sha1::Sha1),
        Algorithm::Sha256 => run!(sha2::Sha256),
        Algorithm::Sha512 => run!(sha2::Sha512),
    }
}

pub fn hotp(alg: Algorithm, key: &[u8], counter: u64, digits: u32) -> String {
    let mut h = hmac_digest(alg, key, &counter.to_be_bytes());
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    h.zeroize();
    let code = bin as u64 % 10u64.pow(digits);
    format!("{:0width$}", code, width = digits as usize)
}

impl Account {
    pub fn display_name(&self) -> String {
        if self.issuer.is_empty() || self.name.starts_with(&self.issuer) {
            self.name.clone()
        } else if self.name.is_empty() {
            self.issuer.clone()
        } else {
            format!("{} ({})", self.issuer, self.name)
        }
    }

    /// Code für den Zeitpunkt `unix_secs`.
    pub fn code_at(&self, unix_secs: u64) -> String {
        match decode_base32(&self.secret) {
            Ok(mut key) => {
                let c = hotp(
                    self.algorithm,
                    &key,
                    unix_secs / self.period.max(1),
                    self.digits,
                );
                key.zeroize();
                c
            }
            Err(_) => "-".repeat(self.digits as usize),
        }
    }

    /// Parst eine `otpauth://totp/...`-URI (wie sie in QR-Codes steckt).
    pub fn from_uri(uri: &str) -> Result<Account, String> {
        let u = url::Url::parse(uri.trim()).map_err(|e| format!("Ungültige URI: {e}"))?;
        if u.scheme() != "otpauth" {
            return Err("URI muss mit otpauth:// beginnen".into());
        }
        if u.host_str().map(|h| h.to_ascii_lowercase()) != Some("totp".into()) {
            return Err("Nur TOTP (otpauth://totp/…) wird unterstützt".into());
        }
        let label = percent_encoding::percent_decode_str(u.path().trim_start_matches('/'))
            .decode_utf8_lossy()
            .into_owned();
        let (mut issuer, name) = match label.split_once(':') {
            Some((i, n)) => (i.trim().to_string(), n.trim().to_string()),
            None => (String::new(), label.trim().to_string()),
        };
        let mut acc = Account {
            name,
            issuer: String::new(),
            secret: String::new(),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
        };
        for (k, v) in u.query_pairs() {
            match k.to_ascii_lowercase().as_str() {
                "secret" => acc.secret = normalize_secret(&v)?,
                "issuer" => issuer = v.trim().to_string(),
                "algorithm" => {
                    acc.algorithm = Algorithm::parse(&v)
                        .ok_or_else(|| format!("Unbekannter Algorithmus: {v}"))?
                }
                "digits" => {
                    acc.digits = v
                        .parse()
                        .ok()
                        .filter(|d| (6..=8).contains(d))
                        .ok_or("digits muss 6, 7 oder 8 sein")?
                }
                "period" => {
                    acc.period = v
                        .parse()
                        .ok()
                        .filter(|p| (1..=600).contains(p))
                        .ok_or("period muss zwischen 1 und 600 liegen")?
                }
                _ => {}
            }
        }
        if acc.secret.is_empty() {
            return Err("URI enthält kein secret".into());
        }
        acc.issuer = issuer;
        if acc.name.is_empty() {
            acc.name = acc.issuer.clone();
        }
        Ok(acc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Anhang B
    #[test]
    fn rfc6238_vectors() {
        let k1 = b"12345678901234567890";
        let k256 = b"12345678901234567890123456789012";
        let k512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let cases: [(u64, &str, &str, &str); 3] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, s1, s256, s512) in cases {
            assert_eq!(hotp(Algorithm::Sha1, k1, t / 30, 8), s1);
            assert_eq!(hotp(Algorithm::Sha256, k256, t / 30, 8), s256);
            assert_eq!(hotp(Algorithm::Sha512, k512, t / 30, 8), s512);
        }
    }

    #[test]
    fn account_code_from_base32() {
        // "12345678901234567890" base32
        let a = Account {
            name: "t".into(),
            issuer: String::new(),
            secret: normalize_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
        };
        assert_eq!(a.code_at(59), "287082");
    }

    #[test]
    fn parse_uri() {
        let a = Account::from_uri(
            "otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30",
        )
        .unwrap();
        assert_eq!(a.issuer, "ACME Co");
        assert_eq!(a.name, "john.doe@email.com");
        assert_eq!(a.digits, 6);
        assert!(Account::from_uri("otpauth://hotp/x?secret=AAAA").is_err());
        assert!(Account::from_uri("otpauth://totp/x").is_err());
    }

    #[test]
    fn bad_secret() {
        assert!(normalize_secret("189!").is_err());
        assert!(normalize_secret("   ").is_err());
    }
}
