//! Konten des Desktop-Authenticators: `otpauth://`-URIs und
//! Google-Authenticator-Export (`otpauth-migration://offline?data=…`).

use crate::totp::{self, Algorithm};
use data_encoding::{BASE64, BASE64_NOPAD, BASE64URL, BASE64URL_NOPAD};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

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
    #[zeroize(skip)]
    pub digits: u32,
    #[serde(default = "default_period")]
    #[zeroize(skip)]
    pub period: u64,
    /// `Some(zähler)` = HOTP, `None` = TOTP
    #[serde(default)]
    #[zeroize(skip)]
    pub counter: Option<u64>,
}

fn default_digits() -> u32 {
    6
}
fn default_period() -> u64 {
    30
}

/// Base32-Secret prüfen und normalisieren.
pub fn normalize_secret(input: &str) -> Result<String, String> {
    let bytes = totp::decode_secret(input)?;
    Ok(totp::encode_secret(&bytes))
}

impl Account {
    pub fn new_totp(name: String, issuer: String, secret: String) -> Account {
        Account {
            name,
            issuer,
            secret,
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            counter: None,
        }
    }

    pub fn display_name(&self) -> String {
        if self.issuer.is_empty() || self.name.starts_with(&self.issuer) {
            self.name.clone()
        } else if self.name.is_empty() {
            self.issuer.clone()
        } else {
            format!("{} ({})", self.issuer, self.name)
        }
    }

    fn code_for(&self, counter: u64) -> String {
        match totp::decode_secret(&self.secret) {
            Ok(mut key) => {
                let c = totp::hotp_with(self.algorithm, &key, counter, self.digits);
                key.zeroize();
                c
            }
            Err(_) => "-".repeat(self.digits as usize),
        }
    }

    /// (aktueller Code, nächster Code)
    pub fn codes(&self, unix_secs: u64) -> (String, String) {
        let c = match self.counter {
            Some(c) => c,
            None => unix_secs / self.period.max(1),
        };
        (self.code_for(c), self.code_for(c + 1))
    }

    /// Gleiches Konto (gleiches Secret)?
    pub fn same_secret(&self, other: &Account) -> bool {
        self.secret == other.secret
    }

    pub fn from_uri(uri: &str) -> Result<Account, String> {
        let u = url::Url::parse(uri.trim()).map_err(|e| format!("Ungültige URI: {e}"))?;
        if u.scheme() != "otpauth" {
            return Err("URI muss mit otpauth:// beginnen".into());
        }
        let host = u.host_str().unwrap_or_default().to_ascii_lowercase();
        let hotp = match host.as_str() {
            "totp" => false,
            "hotp" => true,
            _ => return Err(format!("Unbekannter Typ „{host}“")),
        };
        let label = percent_encoding::percent_decode_str(u.path().trim_start_matches('/'))
            .decode_utf8_lossy()
            .into_owned();
        let (mut issuer, name) = match label.split_once(':') {
            Some((i, n)) => (i.trim().to_string(), n.trim().to_string()),
            None => (String::new(), label.trim().to_string()),
        };
        let mut acc = Account::new_totp(name, String::new(), String::new());
        if hotp {
            acc.counter = Some(0);
        }
        for (k, v) in u.query_pairs() {
            match k.to_ascii_lowercase().as_str() {
                "secret" => acc.secret = normalize_secret(&v)?,
                "issuer" => issuer = v.trim().to_string(),
                "algorithm" => {
                    acc.algorithm = Algorithm::parse(&v)
                        .ok_or_else(|| format!("Nicht unterstützter Algorithmus: {v}"))?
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
                "counter" if hotp => {
                    acc.counter = Some(v.parse().map_err(|_| "counter ist keine Zahl")?)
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

// ------------------------------------------------------------------
// Google-Authenticator-Export
// ------------------------------------------------------------------

/// Ergebnis eines Export-QR-Codes.
#[derive(Debug, Default)]
pub struct Migration {
    pub accounts: Vec<Account>,
    pub skipped: Vec<String>,
    pub batch_index: u64,
    pub batch_size: u64,
}

/// Minimaler Protobuf-Leser (nur was MigrationPayload braucht).
struct Pb<'a> {
    b: &'a [u8],
    i: usize,
}

enum Val<'a> {
    Int(u64),
    Bytes(&'a [u8]),
}

impl<'a> Pb<'a> {
    fn varint(&mut self) -> Result<u64, String> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self.b.get(self.i).ok_or("Export-Daten abgeschnitten")?;
            self.i += 1;
            v |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err("Ungültige Export-Daten (varint)".into())
    }

    fn next(&mut self) -> Result<Option<(u64, Val<'a>)>, String> {
        if self.i >= self.b.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        let val = match key & 7 {
            0 => Val::Int(self.varint()?),
            1 => {
                self.i += 8;
                Val::Int(0)
            }
            2 => {
                let len = self.varint()? as usize;
                let end = self.i.checked_add(len).filter(|e| *e <= self.b.len());
                let end = end.ok_or("Export-Daten abgeschnitten")?;
                let s = &self.b[self.i..end];
                self.i = end;
                Val::Bytes(s)
            }
            5 => {
                self.i += 4;
                Val::Int(0)
            }
            w => return Err(format!("Ungültige Export-Daten (Typ {w})")),
        };
        if self.i > self.b.len() {
            return Err("Export-Daten abgeschnitten".into());
        }
        Ok(Some((key >> 3, val)))
    }
}

fn parse_otp_parameters(b: &[u8]) -> Result<Result<Account, String>, String> {
    let mut pb = Pb { b, i: 0 };
    let (mut secret, mut name, mut issuer) = (Vec::new(), String::new(), String::new());
    let (mut alg, mut digits, mut kind, mut counter) = (0u64, 0u64, 0u64, 0u64);
    while let Some((field, v)) = pb.next()? {
        match (field, v) {
            (1, Val::Bytes(x)) => secret = x.to_vec(),
            (2, Val::Bytes(x)) => name = String::from_utf8_lossy(x).into_owned(),
            (3, Val::Bytes(x)) => issuer = String::from_utf8_lossy(x).into_owned(),
            (4, Val::Int(x)) => alg = x,
            (5, Val::Int(x)) => digits = x,
            (6, Val::Int(x)) => kind = x,
            (7, Val::Int(x)) => counter = x,
            _ => {}
        }
    }
    let label = if name.is_empty() {
        issuer.clone()
    } else {
        name.clone()
    };
    if secret.is_empty() {
        return Ok(Err(format!("{label}: kein Secret")));
    }
    let algorithm = match alg {
        0 | 1 => Algorithm::Sha1,
        2 => Algorithm::Sha256,
        3 => Algorithm::Sha512,
        _ => return Ok(Err(format!("{label}: MD5 wird nicht unterstützt"))),
    };
    // In Google-Exporten steht oft „Aussteller:Konto“ im Namen
    if !issuer.is_empty()
        && let Some(rest) = name.strip_prefix(&format!("{issuer}:"))
    {
        name = rest.trim().to_string();
    }
    let acc = Account {
        name,
        issuer,
        secret: totp::encode_secret(&secret),
        algorithm,
        digits: if digits == 2 { 8 } else { 6 },
        period: 30,
        counter: (kind == 1).then_some(counter),
    };
    secret.zeroize();
    Ok(Ok(acc))
}

/// Parst `otpauth-migration://offline?data=…` (Google Authenticator → „Konten übertragen“).
pub fn parse_migration(uri: &str) -> Result<Migration, String> {
    let uri = uri.trim();
    let u = url::Url::parse(uri).map_err(|e| format!("Ungültige URI: {e}"))?;
    if u.scheme() != "otpauth-migration" {
        return Err("Kein Google-Authenticator-Export (otpauth-migration://)".into());
    }
    let data = u
        .query_pairs()
        .find(|(k, _)| k == "data")
        .map(|(_, v)| v.replace(' ', "+"))
        .ok_or("Export enthält keine Daten")?;
    let raw = [BASE64, BASE64_NOPAD, BASE64URL, BASE64URL_NOPAD]
        .iter()
        .find_map(|e| e.decode(data.trim().as_bytes()).ok())
        .ok_or("Export-Daten sind kein gültiges Base64")?;

    let mut m = Migration {
        batch_size: 1,
        ..Default::default()
    };
    let mut pb = Pb { b: &raw, i: 0 };
    while let Some((field, v)) = pb.next()? {
        match (field, v) {
            (1, Val::Bytes(x)) => match parse_otp_parameters(x)? {
                Ok(a) => m.accounts.push(a),
                Err(e) => m.skipped.push(e),
            },
            (3, Val::Int(x)) => m.batch_size = x.max(1),
            (4, Val::Int(x)) => m.batch_index = x,
            _ => {}
        }
    }
    if m.accounts.is_empty() && m.skipped.is_empty() {
        return Err("Export enthält keine Konten".into());
    }
    Ok(m)
}

/// Liest beliebigen Text (eine oder mehrere Zeilen mit otpauth:// bzw.
/// otpauth-migration://) und liefert Konten, Fehler und Hinweise.
pub fn parse_any(text: &str) -> (Vec<Account>, Vec<String>, Vec<String>) {
    let (mut accs, mut errs, mut notes) = (vec![], vec![], vec![]);
    for line in text.split_whitespace() {
        if line.starts_with("otpauth-migration://") {
            match parse_migration(line) {
                Ok(m) => {
                    if m.batch_size > 1 {
                        notes.push(format!(
                            "Export-QR-Code {} von {} eingelesen – bitte auch die übrigen einlesen.",
                            m.batch_index + 1,
                            m.batch_size
                        ));
                    }
                    accs.extend(m.accounts);
                    errs.extend(m.skipped);
                }
                Err(e) => errs.push(e),
            }
        } else if line.starts_with("otpauth://") {
            match Account::from_uri(line) {
                Ok(a) => accs.push(a),
                Err(e) => errs.push(e),
            }
        }
    }
    (accs, errs, notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Protobuf-Schreiber nur für Tests.
    fn field_bytes(out: &mut Vec<u8>, f: u64, b: &[u8]) {
        varint(out, f << 3 | 2);
        varint(out, b.len() as u64);
        out.extend_from_slice(b);
    }
    fn field_int(out: &mut Vec<u8>, f: u64, v: u64) {
        varint(out, f << 3);
        varint(out, v);
    }
    fn varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }

    #[test]
    fn migration_roundtrip() {
        let mut p1 = vec![];
        field_bytes(&mut p1, 1, b"12345678901234567890");
        field_bytes(&mut p1, 2, b"GitHub:alice");
        field_bytes(&mut p1, 3, b"GitHub");
        field_int(&mut p1, 4, 1);
        field_int(&mut p1, 5, 1);
        field_int(&mut p1, 6, 2);
        let mut p2 = vec![];
        field_bytes(&mut p2, 1, b"abcdefghij");
        field_bytes(&mut p2, 2, b"bob@example.com");
        field_int(&mut p2, 4, 2);
        field_int(&mut p2, 5, 2);
        field_int(&mut p2, 6, 1);
        field_int(&mut p2, 7, 42);
        let mut p3 = vec![];
        field_bytes(&mut p3, 1, b"xx");
        field_bytes(&mut p3, 2, b"old");
        field_int(&mut p3, 4, 4); // MD5
        let mut payload = vec![];
        field_bytes(&mut payload, 1, &p1);
        field_bytes(&mut payload, 1, &p2);
        field_bytes(&mut payload, 1, &p3);
        field_int(&mut payload, 2, 1);
        field_int(&mut payload, 3, 2);
        field_int(&mut payload, 4, 0);
        let data = BASE64.encode(&payload);
        let uri = format!(
            "otpauth-migration://offline?data={}",
            percent_encoding::utf8_percent_encode(&data, percent_encoding::NON_ALPHANUMERIC)
        );
        let m = parse_migration(&uri).unwrap();
        assert_eq!(m.accounts.len(), 2);
        assert_eq!(m.skipped.len(), 1);
        assert_eq!((m.batch_index, m.batch_size), (0, 2));
        let a = &m.accounts[0];
        assert_eq!((a.issuer.as_str(), a.name.as_str()), ("GitHub", "alice"));
        assert_eq!(a.secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(a.counter, None);
        assert_eq!(a.codes(59).0, "287082");
        let b = &m.accounts[1];
        assert_eq!(
            (b.algorithm, b.digits, b.counter),
            (Algorithm::Sha256, 8, Some(42))
        );
        let (_, _, notes) = parse_any(&uri);
        assert_eq!(notes.len(), 1);
    }

    /// Beispiel aus dem Umlauf (dim13/otpauth), wie es die App erzeugt.
    #[test]
    fn migration_real_world() {
        let uri = "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZSABKAEwAhABGAEgACjr4JKK%2Bf%2F%2F%2F%2F8B";
        let m = parse_migration(uri).unwrap();
        assert_eq!(m.accounts.len(), 1);
        let a = &m.accounts[0];
        assert_eq!(a.issuer, "Example");
        assert_eq!(a.name, "alice@google.com");
        assert_eq!(a.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(a.counter, None);
    }

    #[test]
    fn otpauth_uri() {
        let a = Account::from_uri(
            "otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&digits=8&algorithm=SHA256",
        )
        .unwrap();
        assert_eq!(a.issuer, "ACME Co");
        assert_eq!(a.name, "john.doe@email.com");
        assert_eq!((a.digits, a.algorithm), (8, Algorithm::Sha256));
        let h = Account::from_uri("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=5").unwrap();
        assert_eq!(h.counter, Some(5));
        assert!(Account::from_uri("otpauth://totp/x").is_err());
        assert!(parse_migration("otpauth-migration://offline?data=%%%").is_err());
    }
}
