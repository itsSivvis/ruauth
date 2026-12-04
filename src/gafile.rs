//! Lesen/Schreiben der `~/.google_authenticator`-Datei von
//! [google-authenticator-libpam](https://github.com/google/google-authenticator-libpam).
//!
//! Aufbau (wie vom CLI-Tool `google-authenticator` erzeugt):
//! ```text
//! JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP      ← Base32-Secret
//! " RATE_LIMIT 3 30                       ← Optionen (Zeilen beginnen mit `" `)
//! " WINDOW_SIZE 17
//! " DISALLOW_REUSE
//! " TOTP_AUTH
//! 12345678                                ← Notfall-Codes (8 Stellen, je einmal gültig)
//! ```
//! Das PAM-Modul ergänzt Laufzeitdaten (z. B. Zeitstempel hinter `DISALLOW_REUSE`
//! oder `RATE_LIMIT`, `HOTP_COUNTER`, `TIME_SKEW`); unbekannte Zeilen bleiben erhalten.

use crate::totp;
use std::path::{Path, PathBuf};

pub const DEFAULT_WINDOW: u32 = 3;
pub const DEFAULT_STEP: u64 = 30;
pub const MAX_SCRATCH: usize = 10;

#[derive(Debug, Clone, PartialEq)]
pub struct GaFile {
    pub secret: String,
    /// Optionszeilen als (Schlüssel, Rest) in Datei-Reihenfolge.
    pub options: Vec<(String, String)>,
    pub scratch: Vec<String>,
}

/// Einstellungen beim Einrichten bzw. Bearbeiten.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub totp: bool,
    pub disallow_reuse: bool,
    pub window: u32,
    pub step: u64,
    pub rate_limit: Option<(u32, u32)>,
}

impl Default for Settings {
    fn default() -> Self {
        // Entspricht den Empfehlungen von `google-authenticator -t -d -r 3 -R 30`
        Settings {
            totp: true,
            disallow_reuse: true,
            window: DEFAULT_WINDOW,
            step: DEFAULT_STEP,
            rate_limit: Some((3, 30)),
        }
    }
}

pub fn default_path() -> PathBuf {
    directories::BaseDirs::new()
        .map(|b| b.home_dir().join(".google_authenticator"))
        .unwrap_or_else(|| PathBuf::from(".google_authenticator"))
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("Zufallsquelle des Betriebssystems nicht verfügbar");
    b
}

/// 8-stelliger Notfall-Code ohne führende Null – wie im CLI-Tool.
pub fn new_scratch_code() -> String {
    loop {
        let b = random_bytes(4);
        let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x7fff_ffff;
        let code = n % 100_000_000;
        if code >= 10_000_000 {
            return format!("{code:08}");
        }
    }
}

impl GaFile {
    /// Neue Datei mit 160-Bit-Secret (wie `google-authenticator`).
    pub fn generate(settings: &Settings, scratch_codes: usize) -> GaFile {
        let mut f = GaFile {
            secret: totp::encode_secret(&random_bytes(20)),
            options: vec![],
            scratch: (0..scratch_codes.min(MAX_SCRATCH))
                .map(|_| new_scratch_code())
                .collect(),
        };
        f.apply(settings);
        f
    }

    pub fn parse(text: &str) -> Result<GaFile, String> {
        let mut lines = text.lines();
        let secret = lines
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("Datei ist leer")?
            .to_string();
        totp::decode_secret(&secret).map_err(|e| format!("Erste Zeile: {e}"))?;
        let mut f = GaFile {
            secret,
            options: vec![],
            scratch: vec![],
        };
        for line in lines {
            if let Some(rest) = line.strip_prefix("\" ") {
                let rest = rest.trim();
                let (k, v) = rest.split_once(' ').unwrap_or((rest, ""));
                f.options.push((k.to_string(), v.trim().to_string()));
            } else if !line.trim().is_empty() {
                f.scratch.push(line.trim().to_string());
            }
        }
        Ok(f)
    }

    pub fn load(path: &Path) -> Result<GaFile, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text)
    }

    pub fn serialize(&self) -> String {
        let mut s = format!("{}\n", self.secret);
        for (k, v) in &self.options {
            if v.is_empty() {
                s += &format!("\" {k}\n");
            } else {
                s += &format!("\" {k} {v}\n");
            }
        }
        for c in &self.scratch {
            s += &format!("{c}\n");
        }
        s
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Option setzen/entfernen. Ist der Wert (erste `n` Felder) unverändert,
    /// bleibt die Zeile samt Laufzeitdaten des PAM-Moduls erhalten.
    fn set(&mut self, key: &str, value: Option<String>, keep_if_fields: usize) {
        let pos = self.options.iter().position(|(k, _)| k == key);
        match (pos, value) {
            (Some(i), None) => {
                self.options.remove(i);
            }
            (Some(i), Some(v)) => {
                let old: Vec<&str> = self.options[i].1.split_whitespace().collect();
                let new: Vec<&str> = v.split_whitespace().collect();
                let same = old.len() >= keep_if_fields
                    && new.len() >= keep_if_fields
                    && old[..keep_if_fields] == new[..keep_if_fields];
                if !same {
                    self.options[i].1 = v;
                }
            }
            // Neue Optionen vorne einfügen – gleiche Reihenfolge wie das CLI-Tool
            (None, Some(v)) => self.options.insert(0, (key.to_string(), v)),
            (None, None) => {}
        }
    }

    pub fn settings(&self) -> Settings {
        let rate = self.get("RATE_LIMIT").and_then(|v| {
            let mut it = v.split_whitespace().map(|x| x.parse::<u32>().ok());
            Some((it.next()??, it.next()??))
        });
        Settings {
            totp: self.get("TOTP_AUTH").is_some() || self.get("HOTP_COUNTER").is_none(),
            disallow_reuse: self.get("DISALLOW_REUSE").is_some(),
            window: self
                .get("WINDOW_SIZE")
                .and_then(|v| v.split_whitespace().next()?.parse().ok())
                .unwrap_or(DEFAULT_WINDOW),
            step: self
                .get("STEP_SIZE")
                .and_then(|v| v.split_whitespace().next()?.parse().ok())
                .filter(|s| (1..=60).contains(s))
                .unwrap_or(DEFAULT_STEP),
            rate_limit: rate,
        }
    }

    pub fn apply(&mut self, s: &Settings) {
        // Neue Zeilen landen oben – Reihenfolge wie das CLI-Tool:
        // RATE_LIMIT, WINDOW_SIZE, STEP_SIZE, DISALLOW_REUSE, TOTP_AUTH
        self.set(
            "DISALLOW_REUSE",
            (s.totp && s.disallow_reuse).then(String::new),
            0,
        );
        let step = (s.totp && s.step != DEFAULT_STEP).then(|| s.step.to_string());
        self.set("STEP_SIZE", step, 1);
        let win = (s.window != DEFAULT_WINDOW).then(|| s.window.to_string());
        self.set("WINDOW_SIZE", win, 1);
        let rate = s.rate_limit.map(|(n, m)| format!("{n} {m}"));
        self.set("RATE_LIMIT", rate, 2);
        if s.totp {
            self.set("HOTP_COUNTER", None, 0);
            self.set("TOTP_AUTH", Some(String::new()), 0);
        } else {
            self.set("TOTP_AUTH", None, 0);
            if self.get("HOTP_COUNTER").is_none() {
                self.set("HOTP_COUNTER", Some("1".into()), 1);
            }
        }
        // Reihenfolge wie beim CLI: TOTP_AUTH bzw. HOTP_COUNTER zuletzt
        if let Some(i) = self
            .options
            .iter()
            .position(|(k, _)| k == "TOTP_AUTH" || k == "HOTP_COUNTER")
        {
            let o = self.options.remove(i);
            self.options.push(o);
        }
    }

    pub fn hotp_counter(&self) -> u64 {
        self.get("HOTP_COUNTER")
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .unwrap_or(1)
    }

    /// Aktueller Zähler (TOTP: Zeitschritt, HOTP: nächster erwarteter Zähler).
    pub fn counter(&self, now: u64) -> u64 {
        let s = self.settings();
        if s.totp {
            now / s.step.max(1)
        } else {
            self.hotp_counter()
        }
    }

    /// Prüft einen Code so, wie es das PAM-Modul (ohne Zeitversatz-Korrektur) tun würde.
    pub fn verify(&self, code: &str, now: u64) -> bool {
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if code.len() == 8 && self.scratch.contains(&code) {
            return true;
        }
        let s = self.settings();
        let c = self.counter(now) as i64;
        let w = s.window.max(1) as i64;
        let range = if s.totp {
            (c - (w - 1) / 2)..=(c + w / 2)
        } else {
            c..=(c + w - 1)
        };
        range
            .filter(|x| *x >= 0)
            .any(|x| totp::code(&self.secret, x as u64) == code)
    }

    /// `otpauth://`-URI für die Handy-App (wie im CLI-Tool aufgebaut).
    pub fn uri(&self, label: &str, issuer: &str) -> String {
        use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
        let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
        let s = self.settings();
        let mut u = format!(
            "otpauth://{}otp/{}?secret={}",
            if s.totp { 't' } else { 'h' },
            enc(label),
            self.secret
        );
        if !issuer.is_empty() {
            u += &format!("&issuer={}", enc(issuer));
        }
        if s.totp && s.step != DEFAULT_STEP {
            u += &format!("&period={}", s.step);
        }
        if !s.totp {
            u += &format!("&counter={}", self.hotp_counter());
        }
        u
    }

    /// Atomar speichern (`<datei>~` + rename) mit Rechten 0400 wie das CLI-Tool.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        use std::io::Write;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push("~");
        let tmp = PathBuf::from(tmp);
        let _ = std::fs::remove_file(&tmp);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o400);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        let r = f
            .write_all(self.serialize().as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| std::fs::rename(&tmp, path));
        if let Err(e) = r {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("{}: {e}", path.display()));
        }
        Ok(())
    }
}

/// Dateirechte prüfen: pam_google_authenticator lehnt mehr als 0600 ab.
#[cfg(unix)]
pub fn permission_problem(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    let mode = m.mode() & 0o7777;
    (mode & !0o600 != 0).then(|| {
        format!("Rechte {mode:04o} sind zu offen – das PAM-Modul akzeptiert höchstens 0600.")
    })
}

#[cfg(not(unix))]
pub fn permission_problem(_: &Path) -> Option<String> {
    None
}

#[cfg(unix)]
pub fn fix_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))
        .map_err(|e| e.to_string())
}

#[cfg(not(unix))]
pub fn fix_permissions(_: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n\" RATE_LIMIT 3 30 1733300000\n\" WINDOW_SIZE 17\n\" DISALLOW_REUSE 57776666\n\" TOTP_AUTH\n12345678\n87654321\n";

    #[test]
    fn roundtrip_preserves_everything() {
        let f = GaFile::parse(SAMPLE).unwrap();
        assert_eq!(f.serialize(), SAMPLE);
        let s = f.settings();
        assert!(s.totp && s.disallow_reuse);
        assert_eq!(s.window, 17);
        assert_eq!(s.rate_limit, Some((3, 30)));
        assert_eq!(f.scratch, vec!["12345678", "87654321"]);
    }

    #[test]
    fn apply_same_settings_keeps_runtime_data() {
        let mut f = GaFile::parse(SAMPLE).unwrap();
        let s = f.settings();
        f.apply(&s);
        assert_eq!(f.serialize(), SAMPLE);
    }

    #[test]
    fn apply_changes() {
        let mut f = GaFile::parse(SAMPLE).unwrap();
        f.apply(&Settings {
            window: 3,
            rate_limit: Some((5, 60)),
            disallow_reuse: false,
            ..f.settings()
        });
        assert_eq!(
            f.serialize(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n\" RATE_LIMIT 5 60\n\" TOTP_AUTH\n12345678\n87654321\n"
        );
    }

    #[test]
    fn generate_like_cli() {
        let f = GaFile::generate(&Settings::default(), 5);
        assert_eq!(f.secret.len(), 32);
        assert_eq!(f.scratch.len(), 5);
        assert!(
            f.scratch
                .iter()
                .all(|c| c.len() == 8 && !c.starts_with('0'))
        );
        let text = f.serialize();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            &lines[1..4],
            &["\" RATE_LIMIT 3 30", "\" DISALLOW_REUSE", "\" TOTP_AUTH"]
        );
        assert_eq!(GaFile::parse(&text).unwrap(), f);
    }

    #[test]
    fn verify_window_and_scratch() {
        let f = GaFile::parse(SAMPLE).unwrap(); // Fenster 17 → ±8
        let now = 1_000_000_000;
        let c = now / 30;
        assert!(f.verify(&totp::code(&f.secret, c), now));
        assert!(f.verify(&totp::code(&f.secret, c - 8), now));
        assert!(!f.verify(&totp::code(&f.secret, c + 9), now));
        assert!(f.verify("1234 5678", now));
        assert!(!f.verify("11111111", now));
    }

    #[test]
    fn hotp_file() {
        let mut f = GaFile::generate(
            &Settings {
                totp: false,
                ..Settings::default()
            },
            0,
        );
        assert!(f.serialize().contains("\" HOTP_COUNTER 1\n"));
        assert!(!f.serialize().contains("DISALLOW_REUSE"));
        assert!(
            f.uri("a@b", "b")
                .starts_with("otpauth://hotp/a%40b?secret=")
        );
        f.apply(&Settings::default());
        assert!(!f.serialize().contains("HOTP_COUNTER"));
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("ruauth-ga-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(".google_authenticator");
        let f = GaFile::generate(&Settings::default(), 3);
        f.save(&p).unwrap();
        f.save(&p).unwrap(); // Überschreiben einer 0400-Datei muss gehen
        assert_eq!(GaFile::load(&p).unwrap(), f);
        assert!(permission_problem(&p).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
