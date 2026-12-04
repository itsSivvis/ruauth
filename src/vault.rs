//! Verschlüsselter Speicher: Argon2id (Passwort → Schlüssel) + XChaCha20-Poly1305.
//!
//! Dateiformat (JSON):
//! `{"version":1,"kdf":{"m":..,"t":..,"p":..,"salt":"b64"},"nonce":"b64","data":"b64"}`

use crate::totp::Account;
use argon2::{Algorithm as A2Alg, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone)]
struct Kdf {
    m: u32,
    t: u32,
    p: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
struct VaultFile {
    version: u32,
    kdf: Kdf,
    nonce: String,
    data: String,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Payload {
    pub accounts: Vec<Account>,
}

/// Entsperrter Tresor: hält den abgeleiteten Schlüssel, nicht das Passwort.
pub struct Vault {
    path: PathBuf,
    kdf: Kdf,
    key: Zeroizing<[u8; 32]>,
}

pub fn default_path() -> PathBuf {
    if let Ok(p) = std::env::var("RUAUTH_VAULT") {
        return PathBuf::from(p);
    }
    directories::ProjectDirs::from("", "", "ruauth")
        .map(|d| d.config_dir().join("vault.json"))
        .unwrap_or_else(|| PathBuf::from("ruauth-vault.json"))
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("Zufallsquelle des Betriebssystems nicht verfügbar");
    b
}

fn derive(password: &str, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>, String> {
    let salt = BASE64
        .decode(kdf.salt.as_bytes())
        .map_err(|_| "Beschädigte Datei (salt)")?;
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(A2Alg::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, key.as_mut())
        .map_err(|e| e.to_string())?;
    Ok(key)
}

impl Vault {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    /// Legt einen neuen, leeren Tresor an.
    pub fn create(path: PathBuf, password: &str) -> Result<Vault, String> {
        let kdf = Kdf {
            m: 64 * 1024, // 64 MiB
            t: 3,
            p: 1,
            salt: BASE64.encode(&random::<16>()),
        };
        let key = derive(password, &kdf)?;
        let v = Vault { path, kdf, key };
        v.save(&Payload::default())?;
        Ok(v)
    }

    /// Öffnet und entschlüsselt einen bestehenden Tresor.
    pub fn open(path: PathBuf, password: &str) -> Result<(Vault, Payload), String> {
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let f: VaultFile = serde_json::from_str(&raw).map_err(|_| "Tresor-Datei ist beschädigt")?;
        if f.version != VERSION {
            return Err(format!("Unbekannte Tresor-Version {}", f.version));
        }
        let key = derive(password, &f.kdf)?;
        let nonce = BASE64
            .decode(f.nonce.as_bytes())
            .map_err(|_| "Beschädigte Datei (nonce)")?;
        if nonce.len() != 24 {
            return Err("Beschädigte Datei (nonce)".into());
        }
        let data = BASE64
            .decode(f.data.as_bytes())
            .map_err(|_| "Beschädigte Datei (data)")?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| "Schlüssel ungültig")?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &XNonce::try_from(&nonce[..]).map_err(|_| "Beschädigte Datei (nonce)")?,
                    data.as_slice(),
                )
                .map_err(|_| "Falsche PIN / falsches Passwort")?,
        );
        let payload: Payload =
            serde_json::from_slice(&plain).map_err(|_| "Tresor-Inhalt ist beschädigt")?;
        Ok((
            Vault {
                path,
                kdf: f.kdf,
                key,
            },
            payload,
        ))
    }

    pub fn save(&self, payload: &Payload) -> Result<(), String> {
        let plain = Zeroizing::new(serde_json::to_vec(payload).map_err(|e| e.to_string())?);
        let nonce = random::<24>();
        let cipher = XChaCha20Poly1305::new_from_slice(self.key.as_ref())
            .map_err(|_| "Schlüssel ungültig")?;
        let data = cipher
            .encrypt(&XNonce::from(nonce), plain.as_slice())
            .map_err(|_| "Verschlüsselung fehlgeschlagen")?;
        let f = VaultFile {
            version: VERSION,
            kdf: self.kdf.clone(),
            nonce: BASE64.encode(&nonce),
            data: BASE64.encode(&data),
        };
        let json = serde_json::to_string_pretty(&f).map_err(|e| e.to_string())?;
        write_private(&self.path, json.as_bytes())
    }

    /// Neues Passwort setzen (neuer Salt, neu verschlüsseln).
    pub fn change_password(&mut self, new_password: &str, payload: &Payload) -> Result<(), String> {
        let kdf = Kdf {
            salt: BASE64.encode(&random::<16>()),
            ..self.kdf.clone()
        };
        self.key = derive(new_password, &kdf)?;
        self.kdf = kdf;
        self.save(payload)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Atomar schreiben (tmp + rename), unter Unix mit Rechten 0600.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| e.to_string())?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::totp::{Account, Algorithm};

    #[test]
    fn roundtrip_and_wrong_password() {
        let dir = std::env::temp_dir().join(format!("ruauth-test-{}", std::process::id()));
        let path = dir.join("vault.json");
        let _ = std::fs::remove_file(&path);
        let v = Vault::create(path.clone(), "1234").unwrap();
        let p = Payload {
            accounts: vec![Account {
                name: "a".into(),
                issuer: "b".into(),
                secret: "JBSWY3DPEHPK3PXP".into(),
                algorithm: Algorithm::Sha1,
                digits: 6,
                period: 30,
            }],
        };
        v.save(&p).unwrap();
        let (_, back) = Vault::open(path.clone(), "1234").unwrap();
        assert_eq!(back.accounts.len(), 1);
        assert_eq!(back.accounts[0].secret, "JBSWY3DPEHPK3PXP");
        assert!(Vault::open(path.clone(), "9999").is_err());
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("JBSWY3DPEHPK3PXP"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
