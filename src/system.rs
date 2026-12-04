//! Erkennung, ob pam_google_authenticator installiert und für SSH eingerichtet ist.
//! Rein lesend – RuAuth ändert keine Systemdateien.

use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Ok,
    Missing,
    Unknown,
    /// Datei fehlt – OpenSSH-Server vermutlich nicht installiert
    NoSsh,
}

pub struct Status {
    pub module: State,
    pub module_path: Option<String>,
    pub pam_sshd: State,
    pub sshd_kbd: State,
    pub sshd_methods: Option<String>,
    pub install_cmd: String,
}

const MODULE_DIRS: &[&str] = &[
    "/lib/security",
    "/lib64/security",
    "/usr/lib/security",
    "/usr/lib64/security",
    "/lib/x86_64-linux-gnu/security",
    "/usr/lib/x86_64-linux-gnu/security",
    "/lib/aarch64-linux-gnu/security",
    "/usr/lib/aarch64-linux-gnu/security",
    "/usr/local/lib/security",
    "/opt/homebrew/lib/security",
    "/usr/local/lib/pam",
];

fn read(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// Effektive sshd-Konfiguration (grob): Hauptdatei + sshd_config.d/*.conf, erste Fundstelle gewinnt.
fn sshd_option(key: &str) -> Option<Option<String>> {
    let mut files = vec![];
    if let Ok(rd) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        let mut v: Vec<_> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "conf"))
            .collect();
        v.sort();
        files.extend(v);
    }
    let main = Path::new("/etc/ssh/sshd_config");
    let main_text = std::fs::read_to_string(main).ok()?;
    // Include-Zeilen stehen üblicherweise oben → Drop-ins zuerst auswerten
    let mut texts: Vec<String> = files
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .collect();
    texts.push(main_text);
    for t in texts {
        for line in t.lines() {
            let line = line.trim();
            if line.to_ascii_lowercase().starts_with("match ") {
                break; // Match-Blöcke ignorieren
            }
            let mut it = line.split_whitespace();
            if it.next().is_some_and(|k| k.eq_ignore_ascii_case(key)) {
                return Some(Some(it.collect::<Vec<_>>().join(" ")));
            }
        }
    }
    Some(None)
}

pub fn install_command() -> String {
    if cfg!(target_os = "macos") {
        return "brew install google-authenticator-libpam".into();
    }
    if cfg!(windows) {
        return "Unter Windows gibt es kein PAM – Datei hier erzeugen und auf den Linux-Server kopieren.".into();
    }
    let os = read("/etc/os-release").unwrap_or_default().to_lowercase();
    let ids: String = os
        .lines()
        .filter(|l| l.starts_with("id=") || l.starts_with("id_like="))
        .collect::<Vec<_>>()
        .join(" ");
    if ids.contains("debian") || ids.contains("ubuntu") {
        "sudo apt install libpam-google-authenticator".into()
    } else if ids.contains("fedora") || ids.contains("rhel") || ids.contains("centos") {
        "sudo dnf install google-authenticator   # RHEL/Alma/Rocky: vorher EPEL aktivieren".into()
    } else if ids.contains("arch") {
        "sudo pacman -S libpam-google-authenticator".into()
    } else if ids.contains("suse") {
        "sudo zypper install google-authenticator-libpam".into()
    } else if ids.contains("alpine") {
        "sudo apk add google-authenticator".into()
    } else {
        "Paket „libpam-google-authenticator“ bzw. „google-authenticator“ installieren".into()
    }
}

pub fn detect() -> Status {
    let module_path = MODULE_DIRS
        .iter()
        .map(|d| format!("{d}/pam_google_authenticator.so"))
        .find(|p| Path::new(p).exists());
    let module = if module_path.is_some() {
        State::Ok
    } else {
        State::Missing
    };

    let pam_sshd = match read("/etc/pam.d/sshd") {
        Some(t) => {
            let active = t.lines().any(|l| {
                let l = l.trim();
                !l.starts_with('#') && l.contains("pam_google_authenticator")
            });
            if active { State::Ok } else { State::Missing }
        }
        None if !Path::new("/etc/pam.d/sshd").exists() => State::NoSsh,
        None => State::Unknown,
    };

    let kbd = sshd_option("KbdInteractiveAuthentication").and_then(|v| match v {
        Some(v) => Some(Some(v)),
        None => sshd_option("ChallengeResponseAuthentication"),
    });
    let sshd_kbd = match kbd {
        None if !Path::new("/etc/ssh/sshd_config").exists() => State::NoSsh,
        None => State::Unknown,
        Some(Some(v)) if v.eq_ignore_ascii_case("yes") => State::Ok,
        Some(Some(_)) => State::Missing,
        // OpenSSH-Standard ist "yes", Debian/Ubuntu setzen es aber meist auf "no"
        Some(None) => State::Ok,
    };
    let sshd_methods = sshd_option("AuthenticationMethods").flatten();

    Status {
        module,
        module_path,
        pam_sshd,
        sshd_kbd,
        sshd_methods,
        install_cmd: install_command(),
    }
}

pub const PAM_SNIPPET: &str = "# /etc/pam.d/sshd  (am Anfang einfügen)\n\
auth required pam_google_authenticator.so nullok\n\
\n\
# Nur SSH-Key + Code (ohne Passwort): außerdem diese Zeile auskommentieren\n\
# @include common-auth";

pub const SSHD_SNIPPET: &str = "# /etc/ssh/sshd_config.d/50-google-authenticator.conf\n\
KbdInteractiveAuthentication yes\n\
UsePAM yes\n\
# Key UND Code verlangen:\n\
AuthenticationMethods publickey,keyboard-interactive";

pub const RESTART_SNIPPET: &str = "sudo systemctl restart ssh    # bzw. sshd\n\
# Wichtig: Eine bestehende SSH-Sitzung offen lassen, bis die Anmeldung getestet ist!";
