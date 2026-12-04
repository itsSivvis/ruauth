# RuAuth

**Grafische Oberfläche für [google-authenticator](https://github.com/google/google-authenticator-libpam)** (`libpam-google-authenticator`), geschrieben in Rust.

Mit RuAuth richtest du die Zwei-Faktor-Anmeldung für SSH, `sudo` oder den Login ein und verwaltest sie anschließend, ohne das interaktive Kommandozeilenprogramm `google-authenticator`.
RuAuth liest und schreibt dieselbe Datei `~/.google_authenticator`, die das PAM-Modul `pam_google_authenticator.so` auswertet.
Die Idee stammt von [JAuth](https://github.com/harvardinformatics/JAuth).

![Screenshot](docs/screenshot.png)

## Funktionen

| Bereich | Was RuAuth kann |
|---|---|
| **Einrichten** | erzeugt wie `google-authenticator` ein 160-Bit-Secret und bis zu 10 Notfall-Codes, zeigt einen **QR-Code** zum Scannen mit Google Authenticator, Aegis, FreeOTP usw. und prüft optional den ersten Code aus der App |
| **Code** | aktueller und nächster Code mit Countdown (TOTP) bzw. Code zum HOTP-Zähler; Kopieren per Klick (die Zwischenablage wird nach 30 s geleert) |
| **Code prüfen** | prüft einen Code wie das PAM-Modul (Zeitfenster, Notfall-Codes), ohne ihn zu verbrauchen |
| **Handy-App** | zeigt QR-Code, Secret und `otpauth://`-URI erneut an (verborgen, bis man es anfordert), z. B. für ein neues Telefon |
| **Notfall-Codes** | zeigt die verbleibenden Codes an, ergänzt einzelne Codes oder erzeugt alle neu |
| **Optionen** | TOTP/HOTP, `DISALLOW_REUSE`, `STEP_SIZE`, `WINDOW_SIZE`, `RATE_LIMIT` |
| **PAM / SSH** | prüft, ob das PAM-Modul installiert und in `/etc/pam.d/sshd` bzw. `sshd_config` aktiv ist, und zeigt die passenden Befehle bzw. Konfigurationszeilen zum Kopieren |

Kompatibilität mit dem PAM-Modul:

- Das Dateiformat entspricht exakt dem des CLI-Tools. Unbekannte Zeilen und Laufzeitdaten des Moduls (Zeitstempel hinter `DISALLOW_REUSE`/`RATE_LIMIT`, `TIME_SKEW` …) bleiben erhalten.
- Vor jeder Änderung wird die Datei neu eingelesen, damit inzwischen verbrauchte Notfall-Codes nicht wieder auftauchen. Änderungen von außen (z. B. ein Login mit Notfall-Code) werden automatisch übernommen.
- Gespeichert wird atomar (`datei~` und anschließendes Umbenennen) mit den Rechten `0400`, genau wie beim CLI-Tool. Sind die Rechte zu offen (über `0600`), warnt RuAuth und kann sie korrigieren.

RuAuth ändert **keine Systemdateien** (`/etc/pam.d`, `sshd_config`). Diese Schritte zeigt es nur an.

## Aufruf

```bash
ruauth                         # ~/.google_authenticator
ruauth /pfad/zur/datei         # andere Datei, z. B. für secret=… in der PAM-Zeile
```

Der Pfad lässt sich auch oben im Fenster ändern.
Unter Windows und macOS kann man so eine Datei erzeugen und anschließend auf einen Linux-Server kopieren.

## Installation

Fertige Pakete gibt es unter [Releases](https://github.com/itsSivvis/ruauth/releases):

| System | Datei |
|---|---|
| Debian/Ubuntu | `ruauth_<version>-1_amd64.deb` → `sudo apt install ./ruauth_*.deb` |
| Fedora/openSUSE | `ruauth-<version>-1.x86_64.rpm` → `sudo dnf install ./ruauth-*.rpm` |
| Jede Linux-Distribution | `RuAuth-<version>-x86_64.AppImage` → `chmod +x` und starten |
| Windows | `RuAuth-<version>-windows-x86_64.exe` (portabel) oder `.zip` |
| macOS (Intel + Apple Silicon) | `RuAuth-<version>-macos-universal.dmg` |

Das PAM-Modul selbst kommt aus der Distribution, z. B. `sudo apt install libpam-google-authenticator`.

> **macOS:** Die App ist nur ad-hoc signiert. Beim ersten Start daher per Rechtsklick → *Öffnen* starten oder `xattr -dr com.apple.quarantine /Applications/RuAuth.app` ausführen.
> **Windows:** SmartScreen kann vor der unsignierten EXE warnen („Weitere Informationen“ → „Trotzdem ausführen“).

## SSH-Kurzanleitung

1. Paket `libpam-google-authenticator` installieren
2. In RuAuth einrichten, den QR-Code scannen und die Datei schreiben
3. In `/etc/pam.d/sshd` die Zeile `auth required pam_google_authenticator.so nullok` eintragen
4. In `sshd_config`: `KbdInteractiveAuthentication yes` und z. B. `AuthenticationMethods publickey,keyboard-interactive`
5. sshd neu starten. **Eine bestehende SSH-Sitzung offen lassen**, bis die neue Anmeldung getestet ist.

## Selbst bauen

```bash
cargo build --release
./target/release/ruauth
```

## Lizenz

MIT – siehe [LICENSE](LICENSE).
