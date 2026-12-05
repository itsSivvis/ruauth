# RuAuth

Desktop-Authenticator in Rust mit zwei Bereichen:

1. **Konten**: zeigt die Codes deiner 2FA-Konten am Desktop an. Die Konten übernimmst du direkt aus der **Google-Authenticator-App** (Export-QR-Code) oder aus `otpauth://`-Links.
2. **PAM / SSH-Login**: grafische Oberfläche für [google-authenticator](https://github.com/google/google-authenticator-libpam) (`libpam-google-authenticator`), um die Zwei-Faktor-Anmeldung für SSH, `sudo` oder den Login einzurichten und zu verwalten.

Die Idee stammt von [JAuth](https://github.com/harvardinformatics/JAuth).

![Konten](docs/konten.png) ![Import](docs/import.png)

## Konten aus Google Authenticator übernehmen

Google bietet keine Schnittstelle, über die ein Desktop-Programm die mit deinem Google-Konto synchronisierten Codes abrufen könnte. Die App kann sie aber exportieren:

1. Google Authenticator auf dem Handy öffnen: **Menü → Konten übertragen → Konten exportieren** und die Konten auswählen.
2. Den angezeigten QR-Code **abfotografieren**, denn Android blockiert auf diesem Bildschirm Screenshots. Unter iOS geht auch ein Screenshot.
3. In RuAuth unter **Konten → Importieren** das Bild einlesen. Das geht per Zwischenablage, per Pfad oder indem du die Bilddatei ins Fenster ziehst. Alternativ kannst du einen `otpauth-migration://`-Link einfügen.
4. Bei vielen Konten zeigt die App mehrere QR-Codes an. RuAuth weist darauf hin, dann einfach alle nacheinander einlesen.

Die Konten bleiben in der Handy-App und in deinem Google-Konto erhalten. RuAuth bekommt eine Kopie.
Unterstützt werden TOTP und HOTP mit SHA1, SHA256 und SHA512 sowie 6 oder 8 Stellen. MD5-Konten werden übersprungen.

### Speicherung der Konten

Die Konten liegen ausschließlich lokal in einem verschlüsselten Tresor, der mit deiner PIN bzw. deinem Passwort geschützt ist:

| | |
|---|---|
| Schlüsselableitung | Argon2id (64 MiB, 3 Iterationen, zufälliger Salt) |
| Verschlüsselung | XChaCha20-Poly1305 (neue Nonce bei jedem Speichern) |
| Speicherort | Linux `~/.config/ruauth/vault.json` · Windows `%APPDATA%\ruauth\config\vault.json` · macOS `~/Library/Application Support/ruauth/vault.json` (änderbar über `RUAUTH_VAULT`) |

Nach 5 Minuten ohne Eingabe sperrt sich der Tresor automatisch. Kopierte Codes werden nach 30 Sekunden aus der Zwischenablage gelöscht.
**Ohne PIN lässt sich der Tresor nicht wiederherstellen.** Die Handy-App bleibt deshalb die eigentliche Quelle.

## Bereich „PAM / SSH-Login“

RuAuth liest und schreibt dieselbe Datei `~/.google_authenticator`, die das PAM-Modul `pam_google_authenticator.so` auswertet. Damit ersetzt es das interaktive Kommandozeilenprogramm `google-authenticator`.

![Screenshot](docs/screenshot.png)

### Funktionen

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
