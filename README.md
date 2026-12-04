# RuAuth

Desktop-Authenticator für **TOTP-Codes** (kompatibel mit Google Authenticator, Microsoft Authenticator, Authy usw.) – geschrieben in Rust.
RuAuth ist eine Neuumsetzung von [JAuth](https://github.com/harvardinformatics/JAuth) (Java/Swing), mit moderner Verschlüsselung und nativen Paketen für Linux, Windows und macOS.

![Screenshot](docs/screenshot.png)

## Funktionen

- Beliebig viele Konten, jeweils mit aktuellem **und nächstem** Code sowie Countdown
- Ein Klick kopiert den Code; die Zwischenablage wird nach 30 s automatisch geleert
- Hinzufügen per Base32-Secret oder `otpauth://totp/…`-URI (SHA1/SHA256/SHA512, 6–8 Stellen, frei wählbares Intervall)
- Suchen, Bearbeiten, Sortieren und Löschen
- Option „Immer im Vordergrund“ (wie das JAuth-Fenster)
- Automatische Sperre nach 5 Minuten Inaktivität
- Import des Secrets aus `~/.JAuth.rc` und `~/.google_authenticator` (JAuth-kompatibel)

## Sicherheit

Die Secrets liegen ausschließlich lokal in einem verschlüsselten Tresor:

| | |
|---|---|
| Schlüsselableitung | Argon2id (64 MiB, 3 Iterationen, zufälliger Salt) |
| Verschlüsselung | XChaCha20-Poly1305 (authentifiziert, neue Nonce bei jedem Speichern) |
| Speicherort | Linux `~/.config/ruauth/vault.json` · Windows `%APPDATA%\ruauth\config\vault.json` · macOS `~/Library/Application Support/ruauth/vault.json` |

Unter Unix wird die Datei mit den Rechten `0600` geschrieben. Der Pfad lässt sich mit `--vault <datei>` oder der Umgebungsvariable `RUAUTH_VAULT` ändern.
**Ohne PIN bzw. Passwort lässt sich der Tresor nicht wiederherstellen.** Sichere deine Secrets oder Wiederherstellungscodes deshalb zusätzlich.

## Installation

Fertige Pakete gibt es unter [Releases](https://github.com/itsSivvis/ruauth/releases):

| System | Datei |
|---|---|
| Debian/Ubuntu | `ruauth_<version>-1_amd64.deb` → `sudo apt install ./ruauth_*.deb` |
| Fedora/openSUSE | `ruauth-<version>-1.x86_64.rpm` → `sudo dnf install ./ruauth-*.rpm` |
| Jede Linux-Distribution | `RuAuth-<version>-x86_64.AppImage` → `chmod +x` und starten |
| Windows | `RuAuth-<version>-windows-x86_64.exe` (portabel) oder `.zip` |
| macOS (Intel + Apple Silicon) | `RuAuth-<version>-macos-universal.dmg` |

> **macOS:** Die App ist nur ad-hoc signiert. Beim ersten Start daher per Rechtsklick → *Öffnen* starten oder `xattr -dr com.apple.quarantine /Applications/RuAuth.app` ausführen.
> **Windows:** SmartScreen kann vor der unsignierten EXE warnen („Weitere Informationen“ → „Trotzdem ausführen“).

## Selbst bauen

```bash
cargo build --release
./target/release/ruauth
```

Unter Linux werden zur Laufzeit OpenGL sowie X11 oder Wayland (libxkbcommon) benötigt.

## Lizenz

MIT – siehe [LICENSE](LICENSE). Die Idee und die JAuth-Dateiformate stammen von Harvard FAS Informatics (ebenfalls MIT).
