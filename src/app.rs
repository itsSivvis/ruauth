use crate::gafile::{self, GaFile, MAX_SCRATCH, Settings};
use crate::system::{self, State};
use crate::totp;
use eframe::egui::{self, Color32, RichText};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use crate::accounts_ui::AccountsView;
use crate::shared::{ACCENT, GREEN, RED, Shared, accent_button, group};

#[derive(PartialEq, Clone, Copy)]
enum Section {
    Accounts,
    Pam,
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Code,
    Phone,
    Scratch,
    Options,
    System,
}

struct Setup {
    settings: Settings,
    scratch_count: usize,
    generated: Option<GaFile>,
    verify: String,
    verified: Option<bool>,
}

enum Confirm {
    Overwrite,
    Reset,
    RegenerateScratch,
}

pub struct RuAuthApp {
    path: PathBuf,
    path_input: String,
    file: Option<GaFile>,
    load_error: Option<String>,
    mtime: Option<SystemTime>,
    last_poll: Instant,
    setup: Option<Setup>,
    confirm: Option<Confirm>,
    tab: Tab,
    edit: Settings,
    label: String,
    issuer: String,
    show_secret: bool,
    verify: String,
    verified: Option<bool>,
    qr: Option<(String, egui::TextureHandle)>,
    status: Option<system::Status>,
    shared: Shared,
    accounts: AccountsView,
    section: Section,
    always_on_top: bool,
}

impl RuAuthApp {
    pub fn new(cc: &eframe::CreationContext<'_>, path: PathBuf) -> Self {
        setup_style(&cc.egui_ctx);
        let host = gethostname::gethostname().to_string_lossy().into_owned();
        let user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "user".into());
        let mut app = Self {
            path_input: path.display().to_string(),
            path,
            file: None,
            load_error: None,
            mtime: None,
            last_poll: Instant::now(),
            setup: None,
            confirm: None,
            tab: Tab::Code,
            edit: Settings::default(),
            label: format!("{user}@{host}"),
            issuer: host,
            show_secret: false,
            verify: String::new(),
            verified: None,
            qr: None,
            status: None,
            shared: Shared::new(),
            accounts: AccountsView::new(crate::vault::default_path()),
            section: Section::Accounts,
            always_on_top: false,
        };
        app.reload();
        app
    }

    // ------------------------------------------------------------ Datei

    fn file_mtime(&self) -> Option<SystemTime> {
        std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok()
    }

    fn reload(&mut self) {
        self.mtime = self.file_mtime();
        if !self.path.exists() {
            self.file = None;
            self.load_error = None;
            if self.setup.is_none() {
                self.start_setup();
            }
            return;
        }
        match GaFile::load(&self.path) {
            Ok(f) => {
                self.edit = f.settings();
                self.file = Some(f);
                self.load_error = None;
                self.setup = None;
            }
            Err(e) => {
                self.file = None;
                self.load_error = Some(e);
            }
        }
    }

    /// Änderungen immer auf den aktuellen Datei-Stand anwenden, damit Laufzeitdaten
    /// des PAM-Moduls (verbrauchte Notfall-Codes usw.) nicht verloren gehen.
    fn modify(&mut self, msg: &str, f: impl FnOnce(&mut GaFile)) {
        let mut cur = match GaFile::load(&self.path) {
            Ok(c) => c,
            Err(e) => return self.notify_err(e),
        };
        f(&mut cur);
        match cur.save(&self.path) {
            Ok(()) => {
                self.notify(msg);
                self.reload();
            }
            Err(e) => self.notify_err(format!("Speichern fehlgeschlagen: {e}")),
        }
    }

    fn start_setup(&mut self) {
        self.setup = Some(Setup {
            settings: Settings::default(),
            scratch_count: 5,
            generated: None,
            verify: String::new(),
            verified: None,
        });
    }

    fn save_setup(&mut self) {
        let Some(f) = self.setup.as_ref().and_then(|s| s.generated.clone()) else {
            return;
        };
        match f.save(&self.path) {
            Ok(()) => {
                self.setup = None;
                self.tab = Tab::Code;
                self.reload();
                self.notify(format!("{} geschrieben", self.path.display()));
            }
            Err(e) => self.notify_err(format!("Speichern fehlgeschlagen: {e}")),
        }
    }

    // ------------------------------------------------------------ Helfer

    fn notify(&mut self, m: impl Into<String>) {
        self.shared.notify(m);
    }

    fn notify_err(&mut self, m: impl Into<String>) {
        self.shared.notify_err(m);
    }

    fn copy(&mut self, text: &str, what: &str) {
        self.shared.copy(text, what);
    }

    // ------------------------------------------------------------ Oberfläche

    fn ui_header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(
                &mut self.section,
                Section::Accounts,
                RichText::new("Konten").strong(),
            )
            .on_hover_text(
                "Codes deiner Konten, z. B. aus der Google-Authenticator-App übertragen",
            );
            ui.selectable_value(
                &mut self.section,
                Section::Pam,
                RichText::new("PAM / SSH-Login").strong(),
            )
            .on_hover_text("~/.google_authenticator für pam_google_authenticator einrichten");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.menu_button("Menü", |ui| {
                    if ui
                        .checkbox(&mut self.always_on_top, "Immer im Vordergrund")
                        .changed()
                    {
                        let level = if self.always_on_top {
                            egui::WindowLevel::AlwaysOnTop
                        } else {
                            egui::WindowLevel::Normal
                        };
                        ui.ctx()
                            .send_viewport_cmd(egui::ViewportCommand::WindowLevel(level));
                    }
                    if self.section == Section::Pam {
                        ui.separator();
                        if ui.button("PAM: neu einrichten (neues Secret) …").clicked() {
                            self.confirm = Some(Confirm::Reset);
                            ui.close();
                        }
                        if ui.button("PAM: Standarddatei öffnen").clicked() {
                            self.path = gafile::default_path();
                            self.path_input = self.path.display().to_string();
                            self.setup = None;
                            self.show_secret = false;
                            self.reload();
                            ui.close();
                        }
                    }
                    ui.separator();
                    ui.label(RichText::new(format!("RuAuth {}", env!("CARGO_PKG_VERSION"))).weak());
                    ui.hyperlink_to("Projektseite", "https://github.com/itsSivvis/ruauth");
                });
            });
        });
        if self.section != Section::Pam {
            return;
        }
        ui.horizontal(|ui| {
            ui.label("Datei:");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.path_input)
                    .desired_width(ui.available_width() - 70.0),
            );
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button("Laden").clicked() || enter {
                self.path = PathBuf::from(expand_tilde(self.path_input.trim()));
                self.path_input = self.path.display().to_string();
                self.setup = None;
                self.show_secret = false;
                self.reload();
            }
        });
    }

    fn settings_form(ui: &mut egui::Ui, s: &mut Settings, id: &str) {
        egui::Grid::new(id)
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("Verfahren");
                ui.horizontal(|ui| {
                    ui.radio_value(&mut s.totp, true, "Zeitbasiert (TOTP)");
                    ui.radio_value(&mut s.totp, false, "Zählerbasiert (HOTP)");
                });
                ui.end_row();

                if s.totp {
                    ui.label("Wiederverwendung");
                    ui.checkbox(&mut s.disallow_reuse, "Jeden Code nur einmal akzeptieren")
                        .on_hover_text(
                            "Schützt vor Man-in-the-Middle-Angriffen: ein Code gilt nur einmal \
                             (max. eine Anmeldung pro Intervall).",
                        );
                    ui.end_row();

                    ui.label("Intervall");
                    ui.add(egui::Slider::new(&mut s.step, 1..=60).suffix(" s"))
                        .on_hover_text(
                            "Standard 30 s – andere Werte unterstützt nicht jede Handy-App.",
                        );
                    ui.end_row();
                }

                ui.label("Zeitfenster");
                ui.vertical(|ui| {
                    ui.add(egui::Slider::new(&mut s.window, 1..=21).suffix(" Codes"));
                    let hint = if s.totp {
                        let skew = (s.window.saturating_sub(1) / 2) as u64 * s.step;
                        format!(
                            "gleichzeitig gültig, toleriert ca. ±{skew} s Uhrzeitabweichung \
                             (Standard 3, bei Problemen 17)"
                        )
                    } else {
                        "so viele unbenutzte Codes werden im Voraus akzeptiert (Standard 3)".into()
                    };
                    ui.label(RichText::new(hint).weak().small());
                });
                ui.end_row();

                ui.label("Rate-Limit");
                ui.vertical(|ui| {
                    let mut on = s.rate_limit.is_some();
                    if ui.checkbox(&mut on, "Anmeldeversuche begrenzen").changed() {
                        s.rate_limit = on.then_some((3, 30));
                    }
                    if let Some((n, m)) = s.rate_limit.as_mut() {
                        ui.horizontal(|ui| {
                            ui.add(egui::DragValue::new(n).range(1..=10));
                            ui.label("Versuche pro");
                            ui.add(egui::DragValue::new(m).range(15..=600).suffix(" s"));
                        });
                    }
                });
                ui.end_row();
            });
    }

    fn ui_setup(&mut self, ui: &mut egui::Ui) {
        let exists = self.path.exists();
        let generated = self.setup.as_ref().and_then(|s| s.generated.clone());
        match generated {
            None => self.ui_setup_options(ui, exists),
            Some(f) => self.ui_setup_enroll(ui, f, exists),
        }
    }

    fn ui_setup_options(&mut self, ui: &mut egui::Ui, exists: bool) {
        let mut cancel = false;
        let Some(st) = self.setup.as_mut() else {
            return;
        };
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.heading("Zwei-Faktor-Anmeldung einrichten");
                ui.label(
                    "Erzeugt – wie das Kommandozeilenprogramm google-authenticator – ein neues \
                     Secret samt Notfall-Codes für pam_google_authenticator (SSH, sudo, Login).",
                );
                if exists {
                    ui.add_space(4.0);
                    ui.colored_label(
                        RED,
                        "Die vorhandene Datei wird beim Speichern ersetzt – das bisherige \
                         Konto in der Handy-App ist danach ungültig.",
                    );
                }
                ui.add_space(10.0);
                Self::settings_form(ui, &mut st.settings, "setup");
                ui.horizontal(|ui| {
                    ui.label("Notfall-Codes");
                    ui.add(egui::Slider::new(&mut st.scratch_count, 0..=MAX_SCRATCH));
                });
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui.add(accent_button("Secret erzeugen")).clicked() {
                        st.generated = Some(GaFile::generate(&st.settings, st.scratch_count));
                        st.verify.clear();
                        st.verified = None;
                    }
                    if exists && ui.button("Abbrechen").clicked() {
                        cancel = true;
                    }
                });
            });
        if cancel {
            self.setup = None;
        }
    }

    fn ui_setup_enroll(&mut self, ui: &mut egui::Ui, f: GaFile, exists: bool) {
        let uri = f.uri(&self.label, &self.issuer);
        let tex = qr_cached(&mut self.qr, ui.ctx(), &uri);
        let mut save = false;
        let mut back = false;
        let mut copy: Option<(String, &str)> = None;
        let Some(st) = self.setup.as_mut() else {
            return;
        };
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.heading("Mit der Handy-App verbinden");
                ui.label("QR-Code mit Google Authenticator, Aegis, FreeOTP o. Ä. scannen:");
                ui.add_space(4.0);
                label_issuer(ui, &mut self.label, &mut self.issuer);
                if let Some(t) = &tex {
                    ui.vertical_centered(|ui| {
                        ui.add(egui::Image::new(t).fit_to_exact_size(egui::vec2(220.0, 220.0)));
                    });
                }
                ui.horizontal(|ui| {
                    ui.label("Secret:");
                    ui.label(RichText::new(group_secret(&f.secret)).monospace());
                    if ui.small_button("Kopieren").clicked() {
                        copy = Some((f.secret.clone(), "Secret"));
                    }
                });
                if !f.scratch.is_empty() {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Notfall-Codes – sicher aufbewahren, jeder gilt einmal:")
                            .strong(),
                    );
                    scratch_grid(ui, &f.scratch);
                    if ui.small_button("Alle kopieren").clicked() {
                        copy = Some((f.scratch.join("\n"), "Notfall-Codes"));
                    }
                }
                ui.add_space(8.0);
                ui.separator();
                ui.label("Zur Kontrolle den Code aus der App eingeben (optional):");
                ui.horizontal(|ui| {
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut st.verify)
                            .desired_width(120.0)
                            .hint_text("123456"),
                    );
                    if r.changed() {
                        st.verified = (st.verify.trim().len() >= 6)
                            .then(|| f.verify(&st.verify, totp::now_unix()));
                    }
                    match st.verified {
                        Some(true) => ui.colored_label(GREEN, "Code stimmt"),
                        Some(false) => {
                            ui.colored_label(RED, "Code passt nicht – Scan/Uhrzeit prüfen")
                        }
                        None => ui.label(""),
                    };
                });
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    save = ui.add(accent_button("Datei schreiben")).clicked();
                    back = ui.button("Zurück").clicked();
                });
                ui.label(
                    RichText::new(format!("Ziel: {}", self.path.display()))
                        .weak()
                        .small(),
                );
            });
        if let Some((t, w)) = copy {
            self.copy(&t, w);
        }
        if back && let Some(st) = self.setup.as_mut() {
            st.generated = None;
        }
        if save {
            if exists {
                self.confirm = Some(Confirm::Overwrite);
            } else {
                self.save_setup();
            }
        }
    }

    fn ui_manage(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            for (t, name) in [
                (Tab::Code, "Code"),
                (Tab::Phone, "Handy-App"),
                (Tab::Scratch, "Notfall-Codes"),
                (Tab::Options, "Optionen"),
                (Tab::System, "PAM / SSH"),
            ] {
                ui.selectable_value(&mut self.tab, t, name);
            }
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| match self.tab {
                Tab::Code => self.tab_code(ui),
                Tab::Phone => self.tab_phone(ui),
                Tab::Scratch => self.tab_scratch(ui),
                Tab::Options => self.tab_options(ui),
                Tab::System => self.tab_system(ui),
            });
    }

    fn tab_code(&mut self, ui: &mut egui::Ui) {
        let Some(f) = self.file.clone() else {
            return;
        };
        let s = f.settings();
        let now_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let now = now_ms / 1000;
        let counter = f.counter(now);
        let code = totp::code(&f.secret, counter);
        let next = totp::code(&f.secret, counter + 1);
        let mut copy = false;

        ui.add_space(10.0);
        ui.vertical_centered(|ui| {
            let (color, info, frac) = if s.totp {
                let step_ms = s.step.max(1) * 1000;
                let remaining = (step_ms - now_ms % step_ms) as f32 / 1000.0;
                let color = if remaining <= 5.0 { RED } else { ACCENT };
                let info = format!(
                    "noch {:.0} s  ·  nächster: {}",
                    remaining.ceil(),
                    group(&next)
                );
                (color, info, Some(remaining / s.step as f32))
            } else {
                let info = format!("HOTP-Zähler {counter} – zählt bei jeder Anmeldung weiter");
                (ACCENT, info, None)
            };
            let r = ui
                .add(
                    egui::Label::new(
                        RichText::new(group(&code))
                            .monospace()
                            .size(46.0)
                            .color(color),
                    )
                    .sense(egui::Sense::click()),
                )
                .on_hover_text("Klicken zum Kopieren");
            copy |= r.clicked();
            if let Some(frac) = frac {
                ui.add(
                    egui::ProgressBar::new(frac)
                        .desired_width(260.0)
                        .desired_height(5.0)
                        .fill(color),
                );
            }
            ui.label(RichText::new(info).weak());
            ui.add_space(6.0);
            copy |= ui.add(accent_button("Kopieren")).clicked();
        });

        ui.add_space(16.0);
        ui.separator();
        ui.label(RichText::new("Code prüfen").strong());
        ui.label(
            RichText::new(
                "Prüft wie das PAM-Modul (Zeitfenster, Notfall-Codes), ohne etwas zu verbrauchen.",
            )
            .weak()
            .small(),
        );
        ui.horizontal(|ui| {
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.verify)
                    .desired_width(140.0)
                    .hint_text("Code"),
            );
            if r.changed() {
                self.verified =
                    (self.verify.trim().len() >= 6).then(|| f.verify(&self.verify, now));
            }
            match self.verified {
                Some(true) => ui.colored_label(GREEN, "gültig"),
                Some(false) => ui.colored_label(RED, "ungültig"),
                None => ui.label(""),
            };
        });

        ui.add_space(12.0);
        ui.separator();
        summary(ui, &f, &s);
        if let Some(p) = gafile::permission_problem(&self.path) {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(RED, p);
                if ui.button("Auf 0400 setzen").clicked() {
                    match gafile::fix_permissions(&self.path) {
                        Ok(()) => self.notify("Rechte korrigiert"),
                        Err(e) => self.notify_err(e),
                    }
                }
            });
        }
        if copy {
            self.copy(&code, "Code");
        }
    }

    fn tab_phone(&mut self, ui: &mut egui::Ui) {
        let Some(f) = self.file.clone() else {
            return;
        };
        ui.label("Konto (erneut) in eine Handy-App übernehmen, z. B. auf ein neues Telefon:");
        ui.add_space(4.0);
        label_issuer(ui, &mut self.label, &mut self.issuer);
        ui.label(
            RichText::new(
                "Kontoname und Aussteller stehen nicht in der Datei – nur Anzeige in der App.",
            )
            .weak()
            .small(),
        );
        ui.add_space(4.0);
        let mut copy = None;
        if self.show_secret {
            let uri = f.uri(&self.label, &self.issuer);
            if let Some(t) = qr_cached(&mut self.qr, ui.ctx(), &uri) {
                ui.vertical_centered(|ui| {
                    ui.add(egui::Image::new(&t).fit_to_exact_size(egui::vec2(220.0, 220.0)));
                });
            }
            ui.horizontal(|ui| {
                ui.label("Secret:");
                ui.label(RichText::new(group_secret(&f.secret)).monospace());
            });
            ui.horizontal(|ui| {
                if ui.button("Secret kopieren").clicked() {
                    copy = Some((f.secret.clone(), "Secret"));
                }
                if ui.button("otpauth-URI kopieren").clicked() {
                    copy = Some((uri.clone(), "URI"));
                }
                if ui.button("Verbergen").clicked() {
                    self.show_secret = false;
                }
            });
        } else {
            ui.vertical_centered(|ui| {
                ui.add_space(30.0);
                ui.label("QR-Code und Secret sind verborgen.");
                if ui.add(accent_button("Anzeigen")).clicked() {
                    self.show_secret = true;
                }
            });
        }
        if let Some((t, w)) = copy {
            self.copy(&t, w);
        }
    }

    fn tab_scratch(&mut self, ui: &mut egui::Ui) {
        let Some(f) = self.file.clone() else {
            return;
        };
        ui.label(
            "Notfall-Codes ersetzen den 6-stelligen Code, wenn das Handy fehlt. Jeder Code \
             funktioniert genau einmal und wird danach vom PAM-Modul aus der Datei gelöscht.",
        );
        ui.add_space(6.0);
        if f.scratch.is_empty() {
            ui.colored_label(RED, "Keine Notfall-Codes mehr vorhanden.");
        } else {
            ui.label(RichText::new(format!("{} verbleibend:", f.scratch.len())).strong());
            scratch_grid(ui, &f.scratch);
        }
        ui.add_space(8.0);
        let mut copy = false;
        ui.horizontal(|ui| {
            copy = !f.scratch.is_empty() && ui.button("Alle kopieren").clicked();
            if f.scratch.len() < MAX_SCRATCH && ui.button("Code hinzufügen").clicked() {
                self.modify("Notfall-Code hinzugefügt", |g| {
                    g.scratch.push(gafile::new_scratch_code())
                });
            }
            if ui.button("Alle neu erzeugen …").clicked() {
                self.confirm = Some(Confirm::RegenerateScratch);
            }
        });
        if copy {
            self.copy(&f.scratch.join("\n"), "Notfall-Codes");
        }
    }

    fn tab_options(&mut self, ui: &mut egui::Ui) {
        let Some(f) = self.file.clone() else {
            return;
        };
        let current = f.settings();
        Self::settings_form(ui, &mut self.edit, "opts");
        if self.edit.totp != current.totp {
            ui.colored_label(
                RED,
                "Beim Wechsel des Verfahrens muss das Konto in der Handy-App neu angelegt \
                 werden (Tab „Handy-App“).",
            );
        }
        ui.add_space(8.0);
        let dirty = self.edit != current;
        ui.horizontal(|ui| {
            if ui.add_enabled(dirty, accent_button("Speichern")).clicked() {
                let s = self.edit.clone();
                self.modify("Optionen gespeichert", |g| g.apply(&s));
            }
            if ui
                .add_enabled(dirty, egui::Button::new("Verwerfen"))
                .clicked()
            {
                self.edit = current.clone();
            }
        });
    }

    fn tab_system(&mut self, ui: &mut egui::Ui) {
        if self.status.is_none() {
            self.status = Some(system::detect());
        }
        let mut copy = None;
        let mut refresh = false;
        if let Some(st) = &self.status {
            if cfg!(windows) {
                ui.label(
                    "Windows nutzt kein PAM. Die Datei kann hier erzeugt und anschließend als \
                     ~/.google_authenticator auf den Linux-Server kopiert werden (Rechte 0400).",
                );
                ui.add_space(8.0);
            } else {
                egui::Grid::new("sys")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("PAM-Modul installiert");
                        state_label(ui, st.module, st.module_path.as_deref());
                        ui.end_row();
                        ui.label("In /etc/pam.d/sshd aktiv");
                        state_label(ui, st.pam_sshd, None);
                        ui.end_row();
                        ui.label("sshd: KbdInteractiveAuthentication");
                        state_label(ui, st.sshd_kbd, None);
                        ui.end_row();
                        ui.label("sshd: AuthenticationMethods");
                        ui.label(st.sshd_methods.as_deref().unwrap_or("(nicht gesetzt)"));
                        ui.end_row();
                    });
                refresh = ui.small_button("Erneut prüfen").clicked();
                ui.add_space(8.0);
            }
            ui.label(
                RichText::new(
                    "RuAuth ändert keine Systemdateien. Diese Schritte bitte selbst als root ausführen:",
                )
                .weak(),
            );
            for (title, text) in [
                ("1. Paket installieren", st.install_cmd.as_str()),
                ("2. PAM für SSH aktivieren", system::PAM_SNIPPET),
                ("3. sshd konfigurieren", system::SSHD_SNIPPET),
                ("4. sshd neu starten", system::RESTART_SNIPPET),
            ] {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(title).strong());
                    if ui.small_button("Kopieren").clicked() {
                        copy = Some(text.to_string());
                    }
                });
                egui::Frame::group(ui.style())
                    .fill(ui.visuals().extreme_bg_color)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(text).monospace().small());
                    });
            }
        }
        if refresh {
            self.status = None;
        }
        if let Some(c) = copy {
            self.copy(&c, "Text");
        }
    }

    fn ui_confirm(&mut self, ctx: &egui::Context) {
        let Some(c) = &self.confirm else {
            return;
        };
        let (title, text, button) = match c {
            Confirm::Overwrite => (
                "Datei ersetzen?",
                "Die vorhandene Datei wird überschrieben. Das alte Secret und alle alten \
                 Notfall-Codes werden ungültig.",
                "Ersetzen",
            ),
            Confirm::Reset => (
                "Neu einrichten?",
                "Es wird ein neues Secret erzeugt. Nach dem Speichern muss das Konto in der \
                 Handy-App neu angelegt werden.",
                "Weiter",
            ),
            Confirm::RegenerateScratch => (
                "Notfall-Codes neu erzeugen?",
                "Alle bisherigen Notfall-Codes werden ungültig.",
                "Neu erzeugen",
            ),
        };
        let mut yes = false;
        let mut no = false;
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(320.0);
                ui.label(text);
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    yes = ui.button(RichText::new(button).color(RED)).clicked();
                    no = ui.button("Abbrechen").clicked();
                });
            });
        if yes {
            match self.confirm.take() {
                Some(Confirm::Overwrite) => self.save_setup(),
                Some(Confirm::Reset) => {
                    self.start_setup();
                    self.show_secret = false;
                }
                Some(Confirm::RegenerateScratch) => {
                    self.modify("Notfall-Codes neu erzeugt", |g| {
                        let n = g.scratch.len().clamp(5, MAX_SCRATCH);
                        g.scratch = (0..n).map(|_| gafile::new_scratch_code()).collect();
                    });
                }
                None => {}
            }
        } else if no {
            self.confirm = None;
        }
    }
}

impl eframe::App for RuAuthApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();
        self.shared.tick();
        for f in ui.input(|i| i.raw.dropped_files.clone()) {
            let p = f.path();
            if !p.as_os_str().is_empty() {
                self.section = Section::Accounts;
                self.accounts.dropped_file(p.to_path_buf());
            }
        }

        // Änderungen von außen (PAM-Modul, CLI) automatisch übernehmen
        if self.last_poll.elapsed() > Duration::from_secs(1) {
            self.last_poll = Instant::now();
            if self.setup.is_none() && self.file_mtime() != self.mtime {
                self.reload();
            }
        }

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(4.0);
            self.ui_header(ui);
            ui.add_space(2.0);
        });
        egui::Panel::bottom("status").show(ui, |ui| match &self.shared.toast {
            Some((t, _, true)) => {
                ui.colored_label(RED, t);
            }
            Some((t, _, false)) => {
                ui.colored_label(ACCENT, t);
            }
            None => {
                ui.label(
                    RichText::new("RuAuth – Authenticator & google-authenticator-GUI")
                        .weak()
                        .small(),
                );
            }
        });
        egui::CentralPanel::default().show(ui, |ui| {
            if self.section == Section::Accounts {
                self.accounts.ui(ui, &mut self.shared);
            } else if self.setup.is_some() {
                self.ui_setup(ui);
            } else if let Some(e) = self.load_error.clone() {
                ui.vertical_centered(|ui| {
                    ui.add_space(40.0);
                    ui.colored_label(RED, format!("Datei kann nicht gelesen werden:\n{e}"));
                    ui.add_space(8.0);
                    if ui.button("Erneut versuchen").clicked() {
                        self.reload();
                    }
                    if ui.button("Neu einrichten …").clicked() {
                        self.confirm = Some(Confirm::Reset);
                    }
                });
            } else if self.file.is_some() {
                self.ui_manage(ui);
            }
        });
        if self.section == Section::Pam {
            self.ui_confirm(ctx);
        }
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

// ---------------------------------------------------------------- Helfer

fn expand_tilde(p: &str) -> String {
    if let Some(rest) = p.strip_prefix('~')
        && let Some(home) = directories::BaseDirs::new()
    {
        return format!("{}{}", home.home_dir().display(), rest);
    }
    p.to_string()
}

fn summary(ui: &mut egui::Ui, f: &GaFile, s: &Settings) {
    let mut parts = vec![if s.totp {
        format!("TOTP, {} s", s.step)
    } else {
        "HOTP".to_string()
    }];
    parts.push(format!("Fenster {}", s.window));
    if s.totp {
        parts.push(
            if s.disallow_reuse {
                "Codes einmalig"
            } else {
                "Wiederverwendung erlaubt"
            }
            .into(),
        );
    }
    parts.push(match s.rate_limit {
        Some((n, m)) => format!("max. {n} Versuche / {m} s"),
        None => "kein Rate-Limit".into(),
    });
    parts.push(format!("{} Notfall-Codes", f.scratch.len()));
    ui.label(RichText::new(parts.join("  ·  ")).weak());
}

fn state_label(ui: &mut egui::Ui, s: State, extra: Option<&str>) {
    match s {
        State::Ok => ui.colored_label(GREEN, format!("ja {}", extra.unwrap_or(""))),
        State::Missing => ui.colored_label(RED, "nein"),
        State::Unknown => ui.label(RichText::new("unbekannt (keine Leserechte?)").weak()),
        State::NoSsh => ui.label(RichText::new("– OpenSSH-Server nicht installiert?").weak()),
    };
}

fn label_issuer(ui: &mut egui::Ui, label: &mut String, issuer: &mut String) {
    egui::Grid::new("labiss").num_columns(2).show(ui, |ui| {
        ui.label("Kontoname");
        ui.text_edit_singleline(label);
        ui.end_row();
        ui.label("Aussteller");
        ui.text_edit_singleline(issuer);
        ui.end_row();
    });
}

fn scratch_grid(ui: &mut egui::Ui, codes: &[String]) {
    egui::Grid::new("scratch")
        .num_columns(2)
        .spacing([28.0, 4.0])
        .show(ui, |ui| {
            for (i, c) in codes.iter().enumerate() {
                ui.label(RichText::new(group(c)).monospace().size(16.0));
                if i % 2 == 1 {
                    ui.end_row();
                }
            }
        });
}

fn group_secret(s: &str) -> String {
    s.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

fn make_qr(ctx: &egui::Context, uri: &str) -> Option<egui::TextureHandle> {
    let code = qrcode::QrCode::new(uri.as_bytes()).ok()?;
    let w = code.width();
    let (quiet, scale) = (4, 6);
    let size = (w + 2 * quiet) * scale;
    let colors = code.to_colors();
    let mut px = vec![Color32::WHITE; size * size];
    for y in 0..w {
        for x in 0..w {
            if colors[y * w + x] == qrcode::Color::Dark {
                for dy in 0..scale {
                    let row = ((y + quiet) * scale + dy) * size;
                    let col = (x + quiet) * scale;
                    px[row + col..row + col + scale].fill(Color32::BLACK);
                }
            }
        }
    }
    let img = egui::ColorImage::new([size, size], px);
    Some(ctx.load_texture("qr", img, egui::TextureOptions::NEAREST))
}

fn qr_cached(
    cache: &mut Option<(String, egui::TextureHandle)>,
    ctx: &egui::Context,
    uri: &str,
) -> Option<egui::TextureHandle> {
    if let Some((u, t)) = cache
        && u == uri
    {
        return Some(t.clone());
    }
    let t = make_qr(ctx, uri)?;
    *cache = Some((uri.to_string(), t.clone()));
    Some(t)
}

fn setup_style(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(10.0, 5.0);
        s.visuals.selection.bg_fill = ACCENT.linear_multiply(0.6);
        s.visuals.hyperlink_color = ACCENT;
    });
}
