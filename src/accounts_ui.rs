//! Bereich „Konten“: verschlüsselter Tresor, Kontoliste, Import aus Google Authenticator.

use crate::account::{self, Account};
use crate::shared::{ACCENT, RED, Shared, accent_button, group};
use crate::totp::Algorithm;
use crate::vault::{Payload, Vault};
use eframe::egui::{self, RichText};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
const MIN_PIN_LEN: usize = 4;

enum Screen {
    Setup { pin: String, pin2: String },
    Locked { pin: String },
    Main,
}

#[derive(Default)]
struct Editor {
    index: Option<usize>,
    name: String,
    issuer: String,
    secret: Zeroizing<String>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    error: Option<String>,
}

#[derive(Default)]
struct Import {
    text: Zeroizing<String>,
    image_path: String,
    /// Gefundene, noch nicht übernommene Konten
    found: Vec<(bool, Account)>,
    messages: Vec<(bool, String)>,
}

struct PinChange {
    old: String,
    new1: String,
    new2: String,
    error: Option<String>,
}

pub struct AccountsView {
    path: PathBuf,
    screen: Screen,
    vault: Option<Vault>,
    payload: Payload,
    error: Option<String>,
    filter: String,
    editor: Option<Editor>,
    import: Option<Import>,
    confirm_delete: Option<usize>,
    pin_change: Option<PinChange>,
    last_activity: Instant,
}

impl AccountsView {
    pub fn new(path: PathBuf) -> Self {
        let screen = if Vault::exists(&path) {
            Screen::Locked { pin: String::new() }
        } else {
            Screen::Setup {
                pin: String::new(),
                pin2: String::new(),
            }
        };
        Self {
            path,
            screen,
            vault: None,
            payload: Payload::default(),
            error: None,
            filter: String::new(),
            editor: None,
            import: None,
            confirm_delete: None,
            pin_change: None,
            last_activity: Instant::now(),
        }
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(self.screen, Screen::Main)
    }

    pub fn lock(&mut self) {
        if !self.is_unlocked() {
            return;
        }
        self.vault = None;
        self.payload = Payload::default();
        self.editor = None;
        self.import = None;
        self.pin_change = None;
        self.confirm_delete = None;
        self.filter.clear();
        self.screen = Screen::Locked { pin: String::new() };
    }

    fn save(&mut self, sh: &mut Shared) {
        if let Some(v) = &self.vault
            && let Err(e) = v.save(&self.payload)
        {
            sh.notify_err(format!("Speichern fehlgeschlagen: {e}"));
        }
    }

    /// Fügt Konten hinzu, überspringt bereits vorhandene. Gibt (neu, doppelt) zurück.
    fn add_accounts(&mut self, accs: Vec<Account>, sh: &mut Shared) -> (usize, usize) {
        let (mut added, mut dup) = (0, 0);
        for a in accs {
            if self.payload.accounts.iter().any(|x| x.same_secret(&a)) {
                dup += 1;
            } else {
                self.payload.accounts.push(a);
                added += 1;
            }
        }
        if added > 0 {
            self.save(sh);
        }
        (added, dup)
    }

    /// Wird für jedes Bild aufgerufen, das ins Fenster gezogen wird.
    pub fn dropped_file(&mut self, path: PathBuf) {
        if !self.is_unlocked() {
            return;
        }
        let imp = self.import.get_or_insert_with(Import::default);
        imp.image_path = path.display().to_string();
        scan_into(imp, crate::qrscan::decode_file(&path));
    }

    // ---------------------------------------------------------------- UI

    pub fn ui(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        if ui.input(|i| !i.events.is_empty() || i.pointer.is_moving()) {
            self.last_activity = Instant::now();
        }
        if self.is_unlocked() && self.last_activity.elapsed() > AUTO_LOCK {
            self.lock();
            self.error = Some("Automatisch gesperrt (5 min inaktiv)".into());
        }
        match self.screen {
            Screen::Setup { .. } => self.ui_setup(ui, sh),
            Screen::Locked { .. } => self.ui_locked(ui),
            Screen::Main => {
                self.ui_toolbar(ui);
                ui.separator();
                self.ui_list(ui, sh);
            }
        }
        if self.is_unlocked() {
            let ctx = ui.ctx().clone();
            self.ui_editor(&ctx, sh);
            self.ui_import(&ctx, sh);
            self.ui_confirm_delete(&ctx, sh);
            self.ui_pin_change(&ctx, sh);
        }
    }

    fn ui_setup(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        let Screen::Setup { pin, pin2 } = &mut self.screen else {
            return;
        };
        let mut submit = false;
        centered(ui, |ui| {
            ui.heading("Konten auf dem Desktop");
            ui.label(
                "Hier landen z. B. die aus der Google-Authenticator-App übertragenen Konten. \
                 Lege eine PIN bzw. ein Passwort fest, damit werden die Secrets verschlüsselt.",
            );
            ui.add_space(8.0);
            let r1 = ui.add(
                egui::TextEdit::singleline(pin)
                    .password(true)
                    .hint_text("PIN / Passwort"),
            );
            if ui.memory(|m| m.focused().is_none()) {
                r1.request_focus();
            }
            let r2 = ui.add(
                egui::TextEdit::singleline(pin2)
                    .password(true)
                    .hint_text("Wiederholen"),
            );
            submit |= r2.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_space(4.0);
            submit |= ui.add(accent_button("Tresor anlegen")).clicked();
            if let Some(e) = &self.error {
                ui.colored_label(RED, e);
            }
        });
        if submit {
            if pin.chars().count() < MIN_PIN_LEN {
                self.error = Some(format!("Mindestens {MIN_PIN_LEN} Zeichen."));
            } else if pin != pin2 {
                self.error = Some("Die Eingaben stimmen nicht überein.".into());
            } else {
                match Vault::create(self.path.clone(), pin) {
                    Ok(v) => {
                        pin.zeroize();
                        pin2.zeroize();
                        self.vault = Some(v);
                        self.error = None;
                        self.screen = Screen::Main;
                        self.import = Some(Import::default());
                        sh.notify("Tresor angelegt");
                    }
                    Err(e) => self.error = Some(e),
                }
            }
        }
    }

    fn ui_locked(&mut self, ui: &mut egui::Ui) {
        let Screen::Locked { pin } = &mut self.screen else {
            return;
        };
        let mut submit = false;
        centered(ui, |ui| {
            ui.heading("Konten sind gesperrt");
            ui.add_space(8.0);
            let r = ui.add(
                egui::TextEdit::singleline(pin)
                    .password(true)
                    .hint_text("PIN / Passwort"),
            );
            if ui.memory(|m| m.focused().is_none()) {
                r.request_focus();
            }
            submit |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_space(4.0);
            submit |= ui.add(accent_button("Entsperren")).clicked();
            if let Some(e) = &self.error {
                ui.colored_label(RED, e);
            }
        });
        if submit && !pin.is_empty() {
            match Vault::open(self.path.clone(), pin) {
                Ok((v, p)) => {
                    self.vault = Some(v);
                    self.payload = p;
                    self.error = None;
                    self.screen = Screen::Main;
                }
                Err(e) => self.error = Some(e),
            }
            if let Screen::Locked { pin } = &mut self.screen {
                pin.zeroize();
            }
        }
    }

    fn ui_toolbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.add(accent_button("Importieren")).clicked() {
                self.import = Some(Import::default());
            }
            if ui.button("+ Manuell").clicked() {
                self.editor = Some(Editor {
                    digits: 6,
                    period: 30,
                    ..Default::default()
                });
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Suchen …")
                    .desired_width((ui.available_width() - 150.0).max(60.0)),
            );
            if ui.button("Sperren").clicked() {
                self.lock();
            }
            ui.menu_button("…", |ui| {
                if ui.button("PIN / Passwort ändern …").clicked() {
                    self.pin_change = Some(PinChange {
                        old: String::new(),
                        new1: String::new(),
                        new2: String::new(),
                        error: None,
                    });
                    ui.close();
                }
                if let Some(v) = &self.vault {
                    ui.label(RichText::new(v.path().display().to_string()).weak().small());
                }
            });
        });
    }

    fn ui_list(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let now = now_ms / 1000;

        if self.payload.accounts.is_empty() {
            centered(ui, |ui| {
                ui.label(RichText::new("Noch keine Konten").size(18.0));
                ui.label(
                    "„Importieren“ übernimmt alle Konten aus der Google-Authenticator-App \
                     (Export-QR-Code) oder einzelne otpauth://-Links.",
                );
            });
            return;
        }

        let filter = self.filter.to_lowercase();
        let len = self.payload.accounts.len();
        let mut copy: Option<String> = None;
        let mut edit = None;
        let mut delete = None;
        let mut swap = None;
        let mut hotp_next = None;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, acc) in self.payload.accounts.iter().enumerate() {
                    let name = acc.display_name();
                    if !filter.is_empty() && !name.to_lowercase().contains(&filter) {
                        continue;
                    }
                    let (code, next) = acc.codes(now);
                    let (frac, remaining) = match acc.counter {
                        None => {
                            let p = acc.period.max(1) * 1000;
                            let rem = (p - now_ms % p) as f32 / 1000.0;
                            (Some(rem / acc.period as f32), rem)
                        }
                        Some(_) => (None, f32::MAX),
                    };
                    let color = if remaining <= 5.0 { RED } else { ACCENT };

                    egui::Frame::group(ui.style())
                        .fill(ui.visuals().faint_bg_color)
                        .corner_radius(8.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&name).strong());
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.menu_button(" … ", |ui| {
                                            if ui.button("Bearbeiten").clicked() {
                                                edit = Some(i);
                                                ui.close();
                                            }
                                            if i > 0 && ui.button("Nach oben").clicked() {
                                                swap = Some((i, i - 1));
                                                ui.close();
                                            }
                                            if i + 1 < len && ui.button("Nach unten").clicked() {
                                                swap = Some((i, i + 1));
                                                ui.close();
                                            }
                                            if ui.button("Löschen").clicked() {
                                                delete = Some(i);
                                                ui.close();
                                            }
                                        });
                                    },
                                );
                            });
                            ui.horizontal(|ui| {
                                let r = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(group(&code))
                                                .monospace()
                                                .size(30.0)
                                                .color(color),
                                        )
                                        .sense(egui::Sense::click()),
                                    )
                                    .on_hover_text("Klicken zum Kopieren");
                                if r.clicked() {
                                    copy = Some(code.clone());
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Kopieren").clicked() {
                                            copy = Some(code.clone());
                                        }
                                    },
                                );
                            });
                            match frac {
                                Some(frac) => {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(format!("nächster: {}", group(&next)))
                                                .weak(),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "{:.0} s",
                                                        remaining.ceil()
                                                    ))
                                                    .weak(),
                                                );
                                            },
                                        );
                                    });
                                    ui.add(
                                        egui::ProgressBar::new(frac)
                                            .desired_height(4.0)
                                            .fill(color)
                                            .corner_radius(2.0),
                                    );
                                }
                                None => {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "HOTP, Zähler {}",
                                                acc.counter.unwrap_or(0)
                                            ))
                                            .weak(),
                                        );
                                        if ui.small_button("Nächster Code").clicked() {
                                            hotp_next = Some(i);
                                        }
                                    });
                                }
                            }
                        });
                    ui.add_space(6.0);
                }
            });

        if let Some(c) = copy {
            sh.copy(&c, "Code");
        }
        if let Some((a, b)) = swap {
            self.payload.accounts.swap(a, b);
            self.save(sh);
        }
        if let Some(i) = hotp_next {
            if let Some(c) = self.payload.accounts[i].counter.as_mut() {
                *c += 1;
            }
            self.save(sh);
        }
        if let Some(i) = delete {
            self.confirm_delete = Some(i);
        }
        if let Some(i) = edit {
            let a = &self.payload.accounts[i];
            self.editor = Some(Editor {
                index: Some(i),
                name: a.name.clone(),
                issuer: a.issuer.clone(),
                secret: Zeroizing::new(a.secret.clone()),
                algorithm: a.algorithm,
                digits: a.digits,
                period: a.period,
                error: None,
            });
        }
    }

    fn ui_import(&mut self, ctx: &egui::Context, sh: &mut Shared) {
        let Some(imp) = self.import.as_mut() else {
            return;
        };
        let mut open = true;
        let mut take = false;
        let mut close = false;
        egui::Window::new("Konten importieren")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(400.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(RichText::new("Aus der Google-Authenticator-App:").strong());
                ui.label(
                    "In der App: Menü > „Konten übertragen“ > „Konten exportieren“. \
                     Den angezeigten QR-Code fotografieren (Android verbietet dort Screenshots) \
                     oder als Screenshot sichern und hier einlesen:",
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("Bild aus Zwischenablage").clicked() {
                        scan_into(
                            imp,
                            sh.clipboard_image().map(|img| crate::qrscan::decode(&img)),
                        );
                    }
                    ui.label(RichText::new("oder Bilddatei ins Fenster ziehen").weak());
                });
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut imp.image_path)
                            .hint_text("Pfad zur Bilddatei (PNG/JPG)")
                            .desired_width(ui.available_width() - 80.0),
                    );
                    if ui.button("Einlesen").clicked() {
                        let p = PathBuf::from(imp.image_path.trim());
                        scan_into(imp, crate::qrscan::decode_file(&p));
                    }
                });
                ui.add_space(6.0);
                ui.label("…oder Link(s) einfügen (otpauth-migration:// bzw. otpauth://):");
                ui.add(
                    egui::TextEdit::multiline(&mut *imp.text)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY)
                        .hint_text("otpauth-migration://offline?data=…"),
                );
                if ui.button("Link(s) einlesen").clicked() {
                    let text = imp.text.to_string();
                    imp.text.zeroize();
                    scan_into(imp, Ok(vec![text]));
                }

                for (err, m) in &imp.messages {
                    ui.colored_label(if *err { RED } else { ACCENT }, m);
                }
                if !imp.found.is_empty() {
                    ui.separator();
                    ui.label(
                        RichText::new(format!("{} Konten gefunden:", imp.found.len())).strong(),
                    );
                    egui::ScrollArea::vertical()
                        .max_height(180.0)
                        .show(ui, |ui| {
                            for (sel, a) in imp.found.iter_mut() {
                                let mut label = a.display_name();
                                if a.counter.is_some() {
                                    label += "  (HOTP)";
                                }
                                ui.checkbox(sel, label);
                            }
                        });
                    let n = imp.found.iter().filter(|(s, _)| *s).count();
                    ui.horizontal(|ui| {
                        take = ui
                            .add_enabled(n > 0, accent_button(&format!("{n} übernehmen")))
                            .clicked();
                        close = ui.button("Schließen").clicked();
                    });
                }
            });
        if take && let Some(imp) = self.import.as_mut() {
            let accs: Vec<Account> = imp
                .found
                .drain(..)
                .filter(|(s, _)| *s)
                .map(|(_, a)| a)
                .collect();
            let (added, dup) = self.add_accounts(accs, sh);
            let mut msg = format!("{added} Konto/Konten übernommen");
            if dup > 0 {
                msg += &format!(", {dup} schon vorhanden");
            }
            sh.notify(msg);
            if let Some(imp) = self.import.as_mut() {
                imp.messages.clear();
            }
        }
        if close || !open {
            self.import = None;
        }
    }

    fn ui_editor(&mut self, ctx: &egui::Context, sh: &mut Shared) {
        let Some(ed) = self.editor.as_mut() else {
            return;
        };
        let mut open = true;
        let mut done = None;
        let mut cancel = false;
        let title = if ed.index.is_some() {
            "Konto bearbeiten"
        } else {
            "Konto hinzufügen"
        };
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::Grid::new("ed")
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Name");
                        ui.text_edit_singleline(&mut ed.name);
                        ui.end_row();
                        ui.label("Anbieter");
                        ui.add(egui::TextEdit::singleline(&mut ed.issuer).hint_text("optional"));
                        ui.end_row();
                        ui.label("Secret");
                        ui.add(
                            egui::TextEdit::singleline(&mut *ed.secret)
                                .password(ed.index.is_some())
                                .hint_text("Base32, z. B. JBSW Y3DP …"),
                        );
                        ui.end_row();
                    });
                egui::CollapsingHeader::new("Erweitert").show(ui, |ui| {
                    egui::Grid::new("adv").num_columns(2).show(ui, |ui| {
                        ui.label("Algorithmus");
                        egui::ComboBox::from_id_salt("alg")
                            .selected_text(ed.algorithm.name())
                            .show_ui(ui, |ui| {
                                for a in Algorithm::ALL {
                                    ui.selectable_value(&mut ed.algorithm, a, a.name());
                                }
                            });
                        ui.end_row();
                        ui.label("Stellen");
                        ui.add(egui::Slider::new(&mut ed.digits, 6..=8));
                        ui.end_row();
                        ui.label("Intervall (s)");
                        ui.add(egui::Slider::new(&mut ed.period, 10..=120));
                        ui.end_row();
                    });
                });
                if let Some(e) = &ed.error {
                    ui.colored_label(RED, e);
                }
                ui.horizontal(|ui| {
                    if ui.add(accent_button("Speichern")).clicked() {
                        let res = account::normalize_secret(&ed.secret).and_then(|secret| {
                            let name = ed.name.trim().to_string();
                            if name.is_empty() && ed.issuer.trim().is_empty() {
                                return Err("Bitte einen Namen angeben".into());
                            }
                            let mut a = Account::new_totp(name, ed.issuer.trim().into(), secret);
                            a.algorithm = ed.algorithm;
                            a.digits = ed.digits;
                            a.period = ed.period;
                            Ok(a)
                        });
                        match res {
                            Ok(a) => done = Some(a),
                            Err(e) => ed.error = Some(e),
                        }
                    }
                    cancel = ui.button("Abbrechen").clicked();
                });
            });
        if let Some(mut acc) = done {
            match ed.index {
                Some(i) => {
                    acc.counter = self.payload.accounts[i].counter;
                    self.payload.accounts[i] = acc;
                }
                None => self.payload.accounts.push(acc),
            }
            self.editor = None;
            self.save(sh);
            sh.notify("Gespeichert");
        } else if cancel || !open {
            self.editor = None;
        }
    }

    fn ui_confirm_delete(&mut self, ctx: &egui::Context, sh: &mut Shared) {
        let Some(i) = self.confirm_delete else {
            return;
        };
        let Some(name) = self.payload.accounts.get(i).map(|a| a.display_name()) else {
            self.confirm_delete = None;
            return;
        };
        egui::Window::new("Konto löschen?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!(
                    "„{name}“ aus RuAuth löschen?\nIn der Handy-App bleibt das Konto erhalten."
                ));
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Löschen").color(RED)).clicked() {
                        self.payload.accounts.remove(i);
                        self.confirm_delete = None;
                        self.save(sh);
                        sh.notify("Gelöscht");
                    }
                    if ui.button("Abbrechen").clicked() {
                        self.confirm_delete = None;
                    }
                });
            });
    }

    fn ui_pin_change(&mut self, ctx: &egui::Context, sh: &mut Shared) {
        let Some(pc) = self.pin_change.as_mut() else {
            return;
        };
        let mut close = false;
        let mut submit = false;
        egui::Window::new("PIN / Passwort ändern")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut pc.old)
                        .password(true)
                        .hint_text("Aktuell"),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut pc.new1)
                        .password(true)
                        .hint_text("Neu"),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut pc.new2)
                        .password(true)
                        .hint_text("Neu wiederholen"),
                );
                if let Some(e) = &pc.error {
                    ui.colored_label(RED, e);
                }
                ui.horizontal(|ui| {
                    submit = ui.add(accent_button("Ändern")).clicked();
                    close = ui.button("Abbrechen").clicked();
                });
            });
        if submit {
            if pc.new1.chars().count() < MIN_PIN_LEN {
                pc.error = Some(format!("Mindestens {MIN_PIN_LEN} Zeichen."));
            } else if pc.new1 != pc.new2 {
                pc.error = Some("Die neuen Eingaben stimmen nicht überein.".into());
            } else if Vault::open(self.path.clone(), &pc.old).is_err() {
                pc.error = Some("Aktuelle PIN ist falsch.".into());
            } else if let Some(v) = self.vault.as_mut() {
                match v.change_password(&pc.new1, &self.payload) {
                    Ok(()) => {
                        close = true;
                        sh.notify("PIN geändert");
                    }
                    Err(e) => pc.error = Some(e),
                }
            }
        }
        if close && let Some(mut pc) = self.pin_change.take() {
            pc.old.zeroize();
            pc.new1.zeroize();
            pc.new2.zeroize();
        }
    }
}

/// QR-Inhalte bzw. Text auswerten und Ergebnis im Import-Dialog ablegen.
fn scan_into(imp: &mut Import, contents: Result<Vec<String>, String>) {
    imp.messages.clear();
    let contents = match contents {
        Ok(c) => c,
        Err(e) => {
            imp.messages.push((true, e));
            return;
        }
    };
    if contents.is_empty() {
        imp.messages.push((
            true,
            "Kein QR-Code erkannt – Bild schärfer/größer aufnehmen.".into(),
        ));
        return;
    }
    let mut n = 0;
    for c in contents {
        let (accs, errs, notes) = account::parse_any(&c);
        if accs.is_empty() && errs.is_empty() {
            imp.messages.push((
                true,
                "Kein Google-Authenticator-Export bzw. otpauth-Link gefunden.".into(),
            ));
        }
        for a in accs {
            if !imp.found.iter().any(|(_, x)| x.same_secret(&a)) {
                imp.found.push((true, a));
                n += 1;
            }
        }
        imp.messages.extend(errs.into_iter().map(|e| (true, e)));
        imp.messages.extend(notes.into_iter().map(|e| (false, e)));
    }
    if n > 0 {
        imp.messages
            .push((false, format!("{n} Konto/Konten erkannt.")));
    }
}

fn centered(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.10).max(8.0));
        ui.set_max_width(340.0);
        add(ui);
    });
}
