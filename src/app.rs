use crate::totp::{self, Account, Algorithm};
use crate::vault::{Payload, Vault};
use eframe::egui::{self, Color32, RichText};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const ACCENT: Color32 = Color32::from_rgb(255, 140, 40);
const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);
const MIN_PIN_LEN: usize = 4;

enum Screen {
    Setup { pin: String, pin2: String },
    Locked { pin: String },
    Main,
}

#[derive(Default)]
struct Editor {
    /// Index des bearbeiteten Kontos, `None` = neues Konto.
    index: Option<usize>,
    use_uri: bool,
    uri: Zeroizing<String>,
    name: String,
    issuer: String,
    secret: Zeroizing<String>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    error: Option<String>,
}

struct PinChange {
    old: String,
    new1: String,
    new2: String,
    error: Option<String>,
}

pub struct RuAuthApp {
    path: PathBuf,
    screen: Screen,
    vault: Option<Vault>,
    payload: Payload,
    error: Option<String>,
    toast: Option<(String, Instant)>,
    filter: String,
    editor: Option<Editor>,
    confirm_delete: Option<usize>,
    pin_change: Option<PinChange>,
    always_on_top: bool,
    last_activity: Instant,
    clipboard: Option<arboard::Clipboard>,
    copied: Option<(String, Instant)>,
    logo: Option<egui::TextureHandle>,
}

impl RuAuthApp {
    pub fn new(cc: &eframe::CreationContext<'_>, path: PathBuf) -> Self {
        setup_style(&cc.egui_ctx);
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
            toast: None,
            filter: String::new(),
            editor: None,
            confirm_delete: None,
            pin_change: None,
            always_on_top: false,
            last_activity: Instant::now(),
            clipboard: arboard::Clipboard::new().ok(),
            copied: None,
            logo: load_logo(&cc.egui_ctx),
        }
    }

    fn toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    fn save(&mut self) {
        if let Some(v) = &self.vault
            && let Err(e) = v.save(&self.payload)
        {
            self.error = Some(format!("Speichern fehlgeschlagen: {e}"));
        }
    }

    fn lock(&mut self) {
        self.vault = None;
        self.payload = Payload::default(); // Konten werden beim Drop genullt
        self.editor = None;
        self.pin_change = None;
        self.confirm_delete = None;
        self.filter.clear();
        self.screen = Screen::Locked { pin: String::new() };
    }

    fn copy(&mut self, code: &str) {
        let ok = self
            .clipboard
            .as_mut()
            .map(|c| c.set_text(code.to_string()).is_ok())
            .unwrap_or(false);
        if ok {
            self.copied = Some((code.to_string(), Instant::now()));
            self.toast(format!("{} kopiert", group(code)));
        } else {
            self.toast("Zwischenablage nicht verfügbar");
        }
    }

    /// Löscht die Zwischenablage nach 30 s, sofern dort noch unser Code steht.
    fn clear_clipboard_if_due(&mut self) {
        let Some((code, at)) = &self.copied else {
            return;
        };
        if at.elapsed() < CLIPBOARD_CLEAR {
            return;
        }
        if let Some(cb) = self.clipboard.as_mut()
            && cb.get_text().ok().as_deref() == Some(code.as_str())
        {
            let _ = cb.set_text(String::new());
        }
        self.copied = None;
    }

    fn legacy_imports() -> Vec<(PathBuf, String)> {
        // Kompatibel zu JAuth: ~/.JAuth.rc (secret=…) und ~/.google_authenticator (1. Zeile)
        let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()) else {
            return vec![];
        };
        let mut out = vec![];
        for (file, prefix) in [
            (".JAuth.rc", Some("secret=")),
            (".google_authenticator", None),
        ] {
            let p = home.join(file);
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let line = match prefix {
                Some(pre) => text
                    .lines()
                    .find_map(|l| l.trim().strip_prefix(pre).map(str::to_string)),
                None => text.lines().next().map(|l| l.trim().to_string()),
            };
            if let Some(s) = line.and_then(|l| totp::normalize_secret(&l).ok()) {
                out.push((p, s));
            }
        }
        out
    }

    // ---------------------------------------------------------------- Screens

    fn ui_setup(&mut self, ui: &mut egui::Ui) {
        let tex = self.logo.clone();
        let Screen::Setup { pin, pin2 } = &mut self.screen else {
            return;
        };
        let mut submit = false;
        centered(ui, |ui| {
            logo(ui, &tex);
            ui.heading("Willkommen bei RuAuth");
            ui.label(
                "Lege eine PIN bzw. ein Passwort fest.\nDamit werden deine Secrets verschlüsselt.",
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
                        self.toast("Tresor angelegt");
                    }
                    Err(e) => self.error = Some(e),
                }
            }
        }
    }

    fn ui_locked(&mut self, ui: &mut egui::Ui) {
        let tex = self.logo.clone();
        let Screen::Locked { pin } = &mut self.screen else {
            return;
        };
        let mut submit = false;
        centered(ui, |ui| {
            logo(ui, &tex);
            ui.heading("RuAuth ist gesperrt");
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
        });
        if submit && !pin.is_empty() {
            match Vault::open(self.path.clone(), pin) {
                Ok((v, p)) => {
                    pin.zeroize();
                    self.vault = Some(v);
                    self.payload = p;
                    self.error = None;
                    self.screen = Screen::Main;
                }
                Err(e) => {
                    pin.zeroize();
                    self.error = Some(e);
                }
            }
        }
    }

    fn ui_top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.add(accent_button("+ Hinzufügen")).clicked() {
                self.editor = Some(Editor {
                    digits: 6,
                    period: 30,
                    ..Default::default()
                });
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Suchen …")
                    .desired_width(ui.available_width() - 130.0),
            );
            if ui.button("Sperren").on_hover_text("Sperren").clicked() {
                self.lock();
                return;
            }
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
                if ui.button("PIN / Passwort ändern …").clicked() {
                    self.pin_change = Some(PinChange {
                        old: String::new(),
                        new1: String::new(),
                        new2: String::new(),
                        error: None,
                    });
                    ui.close();
                }
                let imports = Self::legacy_imports();
                if !imports.is_empty() {
                    ui.separator();
                    for (p, secret) in imports {
                        let label = format!("Importieren aus {}", p.display());
                        if ui.button(label).clicked() {
                            if self.payload.accounts.iter().any(|a| a.secret == secret) {
                                self.toast("Bereits vorhanden");
                            } else {
                                let name = p.file_name().unwrap_or_default().to_string_lossy();
                                self.payload.accounts.push(Account {
                                    name: format!("Import {name}"),
                                    issuer: String::new(),
                                    secret,
                                    algorithm: Algorithm::Sha1,
                                    digits: 6,
                                    period: 30,
                                });
                                self.save();
                                self.toast("Importiert");
                            }
                            ui.close();
                        }
                    }
                }
                ui.separator();
                ui.label(RichText::new(format!("RuAuth {}", env!("CARGO_PKG_VERSION"))).weak());
                if let Some(v) = &self.vault {
                    ui.label(RichText::new(v.path().display().to_string()).weak().small());
                }
            });
        });
    }

    fn ui_accounts(&mut self, ui: &mut egui::Ui) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let now = now_ms / 1000;

        if self.payload.accounts.is_empty() {
            centered(ui, |ui| {
                ui.label(RichText::new("Noch keine Konten").size(18.0));
                ui.label("Füge ein Konto über „+ Hinzufügen“ hinzu –\nmit Secret-Schlüssel oder otpauth://-URI.");
            });
            return;
        }

        let filter = self.filter.to_lowercase();
        let mut action: Option<(usize, &'static str, String)> = None;
        let mut swap: Option<(usize, usize)> = None;
        let len = self.payload.accounts.len();

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, acc) in self.payload.accounts.iter().enumerate() {
                    let name = acc.display_name();
                    if !filter.is_empty() && !name.to_lowercase().contains(&filter) {
                        continue;
                    }
                    let period = acc.period.max(1);
                    let code = acc.code_at(now);
                    let next = acc.code_at(now + period);
                    let elapsed = (now_ms % (period * 1000)) as f32 / 1000.0;
                    let remaining = period as f32 - elapsed;
                    let frac = remaining / period as f32;
                    let urgent = remaining <= 5.0;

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
                                                action = Some((i, "edit", String::new()));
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
                                                action = Some((i, "delete", String::new()));
                                                ui.close();
                                            }
                                        });
                                    },
                                );
                            });
                            ui.horizontal(|ui| {
                                let color = if urgent {
                                    Color32::from_rgb(235, 90, 70)
                                } else {
                                    ACCENT
                                };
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
                                    action = Some((i, "copy", code.clone()));
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Kopieren").clicked() {
                                            action = Some((i, "copy", code.clone()));
                                        }
                                    },
                                );
                            });
                            ui.horizontal(|ui| {
                                let r = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(format!("nächster: {}", group(&next)))
                                                .weak(),
                                        )
                                        .sense(egui::Sense::click()),
                                    )
                                    .on_hover_text("Klicken, um den nächsten Code zu kopieren");
                                if r.clicked() {
                                    action = Some((i, "copy", next.clone()));
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(format!("{:>2.0} s", remaining.ceil()))
                                                .weak(),
                                        );
                                    },
                                );
                            });
                            let bar_color = if urgent {
                                Color32::from_rgb(235, 90, 70)
                            } else {
                                ACCENT
                            };
                            ui.add(
                                egui::ProgressBar::new(frac)
                                    .desired_height(4.0)
                                    .fill(bar_color)
                                    .corner_radius(2.0),
                            );
                        });
                    ui.add_space(6.0);
                }
            });

        if let Some((a, b)) = swap {
            self.payload.accounts.swap(a, b);
            self.save();
        }
        match action {
            Some((_, "copy", code)) => self.copy(&code),
            Some((i, "edit", _)) => {
                let a = &self.payload.accounts[i];
                self.editor = Some(Editor {
                    index: Some(i),
                    name: a.name.clone(),
                    issuer: a.issuer.clone(),
                    secret: Zeroizing::new(a.secret.clone()),
                    algorithm: a.algorithm,
                    digits: a.digits,
                    period: a.period,
                    ..Default::default()
                });
            }
            Some((i, "delete", _)) => self.confirm_delete = Some(i),
            _ => {}
        }
    }

    fn ui_editor(&mut self, ctx: &egui::Context) {
        let Some(ed) = self.editor.as_mut() else {
            return;
        };
        let mut open = true;
        let mut done: Option<Account> = None;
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
                if ed.index.is_none() {
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut ed.use_uri, false, "Secret-Schlüssel");
                        ui.selectable_value(&mut ed.use_uri, true, "otpauth://-URI");
                    });
                    ui.separator();
                }
                if ed.use_uri {
                    ui.label("URI (z. B. aus einem QR-Code-Scanner):");
                    ui.add(
                        egui::TextEdit::multiline(&mut *ed.uri)
                            .desired_rows(3)
                            .hint_text("otpauth://totp/Anbieter:konto?secret=…"),
                    );
                } else {
                    egui::Grid::new("ed")
                        .num_columns(2)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Name");
                            ui.text_edit_singleline(&mut ed.name);
                            ui.end_row();
                            ui.label("Anbieter");
                            ui.add(
                                egui::TextEdit::singleline(&mut ed.issuer).hint_text("optional"),
                            );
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
                }
                if let Some(e) = &ed.error {
                    ui.colored_label(Color32::from_rgb(235, 90, 70), e);
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.add(accent_button("Speichern")).clicked() {
                        let res = if ed.use_uri {
                            Account::from_uri(&ed.uri)
                        } else {
                            totp::normalize_secret(&ed.secret).and_then(|secret| {
                                let name = ed.name.trim().to_string();
                                if name.is_empty() && ed.issuer.trim().is_empty() {
                                    return Err("Bitte einen Namen angeben".into());
                                }
                                Ok(Account {
                                    name,
                                    issuer: ed.issuer.trim().to_string(),
                                    secret,
                                    algorithm: ed.algorithm,
                                    digits: ed.digits,
                                    period: ed.period,
                                })
                            })
                        };
                        match res {
                            Ok(a) => done = Some(a),
                            Err(e) => ed.error = Some(e),
                        }
                    }
                    if ui.button("Abbrechen").clicked() {
                        cancel = true;
                    }
                });
            });
        if let Some(acc) = done {
            let idx = ed.index;
            match idx {
                Some(i) => self.payload.accounts[i] = acc,
                None => self.payload.accounts.push(acc),
            }
            self.editor = None;
            self.save();
            self.toast("Gespeichert");
        } else if cancel || !open {
            self.editor = None;
        }
    }

    fn ui_confirm_delete(&mut self, ctx: &egui::Context) {
        let Some(i) = self.confirm_delete else { return };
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
                    "„{name}“ wirklich löschen?\nDas kann nicht rückgängig gemacht werden."
                ));
                ui.horizontal(|ui| {
                    if ui
                        .button(RichText::new("Löschen").color(Color32::from_rgb(235, 90, 70)))
                        .clicked()
                    {
                        self.payload.accounts.remove(i);
                        self.confirm_delete = None;
                        self.save();
                        self.toast("Gelöscht");
                    }
                    if ui.button("Abbrechen").clicked() {
                        self.confirm_delete = None;
                    }
                });
            });
    }

    fn ui_pin_change(&mut self, ctx: &egui::Context) {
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
                    ui.colored_label(Color32::from_rgb(235, 90, 70), e);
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
                        self.toast = Some(("PIN geändert".into(), Instant::now()));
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

impl eframe::App for RuAuthApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();
        // Aktivität → Auto-Lock-Timer zurücksetzen
        if ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving()) {
            self.last_activity = Instant::now();
        }
        if matches!(self.screen, Screen::Main) && self.last_activity.elapsed() > AUTO_LOCK {
            self.lock();
            self.error = Some("Automatisch gesperrt (Inaktivität)".into());
        }
        self.clear_clipboard_if_due();
        if self
            .toast
            .as_ref()
            .is_some_and(|(_, t)| t.elapsed() > Duration::from_secs(2))
        {
            self.toast = None;
        }

        egui::Panel::bottom("status").show(ui, |ui| {
            if let Some(e) = &self.error {
                ui.colored_label(Color32::from_rgb(235, 90, 70), e);
            } else if let Some((t, _)) = &self.toast {
                ui.colored_label(ACCENT, t);
            } else {
                ui.label(RichText::new("RuAuth").weak().small());
            }
        });

        if matches!(self.screen, Screen::Main) {
            egui::Panel::top("top").show(ui, |ui| {
                ui.add_space(4.0);
                self.ui_top_bar(ui);
                ui.add_space(2.0);
            });
        }

        egui::CentralPanel::default().show(ui, |ui| match self.screen {
            Screen::Setup { .. } => self.ui_setup(ui),
            Screen::Locked { .. } => self.ui_locked(ui),
            Screen::Main => self.ui_accounts(ui),
        });

        if matches!(self.screen, Screen::Main) {
            if self.error.is_some() && ctx.input(|i| i.pointer.any_click()) {
                self.error = None;
            }
            self.ui_editor(ctx);
            self.ui_confirm_delete(ctx);
            self.ui_pin_change(ctx);
        }

        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

// ---------------------------------------------------------------- Helfer

/// "123456" → "123 456", "12345678" → "1234 5678"
fn group(code: &str) -> String {
    let mid = code.len() / 2;
    format!("{} {}", &code[..mid], &code[mid..])
}

fn accent_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(Color32::BLACK).strong()).fill(ACCENT)
}

fn centered(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.12).max(8.0));
        ui.set_max_width(280.0);
        add(ui);
    });
}

fn logo(ui: &mut egui::Ui, tex: &Option<egui::TextureHandle>) {
    if let Some(t) = tex {
        ui.add(egui::Image::new(t).fit_to_exact_size(egui::vec2(72.0, 72.0)));
        ui.add_space(6.0);
    }
}

fn load_logo(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let img = image::load_from_memory(include_bytes!("../assets/icon.png")).ok()?;
    let img = img
        .resize(144, 144, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let ci = egui::ColorImage::from_rgba_unmultiplied(size, &img);
    Some(ctx.load_texture("logo", ci, Default::default()))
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
