//! Gemeinsam genutzte Hilfen: Statusmeldungen, Zwischenablage, Farben.

use eframe::egui::{self, Color32, RichText};
use std::time::{Duration, Instant};

pub const ACCENT: Color32 = Color32::from_rgb(255, 140, 40);
pub const RED: Color32 = Color32::from_rgb(235, 90, 70);
pub const GREEN: Color32 = Color32::from_rgb(110, 200, 120);
const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);

pub struct Shared {
    pub toast: Option<(String, Instant, bool)>,
    clipboard: Option<arboard::Clipboard>,
    copied: Option<(String, Instant)>,
}

impl Shared {
    pub fn new() -> Self {
        Shared {
            toast: None,
            clipboard: arboard::Clipboard::new().ok(),
            copied: None,
        }
    }

    pub fn notify(&mut self, m: impl Into<String>) {
        self.toast = Some((m.into(), Instant::now(), false));
    }

    pub fn notify_err(&mut self, m: impl Into<String>) {
        self.toast = Some((m.into(), Instant::now(), true));
    }

    pub fn copy(&mut self, text: &str, what: &str) {
        let ok = self
            .clipboard
            .as_mut()
            .is_some_and(|c| c.set_text(text.to_string()).is_ok());
        if ok {
            self.copied = Some((text.to_string(), Instant::now()));
            self.notify(format!("{what} kopiert (wird nach 30 s geleert)"));
        } else {
            self.notify_err("Zwischenablage nicht verfügbar");
        }
    }

    pub fn clipboard_image(&mut self) -> Result<image::DynamicImage, String> {
        let cb = self
            .clipboard
            .as_mut()
            .ok_or("Zwischenablage nicht verfügbar")?;
        let img = cb
            .get_image()
            .map_err(|_| "Kein Bild in der Zwischenablage".to_string())?;
        let buf =
            image::RgbaImage::from_raw(img.width as u32, img.height as u32, img.bytes.into_owned())
                .ok_or("Bild in der Zwischenablage ist ungültig")?;
        Ok(image::DynamicImage::ImageRgba8(buf))
    }

    /// Jeden Frame aufrufen: Toast ausblenden, Zwischenablage nach 30 s leeren.
    pub fn tick(&mut self) {
        if self
            .toast
            .as_ref()
            .is_some_and(|(_, t, err)| t.elapsed() > Duration::from_secs(if *err { 6 } else { 3 }))
        {
            self.toast = None;
        }
        let Some((text, at)) = &self.copied else {
            return;
        };
        if at.elapsed() < CLIPBOARD_CLEAR {
            return;
        }
        if let Some(cb) = self.clipboard.as_mut()
            && cb.get_text().ok().as_deref() == Some(text.as_str())
        {
            let _ = cb.set_text(String::new());
        }
        self.copied = None;
    }
}

/// "123456" → "123 456", "12345678" → "1234 5678"
pub fn group(code: &str) -> String {
    if !code.is_ascii() {
        return code.to_string();
    }
    let mid = code.len() / 2;
    format!("{} {}", &code[..mid], &code[mid..])
}

pub fn accent_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(Color32::BLACK).strong()).fill(ACCENT)
}
