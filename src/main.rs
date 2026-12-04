#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod totp;
mod vault;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "RuAuth {}\nDesktop-Authenticator für TOTP-Codes (Google Authenticator kompatibel).\n\n\
             Aufruf: ruauth [--vault <Datei>]\n\n\
             Der Tresor liegt standardmäßig unter:\n  {}\n\
             (überschreibbar mit --vault oder der Umgebungsvariable RUAUTH_VAULT)",
            env!("CARGO_PKG_VERSION"),
            vault::default_path().display()
        );
        return Ok(());
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("ruauth {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let vault_path = args
        .iter()
        .position(|a| a == "--vault")
        .and_then(|i| args.get(i + 1))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(vault::default_path);

    let icon = image::load_from_memory(include_bytes!("../assets/icon.png"))
        .ok()
        .map(|img| {
            let img = img.to_rgba8();
            let (w, h) = img.dimensions();
            egui::IconData {
                rgba: img.into_raw(),
                width: w,
                height: h,
            }
        });

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("RuAuth")
        .with_app_id("ruauth")
        .with_inner_size([380.0, 520.0])
        .with_min_inner_size([300.0, 260.0]);
    if let Some(icon) = icon {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "RuAuth",
        options,
        Box::new(move |cc| Ok(Box::new(app::RuAuthApp::new(cc, vault_path)))),
    )
}

use eframe::egui;
