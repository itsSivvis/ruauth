#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod account;
mod accounts_ui;
mod app;
mod gafile;
mod qrscan;
mod shared;
mod system;
mod totp;
mod vault;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "RuAuth {}\n\
             Grafische Oberfläche für google-authenticator (pam_google_authenticator).\n\n\
             Aufruf: ruauth [DATEI]\n\n\
             DATEI  Secret-Datei des PAM-Moduls (Standard: {})",
            env!("CARGO_PKG_VERSION"),
            gafile::default_path().display()
        );
        return Ok(());
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("ruauth {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let path = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(gafile::default_path);

    let icon = image::load_from_memory(include_bytes!("../assets/icon.png"))
        .ok()
        .map(|img| {
            let img = img.to_rgba8();
            let (width, height) = img.dimensions();
            egui::IconData {
                rgba: img.into_raw(),
                width,
                height,
            }
        });
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("RuAuth")
        .with_app_id("ruauth")
        .with_inner_size([500.0, 680.0])
        .with_min_inner_size([420.0, 420.0]);
    if let Some(icon) = icon {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }
    eframe::run_native(
        "RuAuth",
        eframe::NativeOptions {
            viewport,
            ..Default::default()
        },
        Box::new(move |cc| Ok(Box::new(app::RuAuthApp::new(cc, path)))),
    )
}
