//! QR-Codes aus Bildern lesen (Foto/Screenshot des Export-QR-Codes).

use image::{DynamicImage, GrayImage};

/// Alle QR-Inhalte eines Bildes. Probiert mehrere Größen, weil Handyfotos
/// oft sehr groß sind bzw. Screenshots sehr klein.
pub fn decode(img: &DynamicImage) -> Vec<String> {
    let gray = img.to_luma8();
    let mut out = scan(&gray);
    if out.is_empty() {
        for target in [1600u32, 1000, 2400] {
            let (w, h) = gray.dimensions();
            let f = target as f32 / w.max(h) as f32;
            if (f - 1.0).abs() < 0.1 {
                continue;
            }
            let small = image::imageops::resize(
                &gray,
                ((w as f32 * f) as u32).max(1),
                ((h as f32 * f) as u32).max(1),
                image::imageops::FilterType::Triangle,
            );
            out = scan(&small);
            if !out.is_empty() {
                break;
            }
        }
    }
    if out.is_empty() {
        // Invertiert (heller Code auf dunklem Grund, z. B. Dark Mode)
        let mut inv = gray.clone();
        image::imageops::invert(&mut inv);
        out = scan(&inv);
    }
    out
}

fn scan(gray: &GrayImage) -> Vec<String> {
    let (w, h) = gray.dimensions();
    let mut prep = rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
        gray.get_pixel(x as u32, y as u32)[0]
    });
    let mut out = vec![];
    for grid in prep.detect_grids() {
        if let Ok((_, content)) = grid.decode()
            && !out.contains(&content)
        {
            out.push(content);
        }
    }
    out
}

pub fn decode_file(path: &std::path::Path) -> Result<Vec<String>, String> {
    let img = image::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(decode(&img))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_generated_qr() {
        let text = "otpauth://totp/Test:me?secret=JBSWY3DPEHPK3PXP&issuer=Test";
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let w = code.width();
        let (quiet, scale) = (4, 8);
        let size = ((w + 2 * quiet) * scale) as u32;
        let colors = code.to_colors();
        let img = GrayImage::from_fn(size, size, |x, y| {
            let (mx, my) = (x as usize / scale, y as usize / scale);
            let dark = mx >= quiet
                && my >= quiet
                && mx < w + quiet
                && my < w + quiet
                && colors[(my - quiet) * w + (mx - quiet)] == qrcode::Color::Dark;
            image::Luma([if dark { 0 } else { 255 }])
        });
        assert_eq!(
            decode(&DynamicImage::ImageLuma8(img)),
            vec![text.to_string()]
        );
    }

    /// Großes, unscharfes „Foto“ eines Export-QR-Codes inkl. Auswertung.
    #[test]
    fn decode_blurry_export_photo() {
        let uri = "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZSABKAEwAhABGAEgACjr4JKK%2Bf%2F%2F%2F%2F8B";
        let code = qrcode::QrCode::new(uri.as_bytes()).unwrap();
        let w = code.width();
        let colors = code.to_colors();
        let scale = 25usize;
        let (ox, oy) = (900usize, 1300usize);
        let img = GrayImage::from_fn(3000, 4000, |x, y| {
            let (x, y) = (x as usize, y as usize);
            let inside = x >= ox && y >= oy && x < ox + w * scale && y < oy + w * scale;
            let dark =
                inside && colors[(y - oy) / scale * w + (x - ox) / scale] == qrcode::Color::Dark;
            image::Luma([if dark { 40 } else { 215 }])
        });
        let img = image::imageops::blur(&img, 3.0);
        let found = decode(&DynamicImage::ImageLuma8(img));
        assert_eq!(found, vec![uri.to_string()]);
        let (accs, errs, _) = crate::account::parse_any(&found[0]);
        assert!(errs.is_empty());
        assert_eq!(accs[0].issuer, "Example");
    }
}
