//! `--self-test <png>`: start the app as usual with its real window and tray icon, take a
//! picture of it after the first scan, and quit. CI runs it on systems where nobody has the
//! app open every day; `tests.rs` covers what the app does, without a window.

use super::DoubleAgentApp;
use anyhow::{bail, ensure, Context as _, Result};
use eframe::egui::{self, ColorImage, ScreenshotCallback, ViewportCommand};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(90);

#[derive(Default)]
pub struct Outcome {
    picture: Option<Arc<ColorImage>>,
    /// The app's last status line, and whether it has a tray icon.
    status: String,
    tray: bool,
}

pub struct SelfTest {
    app: DoubleAgentApp,
    outcome: Arc<Mutex<Outcome>>,
    started: Instant,
    asked: bool,
}

impl SelfTest {
    pub fn new(app: DoubleAgentApp, outcome: Arc<Mutex<Outcome>>) -> Self {
        Self {
            app,
            outcome,
            started: Instant::now(),
            asked: false,
        }
    }
}

impl eframe::App for SelfTest {
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        self.app.clear_color(visuals)
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        self.app.ui(ui, frame);
        let ctx = ui.ctx().clone();
        if !self.asked && !self.app.scanning && ctx.cumulative_frame_nr() > 20 {
            self.asked = true;
            let outcome = Arc::clone(&self.outcome);
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(ScreenshotCallback::new(move |picture| {
                outcome.lock().unwrap_or_else(|e| e.into_inner()).picture = Some(picture);
            })));
        }
        let done = {
            let mut outcome = self.outcome.lock().unwrap_or_else(|e| e.into_inner());
            outcome.status.clone_from(&self.app.status);
            outcome.tray = self.app.tray.is_some();
            outcome.picture.is_some()
        };
        if done || self.started.elapsed() > PATIENCE {
            self.app.quit(&ctx);
        }
        ctx.request_repaint();
    }
}

/// Judge the run once the window has closed, and save the picture.
pub fn finish(outcome: &Mutex<Outcome>, png: &Path) -> Result<()> {
    let outcome = outcome.lock().unwrap_or_else(|e| e.into_inner());
    let Some(picture) = &outcome.picture else {
        bail!("no picture of the window; status: {}", outcome.status);
    };
    let [width, height] = picture.size;
    let file = std::fs::File::create(png).with_context(|| format!("creating {}", png.display()))?;
    let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), width as u32, height as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let pixels: Vec<u8> = picture.pixels.iter().flat_map(|p| p.to_array()).collect();
    encoder.write_header()?.write_image_data(&pixels)?;
    // Text and icons alone give hundreds of shades; an empty window has one or two.
    let shades = picture.pixels.iter().collect::<HashSet<_>>().len();
    ensure!(shades > 50, "the window is blank ({shades} colours)");
    ensure!(outcome.tray, "no tray icon; status: {}", outcome.status);
    println!(
        "window {width}x{height}, {shades} colours, tray icon made; status: {}",
        outcome.status
    );
    Ok(())
}
