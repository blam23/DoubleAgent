//! Drives the real desktop app in a test, without a window and without the user's mouse,
//! keyboard, clipboard or desktop.
//!
//! `Gui` runs `DoubleAgentApp` as it ships: the same pages, monitor thread, database and
//! config file, on a temp folder of its own. Clicks and keys are egui events handed straight to
//! the app (egui_kittest), so nothing goes through the operating system, and tests can run while
//! someone uses the machine. A click goes to a position and is hit-tested like a real one: a
//! control that is covered or disabled doesn't react. Everything the app does outside its window
//! goes to `FakeDesktop`.
//!
//! Controls are found by the name a screen reader reads out. One without a name fails the test.
//!
//! Not covered, as they need a real window: the tray icon itself, Mica, focus and native dialogs.
//!
//! With `DOUBLEAGENT_GUI_SHOTS=<folder>` set, `shot` saves pictures there, and so does a failing
//! test. Rendering needs a graphics adapter; nothing else here does.

use super::desktop::Desktop;
use super::{install_look, DoubleAgentApp, Launch, MlDownloadTier, MlStates, TrayEvent};
use anyhow::Result;
use doubleagent::config::Config;
use doubleagent::ml::ModelState;
use doubleagent::watch::WatchCommand;
use eframe::egui::{self, accessibility::is_input, Key, Modifiers, OutputCommand, Role, ViewportCommand, ViewportId};
use egui_kittest::kittest::NodeT;
use egui_kittest::{Harness, Node};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Long enough for a debug build on a busy CI machine; a passing test never waits it out.
const PATIENCE: Duration = Duration::from_secs(90);

/// The size the app's window opens with, and the smallest it can be made.
pub const NORMAL: [f32; 2] = [1120.0, 740.0];
pub const SMALLEST: [f32; 2] = [820.0, 560.0];

/// Records what the app asks of the desktop, and answers its dialogs.
#[derive(Default)]
pub struct FakeDesktop {
    calls: Mutex<Vec<String>>,
    /// The file the next dialog returns; `None` cancels it.
    pub dialog: Mutex<Option<PathBuf>>,
    /// A desktop without a tray.
    pub no_tray: AtomicBool,
    /// The error a model download ends with, if any.
    pub download_error: Mutex<Option<String>>,
}

impl FakeDesktop {
    fn record(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Desktop for FakeDesktop {
    fn show_file(&self, path: &Path) -> Result<()> {
        self.record(format!("show {}", path.display()));
        Ok(())
    }

    fn open_folder(&self, dir: &Path) -> Result<()> {
        self.record(format!("open {}", dir.display()));
        Ok(())
    }

    fn pick_config(&self) -> Option<PathBuf> {
        self.dialog.lock().unwrap().take()
    }

    fn save_config_as(&self) -> Option<PathBuf> {
        self.dialog.lock().unwrap().take()
    }

    fn notify(&self, message: &str) -> Result<()> {
        self.record(format!("notify {message}"));
        Ok(())
    }

    fn set_run_on_startup(&self, enabled: bool) -> Result<()> {
        self.record(format!("run on startup {enabled}"));
        Ok(())
    }

    fn shows_tray_icons(&self) -> bool {
        !self.no_tray.load(Ordering::Relaxed)
    }

    // Not what is installed on this machine, so a test sees the same page everywhere.
    fn quick_ml_states(&self) -> MlStates {
        (ModelState::Missing, ModelState::Missing, ModelState::Missing)
    }

    fn ml_states(&self) -> MlStates {
        self.quick_ml_states()
    }

    fn download_models(&self, _: MlDownloadTier) -> Result<String> {
        self.record("download models".into());
        match self.download_error.lock().unwrap().clone() {
            Some(error) => anyhow::bail!(error),
            None => Ok("Models ready".into()),
        }
    }
}

pub struct Gui {
    app: Harness<'static, DoubleAgentApp>,
    pub desktop: Arc<FakeDesktop>,
    tray: Sender<TrayEvent>,
    /// What the app told its window and the clipboard, since the last `take_*`.
    window: Vec<ViewportCommand>,
    copied: Vec<String>,
    tmp: tempfile::TempDir,
}

impl Gui {
    /// Open the app on a folder holding `files` and wait for the first scan.
    pub fn open(files: &[(&str, &str)]) -> Gui {
        Gui::open_with(files, NORMAL, |_| {})
    }

    pub fn open_with(files: &[(&str, &str)], size: [f32; 2], configure: impl FnOnce(&mut Config)) -> Gui {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-gui-").tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        for (name, text) in files {
            write(&root.join(name), text);
        }
        let mut cfg = Config::default();
        cfg.scan.roots = vec![root];
        cfg.watch.debounce_ms = 200;
        // Only live events and the app's own commands start work.
        cfg.watch.reconcile_minutes = 60;
        cfg.provenance.use_git = false;
        // A model the user downloaded must not change results, nor a test raise notifications:
        // the monitor sends those itself.
        cfg.ml.enabled = false;
        cfg.policy.notify = false;
        cfg.policy.quarantine_dir = Some(tmp.path().join("quarantine"));
        configure(&mut cfg);
        let config_path = tmp.path().join("config.toml");
        write(&config_path, &cfg.to_toml().unwrap());

        let (cfg, config_path) = Config::load(Some(&config_path)).unwrap();
        let theme = cfg.gui.theme;
        let launch = Launch::new(cfg, config_path, false, tmp.path().join("state.db"), Vec::new()).unwrap();
        let desktop = Arc::new(FakeDesktop::default());
        let (tray, tray_events) = mpsc::channel();
        let for_app: Arc<dyn Desktop> = desktop.clone();
        let app = Harness::builder()
            .with_size(size)
            .with_pixels_per_point(if shots().is_some() { 2.0 } else { 1.0 })
            // Fonts differ between machines.
            .allow_missing_glyphs()
            .build_eframe(move |cc| {
                install_look(&cc.egui_ctx, theme);
                let mut app = DoubleAgentApp::new(launch, for_app, tray_events, "Starting monitor…".into());
                app.has_tray = true;
                app
            });
        let mut gui = Gui {
            app,
            desktop,
            tray,
            window: Vec::new(),
            copied: Vec::new(),
            tmp,
        };
        gui.wait_for_scan();
        gui
    }

    /// The app's temp folder: `root/` is watched; beside it are the config and the quarantine.
    pub fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    /// Create or change a file in the watched folder.
    pub fn write(&self, name: &str, text: &str) {
        write(&self.path("root").join(name), text);
    }

    pub fn saved_config(&self) -> Config {
        Config::load(Some(&self.path("config.toml"))).unwrap().0
    }

    pub fn app(&self) -> &DoubleAgentApp {
        self.app.state()
    }

    pub fn dark(&self) -> bool {
        self.app.ctx.theme() == egui::Theme::Dark
    }

    /// Run frames until the app stops asking for the next one at once.
    pub fn settle(&mut self) {
        for _ in 0..20 {
            self.app.step();
            let out = self.app.output();
            self.copied
                .extend(out.platform_output.commands.iter().filter_map(|command| match command {
                    OutputCommand::CopyText(text) => Some(text.clone()),
                    _ => None,
                }));
            let root = &out.viewport_output[&ViewportId::ROOT];
            self.window.extend(root.commands.iter().cloned());
            if root.repaint_delay > Duration::ZERO {
                break;
            }
        }
    }

    /// Run the app until `done`, for work on other threads.
    #[track_caller]
    pub fn wait_until(&mut self, what: &str, mut done: impl FnMut(&Gui) -> bool) {
        let start = Instant::now();
        loop {
            self.settle();
            if done(self) {
                return;
            }
            assert!(
                start.elapsed() < PATIENCE,
                "timed out waiting until {what}; status: {:?}\non screen: {:#?}",
                self.app().status,
                self.texts()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[track_caller]
    pub fn wait_for_scan(&mut self) {
        self.wait_until("the scan ends", |g| !g.app().scanning);
    }

    /// Run the app for a while, to see that something does not happen.
    pub fn run_for(&mut self, time: Duration) {
        let start = Instant::now();
        while start.elapsed() < time {
            self.settle();
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    // ---- Looking

    /// Every text and control name on the page, scrolled out of view or not.
    pub fn texts(&self) -> Vec<String> {
        let of = |n: Node| {
            let n = n.accesskit_node();
            [n.label(), n.value()]
        };
        self.app.root().children_recursive().flat_map(of).flatten().collect()
    }

    pub fn shows(&self, text: &str) -> bool {
        self.texts().iter().any(|t| t.contains(text))
    }

    #[track_caller]
    pub fn assert_shows(&self, text: &str) {
        assert!(self.shows(text), "{text:?} isn't shown; on screen: {:#?}", self.texts());
    }

    /// The box of the one text or control that contains `text`.
    #[track_caller]
    pub fn rect_of(&self, text: &str) -> egui::Rect {
        let has = |t: Option<String>| t.is_some_and(|t| t.contains(text));
        let hits: Vec<_> = self
            .app
            .root()
            .children_recursive()
            .filter(|n| has(n.accesskit_node().label()) || has(n.accesskit_node().value()))
            .map(|n| n.rect())
            .collect();
        assert_eq!(hits.len(), 1, "texts with {text:?}");
        hits[0]
    }

    fn controls(&self) -> impl Iterator<Item = Node<'_>> {
        self.app.root().children_recursive().filter(|n| {
            let n = n.accesskit_node();
            is_input(n.role()) && !n.is_hidden()
        })
    }

    /// Names and boxes of all controls.
    pub fn control_rects(&self) -> Vec<(String, egui::Rect)> {
        self.controls()
            .map(|n| (n.accesskit_node().label().unwrap_or_default(), n.rect()))
            .collect()
    }

    /// The one control called `name`; a name ending in `...` matches what starts with the rest.
    #[track_caller]
    fn control(&self, name: &str) -> Node<'_> {
        let matches = |label: String| match name.strip_suffix("...") {
            Some(start) => label.starts_with(start),
            None => label == name,
        };
        let mut hits: Vec<Node> = self
            .controls()
            .filter(|n| n.accesskit_node().label().is_some_and(matches))
            .collect();
        let names = || self.control_rects().into_iter().map(|(n, _)| n).collect::<Vec<_>>();
        assert_eq!(hits.len(), 1, "controls called {name:?}; there are: {:#?}", names());
        hits.remove(0)
    }

    pub fn has(&self, name: &str) -> bool {
        self.control_rects().iter().any(|(n, _)| n == name)
    }

    #[track_caller]
    pub fn enabled(&self, name: &str) -> bool {
        !self.control(name).accesskit_node().is_disabled()
    }

    /// Whether a toggle is on, or a page or list entry is selected.
    #[track_caller]
    pub fn is_on(&self, name: &str) -> bool {
        self.control(name).accesskit_node().toggled() == Some(egui::accesskit::Toggled::True)
    }

    /// The text in a field or the choice of a dropdown.
    #[track_caller]
    pub fn value(&self, name: &str) -> String {
        self.control(name).value().unwrap_or_default()
    }

    // ---- Acting

    /// Scroll to a control and click the middle of it.
    #[track_caller]
    pub fn click(&mut self, name: &str) {
        assert!(self.enabled(name), "{name:?} is disabled");
        self.click_anyway(name);
    }

    /// Click where a control is, even if it is disabled.
    #[track_caller]
    pub fn click_anyway(&mut self, name: &str) {
        self.control(name).scroll_to_me();
        self.settle();
        self.control(name).click();
        self.settle();
        // Off the control again, so no tooltip covers what comes next.
        self.app.remove_cursor();
        self.settle();
        self.app.check_accessibility();
    }

    /// Pick `option` in the dropdown called `name`.
    #[track_caller]
    pub fn choose(&mut self, name: &str, option: &str) {
        assert_eq!(self.control(name).accesskit_node().role(), Role::ComboBox, "{name}");
        self.click(name);
        self.click(option);
    }

    pub fn press(&mut self, key: Key) {
        self.app.key_press(key);
        self.settle();
    }

    /// Replace what is in the field called `name`, a number included.
    #[track_caller]
    pub fn enter(&mut self, name: &str, text: &str) {
        self.click(name);
        self.app.key_press_modifiers(Modifiers::COMMAND, Key::A);
        self.settle();
        self.app.event(egui::Event::Text(text.to_owned()));
        self.settle();
        if self.control(name).accesskit_node().role() != Role::MultilineTextInput {
            self.press(Key::Enter);
        }
    }

    /// Click the window's own close button.
    pub fn close_window(&mut self) {
        let input = self.app.input_mut();
        let root = input.viewports.get_mut(&ViewportId::ROOT).unwrap();
        root.events.push(egui::ViewportEvent::Close);
        self.settle();
    }

    /// What the tray icon reports when it, or an item of its menu, is clicked.
    pub fn tray(&mut self, event: TrayEvent) {
        self.tray.send(event).unwrap();
        self.settle();
    }

    pub fn take_window_commands(&mut self) -> Vec<ViewportCommand> {
        std::mem::take(&mut self.window)
    }

    /// What was copied. The real clipboard isn't touched.
    pub fn take_copied(&mut self) -> Vec<String> {
        std::mem::take(&mut self.copied)
    }

    /// Save a picture of the app, if `DOUBLEAGENT_GUI_SHOTS` names a folder for them.
    pub fn shot(&mut self, name: &str) {
        let Some(dir) = shots() else { return };
        let image = self.app.render().expect("rendering the app");
        std::fs::create_dir_all(&dir).unwrap();
        let file = std::fs::File::create(dir.join(format!("{name}.png"))).unwrap();
        let mut png = png::Encoder::new(std::io::BufWriter::new(file), image.width(), image.height());
        png.set_color(png::ColorType::Rgba);
        png.set_depth(png::BitDepth::Eight);
        png.write_header().unwrap().write_image_data(image.as_raw()).unwrap();
    }
}

impl Drop for Gui {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let test = std::thread::current().name().unwrap_or("test").replace("::", "-");
            // A second panic here would end the whole test run.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.shot(&format!("failed-{test}"))));
        }
        // Let the monitor close its database before the temp folder goes.
        let monitor = &self.app.state().monitor;
        let _ = monitor.commands.send(WatchCommand::Quit);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if let Err(mpsc::RecvTimeoutError::Disconnected) = monitor.messages.recv_timeout(Duration::from_millis(100)) {
                break;
            }
        }
    }
}

fn shots() -> Option<PathBuf> {
    std::env::var_os("DOUBLEAGENT_GUI_SHOTS")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}
