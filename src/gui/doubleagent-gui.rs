#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod desktop;
mod icon;
mod listing;
mod options;
mod selftest;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
mod theme;
mod views;
mod whitelist;
mod widgets;

use anyhow::{Context as _, Result};
use clap::Parser;
use desktop::Desktop;
use doubleagent::config::{Config, GuiTheme};
use doubleagent::engine::{Engine, RunOptions, ScanProgress};
use doubleagent::ml::MlEngine;
use doubleagent::model::{Report, Severity};
use doubleagent::scanner::Matcher;
use doubleagent::store::Store;
use doubleagent::watch::{self, WatchCommand};
use eframe::egui;
use icon::Status;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Parser)]
#[command(name = "doubleagent-gui", version, about = "DoubleAgent desktop monitor")]
struct Args {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    db: Option<PathBuf>,
    /// Start, save a picture of the window after the first scan, and quit.
    #[arg(long, value_name = "PNG", hide = true)]
    self_test: Option<PathBuf>,
    paths: Vec<PathBuf>,
}

enum AppMessage {
    Progress(ScanProgress),
    /// `alerts` counts reports that raised an OS notification in this pass.
    Update {
        reports: Vec<Report>,
        label: String,
        alerts: usize,
        notify_errors: Vec<String>,
    },
    Error(String),
}

/// What the tray and its menu report back to the window.
enum TrayEvent {
    Open,
    Menu(MenuId),
}

/// A running monitor thread and the channels to talk to it.
struct Monitor {
    messages: Receiver<AppMessage>,
    commands: Sender<WatchCommand>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Verdicts,
    Whitelist,
    Quarantine,
    Options,
}

/// IDs of the tray menu's items.
const MENU_SHOW: &str = "show";
const MENU_SCAN: &str = "scan";
const MENU_PAUSE: &str = "pause";
const MENU_QUIT: &str = "quit";

struct TrayHandle {
    icon: TrayIcon,
    pause_item: MenuItem,
    shown: Option<Status>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MlDownloadTier {
    Tier1a,
    Tier1b,
    Tier2,
    All,
}

/// Install state of (Tier 1A, Tier 1B ONNX, Tier 2 ONNX).
pub(crate) type MlStates = (
    doubleagent::ml::ModelState,
    doubleagent::ml::ModelState,
    doubleagent::ml::ModelState,
);

fn spawn_ml_states_check(desktop: &Arc<dyn Desktop>) -> Receiver<MlStates> {
    let (tx, rx) = mpsc::channel();
    let desktop = Arc::clone(desktop);
    thread::spawn(move || {
        let _ = tx.send(desktop.ml_states());
    });
    rx
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DetailTab {
    Overview,
    File,
}

pub(crate) struct FilePreview {
    pub path: PathBuf,
    pub sha256: String,
    pub lines: Vec<String>,
    pub ml_heat: Vec<u32>,
    pub truncated: bool,
    pub error: Option<String>,
}

struct DoubleAgentApp {
    reports: Vec<Report>,
    /// The verdict shown in the detail pane, by path so it survives re-sorting and updates.
    selected: Option<PathBuf>,
    verdict_view: listing::ListView,
    quarantine_view: listing::ListView,
    /// List only files that need review after an update.
    review_only: bool,
    tab: Tab,
    status: String,
    /// True while an initial or on-demand scan pass is in flight.
    scanning: bool,
    /// Latest live scan progress (phase, done/total, current filename).
    scan_progress: Option<ScanProgress>,
    /// A full scan is running (it walked the folders). Changes rated in between its parts
    /// update the results without ending it.
    full_scan: bool,
    paused: bool,
    /// False once the monitor thread has failed.
    monitor_alive: bool,
    unread: bool,
    visible: bool,
    /// Started hidden off-screen: centre the window the first time it is shown.
    offscreen: bool,
    allow_exit: bool,
    monitor: Monitor,
    tray: Option<TrayHandle>,
    /// There is a tray icon, so closing the window only hides it.
    has_tray: bool,
    desktop: Arc<dyn Desktop>,
    tray_events: Receiver<TrayEvent>,
    config_path: PathBuf,
    /// `config_path` is the per-user default, so `rules.d` beside it counts.
    default_config: bool,
    db_path: PathBuf,
    cli_paths: Vec<PathBuf>,
    cfg: Config,
    draft: options::Draft,
    options_note: Option<(bool, String)>,
    whitelist: whitelist::Whitelist,
    quarantine: Vec<doubleagent::store::QuarantineRow>,
    /// Quarantine entry awaiting confirmation, and of what.
    confirm: Option<(doubleagent::store::QuarantineRow, views::Pending)>,
    quarantine_note: Option<(bool, String)>,
    /// Theme preference currently applied (the Settings page previews before saving).
    applied_theme: GuiTheme,
    /// Mica (Windows 11) or vibrancy (macOS) is behind the window, so it is painted translucent.
    backdrop: bool,
    /// In-flight background ML model download/update result channel.
    ml_download: Option<Receiver<Result<String, String>>>,
    /// Cached install/up-to-date state for (Tier 1A, Tier 1B ONNX, Tier 2 ONNX) so we don't hash on every frame.
    ml_states: MlStates,
    /// In-flight background re-check of `ml_states` (hashing the models can take a second or more).
    ml_states_rx: Option<Receiver<MlStates>>,
    /// Active tab in the verdict detail pane (Overview vs full File view).
    detail_tab: DetailTab,
    /// Filter File view to only lines with rule hits or ML heat >= 20.
    file_only_flagged: bool,
    /// Cached full-file text and per-line ML heat for the selected verdict.
    file_preview: Option<FilePreview>,
    /// A preview being built off the UI thread: (path, sha256, result).
    preview_pending: Option<(PathBuf, String, Receiver<FilePreview>)>,
    /// ML engine for file previews, loaded once on a worker thread; cleared when settings
    /// or models change.
    preview_ml: Arc<Mutex<Option<Arc<MlEngine>>>>,
}

/// Everything the app starts from, with its monitor already running.
struct Launch {
    cfg: Config,
    config_path: PathBuf,
    default_config: bool,
    db_path: PathBuf,
    cli_paths: Vec<PathBuf>,
    reports: Vec<Report>,
    monitor: Monitor,
}

impl Launch {
    fn new(cfg: Config, config_path: PathBuf, default_config: bool, db_path: PathBuf, cli_paths: Vec<PathBuf>) -> Result<Self> {
        let reports = Store::open(&db_path)?.latest_reports(Severity::Info)?;
        let monitor = spawn_monitor(&cfg, &db_path, roots(&cli_paths, &cfg)?)?;
        Ok(Self {
            cfg,
            config_path,
            default_config,
            db_path,
            cli_paths,
            reports,
            monitor,
        })
    }
}

/// Fonts, icons and both themes.
fn install_look(ctx: &egui::Context, theme: GuiTheme) {
    let icons = theme::install(ctx, theme);
    widgets::set_fluent_icons(ctx, icons);
}

impl DoubleAgentApp {
    /// The app without a tray icon or a backdrop, which need a real window.
    fn new(launch: Launch, desktop: Arc<dyn Desktop>, tray_events: Receiver<TrayEvent>, status: String) -> Self {
        let show_on_start = launch.cfg.gui.show_ui_on_startup;
        let mut app = Self {
            reports: launch.reports,
            selected: None,
            verdict_view: listing::ListView::default(),
            quarantine_view: listing::ListView::default(),
            review_only: false,
            tab: Tab::Verdicts,
            status,
            scanning: true,
            scan_progress: None,
            full_scan: false,
            paused: false,
            monitor_alive: true,
            unread: false,
            visible: show_on_start,
            offscreen: !show_on_start,
            allow_exit: false,
            monitor: launch.monitor,
            tray: None,
            has_tray: false,
            tray_events,
            config_path: launch.config_path,
            default_config: launch.default_config,
            db_path: launch.db_path,
            cli_paths: launch.cli_paths,
            draft: options::Draft::new(&launch.cfg),
            applied_theme: launch.cfg.gui.theme,
            cfg: launch.cfg,
            options_note: None,
            whitelist: whitelist::Whitelist::default(),
            quarantine: Vec::new(),
            confirm: None,
            quarantine_note: None,
            backdrop: false,
            ml_download: None,
            ml_states: desktop.quick_ml_states(),
            ml_states_rx: Some(spawn_ml_states_check(&desktop)),
            desktop,
            detail_tab: DetailTab::Overview,
            file_only_flagged: false,
            file_preview: None,
            preview_pending: None,
            preview_ml: Arc::new(Mutex::new(None)),
        };
        app.refresh_quarantine();
        app.refresh_whitelist();
        app
    }

    fn status(&self) -> Status {
        if !self.monitor_alive || self.paused {
            Status::Stopped
        } else if self.unread {
            Status::Unread
        } else {
            Status::Running
        }
    }

    fn handle_events(&mut self, ctx: &egui::Context) {
        while let Ok(message) = self.monitor.messages.try_recv() {
            match message {
                AppMessage::Progress(progress) => {
                    self.scanning = true;
                    self.full_scan |= progress.phase == "walking";
                    self.scan_progress = Some(progress);
                }
                AppMessage::Update {
                    reports,
                    label,
                    alerts,
                    notify_errors,
                } => {
                    if !(self.full_scan && label == "change") {
                        self.scanning = false;
                        self.full_scan = false;
                        self.scan_progress = None;
                    }
                    self.reports = reports;
                    self.refresh_whitelist();
                    self.status = format!("Monitoring · {label} · {} files", self.reports.len());
                    if let Some(error) = notify_errors.first() {
                        self.status = format!("Could not show notification: {error}");
                    }
                    self.unread |= alerts > 0;
                }
                AppMessage::Error(error) => {
                    self.scanning = false;
                    self.full_scan = false;
                    self.scan_progress = None;
                    self.monitor_alive = false;
                    self.status = format!("Monitor error: {error}");
                }
            }
        }
        while let Ok(event) = self.tray_events.try_recv() {
            match event {
                TrayEvent::Open => self.show_window(ctx),
                TrayEvent::Menu(id) => self.menu_action(&id, ctx),
            }
        }
        if let Some(rx) = &self.ml_states_rx {
            match rx.try_recv() {
                Ok(states) => {
                    self.ml_states = states;
                    self.ml_states_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => ctx.request_repaint_after(std::time::Duration::from_millis(250)),
                Err(mpsc::TryRecvError::Disconnected) => self.ml_states_rx = None,
            }
        }
        if let Some(rx) = &self.ml_download {
            if let Ok(result) = rx.try_recv() {
                self.ml_download = None;
                self.ml_states_rx = Some(spawn_ml_states_check(&self.desktop));
                match result {
                    Ok(msg) => {
                        self.reset_previews();
                        self.options_note = Some((true, msg.clone()));
                        self.status = msg;
                        if let Ok(roots) = roots(&self.cli_paths, &self.cfg) {
                            if let Ok(monitor) = spawn_monitor(&self.cfg, &self.db_path, roots) {
                                let _ = std::mem::replace(&mut self.monitor, monitor).commands.send(WatchCommand::Quit);
                                self.paused = false;
                                self.scanning = true;
                                self.monitor_alive = true;
                            }
                        }
                    }
                    Err(err) => {
                        self.options_note = Some((false, err.clone()));
                        self.status = format!("ML download failed: {err}");
                    }
                }
            }
        }
        if self.visible && ctx.input(|input| input.viewport().focused == Some(true)) {
            self.unread = false;
        }
    }

    fn menu_action(&mut self, id: &MenuId, ctx: &egui::Context) {
        match id.0.as_str() {
            MENU_SHOW => self.show_window(ctx),
            MENU_SCAN => self.scan_now(),
            MENU_PAUSE => self.set_paused(!self.paused),
            MENU_QUIT => self.quit(ctx),
            _ => {}
        }
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        self.visible = true;
        if std::mem::take(&mut self.offscreen) {
            let centre = egui::ViewportCommand::center_on_screen(ctx);
            ctx.send_viewport_cmd(centre.unwrap_or(egui::ViewportCommand::OuterPosition([80.0, 80.0].into())));
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    fn quit(&mut self, ctx: &egui::Context) {
        self.allow_exit = true;
        let _ = self.monitor.commands.send(WatchCommand::Quit);
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
        if paused {
            self.scanning = false;
            self.full_scan = false;
            self.scan_progress = None;
        }
        let _ = self
            .monitor
            .commands
            .send(if paused { WatchCommand::Pause } else { WatchCommand::Resume });
        self.status = if paused {
            "Monitoring paused"
        } else {
            "Monitoring resumed · checking for changes…"
        }
        .into();
        if let Some(tray) = &self.tray {
            tray.pause_item
                .set_text(if paused { "Resume monitoring" } else { "Pause monitoring" });
        }
    }

    fn scan_now(&mut self) {
        self.paused = false;
        self.scanning = true;
        self.scan_progress = Some(ScanProgress {
            phase: "walking",
            done: 0,
            total: 0,
            current: None,
        });
        let _ = self.monitor.commands.send(WatchCommand::ScanNow);
        self.status = "Scanning configured folders…".into();
        if let Some(tray) = &self.tray {
            tray.pause_item.set_text("Pause monitoring");
        }
    }

    /// Keep the tray icon and tooltip in step with the monitor.
    fn sync_tray(&mut self) {
        let status = self.status();
        let Some(tray) = &mut self.tray else { return };
        if tray.shown == Some(status) {
            return;
        }
        if let Ok(icon) = tray_icon_for(status) {
            let _ = tray.icon.set_icon(Some(icon));
        }
        let _ = tray.icon.set_tooltip(Some(format!("DoubleAgent · {}", status.label())));
        tray.shown = Some(status);
    }

    /// Forget cached previews and the preview ML engine (settings or models changed).
    fn reset_previews(&mut self) {
        self.file_preview = None;
        self.preview_pending = None;
        *self.preview_ml.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Show the selected verdict's file, built on a worker thread: reading it and scoring
    /// every line with the ML model can take a while, and the window must stay responsive.
    pub(crate) fn ensure_file_preview(&mut self, report: &Report, ctx: &egui::Context) {
        let wanted = |p: &Path, sha: &str| p == report.path && sha == report.sha256;
        if let Some((path, sha, rx)) = &self.preview_pending {
            if wanted(path, sha) {
                if let Ok(preview) = rx.try_recv() {
                    self.file_preview = Some(preview);
                    self.preview_pending = None;
                }
                return;
            }
            self.preview_pending = None;
        }
        if self.file_preview.as_ref().is_some_and(|p| wanted(&p.path, &p.sha256)) {
            return;
        }
        let message = |text: &str| FilePreview {
            path: report.path.clone(),
            sha256: report.sha256.clone(),
            lines: Vec::new(),
            ml_heat: Vec::new(),
            truncated: false,
            error: Some(text.to_owned()),
        };
        if report.context.archive.is_some() {
            self.file_preview = Some(message(
                "This file is inside an archive; full-file preview is available for files on disk.",
            ));
            return;
        }
        self.file_preview = Some(message("Loading file…"));

        let (tx, rx) = mpsc::channel();
        self.preview_pending = Some((report.path.clone(), report.sha256.clone(), rx));
        let report = report.clone();
        let cfg = self.cfg.clone();
        let ml_cache = Arc::clone(&self.preview_ml);
        let ctx = ctx.clone();
        thread::spawn(move || {
            let _ = tx.send(build_preview(&report, &cfg, &ml_cache));
            ctx.request_repaint();
        });
    }

    pub(crate) fn start_ml_download(&mut self, tier: MlDownloadTier, ctx: egui::Context) {
        if self.ml_download.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.ml_download = Some(rx);
        self.options_note = Some((true, "Downloading & verifying ML model(s) from Hugging Face…".into()));
        let desktop = Arc::clone(&self.desktop);
        thread::spawn(move || {
            let _ = tx.send(desktop.download_models(tier).map_err(|e| format!("{e:#}")));
            ctx.request_repaint();
        });
    }

    /// Write the config, apply the startup setting and restart the monitor with it.
    fn save_options(&mut self) -> Result<()> {
        let mut cfg = self.draft.to_config();
        cfg.validate()?;
        // Not part of the draft: reset and imported settings come without them.
        cfg.load_user_rules(&self.config_path, self.default_config)?;
        if let Some(dir) = self.config_path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        doubleagent::config::write_private(&self.config_path, cfg.to_toml()?.as_bytes())
            .with_context(|| format!("writing {}", self.config_path.display()))?;
        self.desktop.set_run_on_startup(cfg.gui.run_on_startup)?;
        let roots = roots(&self.cli_paths, &cfg)?;
        let monitor = spawn_monitor(&cfg, &self.db_path, roots)?;
        let _ = std::mem::replace(&mut self.monitor, monitor).commands.send(WatchCommand::Quit);
        self.cfg = cfg;
        self.reset_previews();
        self.paused = false;
        self.scanning = true;
        self.monitor_alive = true;
        self.status = "Settings saved · monitor restarted".into();
        if let Some(tray) = &self.tray {
            tray.pause_item.set_text("Pause monitoring");
        }
        Ok(())
    }
}

impl eframe::App for DoubleAgentApp {
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        if self.backdrop {
            [0.0; 4]
        } else {
            theme::Palette::new(visuals.dark_mode, theme::AccentShades::JADE)
                .base
                .to_normalized_gamma_f32()
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.handle_events(&ctx);
        self.sync_tray();
        // winit forgets an explicit light/dark choice: every WM_SETTINGCHANGE puts the window frame,
        // and with it Mica, back to the system theme without an event. So reassert it each frame.
        // macOS vibrancy follows the window by itself, and applying it again would add another view.
        if cfg!(windows) && self.backdrop {
            self.backdrop = theme::apply_backdrop(&*frame, ctx.theme() == egui::Theme::Dark);
        }
        if ctx.input(|input| input.viewport().close_requested()) && !self.allow_exit && self.has_tray && self.desktop.shows_tray_icons() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.visible = false;
        }
        // eframe shows the window after its first painted frame whatever `with_visible` said,
        // and applies viewport commands after that, so hide it again while starting up.
        if !self.visible && ctx.cumulative_frame_nr() < 3 {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            ctx.request_repaint();
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
        self.show(ui, &ctx);
    }
}

fn tray_icon_for(status: Status) -> Result<Icon> {
    let icon = icon::tray(status)?;
    Icon::from_rgba(icon.pixels, icon.width, icon.height).context("creating tray icon")
}

fn make_tray(events: Sender<TrayEvent>, ctx: egui::Context) -> Result<TrayHandle> {
    let menu = Menu::new();
    let show = MenuItem::with_id(MENU_SHOW, "Show UI", true, None);
    let scan = MenuItem::with_id(MENU_SCAN, "Scan now", true, None);
    let pause = MenuItem::with_id(MENU_PAUSE, "Pause monitoring", true, None);
    let quit = MenuItem::with_id(MENU_QUIT, "Quit", true, None);
    menu.append_items(&[&show, &scan, &pause, &quit])?;

    // Only a completed left click opens the window; hover, move and button-down events are ignored.
    let tray_events = events.clone();
    let tray_ctx = ctx.clone();
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        let open = matches!(
            event,
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            }
        );
        if open {
            let _ = tray_events.send(TrayEvent::Open);
            tray_ctx.request_repaint();
        }
    }));
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        let _ = events.send(TrayEvent::Menu(event.id));
        ctx.request_repaint();
    })));

    let icon = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_tooltip("DoubleAgent · monitoring")
        .with_icon(tray_icon_for(Status::Running)?)
        .build()?;
    Ok(TrayHandle {
        icon,
        pause_item: pause,
        shown: Some(Status::Running),
    })
}

fn roots(paths: &[PathBuf], cfg: &Config) -> Result<Vec<PathBuf>> {
    let roots = if !paths.is_empty() {
        paths.to_vec()
    } else if !cfg.scan.roots.is_empty() {
        cfg.scan.roots.clone()
    } else {
        vec![dirs::home_dir().context("no home folder; pass a scan path")?]
    };
    Ok(roots
        .into_iter()
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                std::env::current_dir().unwrap_or_default().join(path)
            }
        })
        .collect())
}

/// Read a verdict's file for the File view and score its lines. Runs on a worker thread.
fn build_preview(report: &Report, cfg: &Config, ml_cache: &Mutex<Option<Arc<MlEngine>>>) -> FilePreview {
    const MAX_PREVIEW_BYTES: u64 = 256 * 1024;
    const MAX_PREVIEW_LINES: usize = 1500;
    let mut preview = FilePreview {
        path: report.path.clone(),
        sha256: report.sha256.clone(),
        lines: Vec::new(),
        ml_heat: Vec::new(),
        truncated: false,
        error: None,
    };
    // Read the way a scan does: bounded, and with the same rule for links, whose target may
    // be any file on this machine and is shown only when it is known to be an instruction file.
    let scan = doubleagent::config::ScanConfig {
        max_file_size: MAX_PREVIEW_BYTES,
        ..cfg.scan.clone()
    };
    let fd = match doubleagent::scanner::read_candidate(&report.path, &scan) {
        Ok(doubleagent::scanner::ReadOutcome::Read(fd)) => fd,
        Ok(doubleagent::scanner::ReadOutcome::Skip(reason)) => {
            preview.error = Some(format!("Could not read file from disk: {reason}"));
            return preview;
        }
        Err(e) => {
            preview.error = Some(format!("Could not read file from disk: {e:#}"));
            return preview;
        }
    };
    if !fd.quotable {
        preview.error =
            Some("This file is reached through a link to a file not known to be an instruction file, so its lines are not shown.".into());
        return preview;
    }
    let norm = fd.text.replace("\r\n", "\n").replace('\r', "\n");
    let all_lines: Vec<&str> = norm.split('\n').collect();
    preview.truncated = fd.truncated || all_lines.len() > MAX_PREVIEW_LINES;
    preview.lines = all_lines
        .iter()
        .take(MAX_PREVIEW_LINES)
        .map(|l| doubleagent::text::one_line(l))
        .collect();

    if let Some(ml) = &report.ml {
        let engine = {
            let mut cached = ml_cache.lock().unwrap_or_else(|e| e.into_inner());
            if cached.is_none() {
                // File previews only run Tier 1A/1B per-line heatmaps; never load Tier 2 here.
                let mut preview_cfg = cfg.ml.clone();
                preview_cfg.tier2.enabled = false;
                *cached = MlEngine::new(&preview_cfg, &cfg.policy.thresholds).ok().map(Arc::new);
            }
            cached.clone()
        };
        let mut heat = engine.map(|e| e.score_lines(&norm, MAX_PREVIEW_LINES)).unwrap_or_default();
        if heat.len() < preview.lines.len() && !ml.line_heat.is_empty() {
            heat.resize(preview.lines.len(), 0);
        }
        for row in &ml.line_heat {
            if row.line > 0 && row.line <= heat.len() {
                heat[row.line - 1] = row.score;
            }
        }
        preview.ml_heat = heat;
    }
    preview
}

fn spawn_monitor(cfg: &Config, db_path: &Path, roots: Vec<PathBuf>) -> Result<Monitor> {
    let (message_tx, messages) = mpsc::channel();
    let (commands, command_rx) = mpsc::channel();
    let cfg = cfg.clone();
    let db_path = db_path.to_path_buf();
    thread::Builder::new().name("doubleagent-monitor".into()).spawn(move || {
        let result = (|| -> Result<()> {
            let store = Store::open(&db_path)?;
            let matcher = Matcher::new(&cfg.scan)?;
            let progress_tx = message_tx.clone();
            let engine = Engine::new(
                &cfg,
                &store,
                &matcher,
                RunOptions {
                    apply_actions: true,
                    skip_unchanged: true,
                },
            )?
            .with_repo_baselines()
            .for_monitor()
            .with_progress(move |p| {
                let _ = progress_tx.send(AppMessage::Progress(p));
            });
            watch::run_controlled(&engine, &roots, command_rx, |outcome, label| {
                let reports = store.latest_reports(Severity::Info).unwrap_or_else(|_| outcome.reports.clone());
                let actions = || outcome.reports.iter().flat_map(|r| &r.actions);
                let _ = message_tx.send(AppMessage::Update {
                    reports,
                    label: label.to_owned(),
                    alerts: actions().filter(|a| *a == "notified").count() + outcome.review,
                    notify_errors: actions()
                        .filter_map(|a| a.strip_prefix("notify failed: "))
                        .map(str::to_owned)
                        .collect(),
                });
            })
        })();
        if let Err(error) = result {
            let _ = message_tx.send(AppMessage::Error(format!("{error:#}")));
        }
    })?;
    Ok(Monitor { messages, commands })
}

fn main() -> Result<()> {
    let args = Args::parse();
    let (cfg, config_path) = Config::load(args.config.as_deref())?;
    let db_path = args.db.unwrap_or_else(doubleagent::config::default_db_path);
    let desktop: Arc<dyn Desktop> = Arc::new(desktop::System);
    let launch = Launch::new(cfg, config_path, args.config.is_none(), db_path, args.paths)?;
    // Let editor integrations see this app's verdicts. If a daemon already owns the port, that is fine.
    let _ = doubleagent::service::start(launch.db_path.clone());

    // Keep the startup shortcut in line with the setting (and pointing at this executable).
    // Debug builds leave it alone so a dev build never registers itself.
    // A self-test leaves it alone too: it has a config of its own.
    if !cfg!(debug_assertions) && args.self_test.is_none() {
        let _ = desktop.set_run_on_startup(launch.cfg.gui.run_on_startup);
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("DoubleAgent")
            .with_inner_size([1120.0, 740.0])
            .with_min_inner_size([820.0, 560.0])
            .with_transparent(theme::BACKDROP_PLATFORM)
            .with_visible(launch.cfg.gui.show_ui_on_startup),
        // The OS backdrop only shows through the OpenGL surface; wgpu's is opaque on Windows.
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    let mut options = options;
    if !launch.cfg.gui.show_ui_on_startup {
        // eframe shows the window for its first frame regardless; keep that frame off-screen.
        options.viewport = options.viewport.with_position([-30000.0, -30000.0]);
    }
    if let Ok(icon) = icon::window() {
        options.viewport = options.viewport.with_icon(Arc::new(egui::IconData {
            rgba: icon.pixels,
            width: icon.width,
            height: icon.height,
        }));
    }
    let outcome = args.self_test.as_ref().map(|_| Arc::new(Mutex::new(selftest::Outcome::default())));
    let for_app = outcome.clone();
    eframe::run_native(
        "DoubleAgent",
        options,
        Box::new(move |cc| {
            install_look(&cc.egui_ctx, launch.cfg.gui.theme);
            let dark = cc.egui_ctx.theme() == egui::Theme::Dark;
            let backdrop = theme::BACKDROP_PLATFORM && theme::apply_backdrop(cc, dark);
            let (event_tx, tray_events) = mpsc::channel();
            let mut status = "Starting monitor…".to_owned();
            let tray = match make_tray(event_tx, cc.egui_ctx.clone()) {
                Ok(tray) => Some(tray),
                Err(error) => {
                    status = format!("System tray unavailable: {error:#}");
                    None
                }
            };
            let mut app = DoubleAgentApp::new(launch, desktop, tray_events, status);
            app.has_tray = tray.is_some();
            // Started hidden, but nothing could bring the window back.
            if !app.visible && !(app.has_tray && app.desktop.shows_tray_icons()) {
                app.show_window(&cc.egui_ctx);
            }
            app.tray = tray;
            app.backdrop = backdrop;
            Ok(match for_app {
                Some(outcome) => Box::new(selftest::SelfTest::new(app, outcome)),
                None => Box::new(app),
            })
        }),
    )
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    match (&outcome, &args.self_test) {
        (Some(outcome), Some(png)) => selftest::finish(outcome, png),
        _ => Ok(()),
    }
}
