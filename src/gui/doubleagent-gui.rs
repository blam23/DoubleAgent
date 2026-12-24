#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod icon;
mod listing;
mod options;
mod theme;
mod views;
mod widgets;

use anyhow::{Context as _, Result};
use clap::Parser;
use doubleagent::config::{Config, GuiTheme};
use doubleagent::engine::{Engine, RunOptions, ScanProgress};
use doubleagent::ml::MlEngine;
use doubleagent::model::{Report, Severity};
use doubleagent::scanner::Matcher;
use doubleagent::startup;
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
    Quarantine,
    Options,
}

struct TrayHandle {
    icon: TrayIcon,
    pause_item: MenuItem,
    ids: [MenuId; 4],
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

/// States without hashing the 346 MB Tier 2 model on the UI thread: it counts as installed when
/// its files exist, and `spawn_ml_states_check` replaces that with the verified state.
fn quick_ml_states() -> MlStates {
    use doubleagent::ml::ModelState;
    let tier2 = if doubleagent::ml::resolve_default_tier2_paths().is_some() {
        ModelState::UpToDate
    } else {
        ModelState::Missing
    };
    (doubleagent::ml::tier1a_state(), doubleagent::ml::tier1b_state(), tier2)
}

fn spawn_ml_states_check() -> Receiver<MlStates> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send((
            doubleagent::ml::tier1a_state(),
            doubleagent::ml::tier1b_state(),
            doubleagent::ml::tier2_state(),
        ));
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
    tray_events: Receiver<TrayEvent>,
    config_path: PathBuf,
    /// `config_path` is the per-user default, so `rules.d` beside it counts.
    default_config: bool,
    db_path: PathBuf,
    cli_paths: Vec<PathBuf>,
    cfg: Config,
    draft: options::Draft,
    options_note: Option<(bool, String)>,
    quarantine: Vec<doubleagent::store::QuarantineRow>,
    /// Entry awaiting confirmation, and whether it is also being whitelisted.
    confirm_restore: Option<(doubleagent::store::QuarantineRow, bool)>,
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

impl DoubleAgentApp {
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
                self.ml_states_rx = Some(spawn_ml_states_check());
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
        let Some(ids) = self.tray.as_ref().map(|t| t.ids.clone()) else {
            return;
        };
        if *id == ids[0] {
            self.show_window(ctx);
        } else if *id == ids[1] {
            self.scan_now();
        } else if *id == ids[2] {
            self.set_paused(!self.paused);
        } else if *id == ids[3] {
            self.quit(ctx);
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
        thread::spawn(move || {
            let res: Result<String> = (|| match tier {
                MlDownloadTier::Tier1a => {
                    let (path, model, downloaded) = doubleagent::ml::download_default_model(None, true)?;
                    Ok(format!(
                        "Tier 1A {} ({}) ready at {}",
                        if downloaded { "updated" } else { "verified" },
                        model.model_id,
                        path.display()
                    ))
                }
                MlDownloadTier::Tier1b => {
                    let (mp, _, downloaded) = doubleagent::ml::download_onnx_model(None, true)?;
                    Ok(format!(
                        "Tier 1B ONNX model {} at {}",
                        if downloaded { "updated" } else { "verified" },
                        mp.display()
                    ))
                }
                MlDownloadTier::Tier2 => {
                    let (mp, _, downloaded) = doubleagent::ml::download_tier2_model(None, true)?;
                    Ok(format!(
                        "Tier 2 ONNX model {} at {}",
                        if downloaded { "updated" } else { "verified" },
                        mp.display()
                    ))
                }
                MlDownloadTier::All => {
                    let (_, m1, _) = doubleagent::ml::download_default_model(None, true)?;
                    let (mp, _, _) = doubleagent::ml::download_onnx_model(None, true)?;
                    Ok(format!(
                        "Tier 1A ({}) and Tier 1B ONNX ({}) downloaded & verified",
                        m1.model_id,
                        mp.file_name().unwrap_or_default().to_string_lossy()
                    ))
                }
            })();
            let _ = tx.send(res.map_err(|e| format!("{e:#}")));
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
        startup::set_enabled(cfg.gui.run_on_startup, &std::env::current_exe()?)?;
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
        if ctx.input(|input| input.viewport().close_requested()) && !self.allow_exit && self.tray.is_some() {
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
    let show = MenuItem::with_id("show", "Show UI", true, None);
    let scan = MenuItem::with_id("scan", "Scan now", true, None);
    let pause = MenuItem::with_id("pause", "Pause monitoring", true, None);
    let quit = MenuItem::with_id("quit", "Quit", true, None);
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
    let ids = [show.id().clone(), scan.id().clone(), pause.id().clone(), quit.id().clone()];
    Ok(TrayHandle {
        icon,
        pause_item: pause,
        ids,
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
    let store = Store::open(&db_path)?;
    let reports = store.latest_reports(Severity::Info)?;
    // Let editor integrations see this app's verdicts. If a daemon already owns the port, that is fine.
    let _ = doubleagent::service::start(db_path.clone());
    let monitor = spawn_monitor(&cfg, &db_path, roots(&args.paths, &cfg)?)?;

    // Keep the startup shortcut in line with the setting (and pointing at this executable).
    // Debug builds leave it alone so a dev build never registers itself.
    if !cfg!(debug_assertions) {
        if let Ok(exe) = std::env::current_exe() {
            let _ = startup::set_enabled(cfg.gui.run_on_startup, &exe);
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("DoubleAgent")
            .with_inner_size([1120.0, 740.0])
            .with_min_inner_size([820.0, 560.0])
            .with_transparent(theme::BACKDROP_PLATFORM)
            .with_visible(cfg.gui.show_ui_on_startup),
        // The OS backdrop only shows through the OpenGL surface; wgpu's is opaque on Windows.
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    let mut options = options;
    if !cfg.gui.show_ui_on_startup {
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
    let show_on_start = cfg.gui.show_ui_on_startup;
    eframe::run_native(
        "DoubleAgent",
        options,
        Box::new(move |cc| {
            let theme_choice = cfg.gui.theme;
            let icons = theme::install(&cc.egui_ctx, theme_choice);
            widgets::set_fluent_icons(&cc.egui_ctx, icons);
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
            let mut app = Box::new(DoubleAgentApp {
                reports,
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
                monitor,
                tray,
                tray_events,
                config_path,
                default_config: args.config.is_none(),
                db_path,
                cli_paths: args.paths,
                draft: options::Draft::new(&cfg),
                cfg,
                options_note: None,
                quarantine: Vec::new(),
                confirm_restore: None,
                quarantine_note: None,
                applied_theme: theme_choice,
                backdrop,
                ml_download: None,
                ml_states: quick_ml_states(),
                ml_states_rx: Some(spawn_ml_states_check()),
                detail_tab: DetailTab::Overview,
                file_only_flagged: false,
                file_preview: None,
                preview_pending: None,
                preview_ml: Arc::new(Mutex::new(None)),
            });
            app.refresh_quarantine();
            Ok(app)
        }),
    )
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(())
}
