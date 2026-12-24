//! What the app does outside its own window: file dialogs, the file manager, notifications,
//! the startup shortcut and model downloads. Behind a trait, so a test that drives the app
//! never touches the user's desktop (`testing.rs` has the stand-in).

use super::{MlDownloadTier, MlStates};
use anyhow::{Context as _, Result};
use std::path::{Path, PathBuf};

pub trait Desktop: Send + Sync {
    /// Show `path` in the file manager.
    fn show_file(&self, path: &Path) -> Result<()>;
    /// Open the folder `dir`, creating it first if needed.
    fn open_folder(&self, dir: &Path) -> Result<()>;
    /// Ask for a config file to import; `None` when cancelled.
    fn pick_config(&self) -> Option<PathBuf>;
    /// Ask where to export the config to; `None` when cancelled.
    fn save_config_as(&self) -> Option<PathBuf>;
    fn notify(&self, message: &str) -> Result<()>;
    fn set_run_on_startup(&self, enabled: bool) -> Result<()>;
    /// Whether tray icons are shown at all. Some Linux desktops have no tray, and a window
    /// hidden there could not be brought back.
    fn shows_tray_icons(&self) -> bool;
    /// Install states without hashing the 346 MB Tier 2 model on the UI thread: it counts as
    /// installed when its files exist, and `ml_states` replaces that with the verified state.
    fn quick_ml_states(&self) -> MlStates;
    /// Verified install states. Can take a second or more.
    fn ml_states(&self) -> MlStates;
    /// Download and verify models; returns what to tell the user.
    fn download_models(&self, tier: MlDownloadTier) -> Result<String>;
}

/// The user's desktop.
pub struct System;

impl Desktop for System {
    fn show_file(&self, path: &Path) -> Result<()> {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let line = explorer_command_line(path).with_context(|| format!("can't show {} in Explorer", path.display()))?;
            std::process::Command::new("explorer")
                .raw_arg(line)
                .spawn()
                .context("starting Explorer")?;
        }
        #[cfg(target_os = "macos")]
        std::process::Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn()
            .context("starting Finder")?;
        #[cfg(target_os = "linux")]
        std::process::Command::new("xdg-open")
            .arg(path.parent().unwrap_or(path))
            .spawn()
            .context("opening file location")?;
        Ok(())
    }

    fn open_folder(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        #[cfg(windows)]
        std::process::Command::new("explorer")
            .arg(dir)
            .spawn()
            .context("starting Explorer")?;
        #[cfg(target_os = "macos")]
        std::process::Command::new("open").arg(dir).spawn().context("starting Finder")?;
        #[cfg(target_os = "linux")]
        std::process::Command::new("xdg-open").arg(dir).spawn().context("opening folder")?;
        Ok(())
    }

    fn pick_config(&self) -> Option<PathBuf> {
        rfd::FileDialog::new().add_filter("DoubleAgent config", &["toml"]).pick_file()
    }

    fn save_config_as(&self) -> Option<PathBuf> {
        rfd::FileDialog::new()
            .add_filter("DoubleAgent config", &["toml"])
            .set_file_name("doubleagent-config.toml")
            .save_file()
    }

    fn notify(&self, message: &str) -> Result<()> {
        doubleagent::policy::notify(message)
    }

    fn set_run_on_startup(&self, enabled: bool) -> Result<()> {
        doubleagent::startup::set_enabled(enabled, &std::env::current_exe()?)
    }

    fn shows_tray_icons(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            const WATCHER: &str = "org.kde.StatusNotifierWatcher";
            let ask = || -> zbus::Result<bool> {
                let bus = zbus::blocking::Connection::session()?;
                zbus::blocking::Proxy::new(&bus, WATCHER, "/StatusNotifierWatcher", WATCHER)?.get_property("IsStatusNotifierHostRegistered")
            };
            ask().unwrap_or(false)
        }
        #[cfg(not(target_os = "linux"))]
        true
    }

    fn quick_ml_states(&self) -> MlStates {
        use doubleagent::ml::ModelState;
        let tier2 = if doubleagent::ml::resolve_default_tier2_paths().is_some() {
            ModelState::UpToDate
        } else {
            ModelState::Missing
        };
        (doubleagent::ml::tier1a_state(), doubleagent::ml::tier1b_state(), tier2)
    }

    fn ml_states(&self) -> MlStates {
        (
            doubleagent::ml::tier1a_state(),
            doubleagent::ml::tier1b_state(),
            doubleagent::ml::tier2_state(),
        )
    }

    fn download_models(&self, tier: MlDownloadTier) -> Result<String> {
        match tier {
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
        }
    }
}

/// Explorer's command line for showing `path`: select it, or else open its folder. Each is one
/// quoted argument: Explorer splits its command line at commas, and Rust only quotes arguments
/// with spaces. A path that can't sit inside quotes gets neither: a file name on a WSL share
/// can hold `"`, and a quote would end the argument early and let the rest of the name add
/// arguments of its own (Explorer opens any path it is given).
#[cfg_attr(not(windows), allow(dead_code))]
fn explorer_command_line(path: &Path) -> Option<String> {
    fn quotable(p: &Path) -> Option<&str> {
        p.to_str().filter(|t| !t.is_empty() && !t.contains(['"', '\r', '\n']))
    }
    match quotable(path) {
        Some(p) => Some(format!("/select,\"{p}\"")),
        None => path.parent().and_then(quotable).map(|d| format!("\"{d}\"")),
    }
}

// Windows path rules (elsewhere `\` isn't a separator), and only Windows uses Explorer.
#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn explorer_gets_one_quoted_argument_or_nothing_it_could_misread() {
        assert_eq!(
            explorer_command_line(Path::new(r"C:\code\a,b\AGENTS.md")).as_deref(),
            Some(r#"/select,"C:\code\a,b\AGENTS.md""#)
        );
        // A quote in the file's name (a WSL share, an archive entry): its folder instead.
        assert_eq!(
            explorer_command_line(Path::new(r#"C:\code\AGENTS".md"#)).as_deref(),
            Some(r#""C:\code""#)
        );
        // A quote in the folder's name too: nothing.
        assert_eq!(explorer_command_line(Path::new(r#"C:\x" C:\evil.exe "\AGENTS.md"#)), None);
        // A line break would end the command line's argument too.
        assert_eq!(explorer_command_line(Path::new("C:\\code\\a\nb\\AGENTS.md")), None);
    }
}
