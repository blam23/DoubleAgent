//! The Whitelist page: files the user trusts as they are, and the rules that hide others.

use super::theme::{Icon, Palette};
use super::views::{ask, empty_state, findings_view, note_bar, page_header, severity_color, severity_label, text_input, PAGE_MARGIN};
use super::widgets::{self, badge, button, caption, card, group_header, icon_text, semibold};
use super::DoubleAgentApp;
use anyhow::{Context as _, Result};
use doubleagent::model::Report;
use doubleagent::store::{AllowRule, Store};
use doubleagent::whitelist::{self, State};
use eframe::egui::{self, Frame, Margin, RichText, Ui};
use std::path::Path;

/// A change to the whitelist, awaiting confirmation.
#[derive(Clone)]
pub enum Ask {
    /// Trust the file at the content this report is about.
    Add(Box<Report>),
    Remove(AllowRule),
}

/// The page's own state.
#[derive(Default)]
pub struct Whitelist {
    pub rules: Vec<AllowRule>,
    filter: String,
    /// The rule whose note is being edited, and the text so far.
    editing: Option<(i64, String)>,
    note: Option<(bool, String)>,
    pub ask: Option<Ask>,
}

/// What a card's buttons ask for.
enum Action {
    Ask(Ask),
    Edit(i64, String),
    SaveNote,
    CancelNote,
}

/// A pin's state, from the last rating of its file.
fn pin_state(pin: &AllowRule, report: Option<&Report>) -> State {
    match report {
        Some(r) if pin.sha256.as_deref() == Some(r.effective()) => State::Current,
        Some(_) => State::Changed,
        None if Path::new(&pin.pattern).exists() => State::Unscanned,
        None => State::Missing,
    }
}

fn kind_label(kind: &str) -> &'static str {
    match kind {
        "path" => "Path",
        "remote" => "Git remote",
        "repo" => "Trusted repository",
        _ => "Rule",
    }
}

impl DoubleAgentApp {
    /// Files the whitelist doesn't cover: what the Verdicts page lists.
    pub fn verdicts(&self) -> impl Iterator<Item = &Report> {
        self.reports.iter().filter(|r| !r.suppressed)
    }

    /// Files shown on the Whitelist page.
    pub fn whitelisted(&self) -> usize {
        let pins = self.whitelist.rules.iter().filter(|r| r.kind == "pin").count();
        pins + self.reports.iter().filter(|r| whitelist::rule_id(r).is_some()).count()
    }

    /// Read the rules again and sort the files into Verdicts and Whitelist by them.
    pub fn refresh_whitelist(&mut self) {
        match Store::open(&self.db_path).and_then(|store| store.list_allow()) {
            Ok(rules) => {
                whitelist::apply(&rules, &mut self.reports);
                self.whitelist.rules = rules;
            }
            Err(error) => self.whitelist.note = Some((false, format!("{error:#}"))),
        }
    }

    fn change_whitelist(&self, ask: &Ask) -> Result<String> {
        let store = Store::open(&self.db_path)?;
        match ask {
            Ask::Add(report) => {
                let old = whitelist::pin_for(&self.whitelist.rules, &report.path).and_then(|r| r.note.clone());
                store.allow_reviewed(report, Some(old.as_deref().unwrap_or("whitelisted in the desktop app")))?;
                Ok(format!("Whitelisted {}", report.path.display()))
            }
            Ask::Remove(rule) => store
                .remove_allow(rule.id)?
                .then(|| format!("Removed {} from the whitelist", rule.pattern))
                .with_context(|| format!("rule #{} is no longer there", rule.id)),
        }
    }

    pub fn whitelist_page(&mut self, ui: &mut Ui) {
        let p = widgets::palette(ui);
        let total = self.whitelisted();
        egui::Panel::top("whitelist_header")
            .show_separator_line(false)
            .frame(Frame::new().inner_margin(Margin { bottom: 12, ..PAGE_MARGIN }))
            .show(ui, |ui| {
                page_header(ui, "Whitelist", |ui| {
                    if button(ui, Some(Icon::Refresh), "Refresh").clicked() {
                        self.refresh_whitelist();
                    }
                });
                caption(
                    ui,
                    format!("{total} file(s) you trust. They are not reported or quarantined, and a whitelisted file that changes is checked again."),
                );
                if !self.whitelist.rules.is_empty() {
                    ui.add_space(4.0);
                    text_input(ui, "Search the whitelist", &mut self.whitelist.filter, "Search by path or note");
                }
                if self.whitelist.note.is_some() {
                    ui.add_space(4.0);
                    if !note_bar(ui, &self.whitelist.note) {
                        self.whitelist.note = None;
                    }
                }
            });

        let mut action = None;
        egui::CentralPanel::no_frame().show(ui, |ui| {
            if self.whitelist.rules.is_empty() {
                empty_state(
                    ui,
                    Icon::Success,
                    "Nothing is whitelisted",
                    "Choose a file in Verdicts and select \"Whitelist file\" once you have reviewed it.",
                );
                return;
            }
            let filter = self.whitelist.filter.trim().to_lowercase();
            let wanted = |texts: &[&str]| texts.iter().any(|t| t.to_lowercase().contains(&filter));
            let rules = &self.whitelist.rules;
            let editing = &mut self.whitelist.editing;
            let reports = &self.reports;
            let shows = |r: &&AllowRule| wanted(&[&r.pattern, r.note.as_deref().unwrap_or("")]);
            // Newest first.
            let pins: Vec<&AllowRule> = rules.iter().rev().filter(|r| r.kind == "pin").filter(shows).collect();
            let covered: Vec<&Report> = reports
                .iter()
                .filter(|r| whitelist::rule_id(r).is_some() && wanted(&[&r.path.to_string_lossy()]))
                .collect();
            let others: Vec<&AllowRule> = rules.iter().rev().filter(|r| r.kind != "pin").filter(shows).collect();
            Frame::new().inner_margin(Margin::symmetric(36, 0)).show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    if pins.is_empty() && covered.is_empty() && others.is_empty() {
                        caption(ui, "Nothing matches the search.");
                    }
                    for pin in pins {
                        let report = reports.iter().find(|r| whitelist::same_path(&pin.pattern, &r.path));
                        pin_card(ui, &p, pin, report, editing, &mut action);
                        ui.add_space(4.0);
                    }
                    for report in covered {
                        covered_card(ui, &p, report);
                        ui.add_space(4.0);
                    }
                    if !others.is_empty() {
                        group_header(ui, "Rules");
                        for rule in others {
                            let files = reports.iter().filter(|r| whitelist::rule_id(r) == Some(rule.id)).count();
                            rule_card(ui, &p, rule, files, editing, &mut action);
                            ui.add_space(4.0);
                        }
                    }
                    ui.add_space(20.0);
                });
            });
        });
        match action {
            Some(Action::Ask(ask)) => self.whitelist.ask = Some(ask),
            Some(Action::Edit(id, text)) => self.whitelist.editing = Some((id, text)),
            Some(Action::CancelNote) => self.whitelist.editing = None,
            Some(Action::SaveNote) => self.save_note(),
            None => {}
        }
    }

    fn save_note(&mut self) {
        let Some((id, text)) = self.whitelist.editing.take() else {
            return;
        };
        let note = Some(text.trim()).filter(|t| !t.is_empty());
        let saved = Store::open(&self.db_path)
            .and_then(|s| s.set_allow_note(id, note))
            .and_then(|found| found.then_some(()).with_context(|| format!("rule #{id} is no longer there")));
        self.whitelist.note = saved.err().map(|e| (false, format!("{e:#}")));
        self.refresh_whitelist();
    }

    pub fn whitelist_dialog(&mut self, ctx: &egui::Context) {
        let Some(change) = self.whitelist.ask.clone() else {
            return;
        };
        let p = super::theme::palette(ctx);
        let (title, label, path) = match &change {
            Ask::Add(r) => ("Whitelist this file?", "Whitelist it", r.path.display().to_string()),
            Ask::Remove(r) if r.kind == "pin" => ("Remove this file from the whitelist?", "Remove", r.pattern.clone()),
            Ask::Remove(r) => ("Remove this rule?", "Remove", r.pattern.clone()),
        };
        let quarantines = self.cfg.policy.quarantine_at.is_some();
        let decision = ask(ctx, "confirm_whitelist", title, label, |ui| {
            ui.add(egui::Label::new(RichText::new(path).monospace().size(12.0).color(p.text_secondary)).wrap());
            ui.add_space(8.0);
            match &change {
                Ask::Add(report) => {
                    ui.label(format!(
                        "DoubleAgent rated this file {}. Whitelist it only if you have reviewed it.",
                        severity_label(report.severity).to_lowercase()
                    ));
                    ui.add_space(4.0);
                    ui.label(
                        "This exact content (by hash) will no longer be reported or quarantined. If the file changes, it is checked again.",
                    );
                }
                Ask::Remove(rule) => {
                    ui.label(if rule.kind == "repo" {
                        "The repository's baseline and scripts are no longer trusted from the next scan."
                    } else {
                        "What it covers is listed in Verdicts again. Nothing is deleted."
                    });
                    if quarantines {
                        ui.add_space(4.0);
                        ui.label("Automatic quarantine is on, so the next scan may quarantine a risky file.");
                    }
                }
            }
        });
        let Some(confirmed) = decision else { return };
        self.whitelist.ask = None;
        if confirmed {
            let done = match self.change_whitelist(&change) {
                Ok(text) => (true, text),
                Err(error) => (false, format!("{error:#}")),
            };
            // The Verdicts page has no message bar; the status line is on every page.
            self.status = done.1.clone();
            self.whitelist.note = Some(done);
            self.refresh_whitelist();
        }
    }
}

fn path_line(ui: &mut Ui, p: &Palette, path: &str) {
    ui.add(egui::Label::new(RichText::new(path).monospace().size(12.0).color(p.text_tertiary)).truncate());
}

fn note_row(ui: &mut Ui, rule: &AllowRule, editing: &mut Option<(i64, String)>, action: &mut Option<Action>) {
    let Some((_, text)) = editing.as_mut().filter(|(id, _)| *id == rule.id) else {
        if let Some(note) = &rule.note {
            caption(ui, note.clone());
        }
        return;
    };
    ui.horizontal(|ui| {
        text_input(ui, "Note", text, "Why you trust it");
        if button(ui, Some(Icon::Save), "Save note").clicked() {
            *action = Some(Action::SaveNote);
        }
        if button(ui, None, "Cancel").clicked() {
            *action = Some(Action::CancelNote);
        }
    });
}

fn edit_button(ui: &mut Ui, rule: &AllowRule, editing: &Option<(i64, String)>, action: &mut Option<Action>) {
    if editing.as_ref().is_none_or(|(id, _)| *id != rule.id) && button(ui, None, "Edit note").clicked() {
        *action = Some(Action::Edit(rule.id, rule.note.clone().unwrap_or_default()));
    }
}

fn pin_card(
    ui: &mut Ui,
    p: &Palette,
    pin: &AllowRule,
    report: Option<&Report>,
    editing: &mut Option<(i64, String)>,
    action: &mut Option<Action>,
) {
    let state = pin_state(pin, report);
    card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            let name = Path::new(&pin.pattern).file_name().unwrap_or_default().to_string_lossy();
            ui.label(semibold(name, 14.0));
            let (text, color) = match state {
                State::Current => ("Unchanged", p.success),
                State::Changed => ("Changed since", p.caution),
                State::Missing => ("Missing", p.neutral),
                State::Unscanned => ("Not scanned yet", p.neutral),
            };
            badge(ui, text, color);
            if let Some(r) = report {
                badge(ui, &severity_label(r.severity), severity_color(p, r.severity));
            }
        });
        path_line(ui, p, &pin.pattern);
        caption(ui, format!("Whitelisted {} · #{}", pin.created, pin.id));
        note_row(ui, pin, editing, action);
        if state == State::Changed {
            caption(ui, "This file changed after you whitelisted it, so it is listed in Verdicts again.");
        }
        if let Some(r) = report.filter(|r| !r.findings.is_empty()) {
            egui::CollapsingHeader::new(RichText::new("What was found in it?").color(p.text))
                .id_salt(("whitelist", pin.id))
                .show(ui, |ui| findings_view(ui, r));
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if let Some(r) = report.filter(|_| state == State::Changed) {
                if button(ui, Some(Icon::Success), "Whitelist again").clicked() {
                    *action = Some(Action::Ask(Ask::Add(Box::new(r.clone()))));
                }
            }
            edit_button(ui, pin, editing, action);
            if button(ui, Some(Icon::Undo), "Remove from whitelist").clicked() {
                *action = Some(Action::Ask(Ask::Remove(pin.clone())));
            }
        });
    });
}

/// A file hidden by a path or remote rule. It has no entry of its own to change.
fn covered_card(ui: &mut Ui, p: &Palette, report: &Report) {
    card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            let name = report.path.file_name().unwrap_or_default().to_string_lossy();
            ui.label(semibold(name, 14.0));
            badge(ui, &severity_label(report.severity), severity_color(p, report.severity));
            caption(ui, report.disposition.clone().unwrap_or_default());
        });
        path_line(ui, p, &report.path.to_string_lossy());
    });
}

fn rule_card(ui: &mut Ui, p: &Palette, rule: &AllowRule, files: usize, editing: &mut Option<(i64, String)>, action: &mut Option<Action>) {
    card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(icon_text(ui, Icon::Folder, 16.0));
            ui.label(semibold(kind_label(&rule.kind), 14.0));
            if rule.kind != "repo" {
                caption(ui, format!("{files} file(s); critical findings are still reported"));
            }
        });
        path_line(ui, p, &rule.pattern);
        caption(ui, format!("Added {} · #{}", rule.created, rule.id));
        note_row(ui, rule, editing, action);
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            edit_button(ui, rule, editing, action);
            if button(ui, Some(Icon::Undo), "Remove rule").clicked() {
                *action = Some(Action::Ask(Ask::Remove(rule.clone())));
            }
        });
    });
}
