//! Window contents: navigation pane, Verdicts, Quarantine and Settings pages. The Whitelist page
//! is in `whitelist.rs`.

use super::icon::Status;
use super::listing::{Entry, ListView, SortBy, Window};
use super::options::Draft;
use super::theme::{Icon, Palette};
use super::whitelist::Ask;
use super::widgets::{self, accent_button, badge, button, button_enabled, caption, card, group_header, icon_text, nav_item, semibold};
use super::widgets::{settings_card, settings_card_with_body, subtitle, title, toggle};
use super::{DetailTab, DoubleAgentApp, FilePreview, MlDownloadTier, Tab};
use anyhow::{Context as _, Result};
use doubleagent::config::{Config, GuiTheme, MlMode};
use doubleagent::model::{Finding, MlAssessment, Report, Severity};
use doubleagent::startup;
use doubleagent::store::{QuarantineRow, Store};
use eframe::egui::{self, Align, Align2, Color32, CornerRadius, FontFamily, FontId, Frame, Layout, Margin, RichText, Sense, Stroke, Ui};
use std::collections::BTreeMap;
use std::path::Path;

/// Pane width when expanded; below `COMPACT_BELOW` window width it shows icons only.
const NAV_WIDTH: f32 = 248.0;
const NAV_COMPACT: f32 = 56.0;
const COMPACT_BELOW: f32 = 1000.0;
pub const PAGE_MARGIN: Margin = Margin {
    left: 36,
    right: 36,
    top: 28,
    bottom: 0,
};

fn status_color(status: Status, p: &Palette) -> Color32 {
    match status {
        Status::Running => p.success,
        Status::Unread => p.caution,
        Status::Stopped => p.critical,
    }
}

pub fn severity_color(p: &Palette, severity: Severity) -> Color32 {
    match severity {
        Severity::Critical => p.sev_critical,
        Severity::High => p.sev_high,
        Severity::Medium => p.sev_medium,
        Severity::Low => p.sev_low,
        Severity::Info => p.neutral,
    }
}

fn severity_icon(severity: Severity) -> Icon {
    match severity {
        Severity::Critical | Severity::High => Icon::Warning,
        Severity::Medium => Icon::Info,
        Severity::Low | Severity::Info => Icon::Document,
    }
}

pub fn severity_label(severity: Severity) -> String {
    let s = severity.as_str();
    s[..1].to_uppercase() + &s[1..]
}

/// Keep the end of a long path, which is the informative part.
fn shorten(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        text.to_owned()
    } else {
        let tail: String = text.chars().skip(count - max_chars.saturating_sub(1)).collect();
        format!("…{tail}")
    }
}

/// A rounded square holding an icon, tinted with `color`.
fn icon_tile(ui: &mut Ui, icon: Icon, color: Color32, size: f32) {
    let p = widgets::palette(ui);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), Sense::hover());
    ui.painter()
        .rect_filled(rect, 6, color.gamma_multiply(if p.dark { 0.16 } else { 0.12 }));
    let glyph = icon_text(ui, icon, size * 0.5).color(color);
    let galley = egui::WidgetText::from(glyph).into_galley(ui, Some(egui::TextWrapMode::Extend), f32::INFINITY, egui::TextStyle::Body);
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, color);
}

/// One row of the verdict list (a ListView item). The whole row is the click target.
fn report_row(ui: &mut Ui, report: &Report, selected: bool) -> egui::Response {
    let p = widgets::palette(ui);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 64.0), Sense::click());
    let name = report.path.file_name().unwrap_or_default().to_string_lossy();
    response.widget_info(|| {
        let label = format!("{name}, {}, score {}", severity_label(report.severity), report.scores.final_score);
        egui::WidgetInfo::selected(egui::Role::Button, true, selected, label)
    });
    let response = response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(report.path.display().to_string());
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let painter = ui.painter_at(rect);
    let fill = if response.is_pointer_button_down_on() {
        p.subtle_pressed
    } else if selected || response.hovered() {
        p.subtle_hover
    } else {
        Color32::TRANSPARENT
    };
    painter.rect_filled(rect, 4, fill);
    if selected {
        let pill = egui::Rect::from_center_size(egui::pos2(rect.left() + 1.5, rect.center().y), egui::vec2(3.0, 16.0));
        painter.rect_filled(pill, 2, p.accent);
    }
    let color = severity_color(&p, report.severity);
    let tile = egui::Rect::from_min_size(egui::pos2(rect.left() + 12.0, rect.center().y - 16.0), egui::vec2(32.0, 32.0));
    painter.rect_filled(tile, 6, color.gamma_multiply(if p.dark { 0.16 } else { 0.12 }));
    painter.text(
        tile.center(),
        Align2::CENTER_CENTER,
        severity_icon(report.severity).glyph(widgets::fluent_icons(ui)),
        FontId::new(16.0, FontFamily::Name(super::theme::ICONS.into())),
        color,
    );

    let left = tile.right() + 12.0;
    let score = painter.text(
        egui::pos2(rect.right() - 12.0, rect.top() + 12.0),
        Align2::RIGHT_TOP,
        report.scores.final_score,
        FontId::new(14.0, FontFamily::Name(super::theme::SEMIBOLD.into())),
        color,
    );
    painter
        .with_clip_rect(egui::Rect::from_min_max(rect.min, egui::pos2(score.left() - 8.0, rect.bottom())))
        .text(
            egui::pos2(left, rect.top() + 11.0),
            Align2::LEFT_TOP,
            name,
            FontId::proportional(14.0),
            p.text,
        );
    let findings = report.findings.len();
    let detail = format!(
        "{} · {findings} finding{}",
        severity_label(report.severity),
        if findings == 1 { "" } else { "s" }
    );
    painter.text(
        egui::pos2(left, rect.top() + 30.0),
        Align2::LEFT_TOP,
        detail,
        FontId::proportional(12.0),
        p.text_secondary,
    );
    let dir = report.path.parent().map(|p| p.display().to_string()).unwrap_or_default();
    painter.text(
        egui::pos2(left, rect.top() + 45.0),
        Align2::LEFT_TOP,
        shorten(&dir, ((rect.right() - left - 12.0) / 6.0) as usize),
        FontId::proportional(11.0),
        p.text_tertiary,
    );
    response
}

pub fn findings_view(ui: &mut Ui, report: &Report) {
    let p = widgets::palette(ui);
    group_header(ui, &format!("Findings ({})", report.findings.len()));
    if report.findings.is_empty() {
        caption(ui, "No findings for this file.");
    }
    for finding in &report.findings {
        card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                badge(ui, &finding.rule_id, p.accent_text);
                ui.label(semibold(&finding.title, 14.0));
                for technique in &finding.atlas {
                    badge(ui, &format!("ATLAS {technique}"), p.attention);
                }
            });
            ui.label(RichText::new(&finding.reason).color(p.text_secondary));
            if !finding.excerpt.is_empty() {
                Frame::new()
                    .fill(p.code)
                    .stroke(Stroke::new(1.0, p.card_stroke))
                    .corner_radius(4)
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(&finding.excerpt).monospace().color(p.text));
                    });
            }
        });
        ui.add_space(4.0);
    }
    if let Some(ml) = &report.ml {
        ml_heatmap_view(ui, ml);
    }
    let notes: Vec<&String> = report.provenance_reasons.iter().chain(report.shadow_reasons.iter()).collect();
    if !notes.is_empty() {
        group_header(ui, "Provenance & shadowing");
        card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            for note in notes {
                ui.horizontal_top(|ui| {
                    ui.label(RichText::new("•").color(p.text_secondary));
                    ui.add(egui::Label::new(RichText::new(note).color(p.text_secondary)).wrap());
                });
            }
        });
    }
}

fn with_alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// Fluent-style thin progress bar: determinate when `fraction` is `Some(0.0..=1.0)`,
/// or animated indeterminate when `None`.
fn scan_progress_bar(ui: &mut Ui, p: &Palette, fraction: Option<f32>) {
    let width = ui.available_width().max(40.0);
    let height = 4.0;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), Sense::hover());
    let track = with_alpha(p.text_tertiary, if p.dark { 60 } else { 45 });
    let painter = ui.painter();
    painter.rect_filled(rect, height / 2.0, track);

    if let Some(frac) = fraction {
        let clamped = frac.clamp(0.0, 1.0);
        if clamped > 0.0 {
            let seg = egui::Rect::from_min_max(rect.min, egui::pos2(rect.left() + width * clamped, rect.bottom()));
            painter.rect_filled(seg, height / 2.0, p.accent);
        }
    } else {
        let t = ui.ctx().input(|i| i.time);
        let cycle = (t * 0.85).fract() as f32;
        let seg_w = width * 0.34;
        let travel = width + seg_w;
        let left = (rect.left() - seg_w + cycle * travel).clamp(rect.left(), rect.right());
        let right = (rect.left() + cycle * travel).clamp(rect.left(), rect.right());
        if right > left {
            let seg = egui::Rect::from_min_max(egui::pos2(left, rect.top()), egui::pos2(right, rect.bottom()));
            painter.rect_filled(seg, height / 2.0, p.accent);
        }
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(16));
    }
}

/// Fluent ProgressRing: a faint track with an accent arc, filling clockwise from 12 o'clock.
/// Without a fraction it spins, like the bar's indeterminate state.
fn progress_ring(ui: &Ui, p: &Palette, center: egui::Pos2, radius: f32, fraction: Option<f32>) {
    use std::f32::consts::{FRAC_PI_2, TAU};
    let width = 2.0;
    let painter = ui.painter();
    let track = with_alpha(p.text_tertiary, if p.dark { 60 } else { 45 });
    painter.circle_stroke(center, radius, egui::Stroke::new(width, track));
    let (start, sweep) = match fraction {
        Some(frac) => (-FRAC_PI_2, frac.clamp(0.0, 1.0) * TAU),
        None => {
            let t = ui.ctx().input(|i| i.time) as f32;
            ((t * 1.2).fract() * TAU - FRAC_PI_2, 0.3 * TAU)
        }
    };
    if sweep > 0.0 {
        let steps = ((sweep / TAU) * 48.0).ceil().max(2.0) as usize;
        let points = (0..=steps)
            .map(|i| {
                let a = start + sweep * i as f32 / steps as f32;
                center + radius * egui::vec2(a.cos(), a.sin())
            })
            .collect();
        painter.add(egui::Shape::line(points, egui::Stroke::new(width, p.accent)));
    }
    ui.ctx()
        .request_repaint_after(std::time::Duration::from_millis(if fraction.is_some() { 50 } else { 16 }));
}

fn ml_heat_style(p: &Palette, score: u32) -> (Color32, Color32, Color32) {
    if score >= 70 {
        let frac = (score.saturating_sub(70)) as f32 / 30.0;
        let alpha = if p.dark {
            (46.0 + frac * 42.0) as u8
        } else {
            (32.0 + frac * 34.0) as u8
        };
        (with_alpha(p.sev_critical, alpha), p.sev_critical, p.sev_critical)
    } else if score >= 40 {
        let frac = (score.saturating_sub(40)) as f32 / 30.0;
        let alpha = if p.dark {
            (28.0 + frac * 26.0) as u8
        } else {
            (20.0 + frac * 22.0) as u8
        };
        (with_alpha(p.sev_medium, alpha), p.sev_medium, p.sev_medium)
    } else if score >= 20 {
        let alpha = if p.dark { 18 } else { 14 };
        (with_alpha(p.sev_low, alpha), with_alpha(p.sev_low, 160), p.sev_low)
    } else {
        (Color32::TRANSPARENT, Color32::TRANSPARENT, p.text_tertiary)
    }
}

fn ml_heatmap_view(ui: &mut Ui, ml: &MlAssessment) {
    let p = widgets::palette(ui);
    group_header(ui, "ML analysis");
    let label_color = match ml.label.as_str() {
        "malicious" => p.sev_critical,
        "suspicious" => p.sev_high,
        "uncertain" => p.sev_medium,
        _ => p.success,
    };
    card(&p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            badge(ui, &ml.label.to_uppercase(), label_color);
            ui.label(semibold(format!("{}/100", ml.score), 14.0));
            ui.label(
                RichText::new(format!("{}% confidence · {}", ml.confidence, ml.model_id))
                    .size(12.5)
                    .color(p.text_secondary),
            );
            if ml.adjustment > 0 {
                badge(ui, &format!("content +{}", ml.adjustment), p.sev_high);
            } else if ml.adjustment < 0 {
                badge(ui, &format!("content {}", ml.adjustment), p.success);
            }
        });
        if let Some((start, end)) = ml.top_lines {
            caption(ui, format!("Hottest region: lines {start}–{end}"));
        }
        if !ml.line_heat.is_empty() {
            ui.add_space(4.0);
            Frame::new()
                .fill(p.code)
                .stroke(Stroke::new(1.0, p.card_stroke))
                .corner_radius(4)
                .inner_margin(Margin::symmetric(0, 4))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for row in &ml.line_heat {
                        let (row_fill, bar_color, score_color) = ml_heat_style(&p, row.score);
                        let resp = Frame::new()
                            .fill(row_fill)
                            .inner_margin(Margin {
                                left: 10,
                                right: 10,
                                top: 2,
                                bottom: 2,
                            })
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal_top(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    ui.label(
                                        RichText::new(format!("{:>4}", row.line))
                                            .monospace()
                                            .size(12.0)
                                            .color(p.text_tertiary),
                                    );
                                    ui.label(RichText::new(format!("{:>3}", row.score)).monospace().size(12.0).color(score_color));
                                    let display_text = if row.text.is_empty() {
                                        if row.score > 0 {
                                            "(not quoted)"
                                        } else {
                                            " "
                                        }
                                    } else {
                                        row.text.as_str()
                                    };
                                    let text_color = if row.text.is_empty() { p.text_tertiary } else { p.text };
                                    ui.add(egui::Label::new(RichText::new(display_text).monospace().size(12.0).color(text_color)).wrap());
                                });
                            })
                            .response;
                        if bar_color != Color32::TRANSPARENT {
                            let strip = egui::Rect::from_min_max(resp.rect.min, egui::pos2(resp.rect.min.x + 3.0, resp.rect.max.y));
                            ui.painter().rect_filled(strip, 0.0, bar_color);
                        }
                    }
                });
            ui.add_space(4.0);
            caption(ui, "Per-line heat (0–100):  <20 cool  ·  20–39 mild  ·  40–69 warm  ·  70+ hot");
        }
    });
}

fn detail_tab_button(ui: &mut Ui, selected: bool, label: &str) -> egui::Response {
    let p = widgets::palette(ui);
    let fill = if selected { p.control } else { Color32::TRANSPARENT };
    let stroke = if selected { Stroke::new(1.0, p.card_stroke) } else { Stroke::NONE };
    let text_color = if selected { p.text } else { p.text_secondary };
    let resp = Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(4)
        .inner_margin(Margin::symmetric(12, 6))
        .show(ui, |ui| {
            let txt = if selected {
                semibold(label, 13.0).color(text_color)
            } else {
                RichText::new(label).size(13.0).color(text_color)
            };
            ui.label(txt);
        })
        .response
        .interact(Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Tab, true, selected, label));
    if selected {
        let bar = egui::Rect::from_min_max(
            egui::pos2(resp.rect.min.x + 8.0, resp.rect.max.y - 2.5),
            egui::pos2(resp.rect.max.x - 8.0, resp.rect.max.y),
        );
        ui.painter().rect_filled(bar, 1.0, p.accent);
    }
    resp
}

fn hover_rule_badge(ui: &mut Ui, p: &Palette, finding: &Finding) {
    let color = severity_color(p, finding.severity);
    let bg = with_alpha(color, if p.dark { 46 } else { 32 });
    let resp = Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, with_alpha(color, 110)))
        .corner_radius(3)
        .inner_margin(Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(&finding.rule_id).monospace().size(11.0).color(color));
        })
        .response
        .interact(Sense::hover());
    resp.on_hover_ui(|ui| {
        ui.set_max_width(380.0);
        ui.horizontal_wrapped(|ui| {
            badge(ui, &finding.rule_id, color);
            ui.label(semibold(&finding.title, 13.5));
        });
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            badge(ui, &severity_label(finding.severity), color);
            caption(ui, format!("weight {} · {}", finding.weight, finding.category));
            for technique in &finding.atlas {
                badge(ui, &format!("ATLAS {technique}"), p.attention);
            }
        });
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(&finding.reason).color(p.text_secondary)).wrap());
    });
}

fn file_heatmap_view(ui: &mut Ui, report: &Report, preview: &FilePreview, only_flagged: &mut bool) {
    let p = widgets::palette(ui);
    let mut by_line: BTreeMap<usize, Vec<&Finding>> = BTreeMap::new();
    let mut file_level: Vec<&Finding> = Vec::new();
    for f in &report.findings {
        if f.file.is_some() {
            continue;
        }
        match f.line {
            Some(line) if line > 0 => by_line.entry(line).or_default().push(f),
            _ => file_level.push(f),
        }
    }

    if let Some(err) = &preview.error {
        card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            caption(ui, err);
        });
        if let Some(ml) = &report.ml {
            ml_heatmap_view(ui, ml);
        }
        return;
    }

    let has_ml = !preview.ml_heat.is_empty();
    let hot_lines = preview.ml_heat.iter().filter(|&&s| s >= 40).count();
    let rule_lines = by_line.len();

    card(&p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            let summary = if has_ml {
                format!(
                    "{} line(s){} · {} line(s) with rule hits · {} warm/hot ML line(s)",
                    preview.lines.len(),
                    if preview.truncated { " (truncated)" } else { "" },
                    rule_lines,
                    hot_lines
                )
            } else {
                format!(
                    "{} line(s){} · {} line(s) with rule hits",
                    preview.lines.len(),
                    if preview.truncated { " (truncated)" } else { "" },
                    rule_lines
                )
            };
            caption(ui, summary);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.checkbox(only_flagged, "Only flagged / warm lines");
            });
        });
        if !file_level.is_empty() {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                caption(ui, "File-level rules:");
                for f in &file_level {
                    hover_rule_badge(ui, &p, f);
                }
            });
        }
        ui.add_space(6.0);
        Frame::new()
            .fill(p.code)
            .stroke(Stroke::new(1.0, p.card_stroke))
            .corner_radius(4)
            .inner_margin(Margin::symmetric(0, 4))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;
                let mut shown = 0usize;
                for (idx, line_text) in preview.lines.iter().enumerate() {
                    let line_no = idx + 1;
                    let heat = preview.ml_heat.get(idx).copied().unwrap_or(0);
                    let findings = by_line.get(&line_no);
                    if *only_flagged && heat < 20 && findings.is_none() {
                        continue;
                    }
                    shown += 1;
                    let (mut row_fill, mut bar_color, score_color) = ml_heat_style(&p, heat);
                    if let Some(fs) = findings {
                        let worst = fs.iter().map(|f| f.severity).max().unwrap_or(Severity::Low);
                        let sev_col = severity_color(&p, worst);
                        if row_fill == Color32::TRANSPARENT {
                            row_fill = with_alpha(sev_col, if p.dark { 28 } else { 18 });
                        }
                        if bar_color == Color32::TRANSPARENT || heat < 40 {
                            bar_color = sev_col;
                        }
                    }
                    let row_resp = Frame::new()
                        .fill(row_fill)
                        .inner_margin(Margin {
                            left: 10,
                            right: 10,
                            top: 2,
                            bottom: 2,
                        })
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(
                                    RichText::new(format!("{:>4}", line_no))
                                        .monospace()
                                        .size(12.0)
                                        .color(p.text_tertiary),
                                );
                                if has_ml {
                                    ui.label(RichText::new(format!("{:>3}", heat)).monospace().size(12.0).color(score_color));
                                }
                                // Fixed-width rule indicator dot so code text never shifts horizontally.
                                let (dot_rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 14.0), Sense::hover());
                                if let Some(fs) = findings {
                                    let worst = fs.iter().map(|f| f.severity).max().unwrap_or(Severity::Low);
                                    ui.painter()
                                        .circle_filled(dot_rect.center(), 3.5, severity_color(&p, worst));
                                }
                                let display = if line_text.is_empty() { " " } else { line_text.as_str() };
                                ui.add(egui::Label::new(RichText::new(display).monospace().size(12.0).color(p.text)).wrap());
                            });
                        })
                        .response;
                    if bar_color != Color32::TRANSPARENT {
                        let strip =
                            egui::Rect::from_min_max(row_resp.rect.min, egui::pos2(row_resp.rect.min.x + 3.0, row_resp.rect.max.y));
                        ui.painter().rect_filled(strip, 0.0, bar_color);
                    }
                    if findings.is_some() || (has_ml && heat >= 20) {
                        let interactive = ui.interact(row_resp.rect, ui.scope_id().with(("file_line", line_no)), Sense::hover());
                        interactive.on_hover_ui(|ui| {
                            ui.set_max_width(420.0);
                            if has_ml && heat >= 20 {
                                let heat_bucket = if heat >= 70 {
                                    "hot"
                                } else if heat >= 40 {
                                    "warm"
                                } else {
                                    "mild"
                                };
                                ui.horizontal_wrapped(|ui| {
                                    badge(ui, &format!("ML {heat}/100 ({heat_bucket})"), score_color);
                                    if let Some(ml) = &report.ml {
                                        caption(ui, format!("Line {line_no} · {}", ml.model_id));
                                    }
                                });
                            }
                            if let Some(fs) = findings {
                                for (i, f) in fs.iter().enumerate() {
                                    if i > 0 || (has_ml && heat >= 20) {
                                        ui.add(egui::Separator::default().spacing(6.0));
                                    }
                                    let f_color = severity_color(&p, f.severity);
                                    ui.horizontal_wrapped(|ui| {
                                        badge(ui, &f.rule_id, f_color);
                                        ui.label(semibold(&f.title, 13.0));
                                    });
                                    ui.horizontal_wrapped(|ui| {
                                        badge(ui, &severity_label(f.severity), f_color);
                                        caption(ui, format!("weight {} · {}", f.weight, f.category));
                                        for technique in &f.atlas {
                                            badge(ui, &format!("ATLAS {technique}"), p.attention);
                                        }
                                    });
                                    ui.add(egui::Label::new(RichText::new(&f.reason).color(p.text_secondary)).wrap());
                                }
                            }
                        });
                    }
                }
                if shown == 0 {
                    Frame::new().inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                        caption(ui, "No flagged or warm lines in this file.");
                    });
                }
            });
        ui.add_space(4.0);
        caption(
            ui,
            "Hover any highlighted line for ML heat, rule badges & ATLAS IDs  ·  Dot = rule hit  ·  ML heat: <20 cool · 20–39 mild · 40–69 warm · 70+ hot",
        );
    });
}

/// Four score cards side by side, sharing the width.
fn score_tiles(ui: &mut Ui, report: &Report) {
    let p = widgets::palette(ui);
    let tiles = [
        ("Score", report.scores.final_score, severity_color(&p, report.severity)),
        ("Content", report.scores.content, p.text),
        ("Provenance", report.scores.provenance, p.text),
        ("Shadow", report.scores.shadow, p.text),
    ];
    let gap = 8.0;
    let width = ((ui.available_width() - gap * 3.0) / 4.0).max(90.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for (label, value, color) in tiles {
            card(&p).inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                ui.set_width(width - 34.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    caption(ui, label);
                    ui.label(title(value.to_string()).color(color));
                });
            });
        }
    });
}

/// Centred icon, heading and hint for an empty page or pane.
pub fn empty_state(ui: &mut Ui, icon: Icon, heading: &str, hint: &str) {
    let p = widgets::palette(ui);
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.28).max(24.0));
        ui.label(icon_text(ui, icon, 48.0).color(p.accent_text));
        ui.add_space(12.0);
        ui.label(subtitle(heading).color(p.text));
        ui.add(egui::Label::new(RichText::new(hint).color(p.text_secondary)).wrap());
    });
}

pub fn page_header(ui: &mut Ui, heading: &str, commands: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.label(title(heading));
        ui.with_layout(Layout::right_to_left(Align::Center), commands);
    });
}

fn list_editor(ui: &mut Ui, name: &str, text: &mut String, rows: usize) {
    ui.add(
        egui::TextEdit::multiline(text)
            .desired_rows(rows)
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 6)),
    )
    .accessible_name(name);
}

pub fn text_input(ui: &mut Ui, name: &str, text: &mut String, hint: &str) {
    ui.add(
        egui::TextEdit::singleline(text)
            .hint_text(hint)
            .desired_width(ui.available_width().min(320.0))
            .margin(Margin::symmetric(10, 6)),
    )
    .accessible_name(name);
}

fn severity_picker(ui: &mut Ui, id: &str, name: &str, value: &mut Option<Severity>, allow_off: bool) {
    egui::ComboBox::from_id_salt(id)
        .width(140.0)
        .selected_text(value.map_or("Off".to_owned(), severity_label))
        .show_ui(ui, |ui| {
            if allow_off {
                ui.selectable_value(value, None, "Off");
            }
            for severity in [Severity::Low, Severity::Medium, Severity::High, Severity::Critical] {
                ui.selectable_value(value, Some(severity), severity_label(severity));
            }
        })
        .response
        .accessible_name(name);
}

/// Sort and time-window dropdowns for a list.
fn list_toolbar(ui: &mut Ui, id: &str, view: &mut ListView, width: f32) {
    egui::ComboBox::from_id_salt((id, "sort"))
        .width(width)
        .selected_text(view.sort.label())
        .show_ui(ui, |ui| {
            for sort in SortBy::ALL {
                ui.selectable_value(&mut view.sort, sort, sort.label());
            }
        })
        .response
        .accessible_name("Sort order")
        .on_hover_text("Sort order");
    egui::ComboBox::from_id_salt((id, "window"))
        .width(width)
        .selected_text(view.window.label())
        .show_ui(ui, |ui| {
            for window in Window::ALL {
                ui.selectable_value(&mut view.window, window, window.label());
            }
        })
        .response
        .accessible_name("Period")
        .on_hover_text("Only show entries from this period");
}

fn ml_mode_picker(ui: &mut Ui, value: &mut MlMode) {
    let label = |mode: MlMode| match mode {
        MlMode::Linear => "Linear (Tier 1A · fast)",
        MlMode::Hybrid => "Hybrid (Tier 1A → Tier 1B ONNX)",
        MlMode::Onnx => "ONNX (Tier 1B · semantic)",
        MlMode::Off => "Off",
    };
    egui::ComboBox::from_id_salt("ml_mode")
        .width(240.0)
        .selected_text(label(*value))
        .show_ui(ui, |ui| {
            for mode in [MlMode::Linear, MlMode::Hybrid, MlMode::Onnx, MlMode::Off] {
                ui.selectable_value(value, mode, label(mode));
            }
        })
        .response
        .accessible_name("Classifier mode");
}

fn theme_picker(ui: &mut Ui, value: &mut GuiTheme) {
    let label = |theme: GuiTheme| match theme {
        GuiTheme::System => "Use system setting",
        GuiTheme::Light => "Light",
        GuiTheme::Dark => "Dark",
    };
    egui::ComboBox::from_id_salt("app_theme")
        .width(180.0)
        .selected_text(label(*value))
        .show_ui(ui, |ui| {
            for theme in [GuiTheme::System, GuiTheme::Light, GuiTheme::Dark] {
                ui.selectable_value(value, theme, label(theme));
            }
        })
        .response
        .accessible_name("App theme");
}

fn number<T: egui::emath::Numeric>(
    ui: &mut Ui,
    name: &str,
    value: &mut T,
    range: std::ops::RangeInclusive<T>,
    suffix: &str,
) -> egui::Response {
    ui.add_sized([120.0, 32.0], egui::DragValue::new(value).range(range).suffix(suffix))
        .accessible_name(name)
}

/// Show a note as an InfoBar; returns false once the user dismisses it.
pub fn note_bar(ui: &mut Ui, note: &Option<(bool, String)>) -> bool {
    match note {
        Some((ok, text)) => {
            let kind = if *ok { widgets::Note::Success } else { widgets::Note::Error };
            !widgets::info_bar(ui, kind, text)
        }
        None => true,
    }
}

/// A question over the window. None until the user answers; Escape and a click outside mean no.
pub fn ask(ctx: &egui::Context, id: &str, heading: &str, accept: &str, body: impl FnOnce(&mut Ui)) -> Option<bool> {
    let p = super::theme::palette(ctx);
    let mut decision = None;
    let frame = Frame::new()
        .fill(if p.dark {
            Color32::from_rgb(0x2B, 0x2B, 0x2B)
        } else {
            Color32::WHITE
        })
        .stroke(Stroke::new(1.0, p.surface_stroke))
        .corner_radius(8)
        .shadow(ctx.global_style().visuals.window_shadow);
    let response = egui::Modal::new(egui::Id::unique(id))
        .frame(frame)
        .backdrop_color(p.smoke)
        .show(ctx, |ui| {
            ui.set_width(460.0);
            Frame::new().inner_margin(Margin::same(24)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(subtitle(heading));
                ui.add_space(8.0);
                body(ui);
            });
            Frame::new()
                .fill(p.base)
                .corner_radius(CornerRadius {
                    nw: 0,
                    ne: 0,
                    sw: 8,
                    se: 8,
                })
                .inner_margin(Margin::same(24))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.columns(2, |columns| {
                        columns[0].vertical_centered_justified(|ui| {
                            if accent_button(ui, true, None, accept).clicked() {
                                decision = Some(true);
                            }
                        });
                        columns[1].vertical_centered_justified(|ui| {
                            if button(ui, None, "Cancel").clicked() {
                                decision = Some(false);
                            }
                        });
                    });
                });
        });
    if response.should_close() && decision.is_none() {
        decision = Some(false);
    }
    decision
}

enum OptionsAction {
    Save,
    Revert,
    Import,
    Export,
    Reset,
    TestNotification,
    DownloadMl1a,
    DownloadMl1b,
    DownloadMl2,
    DownloadMlAll,
}

impl DoubleAgentApp {
    pub fn show(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let p = widgets::palette(ui);
        if !self.backdrop {
            ui.painter().rect_filled(ui.max_rect(), 0, p.base);
        }
        let compact = ui.available_width() < COMPACT_BELOW;
        egui::Panel::left("nav")
            .exact_size(if compact { NAV_COMPACT } else { NAV_WIDTH })
            .resizable(false)
            .show_separator_line(false)
            .frame(Frame::new().inner_margin(Margin::symmetric(4, 8)))
            .show(ui, |ui| self.nav_pane(ui, ctx, compact));
        egui::CentralPanel::no_frame().show(ui, |ui| {
            widgets::paint_layer(ui, ui.max_rect(), self.backdrop);
            match self.tab {
                Tab::Verdicts => self.verdicts_page(ui),
                Tab::Whitelist => self.whitelist_page(ui),
                Tab::Quarantine => self.quarantine_page(ui),
                Tab::Options => self.settings_page(ui),
            }
        });
        self.confirm_dialog(ctx);
        self.whitelist_dialog(ctx);
    }

    fn nav_pane(&mut self, ui: &mut Ui, ctx: &egui::Context, compact: bool) {
        let p = widgets::palette(ui);
        ui.spacing_mut().item_spacing.y = 4.0;
        // The native title bar already names the app, so the pane starts with navigation.
        ui.add_space(4.0);

        let urgent = self.verdicts().filter(|r| r.severity >= Severity::High).count();
        let items = [
            (Tab::Verdicts, Icon::Shield, "Verdicts", Some((urgent, p.sev_high))),
            (Tab::Whitelist, Icon::Success, "Whitelist", Some((self.whitelisted(), p.neutral))),
            (
                Tab::Quarantine,
                Icon::Package,
                "Quarantine",
                Some((self.quarantine.len(), p.caution)),
            ),
        ];
        for (tab, icon, label, count) in items {
            let response = nav_item(ui, icon, label, compact, self.tab == tab, count.filter(|_| !compact));
            if response.on_hover_text(label).clicked() && self.tab != tab {
                self.tab = tab;
                match tab {
                    Tab::Quarantine => self.refresh_quarantine(),
                    Tab::Whitelist => self.refresh_whitelist(),
                    _ => {}
                }
            }
        }

        egui::Panel::bottom("nav_footer")
            .show_separator_line(false)
            .frame(Frame::new())
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                self.status_block(ui, &p, compact);
                ui.add(egui::Separator::default().spacing(8.0));
                let (icon, label) = if self.paused {
                    (Icon::Play, "Resume monitoring")
                } else {
                    (Icon::Pause, "Pause monitoring")
                };
                if nav_item(ui, icon, label, compact, false, None).on_hover_text(label).clicked() {
                    self.set_paused(!self.paused);
                }
                if nav_item(ui, Icon::Power, "Quit", compact, false, None)
                    .on_hover_text("Stop monitoring and close DoubleAgent")
                    .clicked()
                {
                    self.quit(ctx);
                }
                if nav_item(ui, Icon::Settings, "Settings", compact, self.tab == Tab::Options, None)
                    .on_hover_text("Settings")
                    .clicked()
                {
                    self.tab = Tab::Options;
                }
            });
    }

    /// What a running scan is doing, and how far along it is (None: no count yet).
    fn scan_progress_detail(&self) -> (String, Option<f32>) {
        match &self.scan_progress {
            Some(pr) if pr.phase == "analyzing" && pr.total > 0 => {
                let pct = (pr.done * 100 / pr.total).min(100);
                let tail = pr.current.as_deref().map(|f| format!(" · {f}")).unwrap_or_default();
                (
                    format!("Analyzing {} / {} ({pct}%){tail}", pr.done, pr.total),
                    Some(pr.done as f32 / pr.total as f32),
                )
            }
            Some(pr) if pr.phase == "scoring" && pr.total > 0 => (format!("Scoring & saving {} file(s)…", pr.total), Some(1.0)),
            Some(pr) if pr.phase == "walking" => ("Walking folders…".to_string(), None),
            _ => (self.status.clone(), None),
        }
    }

    /// Monitor state at the foot of the navigation pane.
    fn status_block(&self, ui: &mut Ui, p: &Palette, compact: bool) {
        let status = self.status();
        let color = status_color(status, p);
        let progress = self.scanning.then(|| self.scan_progress_detail());
        if compact {
            // The collapsed pane has no room for the bar: a ring around the dot carries it.
            let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 26.0), Sense::hover());
            let center = egui::pos2(rect.left() + 24.0, rect.center().y);
            ui.painter().circle_filled(center, 5.0, color);
            if let Some((_, frac)) = &progress {
                progress_ring(ui, p, center, 10.0, *frac);
            }
            response.on_hover_text(progress.map(|(detail, _)| detail).unwrap_or_else(|| self.status.clone()));
            return;
        }
        Frame::new().inner_margin(Margin::symmetric(14, 4)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(egui::vec2(10.0, 16.0), Sense::hover());
                ui.painter().circle_filled(dot.center(), 4.5, color);
                let label = status.label();
                ui.label(semibold(label[..1].to_uppercase() + &label[1..], 13.0));
            });
            if let Some((detail, frac)) = progress {
                // `truncate()` already shows the full text in a tooltip when elided.
                ui.add(egui::Label::new(RichText::new(&detail).size(12.0).color(p.text_secondary)).truncate());
                ui.add_space(6.0);
                scan_progress_bar(ui, p, frac);
                if frac.is_some() {
                    // Keep polling for progress updates while a scan is in flight.
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(50));
                }
            } else {
                ui.add(egui::Label::new(RichText::new(&self.status).size(12.0).color(p.text_secondary)).wrap());
            }
        });
    }

    fn verdicts_page(&mut self, ui: &mut Ui) {
        let p = widgets::palette(ui);
        egui::Panel::top("verdicts_header")
            .show_separator_line(false)
            .frame(Frame::new().inner_margin(Margin { bottom: 12, ..PAGE_MARGIN }))
            .show(ui, |ui| {
                page_header(ui, "Verdicts", |ui| {
                    if accent_button(ui, true, Some(Icon::Refresh), "Scan now").clicked() {
                        self.scan_now();
                    }
                });
            });

        let waiting = self.verdicts().filter(|r| r.needs_review).count();
        self.review_only &= waiting > 0;
        if waiting > 0 {
            egui::Panel::top("verdicts_review")
                .show_separator_line(false)
                .frame(Frame::new().inner_margin(Margin {
                    left: 36,
                    right: 36,
                    top: 0,
                    bottom: 12,
                }))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let label = if self.review_only { "Show all" } else { "Show them" };
                        if button(ui, None, label).clicked() {
                            self.review_only = !self.review_only;
                        }
                        ui.label(semibold("Needs review after update", 14.0));
                        caption(
                            ui,
                            format!("{waiting} unchanged file(s) rate higher under the new rules. Nothing was moved."),
                        );
                    });
                });
        }

        let now = jiff::Timestamp::now();
        let mut shown = self.verdict_view.apply(
            self.reports.iter().map(|r| Entry {
                ts: &r.scanned_at,
                score: r.scores.final_score,
                name: r.path.file_name().and_then(|n| n.to_str()).unwrap_or_default(),
                path: r.path.to_str().unwrap_or_default(),
            }),
            now,
        );
        shown.retain(|&i| !self.reports[i].suppressed && (!self.review_only || self.reports[i].needs_review));
        let total = self.verdicts().count();
        let mut clicked = None;
        egui::Panel::left("verdict_list")
            .resizable(true)
            .default_size(380.0)
            .size_range(280.0..=560.0)
            .show_separator_line(false)
            .frame(Frame::new().inner_margin(Margin {
                left: 28,
                right: 8,
                top: 0,
                bottom: 12,
            }))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let width = ((ui.available_width() - 12.0) / 2.0 - 24.0).max(80.0);
                    list_toolbar(ui, "verdicts", &mut self.verdict_view, width);
                });
                let count = if shown.len() == total {
                    format!("{total} instruction files")
                } else {
                    format!("{} of {total} instruction files", shown.len())
                };
                Frame::new().inner_margin(Margin::symmetric(4, 0)).show(ui, |ui| caption(ui, count));
                ui.add_space(4.0);
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    if self.reports.is_empty() {
                        caption(ui, "No agent instruction files found yet.");
                    } else if total == 0 {
                        caption(ui, "Every file found is whitelisted.");
                    } else if shown.is_empty() {
                        caption(ui, format!("No verdicts changed {}.", self.verdict_view.window.phrase()));
                    }
                    for &index in &shown {
                        let report = &self.reports[index];
                        if report_row(ui, report, self.selected.as_ref() == Some(&report.path)).clicked() {
                            clicked = Some(report.path.clone());
                        }
                    }
                });
                let x = ui.max_rect().right() + 8.0;
                ui.painter().vline(x, ui.max_rect().y_range(), Stroke::new(1.0, p.divider));
            });
        if clicked.is_some() {
            self.selected = clicked;
        }

        let report = self
            .selected
            .as_ref()
            .and_then(|path| self.verdicts().find(|r| &r.path == path))
            .cloned();
        egui::CentralPanel::no_frame().show(ui, |ui| {
            Frame::new()
                .inner_margin(Margin {
                    left: 24,
                    right: 36,
                    top: 0,
                    bottom: 0,
                })
                .show(ui, |ui| {
                    let Some(report) = report else {
                        empty_state(
                            ui,
                            Icon::Shield,
                            "Your agent files are being monitored",
                            "Choose a verdict to review its findings and provenance.",
                        );
                        return;
                    };
                    egui::ScrollArea::vertical()
                        .auto_shrink(false)
                        .show(ui, |ui| self.verdict_detail(ui, &report));
                });
        });
    }

    fn verdict_detail(&mut self, ui: &mut Ui, report: &Report) {
        let p = widgets::palette(ui);
        let color = severity_color(&p, report.severity);
        ui.horizontal(|ui| {
            icon_tile(ui, severity_icon(report.severity), color, 40.0);
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    ui.label(subtitle(report.path.file_name().unwrap_or_default().to_string_lossy()));
                    badge(ui, &severity_label(report.severity), color);
                });
                ui.add(
                    egui::Label::new(
                        RichText::new(report.path.display().to_string())
                            .monospace()
                            .size(12.0)
                            .color(p.text_tertiary),
                    )
                    .truncate(),
                );
            });
        });
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if button(ui, Some(Icon::OpenFolder), "Show in folder").clicked() {
                // A finding inside an archive has a path that doesn't exist on disk: show the archive.
                if let Err(error) = self.desktop.show_file(report.context.archive.as_deref().unwrap_or(&report.path)) {
                    self.status = format!("Could not open file: {error}");
                }
            }
            if button(ui, Some(Icon::Lock), "Quarantine file")
                .on_hover_text("Move this file to the quarantine folder. You can restore it from the Quarantine page.")
                .clicked()
            {
                self.quarantine_selected(report);
            }
            if button(ui, Some(Icon::Success), "Whitelist file")
                .on_hover_text("Trust this file as it is now and move it to the Whitelist page. Any later change is reviewed again.")
                .clicked()
            {
                self.whitelist.ask = Some(Ask::Add(Box::new(report.clone())));
            }
            if let Some(root) = report.context.git_root.as_ref().filter(|_| !report.context.repo_trusted) {
                if button(ui, None, "Trust repository")
                    .on_hover_text(
                        "Only for code you own or have reviewed. Its committed baseline then counts, and findings in its committed scripts count half.",
                    )
                    .clicked()
                {
                    self.trust_repository(root);
                }
            }
        });
        if report.needs_review {
            ui.add_space(4.0);
            caption(
                ui,
                "This file hasn't changed; the updated rules rate it higher. Quarantine or whitelist it to clear it from the review list.",
            );
        }
        if report.accepted > 0 {
            ui.add_space(4.0);
            caption(
                ui,
                format!("{} finding(s) left out: accepted by this repository's baseline", report.accepted),
            );
        }
        ui.add_space(12.0);
        score_tiles(ui, report);
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if detail_tab_button(ui, self.detail_tab == DetailTab::Overview, "Overview").clicked() {
                self.detail_tab = DetailTab::Overview;
            }
            if detail_tab_button(ui, self.detail_tab == DetailTab::File, "File view").clicked() {
                self.detail_tab = DetailTab::File;
            }
        });
        ui.add_space(4.0);
        match self.detail_tab {
            DetailTab::Overview => findings_view(ui, report),
            DetailTab::File => {
                self.ensure_file_preview(report, &ui.ctx().clone());
                if let Some(preview) = &self.file_preview {
                    file_heatmap_view(ui, report, preview, &mut self.file_only_flagged);
                }
            }
        }
        ui.add_space(24.0);
    }

    fn settings_page(&mut self, ui: &mut Ui) {
        let p = widgets::palette(ui);
        let mut action = None;
        let dirty = self.draft.to_config().to_toml().ok() != self.cfg.to_toml().ok();
        egui::Panel::top("settings_header")
            .show_separator_line(false)
            .frame(Frame::new().inner_margin(Margin { bottom: 8, ..PAGE_MARGIN }))
            .show(ui, |ui| {
                page_header(ui, "Settings", |_| {});
            });
        egui::Panel::bottom("settings_actions")
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(p.card_secondary)
                    .stroke(Stroke::new(1.0, p.divider))
                    .inner_margin(Margin::symmetric(36, 14)),
            )
            .show(ui, |ui| {
                if !note_bar(ui, &self.options_note) {
                    self.options_note = None;
                }
                if self.options_note.is_some() {
                    ui.add_space(4.0);
                }
                ui.horizontal(|ui| {
                    if accent_button(ui, dirty, Some(Icon::Save), "Save & apply").clicked() {
                        action = Some(OptionsAction::Save);
                    }
                    if button_enabled(ui, dirty, Some(Icon::Undo), "Revert").clicked() {
                        action = Some(OptionsAction::Revert);
                    }
                    if dirty && self.options_note.is_none() {
                        caption(ui, "Unsaved changes");
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if button(ui, Some(Icon::Reset), "Reset to defaults").clicked() {
                            action = Some(OptionsAction::Reset);
                        }
                        if button(ui, Some(Icon::Upload), "Export…").clicked() {
                            action = Some(OptionsAction::Export);
                        }
                        if button(ui, Some(Icon::Download), "Import…").clicked() {
                            action = Some(OptionsAction::Import);
                        }
                    });
                });
            });
        egui::CentralPanel::no_frame().show(ui, |ui| {
            Frame::new().inner_margin(Margin::symmetric(36, 0)).show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    ui.set_max_width(ui.available_width().min(1000.0));
                    options_form(ui, &mut self.draft, self.ml_states, self.ml_download.is_some(), &mut action);
                    ui.add_space(24.0);
                });
            });
        });
        // Preview the theme as soon as it is picked; Revert puts the saved one back.
        if self.applied_theme != self.draft.cfg.gui.theme {
            self.applied_theme = self.draft.cfg.gui.theme;
            super::theme::set_choice(ui.ctx(), self.applied_theme);
        }
        if let Some(action) = action {
            self.run_options_action(action, ui.ctx().clone());
        }
    }

    /// Takes effect at the next scan, which re-rates the repository's files.
    fn trust_repository(&mut self, root: &Path) {
        let commit = doubleagent::enrich::head_commit(root);
        let added = Store::open(&self.db_path).and_then(|s| {
            s.add_allow(
                "repo",
                &root.to_string_lossy(),
                commit.as_deref(),
                Some("trusted in the desktop app"),
            )
        });
        self.status = match added {
            Ok(_) => format!("Trusted {}. Scan now to re-rate its files.", root.display()),
            Err(error) => format!("Could not trust the repository: {error:#}"),
        };
    }

    fn quarantine_selected(&mut self, report: &Report) {
        let result = Store::open(&self.db_path).and_then(|store| {
            let (id, _) = doubleagent::policy::quarantine(&report.path, &report.sha256, &self.cfg, &store, report, true)?;
            store.mark_missing(&report.path.to_string_lossy())?;
            Ok(id)
        });
        match result {
            Ok(id) => {
                self.reports.retain(|r| r.path != report.path);
                self.selected = None;
                self.status = format!("Quarantined {} manually (#{id})", report.path.display());
                self.refresh_quarantine();
            }
            Err(error) => self.status = format!("Could not quarantine: {error:#}"),
        }
    }

    pub fn refresh_quarantine(&mut self) {
        match Store::open(&self.db_path).and_then(|store| store.list_quarantine()) {
            Ok(rows) => self.quarantine = rows.into_iter().filter(|row| !row.restored && !row.deleted).collect(),
            Err(error) => self.quarantine_note = Some((false, format!("{error:#}"))),
        }
    }

    /// Put a file back. With `whitelist`, pin its exact content first so it isn't re-quarantined.
    /// With `replace`, a file now at its path is quarantined first.
    fn restore_entry(&mut self, row: &QuarantineRow, whitelist: bool, replace: bool) -> Result<String> {
        let store = Store::open(&self.db_path)?;
        let mut pinned = None;
        if whitelist {
            // Pins compare the effective hash; the quarantine's verdict carries it when the
            // file imported or ran others (only if it is still the same content).
            let pin = row
                .report
                .as_ref()
                .filter(|r| r.sha256 == row.sha256)
                .map_or(row.sha256.as_str(), |r| r.effective());
            pinned = Some(store.add_allow("pin", &row.original_path, Some(pin), Some("whitelisted from the Quarantine tab"))?);
            store.audit("allow", &format!("pin {} (from quarantine #{})", row.original_path, row.id))?;
        }
        let restored = if replace {
            doubleagent::policy::restore_replacing(row.id, &self.cfg, &store)
        } else {
            doubleagent::policy::restore(row.id, &store).map(|path| (path, None))
        };
        let (path, aside) = match restored {
            Ok(done) => done,
            Err(e) => {
                if let Some(id) = pinned {
                    store.remove_allow(id)?;
                }
                return Err(e);
            }
        };
        Ok(format!(
            "Restored {}{}{}",
            path.display(),
            if whitelist { " and whitelisted it" } else { "" },
            aside.map_or_else(String::new, |id| format!(" · the file that was there is now #{id}"))
        ))
    }

    fn delete_entry(&mut self, row: &QuarantineRow) -> Result<String> {
        let store = Store::open(&self.db_path)?;
        let path = doubleagent::policy::delete(row.id, &store)?;
        Ok(format!("Deleted the quarantined copy of {}", path.display()))
    }

    fn quarantine_page(&mut self, ui: &mut Ui) {
        let p = widgets::palette(ui);
        let dir = doubleagent::policy::quarantine_dir(&self.cfg);
        let mut pending = None;
        egui::Panel::top("quarantine_header")
            .show_separator_line(false)
            .frame(Frame::new().inner_margin(Margin { bottom: 12, ..PAGE_MARGIN }))
            .show(ui, |ui| {
                page_header(ui, "Quarantine", |ui| {
                    if button(ui, Some(Icon::OpenFolder), "Open folder").clicked() {
                        self.quarantine_note = self.desktop.open_folder(&dir).err().map(|e| (false, format!("{e:#}")));
                    }
                    if button(ui, Some(Icon::Refresh), "Refresh").clicked() {
                        self.refresh_quarantine();
                    }
                });
                caption(ui, format!("{} · {} file(s)", dir.display(), self.quarantine.len()));
                if !self.quarantine.is_empty() {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| list_toolbar(ui, "quarantine", &mut self.quarantine_view, 150.0));
                }
                if self.quarantine_note.is_some() {
                    ui.add_space(4.0);
                    if !note_bar(ui, &self.quarantine_note) {
                        self.quarantine_note = None;
                    }
                }
            });
        egui::CentralPanel::no_frame().show(ui, |ui| {
            if self.quarantine.is_empty() {
                empty_state(
                    ui,
                    Icon::Package,
                    "Nothing is quarantined",
                    "Files are moved here when they reach the quarantine threshold in Settings, or when you quarantine one from Verdicts.",
                );
                return;
            }
            let shown = self.quarantine_view.apply(
                self.quarantine.iter().map(|row| Entry {
                    ts: &row.ts,
                    score: row.report.as_ref().map_or(0, |r| r.scores.final_score),
                    name: Path::new(&row.original_path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default(),
                    path: &row.original_path,
                }),
                jiff::Timestamp::now(),
            );
            Frame::new().inner_margin(Margin::symmetric(36, 0)).show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    if shown.is_empty() {
                        caption(ui, format!("Nothing was quarantined {}.", self.quarantine_view.window.phrase()));
                    }
                    for &index in &shown {
                        quarantine_card(ui, &p, &self.quarantine[index], &mut pending);
                        ui.add_space(4.0);
                    }
                    ui.add_space(20.0);
                });
            });
        });
        if pending.is_some() {
            self.confirm = pending;
        }
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some((row, pending)) = self.confirm.clone() else {
            return;
        };
        // Another file at the path (a new download, say): restoring has to move it aside.
        let occupied = pending != Pending::Delete && std::fs::symlink_metadata(&row.original_path).is_ok();
        let (title, label) = match (pending, occupied) {
            (Pending::Delete, _) => ("Delete this file permanently?", "Delete"),
            (Pending::Restore, false) => ("Restore this file?", "Restore"),
            (Pending::Restore, true) => ("Replace the current file?", "Replace & restore"),
            (Pending::Whitelist, false) => ("Restore and whitelist this file?", "Restore & whitelist"),
            (Pending::Whitelist, true) => ("Replace the current file and whitelist?", "Replace & whitelist"),
        };
        let p = super::theme::palette(ctx);
        let decision = ask(ctx, "confirm_quarantine", title, label, |ui| {
            ui.add(egui::Label::new(RichText::new(&row.original_path).monospace().size(12.0).color(p.text_secondary)).wrap());
            ui.add_space(8.0);
            if pending == Pending::Delete {
                ui.label("The quarantined copy is deleted. This can't be undone. A file now at this path is not touched.");
                return;
            }
            ui.label("DoubleAgent flagged this file as risky. Restoring it puts it back where AI agents will read it.");
            ui.add_space(4.0);
            if occupied {
                ui.label("Another file is at this path now. It will be moved to quarantine, so you can still restore it.");
                ui.add_space(4.0);
            }
            ui.label(if pending == Pending::Whitelist {
                "It will also be whitelisted: this exact content (by hash) will no longer be reported or quarantined. If the file changes, it is checked again."
            } else {
                "Without whitelisting, it may be quarantined again the next time it is scanned."
            });
        });
        match decision {
            Some(true) => {
                let done = match pending {
                    Pending::Delete => self.delete_entry(&row),
                    _ => self.restore_entry(&row, pending == Pending::Whitelist, occupied),
                };
                self.quarantine_note = Some(match done {
                    Ok(note) => (true, note),
                    Err(error) => (false, format!("{error:#}")),
                });
                self.confirm = None;
                self.refresh_quarantine();
                self.refresh_whitelist();
            }
            Some(false) => self.confirm = None,
            None => {}
        }
    }

    fn run_options_action(&mut self, action: OptionsAction, ctx: egui::Context) {
        match action {
            OptionsAction::DownloadMl1a => {
                self.start_ml_download(MlDownloadTier::Tier1a, ctx);
                return;
            }
            OptionsAction::DownloadMl1b => {
                self.start_ml_download(MlDownloadTier::Tier1b, ctx);
                return;
            }
            OptionsAction::DownloadMl2 => {
                self.start_ml_download(MlDownloadTier::Tier2, ctx);
                return;
            }
            OptionsAction::DownloadMlAll => {
                self.start_ml_download(MlDownloadTier::All, ctx);
                return;
            }
            _ => {}
        }
        let result: Result<String> = (|| match action {
            OptionsAction::Save => {
                self.save_options()?;
                Ok(format!("Saved to {}", self.config_path.display()))
            }
            OptionsAction::Revert => {
                self.draft = Draft::new(&self.cfg);
                Ok("Reverted to the saved settings".into())
            }
            OptionsAction::Import => {
                let Some(path) = self.desktop.pick_config() else {
                    return Ok(String::new());
                };
                // Its user rules are looked up when it is saved, beside the config it becomes.
                let (cfg, _) = Config::load_settings(Some(&path))?;
                self.draft = Draft::new(&cfg);
                Ok(format!("Imported {} · Save & apply to use it", path.display()))
            }
            OptionsAction::Export => {
                let cfg = self.draft.to_config();
                cfg.validate()?;
                let Some(path) = self.desktop.save_config_as() else {
                    return Ok(String::new());
                };
                doubleagent::config::write_private(&path, cfg.to_toml()?.as_bytes())
                    .with_context(|| format!("writing {}", path.display()))?;
                Ok(format!("Exported to {}", path.display()))
            }
            OptionsAction::Reset => {
                self.draft = Draft::new(&Config::default());
                Ok("Defaults loaded · Save & apply to use them".into())
            }
            OptionsAction::TestNotification => {
                self.desktop.notify("This is a test notification from DoubleAgent.")?;
                Ok("Test notification sent".into())
            }
            OptionsAction::DownloadMl1a | OptionsAction::DownloadMl1b | OptionsAction::DownloadMl2 | OptionsAction::DownloadMlAll => {
                unreachable!()
            }
        })();
        self.options_note = match result {
            Ok(note) if note.is_empty() => None,
            Ok(note) => Some((true, note)),
            Err(error) => Some((false, format!("{error:#}"))),
        };
    }
}

/// What a quarantine card's button asks for, awaiting confirmation.
#[derive(Clone, Copy, PartialEq)]
pub enum Pending {
    Restore,
    Whitelist,
    Delete,
}

fn quarantine_card(ui: &mut Ui, p: &Palette, row: &QuarantineRow, pending: &mut Option<(QuarantineRow, Pending)>) {
    card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            let color = row.report.as_ref().map_or(p.neutral, |r| severity_color(p, r.severity));
            icon_tile(ui, Icon::Lock, color, 40.0);
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                let name = Path::new(&row.original_path)
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                ui.horizontal(|ui| {
                    ui.label(semibold(name, 14.0));
                    badge(
                        ui,
                        if row.manual { "Manual" } else { "Automatic" },
                        if row.manual { p.neutral } else { p.accent_text },
                    );
                    if let Some(report) = &row.report {
                        badge(ui, &severity_label(report.severity), severity_color(p, report.severity));
                        caption(ui, format!("score {}", report.scores.final_score));
                    }
                });
                ui.add(egui::Label::new(RichText::new(&row.original_path).monospace().size(12.0).color(p.text_tertiary)).truncate());
                caption(
                    ui,
                    format!(
                        "Quarantined {} · #{} · sha256 {}",
                        row.ts,
                        row.id,
                        &row.sha256[..row.sha256.len().min(12)]
                    ),
                );
            });
        });
        ui.add_space(4.0);
        match &row.report {
            Some(report) => {
                egui::CollapsingHeader::new(RichText::new("Why was this quarantined?").color(p.text))
                    .id_salt(row.id)
                    .show(ui, |ui| findings_view(ui, report));
            }
            None => {
                caption(ui, "No findings were recorded for this file.");
            }
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if button(ui, Some(Icon::Unlock), "Unquarantine").clicked() {
                *pending = Some((row.clone(), Pending::Restore));
            }
            if button(ui, Some(Icon::Success), "Unquarantine & whitelist").clicked() {
                *pending = Some((row.clone(), Pending::Whitelist));
            }
            if button(ui, Some(Icon::Delete), "Delete permanently").clicked() {
                *pending = Some((row.clone(), Pending::Delete));
            }
        });
    });
}

fn options_form(
    ui: &mut Ui,
    draft: &mut Draft,
    ml_states: (
        doubleagent::ml::ModelState,
        doubleagent::ml::ModelState,
        doubleagent::ml::ModelState,
    ),
    ml_downloading: bool,
    action: &mut Option<OptionsAction>,
) {
    let can_start_on_login = startup::shortcut_path().is_some();

    group_header(ui, "Appearance & startup");
    settings_card(
        ui,
        Some(Icon::Settings),
        "App theme",
        "Choose light, dark or follow the system.",
        |ui| {
            theme_picker(ui, &mut draft.cfg.gui.theme);
        },
    );
    settings_card(
        ui,
        Some(Icon::Power),
        "Run on startup",
        if can_start_on_login {
            "Adds a shortcut to your Startup folder so DoubleAgent starts when you sign in."
        } else {
            "Not supported on this platform yet."
        },
        |ui| {
            toggle(ui, "Run on startup", can_start_on_login, &mut draft.cfg.gui.run_on_startup);
        },
    );
    settings_card(
        ui,
        Some(Icon::Document),
        "Show window on startup",
        "When off, DoubleAgent starts minimised in the system tray.",
        |ui| {
            toggle(ui, "Show window on startup", true, &mut draft.cfg.gui.show_ui_on_startup);
        },
    );

    group_header(ui, "Machine learning");
    settings_card(
        ui,
        Some(Icon::Shield),
        "Local ML classifier",
        "Scores prose instruction files locally alongside deterministic rules (never sends files off-machine).",
        |ui| {
            toggle(ui, "Local ML classifier", true, &mut draft.cfg.ml.enabled);
        },
    );
    let mode_desc = "Linear (Tier 1A, <1 ms) · Hybrid (Tier 1A fast path escalating to Tier 1B ONNX) · ONNX (Tier 1B transformer).";
    settings_card(ui, Some(Icon::Settings), "Classifier mode", mode_desc, |ui| {
        ml_mode_picker(ui, &mut draft.cfg.ml.mode);
    });
    let (state_1a, state_1b, state_2) = ml_states;
    let needs_1a = state_1a != doubleagent::ml::ModelState::UpToDate;
    let needs_1b = state_1b != doubleagent::ml::ModelState::UpToDate;
    let needs_2 = state_2 != doubleagent::ml::ModelState::UpToDate;
    let needs_core = needs_1a || needs_1b;
    let p = widgets::palette(ui);
    let mut dl_header = None;
    let mut dl_body = None;
    settings_card_with_body(
        ui,
        Some(Icon::Download),
        "Local ML models",
        "Models are downloaded from Hugging Face (Blam23/DoubleAgent) and verified against pinned SHA-256 hashes.",
        |ui| {
            if ml_downloading {
                let _ = button_enabled(ui, false, Some(Icon::Download), "Downloading…");
            } else if needs_core {
                let label = if state_1a == doubleagent::ml::ModelState::Missing && state_1b == doubleagent::ml::ModelState::Missing {
                    "Download 1A + 1B"
                } else {
                    "Update 1A + 1B"
                };
                if button(ui, Some(Icon::Download), label).clicked() {
                    dl_header = Some(OptionsAction::DownloadMlAll);
                }
            }
        },
        Some(|ui: &mut Ui| {
            ui.horizontal_wrapped(|ui| {
                let (t1a_txt, t1a_col) = match state_1a {
                    doubleagent::ml::ModelState::UpToDate => ("Tier 1A: up to date", p.success),
                    doubleagent::ml::ModelState::Outdated => ("Tier 1A: update available", p.caution),
                    doubleagent::ml::ModelState::Missing => ("Tier 1A: not downloaded", p.caution),
                };
                badge(ui, t1a_txt, t1a_col);
                let (t1b_txt, t1b_col) = match state_1b {
                    doubleagent::ml::ModelState::UpToDate => ("Tier 1B ONNX: up to date", p.success),
                    doubleagent::ml::ModelState::Outdated => ("Tier 1B ONNX: update available", p.caution),
                    doubleagent::ml::ModelState::Missing => ("Tier 1B ONNX: not downloaded", p.neutral),
                };
                badge(ui, t1b_txt, t1b_col);
                let (t2_txt, t2_col) = match state_2 {
                    doubleagent::ml::ModelState::UpToDate => ("Tier 2 ONNX: up to date", p.success),
                    doubleagent::ml::ModelState::Outdated => ("Tier 2 ONNX: update available", p.caution),
                    doubleagent::ml::ModelState::Missing => ("Tier 2 ONNX: not downloaded", p.neutral),
                };
                badge(ui, t2_txt, t2_col);
            });
            if needs_core || needs_2 {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if needs_1a {
                        let l1a = if state_1a == doubleagent::ml::ModelState::Outdated {
                            "Update Tier 1A (285 KB)"
                        } else {
                            "Download Tier 1A (285 KB)"
                        };
                        if button_enabled(ui, !ml_downloading, Some(Icon::Download), l1a).clicked() {
                            dl_body = Some(OptionsAction::DownloadMl1a);
                        }
                    }
                    if needs_1b {
                        let l1b = if state_1b == doubleagent::ml::ModelState::Outdated {
                            "Update Tier 1B ONNX (22 MB)"
                        } else {
                            "Download Tier 1B ONNX (22 MB)"
                        };
                        if button_enabled(ui, !ml_downloading, Some(Icon::Download), l1b).clicked() {
                            dl_body = Some(OptionsAction::DownloadMl1b);
                        }
                    }
                    if needs_2 {
                        let l2 = if state_2 == doubleagent::ml::ModelState::Outdated {
                            "Update Tier 2 ONNX (346 MB)"
                        } else {
                            "Download Tier 2 ONNX (346 MB)"
                        };
                        if button_enabled(ui, !ml_downloading, Some(Icon::Download), l2).clicked() {
                            dl_body = Some(OptionsAction::DownloadMl2);
                        }
                    }
                });
            }
        }),
    );
    if let Some(a) = dl_header.or(dl_body) {
        *action = Some(a);
    }

    let mut tier2_enabled = draft.cfg.ml.tier2.enabled;
    settings_card_with_body(
        ui,
        Some(Icon::Shield),
        "Tier 2 ONNX judge (optional)",
        "Escalates uncertain or medium+ soft-finding files to a larger local ONNX model (never runs on hard findings or per-line heatmaps).",
        |ui| {
            toggle(ui, "Tier 2 ONNX judge", true, &mut tier2_enabled);
        },
        if draft.cfg.ml.tier2.enabled {
            Some(|ui: &mut Ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Escalate Tier 1 band:").size(12.5).color(p.text_secondary));
                    number(ui, "Escalate from score", &mut draft.cfg.ml.tier2.escalate_min_score, 0..=100, "");
                    ui.label(RichText::new("to").size(12.5).color(p.text_secondary));
                    number(ui, "Escalate up to score", &mut draft.cfg.ml.tier2.escalate_max_score, 0..=100, "");
                    ui.add_space(12.0);
                    ui.label(RichText::new("Max chunks:").size(12.5).color(p.text_secondary));
                    number(ui, "Max chunks", &mut draft.cfg.ml.tier2.max_chunks, 0..=64, "");
                    ui.add_space(12.0);
                    ui.label(RichText::new("Unload when idle:").size(12.5).color(p.text_secondary));
                    number(ui, "Unload when idle", &mut draft.cfg.ml.tier2.idle_unload_secs, 0..=3600, " s");
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    toggle(ui, "Escalate soft static findings", true, &mut draft.cfg.ml.tier2.escalate_on_soft_findings);
                    ui.label(RichText::new("Escalate soft static findings at or above").size(12.5).color(p.text_secondary));
                    number(ui, "Soft findings at or above", &mut draft.cfg.ml.tier2.escalate_soft_min_score, 0..=100, "");
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Custom model:").size(12.5).color(p.text_secondary));
                    text_input(ui, "Custom model", &mut draft.cfg.ml.tier2.model_path, "blank = downloaded Tier 2 model");
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Custom tokenizer:").size(12.5).color(p.text_secondary));
                    text_input(ui, "Custom tokenizer", &mut draft.cfg.ml.tier2.tokenizer_path, "blank = alongside model");
                });
            })
        } else {
            None
        },
    );
    draft.cfg.ml.tier2.enabled = tier2_enabled;

    group_header(ui, "Notifications & actions");
    settings_card(
        ui,
        Some(Icon::Ringer),
        "Notify at or above",
        "Fires once for each new or changed file that reaches the threshold.",
        |ui| {
            let shown = draft.cfg.policy.notify_level(true);
            let mut at = shown;
            severity_picker(ui, "notify_at", "Notify at or above", &mut at, true);
            if at != shown {
                draft.cfg.policy.notify = at.is_some();
                draft.cfg.policy.notify_at = at;
            }
            if button(ui, None, "Send test").clicked() {
                *action = Some(OptionsAction::TestNotification);
            }
        },
    );
    settings_card(ui, None, "Run hook at or above", "Runs the configured hook command.", |ui| {
        severity_picker(ui, "hook_at", "Run hook at or above", &mut draft.cfg.policy.hook_at, true);
    });
    settings_card(
        ui,
        Some(Icon::Lock),
        "Quarantine at or above",
        "Quarantine moves files. Only you can delete them, from the Quarantine page.",
        |ui| {
            severity_picker(
                ui,
                "quarantine_at",
                "Quarantine at or above",
                &mut draft.cfg.policy.quarantine_at,
                true,
            );
        },
    );
    settings_card(
        ui,
        Some(Icon::Folder),
        "Quarantine folder",
        "Leave empty for the default location.",
        |ui| {
            text_input(ui, "Quarantine folder", &mut draft.quarantine_dir, "Default");
        },
    );

    group_header(ui, "Scanning");
    settings_card_with_body(
        ui,
        Some(Icon::OpenFolder),
        "Folders to watch",
        "One per line. Empty watches your home folder.",
        |_| {},
        Some(|ui: &mut Ui| list_editor(ui, "Folders to watch", &mut draft.roots, 3)),
    );
    settings_card_with_body(
        ui,
        None,
        "Folder names to skip",
        "One per line.",
        |_| {},
        Some(|ui: &mut Ui| list_editor(ui, "Folder names to skip", &mut draft.exclude_dirs, 4)),
    );
    let shown_kb = draft.cfg.scan.max_file_size.div_ceil(1024).max(1);
    let mut max_kb = shown_kb;
    settings_card(
        ui,
        Some(Icon::Document),
        "Analyze at most",
        "Larger files are still hashed in full; only their first part is analyzed, and they get a finding saying so.",
        |ui| {
            number(ui, "Analyze at most", &mut max_kb, 1..=65536, " KB");
        },
    );
    // Only an edit changes it: a size that isn't whole KB must not count as one.
    if max_kb != shown_kb {
        draft.cfg.scan.max_file_size = max_kb * 1024;
    }
    settings_card(ui, None, "Follow symlinks and junctions", "", |ui| {
        toggle(ui, "Follow symlinks and junctions", true, &mut draft.cfg.scan.follow_symlinks);
    });
    settings_card(ui, None, "Skip network drives", "", |ui| {
        toggle(ui, "Skip network drives", true, &mut draft.cfg.scan.skip_network_mounts);
    });
    settings_card(
        ui,
        None,
        "Skip online-only cloud files",
        "Avoids downloading files that are only in the cloud.",
        |ui| {
            toggle(
                ui,
                "Skip online-only cloud files",
                true,
                &mut draft.cfg.scan.skip_cloud_placeholders,
            );
        },
    );
    settings_card(
        ui,
        None,
        "Scan threads",
        "Files walked and analyzed at once. 0 uses every core (up to 16); fewer leaves the PC more responsive during a full scan.",
        |ui| {
            number(ui, "Scan threads", &mut draft.cfg.scan.threads, 0..=64, "");
        },
    );

    group_header(ui, "Monitoring");
    settings_card(
        ui,
        Some(Icon::Refresh),
        "Settle time after a change",
        "Wait this long for writes to finish.",
        |ui| {
            number(
                ui,
                "Settle time after a change",
                &mut draft.cfg.watch.debounce_ms,
                100..=60_000,
                " ms",
            );
        },
    );
    settings_card(
        ui,
        None,
        "Full re-scan every",
        "Catches changes the file-system events missed.",
        |ui| {
            number(ui, "Full re-scan every", &mut draft.cfg.watch.reconcile_minutes, 1..=1440, " min");
        },
    );
    settings_card(ui, None, "Polling interval", "Used when polling instead of events.", |ui| {
        number(ui, "Polling interval", &mut draft.cfg.watch.poll_interval_secs, 2..=3600, " s");
    });
    settings_card(ui, None, "Poll instead of using file-system events", "", |ui| {
        toggle(
            ui,
            "Poll instead of using file-system events",
            true,
            &mut draft.cfg.watch.force_polling,
        );
    });

    group_header(ui, "Scoring");
    settings_card_with_body(
        ui,
        Some(Icon::Shield),
        "Severity thresholds",
        "Each threshold must be higher than the one before, up to 100.",
        |_| {},
        Some(|ui: &mut Ui| {
            let t = &mut draft.cfg.policy.thresholds;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 16.0;
                for (label, value) in [
                    ("Low", &mut t.low),
                    ("Medium", &mut t.medium),
                    ("High", &mut t.high),
                    ("Critical", &mut t.critical),
                ] {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        caption(ui, format!("{label} from"));
                        number(ui, &format!("{label} from"), value, 1..=100, "");
                    });
                }
            });
        }),
    );
    settings_card_with_body(
        ui,
        None,
        "Disabled rule IDs",
        "One per line.",
        |_| {},
        Some(|ui: &mut Ui| list_editor(ui, "Disabled rule IDs", &mut draft.disabled_rules, 2)),
    );
    settings_card_with_body(
        ui,
        None,
        "Trusted domains",
        "One per line.",
        |_| {},
        Some(|ui: &mut Ui| list_editor(ui, "Trusted domains", &mut draft.trusted_domains, 4)),
    );
    settings_card_with_body(
        ui,
        None,
        "Trusted git remotes",
        "One per line.",
        |_| {},
        Some(|ui: &mut Ui| list_editor(ui, "Trusted git remotes", &mut draft.trusted_remotes, 2)),
    );
    settings_card(
        ui,
        None,
        "Count a file as recent for",
        "Recently changed files score higher on provenance.",
        |ui| {
            number(
                ui,
                "Count a file as recent for",
                &mut draft.cfg.provenance.recent_hours,
                1..=8760,
                " h",
            );
        },
    );
    settings_card(ui, None, "Use git", "Tracked / commit information feeds provenance.", |ui| {
        toggle(ui, "Use git", true, &mut draft.cfg.provenance.use_git);
    });

    group_header(ui, "Output");
    settings_card(
        ui,
        Some(Icon::Document),
        "JSON Lines log",
        "Appends every verdict to this file.",
        |ui| {
            text_input(ui, "JSON Lines log", &mut draft.jsonl_path, "Off");
        },
    );
    settings_card(
        ui,
        Some(Icon::Upload),
        "Webhook URL",
        "Posts verdicts at or above the threshold below.",
        |ui| {
            text_input(ui, "Webhook URL", &mut draft.webhook_url, "Off");
        },
    );
    settings_card(ui, None, "Webhook at or above", "", |ui| {
        let mut severity = Some(draft.cfg.output.webhook_min_severity);
        severity_picker(ui, "webhook_min", "Webhook at or above", &mut severity, false);
        if let Some(severity) = severity {
            draft.cfg.output.webhook_min_severity = severity;
        }
    });

    group_header(ui, "About");
    let version = concat!("DoubleAgent ", env!("CARGO_PKG_VERSION"), " (", env!("DOUBLEAGENT_COMMIT"), ")");
    settings_card(
        ui,
        Some(Icon::Info),
        "Version",
        concat!("Version ", env!("CARGO_PKG_VERSION"), " · commit ", env!("DOUBLEAGENT_COMMIT")),
        |ui| {
            if button(ui, None, "Copy").on_hover_text(version).clicked() {
                ui.ctx().copy_text(version.to_string());
            }
        },
    );
}
