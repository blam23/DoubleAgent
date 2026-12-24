//! Fluent controls egui doesn't have: buttons with icons, toggle switches, navigation
//! items, cards, settings rows, badges and info bars.

use super::theme::{self, Icon, Palette, DISPLAY, ICONS, SEMIBOLD};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontFamily, FontId, Frame, Layout, Margin, Response, RichText, Sense, Stroke, StrokeKind,
    Ui, Vec2,
};

pub fn palette(ui: &Ui) -> Palette {
    theme::palette(ui.ctx())
}

pub fn fluent_icons(ui: &Ui) -> bool {
    ui.ctx()
        .data(|d| d.get_temp::<bool>(egui::Id::unique("fluent-icons")))
        .unwrap_or(false)
}

pub fn set_fluent_icons(ctx: &egui::Context, available: bool) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::unique("fluent-icons"), available));
}

pub fn icon_text(ui: &Ui, icon: Icon, size: f32) -> RichText {
    RichText::new(icon.glyph(fluent_icons(ui))).font(FontId::new(size, FontFamily::Name(ICONS.into())))
}

pub fn semibold(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(FontId::new(size, FontFamily::Name(SEMIBOLD.into())))
}

pub fn title(text: impl Into<String>) -> RichText {
    RichText::new(text).font(FontId::new(28.0, FontFamily::Name(DISPLAY.into())))
}

pub fn subtitle(text: impl Into<String>) -> RichText {
    RichText::new(text).font(FontId::new(20.0, FontFamily::Name(DISPLAY.into())))
}

pub fn caption(ui: &mut Ui, text: impl Into<String>) -> Response {
    let color = palette(ui).text_secondary;
    ui.label(RichText::new(text).size(12.0).color(color))
}

/// Where to put a galley's top so its capitals are centred on `center_y`. A galley's box
/// includes line gap and descender room, so centring the box sits the text low.
fn text_top(painter: &egui::Painter, font: FontId, center_y: f32) -> f32 {
    let caps = painter.layout_no_wrap("H".to_owned(), font, Color32::WHITE);
    center_y - caps.mesh_bounds.center().y
}

/// Fluent standard or accent button, optionally with a leading icon.
fn button_impl(ui: &mut Ui, icon: Option<Icon>, text: &str, accent: bool, enabled: bool) -> Response {
    let p = palette(ui);
    let font = FontId::proportional(14.0);
    let text_color = match (accent, enabled) {
        (true, true) => p.on_accent,
        (true, false) => {
            if p.dark {
                Color32::from_white_alpha(135)
            } else {
                Color32::WHITE
            }
        }
        (false, true) => p.text,
        (false, false) => p.text_disabled,
    };
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, text_color);
    let icon_galley = icon.map(|icon| {
        let glyph = icon.glyph(fluent_icons(ui)).to_owned();
        ui.painter()
            .layout_no_wrap(glyph, FontId::new(16.0, FontFamily::Name(ICONS.into())), text_color)
    });
    let icon_width = icon_galley.as_ref().map_or(0.0, |g| g.size().x + 8.0);
    let size = egui::vec2(
        (icon_width + galley.size().x + 24.0).max(if text.is_empty() { 32.0 } else { 80.0 }),
        32.0,
    );
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(size, sense);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, text));
    if ui.is_rect_visible(rect) {
        let pressed = response.is_pointer_button_down_on();
        let hovered = response.hovered() && enabled;
        let (fill, stroke) = if accent {
            let fill = match (enabled, pressed, hovered) {
                (false, ..) => {
                    if p.dark {
                        Color32::from_white_alpha(40)
                    } else {
                        Color32::from_black_alpha(55)
                    }
                }
                (_, true, _) => p.accent.gamma_multiply(0.8),
                (_, _, true) => p.accent_hover,
                _ => p.accent,
            };
            (fill, Stroke::NONE)
        } else {
            let fill = match (enabled, pressed, hovered) {
                (false, ..) => p.control_pressed,
                (_, true, _) => p.control_pressed,
                (_, _, true) => p.control_hover,
                _ => p.control,
            };
            (fill, ui.visuals().widgets.inactive.bg_stroke)
        };
        let painter = ui.painter();
        painter.rect(rect, 4, fill, stroke, StrokeKind::Inside);
        let content_width = icon_width + galley.size().x;
        let mut x = rect.center().x - content_width / 2.0;
        if let Some(icon_galley) = icon_galley {
            let pos = egui::pos2(x, rect.center().y - icon_galley.mesh_bounds.center().y);
            x += icon_galley.size().x + 8.0;
            painter.galley(pos, icon_galley, text_color);
        }
        let text_color = if pressed && !accent { p.text_secondary } else { text_color };
        let top = text_top(painter, FontId::proportional(14.0), rect.center().y);
        painter.galley(egui::pos2(x, top), galley, text_color);
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

pub fn button(ui: &mut Ui, icon: Option<Icon>, text: &str) -> Response {
    button_impl(ui, icon, text, false, true)
}

pub fn button_enabled(ui: &mut Ui, enabled: bool, icon: Option<Icon>, text: &str) -> Response {
    button_impl(ui, icon, text, false, enabled)
}

pub fn accent_button(ui: &mut Ui, enabled: bool, icon: Option<Icon>, text: &str) -> Response {
    button_impl(ui, icon, text, true, enabled)
}

/// Fluent ToggleSwitch: 40×20 track, with "On"/"Off" beside it like WinUI. `name` is what a
/// screen reader calls it.
pub fn toggle(ui: &mut Ui, name: &str, enabled: bool, on: &mut bool) -> Response {
    let p = palette(ui);
    let label_width = 28.0;
    let (rect, mut response) = ui.allocate_exact_size(
        egui::vec2(40.0 + 12.0 + label_width, 32.0),
        if enabled { Sense::click() } else { Sense::hover() },
    );
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, enabled, *on, name));
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_responsive(response.id, *on);
        let track = egui::Rect::from_min_size(egui::pos2(rect.left(), rect.center().y - 10.0), egui::vec2(40.0, 20.0));
        let hovered = response.hovered() && enabled;
        let painter = ui.painter();
        if !enabled {
            painter.rect(
                track,
                10,
                Color32::TRANSPARENT,
                Stroke::new(1.0, p.text_disabled),
                StrokeKind::Inside,
            );
        } else if t > 0.5 {
            painter.rect_filled(track, 10, if hovered { p.accent_hover } else { p.accent });
        } else {
            let fill = if hovered { p.control_hover } else { Color32::TRANSPARENT };
            painter.rect(track, 10, fill, Stroke::new(1.0, p.control_strong_stroke), StrokeKind::Inside);
        }
        let knob_color = match (enabled, t > 0.5) {
            (false, _) => p.text_disabled,
            (true, true) => p.on_accent,
            (true, false) => p.text_secondary,
        };
        let radius = if response.is_pointer_button_down_on() || hovered {
            7.0
        } else {
            6.0
        };
        let x = egui::lerp((track.left() + 10.0)..=(track.right() - 10.0), t);
        painter.circle_filled(egui::pos2(x, track.center().y), radius, knob_color);
        painter.text(
            egui::pos2(track.right() + 12.0, rect.center().y),
            Align2::LEFT_CENTER,
            if *on { "On" } else { "Off" },
            FontId::proportional(14.0),
            if enabled { p.text } else { p.text_disabled },
        );
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// A NavigationView item: icon, label (hidden when `compact`), optional count badge and the
/// accent selection pill.
pub fn nav_item(ui: &mut Ui, icon: Icon, label: &str, compact: bool, selected: bool, badge: Option<(usize, Color32)>) -> Response {
    let p = palette(ui);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 36.0), Sense::click());
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, selected, label));
    let label = if compact { "" } else { label };
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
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
        painter.text(
            egui::pos2(rect.left() + 16.0, rect.center().y),
            Align2::LEFT_CENTER,
            icon.glyph(fluent_icons(ui)),
            FontId::new(16.0, FontFamily::Name(ICONS.into())),
            p.text,
        );
        painter.text(
            egui::pos2(rect.left() + 48.0, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(14.0),
            p.text,
        );
        if let Some((count, color)) = badge.filter(|(count, _)| *count > 0) {
            info_badge(painter, egui::pos2(rect.right() - 12.0, rect.center().y), count, color, p);
        }
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Fluent InfoBadge: a count in a filled pill, right-aligned on `right_center`.
fn info_badge(painter: &egui::Painter, right_center: egui::Pos2, count: usize, color: Color32, p: Palette) {
    let text = if count > 99 { "99+".to_owned() } else { count.to_string() };
    let galley = painter.layout_no_wrap(text, FontId::new(11.0, FontFamily::Name(SEMIBOLD.into())), p.on_accent);
    let width = (galley.size().x + 10.0).max(16.0);
    let rect = egui::Rect::from_min_max(
        egui::pos2(right_center.x - width, right_center.y - 8.0),
        egui::pos2(right_center.x, right_center.y + 8.0),
    );
    painter.rect_filled(rect, 8, color);
    let on = if p.dark { Color32::BLACK } else { Color32::WHITE };
    let top = text_top(painter, FontId::new(11.0, FontFamily::Name(SEMIBOLD.into())), rect.center().y);
    painter.galley(egui::pos2(rect.center().x - galley.size().x / 2.0, top), galley, on);
}

/// A tinted label pill, e.g. a severity.
/// Sized up front so wrapped rows move it to the next line whole.
pub fn badge(ui: &mut Ui, text: &str, color: Color32) {
    let p = palette(ui);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), FontId::new(12.0, FontFamily::Name(SEMIBOLD.into())), color);
    let (rect, response) = ui.allocate_exact_size(galley.size() + egui::vec2(12.0, 4.0), Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, text));
    if ui.is_rect_visible(rect) {
        ui.painter()
            .rect_filled(rect, 4, color.gamma_multiply(if p.dark { 0.18 } else { 0.12 }));
        let top = text_top(ui.painter(), FontId::new(12.0, FontFamily::Name(SEMIBOLD.into())), rect.center().y);
        ui.painter()
            .galley(egui::pos2(rect.center().x - galley.size().x / 2.0, top), galley, color);
    }
}

/// A Fluent card: `CardBackgroundFillColorDefault` with its stroke and 8px corners.
pub fn card(p: &Palette) -> Frame {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.card_stroke_visible()))
        .corner_radius(8)
        .inner_margin(Margin::same(16))
}

impl Palette {
    /// The card stroke as seen against the layer; dark cards need the lighter edge to show.
    pub fn card_stroke_visible(&self) -> Color32 {
        if self.dark {
            Color32::from_white_alpha(14)
        } else {
            self.card_stroke
        }
    }
}

/// Section header above a group of settings cards (`BodyStrongTextBlockStyle`).
pub fn group_header(ui: &mut Ui, text: &str) {
    ui.add_space(16.0);
    ui.label(semibold(text, 14.0));
    ui.add_space(2.0);
}

/// A SettingsCard: optional icon, header and description on the left, a control on the right.
pub fn settings_card(ui: &mut Ui, icon: Option<Icon>, header: &str, description: &str, control: impl FnOnce(&mut Ui)) {
    settings_card_with_body(ui, icon, header, description, control, None::<fn(&mut Ui)>);
}

/// A SettingsCard with content below its header row (a list editor, say).
pub fn settings_card_with_body(
    ui: &mut Ui,
    icon: Option<Icon>,
    header: &str,
    description: &str,
    control: impl FnOnce(&mut Ui),
    body: Option<impl FnOnce(&mut Ui)>,
) {
    let p = palette(ui);
    card(&p).corner_radius(4).inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.set_min_height(44.0);
        ui.horizontal(|ui| {
            ui.set_min_height(44.0);
            if let Some(icon) = icon {
                ui.add_space(4.0);
                ui.label(icon_text(ui, icon, 20.0).color(p.text));
                ui.add_space(12.0);
            }
            let control_width = 340.0f32.min(ui.available_width() * 0.5);
            let text_width = (ui.available_width() - control_width - 16.0).max(80.0);
            ui.vertical(|ui| {
                ui.set_width(text_width);
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.add(egui::Label::new(RichText::new(header).color(p.text)).wrap());
                if !description.is_empty() {
                    ui.add(egui::Label::new(RichText::new(description).size(12.0).color(p.text_secondary)).wrap());
                }
            });
            ui.add_space(16.0);
            ui.with_layout(Layout::right_to_left(Align::Center), control);
        });
        if let Some(body) = body {
            ui.add_space(8.0);
            body(ui);
        }
    });
    ui.add_space(4.0);
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Note {
    Success,
    Error,
}

/// The close button's icon where there is no Fluent icon font.
pub const CLOSE_GLYPH: &str = "✖";

/// Fluent InfoBar: a tinted strip with a status icon and message.
pub fn info_bar(ui: &mut Ui, severity: Note, message: &str) -> bool {
    let p = palette(ui);
    let (fill, color, icon) = match severity {
        Note::Success => (p.success_bg, p.success, Icon::Success),
        Note::Error => (p.critical_bg, p.critical, Icon::Error),
    };
    let mut close = false;
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, p.card_stroke))
        .corner_radius(4)
        .inner_margin(Margin::symmetric(14, 8))
        .show(ui, |ui| {
            // The text is laid out first, as the row is as high as it needs: egui can't centre
            // text that wraps in a row whose height isn't known yet.
            const ICON: f32 = 28.0;
            const CLOSE: f32 = 32.0;
            let width = ui.available_width();
            let font = FontId::proportional(14.0);
            let galley = ui
                .painter()
                .layout(message.to_owned(), font.clone(), p.text, width - ICON - CLOSE - 8.0);
            let (row, _) = ui.allocate_exact_size(egui::vec2(width, galley.size().y.max(CLOSE)), Sense::hover());
            let glyph = icon.glyph(fluent_icons(ui));
            let icon_font = FontId::new(16.0, FontFamily::Name(ICONS.into()));
            ui.painter()
                .text(egui::pos2(row.left(), row.center().y), Align2::LEFT_CENTER, glyph, icon_font, color);
            // One line is centred on its capitals, like a button's; more lines as a block.
            let top = if galley.rows.len() == 1 {
                text_top(ui.painter(), font, row.center().y)
            } else {
                row.center().y - galley.size().y / 2.0
            };
            let text = egui::Rect::from_min_size(egui::pos2(row.left() + ICON, top), galley.size());
            ui.allocate_rect(text, Sense::hover())
                .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, message));
            ui.painter().galley(text.min, galley, p.text);
            let glyph = if fluent_icons(ui) { "\u{E711}" } else { CLOSE_GLYPH };
            let close_button = egui::Button::new(RichText::new(glyph).font(FontId::new(12.0, FontFamily::Name(ICONS.into())))).frame(false);
            let at = egui::Rect::from_center_size(egui::pos2(row.right() - CLOSE / 2.0, row.center().y), Vec2::splat(CLOSE));
            close = ui
                .put(at, close_button)
                .accessible_name("Dismiss")
                .on_hover_text("Dismiss")
                .clicked();
        });
    close
}

/// The rounded content surface that sits over the backdrop, right of the navigation pane.
pub fn paint_layer(ui: &Ui, rect: egui::Rect, backdrop: bool) {
    let p = palette(ui);
    let fill = if backdrop { p.layer } else { p.layer_solid };
    // Extend past the window's right and bottom edges so only the top-left corner shows.
    let rect = egui::Rect::from_min_max(rect.min, rect.max + egui::vec2(2.0, 2.0));
    let radius = CornerRadius {
        nw: 8,
        ne: 0,
        sw: 0,
        se: 0,
    };
    ui.painter()
        .rect(rect, radius, fill, Stroke::new(1.0, p.card_stroke_visible()), StrokeKind::Inside);
}
