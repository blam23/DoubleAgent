//! Fluent Design look: WinUI 3 colour tokens, the system accent colour, Segoe UI Variable
//! (or the closest system font elsewhere), Segoe Fluent Icons and the Mica backdrop.

use doubleagent::config::GuiTheme;
use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontTweak, Margin, Shadow, Stroke, Theme};
use std::path::Path;
use std::sync::Arc;

/// Semibold text (`BodyStrong` in the Fluent type ramp).
pub const SEMIBOLD: &str = "semibold";
/// Semibold text at display optical size, for titles.
pub const DISPLAY: &str = "display";
/// Segoe Fluent Icons, or emoji fallbacks where it isn't installed.
pub const ICONS: &str = "icons";

/// WinUI 3 theme resources for one theme. Names follow `Common_themeresources_any.xaml`.
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub dark: bool,
    pub text: Color32,
    pub text_secondary: Color32,
    pub text_tertiary: Color32,
    pub text_disabled: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_text: Color32,
    pub on_accent: Color32,
    pub control: Color32,
    pub control_hover: Color32,
    pub control_pressed: Color32,
    pub control_strong_stroke: Color32,
    pub input_active: Color32,
    pub subtle_hover: Color32,
    pub subtle_pressed: Color32,
    pub card: Color32,
    pub card_secondary: Color32,
    pub card_stroke: Color32,
    pub divider: Color32,
    /// Window background when no backdrop material is available.
    pub base: Color32,
    /// The content area over the backdrop (`LayerFillColorDefault`).
    pub layer: Color32,
    /// The content area when there is no backdrop.
    pub layer_solid: Color32,
    pub flyout: Color32,
    pub surface_stroke: Color32,
    pub smoke: Color32,
    pub code: Color32,
    pub critical: Color32,
    pub critical_bg: Color32,
    pub caution: Color32,
    pub success: Color32,
    pub success_bg: Color32,
    pub attention: Color32,
    /// Severity scale: muted yellow (low) through amber and orange to deep red (critical).
    pub sev_low: Color32,
    pub sev_medium: Color32,
    pub sev_high: Color32,
    pub sev_critical: Color32,
    pub neutral: Color32,
}

const fn argb(argb: u32) -> Color32 {
    let [a, r, g, b] = argb.to_be_bytes();
    // Token alphas are straight (unmultiplied) alpha.
    Color32::from_rgba_unmultiplied_const(r, g, b, a)
}

/// The seven shades Windows derives from the accent colour: light 3..1, base, dark 1..3.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AccentShades([Color32; 7]);

impl AccentShades {
    /// DoubleAgent's jade, used where the OS doesn't offer an accent colour.
    pub const JADE: AccentShades = AccentShades([
        Color32::from_rgb(0xA6, 0xE6, 0xCC),
        Color32::from_rgb(0x7E, 0xD6, 0xB2),
        Color32::from_rgb(0x5C, 0xC2, 0x9A),
        Color32::from_rgb(0x4A, 0xAD, 0x88),
        Color32::from_rgb(0x2F, 0x8C, 0x69),
        Color32::from_rgb(0x1F, 0x6B, 0x50),
        Color32::from_rgb(0x12, 0x4A, 0x37),
    ]);

    fn light(self, n: usize) -> Color32 {
        self.0[3 - n]
    }

    fn dark(self, n: usize) -> Color32 {
        self.0[3 + n]
    }

    /// The system accent colour (Windows), or jade.
    pub fn system() -> Self {
        #[cfg(windows)]
        if let Some(shades) = windows_accent() {
            return shades;
        }
        Self::JADE
    }
}

/// `AccentPalette` holds eight RGBA entries: light 3..1, base, dark 1..3 and one unused.
#[cfg(windows)]
fn windows_accent() -> Option<AccentShades> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_BINARY};
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (key, value) = (
        wide(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent"),
        wide("AccentPalette"),
    );
    let mut data = [0u8; 32];
    let mut len = data.len() as u32;
    // SAFETY: NUL-terminated strings; `data` is writable for `len` bytes.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_BINARY,
            std::ptr::null_mut(),
            data.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (status == ERROR_SUCCESS && len >= 28).then(|| {
        AccentShades(std::array::from_fn(|i| {
            Color32::from_rgb(data[i * 4], data[i * 4 + 1], data[i * 4 + 2])
        }))
    })
}

impl Palette {
    pub fn new(dark: bool, accent: AccentShades) -> Self {
        if dark {
            Self {
                dark,
                text: argb(0xFFFFFFFF),
                text_secondary: argb(0xC5FFFFFF),
                text_tertiary: argb(0x87FFFFFF),
                text_disabled: argb(0x5DFFFFFF),
                accent: accent.light(2),
                accent_hover: accent.light(2).gamma_multiply(0.9),
                accent_text: accent.light(3),
                on_accent: argb(0xFF000000),
                control: argb(0x0FFFFFFF),
                control_hover: argb(0x15FFFFFF),
                control_pressed: argb(0x08FFFFFF),
                control_strong_stroke: argb(0x8BFFFFFF),
                input_active: argb(0xB31E1E1E),
                subtle_hover: argb(0x0FFFFFFF),
                subtle_pressed: argb(0x0AFFFFFF),
                card: argb(0x0DFFFFFF),
                card_secondary: argb(0x08FFFFFF),
                card_stroke: argb(0x19000000),
                divider: argb(0x15FFFFFF),
                base: argb(0xFF202020),
                layer: argb(0x4C3A3A3A),
                layer_solid: argb(0xFF272727),
                flyout: argb(0xFF2C2C2C),
                surface_stroke: argb(0x66757575),
                smoke: argb(0x4D000000),
                code: argb(0x4D000000),
                critical: argb(0xFFFF99A4),
                critical_bg: argb(0xFF442726),
                caution: argb(0xFFFCE100),
                success: argb(0xFF6CCB5F),
                success_bg: argb(0xFF393D1B),
                attention: argb(0xFF60CDFF),
                sev_low: argb(0xFFE6D785),
                sev_medium: argb(0xFFFFC447),
                sev_high: argb(0xFFFF8F4D),
                sev_critical: argb(0xFFE5484D),
                neutral: argb(0xFFADADAD),
            }
        } else {
            Self {
                dark,
                text: argb(0xE4000000),
                text_secondary: argb(0x9E000000),
                text_tertiary: argb(0x72000000),
                text_disabled: argb(0x5C000000),
                accent: accent.dark(1),
                accent_hover: accent.dark(1).gamma_multiply(0.9),
                accent_text: accent.dark(2),
                on_accent: argb(0xFFFFFFFF),
                control: argb(0xB3FFFFFF),
                control_hover: argb(0x80F9F9F9),
                control_pressed: argb(0x4DF9F9F9),
                control_strong_stroke: argb(0x72000000),
                input_active: argb(0xFFFFFFFF),
                subtle_hover: argb(0x09000000),
                subtle_pressed: argb(0x06000000),
                card: argb(0xB3FFFFFF),
                card_secondary: argb(0x80F6F6F6),
                card_stroke: argb(0x0F000000),
                divider: argb(0x0F000000),
                base: argb(0xFFF3F3F3),
                layer: argb(0x80FFFFFF),
                layer_solid: argb(0xFFF9F9F9),
                flyout: argb(0xFFFCFCFC),
                surface_stroke: argb(0x66757575),
                smoke: argb(0x4D000000),
                code: argb(0x0A000000),
                critical: argb(0xFFC42B1C),
                critical_bg: argb(0xFFFDE7E9),
                caution: argb(0xFF9D5D00),
                success: argb(0xFF0F7B0F),
                success_bg: argb(0xFFDFF6DD),
                attention: argb(0xFF005FB7),
                sev_low: argb(0xFF8F7D00),
                sev_medium: argb(0xFFB36B00),
                sev_high: argb(0xFFC2410C),
                sev_critical: argb(0xFF9B1C1C),
                neutral: argb(0xFF616161),
            }
        }
    }

    /// The control stroke with its slightly darker bottom edge folded in, as one colour.
    fn control_border(&self) -> Stroke {
        Stroke::new(1.0, if self.dark { argb(0x18FFFFFF) } else { argb(0x29000000) })
    }
}

/// The palette for the theme egui is currently showing.
pub fn palette(ctx: &egui::Context) -> Palette {
    let dark = ctx.theme() == Theme::Dark;
    ctx.data(|d| d.get_temp::<[Palette; 2]>(egui::Id::NULL))
        .map(|[light, dark_palette]| if dark { dark_palette } else { light })
        .unwrap_or_else(|| Palette::new(dark, AccentShades::JADE))
}

/// Install fonts and both theme styles. Call once at startup.
pub fn install(ctx: &egui::Context, choice: GuiTheme) -> bool {
    let icons = install_fonts(ctx);
    set_choice(ctx, choice);
    let accent = AccentShades::system();
    let palettes = [Palette::new(false, accent), Palette::new(true, accent)];
    ctx.data_mut(|d| d.insert_temp(egui::Id::NULL, palettes));
    ctx.style_mut_of(Theme::Light, |style| apply(style, &palettes[0]));
    ctx.style_mut_of(Theme::Dark, |style| apply(style, &palettes[1]));
    icons
}

pub fn set_choice(ctx: &egui::Context, choice: GuiTheme) {
    ctx.set_theme(match choice {
        GuiTheme::System => egui::ThemePreference::System,
        GuiTheme::Light => egui::ThemePreference::Light,
        GuiTheme::Dark => egui::ThemePreference::Dark,
    });
}

fn apply(style: &mut egui::Style, p: &Palette) {
    use egui::{FontId, TextStyle};
    style.text_styles = [
        (TextStyle::Small, FontId::proportional(12.0)),
        (TextStyle::Body, FontId::proportional(14.0)),
        (TextStyle::Button, FontId::proportional(14.0)),
        (TextStyle::Monospace, FontId::monospace(13.0)),
        (TextStyle::Heading, FontId::new(20.0, FontFamily::Name(DISPLAY.into()))),
    ]
    .into();
    let spacing = &mut style.spacing;
    spacing.item_spacing = egui::vec2(8.0, 8.0);
    spacing.button_padding = egui::vec2(11.0, 5.0);
    spacing.interact_size = egui::vec2(40.0, 32.0);
    spacing.window_margin = Margin::same(24);
    spacing.menu_margin = Margin::same(4);
    spacing.combo_width = 120.0;
    spacing.icon_width = 20.0;
    spacing.icon_width_inner = 12.0;
    spacing.icon_spacing = 8.0;
    spacing.scroll = egui::style::ScrollStyle::floating();
    spacing.scroll.bar_width = 6.0;
    style.interaction.selectable_labels = false;

    let v = &mut style.visuals;
    v.dark_mode = p.dark;
    v.override_text_color = None;
    v.panel_fill = Color32::TRANSPARENT;
    v.window_fill = p.flyout;
    v.window_stroke = Stroke::new(1.0, p.surface_stroke);
    v.window_corner_radius = CornerRadius::same(8);
    v.window_shadow = Shadow {
        offset: [0, 8],
        blur: 32,
        spread: 0,
        color: Color32::from_black_alpha(if p.dark { 110 } else { 50 }),
    };
    v.popup_shadow = Shadow {
        offset: [0, 4],
        blur: 16,
        spread: 0,
        color: Color32::from_black_alpha(if p.dark { 90 } else { 36 }),
    };
    v.menu_corner_radius = CornerRadius::same(8);
    v.faint_bg_color = p.card_secondary;
    v.extreme_bg_color = p.input_active;
    v.text_edit_bg_color = Some(p.control);
    v.code_bg_color = p.code;
    v.hyperlink_color = p.accent_text;
    v.warn_fg_color = p.caution;
    v.error_fg_color = p.critical;
    v.selection.bg_fill = p.accent.gamma_multiply(0.45);
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.striped = false;
    v.button_frame = true;
    v.collapsing_header_frame = false;
    v.indent_has_left_vline = false;
    v.handle_shape = egui::style::HandleShape::Circle;

    let border = p.control_border();
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.card;
    w.noninteractive.weak_bg_fill = p.card;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.divider);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    for (state, fill, text) in [
        (&mut w.inactive, p.control, p.text),
        (&mut w.hovered, p.control_hover, p.text),
        (&mut w.active, p.control_pressed, p.text_secondary),
        (&mut w.open, p.control_pressed, p.text),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.bg_stroke = border;
        state.fg_stroke = Stroke::new(1.0, text);
        state.expansion = 0.0;
    }
    for state in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
        state.corner_radius = CornerRadius::same(4);
    }
}

/// System font files to try, best first: (regular, semibold or `None` for a variable font).
fn ui_font_candidates() -> &'static [(&'static str, Option<&'static str>)] {
    if cfg!(windows) {
        &[
            ("C:/Windows/Fonts/SegUIVar.ttf", None),
            ("C:/Windows/Fonts/segoeui.ttf", Some("C:/Windows/Fonts/seguisb.ttf")),
        ]
    } else if cfg!(target_os = "macos") {
        &[("/System/Library/Fonts/SFNS.ttf", None)]
    } else {
        &[
            ("/usr/share/fonts/truetype/inter/InterVariable.ttf", None),
            ("/usr/share/fonts/inter/InterVariable.ttf", None),
            ("/usr/share/fonts/opentype/inter/InterVariable.ttf", None),
            (
                "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
                Some("/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf"),
            ),
            (
                "/usr/share/fonts/noto/NotoSans-Regular.ttf",
                Some("/usr/share/fonts/noto/NotoSans-SemiBold.ttf"),
            ),
            (
                "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
                Some("/usr/share/fonts/google-noto/NotoSans-SemiBold.ttf"),
            ),
            ("/usr/share/fonts/cantarell/Cantarell-VF.otf", None),
            (
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                Some("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
            ),
        ]
    }
}

fn mono_font_candidates() -> &'static [&'static str] {
    if cfg!(windows) {
        &["C:/Windows/Fonts/CascadiaMono.ttf", "C:/Windows/Fonts/consola.ttf"]
    } else if cfg!(target_os = "macos") {
        &["/System/Library/Fonts/SFNSMono.ttf", "/System/Library/Fonts/Menlo.ttc"]
    } else {
        &[
            "/usr/share/fonts/truetype/cascadia-code/CascadiaMono.ttf",
            "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ]
    }
}

fn icon_font_candidates() -> &'static [&'static str] {
    if cfg!(windows) {
        &["C:/Windows/Fonts/SegoeIcons.ttf", "C:/Windows/Fonts/segmdl2.ttf"]
    } else {
        &[]
    }
}

fn read(path: &str) -> Option<Vec<u8>> {
    std::fs::read(Path::new(path)).ok()
}

/// Regular, semibold and display faces from the first candidate that exists.
fn ui_fonts() -> Option<[FontData; 3]> {
    ui_font_candidates().iter().find_map(|&(regular, semibold)| {
        let bytes = read(regular)?;
        let axes = FontData::from_owned(bytes.clone()).variation_axes();
        let has = |tag: &[u8; 4]| axes.iter().any(|axis| axis.tag.to_be_bytes() == *tag);
        let with = |coords: &[(&[u8; 4], f32)]| {
            let coords = coords.iter().filter(|(tag, _)| has(tag)).map(|&(tag, value)| (tag, value));
            FontData::from_owned(bytes.clone()).tweak(FontTweak {
                coords: egui::epaint::text::VariationCoords::new(coords),
                ..Default::default()
            })
        };
        match semibold.and_then(read) {
            Some(semibold) => Some([
                FontData::from_owned(bytes.clone()),
                FontData::from_owned(semibold.clone()),
                FontData::from_owned(semibold),
            ]),
            None if has(b"wght") => Some([
                with(&[(b"wght", 400.0)]),
                with(&[(b"wght", 600.0)]),
                with(&[(b"wght", 600.0), (b"opsz", 28.0)]),
            ]),
            None => Some([
                FontData::from_owned(bytes.clone()),
                FontData::from_owned(bytes.clone()),
                FontData::from_owned(bytes),
            ]),
        }
    })
}

/// Returns whether an icon font was found.
fn install_fonts(ctx: &egui::Context) -> bool {
    let mut fonts = FontDefinitions::default();
    let fallbacks = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let mut family = |name: &str, first: Option<(&str, FontData)>| {
        let mut list = fallbacks.clone();
        if let Some((key, data)) = first {
            fonts.font_data.insert(key.to_owned(), Arc::new(data));
            list.insert(0, key.to_owned());
        }
        fonts.families.insert(FontFamily::Name(name.into()), list);
    };
    let [regular, semibold, display] = match ui_fonts() {
        Some([r, s, d]) => [Some(r), Some(s), Some(d)],
        None => [None, None, None],
    };
    family(SEMIBOLD, semibold.map(|d| ("ui-semibold", d)));
    family(DISPLAY, display.map(|d| ("ui-display", d)));
    let icon_font = icon_font_candidates().iter().find_map(|p| read(p));
    let has_icons = icon_font.is_some();
    family(ICONS, icon_font.map(|bytes| ("ui-icons", FontData::from_owned(bytes))));
    if let Some(regular) = regular {
        fonts.font_data.insert("ui-regular".into(), Arc::new(regular));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "ui-regular".into());
    }
    if let Some(mono) = mono_font_candidates().iter().find_map(|p| read(p)) {
        fonts.font_data.insert("ui-mono".into(), Arc::new(FontData::from_owned(mono)));
        fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "ui-mono".into());
    }
    ctx.set_fonts(fonts);
    has_icons
}

/// Icons as (Segoe Fluent Icons code point, fallback for systems without it). The fallbacks are
/// in the fonts bundled outside Windows, as system fonts differ in what they have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Shield,
    Package,
    Settings,
    Refresh,
    Pause,
    Play,
    Power,
    Folder,
    OpenFolder,
    Document,
    Warning,
    Error,
    Info,
    Success,
    Save,
    Undo,
    Download,
    Upload,
    Reset,
    Ringer,
    Lock,
    Unlock,
    Delete,
}

impl Icon {
    #[cfg(test)]
    const ALL: [Icon; 23] = [
        Icon::Shield,
        Icon::Package,
        Icon::Settings,
        Icon::Refresh,
        Icon::Pause,
        Icon::Play,
        Icon::Power,
        Icon::Folder,
        Icon::OpenFolder,
        Icon::Document,
        Icon::Warning,
        Icon::Error,
        Icon::Info,
        Icon::Success,
        Icon::Save,
        Icon::Undo,
        Icon::Download,
        Icon::Upload,
        Icon::Reset,
        Icon::Ringer,
        Icon::Lock,
        Icon::Unlock,
        Icon::Delete,
    ];

    pub fn glyph(self, fluent: bool) -> &'static str {
        let (segoe, fallback) = match self {
            Icon::Shield => ("\u{EA18}", "🛡"),
            Icon::Package => ("\u{E7B8}", "📦"),
            Icon::Settings => ("\u{E713}", "⚙"),
            Icon::Refresh => ("\u{E72C}", "🔄"),
            Icon::Pause => ("\u{E769}", "⏸"),
            Icon::Play => ("\u{E768}", "▶"),
            Icon::Power => ("\u{E7E8}", "✖"),
            Icon::Folder => ("\u{E8B7}", "🗀"),
            Icon::OpenFolder => ("\u{ED25}", "🗁"),
            Icon::Document => ("\u{E8A5}", "🗋"),
            Icon::Warning => ("\u{E7BA}", "⚠"),
            Icon::Error => ("\u{EB90}", "⊗"),
            Icon::Info => ("\u{E946}", "ℹ"),
            Icon::Success => ("\u{E930}", "✔"),
            Icon::Save => ("\u{E74E}", "💾"),
            Icon::Undo => ("\u{E7A7}", "⟲"),
            Icon::Download => ("\u{E896}", "⮋"),
            Icon::Upload => ("\u{E898}", "⮉"),
            Icon::Reset => ("\u{E72C}", "⟲"),
            Icon::Ringer => ("\u{EA8F}", "🔔"),
            Icon::Lock => ("\u{E72E}", "🔒"),
            Icon::Unlock => ("\u{E785}", "🔓"),
            Icon::Delete => ("\u{E74D}", "🗑"),
        };
        if fluent {
            segoe
        } else {
            fallback
        }
    }
}

/// Whether the OS backdrop material (Mica, or vibrancy on macOS) is behind the window.
pub fn apply_backdrop<W: raw_window_handle::HasWindowHandle>(window: &W, dark: bool) -> bool {
    #[cfg(windows)]
    {
        window_vibrancy::apply_mica(window, Some(dark)).is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        let _ = dark;
        window_vibrancy::apply_vibrancy(window, window_vibrancy::NSVisualEffectMaterial::Sidebar, None, None).is_ok()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (window, dark);
        false
    }
}

/// The OS can draw a backdrop material behind a transparent window here.
pub const BACKDROP_PLATFORM: bool = cfg!(any(windows, target_os = "macos"));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_fonts_have_every_fallback_icon() {
        // Without eframe there are no system fonts to fall back on.
        let ctx = egui::Context::default();
        ctx.run_ui(egui::RawInput::default(), |_| {}).textures_delta.clear();
        let font = egui::FontId::proportional(16.0);
        let missing: Vec<_> = Icon::ALL
            .iter()
            .map(|icon| (*icon, icon.glyph(false)))
            .chain([(Icon::Error, super::super::widgets::CLOSE_GLYPH)])
            .filter(|(_, glyph)| !ctx.fonts_mut(|f| f.has_glyphs(&font, glyph)))
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
    }
}
