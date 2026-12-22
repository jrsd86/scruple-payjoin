//! Design tokens, Obsidian Sage (dark) and Apothecary Paper (light) palettes,
//! and crisp system font setup for `scruple-gui`.

use std::fs;
use std::sync::Arc;

use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Shadow, Stroke, TextStyle};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    Dark,
    Light,
}

impl ThemeMode {
    pub fn toggle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }

    pub fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }
}

/// Complete semantic color palette for Scruple's UI.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub dark: bool,

    // Surfaces (ordered from deepest canvas to highest interactive elevation)
    pub bg_canvas: Color32,
    pub bg_sidebar: Color32,
    pub bg_card: Color32,
    pub bg_elevated: Color32,
    pub bg_inset: Color32,
    pub bg_hover: Color32,
    pub bg_active: Color32,
    pub bg_stripe: Color32,

    // Hairline borders
    pub border_subtle: Color32,
    pub border_default: Color32,
    pub border_strong: Color32,

    // Typography
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub text_on_accent: Color32,

    // Brand accent (Scruple Sage #78A47B)
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_active: Color32,
    pub accent_tint: Color32,
    pub accent_border: Color32,

    // Semantic accents
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
    pub info: Color32,
    pub cyan: Color32,

    // Modal scrim & shadows
    pub scrim: Color32,
    pub shadow_color: Color32,
}

impl Palette {
    pub const DARK: Self = Self {
        dark: true,

        bg_canvas: Color32::from_rgb(11, 14, 13),
        bg_sidebar: Color32::from_rgb(15, 19, 17),
        bg_card: Color32::from_rgb(20, 25, 23),
        bg_elevated: Color32::from_rgb(26, 33, 30),
        bg_inset: Color32::from_rgb(13, 17, 15),
        bg_hover: Color32::from_rgb(28, 35, 32),
        bg_active: Color32::from_rgb(35, 44, 40),
        bg_stripe: Color32::from_rgb(16, 21, 19),

        border_subtle: Color32::from_rgb(31, 39, 35),
        border_default: Color32::from_rgb(41, 51, 46),
        border_strong: Color32::from_rgb(56, 70, 63),

        text_primary: Color32::from_rgb(236, 241, 238),
        text_secondary: Color32::from_rgb(156, 170, 162),
        text_muted: Color32::from_rgb(104, 118, 110),
        text_on_accent: Color32::from_rgb(12, 18, 13),

        accent: Color32::from_rgb(120, 164, 123), // #78A47B (brand SVG)
        accent_hover: Color32::from_rgb(139, 184, 142), // #8BB88E
        accent_active: Color32::from_rgb(102, 144, 105),
        accent_tint: Color32::from_rgba_premultiplied(18, 28, 20, 255),
        accent_border: Color32::from_rgb(76, 110, 79),

        success: Color32::from_rgb(88, 206, 134),
        warning: Color32::from_rgb(236, 187, 88),
        danger: Color32::from_rgb(238, 108, 114),
        info: Color32::from_rgb(120, 164, 248),
        cyan: Color32::from_rgb(98, 200, 222),

        scrim: Color32::from_rgba_premultiplied(3, 5, 4, 178),
        shadow_color: Color32::from_rgba_premultiplied(0, 0, 0, 110),
    };

    pub const LIGHT: Self = Self {
        dark: false,

        bg_canvas: Color32::from_rgb(244, 246, 244),
        bg_sidebar: Color32::from_rgb(235, 239, 236),
        bg_card: Color32::from_rgb(255, 255, 255),
        bg_elevated: Color32::from_rgb(249, 250, 249),
        bg_inset: Color32::from_rgb(243, 246, 244),
        bg_hover: Color32::from_rgb(230, 236, 232),
        bg_active: Color32::from_rgb(218, 227, 221),
        bg_stripe: Color32::from_rgb(248, 250, 248),

        border_subtle: Color32::from_rgb(225, 231, 226),
        border_default: Color32::from_rgb(205, 214, 207),
        border_strong: Color32::from_rgb(176, 189, 180),

        text_primary: Color32::from_rgb(22, 29, 25),
        text_secondary: Color32::from_rgb(82, 96, 88),
        text_muted: Color32::from_rgb(126, 140, 132),
        text_on_accent: Color32::from_rgb(255, 255, 255),

        accent: Color32::from_rgb(86, 134, 90),
        accent_hover: Color32::from_rgb(72, 118, 76),
        accent_active: Color32::from_rgb(60, 102, 64),
        accent_tint: Color32::from_rgb(233, 242, 234),
        accent_border: Color32::from_rgb(154, 190, 157),

        success: Color32::from_rgb(30, 142, 78),
        warning: Color32::from_rgb(178, 122, 20),
        danger: Color32::from_rgb(204, 58, 66),
        info: Color32::from_rgb(54, 108, 214),
        cyan: Color32::from_rgb(24, 134, 158),

        scrim: Color32::from_rgba_premultiplied(7, 11, 9, 115),
        shadow_color: Color32::from_rgba_premultiplied(2, 4, 3, 28),
    };

    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self::DARK,
            ThemeMode::Light => Self::LIGHT,
        }
    }

    pub fn tint(&self, color: Color32) -> Color32 {
        let alpha = if self.dark { 32 } else { 26 };
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
    }

    pub fn tint_border(&self, color: Color32) -> Color32 {
        let alpha = if self.dark { 82 } else { 78 };
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
    }
}

pub fn font_semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}

pub fn font_bold() -> FontFamily {
    FontFamily::Name("bold".into())
}

/// Load crisp native system fonts (Inter / Adwaita Sans / Noto Sans + JetBrains Mono)
/// as primary families, with full U+2108 (`℈`) fallback coverage.
pub fn install_modern_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    let sans_regular_candidates = [
        "/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf",
        "/usr/share/fonts/inter/Inter-Regular.ttf",
        "/usr/share/fonts/TTF/Inter-Regular.ttf",
        "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
        "/System/Library/Fonts/SFNS.ttf",
        "/Library/Fonts/SF-Pro-Text-Regular.otf",
        "C:\\Windows\\Fonts\\segoeui.ttf",
    ];
    let sans_medium_candidates = [
        "/usr/share/fonts/inter/Inter-Medium.ttf",
        "/usr/share/fonts/TTF/Inter-Medium.ttf",
        "/usr/share/fonts/noto/NotoSans-Medium.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Medium.ttf",
        "/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf",
        "C:\\Windows\\Fonts\\segoeuib.ttf",
    ];
    let sans_bold_candidates = [
        "/usr/share/fonts/inter/Inter-SemiBold.ttf",
        "/usr/share/fonts/inter/Inter-Bold.ttf",
        "/usr/share/fonts/TTF/Inter-Bold.ttf",
        "/usr/share/fonts/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/liberation/LiberationSans-Bold.ttf",
        "C:\\Windows\\Fonts\\segoeuib.ttf",
    ];
    let mono_candidates = [
        "/usr/share/fonts/TTF/JetBrainsMonoNerdFont-Regular.ttf",
        "/usr/share/fonts/TTF/JetBrainsMono-Regular.ttf",
        "/usr/share/fonts/jetbrains-mono/JetBrainsMono-Regular.ttf",
        "/usr/share/fonts/Adwaita/AdwaitaMono-Regular.ttf",
        "/usr/share/fonts/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/System/Library/Fonts/SFNSMono.ttf",
        "C:\\Windows\\Fonts\\cascadiamono.ttf",
    ];
    let unicode_symbol_candidates = [
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
        "/Library/Fonts/Arial Unicode.ttf",
        "C:\\Windows\\Fonts\\seguisym.ttf",
    ];

    let load_first = |paths: &[&str]| -> Option<Vec<u8>> {
        for p in paths {
            if let Ok(bytes) = fs::read(p) {
                return Some(bytes);
            }
        }
        None
    };

    let mut installed_sans = false;
    if let Some(bytes) = load_first(&sans_regular_candidates) {
        fonts.font_data.insert(
            "ui_sans".into(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "ui_sans".into());
        installed_sans = true;
    }

    let mut semibold_stack: Vec<String> = Vec::new();
    if let Some(bytes) = load_first(&sans_medium_candidates) {
        fonts.font_data.insert(
            "ui_sans_medium".into(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        semibold_stack.push("ui_sans_medium".into());
    } else if installed_sans {
        semibold_stack.push("ui_sans".into());
    }

    let mut bold_stack = Vec::new();
    if let Some(bytes) = load_first(&sans_bold_candidates) {
        fonts.font_data.insert(
            "ui_sans_bold".into(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        bold_stack.push("ui_sans_bold".into());
    } else if !semibold_stack.is_empty() {
        bold_stack.push(semibold_stack[0].clone());
    }

    if let Some(bytes) = load_first(&mono_candidates) {
        fonts.font_data.insert(
            "ui_mono".into(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "ui_mono".into());
    }

    let mut has_unicode = false;
    if let Some(bytes) = load_first(&unicode_symbol_candidates) {
        fonts.font_data.insert(
            "scruple_unicode".into(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .push("scruple_unicode".into());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push("scruple_unicode".into());
        has_unicode = true;
    }

    // Complete named weight stacks with proportional & unicode fallbacks.
    let prop_fallbacks = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    for fallback in &prop_fallbacks {
        if !semibold_stack.contains(fallback) {
            semibold_stack.push(fallback.clone());
        }
        if !bold_stack.contains(fallback) {
            bold_stack.push(fallback.clone());
        }
    }
    if has_unicode {
        if !semibold_stack.iter().any(|f| f == "scruple_unicode") {
            semibold_stack.push("scruple_unicode".into());
        }
        if !bold_stack.iter().any(|f| f == "scruple_unicode") {
            bold_stack.push("scruple_unicode".into());
        }
    }
    fonts.families.insert(font_semibold(), semibold_stack);
    fonts.families.insert(font_bold(), bold_stack);

    ctx.set_fonts(fonts);
}

/// Apply our custom modern desktop theme & spacing tokens to the `egui::Context`.
pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let p = Palette::for_mode(mode);
    let mut style = (*ctx.global_style()).clone();

    // Crisp typography scale
    style.text_styles = [
        (TextStyle::Heading, FontId::new(20.0, font_bold())),
        (TextStyle::Body, FontId::new(13.5, FontFamily::Proportional)),
        (
            TextStyle::Monospace,
            FontId::new(12.5, FontFamily::Monospace),
        ),
        (TextStyle::Button, FontId::new(13.0, font_semibold())),
        (
            TextStyle::Small,
            FontId::new(11.5, FontFamily::Proportional),
        ),
    ]
    .into();

    // Generous, modern spacing & hit targets
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.5);
    style.spacing.window_margin = egui::Margin::same(18);
    style.spacing.menu_margin = egui::Margin::same(8);
    style.spacing.interact_size = egui::vec2(40.0, 28.0);
    style.spacing.slider_width = 160.0;
    style.spacing.combo_width = 140.0;
    style.spacing.scroll = egui::style::ScrollStyle::floating();

    // Visuals
    let mut v = if p.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    v.override_text_color = Some(p.text_primary);
    v.panel_fill = p.bg_canvas;
    v.window_fill = p.bg_card;
    v.faint_bg_color = p.bg_stripe;
    v.extreme_bg_color = p.bg_inset;
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warning;
    v.error_fg_color = p.danger;

    v.window_corner_radius = CornerRadius::same(14);
    v.menu_corner_radius = CornerRadius::same(10);
    v.window_stroke = Stroke::new(1.0, p.border_default);
    v.window_shadow = Shadow {
        offset: [0, 12],
        blur: 32,
        spread: 0,
        color: p.shadow_color,
    };
    v.popup_shadow = Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: p.shadow_color,
    };

    v.selection.bg_fill = p.accent_tint;
    v.selection.stroke = Stroke::new(1.5, p.accent);

    // Non-interactive surfaces (labels, separators)
    v.widgets.noninteractive.bg_fill = p.bg_card;
    v.widgets.noninteractive.weak_bg_fill = p.bg_inset;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border_subtle);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text_secondary);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    // Inactive inputs / buttons
    v.widgets.inactive.bg_fill = p.bg_elevated;
    v.widgets.inactive.weak_bg_fill = p.bg_elevated;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border_default);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text_primary);
    v.widgets.inactive.corner_radius = CornerRadius::same(8);

    // Hovered controls
    v.widgets.hovered.bg_fill = p.bg_hover;
    v.widgets.hovered.weak_bg_fill = p.bg_hover;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.border_strong);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text_primary);
    v.widgets.hovered.corner_radius = CornerRadius::same(8);
    v.widgets.hovered.expansion = 0.0;

    // Active / pressed controls
    v.widgets.active.bg_fill = p.bg_active;
    v.widgets.active.weak_bg_fill = p.bg_active;
    v.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.active.fg_stroke = Stroke::new(1.0, p.text_primary);
    v.widgets.active.corner_radius = CornerRadius::same(8);
    v.widgets.active.expansion = 0.0;

    // Open combo / menu
    v.widgets.open.bg_fill = p.bg_hover;
    v.widgets.open.weak_bg_fill = p.bg_hover;
    v.widgets.open.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.open.fg_stroke = Stroke::new(1.0, p.text_primary);
    v.widgets.open.corner_radius = CornerRadius::same(8);

    v.slider_trailing_fill = true;

    style.visuals = v;
    ctx.set_global_style(style);
}
