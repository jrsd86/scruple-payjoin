//! Hard-locked pixel-track ledger table primitives and two-tone 8-decimal `XSL`
//! tabular formatting for `scruple-gui`.
//!
//! Every column is rendered into an explicit clipped `Rect` via `ui.new_child`,
//! guaranteeing pixel-exact vertical column alignment across rows regardless of
//! label length, badge presence, or digit precision.

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Layout, Pos2, Rect,
    Response, RichText, Sense, Stroke, TextFormat, Ui, Vec2,
};

use scruple::params::{GRAINS_PER_SCRUPLE, SYMBOL, TICKER};

use crate::theme::{font_semibold, Palette};
use crate::ui_kit::scruple_symbol_color;

pub(crate) const LEDGER_COL_GAP: f32 = 14.0;
pub(crate) const LEDGER_PAD_X: f32 = 12.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ColSpec {
    Fixed(f32),
    Flex(f32, f32),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct ColTrack {
    pub x_offset: f32,
    pub width: f32,
    pub align: Align,
}

/// Deterministically resolve `(ColSpec, Align)` column widths across `inner_w`,
/// honoring minimum widths and guaranteeing identical pixel offsets on every row.
pub(crate) fn resolve_tracks(
    inner_w: f32,
    gap: f32,
    specs: &[(ColSpec, Align)],
) -> (Vec<ColTrack>, f32) {
    if specs.is_empty() {
        return (Vec::new(), 0.0);
    }

    let n = specs.len();
    let total_gap = gap * n.saturating_sub(1) as f32;
    let mut fixed_sum = 0.0_f32;
    let mut flex_min_sum = 0.0_f32;

    for (spec, _) in specs {
        match *spec {
            ColSpec::Fixed(w) => fixed_sum += w.max(16.0),
            ColSpec::Flex(_, min_w) => {
                flex_min_sum += min_w.max(32.0);
            }
        }
    }

    let flex_budget = (inner_w - fixed_sum - total_gap).max(flex_min_sum);
    let mut widths = vec![0.0_f32; n];
    let mut active_flex: Vec<(usize, f32, f32)> = Vec::new();
    for (i, (spec, _)) in specs.iter().enumerate() {
        match *spec {
            ColSpec::Fixed(w) => widths[i] = w.max(16.0),
            ColSpec::Flex(weight, min_w) => {
                active_flex.push((i, weight.max(0.01), min_w.max(32.0)));
            }
        }
    }

    let mut rem_budget = flex_budget;
    loop {
        if active_flex.is_empty() {
            break;
        }
        let rem_weight: f32 = active_flex.iter().map(|&(_, w, _)| w).sum();
        let mut frozen_any = false;
        let mut frozen_min = 0.0_f32;
        let mut next_active = Vec::with_capacity(active_flex.len());
        for &(idx, weight, min_w) in &active_flex {
            let share = (rem_budget * (weight / rem_weight)).floor();
            if share < min_w {
                widths[idx] = min_w;
                frozen_min += min_w;
                frozen_any = true;
            } else {
                next_active.push((idx, weight, min_w));
            }
        }
        rem_budget = (rem_budget - frozen_min).max(0.0);
        active_flex = next_active;
        if !frozen_any {
            let last_pos = active_flex.len() - 1;
            let mut allocated = 0.0_f32;
            for (pos, &(idx, weight, min_w)) in active_flex.iter().enumerate() {
                let w = if pos == last_pos {
                    (rem_budget - allocated).max(min_w)
                } else {
                    let share = (rem_budget * (weight / rem_weight)).floor().max(min_w);
                    allocated += share;
                    share
                };
                widths[idx] = w;
            }
            break;
        }
    }

    let mut tracks = Vec::with_capacity(n);
    let mut x = 0.0_f32;
    for (i, &(_, align)) in specs.iter().enumerate() {
        let w = widths[i];
        tracks.push(ColTrack {
            x_offset: x,
            width: w,
            align,
        });
        x += w + gap;
    }
    let total_w = (x - gap).max(0.0);
    (tracks, total_w)
}

/// Render an exact-rect aligned uppercase column header bar with a bottom hairline.
pub(crate) fn render_locked_header(
    ui: &mut Ui,
    p: &Palette,
    tracks: &[ColTrack],
    titles: &[&str],
    total_inner_w: f32,
) {
    let full_w = total_inner_w + LEDGER_PAD_X * 2.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(full_w, 24.0), Sense::hover());

    for (i, track) in tracks.iter().enumerate() {
        let title = titles.get(i).copied().unwrap_or("");
        if title.is_empty() {
            continue;
        }
        let cell_rect = Rect::from_min_size(
            Pos2::new(rect.min.x + LEDGER_PAD_X + track.x_offset, rect.min.y),
            Vec2::new(track.width, 22.0),
        );
        let layout = if track.align == Align::RIGHT {
            Layout::right_to_left(Align::Center)
        } else {
            Layout::left_to_right(Align::Center)
        };
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .id_salt(("locked_hdr", i))
                .max_rect(cell_rect)
                .layout(layout),
        );
        child.set_clip_rect(cell_rect.intersect(ui.clip_rect()));
        child.spacing_mut().interact_size.y = 16.0;
        child.label(
            RichText::new(title.to_uppercase())
                .font(FontId::new(10.5, font_semibold()))
                .color(p.text_muted),
        );
    }

    let y = rect.max.y - 1.0;
    ui.painter().line_segment(
        [
            Pos2::new(rect.min.x + LEDGER_PAD_X, y),
            Pos2::new(rect.max.x - LEDGER_PAD_X, y),
        ],
        Stroke::new(1.0, p.border_subtle),
    );
}

/// Render an interactive locked-column row. Returns the row click/hover `Response`.
/// Interactive child widgets (e.g. copy buttons, checkboxes) sit inside `new_child`
/// sub-UIs and consume pointer clicks independently without triggering `row_resp`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_locked_row(
    ui: &mut Ui,
    p: &Palette,
    row_height: f32,
    total_inner_w: f32,
    selected: bool,
    clickable: bool,
    tracks: &[ColTrack],
    mut render_col: impl FnMut(usize, &mut Ui, Rect),
) -> Response {
    let bg_idx = ui.painter().add(egui::Shape::Noop);
    let full_w = total_inner_w + LEDGER_PAD_X * 2.0;
    let sense = if clickable {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(full_w, row_height), sense);
    let row_resp = if clickable {
        row_resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        row_resp
    };

    let row_id = ui.next_auto_id();
    let pad_y = 2.0;
    let inner_h = (row_height - pad_y * 2.0).max(16.0);
    for (i, track) in tracks.iter().enumerate() {
        let cell_rect = Rect::from_min_size(
            Pos2::new(
                row_rect.min.x + LEDGER_PAD_X + track.x_offset,
                row_rect.min.y + pad_y,
            ),
            Vec2::new(track.width, inner_h),
        );
        let layout = if track.align == Align::RIGHT {
            Layout::right_to_left(Align::Center)
        } else {
            Layout::left_to_right(Align::Center)
        };
        let mut cell_ui = ui.new_child(
            egui::UiBuilder::new()
                .id_salt((row_id, i))
                .max_rect(cell_rect)
                .layout(layout),
        );
        cell_ui.set_clip_rect(cell_rect.intersect(ui.clip_rect()));
        if clickable {
            cell_ui.style_mut().interaction.selectable_labels = false;
        }
        cell_ui.spacing_mut().interact_size.y = 18.0;
        cell_ui.spacing_mut().item_spacing = Vec2::new(6.0, 2.0);
        render_col(i, &mut cell_ui, cell_rect);
    }

    if selected {
        ui.painter().set(
            bg_idx,
            egui::Shape::rect_filled(row_rect, CornerRadius::same(8), p.tint(p.accent)),
        );
        ui.painter().rect_stroke(
            row_rect,
            CornerRadius::same(8),
            Stroke::new(1.0, p.tint_border(p.accent)),
            egui::StrokeKind::Inside,
        );
        let accent_bar = Rect::from_min_size(
            Pos2::new(row_rect.min.x + 2.0, row_rect.min.y + 8.0),
            Vec2::new(3.0, (row_height - 16.0).max(12.0)),
        );
        ui.painter()
            .rect_filled(accent_bar, CornerRadius::same(2), p.accent);
    } else if row_resp.hovered() {
        ui.painter().set(
            bg_idx,
            egui::Shape::rect_filled(row_rect, CornerRadius::same(8), p.bg_hover),
        );
    }

    if !selected {
        let div_col = Color32::from_rgba_unmultiplied(
            p.border_subtle.r(),
            p.border_subtle.g(),
            p.border_subtle.b(),
            135,
        );
        let y = row_rect.max.y - 0.5;
        ui.painter().line_segment(
            [
                Pos2::new(row_rect.min.x + LEDGER_PAD_X, y),
                Pos2::new(row_rect.max.x - LEDGER_PAD_X, y),
            ],
            Stroke::new(1.0, div_col),
        );
    }

    row_resp
}

/// Vertically center a multi-line top-down stack inside `cell_rect` without
/// inheriting global `28px` form `interact_size.y`. Caches measured stack height
/// by widget auto-ID (never screen Y, so scrolling is invariant).
pub(crate) fn render_cell_vstack(
    ui: &mut Ui,
    cell_rect: Rect,
    align: Align,
    est_h: f32,
    add_lines: impl FnOnce(&mut Ui),
) {
    let stack_id = ui.next_auto_id();
    let cached_h = ui
        .ctx()
        .data(|d| d.get_temp::<f32>(stack_id))
        .unwrap_or(est_h);
    let h = cached_h.max(12.0).min(cell_rect.height().max(1.0));
    let top_y = (cell_rect.center().y - h * 0.5).max(cell_rect.min.y);
    let stack_rect = Rect::from_min_max(
        Pos2::new(cell_rect.min.x, top_y),
        Pos2::new(cell_rect.max.x, cell_rect.max.y),
    );
    let mut stack_ui = ui.new_child(
        egui::UiBuilder::new()
            .id_salt(stack_id)
            .max_rect(stack_rect)
            .layout(Layout::top_down(align)),
    );
    stack_ui.set_clip_rect(cell_rect.intersect(ui.clip_rect()));
    stack_ui.style_mut().interaction.selectable_labels = ui.style().interaction.selectable_labels;
    stack_ui.spacing_mut().interact_size.y = 18.0;
    stack_ui.spacing_mut().item_spacing = Vec2::new(6.0, 2.0);
    add_lines(&mut stack_ui);
    let used = stack_ui.min_rect();
    if used.is_positive() {
        ui.expand_to_include_rect(used);
        let measured = used.height();
        if (measured - cached_h).abs() > 0.5 {
            ui.ctx().data_mut(|d| d.insert_temp(stack_id, measured));
            ui.ctx().request_repaint();
        }
    }
}

/// Wraps a locked-column table in a horizontal scroll area whenever the minimum table width
/// exceeds the card's current inner width so narrow viewports stay clipped inside the card
/// rather than overflowing past the window border.
pub(crate) fn render_ledger_viewport(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    total_inner_w: f32,
    add_contents: impl FnOnce(&mut Ui),
) {
    if total_inner_w + LEDGER_PAD_X * 2.0 > ui.available_width() + 1.0 {
        egui::ScrollArea::horizontal()
            .id_salt(id_salt)
            .auto_shrink([false, true])
            .show(ui, add_contents);
    } else {
        add_contents(ui);
    }
}

/// Format an unsigned grain count into `(whole_with_commas, first_4_dec, last_4_dec)`.
pub(crate) fn fmt_xsl_tabular_parts(grains: u64) -> (String, String, String) {
    let whole = grains / GRAINS_PER_SCRUPLE;
    let frac = grains % GRAINS_PER_SCRUPLE;
    let whole_str = crate::fmt_grains(whole);
    let frac_str = format!("{frac:08}");
    (
        whole_str,
        frac_str[..4].to_string(),
        frac_str[4..8].to_string(),
    )
}

fn build_tabular_xsl_job(
    p: &Palette,
    grains: u64,
    sign: Option<char>,
    color: Color32,
    size: f32,
    include_ticker: bool,
) -> egui::text::LayoutJob {
    let (whole, dec_hi, dec_lo) = fmt_xsl_tabular_parts(grains);
    let mut job = egui::text::LayoutJob::default();
    let mono = FontId::new(size, FontFamily::Monospace);

    if let Some(ch) = sign {
        let mut s = [0u8; 4];
        let txt = ch.encode_utf8(&mut s);
        job.append(
            txt,
            0.0,
            TextFormat {
                font_id: mono.clone(),
                color,
                ..Default::default()
            },
        );
    }

    let sym_sz = (size * 0.74).clamp(8.5, 22.0);
    job.append(
        SYMBOL,
        0.0,
        TextFormat {
            font_id: FontId::new(sym_sz, FontFamily::Proportional),
            color: scruple_symbol_color(p, color),
            valign: Align::TOP,
            ..Default::default()
        },
    );
    job.append(
        " ",
        0.0,
        TextFormat {
            font_id: FontId::new((size * 0.45).clamp(4.5, 12.0), FontFamily::Proportional),
            color,
            ..Default::default()
        },
    );
    job.append(
        &format!("{whole}.{dec_hi}"),
        0.0,
        TextFormat {
            font_id: mono.clone(),
            color,
            ..Default::default()
        },
    );

    let lo_alpha = if dec_lo == "0000" { 82 } else { 185 };
    let lo_col = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), lo_alpha);
    job.append(
        &dec_lo,
        0.0,
        TextFormat {
            font_id: mono,
            color: lo_col,
            ..Default::default()
        },
    );
    if include_ticker {
        job.append(
            &format!(" {TICKER}"),
            0.0,
            TextFormat {
                font_id: FontId::new((size - 1.5).max(8.5), FontFamily::Proportional),
                color: p.text_muted,
                ..Default::default()
            },
        );
    }
    job
}

/// Render a right/left aligned two-tone 8-decimal tabular `XSL` value so decimal
/// points and tickers align cleanly down a ledger column without clipping leading digits.
pub(crate) fn tabular_xsl_label(
    ui: &mut Ui,
    p: &Palette,
    grains: u64,
    sign: Option<char>,
    color: Color32,
    size: f32,
) -> Response {
    let avail_w = ui.available_width();
    let mut job = build_tabular_xsl_job(p, grains, sign, color, size, true);
    if avail_w.is_finite() && avail_w > 32.0 {
        let full_w = ui.painter().layout_job(job.clone()).size().x;
        if full_w > avail_w {
            let scaled = (size * (avail_w / full_w) * 0.98).clamp(9.0, size);
            let scaled_job = build_tabular_xsl_job(p, grains, sign, color, scaled, true);
            let scaled_w = ui.painter().layout_job(scaled_job.clone()).size().x;
            job = if scaled_w <= avail_w {
                scaled_job
            } else {
                build_tabular_xsl_job(p, grains, sign, color, scaled, false)
            };
        }
    }

    ui.add(egui::Label::new(job).selectable(false))
}

/// Responsive ~62% / 38% horizontal split on wide desktop canvases, gracefully
/// falling back to stacked layout below `860px` or 100% width when no detail is active.
/// Threads `state: &mut S` sequentially so both panes can mutate shared app state cleanly.
pub(crate) fn master_detail_split<S>(
    ui: &mut Ui,
    state: &mut S,
    has_detail: bool,
    detail_min_w: f32,
    render_master: impl FnOnce(&mut S, &mut Ui),
    render_detail: impl FnOnce(&mut S, &mut Ui),
) {
    if !has_detail {
        render_master(state, ui);
        return;
    }

    let avail = ui.available_width();
    if avail >= 860.0 {
        let gap = 14.0;
        let max_detail = 420.0_f32.max(detail_min_w);
        let detail_w = (avail * 0.37).clamp(detail_min_w, max_detail);
        let master_w = (avail - detail_w - gap).max(320.0);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            ui.allocate_ui_with_layout(
                Vec2::new(master_w, ui.available_height()),
                Layout::top_down(Align::LEFT),
                |ui| {
                    ui.set_min_width(master_w);
                    ui.set_max_width(master_w);
                    render_master(state, ui);
                },
            );
            ui.allocate_ui_with_layout(
                Vec2::new(detail_w, ui.available_height()),
                Layout::top_down(Align::LEFT),
                |ui| {
                    ui.set_min_width(detail_w);
                    ui.set_max_width(detail_w);
                    render_detail(state, ui);
                },
            );
        });
    } else {
        let avail_h = ui.available_height().max(260.0);
        let master_cap_h = (avail_h * 0.48).clamp(180.0, 340.0);
        egui::ScrollArea::vertical()
            .id_salt("master_detail_stacked_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), master_cap_h),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.set_max_height(master_cap_h);
                        render_master(state, ui);
                    },
                );
                ui.add_space(12.0);
                render_detail(state, ui);
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ThemeMode;

    #[test]
    fn fmt_xsl_tabular_parts_splits_whole_and_two_four_digit_groups() {
        assert_eq!(
            fmt_xsl_tabular_parts(0),
            ("0".into(), "0000".into(), "0000".into())
        );
        assert_eq!(
            fmt_xsl_tabular_parts(1),
            ("0".into(), "0000".into(), "0001".into())
        );
        assert_eq!(
            fmt_xsl_tabular_parts(10_000_000),
            ("0".into(), "1000".into(), "0000".into())
        );
        assert_eq!(
            fmt_xsl_tabular_parts(20_750_567),
            ("0".into(), "2075".into(), "0567".into())
        );
        assert_eq!(
            fmt_xsl_tabular_parts(1_234_500_000_000),
            ("12,345".into(), "0000".into(), "0000".into())
        );
    }

    #[test]
    fn resolve_tracks_and_locked_rows_keep_exact_column_x_offsets() {
        let specs = [
            (ColSpec::Flex(1.0, 180.0), Align::LEFT),
            (ColSpec::Fixed(130.0), Align::LEFT),
            (ColSpec::Fixed(180.0), Align::RIGHT),
        ];
        let (tracks, total_w) = resolve_tracks(620.0, LEDGER_COL_GAP, &specs);
        assert_eq!(tracks.len(), 3);
        assert_eq!(total_w, 620.0);
        assert_eq!(tracks[1].x_offset, tracks[0].width + LEDGER_COL_GAP);
        assert_eq!(
            tracks[2].x_offset,
            tracks[1].x_offset + tracks[1].width + LEDGER_COL_GAP
        );

        let ctx = egui::Context::default();
        let palette = Palette::for_mode(ThemeMode::Dark);
        let mut row0_col_xs = Vec::new();
        let mut row1_col_xs = Vec::new();

        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 400.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |ui| {
            render_locked_row(
                ui,
                &palette,
                52.0,
                total_w,
                false,
                true,
                &tracks,
                |col, ui, r| {
                    row0_col_xs.push(r.min.x);
                    match col {
                        0 => {
                            ui.label("Self");
                        }
                        1 => {
                            ui.label("12 conf");
                        }
                        _ => {
                            ui.label("-0.00002434 XSL");
                        }
                    }
                },
            );
            render_locked_row(
                ui,
                &palette,
                52.0,
                total_w,
                true,
                true,
                &tracks,
                |col, ui, r| {
                    row1_col_xs.push(r.min.x);
                    match col {
                        0 => {
                            ui.label(
                                "Received — Very Long Wallet Address Or Pool Payout Description",
                            );
                        }
                        1 => {
                            ui.label("27 confirmations");
                        }
                        _ => {
                            ui.label("+0.20750567 XSL");
                        }
                    }
                },
            );
        });
        out.textures_delta.clear();

        assert_eq!(row0_col_xs.len(), 3);
        assert_eq!(row0_col_xs, row1_col_xs);
    }

    #[test]
    fn locked_row_vertically_centers_inline_pills_single_labels_and_two_line_stacks() {
        let specs = [
            (ColSpec::Flex(1.0, 180.0), Align::LEFT),
            (ColSpec::Fixed(130.0), Align::LEFT),
            (ColSpec::Fixed(120.0), Align::RIGHT),
        ];
        let (tracks, total_w) = resolve_tracks(540.0, LEDGER_COL_GAP, &specs);
        let ctx = egui::Context::default();
        let palette = Palette::for_mode(ThemeMode::Dark);

        let mut row_center_y = 0.0_f32;
        let mut col0_lbl_center_y = 0.0_f32;
        let mut col1_stack_center_y = 0.0_f32;
        let mut col2_lbl_center_y = 0.0_f32;

        for _pass in 0..2 {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 200.0))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| {
                render_locked_row(
                    ui,
                    &palette,
                    48.0,
                    total_w,
                    false,
                    false,
                    &tracks,
                    |col, ui, cell_rect| {
                        row_center_y = cell_rect.center().y;
                        match col {
                            0 => {
                                let resp = ui.label("tekkadan :)");
                                col0_lbl_center_y = resp.rect.center().y;
                                crate::ui_kit::pill_badge(ui, &palette, "This PC", palette.accent);
                            }
                            1 => {
                                render_cell_vstack(ui, cell_rect, Align::LEFT, 31.0, |ui| {
                                    let top_r = ui.label("#1551").rect;
                                    let bot_r = ui.label("7 conf").rect;
                                    col1_stack_center_y = (top_r.min.y + bot_r.max.y) * 0.5;
                                });
                            }
                            _ => {
                                let resp = ui.label("0 H/s");
                                col2_lbl_center_y = resp.rect.center().y;
                            }
                        }
                    },
                );
            });
            out.textures_delta.clear();
        }

        assert!(
            (col0_lbl_center_y - row_center_y).abs() <= 1.0,
            "col0 label center {col0_lbl_center_y} vs row center {row_center_y}"
        );
        assert!(
            (col1_stack_center_y - row_center_y).abs() <= 1.0,
            "col1 2-line stack center {col1_stack_center_y} vs row center {row_center_y}"
        );
        assert!(
            (col2_lbl_center_y - row_center_y).abs() <= 1.0,
            "col2 right-aligned label center {col2_lbl_center_y} vs row center {row_center_y}"
        );
    }

    #[test]
    fn clickable_locked_row_fires_click_directly_over_label_text() {
        let specs = [
            (ColSpec::Flex(1.0, 180.0), Align::LEFT),
            (ColSpec::Fixed(120.0), Align::RIGHT),
        ];
        let (tracks, total_w) = resolve_tracks(420.0, LEDGER_COL_GAP, &specs);
        let ctx = egui::Context::default();
        let palette = Palette::for_mode(ThemeMode::Dark);
        let mut label_center = Pos2::ZERO;

        let mut out0 = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 200.0))),
                ..Default::default()
            },
            |ui| {
                render_locked_row(
                    ui,
                    &palette,
                    40.0,
                    total_w,
                    false,
                    true,
                    &tracks,
                    |col, ui, _| {
                        if col == 0 {
                            label_center = ui.label("xsl1clicktarget").rect.center();
                        } else {
                            ui.label("10.0 XSL");
                        }
                    },
                );
            },
        );
        out0.textures_delta.clear();

        let mut clicked = false;
        for pressed in [true, false] {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 200.0))),
                    events: vec![
                        egui::Event::PointerMoved(label_center),
                        egui::Event::PointerButton {
                            pos: label_center,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: egui::Modifiers::NONE,
                        },
                    ],
                    ..Default::default()
                },
                |ui| {
                    let resp = render_locked_row(
                        ui,
                        &palette,
                        40.0,
                        total_w,
                        false,
                        true,
                        &tracks,
                        |col, ui, _| {
                            if col == 0 {
                                ui.label("xsl1clicktarget");
                            } else {
                                ui.label("10.0 XSL");
                            }
                        },
                    );
                    clicked |= resp.clicked();
                },
            );
            out.textures_delta.clear();
        }
        assert!(
            clicked,
            "clicking directly on text inside clickable render_locked_row must trigger row click"
        );
    }

    #[test]
    fn master_detail_split_stacked_branch_keeps_detail_within_viewport() {
        let ctx = egui::Context::default();
        let mut dummy = ();
        let mut detail_min_y = f32::MAX;
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(760.0, 680.0))),
                ..Default::default()
            },
            |ui| {
                master_detail_split(
                    ui,
                    &mut dummy,
                    true,
                    340.0,
                    |_, ui| {
                        egui::ScrollArea::both()
                            .id_salt("test_master_scroll")
                            .auto_shrink([false; 2])
                            .show(ui, |ui| {
                                for i in 0..40 {
                                    ui.label(format!("row {i}"));
                                }
                            });
                    },
                    |_, ui| {
                        detail_min_y = ui.label("DETAIL INSPECTOR MARKER").rect.min.y;
                    },
                );
            },
        );
        out.textures_delta.clear();
        assert!(
            detail_min_y < 680.0,
            "stacked detail inspector must remain inside 680px viewport (min.y={detail_min_y})"
        );
    }

    #[test]
    fn resolve_tracks_multi_flex_cascade_uses_full_budget() {
        let gap = 10.0;
        let specs = [
            (ColSpec::Flex(1.0, 90.0), Align::LEFT),
            (ColSpec::Flex(1.0, 60.0), Align::LEFT),
            (ColSpec::Flex(1.0, 32.0), Align::LEFT),
        ];
        // Flex budget = 200.0 (inner_w = 220.0 minus 20.0 gap).
        // Pass 1 freezes col 0 at 90, leaving 110 for cols 1 & 2.
        // Pass 2 freezes col 1 at 60, leaving 50 for col 2 (not prematurely frozen at 32).
        let (tracks, total_w) = resolve_tracks(220.0, gap, &specs);
        assert_eq!(tracks[0].width, 90.0);
        assert_eq!(tracks[1].width, 60.0);
        assert_eq!(tracks[2].width, 50.0);
        assert_eq!(total_w, 220.0);
    }
}
