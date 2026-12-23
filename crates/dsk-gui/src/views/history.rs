//! History view: SQLite audit KPIs, runs history, and virtualized per-item deletion records.

#![forbid(unsafe_code)]

use dsk_core::{JournalEntryRecord, JournalRunRecord};
use eframe::egui::{self, Align, CornerRadius, RichText, ScrollArea, Sense, Vec2};

use crate::app_state::AppState;
use crate::theme::{ThemeTokens, fmt_bytes, fmt_count, fmt_unix_timestamp};
use crate::ui_kit::{self, Icon};
use crate::worker::{WorkerHandle, WorkerJob};

/// State retained across frames for the history view search filter.
#[derive(Default)]
pub struct HistoryViewState {
    pub search_query: String,
    /// `(query, run id, entry count, matching entry indices)`: the lower-cased filter over a
    /// run's entries (which can be hundreds of thousands) is recomputed only when one changes.
    filter_cache: Option<(String, String, usize, Vec<usize>)>,
}

impl HistoryViewState {
    fn filtered_indices(&mut self, run_id: &str, entries: &[JournalEntryRecord]) -> &[usize] {
        let q = self.search_query.trim().to_lowercase();
        let fresh = self
            .filter_cache
            .as_ref()
            .is_none_or(|(cq, cr, n, _)| *cq != q || cr != run_id || *n != entries.len());
        if fresh {
            let idx = entries
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    q.is_empty()
                        || e.path.to_lowercase().contains(&q)
                        || e.rule_id.to_lowercase().contains(&q)
                        || e.status.to_lowercase().contains(&q)
                })
                .map(|(i, _)| i)
                .collect();
            self.filter_cache = Some((q, run_id.to_string(), entries.len(), idx));
        }
        self.filter_cache
            .as_ref()
            .map(|(_, _, _, v)| v.as_slice())
            .unwrap_or_default()
    }
}

/// The part of a run id that tells runs apart: the last 8 characters of the time in it.
///
/// Run ids look like `<time>-<process>-<counter>` or `<kind>-<time>-<process>-<detail>`. The first
/// characters are the same for weeks.
fn short_id(id: &str) -> &str {
    let time = id
        .split('-')
        .find(|part| part.len() >= 8 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or(id);
    time.char_indices()
        .rev()
        .nth(7)
        .map_or(time, |(i, _)| &time[i..])
}

/// Width that [`runs_table`] needs for large numbers.
const RUNS_TABLE_WIDTH: f32 = 560.0;

/// Id of a run, which selects it. Returns `true` when another run was selected.
fn run_id_label(
    ui: &mut egui::Ui,
    run: &JournalRunRecord,
    selected: Option<&str>,
    tokens: &ThemeTokens,
) -> bool {
    let is_selected = selected == Some(run.run_id.as_str());
    let text = RichText::new(short_id(&run.run_id)).monospace();
    let text = if is_selected {
        text.strong().color(tokens.accent)
    } else {
        text.color(tokens.text_primary)
    };
    ui.selectable_label(is_selected, text)
        .on_hover_text(&run.run_id)
        .clicked()
        && !is_selected
}

fn run_mode_badge(ui: &mut egui::Ui, run: &JournalRunRecord, tokens: &ThemeTokens) {
    if run.dry_run {
        ui_kit::pill_badge(ui, "dry-run", tokens.info, tokens);
    } else {
        ui_kit::pill_badge(ui, "live", tokens.success, tokens);
    }
}

fn run_started_label(ui: &mut egui::Ui, run: &JournalRunRecord, tokens: &ThemeTokens) {
    ui.label(
        RichText::new(fmt_unix_timestamp(run.started_at_unix))
            .monospace()
            .size(11.0)
            .color(tokens.text_secondary),
    );
}

/// Measured and estimated space of a run.
fn run_bytes_text(run: &JournalRunRecord) -> RichText {
    let measured = fmt_bytes(run.freed_measured.max(0) as u64);
    let estimated = fmt_bytes(run.est_bytes);
    RichText::new(format!("{measured} / {estimated}"))
        .monospace()
        .size(11.5)
        .strong()
}

/// The runs as a table. Returns the id of the run that was clicked.
fn runs_table(
    ui: &mut egui::Ui,
    runs: &[JournalRunRecord],
    selected: Option<&str>,
    tokens: &ThemeTokens,
) -> Option<String> {
    let mut clicked = None;
    egui::Grid::new("history_runs_grid")
        .striped(true)
        .min_col_width(48.0)
        .spacing([10.0, 6.0])
        .show(ui, |ui| {
            for title in ["Run", "Mode", "Started (UTC)", "Vol", "Meas / Est", "Items"] {
                ui.strong(RichText::new(title).size(11.5).color(tokens.text_secondary));
            }
            ui.end_row();

            for run in runs {
                if run_id_label(ui, run, selected, tokens) {
                    clicked = Some(run.run_id.clone());
                }
                run_mode_badge(ui, run, tokens);
                run_started_label(ui, run, tokens);
                ui_kit::pill_badge(ui, &run.volume, tokens.text_secondary, tokens);
                ui.label(run_bytes_text(run));
                ui.label(
                    RichText::new(fmt_count(run.items_ok))
                        .monospace()
                        .size(11.5),
                );
                ui.end_row();
            }
        });
    clicked
}

/// The runs with two lines each, for when there is no room for [`runs_table`]. Returns the id of
/// the run that was clicked.
fn runs_list(
    ui: &mut egui::Ui,
    runs: &[JournalRunRecord],
    selected: Option<&str>,
    tokens: &ThemeTokens,
) -> Option<String> {
    let mut clicked = None;
    ui.label(
        RichText::new("Started (UTC) · measured / estimated · items")
            .size(11.0)
            .color(tokens.text_secondary),
    );
    for (i, run) in runs.iter().enumerate() {
        let mut frame = egui::Frame::new()
            .corner_radius(CornerRadius::same(4))
            .inner_margin(egui::Margin::symmetric(4, 3));
        if i % 2 == 1 {
            frame = frame.fill(tokens.row_alt);
        }
        frame.show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui_kit::row_from_right(ui, |ui| {
                run_started_label(ui, run, tokens);
                ui.with_layout(egui::Layout::left_to_right(Align::Center), |ui| {
                    if run_id_label(ui, run, selected, tokens) {
                        clicked = Some(run.run_id.clone());
                    }
                    run_mode_badge(ui, run, tokens);
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui_kit::pill_badge(ui, &run.volume, tokens.text_secondary, tokens);
                ui.label(run_bytes_text(run));
                let items = RichText::new(format!("{} items", fmt_count(run.items_ok)))
                    .size(11.5)
                    .color(tokens.text_secondary);
                // Otherwise the line would break inside the text.
                let width = ui_kit::text_width(ui, items.clone(), egui::TextStyle::Body);
                ui_kit::start_next_line_unless_fits(ui, width);
                ui.label(items);
            });
        });
    }
    clicked
}

/// One item of a run: its path, rule, size and result.
fn entry_row(ui: &mut egui::Ui, entry: &JournalEntryRecord, two_lines: bool, tokens: &ThemeTokens) {
    // Room for the path when it shares the line with the rest.
    const PATH_WIDTH: f32 = 160.0;

    let path = |ui: &mut egui::Ui| {
        ui.add(
            egui::Label::new(
                RichText::new(&entry.path)
                    .size(11.5)
                    .color(tokens.text_primary),
            )
            .truncate(),
        );
    };
    let status_color = match entry.status.as_str() {
        "deleted" | "recycled" | "simulated" => tokens.success,
        "failed" | "error" => tokens.danger,
        _ => tokens.text_secondary,
    };
    let rule = |ui: &mut egui::Ui, max_width: f32| {
        ui_kit::pill_badge_within(ui, &entry.rule_id, tokens.text_secondary, max_width, tokens);
    };

    ui.spacing_mut().item_spacing.y = 0.0;
    if two_lines {
        ui.add_space(3.0);
        path(ui);
    }
    ui_kit::row_from_right(ui, |ui| {
        ui_kit::pill_badge(ui, &entry.status, status_color, tokens);
        ui.label(
            RichText::new(fmt_bytes(entry.size_bytes))
                .monospace()
                .strong()
                .size(11.5),
        );
        if two_lines {
            ui.with_layout(egui::Layout::left_to_right(Align::Center), |ui| {
                rule(ui, ui.available_width());
            });
        } else {
            rule(ui, ui.available_width() - PATH_WIDTH);
            ui.with_layout(egui::Layout::left_to_right(Align::Center), path);
        }
    });
}

/// Renders the History tab contents.
pub fn render(
    ui: &mut egui::Ui,
    state: &mut AppState,
    worker: &mut WorkerHandle,
    view_state: &mut HistoryViewState,
    tokens: &ThemeTokens,
) {
    ui.add_space(4.0);

    // Header and Refresh Control
    ui_kit::heading_row(
        ui,
        |ui| {
            ui_kit::section_header(
                ui,
                "Audit History",
                Some("Persistent SQLite audit log of cleanups, simulations, and manual recycling."),
                tokens,
            );
        },
        |ui| {
            let can_refresh = !state.is_loading_history;
            if ui_kit::secondary_button(ui, "Refresh History", can_refresh, tokens).clicked() {
                let job = WorkerJob::LoadHistory {
                    journal_path: state.journal_path.clone(),
                    limit: 100,
                    selected_run: state.selected_history_run_id.clone(),
                };
                state.spawn_job(worker, job);
            }
            if state.is_loading_history {
                ui.spinner();
                ui.label(RichText::new("Loading history...").color(tokens.info));
            }
        },
    );

    ui.add_space(10.0);

    if state.history_runs.is_empty() {
        if !state.is_loading_history {
            ui_kit::empty_state(
                ui,
                Icon::History,
                "No Audit Runs Recorded Yet",
                "Run a dry-run simulation, safe cleanup, or manual recycle to record an audit trail.",
                None,
                tokens,
            );
        }
        return;
    }

    // Top 4-Card KPI Summary Strip
    let total_runs = state.history_runs.len() as u64;
    let live_runs = state.history_runs.iter().filter(|r| !r.dry_run).count() as u64;
    let total_measured_freed: u64 = state
        .history_runs
        .iter()
        .filter(|r| !r.dry_run)
        .map(|r| r.freed_measured.max(0) as u64)
        .sum();
    let total_items: u64 = state.history_runs.iter().map(|r| r.items_ok).sum();

    ui.columns(4, |cols| {
        cols[0].vertical(|ui| {
            ui_kit::kpi_tile(
                ui,
                "Total Runs",
                &fmt_count(total_runs),
                None,
                tokens.info,
                tokens,
            );
        });
        cols[1].vertical(|ui| {
            ui_kit::kpi_tile(
                ui,
                "Live Cleanups",
                &fmt_count(live_runs),
                None,
                tokens.success,
                tokens,
            );
        });
        cols[2].vertical(|ui| {
            ui_kit::kpi_tile(
                ui,
                "Measured Freed",
                &fmt_bytes(total_measured_freed),
                None,
                tokens.accent,
                tokens,
            );
        });
        cols[3].vertical(|ui| {
            ui_kit::kpi_tile(
                ui,
                "Items Audited",
                &fmt_count(total_items),
                None,
                tokens.purple,
                tokens,
            );
        });
    });

    ui.add_space(10.0);

    let mut select_run: Option<String> = None;
    let body_h = ui.available_height().max(200.0);
    let total_w = ui.available_width().max(520.0);
    let gap = 10.0;
    let left_w = ((total_w - gap) * 0.46).clamp(240.0, (total_w - 240.0).max(240.0));
    let right_w = (total_w - gap - left_w).max(220.0);

    ui.horizontal_top(|ui| {
        // Left Pane: Runs Table
        ui.vertical(|ui| {
            ui.set_width(left_w);
            ui.set_min_height(body_h);
            ui_kit::card_frame(tokens)
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.strong(format!("Recent Runs ({})", state.history_runs.len()));
                    ui.add_space(6.0);

                    let clicked = ScrollArea::vertical()
                        .id_salt("history_runs_scroll")
                        .max_height((body_h - 46.0).max(80.0))
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let selected = state.selected_history_run_id.as_deref();
                            if ui.available_width() >= RUNS_TABLE_WIDTH {
                                runs_table(ui, &state.history_runs, selected, tokens)
                            } else {
                                runs_list(ui, &state.history_runs, selected, tokens)
                            }
                        })
                        .inner;
                    if clicked.is_some() {
                        select_run = clicked;
                    }
                });
        });

        // The row adds its own spacing after the left pane.
        ui.add_space(gap - ui.spacing().item_spacing.x);

        // Right Pane: Selected Run Items Audit Table
        ui.vertical(|ui| {
            ui.set_width(right_w);
            ui.set_min_height(body_h);
            ui_kit::card_frame(tokens)
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.strong("Run Item Details");
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut view_state.search_query)
                                    .desired_width(150.0)
                                    .hint_text("Filter items..."),
                            );
                            ui_kit::icon_widget(ui, Icon::Search, 13.0, tokens.text_secondary);
                        });
                    });
                    ui.add_space(4.0);

                    if let Some(ref run_id) = state.selected_history_run_id {
                        let filtered = view_state.filtered_indices(run_id, &state.history_entries);

                        let run = short_id(run_id);
                        let summary =
                            if state.is_loading_history && state.history_entries.is_empty() {
                                format!("Loading the items of run {run}...")
                            } else {
                                let count = fmt_count(filtered.len() as u64);
                                format!("Showing {count} items for run {run}")
                            };
                        ui.label(
                            RichText::new(summary)
                                .size(11.5)
                                .color(tokens.text_secondary),
                        );
                        ui.add_space(4.0);

                        // The path gets a line of its own when it has to share too little room.
                        let two_lines = ui.available_width() < 460.0;
                        let row_h = if two_lines { 46.0 } else { 26.0 };
                        ScrollArea::vertical()
                            .id_salt("history_entries_scroll")
                            .max_height((body_h - 68.0).max(80.0))
                            .auto_shrink([false, false])
                            .show_rows(ui, row_h, filtered.len(), |ui, range| {
                                for (local_idx, &i) in filtered[range].iter().enumerate() {
                                    let entry = &state.history_entries[i];
                                    let (row_rect, row_resp) = ui.allocate_exact_size(
                                        Vec2::new(ui.available_width(), row_h),
                                        Sense::hover(),
                                    );
                                    if local_idx % 2 == 1 {
                                        ui.painter().rect_filled(
                                            row_rect,
                                            CornerRadius::same(4),
                                            tokens.row_alt,
                                        );
                                    }

                                    let mut row = ui.new_child(
                                        egui::UiBuilder::new()
                                            .max_rect(row_rect.shrink2(Vec2::new(6.0, 0.0)))
                                            .layout(egui::Layout::top_down(Align::Min)),
                                    );
                                    entry_row(&mut row, entry, two_lines, tokens);

                                    row_resp.on_hover_text(&entry.path);
                                }
                            });
                    } else {
                        ui.add_space(16.0);
                        ui.label(
                            RichText::new(
                                "Select a run from the left to inspect item audit entries.",
                            )
                            .color(tokens.text_muted),
                        );
                    }
                });
        });
    });

    if let Some(run_id) = select_run {
        // Drop the previous run's rows immediately instead of showing them under the new id.
        state.selected_history_run_id = Some(run_id.clone());
        state.history_entries.clear();
        let job = WorkerJob::LoadHistory {
            journal_path: state.journal_path.clone(),
            limit: 100,
            selected_run: Some(run_id),
        };
        state.spawn_job(worker, job);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_ids_tell_runs_apart() {
        for (id, short) in [
            // Cleanup runs of the same month.
            ("000001a27bd62ced-00003b94-00000001", "7bd62ced"),
            ("000001a2a290ade0-00003b94-00000002", "a290ade0"),
            ("dupes-1798023930307-15252-0123456789ab", "23930307"),
            ("recycle-1798023917123-15252-0", "23917123"),
            // Anything else.
            ("run-001", "run-001"),
            ("", ""),
            ("ünïcödé run", "cödé run"),
        ] {
            assert_eq!(short_id(id), short, "{id:?}");
        }
    }
}
