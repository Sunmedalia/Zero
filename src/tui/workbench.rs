//! Interactive TUI Workbench features:
//! - #1: Process Dossier pivoting (`E`) and Triage Playbook (`T`)
//! - #3: Live Memory, ISF/PDB Struct, Capstone Disassembly & pwndbg Telescope Inspector (`x`)
use super::*;
use crate::{
    bytes::Cells,
    dossier::{TriagePlaybook, extract_inspect_target, extract_pid_from_row},
    inspector::{
        DEFAULT_INSPECT_BYTES, InspectReport, InspectView, SpaceKind, StructFieldView,
        TelescopePreview, TelescopeSlot, TelescopeStopReason,
    },
};
use std::ops::Range;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum InspectorTab {
    #[default]
    Hex,
    Struct,
    Disasm,
    Telescope,
}

impl InspectorTab {
    pub(super) fn next(self) -> Self {
        match self {
            Self::Hex => Self::Struct,
            Self::Struct => Self::Disasm,
            Self::Disasm => Self::Telescope,
            Self::Telescope => Self::Hex,
        }
    }
    pub(super) fn prev(self) -> Self {
        match self {
            Self::Hex => Self::Telescope,
            Self::Struct => Self::Hex,
            Self::Disasm => Self::Struct,
            Self::Telescope => Self::Disasm,
        }
    }
    pub(super) fn view(self) -> InspectView {
        match self {
            Self::Hex => InspectView::Hex,
            Self::Struct => InspectView::Struct,
            Self::Disasm => InspectView::Disasm,
            Self::Telescope => InspectView::Telescope,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InspectorBreadcrumb {
    pub query: InspectorQuery,
    pub tab: InspectorTab,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InspectorQuery {
    pub space: SpaceKind,
    pub pid: Option<u32>,
    pub address: Option<u64>,
    pub symbol_name: Option<String>,
    pub length: usize,
    pub struct_name: Option<String>,
}

impl Default for InspectorQuery {
    fn default() -> Self {
        Self {
            space: SpaceKind::Kernel,
            pid: None,
            address: None,
            symbol_name: None,
            length: DEFAULT_INSPECT_BYTES,
            struct_name: None,
        }
    }
}

fn format_inspector_label(
    query: Option<&InspectorQuery>,
    report: Option<&InspectReport>,
) -> String {
    let base = if let Some(rep) = report {
        if let Some(sym) = rep.resolved_symbol.as_deref() {
            sym.to_owned()
        } else {
            format!("{:#x}", rep.address)
        }
    } else if let Some(q) = query {
        if let Some(sym) = q.symbol_name.as_deref() {
            sym.to_owned()
        } else if let Some(addr) = q.address {
            format!("{addr:#x}")
        } else {
            String::from("?")
        }
    } else {
        String::from("?")
    };
    let struct_tag = report
        .and_then(|r| r.structure.as_ref().map(|s| s.type_name.as_str()))
        .or_else(|| query.and_then(|q| q.struct_name.as_deref()));
    match struct_tag {
        Some(st) if !st.is_empty() => format!("{base} ({st})"),
        _ => base,
    }
}

fn selected_struct_field(
    report: &InspectReport,
    selected_field: usize,
) -> Option<(&StructFieldView, Option<Range<usize>>)> {
    let st = report.structure.as_ref()?;
    let field = st.fields.get(selected_field)?;
    let start = usize::try_from(field.offset).ok();
    let len = usize::try_from(field.size).ok().unwrap_or(0);
    let range = start.and_then(|s| {
        if s < report.bytes.len() && len > 0 {
            let end = s.saturating_add(len).min(report.bytes.len());
            (end > s).then_some(s..end)
        } else {
            None
        }
    });
    Some((field, range))
}

fn render_hex_line_highlighted(
    start: u64,
    row_offset: usize,
    bytes: &[u8],
    valid: &[bool],
    highlight: Option<&Range<usize>>,
) -> Line<'static> {
    let addr = start.wrapping_add(row_offset as u64);
    let end = (row_offset + 16).min(bytes.len());
    let hl_style = Style::default()
        .fg(color_focus())
        .bg(color_selected_bg())
        .add_modifier(Modifier::BOLD);
    let normal_style = Style::default().fg(color_text()).bg(color_surface());
    let muted_style = Style::default().fg(color_muted()).bg(color_surface());
    let warn_style = Style::default().fg(color_warn()).bg(color_surface());

    let mut spans = Vec::with_capacity(40);
    spans.push(Span::styled(format!("{addr:016x}  "), muted_style));

    for i in 0..16usize {
        if i == 8 {
            spans.push(Span::styled(" ", normal_style));
        }
        let idx = row_offset + i;
        if idx < end {
            let in_hl = highlight.is_some_and(|r| r.contains(&idx));
            let ok = valid.get(idx).copied().unwrap_or(false);
            if ok {
                let b = bytes.get(idx).copied().unwrap_or(0);
                spans.push(Span::styled(
                    format!("{b:02x}"),
                    if in_hl { hl_style } else { normal_style },
                ));
            } else {
                spans.push(Span::styled(
                    "??",
                    if in_hl { hl_style } else { warn_style },
                ));
            }
            let sep_hl =
                in_hl && highlight.is_some_and(|r| r.contains(&(idx + 1))) && i != 7 && i != 15;
            spans.push(Span::styled(
                " ",
                if sep_hl { hl_style } else { normal_style },
            ));
        } else {
            spans.push(Span::styled("   ", normal_style));
        }
    }

    spans.push(Span::styled(" |", muted_style));
    for i in 0..16usize {
        let idx = row_offset + i;
        if idx >= end {
            break;
        }
        let in_hl = highlight.is_some_and(|r| r.contains(&idx));
        let ok = valid.get(idx).copied().unwrap_or(false);
        if ok {
            let b = bytes.get(idx).copied().unwrap_or(0);
            let ch = if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            };
            spans.push(Span::styled(
                ch.to_string(),
                if in_hl { hl_style } else { normal_style },
            ));
        } else {
            spans.push(Span::styled("?", if in_hl { hl_style } else { warn_style }));
        }
    }
    spans.push(Span::styled("|", muted_style));
    Line::from(spans)
}

fn render_telescope_slot_line(slot: &TelescopeSlot, selected: bool) -> Line<'static> {
    let bg = if selected {
        color_selected_bg()
    } else {
        color_surface()
    };
    let base_fg = if selected {
        color_focus()
    } else {
        color_text()
    };
    let base_mod = if selected {
        Modifier::BOLD
    } else {
        Modifier::empty()
    };
    let base_style = Style::default().fg(base_fg).bg(bg).add_modifier(base_mod);
    let muted_style = Style::default()
        .fg(if selected {
            color_focus()
        } else {
            color_muted()
        })
        .bg(bg)
        .add_modifier(base_mod);
    let accent_style = Style::default()
        .fg(if selected {
            color_focus()
        } else {
            color_accent()
        })
        .bg(bg)
        .add_modifier(base_mod);
    let ok_style = Style::default()
        .fg(color_success())
        .bg(bg)
        .add_modifier(base_mod);
    let warn_style = Style::default()
        .fg(color_warn())
        .bg(bg)
        .add_modifier(base_mod);
    let danger_style = Style::default()
        .fg(color_danger())
        .bg(bg)
        .add_modifier(base_mod);

    let marker = if selected { "› " } else { "  " };
    let addr_str = if slot.word_size == 4 {
        format!("{:08x}", slot.address)
    } else {
        format!("{:016x}", slot.address)
    };
    let mut spans = vec![
        Span::styled(
            format!("{marker}{:02}:+{:#06x}│ ", slot.index, slot.offset),
            muted_style,
        ),
        Span::styled(format!("{addr_str} "), base_style),
    ];

    if !slot.valid {
        spans.push(Span::styled("<缺页 / 不可读>", danger_style));
        return Line::from(spans);
    }

    let raw = slot.raw_value.unwrap_or(0);
    if slot.hops.is_empty() {
        match slot.stop_reason {
            TelescopeStopReason::Cycle => {
                let target = slot.cycle_target.unwrap_or(raw);
                spans.push(Span::styled(format!("—▸ {target:#x} "), accent_style));
                spans.push(Span::styled(format!("↺ [环 -> {target:#x}]"), warn_style));
            }
            TelescopeStopReason::Value if raw == 0 => {
                spans.push(Span::styled("◂— 0x0 (NULL)", muted_style));
            }
            _ => {
                spans.push(Span::styled(format!("◂— {raw:#x} ({raw})"), base_style));
            }
        }
        return Line::from(spans);
    }

    for hop in &slot.hops {
        spans.push(Span::styled(format!("—▸ {:#x}", hop.address), accent_style));
        if let Some(ann) = &hop.annotation {
            let ann_style = if ann
                .permissions
                .as_deref()
                .is_some_and(|p| p.contains('w') && p.contains('x'))
            {
                warn_style
            } else {
                ok_style
            };
            spans.push(Span::styled(
                format!(" [{}]", escaped(&ann.label)),
                ann_style,
            ));
        }
        if !hop.readable {
            spans.push(Span::styled(" <缺页边界>", danger_style));
        }
        spans.push(Span::styled(" ", base_style));
    }

    match &slot.stop_reason {
        TelescopeStopReason::String => {
            if let Some(TelescopePreview::Ascii { text }) = &slot.preview {
                spans.push(Span::styled(format!("◂— \"{}\"", escaped(text)), ok_style));
            } else if let Some(TelescopePreview::Utf16 { text }) = &slot.preview {
                spans.push(Span::styled(format!("◂— u\"{}\"", escaped(text)), ok_style));
            }
        }
        TelescopeStopReason::Code => {
            if let Some(TelescopePreview::Disasm { instructions }) = &slot.preview {
                let joined = escaped(&instructions.join("; "));
                spans.push(Span::styled(format!("◂— {joined}"), accent_style));
            }
        }
        TelescopeStopReason::Cycle => {
            if let Some(target) = slot.cycle_target {
                spans.push(Span::styled(format!("↺ [环 -> {target:#x}]"), warn_style));
            }
        }
        TelescopeStopReason::DepthLimit => {
            spans.push(Span::styled(
                format!("… [深度上限 {}]", slot.hops.len()),
                warn_style,
            ));
        }
        TelescopeStopReason::Unmapped => {}
        TelescopeStopReason::Value => {
            if let Some(val) = slot.hops.last().and_then(|h| h.value) {
                if val == 0 {
                    spans.push(Span::styled("◂— 0x0 (NULL)", muted_style));
                } else {
                    spans.push(Span::styled(format!("◂— {val:#x} ({val})"), base_style));
                }
            }
        }
    }

    if slot.follow_address.is_some() {
        spans.push(Span::styled(" → [Enter]", accent_style));
    }
    Line::from(spans)
}

impl App {
    /// Selected result row (columns + cells) on the Analysis page, if any.
    fn current_result_row(&self) -> Option<(String, Vec<String>, Vec<String>)> {
        let result = self.result()?;
        let row = self.visible().get(self.row)?;
        Some((result.plugin.clone(), result.columns.clone(), row))
    }

    pub(super) fn current_inspector_breadcrumb(
        &self,
        tab: InspectorTab,
    ) -> Option<InspectorBreadcrumb> {
        let query = self.inspector_query.clone()?;
        let label = format_inspector_label(Some(&query), self.inspector_report.as_deref());
        Some(InspectorBreadcrumb { query, tab, label })
    }

    pub(super) fn push_inspector_history(&mut self, tab: InspectorTab) {
        if let Some(crumb) = self.current_inspector_breadcrumb(tab) {
            self.inspector_history.push(crumb);
            if self.inspector_history.len() > 64 {
                self.inspector_history.remove(0);
            }
            self.inspector_forward.clear();
        }
    }

    /// Pivot from the currently selected result row's PID into a full Process Dossier tab.
    pub(super) fn open_dossier_from_row(&mut self) {
        if self.job.is_some() {
            self.status = "任务执行中；等待完成或按 Esc 取消后再生成档案".into();
            return;
        }
        let pid = self
            .current_result_row()
            .and_then(|(_, cols, row)| extract_pid_from_row(&cols, &row))
            .or(self.analysis_options.pid);
        let Some(pid) = pid else {
            self.status =
                "当前行未包含 PID；请在进程/网络/映射等结果行按 E，或先在参数中设置 PID".into();
            return;
        };
        self.status = format!("正在生成 PID {pid} 进程全景档案…");
        self.start_work(Work::Dossier(pid));
    }

    /// Run the automated forensic triage playbook and open the entity-aggregated board.
    pub(super) fn open_triage(&mut self) {
        if self.job.is_some() {
            self.status = "任务执行中；等待完成或按 Esc 取消后再执行初筛".into();
            return;
        }
        let playbook = match self.shown_os() {
            crate::analysis::Os::Windows => TriagePlaybook::WindowsQuick,
            crate::analysis::Os::Linux => TriagePlaybook::LinuxQuick,
            crate::analysis::Os::Auto => TriagePlaybook::Auto,
        };
        self.status = "正在执行一键应急初筛剧本…".into();
        self.start_work(Work::Triage(playbook));
    }

    /// Open the interactive Memory/Struct/Disasm/Telescope Inspector from the selected row,
    /// or prompt for an address/symbol if no address is present.
    pub(super) fn open_memory_inspector_from_row(&mut self) {
        if self.job.is_some() {
            self.status = "任务执行中；等待完成或按 Esc 取消后再打开内存检查器".into();
            return;
        }
        if let Some((plugin_name, cols, row)) = self.current_result_row()
            && let Some((address, physical, suggested_struct)) =
                extract_inspect_target(&plugin_name, &cols, &row)
        {
            let pid = extract_pid_from_row(&cols, &row);
            let is_user_va = !physical
                && address < 0x0000_8000_0000_0000
                && pid.is_some()
                && (plugin_name.contains("maps")
                    || plugin_name.contains("malfind")
                    || plugin_name.contains("findevil")
                    || plugin_name.contains("hollow")
                    || plugin_name.contains("ldrmodules")
                    || plugin_name.contains("suspicious_threads")
                    || plugin_name.contains("etwpatch")
                    || plugin_name.contains("vma")
                    || plugin_name.contains("vad")
                    || plugin_name.contains("dll")
                    || plugin_name.contains("elfs"));
            let query = InspectorQuery {
                space: if physical {
                    SpaceKind::Physical
                } else if is_user_va {
                    SpaceKind::Pid
                } else {
                    SpaceKind::Kernel
                },
                pid: if is_user_va { pid } else { None },
                address: Some(address),
                symbol_name: None,
                length: DEFAULT_INSPECT_BYTES,
                struct_name: suggested_struct.clone(),
            };
            let initial_tab = if suggested_struct.is_some() {
                InspectorTab::Struct
            } else if plugin_name.contains("malfind") || plugin_name.contains("findevil") {
                InspectorTab::Disasm
            } else {
                InspectorTab::Hex
            };
            self.inspector_history.clear();
            self.inspector_forward.clear();
            self.launch_inspector_query(query, initial_tab);
            return;
        }
        if self.inspector_report.is_some() {
            self.dialog = Some(Dialog::MemoryInspector {
                tab: InspectorTab::Hex,
                scroll: 0,
                selected_field: 0,
                selected_slot: 0,
            });
        } else {
            self.open_input(InputKind::InspectAddress);
        }
    }

    pub(super) fn launch_inspector_query(&mut self, query: InspectorQuery, tab: InspectorTab) {
        self.inspector_query = Some(query.clone());
        self.inspector_report = None;
        self.inspector_running = true;
        self.dialog = Some(Dialog::MemoryInspector {
            tab,
            scroll: 0,
            selected_field: 0,
            selected_slot: 0,
        });
        self.start_work(Work::Inspect(query, tab));
    }

    fn draw_inspector_breadcrumbs(&self, max_width: usize) -> Line<'static> {
        let mut crumbs: Vec<String> = self
            .inspector_history
            .iter()
            .map(|c| escaped(&c.label))
            .collect();
        let current = escaped(&format_inspector_label(
            self.inspector_query.as_ref(),
            self.inspector_report.as_deref(),
        ));
        let suffix = if self.inspector_forward.is_empty() {
            String::new()
        } else {
            format!("  (前进:{})", self.inspector_forward.len())
        };
        let prefix = "路径: ";
        let budget =
            max_width.saturating_sub(Span::raw(prefix).width() + Span::raw(&suffix).width() + 4);

        let mut kept: Vec<String> = Vec::new();
        let mut used = Span::raw(&current).width();
        let mut truncated = false;
        while let Some(crumb) = crumbs.pop() {
            let need = Span::raw(&crumb).width() + 3; // " › "
            if used + need + 4 > budget {
                truncated = true;
                break;
            }
            used += need;
            kept.push(crumb);
        }
        kept.reverse();

        let muted = Style::default().fg(color_muted()).bg(color_surface());
        let focus = Style::default()
            .fg(color_focus())
            .bg(color_surface())
            .add_modifier(Modifier::BOLD);
        let accent = Style::default().fg(color_accent()).bg(color_surface());
        let mut spans = vec![Span::styled(prefix, muted)];
        if truncated {
            spans.push(Span::styled("… › ", muted));
        }
        for crumb in kept {
            spans.push(Span::styled(crumb, muted));
            spans.push(Span::styled(" › ", muted));
        }
        spans.push(Span::styled(
            truncate_with_ellipsis(&current, budget.max(8)),
            focus,
        ));
        if !suffix.is_empty() {
            spans.push(Span::styled(suffix, accent));
        }
        Line::from(spans)
    }

    pub(super) fn draw_memory_inspector(
        &self,
        frame: &mut Frame,
        popup: Rect,
        tab: InspectorTab,
        scroll: usize,
        selected_field: usize,
        selected_slot: usize,
    ) {
        let inner_width = popup.width.saturating_sub(2) as usize;
        let mut lines: Vec<Line<'static>> = Vec::new();
        // Reserve row 0 inside popup for clickable tab bar rendered after Paragraph.
        lines.push(Line::raw(""));
        lines.push(self.draw_inspector_breadcrumbs(inner_width));

        if self.inspector_running {
            lines.push(Line::styled(
                format!("正在读取内存并解析… {}", escaped(&self.status)),
                Style::default().fg(color_accent()).bg(color_surface()),
            ));
        } else if let Some(report) = &self.inspector_report {
            let sym_tag = report
                .resolved_symbol
                .as_deref()
                .map(|s| format!(" ({})", escaped(s)))
                .unwrap_or_default();
            lines.push(Line::styled(
                format!(
                    "地址: {:#x}{sym_tag} | 空间: {} | 架构: {} | {} B",
                    report.address,
                    escaped(&report.space),
                    escaped(&report.arch),
                    report.length
                ),
                Style::default().fg(color_accent()).bg(color_surface()),
            ));
            if let Some(first) = report.translations.first() {
                let map_line = match first.pa {
                    Some(pa) => format!("映射: VA {:#x} -> PA {:#x}", first.va, pa),
                    None if first.error.is_none() => {
                        format!("映射: VA {:#x} 可读取，无直接物理映射", first.va)
                    }
                    None => format!(
                        "映射: VA {:#x} -> 不可转换 ({})",
                        first.va,
                        escaped(first.error.as_deref().unwrap_or("缺页"))
                    ),
                };
                lines.push(Line::styled(
                    map_line,
                    Style::default().fg(color_muted()).bg(color_surface()),
                ));
            }
            if !report.diagnostics.is_empty() {
                lines.push(Line::styled(
                    format!("诊断: {}", escaped(&report.diagnostics.join("; "))),
                    Style::default().fg(color_warn()).bg(color_surface()),
                ));
            }
            lines.push(Line::raw(""));

            let header_lines = lines.len();
            let body_height =
                (popup.height.saturating_sub(2) as usize).saturating_sub(header_lines);
            match tab {
                InspectorTab::Hex => {
                    let linkage = selected_struct_field(report, selected_field);
                    let list_height = if let Some((field, ref range)) = linkage {
                        let range_desc = match range {
                            Some(r) => format!("+{:#x}..+{:#x} ({} B)", r.start, r.end, field.size),
                            None => format!("+{:#x} (超出读取范围)", field.offset),
                        };
                        lines.push(Line::styled(
                            format!(
                                "联动字段: {} ({}) {} = {} · n/p 切换字段",
                                escaped(&field.name),
                                escaped(&field.type_desc),
                                range_desc,
                                escaped(&field.value)
                            ),
                            Style::default().fg(color_accent()).bg(color_surface()),
                        ));
                        body_height.saturating_sub(1).max(1)
                    } else {
                        body_height
                    };
                    let hl_range = linkage.and_then(|(_, r)| r);
                    let total_rows = report.bytes.len().div_ceil(16);
                    let start_row = scroll.min(total_rows.saturating_sub(list_height));
                    for row_idx in start_row..total_rows.min(start_row + list_height) {
                        lines.push(render_hex_line_highlighted(
                            report.address,
                            row_idx * 16,
                            &report.bytes,
                            &report.valid_mask,
                            hl_range.as_ref(),
                        ));
                    }
                }
                InspectorTab::Struct => {
                    if let Some(st) = &report.structure {
                        lines.push(Line::styled(
                            format!(
                                "结构体: {} ({} B, {} 字段) · ↑↓ 选字段 · Enter 跟随 · 1 切 Hex",
                                escaped(&st.type_name),
                                st.size,
                                st.fields.len()
                            ),
                            Style::default().fg(color_muted()).bg(color_surface()),
                        ));
                        let avail = body_height.saturating_sub(1);
                        let (hex_strip_rows, fields_height) =
                            if avail >= 8 && !report.bytes.is_empty() {
                                let strip = (avail / 3).clamp(2, 4);
                                // Reserve 1 caption row + `strip` hex rows.
                                (strip, avail.saturating_sub(strip + 1).max(2))
                            } else {
                                (0, avail.max(1))
                            };
                        let start = if selected_field >= scroll + fields_height {
                            selected_field + 1 - fields_height
                        } else if selected_field < scroll {
                            selected_field
                        } else {
                            scroll
                        };
                        for (idx, f) in st.fields.iter().enumerate().skip(start).take(fields_height)
                        {
                            let marker = if idx == selected_field { "› " } else { "  " };
                            let follow = if f.follow_address.is_some() {
                                " → [Enter]"
                            } else {
                                ""
                            };
                            let text = format!(
                                "{marker}+{:#05x} {:<22} {:<20} = {}{follow}",
                                f.offset,
                                escaped(&f.name),
                                escaped(&f.type_desc),
                                escaped(&f.value)
                            );
                            let style = if idx == selected_field {
                                Style::default()
                                    .fg(color_focus())
                                    .bg(color_selected_bg())
                                    .add_modifier(Modifier::BOLD)
                            } else if f.follow_address.is_some() {
                                Style::default().fg(color_accent()).bg(color_surface())
                            } else if !f.valid {
                                Style::default().fg(color_muted()).bg(color_surface())
                            } else {
                                Style::default().fg(color_text()).bg(color_surface())
                            };
                            lines.push(Line::styled(text, style));
                        }
                        if hex_strip_rows > 0 {
                            let linkage = selected_struct_field(report, selected_field);
                            let (caption, hl_range, focus_row) = match linkage {
                                Some((field, Some(range))) => {
                                    let focus_row = range.start / 16;
                                    let cap = format!(
                                        "─ Hex 联动 · +{:#x}..+{:#x} ({} B) {} ({}) ─",
                                        range.start,
                                        range.end,
                                        field.size,
                                        escaped(&field.name),
                                        escaped(&field.type_desc)
                                    );
                                    (cap, Some(range), focus_row)
                                }
                                Some((field, None)) => (
                                    format!(
                                        "─ Hex 联动 · {} (+{:#x}, {} B) 超出当前读取范围 ─",
                                        escaped(&field.name),
                                        field.offset,
                                        field.size
                                    ),
                                    None,
                                    0,
                                ),
                                None => (String::from("─ Hex 联动 ─"), None, 0),
                            };
                            lines.push(Line::styled(
                                caption,
                                Style::default().fg(color_accent()).bg(color_surface()),
                            ));
                            let total_rows = report.bytes.len().div_ceil(16);
                            let hex_start = focus_row
                                .saturating_sub(1)
                                .min(total_rows.saturating_sub(hex_strip_rows));
                            for row_idx in hex_start..total_rows.min(hex_start + hex_strip_rows) {
                                lines.push(render_hex_line_highlighted(
                                    report.address,
                                    row_idx * 16,
                                    &report.bytes,
                                    &report.valid_mask,
                                    hl_range.as_ref(),
                                ));
                            }
                        }
                    } else {
                        lines.push(Line::styled(
                            "未指定结构体类型。按 s 输入 ISF/PDB 结构体名（如 task_struct / _EPROCESS / mm_struct）。",
                            Style::default().fg(color_muted()).bg(color_surface()),
                        ));
                    }
                }
                InspectorTab::Disasm => {
                    if report.disasm.is_empty() {
                        lines.push(Line::styled(
                            "无可反汇编指令（当前区域缺页或架构暂不支持 Capstone 反汇编）。",
                            Style::default().fg(color_muted()).bg(color_surface()),
                        ));
                    } else {
                        for insn in report.disasm.iter().skip(scroll).take(body_height) {
                            let note = insn
                                .annotation
                                .as_deref()
                                .map(|a| format!("  ; {}", escaped(a)))
                                .unwrap_or_default();
                            let text = format!(
                                "{:016x}  {:<22} {:<8} {}{note}",
                                insn.address,
                                escaped(&insn.bytes),
                                escaped(&insn.mnemonic),
                                escaped(&insn.op_str)
                            );
                            let style = if insn.annotation.is_some() {
                                Style::default().fg(color_accent()).bg(color_surface())
                            } else {
                                Style::default().fg(color_text()).bg(color_surface())
                            };
                            lines.push(Line::styled(text, style));
                        }
                    }
                }
                InspectorTab::Telescope => {
                    if report.telescope.is_empty() {
                        lines.push(Line::styled(
                            "无指针链数据（读取长度不足一个机器字或未启用 Telescope 展开）。",
                            Style::default().fg(color_muted()).bg(color_surface()),
                        ));
                    } else {
                        lines.push(Line::styled(
                            format!(
                                "Telescope 智能指针链 ({} 槽位) · ↑↓ 选槽位 · Enter 跟随指针 · ←/→ 历史",
                                report.telescope.len()
                            ),
                            Style::default().fg(color_muted()).bg(color_surface()),
                        ));
                        let list_height = body_height.saturating_sub(1).max(1);
                        let sel = selected_slot.min(report.telescope.len().saturating_sub(1));
                        let start = if sel >= scroll + list_height {
                            sel + 1 - list_height
                        } else if sel < scroll {
                            sel
                        } else {
                            scroll
                        };
                        for (idx, slot) in report
                            .telescope
                            .iter()
                            .enumerate()
                            .skip(start)
                            .take(list_height)
                        {
                            lines.push(render_telescope_slot_line(slot, idx == sel));
                        }
                    }
                }
            }
        } else {
            lines.push(Line::styled(
                format!(
                    "内存检查未完成: {}",
                    escaped(self.last_error.as_deref().unwrap_or("按 g 输入地址或符号"))
                ),
                Style::default().fg(color_warn()).bg(color_surface()),
            ));
        }

        frame.render_widget(
            Paragraph::new(lines)
                .style(Style::default().fg(color_text()).bg(color_surface()))
                .block(panel().title(Line::from(vec![
                    Span::styled(
                        " 内存检查器 ",
                        Style::default()
                            .fg(color_focus())
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        "· Hex / 结构体 / 反汇编 / Telescope ",
                        Style::default().fg(color_muted()),
                    ),
                ]))),
            popup,
        );

        // Draw clickable tab bar on row popup.y + 1.
        if popup.height >= 3 && popup.width >= 10 {
            let tab_y = popup.y + 1;
            let mut tx = popup.x + 2;
            let tabs = [
                (InspectorTab::Hex, "1 Hex", KeyCode::Char('1')),
                (InspectorTab::Struct, "2 结构体", KeyCode::Char('2')),
                (InspectorTab::Disasm, "3 反汇编", KeyCode::Char('3')),
                (InspectorTab::Telescope, "4 指针链", KeyCode::Char('4')),
            ];
            for (kind, name, key) in tabs {
                let active = tab == kind;
                let label = if active {
                    format!("[{name}]")
                } else {
                    format!(" {name} ")
                };
                let w = Span::raw(&label).width().cells();
                if tx + w >= popup.right().saturating_sub(1) {
                    break;
                }
                let rect = Rect::new(tx, tab_y, w, 1);
                let style = if active {
                    Style::default()
                        .fg(color_focus())
                        .bg(color_selected_bg())
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(color_muted()).bg(color_surface())
                };
                frame.render_widget(Paragraph::new(label).style(style), rect);
                self.hits.borrow_mut().buttons.push((rect, key));
                tx = tx.saturating_add(w).saturating_add(1);
            }
        }

        let mut x = popup.x + 1;
        let max_btn_right = popup.right().saturating_sub(9);
        for (label, key, enabled) in [
            ("[g 跳转]", KeyCode::Char('g'), self.job.is_none()),
            ("[s 结构体]", KeyCode::Char('s'), self.job.is_none()),
            (
                "[← 后退]",
                KeyCode::Left,
                !self.inspector_history.is_empty() && self.job.is_none(),
            ),
            (
                "[→ 前进]",
                KeyCode::Right,
                !self.inspector_forward.is_empty() && self.job.is_none(),
            ),
            (
                "[t 标签页]",
                KeyCode::Char('t'),
                self.inspector_report.is_some(),
            ),
            (
                "[c 复制]",
                KeyCode::Char('c'),
                self.inspector_report.is_some(),
            ),
        ] {
            let width = Span::raw(label).width().cells();
            if x + width > max_btn_right {
                break;
            }
            let rect = Rect::new(x, popup.bottom().saturating_sub(1), width, 1);
            frame.render_widget(
                Paragraph::new(label).style(
                    Style::default()
                        .fg(if enabled {
                            color_accent()
                        } else {
                            color_muted()
                        })
                        .bg(color_surface()),
                ),
                rect,
            );
            if enabled {
                self.hits.borrow_mut().buttons.push((rect, key));
            }
            x += width + 1;
        }
    }

    fn sync_hex_scroll_to_field(&self, selected_field: usize) -> usize {
        self.inspector_report
            .as_deref()
            .and_then(|r| selected_struct_field(r, selected_field))
            .and_then(|(_, range)| range)
            .map_or(0, |r| (r.start / 16).saturating_sub(1))
    }

    pub(super) fn memory_inspector_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        let Dialog::MemoryInspector {
            tab,
            scroll,
            selected_field,
            selected_slot,
        } = &mut dialog
        else {
            self.dialog = Some(dialog);
            return;
        };

        let clamp_field = |cur: &mut usize, report: Option<&crate::inspector::InspectReport>| {
            let max = report
                .and_then(|r| r.structure.as_ref())
                .map_or(0, |s| s.fields.len().saturating_sub(1));
            *cur = (*cur).min(max);
        };
        let clamp_slot = |cur: &mut usize, report: Option<&crate::inspector::InspectReport>| {
            let max = report.map_or(0, |r| r.telescope.len().saturating_sub(1));
            *cur = (*cur).min(max);
        };

        match key.code {
            KeyCode::Char('1') => {
                *tab = InspectorTab::Hex;
                clamp_field(selected_field, self.inspector_report.as_deref());
                *scroll = self.sync_hex_scroll_to_field(*selected_field);
            }
            KeyCode::Char('2') => {
                *tab = InspectorTab::Struct;
                clamp_field(selected_field, self.inspector_report.as_deref());
                *scroll = 0;
                sync_list_scroll(
                    *selected_field,
                    scroll,
                    self.inspector_list_height(InspectorTab::Struct),
                );
            }
            KeyCode::Char('3') => {
                *tab = InspectorTab::Disasm;
                *scroll = 0;
            }
            KeyCode::Char('4') => {
                *tab = InspectorTab::Telescope;
                clamp_slot(selected_slot, self.inspector_report.as_deref());
                *scroll = 0;
                sync_list_scroll(
                    *selected_slot,
                    scroll,
                    self.inspector_list_height(InspectorTab::Telescope),
                );
            }
            KeyCode::Tab | KeyCode::BackTab => {
                *tab = if key.code == KeyCode::BackTab {
                    tab.prev()
                } else {
                    tab.next()
                };
                match *tab {
                    InspectorTab::Hex => {
                        clamp_field(selected_field, self.inspector_report.as_deref());
                        *scroll = self.sync_hex_scroll_to_field(*selected_field);
                    }
                    InspectorTab::Struct => {
                        clamp_field(selected_field, self.inspector_report.as_deref());
                        *scroll = 0;
                        sync_list_scroll(
                            *selected_field,
                            scroll,
                            self.inspector_list_height(InspectorTab::Struct),
                        );
                    }
                    InspectorTab::Disasm => {
                        *scroll = 0;
                    }
                    InspectorTab::Telescope => {
                        clamp_slot(selected_slot, self.inspector_report.as_deref());
                        *scroll = 0;
                        sync_list_scroll(
                            *selected_slot,
                            scroll,
                            self.inspector_list_height(InspectorTab::Telescope),
                        );
                    }
                }
            }
            KeyCode::Char('n') if *tab == InspectorTab::Hex => {
                if let Some(st) = self
                    .inspector_report
                    .as_ref()
                    .and_then(|r| r.structure.as_ref())
                    && !st.fields.is_empty()
                {
                    let cur = (*selected_field).min(st.fields.len() - 1);
                    *selected_field = (cur + 1) % st.fields.len();
                    *scroll = self.sync_hex_scroll_to_field(*selected_field);
                }
            }
            KeyCode::Char('p') if *tab == InspectorTab::Hex => {
                if let Some(st) = self
                    .inspector_report
                    .as_ref()
                    .and_then(|r| r.structure.as_ref())
                    && !st.fields.is_empty()
                {
                    let cur = (*selected_field).min(st.fields.len() - 1);
                    *selected_field = if cur == 0 {
                        st.fields.len() - 1
                    } else {
                        cur - 1
                    };
                    *scroll = self.sync_hex_scroll_to_field(*selected_field);
                }
            }
            KeyCode::Char('g') if self.job.is_none() => {
                self.back_dialog = Some(Box::new(dialog));
                self.open_input(InputKind::InspectAddress);
                return;
            }
            KeyCode::Char('s') if self.job.is_none() => {
                self.back_dialog = Some(Box::new(dialog));
                self.open_input(InputKind::InspectStruct);
                return;
            }
            KeyCode::Char('c') => {
                if let Some(report) = &self.inspector_report {
                    let text = report.render_text(tab.view());
                    self.copy_detail(&text);
                }
            }
            KeyCode::Char('t') => {
                if let Some(report) = self.inspector_report.clone() {
                    let title = format!("内存 {:#x}", report.address);
                    let text = report.render_text(InspectView::All);
                    self.open_titled_detail_tab(title, text);
                    return;
                }
            }
            KeyCode::Backspace | KeyCode::Left if self.job.is_none() => {
                if let Some(prev) = self.inspector_history.pop() {
                    if let Some(cur) = self.current_inspector_breadcrumb(*tab) {
                        self.inspector_forward.push(cur);
                        if self.inspector_forward.len() > 64 {
                            self.inspector_forward.remove(0);
                        }
                    }
                    self.launch_inspector_query(prev.query, prev.tab);
                    return;
                }
            }
            KeyCode::Right if self.job.is_none() => {
                if let Some(next) = self.inspector_forward.pop() {
                    if let Some(cur) = self.current_inspector_breadcrumb(*tab) {
                        self.inspector_history.push(cur);
                        if self.inspector_history.len() > 64 {
                            self.inspector_history.remove(0);
                        }
                    }
                    self.launch_inspector_query(next.query, next.tab);
                    return;
                }
            }
            KeyCode::Char('[') if self.job.is_none() => {
                if let Some(mut q) = self.inspector_query.clone()
                    && let Some(addr) = q.address
                {
                    let cur_tab = *tab;
                    self.push_inspector_history(cur_tab);
                    let step = q.length.max(64) as u64;
                    q.address = Some(addr.saturating_sub(step));
                    q.symbol_name = None;
                    self.launch_inspector_query(q, cur_tab);
                    return;
                }
            }
            KeyCode::Char(']') if self.job.is_none() => {
                if let Some(mut q) = self.inspector_query.clone()
                    && let Some(addr) = q.address
                {
                    let cur_tab = *tab;
                    self.push_inspector_history(cur_tab);
                    let step = q.length.max(64) as u64;
                    q.address = Some(addr.saturating_add(step));
                    q.symbol_name = None;
                    self.launch_inspector_query(q, cur_tab);
                    return;
                }
            }
            KeyCode::Enter if *tab == InspectorTab::Struct && self.job.is_none() => {
                let target = self
                    .inspector_report
                    .as_ref()
                    .and_then(|r| r.structure.as_ref())
                    .and_then(|st| st.fields.get(*selected_field))
                    .and_then(|f| {
                        f.follow_address
                            .map(|addr| (addr, f.follow_type.clone(), f.follow_inline))
                    });
                if let Some((addr, follow_type, inline)) = target {
                    self.push_inspector_history(*tab);
                    let mut next = self.inspector_query.clone().unwrap_or_default();
                    if next.space == SpaceKind::Physical && !inline {
                        next.space = SpaceKind::Kernel;
                    }
                    next.address = Some(addr);
                    next.symbol_name = None;
                    next.struct_name = follow_type.clone();
                    let next_tab = if follow_type.is_some() {
                        InspectorTab::Struct
                    } else {
                        InspectorTab::Hex
                    };
                    self.launch_inspector_query(next, next_tab);
                    return;
                }
            }
            KeyCode::Enter if *tab == InspectorTab::Telescope && self.job.is_none() => {
                let target = self
                    .inspector_report
                    .as_ref()
                    .and_then(|r| r.telescope.get(*selected_slot))
                    .and_then(|slot| slot.follow_address);
                if let Some(addr) = target {
                    self.push_inspector_history(*tab);
                    let mut next = self.inspector_query.clone().unwrap_or_default();
                    next.address = Some(addr);
                    next.symbol_name = None;
                    next.struct_name = None;
                    self.launch_inspector_query(next, InspectorTab::Telescope);
                    return;
                }
            }
            KeyCode::Up | KeyCode::Char('k') => match *tab {
                InspectorTab::Struct => {
                    *selected_field = selected_field.saturating_sub(1);
                    sync_list_scroll(
                        *selected_field,
                        scroll,
                        self.inspector_list_height(InspectorTab::Struct),
                    );
                }
                InspectorTab::Telescope => {
                    *selected_slot = selected_slot.saturating_sub(1);
                    sync_list_scroll(
                        *selected_slot,
                        scroll,
                        self.inspector_list_height(InspectorTab::Telescope),
                    );
                }
                InspectorTab::Hex | InspectorTab::Disasm => {
                    *scroll = scroll.saturating_sub(1);
                }
            },
            KeyCode::Down | KeyCode::Char('j') => match *tab {
                InspectorTab::Struct => {
                    let max = self.inspector_selectable_max(*tab).unwrap_or(0);
                    *selected_field = selected_field.saturating_add(1).min(max);
                    sync_list_scroll(
                        *selected_field,
                        scroll,
                        self.inspector_list_height(InspectorTab::Struct),
                    );
                }
                InspectorTab::Telescope => {
                    let max = self.inspector_selectable_max(*tab).unwrap_or(0);
                    *selected_slot = selected_slot.saturating_add(1).min(max);
                    sync_list_scroll(
                        *selected_slot,
                        scroll,
                        self.inspector_list_height(InspectorTab::Telescope),
                    );
                }
                InspectorTab::Hex | InspectorTab::Disasm => {
                    let max = self.inspector_max_scroll(*tab);
                    *scroll = scroll.saturating_add(1).min(max);
                }
            },
            KeyCode::PageUp => match *tab {
                InspectorTab::Struct => {
                    *selected_field = selected_field.saturating_sub(10);
                    sync_list_scroll(
                        *selected_field,
                        scroll,
                        self.inspector_list_height(InspectorTab::Struct),
                    );
                }
                InspectorTab::Telescope => {
                    *selected_slot = selected_slot.saturating_sub(10);
                    sync_list_scroll(
                        *selected_slot,
                        scroll,
                        self.inspector_list_height(InspectorTab::Telescope),
                    );
                }
                InspectorTab::Hex | InspectorTab::Disasm => {
                    *scroll = scroll.saturating_sub(10);
                }
            },
            KeyCode::PageDown => match *tab {
                InspectorTab::Struct => {
                    let max = self.inspector_selectable_max(*tab).unwrap_or(0);
                    *selected_field = selected_field.saturating_add(10).min(max);
                    sync_list_scroll(
                        *selected_field,
                        scroll,
                        self.inspector_list_height(InspectorTab::Struct),
                    );
                }
                InspectorTab::Telescope => {
                    let max = self.inspector_selectable_max(*tab).unwrap_or(0);
                    *selected_slot = selected_slot.saturating_add(10).min(max);
                    sync_list_scroll(
                        *selected_slot,
                        scroll,
                        self.inspector_list_height(InspectorTab::Telescope),
                    );
                }
                InspectorTab::Hex | InspectorTab::Disasm => {
                    let max = self.inspector_max_scroll(*tab);
                    *scroll = scroll.saturating_add(10).min(max);
                }
            },
            KeyCode::Home => {
                *scroll = 0;
                match *tab {
                    InspectorTab::Struct => *selected_field = 0,
                    InspectorTab::Telescope => *selected_slot = 0,
                    InspectorTab::Hex | InspectorTab::Disasm => {}
                }
            }
            KeyCode::End => match *tab {
                InspectorTab::Struct => {
                    let max = self.inspector_selectable_max(*tab).unwrap_or(0);
                    *selected_field = max;
                    sync_list_scroll(
                        *selected_field,
                        scroll,
                        self.inspector_list_height(InspectorTab::Struct),
                    );
                }
                InspectorTab::Telescope => {
                    let max = self.inspector_selectable_max(*tab).unwrap_or(0);
                    *selected_slot = max;
                    sync_list_scroll(
                        *selected_slot,
                        scroll,
                        self.inspector_list_height(InspectorTab::Telescope),
                    );
                }
                InspectorTab::Hex | InspectorTab::Disasm => {
                    *scroll = self.inspector_max_scroll(*tab);
                }
            },
            _ => {}
        }
        self.dialog = Some(dialog);
    }

    fn inspector_list_height(&self, tab: InspectorTab) -> usize {
        let popup = self.hits.borrow().popup;
        if popup.height == 0 {
            return 10;
        }
        let header_lines = match &self.inspector_report {
            Some(report) => {
                4 + usize::from(!report.translations.is_empty())
                    + usize::from(!report.diagnostics.is_empty())
            }
            None => 4,
        };
        let body_height = usize::from(popup.height.saturating_sub(2)).saturating_sub(header_lines);
        match tab {
            InspectorTab::Struct => {
                let avail = body_height.saturating_sub(1);
                let has_bytes = self
                    .inspector_report
                    .as_ref()
                    .is_some_and(|r| !r.bytes.is_empty());
                if avail >= 8 && has_bytes {
                    let strip = (avail / 3).clamp(2, 4);
                    avail.saturating_sub(strip + 1).max(2)
                } else {
                    avail.max(1)
                }
            }
            InspectorTab::Telescope => body_height.saturating_sub(1).max(1),
            InspectorTab::Hex | InspectorTab::Disasm => body_height.max(1),
        }
    }

    fn inspector_selectable_max(&self, tab: InspectorTab) -> Option<usize> {
        match tab {
            InspectorTab::Struct => Some(
                self.inspector_report
                    .as_ref()
                    .and_then(|r| r.structure.as_ref())
                    .map_or(0, |s| s.fields.len().saturating_sub(1)),
            ),
            InspectorTab::Telescope => Some(
                self.inspector_report
                    .as_ref()
                    .map_or(0, |r| r.telescope.len().saturating_sub(1)),
            ),
            InspectorTab::Hex | InspectorTab::Disasm => None,
        }
    }

    fn inspector_max_scroll(&self, tab: InspectorTab) -> usize {
        let Some(report) = &self.inspector_report else {
            return 0;
        };
        let popup = self.hits.borrow().popup;
        let visible = popup.height.saturating_sub(8) as usize;
        let total = match tab {
            InspectorTab::Hex => report.bytes.len().div_ceil(16),
            InspectorTab::Struct => report.structure.as_ref().map_or(0, |s| s.fields.len()),
            InspectorTab::Disasm => report.disasm.len(),
            InspectorTab::Telescope => report.telescope.len(),
        };
        total.saturating_sub(visible)
    }

    /// Open a VisiData-style descending Frequency Table for `column` (or the
    /// currently selected/sorted/leftmost visible column) over the current filtered index.
    pub(super) fn open_frequency_table(&mut self, column: Option<usize>) {
        let _ = self.try_open_frequency_table(column);
    }

    fn try_open_frequency_table(&mut self, column: Option<usize>) -> bool {
        let Some(result) = self.result() else {
            self.status = "尚无结果；先运行插件".into();
            return false;
        };
        if result.columns.is_empty() {
            self.status = "当前结果不包含列".into();
            return false;
        }
        if self.view_pending() {
            self.status = "结果索引构建中，请等待完成后再统计频次".into();
            return false;
        }
        let col_count = result.columns.len();
        let target_col = column
            .or_else(|| self.active_frequency_column())
            .unwrap_or(0)
            .min(col_count.saturating_sub(1));
        let rows = self.visible();
        if self.view_pending() {
            self.status = "结果索引构建中，请等待完成后再统计频次".into();
            return false;
        }
        let Some(table) = rows.index.frequency_table(result, target_col, &|| false) else {
            self.status = "频次统计未能完成".into();
            return false;
        };
        self.selected_column = Some(target_col);
        if table.truncated {
            self.status = format!(
                "频次聚合共 {} 个唯一值，已截断仅展示前 {} 项",
                table.unique_values,
                table.entries.len()
            );
        }
        self.dialog = Some(Dialog::Frequency {
            table,
            selected: 0,
            scroll: 0,
        });
        true
    }

    fn frequency_visible_rows(&self) -> usize {
        let hits = self.hits.borrow();
        if hits.popup_list.height > 2 {
            usize::from(hits.popup_list.height - 2)
        } else if hits.popup.height > 4 {
            usize::from(hits.popup.height - 4)
        } else {
            10
        }
    }

    pub(super) fn draw_frequency_dialog(
        &self,
        frame: &mut Frame,
        popup: Rect,
        table: &crate::result_view::FrequencyTable,
        selected: usize,
        scroll: usize,
    ) {
        let col_count = self.result().map_or(1, |r| r.columns.len().max(1));
        let inner_width = usize::from(popup.width.saturating_sub(2));
        let inner_height = usize::from(popup.height.saturating_sub(2));

        let mut lines: Vec<Line<'static>> = Vec::new();
        let query_desc = if self.query.trim().is_empty() {
            String::from("无")
        } else {
            escaped(&self.query)
        };
        let truncated_note = if table.truncated {
            format!("（已截断，仅展示前 {} 项）", table.entries.len())
        } else {
            String::new()
        };
        lines.push(Line::styled(
            truncate_with_ellipsis(
                &format!(
                    "共 {} 行 · {} 个唯一值{truncated_note} · 当前筛选: {query_desc}",
                    table.total_rows, table.unique_values
                ),
                inner_width.max(8),
            ),
            Style::default().fg(color_muted()).bg(color_surface()),
        ));

        // Columns: marker (2) + value + "  " + count (7) + "  " + pct (6) + optional bar
        let bar_budget = if inner_width >= 54 {
            16usize
        } else if inner_width >= 42 {
            8usize
        } else {
            0usize
        };
        let fixed_tail = 2 + 7 + 2 + 6 + if bar_budget > 0 { 2 + bar_budget } else { 0 };
        let val_width = inner_width.saturating_sub(2 + fixed_tail).clamp(8, 44);
        let header_line = format!(
            "  {}  {}  {}{}",
            pad_display_width("值", val_width),
            pad_display_width_left("频次", 7),
            pad_display_width_left("占比", 6),
            if bar_budget > 0 { "  分布" } else { "" }
        );
        lines.push(Line::styled(
            header_line,
            Style::default()
                .fg(color_accent())
                .bg(color_surface())
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        ));

        let header_rows = lines.len();
        let list_height = inner_height.saturating_sub(header_rows).max(1);
        let sel = selected.min(table.entries.len().saturating_sub(1));
        let start = if sel >= scroll + list_height {
            sel + 1 - list_height
        } else if sel < scroll {
            sel
        } else {
            scroll
        };

        if table.entries.is_empty() {
            lines.push(Line::styled(
                "  当前筛选条件下没有可统计的行。",
                Style::default().fg(color_muted()).bg(color_surface()),
            ));
        } else {
            let max_count = table.entries.first().map_or(1, |e| e.count.max(1));
            for (idx, entry) in table
                .entries
                .iter()
                .enumerate()
                .skip(start)
                .take(list_height)
            {
                let is_sel = idx == sel;
                let bg = if is_sel {
                    color_selected_bg()
                } else if idx % 2 == 1 {
                    color_stripe()
                } else {
                    color_surface()
                };
                let fg = if is_sel { color_focus() } else { color_text() };
                let bold = if is_sel {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                };
                let row_style = Style::default().fg(fg).bg(bg).add_modifier(bold);
                let val_is_empty = entry.value.is_empty();
                let raw_label = if val_is_empty {
                    String::from("(空)")
                } else {
                    escaped(&entry.value)
                };
                let shown_val =
                    pad_display_width(&truncate_with_ellipsis(&raw_label, val_width), val_width);
                let val_style = if val_is_empty && !is_sel {
                    Style::default().fg(color_muted()).bg(bg)
                } else {
                    row_style
                };
                let marker = if is_sel { "› " } else { "  " };
                let mut spans = vec![
                    Span::styled(marker, row_style),
                    Span::styled(shown_val, val_style),
                    Span::styled(
                        format!("  {:>7}  {:>5.1}%", entry.count, entry.percent),
                        row_style,
                    ),
                ];
                if bar_budget > 0 {
                    let bar = frequency_bar(entry.count, max_count, bar_budget);
                    spans.push(Span::styled("  ", row_style));
                    spans.push(Span::styled(
                        bar,
                        Style::default()
                            .fg(if is_sel {
                                color_focus()
                            } else {
                                color_accent()
                            })
                            .bg(bg)
                            .add_modifier(bold),
                    ));
                }
                lines.push(Line::from(spans));
            }
        }

        frame.render_widget(
            Paragraph::new(lines)
                .style(Style::default().fg(color_text()).bg(color_surface()))
                .block(panel().title(Line::from(vec![
                    Span::styled(
                        " 频次聚合 ",
                        Style::default()
                            .fg(color_focus())
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "· 列 [{}/{}] {} ",
                            table.column_index + 1,
                            col_count,
                            escaped(&table.column_name)
                        ),
                        Style::default().fg(color_accent()),
                    ),
                ]))),
            popup,
        );

        // Register clickable list region (row 0 = popup.y + 1 + header_rows).
        let list_top_y = popup
            .y
            .saturating_add(1)
            .saturating_add(u16::try_from(header_rows).unwrap_or(2));
        let list_h_u16 = u16::try_from(list_height).unwrap_or(1);
        {
            let mut hits = self.hits.borrow_mut();
            hits.popup_list = Rect::new(
                popup.x,
                list_top_y.saturating_sub(1),
                popup.width,
                list_h_u16.saturating_add(2),
            );
            hits.popup_offset = start;
        }

        let mut x = popup.x + 1;
        let max_btn_right = popup.right().saturating_sub(9);
        let has_rows = !table.entries.is_empty();
        for (label, key, enabled) in [
            ("[Enter 下钻]", KeyCode::Enter, has_rows),
            ("[! 排除]", KeyCode::Char('!'), has_rows),
            ("[←/→ 切列]", KeyCode::Right, col_count > 1),
            ("[t 标签页]", KeyCode::Char('t'), true),
            ("[c 复制]", KeyCode::Char('c'), true),
        ] {
            let width = Span::raw(label).width().cells();
            if x + width > max_btn_right {
                break;
            }
            let rect = Rect::new(x, popup.bottom().saturating_sub(1), width, 1);
            frame.render_widget(
                Paragraph::new(label).style(
                    Style::default()
                        .fg(if enabled {
                            color_accent()
                        } else {
                            color_muted()
                        })
                        .bg(color_surface()),
                ),
                rect,
            );
            if enabled {
                self.hits.borrow_mut().buttons.push((rect, key));
            }
            x += width + 1;
        }
    }

    pub(super) fn frequency_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        let Dialog::Frequency {
            table,
            selected,
            scroll,
        } = &mut dialog
        else {
            self.dialog = Some(dialog);
            return;
        };

        let len = table.entries.len();
        let visible = self.frequency_visible_rows();
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                *selected = selected.saturating_sub(1);
                sync_list_scroll(*selected, scroll, visible);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                *selected = selected.saturating_add(1).min(len.saturating_sub(1));
                sync_list_scroll(*selected, scroll, visible);
            }
            KeyCode::PageUp => {
                *selected = selected.saturating_sub(10);
                sync_list_scroll(*selected, scroll, visible);
            }
            KeyCode::PageDown => {
                *selected = selected.saturating_add(10).min(len.saturating_sub(1));
                sync_list_scroll(*selected, scroll, visible);
            }
            KeyCode::Home => {
                *selected = 0;
                *scroll = 0;
            }
            KeyCode::End => {
                *selected = len.saturating_sub(1);
                sync_list_scroll(*selected, scroll, visible);
            }
            KeyCode::Left | KeyCode::BackTab => {
                let col_count = self.result().map_or(0, |r| r.columns.len());
                if col_count > 1 {
                    let prev_col = (table.column_index + col_count - 1) % col_count;
                    if self.try_open_frequency_table(Some(prev_col)) {
                        return;
                    }
                }
            }
            KeyCode::Right | KeyCode::Tab => {
                let col_count = self.result().map_or(0, |r| r.columns.len());
                if col_count > 1 {
                    let next_col = (table.column_index + 1) % col_count;
                    if self.try_open_frequency_table(Some(next_col)) {
                        return;
                    }
                }
            }
            KeyCode::Enter => {
                if let Some(entry) = table.entries.get(*selected) {
                    let clause = crate::result_view::format_column_filter(
                        &table.column_name,
                        &entry.value,
                        false,
                    );
                    self.query = crate::result_view::append_filter_clause(&self.query, &clause);
                    self.row = 0;
                    self.focus = Focus::Content;
                    self.status =
                        format!("已按列下钻筛选: {}（/ 编辑 · Esc 清除）", escaped(&clause));
                    return;
                }
            }
            KeyCode::Char('!') => {
                if let Some(entry) = table.entries.get(*selected) {
                    let clause = crate::result_view::format_column_filter(
                        &table.column_name,
                        &entry.value,
                        true,
                    );
                    self.query = crate::result_view::append_filter_clause(&self.query, &clause);
                    self.row = 0;
                    self.focus = Focus::Content;
                    self.status = format!("已排除列值: {}（/ 编辑 · Esc 清除）", escaped(&clause));
                    return;
                }
            }
            KeyCode::Char('c') => {
                let text = format_frequency_text(table, &self.query);
                self.copy_detail(&text);
            }
            KeyCode::Char('t') => {
                let title = format!("频次 · {}", escaped(&table.column_name));
                let text = format_frequency_text(table, &self.query);
                self.open_titled_detail_tab(title, text);
                return;
            }
            _ => {}
        }
        self.dialog = Some(dialog);
    }
}

fn sync_list_scroll(selected: usize, scroll: &mut usize, visible: usize) {
    let visible = visible.max(1);
    if selected < *scroll {
        *scroll = selected;
    } else if selected >= scroll.saturating_add(visible) {
        *scroll = selected.saturating_add(1).saturating_sub(visible);
    }
}

fn pad_display_width(text: &str, target: usize) -> String {
    let w = Span::raw(text).width();
    if w >= target {
        text.to_owned()
    } else {
        format!("{text}{}", " ".repeat(target - w))
    }
}

fn pad_display_width_left(text: &str, target: usize) -> String {
    let w = Span::raw(text).width();
    if w >= target {
        text.to_owned()
    } else {
        format!("{}{text}", " ".repeat(target - w))
    }
}

fn frequency_bar(count: usize, max_count: usize, width: usize) -> String {
    if count == 0 || max_count == 0 || width == 0 {
        return String::new();
    }
    let halves = (count.saturating_mul(width).saturating_mul(2)) / max_count.max(1);
    let full = halves / 2;
    let half = halves % 2;
    let mut out = "█".repeat(full.min(width));
    if half == 1 && full < width {
        out.push('▌');
    } else if out.is_empty() {
        out.push('▏');
    }
    out
}

fn format_frequency_text(table: &crate::result_view::FrequencyTable, query: &str) -> String {
    let truncated_note = if table.truncated {
        format!(" · 已截断仅展示前 {} 项", table.entries.len())
    } else {
        String::new()
    };
    let mut out = format!(
        "频次聚合 · 列: {} (共 {} 行 · {} 个唯一值{truncated_note})\n",
        escaped(&table.column_name),
        table.total_rows,
        table.unique_values
    );
    if !query.trim().is_empty() {
        out.push_str(&format!("筛选条件: {}\n", escaped(query)));
    }
    out.push('\n');
    for entry in &table.entries {
        let label = if entry.value.is_empty() {
            String::from("(空)")
        } else {
            escaped(&entry.value)
        };
        out.push_str(&format!(
            "{:>7}  ({:>5.1}%)  {}\n",
            entry.count, entry.percent, label
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspector::{
        AddressAnnotation, DisasmLine, InspectReport, PageTranslation, StructFieldView,
        StructInspection, TelescopeHop, TelescopePreview, TelescopeSlot, TelescopeStopReason,
    };
    use ratatui::{Terminal, backend::TestBackend};

    fn sample_inspector_report() -> InspectReport {
        let mut bytes = vec![0x90u8; 32];
        bytes[0..8].copy_from_slice(&0xffff_ffff_8120_0000u64.to_le_bytes());
        bytes[8..16].copy_from_slice(&0x0000_0000_0000_002au64.to_le_bytes());
        bytes[16..20].copy_from_slice(b"sshd");
        InspectReport {
            os: "linux".into(),
            arch: "x64".into(),
            space: "kernel".into(),
            pid: None,
            address: 0xffff_8880_0000_1000,
            resolved_symbol: Some("init_task".into()),
            length: 32,
            complete: true,
            banner: "Linux version 6.1.0".into(),
            symbol_label: "test.isf".into(),
            bytes,
            valid_mask: vec![true; 32],
            translations: vec![PageTranslation {
                va: 0xffff_8880_0000_1000,
                pa: Some(0x1000),
                error: None,
            }],
            hex_lines: crate::inspector::format_hex_lines(
                0xffff_8880_0000_1000,
                &[0x90; 32],
                &[true; 32],
            ),
            structure: Some(StructInspection {
                type_name: "task_struct".into(),
                size: 32,
                fields: vec![
                    StructFieldView {
                        offset: 0,
                        size: 8,
                        name: "parent".into(),
                        type_desc: "*struct task_struct".into(),
                        value: "0xffffffff81200000 (init_task)".into(),
                        valid: true,
                        follow_address: Some(0xffff_ffff_8120_0000),
                        follow_inline: false,
                        follow_type: Some("task_struct".into()),
                    },
                    StructFieldView {
                        offset: 16,
                        size: 4,
                        name: "comm".into(),
                        type_desc: "char[4]".into(),
                        value: "\"sshd\"".into(),
                        valid: true,
                        follow_address: None,
                        follow_inline: false,
                        follow_type: None,
                    },
                ],
                diagnostics: Vec::new(),
            }),
            disasm: vec![DisasmLine {
                address: 0xffff_8880_0000_1000,
                bytes: "90".into(),
                mnemonic: "nop".into(),
                op_str: String::new(),
                annotation: None,
            }],
            telescope: vec![
                TelescopeSlot {
                    index: 0,
                    offset: 0,
                    address: 0xffff_8880_0000_1000,
                    word_size: 8,
                    valid: true,
                    raw_value: Some(0xffff_ffff_8120_0000),
                    annotation: None,
                    hops: vec![TelescopeHop {
                        address: 0xffff_ffff_8120_0000,
                        value: Some(0x6468_7373),
                        annotation: Some(AddressAnnotation {
                            kind: "vma".into(),
                            label: "rwxp /sh\x1b[31m".into(),
                            permissions: Some("rwxp".into()),
                            path: Some("/sh".into()),
                            executable: true,
                        }),
                        readable: true,
                        pa: Some(0x2000),
                    }],
                    stop_reason: TelescopeStopReason::String,
                    cycle_target: None,
                    preview: Some(TelescopePreview::Ascii {
                        text: "sshd\tgo".into(),
                    }),
                    follow_address: Some(0xffff_ffff_8120_0000),
                },
                TelescopeSlot {
                    index: 1,
                    offset: 8,
                    address: 0xffff_8880_0000_1008,
                    word_size: 8,
                    valid: true,
                    raw_value: Some(0xffff_8880_0000_1008),
                    annotation: None,
                    hops: Vec::new(),
                    stop_reason: TelescopeStopReason::Cycle,
                    cycle_target: Some(0xffff_8880_0000_1008),
                    preview: None,
                    follow_address: None,
                },
            ],
            diagnostics: Vec::new(),
        }
    }

    fn render_terminal(app: &App, width: u16, height: u16) -> Terminal<TestBackend> {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        terminal
    }

    fn compact_screen(terminal: &Terminal<TestBackend>) -> String {
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .filter(|s| *s != " ")
            .collect()
    }

    fn settle_worker(app: &mut App) {
        if let Some(worker) = app.worker.take() {
            worker.join().unwrap();
        }
        app.drain();
    }

    #[test]
    fn memory_inspector_renders_tabs_and_expands_to_detail_tab() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(
            None,
            dir.path().to_path_buf(),
            dir.path().join("cache"),
            Settings::default(),
        );
        app.inspector_report = Some(Arc::new(sample_inspector_report()));
        app.dialog = Some(Dialog::MemoryInspector {
            tab: InspectorTab::Struct,
            scroll: 0,
            selected_field: 0,
            selected_slot: 0,
        });

        let terminal = render_terminal(&app, 110, 32);
        let compact = compact_screen(&terminal);
        assert!(compact.contains("内存检查器"));
        assert!(compact.contains("task_struct"));
        assert!(compact.contains("parent"));
        assert!(compact.contains("Hex联动"));
        assert!(compact.contains("4指针链"));

        // Switch to Disasm with '3', Telescope with '4', then expand to Detail tab with 't'.
        app.dialog_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
        assert!(matches!(
            app.dialog,
            Some(Dialog::MemoryInspector {
                tab: InspectorTab::Disasm,
                ..
            })
        ));
        app.dialog_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        assert!(matches!(
            app.dialog,
            Some(Dialog::MemoryInspector {
                tab: InspectorTab::Telescope,
                ..
            })
        ));
        let terminal = render_terminal(&app, 110, 32);
        let tele_screen = compact_screen(&terminal);
        assert!(tele_screen.contains("Telescope智能指针链"), "{tele_screen}");
        assert!(tele_screen.contains("rwxp/sh\\u{1b}[31m"), "{tele_screen}");
        assert!(tele_screen.contains("sshd\\tgo"), "{tele_screen}");
        assert!(tele_screen.contains("[环->"), "{tele_screen}");

        app.dialog_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
        assert!(app.dialog.is_none());
        assert!(app.active_detail().is_some());
    }

    #[test]
    fn memory_inspector_struct_hex_linkage_and_breadcrumbs_work_across_themes() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(
            None,
            dir.path().to_path_buf(),
            dir.path().join("cache"),
            Settings::default(),
        );
        let q0 = InspectorQuery {
            address: Some(0xffff_8880_0000_1000),
            struct_name: Some("task_struct".into()),
            ..Default::default()
        };
        app.inspector_query = Some(q0.clone());
        app.inspector_report = Some(Arc::new(sample_inspector_report()));
        app.inspector_history.push(InspectorBreadcrumb {
            query: InspectorQuery {
                address: Some(0xffff_8880_0000_0800),
                ..Default::default()
            },
            tab: InspectorTab::Hex,
            label: "root_sym".into(),
        });
        app.inspector_forward.push(InspectorBreadcrumb {
            query: InspectorQuery {
                address: Some(0xffff_8880_0000_2000),
                ..Default::default()
            },
            tab: InspectorTab::Telescope,
            label: "0xffff888000002000".into(),
        });
        app.dialog = Some(Dialog::MemoryInspector {
            tab: InspectorTab::Struct,
            scroll: 0,
            selected_field: 1, // `comm` at offset +0x10..+0x14 ("sshd")
            selected_slot: 0,
        });

        // Switch from Struct to Hex via '1' -> keeps selected field linkage & highlights its bytes.
        app.dialog_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE));
        assert!(matches!(
            app.dialog,
            Some(Dialog::MemoryInspector {
                tab: InspectorTab::Hex,
                selected_field: 1,
                ..
            })
        ));
        let mut terminal = Terminal::new(TestBackend::new(110, 32)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let text = compact_screen(&terminal);
        assert!(text.contains("路径:root_sym›init_task(task_struct)(前进:1)"));
        assert!(text.contains("联动字段:comm"));
        assert!(text.contains("|sshd"));

        // Verify exact highlighted cells use color_selected_bg() in Hex view.
        let sel_bg = color_selected_bg();
        let highlighted_cells = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .filter(|c| c.bg == sel_bg)
            .count();
        assert!(
            highlighted_cells >= 8,
            "expected highlighted hex/ascii cells"
        );

        // Pressing 'n' in Hex cycles selected_field back to 0 (`parent`).
        app.dialog_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
        assert!(matches!(
            app.dialog,
            Some(Dialog::MemoryInspector {
                tab: InspectorTab::Hex,
                selected_field: 0,
                ..
            })
        ));

        // Verify all 4 inspector tabs paint every popup cell without Color::Reset in every theme.
        for (theme, _) in THEMES {
            app.settings.theme = (*theme).into();
            for tab in [
                InspectorTab::Hex,
                InspectorTab::Struct,
                InspectorTab::Disasm,
                InspectorTab::Telescope,
            ] {
                app.dialog = Some(Dialog::MemoryInspector {
                    tab,
                    scroll: 0,
                    selected_field: 0,
                    selected_slot: 0,
                });
                terminal.draw(|frame| app.draw(frame)).unwrap();
                let popup = app.hits.borrow().popup;
                for y in popup.y..popup.bottom() {
                    let mut x = popup.x;
                    while x < popup.right() {
                        let cell = &terminal.backend().buffer()[(x, y)];
                        assert_ne!(cell.bg, Color::Reset, "{theme} {tab:?} bg at {x},{y}");
                        assert_ne!(cell.fg, Color::Reset, "{theme} {tab:?} fg at {x},{y}");
                        x += unicode_width::UnicodeWidthStr::width(cell.symbol()).max(1) as u16;
                    }
                }
            }
        }
    }

    #[test]
    fn memory_inspector_navigation_back_and_forward_stacks_work() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("phys.raw");
        std::fs::write(&img, vec![0x90u8; 0x3000]).unwrap();
        let mut app = App::new(
            Some(img),
            dir.path().to_path_buf(),
            dir.path().join("cache"),
            Settings::default(),
        );
        let q_a = InspectorQuery {
            space: SpaceKind::Physical,
            address: Some(0x1000),
            ..Default::default()
        };
        let q_b = InspectorQuery {
            space: SpaceKind::Physical,
            address: Some(0x2000),
            ..Default::default()
        };
        app.inspector_query = Some(q_b.clone());
        app.inspector_history.push(InspectorBreadcrumb {
            query: q_a.clone(),
            tab: InspectorTab::Telescope,
            label: "0x1000".into(),
        });
        app.dialog = Some(Dialog::MemoryInspector {
            tab: InspectorTab::Hex,
            scroll: 0,
            selected_field: 0,
            selected_slot: 0,
        });

        // Go back with Left -> pops q_a from history and pushes q_b to forward stack.
        app.dialog_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        assert!(app.inspector_history.is_empty());
        assert_eq!(app.inspector_forward.len(), 1);
        assert_eq!(app.inspector_forward[0].query.address, Some(0x2000));
        assert_eq!(
            app.inspector_query.as_ref().and_then(|q| q.address),
            Some(0x1000)
        );
        settle_worker(&mut app);
        assert_eq!(
            app.inspector_report.as_ref().map(|r| r.address),
            Some(0x1000)
        );

        // Go forward with Right -> pops q_b from forward stack and restores q_a to history.
        app.dialog_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert!(app.inspector_forward.is_empty());
        assert_eq!(app.inspector_history.len(), 1);
        assert_eq!(app.inspector_history[0].query.address, Some(0x1000));
        assert_eq!(
            app.inspector_query.as_ref().and_then(|q| q.address),
            Some(0x2000)
        );
        settle_worker(&mut app);
        assert_eq!(
            app.inspector_report.as_ref().map(|r| r.address),
            Some(0x2000)
        );
    }

    #[test]
    fn frequency_table_column_selection_drilldown_exclude_and_themes_work() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(
            None,
            dir.path().to_path_buf(),
            dir.path().join("cache"),
            Settings::default(),
        );
        app.page = Page::Analysis;
        app.focus = Focus::Content;
        app.plugin = Plugin::Pslist;
        let result = Results {
            plugin: Plugin::Pslist.name().into(),
            columns: vec!["PID".into(), "PPID".into(), "Name".into()],
            rows: vec![
                vec!["1".into(), "0".into(), "init".into()],
                vec!["10".into(), "1".into(), "svchost.exe".into()],
                vec!["11".into(), "1".into(), "svchost.exe".into()],
                vec!["12".into(), "1".into(), "svchost.exe".into()],
                vec!["13".into(), "1".into(), "evil\x1b[31m".into()],
                vec!["14".into(), "1".into(), String::new()],
            ],
            complete: true,
            diagnostics: Vec::new(),
            banner: String::new(),
            symbol: String::new(),
            page_table: 0,
            historical: false,
            system: "linux".into(),
            kernel_identity: serde_json::Value::Null,
        };
        app.results
            .insert(Plugin::Pslist.name().into(), Arc::new(result));

        // Step selected column right twice: 0 (PID) -> 1 (PPID) -> 2 (Name).
        app.key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert_eq!(app.selected_column, Some(1));
        app.key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert_eq!(app.selected_column, Some(2));

        // Open Frequency Table with 'F' (VisiData shortcut).
        app.key(KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT));
        let Some(Dialog::Frequency { table, .. }) = &app.dialog else {
            panic!("expected Frequency dialog");
        };
        assert_eq!(table.column_index, 2);
        assert_eq!(table.column_name, "Name");
        assert_eq!(table.total_rows, 6);
        assert_eq!(table.entries[0].value, "svchost.exe");
        assert_eq!(table.entries[0].count, 3);

        // Render across all themes & ensure control chars are escaped and no Color::Reset exists.
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        for (theme, _) in THEMES {
            app.settings.theme = (*theme).into();
            terminal.draw(|frame| app.draw(frame)).unwrap();
            let screen = compact_screen(&terminal);
            assert!(screen.contains("频次聚合"));
            assert!(screen.contains("svchost.exe"));
            assert!(screen.contains("50.0%"));
            assert!(screen.contains("evil\\u{1b}[31m"));
            assert!(screen.contains("(空)"));
            let popup = app.hits.borrow().popup;
            for y in popup.y..popup.bottom() {
                let mut x = popup.x;
                while x < popup.right() {
                    let cell = &terminal.backend().buffer()[(x, y)];
                    assert_ne!(cell.bg, Color::Reset, "{theme} freq bg at {x},{y}");
                    assert_ne!(cell.fg, Color::Reset, "{theme} freq fg at {x},{y}");
                    x += unicode_width::UnicodeWidthStr::width(cell.symbol()).max(1) as u16;
                }
            }
        }

        // Switch column inside popup via Left -> PPID, then Right -> Name.
        app.dialog_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        assert!(matches!(
            &app.dialog,
            Some(Dialog::Frequency { table, .. }) if table.column_name == "PPID"
        ));
        app.dialog_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert!(matches!(
            &app.dialog,
            Some(Dialog::Frequency { table, .. }) if table.column_name == "Name"
        ));

        // Exclude top value ('svchost.exe') with '!' -> filters down to 3 remaining rows.
        app.dialog_key(KeyEvent::new(KeyCode::Char('!'), KeyModifiers::NONE));
        assert!(app.dialog.is_none());
        assert_eq!(app.query, "!Name:=svchost.exe");
        assert_eq!(app.visible().len(), 3);

        // Reopen Frequency Table on remaining 3 rows and press Enter to drill down on first entry.
        app.key(KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT));
        assert!(matches!(
            &app.dialog,
            Some(Dialog::Frequency { table, .. }) if table.total_rows == 3
        ));
        app.dialog_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(app.dialog.is_none());
        assert_eq!(app.visible().len(), 1);

        // Clear query, reopen Frequency Table, and click row 0 with mouse to drill down.
        app.query.clear();
        app.key(KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT));
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let list = app.hits.borrow().popup_list;
        app.mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: list.x + 3,
            row: list.y + 1,
            modifiers: KeyModifiers::NONE,
        });
        assert!(app.dialog.is_none());
        assert_eq!(app.query, "Name:=svchost.exe");
        assert_eq!(app.visible().len(), 3);

        // Clicking the Telescope tab button inside Memory Inspector switches to Telescope.
        app.inspector_report = Some(Arc::new(sample_inspector_report()));
        app.dialog = Some(Dialog::MemoryInspector {
            tab: InspectorTab::Hex,
            scroll: 0,
            selected_field: 0,
            selected_slot: 0,
        });
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let tele_btn = app
            .hits
            .borrow()
            .buttons
            .iter()
            .find(|(_, k)| *k == KeyCode::Char('4'))
            .unwrap()
            .0;
        app.mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: tele_btn.x + 1,
            row: tele_btn.y,
            modifiers: KeyModifiers::NONE,
        });
        assert!(matches!(
            app.dialog,
            Some(Dialog::MemoryInspector {
                tab: InspectorTab::Telescope,
                ..
            })
        ));
    }

    #[test]
    fn memory_inspector_separates_struct_field_and_telescope_slot_selection() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(
            None,
            dir.path().to_path_buf(),
            dir.path().join("cache"),
            Settings::default(),
        );
        let mut report = sample_inspector_report();
        // Add extra telescope slots so telescope has 4 slots while struct only has 2 fields.
        for idx in 2..4usize {
            let addr = 0xffff_8880_0000_1000u64 + (idx as u64) * 8;
            report.telescope.push(TelescopeSlot {
                index: idx,
                offset: (idx as u64) * 8,
                address: addr,
                word_size: 8,
                valid: true,
                raw_value: Some(0x1000 + idx as u64),
                annotation: None,
                hops: Vec::new(),
                stop_reason: TelescopeStopReason::Value,
                cycle_target: None,
                preview: None,
                follow_address: None,
            });
        }
        app.inspector_report = Some(Arc::new(report));
        app.dialog = Some(Dialog::MemoryInspector {
            tab: InspectorTab::Struct,
            scroll: 0,
            selected_field: 1, // `comm`
            selected_slot: 0,
        });

        // Switch to Telescope ('4') and move selected_slot to high index 3 (out of Struct's 0..2).
        app.dialog_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        for _ in 0..3 {
            app.dialog_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        }
        assert!(matches!(
            app.dialog,
            Some(Dialog::MemoryInspector {
                tab: InspectorTab::Telescope,
                selected_field: 1,
                selected_slot: 3,
                ..
            })
        ));

        // Switch from Telescope to Hex ('1'): Struct<->Hex linkage keeps field 1 (`comm`) intact!
        app.dialog_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE));
        assert!(matches!(
            app.dialog,
            Some(Dialog::MemoryInspector {
                tab: InspectorTab::Hex,
                selected_field: 1,
                selected_slot: 3,
                ..
            })
        ));
        let terminal = render_terminal(&app, 110, 32);
        let hex_screen = compact_screen(&terminal);
        assert!(hex_screen.contains("联动字段:comm"), "{hex_screen}");

        // Pressing 'p' in Hex immediately steps from field 1 (`comm`) to field 0 (`parent`)
        // without wasting a keypress on an out-of-range Telescope slot index.
        app.dialog_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE));
        assert!(matches!(
            app.dialog,
            Some(Dialog::MemoryInspector {
                tab: InspectorTab::Hex,
                selected_field: 0,
                selected_slot: 3,
                ..
            })
        ));

        // Switching back to Telescope via BackTab preserves selected_slot == 3.
        app.dialog_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT));
        assert!(matches!(
            app.dialog,
            Some(Dialog::MemoryInspector {
                tab: InspectorTab::Telescope,
                selected_field: 0,
                selected_slot: 3,
                ..
            })
        ));
    }

    #[test]
    fn frequency_table_guards_view_pending_aligns_cjk_headers_syncs_scroll_and_shows_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(
            None,
            dir.path().to_path_buf(),
            dir.path().join("cache"),
            Settings::default(),
        );
        app.page = Page::Analysis;
        app.focus = Focus::Content;
        app.plugin = Plugin::Pslist;
        let rows = (0..30usize)
            .map(|i| vec![i.to_string(), "1".into(), format!("proc_{i:02}")])
            .collect();
        let result = Results {
            plugin: Plugin::Pslist.name().into(),
            columns: vec!["PID".into(), "PPID".into(), "Name".into()],
            rows,
            complete: true,
            diagnostics: Vec::new(),
            banner: String::new(),
            symbol: String::new(),
            page_table: 0,
            historical: false,
            system: "linux".into(),
            kernel_identity: serde_json::Value::Null,
        };
        app.results
            .insert(Plugin::Pslist.name().into(), Arc::new(result));

        // 1. Guard against async ViewJob in flight: must not open Frequency dialog on stale rows.
        let key = app.index_key(app.result_shared());
        let (_tx, rx) = mpsc::channel();
        *app.view_job.borrow_mut() = Some(ViewJob {
            key,
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            receiver: rx,
        });
        assert!(app.view_pending());
        app.key(KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT));
        assert!(app.dialog.is_none());
        assert!(app.status.contains("结果索引构建中"), "{}", app.status);

        // Clear view_job and open normally.
        *app.view_job.borrow_mut() = None;
        app.selected_column = Some(2);
        app.key(KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT));
        assert!(matches!(app.dialog, Some(Dialog::Frequency { .. })));

        // 2. Display-width right alignment for CJK headers matches data row column positions.
        assert_eq!(Span::raw(pad_display_width_left("频次", 7)).width(), 7);
        assert_eq!(Span::raw(pad_display_width_left("占比", 6)).width(), 6);
        let terminal = render_terminal(&app, 100, 16);
        let buf = terminal.backend().buffer();
        let popup = app.hits.borrow().popup;
        let header_y = popup.y + 2;
        let first_row_y = popup.y + 3;
        let find_x = |y: u16, needle: &str| -> Option<u16> {
            (popup.x..popup.right()).find(|&x| buf[(x, y)].symbol() == needle)
        };
        let header_dist_x = find_x(header_y, "分").expect("header should show 分布");
        let row_bar_x = find_x(first_row_y, "█").expect("row 0 should draw full bar");
        assert_eq!(
            header_dist_x, row_bar_x,
            "header '分布' column ({header_dist_x}) must align with data bar column ({row_bar_x})"
        );

        // 3. Scroll sync on End / PageDown -> Up moves selection cleanly inside viewport.
        let visible = app.frequency_visible_rows();
        assert!(visible < 30, "expected scrolling list, visible={visible}");
        app.dialog_key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
        let scroll_at_end = match &app.dialog {
            Some(Dialog::Frequency {
                selected, scroll, ..
            }) => {
                assert_eq!(*selected, 29);
                assert_eq!(*scroll, 30usize.saturating_sub(visible));
                *scroll
            }
            _ => panic!("expected Frequency dialog"),
        };
        app.dialog_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        match &app.dialog {
            Some(Dialog::Frequency {
                selected, scroll, ..
            }) => {
                assert_eq!(*selected, 28);
                assert_eq!(
                    *scroll, scroll_at_end,
                    "Up from bottom must move cursor inside viewport without scrolling immediately"
                );
            }
            _ => panic!("expected Frequency dialog"),
        }

        // 4. Truncation notice renders in dialog summary and copied text.
        if let Some(Dialog::Frequency { table, .. }) = app.dialog.as_mut() {
            table.unique_values = 12_345;
            table.truncated = true;
            let text = format_frequency_text(table, "");
            assert!(text.contains("12345") && text.contains("已截断"), "{text}");
        }
        let terminal = render_terminal(&app, 100, 16);
        let screen = compact_screen(&terminal);
        assert!(
            screen.contains("12345个唯一值（已截断，仅展示前30项）"),
            "{screen}"
        );
    }
}
