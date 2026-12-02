//! Every modal. `draw_dialog` picks the popup geometry, then dispatches to the
//! per-dialog renderer below.
use super::*;
use crate::bytes::Cells;

impl App {
    /// Columns a dialog needs for its own content.
    ///
    /// Every modal used to be as wide as the screen minus six columns, so the
    /// three-word system picker spanned the terminal and its highlight bar
    /// stretched the full width. Width now follows the widest line the dialog
    /// draws, up to a readable maximum.
    fn dialog_width(&self, dialog: &Dialog, screen: Rect) -> u16 {
        /// Frame borders plus a one-cell margin on each side.
        const CHROME: usize = 4;
        const MAX: u16 = 90;
        let longest = match dialog {
            Dialog::AssetDetail { .. } | Dialog::RemoteDetail { .. } => {
                screen.width.saturating_sub(6) as usize
            }
            Dialog::Quit { .. } => 20,
            Dialog::System { .. } => 12,
            Dialog::Sort { .. } => self.result().map_or(0, |r| {
                r.columns
                    .iter()
                    .map(|c| c.chars().count())
                    .max()
                    .unwrap_or(0)
            }),
            Dialog::Symbols { labels, .. } => {
                labels.iter().map(|l| l.chars().count()).max().unwrap_or(0)
            }
            Dialog::Links { matches, .. } => matches
                .iter()
                .map(|m| m.path.chars().count())
                .max()
                .unwrap_or(0),
            Dialog::Commands { .. } => self
                .available_commands("")
                .iter()
                .map(|(l, _)| l.chars().count())
                .max()
                .unwrap_or(0),
            Dialog::Plugins { .. } => self
                .plugin_matches("")
                .iter()
                .map(|p| plugin_label(*p).chars().count())
                .max()
                .unwrap_or(0),
            Dialog::Settings { .. } => self
                .settings_labels()
                .iter()
                .map(|l| l.chars().count())
                .max()
                .unwrap_or(0),
            // Text dialogs hold a path or a query, which can be long and which
            // the user is editing: they get the room to show it.
            Dialog::Input { text, .. } => text.chars().count().max(40),
            // Detail text is wrapped prose; it wants width more than anything.
            Dialog::KernelDiagnostics { .. }
            | Dialog::MemoryInspector { .. }
            | Dialog::Frequency { .. }
            | Dialog::Detail { .. }
            | Dialog::GenerateSymbols { .. }
            | Dialog::KernelPackages { .. } => screen.width.saturating_sub(6).min(90) as usize,
            Dialog::RulesImport { .. } => 44,
            _ => 0,
        };
        // A rough cell estimate: CJK and wide glyphs take two columns.
        let estimate = longest * 3 / 2 + CHROME + 20;
        let max = screen.width.saturating_sub(6).min(MAX);
        estimate.cells().clamp(30, max.max(30)).min(max)
    }
    /// Rows a dialog needs for its own content, including the frame and one
    /// hint row.
    ///
    /// These used to be a flat `_ => 12`, so a three-option system picker and
    /// an eight-column sort picker both claimed twelve rows and a 60x18
    /// terminal lost two thirds of its screen to a two-line list.
    fn dialog_height(&self, dialog: &Dialog, screen: Rect) -> u16 {
        /// Frame borders plus a title row.
        const CHROME: u16 = 2;
        let rows = match dialog {
            Dialog::Quit { .. } => 5,
            Dialog::System { .. } => 2,
            Dialog::Sort { .. } => self.result().map_or(4, |r| r.columns.len()).cells(),
            Dialog::Frequency { table, .. } => table.entries.len().max(3).saturating_add(5).cells(),
            Dialog::Symbols { labels, .. } => labels.len().cells(),
            Dialog::Links { matches, .. } => matches.len().cells(),
            Dialog::Commands { .. } => self.available_commands("").len().cells(),
            Dialog::Plugins { .. } => self.plugin_matches("").len().cells(),
            Dialog::Settings { .. } => self.settings_labels().len().cells(),
            Dialog::Input { .. } => 4,
            Dialog::KernelDiagnostics { .. } | Dialog::MemoryInspector { .. } => screen.height,
            Dialog::Detail { .. } => 12,
            Dialog::Dump { .. } => 12,
            Dialog::WindowsParameters { .. } => 18,
            Dialog::RulesImport {
                fields,
                field,
                cursor,
                selected,
                error,
            } => {
                let width = self.dialog_width(dialog, screen).saturating_sub(2).max(1);
                build_rules_import_layout(fields, *field, *cursor, *selected, error, width)
                    .lines
                    .len()
                    .cells()
            }
            Dialog::GenerateSymbols { .. } => 16,
            Dialog::KernelPackages { .. } => screen.height,
            _ => 10,
        };
        // Cap at three quarters of the screen so the page behind the modal
        // stays visible enough to keep the user oriented.
        let cap = (screen.height * 3 / 4).max(8);
        (rows + CHROME).clamp(4, cap)
    }
    pub(super) fn draw_dialog(&self, frame: &mut Frame, area: Rect) {
        if matches!(
            self.dialog,
            Some(Dialog::Input {
                kind: InputKind::AssetsSearch | InputKind::Search,
                ..
            })
        ) {
            return;
        }
        if let Some(dialog) = &self.dialog {
            let popup =
                if matches!(dialog, Dialog::Plugins { .. }) && self.hits.borrow().menu.width > 0 {
                    self.hits.borrow().menu
                } else if (matches!(dialog, Dialog::Dump { .. })
                    || (matches!(dialog, Dialog::Detail { .. }) && frame.area().width < 160))
                    && self.hits.borrow().workbench.width > 0
                {
                    self.hits.borrow().workbench
                } else {
                    centered(
                        area,
                        self.dialog_width(dialog, area),
                        self.dialog_height(dialog, area),
                    )
                };
            self.hits.borrow_mut().popup = popup;
            self.hits.borrow_mut().buttons.clear();
            self.hits.borrow_mut().scrollbars.clear();
            frame.render_widget(Clear, popup);
            frame.render_widget(
                Block::default().style(Style::default().fg(color_text()).bg(color_raised())),
                popup,
            );
            match dialog {
                Dialog::Quit { confirm } => {
                    frame.render_widget(
                        Paragraph::new(if self.job.is_some() {
                            "任务仍在运行。\n退出将取消任务并关闭 ZERO。"
                        } else {
                            "确定退出 ZERO？"
                        })
                        .alignment(ratatui::layout::Alignment::Center)
                        .block(
                            panel()
                                .title(" 退出 ZERO ")
                                .title_bottom(" Tab 切换 · Enter 选择 "),
                        )
                        .style(Style::default().fg(color_text()).bg(color_surface())),
                        popup,
                    );
                    let y = popup.bottom().saturating_sub(3);
                    let buttons_left = popup.x + popup.width.saturating_sub(24) / 2;
                    for (label, key, selected, x) in [
                        (" 确认退出 ", KeyCode::Char('y'), *confirm, buttons_left),
                        (" 取消 Esc ", KeyCode::Esc, !*confirm, buttons_left + 14),
                    ] {
                        let rect = Rect::new(x, y, Span::raw(label).width().cells(), 1);
                        frame.render_widget(
                            Paragraph::new(label).style(
                                Style::default()
                                    .fg(if selected {
                                        color_focus()
                                    } else {
                                        color_muted()
                                    })
                                    .bg(if selected {
                                        color_selected_bg()
                                    } else {
                                        color_raised()
                                    }),
                            ),
                            rect,
                        );
                        self.hits.borrow_mut().buttons.push((rect, key));
                    }
                }
                Dialog::KernelDiagnostics { scroll } => {
                    self.draw_kernel_diagnostics(frame, popup, *scroll)
                }
                Dialog::MemoryInspector {
                    tab,
                    scroll,
                    selected_field,
                    selected_slot,
                } => self.draw_memory_inspector(
                    frame,
                    popup,
                    *tab,
                    *scroll,
                    *selected_field,
                    *selected_slot,
                ),
                Dialog::GenerateSymbols { .. } => self.draw_generation(frame, popup, dialog),
                Dialog::KernelPackages { packages, selected } => {
                    self.draw_kernel_packages(frame, popup, packages, *selected)
                }
                Dialog::System { selected } => {
                    let mut state = ListState::default().with_selected(Some(*selected));
                    frame.render_stateful_widget(
                        List::new(["Linux", "Windows"])
                            .block(panel().title("分析系统 · Enter 选择 · Esc 取消"))
                            .highlight_symbol("› ")
                            .highlight_style(
                                Style::default()
                                    .bg(color_selected_bg())
                                    .fg(color_focus())
                                    .add_modifier(Modifier::BOLD),
                            ),
                        popup,
                        &mut state,
                    );
                    self.hits.borrow_mut().popup_offset = state.offset();
                }
                Dialog::WindowsParameters {
                    advanced,
                    fields,
                    field,
                    cursor,
                    selected,
                    error,
                    yara_library,
                } => {
                    let labels = [
                        "Hive 地址",
                        "键路径（空为根）",
                        "PID 筛选（可选）",
                        "架构 auto / x86 / x64 / arm64",
                        "pagefile（索引=路径；分号分隔）",
                        "swapfile（可选路径）",
                        "",
                        "搜索模式 text / wide:TEXT / hex:4d5a??00",
                        "包含用户线程 true / false",
                        "线程名称标记 true / false",
                        "模块 taint 简写 true / false",
                        "核心符号 true / false",
                        "模块符号 true / false",
                        "ftrace 符号 true / false",
                        "BPF 符号 true / false",
                        "maxsize（兼容参数；上下文固定 128）",
                        "包含未解析栈值 true / false",
                        "模块来源 kernel / processes",
                        "模块文件名",
                        "精确符号名（分号分隔；优先于地址）",
                        "绝对地址（逗号或空格分隔）",
                        "字符串文件（十进制物理偏移）",
                        "TrueCrypt 最小口令长度（默认 5）",
                        "仅常规文件 true / false",
                        "网络命名空间 inode（可选）",
                        "VMA 虚拟地址列表（逗号或空格分隔；可选）",
                        "Hexdump 字节数（默认 64；可选）",
                        "展开全部脏页 true / false",
                        "挂载命名空间 inode（可选）",
                        "mount 简洁格式 true / false",
                        "文件类型过滤（逗号或空格分隔，如 REG,DIR；可选）",
                        "路径关键词过滤（可选）",
                        "YARA 规则文件或目录（.yar/.yara；可选）",
                        "内联 YARA 规则源码（可选）",
                        "TID（可选，筛选指定线程）",
                        "完整解密 LSASS 凭据 true / false",
                    ];
                    let mut lines = vec![Line::raw(if self.windows {
                        "Ctrl+T 展开／收起 Windows 高级配置"
                    } else {
                        "参数按插件保存草稿"
                    })];
                    let mut positions = Vec::new();
                    for index in self.parameter_fields_for_dialog(*advanced, yara_library) {
                        if index == 6 {
                            continue;
                        }
                        if index == YARA_LIB_MODE_FIELD {
                            positions.push((lines.len(), index));
                            lines.push(Line::styled(
                                format!(
                                    "{} YARA 规则库（与模式/文件/源码四选一 · Space 或 ←/→ 切换）",
                                    if *field == index { "›" } else { " " }
                                ),
                                Style::default().fg(color_accent()),
                            ));
                            let mode_text = format!(
                                "{} 不使用  {} 全部已启用  {} 指定规则集",
                                if yara_library.mode == YaraLibraryMode::None {
                                    "●"
                                } else {
                                    "○"
                                },
                                if yara_library.mode == YaraLibraryMode::AllEnabled {
                                    "●"
                                } else {
                                    "○"
                                },
                                if yara_library.mode == YaraLibraryMode::Named {
                                    "●"
                                } else {
                                    "○"
                                },
                            );
                            lines.push(Line::styled(
                                mode_text,
                                if *field == index {
                                    Style::default()
                                        .fg(color_focus())
                                        .add_modifier(Modifier::BOLD)
                                } else {
                                    Style::default().fg(color_text())
                                },
                            ));
                            if let Some(load_error) = &yara_library.load_error {
                                lines.push(Line::styled(
                                    format!("  读取规则库失败: {}", escaped(load_error)),
                                    Style::default().fg(color_danger()),
                                ));
                            } else if !yara_library.loaded {
                                lines.push(Line::styled(
                                    "  正在加载规则库…",
                                    Style::default().fg(color_muted()),
                                ));
                            }
                            continue;
                        }
                        if index == YARA_LIB_GOTO_RULES_FIELD {
                            positions.push((lines.len(), index));
                            let hint = if yara_library.available.is_empty() {
                                "规则库为空，请先导入规则集"
                            } else {
                                "规则库没有已启用的规则集"
                            };
                            lines.push(Line::styled(
                                format!("{} {hint}", if *field == index { "›" } else { " " }),
                                Style::default().fg(color_warn()),
                            ));
                            lines.push(Line::styled(
                                "[前往规则页导入／管理 · Enter / Ctrl+G]",
                                if *field == index {
                                    Style::default()
                                        .fg(color_focus())
                                        .bg(color_selected_bg())
                                        .add_modifier(Modifier::BOLD)
                                } else {
                                    Style::default().fg(color_accent())
                                },
                            ));
                            continue;
                        }
                        if index >= YARA_LIB_SET_FIELD_BASE {
                            let set_idx = index - YARA_LIB_SET_FIELD_BASE;
                            let entries = yara_library.display_entries();
                            match entries.get(set_idx) {
                                Some(YaraSetEntry::Available(set)) => {
                                    let checked =
                                        yara_library.selected_sets.iter().any(|n| n == &set.name);
                                    positions.push((lines.len(), index));
                                    let state_tag = if set.enabled {
                                        "已启用"
                                    } else {
                                        "已停用"
                                    };
                                    let action_hint = if !set.enabled && checked {
                                        "Space 取消勾选"
                                    } else {
                                        "Space 勾选"
                                    };
                                    lines.push(Line::styled(
                                        format!(
                                            "{} [{}] {} ({state_tag}) · {action_hint}",
                                            if *field == index { "›" } else { " " },
                                            if checked { "x" } else { " " },
                                            escaped(&set.name),
                                        ),
                                        if *field == index {
                                            Style::default()
                                                .fg(color_focus())
                                                .bg(color_selected_bg())
                                        } else if !set.enabled && checked {
                                            Style::default().fg(color_warn())
                                        } else if set.enabled {
                                            Style::default().fg(color_text())
                                        } else {
                                            Style::default().fg(color_muted())
                                        },
                                    ));
                                    lines.push(Line::styled(
                                        format!("    {}", escaped(&self.display_path(&set.path))),
                                        Style::default().fg(color_muted()),
                                    ));
                                }
                                Some(YaraSetEntry::Missing(name)) => {
                                    positions.push((lines.len(), index));
                                    let (tag, detail, idle_color) = if !yara_library.loaded {
                                        (
                                            "正在加载规则库…",
                                            "    正在读取规则库列表…",
                                            color_muted(),
                                        )
                                    } else if yara_library.load_error.is_some() {
                                        (
                                            "规则库读取失败 · 暂无法核验",
                                            "    无法读取规则库登记，请检查规则页错误或按 Space 取消选择",
                                            color_warn(),
                                        )
                                    } else {
                                        (
                                            "已缺失 · 规则库中不存在",
                                            "    该规则集已被移除，按 Space 取消选择或前往规则页重新导入",
                                            color_danger(),
                                        )
                                    };
                                    lines.push(Line::styled(
                                        format!(
                                            "{} [x] {} ({tag}) · Space 取消勾选",
                                            if *field == index { "›" } else { " " },
                                            escaped(name),
                                        ),
                                        if *field == index {
                                            Style::default()
                                                .fg(color_focus())
                                                .bg(color_selected_bg())
                                        } else {
                                            Style::default().fg(idle_color)
                                        },
                                    ));
                                    lines.push(Line::styled(
                                        detail,
                                        Style::default().fg(color_muted()),
                                    ));
                                }
                                None => {}
                            }
                            continue;
                        }
                        positions.push((lines.len(), index));
                        lines.push(Line::styled(
                            format!(
                                "{} {}",
                                if *field == index { "›" } else { " " },
                                if self.plugin.is_regex_scan() && index == 7 {
                                    "字节正则（保留空格）"
                                } else if matches!(
                                    self.plugin,
                                    Plugin::LinuxMaps | Plugin::LinuxMalfind
                                ) && index == 15
                                {
                                    "导出单段上限 maxsize（可选）"
                                } else if self.plugin.accepts_pid_list() && index == 2 {
                                    "PID 列表（逗号或空格分隔；可选）"
                                } else {
                                    labels.get(index).copied().unwrap_or("")
                                }
                            ),
                            Style::default().fg(color_accent()),
                        ));
                        lines.push(Line::raw(escaped(
                            fields.get(index).map_or("", String::as_str),
                        )));
                    }
                    let save = lines.len();
                    lines.push(Line::styled(
                        "[保存参数 · Ctrl+Enter]",
                        Style::default().fg(color_focus()),
                    ));
                    lines.push(Line::styled(
                        error.clone(),
                        Style::default().fg(color_danger()),
                    ));
                    let inner = popup.inner(ratatui::layout::Margin::new(1, 1));
                    let focused = if *field == 6 {
                        save
                    } else {
                        positions
                            .iter()
                            .find(|(_, i)| i == field)
                            .map_or(0, |(row, _)| row + 1)
                    };
                    let offset = focused.saturating_sub(inner.height.saturating_sub(2) as usize);
                    frame.render_widget(
                        Paragraph::new(lines)
                            .style(Style::default().fg(color_text()).bg(color_surface()))
                            .scroll((offset.cells(), 0))
                            .block(panel().title("适用参数 · 保存后 R 运行")),
                        popup,
                    );
                    for (row, index) in positions {
                        if row + 1 < offset || row >= offset + inner.height as usize {
                            continue;
                        }
                        let top = row.saturating_sub(offset).cells();
                        let rect = Rect::new(
                            inner.x,
                            inner.y + top,
                            inner.width,
                            (2u16).min(inner.height.saturating_sub(top)),
                        );
                        self.hits.borrow_mut().dump_fields.push((rect, index));
                        if index == *field && index < fields.len() && !selected && row + 1 >= offset
                        {
                            let x = inner.x
                                + (Span::raw(escaped(fields.get(index).map_or("", |text| {
                                    text.get(..(*cursor).min(text.len())).unwrap_or(text)
                                })))
                                .width()
                                .cells())
                                .min(inner.width.saturating_sub(1));
                            let y = inner.y + (row + 1 - offset).cells();
                            if y < inner.bottom() {
                                frame.set_cursor_position((x, y));
                            }
                        }
                    }
                    if save >= offset && save < offset + inner.height as usize {
                        self.hits.borrow_mut().buttons.push((
                            Rect::new(inner.x, inner.y + (save - offset).cells(), inner.width, 1),
                            KeyCode::Enter,
                        ));
                    }
                    if self.windows && offset == 0 {
                        self.hits
                            .borrow_mut()
                            .buttons
                            .push((Rect::new(inner.x, inner.y, inner.width, 1), KeyCode::F(7)));
                    }
                }
                Dialog::RulesImport {
                    fields,
                    field,
                    cursor,
                    selected,
                    error,
                } => {
                    let inner = popup.inner(ratatui::layout::Margin::new(1, 1));
                    let layout = build_rules_import_layout(
                        fields,
                        *field,
                        *cursor,
                        *selected,
                        error,
                        inner.width.max(1),
                    );
                    let focused_row = match *field {
                        0 => layout.field_rows.first().map_or(0, |r| r.1),
                        1 => layout.field_rows.get(1).map_or(0, |r| r.1),
                        2 => layout.submit_row,
                        _ => layout.browse_row,
                    };
                    let viewport = inner.height as usize;
                    let max_offset = layout.lines.len().saturating_sub(viewport);
                    let offset = focused_row
                        .saturating_sub(viewport.saturating_sub(2))
                        .min(max_offset);
                    frame.render_widget(
                        Paragraph::new(layout.lines)
                            .style(Style::default().fg(color_text()).bg(color_surface()))
                            .scroll((offset.cells(), 0))
                            .block(panel().title("导入 YARA 规则集 · Tab 切换 · Esc 取消")),
                        popup,
                    );
                    let view_end = offset.saturating_add(viewport);
                    for (index, &(start_row, val_row, end_row)) in
                        layout.field_rows.iter().enumerate()
                    {
                        let vis_start = start_row.max(offset);
                        let vis_end = end_row.min(view_end);
                        if vis_start < vis_end {
                            let rect = Rect::new(
                                inner.x,
                                inner.y + (vis_start - offset).cells(),
                                inner.width,
                                (vis_end - vis_start).cells(),
                            );
                            self.hits.borrow_mut().dump_fields.push((rect, index));
                        }
                        if index == *field && !selected && val_row >= offset && val_row < view_end {
                            let scroll_x = layout.value_scrolls.get(index).copied().unwrap_or(0);
                            let prefix_width =
                                Span::raw(escaped(fields.get(index).map_or("", |text| {
                                    text.get(..(*cursor).min(text.len())).unwrap_or(text)
                                })))
                                .width();
                            let x = inner.x
                                + prefix_width
                                    .saturating_sub(scroll_x)
                                    .cells()
                                    .min(inner.width.saturating_sub(1));
                            let y = inner.y + (val_row - offset).cells();
                            if y < inner.bottom() {
                                frame.set_cursor_position((x, y));
                            }
                        }
                    }
                    if layout.submit_row >= offset && layout.submit_row < view_end {
                        let rect = Rect::new(
                            inner.x + layout.submit_col,
                            inner.y + (layout.submit_row - offset).cells(),
                            layout
                                .submit_width
                                .min(inner.width.saturating_sub(layout.submit_col)),
                            1,
                        );
                        if rect.width > 0 {
                            self.hits.borrow_mut().buttons.push((rect, KeyCode::Enter));
                        }
                    }
                    if layout.browse_row >= offset && layout.browse_row < view_end {
                        let rect = Rect::new(
                            inner.x + layout.browse_col,
                            inner.y + (layout.browse_row - offset).cells(),
                            layout
                                .browse_width
                                .min(inner.width.saturating_sub(layout.browse_col)),
                            1,
                        );
                        if rect.width > 0 {
                            self.hits.borrow_mut().rules_browse_button = rect;
                        }
                    }
                }
                Dialog::Dump {
                    mode,
                    fields,
                    field,
                    cursor,
                    selected,
                    pe_layout,
                    error,
                    ..
                } => {
                    let labels = [
                        if *mode == Plugin::Fbdev {
                            "PID（framebuffer 不填写）"
                        } else if *mode == Plugin::Lsmod {
                            "PID（模块列表导出不填写）"
                        } else if mode.dump_uses_analysis_pid() {
                            "PID（可选；留空沿用分析筛选）"
                        } else if *mode == Plugin::ModuleExtract {
                            "PID（模块提取不填写）"
                        } else if *mode == Plugin::WinModdump {
                            "PID（模块模式可留空）"
                        } else {
                            "PID (必填)"
                        },
                        if *mode == Plugin::Fbdev {
                            "Start（可选 fb_info 地址）"
                        } else if *mode == Plugin::Lsmod || mode.dump_uses_analysis_pid() {
                            "Start（不填写）"
                        } else if *mode == Plugin::ModuleExtract {
                            "Base / Start（struct module 地址）"
                        } else {
                            "Start (0x / 十进制)"
                        },
                        if *mode == Plugin::Lsmod || mode.dump_uses_analysis_pid() {
                            "End（不填写）"
                        } else {
                            "End (不包含)"
                        },
                        "转储目录 (必填)",
                    ];
                    frame.render_widget(
                        panel()
                            .border_style(Style::default().fg(color_accent()))
                            .title("DUMP · Tab 字段 · Ctrl+Enter 运行 · Esc 取消"),
                        popup,
                    );
                    let pe_hint;
                    let hint: &str = match mode {
                        Plugin::Lsmod => "导出列表中的模块 ELF；只填写目录，缺页补零保留诊断",
                        Plugin::Fbdev => {
                            "导出注册 framebuffer；Start 留空选全部；PNG 位域转换，FOURCC 保留 RAW"
                        }
                        Plugin::Memdump | Plugin::WinMemdump => {
                            "指定 PID、Start 和 End；读取该进程的用户虚拟地址范围"
                        }
                        Plugin::ModuleExtract => {
                            "填写 struct module 地址；重建模块 ELF，缺页补零范围写入诊断和元数据"
                        }
                        Plugin::WinPedump | Plugin::WinDlldump | Plugin::WinModdump => {
                            pe_hint = format!(
                                "PE 节重建模式: {} (F5 切换 raw/realign/unmap；realign/unmap 缺页补零并记录清单)",
                                pe_layout.as_str()
                            );
                            &pe_hint
                        }
                        Plugin::Elfdump => "指定 PID；导出含 ELF 头的可读映射（不重建磁盘 ELF）",
                        mode if mode.dump_uses_analysis_pid() => {
                            "导出匹配分析筛选的区域；填写 PID 可限定到一个进程，缺页补零保留诊断"
                        }
                        _ => "指定 PID；导出可读 VMA；Start / End 可限制范围",
                    };
                    frame.render_widget(
                        Paragraph::new(hint).style(Style::default().fg(color_muted())),
                        Rect::new(popup.x + 2, popup.y + 1, popup.width.saturating_sub(4), 1),
                    );
                    let mut x = popup.x + 2;
                    let mut mode_y = popup.y + 2;
                    for (index, plugin) in dump_modes(self.windows).iter().copied().enumerate() {
                        let label = format!(
                            "Alt+{} {}",
                            index + 1,
                            plugin_label(plugin).trim_end_matches("dump")
                        );
                        let width = Span::raw(&label).width().cells().saturating_add(2);
                        if x + width >= popup.right() {
                            x = popup.x + 2;
                            mode_y += 1;
                        }
                        if mode_y >= popup.bottom().saturating_sub(4) {
                            break;
                        }
                        let rect =
                            Rect::new(x, mode_y, width.min(popup.right().saturating_sub(x + 1)), 1);
                        frame.render_widget(
                            Paragraph::new(format!(" {label} ")).style(if *mode == plugin {
                                Style::default().fg(color_focus()).bg(color_selected_bg())
                            } else {
                                Style::default().fg(color_accent())
                            }),
                            rect,
                        );
                        self.hits.borrow_mut().dump_modes.push((rect, plugin));

                        x += width;
                    }
                    let field_start = mode_y.saturating_sub(popup.y) + 1;
                    let compact = popup.height < field_start + 8;
                    for (i, text) in fields.iter().enumerate() {
                        if compact && i != (*field).min(3) {
                            continue;
                        }
                        let rect = Rect::new(
                            popup.x + 2,
                            popup.y
                                + if compact {
                                    field_start
                                } else {
                                    field_start + i.cells()
                                },
                            popup.width.saturating_sub(4),
                            1,
                        )
                        .intersection(popup);
                        frame.render_widget(
                            Paragraph::new(format!(
                                "{}: {}",
                                labels.get(i).copied().unwrap_or(""),
                                escaped(text)
                            ))
                            .style(if *field == i {
                                Style::default().fg(color_focus()).bg(color_selected_bg())
                            } else {
                                Style::default()
                            }),
                            rect,
                        );
                        self.hits.borrow_mut().dump_fields.push((rect, i));
                        if *field == i && !selected {
                            let x = rect.x
                                + Span::raw(format!(
                                    "{}: {}",
                                    labels.get(i).copied().unwrap_or(""),
                                    escaped(&text[..*cursor])
                                ))
                                .width()
                                .cells();
                            if x < rect.right() {
                                frame.set_cursor_position((x, rect.y));
                            }
                        }
                    }
                    let y = popup.bottom().saturating_sub(2);
                    frame.render_widget(
                        Paragraph::new(error.as_str()).style(Style::default().fg(color_focus())),
                        Rect::new(
                            popup.x + 2,
                            y.saturating_sub(1),
                            popup.width.saturating_sub(4),
                            1,
                        ),
                    );
                    let run = Rect::new(popup.x + 2, y, 14.min(popup.width.saturating_sub(4)), 1);
                    frame.render_widget(
                        Paragraph::new("[开始转储]").style(Style::default().fg(color_focus()).bg(
                            if *field == 4 {
                                color_selected_bg()
                            } else {
                                color_surface()
                            },
                        )),
                        run,
                    );
                    let cancel = Rect::new(
                        run.right() + 1,
                        y,
                        8.min(popup.right().saturating_sub(run.right() + 2)),
                        1,
                    );
                    frame.render_widget(Paragraph::new("[取消]"), cancel);
                    self.hits
                        .borrow_mut()
                        .buttons
                        .extend([(run, KeyCode::Enter), (cancel, KeyCode::Esc)]);
                }
                Dialog::Files {
                    kind,
                    root,
                    entries,
                    selected,
                } => {
                    let title = format!(
                        "{} · Space 选用 · Enter 打开／进入控制台 · d 详情 · ← 上级 · p 路径",
                        match kind {
                            InputKind::Image => "选择镜像",
                            InputKind::Symbols => "选择符号",
                            InputKind::History => "导出记录",
                            InputKind::YaraRulePath => "选择 YARA 规则文件或目录",
                            _ => "选择目录",
                        }
                    );
                    let mut labels = entries
                        .iter()
                        .map(|e| {
                            format!(
                                "{} {}",
                                if e.directory {
                                    "DIR"
                                } else {
                                    match crate::browser::file_kind(&e.path) {
                                        crate::browser::FileKind::Image => "IMG",
                                        crate::browser::FileKind::Symbols => "ISF",
                                        crate::browser::FileKind::Other => "FILE",
                                    }
                                },
                                escaped(&e.path.file_name().unwrap_or_default().to_string_lossy())
                            )
                        })
                        .collect::<Vec<_>>();
                    if labels.is_empty() {
                        labels.push("目录中没有匹配文件；← 上级，p 输入路径".into());
                    }
                    let mut state = ListState::default()
                        .with_selected((!entries.is_empty()).then_some(*selected));
                    frame.render_stateful_widget(
                        List::new(labels)
                            .block(panel().title(title).title_bottom(format!(
                                "目录: {}",
                                escaped(&self.display_path(root))
                            )))
                            .highlight_symbol("› ")
                            .highlight_style(
                                Style::default()
                                    .bg(color_selected_bg())
                                    .fg(color_focus())
                                    .add_modifier(Modifier::BOLD),
                            ),
                        popup,
                        &mut state,
                    );
                    self.hits.borrow_mut().popup_offset = state.offset();
                    if matches!(kind, InputKind::Image | InputKind::Symbols) && popup.width >= 28 {
                        let button =
                            Rect::new(popup.x + 1, popup.bottom().saturating_sub(1), 18, 1);
                        frame.render_widget(
                            Paragraph::new("[选用 Space]")
                                .style(Style::default().fg(color_focus())),
                            button,
                        );
                        self.hits
                            .borrow_mut()
                            .buttons
                            .push((button, KeyCode::Char(' ')));
                    }
                    let _ = kind;
                }
                Dialog::Settings { selected } => {
                    let mut state = ListState::default().with_selected(Some(*selected));
                    frame.render_stateful_widget(
                        List::new(self.settings_labels())
                            .block(panel().title("目录与分页设置 · Enter 修改 · Esc 关闭"))
                            .highlight_style(
                                Style::default()
                                    .bg(color_selected_bg())
                                    .fg(color_focus())
                                    .add_modifier(Modifier::BOLD),
                            )
                            .highlight_symbol("› "),
                        popup,
                        &mut state,
                    );
                    self.hits.borrow_mut().popup_offset = state.offset();
                }
                Dialog::Commands { query, selected } => {
                    let mut state = ListState::default().with_selected(Some(*selected));
                    frame.render_stateful_widget(
                        List::new(
                            self.available_commands(query)
                                .iter()
                                .map(|(label, _)| *label),
                        )
                        .block(panel().title(if query.is_empty() {
                            "命令 · 输入以筛选 · Enter 执行".to_string()
                        } else {
                            format!("命令 · {} · Enter 执行", escaped(query))
                        }))
                        .highlight_symbol("› ")
                        .highlight_style(
                            Style::default()
                                .bg(color_selected_bg())
                                .fg(color_focus())
                                .add_modifier(Modifier::BOLD),
                        ),
                        popup,
                        &mut state,
                    );
                    self.hits.borrow_mut().popup_offset = state.offset();
                }
                Dialog::Plugins { query, selected } => {
                    let [search, list] =
                        Layout::vertical([Constraint::Length(3), Constraint::Min(3)]).areas(popup);
                    let plugins = self.plugin_matches(query);
                    let query = escaped(query);
                    let query_width = Span::raw(&query).width();
                    let visible = search.width.saturating_sub(2).max(1) as usize;
                    let scroll = query_width.saturating_sub(visible.saturating_sub(1));
                    frame.render_widget(
                        Paragraph::new(query).scroll((0, scroll.cells())).block(
                            panel()
                                .title("搜索插件 / · Esc 返回")
                                .border_style(Style::default().fg(color_focus())),
                        ),
                        search,
                    );
                    if search.width > 2 && search.height > 1 {
                        frame.set_cursor_position((
                            search.x + 1 + query_width.saturating_sub(scroll).cells(),
                            search.y + 1,
                        ));
                    }
                    let mut state = ListState::default()
                        .with_selected((!plugins.is_empty()).then_some(*selected));
                    frame.render_stateful_widget(
                        List::new(plugins.iter().map(|p| plugin_label(*p)))
                            .block(panel().title("插件 · Enter 选择"))
                            .highlight_style(
                                Style::default()
                                    .bg(color_selected_bg())
                                    .fg(color_focus())
                                    .add_modifier(Modifier::BOLD),
                            )
                            .highlight_symbol("› "),
                        list,
                        &mut state,
                    );
                    let mut hits = self.hits.borrow_mut();
                    hits.popup_offset = state.offset();
                    hits.popup_list = list;
                }
                Dialog::Links { matches, selected } => {
                    let mut state = ListState::default().with_selected(Some(*selected));
                    frame.render_stateful_widget(
                        List::new(matches.iter().map(|m| escaped(&m.path)))
                            .block(
                                panel().title(
                                    "匹配符号 · Space 下载并选用 · Enter 进入控制台 · d 详情",
                                ),
                            )
                            .highlight_style(
                                Style::default()
                                    .bg(color_selected_bg())
                                    .fg(color_focus())
                                    .add_modifier(Modifier::BOLD),
                            )
                            .highlight_symbol("› "),
                        popup,
                        &mut state,
                    );
                    self.hits.borrow_mut().popup_offset = state.offset();
                }
                Dialog::AssetDetail {
                    asset,
                    scroll,
                    read_only,
                } => {
                    let lines = detail_lines(
                        &self.asset_detail_body(asset, *read_only),
                        popup.width.saturating_sub(2),
                    );
                    let maximum = lines
                        .len()
                        .saturating_sub(popup.height.saturating_sub(2) as usize);
                    frame.render_widget(
                        Paragraph::new(
                            lines
                                .into_iter()
                                .skip((*scroll).min(maximum))
                                .map(Line::raw)
                                .collect::<Vec<_>>(),
                        )
                        .block(panel().title(if *read_only {
                            "当前分析对象 · Esc／Enter 关闭"
                        } else if asset.kind == Kind::Symbols {
                            "符号表分析 · ↑↓ / PgUp PgDn · Esc 返回"
                        } else {
                            "镜像详情 · ↑↓ / PgUp PgDn · Esc 返回"
                        })),
                        popup,
                    );
                    if *read_only {
                        let rect = Rect::new(
                            popup.x + 1,
                            popup.bottom().saturating_sub(2),
                            popup.width.saturating_sub(2).min(16),
                            1,
                        );
                        frame.render_widget(
                            Paragraph::new("[关闭 Esc]").style(Style::default().fg(color_focus())),
                            rect,
                        );
                        self.hits.borrow_mut().buttons.push((rect, KeyCode::Esc));
                    }
                    if popup.width >= 28 && !read_only {
                        let button =
                            Rect::new(popup.x + 1, popup.bottom().saturating_sub(1), 18, 1);
                        frame.render_widget(
                            Paragraph::new("[选用 Space]")
                                .style(Style::default().fg(color_focus())),
                            button,
                        );
                        self.hits
                            .borrow_mut()
                            .buttons
                            .push((button, KeyCode::Char(' ')));
                    }
                }
                Dialog::RemoteDetail { candidate, scroll } => {
                    frame.render_widget(
                        panel()
                            .border_style(Style::default().fg(color_accent()))
                            .title("远程符号详情 · ↑↓ 滚动 · Esc 返回"),
                        popup,
                    );
                    let content = Rect::new(
                        popup.x + 1,
                        popup.y + 1,
                        popup.width.saturating_sub(2),
                        popup.height.saturating_sub(4),
                    );
                    let text = self.remote_detail_text(candidate);
                    let lines = detail_lines(&text, content.width);
                    let maximum = lines.len().saturating_sub(content.height as usize);
                    frame.render_widget(
                        Paragraph::new(
                            lines
                                .into_iter()
                                .skip((*scroll).min(maximum))
                                .map(Line::raw)
                                .collect::<Vec<_>>(),
                        ),
                        content,
                    );
                    let mut x = popup.x + 1;
                    let y = popup.bottom().saturating_sub(2);
                    for (label, key, enabled) in [
                        (
                            "下载并选用 Space",
                            KeyCode::Char(' '),
                            self.job.is_none() && self.image.is_some(),
                        ),
                        ("仅下载 w", KeyCode::Char('w'), self.job.is_none()),
                        (
                            "本地库定位 L",
                            KeyCode::Char('L'),
                            self.job.is_none()
                                && self
                                    .downloads
                                    .get(&candidate.url)
                                    .is_some_and(|p| p.is_file()),
                        ),
                        ("取消", KeyCode::Esc, true),
                    ] {
                        let text = format!("[{label}]");
                        let width = Span::raw(&text).width().cells();
                        if x + width >= popup.right() || popup.height < 5 {
                            continue;
                        }
                        let rect = Rect::new(x, y, width, 1);
                        frame.render_widget(
                            Paragraph::new(text).style(Style::default().fg(if enabled {
                                color_focus()
                            } else {
                                color_muted()
                            })),
                            rect,
                        );
                        if enabled {
                            self.hits.borrow_mut().buttons.push((rect, key));
                        }
                        x += width + 1;
                    }
                }
                Dialog::Detail {
                    title,
                    text,
                    scroll,
                } => {
                    let lines = detail_lines(text, popup.width.saturating_sub(2));
                    let maximum = lines
                        .len()
                        .saturating_sub(popup.height.saturating_sub(2) as usize);
                    frame.render_widget(
                        Paragraph::new(
                            lines
                                .into_iter()
                                .skip((*scroll).min(maximum))
                                .map(Line::raw)
                                .collect::<Vec<_>>(),
                        )
                        .block(panel().title_bottom(" ↑↓ / PgUp PgDn 滚动 ")),
                        popup,
                    );
                    let title = if *title == "分析诊断" {
                        format!(
                            "分析诊断 · {}",
                            self.result()
                                .map_or_else(|| "当前结果".into(), |r| escaped(&r.plugin))
                        )
                    } else {
                        (*title).to_owned()
                    };
                    let expand = " ⤢ t ";
                    let copy = " 复制 c ";
                    let expand_width = Span::raw(expand).width().cells();
                    let copy_width = Span::raw(copy).width().cells();
                    let actions_x = popup
                        .right()
                        .saturating_sub(2 + expand_width + 1 + copy_width);
                    let header = Rect::new(popup.x + 1, popup.y, popup.width.saturating_sub(2), 1);
                    frame.render_widget(
                        Paragraph::new("─".repeat(header.width as usize))
                            .style(Style::default().fg(color_accent()).bg(color_surface())),
                        header,
                    );
                    frame.render_widget(
                        Paragraph::new(format!(
                            " {} ",
                            truncate_with_ellipsis(
                                &title,
                                actions_x.saturating_sub(popup.x + 4) as usize
                            )
                        ))
                        .style(
                            Style::default()
                                .fg(color_focus())
                                .bg(color_surface())
                                .add_modifier(Modifier::BOLD),
                        ),
                        Rect::new(
                            popup.x + 2,
                            popup.y,
                            actions_x.saturating_sub(popup.x + 3),
                            1,
                        ),
                    );
                    for (label, key, x, width) in [
                        (copy, KeyCode::Char('c'), actions_x, copy_width),
                        (
                            expand,
                            KeyCode::Char('t'),
                            actions_x + copy_width + 1,
                            expand_width,
                        ),
                    ] {
                        let rect = Rect::new(x, popup.y, width, 1);
                        frame.render_widget(
                            Paragraph::new(label)
                                .style(Style::default().fg(color_focus()).bg(color_selected_bg())),
                            rect,
                        );
                        self.hits.borrow_mut().buttons.push((rect, key));
                    }
                }

                Dialog::Input {
                    kind,
                    text,
                    cursor,
                    selected,
                    ..
                } => {
                    let title = match kind {
                        InputKind::Image => "镜像路径 · RAW / LiME / gzip",
                        InputKind::Symbols => "符号路径 · JSON / JSON.XZ / ZIP / 目录",
                        InputKind::Search => "全文搜索",
                        InputKind::AssetsSearch => "资产筛选 · Enter 确认 / Esc 撤销",
                        InputKind::DiagnosticExport => "导出内核诊断 · .json / .txt",
                        InputKind::Export => "导出当前筛选 · .csv / .json",
                        InputKind::History => "导出记录 · CSV / JSON 路径",
                        InputKind::ImageDirectory => "镜像存放目录",
                        InputKind::SymbolsDirectory => "符号存放目录",
                        InputKind::ExportDirectory => "导出存放目录",
                        InputKind::SymbolRepository => "符号仓库 GitHub URL",
                        InputKind::PageSize => "每页行数 · auto 自动填满 / 0 / 1–10000",
                        InputKind::InspectAddress => {
                            "跳转地址或内核符号 · 0x... / physical:0x... / init_task"
                        }
                        InputKind::InspectStruct => {
                            "ISF/PDB 结构体名 · 如 task_struct / _EPROCESS / mm_struct"
                        }
                        InputKind::YaraRulePath => "YARA 规则文件或目录路径 · .yar / .yara",
                    };
                    frame.render_widget(
                        Paragraph::new(Line::from(Span::styled(
                            escaped(text),
                            if *selected {
                                Style::default().bg(color_selected_bg()).fg(color_focus())
                            } else {
                                Style::default()
                            },
                        )))
                        .wrap(Wrap { trim: false })
                        .block(
                            panel()
                                .title(title)
                                .border_style(Style::default().fg(color_accent())),
                        ),
                        popup,
                    );
                    let width = popup.width.saturating_sub(2).max(1);
                    let n = Span::raw(escaped(&text[..*cursor])).width().cells();
                    let y_cursor = popup.y + 1 + n / width;
                    if y_cursor < popup.bottom().saturating_sub(2) {
                        frame.set_cursor_position(Position::new(popup.x + 1 + n % width, y_cursor));
                    }
                    let y = popup.bottom().saturating_sub(2);
                    let buttons = Rect::new(popup.x + 1, y, popup.width.saturating_sub(2), 1);
                    frame.render_widget(Clear, buttons);
                    frame.render_widget(
                        Paragraph::new("[确认] [取消] Ctrl+u 清空 · ←→ 编辑")
                            .style(Style::default().fg(color_accent())),
                        buttons,
                    );
                    self.hits.borrow_mut().buttons.extend([
                        (
                            Rect::new(buttons.x, y, 6.min(buttons.width), 1),
                            KeyCode::Enter,
                        ),
                        (
                            Rect::new(buttons.x + 7, y, 6.min(buttons.width.saturating_sub(7)), 1),
                            KeyCode::Esc,
                        ),
                    ]);
                }
                Dialog::Sort { column } => {
                    let labels = self.result().map(|r| r.columns.clone()).unwrap_or_default();
                    let mut state = ListState::default().with_selected(Some(*column));
                    frame.render_stateful_widget(
                        List::new(labels)
                            .block(panel().title("排序列 · 再选同列反转 · Esc 取消"))
                            .highlight_style(
                                Style::default()
                                    .bg(color_selected_bg())
                                    .fg(color_focus())
                                    .add_modifier(Modifier::BOLD),
                            )
                            .highlight_symbol("› "),
                        popup,
                        &mut state,
                    );
                    self.hits.borrow_mut().popup_offset = state.offset();
                }
                Dialog::Frequency {
                    table,
                    selected,
                    scroll,
                } => self.draw_frequency_dialog(frame, popup, table, *selected, *scroll),
                Dialog::Symbols { labels, selected } => {
                    let mut state = ListState::default().with_selected(Some(*selected));
                    frame.render_stateful_widget(
                        List::new(
                            labels
                                .iter()
                                .map(|label| escaped(label))
                                .collect::<Vec<_>>(),
                        )
                        .block(
                            panel().title(
                                "多个完整 banner 匹配 · Space 选用 · Enter 进入控制台 · d 详情",
                            ),
                        )
                        .highlight_style(
                            Style::default()
                                .bg(color_selected_bg())
                                .fg(color_focus())
                                .add_modifier(Modifier::BOLD),
                        )
                        .highlight_symbol("› "),
                        popup,
                        &mut state,
                    );
                    self.hits.borrow_mut().popup_offset = state.offset();
                }
            }
            if !matches!(
                dialog,
                Dialog::Quit { .. }
                    | Dialog::Input { .. }
                    | Dialog::Dump { .. }
                    | Dialog::GenerateSymbols { .. }
            ) {
                let cancel = Rect::new(
                    popup.right().saturating_sub(8).max(popup.x),
                    popup.bottom().saturating_sub(1),
                    8.min(popup.width),
                    1,
                );
                frame.render_widget(
                    Paragraph::new(
                        if matches!(dialog, Dialog::Detail { .. })
                            || (matches!(dialog, Dialog::KernelDiagnostics { .. })
                                && !self.diagnosis_running)
                        {
                            "[关闭]"
                        } else {
                            "[取消]"
                        },
                    )
                    .style(Style::default().fg(color_muted())),
                    cancel,
                );
                self.hits.borrow_mut().buttons.push((cancel, KeyCode::Esc));
            }
            Self::frame_popup(frame, popup);
            let detail = match dialog {
                Dialog::Detail { text, scroll, .. } => Some((text.clone(), *scroll)),
                Dialog::KernelDiagnostics { scroll } => {
                    Some((self.kernel_diagnostic_text(), *scroll))
                }
                Dialog::AssetDetail {
                    asset,
                    scroll,
                    read_only,
                } => Some((self.asset_detail_body(asset, *read_only), *scroll)),
                Dialog::RemoteDetail { candidate, scroll } => {
                    Some((self.remote_detail_text(candidate), *scroll))
                }
                _ => None,
            };
            if let Some((text, scroll)) = detail {
                self.draw_scrollbar(
                    frame,
                    popup,
                    detail_lines(&text, popup.width.saturating_sub(2)).len(),
                    popup.height.saturating_sub(2) as usize,
                    scroll,
                    ScrollTarget::Popup,
                );
            }
        }
    }
}

struct RulesImportLayout {
    lines: Vec<Line<'static>>,
    field_rows: [(usize, usize, usize); 2],
    value_scrolls: [usize; 2],
    submit_row: usize,
    submit_col: u16,
    submit_width: u16,
    browse_row: usize,
    browse_col: u16,
    browse_width: u16,
}

fn slice_horizontal(text: &str, scroll_cols: usize, max_cols: usize) -> (String, usize) {
    let mut out = String::new();
    let mut col = 0usize;
    let mut actual_scroll = 0usize;
    let mut started = false;
    let mut written = 0usize;
    for ch in text.chars() {
        let w = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(1);
        if !started {
            if col + w <= scroll_cols || col < scroll_cols {
                col += w;
                continue;
            }
            actual_scroll = col;
            started = true;
        }
        if written + w > max_cols {
            break;
        }
        out.push(ch);
        col += w;
        written += w;
    }
    if !started {
        actual_scroll = col;
    }
    (out, actual_scroll)
}

fn build_rules_import_layout(
    fields: &[String; 2],
    field: usize,
    cursor: usize,
    selected: bool,
    error: &str,
    inner_width: u16,
) -> RulesImportLayout {
    let width = inner_width.max(1);
    let width_usize = width as usize;
    let labels = [
        "规则集名称（英文字母、数字、下划线或连字符）",
        "规则路径（.yar / .yara 文件或目录 · Ctrl+O 浏览 · Ctrl+L 补全）",
    ];
    let mut lines: Vec<Line<'static>> = detail_lines("仅登记路径，不复制或修改源文件", width)
        .into_iter()
        .map(|line| Line::styled(line, Style::default().fg(color_muted())))
        .collect();
    let mut field_rows = [(0usize, 0usize, 0usize); 2];
    let mut value_scrolls = [0usize; 2];
    for (index, label) in labels.iter().enumerate() {
        let start_row = lines.len();
        let prompt = format!("{} {label}", if field == index { "›" } else { " " });
        for wrapped in detail_lines(&prompt, width) {
            lines.push(Line::styled(wrapped, Style::default().fg(color_accent())));
        }
        let value_row = lines.len();
        let raw = fields.get(index).map_or("", String::as_str);
        let safe_cursor = cursor.min(raw.len());
        let cursor_cols = if field == index {
            let mut boundary = safe_cursor;
            while boundary > 0 && !raw.is_char_boundary(boundary) {
                boundary -= 1;
            }
            Span::raw(escaped(raw.get(..boundary).unwrap_or(raw))).width()
        } else {
            0
        };
        let scroll_x = cursor_cols.saturating_sub(width_usize.saturating_sub(1));
        let (visible_value, actual_scroll) = slice_horizontal(&escaped(raw), scroll_x, width_usize);
        if let Some(slot) = value_scrolls.get_mut(index) {
            *slot = actual_scroll;
        }
        lines.push(Line::styled(
            visible_value,
            if field == index && selected {
                Style::default().bg(color_selected_bg()).fg(color_focus())
            } else {
                Style::default().fg(color_text())
            },
        ));
        let end_row = lines.len();
        if let Some(slot) = field_rows.get_mut(index) {
            *slot = (start_row, value_row, end_row);
        }
    }
    let submit_label = "[导入规则 · Ctrl+Enter]";
    let browse_label = "[浏览文件 · Ctrl+O]";
    let submit_w = Span::raw(submit_label).width().cells();
    let browse_w = Span::raw(browse_label).width().cells();
    let submit_style = if field == 2 {
        Style::default()
            .fg(color_focus())
            .bg(color_selected_bg())
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(color_focus())
    };
    let browse_style = if field == 3 {
        Style::default()
            .fg(color_focus())
            .bg(color_selected_bg())
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(color_accent())
    };
    let (submit_row, submit_col, browse_row, browse_col) = if 2u16
        .saturating_add(submit_w)
        .saturating_add(3)
        .saturating_add(browse_w)
        <= width
    {
        let row = lines.len();
        lines.push(Line::from(vec![
            Span::styled(
                if field == 2 { "› " } else { "  " },
                Style::default().fg(color_accent()),
            ),
            Span::styled(submit_label, submit_style),
            Span::styled(
                if field == 3 { " › " } else { "   " },
                Style::default().fg(color_accent()),
            ),
            Span::styled(browse_label, browse_style),
        ]));
        (row, 2, row, 2 + submit_w + 3)
    } else {
        let s_row = lines.len();
        lines.push(Line::from(vec![
            Span::styled(
                if field == 2 { "› " } else { "  " },
                Style::default().fg(color_accent()),
            ),
            Span::styled(submit_label, submit_style),
        ]));
        let b_row = lines.len();
        lines.push(Line::from(vec![
            Span::styled(
                if field == 3 { "› " } else { "  " },
                Style::default().fg(color_accent()),
            ),
            Span::styled(browse_label, browse_style),
        ]));
        (s_row, 2, b_row, 2)
    };
    if !error.is_empty() {
        for wrapped in detail_lines(error, width) {
            lines.push(Line::styled(wrapped, Style::default().fg(color_danger())));
        }
    }
    RulesImportLayout {
        lines,
        field_rows,
        value_scrolls,
        submit_row,
        submit_col,
        submit_width: submit_w,
        browse_row,
        browse_col,
        browse_width: browse_w,
    }
}
