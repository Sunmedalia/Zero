//! Open result pages retain their own selection and filter state.
use super::*;

#[derive(Clone)]
pub(super) enum OpenTab {
    Plugin(Plugin),
    Detail {
        title: String,
        /// Shared so the wrapped-line cache can key on its identity.
        text: std::rc::Rc<str>,
        scroll: usize,
    },
    History(PathBuf, Arc<Results>),
}
impl App {
    pub(super) fn ensure_plugin_tab(&mut self, plugin: Plugin) {
        if let Some(index) = self
            .open_tabs
            .iter()
            .position(|t| matches!(t, OpenTab::Plugin(p) if *p == plugin))
        {
            self.active_tab = Some(index);
            return;
        }
        if let Some(index) = self.active_tab.filter(|&i| matches!(self.open_tabs.get(i), Some(OpenTab::Plugin(p)) if !self.results.contains_key(p.name()) && self.job.is_none())) {
            if let Some(tab) = self.open_tabs.get_mut(index) {
 *tab = OpenTab::Plugin(plugin);
}
self.active_tab = Some(index);
return;
        }
        self.open_tabs.push(OpenTab::Plugin(plugin));
        self.active_tab = Some(self.open_tabs.len() - 1);
    }
    /// Ensures `plugin` has a tab entry without changing the active tab or
    /// currently displayed view.
    pub(super) fn register_plugin_tab(&mut self, plugin: Plugin) -> usize {
        if let Some(index) = self
            .open_tabs
            .iter()
            .position(|t| matches!(t, OpenTab::Plugin(p) if *p == plugin))
        {
            return index;
        }
        self.open_tabs.push(OpenTab::Plugin(plugin));
        self.tab_layout.set(None);
        self.open_tabs.len().saturating_sub(1)
    }
    pub(super) fn open_history_tab(&mut self, path: PathBuf, result: Results) {
        self.save_view();
        let result = Arc::new(result);
        let index = self
            .open_tabs
            .iter()
            .position(|t| matches!(t, OpenTab::History(p, _) if *p == path))
            .unwrap_or_else(|| {
                self.open_tabs.push(OpenTab::History(path, result.clone()));
                self.open_tabs.len() - 1
            });
        self.history_source = match self.open_tabs.get(index) {
            Some(OpenTab::History(path, _)) => Some(path.clone()),
            _ => None,
        };
        if let Some(OpenTab::History(_, stored)) = self.open_tabs.get_mut(index) {
            *stored = result.clone();
        }
        self.active_tab = Some(index);
        self.history = Some(result);
        self.history_revision += 1;
        self.page = Page::Analysis;
        self.reset_view();
        self.focus = Focus::Content;
        self.status = "导出记录：历史内容，未重新验证镜像".into();
    }
    pub(super) fn switch_result_tab(&mut self, index: usize) {
        self.switch_result_tab_inner(index, true);
    }
    fn switch_result_tab_inner(&mut self, index: usize, save_current: bool) {
        let Some(tab) = self.open_tabs.get(index).cloned() else {
            return;
        };
        if save_current {
            self.save_view();
        }
        self.active_tab = Some(index);
        match tab {
            OpenTab::Plugin(plugin) => {
                self.select_plugin_after_save(plugin);
                if plugin.is_yara_scan() {
                    self.schedule_current_yara_freshness_check();
                }
            }
            OpenTab::Detail { .. } => {
                self.history = None;
                self.inspector = false;
            }
            OpenTab::History(path, result) => {
                self.history_source = Some(path);
                self.history = Some(result);
                self.history_revision += 1;
                self.restore_view();
            }
        }
        self.tab_layout.set(None);
        self.page = Page::Analysis;
        self.focus = Focus::Content;
    }
    fn clear_plugin_tab_state(&mut self, plugin: Plugin) {
        let name = plugin.name();
        let prefix = format!("{name}:");
        self.tab_requests.remove(name);
        self.result_requests.remove(name);
        self.result_origins
            .retain(|key, _| key != name && !key.starts_with(&prefix));
        self.results
            .retain(|key, _| key != name && !key.starts_with(&prefix));
        self.views
            .retain(|key, _| key != name && !key.starts_with(&prefix));
        self.clear_yara_result_state_for_plugin(plugin);
    }
    pub(super) fn next_result_tab(&mut self, back: bool) {
        if self.open_tabs.is_empty() {
            return;
        }
        let count = self.open_tabs.len();
        let index = (self.active_tab.unwrap_or(0) + if back { count - 1 } else { 1 }) % count;
        self.switch_result_tab(index);
    }
    pub(super) fn close_result_tab(&mut self, index: usize) {
        if index >= self.open_tabs.len() {
            return;
        }
        let closed_plugin = match self.open_tabs.get(index) {
            Some(OpenTab::Plugin(plugin)) => {
                if self.job.is_some()
                    && self
                        .active_request
                        .as_ref()
                        .is_some_and(|r| r.plugin == *plugin)
                {
                    self.status = "请先取消正在运行的插件".into();
                    return;
                }
                Some(*plugin)
            }
            _ => None,
        };
        let closing_detail = matches!(self.open_tabs.get(index), Some(OpenTab::Detail { .. }));
        let current = self.active_tab.unwrap_or(0);
        self.open_tabs.remove(index);
        if let Some(plugin) = closed_plugin {
            self.clear_plugin_tab_state(plugin);
        }
        if self.open_tabs.is_empty() {
            self.active_tab = None;
            self.history = None;
            self.history_source = None;
            self.history_revision += 1;
            if closed_plugin.is_some() {
                self.reset_view();
            }
            self.focus = if self.plugins_collapsed {
                Focus::Content
            } else {
                Focus::Navigation
            };
            self.status = "已关闭全部页面 · 选择插件后 R 运行".into();
        } else if current == index {
            let target = if closing_detail {
                index.saturating_sub(1)
            } else {
                index.min(self.open_tabs.len() - 1)
            };
            self.switch_result_tab_inner(target, false);
        } else {
            self.active_tab = Some(if current > index {
                current - 1
            } else {
                current
            });
        }
    }
    pub(super) fn clear_plugin_tabs(&mut self) {
        self.open_tabs.retain(|t| matches!(t, OpenTab::History(..)));
        self.tab_requests.clear();
        self.active_tab = None;
    }
    pub(super) fn draw_result_tabs(&self, frame: &mut Frame, area: Rect) {
        if self.open_tabs.is_empty() || area.width < 8 {
            return;
        }
        frame.render_widget(
            Paragraph::new("─".repeat(area.width as usize))
                .style(Style::default().fg(color_border()).bg(color_surface())),
            area,
        );
        let active = self.active_tab.unwrap_or(0);
        let count = self.open_tabs.len();
        let overflow = count.saturating_mul(24) > area.width as usize;
        let available = area.width.saturating_sub(if overflow { 6 } else { 0 });
        let width = 24.min(available).max(1);
        let capacity = (available / width).max(1) as usize;
        let maximum = count.saturating_sub(capacity);
        let mut start = self.tab_offset.get().min(maximum);
        let layout = (self.active_tab, area.width);
        if self.tab_layout.get() != Some(layout) {
            if capacity > 1 {
                if active <= start {
                    start = active.saturating_sub(1);
                } else if active >= start + capacity - 1 {
                    start = active.saturating_add(2).saturating_sub(capacity);
                }
            } else {
                start = active;
            }
            start = start.min(maximum);
            self.tab_layout.set(Some(layout));
        }
        self.tab_offset.set(start);
        if overflow {
            for (column, label, offset) in [
                (area.x, " < ", start.checked_sub(1)),
                (
                    area.right() - 3,
                    " > ",
                    (start < maximum).then_some(start + 1),
                ),
            ] {
                let rect = Rect::new(column, area.y, 3, 1);
                frame.render_widget(
                    Paragraph::new(label).style(Style::default().fg(if offset.is_some() {
                        color_accent()
                    } else {
                        color_muted()
                    })),
                    rect,
                );
                self.hits.borrow_mut().result_tab_steps.push((rect, offset));
            }
        }
        let mut x = area.x + if overflow { 3 } else { 0 };
        for (slot, (index, tab)) in self
            .open_tabs
            .iter()
            .enumerate()
            .skip(start)
            .take(capacity)
            .enumerate()
        {
            // Share the remaining cells so the last title meets the right
            // arrow instead of leaving an unusable partial-tab gap.
            let width = if overflow {
                (available as usize / capacity).cells()
                    + u16::from(slot < available as usize % capacity)
            } else {
                width
            };
            let name = match tab {
                OpenTab::Plugin(p) => {
                    if self.active_tab == Some(index) {
                        format!(
                            "{} · {}",
                            plugin_label(*p),
                            self.result().map_or("待运行", |r| {
                                if !self.result_matches_symbol(r) {
                                    "旧符号"
                                } else if r.complete {
                                    "完整"
                                } else {
                                    "部分"
                                }
                            })
                        )
                    } else {
                        plugin_label(*p).to_owned()
                    }
                }
                OpenTab::History(_, r) => format!("{} · 历史", r.plugin),
                OpenTab::Detail { title, .. } => format!("{title} · 详情"),
            };
            let label = format!(
                " {} {}",
                if self.active_tab == Some(index) {
                    "▎"
                } else {
                    "·"
                },
                truncate_with_ellipsis(&name, width.saturating_sub(6) as usize)
            );
            let label = format!(
                "{}{}",
                label,
                " ".repeat((width as usize).saturating_sub(Span::raw(&label).width()))
            );
            let rect = Rect::new(x, area.y, width.min(area.right().saturating_sub(x)), 1);
            if rect.width < 2 {
                break;
            }
            frame.render_widget(
                Paragraph::new(label).style(
                    Style::default()
                        .fg(if self.active_tab == Some(index) {
                            color_focus()
                        } else {
                            color_text()
                        })
                        .add_modifier(if self.active_tab == Some(index) {
                            Modifier::BOLD
                        } else {
                            Modifier::empty()
                        })
                        .bg(if self.active_tab == Some(index) {
                            color_selected_bg()
                        } else {
                            color_surface()
                        }),
                ),
                rect,
            );
            let close = Rect::new(rect.right() - 1, rect.y, 1, 1);
            // Draw the close glyph at its hit target, independent of label width.
            frame.render_widget(
                Paragraph::new("×").style(Style::default().fg(color_muted())),
                close,
            );
            self.hits
                .borrow_mut()
                .result_tabs
                .push((rect, close, index));
            x += rect.width;
        }
    }
}

impl App {
    pub(super) fn expand_detail_tab(&mut self, text: String, scroll: usize) {
        let title = self
            .result()
            .map(|r| r.plugin.clone())
            .unwrap_or_else(|| "诊断".into());
        self.open_titled_detail_tab_at(title, text, scroll);
    }
    pub(super) fn open_titled_detail_tab(&mut self, title: String, text: String) {
        self.open_titled_detail_tab_at(title, text, 0);
    }
    fn open_titled_detail_tab_at(&mut self, title: String, text: String, scroll: usize) {
        self.save_view();
        if let Some(index) = self.open_tabs.iter().position(
            |tab| matches!(tab, OpenTab::Detail { text: existing, .. } if **existing == *text),
        ) {
            self.switch_result_tab(index);
        } else {
            self.open_tabs.push(OpenTab::Detail {
                title,
                text: text.into(),
                scroll,
            });
            self.switch_result_tab(self.open_tabs.len() - 1);
        }
        self.dialog = None;
        self.back_dialog = None;
        self.focus = Focus::Content;
        self.status = "详情标签页 · ↑↓ 滚动 · c 复制 · Ctrl+W 关闭".into();
    }
    pub(super) fn active_detail(&self) -> Option<(&str, usize)> {
        match self.active_tab.and_then(|i| self.open_tabs.get(i)) {
            Some(OpenTab::Detail { text, scroll, .. }) => Some((text, *scroll)),
            _ => None,
        }
    }
    /// Wrapped lines of the active detail tab and its scroll, rebuilt only
    /// when the tab or the width changes rather than on every frame.
    pub(super) fn detail_tab_lines(&self, width: u16) -> Option<(std::rc::Rc<Vec<String>>, usize)> {
        let Some(OpenTab::Detail { text, scroll, .. }) =
            self.active_tab.and_then(|i| self.open_tabs.get(i))
        else {
            return None;
        };
        let source = DetailSource::Tab(text.clone());
        Some((
            self.wrapped_detail(source, width, || text.to_string()),
            *scroll,
        ))
    }
    /// Wrapped lines of the selected row's fields for the inspector.
    pub(super) fn inspector_lines(&self, width: u16) -> std::rc::Rc<Vec<String>> {
        let source = DetailSource::Row(self.view_index(), self.row);
        self.wrapped_detail(source, width, || self.detail_text())
    }
    fn wrapped_detail(
        &self,
        source: DetailSource,
        width: u16,
        text: impl FnOnce() -> String,
    ) -> std::rc::Rc<Vec<String>> {
        let mut cache = self.detail_cache.borrow_mut();
        if let Some(cached) = cache.as_ref()
            && cached.width == width
            && cached.source.same(&source)
        {
            return cached.lines.clone();
        }
        let lines = std::rc::Rc::new(detail_lines(&text(), width));
        *cache = Some(DetailCache {
            source,
            width,
            lines: lines.clone(),
        });
        lines
    }
    pub(super) fn copy_detail(&mut self, text: &str) {
        use std::io::Write;
        // Native clipboard first; OSC 52 also supports remote terminal sessions.
        let candidates: &[(&str, &[&str])] = if cfg!(target_os = "macos") {
            &[("pbcopy", &[])]
        } else if cfg!(windows) {
            &[(
                "powershell",
                &["-NoProfile", "-Command", "$input | Set-Clipboard"],
            )]
        } else {
            &[("wl-copy", &[]), ("xclip", &["-selection", "clipboard"])]
        };
        for (program, args) in candidates {
            if let Ok(mut child) = std::process::Command::new(program)
                .args(*args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                let written = child
                    .stdin
                    .take()
                    .is_some_and(|mut stdin| stdin.write_all(text.as_bytes()).is_ok());
                if child.wait().is_ok_and(|status| status.success()) && written {
                    self.status = "详情已复制到剪贴板".into();
                    return;
                }
            }
        }
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(text);
        let mut stdout = std::io::stdout();
        self.status = if write!(stdout, "\x1b]52;c;{encoded}\x07")
            .and_then(|_| stdout.flush())
            .is_ok()
        {
            "已发送复制请求到终端剪贴板".into()
        } else {
            "复制失败：无法写入终端剪贴板".into()
        };
    }
    pub(super) fn detail_tab_key(&mut self, key: KeyEvent) -> bool {
        let Some((text, scroll)) = self.active_detail() else {
            return false;
        };
        let rect = self.hits.borrow().result;
        let maximum = self
            .detail_tab_lines(rect.width.saturating_sub(2))
            .map_or(0, |(lines, _)| lines.len())
            .saturating_sub(rect.height.saturating_sub(2) as usize);
        let page = rect.height.saturating_sub(3).max(1) as usize;
        let next = match key.code {
            KeyCode::Char('c') => {
                let text = text.to_owned();
                self.copy_detail(&text);
                return true;
            }
            KeyCode::Up | KeyCode::Char('k') => scroll.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => scroll.saturating_add(1).min(maximum),
            KeyCode::PageUp => scroll.saturating_sub(page),
            KeyCode::PageDown => scroll.saturating_add(page).min(maximum),
            KeyCode::Home => 0,
            KeyCode::End => maximum,
            _ => return false,
        };
        if let Some(OpenTab::Detail { scroll, .. }) =
            self.active_tab.and_then(|i| self.open_tabs.get_mut(i))
        {
            *scroll = next;
        }
        true
    }
}
