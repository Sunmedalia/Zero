use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Focus {
    Context,
    Navigation,
    Content,
    Detail,
}
/// Which regions the current layout actually draws.
///
/// Focus must stay inside this set: a focus on a region that is not on screen
/// looks like the keys have stopped working, because every action is routed to
/// a pane the user cannot see.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Visible {
    /// The analysis page's inspector column, or the assets page's detail panel.
    pub(super) detail: bool,
    /// The analysis page's header line, which is also a focus target.
    pub(super) header: bool,
}
impl Focus {
    pub(super) fn next(self, back: bool, visible: Visible) -> Self {
        let regions = Self::cycle(visible);
        if regions.len() <= 1 {
            return regions.first().copied().unwrap_or(self);
        }
        let current = regions.iter().position(|f| *f == self).unwrap_or(0);
        let step = if back {
            (current + regions.len() - 1) % regions.len()
        } else {
            (current + 1) % regions.len()
        };
        regions.get(step).copied().unwrap_or(self)
    }
    /// The focus order for the regions on screen.
    fn cycle(visible: Visible) -> &'static [Focus] {
        const ALL: [Focus; 4] = [
            Focus::Context,
            Focus::Navigation,
            Focus::Content,
            Focus::Detail,
        ];
        const NO_DETAIL: [Focus; 3] = [Focus::Context, Focus::Navigation, Focus::Content];
        const NO_HEADER_NO_DETAIL: [Focus; 2] = [Focus::Navigation, Focus::Content];
        const NO_HEADER: [Focus; 3] = [Focus::Navigation, Focus::Content, Focus::Detail];
        match (visible.header, visible.detail) {
            (true, true) => &ALL,
            (true, false) => &NO_DETAIL,
            (false, true) => &NO_HEADER,
            (false, false) => &NO_HEADER_NO_DETAIL,
        }
    }
    /// Move `self` into the visible set, keeping it if already valid.
    pub(super) fn clamp(self, visible: Visible) -> Self {
        let regions = Self::cycle(visible);
        if regions.contains(&self) {
            self
        } else {
            regions.first().copied().unwrap_or(self)
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Preparation {
    ChooseImage,
    Matching,
    ChooseSystem,
    MissingSymbols,
    ChooseSymbols,
    Ready,
    Cancelled,
}
#[derive(Clone)]
pub(super) struct Execution {
    pub(super) plugin: Plugin,
    pub(super) key: String,
    pub(super) parameters: String,
    pub(super) snapshot: ExecutionSnapshot,
}
#[derive(Clone)]
pub(super) struct EventSender {
    pub(super) sender: mpsc::Sender<WorkerEvent>,
    pub(super) id: u64,
    pub(super) version: u64,
}
impl EventSender {
    pub(super) fn send(&self, event: WorkerEvent) -> bool {
        self.sender
            .send(WorkerEvent::Tagged(self.id, self.version, Box::new(event)))
            .is_ok()
    }
}
impl App {
    pub(super) fn parameter_summary_for(options: &crate::analysis::Options) -> String {
        format!("{options:?}")
    }
    pub(super) fn request_key_for(
        plugin: Plugin,
        options: &crate::analysis::Options,
        dump: &Option<(Plugin, DumpOptions)>,
    ) -> String {
        format!("{}:{options:?}:{dump:?}", plugin.name())
    }
    pub(super) fn parameter_summary(&self) -> String {
        Self::parameter_summary_for(&self.analysis_options)
    }
    pub(super) fn request_key(&self) -> String {
        Self::request_key_for(self.plugin, &self.analysis_options, &self.dump_options)
    }
    pub(super) fn enter_workbench(&mut self) -> bool {
        if self.image.is_none() {
            self.status = "请先用 Space 选用镜像，再按 Enter 进入分析控制台".into();
            return false;
        }
        self.dialog = None;
        self.back_dialog = None;
        self.switch_page(Page::Analysis);
        self.select_plugin(if self.windows {
            Plugin::WinPslist
        } else {
            Plugin::Pslist
        });
        self.focus = if self.plugins_collapsed {
            Focus::Content
        } else {
            Focus::Navigation
        };
        self.status = "已进入分析控制台；点击插件立即分析，运行时验证页表".into();
        true
    }
    pub(super) fn apply_local_preparation(&mut self) {
        self.preparation_candidates = self
            .local_matches
            .iter()
            .flat_map(|(path, labels)| labels.iter().map(|label| (path.clone(), label.clone())))
            .collect();
        self.preparation_candidates.sort();
        let identified = self
            .results
            .get(Plugin::Banners.name())
            .is_some_and(|r| !r.rows.is_empty());
        if !identified && self.analysis_options.os == crate::analysis::Os::Auto {
            self.preparation = Preparation::ChooseSystem;
            self.status = "系统识别不明确；S 选择 Linux／Windows 后重试".into();
            return;
        }
        self.prepared_stamp = Some(self.local_stamp());
        match self.preparation_candidates.as_slice() {
            [] => {
                self.preparation = Preparation::MissingSymbols;
                self.status = "没有本地精确匹配；M 在线获取匹配符号，y 导入本地符号".into();
            }
            [(path, label)] => {
                self.symbols = path.clone();
                self.choice = Some(label.clone());
                self.preparation = Preparation::Ready;
                self.status = "唯一精确匹配已选用；可开始分析，运行时验证页表".into();
            }
            candidates => {
                self.preparation = Preparation::ChooseSymbols;
                self.status = "多个精确匹配；请选择符号（ZIP 内候选分别列出）".into();
                if self.page == Page::Assets {
                    self.dialog = Some(Dialog::Symbols {
                        labels: candidates.iter().map(|(_, label)| label.clone()).collect(),
                        selected: 0,
                    });
                }
            }
        }
    }
}

pub(super) const YARA_LIB_MODE_FIELD: usize = 36;
pub(super) const YARA_LIB_GOTO_RULES_FIELD: usize = 37;
pub(super) const YARA_LIB_SET_FIELD_BASE: usize = 100;

impl App {
    #[cfg(test)]
    pub(super) fn parameter_fields(&self, advanced: bool) -> Vec<usize> {
        self.parameter_fields_for_dialog(advanced, &YaraLibraryForm::default())
    }
    pub(super) fn parameter_fields_for_dialog(
        &self,
        advanced: bool,
        yara_library: &YaraLibraryForm,
    ) -> Vec<usize> {
        let mut fields = Vec::new();
        if self.plugin == Plugin::WinTruecryptPassphrase {
            fields.push(22);
        }
        if self.plugin == Plugin::WinLsass {
            fields.push(35);
        }
        if self.plugin == Plugin::WinStrings {
            fields.push(21);
        }
        if self.plugin == Plugin::WinPESymbols {
            fields.extend(17..21);
        }
        if self.plugin == Plugin::WinPrintkey {
            fields.extend([0, 1]);
        }
        if self.plugin.is_yara_scan() {
            fields.push(YARA_LIB_MODE_FIELD);
            if yara_library.loaded
                && yara_library.load_error.is_none()
                && (yara_library.available.is_empty() || !yara_library.has_enabled_sets())
            {
                fields.push(YARA_LIB_GOTO_RULES_FIELD);
            }
            if yara_library.mode == YaraLibraryMode::Named {
                fields.extend(
                    YARA_LIB_SET_FIELD_BASE
                        ..(YARA_LIB_SET_FIELD_BASE + yara_library.display_entries().len()),
                );
            }
            fields.extend([7, 32, 33]);
        } else if self.plugin.is_regex_scan() {
            fields.push(7);
        }
        if (self.plugin.accepts_pid_list() || self.plugin.descriptor().columns.contains(&"PID"))
            && !matches!(
                self.plugin,
                Plugin::WinDirectSystemCalls
                    | Plugin::WinIndirectSystemCalls
                    | Plugin::WinSkeletonKeyCheck
            )
        {
            fields.push(2);
        }
        if self.windows && advanced {
            fields.extend([3, 4, 5]);
        }
        if matches!(self.plugin, Plugin::LinuxPslist | Plugin::LinuxPstree) {
            fields.extend([8, 9]);
        }
        if self.plugin == Plugin::LinuxLsof {
            fields.push(23);
        }
        if self.plugin == Plugin::LinuxSockstat {
            fields.push(24);
        }
        if self.plugin == Plugin::LinuxMaps {
            fields.extend([25, 15]);
        }
        if self.plugin == Plugin::LinuxMalfind {
            fields.extend([26, 27, 15]);
        }
        if self.plugin == Plugin::LinuxMountinfo {
            fields.extend([28, 29]);
        }
        if self.plugin == Plugin::LinuxPagecacheFiles {
            fields.extend([30, 31]);
        }
        if self.plugin == Plugin::Modxview {
            fields.push(10);
        }
        if self.plugin == Plugin::Kallsyms {
            fields.extend(11..15);
        }
        if self.plugin.is_regex_scan() {
            fields.push(15);
        }
        if self.plugin == Plugin::PsCallStack {
            fields.push(16);
        }
        if self.plugin == Plugin::WinCallstack {
            fields.push(34);
        }
        fields.push(6);
        fields
    }
}

impl App {
    pub(super) fn view_key(&self) -> String {
        if self.history.is_some()
            && let Some(source) = &self.history_source
        {
            format!("history:{}", source.display())
        } else {
            self.displayed_request_key()
        }
    }
    pub(super) fn displayed_request_key(&self) -> String {
        self.bound_tab_request_key()
            .map(str::to_owned)
            .unwrap_or_else(|| self.request_key())
    }
    pub(super) fn clear_column_interaction(&mut self) {
        self.column_drag = None;
        self.grip_click = None;
    }
    pub(super) fn save_view(&mut self) {
        self.clear_column_interaction();
        if self.active_detail().is_some() {
            return;
        }
        self.views.insert(
            self.view_key(),
            View {
                query: self.query.clone(),
                sort: self.sort,
                selected_column: self.selected_column,
                descending: self.descending,
                row: self.row,
                collapsed: self.collapsed.clone(),
                state: *self.table_state.borrow(),
                horizontal: self.horizontal,
                column_widths: self.column_widths.clone(),
            },
        );
    }
    pub(super) fn restore_view(&mut self) {
        let view = self.views.remove(&self.view_key()).unwrap_or_default();
        self.apply_view(view);
    }
    /// Restores the saved view of the current plugin request, ignoring any
    /// history source so a live result never picks up a history view.
    pub(super) fn restore_request_view(&mut self) {
        let view = self
            .views
            .remove(&self.displayed_request_key())
            .unwrap_or_default();
        self.apply_view(view);
    }
    /// Clears the per-view result state (filter, sort, selection, scroll,
    /// column widths, collapsed tree nodes) for a result shown afresh.
    pub(super) fn reset_view(&mut self) {
        self.clear_column_interaction();
        self.query.clear();
        self.sort = None;
        self.selected_column = None;
        self.row = 0;
        self.horizontal = 0;
        self.column_widths.clear();
        self.collapsed.clear();
    }
    fn apply_view(&mut self, view: View) {
        self.clear_column_interaction();
        self.query = view.query;
        self.sort = view.sort;
        self.selected_column = view.selected_column;
        self.descending = view.descending;
        self.row = view.row;
        self.collapsed = view.collapsed;
        self.horizontal = view.horizontal;
        self.column_widths = view.column_widths;
        *self.table_state.borrow_mut() = view.state;
    }
}

impl App {
    pub(super) fn initialize(&mut self, options: crate::analysis::Options) {
        self.windows = options.os == crate::analysis::Os::Windows;
        self.analysis_options = options;
        self.plugin = if self.windows {
            Plugin::WinPslist
        } else {
            Plugin::Pslist
        };
        self.menu = self
            .navigation_plugins()
            .iter()
            .position(|p| *p == self.plugin)
            .unwrap_or(0);
        if self.image.is_some() {
            self.page = Page::Analysis;
            self.focus = Focus::Content;
            self.prepare_selected_image();
        }
    }
}

#[derive(Clone)]
pub(super) struct ExecutionSnapshot {
    pub(super) force: bool,
    pub(super) plugin: Plugin,
    pub(super) options: crate::analysis::Options,
    pub(super) dump: Option<(Plugin, DumpOptions)>,
}
