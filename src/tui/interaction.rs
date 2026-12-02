use super::*;
use crate::bytes::Row as _;

impl App {
    pub(super) fn windows_parameters(&mut self) {
        let yara_library = if self.plugin.is_yara_scan() {
            self.refresh_rules_page();
            let (mode, selected_sets) = match &self.analysis_options.yara_library {
                None => (YaraLibraryMode::None, Vec::new()),
                Some(crate::yara_library::YaraLibrarySelection::AllEnabled) => {
                    (YaraLibraryMode::AllEnabled, Vec::new())
                }
                Some(crate::yara_library::YaraLibrarySelection::Named(names)) => {
                    (YaraLibraryMode::Named, names.clone())
                }
            };
            YaraLibraryForm {
                mode,
                available: self.rules_page.sets.clone(),
                selected_sets,
                load_error: self.rules_page.error.clone(),
                loaded: self.rules_page.loaded,
            }
        } else {
            YaraLibraryForm::default()
        };
        self.dialog = Some(Dialog::WindowsParameters {
            advanced: false,
            fields: Box::new([
                self.analysis_options
                    .hive
                    .map(|n| format!("{n:#x}"))
                    .unwrap_or_default(),
                self.analysis_options.key.clone(),
                if self.plugin.accepts_pid_list() {
                    self.analysis_options
                        .pids
                        .iter()
                        .copied()
                        .chain(self.analysis_options.pid)
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                } else {
                    self.analysis_options
                        .pid
                        .map(|n| n.to_string())
                        .unwrap_or_default()
                },
                self.analysis_options.arch.name().into(),
                self.analysis_options
                    .pagefiles
                    .iter()
                    .map(|f| format!("{}={}", f.index, f.path.display()))
                    .collect::<Vec<_>>()
                    .join("; "),
                self.analysis_options
                    .swapfile
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                String::new(),
                self.analysis_options.pattern.clone().unwrap_or_default(),
                self.analysis_options.include_threads.to_string(),
                self.analysis_options.decorate_comm.to_string(),
                self.analysis_options.plain_taints.to_string(),
                self.analysis_options.kallsyms.core.to_string(),
                self.analysis_options.kallsyms.modules.to_string(),
                self.analysis_options.kallsyms.ftrace.to_string(),
                self.analysis_options.kallsyms.bpf.to_string(),
                if matches!(self.plugin, Plugin::LinuxMaps | Plugin::LinuxMalfind) {
                    self.analysis_options
                        .maxsize
                        .map(|n| n.to_string())
                        .unwrap_or_default()
                } else {
                    self.analysis_options.maxsize.unwrap_or(128).to_string()
                },
                self.analysis_options.unresolved.to_string(),
                self.analysis_options
                    .pe
                    .source
                    .map(|s| match s {
                        crate::analysis::PESource::Kernel => "kernel",
                        crate::analysis::PESource::Processes => "processes",
                    })
                    .unwrap_or("kernel")
                    .into(),
                self.analysis_options.pe.module.clone().unwrap_or_default(),
                self.analysis_options.pe.names.join(";"),
                self.analysis_options
                    .pe
                    .addresses
                    .iter()
                    .map(|a| format!("{a:#x}"))
                    .collect::<Vec<_>>()
                    .join(","),
                self.analysis_options
                    .strings_file
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                self.analysis_options.min_length.unwrap_or(5).to_string(),
                self.analysis_options.files_only.to_string(),
                self.analysis_options
                    .netns
                    .map(|n| n.to_string())
                    .unwrap_or_default(),
                self.analysis_options
                    .vma_addresses
                    .iter()
                    .map(|a| format!("{a:#x}"))
                    .collect::<Vec<_>>()
                    .join(","),
                self.analysis_options
                    .hexdump_size
                    .map(|n| n.to_string())
                    .unwrap_or_default(),
                self.analysis_options.show_all_dirty_pages.to_string(),
                self.analysis_options
                    .mntns
                    .map(|n| n.to_string())
                    .unwrap_or_default(),
                self.analysis_options.mount_format.to_string(),
                self.analysis_options.file_types.join(","),
                self.analysis_options.find.clone().unwrap_or_default(),
                self.analysis_options
                    .yara_file
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                self.analysis_options.yara_rules.clone().unwrap_or_default(),
                self.analysis_options
                    .tid
                    .map(|n| n.to_string())
                    .unwrap_or_default(),
                self.analysis_options.reveal_secrets.to_string(),
            ]),
            field: if matches!(
                self.plugin,
                Plugin::WinDirectSystemCalls
                    | Plugin::WinIndirectSystemCalls
                    | Plugin::WinSkeletonKeyCheck
            ) {
                6
            } else if self.plugin == Plugin::WinLsass {
                35
            } else if self.plugin == Plugin::WinTruecryptPassphrase {
                22
            } else if self.plugin == Plugin::WinStrings {
                21
            } else if self.plugin == Plugin::WinPESymbols {
                17
            } else if self.plugin == Plugin::WinPrintkey {
                0
            } else if self.plugin.is_yara_scan() {
                if self.analysis_options.yara_library.is_some() {
                    YARA_LIB_MODE_FIELD
                } else {
                    7
                }
            } else if self.plugin.is_regex_scan() {
                7
            } else if self.plugin == Plugin::LinuxPagecacheFiles {
                30
            } else if self.plugin.accepts_pid_list()
                || self.plugin.descriptor().columns.contains(&"PID")
            {
                2
            } else {
                6
            },
            cursor: 0,
            selected: true,
            error: String::new(),
            yara_library,
        });
    }
    pub(super) fn open_asset_detail(&mut self) {
        if self.section == AssetSection::Remote {
            if let Some(candidate) = self
                .remote_list()
                .get(self.asset_rows[2])
                .map(|m| (*m).clone())
            {
                self.dialog = Some(Dialog::RemoteDetail {
                    candidate,
                    scroll: 0,
                });
            }
        } else if let Some(asset) = self.selected_asset() {
            self.dialog = Some(Dialog::AssetDetail {
                read_only: false,
                asset: asset.clone(),
                scroll: 0,
            });
            if asset.kind == Kind::Symbols
                && !asset.directory
                && !self.asset_details.contains_key(&asset.path)
                && self.job.is_none()
            {
                self.start_work(Work::InspectSymbols(asset.path));
            }
        }
    }
    pub(super) fn view_asset_path(&mut self, path: PathBuf, kind: Kind) {
        let asset = self
            .assets
            .iter()
            .find(|asset| same_path(&asset.path, &path))
            .cloned()
            .unwrap_or_else(|| {
                let metadata = std::fs::metadata(&path).ok();
                Asset {
                    path: path.clone(),
                    kind,
                    bytes: metadata.as_ref().map_or(0, |m| m.len()),
                    available: metadata.is_some(),
                    directory: metadata.as_ref().is_some_and(|m| m.is_dir()),
                    stamp: None,
                    origin: "文件浏览",
                }
            });
        self.dialog = Some(Dialog::AssetDetail {
            read_only: false,
            asset,
            scroll: 0,
        });
        if kind == Kind::Symbols && !self.asset_details.contains_key(&path) && self.job.is_none() {
            self.start_work(Work::InspectSymbols(path));
        }
    }
    pub(super) fn inspect_symbol_path(&mut self, path: PathBuf) {
        self.view_asset_path(path, Kind::Symbols);
    }
    /// Resource-library key handling: region scrolling first, then the shared
    /// command dispatch. Every global binding lives in [`Command::from_key`], so
    /// this function never re-implements one.
    pub(super) fn asset_key(&mut self, key: KeyEvent) -> bool {
        if self.asset_console {
            return self.console_key(key);
        }
        if self.focus == Focus::Content && self.hits.borrow().asset_detail.height == 0 {
            self.focus = Focus::Navigation;
        }
        let slot = self.section.slot();
        if self.focus == Focus::Content
            && matches!(
                key.code,
                KeyCode::Up
                    | KeyCode::Down
                    | KeyCode::Char('j')
                    | KeyCode::Char('k')
                    | KeyCode::PageUp
                    | KeyCode::PageDown
                    | KeyCode::Home
                    | KeyCode::End
            )
        {
            let rect = self.hits.borrow().asset_detail;
            let line_count = if self.section == AssetSection::Images {
                self.image_preview_lines(rect.width.saturating_sub(4)).len()
            } else {
                detail_lines(&self.asset_text(), rect.width.saturating_sub(2)).len()
            };
            let maximum = line_count.saturating_sub(rect.height.saturating_sub(2) as usize);
            self.asset_scroll[slot] = match key.code {
                KeyCode::Up | KeyCode::Char('k') => self.asset_scroll[slot].saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => (self.asset_scroll[slot] + 1).min(maximum),
                KeyCode::PageUp => self.asset_scroll[slot].saturating_sub(10),
                KeyCode::PageDown => (self.asset_scroll[slot] + 10).min(maximum),
                KeyCode::Home => 0,
                _ => maximum,
            };
            return false;
        }
        if let Some(command) = Command::from_key(Page::Assets, key.code) {
            return self.run_command(command);
        }
        match key.code {
            // The console is the fourth tab: after remote, before images.
            KeyCode::Tab if self.section == AssetSection::Remote => {
                self.open_generation_console();
            }
            KeyCode::BackTab if self.section == AssetSection::Images => {
                self.open_generation_console();
            }
            KeyCode::Tab | KeyCode::BackTab => {
                let sections = [
                    AssetSection::Images,
                    AssetSection::Symbols,
                    AssetSection::Remote,
                ];
                let step = if key.code == KeyCode::BackTab { 2 } else { 1 };
                if let Some(section) = sections.get((self.section.slot() + step) % 3).copied() {
                    self.switch_section(section);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.asset_rows[slot] = self.asset_rows[slot].saturating_sub(1)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.asset_rows[slot] =
                    (self.asset_rows[slot] + 1).min(self.asset_count().saturating_sub(1))
            }
            KeyCode::PageUp => self.asset_rows[slot] = self.asset_rows[slot].saturating_sub(10),
            KeyCode::PageDown => {
                self.asset_rows[slot] =
                    (self.asset_rows[slot] + 10).min(self.asset_count().saturating_sub(1))
            }
            KeyCode::Home => self.asset_rows[slot] = 0,
            KeyCode::End => self.asset_rows[slot] = self.asset_count().saturating_sub(1),
            _ => {}
        }
        false
    }
    /// The single entry point for every command, whatever triggered it. Returns
    /// `true` when the application should quit.
    ///
    /// Availability is decided once here: a section-specific command (`g`, `w`,
    /// `z`) that does not apply to the active section falls through to the next
    /// page's meaning of the same key instead of being silently swallowed.
    pub(super) fn run_command(&mut self, command: Command) -> bool {
        if self.page == Page::Assets
            && !command_applies(command, self.section)
            && let Some(replacement) = Command::from_key(Page::Analysis, action_of(command).key)
            && command_applies(replacement, self.section)
        {
            return self.run_command(replacement);
        }
        if let Some(reason) = self.command_disabled(command) {
            self.status = reason.into();
            return false;
        }
        match command {
            Command::Quit => return self.request_quit(),
            Command::Help => self.help(),
            Command::Palette => {
                self.dialog = Some(Dialog::Commands {
                    query: String::new(),
                    selected: 0,
                })
            }
            Command::Settings => self.dialog = Some(Dialog::Settings { selected: 0 }),
            Command::Cache => self.open_cache(),
            Command::CacheRefresh
            | Command::CacheToggle
            | Command::CacheOpen
            | Command::CacheDelete
            | Command::CacheClear => {
                return self
                    .cache_page_key(KeyEvent::new(action_of(command).key, KeyModifiers::NONE));
            }
            Command::PageRules => self.switch_page(Page::Rules),
            Command::RulesImport => self.open_rules_import(),
            Command::RulesToggle => self.rules_toggle_selected(),
            Command::RulesRemove => self.rules_remove_selected(),
            Command::RulesCheck => self.rules_check(false),
            Command::RulesCheckAll => self.rules_check(true),
            Command::RulesRefresh => self.refresh_rules_page(),
            Command::RulesCopy => self.rules_copy_selected(),
            Command::RulesDetail => self.rules_open_detail_dialog(),
            Command::TaskLog => self.open_task_log(),
            Command::History => self.open_history(),
            Command::Diagnostics => self.diagnostics(),
            Command::KernelDiagnostics => self.open_kernel_diagnostics(),
            Command::Dossier => self.open_dossier_from_row(),
            Command::Triage => self.open_triage(),
            Command::MemoryInspect => self.open_memory_inspector_from_row(),
            Command::PageAssets => self.switch_page(Page::Assets),
            Command::PageAnalysis => self.switch_page(Page::Analysis),
            Command::SystemSelect => self.open_system_dialog(),
            Command::ToggleOnline => self.toggle_online(),
            Command::Cancel => self.cancel_context(),
            Command::ImportImage => self.open_files(InputKind::Image),
            Command::ImportSymbols => self.open_files(InputKind::Symbols),
            Command::ImportCurrent => self.open_files(if self.section == AssetSection::Images {
                InputKind::Image
            } else {
                InputKind::Symbols
            }),
            Command::Select => self.select_asset(),
            Command::SelectAndEnter => self.select_and_enter(),
            Command::AssetDetail => self.open_asset_detail(),
            Command::DeleteAsset => self.delete_asset(),
            Command::RefreshAssets => self.refresh_asset_list(),
            Command::SearchAssets => self.open_input(InputKind::AssetsSearch),
            Command::MatchLocal => self.symbol_target(false),
            Command::MatchRemote => self.symbol_target(true),
            Command::Identify => self.start_work(Work::Identify),
            Command::VerifyImage => self.start_work(Work::Verify),
            Command::EnterAnalysis => {
                self.enter_workbench();
            }
            Command::ToggleSource => self.toggle_source(),
            Command::GenerateSymbols => self.open_generation_console(),
            Command::FetchIndex => self.fetch_index(),
            Command::Download => self.download_candidate(),
            Command::ToggleMatchFilter => self.toggle_match_filter(),
            Command::Run => self.request_analysis(false),
            Command::Rerun => self.request_analysis(true),
            Command::TogglePlugins => self.toggle_plugins(),
            Command::Plugins => {
                self.plugins_collapsed = false;
                self.focus = Focus::Navigation;
                self.dialog = Some(Dialog::Plugins {
                    query: String::new(),
                    selected: 0,
                })
            }
            Command::Parameters => self.windows_parameters(),
            Command::Dump => self.open_dump(
                if self.plugin.accepts_dump() {
                    self.plugin
                } else {
                    Plugin::Procdump
                },
                false,
            ),
            Command::Export => self.open_input(InputKind::Export),
            Command::Sort => {
                self.dialog = Some(Dialog::Sort {
                    column: self.sort.unwrap_or(0),
                })
            }
            Command::Frequency => self.open_frequency_table(None),
            Command::Rows => self.open_input(InputKind::PageSize),
            Command::PrevPage => self.move_result_page(false),
            Command::NextPage => self.move_result_page(true),
            Command::Detail => {
                if self.result().is_some() {
                    self.inspector = !self.inspector;
                    self.clear_column_interaction();
                    self.detail_scroll = 0;
                    self.focus = if self.inspector {
                        Focus::Detail
                    } else {
                        Focus::Content
                    };
                }
            }
            Command::SearchContent => {
                if self.focus == Focus::Navigation && !self.plugins_collapsed {
                    self.run_command(Command::Plugins);
                } else {
                    self.open_input(InputKind::Search);
                }
            }
            Command::Enter => self.enter_focused(),
            Command::NarrowColumn => self.step_column_width(-mouse::COLUMN_STEP),
            Command::WidenColumn => self.step_column_width(mouse::COLUMN_STEP),
            Command::ResetColumns => self.reset_column_widths(),
        }
        false
    }
    pub(super) fn open_files(&mut self, kind: InputKind) {
        let base = match kind {
            InputKind::Image | InputKind::ImageDirectory => &self.settings.image_dir,
            InputKind::Symbols | InputKind::SymbolsDirectory => &self.settings.symbols,
            InputKind::YaraRulePath => ".",
            _ => &self.settings.export_dir,
        };
        let mut root = self.directory(base);
        if root.is_file() {
            root = root.parent().unwrap_or(&self.root).to_path_buf();
        }
        if !root.is_dir() {
            self.open_input(kind);
            self.status = format!(
                "配置目录不可用: {}；输入路径或按 , 修改目录",
                root.display()
            );
            return;
        }
        self.browse(kind, root);
    }
    pub(super) fn browse(&mut self, kind: InputKind, root: PathBuf) {
        match crate::browser::entries(&root, Self::picker_filter(kind)) {
            Ok(entries) => {
                self.dialog = Some(Dialog::Files {
                    kind,
                    root,
                    entries,
                    selected: 0,
                })
            }
            Err(e) => {
                if kind == InputKind::YaraRulePath
                    && self.dialog.is_none()
                    && let Some(back) = self.back_dialog.take()
                {
                    self.dialog = Some(*back);
                }
                self.status = format!("读取目录失败: {e:#}；p 手动输入路径");
            }
        }
    }
    pub(super) fn accept_path(&mut self, kind: InputKind, path: PathBuf) {
        if kind == InputKind::YaraRulePath {
            let display = self.display_path(&path);
            let mut restored = self
                .back_dialog
                .take()
                .map(|b| *b)
                .unwrap_or(Dialog::RulesImport {
                    fields: [String::new(), String::new()],
                    field: 1,
                    cursor: 0,
                    selected: false,
                    error: String::new(),
                });
            if let Dialog::RulesImport {
                fields,
                field,
                cursor,
                selected,
                error,
            } = &mut restored
            {
                fields[1] = display;
                if fields[0].trim().is_empty()
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                {
                    let sanitized: String = stem
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                        .collect();
                    if !sanitized.is_empty() {
                        fields[0] = sanitized;
                    }
                }
                *field = 1;
                *cursor = fields[1].len();
                *selected = false;
                error.clear();
            }
            self.dialog = Some(restored);
            return;
        }
        let kind = if path.is_file() && matches!(kind, InputKind::Image | InputKind::Symbols) {
            match crate::browser::file_kind(&path) {
                crate::browser::FileKind::Image => InputKind::Image,
                crate::browser::FileKind::Symbols => InputKind::Symbols,
                crate::browser::FileKind::Other => kind,
            }
        } else {
            kind
        };
        self.open_input(kind);
        if let Some(Dialog::Input {
            text,
            cursor,
            selected,
            ..
        }) = &mut self.dialog
        {
            *text = path.display().to_string();
            *cursor = text.len();
            *selected = false;
        }
        self.dialog_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    }
    pub(super) fn open_input(&mut self, kind: InputKind) {
        if kind == InputKind::Search {
            self.focus = Focus::Content;
        }
        let text = match kind {
            InputKind::Image => self
                .image
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            InputKind::Symbols => self.symbols.display().to_string(),
            InputKind::Search => self.query.clone(),
            InputKind::AssetsSearch => self.asset_queries[self.section.slot()].clone(),
            InputKind::DiagnosticExport => self
                .directory(&self.settings.export_dir)
                .join("diagnostics")
                .join(format!(
                    "kernel-diagnostic-{}.json",
                    self.kernel_report.as_ref().map_or(0, |r| r.created_unix_ms)
                ))
                .display()
                .to_string(),
            InputKind::Export => self
                .directory(&self.settings.export_dir)
                .join(format!("{}.csv", self.plugin.name()))
                .display()
                .to_string(),
            InputKind::SymbolRepository => self.settings.symbol_repository.clone(),
            InputKind::PageSize => {
                if self.settings.page_size == 0 {
                    "auto".into()
                } else {
                    self.settings.page_size.to_string()
                }
            }
            InputKind::InspectAddress => self
                .inspector_query
                .as_ref()
                .and_then(|q| {
                    q.symbol_name
                        .clone()
                        .or_else(|| q.address.map(|a| format!("{a:#x}")))
                })
                .unwrap_or_default(),
            InputKind::InspectStruct => self
                .inspector_query
                .as_ref()
                .and_then(|q| q.struct_name.clone())
                .unwrap_or_default(),
            InputKind::ImageDirectory => self.settings.image_dir.clone(),
            InputKind::SymbolsDirectory => self.settings.symbols.clone(),
            InputKind::ExportDirectory => self.settings.export_dir.clone(),
            InputKind::YaraRulePath => String::new(),
            InputKind::History => store::history_paths(&self.directory(&self.settings.history_dir))
                .first()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| self.settings.history_dir.clone()),
        };
        self.dialog = Some(Dialog::Input {
            kind,
            original: text.clone(),
            cursor: text.len(),
            selected: !matches!(kind, InputKind::Search | InputKind::AssetsSearch),
            text,
        });
    }
    pub(super) fn open_dump(&mut self, mode: Plugin, force: bool) {
        let mode = if self.windows {
            match mode {
                Plugin::Procdump => Plugin::WinProcdump,
                Plugin::Memdump => Plugin::WinMemdump,
                Plugin::Elfdump => Plugin::WinPedump,
                _ => mode,
            }
        } else {
            mode
        };

        let previous = self
            .dump_options
            .as_ref()
            .filter(|(p, _)| *p == mode)
            .map(|(_, o)| o);
        let pid = previous
            .filter(|_| !mode.dump_uses_analysis_pid())
            .map(|o| o.pid.to_string())
            .or_else(|| {
                let result = self.result()?;
                let column = result.columns.iter().position(|s| s == "PID")?;
                self.visible().get(self.row)?.get(column).cloned()
            })
            .unwrap_or_default();
        let fields = [
            if mode == Plugin::Lsmod
                || (mode.dump_uses_analysis_pid() && !self.analysis_options.pids.is_empty())
            {
                String::new()
            } else if mode.dump_uses_analysis_pid() {
                self.analysis_options.pid.map_or(pid, |pid| pid.to_string())
            } else {
                pid
            },
            previous
                .and_then(|o| o.start)
                .map(|a| format!("{a:#x}"))
                .unwrap_or_default(),
            previous
                .and_then(|o| o.end)
                .map(|a| format!("{a:#x}"))
                .unwrap_or_default(),
            previous
                .map(|o| o.directory.display().to_string())
                .unwrap_or_else(|| {
                    self.directory(&self.settings.export_dir)
                        .join("dumps")
                        .display()
                        .to_string()
                }),
        ];
        let field = if matches!(mode, Plugin::Fbdev | Plugin::Lsmod) {
            3
        } else if mode == Plugin::ModuleExtract {
            1
        } else {
            0
        };
        let cursor = fields.get(field).map_or(0, String::len);
        self.dialog = Some(Dialog::Dump {
            mode,
            fields,
            field,
            cursor,
            selected: true,
            force,
            pe_layout: crate::dump::PeLayout::Raw,
            error: String::new(),
        });
    }
    pub(super) fn open_cache(&mut self) {
        self.switch_page(Page::Cache);
    }
    pub(super) fn paste(&mut self, value: &str) {
        if self
            .terminal_size
            .get()
            .is_some_and(|(w, h)| w < 60 || h < 16)
        {
            return;
        }
        if let Some(Dialog::Files { kind, .. }) = &self.dialog {
            let kind = *kind;
            self.open_input(kind);
        }
        match self.dialog.as_mut() {
            Some(Dialog::WindowsParameters {
                fields,
                field,
                cursor,
                selected,
                ..
            }) if *field != 6 && *field < fields.len() => {
                if *selected {
                    if let Some(text) = fields.get_mut(*field) {
                        text.clear();
                    }
                    *cursor = 0;
                    *selected = false;
                }
                if let Some(text) = fields.get_mut(*field) {
                    text.insert_str(*cursor, value);
                }
                *cursor += value.len();
            }
            Some(Dialog::RulesImport {
                fields,
                field,
                cursor,
                selected,
                error,
            }) if *field < 2 => {
                if *selected {
                    if let Some(text) = fields.get_mut(*field) {
                        text.clear();
                    }
                    *cursor = 0;
                    *selected = false;
                }
                if let Some(text) = fields.get_mut(*field) {
                    text.insert_str(*cursor, value);
                }
                *cursor += value.len();
                error.clear();
            }
            Some(Dialog::GenerateSymbols {
                fields,
                field,
                cursor,
                selected,
                ..
            }) if *field < 3 => {
                if *selected {
                    if let Some(text) = fields.get_mut(*field) {
                        text.clear();
                    }
                    *cursor = 0;
                    *selected = false;
                }
                if let Some(text) = fields.get_mut(*field) {
                    text.insert_str(*cursor, value);
                }
                *cursor += value.len();
            }
            Some(Dialog::Dump {
                fields,
                field,
                cursor,
                selected,
                ..
            }) if *field < 4 => {
                if *selected {
                    if let Some(text) = fields.get_mut(*field) {
                        text.clear();
                    }
                    *cursor = 0;
                    *selected = false;
                }
                if let Some(text) = fields.get_mut(*field) {
                    text.insert_str(*cursor, value);
                }
                *cursor += value.len();
            }
            Some(Dialog::Input {
                kind,
                text,
                cursor,
                selected,
                ..
            }) => {
                if *selected {
                    text.clear();
                    *cursor = 0;
                    *selected = false;
                }
                text.insert_str(*cursor, value);
                *cursor += value.len();
                if *kind == InputKind::Search {
                    self.query = text.clone();
                    self.row = 0;
                } else if *kind == InputKind::AssetsSearch {
                    self.asset_queries[self.section.slot()] = text.clone();
                    self.asset_rows[self.section.slot()] = 0;
                }
            }
            Some(Dialog::Plugins { query, selected })
            | Some(Dialog::Commands { query, selected }) => {
                query.push_str(value);
                *selected = 0;
            }
            _ => {}
        }
    }
    /// Help is generated from the action table, so a new binding cannot be
    /// added without appearing here.
    pub(super) fn help(&mut self) {
        let mut text = "ZERO 取证工作台\n\n1 资源库 · 2 分析 · 3 缓存 · 4 规则（兼容 F2/F3/F4） · S 自动/Linux/Windows · Ctrl+←/→ 切换页面\nTab / Shift+Tab 切换区域；↑↓ 或 j/k 导航；PgUp/PgDn/Home/End 翻页\n\n镜像与符号：\n资源库 Space 选用；Enter 选用高亮项并进入分析（匹配完成后自动进入）；再次点击高亮行等同 Space；d 查看详情。\n选用镜像后自动识别内核并匹配本地；x 进入分析；点击或 Enter 选择插件即显示已有结果或运行。\nM 使用 GitHub 完整 banner / Windows PDB 精确查询、下载并选用；多候选手动选择。独立下载 w 只保存文件。\n"
            .to_owned();
        for section in [
            AssetSection::Images,
            AssetSection::Symbols,
            AssetSection::Remote,
        ] {
            text.push_str(&format!("\n{}：\n", section.title()));
            text.push_str(
                &asset_actions(section)
                    .iter()
                    .map(|(label, _)| *label)
                    .collect::<Vec<_>>()
                    .join(" · "),
            );
            text.push('\n');
        }
        text.push_str("\n生成符号：资源库第四个标签（K 或 Tab 进入）。检查镜像、内核与环境，推荐可用方式：官方调试包、从镜像生成（BTF + kallsyms）、本地调试文件；↑↓ 选择，Enter 开始，r 重新检查。\n");
        text.push_str("\n分析页操作（随焦点变化）：\n");
        for (title, focus) in [
            ("镜像信息", Focus::Context),
            ("插件", Focus::Navigation),
            ("内容", Focus::Content),
            ("详情", Focus::Detail),
        ] {
            let actions = footer_actions(focus);
            if actions.is_empty() {
                continue;
            }
            text.push_str(&format!(
                "{title}：{}\n",
                actions
                    .iter()
                    .map(|(label, _)| *label)
                    .collect::<Vec<_>>()
                    .join(" · ")
            ));
        }
        text.push_str("\n规则库（4 规则页）：\n");
        text.push_str(
            &ACTIONS
                .iter()
                .filter(|action| action.scope == Scope::Rules)
                .map(|action| action.label)
                .collect::<Vec<_>>()
                .join(" · "),
        );
        text.push_str("\n导入弹窗支持 Ctrl+O 浏览文件/目录、Ctrl+L 路径补全；移除仅移出登记，不删除源文件。YARA 扫描插件在 P 参数表单中可选规则库，Ctrl+G 可跳转规则页。\n");
        text.push_str("\n远程详情：w 下载到 symbols · L 在本地库定位 · c 取消下载 · Esc 返回\n\n分析：P 适用参数 · Ctrl+R 运行 · D Dump · Alt+←/→ 横向滚动\n大表格探索：/ 筛选支持多词组合、!反选、列名:值、列名:=精确与引号 · ←/→ 切换选中列（非树视图） · F 频次聚合表（Enter 下钻 / ! 排除 / ←→ 切列）\n内存检查器（x）：1 Hex / 2 结构体 / 3 反汇编 / 4 Telescope 指针链 · Enter 跟随指针 · ←/→ 历史面包屑后退/前进 · 结构体字段与 Hex 字节联动高亮（Hex 下 n/p 切字段）\n资源库 K / 分析页 g 打开符号表生成控制台\n\n详情弹窗：c 复制全文 · t / ⤢ 展开为标签页；详情标签页 ↑↓ 滚动、c 复制、Ctrl+W 关闭\n\nCtrl+P / ? 命令面板（空格分隔多个词，不区分大小写，可用 cache、dump、pid、freq、telescope 等英文词）\nEsc 关闭弹窗；分析页先清除筛选，再取消任务 · q 退出（弹窗确认）· Ctrl+C 立即退出\n文件弹窗：Space 选用 · Enter 打开目录／进入分析控制台，d 详情 · Shift+Space 选用符号目录 · ← 上级 · Tab 切换目录 · p 输入路径\nDump：Alt+1…7 切换模式 · Tab 字段 · Ctrl+Enter 运行\n");
        self.dialog = Some(Dialog::Detail {
            title: "详情",
            text,
            scroll: 0,
        });
    }
    pub(super) fn diagnostics(&mut self) {
        let text = if let Some(result) = self.result() {
            status::diagnostics_text(result)
        } else if let Some(error) = &self.last_error {
            escaped(error)
        } else {
            return;
        };
        self.dialog = Some(Dialog::Detail {
            title: "分析诊断",
            text,
            scroll: 0,
        });
    }
    pub(super) fn key(&mut self, key: KeyEvent) -> bool {
        if key.kind == KeyEventKind::Release {
            return false;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return true;
        }
        if let Some(Dialog::Quit { confirm }) = self.dialog.as_mut() {
            return match key.code {
                KeyCode::Enter => {
                    let quit = *confirm;
                    self.dialog = None;
                    quit
                }
                KeyCode::Char('y') => {
                    self.dialog = None;
                    true
                }
                KeyCode::Esc | KeyCode::Char('n') => {
                    self.dialog = None;
                    false
                }
                KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right => {
                    *confirm = !*confirm;
                    false
                }
                _ => false,
            };
        }
        if self
            .terminal_size
            .get()
            .is_some_and(|(w, h)| w < 60 || h < 16)
        {
            if key.code == KeyCode::Char('q') && key.modifiers.is_empty() {
                return self.request_quit();
            }
            // Cancelling must not depend on the window size.
            if key.code == KeyCode::Esc && self.job.is_some() {
                self.cancel();
            }
            return false;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::PageUp | KeyCode::PageDown
                    if self.dialog.is_none() || self.choosing_analysis_symbols() =>
                {
                    self.next_result_tab(key.code == KeyCode::PageUp);
                    return false;
                }
                KeyCode::Char('w') if self.dialog.is_none() => {
                    if let Some(i) = self.active_tab {
                        self.close_result_tab(i);
                    }
                    return false;
                }
                _ => {}
            }
        }
        if self.dialog.is_some() {
            self.dialog_key(key);
            return false;
        }
        if self.page == Page::Analysis && self.focus == Focus::Content && self.detail_tab_key(key) {
            return false;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('p') {
            self.dialog = Some(Dialog::Commands {
                query: String::new(),
                selected: 0,
            });
            return false;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('r') {
            self.request_analysis(false);
            return false;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(
                key.code,
                KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab
            )
        {
            let back = matches!(key.code, KeyCode::Left | KeyCode::BackTab)
                || key.modifiers.contains(KeyModifiers::SHIFT);
            self.switch_page(
                Page::ALL
                    .get(
                        (self.page.index() + if back { Page::ALL.len() - 1 } else { 1 })
                            % Page::ALL.len(),
                    )
                    .copied()
                    .unwrap_or(self.page),
            );
            return false;
        }
        if self.page == Page::Cache {
            return self.cache_page_key(key);
        }
        if self.page == Page::Rules {
            return self.rules_page_key(key);
        }
        // The resource page owns region navigation and every page-scoped
        // command; global bindings are resolved inside `asset_key` through the
        // same `Command` table the analysis page uses.
        if self.page != Page::Analysis {
            return self.asset_key(key);
        }
        if key.modifiers.contains(KeyModifiers::ALT)
            && matches!(key.code, KeyCode::Left | KeyCode::Right)
        {
            let max = self.max_horizontal_offset();
            self.horizontal = if key.code == KeyCode::Left {
                self.horizontal.min(max).saturating_sub(12)
            } else {
                self.horizontal.saturating_add(12).min(max)
            };
            return false;
        }
        if self.focus == Focus::Detail
            && matches!(
                key.code,
                KeyCode::Up
                    | KeyCode::Down
                    | KeyCode::Char('j')
                    | KeyCode::Char('k')
                    | KeyCode::PageUp
                    | KeyCode::PageDown
                    | KeyCode::Home
                    | KeyCode::End
            )
        {
            let rect = self.hits.borrow().inspector;
            let max = self
                .inspector_lines(rect.width.saturating_sub(2))
                .len()
                .saturating_sub(rect.height.saturating_sub(2) as usize);
            self.detail_scroll = match key.code {
                KeyCode::Up | KeyCode::Char('k') => self.detail_scroll.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => (self.detail_scroll + 1).min(max),
                KeyCode::PageUp => self.detail_scroll.saturating_sub(10),
                KeyCode::PageDown => (self.detail_scroll + 10).min(max),
                KeyCode::Home => 0,
                _ => max,
            };
            return false;
        }
        if let Some(command) = Command::from_key(Page::Analysis, key.code) {
            return self.run_command(command);
        }
        match key.code {
            KeyCode::Tab => self.next_focus(false),
            KeyCode::BackTab => self.next_focus(true),
            KeyCode::Up | KeyCode::Char('k') => {
                if self.focus == Focus::Navigation {
                    self.menu = self.menu.saturating_sub(1);
                } else if self.focus == Focus::Content {
                    self.row = self.row.saturating_sub(1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.focus == Focus::Navigation {
                    self.menu = (self.menu + 1).min(self.menu_items().len() - 1);
                } else if self.focus == Focus::Content {
                    self.row = (self.row + 1).min(self.visible().len().saturating_sub(1));
                }
            }
            KeyCode::PageUp => {
                if self.focus == Focus::Navigation {
                    self.menu = self.menu.saturating_sub(10);
                } else {
                    self.move_result_page(false);
                }
            }
            KeyCode::PageDown => {
                if self.focus == Focus::Navigation {
                    self.menu = (self.menu + 10).min(self.menu_items().len() - 1);
                } else {
                    self.move_result_page(true);
                }
            }
            KeyCode::Home => {
                if self.focus == Focus::Navigation {
                    self.menu = 0;
                } else {
                    self.row = 0;
                }
            }
            KeyCode::End => {
                if self.focus == Focus::Navigation {
                    self.menu = self.menu_items().len() - 1;
                } else {
                    self.row = self.visible().len().saturating_sub(1);
                }
            }
            KeyCode::Left | KeyCode::Right if self.focus == Focus::Content => {
                if self.plugin.is_tree() && self.history.is_none() {
                    if let (Some(tree), Some(row)) =
                        (self.plugin.tree_columns(), self.visible().get(self.row))
                    {
                        if key.code == KeyCode::Left {
                            self.collapsed.insert(row.cell(tree.id).to_owned());
                        } else {
                            self.collapsed.remove(row.cell(tree.id));
                        }
                    }
                } else {
                    self.step_selected_column(if key.code == KeyCode::Left { -1 } else { 1 });
                }
            }
            KeyCode::Enter => self.enter_focused(),
            _ => {}
        }
        false
    }
    pub(super) fn open_detail(&mut self) {
        if self.result().is_some() {
            self.dialog = Some(Dialog::Detail {
                title: "详情",
                text: self.detail_text(),
                scroll: 0,
            });
        }
    }
    pub(super) fn dialog_key(&mut self, key: KeyEvent) {
        let Some(dialog) = self.dialog.take() else {
            return;
        };
        if key.code == KeyCode::Esc {
            if matches!(dialog, Dialog::KernelDiagnostics { .. }) && self.diagnosis_running {
                self.cancel();
            }
            if matches!(
                dialog,
                Dialog::Input {
                    kind: InputKind::DiagnosticExport,
                    ..
                }
            ) {
                self.dialog = Some(Dialog::KernelDiagnostics { scroll: 0 });
                return;
            }
            if matches!(
                dialog,
                Dialog::Input {
                    kind: InputKind::InspectAddress | InputKind::InspectStruct,
                    ..
                }
            ) && let Some(back) = self.back_dialog.take()
            {
                self.dialog = Some(*back);
                return;
            }
            if matches!(dialog, Dialog::MemoryInspector { .. }) && self.inspector_running {
                self.cancel();
            }
            if matches!(dialog, Dialog::Symbols { .. }) {
                self.symbol_retry = None;
                self.enter_when_ready = false;
            }
            if self.job.is_none() {
                self.pending_work = None;
            }
            if matches!(
                dialog,
                Dialog::Detail { .. }
                    | Dialog::RemoteDetail { .. }
                    | Dialog::AssetDetail { .. }
                    | Dialog::Files {
                        kind: InputKind::YaraRulePath,
                        ..
                    }
                    | Dialog::Input {
                        kind: InputKind::YaraRulePath,
                        ..
                    }
            ) && let Some(back) = self.back_dialog.take()
            {
                self.dialog = Some(*back);
                return;
            }
            if let Dialog::Input { kind, original, .. } = dialog {
                if kind == InputKind::Search {
                    self.query = original;
                    self.row = 0;
                } else if kind == InputKind::AssetsSearch {
                    self.asset_queries[self.section.slot()] = original;
                    self.asset_rows[self.section.slot()] = 0;
                }
            }
            return;
        }
        match dialog {
            Dialog::Quit { .. } => {
                self.dialog = Some(dialog);
            }
            Dialog::System { .. } => self.system_key(dialog, key),
            Dialog::GenerateSymbols { .. } => self.generation_key(dialog, key),
            Dialog::KernelPackages { .. } => self.kernel_packages_key(dialog, key),
            Dialog::WindowsParameters { .. } => self.windows_parameters_key(dialog, key),
            Dialog::RulesImport { .. } => self.rules_import_key(dialog, key),
            Dialog::Dump { .. } => self.dump_key(dialog, key),
            Dialog::Files { .. } => self.files_key(dialog, key),
            Dialog::Settings { .. } => self.settings_key(dialog, key),
            Dialog::Commands { .. } => self.commands_key(dialog, key),
            Dialog::Plugins { .. } => self.plugins_key(dialog, key),
            Dialog::Links { .. } => self.links_key(dialog, key),
            Dialog::AssetDetail { .. } => self.asset_detail_key(dialog, key),
            Dialog::RemoteDetail { .. } => self.remote_detail_key(dialog, key),
            Dialog::Detail { .. } => self.detail_key(dialog, key),
            Dialog::KernelDiagnostics { .. } => self.kernel_diagnostics_key(dialog, key),
            Dialog::MemoryInspector { .. } => self.memory_inspector_key(dialog, key),
            Dialog::Input { .. } => self.input_key(dialog, key),
            Dialog::Sort { .. } => self.sort_key(dialog, key),
            Dialog::Frequency { .. } => self.frequency_key(dialog, key),
            Dialog::Symbols { .. } => self.symbols_key(dialog, key),
        }
    }
}
