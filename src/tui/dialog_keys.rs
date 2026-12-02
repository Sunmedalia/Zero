use super::*;
use crate::bytes::Checked as _;

impl App {
    pub(super) fn system_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::System { selected } = &mut dialog else {
                return;
            };
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => *selected = (*selected + 1).min(1),
                KeyCode::Enter => {
                    let os = if *selected == 0 {
                        crate::analysis::Os::Linux
                    } else {
                        crate::analysis::Os::Windows
                    };
                    if self.shown_os() != os {
                        self.select_os(os);
                    }
                    return;
                }
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn windows_parameters_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::WindowsParameters {
                advanced,
                fields,
                field,
                cursor,
                selected,
                error,
                yara_library,
            } = &mut dialog
            else {
                return;
            };
            if self.plugin.is_yara_scan()
                && ((key.code == KeyCode::Char('g')
                    && key.modifiers.contains(KeyModifiers::CONTROL))
                    || (*field == YARA_LIB_GOTO_RULES_FIELD
                        && self
                            .parameter_fields_for_dialog(*advanced, yara_library)
                            .contains(field)
                        && matches!(key.code, KeyCode::Enter | KeyCode::Char(' '))))
            {
                self.switch_page(Page::Rules);
                return;
            }
            if *field == YARA_LIB_MODE_FIELD
                && matches!(
                    key.code,
                    KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right
                )
            {
                yara_library.cycle_mode(key.code == KeyCode::Left);
                error.clear();
            } else if *field >= YARA_LIB_SET_FIELD_BASE && key.code == KeyCode::Char(' ') {
                let set_idx = *field - YARA_LIB_SET_FIELD_BASE;
                let target_name =
                    yara_library
                        .display_entries()
                        .get(set_idx)
                        .map(|entry| match entry {
                            YaraSetEntry::Available(set) => set.name.clone(),
                            YaraSetEntry::Missing(name) => (*name).to_owned(),
                        });
                if let Some(name) = target_name {
                    yara_library.toggle_set(&name);
                    error.clear();
                    let visible = self.parameter_fields_for_dialog(*advanced, yara_library);
                    if !visible.contains(field) {
                        *field = YARA_LIB_MODE_FIELD;
                    }
                }
            } else if (key.code == KeyCode::F(7)
                || (key.code == KeyCode::Char('t')
                    && key.modifiers.contains(KeyModifiers::CONTROL)))
                && self.windows
            {
                *advanced = !*advanced;
                if !*advanced && (3..=5).contains(field) {
                    *field = 6;
                }
            } else if key.code == KeyCode::Enter
                && (*field == 6 || key.modifiers.contains(KeyModifiers::CONTROL))
            {
                let parsed = (|| -> Result<crate::analysis::Options> {
                    let hive =
                        if self.plugin != Plugin::WinPrintkey || fields.at(0)?.trim().is_empty() {
                            None
                        } else {
                            Some(parse_address(fields.at(0)?.trim()).map_err(anyhow::Error::msg)?)
                        };
                    let pids = if self.plugin.accepts_pid_list() {
                        fields
                            .at(2)?
                            .split([',', ' '])
                            .filter(|s| !s.is_empty())
                            .map(|s| s.parse::<u32>().context("PID 列表无效"))
                            .collect::<Result<Vec<_>>>()?
                    } else {
                        Vec::new()
                    };
                    let pid = if matches!(
                        self.plugin,
                        Plugin::WinDirectSystemCalls
                            | Plugin::WinIndirectSystemCalls
                            | Plugin::WinSkeletonKeyCheck
                    ) || self.plugin.accepts_pid_list()
                        || !self.plugin.descriptor().columns.contains(&"PID")
                        || fields.at(2)?.trim().is_empty()
                    {
                        None
                    } else {
                        Some(fields.at(2)?.trim().parse::<u32>().context("PID 无效")?)
                    };
                    anyhow::ensure!(pids.len() <= 4096, "PID 列表超过 4096 项");
                    if self.plugin.is_regex_scan() {
                        fields
                            .at(15)?
                            .trim()
                            .parse::<i64>()
                            .context("maxsize 无效")?;
                    }
                    let strings_file = if self.plugin == Plugin::WinStrings {
                        anyhow::ensure!(
                            !fields.at(21)?.trim().is_empty(),
                            "Strings 必须填写字符串文件"
                        );
                        let path = std::path::PathBuf::from(fields.at(21)?.trim());
                        Some(if path.is_absolute() {
                            path
                        } else {
                            self.root.join(path)
                        })
                    } else {
                        None
                    };
                    Ok(crate::analysis::Options {
                        strings_file,
                        min_length: if self.plugin == Plugin::WinTruecryptPassphrase {
                            Some(
                                fields
                                    .at(22)?
                                    .trim()
                                    .parse::<i64>()
                                    .context("min-length 无效")?,
                            )
                        } else {
                            None
                        },
                        reveal_secrets: self.plugin == Plugin::WinLsass
                            && fields
                                .at(35)?
                                .trim()
                                .parse::<bool>()
                                .context("完整解密 LSASS 凭据应为 true/false")?,
                        pe: if self.plugin == Plugin::WinPESymbols {
                            let pe = crate::analysis::PEQuery {
                                source: Some(
                                    <crate::analysis::PESource as clap::ValueEnum>::from_str(
                                        fields.at(17)?.trim(),
                                        true,
                                    )
                                    .map_err(anyhow::Error::msg)?,
                                ),
                                module: Some(fields.at(18)?.trim().into()),
                                names: fields
                                    .at(19)?
                                    .split(';')
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned)
                                    .collect(),
                                addresses: fields
                                    .at(20)?
                                    .split([',', ' '])
                                    .filter(|s| !s.is_empty())
                                    .map(|s| parse_address(s).map_err(anyhow::Error::msg))
                                    .collect::<Result<Vec<_>>>()?,
                            };
                            pe.validate(self.plugin)?;
                            pe
                        } else {
                            Default::default()
                        },
                        arch: <crate::windows::Architecture as clap::ValueEnum>::from_str(
                            fields.at(3)?.trim(),
                            true,
                        )
                        .map_err(anyhow::Error::msg)?,
                        os: self.analysis_options.os,
                        recurse: self.analysis_options.recurse,
                        show_free: self.analysis_options.show_free,
                        tags: self.analysis_options.tags.clone(),
                        name_filter: self.analysis_options.name_filter.clone(),
                        ignore_case: self.analysis_options.ignore_case,
                        include_threads: matches!(
                            self.plugin,
                            Plugin::LinuxPslist | Plugin::LinuxPstree
                        ) && fields
                            .at(8)?
                            .trim()
                            .parse::<bool>()
                            .context("包含线程应为 true/false")?,
                        decorate_comm: matches!(
                            self.plugin,
                            Plugin::LinuxPslist | Plugin::LinuxPstree
                        ) && fields
                            .at(9)?
                            .trim()
                            .parse::<bool>()
                            .context("名称标记应为 true/false")?,
                        plain_taints: self.plugin == Plugin::Modxview
                            && fields
                                .at(10)?
                                .trim()
                                .parse::<bool>()
                                .context("模块 taint 简写应为 true/false")?,
                        files_only: self.plugin == Plugin::LinuxLsof
                            && fields
                                .at(23)?
                                .trim()
                                .parse::<bool>()
                                .context("仅常规文件应为 true/false")?,
                        netns: if self.plugin == Plugin::LinuxSockstat
                            && !fields.at(24)?.trim().is_empty()
                        {
                            Some(
                                fields
                                    .at(24)?
                                    .trim()
                                    .parse::<u64>()
                                    .context("网络命名空间 inode 应为非负整数")?,
                            )
                        } else {
                            None
                        },
                        vma_addresses: if self.plugin == Plugin::LinuxMaps {
                            fields
                                .at(25)?
                                .split([',', ' '])
                                .filter(|s| !s.is_empty())
                                .map(|s| parse_address(s).map_err(anyhow::Error::msg))
                                .collect::<Result<Vec<_>>>()?
                        } else {
                            Vec::new()
                        },
                        phys_addresses: Vec::new(),
                        hexdump_size: if self.plugin == Plugin::LinuxMalfind
                            && !fields.at(26)?.trim().is_empty()
                        {
                            Some(
                                fields
                                    .at(26)?
                                    .trim()
                                    .parse::<usize>()
                                    .context("hexdump_size 应为非负整数")?,
                            )
                        } else {
                            None
                        },
                        show_all_dirty_pages: self.plugin == Plugin::LinuxMalfind
                            && fields
                                .at(27)?
                                .trim()
                                .parse::<bool>()
                                .context("展开全部脏页应为 true/false")?,
                        mntns: if self.plugin == Plugin::LinuxMountinfo
                            && !fields.at(28)?.trim().is_empty()
                        {
                            Some(
                                fields
                                    .at(28)?
                                    .trim()
                                    .parse::<u64>()
                                    .context("挂载命名空间 inode 应为非负整数")?,
                            )
                        } else {
                            None
                        },
                        mount_format: self.plugin == Plugin::LinuxMountinfo
                            && fields
                                .at(29)?
                                .trim()
                                .parse::<bool>()
                                .context("mount 简洁格式应为 true/false")?,
                        file_types: if self.plugin == Plugin::LinuxPagecacheFiles {
                            fields
                                .at(30)?
                                .split([',', ' '])
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .collect()
                        } else {
                            Vec::new()
                        },
                        find: if self.plugin == Plugin::LinuxPagecacheFiles
                            && !fields.at(31)?.trim().is_empty()
                        {
                            Some(fields.at(31)?.trim().to_owned())
                        } else {
                            None
                        },
                        tmpfs_only: self.analysis_options.tmpfs_only
                            && matches!(
                                self.plugin,
                                Plugin::LinuxPagecacheFiles | Plugin::LinuxPagecacheRecoverFs
                            ),
                        archive: self.analysis_options.archive
                            && self.plugin == Plugin::LinuxPagecacheRecoverFs,
                        plugin_filter: if matches!(
                            self.plugin,
                            Plugin::WinTimeliner | Plugin::LinuxTimeliner
                        ) {
                            self.analysis_options.plugin_filter.clone()
                        } else {
                            Vec::new()
                        },
                        include_corrupt: self.analysis_options.include_corrupt
                            && matches!(self.plugin, Plugin::WinNetscan | Plugin::WinNetstat),
                        kallsyms: if self.plugin == Plugin::Kallsyms {
                            let flags = fields
                                .at(11..15)?
                                .iter()
                                .map(|s| {
                                    s.trim().parse::<bool>().context("符号来源应为 true/false")
                                })
                                .collect::<Result<Vec<_>>>()?;
                            crate::analysis::KallsymsOptions {
                                core: *flags.at(0)?,
                                modules: *flags.at(1)?,
                                ftrace: *flags.at(2)?,
                                bpf: *flags.at(3)?,
                            }
                        } else {
                            Default::default()
                        },
                        pids,
                        tid: if self.plugin == Plugin::WinCallstack
                            && !fields.at(34)?.trim().is_empty()
                        {
                            Some(fields.at(34)?.trim().parse::<u32>().context("TID 无效")?)
                        } else {
                            None
                        },
                        unresolved: self.plugin == Plugin::PsCallStack
                            && fields
                                .at(16)?
                                .trim()
                                .parse::<bool>()
                                .context("unresolved 应为 true/false")?,
                        maxsize: if self.plugin.is_regex_scan()
                            || (matches!(self.plugin, Plugin::LinuxMaps | Plugin::LinuxMalfind)
                                && !fields.at(15)?.trim().is_empty())
                        {
                            Some(
                                fields
                                    .at(15)?
                                    .trim()
                                    .parse::<i64>()
                                    .context("maxsize 无效")?,
                            )
                        } else {
                            None
                        },
                        pattern: if self.plugin.is_regex_scan() {
                            crate::byte_regex::ByteRegex::compile(fields.at(7)?, true)?;
                            Some(fields.at(7)?.clone())
                        } else if self.plugin.is_yara_scan() {
                            let pat = fields.at(7)?.trim();
                            let yfile = fields.at(32)?.trim();
                            let yrules = fields.at(33)?.trim();
                            let lib = yara_library.to_selection();
                            if let Some(selection) = &lib {
                                anyhow::ensure!(
                                    pat.is_empty() && yfile.is_empty() && yrules.is_empty(),
                                    "YARA 扫描插件必须且只能指定一种输入：--pattern、--yara-file、--yara-rules 或规则库（--yara-library / --yara-set）"
                                );
                                if let crate::yara_library::YaraLibrarySelection::Named(names) =
                                    selection
                                {
                                    anyhow::ensure!(
                                        !names.is_empty(),
                                        "请指定至少一个 YARA 规则集名称"
                                    );
                                    if yara_library.loaded && yara_library.load_error.is_none() {
                                        for name in names {
                                            match yara_library
                                                .available
                                                .iter()
                                                .find(|set| &set.name == name)
                                            {
                                                None => anyhow::bail!(
                                                    "YARA 规则集 {name} 已缺失（不存在），请取消勾选或重新导入"
                                                ),
                                                Some(set) if !set.enabled => anyhow::bail!(
                                                    "YARA 规则集 {name} 已停用，请先在规则页启用或取消勾选"
                                                ),
                                                Some(_) => {}
                                            }
                                        }
                                    }
                                }
                            } else {
                                crate::yara::YaraSpec::validate_inputs(
                                    (!pat.is_empty()).then_some(pat),
                                    (!yfile.is_empty()).then(|| std::path::Path::new(yfile)),
                                    (!yrules.is_empty()).then_some(yrules),
                                )?;
                            }
                            (!pat.is_empty()).then(|| pat.into())
                        } else {
                            None
                        },
                        yara_file: if self.plugin.is_yara_scan() {
                            let yfile = fields.at(32)?.trim();
                            (!yfile.is_empty()).then(|| PathBuf::from(yfile))
                        } else {
                            None
                        },
                        yara_rules: if self.plugin.is_yara_scan() {
                            let yrules = fields.at(33)?.trim();
                            (!yrules.is_empty()).then(|| yrules.into())
                        } else {
                            None
                        },
                        yara_library: if self.plugin.is_yara_scan() {
                            yara_library.to_selection()
                        } else {
                            None
                        },
                        yara_vars: if self.plugin.is_yara_scan() && fields.at(7)?.trim().is_empty()
                        {
                            self.analysis_options.yara_vars.clone()
                        } else {
                            Default::default()
                        },
                        yara_tags: if self.plugin.is_yara_scan() && fields.at(7)?.trim().is_empty()
                        {
                            self.analysis_options.yara_tags.clone()
                        } else {
                            Vec::new()
                        },
                        pid,
                        hive,
                        key: if self.plugin == Plugin::WinPrintkey {
                            fields.at(1)?.clone()
                        } else {
                            String::new()
                        },
                        pagefiles: fields
                            .at(4)?
                            .split([';', '\n'])
                            .filter(|s| !s.trim().is_empty())
                            .map(|s| {
                                crate::windows::paging::parse_attachment(s.trim())
                                    .map_err(anyhow::Error::msg)
                            })
                            .collect::<Result<Vec<_>>>()?,
                        swapfile: if fields.at(5)?.trim().is_empty() {
                            None
                        } else {
                            Some(fields.at(5)?.trim().into())
                        },
                    })
                })();
                match parsed {
                    Ok(options) => {
                        self.save_view();
                        self.analysis_options = options;
                        self.restore_view();
                        if self.plugin.is_yara_scan()
                            && self.analysis_options.yara_library.is_some()
                        {
                            self.schedule_current_yara_freshness_check();
                        }
                        self.status = "参数已保存；Ctrl+R 明确运行".into();
                        return;
                    }
                    Err(e) => *error = e.to_string(),
                }
            } else if matches!(
                key.code,
                KeyCode::Tab | KeyCode::BackTab | KeyCode::Up | KeyCode::Down | KeyCode::Enter
            ) {
                let visible = self.parameter_fields_for_dialog(*advanced, yara_library);
                let index = visible.iter().position(|f| f == field).unwrap_or(0);
                *field = visible
                    .get(
                        (index
                            + if matches!(key.code, KeyCode::BackTab | KeyCode::Up) {
                                visible.len() - 1
                            } else {
                                1
                            })
                            % visible.len(),
                    )
                    .copied()
                    .unwrap_or(*field);
                *cursor = if *field != 6 && *field < fields.len() {
                    fields.get(*field).map_or(0, String::len)
                } else {
                    0
                };
                *selected = true;
            } else if *field != 6
                && *field < fields.len()
                && let Some(text) = fields.get_mut(*field)
            {
                edit_input(text, cursor, selected, key);
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn rules_import_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        let open_browser = (key.code == KeyCode::Char('o')
            && key.modifiers.contains(KeyModifiers::CONTROL))
            || matches!(
                (&dialog, key.code),
                (
                    Dialog::RulesImport { field: 3, .. },
                    KeyCode::Enter | KeyCode::Char(' ')
                )
            );
        if open_browser {
            self.back_dialog = Some(Box::new(dialog));
            self.open_files(InputKind::YaraRulePath);
            return;
        }
        {
            let Dialog::RulesImport {
                fields,
                field,
                cursor,
                selected,
                error,
            } = &mut dialog
            else {
                return;
            };
            if key.code == KeyCode::Char('l')
                && key.modifiers.contains(KeyModifiers::CONTROL)
                && *field == 1
            {
                if let Some(path_text) = fields.get_mut(1)
                    && let Some(completed) = rules_page::complete_path_prefix(&self.root, path_text)
                {
                    *path_text = completed;
                    *cursor = path_text.len();
                    *selected = false;
                    error.clear();
                }
            } else if key.code == KeyCode::Enter
                && (*field == 2 || key.modifiers.contains(KeyModifiers::CONTROL))
            {
                let name = fields.first().map_or("", String::as_str).trim().to_owned();
                let raw_path = fields.get(1).map_or("", String::as_str).trim().to_owned();
                if self.rules_page.busy_mutating() {
                    *error = "规则库操作进行中，请稍候".into();
                } else if let Err(msg) = rules_page::validate_rule_set_name(&name) {
                    *error = msg.into();
                } else if raw_path.is_empty() {
                    *error = "路径不能为空".into();
                } else {
                    self.submit_rules_import(name, raw_path);
                    return;
                }
            } else if matches!(
                key.code,
                KeyCode::Tab | KeyCode::BackTab | KeyCode::Up | KeyCode::Down | KeyCode::Enter
            ) {
                *field = (*field
                    + if matches!(key.code, KeyCode::BackTab | KeyCode::Up) {
                        3
                    } else {
                        1
                    })
                    % 4;
                *cursor = fields.get(*field).map_or(0, String::len);
                *selected = true;
            } else if let Some(text) = fields.get_mut(*field) {
                edit_input(text, cursor, selected, key);
                error.clear();
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn dump_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::Dump {
                mode,
                fields,
                field,
                cursor,
                selected,
                force,
                pe_layout,
                error,
            } = &mut dialog
            else {
                return;
            };
            if key.code == KeyCode::F(5)
                && matches!(
                    *mode,
                    Plugin::WinPedump | Plugin::WinDlldump | Plugin::WinModdump
                )
            {
                *pe_layout = pe_layout.next();
                error.clear();
                self.dialog = Some(dialog);
                return;
            }
            if key.modifiers.contains(KeyModifiers::ALT)
                && let KeyCode::Char(n @ '1'..='7') = key.code
            {
                if let Some(plugin) = dump_modes(self.windows).get((n as u8 - b'1') as usize) {
                    *mode = *plugin;
                    if !matches!(
                        plugin,
                        Plugin::WinPedump | Plugin::WinDlldump | Plugin::WinModdump
                    ) {
                        *pe_layout = crate::dump::PeLayout::Raw;
                    }
                    if matches!(
                        plugin,
                        Plugin::Fbdev
                            | Plugin::ModuleExtract
                            | Plugin::Elfdump
                            | Plugin::WinPedump
                            | Plugin::WinDlldump
                            | Plugin::WinModdump
                            | Plugin::WinDumpfiles
                    ) {
                        fields[1].clear();
                        fields[2].clear();
                    }
                    if matches!(*mode, Plugin::ModuleExtract | Plugin::Fbdev) {
                        fields[0].clear();
                        *field = if *mode == Plugin::Fbdev { 3 } else { 1 };
                    }
                    error.clear();
                }
                self.dialog = Some(dialog);
                return;
            }
            if let KeyCode::F(n @ 2..=4) = key.code {
                *mode = if self.windows {
                    [Plugin::WinProcdump, Plugin::WinMemdump, Plugin::WinPedump]
                } else {
                    [Plugin::Procdump, Plugin::Memdump, Plugin::Elfdump]
                }
                .get(n as usize - 2)
                .copied()
                .unwrap_or(*mode);
                if !matches!(
                    *mode,
                    Plugin::WinPedump | Plugin::WinDlldump | Plugin::WinModdump
                ) {
                    *pe_layout = crate::dump::PeLayout::Raw;
                }
                if matches!(*mode, Plugin::Elfdump | Plugin::WinPedump) {
                    fields[1].clear();
                    fields[2].clear();
                }
                error.clear();
                self.dialog = Some(dialog);
                return;
            }
            if key.code == KeyCode::Enter
                && (*field == 4 || key.modifiers.contains(KeyModifiers::CONTROL))
            {
                let parsed = (|| -> Result<(DumpOptions, Option<u32>)> {
                    let filter_pid =
                        if mode.dump_uses_analysis_pid() && !fields[0].trim().is_empty() {
                            let pid = fields[0].trim().parse::<u32>().context("请输入有效 PID")?;
                            anyhow::ensure!(pid != 0, "请输入非零 PID，或留空沿用分析参数");
                            Some(pid)
                        } else {
                            None
                        };
                    let pid = if mode.dump_uses_analysis_pid()
                        || matches!(
                            *mode,
                            Plugin::WinModdump
                                | Plugin::WinDumpfiles
                                | Plugin::ModuleExtract
                                | Plugin::Fbdev
                                | Plugin::Lsmod
                        ) && fields[0].trim().is_empty()
                    {
                        0
                    } else {
                        fields[0].trim().parse::<u32>().context("请输入有效 PID")?
                    };
                    let address = |text: &str| -> Result<Option<u64>> {
                        if text.trim().is_empty() {
                            Ok(None)
                        } else {
                            Ok(Some(parse_address(text).map_err(anyhow::Error::msg)?))
                        }
                    };
                    let options = DumpOptions {
                        pid,
                        directory: store::expand_home(fields[3].trim()),
                        start: address(&fields[1])?,
                        end: address(&fields[2])?,
                        pe_layout: *pe_layout,
                    };
                    options.validate(*mode)?;
                    Ok((options, filter_pid))
                })();
                match parsed {
                    Ok((options, filter_pid)) => {
                        if let Some(pid) = filter_pid {
                            self.analysis_options.pid = Some(pid);
                            self.analysis_options.pids.clear();
                        }
                        self.dump_options = Some((*mode, options));
                        self.plugin = *mode;
                        if *mode == Plugin::Fbdev {
                            self.analysis_options = crate::analysis::Options {
                                os: self.analysis_options.os,
                                recurse: self.analysis_options.recurse,
                                arch: self.analysis_options.arch,
                                ..Default::default()
                            };
                        }
                        self.page = Page::Analysis;
                        self.menu = if *mode == Plugin::Fbdev || mode.dump_uses_analysis_pid() {
                            self.navigation_plugins()
                                .iter()
                                .position(|p| *p == *mode)
                                .unwrap_or(0)
                        } else {
                            self.menu_items().len() - 1
                        };
                        self.history_revision += 1;
                        self.history = None;
                        self.reset_view();
                        self.start_work(Work::Analyze(*force));
                        return;
                    }
                    Err(e) => *error = e.to_string(),
                }
            } else if matches!(
                key.code,
                KeyCode::Tab | KeyCode::BackTab | KeyCode::Up | KeyCode::Down | KeyCode::Enter
            ) {
                *field = (*field
                    + if matches!(key.code, KeyCode::BackTab | KeyCode::Up) {
                        4
                    } else {
                        1
                    })
                    % 5;
                *cursor = fields.get(*field).map_or(0, String::len);
                *selected = true;
            } else if *field < 4
                && let Some(text) = fields.get_mut(*field)
            {
                edit_input(text, cursor, selected, key);
                error.clear();
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn files_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::Files {
                kind,
                root,
                entries,
                selected,
            } = &mut dialog
            else {
                return;
            };
            match key.code {
                KeyCode::Up => *selected = selected.saturating_sub(1),
                KeyCode::Down => *selected = (*selected + 1).min(entries.len().saturating_sub(1)),
                KeyCode::PageUp => *selected = selected.saturating_sub(10),
                KeyCode::PageDown => {
                    *selected = (*selected + 10).min(entries.len().saturating_sub(1))
                }
                KeyCode::Home => *selected = 0,
                KeyCode::End => *selected = entries.len().saturating_sub(1),
                KeyCode::Tab | KeyCode::BackTab
                    if matches!(kind, InputKind::Image | InputKind::Symbols) =>
                {
                    self.open_files(if *kind == InputKind::Image {
                        InputKind::Symbols
                    } else {
                        InputKind::Image
                    });
                    return;
                }
                KeyCode::Char('w') if matches!(kind, InputKind::Image | InputKind::Symbols) => {
                    self.open_files(*kind);
                    return;
                }
                KeyCode::Left | KeyCode::Backspace => {
                    self.browse(*kind, root.parent().unwrap_or(root).to_path_buf());
                    return;
                }
                KeyCode::Char('p') => {
                    self.open_input(*kind);
                    return;
                }
                KeyCode::Char(' ')
                    if matches!(kind, InputKind::Symbols | InputKind::YaraRulePath)
                        && key.modifiers.contains(KeyModifiers::SHIFT) =>
                {
                    self.accept_path(*kind, root.clone());
                    return;
                }
                KeyCode::Char(' ')
                    if matches!(
                        kind,
                        InputKind::Image | InputKind::Symbols | InputKind::YaraRulePath
                    ) =>
                {
                    if let Some(entry) = entries.get(*selected) {
                        if !entry.directory
                            || matches!(kind, InputKind::Symbols | InputKind::YaraRulePath)
                        {
                            self.accept_path(*kind, entry.path.clone());
                            return;
                        }
                        self.status = "镜像目录用 Enter 打开；Space 选用镜像文件".into();
                    }
                }
                KeyCode::Char(' ')
                    if matches!(
                        kind,
                        InputKind::ImageDirectory
                            | InputKind::SymbolsDirectory
                            | InputKind::ExportDirectory
                    ) =>
                {
                    self.accept_path(*kind, root.clone());
                    return;
                }
                KeyCode::Char('d') if matches!(kind, InputKind::Image | InputKind::Symbols) => {
                    if let Some(entry) = entries.get(*selected) {
                        let path = entry.path.clone();
                        let asset_kind = if *kind == InputKind::Symbols
                            || crate::browser::file_kind(&path) == crate::browser::FileKind::Symbols
                        {
                            Kind::Symbols
                        } else {
                            Kind::Image
                        };
                        self.back_dialog = Some(Box::new(dialog.clone()));
                        self.view_asset_path(path, asset_kind);
                        return;
                    }
                }
                KeyCode::Enter | KeyCode::Right => {
                    if let Some(entry) = entries.get(*selected) {
                        let path = entry.path.clone();
                        if entry.directory {
                            self.browse(*kind, path);
                        } else if matches!(kind, InputKind::Image | InputKind::Symbols) {
                            if !self.enter_workbench() {
                                self.dialog = Some(dialog);
                            }
                        } else {
                            self.accept_path(*kind, path);
                        }
                        return;
                    }
                }
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn settings_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::Settings { selected } = &mut dialog else {
                return;
            };
            match key.code {
                KeyCode::Up => *selected = selected.saturating_sub(1),
                KeyCode::Down => *selected = (*selected + 1).min(self.settings_labels().len() - 1),
                KeyCode::Left | KeyCode::Right if *selected == 5 => {
                    let index = THEMES
                        .iter()
                        .position(|(id, _)| *id == self.settings.theme)
                        .unwrap_or(0);
                    let step = if key.code == KeyCode::Left {
                        THEMES.len() - 1
                    } else {
                        1
                    };
                    if let Some(theme) = THEMES.get((index + step) % THEMES.len()) {
                        self.settings.theme = theme.0.into();
                    }
                    self.persist_settings();
                }
                KeyCode::Enter => {
                    match selected {
                        0 => self.open_files(InputKind::ImageDirectory),
                        1 => self.open_files(InputKind::SymbolsDirectory),
                        2 => self.open_files(InputKind::ExportDirectory),
                        3 => {
                            self.open_input(InputKind::PageSize);
                            return;
                        }
                        5 => {
                            let index = THEMES
                                .iter()
                                .position(|(id, _)| *id == self.settings.theme)
                                .unwrap_or(0);
                            if let Some(theme) = THEMES.get((index + 1) % THEMES.len()) {
                                self.settings.theme = theme.0.into();
                            }
                            self.persist_settings();
                        }
                        6 => {
                            self.open_input(InputKind::SymbolRepository);
                            return;
                        }
                        7 => {
                            self.settings.reuse_recorded_digest =
                                !self.settings.reuse_recorded_digest;
                            self.persist_settings();
                        }
                        9 => {
                            self.settings.github_access = self.settings.github_access.next();
                            self.persist_settings();
                        }
                        8 => {
                            self.settings.enable_cache = !self.settings.enable_cache;
                            self.persist_settings();
                        }
                        _ => {
                            self.settings.remote_symbols = !self.settings.remote_symbols;
                            self.persist_settings();
                        }
                    }
                    if *selected < 3 {
                        return;
                    }
                }
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn commands_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::Commands { query, selected } = &mut dialog else {
                return;
            };
            match key.code {
                KeyCode::Char(c) => {
                    query.push(c);
                    *selected = 0;
                }
                KeyCode::Backspace => {
                    query.pop();
                    *selected = 0;
                }
                KeyCode::Up => *selected = selected.saturating_sub(1),
                KeyCode::Down => {
                    *selected =
                        (*selected + 1).min(self.available_commands(query).len().saturating_sub(1))
                }
                KeyCode::Enter => {
                    if let Some((_, key)) = self.available_commands(query).get(*selected) {
                        self.key(KeyEvent::new(*key, KeyModifiers::NONE));
                    }
                    return;
                }
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn plugins_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::Plugins { query, selected } = &mut dialog else {
                return;
            };
            let count = self.plugin_matches(query).len();
            match key.code {
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    query.push(c);
                    *selected = 0;
                }
                KeyCode::Backspace => {
                    query.pop();
                    *selected = 0;
                }
                KeyCode::Up => *selected = selected.saturating_sub(1),
                KeyCode::Down => *selected = (*selected + 1).min(count.saturating_sub(1)),
                KeyCode::Enter => {
                    if let Some(plugin) = self.plugin_matches(query).get(*selected) {
                        if plugin.is_dump() {
                            self.open_dump(*plugin, false);
                        } else {
                            self.activate_plugin(*plugin);
                        }
                    }
                    return;
                }
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn links_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::Links { matches, selected } = &mut dialog else {
                return;
            };
            match key.code {
                KeyCode::Up => *selected = selected.saturating_sub(1),
                KeyCode::Down => *selected = (*selected + 1).min(matches.len().saturating_sub(1)),
                KeyCode::Char(' ') => {
                    if let Some(candidate) = matches.get(*selected) {
                        self.start_work(Work::Download(candidate.clone()));
                    }
                    return;
                }
                KeyCode::Enter => {
                    if !self.enter_workbench() {
                        self.dialog = Some(dialog);
                    }
                    return;
                }
                KeyCode::Char('d') => {
                    if let Some(m) = matches.get(*selected) {
                        self.back_dialog = Some(Box::new(Dialog::Links {
                            matches: matches.clone(),
                            selected: *selected,
                        }));
                        self.dialog = Some(Dialog::RemoteDetail {
                            candidate: m.clone(),
                            scroll: 0,
                        });
                    }
                    return;
                }
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn asset_detail_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::AssetDetail {
                asset,
                scroll,
                read_only,
            } = &mut dialog
            else {
                return;
            };
            if *read_only && matches!(key.code, KeyCode::Enter | KeyCode::Char(' ')) {
                return;
            }
            let popup = self.hits.borrow().popup;
            let maximum = detail_lines(
                &self.asset_detail_body(asset, *read_only),
                popup.width.saturating_sub(2),
            )
            .len()
            .saturating_sub(popup.height.saturating_sub(2) as usize);
            match key.code {
                KeyCode::Enter => {
                    if !self.enter_workbench() {
                        self.dialog = Some(dialog);
                    }
                    return;
                }
                KeyCode::Char(' ') => {
                    if let Some(back) = self.back_dialog.take()
                        && matches!(*back, Dialog::Symbols { .. })
                    {
                        self.dialog = Some(*back);
                        self.dialog_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
                    } else {
                        let kind = if asset.kind == Kind::Image {
                            InputKind::Image
                        } else {
                            InputKind::Symbols
                        };
                        self.accept_path(kind, asset.path.clone());
                    }
                    return;
                }
                KeyCode::Up => *scroll = scroll.saturating_sub(1),
                KeyCode::Down => *scroll = scroll.saturating_add(1).min(maximum),
                KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
                KeyCode::PageDown => *scroll = scroll.saturating_add(10).min(maximum),
                KeyCode::Home => *scroll = 0,
                KeyCode::End => *scroll = maximum,
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn remote_detail_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::RemoteDetail { candidate, scroll } = &mut dialog else {
                return;
            };
            let popup = self.hits.borrow().popup;
            let maximum = detail_lines(
                &self.remote_detail_text(candidate),
                popup.width.saturating_sub(2),
            )
            .len()
            .saturating_sub(popup.height.saturating_sub(4) as usize);
            match key.code {
                KeyCode::Enter => {
                    if !self.enter_workbench() {
                        self.dialog = Some(dialog);
                    }
                    return;
                }
                KeyCode::Char(' ') if self.image.is_some() => {
                    self.back_dialog = None;
                    self.start_work(Work::Download(candidate.clone()));
                    return;
                }
                KeyCode::Char(' ') => self.status = "请先用 Space 选用镜像；w 可独立下载".into(),
                KeyCode::Char('w') => {
                    self.start_work(Work::CatalogDownload(candidate.clone()));
                }
                KeyCode::Char('L') => {
                    if self.job.is_some() {
                        self.status = "任务执行中，请等待或取消".into();
                    } else if let Some(path) = self
                        .downloads
                        .get(&candidate.url)
                        .filter(|p| p.is_file())
                        .cloned()
                    {
                        self.local_only_matches = false;
                        self.switch_section(AssetSection::Symbols);
                        self.focus_asset(Kind::Symbols, &path);
                        self.back_dialog = None;
                        return;
                    }
                }
                KeyCode::Char('c') => self.cancel(),
                KeyCode::Up => *scroll = scroll.saturating_sub(1),
                KeyCode::Down => *scroll = scroll.saturating_add(1).min(maximum),
                KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
                KeyCode::PageDown => *scroll = scroll.saturating_add(10).min(maximum),
                KeyCode::Home => *scroll = 0,
                KeyCode::End => *scroll = maximum,
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn detail_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        if let Dialog::Detail { text, scroll, .. } = &dialog {
            if key.code == KeyCode::Char('t') {
                self.expand_detail_tab(text.clone(), *scroll);
                return;
            }
            if key.code == KeyCode::Char('c') {
                self.copy_detail(text);
            }
        }
        {
            let Dialog::Detail { text, scroll, .. } = &mut dialog else {
                return;
            };
            // The popup rect describes the last drawn frame. A dialog opened in
            // this same frame has none yet, so fall back to the full area rather
            // than treating the content as fitting on zero rows.
            let popup = self.hits.borrow().popup;
            let popup = if popup.width == 0 || popup.height == 0 {
                self.hits.borrow().workbench
            } else {
                popup
            };
            let width = if popup.width == 0 { 78 } else { popup.width };
            let height = if popup.height == 0 { 12 } else { popup.height };
            let maximum = detail_lines(text, width.saturating_sub(2))
                .len()
                .saturating_sub(height.saturating_sub(2) as usize);
            match key.code {
                KeyCode::Up => *scroll = scroll.saturating_sub(1),
                KeyCode::Down => *scroll = scroll.saturating_add(1).min(maximum),
                KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
                KeyCode::PageDown => *scroll = scroll.saturating_add(10).min(maximum),
                KeyCode::Home => *scroll = 0,
                KeyCode::End => *scroll = maximum,
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn input_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::Input {
                kind,
                text,
                cursor,
                selected,
                ..
            } = &mut dialog
            else {
                return;
            };
            if key.code == KeyCode::Enter {
                let value = text.trim().to_string();
                if value.is_empty() && !matches!(kind, InputKind::Search | InputKind::AssetsSearch)
                {
                    self.status = "路径不能为空".into();
                    self.dialog = Some(dialog);
                    return;
                }
                let path = self.directory(&value);
                match kind {
                    InputKind::Image | InputKind::Symbols => {
                        if self.job.is_some() {
                            self.cancel();
                            self.pending_path = Some((*kind, path));
                            self.status = "正在取消；随后选用新对象并重新准备".into();
                            return;
                        }
                        if !path.exists() {
                            self.status = format!("路径不存在: {}", path.display());
                            self.dialog = Some(dialog);
                            return;
                        }
                        let asset_kind = if *kind == InputKind::Image {
                            Kind::Image
                        } else {
                            Kind::Symbols
                        };
                        let path = match self.registry.import(&path, asset_kind, &self.cache) {
                            Ok(path) => path,
                            Err(e) => {
                                self.status = format!("导入失败: {e:#}");
                                self.dialog = Some(dialog);
                                return;
                            }
                        };
                        if *kind == InputKind::Image {
                            self.invalidate_source();
                            self.analysis_options.os = crate::analysis::Os::Auto;
                        } else {
                            self.invalidate_symbols();
                        }
                        if *kind == InputKind::Image {
                            self.symbols = PathBuf::new();
                            self.choice = None;
                            self.image = Some(path.clone());
                        } else {
                            self.symbols = path.clone();
                        }
                        self.refresh_assets();
                        self.focus_asset(asset_kind, &path);
                        self.status = if self.page == Page::Analysis {
                            "路径已加载；选择分析并按 Enter"
                        } else {
                            "路径已加载并选用；x 进入分析"
                        }
                        .into();
                        self.pending_work = None;
                        self.pending_execution = None;
                        self.page = Page::Assets;
                        self.symbol_source = AssetSection::Symbols;
                        if self.image.is_some() {
                            self.prepare_selected_image();
                            self.enter_when_ready = true;
                        }
                    }
                    InputKind::PageSize => {
                        match value
                            .parse::<usize>()
                            .ok()
                            .filter(|n| *n <= 10000)
                            .or_else(|| {
                                (value.eq_ignore_ascii_case("auto") || value == "自动").then_some(0)
                            }) {
                            Some(n) => {
                                self.settings.page_size = n;
                                self.row = 0;
                                self.persist_settings();
                            }
                            None => {
                                self.status = "请输入 auto、0 或 1–10000 的行数".into();
                                self.dialog = Some(dialog);
                            }
                        }
                    }
                    InputKind::ImageDirectory
                    | InputKind::SymbolsDirectory
                    | InputKind::ExportDirectory => {
                        if let Err(e) = std::fs::create_dir_all(&path) {
                            self.status = format!("创建目录失败: {e}");
                            self.dialog = Some(dialog);
                            return;
                        }
                        let value = path.canonicalize().unwrap_or(path).display().to_string();
                        match kind {
                            InputKind::ImageDirectory => self.settings.image_dir = value,
                            InputKind::SymbolsDirectory => self.settings.symbols = value,
                            _ => {
                                self.settings.export_dir = value.clone();
                                self.settings.history_dir = value;
                            }
                        }
                        self.persist_settings();
                        self.refresh_assets();
                    }
                    InputKind::SymbolRepository => match symbols::Repository::parse(&value) {
                        Ok(_) => {
                            self.settings.symbol_repository = value;
                            self.persist_settings();
                        }
                        Err(e) => {
                            self.status = format!("仓库无效: {e:#}");
                        }
                    },
                    InputKind::Search => {
                        self.query = value;
                        self.row = 0;
                    }
                    InputKind::AssetsSearch => {
                        self.asset_queries[self.section.slot()] = value.clone();
                        if self.section == AssetSection::Remote
                            && self.remote_catalog
                            && self.job.is_none()
                        {
                            self.remote_catalog = true;
                            self.start_work(Work::Catalog(value.clone(), false));
                        }
                        self.asset_rows[self.section.slot()] = 0;
                    }
                    InputKind::DiagnosticExport => {
                        if self.job.is_none()
                            && let Some(report) = self.kernel_report.clone()
                        {
                            self.start_work(Work::ExportDiagnostic(path, report));
                        }
                        self.dialog = Some(Dialog::KernelDiagnostics { scroll: 0 });
                    }
                    InputKind::Export => self.export_result(path),
                    InputKind::History => self.start_work(Work::History(path)),
                    InputKind::YaraRulePath => self.accept_path(InputKind::YaraRulePath, path),
                    InputKind::InspectAddress => {
                        let raw = value.trim();
                        if !raw.is_empty() {
                            let prev_tab = match self.back_dialog.as_deref() {
                                Some(Dialog::MemoryInspector { tab, .. }) => *tab,
                                _ => workbench::InspectorTab::Hex,
                            };
                            let mut q = self.inspector_query.clone().unwrap_or_default();
                            if let Some(rest) = raw.strip_prefix("physical:") {
                                match parse_address(rest) {
                                    Ok(addr) => {
                                        self.push_inspector_history(prev_tab);
                                        q.space = crate::inspector::SpaceKind::Physical;
                                        q.pid = None;
                                        q.address = Some(addr);
                                        q.symbol_name = None;
                                        self.back_dialog = None;
                                        self.launch_inspector_query(q, prev_tab);
                                    }
                                    Err(err) => self.status = err,
                                }
                            } else if let Ok(addr) = parse_address(raw) {
                                self.push_inspector_history(prev_tab);
                                q.address = Some(addr);
                                q.symbol_name = None;
                                self.back_dialog = None;
                                self.launch_inspector_query(q, prev_tab);
                            } else {
                                self.push_inspector_history(prev_tab);
                                q.space = crate::inspector::SpaceKind::Kernel;
                                q.pid = None;
                                q.address = None;
                                q.symbol_name = Some(raw.to_owned());
                                self.back_dialog = None;
                                self.launch_inspector_query(q, prev_tab);
                            }
                        } else if let Some(back) = self.back_dialog.take() {
                            self.dialog = Some(*back);
                        }
                    }
                    InputKind::InspectStruct => {
                        let raw = value.trim();
                        let mut q = self.inspector_query.clone().unwrap_or_default();
                        q.struct_name = (!raw.is_empty()).then(|| raw.to_owned());
                        self.back_dialog = None;
                        if q.address.is_some() || q.symbol_name.is_some() {
                            self.launch_inspector_query(q, workbench::InspectorTab::Struct);
                        } else {
                            self.inspector_query = Some(q);
                            self.status = "已设置结构体类型；请先按 g 输入地址或符号".into();
                        }
                    }
                }
                return;
            }
            edit_input(text, cursor, selected, key);
            if *kind == InputKind::Search {
                self.query = text.clone();
                self.row = 0;
            } else if *kind == InputKind::AssetsSearch {
                self.asset_queries[self.section.slot()] = text.clone();
                self.asset_rows[self.section.slot()] = 0;
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn sort_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::Sort { column } = &mut dialog else {
                return;
            };
            let count = self.result().map(|r| r.columns.len()).unwrap_or(0);
            match key.code {
                KeyCode::Up => *column = column.saturating_sub(1),
                KeyCode::Down => *column = (*column + 1).min(count.saturating_sub(1)),
                KeyCode::Enter => {
                    self.descending = self.sort == Some(*column) && !self.descending;
                    self.sort = Some(*column);
                    self.selected_column = Some(*column);
                    self.row = 0;
                    return;
                }
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
    pub(super) fn choosing_analysis_symbols(&self) -> bool {
        matches!(self.dialog, Some(Dialog::Symbols { .. }))
            && matches!(self.symbol_retry, Some(SymbolRetry::Analysis(_)))
    }
    pub(super) fn symbols_key(&mut self, mut dialog: Dialog, key: KeyEvent) {
        {
            let Dialog::Symbols { labels, selected } = &mut dialog else {
                return;
            };
            match key.code {
                KeyCode::Up => *selected = selected.saturating_sub(1),
                KeyCode::Down => *selected = (*selected + 1).min(labels.len().saturating_sub(1)),
                KeyCode::Char(' ') if !labels.is_empty() => {
                    let retry = self.symbol_retry.take();
                    // An analysis retry replaces its result when it completes. Keep open
                    // result pages and their views available while choosing its symbols.
                    if self.choice.as_ref() != labels.get(*selected)
                        && !matches!(retry, Some(SymbolRetry::Analysis(_)))
                    {
                        self.clear_plugin_tabs();
                        self.results.retain(|key, _| key == Plugin::Banners.name());
                        self.clear_yara_result_state();
                        self.result_requests.clear();
                        self.views.clear();
                        self.history_revision += 1;
                        self.history = None;
                        self.reset_view();
                    }
                    self.object_version += 1;
                    self.choice = labels.get(*selected).cloned();
                    if let Some(request) = retry {
                        match request {
                            SymbolRetry::Analysis(snapshot) => self.retry_analysis(*snapshot),
                            SymbolRetry::Work(work) => match *work {
                                Work::Inspect(query, tab) => {
                                    self.launch_inspector_query(query, tab)
                                }
                                work => self.start_work(work),
                            },
                        }
                    } else if let Some((path, _)) = self
                        .preparation_candidates
                        .iter()
                        .find(|(_, label)| Some(label) == labels.get(*selected))
                    {
                        self.symbols = path.clone();
                        self.preparation = Preparation::Ready;
                        self.status = "可开始分析，运行时验证页表".into();
                    } else {
                        self.start();
                    }
                    return;
                }
                KeyCode::Enter => {
                    if !self.enter_workbench() {
                        self.dialog = Some(dialog);
                    }
                    return;
                }
                KeyCode::Char('d') if !labels.is_empty() => {
                    let path = self
                        .preparation_candidates
                        .iter()
                        .find(|(_, label)| Some(label) == labels.get(*selected))
                        .map(|(path, _)| path.clone())
                        .unwrap_or_else(|| self.symbols.clone());
                    self.back_dialog = Some(Box::new(dialog.clone()));
                    self.inspect_symbol_path(path);
                    return;
                }
                _ => {}
            }
        }
        self.dialog = Some(dialog);
    }
}
