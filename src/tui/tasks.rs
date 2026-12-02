use super::*;

impl App {
    pub(super) fn local_work(&self) -> Work {
        let paths = self
            .assets
            .iter()
            .filter(|a| {
                a.kind == Kind::Symbols
                    && a.available
                    && !a.directory
                    && !self.hidden_cache_copies.contains(&a.path)
            })
            .map(|a| a.path.clone())
            .collect();
        Work::MatchLocal(paths, self.local_stamp())
    }
    pub(super) fn prepare_selected_image(&mut self) {
        self.refresh_assets();
        self.preparation = Preparation::Matching;
        if self.job.is_some() {
            return;
        }
        if self.local_match_stamp.as_ref() == Some(&self.local_stamp()) {
            self.apply_local_preparation();
            self.local_only_matches = true;
            self.status = "复用内核识别与本地符号匹配；x 进入分析".into();
        } else {
            let next = self.local_work();
            self.start_work(Work::Verify);
            self.pending_work = Some(next);
        }
    }
    pub(super) fn start(&mut self) {
        self.request_analysis(false);
    }
    pub(super) fn request_analysis(&mut self, force: bool) {
        if (self.plugin.is_yara_scan()
            && self
                .analysis_options
                .pattern
                .as_ref()
                .is_none_or(|p| p.trim().is_empty())
            && self.analysis_options.yara_file.is_none()
            && self
                .analysis_options
                .yara_rules
                .as_ref()
                .is_none_or(|r| r.trim().is_empty())
            && self.analysis_options.yara_library.is_none())
            || (self.plugin.is_regex_scan() && self.analysis_options.pattern.is_none())
        {
            self.windows_parameters();
            return;
        }
        if self.plugin == Plugin::WinPrintkey && self.analysis_options.hive.is_none() {
            self.windows_parameters();
            self.status = "printkey 必须填写 hive 地址".into();
            return;
        }
        if self.image.is_some() && self.job.is_none() {
            if self.assets_may_be_stale() {
                self.refresh_assets();
            }
            if self
                .prepared_stamp
                .as_ref()
                .is_some_and(|stamp| *stamp != self.local_stamp())
            {
                self.invalidate_source();
                self.page = Page::Assets;
                self.prepare_selected_image();
                self.status = "对象文件发生变化，正在重新识别并匹配符号".into();
                return;
            }
        }
        if self.plugin.is_dump()
            || (self.plugin == Plugin::Fbdev
                && self
                    .dump_options
                    .as_ref()
                    .is_some_and(|(p, _)| *p == Plugin::Fbdev))
        {
            self.open_dump(self.plugin, force);
        } else {
            if self.plugin.dump_uses_analysis_pid() {
                self.dump_options = None;
            }
            self.start_work(Work::Analyze(force));
        }
    }
    pub(super) fn export_result(&mut self, path: PathBuf) {
        if let Some(result) = self.result_shared().cloned() {
            let yara_note = if self.history.is_none() && self.active_detail().is_none() {
                match self.yara_freshness.get(&self.displayed_request_key()) {
                    Some(YaraFreshness::Checking) => {
                        Some("注意：导出时规则仍在确认中，可能包含旧规则结果")
                    }
                    Some(YaraFreshness::Stale) => Some("注意：导出的是旧规则结果"),
                    Some(YaraFreshness::Unconfirmed(_)) => Some("注意：导出时无法确认规则是否变化"),
                    Some(YaraFreshness::Fresh) | None => None,
                }
            } else {
                None
            };
            self.start_work(Work::Export {
                path,
                result,
                query: self.query.clone(),
                sort: self.sort,
                descending: self.descending,
                yara_note,
            });
        }
    }

    pub(super) fn start_work(&mut self, work: Work) {
        self.start_work_with(work, None, false);
    }

    pub(super) fn start_snapshot(&mut self, request: ExecutionSnapshot) {
        self.start_work_with(Work::Analyze(request.force), Some(request), true);
    }

    pub(super) fn retry_analysis(&mut self, request: ExecutionSnapshot) {
        if self.job.is_some()
            || self.page != Page::Analysis
            || self.plugin != request.plugin
            || self.history.is_some()
            || self.active_detail().is_some()
        {
            self.start_snapshot(request);
            return;
        }

        self.start_work_with(Work::Analyze(request.force), Some(request), false);
    }

    fn start_work_with(
        &mut self,
        work: Work,
        snapshot: Option<ExecutionSnapshot>,
        background: bool,
    ) {
        let from_snapshot = snapshot.is_some();
        let (plugin, analysis_options, dump_options) = match snapshot {
            Some(request) => (request.plugin, request.options, request.dump),
            None => (
                self.plugin,
                self.analysis_options.clone(),
                self.dump_options.clone(),
            ),
        };
        if !from_snapshot
            && let Work::Analyze(force) = work
            && plugin.is_dump()
            && dump_options.as_ref().is_none_or(|(p, _)| *p != plugin)
        {
            self.request_analysis(force);
            return;
        }
        if self.job.is_some() {
            let execution = matches!(work, Work::Analyze(_)).then(|| ExecutionSnapshot {
                force: matches!(work, Work::Analyze(true)),
                plugin,
                options: analysis_options,
                dump: dump_options,
            });
            self.cancel();
            self.pending_execution = execution;
            self.pending_work = Some(work);
            self.status = "正在取消；随后执行最后一次请求".into();
            return;
        }
        let image = self.image.clone().or_else(|| {
            matches!(
                work,
                Work::SavedCatalog(_)
                    | Work::Inventory
                    | Work::RemoveCache(_)
                    | Work::Record(_)
                    | Work::History(_)
                    | Work::Export { .. }
                    | Work::ExportDiagnostic(..)
                    | Work::Clear(_)
                    | Work::PreviewImage(_)
                    | Work::InspectSymbols(_)
                    | Work::RefreshLookup
                    | Work::Catalog(_, _)
                    | Work::CatalogDownload(_)
                    | Work::CheckYaraRules(..)
            )
            .then(PathBuf::new)
        });
        let Some(image) = image else {
            self.pending_work = Some(work);
            self.open_files(InputKind::Image);
            return;
        };
        let leaving_history = !background
            && self.history.is_some()
            && matches!(
                work,
                Work::Analyze(_)
                    | Work::Download(_)
                    | Work::FindKernelPackages(_)
                    | Work::PrepareKernel(_)
                    | Work::GenerateSymbols(_)
                    | Work::GenerateFromImage
            );
        if leaving_history {
            self.save_view();
        }
        if matches!(work, Work::Analyze(_)) {
            if background {
                self.register_plugin_tab(plugin);
            } else {
                self.ensure_plugin_tab(plugin);
            }
        }
        self.task_id += 1;
        self.active_request = matches!(work, Work::Analyze(_)).then(|| Execution {
            plugin,
            key: Self::request_key_for(plugin, &analysis_options, &dump_options),
            parameters: Self::parameter_summary_for(&analysis_options),
            snapshot: ExecutionSnapshot {
                force: matches!(work, Work::Analyze(true)),
                plugin,
                options: analysis_options.clone(),
                dump: dump_options.clone(),
            },
        });
        let (sender, rx) = mpsc::channel();
        let tx = EventSender {
            sender,
            id: self.task_id,
            version: self.object_version,
        };
        let progress = tx.clone();
        let job = Job::new(move |s| {
            let _ = progress.send(WorkerEvent::Progress(s));
        });
        let worker_job = job.clone();
        let symbols = if self.symbols.as_os_str().is_empty() {
            self.directory(&self.settings.symbols)
        } else {
            self.symbols.clone()
        };
        let cache = self.cache.clone();
        let choice = self.choice.clone();
        let dump = dump_options
            .as_ref()
            .filter(|(p, _)| *p == plugin)
            .map(|(_, o)| o.clone());
        let context = self.engine_context();
        let windows = self.windows;
        let network = self.settings.remote_symbols && !matches!(work, Work::Analyze(_));
        let saved_download = self
            .downloads
            .get(match &work {
                Work::CatalogDownload(candidate) => candidate.url.as_str(),
                _ => "",
            })
            .filter(|p| p.is_file())
            .cloned();
        let local_library = crate::prepare::symbol_library(&self.root, &self.settings.symbols);
        let session = self.session.clone();
        let origin_job = worker_job.clone();
        if !console::generation_work(&work) {
            self.console.running = None;
        }
        if !background
            && matches!(
                work,
                Work::Analyze(_)
                    | Work::Download(_)
                    | Work::FindKernelPackages(_)
                    | Work::PrepareKernel(_)
                    | Work::GenerateSymbols(_)
                    | Work::GenerateFromImage
            )
        {
            self.history_revision += 1;
            self.history = None;
            self.history_source = None;
            if leaving_history {
                self.restore_request_view();
            }
        }
        let prior_error = self.last_error.clone();
        self.last_error = None;
        self.diagnosis_running = matches!(work, Work::KernelDiagnostic);
        self.job = Some(job);
        self.receiver = Some(rx);
        self.download_url = match &work {
            Work::Download(candidate) | Work::CatalogDownload(candidate) => {
                Some(candidate.url.clone())
            }
            _ => None,
        };
        self.preparation_lookup = matches!(work, Work::FetchMatched);
        self.status = "任务启动中".into();
        self.started = Some(Instant::now());
        self.progress = None;
        self.worker = Some(thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut session = session
                    .lock()
                    .map_err(|_| anyhow::anyhow!("分析会话锁损坏"))?;
                match work {
                    Work::KernelDiagnostic => crate::kernel_diagnostics::run(
                        &mut session,
                        crate::kernel_diagnostics::Request {
                            image: &context.expand(&image),
                            symbols: &context.expand(&symbols),
                            cache: &cache,
                            choice: choice.as_deref(),
                            os: analysis_options.os,
                            previous_error: prior_error,
                        },
                        &worker_job,
                    )
                    .map(WorkerEvent::KernelDiagnosed),
                    Work::Dossier(pid) => {
                        let req = crate::dossier::DossierRequest {
                            image: &context.expand(&image),
                            symbols: &context.expand(&symbols),
                            choice: choice.as_deref(),
                            cache: &cache,
                            use_cache: context.settings.enable_cache,
                            network: context.settings.remote_symbols,
                            options: &analysis_options,
                        };
                        match crate::dossier::correlate_pid(&mut session, &req, pid, &worker_job)? {
                            crate::dossier::DossierOutcome::Ready(report) => {
                                Ok(WorkerEvent::Dossier(report))
                            }
                            crate::dossier::DossierOutcome::Choose(labels) => {
                                Ok(WorkerEvent::ChooseWorkSymbols(labels, Work::Dossier(pid)))
                            }
                        }
                    }
                    Work::Triage(playbook) => {
                        let req = crate::dossier::DossierRequest {
                            image: &context.expand(&image),
                            symbols: &context.expand(&symbols),
                            choice: choice.as_deref(),
                            cache: &cache,
                            use_cache: context.settings.enable_cache,
                            network: context.settings.remote_symbols,
                            options: &analysis_options,
                        };
                        match crate::dossier::run_triage(&mut session, &req, playbook, &worker_job)?
                        {
                            crate::dossier::TriageOutcome::Ready(report) => {
                                Ok(WorkerEvent::Triage(report))
                            }
                            crate::dossier::TriageOutcome::Choose(labels) => Ok(
                                WorkerEvent::ChooseWorkSymbols(labels, Work::Triage(playbook)),
                            ),
                        }
                    }
                    Work::Inspect(query, tab) => {
                        let req = crate::inspector::InspectRequest {
                            image: &context.expand(&image),
                            symbols: &context.expand(&symbols),
                            choice: choice.as_deref(),
                            cache: &cache,
                            network: context.settings.remote_symbols,
                            options: &analysis_options,
                            space: query.space,
                            pid: query.pid,
                            address: query.address,
                            symbol_name: query.symbol_name.as_deref(),
                            length: query.length,
                            struct_name: query.struct_name.as_deref(),
                            disasm: true,
                        };
                        match crate::inspector::inspect(&mut session, &req, &worker_job)? {
                            crate::inspector::InspectOutcome::Ready(report) => {
                                Ok(WorkerEvent::Inspected(report))
                            }
                            crate::inspector::InspectOutcome::Choose(labels) => Ok(
                                WorkerEvent::ChooseWorkSymbols(labels, Work::Inspect(query, tab)),
                            ),
                        }
                    }
                    Work::ExportDiagnostic(path, report) => {
                        store::validate_export_destination(&path, &worker_job)?;
                        report.export(&path, &worker_job)?;
                        Ok(WorkerEvent::DiagnosticExported(path))
                    }
                    Work::SavedCatalog(query) => {
                        let repo = symbols::Repository::configured(&cache)?;
                        if !repo.index_file(&cache).is_file() {
                            return Ok(WorkerEvent::SavedCatalog(None));
                        }
                        symbols::catalog(&cache, &query, 500, false, &worker_job)
                            .map(|page| WorkerEvent::SavedCatalog(Some(page)))
                    }

                    Work::Inventory => context.inventory(&worker_job).map(WorkerEvent::Inventory),
                    Work::CheckYaraRules(target, rules_version) => {
                        let checked = crate::engine_service::yara_library_check(
                            &cache,
                            target.as_deref(),
                            &worker_job,
                        )?;
                        let sets = crate::engine_service::yara_library_list(&cache)
                            .map_err(|err| format!("{err:#}"));
                        Ok(WorkerEvent::YaraRulesChecked {
                            rules_version,
                            checked,
                            sets,
                        })
                    }
                    Work::RemoveCache(paths) => {
                        session.clear();
                        cache::remove(&cache, &paths, &worker_job).map(WorkerEvent::Cleared)
                    }
                    Work::Record(key) => store::open_record(&cache, &key, &worker_job)
                        .map(|r| WorkerEvent::Opened(PathBuf::from(key), r)),
                    Work::History(path) => {
                        store::exported(&path).map(|r| WorkerEvent::Opened(path, r))
                    }
                    Work::Export {
                        path,
                        result,
                        query,
                        sort,
                        descending,
                        yara_note,
                    } => {
                        use crate::result_view::Index;

                        let rows = Index::filtered_rows(
                            &result,
                            &Index::fold(&query),
                            sort,
                            descending,
                            None,
                            &|| worker_job.cancel.load(Ordering::Relaxed),
                        )
                        .ok_or_else(|| anyhow::anyhow!("任务已取消 / cancelled"))?;
                        let metadata = result.metadata();
                        let count = rows.len();
                        let selected = rows.into_iter().filter_map(|i| result.rows.get(i));
                        store::export_rows(&path, &metadata, selected, &worker_job)?;
                        let error =
                            store::record_export(&cache, &path, &metadata, count, &worker_job)
                                .err()
                                .map(|e| format!("{e:#}"));
                        Ok(WorkerEvent::Exported(path, count, error, yara_note))
                    }

                    Work::Verify => context
                        .verify(&mut session, &image, &worker_job)
                        .map(WorkerEvent::Verified),
                    Work::Catalog(query, refresh) => {
                        if refresh {
                            anyhow::ensure!(network, "离线模式不能刷新索引；按 o 开启在线");
                            symbols::refresh_index(&cache, &worker_job)?;
                        }
                        let page = symbols::catalog(&cache, &query, 500, network, &worker_job)?;
                        let _ = tx.send(WorkerEvent::Progress(format!(
                            "远程索引 {} 个 banner · {} 项 · {} bytes · {} 个匹配，显示前 500",
                            page.index.banners, page.index.entries, page.index.bytes, page.total
                        )));
                        Ok(WorkerEvent::CatalogPage(page))
                    }
                    Work::CatalogDownload(candidate) => {
                        if let Some(path) = saved_download {
                            symbols::validate_remote(
                                &symbols::Repository::configured(&cache)?,
                                &candidate,
                            )?;
                            let valid = symbols::inspect(&path, &worker_job).is_ok_and(|isfs| {
                                isfs.len() == 1
                                    && isfs.first().is_some_and(|isf| {
                                        String::from_utf8_lossy(&isf.banner)
                                            .trim_end_matches(['\0', '\n'])
                                            == candidate.banner
                                    })
                            });
                            worker_job.check()?;
                            if valid {
                                return Ok(WorkerEvent::CatalogDownloaded(path));
                            }
                        }
                        let isf =
                            symbols::download_catalog(&candidate, &cache, network, &worker_job)?;
                        let target =
                            save_remote_symbol(&candidate, &isf, &local_library, &worker_job)?;
                        Ok(WorkerEvent::CatalogDownloaded(target))
                    }
                    Work::Identify => context
                        .identify(&mut session, &image, &worker_job)
                        .map(WorkerEvent::Identified),
                    Work::PreviewImage(path) => {
                        let image = session.identify_image(&path, &cache, &worker_job)?;
                        image.windows_candidates(&worker_job)?;
                        Ok(WorkerEvent::ImagePreviewed(path))
                    }
                    Work::InspectSymbols(path) => workspace::inspect_symbols(&path, &worker_job)
                        .map(|text| WorkerEvent::SymbolDetails(path, text)),
                    Work::RefreshLookup => {
                        if windows && !image.as_os_str().is_empty() {
                            let prepared = session.identify_image(&image, &cache, &worker_job)?;
                            return symbols::remote_matches(
                                &prepared,
                                &cache,
                                network,
                                &worker_job,
                            )
                            .map(WorkerEvent::Links);
                        }
                        if network {
                            symbols::refresh_index(&cache, &worker_job)?;
                        } else {
                            anyhow::ensure!(
                                cache.join("symbols/banners_plain.json").is_file(),
                                "离线模式且没有索引缓存；按 o 开启在线模式后按 r"
                            );
                        }
                        if image.as_os_str().is_empty() {
                            return Ok(WorkerEvent::IndexRefreshed);
                        }
                        let image = session.identify_image(&image, &cache, &worker_job)?;
                        symbols::remote_matches(&image, &cache, network, &worker_job)
                            .map(WorkerEvent::Links)
                    }
                    Work::FindKernelPackages(refresh) => {
                        let image = session.prepare_image(&image, &cache, &worker_job)?;
                        let service = crate::prepare::Generation {
                            image: &image,
                            library: &local_library,
                            cache: &cache,
                            network,
                            tool: None,
                            job: &worker_job,
                        };
                        match service.discover(refresh)? {
                            crate::prepare::Discovery::Ready(path) => {
                                Ok(WorkerEvent::Downloaded(path))
                            }
                            crate::prepare::Discovery::Candidates(packages) => {
                                Ok(WorkerEvent::KernelPackages(packages))
                            }
                        }
                    }
                    Work::PrepareKernel(package) => {
                        let image = session.prepare_image(&image, &cache, &worker_job)?;
                        crate::prepare::Generation {
                            image: &image,
                            library: &local_library,
                            cache: &cache,
                            network,
                            tool: None,
                            job: &worker_job,
                        }
                        .run(crate::prepare::GenerationInput::Package(package))
                        .map(WorkerEvent::Downloaded)
                    }
                    Work::GenerateSymbols([elf, config, tool]) => {
                        let image = session.prepare_image(&image, &cache, &worker_job)?;
                        crate::prepare::Generation {
                            image: &image,
                            library: &local_library,
                            cache: &cache,
                            network,
                            tool: None,
                            job: &worker_job,
                        }
                        .run(crate::prepare::GenerationInput::Local { elf, config, tool })
                        .map(WorkerEvent::Downloaded)
                    }
                    Work::GenerateFromImage => {
                        let image = session.prepare_image(&image, &cache, &worker_job)?;
                        crate::prepare::Generation {
                            image: &image,
                            library: &local_library,
                            cache: &cache,
                            network,
                            tool: None,
                            job: &worker_job,
                        }
                        .run(crate::prepare::GenerationInput::Image)
                        .map(WorkerEvent::Downloaded)
                    }
                    Work::Clear(scopes) => {
                        session.clear();
                        cache::clear_with_job(&cache, &scopes, &worker_job)
                            .map(WorkerEvent::Cleared)
                    }
                    Work::Analyze(force) => context
                        .analyze_with_yara_manifest(
                            &mut session,
                            &image,
                            &symbols,
                            choice.as_deref(),
                            plugin,
                            force,
                            dump.as_ref(),
                            &analysis_options,
                            &worker_job,
                        )
                        .map(|(outcome, manifest)| {
                            WorkerEvent::DoneWithYaraManifest(outcome, manifest)
                        }),
                    Work::MatchLocal(paths, stamp) => {
                        let (report, banner) =
                            context.match_local(&mut session, &image, &paths, &worker_job)?;
                        Ok(WorkerEvent::LocalMatched(report, stamp, banner))
                    }
                    Work::FetchMatched => {
                        let image = session.identify_image(&image, &cache, &worker_job)?;
                        symbols::remote_matches(&image, &cache, network, &worker_job)
                            .map(WorkerEvent::Links)
                    }
                    Work::Download(candidate) => {
                        let image = session.identify_image(&image, &cache, &worker_job)?;
                        let isf =
                            symbols::download(&candidate, &image, &cache, network, &worker_job)?;
                        save_remote_symbol(&candidate, &isf, &local_library, &worker_job)
                            .map(WorkerEvent::Downloaded)
                    }
                }
            }));
            let event = match outcome {
                Ok(Ok(event)) => event,
                Ok(Err(error)) => WorkerEvent::Failed(format!("{error:#}")),
                Err(_) => WorkerEvent::Failed("分析线程 panic；任务已终止".into()),
            };
            if matches!(event, WorkerEvent::DoneWithYaraManifest(..)) {
                let _ = tx.send(WorkerEvent::Progress(format!(
                    "结果来源: {} · {}",
                    if origin_job.served_from_cache() {
                        "缓存"
                    } else {
                        "本次分析"
                    },
                    if origin_job.prepared_image() {
                        "包含镜像校验"
                    } else {
                        "复用已校验镜像"
                    }
                )));
            }
            let _ = tx.send(event);
        }));
    }
    pub(super) fn cancel(&mut self) {
        self.enter_when_ready = false;
        self.pending_work = None;
        self.pending_path = None;
        self.pending_execution = None;
        self.preparation_lookup = false;
        self.pending_os = None;
        if let Some(job) = &self.job {
            job.cancel.store(true, Ordering::Relaxed);
            self.status = "正在取消…".into();
        }
    }
    pub(super) fn drain(&mut self) -> bool {
        let events: Vec<_> = self
            .receiver
            .as_ref()
            .map(|r| r.try_iter().collect())
            .unwrap_or_default();
        let mut changed = self.drain_cache_query() | self.drain_rules_events() | self.drain_view()
            || !events.is_empty();
        for event in events {
            let event = match event {
                WorkerEvent::Tagged(id, version, event) => {
                    if id != self.task_id || version != self.object_version {
                        if id == self.task_id && !matches!(*event, WorkerEvent::Progress(_)) {
                            self.finish_worker();
                        }
                        continue;
                    }
                    *event
                }
                event => event,
            };
            let cancelled = self
                .job
                .as_ref()
                .is_some_and(|j| j.cancel.load(Ordering::Relaxed));
            if cancelled && !matches!(event, WorkerEvent::Progress(_)) {
                self.finish_worker();
                self.preparation_lookup = false;
                if self.preparation == Preparation::Matching {
                    self.preparation = Preparation::Cancelled;
                }
                self.status = "已取消；可重试".into();
                self.console_cancelled();
                continue;
            }
            let progress_event = matches!(&event, WorkerEvent::Progress(_));
            let mut log_message: Option<String> = None;
            match event {
                WorkerEvent::Tagged(..) => continue,
                WorkerEvent::Inventory(inventory) => {
                    self.finish_worker();
                    self.apply_inventory(inventory);
                    self.status =
                        "缓存已刷新 · Space 勾选 · x 清理 · Delete 删除 · Enter 打开／折叠".into();
                }
                WorkerEvent::YaraRulesChecked {
                    rules_version,
                    checked,
                    sets,
                } => {
                    self.finish_worker();
                    self.apply_yara_rules_checked(rules_version, checked, sets);
                }
                WorkerEvent::Opened(path, result) => {
                    self.finish_worker();
                    self.open_history_tab(path, result);
                }
                WorkerEvent::Exported(path, rows, error, yara_note) => {
                    self.finish_worker();
                    self.status = format!(
                        "已导出 {rows} 条: {}{}{}",
                        path.display(),
                        yara_note.map(|n| format!(" · {n}")).unwrap_or_default(),
                        error
                            .map(|e| format!(" · 记录失败: {e}"))
                            .unwrap_or_default()
                    );
                }
                WorkerEvent::Verified(verified) => {
                    self.finish_worker();
                    self.status = format!(
                        "SHA256 {} · {:.2}s · {}",
                        verified.digest,
                        verified.seconds,
                        if verified.computed {
                            "本次校验"
                        } else {
                            "复用校验"
                        }
                    );
                    self.verified = Some(verified);
                    self.refresh_assets();
                }
                WorkerEvent::LocalMatched(report, stamp, banner) => {
                    self.finish_worker();
                    self.apply_identification(&banner);
                    let identification = self.identification_status(&banner);
                    self.results.insert(Plugin::Banners.name().into(), banner);
                    self.local_matches = report.matched;
                    self.local_match_errors = report.diagnostics;
                    self.local_match_stamp = Some(stamp);
                    self.local_only_matches = true;
                    self.asset_rows[1] = 0;
                    self.status = format!(
                        "{} · 本地符号匹配：{} 个文件 · {} 条诊断；Space 选用，Enter 进入控制台，d 详情，t 远程，z 全部",
                        identification,
                        self.local_matches.len(),
                        self.local_match_errors.len()
                    );
                    if !self.local_match_errors.is_empty() {
                        self.last_error = Some(self.local_match_errors.join("\n"));
                    }
                    self.apply_local_preparation();
                }
                WorkerEvent::SavedCatalog(page) => {
                    self.finish_worker();
                    if let Some(page) = page {
                        self.remote_total = page.total;
                        self.remote = page.matches;
                        self.status = format!(
                            "本地已保存索引 {} 条 · 显示 {} 项（r 重新获取）",
                            page.index.entries,
                            self.remote.len()
                        );
                    } else {
                        self.status = "尚未获取远程索引；g 获取".into();
                    }
                }
                WorkerEvent::CatalogPage(page) => {
                    self.finish_worker();
                    self.status = format!(
                        "远程索引：显示 {} / {} 项 · {} 个 banner · {} bytes · / 输入关键词",
                        page.matches.len(),
                        page.total,
                        page.index.banners,
                        page.index.bytes
                    );
                    self.remote_loaded = true;
                    self.remote_total = page.total;
                    self.remote = page.matches;
                    self.remote_catalog = true;
                    self.asset_rows[2] = 0;
                }
                WorkerEvent::CatalogDownloaded(path) => {
                    self.finish_worker();
                    if let Some(url) = self.download_url.take() {
                        self.downloads.insert(url, path.clone());
                    }
                    if let Err(e) = self.registry.register(&path, Kind::Symbols, &self.cache) {
                        self.last_error = Some(format!("下载成功但清单保存失败: {e:#}"));
                    }
                    self.refresh_assets();
                    self.status = format!("已保存到 {}；在本地库定位后可选用", path.display());
                }
                WorkerEvent::IndexRefreshed => {
                    self.finish_worker();
                    self.status = "远程索引已刷新；选择镜像后按 M 精确匹配".into();
                }
                WorkerEvent::Identified(result) => {
                    self.finish_worker();
                    self.apply_identification(&result);
                    self.status = format!(
                        "{} · {} 个候选；尚未验证页表",
                        self.identification_status(&result),
                        result.rows.len()
                    );
                    self.results.insert(Plugin::Banners.name().into(), result);
                }
                WorkerEvent::ImagePreviewed(path) => {
                    self.finish_worker();
                    let (identity, digest) = crate::image::recorded_summary(&path, &self.cache);
                    if let Some(identity) = identity {
                        self.asset_identities.insert(path.clone(), identity);
                    }
                    if let Some(digest) = digest {
                        self.asset_digests.insert(path, digest);
                    }
                    self.status = "镜像预览已读取；再次点击镜像选用".into();
                }
                WorkerEvent::SymbolDetails(path, text) => {
                    self.finish_worker();
                    self.asset_details.insert(path, text);
                    self.status = "符号详情已读取；选用后通过镜像验证匹配".into();
                }
                WorkerEvent::Cleared(report) => {
                    if self.page == Page::Cache {
                        self.pending_work = Some(Work::Inventory);
                    }
                    self.finish_worker();
                    self.clear_plugin_tabs();
                    self.results.clear();
                    self.clear_yara_result_state();
                    self.views.clear();
                    self.refresh_assets();
                    self.status = format!(
                        "已清理 {} 个文件 · 释放 {:.1} MiB · {} 项失败",
                        report.removed,
                        report.bytes as f64 / 1048576.0,
                        report.failures.len()
                    );
                    if !report.failures.is_empty() {
                        self.last_error = Some(report.failures.join("\n"));
                    }
                }
                WorkerEvent::Links(matches) => {
                    self.finish_worker();
                    self.status = format!(
                        "{} 个完整 banner 匹配 · Enter 进入控制台 · d 详情 · w 下载到 symbols",
                        matches.len()
                    );
                    self.remote_matches = Some(matches.clone());
                    self.remote_catalog = false;
                    self.asset_rows[2] = 0;
                    self.asset_states.borrow_mut()[2] = ListState::default();
                    if self.preparation_lookup {
                        self.preparation_lookup = false;
                        if matches.len() == 1 {
                            if let Some(only) = matches.first() {
                                self.start_work(Work::Download(only.clone()));
                            }
                        } else if matches.len() > 1 {
                            self.dialog = Some(Dialog::Links {
                                matches,
                                selected: 0,
                            });
                        } else {
                            if self.preparation != Preparation::Ready {
                                self.preparation = Preparation::MissingSymbols;
                            }
                            self.status = if self.windows {
                                "未找到精确 PDB 身份；b 重新识别，y 导入本地符号".into()
                            } else if self.supports_automatic_symbols() {
                                format!(
                                    "GitHub 没有该完整 banner 的精确符号；K 打开符号表生成控制台 · {}",
                                    self.settings.symbol_repository
                                )
                            } else {
                                format!(
                                    "仓库没有该完整 banner 的精确符号；K 手动生成，y 导入 · {}",
                                    self.settings.symbol_repository
                                )
                            };
                        }
                    } else if matches.is_empty() {
                        self.status =
                            "仓库没有完整 banner 匹配；K 生成并保存符号表，t 切换本地".into();
                    }
                }
                WorkerEvent::KernelPackages(packages) => {
                    self.finish_worker();
                    self.status =
                        "已找到官方调试包；查看来源后按 Enter 下载生成并保存到本地库".into();
                    self.dialog = Some(Dialog::KernelPackages {
                        packages,
                        selected: 0,
                    });
                }
                WorkerEvent::Downloaded(path) => {
                    self.finish_worker();
                    // A console run stays on its result card instead of jumping to analysis.
                    let console = self.console_saved(&path);
                    self.enter_when_ready |= self.page == Page::Assets && !console;
                    if let Some(url) = self.download_url.take() {
                        self.downloads.insert(url, path.clone());
                    }
                    self.symbols = path.clone();
                    self.choice = None;
                    let banner = self.results.get(Plugin::Banners.name()).cloned();
                    self.clear_plugin_tabs();
                    self.results.clear();
                    self.clear_yara_result_state();
                    if let Some(banner) = banner {
                        self.results.insert(Plugin::Banners.name().into(), banner);
                    }
                    self.views.clear();
                    self.history_revision += 1;
                    self.history = None;
                    self.reset_view();
                    if let Err(e) = self.registry.import(&path, Kind::Symbols, &self.cache) {
                        self.last_error = Some(format!("下载成功但清单保存失败: {e:#}"));
                    }
                    self.refresh_assets();
                    self.focus_asset(Kind::Symbols, &path);
                    self.status = format!("符号已选用: {}；x 进入分析", path.display());
                    self.preparation = Preparation::Ready;
                    self.prepared_stamp = Some(self.local_stamp());
                    self.status = format!("符号已保存并选用: {}；x 进入分析", path.display());
                }
                WorkerEvent::Progress(s) => {
                    self.progress = s
                        .split_whitespace()
                        .find_map(|v| v.strip_suffix('%').and_then(|v| v.parse::<u16>().ok()))
                        .map(|p| p.min(100));
                    self.console_progress(&s);
                    self.logs.push_back(s.clone());
                    if self.logs.len() > 200 {
                        self.logs.pop_front();
                    }
                    self.status = s;
                }
                WorkerEvent::KernelDiagnosed(report) => {
                    self.finish_worker();
                    self.status = format!("内核诊断完成 · {} · J 查看／e 导出", report.summary());
                    self.kernel_report = Some(Arc::new(report));
                }
                WorkerEvent::Dossier(report) => {
                    self.finish_worker();
                    let title = format!("档案 PID {}", report.pid);
                    let text = report.render_text();
                    self.open_titled_detail_tab(title, text);
                    self.status = format!(
                        "PID {} 全景档案已生成 · 风险 {} ({}) · {} 条线索 (降噪 {}) · ↑↓ 滚动 · c 复制",
                        report.pid,
                        report.risk_score,
                        report.max_priority.as_str(),
                        report.signals.len(),
                        report.noise_suppressed
                    );
                }
                WorkerEvent::Triage(report) => {
                    self.finish_worker();
                    let title = format!("应急初筛 · {}", report.playbook);
                    let text = report.render_text();
                    self.open_titled_detail_tab(title, text);
                    self.status = format!(
                        "应急初筛完成 · {} 进程实体 (高关注 {}) · {} 模块实体 · 降噪 {} · {} 内核线索",
                        report.entities.len(),
                        report.summary.high_priority_entities,
                        report.module_entities.len(),
                        report.summary.noise_suppressed,
                        report.kernel_signals.len()
                    );
                }
                WorkerEvent::Inspected(report) => {
                    self.finish_worker();
                    if let Some(q) = &mut self.inspector_query {
                        q.address = Some(report.address);
                        q.symbol_name = None;
                    }
                    self.status = format!(
                        "内存检查 {:#x} ({}) · 1 Hex / 2 结构体 / 3 反汇编 · Enter 跟随指针",
                        report.address, report.space
                    );
                    self.inspector_report = Some(Arc::new(*report));
                }
                WorkerEvent::DiagnosticExported(path) => {
                    self.finish_worker();
                    self.status = format!("诊断报告已导出: {}", path.display());
                }
                WorkerEvent::Failed(s) => {
                    self.console_failed(&s);
                    self.pending_work = None;
                    self.pending_execution = None;
                    self.last_error = Some(s.clone());
                    self.preparation_lookup = false;
                    if self.preparation == Preparation::Matching {
                        self.preparation = Preparation::MissingSymbols;
                    }
                    self.status = failure_status(&s);
                    self.finish_worker();
                }
                WorkerEvent::ChooseWorkSymbols(labels, work) => {
                    self.finish_worker();
                    self.symbol_retry = Some(SymbolRetry::Work(Box::new(work)));
                    self.status = "多个匹配 ISF，必须选择".into();
                    self.dialog = Some(Dialog::Symbols {
                        labels,
                        selected: 0,
                    });
                }
                #[cfg(test)]
                WorkerEvent::Done(outcome) => {
                    self.handle_analysis_done(outcome, None, &mut log_message);
                }
                WorkerEvent::DoneWithYaraManifest(outcome, manifest) => {
                    self.handle_analysis_done(outcome, manifest, &mut log_message);
                }
            }
            if !progress_event {
                self.logs
                    .push_back(log_message.unwrap_or_else(|| self.status.clone()));
                if self.logs.len() > 200 {
                    self.logs.pop_front();
                }
            }
        }
        if self.job.is_none()
            && let Some(os) = self.pending_os.take()
        {
            self.select_os(os);
        }
        if self.job.is_none() {
            if let Some((kind, path)) = self.pending_path.take() {
                self.accept_path(kind, path);
            } else if let Some(work) = self.pending_work.take() {
                if let Some(request) = self.pending_execution.take() {
                    self.start_snapshot(request);
                } else {
                    self.start_work(work);
                }
            }
        }
        changed |= self.resolve_enter_intent();
        changed
    }
    fn handle_analysis_done(
        &mut self,
        outcome: Outcome,
        yara_manifest: Option<crate::yara_library::SourceManifest>,
        log_message: &mut Option<String>,
    ) {
        let cached = self.job.as_ref().is_some_and(Job::served_from_cache);
        if matches!(&outcome, Outcome::Ready(_))
            && let Some(job) = &self.job
        {
            let plugin = self
                .active_request
                .as_ref()
                .map_or(self.plugin, |r| r.plugin);
            let origin = format!(
                "{} · {}{}",
                if job.served_from_cache() {
                    "读取缓存"
                } else {
                    "重新分析"
                },
                status::format_duration(self.started.map_or(0.0, |s| s.elapsed().as_secs_f64())),
                if job.prepared_image() {
                    "（含镜像校验）"
                } else {
                    ""
                }
            );
            if let Some(request) = &self.active_request {
                self.result_origins
                    .insert(request.key.clone(), origin.clone());
            }
            self.result_origins.insert(plugin.name().into(), origin);
        }
        self.finish_worker();
        match outcome {
            Outcome::Choose(labels) => {
                self.symbol_retry = self
                    .active_request
                    .take()
                    .map(|r| SymbolRetry::Analysis(Box::new(r.snapshot)));
                self.status = "多个匹配 ISF，必须选择".into();
                self.dialog = Some(Dialog::Symbols {
                    labels,
                    selected: 0,
                });
            }
            Outcome::Ready(mut result) => {
                // A digest-keyed engine cache can return the label of an
                // identical candidate from a previous run (e.g. an alias).
                if cached
                    && !result.symbol.is_empty()
                    && let Some(choice) = &self.choice
                {
                    result.symbol.clone_from(choice);
                }
                self.last_error = None;
                let execution = self.active_request.take();
                let request_key = execution.as_ref().map(|r| r.key.clone());
                let origin = request_key
                    .as_deref()
                    .and_then(|key| self.result_origins.get(key))
                    .or_else(|| self.result_origins.get(&result.plugin))
                    .map(String::as_str)
                    .unwrap_or("本次会话已加载");
                let label = format!(
                    "{} · {} 条 · {} · {}{}",
                    result.plugin,
                    result.rows.len(),
                    origin,
                    if result.complete { "完整" } else { "部分" },
                    if result.diagnostics.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " · {} 条诊断：{}（v 查看）",
                            result.diagnostics.len(),
                            status::diagnostic_summary(&result.diagnostics)
                        )
                    }
                );
                // One allocation shared by the request key and the
                // plugin key: no row copy on the UI thread.
                let result = Arc::new(result);
                self.results
                    .insert(result.plugin.clone(), Arc::clone(&result));
                let mut should_check_yara = false;
                let active = if let Some(request) = execution {
                    if request.plugin.is_yara_scan()
                        && let Some(selection) = &request.snapshot.options.yara_library
                        && let Some(manifest) = yara_manifest
                    {
                        self.yara_result_snapshots.insert(
                            request.key.clone(),
                            YaraResultSnapshot {
                                selection: selection.clone(),
                                manifest,
                            },
                        );
                        self.yara_freshness
                            .insert(request.key.clone(), YaraFreshness::Fresh);
                        should_check_yara = true;
                    }
                    self.result_requests
                        .insert(request.plugin.name().into(), request.parameters);
                    self.results
                        .insert(request.key.clone(), Arc::clone(&result));
                    self.bind_plugin_request(request.plugin, request.key)
                } else {
                    let active = self.history.is_none() && self.active_detail().is_none();
                    if active {
                        self.row = self.row.min(self.visible().len().saturating_sub(1));
                    }
                    active
                };
                if should_check_yara {
                    // Verify asynchronously against current disk state so edits made
                    // during the scan are detected without false positives from baseline writes.
                    self.schedule_yara_freshness_check_force();
                }
                if active && self.page == Page::Analysis {
                    self.status = label;
                    self.focus = Focus::Content;
                } else {
                    if self.page == Page::Analysis {
                        self.refresh_active_tab_status();
                    } else if self.last_error.as_deref() != Some(&self.status) {
                        self.status = match self.page {
                            Page::Cache => {
                                "Tab 切换范围/条目 · Enter 打开 · Delete 删除 · x 清理已勾选 · r 刷新"
                                    .into()
                            }
                            Page::Rules => {
                                "a 导入规则 · Space 启停 · t 校验 · T 全部校验 · Delete 移除 · r 刷新"
                                    .into()
                            }
                            Page::Assets => {
                                "Space 选用 · Enter 选用并进入分析 · ? 命令面板".into()
                            }
                            Page::Analysis => self.status.clone(),
                        };
                    }
                    *log_message = Some(format!("后台完成 · {label}"));
                }
            }
        }
    }
    /// Join a cancelled worker for at most `limit`, then detach it. Used on
    /// exit, after the terminal has been restored.
    pub(super) fn release_worker(&mut self, limit: Duration) {
        self.rules_page.cancel_freshness_check();
        let started = Instant::now();
        let mut announced = false;
        while let Some(worker) = self.worker.as_ref()
            && !worker.is_finished()
        {
            if started.elapsed() >= limit {
                eprintln!("后台任务未在 {} 秒内结束，已放弃等待", limit.as_secs());
                self.worker = None;
                break;
            }
            if !announced {
                eprintln!("正在等待后台任务取消…");
                announced = true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        self.finish_worker();
        self.cache_page.detach_query();
        self.rules_page
            .release_workers(limit.saturating_sub(started.elapsed()));
    }
    pub(super) fn finish_worker(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.receiver = None;
        self.job = None;
        self.diagnosis_running = false;
        self.inspector_running = false;
        self.started = None;
        self.progress = None;
    }
}

use crate::engine_service::save_remote_symbol;

fn failure_status(error: &str) -> String {
    let action = if error.contains("HTTP 404") || error.contains("官方符号包未包含精确 ISF")
    {
        "需导入精确符号"
    } else {
        "可重试"
    };
    let message = error.split_whitespace().collect::<Vec<_>>().join(" ");
    if message.contains("需导入精确符号") || message.contains("需手动选择本地 ISF") {
        format!("失败：{message}")
    } else {
        format!("失败：{message} · {action}")
    }
}

#[cfg(test)]
mod failure_tests {
    use super::*;
    #[test]
    fn missing_symbols_do_not_offer_network_retry() {
        assert!(!failure_status("符号下载 HTTP 404：test\n").contains("可重试"));
        assert!(failure_status("官方符号包未包含精确 ISF：test").contains("需导入精确符号"));
        assert!(failure_status("符号下载 HTTP 503：test").contains("可重试"));
        assert!(!failure_status("curl error\nline2").contains('\n'));
    }
}
