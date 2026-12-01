//! YARA 规则库管理页：非阻塞读写登记、带进度可取消校验、后台源清单比对与错误详情。
use super::*;
use crate::bytes::Cells;
use std::path::Path;
use std::sync::atomic::AtomicBool;

pub(super) struct RulesMutationOutcome {
    pub(super) status: String,
    pub(super) sets: Result<Vec<crate::yara_library::RuleSet>, String>,
    pub(super) mutated: bool,
    pub(super) select_name: Option<String>,
}

type RulesQueryEvent = (u64, u64, Result<Vec<crate::yara_library::RuleSet>, String>);
type RulesMutationEvent = (u64, u64, Result<RulesMutationOutcome, String>);
type FreshnessBatchEvent = (
    u64,
    String,
    Result<crate::yara_library::SourceManifest, String>,
);

pub(super) struct RulesPage {
    pub(super) sets: Vec<crate::yara_library::RuleSet>,
    pub(super) loaded: bool,
    pub(super) row: usize,
    pub(super) detail_focus: bool,
    pub(super) detail_scroll: usize,
    pub(super) confirm_remove: Option<String>,
    pub(super) error: Option<String>,
    pub(super) revision: u64,
    pub(super) version: u64,
    pub(super) freshness_version: u64,
    #[cfg(test)]
    pub(super) freshness_dispatch_count: usize,
    state: RefCell<ListState>,
    query_id: u64,
    query_version: u64,
    query_rx: Option<mpsc::Receiver<RulesQueryEvent>>,
    query_worker: Option<thread::JoinHandle<()>>,
    mutation_id: u64,
    mutation_rx: Option<mpsc::Receiver<RulesMutationEvent>>,
    mutation_worker: Option<thread::JoinHandle<()>>,
    freshness_in_flight: Option<(String, crate::yara_library::YaraLibrarySelection)>,
    freshness_cancel: Option<Arc<AtomicBool>>,
    freshness_rx: Option<mpsc::Receiver<FreshnessBatchEvent>>,
    freshness_worker: Option<thread::JoinHandle<()>>,
}

impl Default for RulesPage {
    fn default() -> Self {
        Self {
            sets: Vec::new(),
            loaded: false,
            row: 0,
            detail_focus: false,
            detail_scroll: 0,
            confirm_remove: None,
            error: None,
            revision: 0,
            version: 0,
            freshness_version: 0,
            #[cfg(test)]
            freshness_dispatch_count: 0,
            state: RefCell::new(ListState::default()),
            query_id: 0,
            query_version: 0,
            query_rx: None,
            query_worker: None,
            mutation_id: 0,
            mutation_rx: None,
            mutation_worker: None,
            freshness_in_flight: None,
            freshness_cancel: None,
            freshness_rx: None,
            freshness_worker: None,
        }
    }
}

impl RulesPage {
    pub(super) fn cancel_freshness_check(&mut self) {
        if let Some(cancel) = self.freshness_cancel.as_ref() {
            cancel.store(true, Ordering::Relaxed);
        }
    }

    pub(super) fn release_workers(&mut self, limit: Duration) {
        self.cancel_freshness_check();
        let started = Instant::now();
        while let Some(worker) = self.freshness_worker.as_ref()
            && !worker.is_finished()
        {
            if started.elapsed() >= limit {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        self.detach_workers();
    }

    pub(super) fn detach_workers(&mut self) {
        self.query_rx = None;
        if let Some(worker) = self.query_worker.take()
            && worker.is_finished()
        {
            let _ = worker.join();
        }
        self.mutation_rx = None;
        if let Some(worker) = self.mutation_worker.take()
            && worker.is_finished()
        {
            let _ = worker.join();
        }
        if let Some(cancel) = self.freshness_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.freshness_in_flight = None;
        self.freshness_rx = None;
        if let Some(worker) = self.freshness_worker.take()
            && worker.is_finished()
        {
            let _ = worker.join();
        }
    }

    pub(super) fn busy_mutating(&self) -> bool {
        self.mutation_rx.is_some()
    }

    #[cfg(test)]
    pub(super) fn has_background_work(&self) -> bool {
        self.query_rx.is_some() || self.mutation_rx.is_some() || self.freshness_rx.is_some()
    }
}

impl Drop for RulesPage {
    fn drop(&mut self) {
        self.detach_workers();
    }
}

pub(super) fn validate_rule_set_name(name: &str) -> Result<(), &'static str> {
    if !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Ok(())
    } else {
        Err("YARA 规则集名称须由英文字母、数字、下划线或连字符组成")
    }
}

pub(super) fn format_unix_timestamp(secs: u64) -> String {
    if secs == 0 {
        return "-".into();
    }
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    // Howard Hinnant's civil-from-days algorithm (UTC, deterministic, no external deps).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

fn check_status(set: &crate::yara_library::RuleSet) -> (&'static str, Color) {
    match &set.last_check {
        None => ("未校验", color_muted()),
        Some(check) if check.error.is_some() => ("失败", color_danger()),
        Some(check) if !check.warnings.is_empty() => ("有警告", color_warn()),
        Some(_) => ("通过", color_success()),
    }
}

fn is_yara_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara"))
}

fn escape_multiline(text: &str) -> String {
    text.split('\n')
        .map(escaped_cow)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Completes a filesystem path prefix for the rule import input field (invoked only on Ctrl+L).
pub(super) fn complete_path_prefix(root: &Path, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return store::expand_home("~").is_dir().then(|| "~/".into());
    }
    let expanded = if trimmed.is_empty() {
        root.to_path_buf()
    } else {
        let p = store::expand_home(trimmed);
        if p.is_absolute() { p } else { root.join(p) }
    };
    let (dir, prefix, base_display) = if trimmed.is_empty()
        || trimmed.ends_with(std::path::MAIN_SEPARATOR)
        || trimmed.ends_with('/')
    {
        (expanded, String::new(), trimmed.to_string())
    } else {
        let parent = expanded.parent()?.to_path_buf();
        let file_name = expanded.file_name()?.to_string_lossy().to_string();
        let prefix_display = match trimmed.rfind(['/', '\\']) {
            Some(pos) => trimmed.get(..=pos).unwrap_or("").to_string(),
            None => String::new(),
        };
        (parent, file_name, prefix_display)
    };
    let entries = std::fs::read_dir(&dir).ok()?;
    let mut matches: Vec<(String, bool)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with(&prefix) {
                return None;
            }
            let is_dir = entry.file_type().ok().is_some_and(|ft| ft.is_dir());
            if !is_dir && !is_yara_file(&entry.path()) {
                return None;
            }
            Some((name, is_dir))
        })
        .collect();
    matches.sort_by(|a, b| a.0.cmp(&b.0));
    let first = matches.first()?;
    if matches.len() == 1 {
        let suffix = if first.1 { "/" } else { "" };
        return Some(format!("{base_display}{}{suffix}", first.0));
    }
    let mut common = first.0.clone();
    for (candidate, _) in matches.iter().skip(1) {
        let shared = common
            .chars()
            .zip(candidate.chars())
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a)
            .collect::<String>();
        common = shared;
    }
    if common.len() > prefix.len() {
        Some(format!("{base_display}{common}"))
    } else {
        None
    }
}

impl App {
    pub(super) fn clear_yara_result_state(&mut self) {
        self.yara_result_snapshots.clear();
        self.yara_freshness.clear();
        self.rules_page.freshness_version = self.rules_page.freshness_version.wrapping_add(1);
        if let Some(cancel) = self.rules_page.freshness_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.rules_page.freshness_in_flight = None;
        self.rules_page.freshness_rx = None;
    }

    pub(super) fn clear_yara_result_state_for_plugin(&mut self, plugin: Plugin) {
        let name = plugin.name();
        let prefix = format!("{name}:");
        self.yara_result_snapshots
            .retain(|key, _| key != name && !key.starts_with(&prefix));
        self.yara_freshness
            .retain(|key, _| key != name && !key.starts_with(&prefix));
        if self
            .rules_page
            .freshness_in_flight
            .as_ref()
            .is_some_and(|(key, _)| key == name || key.starts_with(&prefix))
        {
            if let Some(cancel) = self.rules_page.freshness_cancel.take() {
                cancel.store(true, Ordering::Relaxed);
            }
            self.rules_page.freshness_in_flight = None;
            self.rules_page.freshness_rx = None;
        }
    }

    fn current_yara_check_target(
        &self,
    ) -> Option<(String, crate::yara_library::YaraLibrarySelection)> {
        if self.history.is_some() || self.active_detail().is_some() {
            return None;
        }
        let key = self.displayed_request_key();
        self.yara_result_snapshots
            .get(&key)
            .map(|snap| (key, snap.selection.clone()))
    }

    pub(super) fn schedule_current_yara_freshness_check(&mut self) {
        self.schedule_yara_freshness_check_inner(false);
    }

    pub(super) fn schedule_yara_freshness_check_force(&mut self) {
        self.schedule_yara_freshness_check_inner(true);
    }

    fn schedule_yara_freshness_check_inner(&mut self, force_restart: bool) {
        let Some((key, selection)) = self.current_yara_check_target() else {
            return;
        };
        if !force_restart
            && self.rules_page.freshness_rx.is_some()
            && self.rules_page.freshness_in_flight.as_ref().is_some_and(
                |(active_key, active_sel)| *active_key == key && *active_sel == selection,
            )
        {
            return;
        }
        if let Some(cancel) = self.rules_page.freshness_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.rules_page.freshness_rx = None;
        if let Some(worker) = self.rules_page.freshness_worker.take()
            && worker.is_finished()
        {
            let _ = worker.join();
        }
        self.rules_page.freshness_version = self.rules_page.freshness_version.wrapping_add(1);
        #[cfg(test)]
        {
            self.rules_page.freshness_dispatch_count += 1;
        }
        let version = self.rules_page.freshness_version;
        self.rules_page.freshness_in_flight = Some((key.clone(), selection.clone()));
        let cache = self.cache.clone();
        let job = Job::default();
        let cancel = job.cancel.clone();
        let (sender, receiver) = mpsc::channel();
        self.rules_page.freshness_cancel = Some(cancel);
        self.rules_page.freshness_rx = Some(receiver);
        self.rules_page.freshness_worker = Some(thread::spawn(move || {
            if job.cancel.load(Ordering::Relaxed) {
                return;
            }
            let result = crate::engine_service::yara_library_manifest(&cache, &selection, &job)
                .map_err(|err| format!("{err:#}"));
            if !job.cancel.load(Ordering::Relaxed) {
                let _ = sender.send((version, key, result));
            }
        }));
    }

    pub(super) fn refresh_rules_page(&mut self) {
        if self.rules_page.query_rx.is_some()
            && self.rules_page.query_version == self.rules_page.version
        {
            return;
        }
        self.rules_page.query_rx = None;
        if let Some(worker) = self.rules_page.query_worker.take()
            && worker.is_finished()
        {
            let _ = worker.join();
        }
        self.rules_page.query_id = self.rules_page.query_id.wrapping_add(1);
        let id = self.rules_page.query_id;
        let version = self.rules_page.version;
        self.rules_page.query_version = version;
        let cache = self.cache.clone();
        let (sender, receiver) = mpsc::channel();
        self.rules_page.query_rx = Some(receiver);
        self.rules_page.query_worker = Some(thread::spawn(move || {
            let result = crate::engine_service::yara_library_list(&cache)
                .map_err(|error| format!("{error:#}"));
            let _ = sender.send((id, version, result));
        }));
    }

    fn spawn_rules_mutation(
        &mut self,
        pending_status: &str,
        work: impl FnOnce(PathBuf) -> Result<RulesMutationOutcome, String> + Send + 'static,
    ) {
        if self.rules_page.busy_mutating() {
            self.status = "规则库操作进行中，请稍候".into();
            return;
        }
        // Only increment `rules_page.version` once a mutation actually changes the registry.
        self.rules_page.mutation_id = self.rules_page.mutation_id.wrapping_add(1);
        let id = self.rules_page.mutation_id;
        let version = self.rules_page.version;
        let cache = self.cache.clone();
        let (sender, receiver) = mpsc::channel();
        self.rules_page.mutation_rx = Some(receiver);
        self.rules_page.mutation_worker = Some(thread::spawn(move || {
            let outcome = work(cache);
            let _ = sender.send((id, version, outcome));
        }));
        if self.job.is_none() {
            self.status = pending_status.into();
        }
    }

    pub(super) fn drain_rules_events(&mut self) -> bool {
        let mut changed = false;
        if let Some(receiver) = &self.rules_page.query_rx {
            match receiver.try_recv() {
                Ok((id, version, result)) => {
                    self.rules_page.query_rx = None;
                    if let Some(worker) = self.rules_page.query_worker.take() {
                        let _ = worker.join();
                    }
                    if id == self.rules_page.query_id && version == self.rules_page.version {
                        changed = true;
                        match result {
                            Ok(sets) => {
                                self.apply_rule_sets(sets, None, false);
                                if self.job.is_none() && self.page == Page::Rules {
                                    self.status = if self.rules_page.sets.is_empty() {
                                        "规则库为空 · a 导入规则 · r 刷新".into()
                                    } else {
                                        format!(
                                            "规则库已刷新 · {} 个规则集 · Space 启停 · t 校验 · T 全部校验",
                                            self.rules_page.sets.len()
                                        )
                                    };
                                }
                            }
                            Err(error) => {
                                // Keep existing displayed rule sets intact on error.
                                self.rules_page.error = Some(error.clone());
                                self.last_error = Some(error.clone());
                                if let Some(Dialog::WindowsParameters { yara_library, .. }) =
                                    self.dialog.as_mut()
                                {
                                    yara_library.load_error = Some(error.clone());
                                    yara_library.loaded = true;
                                }
                                self.clamp_windows_parameters_field();
                                if self.job.is_none() {
                                    self.status = format!("读取规则库失败: {error}");
                                }
                            }
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.rules_page.query_rx = None;
                    if let Some(worker) = self.rules_page.query_worker.take() {
                        let _ = worker.join();
                    }
                    changed = true;
                    let error = "规则库查询线程已结束".to_string();
                    self.rules_page.error = Some(error.clone());
                    if let Some(Dialog::WindowsParameters { yara_library, .. }) =
                        self.dialog.as_mut()
                    {
                        yara_library.load_error = Some(error.clone());
                        yara_library.loaded = true;
                    }
                    self.clamp_windows_parameters_field();
                    if self.job.is_none() {
                        self.status = error;
                    }
                }
            }
        }
        if let Some(receiver) = &self.rules_page.mutation_rx {
            match receiver.try_recv() {
                Ok((id, start_version, result)) => {
                    self.rules_page.mutation_rx = None;
                    if let Some(worker) = self.rules_page.mutation_worker.take() {
                        let _ = worker.join();
                    }
                    if id == self.rules_page.mutation_id {
                        changed = true;
                        let concurrent_update = start_version != self.rules_page.version;
                        match result {
                            Ok(outcome) => {
                                if outcome.mutated {
                                    self.rules_page.revision =
                                        self.rules_page.revision.wrapping_add(1);
                                    self.rules_page.version =
                                        self.rules_page.version.wrapping_add(1);
                                }
                                match outcome.sets {
                                    Ok(sets) => {
                                        self.apply_rule_sets(
                                            sets,
                                            outcome.select_name.as_deref(),
                                            outcome.mutated,
                                        );
                                        if self.job.is_none() {
                                            self.status = outcome.status;
                                        }
                                    }
                                    Err(err) => {
                                        self.rules_page.error = Some(err.clone());
                                        self.last_error = Some(err.clone());
                                        if self.job.is_none() {
                                            self.status = format!(
                                                "{}，但刷新列表失败: {err}",
                                                outcome.status
                                            );
                                        }
                                    }
                                }
                                if concurrent_update && outcome.mutated {
                                    self.refresh_rules_page();
                                }
                                if outcome.mutated {
                                    self.schedule_yara_freshness_check_force();
                                }
                            }
                            Err(error) => {
                                // Keep existing displayed rule sets intact and do not bump version.
                                self.rules_page.error = Some(error.clone());
                                self.last_error = Some(error.clone());
                                if self.job.is_none() {
                                    self.status = format!("规则库操作失败: {error}");
                                }
                            }
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.rules_page.mutation_rx = None;
                    if let Some(worker) = self.rules_page.mutation_worker.take() {
                        let _ = worker.join();
                    }
                    changed = true;
                    let error = "规则库操作线程已结束".to_string();
                    self.rules_page.error = Some(error.clone());
                    if self.job.is_none() {
                        self.status = error;
                    }
                }
            }
        }
        if let Some(receiver) = &self.rules_page.freshness_rx {
            match receiver.try_recv() {
                Ok((version, key, outcome)) => {
                    self.rules_page.freshness_rx = None;
                    self.rules_page.freshness_cancel = None;
                    self.rules_page.freshness_in_flight = None;
                    if let Some(worker) = self.rules_page.freshness_worker.take() {
                        let _ = worker.join();
                    }
                    // Marker-only update: never start/cancel tasks or touch status/focus/tabs/page.
                    if version == self.rules_page.freshness_version
                        && let Some(snapshot) = self.yara_result_snapshots.get(&key)
                    {
                        changed = true;
                        let next = match outcome {
                            Ok(current) if current == snapshot.manifest => YaraFreshness::Fresh,
                            Ok(_) => YaraFreshness::Stale,
                            Err(err) => {
                                self.logs.push_back(format!("YARA 规则变化核对失败: {err}"));
                                if self.logs.len() > 200 {
                                    self.logs.pop_front();
                                }
                                YaraFreshness::Unconfirmed(err)
                            }
                        };
                        self.yara_freshness.insert(key, next);
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.rules_page.freshness_rx = None;
                    self.rules_page.freshness_cancel = None;
                    let in_flight = self.rules_page.freshness_in_flight.take();
                    if let Some(worker) = self.rules_page.freshness_worker.take() {
                        let _ = worker.join();
                    }
                    if let Some((key, _)) = in_flight
                        && self.yara_result_snapshots.contains_key(&key)
                    {
                        changed = true;
                        self.logs
                            .push_back("YARA 规则变化核对失败: 规则变化检查已中断".into());
                        if self.logs.len() > 200 {
                            self.logs.pop_front();
                        }
                        self.yara_freshness
                            .insert(key, YaraFreshness::Unconfirmed("规则变化检查已中断".into()));
                    }
                }
            }
        }
        changed
    }

    fn clamp_windows_parameters_field(&mut self) {
        let reset = if let Some(Dialog::WindowsParameters {
            advanced,
            field,
            yara_library,
            ..
        }) = self.dialog.as_ref()
        {
            let visible = self.parameter_fields_for_dialog(*advanced, yara_library);
            !visible.contains(field)
        } else {
            false
        };
        if reset
            && let Some(Dialog::WindowsParameters {
                field,
                cursor,
                selected,
                ..
            }) = self.dialog.as_mut()
        {
            *field = YARA_LIB_MODE_FIELD;
            *cursor = 0;
            *selected = true;
        }
    }

    pub(super) fn apply_rule_sets(
        &mut self,
        sets: Vec<crate::yara_library::RuleSet>,
        select_name: Option<&str>,
        mutated: bool,
    ) {
        let previous_name = select_name.map(str::to_owned).or_else(|| {
            self.rules_page
                .sets
                .get(self.rules_page.row)
                .map(|s| s.name.clone())
        });
        if mutated || self.rules_page.sets != sets {
            self.rules_page.revision = self.rules_page.revision.wrapping_add(1);
        }
        self.rules_page.sets = sets;
        self.rules_page.loaded = true;
        self.rules_page.error = None;
        self.rules_page.confirm_remove = None;
        if let Some(name) = previous_name
            && let Some(pos) = self.rules_page.sets.iter().position(|s| s.name == name)
        {
            self.rules_page.row = pos;
        } else {
            self.rules_page.row = self
                .rules_page
                .row
                .min(self.rules_page.sets.len().saturating_sub(1));
        }
        // Keep an open YARA parameter form synchronized with the latest rule list.
        if let Some(Dialog::WindowsParameters { yara_library, .. }) = self.dialog.as_mut() {
            yara_library.available = self.rules_page.sets.clone();
            yara_library.load_error = None;
            yara_library.loaded = true;
        }
        self.clamp_windows_parameters_field();
    }

    pub(super) fn apply_yara_rules_checked(
        &mut self,
        rules_version: u64,
        checked: Vec<crate::yara_library::RuleSet>,
        full_list: Result<Vec<crate::yara_library::RuleSet>, String>,
    ) {
        if rules_version != self.rules_page.version {
            // A newer mutation superseded this check; refresh from disk so UI matches disk.
            self.refresh_rules_page();
            if self.job.is_none() {
                self.status = "规则校验期间规则库已变更，正在刷新最新列表…".into();
            }
            return;
        }
        self.rules_page.revision = self.rules_page.revision.wrapping_add(1);
        self.rules_page.version = self.rules_page.version.wrapping_add(1);
        match full_list {
            Ok(sets) => self.apply_rule_sets(sets, None, true),
            Err(err) => {
                // Merge checked items into the currently displayed list without clearing it.
                for item in &checked {
                    if let Some(existing) = self
                        .rules_page
                        .sets
                        .iter_mut()
                        .find(|s| s.name == item.name)
                    {
                        *existing = item.clone();
                    } else {
                        self.rules_page.sets.push(item.clone());
                    }
                }
                self.rules_page.sets.sort_by(|a, b| a.name.cmp(&b.name));
                self.rules_page.error = Some(err);
            }
        }
        self.schedule_yara_freshness_check_force();
        if checked.len() == 1
            && let Some(only) = checked.first()
        {
            self.status = match &only.last_check {
                Some(report) if report.error.is_some() => {
                    format!("规则集 {} 校验失败 · 查看右侧详情", only.name)
                }
                Some(report) if !report.warnings.is_empty() => format!(
                    "规则集 {} 校验通过（{} 条规则，{} 条警告）",
                    only.name,
                    report.rule_count.unwrap_or(0),
                    report.warnings.len()
                ),
                Some(report) => format!(
                    "规则集 {} 校验通过（{} 条规则 / {} 个文件）",
                    only.name,
                    report.rule_count.unwrap_or(0),
                    report.file_count
                ),
                None => format!("规则集 {} 校验完成", only.name),
            };
        } else {
            let mut ok = 0usize;
            let mut warn = 0usize;
            let mut fail = 0usize;
            for set in &checked {
                match &set.last_check {
                    Some(report) if report.error.is_some() => fail += 1,
                    Some(report) if !report.warnings.is_empty() => warn += 1,
                    Some(_) => ok += 1,
                    None => {}
                }
            }
            self.status = format!(
                "规则校验完成：共 {} 个 · 通过 {} · 有警告 {} · 失败 {}",
                checked.len(),
                ok,
                warn,
                fail
            );
        }
    }

    pub(super) fn selected_rule_set(&self) -> Option<&crate::yara_library::RuleSet> {
        self.rules_page.sets.get(self.rules_page.row)
    }

    pub(super) fn rules_detail_text(&self, set: &crate::yara_library::RuleSet) -> String {
        let mut lines = Vec::new();
        lines.push(format!("名称: {}", set.name));
        lines.push(format!(
            "状态: {}",
            if set.enabled {
                "已启用"
            } else {
                "已停用"
            }
        ));
        lines.push(format!("完整路径: {}", set.path.display()));
        lines.push(format!("登记时间: {}", format_unix_timestamp(set.added_at)));
        let (status_label, _) = check_status(set);
        lines.push(format!("校验状态: {status_label}"));
        match &set.last_check {
            None => {
                lines.push("校验时间: 尚未校验（按 t 校验当前规则集）".into());
            }
            Some(check) => {
                lines.push(format!(
                    "校验时间: {}",
                    format_unix_timestamp(check.checked_at)
                ));
                lines.push(format!(
                    "规则数: {} · 文件数: {}",
                    check
                        .rule_count
                        .map_or_else(|| "-".into(), |n| n.to_string()),
                    check.file_count
                ));
                if let Some(sha) = &check.sha256 {
                    lines.push(format!("编译摘要: {sha}"));
                }
                if let Some(error) = &check.error {
                    lines.push(String::new());
                    lines.push("── 编译错误 ──".into());
                    lines.push(error.clone());
                }
                if !check.warnings.is_empty() {
                    lines.push(String::new());
                    lines.push(format!("── 警告（{} 条）──", check.warnings.len()));
                    for (idx, warning) in check.warnings.iter().enumerate() {
                        lines.push(format!("{}. {}", idx + 1, warning));
                    }
                }
            }
        }
        lines.join("\n")
    }

    pub(super) fn open_rules_import(&mut self) {
        self.rules_page.confirm_remove = None;
        self.dialog = Some(Dialog::RulesImport {
            fields: [String::new(), String::new()],
            field: 0,
            cursor: 0,
            selected: false,
            error: String::new(),
        });
    }

    pub(super) fn submit_rules_import(&mut self, name: String, raw_path: String) {
        let path = self.directory(&raw_path);
        let select = name.clone();
        self.spawn_rules_mutation("正在导入 YARA 规则集…", move |cache| {
            let added = crate::engine_service::yara_library_add(&cache, &name, &path)
                .map_err(|err| format!("{err:#}"))?;
            let sets =
                crate::engine_service::yara_library_list(&cache).map_err(|err| format!("{err:#}"));
            Ok(RulesMutationOutcome {
                status: format!("已导入规则集 {}（已启用）", added.name),
                sets,
                mutated: true,
                select_name: Some(select),
            })
        });
    }

    pub(super) fn rules_toggle_selected(&mut self) {
        self.rules_page.confirm_remove = None;
        let Some(set) = self.selected_rule_set().cloned() else {
            self.status = "规则库为空，请先按 a 导入规则集".into();
            return;
        };
        let next = !set.enabled;
        let name = set.name.clone();
        let select = name.clone();
        self.spawn_rules_mutation("正在更新规则集状态…", move |cache| {
            let updated = crate::engine_service::yara_library_set_enabled(&cache, &name, next)
                .map_err(|err| format!("{err:#}"))?;
            let sets =
                crate::engine_service::yara_library_list(&cache).map_err(|err| format!("{err:#}"));
            Ok(RulesMutationOutcome {
                status: format!(
                    "规则集 {} 已{}",
                    updated.name,
                    if updated.enabled { "启用" } else { "停用" }
                ),
                sets,
                mutated: true,
                select_name: Some(select),
            })
        });
    }

    pub(super) fn rules_remove_selected(&mut self) {
        let Some(set) = self.selected_rule_set().cloned() else {
            self.status = "规则库为空，没有可移除的规则集".into();
            return;
        };
        if self.rules_page.confirm_remove.as_deref() == Some(set.name.as_str()) {
            self.rules_page.confirm_remove = None;
            let name = set.name.clone();
            self.spawn_rules_mutation("正在移除规则集…", move |cache| {
                let removed = crate::engine_service::yara_library_remove(&cache, &name)
                    .map_err(|err| format!("{err:#}"))?;
                let sets = crate::engine_service::yara_library_list(&cache)
                    .map_err(|err| format!("{err:#}"));
                Ok(RulesMutationOutcome {
                    status: format!("已移除规则集 {}（仅移出登记，不删除源文件）", removed.name),
                    sets,
                    mutated: true,
                    select_name: None,
                })
            });
        } else {
            self.rules_page.confirm_remove = Some(set.name.clone());
            self.status = format!(
                "再按 Delete 确认移除规则集 {}（仅移出登记，不删除源文件） · Esc 撤销",
                set.name
            );
        }
    }

    pub(super) fn rules_check(&mut self, all: bool) {
        self.rules_page.confirm_remove = None;
        if self.job.is_some() {
            self.status = "分析或后台任务执行中，请等待完成或按 Esc 取消后再校验规则".into();
            return;
        }
        let target = if all {
            if self.rules_page.sets.is_empty() {
                self.status = "规则库为空，请先按 a 导入规则集".into();
                return;
            }
            None
        } else {
            let Some(set) = self.selected_rule_set() else {
                self.status = "规则库为空，请先按 a 导入规则集".into();
                return;
            };
            Some(set.name.clone())
        };
        // Capture current version; only bump once check actually writes results.
        let rules_version = self.rules_page.version;
        self.start_work(Work::CheckYaraRules(target, rules_version));
    }

    pub(super) fn rules_copy_selected(&mut self) {
        let Some(set) = self.selected_rule_set().cloned() else {
            self.status = "规则库为空，没有可复制的详情".into();
            return;
        };
        let text = self.rules_detail_text(&set);
        self.copy_detail(&text);
    }

    pub(super) fn rules_open_detail_dialog(&mut self) {
        let Some(set) = self.selected_rule_set().cloned() else {
            self.status = "规则库为空，请先按 a 导入规则集".into();
            return;
        };
        let text = escape_multiline(&self.rules_detail_text(&set));
        self.dialog = Some(Dialog::Detail {
            title: "YARA 规则集详情",
            text,
            scroll: 0,
        });
    }

    pub(super) fn draw_rules_page(&self, frame: &mut Frame, area: Rect) {
        let panes = if area.width >= 100 {
            Layout::horizontal([Constraint::Percentage(56), Constraint::Percentage(44)]).split(area)
        } else {
            Layout::vertical([Constraint::Percentage(52), Constraint::Percentage(48)]).split(area)
        };
        let list_area = panes.rect(0);
        let detail_area = panes.rect(1);
        let list_title = if let Some(name) = &self.rules_page.confirm_remove {
            format!("再次按 Delete 确认移除 {name}（不删除源文件） · Esc 撤销")
        } else {
            "YARA 规则库 · a 导入 · Space 启停 · t 校验 · T 全部校验 · Delete 移除".into()
        };
        let list_block = panel().title(list_title).border_style(Style::default().fg(
            if !self.rules_page.detail_focus {
                color_accent()
            } else {
                color_border()
            },
        ));
        if self.rules_page.sets.is_empty() {
            let mut empty_lines = vec![
                Line::styled(
                    "尚无 YARA 规则集",
                    Style::default()
                        .fg(color_focus())
                        .add_modifier(Modifier::BOLD),
                ),
                Line::raw(""),
                Line::raw("按 a 导入本地 .yar / .yara 文件或规则目录"),
                Line::raw("也可在命令行执行：zero yara add <名称> <路径>"),
                Line::raw("按 r 刷新规则库"),
            ];
            if let Some(error) = &self.rules_page.error {
                empty_lines.push(Line::raw(""));
                empty_lines.push(Line::styled(
                    format!("错误: {}", escaped(error)),
                    Style::default().fg(color_danger()),
                ));
            }
            frame.render_widget(
                Paragraph::new(empty_lines)
                    .block(list_block)
                    .wrap(Wrap { trim: false }),
                list_area,
            );
            let mut hits = self.hits.borrow_mut();
            hits.rules_list = list_area;
            hits.rules_offset = 0;
        } else {
            let items: Vec<ListItem> = self
                .rules_page
                .sets
                .iter()
                .map(|set| {
                    let (status_label, status_color) = check_status(set);
                    let (rules_count, files_count, checked_at) = match &set.last_check {
                        Some(check) => (
                            check
                                .rule_count
                                .map_or_else(|| "-".into(), |n| n.to_string()),
                            check.file_count.to_string(),
                            format_unix_timestamp(check.checked_at),
                        ),
                        None => ("-".into(), "-".into(), "-".into()),
                    };
                    let enabled_mark = if set.enabled { "[x]" } else { "[ ]" };
                    let path = self.display_path(&set.path);
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            format!("{enabled_mark} "),
                            Style::default().fg(if set.enabled {
                                color_success()
                            } else {
                                color_muted()
                            }),
                        ),
                        Span::styled(
                            escaped(&set.name),
                            Style::default()
                                .fg(color_text())
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(" · ", Style::default().fg(color_border())),
                        Span::styled(status_label, Style::default().fg(status_color)),
                        Span::styled(
                            format!(" · {rules_count} 规则/{files_count} 文件 · {checked_at} · "),
                            Style::default().fg(color_muted()),
                        ),
                        Span::styled(escaped(&path), Style::default().fg(color_text())),
                    ]))
                })
                .collect();
            let mut state = self.rules_page.state.borrow_mut();
            state.select(Some(self.rules_page.row));
            frame.render_stateful_widget(
                List::new(items)
                    .block(list_block)
                    .highlight_style(Style::default().fg(color_focus()).bg(color_selected_bg())),
                list_area,
                &mut state,
            );
            let offset = state.offset();
            drop(state);
            let mut hits = self.hits.borrow_mut();
            hits.rules_list = list_area;
            hits.rules_offset = offset;
            drop(hits);
            self.draw_scrollbar(
                frame,
                list_area,
                self.rules_page.sets.len(),
                list_area.height.saturating_sub(2) as usize,
                offset,
                ScrollTarget::RulesList,
            );
        }

        let detail_block = panel()
            .title("规则集详情 · Tab 切换 · ↑↓ 滚动 · C 复制 · d 弹窗")
            .border_style(Style::default().fg(if self.rules_page.detail_focus {
                color_accent()
            } else {
                color_border()
            }));
        let inner_width = detail_area.width.saturating_sub(2).max(1);
        let mut rendered_lines: Vec<Line<'static>> = Vec::new();
        if let Some(error) = &self.rules_page.error {
            let safe_error = escape_multiline(&format!("最近错误: {error}"));
            for line in detail_lines(&safe_error, inner_width) {
                rendered_lines.push(Line::styled(line, Style::default().fg(color_danger())));
            }
            rendered_lines.push(Line::raw(""));
        }
        if let Some(set) = self.selected_rule_set() {
            let text = escape_multiline(&self.rules_detail_text(set));
            let mut in_error = false;
            let mut in_warn = false;
            for line in detail_lines(&text, inner_width) {
                if line.starts_with("── 编译错误") {
                    in_error = true;
                    in_warn = false;
                } else if line.starts_with("── 警告") {
                    in_error = false;
                    in_warn = true;
                }
                let style = if in_error {
                    Style::default().fg(color_danger())
                } else if in_warn {
                    Style::default().fg(color_warn())
                } else {
                    Style::default().fg(color_text())
                };
                rendered_lines.push(Line::styled(line, style));
            }
        } else {
            rendered_lines.push(Line::styled(
                "导入规则集后在此查看完整路径、校验时间、全部警告与编译错误。",
                Style::default().fg(color_muted()),
            ));
        }
        let total = rendered_lines.len();
        let viewport = detail_area.height.saturating_sub(2) as usize;
        let scroll = self
            .rules_page
            .detail_scroll
            .min(total.saturating_sub(viewport));
        frame.render_widget(
            Paragraph::new(rendered_lines)
                .scroll((scroll.cells(), 0))
                .block(detail_block),
            detail_area,
        );
        {
            let mut hits = self.hits.borrow_mut();
            hits.rules_detail = detail_area;
            hits.rules_detail_total = total;
        }
        self.draw_scrollbar(
            frame,
            detail_area,
            total,
            viewport,
            scroll,
            ScrollTarget::RulesDetail,
        );
    }

    pub(super) fn rules_page_key(&mut self, key: KeyEvent) -> bool {
        if key.code == KeyCode::Esc && self.rules_page.confirm_remove.is_some() {
            self.rules_page.confirm_remove = None;
            self.status = "已取消移除".into();
            return false;
        }
        if key.code != KeyCode::Delete {
            self.rules_page.confirm_remove = None;
        }
        match key.code {
            KeyCode::Left => {
                self.rules_page.detail_focus = false;
                return false;
            }
            KeyCode::Right => {
                self.rules_page.detail_focus = true;
                return false;
            }
            KeyCode::Tab | KeyCode::BackTab => {
                self.rules_page.detail_focus = !self.rules_page.detail_focus;
                return false;
            }
            KeyCode::Up
            | KeyCode::Down
            | KeyCode::Char('k')
            | KeyCode::Char('j')
            | KeyCode::PageUp
            | KeyCode::PageDown
            | KeyCode::Home
            | KeyCode::End => {
                if self.rules_page.detail_focus {
                    let hits = self.hits.borrow();
                    let viewport = hits.rules_detail.height.saturating_sub(2) as usize;
                    let max = hits.rules_detail_total.saturating_sub(viewport);
                    drop(hits);
                    self.rules_page.detail_scroll = match key.code {
                        KeyCode::Up | KeyCode::Char('k') => {
                            self.rules_page.detail_scroll.saturating_sub(1)
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            self.rules_page.detail_scroll.saturating_add(1).min(max)
                        }
                        KeyCode::PageUp => self.rules_page.detail_scroll.saturating_sub(10),
                        KeyCode::PageDown => {
                            self.rules_page.detail_scroll.saturating_add(10).min(max)
                        }
                        KeyCode::Home => 0,
                        _ => max,
                    };
                } else {
                    let count = self.rules_page.sets.len();
                    let old = self.rules_page.row;
                    self.rules_page.row = match key.code {
                        KeyCode::Up | KeyCode::Char('k') => self.rules_page.row.saturating_sub(1),
                        KeyCode::Down | KeyCode::Char('j') => self
                            .rules_page
                            .row
                            .saturating_add(1)
                            .min(count.saturating_sub(1)),
                        KeyCode::PageUp => self.rules_page.row.saturating_sub(10),
                        KeyCode::PageDown => self
                            .rules_page
                            .row
                            .saturating_add(10)
                            .min(count.saturating_sub(1)),
                        KeyCode::Home => 0,
                        _ => count.saturating_sub(1),
                    };
                    if self.rules_page.row != old {
                        self.rules_page.detail_scroll = 0;
                    }
                }
                return false;
            }
            KeyCode::Enter => {
                self.rules_open_detail_dialog();
                return false;
            }
            _ => {}
        }
        if let Some(command) = Command::from_key(Page::Rules, key.code) {
            return self.run_command(command);
        }
        false
    }

    pub(super) fn rules_page_mouse(&mut self, mouse: MouseEvent) -> bool {
        let hits = self.hits.borrow().clone();
        let point = Position::new(mouse.column, mouse.row);
        let click = mouse.kind == MouseEventKind::Down(MouseButton::Left);
        if hits
            .rules_list
            .inner(ratatui::layout::Margin::new(1, 1))
            .contains(point)
        {
            self.rules_page.detail_focus = false;
            if click {
                let index =
                    hits.rules_offset + mouse.row.saturating_sub(hits.rules_list.y + 1) as usize;
                if index < self.rules_page.sets.len() {
                    if self.rules_page.row != index {
                        self.rules_page.row = index;
                        self.rules_page.detail_scroll = 0;
                    }
                    self.rules_page.confirm_remove = None;
                }
                return false;
            }
        } else if hits
            .rules_detail
            .inner(ratatui::layout::Margin::new(1, 1))
            .contains(point)
        {
            self.rules_page.detail_focus = true;
            if click {
                return false;
            }
        } else {
            return false;
        }
        let key = match mouse.kind {
            MouseEventKind::ScrollUp => Some(KeyCode::Up),
            MouseEventKind::ScrollDown => Some(KeyCode::Down),
            _ => None,
        };
        if let Some(key) = key {
            for _ in 0..3 {
                self.rules_page_key(KeyEvent::new(key, KeyModifiers::NONE));
            }
        }
        false
    }
}
