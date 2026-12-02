//! Windows callstack unwinding plugin (`windows.callstack`) for crash dumps,
//! triage dumps, user-mode minidumps, and live/RAW active threads.
use super::unwind::{
    Arm64State, CpuState, MemoryReader, ModuleInfo, ModuleTable, REG_R8, REG_R9, REG_R10, REG_R11,
    REG_RAX, REG_RBP, REG_RBX, REG_RCX, REG_RDI, REG_RDX, REG_RSI, UnwindCache, UnwindConfig,
    UnwindOutcome, X64State, X86State, unwind_stack,
};
use super::*;
use std::collections::HashMap;
use std::path::Path;

const MAX_CALLSTACK_THREADS_DEFAULT: usize = 1024;
const MAX_CALLSTACK_THREADS_FILTERED: usize = 65536;
const MAX_CALLSTACK_ROWS: usize = 200_000;
const MAX_CALLSTACK_TEXT_BYTES: usize = 128 * 1024 * 1024;

pub(super) fn push_frames(
    result: &mut Results,
    pid: &str,
    process: &str,
    tid: &str,
    outcome: UnwindOutcome,
    output_bytes: &mut usize,
) -> bool {
    if !outcome.complete {
        result.complete = false;
    }
    for diag in outcome.diagnostics {
        result.diagnostics.push(format!(
            "PID {pid} ({process}) TID {}: {diag}",
            if tid.is_empty() { "-" } else { tid }
        ));
    }
    for frame in outcome.frames {
        if result.rows.len() >= MAX_CALLSTACK_ROWS {
            Windows::issue(
                result,
                "windows.callstack",
                format!("输出帧数达到上限 ({MAX_CALLSTACK_ROWS})，保留已展开前缀"),
            );
            return false;
        }
        let row = vec![
            pid.to_owned(),
            process.to_owned(),
            tid.to_owned(),
            frame.index.to_string(),
            hex(frame.ip),
            hex(frame.sp),
            frame.module,
            frame.symbol,
            frame.trust.as_str().to_owned(),
            frame.details,
        ];
        let row_bytes: usize = row.iter().map(String::len).sum();
        if row_bytes > MAX_CALLSTACK_TEXT_BYTES.saturating_sub(*output_bytes) {
            Windows::issue(
                result,
                "windows.callstack",
                "输出文本达到 128 MiB 上限，保留已展开前缀",
            );
            return false;
        }
        *output_bytes += row_bytes;
        result.rows.push(row);
    }
    true
}

/// Container-level `windows.callstack` for user-mode MDMP minidumps, kernel triage dumps,
/// and summary-only small crash dumps (no kernel page tables or full ISF required).
pub(super) fn container_callstack(
    image: &Image,
    meta: &container::Metadata,
    request: &Request<'_>,
    options: &Options,
    result: &mut Results,
    job: &Job,
) -> Result<()> {
    job.check()?;
    ensure!(options.pids.len() <= 4096, "PID 列表超过 4096 项");
    let mut requested_pids: HashSet<u32> = options.pids.iter().copied().collect();
    if let Some(pid) = options.pid {
        requested_pids.insert(pid);
    }
    let modules = ModuleTable::new(
        meta.modules
            .iter()
            .map(|m| ModuleInfo::new(m.base, u64::from(m.size), m.name.clone()))
            .collect(),
    );
    let mut cache = UnwindCache::new();
    let resources = Some((request.cache, request.network));
    let mut output_bytes = 0usize;

    // Summary-only dump without saved memory segments: report captured fault frame 0 only.
    if !meta.virtual_memory && !meta.kernel_virtual && image.segments.is_empty() {
        if meta.contexts.is_empty() {
            Windows::issue(
                result,
                "small crash",
                "summary 小型转储未保存线程上下文或栈内存，无法展开调用栈",
            );
            return Ok(());
        }
        for ctx in &meta.contexts {
            job.check()?;
            if let Some(filter_tid) = options.tid
                && ctx.thread_id != Some(filter_tid)
            {
                continue;
            }
            let tid_str = ctx.thread_id.map(|t| t.to_string()).unwrap_or_default();
            match CpuState::from_thread_context(meta.architecture, ctx) {
                Ok(state) => {
                    let ip = state.ip();
                    let sp = state.sp();
                    let module = modules.find(ip);
                    let (mod_name, symbol) =
                        cache.format_symbol(image, module, ip, None, None, job)?;
                    let outcome = UnwindOutcome {
                        frames: vec![super::unwind::UnwoundFrame {
                            index: 0,
                            ip,
                            sp,
                            fp: state.fp(),
                            module: mod_name,
                            symbol,
                            trust: super::unwind::FrameTrust::Context,
                            details: "mode=kernel; source=crash_header".into(),
                        }],
                        complete: false,
                        diagnostics: vec![
                            "summary 小型转储未保存栈与模块内存，仅保留故障上下文首帧".into(),
                        ],
                    };
                    if !push_frames(
                        result,
                        "0",
                        "[summary]",
                        &tid_str,
                        outcome,
                        &mut output_bytes,
                    ) {
                        break;
                    }
                }
                Err(err) => Windows::issue(result, "summary context", format!("{err:#}")),
            }
        }
        return Ok(());
    }

    if meta.kernel_virtual {
        if !requested_pids.is_empty() && !requested_pids.contains(&0) {
            bail!("内核 triage 转储仅支持内核上下文 (PID 0)");
        }
        if meta.contexts.is_empty() {
            Windows::issue(result, "triage", "triage 转储未包含故障上下文");
            return Ok(());
        }
        for ctx in &meta.contexts {
            job.check()?;
            if let Some(filter_tid) = options.tid
                && ctx.thread_id != Some(filter_tid)
            {
                continue;
            }
            let tid_str = ctx.thread_id.map(|t| t.to_string()).unwrap_or_default();
            match CpuState::from_thread_context(meta.architecture, ctx) {
                Ok(state) => {
                    let config = UnwindConfig {
                        stack_range: ctx.stack,
                        source_label: "triage_context".into(),
                        mode_label: "kernel".into(),
                        ..Default::default()
                    };
                    let outcome =
                        unwind_stack(state, image, &modules, &mut cache, &config, resources, job)?;
                    if !push_frames(
                        result,
                        "0",
                        "[triage]",
                        &tid_str,
                        outcome,
                        &mut output_bytes,
                    ) {
                        break;
                    }
                }
                Err(err) => Windows::issue(result, "triage context", format!("{err:#}")),
            }
        }
        return Ok(());
    }

    // User-mode MDMP minidump.
    let pid_str = match meta.pid {
        Some(pid) => {
            ensure!(
                requested_pids.is_empty() || requested_pids.contains(&pid),
                "PID 与 minidump 不一致"
            );
            pid.to_string()
        }
        None => {
            ensure!(
                requested_pids.is_empty(),
                "minidump 未记录 PID，无法按 PID 筛选"
            );
            Windows::issue(result, "minidump", "minidump 未记录 PID，以 0 标记进程归属");
            "0".into()
        }
    };
    let process_name = meta
        .modules
        .first()
        .map(|m| {
            m.name
                .rsplit(['\\', '/'])
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(&m.name)
                .to_owned()
        })
        .unwrap_or_else(|| "[unknown]".into());

    if meta.contexts.is_empty() {
        Windows::issue(result, "minidump", "minidump 未包含任何线程上下文");
        return Ok(());
    }

    // When both ExceptionStream and ThreadListStream capture the same TID, unwind the
    // ExceptionStream context first and skip the duplicate ThreadListStream entry.
    let exception_tids: HashSet<u32> = meta
        .contexts
        .iter()
        .filter(|c| c.exception)
        .filter_map(|c| c.thread_id)
        .collect();
    let mut ordered: Vec<&container::ThreadContext> = Vec::with_capacity(meta.contexts.len());
    for ctx in meta.contexts.iter().filter(|c| c.exception) {
        ordered.push(ctx);
    }
    for ctx in meta.contexts.iter().filter(|c| !c.exception) {
        if ctx
            .thread_id
            .is_some_and(|tid| exception_tids.contains(&tid))
        {
            continue;
        }
        ordered.push(ctx);
    }

    let mut matched_any = false;
    for ctx in ordered {
        job.check()?;
        if let Some(filter_tid) = options.tid
            && ctx.thread_id != Some(filter_tid)
        {
            continue;
        }
        matched_any = true;
        let tid_str = ctx.thread_id.map(|t| t.to_string()).unwrap_or_default();
        match CpuState::from_thread_context(meta.architecture, ctx) {
            Ok(state) => {
                let config = UnwindConfig {
                    stack_range: ctx.stack,
                    source_label: if ctx.exception {
                        "minidump_exception".into()
                    } else {
                        "minidump_thread".into()
                    },
                    mode_label: "user".into(),
                    ..Default::default()
                };
                let outcome =
                    unwind_stack(state, image, &modules, &mut cache, &config, resources, job)?;
                if !push_frames(
                    result,
                    &pid_str,
                    &process_name,
                    &tid_str,
                    outcome,
                    &mut output_bytes,
                ) {
                    break;
                }
            }
            Err(err) => Windows::issue(
                result,
                format!("minidump thread {tid_str}"),
                format!("{err:#}"),
            ),
        }
    }
    if !matched_any && let Some(filter_tid) = options.tid {
        Windows::issue(
            result,
            "minidump",
            format!("未找到 TID {filter_tid} 对应的保存线程上下文"),
        );
    }
    Ok(())
}

/// Compact offline fault-stack preview for `windows.crashinfo` metadata linkage.
pub(super) fn crashinfo_callstack_summary(
    image: &Image,
    meta: &container::Metadata,
    job: &Job,
) -> serde_json::Value {
    if !meta.virtual_memory && !meta.kernel_virtual {
        return serde_json::json!({
            "plugin": Plugin::WinCallstack.name(),
            "requires_symbols": !image.segments.is_empty(),
            "contexts_available": meta.contexts.len(),
            "hint": "运行 windows.callstack 展开完整调用栈"
        });
    }
    let Some(ctx) = meta
        .contexts
        .iter()
        .find(|c| c.exception)
        .or_else(|| meta.contexts.first())
    else {
        return serde_json::json!({
            "plugin": Plugin::WinCallstack.name(),
            "contexts_available": 0
        });
    };
    let Ok(state) = CpuState::from_thread_context(meta.architecture, ctx) else {
        return serde_json::json!({
            "plugin": Plugin::WinCallstack.name(),
            "contexts_available": meta.contexts.len(),
            "error": "故障上下文缺少控制寄存器"
        });
    };
    let modules = ModuleTable::new(
        meta.modules
            .iter()
            .map(|m| ModuleInfo::new(m.base, u64::from(m.size), m.name.clone()))
            .collect(),
    );
    let mut cache = UnwindCache::new();
    let config = UnwindConfig {
        max_frames: 16,
        stack_range: ctx.stack,
        source_label: if meta.kernel_virtual {
            "triage_context".into()
        } else {
            "minidump_exception".into()
        },
        mode_label: if meta.kernel_virtual {
            "kernel".into()
        } else {
            "user".into()
        },
    };
    match unwind_stack(state, image, &modules, &mut cache, &config, None, job) {
        Ok(outcome) => {
            let preview: Vec<serde_json::Value> = outcome
                .frames
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "frame": f.index,
                        "ip": hex(f.ip),
                        "sp": hex(f.sp),
                        "fp": f.fp.map(hex),
                        "module": f.module,
                        "symbol": f.symbol,
                        "trust": f.trust.as_str(),
                    })
                })
                .collect();
            serde_json::json!({
                "plugin": Plugin::WinCallstack.name(),
                "thread_id": ctx.thread_id,
                "frame_count": outcome.frames.len(),
                "complete": outcome.complete,
                "preview": preview,
                "diagnostics": outcome.diagnostics,
            })
        }
        Err(err) => serde_json::json!({
            "plugin": Plugin::WinCallstack.name(),
            "error": format!("{err:#}")
        }),
    }
}

impl Windows<'_> {
    pub(super) fn callstack(
        &self,
        options: &Options,
        resources: Option<(&Path, bool)>,
        job: &Job,
    ) -> Result<Results> {
        job.check()?;
        ensure!(options.pids.len() <= 4096, "PID 列表超过 4096 项");
        let arch = Architecture::from_isf(self.vm.isf)?;
        let mut result = self.result(Plugin::WinCallstack);

        // Build kernel module table and pre-populate kernel ISF symbols.
        let mut kernel_mods = Vec::new();
        let mut kernel_size = 0u64;
        match self.module_entries(job, &mut result, false) {
            Ok(loaded) => {
                for m in loaded {
                    if m.base == self.base {
                        kernel_size = m.size;
                    }
                    let name = if m.name.is_empty() && m.base == self.base {
                        "ntoskrnl.exe".into()
                    } else {
                        m.name
                    };
                    kernel_mods.push(ModuleInfo::new(m.base, m.size, name));
                }
            }
            Err(err) => {
                job.check()?;
                Self::issue(&mut result, "PsLoadedModuleList", format!("{err:#}"));
            }
        }
        if kernel_size == 0 {
            let mut hdr = [0u8; 4096];
            if self.vm.read(self.base, &mut hdr).is_ok()
                && let Ok(parsed) = pe_info::parse_header(&hdr)
            {
                kernel_size = u64::from(parsed.size);
            }
        }
        if kernel_size > 0 && !kernel_mods.iter().any(|m| m.base == self.base) {
            kernel_mods.push(ModuleInfo::new(
                self.base,
                kernel_size,
                "ntoskrnl.exe".into(),
            ));
        }
        let kernel_table = ModuleTable::new(kernel_mods);
        let mut kernel_cache = UnwindCache::new();
        kernel_cache.insert_isf(self.base, kernel_size, self.vm.isf, job)?;

        let mut selected_pids: HashSet<u64> = options.pids.iter().copied().map(u64::from).collect();
        if let Some(pid) = options.pid {
            selected_pids.insert(u64::from(pid));
        }
        let has_filter = !selected_pids.is_empty() || options.tid.is_some();
        let mut output_bytes = 0usize;

        // For full/bitmap crash dumps with a saved fault context in DUMP_HEADER32/64,
        // unwind the crashing context by default when no PID/TID filter is provided.
        if !has_filter
            && let Some(meta) = self.vm.image.windows_container.as_ref()
            && !meta.contexts.is_empty()
        {
            for ctx in &meta.contexts {
                job.check()?;
                let tid_str = ctx.thread_id.map(|t| t.to_string()).unwrap_or_default();
                match CpuState::from_thread_context(arch, ctx) {
                    Ok(state) => {
                        let config = UnwindConfig {
                            stack_range: ctx.stack,
                            source_label: "crash_header".into(),
                            mode_label: "kernel".into(),
                            ..Default::default()
                        };
                        let outcome = unwind_stack(
                            state,
                            &self.vm,
                            &kernel_table,
                            &mut kernel_cache,
                            &config,
                            resources,
                            job,
                        )?;
                        if !push_frames(
                            &mut result,
                            "0",
                            "[crash]",
                            &tid_str,
                            outcome,
                            &mut output_bytes,
                        ) {
                            break;
                        }
                    }
                    Err(err) => Self::issue(&mut result, "crash context", format!("{err:#}")),
                }
            }
            *result.kernel_identity.key_mut("callstack")? = serde_json::json!({
                "scope": "crash_context",
                "contexts": meta.contexts.len(),
                "hint": "传入 --pid/--pids 或 --tid 可展开指定进程或活动线程调用栈"
            });
            return Ok(result);
        }

        // Active threads mode (RAW/hibernation images or explicit PID/TID on crash dumps).
        let kprcb_contexts = self.collect_kprcb_contexts(arch, &mut result, job)?;
        let (processes, proc_diags) = self.processes_partial(job)?;
        if !proc_diags.is_empty() {
            result.complete = false;
            result.diagnostics.extend(proc_diags);
        }
        let thread_list_off = self.vm.isf.offset("_ETHREAD", "ThreadListEntry")?;
        let max_threads = if has_filter {
            MAX_CALLSTACK_THREADS_FILTERED
        } else {
            MAX_CALLSTACK_THREADS_DEFAULT
        };
        let mut examined_threads = 0usize;
        let mut unwound_threads = 0usize;

        'processes: for process in processes {
            job.check()?;
            if !selected_pids.is_empty() && !selected_pids.contains(&process.pid) {
                continue;
            }
            let (threads, thread_diags) = match self.list_partial(
                self.field(process.address, "_EPROCESS", "ThreadListHead")?,
                thread_list_off,
                job,
            ) {
                Ok(v) => v,
                Err(err) => {
                    job.check()?;
                    Self::issue(&mut result, format!("PID {} threads", process.pid), err);
                    continue;
                }
            };
            for diag in thread_diags {
                Self::issue(&mut result, format!("PID {} threads", process.pid), diag);
            }

            // Lazily prepared per-process user VM, module table, and unwind cache.
            let mut user_env: Option<Option<(Memory<'_>, ModuleTable, UnwindCache)>> = None;
            let pid_str = process.pid.to_string();

            for thread in threads {
                job.check()?;
                let tid = match self.number(thread, "_ETHREAD", "Cid.UniqueThread") {
                    Ok(v) if v <= u32::MAX as u64 => v,
                    Ok(v) => {
                        Self::issue(
                            &mut result,
                            format!("PID {} thread {thread:#x}", process.pid),
                            format!("线程 TID 越界: {v}"),
                        );
                        continue;
                    }
                    Err(err) => {
                        Self::issue(
                            &mut result,
                            format!("PID {} thread {thread:#x}", process.pid),
                            err,
                        );
                        continue;
                    }
                };
                if let Some(filter_tid) = options.tid
                    && tid != u64::from(filter_tid)
                {
                    continue;
                }
                // Skip terminated threads unless explicitly targeted by --tid.
                if options.tid.is_none()
                    && self.number(thread, "_ETHREAD", "Tcb.State").ok() == Some(4)
                {
                    continue;
                }
                if examined_threads >= max_threads {
                    Self::issue(
                        &mut result,
                        "windows.callstack",
                        format!(
                            "活动线程数达到上限 ({max_threads})，保留已展开前缀；可用 --pid/--tid 缩小范围"
                        ),
                    );
                    break 'processes;
                }
                examined_threads += 1;
                let tid_str = tid.to_string();

                let kstack_range = self.thread_kernel_stack_range(thread);
                let mut produced = false;

                // 1. KPRCB ProcessorState.ContextFrame if this thread is running on a CPU.
                if let Some(ctx) = kprcb_contexts.get(&thread)
                    && let Ok(state) = CpuState::from_thread_context(arch, ctx)
                {
                    let is_kernel = self.vm.kernel(state.ip());
                    let outcome = if is_kernel {
                        let config = UnwindConfig {
                            stack_range: kstack_range,
                            source_label: "kprcb_context".into(),
                            mode_label: "kernel".into(),
                            ..Default::default()
                        };
                        unwind_stack(
                            state,
                            &self.vm,
                            &kernel_table,
                            &mut kernel_cache,
                            &config,
                            resources,
                            job,
                        )?
                    } else if let Some((uvm, umods, ucache)) =
                        self.ensure_user_unwind_env(&process, &mut user_env, &mut result, job)?
                    {
                        let config = UnwindConfig {
                            source_label: "kprcb_context".into(),
                            mode_label: "user".into(),
                            ..Default::default()
                        };
                        unwind_stack(state, uvm, umods, ucache, &config, resources, job)?
                    } else {
                        UnwindOutcome {
                            frames: Vec::new(),
                            complete: false,
                            diagnostics: vec![
                                "无法打开用户态地址空间以展开 KPRCB 用户上下文".into(),
                            ],
                        }
                    };
                    produced = true;
                    unwound_threads += 1;
                    if !push_frames(
                        &mut result,
                        &pid_str,
                        &process.name,
                        &tid_str,
                        outcome,
                        &mut output_bytes,
                    ) {
                        break 'processes;
                    }
                }

                // 2. Kernel switch frame (_KTHREAD.KernelStack -> _KSWITCH_FRAME).
                if !produced
                    && let Some((kstate, source_label)) =
                        self.extract_kernel_switch_state(thread, arch, kstack_range)
                {
                    let config = UnwindConfig {
                        stack_range: kstack_range,
                        source_label: source_label.into(),
                        mode_label: "kernel".into(),
                        ..Default::default()
                    };
                    let outcome = unwind_stack(
                        kstate,
                        &self.vm,
                        &kernel_table,
                        &mut kernel_cache,
                        &config,
                        resources,
                        job,
                    )?;
                    produced = true;
                    unwound_threads += 1;
                    if !push_frames(
                        &mut result,
                        &pid_str,
                        &process.name,
                        &tid_str,
                        outcome,
                        &mut output_bytes,
                    ) {
                        break 'processes;
                    }
                }

                // 3. _KTHREAD.TrapFrame (user-mode trap frame or kernel-mode trap frame).
                if let Some((trap_state, is_user)) = self.extract_trap_frame_state(thread, arch)? {
                    if is_user {
                        if let Some((uvm, umods, ucache)) =
                            self.ensure_user_unwind_env(&process, &mut user_env, &mut result, job)?
                        {
                            let config = UnwindConfig {
                                source_label: "trap_frame".into(),
                                mode_label: "user".into(),
                                ..Default::default()
                            };
                            let outcome = unwind_stack(
                                trap_state, uvm, umods, ucache, &config, resources, job,
                            )?;
                            if !produced {
                                unwound_threads += 1;
                            }
                            produced = true;
                            if !push_frames(
                                &mut result,
                                &pid_str,
                                &process.name,
                                &tid_str,
                                outcome,
                                &mut output_bytes,
                            ) {
                                break 'processes;
                            }
                        }
                    } else if !produced {
                        let config = UnwindConfig {
                            stack_range: kstack_range,
                            source_label: "trap_frame".into(),
                            mode_label: "kernel".into(),
                            ..Default::default()
                        };
                        let outcome = unwind_stack(
                            trap_state,
                            &self.vm,
                            &kernel_table,
                            &mut kernel_cache,
                            &config,
                            resources,
                            job,
                        )?;
                        produced = true;
                        unwound_threads += 1;
                        if !push_frames(
                            &mut result,
                            &pid_str,
                            &process.name,
                            &tid_str,
                            outcome,
                            &mut output_bytes,
                        ) {
                            break 'processes;
                        }
                    }
                }

                // 4. Bounded kernel stack scan if KernelStack is readable but no switch/trap context existed.
                if !produced
                    && let Ok(ksp) = self.number(thread, "_ETHREAD", "Tcb.KernelStack")
                    && self.vm.kernel(ksp)
                    && let Some(range) = kstack_range
                    && ksp >= range.0
                    && ksp < range.1
                {
                    let width = arch.pointer_size();
                    let mut found_ip = None;
                    let mut scan_at = ksp;
                    for _ in 0..256 {
                        job.check()?;
                        if scan_at
                            .checked_add(width as u64)
                            .is_none_or(|e| e > range.1)
                        {
                            break;
                        }
                        let Ok(word) = self.vm.read_ptr(scan_at, width) else {
                            break;
                        };
                        if self.vm.kernel(word)
                            && kernel_table.find(word.saturating_sub(1)).is_some()
                        {
                            found_ip = Some((word, scan_at + width as u64));
                            break;
                        }
                        scan_at += width as u64;
                    }
                    if let Some((ip, sp)) = found_ip {
                        let state = match arch {
                            Architecture::X64 => CpuState::X64(Box::new(X64State::new(ip, sp))),
                            Architecture::Arm64 => {
                                CpuState::Arm64(Box::new(Arm64State::new(ip, sp)))
                            }
                            Architecture::X86 => CpuState::X86(X86State::new(
                                u32::try_from(ip).unwrap_or(0),
                                u32::try_from(sp).unwrap_or(0),
                                None,
                            )),
                            Architecture::Auto => continue,
                        };
                        let config = UnwindConfig {
                            stack_range: Some(range),
                            source_label: "kernel_stack_scan".into(),
                            mode_label: "kernel".into(),
                            ..Default::default()
                        };
                        let mut outcome = unwind_stack(
                            state,
                            &self.vm,
                            &kernel_table,
                            &mut kernel_cache,
                            &config,
                            resources,
                            job,
                        )?;
                        if let Some(first) = outcome.frames.first_mut() {
                            first.trust = super::unwind::FrameTrust::StackScan;
                        }
                        outcome.complete = false;
                        outcome.diagnostics.insert(
                            0,
                            "缺少 _KSWITCH_FRAME/TrapFrame 上下文，首帧来自内核栈有界扫描".into(),
                        );
                        produced = true;
                        unwound_threads += 1;
                        if !push_frames(
                            &mut result,
                            &pid_str,
                            &process.name,
                            &tid_str,
                            outcome,
                            &mut output_bytes,
                        ) {
                            break 'processes;
                        }
                    }
                }

                if !produced {
                    Self::issue(
                        &mut result,
                        format!("PID {} TID {tid}", process.pid),
                        "线程缺少可读的 KPRCB / TrapFrame / KernelStack 上下文，未伪造栈帧",
                    );
                }
            }
        }

        *result.kernel_identity.key_mut("callstack")? = serde_json::json!({
            "scope": "active_threads",
            "examined_threads": examined_threads,
            "unwound_threads": unwound_threads,
            "pid_filter": options.pid,
            "pids_filter": options.pids,
            "tid_filter": options.tid,
        });
        Ok(result)
    }

    fn thread_kernel_stack_range(&self, thread: u64) -> Option<(u64, u64)> {
        let limit = self.number(thread, "_ETHREAD", "Tcb.StackLimit").ok()?;
        let base = self
            .number(thread, "_ETHREAD", "Tcb.StackBase")
            .or_else(|_| self.number(thread, "_ETHREAD", "Tcb.InitialStack"))
            .ok()?;
        if self.vm.kernel(limit)
            && self.vm.kernel(base)
            && limit < base
            && base - limit <= 1024 * 1024
        {
            Some((limit, base))
        } else {
            None
        }
    }

    fn collect_kprcb_contexts(
        &self,
        arch: Architecture,
        result: &mut Results,
        job: &Job,
    ) -> Result<HashMap<u64, container::ThreadContext>> {
        let mut map = HashMap::new();
        let isf = self.vm.isf;
        if isf.offset("_KPRCB", "CurrentThread").is_err()
            || isf.offset("_KPRCB", "ProcessorState").is_err()
            || isf.offset("_KPROCESSOR_STATE", "ContextFrame").is_err()
        {
            return Ok(map);
        }
        let Ok(roots) = self.processor_roots(result, job) else {
            return Ok(map);
        };
        let min_len = match arch {
            Architecture::X86 => 204usize,
            Architecture::X64 => 256,
            Architecture::Arm64 => 272,
            Architecture::Auto => return Ok(map),
        };
        let ctx_rel = add(
            isf.offset("_KPRCB", "ProcessorState")?,
            isf.offset("_KPROCESSOR_STATE", "ContextFrame")?,
        )?;
        for (_cpu, prcb) in roots {
            job.check()?;
            let Ok(current) = self.number(prcb, "_KPRCB", "CurrentThread") else {
                continue;
            };
            if !self.vm.kernel(current) {
                continue;
            }
            let Ok(ctx_va) = add(prcb, ctx_rel) else {
                continue;
            };
            let mut raw = vec![0u8; min_len];
            if self.vm.read(ctx_va, &mut raw).is_err() {
                continue;
            }
            if let Ok(parsed) = container::context::parse(&raw, arch, None, 0) {
                map.insert(current, parsed);
            }
        }
        Ok(map)
    }

    fn extract_kernel_switch_state(
        &self,
        thread: u64,
        arch: Architecture,
        kstack_range: Option<(u64, u64)>,
    ) -> Option<(CpuState, &'static str)> {
        let isf = self.vm.isf;
        let ret_off = isf.offset("_KSWITCH_FRAME", "Return").ok()?;
        let ksp = self.number(thread, "_ETHREAD", "Tcb.KernelStack").ok()?;
        if !self.vm.kernel(ksp) {
            return None;
        }
        if let Some((lo, hi)) = kstack_range
            && (ksp < lo || ksp >= hi)
        {
            return None;
        }
        let ret_ip = self.vm.number(ksp, "_KSWITCH_FRAME", "Return").ok()?;
        if !self.vm.kernel(ret_ip) {
            return None;
        }
        let width = arch.pointer_size() as u64;
        let frame_size = isf
            .data
            .key("user_types")
            .key("_KSWITCH_FRAME")
            .key("size")
            .as_u64()
            .filter(|&sz| sz >= ret_off + width && sz <= 512)
            .unwrap_or(ret_off + width);
        let caller_sp = ksp.checked_add(frame_size)?;
        let state = match arch {
            Architecture::X64 => {
                let mut s = X64State::new(ret_ip, caller_sp);
                if let Ok(rbp) = self.vm.number(ksp, "_KSWITCH_FRAME", "Rbp")
                    && rbp != 0
                {
                    s.set_reg(REG_RBP, rbp);
                }
                CpuState::X64(Box::new(s))
            }
            Architecture::Arm64 => {
                let mut s = Arm64State::new(ret_ip, caller_sp);
                if let Ok(fp) = self.vm.number(ksp, "_KSWITCH_FRAME", "Fp")
                    && fp != 0
                {
                    s.set_reg(29, fp);
                }
                CpuState::Arm64(Box::new(s))
            }
            Architecture::X86 => {
                let eip = u32::try_from(ret_ip).ok()?;
                let esp = u32::try_from(caller_sp).ok()?;
                let ebp = self
                    .vm
                    .number(ksp, "_KSWITCH_FRAME", "Ebp")
                    .ok()
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|&v| v != 0);
                CpuState::X86(X86State::new(eip, esp, ebp))
            }
            Architecture::Auto => return None,
        };
        Some((state, "kswitch_frame"))
    }

    fn extract_trap_frame_state(
        &self,
        thread: u64,
        arch: Architecture,
    ) -> Result<Option<(CpuState, bool)>> {
        if self.vm.isf.offset("_KTHREAD", "TrapFrame").is_err() {
            return Ok(None);
        }
        let Ok(trap) = self.number(thread, "_ETHREAD", "Tcb.TrapFrame") else {
            return Ok(None);
        };
        if !self.vm.kernel(trap) {
            return Ok(None);
        }
        match arch {
            Architecture::X64 => {
                let Ok(rip) = self.number(trap, "_KTRAP_FRAME", "Rip") else {
                    return Ok(None);
                };
                let Ok(rsp) = self.number(trap, "_KTRAP_FRAME", "Rsp") else {
                    return Ok(None);
                };
                if rip == 0 || rsp == 0 {
                    return Ok(None);
                }
                let mut state = X64State::new(rip, rsp);
                for (field, idx) in [
                    ("Rax", REG_RAX),
                    ("Rcx", REG_RCX),
                    ("Rdx", REG_RDX),
                    ("Rbx", REG_RBX),
                    ("Rbp", REG_RBP),
                    ("Rsi", REG_RSI),
                    ("Rdi", REG_RDI),
                    ("R8", REG_R8),
                    ("R9", REG_R9),
                    ("R10", REG_R10),
                    ("R11", REG_R11),
                ] {
                    if let Ok(val) = self.number(trap, "_KTRAP_FRAME", field) {
                        state.set_reg(idx, val);
                    }
                }
                let is_user = self
                    .number(trap, "_KTRAP_FRAME", "SegCs")
                    .map_or(!self.vm.kernel(rip), |cs| cs & 3 == 3);
                Ok(Some((CpuState::X64(Box::new(state)), is_user)))
            }
            Architecture::X86 => {
                let Ok(eip_u64) = self.number(trap, "_KTRAP_FRAME", "Eip") else {
                    return Ok(None);
                };
                if eip_u64 == 0 {
                    return Ok(None);
                }
                let is_user = self
                    .number(trap, "_KTRAP_FRAME", "SegCs")
                    .map_or(!self.vm.kernel(eip_u64), |cs| cs & 3 == 3);
                let esp_u64 = if is_user {
                    self.number(trap, "_KTRAP_FRAME", "HardwareEsp")
                        .or_else(|_| self.number(trap, "_KTRAP_FRAME", "TempEsp"))
                } else {
                    self.number(trap, "_KTRAP_FRAME", "TempEsp")
                        .or_else(|_| self.field(trap, "_KTRAP_FRAME", "HardwareEsp"))
                };
                let Ok(esp_u64) = esp_u64 else {
                    return Ok(None);
                };
                if esp_u64 == 0 {
                    return Ok(None);
                }
                let eip = u32::try_from(eip_u64)?;
                let esp = u32::try_from(esp_u64)?;
                let ebp = self
                    .number(trap, "_KTRAP_FRAME", "Ebp")
                    .ok()
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|&v| v != 0);
                Ok(Some((CpuState::X86(X86State::new(eip, esp, ebp)), is_user)))
            }
            Architecture::Arm64 => {
                let Ok(pc) = self.number(trap, "_KTRAP_FRAME", "Pc") else {
                    return Ok(None);
                };
                let Ok(sp) = self.number(trap, "_KTRAP_FRAME", "Sp") else {
                    return Ok(None);
                };
                if pc == 0 || sp == 0 {
                    return Ok(None);
                }
                let mut state = Arm64State::new(pc, sp);
                if let Ok(fp) = self.number(trap, "_KTRAP_FRAME", "Fp") {
                    state.set_reg(29, fp);
                }
                if let Ok(lr) = self.number(trap, "_KTRAP_FRAME", "Lr") {
                    state.set_reg(30, lr);
                }
                let is_user = self
                    .number(trap, "_KTRAP_FRAME", "Spsr")
                    .map_or(!self.vm.kernel(pc), |spsr| spsr & 0xf == 0);
                Ok(Some((CpuState::Arm64(Box::new(state)), is_user)))
            }
            Architecture::Auto => Ok(None),
        }
    }

    fn ensure_user_unwind_env<'a, 'b>(
        &'a self,
        process: &Process,
        slot: &'b mut Option<Option<(Memory<'a>, ModuleTable, UnwindCache)>>,
        result: &mut Results,
        job: &Job,
    ) -> Result<Option<&'b mut (Memory<'a>, ModuleTable, UnwindCache)>> {
        if slot.is_none() {
            let built = match self.process_memory(process) {
                Ok(vm) => {
                    let mut mods = Vec::new();
                    let mut seen_bases = HashSet::new();
                    if let Ok(dlls) = self.dlls_partial(process, job, Some(result)) {
                        for (base, size, path, _) in dlls {
                            if seen_bases.insert(base) {
                                mods.push(ModuleInfo::new(base, size, path));
                            }
                        }
                    }
                    if let Ok(vads) = self.vads_partial_order(process, job, Some(result), true) {
                        for vad in vads {
                            if vad.path.contains('\\')
                                && vad.end > vad.start
                                && seen_bases.insert(vad.start)
                            {
                                mods.push(ModuleInfo::new(
                                    vad.start,
                                    vad.end - vad.start,
                                    vad.path,
                                ));
                            }
                        }
                    }
                    Some((vm, ModuleTable::new(mods), UnwindCache::new()))
                }
                Err(err) => {
                    Self::issue(
                        result,
                        format!("PID {} 地址空间", process.pid),
                        format!("{err:#}"),
                    );
                    None
                }
            };
            *slot = Some(built);
        }
        Ok(slot.as_mut().and_then(Option::as_mut))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{K, fixture, image, put};
    use super::*;
    use serde_json::json;

    fn build_x64_pe_with_two_funcs(
        image_size: u32,
        f0: (&str, u32, u32),
        f1: (&str, u32, u32),
    ) -> Vec<u8> {
        let pdata_rva = 0x3000u32;
        let exports_rva = 0x5000u32;
        let mut pe = vec![0u8; image_size as usize];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        let opt = 0x98usize;
        pe[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[opt + 56..opt + 60].copy_from_slice(&image_size.to_le_bytes());
        let dirs = opt + 112;
        pe[dirs - 4..dirs].copy_from_slice(&16u32.to_le_bytes());

        // Exports (2 functions)
        let funcs_rva = exports_rva + 40;
        let names_rva = funcs_rva + 8;
        let ords_rva = names_rva + 8;
        let mut str_rva = ords_rva + 4;
        let eb = exports_rva as usize;
        pe[eb + 20..eb + 24].copy_from_slice(&2u32.to_le_bytes());
        pe[eb + 24..eb + 28].copy_from_slice(&2u32.to_le_bytes());
        pe[eb + 28..eb + 32].copy_from_slice(&funcs_rva.to_le_bytes());
        pe[eb + 32..eb + 36].copy_from_slice(&names_rva.to_le_bytes());
        pe[eb + 36..eb + 40].copy_from_slice(&ords_rva.to_le_bytes());
        for (i, &(name, rva, _)) in [f0, f1].iter().enumerate() {
            pe[funcs_rva as usize + i * 4..funcs_rva as usize + i * 4 + 4]
                .copy_from_slice(&rva.to_le_bytes());
            pe[names_rva as usize + i * 4..names_rva as usize + i * 4 + 4]
                .copy_from_slice(&str_rva.to_le_bytes());
            pe[ords_rva as usize + i * 2..ords_rva as usize + i * 2 + 2]
                .copy_from_slice(&(i as u16).to_le_bytes());
            let s = str_rva as usize;
            pe[s..s + name.len()].copy_from_slice(name.as_bytes());
            str_rva += name.len() as u32 + 1;
        }
        let exp_size = str_rva - exports_rva;
        pe[dirs..dirs + 4].copy_from_slice(&exports_rva.to_le_bytes());
        pe[dirs + 4..dirs + 8].copy_from_slice(&exp_size.to_le_bytes());

        // Exception directory: 2 RUNTIME_FUNCTION entries
        pe[dirs + 24..dirs + 28].copy_from_slice(&pdata_rva.to_le_bytes());
        pe[dirs + 28..dirs + 32].copy_from_slice(&24u32.to_le_bytes());
        // Entry 0 -> unwind info @ 0x4000 (ALLOC_SMALL 0x20)
        pe[0x3000..0x3004].copy_from_slice(&f0.1.to_le_bytes());
        pe[0x3004..0x3008].copy_from_slice(&f0.2.to_le_bytes());
        pe[0x3008..0x300c].copy_from_slice(&0x4000u32.to_le_bytes());
        // Entry 1 -> unwind info @ 0x4020 (ALLOC_SMALL 0x10)
        pe[0x300c..0x3010].copy_from_slice(&f1.1.to_le_bytes());
        pe[0x3010..0x3014].copy_from_slice(&f1.2.to_le_bytes());
        pe[0x3014..0x3018].copy_from_slice(&0x4020u32.to_le_bytes());

        // UNWIND_INFO @ 0x4000: version=1, prolog=8, count=1, UWOP_ALLOC_SMALL(0x20: op=2, info=3)
        pe[0x4000..0x4006].copy_from_slice(&[1, 8, 1, 0, 4, (2 | (3 << 4))]);
        // UNWIND_INFO @ 0x4020: version=1, prolog=8, count=1, UWOP_ALLOC_SMALL(0x10: op=2, info=1)
        pe[0x4020..0x4026].copy_from_slice(&[1, 8, 1, 0, 4, (2 | (1 << 4))]);
        pe
    }

    fn write_x64_context(buf: &mut [u8], at: usize, rip: u64, rsp: u64, rbp: u64) {
        buf[at + 48..at + 52].copy_from_slice(&0x100003u32.to_le_bytes());
        buf[at + 152..at + 160].copy_from_slice(&rsp.to_le_bytes());
        buf[at + 160..at + 168].copy_from_slice(&rbp.to_le_bytes());
        buf[at + 248..at + 256].copy_from_slice(&rip.to_le_bytes());
    }

    #[test]
    fn mdmp_multi_thread_and_exception_callstack_plus_crashinfo_linkage() {
        let mod_base = 0x0000_0001_4000_0000u64;
        let pe = build_x64_pe_with_two_funcs(
            0x6000,
            ("CrashLeaf", 0x1000, 0x1100),
            ("MainEntry", 0x1200, 0x1300),
        );
        // Layout of synthetic MDMP file (total 0xA000 bytes):
        //   0x0000: header (32 bytes)
        //   0x0020: 6 stream directory entries (72 bytes)
        //   0x0100: SystemInfo (56 bytes)
        //   0x0140: MiscInfo (24 bytes, PID=4242)
        //   0x0180: ModuleList (4 + 108 = 112 bytes; name string at 0x0240)
        //   0x0300: ThreadList (4 + 2 * 48 = 100 bytes; ctx0 @ 0x0400, ctx1 @ 0x0580)
        //   0x0700: ExceptionStream (168 bytes; exc_ctx @ 0x0800 for TID 100)
        //   0x0A00: MemoryList (4 + 16 = 20 bytes -> PE at file offset 0x2000)
        //   0x1000: Stack for TID 100 (VA 0x0050_0000, len 0x400)
        //   0x1400: Stack for TID 200 (VA 0x0060_0000, len 0x400)
        //   0x2000: PE image (len 0x6000)
        let mut dmp = vec![0u8; 0x8000];
        dmp[..4].copy_from_slice(b"MDMP");
        dmp[4..8].copy_from_slice(&0xa793u32.to_le_bytes());
        dmp[8..12].copy_from_slice(&6u32.to_le_bytes());
        dmp[12..16].copy_from_slice(&32u32.to_le_bytes());

        for (i, kind, size, off) in [
            (0usize, 7u32, 56u32, 0x100u32), // SystemInfo
            (1, 15, 24, 0x140),              // MiscInfo
            (2, 4, 112, 0x180),              // ModuleList
            (3, 3, 100, 0x300),              // ThreadList
            (4, 6, 168, 0x700),              // ExceptionStream
            (5, 5, 20, 0xa00),               // MemoryList
        ] {
            let p = 32 + i * 12;
            dmp[p..p + 4].copy_from_slice(&kind.to_le_bytes());
            dmp[p + 4..p + 8].copy_from_slice(&size.to_le_bytes());
            dmp[p + 8..p + 12].copy_from_slice(&off.to_le_bytes());
        }

        // SystemInfo: x64 (9), build 19041, platform 2 (Win32NT)
        dmp[0x100..0x102].copy_from_slice(&9u16.to_le_bytes());
        dmp[0x110..0x114].copy_from_slice(&19041u32.to_le_bytes());
        dmp[0x114..0x118].copy_from_slice(&2u32.to_le_bytes());

        // MiscInfo: PID 4242
        dmp[0x140..0x144].copy_from_slice(&24u32.to_le_bytes());
        dmp[0x144..0x148].copy_from_slice(&1u32.to_le_bytes());
        dmp[0x148..0x14c].copy_from_slice(&4242u32.to_le_bytes());

        // ModuleList: 1 module "C:\\app\\demo.exe"
        dmp[0x180..0x184].copy_from_slice(&1u32.to_le_bytes());
        put(&mut dmp, 0x184, mod_base);
        dmp[0x18c..0x190].copy_from_slice(&0x6000u32.to_le_bytes());
        dmp[0x198..0x19c].copy_from_slice(&0x240u32.to_le_bytes());
        let mod_name: Vec<u8> = "C:\\app\\demo.exe"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        dmp[0x240..0x244].copy_from_slice(&(mod_name.len() as u32).to_le_bytes());
        dmp[0x244..0x244 + mod_name.len()].copy_from_slice(&mod_name);

        // ThreadList: TID 100 & TID 200
        dmp[0x300..0x304].copy_from_slice(&2u32.to_le_bytes());
        // Thread 0 (TID 100): stack VA 0x50_0000, size 0x400, file_off 0x1000, ctx 256 @ 0x400
        let t0 = 0x304;
        dmp[t0..t0 + 4].copy_from_slice(&100u32.to_le_bytes());
        put(&mut dmp, t0 + 24, 0x50_0000);
        dmp[t0 + 32..t0 + 36].copy_from_slice(&0x400u32.to_le_bytes());
        dmp[t0 + 36..t0 + 40].copy_from_slice(&0x1000u32.to_le_bytes());
        dmp[t0 + 40..t0 + 44].copy_from_slice(&256u32.to_le_bytes());
        dmp[t0 + 44..t0 + 48].copy_from_slice(&0x400u32.to_le_bytes());
        write_x64_context(&mut dmp, 0x400, mod_base + 0x1210, 0x50_0100, 0);

        // Thread 1 (TID 200): stack VA 0x60_0000, size 0x400, file_off 0x1400, ctx 256 @ 0x580
        let t1 = 0x304 + 48;
        dmp[t1..t1 + 4].copy_from_slice(&200u32.to_le_bytes());
        put(&mut dmp, t1 + 24, 0x60_0000);
        dmp[t1 + 32..t1 + 36].copy_from_slice(&0x400u32.to_le_bytes());
        dmp[t1 + 36..t1 + 40].copy_from_slice(&0x1400u32.to_le_bytes());
        dmp[t1 + 40..t1 + 44].copy_from_slice(&256u32.to_le_bytes());
        dmp[t1 + 44..t1 + 48].copy_from_slice(&0x580u32.to_le_bytes());
        write_x64_context(&mut dmp, 0x580, mod_base + 0x1220, 0x60_0100, 0);

        // ExceptionStream: TID 100 faulting inside CrashLeaf+0x14!
        dmp[0x700..0x704].copy_from_slice(&100u32.to_le_bytes());
        dmp[0x708..0x70c].copy_from_slice(&0xc000_0005u32.to_le_bytes());
        put(&mut dmp, 0x718, mod_base + 0x1014);
        dmp[0x7a0..0x7a4].copy_from_slice(&256u32.to_le_bytes());
        dmp[0x7a4..0x7a8].copy_from_slice(&0x800u32.to_le_bytes());
        write_x64_context(&mut dmp, 0x800, mod_base + 0x1014, 0x50_0080, 0);

        // Stack for TID 100 (file_off 0x1000 -> VA 0x50_0000):
        //   rsp=0x50_0080, ALLOC_SMALL(0x20) -> ret @ 0x50_00a0 = MainEntry+0x30
        //   next rsp=0x50_00a8, ALLOC_SMALL(0x10) -> ret @ 0x50_00b8 = 0 (clean end)
        put(&mut dmp, 0x1000 + 0xa0, mod_base + 0x1230);
        put(&mut dmp, 0x1000 + 0xb8, 0);
        // Stack for TID 200 (file_off 0x1400 -> VA 0x60_0000):
        //   rsp=0x60_0100, ALLOC_SMALL(0x10) -> ret @ 0x60_0110 = 0 (clean end)
        put(&mut dmp, 0x1400 + 0x110, 0);

        // MemoryList: map PE image at mod_base
        dmp[0xa00..0xa04].copy_from_slice(&1u32.to_le_bytes());
        put(&mut dmp, 0xa04, mod_base);
        dmp[0xa0c..0xa10].copy_from_slice(&0x6000u32.to_le_bytes());
        dmp[0xa10..0xa14].copy_from_slice(&0x2000u32.to_le_bytes());
        dmp[0x2000..0x8000].copy_from_slice(&pe);

        let img = image(&dmp);
        let dir = tempfile::tempdir().unwrap();
        let req = Request {
            image: Path::new("synthetic.dmp"),
            symbols: dir.path(),
            choice: None,
            plugin: Plugin::WinCallstack,
            cache: dir.path(),
            use_cache: false,
            network: false,
        };
        let r = container::analyze(&img, &req, None, &Options::default(), &Job::default()).unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        // TID 100 has 2 frames (from ExceptionStream, deduplicated), TID 200 has 1 frame -> total 3 rows!
        assert_eq!(r.rows.len(), 3, "{:?}", r.rows);
        assert_eq!(r.rows[0][0], "4242");
        assert_eq!(r.rows[0][1], "demo.exe");
        assert_eq!(r.rows[0][2], "100");
        assert_eq!(r.rows[0][7], "demo.exe!CrashLeaf+0x14");
        assert_eq!(r.rows[0][8], "context");
        assert!(r.rows[0][9].contains("minidump_exception"));
        assert_eq!(r.rows[1][2], "100");
        assert_eq!(r.rows[1][7], "demo.exe!MainEntry+0x30");
        assert_eq!(r.rows[1][8], "unwind_info");
        assert_eq!(r.rows[2][2], "200");
        assert_eq!(r.rows[2][7], "demo.exe!MainEntry+0x20");

        // Filter by TID 200
        let r_tid = container::analyze(
            &img,
            &req,
            None,
            &Options {
                tid: Some(200),
                ..Default::default()
            },
            &Job::default(),
        )
        .unwrap();
        assert!(r_tid.complete);
        assert_eq!(r_tid.rows.len(), 1);
        assert_eq!(r_tid.rows[0][2], "200");

        // Wrong PID fails explicitly
        assert!(
            container::analyze(
                &img,
                &req,
                None,
                &Options {
                    pid: Some(9999),
                    ..Default::default()
                },
                &Job::default()
            )
            .is_err()
        );

        // crashinfo embeds callstack preview and advertises windows.callstack capability
        let crash = container::analyze(
            &img,
            &Request {
                plugin: Plugin::WinCrashinfo,
                ..req
            },
            None,
            &Options::default(),
            &Job::default(),
        )
        .unwrap();
        assert_eq!(crash.kernel_identity["callstack"]["frame_count"], 2);
        assert_eq!(
            crash.kernel_identity["callstack"]["preview"][0]["symbol"],
            "demo.exe!CrashLeaf+0x14"
        );
        assert!(
            crash.kernel_identity["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "windows.callstack")
        );
    }

    #[test]
    fn triage_dump_fault_callstack_unwinds_saved_kernel_stack_and_driver_pdata() {
        let header = 8192usize;
        let drv_base = K + 0x100_0000;
        let stack_va = 0xffff_a800_0010_0000u64;
        let pe = build_x64_pe_with_two_funcs(
            0x6000,
            ("BugCheckDriver", 0x1000, 0x1100),
            ("DispatchIrp", 0x1200, 0x1300),
        );

        let mut b = vec![0u8; header + 0x8000];
        b[..8].copy_from_slice(b"PAGEDU64");
        b[48..52].copy_from_slice(&0x8664u32.to_le_bytes());
        b[3992..3996].copy_from_slice(&4u32.to_le_bytes()); // triage
        let total_size = b.len() as u32;
        b[header + 4..header + 8].copy_from_slice(&total_size.to_le_bytes());

        // Context at header + 0x200
        let ctx_off = (header + 0x200) as u32;
        b[header + 12..header + 16].copy_from_slice(&ctx_off.to_le_bytes());
        write_x64_context(
            &mut b,
            ctx_off as usize,
            drv_base + 0x1020,
            stack_va + 0x40,
            0,
        );

        // Saved kernel stack at header + 0x400 (len 0x200)
        let stack_off = (header + 0x400) as u32;
        b[header + 40..header + 44].copy_from_slice(&stack_off.to_le_bytes());
        b[header + 44..header + 48].copy_from_slice(&0x200u32.to_le_bytes());
        put(&mut b, header + 72, stack_va);
        // rsp0 = stack_va + 0x40, ALLOC_SMALL(0x20) -> ret @ +0x60 = DispatchIrp+0x18
        // rsp1 = stack_va + 0x68, ALLOC_SMALL(0x10) -> ret @ +0x78 = 0
        put(&mut b, stack_off as usize + 0x60, drv_base + 0x1218);
        put(&mut b, stack_off as usize + 0x78, 0);

        // Saved virtual data block table (1 entry: driver PE image @ header + 0x1000)
        let tail = 72 + 8 + 8 + 8 + 16; // 112
        let table_off = (header + 0x100) as u32;
        b[header + tail + 8..header + tail + 12].copy_from_slice(&table_off.to_le_bytes());
        b[header + tail + 12..header + tail + 16].copy_from_slice(&1u32.to_le_bytes());
        put(&mut b, table_off as usize, drv_base);
        b[table_off as usize + 8..table_off as usize + 12]
            .copy_from_slice(&((header + 0x1000) as u32).to_le_bytes());
        b[table_off as usize + 12..table_off as usize + 16]
            .copy_from_slice(&0x6000u32.to_le_bytes());
        b[header + 0x1000..header + 0x7000].copy_from_slice(&pe);

        // Driver list (1 driver: faultdrv.sys)
        let drv_off = (header + 0x700) as u32;
        let str_off = (header + 0x900) as u32;
        b[header + 48..header + 52].copy_from_slice(&drv_off.to_le_bytes());
        b[header + 52..header + 56].copy_from_slice(&1u32.to_le_bytes());
        b[header + 56..header + 60].copy_from_slice(&str_off.to_le_bytes());
        b[header + 60..header + 64].copy_from_slice(&200u32.to_le_bytes());
        b[drv_off as usize..drv_off as usize + 4].copy_from_slice(&str_off.to_le_bytes());
        put(&mut b, drv_off as usize + 56, drv_base);
        put(&mut b, drv_off as usize + 72, 0x6000);
        let name: Vec<u8> = "faultdrv.sys"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        b[str_off as usize..str_off as usize + 4].copy_from_slice(&12u32.to_le_bytes());
        b[str_off as usize + 4..str_off as usize + 4 + name.len()].copy_from_slice(&name);

        let img = image(&b);
        let dir = tempfile::tempdir().unwrap();
        let req = Request {
            image: Path::new("triage.dmp"),
            symbols: dir.path(),
            choice: None,
            plugin: Plugin::WinCallstack,
            cache: dir.path(),
            use_cache: false,
            network: false,
        };
        let r = container::analyze(&img, &req, None, &Options::default(), &Job::default()).unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 2);
        assert_eq!(r.rows[0][1], "[triage]");
        assert_eq!(r.rows[0][7], "faultdrv.sys!BugCheckDriver+0x20");
        assert_eq!(r.rows[0][8], "context");
        assert_eq!(r.rows[1][7], "faultdrv.sys!DispatchIrp+0x18");
        assert_eq!(r.rows[1][8], "unwind_info");
    }

    #[test]
    fn full_and_bitmap_crashdump_extract_header_context_and_unwind_with_isf_symbols() {
        let (mut raw, mut isf) = fixture();
        // Add kernel symbols + .pdata inside ntoskrnl at K (physical 0x8000, mapped 32 pages -> 0x20000 bytes).
        isf.data["symbols"]["KeBugCheckEx"] = json!({"address": 0x1000});
        isf.data["symbols"]["KiSystemServiceHandler"] = json!({"address": 0x1200});
        // Patch kernel PE header at physical 0x8000: opt header at 0x8098, dirs at 0x8098+112 = 0x8108.
        raw[0x8098 + 56..0x8098 + 60].copy_from_slice(&0x8000u32.to_le_bytes());
        raw[0x8108 - 4..0x8108].copy_from_slice(&16u32.to_le_bytes());
        // Exception dir (index 3) at 0x8108 + 24 -> RVA 0x6000 (phys 0xe000), size 24
        raw[0x8108 + 24..0x8108 + 28].copy_from_slice(&0x6000u32.to_le_bytes());
        raw[0x8108 + 28..0x8108 + 32].copy_from_slice(&24u32.to_le_bytes());
        // Entry 0: KeBugCheckEx [0x1000..0x1100) -> UNWIND_INFO @ 0x6100 (ALLOC_SMALL 0x20)
        raw[0xe000..0xe004].copy_from_slice(&0x1000u32.to_le_bytes());
        raw[0xe004..0xe008].copy_from_slice(&0x1100u32.to_le_bytes());
        raw[0xe008..0xe00c].copy_from_slice(&0x6100u32.to_le_bytes());
        // Entry 1: KiSystemServiceHandler [0x1200..0x1300) -> UNWIND_INFO @ 0x6120 (ALLOC_SMALL 0x10)
        raw[0xe00c..0xe010].copy_from_slice(&0x1200u32.to_le_bytes());
        raw[0xe010..0xe014].copy_from_slice(&0x1300u32.to_le_bytes());
        raw[0xe014..0xe018].copy_from_slice(&0x6120u32.to_le_bytes());
        raw[0xe100..0xe106].copy_from_slice(&[1, 8, 1, 0, 4, (2 | (3 << 4))]);
        raw[0xe120..0xe126].copy_from_slice(&[1, 8, 1, 0, 4, (2 | (1 << 4))]);
        // Kernel stack at VA K + 0x7000 (phys 0xf000):
        //   rsp0 = K + 0x7100, ALLOC_SMALL(0x20) -> ret @ K + 0x7120 = K + 0x1224
        //   rsp1 = K + 0x7128, ALLOC_SMALL(0x10) -> ret @ K + 0x7138 = 0
        put(&mut raw, 0xf120, K + 0x1224);
        put(&mut raw, 0xf138, 0);

        // Build PAGEDU64 full crash dump (kind = 1) with ContextRecord @ 0x348 and ExceptionRecord @ 0xf00!
        let mut dump = vec![0u8; 8192];
        dump[..8].copy_from_slice(b"PAGEDU64");
        put(&mut dump, 16, 0x1000);
        put(&mut dump, 32, K + 0x700);
        put(&mut dump, 40, K + 0x400);
        dump[48..52].copy_from_slice(&0x8664u32.to_le_bytes());
        dump[56..60].copy_from_slice(&0x3bu32.to_le_bytes());
        dump[136..140].copy_from_slice(&1u32.to_le_bytes());
        put(&mut dump, 152, 0);
        put(&mut dump, 160, (raw.len() / 4096) as u64);
        write_x64_context(&mut dump, 0x348, K + 0x1028, K + 0x7100, 0);
        dump[0xf00..0xf04].copy_from_slice(&0x8000_0003u32.to_le_bytes());
        put(&mut dump, 0xf10, K + 0x1028);
        dump[3992..3996].copy_from_slice(&1u32.to_le_bytes());
        dump.extend_from_slice(&raw);

        let img = image(&dump);
        let meta = img.windows_container.as_ref().unwrap();
        assert_eq!(meta.contexts.len(), 1);
        assert_eq!(meta.contexts[0].registers["Rip"], K + 0x1028);
        assert_eq!(
            meta.crash.as_ref().unwrap().exception_code,
            Some(0x8000_0003)
        );
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let r = engine
            .callstack(&Options::default(), None, &Job::default())
            .unwrap();
        assert_eq!(r.rows.len(), 2, "{:?}", r.diagnostics);
        assert_eq!(r.rows[0][1], "[crash]");
        assert_eq!(r.rows[0][7], "ntoskrnl.exe!KeBugCheckEx+0x28");
        assert_eq!(r.rows[0][8], "context");
        assert_eq!(r.rows[1][7], "ntoskrnl.exe!KiSystemServiceHandler+0x24");
        assert_eq!(r.rows[1][8], "unwind_info");

        // Also test SDMPDUMP bitmap crash dump (kind = 5) with the exact same header context!
        let pages = raw.len() / 4096;
        let mut bmp = vec![0u8; 8192 + 4096];
        bmp[..8192].copy_from_slice(&dump[..8192]);
        bmp[3992..3996].copy_from_slice(&5u32.to_le_bytes());
        bmp[8192..8200].copy_from_slice(b"SDMPDUMP");
        put(&mut bmp, 8192 + 32, 8192 + 4096);
        put(&mut bmp, 8192 + 40, pages as u64);
        put(&mut bmp, 8192 + 48, pages as u64);
        for bit in 0..pages {
            bmp[8192 + 56 + bit / 8] |= 1 << (bit % 8);
        }
        bmp.extend_from_slice(&raw);
        let bmp_img = image(&bmp);
        assert_eq!(
            bmp_img.windows_container.as_ref().unwrap().contexts.len(),
            1
        );
        let bmp_engine = Windows {
            vm: Memory::new(&bmp_img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let r_bmp = bmp_engine
            .callstack(&Options::default(), None, &Job::default())
            .unwrap();
        assert_eq!(r_bmp.rows.len(), 2);
        assert_eq!(r_bmp.rows[0][7], "ntoskrnl.exe!KeBugCheckEx+0x28");
        assert_eq!(r_bmp.rows[1][7], "ntoskrnl.exe!KiSystemServiceHandler+0x24");
    }

    #[test]
    fn live_raw_image_active_threads_unwind_kswitch_and_trap_frame_with_pid_tid_filters() {
        let (mut b, mut isf) = fixture();
        let ptr = |offset| json!({"offset": offset, "type": {"kind": "pointer"}});
        isf.data["symbols"]["KiSwapContext"] = json!({"address": 0x1000});
        isf.data["symbols"]["NtWaitForSingleObject"] = json!({"address": 0x1200});
        isf.data["user_types"]["_EPROCESS"]["fields"]["ThreadListHead"] =
            json!({"offset": 144, "type": {"kind": "struct", "name": "_LIST_ENTRY"}});
        isf.data["user_types"]["_ETHREAD"] = json!({
            "size": 128,
            "fields": {
                "ThreadListEntry": {"offset": 0, "type": {"kind": "struct", "name": "_LIST_ENTRY"}},
                "Cid": {"offset": 16, "type": {"kind": "struct", "name": "_CLIENT_ID"}},
                "Tcb": {"offset": 32, "type": {"kind": "struct", "name": "_KTHREAD"}}
            }
        });
        isf.data["user_types"]["_CLIENT_ID"] =
            json!({"size": 16, "fields": {"UniqueProcess": ptr(0), "UniqueThread": ptr(8)}});
        isf.data["user_types"]["_KTHREAD"] = json!({
            "size": 64,
            "fields": {
                "State": ptr(0),
                "KernelStack": ptr(8),
                "StackLimit": ptr(16),
                "StackBase": ptr(24),
                "TrapFrame": ptr(32)
            }
        });
        isf.data["user_types"]["_KSWITCH_FRAME"] = json!({
            "size": 16,
            "fields": { "Rbp": ptr(0), "Return": ptr(8) }
        });
        isf.data["user_types"]["_KTRAP_FRAME"] = json!({
            "size": 32,
            "fields": { "Rip": ptr(0), "Rsp": ptr(8), "Rbp": ptr(16), "SegCs": ptr(24) }
        });
        isf.data["user_types"]["_KLDR_DATA_TABLE_ENTRY"] = json!({
            "size": 48,
            "fields": {
                "InLoadOrderLinks": {"offset": 0, "type": {"kind": "struct", "name": "_LIST_ENTRY"}},
                "DllBase": ptr(16),
                "SizeOfImage": ptr(24),
                "BaseDllName": {"offset": 32, "type": {"kind": "struct", "name": "_UNICODE_STRING"}}
            }
        });

        // Kernel .pdata for KiSwapContext & NtWaitForSingleObject
        b[0x8098 + 56..0x8098 + 60].copy_from_slice(&0x8000u32.to_le_bytes());
        b[0x8108 - 4..0x8108].copy_from_slice(&16u32.to_le_bytes());
        b[0x8108 + 24..0x8108 + 28].copy_from_slice(&0x6000u32.to_le_bytes());
        b[0x8108 + 28..0x8108 + 32].copy_from_slice(&24u32.to_le_bytes());
        b[0xe000..0xe004].copy_from_slice(&0x1000u32.to_le_bytes());
        b[0xe004..0xe008].copy_from_slice(&0x1100u32.to_le_bytes());
        b[0xe008..0xe00c].copy_from_slice(&0x6100u32.to_le_bytes());
        b[0xe00c..0xe010].copy_from_slice(&0x1200u32.to_le_bytes());
        b[0xe010..0xe014].copy_from_slice(&0x1300u32.to_le_bytes());
        b[0xe014..0xe018].copy_from_slice(&0x6120u32.to_le_bytes());
        b[0xe100..0xe106].copy_from_slice(&[1, 8, 1, 0, 4, (2 | (1 << 4))]); // ALLOC_SMALL(0x10)
        b[0xe120..0xe126].copy_from_slice(&[1, 8, 1, 0, 4, (2 | (1 << 4))]); // ALLOC_SMALL(0x10)

        // Link 2 threads on PID 8 (EPROCESS @ K+0x2000, phys 0xa000):
        //   Thread 1 (TID 101) @ K+0x3000 (phys 0xb000)
        //   Thread 2 (TID 102) @ K+0x3100 (phys 0xb100)
        put(&mut b, 0xa090, K + 0x3000);
        put(&mut b, 0xa098, K + 0x3100);
        // Thread 1 (TID 101):
        put(&mut b, 0xb000, K + 0x3100); // Flink
        put(&mut b, 0xb008, K + 0x2090); // Blink
        put(&mut b, 0xb010, 8); // PID
        put(&mut b, 0xb018, 101); // TID
        put(&mut b, 0xb020, 5); // State = Waiting
        put(&mut b, 0xb028, K + 0x7080); // KernelStack
        put(&mut b, 0xb030, K + 0x7000); // StackLimit
        put(&mut b, 0xb038, K + 0x7800); // StackBase
        put(&mut b, 0xb040, 0); // TrapFrame = 0
        // _KSWITCH_FRAME at K+0x7080 (phys 0xf080): Rbp=0, Return=K+0x1020
        put(&mut b, 0xf080, 0);
        put(&mut b, 0xf088, K + 0x1020);
        // Caller stack starts at K+0x7090; ALLOC_SMALL(0x10) -> ret @ K+0x70a0 = K+0x1230
        put(&mut b, 0xf0a0, K + 0x1230);
        // Frame 1 RSP = K+0x70a8; ALLOC_SMALL(0x10) -> ret @ K+0x70b8 = 0
        put(&mut b, 0xf0b8, 0);

        // Thread 2 (TID 102): kernel TrapFrame @ K+0x7200 (phys 0xf200)
        put(&mut b, 0xb100, K + 0x2090);
        put(&mut b, 0xb108, K + 0x3000);
        put(&mut b, 0xb110, 8);
        put(&mut b, 0xb118, 102);
        put(&mut b, 0xb120, 2); // State = Running
        put(&mut b, 0xb128, 0); // KernelStack = 0
        put(&mut b, 0xb130, K + 0x7000);
        put(&mut b, 0xb138, K + 0x7800);
        put(&mut b, 0xb140, K + 0x7200); // TrapFrame
        put(&mut b, 0xf200, K + 0x1240); // Rip
        put(&mut b, 0xf208, K + 0x7300); // Rsp
        put(&mut b, 0xf210, 0); // Rbp
        put(&mut b, 0xf218, 0x10); // SegCs = kernel (ring 0)
        put(&mut b, 0xf310, 0); // clean return after ALLOC_SMALL(0x10)

        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };

        // Filter PID 8 (both threads)
        let r = engine
            .callstack(
                &Options {
                    pids: vec![8],
                    ..Default::default()
                },
                None,
                &Job::default(),
            )
            .unwrap();
        assert_eq!(r.rows.len(), 3, "{:?} {:?}", r.rows, r.diagnostics);
        assert_eq!(r.rows[0][2], "101");
        assert_eq!(r.rows[0][7], "ntoskrnl.exe!KiSwapContext+0x20");
        assert!(r.rows[0][9].contains("kswitch_frame"));
        assert_eq!(r.rows[1][2], "101");
        assert_eq!(r.rows[1][7], "ntoskrnl.exe!NtWaitForSingleObject+0x30");
        assert_eq!(r.rows[1][8], "unwind_info");
        assert_eq!(r.rows[2][2], "102");
        assert_eq!(r.rows[2][7], "ntoskrnl.exe!NtWaitForSingleObject+0x40");
        assert!(r.rows[2][9].contains("trap_frame"));

        // Filter by PID 8 AND TID 102
        let r_tid = engine
            .callstack(
                &Options {
                    pid: Some(8),
                    tid: Some(102),
                    ..Default::default()
                },
                None,
                &Job::default(),
            )
            .unwrap();
        assert_eq!(r_tid.rows.len(), 1);
        assert_eq!(r_tid.rows[0][2], "102");
    }

    #[test]
    fn x86_triage_and_summary_only_dumps_preserve_fault_frames_with_honest_diagnostics() {
        // 1. x86 triage dump (PAGEDUMP, kind = 4) with EBP frame chain and no PE headers saved.
        let header = 4096usize;
        let drv_base = 0x8123_0000u64;
        let stack_va = 0x8200_0000u64;
        let mut b = vec![0u8; header + 0x1000];
        b[..8].copy_from_slice(b"PAGEDUMP");
        b[32..36].copy_from_slice(&0x14cu32.to_le_bytes());
        b[3976..3980].copy_from_slice(&4u32.to_le_bytes());
        let total_size = b.len() as u32;
        b[header + 4..header + 8].copy_from_slice(&total_size.to_le_bytes());
        // Context at header + 0x200
        let ctx_off = (header + 0x200) as u32;
        b[header + 12..header + 16].copy_from_slice(&ctx_off.to_le_bytes());
        b[ctx_off as usize..ctx_off as usize + 4].copy_from_slice(&0x10003u32.to_le_bytes());
        b[ctx_off as usize + 180..ctx_off as usize + 184]
            .copy_from_slice(&((stack_va + 0x40) as u32).to_le_bytes()); // Ebp
        b[ctx_off as usize + 184..ctx_off as usize + 188]
            .copy_from_slice(&((drv_base + 0x1020) as u32).to_le_bytes()); // Eip
        b[ctx_off as usize + 196..ctx_off as usize + 200]
            .copy_from_slice(&((stack_va + 0x20) as u32).to_le_bytes()); // Esp
        // Stack at header + 0x400 (len 0x200)
        let stack_off = (header + 0x400) as u32;
        b[header + 40..header + 44].copy_from_slice(&stack_off.to_le_bytes());
        b[header + 44..header + 48].copy_from_slice(&0x200u32.to_le_bytes());
        b[header + 72..header + 76].copy_from_slice(&(stack_va as u32).to_le_bytes());
        // EBP chain: [stack+0x40] = stack+0x80, [stack+0x44] = drv_base+0x1500; [stack+0x80] = 0, [stack+0x84] = 0
        b[stack_off as usize + 0x40..stack_off as usize + 0x44]
            .copy_from_slice(&((stack_va + 0x80) as u32).to_le_bytes());
        b[stack_off as usize + 0x44..stack_off as usize + 0x48]
            .copy_from_slice(&((drv_base + 0x1500) as u32).to_le_bytes());
        // Driver record (1 entry: x86drv.sys)
        let drv_off = (header + 0x700) as u32;
        let str_off = (header + 0x800) as u32;
        b[header + 48..header + 52].copy_from_slice(&drv_off.to_le_bytes());
        b[header + 52..header + 56].copy_from_slice(&1u32.to_le_bytes());
        b[header + 56..header + 60].copy_from_slice(&str_off.to_le_bytes());
        b[header + 60..header + 64].copy_from_slice(&100u32.to_le_bytes());
        b[drv_off as usize..drv_off as usize + 4].copy_from_slice(&str_off.to_le_bytes());
        b[drv_off as usize + 28..drv_off as usize + 32]
            .copy_from_slice(&(drv_base as u32).to_le_bytes());
        b[drv_off as usize + 36..drv_off as usize + 40].copy_from_slice(&0x4000u32.to_le_bytes());
        let name: Vec<u8> = "x86drv.sys"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        b[str_off as usize..str_off as usize + 4].copy_from_slice(&10u32.to_le_bytes());
        b[str_off as usize + 4..str_off as usize + 4 + name.len()].copy_from_slice(&name);
        // Empty data block table
        let tail = 72 + 4 + 8 + 4;
        b[header + tail + 8..header + tail + 12]
            .copy_from_slice(&((header + 0x100) as u32).to_le_bytes());
        b[header + tail + 12..header + tail + 16].copy_from_slice(&0u32.to_le_bytes());

        let img = image(&b);
        let dir = tempfile::tempdir().unwrap();
        let req = Request {
            image: Path::new("x86-triage.dmp"),
            symbols: dir.path(),
            choice: None,
            plugin: Plugin::WinCallstack,
            cache: dir.path(),
            use_cache: false,
            network: false,
        };
        let r = container::analyze(&img, &req, None, &Options::default(), &Job::default()).unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 2);
        assert_eq!(r.rows[0][7], "x86drv.sys+0x1020");
        assert_eq!(r.rows[0][8], "context");
        assert_eq!(r.rows[1][7], "x86drv.sys+0x1500");
        assert_eq!(r.rows[1][8], "frame_pointer");

        // 2. Summary-only dump (DumpType = 3) preserves Frame 0 from DUMP_HEADER64 with partial diagnostic.
        let mut sum = vec![0u8; 8192];
        sum[..8].copy_from_slice(b"PAGEDU64");
        sum[48..52].copy_from_slice(&0x8664u32.to_le_bytes());
        sum[3992..3996].copy_from_slice(&3u32.to_le_bytes());
        write_x64_context(&mut sum, 0x348, K + 0x1234, K + 0x9000, 0);
        let sum_img = image(&sum);
        let r_sum =
            container::analyze(&sum_img, &req, None, &Options::default(), &Job::default()).unwrap();
        assert!(!r_sum.complete);
        assert_eq!(r_sum.rows.len(), 1);
        assert_eq!(r_sum.rows[0][1], "[summary]");
        assert_eq!(r_sum.rows[0][4], hex(K + 0x1234));
        assert_eq!(r_sum.rows[0][8], "context");
        assert!(r_sum.diagnostics.iter().any(|d| d.contains("summary")));
    }

    #[test]
    fn live_raw_image_user_trap_frame_unwinds_process_dll_pdata() {
        let (mut b, mut isf) = fixture();
        let ptr = |offset| json!({"offset": offset, "type": {"kind": "pointer"}});
        isf.data["user_types"]["_EPROCESS"]["fields"]["ThreadListHead"] =
            json!({"offset": 144, "type": {"kind": "struct", "name": "_LIST_ENTRY"}});
        isf.data["user_types"]["_ETHREAD"] = json!({
            "size": 96,
            "fields": {
                "ThreadListEntry": {"offset": 0, "type": {"kind": "struct", "name": "_LIST_ENTRY"}},
                "Cid": {"offset": 16, "type": {"kind": "struct", "name": "_CLIENT_ID"}},
                "Tcb": {"offset": 32, "type": {"kind": "struct", "name": "_KTHREAD"}}
            }
        });
        isf.data["user_types"]["_CLIENT_ID"] =
            json!({"size": 16, "fields": {"UniqueProcess": ptr(0), "UniqueThread": ptr(8)}});
        isf.data["user_types"]["_KTHREAD"] = json!({
            "size": 48,
            "fields": { "State": ptr(0), "TrapFrame": ptr(8) }
        });
        isf.data["user_types"]["_KTRAP_FRAME"] = json!({
            "size": 32,
            "fields": { "Rip": ptr(0), "Rsp": ptr(8), "Rbp": ptr(16), "SegCs": ptr(24) }
        });
        isf.data["user_types"]["_PEB"] = json!({"size": 16, "fields": {"Ldr": ptr(0)}});
        isf.data["user_types"]["_PEB_LDR_DATA"] = json!({
            "size": 16,
            "fields": { "InLoadOrderModuleList": {"offset": 0, "type": {"kind": "struct", "name": "_LIST_ENTRY"}} }
        });
        isf.data["user_types"]["_LDR_DATA_TABLE_ENTRY"] = json!({
            "size": 48,
            "fields": {
                "InLoadOrderLinks": {"offset": 0, "type": {"kind": "struct", "name": "_LIST_ENTRY"}},
                "DllBase": ptr(16),
                "SizeOfImage": ptr(24),
                "FullDllName": {"offset": 32, "type": {"kind": "struct", "name": "_UNICODE_STRING"}}
            }
        });
        isf.data["user_types"]["_KLDR_DATA_TABLE_ENTRY"] = json!({
            "size": 48,
            "fields": {
                "InLoadOrderLinks": {"offset": 0, "type": {"kind": "struct", "name": "_LIST_ENTRY"}},
                "DllBase": ptr(16),
                "SizeOfImage": ptr(24),
                "BaseDllName": {"offset": 32, "type": {"kind": "struct", "name": "_UNICODE_STRING"}}
            }
        });

        // Map low user space pages in PML4[0] -> PDPT 0x2000 -> PD 0x3000 -> PT 0x4000
        // fixture() maps VA 0x0000..0x20000 to physical 0x8000..0x28000? Let's map VA 0x10000..0x18000!
        // Expand image to hold user PE (0x6000 bytes at phys 0x14000) + user stack (0x1000 at phys 0x1a000) + PEB/LDR (phys 0x1b000).
        b.resize(0x20000, 0);
        put(&mut b, 0x1000, 0x2003); // user half PML4[0]
        // Map VA 0x10000..0x16000 -> phys 0x14000..0x1a000 (user DLL "userapp.dll")
        for i in 0..6u64 {
            put(
                &mut b,
                0x4000 + (0x10 + i as usize) * 8,
                (0x14000 + i * 4096) | 3,
            );
        }
        // Map VA 0x17000 -> phys 0x1a000 (user stack)
        put(&mut b, 0x4000 + 0x17 * 8, 0x1a000 | 3);
        // Map VA 0x18000 -> phys 0x1b000 (PEB / LDR / DLL name)
        put(&mut b, 0x4000 + 0x18 * 8, 0x1b000 | 3);

        let pe = build_x64_pe_with_two_funcs(
            0x6000,
            ("UserLeaf", 0x1000, 0x1100),
            ("UserCaller", 0x1200, 0x1300),
        );
        b[0x14000..0x1a000].copy_from_slice(&pe);

        // User stack at VA 0x17000 (phys 0x1a000):
        //   rsp0 = 0x17100, ALLOC_SMALL(0x20) -> ret @ 0x17120 = 0x11220 (UserCaller+0x20)
        //   rsp1 = 0x17128, ALLOC_SMALL(0x10) -> ret @ 0x17138 = 0
        put(&mut b, 0x1a120, 0x11220);
        put(&mut b, 0x1a138, 0);

        // PEB at VA 0x18000 (phys 0x1b000) for PID 8 (EPROCESS @ K+0x2000, phys 0xa000, Peb offset 104 = 0x68)
        put(&mut b, 0xa068, 0x18000);
        put(&mut b, 0x1b000, 0x18020); // PEB.Ldr = 0x18020
        put(&mut b, 0x1b020, 0x18040); // Ldr.InLoadOrderModuleList.Flink = 0x18040
        put(&mut b, 0x1b028, 0x18040); // Blink = 0x18040
        put(&mut b, 0x1b040, 0x18020); // entry.Flink = head
        put(&mut b, 0x1b048, 0x18020); // entry.Blink = head
        put(&mut b, 0x1b050, 0x10000); // DllBase = 0x10000
        put(&mut b, 0x1b058, 0x6000); // SizeOfImage = 0x6000
        let dll_name: Vec<u8> = "C:\\Windows\\userapp.dll"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        b[0x1b060..0x1b062].copy_from_slice(&(dll_name.len() as u16).to_le_bytes());
        b[0x1b062..0x1b064].copy_from_slice(&(dll_name.len() as u16).to_le_bytes());
        put(&mut b, 0x1b068, 0x18100);
        b[0x1b100..0x1b100 + dll_name.len()].copy_from_slice(&dll_name);

        // Thread TID 303 on PID 8 with user-mode TrapFrame (SegCs = 0x33)
        put(&mut b, 0xa090, K + 0x3000);
        put(&mut b, 0xa098, K + 0x3000);
        put(&mut b, 0xb000, K + 0x2090);
        put(&mut b, 0xb008, K + 0x2090);
        put(&mut b, 0xb010, 8);
        put(&mut b, 0xb018, 303);
        put(&mut b, 0xb020, 2);
        put(&mut b, 0xb028, K + 0x7200); // TrapFrame
        put(&mut b, 0xf200, 0x11018); // Rip = UserLeaf+0x18
        put(&mut b, 0xf208, 0x17100); // Rsp = 0x17100
        put(&mut b, 0xf210, 0); // Rbp = 0
        put(&mut b, 0xf218, 0x33); // SegCs = user (ring 3)

        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let r = engine
            .callstack(
                &Options {
                    pid: Some(8),
                    tid: Some(303),
                    ..Default::default()
                },
                None,
                &Job::default(),
            )
            .unwrap();
        assert_eq!(r.rows.len(), 2, "{:?} {:?}", r.rows, r.diagnostics);
        assert_eq!(r.rows[0][7], "userapp.dll!UserLeaf+0x18");
        assert_eq!(r.rows[0][8], "context");
        assert!(r.rows[0][9].contains("mode=user"));
        assert_eq!(r.rows[1][7], "userapp.dll!UserCaller+0x20");
        assert_eq!(r.rows[1][8], "unwind_info");
    }
}
