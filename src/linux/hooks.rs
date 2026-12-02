//! Kernel hook surfaces: netfilter hooks, tracepoint probes, ftrace
//! callbacks and loaded eBPF programs.
use super::*;
use crate::bytes::JsonKey as _;

const HOOK_LIMIT: usize = 65536;
/// NF_INET_NUMHOOKS; ARP uses the first three slots.
const INET_HOOKS: [&str; 5] = [
    "PRE_ROUTING",
    "LOCAL_IN",
    "FORWARD",
    "LOCAL_OUT",
    "POST_ROUTING",
];
const ARP_HOOKS: [&str; 3] = ["IN", "OUT", "FORWARD"];

pub(super) fn nf_protocol(family: u64) -> &'static str {
    match family {
        0 => "UNSPEC",
        1 => "INET",
        2 => "IPV4",
        3 => "ARP",
        5 => "NETDEV",
        7 => "BRIDGE",
        10 => "IPV6",
        12 => "DECNET",
        _ => "OTHER",
    }
}
pub(super) fn nf_hook(family: u64, hook: u64) -> String {
    let names: &[&str] = if family == 3 { &ARP_HOOKS } else { &INET_HOOKS };
    usize::try_from(hook)
        .ok()
        .and_then(|index| names.get(index))
        .map_or_else(|| hook.to_string(), |name| (*name).to_string())
}

/// Walk an ISF type description into a compact chain like `["array", "array", "pointer", "nf_hook_entry"]`.
fn isf_type_chain(mut ty: &serde_json::Value) -> Vec<String> {
    let mut chain = Vec::new();
    for _ in 0..8 {
        match ty.key("kind").as_str() {
            Some("array") => {
                chain.push("array".into());
                ty = ty.key("subtype");
            }
            Some("pointer") => {
                chain.push("pointer".into());
                ty = ty.key("subtype");
            }
            Some("struct" | "union" | "base") => {
                if let Some(name) = ty.key("name").as_str() {
                    chain.push(name.into());
                }
                break;
            }
            _ => break,
        }
    }
    chain
}

impl Linux<'_> {
    fn nf_ops_priority(&self, op: u64) -> String {
        self.number(op, "nf_hook_ops", "priority")
            .ok()
            .and_then(|p| u32::try_from(p).ok())
            .map_or_else(|| "-".into(), |p| (p as i32).to_string())
    }

    fn read_nf_hook_list(&self, head: u64, job: &Job) -> Result<Vec<(u64, String)>> {
        let offset = self.isf.offset("nf_hook_ops", "list")?;
        let mut out = Vec::new();
        for op in self.list_objects(head, offset, job)? {
            job.check()?;
            let handler = self.number(op, "nf_hook_ops", "hook")?;
            out.push((handler, self.nf_ops_priority(op)));
        }
        Ok(out)
    }

    /// Linux 4.9–4.14 singly-linked `struct nf_hook_entry *` list.
    fn read_nf_hook_entry_slist(&self, first: u64, job: &Job) -> Result<Vec<(u64, String)>> {
        let has_hook = self.isf.field("nf_hook_entry", "hook").is_ok();
        let has_orig = self.isf.field("nf_hook_entry", "orig_ops").is_ok();
        let has_ops = self.isf.field("nf_hook_entry", "ops").is_ok();
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut entry = first;
        while entry != 0 {
            job.check()?;
            ensure!(
                seen.insert(entry) && seen.len() <= HOOK_LIMIT,
                "nf_hook_entry 单链表循环或超限"
            );
            let orig = if has_orig {
                self.number(entry, "nf_hook_entry", "orig_ops").unwrap_or(0)
            } else {
                0
            };
            let handler = if has_hook {
                self.number(entry, "nf_hook_entry", "hook")?
            } else if orig != 0 {
                self.number(orig, "nf_hook_ops", "hook")?
            } else if has_ops {
                let ops = self.field_address(entry, "nf_hook_entry", "ops")?;
                self.number(ops, "nf_hook_ops", "hook")?
            } else {
                bail!("nf_hook_entry 缺少 hook/orig_ops/ops 字段")
            };
            let priority = if orig != 0 {
                self.nf_ops_priority(orig)
            } else if has_ops {
                self.field_address(entry, "nf_hook_entry", "ops")
                    .map(|ops| self.nf_ops_priority(ops))
                    .unwrap_or_else(|_| "-".into())
            } else {
                "-".into()
            };
            out.push((handler, priority));
            entry = self.number(entry, "nf_hook_entry", "next")?;
        }
        Ok(out)
    }

    /// Linux 4.14+ `struct nf_hook_entries *` array.
    fn read_nf_hook_entries(&self, entries: u64, job: &Job) -> Result<Vec<(u64, String)>> {
        if entries == 0 {
            return Ok(vec![]);
        }
        let n = self.number(entries, "nf_hook_entries", "num_hook_entries")?;
        ensure!(
            usize::try_from(n)? <= HOOK_LIMIT,
            "nf_hook_entries 数量超限"
        );
        let hooks = self.field_address(entries, "nf_hook_entries", "hooks")?;
        let size = self.isf.data.key("user_types")["nf_hook_entry"]
            .key("size")
            .as_u64()
            .context("nf_hook_entry 大小缺失")?;
        // The original nf_hook_ops pointers follow the hooks array.
        let origin = add(hooks, n * size)?;
        let mut out = Vec::new();
        for i in 0..n {
            job.check()?;
            let handler = self.number(add(hooks, i * size)?, "nf_hook_entry", "hook")?;
            let priority = self
                .vm
                .uint(add(origin, i * 8)?, 8)
                .map(|ops| self.nf_ops_priority(ops))
                .unwrap_or_else(|_| "-".into());
            out.push((handler, priority));
        }
        Ok(out)
    }

    /// netfilter: supports <= 4.2 global `nf_hooks`, 4.3–4.16 per-namespace 2D
    /// `netns_nf.hooks` (list_head / nf_hook_entry* / nf_hook_entries*), >= 4.16
    /// per-protocol `hooks_ipv4/...`, and per-NIC NetDev `nf_hooks_ingress`/`nf_hooks_egress`.
    pub(super) fn netfilter(&self, r: &mut Results, job: &Job) -> Result<()> {
        let code = self.code_map(job)?;
        let push = |r: &mut Results,
                    namespace: String,
                    family: u64,
                    hook_name: String,
                    priority: String,
                    handler: u64| {
            let (symbol, owner, reason) = code.describe(handler);
            r.rows.push(vec![
                namespace,
                nf_protocol(family).into(),
                hook_name,
                priority,
                hex(handler),
                symbol,
                owner,
                reason.into(),
            ]);
        };
        let mut supported = false;
        if let Ok(table) = self.isf.address("nf_hooks") {
            supported = true;
            let families = self.isf.data.key("symbols")["nf_hooks"].key("type")["count"]
                .as_u64()
                .context("nf_hooks 缺少协议数")?;
            let hooks = self.isf.data.key("symbols")["nf_hooks"].key("type")["subtype"]
                .key("count")
                .as_u64()
                .context("nf_hooks 缺少 hook 数")?;
            ensure!(families <= 32 && hooks <= 16, "nf_hooks 维度无效");
            let size = self.isf.data.key("user_types")["list_head"]
                .key("size")
                .as_u64()
                .unwrap_or(16);
            for family in 0..families {
                for hook in 0..hooks {
                    job.check()?;
                    let head = add(table, (family * hooks + hook) * size)?;
                    match self.read_nf_hook_list(head, job) {
                        Ok(entries) => {
                            for (handler, priority) in entries {
                                push(
                                    r,
                                    "global".into(),
                                    family,
                                    nf_hook(family, hook),
                                    priority,
                                    handler,
                                );
                            }
                        }
                        Err(e) => partial(r, format!("nf_hooks[{family}][{hook}]"), e),
                    }
                }
            }
        } else if self.isf.field("netns_nf", "hooks_ipv4").is_ok() {
            supported = true;
            for namespace in self.net_namespaces(job)? {
                let nf = self.field_address(namespace, "net", "nf")?;
                for (family, field) in [
                    (2u64, "hooks_ipv4"),
                    (10, "hooks_ipv6"),
                    (3, "hooks_arp"),
                    (7, "hooks_bridge"),
                    (12, "hooks_decnet"),
                ] {
                    if self.isf.field("netns_nf", field).is_err() {
                        continue;
                    }
                    let count = self.isf.field("netns_nf", field)?["type"]
                        .key("count")
                        .as_u64()
                        .context("netns_nf hook 数缺失")?;
                    ensure!(count <= 16, "netns_nf hook 数无效");
                    let base = self.field_address(nf, "netns_nf", field)?;
                    for hook in 0..count {
                        job.check()?;
                        let read = (|| -> Result<Vec<(u64, String)>> {
                            let entries = self.vm.uint(add(base, hook * 8)?, 8)?;
                            self.read_nf_hook_entries(entries, job)
                        })();
                        match read {
                            Ok(hooks) => {
                                for (handler, priority) in hooks {
                                    push(
                                        r,
                                        hex(namespace),
                                        family,
                                        nf_hook(family, hook),
                                        priority,
                                        handler,
                                    );
                                }
                            }
                            Err(e) => {
                                partial(r, format!("netns {namespace:#x} {field}[{hook}]"), e)
                            }
                        }
                    }
                }
            }
        } else if let Ok(hooks_field) = self.isf.field("netns_nf", "hooks") {
            let chain = isf_type_chain(&hooks_field["type"]);
            let mode = match chain
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice()
            {
                ["array", "array", "list_head"] => Some(0u8),
                ["array", "array", "pointer", "nf_hook_entry"] => Some(1u8),
                ["array", "array", "pointer", "nf_hook_entries"] => Some(2u8),
                _ => None,
            };
            if let Some(mode) = mode {
                supported = true;
                let families = hooks_field["type"]
                    .key("count")
                    .as_u64()
                    .context("netns_nf.hooks 缺少协议数")?;
                let hooks = hooks_field["type"]
                    .key("subtype")
                    .key("count")
                    .as_u64()
                    .context("netns_nf.hooks 缺少 hook 数")?;
                ensure!(families <= 32 && hooks <= 16, "netns_nf.hooks 维度无效");
                let elem_size = if mode == 0 {
                    self.isf.data.key("user_types")["list_head"]
                        .key("size")
                        .as_u64()
                        .unwrap_or(16)
                } else {
                    8
                };
                for namespace in self.net_namespaces(job)? {
                    let nf = self.field_address(namespace, "net", "nf")?;
                    let base = self.field_address(nf, "netns_nf", "hooks")?;
                    for family in 0..families {
                        for hook in 0..hooks {
                            job.check()?;
                            let slot = add(base, (family * hooks + hook) * elem_size)?;
                            let read = match mode {
                                0 => self.read_nf_hook_list(slot, job),
                                1 => self
                                    .vm
                                    .uint(slot, 8)
                                    .and_then(|p| self.read_nf_hook_entry_slist(p, job)),
                                _ => self
                                    .vm
                                    .uint(slot, 8)
                                    .and_then(|p| self.read_nf_hook_entries(p, job)),
                            };
                            match read {
                                Ok(entries) => {
                                    for (handler, priority) in entries {
                                        push(
                                            r,
                                            hex(namespace),
                                            family,
                                            nf_hook(family, hook),
                                            priority,
                                            handler,
                                        );
                                    }
                                }
                                Err(e) => partial(
                                    r,
                                    format!("netns {namespace:#x} hooks[{family}][{hook}]"),
                                    e,
                                ),
                            }
                        }
                    }
                }
            }
        }
        // Per-NIC NetDev ingress / egress hooks (Linux 4.2+).
        let has_netdev_hooks = self.isf.field("net", "dev_base_head").is_ok()
            && self.isf.field("net_device", "dev_list").is_ok()
            && (self.isf.field("net_device", "nf_hooks_ingress").is_ok()
                || self.isf.field("net_device", "nf_hooks_egress").is_ok());
        if has_netdev_hooks {
            supported = true;
            match self.net_namespaces(job) {
                Ok(namespaces) => {
                    let dev_list_off = self.isf.offset("net_device", "dev_list")?;
                    let has_name = self.isf.field("net_device", "name").is_ok();
                    let name_len = self.isf.size("net_device", "name").unwrap_or(16).min(128);
                    for namespace in namespaces {
                        job.check()?;
                        let head = match self.field_address(namespace, "net", "dev_base_head") {
                            Ok(h) => h,
                            Err(e) => {
                                partial(r, format!("netns {namespace:#x} dev_base_head"), e);
                                continue;
                            }
                        };
                        let devices = match self.list_objects(head, dev_list_off, job) {
                            Ok(devs) => devs,
                            Err(e) => {
                                partial(r, format!("netns {namespace:#x} dev_base_head"), e);
                                continue;
                            }
                        };
                        for dev in devices {
                            job.check()?;
                            let iface = if has_name {
                                self.field_address(dev, "net_device", "name")
                                    .and_then(|addr| self.kernel_text(addr, name_len))
                                    .unwrap_or_else(|_| hex(dev))
                            } else {
                                hex(dev)
                            };
                            for (field, dir) in [
                                ("nf_hooks_ingress", "INGRESS"),
                                ("nf_hooks_egress", "EGRESS"),
                            ] {
                                let Ok(meta) = self.isf.field("net_device", field) else {
                                    continue;
                                };
                                let chain = isf_type_chain(&meta["type"]);
                                let Ok(slot) = self.field_address(dev, "net_device", field) else {
                                    continue;
                                };
                                let read = match chain
                                    .iter()
                                    .map(String::as_str)
                                    .collect::<Vec<_>>()
                                    .as_slice()
                                {
                                    ["list_head"] => self.read_nf_hook_list(slot, job),
                                    ["pointer", "nf_hook_entry"] => self
                                        .vm
                                        .uint(slot, 8)
                                        .and_then(|p| self.read_nf_hook_entry_slist(p, job)),
                                    ["pointer", "nf_hook_entries"] => self
                                        .vm
                                        .uint(slot, 8)
                                        .and_then(|p| self.read_nf_hook_entries(p, job)),
                                    _ => continue,
                                };
                                match read {
                                    Ok(entries) => {
                                        for (handler, priority) in entries {
                                            push(
                                                r,
                                                hex(namespace),
                                                5,
                                                format!("{dir}({iface})"),
                                                priority,
                                                handler,
                                            );
                                        }
                                    }
                                    Err(e) => partial(
                                        r,
                                        format!("netns {namespace:#x} {iface} {field}"),
                                        e,
                                    ),
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    job.check()?;
                    partial(r, "netdev net_namespaces", e);
                }
            }
        }
        ensure!(
            supported,
            "不支持: 缺少 nf_hooks、netns_nf.hooks* 与 net_device.nf_hooks_ingress"
        );
        Ok(())
    }
    fn net_namespaces(&self, job: &Job) -> Result<Vec<u64>> {
        match self.isf.address("net_namespace_list") {
            Ok(head) => self.list_objects(head, self.isf.offset("net", "list")?, job),
            Err(_) => Ok(vec![self.isf.address("init_net")?]),
        }
    }
    /// tracepoints: probes attached to built-in kernel tracepoints.
    pub(super) fn tracepoints(&self, r: &mut Results, job: &Job) -> Result<()> {
        let start = self
            .isf
            .address("__start___tracepoints_ptrs")
            .context("不支持: 缺少 __start___tracepoints_ptrs")?;
        let stop = self.isf.address("__stop___tracepoints_ptrs")?;
        ensure!(
            start <= stop && (stop - start) / 4 <= HOOK_LIMIT as u64,
            "tracepoint 指针表无效"
        );
        // Since 4.19 (CONFIG_HAVE_ARCH_PREL32_RELOCATIONS), __start___tracepoints_ptrs
        // holds 32-bit signed place-relative offsets (`typedef const int tracepoint_ptr_t`).
        let relative = self.isf.data.key("metadata")["zero"]
            .key("tracepoint_relative")
            .as_bool()
            .unwrap_or_else(|| {
                let subtype = &self.isf.data.key("symbols")["__start___tracepoints_ptrs"]
                    .key("type")
                    .key("subtype");
                subtype.key("kind").as_str() == Some("base")
                    && self.isf.type_size(subtype).ok() == Some(4)
            });
        let width = if relative { 4 } else { 8 };
        let code = self.code_map(job)?;
        let size = self.isf.data.key("user_types")["tracepoint_func"]
            .key("size")
            .as_u64()
            .context("tracepoint_func 大小缺失")?;
        for slot in (start..stop).step_by(width) {
            job.check()?;
            let read = (|| -> Result<()> {
                let point = if relative {
                    slot.wrapping_add_signed(i64::from(
                        u32::try_from(self.vm.uint(slot, 4)?)? as i32
                    ))
                } else {
                    self.vm.uint(slot, 8)?
                };
                let funcs = self.number(point, "tracepoint", "funcs")?;
                if funcs == 0 {
                    return Ok(());
                }
                let name = self.kernel_text(self.number(point, "tracepoint", "name")?, 256)?;
                for i in 0..HOOK_LIMIT as u64 {
                    let entry = add(funcs, i * size)?;
                    let handler = self.number(entry, "tracepoint_func", "func")?;
                    if handler == 0 {
                        break;
                    }
                    let (symbol, owner, reason) = code.describe(handler);
                    let prio = if self.isf.field("tracepoint_func", "prio").is_ok() {
                        self.signed_field(entry, "tracepoint_func", "prio")
                            .map(|p| p.to_string())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    r.rows.push(vec![
                        name.clone(),
                        hex(handler),
                        symbol,
                        owner,
                        reason.into(),
                        prio,
                    ]);
                }
                Ok(())
            })();
            if let Err(e) = read {
                job.check()?;
                partial(r, format!("tracepoint slot {slot:#x}"), e);
            }
        }
        Ok(())
    }
    /// ftrace: registered ftrace_ops callbacks.
    pub(super) fn ftrace(&self, r: &mut Results, job: &Job) -> Result<()> {
        let head = self
            .isf
            .address("ftrace_ops_list")
            .context("不支持: 缺少 ftrace_ops_list")?;
        let end = self.isf.address("ftrace_list_end").unwrap_or(0);
        let code = self.code_map(job)?;
        let mut ops = self.vm.uint(head, 8)?;
        let mut seen = HashSet::new();
        let has_flags = self.isf.field("ftrace_ops", "flags").is_ok();
        while ops != 0 && ops != end {
            job.check()?;
            ensure!(
                seen.insert(ops) && seen.len() <= HOOK_LIMIT,
                "ftrace_ops 链表循环或超限"
            );
            let handler = self.number(ops, "ftrace_ops", "func")?;
            let (symbol, owner, reason) = code.describe(handler);
            let flags = if has_flags {
                self.number(ops, "ftrace_ops", "flags")
                    .map(decode_ftrace_flags)
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let hooked = self.ftrace_hooked_symbols(ops, &code, job);
            r.rows.push(vec![
                hex(ops),
                hex(handler),
                symbol,
                owner,
                reason.into(),
                flags,
                hooked,
            ]);
            ops = self.number(ops, "ftrace_ops", "next")?;
        }
        Ok(())
    }

    fn ftrace_hooked_symbols(
        &self,
        ops: u64,
        code: &super::kernel::CodeMap<'_>,
        job: &Job,
    ) -> String {
        let Ok(func_hash) = self.number(ops, "ftrace_ops", "func_hash") else {
            return String::new();
        };
        if func_hash == 0 {
            return String::new();
        }
        let Ok(filter_hash) = self.number(func_hash, "ftrace_ops_hash", "filter_hash") else {
            return String::new();
        };
        if filter_hash == 0 {
            return String::new();
        }
        let Ok(size_bits) = self.number(filter_hash, "ftrace_hash", "size_bits") else {
            return String::new();
        };
        if size_bits > 16 {
            return String::new();
        }
        let Ok(buckets) = self.number(filter_hash, "ftrace_hash", "buckets") else {
            return String::new();
        };
        if buckets == 0 {
            return String::new();
        }
        let Ok(hlist_offset) = self.isf.offset("ftrace_func_entry", "hlist") else {
            return String::new();
        };
        let Ok(ptr_size) = usize::try_from(
            self.isf.data.key("base_types")["pointer"]
                .key("size")
                .as_u64()
                .unwrap_or(8),
        ) else {
            return String::new();
        };
        let bucket_count = 1u64 << size_bits;
        let mut names = Vec::new();
        let mut seen = HashSet::new();
        for i in 0..bucket_count {
            if job.check().is_err() || names.len() >= 32 {
                break;
            }
            let Ok(head_addr) = add(buckets, i * ptr_size as u64) else {
                break;
            };
            let Ok(mut node) = self.vm.uint(head_addr, ptr_size) else {
                continue;
            };
            let mut steps = 0usize;
            while node != 0 && seen.insert(node) && steps < 256 && names.len() < 32 {
                steps += 1;
                let Some(entry) = node.checked_sub(hlist_offset) else {
                    break;
                };
                if let Ok(ip) = self.number(entry, "ftrace_func_entry", "ip")
                    && ip != 0
                {
                    let (sym, _, _) = code.describe(ip);
                    if !sym.is_empty() && sym != "-" {
                        names.push(sym);
                    } else {
                        names.push(hex(ip));
                    }
                }
                node = self.vm.uint(node, ptr_size).unwrap_or(0);
            }
        }
        names.join(", ")
    }
    /// perf_events: events each process and thread owns, their PMU, overflow handler,
    /// and any attached eBPF program (`event.prog -> aux.ksym.name / aux.name`).
    pub(super) fn perf_events(&self, job: &Job) -> Result<Results> {
        self.require(&[
            ("task_struct", "perf_event_list"),
            ("perf_event", "owner_entry"),
            ("perf_event", "attr"),
            ("perf_event_attr", "type"),
            ("perf_event_attr", "config"),
        ])?;
        let (mut r, leaders) = self.tasks(Plugin::PerfEvents, job)?;
        let code = self.code_map(job)?;
        let offset = self.isf.offset("perf_event", "owner_entry")?;
        let handler_field = self.isf.field("perf_event", "overflow_handler").is_ok();
        let has_pmu =
            self.isf.field("perf_event", "pmu").is_ok() && self.isf.field("pmu", "name").is_ok();
        let has_prog = self.isf.field("perf_event", "prog").is_ok();
        let has_threads = self.isf.field("task_struct", "thread_group").is_ok()
            || (self.isf.field("task_struct", "signal").is_ok()
                && self.isf.field("signal_struct", "thread_head").is_ok()
                && self.isf.field("task_struct", "thread_node").is_ok());
        let mut seen_tasks = HashSet::new();
        let mut all_tasks: Vec<(u64, String, String)> = Vec::new();
        for task in leaders {
            job.check()?;
            if seen_tasks.insert(task.address) {
                all_tasks.push((task.address, task.pid.clone(), task.name.clone()));
            }
            if has_threads {
                match self.thread_nodes(task.address, job) {
                    Ok(nodes) => {
                        for node in nodes {
                            if !seen_tasks.insert(node) {
                                continue;
                            }
                            let tid = self
                                .number(node, "task_struct", "pid")
                                .map(|n| n.to_string())
                                .unwrap_or_else(|_| task.pid.clone());
                            let comm = self
                                .field_address(node, "task_struct", "comm")
                                .and_then(|a| self.kernel_text(a, 16))
                                .unwrap_or_else(|_| task.name.clone());
                            all_tasks.push((node, tid, comm));
                        }
                    }
                    Err(e) => {
                        job.check()?;
                        partial(&mut r, format!("PID {} thread_group", task.pid), e);
                    }
                }
            }
        }
        for (task_addr, task_pid, task_name) in all_tasks {
            job.check()?;
            let read = (|| -> Result<()> {
                let head = self.field_address(task_addr, "task_struct", "perf_event_list")?;
                for event in self.list_objects(head, offset, job)? {
                    job.check()?;
                    let attr = self.field_address(event, "perf_event", "attr")?;
                    let handler = if handler_field {
                        self.number(event, "perf_event", "overflow_handler")?
                    } else {
                        0
                    };
                    let (symbol, owner, reason) = if handler == 0 {
                        ("-".into(), "-".into(), "NoOverflowHandler")
                    } else {
                        code.describe(handler)
                    };
                    let pmu_name = if has_pmu
                        && let Ok(pmu) = self.number(event, "perf_event", "pmu")
                        && pmu != 0
                        && let Ok(name_ptr) = self.number(pmu, "pmu", "name")
                        && name_ptr != 0
                    {
                        self.kernel_text(name_ptr, 64).unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let (prog_name, prog_addr) = if has_prog
                        && let Ok(prog) = self.number(event, "perf_event", "prog")
                        && prog != 0
                    {
                        let name = self.perf_event_bpf_name(prog);
                        (name, hex(prog))
                    } else {
                        (String::new(), String::new())
                    };
                    r.rows.push(vec![
                        task_pid.clone(),
                        task_name.clone(),
                        hex(event),
                        self.number(attr, "perf_event_attr", "type")?.to_string(),
                        format!("{:#x}", self.number(attr, "perf_event_attr", "config")?),
                        hex(handler),
                        symbol,
                        owner,
                        reason.into(),
                        pmu_name,
                        prog_name,
                        prog_addr,
                    ]);
                }
                Ok(())
            })();
            if let Err(e) = read {
                job.check()?;
                partial(&mut r, format!("PID {task_pid} perf_event_list"), e);
            }
        }
        Ok(r)
    }

    fn perf_event_bpf_name(&self, prog: u64) -> String {
        let Ok(aux) = self.number(prog, "bpf_prog", "aux") else {
            return String::new();
        };
        if aux == 0 {
            return String::new();
        }
        if let Ok(ksym_name) = self.field_address(aux, "bpf_prog_aux", "ksym.name")
            && let Ok(full) = self.kernel_text(ksym_name, 512)
            && !full.is_empty()
        {
            return full;
        }
        if let Ok(short_addr) = self.field_address(aux, "bpf_prog_aux", "name")
            && let Ok(short) = self.kernel_text(short_addr, 64)
        {
            return short;
        }
        String::new()
    }
    /// ebpf: programs indexed by `prog_idr`.
    pub(super) fn ebpf(&self, r: &mut Results, job: &Job) -> Result<()> {
        let idr = self
            .isf
            .address("prog_idr")
            .context("不支持: 缺少 prog_idr（内核早于 4.13 或未启用 BPF syscall）")?;
        let xa = self.field_address(idr, "idr", "idr_rt")?;
        let types = self.isf.data.key("enums")["bpf_prog_type"]
            .key("constants")
            .as_object()
            .cloned()
            .unwrap_or_default();
        for program in self.xarray_entries(xa, job)? {
            job.check()?;
            let read = (|| -> Result<Vec<String>> {
                let aux = self.number(program, "bpf_prog", "aux")?;
                let kind = self.number(program, "bpf_prog", "type")?;
                let name = types
                    .iter()
                    .find(|(_, value)| value.as_u64() == Some(kind))
                    .map_or_else(|| kind.to_string(), |(name, _)| name.clone());
                let tag = if let Ok(tag_addr) = self.field_address(program, "bpf_prog", "tag") {
                    let mut raw = [0u8; 8];
                    if self.vm.read(tag_addr, &mut raw).is_ok() {
                        raw.iter().map(|b| format!("{b:02x}")).collect()
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                Ok(vec![
                    self.number(aux, "bpf_prog_aux", "id")?.to_string(),
                    self.string(aux, "bpf_prog_aux", "name")?,
                    name,
                    hex(program),
                    hex(self.number(program, "bpf_prog", "bpf_func")?),
                    tag,
                ])
            })();
            match read {
                Ok(row) => r.rows.push(row),
                Err(e) => partial(r, format!("bpf_prog {program:#x}"), e),
            }
        }
        Ok(())
    }
}

fn decode_ftrace_flags(flags: u64) -> String {
    const NAMES: &[(u64, &str)] = &[
        (1 << 0, "ENABLED"),
        (1 << 1, "DYNAMIC"),
        (1 << 2, "SAVE_REGS"),
        (1 << 3, "SAVE_REGS_IF_SUPPORTED"),
        (1 << 4, "RECURSION"),
        (1 << 5, "STUB"),
        (1 << 6, "INITIALIZED"),
        (1 << 7, "DELETED"),
        (1 << 8, "ADD"),
        (1 << 9, "REMOVE"),
        (1 << 10, "IPMODIFY"),
        (1 << 11, "PID"),
        (1 << 12, "RCU"),
        (1 << 13, "TRACE_ARRAY"),
        (1 << 14, "PERMANENT"),
        (1 << 15, "DIRECT"),
    ];
    let parts: Vec<&str> = NAMES
        .iter()
        .filter_map(|&(bit, name)| (flags & bit != 0).then_some(name))
        .collect();
    if parts.is_empty() {
        format!("{flags:#x}")
    } else {
        parts.join("|")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::tests::{engine, fixture, image};
    use serde_json::json;
    fn put(bytes: &mut [u8], address: usize, value: u64) {
        bytes[address..address + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn u64_field(offset: u64) -> serde_json::Value {
        json!({"offset":offset,"type":{"kind":"base","name":"u64"}})
    }
    /// Kernel text 0x18000..0x19000 with a "handler" symbol and no modules.
    fn kernel() -> (Vec<u8>, crate::symbols::Isf) {
        let (mut bytes, mut isf) = fixture();
        for (name, address) in [
            ("_stext", 0x18000),
            ("_etext", 0x19000),
            ("handler", 0x18000),
            ("modules", 0x31000),
        ] {
            isf.data["symbols"][name] = json!({"address":address});
        }
        isf.data["user_types"]["module"] = json!({"size":128,"fields":{
            "list":{"offset":0,"type":{"kind":"struct","name":"list_head"}},
        }});
        put(&mut bytes, 0x31000, 0x31000);
        put(&mut bytes, 0x31008, 0x31000);
        (bytes, isf)
    }

    #[test]
    fn perf_events_list_owned_events_and_attribute_handlers() {
        let (mut b, mut isf) = kernel();
        let task = &mut isf.data["user_types"]["task_struct"];
        task["size"] = json!(176);
        task["fields"]["perf_event_list"] =
            json!({"offset":160,"type":{"kind":"struct","name":"list_head"}});
        isf.data["user_types"]["perf_event"] = json!({"size":64,"fields":{
            "owner_entry":{"offset":0,"type":{"kind":"struct","name":"list_head"}},
            "attr":{"offset":16,"type":{"kind":"struct","name":"perf_event_attr"}},
            "overflow_handler":u64_field(40),
        }});
        isf.data["user_types"]["perf_event_attr"] =
            json!({"size":16,"fields":{"type":u64_field(0),"config":u64_field(8)}});
        // init (0xa000) owns one event with a hooked handler; kth owns none.
        for (head, first) in [(0xa0a0usize, 0x36000u64), (0xa1a0, 0xa1a0)] {
            put(&mut b, head, first);
            put(&mut b, head + 8, first);
        }
        put(&mut b, 0x36000, 0xa0a0);
        put(&mut b, 0x36008, 0xa0a0);
        put(&mut b, 0x36010, 4);
        put(&mut b, 0x36018, 0x3c);
        put(&mut b, 0x36028, 0x1f000);
        let im = image(&b);
        let r = engine(&im, &isf)
            .run(Plugin::PerfEvents, &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        assert_eq!(&r.rows[0][..5], ["1", "init", &hex(0x36000), "4", "0x3c"]);
        assert_eq!(r.rows[0][8], "OutsideKnownExecutableRanges");
    }
    #[test]
    fn hook_names_follow_netfilter_numbering() {
        assert_eq!(nf_protocol(2), "IPV4");
        assert_eq!(nf_hook(2, 1), "LOCAL_IN");
        assert_eq!(nf_hook(3, 1), "OUT");
        assert_eq!(nf_hook(10, 7), "7");
    }
    #[test]
    fn legacy_nf_hooks_report_priority_and_owner() {
        let (mut b, mut isf) = kernel();
        isf.data["symbols"]["nf_hooks"] = json!({"address":0x32000,"type":{"kind":"array","count":3,"subtype":{"kind":"array","count":5,"subtype":{"kind":"struct","name":"list_head"}}}});
        isf.data["base_types"]["int"] = json!({"size":4,"signed":true});
        isf.data["user_types"]["nf_hook_ops"] = json!({"size":40,"fields":{
            "list":{"offset":0,"type":{"kind":"struct","name":"list_head"}},
            "hook":u64_field(16),
            "priority":{"offset":24,"type":{"kind":"base","name":"int"}},
        }});
        // Every list head is empty except IPV4 (family 2) LOCAL_IN (hook 1).
        for i in 0..15 {
            let head = 0x32000 + i * 16;
            put(&mut b, head, head as u64);
            put(&mut b, head + 8, head as u64);
        }
        let head = 0x32000 + (2 * 5 + 1) * 16;
        put(&mut b, head, 0x33000);
        put(&mut b, head + 8, 0x33000);
        put(&mut b, 0x33000, head as u64);
        put(&mut b, 0x33008, head as u64);
        put(&mut b, 0x33010, 0x1f000);
        b[0x33018..0x3301c].copy_from_slice(&(-200i32).to_le_bytes());
        let im = image(&b);
        let r = engine(&im, &isf)
            .run(Plugin::Netfilter, &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(
            r.rows,
            [[
                "global",
                "IPV4",
                "LOCAL_IN",
                "-200",
                &hex(0x1f000),
                "_etext+0x6000",
                "[unknown]",
                "OutsideKnownExecutableRanges"
            ]
            .map(String::from)
            .to_vec()]
        );
    }
    #[test]
    fn tracepoint_probes_ftrace_ops_and_unsupported_layouts() {
        let (mut b, mut isf) = kernel();
        isf.data["symbols"]["__start___tracepoints_ptrs"] = json!({"address":0x34000});
        isf.data["symbols"]["__stop___tracepoints_ptrs"] = json!({"address":0x34010});
        isf.data["user_types"]["tracepoint"] =
            json!({"size":32,"fields":{"name":u64_field(0),"funcs":u64_field(8)}});
        isf.data["user_types"]["tracepoint_func"] =
            json!({"size":16,"fields":{"func":u64_field(0)}});
        put(&mut b, 0x34000, 0x34100); // probed tracepoint
        put(&mut b, 0x34008, 0x34200); // no probes
        put(&mut b, 0x34100, 0x34300);
        put(&mut b, 0x34108, 0x34400);
        b[0x34300..0x3430c].copy_from_slice(b"sched_switch");
        put(&mut b, 0x34400, 0x18040);
        put(&mut b, 0x34410, 0x1f000);
        let im = image(&b);
        let r = engine(&im, &isf)
            .run(Plugin::Tracepoints, &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        let rows: Vec<_> = r
            .rows
            .iter()
            .map(|row| (row[0].as_str(), row[4].as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("sched_switch", "KernelText"),
                ("sched_switch", "OutsideKnownExecutableRanges")
            ]
        );
        isf.data["symbols"]["ftrace_ops_list"] = json!({"address":0x35000});
        isf.data["symbols"]["ftrace_list_end"] = json!({"address":0x35800});
        isf.data["user_types"]["ftrace_ops"] =
            json!({"size":16,"fields":{"func":u64_field(0),"next":u64_field(8)}});
        put(&mut b, 0x35000, 0x35100);
        put(&mut b, 0x35100, 0x18080);
        put(&mut b, 0x35108, 0x35800);
        let im = image(&b);
        let r = engine(&im, &isf)
            .run(Plugin::Ftrace, &Job::default())
            .unwrap();
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0][2], "handler+0x80");
        for plugin in [Plugin::Ebpf, Plugin::Netfilter] {
            let e = engine(&im, &isf).run(plugin, &Job::default()).unwrap_err();
            assert!(format!("{e:#}").contains("不支持"), "{plugin:?}");
        }
    }

    #[test]
    fn tracepoints_auto_detect_prel32_int_array_slots() {
        let (mut b, mut isf) = kernel();
        isf.data["base_types"]["int"] = json!({"size":4,"signed":true,"endian":"little"});
        isf.data["symbols"]["__start___tracepoints_ptrs"] = json!({
            "address": 0x34000,
            "type": {"kind": "array", "count": 0, "subtype": {"kind": "base", "name": "int"}}
        });
        isf.data["symbols"]["__stop___tracepoints_ptrs"] = json!({
            "address": 0x34008,
            "type": {"kind": "array", "count": 0, "subtype": {"kind": "base", "name": "int"}}
        });
        isf.data["user_types"]["tracepoint"] =
            json!({"size":32,"fields":{"name":u64_field(0),"funcs":u64_field(8)}});
        isf.data["user_types"]["tracepoint_func"] =
            json!({"size":16,"fields":{"func":u64_field(0)}});
        // slot 0x34000 + 0x100 = 0x34100; slot 0x34004 + 0x1fc = 0x34200
        b[0x34000..0x34004].copy_from_slice(&0x100i32.to_le_bytes());
        b[0x34004..0x34008].copy_from_slice(&0x1fci32.to_le_bytes());
        put(&mut b, 0x34100, 0x34300);
        put(&mut b, 0x34108, 0x34400);
        b[0x34300..0x3430c].copy_from_slice(b"sched_switch");
        put(&mut b, 0x34400, 0x18040);
        let im = image(&b);
        let r = engine(&im, &isf)
            .run(Plugin::Tracepoints, &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0][0], "sched_switch");
        assert_eq!(r.rows[0][4], "KernelText");
    }

    #[test]
    fn netfilter_enumerates_netdev_ingress_and_4_9_entry_slist() {
        let (mut b, mut isf) = kernel();
        isf.data["base_types"]["int"] = json!({"size":4,"signed":true});
        isf.data["symbols"]["init_net"] = json!({"address":0x32000});
        isf.data["user_types"]["net"] = json!({"size":64,"fields":{
            "nf":{"offset":0,"type":{"kind":"struct","name":"netns_nf"}},
            "dev_base_head":{"offset":32,"type":{"kind":"struct","name":"list_head"}},
        }});
        isf.data["user_types"]["netns_nf"] = json!({"size":32,"fields":{
            "hooks":{"offset":0,"type":{"kind":"array","count":3,"subtype":{"kind":"array","count":1,"subtype":{"kind":"pointer","subtype":{"kind":"struct","name":"nf_hook_entry"}}}}}
        }});
        isf.data["user_types"]["nf_hook_entry"] = json!({"size":32,"fields":{
            "next":u64_field(0),
            "hook":u64_field(8),
            "orig_ops":u64_field(16),
        }});
        isf.data["user_types"]["nf_hook_ops"] = json!({"size":32,"fields":{
            "hook":u64_field(0),
            "priority":{"offset":8,"type":{"kind":"base","name":"int"}},
        }});
        isf.data["user_types"]["net_device"] = json!({"size":64,"fields":{
            "dev_list":{"offset":0,"type":{"kind":"struct","name":"list_head"}},
            "name":{"offset":16,"type":{"kind":"array","count":16,"subtype":{"kind":"base","name":"char"}}},
            "nf_hooks_ingress":{"offset":32,"type":{"kind":"pointer","subtype":{"kind":"struct","name":"nf_hook_entry"}}},
        }});
        // netns_nf.hooks[2][0] -> nf_hook_entry @ 0x33000 -> handler 0x18010, orig_ops @ 0x33100 (prio -100)
        put(&mut b, 0x32000 + 16, 0x33000);
        put(&mut b, 0x33000, 0);
        put(&mut b, 0x33008, 0x18010);
        put(&mut b, 0x33010, 0x33100);
        b[0x33108..0x3310c].copy_from_slice(&(-100i32).to_le_bytes());

        // init_net.dev_base_head -> net_device "eth0" @ 0x34000 with nf_hooks_ingress -> 0x34100 (hook 0x1f000)
        put(&mut b, 0x32020, 0x34000);
        put(&mut b, 0x32028, 0x34000);
        put(&mut b, 0x34000, 0x32020);
        put(&mut b, 0x34008, 0x32020);
        b[0x34010..0x34014].copy_from_slice(b"eth0");
        put(&mut b, 0x34020, 0x34100);
        put(&mut b, 0x34100, 0);
        put(&mut b, 0x34108, 0x1f000);
        put(&mut b, 0x34110, 0x33100);

        let im = image(&b);
        let r = engine(&im, &isf)
            .run(Plugin::Netfilter, &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 2, "rows={:?}", r.rows);
        assert_eq!(&r.rows[0][1..4], ["IPV4", "PRE_ROUTING", "-100"]);
        assert_eq!(r.rows[0][7], "KernelText");
        assert_eq!(&r.rows[1][1..4], ["NETDEV", "INGRESS(eth0)", "-100"]);
        assert_eq!(r.rows[1][7], "OutsideKnownExecutableRanges");
    }

    #[test]
    fn perf_events_extracts_pmu_and_ebpf_program_from_worker_thread() {
        let (mut b, mut isf) = kernel();
        let task = &mut isf.data["user_types"]["task_struct"];
        task["size"] = json!(208);
        task["fields"]["perf_event_list"] =
            json!({"offset":160,"type":{"kind":"struct","name":"list_head"}});
        task["fields"]["group_leader"] = u64_field(176);
        task["fields"]["thread_group"] =
            json!({"offset":184,"type":{"kind":"struct","name":"list_head"}});
        isf.data["user_types"]["perf_event"] = json!({"size":64,"fields":{
            "owner_entry":{"offset":0,"type":{"kind":"struct","name":"list_head"}},
            "attr":{"offset":16,"type":{"kind":"struct","name":"perf_event_attr"}},
            "overflow_handler":u64_field(40),
            "pmu":u64_field(48),
            "prog":u64_field(56),
        }});
        isf.data["user_types"]["perf_event_attr"] =
            json!({"size":16,"fields":{"type":u64_field(0),"config":u64_field(8)}});
        isf.data["user_types"]["pmu"] = json!({"size":8,"fields":{"name":u64_field(0)}});
        isf.data["user_types"]["bpf_prog"] = json!({"size":8,"fields":{"aux":u64_field(0)}});
        isf.data["user_types"]["bpf_prog_aux"] = json!({"size":64,"fields":{
            "name":{"offset":0,"type":{"kind":"array","count":16,"subtype":{"kind":"base","name":"char"}}},
            "ksym":{"offset":16,"type":{"kind":"struct","name":"bpf_ksym"}},
        }});
        isf.data["user_types"]["bpf_ksym"] = json!({"size":48,"fields":{
            "name":{"offset":0,"type":{"kind":"array","count":48,"subtype":{"kind":"base","name":"char"}}},
        }});

        // init (0xa000) & kth (0xa100) 空 perf_event_list；init 的子线程 0xa200 挂载一个带 eBPF prog 的 kprobe perf_event。
        for (addr, head) in [(0xa000usize, 0xa0a0usize), (0xa100, 0xa1a0)] {
            put(&mut b, head, head as u64);
            put(&mut b, head + 8, head as u64);
            put(&mut b, addr + 176, addr as u64);
            put(&mut b, addr + 184, (addr + 184) as u64);
            put(&mut b, addr + 192, (addr + 184) as u64);
        }
        // 子线程 0xa200 加入 init 的 thread_group。
        put(&mut b, 0xa0b8, 0xa2b8);
        put(&mut b, 0xa0c0, 0xa2b8);
        put(&mut b, 0xa2b8, 0xa0b8);
        put(&mut b, 0xa2c0, 0xa0b8);
        put(&mut b, 0xa210, 42); // pid/tid
        put(&mut b, 0xa218, 1); // tgid
        b[0xa228..0xa22e].copy_from_slice(b"worker");
        put(&mut b, 0xa2b0, 0xa000); // group_leader
        // worker.perf_event_list -> 0x36000
        put(&mut b, 0xa2a0, 0x36000);
        put(&mut b, 0xa2a8, 0x36000);
        put(&mut b, 0x36000, 0xa2a0);
        put(&mut b, 0x36008, 0xa2a0);
        put(&mut b, 0x36010, 6); // type
        put(&mut b, 0x36018, 0x1); // config
        put(&mut b, 0x36028, 0x18010); // overflow_handler
        put(&mut b, 0x36030, 0x36100); // pmu
        put(&mut b, 0x36038, 0x36200); // prog
        put(&mut b, 0x36100, 0x36120); // pmu.name ptr
        b[0x36120..0x36126].copy_from_slice(b"kprobe");
        put(&mut b, 0x36200, 0x36300); // prog.aux
        b[0x36300..0x36309].copy_from_slice(b"hide_proc");
        b[0x36310..0x36324].copy_from_slice(b"bpf_prog_1234_hide_p");

        let im = image(&b);
        let r = engine(&im, &isf)
            .run(Plugin::PerfEvents, &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0][0], "42");
        assert_eq!(r.rows[0][1], "worker");
        assert_eq!(r.rows[0][9], "kprobe");
        assert_eq!(r.rows[0][10], "bpf_prog_1234_hide_p");
        assert_eq!(r.rows[0][11], hex(0x36200));
    }

    #[test]
    fn perf_events_walks_linux_6_7_signal_thread_head_worker_threads() {
        let (mut b, mut isf) = kernel();
        // Linux 6.7+ 布局：无 task_struct.thread_group，改用 signal->thread_head + task_struct.thread_node。
        let task = &mut isf.data["user_types"]["task_struct"];
        task["size"] = json!(208);
        task["fields"]["perf_event_list"] =
            json!({"offset":160,"type":{"kind":"struct","name":"list_head"}});
        task["fields"]["signal"] = u64_field(176);
        task["fields"]["thread_node"] =
            json!({"offset":184,"type":{"kind":"struct","name":"list_head"}});
        isf.data["user_types"]["signal_struct"] = json!({"size":16,"fields":{
            "thread_head":{"offset":0,"type":{"kind":"struct","name":"list_head"}},
        }});
        isf.data["user_types"]["perf_event"] = json!({"size":64,"fields":{
            "owner_entry":{"offset":0,"type":{"kind":"struct","name":"list_head"}},
            "attr":{"offset":16,"type":{"kind":"struct","name":"perf_event_attr"}},
            "overflow_handler":u64_field(40),
            "pmu":u64_field(48),
            "prog":u64_field(56),
        }});
        isf.data["user_types"]["perf_event_attr"] =
            json!({"size":16,"fields":{"type":u64_field(0),"config":u64_field(8)}});
        isf.data["user_types"]["pmu"] = json!({"size":8,"fields":{"name":u64_field(0)}});

        // init (0xa000) -> signal @ 0x35000 -> thread_head 包含 leader(0xa000) 与 worker(0xa200)
        // kth (0xa100) -> signal @ 0x35100 -> thread_head 仅含 kth(0xa100)
        put(&mut b, 0xa0a0, 0xa0a0);
        put(&mut b, 0xa0a8, 0xa0a0);
        put(&mut b, 0xa1a0, 0xa1a0);
        put(&mut b, 0xa1a8, 0xa1a0);
        put(&mut b, 0xa0b0, 0x35000);
        put(&mut b, 0xa1b0, 0x35100);
        // init signal thread_head (0x35000) <-> init.thread_node (0xa0b8) <-> worker.thread_node (0xa2b8)
        put(&mut b, 0x35000, 0xa0b8);
        put(&mut b, 0x35008, 0xa2b8);
        put(&mut b, 0xa0b8, 0xa2b8);
        put(&mut b, 0xa0c0, 0x35000);
        put(&mut b, 0xa2b8, 0x35000);
        put(&mut b, 0xa2c0, 0xa0b8);
        // kth signal thread_head (0x35100) <-> kth.thread_node (0xa1b8)
        put(&mut b, 0x35100, 0xa1b8);
        put(&mut b, 0x35108, 0xa1b8);
        put(&mut b, 0xa1b8, 0x35100);
        put(&mut b, 0xa1c0, 0x35100);

        // worker task @ 0xa200
        put(&mut b, 0xa210, 77);
        put(&mut b, 0xa218, 1);
        b[0xa228..0xa22f].copy_from_slice(b"worker6");
        put(&mut b, 0xa2a0, 0x36000);
        put(&mut b, 0xa2a8, 0x36000);
        put(&mut b, 0x36000, 0xa2a0);
        put(&mut b, 0x36008, 0xa2a0);
        put(&mut b, 0x36010, 2);
        put(&mut b, 0x36018, 0x5);
        put(&mut b, 0x36028, 0x18010);
        put(&mut b, 0x36030, 0x36100);
        put(&mut b, 0x36100, 0x36120);
        b[0x36120..0x3612a].copy_from_slice(b"tracepoint");

        let im = image(&b);
        let r = engine(&im, &isf)
            .run(Plugin::PerfEvents, &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0][0], "77");
        assert_eq!(r.rows[0][1], "worker6");
        assert_eq!(r.rows[0][9], "tracepoint");
    }

    #[test]
    fn netfilter_netdev_propagates_net_namespaces_error_as_partial() {
        let (mut b, mut isf) = kernel();
        isf.data["symbols"]["net_namespace_list"] = json!({"address": 0x32000});
        isf.data["user_types"]["net"] = json!({"size": 48, "fields": {
            "list": {"offset": 0, "type": {"kind": "struct", "name": "list_head"}},
            "dev_base_head": {"offset": 16, "type": {"kind": "struct", "name": "list_head"}},
        }});
        isf.data["user_types"]["net_device"] = json!({"size": 48, "fields": {
            "dev_list": {"offset": 0, "type": {"kind": "struct", "name": "list_head"}},
            "nf_hooks_ingress": {"offset": 32, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "nf_hook_entries"}}},
        }});
        // 破坏 net_namespace_list 的反向指针，确保错误不会被静默吞掉。
        put(&mut b, 0x32000, 0x32000);
        put(&mut b, 0x32008, 0xdeadbeef);

        let im = image(&b);
        let r = engine(&im, &isf)
            .run(Plugin::Netfilter, &Job::default())
            .unwrap();
        assert!(!r.complete);
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.contains("netdev net_namespaces")),
            "diagnostics={:?}",
            r.diagnostics
        );
    }
}
