use super::*;
#[derive(Clone, Debug)]
/// Symbol-derived layout facts for resolving a VAD's backing file.
pub(super) struct VadLayout {
    pub(super) direct_control: bool,
    fast_ref: bool,
    mask: u64,
}
#[derive(Clone, Debug)]
pub(crate) struct VadRegion {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) rwx: String,
    pub(crate) protection: String,
    pub(crate) private: bool,
    pub(crate) path: String,
}

#[derive(Default)]
pub(super) struct Vad {
    pub address: u64,
    pub start: u64,
    pub end: u64,
    pub protection: u64,
    pub private: bool,
    pub path: String,
    pub tag: String,
    pub parent: Option<u64>,
    pub commit_charge: Option<u64>,
}
pub(super) struct VadNode {
    pub address: u64,
    pub parent: Option<u64>,
    pub left: Option<u64>,
    pub right: Option<u64>,
    pub start: u64,
    pub end: u64, // exclusive internally; VadWalk renders the inclusive last byte
    pub tag: String,
}
#[derive(Default, serde::Serialize)]
pub(super) struct VadWalkCoverage {
    pub visited: usize,
    pub yielded: usize,
    pub stopped: bool,
}
struct VadTree<'a> {
    root: u64,
    offset: u64,
    node_type: &'a str,
    children: [&'static str; 2],
}
impl Windows<'_> {
    /// The native PEB, or `None` when `EPROCESS.Peb` was read and is zero.
    ///
    /// Minimal processes (Registry, MemCompression, Secure System) never have a
    /// user-mode PEB, and a process in teardown has released it; that is a read
    /// fact about the process, not a missing page, so it is not a diagnostic.
    pub(super) fn peb(&self, p: &Process) -> Result<Option<u64>> {
        let peb = self.number(p.address, "_EPROCESS", "Peb")?;
        Ok((peb != 0).then_some(peb))
    }
    pub(super) fn cmdline(&self, p: &Process, r: &mut Results) -> Result<()> {
        if p.pid <= 4 {
            return Ok(());
        }
        let native = (|| -> Result<Option<String>> {
            let vm = self.process_memory(p)?;
            let Some(peb) = self.peb(p)? else {
                return Ok(None);
            };
            let params = vm.number(peb, "_PEB", "ProcessParameters")?;
            vm.unicode(add(
                params,
                self.vm
                    .isf
                    .offset("_RTL_USER_PROCESS_PARAMETERS", "CommandLine")?,
            )?)
            .map(Some)
        })();
        match native {
            Ok(Some(command)) => r.rows.push(vec![
                p.pid.to_string(),
                p.name.clone(),
                command,
                "native".into(),
            ]),
            Ok(None) => {}
            Err(e) => Self::issue(r, format!("PID {} native command", p.pid), e),
        }
        match self.wow64_peb(p) {
            Ok(Some(peb)) => match self.wow64_command(p, peb) {
                Ok(command) => r.rows.push(vec![
                    p.pid.to_string(),
                    p.name.clone(),
                    command,
                    "wow64".into(),
                ]),
                Err(e) => Self::issue(r, format!("PID {} WOW64 command", p.pid), e),
            },
            Ok(None) => {}
            Err(e) => Self::issue(r, format!("PID {} WOW64 PEB", p.pid), e),
        }
        Ok(())
    }
    pub(super) fn dlls(
        &self,
        p: &Process,
        job: &Job,
        result: &mut Results,
    ) -> Result<Vec<(u64, u64, String, String)>> {
        self.dlls_partial(p, job, Some(result))
    }
    pub(super) fn dlls_partial(
        &self,
        p: &Process,
        job: &Job,
        result: Option<&mut Results>,
    ) -> Result<Vec<(u64, u64, String, String)>> {
        let mut scratch = self.result(Plugin::WinDlllist);
        let r = result.unwrap_or(&mut scratch);
        let mut out = match self.native_dlls_partial(p, job, Some(r)) {
            Ok(out) => out,
            Err(e) => {
                Self::issue(r, format!("PID {} native DLL", p.pid), e);
                Vec::new()
            }
        };
        match self.wow64_peb(p) {
            Ok(Some(peb)) => match self.wow64_dlls(p, peb, job, r) {
                Ok(dlls) => out.extend(dlls),
                Err(e) => Self::issue(r, format!("PID {} WOW64 DLL", p.pid), e),
            },
            Ok(None) => {}
            Err(e) => Self::issue(r, format!("PID {} WOW64 PEB", p.pid), e),
        }
        Ok(out)
    }
    fn native_dlls_partial(
        &self,
        p: &Process,
        job: &Job,
        mut result: Option<&mut Results>,
    ) -> Result<Vec<(u64, u64, String, String)>> {
        if p.pid <= 4 {
            return Ok(Vec::new());
        }
        let vm = self.process_memory(p)?;
        let Some(peb) = self.peb(p)? else {
            return Ok(Vec::new());
        };
        let ldr = vm.number(peb, "_PEB", "Ldr")?;
        let head = add(
            ldr,
            self.vm
                .isf
                .offset("_PEB_LDR_DATA", "InLoadOrderModuleList")?,
        )?;
        let offset = self
            .vm
            .isf
            .offset("_LDR_DATA_TABLE_ENTRY", "InLoadOrderLinks")?;
        let mut previous = head;
        let mut node = vm.pointer(head)?;
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        while node != head {
            job.check()?;
            let step = (|| -> Result<()> {
                ensure!(
                    seen.insert(node) && seen.len() <= MAX_OBJECTS,
                    "DLL 链表循环或超限"
                );
                ensure!(
                    vm.pointer(add(node, vm.pointer_size() as u64)?)? == previous,
                    "DLL 双向链表损坏"
                );
                let address = node.checked_sub(offset).context("DLL 地址下溢")?;
                out.push((
                    vm.number(address, "_LDR_DATA_TABLE_ENTRY", "DllBase")?,
                    vm.number(address, "_LDR_DATA_TABLE_ENTRY", "SizeOfImage")?,
                    vm.unicode(add(
                        address,
                        self.vm.isf.offset("_LDR_DATA_TABLE_ENTRY", "FullDllName")?,
                    )?)?,
                    "native".into(),
                ));
                previous = node;
                node = vm.pointer(node)?;
                Ok(())
            })();
            if let Err(e) = step {
                match result.as_deref_mut() {
                    Some(r) => {
                        Self::issue(r, format!("PID {} DLL {node:#x}", p.pid), e);
                        return Ok(out);
                    }
                    None => return Err(e),
                }
            }
        }
        if vm.pointer(add(head, vm.pointer_size() as u64)?)? != previous {
            match result {
                Some(r) => Self::issue(r, format!("PID {} DLL", p.pid), "DLL 链表未闭合"),
                None => bail!("DLL 链表未闭合"),
            }
        }
        Ok(out)
    }
    pub(super) fn dlllist(
        &self,
        p: &Process,
        options: &Options,
        r: &mut Results,
        job: &Job,
    ) -> Result<()> {
        let vm = self.process_memory(p)?;
        let mut native_meta: std::collections::HashMap<u64, (String, String)> =
            std::collections::HashMap::new();
        if let Ok(Some(peb)) = self.peb(p)
            && let Ok(ldr) = vm.number(peb, "_PEB", "Ldr")
            && ldr != 0
            && let Ok(head) = add(
                ldr,
                self.vm
                    .isf
                    .offset("_PEB_LDR_DATA", "InLoadOrderModuleList")
                    .unwrap_or(0),
            )
            && let Ok(offset) = self
                .vm
                .isf
                .offset("_LDR_DATA_TABLE_ENTRY", "InLoadOrderLinks")
        {
            let mut node = vm.pointer(head).unwrap_or(head);
            let mut seen = HashSet::new();
            while node != head && seen.insert(node) && seen.len() <= MAX_OBJECTS {
                if let Some(addr) = node.checked_sub(offset)
                    && let Ok(base) = vm.number(addr, "_LDR_DATA_TABLE_ENTRY", "DllBase")
                {
                    let load_count = vm
                        .number(addr, "_LDR_DATA_TABLE_ENTRY", "ObsoleteLoadCount")
                        .or_else(|_| vm.number(addr, "_LDR_DATA_TABLE_ENTRY", "LoadCount"))
                        .map(|n| n.to_string())
                        .unwrap_or_default();
                    let load_time = vm
                        .number(addr, "_LDR_DATA_TABLE_ENTRY", "LoadTime")
                        .ok()
                        .map(filetime)
                        .unwrap_or_default();
                    native_meta.insert(base, (load_count, load_time));
                }
                match vm.pointer(node) {
                    Ok(next) => node = next,
                    Err(_) => break,
                }
            }
        }
        let needle = options.name_filter.as_deref().filter(|s| !s.is_empty());
        let needle_lower = needle
            .filter(|_| options.ignore_case)
            .map(str::to_ascii_lowercase);
        for (base, size, path, view) in self.dlls_partial(p, job, Some(r))? {
            if let Some(needle) = needle {
                let matched = match &needle_lower {
                    Some(lower) => path.to_ascii_lowercase().contains(lower),
                    None => path.contains(needle),
                };
                if !matched {
                    continue;
                }
            }
            let (load_count, load_time) = if view == "native" {
                native_meta.get(&base).cloned().unwrap_or_default()
            } else {
                (String::new(), String::new())
            };
            r.rows.push(vec![
                p.pid.to_string(),
                p.name.clone(),
                hex(base),
                size.to_string(),
                path,
                view,
                load_count,
                load_time,
            ]);
        }
        Ok(())
    }
    /// windows.vadyarascan: every VAD of one process searched for `pattern`.
    #[cfg(test)]
    pub(super) fn vad_pattern_scan(
        &self,
        p: &Process,
        pattern: &crate::pattern::Pattern,
        r: &mut Results,
        job: &Job,
    ) -> Result<bool> {
        self.vad_yara_scan(
            p,
            &crate::yara::YaraSpec::Pattern(Box::new(pattern.clone())),
            r,
            job,
        )
    }

    /// windows.vadyarascan: every VAD of one process scanned with YARA-X rules or literal patterns.
    #[cfg(test)]
    pub(super) fn vad_yara_scan(
        &self,
        p: &Process,
        spec: &crate::yara::YaraSpec,
        r: &mut Results,
        job: &Job,
    ) -> Result<bool> {
        let mut scanner = spec.scanner();
        self.vad_yara_scan_with_scanner(p, &mut scanner, r, job)
    }

    pub(super) fn vad_yara_scan_with_scanner(
        &self,
        p: &Process,
        scanner: &mut crate::yara::YaraScanner<'_>,
        r: &mut Results,
        job: &Job,
    ) -> Result<bool> {
        use crate::pattern::HIT_LIMIT;
        use crate::yara::StopReason;

        let vm = self.process_memory(p)?;
        let mut budget = 256 * 1024 * 1024u64;
        let mut unreadable = 0u64;
        let mut stop_reason = None;
        // Keep the readable part of a damaged VAD tree, as vadinfo does.
        for v in self.vads_partial(p, job, Some(r))? {
            job.check()?;
            if v.end.saturating_sub(v.start) > crate::pattern::REGION_LIMIT {
                Self::issue(
                    r,
                    format!("PID {} VAD {:#x}", p.pid, v.start),
                    "区域超过 1 GiB，未扫描",
                );
                continue;
            }
            let scan = crate::yara::scan_region_sparse_with_scanner(
                scanner,
                v.start,
                v.end,
                &mut budget,
                HIT_LIMIT.saturating_sub(r.rows.len()),
                job,
                |at, out| vm.read(at, out),
                |at, limit| vm.absent_end(at, limit),
            )?;
            unreadable += scan.unreadable;
            for hit in scan.hits {
                r.rows.push(vec![
                    p.pid.to_string(),
                    p.name.clone(),
                    hit.rule,
                    hit.component,
                    hex(hit.address),
                    hex(v.start),
                    protection(v.protection),
                    v.path.clone(),
                    crate::pattern::context(&hit.bytes),
                ]);
            }
            if let Some(reason) = scan.stop_reason {
                stop_reason = Some(reason);
                Self::issue(
                    r,
                    format!("PID {} VAD {:#x}", p.pid, v.start),
                    reason.diagnostic(),
                );
                break;
            }
        }
        // Unscanned pages mean an absent match proves nothing.
        if unreadable > 0 {
            Self::issue(
                r,
                format!("PID {}", p.pid),
                format!("{unreadable} 个页不可读，未扫描"),
            );
        }
        job.check()?;
        Ok(stop_reason == Some(StopReason::HitLimit))
    }
    fn vad_tree(&self, p: &Process) -> Result<VadTree<'_>> {
        let isf = self.vm.isf;
        let root_addr = self.field(p.address, "_EPROCESS", "VadRoot")?;
        let root_field = isf.field("_EPROCESS", "VadRoot")?;
        let root = if *root_field["type"].key("kind") == "pointer" {
            self.vm.pointer(root_addr)?
        } else {
            let ty = root_field["type"]
                .key("name")
                .as_str()
                .unwrap_or("_RTL_AVL_TREE");
            let field = if isf.has_field(ty, "Root") {
                "Root"
            } else {
                "BalancedRoot.RightChild"
            };
            self.number(root_addr, ty, field)?
        };
        let (offset, node_type) = if let Ok(field) = isf.field("_MMVAD_SHORT", "VadNode") {
            (
                isf.offset("_MMVAD_SHORT", "VadNode")?,
                field["type"]
                    .key("name")
                    .as_str()
                    .context("VAD node 缺少类型")?,
            )
        } else {
            (0, "_MMVAD_SHORT")
        };
        let children = if isf.has_field(node_type, "Left") {
            ["Left", "Right"]
        } else {
            ["LeftChild", "RightChild"]
        };
        Ok(VadTree {
            root,
            offset,
            node_type,
            children,
        })
    }
    /// The shared tag/range walk used by scanners and link inspection. Unrelated
    /// file/protection fields never prevent a readable VAD from being visited.
    pub(super) fn walk_tagged_vads(
        &self,
        p: &Process,
        r: &mut Results,
        job: &Job,
        mut visit: impl FnMut(VadNode, &mut Results) -> Result<bool>,
    ) -> Result<VadWalkCoverage> {
        let tree = self.vad_tree(p)?;
        let parent = [("ParentValue", !3), ("u1.Parent", !3), ("Parent", u64::MAX)]
            .into_iter()
            .find(|(f, _)| self.vm.isf.has_field(tree.node_type, f));
        let high = self.vm.isf.has_field("_MMVAD_SHORT", "StartingVpnHigh");
        let mut stack = vec![(tree.root, 0usize)];
        let mut seen = HashSet::new();
        let mut coverage = VadWalkCoverage::default();
        while let Some((node, depth)) = stack.pop() {
            job.check()?;
            if node == 0 {
                continue;
            }
            coverage.visited += 1;
            let read = (|| -> Result<Option<VadNode>> {
                ensure!(
                    self.vm.kernel(node)
                        && seen.insert(node)
                        && seen.len() <= MAX_OBJECTS
                        && depth <= 100,
                    "VAD 节点地址/循环/深度/数量无效"
                );
                let address = node.checked_sub(tree.offset).context("VAD 地址下溢")?;
                let mut tag = [0; 4];
                let tag_address = address
                    .checked_sub(if self.vm.pointer_size() == 8 { 12 } else { 4 })
                    .context("VAD tag 地址下溢")?;
                let tag_read = self.vm.read(tag_address, &mut tag);
                let recognized = tag_read.is_ok()
                    && tag.starts_with(b"Vad")
                    && std::str::from_utf8(&tag).is_ok();
                ensure!(recognized || depth == 0, "VAD pool tag 无法验证");
                let mut links = [None, None];
                // Right first on the stack gives the reference's left-first traversal.
                for index in [1, 0] {
                    let field = *tree.children.at(index)?;
                    match self.number(node, tree.node_type, field) {
                        Ok(child) => {
                            *links.at_mut(index)? = Some(child);
                            if child == 0 {
                                continue;
                            }
                            if let Some((parent, mask)) = parent {
                                match self.number(child, tree.node_type, parent) {
                                    Ok(value) if value & mask == node => (),
                                    value => Self::issue(
                                        r,
                                        format!("PID {} VAD {node:#x} {field}", p.pid),
                                        format!(
                                            "父指针不可读或不一致；继续验证带 tag 的子节点: {value:?}"
                                        ),
                                    ),
                                }
                            }
                            stack.push((child, depth + 1));
                        }
                        Err(error) => {
                            Self::issue(r, format!("PID {} VAD {node:#x} {field}", p.pid), error)
                        }
                    }
                }
                if !recognized {
                    Self::issue(
                        r,
                        format!("PID {} VAD root {node:#x}", p.pid),
                        "根节点无有效 tag，仅遍历其子节点",
                    );
                    return Ok(None);
                }
                let mut start = self.number(address, "_MMVAD_SHORT", "StartingVpn")?;
                let mut end = self.number(address, "_MMVAD_SHORT", "EndingVpn")?;
                if high {
                    start |= self.number(address, "_MMVAD_SHORT", "StartingVpnHigh")? << 32;
                    end |= self.number(address, "_MMVAD_SHORT", "EndingVpnHigh")? << 32;
                }
                let start = start.checked_mul(4096).context("VAD 地址溢出")?;
                let end = end
                    .checked_add(1)
                    .and_then(|n| n.checked_mul(4096))
                    .context("VAD 地址溢出")?;
                ensure!(start < end && end <= 0x0000_8000_0000_0000, "VAD 范围无效");
                let parent = parent.and_then(|(field, mask)| {
                    self.number(node, tree.node_type, field)
                        .ok()
                        .map(|n| n & mask)
                });
                Ok(Some(VadNode {
                    address,
                    parent,
                    left: links[0],
                    right: links[1],
                    start,
                    end,
                    tag: String::from_utf8_lossy(&tag).into_owned(),
                }))
            })();
            match read {
                Ok(Some(node)) => {
                    coverage.yielded += 1;
                    if !visit(node, r)? {
                        coverage.stopped = true;
                        break;
                    }
                }
                Ok(None) => (),
                Err(error) => {
                    job.check()?;
                    Self::issue(r, format!("PID {} VAD {node:#x}", p.pid), error);
                }
            }
            if seen.len() >= MAX_OBJECTS {
                Self::issue(r, format!("PID {} VAD", p.pid), "节点数量达到上限");
                coverage.stopped = true;
                break;
            }
        }
        Ok(coverage)
    }
    pub(super) fn vad_scan_ranges(
        &self,
        p: &Process,
        r: &mut Results,
        job: &Job,
    ) -> Result<Vec<(u64, u64)>> {
        let mut ranges = Vec::new();
        self.walk_tagged_vads(p, r, job, |node, _| {
            ranges.push((node.start, node.end));
            Ok(true)
        })?;
        Ok(ranges)
    }
    pub(super) fn vad_walk(&self, options: &Options, job: &Job) -> Result<Results> {
        ensure!(options.pids.len() <= 4096, "PID 列表超过 4096 项");
        let pids: std::collections::BTreeSet<u64> = options
            .pids
            .iter()
            .copied()
            .chain(options.pid)
            .map(u64::from)
            .collect();
        let mut result = self.result(Plugin::WinVadWalk);
        let (processes, diagnostics) = self.processes_partial(job)?;
        result.complete &= diagnostics.is_empty();
        result.diagnostics.extend(diagnostics);
        let mut text_bytes = 0usize;
        let mut stopped = false;
        let mut reports = Vec::new();
        for process in processes
            .into_iter()
            .filter(|p| pids.is_empty() || pids.contains(&p.pid))
        {
            job.check()?;
            let mut missing_parents = 0;
            let read = self.walk_tagged_vads(&process, &mut result, job, |node, r| {
                let pointer = |value: Option<u64>| value.map(hex).unwrap_or_else(|| "N/A".into());
                if node.parent.is_none() {
                    missing_parents += 1;
                }
                let row = vec![
                    process.pid.to_string(),
                    process.name.clone(),
                    hex(node.address),
                    pointer(node.parent),
                    pointer(node.left),
                    pointer(node.right),
                    hex(node.start),
                    hex(node.end - 1),
                    node.tag,
                ];
                let size = row.iter().map(String::len).sum::<usize>();
                if r.rows.len() >= MAX_OBJECTS || text_bytes + size > 128 * 1024 * 1024 {
                    stopped = true;
                    return Ok(false);
                }
                text_bytes += size;
                r.rows.push(row);
                Ok(true)
            });
            match read {
                Ok(coverage)=>reports.push(serde_json::json!({"pid":process.pid,"coverage":coverage,"unavailable_parent_fields":missing_parents})),
                Err(error)=>{job.check()?;Self::issue(&mut result,format!("PID {} VAD",process.pid),error);}
            }
            if missing_parents > 0 {
                Self::issue(
                    &mut result,
                    format!("PID {} VAD", process.pid),
                    format!("{missing_parents} 个父字段不可读或布局缺失；保留范围与其他链接"),
                );
            }
            if reports.len() >= 65536 {
                stopped = true;
            }
            if stopped {
                Self::issue(
                    &mut result,
                    "VAD 输出",
                    "行数/文本/覆盖记录达到上限，保留已读取前缀",
                );
                break;
            }
        }
        *result.kernel_identity.key_mut("vad_walk")? = serde_json::json!({"pids":pids,"end_is_inclusive":true,"tag_validation":true,"max_depth":100,"max_nodes_per_process":MAX_OBJECTS,"max_output_rows":MAX_OBJECTS,"max_text_bytes":128*1024*1024,"stopped":stopped,"processes":reports});
        Ok(result)
    }
    pub(super) fn vads(&self, p: &Process, job: &Job) -> Result<Vec<Vad>> {
        self.vads_partial(p, job, None)
    }
    /// Collect one process's VAD ranges and append any partial/truncation diagnostics
    /// for inspector region annotation.
    pub(crate) fn inspect_process_vads(
        &self,
        p: &Process,
        job: &Job,
        diagnostics: &mut Vec<String>,
    ) -> Result<Vec<VadRegion>> {
        const LIMIT: usize = 65_536;
        let mut dummy = self.result(Plugin::WinVadinfo);
        let vads = match self.vads_partial(p, job, Some(&mut dummy)) {
            Ok(vads) => vads,
            Err(err) => {
                job.check()?;
                diagnostics.push(format!("进程 VAD 标注失败: {err:#}"));
                return Ok(Vec::new());
            }
        };
        if !dummy.diagnostics.is_empty() {
            diagnostics.push(format!(
                "进程 VAD 标注部分缺失 ({} 条): {}",
                dummy.diagnostics.len(),
                dummy
                    .diagnostics
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        if vads.len() > LIMIT {
            diagnostics.push(format!(
                "进程 VAD 标注达到上限 {LIMIT} 条（共 {} 条，其余区间未载入）",
                vads.len()
            ));
        }
        let mut out = Vec::with_capacity(vads.len().min(LIMIT));
        for v in vads.into_iter().take(LIMIT) {
            job.check()?;
            if v.start < v.end {
                let rwx = match v.protection & 7 {
                    1 => "r--",
                    2 => "--x",
                    3 => "r-x",
                    4 | 5 => "rw-",
                    6 | 7 => "rwx",
                    _ => "---",
                };
                out.push(VadRegion {
                    start: v.start,
                    end: v.end,
                    rwx: rwx.to_owned(),
                    protection: protection(v.protection),
                    private: v.private,
                    path: v.path,
                });
            }
        }
        Ok(out)
    }
    pub(super) fn vads_partial(
        &self,
        p: &Process,
        job: &Job,
        result: Option<&mut Results>,
    ) -> Result<Vec<Vad>> {
        self.vads_partial_order(p, job, result, false)
    }
    /// PESymbols resolves the first matching instance in root/left/right order.
    /// Other consumers retain address order; validation is shared unchanged.
    pub(super) fn vads_partial_order(
        &self,
        p: &Process,
        job: &Job,
        mut result: Option<&mut Results>,
        tree_order: bool,
    ) -> Result<Vec<Vad>> {
        let isf = self.vm.isf;
        let tree = self.vad_tree(p)?;
        let (root, offset, node_type, children) =
            (tree.root, tree.offset, tree.node_type, tree.children);
        // Layout probes are properties of the symbol file, not of the node, so
        // they are resolved once instead of once per VAD.
        let parent_field = ["ParentValue", "u1.Parent"]
            .into_iter()
            .find(|field| isf.has_field(node_type, field));
        let high_vpn = isf.has_field("_MMVAD_SHORT", "StartingVpnHigh");
        let path_layout = self.vad_layout();
        let children = if tree_order {
            [children[1], children[0]]
        } else {
            children
        };
        let mut stack = vec![root];
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        while let Some(node) = stack.pop() {
            job.check()?;
            if node == 0 {
                continue;
            }
            let parsed = (|| -> Result<Vad> {
                ensure!(
                    self.vm.kernel(node) && seen.insert(node) && seen.len() <= MAX_OBJECTS,
                    "VAD 节点无效/循环/超限"
                );
                for f in children {
                    match self.number(node, node_type, f) {
                        Ok(child) => {
                            let valid = (|| -> Result<()> {
                                if child != 0
                                    && let Some(parent) = parent_field
                                {
                                    ensure!(
                                        self.number(child, node_type, parent)? & !3 == node,
                                        "VAD 子节点父指针不一致"
                                    );
                                }
                                Ok(())
                            })();
                            match valid {
                                Ok(()) => stack.push(child),
                                Err(e) => match result.as_deref_mut() {
                                    Some(r) => Self::issue(
                                        r,
                                        format!("PID {} VAD {node:#x} {f}", p.pid),
                                        e,
                                    ),
                                    None => return Err(e),
                                },
                            }
                        }
                        Err(e) => match result.as_deref_mut() {
                            Some(r) => {
                                Self::issue(r, format!("PID {} VAD {node:#x} {f}", p.pid), e)
                            }
                            None => return Err(e),
                        },
                    }
                }
                let address = node.checked_sub(offset).context("VAD 地址下溢")?;
                let mut start = self.number(address, "_MMVAD_SHORT", "StartingVpn")?;
                let mut end = self.number(address, "_MMVAD_SHORT", "EndingVpn")?;
                if high_vpn {
                    start |= self.number(address, "_MMVAD_SHORT", "StartingVpnHigh")? << 32;
                    end |= self.number(address, "_MMVAD_SHORT", "EndingVpnHigh")? << 32;
                }
                let start = start.checked_mul(4096).context("VAD 地址溢出")?;
                let end = end
                    .checked_add(1)
                    .and_then(|n| n.checked_mul(4096))
                    .context("VAD 地址溢出")?;
                ensure!(start < end && end <= 0x0000_8000_0000_0000, "VAD 范围无效");
                let flags = self.field(address, "_MMVAD_SHORT", "u")?;
                let protection = self.number(flags, "_MMVAD_FLAGS", "Protection")?;
                let private = self.number(flags, "_MMVAD_FLAGS", "PrivateMemory")? != 0;
                let path = if private {
                    String::new()
                } else {
                    match self.vad_path(address, &path_layout) {
                        Ok(mut path) => {
                            if let Some(end) = path.find('\0') {
                                match result.as_deref_mut() {
                                    Some(r) => Self::issue(
                                        r,
                                        format!("PID {} VAD {node:#x} file", p.pid),
                                        "VAD 文件名含 NUL，已截断损坏尾部",
                                    ),
                                    None => bail!("VAD 文件名含 NUL"),
                                }
                                path.truncate(end);
                            }
                            path
                        }
                        Err(e) => match result.as_deref_mut() {
                            Some(r) => {
                                Self::issue(r, format!("PID {} VAD {node:#x} file", p.pid), e);
                                String::new()
                            }
                            None => return Err(e),
                        },
                    }
                };
                let tag_back = if self.vm.pointer_size() == 4 {
                    4u64
                } else {
                    12u64
                };
                let tag = address
                    .checked_sub(tag_back)
                    .and_then(|t| {
                        let mut raw = [0u8; 4];
                        self.vm.read(t, &mut raw).ok()?;
                        raw.iter()
                            .all(|&b| b.is_ascii_graphic() || b == b' ')
                            .then(|| String::from_utf8_lossy(&raw).into_owned())
                    })
                    .unwrap_or_default();
                let parent = self
                    .number(address, "_MMVAD_SHORT", "VadNode.ParentValue")
                    .or_else(|_| self.number(address, "_MMVAD_SHORT", "ParentValue"))
                    .map(|v| v & !3)
                    .or_else(|_| self.number(address, "_MMVAD_SHORT", "Parent"))
                    .ok()
                    .filter(|&v| v != 0);
                let commit_charge = self
                    .field(address, "_MMVAD_SHORT", "u1")
                    .and_then(|u1| self.number(u1, "_MMVAD_FLAGS1", "CommitCharge"))
                    .or_else(|_| self.number(flags, "_MMVAD_FLAGS", "CommitCharge"))
                    .ok();
                Ok(Vad {
                    address,
                    start,
                    end,
                    protection,
                    private,
                    path,
                    tag,
                    parent,
                    commit_charge,
                })
            })();
            match parsed {
                Ok(vad) => out.push(vad),
                Err(e) => match result.as_deref_mut() {
                    Some(r) => Self::issue(r, format!("PID {} VAD {node:#x}", p.pid), e),
                    None => return Err(e),
                },
            }
            if seen.len() >= MAX_OBJECTS {
                break;
            }
        }
        if !tree_order {
            out.sort_by_key(|v| v.start);
        }
        let mut ordered: Vec<_> = out.iter().collect();
        if tree_order {
            ordered.sort_by_key(|v| v.start);
        }
        if !ordered
            .windows(2)
            .all(|v| matches!(v, [a, b] if a.end <= b.start))
        {
            match result {
                Some(r) => Self::issue(r, format!("PID {} VAD", p.pid), "VAD 范围重叠"),
                None => bail!("VAD 范围重叠"),
            }
        }
        Ok(out)
    }
    /// How the VAD and control-area layouts describe their file, resolved once
    /// per plugin run rather than once per VAD.
    ///
    /// These are properties of the symbol file; probing them per VAD costs a
    /// full ISF resolution each time.
    pub(super) fn vad_layout(&self) -> VadLayout {
        let direct_control = self.vm.isf.has_field("_MMVAD", "ControlArea");
        let fast_ref = self
            .vm
            .isf
            .field("_CONTROL_AREA", "FilePointer")
            .map(|field| field["type"].key("kind") != "pointer")
            .unwrap_or(false);
        VadLayout {
            direct_control,
            fast_ref,
            mask: if self.vm.pointer_size() == 4 { !7 } else { !15 },
        }
    }
    pub(super) fn vad_control_and_file(
        &self,
        address: u64,
        layout: &VadLayout,
    ) -> Result<(u64, u64)> {
        let control = if layout.direct_control {
            self.number(address, "_MMVAD", "ControlArea")?
        } else {
            let subsection = self.number(address, "_MMVAD", "Subsection")?;
            if subsection == 0 {
                return Ok((0, 0));
            }
            self.number(subsection, "_SUBSECTION", "ControlArea")?
        };
        if control == 0 {
            return Ok((0, 0));
        }
        ensure!(self.vm.kernel(control), "无效 VAD ControlArea");
        let file_ref = self.field(control, "_CONTROL_AREA", "FilePointer")?;
        let file = if layout.fast_ref {
            self.number(file_ref, "_EX_FAST_REF", "Object")? & layout.mask
        } else {
            self.vm.pointer(file_ref)?
        };
        if file != 0 {
            ensure!(self.vm.kernel(file), "无效 VAD 文件指针");
        }
        Ok((control, file))
    }
    fn vad_path(&self, address: u64, layout: &VadLayout) -> Result<String> {
        let (_, file) = self.vad_control_and_file(address, layout)?;
        if file == 0 {
            return Ok(String::new());
        }
        self.vm
            .unicode(self.field(file, "_FILE_OBJECT", "FileName")?)
    }
    /// Scanner view: validate pool tags/ranges and retain parent-link warnings.
    /// Unlike structural listing, an inconsistent back link does not hide a readable subtree.
    pub(super) fn tagged_vads_with_paths(
        &self,
        p: &Process,
        r: &mut Results,
        job: &Job,
    ) -> Result<Vec<Vad>> {
        let layout = self.vad_layout();
        let mut vads = Vec::new();
        let mut bytes = 0usize;
        self.walk_tagged_vads(p, r, job, |node, r| {
            let short = matches!(node.tag.as_str(), "VadS" | "VadF");
            let path = if short {
                String::new()
            } else {
                match self.vad_path(node.address, &layout) {
                    Ok(path) => path,
                    Err(e) => {
                        Self::issue(r, format!("PID {} VAD {:#x} file", p.pid, node.address), e);
                        String::new()
                    }
                }
            };
            bytes += std::mem::size_of::<Vad>() + path.len();
            if bytes > 128 * 1024 * 1024 {
                Self::issue(
                    r,
                    format!("PID {} VAD", p.pid),
                    "扫描 VAD 路径视图达到 128 MiB 上限",
                );
                return Ok(false);
            }
            vads.push(Vad {
                address: node.address,
                start: node.start,
                end: node.end,
                protection: 0,
                private: short,
                path,
                tag: node.tag.clone(),
                parent: node.parent,
                commit_charge: None,
            });
            Ok(true)
        })?;
        Ok(vads)
    }
    pub(super) fn vad_result(
        &self,
        p: &Process,
        plugin: Plugin,
        options: &Options,
        r: &mut Results,
        job: &Job,
    ) -> Result<()> {
        let mut total_dumped = 0u64;
        self.vad_result_with_dump(p, plugin, options, None, &mut total_dumped, r, job)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn vad_result_with_dump(
        &self,
        p: &Process,
        plugin: Plugin,
        options: &Options,
        dump: Option<&DumpOptions>,
        total_dumped: &mut u64,
        r: &mut Results,
        job: &Job,
    ) -> Result<()> {
        use std::io::Write;
        let vm = self.process_memory(p)?;
        let arch = Architecture::from_isf(self.vm.isf).unwrap_or_default();
        // Every row repeats the same PID and name, and protection only has 32
        // possible spellings; build them once instead of per row.
        let pid = p.pid.to_string();
        let mut skipped_empty = 0u64;
        let mut protections: std::collections::HashMap<u64, String> =
            std::collections::HashMap::new();
        for v in self.vads_partial(p, job, Some(r))? {
            job.check()?;
            let protection = protections
                .entry(v.protection)
                .or_insert_with(|| protection(v.protection))
                .clone();
            if plugin == Plugin::WinVadinfo {
                if !options.vma_addresses.is_empty()
                    && !options
                        .vma_addresses
                        .iter()
                        .any(|&addr| v.start <= addr && addr < v.end)
                {
                    continue;
                }
                r.rows.push(vec![
                    pid.clone(),
                    p.name.clone(),
                    hex(v.start),
                    hex(v.end),
                    protection,
                    v.private.to_string(),
                    v.path,
                    hex(v.address),
                    v.tag,
                    v.parent.map(hex).unwrap_or_default(),
                    v.commit_charge.map(|c| c.to_string()).unwrap_or_default(),
                ]);
                continue;
            }
            let base_prot = v.protection & 7;
            let executable = matches!(base_prot, 2 | 3 | 6 | 7);
            if !executable {
                continue;
            }
            // Normal file-backed DLL/EXE mappings use PAGE_EXECUTE_WRITECOPY (7);
            // skip them just like Volatility 3 to avoid flooding every process with clean images.
            if !v.private && base_prot == 7 {
                continue;
            }
            let writable = matches!(base_prot, 6 | 7);
            let dirty_page = if !writable {
                vad_first_dirty_page(&vm, v.start, v.end, job)?
            } else {
                None
            };
            if !writable && !v.private && dirty_page.is_none() {
                continue;
            }
            let Some((preview_addr, preview)) =
                malfind_preview(&vm, v.start, v.end, dirty_page, job)?
            else {
                skipped_empty += 1;
                continue;
            };
            let disasm_arch = if arch == Architecture::X64 && p.wow64 {
                Architecture::X86
            } else {
                arch
            };
            let disasm = disassemble_windows_malfind(preview_addr, &preview, disasm_arch);
            let file_output = if let Some(dump_opts) = dump {
                let size = v.end.saturating_sub(v.start);
                if total_dumped
                    .checked_add(size)
                    .is_some_and(|n| n <= crate::dump::MAX_DUMP_BYTES)
                {
                    let written = (|| -> Result<String> {
                        crate::dump::directory(&dump_opts.directory)?;
                        let mut tmp = tempfile::NamedTempFile::new_in(&dump_opts.directory)?;
                        let mut offset = 0u64;
                        let mut buf = vec![0u8; 65536];
                        let mut missing = 0u64;
                        while offset < size {
                            job.check()?;
                            let chunk = usize::try_from((size - offset).min(4096))?;
                            if vm.read(v.start + offset, buf.at_mut(..chunk)?).is_err() {
                                buf.at_mut(..chunk)?.fill(0);
                                missing += 1;
                            }
                            tmp.write_all(buf.at(..chunk)?)?;
                            offset += chunk as u64;
                        }
                        if missing > 0 {
                            Self::issue(
                                r,
                                format!("PID {} malfind VAD {:#x}", p.pid, v.start),
                                format!("{missing} 页不可读，导出已补零"),
                            );
                        }
                        tmp.as_file().sync_all()?;
                        let filename = format!("pid.{}.vad.{:#x}-{:#x}.dmp", p.pid, v.start, v.end);
                        let target = dump_opts.directory.join(&filename);
                        tmp.persist_noclobber(&target).map_err(|e| e.error)?;
                        *total_dumped += size;
                        Ok(filename)
                    })();
                    match written {
                        Ok(name) => name,
                        Err(e) => {
                            Self::issue(r, format!("PID {} malfind 导出 {:#x}", p.pid, v.start), e);
                            "Error outputting file".into()
                        }
                    }
                } else {
                    Self::issue(
                        r,
                        format!("PID {} malfind 导出 {:#x}", p.pid, v.start),
                        "超过 256 MiB 累计导出上限，已跳过",
                    );
                    "Error outputting file".into()
                }
            } else {
                "Disabled".into()
            };
            let mut reason = if writable {
                "Writable executable region".to_string()
            } else if let Some(dp) = dirty_page {
                if v.private {
                    format!("Private executable region; Dirty RX page @ {dp:#x}")
                } else {
                    format!("Dirty RX page @ {dp:#x}")
                }
            } else {
                "Private executable region".to_string()
            };
            if let Some(note) = malfind_header_note(&preview) {
                reason.push_str("; ");
                reason.push_str(note);
            }
            r.rows.push(vec![
                pid.clone(),
                p.name.clone(),
                hex(v.start),
                hex(v.end),
                protection,
                reason,
                preview
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                disasm,
                file_output,
            ]);
        }
        if skipped_empty > 0
            && let Some(obj) = r.kernel_identity.as_object_mut()
        {
            let prev = obj
                .get("malfind")
                .and_then(|v| v.get("skipped_empty_vads"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            obj.insert(
                "malfind".into(),
                serde_json::json!({"skipped_empty_vads": prev + skipped_empty}),
            );
        }
        Ok(())
    }
}

/// 单个 VAD 在 malfind 中最多扫描的驻留页数，防止超大保留区拖慢。
const MAX_MALFIND_SCAN_PAGES: usize = 4096;

/// 在可执行但不可写的 VAD 中查找首张硬件 Dirty 位为 1 的页。
fn vad_first_dirty_page(vm: &Memory<'_>, start: u64, end: u64, job: &Job) -> Result<Option<u64>> {
    let mut va = start & !4095;
    let mut checked = 0usize;
    while va < end && checked < MAX_MALFIND_SCAN_PAGES {
        job.check()?;
        if let Some(skip_to) = vm.absent_end(va, end) {
            va = skip_to.max(va.saturating_add(4096));
            continue;
        }
        checked += 1;
        match vm.is_dirty_span(va) {
            Ok((true, _)) => return Ok(Some(va)),
            Ok((false, span)) => {
                let step = span.max(4096);
                let Some(next) = va.checked_add(step) else {
                    break;
                };
                va = next;
            }
            Err(_) => {
                let Some(next) = va.checked_add(4096) else {
                    break;
                };
                va = next;
            }
        }
    }
    Ok(None)
}

/// 查找 VAD 中首段非全零可读预览（64 字节）；若全零或全部缺页则返回 `None`。
fn malfind_preview(
    vm: &Memory<'_>,
    start: u64,
    end: u64,
    dirty_page: Option<u64>,
    job: &Job,
) -> Result<Option<(u64, Vec<u8>)>> {
    let read_head = |addr: u64| -> Option<Vec<u8>> {
        let len = usize::try_from(end.saturating_sub(addr).min(64)).unwrap_or(64);
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len];
        vm.read(addr, &mut buf).ok()?;
        buf.iter().any(|&b| b != 0).then_some(buf)
    };
    if let Some(preview) = read_head(start) {
        return Ok(Some((start, preview)));
    }
    if let Some(dp) = dirty_page
        && dp >= start
        && dp < end
        && dp != start
        && let Some(preview) = read_head(dp)
    {
        return Ok(Some((dp, preview)));
    }
    let mut va = start & !4095;
    let mut checked = 0usize;
    let mut page = [0u8; 4096];
    while va < end && checked < MAX_MALFIND_SCAN_PAGES {
        job.check()?;
        if let Some(skip_to) = vm.absent_end(va, end) {
            va = skip_to.max(va.saturating_add(4096));
            continue;
        }
        checked += 1;
        let page_end = va.saturating_add(4096).min(end);
        let len = usize::try_from(page_end.saturating_sub(va)).unwrap_or(4096);
        if let Ok(slice) = page.at_mut(..len)
            && vm.read(va, slice).is_ok()
            && slice.iter().any(|&b| b != 0)
        {
            let head_len = len.min(64);
            return Ok(Some((va, slice.at(..head_len)?.to_vec())));
        }
        let Some(next) = va.checked_add(4096) else {
            break;
        };
        va = next;
    }
    Ok(None)
}

fn malfind_header_note(preview: &[u8]) -> Option<&'static str> {
    match preview.get(..2) {
        Some(b"MZ") => Some("MZ header"),
        Some([0x55, 0x8b]) | Some([0x55, 0x48]) | Some([0x55, 0x89]) => Some("Function prologue"),
        _ => None,
    }
}

fn disassemble_windows_malfind(base: u64, bytes: &[u8], arch: Architecture) -> String {
    use capstone::prelude::*;
    if bytes.is_empty() || matches!(arch, Architecture::Arm64) {
        return String::new();
    }
    let cs = match arch {
        Architecture::X86 => Capstone::new()
            .x86()
            .mode(capstone::arch::x86::ArchMode::Mode32)
            .build(),
        _ => Capstone::new()
            .x86()
            .mode(capstone::arch::x86::ArchMode::Mode64)
            .build(),
    };
    let Ok(cs) = cs else {
        return String::new();
    };
    let Ok(insns) = cs.disasm_all(bytes, base) else {
        return String::new();
    };
    insns
        .iter()
        .map(|i| {
            let mnem = i.mnemonic().unwrap_or("");
            let ops = i.op_str().unwrap_or("");
            if ops.is_empty() {
                format!("{:#x}: {mnem}", i.address())
            } else {
                format!("{:#x}: {mnem} {ops}", i.address())
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
pub(super) fn protection(value: u64) -> String {
    let base = [
        "PAGE_NOACCESS",
        "PAGE_READONLY",
        "PAGE_EXECUTE",
        "PAGE_EXECUTE_READ",
        "PAGE_READWRITE",
        "PAGE_WRITECOPY",
        "PAGE_EXECUTE_READWRITE",
        "PAGE_EXECUTE_WRITECOPY",
    ]
    .get((value & 7) as usize)
    .copied()
    .unwrap_or("PAGE_NOACCESS");
    let modifier = if value & 7 == 0 {
        ""
    } else {
        match value & 24 {
            8 => "|PAGE_NOCACHE",
            16 => "|PAGE_GUARD",
            24 => "|PAGE_WRITECOMBINE",
            _ => "",
        }
    };
    format!("{base}{modifier}")
}

#[cfg(test)]
mod tests {
    use super::super::tests::{K, fixture, image, put};
    use super::*;
    use serde_json::json;
    #[test]
    fn hit_limit_in_the_last_vad_marks_the_result_partial() {
        use crate::pattern::{HIT_LIMIT, Pattern};

        let (mut b, isf) = super::super::regex::tests::prepared();
        b[0x25000..0x25005].copy_from_slice(b"ABABA");
        let image = image(&b);
        let engine = Windows {
            vm: Memory::new(&image, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let process = engine.process(K + 0x2000).unwrap();
        let pattern = Pattern::parse("ABA").unwrap();
        let mut result = engine.result(Plugin::WinVadyarascan);
        result.complete = true;
        result.rows.resize_with(HIT_LIMIT - 1, Vec::new);
        assert!(
            engine
                .vad_pattern_scan(&process, &pattern, &mut result, &Job::default())
                .unwrap()
        );
        assert_eq!(result.rows.len(), HIT_LIMIT);
        assert_eq!(result.rows[HIT_LIMIT - 1][2], "pattern");
        assert_eq!(result.rows[HIT_LIMIT - 1][3], "$pattern");
        assert_eq!(result.rows[HIT_LIMIT - 1][4], hex(0x2000));
        assert!(!result.complete);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|row| row.contains("命中数达到"))
        );
    }

    #[test]
    fn vad_yara_scan_evaluates_multi_string_yara_x_rules() {
        use crate::yara::YaraSpec;

        let (mut b, isf) = super::super::regex::tests::prepared();
        b[0x25010..0x25018].copy_from_slice(b"MIMIKATZ");
        b[0x25080..0x25084].copy_from_slice(&[0x4d, 0x5a, 0x90, 0x00]);
        let image = image(&b);
        let engine = Windows {
            vm: Memory::new(&image, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let process = engine.process(K + 0x2000).unwrap();
        let spec = YaraSpec::from_rules_source(
            r#"
            rule cred_dumper {
                strings:
                    $mz = { 4D 5A ?? 00 }
                    $name = "MIMIKATZ"
                condition:
                    $mz and $name
            }
            "#,
        )
        .unwrap();
        let mut result = engine.result(Plugin::WinVadyarascan);
        result.complete = true;
        assert!(
            !engine
                .vad_yara_scan(&process, &spec, &mut result, &Job::default())
                .unwrap()
        );
        assert!(result.complete);
        assert_eq!(result.rows.len(), 2);
        assert_eq!(result.rows[0][2], "cred_dumper");
        assert_eq!(result.rows[0][3], "$mz");
        assert_eq!(result.rows[0][4], hex(0x2080));
        assert_eq!(result.rows[1][2], "cred_dumper");
        assert_eq!(result.rows[1][3], "$name");
        assert_eq!(result.rows[1][4], hex(0x2010));
    }

    #[test]
    fn vad_ranges_protection_and_cycles() {
        let (mut b, mut isf) = fixture();
        let pointer = |offset| json!({"offset":offset,"type":{"kind":"pointer"}});
        let number = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u64"}});
        isf.data["user_types"]["_EPROCESS"]["fields"]["VadRoot"] =
            json!({"offset":128,"type":{"kind":"struct","name":"_RTL_AVL_TREE"}});
        isf.data["user_types"]["_RTL_AVL_TREE"] = json!({"size":8,"fields":{"Root":pointer(0)}});
        isf.data["user_types"]["_RTL_BALANCED_NODE"] =
            json!({"size":24,"fields":{"Left":pointer(0),"Right":pointer(8)}});
        isf.data["user_types"]["_MMVAD_SHORT"] = json!({"size":64,"fields":{"VadNode":{"offset":0,"type":{"kind":"struct","name":"_RTL_BALANCED_NODE"}},"StartingVpn":number(24),"EndingVpn":number(32),"u":{"offset":40,"type":{"kind":"struct","name":"_MMVAD_FLAGS"}}}});
        isf.data["user_types"]["_MMVAD_FLAGS"] = json!({"size":8,"fields":{"Protection":{"offset":0,"type":{"kind":"bitfield","bit_position":0,"bit_length":5,"type":{"kind":"base","name":"u64"}}},"PrivateMemory":{"offset":0,"type":{"kind":"bitfield","bit_position":5,"bit_length":1,"type":{"kind":"base","name":"u64"}}}}});
        put(&mut b, 0xa080, K + 0x3000);
        put(&mut b, 0xb018, 1);
        put(&mut b, 0xb020, 3);
        put(&mut b, 0xb028, 6 | 32);
        let good = image(&b);
        let engine = Windows {
            vm: Memory::new(&good, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let process = engine.process(K + 0x2000).unwrap();
        let vads = engine.vads(&process, &Job::default()).unwrap();
        assert_eq!((vads[0].start, vads[0].end), (4096, 16384));
        assert!(vads[0].private);
        assert_eq!(protection(vads[0].protection), "PAGE_EXECUTE_READWRITE");
        // First-instance queries use root/left/right order, while memory
        // range consumers still receive address order and the same checks.
        let mut branched = b.clone();
        put(&mut branched, 0xb000, K + 0x4000);
        put(&mut branched, 0xb008, K + 0x5000);
        for (at, vpn) in [(0xc000, 0u64), (0xd000, 5)] {
            branched[at..at + 64].fill(0);
            put(&mut branched, at + 24, vpn);
            put(&mut branched, at + 32, vpn);
            put(&mut branched, at + 40, 4 | 32);
        }
        let branch_image = image(&branched);
        let branch_engine = Windows {
            vm: Memory::new(&branch_image, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        for (tree_order, expected) in [(false, vec![0, 4096, 20480]), (true, vec![4096, 0, 20480])]
        {
            let nodes = branch_engine
                .vads_partial_order(&process, &Job::default(), None, tree_order)
                .unwrap();
            assert_eq!(nodes.iter().map(|v| v.start).collect::<Vec<_>>(), expected);
        }
        let mut legacy_isf = Isf::parse(
            &serde_json::to_vec(&isf.data).unwrap(),
            "legacy-vad-fixture".into(),
        )
        .unwrap();
        legacy_isf.data["user_types"]["_EPROCESS"]["fields"]["VadRoot"]["type"]["name"] =
            json!("_MM_AVL_TABLE");
        legacy_isf.data["user_types"]["_MM_AVL_TABLE"] = json!({"size":24,"fields":{"BalancedRoot":{"offset":0,"type":{"kind":"struct","name":"_MMADDRESS_NODE"}}}});
        legacy_isf.data["user_types"]["_MMADDRESS_NODE"] =
            json!({"size":24,"fields":{"LeftChild":pointer(0),"RightChild":pointer(8)}});
        let fields = legacy_isf.data["user_types"]["_MMVAD_SHORT"]["fields"]
            .as_object_mut()
            .unwrap();
        fields.remove("VadNode");
        fields.insert("LeftChild".into(), pointer(0));
        fields.insert("RightChild".into(), pointer(8));
        let mut legacy_bytes = b.clone();
        put(&mut legacy_bytes, 0xa080, 0);
        put(&mut legacy_bytes, 0xa088, K + 0x3000);
        let legacy = image(&legacy_bytes);
        let engine = Windows {
            vm: Memory::new(&legacy, 0x1000, &legacy_isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&legacy_isf).unwrap(),
        };
        let legacy_vads = engine.vads(&process, &Job::default()).unwrap();
        assert_eq!((legacy_vads[0].start, legacy_vads[0].end), (4096, 16384));
        // NT6 AVL parent lives in a tagged union rather than ParentValue.
        let mut parent_isf = Isf::parse(
            &serde_json::to_vec(&isf.data).unwrap(),
            "parent-vad-fixture".into(),
        )
        .unwrap();
        parent_isf.data["user_types"]["_RTL_BALANCED_NODE"]["fields"]["u1"] =
            json!({"offset":16,"type":{"kind":"union","name":"_VAD_PARENT"}});
        parent_isf.data["user_types"]["_VAD_PARENT"] =
            json!({"size":8,"fields":{"Parent":pointer(0)}});
        let mut branch = b.clone();
        put(&mut branch, 0xb008, K + 0x4000);
        branch[0xc000..0xc040].fill(0);
        put(&mut branch, 0xc010, (K + 0x3000) | 3);
        put(&mut branch, 0xc018, 5);
        put(&mut branch, 0xc020, 6);
        put(&mut branch, 0xc028, 4 | 32);
        for (parent, count) in [(K + 0x3000, 2), (K + 0x5000, 1)] {
            put(&mut branch, 0xc010, parent | 3);
            let img = image(&branch);
            let engine = Windows {
                vm: Memory::new(&img, 0x1000, &parent_isf, None),
                base: K,
                pdb: PdbIdentity::from_isf(&parent_isf).unwrap(),
            };
            let mut result = engine.result(Plugin::WinVadinfo);
            let nodes = engine
                .vads_partial(&process, &Job::default(), Some(&mut result))
                .unwrap();
            assert_eq!(nodes.len(), count);
            assert_eq!(result.complete, count == 2);
        }
        put(&mut b, 0xb000, K + 0x3000);
        let cycle = image(&b);
        let engine = Windows {
            vm: Memory::new(&cycle, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert!(engine.vads(&process, &Job::default()).is_err());

        // inspect_process_vads must pass a diagnostic collector to vads_partial so a single
        // unreadable/invalid VAD child does not wipe the entire process's VAD annotations.
        let mut partial = b.clone();
        // Reset LeftChild (0xb000) to 0 and point RightChild (0xb008) to an unmapped kernel VA.
        put(&mut partial, 0xb000, 0);
        put(&mut partial, 0xb008, K + 0x99_0000);
        let partial_img = image(&partial);
        let partial_engine = Windows {
            vm: Memory::new(&partial_img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert!(partial_engine.vads(&process, &Job::default()).is_err());
        let mut diagnostics = Vec::new();
        let regions = partial_engine
            .inspect_process_vads(&process, &Job::default(), &mut diagnostics)
            .unwrap();
        assert_eq!(regions.len(), 1);
        assert_eq!((regions[0].start, regions[0].end), (4096, 16384));
        assert!(
            diagnostics
                .iter()
                .any(|d| d.contains("进程 VAD 标注部分缺失")),
            "{diagnostics:?}"
        );
    }
}

#[cfg(test)]
mod control_area_tests {
    use super::super::tests::{K, fixture, image, put};
    use super::*;
    use serde_json::json;
    #[test]
    fn legacy_direct_control_area_and_modern_fast_ref_paths() {
        for modern in [false, true] {
            let (mut b, mut isf) = fixture();
            let ptr = |offset| json!({"offset":offset,"type":{"kind":"pointer"}});
            isf.data["user_types"]["_MMVAD"] = json!({"size":8,"fields":{}});
            isf.data["user_types"]["_CONTROL_AREA"] = json!({"size":8,"fields":{}});
            isf.data["user_types"]["_FILE_OBJECT"] = json!({"size":16,"fields":{"FileName":{"offset":0,"type":{"kind":"struct","name":"_UNICODE_STRING"}}}});
            let file = if modern {
                isf.data["user_types"]["_MMVAD"]["fields"]["Subsection"] = ptr(0);
                isf.data["user_types"]["_SUBSECTION"] =
                    json!({"size":8,"fields":{"ControlArea":ptr(0)}});
                isf.data["user_types"]["_EX_FAST_REF"] =
                    json!({"size":8,"fields":{"Object":ptr(0)}});
                isf.data["user_types"]["_CONTROL_AREA"]["fields"]["FilePointer"] =
                    json!({"offset":0,"type":{"kind":"struct","name":"_EX_FAST_REF"}});
                put(&mut b, 0xb000, K + 0x4000);
                put(&mut b, 0xc000, K + 0x5000);
                put(&mut b, 0xd000, K + 0x600f);
                0xe000
            } else {
                isf.data["user_types"]["_MMVAD"]["fields"]["ControlArea"] = ptr(0);
                isf.data["user_types"]["_CONTROL_AREA"]["fields"]["FilePointer"] = ptr(0);
                put(&mut b, 0xb000, K + 0x4000);
                put(&mut b, 0xc000, K + 0x5000);
                0xd000
            };
            b[file..file + 4].copy_from_slice(&[8, 0, 8, 0]);
            put(&mut b, file + 8, K + 0x7000);
            b[0xf000..0xf008].copy_from_slice(&[b't', 0, b'e', 0, b's', 0, b't', 0]);
            let img = image(&b);
            let w = Windows {
                vm: Memory::new(&img, 0x1000, &isf, None),
                base: K,
                pdb: PdbIdentity::from_isf(&isf).unwrap(),
            };
            assert_eq!(w.vad_path(K + 0x3000, &w.vad_layout()).unwrap(), "test");
        }
    }

    #[test]
    fn malfind_detects_dirty_rx_skips_empty_and_wcx_and_disassembles_wow64_32bit() {
        let (mut b, mut isf) = fixture();
        let ptr = |offset| json!({"offset":offset,"type":{"kind":"pointer"}});
        let u64f = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u64"}});
        isf.data["user_types"]["_EPROCESS"]["fields"]["VadRoot"] = ptr(120);
        isf.data["user_types"]["_EPROCESS"]["fields"]["Wow64Process"] = ptr(128);
        isf.data["user_types"]["_RTL_BALANCED_NODE"] = json!({
            "size": 24,
            "fields": {"LeftChild": ptr(0), "RightChild": ptr(8), "ParentValue": ptr(16)}
        });
        isf.data["user_types"]["_MMVAD_SHORT"] = json!({
            "size": 56,
            "fields": {
                "VadNode": {"offset": 0, "type": {"kind": "struct", "name": "_RTL_BALANCED_NODE"}},
                "StartingVpn": u64f(24),
                "EndingVpn": u64f(32),
                "u": {"offset": 40, "type": {"kind": "struct", "name": "_MMVAD_FLAGS"}}
            }
        });
        isf.data["user_types"]["_MMVAD"] = json!({
            "size": 64,
            "fields": {"Subsection": ptr(56)}
        });
        isf.data["user_types"]["_MMVAD_FLAGS"] = json!({
            "size": 16,
            "fields": {"Protection": u64f(0), "PrivateMemory": u64f(8)}
        });
        isf.invalidate_layouts();

        // 进程 DTB = 0x1000（复用 fixture PML4[0] -> 0x2000 -> 0x3000 -> 0x4000）。
        put(&mut b, 0x1000, 0x2003);
        // PTE[0x10] (VA 0x10000): 物理 0x16000, Present + Dirty (bit 6 = 0x40) — 非私有 RX 脏页注入。
        put(&mut b, 0x4000 + 0x10 * 8, 0x16043);
        b[0x16000..0x16004].copy_from_slice(&[0x55, 0x8b, 0xec, 0xc3]); // push ebp; mov ebp, esp; ret
        // PTE[0x11] (VA 0x11000): 物理 0x17000, Present + Clean (无 bit 6) — 非私有 RX 干净页（应跳过）。
        put(&mut b, 0x4000 + 0x11 * 8, 0x17003);
        b[0x17000..0x17002].copy_from_slice(b"MZ");
        // PTE[0x12] (VA 0x12000): 物理 0x18000, Present + Clean, 全零 — 私有 RWX 全零空 VAD（应跳过并计数）。
        put(&mut b, 0x4000 + 0x12 * 8, 0x18003);
        b[0x18000..0x19000].fill(0);
        // PTE[0x13] (VA 0x13000): 物理 0x19000, Present + Dirty — 非私有 PAGE_EXECUTE_WRITECOPY（正常 DLL，应跳过）。
        put(&mut b, 0x4000 + 0x13 * 8, 0x19043);
        b[0x19000..0x19002].copy_from_slice(b"MZ");
        // PTE[0x14] (VA 0x14000): Transition PTE 带 bit 6（软件保护位），不能误判为硬件 Dirty。
        put(&mut b, 0x4000 + 0x14 * 8, 0x1a000 | (1 << 11) | (1 << 6));

        // 4 个 VAD 节点串成右斜树：0x26000(RX dirty) -> 0x26040(RX clean) -> 0x26080(RWX zero) -> 0x260c0(WCX non-private)。
        let write_vad = |buf: &mut [u8],
                         off: usize,
                         right: u64,
                         parent: u64,
                         vpn: u64,
                         prot: u64,
                         priv_m: u64| {
            put(buf, off + 8, right);
            put(buf, off + 16, parent);
            put(buf, off + 24, vpn);
            put(buf, off + 32, vpn);
            put(buf, off + 40, prot);
            put(buf, off + 48, priv_m);
        };
        write_vad(&mut b, 0x26000, K + 0x1e040, K + 0x1e000, 0x10, 3, 0); // PAGE_EXECUTE_READ, non-private, dirty
        write_vad(&mut b, 0x26040, K + 0x1e080, K + 0x1e000, 0x11, 3, 0); // PAGE_EXECUTE_READ, non-private, clean
        write_vad(&mut b, 0x26080, K + 0x1e0c0, K + 0x1e040, 0x12, 6, 1); // PAGE_EXECUTE_READWRITE, private, all-zero
        write_vad(&mut b, 0x260c0, 0, K + 0x1e080, 0x13, 7, 0); // PAGE_EXECUTE_WRITECOPY, non-private
        put(&mut b, 0xa000 + 120, K + 0x1e000); // child VadRoot
        put(&mut b, 0xa000 + 128, 0x7ffdf000); // child Wow64Process != 0

        let img = image(&b);
        let w = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert!(w.vm.is_dirty(0x10000).unwrap());
        assert!(!w.vm.is_dirty(0x11000).unwrap());
        assert!(!w.vm.is_dirty(0x14000).unwrap());

        let r = w
            .run(Plugin::WinMalfind, &Options::default(), &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1, "rows={:?}", r.rows);
        assert_eq!(r.rows[0][0], "8");
        assert_eq!(r.rows[0][2], hex(0x10000));
        assert_eq!(r.rows[0][4], "PAGE_EXECUTE_READ");
        assert!(
            r.rows[0][5].contains("Dirty RX page @ 0x10000")
                && r.rows[0][5].contains("Function prologue"),
            "reason={}",
            r.rows[0][5]
        );
        // WOW64 进程按 32 位反汇编：`55 8b ec` -> `push ebp` / `mov ebp, esp`。
        assert!(
            r.rows[0][7].contains("push ebp") && r.rows[0][7].contains("mov ebp, esp"),
            "disasm={}",
            r.rows[0][7]
        );
        assert_eq!(
            r.kernel_identity["malfind"]["skipped_empty_vads"].as_u64(),
            Some(1)
        );
    }
}
