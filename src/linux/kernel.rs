//! Kernel-wide views: printk, resources, notifiers, modules, syscalls and cross-views.
use super::*;
use crate::bytes::JsonKey as _;
impl Linux<'_> {
    pub(crate) fn kernel_text(&self, ptr: u64, limit: usize) -> Result<String> {
        ensure!(ptr != 0, "字符串指针为空");
        let mut bytes = Vec::new();
        let mut page = [0u8; 4096];
        while bytes.len() < limit {
            let at = ptr
                .checked_add(bytes.len() as u64)
                .context("字符串地址溢出")?;
            // One read per page; a page that cannot be read whole falls back
            // to byte reads so the result and error match exactly.
            let n = (limit - bytes.len()).min(4096 - (at & 4095) as usize);
            let chunk = page.at_mut(..n)?;
            if self.vm.read(at, chunk).is_ok() {
                if let Some(end) = memchr::memchr(0, chunk) {
                    bytes.extend_from_slice(chunk.at(..end)?);
                    return Ok(String::from_utf8_lossy(&bytes).into_owned());
                }
                bytes.extend_from_slice(chunk);
                continue;
            }
            for i in 0..n {
                let b = u8::try_from(
                    self.vm
                        .uint(at.checked_add(i as u64).context("字符串地址溢出")?, 1)?,
                )?;
                if b == 0 {
                    return Ok(String::from_utf8_lossy(&bytes).into_owned());
                }
                bytes.push(b);
            }
        }
        anyhow::bail!("内核字符串超过 {limit} 字节")
    }
    pub(super) fn logs(&self, result: &mut Results, job: &Job) -> Result<()> {
        let read = (|| -> Result<()> {
            if self.isf.address("prb").is_ok() {
                return self.modern_logs(result, job);
            }
            let ptr = self.vm.uint(self.isf.address("log_buf")?, 8)?;
            let size = self.vm.uint(self.isf.address("log_buf_len")?, 4)?;
            ensure!(
                size > 0 && size <= 16 * 1024 * 1024 && size.is_power_of_two(),
                "printk 缓冲区长度无效/超过 16 MiB"
            );
            // Linux 3.2 SYSLOG_ACTION_READ_ALL / kdb_syslog_data semantics.
            // log_start tracks the consuming syslog reader, not retained history.
            let end = u32::try_from(self.vm.uint(self.isf.address("log_end")?, 4)?)?;
            let length = self
                .vm
                .uint(self.isf.address("logged_chars")?, 4)?
                .min(size);
            let start = end.wrapping_sub(u32::try_from(length)?);
            let mut bytes = Vec::with_capacity(usize::try_from(length)?);
            let mut pos = start as u64;
            while bytes.len() < usize::try_from(length)? {
                job.check()?;
                let index = pos & (size - 1);
                let n = (size - index).min(length - bytes.len() as u64).min(4096) as usize;
                let old = bytes.len();
                bytes.resize(old + n, 0);
                self.vm.read(
                    ptr.checked_add(index).context("日志地址溢出")?,
                    bytes.at_mut(old..)?,
                )?;
                pos += n as u64;
            }
            for (i, line) in String::from_utf8_lossy(&bytes)
                .split_terminator('\n')
                .enumerate()
            {
                result.rows.push(vec![i.to_string(), line.into()]);
            }
            Ok(())
        })();
        if let Err(e) = read {
            job.check()?;
            partial(result, "dmesg", e);
        }
        Ok(())
    }
    pub(crate) fn modern_logs(&self, result: &mut Results, job: &Job) -> Result<()> {
        let prb = self.vm.uint(self.isf.address("prb")?, 8)?;
        let desc = self.field_address(prb, "printk_ringbuffer", "desc_ring")?;
        let data = self.field_address(prb, "printk_ringbuffer", "text_data_ring")?;
        let count_bits = self.number(desc, "prb_desc_ring", "count_bits")?;
        let size_bits = self.number(data, "prb_data_ring", "size_bits")?;
        ensure!(
            count_bits <= 20 && size_bits <= 24,
            "printk ring 超过安全上限"
        );
        let count = 1u64 << count_bits;
        let size = 1u64 << size_bits;
        let descs = self.number(desc, "prb_desc_ring", "descs")?;
        let infos = self.number(desc, "prb_desc_ring", "infos")?;
        let bytes = self.number(data, "prb_data_ring", "data")?;
        let tail = self.number(desc, "prb_desc_ring", "tail_id.counter")?;
        let head = self.number(desc, "prb_desc_ring", "head_id.counter")?;
        let mask = (1u64 << 62) - 1;
        let length = head.wrapping_sub(tail) & mask;
        ensure!(length < count, "printk descriptor 范围无效");
        for n in 0..=length {
            job.check()?;
            let id = tail.wrapping_add(n) & mask;
            let idx = id & (count - 1);
            let read = (|| -> Result<Option<Vec<String>>> {
                let d = descs
                    + idx
                        * self.isf.data.key("user_types")["prb_desc"]
                            .key("size")
                            .as_u64()
                            .context("prb_desc size")?;
                let state = self.number(d, "prb_desc", "state_var.counter")?;
                if state & mask != id || !matches!(state >> 62, 1 | 2) {
                    return Ok(None);
                }
                let info = infos
                    + idx
                        * self.isf.data.key("user_types")["printk_info"]
                            .key("size")
                            .as_u64()
                            .context("printk_info size")?;
                let len = self.number(info, "printk_info", "text_len")?;
                let begin = self.number(d, "prb_desc", "text_blk_lpos.begin")?;
                let next = self.number(d, "prb_desc", "text_blk_lpos.next")?;
                if begin & 1 != 0 {
                    ensure!(len == 0, "printk dataless 记录长度不为 0");
                    return Ok(None);
                }
                ensure!(begin & 7 == 0 && next & 7 == 0, "printk block 未对齐");
                let (pos, capacity) = if begin / size == next / size && begin < next {
                    (begin & (size - 1), next - begin)
                } else if begin.wrapping_add(size) / size == next / size {
                    (0, next & (size - 1))
                } else {
                    anyhow::bail!("printk block wrap 无效");
                };
                ensure!(
                    capacity >= 8 && len <= capacity - 8 && pos + capacity <= size,
                    "printk 记录越界"
                );
                ensure!(
                    self.vm.uint(bytes + pos, 8)? == id,
                    "printk 文本 descriptor ID 不一致"
                );
                let mut text = vec![0; usize::try_from(len)?];
                self.vm.read(bytes + pos + 8, &mut text)?;
                Ok(Some(vec![
                    self.number(info, "printk_info", "seq")?.to_string(),
                    String::from_utf8_lossy(&text).into_owned(),
                ]))
            })();
            match read {
                Ok(Some(row)) => result.rows.push(row),
                Ok(None) => {}
                Err(e) => {
                    result.complete = false;
                    result
                        .diagnostics
                        .push(format!("printk descriptor {id:#x}: {e:#}"));
                }
            }
        }
        Ok(())
    }
    pub(super) fn systeminfo(&self) -> Result<Results> {
        let mut r = self.result(Plugin::Systeminfo);
        let arm = self
            .vm
            .image
            .arm64_va_bits
            .load(std::sync::atomic::Ordering::Relaxed);
        for (key, value) in [
            (
                "Architecture",
                if arm == 0 {
                    "x86_64".into()
                } else {
                    "aarch64".into()
                },
            ),
            ("Kernel", r.banner.clone()),
            ("ImageFormat", self.vm.image.format.into()),
            ("ImageSHA256", self.vm.image.digest.clone()),
            ("PageSize", "4096".into()),
            (
                "VABits",
                if arm != 0 {
                    arm.to_string()
                } else if self.vm.is_x86_la57() {
                    "57".into()
                } else {
                    "48".into()
                },
            ),
            (
                "KernelSlide",
                hex(self.isf.slide.load(std::sync::atomic::Ordering::Relaxed)),
            ),
            ("PageTable", hex(self.vm.root)),
            ("SymbolSource", self.isf.label.clone()),
            ("SymbolSHA256", self.isf.digest.clone()),
            (
                "Validation",
                if r.complete {
                    "完整 banner／init_task／双向链表／页表已验证".into()
                } else {
                    "页表／完整 banner／独立内核对象证据已验证；任务链异常，部分结果".into()
                },
            ),
        ] {
            r.rows.push(vec![key.into(), value]);
        }
        Ok(r)
    }
    /// Cross-view of tasks list, thread groups and PID index.
    pub(super) fn psxview_result(&self, job: &Job) -> Result<Results> {
        let mut r = self.result(Plugin::Psxview);
        let (listed, tasks) = self.tasks(Plugin::Psxview, job)?;
        r.complete = listed.complete;
        r.diagnostics = listed.diagnostics;
        self.psxview(&tasks, &mut r, job)?;
        Ok(r)
    }
    /// Printk ring buffer, legacy log_buf or structured prb.
    pub(super) fn dmesg(&self, job: &Job) -> Result<Results> {
        for s in if self.isf.address("prb").is_ok() {
            vec!["prb"]
        } else {
            vec!["log_buf", "log_buf_len", "logged_chars", "log_end"]
        } {
            self.isf
                .address(s)
                .with_context(|| format!("不支持: 缺少 {s}（目前支持旧式 printk 环形缓冲区）"))?;
        }
        let mut result = self.result(Plugin::Dmesg);
        self.logs(&mut result, job)?;
        job.check()?;
        Ok(result)
    }
    /// iomem / ioports / ptrace / keyboard_notifiers: kernel-wide relationships.
    pub(super) fn kernel_relations(&self, plugin: Plugin, job: &Job) -> Result<Results> {
        job.check()?;
        let mut result = self.result(plugin);
        match plugin {
            Plugin::Iomem | Plugin::Ioports => {
                self.require(&[
                    ("resource", "name"),
                    ("resource", "start"),
                    ("resource", "end"),
                    ("resource", "flags"),
                    ("resource", "child"),
                    ("resource", "sibling"),
                ])?;
                let symbol = if plugin == Plugin::Iomem {
                    "iomem_resource"
                } else {
                    "ioport_resource"
                };
                let root = self
                    .isf
                    .address(symbol)
                    .with_context(|| format!("不支持: 缺少 {symbol}"))?;
                self.resources(root, &mut result, job, LIMIT)?;
            }
            Plugin::Ptrace => self.ptrace(&mut result, job)?,
            Plugin::KeyboardNotifiers => self.keyboard_notifiers(&mut result, job)?,
            _ => return Err(unrouted(plugin)),
        }
        job.check()?;
        job.report(format!("{}: {} 条", plugin.name(), result.rows.len()));
        Ok(result)
    }
    pub(super) fn resources(
        &self,
        root: u64,
        result: &mut Results,
        job: &Job,
        limit: usize,
    ) -> Result<()> {
        // Iterative pre-order traversal also keeps siblings when a child is corrupt.
        let mut pending = vec![(root, 0)];
        let mut seen = HashSet::new();
        while let Some((address, depth)) = pending.pop() {
            job.check()?;
            if seen.len() >= limit {
                partial(
                    result,
                    hex(address),
                    anyhow::anyhow!("资源遍历达到 {limit} 项上限"),
                );
                break;
            }
            if !seen.insert(address) {
                partial(
                    result,
                    hex(address),
                    anyhow::anyhow!("资源树循环或重复引用"),
                );
                continue;
            }
            // Follow links independently of payload/name readability.
            for (field, next_depth) in [("sibling", depth), ("child", depth + 1)] {
                match self.number(address, "resource", field) {
                    Ok(0) => {}
                    Ok(next) if next_depth <= DEPTH_LIMIT => pending.push((next, next_depth)),
                    Ok(_) => partial(
                        result,
                        hex(address),
                        anyhow::anyhow!("资源树超过 {DEPTH_LIMIT} 层"),
                    ),
                    Err(e) => partial(result, format!("resource {} {field}", hex(address)), e),
                }
            }
            let read = (|| -> Result<Vec<String>> {
                let start = self.number(address, "resource", "start")?;
                let end = self.number(address, "resource", "end")?;
                ensure!(start <= end, "资源范围倒置");
                let name = match self.kernel_text(self.number(address, "resource", "name")?, 4096) {
                    Ok(name) => name,
                    Err(e) => {
                        partial(result, format!("resource {} name", hex(address)), e);
                        "[unreadable]".into()
                    }
                };
                Ok(vec![
                    name,
                    hex(start),
                    hex(end),
                    depth.to_string(),
                    hex(self.number(address, "resource", "flags")?),
                    hex(address),
                ])
            })();
            match read {
                Ok(row) => result.rows.push(row),
                Err(e) => partial(result, format!("resource {}", hex(address)), e),
            }
        }
        Ok(())
    }
    pub(super) fn keyboard_notifiers(&self, result: &mut Results, job: &Job) -> Result<()> {
        self.require(&[
            ("atomic_notifier_head", "head"),
            ("notifier_block", "next"),
            ("notifier_block", "notifier_call"),
            ("notifier_block", "priority"),
        ])?;
        let head = self
            .isf
            .address("keyboard_notifier_list")
            .context("不支持: 缺少 keyboard_notifier_list")?;
        let mut address = match self.number(head, "atomic_notifier_head", "head") {
            Ok(value) => value,
            Err(e) => {
                partial(result, "keyboard_notifier_list", e);
                return Ok(());
            }
        };
        if address == 0 {
            return Ok(());
        }
        let start = self
            .isf
            .address("_stext")
            .or_else(|_| self.isf.address("_text"))
            .context("不支持: 缺少内核代码起始符号")?;
        let end = self.isf.address("_etext").context("不支持: 缺少 _etext")?;
        ensure!(start < end, "不支持: 内核代码范围无效");
        let mut ranges = vec![(start, end, "kernel".into())];
        let module_head = self
            .isf
            .address("modules")
            .context("不支持: 缺少 modules")?;
        let module_offset = self
            .isf
            .offset("module", "list")
            .context("不支持: 缺少 module.list")?;
        let modules = match self.list_objects(module_head, module_offset, job) {
            Ok(modules) => modules,
            Err(e) => {
                job.check()?;
                partial(result, "modules", e);
                Vec::new()
            }
        };
        for module in modules {
            let read = (|| -> Result<_> {
                let (start, end) = self.module_range(module)?;
                ensure!(start < end, "模块代码范围无效");
                Ok((
                    start,
                    end,
                    self.kernel_text(self.field_address(module, "module", "name")?, 128)?,
                ))
            })();
            match read {
                Ok(range) => ranges.push(range),
                Err(e) => partial(result, format!("module {}", hex(module)), e),
            }
        }
        let slide = self.isf.slide.load(std::sync::atomic::Ordering::Relaxed);
        let mut symbols: Vec<_> = self
            .isf
            .data
            .key("symbols")
            .as_object()
            .context("ISF symbols 缺失")?
            .iter()
            .filter_map(|(name, value)| {
                value["address"]
                    .as_u64()
                    .map(|addr| (addr.wrapping_add(slide), name.as_str()))
            })
            .collect();
        symbols.sort_unstable();
        let mut seen = HashSet::new();
        while address != 0 {
            job.check()?;
            if !seen.insert(address) || seen.len() > LIMIT {
                partial(
                    result,
                    hex(address),
                    anyhow::anyhow!("notifier 链表循环或超过 {LIMIT} 项"),
                );
                break;
            }
            let read = (|| -> Result<Vec<String>> {
                let callback = self.number(address, "notifier_block", "notifier_call")?;
                ensure!(callback != 0, "notifier_call 为空");
                let owner = ranges
                    .iter()
                    .find(|(start, end, _)| callback >= *start && callback < *end);
                // Only resolve ISF symbols inside kernel text; never attribute a module/unknown address to a nearby kernel symbol.
                let symbol = if owner.is_some_and(|(_, _, name)| name == "kernel") {
                    let index = symbols.partition_point(|(a, _)| *a <= callback);
                    symbols
                        .get(index.wrapping_sub(1))
                        .filter(|(a, _)| *a >= start)
                        .map(|(a, name)| {
                            if *a == callback {
                                (*name).into()
                            } else {
                                format!("{name}+{:#x}", callback - a)
                            }
                        })
                        .unwrap_or_else(|| "[unknown]".into())
                } else {
                    "[unknown]".into()
                };
                let size = self.isf.size("notifier_block", "priority")?;
                ensure!((1..=8).contains(&size), "priority 大小无效");
                let priority = self.number(address, "notifier_block", "priority")?;
                let shift = 64 - size * 8;
                let priority = ((priority << shift) as i64) >> shift;
                Ok(vec![
                    hex(callback),
                    owner
                        .map(|(_, _, name)| name.clone())
                        .unwrap_or_else(|| "[unknown]".into()),
                    symbol,
                    priority.to_string(),
                    hex(address),
                ])
            })();
            match read {
                Ok(row) => result.rows.push(row),
                Err(e) => partial(result, format!("notifier {}", hex(address)), e),
            }
            match self.number(address, "notifier_block", "next") {
                Ok(next) => address = next,
                Err(e) => {
                    partial(result, format!("notifier {} next", hex(address)), e);
                    break;
                }
            }
        }
        Ok(())
    }
    pub(crate) fn module_range(&self, module: u64) -> Result<(u64, u64)> {
        if self.isf.field("module", "module_core").is_ok() {
            let start = self.number(module, "module", "module_core")?;
            return Ok((
                start,
                start
                    .checked_add(self.number(module, "module", "core_size")?)
                    .context("module range 溢出")?,
            ));
        }
        if self.isf.field("module", "core_layout").is_ok() {
            let layout = self.field_address(module, "module", "core_layout")?;
            let start = self.number(layout, "module_layout", "base")?;
            return Ok((
                start,
                start
                    .checked_add(self.number(layout, "module_layout", "size")?)
                    .context("module range 溢出")?,
            ));
        }
        let count = self.isf.field("module", "mem")?["type"]
            .key("count")
            .as_u64()
            .context("module.mem count 缺失")?;
        let text = self.isf.data.key("enums")["mod_mem_type"].key("constants")["MOD_TEXT"]
            .as_u64()
            .context("MOD_TEXT enum 缺失")?;
        let size = self.isf.data.key("user_types")["module_memory"]
            .key("size")
            .as_u64()
            .context("module_memory size 缺失")?;
        ensure!(text < count && count <= 32, "module mem enum 越界");
        let mem = self
            .field_address(module, "module", "mem")?
            .checked_add(text.checked_mul(size).context("module mem 溢出")?)
            .context("module mem 溢出")?;
        let start = self.number(mem, "module_memory", "base")?;
        Ok((
            start,
            start
                .checked_add(self.number(mem, "module_memory", "size")?)
                .context("module range 溢出")?,
        ))
    }
    pub(super) fn check_modules(&self, r: &mut Results, job: &Job) -> Result<()> {
        let listed = self.listed_modules(job)?;
        let sysfs = self.sysfs_modules(r, job)?;
        let mut views: BTreeMap<u64, (bool, bool)> =
            listed.into_iter().map(|p| (p, (true, false))).collect();
        for module in sysfs {
            views.entry(module).or_default().1 = true;
        }
        for (module, (list, sysfs)) in views {
            let read = (|| -> Result<Vec<String>> {
                let (start, end) = self.module_range(module)?;
                Ok(vec![
                    self.kernel_text(self.field_address(module, "module", "name")?, 128)?,
                    hex(module),
                    hex(start),
                    hex(end),
                    list.to_string(),
                    sysfs.to_string(),
                    if list && sysfs {
                        "Consistent"
                    } else {
                        "ViewMismatch; inspect lifecycle/unloading"
                    }
                    .into(),
                ])
            })();
            match read {
                Ok(row) => r.rows.push(row),
                Err(e) => partial(r, format!("module {module:#x}"), e),
            }
        }
        Ok(())
    }
    /// Kernel text plus every listed module's text range, and the ISF symbols,
    /// for attributing a code pointer to its owner.
    pub(super) fn code_map(&self, job: &Job) -> Result<CodeMap<'_>> {
        let start = self
            .isf
            .address("_stext")
            .or_else(|_| self.isf.address("_text"))?;
        let end = self.isf.address("_etext")?;
        let modules = self.list_objects(
            self.isf.address("modules")?,
            self.isf.offset("module", "list")?,
            job,
        )?;
        let mut ranges = vec![(start, end, "kernel".to_string())];
        // Early boot handlers live in init text and can stay referenced by
        // unused reserved vectors after init memory is released.
        if let (Ok(start), Ok(end)) = (
            self.isf.address("_sinittext"),
            self.isf.address("_einittext"),
        ) && start < end
        {
            ranges.push((start, end, "kernel.init".to_string()));
        }
        for module in modules {
            let (start, end) = self.module_range(module)?;
            ranges.push((
                start,
                end,
                self.kernel_text(self.field_address(module, "module", "name")?, 128)?,
            ));
        }
        let slide = self.isf.slide.load(std::sync::atomic::Ordering::Relaxed);
        let symbol_map = self
            .isf
            .data
            .key("symbols")
            .as_object()
            .context("ISF symbols 缺失")?;
        let mut symbols = Vec::with_capacity(symbol_map.len());
        for (name, value) in symbol_map {
            if let Some(addr) = value["address"].as_u64() {
                symbols.push((addr.wrapping_add(slide), name.as_str()));
            }
        }
        // Image-derived ISFs keep names that have several addresses out of the
        // forward table; they still name those exact addresses here.
        if let Some(duplicates) = self.isf.data.key("metadata")["zero"]
            .key("duplicate_symbols")
            .as_array()
        {
            for entry in duplicates {
                if let (Some(name), Some(address)) = (entry[0].as_str(), entry[1].as_u64()) {
                    symbols.push((address.wrapping_add(slide), name));
                }
            }
        }
        symbols.sort_unstable();
        Ok(CodeMap { ranges, symbols })
    }
    fn syscall_table_count(
        &self,
        table_name: &str,
        table: u64,
        width: u64,
        code: &CodeMap<'_>,
        r: &mut Results,
    ) -> Result<u64> {
        let exact = self.isf.data.key("metadata")["zero"].key("symbol_sizes")[table_name]
            .as_u64()
            .or_else(|| {
                self.isf.data.key("symbols")[table_name].key("type")["count"]
                    .as_u64()
                    .filter(|n| *n > 0)
                    .and_then(|n| n.checked_mul(width))
            });
        if let Some(size) = exact {
            ensure!(
                size > 0 && size % width == 0 && size / width <= 4096,
                "{table_name} 长度无效"
            );
            return Ok(size / width);
        }
        // Fallback 1: distance to the immediately following symbol in sorted ISF address order.
        let next_idx = code.symbols.partition_point(|(addr, _)| *addr <= table);
        if let Some(&(next_addr, next_name)) = code.symbols.get(next_idx)
            && next_addr > table
        {
            let delta = next_addr - table;
            let entries = delta / width;
            if delta.is_multiple_of(width) && (1..=1024).contains(&entries) {
                partial(
                    r,
                    table_name,
                    anyhow::anyhow!(
                        "ISF 缺少 {table_name} 精确长度，按下一符号 {next_name} 间距推断 {entries} 项"
                    ),
                );
                return Ok(entries);
            }
        }
        // Fallback 2 (x86_64): bounded Capstone disassembly of syscall entry for `cmp reg, NR_syscalls`.
        if !self.arm64()
            && let Some(entries) = self.syscall_count_from_disasm(table_name, width)
        {
            partial(
                r,
                table_name,
                anyhow::anyhow!(
                    "ISF 缺少 {table_name} 精确长度，按入口反汇编上界推断 {entries} 项"
                ),
            );
            return Ok(entries);
        }
        bail!("不支持: ISF 缺少准确的 {table_name} 长度；请从调试 ELF 生成符号")
    }

    fn syscall_count_from_disasm(&self, table_name: &str, width: u64) -> Option<u64> {
        use capstone::prelude::*;
        let candidates: &[&str] = if table_name == "ia32_sys_call_table" || width == 4 {
            &["do_int80_syscall_32", "sysenter_do_call", "ia32_syscall"]
        } else {
            &["do_syscall_64", "system_call_fastpath", "entry_SYSCALL_64"]
        };
        let mode = if width == 4 {
            capstone::arch::x86::ArchMode::Mode32
        } else {
            capstone::arch::x86::ArchMode::Mode64
        };
        let cs = Capstone::new().x86().mode(mode).build().ok()?;
        let mut buf = [0u8; 128];
        for &sym in candidates {
            let Ok(addr) = self.isf.address(sym) else {
                continue;
            };
            if self.vm.read(addr, &mut buf).is_err() {
                continue;
            }
            let Ok(insns) = cs.disasm_all(&buf, addr) else {
                continue;
            };
            for insn in insns.iter() {
                if !insn
                    .mnemonic()
                    .is_some_and(|m| m.eq_ignore_ascii_case("cmp"))
                {
                    continue;
                }
                let Some(imm_str) = insn.op_str().and_then(|ops| ops.split(',').nth(1)) else {
                    continue;
                };
                let imm_str = imm_str.trim();
                let parsed = if let Some(hex_str) = imm_str
                    .strip_prefix("0x")
                    .or_else(|| imm_str.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex_str, 16).ok()
                } else {
                    imm_str.parse::<u64>().ok()
                };
                if let Some(n) = parsed
                    && (200..=1024).contains(&n)
                {
                    return Some(n);
                }
            }
        }
        None
    }

    pub(super) fn check_syscall(&self, r: &mut Results, job: &Job) -> Result<()> {
        let width = self.isf.data.key("base_types")["pointer"]
            .key("size")
            .as_u64()
            .context("ISF pointer size 缺失")?;
        ensure!(matches!(width, 4 | 8), "ISF pointer size 无效");
        let table = self
            .isf
            .address("sys_call_table")
            .context("不支持: 缺少 sys_call_table")?;
        let code = self.code_map(job)?;
        let mut tables = vec![(
            "sys_call_table",
            table,
            self.syscall_table_count("sys_call_table", table, width, &code, r)?,
        )];
        if width == 8
            && !self.arm64()
            && let Ok(ia32_table) = self.isf.address("ia32_sys_call_table")
        {
            match self.syscall_table_count("ia32_sys_call_table", ia32_table, width, &code, r) {
                Ok(count) => tables.push(("ia32_sys_call_table", ia32_table, count)),
                Err(e) => partial(r, "ia32_sys_call_table", e),
            }
        }
        for (table_name, table_addr, count) in tables {
            for i in 0..count {
                job.check()?;
                let read = (|| -> Result<Vec<String>> {
                    let address = add(
                        table_addr,
                        i.checked_mul(width)
                            .with_context(|| format!("{table_name} 偏移溢出"))?,
                    )?;
                    let target = self.vm.uint(address, usize::try_from(width)?)?;
                    let (symbol, owner, reason) = code.describe(target);
                    let mut byte = [0];
                    self.vm.read(target, &mut byte)?;
                    Ok(vec![
                        table_name.into(),
                        i.to_string(),
                        hex(target),
                        symbol,
                        owner,
                        reason.into(),
                    ])
                })();
                match read {
                    Ok(row) => r.rows.push(row),
                    Err(e) => partial(r, format!("{table_name}[{i}]"), e),
                }
            }
        }
        Ok(())
    }
    pub(super) fn psxview(&self, tasks: &[Task], r: &mut Results, job: &Job) -> Result<()> {
        let mut views: BTreeMap<u64, (bool, bool, bool)> = BTreeMap::new();
        for row in tasks {
            let task = row.address;
            views.entry(task).or_default().0 = true;
            let leader = self.number(task, "task_struct", "group_leader")?;
            match self.thread_nodes(leader, job) {
                Ok(nodes) => {
                    for n in nodes {
                        views.entry(n).or_default().2 = true;
                    }
                }
                Err(e) => partial(r, format!("thread group {leader:#x}"), e),
            }
        }
        for task in self.pid_tasks(r, job)? {
            views.entry(task).or_default().1 = true;
        }
        for (task, (tasks, pid, threads)) in views {
            let read = (|| -> Result<Vec<String>> {
                let nr = self.number(task, "task_struct", "pid")?;
                let tgid = self.number(task, "task_struct", "tgid")?;
                ensure!(nr > 0 && nr <= i32::MAX as u64, "PID 数值异常");
                let reason = if tasks && pid && threads {
                    "Consistent"
                } else if nr != tgid && !tasks && pid && threads {
                    "ThreadOnly"
                } else {
                    "ViewMismatch; inspect exit/lifecycle"
                };
                Ok(vec![
                    nr.to_string(),
                    self.kernel_text(self.field_address(task, "task_struct", "comm")?, 16)?,
                    hex(task),
                    tasks.to_string(),
                    pid.to_string(),
                    threads.to_string(),
                    reason.into(),
                ])
            })();
            match read {
                Ok(row) => r.rows.push(row),
                Err(e) => partial(r, format!("task {task:#x}"), e),
            }
        }
        Ok(())
    }
    /// Tasks reachable from the PID index (IDR xarray or legacy pid_hash),
    /// excluding PID 0; damaged per-PID chains are recorded on `r`.
    pub(super) fn pid_tasks(&self, r: &mut Results, job: &Job) -> Result<Vec<u64>> {
        let pids = self.pid_objects(job).context("不支持或 PID 索引损坏")?;
        let modern = self.isf.field("task_struct", "pid_links").is_ok();
        let task_offset = if modern {
            self.isf.offset("task_struct", "pid_links")?
        } else {
            self.isf.offset("task_struct", "pids")? + self.isf.offset("pid_link", "node")?
        };
        let mut found = Vec::new();
        for pid in pids {
            let read = (|| -> Result<()> {
                let head = self.field_address(pid, "pid", "tasks")?;
                let mut node = self.number(head, "hlist_head", "first")?;
                let mut seen = HashSet::new();
                let mut expected = head;
                while node != 0 {
                    job.check()?;
                    ensure!(
                        seen.insert(node) && seen.len() <= 1_000_000,
                        "PID task hlist 循环或上限"
                    );
                    ensure!(
                        self.number(node, "hlist_node", "pprev")? == expected,
                        "PID task hlist pprev 不一致"
                    );
                    let task = node.checked_sub(task_offset).context("PID task 地址下溢")?;
                    if self.number(task, "task_struct", "pid")? != 0 {
                        found.push(task);
                    }
                    expected = self.field_address(node, "hlist_node", "next")?;
                    node = self.number(node, "hlist_node", "next")?;
                }
                Ok(())
            })();
            if let Err(e) = read {
                job.check()?;
                partial(r, format!("PID object {pid:#x}"), e);
            }
        }
        Ok(found)
    }
    /// pidhashtable: every task indexed by PID, independent of the tasks list.
    pub(super) fn pidhashtable(&self, r: &mut Results, job: &Job) -> Result<()> {
        self.pidhashtable_with_options(r, false, job)
    }

    pub(super) fn pidhashtable_with_options(
        &self,
        r: &mut Results,
        decorate_comm: bool,
        job: &Job,
    ) -> Result<()> {
        let mut tasks = self.pid_tasks(r, job)?;
        tasks.sort_unstable();
        tasks.dedup();
        let mut rows = Vec::new();
        for task in tasks {
            job.check()?;
            let read = (|| -> Result<(u64, Vec<String>)> {
                let pid = self.number(task, "task_struct", "pid")?;
                let tgid = self.number(task, "task_struct", "tgid")?;
                ensure!(
                    pid <= i32::MAX as u64 && tgid <= i32::MAX as u64,
                    "PID 数值异常"
                );
                let parent = self.number(task, "task_struct", "real_parent")?;
                let mut comm =
                    self.kernel_text(self.field_address(task, "task_struct", "comm")?, 16)?;
                if decorate_comm {
                    if let Ok(flags) = self.number(task, "task_struct", "flags") {
                        if flags & 0x0020_0000 != 0 {
                            comm = format!("[{comm}]");
                        } else if pid != tgid {
                            comm = format!("{{{comm}}}");
                        }
                    } else if pid != tgid {
                        comm = format!("{{{comm}}}");
                    }
                }
                Ok((
                    pid,
                    vec![
                        hex(task),
                        pid.to_string(),
                        tgid.to_string(),
                        self.number(parent, "task_struct", "pid")?.to_string(),
                        comm,
                    ],
                ))
            })();
            match read {
                Ok(row) => rows.push(row),
                Err(e) => partial(r, format!("task {task:#x}"), e),
            }
        }
        rows.sort_by_key(|(pid, _)| *pid);
        r.rows.extend(rows.into_iter().map(|(_, row)| row));
        Ok(())
    }
    /// vmcoreinfo: the KEY=VALUE note the kernel prepares for crash dumps.
    pub(super) fn vmcoreinfo(&self, r: &mut Results) -> Result<()> {
        let symbol = self
            .isf
            .address("vmcoreinfo_data")
            .context("不支持: 缺少 vmcoreinfo_data")?;
        let size = self.vm.uint(
            self.isf
                .address("vmcoreinfo_size")
                .context("不支持: 缺少 vmcoreinfo_size")?,
            8,
        )?;
        ensure!(size <= 65536, "vmcoreinfo 缓冲区无效");
        let read = |data: u64| -> Result<Vec<u8>> {
            ensure!(data != 0, "vmcoreinfo 缓冲区无效");
            let mut bytes = vec![0; usize::try_from(size)?];
            self.vm.read(data, &mut bytes)?;
            Ok(bytes)
        };
        // Since 4.15 the buffer is allocated and the symbol is a pointer.
        let bytes =
            match self.isf.data.key("symbols")["vmcoreinfo_data"].key("type")["kind"].as_str() {
                Some("pointer") => read(self.vm.uint(symbol, 8)?)?,
                Some(_) => read(symbol)?,
                None => {
                    // No recorded type: accept exactly one layout whose text is a note.
                    let note = |bytes: &Vec<u8>| bytes.starts_with(b"OSRELEASE=");
                    let pointer = self.vm.uint(symbol, 8).and_then(read).ok().filter(note);
                    let inline = read(symbol).ok().filter(note);
                    match (pointer, inline) {
                        (Some(bytes), None) | (None, Some(bytes)) => bytes,
                        (Some(_), Some(_)) => {
                            anyhow::bail!("vmcoreinfo_data 缺少类型且两种布局都像有效记录")
                        }
                        (None, None) => {
                            anyhow::bail!("vmcoreinfo_data 缺少类型，且两种布局都不是 VMCOREINFO")
                        }
                    }
                }
            };
        for line in String::from_utf8_lossy(&bytes).lines() {
            if let Some((key, value)) = line.split_once('=') {
                r.rows.push(vec![key.into(), value.into()]);
            }
        }
        Ok(())
    }
    /// Pointer entries of an xarray (also the radix tree behind an IDR).
    pub(super) fn xarray_entries(&self, xa: u64, job: &Job) -> Result<Vec<u64>> {
        let mut stack = vec![self.number(xa, "xarray", "xa_head")?];
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        let mut slot_layout: Option<(u64, usize)> = None;
        let mut raw_slots = [0u8; 256 * 8];
        while let Some(entry) = stack.pop() {
            job.check()?;
            if entry == 0 {
                continue;
            }
            ensure!(
                seen.insert(entry) && seen.len() <= 1_000_000,
                "xarray 循环或上限"
            );
            if entry & 3 == 2 {
                ensure!(entry > 4096, "xarray 保留节点／sibling 不支持");
                let node = entry - 2;
                let (slots_offset, count) = match slot_layout {
                    Some(layout) => layout,
                    None => {
                        let offset = self.isf.offset("xa_node", "slots")?;
                        let count = self.isf.field("xa_node", "slots")?["type"]
                            .key("count")
                            .as_u64()
                            .context("xa slots count")?;
                        ensure!(count <= 256, "xarray slot count 越界");
                        let layout = (offset, usize::try_from(count)?);
                        slot_layout = Some(layout);
                        layout
                    }
                };
                let slots = add(node, slots_offset)?;
                let buf = raw_slots.at_mut(..count * 8)?;
                self.vm.read(slots, buf)?;
                for chunk in buf.chunks_exact(8) {
                    stack.push(u64::from_le_bytes(chunk.try_into()?));
                }
            } else {
                ensure!(entry & 3 == 0, "xarray 值节点不支持");
                entries.push(entry);
            }
        }
        Ok(entries)
    }
    /// boottime: wall-clock boot time from the timekeeping offsets.
    pub(super) fn boottime(&self, r: &mut Results) -> Result<()> {
        let seconds_nanos = self.root_boot_time_nanos()?;
        let seconds = seconds_nanos.div_euclid(1_000_000_000);
        ensure!(
            (0..=4_102_444_800).contains(&seconds),
            "启动时间超出 1970-2100 范围: {seconds}"
        );
        r.rows
            .push(vec!["BootTimeUnix".into(), seconds.to_string()]);
        r.rows.push(vec![
            "BootTimeUTC".into(),
            crate::report::utc(i64::try_from(seconds)?),
        ]);
        r.rows.push(vec![
            "BootTimeNanos".into(),
            seconds_nanos.rem_euclid(1_000_000_000).to_string(),
        ]);
        Ok(())
    }
    pub(super) fn pid_objects(&self, job: &Job) -> Result<Vec<u64>> {
        if self.isf.field("pid_namespace", "idr").is_ok() {
            let ns = self.isf.address("init_pid_ns")?;
            let idr = self.field_address(ns, "pid_namespace", "idr")?;
            let xa = self.field_address(idr, "idr", "idr_rt")?;
            return self.xarray_entries(xa, job).context("PID xarray");
        }
        let hash = self.vm.uint(self.isf.address("pid_hash")?, 8)?;
        let shift = self.vm.uint(self.isf.address("pidhash_shift")?, 4)?;
        ensure!(shift <= 20, "PID hash 达到上限");
        let ns = self.isf.address("init_pid_ns")?;
        let hlist_size = self.isf.data.key("user_types")["hlist_head"]
            .key("size")
            .as_u64()
            .context("hlist size")?;
        let first_layout = self.isf.layout("hlist_head", "first")?;
        let first_width = first_layout.width()?;
        let pid_chain_offset = self.isf.offset("upid", "pid_chain")?;
        let numbers_offset = self.isf.offset("pid", "numbers")?;
        let mut cursor = self.vm.cursor();
        let mut pids = Vec::new();
        let mut seen = HashSet::new();
        for i in 0..(1u64 << shift) {
            job.check()?;
            let head = hash + i * hlist_size;
            let mut n = first_layout.decode(
                cursor.uint(
                    head.checked_add(first_layout.offset)
                        .context("对象地址溢出")?,
                    first_width,
                )?,
            )?;
            while n != 0 {
                ensure!(
                    seen.insert(n) && seen.len() <= 1_000_000,
                    "PID hash 循环或上限"
                );
                let upid = n.checked_sub(pid_chain_offset).context("upid 地址下溢")?;
                if self.number(upid, "upid", "ns")? == ns {
                    pids.push(upid.checked_sub(numbers_offset).context("pid 地址下溢")?);
                }
                n = self.number(n, "hlist_node", "next")?;
            }
        }
        Ok(pids)
    }
}
/// Executable ranges and sorted symbols used to attribute kernel code pointers.
pub(super) struct CodeMap<'a> {
    pub ranges: Vec<(u64, u64, String)>,
    pub symbols: Vec<(u64, &'a str)>,
}
impl CodeMap<'_> {
    /// Nearest symbol, owning range and a verdict for one code pointer.
    pub fn describe(&self, target: u64) -> (String, String, &'static str) {
        let index = self.symbols.partition_point(|(a, _)| *a <= target);
        let symbol = match index.checked_sub(1).and_then(|i| self.symbols.get(i)) {
            None => "[unknown]".into(),
            Some(&(address, name)) if address == target => name.into(),
            Some(&(address, name)) => format!("{name}+{:#x}", target - address),
        };
        let owner = self
            .ranges
            .iter()
            .find(|(a, b, _)| target >= *a && target < *b)
            .map(|(_, _, name)| name.clone())
            .unwrap_or_else(|| "[unknown]".into());
        let reason = if owner == "kernel" {
            "KernelText"
        } else if owner == "kernel.init" {
            "KernelInitText"
        } else if owner == "[unknown]" {
            "OutsideKnownExecutableRanges"
        } else {
            "ModuleTarget; inspect hook"
        };
        (symbol, owner, reason)
    }
}
#[cfg(test)]
mod tests;
