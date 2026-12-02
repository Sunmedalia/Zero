use super::*;
use crate::bytes::Row as _;
// Windows 8 encodes 41 address bits; later kernels may encode 44.
// Sign-extend the exact symbol-declared width after the four alignment bits.
/// Exported kernel variables that point at well-known object types.
const KNOWN_TYPES: &[(&str, &str)] = &[
    ("ObpSymbolicLinkObjectType", "SymbolicLink"),
    ("IoFileObjectType", "File"),
    ("ExMutantObjectType", "Mutant"),
    ("PsProcessType", "Process"),
    ("PsThreadType", "Thread"),
    ("IoDriverObjectType", "Driver"),
    ("IoDeviceObjectType", "Device"),
];
fn decode_object_pointer(bits: u64, width: u64) -> Result<u64> {
    ensure!((1..=60).contains(&width), "句柄编码指针位宽无效");
    ensure!(bits <= (u64::MAX >> (64 - width)), "句柄编码指针溢出");
    let shift = 64 - width - 4;
    Ok((((bits << 4) << shift) as i64 >> shift) as u64)
}

/// Symbol-derived shape of `_OBJECT_HEADER`, resolved once per scan.
pub(super) struct ObjectHeaderLayout {
    type_index: bool,
    cookie: bool,
    /// Pre-read `ObHeaderCookie` byte when readable at layout construction.
    cookie_value: Option<u8>,
    info_mask: bool,
    /// Pre-read `ObpInfoMaskToOffset[0..4]` table when readable at layout construction.
    info_mask_offsets: Option<[u8; 4]>,
    /// `ObTypeIndexTable` base, resolved once. The table holds at most 256
    /// slots and is fixed for the lifetime of the image.
    type_table: u64,
    /// Decoded type name per index, filled on first use.
    type_names: std::cell::RefCell<std::collections::HashMap<u64, String>>,
}
/// (句柄, 对象头地址, 授权访问) 三元组与遍历诊断。
type HandleTriples = (Vec<(u64, u64, u64)>, Vec<String>);
impl Windows<'_> {
    /// 句柄表条目解码为 (句柄, 对象头地址, 授权访问)；页级失败记入诊断。
    /// handles 与 dumpfiles 共用同一张表的遍历与指针解码。
    pub(super) fn handle_entries(&self, table: u64, job: &Job) -> Result<HandleTriples> {
        let code = self.number(table, "_HANDLE_TABLE", "TableCode")?;
        let levels = code & 7;
        ensure!(levels <= 2, "不支持的句柄表层级");
        let root = code & !7;
        let max = self.number(table, "_HANDLE_TABLE", "NextHandleNeedingPool")?;
        ensure!(max / 4 <= MAX_OBJECTS as u64, "句柄表超限");
        let size = self.vm.isf.data.key("user_types")["_HANDLE_TABLE_ENTRY"]
            .key("size")
            .as_u64()
            .context("缺少句柄条目大小")?;
        ensure!(size > 0 && 4096 % size == 0, "无效句柄条目大小");
        let per = 4096 / size;
        let pointer_size = self.vm.pointer_size() as u64;
        let pointers_per_page = 4096 / pointer_size;
        let index_shift = pointers_per_page.trailing_zeros();
        let object_pointer_bits = self
            .vm
            .isf
            .has_field("_HANDLE_TABLE_ENTRY", "ObjectPointerBits");
        let pointer_bits_width = self
            .vm
            .isf
            .field("_HANDLE_TABLE_ENTRY", "ObjectPointerBits")
            .ok()
            .and_then(|field| field["type"].key("bit_length").as_u64());
        let access_field = if self
            .vm
            .isf
            .has_field("_HANDLE_TABLE_ENTRY", "GrantedAccessBits")
        {
            "GrantedAccessBits"
        } else {
            "GrantedAccess"
        };
        let mut out = Vec::new();
        let mut diagnostics = Vec::new();
        for first in (0..max / 4).step_by(usize::try_from(per)?) {
            job.check()?;
            let mut page = root;
            let slot = first / per;
            for level in (0..levels).rev() {
                let n = (slot >> (u32::try_from(level)? * index_shift)) & (pointers_per_page - 1);
                page = self.vm.pointer(add(page, n * pointer_size)?)?;
                if page == 0 {
                    break;
                }
            }
            if page == 0 {
                continue;
            }
            let mut entries = [0; 4096];
            if let Err(e) = self.vm.read(page, &mut entries) {
                diagnostics.push(format!("句柄表页 {page:#x}: {e:#}"));
                continue;
            }
            for index in first..(first + per).min(max / 4) {
                job.check()?;
                let entry = entries
                    .at(usize::try_from((index % per) * size)?..)?
                    .at(..usize::try_from(size)?)?;
                let read = (|| -> Result<Option<(u64, u64, u64)>> {
                    let header = if object_pointer_bits {
                        let bits = physical_number(
                            self.vm.isf,
                            entry,
                            "_HANDLE_TABLE_ENTRY",
                            "ObjectPointerBits",
                        )?;
                        if bits == 0 {
                            return Ok(None);
                        }
                        if pointer_size == 4 {
                            ensure!(bits <= (u32::MAX as u64 >> 4), "32 位句柄编码指针溢出");
                            bits.checked_shl(4).context("句柄对象指针溢出")? & u32::MAX as u64
                        } else {
                            let width = pointer_bits_width.context("句柄编码指针缺少位宽")?;
                            decode_object_pointer(bits, width)?
                        }
                    } else {
                        physical_number(self.vm.isf, entry, "_HANDLE_TABLE_ENTRY", "Object")? & !7
                    };
                    if header == 0 {
                        return Ok(None);
                    }
                    ensure!(self.vm.kernel(header), "无效对象头地址");
                    let access =
                        physical_number(self.vm.isf, entry, "_HANDLE_TABLE_ENTRY", access_field)?;
                    Ok(Some((index * 4, header, access)))
                })();
                match read {
                    Ok(Some(entry)) => out.push(entry),
                    Ok(None) => {}
                    Err(e) => diagnostics.push(format!("句柄 {:#x}: {e:#}", index * 4)),
                }
            }
        }
        Ok((out, diagnostics))
    }
    /// 句柄表中类型为 File 的对象体地址（FILE_OBJECT），供 dumpfiles 复用。
    pub(super) fn handle_files(&self, table: u64, job: &Job) -> Result<Vec<u64>> {
        let (entries, _) = self.handle_entries(table, job)?;
        let header_layout = self.object_header_layout();
        let mut out = Vec::new();
        for (_, header, _) in entries {
            job.check()?;
            if self
                .object_type(header, &header_layout)
                .is_ok_and(|kind| kind == "File")
                && let Ok(body) = self.field(header, "_OBJECT_HEADER", "Body")
            {
                out.push(body);
            }
        }
        Ok(out)
    }
    #[cfg(test)]
    pub(super) fn handles(&self, p: &Process, r: &mut Results, job: &Job) -> Result<()> {
        let header_layout = self.object_header_layout();
        self.handles_with_layout(p, &header_layout, r, job)
    }
    /// Resolve full registry key path from `_CM_KEY_BODY` -> `_CM_KEY_CONTROL_BLOCK` parent chain.
    fn key_full_name(
        &self,
        body: u64,
        has_trans: bool,
        has_compressed: bool,
        job: &Job,
    ) -> Result<String> {
        const KEY_HIVE_ENTRY: u64 = 0x04;
        const MAX_KCB_DEPTH: usize = 128;
        const MAX_KEY_NAME_BYTES: usize = 4096;

        let mut kcb = self.number(body, "_CM_KEY_BODY", "KeyControlBlock")?;
        if kcb == 0 || !self.vm.kernel(kcb) {
            return Ok(String::new());
        }
        let mut parts = Vec::new();
        let mut seen = HashSet::new();
        while parts.len() <= MAX_KCB_DEPTH {
            job.check()?;
            if !seen.insert(kcb) {
                bail!("KCB 父链循环");
            }
            let mut parent = self.number(kcb, "_CM_KEY_CONTROL_BLOCK", "ParentKcb")?;
            if parent == 0 {
                break;
            }
            ensure!(self.vm.kernel(parent), "KCB ParentKcb 无效");
            if has_trans {
                let flags = self.number(kcb, "_CM_KEY_CONTROL_BLOCK", "Flags")?;
                if flags & KEY_HIVE_ENTRY == KEY_HIVE_ENTRY {
                    kcb = parent;
                    if !seen.insert(kcb) {
                        bail!("KCB 父链循环");
                    }
                    parent = self.number(kcb, "_CM_KEY_CONTROL_BLOCK", "ParentKcb")?;
                    if parent != 0 {
                        ensure!(self.vm.kernel(parent), "KCB ParentKcb 无效");
                    }
                }
            }
            let name_block = self.number(kcb, "_CM_KEY_CONTROL_BLOCK", "NameBlock")?;
            if name_block == 0 || !self.vm.kernel(name_block) {
                break;
            }
            let name_len = usize::try_from(self.number(
                name_block,
                "_CM_NAME_CONTROL_BLOCK",
                "NameLength",
            )?)?;
            if name_len == 0 || name_len > MAX_KEY_NAME_BYTES {
                break;
            }
            let name_addr = self.field(name_block, "_CM_NAME_CONTROL_BLOCK", "Name")?;
            let mut raw = vec![0u8; name_len];
            self.vm.read(name_addr, &mut raw)?;
            let compressed = if has_compressed {
                self.number(name_block, "_CM_NAME_CONTROL_BLOCK", "Compressed")? != 0
            } else {
                true
            };
            let segment = if compressed || !name_len.is_multiple_of(2) {
                String::from_utf8_lossy(&raw).into_owned()
            } else {
                crate::bytes::utf16_lossy(&raw)
            };
            parts.push(segment);
            if parent == 0 {
                break;
            }
            kcb = parent;
        }
        ensure!(parts.len() <= MAX_KCB_DEPTH, "KCB 路径深度超过上限");
        parts.reverse();
        Ok(parts.join("\\"))
    }
    /// Resolve `_FILE_OBJECT` name with its `\Device\<name>` prefix when the device object is named.
    fn file_name_with_device(
        &self,
        body: u64,
        body_offset: Option<u64>,
        header_layout: &ObjectHeaderLayout,
    ) -> Result<String> {
        let file_name = self
            .vm
            .unicode(self.field(body, "_FILE_OBJECT", "FileName")?)?;
        let device_prefix = body_offset
            .and_then(|off| {
                let device = self.number(body, "_FILE_OBJECT", "DeviceObject").ok()?;
                if !self.vm.kernel(device) {
                    return None;
                }
                let header = device.checked_sub(off)?;
                let name = self.object_name(header, header_layout).ok()?;
                (!name.is_empty()).then(|| format!("\\Device\\{name}"))
            })
            .unwrap_or_default();
        Ok(format!("{device_prefix}{file_name}"))
    }
    pub(super) fn handles_with_layout(
        &self,
        p: &Process,
        header_layout: &ObjectHeaderLayout,
        r: &mut Results,
        job: &Job,
    ) -> Result<()> {
        let table = self.number(p.address, "_EPROCESS", "ObjectTable")?;
        if table == 0 {
            return Ok(());
        }
        let (entries, diagnostics) = self.handle_entries(table, job)?;
        for diagnostic in diagnostics {
            Self::issue(r, format!("PID {} handles", p.pid), diagnostic);
        }
        // Constant for the whole table; the row count can reach tens of
        // thousands, so these are built once.
        let pid = p.pid.to_string();
        let has_key_kcb = self.vm.isf.has_field("_CM_KEY_BODY", "KeyControlBlock")
            && self.vm.isf.has_field("_CM_KEY_CONTROL_BLOCK", "ParentKcb")
            && self.vm.isf.has_field("_CM_KEY_CONTROL_BLOCK", "NameBlock")
            && self
                .vm
                .isf
                .has_field("_CM_NAME_CONTROL_BLOCK", "NameLength")
            && self.vm.isf.has_field("_CM_NAME_CONTROL_BLOCK", "Name");
        let has_key_trans = self.vm.isf.has_field("_CM_KEY_BODY", "Trans")
            && self.vm.isf.has_field("_CM_KEY_CONTROL_BLOCK", "Flags");
        let has_ncb_compressed = self
            .vm
            .isf
            .has_field("_CM_NAME_CONTROL_BLOCK", "Compressed");
        let body_offset = self.vm.isf.offset("_OBJECT_HEADER", "Body").ok();
        for (handle, header, access) in entries {
            job.check()?;
            let read = (|| -> Result<Option<Vec<String>>> {
                let body = self.field(header, "_OBJECT_HEADER", "Body")?;
                let kind = self.object_type(header, header_layout)?;
                let name = match kind.as_str() {
                    "File" => self.file_name_with_device(body, body_offset, header_layout)?,
                    "Process" => {
                        let target = self.process(body)?;
                        format!("{} Pid {}", target.name, target.pid)
                    }
                    "Thread" => {
                        let tid = self.number(body, "_ETHREAD", "Cid.UniqueThread")?;
                        match self.number(body, "_ETHREAD", "Cid.UniqueProcess") {
                            Ok(tpid) => format!("Tid {tid} Pid {tpid}"),
                            Err(_) => format!("TID {tid}"),
                        }
                    }
                    "Key" if has_key_kcb => {
                        match self.key_full_name(body, has_key_trans, has_ncb_compressed, job) {
                            Ok(full) => full,
                            Err(e) => {
                                job.check()?;
                                Self::issue(
                                    r,
                                    format!("PID {} handle {:#x} Key", p.pid, handle),
                                    format!("{e:#}"),
                                );
                                String::new()
                            }
                        }
                    }
                    _ => self.object_name(header, header_layout)?,
                };
                Ok(Some(vec![
                    pid.clone(),
                    p.name.clone(),
                    hex(handle),
                    kind,
                    hex(body),
                    format!("{access:#x}"),
                    name,
                ]))
            })();
            match read {
                Ok(Some(row)) => r.rows.push(row),
                Ok(None) => {}
                Err(e) => Self::issue(
                    r,
                    format!("PID {} handle {:#x}", p.pid, handle),
                    format!("{e:#}"),
                ),
            }
        }
        Ok(())
    }
    /// Resolve the object-header shape once for a scan.
    pub(super) fn object_header_layout(&self) -> ObjectHeaderLayout {
        let cookie = self.vm.isf.raw_address("ObHeaderCookie").is_ok();
        let cookie_value = cookie
            .then(|| {
                self.symbol("ObHeaderCookie")
                    .and_then(|address| self.vm.uint(address, 1))
                    .ok()
                    .and_then(|value| u8::try_from(value).ok())
            })
            .flatten();
        let info_mask = self.vm.isf.has_field("_OBJECT_HEADER", "InfoMask");
        let info_mask_offsets = info_mask
            .then(|| {
                let mut offsets = [0u8; 4];
                self.symbol("ObpInfoMaskToOffset")
                    .and_then(|address| self.vm.read(address, &mut offsets))
                    .ok()
                    .map(|()| offsets)
            })
            .flatten();
        ObjectHeaderLayout {
            type_index: self.vm.isf.has_field("_OBJECT_HEADER", "TypeIndex"),
            cookie,
            cookie_value,
            info_mask,
            info_mask_offsets,
            type_table: self.symbol("ObTypeIndexTable").unwrap_or(0),
            type_names: Default::default(),
        }
    }
    /// Read a scalar in a physically carved object; embedded pointers still
    /// refer to the native kernel address space.
    pub(super) fn physical_field(&self, address: u64, ty: &str, field: &str) -> Result<u64> {
        let layout = self.vm.isf.layout(ty, field)?;
        let size = layout.width()?;
        ensure!(matches!(size, 1 | 2 | 4 | 8), "物理字段宽度无效");
        let mut bytes = [0u8; 8];
        self.vm
            .image
            .read(add(address, layout.offset)?, bytes.at_mut(..size)?)?;
        layout.decode(u64::from_le_bytes(bytes))
    }
    pub(super) fn object_type(&self, header: u64, layout: &ObjectHeaderLayout) -> Result<String> {
        if !layout.type_index {
            let ty = self.number(header, "_OBJECT_HEADER", "Type")?;
            ensure!(self.vm.kernel(ty), "旧版对象类型指针无效");
            return self.vm.unicode(self.field(ty, "_OBJECT_TYPE", "Name")?);
        }
        let encoded = self.number(header, "_OBJECT_HEADER", "TypeIndex")?;
        let index = if layout.cookie {
            let cookie = match layout.cookie_value {
                Some(cookie) => u64::from(cookie),
                None => self.vm.uint(self.symbol("ObHeaderCookie")?, 1)?,
            };
            encoded ^ cookie ^ ((header >> 8) & 255)
        } else {
            encoded
        };
        ensure!(index < 256, "对象类型索引越界");
        if let Some(name) = layout.type_names.borrow().get(&index) {
            return Ok(name.clone());
        }
        let table = if layout.type_table != 0 {
            layout.type_table
        } else {
            self.symbol("ObTypeIndexTable")?
        };
        let ty = self
            .vm
            .pointer(add(table, index * self.vm.pointer_size() as u64)?)?;
        ensure!(self.vm.kernel(ty), "无效对象类型");
        let name = match self.vm.unicode(self.field(ty, "_OBJECT_TYPE", "Name")?) {
            Ok(name) => name,
            // The type name buffer can be paged out; the kernel's exported
            // type variables still identify the same _OBJECT_TYPE pointer.
            Err(e) => KNOWN_TYPES
                .iter()
                .find(|(symbol, _)| {
                    self.symbol(symbol)
                        .and_then(|variable| self.vm.pointer(variable))
                        .is_ok_and(|known| known == ty)
                })
                .map(|(_, name)| (*name).to_string())
                .ok_or(e)?,
        };
        layout.type_names.borrow_mut().insert(index, name.clone());
        Ok(name)
    }
    pub(super) fn object_name(&self, header: u64, layout: &ObjectHeaderLayout) -> Result<String> {
        if !layout.info_mask {
            let offset = self.number(header, "_OBJECT_HEADER", "NameInfoOffset")?;
            if offset == 0 {
                return Ok(String::new());
            }
            let info = header.checked_sub(offset).context("旧版对象名称地址下溢")?;
            return self
                .vm
                .unicode(self.field(info, "_OBJECT_HEADER_NAME_INFO", "Name")?);
        }
        let mask = self.number(header, "_OBJECT_HEADER", "InfoMask")?;
        if mask & 2 == 0 {
            return Ok(String::new());
        }
        let offset = match layout.info_mask_offsets {
            Some(offsets) => u64::from(*offsets.at(usize::try_from(mask & 3)?)?),
            None => self
                .vm
                .uint(add(self.symbol("ObpInfoMaskToOffset")?, mask & 3)?, 1)?,
        };
        let info = header.checked_sub(offset).context("对象名称地址下溢")?;
        self.vm
            .unicode(self.field(info, "_OBJECT_HEADER_NAME_INFO", "Name")?)
    }
    pub(super) fn scan_processes(
        &self,
        plugin: Plugin,
        options: &Options,
        job: &Job,
    ) -> Result<Results> {
        let mut r = self.result(plugin);
        if plugin == Plugin::WinPsscan {
            let pid_filter = Self::options_pid_set(options);
            for p in self
                .pool_processes(job)?
                .into_iter()
                .filter(|p| pid_filter.as_ref().is_none_or(|set| set.contains(&p.pid)))
            {
                r.rows.push(p.row());
            }
            return Ok(r);
        }
        let (listed, diagnostics) = self.processes_partial(job)?;
        r.complete = diagnostics.is_empty();
        r.diagnostics = diagnostics;
        let mut processes = BTreeMap::<u64, (Process, [bool; 4])>::new();
        for process in &listed {
            job.check()?;
            match self.vm.translate(process.address) {
                Ok(physical) => {
                    processes.insert(physical, (process.clone(), [true, false, false, false]));
                }
                Err(error) => Self::issue(&mut r, format!("psxview PID {}", process.pid), error),
            }
        }
        match self.pool_processes(job) {
            Ok(scanned) => {
                for process in scanned {
                    job.check()?;
                    processes
                        .entry(process.address)
                        .or_insert((process, [false; 4]))
                        .1[1] = true;
                }
            }
            Err(error) => {
                job.check()?;
                Self::issue(&mut r, "psxview psscan", error);
            }
        }

        let header_layout = self.object_header_layout();
        let threads = self.pool_artifacts(Plugin::WinThrdscan, job)?;
        r.complete &= threads.complete;
        r.diagnostics.extend(threads.diagnostics);
        let shifted_create_time = self.vm.isf.has_field("_ETHREAD", "ThreadsProcess");
        for row in &threads.rows {
            job.check()?;
            let read = (|| -> Result<(u64, Process)> {
                let thread = u64::from_str_radix(row.cell(1).trim_start_matches("0x"), 16)?;
                let pid = row.cell(2).parse::<u64>()?;
                let address = self.thread_owner(thread)?;
                let (physical, process) = self.psxview_process(address, &header_layout)?;
                ensure!(process.pid == pid, "ETHREAD CID 与归属进程的 PID 不一致");
                let thread_created = self.number(thread, "_ETHREAD", "CreateTime").map(|value| {
                    if shifted_create_time {
                        value >> 3
                    } else {
                        value
                    }
                });
                if let Ok(created) = thread_created
                    && created >= 116_444_736_000_000_000
                {
                    ensure!(created >= process.created, "线程早于归属进程创建");
                }
                Ok((physical, process))
            })();
            match read {
                Ok((physical, process)) => {
                    processes.entry(physical).or_insert((process, [false; 4])).1[2] = true;
                }
                Err(error) => {
                    Self::issue(&mut r, format!("psxview thrdscan {}", row.cell(1)), error)
                }
            }
        }

        for csrss in listed
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case("csrss.exe") && p.exited == 0)
        {
            job.check()?;
            let mut probe = self.result(Plugin::WinHandles);
            if let Err(error) = self.handles_with_layout(csrss, &header_layout, &mut probe, job) {
                job.check()?;
                Self::issue(&mut r, format!("psxview csrss PID {}", csrss.pid), error);
            }
            r.complete &= probe.complete;
            r.diagnostics.extend(probe.diagnostics);
            for row in probe.rows.iter().filter(|row| row.cell(3) == "Process") {
                job.check()?;
                let identity = u64::from_str_radix(row.cell(4).trim_start_matches("0x"), 16)
                    .map_err(anyhow::Error::from)
                    .and_then(|address| self.psxview_process(address, &header_layout));
                match identity {
                    Ok((physical, process)) => {
                        processes.entry(physical).or_insert((process, [false; 4])).1[3] = true;
                    }
                    Err(error) => {
                        Self::issue(&mut r, format!("psxview csrss {}", row.cell(4)), error)
                    }
                }
            }
        }

        for (_, (process, [listed, scanned, threads, csrss])) in processes {
            job.check()?;
            if options.pid.is_none_or(|pid| process.pid == u64::from(pid)) {
                r.rows.push(vec![
                    process.pid.to_string(),
                    process.name,
                    if process.physical {
                        format!("physical:{:#x}", process.address)
                    } else {
                        hex(process.address)
                    },
                    listed.to_string(),
                    scanned.to_string(),
                    threads.to_string(),
                    csrss.to_string(),
                    filetime(process.exited),
                ]);
            }
        }
        Ok(r)
    }

    fn psxview_process(&self, address: u64, layout: &ObjectHeaderLayout) -> Result<(u64, Process)> {
        ensure!(self.vm.kernel(address), "归属进程地址无效");
        let body_offset = self.vm.isf.offset("_OBJECT_HEADER", "Body")?;
        let header = address.checked_sub(body_offset).context("进程对象头下溢")?;
        ensure!(
            self.object_type(header, layout)? == "Process",
            "归属对象类型不是 Process"
        );
        let process = self.process(address)?;
        Ok((self.vm.translate(address)?, process))
    }

    fn pool_processes(&self, job: &Job) -> Result<Vec<Process>> {
        let isf = self.vm.isf;
        let header_size = isf.data.key("user_types")["_POOL_HEADER"]
            .key("size")
            .as_u64()
            .context("缺少 _POOL_HEADER")?;
        let size = isf.data.key("user_types")["_EPROCESS"]
            .key("size")
            .as_u64()
            .context("缺少 _EPROCESS")?;
        ensure!(size <= 65536 && header_size <= 64, "无效进程池结构大小");
        let tag_offset = isf.offset("_POOL_HEADER", "PoolTag")?;
        let alignment = if self.vm.pointer_size() == 4 { 8 } else { 16 };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        self.prefetch_pool_tags(job)?;
        for tag in [b"Proc".as_slice(), b"Pro\xe3".as_slice()] {
            for hit in self.vm.image.scan(tag, job)? {
                job.check()?;
                let Some(header) = hit.checked_sub(tag_offset) else {
                    continue;
                };
                if header % alignment != 0 {
                    continue;
                }
                let mut bytes = vec![0; usize::try_from(header_size)?];
                if self.vm.image.read(header, &mut bytes).is_err() {
                    continue;
                }
                let block = physical_number(isf, &bytes, "_POOL_HEADER", "BlockSize")? * alignment;
                if block < header_size + size || block > 4096 {
                    continue;
                }
                // Object optional headers vary: locate and validate the object body inside the allocation.
                for delta in (header_size..=block - size).step_by(usize::try_from(alignment)?) {
                    let address = header + delta;
                    if !seen.insert(address) {
                        continue;
                    }
                    let mut b = vec![0; usize::try_from(size)?];
                    if self.vm.image.read(address, &mut b).is_err() {
                        continue;
                    }
                    let parsed = (|| -> Result<Process> {
                        let pid = physical_number(isf, &b, "_EPROCESS", "UniqueProcessId")?;
                        ensure!(pid <= u32::MAX as u64 && pid % 4 == 0, "无效 PID");
                        let offset = usize::try_from(isf.offset("_EPROCESS", "ImageFileName")?)?;
                        let len = isf.size("_EPROCESS", "ImageFileName")?;
                        let raw = b.get(offset..offset + len).context("进程名称越界")?;
                        let name = crate::bytes::c_str(raw);
                        ensure!(
                            !name.is_empty()
                                && name.iter().all(|b| b.is_ascii_graphic() || *b == b' '),
                            "无效名称"
                        );
                        let dtb = physical_number(isf, &b, "_EPROCESS", "Pcb.DirectoryTableBase")?
                            & self.vm.root_mask();
                        ensure!(dtb != 0, "缺少 DTB");
                        let mut page = vec![0; if self.vm.paging()?.pae { 32 } else { 4096 }];
                        self.vm.image.read(dtb, &mut page)?;
                        let links =
                            physical_number(isf, &b, "_EPROCESS", "ActiveProcessLinks.Flink")?;
                        ensure!(self.vm.kernel(links), "无效进程链表指针");
                        let threads = physical_number(isf, &b, "_EPROCESS", "ActiveThreads")?;
                        ensure!(threads <= 65536, "无效线程数");
                        let created = physical_number(isf, &b, "_EPROCESS", "CreateTime")?;
                        ensure!(
                            pid <= 4 || created >= 116_444_736_000_000_000,
                            "无效创建时间"
                        );
                        Ok(Process {
                            address,
                            physical: true,
                            pid,
                            ppid: physical_number(
                                isf,
                                &b,
                                "_EPROCESS",
                                "InheritedFromUniqueProcessId",
                            )?,
                            name: String::from_utf8_lossy(name).into_owned(),
                            dtb,
                            threads,
                            handles: None,
                            created,
                            exited: physical_number(isf, &b, "_EPROCESS", "ExitTime")?,
                            session_id: physical_number(isf, &b, "_EPROCESS", "Session")
                                .ok()
                                .filter(|&s| self.vm.kernel(s))
                                .and_then(|s| {
                                    self.number(s, "_MM_SESSION_SPACE", "SessionId").ok()
                                }),
                            wow64: physical_number(isf, &b, "_EPROCESS", "Wow64Process")
                                .or_else(|_| physical_number(isf, &b, "_EPROCESS", "WoW64Process"))
                                .is_ok_and(|p| p != 0),
                        })
                    })();
                    if let Ok(p) = parsed {
                        out.push(p);
                        break;
                    }
                }
            }
        }
        out.sort_by_key(|p| p.address);
        Ok(out)
    }
}
pub(super) fn physical_number(isf: &Isf, bytes: &[u8], ty: &str, field: &str) -> Result<u64> {
    let layout = isf.layout(ty, field)?;
    let offset = usize::try_from(layout.offset)?;
    let size = layout.width()?;
    ensure!(matches!(size, 1 | 2 | 4 | 8), "无效物理字段宽度");
    let mut b = [0; 8];
    b.at_mut(..size)?.copy_from_slice(
        bytes
            .get(offset..offset.checked_add(size).context("物理字段偏移溢出")?)
            .context("物理字段越界")?,
    );
    layout.decode(u64::from_le_bytes(b))
}

#[cfg(test)]
mod tests {
    #[test]
    fn encoded_object_addresses_sign_extend_the_declared_width() {
        for (address, width) in [(0xfffffa8000c12340, 41), (0xffffc10000a12340, 44)] {
            let bits = (address >> 4) & ((1u64 << width) - 1);
            assert_eq!(super::decode_object_pointer(bits, width).unwrap(), address);
        }
        assert!(super::decode_object_pointer(1 << 41, 41).is_err());
        assert!(super::decode_object_pointer(1, 0).is_err());
        assert!(super::decode_object_pointer(1, 61).is_err());
    }

    use super::super::tests::{fixture, image};
    use super::*;
    use serde_json::json;
    #[test]
    fn win7_x86_raw_handles_use_1024_pointer_fanout_without_cookie() {
        let (mut b, mut isf) = fixture();
        let k = 0x80000000u64;
        isf.data["base_types"]["pointer"]["size"] = json!(4);
        isf.data["base_types"]["u32"] = json!({"size":4});
        isf.data["metadata"]["windows"]["pdb"]["machine_type"] = json!(0x14c);
        let field = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u32"}});
        for (name, size, fields) in [
            (
                "_HANDLE_TABLE",
                8,
                json!({"TableCode":field(0),"NextHandleNeedingPool":field(4)}),
            ),
            (
                "_HANDLE_TABLE_ENTRY",
                8,
                json!({"Object":field(0),"GrantedAccess":field(4)}),
            ),
            (
                "_OBJECT_HEADER",
                40,
                json!({"TypeIndex":field(0),"InfoMask":field(4),"Body":field(32)}),
            ),
            (
                "_OBJECT_TYPE",
                16,
                json!({"Name":{"offset":0,"type":{"kind":"struct","name":"_UNICODE_STRING"}}}),
            ),
        ] {
            isf.data["user_types"][name] = json!({"size":size,"fields":fields});
        }
        isf.data["symbols"]["ObTypeIndexTable"] = json!({"address":0x9000});
        let put32 = |b: &mut [u8], at: usize, n: u64| {
            b[at..at + 4].copy_from_slice(&(n as u32).to_le_bytes())
        };
        b[0x1000..0x2000].fill(0);
        b[0x3000..0x4000].fill(0);
        put32(&mut b, 0x1000 + 512 * 4, 0x3003);
        for i in 0..32 {
            put32(&mut b, 0x3000 + i * 4, 0x8003 + i as u64 * 4096);
        }
        put32(&mut b, 0x9050, k + 0x4000);
        put32(&mut b, 0xc000, k + 0x5002);
        // The first 1024 leaf slots are empty. Slot 1024 follows root[1], then row[0].
        put32(&mut b, 0xc004, (512 * 1024 + 1) * 4);
        put32(&mut b, 0xd004, k + 0x6000);
        put32(&mut b, 0xe000, k + 0x7000);
        put32(&mut b, 0xf000, k + 0x8003);
        put32(&mut b, 0xf004, 0x123);
        put32(&mut b, 0x10000, 7);
        put32(&mut b, 0x11000 + 7 * 4, k + 0xa000);
        b[0x12000..0x12004].copy_from_slice(&[10, 0, 10, 0]);
        put32(&mut b, 0x12008, k + 0xb000);
        for (i, c) in "Event".encode_utf16().enumerate() {
            b[0x13000 + i * 2..0x13002 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: k,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let p = engine.process(k + 0x1000).unwrap();
        let mut result = engine.result(Plugin::WinHandles);
        engine.handles(&p, &mut result, &Job::default()).unwrap();
        assert!(result.complete, "{:?}", result.diagnostics);
        assert_eq!(result.rows.len(), 1);
        assert_eq!(result.rows[0][2], hex(512 * 1024 * 4));
        assert_eq!(result.rows[0][3], "Event");
        assert_eq!(result.rows[0][5], "0x123");
    }

    #[test]
    fn key_handles_resolve_kcb_paths_with_hive_entry_skip_and_utf16() {
        let (mut b, mut isf) = fixture();
        let k = super::super::tests::K;
        let ptr = |offset| json!({"offset":offset,"type":{"kind":"pointer"}});
        let u16f = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u16"}});
        let u32f = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u32"}});
        let bit = |pos, len| json!({"offset":0,"type":{"kind":"bitfield","bit_position":pos,"bit_length":len,"type":{"kind":"base","name":"u32"}}});
        isf.data["base_types"]["u16"] = json!({"size":2});
        isf.data["base_types"]["u32"] = json!({"size":4});
        isf.data["user_types"]["_CM_KEY_BODY"] = json!({
            "size": 24,
            "fields": {"KeyControlBlock": ptr(0), "Trans": ptr(8)}
        });
        isf.data["user_types"]["_CM_KEY_CONTROL_BLOCK"] = json!({
            "size": 32,
            "fields": {"Flags": u32f(0), "ParentKcb": ptr(8), "NameBlock": ptr(16)}
        });
        isf.data["user_types"]["_CM_NAME_CONTROL_BLOCK"] = json!({
            "size": 16,
            "fields": {"Compressed": bit(0, 1), "NameLength": u16f(4), "Name": {"offset": 6, "type": {"kind": "array", "count": 1, "subtype": {"kind": "base", "name": "u16"}}}}
        });
        isf.invalidate_layouts();

        // KCB chain: Run (UTF-16LE, uncompressed) -> SOFTWARE_HIVE_ENTRY (Flags=0x4, skipped)
        // -> SOFTWARE (compressed ASCII) -> MACHINE (compressed ASCII) -> REGISTRY (ParentKcb=0).
        // Fixture maps K+0x1e000 -> phys 0x26000.
        let put = super::super::tests::put;
        let body_va = k + 0x1e000;
        let kcb_run_va = k + 0x1e040;
        let kcb_hive_va = k + 0x1e080;
        let kcb_sw_va = k + 0x1e0c0;
        let kcb_mach_va = k + 0x1e100;
        let kcb_root_va = k + 0x1e140;
        let nb_run_va = k + 0x1e200;
        let nb_sw_va = k + 0x1e240;
        let nb_mach_va = k + 0x1e280;

        put(&mut b, 0x26000, kcb_run_va); // body.KeyControlBlock
        // kcb_run
        put(&mut b, 0x26040, 0);
        put(&mut b, 0x26048, kcb_hive_va);
        put(&mut b, 0x26050, nb_run_va);
        // kcb_hive (KEY_HIVE_ENTRY = 0x4; skipped when Trans present)
        put(&mut b, 0x26080, 0x04);
        put(&mut b, 0x26088, kcb_sw_va);
        put(&mut b, 0x26090, nb_sw_va);
        // kcb_sw
        put(&mut b, 0x260c0, 0);
        put(&mut b, 0x260c8, kcb_mach_va);
        put(&mut b, 0x260d0, nb_sw_va);
        // kcb_mach
        put(&mut b, 0x26100, 0);
        put(&mut b, 0x26108, kcb_root_va);
        put(&mut b, 0x26110, nb_mach_va);
        // kcb_root (ParentKcb = 0)
        put(&mut b, 0x26140, 0);
        put(&mut b, 0x26148, 0);
        put(&mut b, 0x26150, 0);

        // NameBlocks:
        // Run (uncompressed UTF-16LE: Compressed=0, len=6 bytes)
        b[0x26200..0x26204].copy_from_slice(&0u32.to_le_bytes());
        b[0x26204..0x26206].copy_from_slice(&6u16.to_le_bytes());
        let run_u16: Vec<u8> = "Run".encode_utf16().flat_map(u16::to_le_bytes).collect();
        b[0x26206..0x26206 + run_u16.len()].copy_from_slice(&run_u16);
        // SOFTWARE (compressed ASCII: Compressed=1, len=8)
        b[0x26240..0x26244].copy_from_slice(&1u32.to_le_bytes());
        b[0x26244..0x26246].copy_from_slice(&8u16.to_le_bytes());
        b[0x26246..0x2624e].copy_from_slice(b"SOFTWARE");
        // MACHINE (compressed ASCII: Compressed=1, len=7)
        b[0x26280..0x26284].copy_from_slice(&1u32.to_le_bytes());
        b[0x26284..0x26286].copy_from_slice(&7u16.to_le_bytes());
        b[0x26286..0x2628d].copy_from_slice(b"MACHINE");

        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: k,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert_eq!(
            engine
                .key_full_name(body_va, true, true, &Job::default())
                .unwrap(),
            "MACHINE\\SOFTWARE\\Run"
        );
        // Cycle detection rejects self-referential KCB parent links.
        put(&mut b, 0x26108, kcb_run_va);
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: k,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert!(
            engine
                .key_full_name(body_va, true, true, &Job::default())
                .is_err()
        );
    }
}
