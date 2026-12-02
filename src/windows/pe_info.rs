//! In-memory PE metadata: the import address table of each process image
//! and the fixed version resource of loaded modules.
use super::*;
use crate::bytes::le_u32;

const IMPORT_LIMIT: u32 = 65536;
const RESOURCE_LIMIT: usize = 4096;
const VS_FIXED_SIGNATURE: u32 = 0xfeef_04bd;
const RT_VERSION: u32 = 16;

/// The parts of a mapped PE header these plugins read.
#[derive(Debug, PartialEq)]
pub(super) struct Header {
    pub wide: bool,
    pub machine: u16,
    pub size: u32,
    /// (RVA, size) of the export, import, resource, exception and debug data directories.
    pub exports: (u32, u32),
    pub imports: (u32, u32),
    pub resources: (u32, u32),
    pub exceptions: (u32, u32),
    pub debug: (u32, u32),
}

pub(super) fn parse_header(bytes: &[u8]) -> Result<Header> {
    ensure!(bytes.len() >= 0x40 && bytes.at(..2)? == b"MZ", "缺少 MZ 头");
    let at = u32::from_le_bytes(bytes.at(0x3c..0x40)?.try_into()?) as usize;
    let optional = at.checked_add(24).context("PE 头越界")?;
    let nt = bytes.get(at..optional).context("PE 头越界")?;
    ensure!(nt.at(..4)? == b"PE\0\0", "缺少 PE 签名");
    let machine = u16::from_le_bytes(nt.at(4..6)?.try_into()?);
    let magic = u16::from_le_bytes(
        bytes
            .get(optional..optional.checked_add(2).context("可选头越界")?)
            .context("可选头越界")?
            .try_into()?,
    );
    let wide = match magic {
        0x10b => false,
        0x20b => true,
        _ => bail!("可选头 magic 无效: {magic:#x}"),
    };
    let u32_at = |offset: usize| -> Result<u32> {
        let start = optional.checked_add(offset).context("可选头越界")?;
        let end = start.checked_add(4).context("可选头越界")?;
        Ok(u32::from_le_bytes(
            bytes.get(start..end).context("可选头越界")?.try_into()?,
        ))
    };
    let directories = if wide { 112 } else { 96 };
    let count = u32_at(directories - 4)?;
    let directory = |index: u32| -> Result<(u32, u32)> {
        if index >= count {
            return Ok((0, 0));
        }
        let offset = directories
            .checked_add((index as usize).checked_mul(8).context("可选头目录溢出")?)
            .context("可选头目录溢出")?;
        Ok((u32_at(offset)?, u32_at(offset + 4)?))
    };
    Ok(Header {
        wide,
        machine,
        size: u32_at(56)?,
        exports: directory(0)?,
        imports: directory(1)?,
        resources: directory(2)?,
        exceptions: directory(3)?,
        debug: directory(6)?,
    })
}

/// Decode a VS_VERSIONINFO block into `major.minor.build.revision` file
/// and product versions.
pub(super) fn fixed_version(bytes: &[u8]) -> Option<(String, String)> {
    let at = memchr::memmem::find(bytes, &VS_FIXED_SIGNATURE.to_le_bytes())?;
    let fixed = bytes.get(at..at + 52)?;
    let word = |offset: usize| le_u32(fixed, offset).unwrap_or_default();
    let format =
        |ms: u32, ls: u32| format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff);
    Some((format(word(8), word(12)), format(word(16), word(20))))
}

/// Classify the first bytes of an ETW entry point.
pub(super) fn etw_patch(bytes: &[u8]) -> &'static str {
    match bytes {
        [0xc3, ..] => "Patched: ret",
        [0xc2, _, _, ..] => "Patched: ret imm16",
        [0x33, 0xc0, 0xc3, ..] | [0x31, 0xc0, 0xc3, ..] => "Patched: xor eax,eax; ret",
        [0x33, 0xc0, 0xc2, _, _, ..] | [0x31, 0xc0, 0xc2, _, _, ..] => {
            "Patched: xor eax,eax; ret imm16"
        }
        [0x48, 0x33, 0xc0, 0xc3, ..] | [0x48, 0x31, 0xc0, 0xc3, ..] => "Patched: xor rax,rax; ret",
        [0xb8, _, _, _, _, 0xc3, ..] => "Patched: mov eax,imm; ret",
        [0xb8, _, _, _, _, 0xc2, _, _, ..] => "Patched: mov eax,imm; ret imm16",
        [0x48, 0xc7, 0xc0, _, _, _, _, 0xc3, ..] => "Patched: mov rax,imm; ret",
        [0xe9, ..] | [0xff, 0x25, ..] => "Hooked: jmp",
        [0xcc, ..] => "Patched: int3",
        [0x90, 0x90, 0x90, ..] => "Patched: nop sled",
        _ => "Normal",
    }
}
const ETW_TARGETS: &[(&str, &[&str])] = &[
    (
        "\\ntdll.dll",
        &[
            "EtwEventWrite",
            "EtwEventWriteFull",
            "EtwpEventWriteFull",
            "NtTraceEvent",
            "ZwTraceEvent",
            "NtTraceControl",
            "ZwTraceControl",
        ],
    ),
    ("\\advapi32.dll", &["EventWrite", "TraceEvent"]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportTarget {
    Code(u32),
    Forwarder(u32),
}

fn is_known_forwarder_dll(dll: &str) -> bool {
    let lower = dll.to_ascii_lowercase();
    let stem = lower.strip_suffix(".dll").unwrap_or(&lower);
    matches!(
        stem,
        "ntdll" | "kernelbase" | "sechost" | "kernel32" | "advapi32" | "rpcrt4"
    ) || stem.starts_with("api-ms-win-")
        || stem.starts_with("ext-ms-win-")
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

impl Windows<'_> {
    fn read_image(&self, vm: &Memory<'_>, base: u64, rva: u32, out: &mut [u8]) -> Result<()> {
        vm.read(add(base, u64::from(rva))?, out)
    }
    fn image_header(&self, vm: &Memory<'_>, base: u64) -> Result<Header> {
        let mut bytes = vec![0; 4096];
        vm.read(base, &mut bytes)?;
        parse_header(&bytes)
    }
    fn ascii_at(&self, vm: &Memory<'_>, base: u64, rva: u32) -> Result<String> {
        let mut bytes = vec![0; 256];
        // Names may end near a page boundary; shrink until the read succeeds.
        let mut length = bytes.len();
        loop {
            match self.read_image(vm, base, rva, bytes.at_mut(..length)?) {
                Ok(()) => break,
                Err(e) if length <= 16 => return Err(e),
                Err(_) => length /= 2,
            }
        }
        let end = bytes
            .at(..length)?
            .iter()
            .position(|b| *b == 0)
            .context("导入名称未终止")?;
        ensure!(
            bytes.at(..end)?.iter().all(|b| b.is_ascii_graphic()),
            "导入名称包含非 ASCII 字符"
        );
        Ok(String::from_utf8_lossy(bytes.at(..end)?).into_owned())
    }
    /// windows.iat: the import table of each process's main image.
    pub(super) fn iat(&self, p: &Process, r: &mut Results, job: &Job) -> Result<()> {
        if p.pid <= 4 || self.peb(p)?.is_none() {
            return Ok(());
        }
        let vm = self.process_memory(p)?;
        let (base, ..) = self
            .dlls_partial(p, job, None)?
            .into_iter()
            .next()
            .context("进程没有主映像")?;
        let header = self.image_header(&vm, base)?;
        let (directory, size) = header.imports;
        if directory == 0 || size == 0 {
            return Ok(());
        }
        let width = if header.wide { 8 } else { 4 };
        let ordinal = if header.wide { 1u64 << 63 } else { 1 << 31 };
        for index in 0..IMPORT_LIMIT {
            job.check()?;
            let mut descriptor = [0u8; 20];
            self.read_image(&vm, base, directory + index * 20, &mut descriptor)?;
            let word = |at: usize| le_u32(&descriptor, at).unwrap_or_default();
            let (lookup, name, thunks) = (word(0), word(12), word(16));
            if name == 0 && thunks == 0 {
                break;
            }
            let library = self
                .ascii_at(&vm, base, name)
                .unwrap_or_else(|_| "[unreadable]".into());
            let lookup = if lookup == 0 { thunks } else { lookup };
            for slot in 0..IMPORT_LIMIT {
                let read = (|| -> Result<Option<Vec<String>>> {
                    let mut entry = [0u8; 8];
                    self.read_image(
                        &vm,
                        base,
                        lookup + slot * width,
                        entry.at_mut(..width as usize)?,
                    )?;
                    let value = u64::from_le_bytes(entry);
                    if value == 0 {
                        return Ok(None);
                    }
                    let function = if value & ordinal != 0 {
                        format!("Ordinal#{}", value & 0xffff)
                    } else {
                        self.ascii_at(&vm, base, crate::bytes::low_u32(value).wrapping_add(2))?
                    };
                    let mut bound = [0u8; 8];
                    self.read_image(
                        &vm,
                        base,
                        thunks + slot * width,
                        bound.at_mut(..width as usize)?,
                    )?;
                    Ok(Some(vec![
                        p.pid.to_string(),
                        p.name.clone(),
                        library.clone(),
                        function,
                        hex(u64::from_le_bytes(bound)),
                    ]))
                })();
                match read {
                    Ok(Some(row)) => r.rows.push(row),
                    Ok(None) => break,
                    Err(e) => {
                        Self::issue(
                            r,
                            format!("PID {} {library}[{slot}]", p.pid),
                            format!("{e:#}"),
                        );
                        break;
                    }
                }
            }
        }
        Ok(())
    }
    /// Resolve export targets for a set of exported names in a single walk of the export name table,
    /// distinguishing real code RVAs from PE Export Forwarders pointing inside `[directory, directory + size)`.
    fn export_rvas(
        &self,
        vm: &Memory<'_>,
        base: u64,
        header: &Header,
        wanted: &[&str],
        job: &Job,
    ) -> Result<Vec<(String, ExportTarget)>> {
        let (directory, size) = header.exports;
        if directory == 0 || size == 0 || wanted.is_empty() {
            return Ok(Vec::new());
        }
        let export_end = directory.checked_add(size).context("导出目录范围溢出")?;
        let mut table = [0u8; 40];
        self.read_image(vm, base, directory, &mut table)?;
        let word = |at: usize| le_u32(&table, at).unwrap_or_default();
        let (names, functions, name_table, ordinals) = (word(24), word(28), word(32), word(36));
        ensure!(names <= IMPORT_LIMIT, "导出名称数量超限");
        let mut pointers = vec![0u8; names as usize * 4];
        self.read_image(vm, base, name_table, &mut pointers)?;
        let mut found: std::collections::HashMap<String, ExportTarget> =
            std::collections::HashMap::new();
        for (index, pointer) in pointers.chunks_exact(4).enumerate() {
            job.check()?;
            let rva = u32::from_le_bytes(pointer.try_into()?);
            let Ok(name) = self.ascii_at(vm, base, rva) else {
                continue;
            };
            let Some(&matched) = wanted.iter().find(|&&w| w == name) else {
                continue;
            };
            let ordinal_rva = u32::try_from(index)?
                .checked_mul(2)
                .and_then(|offset| ordinals.checked_add(offset))
                .context("导出序号表偏移溢出")?;
            let mut ordinal = [0u8; 2];
            self.read_image(vm, base, ordinal_rva, &mut ordinal)?;
            let func_rva_at = u32::from(u16::from_le_bytes(ordinal))
                .checked_mul(4)
                .and_then(|offset| functions.checked_add(offset))
                .context("导出函数表偏移溢出")?;
            let mut function = [0u8; 4];
            self.read_image(vm, base, func_rva_at, &mut function)?;
            let target_rva = u32::from_le_bytes(function);
            let target = if target_rva >= directory && target_rva < export_end {
                ExportTarget::Forwarder(target_rva)
            } else {
                ExportTarget::Code(target_rva)
            };
            found.insert(matched.to_owned(), target);
            if found.len() == wanted.len() {
                break;
            }
        }
        Ok(wanted
            .iter()
            .filter_map(|&name| found.get(name).map(|&target| (name.to_owned(), target)))
            .collect())
    }

    /// 对 `ff 25` 间接跳转进一步解析 IAT 目标，避免正常系统 DLL 转发桩误报 `Hooked: jmp`。
    fn classify_etw_code(
        &self,
        vm: &Memory<'_>,
        header: &Header,
        entry_va: u64,
        bytes: &[u8; 8],
        dlls: &[(u64, u64, String, String)],
    ) -> String {
        let [0xff, 0x25, d0, d1, d2, d3, ..] = *bytes else {
            return etw_patch(bytes).into();
        };
        let slot = if header.wide {
            let disp = i64::from(i32::from_le_bytes([d0, d1, d2, d3]));
            entry_va
                .checked_add(6)
                .and_then(|rip| rip.checked_add_signed(disp))
        } else {
            Some(u64::from(u32::from_le_bytes([d0, d1, d2, d3])))
        };
        let width = if header.wide { 8 } else { 4 };
        let Some(target) = slot.and_then(|addr| vm.uint(addr, width).ok()) else {
            return "Hooked: jmp (IAT unreadable)".into();
        };
        if let Some((_, _, target_path, _)) = dlls.iter().find(|(b, sz, _, _)| {
            target >= *b && b.checked_add(*sz).is_some_and(|end| target < end)
        }) {
            let file_name = target_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(target_path);
            if is_known_forwarder_dll(file_name) {
                let mut target_bytes = [0u8; 8];
                return match vm.read(target, &mut target_bytes) {
                    Ok(()) => {
                        let inner = etw_patch(&target_bytes);
                        if inner == "Normal" {
                            format!("Normal (IAT -> {file_name})")
                        } else {
                            format!("IAT -> {file_name} ({inner})")
                        }
                    }
                    Err(_) => format!("IAT -> {file_name} (target unreadable @ {target:#x})"),
                };
            }
            return format!("Hooked: jmp (IAT -> {file_name} @ {target:#x})");
        }
        format!("Hooked: jmp (IAT -> {target:#x})")
    }

    /// windows.etwpatch: first bytes of ntdll & advapi32 ETW entry points per process.
    pub(super) fn etwpatch(&self, p: &Process, r: &mut Results, job: &Job) -> Result<()> {
        let vm = self.process_memory(p)?;
        let dlls = self.dlls_partial(p, job, None)?;
        let mut seen = HashSet::new();
        for &(suffix, functions) in ETW_TARGETS {
            for (base, _, path, _) in dlls
                .iter()
                .filter(|(_, _, path, _)| path.to_ascii_lowercase().ends_with(suffix))
            {
                job.check()?;
                let header = match self.image_header(&vm, *base) {
                    Ok(header) => header,
                    Err(e) => {
                        Self::issue(r, format!("PID {} {path}", p.pid), format!("{e:#}"));
                        continue;
                    }
                };
                let exports = match self.export_rvas(&vm, *base, &header, functions, job) {
                    Ok(exports) => exports,
                    Err(e) => {
                        job.check()?;
                        Self::issue(r, format!("PID {} {path} exports", p.pid), format!("{e:#}"));
                        continue;
                    }
                };
                for (function, target) in exports {
                    job.check()?;
                    if !seen.insert((*base, function.clone())) {
                        continue;
                    }
                    let read = (|| -> Result<Vec<String>> {
                        match target {
                            ExportTarget::Code(rva) => {
                                let mut bytes = [0u8; 8];
                                self.read_image(&vm, *base, rva, &mut bytes)?;
                                let entry_va = add(*base, u64::from(rva))?;
                                let verdict =
                                    self.classify_etw_code(&vm, &header, entry_va, &bytes, &dlls);
                                Ok(vec![
                                    p.pid.to_string(),
                                    p.name.clone(),
                                    path.clone(),
                                    function.clone(),
                                    hex(entry_va),
                                    hex_bytes(&bytes),
                                    verdict,
                                ])
                            }
                            ExportTarget::Forwarder(fwd_rva) => {
                                let forwarder = self.ascii_at(&vm, *base, fwd_rva)?;
                                let fwd_va = add(*base, u64::from(fwd_rva))?;
                                let Some((target_dll, target_func)) = forwarder.split_once('.')
                                else {
                                    return Ok(vec![
                                        p.pid.to_string(),
                                        p.name.clone(),
                                        path.clone(),
                                        function.clone(),
                                        hex(fwd_va),
                                        String::new(),
                                        format!("Suspicious forwarder: {forwarder}"),
                                    ]);
                                };
                                if !is_known_forwarder_dll(target_dll) {
                                    return Ok(vec![
                                        p.pid.to_string(),
                                        p.name.clone(),
                                        path.clone(),
                                        function.clone(),
                                        hex(fwd_va),
                                        String::new(),
                                        format!("Suspicious forwarder: {forwarder}"),
                                    ]);
                                }
                                let wanted_dll = format!(
                                    "\\{}.dll",
                                    target_dll.to_ascii_lowercase().trim_end_matches(".dll")
                                );
                                // 同位宽匹配目标 DLL（WOW64 32 位只解析 32 位目标 DLL）。
                                for (t_base, _, _, _) in dlls.iter().filter(|(_, _, tp, _)| {
                                    tp.to_ascii_lowercase().ends_with(&wanted_dll)
                                }) {
                                    let Ok(t_header) = self.image_header(&vm, *t_base) else {
                                        continue;
                                    };
                                    if t_header.wide != header.wide {
                                        continue;
                                    }
                                    if let Ok(resolved) = self.export_rvas(
                                        &vm,
                                        *t_base,
                                        &t_header,
                                        &[target_func],
                                        job,
                                    ) && let Some((_, ExportTarget::Code(code_rva))) =
                                        resolved.first()
                                    {
                                        let mut target_bytes = [0u8; 8];
                                        self.read_image(
                                            &vm,
                                            *t_base,
                                            *code_rva,
                                            &mut target_bytes,
                                        )?;
                                        let target_va = add(*t_base, u64::from(*code_rva))?;
                                        let verdict = self.classify_etw_code(
                                            &vm,
                                            &t_header,
                                            target_va,
                                            &target_bytes,
                                            &dlls,
                                        );
                                        return Ok(vec![
                                            p.pid.to_string(),
                                            p.name.clone(),
                                            path.clone(),
                                            function.clone(),
                                            hex(target_va),
                                            hex_bytes(&target_bytes),
                                            format!("Forwarded -> {forwarder} ({verdict})"),
                                        ]);
                                    }
                                }
                                Ok(vec![
                                    p.pid.to_string(),
                                    p.name.clone(),
                                    path.clone(),
                                    function.clone(),
                                    hex(fwd_va),
                                    String::new(),
                                    format!("Forwarded: {forwarder}"),
                                ])
                            }
                        }
                    })();
                    match read {
                        Ok(row) => r.rows.push(row),
                        Err(e) => {
                            Self::issue(r, format!("PID {} {function}", p.pid), format!("{e:#}"))
                        }
                    }
                }
            }
        }
        Ok(())
    }
    /// The RT_VERSION resource of a mapped image, if present and resident.
    fn image_version(&self, vm: &Memory<'_>, base: u64) -> Result<Option<(String, String)>> {
        let header = self.image_header(vm, base)?;
        let (root, size) = header.resources;
        if root == 0 || size == 0 {
            return Ok(None);
        }
        // Walk type -> name -> language, taking the first entry below RT_VERSION.
        let entries = |offset: u32| -> Result<Vec<(u32, u32)>> {
            let mut directory = [0u8; 16];
            self.read_image(vm, base, root + offset, &mut directory)?;
            let count = u32::from(u16::from_le_bytes([directory[12], directory[13]]))
                + u32::from(u16::from_le_bytes([directory[14], directory[15]]));
            ensure!(count as usize <= RESOURCE_LIMIT, "资源目录项超限");
            let mut raw = vec![0u8; count as usize * 8];
            self.read_image(vm, base, root + offset + 16, &mut raw)?;
            Ok(raw
                .as_chunks::<8>()
                .0
                .iter()
                .filter_map(|e| Some((le_u32(e, 0)?, le_u32(e, 4)?)))
                .collect())
        };
        let Some(&(_, version)) = entries(0)?.iter().find(|(id, _)| *id == RT_VERSION) else {
            return Ok(None);
        };
        let mut offset = version;
        for _ in 0..2 {
            ensure!(offset & 0x8000_0000 != 0, "资源目录层级无效");
            let Some(&(_, next)) = entries(offset & 0x7fff_ffff)?.first() else {
                return Ok(None);
            };
            offset = next;
        }
        ensure!(offset & 0x8000_0000 == 0, "资源数据项无效");
        let mut data = [0u8; 16];
        self.read_image(vm, base, root + offset, &mut data)?;
        let rva = u32::from_le_bytes(data[..4].try_into()?);
        let length = u32::from_le_bytes(data[4..8].try_into()?).min(4096);
        let mut block = vec![0u8; length as usize];
        self.read_image(vm, base, rva, &mut block)?;
        Ok(fixed_version(&block))
    }
    /// windows.verinfo: file and product versions of process DLLs.
    pub(super) fn verinfo(&self, p: &Process, r: &mut Results, job: &Job) -> Result<()> {
        let vm = self.process_memory(p)?;
        for (base, _, path, _) in self.dlls_partial(p, job, None)? {
            job.check()?;
            match self.image_version(&vm, base) {
                Ok(Some((file, product))) => r.rows.push(vec![
                    p.pid.to_string(),
                    p.name.clone(),
                    hex(base),
                    path,
                    file,
                    product,
                ]),
                Ok(None) => {}
                Err(e) => Self::issue(r, format!("PID {} {path}", p.pid), format!("{e:#}")),
            }
        }
        Ok(())
    }
    /// Kernel modules' versions, reported with PID 0 like the System image.
    pub(super) fn module_versions(&self, r: &mut Results, job: &Job) -> Result<()> {
        let modules = self.modules(Plugin::WinModules, job)?;
        if !modules.complete {
            r.complete = false;
            r.diagnostics.extend(modules.diagnostics.clone());
        }
        for module in modules.rows {
            job.check()?;
            let base = u64::from_str_radix(module.at(1)?.trim_start_matches("0x"), 16)?;
            match self.image_version(&self.vm, base) {
                Ok(Some((file, product))) => r.rows.push(vec![
                    "0".into(),
                    "[kernel]".into(),
                    module.at(1)?.clone(),
                    module.at(3)?.clone(),
                    file,
                    product,
                ]),
                Ok(None) => {}
                Err(e) => Self::issue(r, format!("module {}", *module.at(0)?), format!("{e:#}")),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe(wide: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&(if wide { 0x8664u16 } else { 0x14c }).to_le_bytes());
        let optional = 0x98;
        b[optional..optional + 2]
            .copy_from_slice(&(if wide { 0x20bu16 } else { 0x10b }).to_le_bytes());
        b[optional + 56..optional + 60].copy_from_slice(&0x5000u32.to_le_bytes());
        let directories = optional + if wide { 112 } else { 96 };
        b[directories - 4..directories].copy_from_slice(&16u32.to_le_bytes());
        for (index, rva, size) in [
            (1usize, 0x2000u32, 40u32),
            (2, 0x3000, 0x100),
            (3, 0x4000, 0x30),
            (6, 0x4800, 28),
        ] {
            let at = directories + index * 8;
            b[at..at + 4].copy_from_slice(&rva.to_le_bytes());
            b[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        }
        b
    }

    #[test]
    fn headers_of_both_widths_expose_import_and_resource_directories() {
        for wide in [false, true] {
            assert_eq!(
                parse_header(&pe(wide)).unwrap(),
                Header {
                    wide,
                    machine: if wide { 0x8664 } else { 0x14c },
                    size: 0x5000,
                    exports: (0, 0),
                    imports: (0x2000, 40),
                    resources: (0x3000, 0x100),
                    exceptions: (0x4000, 0x30),
                    debug: (0x4800, 28),
                }
            );
        }
        let mut broken = pe(true);
        broken[0x98] = 0;
        assert!(parse_header(&broken).is_err());
        assert!(parse_header(b"ZZ").is_err());
    }

    #[test]
    fn etw_entry_points_classify_common_patches() {
        assert_eq!(etw_patch(&[0x4c, 0x8b, 0xdc, 0x48]), "Normal");
        assert_eq!(etw_patch(&[0xc3, 0, 0]), "Patched: ret");
        assert_eq!(etw_patch(&[0xc2, 0x14, 0x00]), "Patched: ret imm16");
        assert_eq!(
            etw_patch(&[0x33, 0xc0, 0xc2, 0x14, 0x00]),
            "Patched: xor eax,eax; ret imm16"
        );
        assert_eq!(
            etw_patch(&[0x48, 0x33, 0xc0, 0xc3]),
            "Patched: xor rax,rax; ret"
        );
        assert_eq!(
            etw_patch(&[0xb8, 0, 0, 0, 0, 0xc2, 0x14, 0]),
            "Patched: mov eax,imm; ret imm16"
        );
        assert_eq!(
            etw_patch(&[0x48, 0xc7, 0xc0, 0, 0, 0, 0, 0xc3]),
            "Patched: mov rax,imm; ret"
        );
        assert_eq!(etw_patch(&[0xe9, 1, 2, 3, 4]), "Hooked: jmp");
        assert_eq!(etw_patch(&[0xcc, 0x90]), "Patched: int3");
        assert_eq!(etw_patch(&[0x90, 0x90, 0x90, 0xc3]), "Patched: nop sled");
        let total: usize = ETW_TARGETS.iter().map(|(_, fns)| fns.len()).sum();
        assert_eq!(total, 9);
    }

    #[test]
    fn fixed_version_decodes_file_and_product_versions() {
        let mut block = vec![0u8; 128];
        block[40..44].copy_from_slice(&VS_FIXED_SIGNATURE.to_le_bytes());
        for (offset, value) in [
            (48usize, 0x000a_0000u32),
            (52, 0x4a61_0001),
            (56, 0x000a_0000),
            (60, 0x4a61_0000),
        ] {
            block[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        assert_eq!(
            fixed_version(&block).unwrap(),
            ("10.0.19041.1".into(), "10.0.19041.0".into())
        );
        assert!(fixed_version(&[0; 64]).is_none());
    }

    #[test]
    fn etw_export_forwarders_and_ff25_iat_stubs_and_overflow_are_handled() {
        use super::super::tests::{K, fixture, image, put};

        let (mut b, isf) = fixture();
        put(&mut b, 0x1000, 0x2003);
        let pa = |va: u64| (va + 0x8000) as usize;

        // Place advapi32.dll at VA 0x13000 (PA 0x1b000, size 0x1000) and ntdll.dll at VA 0x14000 (PA 0x1c000, size 0x1000).
        let adv_va = 0x13000u64;
        let nt_va = 0x14000u64;

        let write_pe_with_exports = |b: &mut [u8], base_va: u64, exp_rva: u32, exp_size: u32| {
            let mut hdr = pe(true);
            let dirs = 0x98 + 112;
            hdr[dirs..dirs + 4].copy_from_slice(&exp_rva.to_le_bytes());
            hdr[dirs + 4..dirs + 8].copy_from_slice(&exp_size.to_le_bytes());
            let base_pa = pa(base_va);
            b[base_pa..base_pa + hdr.len()].copy_from_slice(&hdr);
        };

        // advapi32.dll: export dir [0x400, 0x600)
        // Exports:
        //   0: "EventWrite" -> Forwarder RVA 0x520 ("ntdll.EtwEventWrite")
        //   1: "TraceEvent" -> Code RVA 0x600 (`ff 25` RIP-relative IAT stub -> slot 0x700 -> nt_va + 0x600)
        //   2: "EvilFwd" -> Forwarder RVA 0x540 ("evil.FakeWrite")
        write_pe_with_exports(&mut b, adv_va, 0x400, 0x200);
        let adv_pa = pa(adv_va);
        // IMAGE_EXPORT_DIRECTORY at +0x400
        b[adv_pa + 0x400 + 24..adv_pa + 0x400 + 28].copy_from_slice(&3u32.to_le_bytes()); // NumberOfNames
        b[adv_pa + 0x400 + 28..adv_pa + 0x400 + 32].copy_from_slice(&0x440u32.to_le_bytes()); // AddressOfFunctions
        b[adv_pa + 0x400 + 32..adv_pa + 0x400 + 36].copy_from_slice(&0x460u32.to_le_bytes()); // AddressOfNames
        b[adv_pa + 0x400 + 36..adv_pa + 0x400 + 40].copy_from_slice(&0x480u32.to_le_bytes()); // AddressOfNameOrdinals
        // Functions table (+0x440)
        b[adv_pa + 0x440..adv_pa + 0x444].copy_from_slice(&0x520u32.to_le_bytes());
        b[adv_pa + 0x444..adv_pa + 0x448].copy_from_slice(&0x600u32.to_le_bytes());
        b[adv_pa + 0x448..adv_pa + 0x44c].copy_from_slice(&0x540u32.to_le_bytes());
        // Name pointer table (+0x460)
        b[adv_pa + 0x460..adv_pa + 0x464].copy_from_slice(&0x4a0u32.to_le_bytes());
        b[adv_pa + 0x464..adv_pa + 0x468].copy_from_slice(&0x4b0u32.to_le_bytes());
        b[adv_pa + 0x468..adv_pa + 0x46c].copy_from_slice(&0x4c0u32.to_le_bytes());
        // Ordinals table (+0x480)
        b[adv_pa + 0x480..adv_pa + 0x482].copy_from_slice(&0u16.to_le_bytes());
        b[adv_pa + 0x482..adv_pa + 0x484].copy_from_slice(&1u16.to_le_bytes());
        b[adv_pa + 0x484..adv_pa + 0x486].copy_from_slice(&2u16.to_le_bytes());
        // Export names & forwarder strings
        b[adv_pa + 0x4a0..adv_pa + 0x4ab].copy_from_slice(b"EventWrite\0");
        b[adv_pa + 0x4b0..adv_pa + 0x4bb].copy_from_slice(b"TraceEvent\0");
        b[adv_pa + 0x4c0..adv_pa + 0x4c8].copy_from_slice(b"EvilFwd\0");
        b[adv_pa + 0x520..adv_pa + 0x534].copy_from_slice(b"ntdll.EtwEventWrite\0");
        b[adv_pa + 0x540..adv_pa + 0x54f].copy_from_slice(b"evil.FakeWrite\0");
        // Code at +0x600: `ff 25 fa 00 00 00 90 90` -> RIP (0x13606) + 0xfa = 0x13700 (IAT slot)
        b[adv_pa + 0x600..adv_pa + 0x608]
            .copy_from_slice(&[0xff, 0x25, 0xfa, 0x00, 0x00, 0x00, 0x90, 0x90]);
        // IAT slot at +0x700 -> ntdll.dll + 0x600 (Normal code)
        put(&mut b, adv_pa + 0x700, nt_va + 0x600);

        // ntdll.dll at 0x14000: Normal prologue at +0x600, Patched `c3` at +0x610
        write_pe_with_exports(&mut b, nt_va, 0x400, 0x200);
        let nt_pa = pa(nt_va);
        b[nt_pa + 0x400 + 24..nt_pa + 0x400 + 28].copy_from_slice(&1u32.to_le_bytes());
        b[nt_pa + 0x400 + 28..nt_pa + 0x400 + 32].copy_from_slice(&0x440u32.to_le_bytes());
        b[nt_pa + 0x400 + 32..nt_pa + 0x400 + 36].copy_from_slice(&0x460u32.to_le_bytes());
        b[nt_pa + 0x400 + 36..nt_pa + 0x400 + 40].copy_from_slice(&0x480u32.to_le_bytes());
        b[nt_pa + 0x440..nt_pa + 0x444].copy_from_slice(&0x600u32.to_le_bytes());
        b[nt_pa + 0x460..nt_pa + 0x464].copy_from_slice(&0x4a0u32.to_le_bytes());
        b[nt_pa + 0x480..nt_pa + 0x482].copy_from_slice(&0u16.to_le_bytes());
        b[nt_pa + 0x4a0..nt_pa + 0x4ae].copy_from_slice(b"EtwEventWrite\0");
        b[nt_pa + 0x600..nt_pa + 0x608]
            .copy_from_slice(&[0x4c, 0x8b, 0xdc, 0x48, 0x83, 0xec, 0x58, 0x45]);
        b[nt_pa + 0x610..nt_pa + 0x618].copy_from_slice(&[0xc3, 0x90, 0x90, 0x90, 0, 0, 0, 0]);

        let img = image(&b);
        let w = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let adv_hdr = w.image_header(&w.vm, adv_va).unwrap();
        let targets = w
            .export_rvas(
                &w.vm,
                adv_va,
                &adv_hdr,
                &["EventWrite", "TraceEvent", "EvilFwd"],
                &Job::default(),
            )
            .unwrap();
        assert_eq!(
            targets,
            vec![
                ("EventWrite".into(), ExportTarget::Forwarder(0x520)),
                ("TraceEvent".into(), ExportTarget::Code(0x600)),
                ("EvilFwd".into(), ExportTarget::Forwarder(0x540)),
            ]
        );
        assert!(is_known_forwarder_dll("ntdll"));
        assert!(is_known_forwarder_dll(
            "api-ms-win-eventing-provider-l1-1-0"
        ));
        assert!(!is_known_forwarder_dll("evil"));

        let dlls = vec![
            (
                adv_va,
                0x1000u64,
                r"C:\Windows\System32\advapi32.dll".into(),
                "native".into(),
            ),
            (
                nt_va,
                0x1000u64,
                r"C:\Windows\System32\ntdll.dll".into(),
                "native".into(),
            ),
        ];
        let stub = [0xff, 0x25, 0xfa, 0x00, 0x00, 0x00, 0x90, 0x90];
        // Normal IAT stub into ntdll.dll must NOT false-positive as Hooked: jmp.
        assert_eq!(
            w.classify_etw_code(&w.vm, &adv_hdr, adv_va + 0x600, &stub, &dlls),
            "Normal (IAT -> ntdll.dll)"
        );

        // IAT pointing to patched ntdll.dll entry must report the inner patch.
        put(&mut b, adv_pa + 0x700, nt_va + 0x610);
        let img2 = image(&b);
        let w2 = Windows {
            vm: Memory::new(&img2, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert_eq!(
            w2.classify_etw_code(&w2.vm, &adv_hdr, adv_va + 0x600, &stub, &dlls),
            "IAT -> ntdll.dll (Patched: ret)"
        );

        // IAT hijacked to an unmapped/private address must still report Hooked: jmp.
        put(&mut b, adv_pa + 0x700, 0x7fff_0000);
        let img3 = image(&b);
        let w3 = Windows {
            vm: Memory::new(&img3, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert_eq!(
            w3.classify_etw_code(&w3.vm, &adv_hdr, adv_va + 0x600, &stub, &dlls),
            "Hooked: jmp (IAT -> 0x7fff0000)"
        );

        // Overflowing AddressOfFunctions RVA must return an error cleanly instead of wrapping.
        b[adv_pa + 0x400 + 28..adv_pa + 0x400 + 32].copy_from_slice(&0xffff_fffdu32.to_le_bytes());
        b[adv_pa + 0x480..adv_pa + 0x482].copy_from_slice(&1u16.to_le_bytes());
        let img4 = image(&b);
        let w4 = Windows {
            vm: Memory::new(&img4, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert!(
            w4.export_rvas(&w4.vm, adv_va, &adv_hdr, &["EventWrite"], &Job::default())
                .is_err()
        );
    }
}
