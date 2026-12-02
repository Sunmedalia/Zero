use super::memory::protection;
use super::*;
use crate::bytes::{le_u16, le_u32, le_u64};
use crate::dump::PeLayout;
use sha2::{Digest, Sha256};
use std::io::Write;

const MAX_ZERO_FILL_RANGES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(super) struct ZeroFilledRange {
    pub va: String,
    pub file_offset: u64,
    pub length: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(super) struct ReconstructedSection {
    pub name: String,
    pub virtual_address: String,
    pub virtual_size: u32,
    pub original_raw_offset: u32,
    pub original_raw_size: u32,
    pub new_raw_offset: u32,
    pub new_raw_size: u32,
}

#[derive(Clone, Debug, serde::Serialize)]
pub(super) struct PeReconstructionReport {
    pub layout: &'static str,
    pub base: String,
    pub original_image_base: String,
    pub file_alignment: u32,
    pub section_alignment: u32,
    pub size_of_headers: u32,
    pub size: u64,
    pub sections: Vec<ReconstructedSection>,
    pub zero_filled_pages: u64,
    pub zero_filled_bytes: u64,
    pub zero_filled_ranges: Vec<ZeroFilledRange>,
    pub zero_filled_ranges_truncated: bool,
}

pub(super) type PeManifestEntry = (String, String, PeReconstructionReport);
pub(super) type PeDumpWrite = (Vec<String>, Option<PeManifestEntry>);

fn align_up_u32(value: u32, alignment: u32) -> Result<u32> {
    ensure!(
        alignment > 0 && alignment.is_power_of_two(),
        "PE 对齐值无效: {alignment:#x}"
    );
    if value == 0 {
        return Ok(0);
    }
    let mask = alignment - 1;
    let rounded = value.checked_add(mask).context("PE 对齐溢出")? & !mask;
    Ok(rounded)
}

pub(super) fn record_pe_manifest(
    r: &mut Results,
    context: &str,
    file: &str,
    sha256: &str,
    report: &PeReconstructionReport,
    manifest_entries: &mut Vec<serde_json::Value>,
) {
    if report.zero_filled_pages > 0 {
        Windows::issue(
            r,
            context,
            format!(
                "PE 重建 ({}) 存在 {} 个不可读页（共 {} 字节），已补零并记录于 kernel_identity.pe_reconstruction",
                report.layout, report.zero_filled_pages, report.zero_filled_bytes
            ),
        );
    }
    manifest_entries.push(serde_json::json!({
        "file": file,
        "sha256": sha256,
        "layout": report.layout,
        "base": report.base,
        "original_image_base": report.original_image_base,
        "file_alignment": report.file_alignment,
        "section_alignment": report.section_alignment,
        "size_of_headers": report.size_of_headers,
        "size": report.size,
        "sections": report.sections,
        "zero_filled_pages": report.zero_filled_pages,
        "zero_filled_bytes": report.zero_filled_bytes,
        "zero_filled_ranges": report.zero_filled_ranges,
        "zero_filled_ranges_truncated": report.zero_filled_ranges_truncated,
    }));
}
impl Windows<'_> {
    #[cfg(test)]
    pub(super) fn run_dump(
        &self,
        p: Plugin,
        options: &DumpOptions,
        analysis: &Options,
        job: &Job,
    ) -> Result<Results> {
        self.run_dump_with_resources(p, options, analysis, None, job)
    }

    pub(super) fn run_dump_with_resources(
        &self,
        p: Plugin,
        options: &DumpOptions,
        analysis: &Options,
        resources: Option<(&std::path::Path, bool)>,
        job: &Job,
    ) -> Result<Results> {
        options.validate(p)?;
        if p == Plugin::WinMemmap {
            return self.memmap(&Options::default(), Some(options), job);
        }
        if p == Plugin::WinHivelist {
            return self.dump_hives(options, analysis, job);
        }
        if p == Plugin::WinTimeliner {
            return self.timeliner_with_options(analysis, Some(options), resources, job);
        }
        if p == Plugin::WinMalfind {
            let (processes, diagnostics) = self.processes_partial(job)?;
            let mut r = self.result(Plugin::WinMalfind);
            r.complete = diagnostics.is_empty();
            r.diagnostics = diagnostics;
            let mut pid_filter = Self::options_pid_set(analysis);
            if options.pid > 0 {
                pid_filter
                    .get_or_insert_with(HashSet::new)
                    .insert(u64::from(options.pid));
            }
            let mut total_dumped = 0u64;
            for process in processes.into_iter().filter(|proc| {
                pid_filter
                    .as_ref()
                    .is_none_or(|set| set.contains(&proc.pid))
            }) {
                job.check()?;
                if let Err(e) = self.vad_result_with_dump(
                    &process,
                    Plugin::WinMalfind,
                    analysis,
                    Some(options),
                    &mut total_dumped,
                    &mut r,
                    job,
                ) {
                    job.check()?;
                    Self::issue(
                        &mut r,
                        format!("PID {} @ {:#x}", process.pid, process.address),
                        format!("{e:#}"),
                    );
                }
            }
            return Ok(r);
        }
        if p == Plugin::WinModdump {
            return self.run_moddump(options, job);
        }
        if p == Plugin::WinDumpfiles {
            return self.run_dumpfiles_dispatch(options, analysis, job);
        }
        let (processes, diagnostics) = self.processes_partial(job)?;
        let process = processes
            .into_iter()
            .find(|p| p.pid == u64::from(options.pid))
            .context("目标 PID 不存在")?;
        let vm = self.process_memory(&process)?;
        let mut r = self.result(p);
        r.complete = diagnostics.is_empty();
        r.diagnostics = diagnostics;
        match p {
            Plugin::WinVaddump => return self.run_vaddump(&process, &vm, options, r, job),
            Plugin::WinDlldump => return self.run_dlldump(&process, &vm, options, r, job),
            _ => {}
        }
        let mut regions = if p == Plugin::WinMemdump {
            vec![(
                options.start.context("range 需要 start")?,
                options.end.context("range 需要 end")?,
            )]
        } else {
            self.vads(&process, job)?
                .into_iter()
                .filter(|v| v.protection & 7 != 0)
                .map(|v| (v.start, v.end))
                .collect()
        };
        if p == Plugin::WinProcdump
            && let (Some(start), Some(end)) = (options.start, options.end)
        {
            regions = regions
                .into_iter()
                .filter_map(|(a, b)| {
                    let a = a.max(start);
                    let b = b.min(end);
                    (a < b).then_some((a, b))
                })
                .collect();
        }
        if p == Plugin::WinPedump {
            let mut candidates: BTreeMap<u64, u64> = regions.into_iter().collect();
            match self.dlls(&process, job, &mut r) {
                Ok(dlls) => {
                    for (base, size, _, _) in dlls {
                        candidates.insert(base, add(base, size)?);
                    }
                }
                Err(e) => Self::issue(&mut r, "DLL 转储候选", e),
            }
            regions = candidates.into_iter().collect();
        }
        crate::dump::directory(&options.directory)?;
        let mut total = 0u64;
        let mut pe_manifests = Vec::new();
        for (start, end) in regions {
            job.check()?;
            if p == Plugin::WinPedump {
                let mut magic = [0; 2];
                if vm.read(start, &mut magic).is_err() || magic != *b"MZ" {
                    continue;
                }
            }
            let read = (|| -> Result<PeDumpWrite> {
                let mut tmp = tempfile::NamedTempFile::new_in(&options.directory)?;
                let mut hash = Sha256::new();
                let (size, pe_report) = if p == Plugin::WinPedump {
                    let report = self.write_pe_with_layout(
                        &vm,
                        start,
                        options.pe_layout,
                        &mut tmp,
                        &mut hash,
                        job,
                    )?;
                    (report.size, Some(report))
                } else {
                    let size = end.checked_sub(start).context("转储地址倒置")?;
                    ensure!(
                        total
                            .checked_add(size)
                            .is_some_and(|n| n <= crate::dump::MAX_DUMP_BYTES),
                        "转储超过 256 MiB 限制"
                    );
                    write_region(&vm, start, size, &mut tmp, &mut hash, job)?;
                    (size, None)
                };
                ensure!(
                    total
                        .checked_add(size)
                        .is_some_and(|n| n <= crate::dump::MAX_DUMP_BYTES),
                    "转储超过 256 MiB 限制"
                );
                job.check()?;
                tmp.as_file().sync_all()?;
                let digest = format!("{:x}", hash.finalize());
                let target = options.directory.join(format!(
                    "windows-pid{}-{start:016x}-{}.{}",
                    process.pid,
                    &digest[..16],
                    if p == Plugin::WinPedump { "pe" } else { "bin" }
                ));
                publish_noclobber(tmp, &target)?;
                total += size;
                let file_str = target.display().to_string();
                let manifest = pe_report.map(|rep| (file_str.clone(), digest.clone(), rep));
                Ok((
                    vec![
                        process.pid.to_string(),
                        process.name.clone(),
                        hex(start),
                        hex(end),
                        size.to_string(),
                        digest,
                        file_str,
                    ],
                    manifest,
                ))
            })();
            match read {
                Ok((row, manifest)) => {
                    if let Some((file, sha256, report)) = manifest {
                        record_pe_manifest(
                            &mut r,
                            &format!("PID {} PE {start:#x}", process.pid),
                            &file,
                            &sha256,
                            &report,
                            &mut pe_manifests,
                        );
                    }
                    r.rows.push(row);
                }
                Err(e) => {
                    job.check()?;
                    Self::issue(
                        &mut r,
                        format!("PID {} range {start:#x}..{end:#x}", process.pid),
                        format!("{e:#}"),
                    );
                }
            }
        }
        if p == Plugin::WinPedump {
            *r.kernel_identity.key_mut("pe_reconstruction")? = serde_json::json!({
                "layout": options.pe_layout.as_str(),
                "files": pe_manifests,
            });
        }
        Ok(r)
    }
    /// 落盘已写入并哈希的临时文件；同名已存在时要求内容一致。
    pub(super) fn persist_dump(
        tmp: tempfile::NamedTempFile,
        directory: &std::path::Path,
        name: &str,
    ) -> Result<String> {
        let target = directory.join(name);
        publish_noclobber(tmp, &target)?;
        Ok(target.display().to_string())
    }
    pub(super) fn account(total: &mut u64, size: u64) -> Result<()> {
        ensure!(
            total
                .checked_add(size)
                .is_some_and(|n| n <= crate::dump::MAX_DUMP_BYTES),
            "转储超过 256 MiB 限制"
        );
        *total += size;
        Ok(())
    }
    /// windows.vaddump：进程全部 VAD 的逐段原始转储（可选用 start/end 相交过滤）。
    fn run_vaddump(
        &self,
        process: &Process,
        vm: &Memory<'_>,
        options: &DumpOptions,
        mut r: Results,
        job: &Job,
    ) -> Result<Results> {
        crate::dump::directory(&options.directory)?;
        let mut total = 0u64;
        let vads = match self.vads(process, job) {
            Ok(vads) => vads,
            Err(e) => {
                Self::issue(&mut r, format!("PID {} VAD 树", process.pid), e);
                return Ok(r);
            }
        };
        for v in vads {
            job.check()?;
            let (start, end) = match (options.start, options.end) {
                (Some(lo), Some(hi)) => (v.start.max(lo), v.end.min(hi)),
                _ => (v.start, v.end),
            };
            if start >= end {
                continue;
            }
            let write = (|| -> Result<Vec<String>> {
                let mut tmp = tempfile::NamedTempFile::new_in(&options.directory)?;
                let mut hash = Sha256::new();
                let size = end - start;
                Self::account(&mut total, size)?;
                write_region(vm, start, size, &mut tmp, &mut hash, job)?;
                job.check()?;
                tmp.as_file().sync_all()?;
                let digest = format!("{:x}", hash.finalize());
                let file = Self::persist_dump(
                    tmp,
                    &options.directory,
                    &format!(
                        "windows-vad-pid{}-{start:016x}-{end:016x}-{}.bin",
                        process.pid,
                        &digest[..16]
                    ),
                )?;
                Ok(vec![
                    process.pid.to_string(),
                    process.name.clone(),
                    hex(start),
                    hex(end),
                    size.to_string(),
                    protection(v.protection),
                    v.private.to_string(),
                    v.path.clone(),
                    digest,
                    file,
                ])
            })();
            match write {
                Ok(row) => r.rows.push(row),
                Err(e) => {
                    job.check()?;
                    Self::issue(
                        &mut r,
                        format!("PID {} VAD {:#x}", process.pid, v.address),
                        e,
                    );
                }
            }
        }
        Ok(r)
    }
    /// windows.dlldump：按模块列表重建导出进程 DLL（start 为可选精确基址）。
    fn run_dlldump(
        &self,
        process: &Process,
        vm: &Memory<'_>,
        options: &DumpOptions,
        mut r: Results,
        job: &Job,
    ) -> Result<Results> {
        let mut dlls = self.dlls(process, job, &mut r)?;
        if let Some(base) = options.start {
            dlls.retain(|(candidate, ..)| *candidate == base);
            ensure!(!dlls.is_empty(), "DLL 基址 {base:#x} 不在进程模块列表中");
        }
        crate::dump::directory(&options.directory)?;
        let mut total = 0u64;
        let mut pe_manifests = Vec::new();
        for (base, size, path, view) in dlls {
            job.check()?;
            let mut magic = [0; 2];
            if vm.read(base, &mut magic).is_err() || magic != *b"MZ" {
                Self::issue(
                    &mut r,
                    format!("DLL {base:#x}"),
                    anyhow::anyhow!("基址处无 MZ 头"),
                );
                continue;
            }
            let write = (|| -> Result<(Vec<String>, String, String, PeReconstructionReport)> {
                let mut tmp = tempfile::NamedTempFile::new_in(&options.directory)?;
                let mut hash = Sha256::new();
                let report = self.write_pe_with_layout(
                    vm,
                    base,
                    options.pe_layout,
                    &mut tmp,
                    &mut hash,
                    job,
                )?;
                Self::account(&mut total, report.size)?;
                job.check()?;
                tmp.as_file().sync_all()?;
                let digest = format!("{:x}", hash.finalize());
                let file = Self::persist_dump(
                    tmp,
                    &options.directory,
                    &format!(
                        "windows-dll-pid{}-{}-{base:016x}-{}.pe",
                        process.pid,
                        sanitized_component(&path),
                        &digest[..16]
                    ),
                )?;
                Ok((
                    vec![
                        process.pid.to_string(),
                        process.name.clone(),
                        sanitized_component(&path),
                        hex(base),
                        size.to_string(),
                        view,
                        digest.clone(),
                        file.clone(),
                    ],
                    file,
                    digest,
                    report,
                ))
            })();
            match write {
                Ok((row, file, sha256, report)) => {
                    record_pe_manifest(
                        &mut r,
                        &format!("PID {} DLL {base:#x}", process.pid),
                        &file,
                        &sha256,
                        &report,
                        &mut pe_manifests,
                    );
                    r.rows.push(row);
                }
                Err(e) => {
                    job.check()?;
                    Self::issue(&mut r, format!("PID {} DLL {base:#x}", process.pid), e);
                }
            }
        }
        *r.kernel_identity.key_mut("pe_reconstruction")? = serde_json::json!({
            "layout": options.pe_layout.as_str(),
            "files": pe_manifests,
        });
        Ok(r)
    }
    /// windows.moddump：重建导出内核模块（内核地址空间，start 为可选精确基址）。
    fn run_moddump(&self, options: &DumpOptions, job: &Job) -> Result<Results> {
        let mut r = self.result(Plugin::WinModdump);
        let mut modules = self.modules_partial(job, &mut r)?;
        if let Some(base) = options.start {
            modules.retain(|module| module.base == base);
            ensure!(
                !modules.is_empty(),
                "模块基址 {base:#x} 不在 PsLoadedModuleList 中"
            );
        }
        crate::dump::directory(&options.directory)?;
        let mut total = 0u64;
        let mut pe_manifests = Vec::new();
        for module in modules {
            job.check()?;
            let write = (|| -> Result<(Vec<String>, String, String, PeReconstructionReport)> {
                let mut magic = [0; 2];
                self.vm.read(module.base, &mut magic)?;
                ensure!(magic == *b"MZ", "模块基址处无 MZ 头");
                let mut tmp = tempfile::NamedTempFile::new_in(&options.directory)?;
                let mut hash = Sha256::new();
                let report = reconstruct_pe_with_layout(
                    &mut |address, bytes| self.vm.read(address, bytes),
                    module.base,
                    options.pe_layout,
                    &mut tmp,
                    &mut hash,
                    job,
                )?;
                let size = report.size;
                Self::account(&mut total, size)?;
                job.check()?;
                tmp.as_file().sync_all()?;
                let digest = format!("{:x}", hash.finalize());
                let file = Self::persist_dump(
                    tmp,
                    &options.directory,
                    &format!(
                        "windows-mod-{}-{:#x}-{}.pe",
                        sanitized_component(&module.name),
                        module.base,
                        &digest[..16]
                    ),
                )?;
                Ok((
                    vec![
                        module.name.clone(),
                        hex(module.base),
                        size.to_string(),
                        module.path.clone(),
                        digest.clone(),
                        file.clone(),
                    ],
                    file,
                    digest,
                    report,
                ))
            })();
            match write {
                Ok((row, file, sha256, report)) => {
                    record_pe_manifest(
                        &mut r,
                        &format!("模块 {} ({:#x})", module.name, module.base),
                        &file,
                        &sha256,
                        &report,
                        &mut pe_manifests,
                    );
                    r.rows.push(row);
                }
                Err(e) => {
                    job.check()?;
                    Self::issue(&mut r, format!("模块 {:#x}", module.base), e);
                }
            }
        }
        *r.kernel_identity.key_mut("pe_reconstruction")? = serde_json::json!({
            "layout": options.pe_layout.as_str(),
            "files": pe_manifests,
        });
        Ok(r)
    }
    #[cfg(test)]
    fn write_pe(
        &self,
        vm: &Memory<'_>,
        base: u64,
        file: &mut impl Write,
        hash: &mut Sha256,
        job: &Job,
    ) -> Result<u64> {
        reconstruct_pe(
            &mut |address, bytes| vm.read(address, bytes),
            base,
            file,
            hash,
            job,
        )
    }
    fn write_pe_with_layout(
        &self,
        vm: &Memory<'_>,
        base: u64,
        layout: PeLayout,
        file: &mut impl Write,
        hash: &mut Sha256,
        job: &Job,
    ) -> Result<PeReconstructionReport> {
        reconstruct_pe_with_layout(
            &mut |address, bytes| vm.read(address, bytes),
            base,
            layout,
            file,
            hash,
            job,
        )
    }
}
#[cfg(test)]
pub(super) fn reconstruct_pe(
    read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    base: u64,
    file: &mut impl Write,
    hash: &mut Sha256,
    job: &Job,
) -> Result<u64> {
    reconstruct_pe_with_layout(read, base, PeLayout::Raw, file, hash, job).map(|rep| rep.size)
}

/// Reconstruct a resident PE image using either the legacy `raw` section table or
/// PE-sieve style reverse-engineering-friendly `realign` / `unmap` section remapping.
/// In `realign`/`unmap` modes, unreadable pages are zero-filled on 4 KiB page boundaries
/// and explicitly recorded in `PeReconstructionReport.zero_filled_ranges`.
pub(super) fn reconstruct_pe_with_layout(
    read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    base: u64,
    layout: PeLayout,
    file: &mut impl Write,
    hash: &mut Sha256,
    job: &Job,
) -> Result<PeReconstructionReport> {
    let mut b = [0u8; 4096];
    read(base, &mut b)?;
    let (image_size, _) = pe_header(&b)?;
    let pe = usize::try_from(le_u32(&b, 60).context("e_lfanew 越界")?)?;
    let sections = usize::from(le_u16(&b, pe + 6).context("PE 节数越界")?);
    let optional = usize::from(le_u16(&b, pe + 20).context("PE 可选头大小越界")?);
    let opt = pe.checked_add(24).context("PE 可选头偏移溢出")?;
    let sec_table = opt.checked_add(optional).context("PE 节表偏移溢出")?;
    let sec_table_end = sec_table
        .checked_add(sections.saturating_mul(40))
        .context("PE 节表末端溢出")?;
    ensure!(sections <= 96 && sec_table_end <= 4096, "PE 节表越界");

    let magic = le_u16(&b, opt).context("PE 可选头 magic 越界")?;
    ensure!(
        magic == 0x10b || magic == 0x20b,
        "PE 可选头 magic 无效: {magic:#x}"
    );
    let wide = magic == 0x20b;
    let min_optional = if wide { 112usize } else { 96usize };
    ensure!(
        optional >= min_optional,
        "PE SizeOfOptionalHeader 过小 ({optional} < {min_optional})"
    );
    let orig_image_base = if wide {
        le_u64(&b, opt + 24).context("PE32+ ImageBase 越界")?
    } else {
        u64::from(le_u32(&b, opt + 28).context("PE32 ImageBase 越界")?)
    };
    let orig_sec_align = le_u32(&b, opt + 32).context("SectionAlignment 越界")?;
    let orig_file_align = le_u32(&b, opt + 36).context("FileAlignment 越界")?;
    let orig_headers = le_u32(&b, opt + 60).context("SizeOfHeaders 越界")?;

    if layout == PeLayout::Raw {
        let headers = u64::from(orig_headers);
        ensure!(
            headers <= 4096 && headers >= sec_table_end as u64,
            "PE SizeOfHeaders 无效"
        );
        let mut ranges = vec![(0u64, headers, 0u64)];
        let mut size = headers;
        let mut sec_reports = Vec::with_capacity(sections);
        for i in 0..sections {
            let section = sec_table + i * 40;
            let name = String::from_utf8_lossy(crate::bytes::c_str(b.at(section..section + 8)?))
                .into_owned();
            let vsize = le_u32(&b, section + 8).context("PE VirtualSize 越界")?;
            let rva = le_u32(&b, section + 12).context("PE VirtualAddress 越界")?;
            let len = le_u32(&b, section + 16).context("PE SizeOfRawData 越界")?;
            let raw = le_u32(&b, section + 20).context("PE PointerToRawData 越界")?;
            sec_reports.push(ReconstructedSection {
                name,
                virtual_address: hex(u64::from(rva)),
                virtual_size: vsize,
                original_raw_offset: raw,
                original_raw_size: len,
                new_raw_offset: raw,
                new_raw_size: len,
            });
            if len == 0 {
                continue;
            }
            ensure!(
                u64::from(rva)
                    .checked_add(u64::from(len))
                    .is_some_and(|end| end <= u64::from(image_size)),
                "PE section VA 越界"
            );
            ensure!(u64::from(raw) >= headers, "PE section 与头重叠");
            size = size.max(
                u64::from(raw)
                    .checked_add(u64::from(len))
                    .context("PE 大小溢出")?,
            );
            ranges.push((u64::from(raw), u64::from(len), u64::from(rva)));
        }
        ensure!(size <= crate::dump::MAX_DUMP_BYTES, "PE 转储超过限制");
        ranges.sort_unstable();
        ensure!(
            ranges
                .windows(2)
                .all(|r| matches!(r, [a, b] if a.0 + a.1 <= b.0)),
            "PE raw sections 重叠"
        );
        let mut position = 0;
        let zeros = [0; 4096];
        for (raw, len, rva) in ranges {
            while position < raw {
                job.check()?;
                let n = usize::try_from(raw - position)?.min(zeros.len());
                file.write_all(zeros.at(..n)?)?;
                hash.update(zeros.at(..n)?);
                position += n as u64;
            }
            write_reader(read, add(base, rva)?, len, file, hash, job)?;
            position += len;
        }
        return Ok(PeReconstructionReport {
            layout: layout.as_str(),
            base: hex(base),
            original_image_base: hex(orig_image_base),
            file_alignment: orig_file_align,
            section_alignment: orig_sec_align,
            size_of_headers: orig_headers,
            size,
            sections: sec_reports,
            zero_filled_pages: 0,
            zero_filled_bytes: 0,
            zero_filled_ranges: Vec::new(),
            zero_filled_ranges_truncated: false,
        });
    }

    // --- Realign / Unmap reverse-engineering reconstruction modes ---
    let sec_align =
        if orig_sec_align.is_power_of_two() && (0x1000..=0x10000).contains(&orig_sec_align) {
            orig_sec_align
        } else {
            0x1000
        };
    let new_file_align = match layout {
        PeLayout::Realign => sec_align,
        PeLayout::Unmap => {
            if orig_file_align.is_power_of_two() && (0x200..=sec_align).contains(&orig_file_align) {
                orig_file_align
            } else {
                0x200
            }
        }
        PeLayout::Raw => orig_file_align,
    };

    struct RawSec {
        index: usize,
        name: String,
        vsize: u32,
        va: u32,
        orig_raw_size: u32,
        orig_raw_ptr: u32,
        new_raw_ptr: u32,
        new_raw_size: u32,
        copy_len: u32,
    }

    let mut parsed = Vec::with_capacity(sections);
    for i in 0..sections {
        let section = sec_table + i * 40;
        let name =
            String::from_utf8_lossy(crate::bytes::c_str(b.at(section..section + 8)?)).into_owned();
        parsed.push(RawSec {
            index: i,
            name,
            vsize: le_u32(&b, section + 8).context("PE VirtualSize 越界")?,
            va: le_u32(&b, section + 12).context("PE VirtualAddress 越界")?,
            orig_raw_size: le_u32(&b, section + 16).context("PE SizeOfRawData 越界")?,
            orig_raw_ptr: le_u32(&b, section + 20).context("PE PointerToRawData 越界")?,
            new_raw_ptr: 0,
            new_raw_size: 0,
            copy_len: 0,
        });
    }

    let mut seen_vas = HashSet::with_capacity(parsed.len());
    for sec in &parsed {
        if sec.va != 0 {
            ensure!(
                seen_vas.insert(sec.va),
                "PE 节表存在重复 VirtualAddress ({:#x})",
                sec.va
            );
        }
    }

    let mut order: Vec<usize> = (0..parsed.len()).collect();
    order.sort_by_key(|&idx| (parsed.get(idx).map_or(0, |s| s.va), idx));

    let sec_table_end_u32 = u32::try_from(sec_table_end).context("PE 节表末端溢出 u32")?;
    let first_sec_va = order
        .iter()
        .filter_map(|&idx| parsed.get(idx).map(|s| s.va))
        .find(|&va| va > 0);
    let new_headers = match layout {
        PeLayout::Realign => {
            let aligned = align_up_u32(sec_table_end_u32, new_file_align)?;
            if let Some(first_va) = first_sec_va {
                ensure!(first_va >= sec_table_end_u32, "PE 首个节 VA 与节表重叠");
                aligned.min(first_va)
            } else {
                aligned
            }
        }
        PeLayout::Unmap => align_up_u32(sec_table_end_u32, new_file_align)?,
        PeLayout::Raw => orig_headers,
    };
    ensure!(
        new_headers >= sec_table_end_u32 && new_headers <= image_size,
        "重建 PE SizeOfHeaders 无效"
    );

    let mut cursor = new_headers;
    let mut file_size = u64::from(new_headers);
    for pos in 0..order.len() {
        let idx = *order.at(pos)?;
        let next_va = order
            .get(pos + 1..)
            .and_then(|rest| {
                let cur_va = parsed.get(idx).map_or(0, |s| s.va);
                rest.iter()
                    .filter_map(|&next_idx| parsed.get(next_idx).map(|s| s.va))
                    .find(|&va| va > cur_va)
            })
            .unwrap_or(image_size);

        let sec = parsed.at_mut(idx)?;
        if sec.va == 0 {
            sec.new_raw_ptr = 0;
            sec.new_raw_size = 0;
            sec.copy_len = 0;
            continue;
        }
        ensure!(sec.va < image_size, "PE 节 VirtualAddress 超出 SizeOfImage");
        let avail_virtual = next_va.min(image_size).saturating_sub(sec.va);
        match layout {
            PeLayout::Realign => {
                ensure!(sec.va >= new_headers, "realign 模式下节 VA 与 PE 头重叠");
                sec.new_raw_ptr = sec.va;
                sec.new_raw_size = avail_virtual;
                sec.copy_len = avail_virtual;
                file_size = file_size.max(
                    u64::from(sec.new_raw_ptr)
                        .checked_add(u64::from(sec.new_raw_size))
                        .context("realign PE 大小溢出")?,
                );
            }
            PeLayout::Unmap => {
                let raw_content = sec.vsize.max(sec.orig_raw_size).min(avail_virtual);
                if raw_content == 0 {
                    sec.new_raw_ptr = 0;
                    sec.new_raw_size = 0;
                    sec.copy_len = 0;
                } else {
                    let aligned_len = align_up_u32(raw_content, new_file_align)?;
                    sec.new_raw_ptr = cursor;
                    sec.new_raw_size = aligned_len;
                    sec.copy_len = raw_content;
                    cursor = cursor
                        .checked_add(aligned_len)
                        .context("unmap PE 文件偏移溢出")?;
                    file_size = file_size.max(u64::from(cursor));
                }
            }
            PeLayout::Raw => {}
        }
    }
    ensure!(
        file_size <= crate::dump::MAX_DUMP_BYTES,
        "PE 重建转储超过 256 MiB 限制"
    );

    // Patch header buffer in memory (evidence remains read-only).
    b.at_mut(opt + 32..opt + 36)?
        .copy_from_slice(&sec_align.to_le_bytes());
    b.at_mut(opt + 36..opt + 40)?
        .copy_from_slice(&new_file_align.to_le_bytes());
    b.at_mut(opt + 60..opt + 64)?
        .copy_from_slice(&new_headers.to_le_bytes());
    b.at_mut(opt + 64..opt + 68)?.fill(0); // Clear invalidated PE CheckSum.
    // Clear invalidated Authenticode Security Directory (DataDirectory[4]) if present inside OptionalHeader.
    let dd_base = opt
        .checked_add(min_optional)
        .context("PE 数据目录偏移溢出")?;
    let num_rva = le_u32(&b, dd_base - 4).unwrap_or(0);
    if num_rva > 4 && optional >= min_optional + 5 * 8 {
        b.at_mut(dd_base + 32..dd_base + 40)?.fill(0);
    }
    if wide {
        b.at_mut(opt + 24..opt + 32)?
            .copy_from_slice(&base.to_le_bytes());
    } else if let Ok(base32) = u32::try_from(base) {
        b.at_mut(opt + 28..opt + 32)?
            .copy_from_slice(&base32.to_le_bytes());
    }
    for sec in &parsed {
        let offset = sec_table + sec.index * 40;
        b.at_mut(offset + 16..offset + 20)?
            .copy_from_slice(&sec.new_raw_size.to_le_bytes());
        b.at_mut(offset + 20..offset + 24)?
            .copy_from_slice(&sec.new_raw_ptr.to_le_bytes());
    }

    // Write patched header (up to 4096 bytes from patched buffer, plus zero-fill up to new_headers).
    let header_copy = usize::try_from(new_headers)?.min(b.len());
    file.write_all(b.at(..header_copy)?)?;
    hash.update(b.at(..header_copy)?);
    let mut position = header_copy as u64;
    if position < u64::from(new_headers) {
        write_zero_padding(
            file,
            hash,
            u64::from(new_headers) - position,
            &mut position,
            job,
        )?;
    }

    let mut zero_tracker = ZeroFillTracker::default();
    let mut ordered_copies: Vec<(u64, u64, u64, u64)> = order
        .iter()
        .filter_map(|&idx| {
            let s = parsed.get(idx)?;
            (s.new_raw_size > 0).then_some((
                u64::from(s.new_raw_ptr),
                u64::from(s.copy_len),
                u64::from(s.new_raw_size),
                u64::from(s.va),
            ))
        })
        .collect();
    ordered_copies.sort_unstable_by_key(|&(raw_ptr, ..)| raw_ptr);

    for (raw_ptr, copy_len, raw_size, va) in ordered_copies {
        ensure!(raw_ptr >= position, "重建 PE 节偏移冲突");
        if position < raw_ptr {
            write_zero_padding(file, hash, raw_ptr - position, &mut position, job)?;
        }
        if copy_len > 0 {
            write_reader_zero_fill(
                read,
                add(base, va)?,
                copy_len,
                position,
                file,
                hash,
                &mut zero_tracker,
                job,
            )?;
            position += copy_len;
        }
        if raw_size > copy_len {
            write_zero_padding(file, hash, raw_size - copy_len, &mut position, job)?;
        }
    }

    let sec_reports = parsed
        .into_iter()
        .map(|s| ReconstructedSection {
            name: s.name,
            virtual_address: hex(u64::from(s.va)),
            virtual_size: s.vsize,
            original_raw_offset: s.orig_raw_ptr,
            original_raw_size: s.orig_raw_size,
            new_raw_offset: s.new_raw_ptr,
            new_raw_size: s.new_raw_size,
        })
        .collect();

    Ok(PeReconstructionReport {
        layout: layout.as_str(),
        base: hex(base),
        original_image_base: hex(orig_image_base),
        file_alignment: new_file_align,
        section_alignment: sec_align,
        size_of_headers: new_headers,
        size: position,
        sections: sec_reports,
        zero_filled_pages: zero_tracker.pages,
        zero_filled_bytes: zero_tracker.bytes,
        zero_filled_ranges: zero_tracker.ranges,
        zero_filled_ranges_truncated: zero_tracker.truncated,
    })
}

fn write_zero_padding(
    file: &mut impl Write,
    hash: &mut Sha256,
    mut remaining: u64,
    position: &mut u64,
    job: &Job,
) -> Result<()> {
    let zeros = [0u8; 4096];
    while remaining > 0 {
        job.check()?;
        let n = usize::try_from(remaining)?.min(zeros.len());
        file.write_all(zeros.at(..n)?)?;
        hash.update(zeros.at(..n)?);
        *position += n as u64;
        remaining -= n as u64;
    }
    Ok(())
}

#[derive(Default)]
struct ZeroFillTracker {
    pages: u64,
    bytes: u64,
    ranges: Vec<ZeroFilledRange>,
    last_end_va: Option<(u64, u64)>,
    truncated: bool,
}

impl ZeroFillTracker {
    fn record(&mut self, va: u64, file_offset: u64, len: u64) {
        self.pages += 1;
        self.bytes += len;
        if let Some((prev_va_end, prev_off_end)) = self.last_end_va
            && prev_va_end == va
            && prev_off_end == file_offset
            && let Some(last) = self.ranges.last_mut()
        {
            last.length += len;
            self.last_end_va = Some((va.saturating_add(len), file_offset.saturating_add(len)));
            return;
        }
        if self.ranges.len() < MAX_ZERO_FILL_RANGES {
            self.ranges.push(ZeroFilledRange {
                va: hex(va),
                file_offset,
                length: len,
            });
            self.last_end_va = Some((va.saturating_add(len), file_offset.saturating_add(len)));
        } else {
            self.truncated = true;
            self.last_end_va = None;
        }
    }
}

/// Page-boundary-aligned reader for reverse-engineering PE dumps: readable pages are preserved
/// verbatim, while missing/unmapped pages are zero-filled and recorded in `tracker`.
#[allow(clippy::too_many_arguments)]
fn write_reader_zero_fill(
    read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    mut address: u64,
    mut size: u64,
    mut file_offset: u64,
    file: &mut impl Write,
    hash: &mut Sha256,
    tracker: &mut ZeroFillTracker,
    job: &Job,
) -> Result<()> {
    let mut page = [0u8; 4096];
    while size > 0 {
        job.check()?;
        let page_rem = 4096u64 - (address & 4095);
        let chunk = usize::try_from(size.min(page_rem))?;
        let slice = page.at_mut(..chunk)?;
        if read(address, slice).is_err() {
            slice.fill(0);
            tracker.record(address, file_offset, chunk as u64);
        }
        file.write_all(slice)?;
        hash.update(slice);
        address = add(address, chunk as u64)?;
        file_offset += chunk as u64;
        size -= chunk as u64;
    }
    Ok(())
}
/// Publish a synced, hashed temporary file without ever replacing evidence.
/// The rename itself refuses an existing target, so there is no window between
/// a check and the write; an existing file is accepted only when byte-identical.
pub(super) fn publish_noclobber(
    tmp: tempfile::NamedTempFile,
    target: &std::path::Path,
) -> Result<()> {
    match tmp.persist_noclobber(target) {
        Ok(_) => Ok(()),
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure!(same_content(target, e.file.path())?, "已有同名转储内容不同");
            Ok(())
        }
        Err(e) => Err(e.error.into()),
    }
}
/// Streaming byte comparison; never loads either dump wholly into memory.
fn same_content(a: &std::path::Path, b: &std::path::Path) -> Result<bool> {
    use std::io::Read;
    let (mut left, mut right) = (std::fs::File::open(a)?, std::fs::File::open(b)?);
    if left.metadata()?.len() != right.metadata()?.len() {
        return Ok(false);
    }
    let (mut x, mut y) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    loop {
        let n = left.read(&mut x)?;
        if n == 0 {
            return Ok(true);
        }
        let other = y.at_mut(..n)?;
        right.read_exact(other)?;
        if x.at(..n)? != &*other {
            return Ok(false);
        }
    }
}
fn write_region(
    vm: &Memory<'_>,
    address: u64,
    size: u64,
    file: &mut impl Write,
    hash: &mut Sha256,
    job: &Job,
) -> Result<()> {
    write_reader(
        &mut |address, bytes| vm.read(address, bytes),
        address,
        size,
        file,
        hash,
        job,
    )
}
/// 路径 basename 净化为文件名组件（保留 ASCII 字母数字与 . _ -，截 64 字符）。
pub(super) fn sanitized_component(path: &str) -> String {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let mut out: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    out.truncate(64);
    if out.is_empty() {
        out.push('_');
    }
    out
}
pub(super) fn write_reader(
    read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    mut address: u64,
    mut size: u64,
    file: &mut impl Write,
    hash: &mut Sha256,
    job: &Job,
) -> Result<()> {
    let mut b = vec![0; 1024 * 1024];
    while size > 0 {
        job.check()?;
        let n = usize::try_from(size)?.min(b.len());
        read(address, b.at_mut(..n)?)?;
        file.write_all(b.at(..n)?)?;
        hash.update(b.at(..n)?);
        address += n as u64;
        size -= n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{K, fixture, image, put};
    use super::*;
    fn temp_with(dir: &std::path::Path, bytes: &[u8]) -> tempfile::NamedTempFile {
        let mut tmp = tempfile::NamedTempFile::new_in(dir).unwrap();
        tmp.write_all(bytes).unwrap();
        tmp
    }
    #[test]
    fn publishing_never_replaces_different_evidence_and_accepts_identical() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("evidence.bin");
        publish_noclobber(temp_with(dir.path(), b"original"), &target).unwrap();
        // Same bytes again: accepted, file untouched, temporary removed.
        publish_noclobber(temp_with(dir.path(), b"original"), &target).unwrap();
        // Same length, different bytes, and different length: both refused.
        for other in [&b"origin4l"[..], b"longer contents"] {
            let error = publish_noclobber(temp_with(dir.path(), other), &target).unwrap_err();
            assert!(format!("{error:#}").contains("内容不同"), "{error:#}");
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        // A large identical file compares across chunk boundaries.
        let big = vec![7u8; (1 << 16) * 3 + 5];
        let big_target = dir.path().join("big.bin");
        publish_noclobber(temp_with(dir.path(), &big), &big_target).unwrap();
        publish_noclobber(temp_with(dir.path(), &big), &big_target).unwrap();
        let mut changed = big.clone();
        *changed.last_mut().unwrap() = 8;
        assert!(publish_noclobber(temp_with(dir.path(), &changed), &big_target).is_err());
    }
    #[test]
    fn pe_reconstruction_preserves_headers_sections_and_hash() {
        let (mut b, isf) = fixture();
        b[0x8086..0x8088].copy_from_slice(&1u16.to_le_bytes());
        b[0x8094..0x8096].copy_from_slice(&240u16.to_le_bytes());
        b[0x80d4..0x80d8].copy_from_slice(&512u32.to_le_bytes());
        let section = 0x8188;
        b[section + 12..section + 16].copy_from_slice(&0x3000u32.to_le_bytes());
        b[section + 16..section + 20].copy_from_slice(&512u32.to_le_bytes());
        b[section + 20..section + 24].copy_from_slice(&512u32.to_le_bytes());
        b[0xb000..0xb200].fill(0x5a);
        let image = image(&b);
        let engine = Windows {
            vm: Memory::new(&image, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let mut out = Vec::new();
        let mut hash = Sha256::new();
        assert_eq!(
            engine
                .write_pe(&engine.vm, K, &mut out, &mut hash, &Job::default())
                .unwrap(),
            1024
        );
        assert_eq!(&out[..512], &b[0x8000..0x8200]);
        assert_eq!(&out[512..], &b[0xb000..0xb200]);
        assert_eq!(hash.finalize().as_slice(), Sha256::digest(&out).as_slice());
    }

    #[test]
    fn sanitized_component_keeps_only_file_name_characters() {
        assert_eq!(
            sanitized_component(r"C:\Windows\System32\nt dll.dll"),
            "nt_dll.dll"
        );
        assert_eq!(sanitized_component("中文.dll"), "__.dll");
        assert_eq!(sanitized_component("/bare"), "bare");
        assert_eq!(sanitized_component(""), "_");
        assert_eq!(sanitized_component("==="), "___");
        assert_eq!(sanitized_component(&"x".repeat(80)).len(), 64);
    }

    #[test]
    fn moddump_reconstructs_the_listed_kernel_module() {
        let (mut b, mut isf) = fixture();
        // 让 fixture 内置 PE 可重建：一节、头 512 字节（同 pe_reconstruction 测试）。
        b[0x8086..0x8088].copy_from_slice(&1u16.to_le_bytes());
        b[0x8094..0x8096].copy_from_slice(&240u16.to_le_bytes());
        b[0x80d4..0x80d8].copy_from_slice(&512u32.to_le_bytes());
        let section = 0x8188;
        b[section + 12..section + 16].copy_from_slice(&0x3000u32.to_le_bytes());
        b[section + 16..section + 20].copy_from_slice(&512u32.to_le_bytes());
        b[section + 20..section + 24].copy_from_slice(&512u32.to_le_bytes());
        b[0xb000..0xb200].fill(0x5a);
        isf.data["user_types"]["_KLDR_DATA_TABLE_ENTRY"] = serde_json::json!({
            "size": 64,
            "fields": {
                "InLoadOrderLinks": {"offset": 0, "type": {"kind": "struct", "name": "_LIST_ENTRY"}},
                "DllBase": {"offset": 16, "type": {"kind": "pointer"}},
                "SizeOfImage": {"offset": 24, "type": {"kind": "base", "name": "u64"}},
                "BaseDllName": {"offset": 32, "type": {"kind": "struct", "name": "_UNICODE_STRING"}},
                "FullDllName": {"offset": 48, "type": {"kind": "struct", "name": "_UNICODE_STRING"}}
            }
        });
        isf.invalidate_layouts();
        // 空模块表头（物理 0x8700）改指一条目 @K+0x1d000（物理 0x25000）。
        let entry = 0x25000;
        put(&mut b, 0x8700, K + 0x1d000);
        put(&mut b, 0x8708, K + 0x1d000);
        put(&mut b, entry, K + 0x700);
        put(&mut b, entry + 8, K + 0x700);
        put(&mut b, entry + 16, K);
        put(&mut b, entry + 24, 0x8000);
        let utf16 =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let name = utf16("ntoskrnl.exe");
        let path = utf16(r"\SystemRoot\system32\ntoskrnl.exe");
        b[0x25200..0x25200 + name.len()].copy_from_slice(&name);
        b[0x25240..0x25240 + path.len()].copy_from_slice(&path);
        b[entry + 32..entry + 34].copy_from_slice(&(name.len() as u16).to_le_bytes());
        b[entry + 34..entry + 36].copy_from_slice(&((name.len() + 2) as u16).to_le_bytes());
        put(&mut b, entry + 40, K + 0x1d200);
        b[entry + 48..entry + 50].copy_from_slice(&(path.len() as u16).to_le_bytes());
        b[entry + 50..entry + 52].copy_from_slice(&((path.len() + 2) as u16).to_le_bytes());
        put(&mut b, entry + 56, K + 0x1d240);
        let image = image(&b);
        let engine = Windows {
            vm: Memory::new(&image, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let dir = tempfile::tempdir().unwrap();
        let options = DumpOptions {
            pid: 0,
            directory: dir.path().into(),
            start: None,
            end: None,
            pe_layout: PeLayout::Raw,
        };
        let r = engine
            .run_dump(
                Plugin::WinModdump,
                &options,
                &Options::default(),
                &Job::default(),
            )
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        let row = &r.rows[0];
        assert_eq!(row[0], "ntoskrnl.exe");
        assert_eq!(row[1], hex(K));
        assert_eq!(row[2], "1024");
        assert_eq!(row[3], r"\SystemRoot\system32\ntoskrnl.exe");
        let mut expected = b[0x8000..0x8200].to_vec();
        expected.extend_from_slice(&b[0xb000..0xb200]);
        assert_eq!(row[4], format!("{:x}", Sha256::digest(&expected)));
        assert_eq!(std::fs::read(&row[5]).unwrap(), expected);
        assert!(
            std::path::Path::new(&row[5])
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap()
                .starts_with("windows-mod-ntoskrnl.exe-0xffff800000000000-")
        );
    }

    #[test]
    fn vaddump_writes_each_vad_region_to_its_own_file() {
        let (mut b, mut isf) = fixture();
        isf.data["user_types"]["_EPROCESS"]["fields"]["VadRoot"] =
            serde_json::json!({"offset": 120, "type": {"kind": "pointer"}});
        isf.data["user_types"]["_RTL_BALANCED_NODE"] = serde_json::json!({
            "size": 24,
            "fields": {
                "LeftChild": {"offset": 0, "type": {"kind": "pointer"}},
                "RightChild": {"offset": 8, "type": {"kind": "pointer"}},
                "ParentValue": {"offset": 16, "type": {"kind": "pointer"}}
            }
        });
        isf.data["user_types"]["_MMVAD_SHORT"] = serde_json::json!({
            "size": 56,
            "fields": {
                "VadNode": {"offset": 0, "type": {"kind": "struct", "name": "_RTL_BALANCED_NODE"}},
                "StartingVpn": {"offset": 24, "type": {"kind": "base", "name": "u64"}},
                "EndingVpn": {"offset": 32, "type": {"kind": "base", "name": "u64"}},
                "u": {"offset": 40, "type": {"kind": "struct", "name": "_MMVAD_FLAGS"}}
            }
        });
        isf.data["user_types"]["_MMVAD_FLAGS"] = serde_json::json!({
            "size": 16,
            "fields": {
                "Protection": {"offset": 0, "type": {"kind": "base", "name": "u64"}},
                "PrivateMemory": {"offset": 8, "type": {"kind": "base", "name": "u64"}}
            }
        });
        isf.invalidate_layouts();
        // 用户 VA 0x9000 经 PML4[0] 复用内核 PT@0x4000 映射到物理 0x11000。
        put(&mut b, 0x1000, 0x2003);
        for (i, slot) in b[0x11000..0x12000].iter_mut().enumerate() {
            *slot = (i % 251) as u8;
        }
        // 单节点 VAD 树 @K+0x1e000（物理 0x26000），child 进程 VadRoot 指向它。
        let node = 0x26000;
        put(&mut b, node + 16, K + 0x1e000);
        put(&mut b, node + 24, 9);
        put(&mut b, node + 32, 9);
        put(&mut b, node + 40, 4);
        put(&mut b, node + 48, 1);
        put(&mut b, 0xa000 + 120, K + 0x1e000);
        let image = image(&b);
        let engine = Windows {
            vm: Memory::new(&image, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let dir = tempfile::tempdir().unwrap();
        let options = DumpOptions {
            pid: 8,
            directory: dir.path().into(),
            start: None,
            end: None,
            pe_layout: PeLayout::Raw,
        };
        let r = engine
            .run_dump(
                Plugin::WinVaddump,
                &options,
                &Options::default(),
                &Job::default(),
            )
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        let row = &r.rows[0];
        assert_eq!(&row[..2], &["8", "child"]);
        assert_eq!(row[2], hex(0x9000));
        assert_eq!(row[3], hex(0xa000));
        assert_eq!(row[4], "4096");
        assert_eq!(row[5], "PAGE_READWRITE");
        assert_eq!(row[6], "true");
        assert_eq!(row[7], "");
        assert_eq!(
            row[8],
            format!("{:x}", Sha256::digest(&b[0x11000..0x12000]))
        );
        assert_eq!(std::fs::read(&row[9]).unwrap(), b[0x11000..0x12000]);
    }

    /// Build a synthetic x64 PE mapped in virtual memory with two sections:
    /// - `.text` at VA 0x1000 (VirtualSize 0x1800, raw ptr 0x400, raw size 0x200 — unpacked growth!)
    /// - `.data` at VA 0x3000 (VirtualSize 0x300, raw ptr 0x600, raw size 0x200)
    ///
    /// SizeOfImage = 0x4000, SectionAlignment = 0x1000, FileAlignment = 0x200.
    fn synthetic_mapped_pe() -> Vec<u8> {
        let mut mem = vec![0u8; 0x4000];
        mem[..2].copy_from_slice(b"MZ");
        mem[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        mem[0x80..0x84].copy_from_slice(b"PE\0\0");
        mem[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // x64
        mem[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
        mem[0x94..0x96].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        let opt = 0x98;
        mem[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        mem[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes()); // ImageBase
        mem[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        mem[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        mem[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
        mem[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
        mem[opt + 64..opt + 68].copy_from_slice(&0xdead_beefu32.to_le_bytes()); // CheckSum
        let sec0 = opt + 240;
        mem[sec0..sec0 + 5].copy_from_slice(b".text");
        mem[sec0 + 8..sec0 + 12].copy_from_slice(&0x1800u32.to_le_bytes()); // VirtualSize
        mem[sec0 + 12..sec0 + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VA
        mem[sec0 + 16..sec0 + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        mem[sec0 + 20..sec0 + 24].copy_from_slice(&0x400u32.to_le_bytes()); // PointerToRawData
        let sec1 = sec0 + 40;
        mem[sec1..sec1 + 5].copy_from_slice(b".data");
        mem[sec1 + 8..sec1 + 12].copy_from_slice(&0x300u32.to_le_bytes());
        mem[sec1 + 12..sec1 + 16].copy_from_slice(&0x3000u32.to_le_bytes());
        mem[sec1 + 16..sec1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        mem[sec1 + 20..sec1 + 24].copy_from_slice(&0x600u32.to_le_bytes());
        mem[0x1000..0x2000].fill(0x90);
        mem[0x2000..0x2800].fill(0xcc);
        mem[0x3000..0x3300].fill(0x41);
        mem
    }

    #[test]
    fn realign_and_unmap_rewrite_section_headers_and_record_missing_pages() {
        let base = 0x7ff6_1000_0000u64;
        let mem = synthetic_mapped_pe();

        // 1. Realign mode with one paged-out page at VA + 0x2000.
        let mut out_realign = Vec::new();
        let mut hash = Sha256::new();
        let report = reconstruct_pe_with_layout(
            &mut |addr, dst| {
                let off = usize::try_from(addr.checked_sub(base).context("underflow")?)?;
                if (0x2000..0x3000).contains(&off) {
                    bail!("paged out");
                }
                dst.copy_from_slice(mem.get(off..off + dst.len()).context("oob")?);
                Ok(())
            },
            base,
            PeLayout::Realign,
            &mut out_realign,
            &mut hash,
            &Job::default(),
        )
        .unwrap();

        assert_eq!(report.layout, "realign");
        assert_eq!(report.size, 0x4000);
        assert_eq!(report.file_alignment, 0x1000);
        assert_eq!(report.section_alignment, 0x1000);
        assert_eq!(report.size_of_headers, 0x1000);
        assert_eq!(report.zero_filled_pages, 1);
        assert_eq!(report.zero_filled_bytes, 0x1000);
        assert_eq!(report.zero_filled_ranges.len(), 1);
        assert_eq!(report.zero_filled_ranges[0].va, hex(base + 0x2000));
        assert_eq!(report.zero_filled_ranges[0].file_offset, 0x2000);
        assert_eq!(report.zero_filled_ranges[0].length, 0x1000);
        assert_eq!(
            hash.finalize().as_slice(),
            Sha256::digest(&out_realign).as_slice()
        );

        // Verify patched PE header is parseable and sections map 1:1 to VA.
        let parsed = super::pe_info::parse_detailed_header(&out_realign).unwrap();
        assert_eq!(parsed.file_alignment, 0x1000);
        assert_eq!(parsed.size_of_headers, 0x1000);
        assert_eq!(parsed.image_base, base);
        assert_eq!(le_u32(&out_realign, 0x98 + 64), Some(0)); // CheckSum cleared
        assert_eq!(parsed.sections[0].pointer_to_raw_data, 0x1000);
        assert_eq!(parsed.sections[0].size_of_raw_data, 0x2000);
        assert_eq!(parsed.sections[1].pointer_to_raw_data, 0x3000);
        assert_eq!(parsed.sections[1].size_of_raw_data, 0x1000);
        assert!(out_realign[0x1000..0x2000].iter().all(|&b| b == 0x90));
        assert!(out_realign[0x2000..0x3000].iter().all(|&b| b == 0x00)); // zero-filled missing page
        assert!(out_realign[0x3000..0x3300].iter().all(|&b| b == 0x41));

        // 2. Unmap mode compacts sections to FileAlignment = 0x200 while capturing unpacked VirtualSize.
        let mut out_unmap = Vec::new();
        let mut hash_unmap = Sha256::new();
        let unmap_rep = reconstruct_pe_with_layout(
            &mut |addr, dst| {
                let off = usize::try_from(addr.checked_sub(base).context("underflow")?)?;
                dst.copy_from_slice(mem.get(off..off + dst.len()).context("oob")?);
                Ok(())
            },
            base,
            PeLayout::Unmap,
            &mut out_unmap,
            &mut hash_unmap,
            &Job::default(),
        )
        .unwrap();

        assert_eq!(unmap_rep.layout, "unmap");
        assert_eq!(unmap_rep.file_alignment, 0x200);
        assert_eq!(unmap_rep.zero_filled_pages, 0);
        // Headers end at 0x98 + 240 + 80 = 0x1d8 -> aligned to 0x200;
        // .text VirtualSize 0x1800 -> raw_ptr 0x200, raw_size 0x1800;
        // .data VirtualSize 0x300 -> aligned to 0x400 -> raw_ptr 0x1a00, raw_size 0x400; total 0x1e00.
        let parsed_unmap = super::pe_info::parse_detailed_header(&out_unmap).unwrap();
        assert_eq!(parsed_unmap.size_of_headers, 0x200);
        assert_eq!(parsed_unmap.sections[0].pointer_to_raw_data, 0x200);
        assert_eq!(parsed_unmap.sections[0].size_of_raw_data, 0x1800);
        assert_eq!(parsed_unmap.sections[1].pointer_to_raw_data, 0x1a00);
        assert_eq!(parsed_unmap.sections[1].size_of_raw_data, 0x400);
        assert_eq!(out_unmap.len(), 0x1e00);
        assert!(out_unmap[0x200..0x1200].iter().all(|&b| b == 0x90));
        assert!(out_unmap[0x1200..0x1a00].iter().all(|&b| b == 0xcc));
        assert!(out_unmap[0x1a00..0x1d00].iter().all(|&b| b == 0x41));
        assert!(out_unmap[0x1d00..0x1e00].iter().all(|&b| b == 0x00));
        assert_eq!(
            hash_unmap.finalize().as_slice(),
            Sha256::digest(&out_unmap).as_slice()
        );
    }

    #[test]
    fn realign_and_unmap_reject_undersized_optional_header_duplicate_va_support_pe32_and_clear_security_dir()
     {
        // 1. Undersized SizeOfOptionalHeader (< 112 for PE32+) must fail before patching.
        let mut bad_opt = synthetic_mapped_pe();
        bad_opt[0x94..0x96].copy_from_slice(&64u16.to_le_bytes());
        for layout in [PeLayout::Raw, PeLayout::Realign, PeLayout::Unmap] {
            let mut out = Vec::new();
            let mut hash = Sha256::new();
            let err = reconstruct_pe_with_layout(
                &mut |addr, dst| {
                    let off = (addr - 0x10000) as usize;
                    dst.copy_from_slice(&bad_opt[off..off + dst.len()]);
                    Ok(())
                },
                0x10000,
                layout,
                &mut out,
                &mut hash,
                &Job::default(),
            )
            .unwrap_err();
            assert!(
                format!("{err:#}").contains("SizeOfOptionalHeader"),
                "unexpected error for {layout:?}: {err:#}"
            );
        }

        // 2. Duplicate non-zero VirtualAddress across sections must be rejected in Realign/Unmap.
        let mut dup_va = synthetic_mapped_pe();
        let sec1 = 0x98 + 240 + 40;
        dup_va[sec1 + 12..sec1 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        for layout in [PeLayout::Realign, PeLayout::Unmap] {
            let mut out = Vec::new();
            let mut hash = Sha256::new();
            let err = reconstruct_pe_with_layout(
                &mut |addr, dst| {
                    let off = (addr - 0x10000) as usize;
                    dst.copy_from_slice(&dup_va[off..off + dst.len()]);
                    Ok(())
                },
                0x10000,
                layout,
                &mut out,
                &mut hash,
                &Job::default(),
            )
            .unwrap_err();
            assert!(
                format!("{err:#}").contains("重复 VirtualAddress"),
                "unexpected error for {layout:?}: {err:#}"
            );
        }

        // 3. PE32+ non-zero Authenticode Security Directory (DataDirectory[4]) is cleared on Realign.
        let mut signed_pe64 = synthetic_mapped_pe();
        let opt64 = 0x98;
        signed_pe64[opt64 + 108..opt64 + 112].copy_from_slice(&16u32.to_le_bytes());
        let sec_dir64 = opt64 + 112 + 4 * 8;
        signed_pe64[sec_dir64..sec_dir64 + 4].copy_from_slice(&0x3800u32.to_le_bytes());
        signed_pe64[sec_dir64 + 4..sec_dir64 + 8].copy_from_slice(&0x400u32.to_le_bytes());
        let mut out64 = Vec::new();
        let mut hash64 = Sha256::new();
        reconstruct_pe_with_layout(
            &mut |addr, dst| {
                let off = (addr - 0x10000) as usize;
                dst.copy_from_slice(&signed_pe64[off..off + dst.len()]);
                Ok(())
            },
            0x10000,
            PeLayout::Realign,
            &mut out64,
            &mut hash64,
            &Job::default(),
        )
        .unwrap();
        assert_eq!(&out64[sec_dir64..sec_dir64 + 8], &[0u8; 8]);

        // 4. Valid PE32 (0x10b) reconstructs cleanly, patches 32-bit ImageBase, clears Security Directory,
        // and rejects undersized PE32 SizeOfOptionalHeader (< 96).
        let mut pe32 = vec![0u8; 0x3000];
        pe32[..2].copy_from_slice(b"MZ");
        pe32[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe32[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe32[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes()); // x86
        pe32[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe32[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
        let opt32 = 0x98;
        pe32[opt32..opt32 + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        pe32[opt32 + 28..opt32 + 32].copy_from_slice(&0x0010_0000u32.to_le_bytes()); // original ImageBase
        pe32[opt32 + 32..opt32 + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        pe32[opt32 + 36..opt32 + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        pe32[opt32 + 56..opt32 + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        pe32[opt32 + 60..opt32 + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
        pe32[opt32 + 92..opt32 + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        let sec_dir32 = opt32 + 96 + 4 * 8;
        pe32[sec_dir32..sec_dir32 + 4].copy_from_slice(&0x1800u32.to_le_bytes());
        pe32[sec_dir32 + 4..sec_dir32 + 8].copy_from_slice(&0x200u32.to_le_bytes());
        let sec32 = opt32 + 224;
        pe32[sec32..sec32 + 8].copy_from_slice(b".text\0\0\0");
        pe32[sec32 + 8..sec32 + 12].copy_from_slice(&0x300u32.to_le_bytes());
        pe32[sec32 + 12..sec32 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe32[sec32 + 16..sec32 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe32[sec32 + 20..sec32 + 24].copy_from_slice(&0x400u32.to_le_bytes());
        pe32[0x1000..0x1004].copy_from_slice(b"X86!");

        let mut out32 = Vec::new();
        let mut hash32 = Sha256::new();
        let rep32 = reconstruct_pe_with_layout(
            &mut |addr, dst| {
                let off = (addr - 0x0040_0000) as usize;
                dst.copy_from_slice(&pe32[off..off + dst.len()]);
                Ok(())
            },
            0x0040_0000,
            PeLayout::Unmap,
            &mut out32,
            &mut hash32,
            &Job::default(),
        )
        .unwrap();
        assert_eq!(rep32.layout, "unmap");
        assert_eq!(
            u32::from_le_bytes(out32[opt32 + 28..opt32 + 32].try_into().unwrap()),
            0x0040_0000
        );
        assert_eq!(&out32[sec_dir32..sec_dir32 + 8], &[0u8; 8]);
        assert_eq!(rep32.size_of_headers, 0x200);
        assert_eq!(&out32[0x200..0x204], b"X86!");

        pe32[0x94..0x96].copy_from_slice(&80u16.to_le_bytes()); // < 96 for PE32
        let mut bad32_out = Vec::new();
        let mut bad32_hash = Sha256::new();
        assert!(
            reconstruct_pe_with_layout(
                &mut |addr, dst| {
                    let off = (addr - 0x0040_0000) as usize;
                    dst.copy_from_slice(&pe32[off..off + dst.len()]);
                    Ok(())
                },
                0x0040_0000,
                PeLayout::Realign,
                &mut bad32_out,
                &mut bad32_hash,
                &Job::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn malfind_dump_respects_analysis_pids_without_dumping_other_processes() {
        let (mut b, mut isf) = fixture();
        isf.data["user_types"]["_EPROCESS"]["fields"]["VadRoot"] =
            serde_json::json!({"offset": 120, "type": {"kind": "pointer"}});
        isf.data["user_types"]["_RTL_BALANCED_NODE"] = serde_json::json!({
            "size": 24,
            "fields": {
                "LeftChild": {"offset": 0, "type": {"kind": "pointer"}},
                "RightChild": {"offset": 8, "type": {"kind": "pointer"}},
                "ParentValue": {"offset": 16, "type": {"kind": "pointer"}}
            }
        });
        isf.data["user_types"]["_MMVAD_SHORT"] = serde_json::json!({
            "size": 56,
            "fields": {
                "VadNode": {"offset": 0, "type": {"kind": "struct", "name": "_RTL_BALANCED_NODE"}},
                "StartingVpn": {"offset": 24, "type": {"kind": "base", "name": "u64"}},
                "EndingVpn": {"offset": 32, "type": {"kind": "base", "name": "u64"}},
                "u": {"offset": 40, "type": {"kind": "struct", "name": "_MMVAD_FLAGS"}}
            }
        });
        isf.data["user_types"]["_MMVAD_FLAGS"] = serde_json::json!({
            "size": 16,
            "fields": {
                "Protection": {"offset": 0, "type": {"kind": "base", "name": "u64"}},
                "PrivateMemory": {"offset": 8, "type": {"kind": "base", "name": "u64"}}
            }
        });
        isf.invalidate_layouts();
        put(&mut b, 0x1000, 0x2003);
        // Non-zero RWX shellcode bytes at VA 0x9000 (PA 0x11000) so malfind flags both PID 4 and PID 8.
        b[0x11000..0x11006].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x90, 0xc3]);
        // VAD node @K+0x1e000 (PA 0x26000): PAGE_EXECUTE_READWRITE (prot 6), PrivateMemory=1
        put(&mut b, 0x26000 + 16, K + 0x1e000);
        put(&mut b, 0x26000 + 24, 9);
        put(&mut b, 0x26000 + 32, 9);
        put(&mut b, 0x26000 + 40, 6);
        put(&mut b, 0x26000 + 48, 1);
        // Both System (PID 4 @ PA 0x9000) and child (PID 8 @ PA 0xa000) have the suspicious RWX VAD.
        put(&mut b, 0x9000 + 120, K + 0x1e000);
        put(&mut b, 0xa000 + 120, K + 0x1e000);

        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let dir = tempfile::tempdir().unwrap();
        let dump_opts = DumpOptions {
            pid: 0,
            directory: dir.path().into(),
            start: None,
            end: None,
            pe_layout: PeLayout::Raw,
        };
        let analysis = Options {
            pids: vec![8],
            ..Options::default()
        };
        let r = engine
            .run_dump(Plugin::WinMalfind, &dump_opts, &analysis, &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0][0], "8");
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}
