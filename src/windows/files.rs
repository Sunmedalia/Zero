//! 从文件缓存提取驻留文件内容，覆盖 DataSectionObject(.dat)、
//! ImageSectionObject(.img) 与 SharedCacheMap(.vacb) 三类缓存。
//! 字节直接来自驻留页，空洞保持稀疏，绝不伪造。
use super::dump::sanitized_component;
use super::*;
use sha2::{Digest, Sha256};
use std::io::Write;

const FILE_DEVICE_DISK: u64 = 0x7;
const FILE_DEVICE_NETWORK_FILE_SYSTEM: u64 = 0x14;
/// 单个文件的页收集上限：256 MiB / 4 KiB。
const MAX_FILE_PAGES: u64 = 65536;
/// 每个 Windows Cache Manager VACB 视图覆盖 256 KiB。
const VACB_BLOCK: u64 = 0x40000;
const VACB_OFFSET_SHIFT: u32 = 18;
const VACB_LEVEL_SHIFT: u32 = 7;
const VACB_SIZE_OF_FIRST_LEVEL: u64 = 1u64 << (VACB_OFFSET_SHIFT + VACB_LEVEL_SHIFT);
const VACB_ARRAY: u64 = 0x80;
const VACB_MAX_LEVEL: usize = 7;
const VACB_FILEOFFSET_MASK: u64 = !0xffffu64;
/// 多级 VACB 索引数组访问上限，防止损坏树退化为指数遍历。
const MAX_VACB_ARRAYS: usize = 4096;
/// 单个 SharedCacheMap 最多记录的 VACB 诊断条数。
const MAX_VACB_ISSUES: usize = 32;

fn push_vacb_issue(issues: &mut Vec<String>, scm: u64, msg: String) {
    if issues.len() < MAX_VACB_ISSUES {
        issues.push(format!("SharedCacheMap {scm:#x}: {msg}"));
    } else if issues.len() == MAX_VACB_ISSUES {
        issues.push(format!(
            "SharedCacheMap {scm:#x}: 其余 VACB 诊断已截断（超过 {MAX_VACB_ISSUES} 条）"
        ));
    }
}

/// ISF 位域描述（bit_position, bit_length）。
type Bits = (u64, u64);
fn bits(isf: &Isf, path: &str) -> Result<Bits> {
    let field = isf.field("_MMPTE", path)?;
    Ok((
        field["type"]
            .key("bit_position")
            .as_u64()
            .context("PTE 位域缺少位置")?,
        field["type"]
            .key("bit_length")
            .as_u64()
            .context("PTE 位域缺少长度")?,
    ))
}
fn field_bits(value: u64, (pos, len): Bits) -> u64 {
    if len >= 64 {
        value >> pos
    } else {
        (value >> pos) & ((1u64 << len) - 1)
    }
}
/// `_MMPTE` 各视图的位布局，符号文件属性，解析一次。
struct PteLayout {
    size: u64,
    valid: Bits,
    hard_pfn: Bits,
    transition: Bits,
    trans_pfn: Bits,
}
fn pte_layout(isf: &Isf) -> Result<PteLayout> {
    Ok(PteLayout {
        size: isf.data.key("user_types")["_MMPTE"]
            .key("size")
            .as_u64()
            .context("缺少 _MMPTE")?,
        valid: bits(isf, "u.Hard.Valid")?,
        hard_pfn: bits(isf, "u.Hard.PageFrameNumber")?,
        transition: bits(isf, "u.Trans.Transition")?,
        trans_pfn: bits(isf, "u.Trans.PageFrameNumber")?,
    })
}
/// vol3 只认硬件有效与 transition 两种驻留；prototype/换出页无数据可得。
fn pte_frame(entry: u64, layout: &PteLayout) -> Option<u64> {
    if field_bits(entry, layout.valid) == 1 {
        Some(field_bits(entry, layout.hard_pfn))
    } else if field_bits(entry, layout.transition) == 1 {
        // transition PFN 的自定义高位（vol3 #475）按 33 位截断。
        Some(field_bits(entry, layout.trans_pfn) & ((1 << 33) - 1))
    } else {
        None
    }
}

/// 驻留文件页的来源：ControlArea PTE 给出物理页，SharedCacheMap VACB 给出内核虚拟页。
#[derive(Clone, Copy, Debug)]
enum PageSource {
    Physical(u64),
    Virtual(u64),
}

/// (文件偏移 → 页来源) 收集结果。
struct CachedFile {
    cache: &'static str,
    name: String,
    pages: BTreeMap<u64, PageSource>,
}

type CacheCollection = (Vec<(&'static str, BTreeMap<u64, PageSource>)>, Vec<String>);

fn matches_name_filter(name: &str, analysis: &Options) -> bool {
    let Some(needle) = analysis.name_filter.as_deref().filter(|s| !s.is_empty()) else {
        return true;
    };
    if analysis.ignore_case {
        name.to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
    } else {
        name.contains(needle)
    }
}

impl Windows<'_> {
    /// 校验并收集一个 _CONTROL_AREA 的全部驻留页（Subsection 单链表）。
    fn control_area_pages(&self, ca: u64, job: &Job) -> Result<BTreeMap<u64, PageSource>> {
        let isf = self.vm.isf;
        // vol3 CONTROL_AREA.is_valid：Segment 回指且尺寸吻合。
        let segment = self.number(ca, "_CONTROL_AREA", "Segment")?;
        ensure!(self.vm.kernel(segment), "Segment 无效");
        ensure!(
            self.number(segment, "_SEGMENT", "ControlArea")? == ca,
            "Segment 回指不一致"
        );
        let total_ptes = self.number(segment, "_SEGMENT", "TotalNumberOfPtes")?;
        ensure!(
            self.number(segment, "_SEGMENT", "SizeOfSegment")? == total_ptes * 4096,
            "Segment 尺寸与 PTE 数不一致"
        );
        ensure!(total_ptes <= MAX_FILE_PAGES, "文件 PTE 数超限");
        let image = self.number(ca, "_CONTROL_AREA", "u.Flags.Image")? == 1;
        // ImageSection 按 0x200 扇区对齐磁盘；DataSection 按页。
        let sector = if image { 0x200 } else { 0x1000 };
        let layout = pte_layout(isf)?;
        let ca_size = isf.data.key("user_types")["_CONTROL_AREA"]
            .key("size")
            .as_u64()
            .context("缺少 _CONTROL_AREA 大小")?;
        let mut pages = BTreeMap::new();
        let mut subsection = add(ca, ca_size)?;
        let mut seen = HashSet::new();
        loop {
            job.check()?;
            if subsection == 0 || !seen.insert(subsection) || seen.len() > MAX_OBJECTS {
                break;
            }
            let read = (|| -> Result<bool> {
                if self.number(subsection, "_SUBSECTION", "ControlArea")? != ca {
                    return Ok(false);
                }
                let base = self.number(subsection, "_SUBSECTION", "SubsectionBase")?;
                ensure!(self.vm.kernel(base), "SubsectionBase 无效");
                let count = self.number(subsection, "_SUBSECTION", "PtesInSubsection")?;
                ensure!(count <= MAX_FILE_PAGES, "Subsection PTE 数超限");
                let start = self
                    .number(subsection, "_SUBSECTION", "StartingSector")?
                    .checked_mul(sector)
                    .context("文件偏移溢出")?;
                for index in 0..count {
                    job.check()?;
                    let address = add(base, index * layout.size)?;
                    let entry = self.vm.uint(address, usize::try_from(layout.size)?)?;
                    if let Some(frame) = pte_frame(entry, &layout)
                        && frame != 0
                        && pages
                            .insert(start + index * 4096, PageSource::Physical(frame << 12))
                            .is_none()
                    {
                        ensure!(
                            pages.len() <= usize::try_from(MAX_FILE_PAGES)?,
                            "文件页数超限"
                        );
                    }
                }
                Ok(true)
            })();
            if !read? {
                break;
            }
            subsection = self.number(subsection, "_SUBSECTION", "NextSubsection")?;
        }
        Ok(pages)
    }

    /// 收集单个 `_VACB` 视图（256 KiB）内所有驻留 4 KiB 页。
    fn collect_vacb(
        &self,
        scm: u64,
        vacb: u64,
        max_file_offset: u64,
        seen_vacbs: &mut HashSet<u64>,
        pages: &mut BTreeMap<u64, PageSource>,
        job: &Job,
    ) -> Result<()> {
        if vacb == 0 || !self.vm.kernel(vacb) || !seen_vacbs.insert(vacb) {
            return Ok(());
        }
        if self.number(vacb, "_VACB", "SharedCacheMap")? != scm {
            return Ok(());
        }
        let base = self.number(vacb, "_VACB", "BaseAddress")?;
        if base == 0 || !self.vm.kernel(base) || !base.is_multiple_of(4096) {
            return Ok(());
        }
        let file_offset =
            self.number(vacb, "_VACB", "Overlay.FileOffset.QuadPart")? & VACB_FILEOFFSET_MASK;
        if file_offset >= max_file_offset {
            return Ok(());
        }
        let view_end = add(base, VACB_BLOCK)?;
        let mut va = base;
        let mut probe = [0u8; 1];
        while va < view_end {
            job.check()?;
            if let Some(skip_to) = self.vm.absent_end(va, view_end) {
                va = skip_to.max(add(va, 4096)?);
                continue;
            }
            let page_off = va - base;
            let dest_off = file_offset
                .checked_add(page_off)
                .context("VACB 文件偏移溢出")?;
            if dest_off >= max_file_offset {
                break;
            }
            let source = if let Ok(phys) = self.vm.translate(va)
                && self.vm.image.read(phys, &mut probe).is_ok()
            {
                Some(PageSource::Physical(phys))
            } else if self.vm.read(va, &mut probe).is_ok() {
                Some(PageSource::Virtual(va))
            } else {
                None
            };
            if let Some(source) = source
                && pages.insert(dest_off, source).is_none()
            {
                ensure!(
                    pages.len() <= usize::try_from(MAX_FILE_PAGES)?,
                    "SharedCacheMap 文件页数超限"
                );
            }
            va = add(va, 4096)?;
        }
        Ok(())
    }

    /// 递归遍历多级稀疏 VACB 索引数组（每级 128 项，最大深度受 limit_depth <= 7 约束）。
    #[allow(clippy::too_many_arguments)]
    fn walk_vacb_index_array(
        &self,
        scm: u64,
        array_ptr: u64,
        level: usize,
        limit_depth: usize,
        max_file_offset: u64,
        seen_arrays: &mut HashSet<u64>,
        array_limit_hit: &mut bool,
        seen_vacbs: &mut HashSet<u64>,
        pages: &mut BTreeMap<u64, PageSource>,
        issues: &mut Vec<String>,
        job: &Job,
    ) -> Result<()> {
        job.check()?;
        if level > limit_depth || !self.vm.kernel(array_ptr) {
            return Ok(());
        }
        if seen_arrays.contains(&array_ptr) {
            return Ok(());
        }
        if seen_arrays.len() >= MAX_VACB_ARRAYS {
            if !*array_limit_hit {
                *array_limit_hit = true;
                push_vacb_issue(
                    issues,
                    scm,
                    format!("VACB 索引数组超过 {MAX_VACB_ARRAYS} 项上限"),
                );
            }
            return Ok(());
        }
        seen_arrays.insert(array_ptr);
        let ptr_size = self.vm.pointer_size() as u64;
        for index in 0..VACB_ARRAY {
            job.check()?;
            let Ok(entry) = self.vm.pointer(add(array_ptr, index * ptr_size)?) else {
                continue;
            };
            if entry == 0 || !self.vm.kernel(entry) {
                continue;
            }
            if self
                .number(entry, "_VACB", "SharedCacheMap")
                .is_ok_and(|owner| owner == scm)
            {
                if let Err(e) =
                    self.collect_vacb(scm, entry, max_file_offset, seen_vacbs, pages, job)
                {
                    job.check()?;
                    if pages.len() >= usize::try_from(MAX_FILE_PAGES)? {
                        return Err(e);
                    }
                    push_vacb_issue(issues, scm, format!("VACB {entry:#x}: {e:#}"));
                }
            } else if level < limit_depth {
                self.walk_vacb_index_array(
                    scm,
                    entry,
                    level + 1,
                    limit_depth,
                    max_file_offset,
                    seen_arrays,
                    array_limit_hit,
                    seen_vacbs,
                    pages,
                    issues,
                    job,
                )?;
            }
        }
        Ok(())
    }

    /// 校验并收集 `_SHARED_CACHE_MAP` 的全部驻留 VACB 视图页。
    fn shared_cache_map_pages(
        &self,
        scm: u64,
        issues: &mut Vec<String>,
        job: &Job,
    ) -> Result<BTreeMap<u64, PageSource>> {
        let isf = self.vm.isf;
        ensure!(
            isf.has_field("_SHARED_CACHE_MAP", "FileSize")
                && isf.has_field("_SHARED_CACHE_MAP", "SectionSize")
                && isf.has_field("_SHARED_CACHE_MAP", "ValidDataLength")
                && isf.has_field("_SHARED_CACHE_MAP", "InitialVacbs")
                && isf.has_field("_SHARED_CACHE_MAP", "Vacbs")
                && isf.has_field("_VACB", "BaseAddress")
                && isf.has_field("_VACB", "SharedCacheMap")
                && isf.has_field("_VACB", "Overlay"),
            "符号缺少 SharedCacheMap / VACB 定义"
        );
        let file_size = self.number(scm, "_SHARED_CACHE_MAP", "FileSize.QuadPart")? as i64;
        let valid_data_len =
            self.number(scm, "_SHARED_CACHE_MAP", "ValidDataLength.QuadPart")? as i64;
        let section_size = self.number(scm, "_SHARED_CACHE_MAP", "SectionSize.QuadPart")? as i64;
        ensure!(
            file_size > 0 && valid_data_len > 0,
            "SharedCacheMap 大小无效"
        );
        ensure!(
            section_size >= 0 && (file_size >= valid_data_len || valid_data_len == i64::MAX),
            "SharedCacheMap 有效数据长度不一致"
        );
        let section_size_u64 = section_size as u64;
        let max_file_offset = section_size_u64.max(file_size as u64);
        let ptr_size = self.vm.pointer_size() as u64;
        let initial_addr = self.field(scm, "_SHARED_CACHE_MAP", "InitialVacbs")?;
        let mut seen_vacbs = HashSet::new();
        let mut pages = BTreeMap::new();

        // InitialVacbs 覆盖最多 4 个 256 KiB 视图（1 MiB）。
        let initial_blocks = max_file_offset.div_ceil(VACB_BLOCK).min(4);
        for index in 0..initial_blocks {
            job.check()?;
            if let Ok(vacb) = self.vm.pointer(add(initial_addr, index * ptr_size)?)
                && vacb != 0
                && self.vm.kernel(vacb)
                && let Err(e) =
                    self.collect_vacb(scm, vacb, max_file_offset, &mut seen_vacbs, &mut pages, job)
            {
                job.check()?;
                if pages.len() >= usize::try_from(MAX_FILE_PAGES)? {
                    return Err(e);
                }
                push_vacb_issue(issues, scm, format!("VACB {vacb:#x}: {e:#}"));
            }
        }

        let vacbs = self.number(scm, "_SHARED_CACHE_MAP", "Vacbs")?;
        if vacbs == 0 || !self.vm.kernel(vacbs) || vacbs == initial_addr {
            return Ok(pages);
        }

        if section_size_u64 <= VACB_SIZE_OF_FIRST_LEVEL {
            // ≤ 32 MiB：单级 VACB 指针数组（最多 128 项）。
            let count = section_size_u64.div_ceil(VACB_BLOCK).min(VACB_ARRAY);
            for index in 0..count {
                job.check()?;
                let Ok(entry) = self.vm.pointer(add(vacbs, index * ptr_size)?) else {
                    continue;
                };
                if entry != 0
                    && self.vm.kernel(entry)
                    && let Err(e) = self.collect_vacb(
                        scm,
                        entry,
                        max_file_offset,
                        &mut seen_vacbs,
                        &mut pages,
                        job,
                    )
                {
                    job.check()?;
                    if pages.len() >= usize::try_from(MAX_FILE_PAGES)? {
                        return Err(e);
                    }
                    push_vacb_issue(issues, scm, format!("VACB {entry:#x}: {e:#}"));
                }
            }
        } else {
            // > 32 MiB：多级稀疏 VACB 索引树（每级 128 项，最多 7 级）。
            let bits = 64 - section_size_u64.saturating_sub(1).leading_zeros();
            let depth = bits
                .saturating_sub(VACB_OFFSET_SHIFT)
                .div_ceil(VACB_LEVEL_SHIFT);
            let limit_depth = usize::try_from(depth)
                .unwrap_or(VACB_MAX_LEVEL)
                .clamp(2, VACB_MAX_LEVEL);
            let mut seen_arrays = HashSet::new();
            let mut array_limit_hit = false;
            self.walk_vacb_index_array(
                scm,
                vacbs,
                1,
                limit_depth,
                max_file_offset,
                &mut seen_arrays,
                &mut array_limit_hit,
                &mut seen_vacbs,
                &mut pages,
                issues,
                job,
            )?;
        }
        Ok(pages)
    }

    /// 给定 DeviceObject 与 SectionObjectPointer，提取三类缓存（DataSection/ImageSection/SharedCacheMap）。
    /// 单类缓存损坏记录诊断而不影响其余两类缓存的提取。
    fn file_caches_from_pointers(
        &self,
        device: u64,
        pointers: u64,
        job: &Job,
    ) -> Result<CacheCollection> {
        ensure!(self.vm.kernel(device), "DeviceObject 无效");
        let device_type = self.number(device, "_DEVICE_OBJECT", "DeviceType")?;
        ensure!(
            device_type == FILE_DEVICE_DISK || device_type == FILE_DEVICE_NETWORK_FILE_SYSTEM,
            "非磁盘文件对象"
        );
        ensure!(self.vm.kernel(pointers), "SectionObjectPointer 无效");
        let mut out = Vec::new();
        let mut issues = Vec::new();
        for (field, cache) in [
            ("DataSectionObject", "DataSection"),
            ("ImageSectionObject", "ImageSection"),
        ] {
            let ca = match self.number(pointers, "_SECTION_OBJECT_POINTERS", field) {
                Ok(ca) if ca != 0 && self.vm.kernel(ca) => ca,
                _ => continue,
            };
            match self.control_area_pages(ca, job) {
                Ok(pages) => out.push((cache, pages)),
                Err(e) => {
                    job.check()?;
                    issues.push(format!("{cache} {ca:#x}: {e:#}"));
                }
            }
        }
        if self
            .vm
            .isf
            .has_field("_SECTION_OBJECT_POINTERS", "SharedCacheMap")
            && self.vm.isf.has_field("_SHARED_CACHE_MAP", "FileSize")
            && self.vm.isf.has_field("_VACB", "BaseAddress")
            && let Ok(scm) = self.number(pointers, "_SECTION_OBJECT_POINTERS", "SharedCacheMap")
            && scm != 0
            && self.vm.kernel(scm)
        {
            match self.shared_cache_map_pages(scm, &mut issues, job) {
                Ok(pages) => out.push(("SharedCacheMap", pages)),
                Err(e) => {
                    job.check()?;
                    issues.push(format!("SharedCacheMap {scm:#x}: {e:#}"));
                }
            }
        }
        Ok((out, issues))
    }

    /// 虚拟地址 `_FILE_OBJECT` 的文件名与三类缓存。
    fn virtual_file_caches(
        &self,
        file_object: u64,
        analysis: &Options,
        job: &Job,
    ) -> Result<Option<(Vec<CachedFile>, Vec<String>)>> {
        let name = self
            .vm
            .unicode(self.field(file_object, "_FILE_OBJECT", "FileName")?)
            .unwrap_or_default();
        if !matches_name_filter(&name, analysis) {
            return Ok(None);
        }
        let device = self.number(file_object, "_FILE_OBJECT", "DeviceObject")?;
        let pointers = self.number(file_object, "_FILE_OBJECT", "SectionObjectPointer")?;
        let (caches, issues) = self.file_caches_from_pointers(device, pointers, job)?;
        let files = caches
            .into_iter()
            .filter(|(_, pages)| !pages.is_empty())
            .map(|(cache, pages)| CachedFile {
                cache,
                name: name.clone(),
                pages,
            })
            .collect();
        Ok(Some((files, issues)))
    }

    /// 物理地址 `_FILE_OBJECT`（如 filescan 发现的孤立对象）的文件名与三类缓存。
    fn physical_file_caches(
        &self,
        phys: u64,
        analysis: &Options,
        job: &Job,
    ) -> Result<Option<(Vec<CachedFile>, Vec<String>)>> {
        let name = (|| -> Result<String> {
            let fn_off = self.vm.isf.offset("_FILE_OBJECT", "FileName")?;
            let us = add(phys, fn_off)?;
            let len = self.physical_field(us, "_UNICODE_STRING", "Length")?;
            let max = self.physical_field(us, "_UNICODE_STRING", "MaximumLength")?;
            ensure!(len % 2 == 0 && len <= max && len <= 65534, "无效文件名长度");
            if len == 0 {
                return Ok(String::new());
            }
            let buf = self.physical_field(us, "_UNICODE_STRING", "Buffer")?;
            ensure!(self.vm.kernel(buf), "物理 FILE_OBJECT 文件名缓冲无效");
            let mut bytes = vec![0u8; usize::try_from(len)?];
            self.vm.read(buf, &mut bytes)?;
            Ok(crate::bytes::utf16_lossy(&bytes))
        })()
        .unwrap_or_default();
        if !matches_name_filter(&name, analysis) {
            return Ok(None);
        }
        let device = self.physical_field(phys, "_FILE_OBJECT", "DeviceObject")?;
        let pointers = self.physical_field(phys, "_FILE_OBJECT", "SectionObjectPointer")?;
        let (caches, issues) = self.file_caches_from_pointers(device, pointers, job)?;
        let files = caches
            .into_iter()
            .filter(|(_, pages)| !pages.is_empty())
            .map(|(cache, pages)| CachedFile {
                cache,
                name: name.clone(),
                pages,
            })
            .collect();
        Ok(Some((files, issues)))
    }

    /// 该进程涉及的 FILE_OBJECT：句柄表 + 文件映射 VAD，去重。
    fn file_objects(&self, process: &Process, r: &mut Results, job: &Job) -> Result<Vec<u64>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let handles = (|| -> Result<Vec<u64>> {
            let table = self.number(process.address, "_EPROCESS", "ObjectTable")?;
            if table == 0 {
                return Ok(Vec::new());
            }
            self.handle_files(table, job)
        })();
        match handles {
            Ok(files) => out.extend(files),
            Err(e) => Self::issue(r, format!("PID {} handles", process.pid), e),
        }
        let vads = (|| -> Result<Vec<u64>> {
            let layout = self.vad_layout();
            let mut files = Vec::new();
            for vad in self.vads(process, job)? {
                job.check()?;
                let read = (|| -> Result<()> {
                    let (_, file_object) = self.vad_control_and_file(vad.address, &layout)?;
                    if file_object != 0 && self.vm.kernel(file_object) {
                        files.push(file_object);
                    }
                    Ok(())
                })();
                if let Err(e) = read {
                    Self::issue(r, format!("PID {} VAD {:#x}", process.pid, vad.address), e);
                }
            }
            Ok(files)
        })();
        match vads {
            Ok(files) => out.extend(files),
            Err(e) => Self::issue(r, format!("PID {} VAD", process.pid), e),
        }
        out.retain(|address| seen.insert(*address));
        ensure!(out.len() <= MAX_OBJECTS, "文件对象数量超限");
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_cached_files(
        &self,
        caches: Vec<CachedFile>,
        issues: Vec<String>,
        pid: u32,
        file_object: u64,
        options: &DumpOptions,
        total: &mut u64,
        r: &mut Results,
        job: &Job,
    ) -> Result<()> {
        for issue in issues {
            Self::issue(r, format!("文件 {file_object:#x}"), issue);
        }
        for cached in caches {
            job.check()?;
            match self.write_cached_file(&cached, pid, file_object, options, total, job) {
                Ok(row) => r.rows.push(row),
                Err(e) => {
                    job.check()?;
                    Self::issue(r, format!("文件 {file_object:#x}"), e);
                }
            }
        }
        Ok(())
    }

    /// windows.dumpfiles 总入口：支持单 PID、跨进程 `--name` 过滤、以及显式虚拟/物理 FILE_OBJECT 地址。
    pub(super) fn run_dumpfiles_dispatch(
        &self,
        options: &DumpOptions,
        analysis: &Options,
        job: &Job,
    ) -> Result<Results> {
        let mut virt_targets = Vec::new();
        if let Some(start) = options.start {
            virt_targets.push(start);
        }
        virt_targets.extend(analysis.vma_addresses.iter().copied());
        let mut seen_virt = HashSet::new();
        virt_targets.retain(|addr| seen_virt.insert(*addr));

        let mut phys_targets = analysis.phys_addresses.clone();
        let mut seen_phys = HashSet::new();
        phys_targets.retain(|addr| seen_phys.insert(*addr));

        let has_explicit_targets = !virt_targets.is_empty() || !phys_targets.is_empty();
        if has_explicit_targets {
            ensure!(
                options.pid == 0,
                "windows.dumpfiles 不能同时指定 --pid 和 --address / --physaddr / --start"
            );
            crate::dump::directory(&options.directory)?;
            let mut r = self.result(Plugin::WinDumpfiles);
            let mut total = 0u64;
            for file_object in virt_targets {
                job.check()?;
                match self.virtual_file_caches(file_object, analysis, job) {
                    Ok(Some((caches, issues))) => self.emit_cached_files(
                        caches,
                        issues,
                        0,
                        file_object,
                        options,
                        &mut total,
                        &mut r,
                        job,
                    )?,
                    Ok(None) => {}
                    Err(e) => {
                        job.check()?;
                        Self::issue(&mut r, hex(file_object), e);
                    }
                }
            }
            for phys in phys_targets {
                job.check()?;
                match self.physical_file_caches(phys, analysis, job) {
                    Ok(Some((caches, issues))) => self.emit_cached_files(
                        caches, issues, 0, phys, options, &mut total, &mut r, job,
                    )?,
                    Ok(None) => {}
                    Err(e) => {
                        job.check()?;
                        Self::issue(&mut r, format!("phys {phys:#x}"), e);
                    }
                }
            }
            return Ok(r);
        }

        let has_name_filter = analysis
            .name_filter
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        ensure!(
            options.pid > 0 || has_name_filter,
            "windows.dumpfiles 需要指定 --pid、--address/--start、--physaddr 或 --name"
        );
        let (processes, diagnostics) = self.processes_partial(job)?;
        let mut r = self.result(Plugin::WinDumpfiles);
        r.complete = diagnostics.is_empty();
        r.diagnostics = diagnostics;
        let selected: Vec<Process> = if options.pid > 0 {
            let process = processes
                .into_iter()
                .find(|proc| proc.pid == u64::from(options.pid))
                .context("目标 PID 不存在")?;
            vec![process]
        } else {
            processes
        };
        crate::dump::directory(&options.directory)?;
        let mut total = 0u64;
        let mut dumped_objects = HashSet::new();
        for process in selected {
            job.check()?;
            let pid = u32::try_from(process.pid)?;
            let file_objects = match self.file_objects(&process, &mut r, job) {
                Ok(files) => files,
                Err(e) => {
                    job.check()?;
                    Self::issue(&mut r, format!("PID {}", process.pid), e);
                    continue;
                }
            };
            for file_object in file_objects {
                job.check()?;
                if !dumped_objects.insert(file_object) {
                    continue;
                }
                match self.virtual_file_caches(file_object, analysis, job) {
                    Ok(Some((caches, issues))) => self.emit_cached_files(
                        caches,
                        issues,
                        pid,
                        file_object,
                        options,
                        &mut total,
                        &mut r,
                        job,
                    )?,
                    Ok(None) => {}
                    Err(e) => {
                        job.check()?;
                        Self::issue(&mut r, hex(file_object), e);
                    }
                }
            }
        }
        Ok(r)
    }

    /// 按文件偏移写出驻留页；空洞保持稀疏（写零保留对齐）并计入哈希。
    fn write_cached_file(
        &self,
        cached: &CachedFile,
        pid: u32,
        file_object: u64,
        options: &DumpOptions,
        total: &mut u64,
        job: &Job,
    ) -> Result<Vec<String>> {
        let mut position = 0u64;
        let mut data = 0u64;
        let mut pages = 0u64;
        let extension = match cached.cache {
            "ImageSection" => "img",
            "SharedCacheMap" => "vacb",
            _ => "dat",
        };
        let base = sanitized_component(
            cached
                .name
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&cached.name),
        );
        let mut tmp = tempfile::NamedTempFile::new_in(&options.directory)?;
        let mut hash = Sha256::new();
        let zeros = [0; 4096];
        for (offset, source) in &cached.pages {
            job.check()?;
            let gap = offset.checked_sub(position).context("文件偏移倒置")?;
            Self::account(total, gap)?;
            let mut remaining = gap;
            while remaining > 0 {
                let n = usize::try_from(remaining)?.min(zeros.len());
                tmp.write_all(zeros.at(..n)?)?;
                hash.update(zeros.at(..n)?);
                remaining -= n as u64;
            }
            position += gap;
            let mut page = vec![0; 4096];
            match *source {
                PageSource::Physical(physical) => self.vm.image.read(physical, &mut page)?,
                PageSource::Virtual(va) => self.vm.read(va, &mut page)?,
            }
            tmp.write_all(&page)?;
            hash.update(&page);
            position += 4096;
            data += 4096;
            pages += 1;
            Self::account(total, 4096)?;
        }
        job.check()?;
        tmp.as_file().sync_all()?;
        let digest = format!("{:x}", hash.finalize());
        let file = Self::persist_dump(
            tmp,
            &options.directory,
            &format!(
                "windows-file-pid{pid}-{:#x}-{}-{base}-{extension}.{extension}",
                file_object,
                &digest[..16],
            ),
        )?;
        Ok(vec![
            pid.to_string(),
            cached.cache.into(),
            hex(file_object),
            cached.name.clone(),
            data.to_string(),
            pages.to_string(),
            digest,
            file,
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{K, fixture, image, put};
    use super::*;

    /// 构造 VAD → Subsection → ControlArea → FILE_OBJECT 链与两页驻留数据，
    /// 验证 dat 提取、空洞补零、哈希与清单一致。
    #[test]
    fn dumpfiles_extracts_resident_pages_with_sparse_holes() {
        let (mut b, mut isf) = fixture();
        let bit = |pos, len| serde_json::json!({"offset":0,"type":{"kind":"bitfield","bit_position":pos,"bit_length":len,"type":{"kind":"base","name":"u32"}}});
        let ptr = |offset| serde_json::json!({"offset":offset,"type":{"kind":"pointer"}});
        let number =
            |offset| serde_json::json!({"offset":offset,"type":{"kind":"base","name":"u64"}});
        isf.data["user_types"]["_MMVAD_SHORT"] = serde_json::json!({
            "size": 56,
            "fields": {
                "VadNode": {"offset": 0, "type": {"kind": "struct", "name": "_RTL_BALANCED_NODE"}},
                "StartingVpn": number(24),
                "EndingVpn": number(32),
                "u": {"offset": 40, "type": {"kind": "struct", "name": "_MMVAD_FLAGS"}}
            }
        });
        isf.data["user_types"]["_MMVAD"] = serde_json::json!({
            "size": 64,
            "fields": {"Subsection": ptr(56)}
        });
        isf.data["user_types"]["_RTL_BALANCED_NODE"] = serde_json::json!({
            "size": 24,
            "fields": {
                "LeftChild": ptr(0), "RightChild": ptr(8), "ParentValue": ptr(16)
            }
        });
        isf.data["user_types"]["_MMVAD_FLAGS"] = serde_json::json!({
            "size": 16,
            "fields": {"Protection": number(0), "PrivateMemory": number(8)}
        });
        isf.data["user_types"]["_EPROCESS"]["fields"]["VadRoot"] =
            serde_json::json!({"offset": 120, "type": {"kind": "pointer"}});
        isf.data["user_types"]["_SUBSECTION"] = serde_json::json!({
            "size": 32,
            "fields": {
                "ControlArea": ptr(0), "SubsectionBase": ptr(8),
                "PtesInSubsection": {"offset": 16, "type": {"kind": "base", "name": "u16"}},
                "StartingSector": {"offset": 20, "type": {"kind": "base", "name": "u32"}},
                "NextSubsection": ptr(24)
            }
        });
        isf.data["user_types"]["_MMSECTION_FLAGS"] =
            serde_json::json!({"size": 4, "fields": {"Image": bit(5, 1)}});
        isf.data["user_types"]["_CONTROL_AREA_U"] = serde_json::json!({
            "size": 4,
            "fields": {
                "Flags": {"offset": 0, "type": {"kind": "struct", "name": "_MMSECTION_FLAGS"}}
            }
        });
        isf.data["user_types"]["_CONTROL_AREA"] = serde_json::json!({
            "size": 24,
            "fields": {
                "Segment": ptr(0), "FilePointer": ptr(8),
                "u": {"offset": 16, "type": {"kind": "union", "name": "_CONTROL_AREA_U"}}
            }
        });
        isf.data["user_types"]["_SEGMENT"] = serde_json::json!({
            "size": 24,
            "fields": {"ControlArea": ptr(0), "SizeOfSegment": number(8), "TotalNumberOfPtes": number(16)}
        });
        isf.data["user_types"]["_FILE_OBJECT"] = serde_json::json!({
            "size": 32,
            "fields": {
                "DeviceObject": ptr(0),
                "SectionObjectPointer": ptr(8),
                "FileName": {"offset": 16, "type": {"kind": "struct", "name": "_UNICODE_STRING"}}
            }
        });
        isf.data["user_types"]["_DEVICE_OBJECT"] = serde_json::json!({
            "size": 8,
            "fields": {"DeviceType": {"offset": 0, "type": {"kind": "base", "name": "u32"}}}
        });
        isf.data["user_types"]["_SECTION_OBJECT_POINTERS"] = serde_json::json!({
            "size": 16,
            "fields": {"DataSectionObject": ptr(0), "ImageSectionObject": ptr(8)}
        });
        isf.data["user_types"]["_MMPTE"] = serde_json::json!({
            "size": 8,
            "fields": {
                "u": {"offset": 0, "type": {"kind": "struct", "name": "_MMPTE_UNION"}}
            }
        });
        isf.data["user_types"]["_MMPTE_UNION"] = serde_json::json!({
            "size": 8,
            "fields": {
                "Hard": {"offset": 0, "type": {"kind": "struct", "name": "_MMPTE_HARDWARE"}},
                "Trans": {"offset": 0, "type": {"kind": "struct", "name": "_MMPTE_TRANSITION"}},
                "Soft": {"offset": 0, "type": {"kind": "struct", "name": "_MMPTE_SOFTWARE"}}
            }
        });
        isf.data["user_types"]["_MMPTE_HARDWARE"] = serde_json::json!({"size": 8, "fields": {"Valid": bit(0, 1), "PageFrameNumber": bit(12, 36)}});
        isf.data["user_types"]["_MMPTE_TRANSITION"] = serde_json::json!({"size": 8, "fields": {"Transition": bit(11, 1), "PageFrameNumber": bit(12, 36)}});
        isf.data["user_types"]["_MMPTE_SOFTWARE"] =
            serde_json::json!({"size": 8, "fields": {"Prototype": bit(10, 1)}});
        isf.data["base_types"]["u32"] = serde_json::json!({"size": 4});
        isf.invalidate_layouts();

        // 用户 VA 0x9000（VAD 页）不需要映射：dumpfiles 只读内核侧结构。
        let node = 0x26000;
        put(&mut b, node + 16, K + 0x1e000);
        put(&mut b, node + 24, 9);
        put(&mut b, node + 32, 9);
        put(&mut b, node + 40, 4);
        put(&mut b, node + 48, 1); // private：跳过 VAD 文件名解析
        put(&mut b, node + 56, K + 0x1e118); // Subsection
        put(&mut b, 0xa000 + 120, K + 0x1e000); // child EPROCESS VadRoot

        let ca = 0x26100;
        put(&mut b, ca, K + 0x1e140); // Segment
        put(&mut b, ca + 8, K + 0x1e300); // FilePointer
        put(&mut b, ca + 16, 0); // DataSection（Image=0 → 0x1000 扇区）
        let subsection = ca + 24;
        put(&mut b, subsection, K + 0x1e100);
        put(&mut b, subsection + 8, K + 0x1e200); // PTE 数组
        b[subsection + 16..subsection + 18].copy_from_slice(&2u16.to_le_bytes());
        b[subsection + 20..subsection + 24].copy_from_slice(&2u32.to_le_bytes()); // 文件偏移 0x2000 起
        put(&mut b, subsection + 24, 0);
        let segment = 0x26140;
        put(&mut b, segment, K + 0x1e100);
        put(&mut b, segment + 8, 2 * 4096);
        put(&mut b, segment + 16, 2);
        // PTE[0] valid → 物理 0x11000；PTE[1] transition → 物理 0x12000。
        put(&mut b, 0x26200, 1 | (0x11 << 12));
        put(&mut b, 0x26208, 0x800 | (0x12 << 12));
        b[0x11000..0x12000].fill(0xAA);
        b[0x12000..0x13000].fill(0xBB);

        let file_object = 0x26300;
        put(&mut b, file_object, K + 0x1e400);
        put(&mut b, file_object + 8, K + 0x1e500);
        b[file_object + 16..file_object + 18].copy_from_slice(&18u16.to_le_bytes());
        b[file_object + 18..file_object + 20].copy_from_slice(&20u16.to_le_bytes());
        put(&mut b, file_object + 24, K + 0x1e600);
        b[0x26400..0x26404].copy_from_slice(&7u32.to_le_bytes()); // FILE_DEVICE_DISK
        put(&mut b, 0x26500, K + 0x1e100); // DataSectionObject
        let name: Vec<u8> = "notes.txt"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        b[0x26600..0x26600 + name.len()].copy_from_slice(&name);

        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let dir = tempfile::tempdir().unwrap();
        let options = DumpOptions {
            pid: 8,
            directory: dir.path().into(),
            start: None,
            end: None,
            ..Default::default()
        };
        let r = engine
            .run_dump(
                Plugin::WinDumpfiles,
                &options,
                &Options::default(),
                &Job::default(),
            )
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        let row = &r.rows[0];
        assert_eq!(
            &row[..4],
            &["8", "DataSection", &hex(K + 0x1e300), "notes.txt"]
        );
        assert_eq!(row[4], "8192");
        assert_eq!(row[5], "2");
        let mut expected = vec![0u8; 0x2000];
        expected.extend_from_slice(&b[0x11000..0x13000]);
        assert_eq!(row[6], format!("{:x}", Sha256::digest(&expected)));
        assert_eq!(std::fs::read(&row[7]).unwrap(), expected);
        let name = std::path::Path::new(&row[7])
            .file_name()
            .unwrap()
            .to_string_lossy();
        assert!(
            name.starts_with("windows-file-pid8-0xffff80000001e300-")
                && name.ends_with("-notes.txt-dat.dat"),
            "{name}"
        );
    }

    /// Segment 校验失败（回指不一致）时该文件跳过并诊断，不影响整体。
    #[test]
    fn dumpfiles_rejects_inconsistent_segment_backreference() {
        let (mut b, mut isf) = fixture();
        let bit = |pos, len| serde_json::json!({"offset":0,"type":{"kind":"bitfield","bit_position":pos,"bit_length":len,"type":{"kind":"base","name":"u32"}}});
        let ptr = |offset| serde_json::json!({"offset":offset,"type":{"kind":"pointer"}});
        isf.data["user_types"]["_MMPTE"] = serde_json::json!({
            "size": 8,
            "fields": {"u": {"offset": 0, "type": {"kind": "struct", "name": "_MMPTE_UNION"}}}
        });
        isf.data["user_types"]["_MMPTE_UNION"] = serde_json::json!({
            "size": 8,
            "fields": {
                "Hard": {"offset": 0, "type": {"kind": "struct", "name": "_MMPTE_HARDWARE"}},
                "Trans": {"offset": 0, "type": {"kind": "struct", "name": "_MMPTE_TRANSITION"}},
                "Soft": {"offset": 0, "type": {"kind": "struct", "name": "_MMPTE_SOFTWARE"}}
            }
        });
        isf.data["user_types"]["_MMPTE_HARDWARE"] = serde_json::json!({"size": 8, "fields": {"Valid": bit(0, 1), "PageFrameNumber": bit(12, 36)}});
        isf.data["user_types"]["_MMPTE_TRANSITION"] = serde_json::json!({"size": 8, "fields": {"Transition": bit(11, 1), "PageFrameNumber": bit(12, 36)}});
        isf.data["user_types"]["_MMPTE_SOFTWARE"] =
            serde_json::json!({"size": 8, "fields": {"Prototype": bit(10, 1)}});
        isf.data["user_types"]["_SEGMENT"] = serde_json::json!({
            "size": 24,
            "fields": {"ControlArea": ptr(0), "SizeOfSegment": {"offset": 8, "type": {"kind": "base", "name": "u64"}}, "TotalNumberOfPtes": {"offset": 16, "type": {"kind": "base", "name": "u64"}}}
        });
        isf.data["user_types"]["_CONTROL_AREA"] = serde_json::json!({
            "size": 24,
            "fields": {"Segment": ptr(0)}
        });
        isf.invalidate_layouts();
        // Segment.ControlArea 指向别处：校验失败。
        put(&mut b, 0x26100, K + 0x1e140);
        put(&mut b, 0x26140, K + 0x1ffff);
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let r = engine
            .control_area_pages(K + 0x1e100, &Job::default())
            .unwrap_err();
        assert!(r.to_string().contains("回指不一致"));
    }

    /// SharedCacheMap VACB（InitialVacbs 与多级稀疏 Vacbs）导出 `.vacb`、
    /// 物理 FILE_OBJECT 地址导出以及 `--name`/`--ignore-case` 过滤。
    #[test]
    fn dumpfiles_extracts_shared_cache_map_vacb_physical_and_filtered() {
        let (mut b, mut isf) = fixture();
        let ptr = |offset| serde_json::json!({"offset":offset,"type":{"kind":"pointer"}});
        let u64f =
            |offset| serde_json::json!({"offset":offset,"type":{"kind":"base","name":"u64"}});
        isf.data["user_types"]["_LARGE_INTEGER"] = serde_json::json!({
            "size": 8,
            "fields": {"QuadPart": u64f(0)}
        });
        isf.data["user_types"]["_VACB_OVERLAY"] = serde_json::json!({
            "size": 8,
            "fields": {"FileOffset": {"offset": 0, "type": {"kind": "struct", "name": "_LARGE_INTEGER"}}}
        });
        isf.data["user_types"]["_VACB"] = serde_json::json!({
            "size": 24,
            "fields": {
                "BaseAddress": ptr(0),
                "SharedCacheMap": ptr(8),
                "Overlay": {"offset": 16, "type": {"kind": "struct", "name": "_VACB_OVERLAY"}}
            }
        });
        isf.data["user_types"]["_SHARED_CACHE_MAP"] = serde_json::json!({
            "size": 64,
            "fields": {
                "FileSize": {"offset": 0, "type": {"kind": "struct", "name": "_LARGE_INTEGER"}},
                "SectionSize": {"offset": 8, "type": {"kind": "struct", "name": "_LARGE_INTEGER"}},
                "ValidDataLength": {"offset": 16, "type": {"kind": "struct", "name": "_LARGE_INTEGER"}},
                "Vacbs": ptr(24),
                "InitialVacbs": {"offset": 32, "type": {"kind": "array", "count": 4, "subtype": {"kind": "pointer"}}}
            }
        });
        isf.data["user_types"]["_FILE_OBJECT"] = serde_json::json!({
            "size": 32,
            "fields": {
                "DeviceObject": ptr(0),
                "SectionObjectPointer": ptr(8),
                "FileName": {"offset": 16, "type": {"kind": "struct", "name": "_UNICODE_STRING"}}
            }
        });
        isf.data["user_types"]["_DEVICE_OBJECT"] = serde_json::json!({
            "size": 8,
            "fields": {"DeviceType": {"offset": 0, "type": {"kind": "base", "name": "u32"}}}
        });
        isf.data["user_types"]["_SECTION_OBJECT_POINTERS"] = serde_json::json!({
            "size": 24,
            "fields": {
                "DataSectionObject": ptr(0),
                "SharedCacheMap": ptr(8),
                "ImageSectionObject": ptr(16)
            }
        });
        isf.data["base_types"]["u32"] = serde_json::json!({"size": 4});
        isf.invalidate_layouts();

        // 在 fixture 内核页表（PT @ 0x4000）将 K+0x40000 映射到物理 0x15000 作为 VACB 缓存页。
        // fixture 中 PT[i] 映射 K + i*0x1000；0x40000 对应 index 0x40 = 64。
        put(&mut b, 0x4000 + 64 * 8, 0x15003);
        b[0x15000..0x16000].fill(0x5C);

        // 构造位于物理 0x26300（同时映射为 K+0x1e300）的 FILE_OBJECT。
        let file_object_phys = 0x26300usize;
        let file_object_va = K + 0x1e300;
        let device_va = K + 0x1e400;
        let sop_va = K + 0x1e500;
        let name_va = K + 0x1e600;
        let scm_va = K + 0x1e700;
        let vacb_va = K + 0x1e800;

        put(&mut b, file_object_phys, device_va);
        put(&mut b, file_object_phys + 8, sop_va);
        let name_utf16: Vec<u8> = r"\Users\Alice\Secret.DOCX"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        b[file_object_phys + 16..file_object_phys + 18]
            .copy_from_slice(&(name_utf16.len() as u16).to_le_bytes());
        b[file_object_phys + 18..file_object_phys + 20]
            .copy_from_slice(&((name_utf16.len() + 2) as u16).to_le_bytes());
        put(&mut b, file_object_phys + 24, name_va);
        b[0x26600..0x26600 + name_utf16.len()].copy_from_slice(&name_utf16);
        b[0x26400..0x26404].copy_from_slice(&7u32.to_le_bytes()); // FILE_DEVICE_DISK
        put(&mut b, 0x26500 + 8, scm_va); // SharedCacheMap

        // SCM: FileSize = 4096, SectionSize = 0x40000, ValidDataLength = 4096, InitialVacbs[0] = vacb_va。
        put(&mut b, 0x26700, 4096);
        put(&mut b, 0x26708, VACB_BLOCK);
        put(&mut b, 0x26710, 4096);
        put(&mut b, 0x26718, scm_va + 32); // Vacbs == &InitialVacbs[0]
        put(&mut b, 0x26720, vacb_va);

        // VACB: BaseAddress = K + 0x40000, SharedCacheMap = scm_va, FileOffset = 0x0000_0003（低 16 位为引用计数）。
        put(&mut b, 0x26800, K + 0x40000);
        put(&mut b, 0x26808, scm_va);
        put(&mut b, 0x26810, 0x0003);

        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };

        // 1. 按物理地址 + 忽略大小写过滤提取 .vacb。
        let dir = tempfile::tempdir().unwrap();
        let r = engine
            .run_dump(
                Plugin::WinDumpfiles,
                &DumpOptions {
                    pid: 0,
                    directory: dir.path().into(),
                    start: None,
                    end: None,
                    pe_layout: crate::dump::PeLayout::Raw,
                },
                &Options {
                    phys_addresses: vec![file_object_phys as u64],
                    name_filter: Some("secret.docx".into()),
                    ignore_case: true,
                    ..Options::default()
                },
                &Job::default(),
            )
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        let row = &r.rows[0];
        assert_eq!(row[0], "0");
        assert_eq!(row[1], "SharedCacheMap");
        assert_eq!(row[2], hex(file_object_phys as u64));
        assert_eq!(row[3], r"\Users\Alice\Secret.DOCX");
        assert_eq!(row[4], "4096");
        assert_eq!(row[5], "1");
        assert_eq!(
            row[6],
            format!("{:x}", Sha256::digest(&b[0x15000..0x16000]))
        );
        assert_eq!(std::fs::read(&row[7]).unwrap(), &b[0x15000..0x16000]);
        assert!(row[7].ends_with("-vacb.vacb"), "{}", row[7]);

        // 2. 大小写敏感过滤未命中时返回 0 行且无误报。
        let dir2 = tempfile::tempdir().unwrap();
        let r2 = engine
            .run_dump(
                Plugin::WinDumpfiles,
                &DumpOptions {
                    pid: 0,
                    directory: dir2.path().into(),
                    start: Some(file_object_va),
                    end: None,
                    pe_layout: crate::dump::PeLayout::Raw,
                },
                &Options {
                    name_filter: Some("secret.docx".into()),
                    ignore_case: false,
                    ..Options::default()
                },
                &Job::default(),
            )
            .unwrap();
        assert!(r2.complete);
        assert!(r2.rows.is_empty());

        // 3. 测试 > 32 MiB 多级稀疏 VACB 索引树（level 1 -> level 2 -> VACB + 防环自指）。
        let mut b2 = b.clone();
        // SectionSize = 64 MiB，Vacbs 指向二级树根 @ K+0x1f000（物理 0x27000）。
        put(&mut b2, 0x26700, 64 * 1024 * 1024);
        put(&mut b2, 0x26708, 64 * 1024 * 1024);
        put(&mut b2, 0x26710, 64 * 1024 * 1024);
        put(&mut b2, 0x26718, K + 0x1f000); // Vacbs -> L1 array
        put(&mut b2, 0x26720, 0); // 清空 InitialVacbs[0]，确保必须通过多级树找到 VACB
        // L1[0] = 自指环（验证防环），L1[1] = L2 array @ K+0x1f400（物理 0x27400）。
        put(&mut b2, 0x27000, K + 0x1f000);
        put(&mut b2, 0x27008, K + 0x1f400);
        // L2[0] = vacb_va。
        put(&mut b2, 0x27400, vacb_va);
        let image2 = image(&b2);
        let engine2 = Windows {
            vm: Memory::new(&image2, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let mut scm_issues = Vec::new();
        let pages = engine2
            .shared_cache_map_pages(scm_va, &mut scm_issues, &Job::default())
            .unwrap();
        assert!(scm_issues.is_empty(), "{scm_issues:?}");
        assert_eq!(pages.len(), 1);
        assert!(pages.contains_key(&0));

        // 4. 验证 EOF 截断、VACB 读错诊断与 MAX_VACB_ARRAYS 上限诊断。
        let mut b3 = b.clone();
        // 映射第二页 K+0x41000 -> PA 0x16000，但 SectionSize=4096, FileSize=4096，不得写出超 EOF 的第 2 页。
        put(&mut b3, 0x4000 + 65 * 8, 0x16003);
        b3[0x16000..0x17000].fill(0xAA);
        put(&mut b3, 0x26700, 4096); // FileSize
        put(&mut b3, 0x26708, 4096); // SectionSize
        put(&mut b3, 0x26710, 4096); // ValidDataLength
        let img3 = image(&b3);
        let engine3 = Windows {
            vm: Memory::new(&img3, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let mut issues3 = Vec::new();
        let clamped = engine3
            .shared_cache_map_pages(scm_va, &mut issues3, &Job::default())
            .unwrap();
        assert!(issues3.is_empty(), "{issues3:?}");
        assert_eq!(clamped.len(), 1);
        assert!(clamped.contains_key(&0));
        assert!(!clamped.contains_key(&4096));

        // InitialVacbs[1] 指向不可读内核地址，必须记录诊断而不是静默吞错。
        put(&mut b3, 0x26708, VACB_BLOCK * 2); // SectionSize 覆盖 2 个 InitialVacbs 槽
        put(&mut b3, 0x26728, K + 0x9000_0000); // InitialVacbs[1] 不可读
        let img4 = image(&b3);
        let engine4 = Windows {
            vm: Memory::new(&img4, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let mut issues4 = Vec::new();
        let _ = engine4
            .shared_cache_map_pages(scm_va, &mut issues4, &Job::default())
            .unwrap();
        assert!(
            issues4.iter().any(|m| m.contains("VACB")),
            "issues4={issues4:?}"
        );

        // 达到 MAX_VACB_ARRAYS 上限时记录诊断并安全返回。
        let mut seen_arrays: HashSet<u64> = (0..MAX_VACB_ARRAYS as u64)
            .map(|i| K + 0x10_0000 + i * 8)
            .collect();
        let mut limit_hit = false;
        let mut seen_vacbs = HashSet::new();
        let mut pages_lim = BTreeMap::new();
        let mut issues_lim = Vec::new();
        engine4
            .walk_vacb_index_array(
                scm_va,
                K + 0x1f000,
                1,
                2,
                VACB_BLOCK * 2,
                &mut seen_arrays,
                &mut limit_hit,
                &mut seen_vacbs,
                &mut pages_lim,
                &mut issues_lim,
                &Job::default(),
            )
            .unwrap();
        assert!(limit_hit);
        assert!(
            issues_lim
                .iter()
                .any(|m| m.contains(&MAX_VACB_ARRAYS.to_string())),
            "issues_lim={issues_lim:?}"
        );
    }
}
