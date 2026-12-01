//! Bounded, cancellable YARA-X rule engine for physical and virtual memory scans.
//!
//! Supports full YARA rules (`.yar`/`.yara` files, directories of rule files, and
//! inline rule source via pure-Rust `yara-x`) as well as legacy literal byte
//! patterns (`text:`, `wide:`, `hex:`).
use crate::{
    Job,
    bytes::Checked as _,
    image::Image,
    pattern::{HIT_LIMIT, Pattern},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const PAGE_SIZE: usize = 4096;
const PAGE: u64 = PAGE_SIZE as u64;
const CHUNK: usize = 16 * 1024 * 1024;
const OVERLAP: usize = 4096;
const CONTEXT: usize = 32;
const MAX_RULE_FILES: usize = 1024;
const MAX_RULE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TOTAL_RULE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RULE_DIR_DEPTH: usize = 16;
const CHUNK_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_MATCHES_PER_PATTERN: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YaraHit {
    pub address: u64,
    pub rule: String,
    pub component: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    HitLimit,
    ByteLimit,
    Timeout,
}
impl StopReason {
    pub fn diagnostic(self) -> String {
        match self {
            Self::HitLimit => format!("命中数达到 {HIT_LIMIT} 上限"),
            Self::ByteLimit => "扫描读取达到上限".into(),
            Self::Timeout => format!(
                "YARA 规则单块扫描超过 {} 秒超时上限",
                CHUNK_TIMEOUT.as_secs()
            ),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RegionScan {
    pub hits: Vec<YaraHit>,
    pub unreadable: u64,
    pub stop_reason: Option<StopReason>,
}

#[derive(Debug, Default, Serialize)]
pub struct PhysicalCoverage {
    pub scope: &'static str,
    pub captured_segments: usize,
    pub captured_bytes: u64,
    pub scanned_bytes: u64,
    pub gap_count: usize,
    pub gap_bytes: u64,
    pub read_failures: u64,
    pub first_read_failure: Option<String>,
    pub stop_reason: Option<String>,
    pub hits: usize,
}
impl PhysicalCoverage {
    pub fn complete(&self) -> bool {
        self.read_failures == 0
            && self.stop_reason.is_none()
            && self.scanned_bytes == self.captured_bytes
    }
}

#[derive(Debug)]
pub struct PhysicalScan {
    pub hits: Vec<YaraHit>,
    pub coverage: PhysicalCoverage,
}

#[derive(Clone)]
pub struct CompiledRules {
    rules: Arc<yara_x::Rules>,
    source: String,
    digest: String,
    file_count: usize,
    library: Option<LibraryInput>,
}
impl std::fmt::Debug for CompiledRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRules")
            .field("source", &self.source)
            .field("digest", &self.digest)
            .field("file_count", &self.file_count)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub enum YaraSpec {
    Pattern(Box<Pattern>),
    Rules(CompiledRules),
}

impl YaraSpec {
    pub fn from_pattern(text: &str) -> Result<Self> {
        Ok(Self::Pattern(Box::new(Pattern::parse(text)?)))
    }

    pub fn from_rules_source(source: &str) -> Result<Self> {
        ensure!(!source.trim().is_empty(), "YARA 规则源码不能为空");
        ensure!(
            source.len() as u64 <= MAX_RULE_FILE_BYTES,
            "内联 YARA 规则超过 {} MiB 上限",
            MAX_RULE_FILE_BYTES >> 20
        );
        let mut compiler = yara_x::Compiler::new();
        compiler.relaxed_re_syntax(true);
        compiler.enable_includes(false);
        compiler
            .add_source(yara_x::SourceCode::from(source).with_origin("<inline>"))
            .map_err(|e| anyhow::anyhow!("YARA 规则编译失败: {e}"))?;
        let rules = compiler.build();
        let digest = rules_digest(&rules)?;
        Ok(Self::Rules(CompiledRules {
            rules: Arc::new(rules),
            source: "inline".into(),
            digest,
            file_count: 1,
            library: None,
        }))
    }

    pub fn from_rules_path(path: &Path) -> Result<Self> {
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("无法读取 YARA 规则路径 {}", path.display()))?;
        let mut files = Vec::new();
        let include_dir = if metadata.is_dir() {
            collect_rule_files(path, 0, &mut files)?;
            files.sort();
            ensure!(
                !files.is_empty(),
                "YARA 规则目录 {} 中未找到 .yar / .yara 文件",
                path.display()
            );
            Some(path.to_path_buf())
        } else {
            ensure!(
                metadata.is_file(),
                "YARA 规则路径 {} 不是普通文件或目录",
                path.display()
            );
            files.push(path.to_path_buf());
            path.parent().map(Path::to_path_buf)
        };

        let mut compiler = yara_x::Compiler::new();
        compiler.relaxed_re_syntax(true);
        if let Some(dir) = include_dir {
            compiler.enable_includes(true);
            compiler.add_include_dir(dir);
        } else {
            compiler.enable_includes(false);
        }

        let mut total_bytes = 0u64;
        for file in &files {
            let meta = std::fs::metadata(file)
                .with_context(|| format!("无法读取 YARA 规则文件 {}", file.display()))?;
            ensure!(
                meta.len() <= MAX_RULE_FILE_BYTES,
                "YARA 规则文件 {} 超过 {} MiB 上限",
                file.display(),
                MAX_RULE_FILE_BYTES >> 20
            );
            total_bytes = total_bytes
                .checked_add(meta.len())
                .context("YARA 规则文件总大小溢出")?;
            ensure!(
                total_bytes <= MAX_TOTAL_RULE_BYTES,
                "YARA 规则总大小超过 {} MiB 上限",
                MAX_TOTAL_RULE_BYTES >> 20
            );
            let bytes = std::fs::read(file)
                .with_context(|| format!("读取 YARA 规则文件 {} 失败", file.display()))?;
            let origin = file.display().to_string();
            compiler
                .add_source(yara_x::SourceCode::from(bytes.as_slice()).with_origin(origin))
                .with_context(|| format!("YARA 规则文件 {} 编译失败", file.display()))?;
        }
        let rules = compiler.build();
        let digest = rules_digest(&rules)?;
        Ok(Self::Rules(CompiledRules {
            rules: Arc::new(rules),
            source: format!("file:{}", path.display()),
            digest,
            file_count: files.len(),
            library: None,
        }))
    }

    pub fn from_inputs(
        pattern: Option<&str>,
        yara_file: Option<&Path>,
        yara_rules: Option<&str>,
    ) -> Result<Self> {
        Self::validate_inputs(pattern, yara_file, yara_rules)?;
        if let Some(path) = yara_file {
            Self::from_rules_path(path)
        } else if let Some(source) = yara_rules {
            Self::from_rules_source(source)
        } else if let Some(text) = pattern {
            Self::from_pattern(text)
        } else {
            bail!("缺少 YARA 规则或字节模式")
        }
    }

    pub(crate) fn validate_inputs(
        pattern: Option<&str>,
        yara_file: Option<&Path>,
        yara_rules: Option<&str>,
    ) -> Result<()> {
        let count = usize::from(pattern.is_some())
            + usize::from(yara_file.is_some())
            + usize::from(yara_rules.is_some());
        ensure!(
            count == 1,
            "YARA 扫描插件必须且只能指定 --pattern、--yara-file 或 --yara-rules 之一"
        );
        Ok(())
    }

    pub fn cache_identity(&self) -> String {
        match self {
            Self::Pattern(p) => format!("pattern:{}", p.source()),
            Self::Rules(r) => match &r.library {
                Some(library) => format!("yara:{}:sources:{}", r.digest, library.digest),
                None => format!("yara:{}", r.digest),
            },
        }
    }

    pub fn source_summary(&self) -> String {
        match self {
            Self::Pattern(p) => p.source().to_owned(),
            Self::Rules(r) => format!(
                "{} ({} files, sha256:{})",
                r.source,
                r.file_count,
                r.digest.get(..12).unwrap_or(&r.digest)
            ),
        }
    }

    pub fn scanner(&self) -> YaraScanner<'_> {
        match self {
            Self::Pattern(pattern) => YaraScanner::Pattern(pattern),
            Self::Rules(compiled) => {
                let mut scanner = yara_x::Scanner::new(&compiled.rules);
                scanner.set_timeout(CHUNK_TIMEOUT);
                scanner.max_matches_per_pattern(MAX_MATCHES_PER_PATTERN);
                YaraScanner::Rules(scanner)
            }
        }
    }
}

fn rules_digest(rules: &yara_x::Rules) -> Result<String> {
    let serialized = rules
        .serialize()
        .map_err(|e| anyhow::anyhow!("序列化编译后的 YARA 规则失败: {e}"))?;
    let mut hasher = Sha256::new();
    hasher.update(b"yara-x-rules\0");
    hasher.update(&serialized);
    Ok(format!("{:x}", hasher.finalize()))
}

/// Reusable scanner state so a single `yara_x::Scanner` instance is shared
/// across all chunks, segments, VMAs, and VADs in one analysis run.
pub enum YaraScanner<'a> {
    Pattern(&'a Pattern),
    Rules(yara_x::Scanner<'a>),
}

type SeenKey<'r> = (u64, &'r str, &'r str, &'r str);

impl<'r> YaraScanner<'r> {
    #[allow(clippy::too_many_arguments)]
    fn scan_buffer(
        &mut self,
        buffer: &[u8],
        base: u64,
        accept_start_below: Option<usize>,
        limit: usize,
        job: &Job,
        seen: &mut HashSet<SeenKey<'r>>,
        out: &mut Vec<YaraHit>,
    ) -> Result<Option<StopReason>> {
        job.check()?;
        if buffer.is_empty() {
            return Ok(None);
        }
        if out.len() >= limit {
            return Ok(Some(StopReason::HitLimit));
        }
        match self {
            Self::Pattern(pattern) => {
                for offset in pattern.find_all(buffer) {
                    if accept_start_below.is_some_and(|bound| offset >= bound) {
                        continue;
                    }
                    let address = base
                        .checked_add(offset as u64)
                        .context("模式命中地址溢出")?;
                    if !seen.insert((address, "default", "pattern", "$pattern")) {
                        continue;
                    }
                    if out.len() >= limit {
                        return Ok(Some(StopReason::HitLimit));
                    }
                    let stop = buffer.len().min(offset + CONTEXT);
                    out.push(YaraHit {
                        address,
                        rule: "pattern".to_owned(),
                        component: "$pattern".to_owned(),
                        bytes: buffer.at(offset..stop)?.to_vec(),
                    });
                }
                Ok(None)
            }
            Self::Rules(scanner) => {
                let results = match scanner.scan(buffer) {
                    Ok(results) => results,
                    Err(yara_x::ScanError::Timeout) => return Ok(Some(StopReason::Timeout)),
                    Err(error) => return Err(anyhow::anyhow!("YARA 扫描失败: {error}")),
                };
                for matched_rule in results.matching_rules() {
                    job.check()?;
                    let namespace = matched_rule.namespace();
                    let identifier = matched_rule.identifier();
                    let mut formatted_rule: Option<String> = None;
                    let mut emitted_pattern = false;
                    for pattern in matched_rule.patterns() {
                        let component = pattern.identifier();
                        for m in pattern.matches() {
                            emitted_pattern = true;
                            let offset = m.range().start;
                            if accept_start_below.is_some_and(|bound| offset >= bound) {
                                continue;
                            }
                            let address = base
                                .checked_add(offset as u64)
                                .context("YARA 命中地址溢出")?;
                            if !seen.insert((address, namespace, identifier, component)) {
                                continue;
                            }
                            if out.len() >= limit {
                                return Ok(Some(StopReason::HitLimit));
                            }
                            let rule = if namespace == "default" {
                                identifier.to_owned()
                            } else {
                                formatted_rule
                                    .get_or_insert_with(|| format!("{namespace}:{identifier}"))
                                    .clone()
                            };
                            let stop = buffer.len().min(offset + CONTEXT);
                            out.push(YaraHit {
                                address,
                                rule,
                                component: component.to_owned(),
                                bytes: buffer.at(offset..stop)?.to_vec(),
                            });
                        }
                    }
                    if !emitted_pattern && seen.insert((base, namespace, identifier, "(condition)"))
                    {
                        if out.len() >= limit {
                            return Ok(Some(StopReason::HitLimit));
                        }
                        let rule = if namespace == "default" {
                            identifier.to_owned()
                        } else {
                            format!("{namespace}:{identifier}")
                        };
                        let stop = buffer.len().min(CONTEXT);
                        out.push(YaraHit {
                            address: base,
                            rule,
                            component: "(condition)".to_owned(),
                            bytes: buffer.at(..stop)?.to_vec(),
                        });
                    }
                }
                Ok(None)
            }
        }
    }
}

fn collect_rule_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<()> {
    ensure!(
        depth <= MAX_RULE_DIR_DEPTH,
        "YARA 规则目录深度超过 {MAX_RULE_DIR_DEPTH} 层"
    );
    let mut entries = std::fs::read_dir(dir)
        .with_context(|| format!("无法读取目录 {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("遍历目录 {} 失败", dir.display()))?;
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("读取文件类型 {} 失败", path.display()))?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_rule_files(&path, depth + 1, out)?;
        } else if file_type.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara")
                })
        {
            ensure!(
                out.len() < MAX_RULE_FILES,
                "YARA 规则文件数量超过 {MAX_RULE_FILES} 上限"
            );
            out.push(path);
        }
    }
    Ok(())
}

/// Scan a virtual address range `[start, end)` with `spec`.
pub fn scan_region(
    spec: &YaraSpec,
    start: u64,
    end: u64,
    budget: &mut u64,
    limit: usize,
    job: &Job,
    read: impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<RegionScan> {
    let mut scanner = spec.scanner();
    scan_region_sparse_with_scanner(
        &mut scanner,
        start,
        end,
        budget,
        limit,
        job,
        read,
        |_, _| None,
    )
}

/// Like `scan_region`, reusing an existing `YaraScanner` across regions.
pub fn scan_region_with_scanner(
    scanner: &mut YaraScanner<'_>,
    start: u64,
    end: u64,
    budget: &mut u64,
    limit: usize,
    job: &Job,
    read: impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<RegionScan> {
    scan_region_sparse_with_scanner(scanner, start, end, budget, limit, job, read, |_, _| None)
}

/// Like `scan_region`, with an optional `skip_absent(page, end)` callback for
/// sparse page-table skipping.
#[allow(clippy::too_many_arguments)]
pub fn scan_region_sparse(
    spec: &YaraSpec,
    start: u64,
    end: u64,
    budget: &mut u64,
    limit: usize,
    job: &Job,
    read: impl FnMut(u64, &mut [u8]) -> Result<()>,
    skip_absent: impl FnMut(u64, u64) -> Option<u64>,
) -> Result<RegionScan> {
    let mut scanner = spec.scanner();
    scan_region_sparse_with_scanner(
        &mut scanner,
        start,
        end,
        budget,
        limit,
        job,
        read,
        skip_absent,
    )
}

/// Like `scan_region_sparse`, reusing an existing `YaraScanner` across regions.
#[allow(clippy::too_many_arguments)]
pub fn scan_region_sparse_with_scanner(
    scanner: &mut YaraScanner<'_>,
    start: u64,
    end: u64,
    budget: &mut u64,
    limit: usize,
    job: &Job,
    read: impl FnMut(u64, &mut [u8]) -> Result<()>,
    skip_absent: impl FnMut(u64, u64) -> Option<u64>,
) -> Result<RegionScan> {
    match scanner {
        YaraScanner::Pattern(pattern) => {
            let scan = crate::pattern::scan_region_sparse(
                pattern,
                start,
                end,
                budget,
                limit,
                job,
                read,
                skip_absent,
            )?;
            Ok(RegionScan {
                hits: scan
                    .hits
                    .into_iter()
                    .map(|(address, bytes)| YaraHit {
                        address,
                        rule: "pattern".into(),
                        component: "$pattern".into(),
                        bytes,
                    })
                    .collect(),
                unreadable: scan.unreadable,
                stop_reason: scan.stop_reason.map(|r| match r {
                    crate::pattern::StopReason::HitLimit => StopReason::HitLimit,
                    crate::pattern::StopReason::ByteLimit => StopReason::ByteLimit,
                }),
            })
        }
        YaraScanner::Rules(_) => scan_region_rules::<CHUNK, OVERLAP>(
            scanner,
            start,
            end,
            budget,
            limit,
            job,
            read,
            skip_absent,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_region_rules<'r, const CHUNK_LEN: usize, const OVERLAP_LEN: usize>(
    scanner: &mut YaraScanner<'r>,
    start: u64,
    end: u64,
    budget: &mut u64,
    limit: usize,
    job: &Job,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<()>,
    mut skip_absent: impl FnMut(u64, u64) -> Option<u64>,
) -> Result<RegionScan> {
    let mut out = RegionScan::default();
    job.check()?;
    if start >= end {
        return Ok(out);
    }
    if limit == 0 {
        out.stop_reason = Some(StopReason::HitLimit);
        return Ok(out);
    }

    let mut buffer = Vec::new();
    let mut base = start;
    let mut page = start & !(PAGE - 1);
    let mut page_buf = [0u8; PAGE_SIZE];
    let mut seen: HashSet<SeenKey<'r>> = HashSet::new();

    let flush_tail = |scanner: &mut YaraScanner<'r>,
                      buffer: &mut Vec<u8>,
                      base: &mut u64,
                      seen: &mut HashSet<SeenKey<'r>>,
                      out: &mut RegionScan|
     -> Result<bool> {
        if buffer.is_empty() {
            return Ok(true);
        }
        if let Some(reason) =
            scanner.scan_buffer(buffer, *base, None, limit, job, seen, &mut out.hits)?
        {
            out.stop_reason = Some(reason);
            return Ok(false);
        }
        buffer.clear();
        Ok(true)
    };

    while page < end {
        job.check()?;
        if *budget < PAGE {
            flush_tail(scanner, &mut buffer, &mut base, &mut seen, &mut out)?;
            out.stop_reason.get_or_insert(StopReason::ByteLimit);
            return Ok(out);
        }
        let result = read(page, &mut page_buf);
        job.check()?;
        let next_page = page.saturating_add(PAGE);
        if result.is_err() {
            if !flush_tail(scanner, &mut buffer, &mut base, &mut seen, &mut out)? {
                return Ok(out);
            }
            if let Some(skip_to) = skip_absent(page, end).filter(|&skip_to| skip_to > next_page) {
                let target = skip_to.min(end);
                out.unreadable += target.saturating_sub(page).div_ceil(PAGE);
                page = target;
            } else {
                out.unreadable += 1;
                page = next_page;
            }
            base = page.max(start);
            continue;
        }
        *budget -= PAGE;
        let slice_start = usize::try_from(start.saturating_sub(page))?;
        let slice_end = usize::try_from(end.min(next_page).saturating_sub(page))?;
        if buffer.is_empty() {
            base = page + slice_start as u64;
        }
        buffer.extend_from_slice(page_buf.at(slice_start..slice_end)?);

        while buffer.len() >= CHUNK_LEN + OVERLAP_LEN {
            let window = buffer.at(..CHUNK_LEN + OVERLAP_LEN)?;
            if let Some(reason) = scanner.scan_buffer(
                window,
                base,
                Some(CHUNK_LEN),
                limit,
                job,
                &mut seen,
                &mut out.hits,
            )? {
                out.stop_reason = Some(reason);
                return Ok(out);
            }
            buffer.drain(..CHUNK_LEN);
            base = base.checked_add(CHUNK_LEN as u64).context("扫描地址溢出")?;
        }
        page = next_page;
    }

    flush_tail(scanner, &mut buffer, &mut base, &mut seen, &mut out)?;
    job.check()?;
    Ok(out)
}

/// Scan every captured physical segment of `image` with `spec`.
pub fn scan_physical(image: &Image, spec: &YaraSpec, job: &Job) -> Result<PhysicalScan> {
    scan_physical_impl::<CHUNK, OVERLAP>(image, spec, HIT_LIMIT, job)
}

fn scan_physical_impl<'r, const CHUNK_LEN: usize, const OVERLAP_LEN: usize>(
    image: &Image,
    spec: &'r YaraSpec,
    limit: usize,
    job: &Job,
) -> Result<PhysicalScan> {
    job.check()?;
    ensure!(
        !image.segments.is_empty(),
        "此镜像不包含可扫描的物理内存区段"
    );
    let mut coverage = PhysicalCoverage {
        scope: "captured physical segments",
        captured_segments: image.segments.len(),
        ..Default::default()
    };
    for segment in &image.segments {
        coverage.captured_bytes = coverage
            .captured_bytes
            .checked_add(
                segment
                    .end
                    .checked_sub(segment.start)
                    .context("物理区段倒置")?,
            )
            .context("物理覆盖总量溢出")?;
    }
    for pair in image.segments.windows(2) {
        let gap = pair
            .at(1)?
            .start
            .checked_sub(pair.at(0)?.end)
            .context("物理区段重叠或未排序")?;
        if gap > 0 {
            coverage.gap_count += 1;
            coverage.gap_bytes = coverage
                .gap_bytes
                .checked_add(gap)
                .context("空洞范围溢出")?;
        }
    }

    let mut hits = Vec::new();
    let mut seen: HashSet<SeenKey<'r>> = HashSet::new();
    let mut buffer = Vec::new();
    let mut base = 0u64;
    let mut previous_end = None;
    let mut reported = 0u64;
    let mut scanner = spec.scanner();

    let flush_tail = |scanner: &mut YaraScanner<'r>,
                      buffer: &mut Vec<u8>,
                      base: u64,
                      seen: &mut HashSet<SeenKey<'r>>,
                      hits: &mut Vec<YaraHit>,
                      coverage: &mut PhysicalCoverage|
     -> Result<bool> {
        if buffer.is_empty() {
            return Ok(true);
        }
        if let Some(reason) = scanner.scan_buffer(buffer, base, None, limit, job, seen, hits)? {
            coverage.stop_reason = Some(reason.diagnostic());
            return Ok(false);
        }
        buffer.clear();
        Ok(true)
    };

    'scan: for segment in &image.segments {
        if previous_end != Some(segment.start) {
            if !flush_tail(
                &mut scanner,
                &mut buffer,
                base,
                &mut seen,
                &mut hits,
                &mut coverage,
            )? {
                break 'scan;
            }
            base = segment.start;
        }
        let mut position = segment.start;
        while position < segment.end {
            job.check()?;
            let want = (CHUNK_LEN + OVERLAP_LEN)
                .saturating_sub(buffer.len())
                .max(1);
            let count = usize::try_from((segment.end - position).min(want as u64))?;
            if buffer.is_empty() {
                base = position;
            }
            let prev_len = buffer.len();
            buffer.resize(prev_len + count, 0);
            if let Err(error) = image.read(position, buffer.at_mut(prev_len..)?) {
                job.check()?;
                buffer.truncate(prev_len);
                coverage.read_failures += 1;
                if coverage.first_read_failure.is_none() {
                    coverage.first_read_failure = Some(format!(
                        "{position:#x}..{:#x}: {error:#}",
                        position + count as u64
                    ));
                }
                if !flush_tail(
                    &mut scanner,
                    &mut buffer,
                    base,
                    &mut seen,
                    &mut hits,
                    &mut coverage,
                )? {
                    break 'scan;
                }
                position += count as u64;
                base = position;
                continue;
            }
            coverage.scanned_bytes += count as u64;
            position += count as u64;

            while buffer.len() >= CHUNK_LEN + OVERLAP_LEN {
                let window = buffer.at(..CHUNK_LEN + OVERLAP_LEN)?;
                if let Some(reason) = scanner.scan_buffer(
                    window,
                    base,
                    Some(CHUNK_LEN),
                    limit,
                    job,
                    &mut seen,
                    &mut hits,
                )? {
                    coverage.stop_reason = Some(reason.diagnostic());
                    break 'scan;
                }
                buffer.drain(..CHUNK_LEN);
                base = base
                    .checked_add(CHUNK_LEN as u64)
                    .context("物理扫描地址溢出")?;
            }

            if coverage.scanned_bytes.saturating_sub(reported) >= 64 * 1024 * 1024 {
                reported = coverage.scanned_bytes;
                job.report(format!(
                    "物理 YARA 扫描: {} / {} MiB (命中 {})",
                    coverage.scanned_bytes >> 20,
                    coverage.captured_bytes >> 20,
                    hits.len()
                ));
            }
        }
        previous_end = Some(segment.end);
    }

    if coverage.stop_reason.is_none() {
        flush_tail(
            &mut scanner,
            &mut buffer,
            base,
            &mut seen,
            &mut hits,
            &mut coverage,
        )?;
    }
    coverage.hits = hits.len();
    job.check()?;
    Ok(PhysicalScan { hits, coverage })
}

/// Run a physical memory YARA scan and format it as a `store::Results` table.
pub fn physical_results(
    image: &Image,
    plugin: crate::plugin::Plugin,
    spec: &YaraSpec,
    job: &Job,
) -> Result<crate::store::Results> {
    let scan = scan_physical(image, spec, job)?;
    let mut diagnostics = Vec::new();
    if scan.coverage.read_failures > 0 {
        diagnostics.push(format!(
            "物理内存读取失败 {} 次{}",
            scan.coverage.read_failures,
            scan.coverage
                .first_read_failure
                .as_deref()
                .map_or_else(String::new, |first| format!("（首次: {first}）"))
        ));
    }
    if let Some(reason) = &scan.coverage.stop_reason {
        diagnostics.push(format!("物理 YARA 扫描提前停止: {reason}"));
    }
    let rows = scan
        .hits
        .into_iter()
        .map(|hit| {
            vec![
                format!("{:#x}", hit.address),
                hit.rule,
                hit.component,
                crate::pattern::context(&hit.bytes),
            ]
        })
        .collect();
    Ok(crate::store::Results {
        plugin: plugin.name().into(),
        columns: plugin
            .descriptor()
            .columns
            .iter()
            .map(|c| (*c).into())
            .collect(),
        rows,
        complete: scan.coverage.complete(),
        diagnostics,
        banner: String::new(),
        symbol: String::new(),
        page_table: 0,
        historical: false,
        system: if plugin.is_windows() {
            "windows".into()
        } else {
            "linux".into()
        },
        kernel_identity: serde_json::json!({
            "image_digest": image.digest,
            "yara": spec.source_summary(),
            "coverage": scan.coverage,
        }),
    })
}

use crate::yara_library::{FileIdentity, SourceFingerprint, file_identity};

#[derive(Clone)]
struct LibraryInput {
    digest: String,
    sources: Vec<SourceFingerprint>,
}

#[derive(Default)]
pub(crate) struct LibrarySourceLimits {
    files: usize,
    bytes: u64,
}

pub(crate) struct LibrarySources {
    name: String,
    root: PathBuf,
    entries: Vec<FileIdentity>,
    files: std::collections::BTreeMap<FileIdentity, LibrarySource>,
}

struct LibrarySource {
    bytes: Vec<u8>,
    includes: Vec<(std::ops::Range<usize>, FileIdentity)>,
    fingerprint: SourceFingerprint,
    stamp: crate::file_io::FileStamp,
}

pub(crate) struct CompiledLibrary {
    pub(crate) spec: YaraSpec,
    pub(crate) rule_count: usize,
    pub(crate) sha256: String,
    pub(crate) warnings: Vec<String>,
}

pub(crate) fn is_library_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara"))
}

fn open_library_dir(
    mut dir: cap_std::fs::Dir,
    relative: &Path,
) -> std::io::Result<cap_std::fs::Dir> {
    use cap_fs_ext::DirExt as _;
    for part in relative.components() {
        let std::path::Component::Normal(name) = part else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "无效的 YARA 规则目录组件",
            ));
        };
        dir = dir.open_dir_nofollow(name)?;
    }
    Ok(dir)
}

fn collect_library_entries(
    dir: &cap_std::fs::Dir,
    prefix: &Path,
    depth: usize,
    entries: &mut Vec<PathBuf>,
    job: &Job,
) -> Result<()> {
    use cap_fs_ext::DirExt as _;
    ensure!(
        depth <= MAX_RULE_DIR_DEPTH,
        "YARA 规则目录深度超过 {MAX_RULE_DIR_DEPTH} 层"
    );
    for entry in dir.entries()? {
        job.check()?;
        let entry = entry?;
        let file_type = entry.file_type()?;
        let name = entry.file_name();
        let relative = prefix.join(&name);
        if file_type.is_dir() {
            collect_library_entries(
                &dir.open_dir_nofollow(name)?,
                &relative,
                depth + 1,
                entries,
                job,
            )?;
        } else if file_type.is_file() && is_library_rule_file(&relative) {
            ensure!(
                entries.len() < MAX_RULE_FILES,
                "YARA 规则文件数量超过 {MAX_RULE_FILES} 上限"
            );
            entries.push(relative);
        }
    }
    Ok(())
}

fn library_include_path(parent: &Path, target: &str) -> Result<PathBuf> {
    use std::path::Component;
    ensure!(
        !target.starts_with(['/', '\\']) && !target.contains(':'),
        "YARA include 必须使用相对路径：{target}"
    );
    ensure!(
        !target.split(['/', '\\']).any(|part| part == ".."),
        "YARA include 路径不能包含 ..，也不能跳出规则集根目录：{target}"
    );
    let mut resolved = parent.to_path_buf();
    for part in Path::new(target).components() {
        match part {
            Component::Normal(name) => resolved.push(name),
            Component::CurDir => (),
            _ => bail!("YARA include 必须使用相对路径：{target}"),
        }
    }
    ensure!(
        resolved.file_name().is_some(),
        "YARA include 必须指向普通文件：{target}"
    );
    ensure!(
        resolved.components().count() <= MAX_RULE_DIR_DEPTH + 1,
        "YARA include 路径深度超过 {MAX_RULE_DIR_DEPTH} 层：{target}"
    );
    Ok(resolved)
}

fn open_library_file(
    root: &cap_std::fs::Dir,
    file: &Path,
) -> std::io::Result<(std::fs::File, FileIdentity)> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _};
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "YARA 规则必须是普通文件，不能是符号链接",
        )
    };
    let parent = file.parent().ok_or_else(invalid)?;
    let name = file.file_name().ok_or_else(invalid)?;
    let parent = open_library_dir(root.try_clone()?, parent)?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = parent.open_with(name, &options)?.into_std();
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    let (identity, links) = file_identity(&file)?;
    crate::yara_library::require_single_link(links)?;
    Ok((file, identity))
}

impl LibrarySources {
    fn load(
        &mut self,
        root: &cap_std::fs::Dir,
        path: &Path,
        depth: usize,
        limits: &mut LibrarySourceLimits,
        job: &Job,
    ) -> Result<FileIdentity> {
        use std::io::Read as _;
        use yara_x_parser::ast::{AST, Item, WithSpan as _};

        job.check()?;
        ensure!(
            depth <= MAX_RULE_DIR_DEPTH,
            "YARA include 嵌套超过 {MAX_RULE_DIR_DEPTH} 层"
        );
        let absolute = self.root.join(path);
        let (mut file, identity) = open_library_file(root, path)
            .with_context(|| format!("无法读取 YARA 规则文件 {}", absolute.display()))?;
        let stamp = crate::file_io::file_stamp(&file)?;
        let meta = file.metadata()?;
        let unchanged = || {
            format!(
                "YARA 规则文件 {} 在读取期间发生变化，请重试",
                absolute.display()
            )
        };
        if let Some(previous) = self.files.get(&identity) {
            ensure!(previous.stamp == stamp, "{}", unchanged());
            return Ok(identity);
        }
        ensure!(
            limits.files < MAX_RULE_FILES,
            "YARA 规则文件数量超过 {MAX_RULE_FILES} 上限"
        );
        ensure!(
            stamp.len <= MAX_RULE_FILE_BYTES,
            "YARA 规则文件 {} 超过 {} MiB 上限",
            absolute.display(),
            MAX_RULE_FILE_BYTES >> 20
        );
        limits.files += 1;
        limits.bytes += stamp.len;
        ensure!(
            limits.bytes <= MAX_TOTAL_RULE_BYTES,
            "YARA 规则总大小超过 {} MiB 上限",
            MAX_TOTAL_RULE_BYTES >> 20
        );
        let mut bytes = Vec::new();
        (&mut file).take(stamp.len + 1).read_to_end(&mut bytes)?;
        job.check()?;
        let (current, current_identity) = open_library_file(root, path).with_context(unchanged)?;
        ensure!(
            bytes.len() as u64 == stamp.len
                && file_identity(&file)? == (identity, 1)
                && crate::file_io::file_stamp(&file)? == stamp
                && current_identity == identity
                && crate::file_io::file_stamp(&current)? == stamp,
            "{}",
            unchanged()
        );
        let fingerprint = SourceFingerprint::new(&absolute, &meta, identity, &bytes)?;

        let mut includes = Vec::new();
        // Extract complete directives and leave other syntax to the compiler.
        if std::str::from_utf8(&bytes).is_ok() {
            let parsed = AST::from(bytes.as_slice());
            let mut previous = 0;
            let mut line = 1;
            for item in parsed.items() {
                job.check()?;
                if let Item::Include(include) = item {
                    let span = include.span();
                    line += memchr::memchr_iter(b'\n', bytes.at(previous..span.start())?).count();
                    previous = span.start();
                    let location = || format!("YARA include {}:{line}", absolute.display());
                    let parent = path.parent().context("YARA 规则文件缺少父目录")?;
                    let mut target =
                        library_include_path(parent, include.file_name).with_context(location)?;
                    // Resolve relative to the including file first, then the rule set root.
                    if !parent.as_os_str().is_empty()
                        && open_library_file(root, &target)
                            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                    {
                        target = library_include_path(Path::new(""), include.file_name)
                            .with_context(location)?;
                    }
                    includes.push((span.range(), target));
                }
            }
        }
        // Publish the identity before descending so an alias back to this file
        // produces a graph edge that the compiler can detect as a cycle.
        self.files.insert(
            identity,
            LibrarySource {
                bytes,
                includes: Vec::new(),
                fingerprint,
                stamp,
            },
        );
        let mut dependencies = Vec::new();
        for (span, target) in includes {
            let target_id = self
                .load(root, &target, depth + 1, limits, job)
                .with_context(|| {
                    format!(
                        "处理 {} 的 YARA include {} 失败",
                        absolute.display(),
                        target.display()
                    )
                })?;
            dependencies.push((span, target_id));
        }
        self.files
            .get_mut(&identity)
            .context("YARA include 源文件缺失")?
            .includes = dependencies;
        Ok(identity)
    }
}

pub(crate) fn prepare_library_sources(
    set: &crate::yara_library::RuleSet,
    limits: &mut LibrarySourceLimits,
    fingerprint: &mut Vec<crate::yara_library::SourceFingerprint>,
    job: &Job,
) -> Result<LibrarySources> {
    use cap_std::{ambient_authority, fs::Dir};
    job.check()?;
    ensure!(set.path.is_absolute(), "YARA 规则集路径须为绝对路径");
    let meta = set
        .path
        .symlink_metadata()
        .with_context(|| format!("无法读取 YARA 规则集路径 {}", set.path.display()))?;
    let mut entries = Vec::new();
    let root = if meta.is_dir() {
        set.path.clone()
    } else {
        ensure!(
            meta.is_file() && is_library_rule_file(&set.path),
            "YARA 规则集路径须为普通 .yar / .yara 文件或目录"
        );
        entries.push(
            set.path
                .file_name()
                .context("YARA 规则文件缺少文件名")?
                .into(),
        );
        set.path
            .parent()
            .context("YARA 规则文件缺少父目录")?
            .to_path_buf()
    };
    let anchor = root
        .ancestors()
        .last()
        .context("YARA 规则集路径缺少根目录")?;
    let dir = open_library_dir(
        Dir::open_ambient_dir(anchor, ambient_authority())?,
        root.strip_prefix(anchor)?,
    )
    .with_context(|| format!("无法打开 YARA 规则集目录 {}", root.display()))?;
    if meta.is_dir() {
        collect_library_entries(&dir, Path::new(""), 0, &mut entries, job)?;
    }
    ensure!(
        !entries.is_empty(),
        "YARA 规则集 {} 中没有 .yar / .yara 文件",
        set.name
    );
    entries.sort();
    let mut source = LibrarySources {
        name: set.name.clone(),
        root,
        entries: Vec::new(),
        files: std::collections::BTreeMap::new(),
    };
    let loaded = (|| -> Result<()> {
        let mut seen = HashSet::new();
        for entry in &entries {
            let id = source.load(&dir, entry, 0, limits, job)?;
            if seen.insert(id) {
                source.entries.push(id);
                // Use the spelling returned by the directory enumeration.
                source
                    .files
                    .get_mut(&id)
                    .context("YARA 规则文件缺失")?
                    .fingerprint
                    .path = source.root.join(entry);
            }
        }
        Ok(())
    })();
    fingerprint.extend(source.files.values().map(|file| file.fingerprint.clone()));
    fingerprint.sort_by(|a, b| a.path.cmp(&b.path));
    loaded?;
    Ok(source)
}

struct LibraryCompiler<'a, 'compiler> {
    compiler: &'a mut yara_x::Compiler<'compiler>,
    source: &'a LibrarySources,
    stack: Vec<FileIdentity>,
    compiled_files: HashSet<FileIdentity>,
    line_padding: &'a mut u64,
    job: &'a Job,
}

impl LibraryCompiler<'_, '_> {
    fn add(&mut self, id: FileIdentity) -> Result<()> {
        self.job.check()?;
        let file = self
            .source
            .files
            .get(&id)
            .context("YARA include 源文件缺失")?;
        let origin = file.fingerprint.path.display().to_string();
        ensure!(
            !self.stack.contains(&id),
            "YARA 规则集 {} 存在循环 include：{origin}",
            self.source.name
        );
        ensure!(
            self.stack.len() <= MAX_RULE_DIR_DEPTH,
            "YARA include 嵌套超过 {MAX_RULE_DIR_DEPTH} 层"
        );
        if !self.compiled_files.insert(id) {
            return Ok(());
        }
        self.job.report(format!("正在编译 YARA 规则文件 {origin}"));
        self.stack.push(id);
        let mut start = 0;
        let mut line_offset = 0;
        for (span, target) in &file.includes {
            self.add_chunk(file.bytes.at(start..span.start)?, line_offset, &origin)?;
            line_offset += memchr::memchr_iter(b'\n', file.bytes.at(start..span.end)?).count();
            self.add(*target)?;
            start = span.end;
        }
        self.add_chunk(file.bytes.at(start..)?, line_offset, &origin)?;
        self.stack.pop();
        Ok(())
    }

    fn add_chunk(&mut self, bytes: &[u8], line_offset: usize, origin: &str) -> Result<()> {
        self.job.check()?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(());
        }
        // Preserve original line numbers when compiling a fragment after an include.
        *self.line_padding += line_offset as u64;
        ensure!(
            *self.line_padding <= MAX_TOTAL_RULE_BYTES,
            "YARA include 过于分散，保留原始行号所需的换行超过 64 MiB"
        );
        let fragment;
        let bytes = if line_offset == 0 {
            bytes
        } else {
            let mut padded = vec![b'\n'; line_offset];
            padded.extend_from_slice(bytes);
            fragment = padded;
            &fragment
        };
        self.compiler
            .add_source(yara_x::SourceCode::from(bytes).with_origin(origin))
            .with_context(|| format!("YARA 规则文件 {origin} 编译失败"))?;
        Ok(())
    }
}

/// Build one scanner input from the selected sets with an independent namespace per set.
pub(crate) fn compile_library_sources(
    sources: &[LibrarySources],
    job: &Job,
) -> Result<CompiledLibrary> {
    let mut compiler = yara_x::Compiler::new();
    compiler.relaxed_re_syntax(true).enable_includes(false);
    // Give even a set named "default" its own namespace ID and cache identity.
    compiler.new_namespace("");
    let mut line_padding = 0;
    for source in sources {
        compiler.new_namespace(&source.name);
        job.report(format!(
            "正在整理 YARA 规则集 {} 的 include 关系",
            source.name
        ));
        let mut dependencies = HashSet::new();
        for file in source.files.values() {
            job.check()?;
            for (_, target) in &file.includes {
                job.check()?;
                dependencies.insert(*target);
            }
        }
        let mut set_compiler = LibraryCompiler {
            compiler: &mut compiler,
            source,
            stack: Vec::new(),
            compiled_files: HashSet::new(),
            line_padding: &mut line_padding,
            job,
        };
        for entry in &source.entries {
            if !dependencies.contains(entry) {
                set_compiler.add(*entry)?;
            }
        }
        // A cycle can hide every entry in an include graph from the root pass.
        for entry in &source.entries {
            set_compiler.add(*entry)?;
        }
    }
    job.check()?;
    let rules = compiler.build();
    job.check()?;
    let mut namespaces = HashSet::new();
    let mut rule_count = 0;
    job.report("正在统计已编译的 YARA 规则");
    for rule in rules.iter() {
        job.check()?;
        namespaces.insert(rule.namespace());
        rule_count += 1;
    }
    for source in sources {
        job.check()?;
        ensure!(
            namespaces.contains(source.name.as_str()),
            "YARA 规则集 {} 没有可用规则",
            source.name
        );
    }
    let warnings = rules
        .warnings()
        .iter()
        .map(|warning| format!("YARA 编译警告：{warning}"))
        .collect();
    let sha256 = rules_digest(&rules)?;
    let names = sources
        .iter()
        .map(|source| source.name.as_str())
        .collect::<Vec<_>>();
    let source = format!("规则库：{}", names.join("、"));
    let mut manifest = Sha256::new();
    manifest.update(b"zero-yara-library-sources\0");
    let mut fingerprints = Vec::new();
    for set in sources {
        job.check()?;
        let mut files: Vec<_> = set.files.values().map(|file| &file.fingerprint).collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        // Length-prefix the set and file fields so any valid path remains unambiguous.
        manifest.update((set.name.len() as u64).to_le_bytes());
        manifest.update(set.name.as_bytes());
        manifest.update((files.len() as u64).to_le_bytes());
        for file in files {
            job.check()?;
            let relative = file
                .path
                .strip_prefix(&set.root)?
                .as_os_str()
                .as_encoded_bytes();
            manifest.update((relative.len() as u64).to_le_bytes());
            manifest.update(relative);
            manifest.update(file.sha256.as_bytes());
            fingerprints.push(file.clone());
        }
    }
    let file_count = fingerprints.len();
    Ok(CompiledLibrary {
        rule_count,
        warnings,
        sha256: sha256.clone(),
        spec: YaraSpec::Rules(CompiledRules {
            rules: Arc::new(rules),
            source,
            digest: sha256,
            file_count,
            library: Some(LibraryInput {
                digest: format!("{:x}", manifest.finalize()),
                sources: fingerprints,
            }),
        }),
    })
}

impl YaraSpec {
    pub(crate) fn library_sources(&self) -> &[SourceFingerprint] {
        match self {
            Self::Rules(rules) => rules
                .library
                .as_ref()
                .map_or(&[], |library| &library.sources),
            Self::Pattern(_) => &[],
        }
    }

    pub(crate) fn annotate_library_result(
        &self,
        result: &mut crate::store::Results,
        job: &Job,
    ) -> Result<()> {
        if self.library_sources().is_empty() {
            return Ok(());
        }
        job.check()?;
        if let Some(identity) = result.kernel_identity.as_object_mut() {
            identity.insert("yara".into(), self.source_summary().into());
        }
        // The common scanner omits the default namespace prefix for legacy inputs.
        if let Some(column) = result.columns.iter().position(|column| column == "Rule") {
            job.report("正在整理 YARA 规则库命中");
            for row in &mut result.rows {
                job.check()?;
                if let Some(rule) = row.get_mut(column).filter(|rule| !rule.contains(':')) {
                    rule.insert_str(0, "default:");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::Segment;
    use std::io::Write;

    fn make_image(bytes: &[u8]) -> Image {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        Image::from_file(file, "yara-fixture".into()).unwrap()
    }

    #[test]
    fn multi_string_condition_hex_and_modules_match() {
        let rule = r#"
            import "math"
            rule beacon_like {
                strings:
                    $mz = { 4D 5A ?? 00 }
                    $s1 = "ReflectiveLoader" ascii
                    $s2 = "beacon.dll" wide
                condition:
                    $mz and ($s1 or $s2) and math.entropy(0, filesize) >= 0.0
            }
        "#;
        let spec = YaraSpec::from_rules_source(rule).unwrap();
        let mut payload = vec![0u8; 4096];
        payload[0..4].copy_from_slice(&[0x4d, 0x5a, 0x90, 0x00]);
        payload[200..216].copy_from_slice(b"ReflectiveLoader");
        let image = make_image(&payload);
        let scan = scan_physical(&image, &spec, &Job::default()).unwrap();
        assert!(scan.coverage.complete());
        assert_eq!(scan.hits.len(), 2);
        assert_eq!(scan.hits[0].rule, "beacon_like");
        assert_eq!(scan.hits[0].component, "$mz");
        assert_eq!(scan.hits[0].address, 0);
        assert_eq!(scan.hits[1].component, "$s1");
        assert_eq!(scan.hits[1].address, 200);

        // Missing $mz means the boolean condition fails completely.
        payload[0] = 0;
        let image2 = make_image(&payload);
        let scan2 = scan_physical(&image2, &spec, &Job::default()).unwrap();
        assert!(scan2.hits.is_empty());
    }

    #[test]
    fn loads_single_file_and_directory_of_yar_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("a.yar"),
            r#"rule r_alpha { strings: $a = "ALPHA_MARKER" condition: $a }"#,
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(
            dir.path().join("sub/b.yara"),
            r#"rule r_beta { strings: $b = "BETA_MARKER" condition: $b }"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("ignored.txt"), "not yara syntax {{{").unwrap();

        let single = YaraSpec::from_rules_path(&dir.path().join("a.yar")).unwrap();
        let dir_spec = YaraSpec::from_rules_path(dir.path()).unwrap();
        assert_ne!(single.cache_identity(), dir_spec.cache_identity());

        let image = make_image(b"..ALPHA_MARKER..BETA_MARKER..");
        let scan = scan_physical(&image, &dir_spec, &Job::default()).unwrap();
        let rules: Vec<&str> = scan.hits.iter().map(|h| h.rule.as_str()).collect();
        assert_eq!(rules, ["r_alpha", "r_beta"]);
    }

    #[test]
    fn included_rule_edit_changes_cache_identity() {
        let dir = tempfile::tempdir().unwrap();
        let common = dir.path().join("common.yar");
        let main = dir.path().join("main.yar");
        std::fs::write(
            &common,
            r#"rule inc_v1 { strings: $a = "INC_TOKEN" condition: $a }"#,
        )
        .unwrap();
        std::fs::write(&main, "include \"common.yar\"\n").unwrap();

        let first = YaraSpec::from_rules_path(&main).unwrap();
        std::fs::write(
            &common,
            r#"rule inc_v2 { strings: $a = "INC_TOKEN" condition: $a }"#,
        )
        .unwrap();
        let second = YaraSpec::from_rules_path(&main).unwrap();
        assert_ne!(first.cache_identity(), second.cache_identity());
    }

    #[test]
    fn invalid_rule_and_missing_inputs_fail_explicitly() {
        assert!(YaraSpec::from_rules_source("rule broken { condition: ").is_err());
        assert!(YaraSpec::from_inputs(None, None, None).is_err());
        assert!(
            YaraSpec::from_inputs(Some("abc"), None, Some("rule r { condition: true }")).is_err()
        );
    }

    #[test]
    fn physical_scan_crosses_chunk_boundary_without_bridging_holes() {
        let spec =
            YaraSpec::from_rules_source(r#"rule cross { strings: $a = "NEEDLE" condition: $a }"#)
                .unwrap();
        let mut bytes = vec![0u8; 40];
        bytes[14..20].copy_from_slice(b"NEEDLE");
        let image = make_image(&bytes);
        let scan = scan_physical_impl::<16, 8>(&image, &spec, 100, &Job::default()).unwrap();
        assert_eq!(scan.hits.len(), 1);
        assert_eq!(scan.hits[0].address, 14);
        assert!(scan.coverage.complete());

        // Physical hole between 0x1000..0x1003 and 0x1004..0x1008 must never bridge "NEE" + "DLE".
        let mut hole_img = make_image(b"NEE_DLE_");
        hole_img.segments = vec![
            Segment {
                start: 0x1000,
                end: 0x1003,
                file_offset: 0,
            },
            Segment {
                start: 0x1004,
                end: 0x1007,
                file_offset: 4,
            },
        ];
        let hole_scan = scan_physical(&hole_img, &spec, &Job::default()).unwrap();
        assert!(hole_scan.hits.is_empty());
        assert_eq!(hole_scan.coverage.gap_count, 1);
        assert_eq!(hole_scan.coverage.gap_bytes, 1);
    }

    #[test]
    fn virtual_region_rules_scan_handles_holes_budget_and_cancellation() {
        let spec =
            YaraSpec::from_rules_source(r#"rule virt { strings: $a = "NEEDLE" condition: $a }"#)
                .unwrap();
        let mut memory = vec![0u8; 4 * PAGE_SIZE];
        memory[4093..4096].copy_from_slice(b"NEE");
        memory[4096..4099].copy_from_slice(b"DLE");
        memory[3 * PAGE_SIZE + 10..3 * PAGE_SIZE + 16].copy_from_slice(b"NEEDLE");

        let mut budget = 1 << 20;
        let scan = scan_region(
            &spec,
            0,
            4 * PAGE,
            &mut budget,
            100,
            &Job::default(),
            |at, out| {
                ensure!(at != 2 * PAGE, "absent");
                out.copy_from_slice(&memory[at as usize..at as usize + PAGE_SIZE]);
                Ok(())
            },
        )
        .unwrap();
        let addrs: Vec<u64> = scan.hits.iter().map(|h| h.address).collect();
        assert_eq!(addrs, [4093, 3 * PAGE + 10]);
        assert_eq!(scan.unreadable, 1);

        // Cancellation stops immediately.
        let job = Job::default();
        job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut budget2 = 1 << 20;
        assert!(scan_region(&spec, 0, PAGE, &mut budget2, 10, &job, |_, _| Ok(())).is_err());
    }

    #[test]
    fn analysis_entry_runs_physical_yarascan_without_symbols_and_invalidates_cache_on_rule_edit() {
        let dir = tempfile::tempdir().unwrap();
        let img_path = dir.path().join("raw.mem");
        let rule_path = dir.path().join("detect.yar");
        let cache_dir = dir.path().join("cache");
        let symbols_dir = dir.path().join("symbols");
        std::fs::create_dir_all(&symbols_dir).unwrap();
        std::fs::write(&img_path, b"header..SLIVER_IMPLANT_V1..trailer").unwrap();
        std::fs::write(
            &rule_path,
            r#"rule sliver_v1 { strings: $s = "SLIVER_IMPLANT_V1" condition: $s }"#,
        )
        .unwrap();

        let mut session = crate::analysis::Session::default();
        let request = crate::analysis::Request {
            image: &img_path,
            symbols: &symbols_dir,
            choice: None,
            plugin: crate::plugin::Plugin::LinuxYarascan,
            cache: &cache_dir,
            use_cache: true,
            network: false,
        };
        let options = crate::analysis::Options {
            yara_file: Some(rule_path.clone()),
            ..Default::default()
        };
        let crate::analysis::Outcome::Ready(first) =
            crate::analysis::analyze(&mut session, &request, None, &options, &Job::default())
                .unwrap()
        else {
            panic!("expected ready outcome");
        };
        assert!(first.complete);
        assert_eq!(first.rows.len(), 1);
        assert_eq!(first.rows[0][0], "0x8");
        assert_eq!(first.rows[0][1], "sliver_v1");
        assert_eq!(first.rows[0][2], "$s");

        // Editing the .yar file changes its digest and must invalidate the cache.
        std::fs::write(
            &rule_path,
            r#"rule sliver_v2 { strings: $s = "SLIVER_IMPLANT_V1" condition: $s }"#,
        )
        .unwrap();
        let crate::analysis::Outcome::Ready(second) =
            crate::analysis::analyze(&mut session, &request, None, &options, &Job::default())
                .unwrap()
        else {
            panic!("expected ready outcome");
        };
        assert_eq!(second.rows.len(), 1);
        assert_eq!(second.rows[0][1], "sliver_v2");
    }

    #[test]
    fn dedup_cross_chunk_duplicate_hit_emitted_once() {
        let spec =
            YaraSpec::from_rules_source(r#"rule dup { strings: $a = "NEEDLE" condition: $a }"#)
                .unwrap();
        let mut bytes = vec![0u8; 32];
        bytes[2..8].copy_from_slice(b"NEEDLE");
        bytes[14..20].copy_from_slice(b"NEEDLE");
        bytes[20..26].copy_from_slice(b"NEEDLE");

        // Chunked physical scan with overlap emits each address once.
        let image = make_image(&bytes);
        let scan = scan_physical_impl::<16, 8>(&image, &spec, 100, &Job::default()).unwrap();
        let summary: Vec<(u64, &str, &str)> = scan
            .hits
            .iter()
            .map(|h| (h.address, h.rule.as_str(), h.component.as_str()))
            .collect();
        assert_eq!(
            summary,
            vec![(2, "dup", "$a"), (14, "dup", "$a"), (20, "dup", "$a")]
        );

        // Direct overlapping scan_buffer calls sharing `seen` deduplicate the repeated hit.
        let mut scanner = spec.scanner();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let job = Job::default();
        assert_eq!(
            scanner
                .scan_buffer(&bytes[..24], 0, None, 100, &job, &mut seen, &mut out)
                .unwrap(),
            None
        );
        assert_eq!(
            scanner
                .scan_buffer(&bytes[12..], 12, None, 100, &job, &mut seen, &mut out)
                .unwrap(),
            None
        );
        let direct: Vec<(u64, &str, &str)> = out
            .iter()
            .map(|h| (h.address, h.rule.as_str(), h.component.as_str()))
            .collect();
        assert_eq!(
            direct,
            vec![(2, "dup", "$a"), (14, "dup", "$a"), (20, "dup", "$a")]
        );
    }

    #[test]
    fn dedup_same_rule_name_across_namespaces_emitted_separately() {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(r#"rule shared { strings: $a = "TOKEN" condition: $a }"#)
            .unwrap();
        compiler.new_namespace("alt");
        compiler
            .add_source(r#"rule shared { strings: $a = "TOKEN" condition: $a }"#)
            .unwrap();
        let spec = YaraSpec::Rules(CompiledRules {
            rules: Arc::new(compiler.build()),
            source: "test-ns".into(),
            digest: "test-ns".into(),
            file_count: 1,
            library: None,
        });

        let payload = b"....TOKEN....";
        let mut scanner = spec.scanner();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let job = Job::default();
        assert_eq!(
            scanner
                .scan_buffer(payload, 0x100, None, 100, &job, &mut seen, &mut out)
                .unwrap(),
            None
        );
        // Re-scanning the same buffer with the same `seen` must not duplicate either rule.
        assert_eq!(
            scanner
                .scan_buffer(payload, 0x100, None, 100, &job, &mut seen, &mut out)
                .unwrap(),
            None
        );
        let summary: Vec<(u64, &str, &str)> = out
            .iter()
            .map(|h| (h.address, h.rule.as_str(), h.component.as_str()))
            .collect();
        assert_eq!(
            summary,
            vec![(0x104, "shared", "$a"), (0x104, "alt:shared", "$a")]
        );
    }

    #[test]
    fn dedup_condition_only_hits_and_pattern_hits_do_not_collide() {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(
                r#"
                rule cond_default { condition: filesize > 0 }
                rule pat_at_base { strings: $a = "HEAD" condition: $a }
                "#,
            )
            .unwrap();
        compiler.new_namespace("ns");
        compiler
            .add_source(r#"rule cond_default { condition: filesize > 0 }"#)
            .unwrap();
        let spec = YaraSpec::Rules(CompiledRules {
            rules: Arc::new(compiler.build()),
            source: "test-cond".into(),
            digest: "test-cond".into(),
            file_count: 1,
            library: None,
        });

        let payload = b"HEAD_payload";
        let mut scanner = spec.scanner();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let job = Job::default();
        assert_eq!(
            scanner
                .scan_buffer(payload, 0x2000, None, 100, &job, &mut seen, &mut out)
                .unwrap(),
            None
        );
        // Second scan at the same base deduplicates all three entries.
        assert_eq!(
            scanner
                .scan_buffer(payload, 0x2000, None, 100, &job, &mut seen, &mut out)
                .unwrap(),
            None
        );
        let summary: Vec<(u64, &str, &str)> = out
            .iter()
            .map(|h| (h.address, h.rule.as_str(), h.component.as_str()))
            .collect();
        assert_eq!(
            summary,
            vec![
                (0x2000, "cond_default", "(condition)"),
                (0x2000, "pat_at_base", "$a"),
                (0x2000, "ns:cond_default", "(condition)"),
            ]
        );
    }

    #[test]
    fn dedup_hit_limit_truncates_in_deterministic_order() {
        let spec = YaraSpec::from_rules_source(
            r#"
            rule first { strings: $a = "AAAA" condition: $a }
            rule second { strings: $b = "BBBB" condition: $b }
            "#,
        )
        .unwrap();
        let mut bytes = vec![0u8; 40];
        bytes[0..4].copy_from_slice(b"AAAA");
        bytes[8..12].copy_from_slice(b"BBBB");
        bytes[16..20].copy_from_slice(b"AAAA");
        bytes[24..28].copy_from_slice(b"BBBB");
        let image = make_image(&bytes);

        let limited = scan_physical_impl::<16, 8>(&image, &spec, 2, &Job::default()).unwrap();
        assert_eq!(
            limited.coverage.stop_reason.as_deref(),
            Some(StopReason::HitLimit.diagnostic().as_str())
        );
        assert_eq!(limited.coverage.hits, 2);
        let summary: Vec<(u64, &str, &str)> = limited
            .hits
            .iter()
            .map(|h| (h.address, h.rule.as_str(), h.component.as_str()))
            .collect();
        assert_eq!(summary, vec![(0, "first", "$a"), (8, "second", "$b")]);

        let zero = scan_physical_impl::<16, 8>(&image, &spec, 0, &Job::default()).unwrap();
        assert_eq!(
            zero.coverage.stop_reason.as_deref(),
            Some(StopReason::HitLimit.diagnostic().as_str())
        );
        assert!(zero.hits.is_empty());
    }
}
