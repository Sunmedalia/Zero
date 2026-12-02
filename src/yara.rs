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
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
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
const MAX_YARA_VARS: usize = 128;
const MAX_YARA_VAR_VALUE_BYTES: usize = 4096;
const MAX_YARA_TAGS: usize = 128;
const MAX_YARA_IDENT_BYTES: usize = 128;
const MAX_RULE_METADATA_ENTRIES: usize = 4096;
const COMPILED_CACHE_BUDGET_BYTES: usize = 128 * 1024 * 1024;
const MAX_PARALLEL_WORKERS: usize = 4;
const COMPILED_CACHE_VERSION: &str = crate::ENGINE_VERSION;

/// Typed external variable value passed to `yara_x::Compiler::define_global`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum YaraVar {
    Bool(bool),
    Int(i64),
    String(String),
}

impl YaraVar {
    /// Parses CLI `KEY=VALUE` into `(key, YaraVar)`.
    ///
    /// Explicit prefixes `bool:`, `int:`, and `str:` force the corresponding type;
    /// otherwise `"true"`/`"false"` parse as booleans, base-10 integers parse as `i64`,
    /// and everything else stays a string.
    pub fn parse_cli(raw: &str) -> Result<(String, Self)> {
        let (key, value) = raw
            .split_once('=')
            .context("YARA 外部变量格式必须为 KEY=VALUE")?;
        let key = key.trim();
        validate_yara_ident(key, "YARA 外部变量名")?;
        ensure!(
            value.len() <= MAX_YARA_VAR_VALUE_BYTES,
            "YARA 外部变量 {key} 的值超过 {MAX_YARA_VAR_VALUE_BYTES} 字节上限"
        );
        let parsed = if let Some(rest) = value.strip_prefix("str:") {
            Self::String(rest.to_owned())
        } else if let Some(rest) = value.strip_prefix("bool:") {
            Self::Bool(
                rest.parse::<bool>()
                    .with_context(|| format!("YARA 外部变量 {key} 的布尔值无效：{rest}"))?,
            )
        } else if let Some(rest) = value.strip_prefix("int:") {
            Self::Int(
                rest.parse::<i64>()
                    .with_context(|| format!("YARA 外部变量 {key} 的整数值无效：{rest}"))?,
            )
        } else if value == "true" {
            Self::Bool(true)
        } else if value == "false" {
            Self::Bool(false)
        } else if let Ok(n) = value.parse::<i64>() {
            Self::Int(n)
        } else {
            Self::String(value.to_owned())
        };
        Ok((key.to_owned(), parsed))
    }

    fn define_on(&self, compiler: &mut yara_x::Compiler<'_>, name: &str) -> Result<()> {
        match self {
            Self::Bool(v) => compiler.define_global(name, *v),
            Self::Int(v) => compiler.define_global(name, *v),
            Self::String(v) => compiler.define_global(name, v.as_str()),
        }
        .map_err(|e| anyhow::anyhow!("定义 YARA 外部变量 {name} 失败: {e}"))?;
        Ok(())
    }

    fn hash_into(&self, hasher: &mut Sha256) {
        match self {
            Self::Bool(v) => {
                hasher.update(b"b");
                hasher.update([u8::from(*v)]);
            }
            Self::Int(v) => {
                hasher.update(b"i");
                hasher.update(v.to_le_bytes());
            }
            Self::String(v) => {
                hasher.update(b"s");
                hasher.update((v.len() as u64).to_le_bytes());
                hasher.update(v.as_bytes());
            }
        }
    }
}

/// Optional compilation and rule-filtering settings for YARA rule scans.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct YaraCompileOptions {
    pub vars: BTreeMap<String, YaraVar>,
    pub tags: Vec<String>,
}

pub(crate) fn validate_yara_ident(ident: &str, label: &str) -> Result<()> {
    let mut bytes = ident.bytes();
    let Some(first) = bytes.next() else {
        bail!("{label}不能为空");
    };
    ensure!(
        ident.len() <= MAX_YARA_IDENT_BYTES,
        "{label}超过 {MAX_YARA_IDENT_BYTES} 字节上限：{ident}"
    );
    ensure!(
        (first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "{label}须以英文字母或下划线开头，且仅包含英文字母、数字和下划线：{ident}"
    );
    Ok(())
}

pub(crate) fn validate_yara_vars(vars: &BTreeMap<String, YaraVar>) -> Result<()> {
    ensure!(
        vars.len() <= MAX_YARA_VARS,
        "YARA 外部变量数量超过 {MAX_YARA_VARS} 上限"
    );
    for (key, value) in vars {
        validate_yara_ident(key, "YARA 外部变量名")?;
        if let YaraVar::String(text) = value {
            ensure!(
                text.len() <= MAX_YARA_VAR_VALUE_BYTES,
                "YARA 外部变量 {key} 的值超过 {MAX_YARA_VAR_VALUE_BYTES} 字节上限"
            );
        }
    }
    Ok(())
}

pub(crate) fn normalize_yara_tags(tags: &[String]) -> Result<Vec<String>> {
    ensure!(
        tags.len() <= MAX_YARA_TAGS,
        "YARA 标签过滤数量超过 {MAX_YARA_TAGS} 上限"
    );
    let mut out = Vec::with_capacity(tags.len());
    for raw in tags {
        let tag = raw.trim();
        validate_yara_ident(tag, "YARA 规则标签")?;
        out.push(tag.to_owned());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn yara_vars_digest(vars: &BTreeMap<String, YaraVar>) -> String {
    if vars.is_empty() {
        return String::new();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"zero-yara-vars-v1\0");
    for (key, value) in vars {
        hasher.update((key.len() as u64).to_le_bytes());
        hasher.update(key.as_bytes());
        value.hash_into(&mut hasher);
    }
    format!("{:x}", hasher.finalize())
}

fn define_yara_vars(
    compiler: &mut yara_x::Compiler<'_>,
    vars: &BTreeMap<String, YaraVar>,
) -> Result<()> {
    validate_yara_vars(vars)?;
    for (key, value) in vars {
        value.define_on(compiler, key)?;
    }
    Ok(())
}

#[derive(Clone)]
struct CachedCompiled {
    rules: Arc<yara_x::Rules>,
    digest: String,
    rule_count: usize,
    warnings: Vec<String>,
}

fn compiled_cache() -> &'static Mutex<crate::resources::Lru<String, CachedCompiled>> {
    static CACHE: OnceLock<Mutex<crate::resources::Lru<String, CachedCompiled>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(crate::resources::Lru::new(COMPILED_CACHE_BUDGET_BYTES)))
}

#[cfg(test)]
static COMPILED_CACHE_HITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
pub(crate) fn compiled_cache_hits() -> usize {
    COMPILED_CACHE_HITS.load(std::sync::atomic::Ordering::Relaxed)
}

fn compiled_cache_get(key: &str) -> Option<CachedCompiled> {
    let mut guard = compiled_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let hit = guard.get(key).cloned();
    #[cfg(test)]
    if hit.is_some() {
        COMPILED_CACHE_HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    hit
}

fn compiled_cache_put(key: String, entry: CachedCompiled, weight_bytes: usize) {
    let mut guard = compiled_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.insert(key, entry, weight_bytes.max(1));
}

fn source_has_includes(bytes: &[u8]) -> bool {
    use yara_x_parser::ast::{AST, Item};
    if std::str::from_utf8(bytes).is_err() {
        return true;
    }
    let ast = AST::from(bytes);
    !ast.errors().is_empty() || ast.items().any(|item| matches!(item, Item::Include(_)))
}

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

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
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
    tag_filter: Vec<String>,
    vars_digest: String,
}
impl std::fmt::Debug for CompiledRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRules")
            .field("source", &self.source)
            .field("digest", &self.digest)
            .field("file_count", &self.file_count)
            .field("tag_filter", &self.tag_filter)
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
        Self::from_rules_source_with_options(source, &YaraCompileOptions::default())
    }

    pub fn from_rules_source_with_options(
        source: &str,
        options: &YaraCompileOptions,
    ) -> Result<Self> {
        ensure!(!source.trim().is_empty(), "YARA 规则源码不能为空");
        ensure!(
            source.len() as u64 <= MAX_RULE_FILE_BYTES,
            "内联 YARA 规则超过 {} MiB 上限",
            MAX_RULE_FILE_BYTES >> 20
        );
        validate_yara_vars(&options.vars)?;
        let tag_filter = normalize_yara_tags(&options.tags)?;
        let vars_digest = yara_vars_digest(&options.vars);

        let cache_key = {
            let mut hasher = Sha256::new();
            hasher.update(b"zero-yara-compiled-inline-v1\0");
            hasher.update(COMPILED_CACHE_VERSION.as_bytes());
            hasher.update(b"\0");
            hasher.update(vars_digest.as_bytes());
            hasher.update(b"\0");
            hasher.update(source.as_bytes());
            format!("{:x}", hasher.finalize())
        };
        if let Some(cached) = compiled_cache_get(&cache_key) {
            return Ok(Self::Rules(CompiledRules {
                rules: cached.rules,
                source: "inline".into(),
                digest: cached.digest,
                file_count: 1,
                library: None,
                tag_filter,
                vars_digest,
            }));
        }

        let mut compiler = yara_x::Compiler::new();
        compiler.relaxed_re_syntax(true);
        compiler.enable_includes(false);
        define_yara_vars(&mut compiler, &options.vars)?;
        compiler
            .add_source(yara_x::SourceCode::from(source).with_origin("<inline>"))
            .map_err(|e| anyhow::anyhow!("YARA 规则编译失败: {e}"))?;
        let rules = Arc::new(compiler.build());
        let (digest, weight_bytes) = rules_digest(&rules)?;
        compiled_cache_put(
            cache_key,
            CachedCompiled {
                rules: Arc::clone(&rules),
                digest: digest.clone(),
                rule_count: rules.iter().count(),
                warnings: Vec::new(),
            },
            weight_bytes,
        );
        Ok(Self::Rules(CompiledRules {
            rules,
            source: "inline".into(),
            digest,
            file_count: 1,
            library: None,
            tag_filter,
            vars_digest,
        }))
    }

    pub fn from_rules_path(path: &Path) -> Result<Self> {
        Self::from_rules_path_with_options(path, &YaraCompileOptions::default())
    }

    pub fn from_rules_path_with_options(path: &Path, options: &YaraCompileOptions) -> Result<Self> {
        validate_yara_vars(&options.vars)?;
        let tag_filter = normalize_yara_tags(&options.tags)?;
        let vars_digest = yara_vars_digest(&options.vars);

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

        let mut total_bytes = 0u64;
        let mut loaded_files = Vec::with_capacity(files.len());
        let mut has_includes = false;
        let mut key_hasher = Sha256::new();
        key_hasher.update(b"zero-yara-compiled-path-v1\0");
        key_hasher.update(COMPILED_CACHE_VERSION.as_bytes());
        key_hasher.update(b"\0");
        key_hasher.update(vars_digest.as_bytes());
        key_hasher.update(b"\0");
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
            if !has_includes && source_has_includes(&bytes) {
                has_includes = true;
            }
            let origin = file.display().to_string();
            key_hasher.update((origin.len() as u64).to_le_bytes());
            key_hasher.update(origin.as_bytes());
            key_hasher.update((bytes.len() as u64).to_le_bytes());
            key_hasher.update(Sha256::digest(&bytes));
            loaded_files.push((file, origin, bytes));
        }
        let cache_key = (!has_includes).then(|| format!("{:x}", key_hasher.finalize()));
        if let Some(key) = cache_key.as_deref()
            && let Some(cached) = compiled_cache_get(key)
        {
            return Ok(Self::Rules(CompiledRules {
                rules: cached.rules,
                source: format!("file:{}", path.display()),
                digest: cached.digest,
                file_count: files.len(),
                library: None,
                tag_filter,
                vars_digest,
            }));
        }

        let mut compiler = yara_x::Compiler::new();
        compiler.relaxed_re_syntax(true);
        if let Some(dir) = include_dir {
            compiler.enable_includes(true);
            compiler.add_include_dir(dir);
        } else {
            compiler.enable_includes(false);
        }
        define_yara_vars(&mut compiler, &options.vars)?;

        for (file, origin, bytes) in loaded_files {
            compiler
                .add_source(yara_x::SourceCode::from(bytes.as_slice()).with_origin(origin))
                .with_context(|| format!("YARA 规则文件 {} 编译失败", file.display()))?;
        }
        let rules = Arc::new(compiler.build());
        let (digest, weight_bytes) = rules_digest(&rules)?;
        if let Some(key) = cache_key {
            compiled_cache_put(
                key,
                CachedCompiled {
                    rules: Arc::clone(&rules),
                    digest: digest.clone(),
                    rule_count: rules.iter().count(),
                    warnings: Vec::new(),
                },
                weight_bytes,
            );
        }
        Ok(Self::Rules(CompiledRules {
            rules,
            source: format!("file:{}", path.display()),
            digest,
            file_count: files.len(),
            library: None,
            tag_filter,
            vars_digest,
        }))
    }

    pub fn from_inputs(
        pattern: Option<&str>,
        yara_file: Option<&Path>,
        yara_rules: Option<&str>,
    ) -> Result<Self> {
        Self::from_inputs_with_options(
            pattern,
            yara_file,
            yara_rules,
            &YaraCompileOptions::default(),
        )
    }

    pub fn from_inputs_with_options(
        pattern: Option<&str>,
        yara_file: Option<&Path>,
        yara_rules: Option<&str>,
        options: &YaraCompileOptions,
    ) -> Result<Self> {
        Self::validate_inputs(pattern, yara_file, yara_rules)?;
        if let Some(path) = yara_file {
            Self::from_rules_path_with_options(path, options)
        } else if let Some(source) = yara_rules {
            Self::from_rules_source_with_options(source, options)
        } else if let Some(text) = pattern {
            ensure!(
                options.vars.is_empty(),
                "yara-var 仅用于 YARA 规则扫描（--yara-file / --yara-rules / 规则库）"
            );
            ensure!(
                options.tags.is_empty(),
                "yara-tag 仅用于 YARA 规则扫描（--yara-file / --yara-rules / 规则库）"
            );
            Self::from_pattern(text)
        } else {
            bail!("缺少 YARA 规则或字节模式")
        }
    }

    pub(crate) fn with_tag_filter(mut self, tags: &[String]) -> Result<Self> {
        let normalized = normalize_yara_tags(tags)?;
        if let Self::Rules(compiled) = &mut self {
            compiled.tag_filter = normalized;
        }
        Ok(self)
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
            Self::Rules(r) => {
                let mut id = match &r.library {
                    Some(library) => format!("yara:{}:sources:{}", r.digest, library.digest),
                    None => format!("yara:{}", r.digest),
                };
                if !r.vars_digest.is_empty() {
                    id.push_str(":vars=");
                    id.push_str(&r.vars_digest);
                }
                if !r.tag_filter.is_empty() {
                    id.push_str(":tags=");
                    id.push_str(&r.tag_filter.join(","));
                }
                id
            }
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
                YaraScanner::Rules {
                    scanner,
                    tag_filter: &compiled.tag_filter,
                }
            }
        }
    }
}

fn rules_digest(rules: &yara_x::Rules) -> Result<(String, usize)> {
    let serialized = rules
        .serialize()
        .map_err(|e| anyhow::anyhow!("序列化编译后的 YARA 规则失败: {e}"))?;
    let weight_bytes = serialized.len().max(1);
    let mut hasher = Sha256::new();
    hasher.update(b"yara-x-rules\0");
    hasher.update(&serialized);
    Ok((format!("{:x}", hasher.finalize()), weight_bytes))
}

/// Reusable scanner state so a single `yara_x::Scanner` instance is shared
/// across all chunks, segments, VMAs, and VADs in one analysis run.
pub enum YaraScanner<'a> {
    Pattern(&'a Pattern),
    Rules {
        scanner: yara_x::Scanner<'a>,
        tag_filter: &'a [String],
    },
}

type SeenKey<'r> = (u64, &'r str, &'r str, &'r str);
type WindowScanOutput<'r> = (Vec<(SeenKey<'r>, YaraHit)>, Option<StopReason>);

impl<'r> YaraScanner<'r> {
    #[allow(clippy::too_many_arguments)]
    fn scan_buffer_emitting(
        &mut self,
        buffer: &[u8],
        base: u64,
        accept_start_below: Option<usize>,
        limit: usize,
        job: &Job,
        seen: &mut HashSet<SeenKey<'r>>,
        mut emitted: usize,
        mut emit: impl FnMut(SeenKey<'r>, YaraHit),
    ) -> Result<Option<StopReason>> {
        job.check()?;
        if buffer.is_empty() {
            return Ok(None);
        }
        if emitted >= limit {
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
                    let key = (address, "default", "pattern", "$pattern");
                    if !seen.insert(key) {
                        continue;
                    }
                    if emitted >= limit {
                        return Ok(Some(StopReason::HitLimit));
                    }
                    let stop = buffer.len().min(offset + CONTEXT);
                    emit(
                        key,
                        YaraHit {
                            address,
                            rule: "pattern".to_owned(),
                            component: "$pattern".to_owned(),
                            bytes: buffer.at(offset..stop)?.to_vec(),
                        },
                    );
                    emitted += 1;
                }
                Ok(None)
            }
            Self::Rules {
                scanner,
                tag_filter,
            } => {
                let results = match scanner.scan(buffer) {
                    Ok(results) => results,
                    Err(yara_x::ScanError::Timeout) => return Ok(Some(StopReason::Timeout)),
                    Err(error) => return Err(anyhow::anyhow!("YARA 扫描失败: {error}")),
                };
                for matched_rule in results.matching_rules() {
                    job.check()?;
                    if !tag_filter.is_empty()
                        && !matched_rule
                            .tags()
                            .any(|tag| tag_filter.iter().any(|wanted| wanted == tag.identifier()))
                    {
                        continue;
                    }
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
                            let key = (address, namespace, identifier, component);
                            if !seen.insert(key) {
                                continue;
                            }
                            if emitted >= limit {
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
                            emit(
                                key,
                                YaraHit {
                                    address,
                                    rule,
                                    component: component.to_owned(),
                                    bytes: buffer.at(offset..stop)?.to_vec(),
                                },
                            );
                            emitted += 1;
                        }
                    }
                    let cond_key = (base, namespace, identifier, "(condition)");
                    if !emitted_pattern && seen.insert(cond_key) {
                        if emitted >= limit {
                            return Ok(Some(StopReason::HitLimit));
                        }
                        let rule = if namespace == "default" {
                            identifier.to_owned()
                        } else {
                            format!("{namespace}:{identifier}")
                        };
                        let stop = buffer.len().min(CONTEXT);
                        emit(
                            cond_key,
                            YaraHit {
                                address: base,
                                rule,
                                component: "(condition)".to_owned(),
                                bytes: buffer.at(..stop)?.to_vec(),
                            },
                        );
                        emitted += 1;
                    }
                }
                Ok(None)
            }
        }
    }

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
        let initial = out.len();
        self.scan_buffer_emitting(
            buffer,
            base,
            accept_start_below,
            limit,
            job,
            seen,
            initial,
            |_, hit| out.push(hit),
        )
    }

    fn scan_window_local(
        &mut self,
        buffer: &[u8],
        base: u64,
        accept_start_below: Option<usize>,
        limit: usize,
        job: &Job,
    ) -> Result<WindowScanOutput<'r>> {
        let mut local_seen = HashSet::new();
        let mut local_hits = Vec::new();
        let stop = self.scan_buffer_emitting(
            buffer,
            base,
            accept_start_below,
            limit,
            job,
            &mut local_seen,
            0,
            |key, hit| local_hits.push((key, hit)),
        )?;
        Ok((local_hits, stop))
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
        YaraScanner::Rules { .. } => scan_region_rules::<CHUNK, OVERLAP>(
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

fn default_parallel_workers() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, MAX_PARALLEL_WORKERS)
}

/// Scan every captured physical segment of `image` with `spec`.
pub fn scan_physical(image: &Image, spec: &YaraSpec, job: &Job) -> Result<PhysicalScan> {
    scan_physical_with_workers::<CHUNK, OVERLAP>(
        image,
        spec,
        HIT_LIMIT,
        default_parallel_workers(),
        job,
    )
}

#[cfg(test)]
fn scan_physical_impl<const CHUNK_LEN: usize, const OVERLAP_LEN: usize>(
    image: &Image,
    spec: &YaraSpec,
    limit: usize,
    job: &Job,
) -> Result<PhysicalScan> {
    scan_physical_with_workers::<CHUNK_LEN, OVERLAP_LEN>(
        image,
        spec,
        limit,
        default_parallel_workers(),
        job,
    )
}

struct WindowTask {
    bytes: Vec<u8>,
    base: u64,
    accept_start_below: Option<usize>,
    read_bytes: u64,
}

fn scan_physical_with_workers<'r, const CHUNK_LEN: usize, const OVERLAP_LEN: usize>(
    image: &Image,
    spec: &'r YaraSpec,
    limit: usize,
    workers: usize,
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
    if limit == 0 {
        coverage.stop_reason = Some(StopReason::HitLimit.diagnostic());
        return Ok(PhysicalScan { hits, coverage });
    }

    let mut seen: HashSet<SeenKey<'r>> = HashSet::new();
    let mut buffer = Vec::new();
    let mut base = 0u64;
    let mut previous_end = None;
    let mut reported = 0u64;
    let mut unaccounted_read_bytes = 0u64;
    let mut scanner = spec.scanner();

    let batch_size = if workers > 1
        && matches!(spec, YaraSpec::Rules(_))
        && coverage.captured_bytes >= (CHUNK_LEN as u64).saturating_mul(2)
    {
        workers.min(MAX_PARALLEL_WORKERS)
    } else {
        1
    };
    let mut pending: Vec<WindowTask> = Vec::with_capacity(batch_size);

    let flush_pending = |pending: &mut Vec<WindowTask>,
                         scanner: &mut YaraScanner<'r>,
                         seen: &mut HashSet<SeenKey<'r>>,
                         hits: &mut Vec<YaraHit>,
                         coverage: &mut PhysicalCoverage|
     -> Result<bool> {
        if pending.is_empty() {
            return Ok(true);
        }
        job.check()?;
        if pending.len() == 1 {
            let Some(task) = pending.pop() else {
                return Ok(true);
            };
            coverage.scanned_bytes += task.read_bytes;
            if let Some(reason) = scanner.scan_buffer(
                &task.bytes,
                task.base,
                task.accept_start_below,
                limit,
                job,
                seen,
                hits,
            )? {
                coverage.stop_reason = Some(reason.diagnostic());
                return Ok(false);
            }
            return Ok(true);
        }
        let remaining = limit.saturating_sub(hits.len());
        if remaining == 0 {
            if let Some(first) = pending.first() {
                coverage.scanned_bytes += first.read_bytes;
            }
            pending.clear();
            coverage.stop_reason = Some(StopReason::HitLimit.diagnostic());
            return Ok(false);
        }
        let tasks = std::mem::take(pending);
        let batch_results: Vec<Result<WindowScanOutput<'r>>> = std::thread::scope(|scope| {
            let handles: Vec<_> = tasks
                .iter()
                .map(|task| {
                    scope.spawn(move || {
                        let mut local = spec.scanner();
                        local.scan_window_local(
                            &task.bytes,
                            task.base,
                            task.accept_start_below,
                            remaining,
                            job,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| anyhow::anyhow!("并行 YARA 扫描线程异常终止"))?
                })
                .collect()
        });
        for (task, result) in tasks.into_iter().zip(batch_results) {
            job.check()?;
            coverage.scanned_bytes += task.read_bytes;
            if hits.len() >= limit {
                coverage.stop_reason = Some(StopReason::HitLimit.diagnostic());
                return Ok(false);
            }
            let (window_hits, stop) = result?;
            for (key, hit) in window_hits {
                if !seen.insert(key) {
                    continue;
                }
                if hits.len() >= limit {
                    coverage.stop_reason = Some(StopReason::HitLimit.diagnostic());
                    return Ok(false);
                }
                hits.push(hit);
            }
            if let Some(reason) = stop {
                coverage.stop_reason = Some(reason.diagnostic());
                return Ok(false);
            }
        }
        Ok(true)
    };

    let flush_tail = |pending: &mut Vec<WindowTask>,
                      unaccounted_read_bytes: &mut u64,
                      scanner: &mut YaraScanner<'r>,
                      buffer: &mut Vec<u8>,
                      base: u64,
                      seen: &mut HashSet<SeenKey<'r>>,
                      hits: &mut Vec<YaraHit>,
                      coverage: &mut PhysicalCoverage|
     -> Result<bool> {
        if !flush_pending(pending, scanner, seen, hits, coverage)? {
            return Ok(false);
        }
        coverage.scanned_bytes += *unaccounted_read_bytes;
        *unaccounted_read_bytes = 0;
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
                &mut pending,
                &mut unaccounted_read_bytes,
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
                if !flush_pending(
                    &mut pending,
                    &mut scanner,
                    &mut seen,
                    &mut hits,
                    &mut coverage,
                )? {
                    break 'scan;
                }
                coverage.scanned_bytes += unaccounted_read_bytes;
                unaccounted_read_bytes = 0;
                coverage.read_failures += 1;
                if coverage.first_read_failure.is_none() {
                    coverage.first_read_failure = Some(format!(
                        "{position:#x}..{:#x}: {error:#}",
                        position + count as u64
                    ));
                }
                if !buffer.is_empty() {
                    if let Some(reason) = scanner
                        .scan_buffer(&buffer, base, None, limit, job, &mut seen, &mut hits)?
                    {
                        coverage.stop_reason = Some(reason.diagnostic());
                        break 'scan;
                    }
                    buffer.clear();
                }
                position += count as u64;
                base = position;
                continue;
            }
            unaccounted_read_bytes += count as u64;
            position += count as u64;

            while buffer.len() >= CHUNK_LEN + OVERLAP_LEN {
                let window_read_bytes = unaccounted_read_bytes;
                unaccounted_read_bytes = 0;
                if batch_size == 1 {
                    coverage.scanned_bytes += window_read_bytes;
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
                } else {
                    pending.push(WindowTask {
                        bytes: buffer.at(..CHUNK_LEN + OVERLAP_LEN)?.to_vec(),
                        base,
                        accept_start_below: Some(CHUNK_LEN),
                        read_bytes: window_read_bytes,
                    });
                }
                buffer.drain(..CHUNK_LEN);
                base = base
                    .checked_add(CHUNK_LEN as u64)
                    .context("物理扫描地址溢出")?;
                if batch_size > 1
                    && pending.len() >= batch_size
                    && !flush_pending(
                        &mut pending,
                        &mut scanner,
                        &mut seen,
                        &mut hits,
                        &mut coverage,
                    )?
                {
                    break 'scan;
                }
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
            &mut pending,
            &mut unaccounted_read_bytes,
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
    compile_library_sources_with_vars(sources, &BTreeMap::new(), job)
}

/// Build one scanner input from the selected sets with external variables and in-process compilation caching.
pub(crate) fn compile_library_sources_with_vars(
    sources: &[LibrarySources],
    vars: &BTreeMap<String, YaraVar>,
    job: &Job,
) -> Result<CompiledLibrary> {
    validate_yara_vars(vars)?;
    let vars_digest = yara_vars_digest(vars);
    let names = sources
        .iter()
        .map(|source| source.name.as_str())
        .collect::<Vec<_>>();
    let source_label = format!("规则库：{}", names.join("、"));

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
    let library_digest = format!("{:x}", manifest.finalize());
    let file_count = fingerprints.len();

    let cache_key = {
        let mut hasher = Sha256::new();
        hasher.update(b"zero-yara-compiled-library-v1\0");
        hasher.update(COMPILED_CACHE_VERSION.as_bytes());
        hasher.update(b"\0");
        hasher.update(library_digest.as_bytes());
        hasher.update(b"\0");
        hasher.update(vars_digest.as_bytes());
        hasher.update(b"\0");
        // Include absolute roots in the in-process compile key so warnings never cite stale paths
        // after a rule set is relocated, while keeping `library_digest` portable on disk.
        for set in sources {
            let root = set.root.as_os_str().as_encoded_bytes();
            hasher.update((root.len() as u64).to_le_bytes());
            hasher.update(root);
        }
        format!("{:x}", hasher.finalize())
    };
    job.check()?;
    if let Some(cached) = compiled_cache_get(&cache_key) {
        return Ok(CompiledLibrary {
            rule_count: cached.rule_count,
            warnings: cached.warnings,
            sha256: cached.digest.clone(),
            spec: YaraSpec::Rules(CompiledRules {
                rules: cached.rules,
                source: source_label,
                digest: cached.digest,
                file_count,
                library: Some(LibraryInput {
                    digest: library_digest,
                    sources: fingerprints,
                }),
                tag_filter: Vec::new(),
                vars_digest,
            }),
        });
    }

    let mut compiler = yara_x::Compiler::new();
    compiler.relaxed_re_syntax(true).enable_includes(false);
    define_yara_vars(&mut compiler, vars)?;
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
    let rules = Arc::new(compiler.build());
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
    let warnings: Vec<String> = rules
        .warnings()
        .iter()
        .map(|warning| format!("YARA 编译警告：{warning}"))
        .collect();
    let (sha256, weight_bytes) = rules_digest(&rules)?;
    compiled_cache_put(
        cache_key,
        CachedCompiled {
            rules: Arc::clone(&rules),
            digest: sha256.clone(),
            rule_count,
            warnings: warnings.clone(),
        },
        weight_bytes,
    );
    Ok(CompiledLibrary {
        rule_count,
        warnings,
        sha256: sha256.clone(),
        spec: YaraSpec::Rules(CompiledRules {
            rules,
            source: source_label,
            digest: sha256,
            file_count,
            library: Some(LibraryInput {
                digest: library_digest,
                sources: fingerprints,
            }),
            tag_filter: Vec::new(),
            vars_digest,
        }),
    })
}

fn meta_value_to_json(value: yara_x::MetaValue<'_>) -> serde_json::Value {
    match value {
        yara_x::MetaValue::Integer(v) => serde_json::Value::from(v),
        yara_x::MetaValue::Float(v) => serde_json::json!(v),
        yara_x::MetaValue::Bool(v) => serde_json::Value::from(v),
        yara_x::MetaValue::String(v) => serde_json::Value::from(v),
        yara_x::MetaValue::Bytes(v) => {
            let bytes: &[u8] = v.as_ref();
            match std::str::from_utf8(bytes) {
                Ok(s) => serde_json::Value::from(s),
                Err(_) => {
                    use std::fmt::Write as _;
                    let mut hex = String::with_capacity(4 + bytes.len() * 2);
                    hex.push_str("hex:");
                    for byte in bytes {
                        let _ = write!(&mut hex, "{byte:02x}");
                    }
                    serde_json::Value::from(hex)
                }
            }
        }
    }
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
        let Self::Rules(compiled) = self else {
            return Ok(());
        };
        job.check()?;
        let is_library = !self.library_sources().is_empty();
        if is_library {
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
        }
        let Some(rule_col) = result.columns.iter().position(|column| column == "Rule") else {
            return Ok(());
        };
        let matched_names: HashSet<&str> = result
            .rows
            .iter()
            .filter_map(|row| row.get(rule_col).map(String::as_str))
            .collect();
        if matched_names.is_empty() {
            return Ok(());
        }
        let mut metadata_map = serde_json::Map::new();
        for rule in compiled.rules.iter() {
            job.check()?;
            if metadata_map.len() >= MAX_RULE_METADATA_ENTRIES {
                break;
            }
            let ns = rule.namespace();
            let id = rule.identifier();
            let displayed = if is_library || ns != "default" {
                format!("{ns}:{id}")
            } else {
                id.to_owned()
            };
            if !matched_names.contains(displayed.as_str()) {
                continue;
            }
            let tags: Vec<String> = rule.tags().map(|tag| tag.identifier().to_owned()).collect();
            let mut meta = serde_json::Map::new();
            for (key, value) in rule.metadata() {
                let json_val = meta_value_to_json(value);
                match meta.get_mut(key) {
                    None => {
                        meta.insert(key.to_owned(), json_val);
                    }
                    Some(serde_json::Value::Array(items)) => {
                        items.push(json_val);
                    }
                    Some(existing) => {
                        let first = std::mem::replace(existing, serde_json::Value::Null);
                        *existing = serde_json::Value::Array(vec![first, json_val]);
                    }
                }
            }
            if tags.is_empty() && meta.is_empty() {
                continue;
            }
            let mut entry = serde_json::Map::new();
            if !tags.is_empty() {
                entry.insert("tags".into(), serde_json::json!(tags));
            }
            if !meta.is_empty() {
                entry.insert("meta".into(), serde_json::Value::Object(meta));
            }
            metadata_map.insert(displayed, serde_json::Value::Object(entry));
        }
        if !metadata_map.is_empty() {
            if !result.kernel_identity.is_object() {
                result.kernel_identity = serde_json::json!({});
            }
            if let Some(identity) = result.kernel_identity.as_object_mut() {
                identity.insert(
                    "yara_rule_metadata".into(),
                    serde_json::Value::Object(metadata_map),
                );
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
            tag_filter: Vec::new(),
            vars_digest: String::new(),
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
            tag_filter: Vec::new(),
            vars_digest: String::new(),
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

    #[test]
    fn yara_vars_parse_cli_and_evaluate_globals() {
        assert_eq!(
            YaraVar::parse_cli("flag=true").unwrap(),
            ("flag".into(), YaraVar::Bool(true))
        );
        assert_eq!(
            YaraVar::parse_cli("flag=false").unwrap(),
            ("flag".into(), YaraVar::Bool(false))
        );
        assert_eq!(
            YaraVar::parse_cli("limit=-42").unwrap(),
            ("limit".into(), YaraVar::Int(-42))
        );
        assert_eq!(
            YaraVar::parse_cli("tag=hello=world").unwrap(),
            ("tag".into(), YaraVar::String("hello=world".into()))
        );
        assert_eq!(
            YaraVar::parse_cli("forced_str=str:123").unwrap(),
            ("forced_str".into(), YaraVar::String("123".into()))
        );
        assert_eq!(
            YaraVar::parse_cli("forced_bool=bool:true").unwrap(),
            ("forced_bool".into(), YaraVar::Bool(true))
        );
        assert_eq!(
            YaraVar::parse_cli("forced_int=int:99").unwrap(),
            ("forced_int".into(), YaraVar::Int(99))
        );
        assert!(YaraVar::parse_cli("missing_equals").is_err());
        assert!(YaraVar::parse_cli("1bad=1").is_err());
        assert!(YaraVar::parse_cli("x=bool:yes").is_err());
        assert!(YaraVar::parse_cli("x=int:abc").is_err());

        let rule = r#"
            rule env_gated {
                strings:
                    $a = "SENTINEL"
                condition:
                    $a and enabled and threshold >= 10 and owner == "soc"
            }
        "#;
        let mut vars_pass = BTreeMap::new();
        vars_pass.insert("enabled".into(), YaraVar::Bool(true));
        vars_pass.insert("threshold".into(), YaraVar::Int(12));
        vars_pass.insert("owner".into(), YaraVar::String("soc".into()));
        let spec_pass = YaraSpec::from_rules_source_with_options(
            rule,
            &YaraCompileOptions {
                vars: vars_pass.clone(),
                tags: Vec::new(),
            },
        )
        .unwrap();

        let mut vars_fail = vars_pass;
        vars_fail.insert("threshold".into(), YaraVar::Int(5));
        let spec_fail = YaraSpec::from_rules_source_with_options(
            rule,
            &YaraCompileOptions {
                vars: vars_fail,
                tags: Vec::new(),
            },
        )
        .unwrap();

        assert_ne!(spec_pass.cache_identity(), spec_fail.cache_identity());
        assert!(spec_pass.cache_identity().contains(":vars="));

        let image = make_image(b"prefix SENTINEL suffix");
        let pass_hits = scan_physical(&image, &spec_pass, &Job::default()).unwrap();
        let fail_hits = scan_physical(&image, &spec_fail, &Job::default()).unwrap();
        assert_eq!(pass_hits.hits.len(), 1);
        assert_eq!(pass_hits.hits[0].rule, "env_gated");
        assert!(fail_hits.hits.is_empty());
    }

    #[test]
    fn yara_rule_metadata_and_tags_extracted_for_inline_and_library() -> Result<()> {
        let rule = r#"
            rule malware_hit : c2 critical {
                meta:
                    author = "zero"
                    severity = 9
                    score = 7.5
                    confirmed = true
                    ref = "T1055"
                    ref = "T1059"
                    raw_tag = "\xff\xfe"
                strings:
                    $a = "META_SENTINEL"
                condition:
                    $a
            }
            rule untouched : noise {
                meta:
                    author = "ignored"
                strings:
                    $b = "NOT_PRESENT"
                condition:
                    $b
            }
        "#;
        let spec = YaraSpec::from_rules_source(rule)?;
        let image = make_image(b"xxxx META_SENTINEL yyyy");
        let job = Job::default();
        let mut result =
            physical_results(&image, crate::plugin::Plugin::LinuxYarascan, &spec, &job)?;
        spec.annotate_library_result(&mut result, &job)?;

        let meta_map = result.kernel_identity["yara_rule_metadata"]
            .as_object()
            .expect("yara_rule_metadata must be populated");
        assert_eq!(meta_map.len(), 1);
        assert!(!meta_map.contains_key("untouched"));
        let entry = &meta_map["malware_hit"];
        assert_eq!(entry["tags"], serde_json::json!(["c2", "critical"]));
        assert_eq!(entry["meta"]["author"], "zero");
        assert_eq!(entry["meta"]["severity"], 9);
        assert_eq!(entry["meta"]["score"], 7.5);
        assert_eq!(entry["meta"]["confirmed"], true);
        assert_eq!(entry["meta"]["ref"], serde_json::json!(["T1055", "T1059"]));
        assert_eq!(entry["meta"]["raw_tag"], "hex:fffe");

        // Verify namespace-prefixed library rule (`default:malware_hit`) aligns with Row Rule column.
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let file = dir.path().join("meta.yar");
        std::fs::write(&file, rule)?;
        crate::yara_library::add(&cache, "default", &file)?;
        let (lib_spec, _) = crate::yara_library::compile(
            &cache,
            &crate::yara_library::YaraLibrarySelection::AllEnabled,
            false,
            &job,
        )?;
        let mut lib_result = physical_results(
            &image,
            crate::plugin::Plugin::LinuxYarascan,
            &lib_spec,
            &job,
        )?;
        lib_spec.annotate_library_result(&mut lib_result, &job)?;
        assert_eq!(lib_result.rows[0][1], "default:malware_hit");
        let lib_entry = &lib_result.kernel_identity["yara_rule_metadata"]["default:malware_hit"];
        assert_eq!(lib_entry["tags"], serde_json::json!(["c2", "critical"]));
        assert_eq!(lib_entry["meta"]["author"], "zero");
        Ok(())
    }

    #[test]
    fn yara_tag_filter_skips_unmatched_rules_without_consuming_hit_limit() {
        let rule = r#"
            rule noisy : noise {
                strings: $n = "AA"
                condition: $n
            }
            rule target_rule : c2 loader {
                strings: $t = "TARGET"
                condition: $t
            }
        "#;
        let unfiltered = YaraSpec::from_rules_source(rule).unwrap();
        let filtered = YaraSpec::from_rules_source_with_options(
            rule,
            &YaraCompileOptions {
                vars: BTreeMap::new(),
                tags: vec!["loader".into(), "other".into()],
            },
        )
        .unwrap();
        assert_ne!(unfiltered.cache_identity(), filtered.cache_identity());
        assert!(filtered.cache_identity().ends_with(":tags=loader,other"));

        // Payload has many noisy matches before TARGET; with limit=1 only tag-filtered scan sees TARGET.
        let mut payload = b"AAAAAAAAAAAAAAAA".to_vec();
        payload.extend_from_slice(b"TARGET");
        let image = make_image(&payload);

        let scan_filtered =
            scan_physical_impl::<64, 8>(&image, &filtered, 1, &Job::default()).unwrap();
        assert_eq!(scan_filtered.hits.len(), 1);
        assert_eq!(scan_filtered.hits[0].rule, "target_rule");
        assert!(scan_filtered.coverage.stop_reason.is_none());

        let scan_unfiltered =
            scan_physical_impl::<64, 8>(&image, &unfiltered, 1, &Job::default()).unwrap();
        assert_eq!(scan_unfiltered.hits[0].rule, "noisy");
        assert!(scan_unfiltered.coverage.stop_reason.is_some());
    }

    #[test]
    fn compiled_rules_lru_cache_reuses_identical_inputs_and_skips_includes() -> Result<()> {
        // Inline cache hit & var miss.
        let unique_inline =
            r#"rule cache_probe_inline_unique_2026 { strings: $a = "C1" condition: $a }"#;
        let before = compiled_cache_hits();
        let _ = YaraSpec::from_rules_source(unique_inline)?;
        let _ = YaraSpec::from_rules_source(unique_inline)?;
        assert!(
            compiled_cache_hits() > before,
            "identical inline rule should hit in-process compiled cache"
        );

        // File rule without include hits cache; file rule with include bypasses cache so updated include is picked up.
        let dir = tempfile::tempdir()?;
        let standalone = dir.path().join("standalone.yar");
        std::fs::write(
            &standalone,
            r#"rule cache_probe_file_unique_2026 { strings: $a = "FILE_CACHE" condition: $a }"#,
        )?;
        let before_file = compiled_cache_hits();
        let _ = YaraSpec::from_rules_path(&standalone)?;
        let _ = YaraSpec::from_rules_path(&standalone)?;
        assert!(
            compiled_cache_hits() > before_file,
            "identical file rule without includes should hit compiled cache"
        );

        let inc_target = dir.path().join("dep.inc");
        let main_inc = dir.path().join("with_inc.yar");
        std::fs::write(
            &inc_target,
            r#"rule inc_dep { strings: $a = "INC_V1" condition: $a }"#,
        )?;
        std::fs::write(&main_inc, "include \"dep.inc\"\n")?;
        let spec_v1 = YaraSpec::from_rules_path(&main_inc)?;
        std::fs::write(
            &inc_target,
            r#"rule inc_dep { strings: $a = "INC_V2" condition: $a }"#,
        )?;
        let spec_v2 = YaraSpec::from_rules_path(&main_inc)?;
        assert_ne!(
            spec_v1.cache_identity(),
            spec_v2.cache_identity(),
            "rules with include must not serve stale cached compilation when included file changes"
        );

        // Library cache hit.
        let cache = dir.path().join("cache");
        let lib_file = dir.path().join("lib_cache.yar");
        std::fs::write(
            &lib_file,
            r#"rule cache_probe_lib_unique_2026 { strings: $a = "LIB_CACHE" condition: $a }"#,
        )?;
        crate::yara_library::add(&cache, "cacheset", &lib_file)?;
        let job = Job::default();
        let before_lib = compiled_cache_hits();
        let _ = crate::yara_library::compile(
            &cache,
            &crate::yara_library::YaraLibrarySelection::AllEnabled,
            false,
            &job,
        )?;
        let _ = crate::yara_library::compile(
            &cache,
            &crate::yara_library::YaraLibrarySelection::AllEnabled,
            false,
            &job,
        )?;
        assert!(
            compiled_cache_hits() > before_lib,
            "identical library compilation should hit compiled cache"
        );
        Ok(())
    }

    #[test]
    fn parallel_physical_scan_matches_serial_exactly() {
        let spec = YaraSpec::from_rules_source(
            r#"
            rule alpha { strings: $a = "BOUNDARY_HIT" condition: $a }
            rule beta { strings: $b = "BETA_MARK" condition: $b }
            "#,
        )
        .unwrap();

        // Multi-chunk image spanning 10 chunks with hits inside chunks and across 16-byte boundaries.
        let mut bytes = vec![0u8; 160];
        bytes[2..14].copy_from_slice(b"BOUNDARY_HIT");
        bytes[12..24].copy_from_slice(b"BOUNDARY_HIT"); // spans chunk 0/1 boundary at 16
        bytes[28..37].copy_from_slice(b"BETA_MARK"); // spans chunk 1/2 boundary at 32
        bytes[44..56].copy_from_slice(b"BOUNDARY_HIT"); // spans chunk 2/3 boundary at 48
        bytes[75..84].copy_from_slice(b"BETA_MARK"); // spans chunk 4/5 boundary at 80
        bytes[120..132].copy_from_slice(b"BOUNDARY_HIT");
        bytes[148..157].copy_from_slice(b"BETA_MARK");
        let image = make_image(&bytes);

        let serial =
            scan_physical_with_workers::<16, 12>(&image, &spec, HIT_LIMIT, 1, &Job::default())
                .unwrap();
        let parallel =
            scan_physical_with_workers::<16, 12>(&image, &spec, HIT_LIMIT, 4, &Job::default())
                .unwrap();
        assert_eq!(parallel.hits, serial.hits);
        assert_eq!(parallel.coverage, serial.coverage);
        assert!(serial.hits.len() >= 6);

        // HitLimit truncation must also be identical in deterministic window order,
        // including exact-window-fill boundaries and `coverage.scanned_bytes`.
        for limit in [0, 1, 2, 3, 4, 5, 6, 7] {
            let s = scan_physical_with_workers::<16, 12>(&image, &spec, limit, 1, &Job::default())
                .unwrap();
            let p = scan_physical_with_workers::<16, 12>(&image, &spec, limit, 4, &Job::default())
                .unwrap();
            assert_eq!(p.hits, s.hits, "limit={limit}");
            assert_eq!(p.coverage, s.coverage, "limit={limit}");
        }

        // Cancelled job must abort parallel scan immediately.
        let cancelled = Job::default();
        cancelled
            .cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            scan_physical_with_workers::<16, 12>(&image, &spec, HIT_LIMIT, 4, &cancelled).is_err()
        );
    }

    #[test]
    fn compiled_cache_keys_library_by_root_for_warning_origins() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root_a = dir.path().join("root_a");
        let root_b = dir.path().join("root_b");
        std::fs::create_dir_all(&root_a)?;
        std::fs::create_dir_all(&root_b)?;
        let rule = r#"
            rule warn_origin_probe_2026 {
                strings:
                    $slow = /a.*b/
                condition:
                    $slow
            }
        "#;
        let file_a = root_a.join("warn.yar");
        let file_b = root_b.join("warn.yar");
        std::fs::write(&file_a, rule)?;
        std::fs::write(&file_b, rule)?;

        let cache_a = dir.path().join("cache_a");
        let cache_b = dir.path().join("cache_b");
        crate::yara_library::add(&cache_a, "warnset", &file_a)?;
        crate::yara_library::add(&cache_b, "warnset", &file_b)?;
        let job = Job::default();

        let compiled_a = crate::yara_library::compile_with_manifest(
            &cache_a,
            &crate::yara_library::YaraLibrarySelection::AllEnabled,
            &BTreeMap::new(),
            &[],
            false,
            &job,
        )?;
        let compiled_b = crate::yara_library::compile_with_manifest(
            &cache_b,
            &crate::yara_library::YaraLibrarySelection::AllEnabled,
            &BTreeMap::new(),
            &[],
            false,
            &job,
        )?;
        assert_eq!(
            compiled_a.0.cache_identity(),
            compiled_b.0.cache_identity(),
            "portable disk cache identity must stay identical across roots"
        );
        if let Some(first_b) = compiled_b.1.first() {
            assert!(
                !first_b.contains("root_a"),
                "in-process cache must not leak stale warning path from root_a: {first_b}"
            );
        }
        Ok(())
    }
}
