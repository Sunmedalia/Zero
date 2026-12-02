use crate::bytes::{Checked as _, JsonKey as _};
use crate::{Job, image::Image};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
    sync::RwLock,
};

pub(crate) mod http;
mod network;
pub use network::GithubAccess;
use network::fetch_github;

pub struct Isf {
    pub slide: std::sync::atomic::AtomicU64,
    /// Validated x86_64 5-level paging (LA57) mode discovered for this kernel.
    pub x86_la57: std::sync::atomic::AtomicBool,
    pub(crate) validation_diagnostics: RwLock<Vec<String>>,
    /// Field layouts are memoized on first lookup; mutate `user_types` only before reading.
    pub data: Value,
    pub label: String,
    pub digest: String,
    pub banner: Vec<u8>,
    pub locations: Vec<u64>,
    pub(crate) layouts: LayoutCache,
}
/// Resolved placement of one (possibly dotted or anonymous-member) field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub offset: u64,
    pub size: u64,
    /// `(bit_position, bit_length)` exactly as the ISF states them, for bitfields.
    pub bits: Option<(Option<u64>, Option<u64>)>,
}
impl Layout {
    /// Width in bytes of the integer that holds this field.
    pub fn width(&self) -> Result<usize> {
        usize::try_from(self.size).context("ISF 字段过大")
    }
    /// The field's value from the little-endian integer read at its offset:
    /// bitfields are extracted and bounds-checked against that integer.
    pub fn decode(&self, raw: u64) -> Result<u64> {
        let Some((position, length)) = self.bits else {
            return Ok(raw);
        };
        let position = position.context("ISF bit position 无效")?;
        let length = length.context("ISF bit length 无效")?;
        let storage = self.size.saturating_mul(8).min(64);
        ensure!(
            length > 0
                && position
                    .checked_add(length)
                    .is_some_and(|end| end <= storage),
            "ISF 位域越界"
        );
        Ok((raw >> position) & (u64::MAX >> (64 - length)))
    }
}
/// FxHash: layout keys are short structure/field names chosen by the caller,
/// not attacker-sized input, so SipHash's DoS resistance buys nothing on this
/// per-field-read path.
#[derive(Default, Clone, Copy)]
pub(crate) struct FastHasher(u64);
impl std::hash::Hasher for FastHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            self.add(u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8])));
        }
        for &byte in chunks.remainder() {
            self.add(u64::from(byte));
        }
    }
    fn write_u8(&mut self, value: u8) {
        self.add(u64::from(value));
    }
    fn write_usize(&mut self, value: usize) {
        self.add(value as u64);
    }
    fn write_u64(&mut self, value: u64) {
        self.add(value);
    }
    fn finish(&self) -> u64 {
        self.0
    }
}
impl FastHasher {
    fn add(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
}
type FastMap<K, V> = std::collections::HashMap<K, V, std::hash::BuildHasherDefault<FastHasher>>;
/// structure -> field -> layout; only successful resolutions are kept so
/// errors keep their full context chain.
#[derive(Default)]
pub(crate) struct LayoutCache(RwLock<FastMap<String, FastMap<String, Layout>>>);
impl Isf {
    /// Kernel validation warnings; a poisoned lock still holds a complete value.
    pub(crate) fn diagnostics(&self) -> Vec<String> {
        self.validation_diagnostics
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    pub(crate) fn set_diagnostics(&self, diagnostics: Vec<String>) {
        *self
            .validation_diagnostics
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = diagnostics;
    }
    pub fn parse(bytes: &[u8], label: String) -> Result<Self> {
        let data: Value = serde_json::from_slice(bytes).context("ISF JSON 解析失败")?;
        ensure!(
            data.key("base_types")["pointer"].key("size").as_u64() == Some(8)
                || (data.key("metadata")["windows"].key("pdb").is_object()
                    && data.key("base_types")["pointer"].key("size").as_u64() == Some(4)),
            "仅支持 64 位 ISF"
        );
        let banner = if data.key("metadata")["windows"].key("pdb").is_object() {
            let p = data.key("metadata")["windows"].key("pdb");
            let (Some(database), Some(guid), Some(age)) = (
                p["database"].as_str(),
                p["GUID"].as_str(),
                p["age"].as_u64(),
            ) else {
                bail!("Windows ISF PDB 身份不完整");
            };
            format!("Windows PDB {database} {guid} age {age}\0").into_bytes()
        } else {
            let encoded = data.key("symbols")["linux_banner"]
                .key("constant_data")
                .as_str()
                .context("ISF 缺少完整 linux_banner constant_data")?;
            let banner = STANDARD.decode(encoded)?;
            ensure!(
                banner.starts_with(b"Linux version ")
                    && banner.last() == Some(&0)
                    && banner.len() <= 65536
                    && !banner.at(..banner.len() - 1)?.contains(&0),
                "ISF banner 无效或不完整"
            );
            banner
        };
        let windows = data.key("metadata")["windows"].key("pdb").is_object();
        let isf = Self {
            slide: std::sync::atomic::AtomicU64::new(0),
            x86_la57: std::sync::atomic::AtomicBool::new(false),
            validation_diagnostics: RwLock::default(),
            data,
            label,
            digest: format!("{:x}", Sha256::digest(bytes)),
            banner,
            locations: Vec::new(),
            layouts: LayoutCache::default(),
        };
        if windows {
            crate::windows_symbols::PdbIdentity::from_isf(&isf)?;
            crate::windows::Architecture::from_isf(&isf)?;
        }
        Ok(isf)
    }
    /// Banner of an ISF whose full `parse` is certain to succeed, read without
    /// building the JSON tree. `None` means "parse it fully": Windows ISFs,
    /// any shape the probe cannot type, and every input `parse` would reject,
    /// so callers keep the exact errors and results of the full parse.
    pub(crate) fn probe_linux_banner(bytes: &[u8]) -> Option<Vec<u8>> {
        use serde::Deserialize;
        use serde::de::IgnoredAny;
        #[derive(Deserialize)]
        struct Probe {
            #[serde(default)]
            base_types: Option<BaseTypes>,
            #[serde(default)]
            metadata: Option<Metadata>,
            #[serde(default)]
            symbols: Option<Symbols>,
        }
        #[derive(Deserialize)]
        struct BaseTypes {
            #[serde(default)]
            pointer: Option<Size>,
        }
        #[derive(Deserialize)]
        struct Size {
            #[serde(default)]
            size: Option<u64>,
        }
        #[derive(Deserialize)]
        struct Metadata {
            #[serde(default)]
            windows: Option<IgnoredAny>,
        }
        #[derive(Deserialize)]
        struct Symbols {
            #[serde(default)]
            linux_banner: Option<Banner>,
        }
        #[derive(Deserialize)]
        struct Banner {
            #[serde(default)]
            constant_data: Option<String>,
        }
        let probe: Probe = serde_json::from_slice(bytes).ok()?;
        // Any windows metadata, even malformed, takes the full path.
        if probe.metadata.is_some_and(|m| m.windows.is_some()) {
            return None;
        }
        if probe.base_types?.pointer?.size? != 8 {
            return None;
        }
        let banner = STANDARD
            .decode(probe.symbols?.linux_banner?.constant_data?)
            .ok()?;
        (banner.starts_with(b"Linux version ")
            && banner.last() == Some(&0)
            && banner.len() <= 65536
            && !banner.get(..banner.len() - 1)?.contains(&0))
        .then_some(banner)
    }
    /// Identity and converter version of a Windows ISF whose full `parse` is
    /// certain to succeed, read without building the JSON tree. Returns `None`
    /// for Linux ISFs and any malformed/unusual shape so callers fall through
    /// to `Isf::parse` and keep exact errors.
    pub(crate) fn probe_windows_identity(
        bytes: &[u8],
    ) -> Option<(crate::windows_symbols::PdbIdentity, Option<String>)> {
        use serde::Deserialize;
        #[derive(Deserialize)]
        struct Probe {
            #[serde(default)]
            base_types: Option<BaseTypes>,
            #[serde(default)]
            metadata: Option<Metadata>,
        }
        #[derive(Deserialize)]
        struct BaseTypes {
            #[serde(default)]
            pointer: Option<Size>,
        }
        #[derive(Deserialize)]
        struct Size {
            #[serde(default)]
            size: Option<u64>,
        }
        #[derive(Deserialize)]
        struct Metadata {
            #[serde(default)]
            windows: Option<WindowsMeta>,
            #[serde(default)]
            zero: Option<ZeroMeta>,
        }
        #[derive(Deserialize)]
        struct ZeroMeta {
            #[serde(default)]
            converter: Option<serde_json::Value>,
        }
        #[derive(Deserialize)]
        struct WindowsMeta {
            #[serde(default)]
            pdb: Option<PdbMeta>,
            #[serde(default)]
            pe: Option<PeMeta>,
        }
        #[derive(Deserialize)]
        struct PdbMeta {
            #[serde(default)]
            database: Option<String>,
            #[serde(rename = "GUID", default)]
            guid: Option<String>,
            #[serde(default)]
            age: Option<u64>,
            #[serde(default)]
            machine_type: Option<u64>,
        }
        #[derive(Deserialize)]
        struct PeMeta {
            #[serde(default)]
            machine_type: Option<u64>,
        }
        let probe: Probe = serde_json::from_slice(bytes).ok()?;
        let width = probe.base_types?.pointer?.size?;
        if !matches!(width, 4 | 8) {
            return None;
        }
        let metadata = probe.metadata?;
        let windows = metadata.windows?;
        let pdb = windows.pdb?;
        let pdb_machine = pdb.machine_type.filter(|v| *v != 0);
        let pe_machine = windows
            .pe
            .and_then(|pe| pe.machine_type)
            .filter(|v| *v != 0);
        if pdb_machine.is_some() && pe_machine.is_some() && pdb_machine != pe_machine {
            return None;
        }
        let expected_width = match pe_machine.or(pdb_machine) {
            Some(0x14c) => 4,
            Some(0x8664 | 0xaa64) => 8,
            None => width,
            _ => return None,
        };
        if width != expected_width {
            return None;
        }
        let identity = crate::windows_symbols::PdbIdentity {
            name: pdb.database?.to_ascii_lowercase(),
            guid: pdb.guid?.replace('-', "").to_ascii_uppercase(),
            age: u32::try_from(pdb.age?).ok()?,
        };
        identity.url().ok()?;
        let converter = match metadata.zero.and_then(|z| z.converter) {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(version)) => Some(version),
            Some(_) => return None,
        };
        Some((identity, converter))
    }
    pub fn is_windows(&self) -> bool {
        self.data.key("metadata")["windows"].key("pdb").is_object()
    }
    pub fn address(&self, name: &str) -> Result<u64> {
        Ok(self
            .raw_address(name)?
            .wrapping_add(self.slide.load(std::sync::atomic::Ordering::Relaxed)))
    }
    pub fn raw_address(&self, name: &str) -> Result<u64> {
        self.data.key("symbols")[name]
            .key("address")
            .as_u64()
            .with_context(|| format!("ISF 缺少符号 {name}"))
    }
    /// Size of a typed global, without inferring its type from its name/address.
    pub fn symbol_size(&self, name: &str) -> Result<u64> {
        self.raw_address(name)?;
        let symbol = &self.data.key("symbols")[name];
        ensure!(symbol["type_conflict"] != true, "ISF 符号类型冲突: {name}");
        let size = self.type_size(
            symbol
                .get("type")
                .with_context(|| format!("ISF 缺少符号类型 {name}"))?,
        )?;
        ensure!(size > 0, "ISF 符号类型为空: {name}");
        Ok(size)
    }
    fn resolved_field<'a>(
        &'a self,
        structure: &str,
        field: &str,
        depth: usize,
    ) -> Result<(u64, &'a Value)> {
        ensure!(depth < 32, "ISF 匿名结构循环或嵌套过深");
        if let Some((first, rest)) = field.split_once('.') {
            let (offset, f) = self.resolved_field(structure, first, depth + 1)?;
            let (inner, f) = self.resolved_field(
                f["type"].key("name").as_str().context("ISF 嵌套类型无效")?,
                rest,
                depth + 1,
            )?;
            return Ok((offset.checked_add(inner).context("ISF offset 溢出")?, f));
        }
        let fields = self.data.key("user_types")[structure]
            .key("fields")
            .as_object()
            .context("ISF 结构缺失")?;
        if let Some(f) = fields.get(field) {
            let offset = f["offset"].as_u64().context("ISF offset 无效")?;
            let size = self.data.key("user_types")[structure]
                .key("size")
                .as_u64()
                .context("ISF 结构 size 无效")?;
            let length = self.type_size(&f["type"])?;
            ensure!(
                offset.checked_add(length).is_some_and(|end| end <= size),
                "ISF 字段越界 {structure}.{field}"
            );
            return Ok((offset, f));
        }
        let mut found = None;
        for (name, f) in fields {
            if name.starts_with("unnamed_field_")
                && matches!(f["type"].key("kind").as_str(), Some("union" | "struct"))
                && let Some(ty) = f["type"].key("name").as_str()
                && let Ok((offset, leaf)) = self.resolved_field(ty, field, depth + 1)
            {
                ensure!(found.is_none(), "ISF 匿名字段歧义 {structure}.{field}");
                found = Some((
                    f["offset"]
                        .as_u64()
                        .context("匿名字段 offset 无效")?
                        .checked_add(offset)
                        .context("ISF offset 溢出")?,
                    leaf,
                ));
            }
        }
        found.with_context(|| format!("ISF 缺少字段 {structure}.{field}"))
    }
    pub fn field(&self, structure: &str, field: &str) -> Result<&Value> {
        Ok(self.resolved_field(structure, field, 0)?.1)
    }
    /// Whether `structure.field` resolves.
    ///
    /// Deliberately not memoized: `data` is public and callers rewrite it to
    /// model another kernel, so a cached answer can outlive the structure it
    /// described. The callers that need this in a loop hoist the probe out of
    /// the loop instead.
    pub fn has_field(&self, structure: &str, field: &str) -> bool {
        self.field(structure, field).is_ok()
    }
    pub fn type_size(&self, ty: &Value) -> Result<u64> {
        let name = || ty["name"].as_str().context("ISF type name 无效");
        match ty["kind"].as_str() {
            Some("pointer") => {
                let width = self.data.key("base_types")["pointer"]
                    .key("size")
                    .as_u64()
                    .unwrap_or(8);
                ensure!(matches!(width, 4 | 8), "ISF pointer size 无效");
                Ok(width)
            }
            Some("array") => ty["count"]
                .as_u64()
                .context("ISF array count 无效")?
                .checked_mul(if ty.get("subtype").is_some() {
                    self.type_size(&ty["subtype"])?
                } else {
                    1
                })
                .context("ISF array size 溢出"),
            Some("base") => self.data.key("base_types")[name()?]
                .key("size")
                .as_u64()
                .context("ISF base size 无效"),
            Some("struct" | "union") => self.data.key("user_types")[name()?]
                .key("size")
                .as_u64()
                .context("ISF structure size 无效"),
            Some("enum") => self.data.key("enums")[name()?]
                .key("size")
                .as_u64()
                .context("ISF enum size 无效"),
            Some("bitfield") => self.type_size(&ty["type"]),
            _ => bail!("不支持 ISF 字段类型: {ty}"),
        }
    }
    /// Offset, width and bitfield placement of a field, bounds-checked against
    /// the outer structure. Resolved once per (structure, field).
    pub fn layout(&self, structure: &str, field: &str) -> Result<Layout> {
        if let Some(layout) = self
            .layouts
            .0
            .read()
            .ok()
            .and_then(|cache| cache.get(structure)?.get(field).copied())
        {
            return Ok(layout);
        }
        let (offset, f) = self.resolved_field(structure, field, 0)?;
        let size = self.data.key("user_types")[structure]
            .key("size")
            .as_u64()
            .context("ISF 结构 size 无效")?;
        let length = self.type_size(&f["type"])?;
        ensure!(
            offset.checked_add(length).is_some_and(|end| end <= size),
            "ISF 字段越界 {structure}.{field}"
        );
        let ty = &f["type"];
        let layout = Layout {
            offset,
            size: length,
            bits: (ty["kind"] == "bitfield")
                .then(|| (ty["bit_position"].as_u64(), ty["bit_length"].as_u64())),
        };
        if let Ok(mut cache) = self.layouts.0.write() {
            cache
                .entry(structure.to_owned())
                .or_default()
                .insert(field.to_owned(), layout);
        }
        Ok(layout)
    }
    /// Drop every memoized layout and field-presence answer.
    ///
    /// Callers may edit `data` to model a different kernel, so both caches must
    /// be invalidated together or a stale probe silently changes behaviour.
    pub fn invalidate_layouts(&mut self) {
        if let Ok(cache) = self.layouts.0.get_mut() {
            cache.clear();
        }
    }
    pub fn offset(&self, structure: &str, field: &str) -> Result<u64> {
        Ok(self.layout(structure, field)?.offset)
    }
    pub fn size(&self, structure: &str, field: &str) -> Result<usize> {
        self.layout(structure, field)?.width()
    }
}
fn read_stream(mut r: impl Read, job: &Job) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut buffer = [0; 65536];
    loop {
        job.check()?;
        let n = r.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        ensure!(data.len() + n <= 256 * 1024 * 1024, "ISF 超过 256 MiB 限制");
        data.extend_from_slice(buffer.at(..n)?);
    }
    Ok(data)
}
pub(crate) fn decode(r: impl Read, name: &str, job: &Job) -> Result<Vec<u8>> {
    if name.ends_with(".xz") {
        read_stream(xz2::read::XzDecoder::new(r), job)
    } else {
        read_stream(r, job)
    }
}
/// Decode every ISF under `path` in sorted order, handing each to `each` as
/// soon as it is decompressed so only one decoded ISF is resident at a time.
pub(crate) fn visit(
    path: &Path,
    job: &Job,
    each: &mut dyn FnMut(String, Vec<u8>) -> Result<()>,
) -> Result<()> {
    job.check()?;
    if path.is_dir() {
        let mut entries = fs::read_dir(path)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.path());
        for e in entries {
            if !e.file_type()?.is_symlink()
                && !e.file_name().to_string_lossy().ends_with(".source.json")
            {
                visit(&e.path(), job, each)?;
            }
        }
    } else {
        let name = path.to_string_lossy().into_owned();
        if name.ends_with(".zip") {
            let mut z = zip::ZipArchive::new(File::open(path)?)?;
            for index in 0..z.len() {
                job.check()?;
                let member = z.by_index(index)?;
                let entry = member.name()?.into_owned();
                if entry.ends_with(".json") || entry.ends_with(".json.xz") {
                    let bytes = decode(member, &entry, job)?;
                    each(format!("{name}::{entry}"), bytes)?;
                }
            }
        } else if name.ends_with(".json") || name.ends_with(".json.xz") {
            each(name.clone(), decode(File::open(path)?, &name, job)?)?;
        } else {
            ensure!(path.exists(), "符号路径不存在: {}", path.display());
        }
    }
    Ok(())
}
fn collect(path: &Path, job: &Job, out: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    visit(path, job, &mut |name, bytes| {
        out.push((name, bytes));
        Ok(())
    })
}
pub fn inspect(path: &Path, job: &Job) -> Result<Vec<Isf>> {
    let mut entries = Vec::new();
    collect(path, job, &mut entries)?;
    ensure!(!entries.is_empty(), "符号路径不含 ISF");
    let mut parsed = Vec::new();
    for (name, bytes) in entries {
        job.check()?;
        parsed.push(Isf::parse(&bytes, name)?);
    }
    Ok(parsed)
}
pub fn matching(path: &Path, image: &Image, job: &Job) -> Result<Vec<Isf>> {
    if image.banners(job)?.is_empty() && !image.windows_candidates(job)?.is_empty() {
        return crate::windows_symbols::resolve(
            path,
            image,
            Path::new("/nonexistent-zero-cache"),
            false,
            job,
        );
    }
    job.report("读取本地 ISF");
    let banners = image.banners(job)?;
    let mut seen = 0usize;
    let mut matches = Vec::new();
    let mut issues = Vec::new();
    // Each entry is judged as it is decoded; a decode error still fails the
    // whole call exactly as collecting everything first did.
    visit(path, job, &mut |name, bytes| {
        job.check()?;
        seen += 1;
        if let Some(banner) = Isf::probe_linux_banner(&bytes)
            && !banners.iter().any(|(_, known)| *known == banner)
        {
            // Parses cleanly and cannot match: skip building its JSON tree.
            return Ok(());
        }
        match Isf::parse(&bytes, name.clone()) {
            Ok(mut isf) => {
                job.report(format!("匹配符号 {name}"));
                isf.locations = banners
                    .iter()
                    .filter(|(_, bytes)| bytes == &isf.banner)
                    .map(|(p, _)| *p)
                    .collect();
                if !isf.locations.is_empty() {
                    matches.push(isf);
                }
            }
            Err(e) => issues.push(format!("{name}: {e}")),
        }
        Ok(())
    })?;
    ensure!(seen > 0, "符号路径不含 JSON / JSON.XZ / ZIP ISF");
    ensure!(
        !matches.is_empty(),
        "完整内核 banner 与本地符号不匹配。{}",
        issues.join("; ")
    );
    Ok(matches)
}

#[derive(Default)]
pub struct LocalMatches {
    pub matched: std::collections::HashMap<std::path::PathBuf, Vec<String>>,
    pub diagnostics: Vec<String>,
}
/// Compare full banners only; page-table validation still happens during analysis.
pub fn match_local_files(
    paths: &[std::path::PathBuf],
    image: &Image,
    job: &Job,
) -> Result<LocalMatches> {
    let banners = image.banners(job)?;
    let windows = if banners.is_empty() {
        image
            .windows_candidates(job)?
            .iter()
            .map(|c| c.pdb.clone())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let mut report = LocalMatches::default();
    let mut seen = std::collections::HashSet::new();
    for path in paths {
        job.check()?;
        let mut path_matches = Vec::new();
        let mut path_diagnostics = Vec::new();
        let mut path_digests = Vec::new();
        let result = visit(path, job, &mut |label, bytes| {
            job.check()?;
            if let Some(banner) = Isf::probe_linux_banner(&bytes)
                && !banners.iter().any(|(_, known)| *known == banner)
            {
                return Ok(());
            }
            if let Some((identity, _)) = Isf::probe_windows_identity(&bytes)
                && !windows.contains(&identity)
            {
                return Ok(());
            }
            match Isf::parse(&bytes, label.clone()) {
                Ok(isf)
                    if (banners.iter().any(|(_, banner)| *banner == isf.banner)
                        || (isf.is_windows()
                            && crate::windows_symbols::PdbIdentity::from_isf(&isf)
                                .is_ok_and(|p| windows.contains(&p)))) =>
                {
                    path_digests.push((isf.digest, label));
                }
                Ok(_) => (),
                Err(error) => path_diagnostics.push(format!("{label}: {error:#}")),
            }
            Ok(())
        });
        if let Err(error) = result {
            job.check()?;
            report
                .diagnostics
                .push(format!("{}: {error:#}", path.display()));
            continue;
        }
        for (digest, label) in path_digests {
            if seen.insert(digest) {
                path_matches.push(label);
            }
        }
        if !path_matches.is_empty() {
            report
                .matched
                .entry(path.clone())
                .or_default()
                .extend(path_matches);
        }
        report.diagnostics.extend(path_diagnostics);
        job.report(format!(
            "本地匹配：{} 个文件匹配 · {}",
            report.matched.len(),
            path.display()
        ));
    }
    Ok(report)
}
/// Default symbol repository; settings may name another GitHub repository.
pub const REPOSITORY: &str = "https://github.com/Abyss-W4tcher/volatility3-symbols";
const DEFAULT_RAW: &str =
    "https://raw.githubusercontent.com/Abyss-W4tcher/volatility3-symbols/master/";
/// A GitHub symbol repository laid out like the default one: an index at
/// `banners/banners_plain.json` on a branch, ISFs as files or release assets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repository {
    /// `https://github.com/<owner>/<repo>`, without a trailing slash.
    pub web: String,
    /// `https://raw.githubusercontent.com/<owner>/<repo>/<branch>/`.
    raw: String,
    branch: String,
}
impl Repository {
    /// Accept `https://github.com/<owner>/<repo>` with an optional
    /// `/tree/<branch>` (default `master`); nothing else is a repository.
    pub fn parse(url: &str) -> Result<Self> {
        let rest = url
            .trim()
            .trim_end_matches('/')
            .strip_prefix("https://github.com/")
            .context("符号仓库必须是 https://github.com/<所有者>/<仓库> 形式")?;
        let mut parts = rest.splitn(3, '/');
        let (owner, repo) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let repo = repo.strip_suffix(".git").unwrap_or(repo);
        let branch = match parts.next() {
            None => "master",
            Some(tail) => tail
                .strip_prefix("tree/")
                .context("仓库地址只能附加 /tree/<分支>")?,
        };
        let name = |s: &str| {
            !s.is_empty()
                && s.len() <= 100
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        ensure!(name(owner) && name(repo), "符号仓库的所有者或仓库名无效");
        ensure!(
            !branch.is_empty() && branch.len() <= 100 && branch.split('/').all(name),
            "符号仓库分支名无效"
        );
        Ok(Self {
            web: format!("https://github.com/{owner}/{repo}"),
            raw: format!("https://raw.githubusercontent.com/{owner}/{repo}/{branch}/"),
            branch: branch.to_owned(),
        })
    }
    pub fn default_repository() -> Self {
        Self {
            web: REPOSITORY.into(),
            raw: DEFAULT_RAW.into(),
            branch: "master".into(),
        }
    }
    /// The repository named in this cache's settings.
    pub fn configured(cache: &Path) -> Result<Self> {
        Self::parse(&crate::store::settings(cache)?.symbol_repository)
    }
    pub fn is_default(&self) -> bool {
        *self == Self::default_repository()
    }
    /// Where this repository's index is saved. The default keeps its historic
    /// name; any other repository gets its own file, so indexes never mix.
    pub fn index_file(&self, cache: &Path) -> std::path::PathBuf {
        if self.is_default() {
            cache.join("symbols/banners_plain.json")
        } else {
            let id = format!(
                "{:x}",
                Sha256::digest(format!("{}\0{}", self.web, self.branch))
            );
            cache.join(format!("symbols/banners_plain-{}.json", &id[..16]))
        }
    }
    fn index_url(&self) -> String {
        format!("{}banners/banners_plain.json", self.raw)
    }
    /// Download URL of a repository-relative ISF path.
    pub fn url(&self, path: &str) -> Result<String> {
        ensure!(
            path.ends_with(".json.xz")
                && !path.starts_with('/')
                && path
                    .split('/')
                    .all(|p| !p.is_empty() && p != "." && p != "..")
                && !path.contains(['\\', '\0', ':'])
                && (!path.starts_with(RELEASES) || path.split('/').count() == 4),
            "仓库 ISF 路径无效"
        );
        let mut encoded = String::new();
        for b in path.bytes() {
            if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
                encoded.push(b as char);
            } else {
                encoded.push_str(&format!("%{b:02X}"));
            }
        }
        Ok(if path.starts_with(RELEASES) {
            format!("{}/{encoded}", self.web)
        } else {
            format!("{}{encoded}", self.raw)
        })
    }
    /// Normalize one index entry (a repository path or a percent-encoded
    /// release asset URL of this repository) to its repository-relative path.
    pub fn index_path(&self, entry: &str) -> Result<String> {
        let path = match entry
            .strip_prefix(self.web.as_str())
            .and_then(|p| p.strip_prefix('/'))
            .filter(|p| p.starts_with(RELEASES))
        {
            Some(release) => percent_decode(release)?,
            None => entry.to_owned(),
        };
        self.url(&path)?;
        Ok(path)
    }
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RemoteMatch {
    pub banner: String,
    pub path: String,
    pub url: String,
}
/// Repository-relative prefix of release assets; the index now lists them as full URLs.
const RELEASES: &str = "releases/download/";
/// Download URL of an ISF path in the default repository.
pub fn repository_url(path: &str) -> Result<String> {
    Repository::default_repository().url(path)
}
/// Normalize an index entry of the default repository.
pub fn index_path(entry: &str) -> Result<String> {
    Repository::default_repository().index_path(entry)
}
fn percent_decode(value: &str) -> Result<String> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut input = value.bytes();
    while let Some(b) = input.next() {
        if b == b'%' {
            let hex = [input.next(), input.next()];
            let digit = |d: Option<u8>| (d? as char).to_digit(16);
            let (Some(high), Some(low)) = (digit(hex[0]), digit(hex[1])) else {
                bail!("仓库 ISF 路径编码无效");
            };
            bytes.push(u8::try_from(high * 16 + low)?);
        } else {
            bytes.push(b);
        }
    }
    Ok(String::from_utf8(bytes)?)
}
fn has_token(path: &str, token: &str) -> bool {
    let separator = |c: Option<char>| c.is_none_or(|c| "/_-.".contains(c));
    path.match_indices(token).any(|(at, _)| {
        separator(path[..at].chars().next_back())
            && separator(path[at + token.len()..].chars().next())
    })
}
/// Architecture named by an ISF path: `Some(true)` ARM64, `Some(false)` x86_64,
/// `None` for an architecture the native engine cannot translate or no marker.
fn path_arm64(path: &str) -> Option<bool> {
    if ["arm64", "aarch64"].iter().any(|t| has_token(path, t)) {
        Some(true)
    } else if ["amd64", "x86_64"].iter().any(|t| has_token(path, t)) {
        Some(false)
    } else {
        None
    }
}
#[derive(Debug)]
pub(crate) struct HttpError {
    pub status: u16,
    pub url: String,
}
impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "符号下载 HTTP {}：{}", self.status, self.url)
    }
}
impl std::error::Error for HttpError {}
pub(crate) fn is_not_found(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<HttpError>()
        .is_some_and(|e| e.status == 404)
}
pub(crate) struct RangeResponse {
    pub bytes: Vec<u8>,
    pub start: u64,
    pub total: u64,
}
pub(crate) fn fetch_range(
    url: &str,
    range: &str,
    limit: usize,
    job: &Job,
) -> Result<RangeResponse> {
    let (bytes, status, content_range) = transfer(url, Some(range), limit, job)?;
    ensure!(
        status == 206,
        "官方符号包服务器未返回 HTTP 206；无法按需读取 ZIP"
    );
    let value = content_range.context("Range 响应缺少 Content-Range")?;
    let (span, total) = value
        .strip_prefix("bytes ")
        .and_then(|v| v.split_once('/'))
        .context("Content-Range 格式无效")?;
    let (start, end) = span.split_once('-').context("Content-Range 范围无效")?;
    let (start, end, total): (u64, u64, u64) = (start.parse()?, end.parse()?, total.parse()?);
    ensure!(
        start <= end && end < total && end - start + 1 == bytes.len() as u64,
        "Range 响应长度或边界不一致"
    );
    Ok(RangeResponse {
        bytes,
        start,
        total,
    })
}
pub(crate) fn fetch(url: &str, job: &Job) -> Result<Vec<u8>> {
    Ok(transfer(url, None, 256 * 1024 * 1024, job)?.0)
}
fn transfer(
    url: &str,
    range: Option<&str>,
    limit: usize,
    job: &Job,
) -> Result<(Vec<u8>, u16, Option<String>)> {
    transfer_with_timeout(url, range, limit, 90, job)
}
fn transfer_with_timeout(
    url: &str,
    range: Option<&str>,
    limit: usize,
    timeout: u64,
    job: &Job,
) -> Result<(Vec<u8>, u16, Option<String>)> {
    use std::io::{Seek, SeekFrom};
    let mut file = tempfile::tempfile()?;
    let response = http::download(
        http::Request {
            url,
            range,
            limit: limit as u64,
            timeout: std::time::Duration::from_secs(timeout),
            https_only: true,
        },
        file.try_clone()?,
        job,
    )?;
    file.seek(SeekFrom::Start(0))?;
    Ok((
        read_stream(file, job)?,
        response.status,
        response.content_range,
    ))
}
pub fn lookup_index(index: &Value, banners: &[(u64, Vec<u8>)]) -> Result<Vec<RemoteMatch>> {
    lookup_index_in(&Repository::default_repository(), index, banners)
}
pub fn lookup_index_in(
    repository: &Repository,
    index: &Value,
    banners: &[(u64, Vec<u8>)],
) -> Result<Vec<RemoteMatch>> {
    let index = index.as_object().context("远程 banner 索引格式无效")?;
    let mut found = std::collections::BTreeMap::new();
    for (_, bytes) in banners {
        let banner = String::from_utf8_lossy(bytes)
            .trim_end_matches(['\0', '\n'])
            .to_string();
        if let Some(paths) = index.get(&banner).and_then(Value::as_array) {
            let arm = banner.contains("aarch64") || banner.contains("-arm64");
            for path in paths {
                let path = repository.index_path(path.as_str().context("索引路径无效")?)?;
                if path_arm64(&path) != Some(arm) {
                    continue;
                }
                found.insert(
                    path.clone(),
                    RemoteMatch {
                        banner: banner.clone(),
                        url: repository.url(&path)?,
                        path,
                    },
                );
            }
        }
    }
    Ok(found.into_values().collect())
}
/// Stream-lookup only the requested banner keys in a `banners_plain.json`
/// object without building the full ~80 MiB JSON DOM in memory.
fn lookup_index_bytes(
    repository: &Repository,
    bytes: &[u8],
    banners: &[(u64, Vec<u8>)],
) -> Result<Vec<RemoteMatch>> {
    use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
    let normalized: Vec<String> = banners
        .iter()
        .map(|(_, raw)| {
            String::from_utf8_lossy(raw)
                .trim_end_matches(['\0', '\n'])
                .to_owned()
        })
        .collect();
    let targets: std::collections::HashSet<&str> = normalized.iter().map(String::as_str).collect();
    struct Lookup<'a> {
        targets: &'a std::collections::HashSet<&'a str>,
    }
    impl<'de> DeserializeSeed<'de> for Lookup<'_> {
        type Value = std::collections::HashMap<String, Value>;
        fn deserialize<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            struct MapVisitor<'a>(&'a std::collections::HashSet<&'a str>);
            impl<'de> Visitor<'de> for MapVisitor<'_> {
                type Value = std::collections::HashMap<String, Value>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object mapping banners to symbol paths")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut matched = std::collections::HashMap::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if self.0.contains(key.as_str()) {
                            let value = map.next_value::<Value>()?;
                            matched.insert(key, value);
                        } else {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                    Ok(matched)
                }
            }
            deserializer.deserialize_map(MapVisitor(self.targets))
        }
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let matched = Lookup { targets: &targets }
        .deserialize(&mut de)
        .context("远程 banner 索引格式无效")?;
    de.end().context("远程 banner 索引格式无效")?;
    let mut found = std::collections::BTreeMap::new();
    for banner in &normalized {
        if let Some(paths) = matched.get(banner).and_then(Value::as_array) {
            let arm = banner.contains("aarch64") || banner.contains("-arm64");
            for path in paths {
                let path = repository.index_path(path.as_str().context("索引路径无效")?)?;
                if path_arm64(&path) != Some(arm) {
                    continue;
                }
                found.insert(
                    path.clone(),
                    RemoteMatch {
                        banner: banner.clone(),
                        url: repository.url(&path)?,
                        path,
                    },
                );
            }
        }
    }
    Ok(found.into_values().collect())
}
pub fn remote_matches(
    image: &Image,
    cache: &Path,
    network: bool,
    job: &Job,
) -> Result<Vec<RemoteMatch>> {
    let banners = image.banners(job)?;
    if banners.is_empty() {
        // One PDB identity is often found at several offsets (kernel copies in
        // memory); it is still one symbol to fetch, listed once in offset order.
        let mut seen = std::collections::HashSet::new();
        return image
            .windows_candidates(job)?
            .iter()
            .filter(|c| seen.insert(c.pdb.key()))
            .map(|c| {
                Ok(RemoteMatch {
                    banner: format!("Windows PDB {}", c.pdb.key()),
                    path: c.pdb.key(),
                    url: c.pdb.url()?,
                })
            })
            .collect();
    }
    let repository = Repository::configured(cache)?;
    let path = repository.index_file(cache);
    let fresh = fs::metadata(&path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age.as_secs() < 86400);
    if fresh || !network {
        if let Ok(bytes) = fs::read(&path)
            && let Ok(matches) = lookup_index_bytes(&repository, &bytes, &banners)
        {
            return Ok(matches);
        }
        ensure!(network, "离线模式且没有有效的远程 banner 索引缓存");
    }
    job.report("获取 GitHub 完整 banner 索引（仅下载索引，不上传镜像）");
    match fetch_github(&repository.index_url(), cache, job) {
        Ok(bytes) => {
            let matches =
                lookup_index_bytes(&repository, &bytes, &banners).context("banner 索引格式无效")?;
            crate::store::atomic_write(&path, &bytes)?;
            Ok(matches)
        }
        Err(error) => {
            job.check()?;
            if let Ok(bytes) = fs::read(&path)
                && let Ok(matches) = lookup_index_bytes(&repository, &bytes, &banners)
            {
                job.report(format!("索引更新失败，使用已缓存索引: {error}"));
                Ok(matches)
            } else {
                Err(error)
            }
        }
    }
}
/// Linux entries of the cached index, parsed once per index file version.
struct ParsedIndex {
    path: std::path::PathBuf,
    stamp: (std::time::SystemTime, u64),
    banners: usize,
    entries: Vec<(RemoteMatch, String)>,
}
static PARSED_INDEX: std::sync::Mutex<Option<std::sync::Arc<ParsedIndex>>> =
    std::sync::Mutex::new(None);
fn parsed_index(
    repository: &Repository,
    path: &Path,
    job: &Job,
) -> Result<std::sync::Arc<ParsedIndex>> {
    let meta = fs::metadata(path)?;
    let stamp = (meta.modified()?, meta.len());
    {
        let slot = PARSED_INDEX
            .lock()
            .map_err(|_| anyhow::anyhow!("远程索引缓存锁损坏"))?;
        if let Some(parsed) = slot.as_ref()
            && parsed.path == path
            && parsed.stamp == stamp
        {
            return Ok(parsed.clone());
        }
    }
    job.report("解析远程符号索引");
    let index: Value = serde_json::from_slice(&fs::read(path)?)?;
    let index = index.as_object().context("远程索引格式无效")?;
    let mut entries = Vec::new();
    for (banner, paths) in index {
        job.check()?;
        if !banner.starts_with("Linux version ") {
            continue;
        }
        for entry in paths.as_array().context("远程索引路径列表无效")? {
            // Skip entries outside the repository and kernels the native
            // engine cannot translate (only x86_64 and ARM64).
            let Some(path) = entry.as_str().and_then(|e| repository.index_path(e).ok()) else {
                continue;
            };
            if path_arm64(&path).is_none() {
                continue;
            }
            let text = format!("{banner} {path}").to_lowercase();
            entries.push((
                RemoteMatch {
                    banner: banner.clone(),
                    url: repository.url(&path)?,
                    path,
                },
                text,
            ));
        }
    }
    entries.sort_by(|a, b| {
        natural_cmp(&b.0.path, &a.0.path).then_with(|| a.0.banner.cmp(&b.0.banner))
    });
    entries.dedup_by(|a, b| a.0.path == b.0.path && a.0.banner == b.0.banner);
    let parsed = std::sync::Arc::new(ParsedIndex {
        path: path.to_owned(),
        stamp,
        banners: index.len(),
        entries,
    });
    *PARSED_INDEX
        .lock()
        .map_err(|_| anyhow::anyhow!("远程索引缓存锁损坏"))? = Some(parsed.clone());
    Ok(parsed)
}
fn at_word_start(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        text[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric())
    })
}
/// Compare with digit runs as numbers so `5.15.0-91` sorts after `5.15.0-9`.
fn natural_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        match (a.first(), b.first()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, _) => return std::cmp::Ordering::Less,
            (_, None) => return std::cmp::Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let run = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_digit()).count();
                let (ra, rb) = (run(a), run(b));
                fn trim(s: &[u8]) -> &[u8] {
                    let zeros = s.iter().take_while(|c| **c == b'0').count();
                    s.get(zeros..).unwrap_or(&[])
                }
                let (na, nb) = (
                    trim(a.get(..ra).unwrap_or(&[])),
                    trim(b.get(..rb).unwrap_or(&[])),
                );
                let order = na.len().cmp(&nb.len()).then_with(|| na.cmp(nb));
                if order.is_ne() {
                    return order;
                }
                (a, b) = (a.get(ra..).unwrap_or(&[]), b.get(rb..).unwrap_or(&[]));
            }
            (Some(x), Some(y)) => {
                if x != y {
                    return x.cmp(y);
                }
                (a, b) = (a.get(1..).unwrap_or(&[]), b.get(1..).unwrap_or(&[]));
            }
        }
    }
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct IndexInfo {
    /// Banners of every system in the index file.
    pub banners: usize,
    /// Searchable Linux x86_64 / ARM64 entries.
    pub entries: usize,
    pub bytes: u64,
    pub age_seconds: Option<u64>,
}
pub struct CatalogPage {
    pub matches: Vec<RemoteMatch>,
    /// Number of entries matching the query before `limit`.
    pub total: usize,
    pub index: IndexInfo,
}
/// Search the cached index. Every word must occur in the banner or path; a word
/// that starts the kernel release ranks first, then newest paths first.
pub fn catalog(
    cache: &Path,
    query: &str,
    limit: usize,
    network: bool,
    job: &Job,
) -> Result<CatalogPage> {
    let repository = Repository::configured(cache)?;
    let path = repository.index_file(cache);
    if !path.is_file() {
        ensure!(network, "离线模式且索引未缓存；按 o 开启在线后刷新索引");
        refresh_index(cache, job)?;
    }
    let parsed = parsed_index(&repository, &path, job)?;
    let words: Vec<_> = query.split_whitespace().map(str::to_lowercase).collect();
    let (total, matches) = if words.is_empty() {
        (
            parsed.entries.len(),
            parsed
                .entries
                .iter()
                .take(limit)
                .map(|(candidate, _)| candidate.clone())
                .collect(),
        )
    } else {
        let mut ranked = Vec::new();
        for (index, (_, text)) in parsed.entries.iter().enumerate() {
            if index % 4096 == 0 {
                job.check()?;
            }
            if words.iter().all(|w| text.contains(w.as_str())) {
                // `text` starts with `banner.to_lowercase()`, avoiding a per-match allocation.
                let release = text.split_whitespace().nth(2).unwrap_or_default();
                let exact = words.iter().any(|w| release.starts_with(w.as_str()));
                // `3.2.0-4` should not rank `13.2.0-4` as highly as a whole word.
                let partial = words.iter().filter(|w| !at_word_start(text, w)).count();
                ranked.push((!exact, partial, index));
            }
        }
        let total = ranked.len();
        if limit < ranked.len() && limit > 0 {
            ranked.select_nth_unstable(limit);
            if let Some(head) = ranked.get_mut(..limit) {
                head.sort_unstable();
            }
        } else if limit > 0 {
            ranked.sort_unstable();
        }
        let matches = ranked
            .iter()
            .take(limit)
            .filter_map(|(_, _, index)| parsed.entries.get(*index).map(|entry| entry.0.clone()))
            .collect();
        (total, matches)
    };
    let meta = fs::metadata(&path)?;
    Ok(CatalogPage {
        total,
        matches,
        index: IndexInfo {
            banners: parsed.banners,
            entries: parsed.entries.len(),
            bytes: meta.len(),
            age_seconds: meta
                .modified()
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|d| d.as_secs()),
        },
    })
}
pub fn catalog_search(
    cache: &Path,
    query: &str,
    network: bool,
    job: &Job,
) -> Result<Vec<RemoteMatch>> {
    Ok(catalog(cache, query, usize::MAX, network, job)?.matches)
}
pub fn cache_filename(path: &str) -> Result<String> {
    repository_url(path)?;
    let stem = path
        .rsplit('/')
        .next()
        .unwrap_or("symbols")
        .trim_end_matches(".json.xz");
    let name: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(100)
        .collect();
    Ok(format!(
        "{}-{:x}.json.xz",
        name,
        Sha256::digest(path.as_bytes())
    ))
}
pub fn download(
    m: &RemoteMatch,
    image: &Image,
    cache: &Path,
    network: bool,
    job: &Job,
) -> Result<Isf> {
    if m.url
        .starts_with("https://msdl.microsoft.com/download/symbols/")
    {
        let candidate = image
            .windows_candidates(job)?
            .iter()
            .find(|c| c.pdb.key() == m.path)
            .context("下载项与 Windows 镜像身份不匹配")?;
        ensure!(m.url == candidate.pdb.url()?, "Windows 符号 URL 不匹配");
        return crate::windows_symbols::acquire(&candidate.pdb, cache, network, job);
    }
    download_checked(m, Some(image), cache, network, job)
}
pub fn validate_remote(repository: &Repository, m: &RemoteMatch) -> Result<()> {
    let expected = if m
        .url
        .starts_with("https://msdl.microsoft.com/download/symbols/")
    {
        crate::windows_symbols::PdbIdentity::from_key(&m.path)?.url()?
    } else {
        repository.url(&m.path)?
    };
    ensure!(expected == m.url, "符号来源 URL 不匹配");
    Ok(())
}
pub fn download_catalog(m: &RemoteMatch, cache: &Path, network: bool, job: &Job) -> Result<Isf> {
    let _guard = crate::cache::lock(cache, false)?;
    if m.url
        .starts_with("https://msdl.microsoft.com/download/symbols/")
    {
        validate_remote(&Repository::configured(cache)?, m)?;
        return crate::windows_symbols::acquire(
            &crate::windows_symbols::PdbIdentity::from_key(&m.path)?,
            cache,
            network,
            job,
        );
    }
    download_checked(m, None, cache, network, job)
}
fn download_checked(
    m: &RemoteMatch,
    image: Option<&Image>,
    cache: &Path,
    network: bool,
    job: &Job,
) -> Result<Isf> {
    ensure!(
        m.url == Repository::configured(cache)?.url(&m.path)?,
        "下载链接不属于设置中的符号仓库"
    );
    let key = format!("{:x}", Sha256::digest(m.path.as_bytes()));
    let legacy = cache.join("symbols/isf").join(format!("{key}.json.xz"));
    let readable = cache.join("symbols/isf").join(cache_filename(&m.path)?);
    let target = if !readable.exists() && legacy.exists() {
        legacy
    } else {
        readable
    };
    let existing = fs::read(&target).ok();
    let mut replace = existing.is_none();
    let mut bytes = if let Some(bytes) = &existing {
        bytes.clone()
    } else {
        ensure!(network, "离线模式且所需 ISF 尚未下载: {}", m.url);
        job.report(format!("下载匹配 ISF: {}", m.url));
        fetch_github(&m.url, cache, job)?
    };
    let validate = |bytes: &[u8]| -> Result<Isf> {
        let decoded = decode(bytes, "isf.json.xz", job)?;
        let mut isf = Isf::parse(&decoded, target.display().to_string())?;
        ensure!(
            String::from_utf8_lossy(&isf.banner).trim_end_matches(['\0', '\n']) == m.banner,
            "下载 ISF 的完整 banner 与索引不一致"
        );
        if let Some(image) = image {
            isf.locations = image
                .banners(job)?
                .into_iter()
                .filter(|(_, b)| b == &isf.banner)
                .map(|(p, _)| p)
                .collect();
            ensure!(
                !isf.locations.is_empty(),
                "下载 ISF 与镜像完整 banner 不匹配"
            );
        }
        Ok(isf)
    };
    let isf = match validate(&bytes) {
        Ok(isf) => isf,
        Err(error) if existing.is_some() && network => {
            job.check()?;
            job.report(format!("下载缓存校验失败，重新获取: {error}"));
            bytes = fetch_github(&m.url, cache, job)?;
            replace = true;
            validate(&bytes)?
        }
        Err(error) => return Err(error.context("ISF 校验失败；在线模式可重新下载")),
    };
    job.check()?;
    if replace {
        crate::store::atomic_write(&target, &bytes)?;
    }
    // Retain the exact source link alongside the validated symbol file.
    crate::store::atomic_write(
        &target.with_extension("source.json"),
        &serde_json::to_vec_pretty(m)?,
    )?;
    Ok(isf)
}
pub fn resolve(
    local: &Path,
    image: &Image,
    cache: &Path,
    network: bool,
    job: &Job,
) -> Result<Vec<Isf>> {
    if image.banners(job)?.is_empty() && !image.windows_candidates(job)?.is_empty() {
        return crate::windows_symbols::resolve(local, image, cache, network, job);
    }
    match matching(local, image, job) {
        Ok(matches) => return Ok(matches),
        Err(e) => {
            job.check()?;
            job.report(format!("本地符号未匹配: {e}"));
        }
    }
    let downloaded = cache.join("symbols/isf");
    if downloaded.exists()
        && let Ok(matches) = matching(&downloaded, image, job)
        && !matches.is_empty()
    {
        return Ok(matches);
    }
    let matches = remote_matches(image, cache, network, job)?;
    ensure!(
        !matches.is_empty(),
        "仓库没有匹配的完整 banner；请导入本地 ISF，或用 symbols-generate --auto / TUI 生成入口获取官方调试包。{}",
        Repository::configured(cache)?.web
    );
    matches
        .iter()
        .map(|m| download(m, image, cache, network, job))
        .collect()
}

pub fn refresh_index(cache: &Path, job: &Job) -> Result<()> {
    let _guard = crate::cache::lock(cache, false)?;
    let repository = Repository::configured(cache)?;
    job.report(format!("刷新符号索引 {}", repository.web));
    let bytes = fetch_github(&repository.index_url(), cache, job)?;
    let index: Value = serde_json::from_slice(&bytes)?;
    ensure!(index.is_object(), "banner 索引格式无效");
    job.check()?;
    crate::store::atomic_write(&repository.index_file(cache), &bytes)
}

#[cfg(test)]
mod probe_tests {
    use super::*;
    fn linux(pointer: serde_json::Value, banner: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "base_types": {"pointer": {"size": pointer}},
            "symbols": {"linux_banner": {"constant_data": STANDARD.encode(banner)}, "other": {"address": 1}},
            "user_types": {"task_struct": {"size": 8, "fields": {}}}
        }))
        .unwrap()
    }
    #[test]
    fn probe_agrees_with_full_parse_or_defers_to_it() {
        let good = b"Linux version 6.1.0 (x)\0";
        let cases = [
            linux(serde_json::json!(8), good),
            linux(serde_json::json!(4), good),
            linux(serde_json::json!(8.0), good),
            linux(serde_json::json!(8), b"Linux version 6.1.0 (x)"),
            linux(serde_json::json!(8), b"Linux\0version\0"),
            linux(serde_json::json!(8), b"Windows\0"),
            br#"{"base_types":{"pointer":{"size":8}},"metadata":{"windows":5},"symbols":{}}"#
                .to_vec(),
            br#"{"base_types":{"pointer":{"size":8}},"metadata":{"windows":{"pdb":{}}}}"#.to_vec(),
            br#"{"base_types":null,"symbols":{"linux_banner":{"constant_data":"!!"}}}"#.to_vec(),
            br#"{"base_types":{"pointer":{"size":8}}"#.to_vec(),
        ];
        for bytes in cases {
            let full = Isf::parse(&bytes, "case".into());
            // A probed banner promises the full parse succeeds identically.
            if let Some(banner) = Isf::probe_linux_banner(&bytes) {
                assert_eq!(full.unwrap().banner, banner);
            }
        }
        assert_eq!(
            Isf::probe_linux_banner(&linux(serde_json::json!(8), good)).as_deref(),
            Some(&good[..])
        );
    }
}
#[cfg(test)]
mod layout_tests {
    use super::*;
    use std::hash::{BuildHasher, BuildHasherDefault};
    fn bits(size: u64, position: Option<u64>, length: Option<u64>) -> Layout {
        Layout {
            offset: 0,
            size,
            bits: Some((position, length)),
        }
    }
    #[test]
    fn decode_extracts_bitfields_and_rejects_bad_placement() {
        let plain = Layout {
            offset: 0,
            size: 4,
            bits: None,
        };
        assert_eq!(plain.decode(0xdead_beef).unwrap(), 0xdead_beef);
        assert_eq!(bits(4, Some(4), Some(8)).decode(0x1234).unwrap(), 0x23);
        assert_eq!(
            bits(8, Some(0), Some(64)).decode(u64::MAX).unwrap(),
            u64::MAX
        );
        assert_eq!(bits(8, Some(63), Some(1)).decode(1 << 63).unwrap(), 1);
        // Placement past the holding integer, zero width and overflow fail.
        assert!(bits(2, Some(10), Some(7)).decode(0).is_err());
        assert!(bits(8, Some(1), Some(64)).decode(0).is_err());
        assert!(bits(8, Some(0), Some(0)).decode(0).is_err());
        assert!(bits(8, Some(u64::MAX), Some(2)).decode(0).is_err());
        assert!(bits(8, None, Some(1)).decode(0).is_err());
        assert!(bits(8, Some(0), None).decode(0).is_err());
    }
    #[test]
    fn layout_cache_hasher_separates_names() {
        let build = BuildHasherDefault::<FastHasher>::default();
        let names = [
            "",
            "a",
            "ab",
            "pid",
            "tgid",
            "task_struct",
            "task_struct.",
            "mm_struct",
            "Pcb.DirectoryTableBase",
        ];
        let hashes: std::collections::HashSet<u64> =
            names.iter().map(|name| build.hash_one(name)).collect();
        assert_eq!(hashes.len(), names.len());
        assert_eq!(
            build.hash_one("tasks"),
            build.hash_one(String::from("tasks"))
        );
    }
    #[test]
    fn layout_resolves_bitfield_and_serves_it_from_cache() {
        let isf = Isf::parse(
            &serde_json::to_vec(&serde_json::json!({
                "metadata": {"format": "6.2.0"},
                "base_types": {"pointer": {"size": 8}, "u32": {"size": 4}},
                "symbols": {"linux_banner": {"constant_data": STANDARD.encode(b"Linux version 6.1.0 (x)\0")}},
                "enums": {},
                "user_types": {"s": {"size": 8, "fields": {
                    "flag": {"offset": 4, "type": {"kind": "bitfield", "bit_position": 3, "bit_length": 2, "type": {"kind": "base", "name": "u32"}}}
                }}}
            }))
            .unwrap(),
            "test".into(),
        );
        let isf = isf.unwrap();
        let first = isf.layout("s", "flag").unwrap();
        let second = isf.layout("s", "flag").unwrap();
        assert_eq!(
            (first.offset, first.size, first.bits),
            (4, 4, Some((Some(3), Some(2))))
        );
        assert_eq!((second.offset, second.size), (first.offset, first.size));
        assert_eq!(first.decode(0b1_1000).unwrap(), 3);
    }
    #[test]
    fn streaming_index_lookup_matches_dom_lookup_and_windows_probe_matches_parse() {
        let index_json = serde_json::json!({
            "Linux version 6.1.0-amd64 (x)": [
                "Debian/amd64/v6.1.json.xz",
                "Debian/arm64/v6.1.json.xz"
            ],
            "Linux version 6.8.0-arm64 (aarch64)": [
                "Kali/arm64/v6.8.json.xz"
            ],
            "Other unrelated banner": ["ignored/amd64/other.json.xz"]
        });
        let raw = serde_json::to_vec(&index_json).unwrap();
        let repo = Repository::default_repository();
        let banners = vec![
            (0x1000, b"Linux version 6.1.0-amd64 (x)\n\0".to_vec()),
            (0x2000, b"Linux version 6.8.0-arm64 (aarch64)\0".to_vec()),
        ];
        let streamed = lookup_index_bytes(&repo, &raw, &banners).unwrap();
        let dom = lookup_index_in(&repo, &index_json, &banners).unwrap();
        assert_eq!(streamed.len(), dom.len());
        for (a, b) in streamed.iter().zip(&dom) {
            assert_eq!((&a.banner, &a.path, &a.url), (&b.banner, &b.path, &b.url));
        }

        let guid = "0123456789ABCDEF0123456789ABCDEF";
        let win_isf = serde_json::to_vec(&serde_json::json!({
            "metadata": {
                "format": "6.2.0",
                "windows": {"pdb": {"database": "ntkrnlmp.pdb", "GUID": guid, "age": 1}},
                "zero": {"converter": crate::windows_symbols::CONVERTER_VERSION}
            },
            "base_types": {"pointer": {"size": 8}},
            "symbols": {},
            "enums": {},
            "user_types": {}
        }))
        .unwrap();
        let probed = Isf::probe_windows_identity(&win_isf).unwrap();
        let parsed = Isf::parse(&win_isf, "win".into()).unwrap();
        assert_eq!(
            probed.0,
            crate::windows_symbols::PdbIdentity::from_isf(&parsed).unwrap()
        );
        assert_eq!(
            probed.1.as_deref(),
            Some(crate::windows_symbols::CONVERTER_VERSION)
        );
        // Invalid GUID must return None so full Isf::parse reports the exact error.
        let bad = serde_json::to_vec(&serde_json::json!({
            "metadata": {"windows": {"pdb": {"database": "ntkrnlmp.pdb", "GUID": "bad", "age": 1}}},
            "base_types": {"pointer": {"size": 8}}
        }))
        .unwrap();
        assert!(Isf::probe_windows_identity(&bad).is_none());
    }
}
