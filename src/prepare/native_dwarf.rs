//! Experimental pure-Rust DWARF -> ISF 6.2.0 converter (`object` + `gimli`).
//!
//! Coexists alongside the default `dwarf2json` pipeline and is selected only when
//! explicitly requested (`--converter native-dwarf`). Follows `dwarf2json` naming
//! and layout conventions so the native Linux engine reads both identically, and
//! provides `compare_isf` for field-by-field parity verification against `dwarf2json`.

use crate::{
    Job,
    bytes::{Checked as _, JsonKey as _},
    image::digest_reader,
};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use gimli::{
    AttributeValue, DebugInfoOffset, DebuggingInformationEntry, Dwarf, DwarfSections, EndianSlice,
    LittleEndian, SectionId, Unit, UnitOffset, constants,
};
use object::{
    Architecture, CompressionFormat, Object, ObjectSection, ObjectSymbol, ReadCache, SymbolKind,
};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
};

const MAX_DWARF_SECTION_BYTES: usize = 512 * 1024 * 1024;
const MAX_UNITS: usize = 1_000_000;
const MAX_DIES: usize = 20_000_000;
const MAX_DEPTH: usize = 64;
const MAX_DIFF_SAMPLES: usize = 64;

type SliceReader<'a> = EndianSlice<'a, LittleEndian>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct DieRef {
    unit: usize,
    offset: UnitOffset<usize>,
}

/// Read a single DWARF section from an ELF object, supporting uncompressed, Zlib,
/// and Zstandard compressed sections under a strict byte ceiling and Job cancellation.
fn load_dwarf_section<'a, O: Object<'a>>(file: &'a O, id: SectionId, job: &Job) -> Result<Vec<u8>> {
    job.check()?;
    // Only sections needed for type & global-variable ISF extraction are loaded.
    let needed = matches!(
        id,
        SectionId::DebugInfo
            | SectionId::DebugAbbrev
            | SectionId::DebugStr
            | SectionId::DebugStrOffsets
            | SectionId::DebugLineStr
            | SectionId::DebugAddr
            | SectionId::DebugTypes
    );
    if !needed {
        return Ok(Vec::new());
    }
    let Some(section) = file.section_by_name(id.name()) else {
        return Ok(Vec::new());
    };
    let compressed = section
        .compressed_data()
        .with_context(|| format!("读取 DWARF 节 {} 失败", id.name()))?;
    match compressed.format {
        CompressionFormat::None => {
            ensure!(
                compressed.data.len() <= MAX_DWARF_SECTION_BYTES,
                "DWARF 节 {} 超过 512 MiB 上限",
                id.name()
            );
            Ok(compressed.data.to_vec())
        }
        CompressionFormat::Zlib => {
            ensure!(
                usize::try_from(compressed.uncompressed_size)
                    .is_ok_and(|sz| sz <= MAX_DWARF_SECTION_BYTES),
                "压缩 DWARF 节 {} 解压后超过 512 MiB 上限",
                id.name()
            );
            read_bounded(
                flate2::read::ZlibDecoder::new(compressed.data),
                MAX_DWARF_SECTION_BYTES,
                id.name(),
                job,
            )
        }
        CompressionFormat::Zstandard => {
            ensure!(
                usize::try_from(compressed.uncompressed_size)
                    .is_ok_and(|sz| sz <= MAX_DWARF_SECTION_BYTES),
                "压缩 DWARF 节 {} 解压后超过 512 MiB 上限",
                id.name()
            );
            let decoder = zstd::stream::read::Decoder::new(compressed.data)
                .with_context(|| format!("初始化 zstd 解压 {} 失败", id.name()))?;
            read_bounded(decoder, MAX_DWARF_SECTION_BYTES, id.name(), job)
        }
        CompressionFormat::Unknown | _ => {
            bail!(
                "DWARF 节 {} 使用了未支持的压缩格式 {:?}",
                id.name(),
                compressed.format
            )
        }
    }
}

fn read_bounded(mut reader: impl Read, limit: usize, section: &str, job: &Job) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        job.check()?;
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("解压 DWARF 节 {section} 失败"))?;
        if n == 0 {
            break;
        }
        ensure!(
            out.len().saturating_add(n) <= limit,
            "DWARF 节 {section} 解压超过上限"
        );
        out.extend_from_slice(buf.at(..n)?);
    }
    Ok(out)
}

/// Convert an on-disk debug ELF file into an ISF 6.2.0 JSON `Value`.
pub fn convert_elf_file(path: &Path, job: &Job) -> Result<Value> {
    job.check()?;
    let elf_sha256 = digest_reader(File::open(path)?, job)?;
    let file = File::open(path).with_context(|| format!("无法打开调试 ELF {}", path.display()))?;
    let cache = ReadCache::new(file);
    let parsed =
        object::File::parse(&cache).with_context(|| format!("解析 ELF 失败 {}", path.display()))?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vmlinux".into());
    convert_object(&parsed, &name, &elf_sha256, job)
}

/// Convert an in-memory ELF byte slice into an ISF 6.2.0 JSON `Value`.
pub fn convert_elf_bytes(bytes: &[u8], name: &str, job: &Job) -> Result<Value> {
    job.check()?;
    let elf_sha256 = format!("{:x}", Sha256::digest(bytes));
    let parsed = object::File::parse(bytes).context("解析内存 ELF 失败")?;
    convert_object(&parsed, name, &elf_sha256, job)
}

fn convert_object<'a, O: Object<'a>>(
    obj: &'a O,
    name: &str,
    elf_sha256: &str,
    job: &Job,
) -> Result<Value> {
    job.check()?;
    ensure!(obj.is_little_endian(), "原生 DWARF 转换仅支持小端 ELF");
    let (arch_label, pointer_size) = match obj.architecture() {
        Architecture::X86_64 => ("x86_64", 8u64),
        Architecture::Aarch64 => ("AArch64", 8u64),
        Architecture::I386 => ("x86", 4u64),
        other => bail!("原生 DWARF 转换暂不支持架构 {other:?}"),
    };

    job.report("原生 DWARF 后端：加载 DWARF 调试节");
    let sections = DwarfSections::load(|id| load_dwarf_section(obj, id, job))?;
    let dwarf = sections.borrow(|section| EndianSlice::new(section, LittleEndian));

    let mut units = Vec::new();
    let mut unit_offsets = Vec::new();
    let mut headers = dwarf.units();
    while let Some(header) = headers.next().context("读取 DWARF 编译单元头失败")? {
        if units.len().is_multiple_of(1024) {
            job.check()?;
        }
        ensure!(units.len() < MAX_UNITS, "DWARF 编译单元数量超过上限");
        let unit = dwarf.unit(header).context("解析 DWARF 编译单元失败")?;
        if let Some(off) = unit.header.offset().to_debug_info_offset(&unit.header) {
            unit_offsets.push((off.0, units.len()));
        }
        units.push(unit);
    }
    ensure!(
        !units.is_empty(),
        "调试 ELF 不含 .debug_info；需要包含 DWARF 的完整调试文件"
    );
    unit_offsets.sort_unstable_by_key(|(off, _)| *off);

    let mut converter = DwarfConverter {
        dwarf: &dwarf,
        units: &units,
        unit_offsets: &unit_offsets,
        job,
        pointer_size,
        anon_names: HashMap::new(),
        in_progress: HashSet::new(),
        base_types: Map::new(),
        user_types: Map::new(),
        enums: Vec::new(),
        var_types: HashMap::new(),
        var_conflicts: HashSet::new(),
        type_conflicts: Vec::new(),
    };
    converter.base_types.insert(
        "void".into(),
        json!({"size": 0, "signed": false, "kind": "void", "endian": "little"}),
    );
    converter.base_types.insert(
        "pointer".into(),
        json!({"size": pointer_size, "signed": false, "kind": "int", "endian": "little"}),
    );

    job.report(format!(
        "原生 DWARF 后端：解析 {} 个编译单元的类型与变量",
        units.len()
    ));
    converter.collect_all()?;

    let mut enum_map = Map::new();
    for CollectedEnum {
        name: enum_name,
        size,
        preferred_base,
        constants,
    } in std::mem::take(&mut converter.enums)
    {
        let base = if let Some(base) =
            preferred_base.filter(|b| converter.base_types.contains_key(b))
        {
            base
        } else {
            let signed = constants
                .values()
                .any(|v| v.as_i64().is_some_and(|v| v < 0));
            converter
                .base_types
                .iter()
                .find(|(_, b)| {
                    b["kind"] == "int" && b["size"].as_u64() == Some(size) && b["signed"] == signed
                })
                .map_or("void", |(name, _)| name.as_str())
                .to_owned()
        };
        insert_checked(
            &mut enum_map,
            enum_name,
            json!({"size": size, "base": base, "constants": constants}),
            &mut converter.type_conflicts,
        );
    }

    job.report("原生 DWARF 后端：读取 ELF 符号表与 linux_banner");
    let symbols = extract_elf_symbols(obj, &converter.var_types, &converter.var_conflicts, job)?;

    ensure!(
        !converter.user_types.is_empty(),
        "调试 ELF 未生成内核类型信息；需要包含 DWARF 的完整调试文件"
    );

    let metadata = json!({
        "format": "6.2.0",
        "producer": {
            "name": "zero-native-dwarf",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "linux": {
            "architecture": arch_label,
            "symbols": [{
                "kind": "elf",
                "name": name,
                "hash_type": "sha256",
                "hash_value": elf_sha256,
            }],
            "types": [{
                "kind": "dwarf",
                "name": name,
                "hash_type": "sha256",
                "hash_value": elf_sha256,
            }],
        },
    });

    Ok(Value::Object(Map::from_iter([
        ("metadata".into(), metadata),
        ("base_types".into(), Value::Object(converter.base_types)),
        ("user_types".into(), Value::Object(converter.user_types)),
        ("enums".into(), Value::Object(enum_map)),
        ("symbols".into(), Value::Object(symbols)),
    ])))
}

fn insert_checked(
    map: &mut Map<String, Value>,
    name: String,
    value: Value,
    conflicts: &mut Vec<String>,
) {
    match map.get(&name) {
        Some(existing) if *existing != value => conflicts.push(name),
        Some(_) => {}
        None => {
            map.insert(name, value);
        }
    }
}

fn hashed_anon(canonical: &Value) -> String {
    let digest = Sha256::digest(canonical.to_string().as_bytes());
    let mut name = String::from("unnamed_");
    for byte in digest.iter().take(8) {
        name.push_str(&format!("{byte:02x}"));
    }
    name
}

struct CollectedEnum {
    name: String,
    size: u64,
    preferred_base: Option<String>,
    constants: Map<String, Value>,
}

struct DwarfConverter<'a> {
    dwarf: &'a Dwarf<SliceReader<'a>>,
    units: &'a [Unit<SliceReader<'a>, usize>],
    unit_offsets: &'a [(usize, usize)],
    job: &'a Job,
    pointer_size: u64,
    anon_names: HashMap<DieRef, String>,
    in_progress: HashSet<DieRef>,
    base_types: Map<String, Value>,
    user_types: Map<String, Value>,
    enums: Vec<CollectedEnum>,
    var_types: HashMap<String, Value>,
    var_conflicts: HashSet<String>,
    type_conflicts: Vec<String>,
}

impl<'a> DwarfConverter<'a> {
    fn resolve_debug_info_ref(&self, offset: DebugInfoOffset<usize>) -> Result<DieRef> {
        let pos = self
            .unit_offsets
            .partition_point(|(start, _)| *start <= offset.0);
        let idx = pos
            .checked_sub(1)
            .context("DWARF DebugInfoRef 指向首个编译单元之前")?;
        let &(unit_start, unit_index) = self.unit_offsets.at(idx)?;
        let unit = self.units.at(unit_index)?;
        let rel = offset
            .0
            .checked_sub(unit_start)
            .context("DWARF DebugInfoRef 偏移下溢")?;
        let unit_offset = UnitOffset(rel);
        // Validate offset is inside this unit.
        let _ = unit
            .entry(unit_offset)
            .context("DWARF DebugInfoRef 目标 DIE 无效")?;
        Ok(DieRef {
            unit: unit_index,
            offset: unit_offset,
        })
    }

    fn resolve_type_attr(
        &self,
        unit_idx: usize,
        entry: &DebuggingInformationEntry<SliceReader<'a>, usize>,
    ) -> Result<Option<DieRef>> {
        let Some(value) = entry.attr_value(constants::DW_AT_type) else {
            return Ok(None);
        };
        match value {
            AttributeValue::UnitRef(offset) => Ok(Some(DieRef {
                unit: unit_idx,
                offset,
            })),
            AttributeValue::DebugInfoRef(offset) => Ok(Some(self.resolve_debug_info_ref(offset)?)),
            _ => Ok(None),
        }
    }

    fn attr_string(
        &self,
        unit: &Unit<SliceReader<'a>, usize>,
        entry: &DebuggingInformationEntry<SliceReader<'a>, usize>,
        attr: constants::DwAt,
    ) -> Result<Option<String>> {
        let Some(value) = entry.attr_value(attr) else {
            return Ok(None);
        };
        let slice = self
            .dwarf
            .attr_string(unit, value)
            .context("解析 DWARF 字符串失败")?;
        Ok(Some(slice.to_string_lossy().into_owned()))
    }

    fn attr_u64(
        entry: &DebuggingInformationEntry<SliceReader<'a>, usize>,
        attr: constants::DwAt,
    ) -> Option<u64> {
        let value = entry.attr_value(attr)?;
        if let Some(u) = value.udata_value() {
            return Some(u);
        }
        if let Some(s) = value.sdata_value() {
            return u64::try_from(s).ok();
        }
        None
    }

    fn attr_flag(
        entry: &DebuggingInformationEntry<SliceReader<'a>, usize>,
        attr: constants::DwAt,
    ) -> bool {
        matches!(entry.attr_value(attr), Some(AttributeValue::Flag(true)))
    }

    fn collect_all(&mut self) -> Result<()> {
        let mut total_dies = 0usize;
        for unit_idx in 0..self.units.len() {
            let unit = self.units.at(unit_idx)?;
            let mut entries = unit.entries();
            while let Some(entry) = entries.next_dfs().context("遍历 DWARF DIE 失败")? {
                total_dies += 1;
                if total_dies.is_multiple_of(4096) {
                    self.job.check()?;
                }
                ensure!(total_dies <= MAX_DIES, "DWARF DIE 数量超过安全上限");
                let die_ref = DieRef {
                    unit: unit_idx,
                    offset: entry.offset(),
                };
                match entry.tag() {
                    constants::DW_TAG_base_type => {
                        self.register_base_type(unit_idx, entry)?;
                    }
                    constants::DW_TAG_structure_type | constants::DW_TAG_union_type => {
                        if !Self::attr_flag(entry, constants::DW_AT_declaration)
                            && let Some(size) = Self::attr_u64(entry, constants::DW_AT_byte_size)
                        {
                            let name = self.aggregate_name(die_ref, 0)?;
                            let kind = if entry.tag() == constants::DW_TAG_union_type {
                                "union"
                            } else {
                                "struct"
                            };
                            let fields = self.aggregate_fields(die_ref, 0)?;
                            insert_checked(
                                &mut self.user_types,
                                name,
                                json!({"size": size, "fields": fields, "kind": kind}),
                                &mut self.type_conflicts,
                            );
                        }
                    }
                    constants::DW_TAG_typedef => {
                        if let Some(typedef_name) =
                            self.attr_string(unit, entry, constants::DW_AT_name)?
                            && !typedef_name.is_empty()
                            && let Some(target_ref) = self.resolve_type_attr(unit_idx, entry)?
                            && let Some((agg_ref, kind, size)) =
                                self.peel_to_complete_aggregate(target_ref)?
                        {
                            let fields = self.aggregate_fields(agg_ref, 0)?;
                            insert_checked(
                                &mut self.user_types,
                                typedef_name,
                                json!({"size": size, "fields": fields, "kind": kind}),
                                &mut self.type_conflicts,
                            );
                        }
                    }
                    constants::DW_TAG_enumeration_type => {
                        if !Self::attr_flag(entry, constants::DW_AT_declaration)
                            && let Some(size) = self.enum_byte_size(die_ref)?
                        {
                            let name = self.enum_name(die_ref)?;
                            let preferred_base = self
                                .resolve_type_attr(unit_idx, entry)?
                                .and_then(|t| self.base_type_name(t).ok().flatten());
                            let signed_hint = self
                                .resolve_type_attr(unit_idx, entry)?
                                .and_then(|t| self.base_type_signed(t).ok().flatten())
                                .unwrap_or(false);
                            let constants = self.enum_constants(die_ref, signed_hint)?;
                            self.enums.push(CollectedEnum {
                                name,
                                size,
                                preferred_base,
                                constants,
                            });
                        }
                    }
                    constants::DW_TAG_variable if entry.depth() == 1 => {
                        self.register_global_variable(unit_idx, entry)?;
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn register_base_type(
        &mut self,
        unit_idx: usize,
        entry: &DebuggingInformationEntry<SliceReader<'a>, usize>,
    ) -> Result<()> {
        let unit = self.units.at(unit_idx)?;
        let Some(name) = self.attr_string(unit, entry, constants::DW_AT_name)? else {
            return Ok(());
        };
        if name.is_empty() || self.base_types.contains_key(&name) {
            return Ok(());
        }
        let Some(size) = Self::attr_u64(entry, constants::DW_AT_byte_size) else {
            return Ok(());
        };
        let encoding = match entry.attr_value(constants::DW_AT_encoding) {
            Some(AttributeValue::Encoding(enc)) => enc,
            _ => constants::DW_ATE_unsigned,
        };
        let (kind, signed) = match encoding {
            constants::DW_ATE_boolean => ("bool", true),
            constants::DW_ATE_float => ("float", true),
            constants::DW_ATE_signed_char => ("char", true),
            constants::DW_ATE_unsigned_char => ("char", false),
            constants::DW_ATE_signed => ("int", true),
            constants::DW_ATE_unsigned | constants::DW_ATE_address => ("int", false),
            _ => ("int", false),
        };
        self.base_types.insert(
            name,
            json!({"size": size, "signed": signed, "kind": kind, "endian": "little"}),
        );
        Ok(())
    }

    fn register_global_variable(
        &mut self,
        unit_idx: usize,
        entry: &DebuggingInformationEntry<SliceReader<'a>, usize>,
    ) -> Result<()> {
        let unit = self.units.at(unit_idx)?;
        let Some(name) = self.attr_string(unit, entry, constants::DW_AT_name)? else {
            return Ok(());
        };
        if name.is_empty() || self.var_conflicts.contains(&name) {
            return Ok(());
        }
        let Some(ty_ref) = self.resolve_type_attr(unit_idx, entry)? else {
            return Ok(());
        };
        let Ok(desc) = self.descriptor(Some(ty_ref), 0) else {
            return Ok(());
        };
        match self.var_types.get(&name) {
            Some(existing) if *existing != desc => {
                self.var_types.remove(&name);
                self.var_conflicts.insert(name);
            }
            Some(_) => {}
            None => {
                self.var_types.insert(name, desc);
            }
        }
        Ok(())
    }

    fn peel_to_complete_aggregate(
        &self,
        mut cur: DieRef,
    ) -> Result<Option<(DieRef, &'static str, u64)>> {
        for _ in 0..MAX_DEPTH {
            let unit = self.units.at(cur.unit)?;
            let entry = unit.entry(cur.offset).context("读取 DIE 失败")?;
            match entry.tag() {
                constants::DW_TAG_structure_type | constants::DW_TAG_union_type => {
                    if Self::attr_flag(&entry, constants::DW_AT_declaration) {
                        return Ok(None);
                    }
                    let Some(size) = Self::attr_u64(&entry, constants::DW_AT_byte_size) else {
                        return Ok(None);
                    };
                    let kind = if entry.tag() == constants::DW_TAG_union_type {
                        "union"
                    } else {
                        "struct"
                    };
                    return Ok(Some((cur, kind, size)));
                }
                constants::DW_TAG_const_type
                | constants::DW_TAG_volatile_type
                | constants::DW_TAG_restrict_type
                | constants::DW_TAG_atomic_type => {
                    let Some(next) = self.resolve_type_attr(cur.unit, &entry)? else {
                        return Ok(None);
                    };
                    cur = next;
                }
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    fn base_type_name(&self, mut cur: DieRef) -> Result<Option<String>> {
        for _ in 0..MAX_DEPTH {
            let unit = self.units.at(cur.unit)?;
            let entry = unit.entry(cur.offset).context("读取 DIE 失败")?;
            match entry.tag() {
                constants::DW_TAG_base_type => {
                    return self.attr_string(unit, &entry, constants::DW_AT_name);
                }
                constants::DW_TAG_typedef
                | constants::DW_TAG_const_type
                | constants::DW_TAG_volatile_type
                | constants::DW_TAG_restrict_type
                | constants::DW_TAG_atomic_type => {
                    let Some(next) = self.resolve_type_attr(cur.unit, &entry)? else {
                        return Ok(None);
                    };
                    cur = next;
                }
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    fn base_type_signed(&self, mut cur: DieRef) -> Result<Option<bool>> {
        for _ in 0..MAX_DEPTH {
            let unit = self.units.at(cur.unit)?;
            let entry = unit.entry(cur.offset).context("读取 DIE 失败")?;
            match entry.tag() {
                constants::DW_TAG_base_type => {
                    let signed = matches!(
                        entry.attr_value(constants::DW_AT_encoding),
                        Some(AttributeValue::Encoding(
                            constants::DW_ATE_signed
                                | constants::DW_ATE_signed_char
                                | constants::DW_ATE_float
                        ))
                    );
                    return Ok(Some(signed));
                }
                constants::DW_TAG_typedef
                | constants::DW_TAG_const_type
                | constants::DW_TAG_volatile_type
                | constants::DW_TAG_restrict_type
                | constants::DW_TAG_atomic_type => {
                    let Some(next) = self.resolve_type_attr(cur.unit, &entry)? else {
                        return Ok(None);
                    };
                    cur = next;
                }
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    fn type_byte_size(&self, mut cur: DieRef) -> Result<Option<u64>> {
        for _ in 0..MAX_DEPTH {
            let unit = self.units.at(cur.unit)?;
            let entry = unit.entry(cur.offset).context("读取 DIE 失败")?;
            if let Some(size) = Self::attr_u64(&entry, constants::DW_AT_byte_size) {
                return Ok(Some(size));
            }
            match entry.tag() {
                constants::DW_TAG_pointer_type => return Ok(Some(self.pointer_size)),
                constants::DW_TAG_typedef
                | constants::DW_TAG_const_type
                | constants::DW_TAG_volatile_type
                | constants::DW_TAG_restrict_type
                | constants::DW_TAG_atomic_type
                | constants::DW_TAG_enumeration_type => {
                    let Some(next) = self.resolve_type_attr(cur.unit, &entry)? else {
                        return Ok(None);
                    };
                    cur = next;
                }
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    fn descriptor(&mut self, die: Option<DieRef>, depth: usize) -> Result<Value> {
        self.job.check()?;
        ensure!(depth < MAX_DEPTH, "DWARF 类型引用过深");
        let Some(die_ref) = die else {
            return Ok(json!({"kind": "base", "name": "void"}));
        };
        let unit = self.units.at(die_ref.unit)?;
        let entry = unit.entry(die_ref.offset).context("读取类型 DIE 失败")?;
        Ok(match entry.tag() {
            constants::DW_TAG_base_type => {
                self.register_base_type(die_ref.unit, &entry)?;
                let name = self
                    .attr_string(unit, &entry, constants::DW_AT_name)?
                    .unwrap_or_else(|| "void".into());
                json!({"kind": "base", "name": name})
            }
            constants::DW_TAG_pointer_type => {
                let target = self.resolve_type_attr(die_ref.unit, &entry)?;
                let subtype = self.descriptor(target, depth + 1)?;
                json!({"kind": "pointer", "subtype": subtype})
            }
            constants::DW_TAG_array_type => self.array_descriptor(die_ref, depth + 1)?,
            constants::DW_TAG_structure_type | constants::DW_TAG_union_type => {
                let kind = if entry.tag() == constants::DW_TAG_union_type {
                    "union"
                } else {
                    "struct"
                };
                let name = self.aggregate_name(die_ref, depth + 1)?;
                json!({"kind": kind, "name": name})
            }
            constants::DW_TAG_enumeration_type => {
                let name = self.enum_name(die_ref)?;
                json!({"kind": "enum", "name": name})
            }
            constants::DW_TAG_typedef => {
                let target = self.resolve_type_attr(die_ref.unit, &entry)?;
                if let Some(typedef_name) = self.attr_string(unit, &entry, constants::DW_AT_name)?
                    && !typedef_name.is_empty()
                    && let Some(target_ref) = target
                    && let Some((_, kind, _)) = self.peel_to_complete_aggregate(target_ref)?
                {
                    json!({"kind": kind, "name": typedef_name})
                } else {
                    self.descriptor(target, depth + 1)?
                }
            }
            constants::DW_TAG_const_type
            | constants::DW_TAG_volatile_type
            | constants::DW_TAG_restrict_type
            | constants::DW_TAG_atomic_type => {
                let target = self.resolve_type_attr(die_ref.unit, &entry)?;
                self.descriptor(target, depth + 1)?
            }
            constants::DW_TAG_subroutine_type => json!({"kind": "function"}),
            _ => json!({"kind": "base", "name": "void"}),
        })
    }

    /// Convert `DW_TAG_array_type` preserving every `DW_TAG_subrange_type` dimension
    /// in outer-to-inner nested ISF array order.
    fn array_descriptor(&mut self, die_ref: DieRef, depth: usize) -> Result<Value> {
        let unit = self.units.at(die_ref.unit)?;
        let entry = unit.entry(die_ref.offset).context("读取数组 DIE 失败")?;
        let elem = self.resolve_type_attr(die_ref.unit, &entry)?;
        let mut dims = Vec::new();
        let mut tree = unit
            .entries_tree(Some(die_ref.offset))
            .context("遍历数组子范围失败")?;
        if let Ok(root) = tree.root() {
            let mut children = root.children();
            while let Some(child) = children.next().context("读取数组子 DIE 失败")? {
                let child_entry = child.entry();
                if child_entry.tag() != constants::DW_TAG_subrange_type {
                    continue;
                }
                let count = if let Some(count) = Self::attr_u64(child_entry, constants::DW_AT_count)
                {
                    count
                } else if let Some(upper) =
                    Self::attr_u64(child_entry, constants::DW_AT_upper_bound)
                {
                    let lower =
                        Self::attr_u64(child_entry, constants::DW_AT_lower_bound).unwrap_or(0);
                    upper
                        .checked_sub(lower)
                        .and_then(|d| d.checked_add(1))
                        .context("DWARF 数组维度溢出")?
                } else {
                    0
                };
                dims.push(count);
            }
        }
        if dims.is_empty() {
            dims.push(0);
        }
        let mut current = self.descriptor(elem, depth + 1)?;
        for &count in dims.iter().rev() {
            current = json!({"kind": "array", "count": count, "subtype": current});
        }
        Ok(current)
    }

    fn aggregate_name(&mut self, die_ref: DieRef, depth: usize) -> Result<String> {
        let unit = self.units.at(die_ref.unit)?;
        let entry = unit.entry(die_ref.offset).context("读取结构 DIE 失败")?;
        if let Some(name) = self.attr_string(unit, &entry, constants::DW_AT_name)?
            && !name.is_empty()
        {
            return Ok(name);
        }
        if let Some(cached) = self.anon_names.get(&die_ref) {
            return Ok(cached.clone());
        }
        ensure!(
            self.in_progress.insert(die_ref),
            "DWARF 匿名结构存在循环引用"
        );
        let result = (|| -> Result<String> {
            let kind = if entry.tag() == constants::DW_TAG_union_type {
                "union"
            } else {
                "struct"
            };
            let size = Self::attr_u64(&entry, constants::DW_AT_byte_size).unwrap_or(0);
            let fields = self.aggregate_fields(die_ref, depth + 1)?;
            let canonical = json!({"kind": kind, "size": size, "fields": fields});
            Ok(hashed_anon(&canonical))
        })();
        self.in_progress.remove(&die_ref);
        let name = result?;
        self.anon_names.insert(die_ref, name.clone());
        Ok(name)
    }

    fn aggregate_fields(&mut self, die_ref: DieRef, depth: usize) -> Result<Map<String, Value>> {
        self.job.check()?;
        ensure!(depth < MAX_DEPTH, "DWARF 结构成员嵌套过深");
        let unit = self.units.at(die_ref.unit)?;
        let root_entry = unit.entry(die_ref.offset).context("读取结构 DIE 失败")?;
        let is_union = root_entry.tag() == constants::DW_TAG_union_type;
        let mut members = Vec::new();
        let mut tree = unit
            .entries_tree(Some(die_ref.offset))
            .context("遍历结构成员失败")?;
        if let Ok(root) = tree.root() {
            let mut children = root.children();
            while let Some(child) = children.next().context("读取结构成员 DIE 失败")? {
                if child.entry().tag() == constants::DW_TAG_member {
                    members.push(child.entry().offset());
                }
            }
        }
        let mut out = Map::new();
        let mut anonymous = 0usize;
        for member_offset in members {
            self.job.check()?;
            let entry = unit.entry(member_offset).context("读取成员 DIE 失败")?;
            let ty_ref = self.resolve_type_attr(die_ref.unit, &entry)?;
            let ty = self.descriptor(ty_ref, depth + 1)?;

            let byte_offset = if is_union {
                0
            } else {
                Self::member_byte_offset(&entry, unit.encoding())?.unwrap_or(0)
            };

            let bit_size = Self::attr_u64(&entry, constants::DW_AT_bit_size);
            let data_bit_offset = Self::attr_u64(&entry, constants::DW_AT_data_bit_offset);
            let legacy_bit_offset = Self::attr_u64(&entry, constants::DW_AT_bit_offset);

            let mut field = if let Some(width) = bit_size {
                let (offset, bit_pos) = if let Some(dbo) = data_bit_offset {
                    (dbo / 8, dbo % 8)
                } else if let Some(lbo) = legacy_bit_offset {
                    // DWARF v2/v3: bit_offset counts from MSB of storage unit on little-endian.
                    let storage_bytes = Self::attr_u64(&entry, constants::DW_AT_byte_size)
                        .or_else(|| ty_ref.and_then(|r| self.type_byte_size(r).ok().flatten()))
                        .context("DWARF v2/v3 位域缺少存储宽度")?;
                    let storage_bits = storage_bytes
                        .checked_mul(8)
                        .context("DWARF 位域存储宽度溢出")?;
                    let from_lsb = storage_bits
                        .checked_sub(lbo)
                        .and_then(|v| v.checked_sub(width))
                        .context("DWARF 位域偏移越界")?;
                    let total_bits = byte_offset
                        .checked_mul(8)
                        .and_then(|b| b.checked_add(from_lsb))
                        .context("DWARF 位偏移溢出")?;
                    (total_bits / 8, total_bits % 8)
                } else {
                    (byte_offset, 0)
                };
                json!({
                    "offset": offset,
                    "type": {
                        "kind": "bitfield",
                        "bit_length": width,
                        "bit_position": bit_pos,
                        "type": ty,
                    }
                })
            } else {
                json!({"offset": byte_offset, "type": ty})
            };

            let name = match self.attr_string(unit, &entry, constants::DW_AT_name)? {
                Some(name) if !name.is_empty() => name,
                _ => {
                    let name = format!("unnamed_field_{anonymous:x}");
                    anonymous += 1;
                    if let Some(obj) = field.as_object_mut() {
                        obj.insert("anonymous".into(), json!(true));
                    }
                    name
                }
            };
            out.insert(name, field);
        }
        Ok(out)
    }

    fn member_byte_offset(
        entry: &DebuggingInformationEntry<SliceReader<'a>, usize>,
        encoding: gimli::Encoding,
    ) -> Result<Option<u64>> {
        let Some(value) = entry.attr_value(constants::DW_AT_data_member_location) else {
            return Ok(None);
        };
        if let Some(u) = value.udata_value() {
            return Ok(Some(u));
        }
        if let Some(s) = value.sdata_value() {
            return Ok(Some(u64::try_from(s).context("成员偏移为负数")?));
        }
        if let Some(expr) = value.exprloc_value() {
            let mut ops = expr.operations(encoding);
            if let Ok(Some(op)) = ops.next() {
                match op {
                    gimli::Operation::PlusConstant { value } => return Ok(Some(value)),
                    gimli::Operation::UnsignedConstant { value } => return Ok(Some(value)),
                    _ => {}
                }
            }
        }
        Ok(None)
    }

    fn enum_byte_size(&self, die_ref: DieRef) -> Result<Option<u64>> {
        let unit = self.units.at(die_ref.unit)?;
        let entry = unit.entry(die_ref.offset).context("读取枚举 DIE 失败")?;
        if let Some(size) = Self::attr_u64(&entry, constants::DW_AT_byte_size) {
            return Ok(Some(size));
        }
        if let Some(ty_ref) = self.resolve_type_attr(die_ref.unit, &entry)? {
            return self.type_byte_size(ty_ref);
        }
        Ok(None)
    }

    fn enum_name(&mut self, die_ref: DieRef) -> Result<String> {
        let unit = self.units.at(die_ref.unit)?;
        let entry = unit.entry(die_ref.offset).context("读取枚举 DIE 失败")?;
        if let Some(name) = self.attr_string(unit, &entry, constants::DW_AT_name)?
            && !name.is_empty()
        {
            return Ok(name);
        }
        if let Some(cached) = self.anon_names.get(&die_ref) {
            return Ok(cached.clone());
        }
        let size = self.enum_byte_size(die_ref)?.unwrap_or(4);
        let signed_hint = self
            .resolve_type_attr(die_ref.unit, &entry)?
            .and_then(|t| self.base_type_signed(t).ok().flatten())
            .unwrap_or(false);
        let constants = self.enum_constants(die_ref, signed_hint)?;
        let name = hashed_anon(&json!({"kind": "enum", "size": size, "constants": constants}));
        self.anon_names.insert(die_ref, name.clone());
        Ok(name)
    }

    fn enum_constants(&self, die_ref: DieRef, signed_hint: bool) -> Result<Map<String, Value>> {
        let unit = self.units.at(die_ref.unit)?;
        let mut out = Map::new();
        let mut tree = unit
            .entries_tree(Some(die_ref.offset))
            .context("遍历枚举项失败")?;
        if let Ok(root) = tree.root() {
            let mut children = root.children();
            while let Some(child) = children.next().context("读取枚举项 DIE 失败")? {
                self.job.check()?;
                let entry = child.entry();
                if entry.tag() != constants::DW_TAG_enumerator {
                    continue;
                }
                let Some(name) = self.attr_string(unit, entry, constants::DW_AT_name)? else {
                    continue;
                };
                if let Some(val) = entry.attr_value(constants::DW_AT_const_value) {
                    let json_val = match val {
                        AttributeValue::Sdata(s) => json!(s),
                        AttributeValue::Udata(u) => {
                            if let Ok(s) = i64::try_from(u) {
                                json!(s)
                            } else {
                                json!(u)
                            }
                        }
                        other => {
                            if signed_hint {
                                if let Some(s) = other.sdata_value() {
                                    json!(s)
                                } else if let Some(u) = other.udata_value() {
                                    json!(u)
                                } else {
                                    continue;
                                }
                            } else if let Some(u) = other.udata_value() {
                                if let Ok(s) = i64::try_from(u) {
                                    json!(s)
                                } else {
                                    json!(u)
                                }
                            } else if let Some(s) = other.sdata_value() {
                                json!(s)
                            } else {
                                continue;
                            }
                        }
                    };
                    out.insert(name, json_val);
                }
            }
        }
        Ok(out)
    }
}

fn read_linux_banner<'a, O: Object<'a>>(obj: &'a O, address: u64) -> Result<Option<Vec<u8>>> {
    for section in obj.sections() {
        let start = section.address();
        let size = section.size();
        let Some(end) = start.checked_add(size) else {
            continue;
        };
        if address < start || address >= end {
            continue;
        }
        let data = section
            .data()
            .context("读取 linux_banner 所在 ELF 节失败")?;
        let offset = usize::try_from(address - start)?;
        let Some(tail) = data.get(offset..) else {
            continue;
        };
        let capped = tail.get(..tail.len().min(65536)).unwrap_or(tail);
        if !capped.starts_with(b"Linux version ") {
            continue;
        }
        if let Some(nul) = capped.iter().position(|b| *b == 0) {
            return Ok(Some(capped.at(..=nul)?.to_vec()));
        }
    }
    Ok(None)
}

fn extract_elf_symbols<'a, O: Object<'a>>(
    obj: &'a O,
    var_types: &HashMap<String, Value>,
    var_conflicts: &HashSet<String>,
    job: &Job,
) -> Result<Map<String, Value>> {
    // Track (address, is_global) so global definitions take precedence over local ones.
    let mut chosen: BTreeMap<String, (u64, bool)> = BTreeMap::new();
    for (idx, sym) in obj.symbols().enumerate() {
        if idx.is_multiple_of(4096) {
            job.check()?;
        }
        if sym.is_undefined() || matches!(sym.kind(), SymbolKind::Section | SymbolKind::File) {
            continue;
        }
        let Ok(name) = sym.name() else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let is_global = sym.is_global();
        let addr = sym.address();
        match chosen.get(name) {
            Some(&(_, prev_global)) if prev_global && !is_global => {}
            Some(&(_, prev_global)) if prev_global == is_global => {}
            _ => {
                chosen.insert(name.to_owned(), (addr, is_global));
            }
        }
    }

    let mut symbols = Map::new();
    for (idx, (name, (addr, _))) in chosen.into_iter().enumerate() {
        if idx.is_multiple_of(4096) {
            job.check()?;
        }
        let mut entry = Map::new();
        entry.insert("address".into(), json!(addr));
        if var_conflicts.contains(&name) {
            entry.insert("type_conflict".into(), json!(true));
        } else if let Some(ty) = var_types.get(&name) {
            entry.insert("type".into(), ty.clone());
        }
        if name == "linux_banner"
            && let Some(banner) = read_linux_banner(obj, addr)?
        {
            entry.insert(
                "constant_data".into(),
                json!(base64::engine::general_purpose::STANDARD.encode(&banner)),
            );
        }
        symbols.insert(name, Value::Object(entry));
    }
    Ok(symbols)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SectionComparison {
    pub matched: usize,
    pub missing_in_native: usize,
    pub extra_in_native: usize,
    pub mismatched: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IsfComparison {
    pub banner_matches: bool,
    pub base_types: SectionComparison,
    pub user_types: SectionComparison,
    pub enums: SectionComparison,
    pub symbols: SectionComparison,
    pub samples: Vec<String>,
}

impl IsfComparison {
    pub fn is_exact_parity(&self) -> bool {
        self.banner_matches
            && self.base_types.missing_in_native == 0
            && self.base_types.mismatched == 0
            && self.user_types.missing_in_native == 0
            && self.user_types.mismatched == 0
            && self.enums.missing_in_native == 0
            && self.enums.mismatched == 0
            && self.symbols.missing_in_native == 0
            && self.symbols.mismatched == 0
    }
}

fn push_sample(samples: &mut Vec<String>, message: String) {
    if samples.len() < MAX_DIFF_SAMPLES {
        samples.push(message);
    }
}

/// Compare a native-DWARF ISF against a reference ISF (e.g. `dwarf2json`) across
/// banner, `base_types`, `user_types` (sizes, offsets, bitfields, kinds), `enums`, and `symbols`.
pub fn compare_isf(native: &Value, reference: &Value) -> Result<IsfComparison> {
    let mut report = IsfComparison {
        banner_matches: native
            .key("symbols")
            .key("linux_banner")
            .key("constant_data")
            == reference
                .key("symbols")
                .key("linux_banner")
                .key("constant_data"),
        ..Default::default()
    };
    if !report.banner_matches {
        push_sample(
            &mut report.samples,
            "linux_banner constant_data 不一致".into(),
        );
    }

    // 1. base_types
    let ref_base = reference
        .key("base_types")
        .as_object()
        .context("参考 ISF 缺少 base_types")?;
    let nat_base = native
        .key("base_types")
        .as_object()
        .context("原生 ISF 缺少 base_types")?;
    for (name, expected) in ref_base {
        match nat_base.get(name) {
            None => {
                report.base_types.missing_in_native += 1;
                push_sample(&mut report.samples, format!("base_type 缺失: {name}"));
            }
            Some(actual)
                if actual.key("size") == expected.key("size")
                    && actual.key("signed") == expected.key("signed")
                    && actual.key("kind") == expected.key("kind") =>
            {
                report.base_types.matched += 1;
            }
            Some(actual) => {
                report.base_types.mismatched += 1;
                push_sample(
                    &mut report.samples,
                    format!("base_type 不一致 {name}: native={actual}, ref={expected}"),
                );
            }
        }
    }
    report.base_types.extra_in_native = nat_base
        .keys()
        .filter(|k| !ref_base.contains_key(*k))
        .count();

    // 2. user_types (compare named types; unnamed content hashes may differ across producers)
    let ref_users = reference
        .key("user_types")
        .as_object()
        .context("参考 ISF 缺少 user_types")?;
    let nat_users = native
        .key("user_types")
        .as_object()
        .context("原生 ISF 缺少 user_types")?;
    for (name, expected) in ref_users {
        if name.starts_with("unnamed_") {
            continue;
        }
        match nat_users.get(name) {
            None => {
                report.user_types.missing_in_native += 1;
                push_sample(&mut report.samples, format!("user_type 缺失: {name}"));
            }
            Some(actual) => {
                if let Some(reason) = compare_user_type(name, actual, expected) {
                    report.user_types.mismatched += 1;
                    push_sample(&mut report.samples, reason);
                } else {
                    report.user_types.matched += 1;
                }
            }
        }
    }
    report.user_types.extra_in_native = nat_users
        .keys()
        .filter(|k| !k.starts_with("unnamed_") && !ref_users.contains_key(*k))
        .count();

    // 3. enums
    let ref_enums = reference
        .key("enums")
        .as_object()
        .context("参考 ISF 缺少 enums")?;
    let nat_enums = native
        .key("enums")
        .as_object()
        .context("原生 ISF 缺少 enums")?;
    for (name, expected) in ref_enums {
        if name.starts_with("unnamed_") {
            continue;
        }
        match nat_enums.get(name) {
            None => {
                report.enums.missing_in_native += 1;
                push_sample(&mut report.samples, format!("enum 缺失: {name}"));
            }
            Some(actual)
                if actual.key("size") == expected.key("size")
                    && actual.key("constants") == expected.key("constants") =>
            {
                report.enums.matched += 1;
            }
            Some(_) => {
                report.enums.mismatched += 1;
                push_sample(&mut report.samples, format!("enum 定义不一致: {name}"));
            }
        }
    }
    report.enums.extra_in_native = nat_enums
        .keys()
        .filter(|k| !k.starts_with("unnamed_") && !ref_enums.contains_key(*k))
        .count();

    // 4. symbols
    let ref_syms = reference
        .key("symbols")
        .as_object()
        .context("参考 ISF 缺少 symbols")?;
    let nat_syms = native
        .key("symbols")
        .as_object()
        .context("原生 ISF 缺少 symbols")?;
    for (name, expected) in ref_syms {
        match nat_syms.get(name) {
            None => {
                report.symbols.missing_in_native += 1;
                push_sample(&mut report.samples, format!("symbol 缺失: {name}"));
            }
            Some(actual) => {
                let addr_ok = actual.key("address") == expected.key("address");
                let type_ok = match (expected.get("type"), actual.get("type")) {
                    (None, _) => true,
                    (Some(exp_ty), Some(act_ty)) => types_compatible(act_ty, exp_ty),
                    (Some(_), None) => false,
                };
                if addr_ok && type_ok {
                    report.symbols.matched += 1;
                } else {
                    report.symbols.mismatched += 1;
                    push_sample(
                        &mut report.samples,
                        format!("symbol 不一致 {name}: addr_ok={addr_ok}, type_ok={type_ok}"),
                    );
                }
            }
        }
    }
    report.symbols.extra_in_native = nat_syms
        .keys()
        .filter(|k| !ref_syms.contains_key(*k))
        .count();

    Ok(report)
}

fn compare_user_type(name: &str, actual: &Value, expected: &Value) -> Option<String> {
    if actual.key("kind") != expected.key("kind") {
        return Some(format!(
            "user_type {name} kind 不一致: native={}, ref={}",
            actual.key("kind"),
            expected.key("kind")
        ));
    }
    if actual.key("size") != expected.key("size") {
        return Some(format!(
            "user_type {name} size 不一致: native={}, ref={}",
            actual.key("size"),
            expected.key("size")
        ));
    }
    let (Some(act_fields), Some(exp_fields)) = (
        actual.key("fields").as_object(),
        expected.key("fields").as_object(),
    ) else {
        return Some(format!("user_type {name} 缺少 fields"));
    };
    let mut keys = BTreeSet::new();
    for k in exp_fields.keys() {
        if !k.starts_with("unnamed_field_") {
            keys.insert(k.as_str());
        }
    }
    for field_name in keys {
        let Some(exp_f) = exp_fields.get(field_name) else {
            continue;
        };
        let Some(act_f) = act_fields.get(field_name) else {
            return Some(format!("user_type {name} 缺少字段 {field_name}"));
        };
        if act_f.key("offset") != exp_f.key("offset") {
            return Some(format!(
                "user_type {name}.{field_name} offset 不一致: native={}, ref={}",
                act_f.key("offset"),
                exp_f.key("offset")
            ));
        }
        if !types_compatible(act_f.key("type"), exp_f.key("type")) {
            return Some(format!(
                "user_type {name}.{field_name} 类型不一致: native={}, ref={}",
                act_f.key("type"),
                exp_f.key("type")
            ));
        }
    }
    None
}

fn types_compatible(actual: &Value, expected: &Value) -> bool {
    if actual.key("kind") != expected.key("kind") {
        return false;
    }
    match expected.key("kind").as_str() {
        Some("base") => actual.key("name") == expected.key("name"),
        Some("struct" | "union" | "enum") => {
            let exp_name = expected.key("name").as_str().unwrap_or("");
            let act_name = actual.key("name").as_str().unwrap_or("");
            (exp_name.starts_with("unnamed_") && act_name.starts_with("unnamed_"))
                || act_name == exp_name
        }
        Some("pointer") => types_compatible(actual.key("subtype"), expected.key("subtype")),
        Some("array") => {
            actual.key("count") == expected.key("count")
                && types_compatible(actual.key("subtype"), expected.key("subtype"))
        }
        Some("bitfield") => {
            actual.key("bit_length") == expected.key("bit_length")
                && actual.key("bit_position") == expected.key("bit_position")
                && types_compatible(actual.key("type"), expected.key("type"))
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{image::Image, prepare::IsfConverter, symbols::Isf};
    use gimli::write::{
        AttributeValue as WAttr, Dwarf as WDwarf, EndianVec, Sections as WSections, Unit as WUnit,
    };
    use object::{
        Endianness, elf,
        write::elf::{
            FileHeader as ElfFileHeader, ProgramHeader as ElfProgramHeader,
            SectionHeader as ElfSectionHeader, Sym as ElfSym, Writer as ElfWriter,
        },
    };
    use std::io::Write as _;

    #[derive(Clone, Copy)]
    enum CompressionMode {
        None,
        Zlib,
        Zstd,
    }

    const BANNER: &[u8] = b"Linux version 6.8.0-native-dwarf (gcc) #1 SMP\0";
    const BUILD_ID_BYTES: [u8; 20] = [
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    ];
    const BANNER_VA: u64 = 0xffff_ffff_8000_0000;
    const PGT_VA: u64 = 0xffff_ffff_8000_1000;
    const INIT_VA: u64 = 0xffff_ffff_8000_2000;
    const FILES_VA: u64 = 0xffff_ffff_8000_3000;
    const CONFLICT_VA: u64 = 0xffff_ffff_8000_4000;

    fn gnu_build_id_note(id: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&4u32.to_le_bytes()); // namesz ("GNU\0")
        out.extend_from_slice(&(id.len() as u32).to_le_bytes());
        out.extend_from_slice(&3u32.to_le_bytes()); // NT_GNU_BUILD_ID
        out.extend_from_slice(b"GNU\0");
        out.extend_from_slice(id);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out
    }

    fn compress_elf_section(raw: &[u8], mode: CompressionMode) -> (Vec<u8>, u64) {
        match mode {
            CompressionMode::None => (raw.to_vec(), 0),
            CompressionMode::Zlib => {
                let mut enc =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(raw).unwrap();
                let payload = enc.finish().unwrap();
                let mut out = Vec::with_capacity(24 + payload.len());
                // Elf64_Chdr: ch_type(u32), ch_reserved(u32), ch_size(u64), ch_addralign(u64)
                out.extend_from_slice(&elf::ELFCOMPRESS_ZLIB.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&(raw.len() as u64).to_le_bytes());
                out.extend_from_slice(&1u64.to_le_bytes());
                out.extend_from_slice(&payload);
                (out, u64::from(elf::SHF_COMPRESSED))
            }
            CompressionMode::Zstd => {
                let payload = zstd::stream::encode_all(raw, 1).unwrap();
                let mut out = Vec::with_capacity(24 + payload.len());
                out.extend_from_slice(&elf::ELFCOMPRESS_ZSTD.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&(raw.len() as u64).to_le_bytes());
                out.extend_from_slice(&1u64.to_le_bytes());
                out.extend_from_slice(&payload);
                (out, u64::from(elf::SHF_COMPRESSED))
            }
        }
    }

    fn build_synthetic_kernel_elf(dwarf_version: u16, mode: CompressionMode) -> Vec<u8> {
        let encoding = gimli::Encoding {
            format: gimli::Format::Dwarf32,
            version: dwarf_version,
            address_size: 8,
        };
        let mut dwarf = WDwarf::new();

        // --- CU 1: kernel types & init_task / shared_conflict ---
        let cu1_id = dwarf
            .units
            .add(WUnit::new(encoding, gimli::write::LineProgram::none()));
        let str_id =
            |dwarf: &mut WDwarf, s: &str| WAttr::StringRef(dwarf.strings.add(s.as_bytes()));

        let int_name = str_id(&mut dwarf, "int");
        let uint_name = str_id(&mut dwarf, "unsigned int");
        let ulong_name = str_id(&mut dwarf, "long unsigned int");
        let char_name = str_id(&mut dwarf, "char");
        let bool_name = str_id(&mut dwarf, "_Bool");
        let list_head_name = str_id(&mut dwarf, "list_head");
        let next_name = str_id(&mut dwarf, "next");
        let prev_name = str_id(&mut dwarf, "prev");
        let val_name = str_id(&mut dwarf, "val");
        let kuid_name = str_id(&mut dwarf, "kuid_t");
        let state_enum_name = str_id(&mut dwarf, "task_state");
        let task_running_name = str_id(&mut dwarf, "TASK_RUNNING");
        let task_err_name = str_id(&mut dwarf, "TASK_ERR");
        let task_struct_name = str_id(&mut dwarf, "task_struct");
        let tasks_name = str_id(&mut dwarf, "tasks");
        let pid_name = str_id(&mut dwarf, "pid");
        let comm_name = str_id(&mut dwarf, "comm");
        let real_parent_name = str_id(&mut dwarf, "real_parent");
        let files_name = str_id(&mut dwarf, "files");
        let uid_name = str_id(&mut dwarf, "uid");
        let matrix_name = str_id(&mut dwarf, "matrix");
        let state_name = str_id(&mut dwarf, "state");
        let flags_modern_name = str_id(&mut dwarf, "flags_modern");
        let flags_legacy_name = str_id(&mut dwarf, "flags_legacy");
        let inner_name = str_id(&mut dwarf, "inner");
        let init_task_name = str_id(&mut dwarf, "init_task");
        let conflict_name = str_id(&mut dwarf, "shared_conflict");
        let ulong_name_cu2 = str_id(&mut dwarf, "long unsigned int");
        let conflict_name_cu2 = str_id(&mut dwarf, "shared_conflict");

        {
            let unit = dwarf.units.get_mut(cu1_id);
            let root = unit.root();

            let ty_int = unit.add(root, constants::DW_TAG_base_type);
            unit.get_mut(ty_int).set(constants::DW_AT_name, int_name);
            unit.get_mut(ty_int)
                .set(constants::DW_AT_byte_size, WAttr::Data1(4));
            unit.get_mut(ty_int).set(
                constants::DW_AT_encoding,
                WAttr::Encoding(constants::DW_ATE_signed),
            );

            let ty_uint = unit.add(root, constants::DW_TAG_base_type);
            unit.get_mut(ty_uint).set(constants::DW_AT_name, uint_name);
            unit.get_mut(ty_uint)
                .set(constants::DW_AT_byte_size, WAttr::Data1(4));
            unit.get_mut(ty_uint).set(
                constants::DW_AT_encoding,
                WAttr::Encoding(constants::DW_ATE_unsigned),
            );

            let ty_ulong = unit.add(root, constants::DW_TAG_base_type);
            unit.get_mut(ty_ulong)
                .set(constants::DW_AT_name, ulong_name);
            unit.get_mut(ty_ulong)
                .set(constants::DW_AT_byte_size, WAttr::Data1(8));
            unit.get_mut(ty_ulong).set(
                constants::DW_AT_encoding,
                WAttr::Encoding(constants::DW_ATE_unsigned),
            );

            let ty_char = unit.add(root, constants::DW_TAG_base_type);
            unit.get_mut(ty_char).set(constants::DW_AT_name, char_name);
            unit.get_mut(ty_char)
                .set(constants::DW_AT_byte_size, WAttr::Data1(1));
            unit.get_mut(ty_char).set(
                constants::DW_AT_encoding,
                WAttr::Encoding(constants::DW_ATE_signed_char),
            );

            let ty_bool = unit.add(root, constants::DW_TAG_base_type);
            unit.get_mut(ty_bool).set(constants::DW_AT_name, bool_name);
            unit.get_mut(ty_bool)
                .set(constants::DW_AT_byte_size, WAttr::Data1(1));
            unit.get_mut(ty_bool).set(
                constants::DW_AT_encoding,
                WAttr::Encoding(constants::DW_ATE_boolean),
            );

            // struct list_head { struct list_head *next, *prev; }
            let ty_list_head = unit.add(root, constants::DW_TAG_structure_type);
            let ty_list_head_ptr = unit.add(root, constants::DW_TAG_pointer_type);
            unit.get_mut(ty_list_head_ptr)
                .set(constants::DW_AT_byte_size, WAttr::Data1(8));
            unit.get_mut(ty_list_head_ptr)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_list_head));
            unit.get_mut(ty_list_head)
                .set(constants::DW_AT_name, list_head_name);
            unit.get_mut(ty_list_head)
                .set(constants::DW_AT_byte_size, WAttr::Data1(16));
            let m_next = unit.add(ty_list_head, constants::DW_TAG_member);
            unit.get_mut(m_next).set(constants::DW_AT_name, next_name);
            unit.get_mut(m_next)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_list_head_ptr));
            unit.get_mut(m_next)
                .set(constants::DW_AT_data_member_location, WAttr::Udata(0));
            let m_prev = unit.add(ty_list_head, constants::DW_TAG_member);
            unit.get_mut(m_prev).set(constants::DW_AT_name, prev_name);
            unit.get_mut(m_prev)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_list_head_ptr));
            unit.get_mut(m_prev)
                .set(constants::DW_AT_data_member_location, WAttr::Udata(8));

            // typedef struct { unsigned int val; } kuid_t;
            let anon_kuid = unit.add(root, constants::DW_TAG_structure_type);
            unit.get_mut(anon_kuid)
                .set(constants::DW_AT_byte_size, WAttr::Data1(4));
            let m_val = unit.add(anon_kuid, constants::DW_TAG_member);
            unit.get_mut(m_val).set(constants::DW_AT_name, val_name);
            unit.get_mut(m_val)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_uint));
            unit.get_mut(m_val)
                .set(constants::DW_AT_data_member_location, WAttr::Udata(0));
            let ty_kuid = unit.add(root, constants::DW_TAG_typedef);
            unit.get_mut(ty_kuid).set(constants::DW_AT_name, kuid_name);
            unit.get_mut(ty_kuid)
                .set(constants::DW_AT_type, WAttr::UnitRef(anon_kuid));

            // enum task_state { TASK_RUNNING = 0, TASK_ERR = -1 }
            let ty_enum = unit.add(root, constants::DW_TAG_enumeration_type);
            unit.get_mut(ty_enum)
                .set(constants::DW_AT_name, state_enum_name);
            unit.get_mut(ty_enum)
                .set(constants::DW_AT_byte_size, WAttr::Data1(4));
            unit.get_mut(ty_enum)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_int));
            let e0 = unit.add(ty_enum, constants::DW_TAG_enumerator);
            unit.get_mut(e0)
                .set(constants::DW_AT_name, task_running_name);
            unit.get_mut(e0)
                .set(constants::DW_AT_const_value, WAttr::Sdata(0));
            let e1 = unit.add(ty_enum, constants::DW_TAG_enumerator);
            unit.get_mut(e1).set(constants::DW_AT_name, task_err_name);
            unit.get_mut(e1)
                .set(constants::DW_AT_const_value, WAttr::Sdata(-1));

            // char[16]
            let ty_comm = unit.add(root, constants::DW_TAG_array_type);
            unit.get_mut(ty_comm)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_char));
            let sub_comm = unit.add(ty_comm, constants::DW_TAG_subrange_type);
            unit.get_mut(sub_comm)
                .set(constants::DW_AT_upper_bound, WAttr::Udata(15));

            // int[2][3] (multi-dimensional DWARF array with two DW_TAG_subrange_type children)
            let ty_matrix = unit.add(root, constants::DW_TAG_array_type);
            unit.get_mut(ty_matrix)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_int));
            let sub0 = unit.add(ty_matrix, constants::DW_TAG_subrange_type);
            unit.get_mut(sub0)
                .set(constants::DW_AT_count, WAttr::Udata(2));
            let sub1 = unit.add(ty_matrix, constants::DW_TAG_subrange_type);
            unit.get_mut(sub1)
                .set(constants::DW_AT_count, WAttr::Udata(3));

            // void *
            let ty_void_ptr = unit.add(root, constants::DW_TAG_pointer_type);
            unit.get_mut(ty_void_ptr)
                .set(constants::DW_AT_byte_size, WAttr::Data1(8));

            // Anonymous nested struct { unsigned int inner; }
            let ty_anon_nested = unit.add(root, constants::DW_TAG_structure_type);
            unit.get_mut(ty_anon_nested)
                .set(constants::DW_AT_byte_size, WAttr::Data1(4));
            let m_inner = unit.add(ty_anon_nested, constants::DW_TAG_member);
            unit.get_mut(m_inner).set(constants::DW_AT_name, inner_name);
            unit.get_mut(m_inner)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_uint));
            unit.get_mut(m_inner)
                .set(constants::DW_AT_data_member_location, WAttr::Udata(0));

            // struct task_struct
            let ty_task = unit.add(root, constants::DW_TAG_structure_type);
            let ty_task_ptr = unit.add(root, constants::DW_TAG_pointer_type);
            unit.get_mut(ty_task_ptr)
                .set(constants::DW_AT_byte_size, WAttr::Data1(8));
            unit.get_mut(ty_task_ptr)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_task));
            unit.get_mut(ty_task)
                .set(constants::DW_AT_name, task_struct_name);
            unit.get_mut(ty_task)
                .set(constants::DW_AT_byte_size, WAttr::Data1(104));

            for (name, ty_ref, off) in [
                (tasks_name, ty_list_head, 0u64),
                (pid_name, ty_int, 16),
                (comm_name, ty_comm, 24),
                (real_parent_name, ty_task_ptr, 40),
                (files_name, ty_void_ptr, 48),
                (uid_name, ty_kuid, 56),
                (matrix_name, ty_matrix, 64),
                (state_name, ty_enum, 88),
            ] {
                let m = unit.add(ty_task, constants::DW_TAG_member);
                unit.get_mut(m).set(constants::DW_AT_name, name);
                unit.get_mut(m)
                    .set(constants::DW_AT_type, WAttr::UnitRef(ty_ref));
                unit.get_mut(m)
                    .set(constants::DW_AT_data_member_location, WAttr::Udata(off));
            }

            // DWARF v4/v5 bitfield: DW_AT_data_bit_offset = 92*8 + 2, bit_size = 3
            let m_bf_modern = unit.add(ty_task, constants::DW_TAG_member);
            unit.get_mut(m_bf_modern)
                .set(constants::DW_AT_name, flags_modern_name);
            unit.get_mut(m_bf_modern)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_uint));
            unit.get_mut(m_bf_modern)
                .set(constants::DW_AT_bit_size, WAttr::Data1(3));
            unit.get_mut(m_bf_modern)
                .set(constants::DW_AT_data_bit_offset, WAttr::Udata(92 * 8 + 2));

            // Legacy DWARF v2/v3 bitfield: byte_offset=96, byte_size=4, bit_size=5, bit_offset=24 -> bit_pos = 32 - 24 - 5 = 3
            let m_bf_legacy = unit.add(ty_task, constants::DW_TAG_member);
            unit.get_mut(m_bf_legacy)
                .set(constants::DW_AT_name, flags_legacy_name);
            unit.get_mut(m_bf_legacy)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_uint));
            unit.get_mut(m_bf_legacy)
                .set(constants::DW_AT_data_member_location, WAttr::Udata(96));
            unit.get_mut(m_bf_legacy)
                .set(constants::DW_AT_byte_size, WAttr::Data1(4));
            unit.get_mut(m_bf_legacy)
                .set(constants::DW_AT_bit_size, WAttr::Data1(5));
            unit.get_mut(m_bf_legacy)
                .set(constants::DW_AT_bit_offset, WAttr::Data1(24));

            // Anonymous nested struct member @ 100
            let m_anon = unit.add(ty_task, constants::DW_TAG_member);
            unit.get_mut(m_anon)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_anon_nested));
            unit.get_mut(m_anon)
                .set(constants::DW_AT_data_member_location, WAttr::Udata(100));

            // Global variables at CU depth 1
            let v_init = unit.add(root, constants::DW_TAG_variable);
            unit.get_mut(v_init)
                .set(constants::DW_AT_name, init_task_name);
            unit.get_mut(v_init)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_task));

            let v_conflict1 = unit.add(root, constants::DW_TAG_variable);
            unit.get_mut(v_conflict1)
                .set(constants::DW_AT_name, conflict_name);
            unit.get_mut(v_conflict1)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_int));
        }

        // --- CU 2: conflicting global variable `shared_conflict` ---
        let cu2_id = dwarf
            .units
            .add(WUnit::new(encoding, gimli::write::LineProgram::none()));
        {
            let unit = dwarf.units.get_mut(cu2_id);
            let root = unit.root();
            let ty_ulong = unit.add(root, constants::DW_TAG_base_type);
            unit.get_mut(ty_ulong)
                .set(constants::DW_AT_name, ulong_name_cu2);
            unit.get_mut(ty_ulong)
                .set(constants::DW_AT_byte_size, WAttr::Data1(8));
            unit.get_mut(ty_ulong).set(
                constants::DW_AT_encoding,
                WAttr::Encoding(constants::DW_ATE_unsigned),
            );
            let v_conflict2 = unit.add(root, constants::DW_TAG_variable);
            unit.get_mut(v_conflict2)
                .set(constants::DW_AT_name, conflict_name_cu2);
            unit.get_mut(v_conflict2)
                .set(constants::DW_AT_type, WAttr::UnitRef(ty_ulong));
        }

        let mut sections = WSections::new(EndianVec::new(LittleEndian));
        dwarf.write(&mut sections).unwrap();
        let mut dwarf_blobs: Vec<(&'static str, Vec<u8>, u64)> = Vec::new();
        let _: std::result::Result<(), ()> = sections.for_each(|id, data| {
            let raw = data.slice();
            if raw.is_empty() {
                return Ok(());
            }
            let (blob, flags) = if id == SectionId::DebugInfo {
                compress_elf_section(raw, mode)
            } else {
                (raw.to_vec(), 0)
            };
            dwarf_blobs.push((id.name(), blob, flags));
            Ok(())
        });

        // Assemble ELF64 ET_EXEC with .rodata, .note.gnu.build-id, DWARF sections, and .symtab
        let note_data = gnu_build_id_note(&BUILD_ID_BYTES);
        let mut out = Vec::new();
        let mut writer = ElfWriter::new(Endianness::Little, true, &mut out);

        writer.reserve_file_header();
        writer.reserve_program_headers(1); // PT_NOTE
        writer.reserve_null_section_index();

        let rodata_name = writer.add_section_name(b".rodata");
        let rodata_idx = writer.reserve_section_index();
        let note_name = writer.add_section_name(b".note.gnu.build-id");
        let _note_idx = writer.reserve_section_index();

        let mut dwarf_meta = Vec::new();
        for &(sec_name, _, _) in &dwarf_blobs {
            let sid = writer.add_section_name(sec_name.as_bytes());
            let idx = writer.reserve_section_index();
            dwarf_meta.push((sid, idx));
        }

        writer.reserve_symtab_section_index();
        writer.reserve_strtab_section_index();
        writer.reserve_shstrtab_section_index();

        let syms = [
            ("linux_banner", BANNER_VA, BANNER.len() as u64, rodata_idx),
            ("init_top_pgt", PGT_VA, 4096, rodata_idx),
            ("init_task", INIT_VA, 104, rodata_idx),
            ("init_files", FILES_VA, 64, rodata_idx),
            ("shared_conflict", CONFLICT_VA, 8, rodata_idx),
        ];
        writer.reserve_null_symbol_index();
        let sym_name_ids: Vec<_> = syms
            .iter()
            .map(|(name, _, _, idx)| {
                let nid = writer.add_string(name.as_bytes());
                writer.reserve_symbol_index(Some(*idx));
                nid
            })
            .collect();

        let rodata_off = writer.reserve(BANNER.len(), 8);
        let note_off = writer.reserve(note_data.len(), 4);
        let mut dwarf_offs = Vec::new();
        for (_, blob, _) in &dwarf_blobs {
            dwarf_offs.push(writer.reserve(blob.len(), 8));
        }
        writer.reserve_symtab();
        writer.reserve_strtab();
        writer.reserve_shstrtab();
        writer.reserve_section_headers();

        writer
            .write_file_header(&ElfFileHeader {
                os_abi: elf::ELFOSABI_NONE,
                abi_version: 0,
                e_type: elf::ET_EXEC,
                e_machine: elf::EM_X86_64,
                e_entry: 0,
                e_flags: 0,
            })
            .unwrap();
        writer.write_align_program_headers();
        writer.write_program_header(&ElfProgramHeader {
            p_type: elf::PT_NOTE,
            p_flags: elf::PF_R,
            p_offset: note_off as u64,
            p_vaddr: BANNER_VA + 0x500,
            p_paddr: BANNER_VA + 0x500,
            p_filesz: note_data.len() as u64,
            p_memsz: note_data.len() as u64,
            p_align: 4,
        });

        writer.write_align(8);
        writer.write(BANNER);
        writer.write_align(4);
        writer.write(&note_data);
        for (_, blob, _) in &dwarf_blobs {
            writer.write_align(8);
            writer.write(blob);
        }

        writer.write_null_symbol();
        for ((_, addr, size, idx), nid) in syms.iter().zip(sym_name_ids) {
            writer.write_symbol(&ElfSym {
                name: Some(nid),
                section: Some(*idx),
                st_info: (elf::STB_GLOBAL << 4) | elf::STT_OBJECT,
                st_other: 0,
                st_shndx: 0,
                st_value: *addr,
                st_size: *size,
            });
        }
        writer.write_strtab();
        writer.write_shstrtab();

        writer.write_null_section_header();
        writer.write_section_header(&ElfSectionHeader {
            name: Some(rodata_name),
            sh_type: elf::SHT_PROGBITS,
            sh_flags: u64::from(elf::SHF_ALLOC),
            sh_addr: BANNER_VA,
            sh_offset: rodata_off as u64,
            sh_size: BANNER.len() as u64,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 0,
        });
        writer.write_section_header(&ElfSectionHeader {
            name: Some(note_name),
            sh_type: elf::SHT_NOTE,
            sh_flags: u64::from(elf::SHF_ALLOC),
            sh_addr: BANNER_VA + 0x500,
            sh_offset: note_off as u64,
            sh_size: note_data.len() as u64,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 4,
            sh_entsize: 0,
        });
        for (((_, blob, flags), (sid, _)), off) in
            dwarf_blobs.iter().zip(dwarf_meta).zip(dwarf_offs)
        {
            writer.write_section_header(&ElfSectionHeader {
                name: Some(sid),
                sh_type: elf::SHT_PROGBITS,
                sh_flags: *flags,
                sh_addr: 0,
                sh_offset: off as u64,
                sh_size: blob.len() as u64,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 0,
            });
        }
        writer.write_symtab_section_header(1);
        writer.write_strtab_section_header();
        writer.write_shstrtab_section_header();
        out
    }

    #[test]
    fn converts_dwarf4_dwarf5_zlib_and_zstd_sections_with_bitfields_arrays_enums_and_conflicts() {
        for (version, mode) in [
            (4, CompressionMode::None),
            (5, CompressionMode::None),
            (5, CompressionMode::Zlib),
            (5, CompressionMode::Zstd),
        ] {
            let elf = build_synthetic_kernel_elf(version, mode);
            let raw_isf = convert_elf_bytes(&elf, "vmlinux.debug", &Job::default()).unwrap();
            let raw_bytes = serde_json::to_vec(&raw_isf).unwrap();
            let isf = Isf::parse(&raw_bytes, "native-dwarf-test".into()).unwrap();

            assert_eq!(isf.banner, BANNER);
            assert_eq!(isf.offset("task_struct", "tasks").unwrap(), 0);
            assert_eq!(isf.offset("task_struct", "pid").unwrap(), 16);
            assert_eq!(isf.offset("task_struct", "comm").unwrap(), 24);
            assert_eq!(isf.size("task_struct", "comm").unwrap(), 16);
            assert_eq!(isf.offset("task_struct", "real_parent").unwrap(), 40);
            assert_eq!(isf.offset("task_struct", "uid").unwrap(), 56);
            assert_eq!(isf.offset("task_struct", "matrix").unwrap(), 64);
            // Multi-dimensional int[2][3] preserves both dims: 2 * 3 * 4 = 24 bytes
            assert_eq!(isf.size("task_struct", "matrix").unwrap(), 24);
            assert_eq!(
                raw_isf["user_types"]["task_struct"]["fields"]["matrix"]["type"],
                json!({
                    "kind": "array",
                    "count": 2,
                    "subtype": {
                        "kind": "array",
                        "count": 3,
                        "subtype": {"kind": "base", "name": "int"}
                    }
                })
            );
            // Modern DWARF v4/v5 bitfield (DW_AT_data_bit_offset)
            let modern = isf.layout("task_struct", "flags_modern").unwrap();
            assert_eq!(modern.offset, 92);
            assert_eq!(modern.bits, Some((Some(2), Some(3))));
            // Legacy DWARF v2/v3 bitfield (DW_AT_bit_offset from MSB on little-endian)
            let legacy = isf.layout("task_struct", "flags_legacy").unwrap();
            assert_eq!(legacy.offset, 96);
            assert_eq!(legacy.bits, Some((Some(3), Some(5))));
            // Anonymous nested struct member lookup
            assert_eq!(isf.offset("task_struct", "inner").unwrap(), 100);
            // Typedef to anonymous struct
            assert_eq!(raw_isf["user_types"]["kuid_t"]["kind"], "struct");
            assert_eq!(raw_isf["user_types"]["kuid_t"]["size"], 4);
            // Signed enum constants
            assert_eq!(
                raw_isf["enums"]["task_state"]["constants"]["TASK_RUNNING"],
                0
            );
            assert_eq!(raw_isf["enums"]["task_state"]["constants"]["TASK_ERR"], -1);
            // Global variable type and cross-CU conflict detection
            assert_eq!(
                raw_isf["symbols"]["init_task"]["type"],
                json!({"kind": "struct", "name": "task_struct"})
            );
            assert_eq!(raw_isf["symbols"]["shared_conflict"]["type_conflict"], true);
            assert!(raw_isf["symbols"]["shared_conflict"].get("type").is_none());
        }
    }

    #[test]
    fn compare_isf_verifies_exact_parity_and_flags_mismatches() {
        let elf = build_synthetic_kernel_elf(5, CompressionMode::None);
        let native = convert_elf_bytes(&elf, "vmlinux.debug", &Job::default()).unwrap();
        let mut reference = native.clone();
        reference["metadata"]["producer"] = json!({"name": "dwarf2json", "version": "0.9.0"});

        let exact = compare_isf(&native, &reference).unwrap();
        assert!(exact.is_exact_parity(), "{exact:?}");
        assert!(exact.samples.is_empty());

        // Perturb a field offset, an enum constant, a symbol address, and linux_banner
        let mut perturbed = reference.clone();
        perturbed["user_types"]["task_struct"]["fields"]["pid"]["offset"] = json!(20);
        perturbed["enums"]["task_state"]["constants"]["TASK_ERR"] = json!(-2);
        perturbed["symbols"]["init_task"]["address"] = json!(INIT_VA + 0x100);
        perturbed["symbols"]["linux_banner"]["constant_data"] = json!("AAAA");

        let diff = compare_isf(&native, &perturbed).unwrap();
        assert!(!diff.is_exact_parity());
        assert!(!diff.banner_matches);
        assert_eq!(diff.user_types.mismatched, 1);
        assert_eq!(diff.enums.mismatched, 1);
        assert_eq!(diff.symbols.mismatched, 1);
        assert!(diff.samples.len() >= 4, "{:?}", diff.samples);
    }

    #[test]
    fn generate_with_native_dwarf_converter_validates_and_discovers_kernel() {
        let dir = tempfile::tempdir().unwrap();
        let elf_bytes = build_synthetic_kernel_elf(5, CompressionMode::Zstd);
        let elf_path = dir.path().join("vmlinux-6.8.0");
        std::fs::write(&elf_path, &elf_bytes).unwrap();

        // Build matching synthetic x86_64 physical image (4-level page table @ 0xa000)
        let mut mem = vec![0u8; 0x20000];
        let put = |b: &mut [u8], at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        mem[0x9000..0x9000 + BANNER.len()].copy_from_slice(BANNER);
        // PML4 @ 0xa000 -> PDPT @ 0x10000 -> PD @ 0x11000 -> PT @ 0x12000
        put(&mut mem, 0xa000 + 511 * 8, 0x10003);
        put(&mut mem, 0x10000 + 510 * 8, 0x11003);
        put(&mut mem, 0x11000, 0x12003);
        for page in 0..4usize {
            put(
                &mut mem,
                0x12000 + page * 8,
                ((0x9000 + page * 0x1000) as u64) | 3,
            );
        }
        // init_task @ 0xb000
        put(&mut mem, 0xb000, INIT_VA);
        put(&mut mem, 0xb008, INIT_VA);
        put(&mut mem, 0xb010, 0);
        mem[0xb018..0xb022].copy_from_slice(b"swapper/0\0");
        put(&mut mem, 0xb028, INIT_VA);
        put(&mut mem, 0xb030, FILES_VA);

        let img_path = dir.path().join("mem.raw");
        std::fs::write(&img_path, &mem).unwrap();
        let cache = dir.path().join("cache");
        let image = Image::open(&img_path, &cache, &Job::default()).unwrap();

        let out_path = crate::prepare::generate_with_converter(
            &elf_path,
            None,
            None,
            IsfConverter::NativeDwarf,
            &image,
            &cache,
            &Job::default(),
        )
        .unwrap();
        assert!(out_path.exists());
        let sidecar: Value =
            serde_json::from_slice(&std::fs::read(out_path.with_extension("source.json")).unwrap())
                .unwrap();
        assert_eq!(sidecar["converter"], "native-dwarf");
        assert_eq!(
            sidecar["metadata"]["zero"]["build_id"],
            "aabbccddeeff00112233445566778899aabbccdd"
        );

        let mut decoded = Vec::new();
        xz2::read::XzDecoder::new(File::open(&out_path).unwrap())
            .read_to_end(&mut decoded)
            .unwrap();
        let mut isf = Isf::parse(&decoded, out_path.display().to_string()).unwrap();
        assert_eq!(
            isf.data["metadata"]["zero"]["build_id"],
            "aabbccddeeff00112233445566778899aabbccdd"
        );
        isf.locations = vec![0x9000];
        let root = crate::linux::discover(&image, &isf, &Job::default()).unwrap();
        assert_eq!(root, 0xa000);
    }
}
