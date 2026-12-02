//! Live Memory, ISF/PDB Struct & Capstone Disassembly Inspector.
//!
//! Reads kernel virtual, process virtual (by PID), or physical memory read-only,
//! preserving per-page missing/unmapped boundaries (`??`) rather than failing the
//! entire view when a page is absent.
use crate::{
    Job,
    analysis::{Options, Os},
    bytes::{Checked as _, JsonKey as _},
    dossier::resolve_target_os,
    image::{Image, VirtualMemory},
    linux::{Linux, Plugin, Session},
    symbols::Isf,
    windows::{self, Architecture, Windows},
    windows_symbols,
};
use anyhow::{Context, Result, bail, ensure};
use capstone::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashSet, path::Path, sync::Arc};

pub const DEFAULT_INSPECT_BYTES: usize = 256;
pub const MAX_INSPECT_BYTES: usize = 4096;
pub const DEFAULT_TELESCOPE_DEPTH: usize = 6;
pub const MAX_TELESCOPE_DEPTH: usize = 16;
pub const MAX_TELESCOPE_SLOTS: usize = 128;
const TELESCOPE_PREVIEW_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpaceKind {
    #[default]
    Kernel,
    Physical,
    Pid,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InspectView {
    #[default]
    All,
    Hex,
    Struct,
    Disasm,
    Telescope,
}

#[derive(Clone, Debug)]
pub struct InspectRequest<'a> {
    pub image: &'a Path,
    pub symbols: &'a Path,
    pub choice: Option<&'a str>,
    pub cache: &'a Path,
    pub network: bool,
    pub options: &'a Options,
    pub space: SpaceKind,
    pub pid: Option<u32>,
    pub address: Option<u64>,
    pub symbol_name: Option<&'a str>,
    pub length: usize,
    pub struct_name: Option<&'a str>,
    pub disasm: bool,
    pub telescope: bool,
    pub telescope_depth: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressAnnotation {
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default)]
    pub executable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelescopeStopReason {
    Value,
    Unmapped,
    Cycle,
    DepthLimit,
    Code,
    String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TelescopePreview {
    Ascii { text: String },
    Utf16 { text: String },
    Disasm { instructions: Vec<String> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelescopeHop {
    pub address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation: Option<AddressAnnotation>,
    pub readable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pa: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelescopeSlot {
    pub index: usize,
    pub offset: u64,
    pub address: u64,
    pub word_size: usize,
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_value: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation: Option<AddressAnnotation>,
    #[serde(default)]
    pub hops: Vec<TelescopeHop>,
    pub stop_reason: TelescopeStopReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cycle_target: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<TelescopePreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow_address: Option<u64>,
}

impl TelescopeSlot {
    /// Format one pwndbg-style telescope line with chain hops, region annotations,
    /// and string/disassembly/cycle/missing-page markers.
    pub fn format_line(&self) -> String {
        let addr_str = if self.word_size == 4 {
            format!("{:08x}", self.address)
        } else {
            format!("{:016x}", self.address)
        };
        let mut out = format!("{:02}:+{:#06x}│ {addr_str} ", self.index, self.offset);
        if !self.valid {
            out.push_str("<缺页 / 不可读>");
            return out;
        }
        let raw = self.raw_value.unwrap_or(0);
        if self.hops.is_empty() {
            match self.stop_reason {
                TelescopeStopReason::Cycle => {
                    let target = self.cycle_target.unwrap_or(raw);
                    out.push_str(&format!("—▸ {target:#x} ↺ [环 -> {target:#x}]"));
                }
                TelescopeStopReason::Value if raw == 0 => {
                    out.push_str("◂— 0x0 (NULL)");
                }
                _ => {
                    out.push_str(&format!("◂— {raw:#x} ({raw})"));
                }
            }
            return out;
        }
        for hop in &self.hops {
            out.push_str(&format!("—▸ {:#x}", hop.address));
            if let Some(ann) = &hop.annotation {
                out.push_str(&format!(" [{}]", ann.label));
            }
            if !hop.readable {
                out.push_str(" <缺页边界>");
            }
        }
        match &self.stop_reason {
            TelescopeStopReason::String => {
                if let Some(TelescopePreview::Ascii { text }) = &self.preview {
                    out.push_str(&format!(" ◂— \"{text}\""));
                } else if let Some(TelescopePreview::Utf16 { text }) = &self.preview {
                    out.push_str(&format!(" ◂— u\"{text}\""));
                }
            }
            TelescopeStopReason::Code => {
                if let Some(TelescopePreview::Disasm { instructions }) = &self.preview {
                    out.push_str(&format!(" ◂— {}", instructions.join("; ")));
                }
            }
            TelescopeStopReason::Cycle => {
                if let Some(target) = self.cycle_target {
                    out.push_str(&format!(" ↺ [环 -> {target:#x}]"));
                }
            }
            TelescopeStopReason::DepthLimit => {
                out.push_str(&format!(" … [深度上限 {}]", self.hops.len()));
            }
            TelescopeStopReason::Unmapped => {}
            TelescopeStopReason::Value => {
                if let Some(val) = self.hops.last().and_then(|h| h.value) {
                    if val == 0 {
                        out.push_str(" ◂— 0x0 (NULL)");
                    } else {
                        out.push_str(&format!(" ◂— {val:#x} ({val})"));
                    }
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub kind: &'static str,
    pub label: String,
    pub permissions: Option<String>,
    pub path: Option<String>,
    pub executable: bool,
}

#[derive(Clone, Debug, Default)]
pub struct AddressAnnotator {
    symbols: Vec<(u64, String)>,
    regions: Vec<MemoryRegion>,
}

impl AddressAnnotator {
    pub fn from_isf(isf: Option<&Isf>, windows_base: Option<u64>) -> Self {
        let mut symbols = Vec::new();
        if let Some(isf) = isf
            && let Some(map) = isf.data.key("symbols").as_object()
        {
            let slide = isf.slide.load(std::sync::atomic::Ordering::Relaxed);
            let ptr_32 = isf
                .data
                .key("base_types")
                .key("pointer")
                .key("size")
                .as_u64()
                == Some(4);
            let min_linux_kernel_addr: u64 = if ptr_32 {
                0x8000_0000
            } else {
                0xffff_8000_0000_0000
            };
            symbols.reserve(map.len());
            for (name, entry) in map {
                let Some(raw) = entry.get("address").and_then(Value::as_u64) else {
                    continue;
                };
                let runtime = match windows_base {
                    Some(base) => base.wrapping_add(raw),
                    None => {
                        // Filter Linux per-CPU relative-offset symbols that sit below the kernel
                        // high-half virtual space (e.g. `current_task` at `0x15d00`).
                        if raw < min_linux_kernel_addr {
                            continue;
                        }
                        let addr = raw.wrapping_add(slide);
                        if addr < min_linux_kernel_addr {
                            continue;
                        }
                        addr
                    }
                };
                symbols.push((runtime, name.clone()));
            }
            symbols.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        }
        Self {
            symbols,
            regions: Vec::new(),
        }
    }

    pub fn push_region(&mut self, region: MemoryRegion) {
        if region.start < region.end {
            self.regions.push(region);
        }
    }

    pub fn finalize(&mut self) {
        self.regions
            .sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));
    }

    pub fn nearest_symbol(&self, addr: u64) -> Option<String> {
        let pos = self
            .symbols
            .partition_point(|(sym_addr, _)| *sym_addr <= addr);
        let idx = pos.checked_sub(1)?;
        let (sym_addr, name) = self.symbols.get(idx)?;
        let delta = addr.checked_sub(*sym_addr)?;
        if delta > 0x10000 {
            return None;
        }
        Some(if delta == 0 {
            name.clone()
        } else {
            format!("{name}+{delta:#x}")
        })
    }

    fn find_region(&self, addr: u64) -> Option<&MemoryRegion> {
        let pos = self.regions.partition_point(|r| r.start <= addr);
        let mut i = pos;
        let mut best: Option<&MemoryRegion> = None;
        let mut scanned = 0usize;
        while i > 0 && scanned < 32 {
            i -= 1;
            scanned += 1;
            let Some(region) = self.regions.get(i) else {
                break;
            };
            if addr >= region.start && addr < region.end {
                if matches!(region.kind, "vma" | "vad") {
                    return Some(region);
                }
                if best.is_none() {
                    best = Some(region);
                }
            }
        }
        best
    }

    pub fn annotate(&self, addr: u64) -> Option<AddressAnnotation> {
        let region = self.find_region(addr);
        let symbol = self.nearest_symbol(addr);
        if let Some(region) = region {
            if matches!(region.kind, "vma" | "vad") {
                return Some(AddressAnnotation {
                    kind: region.kind.to_owned(),
                    label: region.label.clone(),
                    permissions: region.permissions.clone(),
                    path: region.path.clone(),
                    executable: region.executable,
                });
            }
            if region.kind == "kernel_module" {
                let delta = addr.saturating_sub(region.start);
                let mod_label = if delta == 0 {
                    region.label.clone()
                } else {
                    format!("{}+{delta:#x}", region.label)
                };
                let label = match symbol {
                    Some(sym) => format!("{sym} ({mod_label})"),
                    None => mod_label,
                };
                return Some(AddressAnnotation {
                    kind: region.kind.to_owned(),
                    label,
                    permissions: region.permissions.clone(),
                    path: region.path.clone(),
                    executable: region.executable,
                });
            }
            if let Some(sym) = symbol {
                return Some(AddressAnnotation {
                    kind: String::from("kernel_symbol"),
                    label: sym,
                    permissions: None,
                    path: None,
                    executable: false,
                });
            }
            return Some(AddressAnnotation {
                kind: region.kind.to_owned(),
                label: region.label.clone(),
                permissions: region.permissions.clone(),
                path: region.path.clone(),
                executable: region.executable,
            });
        }
        symbol.map(|sym| AddressAnnotation {
            kind: String::from("kernel_symbol"),
            label: sym,
            permissions: None,
            path: None,
            executable: false,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PageTranslation {
    pub va: u64,
    pub pa: Option<u64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StructFieldView {
    pub offset: u64,
    pub size: u64,
    pub name: String,
    pub type_desc: String,
    pub value: String,
    pub valid: bool,
    pub follow_address: Option<u64>,
    pub follow_type: Option<String>,
    #[serde(default)]
    pub follow_inline: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StructInspection {
    pub type_name: String,
    pub size: u64,
    pub fields: Vec<StructFieldView>,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisasmLine {
    pub address: u64,
    pub bytes: String,
    pub mnemonic: String,
    pub op_str: String,
    pub annotation: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InspectReport {
    pub os: String,
    pub arch: String,
    pub space: String,
    pub pid: Option<u32>,
    pub address: u64,
    pub resolved_symbol: Option<String>,
    pub length: usize,
    pub complete: bool,
    pub banner: String,
    pub symbol_label: String,
    pub bytes: Vec<u8>,
    pub valid_mask: Vec<bool>,
    pub translations: Vec<PageTranslation>,
    pub hex_lines: Vec<String>,
    pub structure: Option<StructInspection>,
    pub disasm: Vec<DisasmLine>,
    #[serde(default)]
    pub telescope: Vec<TelescopeSlot>,
    pub diagnostics: Vec<String>,
}

pub enum InspectOutcome {
    Ready(Box<InspectReport>),
    Choose(Vec<String>),
}

struct SparseRead {
    bytes: Vec<u8>,
    valid: Vec<bool>,
    translations: Vec<PageTranslation>,
    diagnostics: Vec<String>,
}

/// Abstract read-only byte reader supporting kernel VA, process VA, or physical memory.
trait ByteReader {
    fn translate(&self, addr: u64) -> Result<u64>;
    fn chunk_len(&self, _addr: u64, max: usize) -> usize {
        max
    }
    fn read_exact(&self, addr: u64, out: &mut [u8]) -> Result<()>;
}

struct PhysicalReader<'a>(&'a Image);
impl ByteReader for PhysicalReader<'_> {
    fn chunk_len(&self, addr: u64, max: usize) -> usize {
        let segments = &self.0.segments;
        let next = segments.partition_point(|segment| segment.start <= addr);
        let boundary = next
            .checked_sub(1)
            .and_then(|index| segments.get(index))
            .filter(|segment| addr < segment.end)
            .map(|segment| segment.end)
            .or_else(|| segments.get(next).map(|segment| segment.start));
        boundary.map_or(max, |end| {
            max.min(usize::try_from(end - addr).unwrap_or(max))
        })
    }

    fn translate(&self, addr: u64) -> Result<u64> {
        Ok(addr)
    }
    fn read_exact(&self, addr: u64, out: &mut [u8]) -> Result<()> {
        self.0.read(addr, out)
    }
}

struct LinuxVmReader<'a>(VirtualMemory<'a>);
impl ByteReader for LinuxVmReader<'_> {
    fn translate(&self, addr: u64) -> Result<u64> {
        self.0.translate(addr)
    }
    fn read_exact(&self, addr: u64, out: &mut [u8]) -> Result<()> {
        self.0.read(addr, out)
    }
}

struct WindowsVmReader<'a, 'b>(&'a windows::Memory<'b>);
impl ByteReader for WindowsVmReader<'_, '_> {
    fn translate(&self, addr: u64) -> Result<u64> {
        self.0.translate(addr)
    }
    fn read_exact(&self, addr: u64, out: &mut [u8]) -> Result<()> {
        self.0.read(addr, out)
    }
}

/// Read up to `length` bytes page-by-page so missing pages yield `false` in `valid_mask`
/// instead of aborting the whole inspection.
fn read_sparse(
    reader: &dyn ByteReader,
    start: u64,
    length: usize,
    job: &Job,
) -> Result<SparseRead> {
    let mut bytes = vec![0u8; length];
    let mut valid = vec![false; length];
    let mut translations = Vec::new();
    let mut diagnostics = Vec::new();
    if length > 0 {
        start
            .checked_add(length as u64 - 1)
            .context("检查地址范围溢出")?;
    }
    let mut pos = 0usize;
    while pos < length {
        job.check()?;
        let va = start + pos as u64;
        let page_rem = usize::try_from(4096 - (va & 4095)).unwrap_or(4096);
        let end = pos + reader.chunk_len(va, page_rem.min(length - pos));
        let pa = reader.translate(va).ok();
        let error = match reader.read_exact(va, bytes.at_mut(pos..end)?) {
            Ok(()) => {
                valid.at_mut(pos..end)?.fill(true);
                None
            }
            Err(err) => {
                bytes.at_mut(pos..end)?.fill(0);
                let error = format!("{err:#}");
                diagnostics.push(format!("{va:#x} 读取失败: {error}"));
                Some(error)
            }
        };
        translations.push(PageTranslation { va, pa, error });
        pos = end;
    }
    Ok(SparseRead {
        bytes,
        valid,
        translations,
        diagnostics,
    })
}

/// Format bytes + valid mask into classic 16-byte Hex + ASCII lines (`??` for absent bytes).
pub fn format_hex_lines(start: u64, bytes: &[u8], valid: &[bool]) -> Vec<String> {
    let mut lines = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let addr = start.wrapping_add(offset as u64);
        let end = (offset + 16).min(bytes.len());
        let mut hex_part = String::with_capacity(50);
        let mut ascii_part = String::with_capacity(16);
        for i in 0..16usize {
            if i == 8 {
                hex_part.push(' ');
            }
            let idx = offset + i;
            if idx < end {
                let ok = valid.get(idx).copied().unwrap_or(false);
                if ok {
                    let b = bytes.get(idx).copied().unwrap_or(0);
                    hex_part.push_str(&format!("{b:02x} "));
                    ascii_part.push(if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    });
                } else {
                    hex_part.push_str("?? ");
                    ascii_part.push('?');
                }
            } else {
                hex_part.push_str("   ");
            }
        }
        lines.push(format!("{addr:016x}  {hex_part} |{ascii_part}|"));
        offset = end;
    }
    lines
}

/// List available `user_types` in an ISF matching an optional case-insensitive substring.
pub fn list_struct_types(isf: &Isf, query: &str, limit: usize) -> Vec<String> {
    let Some(map) = isf.data.key("user_types").as_object() else {
        return Vec::new();
    };
    let needle = query.trim().to_ascii_lowercase();
    let mut names: Vec<String> = map
        .keys()
        .filter(|name| needle.is_empty() || name.to_ascii_lowercase().contains(&needle))
        .cloned()
        .collect();
    names.sort();
    names.truncate(limit);
    names
}

/// Resolve a kernel symbol name to its runtime virtual address.
pub fn resolve_symbol_address(isf: &Isf, windows_base: Option<u64>, name: &str) -> Result<u64> {
    if let Some(base) = windows_base {
        let rva = isf.raw_address(name)?;
        base.checked_add(rva).context("Windows 符号地址溢出")
    } else {
        isf.address(name)
    }
}

/// Find the closest kernel symbol at or below `addr` (within 64 KiB) for annotating
/// disassembly jump/call targets and pointer fields.
pub fn nearest_symbol(isf: &Isf, windows_base: Option<u64>, addr: u64) -> Option<String> {
    let symbols = isf.data.key("symbols").as_object()?;
    let slide = isf.slide.load(std::sync::atomic::Ordering::Relaxed);
    let mut best: Option<(&str, u64)> = None;
    for (name, entry) in symbols {
        let Some(raw) = entry.get("address").and_then(Value::as_u64) else {
            continue;
        };
        let runtime = match windows_base {
            Some(base) => base.wrapping_add(raw),
            None => raw.wrapping_add(slide),
        };
        if runtime <= addr {
            let delta = addr - runtime;
            if delta <= 0x10000 && best.is_none_or(|(_, best_delta)| delta < best_delta) {
                best = Some((name.as_str(), delta));
                if delta == 0 {
                    break;
                }
            }
        }
    }
    best.map(|(name, delta)| {
        if delta == 0 {
            name.to_owned()
        } else {
            format!("{name}+{delta:#x}")
        }
    })
}

/// Decode all fields of `struct_name` at `address` using ISF metadata.
pub fn decode_struct(
    isf: &Isf,
    windows_base: Option<u64>,
    struct_name: &str,
    address: u64,
    bytes: &[u8],
    valid: &[bool],
) -> Result<StructInspection> {
    let ut = isf
        .data
        .key("user_types")
        .get(struct_name)
        .with_context(|| format!("ISF 中未找到结构体 {struct_name}"))?;
    let size = ut
        .key("size")
        .as_u64()
        .with_context(|| format!("ISF 结构体 {struct_name} 缺少 size"))?;
    let fields_obj = ut
        .key("fields")
        .as_object()
        .with_context(|| format!("ISF 结构体 {struct_name} 缺少 fields"))?;

    let mut entries: Vec<(&String, u64, &Value)> = fields_obj
        .iter()
        .filter_map(|(name, def)| Some((name, def.get("offset")?.as_u64()?, def)))
        .collect();
    entries.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));

    let mut fields = Vec::with_capacity(entries.len());
    let mut diagnostics = Vec::new();
    let ptr_width = isf
        .data
        .key("base_types")
        .key("pointer")
        .key("size")
        .as_u64()
        .unwrap_or(8);

    for (name, offset, def) in entries {
        let ty = &def["type"];
        let field_size = isf.type_size(ty).unwrap_or(0);
        let type_desc = describe_type(ty);
        let off_usize = usize::try_from(offset).unwrap_or(usize::MAX);
        let len_usize = usize::try_from(field_size).unwrap_or(0);
        let (field_bytes, all_valid) = if off_usize < bytes.len()
            && len_usize > 0
            && off_usize.saturating_add(len_usize) <= bytes.len()
        {
            let slice = bytes.get(off_usize..off_usize + len_usize).unwrap_or(&[]);
            let ok = valid
                .get(off_usize..off_usize + len_usize)
                .is_some_and(|v| v.iter().all(|b| *b));
            (slice, ok)
        } else {
            (&[][..], false)
        };

        let (value, follow_address, follow_type) = if !all_valid {
            (
                if off_usize >= bytes.len() {
                    format!("<超出当前读取范围 {} B>", bytes.len())
                } else {
                    String::from("<缺页 / 不可读>")
                },
                None,
                None,
            )
        } else {
            decode_field_value(
                isf,
                windows_base,
                ty,
                address.wrapping_add(offset),
                field_bytes,
                ptr_width,
            )
        };

        fields.push(StructFieldView {
            offset,
            size: field_size,
            name: name.clone(),
            type_desc,
            value,
            valid: all_valid,
            follow_address,
            follow_type,
            follow_inline: follow_address.is_some()
                && matches!(ty["kind"].as_str(), Some("struct" | "union"))
                && !is_list_entry(ty, ptr_width, field_bytes.len()),
        });
    }

    if size > bytes.len() as u64 {
        diagnostics.push(format!(
            "结构体 {struct_name} 总大小 {size} 字节，当前仅读取前 {} 字节",
            bytes.len()
        ));
    }

    Ok(StructInspection {
        type_name: struct_name.to_owned(),
        size,
        fields,
        diagnostics,
    })
}

fn describe_type(ty: &Value) -> String {
    match ty["kind"].as_str() {
        Some("pointer") => {
            if let Some(sub) = ty.get("subtype") {
                format!("*{}", describe_type(sub))
            } else {
                String::from("void*")
            }
        }
        Some("base") => ty["name"].as_str().unwrap_or("base").to_owned(),
        Some("struct") => format!("struct {}", ty["name"].as_str().unwrap_or("?")),
        Some("union") => format!("union {}", ty["name"].as_str().unwrap_or("?")),
        Some("enum") => format!("enum {}", ty["name"].as_str().unwrap_or("?")),
        Some("array") => {
            let count = ty["count"].as_u64().unwrap_or(0);
            let sub = ty
                .get("subtype")
                .map(describe_type)
                .unwrap_or_else(|| String::from("u8"));
            format!("{sub}[{count}]")
        }
        Some("bitfield") => {
            let pos = ty["bit_position"].as_u64().unwrap_or(0);
            let len = ty["bit_length"].as_u64().unwrap_or(0);
            format!("bitfield({pos}:{len})")
        }
        Some("function") => String::from("fn(...)"),
        Some(other) => other.to_owned(),
        None => String::from("unknown"),
    }
}

fn read_le_u64(slice: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = slice.len().min(8);
    if let (Some(dst), Some(src)) = (buf.get_mut(..n), slice.get(..n)) {
        dst.copy_from_slice(src);
    }
    u64::from_le_bytes(buf)
}

fn is_list_entry(ty: &Value, ptr_width: u64, bytes: usize) -> bool {
    matches!(ty["name"].as_str(), Some("list_head" | "_LIST_ENTRY"))
        && matches!(ptr_width, 4 | 8)
        && bytes as u64 >= ptr_width * 2
}

fn decode_field_value(
    isf: &Isf,
    windows_base: Option<u64>,
    ty: &Value,
    field_addr: u64,
    bytes: &[u8],
    ptr_width: u64,
) -> (String, Option<u64>, Option<String>) {
    match ty["kind"].as_str() {
        Some("pointer") => {
            let ptr = read_le_u64(bytes);
            let target_type = ty
                .get("subtype")
                .and_then(|sub| match sub["kind"].as_str() {
                    Some("struct" | "union") => sub["name"].as_str().map(str::to_owned),
                    _ => None,
                });
            if ptr == 0 {
                (String::from("0x0 (NULL)"), None, None)
            } else {
                let sym = nearest_symbol(isf, windows_base, ptr);
                let text = match sym {
                    Some(s) => format!("{ptr:#x} ({s})"),
                    None => format!("{ptr:#x}"),
                };
                (text, Some(ptr), target_type)
            }
        }
        Some("base") => {
            let name = ty["name"].as_str().unwrap_or("");
            let signed = isf
                .data
                .key("base_types")
                .key(name)
                .key("signed")
                .as_bool()
                .unwrap_or(false);
            let raw = read_le_u64(bytes);
            if bytes.len() <= 8 {
                if signed {
                    let sval = sign_extend(raw, bytes.len());
                    (format!("{sval} ({raw:#x})"), None, None)
                } else {
                    (format!("{raw:#x} ({raw})"), None, None)
                }
            } else {
                (format!("<{} bytes>", bytes.len()), None, None)
            }
        }
        Some("bitfield") => {
            let raw = read_le_u64(bytes);
            let pos = ty["bit_position"].as_u64().unwrap_or(0);
            let len = ty["bit_length"].as_u64().unwrap_or(0);
            let val = if len > 0 && pos.checked_add(len).is_some_and(|end| end <= 64) {
                (raw >> pos) & (u64::MAX >> (64 - len))
            } else {
                0
            };
            (format!("{val:#x} ({val})"), None, None)
        }
        Some("enum") => {
            let raw = read_le_u64(bytes);
            let enum_name = ty["name"].as_str().unwrap_or("");
            let variant = isf
                .data
                .key("enums")
                .key(enum_name)
                .key("constants")
                .as_object()
                .and_then(|consts| {
                    consts
                        .iter()
                        .find_map(|(k, v)| (v.as_u64() == Some(raw)).then_some(k.as_str()))
                });
            let text = match variant {
                Some(v) => format!("{v} ({raw})"),
                None => format!("{raw:#x} ({raw})"),
            };
            (text, None, None)
        }
        Some("struct" | "union") => {
            let sname = ty["name"].as_str().unwrap_or("");
            if is_list_entry(ty, ptr_width, bytes.len()) {
                let w = usize::try_from(ptr_width).unwrap_or(8);
                let next = read_le_u64(bytes.get(..w).unwrap_or(&[]));
                let prev = read_le_u64(bytes.get(w..w * 2).unwrap_or(&[]));
                let follow = (next != 0).then_some(next);
                return (
                    format!("next={next:#x}, prev={prev:#x}"),
                    follow,
                    Some(sname.to_owned()),
                );
            }
            // Allow drilling into embedded struct at its in-place address.
            (
                format!("<inline {sname} @ {field_addr:#x}>"),
                Some(field_addr),
                Some(sname.to_owned()),
            )
        }
        Some("array") => {
            let sub_name = ty
                .get("subtype")
                .and_then(|s| s.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(sub_name, "char" | "unsigned char" | "signed char") {
                let nul = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
                let preview = bytes.get(..nul.min(64)).unwrap_or(&[]);
                let text = String::from_utf8_lossy(preview)
                    .chars()
                    .map(|c| if c.is_control() { '.' } else { c })
                    .collect::<String>();
                (format!("\"{text}\""), None, None)
            } else {
                let preview = bytes
                    .iter()
                    .take(16)
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let suffix = if bytes.len() > 16 { " ..." } else { "" };
                (format!("[{preview}{suffix}]"), None, None)
            }
        }
        _ => {
            let preview = bytes
                .iter()
                .take(8)
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            (preview, None, None)
        }
    }
}

fn sign_extend(raw: u64, width: usize) -> i64 {
    let bits = u32::try_from(width.min(8) * 8).unwrap_or(64);
    if bits == 64 {
        raw as i64
    } else {
        let shift = 64 - bits;
        ((raw << shift) as i64) >> shift
    }
}

/// Disassemble contiguous valid byte runs using Capstone (x86/x86_64) and annotate
/// immediate jump/call targets with ISF kernel symbols.
pub fn disassemble_bytes(
    start: u64,
    bytes: &[u8],
    valid: &[bool],
    mode_32: bool,
    isf: Option<&Isf>,
    windows_base: Option<u64>,
) -> Result<Vec<DisasmLine>> {
    let cs = Capstone::new()
        .x86()
        .mode(if mode_32 {
            capstone::arch::x86::ArchMode::Mode32
        } else {
            capstone::arch::x86::ArchMode::Mode64
        })
        .syntax(capstone::arch::x86::ArchSyntax::Intel)
        .detail(false)
        .build()
        .context("初始化 Capstone 反汇编器失败")?;

    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        // Skip invalid/unmapped bytes.
        while pos < bytes.len() && !valid.get(pos).copied().unwrap_or(false) {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let run_start = pos;
        while pos < bytes.len() && valid.get(pos).copied().unwrap_or(false) {
            pos += 1;
        }
        let slice = bytes.get(run_start..pos).unwrap_or(&[]);
        let base_va = start.wrapping_add(run_start as u64);
        let insns = cs
            .disasm_all(slice, base_va)
            .context("Capstone 反汇编失败")?;
        for insn in insns.iter() {
            let mnemonic = insn.mnemonic().unwrap_or("?").to_owned();
            let op_str = insn.op_str().unwrap_or("").to_owned();
            let annotation = isf.and_then(|symbols| {
                extract_branch_target(&mnemonic, &op_str)
                    .and_then(|target| nearest_symbol(symbols, windows_base, target))
                    .map(|sym| format!("-> {sym}"))
            });
            let raw_bytes = insn
                .bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            out.push(DisasmLine {
                address: insn.address(),
                bytes: raw_bytes,
                mnemonic,
                op_str,
                annotation,
            });
        }
    }
    Ok(out)
}

fn extract_branch_target(mnemonic: &str, op_str: &str) -> Option<u64> {
    if !(mnemonic == "call" || mnemonic.starts_with('j')) {
        return None;
    }
    let hex = op_str
        .trim()
        .strip_prefix("0x")
        .or_else(|| op_str.trim().strip_prefix("0X"))?;
    u64::from_str_radix(hex, 16).ok()
}

fn read_word(slice: &[u8], word_size: usize) -> u64 {
    if word_size == 4 {
        let mut buf = [0u8; 4];
        if let Some(src) = slice.get(..4) {
            buf.copy_from_slice(src);
        }
        u64::from(u32::from_le_bytes(buf))
    } else {
        read_le_u64(slice)
    }
}

fn read_preview_prefix(reader: &dyn ByteReader, start: u64, max_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_len);
    let mut offset = 0usize;
    while offset < max_len {
        let Some(va) = start.checked_add(offset as u64) else {
            break;
        };
        let page_rem = usize::try_from(4096 - (va & 4095)).unwrap_or(4096);
        let step = reader.chunk_len(va, page_rem.min(max_len - offset));
        if step == 0 {
            break;
        }
        let prev_len = out.len();
        out.resize(prev_len + step, 0);
        let Some(dst) = out.get_mut(prev_len..) else {
            break;
        };
        if reader.read_exact(va, dst).is_err() {
            out.truncate(prev_len);
            break;
        }
        offset += step;
    }
    out
}

fn sanitize_preview_char(ch: char) -> Option<&'static str> {
    match ch {
        '\t' => Some("\\t"),
        '\r' => Some("\\r"),
        '\n' => Some("\\n"),
        _ => None,
    }
}

fn extract_ascii_preview(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 {
        return None;
    }
    let mut out = String::new();
    let mut printable = 0usize;
    let mut truncated = false;
    for &b in bytes {
        if b == 0 {
            break;
        }
        if matches!(b, b'\r' | b'\n') {
            if printable >= 4 {
                break;
            }
            return None;
        }
        if b == b'\t' || (0x20..=0x7e).contains(&b) {
            printable += 1;
            if out.len() >= 48 {
                truncated = true;
                continue;
            }
            if let Some(esc) = sanitize_preview_char(b as char) {
                out.push_str(esc);
            } else {
                out.push(b as char);
            }
        } else {
            return None;
        }
    }
    if printable < 4 {
        return None;
    }
    if truncated {
        out.push('…');
    }
    Some(out)
}

fn extract_utf16le_preview(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let mut units = Vec::new();
    let mut ascii_count = 0usize;
    for pair in bytes.chunks_exact(2) {
        let Some(&lo) = pair.first() else {
            break;
        };
        let Some(&hi) = pair.get(1) else {
            break;
        };
        let unit = u16::from_le_bytes([lo, hi]);
        if unit == 0 {
            break;
        }
        if (0xd800..=0xdfff).contains(&unit) {
            return None;
        }
        if hi == 0 {
            if matches!(lo, b'\r' | b'\n') {
                if units.len() >= 4 {
                    break;
                }
                return None;
            }
            if lo == b'\t' || (0x20..=0x7e).contains(&lo) {
                ascii_count += 1;
                units.push(unit);
            } else {
                return None;
            }
        } else if let Some(ch) = char::from_u32(u32::from(unit))
            && !ch.is_control()
        {
            units.push(unit);
        } else {
            return None;
        }
    }
    if units.len() < 4 || ascii_count < 2 {
        return None;
    }
    let decoded = String::from_utf16(&units).ok()?;
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in decoded.chars().enumerate() {
        if count >= 48 {
            truncated = true;
            break;
        }
        if let Some(esc) = sanitize_preview_char(ch) {
            out.push_str(esc);
        } else {
            out.push(ch);
        }
    }
    if truncated {
        out.push('…');
    }
    Some(out)
}

fn detect_string_preview(bytes: &[u8]) -> Option<TelescopePreview> {
    if let Some(text) = extract_ascii_preview(bytes) {
        return Some(TelescopePreview::Ascii { text });
    }
    if let Some(text) = extract_utf16le_preview(bytes) {
        return Some(TelescopePreview::Utf16 { text });
    }
    None
}

fn build_capstone(mode_32: bool) -> Result<Capstone> {
    Capstone::new()
        .x86()
        .mode(if mode_32 {
            capstone::arch::x86::ArchMode::Mode32
        } else {
            capstone::arch::x86::ArchMode::Mode64
        })
        .syntax(capstone::arch::x86::ArchSyntax::Intel)
        .detail(false)
        .build()
        .context("初始化 Capstone 反汇编器失败")
}

fn disassemble_short_preview(
    cs: Option<&Capstone>,
    addr: u64,
    bytes: &[u8],
    annotator: &AddressAnnotator,
) -> Option<Vec<String>> {
    let cs = cs?;
    if bytes.is_empty() {
        return None;
    }
    let slice = bytes.get(..bytes.len().min(24)).unwrap_or(bytes);
    // Reject all-zero or all-0xff padding (0x00 0x00 decodes to `add byte ptr [rax], al`).
    let lead = slice.get(..slice.len().min(4)).unwrap_or(slice);
    if lead.iter().all(|&b| b == 0) || lead.iter().all(|&b| b == 0xff) {
        return None;
    }
    let insns = cs.disasm_count(slice, addr, 3).ok()?;
    if insns.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(insns.len());
    for insn in insns.iter() {
        let mnemonic = insn.mnemonic().unwrap_or("?");
        let op_str = insn.op_str().unwrap_or("");
        if out.is_empty()
            && mnemonic == "add"
            && matches!(op_str, "byte ptr [rax], al" | "byte ptr [eax], al")
        {
            return None;
        }
        let branch_note = extract_branch_target(mnemonic, op_str)
            .and_then(|target| annotator.nearest_symbol(target))
            .map(|sym| format!(" <{sym}>"))
            .unwrap_or_default();
        if op_str.is_empty() {
            out.push(mnemonic.to_owned());
        } else {
            out.push(format!("{mnemonic} {op_str}{branch_note}"));
        }
    }
    (!out.is_empty()).then_some(out)
}

fn detect_target_preview(
    addr: u64,
    preview_bytes: &[u8],
    annotation: Option<&AddressAnnotation>,
    cs: Option<&Capstone>,
    annotator: &AddressAnnotator,
) -> Option<(TelescopeStopReason, TelescopePreview)> {
    if let Some(str_preview) = detect_string_preview(preview_bytes) {
        return Some((TelescopeStopReason::String, str_preview));
    }
    let allow_disasm = annotation.is_some_and(|ann| {
        ann.executable || matches!(ann.kind.as_str(), "kernel_symbol" | "kernel_module")
    });
    if allow_disasm
        && let Some(instructions) = disassemble_short_preview(cs, addr, preview_bytes, annotator)
    {
        return Some((
            TelescopeStopReason::Code,
            TelescopePreview::Disasm { instructions },
        ));
    }
    None
}

fn is_likely_pointer_address(addr: u64, space: SpaceKind, word_size: usize) -> bool {
    match space {
        SpaceKind::Physical => false,
        SpaceKind::Kernel | SpaceKind::Pid => {
            if word_size == 4 {
                // Exclude top 4 KiB negative error codes / ERR_PTR(-MAX_ERRNO).
                (0x8000_0000..0xffff_f000).contains(&addr)
            } else {
                // Exclude top 4 KiB negative error codes / ERR_PTR(-MAX_ERRNO).
                (0xffff_8000_0000_0000..0xffff_ffff_ffff_f000).contains(&addr)
            }
        }
    }
}

/// Ensure `telescope_depth` is within the allowed range (`1..=MAX_TELESCOPE_DEPTH`).
pub fn validate_telescope_depth(depth: usize) -> Result<()> {
    ensure!(
        (1..=MAX_TELESCOPE_DEPTH).contains(&depth),
        "telescope_depth 必须在 1..={MAX_TELESCOPE_DEPTH} 之间"
    );
    Ok(())
}

fn is_non_pointer_scalar(val: u64, space: SpaceKind) -> bool {
    val == 0 || (space != SpaceKind::Physical && val < 0x1000)
}

/// pwndbg-style bounded recursive pointer chain expansion across every machine word
/// in `bytes`, with cycle detection, missing-page boundary tracking, region/symbol
/// annotation, and ASCII/UTF-16/Capstone previews.
#[allow(clippy::too_many_arguments)]
fn telescope_range(
    reader: &dyn ByteReader,
    start: u64,
    bytes: &[u8],
    valid: &[bool],
    word_size: usize,
    space: SpaceKind,
    max_depth: usize,
    disasm_mode: Option<bool>,
    annotator: &AddressAnnotator,
    diagnostics: &mut Vec<String>,
    job: &Job,
) -> Result<Vec<TelescopeSlot>> {
    validate_telescope_depth(max_depth)?;
    let word_size = if word_size == 4 { 4 } else { 8 };
    let total_slots = bytes.len() / word_size;
    if total_slots > MAX_TELESCOPE_SLOTS {
        diagnostics.push(format!(
            "Telescope 指针链达到上限 {MAX_TELESCOPE_SLOTS} 槽位（共 {total_slots} 个机器字，已截断其余 {} 槽位）",
            total_slots - MAX_TELESCOPE_SLOTS
        ));
    }
    let cs = disasm_mode.and_then(|mode_32| build_capstone(mode_32).ok());
    let mut slots = Vec::new();
    let mut index = 0usize;
    let mut offset = 0usize;

    while offset.saturating_add(word_size) <= bytes.len() && index < MAX_TELESCOPE_SLOTS {
        job.check()?;
        let slot_addr = start.wrapping_add(offset as u64);
        let slot_valid = valid
            .get(offset..offset + word_size)
            .is_some_and(|mask| mask.iter().all(|ok| *ok));
        let slot_ann = annotator.annotate(slot_addr);
        if !slot_valid {
            slots.push(TelescopeSlot {
                index,
                offset: offset as u64,
                address: slot_addr,
                word_size,
                valid: false,
                raw_value: None,
                annotation: slot_ann,
                hops: Vec::new(),
                stop_reason: TelescopeStopReason::Unmapped,
                cycle_target: None,
                preview: None,
                follow_address: None,
            });
            offset += word_size;
            index += 1;
            continue;
        }

        let raw_value = read_word(
            bytes.get(offset..offset + word_size).unwrap_or(&[]),
            word_size,
        );
        if is_non_pointer_scalar(raw_value, space) {
            slots.push(TelescopeSlot {
                index,
                offset: offset as u64,
                address: slot_addr,
                word_size,
                valid: true,
                raw_value: Some(raw_value),
                annotation: slot_ann,
                hops: Vec::new(),
                stop_reason: TelescopeStopReason::Value,
                cycle_target: None,
                preview: None,
                follow_address: None,
            });
            offset += word_size;
            index += 1;
            continue;
        }

        let mut visited = HashSet::with_capacity(max_depth + 2);
        visited.insert(slot_addr);
        let mut current = raw_value;
        let mut hops = Vec::new();
        let mut stop_reason = TelescopeStopReason::Value;
        let mut cycle_target = None;
        let mut preview = None;

        for depth in 0..max_depth {
            job.check()?;
            if visited.contains(&current) {
                stop_reason = TelescopeStopReason::Cycle;
                cycle_target = Some(current);
                break;
            }
            let ann = annotator.annotate(current);
            let mut word_buf = [0u8; 8];
            let word_slice = word_buf.get_mut(..word_size).unwrap_or(&mut []);
            if reader.read_exact(current, word_slice).is_err() {
                let plausible =
                    ann.is_some() || is_likely_pointer_address(current, space, word_size);
                if plausible {
                    hops.push(TelescopeHop {
                        address: current,
                        value: None,
                        annotation: ann,
                        readable: false,
                        pa: reader.translate(current).ok(),
                    });
                    stop_reason = TelescopeStopReason::Unmapped;
                } else {
                    stop_reason = TelescopeStopReason::Value;
                }
                break;
            }

            visited.insert(current);
            let next_val = read_word(word_slice, word_size);
            let pa = reader.translate(current).ok();
            let preview_bytes = read_preview_prefix(reader, current, TELESCOPE_PREVIEW_BYTES);

            if ann.as_ref().is_some_and(|a| a.executable)
                && let Some(instructions) =
                    disassemble_short_preview(cs.as_ref(), current, &preview_bytes, annotator)
            {
                hops.push(TelescopeHop {
                    address: current,
                    value: Some(next_val),
                    annotation: ann,
                    readable: true,
                    pa,
                });
                stop_reason = TelescopeStopReason::Code;
                preview = Some(TelescopePreview::Disasm { instructions });
                break;
            }

            hops.push(TelescopeHop {
                address: current,
                value: Some(next_val),
                annotation: ann.clone(),
                readable: true,
                pa,
            });

            if is_non_pointer_scalar(next_val, space) {
                if let Some((reason, found)) = detect_target_preview(
                    current,
                    &preview_bytes,
                    ann.as_ref(),
                    cs.as_ref(),
                    annotator,
                ) {
                    stop_reason = reason;
                    preview = Some(found);
                } else {
                    stop_reason = TelescopeStopReason::Value;
                }
                break;
            }

            if visited.contains(&next_val) {
                stop_reason = TelescopeStopReason::Cycle;
                cycle_target = Some(next_val);
                break;
            }

            let mut probe = [0u8; 8];
            let probe_slice = probe.get_mut(..word_size).unwrap_or(&mut []);
            let next_readable = reader.read_exact(next_val, probe_slice).is_ok();
            if next_readable {
                if depth + 1 >= max_depth {
                    stop_reason = TelescopeStopReason::DepthLimit;
                    break;
                }
                current = next_val;
                continue;
            }

            if let Some((reason, found)) = detect_target_preview(
                current,
                &preview_bytes,
                ann.as_ref(),
                cs.as_ref(),
                annotator,
            ) {
                stop_reason = reason;
                preview = Some(found);
                break;
            }

            let next_ann = annotator.annotate(next_val);
            if next_ann.is_some() || is_likely_pointer_address(next_val, space, word_size) {
                hops.push(TelescopeHop {
                    address: next_val,
                    value: None,
                    annotation: next_ann,
                    readable: false,
                    pa: reader.translate(next_val).ok(),
                });
                stop_reason = TelescopeStopReason::Unmapped;
            } else {
                stop_reason = TelescopeStopReason::Value;
            }
            break;
        }

        let follow_address = hops.first().filter(|h| h.readable).map(|h| h.address);
        slots.push(TelescopeSlot {
            index,
            offset: offset as u64,
            address: slot_addr,
            word_size,
            valid: true,
            raw_value: Some(raw_value),
            annotation: slot_ann,
            hops,
            stop_reason,
            cycle_target,
            preview,
            follow_address,
        });
        offset += word_size;
        index += 1;
    }

    Ok(slots)
}

fn physical_annotator(image: &Image) -> AddressAnnotator {
    let mut annotator = AddressAnnotator::default();
    for seg in &image.segments {
        annotator.push_region(MemoryRegion {
            start: seg.start,
            end: seg.end,
            kind: "physical",
            label: format!("phys {:#x}..{:#x}", seg.start, seg.end),
            permissions: None,
            path: None,
            executable: false,
        });
    }
    annotator.finalize();
    annotator
}

/// Build a `kernel_module` region entry.
///
/// Module ranges cover the entire image (`.text`, `.rdata`, `.data`, `.bss`), so
/// `executable` stays `false`: pointer dereferencing and string probing run first,
/// while `detect_target_preview` still falls back to Capstone disassembly for code.
fn kernel_module_region(
    start: u64,
    end: u64,
    display_name: &str,
    path: Option<String>,
) -> MemoryRegion {
    MemoryRegion {
        start,
        end,
        kind: "kernel_module",
        label: format!("mod:{display_name}"),
        permissions: None,
        path,
        executable: false,
    }
}

fn linux_annotator(
    engine: &Linux<'_>,
    isf: &Isf,
    task_address: Option<u64>,
    diagnostics: &mut Vec<String>,
    job: &Job,
) -> Result<AddressAnnotator> {
    let mut annotator = AddressAnnotator::from_isf(Some(isf), None);
    for (start, end, name) in engine.inspect_module_regions(job, diagnostics)? {
        annotator.push_region(kernel_module_region(start, end, &name, Some(name.clone())));
    }
    if let Some(task) = task_address {
        for (start, end, perm, path) in engine.inspect_process_vmas(task, job, diagnostics)? {
            let executable = perm.contains('x');
            let label = if path.is_empty() {
                perm.clone()
            } else {
                format!("{perm} {path}")
            };
            annotator.push_region(MemoryRegion {
                start,
                end,
                kind: "vma",
                label,
                permissions: Some(perm),
                path: (!path.is_empty()).then_some(path),
                executable,
            });
        }
    }
    annotator.finalize();
    Ok(annotator)
}

fn windows_annotator(
    engine: &Windows<'_>,
    isf: &Isf,
    base: u64,
    process: Option<&windows::Process>,
    diagnostics: &mut Vec<String>,
    job: &Job,
) -> Result<AddressAnnotator> {
    let mut annotator = AddressAnnotator::from_isf(Some(isf), Some(base));
    for (start, end, name, path) in engine.inspect_kernel_modules(job, diagnostics)? {
        let display = if name.is_empty() { path.clone() } else { name };
        annotator.push_region(kernel_module_region(
            start,
            end,
            &display,
            (!path.is_empty()).then_some(path),
        ));
    }
    if let Some(proc) = process {
        for vad in engine.inspect_process_vads(proc, job, diagnostics)? {
            let executable = vad.rwx.contains('x');
            let target = if !vad.path.is_empty() {
                vad.path.clone()
            } else if vad.private {
                String::from("[private]")
            } else {
                String::from("[mapped]")
            };
            let label = format!("{} ({}) {target}", vad.rwx, vad.protection);
            annotator.push_region(MemoryRegion {
                start: vad.start,
                end: vad.end,
                kind: "vad",
                label,
                permissions: Some(vad.rwx),
                path: (!vad.path.is_empty()).then_some(vad.path),
                executable,
            });
        }
    }
    annotator.finalize();
    Ok(annotator)
}

/// Inspect a kernel VA, process VA (by PID), or physical address across Linux & Windows.
pub fn inspect(
    session: &mut Session,
    req: &InspectRequest<'_>,
    job: &Job,
) -> Result<InspectOutcome> {
    job.check()?;
    validate_space(req.space, req.pid)?;
    ensure!(
        req.address.is_some() ^ req.symbol_name.is_some(),
        "内存检查必须指定且只能指定 address 或 symbol"
    );
    ensure!(
        req.space != SpaceKind::Physical || req.symbol_name.is_none(),
        "物理地址空间只接受物理地址"
    );
    if req.telescope {
        validate_telescope_depth(req.telescope_depth)?;
    }
    let length = if req.length == 0 {
        DEFAULT_INSPECT_BYTES
    } else {
        req.length.min(MAX_INSPECT_BYTES)
    };

    // Physical inspection without symbols works directly on the raw image!
    if req.space == SpaceKind::Physical && req.symbol_name.is_none() && req.struct_name.is_none() {
        let addr = req
            .address
            .context("物理内存检查需要 --address（十六进制或十进制）")?;
        let image = session.prepare_image(req.image, req.cache, job)?;
        let reader = PhysicalReader(&image);
        let SparseRead {
            bytes,
            valid,
            translations,
            mut diagnostics,
        } = read_sparse(&reader, addr, length, job)?;
        let hex_lines = format_hex_lines(addr, &bytes, &valid);
        let disasm = if req.disasm && req.options.arch == Architecture::Arm64 {
            diagnostics.push("ARM64 暂不支持反汇编视图".into());
            Vec::new()
        } else if req.disasm {
            disassemble_bytes(
                addr,
                &bytes,
                &valid,
                req.options.arch == Architecture::X86,
                None,
                None,
            )?
        } else {
            Vec::new()
        };
        let telescope = if req.telescope {
            let word_size = if req.options.arch == Architecture::X86 {
                4
            } else {
                8
            };
            let disasm_mode = match req.options.arch {
                Architecture::Arm64 => None,
                Architecture::X86 => Some(true),
                Architecture::X64 | Architecture::Auto => Some(false),
            };
            let annotator = physical_annotator(&image);
            telescope_range(
                &reader,
                addr,
                &bytes,
                &valid,
                word_size,
                SpaceKind::Physical,
                req.telescope_depth,
                disasm_mode,
                &annotator,
                &mut diagnostics,
                job,
            )?
        } else {
            Vec::new()
        };
        let complete = valid.iter().all(|v| *v);
        return Ok(InspectOutcome::Ready(Box::new(InspectReport {
            os: "physical".into(),
            arch: format!("{:?}", req.options.arch).to_ascii_lowercase(),
            space: "physical".into(),
            pid: None,
            address: addr,
            resolved_symbol: None,
            length,
            complete,
            banner: String::new(),
            symbol_label: String::new(),
            bytes,
            valid_mask: valid,
            translations,
            hex_lines,
            structure: None,
            disasm,
            telescope,
            diagnostics,
        })));
    }

    let target_os = resolve_target_os(
        session,
        req.image,
        req.symbols,
        req.cache,
        req.options.os,
        job,
    )?;
    if target_os == Os::Windows {
        inspect_windows(session, req, length, job)
    } else {
        ensure!(
            req.options.pagefiles.is_empty() && req.options.swapfile.is_none(),
            "Linux 检查器不接受 Windows 分页附件"
        );
        inspect_linux(session, req, length, job)
    }
}

fn inspect_linux(
    session: &mut Session,
    req: &InspectRequest<'_>,
    length: usize,
    job: &Job,
) -> Result<InspectOutcome> {
    let image = session.prepare_image(req.image, req.cache, job)?;
    let symbols = crate::symbols::resolve(req.symbols, &image, req.cache, req.network, job)?;
    let isf: Arc<Isf> = if let Some(choice) = req.choice {
        Arc::new(
            symbols
                .into_iter()
                .find(|s| s.label == choice)
                .context("指定 Linux 符号不在精确匹配候选中")?,
        )
    } else if symbols.len() > 1 {
        return Ok(InspectOutcome::Choose(
            symbols.into_iter().map(|s| s.label).collect(),
        ));
    } else {
        Arc::new(
            symbols
                .into_iter()
                .next()
                .context("未找到精确匹配的 Linux 符号")?,
        )
    };

    let root = crate::linux::discover(&image, &isf, job)?;
    let kernel_vm = crate::linux::discover_kernel_vm(&image, &isf, root);
    let engine = Linux {
        vm: kernel_vm,
        isf: &isf,
    };

    let (address, resolved_symbol) = if let Some(sym_name) = req.symbol_name {
        let addr = resolve_symbol_address(&isf, None, sym_name)?;
        (addr, Some(sym_name.to_owned()))
    } else {
        let addr = req.address.context("内存检查需要 --address 或 --symbol")?;
        let sym = nearest_symbol(&isf, None, addr);
        (addr, sym)
    };

    // If a struct is requested and its size exceeds length (up to MAX_INSPECT_BYTES), read enough for it.
    let read_len = req
        .struct_name
        .and_then(|s| isf.data.key("user_types").key(s).key("size").as_u64())
        .and_then(|sz| usize::try_from(sz).ok())
        .map_or(length, |sz| sz.max(length).min(MAX_INSPECT_BYTES));

    let is_arm64 = image
        .arm64_va_bits
        .load(std::sync::atomic::Ordering::Relaxed)
        != 0
        || String::from_utf8_lossy(&isf.banner).contains("aarch64");
    let mode_32 = isf
        .data
        .key("base_types")
        .key("pointer")
        .key("size")
        .as_u64()
        == Some(4);
    let word_size = if mode_32 { 4 } else { 8 };
    let disasm_mode = (!is_arm64).then_some(mode_32);

    let mut telescope_diagnostics = Vec::new();
    let (read, space_label, telescope) = match req.space {
        SpaceKind::Physical => {
            let reader = PhysicalReader(&image);
            let read = read_sparse(&reader, address, read_len, job)?;
            let telescope = if req.telescope {
                let annotator = physical_annotator(&image);
                telescope_range(
                    &reader,
                    address,
                    &read.bytes,
                    &read.valid,
                    word_size,
                    SpaceKind::Physical,
                    req.telescope_depth,
                    disasm_mode,
                    &annotator,
                    &mut telescope_diagnostics,
                    job,
                )?
            } else {
                Vec::new()
            };
            (read, String::from("physical"), telescope)
        }
        SpaceKind::Kernel => {
            let reader = LinuxVmReader(crate::linux::discover_kernel_vm(&image, &isf, root));
            let read = read_sparse(&reader, address, read_len, job)?;
            let telescope = if req.telescope {
                let annotator =
                    linux_annotator(&engine, &isf, None, &mut telescope_diagnostics, job)?;
                telescope_range(
                    &reader,
                    address,
                    &read.bytes,
                    &read.valid,
                    word_size,
                    SpaceKind::Kernel,
                    req.telescope_depth,
                    disasm_mode,
                    &annotator,
                    &mut telescope_diagnostics,
                    job,
                )?
            } else {
                Vec::new()
            };
            (read, String::from("kernel"), telescope)
        }
        SpaceKind::Pid => {
            let pid = req.pid.context("进程地址空间检查需要 --pid")?;
            let (_, tasks) = engine.tasks(Plugin::LinuxPslist, job)?;
            let pid_str = pid.to_string();
            let task = tasks
                .into_iter()
                .find(|t| t.pid == pid_str)
                .with_context(|| format!("未在 Linux 进程表中找到 PID {pid}"))?;
            let vm = engine
                .process_vm(task.address)?
                .with_context(|| format!("PID {pid} 为内核线程，没有用户态页表"))?;
            let reader = LinuxVmReader(vm);
            let read = read_sparse(&reader, address, read_len, job)?;
            let telescope = if req.telescope {
                let annotator = linux_annotator(
                    &engine,
                    &isf,
                    Some(task.address),
                    &mut telescope_diagnostics,
                    job,
                )?;
                telescope_range(
                    &reader,
                    address,
                    &read.bytes,
                    &read.valid,
                    word_size,
                    SpaceKind::Pid,
                    req.telescope_depth,
                    disasm_mode,
                    &annotator,
                    &mut telescope_diagnostics,
                    job,
                )?
            } else {
                Vec::new()
            };
            (read, format!("pid:{pid}"), telescope)
        }
    };
    let SparseRead {
        bytes,
        valid,
        translations,
        mut diagnostics,
    } = read;
    diagnostics.extend(telescope_diagnostics);

    let hex_lines = format_hex_lines(address, &bytes, &valid);
    let structure = if let Some(sname) = req.struct_name {
        match decode_struct(&isf, None, sname, address, &bytes, &valid) {
            Ok(s) => {
                diagnostics.extend(s.diagnostics.clone());
                Some(s)
            }
            Err(err) => {
                diagnostics.push(format!("结构体解析失败: {err:#}"));
                None
            }
        }
    } else {
        None
    };

    let disasm = if req.disasm {
        if is_arm64 {
            diagnostics.push(
                "当前 Capstone 构建仅启用 x86/x86_64 反汇编，ARM64 暂不支持反汇编视图".into(),
            );
            Vec::new()
        } else {
            disassemble_bytes(address, &bytes, &valid, mode_32, Some(&isf), None)?
        }
    } else {
        Vec::new()
    };

    let complete = valid.iter().all(|v| *v);
    let banner = String::from_utf8_lossy(&isf.banner)
        .trim_end_matches('\0')
        .to_owned();

    Ok(InspectOutcome::Ready(Box::new(InspectReport {
        os: "linux".into(),
        arch: if is_arm64 {
            "arm64"
        } else if mode_32 {
            "x86"
        } else {
            "x64"
        }
        .into(),
        space: space_label,
        pid: req.pid,
        address,
        resolved_symbol,
        length: read_len,
        complete,
        banner,
        symbol_label: isf.label.clone(),
        bytes,
        valid_mask: valid,
        translations,
        hex_lines,
        structure,
        disasm,
        telescope,
        diagnostics,
    })))
}

fn inspect_windows(
    session: &mut Session,
    req: &InspectRequest<'_>,
    length: usize,
    job: &Job,
) -> Result<InspectOutcome> {
    let image = session.prepare_image(req.image, req.cache, job)?;
    let symbols = windows_symbols::resolve(req.symbols, &image, req.cache, req.network, job)?;
    let isf: Arc<Isf> = if let Some(choice) = req.choice {
        Arc::new(
            symbols
                .into_iter()
                .find(|s| s.label == choice)
                .context("指定 Windows 符号不在精确匹配候选中")?,
        )
    } else if symbols.len() > 1 {
        return Ok(InspectOutcome::Choose(
            symbols.into_iter().map(|s| s.label).collect(),
        ));
    } else {
        Arc::new(
            symbols
                .into_iter()
                .next()
                .context("未找到精确匹配的 Windows 符号")?,
        )
    };

    let arch = Architecture::from_isf(&isf)?;
    ensure!(
        req.options.arch == Architecture::Auto || req.options.arch == arch,
        "显式架构与符号不一致"
    );
    let (root, base) = windows::discover(&image, &isf, job)?;
    let pdb = windows_symbols::PdbIdentity::from_isf(&isf)?;
    let mut sources = windows::paging::Sources::open(req.options, job)?;
    let mut engine = Windows {
        vm: windows::Memory::new(&image, root, &isf, None),
        base,
        pdb,
    };
    sources.configure_kernel(&engine)?;
    engine.vm.sources = Some(&sources);

    let (address, resolved_symbol) = if let Some(sym_name) = req.symbol_name {
        let addr = resolve_symbol_address(&isf, Some(base), sym_name)?;
        (addr, Some(sym_name.to_owned()))
    } else {
        let addr = req.address.context("内存检查需要 --address 或 --symbol")?;
        let sym = nearest_symbol(&isf, Some(base), addr);
        (addr, sym)
    };

    let read_len = req
        .struct_name
        .and_then(|s| isf.data.key("user_types").key(s).key("size").as_u64())
        .and_then(|sz| usize::try_from(sz).ok())
        .map_or(length, |sz| sz.max(length).min(MAX_INSPECT_BYTES));

    let word_size = if arch == Architecture::X86 { 4 } else { 8 };
    let disasm_mode = match arch {
        Architecture::Arm64 => None,
        Architecture::X86 => Some(true),
        Architecture::X64 | Architecture::Auto => Some(false),
    };

    let mut telescope_diagnostics = Vec::new();
    let (read, space_label, telescope) = match req.space {
        SpaceKind::Physical => {
            let reader = PhysicalReader(&image);
            let read = read_sparse(&reader, address, read_len, job)?;
            let telescope = if req.telescope {
                let annotator = physical_annotator(&image);
                telescope_range(
                    &reader,
                    address,
                    &read.bytes,
                    &read.valid,
                    word_size,
                    SpaceKind::Physical,
                    req.telescope_depth,
                    disasm_mode,
                    &annotator,
                    &mut telescope_diagnostics,
                    job,
                )?
            } else {
                Vec::new()
            };
            (read, String::from("physical"), telescope)
        }
        SpaceKind::Kernel => {
            let reader = WindowsVmReader(&engine.vm);
            let read = read_sparse(&reader, address, read_len, job)?;
            let telescope = if req.telescope {
                let annotator =
                    windows_annotator(&engine, &isf, base, None, &mut telescope_diagnostics, job)?;
                telescope_range(
                    &reader,
                    address,
                    &read.bytes,
                    &read.valid,
                    word_size,
                    SpaceKind::Kernel,
                    req.telescope_depth,
                    disasm_mode,
                    &annotator,
                    &mut telescope_diagnostics,
                    job,
                )?
            } else {
                Vec::new()
            };
            (read, String::from("kernel"), telescope)
        }
        SpaceKind::Pid => {
            let pid = req.pid.context("进程地址空间检查需要 --pid")?;
            let (processes, _) = engine.processes_partial(job)?;
            let proc = processes
                .into_iter()
                .find(|p| p.pid == u64::from(pid))
                .with_context(|| format!("未在 Windows 进程表中找到 PID {pid}"))?;
            let vm = engine.process_memory(&proc)?;
            let reader = WindowsVmReader(&vm);
            let read = read_sparse(&reader, address, read_len, job)?;
            let telescope = if req.telescope {
                let annotator = windows_annotator(
                    &engine,
                    &isf,
                    base,
                    Some(&proc),
                    &mut telescope_diagnostics,
                    job,
                )?;
                telescope_range(
                    &reader,
                    address,
                    &read.bytes,
                    &read.valid,
                    word_size,
                    SpaceKind::Pid,
                    req.telescope_depth,
                    disasm_mode,
                    &annotator,
                    &mut telescope_diagnostics,
                    job,
                )?
            } else {
                Vec::new()
            };
            (read, format!("pid:{pid}"), telescope)
        }
    };
    sources.validate()?;
    let SparseRead {
        bytes,
        valid,
        translations,
        mut diagnostics,
    } = read;
    diagnostics.extend(telescope_diagnostics);

    let hex_lines = format_hex_lines(address, &bytes, &valid);
    let structure = if let Some(sname) = req.struct_name {
        match decode_struct(&isf, Some(base), sname, address, &bytes, &valid) {
            Ok(s) => {
                diagnostics.extend(s.diagnostics.clone());
                Some(s)
            }
            Err(err) => {
                diagnostics.push(format!("结构体解析失败: {err:#}"));
                None
            }
        }
    } else {
        None
    };

    let disasm = if req.disasm {
        if arch == Architecture::Arm64 {
            diagnostics.push(
                "当前 Capstone 构建仅启用 x86/x86_64 反汇编，ARM64 暂不支持反汇编视图".into(),
            );
            Vec::new()
        } else {
            disassemble_bytes(
                address,
                &bytes,
                &valid,
                arch == Architecture::X86,
                Some(&isf),
                Some(base),
            )?
        }
    } else {
        Vec::new()
    };

    let complete = valid.iter().all(|v| *v);
    let banner = String::from_utf8_lossy(&isf.banner)
        .trim_end_matches('\0')
        .to_owned();

    Ok(InspectOutcome::Ready(Box::new(InspectReport {
        os: "windows".into(),
        arch: match arch {
            Architecture::X86 => "x86",
            Architecture::X64 => "x64",
            Architecture::Arm64 => "arm64",
            Architecture::Auto => "auto",
        }
        .into(),
        space: space_label,
        pid: req.pid,
        address,
        resolved_symbol,
        length: read_len,
        complete,
        banner,
        symbol_label: isf.label.clone(),
        bytes,
        valid_mask: valid,
        translations,
        hex_lines,
        structure,
        disasm,
        telescope,
        diagnostics,
    })))
}

impl InspectReport {
    /// Render the selected view (or all views) into readable Chinese text.
    pub fn render_text(&self, view: InspectView) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "内存检查器 · {:#x} ({}, {}, {} B)\n",
            self.address, self.space, self.arch, self.length
        ));
        if let Some(sym) = &self.resolved_symbol {
            out.push_str(&format!("符号定位: {sym}\n"));
        }
        if !self.banner.is_empty() {
            out.push_str(&format!("目标: {}\n", self.banner));
        }
        if let Some(first) = self.translations.first() {
            match first.pa {
                Some(pa) => {
                    out.push_str(&format!("页表映射: VA {:#x} -> PA {:#x}\n", first.va, pa))
                }
                None if first.error.is_none() => out.push_str(&format!(
                    "页表映射: VA {:#x} 可读取，无直接物理映射\n",
                    first.va
                )),
                None => out.push_str(&format!(
                    "页表映射: VA {:#x} -> 不可转换 ({})\n",
                    first.va,
                    first.error.as_deref().unwrap_or("缺页")
                )),
            }
        }
        if !self.diagnostics.is_empty() {
            out.push_str(&format!("诊断: {}\n", self.diagnostics.join("; ")));
        }

        if matches!(view, InspectView::All | InspectView::Hex) {
            out.push_str("\n=== Hex / ASCII ===\n");
            for line in &self.hex_lines {
                out.push_str(line);
                out.push('\n');
            }
        }

        if matches!(view, InspectView::All | InspectView::Struct)
            && let Some(st) = &self.structure
        {
            out.push_str(&format!(
                "\n=== 结构体 {} ({} B) ===\n",
                st.type_name, st.size
            ));
            for field in &st.fields {
                let ptr_hint = if field.follow_address.is_some() {
                    " [Enter 跳转]"
                } else {
                    ""
                };
                out.push_str(&format!(
                    "  +{:#06x}  {:<28} {:<24} = {}{}\n",
                    field.offset, field.name, field.type_desc, field.value, ptr_hint
                ));
            }
        }

        if matches!(view, InspectView::All | InspectView::Disasm) && !self.disasm.is_empty() {
            out.push_str("\n=== Capstone 反汇编 ===\n");
            for line in &self.disasm {
                let note = line
                    .annotation
                    .as_deref()
                    .map(|a| format!("  ; {a}"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  {:016x}  {:<24} {:<8} {}{}\n",
                    line.address, line.bytes, line.mnemonic, line.op_str, note
                ));
            }
        }

        if matches!(view, InspectView::Telescope)
            || (matches!(view, InspectView::All) && !self.telescope.is_empty())
        {
            out.push_str("\n=== Telescope 指针链 ===\n");
            if self.telescope.is_empty() {
                out.push_str("  （当前读取长度不足一个机器字或未启用指针链展开）\n");
            } else {
                for slot in &self.telescope {
                    out.push_str("  ");
                    out.push_str(&slot.format_line());
                    out.push('\n');
                }
            }
        }
        out
    }
}

/// Ensure the chosen space + pid combination is valid.
pub fn validate_space(space: SpaceKind, pid: Option<u32>) -> Result<()> {
    match space {
        SpaceKind::Pid => {
            ensure!(pid.is_some(), "space=pid 必须指定 --pid");
        }
        SpaceKind::Kernel | SpaceKind::Physical => {
            if pid.is_some() && space == SpaceKind::Physical {
                bail!("物理地址空间不接受 --pid");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    fn synthetic_isf() -> Isf {
        let banner = STANDARD.encode(b"Linux version 6.1.0-test\0");
        let json = serde_json::json!({
            "metadata": { "format": "6.2.0" },
            "base_types": {
                "pointer": { "size": 8, "signed": false, "kind": "int", "endian": "little" },
                "int": { "size": 4, "signed": true, "kind": "int", "endian": "little" },
                "unsigned int": { "size": 4, "signed": false, "kind": "int", "endian": "little" },
                "char": { "size": 1, "signed": true, "kind": "char", "endian": "little" }
            },
            "enums": {
                "task_state": {
                    "size": 4,
                    "base": "unsigned int",
                    "constants": { "RUNNING": 0, "INTERRUPTIBLE": 1 }
                }
            },
            "user_types": {
                "list_head": {
                    "kind": "struct",
                    "size": 16,
                    "fields": {
                        "next": { "offset": 0, "type": { "kind": "pointer", "subtype": { "kind": "struct", "name": "list_head" } } },
                        "prev": { "offset": 8, "type": { "kind": "pointer", "subtype": { "kind": "struct", "name": "list_head" } } }
                    }
                },
                "demo_task": {
                    "kind": "struct",
                    "size": 48,
                    "fields": {
                        "pid": { "offset": 0, "type": { "kind": "base", "name": "int" } },
                        "state": { "offset": 4, "type": { "kind": "enum", "name": "task_state" } },
                        "parent": { "offset": 8, "type": { "kind": "pointer", "subtype": { "kind": "struct", "name": "demo_task" } } },
                        "tasks": { "offset": 16, "type": { "kind": "struct", "name": "list_head" } },
                        "comm": { "offset": 32, "type": { "kind": "array", "count": 16, "subtype": { "kind": "base", "name": "char" } } }
                    }
                }
            },
            "symbols": {
                "linux_banner": { "address": 0xffffffff81000000u64, "constant_data": banner },
                "init_task": { "address": 0xffffffff81200000u64 },
                "sys_open": { "address": 0xffffffff81300000u64 }
            }
        });
        let bytes = serde_json::to_vec(&json).unwrap();
        Isf::parse(&bytes, "synthetic.isf.json".into()).unwrap()
    }

    #[test]
    fn sparse_reads_preserve_recovered_pages_without_physical_mappings() -> Result<()> {
        struct RecoveredPage;
        impl ByteReader for RecoveredPage {
            fn translate(&self, _addr: u64) -> Result<u64> {
                bail!("no direct physical mapping")
            }
            fn read_exact(&self, _addr: u64, out: &mut [u8]) -> Result<()> {
                out.fill(0x5a);
                Ok(())
            }
        }
        let result = read_sparse(&RecoveredPage, 0x1000, 2, &Job::default())?;
        assert_eq!(result.bytes, [0x5a, 0x5a]);
        assert_eq!(result.valid, [true, true]);
        assert!(result.translations[0].pa.is_none());
        assert!(result.translations[0].error.is_none());
        assert!(read_sparse(&RecoveredPage, u64::MAX, 2, &Job::default()).is_err());
        Ok(())
    }

    #[test]
    fn nested_struct_follow_target_is_inline() -> Result<()> {
        let mut isf = synthetic_isf();
        isf.data["user_types"]["container"] = serde_json::json!({
            "kind": "struct",
            "size": 48,
            "fields": {
                "inline": { "offset": 0, "type": { "kind": "struct", "name": "demo_task" } }
            }
        });
        let structure = decode_struct(&isf, None, "container", 0x1000, &[0; 48], &[true; 48])?;
        assert!(structure.fields[0].follow_inline);
        assert_eq!(structure.fields[0].follow_address, Some(0x1000));
        Ok(())
    }

    #[test]
    fn hex_dump_marks_missing_bytes_with_question_marks() {
        let bytes = [0x48, 0x89, 0xe5, 0x90, 0x41, 0x42];
        let valid = [true, true, false, false, true, true];
        let lines = format_hex_lines(0x1000, &bytes, &valid);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("48 89 ?? ?? 41 42"));
        assert!(lines[0].contains("|H.??AB|"));
    }

    #[test]
    fn decodes_struct_fields_pointers_list_head_and_strings() {
        let isf = synthetic_isf();
        let mut buf = vec![0u8; 48];
        buf[0..4].copy_from_slice(&42i32.to_le_bytes());
        buf[4..8].copy_from_slice(&1u32.to_le_bytes()); // INTERRUPTIBLE
        buf[8..16].copy_from_slice(&0xffff_ffff_8120_0000u64.to_le_bytes()); // init_task
        buf[16..24].copy_from_slice(&0xffff_8880_0000_1234u64.to_le_bytes()); // next
        buf[24..32].copy_from_slice(&0xffff_8880_0000_5678u64.to_le_bytes()); // prev
        buf[32..36].copy_from_slice(b"sshd");
        let valid = vec![true; 48];

        let st =
            decode_struct(&isf, None, "demo_task", 0xffff_8880_0000_1000, &buf, &valid).unwrap();
        assert_eq!(st.type_name, "demo_task");
        assert_eq!(st.fields.len(), 5);
        assert!(st.fields[0].value.starts_with("42 "));
        assert_eq!(st.fields[1].value, "INTERRUPTIBLE (1)");
        assert_eq!(st.fields[2].follow_address, Some(0xffff_ffff_8120_0000));
        assert_eq!(st.fields[2].follow_type.as_deref(), Some("demo_task"));
        assert!(st.fields[2].value.contains("init_task"));
        assert_eq!(st.fields[3].follow_address, Some(0xffff_8880_0000_1234));
        assert!(!st.fields[3].follow_inline);
        assert_eq!(st.fields[4].value, "\"sshd\"");
        assert_eq!(list_struct_types(&isf, "demo", 10), vec!["demo_task"]);
    }

    #[test]
    fn disassembles_x64_and_annotates_branch_target() {
        let isf = synthetic_isf();
        // At 0xffffffff812ffffb: call +0 (target = 0xffffffff81300000 = sys_open); ret
        let code = [0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3];
        let valid = [true; 6];
        let lines = disassemble_bytes(
            0xffff_ffff_812f_fffb,
            &code,
            &valid,
            false,
            Some(&isf),
            None,
        )
        .unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].mnemonic, "call");
        assert_eq!(lines[0].annotation.as_deref(), Some("-> sys_open"));
        assert_eq!(lines[1].mnemonic, "ret");
    }

    #[test]
    fn physical_inspect_reads_bytes_and_preserves_oob_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let img_path = dir.path().join("phys.raw");
        let mut data = vec![0x90u8; 32];
        data[0] = 0x55; // push rbp
        data[1] = 0x48;
        data[2] = 0x89;
        data[3] = 0xe5; // mov rbp, rsp
        data[4] = 0xc3; // ret
        std::fs::write(&img_path, &data).unwrap();

        let mut session = Session::default();
        let options = Options::default();
        let cache = dir.path().join("cache");
        let req = InspectRequest {
            image: &img_path,
            symbols: dir.path(),
            choice: None,
            cache: &cache,
            network: false,
            options: &options,
            space: SpaceKind::Physical,
            pid: None,
            address: Some(0),
            symbol_name: None,
            length: 16,
            struct_name: None,
            disasm: true,
            telescope: true,
            telescope_depth: DEFAULT_TELESCOPE_DEPTH,
        };
        let InspectOutcome::Ready(report) = inspect(&mut session, &req, &Job::default()).unwrap()
        else {
            panic!("expected Ready");
        };
        assert!(report.complete);
        assert_eq!(report.space, "physical");
        assert!(report.disasm.iter().any(|d| d.mnemonic == "push"));
        assert_eq!(report.telescope.len(), 2);
        assert!(
            report
                .render_text(InspectView::All)
                .contains("Capstone 反汇编")
        );
        assert!(
            report
                .render_text(InspectView::Telescope)
                .contains("Telescope 指针链")
        );
    }

    struct MapReader {
        pages: std::collections::BTreeMap<u64, Vec<u8>>,
    }

    impl MapReader {
        fn new() -> Self {
            Self {
                pages: std::collections::BTreeMap::new(),
            }
        }
        fn put(&mut self, addr: u64, data: &[u8]) {
            let page_base = addr & !0xfff;
            let page_off = (addr & 0xfff) as usize;
            let page = self
                .pages
                .entry(page_base)
                .or_insert_with(|| vec![0u8; 4096]);
            page[page_off..page_off + data.len()].copy_from_slice(data);
        }
    }

    impl ByteReader for MapReader {
        fn translate(&self, addr: u64) -> Result<u64> {
            let page_base = addr & !0xfff;
            if self.pages.contains_key(&page_base) {
                Ok(addr & 0x0000_ffff_ffff_ffff)
            } else {
                bail!("缺页 @ {addr:#x}")
            }
        }
        fn read_exact(&self, addr: u64, out: &mut [u8]) -> Result<()> {
            let mut pos = 0usize;
            while pos < out.len() {
                let va = addr.checked_add(pos as u64).context("overflow")?;
                let page_base = va & !0xfff;
                let page_off = (va & 0xfff) as usize;
                let step = (4096 - page_off).min(out.len() - pos);
                let page = self
                    .pages
                    .get(&page_base)
                    .with_context(|| format!("缺页 @ {va:#x}"))?;
                out[pos..pos + step].copy_from_slice(&page[page_off..page_off + step]);
                pos += step;
            }
            Ok(())
        }
    }

    #[test]
    fn telescope_expands_chains_detects_cycles_depth_unmapped_strings_and_code() -> Result<()> {
        let isf = synthetic_isf();
        let mut reader = MapReader::new();
        let base = 0xffff_8880_0001_0000u64;
        let ptr_chain_1 = 0xffff_8880_0002_0000u64;
        let ptr_ascii = 0xffff_8880_0002_1000u64;
        let ptr_utf16 = 0xffff_8880_0002_2000u64;
        let ptr_code = 0x0000_7f00_0001_0000u64;
        let ptr_cycle_a = 0xffff_8880_0003_0000u64;
        let ptr_cycle_b = 0xffff_8880_0003_1000u64;
        let ptr_unmapped = 0xffff_8880_0009_0000u64; // not inserted in MapReader
        let ptr_depth_base = 0xffff_8880_0004_0000u64;

        // Slot 0: base -> ptr_chain_1 -> ptr_ascii ("sshd-worker")
        reader.put(base, &ptr_chain_1.to_le_bytes());
        reader.put(ptr_chain_1, &ptr_ascii.to_le_bytes());
        reader.put(ptr_ascii, b"sshd-worker\0");

        // Slot 1: base+8 -> ptr_utf16 (UTF-16LE "cmd.exe")
        reader.put(base + 8, &ptr_utf16.to_le_bytes());
        let utf16_bytes: Vec<u8> = "cmd.exe\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        reader.put(ptr_utf16, &utf16_bytes);

        // Slot 2: base+16 -> ptr_code (executable VMA with x64 prologue + call sys_open)
        reader.put(base + 16, &ptr_code.to_le_bytes());
        reader.put(ptr_code, &[0x55, 0x48, 0x89, 0xe5, 0xc3]);

        // Slot 3: base+24 -> self-cycle (&base+24)
        reader.put(base + 24, &(base + 24).to_le_bytes());

        // Slot 4: base+32 -> ptr_cycle_a -> ptr_cycle_b -> ptr_cycle_a
        reader.put(base + 32, &ptr_cycle_a.to_le_bytes());
        reader.put(ptr_cycle_a, &ptr_cycle_b.to_le_bytes());
        reader.put(ptr_cycle_b, &ptr_cycle_a.to_le_bytes());

        // Slot 5: base+40 -> ptr_unmapped (dangling kernel VA)
        reader.put(base + 40, &ptr_unmapped.to_le_bytes());

        // Slot 6: base+48 -> 8-deep pointer chain (must stop at depth 6)
        reader.put(base + 48, &ptr_depth_base.to_le_bytes());
        for i in 0u64..8 {
            let cur = ptr_depth_base + i * 0x1000;
            let next = ptr_depth_base + (i + 1) * 0x1000;
            reader.put(cur, &next.to_le_bytes());
        }
        reader.put(ptr_depth_base + 8 * 0x1000, &0x1234u64.to_le_bytes());

        // Slot 7: base+56 -> NULL
        reader.put(base + 56, &0u64.to_le_bytes());

        // Slot 8: base+64 -> unmapped slot in valid_mask
        let mut bytes = vec![0u8; 72];
        reader.read_exact(base, &mut bytes[..64])?;
        let mut valid = vec![true; 72];
        valid[64..72].fill(false);

        let mut annotator = AddressAnnotator::from_isf(Some(&isf), None);
        annotator.push_region(MemoryRegion {
            start: ptr_code,
            end: ptr_code + 0x2000,
            kind: "vma",
            label: "r-xp /usr/lib/libc.so.6".into(),
            permissions: Some("r-xp".into()),
            path: Some("/usr/lib/libc.so.6".into()),
            executable: true,
        });
        annotator.push_region(MemoryRegion {
            start: ptr_chain_1,
            end: ptr_chain_1 + 0x1000,
            kind: "kernel_module",
            label: "mod:demo".into(),
            permissions: None,
            path: Some("demo".into()),
            executable: false,
        });
        annotator.finalize();

        let mut diagnostics = Vec::new();
        let slots = telescope_range(
            &reader,
            base,
            &bytes,
            &valid,
            8,
            SpaceKind::Kernel,
            DEFAULT_TELESCOPE_DEPTH,
            Some(false),
            &annotator,
            &mut diagnostics,
            &Job::default(),
        )?;
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(slots.len(), 9);

        // Slot 0: 2 hops -> ASCII string, first hop annotated as mod:demo
        assert_eq!(slots[0].hops.len(), 2);
        assert_eq!(
            slots[0].hops[0]
                .annotation
                .as_ref()
                .map(|a| a.label.as_str()),
            Some("mod:demo")
        );
        assert_eq!(slots[0].stop_reason, TelescopeStopReason::String);
        assert_eq!(
            slots[0].preview,
            Some(TelescopePreview::Ascii {
                text: "sshd-worker".into()
            })
        );
        assert_eq!(slots[0].follow_address, Some(ptr_chain_1));
        assert!(slots[0].format_line().contains("\"sshd-worker\""));

        // Slot 1: UTF-16LE preview
        assert_eq!(slots[1].stop_reason, TelescopeStopReason::String);
        assert_eq!(
            slots[1].preview,
            Some(TelescopePreview::Utf16 {
                text: "cmd.exe".into()
            })
        );
        assert!(slots[1].format_line().contains("u\"cmd.exe\""));

        // Slot 2: executable VMA -> short Capstone disasm preview
        assert_eq!(slots[2].stop_reason, TelescopeStopReason::Code);
        assert_eq!(
            slots[2].hops[0]
                .annotation
                .as_ref()
                .and_then(|a| a.permissions.as_deref()),
            Some("r-xp")
        );
        let formatted_code = slots[2].format_line();
        assert!(formatted_code.contains("r-xp /usr/lib/libc.so.6"));
        assert!(formatted_code.contains("push rbp"));

        // Slot 3: self cycle
        assert_eq!(slots[3].stop_reason, TelescopeStopReason::Cycle);
        assert_eq!(slots[3].cycle_target, Some(base + 24));
        assert!(slots[3].format_line().contains("[环 ->"));

        // Slot 4: 2-node cycle A -> B -> A
        assert_eq!(slots[4].hops.len(), 2);
        assert_eq!(slots[4].stop_reason, TelescopeStopReason::Cycle);
        assert_eq!(slots[4].cycle_target, Some(ptr_cycle_a));

        // Slot 5: dangling unmapped kernel pointer
        assert_eq!(slots[5].hops.len(), 1);
        assert!(!slots[5].hops[0].readable);
        assert_eq!(slots[5].stop_reason, TelescopeStopReason::Unmapped);
        assert_eq!(slots[5].follow_address, None);
        assert!(slots[5].format_line().contains("<缺页边界>"));

        // Slot 6: depth-limited chain at 6 hops
        assert_eq!(slots[6].hops.len(), DEFAULT_TELESCOPE_DEPTH);
        assert_eq!(slots[6].stop_reason, TelescopeStopReason::DepthLimit);
        assert!(slots[6].format_line().contains("[深度上限 6]"));

        // Slot 7: NULL
        assert_eq!(slots[7].stop_reason, TelescopeStopReason::Value);
        assert!(slots[7].format_line().contains("NULL"));

        // Slot 8: unreadable slot
        assert!(!slots[8].valid);
        assert_eq!(slots[8].stop_reason, TelescopeStopReason::Unmapped);
        assert!(slots[8].format_line().contains("<缺页 / 不可读>"));
        Ok(())
    }

    #[test]
    fn telescope_supports_32bit_word_size_and_cancellation() -> Result<()> {
        let mut reader = MapReader::new();
        let base = 0x0040_1000u64;
        let target = 0x0040_2000u64;
        reader.put(base, &(target as u32).to_le_bytes());
        reader.put(base + 4, &0x0000_002au32.to_le_bytes());
        reader.put(target, b"win32-test\0");

        let mut bytes = vec![0u8; 8];
        reader.read_exact(base, &mut bytes)?;
        let valid = vec![true; 8];
        let mut annotator = AddressAnnotator::default();
        annotator.push_region(MemoryRegion {
            start: target,
            end: target + 0x1000,
            kind: "vad",
            label: "rw- (PAGE_READWRITE) [private]".into(),
            permissions: Some("rw-".into()),
            path: None,
            executable: false,
        });
        annotator.finalize();

        let mut diagnostics = Vec::new();
        let slots = telescope_range(
            &reader,
            base,
            &bytes,
            &valid,
            4,
            SpaceKind::Pid,
            6,
            Some(true),
            &annotator,
            &mut diagnostics,
            &Job::default(),
        )?;
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[0].word_size, 4);
        assert_eq!(slots[0].offset, 0);
        assert_eq!(slots[1].offset, 4);
        assert_eq!(
            slots[0].preview,
            Some(TelescopePreview::Ascii {
                text: "win32-test".into()
            })
        );
        assert_eq!(slots[1].raw_value, Some(0x2a));

        // Zero-filled target must not be misclassified as x86/x64 `add [eax]/[rax], al`.
        let zero_addr = 0x0040_3000u64;
        reader.put(zero_addr, &[0u8; 32]);
        assert!(
            disassemble_short_preview(
                build_capstone(false).ok().as_ref(),
                zero_addr,
                &[0u8; 32],
                &annotator
            )
            .is_none()
        );
        assert!(
            disassemble_short_preview(
                build_capstone(true).ok().as_ref(),
                zero_addr,
                &[0x00, 0x00, 0x90, 0x90],
                &annotator
            )
            .is_none()
        );
        assert!(
            disassemble_short_preview(
                build_capstone(false).ok().as_ref(),
                zero_addr,
                &[0x00, 0x00, 0x90, 0x90],
                &annotator
            )
            .is_none()
        );

        // Cancellation is respected.
        let job = Job::default();
        job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            telescope_range(
                &reader,
                base,
                &bytes,
                &valid,
                4,
                SpaceKind::Pid,
                6,
                Some(true),
                &annotator,
                &mut Vec::new(),
                &job,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn kernel_module_region_does_not_short_circuit_data_pointers_or_strings() -> Result<()> {
        let mut reader = MapReader::new();
        let base = 0xffff_8880_0001_0000u64;
        let mod_start = 0xffff_f800_1000_0000u64;
        let mod_end = mod_start + 0x10_0000;
        let mod_data_ptr = mod_start + 0x2000;
        let mod_rdata_ascii = mod_start + 0x3000;
        let mod_rdata_utf16 = mod_start + 0x4000;
        let mod_text_code = mod_start + 0x5000;

        // Slot 0: base+0 -> mod .data pointer -> mod .rdata ASCII string
        reader.put(base, &mod_data_ptr.to_le_bytes());
        reader.put(mod_data_ptr, &mod_rdata_ascii.to_le_bytes());
        reader.put(mod_rdata_ascii, b"ntoskrnl-data-string\0");

        // Slot 1: base+8 -> mod .rdata UTF-16LE string
        reader.put(base + 8, &mod_rdata_utf16.to_le_bytes());
        let utf16: Vec<u8> = "\\Device\\Harddisk\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        reader.put(mod_rdata_utf16, &utf16);

        // Slot 2: base+16 -> mod .text x64 code (must still fall back to Capstone disassembly)
        reader.put(base + 16, &mod_text_code.to_le_bytes());
        reader.put(mod_text_code, &[0x55, 0x48, 0x89, 0xe5, 0xc3]);

        let mut bytes = vec![0u8; 24];
        reader.read_exact(base, &mut bytes)?;
        let valid = vec![true; 24];

        let mut annotator = AddressAnnotator::default();
        let region = kernel_module_region(
            mod_start,
            mod_end,
            "ntoskrnl.exe",
            Some("\\SystemRoot\\system32\\ntoskrnl.exe".into()),
        );
        assert!(
            !region.executable,
            "kernel_module region spans data/rdata/text and must not short-circuit as executable"
        );
        annotator.push_region(region);
        annotator.finalize();

        let mut diagnostics = Vec::new();
        let slots = telescope_range(
            &reader,
            base,
            &bytes,
            &valid,
            8,
            SpaceKind::Kernel,
            DEFAULT_TELESCOPE_DEPTH,
            Some(false),
            &annotator,
            &mut diagnostics,
            &Job::default(),
        )?;
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(slots.len(), 3);

        // Slot 0: follows .data pointer inside kernel module to .rdata ASCII string
        assert_eq!(slots[0].hops.len(), 2);
        assert_eq!(
            slots[0].hops[0]
                .annotation
                .as_ref()
                .map(|a| a.label.as_str()),
            Some("mod:ntoskrnl.exe+0x2000")
        );
        assert_eq!(slots[0].stop_reason, TelescopeStopReason::String);
        assert_eq!(
            slots[0].preview,
            Some(TelescopePreview::Ascii {
                text: "ntoskrnl-data-string".into()
            })
        );

        // Slot 1: probes .rdata UTF-16LE string instead of garbled disassembly
        assert_eq!(slots[1].hops.len(), 1);
        assert_eq!(slots[1].stop_reason, TelescopeStopReason::String);
        assert_eq!(
            slots[1].preview,
            Some(TelescopePreview::Utf16 {
                text: "\\Device\\Harddisk".into()
            })
        );

        // Slot 2: .text instructions still fall back to Capstone disassembly via detect_target_preview
        assert_eq!(slots[2].hops.len(), 1);
        assert_eq!(slots[2].stop_reason, TelescopeStopReason::Code);
        assert!(slots[2].format_line().contains("push rbp"));
        Ok(())
    }

    #[test]
    fn linux_isf_annotator_filters_per_cpu_offsets_and_err_ptr_ranges() -> Result<()> {
        let banner = STANDARD.encode(b"Linux version 6.1.0-test\0");
        // 64-bit Linux ISF containing low per-CPU offset symbols and high-half kernel symbols.
        let isf64 = Isf::parse(
            serde_json::to_vec(&serde_json::json!({
                "metadata": {"format": "6.2.0"},
                "base_types": {
                    "pointer": {"kind": "pointer", "size": 8, "signed": false, "endian": "little"}
                },
                "symbols": {
                    "linux_banner": {"address": 0xffff_ffff_8100_0000u64, "constant_data": banner},
                    "current_task": {"address": 0x15d00u64},
                    "irq_stack_union": {"address": 0x0u64},
                    "init_task": {"address": 0xffff_ffff_8120_0000u64}
                },
                "user_types": {}
            }))?
            .as_slice(),
            "linux64.isf".into(),
        )?;
        let ann64 = AddressAnnotator::from_isf(Some(&isf64), None);
        assert!(ann64.annotate(0x15d00).is_none());
        assert!(ann64.annotate(0x15d08).is_none());
        assert_eq!(
            ann64.annotate(0xffff_ffff_8120_0000).map(|a| a.label),
            Some("init_task".into())
        );

        // Even with a KASLR slide, low per-CPU offsets stay excluded while kernel symbols slide.
        isf64
            .slide
            .store(0x20_0000, std::sync::atomic::Ordering::Relaxed);
        let ann64_slid = AddressAnnotator::from_isf(Some(&isf64), None);
        assert!(ann64_slid.annotate(0x21_5d00).is_none());
        assert_eq!(
            ann64_slid.annotate(0xffff_ffff_8140_0000).map(|a| a.label),
            Some("init_task".into())
        );

        // Windows mode uses RVAs from windows_base and must keep low RVA offsets.
        let win_base = 0xffff_f800_0000_0000u64;
        let ann_win = AddressAnnotator::from_isf(Some(&isf64), Some(win_base));
        assert_eq!(
            ann_win.annotate(win_base + 0x15d00).map(|a| a.label),
            Some("current_task".into())
        );

        // 32-bit Linux ISF filters symbols below 0x8000_0000 while retaining high kernel symbols.
        let mut isf32 = Isf::parse(
            serde_json::to_vec(&serde_json::json!({
                "metadata": {"format": "6.2.0"},
                "base_types": {
                    "pointer": {"kind": "pointer", "size": 8, "signed": false, "endian": "little"}
                },
                "symbols": {
                    "linux_banner": {"address": 0xc000_0000u64, "constant_data": banner},
                    "per_cpu_local": {"address": 0x1000u64},
                    "swapper_pg_dir": {"address": 0xc010_0000u64}
                },
                "user_types": {}
            }))?
            .as_slice(),
            "linux32.isf".into(),
        )?;
        isf32.data["base_types"]["pointer"]["size"] = serde_json::json!(4);
        let ann32 = AddressAnnotator::from_isf(Some(&isf32), None);
        assert!(ann32.annotate(0x1000).is_none());
        assert_eq!(
            ann32.annotate(0xc010_0000).map(|a| a.label),
            Some("swapper_pg_dir".into())
        );

        // ERR_PTR / top 4 KiB negative error codes must not be misclassified as unmapped pointers.
        assert!(!is_likely_pointer_address(
            0xffff_ffff_ffff_fff4,
            SpaceKind::Kernel,
            8
        ));
        assert!(!is_likely_pointer_address(
            0xffff_ffff_ffff_f000,
            SpaceKind::Kernel,
            8
        ));
        assert!(is_likely_pointer_address(
            0xffff_ffff_ffff_eff8,
            SpaceKind::Kernel,
            8
        ));
        assert!(!is_likely_pointer_address(
            0xffff_fff4,
            SpaceKind::Kernel,
            4
        ));
        assert!(!is_likely_pointer_address(
            0xffff_f000,
            SpaceKind::Kernel,
            4
        ));
        assert!(is_likely_pointer_address(0xffff_eff8, SpaceKind::Kernel, 4));

        let reader = MapReader::new();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xffff_ffff_ffff_fff4u64.to_le_bytes()); // -ENOMEM
        bytes.extend_from_slice(&0xffff_ffff_ffff_eff8u64.to_le_bytes()); // unmapped high VA
        let valid = vec![true; bytes.len()];
        let slots = telescope_range(
            &reader,
            0xffff_8880_0001_0000,
            &bytes,
            &valid,
            8,
            SpaceKind::Kernel,
            DEFAULT_TELESCOPE_DEPTH,
            Some(false),
            &AddressAnnotator::default(),
            &mut Vec::new(),
            &Job::default(),
        )?;
        assert_eq!(slots[0].stop_reason, TelescopeStopReason::Value);
        assert!(slots[0].hops.is_empty());
        assert_eq!(slots[1].stop_reason, TelescopeStopReason::Unmapped);
        assert_eq!(slots[1].hops.len(), 1);
        Ok(())
    }

    #[test]
    fn telescope_validates_depth_strictly_and_reports_slot_truncation() -> Result<()> {
        assert!(validate_telescope_depth(0).is_err());
        assert!(validate_telescope_depth(MAX_TELESCOPE_DEPTH + 1).is_err());
        assert!(validate_telescope_depth(1).is_ok());
        assert!(validate_telescope_depth(MAX_TELESCOPE_DEPTH).is_ok());

        let reader = MapReader::new();
        let bytes = vec![0u8; (MAX_TELESCOPE_SLOTS + 5) * 8];
        let valid = vec![true; bytes.len()];
        let ann = AddressAnnotator::default();

        // Direct telescope_range rejects invalid depths instead of clamping.
        assert!(
            telescope_range(
                &reader,
                0x1000,
                &bytes[..16],
                &valid[..16],
                8,
                SpaceKind::Physical,
                0,
                None,
                &ann,
                &mut Vec::new(),
                &Job::default(),
            )
            .is_err()
        );
        assert!(
            telescope_range(
                &reader,
                0x1000,
                &bytes[..16],
                &valid[..16],
                8,
                SpaceKind::Physical,
                MAX_TELESCOPE_DEPTH + 1,
                None,
                &ann,
                &mut Vec::new(),
                &Job::default(),
            )
            .is_err()
        );

        // Slot truncation above MAX_TELESCOPE_SLOTS emits an explicit diagnostic.
        let mut diagnostics = Vec::new();
        let slots = telescope_range(
            &reader,
            0x1000,
            &bytes,
            &valid,
            8,
            SpaceKind::Physical,
            DEFAULT_TELESCOPE_DEPTH,
            None,
            &ann,
            &mut diagnostics,
            &Job::default(),
        )?;
        assert_eq!(slots.len(), MAX_TELESCOPE_SLOTS);
        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0].contains("128") && diagnostics[0].contains("5"),
            "{diagnostics:?}"
        );

        // High-level inspect() enforces the same depth bounds.
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("phys.raw");
        std::fs::write(&img, vec![0u8; 64])?;
        let mut session = Session::default();
        let sym_dir = dir.path().join("sym");
        let cache_dir = dir.path().join("cache");
        let options = Options::default();
        for bad_depth in [0usize, MAX_TELESCOPE_DEPTH + 1] {
            let Err(err) = inspect(
                &mut session,
                &InspectRequest {
                    image: &img,
                    symbols: &sym_dir,
                    choice: None,
                    cache: &cache_dir,
                    network: false,
                    options: &options,
                    space: SpaceKind::Physical,
                    pid: None,
                    address: Some(0),
                    symbol_name: None,
                    length: 16,
                    struct_name: None,
                    disasm: false,
                    telescope: true,
                    telescope_depth: bad_depth,
                },
                &Job::default(),
            ) else {
                panic!("expected inspect() to reject telescope_depth={bad_depth}");
            };
            assert!(format!("{err:#}").contains("telescope_depth"), "{err:#}");
        }
        Ok(())
    }
}
