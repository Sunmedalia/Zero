//! Kernel GNU Build ID extraction and cross-validation.
//!
//! Combines evidence from:
//! - VMCOREINFO notes (`BUILD-ID=`) in physical memory or ELF `PT_NOTE`,
//! - container ELF `PT_NOTE` (`NT_GNU_BUILD_ID`),
//! - exact kernel `.notes` (`__start_notes`..`__stop_notes`) when symbol boundaries are known,
//! - bounded kernel read-only data scans around verified `linux_banner` locations, and
//! - on-disk debug ELF files (`PT_NOTE` and `SHT_NOTE` `.note.gnu.build-id`).
//!
//! Conflicting authoritative sources or ambiguous scan candidates are reported
//! explicitly and never resolved by guessing.

use super::{image_kallsyms, vmcoreinfo};
use crate::{
    Job,
    bytes::{le_u16, le_u32, le_u64},
    image::Image,
};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

const NT_GNU_BUILD_ID: u32 = 3;
const PT_NOTE: u32 = 4;
const SHT_NOTE: u32 = 7;
const MIN_BUILD_ID_BYTES: usize = 8;
const MAX_BUILD_ID_BYTES: usize = 64;
const MAX_NOTE_SECTION_BYTES: u64 = 16 * 1024 * 1024;
const MAX_KERNEL_NOTES_BYTES: u64 = 256 * 1024;
const RODATA_WINDOW_BYTES: u64 = 4 * 1024 * 1024;
const RODATA_CHUNK_BYTES: usize = 1024 * 1024;
const MAX_RODATA_HITS: usize = 64;

/// Exact little-endian bytes of `n_type = NT_GNU_BUILD_ID (3)` followed by `"GNU\0"`.
const GNU_BUILD_ID_NEEDLE: &[u8; 8] = b"\x03\x00\x00\x00GNU\x00";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BuildIdSource {
    VmcoreinfoPhysical {
        physical: u64,
    },
    VmcoreinfoElfNote,
    ElfPtNote,
    KernelNotesSection {
        physical: u64,
        virtual_address: Option<u64>,
    },
    KernelRodataScan {
        physical: u64,
        banner_physical: u64,
    },
}

impl BuildIdSource {
    fn is_authoritative(&self) -> bool {
        !matches!(self, Self::KernelRodataScan { .. })
    }

    fn family(&self) -> &'static str {
        match self {
            Self::VmcoreinfoPhysical { .. } => "vmcoreinfo_physical",
            Self::VmcoreinfoElfNote => "vmcoreinfo_elf_note",
            Self::ElfPtNote => "elf_pt_note",
            Self::KernelNotesSection { .. } => "kernel_notes_section",
            Self::KernelRodataScan { .. } => "kernel_rodata_scan",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BuildIdEvidence {
    pub build_id: String,
    pub source: BuildIdSource,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct BuildIdReport {
    /// Uniquely resolved lowercase hex Build ID, or `None` if absent/conflicting/ambiguous.
    pub build_id: Option<String>,
    /// True when at least two independent source families agree on `build_id`.
    pub cross_checked: bool,
    /// Explicit explanation when authoritative sources disagree.
    pub conflict: Option<String>,
    /// Distinct candidates when only rodata scans found multiple non-authoritative hits.
    pub ambiguous: Vec<String>,
    /// All collected Build ID observations for provenance and diagnostics.
    pub evidence: Vec<BuildIdEvidence>,
}

impl BuildIdReport {
    pub fn require_unique(&self) -> Result<&str> {
        if let Some(conflict) = &self.conflict {
            bail!("{conflict}");
        }
        if !self.ambiguous.is_empty() {
            bail!(
                "内核只读段扫描发现多个候选 GNU Build ID，无法唯一确定（{}）；请使用 --build-id 显式指定或补充 VMCOREINFO",
                self.ambiguous.join(", ")
            );
        }
        self.build_id.as_deref().context(
            "镜像中未找到内核 GNU Build ID（VMCOREINFO、ELF PT_NOTE 与内核只读段均无有效记录）；可使用 --build-id 显式指定",
        )
    }
}

/// Validate and normalize a hexadecimal GNU Build ID string.
pub fn normalize_build_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(
        trimmed.len() >= MIN_BUILD_ID_BYTES * 2
            && trimmed.len() <= MAX_BUILD_ID_BYTES * 2
            && trimmed.len().is_multiple_of(2)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit()),
        "GNU Build ID 格式无效：需要 {}-{} 字节偶数位十六进制字符串",
        MIN_BUILD_ID_BYTES,
        MAX_BUILD_ID_BYTES
    );
    let lower = trimmed.to_ascii_lowercase();
    ensure!(!lower.bytes().all(|b| b == b'0'), "GNU Build ID 不能全为零");
    Ok(lower)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    if align <= 1 {
        return Some(value);
    }
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|v| v & !mask)
}

/// Parse `NT_GNU_BUILD_ID` entries from a raw ELF note blob (`PT_NOTE` or `SHT_NOTE`).
pub fn parse_gnu_build_id_notes(bytes: &[u8], align: usize) -> Vec<String> {
    let align = if align == 8 { 8 } else { 4 };
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos.checked_add(12).is_some_and(|end| end <= bytes.len()) {
        let Some(namesz) = le_u32(bytes, pos).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        let Some(descsz) = le_u32(bytes, pos + 4).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        let Some(n_type) = le_u32(bytes, pos + 8) else {
            break;
        };
        let Some(name_aligned) = align_up(namesz, align) else {
            break;
        };
        let Some(desc_aligned) = align_up(descsz, align) else {
            break;
        };
        let Some(name_start) = pos.checked_add(12) else {
            break;
        };
        let Some(desc_start) = name_start.checked_add(name_aligned) else {
            break;
        };
        let Some(next) = desc_start.checked_add(desc_aligned) else {
            break;
        };
        if next > bytes.len() {
            break;
        }
        let name = bytes.get(name_start..name_start + namesz).unwrap_or(&[]);
        let desc = bytes.get(desc_start..desc_start + descsz).unwrap_or(&[]);
        if (name == b"GNU\0" || name == b"GNU")
            && n_type == NT_GNU_BUILD_ID
            && (MIN_BUILD_ID_BYTES..=MAX_BUILD_ID_BYTES).contains(&desc.len())
            && !desc.iter().all(|b| *b == 0)
        {
            let hex = encode_hex(desc);
            if !out.contains(&hex) {
                out.push(hex);
            }
        }
        pos = next;
    }
    out
}

fn read_file_slice(file: &mut File, offset: u64, size: u64, file_len: u64) -> Result<Vec<u8>> {
    ensure!(
        size <= MAX_NOTE_SECTION_BYTES,
        "ELF note 段超过 16 MiB 上限"
    );
    ensure!(
        offset.checked_add(size).is_some_and(|end| end <= file_len),
        "ELF note 段超出文件范围"
    );
    let mut buf = vec![0u8; usize::try_from(size)?];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// Extract GNU Build ID from an on-disk ELF debug file without reading the whole binary.
///
/// Inspects both `PT_NOTE` program headers and `SHT_NOTE` sections (`.note.gnu.build-id`).
/// Rejects files that contain conflicting GNU Build IDs.
pub fn extract_from_elf_file(path: &Path) -> Result<Option<String>> {
    let mut file =
        File::open(path).with_context(|| format!("无法打开 ELF 文件 {}", path.display()))?;
    let file_len = file.metadata()?.len();
    ensure!(file_len >= 52, "ELF 文件头部截断");
    let mut ident = [0u8; 16];
    file.read_exact(&mut ident)?;
    ensure!(ident.get(..4) == Some(b"\x7fELF"), "不是有效的 ELF 文件");
    let is_64 = match ident.get(4) {
        Some(&2) => true,
        Some(&1) => false,
        _ => bail!("不支持的 ELF 位宽"),
    };
    ensure!(ident.get(5) == Some(&1), "仅支持小端 ELF 文件");
    let ehdr_len = if is_64 { 64usize } else { 52usize };
    ensure!(file_len >= ehdr_len as u64, "ELF 文件头部截断");
    let mut ehdr = vec![0u8; ehdr_len];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut ehdr)?;

    let (phoff, shoff, phentsize, phnum, shentsize, shnum) = if is_64 {
        (
            le_u64(&ehdr, 32).context("ELF64 e_phoff 截断")?,
            le_u64(&ehdr, 40).context("ELF64 e_shoff 截断")?,
            usize::from(le_u16(&ehdr, 54).context("ELF64 e_phentsize 截断")?),
            usize::from(le_u16(&ehdr, 56).context("ELF64 e_phnum 截断")?),
            usize::from(le_u16(&ehdr, 58).context("ELF64 e_shentsize 截断")?),
            usize::from(le_u16(&ehdr, 60).context("ELF64 e_shnum 截断")?),
        )
    } else {
        (
            u64::from(le_u32(&ehdr, 28).context("ELF32 e_phoff 截断")?),
            u64::from(le_u32(&ehdr, 32).context("ELF32 e_shoff 截断")?),
            usize::from(le_u16(&ehdr, 42).context("ELF32 e_phentsize 截断")?),
            usize::from(le_u16(&ehdr, 44).context("ELF32 e_phnum 截断")?),
            usize::from(le_u16(&ehdr, 46).context("ELF32 e_shentsize 截断")?),
            usize::from(le_u16(&ehdr, 48).context("ELF32 e_shnum 截断")?),
        )
    };

    let mut found = BTreeSet::new();

    // 1. Inspect PT_NOTE program headers.
    let min_phent = if is_64 { 56 } else { 32 };
    if phoff != 0 && phnum > 0 && phnum != 0xffff && phentsize >= min_phent && phentsize <= 256 {
        let ph_bytes = u64::try_from(phnum.checked_mul(phentsize).context("ELF 程序头溢出")?)?;
        if phoff.checked_add(ph_bytes).is_some_and(|e| e <= file_len) {
            let table = read_file_slice(&mut file, phoff, ph_bytes, file_len)?;
            for ph in table.chunks_exact(phentsize) {
                if le_u32(ph, 0) != Some(PT_NOTE) {
                    continue;
                }
                let (offset, filesz, align) = if is_64 {
                    (
                        le_u64(ph, 8).unwrap_or(0),
                        le_u64(ph, 32).unwrap_or(0),
                        usize::try_from(le_u64(ph, 48).unwrap_or(4)).unwrap_or(4),
                    )
                } else {
                    (
                        u64::from(le_u32(ph, 4).unwrap_or(0)),
                        u64::from(le_u32(ph, 16).unwrap_or(0)),
                        usize::try_from(le_u32(ph, 28).unwrap_or(4)).unwrap_or(4),
                    )
                };
                if filesz > 0 && filesz <= MAX_NOTE_SECTION_BYTES {
                    let note_bytes = read_file_slice(&mut file, offset, filesz, file_len)?;
                    let mut parsed = parse_gnu_build_id_notes(&note_bytes, align);
                    if parsed.is_empty() && align == 8 {
                        parsed = parse_gnu_build_id_notes(&note_bytes, 4);
                    }
                    found.extend(parsed);
                }
            }
        }
    }

    // 2. Inspect SHT_NOTE section headers (covers stripped/relocatable/debuginfo ELFs).
    let min_shent = if is_64 { 64 } else { 40 };
    if shoff != 0 && shnum > 0 && shentsize >= min_shent && shentsize <= 256 {
        let sh_bytes = u64::try_from(shnum.checked_mul(shentsize).context("ELF 节头溢出")?)?;
        if shoff.checked_add(sh_bytes).is_some_and(|e| e <= file_len) {
            let table = read_file_slice(&mut file, shoff, sh_bytes, file_len)?;
            for sh in table.chunks_exact(shentsize) {
                if le_u32(sh, 4) != Some(SHT_NOTE) {
                    continue;
                }
                let (offset, size, align) = if is_64 {
                    (
                        le_u64(sh, 24).unwrap_or(0),
                        le_u64(sh, 32).unwrap_or(0),
                        usize::try_from(le_u64(sh, 48).unwrap_or(4)).unwrap_or(4),
                    )
                } else {
                    (
                        u64::from(le_u32(sh, 16).unwrap_or(0)),
                        u64::from(le_u32(sh, 20).unwrap_or(0)),
                        usize::try_from(le_u32(sh, 32).unwrap_or(4)).unwrap_or(4),
                    )
                };
                if size > 0 && size <= MAX_NOTE_SECTION_BYTES {
                    let note_bytes = read_file_slice(&mut file, offset, size, file_len)?;
                    let mut parsed = parse_gnu_build_id_notes(&note_bytes, align);
                    if parsed.is_empty() && align == 8 {
                        parsed = parse_gnu_build_id_notes(&note_bytes, 4);
                    }
                    found.extend(parsed);
                }
            }
        }
    }

    ensure!(
        found.len() <= 1,
        "ELF 文件包含冲突的 GNU Build ID: {}",
        found.into_iter().collect::<Vec<_>>().join(", ")
    );
    Ok(found.into_iter().next())
}

/// Extract GNU Build ID from an in-memory ELF buffer via `object`.
pub fn extract_from_elf_bytes(bytes: &[u8]) -> Result<Option<String>> {
    use object::Object as _;
    let parsed = object::File::parse(bytes).context("解析 ELF 字节流失败")?;
    let Some(raw) = parsed.build_id().context("读取 ELF GNU Build ID 失败")? else {
        return Ok(None);
    };
    ensure!(
        (MIN_BUILD_ID_BYTES..=MAX_BUILD_ID_BYTES).contains(&raw.len()),
        "ELF GNU Build ID 长度无效: {} 字节",
        raw.len()
    );
    let hex = encode_hex(raw);
    Ok(Some(normalize_build_id(&hex)?))
}

/// Parse GNU Build ID notes from the kernel's exact `__start_notes`..`__stop_notes` physical span.
pub(crate) fn extract_from_kernel_notes(
    image: &Image,
    start_physical: u64,
    end_physical: u64,
    virtual_address: Option<u64>,
    job: &Job,
) -> Result<Vec<BuildIdEvidence>> {
    job.check()?;
    let Some(length) = end_physical.checked_sub(start_physical) else {
        return Ok(Vec::new());
    };
    if !(16..=MAX_KERNEL_NOTES_BYTES).contains(&length) {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; usize::try_from(length)?];
    if image_kallsyms::read(image, start_physical, &mut buf, job).is_err() {
        job.check()?;
        return Ok(Vec::new());
    }
    Ok(parse_gnu_build_id_notes(&buf, 4)
        .into_iter()
        .map(|build_id| BuildIdEvidence {
            build_id,
            source: BuildIdSource::KernelNotesSection {
                physical: start_physical,
                virtual_address,
            },
        })
        .collect())
}

/// Scan a bounded read-only window around a verified `linux_banner` physical address
/// for embedded `NT_GNU_BUILD_ID` ELF note headers.
fn scan_kernel_rodata_around_banner(
    image: &Image,
    banner_physical: u64,
    job: &Job,
) -> Result<Vec<BuildIdEvidence>> {
    let Some((run_start, run_end)) = image_kallsyms::run(image, banner_physical) else {
        return Ok(Vec::new());
    };
    let win_start = banner_physical
        .saturating_sub(RODATA_WINDOW_BYTES)
        .max(run_start);
    let win_end = banner_physical
        .saturating_add(RODATA_WINDOW_BYTES)
        .min(run_end);
    if win_start >= win_end {
        return Ok(Vec::new());
    }
    let finder = memchr::memmem::Finder::new(GNU_BUILD_ID_NEEDLE);
    let overlap = 16usize + MAX_BUILD_ID_BYTES;
    let mut pos = win_start;
    let mut out = Vec::new();
    let mut seen_offsets = BTreeSet::new();
    while pos < win_end && out.len() < MAX_RODATA_HITS {
        job.check()?;
        let read_start = pos.saturating_sub(u64::try_from(overlap)?).max(win_start);
        let read_end = pos
            .saturating_add(u64::try_from(RODATA_CHUNK_BYTES)?)
            .min(win_end);
        let len = usize::try_from(read_end - read_start)?;
        let mut chunk = vec![0u8; len];
        image_kallsyms::read(image, read_start, &mut chunk, job)?;
        for hit in finder.find_iter(&chunk) {
            if out.len() >= MAX_RODATA_HITS {
                break;
            }
            let Some(hdr_in_chunk) = hit.checked_sub(8) else {
                continue;
            };
            let hdr_phys = read_start + u64::try_from(hdr_in_chunk)?;
            if hdr_phys & 3 != 0 || seen_offsets.contains(&hdr_phys) {
                continue;
            }
            let Some(namesz) = le_u32(&chunk, hdr_in_chunk) else {
                continue;
            };
            let Some(descsz) =
                le_u32(&chunk, hdr_in_chunk + 4).and_then(|v| usize::try_from(v).ok())
            else {
                continue;
            };
            if namesz != 4 || !(MIN_BUILD_ID_BYTES..=MAX_BUILD_ID_BYTES).contains(&descsz) {
                continue;
            }
            let Some(desc_start) = hdr_in_chunk.checked_add(16) else {
                continue;
            };
            let Some(desc_end) = desc_start.checked_add(descsz) else {
                continue;
            };
            let Some(desc) = chunk.get(desc_start..desc_end) else {
                // Note straddles this chunk boundary; do NOT mark seen so the overlap in
                // the next chunk parses the complete descriptor.
                continue;
            };
            if desc.iter().all(|b| *b == 0) {
                continue;
            }
            if !seen_offsets.insert(hdr_phys) {
                continue;
            }
            out.push(BuildIdEvidence {
                build_id: encode_hex(desc),
                source: BuildIdSource::KernelRodataScan {
                    physical: hdr_phys,
                    banner_physical,
                },
            });
        }
        pos = read_end;
    }
    Ok(out)
}

fn banner_release(banner: &[u8]) -> Option<String> {
    String::from_utf8_lossy(banner)
        .strip_prefix("Linux version ")
        .and_then(|s| s.split_whitespace().next())
        .map(str::to_owned)
}

/// Cross-validate Build ID evidence collected from independent sources.
pub fn resolve_evidence(evidence: Vec<BuildIdEvidence>) -> BuildIdReport {
    let mut authoritative_ids = BTreeSet::new();
    let mut rodata_ids = BTreeSet::new();
    for item in &evidence {
        if item.source.is_authoritative() {
            authoritative_ids.insert(item.build_id.clone());
        } else {
            rodata_ids.insert(item.build_id.clone());
        }
    }
    if authoritative_ids.len() > 1 {
        let joined = authoritative_ids.into_iter().collect::<Vec<_>>().join(", ");
        return BuildIdReport {
            build_id: None,
            cross_checked: false,
            conflict: Some(format!(
                "多个权威来源给出了冲突的内核 GNU Build ID，拒绝猜测: {joined}"
            )),
            ambiguous: Vec::new(),
            evidence,
        };
    }
    if let Some(chosen) = authoritative_ids.into_iter().next() {
        let families: BTreeSet<&'static str> = evidence
            .iter()
            .filter(|item| item.build_id == chosen)
            .map(|item| item.source.family())
            .collect();
        return BuildIdReport {
            build_id: Some(chosen),
            cross_checked: families.len() >= 2,
            conflict: None,
            ambiguous: Vec::new(),
            evidence,
        };
    }
    match rodata_ids.len() {
        0 => BuildIdReport {
            build_id: None,
            cross_checked: false,
            conflict: None,
            ambiguous: Vec::new(),
            evidence,
        },
        1 => BuildIdReport {
            build_id: rodata_ids.into_iter().next(),
            cross_checked: false,
            conflict: None,
            ambiguous: Vec::new(),
            evidence,
        },
        _ => BuildIdReport {
            build_id: None,
            cross_checked: false,
            conflict: None,
            ambiguous: rodata_ids.into_iter().collect(),
            evidence,
        },
    }
}

/// Extract and cross-validate the kernel GNU Build ID from a memory image.
///
/// Checks VMCOREINFO (`BUILD-ID=`), container ELF `PT_NOTE` (`NT_GNU_BUILD_ID`),
/// and bounded kernel read-only data scans around verified `linux_banner` addresses.
pub fn extract_from_image(image: &Image, job: &Job) -> Result<BuildIdReport> {
    extract_from_image_with_extra(image, Vec::new(), job)
}

pub(crate) fn extract_from_image_with_extra(
    image: &Image,
    mut evidence: Vec<BuildIdEvidence>,
    job: &Job,
) -> Result<BuildIdReport> {
    job.check()?;
    let banners = image.banners(job)?;

    // 1. VMCOREINFO BUILD-ID= (physical RAM + ELF PT_NOTE VMCOREINFO) per unique release.
    let mut releases = BTreeSet::new();
    for (_, banner) in &banners {
        if let Some(rel) = banner_release(banner) {
            releases.insert(rel);
        }
    }
    for release in &releases {
        job.check()?;
        for note in vmcoreinfo::find(image, release, job)? {
            if let Some(build_id) = note.build_id {
                let source = match note.source {
                    vmcoreinfo::Source::Physical(physical) => {
                        BuildIdSource::VmcoreinfoPhysical { physical }
                    }
                    vmcoreinfo::Source::ElfPtNote => BuildIdSource::VmcoreinfoElfNote,
                };
                evidence.push(BuildIdEvidence { build_id, source });
            }
        }
    }

    // 2. Container ELF PT_NOTE (NT_GNU_BUILD_ID).
    if let Some(meta) = &image.vm_metadata {
        for raw in &meta.gnu_build_ids {
            if let Ok(build_id) = normalize_build_id(raw) {
                evidence.push(BuildIdEvidence {
                    build_id,
                    source: BuildIdSource::ElfPtNote,
                });
            }
        }
    }

    // 3. Bounded kernel rodata scan around verified banner locations.
    for (banner_physical, _) in banners.iter().take(16) {
        job.check()?;
        let hits = scan_kernel_rodata_around_banner(image, *banner_physical, job)?;
        evidence.extend(hits);
    }

    Ok(resolve_evidence(evidence))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn note_bytes(name: &[u8], n_type: u32, desc: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        out.extend_from_slice(&n_type.to_le_bytes());
        out.extend_from_slice(name);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(desc);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out
    }

    fn make_raw_image(bytes: &[u8]) -> Image {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        Image::from_file(file, "fixture".into()).unwrap()
    }

    #[test]
    fn normalizes_valid_build_ids_and_rejects_malformed_ones() {
        assert_eq!(
            normalize_build_id("AABBCCDD11223344556677889900aabbccddeeff").unwrap(),
            "aabbccdd11223344556677889900aabbccddeeff"
        );
        assert!(normalize_build_id("deadbeef").is_err()); // too short (4 bytes < 8)
        assert!(normalize_build_id("aabbccddeeff001").is_err()); // odd length
        assert!(normalize_build_id("00000000000000000000000000000000").is_err()); // all zero
        assert!(normalize_build_id("zzzzzzzzzzzzzzzz").is_err()); // non-hex
        assert!(normalize_build_id("../etc/passwd0000").is_err());
    }

    #[test]
    fn cross_validates_vmcoreinfo_pt_note_and_rodata_and_rejects_conflicts() {
        let raw_id: [u8; 20] = [
            0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20,
            0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        ];
        let hex_id = encode_hex(&raw_id);
        let mut mem = vec![0u8; 0x8000];
        let banner = b"Linux version 6.8.0-test (gcc) #1 SMP\n\0";
        mem[0x1000..0x1000 + banner.len()].copy_from_slice(banner);
        let note = note_bytes(b"GNU\0", NT_GNU_BUILD_ID, &raw_id);
        mem[0x2000..0x2000 + note.len()].copy_from_slice(&note);
        let vmci = format!("OSRELEASE=6.8.0-test\nBUILD-ID={hex_id}\n\0");
        mem[0x3000..0x3000 + vmci.len()].copy_from_slice(vmci.as_bytes());

        let mut img = make_raw_image(&mem);
        img.vm_metadata = Some(crate::containers::VmMetadata {
            gnu_build_ids: vec![hex_id.clone()],
            ..Default::default()
        });

        let report = extract_from_image(&img, &Job::default()).unwrap();
        assert_eq!(report.build_id.as_deref(), Some(hex_id.as_str()));
        assert!(report.cross_checked);
        assert!(report.conflict.is_none());
        assert_eq!(report.evidence.len(), 3);

        // Conflicting PT_NOTE vs VMCOREINFO must fail explicitly, never guess.
        img.vm_metadata = Some(crate::containers::VmMetadata {
            gnu_build_ids: vec!["11223344556677889900aabbccddeeff00112233".into()],
            ..Default::default()
        });
        let conflict = extract_from_image(&img, &Job::default()).unwrap();
        assert!(conflict.build_id.is_none());
        assert!(conflict.conflict.is_some());
        assert!(conflict.require_unique().is_err());
    }

    #[test]
    fn ambiguous_rodata_only_hits_are_never_guessed() {
        let mut mem = vec![0u8; 0x6000];
        let banner = b"Linux version 6.8.0-ambig (gcc)\n\0";
        mem[0x1000..0x1000 + banner.len()].copy_from_slice(banner);
        let n1 = note_bytes(b"GNU\0", NT_GNU_BUILD_ID, &[0xaa; 20]);
        let n2 = note_bytes(b"GNU\0", NT_GNU_BUILD_ID, &[0xbb; 20]);
        mem[0x2000..0x2000 + n1.len()].copy_from_slice(&n1);
        mem[0x3000..0x3000 + n2.len()].copy_from_slice(&n2);

        let img = make_raw_image(&mem);
        let report = extract_from_image(&img, &Job::default()).unwrap();
        assert!(report.build_id.is_none());
        assert_eq!(report.ambiguous.len(), 2);
        assert!(report.require_unique().is_err());
    }

    #[test]
    fn extracts_build_id_from_elf_file_section_and_program_header() {
        let dir = tempfile::tempdir().unwrap();
        let raw_id: [u8; 20] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
        ];
        let note = note_bytes(b"GNU\0", NT_GNU_BUILD_ID, &raw_id);
        let shstrtab = b"\0.note.gnu.build-id\0.shstrtab\0";
        let mut elf = vec![0u8; 512];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[40..48].copy_from_slice(&128u64.to_le_bytes()); // e_shoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum (null, note, shstrtab)
        elf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx
        // Program header 0: PT_NOTE @ 320
        elf[64..68].copy_from_slice(&PT_NOTE.to_le_bytes());
        elf[72..80].copy_from_slice(&320u64.to_le_bytes());
        elf[96..104].copy_from_slice(&(note.len() as u64).to_le_bytes());
        elf[112..120].copy_from_slice(&4u64.to_le_bytes());
        // Section header 1: .note.gnu.build-id (SHT_NOTE @ 320)
        let sh1 = 128 + 64;
        elf[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[sh1 + 4..sh1 + 8].copy_from_slice(&SHT_NOTE.to_le_bytes());
        elf[sh1 + 24..sh1 + 32].copy_from_slice(&320u64.to_le_bytes());
        elf[sh1 + 32..sh1 + 40].copy_from_slice(&(note.len() as u64).to_le_bytes());
        elf[sh1 + 48..sh1 + 56].copy_from_slice(&4u64.to_le_bytes());
        // Section header 2: .shstrtab (SHT_STRTAB = 3 @ 384)
        let sh2 = 128 + 128;
        elf[sh2..sh2 + 4].copy_from_slice(&20u32.to_le_bytes());
        elf[sh2 + 4..sh2 + 8].copy_from_slice(&3u32.to_le_bytes());
        elf[sh2 + 24..sh2 + 32].copy_from_slice(&384u64.to_le_bytes());
        elf[sh2 + 32..sh2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
        elf[sh2 + 48..sh2 + 56].copy_from_slice(&1u64.to_le_bytes());
        elf[320..320 + note.len()].copy_from_slice(&note);
        elf[384..384 + shstrtab.len()].copy_from_slice(shstrtab);

        let path = dir.path().join("vmlinux.debug");
        std::fs::write(&path, &elf).unwrap();
        let expected = encode_hex(&raw_id);
        assert_eq!(
            extract_from_elf_file(&path).unwrap().as_deref(),
            Some(expected.as_str())
        );
        assert_eq!(
            extract_from_elf_bytes(&elf).unwrap().as_deref(),
            Some(expected.as_str())
        );
    }

    #[test]
    fn rodata_scan_finds_build_id_straddling_1mib_chunk_boundary() {
        // Place banner at 0x1000 and an NT_GNU_BUILD_ID note starting 20 bytes before the
        // 1 MiB chunk boundary (16-byte header inside chunk 0, 20-byte desc straddling into chunk 1).
        let mut mem = vec![0u8; RODATA_CHUNK_BYTES + 0x4000];
        let banner = b"Linux version 6.8.0-boundary (gcc) #1 SMP\0";
        mem[0x1000..0x1000 + banner.len()].copy_from_slice(banner);

        let raw_id: [u8; 20] = [
            0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc,
            0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        ];
        let note = note_bytes(b"GNU\0", NT_GNU_BUILD_ID, &raw_id);
        let boundary_hdr = RODATA_CHUNK_BYTES - 20;
        assert_eq!(boundary_hdr & 3, 0);
        mem[boundary_hdr..boundary_hdr + note.len()].copy_from_slice(&note);

        let img = make_raw_image(&mem);
        let report = extract_from_image(&img, &Job::default()).unwrap();
        assert_eq!(
            report.build_id.as_deref(),
            Some(encode_hex(&raw_id).as_str())
        );
    }
}
