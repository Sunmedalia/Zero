//! In-memory PE metadata: the import address table of each process image
//! and the fixed version resource of loaded modules.
use super::*;
use crate::bytes::{le_u16, le_u32, le_u64, push_spaced_hex};

const IMPORT_LIMIT: u32 = 65536;
const RESOURCE_LIMIT: usize = 4096;
const VS_FIXED_SIGNATURE: u32 = 0xfeef_04bd;
const RT_VERSION: u32 = 16;
const MAX_SECTIONS: usize = 96;
const MAX_DEEP_IAT_MODULES: u32 = 256;
const MAX_DEEP_IAT_SLOTS: u32 = 2048;

pub(super) const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub(super) const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
#[cfg(test)]
const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub(super) const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;

/// Security-relevant exported entry points checked for inline hooks or patches.
pub(super) const SECURITY_EXPORTS: &[(&str, &[&str])] = &[
    (
        "ntdll.dll",
        &[
            "EtwEventWrite",
            "NtTraceEvent",
            "NtAllocateVirtualMemory",
            "NtProtectVirtualMemory",
            "NtWriteVirtualMemory",
            "NtCreateThreadEx",
            "LdrLoadDll",
        ],
    ),
    ("amsi.dll", &["AmsiScanBuffer", "AmsiOpenSession"]),
    (
        "kernel32.dll",
        &[
            "VirtualAlloc",
            "VirtualProtect",
            "CreateRemoteThread",
            "LoadLibraryA",
            "LoadLibraryW",
        ],
    ),
    (
        "kernelbase.dll",
        &["VirtualAlloc", "VirtualProtect", "LoadLibraryExW"],
    ),
];

/// Parsed PE section header used for deep memory anomaly comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SectionHeader {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

impl SectionHeader {
    pub(super) fn is_executable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    }
    pub(super) fn is_writable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_WRITE != 0
    }
    pub(super) fn is_rwx(&self) -> bool {
        self.is_executable() && self.is_writable()
    }
    /// Virtual span of this section rounded up to `section_alignment` (at least one page when non-empty).
    pub(super) fn virtual_span(&self, section_alignment: u32) -> u32 {
        let raw_span = self.virtual_size.max(self.size_of_raw_data);
        if raw_span == 0 {
            return 0;
        }
        let align = if section_alignment.is_power_of_two() && section_alignment >= 0x1000 {
            section_alignment
        } else {
            0x1000
        };
        raw_span
            .checked_add(align - 1)
            .map_or(raw_span, |v| v & !(align - 1))
    }
}

/// Detailed PE header metadata for PE-sieve style structural comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DetailedPeHeader {
    pub e_lfanew: u32,
    pub machine: u16,
    pub wide: bool,
    pub characteristics: u16,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub dll_characteristics: u16,
    pub exports: (u32, u32),
    pub imports: (u32, u32),
    pub resources: (u32, u32),
    pub debug: (u32, u32),
    pub load_config: (u32, u32),
    pub clr_runtime: (u32, u32),
    pub sections: Vec<SectionHeader>,
}

impl DetailedPeHeader {
    pub(super) fn header(&self) -> Header {
        Header {
            wide: self.wide,
            size: self.size_of_image,
            exports: self.exports,
            imports: self.imports,
            resources: self.resources,
        }
    }
    pub(super) fn has_clr(&self) -> bool {
        self.clr_runtime.0 != 0 && self.clr_runtime.1 != 0
    }
    pub(super) fn has_cfg(&self) -> bool {
        self.dll_characteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF != 0
    }
    pub(super) fn section_containing_rva(&self, rva: u32) -> Option<&SectionHeader> {
        self.sections.iter().find(|s| {
            let span = s.virtual_span(self.section_alignment);
            span > 0
                && rva >= s.virtual_address
                && s.virtual_address
                    .checked_add(span)
                    .is_some_and(|end| rva < end)
        })
    }
}

/// Classification of PE header tampering / erasure on an image-backed region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum HeaderTamper {
    /// First page is completely zeroed out (common anti-dumping / header wiping).
    ErasedAllZero,
    /// MZ/PE signature missing, while residual DOS stub or PE section names remain.
    SignatureWipedWithResiduals(&'static str),
    /// First page contains non-zero bytes without a valid MZ/PE header.
    OverwrittenOrCorrupt(String),
}

/// Classification of bytes at the beginning of a private/unbacked executable region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ExecRegionContent {
    /// Starts with a valid MZ + PE\0\0 header (reflective/implanted PE).
    ImplantedPe,
    /// Missing MZ header, but residual PE stub/signature/section markers are present.
    HeaderlessPe(&'static str),
    /// Matches a recognized position-independent shellcode idiom.
    Shellcode(&'static str),
    /// Preview page/slice is completely zeroed.
    AllZero,
    /// Non-zero bytes without an explicit PE or shellcode signature.
    OpaqueCode,
}

/// Inline hook or security-function patch detected at an entry point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InlineHookHit {
    pub kind: &'static str,
    /// Statically resolved jump target VA, if directly encoded in the instruction.
    pub target: Option<u64>,
    /// Pointer slot VA for indirect `ff 25` jumps (dereferenced against process memory).
    pub indirect_slot: Option<u64>,
    /// True for early-return patches (e.g. `ret`, `xor eax,eax; ret`, `mov eax,imm; ret`).
    pub is_return_patch: bool,
    /// True for Win32 hotpatch short jump `eb f9` requiring verification of preceding 5-byte `e9`.
    pub is_hotpatch_short_jmp: bool,
    pub bytes_hex: String,
}

/// One resolved entry from a module's in-memory Import Address Table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BoundImport {
    pub library: String,
    pub function: String,
    pub slot_va: u64,
    pub bound_target: u64,
}

/// The parts of a mapped PE header these plugins read.
#[derive(Debug, PartialEq)]
pub(super) struct Header {
    pub wide: bool,
    pub size: u32,
    /// (RVA, size) of the export, import and resource data directories.
    pub exports: (u32, u32),
    pub imports: (u32, u32),
    pub resources: (u32, u32),
}

pub(super) fn parse_header(bytes: &[u8]) -> Result<Header> {
    ensure!(bytes.len() >= 0x40 && bytes.at(..2)? == b"MZ", "缺少 MZ 头");
    let at = u32::from_le_bytes(bytes.at(0x3c..0x40)?.try_into()?) as usize;
    let nt = bytes.get(at..at + 24).context("PE 头越界")?;
    ensure!(nt.at(..4)? == b"PE\0\0", "缺少 PE 签名");
    let optional = at + 24;
    let magic = u16::from_le_bytes(
        bytes
            .get(optional..optional + 2)
            .context("可选头越界")?
            .try_into()?,
    );
    let wide = match magic {
        0x10b => false,
        0x20b => true,
        _ => bail!("可选头 magic 无效: {magic:#x}"),
    };
    let u32_at = |offset: usize| -> Result<u32> {
        Ok(u32::from_le_bytes(
            bytes
                .get(optional + offset..optional + offset + 4)
                .context("可选头越界")?
                .try_into()?,
        ))
    };
    let directories = if wide { 112 } else { 96 };
    let count = u32_at(directories - 4)?;
    let directory = |index: u32| -> Result<(u32, u32)> {
        if index >= count {
            return Ok((0, 0));
        }
        let offset = directories + index as usize * 8;
        Ok((u32_at(offset)?, u32_at(offset + 4)?))
    };
    Ok(Header {
        wide,
        size: u32_at(56)?,
        exports: directory(0)?,
        imports: directory(1)?,
        resources: directory(2)?,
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
        [0x48, 0x33, 0xc0, 0xc3, ..] | [0x48, 0x31, 0xc0, 0xc3, ..] => "Patched: xor rax,rax; ret",
        [0xb8, _, _, _, _, 0xc3, ..] => "Patched: mov eax,imm; ret",
        [0xe9, ..] | [0xff, 0x25, ..] => "Hooked: jmp",
        _ => "Normal",
    }
}
const ETW_FUNCTIONS: &[&str] = &["EtwEventWrite", "NtTraceEvent"];

/// Parse full COFF, Optional Header, key data directories, and section headers from a resident PE header page.
pub(super) fn parse_detailed_header(bytes: &[u8]) -> Result<DetailedPeHeader> {
    ensure!(bytes.len() >= 0x40 && bytes.at(..2)? == b"MZ", "缺少 MZ 头");
    let e_lfanew = le_u32(bytes, 0x3c).context("e_lfanew 越界")?;
    let at = usize::try_from(e_lfanew).context("e_lfanew 转换失败")?;
    let coff_end = at.checked_add(24).context("COFF 头偏移溢出")?;
    let nt = bytes.get(at..coff_end).context("PE 头越界")?;
    ensure!(nt.at(..4)? == b"PE\0\0", "缺少 PE 签名");
    let machine = le_u16(nt, 4).context("PE Machine 越界")?;
    let section_count = usize::from(le_u16(nt, 6).context("NumberOfSections 越界")?);
    let optional_size = usize::from(le_u16(nt, 20).context("SizeOfOptionalHeader 越界")?);
    let characteristics = le_u16(nt, 22).context("Characteristics 越界")?;
    ensure!(section_count <= MAX_SECTIONS, "PE 节数量超过上限");

    let optional = coff_end;
    let opt_end = optional
        .checked_add(optional_size)
        .context("可选头大小溢出")?;
    let opt = bytes.get(optional..opt_end).context("可选头越界")?;
    let magic = le_u16(opt, 0).context("可选头 magic 越界")?;
    let wide = match magic {
        0x10b => false,
        0x20b => true,
        _ => bail!("可选头 magic 无效: {magic:#x}"),
    };
    let entry_point_rva = le_u32(opt, 16).context("AddressOfEntryPoint 越界")?;
    let image_base = if wide {
        le_u64(opt, 24).context("PE32+ ImageBase 越界")?
    } else {
        u64::from(le_u32(opt, 28).context("PE32 ImageBase 越界")?)
    };
    let section_alignment = le_u32(opt, 32).context("SectionAlignment 越界")?;
    let file_alignment = le_u32(opt, 36).context("FileAlignment 越界")?;
    let size_of_image = le_u32(opt, 56).context("SizeOfImage 越界")?;
    let size_of_headers = le_u32(opt, 60).context("SizeOfHeaders 越界")?;
    let dll_characteristics = le_u16(opt, 70).context("DllCharacteristics 越界")?;

    let directories = if wide { 112usize } else { 96usize };
    let count = if opt.len() >= directories {
        le_u32(opt, directories - 4).unwrap_or(0).min(16)
    } else {
        0
    };
    let directory = |index: u32| -> (u32, u32) {
        if index >= count {
            return (0, 0);
        }
        let Some(offset) = directories.checked_add((index as usize).saturating_mul(8)) else {
            return (0, 0);
        };
        match (le_u32(opt, offset), le_u32(opt, offset.saturating_add(4))) {
            (Some(rva), Some(sz)) => (rva, sz),
            _ => (0, 0),
        }
    };

    let mut sections = Vec::with_capacity(section_count);
    for i in 0..section_count {
        let Some(sec_start) = opt_end.checked_add(i.saturating_mul(40)) else {
            bail!("PE 节表偏移溢出");
        };
        let Some(sec_end) = sec_start.checked_add(40) else {
            bail!("PE 节表末端溢出");
        };
        let Some(sec) = bytes.get(sec_start..sec_end) else {
            bail!("PE 节表越界");
        };
        let raw_name = sec.at(..8)?;
        let name = String::from_utf8_lossy(crate::bytes::c_str(raw_name)).into_owned();
        sections.push(SectionHeader {
            name,
            virtual_size: le_u32(sec, 8).unwrap_or(0),
            virtual_address: le_u32(sec, 12).unwrap_or(0),
            size_of_raw_data: le_u32(sec, 16).unwrap_or(0),
            pointer_to_raw_data: le_u32(sec, 20).unwrap_or(0),
            characteristics: le_u32(sec, 36).unwrap_or(0),
        });
    }

    Ok(DetailedPeHeader {
        e_lfanew,
        machine,
        wide,
        characteristics,
        entry_point_rva,
        image_base,
        section_alignment,
        file_alignment,
        size_of_image,
        size_of_headers,
        dll_characteristics,
        exports: directory(0),
        imports: directory(1),
        resources: directory(2),
        debug: directory(6),
        load_config: directory(10),
        clr_runtime: directory(14),
        sections,
    })
}

fn find_pe_residual(bytes: &[u8]) -> Option<&'static str> {
    if memchr::memmem::find(bytes, b"This program cannot be run").is_some() {
        return Some("DOS stub 残留");
    }
    if memchr::memmem::find(bytes, b"PE\0\0").is_some() {
        return Some("残留 PE\\0\\0 签名（MZ 已缺失）");
    }
    for marker in [
        &b".text\0\0\0"[..],
        &b".rdata\0\0"[..],
        &b".data\0\0\0"[..],
        &b".reloc\0\0"[..],
        &b".pdata\0\0"[..],
    ] {
        if memchr::memmem::find(bytes, marker).is_some() {
            return Some("残留 PE 节表名");
        }
    }
    None
}

/// Inspect a mapped image's first page for PE header wiping, erasure, or structural corruption.
pub(super) fn inspect_header_tamper(page: &[u8]) -> Option<HeaderTamper> {
    if page.is_empty() {
        return None;
    }
    if page.iter().all(|&b| b == 0) {
        return Some(HeaderTamper::ErasedAllZero);
    }
    if parse_detailed_header(page).is_ok() {
        return None;
    }
    if let Some(marker) = find_pe_residual(page) {
        return Some(HeaderTamper::SignatureWipedWithResiduals(marker));
    }
    let reason = parse_detailed_header(page)
        .err()
        .map(|e| format!("{e:#}"))
        .unwrap_or_else(|| "PE 头结构无效".into());
    Some(HeaderTamper::OverwrittenOrCorrupt(reason))
}

/// Classify bytes from the start of a private or unbacked executable region.
pub(super) fn classify_exec_region_bytes(bytes: &[u8]) -> ExecRegionContent {
    if bytes.is_empty() || bytes.iter().all(|&b| b == 0) {
        return ExecRegionContent::AllZero;
    }
    if bytes.starts_with(b"MZ") {
        if parse_detailed_header(bytes).is_ok() {
            return ExecRegionContent::ImplantedPe;
        }
        // Short preview (e.g. 64 bytes from malfind): check DOS header e_lfanew sanity.
        if bytes.len() >= 64
            && let Some(lfanew) = le_u32(bytes, 0x3c)
            && (0x40..=0x1000).contains(&lfanew)
            && (bytes.len() < (lfanew as usize).saturating_add(4)
                || bytes.get(lfanew as usize..(lfanew as usize).saturating_add(4))
                    == Some(b"PE\0\0".as_slice()))
        {
            return ExecRegionContent::ImplantedPe;
        }
    }
    if let Some(marker) = find_pe_residual(bytes) {
        return ExecRegionContent::HeaderlessPe(marker);
    }
    // Recognized position-independent shellcode idioms (structural leads, never standalone verdicts).
    if memchr::memmem::find(
        bytes,
        &[0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00],
    )
    .is_some()
        || memchr::memmem::find(
            bytes,
            &[0x65, 0x4c, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00],
        )
        .is_some()
    {
        return ExecRegionContent::Shellcode("x64 PEB 访问 (gs:[0x60])");
    }
    if memchr::memmem::find(bytes, &[0x64, 0xa1, 0x30, 0x00, 0x00, 0x00]).is_some()
        || memchr::memmem::find(bytes, &[0x64, 0x8b, 0x15, 0x30, 0x00, 0x00, 0x00]).is_some()
    {
        return ExecRegionContent::Shellcode("x86 PEB 访问 (fs:[0x30])");
    }
    if let Some(pos) = memchr::memmem::find(bytes, &[0xe8, 0x00, 0x00, 0x00, 0x00])
        && let Some(&next) = bytes.get(pos.saturating_add(5))
        && ((0x58..=0x5f).contains(&next)
            || (next == 0x41
                && bytes
                    .get(pos.saturating_add(6))
                    .is_some_and(|&b| (0x58..=0x5f).contains(&b))))
    {
        return ExecRegionContent::Shellcode("PIC call $+5; pop 指令序列");
    }
    if bytes.starts_with(&[0xfc, 0x48, 0x83, 0xe4, 0xf0])
        || bytes.starts_with(&[0xfc, 0xe8])
        || bytes.starts_with(&[0xe8, 0x00, 0x00, 0x00, 0x00])
    {
        return ExecRegionContent::Shellcode("常见位置无关代码序言 (cld/call)");
    }
    if memchr::memmem::find(bytes, &[0x0f, 0x05]).is_some() {
        return ExecRegionContent::Shellcode("私有/无文件区含直接 syscall (0f 05)");
    }
    ExecRegionContent::OpaqueCode
}

/// Detect common x86/x64 inline trampoline hooks and ETW/AMSI neutralization patches.
pub(super) fn detect_inline_hook(
    va: u64,
    bytes: &[u8],
    wide: bool,
    is_security_export: bool,
) -> Option<InlineHookHit> {
    if bytes.len() < 2 {
        return None;
    }
    let mut hex_preview = String::new();
    let sample = bytes.get(..bytes.len().min(12)).unwrap_or(bytes);
    push_spaced_hex(&mut hex_preview, sample);

    // Normal Win32 hotpatchable prologue (`mov edi, edi; push ebp; mov ebp, esp`): not hooked.
    if bytes.starts_with(&[0x8b, 0xff, 0x55, 0x8b, 0xec]) {
        return None;
    }

    if is_security_export {
        match bytes {
            [0xc3, ..] => {
                return Some(InlineHookHit {
                    kind: "Patched: ret",
                    target: None,
                    indirect_slot: None,
                    is_return_patch: true,
                    is_hotpatch_short_jmp: false,
                    bytes_hex: hex_preview,
                });
            }
            [0xc2, _, _, ..] => {
                return Some(InlineHookHit {
                    kind: "Patched: ret imm16",
                    target: None,
                    indirect_slot: None,
                    is_return_patch: true,
                    is_hotpatch_short_jmp: false,
                    bytes_hex: hex_preview,
                });
            }
            [0x33, 0xc0, 0xc3, ..] | [0x31, 0xc0, 0xc3, ..] => {
                return Some(InlineHookHit {
                    kind: "Patched: xor eax,eax; ret",
                    target: None,
                    indirect_slot: None,
                    is_return_patch: true,
                    is_hotpatch_short_jmp: false,
                    bytes_hex: hex_preview,
                });
            }
            [0x48, 0x33, 0xc0, 0xc3, ..] | [0x48, 0x31, 0xc0, 0xc3, ..] => {
                return Some(InlineHookHit {
                    kind: "Patched: xor rax,rax; ret",
                    target: None,
                    indirect_slot: None,
                    is_return_patch: true,
                    is_hotpatch_short_jmp: false,
                    bytes_hex: hex_preview,
                });
            }
            [0xb8, _, _, _, _, 0xc3, ..] | [0x48, 0xc7, 0xc0, _, _, _, _, 0xc3, ..] => {
                return Some(InlineHookHit {
                    kind: "Patched: mov eax/rax,imm; ret",
                    target: None,
                    indirect_slot: None,
                    is_return_patch: true,
                    is_hotpatch_short_jmp: false,
                    bytes_hex: hex_preview,
                });
            }
            _ => {}
        }
    }

    match bytes {
        [0xe9, a, b, c, d, ..] => {
            let rel = i64::from(i32::from_le_bytes([*a, *b, *c, *d]));
            let target = va.wrapping_add(5).wrapping_add_signed(rel);
            Some(InlineHookHit {
                kind: "Hooked: jmp rel32",
                target: Some(target),
                indirect_slot: None,
                is_return_patch: false,
                is_hotpatch_short_jmp: false,
                bytes_hex: hex_preview,
            })
        }
        [0xff, 0x25, a, b, c, d, ..] => {
            let slot = if wide {
                let rel = i64::from(i32::from_le_bytes([*a, *b, *c, *d]));
                va.wrapping_add(6).wrapping_add_signed(rel)
            } else {
                u64::from(u32::from_le_bytes([*a, *b, *c, *d]))
            };
            Some(InlineHookHit {
                kind: if wide {
                    "Hooked: jmp [rip+disp32]"
                } else {
                    "Hooked: jmp [imm32]"
                },
                target: None,
                indirect_slot: Some(slot),
                is_return_patch: false,
                is_hotpatch_short_jmp: false,
                bytes_hex: hex_preview,
            })
        }
        [0x48, 0xb8, b0, b1, b2, b3, b4, b5, b6, b7, 0xff, 0xe0, ..]
        | [0x48, 0xb8, b0, b1, b2, b3, b4, b5, b6, b7, 0x50, 0xc3, ..] => {
            let target = u64::from_le_bytes([*b0, *b1, *b2, *b3, *b4, *b5, *b6, *b7]);
            Some(InlineHookHit {
                kind: "Hooked: mov rax,imm64; jmp/ret",
                target: Some(target),
                indirect_slot: None,
                is_return_patch: false,
                is_hotpatch_short_jmp: false,
                bytes_hex: hex_preview,
            })
        }
        [
            0x49,
            0xbb,
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            0x41,
            0xff,
            0xe3,
            ..,
        ] => {
            let target = u64::from_le_bytes([*b0, *b1, *b2, *b3, *b4, *b5, *b6, *b7]);
            Some(InlineHookHit {
                kind: "Hooked: mov r11,imm64; jmp r11",
                target: Some(target),
                indirect_slot: None,
                is_return_patch: false,
                is_hotpatch_short_jmp: false,
                bytes_hex: hex_preview,
            })
        }
        [0x68, b0, b1, b2, b3, 0xc3, ..] => {
            let target = u64::from(u32::from_le_bytes([*b0, *b1, *b2, *b3]));
            Some(InlineHookHit {
                kind: "Hooked: push imm32; ret",
                target: Some(target),
                indirect_slot: None,
                is_return_patch: false,
                is_hotpatch_short_jmp: false,
                bytes_hex: hex_preview,
            })
        }
        [0xeb, 0xf9, ..] => Some(InlineHookHit {
            kind: "Hooked: hotpatch jmp short -5",
            target: va.checked_sub(5),
            indirect_slot: None,
            is_return_patch: false,
            is_hotpatch_short_jmp: true,
            bytes_hex: hex_preview,
        }),
        _ => None,
    }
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
    /// RVA of an exported name, walking the export name table.
    fn export_rva(
        &self,
        vm: &Memory<'_>,
        base: u64,
        header: &Header,
        wanted: &str,
    ) -> Result<Option<u32>> {
        let (directory, size) = header.exports;
        if directory == 0 || size == 0 {
            return Ok(None);
        }
        let mut table = [0u8; 40];
        self.read_image(vm, base, directory, &mut table)?;
        let word = |at: usize| le_u32(&table, at).unwrap_or_default();
        let (names, functions, name_table, ordinals) = (word(24), word(28), word(32), word(36));
        ensure!(names <= IMPORT_LIMIT, "导出名称数量超限");
        let mut pointers = vec![0u8; names as usize * 4];
        self.read_image(vm, base, name_table, &mut pointers)?;
        for (index, pointer) in pointers.chunks_exact(4).enumerate() {
            let rva = u32::from_le_bytes(pointer.try_into()?);
            if self
                .ascii_at(vm, base, rva)
                .is_ok_and(|name| name == wanted)
            {
                let mut ordinal = [0u8; 2];
                self.read_image(vm, base, ordinals + u32::try_from(index)? * 2, &mut ordinal)?;
                let mut function = [0u8; 4];
                self.read_image(
                    vm,
                    base,
                    functions + u32::from(u16::from_le_bytes(ordinal)) * 4,
                    &mut function,
                )?;
                return Ok(Some(u32::from_le_bytes(function)));
            }
        }
        Ok(None)
    }
    /// windows.etwpatch: first bytes of ntdll's ETW entry points per process.
    pub(super) fn etwpatch(&self, p: &Process, r: &mut Results, job: &Job) -> Result<()> {
        let vm = self.process_memory(p)?;
        let dlls = self.dlls_partial(p, job, None)?;
        let Some((base, _, path, _)) = dlls
            .into_iter()
            .find(|(_, _, path, _)| path.to_ascii_lowercase().ends_with("\\ntdll.dll"))
        else {
            return Ok(());
        };
        let header = self.image_header(&vm, base)?;
        for &function in ETW_FUNCTIONS {
            job.check()?;
            let read = (|| -> Result<Option<Vec<String>>> {
                let Some(rva) = self.export_rva(&vm, base, &header, function)? else {
                    return Ok(None);
                };
                let mut bytes = [0u8; 8];
                self.read_image(&vm, base, rva, &mut bytes)?;
                Ok(Some(vec![
                    p.pid.to_string(),
                    p.name.clone(),
                    path.clone(),
                    function.into(),
                    hex(add(base, u64::from(rva))?),
                    bytes
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(" "),
                    etw_patch(&bytes).into(),
                ]))
            })();
            match read {
                Ok(Some(row)) => r.rows.push(row),
                Ok(None) => {}
                Err(e) => Self::issue(r, format!("PID {} {function}", p.pid), format!("{e:#}")),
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
    /// Expose export RVA resolution to sibling Windows detection modules.
    pub(super) fn lookup_export_rva(
        &self,
        vm: &Memory<'_>,
        base: u64,
        header: &Header,
        wanted: &str,
    ) -> Result<Option<u32>> {
        self.export_rva(vm, base, header, wanted)
    }
    /// Read a bounded snapshot of bound IAT entries for cross-module hook inspection.
    /// Unreadable descriptors/thunks or exceeded limits mark `r.complete = false` via `Self::issue`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn read_bound_imports(
        &self,
        vm: &Memory<'_>,
        base: u64,
        header: &DetailedPeHeader,
        pid: u64,
        module_label: &str,
        r: &mut Results,
        job: &Job,
    ) -> Result<Vec<BoundImport>> {
        let (directory, size) = header.imports;
        if directory == 0 || size == 0 {
            return Ok(Vec::new());
        }
        let width: u32 = if header.wide { 8 } else { 4 };
        let ordinal_flag: u64 = if header.wide { 1u64 << 63 } else { 1u64 << 31 };
        let mut out = Vec::new();
        for index in 0..MAX_DEEP_IAT_MODULES {
            job.check()?;
            let Some(desc_rva) = directory.checked_add(index.saturating_mul(20)) else {
                Self::issue(
                    r,
                    format!("PID {pid} {module_label} IAT"),
                    "导入表描述符 RVA 溢出",
                );
                break;
            };
            let mut descriptor = [0u8; 20];
            if let Err(e) = self.read_image(vm, base, desc_rva, &mut descriptor) {
                Self::issue(
                    r,
                    format!("PID {pid} {module_label} IAT[{index}]"),
                    format!("{e:#}"),
                );
                break;
            }
            let word = |at: usize| le_u32(&descriptor, at).unwrap_or_default();
            let (lookup, name, thunks) = (word(0), word(12), word(16));
            if name == 0 && thunks == 0 {
                break;
            }
            if thunks == 0 {
                continue;
            }
            let library = self
                .ascii_at(vm, base, name)
                .unwrap_or_else(|_| "[unreadable]".into());
            let lookup = if lookup == 0 { thunks } else { lookup };
            for slot in 0..MAX_DEEP_IAT_SLOTS {
                job.check()?;
                let Some(lookup_rva) = lookup.checked_add(slot.saturating_mul(width)) else {
                    Self::issue(
                        r,
                        format!("PID {pid} {module_label} IAT {library}"),
                        "查找表 RVA 溢出",
                    );
                    break;
                };
                let Some(thunk_rva) = thunks.checked_add(slot.saturating_mul(width)) else {
                    Self::issue(
                        r,
                        format!("PID {pid} {module_label} IAT {library}"),
                        "Thunk RVA 溢出",
                    );
                    break;
                };
                let mut entry = [0u8; 8];
                if let Err(e) =
                    self.read_image(vm, base, lookup_rva, entry.at_mut(..width as usize)?)
                {
                    Self::issue(
                        r,
                        format!("PID {pid} {module_label} IAT {library}[{slot}]"),
                        format!("{e:#}"),
                    );
                    break;
                }
                let value = u64::from_le_bytes(entry);
                if value == 0 {
                    break;
                }
                let function = if value & ordinal_flag != 0 {
                    format!("Ordinal#{}", value & 0xffff)
                } else {
                    let hint_name = crate::bytes::low_u32(value).wrapping_add(2);
                    match self.ascii_at(vm, base, hint_name) {
                        Ok(name) => name,
                        Err(e) => {
                            Self::issue(
                                r,
                                format!("PID {pid} {module_label} IAT {library}[{slot}] name"),
                                format!("{e:#}"),
                            );
                            format!("[unreadable@{hint_name:#x}]")
                        }
                    }
                };
                let mut bound = [0u8; 8];
                if let Err(e) =
                    self.read_image(vm, base, thunk_rva, bound.at_mut(..width as usize)?)
                {
                    Self::issue(
                        r,
                        format!("PID {pid} {module_label} IAT {library}!{function}"),
                        format!("{e:#}"),
                    );
                    break;
                }
                let bound_target = u64::from_le_bytes(bound);
                if bound_target == 0 {
                    continue;
                }
                let slot_va = add(base, u64::from(thunk_rva))?;
                out.push(BoundImport {
                    library: library.clone(),
                    function,
                    slot_va,
                    bound_target,
                });
                if slot + 1 == MAX_DEEP_IAT_SLOTS {
                    Self::issue(
                        r,
                        format!("PID {pid} {module_label} IAT {library}"),
                        "单模块 IAT 槽位达到检查上限，结果可能不完整",
                    );
                }
            }
            if index + 1 == MAX_DEEP_IAT_MODULES {
                Self::issue(
                    r,
                    format!("PID {pid} {module_label} IAT"),
                    "导入模块数达到检查上限，结果可能不完整",
                );
            }
        }
        Ok(out)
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
        b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        let opt_size: u16 = if wide { 240 } else { 224 };
        b[0x94..0x96].copy_from_slice(&opt_size.to_le_bytes());
        let optional = 0x98;
        b[optional..optional + 2]
            .copy_from_slice(&(if wide { 0x20bu16 } else { 0x10b }).to_le_bytes());
        b[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        b[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        b[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
        b[optional + 56..optional + 60].copy_from_slice(&0x5000u32.to_le_bytes());
        b[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes());
        b[optional + 70..optional + 72]
            .copy_from_slice(&IMAGE_DLLCHARACTERISTICS_GUARD_CF.to_le_bytes());
        let directories = optional + if wide { 112 } else { 96 };
        b[directories - 4..directories].copy_from_slice(&16u32.to_le_bytes());
        for (index, rva, size) in [
            (1usize, 0x2000u32, 40u32),
            (2, 0x3000, 0x100),
            (14, 0x4000, 0x48),
        ] {
            let at = directories + index * 8;
            b[at..at + 4].copy_from_slice(&rva.to_le_bytes());
            b[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        }
        let sec = optional + opt_size as usize;
        b[sec..sec + 5].copy_from_slice(b".text");
        b[sec + 8..sec + 12].copy_from_slice(&0x800u32.to_le_bytes());
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[sec + 16..sec + 20].copy_from_slice(&0x800u32.to_le_bytes());
        b[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());
        b[sec + 36..sec + 40]
            .copy_from_slice(&(IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE).to_le_bytes());
        b
    }

    #[test]
    fn headers_of_both_widths_expose_import_and_resource_directories() {
        for wide in [false, true] {
            assert_eq!(
                parse_header(&pe(wide)).unwrap(),
                Header {
                    wide,
                    size: 0x5000,
                    exports: (0, 0),
                    imports: (0x2000, 40),
                    resources: (0x3000, 0x100)
                }
            );
            let detailed = parse_detailed_header(&pe(wide)).unwrap();
            assert_eq!(detailed.wide, wide);
            assert_eq!(detailed.entry_point_rva, 0x1000);
            assert!(detailed.has_clr());
            assert!(detailed.has_cfg());
            assert_eq!(detailed.sections.len(), 1);
            assert_eq!(detailed.sections[0].name, ".text");
            assert!(detailed.sections[0].is_executable());
            assert!(!detailed.sections[0].is_rwx());
            assert!(detailed.section_containing_rva(0x1000).is_some());
            assert!(detailed.section_containing_rva(0x3500).is_none());
        }
        let mut broken = pe(true);
        broken[0x98] = 0;
        assert!(parse_header(&broken).is_err());
        assert!(parse_detailed_header(&broken).is_err());
        assert!(parse_header(b"ZZ").is_err());
    }

    #[test]
    fn header_tamper_and_exec_region_classifiers_identify_erased_implanted_and_shellcode() {
        assert_eq!(
            inspect_header_tamper(&vec![0u8; 4096]),
            Some(HeaderTamper::ErasedAllZero)
        );
        let valid = pe(true);
        assert_eq!(inspect_header_tamper(&valid), None);
        assert_eq!(
            classify_exec_region_bytes(&valid),
            ExecRegionContent::ImplantedPe
        );

        let mut wiped = valid.clone();
        wiped[..2].copy_from_slice(b"\0\0");
        assert!(matches!(
            inspect_header_tamper(&wiped),
            Some(HeaderTamper::SignatureWipedWithResiduals(_))
        ));
        assert!(matches!(
            classify_exec_region_bytes(&wiped),
            ExecRegionContent::HeaderlessPe(_)
        ));

        let peb_walk_x64 = [
            0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x40,
        ];
        assert!(matches!(
            classify_exec_region_bytes(&peb_walk_x64),
            ExecRegionContent::Shellcode(_)
        ));
        assert_eq!(
            classify_exec_region_bytes(&[0u8; 64]),
            ExecRegionContent::AllZero
        );
        assert_eq!(
            classify_exec_region_bytes(&[0x55, 0x48, 0x89, 0xe5, 0xc3]),
            ExecRegionContent::OpaqueCode
        );
    }

    #[test]
    fn inline_hook_detector_resolves_targets_and_ignores_clean_hotpatch_prologues() {
        // Clean Win32 hotpatchable prologue must not trigger a hook lead.
        assert_eq!(
            detect_inline_hook(0x7ff0_1000, &[0x8b, 0xff, 0x55, 0x8b, 0xec], false, true),
            None
        );
        // Near JMP rel32 resolves signed relative destination.
        let hit =
            detect_inline_hook(0x7ff0_1000, &[0xe9, 0xfb, 0x0f, 0x00, 0x00], true, false).unwrap();
        assert_eq!(hit.target, Some(0x7ff0_2000));
        assert!(!hit.is_return_patch);

        // Indirect JMP [rip+disp32] exposes slot address on x64.
        let indirect = detect_inline_hook(
            0x7ff0_1000,
            &[0xff, 0x25, 0xfa, 0x00, 0x00, 0x00],
            true,
            false,
        )
        .unwrap();
        assert_eq!(indirect.indirect_slot, Some(0x7ff0_1100));

        // 64-bit absolute trampoline `mov rax, imm64; jmp rax`.
        let mut abs = vec![0x48, 0xb8];
        abs.extend_from_slice(&0x0000_0000_0020_0000u64.to_le_bytes());
        abs.extend_from_slice(&[0xff, 0xe0]);
        let hit = detect_inline_hook(0x7ff0_1000, &abs, true, false).unwrap();
        assert_eq!(hit.target, Some(0x20_0000));

        // Security export early-return bypass (`xor eax, eax; ret`).
        let etw = detect_inline_hook(0x7ff0_1000, &[0x33, 0xc0, 0xc3, 0x90], true, true).unwrap();
        assert!(etw.is_return_patch);
        // Same bytes on a non-security OEP are not treated as an ETW/AMSI patch.
        assert_eq!(
            detect_inline_hook(0x7ff0_1000, &[0x33, 0xc0, 0xc3, 0x90], true, false),
            None
        );
    }

    #[test]
    fn etw_entry_points_classify_common_patches() {
        assert_eq!(etw_patch(&[0x4c, 0x8b, 0xdc, 0x48]), "Normal");
        assert_eq!(etw_patch(&[0xc3, 0, 0]), "Patched: ret");
        assert_eq!(etw_patch(&[0xc2, 0x14, 0x00]), "Patched: ret imm16");
        assert_eq!(
            etw_patch(&[0x48, 0x33, 0xc0, 0xc3]),
            "Patched: xor rax,rax; ret"
        );
        assert_eq!(etw_patch(&[0xe9, 1, 2, 3, 4]), "Hooked: jmp");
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
}
