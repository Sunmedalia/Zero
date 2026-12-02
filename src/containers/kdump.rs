//! Linux `makedumpfile` / kdump compressed dump container parser (`KDUMP   ` v1–v6).
//!
//! Reference specifications:
//! - `makedumpfile` (`diskdump_mod.h`, `makedumpfile.c`)
//! - `crash-utility` (`diskdump.h`, `diskdump.c`)
//!
//! Layout:
//! - Block 0: `disk_dump_header` (signature `"KDUMP   "`, version 1..=6, utsname, block_size,
//!   sub_hdr_size, bitmap_blocks, max_mapnr)
//! - Blocks `1 .. 1 + sub_hdr_size`: `kdump_sub_header` (phys_base, dump_level, split/PFN range,
//!   v3+ `offset_vmcoreinfo`/`size_vmcoreinfo`, v4+ `offset_note`/`size_note`, v6+ `max_mapnr_64`)
//! - Blocks `1 + sub_hdr_size .. + bitmap_blocks`: 1st bitmap (physical RAM) + 2nd bitmap
//!   (dumpable pages present in `page_desc_t` table)
//! - Immediately after bitmaps: packed 24-byte `page_desc_t` array (one per set bit in 2nd bitmap)
//! - Followed by page payloads (raw, zlib, LZO1X, Snappy, or Zstd)
use super::VmMetadata;
use super::snappy;
use crate::{
    Job,
    bytes::{Checked as _, c_str_lossy},
    file_io::ReadAt as _,
    image::Segment,
    resources::Lru,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::File,
    io::{Cursor, Read},
    sync::{Arc, Mutex},
};

/// 8-byte kdump compressed dump signature at file offset 0.
pub const KDUMP_SIGNATURE: &[u8; 8] = b"KDUMP   ";

// `disk_dump_header.status` / `page_desc.flags` compression bits (`diskdump_mod.h`).
pub const DUMP_DH_COMPRESSED_ZLIB: u32 = 0x01;
pub const DUMP_DH_COMPRESSED_LZO: u32 = 0x02;
pub const DUMP_DH_COMPRESSED_SNAPPY: u32 = 0x04;
pub const DUMP_DH_COMPRESSED_INCOMPLETE: u32 = 0x08;
pub const DUMP_DH_EXCLUDED_VMEMMAP: u32 = 0x10;
pub const DUMP_DH_COMPRESSED_ZSTD: u32 = 0x20;

const KNOWN_PAGE_COMPRESSION_FLAGS: u32 = DUMP_DH_COMPRESSED_ZLIB
    | DUMP_DH_COMPRESSED_LZO
    | DUMP_DH_COMPRESSED_SNAPPY
    | DUMP_DH_COMPRESSED_ZSTD;

// `kdump_sub_header.dump_level` page-filtering bits (`makedumpfile.h`).
pub const DL_EXCLUDE_ZERO: u32 = 0x01;

const PAGE_DESC_SIZE: u64 = 24;
const MIN_BLOCK_SIZE: u32 = 4096;
const MAX_BLOCK_SIZE: u32 = 65_536;
const MAX_SUB_HDR_BLOCKS: u32 = 16_384;
const MAX_BITMAP_BYTES: usize = 256 * 1024 * 1024;
const MAX_VMCOREINFO_BYTES: usize = 1024 * 1024;
const MAX_NOTE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SEGMENTS: usize = 1_048_576;
const MAX_PFN: u64 = 1u64 << 36;
const RANK_STRIDE_BYTES: usize = 64; // 512 PFNs per rank checkpoint
const CACHE_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const MAX_ZERO_RUN_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u32(self, bytes: &[u8], at: usize) -> Result<u32> {
        let end = at.checked_add(4).context("kdump 字段偏移溢出")?;
        let raw: [u8; 4] = *bytes
            .at(at..end)?
            .first_chunk()
            .context("kdump u32 字段截断")?;
        Ok(match self {
            Self::Little => u32::from_le_bytes(raw),
            Self::Big => u32::from_be_bytes(raw),
        })
    }

    fn i32(self, bytes: &[u8], at: usize) -> Result<i32> {
        Ok(self.u32(bytes, at)?.cast_signed())
    }

    fn u64(self, bytes: &[u8], at: usize) -> Result<u64> {
        let end = at.checked_add(8).context("kdump 字段偏移溢出")?;
        let raw: [u8; 8] = *bytes
            .at(at..end)?
            .first_chunk()
            .context("kdump u64 字段截断")?;
        Ok(match self {
            Self::Little => u64::from_le_bytes(raw),
            Self::Big => u64::from_be_bytes(raw),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubHeaderAbi {
    /// 64-bit LP64 (`x86_64`, `aarch64`, `ppc64`, `s390x`, `riscv64`, ...).
    Arch64,
    /// 32-bit x86 ILP32 with 4-byte-aligned 64-bit `off_t`.
    Arch32X86,
    /// 32-bit ARM / EABI ILP32 with 8-byte-aligned 64-bit `off_t`.
    Arch32Align8,
}

#[derive(Clone, Copy, Debug)]
struct DiskDumpHeader {
    endian: Endian,
    abi: SubHeaderAbi,
    header_version: u32,
    status: u32,
    block_size: u32,
    sub_hdr_size: u32,
    bitmap_blocks: u32,
    max_mapnr: u32,
    nr_cpus: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct KdumpSubHeader {
    phys_base: u64,
    dump_level: u32,
    split: bool,
    start_pfn: u64,
    end_pfn: u64,
    offset_vmcoreinfo: u64,
    size_vmcoreinfo: u64,
    offset_note: u64,
    size_note: u64,
    max_mapnr_64: u64,
}

#[derive(Clone, Copy, Debug)]
struct PageDesc {
    offset: u64,
    size: u32,
    flags: u32,
}

/// Summary metadata exposed by a parsed kdump container.
#[derive(Clone, Debug)]
pub struct Info {
    pub header_version: u32,
    pub block_size: u32,
    pub dump_level: u32,
    pub status: u32,
    pub phys_base: u64,
    pub max_mapnr: u64,
    pub start_pfn: u64,
    pub end_pfn: u64,
    pub split: bool,
    pub incomplete: bool,
    pub ram_pages: u64,
    pub dumped_pages: u64,
    pub unwritten_pages: u64,
    pub filtered_zero_pages: u64,
    pub excluded_pages: u64,
}

/// Indexed, read-only random-access reader for Linux kdump compressed dumps.
pub struct Kdump {
    endian: Endian,
    file_len: u64,
    block_size: u64,
    block_shift: u32,
    dump_level: u32,
    zero_excluded_only: bool,
    start_pfn: u64,
    end_pfn: u64,
    offset_page_desc: u64,
    dumped_pages: u64,
    bitmap1: Vec<u8>,
    bitmap2: Vec<u8>,
    /// Cumulative count of set bits in `bitmap2` (masked to `[start_pfn, end_pfn)`)
    /// before each `RANK_STRIDE_BYTES`-byte block.
    rank_prefix: Vec<u64>,
    segments: Vec<Segment>,
    cache: Mutex<Lru<u64, Arc<Vec<u8>>>>,
    pub info: Info,
}

/// Returns true only when the file starts with the exact 8-byte `"KDUMP   "` signature.
pub fn recognized(file: &File, magic: &[u8; 4]) -> bool {
    if magic != b"KDUM" {
        return false;
    }
    let mut sig = [0u8; 8];
    file.read_exact_at(&mut sig, 0).is_ok() && &sig == KDUMP_SIGNATURE
}

impl Kdump {
    /// Parse a Linux `makedumpfile` / kdump compressed dump file without decompressing page data.
    pub fn parse(file: &File, job: &Job) -> Result<(Self, VmMetadata)> {
        job.check()?;
        let file_len = file.metadata()?.len();
        ensure!(file_len >= 512, "kdump 头部截断（长度 {file_len} 字节）");

        let mut hdr_buf = [0u8; 512];
        file.read_exact_at(&mut hdr_buf, 0)?;
        ensure!(
            hdr_buf.at(..8)? == KDUMP_SIGNATURE,
            "kdump 签名无效（预期 \"KDUMP   \"）"
        );

        let le_ver = u32::from_le_bytes(*hdr_buf.at(8..12)?.first_chunk().context("版本截断")?);
        let be_ver = u32::from_be_bytes(*hdr_buf.at(8..12)?.first_chunk().context("版本截断")?);
        let (endian, header_version) = if (1..=6).contains(&le_ver) {
            (Endian::Little, le_ver)
        } else if (1..=6).contains(&be_ver) {
            (Endian::Big, be_ver)
        } else {
            bail!("不支持或损坏的 kdump 头部版本 (le={le_ver}, be={be_ver}，支持 v1–v6)");
        };

        let sysname = c_str_lossy(hdr_buf.at(12..77)?);
        let release = c_str_lossy(hdr_buf.at(142..207)?);
        let machine = c_str_lossy(hdr_buf.at(272..337)?);

        let dh = parse_disk_dump_header(&hdr_buf, endian, header_version, &machine)?;
        let block_size = u64::from(dh.block_size);
        let block_shift = dh.block_size.trailing_zeros();

        let sub_hdr_offset = block_size;
        let sub_hdr_bytes = u64::from(dh.sub_hdr_size)
            .checked_mul(block_size)
            .context("kdump sub_header 大小溢出")?;
        let bitmap_offset = sub_hdr_offset
            .checked_add(sub_hdr_bytes)
            .context("kdump bitmap 偏移溢出")?;
        ensure!(
            bitmap_offset <= file_len,
            "kdump sub_header 超出文件长度 ({bitmap_offset:#x} > {file_len:#x})"
        );

        let sub_read_len = usize::try_from(sub_hdr_bytes.min(4096))?;
        ensure!(sub_read_len >= 12, "kdump sub_header 长度过短");
        let mut sub_buf = vec![0u8; sub_read_len];
        file.read_exact_at(&mut sub_buf, sub_hdr_offset)?;
        let sub = parse_sub_header(&sub_buf, dh.endian, dh.abi, dh.header_version)?;

        let max_mapnr = if dh.header_version >= 6 && sub.max_mapnr_64 != 0 {
            sub.max_mapnr_64
        } else {
            u64::from(dh.max_mapnr)
        };
        ensure!(
            max_mapnr > 0 && max_mapnr <= MAX_PFN,
            "kdump max_mapnr 无效 ({max_mapnr:#x})"
        );

        let (start_pfn, end_pfn) = if sub.split {
            ensure!(
                sub.start_pfn < sub.end_pfn && sub.end_pfn <= max_mapnr,
                "kdump 分片 PFN 范围无效 ({:#x}..{:#x}, max_mapnr={max_mapnr:#x})",
                sub.start_pfn,
                sub.end_pfn
            );
            (sub.start_pfn, sub.end_pfn)
        } else {
            (0, max_mapnr)
        };

        ensure!(
            dh.bitmap_blocks >= 2 && dh.bitmap_blocks.is_multiple_of(2),
            "kdump bitmap_blocks 必须为 >= 2 的偶数 ({})",
            dh.bitmap_blocks
        );
        let single_bitmap_bytes_u64 = u64::from(dh.bitmap_blocks / 2)
            .checked_mul(block_size)
            .context("kdump 单 bitmap 大小溢出")?;
        let bitmap_total_bytes_u64 = single_bitmap_bytes_u64
            .checked_mul(2)
            .context("kdump bitmap 总大小溢出")?;
        let offset_page_desc = bitmap_offset
            .checked_add(bitmap_total_bytes_u64)
            .context("kdump page_desc 表偏移溢出")?;
        ensure!(
            offset_page_desc <= file_len,
            "kdump bitmap 区域超出文件长度 ({offset_page_desc:#x} > {file_len:#x})"
        );

        let single_bitmap_bytes =
            usize::try_from(single_bitmap_bytes_u64).context("kdump 单 bitmap 长度超出地址空间")?;
        ensure!(
            single_bitmap_bytes <= MAX_BITMAP_BYTES,
            "kdump bitmap 过大 ({single_bitmap_bytes} 字节，上限 {MAX_BITMAP_BYTES})"
        );

        let needed_bitmap_bytes =
            usize::try_from(max_mapnr.div_ceil(8)).context("kdump 所需 bitmap 字节数溢出")?;
        ensure!(
            single_bitmap_bytes >= needed_bitmap_bytes,
            "kdump bitmap 长度 ({single_bitmap_bytes} 字节) 小于 max_mapnr ({max_mapnr}) 所需 ({needed_bitmap_bytes} 字节)"
        );

        job.check()?;
        let mut bitmap1 = vec![0u8; needed_bitmap_bytes];
        file.read_exact_at(&mut bitmap1, bitmap_offset)?;
        let mut bitmap2 = vec![0u8; needed_bitmap_bytes];
        file.read_exact_at(&mut bitmap2, bitmap_offset + single_bitmap_bytes as u64)?;

        // Restrict bitmap2 rank counting and segment building to `[start_pfn, end_pfn)`
        // and validate that every bit set in bitmap2 is also marked as RAM in bitmap1.
        let zero_excluded_only = sub.dump_level == DL_EXCLUDE_ZERO;
        let incomplete = dh.status & DUMP_DH_COMPRESSED_INCOMPLETE != 0;

        let rank_blocks = needed_bitmap_bytes.div_ceil(RANK_STRIDE_BYTES);
        let mut rank_prefix = Vec::with_capacity(rank_blocks);
        let mut ram_pages = 0u64;
        let mut dumped_pages = 0u64;
        let mut unwritten_pages = 0u64;
        let mut filtered_zero_pages = 0u64;
        let mut excluded_pages = 0u64;
        let mut segments: Vec<Segment> = Vec::new();
        let mut desc_reader =
            IncompleteDescReader::new(file, dh.endian, offset_page_desc, file_len, block_size);

        for byte_idx in 0..needed_bitmap_bytes {
            if byte_idx.is_multiple_of(RANK_STRIDE_BYTES) {
                rank_prefix.push(dumped_pages);
            }
            if byte_idx.is_multiple_of(8192) {
                job.check()?;
            }
            let base_pfn = (byte_idx as u64) * 8;
            let valid_mask = pfn_byte_mask(base_pfn, start_pfn, end_pfn);
            let b1 = *bitmap1.at(byte_idx)? & valid_mask;
            let b2_raw = *bitmap2.at(byte_idx)?;
            let b2 = b2_raw & valid_mask;
            // Clear out-of-range bits in bitmap2 so `pfn_rank` uses the exact same masked bits.
            *bitmap2.at_mut(byte_idx)? = b2;

            ensure!(
                b2 & !b1 == 0,
                "kdump 2nd bitmap 在 PFN {base_pfn:#x}.. 处引用了 1st bitmap 中不存在的物理空洞"
            );

            let filtered = b1 & !b2;
            let base_rank = dumped_pages;
            ram_pages += u64::from(b1.count_ones());
            dumped_pages += u64::from(b2.count_ones());
            if zero_excluded_only {
                filtered_zero_pages += u64::from(filtered.count_ones());
            } else {
                excluded_pages += u64::from(filtered.count_ones());
            }

            if incomplete {
                let mut rank = base_rank;
                for bit in 0..8u64 {
                    let mask = 1u8 << bit;
                    let is_dumped = (b2 & mask) != 0;
                    let is_filtered_zero = zero_excluded_only && (filtered & mask) != 0;
                    if !is_dumped && !is_filtered_zero {
                        continue;
                    }
                    let pfn = base_pfn + bit;
                    let include = if is_dumped {
                        let cur_rank = rank;
                        rank += 1;
                        if cur_rank.is_multiple_of(4096) {
                            job.check()?;
                        }
                        if desc_reader.is_written(cur_rank)? {
                            true
                        } else {
                            unwritten_pages += 1;
                            false
                        }
                    } else {
                        true
                    };
                    if include {
                        let start = pfn.checked_mul(block_size).context("kdump 物理地址溢出")?;
                        let end = start
                            .checked_add(block_size)
                            .context("kdump 物理地址溢出")?;
                        push_segment(&mut segments, start, end)?;
                    }
                }
                continue;
            }

            let readable_mask = if zero_excluded_only { b1 } else { b2 };
            if readable_mask == 0 {
                continue;
            }
            if readable_mask == 0xff {
                let start = base_pfn
                    .checked_mul(block_size)
                    .context("kdump 物理地址溢出")?;
                let end = base_pfn
                    .checked_add(8)
                    .and_then(|p| p.checked_mul(block_size))
                    .context("kdump 物理地址溢出")?;
                push_segment(&mut segments, start, end)?;
            } else {
                for bit in 0..8u64 {
                    if (readable_mask & (1u8 << bit)) != 0 {
                        let pfn = base_pfn + bit;
                        let start = pfn.checked_mul(block_size).context("kdump 物理地址溢出")?;
                        let end = start
                            .checked_add(block_size)
                            .context("kdump 物理地址溢出")?;
                        push_segment(&mut segments, start, end)?;
                    }
                }
            }
        }

        ensure!(
            !segments.is_empty(),
            "kdump 镜像不包含任何可读物理内存页 (ram_pages={ram_pages}, dumped_pages={dumped_pages}, unwritten_pages={unwritten_pages})"
        );

        let desc_table_bytes = dumped_pages
            .checked_mul(PAGE_DESC_SIZE)
            .context("kdump page_desc 表大小溢出")?;
        let desc_table_end = offset_page_desc
            .checked_add(desc_table_bytes)
            .context("kdump page_desc 表结束偏移溢出")?;
        if !incomplete {
            ensure!(
                desc_table_end <= file_len,
                "kdump page_desc 页描述符表截断 ({desc_table_end:#x} > {file_len:#x})"
            );
        }

        // Extract VMCOREINFO (v3+ direct sub_header offset, with v4+ ELF PT_NOTE fallback).
        let mut vmcoreinfo = None;
        let mut extra_notes = Vec::new();
        if dh.header_version >= 3 && sub.offset_vmcoreinfo != 0 && sub.size_vmcoreinfo != 0 {
            let size = usize::try_from(sub.size_vmcoreinfo).context("kdump VMCOREINFO 长度溢出")?;
            ensure!(
                size <= MAX_VMCOREINFO_BYTES,
                "kdump VMCOREINFO 过大 ({size} 字节，上限 {MAX_VMCOREINFO_BYTES})"
            );
            ensure!(
                sub.offset_vmcoreinfo
                    .checked_add(sub.size_vmcoreinfo)
                    .is_some_and(|end| end <= file_len),
                "kdump VMCOREINFO 超出文件边界 ({:#x}+{:#x} > {file_len:#x})",
                sub.offset_vmcoreinfo,
                sub.size_vmcoreinfo
            );
            let mut raw = vec![0u8; size];
            file.read_exact_at(&mut raw, sub.offset_vmcoreinfo)?;
            let text = String::from_utf8_lossy(&raw)
                .trim_end_matches('\0')
                .to_owned();
            if !text.is_empty() {
                vmcoreinfo = Some(text);
            }
        }
        if dh.header_version >= 4 && sub.offset_note != 0 && sub.size_note != 0 {
            let size_ok = usize::try_from(sub.size_note)
                .ok()
                .filter(|&s| s <= MAX_NOTE_BYTES);
            if let Some(size) = size_ok
                && sub
                    .offset_note
                    .checked_add(sub.size_note)
                    .is_some_and(|end| end <= file_len)
            {
                let mut note_buf = vec![0u8; size];
                if file.read_exact_at(&mut note_buf, sub.offset_note).is_ok() {
                    extract_kdump_elf_notes(
                        &note_buf,
                        dh.endian,
                        &mut vmcoreinfo,
                        &mut extra_notes,
                    );
                }
            }
        }

        let mut notes = vec![
            format!(
                "kdump v{} · block_size={} · dump_level={:#x} · compression={}",
                dh.header_version,
                dh.block_size,
                sub.dump_level,
                describe_compression(dh.status)
            ),
            format!(
                "pages: ram={ram_pages}, dumped={dumped_pages}, filtered_zero={filtered_zero_pages}, excluded={excluded_pages}"
            ),
        ];
        if !sysname.is_empty() || !release.is_empty() {
            notes.push(
                format!("utsname: {} {}", sysname, release)
                    .trim()
                    .to_owned(),
            );
        }
        if sub.phys_base != 0 {
            notes.push(format!("phys_base={:#x}", sub.phys_base));
        }
        if sub.split {
            notes.push(format!("split PFN range: {start_pfn:#x}..{end_pfn:#x}"));
        }
        if dh.nr_cpus > 0 {
            notes.push(format!("nr_cpus={}", dh.nr_cpus));
        }
        if dh.endian == Endian::Big {
            notes.push("endian=big".into());
        }
        if incomplete {
            notes.push(format!(
                "WARNING: DUMP_DH_COMPRESSED_INCOMPLETE (转储不完整，已排除 {unwritten_pages} 个未写入/越界页，直接读取将返回缺页诊断)"
            ));
        }
        if dh.status & DUMP_DH_EXCLUDED_VMEMMAP != 0 {
            notes.push("DUMP_DH_EXCLUDED_VMEMMAP".into());
        }
        notes.extend(extra_notes);

        let metadata = VmMetadata {
            container: "Linux kdump".into(),
            architecture: normalize_architecture(&machine),
            vcpus: Vec::new(),
            companion_path: None,
            vmcoreinfo,
            gnu_build_ids: Vec::new(),
            notes,
        };

        let info = Info {
            header_version: dh.header_version,
            block_size: dh.block_size,
            dump_level: sub.dump_level,
            status: dh.status,
            phys_base: sub.phys_base,
            max_mapnr,
            start_pfn,
            end_pfn,
            split: sub.split,
            incomplete,
            ram_pages,
            dumped_pages,
            unwritten_pages,
            filtered_zero_pages,
            excluded_pages,
        };

        Ok((
            Self {
                endian: dh.endian,
                file_len,
                block_size,
                block_shift,
                dump_level: sub.dump_level,
                zero_excluded_only,
                start_pfn,
                end_pfn,
                offset_page_desc,
                dumped_pages,
                bitmap1,
                bitmap2,
                rank_prefix,
                segments,
                cache: Mutex::new(Lru::new(CACHE_BUDGET_BYTES)),
                info,
            },
            metadata,
        ))
    }

    pub fn segments(&self) -> Vec<Segment> {
        self.segments.clone()
    }

    pub fn block_size(&self) -> u64 {
        self.block_size
    }

    /// If `address` lies inside a provably filtered zero-page run (`dump_level == DL_EXCLUDE_ZERO`,
    /// 1st bitmap=1, 2nd bitmap=0), return the end physical address of the contiguous zero run
    /// clamped to `limit`.
    pub fn zero_run_end(&self, address: u64, limit: u64) -> Option<u64> {
        if !self.zero_excluded_only || address >= limit {
            return None;
        }
        let mut pfn = address >> self.block_shift;
        let max_pfn = limit.div_ceil(self.block_size).min(self.end_pfn);
        if pfn < self.start_pfn || pfn >= max_pfn {
            return None;
        }
        if !self.bitmap_bit(&self.bitmap1, pfn) || self.bitmap_bit(&self.bitmap2, pfn) {
            return None;
        }
        pfn += 1;
        // Advance whole 8-PFN bytes quickly when all 8 bits are filtered-zero.
        while pfn < max_pfn && (pfn & 7) != 0 {
            if !self.bitmap_bit(&self.bitmap1, pfn) || self.bitmap_bit(&self.bitmap2, pfn) {
                return Some((pfn << self.block_shift).min(limit));
            }
            pfn += 1;
        }
        while pfn.saturating_add(8) <= max_pfn {
            let Ok(byte_idx) = usize::try_from(pfn >> 3) else {
                break;
            };
            if self.bitmap1.get(byte_idx) == Some(&0xff)
                && self.bitmap2.get(byte_idx) == Some(&0x00)
            {
                pfn += 8;
            } else {
                break;
            }
        }
        while pfn < max_pfn {
            if !self.bitmap_bit(&self.bitmap1, pfn) || self.bitmap_bit(&self.bitmap2, pfn) {
                break;
            }
            pfn += 1;
        }
        Some((pfn << self.block_shift).min(limit))
    }

    /// Read physical memory bytes at `address`.
    ///
    /// Distinguishes:
    /// - Present dumped pages (decompressed on demand with bounded LRU cache)
    /// - Provably filtered zero pages (`dump_level == DL_EXCLUDE_ZERO`, 1st bitmap=1, 2nd bitmap=0)
    /// - Excluded non-zero pages (explicit missing-page error; never silently zero-filled)
    /// - Physical memory holes (`1st bitmap == 0`) or out-of-range PFNs (explicit hole error)
    /// - Corrupt/truncated compressed pages (explicit corrupt-page error)
    pub fn read(&self, file: &File, mut address: u64, mut out: &mut [u8]) -> Result<()> {
        address
            .checked_add(out.len() as u64)
            .context("kdump 物理地址溢出")?;
        let page_mask = self.block_size - 1;

        while !out.is_empty() {
            let pfn = address >> self.block_shift;
            let in_page = usize::try_from(address & page_mask)?;
            let step = out
                .len()
                .min(usize::try_from(self.block_size - (in_page as u64))?);

            ensure!(
                pfn >= self.start_pfn && pfn < self.end_pfn,
                "kdump 物理地址越界或不在分片范围 @ {address:#x} (PFN {pfn:#x}, 范围 {:#x}..{:#x})",
                self.start_pfn,
                self.end_pfn
            );

            let is_ram = self.bitmap_bit(&self.bitmap1, pfn);
            ensure!(
                is_ram,
                "kdump 物理内存空洞（非 RAM 页） @ {address:#x} (PFN {pfn:#x})"
            );

            let is_dumped = self.bitmap_bit(&self.bitmap2, pfn);
            if !is_dumped {
                if self.zero_excluded_only {
                    out.at_mut(..step)?.fill(0);
                } else {
                    bail!(
                        "kdump 页已被 makedumpfile 过滤排除（dump_level={:#x}，非纯零页过滤，拒绝静默补零） @ {address:#x} (PFN {pfn:#x})",
                        self.dump_level
                    );
                }
            } else {
                let page = self.decode_page(file, pfn)?;
                out.at_mut(..step)?
                    .copy_from_slice(page.at(in_page..in_page + step)?);
            }

            address += step as u64;
            out = out.at_mut(step..)?;
        }
        Ok(())
    }

    fn bitmap_bit(&self, bitmap: &[u8], pfn: u64) -> bool {
        let Ok(byte_idx) = usize::try_from(pfn >> 3) else {
            return false;
        };
        let bit = u8::try_from(pfn & 7).unwrap_or(0);
        bitmap
            .get(byte_idx)
            .is_some_and(|&byte| (byte & (1u8 << bit)) != 0)
    }

    fn pfn_rank(&self, pfn: u64) -> Result<u64> {
        let byte_idx = usize::try_from(pfn >> 3).context("kdump PFN 索引溢出")?;
        let block_idx = byte_idx / RANK_STRIDE_BYTES;
        let block_start = block_idx * RANK_STRIDE_BYTES;
        let mut rank = *self.rank_prefix.at(block_idx)?;
        for &b in self.bitmap2.at(block_start..byte_idx)? {
            rank += u64::from(b.count_ones());
        }
        let bit = u32::try_from(pfn & 7)?;
        let low_mask = (1u8 << bit) - 1;
        let cur = *self.bitmap2.at(byte_idx)?;
        rank += u64::from((cur & low_mask).count_ones());
        Ok(rank)
    }

    fn read_page_desc(&self, file: &File, pfn: u64) -> Result<PageDesc> {
        let rank = self.pfn_rank(pfn)?;
        ensure!(
            rank < self.dumped_pages,
            "kdump PFN {pfn:#x} 描述符序号越界 ({rank} >= {})",
            self.dumped_pages
        );
        let desc_off = self
            .offset_page_desc
            .checked_add(
                rank.checked_mul(PAGE_DESC_SIZE)
                    .context("kdump page_desc 偏移乘法溢出")?,
            )
            .context("kdump page_desc 偏移溢出")?;
        ensure!(
            desc_off
                .checked_add(PAGE_DESC_SIZE)
                .is_some_and(|end| end <= self.file_len),
            "kdump 页描述符截断 @ PFN {pfn:#x} (desc_off={desc_off:#x})"
        );
        let mut raw = [0u8; 24];
        file.read_exact_at(&mut raw, desc_off)
            .with_context(|| format!("读取 kdump 页描述符失败 @ PFN {pfn:#x}"))?;
        let offset = self.endian.u64(&raw, 0)?;
        let size = self.endian.u32(&raw, 8)?;
        let flags = self.endian.u32(&raw, 12)?;
        Ok(PageDesc {
            offset,
            size,
            flags,
        })
    }

    fn decode_page(&self, file: &File, pfn: u64) -> Result<Arc<Vec<u8>>> {
        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| anyhow::anyhow!("kdump 页缓存锁失败"))?;
            if let Some(hit) = cache.get(&pfn).cloned() {
                return Ok(hit);
            }
        }

        let pd = self.read_page_desc(file, pfn)?;
        let block_len = usize::try_from(self.block_size)?;
        let max_stored = block_len.saturating_mul(2).saturating_add(4096);

        ensure!(
            pd.offset != 0 && pd.size != 0,
            "kdump 页数据未写入（不完整转储或空描述符） @ PFN {pfn:#x} (offset={:#x}, size={})",
            pd.offset,
            pd.size
        );
        let stored_len = usize::try_from(pd.size)?;
        ensure!(
            stored_len <= max_stored,
            "kdump 压缩页大小异常 @ PFN {pfn:#x} (size={stored_len}, 上限 {max_stored})"
        );
        ensure!(
            pd.offset
                .checked_add(u64::from(pd.size))
                .is_some_and(|end| end <= self.file_len),
            "kdump 页数据截断 @ PFN {pfn:#x} (offset={:#x}, size={}, file_len={:#x})",
            pd.offset,
            pd.size,
            self.file_len
        );

        let unknown_flags = pd.flags & !KNOWN_PAGE_COMPRESSION_FLAGS;
        ensure!(
            unknown_flags == 0,
            "kdump 页描述符含未知压缩标志 {:#x} @ PFN {pfn:#x}",
            pd.flags
        );
        let comp_flags = pd.flags & KNOWN_PAGE_COMPRESSION_FLAGS;
        ensure!(
            comp_flags.count_ones() <= 1,
            "kdump 页描述符压缩标志冲突 {:#x} @ PFN {pfn:#x}",
            pd.flags
        );

        let mut raw = vec![0u8; stored_len];
        file.read_exact_at(&mut raw, pd.offset)
            .with_context(|| format!("读取 kdump 页数据失败 @ PFN {pfn:#x} ({:#x})", pd.offset))?;

        let decoded = match comp_flags {
            0 => {
                ensure!(
                    raw.len() == block_len,
                    "kdump 未压缩页长度不匹配 @ PFN {pfn:#x}（实际 {}，预期 {block_len}）",
                    raw.len()
                );
                raw
            }
            DUMP_DH_COMPRESSED_ZLIB => {
                decompress_zlib_exact(&raw, block_len).with_context(|| {
                    format!("kdump zlib 压缩页损坏 @ PFN {pfn:#x} ({:#x})", pd.offset)
                })?
            }
            DUMP_DH_COMPRESSED_LZO => decompress_lzo1x(&raw, block_len).with_context(|| {
                format!("kdump LZO 压缩页损坏 @ PFN {pfn:#x} ({:#x})", pd.offset)
            })?,
            DUMP_DH_COMPRESSED_SNAPPY => {
                let bytes = snappy::decompress_raw(&raw, block_len).with_context(|| {
                    format!("kdump Snappy 压缩页损坏 @ PFN {pfn:#x} ({:#x})", pd.offset)
                })?;
                ensure!(
                    bytes.len() == block_len,
                    "kdump Snappy 解压长度不匹配 @ PFN {pfn:#x}（实际 {}，预期 {block_len}）",
                    bytes.len()
                );
                bytes
            }
            DUMP_DH_COMPRESSED_ZSTD => {
                decompress_zstd_exact(&raw, block_len).with_context(|| {
                    format!("kdump Zstd 压缩页损坏 @ PFN {pfn:#x} ({:#x})", pd.offset)
                })?
            }
            other => bail!("kdump 不支持的压缩标志 {other:#x} @ PFN {pfn:#x}"),
        };

        let page = Arc::new(decoded);
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("kdump 页缓存锁失败"))?;
        cache.insert(pfn, page.clone(), block_len);
        Ok(page)
    }
}

/// Buffered sequential `page_desc_t` reader used only when `DUMP_DH_COMPRESSED_INCOMPLETE`
/// is set so unwritten or truncated page descriptors are excluded from readable `segments`.
struct IncompleteDescReader<'a> {
    file: &'a File,
    endian: Endian,
    offset_page_desc: u64,
    file_len: u64,
    max_stored: u64,
    buf_start_rank: u64,
    buf_count: u64,
    buf: Vec<u8>,
}

impl<'a> IncompleteDescReader<'a> {
    const BATCH_DESCS: usize = 4096;

    fn new(
        file: &'a File,
        endian: Endian,
        offset_page_desc: u64,
        file_len: u64,
        block_size: u64,
    ) -> Self {
        Self {
            file,
            endian,
            offset_page_desc,
            file_len,
            max_stored: block_size.saturating_mul(2).saturating_add(4096),
            buf_start_rank: 0,
            buf_count: 0,
            buf: Vec::new(),
        }
    }

    fn is_written(&mut self, rank: u64) -> Result<bool> {
        let Some(desc_off) = rank
            .checked_mul(PAGE_DESC_SIZE)
            .and_then(|d| self.offset_page_desc.checked_add(d))
        else {
            return Ok(false);
        };
        if desc_off
            .checked_add(PAGE_DESC_SIZE)
            .is_none_or(|e| e > self.file_len)
        {
            return Ok(false);
        }
        if rank < self.buf_start_rank || rank >= self.buf_start_rank + self.buf_count {
            let avail_descs = (self.file_len - desc_off) / PAGE_DESC_SIZE;
            let count = avail_descs.min(Self::BATCH_DESCS as u64);
            let bytes = usize::try_from(count * PAGE_DESC_SIZE)?;
            self.buf.resize(bytes, 0);
            self.file.read_exact_at(&mut self.buf, desc_off)?;
            self.buf_start_rank = rank;
            self.buf_count = count;
        }
        let idx = usize::try_from(rank - self.buf_start_rank)?;
        let base = idx * usize::try_from(PAGE_DESC_SIZE)?;
        let offset = self.endian.u64(&self.buf, base)?;
        let size = u64::from(self.endian.u32(&self.buf, base + 8)?);
        Ok(offset != 0
            && size != 0
            && size <= self.max_stored
            && offset.checked_add(size).is_some_and(|e| e <= self.file_len))
    }
}

fn push_segment(segments: &mut Vec<Segment>, start: u64, end: u64) -> Result<()> {
    if let Some(last) = segments.last_mut()
        && last.end == start
    {
        last.end = end;
        return Ok(());
    }
    ensure!(
        segments.len() < MAX_SEGMENTS,
        "kdump 物理内存区段数量超过上限 ({MAX_SEGMENTS})"
    );
    segments.push(Segment {
        start,
        end,
        file_offset: 0,
    });
    Ok(())
}

fn pfn_byte_mask(base_pfn: u64, start_pfn: u64, end_pfn: u64) -> u8 {
    let byte_end = base_pfn.saturating_add(8);
    if byte_end <= start_pfn || base_pfn >= end_pfn {
        return 0;
    }
    let lo = start_pfn.saturating_sub(base_pfn);
    let hi = end_pfn.min(byte_end) - base_pfn;
    let mut mask = 0u8;
    for bit in lo..hi {
        mask |= 1u8 << bit;
    }
    mask
}

fn parse_disk_dump_header(
    hdr: &[u8],
    endian: Endian,
    header_version: u32,
    machine: &str,
) -> Result<DiskDumpHeader> {
    let preferred = detect_preferred_abi(machine);
    let try_abi = |abi: SubHeaderAbi| -> Result<DiskDumpHeader> {
        let base = match abi {
            SubHeaderAbi::Arch64 => 424usize,
            SubHeaderAbi::Arch32X86 | SubHeaderAbi::Arch32Align8 => 412usize,
        };
        let status = endian.u32(hdr, base)?;
        let block_size_i = endian.i32(hdr, base + 4)?;
        let sub_hdr_size_i = endian.i32(hdr, base + 8)?;
        let bitmap_blocks = endian.u32(hdr, base + 12)?;
        let max_mapnr = endian.u32(hdr, base + 16)?;
        let nr_cpus_i = endian.i32(hdr, base + 36)?;

        let block_size = u32::try_from(block_size_i).context("kdump block_size 为负")?;
        ensure!(
            block_size.is_power_of_two() && (MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size),
            "kdump block_size 无效 ({block_size})"
        );
        let sub_hdr_size = u32::try_from(sub_hdr_size_i).context("kdump sub_hdr_size 为负")?;
        ensure!(
            (1..=MAX_SUB_HDR_BLOCKS).contains(&sub_hdr_size),
            "kdump sub_hdr_size 无效 ({sub_hdr_size})"
        );
        ensure!(
            bitmap_blocks >= 2 && bitmap_blocks.is_multiple_of(2),
            "kdump bitmap_blocks 必须为 >= 2 的偶数 ({bitmap_blocks})"
        );
        let nr_cpus = u32::try_from(nr_cpus_i).unwrap_or(0);

        Ok(DiskDumpHeader {
            endian,
            abi,
            header_version,
            status,
            block_size,
            sub_hdr_size,
            bitmap_blocks,
            max_mapnr,
            nr_cpus,
        })
    };

    match preferred {
        Some(abi) => try_abi(abi),
        None => try_abi(SubHeaderAbi::Arch64).or_else(|_| try_abi(SubHeaderAbi::Arch32X86)),
    }
}

fn detect_preferred_abi(machine: &str) -> Option<SubHeaderAbi> {
    let lower = machine.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.contains("64") || lower == "s390x" || lower == "amd64" {
        Some(SubHeaderAbi::Arch64)
    } else if matches!(lower.as_str(), "i386" | "i486" | "i586" | "i686" | "x86") {
        Some(SubHeaderAbi::Arch32X86)
    } else if lower.starts_with("arm") || lower == "ppc" || lower == "mips" || lower == "s390" {
        Some(SubHeaderAbi::Arch32Align8)
    } else {
        None
    }
}

fn normalize_architecture(machine: &str) -> Option<String> {
    let m = machine.trim();
    if m.is_empty() {
        return None;
    }
    Some(match m.to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => "x86_64".into(),
        "aarch64" | "arm64" => "aarch64".into(),
        "i386" | "i486" | "i586" | "i686" | "x86" => "x86".into(),
        "arm" | "armv7l" | "armv6l" => "arm".into(),
        _ => m.to_owned(),
    })
}

fn parse_sub_header(
    buf: &[u8],
    endian: Endian,
    abi: SubHeaderAbi,
    header_version: u32,
) -> Result<KdumpSubHeader> {
    let mut sub = KdumpSubHeader::default();
    match abi {
        SubHeaderAbi::Arch64 => {
            sub.phys_base = endian.u64(buf, 0)?;
            sub.dump_level = endian.u32(buf, 8)?;
            if header_version >= 2 {
                sub.split = endian.i32(buf, 12)? != 0;
                sub.start_pfn = endian.u64(buf, 16)?;
                sub.end_pfn = endian.u64(buf, 24)?;
            }
            if header_version >= 3 {
                sub.offset_vmcoreinfo = endian.u64(buf, 32)?;
                sub.size_vmcoreinfo = endian.u64(buf, 40)?;
            }
            if header_version >= 4 {
                sub.offset_note = endian.u64(buf, 48)?;
                sub.size_note = endian.u64(buf, 56)?;
            }
            if header_version >= 6 {
                let s64 = endian.u64(buf, 80)?;
                let e64 = endian.u64(buf, 88)?;
                if sub.split && (s64 != 0 || e64 != 0) {
                    sub.start_pfn = s64;
                    sub.end_pfn = e64;
                }
                sub.max_mapnr_64 = endian.u64(buf, 96)?;
            }
        }
        SubHeaderAbi::Arch32X86 => {
            sub.phys_base = u64::from(endian.u32(buf, 0)?);
            sub.dump_level = endian.u32(buf, 4)?;
            if header_version >= 2 {
                sub.split = endian.i32(buf, 8)? != 0;
                sub.start_pfn = u64::from(endian.u32(buf, 12)?);
                sub.end_pfn = u64::from(endian.u32(buf, 16)?);
            }
            if header_version >= 3 {
                sub.offset_vmcoreinfo = endian.u64(buf, 20)?;
                sub.size_vmcoreinfo = u64::from(endian.u32(buf, 28)?);
            }
            if header_version >= 4 {
                sub.offset_note = endian.u64(buf, 32)?;
                sub.size_note = u64::from(endian.u32(buf, 40)?);
            }
            if header_version >= 6 {
                let s64 = endian.u64(buf, 56)?;
                let e64 = endian.u64(buf, 64)?;
                if sub.split && (s64 != 0 || e64 != 0) {
                    sub.start_pfn = s64;
                    sub.end_pfn = e64;
                }
                sub.max_mapnr_64 = endian.u64(buf, 72)?;
            }
        }
        SubHeaderAbi::Arch32Align8 => {
            sub.phys_base = u64::from(endian.u32(buf, 0)?);
            sub.dump_level = endian.u32(buf, 4)?;
            if header_version >= 2 {
                sub.split = endian.i32(buf, 8)? != 0;
                sub.start_pfn = u64::from(endian.u32(buf, 12)?);
                sub.end_pfn = u64::from(endian.u32(buf, 16)?);
            }
            if header_version >= 3 {
                sub.offset_vmcoreinfo = endian.u64(buf, 24)?;
                sub.size_vmcoreinfo = u64::from(endian.u32(buf, 32)?);
            }
            if header_version >= 4 {
                sub.offset_note = endian.u64(buf, 40)?;
                sub.size_note = u64::from(endian.u32(buf, 48)?);
            }
            if header_version >= 6 {
                let s64 = endian.u64(buf, 72)?;
                let e64 = endian.u64(buf, 80)?;
                if sub.split && (s64 != 0 || e64 != 0) {
                    sub.start_pfn = s64;
                    sub.end_pfn = e64;
                }
                sub.max_mapnr_64 = endian.u64(buf, 88)?;
            }
        }
    }
    Ok(sub)
}

fn describe_compression(status: u32) -> &'static str {
    if status & DUMP_DH_COMPRESSED_ZSTD != 0 {
        "zstd"
    } else if status & DUMP_DH_COMPRESSED_SNAPPY != 0 {
        "snappy"
    } else if status & DUMP_DH_COMPRESSED_LZO != 0 {
        "lzo"
    } else if status & DUMP_DH_COMPRESSED_ZLIB != 0 {
        "zlib"
    } else {
        "none"
    }
}

fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

fn extract_kdump_elf_notes(
    bytes: &[u8],
    endian: Endian,
    vmcoreinfo: &mut Option<String>,
    notes: &mut Vec<String>,
) {
    let mut pos = 0usize;
    while pos + 12 <= bytes.len() {
        let Ok(namesz) = endian.u32(bytes, pos).and_then(|v| Ok(usize::try_from(v)?)) else {
            break;
        };
        let Ok(descsz) = endian
            .u32(bytes, pos + 4)
            .and_then(|v| Ok(usize::try_from(v)?))
        else {
            break;
        };
        let Ok(n_type) = endian.u32(bytes, pos + 8) else {
            break;
        };
        let Some(name_aligned) = align4(namesz) else {
            break;
        };
        let Some(desc_aligned) = align4(descsz) else {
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
        let name = bytes
            .get(name_start..name_start + namesz)
            .map(c_str_lossy)
            .unwrap_or_default();
        let desc = bytes.get(desc_start..desc_start + descsz).unwrap_or(&[]);
        if name == "VMCOREINFO" && vmcoreinfo.is_none() {
            let text = String::from_utf8_lossy(desc)
                .trim_end_matches('\0')
                .to_owned();
            if !text.is_empty() {
                *vmcoreinfo = Some(text);
            }
        } else if !name.is_empty() && notes.len() < 16 {
            let label = format!("ELF note: {name} (type={n_type})");
            if !notes.contains(&label) {
                notes.push(label);
            }
        }
        pos = next;
    }
}

fn decompress_zlib_exact(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut decoder = flate2::read::ZlibDecoder::new(Cursor::new(input));
    let mut out = Vec::with_capacity(expected_len);
    decoder
        .by_ref()
        .take((expected_len as u64).saturating_add(1))
        .read_to_end(&mut out)
        .context("zlib 流解压失败")?;
    ensure!(
        out.len() == expected_len,
        "zlib 解压长度不匹配（实际 {}，预期 {expected_len}）",
        out.len()
    );
    Ok(out)
}

fn decompress_zstd_exact(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut decoder =
        zstd::stream::read::Decoder::new(Cursor::new(input)).context("zstd 解压初始化失败")?;
    let mut out = Vec::with_capacity(expected_len);
    decoder
        .by_ref()
        .take((expected_len as u64).saturating_add(1))
        .read_to_end(&mut out)
        .context("zstd 流解压失败")?;
    ensure!(
        out.len() == expected_len,
        "zstd 解压长度不匹配（实际 {}，预期 {expected_len}）",
        out.len()
    );
    Ok(out)
}

/// Pure-Rust, bounded, safe LZO1X block decompressor (`lzo1x_decompress_safe`).
///
/// Enforces strict input bounds, back-reference window bounds, and exact output length.
pub fn decompress_lzo1x(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    ensure!(!input.is_empty(), "LZO1X 输入为空");
    let mut out = Vec::with_capacity(expected_len);
    let mut ip = 0usize;
    let mut state = 0usize;

    let first = *input.at(0)?;
    if first > 17 {
        ip = 1;
        let lit = usize::from(first - 17);
        lzo_copy_literals(input, &mut ip, &mut out, lit, expected_len)?;
        state = lit.min(4);
    }

    loop {
        ensure!(ip < input.len(), "LZO1X 流截断（缺少 EOF 标记）");
        let t = usize::from(*input.at(ip)?);
        ip += 1;

        if t < 16 {
            if state == 0 {
                let mut lit = t;
                if lit == 0 {
                    lit = lzo_read_extended_len(input, &mut ip, 15)?;
                }
                lit = lit.checked_add(3).context("LZO1X 字面量长度溢出")?;
                lzo_copy_literals(input, &mut ip, &mut out, lit, expected_len)?;
                state = 4;
                continue;
            }
            let next_byte = usize::from(*input.get(ip).context("LZO1X M1 偏移字节截断")?);
            ip += 1;
            let next = t & 3;
            let (dist, match_len) = if state != 4 {
                (1 + (t >> 2) + (next_byte << 2), 2usize)
            } else {
                (0x0801 + (t >> 2) + (next_byte << 2), 3usize)
            };
            lzo_copy_match(&mut out, dist, match_len, expected_len)?;
            lzo_copy_literals(input, &mut ip, &mut out, next, expected_len)?;
            state = next;
            continue;
        }

        let (dist, match_len, next) = if t >= 64 {
            let next = t & 3;
            let next_byte = usize::from(*input.get(ip).context("LZO1X M2 偏移字节截断")?);
            ip += 1;
            let dist = 1 + ((t >> 2) & 7) + (next_byte << 3);
            let match_len = (t >> 5) + 1;
            (dist, match_len, next)
        } else if t >= 32 {
            let mut len = t & 31;
            if len == 0 {
                len = lzo_read_extended_len(input, &mut ip, 31)?;
            }
            let match_len = len.checked_add(2).context("LZO1X M3 长度溢出")?;
            let word = lzo_read_le16(input, &mut ip)?;
            let dist = 1 + usize::from(word >> 2);
            let next = usize::from(word & 3);
            (dist, match_len, next)
        } else {
            let high = (t & 8) << 11;
            let mut len = t & 7;
            if len == 0 {
                len = lzo_read_extended_len(input, &mut ip, 7)?;
            }
            let match_len = len.checked_add(2).context("LZO1X M4 长度溢出")?;
            let word = lzo_read_le16(input, &mut ip)?;
            let dist_raw = high + usize::from(word >> 2);
            let next = usize::from(word & 3);
            if dist_raw == 0 {
                ensure!(
                    match_len == 3 && next == 0,
                    "LZO1X EOF 标记非法 (match_len={match_len}, next={next})"
                );
                break;
            }
            let dist = 0x4000usize
                .checked_add(dist_raw)
                .context("LZO1X M4 偏移溢出")?;
            (dist, match_len, next)
        };

        lzo_copy_match(&mut out, dist, match_len, expected_len)?;
        lzo_copy_literals(input, &mut ip, &mut out, next, expected_len)?;
        state = next;
    }

    ensure!(
        ip == input.len(),
        "LZO1X EOF 后存在多余字节（已消费 {ip} / {}）",
        input.len()
    );
    ensure!(
        out.len() == expected_len,
        "LZO1X 解压长度不匹配（实际 {}，预期 {expected_len}）",
        out.len()
    );
    Ok(out)
}

fn lzo_read_le16(input: &[u8], ip: &mut usize) -> Result<u16> {
    let end = ip.checked_add(2).context("LZO1X 偏移溢出")?;
    let bytes: [u8; 2] = *input
        .get(*ip..end)
        .context("LZO1X 16位偏移截断")?
        .first_chunk()
        .context("LZO1X 16位偏移长度无效")?;
    *ip = end;
    Ok(u16::from_le_bytes(bytes))
}

fn lzo_read_extended_len(input: &[u8], ip: &mut usize, base: usize) -> Result<usize> {
    let mut zero_count = 0usize;
    while let Some(&0) = input.get(*ip) {
        *ip += 1;
        zero_count += 1;
        ensure!(zero_count <= MAX_ZERO_RUN_BYTES, "LZO1X 扩展长度编码过长");
    }
    let last = usize::from(*input.get(*ip).context("LZO1X 扩展长度截断")?);
    *ip += 1;
    zero_count
        .checked_mul(255)
        .and_then(|v| v.checked_add(base))
        .and_then(|v| v.checked_add(last))
        .context("LZO1X 扩展长度溢出")
}

fn lzo_copy_literals(
    input: &[u8],
    ip: &mut usize,
    out: &mut Vec<u8>,
    count: usize,
    expected_len: usize,
) -> Result<()> {
    if count == 0 {
        return Ok(());
    }
    let end = ip.checked_add(count).context("LZO1X 字面量输入偏移溢出")?;
    let slice = input.get(*ip..end).context("LZO1X 字面量数据截断")?;
    ensure!(
        out.len()
            .checked_add(count)
            .is_some_and(|n| n <= expected_len),
        "LZO1X 字面量超出声明解压长度 ({expected_len})"
    );
    out.extend_from_slice(slice);
    *ip = end;
    Ok(())
}

fn lzo_copy_match(
    out: &mut Vec<u8>,
    dist: usize,
    match_len: usize,
    expected_len: usize,
) -> Result<()> {
    ensure!(
        dist > 0 && dist <= out.len(),
        "LZO1X 回溯距离 {dist} 超出当前输出 {} 字节",
        out.len()
    );
    ensure!(
        out.len()
            .checked_add(match_len)
            .is_some_and(|n| n <= expected_len),
        "LZO1X 匹配复制超出声明解压长度 ({expected_len})"
    );
    let start = out.len() - dist;
    if dist >= match_len {
        out.extend_from_within(start..start + match_len);
    } else {
        for i in 0..match_len {
            let b = *out.at(start + i)?;
            out.push(b);
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn encode_lzo1x_literals_only(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if !data.is_empty() {
        let n = data.len();
        if n <= 238 {
            out.push((n + 17) as u8);
        } else {
            // Extended literal run with state=0: t=0, zero bytes * 255, remainder, + 18 = n.
            out.push(0);
            let mut rem = n - 18;
            while rem > 255 {
                out.push(0);
                rem -= 255;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(data);
    }
    // Standard LZO1X EOF marker: 0x11, 0x00, 0x00.
    out.extend_from_slice(&[0x11, 0x00, 0x00]);
    out
}

#[cfg(test)]
mod lzo_tests {
    use super::*;

    #[test]
    fn lzo1x_decodes_literals_m1_m2_m3_m4_and_overlapping_matches() {
        // 1. Extended literal run > 238 bytes
        let payload: Vec<u8> = (0..4096).map(|i| (i * 29 % 251) as u8).collect();
        let enc = encode_lzo1x_literals_only(&payload);
        assert_eq!(decompress_lzo1x(&enc, 4096).unwrap(), payload);

        // 2. Short literal + M2 overlapping repeat + M1 (state=1) + EOF:
        // first = 17 + 4 = 21 ("abcd"), state = 4
        // M2: copy 8 bytes from dist=4, next=1 literal ('!') ->
        //   t = ((8 - 1) << 5) | (((4 - 1) & 7) << 2) | 1 = 0xe0 | 0x0c | 0x01 = 0xed, extra = 0
        //   literal '!' (state becomes 1)
        // M1 (state=1): copy 2 bytes from dist=1 ('!'), next=0 ->
        //   t = ((1 - 1) << 2) | 0 = 0x00, extra = 0
        // EOF: 0x11, 0x00, 0x00
        let stream = [
            21u8, b'a', b'b', b'c', b'd', 0xed, 0x00, b'!', 0x00, 0x00, 0x11, 0x00, 0x00,
        ];
        assert_eq!(decompress_lzo1x(&stream, 15).unwrap(), b"abcdabcdabcd!!!");

        // 3. M3 extended match (len=40, dist=2) + EOF:
        // first = 17 + 2 = 19 ("xy"), state = 2
        // M3 len=40 -> len-2 = 38 = 31 + 7 -> t=32 (0x20), ext=7; dist=2 -> word=((2-1)<<2)|0 = 4
        // EOF: 0x11, 0x00, 0x00
        let m3 = [19u8, b'x', b'y', 0x20, 7, 0x04, 0x00, 0x11, 0x00, 0x00];
        let expected: Vec<u8> = b"xy".iter().copied().cycle().take(42).collect();
        assert_eq!(decompress_lzo1x(&m3, 42).unwrap(), expected);

        // 4. M4 match (distance > 16384): 16390 literal bytes + M4 copy 5 bytes from dist=16390
        let mut m4 = Vec::new();
        // Extended literal run of 16390 bytes: 16390 - 18 = 16372 = 64 * 255 + 52
        m4.push(0);
        m4.extend(std::iter::repeat_n(0u8, 64));
        m4.push(52);
        let prefix: Vec<u8> = (0..16390).map(|i| (i % 199) as u8).collect();
        m4.extend_from_slice(&prefix);
        // M4: match_len=5 -> t = 16 | (5 - 2) = 19; dist = 16390 = 0x4000 + 6 -> word = 6 << 2 = 24
        m4.extend_from_slice(&[19, 24, 0, 0x11, 0x00, 0x00]);
        let mut expected_m4 = prefix.clone();
        expected_m4.extend_from_slice(&prefix[..5]);
        assert_eq!(decompress_lzo1x(&m4, 16395).unwrap(), expected_m4);
    }

    #[test]
    fn lzo1x_rejects_corrupt_truncated_and_oversize_streams() {
        assert!(decompress_lzo1x(&[], 4).is_err());
        // Missing EOF
        assert!(decompress_lzo1x(&[20, b'a', b'b', b'c'], 3).is_err());
        // Trailing bytes after EOF
        assert!(decompress_lzo1x(&[20, b'a', b'b', b'c', 0x11, 0x00, 0x00, 0xff], 3).is_err());
        // Invalid lookback distance (out is empty, M2 tries dist=1)
        assert!(decompress_lzo1x(&[0x40, 0x00, 0x11, 0x00, 0x00], 3).is_err());
        // Output length overflow
        assert!(
            decompress_lzo1x(&[22, b'a', b'b', b'c', b'd', b'e', 0x11, 0x00, 0x00], 4).is_err()
        );
    }
}
