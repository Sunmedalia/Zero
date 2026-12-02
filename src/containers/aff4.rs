//! Standard AFF4 / Rekall forensic container parser (`information.turtle`, `aff4:Map`,
//! `aff4:ImageStream`, bevies, sparse zero/symbolic streams).
//!
//! References:
//! - AFF4 Standard Specification v1.0 (`aff4/Standard`)
//! - Rekall / `c-aff4` / `pyaff4` ZIP64 container & Map/Bevy layouts
//!
//! Reads the ZIP/ZIP64 Central Directory and `information.turtle` RDF metadata on open,
//! then serves physical memory reads on demand via `pread` + bounded LRU chunk caching
//! without extracting the archive to disk.
use super::VmMetadata;
use super::snappy;
use crate::{
    Job,
    bytes::{Checked as _, le_u16, le_u32, le_u64},
    file_io::ReadAt as _,
    image::Segment,
    resources::Lru,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::{self, Cursor, Read, Seek, SeekFrom},
    sync::{Arc, Mutex},
};

const ZIP_LOCAL_HEADER_MAGIC: &[u8; 4] = b"PK\x03\x04";
const ZIP_EMPTY_EOCD_MAGIC: &[u8; 4] = b"PK\x05\x06";

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const AFF4_PREFIX_HTTP: &str = "http://aff4.org/Schema#";
const AFF4_PREFIX_HTTPS: &str = "https://aff4.org/Schema#";

const MAX_ZIP_ENTRIES: usize = 262_144;
const MAX_TURTLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TURTLE_TRIPLES: usize = 500_000;
const MAX_TURTLE_DEPTH: usize = 32;
const MAX_MAP_BYTES: usize = 128 * 1024 * 1024;
const MAX_IDX_BYTES: usize = 16 * 1024 * 1024;
const MAX_BEVY_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_BEVIES_PER_STREAM: usize = 65_536;
const MIN_CHUNK_SIZE: u64 = 512;
const MAX_CHUNK_SIZE: u64 = 16 * 1024 * 1024;
const MAX_CHUNKS_PER_SEGMENT: u64 = 1_048_576;
const MAX_DEFLATED_MEMBER_BYTES: usize = 64 * 1024 * 1024;
const MAX_SEGMENTS: usize = 1_048_576;
const CACHE_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const DEFLATED_CACHE_BUDGET_BYTES: usize = MAX_DEFLATED_MEMBER_BYTES;
const MAX_MAP_LOGICAL_END: u64 = 1u64 << 48; // 256 TiB max logical address end
const MAX_SPARSE_FILL_BYTES: u64 = 64 * 1024 * 1024 * 1024; // 64 GiB max cumulative sparse fill
const MAX_MAP_STREAM_BYTES: u64 = 1024 * 1024 * 1024 * 1024; // 1 TiB max cumulative stream-backed bytes
const MAX_STREAM_MAP_AMPLIFICATION: u64 = 8; // Max ratio of mapped bytes to a single backing ImageStream's size
const DEFAULT_CHUNK_SIZE: u64 = 32_768;
const DEFAULT_CHUNKS_PER_SEGMENT: u64 = 1024;
const MAP_ENTRY_SIZE: usize = 28;

/// Thread-safe, cursor-free `Read + Seek` adapter over `&File` using `ReadAt`.
struct PositionedFile<'a> {
    file: &'a File,
    pos: u64,
    len: u64,
}

impl<'a> PositionedFile<'a> {
    fn new(file: &'a File, len: u64) -> Self {
        Self { file, pos: 0, len }
    }
}

impl Read for PositionedFile<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let avail = self.len - self.pos;
        let to_read = usize::try_from(avail.min(buf.len() as u64))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let slice = buf
            .get_mut(..to_read)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read slice bounds"))?;
        self.file.read_exact_at(slice, self.pos)?;
        self.pos += to_read as u64;
        Ok(to_read)
    }
}

impl Seek for PositionedFile<'_> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = match style {
            SeekFrom::Start(offset) => offset,
            SeekFrom::End(delta) => {
                let target = i128::from(self.len) + i128::from(delta);
                u64::try_from(target)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?
            }
            SeekFrom::Current(delta) => {
                let target = i128::from(self.pos) + i128::from(delta);
                u64::try_from(target)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?
            }
        };
        self.pos = next;
        Ok(self.pos)
    }
}

#[derive(Clone, Debug)]
struct ZipMember {
    name: String,
    compression: zip::CompressionMethod,
    data_start: u64,
    compressed_size: u64,
    uncompressed_size: u64,
    crc32: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionCodec {
    Stored,
    Zlib,
    RawDeflate,
    Snappy,
    Zstd,
}

impl CompressionCodec {
    fn label(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Zlib => "zlib",
            Self::RawDeflate => "deflate",
            Self::Snappy => "snappy",
            Self::Zstd => "zstd",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ChunkSpan {
    offset: u64,
    length: u32,
}

#[derive(Clone, Debug)]
enum BevyBacking {
    DirectFile { file_offset: u64, len: u64 },
    ZipDeflated { member: ZipMember },
}

#[derive(Clone, Debug)]
struct Bevy {
    backing: BevyBacking,
    chunks: Option<Vec<ChunkSpan>>,
    chunk_count: usize,
}

enum StreamKind {
    Bevies {
        chunk_size: u64,
        chunks_per_segment: u64,
        codec: CompressionCodec,
        bevies: Vec<Bevy>,
    },
    DirectMember {
        member: ZipMember,
    },
}

struct ImageStream {
    uri: String,
    size: u64,
    kind: StreamKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunTarget {
    Stream {
        stream_idx: usize,
        target_offset: u64,
    },
    Fill(u8),
    Unreadable,
}

#[derive(Clone, Copy, Debug)]
struct MapRun {
    start: u64,
    end: u64,
    target: RunTarget,
}

/// Summary metadata exposed by a parsed AFF4 container.
#[derive(Clone, Debug)]
pub struct Info {
    pub volume_urn: Option<String>,
    pub primary_stream_urn: String,
    pub logical_size: u64,
    pub mapped_bytes: u64,
    pub sparse_fill_bytes: u64,
    pub unreadable_ranges: usize,
    pub stream_count: usize,
    pub zip_entries: usize,
    pub codecs: Vec<&'static str>,
}

type ChunkCache = Mutex<Lru<(usize, u64), Arc<Vec<u8>>>>;

/// Indexed, read-only random-access reader for AFF4 forensic containers.
pub struct Aff4 {
    file_len: u64,
    streams: Vec<ImageStream>,
    runs: Vec<MapRun>,
    segments: Vec<Segment>,
    chunk_cache: ChunkCache,
    deflated_cache: Mutex<Lru<u64, Arc<Vec<u8>>>>,
    pub info: Info,
}

fn first_local_header_looks_like_aff4(file: &File, len: u64) -> bool {
    if len < 30 {
        return false;
    }
    let mut lfh = [0u8; 30];
    if file.read_exact_at(&mut lfh, 0).is_ok()
        && lfh.starts_with(ZIP_LOCAL_HEADER_MAGIC)
        && let Some(name_len) = le_u16(&lfh, 26).map(usize::from)
        && (1..=256).contains(&name_len)
        && 30u64.checked_add(name_len as u64).is_some_and(|e| e <= len)
    {
        let mut name_buf = vec![0u8; name_len];
        if file.read_exact_at(&mut name_buf, 30).is_ok() {
            let name = String::from_utf8_lossy(&name_buf);
            let trimmed = name.trim_start_matches('/');
            return trimmed == "information.turtle"
                || trimmed == "container.description"
                || trimmed == "version.txt"
                || trimmed.starts_with("aff4%3A%2F%2F")
                || trimmed.starts_with("aff4%3a%2f%2f")
                || trimmed.starts_with("aff4://");
        }
    }
    false
}

/// Returns true for ZIP/ZIP64 archives that contain AFF4 metadata (`information.turtle`
/// or `container.description`), including truncated or oversized AFF4 archives whose
/// metadata/local header identifies AFF4 so `Aff4::parse` reports an explicit error
/// rather than silently falling back to RAW.
pub fn recognized(file: &File, magic: &[u8; 4]) -> bool {
    if magic != ZIP_LOCAL_HEADER_MAGIC && magic != ZIP_EMPTY_EOCD_MAGIC {
        return false;
    }
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return false;
    };
    if len < 22 {
        return false;
    }
    if let Ok(archive) = zip::ZipArchive::new(PositionedFile::new(file, len)) {
        if archive.index_for_name("information.turtle").is_some()
            || archive.index_for_name("/information.turtle").is_some()
            || archive.index_for_name("container.description").is_some()
            || archive.index_for_name("/container.description").is_some()
        {
            return true;
        }
        if archive.len() > MAX_ZIP_ENTRIES {
            return first_local_header_looks_like_aff4(file, len);
        }
        return false;
    }
    // Truncated ZIP fallback: inspect the first Local File Header at offset 0.
    magic == ZIP_LOCAL_HEADER_MAGIC && first_local_header_looks_like_aff4(file, len)
}

impl Aff4 {
    /// Parse an AFF4 ZIP/ZIP64 container and build its virtual-to-stream map and bevy indexes.
    pub fn parse(file: &File, job: &Job) -> Result<(Self, VmMetadata)> {
        job.check()?;
        let file_len = file.metadata()?.len();
        ensure!(file_len >= 22, "AFF4 ZIP 容器过短 ({file_len} 字节)");

        let mut archive = zip::ZipArchive::new(PositionedFile::new(file, file_len))
            .context("AFF4 ZIP/ZIP64 目录解析失败（文件可能截断或损坏）")?;
        let zip_entries = archive.len();
        ensure!(
            zip_entries > 0 && zip_entries <= MAX_ZIP_ENTRIES,
            "AFF4 ZIP 成员数量无效 ({zip_entries}，上限 {MAX_ZIP_ENTRIES})"
        );

        let mut members: HashMap<String, ZipMember> = HashMap::with_capacity(zip_entries);
        for i in 0..zip_entries {
            if i.is_multiple_of(256) {
                job.check()?;
            }
            let entry = archive
                .by_index_raw(i)
                .with_context(|| format!("读取 AFF4 ZIP 成员头 #{i} 失败"))?;
            let raw_name = entry
                .name()
                .with_context(|| format!("读取 AFF4 ZIP 成员名 #{i} 失败"))?
                .into_owned();
            let norm_name = normalize_zip_name(&raw_name);
            let data_start = entry
                .data_start()
                .with_context(|| format!("读取 AFF4 ZIP 成员 {raw_name} 数据起始偏移失败"))?;
            let compressed_size = entry.compressed_size();
            let uncompressed_size = entry.size();
            let crc32 = entry.crc32();
            let compression = entry.compression();
            if compression == zip::CompressionMethod::Stored {
                ensure!(
                    compressed_size == uncompressed_size,
                    "AFF4 ZIP Stored 成员 {raw_name} 压缩大小 ({compressed_size:#x}) 与未压缩大小 ({uncompressed_size:#x}) 不一致"
                );
            }
            ensure!(
                data_start
                    .checked_add(compressed_size)
                    .is_some_and(|end| end <= file_len),
                "AFF4 ZIP 成员 {raw_name} 数据范围越界 ({data_start:#x}+{compressed_size:#x} > {file_len:#x})"
            );
            ensure!(
                !members.contains_key(&norm_name),
                "AFF4 ZIP 存在重复成员路径: {norm_name}"
            );
            members.insert(
                norm_name.clone(),
                ZipMember {
                    name: norm_name,
                    compression,
                    data_start,
                    compressed_size,
                    uncompressed_size,
                    crc32,
                },
            );
        }

        let turtle_member = members
            .get("information.turtle")
            .context("AFF4 容器缺少 information.turtle RDF 元数据")?;
        let turtle_bytes = read_member_bytes(file, turtle_member, MAX_TURTLE_BYTES)
            .context("读取 AFF4 information.turtle 失败")?;
        let turtle_text =
            std::str::from_utf8(&turtle_bytes).context("AFF4 information.turtle 不是有效 UTF-8")?;
        let graph = parse_turtle(turtle_text, job).context("解析 AFF4 information.turtle 失败")?;

        let volume_urn = members
            .get("container.description")
            .and_then(|m| read_member_bytes(file, m, 4096).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| find_volume_urn(&graph));

        let primary = select_primary_stream(&graph, &members, volume_urn.as_deref())
            .context("AFF4 容器未找到可解析的物理内存 Map 或 ImageStream")?;

        let mut streams: Vec<ImageStream> = Vec::new();
        let mut stream_indices: HashMap<String, usize> = HashMap::new();
        let mut runs: Vec<MapRun> = Vec::new();
        let mut mapped_bytes = 0u64;
        let mut sparse_fill_bytes = 0u64;
        let mut unreadable_ranges = 0usize;

        let logical_size = match primary.kind {
            PrimaryKind::Map => {
                let (map_runs, map_size) = parse_map_stream(
                    file,
                    &graph,
                    &members,
                    volume_urn.as_deref(),
                    &primary.urn,
                    &mut streams,
                    &mut stream_indices,
                    job,
                )?;
                for run in &map_runs {
                    let len = run.end - run.start;
                    match run.target {
                        RunTarget::Stream { .. } => mapped_bytes = mapped_bytes.saturating_add(len),
                        RunTarget::Fill(_) => {
                            sparse_fill_bytes = sparse_fill_bytes.saturating_add(len);
                        }
                        RunTarget::Unreadable => unreadable_ranges += 1,
                    }
                }
                runs = map_runs;
                map_size
            }
            PrimaryKind::ImageStream => {
                let idx = load_image_stream(
                    file,
                    &graph,
                    &members,
                    volume_urn.as_deref(),
                    &primary.urn,
                    &mut streams,
                    &mut stream_indices,
                    job,
                )?;
                let size = streams.at(idx)?.size;
                ensure!(size > 0, "AFF4 ImageStream {} 长度为 0", primary.urn);
                runs.push(MapRun {
                    start: 0,
                    end: size,
                    target: RunTarget::Stream {
                        stream_idx: idx,
                        target_offset: 0,
                    },
                });
                mapped_bytes = size;
                size
            }
        };

        let mut segments: Vec<Segment> = Vec::new();
        for run in &runs {
            if matches!(run.target, RunTarget::Stream { .. } | RunTarget::Fill(_)) {
                push_segment(&mut segments, run.start, run.end)?;
            }
        }
        ensure!(
            !segments.is_empty(),
            "AFF4 容器 {} 不包含任何可读物理内存区段",
            primary.urn
        );

        let mut codecs = Vec::new();
        for stream in &streams {
            let label = match &stream.kind {
                StreamKind::Bevies { codec, .. } => codec.label(),
                StreamKind::DirectMember { member } => match member.compression {
                    zip::CompressionMethod::Stored => "stored",
                    zip::CompressionMethod::Deflated => "zip-deflate",
                    _ => "other",
                },
            };
            if !codecs.contains(&label) {
                codecs.push(label);
            }
        }

        let mut notes = vec![format!(
            "AFF4 primary={} · size={logical_size:#x} · mapped={mapped_bytes:#x} · zero/fill={sparse_fill_bytes:#x} · unreadable_ranges={unreadable_ranges}",
            primary.urn
        )];
        if let Some(vol) = &volume_urn {
            notes.push(format!("volume={vol}"));
        }
        if !codecs.is_empty() {
            notes.push(format!(
                "streams={} · codecs={} · zip_entries={zip_entries}",
                streams.len(),
                codecs.join(",")
            ));
        }
        if let Some(version_member) = members.get("version.txt")
            && let Ok(ver_bytes) = read_member_bytes(file, version_member, 4096)
        {
            let summary = String::from_utf8_lossy(&ver_bytes)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .take(4)
                .collect::<Vec<_>>()
                .join(", ");
            if !summary.is_empty() {
                notes.push(format!("version.txt: {summary}"));
            }
        }
        collect_descriptive_notes(&graph, &primary.urn, volume_urn.as_deref(), &mut notes);

        let architecture = graph
            .first_literal(&primary.urn, "architecture")
            .or_else(|| {
                volume_urn
                    .as_deref()
                    .and_then(|v| graph.first_literal(v, "architecture"))
            });

        let metadata = VmMetadata {
            container: "AFF4".into(),
            architecture,
            vcpus: Vec::new(),
            companion_path: None,
            vmcoreinfo: None,
            gnu_build_ids: Vec::new(),
            notes,
        };

        let info = Info {
            volume_urn,
            primary_stream_urn: primary.urn,
            logical_size,
            mapped_bytes,
            sparse_fill_bytes,
            unreadable_ranges,
            stream_count: streams.len(),
            zip_entries,
            codecs,
        };

        Ok((
            Self {
                file_len,
                streams,
                runs,
                segments,
                chunk_cache: Mutex::new(Lru::new(CACHE_BUDGET_BYTES)),
                deflated_cache: Mutex::new(Lru::new(DEFLATED_CACHE_BUDGET_BYTES)),
                info,
            },
            metadata,
        ))
    }

    pub fn segments(&self) -> Vec<Segment> {
        self.segments.clone()
    }

    /// If `address` lies inside a pure zero-fill run (`RunTarget::Fill(0)`),
    /// return the end physical address of that run.
    pub fn zero_run_end(&self, address: u64) -> Option<u64> {
        let idx = self
            .runs
            .partition_point(|r| r.start <= address)
            .wrapping_sub(1);
        let run = self.runs.get(idx).filter(|r| address < r.end)?;
        matches!(run.target, RunTarget::Fill(0)).then_some(run.end)
    }

    /// Return the end physical address of the single decoding unit (chunk or run)
    /// containing `address`, so fault-tolerant physical scans skip only one corrupt chunk.
    pub fn chunk_end_at(&self, address: u64) -> Option<u64> {
        let idx = self
            .runs
            .partition_point(|r| r.start <= address)
            .wrapping_sub(1);
        let run = self.runs.get(idx).filter(|r| address < r.end)?;
        match run.target {
            RunTarget::Fill(_) | RunTarget::Unreadable => Some(run.end),
            RunTarget::Stream {
                stream_idx,
                target_offset,
            } => {
                let stream = self.streams.get(stream_idx)?;
                match &stream.kind {
                    StreamKind::Bevies { chunk_size, .. } => {
                        let stream_pos = target_offset.checked_add(address - run.start)?;
                        let in_chunk = stream_pos % chunk_size;
                        let rem = chunk_size - in_chunk;
                        Some(address.saturating_add(rem).min(run.end))
                    }
                    StreamKind::DirectMember { .. } => Some(run.end),
                }
            }
        }
    }

    /// Random-access read from the AFF4 primary physical address space.
    pub fn read(&self, file: &File, mut address: u64, mut out: &mut [u8]) -> Result<()> {
        address
            .checked_add(out.len() as u64)
            .context("AFF4 物理地址溢出")?;

        while !out.is_empty() {
            let idx = self
                .runs
                .partition_point(|r| r.start <= address)
                .wrapping_sub(1);
            let run = self
                .runs
                .get(idx)
                .filter(|r| address < r.end)
                .with_context(|| format!("AFF4 物理地址空洞或越界 @ {address:#x}"))?;
            let step = out.len().min(usize::try_from(run.end - address)?);
            let dst = out.at_mut(..step)?;

            match run.target {
                RunTarget::Fill(byte) => dst.fill(byte),
                RunTarget::Unreadable => {
                    bail!("AFF4 不可读/未知数据区段 (UnknownData/UnreadableData) @ {address:#x}");
                }
                RunTarget::Stream {
                    stream_idx,
                    target_offset,
                } => {
                    let delta = address - run.start;
                    let stream_pos = target_offset
                        .checked_add(delta)
                        .context("AFF4 目标流偏移溢出")?;
                    self.read_stream(file, stream_idx, stream_pos, dst)
                        .with_context(|| format!("AFF4 读取失败 @ 物理地址 {address:#x}"))?;
                }
            }

            address += step as u64;
            out = out.at_mut(step..)?;
        }
        Ok(())
    }

    fn read_stream(
        &self,
        file: &File,
        stream_idx: usize,
        mut stream_pos: u64,
        mut dst: &mut [u8],
    ) -> Result<()> {
        let stream = self.streams.at(stream_idx)?;
        let stream_end = stream_pos
            .checked_add(dst.len() as u64)
            .context("AFF4 流读取范围溢出")?;
        ensure!(
            stream_end <= stream.size,
            "AFF4 流 {} 读取越界 ({stream_end:#x} > {:#x})",
            stream.uri,
            stream.size
        );

        match &stream.kind {
            StreamKind::DirectMember { member } => match member.compression {
                zip::CompressionMethod::Stored => {
                    let off = member
                        .data_start
                        .checked_add(stream_pos)
                        .context("AFF4 成员偏移溢出")?;
                    ensure!(
                        off.checked_add(dst.len() as u64)
                            .is_some_and(|e| e <= self.file_len),
                        "AFF4 成员数据截断 @ {off:#x}"
                    );
                    file.read_exact_at(dst, off)?;
                }
                zip::CompressionMethod::Deflated => {
                    let inflated = self.load_deflated_member(file, member)?;
                    let start = usize::try_from(stream_pos)?;
                    let end = start.checked_add(dst.len()).context("AFF4 解压切片溢出")?;
                    dst.copy_from_slice(inflated.at(start..end)?);
                }
                other => bail!("AFF4 成员使用了不支持的 ZIP 压缩方式 {other:?}"),
            },
            StreamKind::Bevies {
                chunk_size,
                chunks_per_segment,
                codec,
                bevies,
            } => {
                while !dst.is_empty() {
                    let chunk_index = stream_pos / chunk_size;
                    let in_chunk = usize::try_from(stream_pos % chunk_size)?;
                    let chunk_origin = chunk_index
                        .checked_mul(*chunk_size)
                        .context("AFF4 块起始偏移溢出")?;
                    let expected_chunk_len =
                        usize::try_from((*chunk_size).min(stream.size - chunk_origin))?;
                    let take = dst.len().min(expected_chunk_len - in_chunk);

                    let decoded = self.decode_bevy_chunk(
                        file,
                        stream_idx,
                        &stream.uri,
                        chunk_index,
                        *chunks_per_segment,
                        *chunk_size,
                        *codec,
                        bevies,
                        expected_chunk_len,
                    )?;
                    dst.at_mut(..take)?
                        .copy_from_slice(decoded.at(in_chunk..in_chunk + take)?);

                    stream_pos += take as u64;
                    dst = dst.at_mut(take..)?;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_bevy_chunk(
        &self,
        file: &File,
        stream_idx: usize,
        stream_uri: &str,
        chunk_index: u64,
        chunks_per_segment: u64,
        chunk_size: u64,
        codec: CompressionCodec,
        bevies: &[Bevy],
        expected_chunk_len: usize,
    ) -> Result<Arc<Vec<u8>>> {
        let key = (stream_idx, chunk_index);
        {
            let mut cache = self
                .chunk_cache
                .lock()
                .map_err(|_| anyhow::anyhow!("AFF4 块缓存锁失败"))?;
            if let Some(hit) = cache.get(&key).cloned() {
                return Ok(hit);
            }
        }

        let bevy_id = usize::try_from(chunk_index / chunks_per_segment)?;
        let in_bevy_idx = usize::try_from(chunk_index % chunks_per_segment)?;
        let bevy = bevies
            .get(bevy_id)
            .with_context(|| format!("AFF4 流 {stream_uri} 缺少 bevy #{bevy_id}"))?;
        ensure!(
            in_bevy_idx < bevy.chunk_count,
            "AFF4 流 {stream_uri} bevy #{bevy_id} 块索引 {in_bevy_idx} 越界 (count={})",
            bevy.chunk_count
        );

        let (chunk_off, stored_len) = match &bevy.chunks {
            Some(spans) => {
                let span = spans.at(in_bevy_idx)?;
                (span.offset, usize::try_from(span.length)?)
            }
            None => {
                let off = (in_bevy_idx as u64)
                    .checked_mul(chunk_size)
                    .context("AFF4 无索引 bevy 偏移溢出")?;
                (off, expected_chunk_len)
            }
        };

        ensure!(
            stored_len > 0,
            "AFF4 损坏块：流 {stream_uri} bevy #{bevy_id} chunk #{in_bevy_idx} 长度为 0"
        );
        let max_stored = expected_chunk_len.saturating_mul(2).saturating_add(4096);
        ensure!(
            stored_len <= max_stored,
            "AFF4 压缩块大小超限：流 {stream_uri} bevy #{bevy_id} chunk #{in_bevy_idx} (len={stored_len}, 上限 {max_stored})"
        );

        let raw = match &bevy.backing {
            BevyBacking::DirectFile { file_offset, len } => {
                ensure!(
                    chunk_off
                        .checked_add(stored_len as u64)
                        .is_some_and(|e| e <= *len),
                    "AFF4 块范围超出 bevy 边界：流 {stream_uri} bevy #{bevy_id} chunk #{in_bevy_idx}"
                );
                let abs_off = file_offset
                    .checked_add(chunk_off)
                    .context("AFF4 文件偏移溢出")?;
                ensure!(
                    abs_off
                        .checked_add(stored_len as u64)
                        .is_some_and(|e| e <= self.file_len),
                    "AFF4 bevy 块超出文件边界 @ {abs_off:#x}"
                );
                let mut buf = vec![0u8; stored_len];
                file.read_exact_at(&mut buf, abs_off)?;
                buf
            }
            BevyBacking::ZipDeflated { member } => {
                let inflated = self.load_deflated_member(file, member)?;
                let start = usize::try_from(chunk_off)?;
                let end = start
                    .checked_add(stored_len)
                    .context("AFF4 bevy 解压切片溢出")?;
                inflated
                    .get(start..end)
                    .with_context(|| {
                        format!("AFF4 块超出 ZIP-Deflate bevy 边界：流 {stream_uri} bevy #{bevy_id} chunk #{in_bevy_idx}")
                    })?
                    .to_vec()
            }
        };

        // Per AFF4 spec: if stored_len == expected_chunk_len, the chunk was incompressible
        // and stored uncompressed (raw) regardless of the stream's compressionMethod.
        let decoded = if codec == CompressionCodec::Stored || stored_len == expected_chunk_len {
            ensure!(
                raw.len() == expected_chunk_len,
                "AFF4 未压缩块长度不匹配：流 {stream_uri} chunk #{chunk_index}（实际 {}，预期 {expected_chunk_len}）",
                raw.len()
            );
            raw
        } else {
            decompress_chunk(codec, &raw, expected_chunk_len).with_context(|| {
                format!(
                    "AFF4 压缩块损坏 ({})：流 {stream_uri} bevy #{bevy_id} chunk #{in_bevy_idx}",
                    codec.label()
                )
            })?
        };

        let chunk = Arc::new(decoded);
        let mut cache = self
            .chunk_cache
            .lock()
            .map_err(|_| anyhow::anyhow!("AFF4 块缓存锁失败"))?;
        cache.insert(key, chunk.clone(), expected_chunk_len);
        Ok(chunk)
    }

    fn load_deflated_member(&self, file: &File, member: &ZipMember) -> Result<Arc<Vec<u8>>> {
        let key = member.data_start;
        {
            let mut cache = self
                .deflated_cache
                .lock()
                .map_err(|_| anyhow::anyhow!("AFF4 成员缓存锁失败"))?;
            if let Some(hit) = cache.get(&key).cloned() {
                return Ok(hit);
            }
        }
        let bytes = read_member_bytes(file, member, MAX_DEFLATED_MEMBER_BYTES)?;
        let weight = bytes.len();
        let arc = Arc::new(bytes);
        let mut cache = self
            .deflated_cache
            .lock()
            .map_err(|_| anyhow::anyhow!("AFF4 成员缓存锁失败"))?;
        cache.insert(key, arc.clone(), weight);
        Ok(arc)
    }
}

fn decompress_chunk(codec: CompressionCodec, input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    match codec {
        CompressionCodec::Stored => {
            ensure!(
                input.len() == expected_len,
                "Stored 块长度不匹配（实际 {}，预期 {expected_len}）",
                input.len()
            );
            Ok(input.to_vec())
        }
        CompressionCodec::Zlib => {
            let mut dec = flate2::read::ZlibDecoder::new(Cursor::new(input));
            let mut out = Vec::with_capacity(expected_len);
            dec.by_ref()
                .take((expected_len as u64).saturating_add(1))
                .read_to_end(&mut out)
                .context("Zlib 块解压失败")?;
            ensure!(
                out.len() == expected_len,
                "Zlib 块解压长度不匹配（实际 {}，预期 {expected_len}）",
                out.len()
            );
            Ok(out)
        }
        CompressionCodec::RawDeflate => {
            let mut dec = flate2::read::DeflateDecoder::new(Cursor::new(input));
            let mut out = Vec::with_capacity(expected_len);
            dec.by_ref()
                .take((expected_len as u64).saturating_add(1))
                .read_to_end(&mut out)
                .context("Deflate 块解压失败")?;
            ensure!(
                out.len() == expected_len,
                "Deflate 块解压长度不匹配（实际 {}，预期 {expected_len}）",
                out.len()
            );
            Ok(out)
        }
        CompressionCodec::Snappy => {
            let out = snappy::decompress_raw(input, expected_len)?;
            ensure!(
                out.len() == expected_len,
                "Snappy 块解压长度不匹配（实际 {}，预期 {expected_len}）",
                out.len()
            );
            Ok(out)
        }
        CompressionCodec::Zstd => {
            let mut dec = zstd::stream::read::Decoder::new(Cursor::new(input))
                .context("Zstd 解压初始化失败")?;
            let mut out = Vec::with_capacity(expected_len);
            dec.by_ref()
                .take((expected_len as u64).saturating_add(1))
                .read_to_end(&mut out)
                .context("Zstd 块解压失败")?;
            ensure!(
                out.len() == expected_len,
                "Zstd 块解压长度不匹配（实际 {}，预期 {expected_len}）",
                out.len()
            );
            Ok(out)
        }
    }
}

fn push_segment(segments: &mut Vec<Segment>, start: u64, end: u64) -> Result<()> {
    if start == end {
        return Ok(());
    }
    if let Some(last) = segments.last_mut()
        && last.end == start
    {
        last.end = end;
        return Ok(());
    }
    ensure!(
        segments.len() < MAX_SEGMENTS,
        "AFF4 物理内存区段数量超过上限 ({MAX_SEGMENTS})"
    );
    segments.push(Segment {
        start,
        end,
        file_offset: 0,
    });
    Ok(())
}

fn normalize_zip_name(name: &str) -> String {
    name.trim_start_matches('/').to_owned()
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut crc = u32::try_from(i).unwrap_or(0);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
            *slot = crc;
        }
        t
    });
    let mut crc = !0u32;
    for &byte in bytes {
        let [low, ..] = crc.to_le_bytes();
        let idx = usize::from(low ^ byte);
        crc = (crc >> 8) ^ table.get(idx).copied().unwrap_or(0);
    }
    !crc
}

fn read_member_bytes(file: &File, member: &ZipMember, max_bytes: usize) -> Result<Vec<u8>> {
    let expected = usize::try_from(member.uncompressed_size).with_context(|| {
        format!(
            "AFF4 ZIP 成员 {} 大小超出地址空间 ({})",
            member.name, member.uncompressed_size
        )
    })?;
    ensure!(
        expected <= max_bytes,
        "AFF4 ZIP 成员 {} 大小 {expected} 字节超过上限 {max_bytes}",
        member.name
    );
    let comp_len = usize::try_from(member.compressed_size).with_context(|| {
        format!(
            "AFF4 ZIP 成员 {} 压缩大小溢出 ({})",
            member.name, member.compressed_size
        )
    })?;
    let max_comp = max_bytes.saturating_mul(2).saturating_add(4096);
    ensure!(
        comp_len <= max_comp,
        "AFF4 ZIP 成员 {} 压缩体积 {comp_len} 字节超过上限 {max_comp}",
        member.name
    );

    let mut raw = vec![0u8; comp_len];
    file.read_exact_at(&mut raw, member.data_start)
        .with_context(|| format!("读取 AFF4 ZIP 成员 {} 失败", member.name))?;

    let bytes = match member.compression {
        zip::CompressionMethod::Stored => {
            ensure!(
                raw.len() == expected,
                "AFF4 ZIP 成员 {} Stored 长度不一致（实际 {}，预期 {expected}）",
                member.name,
                raw.len()
            );
            raw
        }
        zip::CompressionMethod::Deflated => {
            let mut dec = flate2::read::DeflateDecoder::new(Cursor::new(&raw));
            let mut out = Vec::with_capacity(expected);
            dec.by_ref()
                .take((expected as u64).saturating_add(1))
                .read_to_end(&mut out)
                .with_context(|| format!("解压 AFF4 ZIP 成员 {} 失败", member.name))?;
            ensure!(
                out.len() == expected,
                "AFF4 ZIP 成员 {} 解压长度不匹配（实际 {}，预期 {expected}）",
                member.name,
                out.len()
            );
            out
        }
        other => bail!(
            "AFF4 ZIP 成员 {} 使用了不支持的 ZIP 压缩方式 ({other:?})",
            member.name
        ),
    };

    let actual_crc = crc32_ieee(&bytes);
    ensure!(
        actual_crc == member.crc32,
        "AFF4 ZIP 成员 {} CRC32 校验失败（实际 {actual_crc:#010x}，预期 {:#010x}）",
        member.name,
        member.crc32
    );
    Ok(bytes)
}

fn percent_encode_urn(urn: &str) -> String {
    let mut out = String::with_capacity(urn.len());
    for byte in urn.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'/' => {
                out.push(char::from(byte));
            }
            other => {
                let hi = other >> 4;
                let lo = other & 0x0f;
                let hex = |n: u8| char::from(if n < 10 { b'0' + n } else { b'A' + (n - 10) });
                out.push('%');
                out.push(hex(hi));
                out.push(hex(lo));
            }
        }
    }
    out
}

fn find_zip_member<'a>(
    members: &'a HashMap<String, ZipMember>,
    volume_urn: Option<&str>,
    stream_urn: &str,
    suffix: Option<&str>,
) -> Option<&'a ZipMember> {
    let mut bases: Vec<String> = Vec::new();
    let trimmed_urn = stream_urn.trim_end_matches('/');

    if let Some(vol) = volume_urn {
        let vol_trimmed = vol.trim_end_matches('/');
        if let Some(rel) = trimmed_urn
            .strip_prefix(vol_trimmed)
            .and_then(|s| s.strip_prefix('/'))
        {
            bases.push(rel.to_owned());
            let enc_rel = percent_encode_urn(rel);
            if enc_rel != rel {
                bases.push(enc_rel);
            }
        }
    }
    if let Some(no_scheme) = trimmed_urn.strip_prefix("aff4://") {
        bases.push(no_scheme.to_owned());
        let enc_body = percent_encode_urn(no_scheme);
        bases.push(format!("aff4%3A%2F%2F{enc_body}"));
        bases.push(format!("aff4%3a%2f%2f{enc_body}"));
        if let Some((_, after_vol)) = no_scheme.split_once('/') {
            bases.push(after_vol.to_owned());
        }
    }
    bases.push(trimmed_urn.to_owned());
    let enc_full = percent_encode_urn(trimmed_urn);
    bases.push(enc_full.clone());
    // Some AFF4 implementations also percent-encode `/` as `%2F`.
    let enc_slashes = enc_full.replace('/', "%2F");
    if enc_slashes != enc_full {
        bases.push(enc_slashes);
    }

    for base in &bases {
        let key = match suffix {
            Some(sfx) => format!("{}/{}", base.trim_start_matches('/'), sfx),
            None => base.trim_start_matches('/').to_owned(),
        };
        if let Some(member) = members.get(&key) {
            return Some(member);
        }
        if let Some(sfx) = suffix {
            let enc_key = format!("{}%2F{sfx}", base.trim_start_matches('/'));
            if let Some(member) = members.get(&enc_key) {
                return Some(member);
            }
        }
    }
    None
}

// ---------- AFF4 Map & ImageStream Parsing ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrimaryKind {
    Map,
    ImageStream,
}

struct PrimaryCandidate {
    urn: String,
    kind: PrimaryKind,
    score: u32,
}

fn aff4_local(iri: &str) -> Option<&str> {
    iri.strip_prefix(AFF4_PREFIX_HTTP)
        .or_else(|| iri.strip_prefix(AFF4_PREFIX_HTTPS))
        .or_else(|| iri.strip_prefix("aff4:"))
}

fn find_volume_urn(graph: &RdfGraph) -> Option<String> {
    for (subj, preds) in &graph.triples {
        for (pred, val) in preds {
            if pred == RDF_TYPE
                && let RdfValue::Iri(ty) = val
                && matches!(
                    aff4_local(ty),
                    Some("ZipVolume" | "Volume" | "StandardVolume")
                )
            {
                return Some(subj.clone());
            }
        }
    }
    None
}

fn select_primary_stream(
    graph: &RdfGraph,
    members: &HashMap<String, ZipMember>,
    volume_urn: Option<&str>,
) -> Option<PrimaryCandidate> {
    let mut best: Option<PrimaryCandidate> = None;
    let mut referenced_by_maps: Vec<String> = Vec::new();
    let mut phys_data_streams: Vec<String> = Vec::new();

    for subj in graph.triples.keys() {
        if graph.has_type(subj, "Map")
            && find_zip_member(members, volume_urn, subj, Some("idx")).is_some()
        {
            referenced_by_maps.push(format!("{}/data", subj.trim_end_matches('/')));
        }
        let is_phys_image = graph.values(subj, "category").any(|v| match v {
            RdfValue::Iri(iri) => aff4_local(iri).is_some_and(|l| {
                l.eq_ignore_ascii_case("memory/physical")
                    || l.eq_ignore_ascii_case("PhysicalMemory")
            }),
            RdfValue::Literal { value, .. } => {
                value.eq_ignore_ascii_case("memory/physical")
                    || value.eq_ignore_ascii_case("physical")
            }
            RdfValue::Blank(_) => false,
        });
        if is_phys_image {
            for val in graph.values(subj, "dataStream") {
                if let RdfValue::Iri(target) = val {
                    phys_data_streams.push(target.clone());
                }
            }
        }
    }

    for subj in graph.triples.keys() {
        let is_map = graph.has_type(subj, "Map");
        let is_image_stream = graph.has_type(subj, "ImageStream")
            || graph.has_type(subj, "Image")
            || graph.has_type(subj, "MemoryImage")
            || graph.has_type(subj, "DiskImage");
        let is_phys_category = graph.values(subj, "category").any(|v| match v {
            RdfValue::Iri(iri) => aff4_local(iri).is_some_and(|l| {
                l.eq_ignore_ascii_case("memory/physical")
                    || l.eq_ignore_ascii_case("PhysicalMemory")
            }),
            RdfValue::Literal { value, .. } => {
                value.eq_ignore_ascii_case("memory/physical")
                    || value.eq_ignore_ascii_case("physical")
            }
            RdfValue::Blank(_) => false,
        });
        let lower_urn = subj.to_ascii_lowercase();
        let looks_like_phys =
            lower_urn.contains("physicalmemory") || lower_urn.contains("physical_memory");
        let is_phys_ds = phys_data_streams.iter().any(|s| s == subj);

        let candidate =
            if is_map && find_zip_member(members, volume_urn, subj, Some("map")).is_some() {
                let score = if is_phys_category || is_phys_ds {
                    100
                } else if looks_like_phys {
                    90
                } else if lower_urn.contains("memory") {
                    80
                } else {
                    60
                };
                Some(PrimaryCandidate {
                    urn: subj.clone(),
                    kind: PrimaryKind::Map,
                    score,
                })
            } else if is_image_stream
                && !is_map
                && (find_zip_member(members, volume_urn, subj, Some("00000000")).is_some()
                    || find_zip_member(members, volume_urn, subj, None).is_some())
            {
                let is_map_backing = referenced_by_maps.iter().any(|b| b == subj);
                let score = if (is_phys_category || is_phys_ds) && !is_map_backing {
                    75
                } else if looks_like_phys && !is_map_backing {
                    55
                } else if !is_map_backing {
                    40
                } else {
                    20
                };
                Some(PrimaryCandidate {
                    urn: subj.clone(),
                    kind: PrimaryKind::ImageStream,
                    score,
                })
            } else {
                None
            };

        if let Some(cand) = candidate
            && best.as_ref().is_none_or(|b| cand.score > b.score)
        {
            best = Some(cand);
        }
    }
    best
}

fn classify_symbolic_target(graph: &RdfGraph, uri: &str) -> Option<RunTarget> {
    let trimmed = uri.trim();
    if let Some(local) = aff4_local(trimmed) {
        match local {
            "Zero" => return Some(RunTarget::Fill(0)),
            "UnknownData" | "UnreadableData" => return Some(RunTarget::Unreadable),
            _ => {}
        }
    }
    if trimmed.eq_ignore_ascii_case("aff4://Zero") {
        return Some(RunTarget::Fill(0));
    }
    if trimmed.eq_ignore_ascii_case("aff4://UnknownData")
        || trimmed.eq_ignore_ascii_case("aff4://UnreadableData")
    {
        return Some(RunTarget::Unreadable);
    }
    if graph.has_type(trimmed, "SymbolicStream") {
        if let Some(sym) = graph.first_literal(trimmed, "symbol") {
            let byte = parse_symbolic_byte(&sym).unwrap_or(0);
            return Some(RunTarget::Fill(byte));
        }
        return Some(RunTarget::Fill(0));
    }
    None
}

fn parse_symbolic_byte(raw: &str) -> Option<u8> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16).ok()
    } else if let Ok(v) = s.parse::<u8>() {
        Some(v)
    } else if s.len() == 1 {
        s.bytes().next()
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_map_stream(
    file: &File,
    graph: &RdfGraph,
    members: &HashMap<String, ZipMember>,
    volume_urn: Option<&str>,
    map_urn: &str,
    streams: &mut Vec<ImageStream>,
    stream_indices: &mut HashMap<String, usize>,
    job: &Job,
) -> Result<(Vec<MapRun>, u64)> {
    let map_member = find_zip_member(members, volume_urn, map_urn, Some("map"))
        .with_context(|| format!("AFF4 Map {map_urn} 缺少 /map 成员"))?;
    let idx_member = find_zip_member(members, volume_urn, map_urn, Some("idx"))
        .with_context(|| format!("AFF4 Map {map_urn} 缺少 /idx 目标索引成员"))?;

    let idx_bytes = read_member_bytes(file, idx_member, MAX_IDX_BYTES)
        .with_context(|| format!("读取 AFF4 Map 索引 {} 失败", idx_member.name))?;
    let idx_text = std::str::from_utf8(&idx_bytes).context("AFF4 Map /idx 不是有效 UTF-8")?;
    let targets: Vec<String> = idx_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    ensure!(
        !targets.is_empty(),
        "AFF4 Map {map_urn} 的 /idx 目标列表为空"
    );

    let map_bytes = read_member_bytes(file, map_member, MAX_MAP_BYTES)
        .with_context(|| format!("读取 AFF4 Map 数据 {} 失败", map_member.name))?;
    ensure!(
        !map_bytes.is_empty() && map_bytes.len().is_multiple_of(MAP_ENTRY_SIZE),
        "AFF4 Map {map_urn} 二进制记录长度无效（{} 字节，须为 28 字节整数倍）",
        map_bytes.len()
    );

    // Pre-resolve every target URN in `/idx` to a symbolic target or loaded `ImageStream`.
    let mut resolved_targets: Vec<ResolvedTarget> = Vec::with_capacity(targets.len());
    for target_uri in &targets {
        job.check()?;
        if let Some(sym) = classify_symbolic_target(graph, target_uri) {
            resolved_targets.push(ResolvedTarget::Direct(sym));
        } else {
            let idx = load_image_stream(
                file,
                graph,
                members,
                volume_urn,
                target_uri,
                streams,
                stream_indices,
                job,
            )
            .with_context(|| format!("AFF4 Map {map_urn} 解析目标流 {target_uri} 失败"))?;
            resolved_targets.push(ResolvedTarget::Stream(idx));
        }
    }

    let entry_count = map_bytes.len() / MAP_ENTRY_SIZE;
    let mut runs: Vec<MapRun> = Vec::with_capacity(entry_count);
    let mut total_fill_bytes = 0u64;
    let mut total_stream_mapped_bytes = 0u64;
    let mut stream_mapped_bytes = vec![0u64; streams.len()];
    for i in 0..entry_count {
        if i.is_multiple_of(4096) {
            job.check()?;
        }
        let base = i * MAP_ENTRY_SIZE;
        let mapped_offset = le_u64(&map_bytes, base).context("AFF4 map mapped_offset 截断")?;
        let length = le_u64(&map_bytes, base + 8).context("AFF4 map length 截断")?;
        let target_offset = le_u64(&map_bytes, base + 16).context("AFF4 map target_offset 截断")?;
        let target_id =
            usize::try_from(le_u32(&map_bytes, base + 24).context("AFF4 map target_id 截断")?)?;
        if length == 0 {
            continue;
        }
        let end = mapped_offset
            .checked_add(length)
            .context("AFF4 Map 映射结束地址溢出")?;
        ensure!(
            end <= MAX_MAP_LOGICAL_END,
            "AFF4 Map {map_urn} 记录 #{i} 逻辑地址末端 ({end:#x}) 超过上限 ({MAX_MAP_LOGICAL_END:#x})"
        );
        let resolved = resolved_targets.get(target_id).with_context(|| {
            format!(
                "AFF4 Map {map_urn} 记录 #{i} 的 target_id={target_id} 超出 /idx 数量 ({})",
                resolved_targets.len()
            )
        })?;
        let target = match *resolved {
            ResolvedTarget::Direct(run_target) => {
                if matches!(run_target, RunTarget::Fill(_)) {
                    total_fill_bytes = total_fill_bytes
                        .checked_add(length)
                        .context("AFF4 Map 稀疏填充累计长度溢出")?;
                    ensure!(
                        total_fill_bytes <= MAX_SPARSE_FILL_BYTES,
                        "AFF4 Map {map_urn} 稀疏填充累计跨度 ({total_fill_bytes:#x}) 超过上限 ({MAX_SPARSE_FILL_BYTES:#x})"
                    );
                }
                run_target
            }
            ResolvedTarget::Stream(stream_idx) => {
                let stream = streams.at(stream_idx)?;
                let target_end = target_offset
                    .checked_add(length)
                    .context("AFF4 Map 目标流结束偏移溢出")?;
                ensure!(
                    target_end <= stream.size,
                    "AFF4 Map {map_urn} 记录 #{i} 目标范围 ({target_offset:#x}+{length:#x}) 超出流 {} 长度 ({:#x})",
                    stream.uri,
                    stream.size
                );
                let mapped = stream_mapped_bytes
                    .get_mut(stream_idx)
                    .context("AFF4 Map 流索引越界")?;
                let next_mapped = mapped
                    .checked_add(length)
                    .context("AFF4 Map 流映射累计长度溢出")?;
                let max_for_stream = stream.size.saturating_mul(MAX_STREAM_MAP_AMPLIFICATION);
                ensure!(
                    next_mapped <= max_for_stream,
                    "AFF4 Map {map_urn} 对流 {} 的累计映射长度 ({next_mapped:#x}) 超过放大上限 ({MAX_STREAM_MAP_AMPLIFICATION}×流大小 = {max_for_stream:#x})",
                    stream.uri
                );
                *mapped = next_mapped;
                total_stream_mapped_bytes = total_stream_mapped_bytes
                    .checked_add(length)
                    .context("AFF4 Map 总流映射长度溢出")?;
                ensure!(
                    total_stream_mapped_bytes <= MAX_MAP_STREAM_BYTES,
                    "AFF4 Map {map_urn} 累计流映射总长度 ({total_stream_mapped_bytes:#x}) 超过上限 ({MAX_MAP_STREAM_BYTES:#x})"
                );
                RunTarget::Stream {
                    stream_idx,
                    target_offset,
                }
            }
        };
        runs.push(MapRun {
            start: mapped_offset,
            end,
            target,
        });
    }

    runs.sort_by_key(|r| r.start);
    ensure!(
        runs.windows(2)
            .all(|w| matches!(w, [a, b] if a.end <= b.start)),
        "AFF4 Map {map_urn} 存在重叠的物理地址映射区段"
    );

    let max_run_end = runs.last().map_or(0, |r| r.end);
    let declared_size = graph.first_u64(map_urn, "size")?.unwrap_or(max_run_end);
    ensure!(
        declared_size <= MAX_MAP_LOGICAL_END,
        "AFF4 Map {map_urn} 声明逻辑大小 ({declared_size:#x}) 超过上限 ({MAX_MAP_LOGICAL_END:#x})"
    );
    ensure!(
        declared_size >= max_run_end,
        "AFF4 Map {map_urn} 声明大小 ({declared_size:#x}) 小于映射末端 ({max_run_end:#x})"
    );

    // If `aff4:mapGapDefaultStream` explicitly specifies `aff4:Zero` or a `SymbolicStream`,
    // synthesize explicit sparse fill runs for gaps within `0..declared_size`.
    let gap_target = graph
        .values(map_urn, "mapGapDefaultStream")
        .find_map(|v| match v {
            RdfValue::Iri(iri) => classify_symbolic_target(graph, iri),
            _ => None,
        });
    if let Some(RunTarget::Fill(fill_byte)) = gap_target {
        let mut filled = Vec::with_capacity(runs.len() * 2 + 1);
        let mut cursor = 0u64;
        for run in runs {
            if run.start > cursor {
                let gap = run.start - cursor;
                total_fill_bytes = total_fill_bytes
                    .checked_add(gap)
                    .context("AFF4 Map 稀疏间隙累计长度溢出")?;
                ensure!(
                    total_fill_bytes <= MAX_SPARSE_FILL_BYTES,
                    "AFF4 Map {map_urn} 稀疏填充累计跨度 ({total_fill_bytes:#x}) 超过上限 ({MAX_SPARSE_FILL_BYTES:#x})"
                );
                filled.push(MapRun {
                    start: cursor,
                    end: run.start,
                    target: RunTarget::Fill(fill_byte),
                });
            }
            cursor = run.end;
            filled.push(run);
        }
        if declared_size > cursor {
            let gap = declared_size - cursor;
            total_fill_bytes = total_fill_bytes
                .checked_add(gap)
                .context("AFF4 Map 稀疏尾隙累计长度溢出")?;
            ensure!(
                total_fill_bytes <= MAX_SPARSE_FILL_BYTES,
                "AFF4 Map {map_urn} 稀疏填充累计跨度 ({total_fill_bytes:#x}) 超过上限 ({MAX_SPARSE_FILL_BYTES:#x})"
            );
            filled.push(MapRun {
                start: cursor,
                end: declared_size,
                target: RunTarget::Fill(fill_byte),
            });
        }
        runs = filled;
    }

    Ok((runs, declared_size))
}

#[derive(Clone, Copy)]
enum ResolvedTarget {
    Direct(RunTarget),
    Stream(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BevyRadix {
    /// Standard AFF4 / pyaff4 / Evimetry 8-digit decimal (`00000000`..`00000010`..).
    Decimal,
    /// `c-aff4` lowercase 8-digit hex (`00000000`..`0000000a`..`00000010`..).
    HexLower,
    /// Uppercase 8-digit hex (`00000000`..`0000000A`..`00000010`..).
    HexUpper,
}

impl BevyRadix {
    fn format_id(self, bevy_id: usize) -> String {
        match self {
            Self::Decimal => format!("{bevy_id:08}"),
            Self::HexLower => format!("{bevy_id:08x}"),
            Self::HexUpper => format!("{bevy_id:08X}"),
        }
    }
}

/// Determine the bevy numbering radix ONCE for an entire `ImageStream`.
///
/// Bevy IDs 0..=9 are identical in decimal and hex (`00000000`..`00000009`).
/// At ID 10, hex streams use `0000000a` or `0000000A` whereas decimal streams use `00000010`.
fn detect_bevy_radix(
    members: &HashMap<String, ZipMember>,
    volume_urn: Option<&str>,
    stream_urn: &str,
) -> Result<BevyRadix> {
    let has_hex_lower =
        find_zip_member(members, volume_urn, stream_urn, Some("0000000a")).is_some();
    let has_hex_upper =
        find_zip_member(members, volume_urn, stream_urn, Some("0000000A")).is_some();
    ensure!(
        !(has_hex_lower && has_hex_upper),
        "AFF4 流 {stream_urn} 同时存在大小写十六进制 bevy 命名冲突 (0000000a 与 0000000A)"
    );
    if has_hex_lower {
        Ok(BevyRadix::HexLower)
    } else if has_hex_upper {
        Ok(BevyRadix::HexUpper)
    } else {
        Ok(BevyRadix::Decimal)
    }
}

#[allow(clippy::too_many_arguments)]
fn load_image_stream(
    file: &File,
    graph: &RdfGraph,
    members: &HashMap<String, ZipMember>,
    volume_urn: Option<&str>,
    stream_urn: &str,
    streams: &mut Vec<ImageStream>,
    stream_indices: &mut HashMap<String, usize>,
    job: &Job,
) -> Result<usize> {
    if let Some(&existing) = stream_indices.get(stream_urn) {
        return Ok(existing);
    }

    let first_bevy = find_zip_member(members, volume_urn, stream_urn, Some("00000000"));
    if first_bevy.is_none() {
        // Fallback: linear ZIP member directly storing the stream data.
        let direct = find_zip_member(members, volume_urn, stream_urn, None).with_context(|| {
            format!("AFF4 缺少 ImageStream {stream_urn} 的 bevy 或直接数据成员")
        })?;
        let declared = graph.first_u64(stream_urn, "size")?;
        let size = match declared {
            Some(sz) => {
                ensure!(
                    sz <= direct.uncompressed_size,
                    "AFF4 流 {stream_urn} 声明大小 ({sz:#x}) 大于 ZIP 成员大小 ({:#x})",
                    direct.uncompressed_size
                );
                sz
            }
            None => direct.uncompressed_size,
        };
        ensure!(
            size <= MAX_MAP_LOGICAL_END,
            "AFF4 流 {stream_urn} 逻辑大小 ({size:#x}) 超过上限 ({MAX_MAP_LOGICAL_END:#x})"
        );
        let idx = streams.len();
        streams.push(ImageStream {
            uri: stream_urn.to_owned(),
            size,
            kind: StreamKind::DirectMember {
                member: direct.clone(),
            },
        });
        stream_indices.insert(stream_urn.to_owned(), idx);
        return Ok(idx);
    }

    let radix = detect_bevy_radix(members, volume_urn, stream_urn)?;

    let chunk_size = graph
        .first_u64(stream_urn, "chunkSize")?
        .or(graph.first_u64(stream_urn, "chunk_size")?)
        .unwrap_or(DEFAULT_CHUNK_SIZE);
    ensure!(
        (MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size),
        "AFF4 流 {stream_urn} chunkSize 无效 ({chunk_size}，允许 {MIN_CHUNK_SIZE}..={MAX_CHUNK_SIZE})"
    );

    let mut cps_decls = Vec::new();
    for pred in [
        "chunksInSegment",
        "chunksPerSegment",
        "chunks_in_segment",
        "chunks_per_segment",
    ] {
        if let Some(v) = graph.first_u64(stream_urn, pred)? {
            cps_decls.push((pred, v));
        }
    }
    let declared_chunks_per_segment = match cps_decls.as_slice() {
        [] => None,
        [(_, v), rest @ ..] => {
            ensure!(
                rest.iter().all(|(_, other)| other == v),
                "AFF4 流 {stream_urn} 的 chunksInSegment/chunksPerSegment 声明冲突: {cps_decls:?}"
            );
            Some(*v)
        }
    };
    if let Some(cps) = declared_chunks_per_segment {
        ensure!(
            (1..=MAX_CHUNKS_PER_SEGMENT).contains(&cps),
            "AFF4 流 {stream_urn} chunksInSegment/chunksPerSegment 无效 ({cps})"
        );
    }

    let codec = parse_compression_codec(graph, stream_urn)?;
    let declared_size = graph.first_u64(stream_urn, "size")?;

    let mut bevies = Vec::new();
    let mut total_chunks_discovered = 0u64;

    if let Some(size) = declared_size {
        let chunks_per_segment = declared_chunks_per_segment.unwrap_or(DEFAULT_CHUNKS_PER_SEGMENT);
        ensure!(size > 0, "AFF4 流 {stream_urn} 声明大小为 0");
        ensure!(
            size <= MAX_MAP_LOGICAL_END,
            "AFF4 流 {stream_urn} 声明逻辑大小 ({size:#x}) 超过上限 ({MAX_MAP_LOGICAL_END:#x})"
        );
        let bevy_max_bytes = chunks_per_segment
            .checked_mul(chunk_size)
            .context("AFF4 bevy 字节跨度溢出")?;
        let total_chunks = size.div_ceil(chunk_size);
        let bevy_count = usize::try_from(total_chunks.div_ceil(chunks_per_segment))
            .context("AFF4 bevy 数量溢出")?;
        ensure!(
            bevy_count <= MAX_BEVIES_PER_STREAM,
            "AFF4 流 {stream_urn} bevy 数量超限 ({bevy_count} > {MAX_BEVIES_PER_STREAM})"
        );
        let mut bytes_covered = 0u64;
        for bevy_id in 0..bevy_count {
            job.check()?;
            let remaining_bytes = size
                .checked_sub(bytes_covered)
                .context("AFF4 流剩余字节下溢")?;
            let expected_bytes = remaining_bytes.min(bevy_max_bytes);
            let expected_chunks = usize::try_from(expected_bytes.div_ceil(chunk_size))?;
            let bevy = parse_bevy(
                file,
                members,
                volume_urn,
                stream_urn,
                radix,
                bevy_id,
                codec,
                chunk_size,
                Some(expected_chunks),
                Some(expected_bytes),
                job,
            )?;
            bytes_covered = bytes_covered
                .checked_add(expected_bytes)
                .context("AFF4 流覆盖字节溢出")?;
            bevies.push(bevy);
        }
        let idx = streams.len();
        streams.push(ImageStream {
            uri: stream_urn.to_owned(),
            size,
            kind: StreamKind::Bevies {
                chunk_size,
                chunks_per_segment,
                codec,
                bevies,
            },
        });
        stream_indices.insert(stream_urn.to_owned(), idx);
        Ok(idx)
    } else {
        // No `aff4:size` declared: discover sequential bevies starting from 0 using the
        // stream's single detected radix, then strictly validate chunk-count uniformity.
        for bevy_id in 0..MAX_BEVIES_PER_STREAM {
            job.check()?;
            if find_bevy_member(members, volume_urn, stream_urn, radix, bevy_id).is_none() {
                break;
            }
            let bevy = parse_bevy(
                file, members, volume_urn, stream_urn, radix, bevy_id, codec, chunk_size, None,
                None, job,
            )?;
            total_chunks_discovered += bevy.chunk_count as u64;
            bevies.push(bevy);
        }
        if bevies.len() == MAX_BEVIES_PER_STREAM {
            ensure!(
                find_bevy_member(
                    members,
                    volume_urn,
                    stream_urn,
                    radix,
                    MAX_BEVIES_PER_STREAM
                )
                .is_none(),
                "AFF4 流 {stream_urn} bevy 数量超过上限 ({MAX_BEVIES_PER_STREAM})"
            );
        }
        ensure!(!bevies.is_empty(), "AFF4 流 {stream_urn} 不包含任何 bevy");
        let first_count = bevies.at(0)?.chunk_count as u64;
        let chunks_per_segment = match declared_chunks_per_segment {
            Some(cps) => cps,
            None if bevies.len() >= 2 => {
                ensure!(
                    (1..=MAX_CHUNKS_PER_SEGMENT).contains(&first_count),
                    "AFF4 流 {stream_urn} bevy #0 推导的 chunksInSegment 无效 ({first_count})"
                );
                first_count
            }
            None => DEFAULT_CHUNKS_PER_SEGMENT.max(first_count),
        };
        ensure!(
            (1..=MAX_CHUNKS_PER_SEGMENT).contains(&chunks_per_segment),
            "AFF4 流 {stream_urn} chunksInSegment 无效 ({chunks_per_segment})"
        );
        let expected_full_bevy_bytes = chunks_per_segment
            .checked_mul(chunk_size)
            .context("AFF4 bevy 字节跨度溢出")?;
        let last_idx = bevies.len() - 1;
        for (i, bevy) in bevies.iter().enumerate() {
            let count = bevy.chunk_count as u64;
            if i < last_idx {
                ensure!(
                    count == chunks_per_segment,
                    "AFF4 流 {stream_urn} 非末尾 bevy #{i} 块数 ({count}) 与 chunksInSegment ({chunks_per_segment}) 不一致"
                );
                if bevy.chunks.is_none() {
                    let bevy_len = match &bevy.backing {
                        BevyBacking::DirectFile { len, .. } => *len,
                        BevyBacking::ZipDeflated { member } => member.uncompressed_size,
                    };
                    ensure!(
                        bevy_len == expected_full_bevy_bytes,
                        "AFF4 流 {stream_urn} 非末尾无索引 Stored bevy #{i} 长度 ({bevy_len:#x}) 与 chunksInSegment*chunkSize ({expected_full_bevy_bytes:#x}) 不一致"
                    );
                }
            } else {
                ensure!(
                    count >= 1 && count <= chunks_per_segment,
                    "AFF4 流 {stream_urn} 末尾 bevy #{i} 块数 ({count}) 超出有效范围 1..={chunks_per_segment}"
                );
            }
        }
        let inferred_size = if let Some(last) = bevies.last()
            && last.chunks.is_none()
        {
            let last_len = match &last.backing {
                BevyBacking::DirectFile { len, .. } => *len,
                BevyBacking::ZipDeflated { member } => member.uncompressed_size,
            };
            let prior_chunks = total_chunks_discovered
                .checked_sub(last.chunk_count as u64)
                .context("AFF4 推导块数下溢")?;
            prior_chunks
                .checked_mul(chunk_size)
                .and_then(|b| b.checked_add(last_len))
                .context("AFF4 推导流大小溢出")?
        } else {
            total_chunks_discovered
                .checked_mul(chunk_size)
                .context("AFF4 推导流大小溢出")?
        };
        ensure!(
            inferred_size > 0 && inferred_size <= MAX_MAP_LOGICAL_END,
            "AFF4 流 {stream_urn} 推导逻辑大小 ({inferred_size:#x}) 无效或超过上限 ({MAX_MAP_LOGICAL_END:#x})"
        );
        let idx = streams.len();
        streams.push(ImageStream {
            uri: stream_urn.to_owned(),
            size: inferred_size,
            kind: StreamKind::Bevies {
                chunk_size,
                chunks_per_segment,
                codec,
                bevies,
            },
        });
        stream_indices.insert(stream_urn.to_owned(), idx);
        Ok(idx)
    }
}

fn find_bevy_member<'a>(
    members: &'a HashMap<String, ZipMember>,
    volume_urn: Option<&str>,
    stream_urn: &str,
    radix: BevyRadix,
    bevy_id: usize,
) -> Option<&'a ZipMember> {
    let name = radix.format_id(bevy_id);
    find_zip_member(members, volume_urn, stream_urn, Some(&name))
}

fn find_bevy_index_member<'a>(
    members: &'a HashMap<String, ZipMember>,
    volume_urn: Option<&str>,
    stream_urn: &str,
    radix: BevyRadix,
    bevy_id: usize,
) -> Option<&'a ZipMember> {
    let id = radix.format_id(bevy_id);
    for ext in ["index", "idx"] {
        let suffix = format!("{id}.{ext}");
        if let Some(m) = find_zip_member(members, volume_urn, stream_urn, Some(&suffix)) {
            return Some(m);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn parse_bevy(
    file: &File,
    members: &HashMap<String, ZipMember>,
    volume_urn: Option<&str>,
    stream_urn: &str,
    radix: BevyRadix,
    bevy_id: usize,
    codec: CompressionCodec,
    chunk_size: u64,
    expected_chunks: Option<usize>,
    expected_bytes: Option<u64>,
    job: &Job,
) -> Result<Bevy> {
    let id_label = radix.format_id(bevy_id);
    let data_member = find_bevy_member(members, volume_urn, stream_urn, radix, bevy_id)
        .with_context(|| format!("AFF4 流 {stream_urn} 缺少 bevy #{id_label}"))?;
    let bevy_len = data_member.uncompressed_size;
    let backing = match data_member.compression {
        zip::CompressionMethod::Stored => BevyBacking::DirectFile {
            file_offset: data_member.data_start,
            len: bevy_len,
        },
        zip::CompressionMethod::Deflated => {
            ensure!(
                bevy_len <= MAX_DEFLATED_MEMBER_BYTES as u64,
                "AFF4 ZIP-Deflated bevy {} 过大 ({bevy_len} 字节，上限 {MAX_DEFLATED_MEMBER_BYTES})",
                data_member.name
            );
            BevyBacking::ZipDeflated {
                member: data_member.clone(),
            }
        }
        other => bail!(
            "AFF4 bevy {} 使用了不支持的 ZIP 压缩方式 ({other:?})",
            data_member.name
        ),
    };

    let Some(index_member) =
        find_bevy_index_member(members, volume_urn, stream_urn, radix, bevy_id)
    else {
        ensure!(
            codec == CompressionCodec::Stored,
            "AFF4 压缩流 {stream_urn} bevy #{id_label} 缺少 .index 块索引"
        );
        ensure!(
            bevy_len > 0,
            "AFF4 Stored bevy #{id_label} 数据为空 (0 字节)"
        );
        let chunk_count = match expected_chunks {
            Some(exp) => exp,
            None => usize::try_from(bevy_len.div_ceil(chunk_size))?,
        };
        ensure!(chunk_count > 0, "AFF4 Stored bevy #{id_label} 为空");
        if let Some(exp_bytes) = expected_bytes {
            let max_padded = (chunk_count as u64)
                .checked_mul(chunk_size)
                .context("AFF4 Stored bevy 预期字节数溢出")?;
            ensure!(
                bevy_len >= exp_bytes && bevy_len <= max_padded,
                "AFF4 无索引 Stored bevy #{id_label} 实际长度 ({bevy_len:#x}) 与预期字节数 ({exp_bytes:#x}..={max_padded:#x}) 不一致"
            );
        }
        return Ok(Bevy {
            backing,
            chunks: None,
            chunk_count,
        });
    };

    let idx_bytes = read_member_bytes(file, index_member, MAX_BEVY_INDEX_BYTES)
        .with_context(|| format!("读取 AFF4 bevy 索引 {} 失败", index_member.name))?;
    let spans = parse_bevy_index(&idx_bytes, bevy_len, expected_chunks, job)
        .with_context(|| format!("解析 AFF4 bevy 索引 {} 失败", index_member.name))?;
    let chunk_count = spans.len();
    Ok(Bevy {
        backing,
        chunks: Some(spans),
        chunk_count,
    })
}

fn is_strictly_contiguous_full_coverage(spans: &[ChunkSpan], bevy_len: u64) -> bool {
    if spans.is_empty() {
        return false;
    }
    let mut cursor = 0u64;
    for span in spans {
        if span.offset != cursor || span.length == 0 {
            return false;
        }
        let Some(next) = cursor.checked_add(u64::from(span.length)) else {
            return false;
        };
        cursor = next;
    }
    cursor == bevy_len
}

/// Supports the three standard AFF4 bevy `.index` encodings:
/// - AFF4 Standard v1.0a: packed `(u64 offset, u32 length)` (12 bytes/chunk)
/// - Explicit u32 pair: packed `(u32 offset, u32 length)` (8 bytes/chunk)
/// - Rekall / pyaff4 / c-aff4: packed `u32 offset` array (4 bytes/chunk, optional trailing end offset)
fn parse_bevy_index(
    bytes: &[u8],
    bevy_len: u64,
    expected_chunks: Option<usize>,
    job: &Job,
) -> Result<Vec<ChunkSpan>> {
    ensure!(!bytes.is_empty(), "AFF4 bevy 索引为空");
    ensure!(bevy_len > 0, "AFF4 bevy 数据为空");

    if let Some(n) = expected_chunks {
        ensure!(n > 0, "AFF4 bevy 预期块数为 0");
        if bytes.len() == n.saturating_mul(12) {
            return parse_bevy_index_u64_u32(bytes, n, bevy_len, job);
        }
        if bytes.len() == n.saturating_mul(8) {
            return parse_bevy_index_u32_u32(bytes, n, bevy_len, job);
        }
        if bytes.len() == n.saturating_mul(4) {
            return parse_bevy_index_u32_offsets(bytes, n, bevy_len, false, job);
        }
        if bytes.len() == n.saturating_add(1).saturating_mul(4) {
            return parse_bevy_index_u32_offsets(bytes, n, bevy_len, true, job);
        }
        bail!(
            "AFF4 bevy 索引长度 {} 字节与预期块数 {n} 不兼容（预期 4/8/12 字节/块）",
            bytes.len()
        );
    }

    // No explicit chunk count: prefer strictly contiguous full-coverage 12-byte / 8-byte
    // explicit (offset, length) tables before falling back to 4-byte u32 offset arrays.
    if bytes.len().is_multiple_of(12) {
        let count = bytes.len() / 12;
        if let Ok(spans) = parse_bevy_index_u64_u32(bytes, count, bevy_len, job)
            && is_strictly_contiguous_full_coverage(&spans, bevy_len)
        {
            return Ok(spans);
        }
    }
    if bytes.len().is_multiple_of(8) {
        let count = bytes.len() / 8;
        if let Ok(spans) = parse_bevy_index_u32_u32(bytes, count, bevy_len, job)
            && is_strictly_contiguous_full_coverage(&spans, bevy_len)
        {
            return Ok(spans);
        }
    }
    if bytes.len().is_multiple_of(4) {
        let entries = bytes.len() / 4;
        let last_off = u64::from(le_u32(bytes, bytes.len() - 4).context("bevy 末项偏移截断")?);
        if entries >= 2 && last_off == bevy_len {
            return parse_bevy_index_u32_offsets(bytes, entries - 1, bevy_len, true, job);
        }
        return parse_bevy_index_u32_offsets(bytes, entries, bevy_len, false, job);
    }
    bail!("无法识别 AFF4 bevy 索引格式（长度 {} 字节）", bytes.len())
}

fn parse_bevy_index_u64_u32(
    bytes: &[u8],
    count: usize,
    bevy_len: u64,
    job: &Job,
) -> Result<Vec<ChunkSpan>> {
    let mut spans = Vec::with_capacity(count);
    for i in 0..count {
        if i.is_multiple_of(4096) {
            job.check()?;
        }
        let base = i * 12;
        let offset = le_u64(bytes, base).context("bevy index u64 offset 截断")?;
        let length = le_u32(bytes, base + 8).context("bevy index u32 length 截断")?;
        ensure!(
            offset
                .checked_add(u64::from(length))
                .is_some_and(|e| e <= bevy_len),
            "bevy index 项 #{i} 越界 ({offset:#x}+{length:#x} > {bevy_len:#x})"
        );
        spans.push(ChunkSpan { offset, length });
    }
    Ok(spans)
}

fn parse_bevy_index_u32_u32(
    bytes: &[u8],
    count: usize,
    bevy_len: u64,
    job: &Job,
) -> Result<Vec<ChunkSpan>> {
    let mut spans = Vec::with_capacity(count);
    for i in 0..count {
        if i.is_multiple_of(4096) {
            job.check()?;
        }
        let base = i * 8;
        let offset = u64::from(le_u32(bytes, base).context("bevy index u32 offset 截断")?);
        let length = le_u32(bytes, base + 4).context("bevy index u32 length 截断")?;
        ensure!(
            offset
                .checked_add(u64::from(length))
                .is_some_and(|e| e <= bevy_len),
            "bevy index 项 #{i} 越界 ({offset:#x}+{length:#x} > {bevy_len:#x})"
        );
        spans.push(ChunkSpan { offset, length });
    }
    Ok(spans)
}

fn parse_bevy_index_u32_offsets(
    bytes: &[u8],
    count: usize,
    bevy_len: u64,
    has_sentinel: bool,
    job: &Job,
) -> Result<Vec<ChunkSpan>> {
    ensure!(count > 0, "bevy offset 块数为 0");
    let entry_count = if has_sentinel { count + 1 } else { count };
    let mut offsets = Vec::with_capacity(entry_count);
    for i in 0..entry_count {
        if i.is_multiple_of(4096) {
            job.check()?;
        }
        let off = u64::from(le_u32(bytes, i * 4).context("bevy offset 截断")?);
        if i == 0 {
            ensure!(off == 0, "bevy offset 首项必须为 0（实际 {off:#x}）");
        }
        ensure!(
            off <= bevy_len,
            "bevy offset #{i} ({off:#x}) 超过 bevy 长度 ({bevy_len:#x})"
        );
        if let Some(&prev) = offsets.last() {
            ensure!(
                off > prev,
                "bevy offset 表必须严格递增（第 #{i} 项 {off:#x} <= 前项 {prev:#x}）"
            );
        }
        offsets.push(off);
    }

    if has_sentinel {
        let sentinel = *offsets.at(count)?;
        ensure!(
            sentinel == bevy_len,
            "bevy 哨兵偏移 ({sentinel:#x}) 与 bevy 长度 ({bevy_len:#x}) 不一致"
        );
    } else {
        let last = *offsets.at(count - 1)?;
        ensure!(
            last < bevy_len,
            "bevy 末块起始偏移 ({last:#x}) 不能等于 bevy 长度 ({bevy_len:#x})"
        );
    }

    let mut spans = Vec::with_capacity(count);
    for i in 0..count {
        let start = *offsets.at(i)?;
        let end = if i + 1 < offsets.len() {
            *offsets.at(i + 1)?
        } else {
            bevy_len
        };
        let len_u64 = end.checked_sub(start).context("bevy 块长度下溢")?;
        let length = u32::try_from(len_u64).context("bevy 块长度超出 u32")?;
        ensure!(length > 0, "bevy 块 #{i} 长度为 0");
        spans.push(ChunkSpan {
            offset: start,
            length,
        });
    }
    Ok(spans)
}

fn parse_compression_codec(graph: &RdfGraph, stream_urn: &str) -> Result<CompressionCodec> {
    let raw = graph
        .values(stream_urn, "compressionMethod")
        .chain(graph.values(stream_urn, "compression"))
        .next();
    let Some(val) = raw else {
        return Ok(CompressionCodec::Stored);
    };
    let uri = match val {
        RdfValue::Iri(s) | RdfValue::Literal { value: s, .. } => s.as_str(),
        RdfValue::Blank(_) => bail!("AFF4 流 {stream_urn} compressionMethod 不能是空白节点"),
    };
    let lower = uri.trim().trim_end_matches('/').to_ascii_lowercase();
    if lower.is_empty()
        || lower.ends_with("#nullcompressor")
        || lower.ends_with("#stored")
        || lower.ends_with("#none")
        || lower == "stored"
        || lower == "none"
    {
        Ok(CompressionCodec::Stored)
    } else if lower.contains("snappy") {
        Ok(CompressionCodec::Snappy)
    } else if lower.contains("rfc1950") || lower.ends_with("#zlib") || lower == "zlib" {
        Ok(CompressionCodec::Zlib)
    } else if lower.contains("rfc1951") || lower.ends_with("#deflate") || lower == "deflate" {
        Ok(CompressionCodec::RawDeflate)
    } else if lower.contains("zstd") || lower.contains("rfc8878") {
        Ok(CompressionCodec::Zstd)
    } else {
        bail!("AFF4 流 {stream_urn} 使用了不支持的压缩算法 URI: {uri}")
    }
}

fn collect_descriptive_notes(
    graph: &RdfGraph,
    primary_urn: &str,
    volume_urn: Option<&str>,
    notes: &mut Vec<String>,
) {
    let keys = [
        ("caseName", "case"),
        ("caseDescription", "description"),
        ("examiner", "examiner"),
        ("tool", "tool"),
        ("acquisitionType", "acquisition"),
        ("category", "category"),
    ];
    for &(prop, label) in &keys {
        let val = graph
            .first_value_display(primary_urn, prop)
            .or_else(|| volume_urn.and_then(|vol| graph.first_value_display(vol, prop)));
        if let Some(v) = val
            && !v.is_empty()
            && notes.len() < 24
        {
            notes.push(format!("{label}={v}"));
        }
    }
}

// ---------- Pure-Rust RDF Turtle Parser ----------

#[derive(Clone, Debug, PartialEq, Eq)]
enum RdfValue {
    Iri(String),
    Literal {
        value: String,
        datatype: Option<String>,
    },
    Blank(String),
}

#[derive(Default, Debug)]
struct RdfGraph {
    triples: BTreeMap<String, Vec<(String, RdfValue)>>,
}

impl RdfGraph {
    fn insert(&mut self, subject: String, predicate: String, object: RdfValue) {
        self.triples
            .entry(subject)
            .or_default()
            .push((predicate, object));
    }

    fn has_type(&self, subject: &str, local_type: &str) -> bool {
        self.triples.get(subject).is_some_and(|preds| {
            preds.iter().any(|(p, v)| {
                p == RDF_TYPE
                    && matches!(v, RdfValue::Iri(ty) if aff4_local(ty) == Some(local_type))
            })
        })
    }

    fn values<'a>(
        &'a self,
        subject: &str,
        local_pred: &'a str,
    ) -> impl Iterator<Item = &'a RdfValue> {
        self.triples
            .get(subject)
            .into_iter()
            .flat_map(|preds| preds.iter())
            .filter(move |(p, _)| aff4_local(p) == Some(local_pred))
            .map(|(_, v)| v)
    }

    fn first_literal(&self, subject: &str, local_pred: &str) -> Option<String> {
        self.values(subject, local_pred).find_map(|v| match v {
            RdfValue::Literal { value, .. } => Some(value.clone()),
            _ => None,
        })
    }

    fn first_value_display(&self, subject: &str, local_pred: &str) -> Option<String> {
        self.values(subject, local_pred).find_map(|v| match v {
            RdfValue::Literal { value, .. } => Some(value.clone()),
            RdfValue::Iri(iri) => Some(aff4_local(iri).unwrap_or(iri).to_owned()),
            RdfValue::Blank(_) => None,
        })
    }

    fn first_u64(&self, subject: &str, local_pred: &str) -> Result<Option<u64>> {
        let Some(raw) = self.first_literal(subject, local_pred) else {
            return Ok(None);
        };
        let s = raw.trim();
        let parsed = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else {
            s.parse::<u64>()
        }
        .with_context(|| format!("AFF4 属性 aff4:{local_pred} 数值无效: {s:?}"))?;
        Ok(Some(parsed))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    AtPrefix,
    AtBase,
    Iri(String),
    Prefixed(String, String),
    KeywordA,
    StringLit(String),
    Number(String),
    BlankLabel(String),
    Dot,
    Semi,
    Comma,
    CaretCaret,
    LangTag(String),
    LBracket,
    RBracket,
    LParen,
    RParen,
}

fn tokenize_turtle(input: &str, job: &Job) -> Result<Vec<Token>> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut tokens = Vec::new();
    let mut steps = 0usize;

    while pos < len {
        steps += 1;
        if steps.is_multiple_of(4096) {
            job.check()?;
        }
        let b = *bytes.at(pos)?;
        if b.is_ascii_whitespace() {
            pos += 1;
            continue;
        }
        if b == b'#' {
            while pos < len && *bytes.at(pos)? != b'\n' {
                pos += 1;
            }
            continue;
        }
        match b {
            b'.' => {
                tokens.push(Token::Dot);
                pos += 1;
            }
            b';' => {
                tokens.push(Token::Semi);
                pos += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                pos += 1;
            }
            b'[' => {
                tokens.push(Token::LBracket);
                pos += 1;
            }
            b']' => {
                tokens.push(Token::RBracket);
                pos += 1;
            }
            b'(' => {
                tokens.push(Token::LParen);
                pos += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                pos += 1;
            }
            b'^' => {
                ensure!(
                    bytes.get(pos + 1) == Some(&b'^'),
                    "Turtle 语法错误：预期 ^^ @ 偏移 {pos}"
                );
                tokens.push(Token::CaretCaret);
                pos += 2;
            }
            b'<' => {
                pos += 1;
                let start = pos;
                let mut iri = String::new();
                let mut closed = false;
                while pos < len {
                    let ch = *bytes.at(pos)?;
                    if ch == b'>' {
                        pos += 1;
                        closed = true;
                        break;
                    }
                    ensure!(
                        !matches!(ch, b'\n' | b'\r'),
                        "Turtle IRI 未闭合 @ 偏移 {start}"
                    );
                    if ch == b'\\' {
                        pos += 1;
                        iri.push(parse_turtle_escape(input, &mut pos)?);
                    } else {
                        let ch_char = input
                            .get(pos..)
                            .and_then(|s| s.chars().next())
                            .context("Turtle IRI UTF-8 边界错误")?;
                        iri.push(ch_char);
                        pos += ch_char.len_utf8();
                    }
                }
                ensure!(closed, "Turtle IRI 缺少闭合 '>' @ 偏移 {start}");
                tokens.push(Token::Iri(iri));
            }
            b'"' | b'\'' => {
                let lit = parse_turtle_string(input, &mut pos, b)?;
                tokens.push(Token::StringLit(lit));
            }
            b'@' => {
                pos += 1;
                let start = pos;
                while pos < len && is_ident_char(*bytes.at(pos)?) {
                    pos += 1;
                }
                let word = input.at(start..pos)?;
                match word {
                    "prefix" => tokens.push(Token::AtPrefix),
                    "base" => tokens.push(Token::AtBase),
                    lang if !lang.is_empty() => tokens.push(Token::LangTag(lang.to_owned())),
                    _ => bail!("Turtle 无效 @ 指令 @ 偏移 {start}"),
                }
            }
            _ => {
                let start = pos;
                let mut trailing_dot_escaped = false;
                while pos < len {
                    let cur = *bytes.at(pos)?;
                    if cur == b'\\'
                        && let Some(&esc) = bytes.get(pos + 1)
                        && is_pn_local_esc(esc)
                    {
                        trailing_dot_escaped = esc == b'.';
                        pos += 2;
                        continue;
                    }
                    if !is_turtle_bare_char(cur) {
                        break;
                    }
                    trailing_dot_escaped = false;
                    pos += 1;
                }
                // Trailing unescaped '.' is a statement terminator.
                if !trailing_dot_escaped {
                    while pos > start && bytes.get(pos - 1) == Some(&b'.') {
                        if pos >= start + 2 && bytes.get(pos - 2) == Some(&b'\\') {
                            break;
                        }
                        pos -= 1;
                    }
                }
                ensure!(
                    pos > start,
                    "Turtle 遇到无法识别的字符 {:?} @ 偏移 {start}",
                    char::from(b)
                );
                let word = input.at(start..pos)?;
                if word == "a" {
                    tokens.push(Token::KeywordA);
                } else if word.eq_ignore_ascii_case("PREFIX") {
                    tokens.push(Token::AtPrefix);
                } else if word.eq_ignore_ascii_case("BASE") {
                    tokens.push(Token::AtBase);
                } else if let Some(blank) = word.strip_prefix("_:") {
                    tokens.push(Token::BlankLabel(blank.to_owned()));
                } else if let Some((pfx, local)) = word.split_once(':') {
                    tokens.push(Token::Prefixed(pfx.to_owned(), unescape_pn_local(local)));
                } else if is_turtle_number_or_bool(word) {
                    tokens.push(Token::Number(word.to_owned()));
                } else {
                    bail!("Turtle 语法错误：未识别词法单元 {word:?} @ 偏移 {start}");
                }
            }
        }
    }
    Ok(tokens)
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_pn_local_esc(b: u8) -> bool {
    matches!(
        b,
        b'_' | b'~'
            | b'.'
            | b'-'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b'/'
            | b'?'
            | b'#'
            | b'@'
            | b'%'
    )
}

fn unescape_pn_local(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(next) = chars.next()
        {
            out.push(next);
        } else {
            out.push(c);
        }
    }
    out
}

fn resolve_relative_iri(base: &str, rel: &str) -> String {
    if rel.is_empty() {
        return base.to_owned();
    }
    let base_no_frag = base.split('#').next().unwrap_or(base);
    if rel.starts_with('#') {
        return format!("{base_no_frag}{rel}");
    }
    let base_no_query = base_no_frag.split('?').next().unwrap_or(base_no_frag);
    if rel.starts_with('?') {
        return format!("{base_no_query}{rel}");
    }
    if let Some(scheme_pos) = base_no_query.find("://") {
        let after_scheme = scheme_pos + 3;
        let rest = base_no_query.get(after_scheme..).unwrap_or("");
        if rel.starts_with('/') {
            let auth_end = rest
                .find('/')
                .map_or(base_no_query.len(), |i| after_scheme + i);
            let origin = base_no_query.get(..auth_end).unwrap_or(base_no_query);
            return format!("{origin}{rel}");
        }
        if !rest.contains('/') {
            // Authority-only base like `aff4://vol-uuid` without trailing slash.
            return format!("{base_no_query}/{rel}");
        }
        if base_no_query.ends_with('/') {
            return format!("{base_no_query}{rel}");
        }
        if let Some(last_slash) = base_no_query.rfind('/') {
            let prefix = base_no_query.get(..=last_slash).unwrap_or(base_no_query);
            return format!("{prefix}{rel}");
        }
    }
    if base.ends_with(['/', '#']) {
        format!("{base}{rel}")
    } else {
        format!("{base}/{rel}")
    }
}

fn is_turtle_bare_char(b: u8) -> bool {
    !b.is_ascii_whitespace()
        && !matches!(
            b,
            b';' | b',' | b'[' | b']' | b'(' | b')' | b'<' | b'>' | b'"' | b'\'' | b'#' | b'^'
        )
}

fn is_turtle_number_or_bool(word: &str) -> bool {
    if matches!(word, "true" | "false") {
        return true;
    }
    let trimmed = word.trim_start_matches(['+', '-']);
    if trimmed.is_empty() {
        return false;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        && trimmed.bytes().any(|b| b.is_ascii_digit())
}

fn parse_turtle_string(input: &str, pos: &mut usize, quote: u8) -> Result<String> {
    let bytes = input.as_bytes();
    let triple = bytes.get(*pos..*pos + 3) == Some(&[quote, quote, quote]);
    *pos += if triple { 3 } else { 1 };
    let mut out = String::new();
    while *pos < bytes.len() {
        if triple {
            if bytes.get(*pos..*pos + 3) == Some(&[quote, quote, quote]) {
                *pos += 3;
                return Ok(out);
            }
        } else if *bytes.at(*pos)? == quote {
            *pos += 1;
            return Ok(out);
        }
        let ch = *bytes.at(*pos)?;
        if ch == b'\\' {
            *pos += 1;
            out.push(parse_turtle_escape(input, pos)?);
        } else {
            if !triple {
                ensure!(
                    !matches!(ch, b'\n' | b'\r'),
                    "Turtle 单行字符串包含未转义换行 @ 偏移 {}",
                    *pos
                );
            }
            let c = input
                .get(*pos..)
                .and_then(|s| s.chars().next())
                .context("Turtle 字符串 UTF-8 边界错误")?;
            out.push(c);
            *pos += c.len_utf8();
        }
    }
    bail!("Turtle 字符串未闭合")
}

fn parse_turtle_escape(input: &str, pos: &mut usize) -> Result<char> {
    let b = *input.as_bytes().get(*pos).context("Turtle 转义序列截断")?;
    *pos += 1;
    match b {
        b'n' => Ok('\n'),
        b'r' => Ok('\r'),
        b't' => Ok('\t'),
        b'b' => Ok('\u{0008}'),
        b'f' => Ok('\u{000c}'),
        b'"' => Ok('"'),
        b'\'' => Ok('\''),
        b'\\' => Ok('\\'),
        b'u' => {
            let end = pos.checked_add(4).context("Turtle \\u 转义偏移溢出")?;
            let hex = input.get(*pos..end).context("Turtle \\u 转义截断")?;
            *pos = end;
            let code = u32::from_str_radix(hex, 16).context("Turtle \\u 十六进制无效")?;
            char::from_u32(code).context("Turtle \\u Unicode 码点无效")
        }
        b'U' => {
            let end = pos.checked_add(8).context("Turtle \\U 转义偏移溢出")?;
            let hex = input.get(*pos..end).context("Turtle \\U 转义截断")?;
            *pos = end;
            let code = u32::from_str_radix(hex, 16).context("Turtle \\U 十六进制无效")?;
            char::from_u32(code).context("Turtle \\U Unicode 码点无效")
        }
        other => bail!("Turtle 未知转义字符 \\{}", char::from(other)),
    }
}

struct TurtleParser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    base: Option<String>,
    prefixes: HashMap<String, String>,
    graph: RdfGraph,
    triple_count: usize,
    blank_counter: u64,
    job: &'a Job,
}

impl TurtleParser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Result<Token> {
        let tok = self
            .tokens
            .get(self.pos)
            .cloned()
            .context("Turtle 意外结束")?;
        self.pos += 1;
        Ok(tok)
    }

    fn resolve_iri(&self, raw: &str) -> String {
        if raw.contains("://") || raw.starts_with("urn:") || raw.starts_with("aff4:") {
            return raw.to_owned();
        }
        match &self.base {
            Some(base) => resolve_relative_iri(base, raw),
            None => raw.to_owned(),
        }
    }

    fn resolve_prefixed(&self, pfx: &str, local: &str) -> Result<String> {
        if let Some(ns) = self.prefixes.get(pfx) {
            return Ok(format!("{ns}{local}"));
        }
        match pfx {
            "aff4" => Ok(format!("{AFF4_PREFIX_HTTP}{local}")),
            "rdf" => Ok(format!(
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#{local}"
            )),
            "xsd" => Ok(format!("http://www.w3.org/2001/XMLSchema#{local}")),
            _ => bail!("Turtle 未定义前缀: {pfx}:"),
        }
    }

    fn add_triple(&mut self, subj: String, pred: String, obj: RdfValue) -> Result<()> {
        self.triple_count += 1;
        if self.triple_count.is_multiple_of(4096) {
            self.job.check()?;
        }
        ensure!(
            self.triple_count <= MAX_TURTLE_TRIPLES,
            "AFF4 information.turtle 三元组数量超过上限 ({MAX_TURTLE_TRIPLES})"
        );
        self.graph.insert(subj, pred, obj);
        Ok(())
    }

    fn next_blank(&mut self) -> String {
        self.blank_counter += 1;
        format!("_:b{}", self.blank_counter)
    }

    fn parse_all(&mut self, job: &Job) -> Result<()> {
        while let Some(tok) = self.peek().cloned() {
            job.check()?;
            match tok {
                Token::AtPrefix => {
                    self.pos += 1;
                    let prefix = match self.next()? {
                        Token::Prefixed(p, local) if local.is_empty() => p,
                        other => bail!("Turtle @prefix 语法错误：预期前缀名，得到 {other:?}"),
                    };
                    let iri = match self.next()? {
                        Token::Iri(i) => i,
                        other => bail!("Turtle @prefix 语法错误：预期 <IRI>，得到 {other:?}"),
                    };
                    self.prefixes.insert(prefix, iri);
                    if self.peek() == Some(&Token::Dot) {
                        self.pos += 1;
                    }
                }
                Token::AtBase => {
                    self.pos += 1;
                    let iri = match self.next()? {
                        Token::Iri(i) => i,
                        other => bail!("Turtle @base 语法错误：预期 <IRI>，得到 {other:?}"),
                    };
                    self.base = Some(iri);
                    if self.peek() == Some(&Token::Dot) {
                        self.pos += 1;
                    }
                }
                _ => {
                    let started_with_blank = self.peek() == Some(&Token::LBracket);
                    let subj = self.parse_subject(0)?;
                    if !(started_with_blank && self.peek() == Some(&Token::Dot)) {
                        self.parse_predicate_object_list(&subj, 0)?;
                    }
                    ensure!(
                        self.next()? == Token::Dot,
                        "Turtle 三元组语句缺少终止符 '.'"
                    );
                }
            }
        }
        Ok(())
    }

    fn parse_subject(&mut self, depth: usize) -> Result<String> {
        ensure!(depth < MAX_TURTLE_DEPTH, "Turtle 嵌套深度超限");
        match self.next()? {
            Token::Iri(i) => Ok(self.resolve_iri(&i)),
            Token::Prefixed(p, l) => self.resolve_prefixed(&p, &l),
            Token::BlankLabel(b) => Ok(format!("_:{b}")),
            Token::LBracket => {
                let blank = self.next_blank();
                if self.peek() != Some(&Token::RBracket) {
                    self.parse_predicate_object_list(&blank, depth + 1)?;
                }
                ensure!(self.next()? == Token::RBracket, "Turtle 空白节点缺少 ']'");
                Ok(blank)
            }
            other => bail!("Turtle 无效主语 {other:?}"),
        }
    }

    fn parse_predicate(&mut self) -> Result<String> {
        match self.next()? {
            Token::KeywordA => Ok(RDF_TYPE.to_owned()),
            Token::Iri(i) => Ok(self.resolve_iri(&i)),
            Token::Prefixed(p, l) => self.resolve_prefixed(&p, &l),
            other => bail!("Turtle 无效谓语 {other:?}"),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<RdfValue> {
        ensure!(depth < MAX_TURTLE_DEPTH, "Turtle 嵌套深度超限");
        match self.next()? {
            Token::Iri(i) => Ok(RdfValue::Iri(self.resolve_iri(&i))),
            Token::Prefixed(p, l) => Ok(RdfValue::Iri(self.resolve_prefixed(&p, &l)?)),
            Token::BlankLabel(b) => Ok(RdfValue::Blank(format!("_:{b}"))),
            Token::Number(n) => Ok(RdfValue::Literal {
                value: n,
                datatype: None,
            }),
            Token::StringLit(s) => {
                let mut datatype = None;
                if self.peek() == Some(&Token::CaretCaret) {
                    self.pos += 1;
                    datatype = Some(match self.next()? {
                        Token::Iri(i) => self.resolve_iri(&i),
                        Token::Prefixed(p, l) => self.resolve_prefixed(&p, &l)?,
                        other => bail!("Turtle 数据类型语法错误: {other:?}"),
                    });
                } else if matches!(self.peek(), Some(Token::LangTag(_))) {
                    self.pos += 1;
                }
                Ok(RdfValue::Literal { value: s, datatype })
            }
            Token::LBracket => {
                let blank = self.next_blank();
                if self.peek() != Some(&Token::RBracket) {
                    self.parse_predicate_object_list(&blank, depth + 1)?;
                }
                ensure!(self.next()? == Token::RBracket, "Turtle 空白节点缺少 ']'");
                Ok(RdfValue::Blank(blank))
            }
            Token::LParen => {
                let blank = self.next_blank();
                while self.peek().is_some_and(|t| t != &Token::RParen) {
                    let _ = self.parse_object(depth + 1)?;
                }
                ensure!(self.next()? == Token::RParen, "Turtle 列表缺少 ')'");
                Ok(RdfValue::Blank(blank))
            }
            other => bail!("Turtle 无效宾语 {other:?}"),
        }
    }

    fn parse_predicate_object_list(&mut self, subject: &str, depth: usize) -> Result<()> {
        loop {
            let pred = self.parse_predicate()?;
            loop {
                let obj = self.parse_object(depth)?;
                self.add_triple(subject.to_owned(), pred.clone(), obj)?;
                if self.peek() == Some(&Token::Comma) {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.peek() == Some(&Token::Semi) {
                while self.peek() == Some(&Token::Semi) {
                    self.pos += 1;
                }
                if matches!(self.peek(), Some(Token::Dot | Token::RBracket) | None) {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(())
    }
}

fn parse_turtle(text: &str, job: &Job) -> Result<RdfGraph> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let tokens = tokenize_turtle(text, job)?;
    let mut parser = TurtleParser {
        tokens,
        pos: 0,
        base: None,
        prefixes: HashMap::new(),
        graph: RdfGraph::default(),
        triple_count: 0,
        blank_counter: 0,
        job,
    };
    parser.parse_all(job)?;
    Ok(parser.graph)
}

#[cfg(test)]
mod turtle_tests {
    use super::*;

    #[test]
    fn parses_standard_aff4_turtle_with_prefixes_datatypes_and_blanks() {
        let ttl = r#"
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix aff4: <http://aff4.org/Schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

# Comment line
<aff4://vol-1>
    a aff4:ZipVolume ;
    aff4:tool "WinPmem 4.0"@en ;
    aff4:description """Multi-line
memory capture""" .

<aff4://vol-1/PhysicalMemory>
    a aff4:Map, aff4:Image ;
    aff4:category aff4:memory/physical ;
    aff4:size "65536"^^xsd:integer ;
    aff4:stored <aff4://vol-1> ;
    .

<aff4://vol-1/PhysicalMemory/data>
    a aff4:ImageStream ;
    aff4:chunkSize 4096 ;
    aff4:chunksPerSegment 8 ;
    aff4:compressionMethod <http://code.google.com/p/snappy/> ;
    aff4:size 8192 .
"#;
        let graph = parse_turtle(ttl, &Job::default()).unwrap();
        assert_eq!(find_volume_urn(&graph).as_deref(), Some("aff4://vol-1"));
        assert!(graph.has_type("aff4://vol-1/PhysicalMemory", "Map"));
        assert_eq!(
            graph
                .first_u64("aff4://vol-1/PhysicalMemory", "size")
                .unwrap(),
            Some(65536)
        );
        assert_eq!(
            graph
                .first_u64("aff4://vol-1/PhysicalMemory/data", "chunkSize")
                .unwrap(),
            Some(4096)
        );
        assert_eq!(
            parse_compression_codec(&graph, "aff4://vol-1/PhysicalMemory/data").unwrap(),
            CompressionCodec::Snappy
        );
    }

    #[test]
    fn rejects_malformed_turtle_and_unknown_codec() {
        assert!(parse_turtle("<aff4://a> aff4:size 1", &Job::default()).is_err());
        assert!(parse_turtle("<aff4://a> unknown:pred 1 .", &Job::default()).is_err());
        let bad_codec = r#"
@prefix aff4: <http://aff4.org/Schema#> .
<aff4://s> a aff4:ImageStream ; aff4:compressionMethod <http://example.invalid/lz99> .
"#;
        let g = parse_turtle(bad_codec, &Job::default()).unwrap();
        assert!(parse_compression_codec(&g, "aff4://s").is_err());
    }

    #[test]
    fn turtle_handles_bom_base_without_slash_pn_local_esc_and_top_level_blank() {
        let ttl = "\u{feff}@prefix aff4: <http://aff4.org/Schema#> .\n\
@base <aff4://vol-nobase-slash> .\n\
[ a aff4:Annotation ; aff4:note \"standalone\" ] .\n\
<PhysicalMemory>\n\
    a aff4:Map ;\n\
    aff4:category aff4:memory\\/physical ;\n\
    aff4:size 4096 .\n\
<Other>\n\
    a aff4:Image ;\n\
    aff4:category aff4:memory\\/physical ;\n\
    aff4:dataStream <urn:uuid:opaque-map> .\n";
        let g = parse_turtle(ttl, &Job::default()).unwrap();
        assert!(g.has_type("aff4://vol-nobase-slash/PhysicalMemory", "Map"));
        assert!(
            g.values("aff4://vol-nobase-slash/PhysicalMemory", "category")
                .any(|v| v == &RdfValue::Iri("http://aff4.org/Schema#memory/physical".into()))
        );
        assert_eq!(
            resolve_relative_iri("http://example.org/a/b", "c"),
            "http://example.org/a/c"
        );
        assert_eq!(
            resolve_relative_iri("aff4://vol-1", "PhysicalMemory"),
            "aff4://vol-1/PhysicalMemory"
        );
        assert_eq!(
            resolve_relative_iri("aff4://vol-1/", "PhysicalMemory"),
            "aff4://vol-1/PhysicalMemory"
        );
    }

    #[test]
    fn bevy_index_auto_detects_12b_8b_and_sentinel_4b_and_rejects_bad_offsets() {
        let job = Job::default();
        let bevy_len = 500u64;

        // 12-byte (u64, u32) strictly contiguous (2 chunks, 24 bytes) without expected_chunks
        let mut idx12 = Vec::new();
        idx12.extend_from_slice(&0u64.to_le_bytes());
        idx12.extend_from_slice(&200u32.to_le_bytes());
        idx12.extend_from_slice(&200u64.to_le_bytes());
        idx12.extend_from_slice(&300u32.to_le_bytes());
        let s12 = parse_bevy_index(&idx12, bevy_len, None, &job).unwrap();
        assert_eq!(s12.len(), 2);
        assert_eq!((s12[0].offset, s12[0].length), (0, 200));
        assert_eq!((s12[1].offset, s12[1].length), (200, 300));

        // 8-byte (u32, u32) strictly contiguous (2 chunks, 16 bytes) without expected_chunks
        let mut idx8 = Vec::new();
        idx8.extend_from_slice(&0u32.to_le_bytes());
        idx8.extend_from_slice(&150u32.to_le_bytes());
        idx8.extend_from_slice(&150u32.to_le_bytes());
        idx8.extend_from_slice(&350u32.to_le_bytes());
        let s8 = parse_bevy_index(&idx8, bevy_len, None, &job).unwrap();
        assert_eq!(s8.len(), 2);
        assert_eq!((s8[0].offset, s8[0].length), (0, 150));
        assert_eq!((s8[1].offset, s8[1].length), (150, 350));

        // 4-byte sentinel-terminated [0, 200, 500] without expected_chunks -> 2 chunks, no 0-len!
        let mut idx4s = Vec::new();
        for v in [0u32, 200, 500] {
            idx4s.extend_from_slice(&v.to_le_bytes());
        }
        let s4s = parse_bevy_index(&idx4s, bevy_len, None, &job).unwrap();
        assert_eq!(s4s.len(), 2);
        assert_eq!((s4s[0].offset, s4s[0].length), (0, 200));
        assert_eq!((s4s[1].offset, s4s[1].length), (200, 300));

        // Reject non-zero first offset
        let mut bad_first = Vec::new();
        for v in [4u32, 200] {
            bad_first.extend_from_slice(&v.to_le_bytes());
        }
        assert!(parse_bevy_index(&bad_first, bevy_len, Some(2), &job).is_err());

        // Reject duplicate offset (zero-length chunk)
        let mut bad_dup = Vec::new();
        for v in [0u32, 200, 200] {
            bad_dup.extend_from_slice(&v.to_le_bytes());
        }
        assert!(parse_bevy_index(&bad_dup, bevy_len, Some(3), &job).is_err());

        // Deflated cache budget covers full MAX_DEFLATED_MEMBER_BYTES
        const {
            assert!(DEFLATED_CACHE_BUDGET_BYTES >= MAX_DEFLATED_MEMBER_BYTES);
        }
    }
}
