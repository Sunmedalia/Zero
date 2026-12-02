//! Bounded Linux x86_64 ORC (Oops Rewind Capability) call stack unwinder.
//!
//! Parses `.orc_unwind_ip` (sorted PC-relative `i32` offsets) and `.orc_unwind`
//! (6-byte `struct orc_entry` records) directly from kernel virtual memory using
//! exact bitfield layouts from the kernel ISF — supporting both ORC v1
//! (Linux 4.14–6.3: `type:2`, `end:1`) and ORC v2 (Linux 6.4+: `type:3`, `signal:1`).
//!
//! Reference design: Linux `arch/x86/kernel/unwind_orc.c` and Meta `drgn`.

use crate::{
    Job,
    bytes::{JsonKey as _, le_u16, le_u32},
    image::VirtualMemory,
    symbols::Isf,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::HashSet;

const ORC_IP_SIZE: u64 = 4;
const ORC_ENTRY_SIZE: u64 = 6;
const MAX_ORC_ENTRIES: usize = 4_000_000;
pub(super) const MAX_ORC_FRAMES: usize = 128;

// Stable x86_64 ORC register encodings (arch/x86/include/asm/orc_types.h).
const ORC_REG_UNDEFINED: u8 = 0;
const ORC_REG_PREV_SP: u8 = 1;
const ORC_REG_DX: u8 = 2;
const ORC_REG_DI: u8 = 3;
const ORC_REG_BP: u8 = 4;
const ORC_REG_SP: u8 = 5;
const ORC_REG_R10: u8 = 6;
const ORC_REG_R13: u8 = 7;
const ORC_REG_BP_INDIRECT: u8 = 8;
const ORC_REG_SP_INDIRECT: u8 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum OrcVersion {
    /// Linux 4.14–6.3 (`type: 2`, `end: 1`).
    V1,
    /// Linux 6.4+ (`type: 3`, `signal: 1`).
    V2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OrcBitfield {
    /// Bit offset within the trailing 16-bit flags word (`raw[4..6]`, i.e., `abs_bit - 32`).
    shift: u8,
    /// Bitfield width in bits (`1..=8`).
    width: u8,
}

impl OrcBitfield {
    fn from_isf(isf: &Isf, field_name: &str) -> Result<Option<Self>> {
        let Some(field) = isf.data.key("user_types")["orc_entry"]
            .key("fields")
            .get(field_name)
        else {
            return Ok(None);
        };
        let offset = field
            .key("offset")
            .as_u64()
            .with_context(|| format!("orc_entry.{field_name} 缺少 offset"))?;
        let ty = field.key("type");
        ensure!(
            ty.key("kind").as_str() == Some("bitfield"),
            "orc_entry.{field_name} 不是位域类型"
        );
        let bit_pos = ty
            .key("bit_position")
            .as_u64()
            .with_context(|| format!("orc_entry.{field_name} 缺少 bit_position"))?;
        let bit_len = ty
            .key("bit_length")
            .as_u64()
            .with_context(|| format!("orc_entry.{field_name} 缺少 bit_length"))?;
        let abs_bit = offset
            .checked_mul(8)
            .and_then(|b| b.checked_add(bit_pos))
            .with_context(|| format!("orc_entry.{field_name} 位偏移溢出"))?;
        ensure!(
            bit_len > 0
                && bit_len <= 8
                && abs_bit >= 32
                && abs_bit.checked_add(bit_len).is_some_and(|end| end <= 48),
            "orc_entry.{field_name} 位域超出 6 字节尾部标志区 (abs_bit={abs_bit}, len={bit_len})"
        );
        Ok(Some(Self {
            shift: u8::try_from(abs_bit - 32)?,
            width: u8::try_from(bit_len)?,
        }))
    }

    fn extract(self, flags: u16) -> u8 {
        let mask = (1u16 << self.width) - 1;
        let [lo, _] = ((flags >> self.shift) & mask).to_le_bytes();
        lo
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OrcEntryLayout {
    version: OrcVersion,
    sp_offset_off: usize,
    bp_offset_off: usize,
    sp_reg: OrcBitfield,
    bp_reg: OrcBitfield,
    ty: OrcBitfield,
    end: Option<OrcBitfield>,
    signal: Option<OrcBitfield>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum OrcKind {
    Undefined,
    EndOfStack,
    Call,
    Regs,
    RegsPartial,
    Unsupported(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OrcEntry {
    pub sp_offset: i16,
    pub bp_offset: i16,
    pub sp_reg: u8,
    pub bp_reg: u8,
    pub kind: OrcKind,
    pub signal: bool,
}

impl OrcEntryLayout {
    fn from_isf(isf: &Isf) -> Result<Self> {
        let size = isf.data.key("user_types")["orc_entry"]
            .key("size")
            .as_u64()
            .context("ISF 缺少 orc_entry 结构大小")?;
        ensure!(size == ORC_ENTRY_SIZE, "orc_entry 结构大小异常: {size}");
        let sp_offset = isf.layout("orc_entry", "sp_offset")?;
        let bp_offset = isf.layout("orc_entry", "bp_offset")?;
        ensure!(
            sp_offset.size == 2
                && bp_offset.size == 2
                && sp_offset.offset <= 2
                && bp_offset.offset <= 2,
            "orc_entry sp_offset/bp_offset 布局异常"
        );
        let sp_reg = OrcBitfield::from_isf(isf, "sp_reg")?.context("orc_entry 缺少 sp_reg 位域")?;
        let bp_reg = OrcBitfield::from_isf(isf, "bp_reg")?.context("orc_entry 缺少 bp_reg 位域")?;
        let ty = OrcBitfield::from_isf(isf, "type")?.context("orc_entry 缺少 type 位域")?;
        let end = OrcBitfield::from_isf(isf, "end")?;
        let signal = OrcBitfield::from_isf(isf, "signal")?;
        // Exact Linux kernel ORC ABI evolution:
        // - Linux 4.14–5.14: type:2, end:1 (V1)
        // - Linux 5.15–6.3:  type:2, signal:1, end:1 (still V1!)
        // - Linux 6.4+:      type:3, signal:1, no end (V2)
        let version = match (end.is_some(), signal.is_some(), ty.width) {
            (true, _, 2) => OrcVersion::V1,
            (false, true, 3) => OrcVersion::V2,
            _ => anyhow::bail!(
                "不支持的 orc_entry 位域布局（type={}位, end={}, signal={}）",
                ty.width,
                end.is_some(),
                signal.is_some()
            ),
        };
        Ok(Self {
            version,
            sp_offset_off: usize::try_from(sp_offset.offset)?,
            bp_offset_off: usize::try_from(bp_offset.offset)?,
            sp_reg,
            bp_reg,
            ty,
            end,
            signal,
        })
    }

    fn decode(&self, raw: &[u8; 6]) -> Result<OrcEntry> {
        let sp_offset = le_u16(raw, self.sp_offset_off)
            .map(u16::cast_signed)
            .context("orc_entry sp_offset 截断")?;
        let bp_offset = le_u16(raw, self.bp_offset_off)
            .map(u16::cast_signed)
            .context("orc_entry bp_offset 截断")?;
        let flags = le_u16(raw, 4).context("orc_entry 标志字截断")?;
        let sp_reg = self.sp_reg.extract(flags);
        let bp_reg = self.bp_reg.extract(flags);
        let raw_type = self.ty.extract(flags);
        let end_flag = self.end.is_some_and(|bf| bf.extract(flags) != 0);
        let signal_flag = self.signal.map(|bf| bf.extract(flags) != 0);

        let (kind, signal) = match self.version {
            OrcVersion::V1 => {
                if sp_reg == ORC_REG_UNDEFINED {
                    if end_flag {
                        (OrcKind::EndOfStack, false)
                    } else {
                        (OrcKind::Undefined, false)
                    }
                } else {
                    let kind = match raw_type {
                        0 => OrcKind::Call,
                        1 => OrcKind::Regs,
                        2 => OrcKind::RegsPartial,
                        other => OrcKind::Unsupported(other),
                    };
                    let sig =
                        signal_flag.unwrap_or(matches!(kind, OrcKind::Regs | OrcKind::RegsPartial));
                    (kind, sig)
                }
            }
            OrcVersion::V2 => {
                let kind = match raw_type {
                    0 => OrcKind::Undefined,
                    1 => OrcKind::EndOfStack,
                    2 => OrcKind::Call,
                    3 => OrcKind::Regs,
                    4 => OrcKind::RegsPartial,
                    other => OrcKind::Unsupported(other),
                };
                let sig = signal_flag.unwrap_or(false);
                (kind, sig)
            }
        };

        Ok(OrcEntry {
            sp_offset,
            bp_offset,
            sp_reg,
            bp_reg,
            kind,
            signal,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct InactiveFrameLayout {
    size: u64,
    bp: u64,
    ret_addr: u64,
    r13: Option<u64>,
}

impl InactiveFrameLayout {
    fn from_isf(isf: &Isf) -> Result<Self> {
        let size = isf.data.key("user_types")["inactive_task_frame"]
            .key("size")
            .as_u64()
            .context("ISF 缺少 inactive_task_frame 结构")?;
        ensure!(
            (16..=256).contains(&size) && size.is_multiple_of(8),
            "inactive_task_frame 大小无效: {size}"
        );
        let bp = isf.offset("inactive_task_frame", "bp")?;
        let ret_addr = isf.offset("inactive_task_frame", "ret_addr")?;
        ensure!(
            isf.size("inactive_task_frame", "bp")? == 8
                && isf.size("inactive_task_frame", "ret_addr")? == 8,
            "inactive_task_frame 字段宽度非 8 字节"
        );
        let r13 = isf
            .offset("inactive_task_frame", "r13")
            .ok()
            .filter(|_| isf.size("inactive_task_frame", "r13").ok() == Some(8));
        Ok(Self {
            size,
            bp,
            ret_addr,
            r13,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct PtRegsLayout {
    ip: u64,
    cs: u64,
    sp: u64,
    bp: u64,
    r10: Option<u64>,
    r13: Option<u64>,
    di: Option<u64>,
    dx: Option<u64>,
}

impl PtRegsLayout {
    fn from_isf(isf: &Isf) -> Option<Self> {
        let u64_off = |field: &str| {
            isf.size("pt_regs", field)
                .ok()
                .filter(|w| *w == 8)
                .and_then(|_| isf.offset("pt_regs", field).ok())
        };
        Some(Self {
            ip: u64_off("ip")?,
            cs: u64_off("cs")?,
            sp: u64_off("sp")?,
            bp: u64_off("bp")?,
            r10: u64_off("r10"),
            r13: u64_off("r13"),
            di: u64_off("di"),
            dx: u64_off("dx"),
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SavedRegs {
    r10: Option<u64>,
    r13: Option<u64>,
    di: Option<u64>,
    dx: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(super) struct OrcFrame {
    pub position: usize,
    pub stack_address: u64,
    pub ip: u64,
    pub signal: bool,
    pub orc_kind: OrcKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum StopReason {
    EndOfStack,
    UserMode,
    NoOrcEntry,
    OrcUndefined,
    ZeroIp,
    NonCanonicalIp,
    StackReadError,
    TableReadError,
    MissingRegister,
    MissingPtRegsLayout,
    UnsupportedOrcType,
    UnsupportedRegister,
    StackProgressViolation,
    FrameLimitReached,
}

#[derive(Clone, Debug)]
pub(super) struct UnwindOutcome {
    pub frames: Vec<OrcFrame>,
    pub stop_reason: StopReason,
    pub clean: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub(super) struct OrcTable {
    ip_start: u64,
    unwind_start: u64,
    pub count: usize,
    pub version: OrcVersion,
    layout: OrcEntryLayout,
    inactive: InactiveFrameLayout,
    pt_regs: Option<PtRegsLayout>,
    core_text_ranges: Vec<(u64, u64)>,
    la57: bool,
}

pub(super) enum OrcAvailability {
    Available(Box<OrcTable>),
    Unavailable(String),
}

fn is_canonical_kernel(addr: u64, la57: bool) -> bool {
    if addr == 0 {
        return false;
    }
    if la57 {
        addr >> 56 == 0xff
    } else {
        addr >> 47 == 0x1ffff
    }
}

fn read_u64_budget(
    cursor: &mut crate::image::PageCursor<'_, '_>,
    addr: u64,
    read_budget: &mut u64,
    read_bytes: &mut u64,
) -> Result<u64> {
    ensure!(*read_budget >= 8, "栈读取达到 64 MiB 上限");
    *read_budget -= 8;
    let mut buf = [0u8; 8];
    cursor.read(addr, &mut buf)?;
    *read_bytes += 8;
    Ok(u64::from_le_bytes(buf))
}

fn read_bytes_budget(
    cursor: &mut crate::image::PageCursor<'_, '_>,
    addr: u64,
    out: &mut [u8],
    read_budget: &mut u64,
    read_bytes: &mut u64,
) -> Result<()> {
    let len = out.len() as u64;
    ensure!(*read_budget >= len, "栈读取达到 64 MiB 上限");
    *read_budget -= len;
    cursor.read(addr, out)?;
    *read_bytes += len;
    Ok(())
}

impl OrcTable {
    /// Discover and validate kernel ORC tables from the ISF and kernel virtual memory.
    ///
    /// Never guesses offsets: requires exact symbols (`__start_orc_unwind`, `__stop_orc_unwind`,
    /// `__start_orc_unwind_ip`, `__stop_orc_unwind_ip`) and exact ISF layouts (`orc_entry`,
    /// `inactive_task_frame`).
    pub(super) fn load(
        vm: &VirtualMemory<'_>,
        isf: &Isf,
        arm64: bool,
        job: &Job,
    ) -> Result<OrcAvailability> {
        job.check()?;
        if arm64 {
            return Ok(OrcAvailability::Unavailable(
                "ARM64 架构不使用 x86_64 ORC 表；回退为栈字扫描".into(),
            ));
        }
        let (Ok(ip_start), Ok(ip_stop), Ok(unwind_start), Ok(unwind_stop)) = (
            isf.address("__start_orc_unwind_ip"),
            isf.address("__stop_orc_unwind_ip"),
            isf.address("__start_orc_unwind"),
            isf.address("__stop_orc_unwind"),
        ) else {
            return Ok(OrcAvailability::Unavailable(
                "内核符号缺少 __start_orc_unwind / __start_orc_unwind_ip；回退为栈字扫描".into(),
            ));
        };
        let Some(ip_bytes) = ip_stop.checked_sub(ip_start) else {
            return Ok(OrcAvailability::Unavailable(
                "ORC IP 表起止地址倒置；回退为栈字扫描".into(),
            ));
        };
        let Some(unwind_bytes) = unwind_stop.checked_sub(unwind_start) else {
            return Ok(OrcAvailability::Unavailable(
                "ORC 展开表起止地址倒置；回退为栈字扫描".into(),
            ));
        };
        if ip_bytes == 0
            || !ip_bytes.is_multiple_of(ORC_IP_SIZE)
            || !unwind_bytes.is_multiple_of(ORC_ENTRY_SIZE)
        {
            return Ok(OrcAvailability::Unavailable(
                "ORC 表长度未对齐或为空；回退为栈字扫描".into(),
            ));
        }
        let ip_count = ip_bytes / ORC_IP_SIZE;
        let unwind_count = unwind_bytes / ORC_ENTRY_SIZE;
        if ip_count != unwind_count {
            return Ok(OrcAvailability::Unavailable(format!(
                "ORC IP 项数 ({ip_count}) 与条目数 ({unwind_count}) 不一致；回退为栈字扫描"
            )));
        }
        let Ok(count) = usize::try_from(ip_count) else {
            return Ok(OrcAvailability::Unavailable("ORC 表项数溢出".into()));
        };
        if count > MAX_ORC_ENTRIES {
            return Ok(OrcAvailability::Unavailable(format!(
                "ORC 表项数 ({count}) 超过上限 {MAX_ORC_ENTRIES}；回退为栈字扫描"
            )));
        }
        let layout = match OrcEntryLayout::from_isf(isf) {
            Ok(layout) => layout,
            Err(error) => {
                return Ok(OrcAvailability::Unavailable(format!(
                    "无法解析 orc_entry 布局（{error:#}）；回退为栈字扫描"
                )));
            }
        };
        let inactive = match InactiveFrameLayout::from_isf(isf) {
            Ok(inactive) => inactive,
            Err(error) => {
                return Ok(OrcAvailability::Unavailable(format!(
                    "无法解析 inactive_task_frame 布局（{error:#}）；回退为栈字扫描"
                )));
            }
        };
        let mut core_text_ranges = Vec::new();
        for (low_sym, high_sym) in [("_stext", "_etext"), ("_sinittext", "_einittext")] {
            if let (Ok(low), Ok(high)) = (isf.address(low_sym), isf.address(high_sym))
                && low < high
            {
                core_text_ranges.push((low, high));
            }
        }
        let table = Self {
            ip_start,
            unwind_start,
            count,
            version: layout.version,
            layout,
            inactive,
            pt_regs: PtRegsLayout::from_isf(isf),
            core_text_ranges,
            la57: vm.is_x86_la57(),
        };
        // Sanity check that the table endpoints are readable and ordered.
        let mut cursor = vm.cursor();
        let mut read = |addr: u64, out: &mut [u8]| cursor.read(addr, out);
        let first_ip = match table.ip_at(0, &mut read) {
            Ok(ip) => ip,
            Err(error) => {
                return Ok(OrcAvailability::Unavailable(format!(
                    "ORC 表首项不可读（{error:#}）；回退为栈字扫描"
                )));
            }
        };
        let last_ip = match table.ip_at(count - 1, &mut read) {
            Ok(ip) => ip,
            Err(error) => {
                return Ok(OrcAvailability::Unavailable(format!(
                    "ORC 表末项不可读（{error:#}）；回退为栈字扫描"
                )));
            }
        };
        if first_ip > last_ip {
            return Ok(OrcAvailability::Unavailable(format!(
                "ORC IP 表未按升序排列（首 {first_ip:#x} > 末 {last_ip:#x}）；回退为栈字扫描"
            )));
        }
        Ok(OrcAvailability::Available(Box::new(table)))
    }

    fn ip_at(
        &self,
        index: usize,
        read: &mut impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<u64> {
        let entry_addr = self
            .ip_start
            .checked_add(u64::try_from(index)? * ORC_IP_SIZE)
            .context("ORC IP 地址溢出")?;
        let mut raw = [0u8; 4];
        read(entry_addr, &mut raw)?;
        let rel = le_u32(&raw, 0)
            .map(u32::cast_signed)
            .context("ORC IP 读取截断")?;
        Ok(entry_addr.wrapping_add_signed(i64::from(rel)))
    }

    fn entry_at(
        &self,
        index: usize,
        read: &mut impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<OrcEntry> {
        let entry_addr = self
            .unwind_start
            .checked_add(u64::try_from(index)? * ORC_ENTRY_SIZE)
            .context("ORC 条目地址溢出")?;
        let mut raw = [0u8; 6];
        read(entry_addr, &mut raw)?;
        self.layout.decode(&raw)
    }

    /// Binary-search `.orc_unwind_ip` for the entry covering `ip` (or `ip - 1` for non-signal frames).
    /// Rejects addresses outside core kernel text ranges (`_stext.._etext` / `_sinittext.._einittext`)
    /// so module or BPF JIT IPs never falsely match the final core ORC entry.
    pub(super) fn lookup(
        &self,
        ip: u64,
        signal: bool,
        read: &mut impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<Option<OrcEntry>> {
        let target = if signal { ip } else { ip.wrapping_sub(1) };
        if !self.core_text_ranges.is_empty()
            && !self
                .core_text_ranges
                .iter()
                .any(|&(low, high)| target >= low && target < high)
        {
            return Ok(None);
        }
        let first_ip = self.ip_at(0, read)?;
        if target < first_ip {
            return Ok(None);
        }
        let mut lo = 0usize;
        let mut hi = self.count;
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            let mid_ip = self.ip_at(mid, read)?;
            if mid_ip <= target {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        Ok(Some(self.entry_at(lo, read)?))
    }

    /// Unwind an inactive task's saved kernel stack starting from `task->thread.sp`.
    ///
    /// Reads kernel `.orc_unwind*` pages from `table_vm` and task stack bytes from
    /// `stack_vm`, enforcing `read_budget` and recording `read_bytes`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn unwind_task(
        &self,
        task_sp: u64,
        stack_base: u64,
        stack_top: u64,
        table_vm: &VirtualMemory<'_>,
        stack_vm: &VirtualMemory<'_>,
        read_budget: &mut u64,
        read_bytes: &mut u64,
        job: &Job,
    ) -> Result<UnwindOutcome> {
        job.check()?;
        let mut table_cursor = table_vm.cursor();
        let mut stack_cursor = stack_vm.cursor();
        let Some(initial_sp) = task_sp.checked_add(self.inactive.size) else {
            return Ok(UnwindOutcome {
                frames: Vec::new(),
                stop_reason: StopReason::StackProgressViolation,
                clean: false,
                error: Some("inactive_task_frame 结束地址溢出".into()),
            });
        };
        if task_sp < stack_base || initial_sp > stack_top {
            return Ok(UnwindOutcome {
                frames: Vec::new(),
                stop_reason: StopReason::StackProgressViolation,
                clean: false,
                error: Some(format!(
                    "inactive_task_frame ({task_sp:#x}..{initial_sp:#x}) 超出任务栈范围 ({stack_base:#x}..{stack_top:#x})"
                )),
            });
        }

        let ret_addr_slot = task_sp
            .checked_add(self.inactive.ret_addr)
            .context("ret_addr 偏移溢出")?;
        let bp_slot = task_sp
            .checked_add(self.inactive.bp)
            .context("bp 偏移溢出")?;
        let initial_ip =
            match read_u64_budget(&mut stack_cursor, ret_addr_slot, read_budget, read_bytes) {
                Ok(v) => v,
                Err(error) => {
                    job.check()?;
                    return Ok(UnwindOutcome {
                        frames: Vec::new(),
                        stop_reason: StopReason::StackReadError,
                        clean: false,
                        error: Some(format!("读取 inactive_task_frame.ret_addr 失败: {error:#}")),
                    });
                }
            };
        let initial_bp = match read_u64_budget(&mut stack_cursor, bp_slot, read_budget, read_bytes)
        {
            Ok(v) => v,
            Err(error) => {
                job.check()?;
                return Ok(UnwindOutcome {
                    frames: Vec::new(),
                    stop_reason: StopReason::StackReadError,
                    clean: false,
                    error: Some(format!("读取 inactive_task_frame.bp 失败: {error:#}")),
                });
            }
        };
        let initial_r13 = self
            .inactive
            .r13
            .and_then(|off| task_sp.checked_add(off))
            .and_then(|addr| {
                read_u64_budget(&mut stack_cursor, addr, read_budget, read_bytes).ok()
            });

        if !is_canonical_kernel(initial_ip, self.la57) {
            return Ok(UnwindOutcome {
                frames: Vec::new(),
                stop_reason: if initial_ip == 0 {
                    StopReason::ZeroIp
                } else {
                    StopReason::NonCanonicalIp
                },
                clean: false,
                error: Some(format!(
                    "inactive_task_frame.ret_addr ({initial_ip:#x}) 不是有效的内核代码地址"
                )),
            });
        }

        let mut ip = initial_ip;
        let mut sp = initial_sp;
        let mut bp = initial_bp;
        let mut frame_addr = ret_addr_slot;
        let mut signal = false;
        let mut regs = SavedRegs {
            r13: initial_r13,
            ..Default::default()
        };
        let mut frames = Vec::new();
        let mut visited: HashSet<(u64, u64)> = HashSet::new();

        for position in 0..MAX_ORC_FRAMES {
            job.check()?;
            let orc = {
                let mut read_table = |addr: u64, out: &mut [u8]| {
                    read_bytes_budget(&mut table_cursor, addr, out, read_budget, read_bytes)
                };
                match self.lookup(ip, signal, &mut read_table) {
                    Ok(Some(entry)) => entry,
                    Ok(None) => {
                        return Ok(UnwindOutcome {
                            frames,
                            stop_reason: StopReason::NoOrcEntry,
                            clean: false,
                            error: Some(format!("地址 {ip:#x} 未命中 ORC 表项")),
                        });
                    }
                    Err(error) => {
                        job.check()?;
                        return Ok(UnwindOutcome {
                            frames,
                            stop_reason: StopReason::TableReadError,
                            clean: false,
                            error: Some(format!("读取 ORC 表失败: {error:#}")),
                        });
                    }
                }
            };

            if matches!(orc.kind, OrcKind::Undefined) {
                return Ok(UnwindOutcome {
                    frames,
                    stop_reason: StopReason::OrcUndefined,
                    clean: false,
                    error: Some(format!("地址 {ip:#x} 对应 ORC_TYPE_UNDEFINED")),
                });
            }
            if let OrcKind::Unsupported(raw) = orc.kind {
                return Ok(UnwindOutcome {
                    frames,
                    stop_reason: StopReason::UnsupportedOrcType,
                    clean: false,
                    error: Some(format!("地址 {ip:#x} 遇到未支持的 ORC 条目类型 {raw}")),
                });
            }

            frames.push(OrcFrame {
                position,
                stack_address: frame_addr,
                ip,
                signal,
                orc_kind: orc.kind,
            });

            if matches!(orc.kind, OrcKind::EndOfStack) {
                return Ok(UnwindOutcome {
                    frames,
                    stop_reason: StopReason::EndOfStack,
                    clean: true,
                    error: None,
                });
            }

            // Compute CFA (caller stack base) from orc.sp_reg + orc.sp_offset.
            let cfa = match orc.sp_reg {
                ORC_REG_SP => sp.wrapping_add_signed(i64::from(orc.sp_offset)),
                ORC_REG_BP => bp.wrapping_add_signed(i64::from(orc.sp_offset)),
                ORC_REG_SP_INDIRECT => {
                    // Per Linux >= 5.12 arch/x86/kernel/unwind_orc.c (commit 627fce14809b):
                    // ORC_REG_SP_INDIRECT dereferences *(u64 *)sp first, then adds sp_offset.
                    match read_u64_budget(&mut stack_cursor, sp, read_budget, read_bytes) {
                        Ok(val) => val.wrapping_add_signed(i64::from(orc.sp_offset)),
                        Err(error) => {
                            job.check()?;
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: StopReason::StackReadError,
                                clean: false,
                                error: Some(format!(
                                    "ORC SP_INDIRECT 读取失败 @ {sp:#x}: {error:#}"
                                )),
                            });
                        }
                    }
                }
                ORC_REG_BP_INDIRECT => {
                    let ptr = bp.wrapping_add_signed(i64::from(orc.sp_offset));
                    match read_u64_budget(&mut stack_cursor, ptr, read_budget, read_bytes) {
                        Ok(val) => val,
                        Err(error) => {
                            job.check()?;
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: StopReason::StackReadError,
                                clean: false,
                                error: Some(format!(
                                    "ORC BP_INDIRECT 读取失败 @ {ptr:#x}: {error:#}"
                                )),
                            });
                        }
                    }
                }
                ORC_REG_R10 | ORC_REG_R13 | ORC_REG_DI | ORC_REG_DX => {
                    let reg_val = match orc.sp_reg {
                        ORC_REG_R10 => regs.r10,
                        ORC_REG_R13 => regs.r13,
                        ORC_REG_DI => regs.di,
                        ORC_REG_DX => regs.dx,
                        _ => None,
                    };
                    let Some(base) = reg_val else {
                        return Ok(UnwindOutcome {
                            frames,
                            stop_reason: StopReason::MissingRegister,
                            clean: false,
                            error: Some(format!(
                                "ORC 依赖未保存寄存器编号 {} @ {ip:#x}",
                                orc.sp_reg
                            )),
                        });
                    };
                    base.wrapping_add_signed(i64::from(orc.sp_offset))
                }
                other => {
                    return Ok(UnwindOutcome {
                        frames,
                        stop_reason: StopReason::UnsupportedRegister,
                        clean: false,
                        error: Some(format!("ORC 未知 sp_reg {other} @ {ip:#x}")),
                    });
                }
            };

            // Enforce monotonic upward progress within the task's own stack.
            let on_task_stack =
                (stack_base..=stack_top).contains(&sp) && (stack_base..=stack_top).contains(&cfa);
            if on_task_stack && matches!(orc.kind, OrcKind::Call) && cfa <= sp {
                return Ok(UnwindOutcome {
                    frames,
                    stop_reason: StopReason::StackProgressViolation,
                    clean: false,
                    error: Some(format!(
                        "ORC 帧指针未单调递增: cur_sp={sp:#x}, next_sp={cfa:#x}"
                    )),
                });
            }

            let (next_ip, next_sp, next_bp, next_frame_addr, next_signal, next_regs) = match orc
                .kind
            {
                OrcKind::Call => {
                    let Some(ip_slot) = cfa.checked_sub(8) else {
                        return Ok(UnwindOutcome {
                            frames,
                            stop_reason: StopReason::StackProgressViolation,
                            clean: false,
                            error: Some("ORC 返回地址槽下溢".into()),
                        });
                    };
                    let next_ip = match read_u64_budget(
                        &mut stack_cursor,
                        ip_slot,
                        read_budget,
                        read_bytes,
                    ) {
                        Ok(v) => v,
                        Err(error) => {
                            job.check()?;
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: StopReason::StackReadError,
                                clean: false,
                                error: Some(format!("读取返回地址失败 @ {ip_slot:#x}: {error:#}")),
                            });
                        }
                    };
                    let next_bp = match unwind_bp(
                        orc,
                        cfa,
                        bp,
                        &mut stack_cursor,
                        read_budget,
                        read_bytes,
                        job,
                    )? {
                        Ok(v) => v,
                        Err((reason, msg)) => {
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: reason,
                                clean: false,
                                error: Some(msg),
                            });
                        }
                    };
                    (
                        next_ip,
                        cfa,
                        next_bp,
                        ip_slot,
                        orc.signal,
                        SavedRegs::default(),
                    )
                }
                OrcKind::Regs => {
                    let Some(pt) = self.pt_regs else {
                        return Ok(UnwindOutcome {
                            frames,
                            stop_reason: StopReason::MissingPtRegsLayout,
                            clean: false,
                            error: Some("ORC_TYPE_REGS 需要 ISF pt_regs 结构布局".into()),
                        });
                    };
                    let cs = match read_u64_budget(
                        &mut stack_cursor,
                        cfa.wrapping_add(pt.cs),
                        read_budget,
                        read_bytes,
                    ) {
                        Ok(v) => v,
                        Err(error) => {
                            job.check()?;
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: StopReason::StackReadError,
                                clean: false,
                                error: Some(format!("读取 pt_regs.cs 失败: {error:#}")),
                            });
                        }
                    };
                    if cs & 3 != 0 {
                        return Ok(UnwindOutcome {
                            frames,
                            stop_reason: StopReason::UserMode,
                            clean: true,
                            error: None,
                        });
                    }
                    let ip_slot = cfa.wrapping_add(pt.ip);
                    let next_ip = match read_u64_budget(
                        &mut stack_cursor,
                        ip_slot,
                        read_budget,
                        read_bytes,
                    ) {
                        Ok(v) => v,
                        Err(error) => {
                            job.check()?;
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: StopReason::StackReadError,
                                clean: false,
                                error: Some(format!("读取 pt_regs.ip 失败: {error:#}")),
                            });
                        }
                    };
                    let next_sp = match read_u64_budget(
                        &mut stack_cursor,
                        cfa.wrapping_add(pt.sp),
                        read_budget,
                        read_bytes,
                    ) {
                        Ok(v) => v,
                        Err(error) => {
                            job.check()?;
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: StopReason::StackReadError,
                                clean: false,
                                error: Some(format!("读取 pt_regs.sp 失败: {error:#}")),
                            });
                        }
                    };
                    let next_bp = match read_u64_budget(
                        &mut stack_cursor,
                        cfa.wrapping_add(pt.bp),
                        read_budget,
                        read_bytes,
                    ) {
                        Ok(v) => v,
                        Err(error) => {
                            job.check()?;
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: StopReason::StackReadError,
                                clean: false,
                                error: Some(format!("读取 pt_regs.bp 失败: {error:#}")),
                            });
                        }
                    };
                    let next_regs = SavedRegs {
                        r10: pt.r10.and_then(|o| {
                            read_u64_budget(
                                &mut stack_cursor,
                                cfa.wrapping_add(o),
                                read_budget,
                                read_bytes,
                            )
                            .ok()
                        }),
                        r13: pt.r13.and_then(|o| {
                            read_u64_budget(
                                &mut stack_cursor,
                                cfa.wrapping_add(o),
                                read_budget,
                                read_bytes,
                            )
                            .ok()
                        }),
                        di: pt.di.and_then(|o| {
                            read_u64_budget(
                                &mut stack_cursor,
                                cfa.wrapping_add(o),
                                read_budget,
                                read_bytes,
                            )
                            .ok()
                        }),
                        dx: pt.dx.and_then(|o| {
                            read_u64_budget(
                                &mut stack_cursor,
                                cfa.wrapping_add(o),
                                read_budget,
                                read_bytes,
                            )
                            .ok()
                        }),
                    };
                    (next_ip, next_sp, next_bp, ip_slot, orc.signal, next_regs)
                }
                OrcKind::RegsPartial => {
                    let Some(pt) = self.pt_regs else {
                        return Ok(UnwindOutcome {
                            frames,
                            stop_reason: StopReason::MissingPtRegsLayout,
                            clean: false,
                            error: Some("ORC_TYPE_REGS_PARTIAL 需要 ISF pt_regs 结构布局".into()),
                        });
                    };
                    let Some(cs_rel) = pt.cs.checked_sub(pt.ip) else {
                        return Ok(UnwindOutcome {
                            frames,
                            stop_reason: StopReason::MissingPtRegsLayout,
                            clean: false,
                            error: Some("pt_regs.cs 偏移小于 pt_regs.ip".into()),
                        });
                    };
                    let Some(sp_rel) = pt.sp.checked_sub(pt.ip) else {
                        return Ok(UnwindOutcome {
                            frames,
                            stop_reason: StopReason::MissingPtRegsLayout,
                            clean: false,
                            error: Some("pt_regs.sp 偏移小于 pt_regs.ip".into()),
                        });
                    };
                    let cs = match read_u64_budget(
                        &mut stack_cursor,
                        cfa.wrapping_add(cs_rel),
                        read_budget,
                        read_bytes,
                    ) {
                        Ok(v) => v,
                        Err(error) => {
                            job.check()?;
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: StopReason::StackReadError,
                                clean: false,
                                error: Some(format!("读取 iret.cs 失败: {error:#}")),
                            });
                        }
                    };
                    if cs & 3 != 0 {
                        return Ok(UnwindOutcome {
                            frames,
                            stop_reason: StopReason::UserMode,
                            clean: true,
                            error: None,
                        });
                    }
                    let next_ip =
                        match read_u64_budget(&mut stack_cursor, cfa, read_budget, read_bytes) {
                            Ok(v) => v,
                            Err(error) => {
                                job.check()?;
                                return Ok(UnwindOutcome {
                                    frames,
                                    stop_reason: StopReason::StackReadError,
                                    clean: false,
                                    error: Some(format!("读取 iret.ip 失败: {error:#}")),
                                });
                            }
                        };
                    let next_sp = match read_u64_budget(
                        &mut stack_cursor,
                        cfa.wrapping_add(sp_rel),
                        read_budget,
                        read_bytes,
                    ) {
                        Ok(v) => v,
                        Err(error) => {
                            job.check()?;
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: StopReason::StackReadError,
                                clean: false,
                                error: Some(format!("读取 iret.sp 失败: {error:#}")),
                            });
                        }
                    };
                    let next_bp = match unwind_bp(
                        orc,
                        cfa,
                        bp,
                        &mut stack_cursor,
                        read_budget,
                        read_bytes,
                        job,
                    )? {
                        Ok(v) => v,
                        Err((reason, msg)) => {
                            return Ok(UnwindOutcome {
                                frames,
                                stop_reason: reason,
                                clean: false,
                                error: Some(msg),
                            });
                        }
                    };
                    (
                        next_ip,
                        next_sp,
                        next_bp,
                        cfa,
                        orc.signal,
                        SavedRegs::default(),
                    )
                }
                OrcKind::EndOfStack | OrcKind::Undefined | OrcKind::Unsupported(_) => {
                    return Ok(UnwindOutcome {
                        frames,
                        stop_reason: StopReason::EndOfStack,
                        clean: true,
                        error: None,
                    });
                }
            };

            if next_ip == 0 {
                return Ok(UnwindOutcome {
                    frames,
                    stop_reason: StopReason::ZeroIp,
                    clean: next_sp == stack_top,
                    error: (next_sp != stack_top).then(|| "ORC 展开遇到零返回地址".into()),
                });
            }
            if !is_canonical_kernel(next_ip, self.la57) {
                return Ok(UnwindOutcome {
                    frames,
                    stop_reason: StopReason::NonCanonicalIp,
                    clean: false,
                    error: Some(format!("ORC 展开遇到非内核 canonical 地址 {next_ip:#x}")),
                });
            }
            if !visited.insert((next_sp, next_ip)) {
                return Ok(UnwindOutcome {
                    frames,
                    stop_reason: StopReason::StackProgressViolation,
                    clean: false,
                    error: Some(format!(
                        "ORC 展开检测到循环状态 (sp={next_sp:#x}, ip={next_ip:#x})"
                    )),
                });
            }

            ip = next_ip;
            sp = next_sp;
            bp = next_bp;
            frame_addr = next_frame_addr;
            signal = next_signal;
            regs = next_regs;
        }

        Ok(UnwindOutcome {
            frames,
            stop_reason: StopReason::FrameLimitReached,
            clean: false,
            error: Some(format!("ORC 调用栈达到 {MAX_ORC_FRAMES} 帧上限")),
        })
    }
}

fn unwind_bp(
    orc: OrcEntry,
    cfa: u64,
    bp: u64,
    stack_cursor: &mut crate::image::PageCursor<'_, '_>,
    read_budget: &mut u64,
    read_bytes: &mut u64,
    job: &Job,
) -> Result<std::result::Result<u64, (StopReason, String)>> {
    match orc.bp_reg {
        ORC_REG_UNDEFINED => Ok(Ok(bp)),
        ORC_REG_PREV_SP => {
            let slot = cfa.wrapping_add_signed(i64::from(orc.bp_offset));
            match read_u64_budget(stack_cursor, slot, read_budget, read_bytes) {
                Ok(v) => Ok(Ok(v)),
                Err(error) => {
                    job.check()?;
                    Ok(Err((
                        StopReason::StackReadError,
                        format!("读取保存的 RBP 失败 @ {slot:#x}: {error:#}"),
                    )))
                }
            }
        }
        ORC_REG_BP => {
            let slot = bp.wrapping_add_signed(i64::from(orc.bp_offset));
            match read_u64_budget(stack_cursor, slot, read_budget, read_bytes) {
                Ok(v) => Ok(Ok(v)),
                Err(error) => {
                    job.check()?;
                    Ok(Err((
                        StopReason::StackReadError,
                        format!("按 BP 读取保存的 RBP 失败 @ {slot:#x}: {error:#}"),
                    )))
                }
            }
        }
        other => Ok(Err((
            StopReason::UnsupportedRegister,
            format!("ORC 未知 bp_reg {other}"),
        ))),
    }
}
