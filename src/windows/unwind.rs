//! Pure-Rust cross-architecture Windows stack unwinder (x64, ARM64, x86).
//!
//! References:
//! - Microsoft PE/COFF x64 and ARM64 Exception Handling specifications
//! - rust-minidump (`minidump-unwind`) Stackwalker trust/fallback hierarchy
use super::*;
use crate::bytes::{le_u16, le_u32, le_u64, le_uint};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

pub(super) const MAX_FRAMES: usize = 128;
const MAX_CHAIN_DEPTH: usize = 32;
const MAX_INDIRECT_DEPTH: usize = 16;
const MAX_PDATA_BYTES: u32 = 16 * 1024 * 1024;
const MAX_FRAME_SIZE: u64 = 1024 * 1024;
const MAX_SCAN_WORDS: usize = 256;
const MAX_SYMBOL_OFFSET: u64 = 0x10_0000;
const MAX_SYMBOLS_PER_MODULE: usize = 1_000_000;
const MAX_TOTAL_SYMBOL_BYTES: usize = 128 * 1024 * 1024;

/// How a stack frame was recovered, ordered from highest to lowest confidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameTrust {
    Context,
    UnwindInfo,
    FramePointer,
    StackScan,
}

impl FrameTrust {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Context => "context",
            Self::UnwindInfo => "unwind_info",
            Self::FramePointer => "frame_pointer",
            Self::StackScan => "stack_scan",
        }
    }
}

/// Virtual memory reader used by the unwinder (container virtual segments or paged `Memory`).
pub(crate) trait MemoryReader {
    fn read_bytes(&self, address: u64, out: &mut [u8]) -> Result<()>;

    fn read_u32(&self, address: u64) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.read_bytes(address, &mut buf)?;
        le_u32(&buf, 0).context("读取 u32 失败")
    }

    fn read_u64(&self, address: u64) -> Result<u64> {
        let mut buf = [0u8; 8];
        self.read_bytes(address, &mut buf)?;
        le_u64(&buf, 0).context("读取 u64 失败")
    }

    fn read_ptr(&self, address: u64, width: usize) -> Result<u64> {
        ensure!(matches!(width, 4 | 8), "指针宽度无效: {width}");
        let mut buf = [0u8; 8];
        self.read_bytes(address, buf.at_mut(..width)?)?;
        le_uint(buf.at(..width)?).context("指针解码失败")
    }
}

impl MemoryReader for Image {
    fn read_bytes(&self, address: u64, out: &mut [u8]) -> Result<()> {
        self.read(address, out)
    }
}

impl MemoryReader for Memory<'_> {
    fn read_bytes(&self, address: u64, out: &mut [u8]) -> Result<()> {
        self.read(address, out)
    }
}

/// Loaded module address range for frame attribution and `.pdata`/symbol lookup.
#[derive(Clone, Debug)]
pub(crate) struct ModuleInfo {
    pub name: String,
    pub base: u64,
    pub size: u64,
}

impl ModuleInfo {
    pub(crate) fn new(base: u64, size: u64, raw_name: String) -> Self {
        let short = raw_name
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&raw_name)
            .to_owned();
        Self {
            name: short,
            base,
            size,
        }
    }

    pub(crate) fn contains(&self, address: u64) -> bool {
        address >= self.base
            && self
                .base
                .checked_add(self.size)
                .is_some_and(|end| address < end)
    }
}

/// Sorted module ranges for O(log N) address ownership lookup.
#[derive(Clone, Debug, Default)]
pub(crate) struct ModuleTable {
    modules: Vec<ModuleInfo>,
}

impl ModuleTable {
    pub(crate) fn new(mut modules: Vec<ModuleInfo>) -> Self {
        modules.retain(|m| m.base != 0 && m.size > 0 && m.base.checked_add(m.size).is_some());
        modules.sort_by_key(|m| (m.base, m.size));
        Self { modules }
    }

    pub(crate) fn find(&self, address: u64) -> Option<&ModuleInfo> {
        if address == 0 {
            return None;
        }
        let idx = self.modules.partition_point(|m| m.base <= address);
        let mut cursor = idx;
        while let Some(prev) = cursor.checked_sub(1) {
            let m = self.modules.get(prev)?;
            if m.contains(address) {
                return Some(m);
            }
            // Modules are sorted by base; if this one starts too far before, stop scanning overlapping siblings.
            if address.saturating_sub(m.base) > 0x4000_0000 {
                break;
            }
            cursor = prev;
        }
        None
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }
}

/// One unwound stack frame.
#[derive(Clone, Debug)]
pub(crate) struct UnwoundFrame {
    pub index: usize,
    pub ip: u64,
    pub sp: u64,
    pub fp: Option<u64>,
    pub module: String,
    pub symbol: String,
    pub trust: FrameTrust,
    pub details: String,
}

/// Complete unwind result for a single thread/context.
#[derive(Clone, Debug)]
pub(crate) struct UnwindOutcome {
    pub frames: Vec<UnwoundFrame>,
    pub complete: bool,
    pub diagnostics: Vec<String>,
}

/// Register indices matching the AMD64 `UNWIND_CODE.op_info` encoding.
pub(crate) const REG_RAX: usize = 0;
pub(crate) const REG_RCX: usize = 1;
pub(crate) const REG_RDX: usize = 2;
pub(crate) const REG_RBX: usize = 3;
pub(crate) const REG_RSP: usize = 4;
pub(crate) const REG_RBP: usize = 5;
pub(crate) const REG_RSI: usize = 6;
pub(crate) const REG_RDI: usize = 7;
pub(crate) const REG_R8: usize = 8;
pub(crate) const REG_R9: usize = 9;
pub(crate) const REG_R10: usize = 10;
pub(crate) const REG_R11: usize = 11;
pub(crate) const REG_R12: usize = 12;
pub(crate) const REG_R13: usize = 13;
pub(crate) const REG_R14: usize = 14;
pub(crate) const REG_R15: usize = 15;

#[derive(Clone, Debug)]
pub(crate) struct X64State {
    pub rip: u64,
    pub rsp: u64,
    pub gpr: [Option<u64>; 16],
}

impl X64State {
    pub(crate) fn new(rip: u64, rsp: u64) -> Self {
        let mut gpr = [None; 16];
        gpr[REG_RSP] = Some(rsp);
        Self { rip, rsp, gpr }
    }

    pub(crate) fn reg(&self, index: usize) -> Option<u64> {
        if index == REG_RSP {
            Some(self.rsp)
        } else {
            self.gpr.get(index).copied().flatten()
        }
    }

    pub(crate) fn set_reg(&mut self, index: usize, value: u64) {
        if index == REG_RSP {
            self.rsp = value;
        }
        if let Some(slot) = self.gpr.get_mut(index) {
            *slot = Some(value);
        }
    }

    pub(crate) fn set_rsp(&mut self, value: u64) {
        self.rsp = value;
        self.gpr[REG_RSP] = Some(value);
    }

    pub(crate) fn from_registers(regs: &BTreeMap<String, u64>) -> Result<Self> {
        let rip = *regs.get("Rip").context("x64 上下文缺少 Rip")?;
        let rsp = *regs.get("Rsp").context("x64 上下文缺少 Rsp")?;
        let mut state = Self::new(rip, rsp);
        for (name, idx) in [
            ("Rax", REG_RAX),
            ("Rcx", REG_RCX),
            ("Rdx", REG_RDX),
            ("Rbx", REG_RBX),
            ("Rbp", REG_RBP),
            ("Rsi", REG_RSI),
            ("Rdi", REG_RDI),
            ("R8", REG_R8),
            ("R9", REG_R9),
            ("R10", REG_R10),
            ("R11", REG_R11),
            ("R12", REG_R12),
            ("R13", REG_R13),
            ("R14", REG_R14),
            ("R15", REG_R15),
        ] {
            if let Some(&val) = regs.get(name) {
                state.set_reg(idx, val);
            }
        }
        Ok(state)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Arm64State {
    pub pc: u64,
    pub sp: u64,
    /// X0..=X28, X29 (FP), X30 (LR).
    pub regs: [Option<u64>; 31],
}

impl Arm64State {
    pub(crate) fn new(pc: u64, sp: u64) -> Self {
        Self {
            pc,
            sp,
            regs: [None; 31],
        }
    }

    pub(crate) fn reg(&self, index: usize) -> Option<u64> {
        self.regs.get(index).copied().flatten()
    }

    pub(crate) fn set_reg(&mut self, index: usize, value: u64) {
        if let Some(slot) = self.regs.get_mut(index) {
            *slot = Some(value);
        }
    }

    pub(crate) fn clear_reg(&mut self, index: usize) {
        if let Some(slot) = self.regs.get_mut(index) {
            *slot = None;
        }
    }

    pub(crate) fn fp(&self) -> Option<u64> {
        self.reg(29)
    }

    pub(crate) fn lr(&self) -> Option<u64> {
        self.reg(30)
    }

    pub(crate) fn from_registers(regs: &BTreeMap<String, u64>) -> Result<Self> {
        let pc = *regs.get("Pc").context("ARM64 上下文缺少 Pc")?;
        let sp = *regs.get("Sp").context("ARM64 上下文缺少 Sp")?;
        let mut state = Self::new(pc, sp);
        for n in 0..29 {
            if let Some(&val) = regs.get(&format!("X{n}")) {
                state.set_reg(n, val);
            }
        }
        if let Some(&fp) = regs.get("Fp").or_else(|| regs.get("X29")) {
            state.set_reg(29, fp);
        }
        if let Some(&lr) = regs.get("Lr").or_else(|| regs.get("X30")) {
            state.set_reg(30, lr);
        }
        Ok(state)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct X86State {
    pub eip: u32,
    pub esp: u32,
    pub ebp: Option<u32>,
}

impl X86State {
    pub(crate) fn new(eip: u32, esp: u32, ebp: Option<u32>) -> Self {
        Self { eip, esp, ebp }
    }

    pub(crate) fn from_registers(regs: &BTreeMap<String, u64>) -> Result<Self> {
        let eip = u32::try_from(*regs.get("Eip").context("x86 上下文缺少 Eip")?)
            .context("x86 Eip 越界")?;
        let esp = u32::try_from(*regs.get("Esp").context("x86 上下文缺少 Esp")?)
            .context("x86 Esp 越界")?;
        let ebp = regs
            .get("Ebp")
            .map(|&v| u32::try_from(v).context("x86 Ebp 越界"))
            .transpose()?;
        Ok(Self { eip, esp, ebp })
    }
}

#[derive(Clone, Debug)]
pub(crate) enum CpuState {
    X64(Box<X64State>),
    Arm64(Box<Arm64State>),
    X86(X86State),
}

impl CpuState {
    pub(crate) fn from_thread_context(
        arch: Architecture,
        ctx: &container::ThreadContext,
    ) -> Result<Self> {
        match arch {
            Architecture::X64 => Ok(Self::X64(Box::new(X64State::from_registers(
                &ctx.registers,
            )?))),
            Architecture::Arm64 => Ok(Self::Arm64(Box::new(Arm64State::from_registers(
                &ctx.registers,
            )?))),
            Architecture::X86 => Ok(Self::X86(X86State::from_registers(&ctx.registers)?)),
            Architecture::Auto => bail!("无法在未确定架构的情况下构造 CPU 上下文"),
        }
    }

    pub(crate) fn ip(&self) -> u64 {
        match self {
            Self::X64(s) => s.rip,
            Self::Arm64(s) => s.pc,
            Self::X86(s) => u64::from(s.eip),
        }
    }

    pub(crate) fn sp(&self) -> u64 {
        match self {
            Self::X64(s) => s.rsp,
            Self::Arm64(s) => s.sp,
            Self::X86(s) => u64::from(s.esp),
        }
    }

    pub(crate) fn fp(&self) -> Option<u64> {
        match self {
            Self::X64(s) => s.reg(REG_RBP),
            Self::Arm64(s) => s.fp(),
            Self::X86(s) => s.ebp.map(u64::from),
        }
    }
}

/// Cached PE `.pdata` metadata per module base.
#[derive(Clone, Debug)]
struct PePdata {
    base: u64,
    image_size: u32,
    machine: u16,
    pdata_rva: u32,
    pdata_size: u32,
}

#[derive(Clone, Debug)]
enum CachedPdata {
    Present(PePdata),
    NoDirectory,
    Unreadable(String),
}

/// Per-module sorted `(rva, symbol_name)` table and PE `.pdata` cache shared across unwind calls.
pub(crate) struct UnwindCache {
    pdata: HashMap<u64, CachedPdata>,
    symbols: HashMap<u64, Vec<(u64, String)>>,
    symbol_attempted: HashSet<u64>,
    symbol_bytes: usize,
}

impl UnwindCache {
    pub(crate) fn new() -> Self {
        Self {
            pdata: HashMap::new(),
            symbols: HashMap::new(),
            symbol_attempted: HashSet::new(),
            symbol_bytes: 0,
        }
    }

    /// Pre-load exact ISF symbols for a known module (such as `ntoskrnl.exe`).
    pub(crate) fn insert_isf(&mut self, base: u64, size: u64, isf: &Isf, job: &Job) -> Result<()> {
        let Some(entries) = isf.data.key("symbols").as_object() else {
            return Ok(());
        };
        let mut list = Vec::new();
        for (name, entry) in entries {
            job.check()?;
            if let Some(rva) = entry.key("address").as_u64()
                && (size == 0 || rva < size)
            {
                if list.len() >= MAX_SYMBOLS_PER_MODULE
                    || self.symbol_bytes.saturating_add(name.len()) > MAX_TOTAL_SYMBOL_BYTES
                {
                    break;
                }
                self.symbol_bytes = self.symbol_bytes.saturating_add(name.len());
                list.push((rva, name.clone()));
            }
        }
        list.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        self.symbols.insert(base, list);
        self.symbol_attempted.insert(base);
        Ok(())
    }

    fn module_pdata(&mut self, reader: &dyn MemoryReader, module: &ModuleInfo) -> &CachedPdata {
        self.pdata
            .entry(module.base)
            .or_insert_with(|| load_pe_pdata(reader, module))
    }

    fn ensure_symbols(
        &mut self,
        reader: &dyn MemoryReader,
        module: &ModuleInfo,
        resources: Option<(&Path, bool)>,
        job: &Job,
    ) -> Result<()> {
        if !self.symbol_attempted.insert(module.base) {
            return Ok(());
        }
        job.check()?;
        let mut header_bytes = [0u8; 4096];
        if reader.read_bytes(module.base, &mut header_bytes).is_err() {
            return Ok(());
        }
        let Ok(header) = pe_info::parse_header(&header_bytes) else {
            return Ok(());
        };
        // Prefer exact PDB/ISF when symbol resources are available and RSDS identity is resident.
        if let Some((cache_dir, network)) = resources
            && let Ok(identity) = pe_identity_from_reader(reader, module.base, &header)
            && let Ok(isf) = windows_symbols::acquire(&identity, cache_dir, network, job)
            && PdbIdentity::from_isf(&isf).is_ok_and(|got| got == identity)
            && Architecture::from_isf(&isf).is_ok_and(|a| a.machine() == header.machine)
        {
            self.insert_isf(module.base, module.size, &isf, job)?;
            return Ok(());
        }
        job.check()?;
        // Fall back to mapped PE export symbols.
        if header.exports.0 != 0 && header.exports.1 >= 40 {
            let mut export_diags = Vec::new();
            if let Ok(exports) = pe_symbols::export_symbols(
                header.size,
                header.exports,
                |rva, out| reader.read_bytes(add(module.base, u64::from(rva))?, out),
                job,
                &mut export_diags,
            ) {
                let mut list = Vec::new();
                for (name, rva) in exports {
                    if list.len() >= MAX_SYMBOLS_PER_MODULE
                        || self.symbol_bytes.saturating_add(name.len()) > MAX_TOTAL_SYMBOL_BYTES
                    {
                        break;
                    }
                    self.symbol_bytes = self.symbol_bytes.saturating_add(name.len());
                    list.push((u64::from(rva), name));
                }
                list.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                if !list.is_empty() {
                    self.symbols.insert(module.base, list);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn format_symbol(
        &mut self,
        reader: &dyn MemoryReader,
        module: Option<&ModuleInfo>,
        ip: u64,
        lookup_ip: u64,
        func_begin_rva: Option<u32>,
        root_begin_rva: Option<u32>,
        resources: Option<(&Path, bool)>,
        job: &Job,
    ) -> Result<(String, String)> {
        let Some(module) = module else {
            return Ok(("[unknown]".into(), String::new()));
        };
        self.ensure_symbols(reader, module, resources, job)?;
        let display_rva = ip.saturating_sub(module.base);
        let lookup_rva = lookup_ip.saturating_sub(module.base);
        let format_hit = |sym_rva: u64, name: &str| {
            if display_rva == sym_rva {
                format!("{}!{name}", module.name)
            } else if display_rva > sym_rva {
                format!("{}!{name}+{:#x}", module.name, display_rva - sym_rva)
            } else {
                format!("{}!{name}-{:#x}", module.name, sym_rva - display_rva)
            }
        };
        let formatted = if let Some(table) = self.symbols.get(&module.base) {
            let pos = table.partition_point(|(sym_rva, _)| *sym_rva <= lookup_rva);
            let candidate = pos.checked_sub(1).and_then(|i| table.get(i));
            let primary_hit = match candidate {
                Some((sym_rva, name))
                    if func_begin_rva.is_some_and(|begin| *sym_rva >= u64::from(begin))
                        || (func_begin_rva.is_none()
                            && lookup_rva.saturating_sub(*sym_rva) < MAX_SYMBOL_OFFSET) =>
                {
                    Some((*sym_rva, name.as_str()))
                }
                _ => None,
            };
            if let Some((sym_rva, name)) = primary_hit {
                format_hit(sym_rva, name)
            } else if let Some(root_begin) = root_begin_rva.filter(|&r| Some(r) != func_begin_rva) {
                let root_rva = u64::from(root_begin);
                let root_pos = table.partition_point(|(sym_rva, _)| *sym_rva <= root_rva);
                match root_pos.checked_sub(1).and_then(|i| table.get(i)) {
                    Some((sym_rva, name)) if *sym_rva == root_rva => format_hit(*sym_rva, name),
                    _ => format!("{}+{display_rva:#x}", module.name),
                }
            } else {
                format!("{}+{display_rva:#x}", module.name)
            }
        } else {
            format!("{}+{display_rva:#x}", module.name)
        };
        Ok((module.name.clone(), formatted))
    }
}

fn load_pe_pdata(reader: &dyn MemoryReader, module: &ModuleInfo) -> CachedPdata {
    let mut header_bytes = [0u8; 4096];
    if let Err(err) = reader.read_bytes(module.base, &mut header_bytes) {
        return CachedPdata::Unreadable(format!("模块 {} PE 头不可读: {err:#}", module.name));
    }
    let header = match pe_info::parse_header(&header_bytes) {
        Ok(h) => h,
        Err(err) => {
            return CachedPdata::Unreadable(format!("模块 {} PE 头无效: {err:#}", module.name));
        }
    };
    let (pdata_rva, pdata_size) = header.exceptions;
    if pdata_rva == 0 || pdata_size == 0 {
        return CachedPdata::NoDirectory;
    }
    if pdata_size > MAX_PDATA_BYTES
        || pdata_rva
            .checked_add(pdata_size)
            .is_none_or(|end| end > header.size)
    {
        return CachedPdata::Unreadable(format!(
            "模块 {} .pdata 异常目录越界 (rva={pdata_rva:#x}, size={pdata_size:#x}, image_size={:#x})",
            module.name, header.size
        ));
    }
    CachedPdata::Present(PePdata {
        base: module.base,
        image_size: header.size,
        machine: header.machine,
        pdata_rva,
        pdata_size,
    })
}

fn pe_identity_from_reader(
    reader: &dyn MemoryReader,
    base: u64,
    header: &pe_info::Header,
) -> Result<PdbIdentity> {
    let (debug_rva, debug_len) = header.debug;
    let in_image = |rva: u64, length: u64| {
        rva != 0
            && length != 0
            && rva
                .checked_add(length)
                .is_some_and(|end| end <= u64::from(header.size))
    };
    ensure!(
        debug_len <= 4096
            && debug_len.is_multiple_of(28)
            && in_image(u64::from(debug_rva), u64::from(debug_len)),
        "PE debug directory 无效或越界"
    );
    let mut identity = None;
    for offset in (0..u64::from(debug_len)).step_by(28) {
        let mut record = [0u8; 28];
        reader.read_bytes(add(base, u64::from(debug_rva) + offset)?, &mut record)?;
        if le_u32(&record, 12) == Some(2) {
            let length = u64::from(le_u32(&record, 16).unwrap_or(0));
            let rva = u64::from(le_u32(&record, 20).unwrap_or(0));
            ensure!(
                (25..=4096).contains(&length) && in_image(rva, length),
                "PE CodeView 长度无效或越界"
            );
            let mut cv = vec![0u8; usize::try_from(length)?];
            reader.read_bytes(add(base, rva)?, &mut cv)?;
            if !cv.starts_with(b"RSDS") {
                continue;
            }
            let found = PdbIdentity::from_rsds(&cv)?;
            ensure!(
                identity.as_ref().is_none_or(|old| *old == found),
                "PE 存在冲突的 RSDS 身份"
            );
            identity = Some(found);
        }
    }
    identity.context("PE 缺少 RSDS CodeView")
}

/// Configuration for unwinding one thread/context.
#[derive(Clone, Debug)]
pub(crate) struct UnwindConfig {
    pub max_frames: usize,
    pub stack_range: Option<(u64, u64)>,
    pub source_label: String,
    pub mode_label: String,
    /// Set when the initial IP is a return address (e.g. from stack scanning)
    /// rather than a live stopped CPU context, so frame 0 uses `ip - 1` for
    /// `.pdata`/symbol lookup and skips context-only leaf/mid-prolog logic.
    pub initial_is_return_addr: bool,
}

impl Default for UnwindConfig {
    fn default() -> Self {
        Self {
            max_frames: MAX_FRAMES,
            stack_range: None,
            source_label: String::new(),
            mode_label: String::new(),
            initial_is_return_addr: false,
        }
    }
}

/// Unwind a call stack starting from an initial `CpuState`.
pub(crate) fn unwind_stack(
    initial: CpuState,
    reader: &dyn MemoryReader,
    modules: &ModuleTable,
    cache: &mut UnwindCache,
    config: &UnwindConfig,
    resources: Option<(&Path, bool)>,
    job: &Job,
) -> Result<UnwindOutcome> {
    job.check()?;
    let mut frames = Vec::new();
    let mut diagnostics = Vec::new();
    let mut complete = true;
    let mut state = initial;
    let mut trust = FrameTrust::Context;
    let mut seen_states: HashSet<(u64, u64)> = HashSet::new();
    let mut reported_pdata_errors: HashSet<u64> = HashSet::new();
    let mut extra_note = String::new();
    let limit = config.max_frames.clamp(1, MAX_FRAMES);

    for frame_index in 0..limit {
        job.check()?;
        let ip = state.ip();
        let sp = state.sp();
        let fp = state.fp();
        if ip == 0 {
            if frame_index == 0 {
                complete = false;
                diagnostics.push("初始上下文指令指针为零，无法展开调用栈".into());
            }
            break;
        }
        if !seen_states.insert((sp, ip)) {
            complete = false;
            diagnostics.push(format!(
                "帧 #{frame_index} 检测到栈帧循环 (sp={sp:#x}, ip={ip:#x})，已保留前缀"
            ));
            break;
        }

        // For caller frames (index > 0) or scanned return addresses, return addresses point
        // immediately after `call`; use `ip - 1` when locating the enclosing module /
        // RUNTIME_FUNCTION / symbol.
        let is_context_frame = frame_index == 0 && !config.initial_is_return_addr;
        let lookup_ip = if is_context_frame {
            ip
        } else {
            ip.saturating_sub(1)
        };
        let module = modules.find(lookup_ip).or_else(|| modules.find(ip));

        // Attempt to compute the next frame (which also identifies `func_begin_rva` /
        // `root_begin_rva` when `.pdata` hits).
        let step = unwind_one_step(
            &state,
            is_context_frame,
            lookup_ip,
            module,
            reader,
            modules,
            cache,
            config.stack_range,
            &mut reported_pdata_errors,
            job,
        )?;

        let (mod_name, symbol) = cache.format_symbol(
            reader,
            module,
            ip,
            lookup_ip,
            step.func_begin_rva,
            step.root_begin_rva,
            resources,
            job,
        )?;
        let mut details = Vec::new();
        if !config.mode_label.is_empty() {
            details.push(format!("mode={}", config.mode_label));
        }
        if frame_index == 0 && !config.source_label.is_empty() {
            details.push(format!("source={}", config.source_label));
        }
        if !extra_note.is_empty() {
            details.push(std::mem::take(&mut extra_note));
        }
        if let Some(fp_val) = fp {
            details.push(format!("fp={fp_val:#x}"));
        }
        frames.push(UnwoundFrame {
            index: frame_index,
            ip,
            sp,
            fp,
            module: mod_name,
            symbol,
            trust,
            details: details.join("; "),
        });

        for diag in step.diagnostics {
            complete = false;
            diagnostics.push(format!("帧 #{frame_index}: {diag}"));
        }

        let Some(next) = step.next else {
            if !step.clean_end {
                complete = false;
            }
            break;
        };

        // Check stack progress unless a hardware machine frame switched stacks.
        if !next.machframe {
            let next_sp = next.state.sp();
            let next_ip = next.state.ip();
            if next_ip == 0 {
                // Clean thread stack termination (e.g. RtlUserThreadStart / KiStartSystemThread).
                break;
            }
            if next_sp < sp {
                complete = false;
                diagnostics.push(format!(
                    "帧 #{frame_index} 展开后栈指针倒退 ({sp:#x} -> {next_sp:#x})，已保留前缀"
                ));
                break;
            }
            if next_sp == sp && next_ip == ip {
                complete = false;
                diagnostics.push(format!(
                    "帧 #{frame_index} 展开未推进栈帧 (sp={sp:#x}, ip={ip:#x})，已保留前缀"
                ));
                break;
            }
        } else if next.state.ip() == 0 {
            break;
        }

        if next.trust == FrameTrust::StackScan {
            complete = false;
        }
        if next.machframe {
            extra_note = "machframe".into();
        }
        state = next.state;
        trust = next.trust;

        if frame_index + 1 == limit {
            complete = false;
            diagnostics.push(format!("达到最大帧数上限 ({limit})，已保留展开前缀"));
        }
    }

    Ok(UnwindOutcome {
        frames,
        complete,
        diagnostics,
    })
}

struct NextStep {
    state: CpuState,
    trust: FrameTrust,
    machframe: bool,
}

struct StepOutcome {
    next: Option<NextStep>,
    func_begin_rva: Option<u32>,
    root_begin_rva: Option<u32>,
    clean_end: bool,
    diagnostics: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn unwind_one_step(
    state: &CpuState,
    is_context_frame: bool,
    lookup_ip: u64,
    module: Option<&ModuleInfo>,
    reader: &dyn MemoryReader,
    modules: &ModuleTable,
    cache: &mut UnwindCache,
    stack_range: Option<(u64, u64)>,
    reported_pdata_errors: &mut HashSet<u64>,
    job: &Job,
) -> Result<StepOutcome> {
    job.check()?;
    let mut diagnostics = Vec::new();
    let mut func_begin_rva = None;
    let mut root_begin_rva = None;

    match state {
        CpuState::X64(x64) => {
            // 1. Primary: x64 PE .pdata (RUNTIME_FUNCTION) + UNWIND_INFO.
            if let Some(m) = module {
                let pdata = cache.module_pdata(reader, m).clone();
                match pdata {
                    CachedPdata::Present(ref pe) if pe.machine == 0x8664 => {
                        let rva = u32::try_from(lookup_ip.saturating_sub(m.base)).ok();
                        let fallback_rva = u32::try_from(x64.rip.saturating_sub(m.base)).ok();
                        match lookup_x64_runtime_function(reader, pe, rva, fallback_rva, job) {
                            Ok(Some(hit)) => {
                                func_begin_rva = Some(hit.func.begin);
                                let mut root_begin = hit.root_begin;
                                let unwound_res = unwind_x64_function(
                                    x64,
                                    reader,
                                    pe,
                                    &hit.func,
                                    hit.is_indirect,
                                    hit.effective_rva,
                                    is_context_frame,
                                    &mut root_begin,
                                    job,
                                );
                                match unwound_res {
                                    Ok(unwound) => {
                                        root_begin_rva = Some(root_begin);
                                        if unwound.state.rip == 0 {
                                            return Ok(StepOutcome {
                                                next: None,
                                                func_begin_rva,
                                                root_begin_rva,
                                                clean_end: true,
                                                diagnostics,
                                            });
                                        }
                                        return Ok(StepOutcome {
                                            next: Some(NextStep {
                                                state: CpuState::X64(Box::new(unwound.state)),
                                                trust: FrameTrust::UnwindInfo,
                                                machframe: unwound.machframe,
                                            }),
                                            func_begin_rva,
                                            root_begin_rva,
                                            clean_end: false,
                                            diagnostics,
                                        });
                                    }
                                    Err(err) => {
                                        job.check()?;
                                        if root_begin == hit.func.begin
                                            && let Ok(resolved_root) = follow_x64_chain_root(
                                                reader,
                                                pe,
                                                hit.func.unwind_data,
                                                root_begin,
                                                job,
                                            )
                                        {
                                            root_begin = resolved_root;
                                        }
                                        root_begin_rva = Some(root_begin);
                                        diagnostics.push(format!(
                                            "x64 UNWIND_INFO 展开失败 ({} @ {:#x}): {err:#}",
                                            m.name, x64.rip
                                        ));
                                    }
                                }
                            }
                            Ok(None) => {
                                // Windows x64 ABI: a frame-0 function with no .pdata entry inside
                                // a module that has a valid .pdata directory is a frameless leaf
                                // whose return address sits at [RSP] with all non-volatile regs intact.
                                if is_context_frame {
                                    match unwind_x64_leaf(x64, reader, stack_range) {
                                        Ok(None) => {
                                            return Ok(StepOutcome {
                                                next: None,
                                                func_begin_rva,
                                                root_begin_rva,
                                                clean_end: true,
                                                diagnostics,
                                            });
                                        }
                                        Ok(Some(next_x64)) => {
                                            return Ok(StepOutcome {
                                                next: Some(NextStep {
                                                    state: CpuState::X64(Box::new(next_x64)),
                                                    trust: FrameTrust::UnwindInfo,
                                                    machframe: false,
                                                }),
                                                func_begin_rva,
                                                root_begin_rva,
                                                clean_end: false,
                                                diagnostics,
                                            });
                                        }
                                        Err(err) => {
                                            diagnostics.push(format!(
                                                "x64 无 .pdata 叶子函数展开失败 ({} @ {:#x}): {err:#}",
                                                m.name, x64.rip
                                            ));
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                job.check()?;
                                diagnostics
                                    .push(format!("模块 {} .pdata 检索失败: {err:#}", m.name));
                            }
                        }
                    }
                    CachedPdata::Present(ref pe) => {
                        diagnostics.push(format!(
                            "模块 {} PE 机器类型 {:#x} 与 x64 不匹配",
                            m.name, pe.machine
                        ));
                    }
                    CachedPdata::Unreadable(reason) => {
                        if reported_pdata_errors.insert(m.base) {
                            diagnostics.push(reason);
                        }
                    }
                    CachedPdata::NoDirectory => {}
                }
            }

            // 2. Fallback: x64 RBP frame pointer chain.
            if let Some(res) =
                try_x64_frame_pointer(x64, reader, modules, stack_range, &mut diagnostics)
            {
                return Ok(StepOutcome {
                    next: res.0,
                    func_begin_rva,
                    root_begin_rva,
                    clean_end: res.1,
                    diagnostics,
                });
            }

            // 3. Fallback: bounded stack scan.
            let scan = scan_stack_fallback(
                Architecture::X64,
                x64.rsp,
                reader,
                modules,
                cache,
                stack_range,
                job,
                &mut diagnostics,
            )?;
            Ok(StepOutcome {
                next: scan,
                func_begin_rva,
                root_begin_rva,
                clean_end: false,
                diagnostics,
            })
        }
        CpuState::Arm64(arm) => {
            // 1. Primary: ARM64 PE .pdata (packed or extended .xdata).
            if let Some(m) = module {
                let pdata = cache.module_pdata(reader, m).clone();
                match pdata {
                    CachedPdata::Present(ref pe) if pe.machine == 0xaa64 => {
                        let rva = u32::try_from(lookup_ip.saturating_sub(m.base)).ok();
                        let fallback_rva = u32::try_from(arm.pc.saturating_sub(m.base)).ok();
                        match lookup_arm64_runtime_function(reader, pe, rva, fallback_rva, job) {
                            Ok(Some((func, effective_rva))) => {
                                func_begin_rva = Some(func.begin);
                                root_begin_rva = Some(func.begin);
                                match unwind_arm64_function(
                                    arm,
                                    reader,
                                    pe,
                                    &func,
                                    effective_rva,
                                    is_context_frame,
                                    job,
                                ) {
                                    Ok(next_arm) => {
                                        if next_arm.pc == 0 {
                                            return Ok(StepOutcome {
                                                next: None,
                                                func_begin_rva,
                                                root_begin_rva,
                                                clean_end: true,
                                                diagnostics,
                                            });
                                        }
                                        return Ok(StepOutcome {
                                            next: Some(NextStep {
                                                state: CpuState::Arm64(Box::new(next_arm)),
                                                trust: FrameTrust::UnwindInfo,
                                                machframe: false,
                                            }),
                                            func_begin_rva,
                                            root_begin_rva,
                                            clean_end: false,
                                            diagnostics,
                                        });
                                    }
                                    Err(err) => {
                                        job.check()?;
                                        diagnostics.push(format!(
                                            "ARM64 .pdata/.xdata 展开失败 ({} @ {:#x}): {err:#}",
                                            m.name, arm.pc
                                        ));
                                    }
                                }
                            }
                            Ok(None) => {
                                // Windows ARM64 ABI: a frame-0 function with no .pdata entry inside
                                // a module with valid .pdata is a frameless leaf whose caller PC is in LR.
                                if is_context_frame {
                                    match unwind_arm64_leaf(arm, modules) {
                                        Ok(next_arm) => {
                                            return Ok(StepOutcome {
                                                next: Some(NextStep {
                                                    state: CpuState::Arm64(Box::new(next_arm)),
                                                    trust: FrameTrust::UnwindInfo,
                                                    machframe: false,
                                                }),
                                                func_begin_rva,
                                                root_begin_rva,
                                                clean_end: false,
                                                diagnostics,
                                            });
                                        }
                                        Err(err) => {
                                            diagnostics.push(format!(
                                                "ARM64 无 .pdata 叶子函数展开失败 ({} @ {:#x}): {err:#}",
                                                m.name, arm.pc
                                            ));
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                job.check()?;
                                diagnostics.push(format!(
                                    "模块 {} ARM64 .pdata 检索失败: {err:#}",
                                    m.name
                                ));
                            }
                        }
                    }
                    CachedPdata::Present(ref pe) => {
                        diagnostics.push(format!(
                            "模块 {} PE 机器类型 {:#x} 与 ARM64 不匹配",
                            m.name, pe.machine
                        ));
                    }
                    CachedPdata::Unreadable(reason) => {
                        if reported_pdata_errors.insert(m.base) {
                            diagnostics.push(reason);
                        }
                    }
                    CachedPdata::NoDirectory => {}
                }
            }

            // 2. Fallback: ARM64 X29/FP frame chain.
            if let Some(res) =
                try_arm64_frame_pointer(arm, reader, modules, stack_range, &mut diagnostics)
            {
                return Ok(StepOutcome {
                    next: res.0,
                    func_begin_rva,
                    root_begin_rva,
                    clean_end: res.1,
                    diagnostics,
                });
            }

            // 3. Fallback: bounded stack scan.
            let scan = scan_stack_fallback(
                Architecture::Arm64,
                arm.sp,
                reader,
                modules,
                cache,
                stack_range,
                job,
                &mut diagnostics,
            )?;
            Ok(StepOutcome {
                next: scan,
                func_begin_rva,
                root_begin_rva,
                clean_end: false,
                diagnostics,
            })
        }
        CpuState::X86(x86) => {
            // 1. Primary on x86: EBP frame pointer chain.
            if let Some(res) =
                try_x86_frame_pointer(x86, reader, modules, stack_range, &mut diagnostics)
            {
                return Ok(StepOutcome {
                    next: res.0,
                    func_begin_rva,
                    root_begin_rva,
                    clean_end: res.1,
                    diagnostics,
                });
            }

            // 2. Fallback: bounded heuristic stack scan.
            let scan = scan_stack_fallback(
                Architecture::X86,
                u64::from(x86.esp),
                reader,
                modules,
                cache,
                stack_range,
                job,
                &mut diagnostics,
            )?;
            Ok(StepOutcome {
                next: scan,
                func_begin_rva,
                root_begin_rva,
                clean_end: false,
                diagnostics,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// x64 PE .pdata (RUNTIME_FUNCTION) & UNWIND_INFO / UNWIND_CODE engine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct RuntimeFunctionX64 {
    begin: u32,
    end: u32,
    unwind_data: u32,
}

fn read_x64_runtime_function_at(
    reader: &dyn MemoryReader,
    pe: &PePdata,
    rva: u32,
) -> Result<RuntimeFunctionX64> {
    let end_rva = rva.checked_add(12).context("RUNTIME_FUNCTION RVA 溢出")?;
    ensure!(end_rva <= pe.image_size, "RUNTIME_FUNCTION 超出映像范围");
    let mut raw = [0u8; 12];
    reader.read_bytes(add(pe.base, u64::from(rva))?, &mut raw)?;
    let begin = le_u32(&raw, 0).context("RUNTIME_FUNCTION.BeginAddress 无效")?;
    let end = le_u32(&raw, 4).context("RUNTIME_FUNCTION.EndAddress 无效")?;
    let unwind_data = le_u32(&raw, 8).context("RUNTIME_FUNCTION.UnwindData 无效")?;
    ensure!(
        begin < end && end <= pe.image_size,
        "损坏的 RUNTIME_FUNCTION 范围 ({begin:#x}..{end:#x})"
    );
    Ok(RuntimeFunctionX64 {
        begin,
        end,
        unwind_data,
    })
}

fn resolve_x64_indirection(
    reader: &dyn MemoryReader,
    pe: &PePdata,
    mut func: RuntimeFunctionX64,
    job: &Job,
) -> Result<(RuntimeFunctionX64, bool, u32)> {
    let mut visited = HashSet::new();
    let mut is_indirect = false;
    let mut root_begin = func.begin;
    for _ in 0..MAX_INDIRECT_DEPTH {
        job.check()?;
        if func.unwind_data & 1 == 0 {
            return Ok((func, is_indirect, root_begin));
        }
        let target_rva = func.unwind_data & !1;
        ensure!(
            visited.insert(target_rva),
            "RUNTIME_FUNCTION 间接重定向循环 @ {target_rva:#x}"
        );
        let chained = read_x64_runtime_function_at(reader, pe, target_rva)?;
        func.unwind_data = chained.unwind_data;
        root_begin = chained.begin;
        is_indirect = true;
    }
    bail!("RUNTIME_FUNCTION 间接重定向深度超限")
}

struct X64LookupHit {
    func: RuntimeFunctionX64,
    is_indirect: bool,
    root_begin: u32,
    effective_rva: u32,
}

fn binary_search_x64_pdata(
    reader: &dyn MemoryReader,
    pe: &PePdata,
    rva: u32,
    job: &Job,
) -> Result<Option<(RuntimeFunctionX64, bool, u32)>> {
    let count = pe.pdata_size / 12;
    if count == 0 {
        return Ok(None);
    }
    let mut low = 0u32;
    let mut high = count;
    while low < high {
        job.check()?;
        let mid = low + (high - low) / 2;
        let entry_rva = pe
            .pdata_rva
            .checked_add(mid.checked_mul(12).context(".pdata 索引溢出")?)
            .context(".pdata 地址溢出")?;
        let func = read_x64_runtime_function_at(reader, pe, entry_rva)?;
        if rva < func.begin {
            high = mid;
        } else if rva >= func.end {
            low = mid + 1;
        } else {
            return Ok(Some(resolve_x64_indirection(reader, pe, func, job)?));
        }
    }
    Ok(None)
}

fn lookup_x64_runtime_function(
    reader: &dyn MemoryReader,
    pe: &PePdata,
    primary_rva: Option<u32>,
    fallback_rva: Option<u32>,
    job: &Job,
) -> Result<Option<X64LookupHit>> {
    if let Some(rva) = primary_rva
        && let Some((func, is_indirect, root_begin)) =
            binary_search_x64_pdata(reader, pe, rva, job)?
    {
        return Ok(Some(X64LookupHit {
            func,
            is_indirect,
            root_begin,
            effective_rva: rva,
        }));
    }
    if fallback_rva != primary_rva
        && let Some(rva) = fallback_rva
        && let Some((func, is_indirect, root_begin)) =
            binary_search_x64_pdata(reader, pe, rva, job)?
    {
        return Ok(Some(X64LookupHit {
            func,
            is_indirect,
            root_begin,
            effective_rva: rva,
        }));
    }
    Ok(None)
}

fn unwind_x64_leaf(
    x64: &X64State,
    reader: &dyn MemoryReader,
    stack_range: Option<(u64, u64)>,
) -> Result<Option<X64State>> {
    if let Some((low, high)) = stack_range {
        ensure!(
            x64.rsp >= low && x64.rsp.checked_add(8).is_some_and(|e| e <= high),
            "x64 叶子函数栈指针 {:#x} 超出已保存栈范围 ({low:#x}..{high:#x})",
            x64.rsp
        );
    }
    let caller_rip = reader.read_u64(x64.rsp)?;
    ensure!(
        caller_rip == 0 || canonical_x64(caller_rip),
        "x64 叶子函数返回地址非规范 ({caller_rip:#x})"
    );
    if caller_rip == 0 {
        return Ok(None);
    }
    let caller_rsp = x64
        .rsp
        .checked_add(8)
        .context("x64 叶子函数返回地址弹出后 RSP 溢出")?;
    let mut next = x64.clone();
    next.rip = caller_rip;
    next.set_rsp(caller_rsp);
    Ok(Some(next))
}

/// Follow `UNW_FLAG_CHAININFO` headers in PE memory without reading the stack,
/// so even a frame whose stack page is missing still attributes to its primary function symbol.
fn follow_x64_chain_root(
    reader: &dyn MemoryReader,
    pe: &PePdata,
    mut current_info_rva: u32,
    mut root_begin: u32,
    job: &Job,
) -> Result<u32> {
    let mut seen = HashSet::new();
    for _ in 0..MAX_CHAIN_DEPTH {
        job.check()?;
        if !current_info_rva.is_multiple_of(4) || !seen.insert(current_info_rva) {
            break;
        }
        if current_info_rva
            .checked_add(4)
            .is_none_or(|end| end > pe.image_size)
        {
            break;
        }
        let mut hdr = [0u8; 4];
        reader.read_bytes(add(pe.base, u64::from(current_info_rva))?, &mut hdr)?;
        let flags = (hdr[0] >> 3) & 0x1f;
        let code_count = usize::from(hdr[2]);
        if flags & 0x04 == 0 {
            break;
        }
        let aligned_slots = (code_count + 1) & !1;
        let Some(chain_rva) = current_info_rva
            .checked_add(4)
            .and_then(|v| v.checked_add(u32::try_from(aligned_slots * 2).ok()?))
        else {
            break;
        };
        let chained = read_x64_runtime_function_at(reader, pe, chain_rva)?;
        let (resolved, _, chained_root) = resolve_x64_indirection(reader, pe, chained, job)?;
        root_begin = chained_root;
        current_info_rva = resolved.unwind_data;
    }
    Ok(root_begin)
}

struct X64UnwindResult {
    state: X64State,
    machframe: bool,
}

fn x64_unwind_code_slots(op: u8, info: u8) -> Result<usize> {
    match op {
        0 => Ok(1), // UWOP_PUSH_NONVOL
        1 => match info {
            0 => Ok(2), // UWOP_ALLOC_LARGE (scaled 16-bit)
            1 => Ok(3), // UWOP_ALLOC_LARGE (unscaled 32-bit)
            _ => bail!("UWOP_ALLOC_LARGE info 无效: {info}"),
        },
        2 => Ok(1),  // UWOP_ALLOC_SMALL
        3 => Ok(1),  // UWOP_SET_FPREG
        4 => Ok(2),  // UWOP_SAVE_NONVOL
        5 => Ok(3),  // UWOP_SAVE_NONVOL_FAR
        6 => Ok(1),  // UWOP_EPILOG (v2)
        7 => Ok(3),  // UWOP_SPARE_CODE (v2)
        8 => Ok(2),  // UWOP_SAVE_XMM128
        9 => Ok(3),  // UWOP_SAVE_XMM128_FAR
        10 => Ok(1), // UWOP_PUSH_MACHFRAME
        _ => bail!("未知 x64 UNWIND_CODE opcode: {op}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn unwind_x64_function(
    state: &X64State,
    reader: &dyn MemoryReader,
    pe: &PePdata,
    func: &RuntimeFunctionX64,
    is_indirect: bool,
    effective_rva: u32,
    is_context_frame: bool,
    root_begin_rva: &mut u32,
    job: &Job,
) -> Result<X64UnwindResult> {
    let mut regs = state.clone();
    let mut rsp = regs.rsp;
    let mut machframe = false;
    let offset_in_func = effective_rva.saturating_sub(func.begin);
    let mut current_info_rva = func.unwind_data;
    let mut seen_infos = HashSet::new();

    for depth in 0..MAX_CHAIN_DEPTH {
        job.check()?;
        ensure!(
            current_info_rva.is_multiple_of(4),
            "UNWIND_INFO 未按 4 字节对齐 @ {current_info_rva:#x}"
        );
        ensure!(
            seen_infos.insert(current_info_rva),
            "UNWIND_INFO 链式展开存在循环 @ {current_info_rva:#x}"
        );
        ensure!(
            current_info_rva
                .checked_add(4)
                .is_some_and(|end| end <= pe.image_size),
            "UNWIND_INFO 头部超出映像 @ {current_info_rva:#x}"
        );
        let mut hdr = [0u8; 4];
        reader.read_bytes(add(pe.base, u64::from(current_info_rva))?, &mut hdr)?;
        let [b0, b1, b2, b3] = hdr;
        let version = b0 & 0x07;
        let flags = (b0 >> 3) & 0x1f;
        let _prolog_size = b1;
        let code_count = usize::from(b2);
        let frame_reg = usize::from(b3 & 0x0f);
        let frame_offset = u64::from((b3 >> 4) & 0x0f) * 16;
        ensure!(
            version == 1 || version == 2,
            "不支持的 x64 UNWIND_INFO 版本: {version}"
        );

        let codes_bytes_len = code_count * 2;
        ensure!(
            current_info_rva
                .checked_add(4)
                .and_then(|v| v.checked_add(u32::try_from(codes_bytes_len).ok()?))
                .is_some_and(|end| end <= pe.image_size),
            "UNWIND_CODE 数组超出映像 @ {current_info_rva:#x}"
        );
        let mut codes = vec![0u8; codes_bytes_len];
        if !codes.is_empty() {
            reader.read_bytes(add(pe.base, u64::from(current_info_rva) + 4)?, &mut codes)?;
        }

        // Pre-scan to see whether an executable UWOP_SET_FPREG establishes the frame base
        // for UWOP_SAVE_NONVOL / UWOP_SAVE_NONVOL_FAR in this UNWIND_INFO.
        // Indirect RUNTIME_FUNCTION entries point from secondary cold fragments to the
        // primary prolog, which has already fully executed (skip mid-prolog filtering).
        let skip_prolog_filter = depth > 0 || !is_context_frame || is_indirect;
        let mut set_fpreg_executes = false;
        let mut scan_idx = 0usize;
        while scan_idx < code_count {
            let code_off = *codes.at(scan_idx * 2)?;
            let op_info = *codes.at(scan_idx * 2 + 1)?;
            let op = op_info & 0x0f;
            let info = op_info >> 4;
            let slots = x64_unwind_code_slots(op, info)?;
            ensure!(scan_idx + slots <= code_count, "UNWIND_CODE 槽位截断");
            let executes = skip_prolog_filter || u32::from(code_off) <= offset_in_func;
            if op == 3 && executes {
                set_fpreg_executes = true;
            }
            scan_idx += slots;
        }

        let use_frame_reg = frame_reg != 0
            && (set_fpreg_executes
                || (flags & 0x04 != 0)
                || depth > 0
                || !is_context_frame
                || is_indirect);
        let establisher_frame = if use_frame_reg {
            let fp_val = regs
                .reg(frame_reg)
                .with_context(|| format!("UNWIND_INFO 帧寄存器 r{frame_reg} 在上下文中缺失"))?;
            fp_val
                .checked_sub(frame_offset)
                .context("UNWIND_INFO FrameOffset 下溢")?
        } else {
            rsp
        };

        let mut idx = 0usize;
        while idx < code_count {
            job.check()?;
            let code_off = *codes.at(idx * 2)?;
            let op_info = *codes.at(idx * 2 + 1)?;
            let op = op_info & 0x0f;
            let info = op_info >> 4;
            let slots = x64_unwind_code_slots(op, info)?;
            let executes = skip_prolog_filter || u32::from(code_off) <= offset_in_func;
            if executes {
                match op {
                    0 => {
                        // UWOP_PUSH_NONVOL
                        let val = reader.read_u64(rsp)?;
                        regs.set_reg(usize::from(info), val);
                        rsp = rsp.checked_add(8).context("UWOP_PUSH_NONVOL RSP 溢出")?;
                    }
                    1 => {
                        // UWOP_ALLOC_LARGE
                        let alloc = if info == 0 {
                            let scaled = le_u16(&codes, (idx + 1) * 2)
                                .context("UWOP_ALLOC_LARGE(0) 截断")?;
                            u64::from(scaled) * 8
                        } else {
                            let raw = le_u32(&codes, (idx + 1) * 2)
                                .context("UWOP_ALLOC_LARGE(1) 截断")?;
                            u64::from(raw)
                        };
                        rsp = rsp
                            .checked_add(alloc)
                            .context("UWOP_ALLOC_LARGE RSP 溢出")?;
                    }
                    2 => {
                        // UWOP_ALLOC_SMALL
                        let alloc = u64::from(info) * 8 + 8;
                        rsp = rsp
                            .checked_add(alloc)
                            .context("UWOP_ALLOC_SMALL RSP 溢出")?;
                    }
                    3 => {
                        // UWOP_SET_FPREG
                        ensure!(frame_reg != 0, "UWOP_SET_FPREG 未指定 FrameRegister");
                        rsp = establisher_frame;
                    }
                    4 => {
                        // UWOP_SAVE_NONVOL
                        let scaled =
                            le_u16(&codes, (idx + 1) * 2).context("UWOP_SAVE_NONVOL 截断")?;
                        let slot_addr = establisher_frame
                            .checked_add(u64::from(scaled) * 8)
                            .context("UWOP_SAVE_NONVOL 偏移溢出")?;
                        let val = reader.read_u64(slot_addr)?;
                        regs.set_reg(usize::from(info), val);
                    }
                    5 => {
                        // UWOP_SAVE_NONVOL_FAR
                        let raw =
                            le_u32(&codes, (idx + 1) * 2).context("UWOP_SAVE_NONVOL_FAR 截断")?;
                        let slot_addr = establisher_frame
                            .checked_add(u64::from(raw))
                            .context("UWOP_SAVE_NONVOL_FAR 偏移溢出")?;
                        let val = reader.read_u64(slot_addr)?;
                        regs.set_reg(usize::from(info), val);
                    }
                    6..=9 => {
                        // UWOP_EPILOG, UWOP_SPARE_CODE, UWOP_SAVE_XMM128, UWOP_SAVE_XMM128_FAR: skip.
                    }
                    10 => {
                        // UWOP_PUSH_MACHFRAME
                        ensure!(info <= 1, "UWOP_PUSH_MACHFRAME info 无效: {info}");
                        let base = rsp
                            .checked_add(if info == 1 { 8 } else { 0 })
                            .context("UWOP_PUSH_MACHFRAME 地址溢出")?;
                        let mach_rip = reader.read_u64(base)?;
                        let mach_rsp = reader
                            .read_u64(base.checked_add(24).context("MACHFRAME RSP 偏移溢出")?)?;
                        ensure!(
                            mach_rip == 0 || canonical_x64(mach_rip),
                            "UWOP_PUSH_MACHFRAME 恢复了非规范 RIP ({mach_rip:#x})"
                        );
                        ensure!(
                            mach_rsp == 0 || canonical_x64(mach_rsp),
                            "UWOP_PUSH_MACHFRAME 恢复了非规范 RSP ({mach_rsp:#x})"
                        );
                        regs.rip = mach_rip;
                        rsp = mach_rsp;
                        machframe = true;
                    }
                    _ => bail!("未知 x64 UNWIND_CODE opcode: {op}"),
                }
            }
            idx += slots;
        }

        // UNW_FLAG_CHAININFO (0x4): follow chained parent RUNTIME_FUNCTION after even-aligned codes.
        if flags & 0x04 != 0 {
            let aligned_slots = (code_count + 1) & !1;
            let chain_rva = current_info_rva
                .checked_add(4)
                .and_then(|v| v.checked_add(u32::try_from(aligned_slots * 2).ok()?))
                .context("CHAININFO 偏移溢出")?;
            let chained = read_x64_runtime_function_at(reader, pe, chain_rva)?;
            let (resolved, _, chained_root) = resolve_x64_indirection(reader, pe, chained, job)?;
            *root_begin_rva = chained_root;
            current_info_rva = resolved.unwind_data;
            ensure!(
                depth + 1 < MAX_CHAIN_DEPTH,
                "UNWIND_INFO 链式展开超过最大深度 ({MAX_CHAIN_DEPTH})"
            );
        } else {
            break;
        }
    }

    if machframe {
        regs.set_rsp(rsp);
        return Ok(X64UnwindResult {
            state: regs,
            machframe: true,
        });
    }

    let caller_rip = reader.read_u64(rsp)?;
    let caller_rsp = rsp.checked_add(8).context("返回地址弹出后 RSP 溢出")?;
    ensure!(
        caller_rip == 0 || canonical_x64(caller_rip),
        "UNWIND_INFO 恢复了非规范 RIP ({caller_rip:#x})"
    );
    regs.rip = caller_rip;
    regs.set_rsp(caller_rsp);
    Ok(X64UnwindResult {
        state: regs,
        machframe: false,
    })
}

fn canonical_x64(addr: u64) -> bool {
    (addr >> 47) == 0 || (addr >> 47) == 0x1ffff
}

fn canonical_arm64(addr: u64) -> bool {
    (addr >> 48) == 0 || (addr >> 48) == 0xffff
}

fn strip_arm64_pac(addr: u64) -> u64 {
    if addr & (1u64 << 55) != 0 {
        addr | 0xffff_0000_0000_0000
    } else {
        addr & 0x0000_ffff_ffff_ffff
    }
}

// ---------------------------------------------------------------------------
// ARM64 PE .pdata (packed & extended .xdata) engine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct RuntimeFunctionArm64 {
    begin: u32,
    end: u32,
    unwind_data: u32,
}

fn read_arm64_runtime_function_at(
    reader: &dyn MemoryReader,
    pe: &PePdata,
    rva: u32,
) -> Result<RuntimeFunctionArm64> {
    let end_rva = rva
        .checked_add(8)
        .context("ARM64 RUNTIME_FUNCTION RVA 溢出")?;
    ensure!(end_rva <= pe.image_size, "ARM64 RUNTIME_FUNCTION 超出映像");
    let mut raw = [0u8; 8];
    reader.read_bytes(add(pe.base, u64::from(rva))?, &mut raw)?;
    let begin = le_u32(&raw, 0).context("ARM64 BeginAddress 无效")?;
    let unwind_data = le_u32(&raw, 4).context("ARM64 UnwindData 无效")?;
    let flag = unwind_data & 0x3;
    let func_len = match flag {
        1 | 2 => ((unwind_data >> 2) & 0x7ff) * 4,
        0 => {
            ensure!(
                unwind_data
                    .checked_add(4)
                    .is_some_and(|e| e <= pe.image_size),
                "ARM64 .xdata 头部超出映像"
            );
            let w0 = reader.read_u32(add(pe.base, u64::from(unwind_data))?)?;
            (w0 & 0x3ffff) * 4
        }
        _ => bail!("ARM64 .pdata flag 无效: {flag}"),
    };
    let end = begin
        .checked_add(func_len)
        .context("ARM64 RUNTIME_FUNCTION EndAddress 溢出")?;
    ensure!(
        func_len > 0 && end <= pe.image_size,
        "损坏的 ARM64 RUNTIME_FUNCTION 范围 ({begin:#x}..{end:#x})"
    );
    Ok(RuntimeFunctionArm64 {
        begin,
        end,
        unwind_data,
    })
}

fn binary_search_arm64_pdata(
    reader: &dyn MemoryReader,
    pe: &PePdata,
    rva: u32,
    job: &Job,
) -> Result<Option<RuntimeFunctionArm64>> {
    let count = pe.pdata_size / 8;
    if count == 0 {
        return Ok(None);
    }
    let mut low = 0u32;
    let mut high = count;
    while low < high {
        job.check()?;
        let mid = low + (high - low) / 2;
        let entry_rva = pe
            .pdata_rva
            .checked_add(mid.checked_mul(8).context("ARM64 .pdata 索引溢出")?)
            .context("ARM64 .pdata 地址溢出")?;
        let func = read_arm64_runtime_function_at(reader, pe, entry_rva)?;
        if rva < func.begin {
            high = mid;
        } else if rva >= func.end {
            low = mid + 1;
        } else {
            return Ok(Some(func));
        }
    }
    Ok(None)
}

fn lookup_arm64_runtime_function(
    reader: &dyn MemoryReader,
    pe: &PePdata,
    primary_rva: Option<u32>,
    fallback_rva: Option<u32>,
    job: &Job,
) -> Result<Option<(RuntimeFunctionArm64, u32)>> {
    if let Some(rva) = primary_rva
        && let Some(func) = binary_search_arm64_pdata(reader, pe, rva, job)?
    {
        return Ok(Some((func, rva)));
    }
    if fallback_rva != primary_rva
        && let Some(rva) = fallback_rva
        && let Some(func) = binary_search_arm64_pdata(reader, pe, rva, job)?
    {
        return Ok(Some((func, rva)));
    }
    Ok(None)
}

fn unwind_arm64_leaf(arm: &Arm64State, modules: &ModuleTable) -> Result<Arm64State> {
    let raw_lr = arm.lr().context("ARM64 叶子函数上下文缺少 LR")?;
    let caller_pc = if canonical_arm64(raw_lr) {
        raw_lr
    } else {
        let stripped = strip_arm64_pac(raw_lr);
        if modules.find(stripped.saturating_sub(1)).is_some() {
            stripped
        } else {
            raw_lr
        }
    };
    ensure!(
        caller_pc != 0 && caller_pc != arm.pc && canonical_arm64(caller_pc),
        "ARM64 叶子函数 LR 无效 ({raw_lr:#x})"
    );
    let mut next = arm.clone();
    next.clear_reg(30);
    next.pc = caller_pc;
    next.sp = arm.sp;
    Ok(next)
}

fn unwind_arm64_function(
    state: &Arm64State,
    reader: &dyn MemoryReader,
    pe: &PePdata,
    func: &RuntimeFunctionArm64,
    effective_rva: u32,
    is_context_frame: bool,
    job: &Job,
) -> Result<Arm64State> {
    let flag = func.unwind_data & 0x3;
    match flag {
        1 | 2 => unwind_arm64_packed(state, reader, func.unwind_data, is_context_frame, job),
        0 => unwind_arm64_xdata(
            state,
            reader,
            pe,
            func,
            effective_rva,
            is_context_frame,
            job,
        ),
        _ => bail!("ARM64 .pdata flag 无效: {flag}"),
    }
}

fn unwind_arm64_packed(
    state: &Arm64State,
    reader: &dyn MemoryReader,
    unwind_data: u32,
    is_context_frame: bool,
    job: &Job,
) -> Result<Arm64State> {
    job.check()?;
    let reg_f = (unwind_data >> 13) & 0x7;
    let reg_i = (unwind_data >> 16) & 0xf;
    let h = ((unwind_data >> 20) & 0x1) != 0;
    let cr = (unwind_data >> 21) & 0x3;
    let frame_size = u64::from((unwind_data >> 23) & 0x1ff) * 16;

    ensure!(reg_i <= 10, "ARM64 打包展开码 RegI 越界: {reg_i}");
    let int_sz = u64::from(reg_i) * 8;
    let fp_sz = if reg_f == 0 {
        0
    } else {
        u64::from(reg_f + 1) * 8
    };
    let home_sz = if h { 64u64 } else { 0 };
    let lr_in_save = if cr == 1 { 8u64 } else { 0 };
    let reg_save_sz = (int_sz + fp_sz + lr_in_save).div_ceil(16) * 16;
    let fp_lr_sz = if cr == 2 || cr == 3 { 16u64 } else { 0 };
    ensure!(
        reg_save_sz
            .checked_add(home_sz)
            .and_then(|v| v.checked_add(fp_lr_sz))
            .is_some_and(|need| need <= frame_size),
        "ARM64 打包展开码栈帧尺寸不足 (frame={frame_size:#x})"
    );

    let mut next = state.clone();
    let sp = state.sp;
    let save_base = sp
        .checked_add(frame_size)
        .and_then(|v| v.checked_sub(home_sz))
        .and_then(|v| v.checked_sub(reg_save_sz))
        .context("ARM64 寄存器保存区地址计算溢出")?;

    // Restore non-volatile integer registers X19..X(18 + reg_i).
    for i in 0..usize::try_from(reg_i)? {
        job.check()?;
        let val = reader.read_u64(add(save_base, (i as u64) * 8)?)?;
        next.set_reg(19 + i, val);
    }

    let caller_pc = match cr {
        0 => {
            ensure!(
                is_context_frame,
                "ARM64 非首帧打包展开码 CR=0 无保存 LR，拒绝复用残留 LR"
            );
            state.lr().context("ARM64 叶子函数上下文缺少 LR")?
        }
        1 => reader.read_u64(add(save_base, int_sz)?)?,
        2 | 3 => {
            let saved_fp = reader.read_u64(sp)?;
            let mut saved_lr = reader.read_u64(add(sp, 8)?)?;
            if cr == 2 {
                saved_lr = strip_arm64_pac(saved_lr);
            }
            next.set_reg(29, saved_fp);
            saved_lr
        }
        _ => bail!("ARM64 打包展开码 CR 无效: {cr}"),
    };
    let caller_sp = sp
        .checked_add(frame_size)
        .context("ARM64 打包展开码 SP 溢出")?;
    ensure!(
        caller_pc == 0 || canonical_arm64(caller_pc),
        "ARM64 打包展开码恢复了非规范 PC ({caller_pc:#x})"
    );
    next.clear_reg(30);
    next.pc = caller_pc;
    next.sp = caller_sp;
    Ok(next)
}

fn arm64_xdata_code_len(bytes: &[u8], idx: usize) -> Result<usize> {
    let b0 = *bytes.at(idx)?;
    let len = match b0 {
        0x00..=0xbf => 1,
        0xc0..=0xdf => 2,
        0xe0 => 4,
        0xe1 => 1,
        0xe2 => 2,
        0xe3..=0xe6 => 1,
        0xe7 => 3,
        0xe8..=0xfb => 1,
        0xfc => 1, // pac_sign_lr
        _ => bail!("未知 ARM64 .xdata 展开码 {b0:#x}"),
    };
    ensure!(idx + len <= bytes.len(), "ARM64 .xdata 展开码截断");
    Ok(len)
}

fn unwind_arm64_xdata(
    state: &Arm64State,
    reader: &dyn MemoryReader,
    pe: &PePdata,
    func: &RuntimeFunctionArm64,
    effective_rva: u32,
    is_context_frame: bool,
    job: &Job,
) -> Result<Arm64State> {
    let xdata_rva = func.unwind_data;
    let w0 = reader.read_u32(add(pe.base, u64::from(xdata_rva))?)?;
    let vers = (w0 >> 18) & 0x3;
    ensure!(vers == 0, "不支持的 ARM64 .xdata 版本: {vers}");
    let single_epilog = ((w0 >> 21) & 0x1) != 0;
    let mut epilog_count = (w0 >> 22) & 0x1f;
    let mut code_words = (w0 >> 27) & 0x1f;
    let mut cursor = xdata_rva.checked_add(4).context("ARM64 .xdata 偏移溢出")?;
    if epilog_count == 0 && code_words == 0 {
        ensure!(
            cursor.checked_add(4).is_some_and(|e| e <= pe.image_size),
            "ARM64 .xdata 扩展头越界"
        );
        let w1 = reader.read_u32(add(pe.base, u64::from(cursor))?)?;
        epilog_count = w1 & 0xffff;
        code_words = (w1 >> 16) & 0xff;
        cursor = cursor.checked_add(4).context("ARM64 .xdata 偏移溢出")?;
    }
    if !single_epilog {
        let epilog_bytes = epilog_count
            .checked_mul(4)
            .context("ARM64 .xdata epilog 表溢出")?;
        cursor = cursor
            .checked_add(epilog_bytes)
            .context("ARM64 .xdata epilog 偏移溢出")?;
    }
    let code_bytes_len = usize::try_from(code_words)? * 4;
    ensure!(
        code_bytes_len <= 1024
            && cursor
                .checked_add(u32::try_from(code_bytes_len)?)
                .is_some_and(|e| e <= pe.image_size),
        "ARM64 .xdata 字节码越界"
    );
    let mut bytes = vec![0u8; code_bytes_len];
    if !bytes.is_empty() {
        reader.read_bytes(add(pe.base, u64::from(cursor))?, &mut bytes)?;
    }

    // Parse prolog unwind codes up to the first `end` (0xe4) or `end_c` (0xe5).
    let mut ops = Vec::new();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let b0 = *bytes.at(idx)?;
        if b0 == 0xe4 || b0 == 0xe5 {
            break;
        }
        let len = arm64_xdata_code_len(&bytes, idx)?;
        ops.push((idx, len));
        idx += len;
    }

    // If frame 0 stopped inside the prolog, skip trailing prolog instructions not yet executed.
    let skip_ops = if is_context_frame {
        let inst_offset = usize::try_from(effective_rva.saturating_sub(func.begin) / 4)?;
        ops.len().saturating_sub(inst_offset)
    } else {
        0
    };

    let mut next = state.clone();
    let mut sp = state.sp;
    let mut lr_restored = false;
    let mut pac_signed = false;

    for &(op_idx, _len) in ops.iter().skip(skip_ops) {
        job.check()?;
        let b0 = *bytes.at(op_idx)?;
        match b0 {
            0x00..=0x1f => {
                // alloc_s: 16 * x
                sp = sp
                    .checked_add(u64::from(b0 & 0x1f) * 16)
                    .context("ARM64 alloc_s 溢出")?;
            }
            0x20..=0x3f => {
                // save_r19r20_x: pre-decrement save X19, X20
                let off = u64::from(b0 & 0x1f) * 8;
                next.set_reg(19, reader.read_u64(sp)?);
                next.set_reg(20, reader.read_u64(add(sp, 8)?)?);
                sp = sp.checked_add(off).context("ARM64 save_r19r20_x 溢出")?;
            }
            0x40..=0x7f => {
                // save_fplr: [sp + off*8]
                let off = u64::from(b0 & 0x3f) * 8;
                let base = add(sp, off)?;
                next.set_reg(29, reader.read_u64(base)?);
                next.set_reg(30, reader.read_u64(add(base, 8)?)?);
                lr_restored = true;
            }
            0x80..=0xbf => {
                // save_fplr_x: [sp], sp += (off + 1) * 8
                let off = (u64::from(b0 & 0x3f) + 1) * 8;
                next.set_reg(29, reader.read_u64(sp)?);
                next.set_reg(30, reader.read_u64(add(sp, 8)?)?);
                sp = sp.checked_add(off).context("ARM64 save_fplr_x 溢出")?;
                lr_restored = true;
            }
            0xc0..=0xc7 => {
                // alloc_m: 16 * ((b0 & 7) << 8 | b1)
                let b1 = *bytes.at(op_idx + 1)?;
                let size = (u64::from(b0 & 0x07) << 8 | u64::from(b1)) * 16;
                sp = sp.checked_add(size).context("ARM64 alloc_m 溢出")?;
            }
            0xc8..=0xcb => {
                // save_regp
                let b1 = *bytes.at(op_idx + 1)?;
                let reg = 19 + usize::from(((b0 & 0x03) << 2) | (b1 >> 6));
                ensure!(reg <= 29, "ARM64 save_regp 寄存器越界: X{reg}");
                let off = u64::from(b1 & 0x3f) * 8;
                let base = add(sp, off)?;
                next.set_reg(reg, reader.read_u64(base)?);
                next.set_reg(reg + 1, reader.read_u64(add(base, 8)?)?);
                if reg + 1 == 30 {
                    lr_restored = true;
                }
            }
            0xcc..=0xcf => {
                // save_regp_x
                let b1 = *bytes.at(op_idx + 1)?;
                let reg = 19 + usize::from(((b0 & 0x03) << 2) | (b1 >> 6));
                ensure!(reg <= 29, "ARM64 save_regp_x 寄存器越界: X{reg}");
                let off = (u64::from(b1 & 0x3f) + 1) * 8;
                next.set_reg(reg, reader.read_u64(sp)?);
                next.set_reg(reg + 1, reader.read_u64(add(sp, 8)?)?);
                sp = sp.checked_add(off).context("ARM64 save_regp_x 溢出")?;
                if reg + 1 == 30 {
                    lr_restored = true;
                }
            }
            0xd0..=0xd3 => {
                // save_reg
                let b1 = *bytes.at(op_idx + 1)?;
                let reg = 19 + usize::from(((b0 & 0x03) << 2) | (b1 >> 6));
                ensure!(reg <= 30, "ARM64 save_reg 寄存器越界: X{reg}");
                let off = u64::from(b1 & 0x3f) * 8;
                next.set_reg(reg, reader.read_u64(add(sp, off)?)?);
                if reg == 30 {
                    lr_restored = true;
                }
            }
            0xd4..=0xd5 => {
                // save_reg_x
                let b1 = *bytes.at(op_idx + 1)?;
                let reg = 19 + usize::from(((b0 & 0x01) << 3) | (b1 >> 5));
                ensure!(reg <= 30, "ARM64 save_reg_x 寄存器越界: X{reg}");
                let off = (u64::from(b1 & 0x1f) + 1) * 8;
                next.set_reg(reg, reader.read_u64(sp)?);
                sp = sp.checked_add(off).context("ARM64 save_reg_x 溢出")?;
                if reg == 30 {
                    lr_restored = true;
                }
            }
            0xd6..=0xd7 => {
                // save_lrpair
                let b1 = *bytes.at(op_idx + 1)?;
                let reg = 19 + 2 * usize::from(((b0 & 0x01) << 2) | (b1 >> 6));
                ensure!(reg <= 29, "ARM64 save_lrpair 寄存器越界: X{reg}");
                let off = u64::from(b1 & 0x3f) * 8;
                let base = add(sp, off)?;
                next.set_reg(reg, reader.read_u64(base)?);
                next.set_reg(30, reader.read_u64(add(base, 8)?)?);
                lr_restored = true;
            }
            0xd8..=0xd9 | 0xdc..=0xdd => {
                // save_fregp / save_freg: FP registers skipped.
            }
            0xda..=0xdb => {
                // save_fregp_x: adjust SP, skip FP regs.
                let b1 = *bytes.at(op_idx + 1)?;
                let off = (u64::from(b1 & 0x3f) + 1) * 8;
                sp = sp.checked_add(off).context("ARM64 save_fregp_x 溢出")?;
            }
            0xde => {
                // save_freg_x: adjust SP, skip FP reg.
                let b1 = *bytes.at(op_idx + 1)?;
                let off = (u64::from(b1 & 0x1f) + 1) * 8;
                sp = sp.checked_add(off).context("ARM64 save_freg_x 溢出")?;
            }
            0xe0 => {
                // alloc_l: 16 * 24-bit big-endian count
                let b1 = u64::from(*bytes.at(op_idx + 1)?);
                let b2 = u64::from(*bytes.at(op_idx + 2)?);
                let b3 = u64::from(*bytes.at(op_idx + 3)?);
                let size = ((b1 << 16) | (b2 << 8) | b3) * 16;
                sp = sp.checked_add(size).context("ARM64 alloc_l 溢出")?;
            }
            0xe1 => {
                // set_fp: mov x29, sp -> restore sp = x29
                sp = next.fp().context("ARM64 set_fp 缺少 FP(X29) 寄存器")?;
            }
            0xe2 => {
                // add_fp: add x29, sp, #imm*8 -> restore sp = x29 - imm*8
                let imm = u64::from(*bytes.at(op_idx + 1)?) * 8;
                let fp = next.fp().context("ARM64 add_fp 缺少 FP(X29) 寄存器")?;
                sp = fp.checked_sub(imm).context("ARM64 add_fp 下溢")?;
            }
            0xe3 => {
                // nop
            }
            0xfc => {
                pac_signed = true;
            }
            other => {
                bail!("暂不支持的 ARM64 .xdata 操作码 {other:#x}");
            }
        }
    }

    let mut caller_pc = if lr_restored {
        next.lr().context("ARM64 展开后 LR 缺失")?
    } else {
        ensure!(
            is_context_frame,
            "ARM64 非首帧 .xdata 未保存 LR，拒绝复用残留 LR"
        );
        state.lr().context("ARM64 上下文缺少 LR")?
    };
    if pac_signed && caller_pc != 0 {
        caller_pc = strip_arm64_pac(caller_pc);
    }
    ensure!(
        caller_pc == 0 || canonical_arm64(caller_pc),
        "ARM64 .xdata 恢复了非规范 PC ({caller_pc:#x})"
    );
    next.clear_reg(30);
    next.pc = caller_pc;
    next.sp = sp;
    Ok(next)
}

// ---------------------------------------------------------------------------
// Frame pointer chain unwinders (x64 RBP, ARM64 X29/FP, x86 EBP)
// ---------------------------------------------------------------------------

fn in_stack_bounds(addr: u64, sp: u64, stack_range: Option<(u64, u64)>) -> bool {
    if addr < sp || addr - sp > MAX_FRAME_SIZE {
        return false;
    }
    stack_range.is_none_or(|(low, high)| addr >= low && addr < high)
}

fn plausible_code_address(
    arch: Architecture,
    address: u64,
    modules: &ModuleTable,
    strict_module: bool,
) -> bool {
    if address == 0 {
        return false;
    }
    let valid_canonical = match arch {
        Architecture::X64 => canonical_x64(address),
        Architecture::Arm64 => canonical_arm64(address),
        Architecture::X86 => address <= u32::MAX as u64,
        Architecture::Auto => false,
    };
    if !valid_canonical {
        return false;
    }
    if let Some(m) = modules.find(address) {
        let rva = address - m.base;
        // Avoid matching module base handles (HMODULE = PE header at RVA 0..0x1000) during scans.
        if m.size > 0x1000 {
            rva >= 0x1000
        } else {
            rva > 0
        }
    } else {
        !strict_module && modules.is_empty() && address >= 0x1000
    }
}

fn try_x64_frame_pointer(
    x64: &X64State,
    reader: &dyn MemoryReader,
    modules: &ModuleTable,
    stack_range: Option<(u64, u64)>,
    diagnostics: &mut Vec<String>,
) -> Option<(Option<NextStep>, bool)> {
    let rbp = x64.reg(REG_RBP)?;
    if rbp == 0 || !rbp.is_multiple_of(8) || !in_stack_bounds(rbp, x64.rsp, stack_range) {
        return None;
    }
    let saved_rbp = match reader.read_u64(rbp) {
        Ok(v) => v,
        Err(err) => {
            diagnostics.push(format!("RBP 帧链读取失败 @ {rbp:#x}: {err:#}"));
            return None;
        }
    };
    let ret_addr = rbp.checked_add(8)?;
    let saved_rip = match reader.read_u64(ret_addr) {
        Ok(v) => v,
        Err(err) => {
            diagnostics.push(format!("RBP 返回地址读取失败 @ {ret_addr:#x}: {err:#}"));
            return None;
        }
    };
    let next_rsp = rbp.checked_add(16)?;
    if saved_rip == 0 {
        return Some((None, true));
    }
    if !canonical_x64(saved_rip)
        || (!modules.is_empty() && modules.find(saved_rip.saturating_sub(1)).is_none())
    {
        return None;
    }
    if saved_rbp != 0 && saved_rbp <= rbp {
        diagnostics.push(format!(
            "RBP 帧指针循环或倒退 ({rbp:#x} -> {saved_rbp:#x})，已保留前缀"
        ));
        return Some((None, false));
    }
    let mut next = X64State::new(saved_rip, next_rsp);
    if saved_rbp != 0 {
        next.set_reg(REG_RBP, saved_rbp);
    }
    Some((
        Some(NextStep {
            state: CpuState::X64(Box::new(next)),
            trust: FrameTrust::FramePointer,
            machframe: false,
        }),
        false,
    ))
}

fn try_arm64_frame_pointer(
    arm: &Arm64State,
    reader: &dyn MemoryReader,
    modules: &ModuleTable,
    stack_range: Option<(u64, u64)>,
    diagnostics: &mut Vec<String>,
) -> Option<(Option<NextStep>, bool)> {
    let fp = arm.fp()?;
    if fp == 0 || !fp.is_multiple_of(8) || !in_stack_bounds(fp, arm.sp, stack_range) {
        return None;
    }
    let saved_fp = match reader.read_u64(fp) {
        Ok(v) => v,
        Err(err) => {
            diagnostics.push(format!("ARM64 FP 帧链读取失败 @ {fp:#x}: {err:#}"));
            return None;
        }
    };
    let lr_addr = fp.checked_add(8)?;
    let saved_lr = match reader.read_u64(lr_addr) {
        Ok(v) => v,
        Err(err) => {
            diagnostics.push(format!("ARM64 LR 读取失败 @ {lr_addr:#x}: {err:#}"));
            return None;
        }
    };
    let next_sp = fp.checked_add(16)?;
    if saved_lr == 0 {
        return Some((None, true));
    }
    if !canonical_arm64(saved_lr)
        || (!modules.is_empty() && modules.find(saved_lr.saturating_sub(1)).is_none())
    {
        return None;
    }
    if saved_fp != 0 && saved_fp <= fp {
        diagnostics.push(format!(
            "ARM64 FP 帧指针循环或倒退 ({fp:#x} -> {saved_fp:#x})，已保留前缀"
        ));
        return Some((None, false));
    }
    let mut next = Arm64State::new(saved_lr, next_sp);
    if saved_fp != 0 {
        next.set_reg(29, saved_fp);
    }
    Some((
        Some(NextStep {
            state: CpuState::Arm64(Box::new(next)),
            trust: FrameTrust::FramePointer,
            machframe: false,
        }),
        false,
    ))
}

fn try_x86_frame_pointer(
    x86: &X86State,
    reader: &dyn MemoryReader,
    modules: &ModuleTable,
    stack_range: Option<(u64, u64)>,
    diagnostics: &mut Vec<String>,
) -> Option<(Option<NextStep>, bool)> {
    let ebp = x86.ebp?;
    if ebp == 0 || ebp % 4 != 0 || !in_stack_bounds(u64::from(ebp), u64::from(x86.esp), stack_range)
    {
        return None;
    }
    let saved_ebp = match reader.read_u32(u64::from(ebp)) {
        Ok(v) => v,
        Err(err) => {
            diagnostics.push(format!("EBP 帧链读取失败 @ {ebp:#x}: {err:#}"));
            return None;
        }
    };
    let ret_addr = ebp.checked_add(4)?;
    let saved_eip = match reader.read_u32(u64::from(ret_addr)) {
        Ok(v) => v,
        Err(err) => {
            diagnostics.push(format!("EBP 返回地址读取失败 @ {ret_addr:#x}: {err:#}"));
            return None;
        }
    };
    let next_esp = ebp.checked_add(8)?;
    if saved_eip == 0 {
        return Some((None, true));
    }
    if !modules.is_empty()
        && modules
            .find(u64::from(saved_eip.saturating_sub(1)))
            .is_none()
    {
        return None;
    }
    if saved_ebp != 0 && saved_ebp <= ebp {
        diagnostics.push(format!(
            "EBP 帧指针循环或倒退 ({ebp:#x} -> {saved_ebp:#x})，已保留前缀"
        ));
        return Some((None, false));
    }
    let next_ebp = (saved_ebp != 0).then_some(saved_ebp);
    Some((
        Some(NextStep {
            state: CpuState::X86(X86State::new(saved_eip, next_esp, next_ebp)),
            trust: FrameTrust::FramePointer,
            machframe: false,
        }),
        false,
    ))
}

// ---------------------------------------------------------------------------
// Bounded heuristic stack scan fallback
// ---------------------------------------------------------------------------

/// Validate a candidate return address during bounded stack scanning:
/// filters module PE headers (`RVA < 0x1000`), requires a loaded module match, and when
/// x64/ARM64 `.pdata` is readable requires a matching `RUNTIME_FUNCTION` entry.
pub(crate) fn is_plausible_return_address(
    arch: Architecture,
    candidate: u64,
    reader: &dyn MemoryReader,
    modules: &ModuleTable,
    cache: &mut UnwindCache,
    job: &Job,
) -> Result<Option<String>> {
    let lookup = candidate.saturating_sub(1);
    if !plausible_code_address(arch, lookup, modules, true) {
        return Ok(None);
    }
    let Some(m) = modules.find(lookup) else {
        return Ok(None);
    };
    if matches!(arch, Architecture::X64 | Architecture::Arm64) {
        let pdata = cache.module_pdata(reader, m).clone();
        if let CachedPdata::Present(ref pe) = pdata {
            let rva = u32::try_from(lookup.saturating_sub(m.base)).ok();
            let valid_fn = match arch {
                Architecture::X64 if pe.machine == 0x8664 => {
                    match lookup_x64_runtime_function(reader, pe, rva, None, job) {
                        Ok(hit) => hit.is_some(),
                        Err(_) => {
                            job.check()?;
                            false
                        }
                    }
                }
                Architecture::Arm64 if pe.machine == 0xaa64 => {
                    match lookup_arm64_runtime_function(reader, pe, rva, None, job) {
                        Ok(hit) => hit.is_some(),
                        Err(_) => {
                            job.check()?;
                            false
                        }
                    }
                }
                _ => true,
            };
            if !valid_fn {
                return Ok(None);
            }
        }
    }
    Ok(Some(m.name.clone()))
}

#[allow(clippy::too_many_arguments)]
fn scan_stack_fallback(
    arch: Architecture,
    sp: u64,
    reader: &dyn MemoryReader,
    modules: &ModuleTable,
    cache: &mut UnwindCache,
    stack_range: Option<(u64, u64)>,
    job: &Job,
    diagnostics: &mut Vec<String>,
) -> Result<Option<NextStep>> {
    let width = arch.pointer_size();
    let width_u64 = width as u64;
    if sp == 0 {
        diagnostics.push("栈指针为零，无法进行启发式栈扫描".into());
        return Ok(None);
    }
    // Align start up to pointer width.
    let rem = sp % width_u64;
    let start = if rem == 0 {
        sp
    } else {
        match sp.checked_add(width_u64 - rem) {
            Some(v) => v,
            None => {
                diagnostics.push("栈扫描起始地址溢出".into());
                return Ok(None);
            }
        }
    };

    if let Some((low, high)) = stack_range
        && (start < low || start >= high)
    {
        diagnostics.push(format!(
            "当前栈指针 {start:#x} 超出已保存栈范围 ({low:#x}..{high:#x})"
        ));
        return Ok(None);
    }

    // Verify at least the first slot is readable; otherwise report missing stack page immediately.
    if let Err(err) = reader.read_ptr(start, width) {
        diagnostics.push(format!("栈内存不可读 @ {start:#x}: {err:#}"));
        return Ok(None);
    }

    if modules.is_empty() {
        diagnostics.push("缺少已加载模块表，无法安全执行启发式栈扫描".into());
        return Ok(None);
    }

    for word_index in 0..MAX_SCAN_WORDS {
        job.check()?;
        let Some(slot) = start.checked_add((word_index as u64) * width_u64) else {
            break;
        };
        if let Some((_, high)) = stack_range
            && slot.checked_add(width_u64).is_none_or(|end| end > high)
        {
            break;
        }
        let candidate = match reader.read_ptr(slot, width) {
            Ok(v) => v,
            Err(err) => {
                diagnostics.push(format!("栈扫描遇到缺页 @ {slot:#x}: {err:#}"));
                break;
            }
        };
        let Some(mod_name) =
            is_plausible_return_address(arch, candidate, reader, modules, cache, job)?
        else {
            continue;
        };

        let Some(next_sp) = slot.checked_add(width_u64) else {
            break;
        };
        diagnostics.push(format!(
            "回退至有界启发式栈扫描 @ {slot:#x} 命中模块 {mod_name} ({candidate:#x})"
        ));
        let next_state = match arch {
            Architecture::X64 => CpuState::X64(Box::new(X64State::new(candidate, next_sp))),
            Architecture::Arm64 => CpuState::Arm64(Box::new(Arm64State::new(candidate, next_sp))),
            Architecture::X86 => {
                let eip = u32::try_from(candidate).context("x86 扫描返回地址越界")?;
                let esp = u32::try_from(next_sp).context("x86 扫描栈指针越界")?;
                CpuState::X86(X86State::new(eip, esp, None))
            }
            Architecture::Auto => return Ok(None),
        };
        return Ok(Some(NextStep {
            state: next_state,
            trust: FrameTrust::StackScan,
            machframe: false,
        }));
    }

    diagnostics.push(format!(
        "在 {MAX_SCAN_WORDS} 个栈字窗口内未找到更多有效返回地址 (sp={start:#x})"
    ));
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    struct TestMem {
        regions: Vec<(u64, Vec<u8>)>,
    }

    impl TestMem {
        fn new() -> Self {
            Self {
                regions: Vec::new(),
            }
        }
        fn map(&mut self, base: u64, data: Vec<u8>) {
            self.regions.push((base, data));
        }
        fn write_u64(&mut self, addr: u64, val: u64) {
            self.write_bytes(addr, &val.to_le_bytes());
        }
        fn write_u32(&mut self, addr: u64, val: u32) {
            self.write_bytes(addr, &val.to_le_bytes());
        }
        fn write_bytes(&mut self, addr: u64, data: &[u8]) {
            for (base, buf) in &mut self.regions {
                let end = *base + buf.len() as u64;
                if addr >= *base && addr + data.len() as u64 <= end {
                    let off = (addr - *base) as usize;
                    buf[off..off + data.len()].copy_from_slice(data);
                    return;
                }
            }
            panic!("address {addr:#x} not mapped in TestMem");
        }
    }

    impl MemoryReader for TestMem {
        fn read_bytes(&self, address: u64, out: &mut [u8]) -> Result<()> {
            for (base, buf) in &self.regions {
                let end = *base + buf.len() as u64;
                if address >= *base
                    && address
                        .checked_add(out.len() as u64)
                        .is_some_and(|e| e <= end)
                {
                    let off = (address - *base) as usize;
                    out.copy_from_slice(&buf[off..off + out.len()]);
                    return Ok(());
                }
            }
            bail!("missing page @ {address:#x} (len={})", out.len())
        }
    }

    pub(super) fn build_pe_image(
        machine: u16,
        image_size: u32,
        pdata: (u32, u32),
        exports: (u32, u32),
    ) -> Vec<u8> {
        let wide = machine != 0x14c;
        let mut img = vec![0u8; image_size as usize];
        img[..2].copy_from_slice(b"MZ");
        img[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        img[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        let opt_size: u16 = if wide { 240 } else { 224 };
        img[0x94..0x96].copy_from_slice(&opt_size.to_le_bytes());
        let opt = 0x98usize;
        img[opt..opt + 2].copy_from_slice(&(if wide { 0x20bu16 } else { 0x10b }).to_le_bytes());
        img[opt + 56..opt + 60].copy_from_slice(&image_size.to_le_bytes());
        let dirs = opt + if wide { 112 } else { 96 };
        img[dirs - 4..dirs].copy_from_slice(&16u32.to_le_bytes());
        // Export directory (index 0)
        img[dirs..dirs + 4].copy_from_slice(&exports.0.to_le_bytes());
        img[dirs + 4..dirs + 8].copy_from_slice(&exports.1.to_le_bytes());
        // Exception directory (index 3)
        img[dirs + 24..dirs + 28].copy_from_slice(&pdata.0.to_le_bytes());
        img[dirs + 28..dirs + 32].copy_from_slice(&pdata.1.to_le_bytes());
        img
    }

    pub(super) fn write_exports(img: &mut [u8], dir_rva: u32, syms: &[(&str, u32)]) -> u32 {
        let base = dir_rva as usize;
        let count = syms.len() as u32;
        let funcs_rva = dir_rva + 40;
        let names_rva = funcs_rva + count * 4;
        let ords_rva = names_rva + count * 4;
        let mut str_rva = ords_rva + count * 2;
        img[base + 20..base + 24].copy_from_slice(&count.to_le_bytes());
        img[base + 24..base + 28].copy_from_slice(&count.to_le_bytes());
        img[base + 28..base + 32].copy_from_slice(&funcs_rva.to_le_bytes());
        img[base + 32..base + 36].copy_from_slice(&names_rva.to_le_bytes());
        img[base + 36..base + 40].copy_from_slice(&ords_rva.to_le_bytes());
        for (i, &(name, rva)) in syms.iter().enumerate() {
            let f_at = funcs_rva as usize + i * 4;
            let n_at = names_rva as usize + i * 4;
            let o_at = ords_rva as usize + i * 2;
            img[f_at..f_at + 4].copy_from_slice(&rva.to_le_bytes());
            img[n_at..n_at + 4].copy_from_slice(&str_rva.to_le_bytes());
            img[o_at..o_at + 2].copy_from_slice(&(i as u16).to_le_bytes());
            let s_at = str_rva as usize;
            img[s_at..s_at + name.len()].copy_from_slice(name.as_bytes());
            img[s_at + name.len()] = 0;
            str_rva += name.len() as u32 + 1;
        }
        str_rva - dir_rva
    }

    fn push_rt_x64(img: &mut [u8], at: usize, begin: u32, end: u32, unwind: u32) {
        img[at..at + 4].copy_from_slice(&begin.to_le_bytes());
        img[at + 4..at + 8].copy_from_slice(&end.to_le_bytes());
        img[at + 8..at + 12].copy_from_slice(&unwind.to_le_bytes());
    }

    #[allow(clippy::too_many_arguments)]
    fn write_unwind_info(
        img: &mut [u8],
        rva: u32,
        flags: u8,
        prolog: u8,
        frame_reg: u8,
        frame_off_16: u8,
        codes: &[u16],
        chain: Option<(u32, u32, u32)>,
    ) {
        let at = rva as usize;
        img[at] = 1 | (flags << 3);
        img[at + 1] = prolog;
        img[at + 2] = codes.len() as u8;
        img[at + 3] = (frame_reg & 0xf) | ((frame_off_16 & 0xf) << 4);
        for (i, &code) in codes.iter().enumerate() {
            img[at + 4 + i * 2..at + 6 + i * 2].copy_from_slice(&code.to_le_bytes());
        }
        if let Some((b, e, u)) = chain {
            let aligned = (codes.len() + 1) & !1;
            push_rt_x64(img, at + 4 + aligned * 2, b, e, u);
        }
    }

    fn uc(offset: u8, op: u8, info: u8) -> u16 {
        u16::from_le_bytes([offset, (op & 0xf) | ((info & 0xf) << 4)])
    }

    #[test]
    fn x64_multi_frame_pdata_with_all_opcodes_chaininfo_and_machframe() {
        let base = 0x1_4000_0000u64;
        let image_size = 0x8000u32;
        let pdata_rva = 0x3000u32;
        let pdata_size = 5 * 12u32;
        let exports_rva = 0x5000u32;
        let mut pe = build_pe_image(
            0x8664,
            image_size,
            (pdata_rva, pdata_size),
            (exports_rva, 0x400),
        );
        let exp_len = write_exports(
            &mut pe,
            exports_rva,
            &[
                ("Frame0Fault", 0x1000),
                ("Frame1Trap", 0x1200),
                ("Frame2Chained", 0x1400),
                ("Frame3FpAlloc", 0x1600),
                ("Frame4Root", 0x1800),
            ],
        );
        // Patch exact export size.
        pe[0x98 + 112 + 4..0x98 + 112 + 8].copy_from_slice(&exp_len.to_le_bytes());

        // .pdata sorted RUNTIME_FUNCTION entries:
        push_rt_x64(&mut pe, 0x3000, 0x1000, 0x1100, 0x4000);
        push_rt_x64(&mut pe, 0x300c, 0x1200, 0x1300, 0x4100);
        push_rt_x64(&mut pe, 0x3018, 0x1400, 0x1500, 0x4200);
        push_rt_x64(&mut pe, 0x3024, 0x1600, 0x1700, 0x4300);
        push_rt_x64(&mut pe, 0x3030, 0x1800, 0x1900, 0x4400);

        // Frame 0 (0x4000):
        //   UWOP_ALLOC_SMALL(0x28 = (4)*8+8)
        //   UWOP_SAVE_XMM128(xmm6, off=0x10) -> skipped (2 slots)
        //   UWOP_SAVE_NONVOL(RSI=6, off=0x18 => slot 3) -> 2 slots
        //   UWOP_SAVE_NONVOL_FAR(RDI=7, off=0x20 => u32 0x20) -> 3 slots
        //   UWOP_PUSH_NONVOL(RBX=3) -> pops RBX after alloc_small
        write_unwind_info(
            &mut pe,
            0x4000,
            0,
            0x20,
            0,
            0,
            &[
                uc(0x1c, 8, 6),
                1, // SAVE_XMM128 (offset 16), skipped
                uc(0x18, 4, REG_RSI as u8),
                3, // SAVE_NONVOL RSI at establisher + 0x18
                uc(0x14, 5, REG_RDI as u8),
                0x20,
                0,                          // SAVE_NONVOL_FAR RDI at establisher + 0x20
                uc(0x10, 2, 4),             // ALLOC_SMALL 0x28 bytes
                uc(0x04, 0, REG_RBX as u8), // PUSH_NONVOL RBX
            ],
            None,
        );

        // Frame 1 (0x4100): interrupt/exception frame with error code
        //   UWOP_ALLOC_SMALL(0x10 = (1)*8+8)
        //   UWOP_PUSH_MACHFRAME(info=1: error code + RIP + CS + EFLAGS + oldRSP + SS)
        write_unwind_info(
            &mut pe,
            0x4100,
            0,
            0x10,
            0,
            0,
            &[uc(0x08, 2, 1), uc(0x01, 10, 1)],
            None,
        );

        // Frame 2 (0x4200): CHAININFO child (ALLOC_LARGE info=1: +0x100) -> parent @ 0x4280 (ALLOC_LARGE info=0: +0x80, PUSH_NONVOL R12)
        write_unwind_info(
            &mut pe,
            0x4200,
            0x04, // UNW_FLAG_CHAININFO
            0x10,
            0,
            0,
            &[uc(0x0c, 1, 1), 0x100, 0], // ALLOC_LARGE(1) = 0x100
            Some((0x1400, 0x1500, 0x4280)),
        );
        write_unwind_info(
            &mut pe,
            0x4280,
            0,
            0x10,
            0,
            0,
            &[
                uc(0x08, 1, 0),
                0x10, // ALLOC_LARGE(0) = 0x10 * 8 = 0x80
                uc(0x02, 0, REG_R12 as u8),
            ],
            None,
        );

        // Frame 3 (0x4300): UWOP_SET_FPREG (FrameReg=RBP=5, FrameOff=2 -> 0x20),
        //   UWOP_SAVE_NONVOL(R15, off=0x10 => slot 2),
        //   UWOP_ALLOC_SMALL(0x30 = (5)*8+8),
        //   UWOP_PUSH_NONVOL(RBP)
        write_unwind_info(
            &mut pe,
            0x4300,
            0,
            0x14,
            REG_RBP as u8,
            2,
            &[
                uc(0x12, 3, 0), // SET_FPREG -> rsp = rbp - 0x20
                uc(0x10, 4, REG_R15 as u8),
                2,              // SAVE_NONVOL R15 at establisher + 0x10
                uc(0x08, 2, 5), // ALLOC_SMALL 0x30
                uc(0x02, 0, REG_RBP as u8),
            ],
            None,
        );

        // Frame 4 (0x4400): root frame, ALLOC_SMALL(0x20), pops sentinel 0
        write_unwind_info(&mut pe, 0x4400, 0, 0x08, 0, 0, &[uc(0x04, 2, 3)], None);

        let mut mem = TestMem::new();
        mem.map(base, pe);
        // Two separate stacks to prove PUSH_MACHFRAME switches RSP across stacks!
        let stack_a = 0x0000_0000_0020_0000u64;
        let stack_b = 0x0000_0000_0030_0000u64;
        mem.map(stack_a, vec![0u8; 0x2000]);
        mem.map(stack_b, vec![0u8; 0x2000]);

        // Populate Stack A (Frame 0 + Frame 1):
        let rsp0 = stack_a + 0x100;
        mem.write_u64(rsp0 + 0x18, 0x1111_2222_3333_4444); // saved RSI
        mem.write_u64(rsp0 + 0x20, 0x5555_6666_7777_8888); // saved RDI
        mem.write_u64(rsp0 + 0x28, 0xaaaa_bbbb_cccc_dddd); // pushed RBX
        mem.write_u64(rsp0 + 0x30, base + 0x1240); // return RIP -> Frame1Trap+0x40
        // Frame 1 RSP = rsp0 + 0x38:
        let rsp1 = rsp0 + 0x38;
        // After ALLOC_SMALL(0x10), machframe starts at rsp1 + 0x10:
        let mf = rsp1 + 0x10;
        let rsp2 = stack_b + 0x100;
        mem.write_u64(mf, 0xdead); // error code
        mem.write_u64(mf + 8, base + 0x1450); // mach RIP -> Frame2Chained+0x50
        mem.write_u64(mf + 16, 0x10); // CS
        mem.write_u64(mf + 24, 0x202); // EFLAGS
        mem.write_u64(mf + 32, rsp2); // old RSP (switched to stack_b!)
        mem.write_u64(mf + 40, 0x18); // SS

        // Populate Stack B (Frame 2 -> Frame 3 -> Frame 4 -> sentinel 0):
        // Frame 2: child +0x100, parent +0x80, pop R12 (+8), return RIP (+8)
        mem.write_u64(rsp2 + 0x180, 0x1212_1212_1212_1212); // pushed R12
        mem.write_u64(rsp2 + 0x188, base + 0x1630); // return RIP -> Frame3FpAlloc+0x30
        // Frame 3: simulate dynamic alloca of 0x40 bytes below establisher frame!
        let rsp3_actual = rsp2 + 0x190;
        let est3 = rsp3_actual + 0x40;
        let rbp3 = est3 + 0x20; // FrameOffset = 2 * 16 = 0x20
        mem.write_u64(est3 + 0x10, 0x1515_1515_1515_1515); // saved R15
        mem.write_u64(est3 + 0x30, stack_b + 0x900); // caller RBP
        mem.write_u64(est3 + 0x38, base + 0x1820); // return RIP -> Frame4Root+0x20
        // Frame 4: rsp4 = est3 + 0x40, ALLOC_SMALL(0x20), sentinel 0 at rsp4 + 0x20
        let rsp4 = est3 + 0x40;
        mem.write_u64(rsp4 + 0x20, 0);

        let mut init = X64State::new(base + 0x1030, rsp0);
        // Set RBP to rbp3 so Frame 3's UWOP_SET_FPREG restores from the preserved RBP!
        init.set_reg(REG_RBP, rbp3);

        let modules = ModuleTable::new(vec![ModuleInfo::new(
            base,
            u64::from(image_size),
            "C:\\Windows\\testmod.dll".into(),
        )]);
        let mut cache = UnwindCache::new();
        let outcome = unwind_stack(
            CpuState::X64(Box::new(init)),
            &mem,
            &modules,
            &mut cache,
            &UnwindConfig {
                mode_label: "user".into(),
                source_label: "test".into(),
                ..Default::default()
            },
            None,
            &Job::default(),
        )
        .unwrap();

        assert!(outcome.complete, "{:?}", outcome.diagnostics);
        assert_eq!(outcome.frames.len(), 5);
        assert_eq!(outcome.frames[0].symbol, "testmod.dll!Frame0Fault+0x30");
        assert_eq!(outcome.frames[0].trust, FrameTrust::Context);
        assert_eq!(outcome.frames[1].symbol, "testmod.dll!Frame1Trap+0x40");
        assert_eq!(outcome.frames[1].trust, FrameTrust::UnwindInfo);
        assert_eq!(outcome.frames[2].symbol, "testmod.dll!Frame2Chained+0x50");
        assert_eq!(outcome.frames[2].sp, rsp2);
        assert!(outcome.frames[2].details.contains("machframe"));
        assert_eq!(outcome.frames[3].symbol, "testmod.dll!Frame3FpAlloc+0x30");
        assert_eq!(outcome.frames[4].symbol, "testmod.dll!Frame4Root+0x20");
        assert_eq!(outcome.frames[4].fp, Some(stack_b + 0x900));
    }

    #[test]
    fn x64_mid_prolog_skips_unexecuted_codes_and_machframe_without_error_code() {
        let base = 0x1_8000_0000u64;
        let image_size = 0x5000u32;
        let mut pe = build_pe_image(0x8664, image_size, (0x3000, 24), (0, 0));
        push_rt_x64(&mut pe, 0x3000, 0x1000, 0x1080, 0x4000);
        push_rt_x64(&mut pe, 0x300c, 0x1100, 0x1180, 0x4040);
        // Frame 0 prolog:
        //   off=0x01: PUSH_NONVOL(RBX) (executed at IP=0x1003!)
        //   off=0x05: ALLOC_SMALL(0x20) (NOT YET EXECUTED at IP=0x1003!)
        write_unwind_info(
            &mut pe,
            0x4000,
            0,
            0x08,
            0,
            0,
            &[uc(0x05, 2, 3), uc(0x01, 0, REG_RBX as u8)],
            None,
        );
        // Frame 1: UWOP_PUSH_MACHFRAME(info=0, NO error code)
        write_unwind_info(&mut pe, 0x4040, 0, 0x04, 0, 0, &[uc(0x01, 10, 0)], None);

        let mut mem = TestMem::new();
        mem.map(base, pe);
        let stack = 0x50_0000u64;
        mem.map(stack, vec![0u8; 0x1000]);
        // At IP=0x1003, only push rbx executed -> [rsp] = saved rbx, [rsp+8] = ret -> Frame1
        mem.write_u64(stack + 0x100, 0xbeef);
        mem.write_u64(stack + 0x108, base + 0x1120);
        // Frame 1 machframe (no error code) at stack + 0x110:
        mem.write_u64(stack + 0x110, 0); // RIP = 0 (clean end)
        mem.write_u64(stack + 0x128, stack + 0x500); // RSP

        let modules = ModuleTable::new(vec![ModuleInfo::new(
            base,
            u64::from(image_size),
            "prolog.sys".into(),
        )]);
        let mut cache = UnwindCache::new();
        let outcome = unwind_stack(
            CpuState::X64(Box::new(X64State::new(base + 0x1003, stack + 0x100))),
            &mem,
            &modules,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(outcome.complete, "{:?}", outcome.diagnostics);
        assert_eq!(outcome.frames.len(), 2);
        assert_eq!(outcome.frames[1].ip, base + 0x1120);
        assert_eq!(outcome.frames[1].trust, FrameTrust::UnwindInfo);
    }

    #[test]
    fn arm64_packed_extended_xdata_and_fp_chain_unwind() {
        let base = 0xffff_f800_1000_0000u64;
        let image_size = 0x8000u32;
        let pdata_rva = 0x3000u32;
        let pdata_size = 3 * 8u32;
        let exports_rva = 0x5000u32;
        let mut pe = build_pe_image(
            0xaa64,
            image_size,
            (pdata_rva, pdata_size),
            (exports_rva, 0x400),
        );
        let exp_len = write_exports(
            &mut pe,
            exports_rva,
            &[
                ("ArmLeaf", 0x1000),
                ("ArmPacked", 0x1100),
                ("ArmXdata", 0x1200),
                ("ArmFpFallback", 0x1400),
            ],
        );
        pe[0x98 + 112 + 4..0x98 + 112 + 8].copy_from_slice(&exp_len.to_le_bytes());

        // Entry 0: ArmLeaf (packed flag=1, len=0x40/4=16, cr=0 leaf, frame_size=0x20/16=2)
        let packed_leaf = 1u32 | (16 << 2) | (2 << 23);
        pe[0x3000..0x3004].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[0x3004..0x3008].copy_from_slice(&packed_leaf.to_le_bytes());

        // Entry 1: ArmPacked (packed flag=1, len=0x40/4=16, reg_i=2, cr=3 chained, frame_size=0x40/16=4)
        let packed_chained = 1u32 | (16 << 2) | (2 << 16) | (3 << 21) | (4 << 23);
        pe[0x3008..0x300c].copy_from_slice(&0x1100u32.to_le_bytes());
        pe[0x300c..0x3010].copy_from_slice(&packed_chained.to_le_bytes());

        // Entry 2: ArmXdata (extended flag=0 -> .xdata at 0x4000)
        pe[0x3010..0x3014].copy_from_slice(&0x1200u32.to_le_bytes());
        pe[0x3014..0x3018].copy_from_slice(&0x4000u32.to_le_bytes());
        // .xdata @ 0x4000: func_len = 0x80/4 = 32, vers=0, e=1, epilog_count=0, code_words=2
        let w0 = 32u32 | (1 << 21) | (2 << 27);
        pe[0x4000..0x4004].copy_from_slice(&w0.to_le_bytes());
        // Codes (reverse prolog order):
        //   0xe1: set_fp (sp = x29)
        //   0x01: alloc_s(1 * 16 = 0x10)
        //   0x81: save_fplr_x([sp], sp += (1+1)*8 = 0x10)
        //   0xfc: pac_sign_lr (strip PAC bits from LR)
        //   0xe4: end
        pe[0x4004..0x4009].copy_from_slice(&[0xe1, 0x01, 0x81, 0xfc, 0xe4]);

        let mut mem = TestMem::new();
        mem.map(base, pe);
        let stack = 0xffff_a000_0010_0000u64;
        mem.map(stack, vec![0u8; 0x1000]);

        // Stack layout:
        // Frame 0 (ArmLeaf): sp0 = stack + 0x100, frame_size = 0x20 -> sp1 = stack + 0x120, pc1 = LR
        let sp0 = stack + 0x100;
        let sp1 = sp0 + 0x20;
        // Frame 1 (ArmPacked): cr=3 -> [sp1] = saved_fp2, [sp1+8] = saved_lr2, X19/X20 at sp1+0x30, frame_size=0x40 -> sp2 = sp1 + 0x40
        let fp2 = sp1 + 0x50; // shifted slightly from sp2 to exercise set_fp!
        mem.write_u64(sp1, fp2);
        mem.write_u64(sp1 + 8, base + 0x1240); // ArmXdata + 0x40
        mem.write_u64(sp1 + 0x30, 0x1919); // X19
        mem.write_u64(sp1 + 0x38, 0x2020); // X20
        // Frame 2 (ArmXdata): set_fp sets sp=fp2, alloc_s(+0x10) -> fp2+0x10, save_fplr_x reads [fp2+0x10] & +8, sp += 0x10 -> fp2+0x20
        let fp3 = fp2 + 0x40;
        mem.write_u64(fp2 + 0x10, fp3);
        // Sign LR with fake PAC bits in bits 48..54 (bit 55 = 1 for kernel!)
        let signed_lr = (base + 0x1420) & !(0x007f_0000_0000_0000) | 0x002a_0000_0000_0000;
        mem.write_u64(fp2 + 0x18, signed_lr);
        // Frame 3 (ArmFpFallback, no .pdata): [fp3] = 0, [fp3+8] = 0 (clean end)
        mem.write_u64(fp3, 0);
        mem.write_u64(fp3 + 8, 0);

        let mut init = Arm64State::new(base + 0x1010, sp0);
        init.set_reg(30, base + 0x1120); // LR -> ArmPacked + 0x20

        let modules = ModuleTable::new(vec![ModuleInfo::new(
            base,
            u64::from(image_size),
            "armkern.sys".into(),
        )]);
        let mut cache = UnwindCache::new();
        let outcome = unwind_stack(
            CpuState::Arm64(Box::new(init)),
            &mem,
            &modules,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();

        assert!(outcome.complete, "{:?}", outcome.diagnostics);
        assert_eq!(outcome.frames.len(), 4);
        assert_eq!(outcome.frames[0].symbol, "armkern.sys!ArmLeaf+0x10");
        assert_eq!(outcome.frames[0].trust, FrameTrust::Context);
        assert_eq!(outcome.frames[1].symbol, "armkern.sys!ArmPacked+0x20");
        assert_eq!(outcome.frames[1].trust, FrameTrust::UnwindInfo);
        assert_eq!(outcome.frames[2].symbol, "armkern.sys!ArmXdata+0x40");
        assert_eq!(outcome.frames[2].trust, FrameTrust::UnwindInfo);
        assert_eq!(outcome.frames[3].symbol, "armkern.sys!ArmFpFallback+0x20");
        assert_eq!(outcome.frames[3].trust, FrameTrust::UnwindInfo);
    }

    #[test]
    fn x86_ebp_frame_chain_and_bounded_stack_scan_skips_hmodule_base() {
        let app_base = 0x0040_0000u64;
        let dll_base = 0x7700_0000u64;
        let stack = 0x0012_0000u64;
        let mut mem = TestMem::new();
        mem.map(stack, vec![0u8; 0x1000]);

        // Frame 0 (EBP chain -> Frame 1):
        //   ebp0 = stack+0x100 -> [ebp0] = ebp1 = 0 (FPO frame!), [ebp0+4] = dll_base+0x2020
        mem.write_u32(stack + 0x100, 0);
        mem.write_u32(stack + 0x104, (dll_base + 0x2020) as u32);
        // Frame 1 has ebp=None, esp=stack+0x108.
        // Put HMODULE base (dll_base + 0x0, inside PE header!) at stack+0x10c — MUST BE SKIPPED!
        mem.write_u32(stack + 0x10c, dll_base as u32);
        // Real return address at stack+0x120 -> app_base + 0x1500
        mem.write_u32(stack + 0x120, (app_base + 0x1500) as u32);

        let modules = ModuleTable::new(vec![
            ModuleInfo::new(app_base, 0x10000, "app.exe".into()),
            ModuleInfo::new(dll_base, 0x20000, "ntdll.dll".into()),
        ]);
        let mut cache = UnwindCache::new();
        let outcome = unwind_stack(
            CpuState::X86(X86State::new(
                (app_base + 0x1200) as u32,
                (stack + 0x0f0) as u32,
                Some((stack + 0x100) as u32),
            )),
            &mem,
            &modules,
            &mut cache,
            &UnwindConfig {
                stack_range: Some((stack, stack + 0x1000)),
                ..Default::default()
            },
            None,
            &Job::default(),
        )
        .unwrap();

        assert!(!outcome.complete);
        assert_eq!(outcome.frames.len(), 3);
        assert_eq!(outcome.frames[0].trust, FrameTrust::Context);
        assert_eq!(outcome.frames[0].module, "app.exe");
        assert_eq!(outcome.frames[1].trust, FrameTrust::FramePointer);
        assert_eq!(outcome.frames[1].ip, dll_base + 0x2020);
        assert_eq!(outcome.frames[2].trust, FrameTrust::StackScan);
        assert_eq!(outcome.frames[2].ip, app_base + 0x1500);
        assert!(outcome.diagnostics.iter().any(|d| d.contains("栈扫描")));
    }

    #[test]
    fn missing_stack_page_corrupt_pdata_cycle_cap_and_cancellation() {
        let base = 0x0040_0000u64;
        let modules = ModuleTable::new(vec![ModuleInfo::new(base, 0x10000, "test.exe".into())]);
        let stack = 0x0010_0000u64;

        // 1. Missing stack page preserves prefix + explicit partial diagnostic.
        let mut mem = TestMem::new();
        mem.map(stack, vec![0u8; 0x100]); // page ends at stack + 0x100
        mem.write_u32(stack + 0x20, (stack + 0x140) as u32); // next EBP is in unmapped page
        mem.write_u32(stack + 0x24, (base + 0x2000) as u32);
        let mut cache = UnwindCache::new();
        let out = unwind_stack(
            CpuState::X86(X86State::new(
                (base + 0x1000) as u32,
                (stack + 0x10) as u32,
                Some((stack + 0x20) as u32),
            )),
            &mem,
            &modules,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(!out.complete);
        assert_eq!(out.frames.len(), 2);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.contains("读取失败") || d.contains("缺页"))
        );

        // 2. Cyclic frame pointer stops immediately and preserves prefix.
        let mut mem = TestMem::new();
        mem.map(stack, vec![0u8; 0x400]);
        mem.write_u32(stack + 0x20, (stack + 0x40) as u32);
        mem.write_u32(stack + 0x24, (base + 0x2000) as u32);
        mem.write_u32(stack + 0x40, (stack + 0x20) as u32); // points backward -> cycle!
        mem.write_u32(stack + 0x44, (base + 0x3000) as u32);
        let out = unwind_stack(
            CpuState::X86(X86State::new(
                (base + 0x1000) as u32,
                (stack + 0x10) as u32,
                Some((stack + 0x20) as u32),
            )),
            &mem,
            &modules,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(!out.complete);
        assert_eq!(out.frames.len(), 2);
        assert!(out.diagnostics.iter().any(|d| d.contains("循环")));

        // 3. Corrupt x64 .pdata records diagnostic and falls back cleanly to RBP frame pointer.
        let x64_base = 0x1_4000_0000u64;
        let mut bad_pe = build_pe_image(0x8664, 0x4000, (0x2000, 12), (0, 0));
        // Corrupt RUNTIME_FUNCTION: begin >= end!
        push_rt_x64(&mut bad_pe, 0x2000, 0x1500, 0x1000, 0x3000);
        let mut x64_mem = TestMem::new();
        x64_mem.map(x64_base, bad_pe);
        let x64_stack = 0x20_0000u64;
        x64_mem.map(x64_stack, vec![0u8; 0x1000]);
        x64_mem.write_u64(x64_stack + 0x100, 0);
        x64_mem.write_u64(x64_stack + 0x108, x64_base + 0x1800);
        let mut init = X64State::new(x64_base + 0x1200, x64_stack + 0x80);
        init.set_reg(REG_RBP, x64_stack + 0x100);
        let x64_mods = ModuleTable::new(vec![ModuleInfo::new(
            x64_base,
            0x4000,
            "corrupt.dll".into(),
        )]);
        let mut x64_cache = UnwindCache::new();
        let out = unwind_stack(
            CpuState::X64(Box::new(init)),
            &x64_mem,
            &x64_mods,
            &mut x64_cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(!out.complete);
        assert_eq!(out.frames.len(), 2);
        assert_eq!(out.frames[1].trust, FrameTrust::FramePointer);
        assert!(out.diagnostics.iter().any(|d| d.contains(".pdata")));

        // 4. Max frames cap (128) truncates cleanly with diagnostic.
        let mut big_mem = TestMem::new();
        big_mem.map(stack, vec![0u8; 0x4000]);
        for i in 0..200u32 {
            let fp = stack + 0x20 + u64::from(i) * 16;
            big_mem.write_u32(fp, (fp + 16) as u32);
            big_mem.write_u32(fp + 4, (base + 0x1000 + u64::from(i) * 4) as u32);
        }
        let out = unwind_stack(
            CpuState::X86(X86State::new(
                (base + 0x1000) as u32,
                (stack + 0x10) as u32,
                Some((stack + 0x20) as u32),
            )),
            &big_mem,
            &modules,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(!out.complete);
        assert_eq!(out.frames.len(), MAX_FRAMES);
        assert!(out.diagnostics.iter().any(|d| d.contains("最大帧数上限")));

        // 5. Cancellation stops immediately.
        let job = Job::default();
        job.cancel.store(true, Ordering::Relaxed);
        let err = unwind_stack(
            CpuState::X86(X86State::new(
                (base + 0x1000) as u32,
                (stack + 0x10) as u32,
                None,
            )),
            &big_mem,
            &modules,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &job,
        )
        .unwrap_err();
        assert!(err.to_string().contains("cancelled"));
    }

    #[test]
    fn x64_indirect_runtime_function_and_cyclic_chaininfo_are_handled_safely() {
        let base = 0x1_4000_0000u64;
        let image_size = 0x6000u32;
        let mut pe = build_pe_image(0x8664, image_size, (0x3000, 24), (0, 0));
        // Entry 0 [0x1000..0x1100): indirect RUNTIME_FUNCTION pointing (bit 0 set) to entry @ 0x3800
        push_rt_x64(&mut pe, 0x3000, 0x1000, 0x1100, 0x3801);
        push_rt_x64(&mut pe, 0x3800, 0x1000, 0x1100, 0x4000);
        write_unwind_info(&mut pe, 0x4000, 0, 8, 0, 0, &[uc(4, 2, 1)], None);

        // Entry 1 [0x1200..0x1300): cyclic CHAININFO (0x4100 -> 0x4100)
        push_rt_x64(&mut pe, 0x300c, 0x1200, 0x1300, 0x4100);
        write_unwind_info(
            &mut pe,
            0x4100,
            0x04,
            8,
            0,
            0,
            &[uc(4, 2, 1)],
            Some((0x1200, 0x1300, 0x4100)),
        );

        let mut mem = TestMem::new();
        mem.map(base, pe);
        let stack = 0x20_0000u64;
        mem.map(stack, vec![0u8; 0x1000]);
        // Frame 0 (indirect): ALLOC_SMALL(0x10), ret -> Entry 1 (cyclic CHAININFO)
        mem.write_u64(stack + 0x110, base + 0x1220);

        let mods = ModuleTable::new(vec![ModuleInfo::new(
            base,
            u64::from(image_size),
            "indirect.dll".into(),
        )]);
        let mut cache = UnwindCache::new();
        let out = unwind_stack(
            CpuState::X64(Box::new(X64State::new(base + 0x1020, stack + 0x100))),
            &mem,
            &mods,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(!out.complete);
        assert_eq!(out.frames.len(), 2);
        assert_eq!(out.frames[1].trust, FrameTrust::UnwindInfo);
        assert_eq!(out.frames[1].ip, base + 0x1220);
        assert!(out.diagnostics.iter().any(|d| d.contains("循环")));
    }

    #[test]
    fn arm64_xdata_save_reg_lr_restored_bounds_and_no_phantom_frames() {
        let base = 0xffff_f800_2000_0000u64;
        let image_size = 0x8000u32;
        let pdata_rva = 0x3000u32;
        let exports_rva = 0x6000u32;

        // 1. Chain of 5 frames exercising save_reg (X30), save_reg_x (X30), save_regp (X29/X30),
        //    and save_regp_x (X29/X30) on non-context frames so lr_restored MUST be set.
        let mut pe = build_pe_image(0xaa64, image_size, (pdata_rva, 5 * 8), (exports_rva, 0x400));
        let exp_len = write_exports(
            &mut pe,
            exports_rva,
            &[
                ("Leaf0", 0x1000),
                ("SaveReg1", 0x1100),
                ("SaveRegX2", 0x1200),
                ("SaveRegp3", 0x1300),
                ("SaveRegpX4", 0x1400),
            ],
        );
        pe[0x98 + 112 + 4..0x98 + 112 + 8].copy_from_slice(&exp_len.to_le_bytes());

        // Entry 0 (0x1000): packed cr=0 leaf, frame_size = 0x10
        let packed_leaf = 1u32 | (16 << 2) | (1 << 23);
        pe[0x3000..0x3004].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[0x3004..0x3008].copy_from_slice(&packed_leaf.to_le_bytes());

        // Entries 1..=4: extended .xdata
        for (idx, (rva, xdata)) in [
            (0x1100u32, 0x4000u32),
            (0x1200, 0x4020),
            (0x1300, 0x4040),
            (0x1400, 0x4060),
        ]
        .into_iter()
        .enumerate()
        {
            let at = 0x3008 + idx * 8;
            pe[at..at + 4].copy_from_slice(&rva.to_le_bytes());
            pe[at + 4..at + 8].copy_from_slice(&xdata.to_le_bytes());
        }
        let xdata_hdr = 32u32 | (1 << 21) | (1 << 27); // len=0x80, e=1, 1 code word
        // 0x4000 (SaveReg1): save_reg(X30, off=8 -> [0xd2, 0xc1]), alloc_s(0x10 -> 0x01), end (0xe4)
        pe[0x4000..0x4004].copy_from_slice(&xdata_hdr.to_le_bytes());
        pe[0x4004..0x4008].copy_from_slice(&[0xd2, 0xc1, 0x01, 0xe4]);
        // 0x4020 (SaveRegX2): save_reg_x(X30, sp+=0x10 -> [0xd5, 0x61]), end (0xe4)
        pe[0x4020..0x4024].copy_from_slice(&xdata_hdr.to_le_bytes());
        pe[0x4024..0x4028].copy_from_slice(&[0xd5, 0x61, 0xe4, 0xe4]);
        // 0x4040 (SaveRegp3): save_regp(X29/X30, off=0 -> [0xca, 0x80]), alloc_s(0x10 -> 0x01), end
        pe[0x4040..0x4044].copy_from_slice(&xdata_hdr.to_le_bytes());
        pe[0x4044..0x4048].copy_from_slice(&[0xca, 0x80, 0x01, 0xe4]);
        // 0x4060 (SaveRegpX4): save_regp_x(X29/X30, sp+=0x10 -> [0xce, 0x81]), end
        pe[0x4060..0x4064].copy_from_slice(&xdata_hdr.to_le_bytes());
        pe[0x4064..0x4068].copy_from_slice(&[0xce, 0x81, 0xe4, 0xe4]);

        let mut mem = TestMem::new();
        mem.map(base, pe);
        let stack = 0xffff_a000_0020_0000u64;
        mem.map(stack, vec![0u8; 0x1000]);
        let sp0 = stack + 0x100;
        let sp1 = sp0 + 0x10;
        // SaveReg1: X30 saved at sp1 + 8, alloc_s 0x10 -> sp2 = sp1 + 0x10
        mem.write_u64(sp1 + 8, base + 0x1220);
        let sp2 = sp1 + 0x10;
        // SaveRegX2: X30 saved at sp2, sp += 0x10 -> sp3 = sp2 + 0x10
        mem.write_u64(sp2, base + 0x1320);
        let sp3 = sp2 + 0x10;
        // SaveRegp3: X29 at sp3, X30 at sp3 + 8, alloc_s 0x10 -> sp4 = sp3 + 0x10
        mem.write_u64(sp3, sp3 + 0x40);
        mem.write_u64(sp3 + 8, base + 0x1420);
        let sp4 = sp3 + 0x10;
        // SaveRegpX4: X29 at sp4, X30 = 0 (clean end) at sp4 + 8
        mem.write_u64(sp4, 0);
        mem.write_u64(sp4 + 8, 0);

        let mut init = Arm64State::new(base + 0x1010, sp0);
        init.set_reg(30, base + 0x1120);
        let mods = ModuleTable::new(vec![ModuleInfo::new(
            base,
            u64::from(image_size),
            "armreg.sys".into(),
        )]);
        let mut cache = UnwindCache::new();
        let out = unwind_stack(
            CpuState::Arm64(Box::new(init)),
            &mem,
            &mods,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(out.complete, "{:?}", out.diagnostics);
        assert_eq!(out.frames.len(), 5);
        assert_eq!(out.frames[0].symbol, "armreg.sys!Leaf0+0x10");
        assert_eq!(out.frames[1].symbol, "armreg.sys!SaveReg1+0x20");
        assert_eq!(out.frames[2].symbol, "armreg.sys!SaveRegX2+0x20");
        assert_eq!(out.frames[3].symbol, "armreg.sys!SaveRegp3+0x20");
        assert_eq!(out.frames[4].symbol, "armreg.sys!SaveRegpX4+0x20");

        // 2. Out-of-bounds register encodings in save_regp (reg=30), save_reg (reg=31),
        //    and save_lrpair (reg=31) must be rejected cleanly.
        for bad_pair in [[0xca, 0xc0], [0xd3, 0x00], [0xd7, 0x80]] {
            let mut bad_pe = build_pe_image(0xaa64, 0x5000, (0x3000, 8), (0, 0));
            bad_pe[0x3000..0x3004].copy_from_slice(&0x1000u32.to_le_bytes());
            bad_pe[0x3004..0x3008].copy_from_slice(&0x4000u32.to_le_bytes());
            bad_pe[0x4000..0x4004].copy_from_slice(&xdata_hdr.to_le_bytes());
            bad_pe[0x4004..0x4008].copy_from_slice(&[bad_pair[0], bad_pair[1], 0xe4, 0xe4]);
            let mut bad_mem = TestMem::new();
            bad_mem.map(base, bad_pe);
            bad_mem.map(stack, vec![0u8; 0x1000]);
            let mut bad_cache = UnwindCache::new();
            let bad_mods =
                ModuleTable::new(vec![ModuleInfo::new(base, 0x5000, "badarm.sys".into())]);
            let res = unwind_stack(
                CpuState::Arm64(Box::new(Arm64State::new(base + 0x1010, stack + 0x100))),
                &bad_mem,
                &bad_mods,
                &mut bad_cache,
                &UnwindConfig::default(),
                None,
                &Job::default(),
            )
            .unwrap();
            assert!(!res.complete);
            assert!(
                res.diagnostics.iter().any(|d| d.contains("寄存器越界")),
                "expected bounds error for {bad_pair:#x?}, got {:?}",
                res.diagnostics
            );
        }

        // 3. Non-context frame phantom-frame guard:
        //    Frame 0 (cr=0 leaf, sp+=0x20) -> Frame 1 is ALSO cr=0 (sp+=0x20) OR .xdata alloc_s without LR!
        //    Must NOT reuse stale LR to emit 128 phantom frames with incrementing SP.
        for non_ctx_xdata in [false, true] {
            let mut p_pe = build_pe_image(0xaa64, 0x5000, (0x3000, 16), (0, 0));
            let f0_packed = 1u32 | (16 << 2) | (2 << 23); // cr=0, frame_size=0x20
            p_pe[0x3000..0x3004].copy_from_slice(&0x1000u32.to_le_bytes());
            p_pe[0x3004..0x3008].copy_from_slice(&f0_packed.to_le_bytes());
            p_pe[0x3008..0x300c].copy_from_slice(&0x1100u32.to_le_bytes());
            if non_ctx_xdata {
                // .xdata with alloc_s(0x20) and NO saved LR!
                p_pe[0x300c..0x3010].copy_from_slice(&0x4000u32.to_le_bytes());
                p_pe[0x4000..0x4004].copy_from_slice(&xdata_hdr.to_le_bytes());
                p_pe[0x4004..0x4008].copy_from_slice(&[0x02, 0xe4, 0xe4, 0xe4]);
            } else {
                // Packed cr=0 with frame_size=0x20 on non-context Frame 1!
                p_pe[0x300c..0x3010].copy_from_slice(&f0_packed.to_le_bytes());
            }
            let mut p_mem = TestMem::new();
            p_mem.map(base, p_pe);
            p_mem.map(stack, vec![0u8; 0x2000]);
            let mut p_init = Arm64State::new(base + 0x1010, stack + 0x100);
            p_init.set_reg(30, base + 0x1110);
            let p_mods =
                ModuleTable::new(vec![ModuleInfo::new(base, 0x5000, "phantom.sys".into())]);
            let mut p_cache = UnwindCache::new();
            let p_out = unwind_stack(
                CpuState::Arm64(Box::new(p_init)),
                &p_mem,
                &p_mods,
                &mut p_cache,
                &UnwindConfig::default(),
                None,
                &Job::default(),
            )
            .unwrap();
            assert!(!p_out.complete);
            assert_eq!(
                p_out.frames.len(),
                2,
                "must stop at 2 frames without phantom loop, got {:?}",
                p_out.frames
            );
            assert!(
                p_out
                    .diagnostics
                    .iter()
                    .any(|d| d.contains("拒绝复用残留 LR")),
                "{:?}",
                p_out.diagnostics
            );
        }
    }

    #[test]
    fn x64_and_arm64_frame0_frameless_leaf_abi_unwind_preserves_registers() {
        // 1. x64 Frame 0 has NO .pdata entry (frameless leaf); Frame 1 uses UWOP_SET_FPREG(RBP)
        //    and Frame 2 is the root. Leaf unwind must pop [RSP] AND preserve RBP!
        let x64_base = 0x1_4000_0000u64;
        let image_size = 0x6000u32;
        let mut pe = build_pe_image(0x8664, image_size, (0x3000, 2 * 12), (0x5000, 0x400));
        let exp_len = write_exports(
            &mut pe,
            0x5000,
            &[
                ("LeafNoPdata", 0x1000),
                ("CallerWithFp", 0x1200),
                ("GrandCaller", 0x1400),
            ],
        );
        pe[0x98 + 112 + 4..0x98 + 112 + 8].copy_from_slice(&exp_len.to_le_bytes());
        // .pdata intentionally omits LeafNoPdata (0x1000..0x1100); only CallerWithFp & GrandCaller exist.
        push_rt_x64(&mut pe, 0x3000, 0x1200, 0x1300, 0x4000);
        push_rt_x64(&mut pe, 0x300c, 0x1400, 0x1500, 0x4040);
        // CallerWithFp: UWOP_SET_FPREG(RBP, off=0x20), UWOP_ALLOC_SMALL(0x20), UWOP_PUSH_NONVOL(RBP)
        write_unwind_info(
            &mut pe,
            0x4000,
            0,
            0x10,
            REG_RBP as u8,
            2,
            &[uc(0x0c, 3, 0), uc(0x08, 2, 3), uc(0x02, 0, REG_RBP as u8)],
            None,
        );
        // GrandCaller: ALLOC_SMALL(0x10), returns 0
        write_unwind_info(&mut pe, 0x4040, 0, 0x08, 0, 0, &[uc(0x04, 2, 1)], None);

        let mut mem = TestMem::new();
        mem.map(x64_base, pe);
        let stack = 0x0020_0000u64;
        mem.map(stack, vec![0u8; 0x1000]);
        let rsp0 = stack + 0x100;
        // [rsp0] = return RIP into CallerWithFp+0x30
        mem.write_u64(rsp0, x64_base + 0x1230);
        // CallerWithFp's establisher frame is shifted by dynamic alloca (+0x40 above rsp1 = rsp0 + 8)
        let est1 = rsp0 + 0x48;
        let rbp1 = est1 + 0x20;
        // After SET_FPREG (rsp=est1) + ALLOC_SMALL(0x20): [est1+0x20] = saved RBP, [est1+0x28] = GrandCaller+0x18
        mem.write_u64(est1 + 0x20, stack + 0x800);
        mem.write_u64(est1 + 0x28, x64_base + 0x1418);
        // GrandCaller: rsp2 = est1 + 0x30, ALLOC_SMALL(0x10) -> [rsp2 + 0x10] = 0
        mem.write_u64(est1 + 0x40, 0);

        let mut init = X64State::new(x64_base + 0x1010, rsp0);
        init.set_reg(REG_RBP, rbp1);
        let mods = ModuleTable::new(vec![ModuleInfo::new(
            x64_base,
            u64::from(image_size),
            "leaf64.dll".into(),
        )]);
        let mut cache = UnwindCache::new();
        let out = unwind_stack(
            CpuState::X64(Box::new(init)),
            &mem,
            &mods,
            &mut cache,
            &UnwindConfig {
                stack_range: Some((stack, stack + 0x1000)),
                ..Default::default()
            },
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(out.complete, "{:?}", out.diagnostics);
        assert_eq!(out.frames.len(), 3);
        assert_eq!(out.frames[0].symbol, "leaf64.dll!LeafNoPdata+0x10");
        assert_eq!(out.frames[0].trust, FrameTrust::Context);
        assert_eq!(out.frames[1].symbol, "leaf64.dll!CallerWithFp+0x30");
        assert_eq!(out.frames[1].trust, FrameTrust::UnwindInfo);
        assert_eq!(out.frames[2].symbol, "leaf64.dll!GrandCaller+0x18");
        assert_eq!(out.frames[2].trust, FrameTrust::UnwindInfo);
        assert_eq!(out.frames[2].fp, Some(stack + 0x800));

        // 2. ARM64 Frame 0 has NO .pdata entry (frameless leaf) with PAC-signed LR -> Frame 1 (.pdata) -> clean end.
        let arm_base = 0xffff_f800_3000_0000u64;
        let mut arm_pe = build_pe_image(0xaa64, 0x6000, (0x3000, 8), (0x5000, 0x400));
        let arm_exp = write_exports(
            &mut arm_pe,
            0x5000,
            &[("ArmFramelessLeaf", 0x1000), ("ArmDirectCaller", 0x1200)],
        );
        arm_pe[0x98 + 112 + 4..0x98 + 112 + 8].copy_from_slice(&arm_exp.to_le_bytes());
        // .pdata contains ONLY ArmDirectCaller (packed cr=3, frame_size=0x20)
        let packed_caller = 1u32 | (16 << 2) | (3 << 21) | (2 << 23);
        arm_pe[0x3000..0x3004].copy_from_slice(&0x1200u32.to_le_bytes());
        arm_pe[0x3004..0x3008].copy_from_slice(&packed_caller.to_le_bytes());

        let mut arm_mem = TestMem::new();
        arm_mem.map(arm_base, arm_pe);
        let arm_stack = 0xffff_a000_0030_0000u64;
        arm_mem.map(arm_stack, vec![0u8; 0x1000]);
        let sp = arm_stack + 0x100;
        arm_mem.write_u64(sp, 0); // saved FP
        arm_mem.write_u64(sp + 8, 0); // saved LR = 0 (clean end)

        let mut arm_init = Arm64State::new(arm_base + 0x1008, sp);
        // PAC-sign kernel return address arm_base + 0x1220 (bit 55 = 1)
        let signed_lr = (arm_base + 0x1220) & !(0x007f_0000_0000_0000) | 0x003c_0000_0000_0000;
        arm_init.set_reg(30, signed_lr);
        let arm_mods = ModuleTable::new(vec![ModuleInfo::new(
            arm_base,
            0x6000,
            "leafarm.sys".into(),
        )]);
        let mut arm_cache = UnwindCache::new();
        let arm_out = unwind_stack(
            CpuState::Arm64(Box::new(arm_init)),
            &arm_mem,
            &arm_mods,
            &mut arm_cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(arm_out.complete, "{:?}", arm_out.diagnostics);
        assert_eq!(arm_out.frames.len(), 2);
        assert_eq!(arm_out.frames[0].symbol, "leafarm.sys!ArmFramelessLeaf+0x8");
        assert_eq!(arm_out.frames[1].symbol, "leafarm.sys!ArmDirectCaller+0x20");
        assert_eq!(arm_out.frames[1].sp, sp);
        assert_eq!(arm_out.frames[1].trust, FrameTrust::UnwindInfo);
    }

    #[test]
    fn symbol_resolution_handles_noreturn_boundary_and_cold_block_chaininfo_root() {
        let base = 0xffff_f800_4000_0000u64;
        let image_size = 0x19_0000u32; // > MAX_SYMBOL_OFFSET (0x10_0000) to test cross-section cold blocks!
        let pdata_rva = 0x3000u32;
        let exports_rva = 0x5000u32;
        let mut pe = build_pe_image(
            0x8664,
            image_size,
            (pdata_rva, 7 * 12),
            (exports_rva, 0x400),
        );
        let exp_len = write_exports(
            &mut pe,
            exports_rva,
            &[
                ("CrashCaller", 0x1000),
                ("AdjacentFunc", 0x1040),
                ("KeBugCheckEx", 0x1100),
                ("HotMain", 0x1200),
                ("UnrelatedCold", 0x18_0000),
                ("HotMain$cold", 0x18_0200),
            ],
        );
        pe[0x98 + 112 + 4..0x98 + 112 + 8].copy_from_slice(&exp_len.to_le_bytes());

        // Sorted .pdata:
        // 0: CrashCaller   [0x1000..0x1040) -> 0x4000 (ALLOC_SMALL 0x10)
        // 1: AdjacentFunc  [0x1040..0x1080) -> 0x4020 (ALLOC_SMALL 0x10)
        // 2: KeBugCheckEx  [0x1100..0x1140) -> 0x4040 (ALLOC_SMALL 0x20)
        // 3: HotMain       [0x1200..0x1280) -> 0x4060 (ALLOC_SMALL 0x10)
        // 4: ColdIndirect  [0x180100..0x180140) -> indirect to primary entry #3 at pdata_rva + 36 (0x3024 | 1)
        // 5: ColdWithSym   [0x180200..0x180240) -> CHAININFO @ 0x4080 -> HotMain (0x1200)
        // 6: ColdNoStack   [0x180300..0x180340) -> CHAININFO @ 0x40c0 -> HotMain (0x1200)
        push_rt_x64(&mut pe, 0x3000, 0x1000, 0x1040, 0x4000);
        push_rt_x64(&mut pe, 0x300c, 0x1040, 0x1080, 0x4020);
        push_rt_x64(&mut pe, 0x3018, 0x1100, 0x1140, 0x4040);
        push_rt_x64(&mut pe, 0x3024, 0x1200, 0x1280, 0x4060);
        push_rt_x64(&mut pe, 0x3030, 0x18_0100, 0x18_0140, 0x3024 | 1);
        push_rt_x64(&mut pe, 0x303c, 0x18_0200, 0x18_0240, 0x4080);
        push_rt_x64(&mut pe, 0x3048, 0x18_0300, 0x18_0340, 0x40c0);

        write_unwind_info(&mut pe, 0x4000, 0, 8, 0, 0, &[uc(4, 2, 1)], None);
        write_unwind_info(&mut pe, 0x4020, 0, 8, 0, 0, &[uc(4, 2, 1)], None);
        write_unwind_info(&mut pe, 0x4040, 0, 8, 0, 0, &[uc(4, 2, 3)], None);
        write_unwind_info(&mut pe, 0x4060, 0, 8, 0, 0, &[uc(4, 2, 1)], None);
        write_unwind_info(
            &mut pe,
            0x4080,
            0x04,
            8,
            0,
            0,
            &[uc(4, 2, 1)],
            Some((0x1200, 0x1280, 0x4060)),
        );
        write_unwind_info(
            &mut pe,
            0x40c0,
            0x04,
            8,
            0,
            0,
            &[uc(4, 0, REG_RBX as u8)], // reads stack -> fails when stack missing!
            Some((0x1200, 0x1280, 0x4060)),
        );

        let mut mem = TestMem::new();
        mem.map(base, pe);
        let stack = 0xffff_a000_0040_0000u64;
        mem.map(stack, vec![0u8; 0x1000]);

        // Stack for noreturn + cold blocks:
        // Frame 0: KeBugCheckEx+0x10 (rsp0 = stack+0x100, +0x20 -> ret @ +0x120 = base+0x1040!)
        //   Notice base+0x1040 is the EXACT entry of AdjacentFunc, right after noreturn call at end of CrashCaller!
        // Frame 1: CrashCaller+0x40 (rsp1 = stack+0x128, +0x10 -> ret @ +0x138 = base+0x180110 ColdIndirect!)
        // Frame 2: ColdIndirect (rsp2 = stack+0x140, +0x10 -> ret @ +0x150 = base+0x180210 ColdWithSym!)
        // Frame 3: ColdWithSym (rsp3 = stack+0x158, child +0x10 + parent +0x10 -> ret @ +0x178 = 0)
        mem.write_u64(stack + 0x120, base + 0x1040);
        mem.write_u64(stack + 0x138, base + 0x18_0110);
        mem.write_u64(stack + 0x150, base + 0x18_0210);
        mem.write_u64(stack + 0x178, 0);

        let mods = ModuleTable::new(vec![ModuleInfo::new(
            base,
            u64::from(image_size),
            "ntoskrnl.exe".into(),
        )]);
        let mut cache = UnwindCache::new();
        let out = unwind_stack(
            CpuState::X64(Box::new(X64State::new(base + 0x1110, stack + 0x100))),
            &mem,
            &mods,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(out.complete, "{:?}", out.diagnostics);
        assert_eq!(out.frames.len(), 4);
        assert_eq!(out.frames[0].symbol, "ntoskrnl.exe!KeBugCheckEx+0x10");
        // Noreturn return address at exact AdjacentFunc start must attribute to CrashCaller+0x40!
        assert_eq!(out.frames[1].symbol, "ntoskrnl.exe!CrashCaller+0x40");
        // Cross-section cold block (> MAX_SYMBOL_OFFSET away, after UnrelatedCold) attributes to HotMain!
        assert_eq!(out.frames[2].symbol, "ntoskrnl.exe!HotMain+0x17ef10");
        // Cold block that DOES have its own symbol prefers block-internal HotMain$cold!
        assert_eq!(out.frames[3].symbol, "ntoskrnl.exe!HotMain$cold+0x10");

        // Even when Frame 0 stops inside a CHAININFO cold block whose stack page is missing,
        // follow_x64_chain_root still attributes Frame 0 to HotMain!
        let missing_out = unwind_stack(
            CpuState::X64(Box::new(X64State::new(
                base + 0x18_0310,
                0xffff_b000_0000_0100, // unmapped stack
            ))),
            &mem,
            &mods,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(!missing_out.complete);
        assert_eq!(missing_out.frames.len(), 1);
        assert_eq!(
            missing_out.frames[0].symbol,
            "ntoskrnl.exe!HotMain+0x17f110"
        );
    }

    #[test]
    fn x64_indirect_cold_block_skips_mid_prolog_and_chaininfo_uses_frame_reg_plus_machframe_canonical()
     {
        let base = 0x1_4000_0000u64;
        let image_size = 0x7000u32;
        let mut pe = build_pe_image(0x8664, image_size, (0x3000, 4 * 12), (0x5000, 0x400));
        let exp_len = write_exports(
            &mut pe,
            0x5000,
            &[
                ("PrimaryFunc", 0x1000),
                ("ChainFpParent", 0x1200),
                ("CallerUsingR12", 0x1400),
                ("BadMachFrame", 0x1600),
            ],
        );
        pe[0x98 + 112 + 4..0x98 + 112 + 8].copy_from_slice(&exp_len.to_le_bytes());

        // 0: PrimaryFunc   [0x1000..0x1100) -> 0x4000 (prolog ALLOC_SMALL 0x20 at code_off=0x10!)
        // 1: ChainFpChild  [0x1280..0x1300) -> 0x4040 (CHAININFO, FrameReg=RBP, FrameOff=0x20, NO SET_FPREG, SAVE_NONVOL R12 @ est+0x10) -> parent @ 0x4080
        // 2: CallerUsingR12 [0x1400..0x1500) -> 0x40c0 (SET_FPREG FrameReg=R12, FrameOff=0x10 -> proves R12 was restored from RBP establisher frame!)
        // 3: ColdOfPrimary [0x2000..0x2040) -> indirect to PrimaryFunc (0x3000 | 1)
        push_rt_x64(&mut pe, 0x3000, 0x1000, 0x1100, 0x4000);
        push_rt_x64(&mut pe, 0x300c, 0x1280, 0x1300, 0x4040);
        push_rt_x64(&mut pe, 0x3018, 0x1400, 0x1500, 0x40c0);
        push_rt_x64(&mut pe, 0x3024, 0x2000, 0x2040, 0x3000 | 1);

        // PrimaryFunc UNWIND_INFO: code_off = 0x10 (larger than cold offset 0x04!).
        write_unwind_info(&mut pe, 0x4000, 0, 0x14, 0, 0, &[uc(0x10, 2, 3)], None);
        // ChainFpChild UNWIND_INFO: UNW_FLAG_CHAININFO | FrameReg=RBP | FrameOff=2 (0x20),
        // NO UWOP_SET_FPREG in child, only UWOP_SAVE_NONVOL(R12, slot 2 -> +0x10)
        write_unwind_info(
            &mut pe,
            0x4040,
            0x04,
            0x08,
            REG_RBP as u8,
            2,
            &[uc(0x04, 4, REG_R12 as u8), 2],
            Some((0x1200, 0x1280, 0x4080)),
        );
        // ChainFpParent UNWIND_INFO: SET_FPREG(RBP, off=0x20), ALLOC_SMALL(0x30), PUSH_NONVOL(RBP)
        write_unwind_info(
            &mut pe,
            0x4080,
            0,
            0x14,
            REG_RBP as u8,
            2,
            &[uc(0x10, 3, 0), uc(0x08, 2, 5), uc(0x02, 0, REG_RBP as u8)],
            None,
        );
        // CallerUsingR12 UNWIND_INFO: SET_FPREG(R12, off=0x10), ALLOC_SMALL(0x10) -> returns 0
        write_unwind_info(
            &mut pe,
            0x40c0,
            0,
            0x10,
            REG_R12 as u8,
            1,
            &[uc(0x08, 3, 0), uc(0x04, 2, 1)],
            None,
        );

        let mut mem = TestMem::new();
        mem.map(base, pe);
        let stack = 0x0020_0000u64;
        mem.map(stack, vec![0u8; 0x1000]);

        // Frame 0 starts at ColdOfPrimary + 0x04 (offset 4 < primary prolog code_off 0x10!).
        // Because it is indirect, ALLOC_SMALL(0x20) MUST still execute!
        let rsp0 = stack + 0x100;
        mem.write_u64(rsp0 + 0x20, base + 0x1290); // return -> ChainFpChild + 0x10
        // Frame 1 (ChainFpChild): rsp1 = rsp0 + 0x28; simulate dynamic alloca of 0x40 below est1!
        let est1 = rsp0 + 0x68;
        let rbp1 = est1 + 0x20;
        // Put decoy garbage at [rsp1 + 0x10] so using rsp instead of establisher_frame would fail!
        mem.write_u64(rsp0 + 0x28 + 0x10, 0xdead_beef_dead_beef);
        // Real saved R12 at [est1 + 0x10] -> CallerUsingR12's R12 = est2 + 0x10
        let est2 = est1 + 0x80;
        let r12_caller = est2 + 0x10;
        mem.write_u64(est1 + 0x10, r12_caller);
        // Parent pops RBP at est1 + 0x30 and returns to CallerUsingR12 + 0x20 at est1 + 0x38
        mem.write_u64(est1 + 0x30, stack + 0x900);
        mem.write_u64(est1 + 0x38, base + 0x1420);
        // CallerUsingR12: SET_FPREG(R12 -> est2), ALLOC_SMALL(0x10) -> [est2 + 0x10] = 0
        mem.write_u64(est2 + 0x10, 0);

        let mut init = X64State::new(base + 0x2004, rsp0);
        init.set_reg(REG_RBP, rbp1);
        let mods = ModuleTable::new(vec![ModuleInfo::new(
            base,
            u64::from(image_size),
            "chainfp.dll".into(),
        )]);
        let mut cache = UnwindCache::new();
        let out = unwind_stack(
            CpuState::X64(Box::new(init)),
            &mem,
            &mods,
            &mut cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(out.complete, "{:?}", out.diagnostics);
        assert_eq!(out.frames.len(), 3);
        assert_eq!(out.frames[0].symbol, "chainfp.dll!PrimaryFunc+0x1004");
        assert_eq!(out.frames[1].symbol, "chainfp.dll!ChainFpParent+0x90");
        assert_eq!(out.frames[2].symbol, "chainfp.dll!CallerUsingR12+0x20");

        // Verify UWOP_PUSH_MACHFRAME rejects non-canonical RIP.
        let mut mf_pe = build_pe_image(0x8664, 0x5000, (0x3000, 12), (0, 0));
        push_rt_x64(&mut mf_pe, 0x3000, 0x1600, 0x1680, 0x4000);
        write_unwind_info(&mut mf_pe, 0x4000, 0, 4, 0, 0, &[uc(1, 10, 0)], None);
        let mut mf_mem = TestMem::new();
        mf_mem.map(base, mf_pe);
        mf_mem.map(stack, vec![0u8; 0x1000]);
        mf_mem.write_u64(stack + 0x100, 0x1234_5678_9abc_def0); // non-canonical RIP!
        mf_mem.write_u64(stack + 0x118, stack + 0x200);
        let mf_mods = ModuleTable::new(vec![ModuleInfo::new(base, 0x5000, "mf.sys".into())]);
        let mut mf_cache = UnwindCache::new();
        let mf_out = unwind_stack(
            CpuState::X64(Box::new(X64State::new(base + 0x1620, stack + 0x100))),
            &mf_mem,
            &mf_mods,
            &mut mf_cache,
            &UnwindConfig::default(),
            None,
            &Job::default(),
        )
        .unwrap();
        assert!(!mf_out.complete);
        assert!(
            mf_out.diagnostics.iter().any(|d| d.contains("非规范 RIP")),
            "{:?}",
            mf_out.diagnostics
        );
    }
}
