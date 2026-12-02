//! Offline Windows LSASS active logon session and key structure forensics (`windows.lsass`).
//! Read-only, declarative build/architecture layouts, exact module PDB resolution,
//! redacted summary output by default, explicit full reveal via `--reveal-secrets`.
use super::lsass_layout::{self, LsassLayout};
use super::*;
use super::{crypto, network, network_layout, pe_symbols, security};
use crate::bytes::{le_u16, le_u32, le_u64};
use std::collections::{BTreeMap, HashSet};

const MAX_LSASS_ENTRIES: usize = 4096;
const MAX_CRED_CHAIN: usize = 64;
const MAX_BUCKETS: u32 = 64;
const MAX_BLOB_BYTES: usize = 65536;
const BCRYPT_HANDLE_TAG: u32 = 0x5555_5552; // MSVC 'UUUR', little-endian bytes b"RUUU"
const BCRYPT_KEY_TAG: u32 = 0x4d53_534b; // MSVC 'MSSK', little-endian bytes b"KSSM"
const CORE_MODULES: [&str; 5] = [
    "lsasrv.dll",
    "wdigest.dll",
    "kerberos.dll",
    "tspkg.dll",
    "dpapisrv.dll",
];

#[derive(Clone, Debug, Default, serde::Serialize)]
pub(super) struct ProtectionInfo {
    level_raw: Option<u8>,
    protection_type: String,
    signer: String,
    audit: bool,
    credential_guard: bool,
    lsaiso_pids: Vec<u64>,
    secure_system_pids: Vec<u64>,
}

impl ProtectionInfo {
    pub(super) fn summary(&self) -> String {
        let base = if self.protection_type == "None" || self.protection_type.is_empty() {
            "None".to_owned()
        } else if self.signer.is_empty() || self.signer == "None" {
            self.protection_type.clone()
        } else {
            format!("{}({})", self.protection_type, self.signer)
        };
        if self.credential_guard {
            format!("{base}+CredGuard")
        } else {
            base
        }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub(super) struct ModuleStatus {
    pub(super) name: String,
    pub(super) found: bool,
    pub(super) base: u64,
    pub(super) size: u64,
    pub(super) path: String,
    pub(super) header_readable: bool,
    pub(super) machine_valid: bool,
    pub(super) resident_sample_pages: usize,
    pub(super) total_sample_pages: usize,
    pub(super) pdb: Option<PdbIdentity>,
    pub(super) file_version: Option<[u16; 4]>,
    pub(super) symbols_loaded: bool,
    pub(super) symbol_error: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct LsaKeys {
    iv: Option<[u8; 16]>,
    aes_key: Option<Vec<u8>>,
    tdes_key: Option<Vec<u8>>,
    source: &'static str,
}

impl LsaKeys {
    fn status_label(&self) -> String {
        if self.iv.is_none() && self.aes_key.is_none() && self.tdes_key.is_none() {
            return format!("KeysUnavailable({})", self.source);
        }
        let aes = match self.aes_key.as_ref().map(Vec::len) {
            Some(16) => "AES-128(ok)",
            Some(24) => "AES-192(ok)",
            Some(32) => "AES-256(ok)",
            Some(_) => "AES(invalid)",
            None => "AES(missing)",
        };
        let tdes = if self.tdes_key.as_ref().is_some_and(|k| k.len() == 24) {
            "3DES(ok)"
        } else {
            "3DES(missing)"
        };
        let iv = if self.iv.is_some() {
            ""
        } else {
            "/IV(missing)"
        };
        format!("{aes}+{tdes}{iv}")
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let iv = self.iv.as_ref().context("缺少 LSA InitializationVector")?;
        crypto::lsa_unprotect_memory(
            self.aes_key.as_deref(),
            self.tdes_key.as_deref(),
            iv,
            ciphertext,
        )
    }
}

#[derive(Clone, Debug, Default)]
struct SessionMeta {
    luid_label: String,
    session_id: String,
    user: String,
    domain: String,
    logon_type: String,
    logon_time: String,
}

fn bytes_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn format_luid(luid: u64) -> String {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = luid.to_le_bytes();
    let low = u32::from_le_bytes([b0, b1, b2, b3]);
    let high = u32::from_le_bytes([b4, b5, b6, b7]);
    format!("{high:#x}:{low:#x}")
}

fn format_guid(bytes: &[u8]) -> Result<String> {
    ensure!(bytes.len() == 16, "GUID 字节长度无效");
    let d1 = le_u32(bytes, 0).context("GUID d1")?;
    let d2 = le_u16(bytes, 4).context("GUID d2")?;
    let d3 = le_u16(bytes, 6).context("GUID d3")?;
    let d4 = bytes.at(8..10)?;
    let d5 = bytes.at(10..16)?;
    Ok(format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        d1,
        d2,
        d3,
        *d4.at(0)?,
        *d4.at(1)?,
        *d5.at(0)?,
        *d5.at(1)?,
        *d5.at(2)?,
        *d5.at(3)?,
        *d5.at(4)?,
        *d5.at(5)?
    ))
}

fn logon_type_name(kind: u32) -> String {
    match kind {
        0 => "Undefined".into(),
        2 => "Interactive".into(),
        3 => "Network".into(),
        4 => "Batch".into(),
        5 => "Service".into(),
        7 => "Unlock".into(),
        8 => "NetworkCleartext".into(),
        9 => "NewCredentials".into(),
        10 => "RemoteInteractive".into(),
        11 => "CachedInteractive".into(),
        12 => "CachedRemoteInteractive".into(),
        13 => "CachedUnlock".into(),
        other => format!("Type({other})"),
    }
}

fn decode_ppl(level: u8) -> (&'static str, &'static str, bool) {
    let ptype = match level & 0x07 {
        0 => "None",
        1 => "PPL",
        2 => "PP",
        _ => "Unknown",
    };
    let audit = (level & 0x08) != 0;
    let signer = match level >> 4 {
        0 => "None",
        1 => "Authenticode",
        2 => "CodeGen",
        3 => "Antimalware",
        4 => "Lsa",
        5 => "Windows",
        6 => "WinTcb",
        7 => "WinSystem",
        8 => "App",
        _ => "Unknown",
    };
    (ptype, signer, audit)
}

fn format_secret_text(plain: &[u8], reveal: bool) -> String {
    if plain.is_empty() {
        return "Password=<empty>".into();
    }
    let decoded = if plain.len().is_multiple_of(2) {
        let units: Vec<u16> = plain
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        let trimmed: Vec<u16> = units.into_iter().take_while(|&u| u != 0).collect();
        String::from_utf16(&trimmed)
            .ok()
            .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control() && c != '\t'))
    } else {
        None
    };
    if reveal {
        match decoded {
            Some(text) => format!("Password={text}"),
            None => format!("PasswordHex={}", bytes_hex(plain)),
        }
    } else {
        match decoded {
            Some(text) => format!("Password=<redacted:{}chars>", text.chars().count()),
            None => format!("Password=<redacted:{}B>", plain.len()),
        }
    }
}

fn format_msv_hashes(
    nt: Option<&[u8]>,
    lm: Option<&[u8]>,
    sha1: Option<&[u8]>,
    dpapi: Option<&[u8]>,
    reveal: bool,
) -> String {
    let fmt = |label: &str, value: Option<&[u8]>| -> String {
        match value {
            None => format!("{label}=<empty>"),
            Some(bytes) if reveal => format!("{label}={}", bytes_hex(bytes)),
            Some(bytes) => format!("{label}=<redacted:{}B>", bytes.len()),
        }
    };
    let mut parts = vec![fmt("NT", nt), fmt("LM", lm), fmt("SHA1", sha1)];
    if dpapi.is_some() {
        parts.push(fmt("DPAPI", dpapi));
    }
    parts.join(" ")
}

fn read_lsa_bytes(vm: &Memory<'_>, addr: u64, ptr_size: usize) -> Result<Vec<u8>> {
    let mut hdr = vec![0u8; if ptr_size == 8 { 16 } else { 8 }];
    vm.read(addr, &mut hdr)?;
    let len = usize::from(le_u16(&hdr, 0).context("LSA_UNICODE_STRING Length")?);
    let max_len = usize::from(le_u16(&hdr, 2).context("LSA_UNICODE_STRING MaximumLength")?);
    let buf_ptr = if ptr_size == 8 {
        le_u64(&hdr, 8).context("LSA_UNICODE_STRING Buffer")?
    } else {
        u64::from(le_u32(&hdr, 4).context("LSA_UNICODE_STRING Buffer")?)
    };
    if len == 0 || buf_ptr == 0 {
        return Ok(Vec::new());
    }
    ensure!(
        len <= MAX_BLOB_BYTES && (max_len == 0 || len <= max_len),
        "LSA_UNICODE_STRING 长度无效: len={len}, max={max_len}"
    );
    let mut out = vec![0u8; len];
    vm.read(buf_ptr, &mut out)?;
    Ok(out)
}

fn read_lsa_utf16(vm: &Memory<'_>, addr: u64, ptr_size: usize) -> Result<String> {
    let raw = read_lsa_bytes(vm, addr, ptr_size)?;
    if raw.is_empty() {
        return Ok(String::new());
    }
    ensure!(raw.len().is_multiple_of(2), "LSA UTF-16 字符串长度为奇数");
    Ok(crate::bytes::utf16_lossy(&raw))
}

fn read_lsa_ansi(vm: &Memory<'_>, addr: u64, ptr_size: usize) -> Result<String> {
    let raw = read_lsa_bytes(vm, addr, ptr_size)?;
    Ok(crate::bytes::c_str_lossy(&raw))
}

fn read_ptr(vm: &Memory<'_>, addr: u64, ptr_size: usize) -> Result<u64> {
    vm.uint(addr, ptr_size)
}

fn in_module_range(addr: u64, base: u64, size: u64) -> bool {
    base != 0 && addr >= base && base.checked_add(size).is_some_and(|end| addr < end)
}

/// Resolve a security module global data symbol by bare name or unambiguous MSVC C++
/// global-data mangling (`?<name>@@3...`), refusing ambiguous multiple matches.
pub(super) fn resolve_module_symbol(isf: &Isf, candidates: &[&str]) -> Result<u64> {
    for &name in candidates {
        if let Ok(rva) = isf.raw_address(name) {
            return Ok(rva);
        }
    }
    if let Some(symbols) = isf.data.key("symbols").as_object() {
        for &name in candidates {
            let prefix = format!("?{name}@@3");
            let mut matched: Vec<(&str, u64)> = Vec::new();
            for (sym, value) in symbols {
                if sym.starts_with(&prefix)
                    && let Some(addr) = value.key("address").as_u64()
                {
                    matched.push((sym.as_str(), addr));
                }
            }
            if matched.is_empty() {
                continue;
            }
            let first = matched.at(0)?.1;
            if matched.iter().all(|(_, addr)| *addr == first) {
                return Ok(first);
            }
            let names: Vec<&str> = matched.into_iter().map(|(s, _)| s).collect();
            bail!("符号 {name} 存在多个歧义 MSVC 修饰候选，拒绝猜测: {names:?}");
        }
    }
    bail!("ISF 缺少符号 {}", candidates.join(" / "))
}

fn resolve_module_symbol_va(isf: &Isf, candidates: &[&str], st: &ModuleStatus) -> Result<u64> {
    let rva = resolve_module_symbol(isf, candidates)?;
    let addr = add(st.base, rva)?;
    ensure!(
        in_module_range(addr, st.base, st.size),
        "符号 {} 地址 {} 超出 {} 映射范围",
        candidates.join(" / "),
        hex(addr),
        st.name
    );
    Ok(addr)
}

fn walk_list_entries(
    vm: &Memory<'_>,
    head: u64,
    ptr_size: usize,
    job: &Job,
) -> Result<(Vec<u64>, Vec<String>)> {
    let mut out = Vec::new();
    let mut issues = Vec::new();
    let mut seen = HashSet::new();
    let mut current = match read_ptr(vm, head, ptr_size) {
        Ok(p) => p,
        Err(e) => {
            issues.push(format!("链表头 {} 不可读: {e:#}", hex(head)));
            return Ok((out, issues));
        }
    };
    while current != 0 && current != head {
        job.check()?;
        if !seen.insert(current) || seen.len() > MAX_LSASS_ENTRIES {
            issues.push(format!(
                "链表循环或超过 {MAX_LSASS_ENTRIES} 项 @ {}",
                hex(current)
            ));
            break;
        }
        out.push(current);
        match read_ptr(vm, current, ptr_size) {
            Ok(next) => current = next,
            Err(e) => {
                issues.push(format!("链表节点 {} 不可读: {e:#}", hex(current)));
                break;
            }
        }
    }
    Ok((out, issues))
}

fn walk_rtl_avl_table(
    vm: &Memory<'_>,
    table_addr: u64,
    ptr_size: usize,
    job: &Job,
) -> Result<(Vec<u64>, Vec<String>)> {
    let mut out = Vec::new();
    let mut issues = Vec::new();
    let p = ptr_size as u64;
    // RTL_AVL_TABLE starts with BalancedRoot (RTL_BALANCED_LINKS: Parent, LeftChild, RightChild).
    // Windows stores the actual tree root in BalancedRoot.RightChild (+2 * ptr_size).
    let root = match read_ptr(vm, add(table_addr, p * 2)?, ptr_size) {
        Ok(r) => r,
        Err(e) => {
            issues.push(format!("AVL 表头 {} 不可读: {e:#}", hex(table_addr)));
            return Ok((out, issues));
        }
    };
    let mut stack = Vec::new();
    if root != 0 && root != table_addr {
        stack.push(root);
    }
    let mut seen = HashSet::new();
    while let Some(node) = stack.pop() {
        job.check()?;
        if node == 0 || !seen.insert(node) {
            continue;
        }
        if seen.len() > MAX_LSASS_ENTRIES {
            issues.push(format!("AVL 树超过 {MAX_LSASS_ENTRIES} 节点上限"));
            break;
        }
        out.push(node);
        match read_ptr(vm, add(node, p)?, ptr_size) {
            Ok(left) if left != 0 => stack.push(left),
            Ok(_) => {}
            Err(e) => issues.push(format!("AVL 左子节点 {} 不可读: {e:#}", hex(node))),
        }
        match read_ptr(vm, add(node, p * 2)?, ptr_size) {
            Ok(right) if right != 0 => stack.push(right),
            Ok(_) => {}
            Err(e) => issues.push(format!("AVL 右子节点 {} 不可读: {e:#}", hex(node))),
        }
    }
    Ok((out, issues))
}

fn read_bcrypt_secret(
    vm: &Memory<'_>,
    handle_var_addr: u64,
    layout: &LsassLayout,
    expected_lengths: &[usize],
) -> Result<Vec<u8>> {
    let handle_ptr = read_ptr(vm, handle_var_addr, layout.pointer_size)?;
    ensure!(handle_ptr != 0, "BCrypt 密钥句柄为空");
    let mut hbuf = vec![0u8; layout.bcrypt_handle.size];
    vm.read(handle_ptr, &mut hbuf)?;
    let htag = le_u32(&hbuf, layout.bcrypt_handle.tag_offset).context("BCRYPT_HANDLE_KEY tag")?;
    ensure!(
        htag == BCRYPT_HANDLE_TAG,
        "BCRYPT_HANDLE_KEY 标签不匹配 (expected UUUR, found {htag:#x})"
    );
    let key_ptr = if layout.pointer_size == 8 {
        le_u64(&hbuf, layout.bcrypt_handle.key_ptr_offset).context("BCRYPT_HANDLE_KEY key ptr")?
    } else {
        u64::from(
            le_u32(&hbuf, layout.bcrypt_handle.key_ptr_offset)
                .context("BCRYPT_HANDLE_KEY key ptr")?,
        )
    };
    ensure!(key_ptr != 0, "BCRYPT_KEY 指针为空");
    let mut kbuf = vec![0u8; layout.bcrypt_key.size];
    vm.read(key_ptr, &mut kbuf)?;
    let ktag = le_u32(&kbuf, layout.bcrypt_key.tag_offset).context("BCRYPT_KEY tag")?;
    ensure!(
        ktag == BCRYPT_KEY_TAG,
        "BCRYPT_KEY 标签不匹配 (expected MSSK, found {ktag:#x})"
    );
    let cb_secret = usize::try_from(
        le_u32(&kbuf, layout.bcrypt_key.hardkey_offset).context("KIWI_HARD_KEY cbSecret")?,
    )?;
    ensure!(
        expected_lengths.contains(&cb_secret),
        "BCrypt 密钥长度异常: {cb_secret} 字节"
    );
    let secret_addr = add(key_ptr, (layout.bcrypt_key.hardkey_offset + 4) as u64)?;
    let mut secret = vec![0u8; cb_secret];
    vm.read(secret_addr, &mut secret)?;
    Ok(secret)
}

impl Windows<'_> {
    pub(super) fn inspect_lsass_protection(
        &self,
        process: &Process,
        all: &[Process],
    ) -> ProtectionInfo {
        let mut info = ProtectionInfo {
            protection_type: "Unknown".into(),
            signer: "None".into(),
            ..Default::default()
        };
        if self.vm.isf.field("_EPROCESS", "Protection").is_ok() {
            let raw = self
                .number(process.address, "_EPROCESS", "Protection.Level")
                .or_else(|_| self.number(process.address, "_EPROCESS", "Protection"));
            if let Ok(val) = raw {
                let [level, ..] = val.to_le_bytes();
                let (ptype, signer, audit) = decode_ppl(level);
                info.level_raw = Some(level);
                info.protection_type = ptype.into();
                info.signer = signer.into();
                info.audit = audit;
            }
        } else if self.vm.isf.field("_EPROCESS", "ProtectedProcess").is_ok()
            && let Ok(val) = self.number(process.address, "_EPROCESS", "ProtectedProcess")
        {
            info.protection_type = if val != 0 {
                "Protected".into()
            } else {
                "None".into()
            };
        }
        for p in all {
            if p.exited != 0 {
                continue;
            }
            if p.name.eq_ignore_ascii_case("LsaIso.exe") {
                info.lsaiso_pids.push(p.pid);
                info.credential_guard = true;
            } else if p.name.eq_ignore_ascii_case("Secure System") {
                info.secure_system_pids.push(p.pid);
            }
        }
        info
    }

    fn inspect_lsass_module(
        &self,
        vm: &Memory<'_>,
        module: (&str, u64, u64, String),
        arch: Architecture,
        resources: Option<(&std::path::Path, bool)>,
        job: &Job,
    ) -> Result<(ModuleStatus, Option<Isf>)> {
        let (name, base, size, path) = module;
        let mut status = ModuleStatus {
            name: name.to_owned(),
            found: true,
            base,
            size,
            path,
            ..Default::default()
        };
        let expected_machine: u16 = match arch {
            Architecture::X64 => 0x8664,
            Architecture::X86 => 0x14c,
            _ => 0,
        };
        // Sample page residency (up to 64 evenly spaced pages across the module).
        let total_pages = usize::try_from(size.div_ceil(4096)).unwrap_or(0);
        let sample_count = total_pages.min(64);
        status.total_sample_pages = sample_count;
        if let Some(step) = total_pages.checked_div(sample_count).map(|s| s.max(1)) {
            let mut probe = [0u8; 1];
            for i in 0..sample_count {
                job.check()?;
                let page_off = (i * step) as u64 * 4096;
                if let Ok(addr) = add(base, page_off)
                    && vm.read(addr, &mut probe).is_ok()
                {
                    status.resident_sample_pages += 1;
                }
            }
        }
        job.check()?;
        let mut header = [0u8; 4096];
        if vm.read(base, &mut header).is_ok() {
            status.header_readable = true;
            if let Ok(pe) = pe_symbols::export_header(&header) {
                let width_ok = match arch {
                    Architecture::X64 => pe.wide,
                    Architecture::X86 => !pe.wide,
                    _ => false,
                };
                status.machine_valid = width_ok;
            }
            status.file_version = network_layout::file_version(vm, base).ok();
            if expected_machine != 0 {
                match network::pe_identity_for_machine(vm, base, expected_machine) {
                    Ok(pdb) => {
                        let expected_pdb =
                            name.trim_end_matches(".dll").to_ascii_lowercase() + ".pdb";
                        if pdb.name.eq_ignore_ascii_case(&expected_pdb) {
                            status.pdb = Some(pdb.clone());
                            if let Some((cache, net)) = resources {
                                match windows_symbols::acquire(&pdb, cache, net, job) {
                                    Ok(isf) => {
                                        let valid = PdbIdentity::from_isf(&isf).ok().as_ref()
                                            == Some(&pdb)
                                            && Architecture::from_isf(&isf).ok() == Some(arch);
                                        if valid {
                                            status.symbols_loaded = true;
                                            return Ok((status, Some(isf)));
                                        }
                                        status.symbol_error =
                                            Some("模块 PDB 身份或架构校验不匹配".into());
                                    }
                                    Err(e) => {
                                        job.check()?;
                                        status.symbol_error = Some(format!("{e:#}"));
                                    }
                                }
                            } else {
                                status.symbol_error = Some("未提供模块符号缓存资源上下文".into());
                            }
                        } else {
                            status.symbol_error = Some(format!(
                                "PE 调试信息 PDB 名称异常: expected {expected_pdb}, found {}",
                                pdb.name
                            ));
                        }
                    }
                    Err(e) => {
                        job.check()?;
                        status.symbol_error = Some(format!("PE 调试目录 RSDS/PDB 不可用: {e:#}"));
                    }
                }
            }
        }
        Ok((status, None))
    }

    pub(super) fn lsass(
        &self,
        options: &Options,
        resources: Option<(&std::path::Path, bool)>,
        job: &Job,
    ) -> Result<Results> {
        let arch = Architecture::from_isf(self.vm.isf)?;
        let build = self
            .build_number()
            .context("无法读取 NtBuildNumber，拒绝猜测 LSASS 布局")?;
        // Strict build/architecture gate BEFORE any memory parsing: unknown builds fail explicitly.
        let mut resolved = lsass_layout::select_layout(arch, build, None)?;

        let mut result = self.result(Plugin::WinLsass);
        let (processes, proc_diagnostics) = self.processes_partial(job)?;
        if !proc_diagnostics.is_empty() {
            result.complete = false;
            result.diagnostics.extend(proc_diagnostics);
        }

        let candidates: Vec<&Process> = processes
            .iter()
            .filter(|p| {
                if let Some(pid) = options.pid {
                    p.pid == u64::from(pid)
                } else {
                    p.name.eq_ignore_ascii_case("lsass.exe") && p.exited == 0
                }
            })
            .collect();
        if candidates.len() > 1 {
            Self::issue(
                &mut result,
                "windows.lsass",
                format!(
                    "检测到 {} 个活动 lsass.exe 候选进程（异常线索），将分析首个可读进程",
                    candidates.len()
                ),
            );
        }
        let mut selected = None;
        for proc in &candidates {
            job.check()?;
            match self.process_memory(proc) {
                Ok(vm) => {
                    selected = Some((*proc, vm));
                    break;
                }
                Err(e) => Self::issue(&mut result, format!("PID {} lsass 地址空间", proc.pid), e),
            }
        }
        let Some((process, vm)) = selected else {
            Self::issue(
                &mut result,
                "windows.lsass",
                "未找到可读的 lsass.exe 进程或地址空间",
            );
            *result.kernel_identity.key_mut("lsass")? = serde_json::json!({
                "os_build": build,
                "architecture": arch,
                "layout_profile": resolved.profile,
                "layout_validation": resolved.layout.validation,
                "reveal_secrets": options.reveal_secrets,
                "found": false,
            });
            return Ok(result);
        };

        let mut protection = self.inspect_lsass_protection(process, &processes);
        if protection.credential_guard {
            Self::issue(
                &mut result,
                "Credential Guard",
                format!(
                    "检测到 LsaIso.exe (PID {:?})：Credential Guard 在 VTL1 隔离凭据，离线 LSASS 内存仅含隔离密文块而非明文 NTLM/Kerberos 密钥",
                    protection.lsaiso_pids
                ),
            );
        }

        // Collect loaded modules from both PEB and VADs so paged-out PEB still discovers core DLLs.
        let mut discovered: BTreeMap<String, (u64, u64, String)> = BTreeMap::new();
        match self.dlls_partial(process, job, Some(&mut result)) {
            Ok(dlls) => {
                for (base, size, path, _) in dlls {
                    let short = path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(&path)
                        .to_ascii_lowercase();
                    if CORE_MODULES.contains(&short.as_str()) {
                        discovered.entry(short).or_insert((base, size, path));
                    }
                }
            }
            Err(e) => {
                job.check()?;
                Self::issue(&mut result, format!("PID {} PEB 模块列表", process.pid), e);
            }
        }
        match self.tagged_vads_with_paths(process, &mut result, job) {
            Ok(vads) => {
                for vad in vads {
                    let short = vad
                        .path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(&vad.path)
                        .to_ascii_lowercase();
                    if CORE_MODULES.contains(&short.as_str()) {
                        discovered.entry(short).or_insert((
                            vad.start,
                            vad.end.saturating_sub(vad.start),
                            vad.path,
                        ));
                    }
                }
            }
            Err(e) => {
                job.check()?;
                Self::issue(&mut result, format!("PID {} VAD 模块映射", process.pid), e);
            }
        }

        let mut module_statuses: BTreeMap<String, ModuleStatus> = BTreeMap::new();
        let mut module_isfs: BTreeMap<String, Isf> = BTreeMap::new();
        for name in CORE_MODULES {
            job.check()?;
            if let Some((base, size, path)) = discovered.get(name) {
                let (status, isf) = self.inspect_lsass_module(
                    &vm,
                    (name, *base, *size, path.clone()),
                    arch,
                    resources,
                    job,
                )?;
                if !status.header_readable {
                    Self::issue(
                        &mut result,
                        name,
                        "模块 PE 头所在页面已换出或不可读（可尝试附加 --pagefile/--swapfile）",
                    );
                } else if status.resident_sample_pages < status.total_sample_pages {
                    Self::issue(
                        &mut result,
                        name,
                        format!(
                            "模块存在换页（采样驻留 {}/{} 页），部分凭据或密钥结构可能不可读",
                            status.resident_sample_pages, status.total_sample_pages
                        ),
                    );
                }
                if let Some(isf) = isf {
                    module_isfs.insert(name.to_owned(), isf);
                } else if let Some(err) = &status.symbol_error {
                    Self::issue(
                        &mut result,
                        name,
                        if name == "lsasrv.dll" {
                            format!("核心模块 lsasrv.dll 符号不可用: {err}")
                        } else {
                            format!("模块已加载但缺少精确符号，跳过该认证包解析: {err}")
                        },
                    );
                }
                module_statuses.insert(name.to_owned(), status);
            } else {
                module_statuses.insert(
                    name.to_owned(),
                    ModuleStatus {
                        name: name.to_owned(),
                        found: false,
                        ..Default::default()
                    },
                );
            }
        }

        // Re-check layout if lsasrv exact PDB identity is explicitly mapped.
        if let Some(lsasrv_pdb) = module_statuses
            .get("lsasrv.dll")
            .and_then(|m| m.pdb.as_ref())
        {
            resolved = lsass_layout::select_layout(arch, build, Some(lsasrv_pdb))?;
        }
        let layout = &resolved.layout;
        if layout.validation != "real" {
            Self::issue(
                &mut result,
                "LSASS 布局",
                format!(
                    "布局配置 {} 仅经过合成验证（{}），真实样本请核查输出",
                    resolved.profile, layout.validation
                ),
            );
        }

        // Delegate core extraction so unit tests can also inject module ISFs directly.
        self.extract_lsass_records(
            process,
            &vm,
            layout,
            &resolved,
            build,
            arch,
            &mut protection,
            &module_statuses,
            &module_isfs,
            options.reveal_secrets,
            &mut result,
            job,
        )?;
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn extract_lsass_records(
        &self,
        process: &Process,
        vm: &Memory<'_>,
        layout: &LsassLayout,
        resolved: &lsass_layout::ResolvedLayout,
        build: u32,
        arch: Architecture,
        protection: &mut ProtectionInfo,
        module_statuses: &BTreeMap<String, ModuleStatus>,
        module_isfs: &BTreeMap<String, Isf>,
        reveal_secrets: bool,
        result: &mut Results,
        job: &Job,
    ) -> Result<()> {
        let mut keys = LsaKeys {
            source: "no-pdb",
            ..Default::default()
        };

        // 1. Extract LSA protected-memory keys (IV, h3DesKey, hAesKey) from lsasrv.dll.
        let lsasrv_status = module_statuses.get("lsasrv.dll");
        let lsasrv_isf = module_isfs.get("lsasrv.dll");
        if let (Some(st), Some(isf)) = (lsasrv_status.filter(|s| s.found), lsasrv_isf) {
            keys.source = "pdb";
            match resolve_module_symbol_va(isf, &["InitializationVector"], st) {
                Ok(addr) => {
                    let mut iv = [0u8; 16];
                    match vm.read(addr, &mut iv) {
                        Ok(()) => keys.iv = Some(iv),
                        Err(e) => Self::issue(result, "lsasrv!InitializationVector", e),
                    }
                }
                Err(e) => Self::issue(result, "lsasrv!InitializationVector", e),
            }
            match resolve_module_symbol_va(isf, &["h3DesKey"], st) {
                Ok(addr) => match read_bcrypt_secret(vm, addr, layout, &[24]) {
                    Ok(k) => keys.tdes_key = Some(k),
                    Err(e) => Self::issue(result, "lsasrv!h3DesKey", e),
                },
                Err(e) => Self::issue(result, "lsasrv!h3DesKey", e),
            }
            match resolve_module_symbol_va(isf, &["hAesKey"], st) {
                Ok(addr) => match read_bcrypt_secret(vm, addr, layout, &[16, 24, 32]) {
                    Ok(k) => keys.aes_key = Some(k),
                    Err(e) => Self::issue(result, "lsasrv!hAesKey", e),
                },
                Err(e) => Self::issue(result, "lsasrv!hAesKey", e),
            }
        } else {
            Self::issue(
                result,
                "lsasrv.dll",
                "缺少 lsasrv.dll 精确模块符号（PDB/ISF），无法定位 LogonSessionList 与 LSA 保护密钥（拒绝猜测偏移）",
            );
        }

        let key_status = keys.status_label();
        let pid_str = process.pid.to_string();
        let mut sessions_by_luid: BTreeMap<u64, SessionMeta> = BTreeMap::new();
        let mut pkg_counts: BTreeMap<&'static str, usize> = BTreeMap::new();

        // 2. Walk lsasrv!LogonSessionList (inline LIST_ENTRY[LogonSessionListCount]) and parse MSV1_0 chains.
        if let (Some(st), Some(isf)) = (lsasrv_status.filter(|s| s.found), lsasrv_isf) {
            match resolve_module_symbol_va(isf, &["LogonSessionList"], st) {
                Ok(list_sym) => {
                    let mut heads = Vec::new();
                    let stride = (layout.pointer_size * 2) as u64;
                    if layout.logon_session.supports_bucket_count {
                        match resolve_module_symbol_va(isf, &["LogonSessionListCount"], st) {
                            Ok(cnt_addr) => match vm.uint(cnt_addr, 4) {
                                Ok(raw_cnt) => {
                                    let count = u32::try_from(raw_cnt).unwrap_or(0);
                                    if (1..=MAX_BUCKETS).contains(&count) {
                                        for i in 0..u64::from(count) {
                                            heads.push(add(list_sym, i * stride)?);
                                        }
                                    } else {
                                        Self::issue(
                                            result,
                                            "LogonSessionListCount",
                                            format!(
                                                "桶数量 {count} 超出安全范围 (1..={MAX_BUCKETS})"
                                            ),
                                        );
                                    }
                                }
                                Err(e) => {
                                    job.check()?;
                                    Self::issue(result, "LogonSessionListCount", e);
                                    heads.push(list_sym);
                                }
                            },
                            Err(_) => {
                                heads.push(list_sym);
                            }
                        }
                    } else {
                        heads.push(list_sym);
                    }

                    let ls = &layout.logon_session;
                    let mc = &layout.msv_credentials;
                    let dp = &mc.decrypted_primary;
                    for head in heads {
                        job.check()?;
                        let (entries, issues) =
                            walk_list_entries(vm, head, layout.pointer_size, job)?;
                        for issue in issues {
                            Self::issue(result, "LogonSessionList", issue);
                        }
                        for entry in entries {
                            job.check()?;
                            let mut buf = vec![0u8; ls.entry_size];
                            if let Err(e) = vm.read(entry, &mut buf) {
                                Self::issue(result, format!("LogonSession {}", hex(entry)), e);
                                continue;
                            }
                            let luid = le_u64(&buf, ls.luid_offset).unwrap_or(0);
                            let session_id = le_u32(&buf, ls.session_offset).unwrap_or(0);
                            let logon_type =
                                logon_type_name(le_u32(&buf, ls.logon_type_offset).unwrap_or(0));
                            let logon_time =
                                filetime(le_u64(&buf, ls.logon_time_offset).unwrap_or(0));
                            let user = read_lsa_utf16(
                                vm,
                                add(entry, ls.username_offset as u64)?,
                                layout.pointer_size,
                            )
                            .unwrap_or_else(|e| {
                                Self::issue(
                                    result,
                                    format!("LUID {} UserName", format_luid(luid)),
                                    e,
                                );
                                "<unreadable>".into()
                            });
                            let domain = read_lsa_utf16(
                                vm,
                                add(entry, ls.domain_offset as u64)?,
                                layout.pointer_size,
                            )
                            .unwrap_or_else(|e| {
                                Self::issue(
                                    result,
                                    format!("LUID {} Domain", format_luid(luid)),
                                    e,
                                );
                                "<unreadable>".into()
                            });
                            let meta = SessionMeta {
                                luid_label: format_luid(luid),
                                session_id: session_id.to_string(),
                                user: user.clone(),
                                domain: domain.clone(),
                                logon_type: logon_type.clone(),
                                logon_time: logon_time.clone(),
                            };
                            sessions_by_luid.insert(luid, meta.clone());

                            let cred_ptr = if layout.pointer_size == 8 {
                                le_u64(&buf, ls.credentials_offset).unwrap_or(0)
                            } else {
                                u64::from(le_u32(&buf, ls.credentials_offset).unwrap_or(0))
                            };
                            let mut emitted_msv = false;
                            let mut cur_cred = cred_ptr;
                            let mut seen_creds = HashSet::new();
                            while cur_cred != 0
                                && seen_creds.insert(cur_cred)
                                && seen_creds.len() <= MAX_CRED_CHAIN
                            {
                                job.check()?;
                                let next_cred = match read_ptr(
                                    vm,
                                    add(cur_cred, mc.next_offset as u64)?,
                                    layout.pointer_size,
                                ) {
                                    Ok(n) => n,
                                    Err(e) => {
                                        Self::issue(
                                            result,
                                            format!("MSV credentials {}", hex(cur_cred)),
                                            e,
                                        );
                                        break;
                                    }
                                };
                                let _auth_package_id = vm
                                    .uint(add(cur_cred, mc.auth_package_id_offset as u64)?, 4)
                                    .ok();
                                let mut cur_prim = match read_ptr(
                                    vm,
                                    add(cur_cred, mc.primary_credentials_offset as u64)?,
                                    layout.pointer_size,
                                ) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        Self::issue(
                                            result,
                                            format!("MSV primary ptr {}", hex(cur_cred)),
                                            e,
                                        );
                                        break;
                                    }
                                };
                                let mut seen_prim = HashSet::new();
                                while cur_prim != 0
                                    && seen_prim.insert(cur_prim)
                                    && seen_prim.len() <= MAX_CRED_CHAIN
                                {
                                    job.check()?;
                                    let next_prim = match read_ptr(
                                        vm,
                                        add(cur_prim, mc.primary_next_offset as u64)?,
                                        layout.pointer_size,
                                    ) {
                                        Ok(n) => n,
                                        Err(e) => {
                                            Self::issue(
                                                result,
                                                format!("MSV primary {}", hex(cur_prim)),
                                                e,
                                            );
                                            break;
                                        }
                                    };
                                    let prim_name = match read_lsa_ansi(
                                        vm,
                                        add(cur_prim, mc.primary_name_offset as u64)?,
                                        layout.pointer_size,
                                    ) {
                                        Ok(name) => name,
                                        Err(e) => {
                                            job.check()?;
                                            Self::issue(
                                                result,
                                                format!("MSV primary name {}", hex(cur_prim)),
                                                e,
                                            );
                                            String::new()
                                        }
                                    };
                                    let blob = match read_lsa_bytes(
                                        vm,
                                        add(cur_prim, mc.primary_blob_offset as u64)?,
                                        layout.pointer_size,
                                    ) {
                                        Ok(b) => b,
                                        Err(e) => {
                                            Self::issue(
                                                result,
                                                format!("MSV blob {}", hex(cur_prim)),
                                                e,
                                            );
                                            cur_prim = next_prim;
                                            continue;
                                        }
                                    };
                                    if !blob.is_empty()
                                        && (prim_name.is_empty()
                                            || prim_name.eq_ignore_ascii_case("Primary"))
                                    {
                                        match keys.decrypt(&blob) {
                                            Ok(plain) if plain.len() >= dp.min_size => {
                                                let is_iso = dp
                                                    .is_iso_offset
                                                    .and_then(|o| plain.get(o).copied())
                                                    .is_some_and(|v| v != 0);
                                                let (cred_kind, cred_text) = if is_iso {
                                                    protection.credential_guard = true;
                                                    (
                                                        "Isolated(CredGuard)".to_owned(),
                                                        format!(
                                                            "LsaIso isolated blob ({}B)",
                                                            plain.len()
                                                        ),
                                                    )
                                                } else {
                                                    let flag = |off: usize| {
                                                        plain.get(off).copied().unwrap_or(0) != 0
                                                    };
                                                    let nt = flag(dp.is_nt_offset)
                                                        .then(|| {
                                                            plain.get(
                                                                dp.nt_hash_offset
                                                                    ..dp.nt_hash_offset + 16,
                                                            )
                                                        })
                                                        .flatten();
                                                    let lm = flag(dp.is_lm_offset)
                                                        .then(|| {
                                                            plain.get(
                                                                dp.lm_hash_offset
                                                                    ..dp.lm_hash_offset + 16,
                                                            )
                                                        })
                                                        .flatten();
                                                    let sha1 = flag(dp.is_sha_offset)
                                                        .then(|| {
                                                            plain.get(
                                                                dp.sha1_hash_offset
                                                                    ..dp.sha1_hash_offset + 20,
                                                            )
                                                        })
                                                        .flatten();
                                                    let dpapi_k = dp
                                                        .is_dpapi_offset
                                                        .is_some_and(flag)
                                                        .then(|| {
                                                            dp.dpapi_offset
                                                                .and_then(|o| plain.get(o..o + 16))
                                                        })
                                                        .flatten();
                                                    (
                                                        "NTLM/LM/SHA1".to_owned(),
                                                        format_msv_hashes(
                                                            nt,
                                                            lm,
                                                            sha1,
                                                            dpapi_k,
                                                            reveal_secrets,
                                                        ),
                                                    )
                                                };
                                                result.rows.push(vec![
                                                    pid_str.clone(),
                                                    meta.luid_label.clone(),
                                                    meta.session_id.clone(),
                                                    meta.user.clone(),
                                                    meta.domain.clone(),
                                                    meta.logon_type.clone(),
                                                    "MSV".into(),
                                                    cred_kind,
                                                    cred_text,
                                                    protection.summary(),
                                                    key_status.clone(),
                                                    meta.logon_time.clone(),
                                                ]);
                                                *pkg_counts.entry("msv").or_default() += 1;
                                                emitted_msv = true;
                                            }
                                            Ok(plain) => {
                                                Self::issue(
                                                    result,
                                                    format!("MSV Primary LUID {}", meta.luid_label),
                                                    format!(
                                                        "解密后结构长度 {} 小于声明最小值 {}",
                                                        plain.len(),
                                                        dp.min_size
                                                    ),
                                                );
                                            }
                                            Err(e) => {
                                                Self::issue(
                                                    result,
                                                    format!(
                                                        "MSV Primary 解密 LUID {}",
                                                        meta.luid_label
                                                    ),
                                                    e,
                                                );
                                            }
                                        }
                                    }
                                    cur_prim = next_prim;
                                }
                                cur_cred = next_cred;
                            }
                            if !emitted_msv {
                                result.rows.push(vec![
                                    pid_str.clone(),
                                    meta.luid_label,
                                    meta.session_id,
                                    meta.user,
                                    meta.domain,
                                    meta.logon_type,
                                    "MSV".into(),
                                    "SessionOnly".into(),
                                    "-".into(),
                                    protection.summary(),
                                    key_status.clone(),
                                    meta.logon_time,
                                ]);
                                *pkg_counts.entry("msv").or_default() += 1;
                            }
                        }
                    }
                }
                Err(e) => Self::issue(result, "lsasrv!LogonSessionList", e),
            }
        }

        // 3. WDigest (`wdigest!l_LogSessList`)
        if let (Some(st), Some(isf)) = (
            module_statuses.get("wdigest.dll").filter(|s| s.found),
            module_isfs.get("wdigest.dll"),
        ) {
            match resolve_module_symbol_va(isf, &["l_LogSessList"], st) {
                Ok(head) => {
                    let wd = &layout.wdigest;
                    let (entries, issues) = walk_list_entries(vm, head, layout.pointer_size, job)?;
                    for issue in issues {
                        Self::issue(result, "wdigest!l_LogSessList", issue);
                    }
                    for entry in entries {
                        job.check()?;
                        let luid = match vm.uint(add(entry, wd.luid_offset as u64)?, 8) {
                            Ok(v) => v,
                            Err(e) => {
                                job.check()?;
                                Self::issue(result, format!("WDigest {}", hex(entry)), e);
                                continue;
                            }
                        };
                        let user = match read_lsa_utf16(
                            vm,
                            add(entry, wd.username_offset as u64)?,
                            layout.pointer_size,
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                job.check()?;
                                Self::issue(result, format!("WDigest UserName {}", hex(entry)), e);
                                String::new()
                            }
                        };
                        let domain = match read_lsa_utf16(
                            vm,
                            add(entry, wd.domain_offset as u64)?,
                            layout.pointer_size,
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                job.check()?;
                                Self::issue(result, format!("WDigest Domain {}", hex(entry)), e);
                                String::new()
                            }
                        };
                        let enc = match read_lsa_bytes(
                            vm,
                            add(entry, wd.password_offset as u64)?,
                            layout.pointer_size,
                        ) {
                            Ok(b) => b,
                            Err(e) => {
                                job.check()?;
                                Self::issue(result, format!("WDigest password {}", hex(entry)), e);
                                continue;
                            }
                        };
                        if enc.is_empty() {
                            continue;
                        }
                        let cred_text = match keys.decrypt(&enc) {
                            Ok(plain) => format_secret_text(&plain, reveal_secrets),
                            Err(e) => {
                                Self::issue(
                                    result,
                                    format!("WDigest 解密 {}", format_luid(luid)),
                                    e,
                                );
                                format!("Encrypted({}B)", enc.len())
                            }
                        };
                        let meta = sessions_by_luid.get(&luid);
                        result.rows.push(vec![
                            pid_str.clone(),
                            format_luid(luid),
                            meta.map_or_else(|| "-".into(), |m| m.session_id.clone()),
                            if user.is_empty() {
                                meta.map_or_else(String::new, |m| m.user.clone())
                            } else {
                                user
                            },
                            if domain.is_empty() {
                                meta.map_or_else(String::new, |m| m.domain.clone())
                            } else {
                                domain
                            },
                            meta.map_or_else(|| "-".into(), |m| m.logon_type.clone()),
                            "WDigest".into(),
                            "Password".into(),
                            cred_text,
                            protection.summary(),
                            key_status.clone(),
                            meta.map_or_else(String::new, |m| m.logon_time.clone()),
                        ]);
                        *pkg_counts.entry("wdigest").or_default() += 1;
                    }
                }
                Err(e) => Self::issue(result, "wdigest!l_LogSessList", e),
            }
        }

        // 4. Kerberos (`kerberos!KerbGlobalLogonSessionTable` RTL_AVL_TABLE; AVL node payload is PKIWI_KERBEROS_LOGON_SESSION)
        if let (Some(st), Some(isf)) = (
            module_statuses.get("kerberos.dll").filter(|s| s.found),
            module_isfs.get("kerberos.dll"),
        ) {
            match resolve_module_symbol_va(isf, &["KerbGlobalLogonSessionTable"], st) {
                Ok(table) => {
                    let kb = &layout.kerberos;
                    let (nodes, issues) = walk_rtl_avl_table(vm, table, layout.pointer_size, job)?;
                    for issue in issues {
                        Self::issue(result, "kerberos!KerbGlobalLogonSessionTable", issue);
                    }
                    for node in nodes {
                        job.check()?;
                        let session_ptr = match read_ptr(
                            vm,
                            add(node, kb.avl_payload_offset as u64)?,
                            layout.pointer_size,
                        ) {
                            Ok(p) if p != 0 => p,
                            Ok(_) => continue,
                            Err(e) => {
                                job.check()?;
                                Self::issue(
                                    result,
                                    format!("Kerberos AVL 节点指针 {}", hex(node)),
                                    e,
                                );
                                continue;
                            }
                        };
                        let luid = match vm.uint(add(session_ptr, kb.luid_offset as u64)?, 8) {
                            Ok(v) => v,
                            Err(e) => {
                                job.check()?;
                                Self::issue(
                                    result,
                                    format!("Kerberos 会话 {}", hex(session_ptr)),
                                    e,
                                );
                                continue;
                            }
                        };
                        let user = match read_lsa_utf16(
                            vm,
                            add(session_ptr, kb.username_offset as u64)?,
                            layout.pointer_size,
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                job.check()?;
                                Self::issue(
                                    result,
                                    format!("Kerberos UserName {}", hex(session_ptr)),
                                    e,
                                );
                                String::new()
                            }
                        };
                        let domain = match read_lsa_utf16(
                            vm,
                            add(session_ptr, kb.domain_offset as u64)?,
                            layout.pointer_size,
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                job.check()?;
                                Self::issue(
                                    result,
                                    format!("Kerberos Domain {}", hex(session_ptr)),
                                    e,
                                );
                                String::new()
                            }
                        };
                        let is_iso_cred = match kb.cred_type_offset {
                            Some(off) => match vm.uint(add(session_ptr, off as u64)?, 4) {
                                Ok(t) => t == 1,
                                Err(e) => {
                                    job.check()?;
                                    Self::issue(
                                        result,
                                        format!("Kerberos cred type {}", hex(session_ptr)),
                                        e,
                                    );
                                    false
                                }
                            },
                            None => false,
                        };
                        let enc = if is_iso_cred {
                            Vec::new()
                        } else {
                            match read_lsa_bytes(
                                vm,
                                add(session_ptr, kb.password_offset as u64)?,
                                layout.pointer_size,
                            ) {
                                Ok(b) => b,
                                Err(e) => {
                                    job.check()?;
                                    Self::issue(
                                        result,
                                        format!("Kerberos password {}", hex(session_ptr)),
                                        e,
                                    );
                                    Vec::new()
                                }
                            }
                        };
                        let mut ticket_count = 0usize;
                        for (idx, &t_off) in kb.ticket_lists.iter().enumerate() {
                            job.check()?;
                            let head = add(session_ptr, t_off as u64)?;
                            let (t_entries, t_issues) =
                                walk_list_entries(vm, head, layout.pointer_size, job)?;
                            for issue in t_issues {
                                Self::issue(
                                    result,
                                    format!("Kerberos ticket_list[{idx}] {}", format_luid(luid)),
                                    issue,
                                );
                            }
                            ticket_count += t_entries.len();
                        }
                        if !is_iso_cred && enc.is_empty() && ticket_count == 0 {
                            continue;
                        }
                        let mut parts = Vec::new();
                        if is_iso_cred {
                            protection.credential_guard = true;
                            parts.push("LsaIso isolated credential".into());
                        } else if !enc.is_empty() {
                            match keys.decrypt(&enc) {
                                Ok(plain) => parts.push(format_secret_text(&plain, reveal_secrets)),
                                Err(e) => {
                                    Self::issue(
                                        result,
                                        format!("Kerberos 解密 {}", format_luid(luid)),
                                        e,
                                    );
                                    parts.push(format!("Encrypted({}B)", enc.len()));
                                }
                            }
                        }
                        if ticket_count > 0 {
                            parts.push(format!("CachedTickets={ticket_count}"));
                        }
                        let meta = sessions_by_luid.get(&luid);
                        let cred_kind = if is_iso_cred {
                            "Isolated(CredGuard)".into()
                        } else if enc.is_empty() {
                            "TicketCache".into()
                        } else {
                            "Password/Tickets".into()
                        };
                        result.rows.push(vec![
                            pid_str.clone(),
                            format_luid(luid),
                            meta.map_or_else(|| "-".into(), |m| m.session_id.clone()),
                            if user.is_empty() {
                                meta.map_or_else(String::new, |m| m.user.clone())
                            } else {
                                user
                            },
                            if domain.is_empty() {
                                meta.map_or_else(String::new, |m| m.domain.clone())
                            } else {
                                domain
                            },
                            meta.map_or_else(|| "-".into(), |m| m.logon_type.clone()),
                            "Kerberos".into(),
                            cred_kind,
                            parts.join(" "),
                            protection.summary(),
                            key_status.clone(),
                            meta.map_or_else(String::new, |m| m.logon_time.clone()),
                        ]);
                        *pkg_counts.entry("kerberos").or_default() += 1;
                    }
                }
                Err(e) => Self::issue(result, "kerberos!KerbGlobalLogonSessionTable", e),
            }
        }

        // 5. TSPkg (`tspkg!TSGlobalCredTable` PRTL_AVL_TABLE; dereference pointer, then AVL OrderedPointer -> KIWI_TS_CREDENTIAL)
        if let (Some(st), Some(isf)) = (
            module_statuses.get("tspkg.dll").filter(|s| s.found),
            module_isfs.get("tspkg.dll"),
        ) {
            match resolve_module_symbol_va(isf, &["TSGlobalCredTable"], st) {
                Ok(table_sym) => match read_ptr(vm, table_sym, layout.pointer_size) {
                    Ok(table) if table != 0 => {
                        let ts = &layout.tspkg;
                        let (nodes, issues) =
                            walk_rtl_avl_table(vm, table, layout.pointer_size, job)?;
                        for issue in issues {
                            Self::issue(result, "tspkg!TSGlobalCredTable", issue);
                        }
                        for node in nodes {
                            job.check()?;
                            let cred_ptr = match read_ptr(
                                vm,
                                add(node, ts.avl_payload_offset as u64)?,
                                layout.pointer_size,
                            ) {
                                Ok(p) if p != 0 => p,
                                Ok(_) => continue,
                                Err(e) => {
                                    job.check()?;
                                    Self::issue(
                                        result,
                                        format!("TSPkg AVL 节点指针 {}", hex(node)),
                                        e,
                                    );
                                    continue;
                                }
                            };
                            let luid = match vm.uint(add(cred_ptr, ts.luid_offset as u64)?, 8) {
                                Ok(v) => v,
                                Err(e) => {
                                    job.check()?;
                                    Self::issue(result, format!("TSPkg cred {}", hex(cred_ptr)), e);
                                    continue;
                                }
                            };
                            let primary = match read_ptr(
                                vm,
                                add(cred_ptr, ts.primary_ptr_offset as u64)?,
                                layout.pointer_size,
                            ) {
                                Ok(p) if p != 0 => p,
                                Ok(_) => continue,
                                Err(e) => {
                                    job.check()?;
                                    Self::issue(
                                        result,
                                        format!("TSPkg primary {}", hex(cred_ptr)),
                                        e,
                                    );
                                    continue;
                                }
                            };
                            let user = match read_lsa_utf16(
                                vm,
                                add(primary, ts.primary_username_offset as u64)?,
                                layout.pointer_size,
                            ) {
                                Ok(s) => s,
                                Err(e) => {
                                    job.check()?;
                                    Self::issue(
                                        result,
                                        format!("TSPkg UserName {}", hex(primary)),
                                        e,
                                    );
                                    String::new()
                                }
                            };
                            let domain = match read_lsa_utf16(
                                vm,
                                add(primary, ts.primary_domain_offset as u64)?,
                                layout.pointer_size,
                            ) {
                                Ok(s) => s,
                                Err(e) => {
                                    job.check()?;
                                    Self::issue(
                                        result,
                                        format!("TSPkg Domain {}", hex(primary)),
                                        e,
                                    );
                                    String::new()
                                }
                            };
                            let enc = match read_lsa_bytes(
                                vm,
                                add(primary, ts.primary_password_offset as u64)?,
                                layout.pointer_size,
                            ) {
                                Ok(b) => b,
                                Err(e) => {
                                    job.check()?;
                                    Self::issue(
                                        result,
                                        format!("TSPkg password {}", hex(primary)),
                                        e,
                                    );
                                    continue;
                                }
                            };
                            if enc.is_empty() {
                                continue;
                            }
                            let cred_text = match keys.decrypt(&enc) {
                                Ok(plain) => format_secret_text(&plain, reveal_secrets),
                                Err(e) => {
                                    Self::issue(
                                        result,
                                        format!("TSPkg 解密 {}", format_luid(luid)),
                                        e,
                                    );
                                    format!("Encrypted({}B)", enc.len())
                                }
                            };
                            let meta = sessions_by_luid.get(&luid);
                            result.rows.push(vec![
                                pid_str.clone(),
                                format_luid(luid),
                                meta.map_or_else(|| "-".into(), |m| m.session_id.clone()),
                                if user.is_empty() {
                                    meta.map_or_else(String::new, |m| m.user.clone())
                                } else {
                                    user
                                },
                                if domain.is_empty() {
                                    meta.map_or_else(String::new, |m| m.domain.clone())
                                } else {
                                    domain
                                },
                                meta.map_or_else(|| "-".into(), |m| m.logon_type.clone()),
                                "TSPkg".into(),
                                "Password".into(),
                                cred_text,
                                protection.summary(),
                                key_status.clone(),
                                meta.map_or_else(String::new, |m| m.logon_time.clone()),
                            ]);
                            *pkg_counts.entry("tspkg").or_default() += 1;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        job.check()?;
                        Self::issue(result, "tspkg!TSGlobalCredTable", e);
                    }
                },
                Err(e) => Self::issue(result, "tspkg!TSGlobalCredTable", e),
            }
        }

        // 6. DPAPI MasterKey Cache (`dpapisrv!g_MasterKeyCacheList` on Win8+, `lsasrv!g_MasterKeyCacheList` on Vista/Win7)
        let dpapi_source = if let (Some(st), Some(isf)) = (
            module_statuses.get("dpapisrv.dll").filter(|s| s.found),
            module_isfs.get("dpapisrv.dll"),
        ) {
            Some(("dpapisrv!g_MasterKeyCacheList", st, isf, true))
        } else if build < 9200
            && let (Some(st), Some(isf)) = (lsasrv_status.filter(|s| s.found), lsasrv_isf)
        {
            Some(("lsasrv!g_MasterKeyCacheList", st, isf, false))
        } else {
            None
        };
        if let Some((sym_label, st, isf, require_symbol)) = dpapi_source {
            match resolve_module_symbol_va(isf, &["g_MasterKeyCacheList"], st) {
                Ok(head) => {
                    let dpapi = &layout.dpapi;
                    let (entries, issues) = walk_list_entries(vm, head, layout.pointer_size, job)?;
                    for issue in issues {
                        Self::issue(result, sym_label, issue);
                    }
                    for entry in entries {
                        job.check()?;
                        let mut hdr = vec![0u8; dpapi.key_offset];
                        if let Err(e) = vm.read(entry, &mut hdr) {
                            job.check()?;
                            Self::issue(result, format!("DPAPI entry {}", hex(entry)), e);
                            continue;
                        }
                        let luid = le_u64(&hdr, dpapi.luid_offset).unwrap_or(0);
                        let guid = hdr
                            .get(dpapi.key_guid_offset..dpapi.key_guid_offset + 16)
                            .and_then(|b| format_guid(b).ok())
                            .unwrap_or_else(|| "<invalid-guid>".into());
                        let insert_time =
                            filetime(le_u64(&hdr, dpapi.insert_time_offset).unwrap_or(0));
                        let key_size =
                            usize::try_from(le_u32(&hdr, dpapi.key_size_offset).unwrap_or(0))
                                .unwrap_or(0);
                        if key_size == 0 || key_size > 256 {
                            Self::issue(
                                result,
                                format!("DPAPI {guid}"),
                                format!("MasterKey 长度异常: {key_size} 字节"),
                            );
                            continue;
                        }
                        let mut enc = vec![0u8; key_size];
                        if let Err(e) = vm.read(add(entry, dpapi.key_offset as u64)?, &mut enc) {
                            job.check()?;
                            Self::issue(result, format!("DPAPI {guid} key"), e);
                            continue;
                        }
                        let cred_text = match keys.decrypt(&enc) {
                            Ok(plain) => {
                                let sha1_digest = security::sha1(&plain);
                                if reveal_secrets {
                                    format!(
                                        "GUID={guid} MasterKey={} SHA1={}",
                                        bytes_hex(&plain),
                                        bytes_hex(&sha1_digest)
                                    )
                                } else {
                                    format!(
                                        "GUID={guid} MasterKey=<redacted:{}B> SHA1=<redacted:20B>",
                                        plain.len()
                                    )
                                }
                            }
                            Err(e) => {
                                Self::issue(result, format!("DPAPI {guid} 解密"), e);
                                format!("GUID={guid} Encrypted({key_size}B)")
                            }
                        };
                        let meta = sessions_by_luid.get(&luid);
                        result.rows.push(vec![
                            pid_str.clone(),
                            format_luid(luid),
                            meta.map_or_else(|| "-".into(), |m| m.session_id.clone()),
                            meta.map_or_else(String::new, |m| m.user.clone()),
                            meta.map_or_else(String::new, |m| m.domain.clone()),
                            meta.map_or_else(|| "-".into(), |m| m.logon_type.clone()),
                            "DPAPI".into(),
                            "MasterKey".into(),
                            cred_text,
                            protection.summary(),
                            key_status.clone(),
                            if insert_time.is_empty() {
                                meta.map_or_else(String::new, |m| m.logon_time.clone())
                            } else {
                                insert_time
                            },
                        ]);
                        *pkg_counts.entry("dpapi").or_default() += 1;
                    }
                }
                Err(e) if require_symbol => Self::issue(result, sym_label, e),
                Err(_) => {}
            }
        }

        // Structured metadata (never includes raw key bytes when reveal_secrets is false).
        let key_meta = if reveal_secrets {
            serde_json::json!({
                "source": keys.source,
                "status": key_status,
                "iv_hex": keys.iv.as_ref().map(|b| bytes_hex(b)),
                "aes_key_bits": keys.aes_key.as_ref().map(|k| k.len() * 8),
                "aes_key_hex": keys.aes_key.as_deref().map(bytes_hex),
                "tdes_key_bits": keys.tdes_key.as_ref().map(|k| k.len() * 8),
                "tdes_key_hex": keys.tdes_key.as_deref().map(bytes_hex),
            })
        } else {
            serde_json::json!({
                "source": keys.source,
                "status": key_status,
                "iv_present": keys.iv.is_some(),
                "aes_key_bits": keys.aes_key.as_ref().map(|k| k.len() * 8),
                "tdes_key_bits": keys.tdes_key.as_ref().map(|k| k.len() * 8),
            })
        };
        *result.kernel_identity.key_mut("lsass")? = serde_json::json!({
            "pid": process.pid,
            "process_address": hex(process.address),
            "os_build": build,
            "architecture": arch,
            "layout_manifest_version": resolved.manifest_version,
            "layout_profile": resolved.profile,
            "layout_source": layout.source,
            "layout_validation": layout.validation,
            "layout_matched_by": resolved.matched_by,
            "reveal_secrets": reveal_secrets,
            "protection": protection,
            "keys": key_meta,
            "modules": module_statuses,
            "packages": pkg_counts,
            "disclaimer": "默认输出脱敏摘要；使用 --reveal-secrets 可显式输出完整解密凭据。缺页或缺失精确模块符号不代表无凭据残留"
        });
        Ok(())
    }
}
