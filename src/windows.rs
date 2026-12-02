//! Native Windows x64 memory analysis. Offsets come from exact ISF types.
use crate::bytes::{Checked as _, JsonKey as _};
use crate::{
    Job,
    analysis::Options,
    dump::DumpOptions,
    image::Image,
    linux::{Outcome, Plugin, Request},
    report::hex,
    store::{self, Results},
    symbols::Isf,
    windows_symbols::{self, PdbIdentity},
};
use anyhow::{Context, Result, bail, ensure};
use sha2::Digest;
use std::collections::{BTreeMap, HashSet};

pub mod arch;
pub use arch::Architecture;
use arch::Paging;
mod address_space;
mod amcache;
mod analyze;
mod artifacts;
mod callstack;
mod codec;
mod compatibility;
mod compressed;
pub mod container;
mod creds;
mod crypto;
mod debugregisters;
mod discovery;
mod dispatch;
mod driver_irp;
mod driver_module;
mod drivers;
mod dump;
mod files;
mod get_cell_routine;
pub mod hiber;
mod hive_scan;
mod integrity;
mod legacy_network;
mod lsass;
mod lsass_layout;
#[cfg(test)]
mod lsass_tests;
pub(crate) mod malware;
mod memmap;
mod memory;
mod mft;
mod network;
mod network_layout;
mod objects;
pub mod paging;
mod pe_info;
mod pe_symbols;
mod peb_masquerade;
mod pool;
mod poolscanner;
mod process;
mod process_checks;
mod processors;
mod reference_layer;
mod regex;
mod registry;
mod registry_artifacts;
mod scheduled_tasks;
mod security;
mod service_list;
mod shimcache;
mod skeleton_key;
mod strings;
mod suspended_threads;
mod system_calls;
mod thread_symbols;
mod timeline;
mod truecrypt;
mod unhooked_system_calls;
mod unwind;
mod user_artifacts;
mod user_layout;
mod userassist;
#[cfg(test)]
mod vadwalk_tests;
mod windowstations;
mod wow64;
pub use address_space::Memory;
pub use analyze::analyze;
pub(crate) use analyze::{analyze_resolved, analyze_with_yara, validate_request};
pub use discovery::discover;
pub(crate) use discovery::pe_header;

const MAX_OBJECTS: usize = 1_000_000;
const PHYSICAL_MASK: u64 = 0x000f_ffff_ffff_f000;
fn add(base: u64, offset: u64) -> Result<u64> {
    base.checked_add(offset).context("Windows 对象地址溢出")
}
fn kernel(pointer: u64) -> bool {
    pointer >= 0xffff_8000_0000_0000 && pointer != u64::MAX
}
fn filetime(value: u64) -> String {
    if value == 0 {
        String::new()
    } else {
        value.to_string()
    }
}

fn json_number(isf: &Isf, n: u64, structure: &str, field: &str) -> Result<u64> {
    // The memoized layout answers the common case; fall back to the raw field
    // so a field that fails outer bounds checks still decodes as before.
    let layout = match isf.layout(structure, field) {
        Ok(layout) => layout,
        Err(_) => {
            let ty = &isf.field(structure, field)?["type"];
            // Width unknown here: bound bitfields by the full 64-bit read.
            crate::symbols::Layout {
                offset: 0,
                size: 8,
                bits: (ty["kind"] == "bitfield")
                    .then(|| (ty["bit_position"].as_u64(), ty["bit_length"].as_u64())),
            }
        }
    };
    layout.decode(n)
}

pub struct Windows<'a> {
    pub vm: Memory<'a>,
    pub base: u64,
    pub pdb: PdbIdentity,
}
#[derive(Clone, Debug)]
pub struct Process {
    pub address: u64,
    pub physical: bool,
    pub pid: u64,
    pub ppid: u64,
    pub name: String,
    pub dtb: u64,
    pub threads: u64,
    pub handles: Option<u64>,
    pub created: u64,
    pub exited: u64,
    pub session_id: Option<u64>,
    pub wow64: bool,
}
/// One entry of `PsLoadedModuleList`, shared by `modules` and moddump.
#[derive(Clone, Debug)]
pub(super) struct KernelModule {
    pub name: String,
    pub base: u64,
    pub size: u64,
    pub path: String,
}
impl Process {
    fn row(&self) -> Vec<String> {
        vec![
            self.pid.to_string(),
            self.ppid.to_string(),
            self.name.clone(),
            if self.physical {
                format!("physical:{:#x}", self.address)
            } else {
                hex(self.address)
            },
            self.threads.to_string(),
            self.handles.map(|h| h.to_string()).unwrap_or_default(),
            filetime(self.created),
            filetime(self.exited),
            self.session_id.map(|s| s.to_string()).unwrap_or_default(),
            self.wow64.to_string(),
        ]
    }
}
impl Windows<'_> {
    fn number(&self, b: u64, t: &str, f: &str) -> Result<u64> {
        self.vm.number(b, t, f)
    }
    fn field(&self, b: u64, t: &str, f: &str) -> Result<u64> {
        add(b, self.vm.isf.offset(t, f)?)
    }
    fn symbol(&self, name: &str) -> Result<u64> {
        add(self.base, self.vm.isf.raw_address(name)?)
    }
    fn result(&self, p: Plugin) -> Results {
        Results {
            plugin: p.name().into(),
            columns: p.descriptor().columns.iter().map(|s| (*s).into()).collect(),
            rows: vec![],
            complete: true,
            diagnostics: vec![],
            banner: format!(
                "Windows {:?} {}",
                Architecture::from_isf(self.vm.isf).unwrap_or_default(),
                self.pdb.key()
            ),
            symbol: self.vm.isf.label.clone(),
            page_table: self.vm.root,
            historical: false,
            system: "windows".into(),
            kernel_identity: serde_json::json!({"version":self.version_identity(),"pdb":self.pdb,"architecture":Architecture::from_isf(self.vm.isf).unwrap_or_default(),"container":self.vm.image.format,"kernel_base":self.base,"time_format":"FILETIME"}),
        }
    }
    fn list_partial(&self, head: u64, offset: u64, job: &Job) -> Result<(Vec<u64>, Vec<String>)> {
        ensure!(self.vm.kernel(head), "Windows 链表头非内核地址");
        let mut nodes = Vec::new();
        let mut diagnostics = Vec::new();
        let mut all = HashSet::new();
        for direction in [0, self.vm.pointer_size() as u64] {
            let mut previous = head;
            let mut current = self.vm.pointer(add(head, direction)?)?;
            let mut seen = HashSet::new();
            while current != head {
                job.check()?;
                let read = (|| -> Result<u64> {
                    ensure!(
                        self.vm.kernel(current) && current % self.vm.pointer_size() as u64 == 0,
                        "无效链表地址 {current:#x}"
                    );
                    ensure!(
                        seen.insert(current) && seen.len() <= MAX_OBJECTS,
                        "Windows 链表循环或超限 {current:#x}"
                    );
                    let opposite = self
                        .vm
                        .pointer(add(current, self.vm.pointer_size() as u64 - direction)?)?;
                    if opposite != previous {
                        diagnostics.push(format!("Windows 链表不一致 @ {current:#x} direction {direction}: expected {previous:#x}, found {opposite:#x}"));
                    }
                    let object = current.checked_sub(offset).context("链表成员地址下溢")?;
                    if all.insert(object) {
                        nodes.push(object);
                    }
                    self.vm.pointer(add(current, direction)?)
                })();
                match read {
                    Ok(next) => {
                        previous = current;
                        current = next
                    }
                    Err(e) => {
                        diagnostics.push(format!("链表 @ {head:#x} direction {direction}: {e:#}"));
                        break;
                    }
                }
            }
            if current == head
                && self
                    .vm
                    .pointer(add(head, self.vm.pointer_size() as u64 - direction)?)?
                    != previous
            {
                diagnostics.push(format!(
                    "Windows 链表末尾未闭合 @ {head:#x} direction {direction}"
                ));
            }
        }
        Ok((nodes, diagnostics))
    }
    fn process(&self, address: u64) -> Result<Process> {
        let len = self.vm.isf.size("_EPROCESS", "ImageFileName")?;
        ensure!(len <= 256, "进程名称过长");
        let mut b = vec![0; len];
        self.vm
            .read(self.field(address, "_EPROCESS", "ImageFileName")?, &mut b)?;
        let name = crate::bytes::c_str_lossy(&b);
        let pid = self.number(address, "_EPROCESS", "UniqueProcessId")?;
        ensure!(
            pid <= u32::MAX as u64 && !name.is_empty() && !name.chars().any(char::is_control),
            "无效 EPROCESS"
        );
        let dtb =
            self.number(address, "_EPROCESS", "Pcb.DirectoryTableBase")? & self.vm.root_mask();
        Ok(Process {
            address,
            physical: false,
            pid,
            ppid: self.number(address, "_EPROCESS", "InheritedFromUniqueProcessId")?,
            name,
            dtb,
            threads: self.number(address, "_EPROCESS", "ActiveThreads")?,
            handles: self
                .number(address, "_EPROCESS", "ObjectTable")
                .ok()
                .filter(|p| *p != 0)
                .and_then(|p| self.number(p, "_HANDLE_TABLE", "HandleCount").ok()),
            created: self.number(address, "_EPROCESS", "CreateTime")?,
            exited: self.number(address, "_EPROCESS", "ExitTime")?,
            session_id: self
                .number(address, "_EPROCESS", "Session")
                .ok()
                .filter(|&s| self.vm.kernel(s))
                .and_then(|s| self.number(s, "_MM_SESSION_SPACE", "SessionId").ok()),
            wow64: self
                .number(address, "_EPROCESS", "Wow64Process")
                .or_else(|_| self.number(address, "_EPROCESS", "WoW64Process"))
                .is_ok_and(|p| p != 0),
        })
    }
    pub(crate) fn processes_partial(&self, job: &Job) -> Result<(Vec<Process>, Vec<String>)> {
        let (nodes, mut diagnostics) = self.list_partial(
            self.symbol("PsActiveProcessHead")?,
            self.vm.isf.offset("_EPROCESS", "ActiveProcessLinks")?,
            job,
        )?;
        let mut out = Vec::new();
        for address in nodes {
            job.check()?;
            match self.process(address) {
                Ok(p) => out.push(p),
                Err(e) => diagnostics.push(format!("EPROCESS {address:#x}: {e:#}")),
            }
        }
        Ok((out, diagnostics))
    }
    pub(crate) fn process_memory(&self, p: &Process) -> Result<Memory<'_>> {
        ensure!(!p.physical, "扫描进程没有已验证虚拟地址");
        let user = self
            .number(p.address, "_EPROCESS", "Pcb.UserDirectoryTableBase")
            .unwrap_or(0)
            & self.vm.root_mask();
        ensure!(p.dtb != 0 || user != 0, "进程没有地址空间");
        Ok(Memory::new(
            self.vm.image,
            if p.dtb != 0 { p.dtb } else { user },
            self.vm.isf,
            self.vm.sources,
        ))
    }
    fn issue(r: &mut Results, context: impl std::fmt::Display, error: impl std::fmt::Display) {
        r.complete = false;
        r.diagnostics.push(format!("{context}: {error}"));
    }
    pub fn run(&self, p: Plugin, options: &Options, job: &Job) -> Result<Results> {
        if !matches!(p, Plugin::WinYarascan | Plugin::WinVadyarascan) {
            return self.run_with_yara(p, options, None, job);
        }
        let compiled = crate::analysis::validate_and_compile_pattern(
            p,
            options,
            std::path::Path::new(".zero/rust"),
            false,
            job,
        )?
        .context("YARA 扫描缺少预编译的规则或字节模式")?;
        let mut result = self.run_with_yara(p, options, Some(&compiled.spec), job)?;
        compiled.annotate_result(&mut result);
        Ok(result)
    }
    pub fn run_with_yara(
        &self,
        p: Plugin,
        options: &Options,
        precompiled_yara: Option<&crate::yara::YaraSpec>,
        job: &Job,
    ) -> Result<Results> {
        job.check()?;
        use Plugin::*;
        // Exhaustive on purpose: a new Plugin variant must be routed (or rejected) here.
        match p {
            // Container metadata is answered by container::analyze before any engine exists.
            WinCrashinfo => {
                bail!("windows.crashinfo 仅适用于崩溃转储/小型转储容器，RAW 镜像没有转储头")
            }
            WinCallstack => self.callstack(options, None, job),
            WinDebugRegisters => self.debug_registers(None, job),
            WinPoolScanner => self.pool_scanner(job),
            WinWindowStations => self.window_stations(job),
            WinDesktops => self.desktops(job),
            WinDeskScan => self.deskscan(job),
            WinWindows => self.windows(job),
            WinSuspendedThreads => self.suspended_threads(None, job),
            WinUnhookedSystemCalls => self.unhooked_system_calls(None, job),
            WinDirectSystemCalls | WinIndirectSystemCalls => self.system_calls(p, job),
            WinSkeletonKeyCheck => self.skeleton_key(None, job),
            WinLsass => self.lsass(options, None, job),
            WinTruecryptPassphrase => self.truecrypt_passphrase(options, job),
            WinStrings => self.strings(options, job),
            WinPESymbols => self.pe_symbols(options, None, job),
            WinMemmap => self.memmap(options, None, job),
            WinSvcScanV4 => self.service_scan(options, job),
            WinSvcDiff => self.service_diff(options, job),
            WinSvcList => self.service_list(options, job),
            WinGetCellRoutine => self.get_cell_routine(job),
            WinPebMasquerade => self.peb_masquerade(options, job),
            WinFindEvil => self.findevil(options, job),
            WinDriverModule => self.driver_module(job),
            WinDriverIrp => self.driver_irp(job),
            WinKpcrs => self.kpcrs(job),
            WinVadWalk => self.vad_walk(options, job),
            WinVadRegExScan => self.vad_regex_scan(options, job),
            WinSysteminfo => self.system_info(),
            WinCallbacks | WinUnloadedmodules => self.kernel_artifacts(p, job),
            WinFilescan | WinMutantscan | WinSymlinkscan | WinThrdscan => {
                self.pool_artifacts(p, job)
            }
            WinConnscan | WinSockscan => self.legacy_network(p, job),
            WinDriverscan | WinDrivercheck => self.drivers(p, job),
            WinSvcscan | WinCmdscan | WinConsoles => self.user_artifacts(p, options, job),
            WinModules => self.modules(p, job),
            WinSsdt => self.ssdt(job),
            WinModscan => self.modscan(job),
            WinTimeliner => self.timeliner_with_options(options, None, None, job),
            WinOrphanThreads => self.orphan_threads(job),
            WinVirtmap => self.virtmap(),
            WinStatistics => self.statistics(job),
            WinTimers => self.timers(job),
            WinMbrscan => self.mbrscan(job),
            WinMftscan => self.mftscan(job),
            WinMftscanAds | WinMftscanResidentData => self.mftscan_streams(p, job),
            WinBigpools => self.bigpools(options, job),
            WinDevicetree => self.devicetree(job),
            WinHiveScan => self.hive_scan(job),
            WinHivelist => self.registry(p, options, job),
            WinPrintkey | WinAutoruns | WinUserassist | WinUserAssistV4 | WinGetservicesids
            | WinScheduledTasks | WinScheduledTasksV4 | WinAmcache | WinAmcacheV4
            | WinCertificates | WinShimcache | WinHashdump | WinLsadump | WinCachedump => {
                self.registry_plugin(p, options, job)
            }
            WinNetscan => self.netscan_with_options(options, job, None),
            WinNetstat => self.netstat_with_options(options, job, None),
            WinShimcacheMem => self.shimcache_memory(job),
            WinPsscan | WinPsxview => self.scan_processes(p, options, job),
            WinPslist | WinPstree | WinCmdline | WinGetsids | WinEnvars | WinThreads
            | WinLdrmodules | WinHollowprocesses | WinSuspiciousThreads | WinDlllist
            | WinVadinfo | WinMalfind | WinHandles | WinPrivileges | WinSessions | WinIat
            | WinVerinfo | WinEtwpatch | WinProcessghosting | WinJoblinks => {
                self.process_plugin(p, options, job)
            }
            WinYarascan | WinVadyarascan => {
                let spec = precompiled_yara
                    .with_context(|| format!("{} 缺少预编译的规则或字节模式", p.name()))?;
                let mut result = if p == WinYarascan {
                    crate::yara::physical_results(self.vm.image, p, spec, job)?
                } else {
                    self.process_plugin_with_yara(p, options, Some(spec), job)?
                };
                spec.annotate_library_result(&mut result, job)?;
                Ok(result)
            }
            // File exports go through run_dump with atomic publishing.
            WinProcdump | WinMemdump | WinPedump | WinVaddump | WinDlldump | WinModdump
            | WinDumpfiles => bail!("{} 是转储插件，请使用 dump 入口", p.name()),
            LinuxBoottime
            | LinuxTimeliner
            | LinuxCapabilities
            | LinuxEnvars
            | LinuxPsaux
            | LinuxPstree
            | LinuxMaps
            | LinuxLsof
            | LinuxSockstat
            | LinuxKmsg
            | LinuxMalfind
            | LinuxMountinfo
            | LinuxPagecacheFiles
            | LinuxPagecacheInodePages
            | LinuxPagecacheRecoverFs
            | LinuxBash
            | LinuxElfs
            | LinuxLibraryList
            | LinuxIpAddr
            | LinuxIpLink
            | Fbdev
            | PsCallStack
            | VmaRegExScan
            | LinuxSockscan
            | LinuxPsscan
            | Kallsyms
            | ModuleExtract
            | Modxview
            | ProcessSpoofing
            | LinuxPslist
            | CheckExec
            | Iomem
            | Ioports
            | Ptrace
            | KeyboardNotifiers
            | Psstate
            | Capabilities
            | Fdsummary
            | Procdump
            | Memdump
            | Elfdump
            | Pslist
            | Pstree
            | Lsmod
            | Psaux
            | Envars
            | Maps
            | Lsof
            | Sockstat
            | Netscan
            | Banners
            | Pwd
            | Pscred
            | Threads
            | Mountinfo
            | CheckCreds
            | Dmesg
            | Systeminfo
            | Elfs
            | Bash
            | Zsh
            | Malfind
            | Psxview
            | CheckModules
            | CheckSyscall
            | CheckIdt
            | TtyCheck
            | HiddenModules
            | LibraryList
            | Pidhashtable
            | Vmcoreinfo
            | IpAddr
            | IpLink
            | CheckAfinfo
            | Kthreads
            | Netfilter
            | Tracepoints
            | Ftrace
            | Ebpf
            | Boottime
            | Pagecache
            | PerfEvents
            | Vmayarascan
            | LinuxYarascan
            | LinuxContainers => bail!("{} 不是 Windows 插件", p.name()),
        }
    }
    fn system_info(&self) -> Result<Results> {
        let mut result = self.result(Plugin::WinSysteminfo);
        result.rows = vec![
            vec!["OS".into(), "Windows".into()],
            vec![
                "Architecture".into(),
                format!("{:?}", Architecture::from_isf(self.vm.isf)?),
            ],
            vec!["PDB".into(), self.pdb.key()],
            vec!["KernelBase".into(), hex(self.base)],
            vec!["DTB".into(), hex(self.vm.root)],
            vec!["ImageSHA256".into(), self.vm.image.digest.clone()],
            vec!["ISFSHA256".into(), self.vm.isf.digest.clone()],
            vec![
                "Validation".into(),
                "PE/PDB/System/DTB/list entry validated".into(),
            ],
        ];
        if let Ok(address) = self.symbol("NtBuildNumber") {
            result.rows.push(vec![
                "Build".into(),
                (self.vm.uint(address, 4)? & 0xffff).to_string(),
            ]);
        }
        for key in ["product", "major", "minor", "product_type", "evidence"] {
            if let Some(value) = result.kernel_identity.key("version").get(key) {
                result.rows.push(vec![key.into(), value.to_string()]);
            }
        }
        Ok(result)
    }
    /// Kernel-mode System threads whose start address has no owning module.
    fn orphan_threads(&self, job: &Job) -> Result<Results> {
        let mut result = self.result(Plugin::WinOrphanThreads);
        let threads = self.run(
            Plugin::WinThreads,
            &Options {
                pid: Some(4),
                ..Default::default()
            },
            job,
        )?;
        result.complete = threads.complete;
        result.diagnostics = threads.diagnostics;
        for row in threads.rows {
            let start = u64::from_str_radix(row.at(5)?.trim_start_matches("0x"), 16).unwrap_or(0);
            if self.vm.kernel(start) && row.at(6)?.is_empty() {
                result.rows.push(vec![
                    row.at(0)?.clone(),
                    row.at(2)?.clone(),
                    row.at(3)?.clone(),
                    row.at(5)?.clone(),
                    row.at(7)?.clone(),
                ]);
            }
        }
        Ok(result)
    }
    /// Registry plugins run against the Registry process view, falling back to the kernel view.
    fn registry_plugin(&self, p: Plugin, options: &Options, job: &Job) -> Result<Results> {
        let (processes, diagnostics) = self.processes_partial(job)?;
        let owners: Vec<_> = processes
            .iter()
            .filter(|process| {
                process.name == "Registry" && process.ppid == 4 && process.exited == 0
            })
            .collect();
        ensure!(owners.len() <= 1, "Registry 进程归属歧义");
        let registry = owners
            .first()
            .map(|process| {
                Ok::<_, anyhow::Error>(Windows {
                    vm: self.process_memory(process)?,
                    base: self.base,
                    pdb: self.pdb.clone(),
                })
            })
            .transpose()?;
        let run = |engine: &Windows<'_>| -> Result<Results> {
            match p {
                Plugin::WinAutoruns => engine.autoruns(options, job),
                Plugin::WinUserassist => engine.userassist(options, job),
                Plugin::WinUserAssistV4 => engine.userassist_canonical(options, job),
                Plugin::WinGetservicesids => engine.service_sids(job),
                Plugin::WinScheduledTasksV4 => engine.scheduled_tasks_canonical(job),
                Plugin::WinScheduledTasks => engine.scheduled_tasks(job),
                Plugin::WinAmcache => engine.amcache(job),
                Plugin::WinAmcacheV4 => engine.amcache_canonical(job),
                Plugin::WinCertificates => engine.certificates(job),
                Plugin::WinShimcache => engine.shimcache(job),
                Plugin::WinHashdump => engine.hashdump(job),
                Plugin::WinLsadump => engine.lsadump(job),
                Plugin::WinCachedump => engine.cachedump(job),
                Plugin::WinPrintkey => engine.registry(p, options, job),
                other => bail!("注册表路由缺少插件 {}", other.name()),
            }
        };
        let mut result = match &registry {
            None => run(self)?,
            Some(registry) => {
                // Registry 进程视图失败（如 crash dump 未保存其页表）时回退内核视图。
                match run(registry) {
                    Ok(result) => result,
                    Err(rehosted) => {
                        let mut result = run(self)?;
                        result.complete = false;
                        result.diagnostics.push(format!(
                            "Registry 进程视图失败，已回退内核视图: {rehosted:#}"
                        ));
                        result
                    }
                }
            }
        };
        if !diagnostics.is_empty() {
            result.complete = false;
            result.diagnostics.extend(diagnostics);
        }
        if let (Some(owner), Some(registry)) = (owners.first(), registry.as_ref()) {
            *result.kernel_identity.key_mut("registry_process")? = serde_json::json!({"pid":owner.pid,"address":owner.address,"dtb":registry.vm.root,"kernel_dtb":self.vm.root});
        }
        Ok(result)
    }
    /// Per-process plugins over the (possibly partial) active process list.
    fn process_plugin(&self, p: Plugin, options: &Options, job: &Job) -> Result<Results> {
        self.process_plugin_with_yara(p, options, None, job)
    }

    pub(super) fn options_pid_set(options: &Options) -> Option<HashSet<u64>> {
        if options.pid.is_none() && options.pids.is_empty() {
            return None;
        }
        let mut set = HashSet::new();
        if let Some(pid) = options.pid {
            set.insert(u64::from(pid));
        }
        for &pid in &options.pids {
            set.insert(u64::from(pid));
        }
        Some(set)
    }

    /// 进程血缘闭包：给定目标 PID 集合，保留所有目标及其全部祖先与子孙进程。
    fn lineage_closure(processes: &[Process], targets: &HashSet<u64>) -> HashSet<u64> {
        let mut ppid_by_pid = std::collections::HashMap::with_capacity(processes.len());
        let mut children_by_pid: std::collections::HashMap<u64, Vec<u64>> =
            std::collections::HashMap::new();
        for proc in processes {
            ppid_by_pid.insert(proc.pid, proc.ppid);
            children_by_pid.entry(proc.ppid).or_default().push(proc.pid);
        }
        let mut keep = HashSet::new();
        let mut visited_desc = HashSet::new();
        let mut stack = Vec::new();
        for proc in processes {
            if targets.contains(&proc.pid) {
                keep.insert(proc.pid);
                if visited_desc.insert(proc.pid) {
                    stack.push(proc.pid);
                }
            }
        }
        // 向上补齐全部祖先（仅写入 keep，不污染向下遍历 visited_desc）。
        let seeds: Vec<u64> = keep.iter().copied().collect();
        for seed in seeds {
            let mut cur = seed;
            let mut seen_up = HashSet::from([seed]);
            for _ in 0..=processes.len() {
                let Some(&parent) = ppid_by_pid.get(&cur) else {
                    break;
                };
                if parent == cur || !ppid_by_pid.contains_key(&parent) || !seen_up.insert(parent) {
                    break;
                }
                keep.insert(parent);
                cur = parent;
            }
        }
        // 向下补齐全部子孙（使用独立 visited_desc，避免目标同时包含祖先与子孙时漏掉中间节点的其他子孙）。
        while let Some(pid) = stack.pop() {
            if let Some(children) = children_by_pid.get(&pid) {
                for &child in children {
                    if visited_desc.insert(child) {
                        keep.insert(child);
                        stack.push(child);
                    }
                }
            }
        }
        keep
    }

    /// 读取 pstree 追加列：SeAuditProcessCreationInfo.ImageFileName、PEB CommandLine 与 ImagePathName。
    fn pstree_context(&self, p: &Process, r: &mut Results) -> [String; 3] {
        let audit = if self
            .vm
            .isf
            .has_field("_EPROCESS", "SeAuditProcessCreationInfo")
            && self
                .vm
                .isf
                .has_field("_SE_AUDIT_PROCESS_CREATION_INFO", "ImageFileName")
            && self.vm.isf.has_field("_OBJECT_NAME_INFORMATION", "Name")
        {
            match (|| -> Result<String> {
                let info = self.field(p.address, "_EPROCESS", "SeAuditProcessCreationInfo")?;
                let name = self.number(info, "_SE_AUDIT_PROCESS_CREATION_INFO", "ImageFileName")?;
                if name == 0 {
                    return Ok(String::new());
                }
                ensure!(self.vm.kernel(name), "SeAudit ImageFileName 无效");
                self.vm
                    .unicode(self.field(name, "_OBJECT_NAME_INFORMATION", "Name")?)
            })() {
                Ok(s) => s,
                Err(e) => {
                    Self::issue(r, format!("PID {} pstree Audit", p.pid), format!("{e:#}"));
                    String::new()
                }
            }
        } else {
            String::new()
        };
        let (cmd, path) = if p.pid > 4
            && self.vm.isf.has_field("_PEB", "ProcessParameters")
            && self
                .vm
                .isf
                .has_field("_RTL_USER_PROCESS_PARAMETERS", "CommandLine")
            && self
                .vm
                .isf
                .has_field("_RTL_USER_PROCESS_PARAMETERS", "ImagePathName")
        {
            match (|| -> Result<Option<(String, String)>> {
                let Some(peb) = self.peb(p)? else {
                    return Ok(None);
                };
                let vm = self.process_memory(p)?;
                let params = vm.number(peb, "_PEB", "ProcessParameters")?;
                if params == 0 {
                    return Ok(None);
                }
                let cmd = vm
                    .unicode(add(
                        params,
                        self.vm
                            .isf
                            .offset("_RTL_USER_PROCESS_PARAMETERS", "CommandLine")?,
                    )?)
                    .unwrap_or_default();
                let path = vm
                    .unicode(add(
                        params,
                        self.vm
                            .isf
                            .offset("_RTL_USER_PROCESS_PARAMETERS", "ImagePathName")?,
                    )?)
                    .unwrap_or_default();
                Ok(Some((cmd, path)))
            })() {
                Ok(Some(pair)) => pair,
                Ok(None) => (String::new(), String::new()),
                Err(e) => {
                    Self::issue(r, format!("PID {} pstree PEB", p.pid), format!("{e:#}"));
                    (String::new(), String::new())
                }
            }
        } else {
            (String::new(), String::new())
        };
        [audit, cmd, path]
    }

    fn process_plugin_with_yara(
        &self,
        p: Plugin,
        options: &Options,
        precompiled_yara: Option<&crate::yara::YaraSpec>,
        job: &Job,
    ) -> Result<Results> {
        let mut result = self.result(p);
        let (processes, diagnostics) = self.processes_partial(job)?;
        result.complete = diagnostics.is_empty();
        result.diagnostics = diagnostics;
        let thread_modules = if p == Plugin::WinThreads {
            Some(self.modules(Plugin::WinModules, job)?)
        } else {
            None
        };
        if let Some(modules) = &thread_modules
            && !modules.complete
        {
            result.complete = false;
            result.diagnostics.extend(modules.diagnostics.clone());
        }
        let handle_layout = (p == Plugin::WinHandles).then(|| self.object_header_layout());
        let mut vad_yara_scanner = precompiled_yara.map(crate::yara::YaraSpec::scanner);
        let pid_filter = Self::options_pid_set(options);
        let kept_pids = if p == Plugin::WinPstree {
            pid_filter
                .as_ref()
                .map(|targets| Self::lineage_closure(&processes, targets))
        } else {
            pid_filter.clone()
        };
        for process in processes
            .into_iter()
            .filter(|proc| kept_pids.as_ref().is_none_or(|set| set.contains(&proc.pid)))
        {
            job.check()?;
            let mut output_limit = false;
            let read = match p {
                Plugin::WinPslist => {
                    result.rows.push(process.row());
                    Ok(())
                }
                Plugin::WinPstree => {
                    let mut row = process.row();
                    row.extend(self.pstree_context(&process, &mut result));
                    result.rows.push(row);
                    Ok(())
                }
                Plugin::WinCmdline => self.cmdline(&process, &mut result),
                Plugin::WinGetsids => self.sids(&process, &mut result, job),
                Plugin::WinEnvars => self.environments(&process, &mut result, job),
                Plugin::WinThreads => thread_modules
                    .as_ref()
                    .context("线程模块未加载")
                    .and_then(|modules| self.thread_rows(&process, &mut result, modules, job)),
                Plugin::WinLdrmodules
                | Plugin::WinHollowprocesses
                | Plugin::WinSuspiciousThreads => self.malware(&process, p, &mut result, job),
                Plugin::WinDlllist => self.dlllist(&process, options, &mut result, job),
                Plugin::WinVadinfo | Plugin::WinMalfind => {
                    self.vad_result(&process, p, options, &mut result, job)
                }
                Plugin::WinHandles => handle_layout
                    .as_ref()
                    .context("句柄对象头布局未初始化")
                    .and_then(|layout| {
                        self.handles_with_layout(&process, layout, &mut result, job)
                    }),
                Plugin::WinPrivileges => self.privileges(&process, &mut result),
                Plugin::WinSessions => self.session(&process, &mut result),
                Plugin::WinIat => self.iat(&process, &mut result, job),
                Plugin::WinVerinfo => self.verinfo(&process, &mut result, job),
                Plugin::WinEtwpatch => self.etwpatch(&process, &mut result, job),
                Plugin::WinProcessghosting => self.processghosting(&process, &mut result, job),
                Plugin::WinJoblinks => self.joblink(&process, &mut result),
                Plugin::WinVadyarascan => vad_yara_scanner
                    .as_mut()
                    .context("windows.vadyarascan 缺少预编译的规则或字节模式")
                    .and_then(|scanner| {
                        self.vad_yara_scan_with_scanner(&process, scanner, &mut result, job)
                            .map(|limit_reached| output_limit = limit_reached)
                    }),
                _ => bail!("不支持的 Windows 插件 {}", p.name()),
            };
            if let Err(e) = read {
                job.check()?;
                Self::issue(
                    &mut result,
                    format!("PID {} @ {:#x}", process.pid, process.address),
                    format!("{e:#}"),
                );
            }
            if output_limit {
                break;
            }
        }
        if p == Plugin::WinVerinfo && pid_filter.is_none() {
            self.module_versions(&mut result, job)?;
        }
        Ok(result)
    }
    fn module_type(&self) -> Result<&'static str> {
        for name in ["_KLDR_DATA_TABLE_ENTRY", "_LDR_DATA_TABLE_ENTRY"] {
            if self.vm.isf.offset(name, "InLoadOrderLinks").is_ok() {
                return Ok(name);
            }
        }
        bail!("缺少内核模块条目类型")
    }
    fn modules(&self, p: Plugin, job: &Job) -> Result<Results> {
        let mut r = self.result(p);
        for module in self.modules_partial(job, &mut r)? {
            r.rows.push(vec![
                module.name,
                hex(module.base),
                module.size.to_string(),
                module.path,
            ]);
        }
        Ok(r)
    }
    /// PsLoadedModuleList 遍历，供 modules 与 moddump 共用。
    fn modules_partial(&self, job: &Job, r: &mut Results) -> Result<Vec<KernelModule>> {
        self.module_entries(job, r, true)
    }
    /// Collect loaded Windows kernel module ranges and append partial/truncation diagnostics
    /// for inspector region annotation.
    pub(crate) fn inspect_kernel_modules(
        &self,
        job: &Job,
        diagnostics: &mut Vec<String>,
    ) -> Result<Vec<(u64, u64, String, String)>> {
        const LIMIT: usize = 4096;
        let mut dummy = self.result(Plugin::WinModules);
        let modules = match self.module_entries(job, &mut dummy, true) {
            Ok(modules) => modules,
            Err(err) => {
                job.check()?;
                diagnostics.push(format!("Windows 内核模块标注失败: {err:#}"));
                return Ok(Vec::new());
            }
        };
        if !dummy.diagnostics.is_empty() {
            diagnostics.push(format!(
                "Windows 内核模块标注部分缺失 ({} 条): {}",
                dummy.diagnostics.len(),
                dummy
                    .diagnostics
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        if modules.len() > LIMIT {
            diagnostics.push(format!(
                "Windows 内核模块标注达到上限 {LIMIT} 条（共 {} 条，其余模块未载入）",
                modules.len()
            ));
        }
        let mut out = Vec::with_capacity(modules.len().min(LIMIT));
        for m in modules.into_iter().take(LIMIT) {
            job.check()?;
            if m.base == 0 || m.size == 0 {
                continue;
            }
            let end = m.base.saturating_add(m.size);
            if end > m.base {
                out.push((m.base, end, m.name, m.path));
            }
        }
        Ok(out)
    }
    /// Ownership lookups need BaseDllName and ranges; do not read optional
    /// FullDllName pages unless the caller actually displays the path.
    fn module_entries(&self, job: &Job, r: &mut Results, paths: bool) -> Result<Vec<KernelModule>> {
        let module_type = self.module_type()?;
        let (modules, diagnostics) = self.list_partial(
            self.symbol("PsLoadedModuleList")?,
            self.vm.isf.offset(module_type, "InLoadOrderLinks")?,
            job,
        )?;
        if !diagnostics.is_empty() {
            r.complete = false;
            r.diagnostics.extend(diagnostics);
        }
        let mut out = Vec::new();
        for address in modules {
            let read = (|| -> Result<KernelModule> {
                Ok(KernelModule {
                    base: self.number(address, module_type, "DllBase")?,
                    size: self.number(address, module_type, "SizeOfImage")?,
                    name: match self
                        .vm
                        .unicode(self.field(address, module_type, "BaseDllName")?)
                    {
                        Ok(name) => name,
                        Err(e) => {
                            Self::issue(r, format!("module {address:#x} BaseDllName"), e);
                            String::new()
                        }
                    },
                    path: if paths {
                        match self
                            .vm
                            .unicode(self.field(address, module_type, "FullDllName")?)
                        {
                            Ok(path) => path,
                            Err(e) => {
                                Self::issue(r, format!("module {address:#x} FullDllName"), e);
                                String::new()
                            }
                        }
                    } else {
                        String::new()
                    },
                })
            })();
            match read {
                Ok(module) => out.push(module),
                Err(e) => Self::issue(r, hex(address), e),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod yara_wrapper_tests {
    use super::*;

    #[test]
    fn windows_run_keeps_all_legacy_yara_inputs() -> Result<()> {
        let (mut bytes, isf) = super::tests::fixture();
        bytes[0x200..0x206].copy_from_slice(b"NEEDLE");
        let image = super::tests::image(&bytes);
        let engine = Windows {
            vm: Memory::new(&image, 0x1000, &isf, None),
            base: super::tests::K,
            pdb: PdbIdentity::from_isf(&isf)?,
        };
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("example.yar");
        let rule = r#"rule legacy { strings: $a = "NEEDLE" condition: $a }"#;
        std::fs::write(&file, rule)?;
        for options in [
            Options {
                pattern: Some("NEEDLE".into()),
                ..Options::default()
            },
            Options {
                yara_file: Some(file),
                ..Options::default()
            },
            Options {
                yara_rules: Some(rule.into()),
                ..Options::default()
            },
        ] {
            let job = Job::default();
            let result = engine.run(Plugin::WinYarascan, &options, &job)?;
            assert_eq!(result.rows.len(), 1);
            assert_eq!(
                result.rows[0][1],
                if options.pattern.is_some() {
                    "pattern"
                } else {
                    "legacy"
                }
            );
            let result = engine.run(
                Plugin::WinVadyarascan,
                &Options {
                    pid: Some(1000),
                    ..options
                },
                &job,
            )?;
            assert!(result.rows.is_empty());
        }
        Ok(())
    }
}
