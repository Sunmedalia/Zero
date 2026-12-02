//! Cross-plugin entity correlation (Process Dossier) and multi-plugin Triage Playbooks
//! inspired by MemProcFS FindEvil and Moneta noise classification.
//!
//! All findings are strictly factual structural clues linked back to their source
//! plugin and coverage boundary (complete vs. partial/missing-page diagnostics).
use crate::{
    Job,
    analysis::{self, Options, Os},
    linux::{Outcome, Plugin, Request, Session},
    store::Results,
    windows::malware::{
        AnomalyKind, LeadPriority, assess_exec_region_noise, assess_malfind_preview,
        is_benign_non_code_mapping, is_clr_runtime_module, is_script_jit_module,
        is_script_jit_process, path_basename_lower,
    },
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::Path,
};

pub use crate::windows::malware::LeadPriority as SignalPriority;

const MAX_DOSSIER_ROWS_PER_SECTION: usize = 200;

fn default_true() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TriagePlaybook {
    #[default]
    Auto,
    LinuxQuick,
    WindowsQuick,
}

impl TriagePlaybook {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::LinuxQuick => "linux-quick",
            Self::WindowsQuick => "windows-quick",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessLink {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub offset: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceSignal {
    /// Legacy Chinese display level ("高关注" / "中关注" / "低关注" / "信息" / "覆盖受限").
    pub level: String,
    /// Structured Moneta/FindEvil priority tier (`high` / `medium` / `low` / `info`).
    #[serde(default)]
    pub priority: SignalPriority,
    /// Structured anomaly code (e.g. `HOLLOWED`, `IMPLANTED_PE`, `IAT_HOOK`, `INLINE_HOOK`,
    /// `PE_HDR_MOD`, `MOD_STOMPING`, `PRIVATE_EXEC`, `UNBACKED_CODE`, `PEB_UNLINKED`, `ETW_PATCH`).
    #[serde(default)]
    pub anomaly: String,
    /// Risk dimension bucket (`injection` / `hollowing` / `hooking` / `tampering` / `masquerade` /
    /// `thread` / `hidden_process` / `ghosting` / `network` / `kernel` / `coverage`).
    #[serde(default)]
    pub dimension: String,
    pub category: String,
    pub plugin: String,
    /// Optional address/object anchor for direct inspection (`zero inspect` / TUI `x`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Optional associated module path for module-entity correlation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Moneta-style noise reason when downgraded by an explainable benign pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noise_reason: Option<String>,
    /// Triage prioritization score contribution (reduced when `noise_reason` is set).
    #[serde(default)]
    pub score: u32,
    /// Whether the source plugin view was complete when producing this signal.
    #[serde(default = "default_true")]
    pub source_complete: bool,
    pub summary: String,
    pub detail: String,
}

impl EvidenceSignal {
    #[allow(clippy::too_many_arguments)]
    fn build(
        priority: SignalPriority,
        anomaly: impl Into<String>,
        dimension: impl Into<String>,
        category: impl Into<String>,
        plugin: impl Into<String>,
        address: Option<String>,
        module: Option<String>,
        noise_reason: Option<String>,
        source_complete: bool,
        summary: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        let score = if noise_reason.is_some() {
            match priority {
                SignalPriority::High => 12,
                SignalPriority::Medium => 6,
                SignalPriority::Low => 2,
                SignalPriority::Info => 0,
            }
        } else {
            priority.base_score()
        };
        Self {
            level: priority.level_zh().into(),
            priority,
            anomaly: anomaly.into(),
            dimension: dimension.into(),
            category: category.into(),
            plugin: plugin.into(),
            address: address.filter(|s| !s.trim().is_empty()),
            module: module.filter(|s| !s.trim().is_empty()),
            noise_reason: noise_reason.filter(|s| !s.trim().is_empty()),
            score,
            source_complete,
            summary: summary.into(),
            detail: detail.into(),
        }
    }

    fn coverage_limit(
        plugin: impl Into<String>,
        summary: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            level: "覆盖受限".into(),
            priority: SignalPriority::Info,
            anomaly: "COVERAGE_LIMIT".into(),
            dimension: "coverage".into(),
            category: "完整性".into(),
            plugin: plugin.into(),
            address: None,
            module: None,
            noise_reason: None,
            score: 0,
            source_complete: false,
            summary: summary.into(),
            detail: detail.into(),
        }
    }

    pub fn is_actionable(&self) -> bool {
        self.anomaly != "COVERAGE_LIMIT"
            && self.noise_reason.is_none()
            && self.priority >= SignalPriority::Medium
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SectionSummary {
    pub plugin: String,
    pub label: String,
    pub complete: bool,
    pub cached: bool,
    pub total_rows: usize,
    pub matched_rows: usize,
    pub truncated: bool,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub diagnostics: Vec<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DossierReport {
    pub pid: u32,
    pub os: String,
    pub process_name: String,
    pub ppid: Option<u32>,
    pub offset: String,
    pub banner: String,
    pub symbol: String,
    pub complete: bool,
    #[serde(default)]
    pub risk_score: u32,
    #[serde(default)]
    pub max_priority: SignalPriority,
    #[serde(default)]
    pub dimensions: Vec<String>,
    #[serde(default)]
    pub noise_suppressed: usize,
    pub ancestors: Vec<ProcessLink>,
    pub children: Vec<ProcessLink>,
    pub signals: Vec<EvidenceSignal>,
    #[serde(default)]
    pub module_entities: Vec<EntitySignalGroup>,
    pub sections: Vec<SectionSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlaybookPluginStatus {
    pub plugin: String,
    pub label: String,
    pub complete: bool,
    pub cached: bool,
    pub rows: usize,
    pub diagnostics: Vec<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EntitySignalGroup {
    pub entity_type: String,
    pub entity_id: String,
    pub name: String,
    pub signal_count: usize,
    #[serde(default)]
    pub actionable_signals: usize,
    #[serde(default)]
    pub noise_suppressed: usize,
    #[serde(default)]
    pub max_priority: SignalPriority,
    #[serde(default)]
    pub risk_score: u32,
    #[serde(default)]
    pub dimensions: Vec<String>,
    #[serde(default)]
    pub source_plugins: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_pids: Vec<u32>,
    pub signals: Vec<EvidenceSignal>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TriageSummary {
    pub total_entities: usize,
    pub high_priority_entities: usize,
    pub medium_priority_entities: usize,
    pub module_entities: usize,
    pub total_signals: usize,
    pub actionable_signals: usize,
    pub noise_suppressed: usize,
    pub partial_plugins: usize,
    pub failed_plugins: usize,
    pub semantics_note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TriageReport {
    pub playbook: String,
    pub os: String,
    pub banner: String,
    pub symbol: String,
    pub complete: bool,
    #[serde(default)]
    pub summary: TriageSummary,
    pub plugins: Vec<PlaybookPluginStatus>,
    pub entities: Vec<EntitySignalGroup>,
    #[serde(default)]
    pub module_entities: Vec<EntitySignalGroup>,
    pub kernel_signals: Vec<EvidenceSignal>,
}

/// Per-process Moneta context accumulated across plugins (process name, loaded CLR/JIT modules).
#[derive(Clone, Debug, Default)]
struct ProcessContext {
    name: String,
    has_clr: bool,
    has_script_jit: bool,
}

impl ProcessContext {
    fn record_name(&mut self, name: &str) {
        if self.name.is_empty() && !name.is_empty() {
            self.name = name.to_owned();
        }
        if is_script_jit_process(name) {
            self.has_script_jit = true;
        }
    }
    fn record_module(&mut self, path: &str) {
        if is_clr_runtime_module(path) {
            self.has_clr = true;
        }
        if is_script_jit_module(path) {
            self.has_script_jit = true;
        }
    }
}

pub enum DossierOutcome {
    Ready(Box<DossierReport>),
    Choose(Vec<String>),
}

pub enum TriageOutcome {
    Ready(Box<TriageReport>),
    Choose(Vec<String>),
}

/// Request parameters shared by `correlate_pid` and `run_triage`.
pub struct DossierRequest<'a> {
    pub image: &'a Path,
    pub symbols: &'a Path,
    pub choice: Option<&'a str>,
    pub cache: &'a Path,
    pub use_cache: bool,
    pub network: bool,
    pub options: &'a Options,
}

/// Find a column index matching any candidate header name (case-insensitive).
pub fn find_column(columns: &[String], candidates: &[&str]) -> Option<usize> {
    columns.iter().position(|col| {
        let lower = col.trim().to_ascii_lowercase();
        candidates.iter().any(|c| lower == *c)
    })
}

/// Extract a PID from a plugin result row, if the table exposes a PID column.
pub fn extract_pid_from_row(columns: &[String], row: &[String]) -> Option<u32> {
    let idx = find_column(columns, &["pid", "tgid", "process_id", "owner_pid"])?;
    parse_pid(row.get(idx)?)
}

/// Extract an inspectable address (and an optional suggested ISF struct type) from a result row.
pub fn extract_address_from_row(
    plugin_name: &str,
    columns: &[String],
    row: &[String],
) -> Option<(u64, Option<String>)> {
    extract_inspect_target(plugin_name, columns, row)
        .map(|(address, _, structure)| (address, structure))
}

pub(crate) fn extract_inspect_target(
    plugin_name: &str,
    columns: &[String],
    row: &[String],
) -> Option<(u64, bool, Option<String>)> {
    let is_windows = plugin_name.starts_with("windows.");
    let priority: &[&str] = if matches!(plugin_name, "linux.vmayarascan" | "windows.vadyarascan") {
        &[
            "address",
            "addr",
            "offset",
            "offset(v)",
            "offset (v)",
            "offset(p)",
            "offset (p)",
            "start",
            "base",
            "va",
            "physical",
            "virtual",
        ]
    } else {
        &[
            "offset",
            "offset(v)",
            "offset (v)",
            "offset(p)",
            "offset (p)",
            "start",
            "base",
            "address",
            "addr",
            "va",
            "task",
            "eprocess",
            "module_base",
            "handler",
            "entry",
            "ptr",
            "object",
            "target",
            "hive offset",
            "sock offset",
            "credaddress",
            "physical",
            "virtual",
        ]
    };
    for name in priority {
        if let Some(idx) = find_column(columns, &[name])
            && let Some(raw) = row.get(idx)
            && let Some((addr, physical)) = parse_row_address(raw)
        {
            let suggested = suggest_struct(plugin_name, name, is_windows);
            return Some((
                addr,
                physical
                    || matches!(*name, "offset(p)" | "offset (p)" | "physical")
                    || (plugin_name == Plugin::Banners.name() && *name == "offset"),
                suggested,
            ));
        }
    }
    // Other columns need an explicit address prefix to distinguish offsets from scalar values.
    for (idx, cell) in row.iter().enumerate() {
        if let Some((addr, physical)) = parse_row_address(cell)
            && (physical || cell.trim_start().starts_with("virtual:"))
        {
            let col = columns.get(idx).map(String::as_str).unwrap_or("");
            return Some((addr, physical, suggest_struct(plugin_name, col, is_windows)));
        }
    }
    None
}

fn suggest_struct(plugin_name: &str, col_name: &str, is_windows: bool) -> Option<String> {
    let col = col_name.trim().to_ascii_lowercase();
    let plugin = plugin_name.to_ascii_lowercase();
    if is_windows {
        if (plugin.contains("pslist") || plugin.contains("pstree") || plugin.contains("psscan"))
            && col.contains("offset")
        {
            return Some("_EPROCESS".into());
        }
        if plugin.contains("thread") && col.contains("offset") {
            return Some("_ETHREAD".into());
        }
        if plugin.contains("vad") && col.contains("offset") {
            return Some("_MMVAD".into());
        }
        if (plugin.contains("modules") || plugin.contains("dlllist")) && col.contains("offset") {
            return Some("_LDR_DATA_TABLE_ENTRY".into());
        }
        if plugin.contains("hivelist") && col.contains("offset") {
            return Some("_CMHIVE".into());
        }
        if plugin.contains("driver") && col.contains("offset") {
            return Some("_DRIVER_OBJECT".into());
        }
    } else {
        if (plugin.contains("pslist") || plugin.contains("pstree") || plugin.contains("psscan"))
            && (col.contains("offset") || col == "task")
        {
            return Some("task_struct".into());
        }
        if (plugin.contains("lsmod") || plugin.contains("module")) && col.contains("offset") {
            return Some("module".into());
        }
        if plugin.contains("lsof") && col.contains("offset") {
            return Some("file".into());
        }
        if plugin.contains("maps") && col.contains("offset") {
            return Some("vm_area_struct".into());
        }
    }
    None
}

fn parse_pid(raw: &str) -> Option<u32> {
    let trimmed = raw
        .trim()
        .trim_start_matches(['*', ' ', '|', '-', '+', '\\', '/']);
    let digits: String = trimmed.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn parse_row_address(raw: &str) -> Option<(u64, bool)> {
    let trimmed = raw.trim();
    let physical = trimmed.starts_with("physical:");
    let trimmed = trimmed
        .strip_prefix("physical:")
        .or_else(|| trimmed.strip_prefix("virtual:"))
        .unwrap_or(trimmed);
    let token = trimmed.split_whitespace().next()?;
    let hex = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))?;
    if hex.is_empty() || hex.len() > 16 {
        return None;
    }
    Some((u64::from_str_radix(hex, 16).ok()?, physical))
}

/// Detect whether the image/options target Windows or Linux.
pub fn resolve_target_os(
    session: &mut Session,
    image: &Path,
    symbols: &Path,
    cache: &Path,
    requested: Os,
    job: &Job,
) -> Result<Os> {
    match requested {
        Os::Linux | Os::Windows => Ok(requested),
        Os::Auto => {
            let prepared = session.identify_image(image, cache, job)?;
            if prepared.windows_container.is_some() {
                return Ok(Os::Windows);
            }
            if !prepared.banners(job)?.is_empty() {
                return Ok(Os::Linux);
            }
            if symbols.is_file()
                && let Ok(bytes) = std::fs::read(symbols)
                && crate::symbols::Isf::probe_windows_identity(&bytes).is_some()
            {
                return Ok(Os::Windows);
            }
            if !prepared.windows_candidates(job)?.is_empty() {
                return Ok(Os::Windows);
            }
            Ok(Os::Linux)
        }
    }
}

fn run_single_plugin(
    session: &mut Session,
    req: &DossierRequest<'_>,
    plugin: Plugin,
    pid_filter: Option<u32>,
    job: &Job,
) -> Result<std::result::Result<(Results, bool), Vec<String>>> {
    let mut opts = req.options.clone();
    opts.pid = None;
    opts.pids.clear();
    if let Some(pid) = pid_filter {
        if plugin.accepts_pid_list() {
            opts.pids = vec![pid];
        } else if plugin_accepts_single_pid(plugin) {
            opts.pid = Some(pid);
        }
    }
    let child_job = Job {
        cancel: job.cancel.clone(),
        ..Job::default()
    };
    // Propagate parent cancellation cleanly.
    job.check()?;
    let outcome = analysis::analyze(
        session,
        &Request {
            image: req.image,
            symbols: req.symbols,
            choice: req.choice,
            plugin,
            cache: req.cache,
            use_cache: req.use_cache,
            network: req.network,
        },
        None,
        &opts,
        &child_job,
    );
    job.check()?;
    match outcome? {
        Outcome::Ready(results) => Ok(Ok((results, child_job.served_from_cache()))),
        Outcome::Choose(labels) => Ok(Err(labels)),
    }
}

fn plugin_accepts_single_pid(plugin: Plugin) -> bool {
    matches!(
        plugin,
        Plugin::LinuxPslist
            | Plugin::LinuxPsaux
            | Plugin::LinuxEnvars
            | Plugin::LinuxCapabilities
            | Plugin::LinuxLsof
            | Plugin::LinuxSockstat
            | Plugin::LinuxMaps
            | Plugin::LinuxMalfind
            | Plugin::LinuxBash
            | Plugin::WinPslist
            | Plugin::WinCmdline
            | Plugin::WinEnvars
            | Plugin::WinPrivileges
            | Plugin::WinHandles
            | Plugin::WinDlllist
            | Plugin::WinVadinfo
            | Plugin::WinMalfind
            | Plugin::WinLdrmodules
            | Plugin::WinFindEvil
            | Plugin::WinHollowprocesses
            | Plugin::WinSuspiciousThreads
            | Plugin::WinPebMasquerade
            | Plugin::WinProcessghosting
            | Plugin::WinEtwpatch
    )
}

fn filter_rows_for_pid(results: &Results, pid: u32) -> Vec<Vec<String>> {
    let Some(pid_col) = find_column(
        &results.columns,
        &["pid", "tgid", "process_id", "owner_pid"],
    ) else {
        return Vec::new();
    };
    results
        .rows
        .iter()
        .filter(|row| row.get(pid_col).and_then(|v| parse_pid(v)) == Some(pid))
        .cloned()
        .collect()
}

fn build_process_links(
    pslist: &Results,
    target_pid: u32,
) -> (
    String,
    Option<u32>,
    String,
    Vec<ProcessLink>,
    Vec<ProcessLink>,
) {
    let pid_col = find_column(&pslist.columns, &["pid", "tgid"]);
    let ppid_col = find_column(&pslist.columns, &["ppid"]);
    let name_col = find_column(
        &pslist.columns,
        &["comm", "name", "imagefilename", "process", "command"],
    );
    let offset_col = find_column(
        &pslist.columns,
        &["offset", "offset(v)", "task", "eprocess"],
    );

    let mut by_pid: HashMap<u32, ProcessLink> = HashMap::new();
    let mut children = Vec::new();
    for row in &pslist.rows {
        let Some(pid) = pid_col.and_then(|i| row.get(i)).and_then(|v| parse_pid(v)) else {
            continue;
        };
        let ppid = ppid_col.and_then(|i| row.get(i)).and_then(|v| parse_pid(v));
        let name = name_col
            .and_then(|i| row.get(i))
            .cloned()
            .unwrap_or_default();
        let offset = offset_col
            .and_then(|i| row.get(i))
            .cloned()
            .unwrap_or_default();
        let link = ProcessLink {
            pid,
            ppid,
            name,
            offset,
        };
        if ppid == Some(target_pid) && pid != target_pid {
            children.push(link.clone());
        }
        by_pid.entry(pid).or_insert(link);
    }

    let (process_name, ppid, offset) = by_pid
        .get(&target_pid)
        .map(|p| (p.name.clone(), p.ppid, p.offset.clone()))
        .unwrap_or_else(|| (String::from("<未在 pslist 中找到>"), None, String::new()));

    // Walk ancestor chain with cycle guard.
    let mut ancestors = Vec::new();
    let mut seen = HashSet::new();
    seen.insert(target_pid);
    let mut cursor = ppid;
    while let Some(parent_pid) = cursor {
        if !seen.insert(parent_pid) {
            break;
        }
        if let Some(parent) = by_pid.get(&parent_pid) {
            ancestors.push(parent.clone());
            cursor = parent.ppid;
        } else {
            ancestors.push(ProcessLink {
                pid: parent_pid,
                ppid: None,
                name: String::from("<已退出或未见于 pslist>"),
                offset: String::new(),
            });
            break;
        }
        if ancestors.len() >= 32 {
            break;
        }
    }
    children.sort_by_key(|c| c.pid);
    (process_name, ppid, offset, ancestors, children)
}

/// Correlate all relevant plugins for a single PID into a unified Process Dossier.
pub fn correlate_pid(
    session: &mut Session,
    req: &DossierRequest<'_>,
    pid: u32,
    job: &Job,
) -> Result<DossierOutcome> {
    job.check()?;
    job.report(format!("识别目标系统并准备 PID {pid} 全景档案"));
    let target_os = resolve_target_os(
        session,
        req.image,
        req.symbols,
        req.cache,
        req.options.os,
        job,
    )?;
    let is_windows = target_os == Os::Windows;

    // 1. Run full pslist (unfiltered) so we can reconstruct parent chain and children.
    let pslist_plugin = if is_windows {
        Plugin::WinPslist
    } else {
        Plugin::LinuxPslist
    };
    job.report(format!("收集进程表 ({})", pslist_plugin.name()));
    let pslist_res = match run_single_plugin(session, req, pslist_plugin, None, job)? {
        Ok(res) => res,
        Err(choices) => return Ok(DossierOutcome::Choose(choices)),
    };
    let (pslist, pslist_cached) = pslist_res;
    let banner = pslist.banner.clone();
    let symbol = pslist.symbol.clone();
    let (process_name, ppid, offset, ancestors, children) = build_process_links(&pslist, pid);

    let mut sections = Vec::new();
    let mut signals = Vec::new();
    let mut all_complete = pslist.complete;
    let mut proc_ctx = ProcessContext::default();
    proc_ctx.record_name(&process_name);

    let pslist_matched = filter_rows_for_pid(&pslist, pid);
    if !pslist.complete {
        signals.push(EvidenceSignal::coverage_limit(
            pslist_plugin.name(),
            "pslist 为部分结果，父子链或进程存在性可能不完整",
            pslist.diagnostics.join("; "),
        ));
    }
    sections.push(build_section(
        pslist_plugin,
        "进程信息",
        &pslist,
        pslist_matched,
        pslist_cached,
    ));

    // 2. Run process-centric plugins (DLL list runs before injection/VAD checks so Moneta
    //    CLR/JIT module context is available for noise grading).
    let plan: &[(Plugin, &str, bool)] = if is_windows {
        &[
            (Plugin::WinCmdline, "命令行", true),
            (Plugin::WinEnvars, "环境变量", true),
            (Plugin::WinPrivileges, "权限令牌", true),
            (Plugin::WinDlllist, "加载 DLL", true),
            (Plugin::WinFindEvil, "深度异常检测 (findevil)", true),
            (Plugin::WinLdrmodules, "隐藏/脱链模块 (ldrmodules)", true),
            (
                Plugin::WinHollowprocesses,
                "进程镂空检查 (hollowprocesses)",
                true,
            ),
            (
                Plugin::WinSuspiciousThreads,
                "可疑线程起点 (suspicious_threads)",
                true,
            ),
            (
                Plugin::WinPebMasquerade,
                "进程伪装检查 (pebmasquerade)",
                true,
            ),
            (
                Plugin::WinProcessghosting,
                "进程幽灵检查 (processghosting)",
                true,
            ),
            (Plugin::WinEtwpatch, "ETW 补丁检查 (etwpatch)", true),
            (Plugin::WinNetscan, "网络连接 (netscan)", false),
            (Plugin::WinHandles, "打开句柄", true),
            (Plugin::WinVadinfo, "虚拟内存段 (vadinfo)", true),
            (Plugin::WinMalfind, "注入线索 (malfind)", true),
        ]
    } else {
        &[
            (Plugin::LinuxPsaux, "命令行 (psaux)", true),
            (Plugin::LinuxEnvars, "环境变量 (envars)", true),
            (Plugin::LinuxCapabilities, "能力位 (capabilities)", true),
            (Plugin::LinuxLsof, "打开文件 (lsof)", true),
            (Plugin::LinuxSockstat, "网络 Socket (sockstat)", true),
            (Plugin::LinuxMaps, "内存映射 (maps)", true),
            (Plugin::LinuxMalfind, "注入线索 (malfind)", true),
            (Plugin::LinuxBash, "Bash 命令历史", true),
        ]
    };

    for (index, &(plugin, label, filter_at_source)) in plan.iter().enumerate() {
        job.check()?;
        job.report(format!(
            "关联 PID {pid} [{}/{}]: {}",
            index + 1,
            plan.len(),
            plugin.name()
        ));
        let pid_arg = filter_at_source.then_some(pid);
        match run_single_plugin(session, req, plugin, pid_arg, job) {
            Ok(Ok((results, cached))) => {
                let matched = if filter_at_source
                    && find_column(&results.columns, &["pid", "tgid", "process_id"]).is_none()
                {
                    results.rows.clone()
                } else {
                    filter_rows_for_pid(&results, pid)
                };
                if matches!(plugin, Plugin::WinDlllist | Plugin::WinLdrmodules)
                    && let Some(path_col) = find_column(&results.columns, &["path"])
                {
                    for row in &matched {
                        if let Some(path) = row.get(path_col) {
                            proc_ctx.record_module(path);
                        }
                    }
                }
                if !results.complete {
                    all_complete = false;
                    signals.push(EvidenceSignal::coverage_limit(
                        plugin.name(),
                        format!("{label} 为部分结果，未命中不能作为排除依据"),
                        results.diagnostics.join("; "),
                    ));
                }
                collect_dossier_signals(
                    plugin,
                    &results.columns,
                    &matched,
                    results.complete,
                    &proc_ctx,
                    &mut signals,
                );
                sections.push(build_section(plugin, label, &results, matched, cached));
            }
            Ok(Err(choices)) => return Ok(DossierOutcome::Choose(choices)),
            Err(err) => {
                job.check()?;
                all_complete = false;
                sections.push(SectionSummary {
                    plugin: plugin.name().into(),
                    label: label.into(),
                    complete: false,
                    cached: false,
                    total_rows: 0,
                    matched_rows: 0,
                    truncated: false,
                    columns: Vec::new(),
                    rows: Vec::new(),
                    diagnostics: Vec::new(),
                    error: Some(format!("{err:#}")),
                });
            }
        }
    }

    let module_entities = build_module_entities(&[(pid, &signals)]);
    let entity = finalize_entity_group(
        "process",
        pid.to_string(),
        process_name.clone(),
        signals,
        Vec::new(),
    );

    Ok(DossierOutcome::Ready(Box::new(DossierReport {
        pid,
        os: if is_windows { "windows" } else { "linux" }.into(),
        process_name,
        ppid,
        offset,
        banner,
        symbol,
        complete: all_complete,
        risk_score: entity.risk_score,
        max_priority: entity.max_priority,
        dimensions: entity.dimensions,
        noise_suppressed: entity.noise_suppressed,
        ancestors,
        children,
        signals: entity.signals,
        module_entities,
        sections,
    })))
}

fn build_section(
    plugin: Plugin,
    label: &str,
    results: &Results,
    matched: Vec<Vec<String>>,
    cached: bool,
) -> SectionSummary {
    let matched_rows = matched.len();
    let truncated = matched_rows > MAX_DOSSIER_ROWS_PER_SECTION;
    let rows = matched
        .into_iter()
        .take(MAX_DOSSIER_ROWS_PER_SECTION)
        .collect();
    SectionSummary {
        plugin: plugin.name().into(),
        label: label.into(),
        complete: results.complete,
        cached,
        total_rows: results.rows.len(),
        matched_rows,
        truncated,
        columns: results.columns.clone(),
        rows,
        diagnostics: results.diagnostics.clone(),
        error: None,
    }
}

fn is_non_external_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_unspecified() || v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_unspecified() || mapped.is_loopback();
            }
            false
        }
    }
}

fn parse_endpoint_ip(endpoint: &str) -> Option<std::net::IpAddr> {
    use std::str::FromStr;

    let trimmed = endpoint.trim();
    if trimmed.is_empty()
        || trimmed == "*"
        || trimmed == "*:0"
        || trimmed == "-"
        || trimmed.eq_ignore_ascii_case("n/a")
        || trimmed.starts_with('/')
        || trimmed.starts_with('@')
    {
        return None;
    }

    let parse_host = |raw: &str| -> Option<std::net::IpAddr> {
        let host = raw.split('%').next().unwrap_or(raw).trim();
        std::net::IpAddr::from_str(host).ok()
    };

    // Bracketed IPv6: `[addr]` or `[addr]:port`.
    if let Some(rest) = trimmed.strip_prefix('[') {
        let host = rest.split(']').next()?;
        return parse_host(host);
    }

    // Bare IPv4 or bare IPv6 (e.g. `::`, `::1`, `::ffff:127.0.0.1`, `2001:db8::1`).
    if let Some(ip) = parse_host(trimmed) {
        return Some(ip);
    }

    // Unbracketed `ipv4:port` (single colon, numeric port or `*`).
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && (port == "*" || port.parse::<u16>().is_ok())
    {
        return parse_host(host);
    }

    None
}

fn is_external_endpoint(endpoint: &str) -> bool {
    parse_endpoint_ip(endpoint).is_some_and(|ip| !is_non_external_ip(ip))
}

fn is_trackable_module(module: &str) -> bool {
    let trimmed = module.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('[')
        && !trimmed.eq_ignore_ascii_case("n/a")
        && trimmed != "-"
}

fn sort_signals(signals: &mut [EvidenceSignal]) {
    signals.sort_by(|a, b| {
        let a_cov = a.anomaly == "COVERAGE_LIMIT";
        let b_cov = b.anomaly == "COVERAGE_LIMIT";
        a_cov
            .cmp(&b_cov)
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.noise_reason.is_some().cmp(&b.noise_reason.is_some()))
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| a.plugin.cmp(&b.plugin))
            .then_with(|| a.anomaly.cmp(&b.anomaly))
            .then_with(|| a.summary.cmp(&b.summary))
    });
}

fn finalize_entity_group(
    entity_type: &str,
    entity_id: String,
    name: String,
    mut signals: Vec<EvidenceSignal>,
    mut related_pids: Vec<u32>,
) -> EntitySignalGroup {
    sort_signals(&mut signals);
    related_pids.sort_unstable();
    related_pids.dedup();

    let mut actionable_signals = 0usize;
    let mut noise_suppressed = 0usize;
    let mut max_priority = SignalPriority::Info;
    let mut dimensions: BTreeSet<String> = BTreeSet::new();
    let mut actionable_dims: BTreeSet<String> = BTreeSet::new();
    let mut source_plugins: BTreeSet<String> = BTreeSet::new();
    let mut actionable_plugins: BTreeSet<String> = BTreeSet::new();
    let mut has_external_net = false;

    // Diminishing returns per (plugin, anomaly) prevents repeated noisy hits in one process
    // from outscoring multi-dimensional corroborated compromise leads.
    let mut bucket_counts: HashMap<(&str, &str), usize> = HashMap::new();
    let mut base_score = 0u32;

    for sig in &signals {
        if sig.anomaly != "COVERAGE_LIMIT" {
            source_plugins.insert(sig.plugin.clone());
            if !sig.dimension.is_empty() && sig.dimension != "coverage" {
                dimensions.insert(sig.dimension.clone());
            }
            if sig.noise_reason.is_some() {
                noise_suppressed += 1;
            }
            if sig.priority > max_priority {
                max_priority = sig.priority;
            }
            if sig.anomaly == "EXTERNAL_NETWORK" && sig.noise_reason.is_none() {
                has_external_net = true;
            }
            if sig.is_actionable() {
                actionable_signals += 1;
                actionable_plugins.insert(sig.plugin.clone());
                if !sig.dimension.is_empty()
                    && sig.dimension != "coverage"
                    && sig.dimension != "network"
                {
                    actionable_dims.insert(sig.dimension.clone());
                }
            }
            let seen = bucket_counts
                .entry((sig.plugin.as_str(), sig.anomaly.as_str()))
                .or_insert(0);
            *seen += 1;
            let contrib = if *seen == 1 {
                sig.score
            } else if *seen <= 6 {
                (sig.score / 5).max(u32::from(sig.score > 0))
            } else {
                0
            };
            base_score = base_score.saturating_add(contrib);
        }
    }

    // MemProcFS FindEvil-style multi-source & cross-dimension correlation boost.
    let mut correlation_bonus = 0u32;
    if actionable_dims.len() >= 2 {
        let extra = u32::try_from(actionable_dims.len() - 1).unwrap_or(0);
        correlation_bonus = correlation_bonus.saturating_add(extra.saturating_mul(15));
    }
    if !actionable_dims.is_empty() && has_external_net {
        correlation_bonus = correlation_bonus.saturating_add(10);
    }
    if actionable_plugins.len() >= 2 {
        correlation_bonus = correlation_bonus.saturating_add(5);
    }

    EntitySignalGroup {
        entity_type: entity_type.into(),
        entity_id,
        name,
        signal_count: signals.len(),
        actionable_signals,
        noise_suppressed,
        max_priority,
        risk_score: base_score.saturating_add(correlation_bonus),
        dimensions: dimensions.into_iter().collect(),
        source_plugins: source_plugins.into_iter().collect(),
        related_pids,
        signals,
    }
}

/// Normalize Windows NT/Win32 module paths (e.g. `C:\Windows\System32\ntdll.dll`,
/// `\Device\HarddiskVolume2\Windows\System32\ntdll.dll`, `\??\C:\...`, `\SystemRoot\...`)
/// into a single canonical lowercase grouping key while preserving POSIX paths.
fn normalize_module_key(module: &str) -> String {
    let trimmed = module.trim();
    let bytes = trimmed.as_bytes();
    let has_drive = bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':');
    let is_windows = trimmed.contains('\\') || has_drive;
    if !is_windows {
        return trimmed.to_owned();
    }

    let mut path = trimmed.replace('/', "\\").to_ascii_lowercase();
    loop {
        if let Some(rest) = path.strip_prefix(r"\\?\") {
            path = rest.to_owned();
        } else if let Some(rest) = path.strip_prefix(r"\??\") {
            path = rest.to_owned();
        } else {
            break;
        }
    }
    if let Some(rest) = path.strip_prefix(r"\device\harddiskvolume") {
        let after_digits = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        if after_digits.starts_with('\\') {
            path = after_digits.to_owned();
        }
    }
    let pb = path.as_bytes();
    if pb.len() >= 2
        && pb.first().is_some_and(u8::is_ascii_alphabetic)
        && pb.get(1) == Some(&b':')
        && let Some(rest) = path.get(2..)
    {
        path = rest.to_owned();
    }
    if let Some(rest) = path.strip_prefix(r"\systemroot\") {
        path = format!(r"\windows\{rest}");
    } else if let Some(rest) = path.strip_prefix(r"systemroot\") {
        path = format!(r"\windows\{rest}");
    }

    // Collapse duplicate backslashes while keeping a single leading backslash if present.
    let mut collapsed = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '\\' {
            if !prev_slash {
                collapsed.push('\\');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    collapsed
}

fn build_module_entities(pid_signals: &[(u32, &[EvidenceSignal])]) -> Vec<EntitySignalGroup> {
    let mut by_module: BTreeMap<String, (String, Vec<u32>, Vec<EvidenceSignal>)> = BTreeMap::new();
    for &(pid, signals) in pid_signals {
        for sig in signals {
            let Some(module) = sig.module.as_deref() else {
                continue;
            };
            if !is_trackable_module(module) {
                continue;
            }
            let key = normalize_module_key(module);
            let entry = by_module
                .entry(key)
                .or_insert_with(|| (module.trim().to_owned(), Vec::new(), Vec::new()));
            if pid > 0 {
                entry.1.push(pid);
            }
            entry.2.push(sig.clone());
        }
    }
    let mut groups: Vec<EntitySignalGroup> = by_module
        .into_iter()
        .map(|(key, (display, pids, sigs))| {
            finalize_entity_group("module", key, display, sigs, pids)
        })
        .collect();
    groups.sort_by(|a, b| {
        b.max_priority
            .cmp(&a.max_priority)
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.actionable_signals.cmp(&a.actionable_signals))
            .then_with(|| b.related_pids.len().cmp(&a.related_pids.len()))
            .then_with(|| a.entity_id.cmp(&b.entity_id))
    });
    groups
}

fn collect_dossier_signals(
    plugin: Plugin,
    columns: &[String],
    rows: &[Vec<String>],
    source_complete: bool,
    proc_ctx: &ProcessContext,
    signals: &mut Vec<EvidenceSignal>,
) {
    if rows.is_empty() {
        return;
    }
    match plugin {
        Plugin::WinFindEvil => {
            let anomaly_col = find_column(columns, &["anomaly"]);
            let prio_col = find_column(columns, &["priority"]);
            let addr_col = find_column(columns, &["address"]);
            let mod_col = find_column(columns, &["module"]);
            let ev_col = find_column(columns, &["evidence"]);
            let noise_col = find_column(columns, &["noisereason"]);
            let cov_col = find_column(columns, &["coverage"]);
            for row in rows {
                let code = anomaly_col
                    .and_then(|i| row.get(i))
                    .map_or("ANOMALY", String::as_str);
                let prio = prio_col
                    .and_then(|i| row.get(i))
                    .map_or(SignalPriority::Medium, |s| LeadPriority::from_str_lossy(s));
                let addr = addr_col.and_then(|i| row.get(i)).cloned();
                let module = mod_col.and_then(|i| row.get(i)).cloned();
                let evidence = ev_col
                    .and_then(|i| row.get(i))
                    .cloned()
                    .unwrap_or_else(|| row.join(" | "));
                let noise = noise_col
                    .and_then(|i| row.get(i))
                    .filter(|s| !s.is_empty())
                    .cloned();
                let row_complete = cov_col
                    .and_then(|i| row.get(i))
                    .map_or(source_complete, |c| c == "complete");
                let dimension =
                    AnomalyKind::from_code(code).map_or("tampering", AnomalyKind::dimension);
                signals.push(EvidenceSignal::build(
                    prio,
                    code,
                    dimension,
                    format!("深度检测 ({code})"),
                    plugin.name(),
                    addr,
                    module,
                    noise,
                    row_complete,
                    evidence,
                    row.join(" | "),
                ));
            }
        }
        Plugin::WinMalfind => {
            let start_col = find_column(columns, &["start"]);
            let prot_col = find_column(columns, &["protection"]);
            let prev_col = find_column(columns, &["preview"]);
            for row in rows {
                let addr = start_col.and_then(|i| row.get(i)).cloned();
                let prot = prot_col.and_then(|i| row.get(i)).map_or("", String::as_str);
                let preview = prev_col.and_then(|i| row.get(i)).map_or("", String::as_str);
                let (anomaly, assessment, tag) = assess_malfind_preview(
                    &proc_ctx.name,
                    proc_ctx.has_clr,
                    proc_ctx.has_script_jit,
                    prot,
                    preview,
                );
                let summary = match tag {
                    Some(t) => format!(
                        "malfind 命中 {} ({prot}) · {t}",
                        addr.as_deref().unwrap_or("?")
                    ),
                    None => format!(
                        "malfind 命中可疑可执行区 {} ({prot})",
                        addr.as_deref().unwrap_or("?")
                    ),
                };
                signals.push(EvidenceSignal::build(
                    assessment.priority,
                    anomaly.code(),
                    anomaly.dimension(),
                    "内存注入线索",
                    plugin.name(),
                    addr,
                    None,
                    assessment.noise_reason,
                    source_complete,
                    summary,
                    row.join(" | "),
                ));
            }
        }
        Plugin::LinuxMalfind => {
            let start_col = find_column(columns, &["start"]);
            signals.push(EvidenceSignal::build(
                SignalPriority::High,
                "PRIVATE_EXEC",
                "injection",
                "内存注入线索",
                plugin.name(),
                rows.first()
                    .and_then(|r| start_col.and_then(|i| r.get(i)).cloned()),
                None,
                None,
                source_complete,
                format!("malfind 发现 {} 处可疑可执行/脏页区域", rows.len()),
                rows.iter()
                    .take(3)
                    .map(|r| r.join(" | "))
                    .collect::<Vec<_>>()
                    .join(" ; "),
            ));
        }
        Plugin::LinuxMaps => {
            let mut rwx = 0usize;
            let mut memfd_or_deleted = 0usize;
            for row in rows {
                let joined = row.join(" ");
                let lower = joined.to_ascii_lowercase();
                if lower.contains("rwx") {
                    rwx += 1;
                }
                if lower.contains("memfd:") || lower.contains("(deleted)") {
                    memfd_or_deleted += 1;
                }
            }
            if rwx > 0 {
                signals.push(EvidenceSignal::build(
                    SignalPriority::High,
                    "PRIVATE_EXEC",
                    "injection",
                    "可执行可写映射",
                    plugin.name(),
                    None,
                    None,
                    None,
                    source_complete,
                    format!("发现 {rwx} 个 RWX 内存映射"),
                    "请结合 malfind 与内存检查器核查该映射内容",
                ));
            }
            if memfd_or_deleted > 0 {
                signals.push(EvidenceSignal::build(
                    SignalPriority::High,
                    "UNBACKED_CODE",
                    "injection",
                    "无文件/已删除映射",
                    plugin.name(),
                    None,
                    None,
                    None,
                    source_complete,
                    format!("发现 {memfd_or_deleted} 个 memfd 或 (deleted) 映射"),
                    "可能为内存执行或磁盘文件被删除后的残留映射",
                ));
            }
        }
        Plugin::WinVadinfo => {
            let start_col = find_column(columns, &["start"]);
            let prot_col = find_column(columns, &["protection"]);
            let path_col = find_column(columns, &["path"]);
            let mut rwx_addrs = Vec::new();
            for row in rows {
                let is_rwx = prot_col.and_then(|i| row.get(i)).map_or_else(
                    || {
                        row.iter()
                            .any(|c| c.to_ascii_uppercase().contains("EXECUTE_READWRITE"))
                    },
                    |c| c.to_ascii_uppercase().contains("EXECUTE_READWRITE"),
                );
                if is_rwx {
                    let path = path_col.and_then(|i| row.get(i)).map_or("", String::as_str);
                    let addr = start_col
                        .and_then(|i| row.get(i))
                        .cloned()
                        .unwrap_or_default();
                    rwx_addrs.push((addr, path.to_owned()));
                }
            }
            if !rwx_addrs.is_empty() {
                let assessment = assess_exec_region_noise(
                    &proc_ctx.name,
                    proc_ctx.has_clr,
                    proc_ctx.has_script_jit,
                    false,
                    AnomalyKind::PrivateExec,
                    true,
                    false,
                    false,
                );
                let first_addr = rwx_addrs.first().map(|(a, _)| a.clone());
                signals.push(EvidenceSignal::build(
                    assessment.priority,
                    "PRIVATE_EXEC",
                    "injection",
                    "可执行可写 VAD",
                    plugin.name(),
                    first_addr,
                    None,
                    assessment.noise_reason,
                    source_complete,
                    format!("发现 {} 个 PAGE_EXECUTE_READWRITE VAD", rwx_addrs.len()),
                    "建议对起始地址打开内存检查器反汇编核查",
                ));
            }
        }
        Plugin::WinLdrmodules => {
            let in_load = find_column(columns, &["inload"]);
            let in_init = find_column(columns, &["ininit"]);
            let in_mem = find_column(columns, &["inmem"]);
            let base_col = find_column(columns, &["base"]);
            let path_col = find_column(columns, &["path"]);
            let mut init_only_benign = 0usize;
            for row in rows {
                let is_false = |idx: Option<usize>| {
                    idx.and_then(|i| row.get(i))
                        .is_some_and(|v| v.eq_ignore_ascii_case("false"))
                };
                let missing_load = is_false(in_load);
                let missing_init = is_false(in_init);
                let missing_mem = is_false(in_mem);
                let path = path_col.and_then(|i| row.get(i)).cloned();
                let addr = base_col.and_then(|i| row.get(i)).cloned();
                if missing_load || missing_mem {
                    let benign_res = path.as_deref().is_some_and(is_benign_non_code_mapping);
                    let (prio, noise) = if benign_res {
                        (
                            SignalPriority::Info,
                            Some("regular_file_mapping: 常见系统资源/本地化映射文件".into()),
                        )
                    } else if missing_load && missing_mem {
                        (SignalPriority::High, None)
                    } else {
                        (SignalPriority::Medium, None)
                    };
                    signals.push(EvidenceSignal::build(
                        prio,
                        "PEB_UNLINKED",
                        "tampering",
                        "脱链模块线索",
                        plugin.name(),
                        addr,
                        path.clone(),
                        noise,
                        source_complete,
                        format!(
                            "ldrmodules 发现模块 {} 在 PEB Load/Mem 链表缺失",
                            path.as_deref().unwrap_or("<unknown>")
                        ),
                        row.join(" | "),
                    ));
                } else if missing_init {
                    init_only_benign += 1;
                }
            }
            if init_only_benign > 0 {
                signals.push(EvidenceSignal::build(
                    SignalPriority::Info,
                    "PEB_INIT_ABSENT",
                    "tampering",
                    "PEB 初始化链表缺席",
                    plugin.name(),
                    None,
                    None,
                    Some("main_image_init_list: 主可执行映像通常不出现在 InInitializationOrderModuleList".into()),
                    source_complete,
                    format!("{init_only_benign} 项仅在 InInit 缺失（InLoad/InMem 均存在）"),
                    "主程序 exe 正常行为，已按 Moneta 规则降级为 info 噪音",
                ));
            }
        }
        Plugin::WinHollowprocesses => {
            let addr_col = find_column(columns, &["address"]);
            let path_col = find_column(columns, &["path"]);
            let reason_col = find_column(columns, &["reason"]);
            for row in rows {
                let reason = reason_col
                    .and_then(|i| row.get(i))
                    .map_or("", String::as_str);
                let prio = if reason.contains("PEBSectionBaseMismatch")
                    || reason.contains("MissingImageVAD")
                    || reason.contains("PrivateMemory")
                {
                    SignalPriority::High
                } else {
                    SignalPriority::Medium
                };
                signals.push(EvidenceSignal::build(
                    prio,
                    "HOLLOWED",
                    "hollowing",
                    "进程镂空线索",
                    plugin.name(),
                    addr_col.and_then(|i| row.get(i)).cloned(),
                    path_col.and_then(|i| row.get(i)).cloned(),
                    None,
                    source_complete,
                    format!("hollowprocesses 发现主/模块映像异常: {reason}"),
                    row.join(" | "),
                ));
            }
        }
        Plugin::WinSuspiciousThreads => {
            let addr_col = find_column(columns, &["address"]);
            let path_col = find_column(columns, &["path"]);
            let prot_col = find_column(columns, &["protection"]);
            let tid_col = find_column(columns, &["tid"]);
            for row in rows {
                let prot = prot_col.and_then(|i| row.get(i)).map_or("", String::as_str);
                let assessment = assess_exec_region_noise(
                    &proc_ctx.name,
                    proc_ctx.has_clr,
                    proc_ctx.has_script_jit,
                    false,
                    AnomalyKind::SuspiciousThread,
                    prot.to_ascii_uppercase().contains("EXECUTE_READWRITE"),
                    false,
                    prot.to_ascii_uppercase().contains("PAGE_GUARD"),
                );
                let tid = tid_col.and_then(|i| row.get(i)).map_or("?", String::as_str);
                let addr = addr_col.and_then(|i| row.get(i)).cloned();
                signals.push(EvidenceSignal::build(
                    assessment.priority,
                    "SUSPICIOUS_THREAD",
                    "thread",
                    "可疑线程起点",
                    plugin.name(),
                    addr.clone(),
                    path_col.and_then(|i| row.get(i)).cloned(),
                    assessment.noise_reason,
                    source_complete,
                    format!(
                        "活动线程 TID {tid} 起点 {} 落于私有/异常权限 VAD ({prot})",
                        addr.as_deref().unwrap_or("?")
                    ),
                    row.join(" | "),
                ));
            }
        }
        Plugin::WinPebMasquerade => {
            let audit_col = find_column(columns, &["eprocess_seaudit_imagefilename"]);
            let peb_col = find_column(columns, &["peb_imagefilepath"]);
            let path_spoof = find_column(columns, &["peb_imagefilepath_spoofed"]);
            let cmd_spoof = find_column(columns, &["peb_commandline_spoofed"]);
            for row in rows {
                let p_flag = path_spoof
                    .and_then(|i| row.get(i))
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let c_flag = cmd_spoof
                    .and_then(|i| row.get(i))
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let audit_name = audit_col
                    .and_then(|i| row.get(i))
                    .map_or("", String::as_str);
                let peb_name = peb_col.and_then(|i| row.get(i)).map_or("", String::as_str);
                let basename_mismatch = !audit_name.is_empty()
                    && audit_name != "N/A"
                    && !peb_name.is_empty()
                    && peb_name != "N/A"
                    && path_basename_lower(audit_name) != path_basename_lower(peb_name);
                if p_flag || c_flag || basename_mismatch {
                    let prio = if p_flag || basename_mismatch {
                        SignalPriority::High
                    } else {
                        SignalPriority::Medium
                    };
                    signals.push(EvidenceSignal::build(
                        prio,
                        "MASQUERADE",
                        "masquerade",
                        "进程伪装线索",
                        plugin.name(),
                        None,
                        (!peb_name.is_empty() && peb_name != "N/A")
                            .then(|| peb_name.to_owned()),
                        None,
                        source_complete,
                        format!(
                            "PEB 路径/命令行存在伪装或长度异常 (path_spoofed={p_flag}, cmd_spoofed={c_flag}, basename_mismatch={basename_mismatch})"
                        ),
                        row.join(" | "),
                    ));
                }
            }
        }
        Plugin::WinProcessghosting => {
            let path_col = find_column(columns, &["path"]);
            let file_col = find_column(columns, &["fileobject"]);
            let reason_col = find_column(columns, &["reason"]);
            for row in rows {
                let reason = reason_col
                    .and_then(|i| row.get(i))
                    .map_or("", String::as_str);
                signals.push(EvidenceSignal::build(
                    SignalPriority::High,
                    "PROCESS_GHOSTING",
                    "ghosting",
                    "进程幽灵线索",
                    plugin.name(),
                    file_col.and_then(|i| row.get(i)).cloned(),
                    path_col.and_then(|i| row.get(i)).cloned(),
                    None,
                    source_complete,
                    format!("processghosting 命中异常映像文件状态 ({reason})"),
                    row.join(" | "),
                ));
            }
        }
        Plugin::WinEtwpatch => {
            let reason_col = find_column(columns, &["reason"]);
            let addr_col = find_column(columns, &["address"]);
            let mod_col = find_column(columns, &["module"]);
            let func_col = find_column(columns, &["function"]);
            for row in rows {
                let reason = reason_col
                    .and_then(|i| row.get(i))
                    .map_or("", String::as_str);
                if reason.is_empty() || reason.eq_ignore_ascii_case("normal") {
                    continue;
                }
                let func = func_col
                    .and_then(|i| row.get(i))
                    .map_or("ETW", String::as_str);
                signals.push(EvidenceSignal::build(
                    SignalPriority::High,
                    "ETW_PATCH",
                    "hooking",
                    "ETW 补丁/挂钩线索",
                    plugin.name(),
                    addr_col.and_then(|i| row.get(i)).cloned(),
                    mod_col.and_then(|i| row.get(i)).cloned(),
                    None,
                    source_complete,
                    format!("{func} 入口被修改: {reason}"),
                    row.join(" | "),
                ));
            }
        }
        Plugin::LinuxSockstat | Plugin::WinNetscan => {
            let remote_col = find_column(
                columns,
                &["remoteendpoint", "destination addr", "foreignaddr"],
            );
            let mut external = Vec::new();
            let mut local_count = 0usize;
            for row in rows {
                let is_ext = remote_col
                    .and_then(|i| row.get(i))
                    .is_some_and(|ep| is_external_endpoint(ep));
                if is_ext {
                    external.push(row);
                } else {
                    local_count += 1;
                }
            }
            if !external.is_empty() {
                signals.push(EvidenceSignal::build(
                    SignalPriority::Low,
                    "EXTERNAL_NETWORK",
                    "network",
                    "网络外联活动",
                    plugin.name(),
                    None,
                    None,
                    None,
                    source_complete,
                    format!("关联到 {} 条外部远端网络连接", external.len()),
                    external
                        .iter()
                        .take(3)
                        .map(|r| r.join(" | "))
                        .collect::<Vec<_>>()
                        .join(" ; "),
                ));
            }
            if local_count > 0 {
                signals.push(EvidenceSignal::build(
                    SignalPriority::Info,
                    "NETWORK_ACTIVITY",
                    "network",
                    "网络活动",
                    plugin.name(),
                    None,
                    None,
                    Some("local_or_listening_socket: 仅本地监听或回环地址".into()),
                    source_complete,
                    format!("关联到 {local_count} 条本地/监听 Socket 记录"),
                    rows.iter()
                        .take(3)
                        .map(|r| r.join(" | "))
                        .collect::<Vec<_>>()
                        .join(" ; "),
                ));
            }
        }
        Plugin::LinuxBash => {
            signals.push(EvidenceSignal::build(
                SignalPriority::Info,
                "SHELL_HISTORY",
                "execution",
                "命令历史",
                plugin.name(),
                None,
                None,
                None,
                source_complete,
                format!("恢复 {} 条 Bash 历史记录", rows.len()),
                rows.iter()
                    .take(3)
                    .map(|r| r.join(" | "))
                    .collect::<Vec<_>>()
                    .join(" ; "),
            ));
        }
        _ => {}
    }
}

/// Run an automated multi-plugin triage playbook and aggregate signals by process and module entities.
pub fn run_triage(
    session: &mut Session,
    req: &DossierRequest<'_>,
    playbook: TriagePlaybook,
    job: &Job,
) -> Result<TriageOutcome> {
    job.check()?;
    let target_os = match playbook {
        TriagePlaybook::LinuxQuick => Os::Linux,
        TriagePlaybook::WindowsQuick => Os::Windows,
        TriagePlaybook::Auto => resolve_target_os(
            session,
            req.image,
            req.symbols,
            req.cache,
            req.options.os,
            job,
        )?,
    };
    let is_windows = target_os == Os::Windows;
    let effective_playbook = if is_windows {
        TriagePlaybook::WindowsQuick
    } else {
        TriagePlaybook::LinuxQuick
    };

    let plan: &[(Plugin, &str)] = if is_windows {
        &[
            (Plugin::WinPslist, "进程列表 (pslist)"),
            (Plugin::WinCmdline, "命令行 (cmdline)"),
            (Plugin::WinLdrmodules, "模块脱链检查 (ldrmodules)"),
            (Plugin::WinFindEvil, "深度异常检测 (findevil)"),
            (Plugin::WinMalfind, "内存注入线索 (malfind)"),
            (Plugin::WinHollowprocesses, "进程镂空检查 (hollowprocesses)"),
            (
                Plugin::WinSuspiciousThreads,
                "可疑线程起点 (suspicious_threads)",
            ),
            (Plugin::WinPebMasquerade, "进程伪装检查 (pebmasquerade)"),
            (Plugin::WinProcessghosting, "进程幽灵检查 (processghosting)"),
            (Plugin::WinEtwpatch, "ETW 补丁检查 (etwpatch)"),
            (Plugin::WinNetscan, "网络连接 (netscan)"),
            (Plugin::WinPsxview, "隐藏进程交叉验证 (psxview)"),
            (Plugin::WinModules, "内核模块 (modules)"),
            (
                Plugin::WinOrphanThreads,
                "孤儿内核线程 (orphan_kernel_threads)",
            ),
        ]
    } else {
        &[
            (Plugin::LinuxPslist, "进程列表 (pslist)"),
            (Plugin::LinuxPsaux, "命令行 (psaux)"),
            (Plugin::LinuxSockstat, "网络 Socket (sockstat)"),
            (Plugin::LinuxMalfind, "内存注入线索 (malfind)"),
            (Plugin::Lsmod, "内核模块 (lsmod)"),
            (Plugin::HiddenModules, "隐藏内核模块 (hidden_modules)"),
            (Plugin::CheckSyscall, "系统调用表检查 (check_syscall)"),
            (Plugin::LinuxBash, "Bash 命令历史 (bash)"),
        ]
    };

    let mut statuses = Vec::new();
    let mut pid_contexts: HashMap<u32, ProcessContext> = HashMap::new();
    let mut entity_map: BTreeMap<u32, Vec<EvidenceSignal>> = BTreeMap::new();
    let mut kernel_signals = Vec::new();
    let mut banner = String::new();
    let mut symbol = String::new();
    let mut all_complete = true;

    for (index, &(plugin, label)) in plan.iter().enumerate() {
        job.check()?;
        job.report(format!(
            "应急初筛 [{}/{}]: {}",
            index + 1,
            plan.len(),
            plugin.name()
        ));
        match run_single_plugin(session, req, plugin, None, job) {
            Ok(Ok((results, cached))) => {
                if banner.is_empty() && !results.banner.is_empty() {
                    banner = results.banner.clone();
                }
                if symbol.is_empty() && !results.symbol.is_empty() {
                    symbol = results.symbol.clone();
                }
                if !results.complete {
                    all_complete = false;
                }
                // Populate per-PID context (name & loaded modules) for Moneta noise attribution.
                if matches!(plugin, Plugin::LinuxPslist | Plugin::WinPslist) {
                    let pid_col = find_column(&results.columns, &["pid", "tgid"]);
                    let name_col = find_column(
                        &results.columns,
                        &["comm", "name", "imagefilename", "process"],
                    );
                    for row in &results.rows {
                        if let Some(pid) =
                            pid_col.and_then(|i| row.get(i)).and_then(|v| parse_pid(v))
                        {
                            let name = name_col.and_then(|i| row.get(i)).map_or("", String::as_str);
                            pid_contexts.entry(pid).or_default().record_name(name);
                        }
                    }
                }
                if matches!(plugin, Plugin::WinLdrmodules | Plugin::WinDlllist)
                    && let Some(path_col) = find_column(&results.columns, &["path"])
                {
                    for row in &results.rows {
                        if let Some(pid) = extract_pid_from_row(&results.columns, row)
                            && let Some(path) = row.get(path_col)
                        {
                            pid_contexts.entry(pid).or_default().record_module(path);
                        }
                    }
                }
                aggregate_triage_signals_with_context(
                    plugin,
                    &results,
                    &pid_contexts,
                    &mut entity_map,
                    &mut kernel_signals,
                );
                statuses.push(PlaybookPluginStatus {
                    plugin: plugin.name().into(),
                    label: label.into(),
                    complete: results.complete,
                    cached,
                    rows: results.rows.len(),
                    diagnostics: results.diagnostics,
                    error: None,
                });
            }
            Ok(Err(choices)) => return Ok(TriageOutcome::Choose(choices)),
            Err(err) => {
                job.check()?;
                all_complete = false;
                statuses.push(PlaybookPluginStatus {
                    plugin: plugin.name().into(),
                    label: label.into(),
                    complete: false,
                    cached: false,
                    rows: 0,
                    diagnostics: Vec::new(),
                    error: Some(format!("{err:#}")),
                });
            }
        }
    }

    sort_signals(&mut kernel_signals);

    let pid_signal_refs: Vec<(u32, &[EvidenceSignal])> = entity_map
        .iter()
        .map(|(&pid, sigs)| (pid, sigs.as_slice()))
        .collect();
    let module_entities = build_module_entities(&pid_signal_refs);

    let mut entities: Vec<EntitySignalGroup> = entity_map
        .into_iter()
        .map(|(pid, signals)| {
            let name = pid_contexts
                .get(&pid)
                .map(|c| c.name.as_str())
                .filter(|s| !s.is_empty())
                .map_or_else(|| String::from("<未知>"), str::to_owned);
            finalize_entity_group("process", pid.to_string(), name, signals, Vec::new())
        })
        .collect();

    // MemProcFS FindEvil-style risk-first sorting: highest priority & correlated risk score first.
    entities.sort_by(|a, b| {
        b.max_priority
            .cmp(&a.max_priority)
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.actionable_signals.cmp(&a.actionable_signals))
            .then_with(|| b.signal_count.cmp(&a.signal_count))
            .then_with(|| a.entity_id.cmp(&b.entity_id))
    });

    let summary = TriageSummary {
        total_entities: entities.len(),
        high_priority_entities: entities
            .iter()
            .filter(|e| e.max_priority == SignalPriority::High && e.actionable_signals > 0)
            .count(),
        medium_priority_entities: entities
            .iter()
            .filter(|e| e.max_priority == SignalPriority::Medium && e.actionable_signals > 0)
            .count(),
        module_entities: module_entities.len(),
        total_signals: entities.iter().map(|e| e.signal_count).sum::<usize>()
            + kernel_signals.len(),
        actionable_signals: entities.iter().map(|e| e.actionable_signals).sum::<usize>()
            + kernel_signals.iter().filter(|s| s.is_actionable()).count(),
        noise_suppressed: entities.iter().map(|e| e.noise_suppressed).sum::<usize>()
            + kernel_signals
                .iter()
                .filter(|s| s.noise_reason.is_some())
                .count(),
        partial_plugins: statuses
            .iter()
            .filter(|p| p.error.is_none() && !p.complete)
            .count(),
        failed_plugins: statuses.iter().filter(|p| p.error.is_some()).count(),
        semantics_note:
            "分级与风险分仅用于待复核线索排序，不构成恶意判定；存在部分结果或失败插件时未命中不能证明无异常"
                .into(),
    };

    Ok(TriageOutcome::Ready(Box::new(TriageReport {
        playbook: effective_playbook.label().into(),
        os: if is_windows { "windows" } else { "linux" }.into(),
        banner,
        symbol,
        complete: all_complete,
        summary,
        plugins: statuses,
        entities,
        module_entities,
        kernel_signals,
    })))
}

#[cfg(test)]
fn aggregate_triage_signals(
    plugin: Plugin,
    results: &Results,
    entity_map: &mut BTreeMap<u32, Vec<EvidenceSignal>>,
    kernel_signals: &mut Vec<EvidenceSignal>,
) {
    aggregate_triage_signals_with_context(
        plugin,
        results,
        &HashMap::new(),
        entity_map,
        kernel_signals,
    );
}

fn aggregate_triage_signals_with_context(
    plugin: Plugin,
    results: &Results,
    pid_contexts: &HashMap<u32, ProcessContext>,
    entity_map: &mut BTreeMap<u32, Vec<EvidenceSignal>>,
    kernel_signals: &mut Vec<EvidenceSignal>,
) {
    match plugin {
        Plugin::WinFindEvil => {
            let anomaly_col = find_column(&results.columns, &["anomaly"]);
            let prio_col = find_column(&results.columns, &["priority"]);
            let addr_col = find_column(&results.columns, &["address"]);
            let mod_col = find_column(&results.columns, &["module"]);
            let ev_col = find_column(&results.columns, &["evidence"]);
            let noise_col = find_column(&results.columns, &["noisereason"]);
            let cov_col = find_column(&results.columns, &["coverage"]);
            for row in &results.rows {
                let Some(pid) = extract_pid_from_row(&results.columns, row) else {
                    continue;
                };
                let code = anomaly_col
                    .and_then(|i| row.get(i))
                    .map_or("ANOMALY", String::as_str);
                let prio = prio_col
                    .and_then(|i| row.get(i))
                    .map_or(SignalPriority::Medium, |s| LeadPriority::from_str_lossy(s));
                let addr = addr_col.and_then(|i| row.get(i)).cloned();
                let module = mod_col.and_then(|i| row.get(i)).cloned();
                let evidence = ev_col
                    .and_then(|i| row.get(i))
                    .cloned()
                    .unwrap_or_else(|| row.join(" | "));
                let noise = noise_col
                    .and_then(|i| row.get(i))
                    .filter(|s| !s.is_empty())
                    .cloned();
                let complete = cov_col
                    .and_then(|i| row.get(i))
                    .map_or(results.complete, |c| c == "complete");
                let dimension =
                    AnomalyKind::from_code(code).map_or("tampering", AnomalyKind::dimension);
                entity_map
                    .entry(pid)
                    .or_default()
                    .push(EvidenceSignal::build(
                        prio,
                        code,
                        dimension,
                        format!("深度检测 ({code})"),
                        plugin.name(),
                        addr,
                        module,
                        noise,
                        complete,
                        evidence,
                        format!("可使用 zero dossier --pid {pid} 或 TUI 按 x 检查地址"),
                    ));
            }
        }
        Plugin::WinMalfind => {
            let start_col = find_column(&results.columns, &["start"]);
            let prot_col = find_column(&results.columns, &["protection"]);
            let prev_col = find_column(&results.columns, &["preview"]);
            let name_col = find_column(&results.columns, &["name", "process"]);
            // Group by (pid, anomaly, noise_reason) so noisy JIT processes collapse cleanly
            // while high-priority implanted PEs / shellcode stay prominently separated.
            struct MalfindGroup {
                priority: SignalPriority,
                dimension: &'static str,
                count: usize,
                first_addr: Option<String>,
            }
            let mut grouped: BTreeMap<(u32, &'static str, Option<String>), MalfindGroup> =
                BTreeMap::new();
            for row in &results.rows {
                let Some(pid) = extract_pid_from_row(&results.columns, row) else {
                    continue;
                };
                let ctx = pid_contexts.get(&pid);
                let proc_name = ctx
                    .map(|c| c.name.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| name_col.and_then(|i| row.get(i)).map(String::as_str))
                    .unwrap_or("");
                let prot = prot_col.and_then(|i| row.get(i)).map_or("", String::as_str);
                let preview = prev_col.and_then(|i| row.get(i)).map_or("", String::as_str);
                let (anomaly, assessment, _) = assess_malfind_preview(
                    proc_name,
                    ctx.is_some_and(|c| c.has_clr),
                    ctx.is_some_and(|c| c.has_script_jit),
                    prot,
                    preview,
                );
                let addr = start_col.and_then(|i| row.get(i)).cloned();
                let entry = grouped
                    .entry((pid, anomaly.code(), assessment.noise_reason))
                    .or_insert(MalfindGroup {
                        priority: assessment.priority,
                        dimension: anomaly.dimension(),
                        count: 0,
                        first_addr: addr,
                    });
                if assessment.priority > entry.priority {
                    entry.priority = assessment.priority;
                }
                entry.count += 1;
            }
            for ((pid, code, noise), group) in grouped {
                let MalfindGroup {
                    priority: prio,
                    dimension: dim,
                    count,
                    first_addr,
                } = group;
                entity_map
                    .entry(pid)
                    .or_default()
                    .push(EvidenceSignal::build(
                        prio,
                        code,
                        dim,
                        "内存注入线索",
                        plugin.name(),
                        first_addr,
                        None,
                        noise,
                        results.complete,
                        format!("malfind 命中 {count} 处 ({code})"),
                        format!("可使用 zero dossier --pid {pid} 或 TUI 按 x 检查地址"),
                    ));
            }
        }
        Plugin::LinuxMalfind => {
            let start_col = find_column(&results.columns, &["start"]);
            let mut per_pid: BTreeMap<u32, (usize, Option<String>)> = BTreeMap::new();
            for row in &results.rows {
                if let Some(pid) = extract_pid_from_row(&results.columns, row) {
                    let entry = per_pid.entry(pid).or_insert((0, None));
                    entry.0 += 1;
                    if entry.1.is_none() {
                        entry.1 = start_col.and_then(|i| row.get(i)).cloned();
                    }
                }
            }
            for (pid, (count, addr)) in per_pid {
                entity_map
                    .entry(pid)
                    .or_default()
                    .push(EvidenceSignal::build(
                        SignalPriority::High,
                        "PRIVATE_EXEC",
                        "injection",
                        "内存注入线索",
                        plugin.name(),
                        addr,
                        None,
                        None,
                        results.complete,
                        format!("malfind 命中 {count} 处"),
                        format!("可使用 zero dossier --pid {pid} 或 TUI 按 x 检查地址"),
                    ));
            }
        }
        Plugin::LinuxSockstat | Plugin::WinNetscan => {
            let remote_col = find_column(
                &results.columns,
                &["remoteendpoint", "destination addr", "foreignaddr"],
            );
            let mut per_pid: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
            for row in &results.rows {
                if let Some(pid) = extract_pid_from_row(&results.columns, row) {
                    let entry = per_pid.entry(pid).or_insert((0, 0));
                    let is_ext = remote_col
                        .and_then(|i| row.get(i))
                        .is_some_and(|ep| is_external_endpoint(ep));
                    if is_ext {
                        entry.0 += 1;
                    } else {
                        entry.1 += 1;
                    }
                }
            }
            for (pid, (ext_count, local_count)) in per_pid {
                if ext_count > 0 {
                    entity_map
                        .entry(pid)
                        .or_default()
                        .push(EvidenceSignal::build(
                            SignalPriority::Low,
                            "EXTERNAL_NETWORK",
                            "network",
                            "网络外联活动",
                            plugin.name(),
                            None,
                            None,
                            None,
                            results.complete,
                            format!("持有 {ext_count} 条外部远端网络连接"),
                            String::new(),
                        ));
                }
                if local_count > 0 {
                    entity_map
                        .entry(pid)
                        .or_default()
                        .push(EvidenceSignal::build(
                            SignalPriority::Info,
                            "NETWORK_ACTIVITY",
                            "network",
                            "网络活动",
                            plugin.name(),
                            None,
                            None,
                            Some("local_or_listening_socket: 仅本地监听或回环地址".into()),
                            results.complete,
                            format!("持有 {local_count} 条本地/监听 Socket"),
                            String::new(),
                        ));
                }
            }
        }
        Plugin::WinLdrmodules => {
            let in_load = find_column(&results.columns, &["inload"]);
            let in_init = find_column(&results.columns, &["ininit"]);
            let in_mem = find_column(&results.columns, &["inmem"]);
            let base_col = find_column(&results.columns, &["base"]);
            let path_col = find_column(&results.columns, &["path"]);
            for row in &results.rows {
                let is_false = |idx: Option<usize>| {
                    idx.and_then(|i| row.get(i))
                        .is_some_and(|v| v.eq_ignore_ascii_case("false"))
                };
                let missing_load = is_false(in_load);
                let missing_mem = is_false(in_mem);
                let missing_init = is_false(in_init);
                let Some(pid) = extract_pid_from_row(&results.columns, row) else {
                    continue;
                };
                let path = path_col.and_then(|i| row.get(i)).cloned();
                let addr = base_col.and_then(|i| row.get(i)).cloned();
                if missing_load || missing_mem {
                    let benign_res = path.as_deref().is_some_and(is_benign_non_code_mapping);
                    let (prio, noise) = if benign_res {
                        (
                            SignalPriority::Info,
                            Some("regular_file_mapping: 常见系统资源/本地化映射文件".into()),
                        )
                    } else if missing_load && missing_mem {
                        (SignalPriority::High, None)
                    } else {
                        (SignalPriority::Medium, None)
                    };
                    entity_map
                        .entry(pid)
                        .or_default()
                        .push(EvidenceSignal::build(
                            prio,
                            "PEB_UNLINKED",
                            "tampering",
                            "脱链模块",
                            plugin.name(),
                            addr,
                            path.clone(),
                            noise,
                            results.complete,
                            format!(
                                "模块 {} 在 PEB Load/Mem 链表缺失",
                                path.as_deref().unwrap_or("<unknown>")
                            ),
                            row.join(" | "),
                        ));
                } else if missing_init {
                    // Main exe normally absent from InInitializationOrderModuleList: do not spam triage.
                }
            }
        }
        Plugin::WinHollowprocesses => {
            let addr_col = find_column(&results.columns, &["address"]);
            let path_col = find_column(&results.columns, &["path"]);
            let reason_col = find_column(&results.columns, &["reason"]);
            for row in &results.rows {
                let Some(pid) = extract_pid_from_row(&results.columns, row) else {
                    continue;
                };
                let reason = reason_col
                    .and_then(|i| row.get(i))
                    .map_or("", String::as_str);
                let prio = if reason.contains("PEBSectionBaseMismatch")
                    || reason.contains("MissingImageVAD")
                    || reason.contains("PrivateMemory")
                {
                    SignalPriority::High
                } else {
                    SignalPriority::Medium
                };
                entity_map
                    .entry(pid)
                    .or_default()
                    .push(EvidenceSignal::build(
                        prio,
                        "HOLLOWED",
                        "hollowing",
                        "进程镂空线索",
                        plugin.name(),
                        addr_col.and_then(|i| row.get(i)).cloned(),
                        path_col.and_then(|i| row.get(i)).cloned(),
                        None,
                        results.complete,
                        format!("hollowprocesses 发现异常: {reason}"),
                        row.join(" | "),
                    ));
            }
        }
        Plugin::WinSuspiciousThreads => {
            let addr_col = find_column(&results.columns, &["address"]);
            let path_col = find_column(&results.columns, &["path"]);
            let prot_col = find_column(&results.columns, &["protection"]);
            let tid_col = find_column(&results.columns, &["tid"]);
            for row in &results.rows {
                let Some(pid) = extract_pid_from_row(&results.columns, row) else {
                    continue;
                };
                let ctx = pid_contexts.get(&pid);
                let prot = prot_col.and_then(|i| row.get(i)).map_or("", String::as_str);
                let assessment = assess_exec_region_noise(
                    ctx.map_or("", |c| c.name.as_str()),
                    ctx.is_some_and(|c| c.has_clr),
                    ctx.is_some_and(|c| c.has_script_jit),
                    false,
                    AnomalyKind::SuspiciousThread,
                    prot.to_ascii_uppercase().contains("EXECUTE_READWRITE"),
                    false,
                    prot.to_ascii_uppercase().contains("PAGE_GUARD"),
                );
                let tid = tid_col.and_then(|i| row.get(i)).map_or("?", String::as_str);
                let addr = addr_col.and_then(|i| row.get(i)).cloned();
                entity_map
                    .entry(pid)
                    .or_default()
                    .push(EvidenceSignal::build(
                        assessment.priority,
                        "SUSPICIOUS_THREAD",
                        "thread",
                        "可疑线程起点",
                        plugin.name(),
                        addr.clone(),
                        path_col.and_then(|i| row.get(i)).cloned(),
                        assessment.noise_reason,
                        results.complete,
                        format!(
                            "线程 TID {tid} 起点 {} 落于私有/异常 VAD",
                            addr.as_deref().unwrap_or("?")
                        ),
                        row.join(" | "),
                    ));
            }
        }
        Plugin::WinPebMasquerade => {
            let audit_col = find_column(&results.columns, &["eprocess_seaudit_imagefilename"]);
            let peb_col = find_column(&results.columns, &["peb_imagefilepath"]);
            let path_spoof = find_column(&results.columns, &["peb_imagefilepath_spoofed"]);
            let cmd_spoof = find_column(&results.columns, &["peb_commandline_spoofed"]);
            for row in &results.rows {
                let Some(pid) = extract_pid_from_row(&results.columns, row) else {
                    continue;
                };
                let p_flag = path_spoof
                    .and_then(|i| row.get(i))
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let c_flag = cmd_spoof
                    .and_then(|i| row.get(i))
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let audit_name = audit_col
                    .and_then(|i| row.get(i))
                    .map_or("", String::as_str);
                let peb_name = peb_col.and_then(|i| row.get(i)).map_or("", String::as_str);
                let basename_mismatch = !audit_name.is_empty()
                    && audit_name != "N/A"
                    && !peb_name.is_empty()
                    && peb_name != "N/A"
                    && path_basename_lower(audit_name) != path_basename_lower(peb_name);
                if p_flag || c_flag || basename_mismatch {
                    entity_map
                        .entry(pid)
                        .or_default()
                        .push(EvidenceSignal::build(
                            if p_flag || basename_mismatch {
                                SignalPriority::High
                            } else {
                                SignalPriority::Medium
                            },
                            "MASQUERADE",
                            "masquerade",
                            "进程伪装线索",
                            plugin.name(),
                            None,
                            (!peb_name.is_empty() && peb_name != "N/A")
                                .then(|| peb_name.to_owned()),
                            None,
                            results.complete,
                            format!(
                                "PEB 映像路径/命令行异常 (path_spoofed={p_flag}, cmd_spoofed={c_flag}, basename_mismatch={basename_mismatch})"
                            ),
                            row.join(" | "),
                        ));
                }
            }
        }
        Plugin::WinProcessghosting => {
            let path_col = find_column(&results.columns, &["path"]);
            let file_col = find_column(&results.columns, &["fileobject"]);
            let reason_col = find_column(&results.columns, &["reason"]);
            for row in &results.rows {
                let Some(pid) = extract_pid_from_row(&results.columns, row) else {
                    continue;
                };
                let reason = reason_col
                    .and_then(|i| row.get(i))
                    .map_or("", String::as_str);
                entity_map
                    .entry(pid)
                    .or_default()
                    .push(EvidenceSignal::build(
                        SignalPriority::High,
                        "PROCESS_GHOSTING",
                        "ghosting",
                        "进程幽灵线索",
                        plugin.name(),
                        file_col.and_then(|i| row.get(i)).cloned(),
                        path_col.and_then(|i| row.get(i)).cloned(),
                        None,
                        results.complete,
                        format!("进程映像文件异常 ({reason})"),
                        row.join(" | "),
                    ));
            }
        }
        Plugin::WinEtwpatch => {
            let reason_col = find_column(&results.columns, &["reason"]);
            let addr_col = find_column(&results.columns, &["address"]);
            let mod_col = find_column(&results.columns, &["module"]);
            let func_col = find_column(&results.columns, &["function"]);
            for row in &results.rows {
                let Some(pid) = extract_pid_from_row(&results.columns, row) else {
                    continue;
                };
                let reason = reason_col
                    .and_then(|i| row.get(i))
                    .map_or("", String::as_str);
                if reason.is_empty() || reason.eq_ignore_ascii_case("normal") {
                    continue;
                }
                let func = func_col
                    .and_then(|i| row.get(i))
                    .map_or("ETW", String::as_str);
                entity_map
                    .entry(pid)
                    .or_default()
                    .push(EvidenceSignal::build(
                        SignalPriority::High,
                        "ETW_PATCH",
                        "hooking",
                        "ETW 补丁线索",
                        plugin.name(),
                        addr_col.and_then(|i| row.get(i)).cloned(),
                        mod_col.and_then(|i| row.get(i)).cloned(),
                        None,
                        results.complete,
                        format!("{func} 入口被修改 ({reason})"),
                        row.join(" | "),
                    ));
            }
        }
        Plugin::WinPsxview => {
            let pslist_col = find_column(&results.columns, &["pslist"]);
            let exit_col = find_column(&results.columns, &["exittime"]);
            let addr_col = find_column(&results.columns, &["address"]);
            for row in &results.rows {
                if let Some(col) = pslist_col
                    && row
                        .get(col)
                        .is_some_and(|v| v.eq_ignore_ascii_case("false"))
                    && let Some(pid) = extract_pid_from_row(&results.columns, row)
                {
                    let exited = exit_col
                        .and_then(|i| row.get(i))
                        .is_some_and(|v| !v.trim().is_empty() && v != "0");
                    let (prio, noise) = if exited {
                        (
                            SignalPriority::Low,
                            Some(
                                "exited_process_residual: 进程 ExitTime 非空，可能为已退出残留 EPROCESS 结构"
                                    .into(),
                            ),
                        )
                    } else {
                        (SignalPriority::High, None)
                    };
                    entity_map
                        .entry(pid)
                        .or_default()
                        .push(EvidenceSignal::build(
                            prio,
                            "HIDDEN_PROCESS",
                            "hidden_process",
                            "隐藏进程线索",
                            plugin.name(),
                            addr_col.and_then(|i| row.get(i)).cloned(),
                            None,
                            noise,
                            results.complete,
                            if exited {
                                "psxview 显示已退出进程不在 pslist 中"
                            } else {
                                "psxview 显示活动进程不在 pslist 中"
                            },
                            row.join(" | "),
                        ));
                }
            }
        }
        Plugin::WinOrphanThreads if !results.rows.is_empty() => {
            let start_col = find_column(&results.columns, &["startaddress"]);
            kernel_signals.push(EvidenceSignal::build(
                SignalPriority::High,
                "ORPHAN_KERNEL_THREAD",
                "kernel",
                "孤儿内核线程",
                plugin.name(),
                results
                    .rows
                    .first()
                    .and_then(|r| start_col.and_then(|i| r.get(i)).cloned()),
                None,
                None,
                results.complete,
                format!(
                    "orphan_kernel_threads 发现 {} 条无归属模块的系统线程",
                    results.rows.len()
                ),
                results
                    .rows
                    .iter()
                    .take(5)
                    .map(|r| r.join(" | "))
                    .collect::<Vec<_>>()
                    .join(" ; "),
            ));
        }
        Plugin::HiddenModules if !results.rows.is_empty() => {
            kernel_signals.push(EvidenceSignal::build(
                SignalPriority::High,
                "HIDDEN_KERNEL_MODULE",
                "kernel",
                "内核隐藏模块",
                plugin.name(),
                None,
                None,
                None,
                results.complete,
                format!("hidden_modules 发现 {} 个异常模块线索", results.rows.len()),
                results
                    .rows
                    .iter()
                    .take(5)
                    .map(|r| r.join(" | "))
                    .collect::<Vec<_>>()
                    .join(" ; "),
            ));
        }
        Plugin::CheckSyscall => {
            let Some(reason_col) = find_column(&results.columns, &["reason"]) else {
                return;
            };
            let hooked: Vec<&Vec<String>> = results
                .rows
                .iter()
                .filter(|row| {
                    row.get(reason_col).is_some_and(|reason| {
                        matches!(
                            reason.as_str(),
                            "ModuleTarget; inspect hook" | "OutsideKnownExecutableRanges"
                        )
                    })
                })
                .collect();
            if !hooked.is_empty() {
                kernel_signals.push(EvidenceSignal::build(
                    SignalPriority::High,
                    "SYSCALL_HOOK",
                    "kernel",
                    "系统调用表线索",
                    plugin.name(),
                    None,
                    None,
                    None,
                    results.complete,
                    format!("check_syscall 发现 {} 条待核查表项", hooked.len()),
                    hooked
                        .iter()
                        .take(5)
                        .map(|r| r.join(" | "))
                        .collect::<Vec<_>>()
                        .join(" ; "),
                ));
            }
        }
        _ => {}
    }
}

fn format_signal_line(sig: &EvidenceSignal, indent: &str) -> String {
    let mut out = String::new();
    let prio = sig.priority.as_str().to_ascii_uppercase();
    let anomaly_tag = if sig.anomaly.is_empty() {
        String::new()
    } else {
        format!(" [{}]", sig.anomaly)
    };
    let addr_tag = sig
        .address
        .as_deref()
        .map(|a| format!(" @ {a}"))
        .unwrap_or_default();
    let cov_tag = if sig.source_complete {
        ""
    } else {
        " (部分视图)"
    };
    out.push_str(&format!(
        "{indent}[{prio}/{}]{anomaly_tag} [{}] {}{addr_tag}{cov_tag}: {}\n",
        sig.level, sig.category, sig.plugin, sig.summary
    ));
    if let Some(module) = &sig.module {
        out.push_str(&format!("{indent}    模块: {module}\n"));
    }
    if let Some(noise) = &sig.noise_reason {
        out.push_str(&format!("{indent}    降噪说明: {noise}\n"));
    }
    if !sig.detail.is_empty() {
        out.push_str(&format!("{indent}    明细: {}\n", sig.detail));
    }
    out
}

impl DossierReport {
    /// Render a human-readable Chinese forensic dossier report for TUI/CLI display.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "进程全景档案 · PID {} ({})\n",
            self.pid, self.process_name
        ));
        out.push_str(&format!(
            "系统: {} | PPID: {} | 地址: {} | 优先级: {} | 风险分: {}\n",
            self.os,
            self.ppid.map_or_else(|| "-".into(), |p| p.to_string()),
            if self.offset.is_empty() {
                "-"
            } else {
                &self.offset
            },
            self.max_priority.as_str().to_ascii_uppercase(),
            self.risk_score,
        ));
        if !self.dimensions.is_empty() {
            out.push_str(&format!(
                "风险维度: {} | 降噪线索: {}\n",
                self.dimensions.join(", "),
                self.noise_suppressed
            ));
        }
        if !self.banner.is_empty() {
            out.push_str(&format!("内核: {}\n", self.banner));
        }
        if !self.symbol.is_empty() {
            out.push_str(&format!("符号: {}\n", self.symbol));
        }
        out.push_str(&format!(
            "完整性: {}\n",
            if self.complete {
                "全部关联插件完整完成"
            } else {
                "部分插件不完整或执行失败（未命中不能作为排除依据）"
            }
        ));

        out.push_str("\n=== 进程血缘 ===\n");
        if self.ancestors.is_empty() {
            out.push_str("  父链: (无或根进程)\n");
        } else {
            let chain = self
                .ancestors
                .iter()
                .map(|a| format!("{}({})", a.name, a.pid))
                .collect::<Vec<_>>()
                .join(" <- ");
            out.push_str(&format!(
                "  父链: {}({}) <- {chain}\n",
                self.process_name, self.pid
            ));
        }
        if self.children.is_empty() {
            out.push_str("  子进程: (无)\n");
        } else {
            let kids = self
                .children
                .iter()
                .map(|c| format!("{}({})", c.name, c.pid))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("  子进程 ({}): {kids}\n", self.children.len()));
        }

        out.push_str("\n=== 聚合线索摘要（仅待复核线索，非恶意定论） ===\n");
        if self.signals.is_empty() {
            out.push_str("  未触发预设结构线索（请仍结合下方各插件明细核查）。\n");
        } else {
            for sig in &self.signals {
                out.push_str(&format_signal_line(sig, "  "));
            }
        }

        if !self.module_entities.is_empty() {
            out.push_str("\n=== 关联模块实体摘要 ===\n");
            for module in self.module_entities.iter().take(20) {
                out.push_str(&format!(
                    "  [{}] {} · 风险分 {} · {} 条线索 (有效 {}, 降噪 {}) · 来源 [{}]\n",
                    module.max_priority.as_str().to_ascii_uppercase(),
                    module.name,
                    module.risk_score,
                    module.signal_count,
                    module.actionable_signals,
                    module.noise_suppressed,
                    module.source_plugins.join(", ")
                ));
            }
        }

        for section in &self.sections {
            let status = if let Some(err) = &section.error {
                format!("失败: {err}")
            } else if section.complete {
                format!(
                    "命中 {} 行{}",
                    section.matched_rows,
                    if section.cached { " · 缓存" } else { "" }
                )
            } else {
                format!("部分结果 · 命中 {} 行", section.matched_rows)
            };
            out.push_str(&format!(
                "\n=== {} [{}] ({}) ===\n",
                section.label, section.plugin, status
            ));
            if !section.diagnostics.is_empty() {
                out.push_str(&format!("  诊断: {}\n", section.diagnostics.join("; ")));
            }
            if section.rows.is_empty() {
                if section.error.is_none() {
                    out.push_str("  (无匹配行)\n");
                }
                continue;
            }
            if !section.columns.is_empty() {
                out.push_str(&format!("  {}\n", section.columns.join(" | ")));
            }
            for row in &section.rows {
                out.push_str(&format!("  {}\n", row.join(" | ")));
            }
            if section.truncated {
                out.push_str(&format!(
                    "  ... 仅展示前 {} 行，共 {} 行\n",
                    section.rows.len(),
                    section.matched_rows
                ));
            }
        }
        out
    }
}

impl TriageReport {
    /// Render a human-readable Chinese triage board for TUI/CLI display.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "一键应急初筛看板 · 剧本 {} ({})\n",
            self.playbook, self.os
        ));
        if !self.banner.is_empty() {
            out.push_str(&format!("内核: {}\n", self.banner));
        }
        if !self.symbol.is_empty() {
            out.push_str(&format!("符号: {}\n", self.symbol));
        }
        out.push_str(&format!(
            "覆盖状态: {}\n",
            if self.complete {
                "全部剧本插件完整完成"
            } else {
                "存在部分结果或失败插件（未命中不能作为排除依据）"
            }
        ));
        out.push_str(&format!(
            "初筛概览: 进程实体 {}（高优先 {} / 中优先 {}）| 模块实体 {} | 线索 {}（有效 {} / 降噪 {}）\n",
            self.summary.total_entities,
            self.summary.high_priority_entities,
            self.summary.medium_priority_entities,
            self.summary.module_entities,
            self.summary.total_signals,
            self.summary.actionable_signals,
            self.summary.noise_suppressed,
        ));
        if !self.summary.semantics_note.is_empty() {
            out.push_str(&format!("说明: {}\n", self.summary.semantics_note));
        }

        out.push_str("\n=== 内核与系统线索 ===\n");
        if self.kernel_signals.is_empty() {
            out.push_str("  未发现预设内核异常线索。\n");
        } else {
            for sig in &self.kernel_signals {
                out.push_str(&format_signal_line(sig, "  "));
            }
        }

        out.push_str("\n=== 按进程实体聚合线索 (FindEvil 风险排序 Top 30) ===\n");
        if self.entities.is_empty() {
            out.push_str("  暂无聚合到单个进程的线索。\n");
        } else {
            for entity in self.entities.iter().take(30) {
                let dims = if entity.dimensions.is_empty() {
                    "-".into()
                } else {
                    entity.dimensions.join(",")
                };
                out.push_str(&format!(
                    "  [{}] PID {} ({}) · 风险分 {} · {} 条线索 (有效 {}, 降噪 {}) · 维度 [{}] · 来源 [{}]:\n",
                    entity.max_priority.as_str().to_ascii_uppercase(),
                    entity.entity_id,
                    entity.name,
                    entity.risk_score,
                    entity.signal_count,
                    entity.actionable_signals,
                    entity.noise_suppressed,
                    dims,
                    entity.source_plugins.join(", "),
                ));
                for sig in &entity.signals {
                    out.push_str(&format_signal_line(sig, "    - "));
                }
            }
        }

        if !self.module_entities.is_empty() {
            out.push_str("\n=== 按模块实体聚合线索 (Top 20) ===\n");
            for module in self.module_entities.iter().take(20) {
                let pids = module
                    .related_pids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                out.push_str(&format!(
                    "  [{}] {} · 风险分 {} · 涉及 PID [{}] · {} 条线索 (有效 {}, 降噪 {}) · 来源 [{}]\n",
                    module.max_priority.as_str().to_ascii_uppercase(),
                    module.name,
                    module.risk_score,
                    if pids.is_empty() { "-" } else { &pids },
                    module.signal_count,
                    module.actionable_signals,
                    module.noise_suppressed,
                    module.source_plugins.join(", "),
                ));
            }
        }

        out.push_str("\n=== 剧本插件执行明细 ===\n");
        for plugin in &self.plugins {
            let state = if let Some(err) = &plugin.error {
                format!("失败: {err}")
            } else if plugin.complete {
                format!(
                    "完整 · {} 行{}",
                    plugin.rows,
                    if plugin.cached { " · 缓存" } else { "" }
                )
            } else {
                format!("部分 · {} 行", plugin.rows)
            };
            out.push_str(&format!(
                "  {} [{}] -> {}\n",
                plugin.label, plugin.plugin, state
            ));
            if !plugin.diagnostics.is_empty() {
                out.push_str(&format!("    诊断: {}\n", plugin.diagnostics.join("; ")));
            }
        }
        out
    }
}

/// Keep report exports separate from the memory image, symbols, and paging attachments.
pub fn validate_report_destination(
    path: &Path,
    image: &Path,
    symbols: &Path,
    options: &Options,
) -> Result<()> {
    let destination = match path.canonicalize() {
        Ok(destination) => destination,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    let inputs = [image, symbols]
        .into_iter()
        .chain(options.pagefiles.iter().map(|file| file.path.as_path()))
        .chain(options.swapfile.as_deref());
    anyhow::ensure!(
        !inputs
            .filter_map(|input| input.canonicalize().ok())
            .any(|input| input == destination),
        "报告输出不能覆盖输入镜像、符号或分页附件"
    );
    Ok(())
}

/// Export a report as pretty JSON.
pub fn export_report_json<T: Serialize>(path: &Path, report: &T, job: &Job) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(report).context("序列化报告 JSON 失败")?;
    crate::store::atomic_stream(path, job, |writer| {
        writer.write_all(&bytes)?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Results;

    fn sample_results(plugin: &str, columns: &[&str], rows: Vec<Vec<&str>>) -> Results {
        Results {
            plugin: plugin.into(),
            columns: columns.iter().map(|s| (*s).to_owned()).collect(),
            rows: rows
                .into_iter()
                .map(|r| r.into_iter().map(str::to_owned).collect())
                .collect(),
            complete: true,
            diagnostics: Vec::new(),
            banner: "Linux version 6.1.0".into(),
            symbol: "test.isf.json".into(),
            page_table: 0x1000,
            historical: false,
            system: "linux".into(),
            kernel_identity: serde_json::Value::Null,
        }
    }

    #[test]
    fn extracts_pid_and_suggested_struct_from_rows() {
        let cols = vec!["PID".into(), "PPID".into(), "COMM".into(), "OFFSET".into()];
        let row = vec![
            "|-- 42".into(),
            "1".into(),
            "sshd".into(),
            "0xffff888001234000".into(),
        ];
        assert_eq!(extract_pid_from_row(&cols, &row), Some(42));
        assert_eq!(
            extract_address_from_row("linux.pslist.full", &cols, &row),
            Some((0xffff_8880_0123_4000, Some("task_struct".into())))
        );
        assert_eq!(
            extract_address_from_row("windows.pslist", &cols, &row),
            Some((0xffff_8880_0123_4000, Some("_EPROCESS".into())))
        );
    }

    #[test]
    fn inspect_target_preserves_physical_offsets() {
        for (column, value) in [
            ("Offset", "physical:0x220"),
            ("OFFSET (P)", "0x220"),
            ("Physical", "0x220"),
            ("Other", "physical:0x220"),
        ] {
            assert_eq!(
                extract_inspect_target("windows.netscan", &[column.into()], &[value.into()]),
                Some((0x220, true, None))
            );
        }
    }

    #[test]
    fn inspector_does_not_treat_handle_values_as_addresses() {
        let row = ["0x1234".into(), "0xffff800000001000".into()];
        assert_eq!(
            extract_inspect_target("windows.handles", &["Handle".into()], &row[..1]),
            None
        );
        assert_eq!(
            extract_inspect_target("windows.handles", &["Handle".into(), "Object".into()], &row),
            Some((0xffff_8000_0000_1000, false, None))
        );
    }

    #[test]
    fn yara_vma_and_vad_rows_prefer_exact_hit_address_over_region_start() {
        let cols: Vec<String> = [
            "PID",
            "Name",
            "Rule",
            "Component",
            "Address",
            "Start",
            "Permissions",
            "Path",
            "Context",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let row: Vec<String> = [
            "42",
            "implant",
            "set:beacon",
            "$a",
            "0x401234",
            "0x400000",
            "r-x",
            "[anonymous]",
            "4d 5a",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(
            extract_inspect_target("linux.vmayarascan", &cols, &row),
            Some((0x401234, false, None))
        );
        assert_eq!(
            extract_inspect_target("windows.vadyarascan", &cols, &row),
            Some((0x401234, false, None))
        );
        // Non-YARA region plugins still prefer Start over Address.
        assert_eq!(
            extract_inspect_target("windows.vadinfo", &cols, &row),
            Some((0x400000, false, None))
        );
    }

    #[test]
    fn auto_detects_windows_raw_with_a_symbol_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("image.raw");
        let mut raw = Vec::from(b"RSDS");
        raw.extend([1; 16]);
        raw.extend(1u32.to_le_bytes());
        raw.extend(b"ntkrnlmp.pdb\0");
        raw.resize(4096, 0);
        std::fs::write(&image, raw)?;

        assert_eq!(
            resolve_target_os(
                &mut Session::default(),
                &image,
                dir.path(),
                dir.path(),
                Os::Auto,
                &Job::default(),
            )?,
            Os::Windows
        );
        Ok(())
    }

    #[test]
    fn syscall_triage_uses_the_verdict_instead_of_the_symbol_name() {
        let results = sample_results(
            "linux.check_syscall",
            &["Symbol", "Reason"],
            vec![
                vec!["__x64_sys_init_module", "KernelText"],
                vec!["__x64_sys_delete_module", "KernelText"],
                vec!["target", "OutsideKnownExecutableRanges"],
                vec!["another_target", "ModuleTarget; inspect hook"],
            ],
        );
        let mut signals = Vec::new();
        aggregate_triage_signals(
            Plugin::CheckSyscall,
            &results,
            &mut BTreeMap::new(),
            &mut signals,
        );
        assert_eq!(signals.len(), 1);
        assert!(signals[0].summary.contains("2 条"));
        assert_eq!(signals[0].priority, SignalPriority::High);
    }

    #[test]
    fn builds_process_lineage_and_children_with_cycle_guard() {
        let pslist = sample_results(
            "linux.pslist.full",
            &["PID", "PPID", "COMM", "OFFSET"],
            vec![
                vec!["1", "0", "systemd", "0xffff888000010000"],
                vec!["100", "1", "sshd", "0xffff888000020000"],
                vec!["200", "100", "bash", "0xffff888000030000"],
                vec!["201", "200", "curl", "0xffff888000040000"],
                vec!["202", "200", "python3", "0xffff888000050000"],
            ],
        );
        let (name, ppid, offset, ancestors, children) = build_process_links(&pslist, 200);
        assert_eq!(name, "bash");
        assert_eq!(ppid, Some(100));
        assert_eq!(offset, "0xffff888000030000");
        assert_eq!(ancestors.len(), 3); // 100 -> 1 -> 0(exited/missing)
        assert_eq!(ancestors[0].pid, 100);
        assert_eq!(ancestors[1].pid, 1);
        assert_eq!(children.len(), 2);
        assert_eq!(children[0].pid, 201);
        assert_eq!(children[1].pid, 202);
    }

    #[test]
    fn collects_signals_and_renders_chinese_dossier_and_triage() {
        let mut signals = Vec::new();
        let cols = vec!["PID".into(), "PERMS".into(), "PATH".into()];
        let rows = vec![vec![
            "42".into(),
            "rwxp".into(),
            "/memfd:payload (deleted)".into(),
        ]];
        collect_dossier_signals(
            Plugin::LinuxMaps,
            &cols,
            &rows,
            true,
            &ProcessContext::default(),
            &mut signals,
        );
        assert_eq!(signals.len(), 2);
        assert!(signals.iter().any(|s| s.category == "可执行可写映射"));
        assert!(signals.iter().any(|s| s.category == "无文件/已删除映射"));

        let entity = finalize_entity_group(
            "process",
            "42".into(),
            "payload".into(),
            signals,
            Vec::new(),
        );
        let report = DossierReport {
            pid: 42,
            os: "linux".into(),
            process_name: "payload".into(),
            ppid: Some(1),
            offset: "0xffff888000020000".into(),
            banner: "Linux version 6.1.0".into(),
            symbol: "test.isf".into(),
            complete: false,
            risk_score: entity.risk_score,
            max_priority: entity.max_priority,
            dimensions: entity.dimensions,
            noise_suppressed: entity.noise_suppressed,
            ancestors: vec![ProcessLink {
                pid: 1,
                ppid: Some(0),
                name: "systemd".into(),
                offset: "0xffff888000010000".into(),
            }],
            children: Vec::new(),
            signals: entity.signals,
            module_entities: Vec::new(),
            sections: Vec::new(),
        };
        let text = report.render_text();
        assert!(text.contains("进程全景档案 · PID 42 (payload)"));
        assert!(text.contains("未命中不能作为排除依据"));
        assert!(text.contains("systemd(1)"));

        let mut entity_map = BTreeMap::new();
        let mut kernel_signals = Vec::new();
        let malfind = sample_results(
            "linux.malfind.full",
            &["PID", "START"],
            vec![vec!["42", "0x7f0000001000"], vec!["42", "0x7f0000002000"]],
        );
        aggregate_triage_signals(
            Plugin::LinuxMalfind,
            &malfind,
            &mut entity_map,
            &mut kernel_signals,
        );
        assert_eq!(entity_map.get(&42).map(Vec::len), Some(1));
        assert!(entity_map[&42][0].summary.contains("2 处"));
    }

    #[test]
    fn moneta_noise_downgrades_jit_and_ranks_corroborated_hollowed_process_higher() {
        let mut contexts: HashMap<u32, ProcessContext> = HashMap::new();
        let mut browser = ProcessContext::default();
        browser.record_name("chrome.exe");
        browser.record_module(r"\Windows\System32\v8.dll");
        contexts.insert(100, browser);

        let mut target = ProcessContext::default();
        target.record_name("svchost.exe");
        contexts.insert(200, target);

        let mut entity_map: BTreeMap<u32, Vec<EvidenceSignal>> = BTreeMap::new();
        let mut kernel_signals = Vec::new();

        // Browser has 5 opaque RWX JIT regions + local listening socket + normal main-exe InInit=false.
        let malfind = sample_results(
            "windows.malfind",
            &[
                "PID",
                "Name",
                "Start",
                "End",
                "Protection",
                "Reason",
                "Preview",
                "Disasm",
                "File output",
            ],
            vec![
                vec![
                    "100",
                    "chrome.exe",
                    "0x10000",
                    "0x20000",
                    "PAGE_EXECUTE_READWRITE",
                    "Writable",
                    "55 48 89 e5 90 90",
                    "",
                    "Disabled",
                ],
                vec![
                    "100",
                    "chrome.exe",
                    "0x30000",
                    "0x40000",
                    "PAGE_EXECUTE_READWRITE",
                    "Writable",
                    "55 48 89 e5 90 90",
                    "",
                    "Disabled",
                ],
                vec![
                    "100",
                    "chrome.exe",
                    "0x50000",
                    "0x60000",
                    "PAGE_EXECUTE_READWRITE",
                    "Writable",
                    "00 00 00 00 00 00",
                    "",
                    "Disabled",
                ],
                vec![
                    "200",
                    "svchost.exe",
                    "0x70000",
                    "0x80000",
                    "PAGE_EXECUTE_READWRITE",
                    "Writable",
                    "4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00 00 00 00 00 00 00 00 00 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 80 00 00 00",
                    "",
                    "Disabled",
                ],
            ],
        );
        aggregate_triage_signals_with_context(
            Plugin::WinMalfind,
            &malfind,
            &contexts,
            &mut entity_map,
            &mut kernel_signals,
        );

        // Main-exe InInit=false on browser must not emit an unlinked-module lead in triage;
        // genuine InLoad=false + InMem=false on PID 200 MUST emit a High PEB_UNLINKED lead.
        let ldr = sample_results(
            "windows.ldrmodules",
            &[
                "PID", "Name", "Base", "View", "InLoad", "InInit", "InMem", "Path", "Reason",
            ],
            vec![
                vec![
                    "100",
                    "chrome.exe",
                    "0x400000",
                    "native",
                    "true",
                    "false",
                    "true",
                    r"\Program Files\chrome.exe",
                    "",
                ],
                vec![
                    "200",
                    "svchost.exe",
                    "0x900000",
                    "native",
                    "false",
                    "false",
                    "false",
                    r"\Temp\evil.dll",
                    "MissingLoaderEntry",
                ],
            ],
        );
        aggregate_triage_signals_with_context(
            Plugin::WinLdrmodules,
            &ldr,
            &contexts,
            &mut entity_map,
            &mut kernel_signals,
        );

        // ETW patch + external network on PID 200; normal ETW + local listen on PID 100.
        let etw = sample_results(
            "windows.etwpatch",
            &[
                "PID", "Name", "Module", "Function", "Address", "Bytes", "Reason",
            ],
            vec![
                vec![
                    "100",
                    "chrome.exe",
                    r"\Windows\System32\ntdll.dll",
                    "EtwEventWrite",
                    "0x7ff01000",
                    "4c 8b dc",
                    "Normal",
                ],
                vec![
                    "200",
                    "svchost.exe",
                    r"\Windows\System32\ntdll.dll",
                    "EtwEventWrite",
                    "0x7ff01000",
                    "c3 90 90",
                    "Patched: ret",
                ],
            ],
        );
        aggregate_triage_signals_with_context(
            Plugin::WinEtwpatch,
            &etw,
            &contexts,
            &mut entity_map,
            &mut kernel_signals,
        );

        let net = sample_results(
            "windows.netscan",
            &[
                "Address",
                "Protocol",
                "LocalEndpoint",
                "RemoteEndpoint",
                "State",
                "PID",
                "Name",
                "CreateTime",
            ],
            vec![
                vec![
                    "0xffff1",
                    "TCPv4",
                    "127.0.0.1:8080",
                    "0.0.0.0:0",
                    "LISTENING",
                    "100",
                    "chrome.exe",
                    "",
                ],
                vec![
                    "0xffff2",
                    "TCPv4",
                    "10.0.0.5:49152",
                    "198.51.100.7:443",
                    "ESTABLISHED",
                    "200",
                    "svchost.exe",
                    "",
                ],
            ],
        );
        aggregate_triage_signals_with_context(
            Plugin::WinNetscan,
            &net,
            &contexts,
            &mut entity_map,
            &mut kernel_signals,
        );

        let pid_refs: Vec<(u32, &[EvidenceSignal])> = entity_map
            .iter()
            .map(|(&pid, sigs)| (pid, sigs.as_slice()))
            .collect();
        let modules = build_module_entities(&pid_refs);
        assert!(modules.iter().any(|m| m.name.contains("evil.dll")));
        assert!(modules.iter().any(|m| m.name.contains("ntdll.dll")));

        let mut entities: Vec<EntitySignalGroup> = entity_map
            .into_iter()
            .map(|(pid, sigs)| {
                finalize_entity_group(
                    "process",
                    pid.to_string(),
                    contexts[&pid].name.clone(),
                    sigs,
                    Vec::new(),
                )
            })
            .collect();
        entities.sort_by(|a, b| {
            b.max_priority
                .cmp(&a.max_priority)
                .then_with(|| b.risk_score.cmp(&a.risk_score))
        });

        // PID 200 (svchost.exe: IMPLANTED_PE + PEB_UNLINKED + ETW_PATCH + EXTERNAL_NETWORK) must rank #1!
        assert_eq!(entities[0].entity_id, "200");
        assert_eq!(entities[0].max_priority, SignalPriority::High);
        assert!(entities[0].actionable_signals >= 3);
        assert!(entities[0].dimensions.contains(&"injection".to_owned()));
        assert!(entities[0].dimensions.contains(&"tampering".to_owned()));
        assert!(entities[0].dimensions.contains(&"hooking".to_owned()));

        // PID 100 (chrome.exe: all JIT & local socket noise) must be downgraded to Low with noise reasons!
        assert_eq!(entities[1].entity_id, "100");
        assert_eq!(entities[1].max_priority, SignalPriority::Low);
        assert_eq!(entities[1].actionable_signals, 0);
        assert!(entities[1].noise_suppressed >= 3);
        assert!(entities[0].risk_score > entities[1].risk_score * 5);
    }

    #[test]
    fn psxview_downgrades_exited_process_residuals_and_flags_active_hidden_process() {
        let psxview = sample_results(
            "windows.psxview",
            &[
                "PID", "Name", "Address", "Pslist", "Psscan", "Thrdscan", "Csrss", "ExitTime",
            ],
            vec![
                vec![
                    "300",
                    "old.exe",
                    "0xffff1000",
                    "false",
                    "true",
                    "false",
                    "false",
                    "133000000000000000",
                ],
                vec![
                    "400",
                    "rootkit.exe",
                    "0xffff2000",
                    "false",
                    "true",
                    "true",
                    "true",
                    "",
                ],
            ],
        );
        let mut entity_map = BTreeMap::new();
        aggregate_triage_signals(
            Plugin::WinPsxview,
            &psxview,
            &mut entity_map,
            &mut Vec::new(),
        );
        assert_eq!(entity_map[&300][0].priority, SignalPriority::Low);
        assert!(entity_map[&300][0].noise_reason.is_some());
        assert_eq!(entity_map[&400][0].priority, SignalPriority::High);
        assert!(entity_map[&400][0].noise_reason.is_none());
    }

    #[test]
    fn external_endpoint_and_module_path_normalization_handle_ipv6_unix_and_nt_paths() {
        // Unspecified, loopback, bare IPv6, IPv4-mapped loopback, and Linux AF_UNIX paths are NOT external.
        for non_external in [
            "",
            "*",
            "*:0",
            "-",
            "N/A",
            "0.0.0.0:0",
            "127.0.0.1:8080",
            "127.0.0.53:53",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:0.0.0.0",
            "[::]:443",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:443",
            "[::ffff:0.0.0.0]:0",
            "/run/systemd/journal/stdout",
            "@/tmp/.X11-unix/X0",
        ] {
            assert!(
                !is_external_endpoint(non_external),
                "expected non-external: {non_external}"
            );
        }
        // Genuine external IPv4 / IPv6 endpoints ARE external.
        for external in [
            "198.51.100.7:443",
            "198.51.100.7",
            "[2001:db8::1]:443",
            "2001:db8::1",
            "::ffff:198.51.100.7",
            "[::ffff:198.51.100.7]:8443",
        ] {
            assert!(
                is_external_endpoint(external),
                "expected external: {external}"
            );
        }

        // Equivalent Windows NT/Win32 paths must merge into one module entity, while POSIX paths stay distinct.
        let mk_sig = |module: &str| {
            EvidenceSignal::build(
                SignalPriority::High,
                "ETW_PATCH",
                "hooking",
                "ETW",
                "windows.findevil",
                Some("0x7ff01000".into()),
                Some(module.into()),
                None,
                true,
                "patch",
                "detail",
            )
        };
        let s1 = vec![
            mk_sig(r"C:\Windows\System32\ntdll.dll"),
            mk_sig(r"\Device\HarddiskVolume2\Windows\System32\ntdll.dll"),
        ];
        let s2 = vec![
            mk_sig(r"\??\C:\Windows\System32\ntdll.dll"),
            mk_sig(r"\SystemRoot\System32\ntdll.dll"),
            mk_sig(r"\Windows\System32\ntdll.dll"),
            mk_sig("/usr/lib/libevil.so"),
        ];
        let groups = build_module_entities(&[(100, &s1), (200, &s2)]);
        assert_eq!(groups.len(), 2, "groups={groups:?}");
        let ntdll = groups
            .iter()
            .find(|g| g.entity_id == r"\windows\system32\ntdll.dll")
            .expect("merged ntdll entity missing");
        assert_eq!(ntdll.signal_count, 5);
        assert_eq!(ntdll.related_pids, vec![100, 200]);
        assert!(groups.iter().any(|g| g.entity_id == "/usr/lib/libevil.so"));
    }
}
