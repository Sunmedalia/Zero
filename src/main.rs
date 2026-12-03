#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![recursion_limit = "256"]
mod mcp;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use zero_tui::{
    Job, cache,
    linux::{self, Outcome, Plugin},
    store, symbols,
    yara_library::{self, YaraLibrarySelection},
};

#[derive(Parser)]
#[command(
    name = "zero",
    version,
    about = "Rust 原生 Linux / Windows 内存取证与符号匹配"
)]
struct Cli {
    #[arg(long)]
    image: Option<PathBuf>,
    #[arg(long)]
    symbols: Option<PathBuf>,
    /// Use only local symbols and previously downloaded files.
    #[arg(long, global = true)]
    offline: bool,
    #[arg(
        help_heading = "Target",
        long,
        global = true,
        value_enum,
        default_value = "auto"
    )]
    os: zero_tui::analysis::Os,
    #[arg(
        help_heading = "Target",
        long,
        global = true,
        value_enum,
        default_value = "auto"
    )]
    arch: zero_tui::windows::Architecture,
    /// Paging file from the same capture, with its kernel index: INDEX=PATH.
    #[arg(help_heading = "Windows capture files", long = "pagefile", global = true, value_parser = zero_tui::windows::paging::parse_attachment)]
    pagefiles: Vec<zero_tui::windows::paging::Attachment>,
    /// Swapfile from the same capture; requires symbols to verify its kernel index.
    #[arg(help_heading = "Windows capture files", long, global = true)]
    swapfile: Option<PathBuf>,
    #[arg(help_heading = "Registry plugins", long, global=true, value_parser=zero_tui::dump::parse_address)]
    hive: Option<u64>,
    #[arg(
        help_heading = "Registry plugins",
        long,
        global = true,
        default_value = ""
    )]
    key: String,
    /// Recursively enumerate subkeys in windows.printkey.
    #[arg(help_heading = "Registry plugins", long, global = true)]
    recurse: bool,
    /// Include free big-pool allocations in windows.bigpools.
    #[arg(help_heading = "Scan plugins", long = "show-free", global = true)]
    show_free: bool,
    /// Filter windows.bigpools by 4-char pool tags (comma-separated or repeated).
    #[arg(
        help_heading = "Scan plugins",
        long,
        global = true,
        value_delimiter = ','
    )]
    tags: Vec<String>,
    /// Filter windows.dlllist or windows.hivelist by path/name substring.
    #[arg(help_heading = "Scan plugins", long = "name", global = true)]
    name_filter: Option<String>,
    /// Case-insensitive matching for --name.
    #[arg(help_heading = "Scan plugins", long = "ignore-case", global = true)]
    ignore_case: bool,
    /// Byte pattern for YARA scan plugins (text, wide:TEXT, hex:4d5a??00) or byte regex for vmaregexscan / vadregexscan.
    #[arg(help_heading = "Scan plugins", long, global = true)]
    pattern: Option<String>,
    /// Local YARA rule file (.yar/.yara) or directory of rule files for linux.yarascan / windows.yarascan / linux.vmayarascan / windows.vadyarascan.
    #[arg(help_heading = "Scan plugins", long = "yara-file", global = true)]
    yara_file: Option<PathBuf>,
    /// Inline YARA rule source text for linux.yarascan / windows.yarascan / linux.vmayarascan / windows.vadyarascan.
    #[arg(help_heading = "Scan plugins", long = "yara-rules", global = true)]
    yara_rules: Option<String>,
    /// Local strings output with decimal physical offsets (windows.strings).
    #[arg(help_heading = "Scan plugins", long, global = true)]
    strings_file: Option<PathBuf>,
    /// Minimum cached TrueCrypt passphrase length (default 5).
    #[arg(
        help_heading = "Scan plugins",
        long,
        global = true,
        allow_hyphen_values = true
    )]
    min_length: Option<i64>,
    /// Output full decrypted LSASS credentials instead of redacted summaries (windows.lsass).
    #[arg(
        help_heading = "Windows plugins",
        long = "reveal-secrets",
        global = true
    )]
    reveal_secrets: bool,
    /// PID list for PsList / PsAux / Envars / Capabilities / Containers / Strings / VmaRegExScan / VmaYaraScan / VadRegExScan / VadYaraScan / VadWalk / PsCallStack / PebMasquerade / windows.callstack and other multi-PID plugins (comma-separated or repeated).
    #[arg(
        help_heading = "Process selection",
        long,
        global = true,
        value_delimiter = ','
    )]
    pids: Vec<u32>,
    /// Thread ID filter for windows.callstack.
    #[arg(help_heading = "Process selection", long, global = true)]
    tid: Option<u32>,
    /// Include unresolved nonzero saved stack words in PsCallStack.
    #[arg(help_heading = "Process selection", long, global = true)]
    unresolved: bool,
    /// Compatibility option for VmaRegExScan / VadRegExScan; display context stays 128 bytes, matching Volatility 2.28.2.
    #[arg(
        help_heading = "Scan plugins",
        long,
        global = true,
        allow_hyphen_values = true
    )]
    maxsize: Option<i64>,
    /// PE symbol source: kernel modules or file-backed process VADs.
    #[arg(help_heading = "PE symbol plugins", long, global = true, value_enum)]
    source: Option<zero_tui::analysis::PESource>,
    #[arg(help_heading = "PE symbol plugins", long, global = true)]
    module: Option<String>,
    /// Repeat to query several exact symbol names (takes precedence over addresses).
    #[arg(
        help_heading = "PE symbol plugins",
        long = "symbol-name",
        global = true
    )]
    symbol_names: Vec<String>,
    /// Address to inspect or query (repeatable for plugin analysis).
    #[arg(help_heading = "PE symbol plugins", long = "address", global = true, value_parser = zero_tui::dump::parse_address)]
    addresses: Vec<u64>,
    /// Physical address of a _FILE_OBJECT to dump in windows.dumpfiles (repeatable).
    #[arg(help_heading = "Scan plugins", long = "physaddr", global = true, value_parser = zero_tui::dump::parse_address)]
    phys_addresses: Vec<u64>,
    /// Include user threads in linux.pslist.full / linux.pstree.full.
    #[arg(help_heading = "Linux plugins", long = "threads", global = true)]
    include_threads: bool,
    /// Decorate user/kernel thread names in linux.pslist.full / linux.pstree.full.
    #[arg(help_heading = "Linux plugins", long, global = true)]
    decorate_comm: bool,
    /// Include only regular files in linux.lsof.full.
    #[arg(help_heading = "Linux plugins", long = "files-only", global = true)]
    files_only: bool,
    /// Filter linux.sockstat.full by network namespace inode.
    #[arg(help_heading = "Linux plugins", long, global = true)]
    netns: Option<u64>,
    /// Hexdump/disassembly byte count for linux.malfind.full (default 64).
    #[arg(help_heading = "Linux plugins", long = "hexdump-size", global = true)]
    hexdump_size: Option<usize>,
    /// Show every dirty page in executable VMAs flagged by their page tables for linux.malfind.full.
    #[arg(
        help_heading = "Linux plugins",
        long = "show-all-dirty-pages",
        global = true
    )]
    show_all_dirty_pages: bool,
    /// Filter linux.mountinfo.full by mount namespace inode.
    #[arg(help_heading = "Linux plugins", long, global = true)]
    mntns: Option<u64>,
    /// Use concise /proc/mounts-style output in linux.mountinfo.full.
    #[arg(help_heading = "Linux plugins", long = "mount-format", global = true)]
    mount_format: bool,
    /// Filter linux.pagecache.files by inode type (e.g. REG,DIR; comma-separated or repeated).
    #[arg(
        help_heading = "Linux plugins",
        long = "file-type",
        global = true,
        value_delimiter = ','
    )]
    file_types: Vec<String>,
    /// Filter linux.pagecache.files by path substring.
    #[arg(help_heading = "Linux plugins", long, global = true)]
    find: Option<String>,
    /// Limit linux.pagecache.files / recover_fs to tmpfs superblocks only.
    #[arg(help_heading = "Linux plugins", long = "tmpfs-only", global = true)]
    tmpfs_only: bool,
    /// Package recovered files from linux.pagecache.recover_fs into a single .tar.gz archive.
    #[arg(help_heading = "Linux plugins", long, global = true)]
    archive: bool,
    /// Filter source plugins run by windows.timeliner / linux.timeliner (comma-separated or repeated).
    #[arg(
        help_heading = "Scan plugins",
        long = "plugin-filter",
        global = true,
        value_delimiter = ','
    )]
    plugin_filter: Vec<String>,
    /// Retain partially corrupt network candidates in windows.netscan / windows.netstat.
    #[arg(help_heading = "Scan plugins", long = "include-corrupt", global = true)]
    include_corrupt: bool,
    /// Render module taints as compact characters in linux.modxview.
    #[arg(help_heading = "Linux plugins", long, global = true)]
    plain_taints: bool,
    /// Select sources for linux.kallsyms (none selects all).
    #[arg(help_heading = "Linux plugins", long, global = true)]
    core: bool,
    #[arg(help_heading = "Linux plugins", long, global = true)]
    modules: bool,
    #[arg(help_heading = "Linux plugins", long, global = true)]
    ftrace: bool,
    #[arg(help_heading = "Linux plugins", long, global = true)]
    bpf: bool,
    #[command(subcommand)]
    command: Option<Command>,
}
#[derive(Subcommand)]
enum YaraAction {
    /// 列出已登记的规则集。
    List,
    /// 登记本地规则文件或目录并启用规则集。
    Add { name: String, path: PathBuf },
    /// 移除规则集的登记信息。
    Remove { name: String },
    /// 启用规则集。
    Enable { name: String },
    /// 停用规则集。
    Disable { name: String },
    /// 编译校验指定规则集或全部规则集。
    Check { name: Option<String> },
}

#[derive(Subcommand)]
enum Command {
    /// Run the newline-delimited JSON-RPC MCP server over stdio.
    Mcp,
    /// List native Linux and Windows plugins and their columns as JSON.
    Plugins,
    /// Run offline kernel validation diagnostics and optionally export JSON/TXT.
    Diagnose {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        symbols: Option<PathBuf>,
        #[arg(long)]
        symbol_choice: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Report which optional external tools this environment has.
    Doctor,
    /// Inspect or clear regenerable cache files.
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// 管理本地 YARA 规则库。
    Yara {
        #[arg(long, global = true)]
        json: bool,
        #[command(subcommand)]
        action: YaraAction,
    },
    /// Generate and save exact Linux symbols from debug ELF/config, official packages, or debuginfod.
    SymbolsGenerate {
        #[arg(long)]
        image: PathBuf,
        #[arg(long, conflicts_with_all = ["kali", "auto", "debuginfod", "from_image"])]
        elf: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["kali", "auto", "from_image"])]
        config: Option<PathBuf>,
        #[arg(long)]
        tool: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["elf", "debuginfod"])]
        kali: bool,
        /// Discover matching Ubuntu / Debian / Kali debug packages.
        #[arg(long, conflicts_with_all = ["elf", "config", "kali", "debuginfod"])]
        auto: bool,
        /// Select a package candidate by its one-based index when discovery is ambiguous.
        #[arg(long, requires = "auto", conflicts_with_all = ["elf", "config", "kali", "debuginfod"])]
        candidate: Option<usize>,
        /// Refresh official package indexes instead of using a fresh cached copy.
        #[arg(long, requires = "auto", conflicts_with_all = ["elf", "config", "kali", "debuginfod"])]
        refresh: bool,
        /// Fetch exact debuginfo by kernel GNU Build ID via configured HTTPS debuginfod servers
        /// (--debuginfod-url or DEBUGINFOD_URLS env var).
        #[arg(long, conflicts_with_all = ["elf", "kali", "auto", "from_image"])]
        debuginfod: bool,
        /// Explicit HTTPS debuginfod server URL (repeatable; overrides DEBUGINFOD_URLS).
        #[arg(long = "debuginfod-url", requires = "debuginfod")]
        debuginfod_urls: Vec<String>,
        /// Explicit lowercase/uppercase hex GNU Build ID for --debuginfod (defaults to image extraction).
        #[arg(long = "build-id", requires = "debuginfod")]
        build_id: Option<String>,
        /// Experimental converter selector for local --elf or --debuginfod (default: dwarf2json).
        #[arg(long, value_enum, conflicts_with_all = ["from_image", "auto", "kali"])]
        converter: Option<zero_tui::prepare::IsfConverter>,
        /// Derive symbols from the image itself: embedded BTF types and kallsyms addresses
        /// (x86_64, CONFIG_DEBUG_INFO_BTF + CONFIG_KALLSYMS_ALL); when unavailable,
        /// validate and reuse an exact local ISF. No network or tools.
        #[arg(long, conflicts_with_all = ["elf", "config", "kali", "auto", "tool", "debuginfod", "converter"])]
        from_image: bool,
    },
    /// Identify kernel banners and exact repository download links.
    Symbols {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        download: bool,
        #[arg(long)]
        refresh: bool,
    },
    /// Export evidence through one entry point; requires a target and export parameters.
    Dump {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        symbols: Option<PathBuf>,
        #[arg(long, value_enum)]
        mode: zero_tui::dump::Mode,
        /// Target process; the module mode dumps kernel modules and takes no PID.
        #[arg(long, default_value_t = 0)]
        pid: u32,
        #[arg(long)]
        dump_dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, alias = "base", value_parser = zero_tui::dump::parse_address)]
        start: Option<u64>,
        #[arg(long, value_parser = zero_tui::dump::parse_address)]
        end: Option<u64>,
        /// Windows PE/DLL/module reconstruction layout: raw (default), realign (VA=Raw), or unmap (compact FileAlignment).
        #[arg(long = "pe-layout", value_enum, default_value = "raw")]
        pe_layout: zero_tui::dump::PeLayout,
        #[arg(long)]
        symbol_choice: Option<String>,
    },
    /// Correlate all process-centric plugins for a single PID into a unified dossier.
    Dossier {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        symbols: Option<PathBuf>,
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        symbol_choice: Option<String>,
        #[arg(long)]
        no_cache: bool,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run a multi-plugin forensic triage playbook and aggregate signals by entity.
    Triage {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        symbols: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "auto")]
        playbook: zero_tui::dossier::TriagePlaybook,
        #[arg(long)]
        symbol_choice: Option<String>,
        #[arg(long)]
        no_cache: bool,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Live memory inspector: Hex/ASCII, ISF/PDB struct decoding, Capstone disassembly, and pwndbg-style telescope.
    Inspect {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        symbols: Option<PathBuf>,
        #[arg(long)]
        symbol_choice: Option<String>,
        #[arg(long, value_enum, default_value = "kernel")]
        space: zero_tui::inspector::SpaceKind,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long, default_value_t = zero_tui::inspector::DEFAULT_INSPECT_BYTES)]
        length: usize,
        #[arg(long = "struct")]
        struct_name: Option<String>,
        #[arg(long)]
        disasm: bool,
        #[arg(long)]
        telescope: bool,
        #[arg(long, default_value_t = zero_tui::inspector::DEFAULT_TELESCOPE_DEPTH)]
        telescope_depth: usize,
        #[arg(long, value_enum, default_value = "all")]
        view: zero_tui::inspector::InspectView,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Analyze {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        symbols: Option<PathBuf>,
        #[arg(long, value_enum)]
        plugin: Plugin,
        #[arg(long)]
        output: PathBuf,
        /// 使用规则库中全部已启用的 YARA 规则集。
        #[arg(long)]
        yara_library: bool,
        /// 使用指定的已启用 YARA 规则集，可重复指定。
        #[arg(long)]
        yara_set: Vec<String>,
        /// 定义 YARA 外部变量（KEY=VALUE，支持 str:/bool:/int: 前缀），可重复指定。
        #[arg(long = "yara-var")]
        yara_var: Vec<String>,
        /// 按规则标签过滤 YARA 命中（逗号分隔或重复指定，匹配任一标签即命中）。
        #[arg(long = "yara-tag", value_delimiter = ',')]
        yara_tag: Vec<String>,
        /// Exact candidate label printed when more than one ISF matches.
        #[arg(long)]
        symbol_choice: Option<String>,
        #[arg(long)]
        no_cache: bool,
        /// Filter analysis by PID or select the target process for a dump.
        #[arg(long)]
        pid: Option<u32>,
        /// Directory for binary dumps; --output remains the CSV/JSON manifest.
        #[arg(long)]
        dump_dir: Option<PathBuf>,
        /// User virtual address, decimal or 0x hex; end is exclusive.
        #[arg(long, alias = "base", value_parser = zero_tui::dump::parse_address)]
        start: Option<u64>,
        #[arg(long, value_parser = zero_tui::dump::parse_address)]
        end: Option<u64>,
        /// Windows PE/DLL/module reconstruction layout: raw (default), realign, or unmap.
        #[arg(long = "pe-layout", value_enum, default_value = "raw")]
        pe_layout: zero_tui::dump::PeLayout,
    },
}
#[derive(Subcommand)]
enum CacheAction {
    List,
    Clear {
        #[arg(
            long,
            value_enum,
            value_delimiter = ',',
            default_value = "results,identification"
        )]
        scope: Vec<cache::Scope>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        yes: bool,
    },
}
fn run_yara_command(cache: &std::path::Path, action: &YaraAction, json: bool) -> Result<()> {
    use yara_library::*;
    let sets = match action {
        YaraAction::List => yara_library_list(cache)?,
        YaraAction::Add { name, path } => vec![yara_library_add(cache, name, path)?],
        YaraAction::Remove { name } => vec![yara_library_remove(cache, name)?],
        YaraAction::Enable { name } => vec![yara_library_set_enabled(cache, name, true)?],
        YaraAction::Disable { name } => vec![yara_library_set_enabled(cache, name, false)?],
        YaraAction::Check { name } => yara_library_check(
            cache,
            name.as_deref(),
            &Job::new(|progress| eprintln!("{progress}")),
        )?,
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&sets)?);
    } else if sets.is_empty() {
        println!("规则库中没有已登记的 YARA 规则集");
    } else {
        println!(
            "名称\t状态\t路径\t添加时间（Unix 秒）\t规则数\t文件数\t编译 SHA-256\t校验时间（Unix 秒）"
        );
        for set in &sets {
            let report = set.last_check.as_ref();
            println!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                set.name,
                if matches!(action, YaraAction::Remove { .. }) {
                    "已移除"
                } else if set.enabled {
                    "启用"
                } else {
                    "停用"
                },
                set.path.display(),
                set.added_at,
                report
                    .and_then(|r| r.rule_count)
                    .map_or("—".into(), |n| n.to_string()),
                report.map_or("—".into(), |r| r.file_count.to_string()),
                report.and_then(|r| r.sha256.as_deref()).unwrap_or("—"),
                report.map_or("—".into(), |r| r.checked_at.to_string()),
            );
            if let Some(report) = report {
                if let Some(error) = &report.error {
                    println!("  校验错误：{error}");
                }
                for warning in &report.warnings {
                    println!("  校验警告：{warning}");
                }
            }
        }
    }
    if matches!(action, YaraAction::Check { .. }) {
        anyhow::ensure!(
            sets.iter()
                .all(|set| set.last_check.as_ref().is_some_and(|r| r.error.is_none())),
            "部分 YARA 规则集校验失败"
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut cli = Cli::parse();
    if matches!(cli.command, Some(Command::Mcp)) {
        return mcp::run();
    }
    if matches!(cli.command, Some(Command::Plugins)) {
        let plugins = linux::PLUGINS
            .iter()
            .map(|p| {
                serde_json::json!({
                    "name": p.name,
                    "category": p.plugin.category(),
                    "columns": p.columns,
                    "os": if p.plugin.is_windows() { "windows" } else { "linux" }
                })
            })
            .collect::<Vec<_>>();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "plugins": plugins }))?
        );
        return Ok(());
    }
    if matches!(cli.command, Some(Command::Doctor)) {
        let missing = zero_tui::prepare::missing_build_tools();
        println!("分析、符号下载与解包: 内置，无外部依赖");
        println!(
            "Linux 符号生成工具 (git、go): {}",
            if missing.is_empty() {
                "可用".to_owned()
            } else {
                format!("缺少 {}", missing.join("、"))
            }
        );
        return Ok(());
    }
    let cache = PathBuf::from(".zero/rust");
    if let Some(Command::Yara { json, action }) = &cli.command {
        return run_yara_command(&cache, action, *json);
    }
    if let Some(Command::Cache { action }) = &cli.command {
        match action {
            CacheAction::List => println!(
                "{}",
                serde_json::to_string_pretty(&cache::inventory(&cache)?)?
            ),
            CacheAction::Clear {
                scope,
                dry_run,
                yes,
            } => {
                if *dry_run || !*yes {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&cache::selected(
                            &cache::inventory(&cache)?,
                            scope
                        ))?
                    );
                    eprintln!("预览；添加 --yes 执行清理");
                } else {
                    let report = cache::clear(&cache, scope)?;
                    println!("{}", serde_json::to_string_pretty(&report)?);
                    anyhow::ensure!(report.failures.is_empty(), "部分缓存未能清理");
                }
            }
        }
        return Ok(());
    }
    let mut settings = store::settings(&cache)?;
    if cli.offline {
        settings.remote_symbols = false;
    }
    if let Some(Command::Diagnose {
        image,
        symbols,
        symbol_choice,
        output,
    }) = &cli.command
    {
        let job = Job::new(|s| eprintln!("{s}"));
        let symbols = symbols
            .clone()
            .unwrap_or_else(|| store::expand_home(&settings.symbols));
        let mut session = linux::Session::default();
        let report = zero_tui::kernel_diagnostics::run(
            &mut session,
            zero_tui::kernel_diagnostics::Request {
                image,
                symbols: &symbols,
                cache: &cache,
                choice: symbol_choice.as_deref(),
                os: cli.os,
                previous_error: None,
            },
            &job,
        )?;
        if let Some(path) = output {
            store::validate_export_destination(path, &job)?;
            report.export(path, &job)?;
            eprintln!("诊断报告已导出: {}", path.display());
        } else {
            println!("{}", report.text());
        }
        anyhow::ensure!(
            report.failure.is_none() && report.passed() > 0,
            "内核校验失败，请查看诊断报告"
        );
        return Ok(());
    }
    if let Some(Command::Dossier {
        image,
        symbols,
        pid,
        symbol_choice,
        no_cache,
        output,
        json,
    }) = &cli.command
    {
        let job = Job::new(|s| eprintln!("{s}"));
        let symbols = symbols
            .clone()
            .unwrap_or_else(|| store::expand_home(&settings.symbols));
        let mut session = linux::Session::default();
        let options = zero_tui::analysis::Options {
            os: cli.os,
            arch: cli.arch,
            pagefiles: cli.pagefiles.clone(),
            swapfile: cli.swapfile.clone(),
            ..Default::default()
        };
        let req = zero_tui::dossier::DossierRequest {
            image,
            symbols: &symbols,
            choice: symbol_choice.as_deref(),
            cache: &cache,
            use_cache: settings.enable_cache && !*no_cache,
            network: settings.remote_symbols,
            options: &options,
        };
        match zero_tui::dossier::correlate_pid(&mut session, &req, *pid, &job)? {
            zero_tui::dossier::DossierOutcome::Choose(labels) => {
                for label in &labels {
                    eprintln!("候选符号: {label}");
                }
                bail!("存在多个完整 banner 匹配符号，请使用 --symbol-choice 指定");
            }
            zero_tui::dossier::DossierOutcome::Ready(report) => {
                if let Some(path) = output {
                    zero_tui::dossier::validate_report_destination(
                        path, image, &symbols, &options,
                    )?;
                    zero_tui::dossier::export_report_json(path, &report, &job)?;
                    eprintln!("进程全景档案已导出: {}", path.display());
                } else if *json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("{}", report.render_text());
                }
            }
        }
        return Ok(());
    }
    if let Some(Command::Triage {
        image,
        symbols,
        playbook,
        symbol_choice,
        no_cache,
        output,
        json,
    }) = &cli.command
    {
        let job = Job::new(|s| eprintln!("{s}"));
        let symbols = symbols
            .clone()
            .unwrap_or_else(|| store::expand_home(&settings.symbols));
        let mut session = linux::Session::default();
        let options = zero_tui::analysis::Options {
            os: cli.os,
            arch: cli.arch,
            pagefiles: cli.pagefiles.clone(),
            swapfile: cli.swapfile.clone(),
            ..Default::default()
        };
        let req = zero_tui::dossier::DossierRequest {
            image,
            symbols: &symbols,
            choice: symbol_choice.as_deref(),
            cache: &cache,
            use_cache: settings.enable_cache && !*no_cache,
            network: settings.remote_symbols,
            options: &options,
        };
        match zero_tui::dossier::run_triage(&mut session, &req, *playbook, &job)? {
            zero_tui::dossier::TriageOutcome::Choose(labels) => {
                for label in &labels {
                    eprintln!("候选符号: {label}");
                }
                bail!("存在多个完整 banner 匹配符号，请使用 --symbol-choice 指定");
            }
            zero_tui::dossier::TriageOutcome::Ready(report) => {
                if let Some(path) = output {
                    zero_tui::dossier::validate_report_destination(
                        path, image, &symbols, &options,
                    )?;
                    zero_tui::dossier::export_report_json(path, &report, &job)?;
                    eprintln!("应急初筛报告已导出: {}", path.display());
                } else if *json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("{}", report.render_text());
                }
            }
        }
        return Ok(());
    }
    if let Some(Command::Inspect {
        image,
        symbols,
        symbol_choice,
        space,
        pid,
        symbol,
        length,
        struct_name,
        disasm,
        telescope,
        telescope_depth,
        view,
        output,
        json,
    }) = &cli.command
    {
        zero_tui::inspector::validate_space(*space, *pid)?;
        zero_tui::inspector::validate_telescope_depth(*telescope_depth)?;
        anyhow::ensure!(cli.addresses.len() <= 1, "inspect 只接受一个 --address");
        let job = Job::new(|s| eprintln!("{s}"));
        let symbols = symbols
            .clone()
            .unwrap_or_else(|| store::expand_home(&settings.symbols));
        let mut session = linux::Session::default();
        let options = zero_tui::analysis::Options {
            os: cli.os,
            arch: cli.arch,
            pagefiles: cli.pagefiles.clone(),
            swapfile: cli.swapfile.clone(),
            ..Default::default()
        };
        let req = zero_tui::inspector::InspectRequest {
            image,
            symbols: &symbols,
            choice: symbol_choice.as_deref(),
            cache: &cache,
            network: settings.remote_symbols,
            options: &options,
            space: *space,
            pid: *pid,
            address: cli.addresses.first().copied(),
            symbol_name: symbol.as_deref(),
            length: *length,
            struct_name: struct_name.as_deref(),
            disasm: *disasm || matches!(view, zero_tui::inspector::InspectView::Disasm),
            telescope: *telescope || matches!(view, zero_tui::inspector::InspectView::Telescope),
            telescope_depth: *telescope_depth,
        };
        match zero_tui::inspector::inspect(&mut session, &req, &job)? {
            zero_tui::inspector::InspectOutcome::Choose(labels) => {
                for label in &labels {
                    eprintln!("候选符号: {label}");
                }
                bail!("存在多个完整 banner 匹配符号，请使用 --symbol-choice 指定");
            }
            zero_tui::inspector::InspectOutcome::Ready(report) => {
                if let Some(path) = output {
                    zero_tui::dossier::validate_report_destination(
                        path, image, &symbols, &options,
                    )?;
                    zero_tui::dossier::export_report_json(path, &report, &job)?;
                    eprintln!("内存检查结果已导出: {}", path.display());
                } else if *json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("{}", report.render_text(*view));
                }
            }
        }
        return Ok(());
    }
    if let Some(Command::SymbolsGenerate {
        image,
        elf,
        config,
        tool,
        kali,
        auto,
        candidate,
        refresh,
        debuginfod,
        debuginfod_urls,
        build_id,
        converter,
        from_image,
    }) = &cli.command
    {
        anyhow::ensure!(
            !*refresh || settings.remote_symbols,
            "离线模式不能强制刷新官方索引"
        );
        anyhow::ensure!(*candidate != Some(0), "候选序号从 1 开始");
        let selected_converter = converter.unwrap_or_default();
        anyhow::ensure!(
            !(selected_converter == zero_tui::prepare::IsfConverter::NativeDwarf && tool.is_some()),
            "--converter native-dwarf 不使用外部 --tool"
        );
        if *debuginfod {
            zero_tui::prepare::debuginfod::validate_request(
                build_id.as_deref(),
                debuginfod_urls,
                &cache,
                settings.remote_symbols,
            )?;
        }
        let job = Job::new(|s| eprintln!("{s}"));
        let mut session = linux::Session::default();
        let image = session.prepare_image(image, &cache, &job)?;
        let library =
            zero_tui::prepare::symbol_library(PathBuf::from(".").as_path(), &settings.symbols);
        let service = zero_tui::prepare::Generation {
            image: &image,
            library: &library,
            cache: &cache,
            network: settings.remote_symbols,
            tool: tool.as_deref(),
            job: &job,
        };
        let input = if *from_image {
            zero_tui::prepare::GenerationInput::Image
        } else if *debuginfod {
            zero_tui::prepare::GenerationInput::Debuginfod {
                build_id: build_id.clone(),
                urls: debuginfod_urls.clone(),
                config: config.clone(),
                converter: selected_converter,
            }
        } else if *auto {
            zero_tui::prepare::GenerationInput::Auto {
                candidate: *candidate,
                refresh: *refresh,
            }
        } else if *kali {
            zero_tui::prepare::GenerationInput::Kali
        } else {
            let elf = elf.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "需要 --elf / --config、--debuginfod、--auto、--kali 或 --from-image"
                )
            })?;
            match selected_converter {
                zero_tui::prepare::IsfConverter::Dwarf2json => {
                    zero_tui::prepare::GenerationInput::Local {
                        elf,
                        config: config.clone().ok_or_else(|| {
                            anyhow::anyhow!(
                                "需要 --elf / --config、--debuginfod、--auto、--kali 或 --from-image"
                            )
                        })?,
                        tool: tool.clone().unwrap_or_else(|| {
                            cache
                                .join("symbols/build/dwarf2json")
                                .join(format!("dwarf2json{}", std::env::consts::EXE_SUFFIX))
                        }),
                    }
                }
                zero_tui::prepare::IsfConverter::NativeDwarf => {
                    zero_tui::prepare::GenerationInput::LocalNative {
                        elf,
                        config: config.clone(),
                    }
                }
            }
        };
        let path = service.run(input)?;
        println!("{}", path.display());
        return Ok(());
    }
    if let Some(Command::Symbols {
        image,
        output,
        download,
        refresh,
    }) = &cli.command
    {
        let job = Job::new(|s| eprintln!("{s}"));
        let mut session = linux::Session::default();
        let image = session.identify_image(image, &cache, &job)?;
        let banners = linux::banner_result(&image, &job)?;
        if *refresh && !image.banners(&job)?.is_empty() {
            anyhow::ensure!(settings.remote_symbols, "--offline 不能刷新在线索引");
            symbols::refresh_index(&cache, &job)?;
        }
        let matches = symbols::remote_matches(&image, &cache, settings.remote_symbols, &job)?;
        if matches.is_empty() && !image.banners(&job)?.is_empty() {
            job.report("仓库没有精确符号；可运行 zero symbols-generate --image <镜像路径> --auto 下载官方调试包，或 --from-image 从镜像自带 BTF 与 kallsyms 生成到本地符号库");
        }
        let mut downloaded = Vec::new();
        if *download {
            for m in &matches {
                match symbols::download(m, &image, &cache, settings.remote_symbols, &job) {
                    Ok(isf) => downloaded.push(isf.label),
                    Err(e) => {
                        job.check()?;
                        eprintln!("候选下载失败 {}: {e:#}", m.path);
                    }
                }
            }
        }
        if *download {
            anyhow::ensure!(!downloaded.is_empty(), "没有候选符号下载成功");
        }
        let bytes = serde_json::to_vec_pretty(
            &serde_json::json!({"banners":banners.rows,"matches":matches,"downloaded":downloaded}),
        )?;
        if let Some(path) = output {
            store::atomic_write(path, &bytes)?;
        } else {
            println!("{}", String::from_utf8(bytes)?);
        }
        return Ok(());
    }
    let analysis = match cli.command.take() {
        Some(Command::Analyze {
            image,
            symbols,
            plugin,
            output,
            symbol_choice,
            no_cache,
            pid,
            dump_dir,
            start,
            end,
            pe_layout,
            yara_library,
            yara_set,
            yara_var,
            yara_tag,
        }) => {
            anyhow::ensure!(
                !yara_library || yara_set.is_empty(),
                "--yara-library 与 --yara-set 互斥"
            );
            let selection = if yara_library {
                Some(YaraLibrarySelection::AllEnabled)
            } else {
                (!yara_set.is_empty()).then_some(YaraLibrarySelection::Named(yara_set))
            };
            let mut yara_vars = std::collections::BTreeMap::new();
            for raw in yara_var {
                let (key, value) = zero_tui::yara::YaraVar::parse_cli(&raw)?;
                anyhow::ensure!(
                    !yara_vars.contains_key(&key),
                    "重复定义 YARA 外部变量：{key}"
                );
                yara_vars.insert(key, value);
            }
            Some((
                image,
                symbols,
                plugin,
                output,
                symbol_choice,
                no_cache,
                pid,
                dump_dir,
                start,
                end,
                pe_layout,
                selection,
                yara_vars,
                yara_tag,
            ))
        }
        Some(Command::Dump {
            image,
            symbols,
            mode,
            pid,
            dump_dir,
            output,
            start,
            end,
            pe_layout,
            symbol_choice,
        }) => Some((
            image,
            symbols,
            mode.plugin(),
            output,
            symbol_choice,
            true,
            Some(pid),
            Some(dump_dir),
            start,
            end,
            pe_layout,
            None,
            std::collections::BTreeMap::new(),
            Vec::new(),
        )),
        _ => None,
    };
    if let Some((
        image,
        symbols,
        plugin,
        output,
        symbol_choice,
        no_cache,
        pid,
        dump_dir,
        start,
        end,
        pe_layout,
        yara_library,
        yara_vars,
        yara_tags,
    )) = analysis
    {
        let job = Job::new(|s| eprintln!("{s}"));
        let symbols = symbols.unwrap_or_else(|| PathBuf::from(&settings.symbols));
        let mut session = linux::Session::default();
        let dump = if plugin.is_dump() || (plugin.accepts_dump() && dump_dir.is_some()) {
            Some(zero_tui::dump::DumpOptions {
                pid: if plugin.dump_uses_analysis_pid() {
                    0
                } else if matches!(
                    plugin,
                    Plugin::ModuleExtract
                        | Plugin::WinModdump
                        | Plugin::WinDumpfiles
                        | Plugin::Fbdev
                        | Plugin::Lsmod
                        | Plugin::CheckModules
                        | Plugin::HiddenModules
                        | Plugin::LinuxTimeliner
                        | Plugin::WinTimeliner
                        | Plugin::WinHivelist
                        | Plugin::WinMalfind
                        | Plugin::LinuxPagecacheInodePages
                        | Plugin::LinuxPagecacheRecoverFs
                ) {
                    pid.unwrap_or(0)
                } else {
                    pid.ok_or_else(|| anyhow::anyhow!("Dump 插件必须指定 --pid"))?
                },
                directory: dump_dir
                    .ok_or_else(|| anyhow::anyhow!("Dump 插件必须指定 --dump-dir"))?,
                start,
                end,
                pe_layout,
            })
        } else {
            anyhow::ensure!(
                dump_dir.is_none()
                    && start.is_none()
                    && end.is_none()
                    && pe_layout == zero_tui::dump::PeLayout::Raw,
                "转储参数仅用于 Dump 插件"
            );
            None
        };
        let mut options = cli.analysis_options();
        options.yara_library = yara_library;
        options.yara_vars = yara_vars;
        options.yara_tags = yara_tags;
        options.pid = if dump.is_some() && !plugin.dump_uses_analysis_pid() {
            None
        } else {
            pid
        };
        if matches!(
            plugin,
            Plugin::LinuxMaps | Plugin::WinVadinfo | Plugin::WinDumpfiles
        ) {
            options.vma_addresses = std::mem::take(&mut options.pe.addresses);
        }
        match zero_tui::analysis::analyze_with_export(
            &mut session,
            &linux::Request {
                image: &image,
                symbols: &symbols,
                choice: symbol_choice.as_deref(),
                plugin,
                cache: &cache,
                use_cache: settings.enable_cache && !no_cache,
                network: settings.remote_symbols,
            },
            dump.as_ref(),
            &options,
            Some(&output),
            &job,
        )? {
            Outcome::Choose(labels) => bail!(
                "多个完整 banner 匹配符号，请用 --symbol-choice 指定:\n{}",
                labels.join("\n")
            ),
            Outcome::Ready(result) => {
                if settings.enable_cache
                    && let Err(e) = store::record_export(
                        &cache,
                        &output,
                        &result,
                        result.rows.len(),
                        &Job::default(),
                    )
                {
                    eprintln!("导出记录未保存: {e:#}");
                }
                eprintln!(
                    "{}: {} 条；{}；导出 {}",
                    result.plugin,
                    result.rows.len(),
                    if result.complete {
                        "完整"
                    } else {
                        "部分结果"
                    },
                    output.display()
                );
                for diagnostic in &result.diagnostics {
                    eprintln!("{diagnostic}");
                }
                if !result.complete {
                    bail!("分析不完整；已导出部分结果，未写入成功缓存");
                }
            }
        }
        Ok(())
    } else {
        // The native interface shares the Rust engine and prepared session.
        launch_tui(cli)
    }
}

impl Cli {
    /// Plugin options shared by `analyze` and the interactive session. The
    /// target PID belongs to the subcommand, and path resolution to the caller.
    fn analysis_options(&self) -> zero_tui::analysis::Options {
        zero_tui::analysis::Options {
            pe: zero_tui::analysis::PEQuery {
                source: self.source,
                module: self.module.clone(),
                names: self.symbol_names.clone(),
                addresses: self.addresses.clone(),
            },
            os: self.os,
            arch: self.arch,
            pid: None,
            pagefiles: self.pagefiles.clone(),
            swapfile: self.swapfile.clone(),
            hive: self.hive,
            key: self.key.clone(),
            recurse: self.recurse,
            show_free: self.show_free,
            tags: self.tags.clone(),
            name_filter: self.name_filter.clone(),
            ignore_case: self.ignore_case,
            pattern: self.pattern.clone(),
            yara_file: self.yara_file.clone(),
            yara_rules: self.yara_rules.clone(),
            yara_library: None,
            yara_vars: std::collections::BTreeMap::new(),
            yara_tags: Vec::new(),
            strings_file: self.strings_file.clone(),
            min_length: self.min_length,
            reveal_secrets: self.reveal_secrets,
            pids: self.pids.clone(),
            tid: self.tid,
            maxsize: self.maxsize,
            unresolved: self.unresolved,
            include_threads: self.include_threads,
            decorate_comm: self.decorate_comm,
            plain_taints: self.plain_taints,
            files_only: self.files_only,
            netns: self.netns,
            vma_addresses: Vec::new(),
            phys_addresses: self.phys_addresses.clone(),
            hexdump_size: self.hexdump_size,
            show_all_dirty_pages: self.show_all_dirty_pages,
            mntns: self.mntns,
            mount_format: self.mount_format,
            file_types: self.file_types.clone(),
            find: self.find.clone(),
            tmpfs_only: self.tmpfs_only,
            archive: self.archive,
            plugin_filter: self.plugin_filter.clone(),
            include_corrupt: self.include_corrupt,
            kallsyms: zero_tui::analysis::KallsymsOptions {
                core: self.core,
                modules: self.modules,
                ftrace: self.ftrace,
                bpf: self.bpf,
            },
        }
    }
}

fn launch_tui(cli: Cli) -> Result<()> {
    let root = std::env::var_os("ZERO_ROOT")
        .map(PathBuf::from)
        .unwrap_or(std::env::current_dir()?);
    let root = root.canonicalize()?;
    let cache = root.join(".zero/rust");
    let mut settings = store::settings(&cache)?;
    if cli.offline {
        settings.remote_symbols = false;
    }
    let options = {
        // Interactive sessions resolve relative inputs against the project
        // root, which `ZERO_ROOT` may move away from the working directory.
        let resolve = |p: PathBuf| if p.is_absolute() { p } else { root.join(p) };
        let mut options = cli.analysis_options();
        for attachment in &mut options.pagefiles {
            attachment.path = resolve(std::mem::take(&mut attachment.path));
        }
        options.swapfile = options.swapfile.map(resolve);
        options.strings_file = options.strings_file.map(resolve);
        options
    };
    zero_tui::tui::run_with_options(
        cli.image
            .map(|p| if p.is_absolute() { p } else { root.join(p) }),
        {
            let p = cli
                .symbols
                .unwrap_or_else(|| store::expand_home(&settings.symbols));
            if p.is_absolute() { p } else { root.join(p) }
        },
        cache,
        settings,
        options,
    )
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    #[test]
    fn yara_library_switches_are_local_to_analyze() {
        for args in [
            vec!["zero", "--yara-library"],
            vec!["zero", "--yara-set", "example"],
            vec!["zero", "yara", "list", "--yara-library"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
        let cli = Cli::try_parse_from([
            "zero",
            "analyze",
            "--image",
            "image.raw",
            "--plugin",
            "linux.yarascan",
            "--output",
            "hits.json",
            "--yara-set",
            "first",
            "--yara-set",
            "second",
        ])
        .unwrap();
        assert!(cli.analysis_options().yara_library.is_none());
        assert!(
            matches!(cli.command, Some(Command::Analyze { yara_set, .. }) if yara_set == ["first", "second"])
        );
    }

    #[test]
    fn regex_compatibility_maxsize_accepts_signed_integer_parameters() {
        for size in [
            "-9223372036854775808",
            "-1",
            "0",
            "4097",
            "9223372036854775807",
        ] {
            let cli = Cli::try_parse_from(["zero", "--maxsize", size]).unwrap();
            assert_eq!(cli.maxsize, Some(size.parse().unwrap()));
        }
    }
    #[test]
    fn truecrypt_minimum_is_signed_and_preserves_zero_and_large_values() {
        for minimum in ["-1", "0", "4", "65"] {
            let cli = Cli::try_parse_from([
                "zero",
                "analyze",
                "--plugin",
                "windows.truecrypt.Passphrase",
                "--image",
                "image.raw",
                "--output",
                "out.json",
                "--min-length",
                minimum,
            ])
            .unwrap();
            assert_eq!(cli.min_length, Some(minimum.parse().unwrap()));
        }
    }
    #[test]
    fn strings_file_and_pid_union_are_cli_parameters() {
        let cli = Cli::try_parse_from([
            "zero",
            "analyze",
            "--plugin",
            "windows.strings.Strings",
            "--image",
            "image.raw",
            "--output",
            "out.json",
            "--strings-file",
            "strings.txt",
            "--pids",
            "4,8",
        ])
        .unwrap();
        assert_eq!(cli.strings_file, Some(PathBuf::from("strings.txt")));
        assert_eq!(cli.pids, [4, 8]);
    }
    #[test]
    fn pe_queries_parse_repeated_names_and_full_width_addresses() {
        let cli = Cli::try_parse_from([
            "zero",
            "analyze",
            "--image",
            "image.raw",
            "--output",
            "result.json",
            "--plugin",
            "windows.pe_symbols.PESymbols",
            "--source",
            "processes",
            "--module",
            "ntdll.dll",
            "--symbol-name",
            "NtClose",
            "--symbol-name",
            "NtClose",
            "--address",
            "0xffffffffffffffff",
            "--address",
            "4096",
        ])
        .unwrap();
        assert_eq!(cli.source, Some(zero_tui::analysis::PESource::Processes));
        assert_eq!(cli.symbol_names, ["NtClose", "NtClose"]);
        assert_eq!(cli.addresses, [u64::MAX, 4096]);
        assert!(Cli::try_parse_from(["zero", "--source", "invalid"]).is_err());
    }
    #[test]
    fn legacy_tui_backend_is_removed_and_native_ui_and_mcp_remain_available() {
        assert!(Cli::try_parse_from(["zero", "tui-backend"]).is_err());
        assert!(Cli::try_parse_from(["zero"]).unwrap().command.is_none());
        assert!(matches!(
            Cli::try_parse_from(["zero", "mcp"]).unwrap().command,
            Some(Command::Mcp)
        ));
    }
    #[test]
    fn symbol_generation_modes_and_candidate_selection_are_explicit() {
        let cli = Cli::try_parse_from([
            "zero",
            "symbols-generate",
            "--image",
            "memory.raw",
            "--auto",
            "--candidate",
            "2",
            "--offline",
        ])
        .unwrap();
        assert!(cli.offline);
        assert!(matches!(
            cli.command,
            Some(Command::SymbolsGenerate {
                auto: true,
                candidate: Some(2),
                ..
            })
        ));
        assert!(
            Cli::try_parse_from([
                "zero",
                "symbols-generate",
                "--image",
                "memory.raw",
                "--auto",
                "--kali"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "zero",
                "symbols-generate",
                "--image",
                "memory.raw",
                "--auto",
                "--elf",
                "vmlinux",
                "--config",
                "config"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "zero",
                "symbols-generate",
                "--image",
                "memory.raw",
                "--candidate",
                "1"
            ])
            .is_err()
        );
    }
    #[test]
    fn image_derived_generation_excludes_other_sources() {
        let cli = Cli::try_parse_from([
            "zero",
            "symbols-generate",
            "--image",
            "m.lime",
            "--from-image",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::SymbolsGenerate {
                from_image: true,
                ..
            })
        ));
        for other in [
            &["--auto"][..],
            &["--kali"],
            &["--tool", "dwarf2json"],
            &["--elf", "vmlinux", "--config", "config"],
        ] {
            let mut args = vec![
                "zero",
                "symbols-generate",
                "--image",
                "m.lime",
                "--from-image",
            ];
            args.extend_from_slice(other);
            assert!(Cli::try_parse_from(args).is_err(), "{other:?}");
        }
    }
    #[test]
    fn official_index_refresh_requires_automatic_generation() {
        assert!(
            Cli::try_parse_from([
                "zero",
                "symbols-generate",
                "--image",
                "memory.raw",
                "--auto",
                "--refresh"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "zero",
                "symbols-generate",
                "--image",
                "memory.raw",
                "--refresh"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "zero",
                "symbols-generate",
                "--image",
                "memory.raw",
                "--kali",
                "--refresh"
            ])
            .is_err()
        );
    }
    #[test]
    fn cli_exposes_plugins_diagnose_and_lsmod_memmap_dump_modes() {
        assert!(matches!(
            Cli::try_parse_from(["zero", "plugins"]).unwrap().command,
            Some(Command::Plugins)
        ));
        let diag = Cli::try_parse_from([
            "zero",
            "diagnose",
            "--image",
            "memory.raw",
            "--symbols",
            "symbols",
            "--symbol-choice",
            "exact",
            "--output",
            "diag.json",
            "--os",
            "linux",
        ])
        .unwrap();
        assert_eq!(diag.os, zero_tui::analysis::Os::Linux);
        assert!(matches!(
            diag.command,
            Some(Command::Diagnose {
                output: Some(_),
                symbol_choice: Some(_),
                ..
            })
        ));
        for (mode, expected) in [
            ("lsmod", zero_tui::dump::Mode::Lsmod),
            ("memmap", zero_tui::dump::Mode::Memmap),
        ] {
            let cli = Cli::try_parse_from([
                "zero",
                "dump",
                "--image",
                "memory.raw",
                "--mode",
                mode,
                "--dump-dir",
                "dumps",
                "--output",
                "manifest.json",
            ])
            .unwrap();
            assert!(matches!(cli.command, Some(Command::Dump { mode: m, .. }) if m == expected));
        }
    }
    #[test]
    fn cli_parses_containers_pids_and_lsass_reveal_secrets() {
        let containers = Cli::try_parse_from([
            "zero",
            "analyze",
            "--image",
            "linux.raw",
            "--plugin",
            "linux.containers",
            "--pids",
            "1,42",
            "--output",
            "containers.json",
        ])
        .unwrap();
        assert_eq!(containers.pids, [1, 42]);
        assert!(matches!(
            containers.command,
            Some(Command::Analyze {
                plugin: Plugin::LinuxContainers,
                ..
            })
        ));
        let lsass = Cli::try_parse_from([
            "zero",
            "analyze",
            "--image",
            "win.raw",
            "--plugin",
            "windows.lsass",
            "--reveal-secrets",
            "--output",
            "lsass.json",
        ])
        .unwrap();
        assert!(lsass.reveal_secrets);
        assert!(lsass.analysis_options().reveal_secrets);
        assert!(matches!(
            lsass.command,
            Some(Command::Analyze {
                plugin: Plugin::WinLsass,
                ..
            })
        ));
    }

    #[test]
    fn cli_parses_pe_layout_and_windows_findevil_aliases() {
        for (layout_arg, expected) in [
            ("raw", zero_tui::dump::PeLayout::Raw),
            ("realign", zero_tui::dump::PeLayout::Realign),
            ("unmap", zero_tui::dump::PeLayout::Unmap),
        ] {
            let cli = Cli::try_parse_from([
                "zero",
                "dump",
                "--image",
                "memory.raw",
                "--mode",
                "pe",
                "--pid",
                "42",
                "--pe-layout",
                layout_arg,
                "--dump-dir",
                "dumps",
                "--output",
                "manifest.json",
            ])
            .unwrap();
            assert!(
                matches!(cli.command, Some(Command::Dump { pe_layout, .. }) if pe_layout == expected)
            );
        }

        let analyze_pe = Cli::try_parse_from([
            "zero",
            "analyze",
            "--image",
            "memory.raw",
            "--plugin",
            "windows.dlldump",
            "--pid",
            "42",
            "--dump-dir",
            "dumps",
            "--pe-layout",
            "realign",
            "--output",
            "out.json",
        ])
        .unwrap();
        assert!(matches!(
            analyze_pe.command,
            Some(Command::Analyze {
                plugin: Plugin::WinDlldump,
                pe_layout: zero_tui::dump::PeLayout::Realign,
                ..
            })
        ));

        for name in ["windows.findevil", "windows.pe_sieve"] {
            let cli = Cli::try_parse_from([
                "zero",
                "analyze",
                "--image",
                "memory.raw",
                "--plugin",
                name,
                "--pids",
                "4,1040",
                "--output",
                "findevil.json",
            ])
            .unwrap();
            assert!(matches!(
                cli.command,
                Some(Command::Analyze {
                    plugin: Plugin::WinFindEvil,
                    ..
                })
            ));
            assert_eq!(cli.analysis_options().pids, vec![4, 1040]);
        }
    }

    #[test]
    fn debuginfod_converter_and_callstack_alias_cli_contracts() {
        let cli = Cli::try_parse_from([
            "zero",
            "symbols-generate",
            "--image",
            "mem.raw",
            "--debuginfod",
            "--debuginfod-url",
            "https://debuginfod.elfutils.org",
            "--debuginfod-url",
            "https://debuginfod.ubuntu.com",
            "--build-id",
            "0123456789abcdef0123456789abcdef01234567",
            "--converter",
            "native-dwarf",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::SymbolsGenerate {
                debuginfod: true,
                debuginfod_urls,
                build_id: Some(_),
                converter: Some(zero_tui::prepare::IsfConverter::NativeDwarf),
                ..
            }) if debuginfod_urls.len() == 2
        ));

        let local_native = Cli::try_parse_from([
            "zero",
            "symbols-generate",
            "--image",
            "mem.raw",
            "--elf",
            "vmlinux.debug",
            "--converter",
            "native-dwarf",
        ])
        .unwrap();
        assert!(matches!(
            local_native.command,
            Some(Command::SymbolsGenerate {
                elf: Some(_),
                converter: Some(zero_tui::prepare::IsfConverter::NativeDwarf),
                ..
            })
        ));

        for invalid in [
            &[
                "zero",
                "symbols-generate",
                "--image",
                "m.raw",
                "--debuginfod-url",
                "https://debuginfod.elfutils.org",
            ][..],
            &[
                "zero",
                "symbols-generate",
                "--image",
                "m.raw",
                "--build-id",
                "0123456789abcdef",
            ],
            &[
                "zero",
                "symbols-generate",
                "--image",
                "m.raw",
                "--debuginfod",
                "--elf",
                "vmlinux",
            ],
            &[
                "zero",
                "symbols-generate",
                "--image",
                "m.raw",
                "--debuginfod",
                "--auto",
            ],
            &[
                "zero",
                "symbols-generate",
                "--image",
                "m.raw",
                "--from-image",
                "--converter",
                "native-dwarf",
            ],
        ] {
            assert!(Cli::try_parse_from(invalid).is_err(), "{invalid:?}");
        }

        let callstack = Cli::try_parse_from([
            "zero",
            "analyze",
            "--image",
            "mem.raw",
            "--plugin",
            "linux.callstack",
            "--output",
            "out.json",
        ])
        .unwrap();
        assert!(matches!(
            callstack.command,
            Some(Command::Analyze {
                plugin: zero_tui::linux::Plugin::PsCallStack,
                ..
            })
        ));
    }

    #[test]
    fn yara_var_tag_and_pids_switches_parse_for_yara_analyze() {
        for args in [
            vec!["zero", "--yara-var", "a=1"],
            vec!["zero", "--yara-tag", "c2"],
            vec!["zero", "yara", "list", "--yara-tag", "c2"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
        let cli = Cli::try_parse_from([
            "zero",
            "analyze",
            "--image",
            "image.raw",
            "--plugin",
            "linux.vmayarascan",
            "--output",
            "hits.json",
            "--pids",
            "10,20",
            "--yara-rules",
            "rule r : c2 { condition: flag }",
            "--yara-var",
            "flag=true",
            "--yara-var",
            "limit=10",
            "--yara-tag",
            "c2,loader",
            "--yara-tag",
            "apt",
        ])
        .unwrap();
        assert_eq!(cli.pids, vec![10, 20]);
        assert!(matches!(
            cli.command,
            Some(Command::Analyze {
                yara_var,
                yara_tag,
                ..
            }) if yara_var == ["flag=true", "limit=10"] && yara_tag == ["c2", "loader", "apt"]
        ));
    }
}
