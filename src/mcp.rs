//! Local, newline-delimited JSON-RPC MCP adapter for the native engine.
use anyhow::{Context, Result, bail, ensure};
use clap::ValueEnum;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
};
use zero_tui::{
    Job, cache, dump,
    linux::{self, Outcome, Plugin},
    store, symbols,
    yara_library::{self, YaraLibrarySelection},
};

const MAX_REQUEST: usize = 1024 * 1024;
const MAX_ROWS: usize = 200;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnalyzeArgs {
    image: PathBuf,
    plugin: String,
    os: Option<zero_tui::analysis::Os>,
    arch: Option<zero_tui::windows::Architecture>,
    pagefiles: Option<Vec<zero_tui::windows::paging::Attachment>>,
    swapfile: Option<PathBuf>,
    pid: Option<u32>,
    include_threads: Option<bool>,
    decorate_comm: Option<bool>,
    plain_taints: Option<bool>,
    files_only: Option<bool>,
    netns: Option<u64>,
    hexdump_size: Option<usize>,
    show_all_dirty_pages: Option<bool>,
    mntns: Option<u64>,
    mount_format: Option<bool>,
    file_types: Option<Vec<String>>,
    find: Option<String>,
    tmpfs_only: Option<bool>,
    archive: Option<bool>,
    plugin_filter: Option<Vec<String>>,
    include_corrupt: Option<bool>,
    core: Option<bool>,
    modules: Option<bool>,
    ftrace: Option<bool>,
    bpf: Option<bool>,
    hive: Option<String>,
    key: Option<String>,
    recurse: Option<bool>,
    show_free: Option<bool>,
    tags: Option<Vec<String>>,
    name_filter: Option<String>,
    ignore_case: Option<bool>,
    pattern: Option<String>,
    yara_file: Option<PathBuf>,
    yara_rules: Option<String>,
    yara_library: Option<bool>,
    yara_sets: Option<Vec<String>>,
    yara_vars: Option<std::collections::BTreeMap<String, zero_tui::yara::YaraVar>>,
    yara_tags: Option<Vec<String>>,
    strings_file: Option<PathBuf>,
    min_length: Option<i64>,
    reveal_secrets: Option<bool>,
    pids: Option<Vec<u32>>,
    tid: Option<u32>,
    source: Option<zero_tui::analysis::PESource>,
    module: Option<String>,
    symbol_names: Option<Vec<String>>,
    addresses: Option<Vec<String>>,
    maxsize: Option<i64>,
    unresolved: Option<bool>,
    symbols: Option<PathBuf>,
    symbol_choice: Option<String>,
    offline: Option<bool>,
    no_cache: Option<bool>,
    limit: Option<usize>,
    output: Option<PathBuf>,
    dump_dir: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SymbolsGenerateArgs {
    image: PathBuf,
    elf: Option<PathBuf>,
    config: Option<PathBuf>,
    kali: Option<bool>,
    auto: Option<bool>,
    candidate: Option<usize>,
    refresh: Option<bool>,
    from_image: Option<bool>,
    debuginfod: Option<bool>,
    debuginfod_urls: Option<Vec<String>>,
    build_id: Option<String>,
    converter: Option<zero_tui::prepare::IsfConverter>,
    offline: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnoseArgs {
    image: PathBuf,
    symbols: Option<PathBuf>,
    symbol_choice: Option<String>,
    os: Option<zero_tui::analysis::Os>,
    output: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DumpArgs {
    image: PathBuf,
    symbols: Option<PathBuf>,
    symbol_choice: Option<String>,
    mode: String,
    os: Option<zero_tui::analysis::Os>,
    arch: Option<zero_tui::windows::Architecture>,
    pagefiles: Option<Vec<zero_tui::windows::paging::Attachment>>,
    swapfile: Option<PathBuf>,
    #[serde(default)]
    pid: u32,
    dump_dir: PathBuf,
    output: PathBuf,
    start: Option<String>,
    end: Option<String>,
    pe_layout: Option<dump::PeLayout>,
    addresses: Option<Vec<String>>,
    phys_addresses: Option<Vec<String>>,
    name_filter: Option<String>,
    ignore_case: Option<bool>,
    offline: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DossierArgs {
    image: PathBuf,
    pid: u32,
    symbols: Option<PathBuf>,
    symbol_choice: Option<String>,
    os: Option<zero_tui::analysis::Os>,
    arch: Option<zero_tui::windows::Architecture>,
    offline: Option<bool>,
    no_cache: Option<bool>,
    output: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriageArgs {
    image: PathBuf,
    playbook: Option<zero_tui::dossier::TriagePlaybook>,
    symbols: Option<PathBuf>,
    symbol_choice: Option<String>,
    os: Option<zero_tui::analysis::Os>,
    arch: Option<zero_tui::windows::Architecture>,
    offline: Option<bool>,
    no_cache: Option<bool>,
    output: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectArgs {
    image: PathBuf,
    symbols: Option<PathBuf>,
    symbol_choice: Option<String>,
    os: Option<zero_tui::analysis::Os>,
    arch: Option<zero_tui::windows::Architecture>,
    pagefiles: Option<Vec<zero_tui::windows::paging::Attachment>>,
    swapfile: Option<PathBuf>,
    space: Option<zero_tui::inspector::SpaceKind>,
    pid: Option<u32>,
    address: Option<String>,
    symbol: Option<String>,
    length: Option<usize>,
    struct_name: Option<String>,
    disasm: Option<bool>,
    view: Option<zero_tui::inspector::InspectView>,
    telescope: Option<bool>,
    telescope_depth: Option<usize>,
    offline: Option<bool>,
    output: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

/// Same as the `Value` index operator: a missing key reads as `Null`.
fn key<'a>(value: &'a Value, name: &str) -> &'a Value {
    value.get(name).unwrap_or(&Value::Null)
}
fn root() -> Result<PathBuf> {
    Ok(env::var_os("ZERO_ROOT")
        .map(PathBuf::from)
        .unwrap_or(env::current_dir()?))
}

fn path(root: &Path, value: &Path) -> PathBuf {
    if value.is_absolute() {
        value.to_path_buf()
    } else {
        root.join(value)
    }
}

fn job() -> Job {
    Job::new(|message| eprintln!("zero mcp: {message}"))
}

fn settings(root: &Path, offline: bool) -> Result<(PathBuf, store::Settings)> {
    let cache_dir = root.join(".zero/rust");
    let mut settings = store::settings(&cache_dir)?;
    if offline {
        settings.remote_symbols = false;
    }
    Ok((cache_dir, settings))
}

fn result_page(result: store::Results, offset: usize, limit: usize) -> Value {
    let total = result.rows.len();
    let rows = result
        .rows
        .into_iter()
        .skip(offset)
        .take(limit)
        .collect::<Vec<_>>();
    let next_offset = offset.saturating_add(rows.len());
    json!({
        "plugin": result.plugin, "columns": result.columns, "rows": rows,
        "total_rows": total, "offset": offset, "next_offset": (next_offset < total).then_some(next_offset),
        "complete": result.complete, "diagnostics": result.diagnostics,
        "banner": result.banner, "symbol": result.symbol,
        "page_table": result.page_table, "historical": result.historical,
        "system":result.system,"kernel_identity":result.kernel_identity
    })
}

fn tools() -> Value {
    json!({"tools": [
        {"name":"zero_plugins","description":"List native Linux and Windows memory forensics plugins and their result columns.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
        {"name":"zero_doctor","description":"Report which optional external tools (git, go) this environment has for Linux symbol generation.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
        {"name":"zero_symbols","description":"Identify image banners and exact ISF repository matches. Optional download saves verified symbols locally; refresh forces an online index update.","inputSchema":{"type":"object","properties":{"image":{"type":"string"},"offline":{"type":"boolean"},"download":{"type":"boolean"},"refresh":{"type":"boolean"}},"required":["image"],"additionalProperties":false}},
        {"name":"zero_symbols_generate","description":"Generate and save exact Linux symbols from debug ELF/config, official packages (auto/kali), debuginfod (Build ID over official HTTPS servers or host DEBUGINFOD_URLS), or embedded BTF and kallsyms (from_image). Defaults to dwarf2json; optional converter=\"native-dwarf\" selects the experimental pure-Rust DWARF backend. When needs_candidate is true, retry with a candidate number from candidates and omit refresh.","inputSchema":{"type":"object","properties":{"image":{"type":"string"},"elf":{"type":"string"},"config":{"type":"string"},"kali":{"type":"boolean"},"auto":{"type":"boolean"},"candidate":{"type":"integer","minimum":1},"refresh":{"type":"boolean"},"from_image":{"type":"boolean"},"debuginfod":{"type":"boolean"},"debuginfod_urls":{"type":"array","maxItems":16,"items":{"type":"string"}},"build_id":{"type":"string"},"converter":{"type":"string","enum":["dwarf2json","native-dwarf"]},"offline":{"type":"boolean"}},"required":["image"],"additionalProperties":false}},
        {"name":"zero_diagnose","description":"Run offline kernel validation diagnostics for an image and symbol source, optionally exporting JSON or TXT.","inputSchema":{"type":"object","properties":{"image":{"type":"string"},"symbols":{"type":"string"},"symbol_choice":{"type":"string"},"os":{"type":"string","enum":["auto","linux","windows"]},"output":{"type":"string"}},"required":["image"],"additionalProperties":false}},
        {"name":"zero_analyze","description":"Run a native analysis plugin on a local memory image. Returns at most 200 rows and may export all rows to JSON/CSV. Returns result_id; use zero_results for subsequent pages.","inputSchema":{"type":"object","properties":{"image":{"type":"string"},"plugin":{"type":"string","description":"Plugin name or alias as listed by zero_plugins"},"os":{"type":"string","enum":["auto","linux","windows"]},"arch":{"type":"string","enum":["auto","x86","x64","arm64"]},"pagefiles":{"type":"array","items":{"type":"object","properties":{"index":{"type":"integer","minimum":0,"maximum":15},"path":{"type":"string"}},"required":["index","path"],"additionalProperties":false}},"swapfile":{"type":"string"},"pid":{"type":"integer","minimum":0},"include_threads":{"type":"boolean"},"decorate_comm":{"type":"boolean"},"plain_taints":{"type":"boolean"},"files_only":{"type":"boolean","description":"linux.lsof.full: include only regular files"},"netns":{"type":"integer","minimum":0,"description":"linux.sockstat.full: filter by network namespace inode"},"hexdump_size":{"type":"integer","minimum":0,"maximum":4096,"description":"linux.malfind.full: bytes per hexdump/disasm preview (default 64)"},"show_all_dirty_pages":{"type":"boolean","description":"linux.malfind.full: show every dirty page in executable VMAs flagged by their page tables"},"mntns":{"type":"integer","minimum":0,"description":"linux.mountinfo.full: filter by mount namespace inode"},"mount_format":{"type":"boolean","description":"linux.mountinfo.full: concise mount summary format"},"file_types":{"type":"array","maxItems":16,"items":{"type":"string"},"description":"linux.pagecache.files: inode types to include (e.g. REG, DIR)"},"find":{"type":"string","description":"linux.pagecache.files: path substring filter"},"tmpfs_only":{"type":"boolean","description":"linux.pagecache.files/recover_fs: limit to tmpfs superblocks only"},"archive":{"type":"boolean","description":"linux.pagecache.recover_fs: write recovered files into a single .tar.gz archive"},"plugin_filter":{"type":"array","maxItems":64,"items":{"type":"string"},"description":"windows.timeliner/linux.timeliner: source plugins to include"},"include_corrupt":{"type":"boolean","description":"windows.netscan/windows.netstat: retain partially corrupt pool/table candidates with diagnostics"},"core":{"type":"boolean"},"modules":{"type":"boolean"},"ftrace":{"type":"boolean"},"bpf":{"type":"boolean"},"hive":{"type":"string"},"key":{"type":"string"},"min_length":{"type":"integer","description":"windows.truecrypt.passphrase: minimum cached length (default 5)"},"reveal_secrets":{"type":"boolean","description":"windows.lsass: output full decrypted credentials instead of redacted summaries (default false)"},"strings_file":{"type":"string","description":"windows.strings: local decimal-offset strings output file"},"pattern":{"type":"string","description":"linux.vmaregexscan/windows.vadregexscan: byte regex; YARA scan plugins (yarascan/vmayarascan/vadyarascan): literal text, wide:TEXT or hex:4d5a??00"},"yara_file":{"type":"string","description":"Local YARA rule file (.yar/.yara) or directory for linux.yarascan/windows.yarascan/linux.vmayarascan/windows.vadyarascan"},"yara_rules":{"type":"string","description":"Inline YARA rule source text for linux.yarascan/windows.yarascan/linux.vmayarascan/windows.vadyarascan"},"yara_library":{"type":"boolean","description":"使用全部已启用的 YARA 规则集"},"yara_sets":{"type":"array","minItems":1,"items":{"type":"string"},"description":"指定已启用的 YARA 规则集名称"},"yara_vars":{"type":"object","additionalProperties":{"type":["string","integer","boolean"]},"description":"External YARA global variables (string, integer, or boolean) for YARA rule scans"},"yara_tags":{"type":"array","maxItems":128,"items":{"type":"string"},"description":"Filter YARA rule matches to rules carrying at least one specified tag"},"pids":{"type":"array","maxItems":4096,"items":{"type":"integer","minimum":0},"description":"PID list for linux.*.full / linux.containers / linux.vmaregexscan / linux.vmayarascan / linux.pscallstack / linux.process_spoofing / windows.callstack / windows.findevil / windows.strings / windows.vadregexscan / windows.vadyarascan / windows.vadwalk / windows.pebmasquerade and other multi-PID Windows process plugins"},"tid":{"type":"integer","minimum":0,"description":"windows.callstack: filter by thread ID"},"unresolved":{"type":"boolean","description":"linux.pscallstack: include unresolved nonzero stack words"},"source":{"type":"string","enum":["kernel","processes"],"description":"windows.pe_symbols module source"},"module":{"type":"string","description":"windows.pe_symbols module filename"},"symbol_names":{"type":"array","maxItems":4096,"items":{"type":"string"}},"addresses":{"type":"array","maxItems":4096,"items":{"type":"string"},"description":"windows.pe_symbols / linux.maps.full / windows.vadinfo / windows.dumpfiles absolute addresses, decimal or 0x"},"maxsize":{"type":"integer","description":"Compatibility option for linux.vmaregexscan/windows.vadregexscan, or max dump size for linux.maps.full / linux.malfind.full"},"symbols":{"type":"string"},"symbol_choice":{"type":"string"},"offline":{"type":"boolean"},"no_cache":{"type":"boolean"},"limit":{"type":"integer","minimum":1,"maximum":200},"output":{"type":"string"},"dump_dir":{"type":"string","description":"Optional binary export directory for listing plugins that support dump (linux.maps.full, linux.malfind.full, linux.elfs.full, linux.lsmod, linux.fbdev, linux.pagecache.recover_fs, windows.memmap)"}},"required":["image","plugin"],"additionalProperties":false}},
        {"name":"zero_results","description":"Read or export an immutable analysis snapshot. Does not run analysis; expired IDs require a new zero_analyze call.","inputSchema":{"type":"object","properties":{"result_id":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":200},"output":{"type":"string"}},"required":["result_id"],"additionalProperties":false}},
        {"name":"zero_dump","description":"Export one process, one PID address range, or ELF/PE/DLL/module mappings to a local directory with a JSON/CSV manifest. Requires explicit paths and a PID for process modes; pe/dll/module accept optional pe_layout (raw, realign, unmap) for reverse-engineering PE reconstruction with zero-filled page range tracking; kernel-module uses start as the struct module address; lsmod exports listed Linux module ELFs without a PID or address range; framebuffer dumps fbdev buffers, optionally selected by fb_info start; files extracts Windows cached files (DataSection/ImageSection/SharedCacheMap) by PID, virtual addresses, physical addresses, or name_filter; memmap exports Windows process physical pages by PID.","inputSchema":{"type":"object","properties":{"image":{"type":"string"},"symbols":{"type":"string"},"symbol_choice":{"type":"string"},"os":{"type":"string","enum":["auto","linux","windows"]},"arch":{"type":"string","enum":["auto","x86","x64","arm64"]},"pagefiles":{"type":"array","items":{"type":"object","properties":{"index":{"type":"integer","minimum":0,"maximum":15},"path":{"type":"string"}},"required":["index","path"],"additionalProperties":false}},"swapfile":{"type":"string"},"mode":{"type":"string","enum":["process","range","elf","pe","vad","dll","module","kernel-module","lsmod","framebuffer","files","memmap"]},"pid":{"type":"integer","minimum":0},"dump_dir":{"type":"string"},"output":{"type":"string"},"start":{"type":"string"},"end":{"type":"string"},"pe_layout":{"type":"string","enum":["raw","realign","unmap"],"description":"Windows PE/DLL/module dump layout: raw (default), realign (VA=Raw), or unmap (compact FileAlignment)"},"addresses":{"type":"array","maxItems":4096,"items":{"type":"string"},"description":"windows.dumpfiles virtual _FILE_OBJECT addresses (decimal or 0x)"},"phys_addresses":{"type":"array","maxItems":4096,"items":{"type":"string"},"description":"windows.dumpfiles physical _FILE_OBJECT addresses (decimal or 0x)"},"name_filter":{"type":"string","description":"windows.dumpfiles filename substring filter"},"ignore_case":{"type":"boolean","description":"Case-insensitive matching for name_filter"},"offline":{"type":"boolean"}},"required":["image","mode","dump_dir","output"],"additionalProperties":false}},
        {"name":"zero_yara_library_list","description":"列出本地 YARA 规则集和最近的校验结果。","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
        {"name":"zero_yara_library_add","description":"登记并启用本地 YARA 规则集。","inputSchema":{"type":"object","properties":{"name":{"type":"string","pattern":"^[A-Za-z0-9_-]+$"},"path":{"type":"string"}},"required":["name","path"],"additionalProperties":false}},
        {"name":"zero_yara_library_remove","description":"移除 YARA 规则集的登记信息。","inputSchema":{"type":"object","properties":{"name":{"type":"string"}},"required":["name"],"additionalProperties":false}},
        {"name":"zero_yara_library_set_enabled","description":"启用或停用 YARA 规则集。","inputSchema":{"type":"object","properties":{"name":{"type":"string"},"enabled":{"type":"boolean"}},"required":["name","enabled"],"additionalProperties":false}},
        {"name":"zero_yara_library_check","description":"编译校验指定或全部 YARA 规则集，并登记规则数、摘要及错误或警告。","inputSchema":{"type":"object","properties":{"name":{"type":"string"}},"additionalProperties":false}},
        {"name":"zero_cache_list","description":"Inspect regenerable local cache without deleting it.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
        {"name":"zero_dossier","description":"Correlate all relevant process-centric plugins (lineage, cmdline, envars, open files/handles, sockets/netscan, memory maps/VADs, malfind, findevil/hollow/threads/masquerade/ghosting/etwpatch, shell history) for a single PID into a structured FindEvil/Moneta-scored Process Dossier with module entities and coverage diagnostics.","inputSchema":{"type":"object","properties":{"image":{"type":"string"},"pid":{"type":"integer","minimum":0},"symbols":{"type":"string"},"symbol_choice":{"type":"string"},"os":{"type":"string","enum":["auto","linux","windows"]},"arch":{"type":"string","enum":["auto","x86","x64","arm64"]},"offline":{"type":"boolean"},"no_cache":{"type":"boolean"},"output":{"type":"string"}},"required":["image","pid"],"additionalProperties":false}},
        {"name":"zero_triage","description":"Run a multi-plugin forensic triage playbook (auto, linux-quick, windows-quick) with MemProcFS FindEvil-style risk correlation and Moneta noise grading, aggregating structural review leads by process entity, module entity, and kernel subsystem.","inputSchema":{"type":"object","properties":{"image":{"type":"string"},"playbook":{"type":"string","enum":["auto","linux-quick","windows-quick"]},"symbols":{"type":"string"},"symbol_choice":{"type":"string"},"os":{"type":"string","enum":["auto","linux","windows"]},"arch":{"type":"string","enum":["auto","x86","x64","arm64"]},"offline":{"type":"boolean"},"no_cache":{"type":"boolean"},"output":{"type":"string"}},"required":["image"],"additionalProperties":false}},
        {"name":"zero_inspect","description":"Inspect kernel virtual, process virtual (by PID), or physical memory: returns VA->PA translation, Hex/ASCII dump (with ?? for absent pages), ISF/PDB struct field decoding (including followable pointer targets), Capstone x86/x64 disassembly with kernel symbol annotations, and pwndbg-style bounded recursive telescope pointer chain expansion with region/VMA/VAD/symbol/string/code annotations.","inputSchema":{"type":"object","properties":{"image":{"type":"string"},"symbols":{"type":"string"},"symbol_choice":{"type":"string"},"os":{"type":"string","enum":["auto","linux","windows"]},"arch":{"type":"string","enum":["auto","x86","x64","arm64"]},"pagefiles":{"type":"array","items":{"type":"object","properties":{"index":{"type":"integer","minimum":0,"maximum":15},"path":{"type":"string"}},"required":["index","path"],"additionalProperties":false}},"swapfile":{"type":"string"},"space":{"type":"string","enum":["kernel","physical","pid"]},"pid":{"type":"integer","minimum":0},"address":{"type":"string","description":"Address in 0x hex or decimal"},"symbol":{"type":"string","description":"Kernel symbol name from ISF (resolved with KASLR/kernel base)"},"length":{"type":"integer","minimum":1,"maximum":4096},"struct_name":{"type":"string","description":"ISF/PDB user_types struct name to decode at address"},"disasm":{"type":"boolean"},"view":{"type":"string","enum":["all","hex","struct","disasm","telescope"],"description":"Preferred inspection view; setting view=telescope enables bounded pointer-chain expansion"},"telescope":{"type":"boolean","description":"Enable pwndbg-style bounded recursive pointer chain expansion"},"telescope_depth":{"type":"integer","minimum":1,"maximum":16,"description":"Maximum dereference depth for telescope (default 6, max 16)"},"offline":{"type":"boolean"},"output":{"type":"string"}},"required":["image"],"additionalProperties":false}}
    ]})
}

/// `session` lives for the whole server so repeated calls on one image reuse its
/// digest, symbols and page-table discovery; it re-prepares when the file changes.
fn call(
    name: &str,
    args: Value,
    root: &Path,
    session: &mut linux::Session,
    snapshots: &std::sync::Mutex<zero_tui::snapshots::Snapshots>,
    job: &Job,
) -> Result<Value> {
    if matches!(name, "zero_plugins" | "zero_doctor" | "zero_cache_list") {
        let _: EmptyArgs = serde_json::from_value(args.clone())?;
    }
    match name {
        "zero_plugins" => Ok(
            json!({"plugins":linux::PLUGINS.iter().map(|p| json!({"name":p.name,"category":p.plugin.category(),"columns":p.columns,"os":if p.plugin.is_windows(){"windows"}else{"linux"}})).collect::<Vec<_>>()}),
        ),
        "zero_doctor" => {
            let missing = zero_tui::prepare::missing_build_tools();
            Ok(json!({
                "missing_build_tools": missing,
                "symbols_generate_ready": missing.is_empty()
            }))
        }
        "zero_yara_library_list" => {
            let _: EmptyArgs = serde_json::from_value(args)?;
            Ok(json!({"sets": yara_library::yara_library_list(&root.join(".zero/rust"))?}))
        }
        "zero_yara_library_add" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Args {
                name: String,
                path: PathBuf,
            }
            let a: Args = serde_json::from_value(args)?;
            Ok(serde_json::to_value(yara_library::yara_library_add(
                &root.join(".zero/rust"),
                &a.name,
                &path(root, &a.path),
            )?)?)
        }
        "zero_yara_library_remove" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Args {
                name: String,
            }
            let a: Args = serde_json::from_value(args)?;
            Ok(serde_json::to_value(yara_library::yara_library_remove(
                &root.join(".zero/rust"),
                &a.name,
            )?)?)
        }
        "zero_yara_library_set_enabled" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Args {
                name: String,
                enabled: bool,
            }
            let a: Args = serde_json::from_value(args)?;
            Ok(serde_json::to_value(
                yara_library::yara_library_set_enabled(
                    &root.join(".zero/rust"),
                    &a.name,
                    a.enabled,
                )?,
            )?)
        }
        "zero_yara_library_check" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Args {
                name: Option<String>,
            }
            let a: Args = serde_json::from_value(args)?;
            let checked =
                yara_library::yara_library_check(&root.join(".zero/rust"), a.name.as_deref(), job)?;
            let valid = checked
                .iter()
                .all(|set| set.last_check.as_ref().is_some_and(|r| r.error.is_none()));
            Ok(json!({"valid": valid, "sets": checked}))
        }
        "zero_cache_list" => Ok(serde_json::to_value(cache::inventory(
            &root.join(".zero/rust"),
        )?)?),
        "zero_symbols" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Args {
                image: PathBuf,
                offline: Option<bool>,
                download: Option<bool>,
                refresh: Option<bool>,
            }
            let a: Args = serde_json::from_value(args)?;
            let (cache_dir, settings) = settings(root, a.offline.unwrap_or(false))?;
            let image = session.identify_image(&path(root, &a.image), &cache_dir, job)?;
            let banners = linux::banner_result(&image, job)?;
            if a.refresh.unwrap_or(false) && !image.banners(job)?.is_empty() {
                ensure!(settings.remote_symbols, "offline 模式不能刷新在线索引");
                symbols::refresh_index(&cache_dir, job)?;
            }
            let matches =
                symbols::remote_matches(&image, &cache_dir, settings.remote_symbols, job)?;
            let mut downloaded = Vec::new();
            if a.download.unwrap_or(false) {
                for item in &matches {
                    match symbols::download(item, &image, &cache_dir, settings.remote_symbols, job)
                    {
                        Ok(isf) => downloaded.push(isf.label),
                        Err(e) => {
                            job.check()?;
                            job.report(format!("候选下载失败: {e:#}"));
                        }
                    }
                }
            }
            Ok(json!({"banners":banners.rows,"matches":matches,"downloaded":downloaded}))
        }
        "zero_symbols_generate" => {
            let a: SymbolsGenerateArgs = serde_json::from_value(args)?;
            let from_image = a.from_image.unwrap_or(false);
            let debuginfod = a.debuginfod.unwrap_or(false);
            let auto = a.auto.unwrap_or(false);
            let kali = a.kali.unwrap_or(false);
            let refresh = a.refresh.unwrap_or(false);
            let local = a.elf.is_some() || (!debuginfod && a.config.is_some());
            let converter = a.converter.unwrap_or_default();
            let modes = usize::from(from_image)
                + usize::from(debuginfod)
                + usize::from(auto)
                + usize::from(kali)
                + usize::from(local);
            ensure!(
                modes == 1,
                "必须且只能选择一种生成方式: from_image、debuginfod、auto、kali 或 elf+config"
            );
            ensure!(
                !local
                    || a.elf.is_some()
                        && (a.config.is_some()
                            || converter == zero_tui::prepare::IsfConverter::NativeDwarf),
                "本地生成需要同时提供 elf 和 config"
            );
            ensure!(
                a.debuginfod_urls.is_none() || debuginfod,
                "debuginfod_urls 仅用于 debuginfod 模式"
            );
            if let Some(urls) = &a.debuginfod_urls {
                for url in urls {
                    ensure!(
                        zero_tui::prepare::debuginfod::is_official_server(url),
                        "MCP debuginfod_urls 仅允许官方 HTTPS debuginfod 白名单（已拒绝: {url}）；自定义镜像请通过宿主 DEBUGINFOD_URLS 环境变量或 CLI --debuginfod-url 配置"
                    );
                }
            }
            ensure!(
                a.build_id.is_none() || debuginfod,
                "build_id 仅用于 debuginfod 模式"
            );
            ensure!(
                a.converter.is_none() || local || debuginfod,
                "converter 仅用于本地 elf 或 debuginfod 模式"
            );
            ensure!(a.candidate.is_none() || auto, "candidate 仅用于 auto 模式");
            ensure!(a.candidate != Some(0), "候选序号从 1 开始");
            ensure!(!refresh || auto, "refresh 仅用于 auto 模式");
            let (cache_dir, settings) = settings(root, a.offline.unwrap_or(false))?;
            ensure!(
                !refresh || settings.remote_symbols,
                "离线模式不能强制刷新官方索引"
            );
            if debuginfod {
                zero_tui::prepare::debuginfod::validate_request(
                    a.build_id.as_deref(),
                    a.debuginfod_urls.as_deref().unwrap_or(&[]),
                    &cache_dir,
                    settings.remote_symbols,
                )?;
            }
            let image = session.prepare_image(&path(root, &a.image), &cache_dir, job)?;
            let library = zero_tui::prepare::symbol_library(root, &settings.symbols);
            let tool = if from_image || converter == zero_tui::prepare::IsfConverter::NativeDwarf {
                None
            } else {
                env::var_os("ZERO_MCP_DWARF2JSON").map(PathBuf::from)
            };
            ensure!(
                tool.as_deref().is_none_or(Path::is_absolute),
                "ZERO_MCP_DWARF2JSON 必须是绝对路径"
            );
            let service = zero_tui::prepare::Generation {
                image: &image,
                library: &library,
                cache: &cache_dir,
                network: settings.remote_symbols,
                tool: tool.as_deref(),
                job,
            };
            let input = if from_image {
                zero_tui::prepare::GenerationInput::Image
            } else if debuginfod {
                zero_tui::prepare::GenerationInput::Debuginfod {
                    build_id: a.build_id,
                    urls: a.debuginfod_urls.unwrap_or_default(),
                    config: a.config.as_deref().map(|p| path(root, p)),
                    converter,
                }
            } else if auto {
                zero_tui::prepare::GenerationInput::Auto {
                    candidate: a.candidate,
                    refresh,
                }
            } else if kali {
                zero_tui::prepare::GenerationInput::Kali
            } else if converter == zero_tui::prepare::IsfConverter::NativeDwarf {
                zero_tui::prepare::GenerationInput::LocalNative {
                    elf: path(root, a.elf.as_deref().context("本地原生生成需要提供 elf")?),
                    config: a.config.as_deref().map(|p| path(root, p)),
                }
            } else {
                zero_tui::prepare::GenerationInput::Local {
                    elf: path(
                        root,
                        a.elf
                            .as_deref()
                            .context("本地生成需要同时提供 elf 和 config")?,
                    ),
                    config: path(
                        root,
                        a.config
                            .as_deref()
                            .context("本地生成需要同时提供 elf 和 config")?,
                    ),
                    tool: tool.clone().unwrap_or_else(|| {
                        cache_dir
                            .join("symbols/build/dwarf2json")
                            .join(format!("dwarf2json{}", std::env::consts::EXE_SUFFIX))
                    }),
                }
            };
            match service.run(input) {
                Ok(saved) => Ok(json!({"path": saved})),
                Err(error) => {
                    let selection = error.downcast::<zero_tui::prepare::CandidateSelection>()?;
                    let candidates = selection
                        .candidates
                        .iter()
                        .enumerate()
                        .map(|(index, package)| {
                            json!({
                                "candidate": index + 1,
                                "distribution": package.distribution,
                                "release": package.release,
                                "architecture": package.architecture,
                                "version": package.version,
                                "debug_url": package.debug_url,
                            })
                        })
                        .collect::<Vec<_>>();
                    Ok(json!({"needs_candidate": true, "candidates": candidates}))
                }
            }
        }
        "zero_diagnose" => {
            let a: DiagnoseArgs = serde_json::from_value(args)?;
            let (cache_dir, settings) = settings(root, true)?;
            let symbols = a
                .symbols
                .as_deref()
                .map(|p| path(root, p))
                .unwrap_or_else(|| path(root, Path::new(&settings.symbols)));
            let report = zero_tui::kernel_diagnostics::run(
                session,
                zero_tui::kernel_diagnostics::Request {
                    image: &path(root, &a.image),
                    symbols: &symbols,
                    cache: &cache_dir,
                    choice: a.symbol_choice.as_deref(),
                    os: a.os.unwrap_or_default(),
                    previous_error: None,
                },
                job,
            )?;
            let output = a.output.as_deref().map(|p| path(root, p));
            if let Some(output) = &output {
                store::validate_export_destination(output, job)?;
                report.export(output, job)?;
            }
            let mut value = serde_json::to_value(&report)?;
            if let (Some(output), Some(map)) = (output, value.as_object_mut()) {
                map.insert("output".into(), json!(output));
            }
            Ok(value)
        }
        "zero_results" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Args {
                result_id: String,
                offset: Option<usize>,
                limit: Option<usize>,
                output: Option<PathBuf>,
            }
            let a: Args = serde_json::from_value(args)?;
            let output = a.output.as_deref().map(|p| path(root, p));
            snapshots
                .lock()
                .map_err(|_| anyhow::anyhow!("快照锁不可用"))?
                .page(
                    &a.result_id,
                    a.offset.unwrap_or(0),
                    a.limit.unwrap_or(50),
                    output.as_deref(),
                    job,
                )
        }
        "zero_analyze" => {
            ensure!(
                args.get("offset").is_none(),
                "zero_analyze 不再接受 offset；首次分析后使用 zero_results(result_id, offset, limit) 翻页"
            );
            let a: AnalyzeArgs = serde_json::from_value(args)?;
            let all_enabled = a.yara_library.unwrap_or(false);
            ensure!(
                !all_enabled || a.yara_sets.is_none(),
                "yara_library 和 yara_sets 互斥"
            );
            let yara_library = if all_enabled {
                Some(YaraLibrarySelection::AllEnabled)
            } else {
                a.yara_sets.map(YaraLibrarySelection::Named)
            };
            let plugin = Plugin::from_str(&a.plugin, true).map_err(anyhow::Error::msg)?;
            ensure!(!plugin.is_dump(), "转储请调用 zero_dump");
            let limit = a.limit.unwrap_or(50);
            ensure!((1..=MAX_ROWS).contains(&limit), "limit 必须在 1..=200");
            let (cache_dir, settings) = settings(root, a.offline.unwrap_or(false))?;
            let symbols = a
                .symbols
                .as_deref()
                .map(|p| path(root, p))
                .unwrap_or_else(|| path(root, Path::new(&settings.symbols)));
            let parsed_addresses = a
                .addresses
                .unwrap_or_default()
                .iter()
                .map(|a| dump::parse_address(a).map_err(anyhow::Error::msg))
                .collect::<Result<Vec<_>>>()?;
            let (pe_addresses, vma_addresses) =
                if matches!(plugin, Plugin::LinuxMaps | Plugin::WinVadinfo) {
                    (Vec::new(), parsed_addresses)
                } else {
                    (parsed_addresses, Vec::new())
                };
            let dump_options = if let Some(dir) = a.dump_dir.as_deref() {
                ensure!(plugin.accepts_dump(), "dump_dir 仅用于支持转储的插件");
                Some(dump::DumpOptions {
                    pid: if plugin.dump_uses_analysis_pid() {
                        0
                    } else if matches!(
                        plugin,
                        Plugin::Fbdev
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
                        a.pid.unwrap_or(0)
                    } else {
                        a.pid
                            .ok_or_else(|| anyhow::anyhow!("此插件导出必须指定 pid"))?
                    },
                    directory: path(root, dir),
                    start: None,
                    end: None,
                    pe_layout: dump::PeLayout::Raw,
                })
            } else {
                None
            };
            let output = a.output.as_deref().map(|p| path(root, p));
            let (outcome, yara_sources) = zero_tui::analysis::analyze_for_snapshot(
                session,
                &linux::Request {
                    image: &path(root, &a.image),
                    symbols: &symbols,
                    choice: a.symbol_choice.as_deref(),
                    plugin,
                    cache: &cache_dir,
                    use_cache: settings.enable_cache
                        && !a.no_cache.unwrap_or(false)
                        && dump_options.is_none(),
                    network: settings.remote_symbols,
                },
                dump_options.as_ref(),
                &zero_tui::analysis::Options {
                    pe: zero_tui::analysis::PEQuery {
                        source: a.source,
                        module: a.module,
                        names: a.symbol_names.unwrap_or_default(),
                        addresses: pe_addresses,
                    },
                    os: a.os.unwrap_or_default(),
                    arch: a.arch.unwrap_or_default(),
                    pagefiles: a
                        .pagefiles
                        .unwrap_or_default()
                        .into_iter()
                        .map(|f| zero_tui::windows::paging::Attachment {
                            index: f.index,
                            path: path(root, &f.path),
                        })
                        .collect(),
                    swapfile: a.swapfile.map(|p| path(root, &p)),
                    pid: if dump_options.is_some() && !plugin.dump_uses_analysis_pid() {
                        None
                    } else {
                        a.pid
                    },
                    include_threads: a.include_threads.unwrap_or(false),
                    decorate_comm: a.decorate_comm.unwrap_or(false),
                    plain_taints: a.plain_taints.unwrap_or(false),
                    files_only: a.files_only.unwrap_or(false),
                    netns: a.netns,
                    vma_addresses,
                    phys_addresses: Vec::new(),
                    hexdump_size: a.hexdump_size,
                    show_all_dirty_pages: a.show_all_dirty_pages.unwrap_or(false),
                    mntns: a.mntns,
                    mount_format: a.mount_format.unwrap_or(false),
                    file_types: a.file_types.unwrap_or_default(),
                    find: a.find,
                    tmpfs_only: a.tmpfs_only.unwrap_or(false),
                    archive: a.archive.unwrap_or(false),
                    plugin_filter: a.plugin_filter.unwrap_or_default(),
                    include_corrupt: a.include_corrupt.unwrap_or(false),
                    kallsyms: zero_tui::analysis::KallsymsOptions {
                        core: a.core.unwrap_or(false),
                        modules: a.modules.unwrap_or(false),
                        ftrace: a.ftrace.unwrap_or(false),
                        bpf: a.bpf.unwrap_or(false),
                    },
                    hive: a
                        .hive
                        .as_deref()
                        .map(dump::parse_address)
                        .transpose()
                        .map_err(anyhow::Error::msg)?,
                    key: a.key.unwrap_or_default(),
                    recurse: a.recurse.unwrap_or(false),
                    show_free: a.show_free.unwrap_or(false),
                    tags: a.tags.unwrap_or_default(),
                    name_filter: a.name_filter,
                    ignore_case: a.ignore_case.unwrap_or(false),
                    pattern: a.pattern,
                    yara_file: a.yara_file.map(|p| path(root, &p)),
                    yara_rules: a.yara_rules,
                    yara_library,
                    yara_vars: a.yara_vars.unwrap_or_default(),
                    yara_tags: a.yara_tags.unwrap_or_default(),
                    strings_file: a.strings_file.map(|p| path(root, &p)),
                    min_length: a.min_length,
                    reveal_secrets: a.reveal_secrets.unwrap_or(false),
                    pids: a.pids.unwrap_or_default(),
                    tid: a.tid,
                    maxsize: a.maxsize,
                    unresolved: a.unresolved.unwrap_or(false),
                },
                output.as_deref(),
                job,
            )?;
            match outcome {
                Outcome::Choose(labels) => {
                    Ok(json!({"symbol_choices":labels,"needs_symbol_choice":true}))
                }
                Outcome::Ready(result) => {
                    let id = zero_tui::snapshots::Snapshots::insert_shared_with_sources(
                        snapshots,
                        result,
                        yara_sources,
                        job,
                    )?;
                    let mut snapshots = snapshots
                        .lock()
                        .map_err(|_| anyhow::anyhow!("快照锁不可用"))?;
                    let mut page = snapshots.page(&id, 0, limit, None, job)?;
                    if let (Some(output), Some(page)) = (output, page.as_object_mut()) {
                        page.insert("output".into(), json!(output));
                    }
                    Ok(page)
                }
            }
        }
        "zero_dump" => {
            let a: DumpArgs = serde_json::from_value(args)?;
            let plugin = match a.mode.as_str() {
                "process" => Plugin::Procdump,
                "range" => Plugin::Memdump,
                "elf" => Plugin::Elfdump,
                "pe" => Plugin::WinPedump,
                "vad" => Plugin::WinVaddump,
                "dll" => Plugin::WinDlldump,
                "module" => Plugin::WinModdump,
                "kernel-module" => Plugin::ModuleExtract,
                "lsmod" => Plugin::Lsmod,
                "framebuffer" => Plugin::Fbdev,
                "files" => Plugin::WinDumpfiles,
                "memmap" => Plugin::WinMemmap,
                _ => bail!(
                    "mode 必须为 process、range、elf、pe、vad、dll、module、kernel-module、lsmod、framebuffer、files 或 memmap"
                ),
            };
            let parse = |v: Option<String>| -> Result<Option<u64>> {
                v.map(|s| dump::parse_address(&s).map_err(anyhow::Error::msg))
                    .transpose()
            };
            let start = parse(a.start)?;
            let end = parse(a.end)?;
            ensure!(
                a.mode != "range" || (start.is_some() && end.is_some()),
                "range 需要 start 和 end"
            );
            let (cache_dir, settings) = settings(root, a.offline.unwrap_or(false))?;
            let symbols = a
                .symbols
                .as_deref()
                .map(|p| path(root, p))
                .unwrap_or_else(|| path(root, Path::new(&settings.symbols)));
            let options = dump::DumpOptions {
                pid: a.pid,
                directory: path(root, &a.dump_dir),
                start,
                end,
                pe_layout: a.pe_layout.unwrap_or_default(),
            };
            let output = path(root, &a.output);
            let vma_addresses = a
                .addresses
                .unwrap_or_default()
                .iter()
                .map(|s| dump::parse_address(s).map_err(anyhow::Error::msg))
                .collect::<Result<Vec<_>>>()?;
            let phys_addresses = a
                .phys_addresses
                .unwrap_or_default()
                .iter()
                .map(|s| dump::parse_address(s).map_err(anyhow::Error::msg))
                .collect::<Result<Vec<_>>>()?;
            let outcome = zero_tui::analysis::analyze_with_export(
                session,
                &linux::Request {
                    image: &path(root, &a.image),
                    symbols: &symbols,
                    choice: a.symbol_choice.as_deref(),
                    plugin,
                    cache: &cache_dir,
                    use_cache: false,
                    network: settings.remote_symbols,
                },
                Some(&options),
                &zero_tui::analysis::Options {
                    os: a.os.unwrap_or_default(),
                    arch: a.arch.unwrap_or_default(),
                    pagefiles: a
                        .pagefiles
                        .unwrap_or_default()
                        .into_iter()
                        .map(|f| zero_tui::windows::paging::Attachment {
                            index: f.index,
                            path: path(root, &f.path),
                        })
                        .collect(),
                    swapfile: a.swapfile.map(|p| path(root, &p)),
                    vma_addresses,
                    phys_addresses,
                    name_filter: a.name_filter,
                    ignore_case: a.ignore_case.unwrap_or(false),
                    ..Default::default()
                },
                Some(&output),
                job,
            )?;
            match outcome {
                Outcome::Choose(labels) => {
                    Ok(json!({"symbol_choices":labels,"needs_symbol_choice":true}))
                }
                Outcome::Ready(result) => {
                    let mut page = result_page(result, 0, MAX_ROWS);
                    if let Some(page) = page.as_object_mut() {
                        page.insert("output".into(), json!(output));
                    }
                    Ok(page)
                }
            }
        }
        "zero_dossier" => {
            let a: DossierArgs = serde_json::from_value(args)?;
            let (cache_dir, settings) = settings(root, a.offline.unwrap_or(false))?;
            let symbols = a
                .symbols
                .as_deref()
                .map(|p| path(root, p))
                .unwrap_or_else(|| path(root, Path::new(&settings.symbols)));
            let options = zero_tui::analysis::Options {
                os: a.os.unwrap_or_default(),
                arch: a.arch.unwrap_or_default(),
                ..Default::default()
            };
            let req = zero_tui::dossier::DossierRequest {
                image: &path(root, &a.image),
                symbols: &symbols,
                choice: a.symbol_choice.as_deref(),
                cache: &cache_dir,
                use_cache: settings.enable_cache && !a.no_cache.unwrap_or(false),
                network: settings.remote_symbols,
                options: &options,
            };
            match zero_tui::dossier::correlate_pid(session, &req, a.pid, job)? {
                zero_tui::dossier::DossierOutcome::Choose(labels) => {
                    Ok(json!({"symbol_choices":labels,"needs_symbol_choice":true}))
                }
                zero_tui::dossier::DossierOutcome::Ready(report) => {
                    if let Some(output) = a.output.as_deref().map(|p| path(root, p)) {
                        zero_tui::dossier::validate_report_destination(
                            &output,
                            req.image,
                            req.symbols,
                            req.options,
                        )?;
                        zero_tui::dossier::export_report_json(&output, &report, job)?;
                    }
                    Ok(serde_json::to_value(report)?)
                }
            }
        }
        "zero_triage" => {
            let a: TriageArgs = serde_json::from_value(args)?;
            let (cache_dir, settings) = settings(root, a.offline.unwrap_or(false))?;
            let symbols = a
                .symbols
                .as_deref()
                .map(|p| path(root, p))
                .unwrap_or_else(|| path(root, Path::new(&settings.symbols)));
            let options = zero_tui::analysis::Options {
                os: a.os.unwrap_or_default(),
                arch: a.arch.unwrap_or_default(),
                ..Default::default()
            };
            let req = zero_tui::dossier::DossierRequest {
                image: &path(root, &a.image),
                symbols: &symbols,
                choice: a.symbol_choice.as_deref(),
                cache: &cache_dir,
                use_cache: settings.enable_cache && !a.no_cache.unwrap_or(false),
                network: settings.remote_symbols,
                options: &options,
            };
            match zero_tui::dossier::run_triage(session, &req, a.playbook.unwrap_or_default(), job)?
            {
                zero_tui::dossier::TriageOutcome::Choose(labels) => {
                    Ok(json!({"symbol_choices":labels,"needs_symbol_choice":true}))
                }
                zero_tui::dossier::TriageOutcome::Ready(report) => {
                    if let Some(output) = a.output.as_deref().map(|p| path(root, p)) {
                        zero_tui::dossier::validate_report_destination(
                            &output,
                            req.image,
                            req.symbols,
                            req.options,
                        )?;
                        zero_tui::dossier::export_report_json(&output, &report, job)?;
                    }
                    Ok(serde_json::to_value(report)?)
                }
            }
        }
        "zero_inspect" => {
            let a: InspectArgs = serde_json::from_value(args)?;
            let space = a.space.unwrap_or_default();
            zero_tui::inspector::validate_space(space, a.pid)?;
            let address = a
                .address
                .as_deref()
                .map(dump::parse_address)
                .transpose()
                .map_err(anyhow::Error::msg)?;
            let (cache_dir, settings) = settings(root, a.offline.unwrap_or(false))?;
            let symbols = a
                .symbols
                .as_deref()
                .map(|p| path(root, p))
                .unwrap_or_else(|| path(root, Path::new(&settings.symbols)));
            let options = zero_tui::analysis::Options {
                os: a.os.unwrap_or_default(),
                arch: a.arch.unwrap_or_default(),
                pagefiles: a
                    .pagefiles
                    .unwrap_or_default()
                    .into_iter()
                    .map(|f| zero_tui::windows::paging::Attachment {
                        index: f.index,
                        path: path(root, &f.path),
                    })
                    .collect(),
                swapfile: a.swapfile.map(|p| path(root, &p)),
                ..Default::default()
            };
            let view = a.view.unwrap_or_default();
            let disasm = a.disasm.unwrap_or(matches!(
                view,
                zero_tui::inspector::InspectView::All | zero_tui::inspector::InspectView::Disasm
            ));
            let telescope = a
                .telescope
                .unwrap_or(matches!(view, zero_tui::inspector::InspectView::Telescope));
            let telescope_depth = a
                .telescope_depth
                .unwrap_or(zero_tui::inspector::DEFAULT_TELESCOPE_DEPTH);
            zero_tui::inspector::validate_telescope_depth(telescope_depth)?;
            let req = zero_tui::inspector::InspectRequest {
                image: &path(root, &a.image),
                symbols: &symbols,
                choice: a.symbol_choice.as_deref(),
                cache: &cache_dir,
                network: settings.remote_symbols,
                options: &options,
                space,
                pid: a.pid,
                address,
                symbol_name: a.symbol.as_deref(),
                length: a
                    .length
                    .unwrap_or(zero_tui::inspector::DEFAULT_INSPECT_BYTES),
                struct_name: a.struct_name.as_deref(),
                disasm,
                telescope,
                telescope_depth,
            };
            match zero_tui::inspector::inspect(session, &req, job)? {
                zero_tui::inspector::InspectOutcome::Choose(labels) => {
                    Ok(json!({"symbol_choices":labels,"needs_symbol_choice":true}))
                }
                zero_tui::inspector::InspectOutcome::Ready(report) => {
                    if let Some(output) = a.output.as_deref().map(|p| path(root, p)) {
                        zero_tui::dossier::validate_report_destination(
                            &output,
                            req.image,
                            req.symbols,
                            req.options,
                        )?;
                        zero_tui::dossier::export_report_json(&output, &report, job)?;
                    }
                    Ok(serde_json::to_value(report)?)
                }
            }
        }
        _ => bail!("未知工具: {name}"),
    }
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn response(
    request: Value,
    root: &Path,
    session: &mut linux::Session,
    snapshots: &std::sync::Mutex<zero_tui::snapshots::Snapshots>,
    job: &Job,
) -> Option<Value> {
    if !request.is_object()
        || request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || request.get("method").and_then(Value::as_str).is_none()
        || request
            .get("id")
            .is_some_and(|id| !id.is_string() && !id.is_number())
    {
        return Some(rpc_error(Value::Null, -32600, "Invalid Request"));
    }
    let id = request.get("id")?.clone();
    if request
        .get("params")
        .is_some_and(|params| !params.is_object())
    {
        return Some(rpc_error(id, -32602, "params must be an object"));
    }
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let result = match method {
        "initialize" => Ok(
            json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"zero","version":env!("CARGO_PKG_VERSION")}}),
        ),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(tools()),
        "tools/call" => {
            let params = request.get("params").cloned().unwrap_or_default();
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let (value, error) = match call(name, args, root, session, snapshots, job) {
                Ok(value) => (value, false),
                Err(error) => (json!({"error":format!("{error:#}")}), true),
            };
            Ok(
                json!({"content":[{"type":"text","text":value.to_string()}],"structuredContent":value,"isError":error}),
            )
        }
        _ => Err((-32601, format!("Method not found: {method}"))),
    };
    Some(match result {
        Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
        Err((code, message)) => rpc_error(id, code, &message),
    })
}

// Read at most MAX_REQUEST bytes, then discard the rest of an oversized line.
fn bounded_line(reader: &mut impl BufRead) -> io::Result<Option<Result<String, &'static str>>> {
    let mut bytes = Vec::new();
    let mut oversized = false;
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return if bytes.is_empty() && !oversized {
                Ok(None)
            } else if oversized {
                Ok(Some(Err("Request exceeds 1 MiB")))
            } else {
                Ok(Some(String::from_utf8(bytes).map_err(|_| "Invalid UTF-8")))
            };
        }
        let end = buffer.iter().position(|&b| b == b'\n');
        let n = end.map_or(buffer.len(), |i| i + 1);
        let content = end.unwrap_or(n);
        if !oversized {
            if bytes.len().saturating_add(content) > MAX_REQUEST {
                oversized = true;
                bytes.clear();
            } else {
                bytes.extend_from_slice(buffer.get(..content).unwrap_or(&[]));
            }
        }
        reader.consume(n);
        if end.is_some() {
            return Ok(Some(if oversized {
                Err("Request exceeds 1 MiB")
            } else {
                String::from_utf8(bytes).map_err(|_| "Invalid UTF-8")
            }));
        }
    }
}
enum Event {
    Input(Result<String, &'static str>),
    End,
    InputError(io::Error),
    Finished(Option<Value>, Box<linux::Session>),
}
struct Active {
    id: Value,
    job: Job,
    thread: std::thread::JoinHandle<()>,
}
fn send_reply(stdout: &mut impl Write, reply: &Value) -> Result<()> {
    serde_json::to_writer(&mut *stdout, reply)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}
pub fn run() -> Result<()> {
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;
    let root = root()?.canonicalize().context("ZERO_ROOT 不是现有目录")?;
    let snapshots = Arc::new(Mutex::new(zero_tui::snapshots::Snapshots::new(
        settings(&root, false)?.1.resources,
    )?));
    let (sender, receiver) = mpsc::sync_channel(64);
    let input_sender = sender.clone();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut input = stdin.lock();
        loop {
            let event = match bounded_line(&mut input) {
                Ok(Some(line)) => Event::Input(line),
                Ok(None) => {
                    let _ = input_sender.send(Event::End);
                    break;
                }
                Err(error) => {
                    let _ = input_sender.send(Event::InputError(error));
                    break;
                }
            };
            if input_sender.send(event).is_err() {
                break;
            }
        }
    });
    let mut stdout = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
    let mut session = Some(linux::Session::default());
    let mut active: Option<Active> = None;
    let mut eof = false;
    loop {
        snapshots
            .lock()
            .map_err(|_| anyhow::anyhow!("快照锁不可用"))?
            .expire();
        if eof && active.is_none() {
            break;
        }
        let event = match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(event) => event,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => break,
        };
        match event {
            Event::End => eof = true,
            Event::InputError(error) => {
                if let Some(worker) = active.take() {
                    worker
                        .job
                        .cancel
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    let _ = worker.thread.join();
                }
                return Err(error.into());
            }
            Event::Finished(reply, returned) => {
                if let Some(worker) = active.take() {
                    let _ = worker.thread.join();
                }
                session = Some(*returned);
                if let Some(reply) = reply {
                    send_reply(&mut stdout, &reply)?;
                }
            }
            Event::Input(line) => {
                let request = match line {
                    Err(message) => {
                        send_reply(&mut stdout, &rpc_error(Value::Null, -32600, message))?;
                        continue;
                    }
                    Ok(line) => match serde_json::from_str::<Value>(&line) {
                        Ok(value) => value,
                        Err(_) => {
                            send_reply(
                                &mut stdout,
                                &rpc_error(Value::Null, -32700, "Parse error"),
                            )?;
                            continue;
                        }
                    },
                };
                if *key(&request, "jsonrpc") == "2.0"
                    && *key(&request, "method") == "notifications/cancelled"
                    && request.get("id").is_none()
                {
                    if let Some(worker) = &active
                        && *key(key(&request, "params"), "requestId") == worker.id
                    {
                        worker
                            .job
                            .cancel
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    continue;
                }
                let expensive = *key(&request, "jsonrpc") == "2.0"
                    && *key(&request, "method") == "tools/call"
                    && request
                        .get("id")
                        .is_some_and(|id| id.is_string() || id.is_number())
                    && matches!(
                        key(key(&request, "params"), "name").as_str(),
                        Some(
                            "zero_analyze"
                                | "zero_dump"
                                | "zero_symbols"
                                | "zero_symbols_generate"
                                | "zero_diagnose"
                                | "zero_yara_library_check"
                                | "zero_dossier"
                                | "zero_triage"
                                | "zero_inspect"
                        )
                    );
                if expensive {
                    if active.is_some() {
                        send_reply(
                            &mut stdout,
                            &rpc_error(
                                key(&request, "id").clone(),
                                -32000,
                                "Analysis worker busy; retry after the active request finishes",
                            ),
                        )?;
                        continue;
                    }
                    let mut worker_session = session.take().context("分析会话不可用")?;
                    let worker_job = job();
                    let job = worker_job.clone();
                    let root = root.clone();
                    let snapshots = snapshots.clone();
                    let sender = sender.clone();
                    let id = key(&request, "id").clone();
                    let error_id = id.clone();
                    let thread = std::thread::spawn(move || {
                        let reply = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            response(request, &root, &mut worker_session, &snapshots, &job)
                        }))
                        .unwrap_or_else(|_| {
                            worker_session.clear();
                            Some(rpc_error(error_id, -32603, "Analysis worker panicked"))
                        });
                        let _ = sender.send(Event::Finished(reply, Box::new(worker_session)));
                    });
                    active = Some(Active {
                        id,
                        job: worker_job,
                        thread,
                    });
                } else {
                    let mut unused_session = linux::Session::default();
                    if let Some(reply) = response(
                        request,
                        &root,
                        &mut unused_session,
                        &snapshots,
                        &Job::default(),
                    ) {
                        send_reply(&mut stdout, &reply)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod protocol_tests {
    use super::*;
    #[test]
    fn regex_maxsize_contract_accepts_signed_compatibility_values() {
        let catalog = tools();
        let schema = &catalog["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "zero_analyze")
            .unwrap()["inputSchema"]["properties"]["maxsize"];
        assert_eq!(schema["type"], "integer");
        assert!(schema.get("minimum").is_none() && schema.get("maximum").is_none());
        for size in [i64::MIN, -1, 0, 4097, i64::MAX] {
            let args: AnalyzeArgs = serde_json::from_value(json!({
                "image":"test.raw", "plugin":"linux.vmaregexscan.VmaRegExScan", "maxsize":size
            }))
            .unwrap();
            assert_eq!(args.maxsize, Some(size));
        }
    }
    #[test]
    fn truecrypt_minimum_is_in_the_mcp_contract() {
        let catalog = tools();
        let schema = &catalog["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "zero_analyze")
            .unwrap()["inputSchema"]["properties"];
        assert_eq!(schema["min_length"]["type"], "integer");
        let args: AnalyzeArgs = serde_json::from_value(
            json!({"image":"test.raw","plugin":"windows.truecrypt.Passphrase","min_length":-1}),
        )
        .unwrap();
        assert_eq!(args.min_length, Some(-1));
    }
    #[test]
    fn strings_sidecar_and_pid_list_are_in_the_mcp_contract() {
        let catalog = tools();
        let schema = &catalog["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "zero_analyze")
            .unwrap()["inputSchema"]["properties"];
        assert_eq!(schema["strings_file"]["type"], "string");
        let args: AnalyzeArgs =
            serde_json::from_value(json!({"image":"i.raw","plugin":"windows.strings.Strings",
            "strings_file":"evidence/strings.txt","pids":[4,8]}))
            .unwrap();
        assert_eq!(
            args.strings_file,
            Some(PathBuf::from("evidence/strings.txt"))
        );
        assert_eq!(args.pids, Some(vec![4, 8]));
    }
    #[test]
    fn pe_schema_and_arguments_keep_addresses_as_lossless_strings() {
        let catalog = tools();
        let schema = &catalog["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "zero_analyze")
            .unwrap()["inputSchema"]["properties"];
        assert_eq!(schema["addresses"]["items"]["type"], "string");
        assert_eq!(schema["source"]["enum"], json!(["kernel", "processes"]));
        let mut value = json!({"image":"i.raw","plugin":"windows.pe_symbols.PESymbols","source":"processes","module":"ntdll.dll","symbol_names":["NtClose","NtClose"],"addresses":["0xffffffffffffffff"]});
        let args: AnalyzeArgs = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(args.symbol_names.unwrap(), ["NtClose", "NtClose"]);
        assert_eq!(
            dump::parse_address(&args.addresses.unwrap()[0]).unwrap(),
            u64::MAX
        );
        value["addresses"] = json!([18446744073709551615u64]);
        assert!(serde_json::from_value::<AnalyzeArgs>(value).is_err());
    }
    #[test]
    fn canonical_linux_core_options_are_in_the_mcp_contract() {
        let catalog = tools();
        let schema = &catalog["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "zero_analyze")
            .unwrap()["inputSchema"]["properties"];
        assert_eq!(schema["files_only"]["type"], "boolean");
        assert_eq!(schema["netns"]["type"], "integer");
        let lsof: AnalyzeArgs = serde_json::from_value(
            json!({"image":"i.raw","plugin":"linux.lsof.Lsof","pids":[1,2],"files_only":true}),
        )
        .unwrap();
        assert_eq!(lsof.files_only, Some(true));
        let sock: AnalyzeArgs = serde_json::from_value(
            json!({"image":"i.raw","plugin":"linux.sockstat.Sockstat","netns":4026531992u64}),
        )
        .unwrap();
        assert_eq!(sock.netns, Some(4_026_531_992));
        let maps: AnalyzeArgs = serde_json::from_value(
            json!({"image":"i.raw","plugin":"linux.proc.Maps","addresses":["0x400000"],"maxsize":4096}),
        )
        .unwrap();
        assert_eq!(maps.addresses.unwrap(), vec!["0x400000"]);
        assert_eq!(maps.maxsize, Some(4096));
        assert_eq!(schema["hexdump_size"]["type"], "integer");
        assert_eq!(schema["show_all_dirty_pages"]["type"], "boolean");
        assert_eq!(schema["mntns"]["type"], "integer");
        assert_eq!(schema["mount_format"]["type"], "boolean");
        assert_eq!(schema["file_types"]["type"], "array");
        assert_eq!(schema["find"]["type"], "string");
        let mf: AnalyzeArgs = serde_json::from_value(json!({
            "image":"i.raw","plugin":"linux.malware.malfind.Malfind","hexdump_size":32,"show_all_dirty_pages":true
        }))
        .unwrap();
        assert_eq!(mf.hexdump_size, Some(32));
        assert_eq!(mf.show_all_dirty_pages, Some(true));
        let mi: AnalyzeArgs = serde_json::from_value(json!({
            "image":"i.raw","plugin":"linux.mountinfo.MountInfo","mntns":4026531840u64,"mount_format":true
        }))
        .unwrap();
        assert_eq!(mi.mntns, Some(4_026_531_840));
        assert_eq!(mi.mount_format, Some(true));
        let pc: AnalyzeArgs = serde_json::from_value(json!({
            "image":"i.raw","plugin":"linux.pagecache.Files","file_types":["REG","DIR"],"find":"/etc"
        }))
        .unwrap();
        assert_eq!(pc.file_types.unwrap(), vec!["REG", "DIR"]);
        assert_eq!(pc.find.as_deref(), Some("/etc"));
    }
    #[test]
    fn oversized_line_is_discarded_and_next_request_survives() {
        let mut input = vec![b'x'; MAX_REQUEST + 8000];
        input.extend_from_slice(b"\nping\n");
        let mut reader = io::BufReader::with_capacity(4096, input.as_slice());
        assert!(bounded_line(&mut reader).unwrap().unwrap().is_err());
        assert_eq!(bounded_line(&mut reader).unwrap().unwrap().unwrap(), "ping");
        assert!(bounded_line(&mut reader).unwrap().is_none());
    }
    #[test]
    fn aligned_mcp_tools_and_dump_contracts_are_present() {
        let catalog = tools();
        let list = catalog["tools"].as_array().unwrap();
        let find = |name: &str| list.iter().find(|t| t["name"] == name).unwrap();

        assert_eq!(
            find("zero_symbols")["inputSchema"]["properties"]["refresh"]["type"],
            "boolean"
        );
        assert_eq!(
            find("zero_analyze")["inputSchema"]["properties"]["dump_dir"]["type"],
            "string"
        );
        let dump_modes = find("zero_dump")["inputSchema"]["properties"]["mode"]["enum"]
            .as_array()
            .unwrap();
        assert!(dump_modes.iter().any(|m| m == "memmap"));
        assert!(dump_modes.iter().any(|m| m == "lsmod"));

        let generate = &find("zero_symbols_generate")["inputSchema"]["properties"];
        assert!(generate.get("tool").is_none());
        assert_eq!(generate["from_image"]["type"], "boolean");
        assert_eq!(generate["auto"]["type"], "boolean");
        assert_eq!(generate["candidate"]["minimum"], 1);
        assert_eq!(generate["refresh"]["type"], "boolean");
        let parsed_gen: SymbolsGenerateArgs = serde_json::from_value(json!({
            "image": "m.lime",
            "auto": true,
            "candidate": 2,
            "refresh": false,
            "offline": true
        }))
        .unwrap();
        assert_eq!(parsed_gen.candidate, Some(2));

        let diag = &find("zero_diagnose")["inputSchema"]["properties"];
        assert_eq!(diag["image"]["type"], "string");
        assert_eq!(diag["output"]["type"], "string");
        let parsed_diag: DiagnoseArgs = serde_json::from_value(json!({
            "image": "m.lime",
            "symbols": "symbols",
            "os": "linux",
            "output": "diag.json"
        }))
        .unwrap();
        assert_eq!(parsed_diag.os, Some(zero_tui::analysis::Os::Linux));

        let _doctor = find("zero_doctor");
        let maps_dump: AnalyzeArgs = serde_json::from_value(json!({
            "image": "m.lime",
            "plugin": "linux.proc.Maps",
            "pids": [1],
            "dump_dir": "dumps"
        }))
        .unwrap();
        assert_eq!(maps_dump.dump_dir, Some(PathBuf::from("dumps")));

        // Verify PE reconstruction layout & FindEvil contracts.
        let dump_props = &find("zero_dump")["inputSchema"]["properties"];
        assert_eq!(
            dump_props["pe_layout"]["enum"],
            json!(["raw", "realign", "unmap"])
        );
        let pe_dump: DumpArgs = serde_json::from_value(json!({
            "image": "win.raw",
            "mode": "pe",
            "pid": 1040,
            "dump_dir": "dumps",
            "output": "manifest.json",
            "pe_layout": "realign"
        }))
        .unwrap();
        assert_eq!(pe_dump.pe_layout, Some(dump::PeLayout::Realign));

        let findevil_args: AnalyzeArgs = serde_json::from_value(json!({
            "image": "win.raw",
            "plugin": "windows.findevil",
            "pids": [4, 1040]
        }))
        .unwrap();
        assert_eq!(findevil_args.plugin, "windows.findevil");
        assert_eq!(findevil_args.pids, Some(vec![4, 1040]));
        assert!(
            find("zero_triage")["description"]
                .as_str()
                .unwrap()
                .contains("FindEvil")
        );
        assert!(
            find("zero_dossier")["description"]
                .as_str()
                .unwrap()
                .contains("Moneta")
        );

        assert_eq!(generate["debuginfod"]["type"], "boolean");
        assert_eq!(generate["debuginfod_urls"]["type"], "array");
        assert_eq!(generate["build_id"]["type"], "string");
        assert_eq!(
            generate["converter"]["enum"],
            json!(["dwarf2json", "native-dwarf"])
        );
        let parsed_dbg: SymbolsGenerateArgs = serde_json::from_value(json!({
            "image": "m.lime",
            "debuginfod": true,
            "debuginfod_urls": ["https://debuginfod.elfutils.org"],
            "build_id": "0123456789abcdef0123456789abcdef01234567",
            "converter": "native-dwarf",
            "offline": false
        }))
        .unwrap();
        assert_eq!(parsed_dbg.debuginfod, Some(true));
        assert_eq!(
            parsed_dbg.converter,
            Some(zero_tui::prepare::IsfConverter::NativeDwarf)
        );
        assert!(
            serde_json::from_value::<SymbolsGenerateArgs>(json!({
                "image": "m.lime",
                "converter": "unknown-backend"
            }))
            .is_err()
        );

        // MCP debuginfod_urls rejects non-official arbitrary HTTPS servers before any I/O.
        let dir = tempfile::tempdir().unwrap();
        let mut session = linux::Session::default();
        let snapshots = std::sync::Arc::new(std::sync::Mutex::new(
            zero_tui::snapshots::Snapshots::new(zero_tui::resources::Limits::default()).unwrap(),
        ));
        let reply = response(
            json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "zero_symbols_generate",
                    "arguments": {
                        "image": "m.lime",
                        "debuginfod": true,
                        "debuginfod_urls": ["https://attacker.example"]
                    }
                }
            }),
            dir.path(),
            &mut session,
            &snapshots,
            &Job::default(),
        )
        .unwrap();
        assert_eq!(reply["result"]["isError"], true);
        let msg = reply["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.contains("官方 HTTPS debuginfod 白名单"), "{msg}");
    }

    #[test]
    fn yara_vars_tags_and_vma_vad_pids_are_in_mcp_contract() {
        let catalog = tools();
        let props = &catalog["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "zero_analyze")
            .unwrap()["inputSchema"]["properties"];
        assert_eq!(props["yara_vars"]["type"], "object");
        assert_eq!(props["yara_tags"]["type"], "array");
        assert!(
            props["pids"]["description"]
                .as_str()
                .unwrap()
                .contains("linux.vmayarascan")
        );
        assert!(
            props["pids"]["description"]
                .as_str()
                .unwrap()
                .contains("windows.vadyarascan")
        );
        let parsed: AnalyzeArgs = serde_json::from_value(json!({
            "image": "m.raw",
            "plugin": "linux.vmayarascan",
            "pids": [1, 42],
            "yara_rules": "rule r : c2 { condition: enabled }",
            "yara_vars": { "enabled": true, "limit": 7, "owner": "soc" },
            "yara_tags": ["c2", "loader"]
        }))
        .unwrap();
        assert_eq!(parsed.pids, Some(vec![1, 42]));
        assert_eq!(
            parsed.yara_tags,
            Some(vec!["c2".to_string(), "loader".to_string()])
        );
        let vars = parsed.yara_vars.unwrap();
        assert_eq!(vars["enabled"], zero_tui::yara::YaraVar::Bool(true));
        assert_eq!(vars["limit"], zero_tui::yara::YaraVar::Int(7));
        assert_eq!(vars["owner"], zero_tui::yara::YaraVar::String("soc".into()));
        // Unsupported variable value types (arrays/objects/floats) are rejected.
        assert!(
            serde_json::from_value::<AnalyzeArgs>(json!({
                "image": "m.raw",
                "plugin": "linux.yarascan",
                "yara_rules": "rule r { condition: true }",
                "yara_vars": { "bad": [1, 2] }
            }))
            .is_err()
        );
    }
}
