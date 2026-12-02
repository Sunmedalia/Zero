//! Platform-neutral requests. Existing Linux APIs remain compatibility entry points.
use crate::bytes::Row as _;
pub use crate::linux::{Descriptor, Outcome, Plugin, Request, Session};
pub use crate::yara_library::YaraLibrarySelection;
use crate::{Job, dump::DumpOptions};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    #[default]
    Auto,
    Linux,
    Windows,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct KallsymsOptions {
    pub core: bool,
    pub modules: bool,
    pub ftrace: bool,
    pub bpf: bool,
}
impl KallsymsOptions {
    pub fn any(self) -> bool {
        self.core || self.modules || self.ftrace || self.bpf
    }
    pub fn selected(self) -> [bool; 4] {
        if self.any() {
            [self.core, self.modules, self.ftrace, self.bpf]
        } else {
            [true; 4]
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PESource {
    Kernel,
    Processes,
}
#[derive(Clone, Debug, Default)]
pub struct PEQuery {
    pub source: Option<PESource>,
    pub module: Option<String>,
    pub names: Vec<String>,
    pub addresses: Vec<u64>,
}
impl PEQuery {
    pub fn any(&self) -> bool {
        self.source.is_some()
            || self.module.is_some()
            || !self.names.is_empty()
            || !self.addresses.is_empty()
    }
    pub fn validate(&self, plugin: Plugin) -> Result<()> {
        if plugin != Plugin::WinPESymbols {
            ensure!(
                !self.any(),
                "source/module/symbol-name/address 仅用于 windows.pe_symbols.PESymbols"
            );
            return Ok(());
        }
        self.source
            .context("PESymbols 需要 --source kernel|processes")?;
        let module = self
            .module
            .as_deref()
            .context("PESymbols 需要 --module 文件名")?;
        ensure!(
            !module.is_empty() && module.len() <= 1024 && !module.contains(['\\', '/', '\0']),
            "PESymbols module 必须是文件名"
        );
        ensure!(
            !self.names.is_empty() || !self.addresses.is_empty(),
            "PESymbols 需要 --symbol-name 或 --address"
        );
        ensure!(
            self.names.len() <= 4096 && self.addresses.len() <= 4096,
            "PESymbols 查询超过上限"
        );
        ensure!(
            self.names
                .iter()
                .all(|s| !s.is_empty() && s.len() <= 4096 && !s.contains('\0')),
            "PESymbols 符号名无效"
        );
        Ok(())
    }
}
#[derive(Clone, Debug, Default)]
pub struct Options {
    pub pe: PEQuery,
    pub os: Os,
    pub arch: crate::windows::Architecture,
    pub pid: Option<u32>,
    pub pids: Vec<u32>,
    /// Thread ID filter for `windows.callstack`.
    pub tid: Option<u32>,
    pub maxsize: Option<i64>,
    pub unresolved: bool,
    pub include_threads: bool,
    pub decorate_comm: bool,
    pub plain_taints: bool,
    pub files_only: bool,
    pub netns: Option<u64>,
    pub vma_addresses: Vec<u64>,
    /// Physical addresses of `_FILE_OBJECT` structures for `windows.dumpfiles`.
    pub phys_addresses: Vec<u64>,
    pub hexdump_size: Option<usize>,
    pub show_all_dirty_pages: bool,
    pub mntns: Option<u64>,
    pub mount_format: bool,
    pub file_types: Vec<String>,
    pub find: Option<String>,
    /// Filter `linux.pagecache.files` / `linux.pagecache.recover_fs` to `tmpfs` superblocks only.
    pub tmpfs_only: bool,
    /// Package recovered files from `linux.pagecache.recover_fs` into an atomic `.tar.gz` archive.
    pub archive: bool,
    /// Filter source plugins executed by `windows.timeliner` / `linux.timeliner`.
    pub plugin_filter: Vec<String>,
    /// Retain partially corrupt/unlinked network candidates in `windows.netscan` / `windows.netstat`.
    pub include_corrupt: bool,
    pub kallsyms: KallsymsOptions,
    pub hive: Option<u64>,
    pub key: String,
    /// Recursively walk subkeys in `windows.printkey`.
    pub recurse: bool,
    /// Include free entries in `windows.bigpools`.
    pub show_free: bool,
    /// Filter pool tags in `windows.bigpools`.
    pub tags: Vec<String>,
    /// Substring filter for `windows.dlllist` / `windows.hivelist`.
    pub name_filter: Option<String>,
    /// Case-insensitive matching for `name_filter`.
    pub ignore_case: bool,
    /// Byte pattern for vmayarascan / windows.vadyarascan / yarascan, or byte regex for vmaregexscan / vadregexscan.
    pub pattern: Option<String>,
    /// Local YARA rule file (`.yar`/`.yara`) or directory for YARA scan plugins.
    pub yara_file: Option<std::path::PathBuf>,
    /// Inline YARA rule source text for YARA scan plugins.
    pub yara_rules: Option<String>,
    pub yara_library: Option<YaraLibrarySelection>,
    /// External global variables (`KEY=VALUE`) for YARA rule scans.
    pub yara_vars: std::collections::BTreeMap<String, crate::yara::YaraVar>,
    /// Optional rule tag filter (matches rules carrying any specified tag) for YARA rule scans.
    pub yara_tags: Vec<String>,
    /// Local decimal-offset strings output consumed by windows.strings.Strings.
    pub strings_file: Option<std::path::PathBuf>,
    /// Signed lower bound for windows.truecrypt.Passphrase lengths.
    pub min_length: Option<i64>,
    /// Explicitly reveal decrypted credentials in `windows.lsass` instead of redacted summaries.
    pub reveal_secrets: bool,
    pub pagefiles: Vec<crate::windows::paging::Attachment>,
    pub swapfile: Option<std::path::PathBuf>,
}
/// Scan plugins need a pattern/YARA rule and no other plugin accepts one.
pub fn validate_pattern(plugin: Plugin, options: &Options) -> Result<()> {
    validate_and_compile_pattern(
        plugin,
        options,
        std::path::Path::new(".zero/rust"),
        false,
        &Job::default(),
    )
    .map(|_| ())
}

fn validate_inputs(plugin: Plugin, options: &Options) -> Result<()> {
    let legacy_rules = options.yara_file.is_some() || options.yara_rules.is_some();
    if options.yara_library.is_some() {
        if plugin.is_yara_scan() {
            ensure!(
                !legacy_rules && options.pattern.is_none(),
                "YARA 扫描插件必须且只能指定一种输入：--pattern、--yara-file、--yara-rules 或规则库（--yara-library / --yara-set）"
            );
        } else {
            anyhow::bail!("规则库（--yara-library / --yara-set）仅用于 YARA 扫描插件");
        }
    } else if plugin.is_yara_scan() {
        crate::yara::YaraSpec::validate_inputs(
            options.pattern.as_deref(),
            options.yara_file.as_deref(),
            options.yara_rules.as_deref(),
        )?;
    } else if plugin.is_regex_scan() {
        ensure!(
            !legacy_rules,
            "--yara-file / --yara-rules 仅用于 YARA 扫描插件"
        );
    } else {
        ensure!(
            !legacy_rules && options.pattern.is_none(),
            "--pattern / --yara-file / --yara-rules 仅用于 YARA 或正则扫描插件"
        );
    }
    if !options.yara_vars.is_empty() {
        ensure!(
            plugin.is_yara_scan() && options.pattern.is_none(),
            "yara-var 仅用于 YARA 规则扫描（--yara-file / --yara-rules / 规则库）"
        );
        crate::yara::validate_yara_vars(&options.yara_vars)?;
    }
    if !options.yara_tags.is_empty() {
        ensure!(
            plugin.is_yara_scan() && options.pattern.is_none(),
            "yara-tag 仅用于 YARA 规则扫描（--yara-file / --yara-rules / 规则库）"
        );
        crate::yara::normalize_yara_tags(&options.yara_tags)?;
    }
    Ok(())
}

pub(crate) struct CompiledYaraScan {
    pub(crate) spec: crate::yara::YaraSpec,
    diagnostics: Vec<String>,
    manifest: Option<crate::yara_library::SourceManifest>,
}

impl CompiledYaraScan {
    pub(crate) fn annotate(&self, outcome: &mut Outcome) {
        if let Outcome::Ready(result) = outcome {
            self.annotate_result(result);
        }
    }

    pub(crate) fn annotate_result(&self, result: &mut crate::store::Results) {
        result.diagnostics.extend(self.diagnostics.iter().cloned());
    }
}

pub(crate) fn validate_and_compile_pattern(
    plugin: Plugin,
    options: &Options,
    cache: &std::path::Path,
    persist_baseline: bool,
    job: &Job,
) -> Result<Option<CompiledYaraScan>> {
    validate_inputs(plugin, options)?;
    if plugin.is_regex_scan() {
        let text = options
            .pattern
            .as_deref()
            .context("此插件需要 --pattern 字节正则")?;
        crate::byte_regex::ByteRegex::compile(text, true)?;
        crate::byte_regex::ByteRegex::compile(text, false)?;
        Ok(None)
    } else if let Some(selection) = &options.yara_library {
        let (spec, diagnostics, manifest) = crate::yara_library::compile_with_manifest(
            cache,
            selection,
            &options.yara_vars,
            &options.yara_tags,
            persist_baseline,
            job,
        )?;
        Ok(Some(CompiledYaraScan {
            spec,
            diagnostics,
            manifest: Some(manifest),
        }))
    } else if plugin.is_yara_scan() {
        let compile_options = crate::yara::YaraCompileOptions {
            vars: options.yara_vars.clone(),
            tags: options.yara_tags.clone(),
        };
        Ok(Some(CompiledYaraScan {
            spec: crate::yara::YaraSpec::from_inputs_with_options(
                options.pattern.as_deref(),
                options.yara_file.as_deref(),
                options.yara_rules.as_deref(),
                &compile_options,
            )?,
            diagnostics: Vec::new(),
            manifest: None,
        }))
    } else {
        Ok(None)
    }
}
pub fn analyze(
    session: &mut Session,
    request: &Request<'_>,
    dump: Option<&DumpOptions>,
    options: &Options,
    job: &Job,
) -> Result<Outcome> {
    analyze_with_export(session, request, dump, options, None, job)
}

/// Run an analysis and export its final rows after checking the exact rule source snapshot.
pub fn analyze_with_export(
    session: &mut Session,
    request: &Request<'_>,
    dump: Option<&DumpOptions>,
    options: &Options,
    output: Option<&std::path::Path>,
    job: &Job,
) -> Result<Outcome> {
    analyze_for_snapshot(session, request, dump, options, output, job).map(|(outcome, _)| outcome)
}

/// Capture source guards alongside the rows exported or returned through MCP.
pub fn analyze_for_snapshot(
    session: &mut Session,
    request: &Request<'_>,
    dump: Option<&DumpOptions>,
    options: &Options,
    output: Option<&std::path::Path>,
    job: &Job,
) -> Result<(Outcome, Vec<crate::yara_library::SourceFingerprint>)> {
    analyze_internal(session, request, dump, options, output, job)
        .map(|(outcome, sources, _)| (outcome, sources))
}

/// Run an analysis and also return the exact YARA rule-library manifest compiled for it.
pub(crate) fn analyze_with_yara_manifest(
    session: &mut Session,
    request: &Request<'_>,
    dump: Option<&DumpOptions>,
    options: &Options,
    job: &Job,
) -> Result<(Outcome, Option<crate::yara_library::SourceManifest>)> {
    analyze_internal(session, request, dump, options, None, job)
        .map(|(outcome, _, manifest)| (outcome, manifest))
}

fn analyze_internal(
    session: &mut Session,
    request: &Request<'_>,
    dump: Option<&DumpOptions>,
    options: &Options,
    output: Option<&std::path::Path>,
    job: &Job,
) -> Result<(
    Outcome,
    Vec<crate::yara_library::SourceFingerprint>,
    Option<crate::yara_library::SourceManifest>,
)> {
    options.pe.validate(request.plugin)?;
    ensure!(
        options.min_length.is_none() || request.plugin == Plugin::WinTruecryptPassphrase,
        "min-length 仅用于 windows.truecrypt.Passphrase"
    );
    ensure!(
        !options.reveal_secrets || request.plugin == Plugin::WinLsass,
        "reveal-secrets 仅用于 windows.lsass"
    );
    ensure!(
        options.pid.is_none()
            || !matches!(
                request.plugin,
                Plugin::WinDirectSystemCalls
                    | Plugin::WinIndirectSystemCalls
                    | Plugin::WinSkeletonKeyCheck
                    | Plugin::WinTruecryptPassphrase
            ),
        "此检测插件按参考自行选择进程，不接受 PID 筛选"
    );
    ensure!(
        options.strings_file.is_some() == (request.plugin == Plugin::WinStrings),
        "windows.strings.Strings 需要 strings-file；其他插件不接受该参数"
    );
    if let Some(output) = output {
        crate::yara_library::validate_analysis_export(output, request.cache, job)?;
    }
    let compiled_yara = validate_and_compile_pattern(
        request.plugin,
        options,
        request.cache,
        request.use_cache,
        job,
    )?;
    let yara_spec = compiled_yara.as_ref().map(|compiled| &compiled.spec);
    let finish = |mut outcome: Outcome| {
        let sources = yara_spec.map_or(&[][..], crate::yara::YaraSpec::library_sources);
        if let Some(compiled) = &compiled_yara {
            compiled.annotate(&mut outcome);
        }
        if let (Some(output), Outcome::Ready(result)) = (output, &outcome) {
            crate::yara_library::validate_source_export(output, sources, job)?;
            crate::store::export_rows(output, result, result.rows.iter(), job)?;
        }
        let manifest = compiled_yara.as_ref().and_then(|c| c.manifest.clone());
        Ok((outcome, sources.to_vec(), manifest))
    };
    ensure!(options.pids.len() <= 4096, "PID 列表超过 4096 项");
    ensure!(
        options.pids.is_empty() || request.plugin.accepts_pid_list(),
        "此插件不支持 PID 列表"
    );
    ensure!(
        options.tid.is_none() || request.plugin == Plugin::WinCallstack,
        "tid 仅支持 windows.callstack"
    );
    ensure!(
        options.maxsize.is_none()
            || request.plugin.is_regex_scan()
            || matches!(request.plugin, Plugin::LinuxMaps | Plugin::LinuxMalfind),
        "maxsize 仅用于 VmaRegExScan / VadRegExScan / linux.proc.Maps / linux.malware.malfind.Malfind"
    );
    ensure!(
        !matches!(request.plugin, Plugin::LinuxMaps | Plugin::LinuxMalfind)
            || options.maxsize.is_none_or(|v| v > 0),
        "linux.proc.Maps / linux.malware.malfind.Malfind 的 maxsize 必须大于 0"
    );
    ensure!(
        !options.unresolved || request.plugin == Plugin::PsCallStack,
        "unresolved 仅用于 PsCallStack"
    );

    ensure!(
        !options.include_threads
            || matches!(request.plugin, Plugin::LinuxPslist | Plugin::LinuxPstree),
        "threads 当前仅支持 linux.pslist.PsList / linux.pstree.PsTree"
    );
    ensure!(
        !options.decorate_comm
            || matches!(
                request.plugin,
                Plugin::LinuxPslist | Plugin::LinuxPstree | Plugin::Pidhashtable
            ),
        "decorate_comm 当前仅支持 linux.pslist.PsList / linux.pstree.PsTree / pidhashtable"
    );
    ensure!(
        !options.files_only || request.plugin == Plugin::LinuxLsof,
        "files_only 仅支持 linux.lsof.Lsof"
    );
    ensure!(
        options.netns.is_none() || request.plugin == Plugin::LinuxSockstat,
        "netns 仅支持 linux.sockstat.Sockstat"
    );
    ensure!(
        options.vma_addresses.len() <= 4096,
        "VMA 地址列表超过 4096 项"
    );
    ensure!(
        options.vma_addresses.is_empty()
            || matches!(
                request.plugin,
                Plugin::LinuxMaps | Plugin::WinVadinfo | Plugin::WinDumpfiles
            ),
        "vma_addresses / --address 仅支持 linux.proc.Maps / windows.vadinfo / windows.dumpfiles"
    );
    ensure!(
        options.phys_addresses.len() <= 4096,
        "物理地址列表超过 4096 项"
    );
    ensure!(
        options.phys_addresses.is_empty() || request.plugin == Plugin::WinDumpfiles,
        "phys_addresses / --physaddr 仅支持 windows.dumpfiles"
    );
    ensure!(
        (options.hexdump_size.is_none() && !options.show_all_dirty_pages)
            || request.plugin == Plugin::LinuxMalfind,
        "hexdump_size / show_all_dirty_pages 仅支持 linux.malware.malfind.Malfind"
    );
    ensure!(
        options.hexdump_size.is_none_or(|v| v <= 4096),
        "hexdump_size 超过 4096 字节上限"
    );
    ensure!(
        (options.mntns.is_none() && !options.mount_format)
            || request.plugin == Plugin::LinuxMountinfo,
        "mntns / mount_format 仅支持 linux.mountinfo.MountInfo"
    );
    ensure!(
        options.file_types.is_empty()
            || matches!(
                request.plugin,
                Plugin::LinuxPagecacheFiles | Plugin::LinuxPagecacheRecoverFs
            ),
        "file_types 仅支持 linux.pagecache.Files / linux.pagecache.RecoverFs"
    );
    ensure!(
        options.find.is_none()
            || matches!(
                request.plugin,
                Plugin::LinuxPagecacheFiles
                    | Plugin::LinuxPagecacheInodePages
                    | Plugin::LinuxPagecacheRecoverFs
            ),
        "find 仅支持 linux.pagecache.Files / InodePages / RecoverFs"
    );
    ensure!(
        !options.tmpfs_only
            || matches!(
                request.plugin,
                Plugin::LinuxPagecacheFiles | Plugin::LinuxPagecacheRecoverFs
            ),
        "tmpfs-only 仅支持 linux.pagecache.Files / linux.pagecache.RecoverFs"
    );
    ensure!(
        !options.archive || request.plugin == Plugin::LinuxPagecacheRecoverFs,
        "archive 仅支持 linux.pagecache.RecoverFs"
    );
    ensure!(
        !options.archive || dump.is_some(),
        "archive 需要配合 --dump-dir 使用"
    );
    ensure!(
        options.plugin_filter.is_empty()
            || matches!(
                request.plugin,
                Plugin::WinTimeliner | Plugin::LinuxTimeliner
            ),
        "plugin-filter 仅支持 windows.timeliner / linux.timeliner"
    );
    ensure!(
        !options.include_corrupt
            || matches!(request.plugin, Plugin::WinNetscan | Plugin::WinNetstat),
        "include-corrupt 仅支持 windows.netscan / windows.netstat"
    );
    ensure!(
        !options.plain_taints || request.plugin == Plugin::Modxview,
        "plain_taints 仅支持 linux.malware.modxview.Modxview"
    );
    ensure!(
        !options.kallsyms.any() || request.plugin == Plugin::Kallsyms,
        "core/modules/ftrace/bpf 参数仅支持 linux.kallsyms.Kallsyms"
    );
    ensure!(
        !options.recurse || request.plugin == Plugin::WinPrintkey,
        "recurse 仅支持 windows.printkey"
    );
    ensure!(
        (!options.show_free && options.tags.is_empty()) || request.plugin == Plugin::WinBigpools,
        "show_free / tags 仅支持 windows.bigpools"
    );
    ensure!(
        (options.name_filter.is_none() && !options.ignore_case)
            || matches!(
                request.plugin,
                Plugin::WinDlllist | Plugin::WinHivelist | Plugin::WinDumpfiles
            ),
        "name / ignore_case 仅支持 windows.dlllist / windows.hivelist / windows.dumpfiles"
    );
    if let Some(dump) = dump {
        dump.validate(request.plugin)?;
    } else {
        ensure!(!request.plugin.is_dump(), "Dump 插件需要转储参数");
    }
    let image = if request.plugin == crate::linux::Plugin::Banners && request.use_cache {
        session.identify_image(request.image, request.cache, job)?
    } else {
        session.prepare_image(request.image, request.cache, job)?
    };
    let linux = !image.banners(job)?.is_empty();
    let windows = image.windows_container.is_some()
        || request.plugin.is_windows()
        || options.os == Os::Windows
        || (!linux && !image.windows_candidates(job)?.is_empty());
    ensure!(
        options.os != Os::Linux || !windows,
        "指定 Linux 与 Windows 镜像/插件不一致"
    );
    ensure!(
        options.os != Os::Windows || windows,
        "指定 Windows 与镜像不一致"
    );
    if windows {
        ensure!(
            !linux || options.os == Os::Windows,
            "镜像同时包含 Linux 与 Windows 身份；使用 --os 明确选择"
        );
        let mapped = if !request.plugin.is_windows()
            && (request.plugin.is_dump() || request.plugin == crate::linux::Plugin::LinuxYarascan)
        {
            use crate::linux::Plugin;
            let plugin = match request.plugin {
                Plugin::Procdump => Plugin::WinProcdump,
                Plugin::Memdump => Plugin::WinMemdump,
                Plugin::LinuxYarascan => Plugin::WinYarascan,
                _ => anyhow::bail!("Windows 转储使用 process/range/pe 模式"),
            };
            Some(Request { plugin, ..*request })
        } else {
            None
        };
        let request = mapped.as_ref().unwrap_or(request);
        ensure!(
            request.plugin.is_windows(),
            "Windows 镜像请使用 windows.* 插件"
        );
        return finish(session.analyze_windows(&image, request, dump, options, yara_spec, job)?);
    }
    ensure!(
        !request.plugin.is_windows(),
        "Windows 插件不能分析 Linux 镜像"
    );
    ensure!(
        options.hive.is_none() && options.key.is_empty(),
        "hive/key 参数仅用于 windows.printkey"
    );
    let pattern = options
        .pattern
        .as_deref()
        .filter(|_| !request.plugin.is_regex_scan() && !request.plugin.is_yara_scan())
        .map(crate::pattern::Pattern::parse)
        .transpose()?;
    ensure!(
        options.pagefiles.is_empty() && options.swapfile.is_none(),
        "分页附件仅用于 Windows 镜像"
    );
    let outcome =
        session.analyze_linux_options(request, dump, pattern.as_ref(), yara_spec, options, job)?;
    finish(match outcome {
        Outcome::Ready(mut r) => {
            if let Some(pid) = options.pid
                && !request.plugin.accepts_pid_list()
            {
                let col = r
                    .columns
                    .iter()
                    .position(|c| c == "PID")
                    .ok_or_else(|| anyhow::anyhow!("此插件不支持 PID 筛选"))?;
                let pid = pid.to_string();
                r.rows.retain(|row| row.cell(col) == pid);
            }
            Outcome::Ready(r)
        }
        other => other,
    })
}

pub fn plugins(os: Os) -> impl Iterator<Item = &'static Descriptor> {
    crate::linux::PLUGINS.iter().filter(move |d| match os {
        Os::Auto => true,
        Os::Linux => !d.plugin.is_windows(),
        Os::Windows => d.plugin.is_windows(),
    })
}

#[cfg(test)]
mod pe_query_tests {
    use super::*;
    #[test]
    fn legacy_yara_validation_keeps_original_error_messages() {
        let legacy = "YARA 扫描插件必须且只能指定 --pattern、--yara-file 或 --yara-rules 之一";
        let none = Options::default();
        let file = Options {
            yara_file: Some("example.yar".into()),
            ..Options::default()
        };
        let several = Options {
            pattern: Some("needle".into()),
            ..file.clone()
        };
        for (plugin, options, expected) in [
            (Plugin::LinuxYarascan, &none, legacy),
            (Plugin::WinVadyarascan, &several, legacy),
            (
                Plugin::VmaRegExScan,
                &file,
                "--yara-file / --yara-rules 仅用于 YARA 扫描插件",
            ),
            (
                Plugin::Banners,
                &file,
                "--pattern / --yara-file / --yara-rules 仅用于 YARA 或正则扫描插件",
            ),
        ] {
            assert_eq!(
                validate_inputs(plugin, options).unwrap_err().to_string(),
                expected
            );
        }
    }

    #[test]
    fn yara_inputs_are_four_way_exclusive() {
        for flags in 0_u8..16 {
            let options = Options {
                pattern: (flags & 1 != 0).then(|| "needle".into()),
                yara_file: (flags & 2 != 0).then(|| "example.yar".into()),
                yara_rules: (flags & 4 != 0).then(|| "rule a { condition: true }".into()),
                yara_library: (flags & 8 != 0).then_some(YaraLibrarySelection::AllEnabled),
                ..Options::default()
            };
            let result = validate_inputs(Plugin::LinuxYarascan, &options);
            assert_eq!(result.is_ok(), flags.count_ones() == 1, "{flags:04b}");
            if let Err(error) = result {
                assert_eq!(error.to_string().contains("--yara-library"), flags & 8 != 0);
            }
            assert_eq!(
                validate_inputs(Plugin::VmaRegExScan, &options).is_ok(),
                flags <= 1
            );
            assert_eq!(
                validate_inputs(Plugin::Banners, &options).is_ok(),
                flags == 0
            );
        }
    }

    #[test]
    fn strings_file_is_required_and_rejected_for_other_plugins_before_image_io() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.raw");
        let mut request = Request {
            image: &missing,
            symbols: dir.path(),
            choice: None,
            plugin: Plugin::WinStrings,
            cache: dir.path(),
            use_cache: false,
            network: false,
        };
        let mut session = Session::default();
        let error = analyze(
            &mut session,
            &request,
            None,
            &Options::default(),
            &crate::Job::default(),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("strings-file"));
        request.plugin = Plugin::WinPslist;
        let options = Options {
            strings_file: Some(dir.path().join("input.txt")),
            ..Default::default()
        };
        let error = analyze(
            &mut session,
            &request,
            None,
            &options,
            &crate::Job::default(),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("其他插件"));
        // archive without --dump-dir must fail before opening the image.
        request.plugin = Plugin::LinuxPagecacheRecoverFs;
        let archive_only = Options {
            archive: true,
            ..Default::default()
        };
        let error = analyze(
            &mut session,
            &request,
            None,
            &archive_only,
            &crate::Job::default(),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("--dump-dir"));
    }
    #[test]
    fn validates_required_parameters_and_rejects_cross_plugin_options() {
        let mut query = PEQuery::default();
        assert!(query.validate(Plugin::WinPESymbols).is_err());
        assert!(query.validate(Plugin::WinPslist).is_ok());
        query.source = Some(PESource::Processes);
        query.module = Some("ntdll.dll".into());
        query.names = vec!["NtClose".into()];
        assert!(query.validate(Plugin::WinPESymbols).is_ok());
        assert!(query.validate(Plugin::WinPslist).is_err());
        query.module = Some("C:\\Windows\\ntdll.dll".into());
        assert!(query.validate(Plugin::WinPESymbols).is_err());
        query.module = Some("ntdll.dll".into());
        query.names = vec!["bad\0name".into()];
        assert!(query.validate(Plugin::WinPESymbols).is_err());
        query.names.clear();
        query.addresses = vec![u64::MAX];
        assert!(query.validate(Plugin::WinPESymbols).is_ok());
        query.addresses.resize(4097, 0);
        assert!(query.validate(Plugin::WinPESymbols).is_err());
    }

    #[test]
    fn tid_option_is_rejected_for_non_callstack_plugins() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.raw");
        let request = Request {
            image: &missing,
            symbols: dir.path(),
            choice: None,
            plugin: Plugin::WinThreads,
            cache: dir.path(),
            use_cache: false,
            network: false,
        };
        let mut session = Session::default();
        let error = analyze(
            &mut session,
            &request,
            None,
            &Options {
                tid: Some(1234),
                ..Default::default()
            },
            &crate::Job::default(),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("windows.callstack"));
    }

    #[test]
    fn yara_vars_and_tags_require_rule_scan_inputs() {
        let mut vars = std::collections::BTreeMap::new();
        vars.insert("flag".into(), crate::yara::YaraVar::Bool(true));

        let with_rule = Options {
            yara_rules: Some("rule r : c2 { condition: flag }".into()),
            yara_vars: vars.clone(),
            yara_tags: vec!["c2".into()],
            ..Options::default()
        };
        assert!(validate_inputs(Plugin::LinuxYarascan, &with_rule).is_ok());
        assert!(validate_inputs(Plugin::Vmayarascan, &with_rule).is_ok());
        assert!(validate_inputs(Plugin::WinVadyarascan, &with_rule).is_ok());

        let with_pattern_var = Options {
            pattern: Some("needle".into()),
            yara_vars: vars.clone(),
            ..Options::default()
        };
        assert!(
            validate_inputs(Plugin::LinuxYarascan, &with_pattern_var)
                .unwrap_err()
                .to_string()
                .contains("yara-var")
        );

        let with_pattern_tag = Options {
            pattern: Some("needle".into()),
            yara_tags: vec!["c2".into()],
            ..Options::default()
        };
        assert!(
            validate_inputs(Plugin::LinuxYarascan, &with_pattern_tag)
                .unwrap_err()
                .to_string()
                .contains("yara-tag")
        );

        let non_yara_var = Options {
            yara_vars: vars,
            ..Options::default()
        };
        assert!(
            validate_inputs(Plugin::Banners, &non_yara_var)
                .unwrap_err()
                .to_string()
                .contains("yara-var")
        );
        let regex_tag = Options {
            pattern: Some("needle".into()),
            yara_tags: vec!["c2".into()],
            ..Options::default()
        };
        assert!(
            validate_inputs(Plugin::VmaRegExScan, &regex_tag)
                .unwrap_err()
                .to_string()
                .contains("yara-tag")
        );
    }
}
