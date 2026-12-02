//! Targeted, atomic exports of bytes from a process address space.
use crate::bytes::Checked as _;
use crate::{
    Job,
    image::VirtualMemory,
    linux::{Linux, Plugin},
    store::Results,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, clap::ValueEnum, PartialEq, Eq)]
pub enum Mode {
    Process,
    Range,
    Elf,
    Pe,
    Vad,
    Dll,
    Module,
    KernelModule,
    Lsmod,
    Framebuffer,
    Files,
    Memmap,
}
impl Mode {
    pub fn plugin(self) -> Plugin {
        match self {
            Self::Process => Plugin::Procdump,
            Self::Range => Plugin::Memdump,
            Self::Elf => Plugin::Elfdump,
            Self::Pe => Plugin::WinPedump,
            Self::Vad => Plugin::WinVaddump,
            Self::Dll => Plugin::WinDlldump,
            Self::KernelModule => Plugin::ModuleExtract,
            Self::Lsmod => Plugin::Lsmod,
            Self::Framebuffer => Plugin::Fbdev,
            Self::Module => Plugin::WinModdump,
            Self::Files => Plugin::WinDumpfiles,
            Self::Memmap => Plugin::WinMemmap,
        }
    }
}
pub const MAX_DUMP_BYTES: u64 = 256 * 1024 * 1024;

/// Optional PE reconstruction layout for Windows PE/DLL/module dumps (`pe` / `dll` / `module`).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    clap::ValueEnum,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum PeLayout {
    /// Keep original in-memory PE PointerToRawData/SizeOfRawData (legacy default).
    #[default]
    Raw,
    /// Realign PE sections 1:1 with virtual layout (FileAlignment = SectionAlignment, PointerToRawData = VirtualAddress).
    Realign,
    /// Unmap PE sections compactly onto FileAlignment and rewrite PointerToRawData/SizeOfRawData.
    Unmap,
}

impl PeLayout {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Realign => "realign",
            Self::Unmap => "unmap",
        }
    }
    pub const fn next(self) -> Self {
        match self {
            Self::Raw => Self::Realign,
            Self::Realign => Self::Unmap,
            Self::Unmap => Self::Raw,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DumpOptions {
    pub pid: u32,
    pub directory: PathBuf,
    pub start: Option<u64>,
    pub end: Option<u64>,
    pub pe_layout: PeLayout,
}
pub fn parse_address(text: &str) -> Result<u64, String> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        text.parse()
    }
    .map_err(|_| format!("无效地址 {text}；使用十进制或 0x 十六进制"))
}
impl DumpOptions {
    pub fn validate(&self, plugin: Plugin) -> Result<()> {
        ensure!(plugin.accepts_dump(), "非 Dump 插件");
        ensure!(
            self.pe_layout == PeLayout::Raw
                || matches!(
                    plugin,
                    Plugin::WinPedump | Plugin::WinDlldump | Plugin::WinModdump
                ),
            "pe_layout (realign/unmap) 仅用于 Windows PE/DLL/模块转储"
        );
        if matches!(
            plugin,
            Plugin::Lsmod
                | Plugin::CheckModules
                | Plugin::HiddenModules
                | Plugin::LinuxTimeliner
                | Plugin::WinTimeliner
        ) || plugin.dump_uses_analysis_pid()
        {
            ensure!(self.pid == 0, "该导出模式不接受 DumpOptions.pid");
            ensure!(
                self.start.is_none() && self.end.is_none(),
                "该导出模式不接受地址范围"
            );
            ensure!(!self.directory.as_os_str().is_empty(), "必须指定转储目录");
            return Ok(());
        }
        if plugin == Plugin::WinMemmap {
            ensure!(
                self.pid > 0 && !self.directory.as_os_str().is_empty(),
                "Memmap 导出必须指定非零 PID 和目录"
            );
            ensure!(
                self.start.is_none() && self.end.is_none(),
                "Memmap 导出不接受地址范围"
            );
            return Ok(());
        }
        if matches!(
            plugin,
            Plugin::LinuxPagecacheInodePages | Plugin::LinuxPagecacheRecoverFs
        ) {
            ensure!(self.pid == 0, "页缓存导出不接受 PID");
            ensure!(
                self.end.is_none(),
                "页缓存导出不接受 End；InodePages 可用 --base/--start 指定 inode 地址"
            );
            ensure!(
                plugin == Plugin::LinuxPagecacheInodePages || self.start.is_none(),
                "RecoverFs 不接受 --start/--base"
            );
            ensure!(!self.directory.as_os_str().is_empty(), "必须指定转储目录");
            return Ok(());
        }
        if plugin == Plugin::WinMalfind {
            ensure!(
                self.start.is_none() && self.end.is_none(),
                "windows.malfind 导出不接受地址范围"
            );
            ensure!(!self.directory.as_os_str().is_empty(), "必须指定转储目录");
            return Ok(());
        }
        if plugin == Plugin::WinHivelist {
            ensure!(self.pid == 0, "HiveList 导出不接受 PID");
            ensure!(
                self.end.is_none(),
                "HiveList 导出不接受 End；Start 可选指定单个 hive 地址"
            );
            ensure!(!self.directory.as_os_str().is_empty(), "必须指定转储目录");
            return Ok(());
        }
        if plugin == Plugin::Fbdev {
            ensure!(self.pid == 0, "Fbdev 不接受 PID");
            ensure!(
                self.end.is_none(),
                "Fbdev 不接受 End；Start 可选择 fb_info 地址"
            );
            ensure!(!self.directory.as_os_str().is_empty(), "必须指定转储目录");
            return Ok(());
        }
        if plugin == Plugin::WinDumpfiles {
            ensure!(
                self.end.is_none(),
                "dumpfiles 不接受 End；可用 --start/--address 指定单个 FILE_OBJECT 虚拟地址"
            );
            ensure!(!self.directory.as_os_str().is_empty(), "必须指定转储目录");
            return Ok(());
        }
        if plugin == Plugin::ModuleExtract {
            ensure!(
                self.pid == 0,
                "ModuleExtract 不接受 PID；按 struct module 地址提取"
            );
            ensure!(
                self.start.is_some() && self.end.is_none(),
                "ModuleExtract 需要 --base / --start，且不接受 End"
            );
            ensure!(!self.directory.as_os_str().is_empty(), "必须指定转储目录");
            return Ok(());
        }
        // moddump targets kernel modules and has no owning process.
        ensure!(
            self.pid > 0 || plugin == Plugin::WinModdump,
            "必须指定非零 PID"
        );
        ensure!(!self.directory.as_os_str().is_empty(), "必须指定转储目录");
        match (self.start, self.end) {
            (Some(start), Some(end)) => {
                ensure!(start < end, "Start 必须小于 End（End 不包含在范围内）");
                // vaddump 的 start/end 是逐 VAD 的相交过滤器，不受单段上限约束。
                ensure!(
                    plugin == Plugin::WinVaddump || end - start <= MAX_DUMP_BYTES,
                    "转储范围超过 256 MiB 上限"
                );
            }
            (None, None) => ensure!(
                !matches!(plugin, Plugin::Memdump | Plugin::WinMemdump),
                "memdump 必须指定 --start 和 --end"
            ),
            // dll/module 转储把 --start 当作可选的精确基址选择器。
            (Some(_), None) if matches!(plugin, Plugin::WinDlldump | Plugin::WinModdump) => {}
            _ => anyhow::bail!("Start 和 End 必须同时填写"),
        }
        ensure!(
            !matches!(plugin, Plugin::Elfdump | Plugin::WinPedump) || self.start.is_none(),
            "PE/ELF 转储不接受地址范围；使用 memdump 精确导出范围"
        );
        ensure!(
            !matches!(plugin, Plugin::WinDlldump | Plugin::WinModdump) || self.end.is_none(),
            "dll/module 转储不接受 End；--start 是可选的基址选择器"
        );
        Ok(())
    }
}
pub(crate) fn directory(path: &Path) -> Result<()> {
    crate::yara_library::validate_registry_export(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(m) => ensure!(
            m.is_dir() && !m.file_type().is_symlink(),
            "转储目录不能是符号链接或普通文件: {}",
            path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir_all(path)?,
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// Write a completed file beneath the selected export directory. Each descent
/// and the final no-clobber publication use directory handles.
pub(crate) fn write_nested_artifact<T>(
    root: &Path,
    relative: &Path,
    job: &Job,
    produce: impl FnOnce(&mut dyn Write) -> Result<T>,
) -> Result<T> {
    use cap_fs_ext::{DirExt as _, MetadataExt as _};
    use cap_std::{
        ambient_authority,
        fs::{Dir, OpenOptions},
    };
    use std::path::Component;

    job.check()?;
    crate::store::validate_export_destination(&root.join(relative), job)?;
    directory(root)?;
    let absolute = std::path::absolute(root)?;
    let open_root = || match (absolute.parent(), absolute.file_name()) {
        (Some(parent), Some(name)) => {
            Dir::open_ambient_dir(parent, ambient_authority())?.open_dir_nofollow(name)
        }
        _ => Dir::open_ambient_dir(&absolute, ambient_authority()),
    };
    let root = open_root()?;
    let filename = relative.file_name().context("转储路径缺少文件名")?;
    let parent_path = relative.parent().context("转储路径缺少父目录")?;
    let open_parent = |root: &Dir, create_missing| -> Result<Dir> {
        let mut parent = root.try_clone()?;
        for component in parent_path.components() {
            let Component::Normal(name) = component else {
                anyhow::bail!("转储路径包含无效组件");
            };
            if create_missing {
                match parent.create_dir(name) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error.into()),
                }
            }
            parent = parent.open_dir_nofollow(name)?;
        }
        Ok(parent)
    };
    let parent = open_parent(&root, true)?;

    // Stage in the operator-selected root, away from image-derived subdirectories.
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(std::io::Error::other)?;
    let name = format!(".zero-recover-{:032x}", u128::from_le_bytes(random));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = root.open_with(&name, &options)?;
    struct StagingFile<'a> {
        dir: &'a Dir,
        name: &'a str,
    }
    impl Drop for StagingFile<'_> {
        fn drop(&mut self) {
            let _ = self.dir.remove_file(self.name);
        }
    }
    let _staging = StagingFile {
        dir: &root,
        name: &name,
    };
    let mut file = file;
    let result = produce(&mut file)?;
    job.check()?;
    file.sync_all()?;
    drop(file);
    job.check()?;
    let original = parent.dir_metadata()?;
    let current = open_parent(&open_root()?, false)?.dir_metadata()?;
    ensure!(
        original.dev() == current.dev() && original.ino() == current.ino(),
        "转储目录在导出期间被替换"
    );
    root.hard_link(&name, &parent, filename)?;
    Ok(result)
}

fn write_region(
    vm: &VirtualMemory<'_>,
    start: u64,
    end: u64,
    target: &Path,
    job: &Job,
) -> Result<String> {
    crate::store::validate_export_destination(target, job)?;
    let mut temp = tempfile::NamedTempFile::new_in(target.parent().context("输出文件缺少目录")?)?;
    let mut hash = Sha256::new();
    let size = end - start;
    let mut buffer = vec![0; (1024 * 1024).min(usize::try_from(size)?)];
    let mut offset = 0;
    while offset < size {
        job.check()?;
        let count = usize::try_from((size - offset).min(buffer.len() as u64))?;
        vm.read(start + offset, buffer.at_mut(..count)?)?;
        temp.write_all(buffer.at(..count)?)?;
        hash.update(buffer.at(..count)?);
        offset += count as u64;
        job.report(format!("dump {start:#x}: {offset}/{size} bytes"));
    }
    job.check()?;
    temp.as_file().sync_all()?;
    // Never overwrite a previous evidence file, including a symlink at the final target.
    temp.persist_noclobber(target).map_err(|e| e.error)?;
    Ok(format!("{:x}", hash.finalize()))
}
impl Linux<'_> {
    pub fn run_dump(&self, plugin: Plugin, options: &DumpOptions, job: &Job) -> Result<Results> {
        options.validate(plugin)?;
        job.check()?;
        if plugin == Plugin::Fbdev {
            return self.fbdev(Some(options), job);
        }
        if plugin == Plugin::ModuleExtract {
            return self.extract_module(options, job);
        }
        let (listed, tasks) = self.tasks(plugin, job)?;
        let pid = options.pid.to_string();
        let task = tasks
            .iter()
            .find(|task| task.pid == pid)
            .with_context(|| format!("未找到 PID {pid}；请使用 pslist 确认"))?;
        let address = task.address;
        let vm = self
            .process_vm(address)?
            .context("目标为内核线程，没有用户地址空间")?;
        let mut result = self.result(plugin);
        // A damaged process list does not disappear merely because the target was found.
        result.complete = listed.complete;
        result.diagnostics = listed.diagnostics;
        let mut regions = Vec::new();
        if plugin == Plugin::Memdump {
            regions.push(
                options
                    .start
                    .zip(options.end)
                    .context("memdump 需要起止地址")?,
            );
        } else {
            let mm = self.number(address, "task_struct", "mm")?;
            for node in self.vma_nodes(mm, job, &mut result)? {
                job.check()?;
                let read = (|| -> Result<Option<(u64, u64)>> {
                    let start = self.number(node, "vm_area_struct", "vm_start")?;
                    let end = self.number(node, "vm_area_struct", "vm_end")?;
                    ensure!(start < end, "VMA 地址倒置");
                    if self.number(node, "vm_area_struct", "vm_flags")? & 1 == 0 {
                        return Ok(None);
                    }
                    if plugin == Plugin::Elfdump {
                        if end - start < 64 {
                            return Ok(None);
                        }
                        let mut head = [0; 64];
                        vm.read(start, &mut head)?;
                        if &head[..4] != b"\x7fELF" {
                            return Ok(None);
                        }
                        ensure!(
                            matches!(head[4], 1 | 2) && matches!(head[5], 1 | 2) && head[6] == 1,
                            "ELF 头无效"
                        );
                    }
                    let start = options.start.map_or(start, |lo| start.max(lo));
                    let end = options.end.map_or(end, |hi| end.min(hi));
                    Ok((start < end).then_some((start, end)))
                })();
                match read {
                    Ok(Some(region)) => regions.push(region),
                    Ok(None) => (),
                    Err(e) => {
                        result.complete = false;
                        result
                            .diagnostics
                            .push(format!("PID {pid} VMA {node:#018x}: {e:#}"));
                    }
                }
            }
        }
        ensure!(
            !regions.is_empty() || !result.complete,
            "目标范围没有可转储的映射"
        );
        let base = if options.directory.is_absolute() {
            options.directory.clone()
        } else {
            std::env::current_dir()?.join(&options.directory)
        };
        directory(&base)?;
        let run = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let output = base.join(format!(
            "{}-{}-{pid}-{run}",
            plugin.name(),
            self.vm.image.digest
        ));
        directory(&output)?;
        let mut total = 0;
        for (start, end) in regions {
            job.check()?;
            let size = end - start;
            if size > MAX_DUMP_BYTES - total {
                result.complete = false;
                result.diagnostics.push(format!(
                    "PID {pid} {start:#018x}: 达到 256 MiB 转储上限，未导出此映射"
                ));
                continue;
            }
            let target = output.join(format!("{start:016x}-{end:016x}.bin"));
            match write_region(&vm, start, end, &target, job) {
                Ok(hash) => {
                    total += size;
                    result.rows.push(vec![
                        pid.clone(),
                        task.name.clone(),
                        format!("{start:#018x}"),
                        format!("{end:#018x}"),
                        size.to_string(),
                        hash,
                        target.display().to_string(),
                    ]);
                }
                Err(e) => {
                    job.check()?;
                    result.complete = false;
                    result
                        .diagnostics
                        .push(format!("PID {pid} {start:#018x}..{end:#018x}: {e:#}"));
                }
            }
        }
        Ok(result)
    }
}
/// Atomically publish reconstructed evidence without replacing an existing file.
/// Producers retain responsibility for recording any inferred or padded bytes.
pub(crate) fn write_artifact(target: &Path, bytes: &[u8], job: &Job) -> Result<String> {
    ensure!(
        bytes.len() as u64 <= MAX_DUMP_BYTES,
        "转储文件超过 256 MiB 上限"
    );
    let (_, digest) = write_stream_artifact(target, job, |out| {
        for chunk in bytes.chunks(64 * 1024) {
            out.write_all(chunk)?;
        }
        Ok(())
    })?;
    Ok(digest)
}
/// Stream a bounded artifact to an unpublished file and publish without replacement.
/// Source read errors, cancellation and collisions leave existing evidence intact.
pub(crate) fn write_stream_artifact(
    target: &Path,
    job: &Job,
    produce: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<(u64, String)> {
    crate::store::validate_export_destination(target, job)?;
    let mut temp = tempfile::NamedTempFile::new_in(target.parent().context("输出文件缺少目录")?)?;
    struct Writer<'a> {
        file: &'a mut std::fs::File,
        hash: Sha256,
        count: u64,
        job: &'a Job,
    }
    impl Write for Writer<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.job.check().map_err(std::io::Error::other)?;
            if bytes.len() as u64 > MAX_DUMP_BYTES - self.count {
                return Err(std::io::Error::other("转储文件超过 256 MiB 上限"));
            }
            let n = self
                .file
                .write(bytes.get(..bytes.len().min(65536)).unwrap_or(bytes))?;
            self.hash.update(bytes.get(..n).unwrap_or(bytes));
            self.count += n as u64;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.file.flush()
        }
    }
    let mut writer = Writer {
        file: temp.as_file_mut(),
        hash: Sha256::new(),
        count: 0,
        job,
    };
    produce(&mut writer)?;
    writer.flush()?;
    let count = writer.count;
    let digest = format!("{:x}", writer.hash.finalize());
    job.check()?;
    temp.as_file().sync_all()?;
    job.check()?;
    temp.persist_noclobber(target)
        .map_err(|error| error.error)?;
    Ok((count, digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn nested_export_requires_real_directories() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let job = Job::default();
        let file = Path::new("volume/home/file");
        write_nested_artifact(root.path(), file, &job, |out| Ok(out.write_all(b"data")?)).unwrap();
        assert_eq!(std::fs::read(root.path().join(file)).unwrap(), b"data");
        assert!(write_nested_artifact(root.path(), file, &job, |_| Ok(())).is_err());
        std::os::unix::fs::symlink(outside.path(), root.path().join("redirected")).unwrap();
        assert!(
            write_nested_artifact(
                root.path(),
                Path::new("redirected/home/file"),
                &job,
                |_| Ok(())
            )
            .is_err()
        );
        assert!(!outside.path().join("home").exists());

        let swapped =
            write_nested_artifact(root.path(), Path::new("volume/home/next"), &job, |out| {
                std::fs::rename(root.path().join("volume"), root.path().join("renamed"))?;
                std::fs::create_dir_all(root.path().join("volume/home"))?;
                Ok(out.write_all(b"held directory")?)
            });
        assert!(swapped.is_err());
        assert!(!root.path().join("volume/home/next").exists());
        assert!(!root.path().join("renamed/home/next").exists());
    }
    #[test]
    fn explicit_target_and_range_are_required() {
        let mut opts = DumpOptions {
            pid: 0,
            directory: "exports".into(),
            start: None,
            end: None,
            pe_layout: PeLayout::Raw,
        };
        assert!(opts.validate(Plugin::Procdump).is_err());
        opts.pid = 12;
        assert!(opts.validate(Plugin::Procdump).is_ok());
        assert!(opts.validate(Plugin::Memdump).is_err());
        opts.start = Some(0x1000);
        opts.end = Some(0x2000);
        assert!(opts.validate(Plugin::Memdump).is_ok());
        assert!(opts.validate(Plugin::Elfdump).is_err());
        opts.end = Some(0x1000);
        assert!(opts.validate(Plugin::Memdump).is_err());
        opts.end = Some(MAX_DUMP_BYTES + 0x1001);
        assert!(opts.validate(Plugin::Memdump).is_err());
        assert_eq!(parse_address("0X2000"), Ok(8192));
        assert_eq!(parse_address("8192"), Ok(8192));
        assert!(parse_address("all").is_err());
        // moddump runs without a pid; start alone selects a base.
        opts.pid = 0;
        opts.end = None;
        assert!(opts.validate(Plugin::WinModdump).is_ok());
        opts.start = Some(0xfffff80004000000);
        assert!(opts.validate(Plugin::WinModdump).is_ok());
        opts.end = Some(0xfffff80005000000);
        assert!(opts.validate(Plugin::WinModdump).is_err());
        assert!(opts.validate(Plugin::WinDlldump).is_err());
        opts.pid = 12;
        opts.end = None;
        assert!(opts.validate(Plugin::WinDlldump).is_ok());
        opts.pid = 0;
        assert!(opts.validate(Plugin::WinDlldump).is_err());

        // pe_layout realign/unmap are only accepted for Windows PE/DLL/module dumps.
        for layout in [PeLayout::Realign, PeLayout::Unmap] {
            let mut pe_opts = DumpOptions {
                pid: 12,
                directory: "exports".into(),
                start: None,
                end: None,
                pe_layout: layout,
            };
            assert!(pe_opts.validate(Plugin::WinPedump).is_ok());
            assert!(pe_opts.validate(Plugin::WinDlldump).is_ok());
            assert!(pe_opts.validate(Plugin::Procdump).is_err());
            assert!(pe_opts.validate(Plugin::WinVaddump).is_err());
            assert!(pe_opts.validate(Plugin::Lsmod).is_err());
            pe_opts.pid = 0;
            assert!(pe_opts.validate(Plugin::WinModdump).is_ok());
        }
    }
    #[test]
    fn parameters_fail_before_image_access() {
        let tmp = tempfile::tempdir().unwrap();
        let error = crate::linux::Session::default()
            .analyze(
                &crate::linux::Request {
                    image: Path::new("missing-image"),
                    symbols: Path::new("missing-symbols"),
                    choice: None,
                    plugin: Plugin::Procdump,
                    cache: tmp.path(),
                    use_cache: true,
                    network: false,
                },
                &Job::new(|_| {}),
            )
            .err()
            .unwrap();
        assert!(error.to_string().contains("--pid"));
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
}
