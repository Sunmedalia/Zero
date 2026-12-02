//! 项目内的本地 YARA 规则集登记和校验结果。
pub use crate::engine_service::{
    yara_library_add, yara_library_check, yara_library_list, yara_library_remove,
    yara_library_set_enabled,
};
use crate::{Job, store, yara::YaraSpec};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read as _},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const REGISTRY_FILE: &str = "yara-library.json";
pub(crate) const LOCK_FILE: &str = "yara-library.lock";
const MAX_REGISTRY_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YaraLibrarySelection {
    AllEnabled,
    Named(Vec<String>),
}

/// Resolved rule sets and source file hashes (including `include`d files)
/// captured for one `YaraLibrarySelection`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceManifest {
    pub sets: Vec<(String, PathBuf)>,
    pub files: Vec<(PathBuf, String)>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub(crate) struct FileIdentity {
    volume: u64,
    #[serde(with = "file_index")]
    index: u128,
}

mod file_index {
    use serde::de::Error as _;
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(index: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{index:032x}"))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<u128, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Index {
            Hex(String),
            Legacy(u64),
        }
        match Index::deserialize(deserializer)? {
            Index::Hex(value) => u128::from_str_radix(&value, 16).map_err(D::Error::custom),
            Index::Legacy(value) => Ok(value.into()),
        }
    }
}

// Query the open handle so the type, identity and link count refer to the file we read.
#[cfg(unix)]
pub(crate) fn file_identity(file: &File) -> io::Result<(FileIdentity, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = file.metadata()?;
    Ok((
        FileIdentity {
            volume: meta.dev(),
            index: meta.ino().into(),
        },
        meta.nlink(),
    ))
}

#[cfg(windows)]
pub(crate) fn file_identity(file: &File) -> io::Result<(FileIdentity, u64)> {
    let ((volume, index), info) = crate::file_io::windows_handle_identity(file)?;
    Ok((FileIdentity { volume, index }, info.nNumberOfLinks.into()))
}

pub(crate) fn require_single_link(links: u64) -> io::Result<()> {
    if links != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "YARA 规则文件不能有多个硬链接或已解除链接",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFingerprint {
    pub path: PathBuf,
    pub size: u64,
    pub modified: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub(crate) identity: Option<FileIdentity>,
}

impl SourceFingerprint {
    pub(crate) fn new(
        path: &Path,
        meta: &fs::Metadata,
        identity: FileIdentity,
        bytes: &[u8],
    ) -> Result<Self> {
        use sha2::{Digest as _, Sha256};
        let modified = meta.modified()?;
        let modified = match modified.duration_since(UNIX_EPOCH) {
            Ok(age) => age.as_nanos().to_string(),
            Err(before) => format!("-{}", before.duration().as_nanos()),
        };
        Ok(Self {
            path: path.into(),
            size: meta.len(),
            modified,
            sha256: format!("{:x}", Sha256::digest(bytes)),
            identity: Some(identity),
        })
    }

    fn same_source(&self, other: &Self) -> bool {
        self.path == other.path && self.sha256 == other.sha256
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub rule_count: Option<usize>,
    pub file_count: usize,
    pub sha256: Option<String>,
    pub fingerprint: Vec<SourceFingerprint>,
    pub error: Option<String>,
    pub warnings: Vec<String>,
    pub checked_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSet {
    pub name: String,
    pub path: PathBuf,
    pub enabled: bool,
    pub added_at: u64,
    pub last_check: Option<CheckResult>,
}

#[derive(Default, Serialize, Deserialize)]
struct Registry {
    sets: BTreeMap<String, RuleSet>,
    #[serde(default)]
    observed: BTreeMap<String, Vec<SourceFingerprint>>,
}

fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        "YARA 规则集名称须由英文字母、数字、下划线或连字符组成"
    );
    Ok(())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn open_registry_file(cache: &Path, name: &str, create: bool) -> io::Result<File> {
    use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
    use cap_std::{
        ambient_authority,
        fs::{Dir, OpenOptions},
    };
    let absolute = std::path::absolute(cache)?;
    let dir = match (absolute.parent(), absolute.file_name()) {
        (Some(parent), Some(name)) => {
            Dir::open_ambient_dir(parent, ambient_authority())?.open_dir_nofollow(name)?
        }
        _ => Dir::open_ambient_dir(&absolute, ambient_authority())?,
    };
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(create)
        .create(create)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = dir.open_with(name, &options)?.into_std();
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "YARA 规则库登记和锁必须是普通文件",
        ));
    }
    Ok(file)
}

fn read_registry(mut reader: impl io::Read) -> Result<Registry> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(MAX_REGISTRY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_REGISTRY_BYTES,
        "YARA 规则库登记超过 16 MiB"
    );
    serde_json::from_slice(&bytes).context("YARA 规则库登记格式无效")
}

impl Registry {
    fn load(cache: &Path) -> Result<Self> {
        let file = match open_registry_file(cache, REGISTRY_FILE, false) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(err).context("读取 YARA 规则库失败"),
        };
        ensure!(
            file.metadata()?.len() <= MAX_REGISTRY_BYTES,
            "YARA 规则库登记超过 16 MiB"
        );
        let registry = read_registry(file)?;
        for (name, set) in &registry.sets {
            validate_name(name)?;
            ensure!(&set.name == name, "YARA 规则集名称与登记键不一致");
        }
        Ok(registry)
    }

    fn save(&self, cache: &Path, job: &Job) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        ensure!(
            bytes.len() as u64 <= MAX_REGISTRY_BYTES,
            "YARA 规则库登记超过 16 MiB"
        );
        store::write_yara_registry(cache, &bytes, job)
    }

    fn update<T>(
        cache: &Path,
        job: &Job,
        change: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        job.check()?;
        fs::create_dir_all(cache)?;
        let lock = open_registry_file(cache, LOCK_FILE, true).context("打开 YARA 规则库锁失败")?;
        lock.try_lock().context("YARA 规则库正在更新，请稍后重试")?;
        let mut registry = Self::load(cache)?;
        let result = change(&mut registry)?;
        registry.save(cache, job)?;
        Ok(result)
    }

    fn get(&self, name: &str) -> Result<&RuleSet> {
        self.sets
            .get(name)
            .with_context(|| format!("YARA 规则集 {name} 不存在"))
    }
}

pub(crate) fn list(cache: &Path) -> Result<Vec<RuleSet>> {
    Ok(Registry::load(cache)?.sets.into_values().collect())
}

pub(crate) fn add(cache: &Path, name: &str, path: &Path) -> Result<RuleSet> {
    validate_name(name)?;
    let meta = path
        .symlink_metadata()
        .with_context(|| format!("无法读取 YARA 规则集路径 {}", path.display()))?;
    ensure!(
        meta.is_dir() || meta.is_file() && crate::yara::is_library_rule_file(path),
        "YARA 规则集路径须为普通 .yar / .yara 文件或目录"
    );
    if meta.is_file() {
        let file = File::open(path)
            .with_context(|| format!("无法打开 YARA 规则文件 {}", path.display()))?;
        require_single_link(file_identity(&file)?.1)?;
    }
    let set = RuleSet {
        name: name.into(),
        path: path.canonicalize()?,
        enabled: true,
        added_at: now(),
        last_check: None,
    };
    Registry::update(cache, &Job::default(), |registry| {
        ensure!(
            !registry.sets.contains_key(name),
            "YARA 规则集 {name} 已存在"
        );
        registry.sets.insert(name.into(), set.clone());
        Ok(set)
    })
}

pub(crate) fn remove(cache: &Path, name: &str) -> Result<RuleSet> {
    Registry::update(cache, &Job::default(), |registry| {
        registry.observed.remove(name);
        registry
            .sets
            .remove(name)
            .with_context(|| format!("YARA 规则集 {name} 不存在"))
    })
}

pub(crate) fn set_enabled(cache: &Path, name: &str, enabled: bool) -> Result<RuleSet> {
    Registry::update(cache, &Job::default(), |registry| {
        let set = registry
            .sets
            .get_mut(name)
            .with_context(|| format!("YARA 规则集 {name} 不存在"))?;
        set.enabled = enabled;
        Ok(set.clone())
    })
}

pub(crate) fn check(cache: &Path, name: Option<&str>, job: &Job) -> Result<Vec<RuleSet>> {
    Registry::update(cache, job, |registry| {
        let names = if let Some(name) = name {
            vec![registry.get(name)?.name.clone()]
        } else {
            registry.sets.keys().cloned().collect()
        };
        let mut checked = Vec::new();
        for name in names {
            job.check()?;
            job.report(format!("正在校验 YARA 规则集 {name}"));
            let set = registry
                .sets
                .get_mut(&name)
                .context("校验时找不到 YARA 规则集")?;
            let mut fingerprint = Vec::new();
            let compiled = crate::yara::prepare_library_sources(
                set,
                &mut crate::yara::LibrarySourceLimits::default(),
                &mut fingerprint,
                job,
            )
            .and_then(|source| crate::yara::compile_library_sources(&[source], job));
            job.check()?;
            let mut report = CheckResult {
                rule_count: None,
                file_count: fingerprint.len(),
                sha256: None,
                fingerprint,
                error: None,
                warnings: Vec::new(),
                checked_at: now(),
            };
            match compiled {
                Ok(compiled) => {
                    registry.observed.remove(&name);
                    report.rule_count = Some(compiled.rule_count);
                    report.sha256 = Some(compiled.sha256);
                    report.warnings = compiled.warnings;
                }
                Err(error) => {
                    report.error = Some(format!("{error:#}"));
                    if let Some(previous) = &set.last_check
                        && previous.error.is_none()
                    {
                        registry
                            .observed
                            .entry(name)
                            .or_insert_with(|| previous.fingerprint.clone());
                    }
                }
            }
            set.last_check = Some(report);
            checked.push(set.clone());
        }
        Ok(checked)
    })
}

fn resolve_selection<'a>(
    registry: &'a Registry,
    selection: &YaraLibrarySelection,
) -> Result<Vec<&'a RuleSet>> {
    let sets: Vec<_> = match selection {
        YaraLibrarySelection::AllEnabled => {
            registry.sets.values().filter(|set| set.enabled).collect()
        }
        YaraLibrarySelection::Named(names) => {
            ensure!(!names.is_empty(), "请指定至少一个 YARA 规则集名称");
            let mut sets = BTreeMap::new();
            for name in names {
                let set = registry.get(name)?;
                ensure!(set.enabled, "YARA 规则集 {name} 已停用");
                sets.insert(&set.name, set);
            }
            sets.into_values().collect()
        }
    };
    ensure!(!sets.is_empty(), "YARA 规则库没有已启用的规则集");
    Ok(sets)
}

/// Computes the current source manifest for `selection` (read-only, cancellable,
/// reusing the library source limits and no-follow reads).
pub(crate) fn snapshot_sources(
    cache: &Path,
    selection: &YaraLibrarySelection,
    job: &Job,
) -> Result<SourceManifest> {
    job.check()?;
    let registry = Registry::load(cache)?;
    let sets = resolve_selection(&registry, selection)?;
    let mut manifest_sets = Vec::with_capacity(sets.len());
    let mut manifest_files = Vec::new();
    let mut limits = crate::yara::LibrarySourceLimits::default();
    for set in sets {
        job.check()?;
        let mut fingerprint = Vec::new();
        let _ = crate::yara::prepare_library_sources(set, &mut limits, &mut fingerprint, job)
            .with_context(|| format!("读取 YARA 规则集 {} 失败", set.name))?;
        manifest_sets.push((set.name.clone(), set.path.clone()));
        manifest_files.extend(fingerprint.into_iter().map(|file| (file.path, file.sha256)));
    }
    job.check()?;
    Ok(SourceManifest {
        sets: manifest_sets,
        files: manifest_files,
    })
}

#[cfg(test)]
pub(crate) fn compile(
    cache: &Path,
    selection: &YaraLibrarySelection,
    persist_baseline: bool,
    job: &Job,
) -> Result<(YaraSpec, Vec<String>)> {
    let (spec, diagnostics, _) = compile_with_manifest(
        cache,
        selection,
        &BTreeMap::new(),
        &[],
        persist_baseline,
        job,
    )?;
    Ok((spec, diagnostics))
}

pub(crate) fn compile_with_manifest(
    cache: &Path,
    selection: &YaraLibrarySelection,
    vars: &BTreeMap<String, crate::yara::YaraVar>,
    tags: &[String],
    persist_baseline: bool,
    job: &Job,
) -> Result<(YaraSpec, Vec<String>, SourceManifest)> {
    crate::yara::validate_yara_vars(vars)?;
    let normalized_tags = crate::yara::normalize_yara_tags(tags)?;
    let registry = Registry::load(cache)?;
    let sets = resolve_selection(&registry, selection)?;
    let mut diagnostics = Vec::new();
    let mut sources = Vec::new();
    let mut observations = Vec::new();
    let mut manifest_sets = Vec::with_capacity(sets.len());
    let mut manifest_files = Vec::new();
    let mut limits = crate::yara::LibrarySourceLimits::default();
    for set in sets {
        job.check()?;
        let mut fingerprint = Vec::new();
        let source = crate::yara::prepare_library_sources(set, &mut limits, &mut fingerprint, job)
            .with_context(|| format!("读取 YARA 规则集 {} 失败", set.name))?;
        manifest_sets.push((set.name.clone(), set.path.clone()));
        manifest_files.extend(
            fingerprint
                .iter()
                .map(|file| (file.path.clone(), file.sha256.clone())),
        );
        let previous = registry.observed.get(&set.name);
        let baseline = previous
            .or_else(|| {
                set.last_check
                    .as_ref()
                    .filter(|checked| checked.error.is_none())
                    .map(|checked| &checked.fingerprint)
            })
            .filter(|files| !files.is_empty() && files.iter().all(|file| !file.sha256.is_empty()));
        let changed = baseline.is_none_or(|files| {
            files.len() != fingerprint.len()
                || files
                    .iter()
                    .zip(&fingerprint)
                    .any(|(before, after)| !before.same_source(after))
        });
        if changed && baseline.is_some() {
            let message = format!("YARA 规则集 {} 的源文件已变化，重新编译", set.name);
            job.report(&message);
            diagnostics.push(message);
        }
        if persist_baseline && changed {
            observations.push((set, previous, fingerprint));
        }
        sources.push(source);
    }
    let compiled = crate::yara::compile_library_sources_with_vars(&sources, vars, job)?;
    let spec = compiled.spec.with_tag_filter(&normalized_tags)?;
    if !observations.is_empty()
        && let Err(error) = Registry::update(cache, job, |current| {
            for (set, previous, fingerprint) in observations {
                job.check()?;
                if current.sets.get(&set.name) == Some(set)
                    && current.observed.get(&set.name) == previous
                {
                    if set.last_check.as_ref().is_some_and(|check| {
                        check.error.is_none() && check.fingerprint == fingerprint
                    }) {
                        current.observed.remove(&set.name);
                    } else {
                        current.observed.insert(set.name.clone(), fingerprint);
                    }
                }
            }
            Ok(())
        })
    {
        job.check()?;
        let message = format!("无法保存 YARA 规则库来源基线：{error:#}");
        job.report(&message);
        diagnostics.push(message);
    }
    job.check()?;
    diagnostics.extend(compiled.warnings);
    Ok((
        spec,
        diagnostics,
        SourceManifest {
            sets: manifest_sets,
            files: manifest_files,
        },
    ))
}

// Resolve existing ancestors as well as a destination that is about to be created.
fn canonical_destination(path: &Path) -> io::Result<PathBuf> {
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or(error)?;
            let mut resolved = canonical_destination(parent)?;
            match path.components().next_back() {
                Some(std::path::Component::ParentDir) => {
                    resolved.pop();
                }
                Some(std::path::Component::Normal(name)) => resolved.push(name),
                _ => (),
            }
            Ok(resolved)
        }
        Err(error) => Err(error),
    }
}

fn existing_identity(path: &Path) -> Result<Option<FileIdentity>> {
    use std::io::ErrorKind;
    let _meta = match path.metadata() {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return Ok(None),
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Ok(Some(FileIdentity {
            volume: _meta.dev(),
            index: _meta.ino().into(),
        }))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        let file = File::options()
            .access_mode(windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES)
            .open(path)?;
        Ok(Some(file_identity(&file)?.0))
    }
}

fn reserved_path(path: &Path) -> Option<&str> {
    let parent = path.parent()?;
    let grandparent = parent.parent()?;
    if parent.file_name()?.eq_ignore_ascii_case("rust")
        && grandparent.file_name()?.eq_ignore_ascii_case(".zero")
    {
        return reserved_filename(path);
    }
    None
}

fn reserved_filename(path: &Path) -> Option<&'static str> {
    let filename = path.file_name()?;
    [REGISTRY_FILE, LOCK_FILE]
        .into_iter()
        .find(|name| filename.eq_ignore_ascii_case(name))
}

fn check_registry_destination(
    output: &Path,
    identity: Option<FileIdentity>,
    cache: &Path,
) -> Result<()> {
    if identity.is_none()
        && !output
            .ancestors()
            .any(|part| reserved_filename(part).is_some())
    {
        return Ok(());
    }
    let cache = canonical_destination(&std::path::absolute(cache)?)?;
    if let Some(name) = output
        .ancestors()
        .filter(|path| path.parent() == Some(cache.as_path()))
        .find_map(reserved_filename)
    {
        anyhow::bail!(
            "导出不能覆盖 YARA 规则库登记文件或锁（{name}）：{}",
            output.display()
        );
    }
    if let Some(identity) = identity {
        for name in [REGISTRY_FILE, LOCK_FILE] {
            ensure!(
                Some(identity) != existing_identity(&cache.join(name))?,
                "导出不能覆盖 YARA 规则库登记文件或锁（{name}）：{}",
                output.display()
            );
        }
    }
    Ok(())
}

pub(crate) fn validate_registry_export(path: &Path) -> Result<()> {
    let absolute = std::path::absolute(path)?;
    let output = canonical_destination(&absolute)?;
    if let Some(name) = absolute
        .ancestors()
        .chain(output.ancestors())
        .find_map(reserved_path)
    {
        anyhow::bail!(
            "导出不能覆盖 YARA 规则库登记文件或锁（{name}）：{}",
            path.display()
        );
    }
    // The current workspace, and ZERO_ROOT for MCP/TUI, may reach the cache through an alias.
    let identity = existing_identity(&output)?;
    check_registry_destination(&output, identity, Path::new(".zero/rust"))?;
    if let Some(root) = std::env::var_os("ZERO_ROOT") {
        check_registry_destination(&output, identity, &PathBuf::from(root).join(".zero/rust"))?;
    }
    Ok(())
}

pub(crate) fn validate_analysis_export(path: &Path, cache: &Path, job: &Job) -> Result<()> {
    store::validate_export_destination(path, job)?;
    let output = canonical_destination(&std::path::absolute(path)?)?;
    check_registry_destination(&output, existing_identity(&output)?, cache)
}

pub(crate) fn validate_source_export(
    path: &Path,
    sources: &[SourceFingerprint],
    job: &Job,
) -> Result<()> {
    if sources.is_empty() {
        return Ok(());
    }
    job.check()?;
    let output = canonical_destination(&std::path::absolute(path)?)?;
    let identity = existing_identity(&output)?;
    for source in sources {
        job.check()?;
        ensure!(
            output != canonical_destination(&source.path)?
                && !(identity.is_some() && identity == source.identity),
            "分析输出不能覆盖本次使用的 YARA 规则源文件：{}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{self, Options, Outcome, Plugin, Request, Session};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    const RULE: &str = r#"rule same { strings: $a = "LIBRARY_SENTINEL" condition: $a }"#;

    #[test]
    fn file_identity_preserves_128_bits_and_reads_legacy_json() -> Result<()> {
        let original = FileIdentity {
            volume: 1,
            index: u128::MAX,
        };
        let value = serde_json::to_value(original)?;
        assert_eq!(value["index"], "ffffffffffffffffffffffffffffffff");
        assert_eq!(serde_json::from_value::<FileIdentity>(value)?, original);
        let old: FileIdentity =
            serde_json::from_str(r#"{"volume":1,"index":18446744073709551615}"#)?;
        assert_eq!(old.index, u128::from(u64::MAX));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_hard_link_at_file_registration_but_checks_directories_later() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let root = dir.path().join("rules");
        fs::create_dir(&root)?;
        let original = dir.path().join("original.yar");
        let link = root.join("linked.yar");
        fs::write(&original, RULE)?;
        fs::hard_link(&original, &link)?;
        assert!(
            add(&cache, "file", &link)
                .unwrap_err()
                .to_string()
                .contains("硬链接")
        );
        assert!(list(&cache)?.is_empty());
        add(&cache, "directory", &root)?;
        let sets = check(&cache, Some("directory"), &Job::default())?;
        let error = sets[0]
            .last_check
            .as_ref()
            .unwrap()
            .error
            .as_deref()
            .unwrap();
        assert!(error.contains("硬链接"));
        Ok(())
    }

    #[test]
    fn baseline_lock_failure_is_advisory_and_unchanged_sources_do_not_write() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let file = dir.path().join("a.yar");
        let image = dir.path().join("image.raw");
        fs::write(&file, RULE)?;
        fs::write(&image, b"LIBRARY_SENTINEL")?;
        add(&cache, "set", &file)?;
        let registry = cache.join(REGISTRY_FILE);
        let original = fs::read(&registry)?;
        let request = Request {
            image: &image,
            symbols: dir.path(),
            choice: None,
            plugin: Plugin::LinuxYarascan,
            cache: &cache,
            use_cache: true,
            network: false,
        };
        let options = Options {
            os: analysis::Os::Linux,
            yara_library: Some(YaraLibrarySelection::AllEnabled),
            ..Options::default()
        };
        let run = |job: &Job| -> Result<store::Results> {
            match analysis::analyze(&mut Session::default(), &request, None, &options, job)? {
                Outcome::Ready(result) => Ok(result),
                Outcome::Choose(_) => anyhow::bail!("扫描未返回结果"),
            }
        };
        let lock = open_registry_file(&cache, LOCK_FILE, true)?;
        lock.try_lock()?;
        let job = Job::default();
        let result = run(&job)?;
        assert!(result.complete);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|message| message.contains("无法保存 YARA 规则库来源基线"))
        );
        assert_eq!(fs::read(&registry)?, original);
        assert_eq!(result.rows.len(), 1);
        let flag = Arc::new(AtomicBool::new(false));
        let observed = flag.clone();
        let mut cancelled = Job::new(move |message| {
            if message.starts_with("无法保存 YARA 规则库来源基线") {
                observed.store(true, Ordering::Relaxed);
            }
        });
        cancelled.cancel = flag;
        assert!(
            run(&cancelled)
                .unwrap_err()
                .to_string()
                .contains("任务已取消")
        );
        lock.unlock()?;
        let cached = Job::default();
        let result = run(&cached)?;
        assert!(cached.served_from_cache());
        assert!(result.complete && result.diagnostics.is_empty());
        let persisted = fs::read(&registry)?;
        assert_ne!(persisted, original);
        lock.try_lock()?;
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
        fs::OpenOptions::new()
            .write(true)
            .open(&file)?
            .set_times(fs::FileTimes::new().set_modified(later))?;
        let job = Job::default();
        let result = run(&job)?;
        assert!(job.served_from_cache());
        assert!(result.complete && result.diagnostics.is_empty());
        assert_eq!(fs::read(&registry)?, persisted);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn include_rejects_hard_link_to_file_outside_rule_set() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let outside = dir.path().join("outside.inc");
        fs::write(&outside, RULE)?;
        let root = dir.path().join("rules");
        fs::create_dir(&root)?;
        fs::hard_link(&outside, root.join("linked.inc"))?;
        fs::write(root.join("main.yar"), "include \"linked.inc\"")?;
        add(&cache, "sample", &root)?;
        let checked = check(&cache, None, &Job::default())?;
        assert!(
            checked[0]
                .last_check
                .as_ref()
                .unwrap()
                .error
                .as_deref()
                .unwrap()
                .contains("硬链接")
        );
        assert_eq!(fs::read_to_string(outside)?, RULE);
        Ok(())
    }

    #[test]
    fn include_rejects_parent_even_inside_root_and_windows_prefixes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let root = dir.path().join("rules");
        fs::create_dir_all(root.join("subdir"))?;
        fs::write(root.join("shared.inc"), RULE)?;
        let entry = root.join("subdir/main.yar");
        fs::write(&entry, RULE)?;
        add(&cache, "sample", &root)?;
        for path in [
            "/shared.inc",
            "../shared.inc",
            "C:shared.inc",
            "C:/shared.inc",
            "//host/share/file.inc",
        ] {
            fs::write(&entry, format!("include \"{path}\""))?;
            let checked = check(&cache, None, &Job::default())?;
            let error = checked[0]
                .last_check
                .as_ref()
                .unwrap()
                .error
                .as_deref()
                .unwrap();
            assert!(
                error.contains("相对路径") || error.contains("不能包含 .."),
                "{error}"
            );
        }
        Ok(())
    }

    #[test]
    fn include_aliases_deduplicate_and_detect_cycles_by_identity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let root = dir.path().join("rules");
        fs::create_dir(&root)?;
        let base = root.join("Base.yar");
        fs::write(&base, RULE)?;
        if !root.join("base.yar").exists() {
            // A case-sensitive filesystem cannot supply a distinct spelling for this file.
            return Ok(());
        }
        let entry = root.join("A-entry.yar");
        fs::write(
            entry,
            "include \"base.yar\"\nrule derived { condition: same }",
        )?;
        add(&cache, "sample", &root)?;
        let checked = check(&cache, None, &Job::default())?;
        let report = checked[0].last_check.as_ref().unwrap();
        assert_eq!(
            (report.file_count, report.rule_count),
            (2, Some(2)),
            "{report:?}"
        );
        fs::write(base, "include \"base.yar\"")?;
        let checked = check(&cache, None, &Job::default())?;
        let report = checked[0].last_check.as_ref().unwrap();
        assert_eq!(report.file_count, 2);
        assert!(report.error.as_deref().unwrap().contains("循环 include"));
        Ok(())
    }

    #[test]
    fn library_cache_tracks_comment_only_additions() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let root = dir.path().join("rules");
        fs::create_dir(&root)?;
        fs::write(root.join("a.yar"), RULE)?;
        let image = dir.path().join("sample.raw");
        fs::write(&image, b"start LIBRARY_SENTINEL end")?;
        add(&cache, "example", &root)?;
        let req = Request {
            image: &image,
            symbols: dir.path(),
            choice: None,
            plugin: Plugin::LinuxYarascan,
            cache: &cache,
            use_cache: true,
            network: false,
        };
        let options = Options {
            os: analysis::Os::Linux,
            yara_library: Some(YaraLibrarySelection::AllEnabled),
            ..Options::default()
        };
        let mut session = Session::default();
        let mut scan = |job: &Job| -> Result<store::Results> {
            match analysis::analyze(&mut session, &req, None, &options, job)? {
                Outcome::Ready(result) => Ok(result),
                Outcome::Choose(_) => anyhow::bail!("未获得扫描结果"),
            }
        };
        let before = scan(&Job::default())?;
        assert!(
            before.kernel_identity["yara"]
                .as_str()
                .unwrap()
                .contains("1 files")
        );
        fs::write(root.join("comment.yar"), "// comment only")?;
        let job = Job::default();
        let after = scan(&job)?;
        assert!(!job.served_from_cache());
        assert!(
            after.kernel_identity["yara"]
                .as_str()
                .unwrap()
                .contains("2 files")
        );
        assert_eq!(after.rows, before.rows);
        let cached = Job::default();
        assert_eq!(scan(&cached)?.kernel_identity, after.kernel_identity);
        assert!(cached.served_from_cache());
        Ok(())
    }

    #[test]
    fn equal_size_equal_mtime_change_is_reported_without_explicit_check() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let file = dir.path().join("sample.yar");
        fs::write(&file, RULE)?;
        add(&cache, "sample", &file)?;
        let effects_before = compile(
            &cache,
            &YaraLibrarySelection::AllEnabled,
            true,
            &Job::default(),
        )?;
        assert!(effects_before.1.is_empty());
        assert!(list(&cache)?[0].last_check.is_none());
        let stamp = file.metadata()?.modified()?;
        fs::write(&file, RULE.replace("LIBRARY_SENTINEL", "ALTERED_SENTINEL"))?;
        fs::OpenOptions::new()
            .write(true)
            .open(&file)?
            .set_times(fs::FileTimes::new().set_modified(stamp))?;
        assert_eq!(file.metadata()?.modified()?, stamp);
        assert_eq!(file.metadata()?.len(), RULE.len() as u64);
        let (spec, messages) = compile(
            &cache,
            &YaraLibrarySelection::AllEnabled,
            true,
            &Job::default(),
        )?;
        assert_ne!(effects_before.0.cache_identity(), spec.cache_identity());
        assert!(
            messages
                .iter()
                .any(|message| message.contains("源文件已变化"))
        );
        assert_ne!(
            effects_before.0.library_sources()[0].sha256,
            spec.library_sources()[0].sha256
        );
        assert!(
            compile(
                &cache,
                &YaraLibrarySelection::AllEnabled,
                true,
                &Job::default()
            )?
            .1
            .is_empty()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn registry_never_follows_cache_directory_or_lock_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let real = dir.path().join("real");
        fs::create_dir(&real)?;
        let alternate = dir.path().join("alternate");
        fs::write(real.join(REGISTRY_FILE), br#"{"sets":{}}"#)?;
        std::os::unix::fs::symlink(&real, &alternate)?;
        assert!(list(&alternate).is_err());
        let link_target = dir.path().join("never_open_lock");
        fs::write(&link_target, "保留")?;
        std::os::unix::fs::symlink(&link_target, real.join(LOCK_FILE))?;
        let source = dir.path().join("a.yar");
        fs::write(&source, RULE)?;
        let error = add(&real, "sample", &source).unwrap_err();
        assert!(format!("{error:#}").contains("打开 YARA 规则库锁失败"));
        assert_eq!(fs::read_to_string(link_target)?, "保留");
        Ok(())
    }

    #[test]
    fn registry_read_is_bounded_even_when_the_stream_keeps_growing() {
        let mut stream = io::repeat(b' ');
        let mut consumed = 0;
        struct Counted<'a>(&'a mut io::Repeat, &'a mut u64);
        impl io::Read for Counted<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let bytes = self.0.read(buffer)?;
                *self.1 += bytes as u64;
                Ok(bytes)
            }
        }
        let result = read_registry(Counted(&mut stream, &mut consumed));
        assert_eq!(
            result.err().unwrap().to_string(),
            "YARA 规则库登记超过 16 MiB"
        );
        assert_eq!(consumed, MAX_REGISTRY_BYTES + 1);
    }

    #[test]
    fn library_row_annotation_respects_cancellation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let file = dir.path().join("sample.yar");
        fs::write(&file, RULE)?;
        add(&cache, "default", &file)?;
        let job = Job::default();
        let (spec, _) = compile(&cache, &YaraLibrarySelection::AllEnabled, true, &job)?;
        let mut image = tempfile::tempfile()?;
        std::io::Write::write_all(&mut image, b"LIBRARY_SENTINEL")?;
        let image = crate::image::Image::from_file(image, "synthetic".into())?;
        let mut result = crate::yara::physical_results(&image, Plugin::LinuxYarascan, &spec, &job)?;
        result.rows.resize(100_000, result.rows[0].clone());
        job.cancel.store(true, Ordering::Relaxed);
        assert!(spec.annotate_library_result(&mut result, &job).is_err());
        assert_eq!(result.rows[0][1], "same");
        Ok(())
    }

    #[test]
    fn library_include_graph_rule_count_and_result_rewrite_can_cancel() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let entry = dir.path().join("a.yar");
        let image = dir.path().join("image.raw");
        fs::write(&entry, "include \"shared.inc\"")?;
        fs::write(dir.path().join("shared.inc"), RULE)?;
        fs::write(&image, b"LIBRARY_SENTINEL")?;
        add(&cache, "default", &entry)?;
        let request = Request {
            image: &image,
            symbols: dir.path(),
            choice: None,
            plugin: Plugin::LinuxYarascan,
            cache: &cache,
            use_cache: true,
            network: false,
        };
        let options = Options {
            os: analysis::Os::Linux,
            yara_library: Some(YaraLibrarySelection::AllEnabled),
            ..Options::default()
        };
        for phase in [
            "正在整理 YARA 规则集 default 的 include 关系",
            "正在统计已编译的 YARA 规则",
            "正在整理 YARA 规则库命中",
        ] {
            let flag = Arc::new(AtomicBool::new(false));
            let observed = flag.clone();
            let mut job = Job::new(move |progress| {
                if progress == phase {
                    observed.store(true, Ordering::Relaxed);
                }
            });
            job.cancel = flag;
            let outcome =
                analysis::analyze(&mut Session::default(), &request, None, &options, &job);
            assert!(
                matches!(outcome, Err(error) if error.to_string().contains("任务已取消")),
                "{phase}"
            );
            assert!(
                !crate::cache::inventory(&cache)?
                    .iter()
                    .any(|entry| entry.scope == crate::cache::Scope::Results)
            );
        }
        Ok(())
    }

    #[test]
    fn registration_and_checks_round_trip_without_changing_sources() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join(".zero/rust");
        let file = dir.path().join("a.yar");
        fs::write(&file, RULE)?;
        for name in ["", "a/b", "two names", "中文", "dot.name"] {
            assert!(add(&cache, name, &file).is_err());
        }
        assert!(list(&cache)?.is_empty());
        let added = add(&cache, "set_01-A", &file)?;
        assert!(added.enabled);
        assert_eq!(added.path, file.canonicalize()?);
        assert_eq!(list(&cache)?, vec![added.clone()]);
        assert!(add(&cache, &added.name, &file).is_err());
        assert!(!set_enabled(&cache, &added.name, false)?.enabled);
        let job = Job::default();
        let checked = check(&cache, None, &job)?;
        assert_eq!(list(&cache)?, checked);
        let report = checked[0].last_check.as_ref().unwrap();
        assert_eq!(report.rule_count, Some(1));
        assert_eq!(report.file_count, 1);
        assert_eq!(report.sha256.as_ref().unwrap().len(), 64);
        assert_eq!(report.fingerprint[0].size, RULE.len() as u64);
        assert!(report.error.is_none());
        assert!(set_enabled(&cache, &added.name, true)?.enabled);
        assert!(remove(&cache, &added.name)?.enabled);
        assert!(list(&cache)?.is_empty());
        assert_eq!(fs::read_to_string(file)?, RULE);
        Ok(())
    }

    #[test]
    fn selection_and_compile_errors_are_explicit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let file = dir.path().join("broken.yar");
        fs::write(&file, "\nrule broken { condition: unknown_identifier }")?;
        let job = Job::default();
        let all = YaraLibrarySelection::AllEnabled;
        assert!(
            compile(&cache, &all, true, &job)
                .unwrap_err()
                .to_string()
                .contains("没有已启用")
        );
        let named = |name: &str| YaraLibrarySelection::Named(vec![name.into()]);
        assert!(
            compile(&cache, &named("missing"), true, &job)
                .unwrap_err()
                .to_string()
                .contains("不存在")
        );
        assert!(compile(&cache, &YaraLibrarySelection::Named(vec![]), true, &job).is_err());
        add(&cache, "broken", &file)?;
        let checked = check(&cache, Some("broken"), &job)?;
        let report = checked[0].last_check.as_ref().unwrap();
        let error = report.error.as_deref().unwrap();
        assert!(error.contains("broken.yar:2"), "{error}");
        assert!(error.contains("unknown_identifier"));
        assert_eq!(report.file_count, 1);
        assert!(report.sha256.is_none());
        assert!(compile(&cache, &all, true, &job).is_err());
        set_enabled(&cache, "broken", false)?;
        assert!(
            compile(&cache, &named("broken"), true, &job)
                .unwrap_err()
                .to_string()
                .contains("已停用")
        );
        let empty = dir.path().join("empty");
        fs::create_dir(&empty)?;
        add(&cache, "empty", &empty)?;
        assert!(
            compile(&cache, &named("empty"), true, &job)
                .unwrap_err()
                .chain()
                .any(|error| error.to_string().contains("没有 .yar"))
        );
        Ok(())
    }

    #[test]
    fn includes_are_fingerprinted_and_source_changes_compile_once_per_analysis() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let root = dir.path().join("rules");
        fs::create_dir(&root)?;
        let file = root.join("root.yar");
        let include = root.join("included.yara");
        fs::write(
            &file,
            "include \"included.yara\"\nrule derived { condition: same }",
        )?;
        fs::write(&include, RULE)?;
        add(&cache, "examples", &root)?;
        let checked = check(&cache, Some("examples"), &Job::default())?;
        let report = checked[0].last_check.as_ref().unwrap();
        assert!(report.error.is_none(), "{report:?}");
        assert_eq!((report.rule_count, report.file_count), (Some(2), 2));
        assert!(
            report
                .fingerprint
                .iter()
                .any(|file| file.path.ends_with("included.yara"))
        );
        let image = dir.path().join("sample.raw");
        fs::write(&image, b"start LIBRARY_SENTINEL end")?;
        let request = Request {
            image: &image,
            symbols: dir.path(),
            choice: None,
            plugin: Plugin::LinuxYarascan,
            cache: &cache,
            use_cache: true,
            network: false,
        };
        let options = Options {
            os: analysis::Os::Linux,
            yara_library: Some(YaraLibrarySelection::AllEnabled),
            ..Options::default()
        };
        let mut session = Session::default();
        let Outcome::Ready(before) =
            analysis::analyze(&mut session, &request, None, &options, &Job::default())?
        else {
            anyhow::bail!("未获得 YARA 扫描结果");
        };
        assert!(before.rows.iter().any(|row| row[1] == "examples:same"));
        fs::write(
            &include,
            RULE.replace("LIBRARY_SENTINEL", "NO_LONGER_MATCHES"),
        )?;
        let starts = Arc::new(AtomicUsize::new(0));
        let observed = starts.clone();
        let job = Job::new(move |progress| {
            if progress.starts_with("正在编译 YARA 规则文件 ") {
                observed.fetch_add(1, Ordering::Relaxed);
            }
        });
        let Outcome::Ready(after) =
            analysis::analyze(&mut session, &request, None, &options, &job)?
        else {
            anyhow::bail!("未获得 YARA 扫描结果");
        };
        assert_eq!(starts.load(Ordering::Relaxed), 2);
        assert!(!job.served_from_cache());
        assert!(after.rows.is_empty());
        assert!(
            after
                .diagnostics
                .iter()
                .any(|message| message.contains("源文件已变化，重新编译"))
        );
        let cached = Job::default();
        analysis::analyze(&mut session, &request, None, &options, &cached)?;
        assert!(cached.served_from_cache());
        Ok(())
    }

    #[test]
    fn same_rule_name_is_independent_across_namespaces() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let path = dir.path().join("a.yar");
        fs::write(&path, RULE)?;
        add(&cache, "1-alpha", &path)?;
        add(&cache, "_beta", &path)?;
        let job = Job::default();
        let (spec, _) = compile(&cache, &YaraLibrarySelection::AllEnabled, true, &job)?;
        let mut file = tempfile::tempfile()?;
        std::io::Write::write_all(&mut file, b"prefix LIBRARY_SENTINEL")?;
        let image = crate::image::Image::from_file(file, "synthetic".into())?;
        let result = crate::yara::physical_results(&image, Plugin::LinuxYarascan, &spec, &job)?;
        let names: std::collections::BTreeSet<_> =
            result.rows.iter().map(|row| row[1].as_str()).collect();
        assert_eq!(names, ["1-alpha:same", "_beta:same"].into());
        Ok(())
    }

    #[test]
    fn includes_reject_escape_absolute_cycles_and_report_original_line() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let outside = dir.path().join("outside.inc");
        fs::write(&outside, RULE)?;
        let root = dir.path().join("rules");
        fs::create_dir(&root)?;
        let main = root.join("entry.yar");
        let inner = root.join("nested.inc");
        fs::write(&main, RULE)?;
        add(&cache, "set", &main)?;
        let job = Job::default();
        let error = || -> Result<String> {
            Ok(check(&cache, Some("set"), &job)?[0]
                .last_check
                .as_ref()
                .unwrap()
                .error
                .clone()
                .unwrap())
        };
        fs::write(&main, "include \"../outside.inc\"")?;
        assert!(error()?.contains("跳出规则集根目录"));
        fs::write(
            &main,
            format!("include {:?}", outside.display().to_string()),
        )?;
        assert!(error()?.contains("必须使用相对路径"));
        #[cfg(unix)]
        {
            let linked = root.join("link.inc");
            std::os::unix::fs::symlink(&outside, &linked)?;
            fs::write(&main, "include \"link.inc\"")?;
            assert!(error()?.contains("link.inc"));
        }
        fs::write(&main, "include \"nested.inc\"")?;
        fs::write(&inner, "include \"entry.yar\"")?;
        assert!(error()?.contains("循环 include"));
        let oversized = fs::File::create(&inner)?;
        oversized.set_len(16 * 1024 * 1024 + 1)?;
        assert!(error()?.contains("16 MiB"));
        fs::write(&inner, "\n\nrule broken { condition: unknown_name }")?;
        assert!(error()?.contains("nested.inc:3"));
        fs::write(&inner, RULE)?;
        fs::write(
            &main,
            "\ninclude \"nested.inc\"\n\nrule broken { condition: unknown_name }",
        )?;
        assert!(error()?.contains("entry.yar:4"));
        Ok(())
    }

    #[test]
    fn cancelled_check_preserves_previous_report() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("a.yar");
        let cache = dir.path().join("cache");
        fs::write(&file, RULE)?;
        add(&cache, "example", &file)?;
        let before = check(&cache, None, &Job::default())?;
        fs::write(&file, "rule changed { condition: false }")?;
        let flag = Arc::new(AtomicBool::new(false));
        let observed = flag.clone();
        let mut job = Job::new(move |message| {
            if message.starts_with("正在编译") {
                observed.store(true, Ordering::Relaxed);
            }
        });
        job.cancel = flag;
        assert!(check(&cache, None, &job).is_err());
        assert_eq!(list(&cache)?, before);
        Ok(())
    }
}
