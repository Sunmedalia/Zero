//! Per-image session: prepared image, matched symbols and validated page tables.
use super::*;
fn source_stamp(path: &Path, job: &Job) -> Result<String> {
    fn visit(path: &Path, out: &mut Vec<String>, depth: usize, job: &Job) -> Result<()> {
        job.check()?;
        ensure!(depth < 128, "符号目录超过 128 层");
        if !path.exists() {
            out.push(format!("{}:missing", path.display()));
            return Ok(());
        }
        let metadata = std::fs::symlink_metadata(path)?;
        #[cfg(unix)]
        let stamp = crate::file_io::metadata_stamp(&metadata);
        #[cfg(windows)]
        let stamp = crate::file_io::symlink_stamp(path)?;
        if metadata.file_type().is_symlink() {
            out.push(format!("{}:{stamp}", path.display()));
            if depth == 0 {
                visit(&path.canonicalize()?, out, depth + 1, job)?;
            }
            return Ok(());
        }
        out.push(format!("{}:{stamp}", path.display()));
        if metadata.is_dir() {
            let mut entries = std::fs::read_dir(path)?.collect::<std::io::Result<Vec<_>>>()?;
            entries.sort_by_key(|e| e.path());
            for entry in entries {
                visit(&entry.path(), out, depth + 1, job)?;
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    visit(path, &mut out, 0, job)?;
    Ok(out.join("\n"))
}
#[derive(Default)]
pub struct Session {
    image: Option<std::sync::Arc<Image>>,
    image_stamp: String,
    physical_stamp: String,
    symbol_stamp: String,
    symbols: Vec<std::sync::Arc<Isf>>,
    windows_stamp: String,
    windows_symbols: Vec<std::sync::Arc<Isf>>,
    roots: std::collections::HashMap<String, u64>,
    /// The image had settled when it was prepared. A file written moments
    /// before can be rewritten within the same timestamp tick, so its stamp
    /// alone cannot prove it unchanged and it is prepared again.
    settled: bool,
}
impl Session {
    pub fn clear(&mut self) {
        *self = Self::default();
    }
    pub fn prepare_image(
        &mut self,
        path: &Path,
        cache: &Path,
        job: &Job,
    ) -> Result<std::sync::Arc<Image>> {
        self.prepare(path, cache, true, job)
    }
    /// Identification may reuse persisted banners without hashing the image.
    pub fn identify_image(
        &mut self,
        path: &Path,
        cache: &Path,
        job: &Job,
    ) -> Result<std::sync::Arc<Image>> {
        self.prepare(path, cache, false, job)
    }
    fn prepare(
        &mut self,
        path: &Path,
        cache: &Path,
        verify_digest: bool,
        job: &Job,
    ) -> Result<std::sync::Arc<Image>> {
        job.check()?;
        let image_stamp = source_stamp(path, job)?;
        if self.image.is_none()
            || !self.settled
            || self.image_stamp != image_stamp
            || (verify_digest && self.image.as_ref().is_some_and(|i| i.digest.is_empty()))
            || self
                .image
                .as_ref()
                .is_some_and(|i| i.stamp().ok().as_ref() != Some(&self.physical_stamp))
        {
            self.clear();
            let settled = crate::image::settled(path);
            let mut image = if verify_digest {
                Image::open(path, cache, job)?
            } else {
                Image::open_identified(path, cache, job)?
            };
            image.set_limits(store::settings(cache)?.resources);
            self.physical_stamp = image.stamp()?;
            self.image = Some(std::sync::Arc::new(image));
            self.image_stamp = image_stamp;
            self.settled = settled;
        }
        Ok(self.image.as_ref().context("镜像未准备")?.clone())
    }
    pub(crate) fn analyze_windows(
        &mut self,
        image: &Image,
        request: &Request<'_>,
        dump: Option<&crate::dump::DumpOptions>,
        options: &crate::analysis::Options,
        precompiled_yara: Option<&crate::yara::YaraSpec>,
        job: &Job,
    ) -> Result<Outcome> {
        // Container-only paths do not need kernel symbols or a symbol cache.
        if request.plugin == Plugin::WinYarascan
            || image.windows_container.as_ref().is_some_and(|m| {
                m.virtual_memory
                    || m.kernel_virtual
                    || image.segments.is_empty()
                    || request.plugin == Plugin::WinCrashinfo
            })
        {
            return crate::windows::analyze_with_yara(
                image,
                request,
                dump,
                options,
                precompiled_yara,
                job,
            );
        }
        crate::windows::validate_request(request, dump, options, precompiled_yara)?;
        let stamp = || -> Result<String> {
            Ok(format!(
                "{}:{}:{}:{}",
                image.digest,
                crate::windows_symbols::CONVERTER_VERSION,
                source_stamp(request.symbols, job)?,
                source_stamp(&request.cache.join("symbols/isf/windows"), job)?
            ))
        };
        let current = stamp()?;
        if self.windows_stamp != current || self.windows_symbols.is_empty() {
            self.windows_symbols = crate::windows_symbols::resolve(
                request.symbols,
                image,
                request.cache,
                request.network,
                job,
            )?
            .into_iter()
            .map(std::sync::Arc::new)
            .collect();
            self.windows_stamp = stamp()?;
        } else {
            job.report("复用精确匹配的 Windows ISF");
        }
        crate::windows::analyze_resolved(
            image,
            request,
            dump,
            options,
            precompiled_yara,
            job,
            &self.windows_symbols,
        )
    }
    pub fn analyze(&mut self, request: &Request<'_>, job: &Job) -> Result<Outcome> {
        self.analyze_with_dump(request, None, job)
    }
    pub fn analyze_with_dump(
        &mut self,
        request: &Request<'_>,
        dump: Option<&crate::dump::DumpOptions>,
        job: &Job,
    ) -> Result<Outcome> {
        self.analyze_with_pattern(request, dump, None, job)
    }
    /// As `analyze_with_dump`, with the byte pattern the scan plugins need.
    pub fn analyze_with_pattern(
        &mut self,
        request: &Request<'_>,
        dump: Option<&crate::dump::DumpOptions>,
        pattern: Option<&crate::pattern::Pattern>,
        job: &Job,
    ) -> Result<Outcome> {
        let yara = pattern
            .filter(|_| request.plugin.is_yara_scan())
            .map(|pattern| crate::yara::YaraSpec::Pattern(Box::new(pattern.clone())));
        self.analyze_linux_options(
            request,
            dump,
            pattern,
            yara.as_ref(),
            &crate::analysis::Options::default(),
            job,
        )
    }
    pub(crate) fn analyze_linux_options(
        &mut self,
        request: &Request<'_>,
        dump: Option<&crate::dump::DumpOptions>,
        pattern: Option<&crate::pattern::Pattern>,
        precompiled_yara: Option<&crate::yara::YaraSpec>,
        options: &crate::analysis::Options,
        job: &Job,
    ) -> Result<Outcome> {
        let yara_spec = if request.plugin.is_yara_scan() {
            Some(precompiled_yara.context("YARA 扫描缺少预编译的规则或字节模式")?)
        } else {
            None
        };
        if let Some(dump) = dump {
            dump.validate(request.plugin)?;
        } else {
            ensure!(
                !request.plugin.is_dump(),
                "Dump 插件需要 --pid、--dump-dir；memdump 还需要 --start、--end"
            );
        }
        job.check()?;
        let image = if request.plugin == Plugin::Banners && request.use_cache {
            self.identify_image(request.image, request.cache, job)?
        } else {
            self.prepare_image(request.image, request.cache, job)?
        };
        if request.plugin.is_windows() {
            return self.analyze_windows(
                &image,
                request,
                dump,
                &crate::analysis::Options::default(),
                precompiled_yara,
                job,
            );
        }

        if request.plugin == Plugin::Banners {
            if image.digest.is_empty() {
                return Ok(Outcome::Ready(banner_result(&image, job)?));
            }
            let key = store::key(&image.digest, "no-isf", Plugin::Banners.name());
            if request.use_cache
                && let Some(result) = store::load(request.cache, &key)
            {
                job.mark_cached();
                let owner = store::Owner::new(&image.digest, request.image);
                store::adopt(request.cache, &key, &owner, &result, job);
                return Ok(Outcome::Ready(result));
            }
            let result = banner_result(&image, job)?;
            if request.use_cache {
                store::save_any(
                    request.cache,
                    &key,
                    &store::Owner::new(&image.digest, request.image),
                    &result,
                    job,
                )?;
            }
            return Ok(Outcome::Ready(result));
        }
        if request.plugin == Plugin::LinuxYarascan {
            let spec = yara_spec.context("linux.yarascan 缺少预编译的规则或字节模式")?;
            let identity = format!("{}:{}", request.plugin.name(), spec.cache_identity());
            let key = store::key(&image.digest, "no-isf", &identity);
            if request.use_cache
                && !image.digest.is_empty()
                && let Some(result) = store::load(request.cache, &key)
            {
                job.mark_cached();
                let owner = store::Owner::new(&image.digest, request.image);
                store::adopt(request.cache, &key, &owner, &result, job);
                return Ok(Outcome::Ready(result));
            }
            let mut result = crate::yara::physical_results(&image, request.plugin, spec, job)?;
            spec.annotate_library_result(&mut result, job)?;
            image.apply_container_diagnostics(&mut result);
            if request.use_cache && !image.digest.is_empty() {
                store::save_any(
                    request.cache,
                    &key,
                    &store::Owner::new(&image.digest, request.image),
                    &result,
                    job,
                )?;
            }
            return Ok(Outcome::Ready(result));
        }
        let symbols_stamp = || -> Result<String> {
            Ok(format!(
                "{}\n{}",
                source_stamp(request.symbols, job)?,
                source_stamp(&request.cache.join("symbols/isf"), job)?
            ))
        };
        let stamp = symbols_stamp()?;
        if self.symbol_stamp != stamp || self.symbols.is_empty() {
            self.symbols =
                symbols::resolve(request.symbols, &image, request.cache, request.network, job)?
                    .into_iter()
                    .map(std::sync::Arc::new)
                    .collect();
            // Resolving may download a new ISF; record the resulting cache state.
            self.symbol_stamp = symbols_stamp()?;
            self.roots.clear();
        } else {
            job.report("复用镜像摘要和符号匹配；无需重新扫描");
        }
        let symbol = if let Some(choice) = request.choice {
            self.symbols
                .iter()
                .find(|s| s.label == choice)
                .context("指定符号不在完整 banner 匹配候选中")?
                .clone()
        } else {
            if self.symbols.len() > 1 {
                return Ok(Outcome::Choose(
                    self.symbols.iter().map(|s| s.label.clone()).collect(),
                ));
            }
            self.symbols.at(0)?.clone()
        };
        let identity = if let Some(spec) = &yara_spec {
            if request.plugin == Plugin::Vmayarascan {
                let pids: std::collections::BTreeSet<u32> =
                    options.pids.iter().copied().chain(options.pid).collect();
                if pids.is_empty() {
                    format!("{}:{}", request.plugin.name(), spec.cache_identity())
                } else {
                    format!(
                        "{}:{}:pids={pids:?}",
                        request.plugin.name(),
                        spec.cache_identity()
                    )
                }
            } else {
                format!("{}:{}", request.plugin.name(), spec.cache_identity())
            }
        } else {
            match pattern {
                Some(pattern) => format!("{}:{}", request.plugin.name(), pattern.source()),
                None if request.plugin == Plugin::PsCallStack => format!(
                    "{}:pid={:?}:pids={:?}:unresolved={}",
                    request.plugin.name(),
                    options.pid,
                    options.pids,
                    options.unresolved
                ),
                None if request.plugin == Plugin::VmaRegExScan => format!(
                    "{}:pattern={:?}:pids={:?}:pid={:?}:maxsize={}",
                    request.plugin.name(),
                    options.pattern,
                    options.pids,
                    options.pid,
                    options.maxsize.unwrap_or(128)
                ),
                None if matches!(request.plugin, Plugin::LinuxPslist | Plugin::LinuxPstree) => {
                    format!(
                        "{}:threads={}:decorate={}:pid={:?}:pids={:?}",
                        request.plugin.name(),
                        options.include_threads,
                        options.decorate_comm,
                        options.pid,
                        options.pids
                    )
                }
                None if request.plugin == Plugin::LinuxMaps => format!(
                    "{}:pid={:?}:pids={:?}:addrs={:?}:maxsize={:?}",
                    request.plugin.name(),
                    options.pid,
                    options.pids,
                    options.vma_addresses,
                    options.maxsize
                ),
                None if request.plugin == Plugin::LinuxLsof => format!(
                    "{}:pid={:?}:pids={:?}:files_only={}",
                    request.plugin.name(),
                    options.pid,
                    options.pids,
                    options.files_only
                ),
                None if request.plugin == Plugin::LinuxSockstat => format!(
                    "{}:pid={:?}:pids={:?}:netns={:?}",
                    request.plugin.name(),
                    options.pid,
                    options.pids,
                    options.netns
                ),
                None if request.plugin == Plugin::LinuxMalfind => format!(
                    "{}:pid={:?}:pids={:?}:hexdump={:?}:dirty={}:maxsize={:?}",
                    request.plugin.name(),
                    options.pid,
                    options.pids,
                    options.hexdump_size,
                    options.show_all_dirty_pages,
                    options.maxsize
                ),
                None if request.plugin == Plugin::LinuxMountinfo => format!(
                    "{}:pid={:?}:pids={:?}:mntns={:?}:fmt={}",
                    request.plugin.name(),
                    options.pid,
                    options.pids,
                    options.mntns,
                    options.mount_format
                ),
                None if matches!(
                    request.plugin,
                    Plugin::LinuxPagecacheFiles
                        | Plugin::LinuxPagecacheInodePages
                        | Plugin::LinuxPagecacheRecoverFs
                ) =>
                {
                    format!(
                        "{}:types={:?}:find={:?}:tmpfs={}:archive={}",
                        request.plugin.name(),
                        options.file_types,
                        options.find,
                        options.tmpfs_only,
                        options.archive
                    )
                }
                None if request.plugin == Plugin::LinuxTimeliner => format!(
                    "{}:filter={:?}",
                    request.plugin.name(),
                    options.plugin_filter
                ),
                None if matches!(
                    request.plugin,
                    Plugin::LinuxCapabilities
                        | Plugin::LinuxEnvars
                        | Plugin::LinuxPsaux
                        | Plugin::LinuxBash
                        | Plugin::LinuxElfs
                        | Plugin::LinuxLibraryList
                        | Plugin::LinuxContainers
                        | Plugin::ProcessSpoofing
                ) =>
                {
                    format!(
                        "{}:pid={:?}:pids={:?}",
                        request.plugin.name(),
                        options.pid,
                        options.pids
                    )
                }
                None if request.plugin == Plugin::Pidhashtable => format!(
                    "{}:decorate_comm={}",
                    request.plugin.name(),
                    options.decorate_comm
                ),
                None if request.plugin == Plugin::Modxview => format!(
                    "{}:plain_taints={}",
                    request.plugin.name(),
                    options.plain_taints
                ),
                None if request.plugin == Plugin::Kallsyms => {
                    format!("{}:{:?}", request.plugin.name(), options.kallsyms)
                }
                None if request.plugin == Plugin::LinuxSockscan => format!(
                    "{}:host_af_inet6={}",
                    request.plugin.name(),
                    super::socket_fields::REFERENCE_INET6_FAMILY
                ),
                None => request.plugin.name().to_string(),
            }
        };
        let key = store::key(&image.digest, &symbol.digest, &identity);
        if dump.is_none()
            && !request.plugin.is_dump()
            && request.use_cache
            && let Some(mut result) = store::load(request.cache, &key)
                .or_else(|| store::load_partial(request.cache, &key))
        {
            job.check()?;
            let owner = store::Owner::new(&image.digest, request.image);
            store::adopt(request.cache, &key, &owner, &result, job);
            result.symbol = symbol.label.clone();
            job.mark_cached();
            job.report(crate::store::cache_message(&result));
            return Ok(Outcome::Ready(result));
        }
        let root = if let Some(root) = self.roots.get(&symbol.digest) {
            *root
        } else {
            job.report("验证内核页表和完整 banner");
            let root = discover(&image, &symbol, job)?;
            self.roots.insert(symbol.digest.clone(), root);
            root
        };
        let engine = Linux {
            vm: super::discover::kernel_vm(&image, &symbol, root),
            isf: &symbol,
        };
        if request.plugin.is_linux_mapping_export()
            && let Some(dump) = dump
        {
            crate::dump::directory(&dump.directory)?;
        }
        let mut result = if request.plugin == Plugin::Lsmod && dump.is_some() {
            engine.lsmod_with_dump(dump.context("Lsmod 导出需要目录")?, job)?
        } else if matches!(request.plugin, Plugin::CheckModules | Plugin::HiddenModules)
            && dump.is_some()
        {
            engine.module_view_with_dump(request.plugin, dump.context("模块导出需要目录")?, job)?
        } else if request.plugin == Plugin::LinuxMaps {
            engine.linux_maps(options, dump, job)?
        } else if request.plugin == Plugin::LinuxMalfind {
            engine.linux_malfind(options, dump, job)?
        } else if request.plugin == Plugin::LinuxElfs {
            engine.linux_elfs(options, dump, job)?
        } else if request.plugin == Plugin::LinuxPslist {
            engine.process_details_with_options(options, dump, job)?
        } else if request.plugin == Plugin::LinuxTimeliner {
            engine.linux_timeliner(options, dump, job)?
        } else if request.plugin == Plugin::LinuxPagecacheInodePages {
            engine.linux_pagecache_inode_pages(options, dump, job)?
        } else if request.plugin == Plugin::LinuxPagecacheRecoverFs {
            engine.linux_pagecache_recover_fs(options, dump, job)?
        } else if dump.is_some() || request.plugin.is_dump() {
            engine.run_dump(request.plugin, dump.context("Dump 插件需要转储参数")?, job)?
        } else if request.plugin == Plugin::PsCallStack {
            engine.ps_callstack(options, job)?
        } else if request.plugin == Plugin::VmaRegExScan {
            engine.vma_regex_scan(options, job)?
        } else if request.plugin == Plugin::Vmayarascan {
            engine.vma_yara_scan(
                yara_spec.context("linux.vmayarascan 缺少预编译的规则或字节模式")?,
                options,
                job,
            )?
        } else if request.plugin == Plugin::ProcessSpoofing {
            engine.process_spoofing_with_options(options, job)?
        } else if request.plugin == Plugin::Kallsyms {
            engine.kallsyms(options.kallsyms, job)?
        } else if request.plugin == Plugin::Modxview {
            engine.modxview(options.plain_taints, job)?
        } else if request.plugin == Plugin::Pidhashtable {
            let mut r = engine.result(Plugin::Pidhashtable);
            engine.pidhashtable_with_options(&mut r, options.decorate_comm, job)?;
            r
        } else if request.plugin == Plugin::LinuxPstree {
            engine.pstree(options, job)?
        } else if request.plugin == Plugin::LinuxLsof {
            engine.linux_lsof(options, job)?
        } else if request.plugin == Plugin::LinuxSockstat {
            engine.linux_sockstat(options, job)?
        } else if request.plugin == Plugin::LinuxKmsg {
            engine.kmsg(job)?
        } else if request.plugin == Plugin::LinuxMountinfo {
            engine.linux_mountinfo(options, job)?
        } else if request.plugin == Plugin::LinuxContainers {
            engine.linux_containers(options, job)?
        } else if request.plugin == Plugin::LinuxPagecacheFiles {
            engine.linux_pagecache_files(options, job)?
        } else if request.plugin == Plugin::LinuxBash {
            engine.linux_bash(options, job)?
        } else if request.plugin == Plugin::LinuxLibraryList {
            engine.linux_library_list(options, job)?
        } else if request.plugin == Plugin::LinuxIpAddr {
            engine.linux_ip_addr(job)?
        } else if request.plugin == Plugin::LinuxIpLink {
            engine.linux_ip_link(job)?
        } else if request.plugin == Plugin::LinuxCapabilities {
            engine.capabilities(options, job)?
        } else if request.plugin == Plugin::LinuxEnvars {
            engine.envars(options, job)?
        } else if request.plugin == Plugin::LinuxPsaux {
            engine.psaux(options, job)?
        } else {
            engine.run(request.plugin, job)?
        };
        if let Some(spec) = yara_spec {
            spec.annotate_library_result(&mut result, job)?;
        }
        image.apply_container_diagnostics(&mut result);
        job.check()?;
        if request.use_cache && dump.is_none() && !request.plugin.is_dump() {
            store::save_any(
                request.cache,
                &key,
                &store::Owner::new(&image.digest, request.image),
                &result,
                job,
            )?;
        }
        Ok(Outcome::Ready(result))
    }
}
