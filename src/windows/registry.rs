use super::*;
use crate::bytes::Row as _;
impl Windows<'_> {
    pub(super) fn registry(&self, p: Plugin, options: &Options, job: &Job) -> Result<Results> {
        let mut r = self.result(p);
        let (hives, diagnostics) = self.list_partial(
            self.symbol("CmpHiveListHead")?,
            self.vm.isf.offset("_CMHIVE", "HiveList")?,
            job,
        )?;
        r.complete = diagnostics.is_empty();
        r.diagnostics = diagnostics;
        if p == Plugin::WinHivelist {
            for h in hives {
                job.check()?;
                let mut path = String::new();
                for field in ["FileFullPath", "FileUserName", "HiveRootPath"] {
                    if self.vm.isf.field("_CMHIVE", field).is_err() {
                        continue;
                    }
                    match self.vm.unicode(self.field(h, "_CMHIVE", field)?) {
                        Ok(name) if !name.is_empty() => {
                            path = name;
                            break;
                        }
                        Ok(_) => {}
                        Err(e) => Self::issue(&mut r, format!("{h:#x} {field}"), e),
                    }
                }
                if let Some(needle) = options.name_filter.as_deref().filter(|s| !s.is_empty()) {
                    let matched = if options.ignore_case {
                        path.to_ascii_lowercase()
                            .contains(&needle.to_ascii_lowercase())
                    } else {
                        path.contains(needle)
                    };
                    if !matched {
                        continue;
                    }
                }
                r.rows.push(vec![hex(h), path]);
            }
            return Ok(r);
        }
        if let Some(hive) = options.hive {
            ensure!(hives.contains(&hive), "hive 不在已验证列表中");
            self.printkey_in_hive(hive, &options.key, options.recurse, &mut r, job)?;
            return Ok(r);
        }
        // 未指定 --hive 时自动遍历所有已验证 hive：
        // 指定 --key 时在各 hive 中查找，单 hive 键不存在跳过；读取损坏 hive 记诊断。
        for hive in hives {
            job.check()?;
            if r.rows.len() >= MAX_OBJECTS {
                Self::issue(
                    &mut r,
                    format!("hive {hive:#x}"),
                    format!("全 hive 查询达到 {MAX_OBJECTS} 行上限"),
                );
                break;
            }
            match self.printkey_in_hive(hive, &options.key, options.recurse, &mut r, job) {
                Ok(()) => {}
                Err(e) => {
                    job.check()?;
                    let msg = format!("{e:#}");
                    if !options.key.is_empty() && msg.starts_with("注册表键不存在:") {
                        continue;
                    }
                    Self::issue(&mut r, format!("hive {hive:#x}"), msg);
                }
            }
        }
        Ok(r)
    }

    fn printkey_in_hive(
        &self,
        hive: u64,
        key: &str,
        recurse: bool,
        r: &mut Results,
        job: &Job,
    ) -> Result<()> {
        let hhive = self.field(hive, "_CMHIVE", "Hive")?;
        let base_root = self.registry_root(hhive)?;
        let root_cell = if key.is_empty() {
            base_root
        } else {
            let mut probe = self.result(Plugin::WinPrintkey);
            let res = self.registry_index_partial(hhive, base_root, key, job, &mut probe, false);
            if !probe.complete {
                r.complete = false;
                for diag in probe.diagnostics {
                    r.diagnostics.push(format!("hive {hive:#x}: {diag}"));
                }
            }
            res?
        };
        if !recurse {
            self.emit_printkey_node(hive, hhive, key, root_cell, r, job)?;
            return Ok(());
        }
        const MAX_RECURSE_DEPTH: usize = 64;
        let mut seen = HashSet::new();
        let mut stack = vec![(key.to_owned(), root_cell, 0usize)];
        while let Some((key_path, cell, depth)) = stack.pop() {
            job.check()?;
            if !seen.insert(cell) {
                Self::issue(
                    r,
                    format!("hive {hive:#x} cell {cell:#x}"),
                    "检测到子键循环，已跳过",
                );
                continue;
            }
            if r.rows.len() >= MAX_OBJECTS {
                Self::issue(
                    r,
                    format!("hive {hive:#x}"),
                    format!("递归遍历达到 {MAX_OBJECTS} 行上限"),
                );
                break;
            }
            match self.emit_printkey_node(hive, hhive, &key_path, cell, r, job) {
                Ok(children) => {
                    if depth >= MAX_RECURSE_DEPTH {
                        if !children.is_empty() {
                            Self::issue(
                                r,
                                format!("hive {hive:#x} {key_path}"),
                                format!("递归深度超过 {MAX_RECURSE_DEPTH} 层上限"),
                            );
                        }
                        continue;
                    }
                    for (child_name, child_cell) in children.into_iter().rev() {
                        let next_path = if key_path.is_empty() {
                            child_name
                        } else {
                            format!("{key_path}\\{child_name}")
                        };
                        stack.push((next_path, child_cell, depth + 1));
                    }
                }
                Err(e) => {
                    job.check()?;
                    Self::issue(r, format!("hive {hive:#x} {key_path}"), e);
                }
            }
        }
        Ok(())
    }

    fn emit_printkey_node(
        &self,
        hive: u64,
        hhive: u64,
        key_path: &str,
        cell: u32,
        r: &mut Results,
        job: &Job,
    ) -> Result<Vec<(String, u32)>> {
        let node = self.cell(hhive, cell)?;
        ensure!(node.at(..2)? == b"nk", "非注册表键节点");
        let name = self.key_name(&node)?;
        let time = objects::physical_number(self.vm.isf, &node, "_CM_KEY_NODE", "LastWriteTime")?;
        r.rows.push(vec![
            hex(hive),
            key_path.to_owned(),
            "Key".into(),
            name,
            String::new(),
            String::new(),
            filetime(time),
        ]);
        let mut children = Vec::new();
        for child in self.subkeys(hhive, &node, job)? {
            job.check()?;
            let read = (|| -> Result<(String, Vec<String>)> {
                let n = self.cell(hhive, child)?;
                let child_name = self.key_name(&n)?;
                let row = vec![
                    hex(hive),
                    key_path.to_owned(),
                    "SubKey".into(),
                    child_name.clone(),
                    String::new(),
                    String::new(),
                    filetime(objects::physical_number(
                        self.vm.isf,
                        &n,
                        "_CM_KEY_NODE",
                        "LastWriteTime",
                    )?),
                ];
                Ok((child_name, row))
            })();
            match read {
                Ok((child_name, row)) => {
                    r.rows.push(row);
                    children.push((child_name, child));
                }
                Err(e) => Self::issue(r, format!("hive {hive:#x} cell {child:#x}"), e),
            }
        }
        let list_offset = usize::try_from(self.vm.isf.offset("_CM_KEY_NODE", "ValueList")?)?;
        let list = node.get(list_offset..).context("注册表 ValueList 截断")?;
        let count = objects::physical_number(self.vm.isf, list, "_CHILD_LIST", "Count")?;
        let index = u32::try_from(objects::physical_number(
            self.vm.isf,
            list,
            "_CHILD_LIST",
            "List",
        )?)?;
        ensure!(count <= MAX_OBJECTS as u64, "注册表值超限");
        if count > 0 {
            let indices = self.cell(hhive, index)?;
            ensure!(
                usize::try_from(count)? * 4 <= indices.len(),
                "注册表值列表截断"
            );
            for chunk in indices.at(..usize::try_from(count)? * 4)?.chunks_exact(4) {
                job.check()?;
                let index = u32::from_le_bytes(chunk.try_into()?);
                let read = self.value(hhive, index, job).map(|(name, ty, data)| {
                    vec![
                        hex(hive),
                        key_path.to_owned(),
                        "Value".into(),
                        name,
                        ty,
                        data,
                        filetime(time),
                    ]
                });
                match read {
                    Ok(row) => r.rows.push(row),
                    Err(e) => Self::issue(r, format!("hive {hive:#x} value {index:#x}"), e),
                }
            }
        }
        Ok(children)
    }

    /// Reconstruct and atomically export Windows registry hives (`windows.hivelist --dump-dir`).
    pub(super) fn dump_hives(
        &self,
        dump: &DumpOptions,
        options: &Options,
        job: &Job,
    ) -> Result<Results> {
        use sha2::{Digest, Sha256};
        use std::io::Write;
        crate::dump::directory(&dump.directory)?;
        let mut r = self.registry(Plugin::WinHivelist, options, job)?;
        let targets: Vec<(u64, String)> = r
            .rows
            .iter()
            .filter_map(|row| {
                let addr = u64::from_str_radix(row.cell(0).trim_start_matches("0x"), 16).ok()?;
                Some((addr, row.cell(1).to_owned()))
            })
            .filter(|(addr, _)| dump.start.is_none_or(|want| *addr == want))
            .collect();
        if let Some(want) = dump.start {
            ensure!(
                !targets.is_empty(),
                "指定的 hive {want:#x} 不在筛选后的已验证列表中"
            );
        }
        let mut total_written = 0u64;
        let mut manifest = Vec::new();
        for (hive, path_label) in targets {
            job.check()?;
            let exported = (|| -> Result<serde_json::Value> {
                let hhive = self.field(hive, "_CMHIVE", "Hive")?;
                let storage0 = self.field(hhive, "_HHIVE", "Storage")?;
                let length = self.number(storage0, "_DUAL", "Length")?;
                let total_size = 4096u64.checked_add(length).context("hive 长度溢出")?;
                ensure!(
                    total_written
                        .checked_add(total_size)
                        .is_some_and(|n| n <= crate::dump::MAX_DUMP_BYTES),
                    "hive 导出累计超过 256 MiB 上限"
                );
                let mut tmp = tempfile::NamedTempFile::new_in(&dump.directory)?;
                let mut hash = Sha256::new();
                let mut missing_pages = 0u64;

                let mut base_block = [0u8; 4096];
                let base_ptr = self.number(hhive, "_HHIVE", "BaseBlock").unwrap_or(0);
                if base_ptr == 0 || self.vm.read(base_ptr, &mut base_block).is_err() {
                    missing_pages += 1;
                    Self::issue(
                        &mut r,
                        format!("hive {hive:#x} BaseBlock"),
                        "BaseBlock 不可读，已补零写出",
                    );
                }
                tmp.write_all(&base_block)?;
                hash.update(base_block);

                let mut offset = 0u64;
                let mut page = [0u8; 4096];
                while offset < length {
                    job.check()?;
                    let chunk = usize::try_from((length - offset).min(4096))?;
                    let index = u32::try_from(offset).context("hive 偏移超过 32 位范围")?;
                    let ok = self
                        .cell_address(hhive, index)
                        .and_then(|addr| self.vm.read(addr, page.at_mut(..chunk)?))
                        .is_ok();
                    if !ok {
                        page.at_mut(..chunk)?.fill(0);
                        missing_pages += 1;
                    }
                    tmp.write_all(page.at(..chunk)?)?;
                    hash.update(page.at(..chunk)?);
                    offset += chunk as u64;
                }
                if missing_pages > 0 {
                    Self::issue(
                        &mut r,
                        format!("hive {hive:#x}"),
                        format!("共 {missing_pages} 个 hive 页不可读，已补零写出"),
                    );
                }
                job.check()?;
                tmp.as_file().sync_all()?;
                let raw_name = path_label
                    .rsplit(['\\', '/'])
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("unnamed");
                let safe_name: String = raw_name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                            c
                        } else {
                            '_'
                        }
                    })
                    .take(48)
                    .collect();
                let filename = format!("registry.{safe_name}.{hive:#x}.hive");
                let target = dump.directory.join(&filename);
                tmp.persist_noclobber(&target).map_err(|e| e.error)?;
                total_written += total_size;
                let sha256 = format!("{:x}", hash.finalize());
                Ok(serde_json::json!({
                    "hive": hex(hive),
                    "path": path_label,
                    "file": filename,
                    "size": total_size,
                    "sha256": sha256,
                    "missing_pages": missing_pages,
                }))
            })();
            match exported {
                Ok(entry) => manifest.push(entry),
                Err(e) => {
                    job.check()?;
                    Self::issue(&mut r, format!("hive {hive:#x} 导出"), e);
                }
            }
        }
        if let Some(identity) = r.kernel_identity.as_object_mut() {
            identity.insert("dumped_hives".into(), serde_json::Value::Array(manifest));
        }
        Ok(r)
    }
    pub(super) fn autoruns(&self, options: &Options, job: &Job) -> Result<Results> {
        let mut result = self.result(Plugin::WinAutoruns);
        let hives = self.registry(Plugin::WinHivelist, &Options::default(), job)?;
        result.complete = hives.complete;
        result.diagnostics = hives.diagnostics;
        if let Some(selected) = options.hive {
            ensure!(
                hives.rows.iter().any(|row| u64::from_str_radix(
                    row.cell(0).trim_start_matches("0x"),
                    16
                )
                .ok()
                    == Some(selected)),
                "hive 不在已验证列表中"
            );
        }
        let collect_node_values = |hive: u64,
                                   hhive: u64,
                                   key: &str,
                                   node: &[u8],
                                   filter: Option<&[&str]>,
                                   result: &mut Results|
         -> Result<()> {
            ensure!(node.at(..2)? == b"nk", "非注册表键节点");
            let time =
                objects::physical_number(self.vm.isf, node, "_CM_KEY_NODE", "LastWriteTime")?;
            let list_offset = usize::try_from(self.vm.isf.offset("_CM_KEY_NODE", "ValueList")?)?;
            let list = node.get(list_offset..).context("注册表 ValueList 截断")?;
            let count = objects::physical_number(self.vm.isf, list, "_CHILD_LIST", "Count")?;
            let index = u32::try_from(objects::physical_number(
                self.vm.isf,
                list,
                "_CHILD_LIST",
                "List",
            )?)?;
            ensure!(count <= MAX_OBJECTS as u64, "注册表值超限");
            if count == 0 {
                return Ok(());
            }
            let indices = self.cell(hhive, index)?;
            ensure!(
                usize::try_from(count)? * 4 <= indices.len(),
                "注册表值列表截断"
            );
            let hive_hex = hex(hive);
            let stamp = filetime(time);
            for chunk in indices.at(..usize::try_from(count)? * 4)?.chunks_exact(4) {
                job.check()?;
                let value_index = u32::from_le_bytes(chunk.try_into()?);
                match self.value(hhive, value_index, job) {
                    Ok((name, ty, data)) => {
                        if let Some(allowed) = filter {
                            let lower = name.to_ascii_lowercase();
                            if !allowed.contains(&lower.as_str()) {
                                continue;
                            }
                        }
                        result.rows.push(vec![
                            hive_hex.clone(),
                            key.to_owned(),
                            "Value".into(),
                            name,
                            ty,
                            data,
                            stamp.clone(),
                        ]);
                    }
                    Err(e) => {
                        Self::issue(result, format!("hive {hive:#x} value {value_index:#x}"), e)
                    }
                }
            }
            Ok(())
        };
        let collect_direct_key = |hive: u64,
                                  hhive: u64,
                                  key: &str,
                                  filter: Option<&[&str]>,
                                  result: &mut Results|
         -> Result<()> {
            let read = (|| -> Result<()> {
                let cell = self.registry_index(hhive, key, job)?;
                let node = self.cell(hhive, cell)?;
                collect_node_values(hive, hhive, key, &node, filter, result)
            })();
            if let Err(e) = read {
                job.check()?;
                if !e.to_string().starts_with("注册表键不存在:") {
                    Self::issue(result, format!("hive {hive:#x} {key}"), format!("{e:#}"));
                }
            }
            Ok(())
        };
        let collect_subkey_tree = |hive: u64,
                                   hhive: u64,
                                   parent_key: &str,
                                   filter: &[&str],
                                   result: &mut Results|
         -> Result<()> {
            let parent_node = match self
                .registry_index(hhive, parent_key, job)
                .and_then(|cell| self.cell(hhive, cell))
            {
                Ok(node) => node,
                Err(e) => {
                    job.check()?;
                    if !e.to_string().starts_with("注册表键不存在:") {
                        Self::issue(
                            result,
                            format!("hive {hive:#x} {parent_key}"),
                            format!("{e:#}"),
                        );
                    }
                    return Ok(());
                }
            };
            if parent_node.get(..2) != Some(b"nk") {
                Self::issue(
                    result,
                    format!("hive {hive:#x} {parent_key}"),
                    "非注册表键节点",
                );
                return Ok(());
            }
            let children = match self.subkeys(hhive, &parent_node, job) {
                Ok(children) => children,
                Err(e) => {
                    job.check()?;
                    Self::issue(
                        result,
                        format!("hive {hive:#x} {parent_key}"),
                        format!("{e:#}"),
                    );
                    return Ok(());
                }
            };
            // Read each subkey cell once instead of re-resolving every child from root.
            let mut entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(children.len());
            let mut counts: std::collections::HashMap<String, usize> =
                std::collections::HashMap::with_capacity(children.len());
            for child in children {
                job.check()?;
                match self
                    .cell(hhive, child)
                    .and_then(|node| Ok((self.key_name(&node)?, node)))
                {
                    Ok((name, node)) => {
                        *counts.entry(name.to_ascii_lowercase()).or_default() += 1;
                        entries.push((name, node));
                    }
                    Err(e) => Self::issue(result, format!("hive {hive:#x} cell {child:#x}"), e),
                }
            }
            for (name, node) in entries {
                job.check()?;
                let full_key = format!("{parent_key}\\{name}");
                if counts.get(&name.to_ascii_lowercase()).copied().unwrap_or(0) > 1 {
                    Self::issue(
                        result,
                        format!("hive {hive:#x} {full_key}"),
                        "注册表键名称歧义",
                    );
                    continue;
                }
                if let Err(e) =
                    collect_node_values(hive, hhive, &full_key, &node, Some(filter), result)
                {
                    job.check()?;
                    Self::issue(
                        result,
                        format!("hive {hive:#x} {full_key}"),
                        format!("{e:#}"),
                    );
                }
            }
            Ok(())
        };
        for hive in hives.rows {
            job.check()?;
            let address = u64::from_str_radix(hive.at(0)?.trim_start_matches("0x"), 16)?;
            if options.hive.is_some_and(|selected| selected != address) {
                continue;
            }
            let hhive = self.field(address, "_CMHIVE", "Hive")?;
            let lower = hive.at(1)?.to_ascii_lowercase();
            if lower.ends_with("software") || lower.ends_with("ntuser.dat") {
                for prefix in [
                    "Microsoft\\Windows\\CurrentVersion",
                    "Wow6432Node\\Microsoft\\Windows\\CurrentVersion",
                ] {
                    for suffix in ["Run", "RunOnce"] {
                        let key = format!("{prefix}\\{suffix}");
                        collect_direct_key(address, hhive, &key, None, &mut result)?;
                    }
                }
                if lower.ends_with("software") {
                    collect_direct_key(
                        address,
                        hhive,
                        "Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                        Some(&["shell", "userinit", "taskman"]),
                        &mut result,
                    )?;
                    collect_subkey_tree(
                        address,
                        hhive,
                        "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
                        &["debugger", "globalflag", "verifierdlls"],
                        &mut result,
                    )?;
                }
            } else if lower.ends_with("system") {
                let mut select = self.result(Plugin::WinPrintkey);
                collect_direct_key(address, hhive, "Select", None, &mut select)?;
                if !select.complete {
                    result.complete = false;
                    result.diagnostics.extend(select.diagnostics);
                }
                if !select.rows.is_empty() {
                    let current = select.rows.iter().find(|row| {
                        row.cell(2) == "Value" && row.cell(3).eq_ignore_ascii_case("Current")
                    });
                    if let Some(current) = current {
                        let n = current
                            .at(5)?
                            .parse::<u32>()
                            .context("Select.Current 不是 DWORD")?;
                        ensure!((1..=999).contains(&n), "Select.Current 越界");
                        let services = format!("ControlSet{n:03}\\Services");
                        collect_subkey_tree(
                            address,
                            hhive,
                            &services,
                            &["imagepath", "start", "type", "objectname"],
                            &mut result,
                        )?;
                    } else {
                        Self::issue(&mut result, hex(address), "SYSTEM hive 缺少 Select.Current");
                    }
                }
            }
        }
        result.diagnostics.sort();
        result.diagnostics.dedup();
        *result.kernel_identity.key_mut("coverage")? = serde_json::json!(
            "Run/RunOnce, Winlogon, IFEO, current ControlSet services; not all persistence mechanisms"
        );
        Ok(result)
    }
    pub(super) fn optional_registry(
        &self,
        hive: u64,
        key: &str,
        job: &Job,
        result: &mut Results,
    ) -> Result<Option<Results>> {
        let query = self.registry(
            Plugin::WinPrintkey,
            &Options {
                hive: Some(hive),
                key: key.into(),
                ..Default::default()
            },
            job,
        );
        match query {
            Ok(query) => {
                if !query.complete {
                    result.complete = false;
                    result.diagnostics.extend(query.diagnostics.clone());
                }
                Ok(Some(query))
            }
            Err(e) => {
                job.check()?;
                if !e.to_string().starts_with("注册表键不存在:") {
                    Self::issue(result, format!("hive {hive:#x} {key}"), format!("{e:#}"));
                }
                Ok(None)
            }
        }
    }
    fn cell_address(&self, hive: u64, index: u32) -> Result<u64> {
        ensure!(index != u32::MAX, "无效 hive cell");
        let storage = (index >> 31) as u64;
        let index = u64::from(index & 0x7fff_ffff);
        let dual_size = self.vm.isf.data.key("user_types")["_DUAL"]
            .key("size")
            .as_u64()
            .context("缺少 _DUAL")?;
        let dual = add(self.field(hive, "_HHIVE", "Storage")?, storage * dual_size)?;
        ensure!(
            index < self.number(dual, "_DUAL", "Length")?,
            "hive cell 越界"
        );
        let directory = self.number(dual, "_DUAL", "Map")?;
        let table = self.vm.pointer(add(
            self.field(directory, "_HMAP_DIRECTORY", "Directory")?,
            (index >> 21) * self.vm.pointer_size() as u64,
        )?)?;
        ensure!(table != 0, "hive 映射表缺失");
        let entry_size = self.vm.isf.data.key("user_types")["_HMAP_ENTRY"]
            .key("size")
            .as_u64()
            .context("缺少 _HMAP_ENTRY")?;
        let entry = add(
            self.field(table, "_HMAP_TABLE", "Table")?,
            ((index >> 12) & 511) * entry_size,
        )?;
        let block = if self
            .vm
            .isf
            .layout("_HMAP_ENTRY", "PermanentBinAddress")
            .is_ok()
        {
            add(
                self.number(entry, "_HMAP_ENTRY", "PermanentBinAddress")? & !15,
                self.number(entry, "_HMAP_ENTRY", "BlockOffset")?,
            )?
        } else {
            self.number(entry, "_HMAP_ENTRY", "BlockAddress")? & !15
        };
        add(block, index & 4095)
    }
    pub(super) fn cell(&self, hive: u64, index: u32) -> Result<Vec<u8>> {
        let address = self.cell_address(hive, index)?;
        let length = u32::try_from(self.vm.uint(address, 4)?)? as i32;
        ensure!(
            length < 0,
            "hive cell 未分配 index={index:#x} address={address:#x} length={length}"
        );
        let length = length.unsigned_abs() as usize;
        ensure!((8..=1024 * 1024).contains(&length), "hive cell 大小无效");
        let mut out = vec![0; length - 4];
        let mut copied = 0;
        while copied < out.len() {
            let cell_index = index
                .checked_add(4)
                .and_then(|i| i.checked_add(u32::try_from(copied).ok()?))
                .context("hive cell 索引溢出")?;
            ensure!(cell_index >> 31 == index >> 31, "hive cell 跨存储边界");
            let count = (4096 - (cell_index as usize & 4095)).min(out.len() - copied);
            let target = if copied == 0 && (cell_index >> 12) == (index >> 12) {
                add(address, 4)?
            } else {
                self.cell_address(hive, cell_index)?
            };
            self.vm.read(target, out.at_mut(copied..copied + count)?)?;
            copied += count;
        }
        Ok(out)
    }
    pub(super) fn key_name(&self, node: &[u8]) -> Result<String> {
        ensure!(node.len() >= 2 && node.at(..2)? == b"nk", "无效 nk cell");
        let flags = objects::physical_number(self.vm.isf, node, "_CM_KEY_NODE", "Flags")?;
        let len = usize::try_from(objects::physical_number(
            self.vm.isf,
            node,
            "_CM_KEY_NODE",
            "NameLength",
        )?)?;
        let offset = usize::try_from(self.vm.isf.offset("_CM_KEY_NODE", "Name")?)?;
        decode_name(
            node.get(offset..offset + len).context("键名截断")?,
            flags & 0x20 != 0,
        )
    }
    pub(super) fn subkeys(&self, hive: u64, node: &[u8], job: &Job) -> Result<Vec<u32>> {
        let counts = usize::try_from(self.vm.isf.offset("_CM_KEY_NODE", "SubKeyCounts")?)?;
        let lists = usize::try_from(self.vm.isf.offset("_CM_KEY_NODE", "SubKeyLists")?)?;
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for storage in 0..2 {
            let count = u32::from_le_bytes(
                node.get(counts + storage * 4..counts + storage * 4 + 4)
                    .context("子键计数截断")?
                    .try_into()?,
            );
            if count == 0 {
                continue;
            }
            ensure!(usize::try_from(count)? <= MAX_OBJECTS, "子键超限");
            let index = u32::from_le_bytes(
                node.get(lists + storage * 4..lists + storage * 4 + 4)
                    .context("子键索引截断")?
                    .try_into()?,
            );
            let before = out.len();
            self.subkey_list(hive, index, &mut out, &mut seen, job)?;
            ensure!(out.len() - before == count as usize, "子键计数不一致");
        }
        Ok(out)
    }
    fn subkey_list(
        &self,
        hive: u64,
        index: u32,
        out: &mut Vec<u32>,
        seen: &mut HashSet<u32>,
        job: &Job,
    ) -> Result<()> {
        job.check()?;
        ensure!(
            seen.insert(index) && seen.len() <= MAX_OBJECTS,
            "子键索引循环/超限"
        );
        let cell = self.cell(hive, index)?;
        ensure!(cell.len() >= 4, "子键列表截断");
        let count = u16::from_le_bytes(cell.at(2..4)?.try_into()?) as usize;
        let sig = cell.at(..2)?;
        let width = match sig {
            b"lf" | b"lh" => 8,
            b"li" | b"ri" => 4,
            _ => bail!("未知子键索引类型"),
        };
        ensure!(4 + count * width <= cell.len(), "子键索引越界");
        for chunk in cell.at(4..4 + count * width)?.chunks_exact(width) {
            job.check()?;
            let child = u32::from_le_bytes(chunk.at(..4)?.try_into()?);
            if sig == b"ri" {
                self.subkey_list(hive, child, out, seen, job)?;
            } else {
                out.push(child);
            }
        }
        Ok(())
    }
    /// Read only value metadata: a missing unrelated data page must not
    /// prevent locating a different named value in the same key.
    pub(super) fn value_name(&self, hive: u64, index: u32) -> Result<String> {
        self.value_cell_name(&self.cell(hive, index)?)
    }
    fn value_cell_name(&self, cell: &[u8]) -> Result<String> {
        ensure!(cell.len() >= 2 && cell.at(..2)? == b"vk", "非 vk cell");
        let get = |f| objects::physical_number(self.vm.isf, cell, "_CM_KEY_VALUE", f);
        let len = usize::try_from(get("NameLength")?)?;
        let offset = usize::try_from(self.vm.isf.offset("_CM_KEY_VALUE", "Name")?)?;
        decode_name(
            cell.get(offset..offset + len).context("值名截断")?,
            get("Flags")? & 1 != 0,
        )
    }
    /// 读取 `vk` 值单元的原始字节（名称、类型、数据），供需要二进制数据的
    /// 凭证分析使用；`value` 是它的格式化视图。
    pub(super) fn value_bytes(
        &self,
        hive: u64,
        index: u32,
        job: &Job,
    ) -> Result<(String, u32, Vec<u8>)> {
        let cell = self.cell(hive, index)?;
        let name = self.value_cell_name(&cell)?;
        let get = |f| objects::physical_number(self.vm.isf, &cell, "_CM_KEY_VALUE", f);
        let length = u32::try_from(get("DataLength")?)?;
        let inline = length & 0x8000_0000 != 0;
        let length = (length & 0x7fff_ffff) as usize;
        ensure!(length <= 1024 * 1024, "注册表值超过 1 MiB");
        let bytes = if inline {
            ensure!(length <= 4, "内联值长度无效");
            u32::try_from(get("Data")?)?
                .to_le_bytes()
                .at(..length)?
                .to_vec()
        } else if length == 0 {
            Vec::new()
        } else {
            let data = self.cell(hive, u32::try_from(get("Data")?)?)?;
            if length <= data.len() {
                data.at(..length)?.to_vec()
            } else {
                segmented_value(&data, length, |index| {
                    job.check()?;
                    self.cell(hive, index)
                })?
            }
        };
        let ty = u32::try_from(get("Type")?)?;
        Ok((name, ty, bytes))
    }
    /// 读取 `nk` 键单元的 class 数据（SAM bootkey 片段存放位置）。
    pub(super) fn key_class(&self, hive: u64, key_index: u32) -> Result<Vec<u8>> {
        let node = self.cell(hive, key_index)?;
        ensure!(node.len() >= 2 && node.at(..2)? == b"nk", "非 nk cell");
        let length = usize::try_from(objects::physical_number(
            self.vm.isf,
            &node,
            "_CM_KEY_NODE",
            "ClassLength",
        )?)?;
        if length == 0 {
            return Ok(Vec::new());
        }
        ensure!(length <= 4096, "注册表键 class 超长");
        let class = u32::try_from(objects::physical_number(
            self.vm.isf,
            &node,
            "_CM_KEY_NODE",
            "Class",
        )?)?;
        ensure!(class != 0, "注册表键 class 缺失");
        let data = self.cell(hive, class)?;
        ensure!(length <= data.len(), "注册表键 class 截断");
        Ok(data.at(..length)?.to_vec())
    }
    /// 在父键下按名称（大小写不敏感）查找子键 cell index。
    pub(super) fn subkey_named(
        &self,
        hive: u64,
        parent: u32,
        name: &str,
        job: &Job,
    ) -> Result<u32> {
        let node = self.cell(hive, parent)?;
        for index in self.subkeys(hive, &node, job)? {
            let n = self.cell(hive, index)?;
            if self.key_name(&n)?.eq_ignore_ascii_case(name) {
                return Ok(index);
            }
        }
        bail!("子键不存在: {name}")
    }
    /// 键的 ValueList 索引（cell index 序列）。
    pub(super) fn value_indices(&self, hive: u64, key: u32) -> Result<Vec<u32>> {
        let node = self.cell(hive, key)?;
        let list_offset = usize::try_from(self.vm.isf.offset("_CM_KEY_NODE", "ValueList")?)?;
        let list = node.get(list_offset..).context("注册表 ValueList 截断")?;
        let count = usize::try_from(objects::physical_number(
            self.vm.isf,
            list,
            "_CHILD_LIST",
            "Count",
        )?)?;
        ensure!(count <= MAX_OBJECTS, "注册表值超限");
        if count == 0 {
            return Ok(Vec::new());
        }
        let index = u32::try_from(objects::physical_number(
            self.vm.isf,
            list,
            "_CHILD_LIST",
            "List",
        )?)?;
        let indices = self.cell(hive, index)?;
        ensure!(count * 4 <= indices.len(), "注册表值列表截断");
        Ok(indices
            .at(..count * 4)?
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect())
    }
    /// 键的具名值原始数据（大小写不敏感）。
    pub(super) fn key_value_bytes(
        &self,
        hive: u64,
        key: u32,
        name: &str,
        job: &Job,
    ) -> Result<Option<Vec<u8>>> {
        for index in self.value_indices(hive, key)? {
            job.check()?;
            let (value_name, _, bytes) = self.value_bytes(hive, index, job)?;
            if value_name.eq_ignore_ascii_case(name) {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }
    /// 键的第一个（默认）值原始数据。
    pub(super) fn key_first_value(&self, hive: u64, key: u32, job: &Job) -> Result<Vec<u8>> {
        let indices = self.value_indices(hive, key)?;
        let index = indices.first().context("注册表键没有值")?;
        self.value_bytes(hive, *index, job)
            .map(|(_, _, bytes)| bytes)
    }
    /// 键的全部值（名称、原始数据）。
    pub(super) fn key_values(
        &self,
        hive: u64,
        key: u32,
        job: &Job,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        let mut out = Vec::new();
        for index in self.value_indices(hive, key)? {
            job.check()?;
            let (name, _, bytes) = self.value_bytes(hive, index, job)?;
            out.push((name, bytes));
        }
        Ok(out)
    }
    /// Resolve a named path while preserving diagnostics for unreadable siblings.
    pub(super) fn registry_index_partial(
        &self,
        hive: u64,
        mut cell: u32,
        key: &str,
        job: &Job,
        r: &mut Results,
        case_sensitive: bool,
    ) -> Result<u32> {
        for part in key.split(['\\', '/']).filter(|s| !s.is_empty()) {
            job.check()?;
            let node = self.cell(hive, cell)?;
            let mut found = None;
            for index in self.subkeys(hive, &node, job)? {
                job.check()?;
                let name = self.cell(hive, index).and_then(|n| self.key_name(&n));
                match name {
                    Ok(name)
                        if if case_sensitive {
                            name == part
                        } else {
                            name.eq_ignore_ascii_case(part)
                        } =>
                    {
                        ensure!(found.is_none(), "注册表键名称歧义");
                        found = Some(index);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        Self::issue(r, format!("registry sibling {index:#x}"), format!("{e:#}"))
                    }
                }
            }
            cell = found.with_context(|| format!("注册表键不存在: {part}"))?;
        }
        Ok(cell)
    }
    /// Base blocks may be paged out while their hive bins remain resident.
    /// Match the registry layer's conventional root only after validating an nk cell.
    pub(super) fn registry_root(&self, hive: u64) -> Result<u32> {
        let recorded = (|| -> Result<u32> {
            let base = self.number(hive, "_HHIVE", "BaseBlock")?;
            ensure!(base != 0, "hive BaseBlock 为空");
            if self.vm.isf.field("_HBASE_BLOCK", "Signature").is_ok() {
                ensure!(
                    self.number(base, "_HBASE_BLOCK", "Signature")? == 0x6667_6572,
                    "hive base block Signature 非 regf"
                );
            }
            Ok(u32::try_from(self.number(
                base,
                "_HBASE_BLOCK",
                "RootCell",
            )?)?)
        })();
        match recorded {
            Ok(root) => Ok(root),
            Err(original) => {
                self.cell(hive, 0x20)
                    .and_then(|node| self.key_name(&node))
                    .with_context(|| format!("hive 根回退校验失败（BaseBlock: {original:#}）"))?;
                Ok(0x20)
            }
        }
    }
    /// 从 hive 根开始按 `a\b\c` 路径解析键并返回其 cell index。
    pub(super) fn registry_index(&self, hive: u64, key: &str, job: &Job) -> Result<u32> {
        let mut cell = self.registry_root(hive)?;
        for part in key.split(['\\', '/']).filter(|s| !s.is_empty()) {
            job.check()?;
            let node = self.cell(hive, cell)?;
            let mut found = None;
            for index in self.subkeys(hive, &node, job)? {
                let n = self.cell(hive, index)?;
                if self.key_name(&n)?.eq_ignore_ascii_case(part) {
                    ensure!(found.is_none(), "注册表键名称歧义");
                    found = Some(index);
                }
            }
            cell = found.with_context(|| format!("注册表键不存在: {part}"))?;
        }
        Ok(cell)
    }
    fn value(&self, hive: u64, index: u32, job: &Job) -> Result<(String, String, String)> {
        let (name, ty, bytes) = self.value_bytes(hive, index, job)?;
        let (label, data) = match ty {
            1 | 2 | 7 => (
                match ty {
                    1 => "REG_SZ",
                    2 => "REG_EXPAND_SZ",
                    _ => "REG_MULTI_SZ",
                }
                .to_string(),
                decode_name(&bytes, false)?
                    .trim_end_matches('\0')
                    .to_string(),
            ),
            4 => {
                ensure!(bytes.len() == 4, "DWORD 长度无效");
                (
                    "REG_DWORD".into(),
                    u32::from_le_bytes(bytes.as_slice().try_into()?).to_string(),
                )
            }
            11 => {
                ensure!(bytes.len() == 8, "QWORD 长度无效");
                (
                    "REG_QWORD".into(),
                    u64::from_le_bytes(bytes.as_slice().try_into()?).to_string(),
                )
            }
            _ => (
                format!("REG_TYPE_{ty}"),
                bytes.iter().map(|b| format!("{b:02x}")).collect(),
            ),
        };
        Ok((name, label, data))
    }
}
fn decode_name(bytes: &[u8], compressed: bool) -> Result<String> {
    if compressed {
        Ok(bytes.iter().map(|b| char::from(*b)).collect())
    } else {
        ensure!(bytes.len().is_multiple_of(2), "UTF-16 长度无效");
        Ok(crate::bytes::utf16_lossy(bytes))
    }
}

fn segmented_value(
    header: &[u8],
    length: usize,
    mut cell: impl FnMut(u32) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    const SEGMENT: usize = 0x3fd8;
    ensure!(
        length > SEGMENT && length <= 1024 * 1024 && header.len() >= 8 && header.at(..2)? == b"db",
        "注册表分段值头部无效"
    );
    let count = u16::from_le_bytes(header.at(2..4)?.try_into()?) as usize;
    ensure!(count == length.div_ceil(SEGMENT), "注册表分段计数不一致");
    let list_index = u32::from_le_bytes(header.at(4..8)?.try_into()?);
    let list = cell(list_index)?;
    ensure!(count * 4 <= list.len(), "注册表分段索引截断");
    let mut seen = HashSet::from([list_index]);
    let mut out = Vec::with_capacity(length);
    for chunk in list.at(..count * 4)?.chunks_exact(4) {
        let index = u32::from_le_bytes(chunk.try_into()?);
        ensure!(seen.insert(index), "注册表分段索引重复/循环");
        let data = cell(index)?;
        let needed = (length - out.len()).min(SEGMENT);
        ensure!(data.len() >= needed, "注册表分段数据截断");
        out.extend_from_slice(data.at(..needed)?);
    }
    ensure!(out.len() == length, "注册表分段数据长度不一致");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{K, fixture, image, put};
    use super::*;
    use serde_json::json;
    #[test]
    fn cell_mapping_rejects_free_and_out_of_range_cells() {
        let (mut b, mut isf) = fixture();
        let pointer = |offset| json!({"offset":offset,"type":{"kind":"pointer"}});
        let number = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u64"}});
        isf.data["user_types"]["_HHIVE"] = json!({"size":64,"fields":{"Storage":{"offset":0,"type":{"kind":"array","count":2,"subtype":{"kind":"struct","name":"_DUAL"}}}}});
        isf.data["user_types"]["_DUAL"] =
            json!({"size":32,"fields":{"Length":number(0),"Map":pointer(8)}});
        isf.data["user_types"]["_HMAP_DIRECTORY"] = json!({"size":8,"fields":{"Directory":{"offset":0,"type":{"kind":"array","count":1,"subtype":{"kind":"pointer"}}}}});
        isf.data["user_types"]["_HMAP_TABLE"] = json!({"size":8192,"fields":{"Table":{"offset":0,"type":{"kind":"array","count":512,"subtype":{"kind":"struct","name":"_HMAP_ENTRY"}}}}});
        isf.data["user_types"]["_HMAP_ENTRY"] = json!({"size":16,"fields":{"BlockAddress":number(0),"BlockOffset":number(0),"PermanentBinAddress":number(8)}});
        put(&mut b, 0xb000, 8192);
        put(&mut b, 0xb008, K + 0x4000);
        put(&mut b, 0xc000, K + 0x5000);
        put(&mut b, 0xd008, K + 0x6000);
        b[0xe020..0xe024].copy_from_slice(&(-8i32).to_le_bytes());
        b[0xe024..0xe028].copy_from_slice(b"nkxx");
        // A cell crossing a hive page must follow HMAP, not contiguous VM.
        put(&mut b, 0xd018, K + 0x9000);
        b[0xeff0..0xeff4].copy_from_slice(&(-32i32).to_le_bytes());
        b[0xeff4..0xf000].fill(0x11);
        b[0x11000..0x11010].fill(0x22);
        let good = image(&b);
        let engine = Windows {
            vm: Memory::new(&good, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert_eq!(engine.cell(K + 0x3000, 0x20).unwrap(), b"nkxx");
        assert!(engine.cell(K + 0x3000, 0x2000).is_err());
        let crossing = engine.cell(K + 0x3000, 0xff0).unwrap();
        assert_eq!(&crossing[..12], &[0x11; 12]);
        assert_eq!(&crossing[12..], &[0x22; 16]);
        b[0xe020..0xe024].copy_from_slice(&8i32.to_le_bytes());
        let free = image(&b);
        let engine = Windows {
            vm: Memory::new(&free, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert!(engine.cell(K + 0x3000, 0x20).is_err());
    }
    #[test]
    fn big_values_reconstruct_and_reject_repeated_segments() {
        let header = b"db\x02\x00\x01\x00\x00\x00";
        let read = |index| -> Result<Vec<u8>> {
            Ok(match index {
                1 => vec![2, 0, 0, 0, 3, 0, 0, 0],
                2 => vec![0x11; 0x3fd8],
                3 => vec![0x22; 17],
                _ => bail!("bad index"),
            })
        };
        let bytes = segmented_value(header, 0x3fd8 + 17, read).unwrap();
        assert_eq!(&bytes[..0x3fd8], &vec![0x11; 0x3fd8]);
        assert_eq!(&bytes[0x3fd8..], &[0x22; 17]);
        assert!(segmented_value(header, 0x3fd8 + 18, read).is_err());
        assert!(
            segmented_value(header, 0x3fd8 + 17, |index| if index == 1 {
                Ok(vec![2, 0, 0, 0, 2, 0, 0, 0])
            } else {
                read(index)
            })
            .is_err()
        );
    }
    #[test]
    fn compressed_names_and_utf16() {
        assert_eq!(decode_name(b"hello", true).unwrap(), "hello");
        assert_eq!(
            decode_name(&[0x2d, 0x4e, 0x87, 0x65], false).unwrap(),
            "中文"
        );
        assert!(decode_name(&[1], false).is_err());
    }
    #[test]
    fn key_class_value_bytes_and_index_walk_raw_cells() {
        let (mut b, mut isf) = fixture();
        let pointer = |offset| json!({"offset":offset,"type":{"kind":"pointer"}});
        let number = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u32"}});
        let short = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u16"}});
        isf.data["base_types"]["u32"] = json!({"size":4});
        isf.data["user_types"]["_HHIVE"] = json!({"size":64,"fields":{"BaseBlock":pointer(0),"Storage":{"offset":8,"type":{"kind":"array","count":2,"subtype":{"kind":"struct","name":"_DUAL"}}}}});
        isf.data["user_types"]["_DUAL"] =
            json!({"size":24,"fields":{"Length":number(0),"Map":pointer(8)}});
        isf.data["user_types"]["_HBASE_BLOCK"] = json!({"size":4,"fields":{"RootCell":number(0)}});
        isf.data["user_types"]["_HMAP_DIRECTORY"] = json!({"size":8,"fields":{"Directory":{"offset":0,"type":{"kind":"array","count":1,"subtype":{"kind":"pointer"}}}}});
        isf.data["user_types"]["_HMAP_TABLE"] = json!({"size":8192,"fields":{"Table":{"offset":0,"type":{"kind":"array","count":512,"subtype":{"kind":"struct","name":"_HMAP_ENTRY"}}}}});
        isf.data["user_types"]["_HMAP_ENTRY"] =
            json!({"size":16,"fields":{"BlockOffset":pointer(0),"PermanentBinAddress":pointer(8)}});
        let array = |offset| json!({"offset":offset,"type":{"kind":"array","count":2,"subtype":{"kind":"base","name":"u32"}}});
        isf.data["user_types"]["_CM_KEY_NODE"] = json!({"size":48,"fields":{"Flags":short(2),"NameLength":short(4),"LastWriteTime":pointer(8),"ValueList":{"offset":16,"type":{"kind":"struct","name":"_CHILD_LIST"}},"SubKeyCounts":array(24),"SubKeyLists":array(32),"Class":number(36),"ClassLength":short(40),"Name":{"offset":44,"type":{"kind":"array","count":0}}}});
        isf.data["user_types"]["_CHILD_LIST"] =
            json!({"size":8,"fields":{"Count":number(0),"List":number(4)}});
        isf.data["user_types"]["_CM_KEY_VALUE"] = json!({"size":32,"fields":{"NameLength":short(2),"Flags":short(4),"Type":number(8),"DataLength":number(12),"Data":number(16),"Name":{"offset":24,"type":{"kind":"array","count":2}}}});
        // Registry-process view (DTB 0x5000) maps kernel K-area and hive user memory.
        put(&mut b, 0x5000, 0x2003);
        put(&mut b, 0x5000 + 256 * 8, 0x2003);
        put(&mut b, 0xb020, K + 0x4000);
        put(&mut b, 0xb028, 8192);
        put(&mut b, 0xb030, K + 0x5000);
        put(&mut b, 0xc000, 0x20);
        put(&mut b, 0xd000, K + 0x6000);
        put(&mut b, 0xe008, 0x9000);
        // Root nk: subkey Lsa via lf list, one value, class data 16 bytes.
        b[0x11020..0x11024].copy_from_slice(&(-60i32).to_le_bytes());
        let mut nk = [0u8; 56];
        nk[..2].copy_from_slice(b"nk");
        nk[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        nk[4..6].copy_from_slice(&4u16.to_le_bytes());
        nk[16..20].copy_from_slice(&1u32.to_le_bytes());
        nk[20..24].copy_from_slice(&0x80u32.to_le_bytes());
        nk[24..28].copy_from_slice(&1u32.to_le_bytes());
        nk[32..36].copy_from_slice(&0x100u32.to_le_bytes());
        nk[36..40].copy_from_slice(&0xe0u32.to_le_bytes());
        nk[40..42].copy_from_slice(&16u16.to_le_bytes());
        nk[44..48].copy_from_slice(b"Root");
        b[0x11024..0x11024 + 56].copy_from_slice(&nk);
        // Value index cell -> vk cell with REG_BINARY data.
        b[0x11080..0x11084].copy_from_slice(&(-8i32).to_le_bytes());
        b[0x11084..0x11088].copy_from_slice(&0x90u32.to_le_bytes());
        b[0x11090..0x11094].copy_from_slice(&(-36i32).to_le_bytes());
        let mut vk = [0u8; 32];
        vk[..2].copy_from_slice(b"vk");
        vk[2..4].copy_from_slice(&2u16.to_le_bytes());
        vk[8..12].copy_from_slice(&3u32.to_le_bytes());
        vk[12..16].copy_from_slice(&8u32.to_le_bytes());
        vk[16..20].copy_from_slice(&0xc0u32.to_le_bytes());
        vk[24..26].copy_from_slice(b"F\0");
        b[0x11094..0x11094 + 32].copy_from_slice(&vk);
        b[0x110c0..0x110c4].copy_from_slice(&(-12i32).to_le_bytes());
        b[0x110c4..0x110cc].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4]);
        // Class cell: UTF-16 "0123abcd" as the SAM bootkey fragments store it.
        b[0x110e0..0x110e4].copy_from_slice(&(-20i32).to_le_bytes());
        for (i, ch) in "0123abcd".encode_utf16().enumerate() {
            b[0x110e4 + i * 2..0x110e4 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        // lf subkey list (8-byte entries) pointing at the Lsa nk cell.
        b[0x11100..0x11104].copy_from_slice(&(-16i32).to_le_bytes());
        b[0x11104..0x11106].copy_from_slice(b"lf");
        b[0x11106..0x11108].copy_from_slice(&1u16.to_le_bytes());
        b[0x11108..0x1110c].copy_from_slice(&0x120u32.to_le_bytes());
        b[0x1110c..0x11110].copy_from_slice(&0u32.to_le_bytes());
        b[0x11120..0x11124].copy_from_slice(&(-52i32).to_le_bytes());
        let mut child = [0u8; 48];
        child[..2].copy_from_slice(b"nk");
        child[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        child[4..6].copy_from_slice(&3u16.to_le_bytes());
        child[44..47].copy_from_slice(b"Lsa");
        b[0x11124..0x11124 + 48].copy_from_slice(&child);
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let job = Job::default();
        let class = engine.key_class(K + 0x3020, 0x20).unwrap();
        let expected: Vec<u8> = "0123abcd"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        assert_eq!(class, expected);
        let (name, ty, bytes) = engine.value_bytes(K + 0x3020, 0x90, &job).unwrap();
        assert_eq!(
            (name.as_str(), ty, bytes),
            ("F", 3, vec![0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4])
        );
        assert_eq!(
            engine.registry_index(K + 0x3020, "Lsa", &job).unwrap(),
            0x120
        );
        assert!(engine.registry_index(K + 0x3020, "SAM", &job).is_err());
        // A corrupt sibling must not hide an independently readable target.
        b[0x1103c..0x11040].copy_from_slice(&2u32.to_le_bytes());
        b[0x11100..0x11104].copy_from_slice(&(-24i32).to_le_bytes());
        b[0x11106..0x11108].copy_from_slice(&2u16.to_le_bytes());
        b[0x11108..0x1110c].copy_from_slice(&0x200u32.to_le_bytes());
        b[0x11110..0x11114].copy_from_slice(&0x120u32.to_le_bytes());
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let mut r = engine.result(Plugin::WinSvcList);
        assert_eq!(
            engine
                .registry_index_partial(K + 0x3020, 0x20, "Lsa", &job, &mut r, false)
                .unwrap(),
            0x120
        );
        assert!(!r.complete);
        assert!(r.diagnostics.iter().any(|d| d.contains("sibling 0x200")));
        assert!(
            engine
                .registry_index_partial(K + 0x3020, 0x20, "lsa", &job, &mut r, true)
                .is_err()
        );
        assert_eq!(
            engine
                .registry_index_partial(K + 0x3020, 0x20, "lsa", &job, &mut r, false)
                .unwrap(),
            0x120
        );
        assert_eq!(
            engine.service_registry_value(K + 0x3020, 0x20, "f", &job, &mut r),
            "N/A"
        );
        assert_ne!(
            engine.service_registry_value(K + 0x3020, 0x20, "F", &job, &mut r),
            "N/A"
        );
        // First value has readable metadata but an invalid data cell. Name
        // selection must skip its data and still find the second value.
        b[0x11034..0x11038].copy_from_slice(&2u32.to_le_bytes());
        b[0x11080..0x11084].copy_from_slice(&(-12i32).to_le_bytes());
        b[0x11084..0x11088].copy_from_slice(&0x200u32.to_le_bytes());
        b[0x11088..0x1108c].copy_from_slice(&0x90u32.to_le_bytes());
        b[0x11200..0x11204].copy_from_slice(&(-36i32).to_le_bytes());
        let mut unreadable = vk;
        unreadable[24..26].copy_from_slice(b"X\0");
        unreadable[16..20].copy_from_slice(&0x10000u32.to_le_bytes());
        b[0x11204..0x11224].copy_from_slice(&unreadable);
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert_eq!(engine.value_name(K + 0x3020, 0x200).unwrap(), "X");
        assert!(engine.value_bytes(K + 0x3020, 0x200, &job).is_err());
        let mut r = engine.result(Plugin::WinSvcScanV4);
        assert_ne!(
            engine.service_registry_value(K + 0x3020, 0x20, "F", &job, &mut r),
            "N/A"
        );
        assert!(r.complete);
        assert!(r.diagnostics.is_empty());
        assert_eq!(
            engine.service_registry_value(K + 0x3020, 0x20, "X", &job, &mut r),
            "N/A"
        );
        assert!(!r.complete);
        // An invalid sibling node is skipped with diagnostics, just like the
        // reference get_values iterator; the matching later value survives.
        b[0x11200..0x11204].copy_from_slice(&36i32.to_le_bytes());
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let mut r = engine.result(Plugin::WinSvcScanV4);
        assert_ne!(
            engine.service_registry_value(K + 0x3020, 0x20, "F", &job, &mut r),
            "N/A"
        );
        assert!(!r.complete);
        assert!(r.diagnostics.iter().any(|d| d.contains("value 0x200 name")));
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::super::tests::{K, fixture, image, put};
    use super::*;
    use serde_json::json;
    fn user_hive_fixture() -> (Vec<u8>, Isf) {
        let (mut b, mut isf) = fixture();
        let pointer = |offset| json!({"offset":offset,"type":{"kind":"pointer"}});
        let number = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u32"}});
        let short = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u16"}});
        isf.data["base_types"]["u32"] = json!({"size":4});
        isf.data["symbols"]["CmpHiveListHead"] = json!({"address":0x7000});
        isf.data["user_types"]["_CMHIVE"] = json!({"size":128,"fields":{"HiveList":{"offset":0,"type":{"kind":"struct","name":"_LIST_ENTRY"}},"FileFullPath":{"offset":16,"type":{"kind":"struct","name":"_UNICODE_STRING"}},"Hive":{"offset":32,"type":{"kind":"struct","name":"_HHIVE"}}}});
        isf.data["user_types"]["_HHIVE"] = json!({"size":64,"fields":{"BaseBlock":pointer(0),"Storage":{"offset":8,"type":{"kind":"array","count":2,"subtype":{"kind":"struct","name":"_DUAL"}}}}});
        isf.data["user_types"]["_DUAL"] =
            json!({"size":24,"fields":{"Length":number(0),"Map":pointer(8)}});
        isf.data["user_types"]["_HBASE_BLOCK"] = json!({"size":4,"fields":{"RootCell":number(0)}});
        isf.data["user_types"]["_HMAP_DIRECTORY"] = json!({"size":8,"fields":{"Directory":{"offset":0,"type":{"kind":"array","count":1,"subtype":{"kind":"pointer"}}}}});
        isf.data["user_types"]["_HMAP_TABLE"] = json!({"size":8192,"fields":{"Table":{"offset":0,"type":{"kind":"array","count":512,"subtype":{"kind":"struct","name":"_HMAP_ENTRY"}}}}});
        isf.data["user_types"]["_HMAP_ENTRY"] =
            json!({"size":16,"fields":{"BlockOffset":pointer(0),"PermanentBinAddress":pointer(8)}});
        let array = |offset| json!({"offset":offset,"type":{"kind":"array","count":2,"subtype":{"kind":"base","name":"u32"}}});
        isf.data["user_types"]["_CM_KEY_NODE"] = json!({"size":40,"fields":{"Flags":short(2),"NameLength":short(4),"LastWriteTime":pointer(8),"ValueList":{"offset":16,"type":{"kind":"struct","name":"_CHILD_LIST"}},"SubKeyCounts":array(24),"SubKeyLists":array(32),"Name":{"offset":40,"type":{"kind":"array","count":0}}}});
        isf.data["user_types"]["_CHILD_LIST"] =
            json!({"size":8,"fields":{"Count":number(0),"List":number(4)}});
        b[0xa030..0xa040].fill(0);
        b[0xa030..0xa038].copy_from_slice(b"Registry");
        put(&mut b, 0xa070, 0x5000);
        // Registry's root shares kernel mappings and additionally maps low hive memory.
        put(&mut b, 0x5000 + 256 * 8, 0x2003);
        put(&mut b, 0x5000, 0x2003);
        put(&mut b, 0xf000, K + 0x3000);
        put(&mut b, 0xf008, K + 0x3000);
        put(&mut b, 0xb000, K + 0x7000);
        put(&mut b, 0xb008, K + 0x7000);
        put(&mut b, 0xb020, K + 0x4000);
        put(&mut b, 0xb028, 8192);
        put(&mut b, 0xb030, K + 0x5000);
        put(&mut b, 0xc000, 0x20);
        put(&mut b, 0xd000, K + 0x6000);
        put(&mut b, 0xe008, 0x9000);
        b[0x11020..0x11024].copy_from_slice(&(-48i32).to_le_bytes());
        b[0x11024..0x11026].copy_from_slice(b"nk");
        b[0x11026..0x11028].copy_from_slice(&0x20u16.to_le_bytes());
        b[0x11028..0x1102a].copy_from_slice(&4u16.to_le_bytes());
        b[0x1104c..0x11050].copy_from_slice(b"Root");
        (b, isf)
    }
    #[test]
    fn user_mapped_hive_reads_only_in_validated_registry_process_space() {
        let (b, isf) = user_hive_fixture();
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let options = Options {
            hive: Some(K + 0x3000),
            ..Default::default()
        };
        assert!(
            engine
                .registry(Plugin::WinPrintkey, &options, &Job::default())
                .is_err()
        );
        let r = engine
            .run(Plugin::WinPrintkey, &options, &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows[0][3], "Root");
        assert_eq!(r.page_table, 0x5000);
        assert_eq!(r.kernel_identity["registry_process"]["pid"], 8);
    }
    #[test]
    fn canonical_amcache_real_cell_walk_missing_data_and_cancellation() {
        let (mut b, mut isf) = user_hive_fixture();
        isf.data["user_types"]["_CM_KEY_VALUE"] = json!({"size":24,"fields":{"NameLength":{"offset":2,"type":{"kind":"base","name":"u16"}},"Flags":{"offset":4,"type":{"kind":"base","name":"u16"}},"Type":{"offset":8,"type":{"kind":"base","name":"u32"}},"DataLength":{"offset":12,"type":{"kind":"base","name":"u32"}},"Data":{"offset":16,"type":{"kind":"base","name":"u32"}},"Name":{"offset":24,"type":{"kind":"array","count":0}}}});
        // Root -> Root -> InventoryApplicationFile -> file, with an inline
        // UTF16 path and an unreadable unrelated value that must not be read.
        let node = |b: &mut [u8], index: usize, name: &str, children: Option<u32>| {
            let at = 0x11000 + index;
            b[at..at + 4].copy_from_slice(&(-128i32).to_le_bytes());
            let n = &mut b[at + 4..at + 128];
            n.fill(0);
            n[..2].copy_from_slice(b"nk");
            n[2..4].copy_from_slice(&0x20u16.to_le_bytes());
            n[4..6].copy_from_slice(&(name.len() as u16).to_le_bytes());
            n[40..40 + name.len()].copy_from_slice(name.as_bytes());
            if let Some(list) = children {
                n[24..28].copy_from_slice(&1u32.to_le_bytes());
                n[32..36].copy_from_slice(&list.to_le_bytes());
            }
        };
        let list = |b: &mut [u8], index: usize, child: u32| {
            let at = 0x11000 + index;
            b[at..at + 4].copy_from_slice(&(-16i32).to_le_bytes());
            b[at + 4..at + 8].copy_from_slice(b"li\x01\x00");
            b[at + 8..at + 12].copy_from_slice(&child.to_le_bytes());
        };
        node(&mut b, 0x20, "Amcache", Some(0x100));
        list(&mut b, 0x100, 0x120);
        node(&mut b, 0x120, "Root", Some(0x200));
        list(&mut b, 0x200, 0x220);
        node(&mut b, 0x220, "InventoryApplicationFile", Some(0x300));
        list(&mut b, 0x300, 0x320);
        node(&mut b, 0x320, "file", None);
        b[0x11334..0x11338].copy_from_slice(&2u32.to_le_bytes());
        b[0x11338..0x1133c].copy_from_slice(&0x400u32.to_le_bytes());
        b[0x11400..0x11404].copy_from_slice(&(-16i32).to_le_bytes());
        b[0x11404..0x11408].copy_from_slice(&0x420u32.to_le_bytes());
        b[0x11408..0x1140c].copy_from_slice(&0x480u32.to_le_bytes());
        let value = |b: &mut [u8], index: usize, name: &str, data: u32, length: u32| {
            let at = 0x11000 + index;
            b[at..at + 4].copy_from_slice(&(-96i32).to_le_bytes());
            let v = &mut b[at + 4..at + 96];
            v.fill(0);
            v[..2].copy_from_slice(b"vk");
            v[2..4].copy_from_slice(&(name.len() as u16 * 2).to_le_bytes());
            v[12..16].copy_from_slice(&length.to_le_bytes());
            v[8..12].copy_from_slice(&1u32.to_le_bytes());
            v[16..20].copy_from_slice(&data.to_le_bytes());
            let bytes: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            v[24..24 + bytes.len()].copy_from_slice(&bytes);
        };
        value(&mut b, 0x420, "LowerCaseLongPath", 0x00420041, 0x80000004);
        value(&mut b, 0x480, "Unrelated", 0x10000, 8);
        let run = |b: &[u8], job: &Job, old: bool| {
            let img = image(b);
            let engine = Windows {
                vm: Memory::new(&img, 0x5000, &isf, None),
                base: K,
                pdb: PdbIdentity::from_isf(&isf).unwrap(),
            };
            let mut result = engine.result(Plugin::WinAmcacheV4);
            let records = engine.amcache_records(
                K + 0x3020,
                if old {
                    r"Root\File"
                } else {
                    r"Root\InventoryApplicationFile"
                },
                if old {
                    super::super::amcache::Layout::File
                } else {
                    super::super::amcache::Layout::ApplicationFile
                },
                job,
                &mut result,
            )?;
            Ok::<_, anyhow::Error>((records, result))
        };
        let (rows, result) = run(&b, &Job::default(), false).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1[1], "AB");
        assert!(result.complete, "{:?}", result.diagnostics);
        // A wanted value with missing bytes remains an absent field and partial.
        value(&mut b, 0x480, "Publisher", 0x10000, 8);
        let (rows, result) = run(&b, &Job::default(), false).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1[2], "N/A");
        assert!(!result.complete);
        // Win8 File entries are nested below volume keys, not direct children.
        node(&mut b, 0x220, "File", Some(0x300));
        node(&mut b, 0x320, "volume", Some(0x500));
        list(&mut b, 0x500, 0x520);
        node(&mut b, 0x520, "oldfile", None);
        b[0x11534..0x11538].copy_from_slice(&1u32.to_le_bytes());
        b[0x11538..0x1153c].copy_from_slice(&0x400u32.to_le_bytes());
        value(&mut b, 0x420, "15", 0x00440043, 0x80000004);
        let (rows, result) = run(&b, &Job::default(), true).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1[1], "CD");
        assert!(result.complete);
        let job = Job::default();
        job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(run(&b, &job, false).is_err());
    }
    #[test]
    fn canonical_userassist_key_subkey_value_missing_data_and_validated_root_fallback() {
        let (mut b, isf) = user_hive_fixture();
        // The root owns one direct child and a short binary value.
        b[0x11034..0x11038].copy_from_slice(&1u32.to_le_bytes());
        b[0x11038..0x1103c].copy_from_slice(&0x300u32.to_le_bytes());
        b[0x1103c..0x11040].copy_from_slice(&1u32.to_le_bytes());
        b[0x11044..0x11048].copy_from_slice(&0x100u32.to_le_bytes());
        b[0x11100..0x11104].copy_from_slice(&(-16i32).to_le_bytes());
        b[0x11104..0x11108].copy_from_slice(b"li\x01\x00");
        b[0x11108..0x1110c].copy_from_slice(&0x120u32.to_le_bytes());
        b[0x11120..0x11124].copy_from_slice(&(-52i32).to_le_bytes());
        let child = &mut b[0x11124..0x11154];
        child.fill(0);
        child[..2].copy_from_slice(b"nk");
        child[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        child[4..6].copy_from_slice(&5u16.to_le_bytes());
        child[40..45].copy_from_slice(b"Child");
        b[0x11300..0x11304].copy_from_slice(&(-8i32).to_le_bytes());
        b[0x11304..0x11308].copy_from_slice(&0x320u32.to_le_bytes());
        b[0x11320..0x11324].copy_from_slice(&(-36i32).to_le_bytes());
        let v = &mut b[0x11324..0x11344];
        v.fill(0);
        v[..2].copy_from_slice(b"vk");
        v[2..4].copy_from_slice(&4u16.to_le_bytes());
        v[4..6].copy_from_slice(&1u16.to_le_bytes());
        v[8..12].copy_from_slice(&3u32.to_le_bytes());
        v[12..16].copy_from_slice(&0x8000_0004u32.to_le_bytes());
        v[16..20].copy_from_slice(&[1, 2, 3, 4]);
        v[24..28].copy_from_slice(b"abgr");
        let mut isf = isf;
        isf.data["user_types"]["_CM_KEY_VALUE"] = json!({"size":32,"fields":{"NameLength":{"offset":2,"type":{"kind":"base","name":"u16"}},"Flags":{"offset":4,"type":{"kind":"base","name":"u16"}},"Type":{"offset":8,"type":{"kind":"base","name":"u32"}},"DataLength":{"offset":12,"type":{"kind":"base","name":"u32"}},"Data":{"offset":16,"type":{"kind":"base","name":"u32"}},"Name":{"offset":24,"type":{"kind":"array","count":0}}}});
        isf.data["user_types"]["_CM_KEY_NODE"]["fields"]["Parent"] =
            json!({"offset":36,"type":{"kind":"base","name":"u32"}});
        b[0x11148..0x1114c].copy_from_slice(&0x20u32.to_le_bytes());
        let run = |b: &[u8]| {
            let img = image(b);
            let engine = Windows {
                vm: Memory::new(&img, 0x5000, &isf, None),
                base: K,
                pdb: PdbIdentity::from_isf(&isf).unwrap(),
            };
            let mut r = engine.result(Plugin::WinUserAssistV4);
            engine
                .userassist_count(
                    K + 0x3000,
                    r"C:\Users\Test\NTUSER.DAT",
                    0x20,
                    Some(true),
                    &mut r,
                    &Job::default(),
                )
                .unwrap();
            r
        };
        let r = run(&b);
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 3);
        assert_eq!(&r.rows[0][2..6], &["NTUSER.DAT", "N/A", "Key", "N/A"]);
        assert_eq!(&r.rows[1][4..6], &["Subkey", "Child"]);
        assert_eq!(&r.rows[2][4..6], &["Value", "note"]);
        assert_eq!(r.rows[2][11], "01 02 03 04");
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let mut nested = engine.result(Plugin::WinUserAssistV4);
        engine
            .userassist_count(
                K + 0x3000,
                "NTUSER.DAT",
                0x120,
                None,
                &mut nested,
                &Job::default(),
            )
            .unwrap();
        assert_eq!(nested.rows[0][2], r"NTUSER.DAT\Child");
        let mut cyclic = b.clone();
        cyclic[0x11148..0x1114c].copy_from_slice(&0x120u32.to_le_bytes());
        let img = image(&cyclic);
        let engine = Windows {
            vm: Memory::new(&img, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let mut invalid = engine.result(Plugin::WinUserAssistV4);
        assert!(
            engine
                .userassist_count(
                    K + 0x3000,
                    "NTUSER.DAT",
                    0x120,
                    None,
                    &mut invalid,
                    &Job::default()
                )
                .is_err()
        );
        assert!(invalid.rows.is_empty());
        // BaseBlock is absent, but the conventional root is independently readable.
        put(&mut b, 0xb020, 0);
        assert_eq!(run(&b).rows, r.rows);
        // Missing value data stays absent and carries a diagnostic.
        b[0x11330..0x11334].copy_from_slice(&8u32.to_le_bytes());
        b[0x11334..0x11338].copy_from_slice(&0x1f00u32.to_le_bytes());
        let partial = run(&b);
        assert!(!partial.complete);
        assert_eq!(partial.rows[2][11], "N/A");
        assert!(
            partial
                .diagnostics
                .iter()
                .any(|d| d.contains("value 0x320"))
        );
        // Explicit hive selection works without membership in the hive list;
        // the shared dispatcher still chooses the Registry process address space.
        isf.data["user_types"]["_HHIVE"]["fields"]["Signature"] =
            json!({"offset":56,"type":{"kind":"base","name":"u32"}});
        b[0xb058..0xb05c].copy_from_slice(&0xbee0_bee0u32.to_le_bytes());
        put(&mut b, 0xf000, K + 0x7000);
        put(&mut b, 0xf008, K + 0x7000);
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let options = Options {
            hive: Some(K + 0x3000),
            ..Default::default()
        };
        let selected = engine
            .run(Plugin::WinUserAssistV4, &options, &Job::default())
            .unwrap();
        assert!(selected.rows.is_empty()); // This synthetic hive has no UserAssist path.
        assert!(selected.complete, "{:?}", selected.diagnostics);
        assert_eq!(selected.page_table, 0x5000);
        assert_eq!(selected.kernel_identity["registry_process"]["pid"], 8);
        b[0xb058..0xb05c].fill(0);
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert!(
            engine
                .userassist_canonical(&options, &Job::default())
                .is_err()
        );
        // The fallback must reject an invalid nk signature.
        b[0x11024..0x11026].copy_from_slice(b"xx");
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        assert!(engine.registry_root(K + 0x3020).is_err());
        let job = Job::default();
        job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            engine
                .run(Plugin::WinUserAssistV4, &Options::default(), &job)
                .is_err()
        );
    }

    #[test]
    fn printkey_recurse_walks_nested_subkeys_and_hivelist_dumps_hive_file() {
        let (mut b, isf) = user_hive_fixture();
        // Root (0x20) -> subkey list 0x100 -> Child (0x120) -> subkey list 0x200 -> Leaf (0x220).
        b[0x1103c..0x11040].copy_from_slice(&1u32.to_le_bytes()); // SubKeyCounts[0]
        b[0x11044..0x11048].copy_from_slice(&0x100u32.to_le_bytes()); // SubKeyLists[0]
        b[0x11100..0x11104].copy_from_slice(&(-16i32).to_le_bytes());
        b[0x11104..0x11108].copy_from_slice(b"li\x01\x00");
        b[0x11108..0x1110c].copy_from_slice(&0x120u32.to_le_bytes());

        // Child nk at 0x120 (len 0x58)
        b[0x11120..0x11124].copy_from_slice(&(-88i32).to_le_bytes());
        let child = &mut b[0x11124..0x11178];
        child.fill(0);
        child[..2].copy_from_slice(b"nk");
        child[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        child[4..6].copy_from_slice(&5u16.to_le_bytes()); // NameLength
        child[24..28].copy_from_slice(&1u32.to_le_bytes()); // SubKeyCounts[0]
        child[32..36].copy_from_slice(&0x200u32.to_le_bytes()); // SubKeyLists[0]
        child[40..45].copy_from_slice(b"Child");

        // Subkey list at 0x200 -> Leaf at 0x220
        b[0x11200..0x11204].copy_from_slice(&(-16i32).to_le_bytes());
        b[0x11204..0x11208].copy_from_slice(b"li\x01\x00");
        b[0x11208..0x1120c].copy_from_slice(&0x220u32.to_le_bytes());

        // Leaf nk at 0x220
        b[0x11220..0x11224].copy_from_slice(&(-64i32).to_le_bytes());
        let leaf = &mut b[0x11224..0x11260];
        leaf.fill(0);
        leaf[..2].copy_from_slice(b"nk");
        leaf[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        leaf[4..6].copy_from_slice(&4u16.to_le_bytes());
        leaf[40..44].copy_from_slice(b"Leaf");

        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };

        // 1. Recursive printkey visits root, Child, and Child\Leaf.
        let rec = engine
            .run(
                Plugin::WinPrintkey,
                &Options {
                    hive: Some(K + 0x3000),
                    recurse: true,
                    ..Default::default()
                },
                &Job::default(),
            )
            .unwrap();
        assert!(rec.complete, "{:?}", rec.diagnostics);
        assert!(
            rec.rows
                .iter()
                .any(|r| r[1] == "Child\\Leaf" && r[2] == "Key" && r[3] == "Leaf"),
            "rows={:?}",
            rec.rows
        );

        // 2. HiveList dump reconstructs BaseBlock (4096) + Storage[0] (4096).
        let dir = tempfile::tempdir().unwrap();
        let dumped = engine
            .run_dump(
                Plugin::WinHivelist,
                &DumpOptions {
                    pid: 0,
                    directory: dir.path().to_path_buf(),
                    start: Some(K + 0x3000),
                    end: None,
                    ..Default::default()
                },
                &Options::default(),
                &Job::default(),
            )
            .unwrap();
        assert!(dumped.complete, "{:?}", dumped.diagnostics);
        let entries = dumped.kernel_identity["dumped_hives"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["size"], 12288);
        assert_eq!(entries[0]["missing_pages"], 0);
        let file = dir.path().join(entries[0]["file"].as_str().unwrap());
        let raw = std::fs::read(&file).unwrap();
        assert_eq!(raw.len(), 12288);
        assert_eq!(&raw[..4], &0x20u32.to_le_bytes());
        assert_eq!(&raw[4096 + 0x24..4096 + 0x26], b"nk");

        put(&mut b, 0xf008, K + 0x3100);
        put(&mut b, 0xb000, K + 0x3100);
        put(&mut b, 0xb100, K + 0x7000);
        put(&mut b, 0xb108, K + 0x3000);
        b.copy_within(0xb020..0xb040, 0xb120);
        for (hive, name_at, name) in [(0xb000, 0xb200, "SYSTEM"), (0xb100, 0xb220, "SOFTWARE")] {
            let utf16: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let length = (utf16.len() as u16).to_le_bytes();
            b[hive + 16..hive + 18].copy_from_slice(&length);
            b[hive + 18..hive + 20].copy_from_slice(&length);
            put(&mut b, hive + 24, K + (name_at as u64 - 0x8000));
            b[name_at..name_at + utf16.len()].copy_from_slice(&utf16);
        }
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let filtered = tempfile::tempdir().unwrap();
        let dumped = engine
            .run_dump(
                Plugin::WinHivelist,
                &DumpOptions {
                    pid: 0,
                    directory: filtered.path().into(),
                    start: None,
                    end: None,
                    ..Default::default()
                },
                &Options {
                    name_filter: Some("system".into()),
                    ignore_case: true,
                    ..Options::default()
                },
                &Job::default(),
            )
            .unwrap();
        assert_eq!(dumped.rows.len(), 1);
        assert_eq!(dumped.rows[0][1], "SYSTEM");
        assert_eq!(dumped.kernel_identity["dumped_hives"][0]["path"], "SYSTEM");
        assert_eq!(filtered.path().read_dir().unwrap().count(), 1);

        // 3. Printkey without --hive searches across all verified hives and cleanly skips missing keys.
        let all_hives = engine
            .run(
                Plugin::WinPrintkey,
                &Options {
                    hive: None,
                    key: "Child\\Leaf".into(),
                    ..Default::default()
                },
                &Job::default(),
            )
            .unwrap();
        assert!(all_hives.complete, "{:?}", all_hives.diagnostics);
        assert_eq!(all_hives.rows.len(), 2);
        assert_eq!(all_hives.rows[0][0], hex(K + 0x3000));
        assert_eq!(all_hives.rows[1][0], hex(K + 0x3100));
        assert_eq!(all_hives.rows[0][3], "Leaf");

        let missing = engine
            .run(
                Plugin::WinPrintkey,
                &Options {
                    hive: None,
                    key: "DoesNotExist".into(),
                    ..Default::default()
                },
                &Job::default(),
            )
            .unwrap();
        assert!(missing.complete, "{:?}", missing.diagnostics);
        assert!(missing.rows.is_empty());

        // 4. Unreadable sibling during no-hive lookup must preserve partial diagnostics even when target key is missing.
        // Mark Child's nk cell (cell 0x120 @ PA 0x11120) as unallocated (+88) so registry_index_partial records a sibling error.
        let mut corrupt = b.clone();
        corrupt[0x11120..0x11124].copy_from_slice(&88i32.to_le_bytes());
        let img_corrupt = image(&corrupt);
        let engine_corrupt = Windows {
            vm: Memory::new(&img_corrupt, 0x5000, &isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let partial_missing = engine_corrupt
            .run(
                Plugin::WinPrintkey,
                &Options {
                    hive: None,
                    key: "DoesNotExist".into(),
                    ..Default::default()
                },
                &Job::default(),
            )
            .unwrap();
        assert!(partial_missing.rows.is_empty());
        assert!(
            !partial_missing.complete,
            "incomplete hive view must not claim complete absence"
        );
        assert!(
            partial_missing
                .diagnostics
                .iter()
                .any(|d| d.contains(&hex(K + 0x3000)) && d.contains("registry sibling")),
            "diagnostics={:?}",
            partial_missing.diagnostics
        );
    }
}
