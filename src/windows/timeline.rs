//! windows.timeliner: one time-ordered view over the timestamped plugins.
use super::*;

/// FILETIME ticks between 1601-01-01 and the Unix epoch.
const EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// Ticks at end of year 9999; pool 残留的高位垃圾值超出后无法是真实时间。
const MAX_TICKS: u64 = EPOCH_TICKS + 8399 * 366 * 86_400 * 10_000_000;

/// `YYYY-MM-DD HH:MM:SS UTC` for a FILETIME, or empty when out of range.
pub(super) fn filetime_utc(ticks: u64) -> String {
    if !(EPOCH_TICKS..=MAX_TICKS).contains(&ticks) {
        return String::new();
    }
    crate::report::utc(((ticks - EPOCH_TICKS) / 10_000_000) as i64)
}

/// Parse either raw FILETIME ticks or a UTC timestamp string (`YYYY-MM-DD HH:MM:SS UTC` / ISO-8601)
/// into FILETIME ticks, keeping only plausible timestamps in 1990-01-01..2100-01-01.
pub(super) fn parse_windows_timestamp_ticks(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "N/A" || trimmed == "-" {
        return None;
    }
    let ticks = trimmed.parse::<u64>().ok().or_else(|| {
        let secs = crate::linux::timeliner::parse_iso_utc_seconds(trimmed)?;
        let secs = u64::try_from(secs).ok()?;
        EPOCH_TICKS.checked_add(secs.checked_mul(10_000_000)?)
    })?;
    // Carved records can hold garbage; keep 1990-01-01..2100-01-01.
    (122_756_544_000_000_000..157_469_184_000_000_000)
        .contains(&ticks)
        .then_some(ticks)
}

/// (plugin, timestamp column, event label, description columns).
const SOURCES: &[(Plugin, usize, &str, &[usize])] = &[
    (Plugin::WinPslist, 6, "Process created", &[0, 2]),
    (Plugin::WinPslist, 7, "Process exited", &[0, 2]),
    (Plugin::WinPsscan, 6, "Scanned process created", &[0, 2]),
    (Plugin::WinPsscan, 7, "Scanned process exited", &[0, 2]),
    (Plugin::WinThrdscan, 6, "Thread created", &[2, 3, 8]),
    (Plugin::WinThrdscan, 7, "Thread exited", &[2, 3, 8]),
    (Plugin::WinDlllist, 7, "DLL loaded", &[0, 1, 4]),
    (
        Plugin::WinSessions,
        3,
        "Session process created",
        &[0, 1, 2, 6],
    ),
    (
        Plugin::WinNetscan,
        7,
        "Connection created",
        &[1, 2, 3, 5, 6],
    ),
    (
        Plugin::WinNetstat,
        9,
        "Active connection created",
        &[1, 2, 3, 4, 5, 7, 8],
    ),
    (Plugin::WinSymlinkscan, 4, "Symbolic link created", &[2, 3]),
    (Plugin::WinUserassist, 6, "UserAssist last run", &[2, 3]),
    (
        Plugin::WinScheduledTasks,
        5,
        "Scheduled task created",
        &[0, 2],
    ),
    (
        Plugin::WinScheduledTasks,
        6,
        "Scheduled task last run",
        &[0, 2],
    ),
    (Plugin::WinAmcache, 5, "Amcache entry written", &[0, 1]),
    (Plugin::WinMftscan, 6, "MFT $SI created", &[4, 1]),
    (Plugin::WinMftscan, 7, "MFT $SI modified", &[4, 1]),
    (Plugin::WinMftscan, 8, "MFT $FN created", &[4, 1]),
    (Plugin::WinMftscan, 9, "MFT $FN modified", &[4, 1]),
    (Plugin::WinUnloadedmodules, 3, "Driver unloaded", &[0, 1]),
    (Plugin::WinShimcache, 2, "Shimcache modified", &[1, 0]),
    (Plugin::WinShimcacheMem, 1, "ShimcacheMem modified", &[5, 0]),
    (Plugin::WinShimcacheMem, 2, "ShimcacheMem updated", &[5, 0]),
];

fn resolve_plugin_filter(filters: &[String]) -> Result<Option<HashSet<Plugin>>> {
    if filters.is_empty() {
        return Ok(None);
    }
    let mut supported: Vec<Plugin> = Vec::new();
    for &(plugin, _, _, _) in SOURCES {
        if !supported.contains(&plugin) {
            supported.push(plugin);
        }
    }
    let mut selected = HashSet::new();
    for raw in filters {
        let needle = raw.trim();
        if needle.is_empty() {
            continue;
        }
        let lower = needle.to_ascii_lowercase();
        let found = supported.iter().copied().find(|p| {
            let full = p.name().to_ascii_lowercase();
            let label = p.descriptor().label.to_ascii_lowercase();
            let short = full.strip_prefix("windows.").unwrap_or(&full);
            let tail = full.rsplit('.').next().unwrap_or(&full);
            lower == full || lower == label || lower == short || lower == tail
        });
        let Some(plugin) = found else {
            let names = supported
                .iter()
                .map(|p| p.descriptor().label)
                .collect::<Vec<_>>()
                .join(", ");
            bail!("windows.timeliner --plugin-filter 包含不支持的源插件 {needle:?}；可选: {names}");
        };
        selected.insert(plugin);
    }
    Ok((!selected.is_empty()).then_some(selected))
}

impl Windows<'_> {
    pub(super) fn timeliner_with_options(
        &self,
        options: &Options,
        dump: Option<&DumpOptions>,
        resources: Option<(&std::path::Path, bool)>,
        job: &Job,
    ) -> Result<Results> {
        let selected = resolve_plugin_filter(&options.plugin_filter)?;
        let mut r = self.result(Plugin::WinTimeliner);
        let mut events = Vec::new();
        let mut cache: Vec<(Plugin, Results)> = Vec::new();
        let default_opts = Options::default();
        for &(plugin, column, label, description) in SOURCES {
            job.check()?;
            if let Some(allowed) = &selected
                && !allowed.contains(&plugin)
            {
                continue;
            }
            if !cache.iter().any(|(p, _)| *p == plugin) {
                let run_res = match plugin {
                    Plugin::WinNetscan => self.netscan_with_options(&default_opts, job, resources),
                    Plugin::WinNetstat => self.netstat_with_options(&default_opts, job, resources),
                    _ => self.run(plugin, &default_opts, job),
                };
                match run_res {
                    Ok(result) => {
                        if !result.complete {
                            r.complete = false;
                            r.diagnostics.push(format!(
                                "{}: 部分结果（{} 条诊断）",
                                plugin.name(),
                                result.diagnostics.len()
                            ));
                        }
                        cache.push((plugin, result));
                    }
                    Err(e) => {
                        job.check()?;
                        Self::issue(&mut r, plugin.name(), format!("{e:#}"));
                        continue;
                    }
                }
            }
            let Some((_, result)) = cache.iter().find(|(p, _)| *p == plugin) else {
                continue;
            };
            for row in &result.rows {
                let Some(ticks) = row
                    .get(column)
                    .and_then(|t| parse_windows_timestamp_ticks(t))
                else {
                    continue;
                };
                let text = description
                    .iter()
                    .filter_map(|i| row.get(*i))
                    .filter(|t| !t.is_empty() && *t != "N/A")
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ");
                events.push((ticks, plugin.name(), label, text));
            }
        }
        events.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        if let Some(dump_opts) = dump {
            let body_rows: Vec<(String, &str, &str, String)> = events
                .iter()
                .map(|(ticks, plugin, label, text)| {
                    (filetime_utc(*ticks), *plugin, *label, text.clone())
                })
                .collect();
            let (file, size, sha256) =
                crate::linux::timeliner::write_bodyfile(&dump_opts.directory, &body_rows, job)?;
            *r.kernel_identity.key_mut("bodyfile")? = serde_json::json!({
                "file": file,
                "size": size,
                "sha256": sha256,
                "events": body_rows.len(),
            });
        }
        r.rows = events
            .into_iter()
            .map(|(ticks, plugin, label, text)| {
                vec![
                    filetime_utc(ticks),
                    ticks.to_string(),
                    plugin.into(),
                    label.into(),
                    text,
                ]
            })
            .collect();
        *r.kernel_identity.key_mut("coverage")? = serde_json::json!(
            "pslist, psscan, thrdscan, dlllist, sessions, netscan, netstat, symlinkscan, userassist, scheduled_tasks, amcache, mftscan ($SI+$FN), unloadedmodules, shimcache and shimcachemem timestamps"
        );
        if let Some(allowed) = &selected {
            let mut names: Vec<_> = allowed.iter().map(|p| p.name()).collect();
            names.sort();
            *r.kernel_identity.key_mut("plugin_filter")? = serde_json::json!(names);
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetimes_convert_to_utc_and_pre_epoch_is_empty() {
        assert_eq!(filetime_utc(EPOCH_TICKS), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            filetime_utc(131_728_902_999_966_832),
            "2018-06-08 00:11:39 UTC"
        );
        assert_eq!(filetime_utc(1), "");
        assert_eq!(
            parse_windows_timestamp_ticks("131728902999966832"),
            Some(131_728_902_999_966_832)
        );
        assert_eq!(
            parse_windows_timestamp_ticks("2018-06-08 00:11:39 UTC"),
            Some(131_728_902_990_000_000)
        );
        assert_eq!(parse_windows_timestamp_ticks("N/A"), None);
    }

    #[test]
    fn every_source_column_exists_in_its_plugin() {
        for (plugin, column, _, description) in SOURCES {
            let columns = plugin.descriptor().columns;
            assert!(*column < columns.len(), "{plugin:?}");
            assert!(
                columns[*column].contains("Time")
                    || columns[*column].contains("Created")
                    || columns[*column].contains("Modified")
                    || columns[*column].contains("LastRun")
                    || columns[*column].contains("LastUpdated")
                    || columns[*column].contains("Update"),
                "{plugin:?} {}",
                columns[*column]
            );
            assert!(description.iter().all(|i| *i < columns.len()), "{plugin:?}");
        }
    }

    #[test]
    fn plugin_filter_accepts_known_aliases_and_rejects_unknown() {
        let filtered = resolve_plugin_filter(&[
            "pslist".into(),
            "windows.shimcachemem".into(),
            "mftscan".into(),
        ])
        .unwrap()
        .unwrap();
        assert!(filtered.contains(&Plugin::WinPslist));
        assert!(filtered.contains(&Plugin::WinShimcacheMem));
        assert!(filtered.contains(&Plugin::WinMftscan));
        assert_eq!(filtered.len(), 3);
        assert!(resolve_plugin_filter(&["not_a_real_plugin".into()]).is_err());
    }
}
