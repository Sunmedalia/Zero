//! Immutable, process-local analysis snapshots, including incomplete evidence.
use crate::bytes::JsonKey as _;
use crate::{
    Job,
    resources::Limits,
    store::{self, Results},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::File,
    io::{BufRead, BufReader, BufWriter, Seek, SeekFrom, Write},
    path::Path,
    time::{Duration, Instant},
};

const STRIDE: usize = 200;

fn forbids_disk_spill(result: &Results) -> bool {
    result.plugin == crate::analysis::Plugin::WinLsass.name()
}

fn result_row_bytes(result: &Results) -> usize {
    result
        .rows
        .capacity()
        .saturating_mul(std::mem::size_of::<Vec<String>>())
        .saturating_add(
            result
                .rows
                .iter()
                .map(|row| {
                    row.capacity()
                        .saturating_mul(std::mem::size_of::<String>())
                        .saturating_add(row.iter().map(String::capacity).sum::<usize>())
                })
                .sum::<usize>(),
        )
}

struct Disk {
    file: tempfile::NamedTempFile,
    offsets: Vec<u64>,
}
struct Snapshot {
    result: Results,
    disk: Option<Disk>,
    total: usize,
    bytes: usize,
    touched: Instant,
    yara_sources: Vec<crate::yara_library::SourceFingerprint>,
}
impl Snapshot {
    fn prepare(
        result: Results,
        yara_sources: Vec<crate::yara_library::SourceFingerprint>,
        memory_remaining: usize,
        directory: &Path,
        job: &Job,
    ) -> Result<Self> {
        job.check()?;
        let no_spill = forbids_disk_spill(&result);
        let bytes = result_row_bytes(&result);
        let mut snapshot = Snapshot {
            total: result.rows.len(),
            result,
            disk: None,
            bytes,
            touched: Instant::now(),
            yara_sources,
        };
        if bytes > memory_remaining {
            ensure!(
                !no_spill,
                "windows.lsass 凭据结果禁止落盘到临时文件，且超出快照内存预算（{bytes} > {memory_remaining} 字节）"
            );
            job.report("结果快照落盘");
            let mut file = tempfile::NamedTempFile::new_in(directory)?;
            let mut offsets = Vec::new();
            {
                struct CountingWriter<W> {
                    inner: W,
                    written: u64,
                }
                impl<W: Write> Write for CountingWriter<W> {
                    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                        let n = self.inner.write(buf)?;
                        self.written += n as u64;
                        Ok(n)
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        self.inner.flush()
                    }
                }
                let mut writer = CountingWriter {
                    inner: BufWriter::with_capacity(64 * 1024, file.as_file_mut()),
                    written: 0,
                };
                for (i, row) in snapshot.result.rows.iter().enumerate() {
                    job.check()?;
                    if i % STRIDE == 0 {
                        offsets.push(writer.written);
                    }
                    serde_json::to_writer(&mut writer, row)?;
                    writer.write_all(b"\n")?;
                }
                writer.flush()?;
            }
            snapshot.result.rows = Vec::new();
            snapshot.disk = Some(Disk { file, offsets });
        }
        job.check()?;
        Ok(snapshot)
    }
}
pub struct Snapshots {
    entries: HashMap<String, Snapshot>,
    limits: Limits,
    directory: tempfile::TempDir,
    sequence: u64,
}
impl Snapshots {
    pub fn new(limits: Limits) -> Result<Self> {
        ensure!(
            limits.snapshot_count > 0 && limits.snapshot_idle_seconds > 0,
            "快照数量和有效期必须大于零"
        );
        Ok(Self {
            entries: HashMap::new(),
            limits,
            directory: tempfile::Builder::new()
                .prefix("zero-snapshots-")
                .tempdir()?,
            sequence: 0,
        })
    }
    pub fn expire(&mut self) {
        self.expire_at(Instant::now());
    }
    fn expire_at(&mut self, now: Instant) {
        let ttl = Duration::from_secs(self.limits.snapshot_idle_seconds);
        self.entries
            .retain(|_, s| now.saturating_duration_since(s.touched) < ttl);
    }
    fn reclaim_memory_for(&mut self, needed: usize) {
        if needed > self.limits.snapshot_memory_bytes {
            return;
        }
        while needed > self.memory_remaining() {
            let Some(oldest) = self
                .entries
                .iter()
                .filter(|(_, s)| s.disk.is_none())
                .min_by_key(|(_, s)| s.touched)
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
    pub fn insert(&mut self, result: Results, job: &Job) -> Result<String> {
        self.expire();
        job.check()?;
        if forbids_disk_spill(&result) {
            self.reclaim_memory_for(result_row_bytes(&result));
        }
        let snapshot = Snapshot::prepare(
            result,
            Vec::new(),
            self.memory_remaining(),
            self.directory.path(),
            job,
        )?;
        self.commit(snapshot, job)
    }
    fn memory_remaining(&self) -> usize {
        let used: usize = self
            .entries
            .values()
            .map(|s| if s.disk.is_none() { s.bytes } else { 0 })
            .sum();
        self.limits.snapshot_memory_bytes.saturating_sub(used)
    }
    /// Slow spill IO must not hold the catalog lock: the protocol thread needs to process cancellation.
    pub fn insert_shared(
        shared: &std::sync::Mutex<Self>,
        result: Results,
        job: &Job,
    ) -> Result<String> {
        Self::insert_shared_with_sources(shared, result, Vec::new(), job)
    }

    pub fn insert_shared_with_sources(
        shared: &std::sync::Mutex<Self>,
        result: Results,
        yara_sources: Vec<crate::yara_library::SourceFingerprint>,
        job: &Job,
    ) -> Result<String> {
        let (remaining, directory) = {
            let mut store = shared.lock().map_err(|_| anyhow::anyhow!("快照锁不可用"))?;
            store.expire();
            if forbids_disk_spill(&result) {
                store.reclaim_memory_for(result_row_bytes(&result));
            }
            (store.memory_remaining(), store.directory.path().to_owned())
        };
        let snapshot = Snapshot::prepare(result, yara_sources, remaining, &directory, job)?;
        shared
            .lock()
            .map_err(|_| anyhow::anyhow!("快照锁不可用"))?
            .commit(snapshot, job)
    }
    fn commit(&mut self, snapshot: Snapshot, job: &Job) -> Result<String> {
        ensure!(
            snapshot.disk.is_some() || snapshot.bytes <= self.memory_remaining(),
            "快照内存预算已被另一个写入占用；请重试"
        );
        job.check()?;
        while self.entries.len() >= self.limits.snapshot_count {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, s)| s.touched)
                .map(|(id, _)| id.clone())
                .context("快照淘汰失败")?;
            self.entries.remove(&oldest);
        }
        self.sequence += 1;
        use sha2::{Digest, Sha256};
        let id = format!(
            "{:x}",
            Sha256::digest(format!(
                "{}:{}",
                self.directory.path().display(),
                self.sequence
            ))
        );
        self.entries.insert(id.clone(), snapshot);
        Ok(id)
    }
    pub fn page(
        &mut self,
        id: &str,
        offset: usize,
        limit: usize,
        output: Option<&Path>,
        job: &Job,
    ) -> Result<Value> {
        ensure!((1..=200).contains(&limit), "limit 必须在 1..=200");
        self.expire();
        let snapshot = self
            .entries
            .get_mut(id)
            .context("result_id 已过期、被淘汰或不属于此服务；请重新执行 zero_analyze")?;
        snapshot.touched = Instant::now();
        if let Some(output) = output {
            crate::yara_library::validate_source_export(output, &snapshot.yara_sources, job)?;
            if let Some(disk) = &snapshot.disk {
                store::export_fallible(
                    output,
                    &snapshot.result,
                    DiskRows::new(disk, 0)?.take(snapshot.total),
                    job,
                )?;
            } else {
                store::export_rows(output, &snapshot.result, snapshot.result.rows.iter(), job)?;
            }
        }
        let rows: Vec<Vec<String>> = if offset >= snapshot.total {
            Vec::new()
        } else if let Some(disk) = &snapshot.disk {
            DiskRows::new(disk, offset)?
                .take(limit)
                .collect::<Result<_>>()?
        } else {
            snapshot
                .result
                .rows
                .iter()
                .skip(offset)
                .take(limit)
                .cloned()
                .collect()
        };
        let next = offset.saturating_add(rows.len());
        let mut value = serde_json::to_value(snapshot.result.metadata())?;
        *value.key_mut("rows")? = json!(rows);
        *value.key_mut("result_id")? = json!(id);
        *value.key_mut("total_rows")? = json!(snapshot.total);
        *value.key_mut("offset")? = json!(offset);
        *value.key_mut("next_offset")? = if next < snapshot.total {
            json!(next)
        } else {
            Value::Null
        };
        if let Some(output) = output {
            *value.key_mut("output")? = json!(output);
        }
        Ok(value)
    }
}
struct DiskRows {
    reader: BufReader<File>,
    line: String,
}
impl DiskRows {
    fn new(disk: &Disk, offset: usize) -> Result<Self> {
        let mut reader = BufReader::new(File::open(disk.file.path())?);
        reader.seek(SeekFrom::Start(
            *disk.offsets.get(offset / STRIDE).unwrap_or(&0),
        ))?;
        let mut line = String::new();
        for _ in 0..offset % STRIDE {
            line.clear();
            reader.read_line(&mut line)?;
        }
        line.clear();
        Ok(Self { reader, line })
    }
}
impl Iterator for DiskRows {
    type Item = Result<Vec<String>>;
    fn next(&mut self) -> Option<Self::Item> {
        self.line.clear();
        match self.reader.read_line(&mut self.line) {
            Ok(0) => None,
            Ok(_) => Some(serde_json::from_str(&self.line).map_err(Into::into)),
            Err(e) => Some(Err(e.into())),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn result() -> Results {
        serde_json::from_value(json!({"plugin":"test","columns":["PID"],"rows":(0..405).map(|i|vec![i.to_string()]).collect::<Vec<_>>(),"complete":false,"diagnostics":["missing page"],"banner":"","symbol":"","page_table":0,"historical":false})).unwrap()
    }
    #[test]
    fn cancellation_during_spill_keeps_catalog_available_and_removes_temporary_file() -> Result<()>
    {
        use std::sync::{Arc, Barrier, Mutex};
        let snapshots = Arc::new(Mutex::new(Snapshots::new(Limits {
            snapshot_memory_bytes: 0,
            ..Default::default()
        })?));
        let barrier = Arc::new(Barrier::new(2));
        let checkpoint = barrier.clone();
        let job = Job::new(move |message| {
            if message == "结果快照落盘" {
                checkpoint.wait();
                checkpoint.wait();
            }
        });
        let worker_job = job.clone();
        let store = snapshots.clone();
        let worker =
            std::thread::spawn(move || Snapshots::insert_shared(&store, result(), &worker_job));
        barrier.wait();
        let available = snapshots.try_lock().is_ok();
        job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        barrier.wait();
        assert!(worker.join().unwrap().is_err());
        assert!(
            available,
            "spilling must not block catalog access and protocol cancellation"
        );
        let snapshots = snapshots.lock().unwrap();
        assert!(snapshots.entries.is_empty());
        assert_eq!(std::fs::read_dir(snapshots.directory.path())?.count(), 0);
        Ok(())
    }
    #[test]
    fn spills_pages_exports_expires_and_evicts_without_losing_diagnostics() -> Result<()> {
        let mut snapshots = Snapshots::new(Limits {
            snapshot_memory_bytes: 0,
            snapshot_count: 1,
            ..Default::default()
        })?;
        let job = Job::default();
        let id = snapshots.insert(result(), &job)?;
        let page = snapshots.page(&id, 199, 3, None, &job)?;
        assert_eq!(page["rows"], json!([["199"], ["200"], ["201"]]));
        assert_eq!(page["complete"], false);
        assert_eq!(page["diagnostics"], json!(["missing page"]));
        assert_eq!(
            snapshots.page(&id, usize::MAX, 2, None, &job)?["rows"],
            json!([])
        );
        let directory = tempfile::tempdir()?;
        snapshots.page(&id, 0, 1, Some(&directory.path().join("all.json")), &job)?;
        assert_eq!(
            store::exported(&directory.path().join("all.json"))?.rows,
            result().rows
        );
        let disk = snapshots.entries[&id]
            .disk
            .as_ref()
            .unwrap()
            .file
            .path()
            .to_owned();
        let next = snapshots.insert(result(), &job)?;
        assert!(!disk.exists());
        assert!(snapshots.page(&id, 0, 1, None, &job).is_err());
        let after_expiry = snapshots.entries[&next].touched + Duration::from_secs(1801);
        snapshots.expire_at(after_expiry);
        assert!(snapshots.page(&next, 0, 1, None, &job).is_err());
        Ok(())
    }

    #[test]
    fn windows_lsass_snapshot_never_spills_to_disk_under_memory_pressure() -> Result<()> {
        let lsass_result = || -> Results {
            serde_json::from_value(json!({
                "plugin": "windows.lsass",
                "columns": ["PID", "Credential"],
                "rows": [["500", "Password=TopSecretPlaintext!"]],
                "complete": false,
                "diagnostics": ["synthetic layout"],
                "banner": "",
                "symbol": "",
                "page_table": 0,
                "historical": false
            }))
            .unwrap()
        };
        let job = Job::default();

        // 1. When snapshot memory budget is 0, windows.lsass MUST refuse disk spill and leave 0 temp files.
        let mut tight = Snapshots::new(Limits {
            snapshot_memory_bytes: 0,
            snapshot_count: 2,
            ..Default::default()
        })?;
        let err = tight.insert(lsass_result(), &job).unwrap_err();
        assert!(err.to_string().contains("禁止落盘"), "{err:#}");
        assert_eq!(std::fs::read_dir(tight.directory.path())?.count(), 0);

        // 2. When memory budget fits windows.lsass (even after evicting an earlier in-memory entry),
        //    it stays strictly in RAM (`disk.is_none()`) with 0 temp files written.
        let row_bytes = result_row_bytes(&lsass_result());
        let mut exact = Snapshots::new(Limits {
            snapshot_memory_bytes: row_bytes + 64,
            snapshot_count: 4,
            ..Default::default()
        })?;
        let filler: Results = serde_json::from_value(json!({
            "plugin": "windows.pslist",
            "columns": ["PID"],
            "rows": [["4", "System"]],
            "complete": true,
            "diagnostics": [],
            "banner": "",
            "symbol": "",
            "page_table": 0,
            "historical": false
        }))
        .unwrap();
        let _old_id = exact.insert(filler, &job)?;
        let lsass_id = exact.insert(lsass_result(), &job)?;
        assert!(exact.entries[&lsass_id].disk.is_none());
        assert_eq!(std::fs::read_dir(exact.directory.path())?.count(), 0);
        let page = exact.page(&lsass_id, 0, 10, None, &job)?;
        assert_eq!(page["rows"][0][1], "Password=TopSecretPlaintext!");
        Ok(())
    }
}
