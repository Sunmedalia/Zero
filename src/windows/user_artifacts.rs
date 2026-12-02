//! Bounded user-memory scans. Layout facts: Volatility 3 v2.28 service/conhost ISFs.
//! These are independent Rust parsers, not runtime Python plugins.
use super::user_layout::{self, ConsoleLayout, ServiceLayout};
use super::*;
use crate::bytes::{MapAt as _, Row as _};
use std::collections::BTreeSet;
fn layout_tag_offset(layout: &ServiceLayout) -> Result<u64> {
    layout
        .fields
        .get("Tag")
        .copied()
        .context("服务记录缺少 Tag 偏移")
}
const SCAN_LIMIT: u64 = 128 * 1024 * 1024;
const MAX_CONSOLE_SCREENS: usize = 8;
const MAX_CONSOLE_ROWS: usize = 4096;
const MAX_CONSOLE_ROW_LEN: usize = 2048;
const MAX_CONSOLE_SCREEN_CHARS: usize = 65536;

/// Volatility 3 `ROW._valid_dbcs` 字符单元属性校验。
fn valid_dbcs(dbcs_attr: u8, text_attr_msb: u8) -> bool {
    text_attr_msb == 0
        && matches!(
            dbcs_attr,
            0x00 | 0x01
                | 0x02
                | 0x08
                | 0x10
                | 0x18
                | 0x20
                | 0x28
                | 0x30
                | 0x48
                | 0x50
                | 0x58
                | 0x60
                | 0x68
                | 0x70
                | 0x78
                | 0x80
                | 0x88
                | 0x98
                | 0xa0
                | 0xa8
                | 0xb8
                | 0xc0
                | 0xc8
                | 0xd8
                | 0xe0
                | 0xe8
                | 0xf0
                | 0xf8
        )
}

fn read_signed_i16(vm: &Memory<'_>, address: u64) -> Result<i16> {
    let raw = u16::try_from(vm.uint(address, 2)?)?;
    Ok(i16::from_le_bytes(raw.to_le_bytes()))
}

fn read_screen_buffer(
    vm: &Memory<'_>,
    screen: u64,
    layout: &ConsoleLayout,
    remaining_chars: &mut usize,
    job: &Job,
) -> Result<Vec<String>> {
    let tbi = vm.pointer(add(screen, layout.text_buffer_info)?)?;
    ensure!(user(vm, tbi), "TextBufferInfo 地址无效");
    let capacity_raw = read_signed_i16(vm, add(tbi, layout.buffer_capacity)?)?;
    ensure!(
        capacity_raw > 0 && capacity_raw <= i16::try_from(MAX_CONSOLE_ROWS)?,
        "屏幕缓冲容量无效"
    );
    let capacity = usize::try_from(capacity_raw)?;
    let start_raw = read_signed_i16(vm, add(tbi, layout.buffer_start)?)?;
    ensure!(start_raw >= 0, "屏幕缓冲起始索引无效");
    let start = usize::try_from(start_raw)?;
    let buffer_rows = vm.pointer(add(tbi, layout.buffer_rows)?)?;
    ensure!(user(vm, buffer_rows), "BufferRows 地址无效");

    let mut rows = Vec::new();
    for i in 0..capacity {
        job.check()?;
        if *remaining_chars == 0 {
            break;
        }
        let index = (start + i) % capacity;
        let row_addr = if layout.row_inline {
            let delta = u64::try_from(index)?
                .checked_mul(layout.row_size)
                .context("内联行偏移溢出")?;
            add(buffer_rows, delta)?
        } else {
            let delta = u64::try_from(index)?
                .checked_mul(8)
                .context("行指针表偏移溢出")?;
            match vm.pointer(add(buffer_rows, delta)?) {
                Ok(ptr) => ptr,
                Err(_) => break,
            }
        };
        if !user(vm, row_addr) {
            break;
        }
        let Ok(len_addr) = user_layout::signed_add(row_addr, layout.row_length) else {
            break;
        };
        let Ok(row_len_raw) = read_signed_i16(vm, len_addr) else {
            break;
        };
        if row_len_raw == 0 {
            rows.push(String::new());
            continue;
        }
        let Ok(row_len) = usize::try_from(row_len_raw) else {
            break;
        };
        if row_len > MAX_CONSOLE_ROW_LEN {
            break;
        }
        let Ok(chars_ptr) = vm.pointer(add(row_addr, layout.char_row)?) else {
            break;
        };
        if !user(vm, chars_ptr) {
            break;
        }
        let mut raw = vec![0u8; row_len * 3];
        if vm.read(chars_ptr, &mut raw).is_err() {
            break;
        }
        let mut units = Vec::with_capacity(row_len);
        for cell in raw.chunks_exact(3) {
            let (lo, hi, dbcs) = (*cell.at(0)?, *cell.at(1)?, *cell.at(2)?);
            if valid_dbcs(dbcs, hi) {
                units.push(u16::from_le_bytes([lo, hi]));
            }
        }
        let mut line = String::from_utf16_lossy(&units);
        let trimmed_len = line.trim_end().len();
        line.truncate(trimmed_len);
        let char_count = line.chars().count();
        if char_count > *remaining_chars {
            line = line.chars().take(*remaining_chars).collect();
            *remaining_chars = 0;
        } else {
            *remaining_chars -= char_count;
        }
        rows.push(line);
    }

    while rows.last().is_some_and(|line| line.trim_end().is_empty()) {
        rows.pop();
    }
    Ok(rows)
}

fn read_screen_text(
    vm: &Memory<'_>,
    candidate: u64,
    layout: &ConsoleLayout,
    job: &Job,
) -> Result<String> {
    let mut roots = Vec::new();
    for field in [layout.current_screen_buffer, layout.get_screen_buffer] {
        if let Ok(ptr) = add(candidate, field).and_then(|addr| vm.pointer(addr))
            && user(vm, ptr)
            && !roots.contains(&ptr)
        {
            roots.push(ptr);
        }
    }
    let mut seen = HashSet::new();
    let mut remaining_chars = MAX_CONSOLE_SCREEN_CHARS;
    let mut blocks = Vec::new();
    for root in roots {
        let mut current = root;
        while user(vm, current) && seen.len() < MAX_CONSOLE_SCREENS && seen.insert(current) {
            job.check()?;
            if remaining_chars == 0 {
                break;
            }
            if let Ok(lines) = read_screen_buffer(vm, current, layout, &mut remaining_chars, job)
                && !lines.is_empty()
            {
                blocks.push(lines.join("\n"));
            }
            current = add(current, layout.screen_next)
                .and_then(|addr| vm.pointer(addr))
                .unwrap_or_default();
        }
    }
    Ok(blocks.join("\n---\n"))
}
fn user(vm: &Memory<'_>, address: u64) -> bool {
    address >= 0x10000 && !vm.kernel(address) && vm.paging().is_ok_and(|p| p.canonical(address))
}
fn wide_string(vm: &Memory<'_>, address: u64) -> Result<String> {
    ensure!(
        user(vm, address) && address.is_multiple_of(2),
        "无效用户字符串地址"
    );
    let mut units = Vec::new();
    for i in 0..2048 {
        let n = u16::try_from(vm.uint(add(address, i * 2)?, 2)?)?;
        if n == 0 {
            return String::from_utf16(&units).context("用户字符串 UTF-16 无效");
        }
        units.push(n);
    }
    bail!("用户字符串未终止/超限")
}
fn command(vm: &Memory<'_>, address: u64) -> Result<String> {
    let length = vm.uint(add(address, 16)?, 4)?;
    let allocated = vm.uint(add(address, 24)?, 4)?;
    ensure!(
        length > 0 && length <= 32768 && allocated >= length && allocated <= 32768,
        "命令字符串长度无效"
    );
    let source = if allocated < 8 {
        address
    } else {
        vm.pointer(address)?
    };
    ensure!(user(vm, source), "命令字符串指针无效");
    let mut b = vec![0; usize::try_from(length)? * 2];
    vm.read(source, &mut b)?;
    String::from_utf16(
        &b.chunks_exact(2)
            .map(|b| crate::bytes::le_u16(b, 0).unwrap_or(0))
            .collect::<Vec<_>>(),
    )
    .context("命令 UTF-16 无效")
}
impl Windows<'_> {
    /// 尽力从用户注册表 hive 的 `Console` 键读取历史缓冲配置，放宽扫描上界并记录到元数据。
    fn console_registry_settings(&self, job: &Job) -> Result<(u16, u16, Vec<u32>, Vec<u32>)> {
        let mut history_sizes = BTreeSet::new();
        let mut buffer_counts = BTreeSet::new();
        let query = Options {
            key: "Console".into(),
            ..Options::default()
        };
        if let Ok(reg) = self.registry_plugin(Plugin::WinPrintkey, &query, job) {
            for row in &reg.rows {
                if row.cell(2) != "Value" {
                    continue;
                }
                let name = row.cell(3);
                let parsed = row
                    .cell(5)
                    .trim()
                    .strip_prefix("0x")
                    .or_else(|| row.cell(5).trim().strip_prefix("0X"))
                    .and_then(|hex_str| u32::from_str_radix(hex_str, 16).ok())
                    .or_else(|| row.cell(5).trim().parse::<u32>().ok());
                let Some(value) = parsed else {
                    continue;
                };
                if name.eq_ignore_ascii_case("HistoryBufferSize") && value > 0 {
                    history_sizes.insert(value);
                } else if name.eq_ignore_ascii_case("NumberOfHistoryBuffers") && value > 0 {
                    buffer_counts.insert(value);
                }
            }
        }
        job.check()?;
        let max_history = history_sizes.iter().copied().max().map_or(4096u16, |v| {
            u16::try_from(v.clamp(4096, 16384)).unwrap_or(16384)
        });
        let max_buffers = buffer_counts
            .iter()
            .copied()
            .max()
            .map_or(64u16, |v| u16::try_from(v.clamp(64, 256)).unwrap_or(256));
        Ok((
            max_history,
            max_buffers,
            history_sizes.into_iter().collect(),
            buffer_counts.into_iter().collect(),
        ))
    }

    pub(super) fn user_artifacts(
        &self,
        plugin: Plugin,
        options: &Options,
        job: &Job,
    ) -> Result<Results> {
        let mut result = self.result(plugin);
        let (processes, diagnostics) = self.processes_partial(job)?;
        result.complete = diagnostics.is_empty();
        result.diagnostics = diagnostics;
        let (max_history_limit, max_buffers_limit) = if plugin == Plugin::WinConsoles {
            let (max_h, max_b, reg_h, reg_b) = self.console_registry_settings(job)?;
            if !reg_h.is_empty() || !reg_b.is_empty() {
                *result
                    .kernel_identity
                    .key_mut("console_registry_settings")? = serde_json::json!({
                    "history_buffer_sizes": reg_h,
                    "number_of_history_buffers": reg_b,
                });
            }
            (max_h, max_b)
        } else {
            (4096u16, 64u16)
        };
        for p in processes
            .into_iter()
            .filter(|p| options.pid.is_none_or(|pid| p.pid == u64::from(pid)))
        {
            let expected = if plugin == Plugin::WinSvcscan {
                "services.exe"
            } else {
                "conhost.exe"
            };
            if !p.name.eq_ignore_ascii_case(expected) {
                continue;
            }
            job.check()?;
            let read = (|| -> Result<()> {
                let vm = self.process_memory(&p)?;
                let arch = Architecture::from_isf(self.vm.isf)?;
                let mut dll_result = self.result(Plugin::WinDlllist);
                let modules = self.dlls(&p, job, &mut dll_result)?;
                if !dll_result.complete {
                    result.complete = false;
                    result.diagnostics.extend(dll_result.diagnostics);
                }
                let base = modules
                    .iter()
                    .find(|m| {
                        m.2.rsplit(['\\', '/'])
                            .next()
                            .is_some_and(|name| name.eq_ignore_ascii_case(expected))
                    })
                    .map(|m| m.0)
                    .context("缺少可验证的进程 PE 模块")?;
                let version = match network_layout::file_version(&vm, base) {
                    Ok(version) => version,
                    Err(e) if plugin == Plugin::WinSvcscan => {
                        let version = self.declared_kernel_version()?;
                        user_layout::service(arch, version)?;
                        Self::issue(
                            &mut result,
                            format!("PID {} services identity", p.pid),
                            format!("PE 版本不可读，使用声明的内核构建布局: {e:#}"),
                        );
                        version
                    }
                    Err(e) => return Err(e),
                };
                let service_layout = if plugin == Plugin::WinSvcscan {
                    Some(user_layout::service(arch, version)?)
                } else {
                    None
                };
                let console_layout = if plugin != Plugin::WinSvcscan {
                    Some(user_layout::console(arch, version)?)
                } else {
                    None
                };
                let source = service_layout
                    .as_ref()
                    .map(|l| l.source.as_str())
                    .or_else(|| console_layout.as_ref().map(|l| l.source.as_str()))
                    .unwrap_or_default();
                *result
                    .kernel_identity
                    .key_mut(format!("pid{}_layout", p.pid))? = serde_json::json!({"file_version":version,"source":source,"validation":"synthetic"});
                Self::issue(
                    &mut result,
                    format!("PID {} layout", p.pid),
                    "版本布局尚未完成此精确 PE 身份的真实样本验收",
                );
                let vads = self.vads_partial(&p, job, Some(&mut result))?;
                let mut scanned = 0;
                let mut seen = HashSet::new();
                let mut missing = 0;
                for vad in vads {
                    let mut address = vad.start;
                    while address < vad.end {
                        job.check()?;
                        if scanned >= SCAN_LIMIT {
                            Self::issue(
                                &mut result,
                                format!("PID {} scan", p.pid),
                                "达到 128 MiB 扫描上限",
                            );
                            return Ok(());
                        }
                        let length = (vad.end - address).min(4096) as usize;
                        let mut bytes = vec![0; length];
                        if vm.read(address, &mut bytes).is_err() {
                            missing += 1;
                            address += length as u64;
                            scanned += length as u64;
                            continue;
                        }
                        if plugin == Plugin::WinSvcscan {
                            let Some(layout) = service_layout.as_ref() else {
                                break;
                            };
                            let tag: &[u8] = if version[0] < 6 { b"sErv" } else { b"serH" };
                            for hit in memchr::memmem::find_iter(&bytes, tag) {
                                let header = address + hit as u64;
                                let record = if version[0] < 6 {
                                    header
                                        .checked_sub(layout_tag_offset(layout)?)
                                        .context("service tag 下溢")
                                } else {
                                    vm.pointer(add(header, layout.header_record)?)
                                };
                                if let Ok(record) = record {
                                    self.services_chain(
                                        &vm,
                                        record,
                                        layout,
                                        &mut seen,
                                        &mut result,
                                        job,
                                    )?;
                                }
                            }
                        } else {
                            for at in (0..length).step_by(8) {
                                let candidate = address + at as u64;
                                // Cheap local structural tests before reading candidate pointers.
                                if plugin == Plugin::WinCmdscan {
                                    if at + 42 > bytes.len() {
                                        continue;
                                    }
                                    let max =
                                        u16::from_le_bytes(bytes.at(at + 40..at + 42)?.try_into()?);
                                    if !(1..=4096).contains(&max) {
                                        continue;
                                    }
                                    let begin =
                                        u64::from_le_bytes(bytes.at(at + 16..at + 24)?.try_into()?);
                                    let end =
                                        u64::from_le_bytes(bytes.at(at + 24..at + 32)?.try_into()?);
                                    if !user(&vm, begin)
                                        || end <= begin
                                        || end - begin > u64::from(max) * 32
                                        || !(end - begin).is_multiple_of(32)
                                    {
                                        continue;
                                    }
                                    if let Ok((app, commands)) = history(&vm, candidate, job)
                                        && seen.insert(candidate)
                                    {
                                        for (index, text) in commands.into_iter().enumerate() {
                                            result.rows.push(vec![
                                                p.pid.to_string(),
                                                p.name.clone(),
                                                hex(candidate),
                                                app.clone(),
                                                index.to_string(),
                                                text,
                                            ]);
                                        }
                                    }
                                } else {
                                    let Some(layout) = console_layout.as_ref() else {
                                        continue;
                                    };
                                    let size_offset = 0;
                                    if at + size_offset + 6 > bytes.len() {
                                        continue;
                                    }
                                    let maximum = u16::from_le_bytes(
                                        bytes
                                            .at(at + size_offset..at + size_offset + 2)?
                                            .try_into()?,
                                    );
                                    let buffers = u16::from_le_bytes(
                                        bytes
                                            .at(at + size_offset + 4..at + size_offset + 6)?
                                            .try_into()?,
                                    );
                                    if !(1..=max_history_limit).contains(&maximum)
                                        || !(1..=max_buffers_limit).contains(&buffers)
                                    {
                                        continue;
                                    }
                                    let Some(candidate) =
                                        (address + at as u64).checked_sub(layout.maximum)
                                    else {
                                        continue;
                                    };
                                    if !user(&vm, candidate) {
                                        continue;
                                    }
                                    let read = (|| -> Result<Vec<String>> {
                                        let slot =
                                            user_layout::signed_add(candidate, layout.history)?;
                                        let head = vm.pointer(slot)?;
                                        let flink = vm.pointer(head)?;
                                        let blink = vm.pointer(add(head, 8)?)?;
                                        ensure!(
                                            user(&vm, flink)
                                                && user(&vm, blink)
                                                && vm.pointer(add(flink, 8)?)? == head
                                                && vm.pointer(blink)? == head,
                                            "console 双向链表不一致"
                                        );
                                        let count = vm.uint(add(slot, 8)?, 2)?;
                                        ensure!(
                                            count <= u64::from(buffers),
                                            "console history count 越界"
                                        );
                                        let title = wide_string(
                                            &vm,
                                            vm.pointer(add(candidate, layout.title)?)?,
                                        )?;
                                        ensure!(!title.is_empty(), "console 标题为空");
                                        let screen_text =
                                            read_screen_text(&vm, candidate, layout, job)?;
                                        Ok(vec![
                                            p.pid.to_string(),
                                            p.name.clone(),
                                            hex(candidate),
                                            title,
                                            maximum.to_string(),
                                            count.to_string(),
                                            screen_text,
                                        ])
                                    })();
                                    if let Ok(row) = read
                                        && seen.insert(candidate)
                                    {
                                        result.rows.push(row);
                                    }
                                }
                            }
                        }
                        address += length as u64;
                        scanned += length as u64;
                    }
                }
                if missing > 0 {
                    Self::issue(
                        &mut result,
                        format!("PID {} scan", p.pid),
                        format!("{missing} 个不可读内存块"),
                    );
                }
                Ok(())
            })();
            if let Err(e) = read {
                job.check()?;
                Self::issue(
                    &mut result,
                    format!("PID {} {expected}", p.pid),
                    format!("{e:#}"),
                );
            }
        }
        Ok(result)
    }
    fn services_chain(
        &self,
        vm: &Memory<'_>,
        mut record: u64,
        layout: &ServiceLayout,
        seen: &mut HashSet<u64>,
        r: &mut Results,
        job: &Job,
    ) -> Result<()> {
        let mut chain = HashSet::new();
        for _ in 0..65536 {
            job.check()?;
            if record == 0 {
                return Ok(());
            }
            if !chain.insert(record) {
                Self::issue(r, "service chain", "服务链循环");
                return Ok(());
            }
            if seen.contains(&record) {
                return Ok(());
            }
            let read = (|| -> Result<(Vec<String>, u64)> {
                ensure!(
                    user(vm, record) && record.is_multiple_of(layout.pointer_size as u64),
                    "service record 地址无效"
                );
                let start = vm.uint(add(record, *layout.fields.at("Start")?)?, 4)?;
                let kind = vm.uint(add(record, *layout.fields.at("Type")?)?, 4)?;
                let state = vm.uint(add(record, *layout.fields.at("State")?)?, 4)?;
                ensure!(
                    start <= 4 && (1..=7).contains(&state) && kind != 0 && kind & !0x3ff == 0,
                    "service record 枚举无效"
                );
                let name = wide_string(
                    vm,
                    vm.pointer(add(record, *layout.fields.at("ServiceName")?)?)?,
                )?;
                ensure!(!name.is_empty(), "service 名称为空");
                let display = match vm
                    .pointer(add(record, *layout.fields.at("DisplayName")?)?)
                    .and_then(|pointer| wide_string(vm, pointer))
                {
                    Ok(text) => text,
                    Err(e) => {
                        Self::issue(r, format!("service {record:#x} display"), e);
                        String::new()
                    }
                };
                let mut pid = String::new();
                let mut binary = String::new();
                if state == 4 {
                    let read_binary = (|| -> Result<()> {
                        let pointer = vm.pointer(add(
                            record,
                            *layout.fields.at(if kind & 0x30 != 0 {
                                "ServiceProcess"
                            } else {
                                "DriverName"
                            })?,
                        )?)?;
                        ensure!(user(vm, pointer), "运行中服务指针无效");
                        if kind & 0x30 != 0 {
                            pid = vm.uint(add(pointer, layout.pid)?, 4)?.to_string();
                            binary = wide_string(vm, vm.pointer(add(pointer, layout.binary)?)?)?;
                        } else {
                            binary = wide_string(vm, pointer)?;
                        }
                        Ok(())
                    })();
                    if let Err(e) = read_binary {
                        Self::issue(r, format!("service {record:#x} binary"), e);
                    }
                }
                Ok((
                    vec![
                        pid,
                        hex(record),
                        name,
                        display,
                        state.to_string(),
                        start.to_string(),
                        format!("{kind:#x}"),
                        binary,
                    ],
                    if let Some(offset) = layout.previous {
                        vm.pointer(add(record, offset)?)?
                    } else {
                        0
                    },
                ))
            })();
            match read {
                Ok((row, previous)) => {
                    seen.insert(record);
                    r.rows.push(row);
                    record = previous;
                }
                Err(e) => {
                    if !chain.is_empty() && chain.len() > 1 {
                        Self::issue(r, format!("service record {record:#x}"), format!("{e:#}"));
                    }
                    return Ok(());
                }
            }
        }
        Self::issue(r, "service chain", "服务链超过 65536 项");
        Ok(())
    }
}
fn history(vm: &Memory<'_>, address: u64, job: &Job) -> Result<(String, Vec<String>)> {
    let app = command(vm, add(address, 48)?)?;
    let begin = vm.pointer(add(address, 16)?)?;
    let end = vm.pointer(add(address, 24)?)?;
    let capacity = vm.pointer(add(address, 32)?)?;
    let max = vm.uint(add(address, 40)?, 2)?;
    ensure!(
        user(vm, begin)
            && begin <= end
            && end <= capacity
            && (end - begin).is_multiple_of(32)
            && (capacity - begin).is_multiple_of(32)
            && (capacity - begin) / 32 <= max
            && max <= 4096,
        "命令 vector 无效"
    );
    let mut commands = Vec::new();
    for at in (begin..end).step_by(32) {
        job.check()?;
        commands.push(command(vm, at)?);
    }
    ensure!(!commands.is_empty(), "命令历史为空");
    Ok((app, commands))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fixture, image, put};
    use super::*;
    #[test]
    fn command_vector_validates_strings_capacity_and_bounds() {
        let (mut b, isf) = fixture();
        put(&mut b, 0x1000, 0x2003);
        let text = |b: &mut [u8], at: usize, s: &str| {
            let units: Vec<_> = s.encode_utf16().collect();
            for (i, u) in units.iter().enumerate() {
                b[at + i * 2..at + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            b[at + 16..at + 20].copy_from_slice(&(units.len() as u32).to_le_bytes());
            b[at + 24..at + 28].copy_from_slice(&7u32.to_le_bytes());
        };
        put(&mut b, 0x1b010, 0x14000);
        put(&mut b, 0x1b018, 0x14020);
        put(&mut b, 0x1b020, 0x14040);
        b[0x1b028..0x1b02a].copy_from_slice(&50u16.to_le_bytes());
        text(&mut b, 0x1b030, "cmd.exe");
        text(&mut b, 0x1c000, "whoami");
        let img = image(&b);
        let vm = Memory::new(&img, 0x1000, &isf, None);
        assert_eq!(
            history(&vm, 0x13000, &Job::default()).unwrap(),
            ("cmd.exe".into(), vec!["whoami".into()])
        );
        put(&mut b, 0x1b020, 0x14010);
        let img = image(&b);
        let vm = Memory::new(&img, 0x1000, &isf, None);
        assert!(history(&vm, 0x13000, &Job::default()).is_err());
    }
    #[test]
    fn service_records_keep_runtime_ownership_and_detect_bad_layout() {
        let (mut b, isf) = fixture();
        put(&mut b, 0x1000, 0x2003);
        b[0x1b024..0x1b028].copy_from_slice(&2u32.to_le_bytes());
        b[0x1b048..0x1b04c].copy_from_slice(&16u32.to_le_bytes());
        b[0x1b04c..0x1b050].copy_from_slice(&4u32.to_le_bytes());
        put(&mut b, 0x1b038, 0x14000);
        put(&mut b, 0x1b040, 0x14040);
        put(&mut b, 0x1b0e8, 0x15000);
        put(&mut b, 0x1d018, 0x14080);
        b[0x1d020..0x1d024].copy_from_slice(&123u32.to_le_bytes());
        for (at, text) in [
            (0x1c000, "Svc"),
            (0x1c040, "Service"),
            (0x1c080, "C:\\svc.exe"),
        ] {
            let bytes: Vec<u8> = text
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            b[at..at + bytes.len()].copy_from_slice(&bytes);
        }
        let img = image(&b);
        let engine = Windows {
            vm: Memory::new(&img, 0x1000, &isf, None),
            base: super::super::tests::K,
            pdb: PdbIdentity::from_isf(&isf).unwrap(),
        };
        let mut r = engine.result(Plugin::WinSvcscan);
        let mut seen = HashSet::new();
        engine
            .services_chain(
                &engine.vm,
                0x13000,
                &user_layout::service(Architecture::X64, [10, 0, 15063, 0]).unwrap(),
                &mut seen,
                &mut r,
                &Job::default(),
            )
            .unwrap();
        assert_eq!(r.rows[0][0], "123");
        assert_eq!(r.rows[0][7], "C:\\svc.exe");
        let mut r = engine.result(Plugin::WinSvcscan);
        engine
            .services_chain(
                &engine.vm,
                0x13000,
                &user_layout::service(Architecture::X64, [10, 0, 19041, 0]).unwrap(),
                &mut HashSet::new(),
                &mut r,
                &Job::default(),
            )
            .unwrap();
        assert_eq!(r.rows.len(), 1);
        assert!(r.rows[0][7].is_empty());
        assert!(!r.complete);
    }
    #[test]
    fn console_screen_buffer_recovers_pointer_array_and_inline_rows_with_wrap() {
        let write_cells = |b: &mut [u8], at: usize, text: &str, bad_tail: bool| {
            let mut off = at;
            for ch in text.encode_utf16() {
                b[off..off + 2].copy_from_slice(&ch.to_le_bytes());
                b[off + 2] = 0x00;
                off += 3;
            }
            if bad_tail {
                b[off..off + 2].copy_from_slice(&(b'X' as u16).to_le_bytes());
                b[off + 2] = 0x05; // 非法 DbcsAttribute，应被过滤
            }
        };

        // 1) Win10 19041: RowInline = false (pointer array to _ROW) + ring wrap (start = 1, cap = 3)
        let (mut b, isf) = fixture();
        put(&mut b, 0x1000, 0x2003);
        let layout_19041 = user_layout::console(Architecture::X64, [10, 0, 19041, 0]).unwrap();
        // VA 0x13000 -> PA 0x1b000; VA 0x14000 -> PA 0x1c000; VA 0x15000 -> PA 0x1d000
        let console_va = 0x13000u64;
        let screen_va = 0x14000u64;
        let tbi_va = 0x14100u64;
        let ptrs_va = 0x14200u64;
        let row0_va = 0x14300u64;
        let row1_va = 0x14400u64;
        let row2_va = 0x14500u64;
        let cells0_va = 0x15000u64;
        let cells1_va = 0x15100u64;
        let cells2_va = 0x15200u64;
        let pa = |va: u64| -> usize { (va + 0x8000) as usize };

        put(
            &mut b,
            pa(console_va + layout_19041.current_screen_buffer),
            screen_va,
        );
        put(
            &mut b,
            pa(screen_va + layout_19041.text_buffer_info),
            tbi_va,
        );
        put(&mut b, pa(tbi_va + layout_19041.buffer_rows), ptrs_va);
        b[pa(tbi_va + layout_19041.buffer_capacity)..pa(tbi_va + layout_19041.buffer_capacity) + 2]
            .copy_from_slice(&3i16.to_le_bytes());
        b[pa(tbi_va + layout_19041.buffer_start)..pa(tbi_va + layout_19041.buffer_start) + 2]
            .copy_from_slice(&1i16.to_le_bytes());
        // Logical order with start=1, cap=3: idx 1 -> idx 2 -> idx 0 (trailing empty)
        put(&mut b, pa(ptrs_va), row0_va);
        put(&mut b, pa(ptrs_va + 8), row1_va);
        put(&mut b, pa(ptrs_va + 16), row2_va);
        for (row_va, cells_va, len) in [
            (row0_va, cells0_va, 3i16),
            (row1_va, cells1_va, 7i16),
            (row2_va, cells2_va, 6i16),
        ] {
            put(&mut b, pa(row_va + layout_19041.char_row), cells_va);
            let len_pa = pa(user_layout::signed_add(row_va, layout_19041.row_length).unwrap());
            b[len_pa..len_pa + 2].copy_from_slice(&len.to_le_bytes());
        }
        write_cells(&mut b, pa(cells0_va), "   ", false);
        write_cells(&mut b, pa(cells1_va), "C:\\>id", true); // 6 valid chars + 1 bad DBCS
        write_cells(&mut b, pa(cells2_va), "admin ", false);

        let img = image(&b);
        let vm = Memory::new(&img, 0x1000, &isf, None);
        let text = read_screen_text(&vm, console_va, &layout_19041, &Job::default()).unwrap();
        assert_eq!(text, "C:\\>id\nadmin");

        // 2) Win11 22000: RowInline = true (stride 480, negative RowLength = -18, CharRow = 0)
        let (mut b2, isf2) = fixture();
        put(&mut b2, 0x1000, 0x2003);
        let layout_22000 = user_layout::console(Architecture::X64, [10, 0, 22000, 0]).unwrap();
        let rows_base_va = 0x14200u64;
        put(
            &mut b2,
            pa(console_va + layout_22000.current_screen_buffer),
            screen_va,
        );
        put(
            &mut b2,
            pa(screen_va + layout_22000.text_buffer_info),
            tbi_va,
        );
        put(&mut b2, pa(tbi_va + layout_22000.buffer_rows), rows_base_va);
        b2[pa(tbi_va + layout_22000.buffer_capacity)
            ..pa(tbi_va + layout_22000.buffer_capacity) + 2]
            .copy_from_slice(&2i16.to_le_bytes());
        b2[pa(tbi_va + layout_22000.buffer_start)..pa(tbi_va + layout_22000.buffer_start) + 2]
            .copy_from_slice(&1i16.to_le_bytes());
        let r0 = rows_base_va;
        let r1 = rows_base_va + layout_22000.row_size;
        put(&mut b2, pa(r0 + layout_22000.char_row), cells0_va);
        let r0_len = pa(user_layout::signed_add(r0, layout_22000.row_length).unwrap());
        b2[r0_len..r0_len + 2].copy_from_slice(&4i16.to_le_bytes());
        put(&mut b2, pa(r1 + layout_22000.char_row), cells1_va);
        let r1_len = pa(user_layout::signed_add(r1, layout_22000.row_length).unwrap());
        b2[r1_len..r1_len + 2].copy_from_slice(&5i16.to_le_bytes());
        write_cells(&mut b2, pa(cells1_va), "first", false);
        write_cells(&mut b2, pa(cells0_va), "done", false);

        let img2 = image(&b2);
        let vm2 = Memory::new(&img2, 0x1000, &isf2, None);
        let text2 = read_screen_text(&vm2, console_va, &layout_22000, &Job::default()).unwrap();
        assert_eq!(text2, "first\ndone");
    }
}

#[cfg(test)]
mod compatibility_tests {
    use super::super::tests::{K, fixture, image, put};
    use super::*;
    use serde_json::json;
    #[test]
    fn every_declared_service_layout_reads_names_pid_binary_and_cycles() {
        let manifest: serde_json::Value =
            serde_json::from_str(include_str!("user_layouts.json")).unwrap();
        for (name, data) in manifest["services"].as_object().unwrap() {
            let layout: ServiceLayout = serde_json::from_value(data.clone()).unwrap();
            let (mut b, mut isf) = fixture();
            if layout.pointer_size == 4 {
                isf.data["base_types"]["pointer"]["size"] = json!(4);
                isf.data["metadata"]["windows"]["pdb"]["machine_type"] = json!(0x14c);
                b[0x1000..0x3000].fill(0);
                b[0x1000..0x1004].copy_from_slice(&0x2003u32.to_le_bytes());
                for i in 0..32 {
                    b[0x2000 + i * 4..0x2000 + i * 4 + 4]
                        .copy_from_slice(&(0x8003 + i as u32 * 4096).to_le_bytes());
                }
            } else {
                put(&mut b, 0x1000, 0x2003);
            }
            b[0x1b000..0x1e000].fill(0);
            let store = |b: &mut [u8], at: u64, n: u64, width: usize| {
                b[at as usize..at as usize + width].copy_from_slice(&n.to_le_bytes()[..width]);
            };
            for (field, value) in [("Start", 2), ("Type", 16), ("State", 4)] {
                store(&mut b, 0x1b000 + layout.fields[field], value, 4);
            }
            for (field, pointer) in [
                ("ServiceName", 0x14000),
                ("DisplayName", 0x14040),
                ("ServiceProcess", 0x15000),
            ] {
                store(
                    &mut b,
                    0x1b000 + layout.fields[field],
                    pointer,
                    layout.pointer_size,
                );
            }
            store(
                &mut b,
                0x1d000 + layout.binary,
                0x14080,
                layout.pointer_size,
            );
            store(&mut b, 0x1d000 + layout.pid, 123, 4);
            if let Some(offset) = layout.previous {
                store(&mut b, 0x1b000 + offset, 0x13000, layout.pointer_size);
            }
            for (at, text) in [
                (0x1c000, "TestSvc"),
                (0x1c040, "Test Service"),
                (0x1c080, "C:\\svc.exe"),
            ] {
                let text: Vec<u8> = text
                    .encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect();
                b[at..at + text.len()].copy_from_slice(&text);
            }
            let img = image(&b);
            let w = Windows {
                vm: Memory::new(&img, 0x1000, &isf, None),
                base: K,
                pdb: PdbIdentity::from_isf(&isf).unwrap(),
            };
            let mut r = w.result(Plugin::WinSvcscan);
            w.services_chain(
                &w.vm,
                0x13000,
                &layout,
                &mut HashSet::new(),
                &mut r,
                &Job::default(),
            )
            .unwrap();
            assert_eq!(r.rows.len(), 1, "{name}: {:?}", r.diagnostics);
            assert_eq!(r.rows[0][0], "123", "{name}");
            assert_eq!(r.rows[0][2], "TestSvc");
            assert_eq!(r.rows[0][7], "C:\\svc.exe");
            assert_eq!(r.complete, layout.previous.is_none());
        }
    }
}
