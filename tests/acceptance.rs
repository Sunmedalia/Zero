//! Large local sample is intentionally excluded from Git. Run `make acceptance`.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{collections::HashMap, path::PathBuf};
use zero_tui::{
    Job,
    image::Image,
    linux::{self, Outcome, Plugin},
};
fn local_sample(name: &str) -> PathBuf {
    [
        PathBuf::from(name),
        PathBuf::from("images").join(name),
        PathBuf::from("symbols").join(name),
    ]
    .into_iter()
    .chain(name.strip_suffix(".gz").into_iter().flat_map(|raw| {
        [
            PathBuf::from(raw),
            PathBuf::from("images").join(raw),
            PathBuf::from("symbols").join(raw),
        ]
    }))
    .find(|p| p.is_file())
    .unwrap_or_else(|| PathBuf::from(name))
}
#[derive(Deserialize)]
struct Baseline {
    image_sha256: String,
    page_table: u64,
    pslist: Vec<Vec<String>>,
    lsmod: Vec<Vec<String>>,
}
#[test]
#[ignore = "requires the local official Debian 3.2 image and symbol package"]
fn debian_full_field_baseline() -> Result<()> {
    let baseline: Baseline = serde_json::from_str(include_str!("fixtures/debian-3.2.json"))?;
    let image = PathBuf::from(
        std::env::var("ZERO_TEST_IMAGE")
            .unwrap_or_else(|_| local_sample("linux-sample-1.bin.gz").display().to_string()),
    );
    let symbols = std::env::var("ZERO_TEST_SYMBOLS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| local_sample("linux.zip"));
    let cache = PathBuf::from(".zero/rust");
    let job = Job::default();
    ensure!(
        Image::open(&image, &cache, &job)?.digest == baseline.image_sha256,
        "sample SHA256 does not match official baseline"
    );
    for plugin in [Plugin::Pslist, Plugin::Pstree, Plugin::Lsmod] {
        let Outcome::Ready(result) =
            linux::analyze(&image, &symbols, None, plugin, &cache, false, &job)?
        else {
            anyhow::bail!("ambiguous baseline symbols")
        };
        ensure!(
            result.complete && result.diagnostics.is_empty(),
            "incomplete baseline: {:?}",
            result.diagnostics
        );
        ensure!(
            result.page_table == baseline.page_table,
            "page table changed"
        );
        let expected = if plugin == Plugin::Lsmod {
            &baseline.lsmod
        } else {
            &baseline.pslist
        };
        ensure!(
            &result.rows == expected,
            "{} full fields changed",
            plugin.name()
        );
        ensure!(
            result.rows.len() == if plugin == Plugin::Lsmod { 79 } else { 133 },
            "baseline count changed"
        );
        if plugin != Plugin::Lsmod {
            let parents: HashMap<_, _> = result.rows.iter().map(|r| (&r[0], &r[2])).collect();
            for row in &result.rows {
                let mut current = &row[0];
                let mut seen = std::collections::HashSet::new();
                while current != "0" {
                    ensure!(seen.insert(current), "parent cycle");
                    current = parents
                        .get(current)
                        .copied()
                        .ok_or_else(|| anyhow::anyhow!("parent missing: {current}"))?;
                }
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct ExtendedBaseline {
    columns: Vec<String>,
    count: usize,
    rows_sha256: String,
    complete: bool,
    diagnostics: Vec<String>,
}
#[test]
#[ignore = "requires the local official Debian 3.2 image and symbol package"]
fn debian_extended_full_field_baseline() -> Result<()> {
    use sha2::{Digest, Sha256};
    use zero_tui::store;
    let original: Baseline = serde_json::from_str(include_str!("fixtures/debian-3.2.json"))?;
    let baseline: HashMap<String, ExtendedBaseline> =
        serde_json::from_str(include_str!("fixtures/debian-3.2-extended.json"))?;
    let image = PathBuf::from(
        std::env::var("ZERO_TEST_IMAGE")
            .unwrap_or_else(|_| local_sample("linux-sample-1.bin.gz").display().to_string()),
    );
    let symbols = std::env::var("ZERO_TEST_SYMBOLS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| local_sample("linux.zip"));
    let cache = tempfile::tempdir()?;
    let prepared = PathBuf::from(".zero/rust");
    let job = Job::default();
    ensure!(
        Image::open(&image, &prepared, &job)?.digest == original.image_sha256,
        "wrong sample"
    );
    let mut session = linux::Session::default();
    for plugin in [
        Plugin::Iomem,
        Plugin::Ioports,
        Plugin::Ptrace,
        Plugin::KeyboardNotifiers,
        Plugin::Psstate,
        Plugin::Capabilities,
        Plugin::Fdsummary,
        Plugin::Psaux,
        Plugin::Envars,
        Plugin::Maps,
        Plugin::Lsof,
        Plugin::Sockstat,
        Plugin::Banners,
        Plugin::Pwd,
        Plugin::Pscred,
        Plugin::Threads,
        Plugin::Mountinfo,
        Plugin::CheckCreds,
        Plugin::Dmesg,
        Plugin::Systeminfo,
        Plugin::Elfs,
        Plugin::Bash,
        Plugin::Malfind,
        Plugin::Psxview,
        Plugin::CheckModules,
        Plugin::CheckSyscall,
    ] {
        let Outcome::Ready(result) = session.analyze(
            &linux::Request {
                image: &image,
                symbols: &symbols,
                choice: None,
                plugin,
                cache: &prepared,
                use_cache: false,
                network: false,
            },
            &job,
        )?
        else {
            anyhow::bail!("ambiguous symbols")
        };
        let expected = &baseline[plugin.name()];
        ensure!(
            result.columns == expected.columns && result.rows.len() == expected.count,
            "{} schema/count changed",
            plugin.name()
        );
        ensure!(
            result.complete == expected.complete && result.diagnostics == expected.diagnostics,
            "{} sample damage/diagnostics changed",
            plugin.name()
        );
        ensure!(
            result.page_table
                == if plugin == Plugin::Banners {
                    0
                } else {
                    original.page_table
                },
            "page table changed"
        );
        let hash = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&baseline_rows(&result))?)
        );
        ensure!(
            hash == expected.rows_sha256,
            "{} full fields changed",
            plugin.name()
        );
        let key = store::key(&original.image_sha256, "sample", plugin.name());
        store::save(cache.path(), &key, &store::Owner::default(), &result, &job)?;
        ensure!(
            store::load(cache.path(), &key).is_some() == result.complete,
            "partial result cached"
        );
        let query = result.rows.first().map(|r| r[0].as_str()).unwrap_or("");
        let filtered = result.filtered(query);
        let path = cache.path().join(format!("{}.json", plugin.name()));
        store::export(&path, &result, filtered.clone())?;
        let exported: store::Results = serde_json::from_slice(&std::fs::read(path)?)?;
        ensure!(exported.rows == filtered, "filtered export changed");
    }
    Ok(())
}

fn baseline_rows(result: &zero_tui::store::Results) -> Vec<Vec<String>> {
    let mut rows = result.rows.clone();
    if result.plugin == Plugin::Systeminfo.name() {
        for row in &mut rows {
            if row[0] == "SymbolSource" {
                row[1] = "[selected-isf]".into();
            }
            if row[0] == "SymbolSHA256" {
                row[1] = "[selected-isf-sha256]".into();
            }
        }
    }
    rows
}
#[derive(Deserialize)]
struct ModernBaseline {
    image_sha256: String,
    page_table: u64,
    plugins: HashMap<String, ExtendedBaseline>,
}
#[test]
#[ignore = "requires local Kali ARM64 image and generated exact debug symbols"]
fn kali_arm64_all_plugins_full_field_baseline() -> Result<()> {
    use sha2::{Digest, Sha256};
    use zero_tui::{store, symbols};
    let baseline: ModernBaseline =
        serde_json::from_str(include_str!("fixtures/kali-6.8.11-arm64.json"))?;
    let image = std::env::var("ZERO_KALI_IMAGE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| local_sample("kali.raw"));
    let prepared = PathBuf::from(".zero/rust");
    let job = Job::default();
    let mut session = linux::Session::default();
    let im = session.prepare_image(&image, &prepared, &job)?;
    ensure!(im.digest == baseline.image_sha256, "Kali image changed");
    let symbols = if let Ok(path) = std::env::var("ZERO_KALI_SYMBOLS") {
        PathBuf::from(path)
    } else {
        let found = symbols::matching(&PathBuf::from("symbols"), &im, &job)?;
        let exact = found
            .into_iter()
            .find(|s| {
                s.data["metadata"]["zero"]["symbol_sizes"]["sys_call_table"].as_u64() == Some(3696)
            })
            .ok_or_else(|| anyhow::anyhow!("Run symbols-generate --image kali.raw --kali first"))?;
        PathBuf::from(exact.label)
    };
    let selected = symbols::matching(&symbols, &im, &job)?;
    ensure!(selected.len() == 1, "ambiguous Kali symbols");
    let symbol_hash = &selected[0].digest;
    drop(im);
    let cache = tempfile::tempdir()?;
    for descriptor in linux::PLUGINS {
        let plugin = descriptor.plugin;
        // Dump plugins require explicit parameters; exercised in the targeted sample test below.
        if plugin.is_dump() || plugin.is_windows() {
            continue;
        }
        let scan_pattern = plugin
            .is_pattern_scan()
            .then(|| zero_tui::pattern::Pattern::parse("hex:7f454c46"))
            .transpose()?;
        let regex_options = zero_tui::analysis::Options {
            pattern: Some(r"\x7fELF".into()),
            ..Default::default()
        };
        let request = linux::Request {
            image: &image,
            symbols: &symbols,
            choice: None,
            plugin,
            cache: &prepared,
            use_cache: false,
            network: false,
        };
        let analyzed = if plugin == Plugin::VmaRegExScan {
            zero_tui::analysis::analyze(&mut session, &request, None, &regex_options, &job)
        } else {
            session.analyze_with_pattern(&request, None, scan_pattern.as_ref(), &job)
        };
        if plugin == Plugin::CheckIdt {
            ensure!(
                analyzed.is_err_and(|e| e.to_string().contains("ARM64 没有 IDT")),
                "ARM64 must reject the x86-only IDT plugin"
            );
            continue;
        }
        let Outcome::Ready(result) = analyzed.with_context(|| format!("Kali {}", plugin.name()))?
        else {
            anyhow::bail!("ambiguous symbols");
        };
        let Some(expected) = baseline.plugins.get(plugin.name()) else {
            ensure!(
                result.columns
                    == descriptor
                        .columns
                        .iter()
                        .map(|c| c.to_string())
                        .collect::<Vec<_>>(),
                "{} schema changed",
                plugin.name()
            );
            continue;
        };
        ensure!(
            result.columns == expected.columns && result.rows.len() == expected.count,
            "{} schema/count changed: columns={:?} expected={:?}; count={} expected={}; diagnostics={:?}",
            plugin.name(),
            result.columns,
            expected.columns,
            result.rows.len(),
            expected.count,
            result.diagnostics
        );
        ensure!(
            result.complete == expected.complete && result.diagnostics == expected.diagnostics,
            "{} diagnostics changed: complete={} expected={}; actual={:?}; expected={:?}",
            plugin.name(),
            result.complete,
            expected.complete,
            result.diagnostics,
            expected.diagnostics
        );
        ensure!(
            result.page_table
                == if plugin == Plugin::Banners {
                    0
                } else {
                    baseline.page_table
                },
            "DTB changed"
        );
        ensure!(
            format!(
                "{:x}",
                Sha256::digest(serde_json::to_vec(&baseline_rows(&result))?)
            ) == expected.rows_sha256,
            "{} full fields changed",
            plugin.name()
        );
        if plugin == Plugin::Systeminfo {
            ensure!(
                result
                    .rows
                    .iter()
                    .any(|r| r[0] == "SymbolSHA256" && &r[1] == symbol_hash),
                "symbol digest wrong"
            );
            ensure!(
                result
                    .rows
                    .iter()
                    .any(|r| r[0] == "SymbolSource" && r[1] == symbols.to_string_lossy()),
                "symbol source wrong"
            );
        }
        let key = store::key(&baseline.image_sha256, symbol_hash, plugin.name());
        store::save(cache.path(), &key, &store::Owner::default(), &result, &job)?;
        ensure!(
            store::load(cache.path(), &key).is_some() == result.complete,
            "partial cached"
        );
        let filtered = result.filtered(result.rows.first().map(|r| r[0].as_str()).unwrap_or(""));
        let path = cache.path().join(format!("{}.json", plugin.name()));
        store::export(&path, &result, filtered.clone())?;
        let exported: store::Results = serde_json::from_slice(&std::fs::read(path)?)?;
        ensure!(exported.rows == filtered, "filtered export changed");
    }
    Ok(())
}

#[test]
#[ignore = "requires local Debian and Kali samples; targeted dump artifacts use a temporary directory"]
fn targeted_dumps_and_history_on_both_samples() -> Result<()> {
    use sha2::{Digest, Sha256};
    use zero_tui::dump::DumpOptions;
    let cases =
        [
            (
                PathBuf::from(std::env::var("ZERO_TEST_IMAGE").unwrap_or_else(|_| {
                    local_sample("linux-sample-1.bin.gz").display().to_string()
                })),
                PathBuf::from(
                    std::env::var("ZERO_TEST_SYMBOLS")
                        .unwrap_or_else(|_| local_sample("linux.zip").display().to_string()),
                ),
            ),
            (
                PathBuf::from(
                    std::env::var("ZERO_KALI_IMAGE")
                        .unwrap_or_else(|_| local_sample("kali.raw").display().to_string()),
                ),
                PathBuf::from(
                    std::env::var("ZERO_KALI_SYMBOLS")
                        .unwrap_or_else(|_| "symbols/kali-6.8.11-arm64.json.xz".into()),
                ),
            ),
        ];
    let output = tempfile::tempdir()?;
    let cache = PathBuf::from(".zero/rust");
    let job = Job::default();
    for (image, symbols) in cases {
        let mut session = linux::Session::default();
        let prepared = session.prepare_image(&image, &cache, &job)?;
        let request = |plugin| linux::Request {
            image: &image,
            symbols: &symbols,
            choice: None,
            plugin,
            cache: &cache,
            use_cache: false,
            network: false,
        };
        // A listing plugin's optional export must bypass both cache reads and writes.
        let fb_cache = tempfile::tempdir()?;
        let fb_request = linux::Request {
            cache: fb_cache.path(),
            use_cache: true,
            ..request(Plugin::Fbdev)
        };
        let Outcome::Ready(_) = session.analyze(&fb_request, &Job::default())? else {
            anyhow::bail!("ambiguous framebuffer symbols")
        };
        let cached_job = Job::default();
        let Outcome::Ready(list) = session.analyze(&fb_request, &cached_job)? else {
            anyhow::bail!("ambiguous framebuffer symbols")
        };
        ensure!(
            cached_job.served_from_cache(),
            "framebuffer list cache not exercised"
        );
        let fb_output = tempfile::tempdir()?;
        let fb_options = DumpOptions {
            pid: 0,
            directory: fb_output.path().into(),
            start: None,
            end: None,
            ..Default::default()
        };
        let export_job = Job::default();
        let Outcome::Ready(export) =
            session.analyze_with_dump(&fb_request, Some(&fb_options), &export_job)?
        else {
            anyhow::bail!("ambiguous framebuffer symbols")
        };
        ensure!(
            !export_job.served_from_cache()
                && export.kernel_identity["fbdev"]["dump_requested"] == true,
            "optional framebuffer export served a cached list"
        );
        let cached_job = Job::default();
        let Outcome::Ready(after) = session.analyze(&fb_request, &cached_job)? else {
            anyhow::bail!("ambiguous framebuffer symbols")
        };
        ensure!(
            cached_job.served_from_cache()
                && after.rows == list.rows
                && after.kernel_identity["fbdev"]["dump_requested"] == false,
            "framebuffer export replaced the listing cache"
        );
        let Outcome::Ready(maps) = session.analyze(&request(Plugin::Maps), &job)? else {
            anyhow::bail!("ambiguous symbols")
        };
        // VMA membership does not imply residency. Preserve the missing-page case,
        // then select a resident page for byte-for-byte export checks.
        let mut selected = None;
        for target in maps
            .rows
            .iter()
            .filter(|row| row[0] == "1" && row[4].starts_with('r'))
        {
            let start = u64::from_str_radix(target[2].trim_start_matches("0x"), 16)?;
            let options = DumpOptions {
                pid: 1,
                directory: output.path().canonicalize()?.join(&prepared.digest),
                start: Some(start),
                end: Some(start + 128),
                ..Default::default()
            };
            let Outcome::Ready(probe) =
                session.analyze_with_dump(&request(Plugin::Memdump), Some(&options), &job)?
            else {
                anyhow::bail!("ambiguous symbols")
            };
            if !probe.rows.is_empty() {
                selected = Some(options);
                break;
            }
            ensure!(
                !probe.complete && !probe.diagnostics.is_empty(),
                "missing sample page falsely reported success"
            );
        }
        let options =
            selected.ok_or_else(|| anyhow::anyhow!("PID 1 has no resident VMA start in sample"))?;
        let mut previous = None;
        for plugin in [Plugin::Memdump, Plugin::Procdump, Plugin::Elfdump] {
            let options = if plugin == Plugin::Elfdump {
                DumpOptions {
                    start: None,
                    end: None,
                    ..options.clone()
                }
            } else {
                options.clone()
            };
            let Outcome::Ready(result) =
                session.analyze_with_dump(&request(plugin), Some(&options), &job)?
            else {
                anyhow::bail!("ambiguous symbols")
            };
            ensure!(
                !result.rows.is_empty(),
                "{} exported no sample bytes: {:?}",
                plugin.name(),
                result.diagnostics
            );
            for row in &result.rows {
                ensure!(row[0] == "1", "dump leaked another PID");
                let bytes = std::fs::read(&row[6])?;
                ensure!(
                    bytes.len().to_string() == row[4]
                        && format!("{:x}", Sha256::digest(&bytes)) == row[5],
                    "dump manifest differs from binary evidence"
                );
                if plugin == Plugin::Elfdump {
                    ensure!(bytes.starts_with(b"\x7fELF"), "ELF export lacks header");
                } else {
                    ensure!(bytes.len() == 128, "range was not respected");
                    if let Some(previous) = &previous {
                        ensure!(&bytes == previous, "memdump / procdump bytes differ");
                    }
                    previous = Some(bytes);
                }
            }
        }
        let Outcome::Ready(bash) = session.analyze(&request(Plugin::Bash), &job)? else {
            anyhow::bail!("ambiguous symbols")
        };
        ensure!(
            bash.plugin == Plugin::Bash.name()
                && bash.columns == ["PID", "Name", "Timestamp", "Command", "Address"],
            "Bash history schema changed"
        );
    }
    Ok(())
}

/// Field-level equality of two ISF type descriptors. Anonymous types are compared
/// by content (their names are content hashes that differ between generators),
/// and a nested array equals BTF's flattened form of the same total count.
fn same_type(
    reference: &serde_json::Value,
    generated: &serde_json::Value,
    a: &serde_json::Value,
    b: &serde_json::Value,
    depth: usize,
) -> bool {
    fn flat(t: &serde_json::Value) -> serde_json::Value {
        if t["kind"] == "array" && t["subtype"]["kind"] == "array" {
            let inner = flat(&t["subtype"]);
            let count = t["count"].as_u64().unwrap_or(0) * inner["count"].as_u64().unwrap_or(0);
            return serde_json::json!({"kind":"array","count":count,"subtype":inner["subtype"]});
        }
        t.clone()
    }
    let a = flat(a);
    if depth > 40 || a["kind"] != b["kind"] {
        return false;
    }
    let anonymous = |t: &serde_json::Value| {
        t["name"]
            .as_str()
            .is_some_and(|n| n.starts_with("unnamed_"))
    };
    match a["kind"].as_str() {
        Some("struct" | "union") if anonymous(&a) && anonymous(b) => same_struct(
            reference,
            generated,
            &reference["user_types"][a["name"].as_str().unwrap_or_default()],
            &generated["user_types"][b["name"].as_str().unwrap_or_default()],
            depth + 1,
        ),
        Some("enum") if anonymous(&a) && anonymous(b) => {
            reference["enums"][a["name"].as_str().unwrap_or_default()]["constants"]
                == generated["enums"][b["name"].as_str().unwrap_or_default()]["constants"]
        }
        Some("pointer") => same_type(reference, generated, &a["subtype"], &b["subtype"], depth),
        Some("array") => {
            a["count"] == b["count"]
                && same_type(reference, generated, &a["subtype"], &b["subtype"], depth)
        }
        Some("bitfield") => {
            a["bit_length"] == b["bit_length"]
                && a["bit_position"] == b["bit_position"]
                && same_type(reference, generated, &a["type"], &b["type"], depth)
        }
        _ => a == *b,
    }
}
fn same_struct(
    reference: &serde_json::Value,
    generated: &serde_json::Value,
    a: &serde_json::Value,
    b: &serde_json::Value,
    depth: usize,
) -> bool {
    let (Some(fa), Some(fb)) = (a["fields"].as_object(), b["fields"].as_object()) else {
        return false;
    };
    a["size"] == b["size"]
        && a["kind"] == b["kind"]
        && fa.len() == fb.len()
        && fa.iter().all(|(name, field)| {
            fb.get(name).is_some_and(|other| {
                field["offset"] == other["offset"]
                    && same_type(reference, generated, &field["type"], &other["type"], depth)
            })
        })
}

fn read_isf(path: &std::path::Path) -> Result<serde_json::Value> {
    use std::io::Read as _;
    let raw = std::fs::read(path)?;
    let bytes = if path.extension().is_some_and(|e| e == "xz") {
        let mut out = Vec::new();
        xz2::read::XzDecoder::new(raw.as_slice()).read_to_end(&mut out)?;
        out
    } else {
        raw
    };
    Ok(serde_json::from_slice(&bytes)?)
}

/// ZERO_BTF_IMAGE: x86_64 capture of a BTF + KALLSYMS_ALL kernel.
/// ZERO_BTF_REFERENCE (optional): dwarf2json ISF of the same kernel for exact comparison.
#[test]
#[ignore = "requires a local BTF-enabled x86_64 capture; optionally the matching debug-ELF ISF"]
fn image_derived_symbols_match_the_debug_isf() -> Result<()> {
    let image = PathBuf::from(std::env::var("ZERO_BTF_IMAGE").context("set ZERO_BTF_IMAGE")?);
    let cache = tempfile::tempdir()?;
    let job = Job::default();
    let opened = Image::open(&image, cache.path(), &job)?;
    let path = zero_tui::prepare::from_image::generate(&opened, cache.path(), &job)?;
    // A new Image has no memoized scan results: a warm generation must still
    // validate the kernel, while skipping anchor scans and type conversion.
    let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let output = logs.clone();
    let reuse_job = Job::new(move |line| output.lock().unwrap().push(line));
    let reopened = Image::open(&image, cache.path(), &job)?;
    let warm = std::time::Instant::now();
    ensure!(zero_tui::prepare::from_image::generate(&reopened, cache.path(), &reuse_job)? == path);
    eprintln!("verified warm image generation: {:?}", warm.elapsed());
    let logs = logs.lock().unwrap();
    ensure!(logs.iter().any(|s| s.contains("复用已验证")));
    ensure!(
        !logs.iter().any(|s| s.starts_with("BTF 转换:")
            || s.contains("扫描候选")
            || s.contains("从镜像定位"))
    );
    drop(logs);
    let generated = read_isf(&path)?;
    let zero = &generated["metadata"]["zero"];
    ensure!(zero["source"] == "image" && zero["address_basis"] == "link");
    for name in [
        "init_task",
        "init_top_pgt",
        "linux_banner",
        "_text",
        "kallsyms_num_syms",
    ] {
        ensure!(
            generated["symbols"][name]["address"].is_u64(),
            "missing {name}"
        );
    }
    for structure in [
        "task_struct",
        "mm_struct",
        "vm_area_struct",
        "file",
        "dentry",
        "module",
        "cred",
    ] {
        ensure!(
            generated["user_types"][structure]["fields"].is_object(),
            "missing {structure}"
        );
    }
    let Ok(reference_path) = std::env::var("ZERO_BTF_REFERENCE") else {
        return Ok(());
    };
    let reference = read_isf(std::path::Path::new(&reference_path))?;
    let symbols = generated["symbols"].as_object().context("symbols")?;
    let mismatched: Vec<_> = symbols
        .iter()
        .filter(|(name, entry)| {
            reference["symbols"]
                .get(name.as_str())
                .is_some_and(|r| r["address"] != entry["address"])
        })
        .map(|(name, _)| name.clone())
        .collect();
    ensure!(
        mismatched.is_empty(),
        "address mismatches: {:?}",
        &mismatched[..mismatched.len().min(8)]
    );
    ensure!(
        reference["symbols"]["linux_banner"]["constant_data"]
            == generated["symbols"]["linux_banner"]["constant_data"]
    );
    // Same-named structures defined differently in separate compilation units are
    // recorded as conflicts; every other named layout must be identical.
    let source: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path.with_extension("source.json"))?)?;
    let conflicts: Vec<&str> = source["provenance"]["type_conflicts"]
        .as_array()
        .context("conflicts")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let mut different = Vec::new();
    for (name, layout) in reference["user_types"].as_object().context("user_types")? {
        if name.starts_with("unnamed_") || conflicts.contains(&name.as_str()) {
            continue;
        }
        if !same_struct(
            &reference,
            &generated,
            layout,
            &generated["user_types"][name],
            0,
        ) {
            different.push(name.clone());
        }
    }
    ensure!(
        different.is_empty(),
        "layout differences: {:?}",
        &different[..different.len().min(16)]
    );
    for plugin in [Plugin::Pslist, Plugin::Lsof, Plugin::Maps, Plugin::Sockstat] {
        let run = |symbols: &std::path::Path| -> Result<Vec<Vec<String>>> {
            match linux::analyze(&image, symbols, None, plugin, cache.path(), false, &job)? {
                Outcome::Ready(result) => Ok(result.rows),
                _ => anyhow::bail!("ambiguous symbols"),
            }
        };
        ensure!(
            run(&path)? == run(std::path::Path::new(&reference_path))?,
            "{plugin:?} rows differ between image-derived and debug ISF"
        );
    }
    Ok(())
}
