use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::{
    fs,
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use zero_tui::{
    Job,
    image::{Image, VirtualMemory},
    linux::{Linux, Plugin},
    store,
    symbols::{Isf, matching},
};

fn image(bytes: &[u8]) -> Image {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(bytes).unwrap();
    Image::from_file(file, "synthetic".into()).unwrap()
}
fn put(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
fn mapped() -> Vec<u8> {
    let mut b = vec![0; 0x12000];
    put(&mut b, 0x1000, 0x2003);
    put(&mut b, 0x2000, 0x3003);
    put(&mut b, 0x3000, 0x4003);
    put(&mut b, 0x4000 + 8, 0x8003);
    put(&mut b, 0x4000 + 16, 0xa003);
    b
}
fn symbols() -> Isf {
    let integer = |offset| json!({"offset":offset,"type":{"kind":"base","name":"int"}});
    let pointer = |offset| json!({"offset":offset,"type":{"kind":"pointer"}});
    let data = json!({"base_types":{"pointer":{"size":8},"int":{"size":4}},"symbols":{"linux_banner":{"address":0x1100,"constant_data":STANDARD.encode(b"Linux version synthetic\n\0")},"init_task":{"address":0x1200},"init_level4_pgt":{"address":0x1000},"modules":{"address":0x1500}},"user_types":{"list_head":{"size":16,"fields":{"next":pointer(0),"prev":pointer(8)}},"task_struct":{"size":80,"fields":{"tasks":{"offset":0,"type":{"kind":"struct","name":"list_head"}},"pid":integer(16),"tgid":integer(20),"real_parent":pointer(24),"comm":{"offset":32,"type":{"kind":"array","count":16}}}},"module":{"size":80,"fields":{"list":{"offset":0,"type":{"kind":"struct","name":"list_head"}},"name":{"offset":16,"type":{"kind":"array","count":16}},"module_core":pointer(32),"core_size":integer(40),"init_size":integer(44),"taints":integer(48)}}}});
    Isf::parse(&serde_json::to_vec(&data).unwrap(), "synthetic.json".into()).unwrap()
}
fn linked() -> Vec<u8> {
    let mut b = mapped();
    // Virtual page 0x1000 maps to physical 0x8000.
    put(&mut b, 0x8200, 0x1300);
    put(&mut b, 0x8208, 0x1400);
    b[0x8220..0x8227].copy_from_slice(b"swapper");
    put(&mut b, 0x8300, 0x1400);
    put(&mut b, 0x8308, 0x1200);
    b[0x8310..0x8314].copy_from_slice(&1u32.to_le_bytes());
    b[0x8314..0x8318].copy_from_slice(&1u32.to_le_bytes());
    put(&mut b, 0x8318, 0x1200);
    b[0x8320..0x8324].copy_from_slice(b"init");
    put(&mut b, 0x8400, 0x1200);
    put(&mut b, 0x8408, 0x1300);
    b[0x8410..0x8414].copy_from_slice(&2u32.to_le_bytes());
    b[0x8414..0x8418].copy_from_slice(&2u32.to_le_bytes());
    put(&mut b, 0x8418, 0x1300);
    b[0x8420..0x8425].copy_from_slice(b"child");
    put(&mut b, 0x8500, 0x1600);
    put(&mut b, 0x8508, 0x1600);
    put(&mut b, 0x8600, 0x1500);
    put(&mut b, 0x8608, 0x1500);
    b[0x8610..0x8614].copy_from_slice(b"test");
    put(&mut b, 0x8620, 0x9000);
    b[0x8628..0x862c].copy_from_slice(&4096u32.to_le_bytes());
    b
}
#[test]
fn normal_pages_cross_page_and_missing() {
    let mut b = mapped();
    b[0x8ffe..0x9000].copy_from_slice(&[1, 2]);
    b[0xa000..0xa002].copy_from_slice(&[3, 4]);
    let image = image(&b);
    let vm = VirtualMemory::new(&image, 0x1000);
    assert_eq!(vm.translate(0x1234).unwrap(), 0x8234);
    let mut out = [0; 4];
    vm.read(0x1ffe, &mut out).unwrap();
    assert_eq!(out, [1, 2, 3, 4]);
    assert!(
        vm.translate(0x3000)
            .unwrap_err()
            .to_string()
            .contains("缺页")
    );
    assert!(vm.translate(0x0001_0000_0000_0000).is_err());
    assert!(image.read(u64::MAX, &mut out).is_err());
}
#[test]
fn large_pages() {
    let mut b = mapped();
    put(&mut b, 0x2000 + 8, 0x4000_0083);
    put(&mut b, 0x3000 + 8, 0x20_0083);
    let image = image(&b);
    let vm = VirtualMemory::new(&image, 0x1000);
    assert_eq!(vm.translate(0x4000_1234).unwrap(), 0x4000_1234);
    assert_eq!(vm.translate(0x20_1234).unwrap(), 0x20_1234);
}
#[test]
fn lime_holes_and_truncation() {
    let mut b = vec![];
    for (start, end, data) in [
        (0x1000u64, 0x1003u64, [1u8, 2, 3, 4]),
        (0x2000, 0x2003, [5, 6, 7, 8]),
    ] {
        b.extend_from_slice(&0x4c694d45u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&start.to_le_bytes());
        b.extend_from_slice(&end.to_le_bytes());
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&data);
    }
    let image = image(&b);
    assert_eq!(image.format, "LiME");
    let mut out = [0; 4];
    image.read(0x1000, &mut out).unwrap();
    assert_eq!(out, [1, 2, 3, 4]);
    assert!(image.read(0x1002, &mut out).is_err());
    b.pop();
    let mut f = tempfile::tempfile().unwrap();
    f.write_all(&b).unwrap();
    assert!(Image::from_file(f, String::new()).is_err());
}
#[test]
fn closed_lists_and_parent_fields() {
    let image = image(&linked());
    let isf = symbols();
    let linux = Linux {
        vm: VirtualMemory::new(&image, 0x1000),
        isf: &isf,
    };
    let r = linux.run(Plugin::Pslist, &Job::default()).unwrap();
    assert!(r.complete);
    assert_eq!(r.rows.len(), 2);
    assert_eq!(
        r.rows[1],
        vec!["2", "2", "1", "child", "0x0000000000001400"]
    );
    let m = linux.run(Plugin::Lsmod, &Job::default()).unwrap();
    assert!(m.complete);
    assert_eq!(
        m.rows[0],
        vec!["0x0000000000001600", "test", "4096", "", "", "N/A"]
    );
}
#[test]
fn corrupt_and_cyclic_lists_are_partial_uncached() {
    let mut b = linked();
    put(&mut b, 0x8400, 0x1300);
    let image = image(&b);
    let isf = symbols();
    let r = Linux {
        vm: VirtualMemory::new(&image, 0x1000),
        isf: &isf,
    }
    .run(Plugin::Pslist, &Job::default())
    .unwrap();
    assert!(!r.complete);
    assert!(r.diagnostics[0].contains("链表"));
    let cache = tempfile::tempdir().unwrap();
    store::save(
        cache.path(),
        "test",
        &store::Owner::default(),
        &r,
        &Job::default(),
    )
    .unwrap();
    assert!(store::load(cache.path(), "test").is_none());
}
#[test]
fn cached_results_name_their_image_in_a_header_read_without_the_rows() {
    let cache = tempfile::tempdir().unwrap();
    let digest = "ab".repeat(32);
    let mut result = store::Results {
        plugin: "linux.pslist.basic".into(),
        columns: vec!["PID".into()],
        // A row that looks like a header field cannot end the header early.
        rows: vec![vec![r#","result":{}"#.into()], vec!["2".into()]],
        complete: false,
        diagnostics: vec!["链表 @ 0x1000".into()],
        banner: String::new(),
        symbol: String::new(),
        page_table: 0,
        historical: false,
        system: "linux".into(),
        kernel_identity: serde_json::Value::Null,
    };
    let owner = store::Owner::new(
        &digest,
        std::path::Path::new("/evidence/a \"quoted\" ,\"result\": name.raw"),
    );
    store::save_any(cache.path(), "k", &owner, &result, &Job::default()).unwrap();
    let summary = store::summary(&cache.path().join("k.partial.json")).unwrap();
    assert_eq!(summary.image, digest);
    assert_eq!(summary.source, owner.source);
    assert_eq!(
        (
            summary.plugin.as_str(),
            summary.complete,
            summary.rows,
            summary.diagnostics
        ),
        ("linux.pslist.basic", false, 2, 1)
    );
    assert_eq!(store::load_partial(cache.path(), "k").unwrap(), result);
    result.complete = true;
    store::save_any(cache.path(), "k", &owner, &result, &Job::default()).unwrap();
    assert!(
        store::summary(&cache.path().join("k.result.json"))
            .unwrap()
            .complete
    );
    // An entry written before the header was recorded reads with no image.
    // Its fields came in this order: version, key, result.
    let old = cache.path().join("old.result.json");
    fs::write(
        &old,
        format!(
            r#"{{"version":{},"key":"old","result":{}}}"#,
            serde_json::to_string(zero_tui::ENGINE_VERSION).unwrap(),
            serde_json::to_string(&result).unwrap()
        ),
    )
    .unwrap();
    assert_eq!(store::summary(&old).unwrap(), store::Summary::default());
    // A cache hit names its image on such an entry, leaving the result as it was.
    store::adopt(cache.path(), "old", &owner, &result, &Job::default());
    assert_eq!(store::summary(&old).unwrap().image, digest);
    assert_eq!(store::load(cache.path(), "old").unwrap(), result);
}
#[test]
fn full_banner_match_and_mismatch() -> Result<()> {
    let mut b = mapped();
    let isf = symbols();
    b[0x8100..0x8100 + isf.banner.len()].copy_from_slice(&isf.banner);
    let img = image(&b);
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("isf.json");
    fs::write(&path, serde_json::to_vec(&isf.data)?)?;
    assert_eq!(matching(&path, &img, &Job::default())?.len(), 1);
    b[0x8100 + 14] = b'!';
    assert!(matching(&path, &image(&b), &Job::default()).is_err());
    Ok(())
}
#[test]
fn gzip_cancel_and_repair() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let path = dir.path().join("image.gz");
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&vec![7; 16 * 1024 * 1024])?;
    fs::write(&path, encoder.finish()?)?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let toggle = cancelled.clone();
    let mut job = Job::new(move |s| {
        if s.starts_with("解压") {
            toggle.store(true, Ordering::Relaxed);
        }
    });
    job.cancel = cancelled;
    assert!(Image::open(&path, &cache, &job).is_err());
    assert_eq!(
        fs::read_dir(&cache)?
            .filter(|e| e.as_ref().unwrap().file_name() != "cache.lock")
            .count(),
        0
    );
    let image = Image::open(&path, &cache, &Job::default())?;
    let digest = image.digest.clone();
    let prepared = fs::read_dir(&cache)?
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|s| s == "image"))
        .unwrap();
    fs::write(prepared, b"bad")?;
    // Close the old handle so Windows can replace the prepared cache file.
    drop(image);
    assert_eq!(Image::open(&path, &cache, &Job::default())?.digest, digest);
    Ok(())
}
#[test]
fn cache_key_invalidation_and_filtered_export() -> Result<()> {
    assert_ne!(
        store::key("a", "s", "pslist"),
        store::key("b", "s", "pslist")
    );
    assert_ne!(
        store::key("a", "s", "pslist"),
        store::key("a", "t", "pslist")
    );
    assert_ne!(
        store::key("a", "s", "pslist"),
        store::key("a", "s", "pstree")
    );
    let img = image(&linked());
    let isf = symbols();
    let r = Linux {
        vm: VirtualMemory::new(&img, 0x1000),
        isf: &isf,
    }
    .run(Plugin::Pslist, &Job::default())?;
    let dir = tempfile::tempdir()?;
    let key = store::key("a", "s", "pslist");
    store::save(
        dir.path(),
        &key,
        &store::Owner::default(),
        &r,
        &Job::default(),
    )?;
    assert_eq!(store::load(dir.path(), &key), Some(r.clone()));
    let path = dir.path().join("filtered.csv");
    store::export(&path, &r, r.filtered("CHILD"))?;
    let history = store::history(&path)?;
    assert!(history.historical);
    assert!(!history.complete);
    assert_eq!(history.rows.len(), 1);
    Ok(())
}

fn discoverable() -> (Vec<u8>, Isf) {
    let mut b = linked();
    put(&mut b, 0x4000 + 9 * 8, 0x8003);
    for physical in [
        0x8200, 0x8208, 0x8300, 0x8308, 0x8318, 0x8400, 0x8408, 0x8418, 0x8500, 0x8508, 0x8600,
        0x8608,
    ] {
        let old = u64::from_le_bytes(b[physical..physical + 8].try_into().unwrap());
        put(&mut b, physical, old + 0x8000);
    }
    let mut isf = symbols();
    isf.data["symbols"]["linux_banner"]["address"] = json!(0x9100);
    isf.data["symbols"]["init_task"]["address"] = json!(0x9200);
    isf.data["symbols"]["init_level4_pgt"]["address"] = json!(0x2000);
    isf.data["symbols"]["modules"]["address"] = json!(0x9500);
    b[0x8100..0x8100 + isf.banner.len()].copy_from_slice(&isf.banner);
    isf.locations = vec![0x8100];
    (b, isf)
}
#[test]
fn page_table_discovery_rejects_wrong_symbols() -> Result<()> {
    let (b, mut isf) = discoverable();
    let img = image(&b);
    assert_eq!(
        zero_tui::linux::discover(&img, &isf, &Job::default())?,
        0x1000
    );
    isf.data["symbols"]["init_task"]["address"] = json!(0x9300);
    assert!(zero_tui::linux::discover(&img, &isf, &Job::default()).is_err());
    Ok(())
}
#[test]
fn xz_zip_and_ambiguous_symbols() -> Result<()> {
    use zero_tui::linux::{self, Outcome};
    let (b, isf) = discoverable();
    let dir = tempfile::tempdir()?;
    let img_path = dir.path().join("image.raw");
    fs::write(&img_path, &b)?;
    let json = serde_json::to_vec(&isf.data)?;
    let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 6);
    encoder.write_all(&json)?;
    let compressed = encoder.finish()?;
    let xz = dir.path().join("symbol.json.xz");
    fs::write(&xz, &compressed)?;
    assert_eq!(matching(&xz, &image(&b), &Job::default())?.len(), 1);
    let zip = dir.path().join("symbols.zip");
    let mut archive = zip::ZipWriter::new(fs::File::create(&zip)?);
    archive.start_file("linux/one.json", zip::write::SimpleFileOptions::default())?;
    archive.write_all(&json)?;
    archive.start_file(
        "linux/two.json.xz",
        zip::write::SimpleFileOptions::default(),
    )?;
    archive.write_all(&compressed)?;
    archive.finish()?;
    let cache = dir.path().join("cache");
    let Outcome::Choose(labels) = linux::analyze(
        &img_path,
        &zip,
        None,
        Plugin::Pslist,
        &cache,
        true,
        &Job::default(),
    )?
    else {
        panic!("ambiguous candidates must require selection")
    };
    assert_eq!(labels.len(), 2);
    let Outcome::Ready(result) = linux::analyze(
        &img_path,
        &zip,
        Some(&labels[1]),
        Plugin::Pslist,
        &cache,
        true,
        &Job::default(),
    )?
    else {
        panic!()
    };
    assert!(result.complete);
    assert_eq!(result.rows.len(), 2);
    Ok(())
}
#[test]
fn gzip_truncation_does_not_commit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    let path = dir.path().join("broken.gz");
    fs::write(&path, [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0, 3])?;
    assert!(Image::open(&path, &cache, &Job::default()).is_err());
    assert_eq!(
        fs::read_dir(cache)?
            .filter(|e| e.as_ref().unwrap().file_name() != "cache.lock")
            .count(),
        0
    );
    Ok(())
}
#[test]
fn cli_exports_native_result() -> Result<()> {
    let (b, isf) = discoverable();
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("image.raw"), b)?;
    fs::write(
        dir.path().join("symbols.json"),
        serde_json::to_vec(&isf.data)?,
    )?;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .args([
            "--offline",
            "analyze",
            "--image",
            "image.raw",
            "--symbols",
            "symbols.json",
            "--plugin",
            "pslist",
            "--output",
            "result.json",
        ])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: store::Results =
        serde_json::from_slice(&fs::read(dir.path().join("result.json"))?)?;
    assert!(result.complete);
    assert_eq!(result.rows.len(), 2);
    Ok(())
}

#[test]
fn scan_crosses_chunk_and_contiguous_lime_ranges() -> Result<()> {
    let mut b = vec![0; 4 * 1024 * 1024 + 128];
    let needle = b"Linux version cross-boundary\n\0";
    let start = 4 * 1024 * 1024 - 8;
    b[start..start + needle.len()].copy_from_slice(needle);
    assert_eq!(image(&b).scan(needle, &Job::default())?, vec![start as u64]);
    let mut lime = Vec::new();
    for (start, data) in [(0x1000u64, &needle[..8]), (0x1008, &needle[8..])] {
        lime.extend_from_slice(&0x4c694d45u32.to_le_bytes());
        lime.extend_from_slice(&1u32.to_le_bytes());
        lime.extend_from_slice(&start.to_le_bytes());
        lime.extend_from_slice(&(start + data.len() as u64 - 1).to_le_bytes());
        lime.extend_from_slice(&[0; 8]);
        lime.extend_from_slice(data);
    }
    assert_eq!(image(&lime).scan(needle, &Job::default())?, vec![0x1000]);
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cross-segment.lime");
    fs::write(&path, &lime)?;
    let fused = Image::open(&path, &dir.path().join("cache"), &Job::default())?;
    assert_eq!(
        fused.banners(&Job::default())?,
        vec![(0x1000, needle.to_vec())]
    );
    let cached = Image::open_identified(&path, &dir.path().join("cache"), &Job::default())?;
    assert!(cached.digest.is_empty());
    assert_eq!(
        cached.banners(&Job::default())?,
        fused.banners(&Job::default())?
    );
    Ok(())
}
#[test]
fn malformed_addresses_return_diagnostics() -> Result<()> {
    let (b, mut isf) = discoverable();
    isf.data["symbols"]["init_task"]["address"] = json!(u64::MAX - 4);
    assert!(zero_tui::linux::discover(&image(&b), &isf, &Job::default()).is_err());
    let mut b = linked();
    put(&mut b, 0x8300, u64::MAX - 4);
    let isf = symbols();
    let img = image(&b);
    let result = Linux {
        vm: VirtualMemory::new(&img, 0x1000),
        isf: &isf,
    }
    .run(Plugin::Pslist, &Job::default())?;
    assert!(!result.complete);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.contains("链表指针无效"))
    );
    assert_eq!(
        result.rows.len(),
        2,
        "reverse traversal recovers valid tasks"
    );
    assert!(
        result.kernel_identity["task_recovery"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "invalid_link")
    );
    Ok(())
}
#[test]
fn obsolete_python_configuration_is_ignored() -> Result<()> {
    let (b, isf) = discoverable();
    let dir = tempfile::tempdir()?;
    fs::create_dir(dir.path().join("zero"))?;
    let config = "import os\nos.system('touch executed')\nEXPORT_DIR = 'exports'\nRESULTS_CACHE_DIR = 'history'\nENABLE_DISK_CACHE = False\nAI_API_KEY = 'preserved-but-unused'\n";
    fs::write(dir.path().join("zero/config.py"), config)?;
    fs::write(dir.path().join("image.raw"), b)?;
    fs::write(
        dir.path().join("symbols.json"),
        serde_json::to_vec(&isf.data)?,
    )?;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .args([
            "analyze",
            "--image",
            "image.raw",
            "--symbols",
            "symbols.json",
            "--plugin",
            "pslist",
            "--output",
            "result.csv",
        ])
        .output()?;
    assert!(output.status.success());
    assert!(!dir.path().join("executed").exists());
    assert!(!dir.path().join(".zero/rust/migration").exists());
    let settings: store::Settings =
        serde_json::from_slice(&fs::read(dir.path().join(".zero/rust/settings.json"))?)?;
    assert_eq!(settings.export_dir, "exports");
    assert_eq!(settings.history_dir, "exports");
    assert!(settings.enable_cache);
    Ok(())
}

#[test]
fn single_banner_scan_remote_links_and_cached_download_validation() -> Result<()> {
    use sha2::{Digest, Sha256};
    use zero_tui::symbols::{self, RemoteMatch};
    let (b, isf) = discoverable();
    let img = image(&b);
    let dir = tempfile::tempdir()?;
    let job = Job::default();
    let banner = String::from_utf8_lossy(&isf.banner)
        .trim_end_matches(['\0', '\n'])
        .to_string();
    let path = "Debian/amd64/3.2/test+build.json.xz";
    let index = json!({banner.clone():[path,"Ubuntu/arm64/a.json.xz"]});
    let matches = symbols::lookup_index(&index, &img.banners(&job)?)?;
    assert_eq!(matches.len(), 1);
    assert!(matches[0].url.ends_with("test%2Bbuild.json.xz"));
    assert!(
        symbols::lookup_index(
            &json!({banner.clone():["../bad.json.xz"]}),
            &img.banners(&job)?
        )
        .is_err()
    );
    assert!(symbols::repository_url("https://elsewhere/a.json.xz").is_err());
    assert!(symbols::repository_url("Debian/amd64/no.json").is_err());
    store::atomic_write(
        &dir.path().join("symbols/banners_plain.json"),
        &serde_json::to_vec(&index)?,
    )?;
    assert_eq!(
        symbols::remote_matches(&img, dir.path(), false, &job)?.len(),
        1
    );
    let key = format!("{:x}", Sha256::digest(path.as_bytes()));
    let target = dir
        .path()
        .join("symbols/isf")
        .join(format!("{key}.json.xz"));
    let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 6);
    encoder.write_all(&serde_json::to_vec(&isf.data)?)?;
    store::atomic_write(&target, &encoder.finish()?)?;
    assert_eq!(
        symbols::download(&matches[0], &img, dir.path(), false, &job)?.locations,
        vec![0x8100]
    );
    let false_banner = RemoteMatch {
        banner: "Linux version other".into(),
        ..matches[0].clone()
    };
    assert!(symbols::download(&false_banner, &img, dir.path(), false, &job).is_err());
    let injected = RemoteMatch {
        url: "https://elsewhere/a.json.xz".into(),
        ..matches[0].clone()
    };
    assert!(symbols::download(&injected, &img, dir.path(), false, &job).is_err());
    fs::write(&target, b"truncated xz")?;
    assert!(symbols::download(&matches[0], &img, dir.path(), false, &job).is_err());
    let job = Job::default();
    job.cancel.store(true, Ordering::Relaxed);
    assert!(symbols::remote_matches(&img, dir.path(), true, &job).is_err());
    let empty = tempfile::tempdir()?;
    assert!(symbols::remote_matches(&img, empty.path(), false, &Job::default()).is_err());
    Ok(())
}
#[test]
fn session_reuses_preparation_and_invalidates_changes() -> Result<()> {
    use zero_tui::linux::{Outcome, Request, Session};
    let (mut b, mut isf) = discoverable();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("image.raw");
    let symbols = dir.path().join("symbols.json");
    fs::write(&path, &b)?;
    // Evidence on disk has long settled; a just-written image is prepared
    // again on each request until it has (see `image::settled`).
    fs::File::options()
        .write(true)
        .open(&path)?
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(60))?;
    fs::write(&symbols, serde_json::to_vec(&isf.data)?)?;
    let progress = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = progress.clone();
    let job = Job::new(move |s| sink.lock().unwrap().push(s));
    let mut session = Session::default();
    let request = |plugin| Request {
        image: &path,
        symbols: &symbols,
        choice: None,
        plugin,
        cache: dir.path(),
        use_cache: false,
        network: false,
    };
    session.analyze(&request(Plugin::Pslist), &job)?;
    progress.lock().unwrap().clear();
    session.analyze(&request(Plugin::Lsmod), &job)?;
    assert!(
        progress
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("复用"))
    );
    assert!(
        !progress
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("校验镜像 SHA256") || s.starts_with("扫描 banner"))
    );
    b[0x8320] = b'Z';
    fs::write(&path, &b)?;
    progress.lock().unwrap().clear();
    let Outcome::Ready(result) = session.analyze(&request(Plugin::Pslist), &job)? else {
        panic!("ambiguous")
    };
    assert_eq!(result.rows[0][3], "Znit");
    assert!(
        progress
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("校验镜像 SHA256"))
    );
    isf.data["metadata"] = json!({"changed":true});
    fs::write(&symbols, serde_json::to_vec(&isf.data)?)?;
    progress.lock().unwrap().clear();
    session.analyze(&request(Plugin::Lsmod), &job)?;
    assert!(
        progress
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("读取本地 ISF"))
    );
    // Downloaded symbols also participate in same-session invalidation.
    let downloaded = dir.path().join("symbols/isf");
    fs::create_dir_all(&downloaded)?;
    let cached_isf = downloaded.join("cached.json");
    fs::rename(&symbols, &cached_isf)?;
    session.analyze(&request(Plugin::Pslist), &job)?;
    isf.data["metadata"] = json!({"changed":"downloaded"});
    fs::write(&cached_isf, serde_json::to_vec(&isf.data)?)?;
    progress.lock().unwrap().clear();
    session.analyze(&request(Plugin::Pslist), &job)?;
    assert!(
        !progress
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("复用"))
    );
    #[cfg(unix)]
    {
        let link = dir.path().join("link.raw");
        std::os::unix::fs::symlink(&path, &link)?;
        assert_eq!(
            session.prepare_image(&link, dir.path(), &job)?.format,
            "RAW"
        );
    }
    Ok(())
}

#[test]
fn fused_identification_cache_is_only_a_hint_and_crosses_boundaries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("raw");
    let cache = dir.path().join("cache");
    let mut data = vec![0; 4 * 1024 * 1024 + 100];
    let banner = b"Linux version original\n\0";
    let offset = 4 * 1024 * 1024 - 8;
    data[offset..offset + banner.len()].copy_from_slice(banner);
    fs::write(&path, &data)?;
    let events = Arc::new(std::sync::Mutex::new(vec![]));
    let sink = events.clone();
    let job = Job::new(move |s| sink.lock().unwrap().push(s));
    let first = Image::open(&path, &cache, &job)?;
    assert_eq!(first.banners(&job)?, vec![(offset as u64, banner.to_vec())]);
    let digest = first.digest.clone();
    drop(first);
    events.lock().unwrap().clear();
    let same = Image::open(&path, &cache, &job)?;
    assert_eq!(same.digest, digest);
    drop(same);
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("缓存内核候选") && s.contains("尚待验证"))
    );
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("校验镜像 SHA256"))
    );
    // Same length and a forged matching metadata stamp cannot bypass the hash.
    data[offset + 14] = b'X';
    fs::write(&path, &data)?;
    let manifest = fs::read_dir(cache.join("identification"))?
        .next()
        .unwrap()?
        .path();
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&manifest)?)?;
    let stamp = Image::from_file(fs::File::open(&path)?, String::new())?.stamp()?;
    value["source_stamp"] = json!(stamp);
    value["prepared_stamp"] = value["source_stamp"].clone();
    fs::write(manifest, serde_json::to_vec(&value)?)?;
    events.lock().unwrap().clear();
    let changed = Image::open(&path, &cache, &job)?;
    assert_ne!(changed.digest, digest);
    assert!(
        !events
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("缓存内核候选"))
    );
    assert_eq!(
        changed.banners(&job)?[0].1,
        data[offset..offset + banner.len()]
    );
    Ok(())
}

#[test]
fn persistent_banner_identification_skips_scanning_but_analysis_verifies_digest() -> Result<()> {
    use zero_tui::linux::{Outcome, Request, Session};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("image.raw");
    let symbols = dir.path().join("symbols.json");
    let cache = dir.path().join("cache");
    let (bytes, isf) = discoverable();
    fs::write(&path, &bytes)?;
    fs::write(&symbols, serde_json::to_vec(&isf.data)?)?;
    let events = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = events.clone();
    let job = Job::new(move |s| sink.lock().unwrap().push(s));
    let request = |plugin, use_cache| Request {
        image: &path,
        symbols: &symbols,
        choice: None,
        plugin,
        cache: &cache,
        use_cache,
        network: false,
    };
    let Outcome::Ready(first) =
        Session::default().analyze(&request(Plugin::Banners, true), &job)?
    else {
        panic!("ambiguous banners")
    };
    events.lock().unwrap().clear();
    // A fresh session must load the on-disk cache, rather than session memory.
    let mut session = Session::default();
    let Outcome::Ready(second) = zero_tui::analysis::analyze(
        &mut session,
        &request(Plugin::Banners, true),
        None,
        &Default::default(),
        &job,
    )?
    else {
        panic!("ambiguous banners")
    };
    assert_eq!(first.rows, second.rows);
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("复用持久化 banner"))
    );
    assert!(
        !events
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("校验镜像 SHA256"))
    );
    let identified = session.identify_image(&path, &cache, &job)?;
    assert!(identified.digest.is_empty());
    let matches =
        zero_tui::symbols::match_local_files(std::slice::from_ref(&symbols), &identified, &job)?;
    assert_eq!(matches.matched.len(), 1);
    events.lock().unwrap().clear();
    let Outcome::Ready(result) = session.analyze(&request(Plugin::Pslist, true), &job)? else {
        panic!("ambiguous symbols")
    };
    assert!(result.complete);
    assert_eq!(result.rows.len(), 2);
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("校验镜像 SHA256"))
    );
    assert!(
        !session
            .prepare_image(&path, &cache, &job)?
            .digest
            .is_empty()
    );
    // --no-cache also retains full preparation for the banners plugin.
    events.lock().unwrap().clear();
    Session::default().analyze(&request(Plugin::Banners, false), &job)?;
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("校验镜像 SHA256"))
    );
    Ok(())
}

#[test]
fn persistent_banner_cache_recovers_from_changed_source_and_corruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("image.raw");
    let cache = dir.path().join("cache");
    let banner = b"Linux version cache-test\n\0";
    let mut bytes = vec![0; 8192];
    bytes[256..256 + banner.len()].copy_from_slice(banner);
    fs::write(&path, &bytes)?;
    let job = Job::default();
    let first = Image::open_identified(&path, &cache, &job)?;
    assert!(!first.digest.is_empty());
    let expected = first.banners(&job)?;
    drop(first);
    let manifest = fs::read_dir(cache.join("identification"))?
        .next()
        .unwrap()?
        .path();
    let original = fs::read(&manifest)?;
    for malformed in [
        b"invalid json".to_vec(),
        {
            let mut value: serde_json::Value = serde_json::from_slice(&original)?;
            value["banners"] = json!([[u64::MAX, []]]);
            serde_json::to_vec(&value)?
        },
        {
            let mut value: serde_json::Value = serde_json::from_slice(&original)?;
            value["banners"][0][1] = json!([]);
            serde_json::to_vec(&value)?
        },
    ] {
        fs::write(&manifest, malformed)?;
        let recovered = Image::open_identified(&path, &cache, &job)?;
        assert!(!recovered.digest.is_empty());
        assert_eq!(recovered.banners(&job)?, expected);
    }
    let cached = Image::open_identified(&path, &cache, &job)?;
    assert!(cached.digest.is_empty());
    drop(cached);
    // Same-size edits away from the old banner must find newly added banners.
    bytes[1024..1024 + banner.len()].copy_from_slice(banner);
    fs::write(&path, &bytes)?;
    // Kernel timestamps are coarse; a same-size rewrite within one tick keeps
    // every stamp field, so move mtime forward as any real later edit would.
    let stamped = fs::metadata(&path)?.modified()? + std::time::Duration::from_secs(1);
    fs::File::options()
        .write(true)
        .open(&path)?
        .set_modified(stamped)?;
    let changed = Image::open_identified(&path, &cache, &job)?;
    assert!(!changed.digest.is_empty());
    assert_eq!(changed.banners(&job)?.len(), 2);
    drop(changed);
    zero_tui::cache::clear(&cache, &[zero_tui::cache::Scope::Identification])?;
    assert!(
        !Image::open_identified(&path, &cache, &job)?
            .digest
            .is_empty()
    );
    job.cancel.store(true, Ordering::Relaxed);
    assert!(Image::open_identified(&path, &cache, &job).is_err());
    Ok(())
}

#[test]
fn persistent_banner_cache_reuses_gzip_and_invalidates_prepared_image() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("image.gz");
    let cache = dir.path().join("cache");
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"Linux version gzip-cache\n\0")?;
    fs::write(&path, encoder.finish()?)?;
    let job = Job::default();
    let first = Image::open_identified(&path, &cache, &job)?;
    let digest = first.digest.clone();
    let expected = first.banners(&job)?;
    drop(first);
    let cached = Image::open_identified(&path, &cache, &job)?;
    assert!(cached.digest.is_empty());
    assert_eq!(cached.banners(&job)?, expected);
    drop(cached);
    let prepared = fs::read_dir(&cache)?
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|s| s == "image"))
        .unwrap();
    fs::write(&prepared, b"bad")?;
    let recovered = Image::open_identified(&path, &cache, &job)?;
    assert_eq!(recovered.digest, digest);
    assert_eq!(recovered.banners(&job)?, expected);
    drop(recovered);
    fs::remove_file(prepared)?;
    assert_eq!(Image::open_identified(&path, &cache, &job)?.digest, digest);
    Ok(())
}

#[test]
fn x86_kaslr_discovery_handles_high_physical_lime_and_relocated_symbols() -> Result<()> {
    use zero_tui::linux;
    let (mut bytes, mut isf) = discoverable();
    let kernel_base = 0xffff_ffff_8100_0000u64;
    let slide = 0x200000;
    let physical_base = 0x1_5662_0000u64;
    let runtime_base = kernel_base + slide;
    // The virtual mapping is randomized independently of physical placement.
    bytes[0x1000..0x5000].fill(0);
    put(
        &mut bytes,
        0x1000 + ((runtime_base >> 39) & 511) as usize * 8,
        physical_base + 0x2003,
    );
    put(
        &mut bytes,
        0x2000 + ((runtime_base >> 30) & 511) as usize * 8,
        physical_base + 0x3003,
    );
    put(
        &mut bytes,
        0x3000 + ((runtime_base >> 21) & 511) as usize * 8,
        physical_base + 0x4003,
    );
    put(&mut bytes, 0x4000 + 9 * 8, physical_base + 0x8003);
    for offset in [
        0x8200, 0x8208, 0x8300, 0x8308, 0x8318, 0x8400, 0x8408, 0x8418, 0x8500, 0x8508, 0x8600,
        0x8608,
    ] {
        let value = u64::from_le_bytes(bytes[offset..offset + 8].try_into()?);
        put(&mut bytes, offset, value + runtime_base);
    }
    put(&mut bytes, 0x8218, runtime_base + 0x9200);
    for name in ["linux_banner", "init_task", "init_level4_pgt", "modules"] {
        isf.data["symbols"][name]["address"] = json!(isf.raw_address(name)? + kernel_base);
    }
    // Modern kernels use init_top_pgt; duplicate aliases must not be ambiguous.
    isf.data["symbols"]["init_top_pgt"] = isf.data["symbols"]["init_level4_pgt"].clone();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("avml.lime");
    let write_lime = |data: &[u8]| -> Result<()> {
        let mut file = fs::File::create(&path)?;
        file.write_all(&0x4c694d45u32.to_le_bytes())?;
        file.write_all(&1u32.to_le_bytes())?;
        file.write_all(&physical_base.to_le_bytes())?;
        file.write_all(&(physical_base + data.len() as u64 - 1).to_le_bytes())?;
        file.write_all(&[0; 8])?;
        file.write_all(data)?;
        Ok(())
    };
    write_lime(&bytes)?;
    let job = Job::default();
    let cache = dir.path().join("cache");
    let img = Image::open(&path, &cache, &job)?;
    isf.locations = img
        .banners(&job)?
        .iter()
        .map(|(address, _)| *address)
        .collect();
    let root = physical_base + 0x1000;
    // Reproduce the old failure at PMD (level 21) before discovering KASLR.
    let error = VirtualMemory::new(&img, root)
        .translate(isf.raw_address("linux_banner")?)
        .unwrap_err();
    assert!(error.to_string().contains("level 21"), "{error:#}");
    assert_eq!(linux::discover(&img, &isf, &job)?, root);
    assert_eq!(isf.address("init_task")?, runtime_base + 0x9200);
    let result = Linux {
        vm: VirtualMemory::new(&img, root),
        isf: &isf,
    }
    .run(Plugin::Pslist, &job)?;
    assert!(result.complete, "{:?}", result.diagnostics);
    assert_eq!(result.rows.len(), 2);
    assert_eq!(
        result.rows[0][4],
        format!("{:#018x}", runtime_base + 0x9300)
    );
    let modules = Linux {
        vm: VirtualMemory::new(&img, root),
        isf: &isf,
    }
    .run(Plugin::Lsmod, &job)?;
    assert!(modules.complete, "{:?}", modules.diagnostics);
    assert_eq!(modules.rows.len(), 1);
    assert_eq!(modules.rows[0][1], "test");
    assert_eq!(linux::discover(&img, &isf, &job)?, root);
    drop(img);
    put(&mut bytes, 0x8208, runtime_base + 0x9300);
    write_lime(&bytes)?;
    let recovered = Image::open(&path, &cache, &job)?;
    assert_eq!(linux::discover(&recovered, &isf, &job)?, root);
    let partial = Linux {
        vm: VirtualMemory::new(&recovered, root),
        isf: &isf,
    }
    .run(Plugin::Pslist, &job)?;
    assert_eq!(partial.rows.len(), 2);
    assert!(!partial.complete);
    drop(recovered);
    put(&mut bytes, 0x8208, runtime_base + 0x9400);
    write_lime(&bytes)?;
    let restored = Image::open(&path, &cache, &job)?;
    assert_eq!(linux::discover(&restored, &isf, &job)?, root);
    assert!(
        Linux {
            vm: VirtualMemory::new(&restored, root),
            isf: &isf
        }
        .run(Plugin::Pslist, &job)?
        .complete
    );
    drop(restored);
    // A corrupt self-pointer must not be accepted merely because banners match.
    put(&mut bytes, 0x8218, runtime_base + 0x9200 + 4096);
    write_lime(&bytes)?;
    assert!(linux::discover(&Image::open(&path, &cache, &job)?, &isf, &job).is_err());
    assert_eq!(isf.address("init_task")?, runtime_base + 0x9200);
    put(&mut bytes, 0x8218, runtime_base + 0x9200);
    put(&mut bytes, 0x8308, runtime_base + 0x9500);
    write_lime(&bytes)?;
    assert!(linux::discover(&Image::open(&path, &cache, &job)?, &isf, &job).is_err());
    Ok(())
}

#[test]
fn arm64_discovery_validates_nonzero_slide_and_configuration() -> Result<()> {
    use zero_tui::linux;
    let (mut bytes, mut isf) = discoverable();
    let slide = 0x200000;
    // Four-level ARM tables have table/page descriptor bit 1 set.
    put(&mut bytes, 0x3008, 0x4003);
    for offset in [
        0x8200, 0x8208, 0x8300, 0x8308, 0x8318, 0x8400, 0x8408, 0x8418, 0x8500, 0x8508, 0x8600,
        0x8608,
    ] {
        let value = u64::from_le_bytes(bytes[offset..offset + 8].try_into()?);
        put(&mut bytes, offset, value + slide);
    }
    put(&mut bytes, 0x8218, 0x9200 + slide);
    isf.data["metadata"]["zero"] = json!({"architecture":"aarch64","page_shift":12,"va_bits":48});
    isf.data["symbols"]["swapper_pg_dir"] = json!({"address":0x2000});
    let img = image(&bytes);
    let root = linux::discover(&img, &isf, &Job::default())?;
    assert_eq!(root, 0x1000);
    assert_eq!(isf.address("init_task")?, 0x9200 + slide);
    let results = Linux {
        vm: VirtualMemory::new(&img, root),
        isf: &isf,
    }
    .run(Plugin::Pslist, &Job::default())?;
    assert!(results.complete, "{:?}", results.diagnostics);
    assert_eq!(results.rows[0][4], "0x0000000000209300");
    bytes[0x8100] ^= 1;
    assert!(linux::discover(&image(&bytes), &isf, &Job::default()).is_err());
    isf.data["metadata"]["zero"]["va_bits"] = json!(304);
    assert!(linux::discover(&img, &isf, &Job::default()).is_err());
    Ok(())
}

#[test]
fn new_state_and_capability_plugins_use_isf_and_preserve_partial_results() -> Result<()> {
    let mut bytes = linked();
    let mut isf = symbols();
    isf.data["base_types"]["u64"] = json!({"size":8});
    for (name, offset, kind) in [
        ("state", 48, "int"),
        ("exit_state", 52, "int"),
        ("flags", 56, "u64"),
    ] {
        isf.data["user_types"]["task_struct"]["fields"][name] =
            json!({"offset":offset,"type":{"kind":"base","name":kind}});
    }
    isf.data["user_types"]["task_struct"]["fields"]["cred"] =
        json!({"offset":64,"type":{"kind":"pointer"}});
    let mut fields = serde_json::Map::new();
    for (i, name) in [
        "cap_inheritable",
        "cap_permitted",
        "cap_effective",
        "cap_bset",
    ]
    .iter()
    .enumerate()
    {
        fields.insert(name.to_string(),json!({"offset":i*8,"type":{"kind":"array","count":2,"subtype":{"kind":"base","name":"int"}}}));
        put(&mut bytes, 0x8600 + i * 8, 0x1234567800000000 + i as u64);
    }
    isf.data["user_types"]["cred"] = json!({"size":32,"fields":fields});
    for address in [0x8300, 0x8400] {
        bytes[address + 48..address + 52].copy_from_slice(&2u32.to_le_bytes());
        put(&mut bytes, address + 56, 0xabcdef);
        put(&mut bytes, address + 64, 0x1600);
    }
    let memory = image(&bytes);
    let linux = Linux {
        vm: VirtualMemory::new(&memory, 0x1000),
        isf: &isf,
    };
    let states = linux.run(Plugin::Psstate, &Job::default())?;
    assert!(states.complete);
    assert_eq!(states.rows.len(), 2);
    assert_eq!(states.rows[0][2], "0x0000000000000002");
    let caps = linux.run(Plugin::Capabilities, &Job::default())?;
    assert!(caps.complete);
    assert_eq!(caps.rows[0][2], "0x1234567800000000");
    assert_eq!(caps.rows[0][5], "0x1234567800000003");
    put(&mut bytes, 0x8400 + 64, 0);
    let memory = image(&bytes);
    let linux = Linux {
        vm: VirtualMemory::new(&memory, 0x1000),
        isf: &isf,
    };
    let caps = linux.run(Plugin::Capabilities, &Job::default())?;
    assert!(!caps.complete);
    assert_eq!(caps.rows.len(), 1);
    assert!(caps.diagnostics.iter().any(|s| s.contains("PID 2")));
    assert!(
        Linux {
            vm: VirtualMemory::new(&memory, 0x1000),
            isf: &symbols()
        }
        .run(Plugin::Psstate, &Job::default())
        .is_err()
    );
    Ok(())
}

#[test]
fn release_asset_index_entries_normalize_rank_and_filter_architecture() -> Result<()> {
    use zero_tui::symbols;
    let release = "https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/isf-Debian-amd64-3.2.0/Debian_3.2.0-4-amd64_3.2.57-3%2Bdeb7u2_amd64.json.xz";
    let path = symbols::index_path(release)?;
    assert_eq!(
        path,
        "releases/download/isf-Debian-amd64-3.2.0/Debian_3.2.0-4-amd64_3.2.57-3+deb7u2_amd64.json.xz"
    );
    assert_eq!(
        symbols::repository_url(&path)?,
        release,
        "no double encoding"
    );
    for rejected in [
        "https://elsewhere.example/releases/download/t/a.json.xz",
        "https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/t/..%2Fa.json.xz",
        "https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/t/x%2Fa.json.xz",
        "https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/t/bad%zz.json.xz",
    ] {
        assert!(symbols::index_path(rejected).is_err(), "{rejected}");
    }
    let dir = tempfile::tempdir()?;
    let base = "https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download";
    store::atomic_write(
        &dir.path().join("symbols/banners_plain.json"),
        &serde_json::to_vec(&json!({
            "Linux version 3.2.0-4-amd64 (Debian 3.2.57-3)": [release],
            "Linux version 6.5.0-kali3-amd64 (Debian 13.2.0-4)": [format!("{base}/isf-KaliLinux-amd64-6.5.0/KaliLinux_6.5.0-kali3-amd64_6.5.6_amd64.json.xz")],
            "Linux version 4.4.0-21-generic (Ubuntu)": [format!("{base}/isf-Ubuntu-i386-4.4.0/Ubuntu_4.4.0-21-generic_4.4.0-21.37_i386.json.xz")],
            "Linux version 9.0.0 (other)": ["https://elsewhere.example/a.json.xz"],
            "Darwin Kernel Version 10.3.0": [format!("{base}/isf-macOS-10.6/macOS_KDK_10.6.3_x86_64.json.xz")],
        }))?,
    )?;
    let page = symbols::catalog(dir.path(), "debian 3.2.0-4", 1, false, &Job::default())?;
    assert_eq!(
        (page.total, page.index.entries, page.index.banners),
        (2, 2, 5)
    );
    assert_eq!(page.matches[0].path, path, "whole-word release ranks first");
    assert!(
        symbols::catalog(dir.path(), "i386", 10, false, &Job::default())?
            .matches
            .is_empty(),
        "kernels the native engine cannot translate are not offered"
    );
    Ok(())
}

#[test]
fn catalog_manual_search_and_offline_download_without_an_image() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let isf = symbols();
    let banner = String::from_utf8_lossy(&isf.banner)
        .trim_end_matches(['\0', '\n'])
        .to_string();
    let path = "Debian/amd64/test/Synthetic_3.2.json.xz";
    store::atomic_write(
        &dir.path().join("symbols/banners_plain.json"),
        &serde_json::to_vec(&json!({banner: [path],"Darwin kernel": ["macOS/wrong.json.xz"]}))?,
    )?;
    let found =
        zero_tui::symbols::catalog_search(dir.path(), "debian synthetic", false, &Job::default())?;
    assert_eq!(found.len(), 1);
    assert!(
        zero_tui::symbols::catalog_search(dir.path(), "unmatched", false, &Job::default())?
            .is_empty()
    );
    let target = dir
        .path()
        .join("symbols/isf")
        .join(zero_tui::symbols::cache_filename(path)?);
    let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 6);
    encoder.write_all(&serde_json::to_vec(&isf.data)?)?;
    store::atomic_write(&target, &encoder.finish()?)?;
    let downloaded =
        zero_tui::symbols::download_catalog(&found[0], dir.path(), false, &Job::default())?;
    assert!(downloaded.locations.is_empty());
    assert_eq!(downloaded.banner, isf.banner);
    let mut mismatch = found[0].clone();
    mismatch.banner = "Linux version mismatched".into();
    assert!(
        zero_tui::symbols::download_catalog(&mismatch, dir.path(), false, &Job::default()).is_err()
    );
    Ok(())
}

fn dump_fixture() -> (Image, Isf) {
    let mut bytes = linked();
    let mut isf = symbols();
    isf.data["user_types"]["task_struct"]["fields"]["mm"] =
        json!({"offset":48,"type":{"kind":"pointer"}});
    isf.data["user_types"]["mm_struct"] = json!({"size":16,"fields":{
        "pgd":{"offset":0,"type":{"kind":"pointer"}},
        "mmap":{"offset":8,"type":{"kind":"pointer"}}
    }});
    isf.data["user_types"]["vm_area_struct"] = json!({"size":32,"fields":{
        "vm_start":{"offset":0,"type":{"kind":"pointer"}},
        "vm_end":{"offset":8,"type":{"kind":"pointer"}},
        "vm_flags":{"offset":16,"type":{"kind":"pointer"}},
        "vm_next":{"offset":24,"type":{"kind":"pointer"}}
    }});
    put(&mut bytes, 0x8330, 0x1700); // Only PID 1 has this address space.
    put(&mut bytes, 0x8700, 0x2000); // Kernel VA 0x2000 -> physical PGD 0xa000.
    put(&mut bytes, 0x8708, 0x1800);
    put(&mut bytes, 0x8800, 0x4000);
    put(&mut bytes, 0x8808, 0x6000);
    put(&mut bytes, 0x8810, 1);
    put(&mut bytes, 0xa000, 0xb003);
    put(&mut bytes, 0xb000, 0xc003);
    put(&mut bytes, 0xc000, 0xd003);
    put(&mut bytes, 0xd020, 0xe003);
    put(&mut bytes, 0xd028, 0xf003);
    bytes[0xe000..0xe007].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[0xeffc..0xf004].copy_from_slice(b"Evidence");
    (image(&bytes), isf)
}
#[test]
fn targeted_dump_matches_process_bytes_hash_and_manifest() -> Result<()> {
    use sha2::{Digest, Sha256};
    use zero_tui::dump::DumpOptions;
    let (image, isf) = dump_fixture();
    let engine = Linux {
        vm: VirtualMemory::new(&image, 0x1000),
        isf: &isf,
    };
    let dir = tempfile::tempdir()?;
    let mut options = DumpOptions {
        pid: 1,
        directory: dir.path().canonicalize()?.join("nested/output"),
        start: Some(0x4ffc),
        end: Some(0x5004),
        ..Default::default()
    };
    let result = engine.run_dump(Plugin::Memdump, &options, &Job::default())?;
    assert!(result.complete, "{:?}", result.diagnostics);
    assert_eq!(result.rows.len(), 1);
    let row = &result.rows[0];
    assert_eq!(
        &row[..5],
        ["1", "init", "0x0000000000004ffc", "0x0000000000005004", "8"]
    );
    assert_eq!(fs::read(&row[6])?, b"Evidence");
    assert_eq!(row[5], format!("{:x}", Sha256::digest(b"Evidence")));
    // Reruns create another evidence directory, leaving the previous file intact.
    let repeat = engine.run_dump(Plugin::Memdump, &options, &Job::default())?;
    assert_ne!(repeat.rows[0][6], row[6]);
    assert_eq!(fs::read(&row[6])?, b"Evidence");
    options.start = None;
    options.end = None;
    let process = engine.run_dump(Plugin::Procdump, &options, &Job::default())?;
    assert!(process.complete);
    assert_eq!(process.rows.len(), 1);
    assert!(process.rows.iter().all(|r| r[0] == "1"));
    assert_eq!(fs::metadata(&process.rows[0][6])?.len(), 8192);
    let elf = engine.run_dump(Plugin::Elfdump, &options, &Job::default())?;
    assert!(elf.complete);
    assert_eq!(elf.rows.len(), 1);
    assert_eq!(&fs::read(&elf.rows[0][6])?[..4], b"\x7fELF");
    options.pid = 2;
    assert!(
        engine
            .run_dump(Plugin::Procdump, &options, &Job::default())
            .err()
            .unwrap()
            .to_string()
            .contains("内核线程")
    );
    options.pid = 99;
    assert!(
        engine
            .run_dump(Plugin::Procdump, &options, &Job::default())
            .err()
            .unwrap()
            .to_string()
            .contains("未找到 PID")
    );
    Ok(())
}
#[test]
fn failed_dump_keeps_no_partial_binary_and_cancel_stops_writes() -> Result<()> {
    use zero_tui::dump::DumpOptions;
    let (image, isf) = dump_fixture();
    let engine = Linux {
        vm: VirtualMemory::new(&image, 0x1000),
        isf: &isf,
    };
    let dir = tempfile::tempdir()?;
    let options = DumpOptions {
        pid: 1,
        directory: dir.path().canonicalize()?.join("failed"),
        start: Some(0x5ffc),
        end: Some(0x6004),
        ..Default::default()
    };
    let result = engine.run_dump(Plugin::Memdump, &options, &Job::default())?;
    assert!(!result.complete);
    assert!(result.rows.is_empty());
    assert!(result.diagnostics[0].contains("PID 1"));
    for sub in fs::read_dir(&options.directory)? {
        assert_eq!(fs::read_dir(sub?.path())?.count(), 0); // Failed temporary file was removed.
    }
    let cancel = Job::default();
    cancel.cancel.store(true, Ordering::Relaxed);
    let fresh = DumpOptions {
        directory: dir.path().join("cancelled"),
        ..options
    };
    assert!(engine.run_dump(Plugin::Memdump, &fresh, &cancel).is_err());
    assert!(!fresh.directory.exists());
    Ok(())
}
#[test]
fn cancellation_during_dump_does_not_commit_evidence() -> Result<()> {
    use zero_tui::dump::DumpOptions;
    let (image, isf) = dump_fixture();
    let engine = Linux {
        vm: VirtualMemory::new(&image, 0x1000),
        isf: &isf,
    };
    let dir = tempfile::tempdir()?;
    let options = DumpOptions {
        pid: 1,
        directory: dir.path().canonicalize()?.join("cancel"),
        start: Some(0x4000),
        end: Some(0x6000),
        ..Default::default()
    };
    let flag = Arc::new(AtomicBool::new(false));
    let report_flag = flag.clone();
    let mut job = Job::new(move |message| {
        if message.starts_with("dump ") {
            report_flag.store(true, Ordering::Relaxed);
        }
    });
    job.cancel = flag;
    assert!(engine.run_dump(Plugin::Memdump, &options, &job).is_err());
    for sub in fs::read_dir(options.directory)? {
        assert_eq!(fs::read_dir(sub?.path())?.count(), 0);
    }
    Ok(())
}

#[test]
fn cli_dump_requires_parameters_before_opening_image() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .args([
            "--offline",
            "analyze",
            "--image",
            "absent.raw",
            "--plugin",
            "procdump",
            "--output",
            "manifest.json",
        ])
        .output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--pid"));
    assert!(!dir.path().join("manifest.json").exists());
    assert!(!dir.path().join(".zero/rust/dumps").exists());
    Ok(())
}

#[test]
fn cli_yara_library_management_and_namespaced_scan() -> Result<()> {
    use std::process::Command;
    let dir = tempfile::tempdir()?;
    let command = |args: &[&str]| -> Result<std::process::Output> {
        Ok(Command::new(env!("CARGO_BIN_EXE_zero"))
            .current_dir(dir.path())
            .args(args)
            .output()?)
    };
    let run = |args: &[&str]| -> Result<Vec<u8>> {
        let out = command(args)?;
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(out.stdout)
    };
    let rule = r#"rule shared { strings: $a = "KNOWN_SENTINEL" condition: $a }"#;
    fs::write(dir.path().join("sample.yar"), rule)?;
    fs::write(dir.path().join("sample.yara"), rule)?;
    fs::write(
        dir.path().join("image.raw"),
        b"A KNOWN_SENTINEL in the synthetic image",
    )?;
    run(&["yara", "add", "alpha", "sample.yar"])?;
    run(&["yara", "add", "default", "sample.yara"])?;
    let report: serde_json::Value = serde_json::from_slice(&run(&["yara", "check", "--json"])?)?;
    assert_eq!(report.as_array().unwrap().len(), 2);
    assert_eq!(report[0]["last_check"]["rule_count"], 1);
    assert_eq!(
        report[0]["last_check"]["sha256"].as_str().unwrap().len(),
        64
    );
    let listed: serde_json::Value = serde_json::from_slice(&run(&["yara", "--json", "list"])?)?;
    assert_eq!(report, listed);
    let scan = |selection: &[&str]| -> Result<store::Results> {
        let mut args = vec![
            "--offline",
            "analyze",
            "--os",
            "linux",
            "--image",
            "image.raw",
            "--plugin",
            "linux.yarascan",
            "--output",
            "hits.json",
        ];
        args.extend_from_slice(selection);
        run(&args)?;
        Ok(serde_json::from_slice(&fs::read(
            dir.path().join("hits.json"),
        )?)?)
    };
    let all = scan(&["--yara-library"])?;
    assert!(all.complete);
    assert_eq!(all.rows.len(), 2);
    assert!(all.rows.iter().any(|row| row[1] == "alpha:shared"));
    assert!(all.rows.iter().any(|row| row[1] == "default:shared"));
    assert!(
        all.kernel_identity["yara"]
            .as_str()
            .unwrap()
            .contains("alpha、default")
    );
    assert_eq!(
        scan(&["--yara-set", "default", "--yara-set", "alpha"])?.rows,
        all.rows
    );
    run(&[
        "--offline",
        "analyze",
        "--os",
        "windows",
        "--image",
        "image.raw",
        "--plugin",
        "windows.yarascan",
        "--yara-library",
        "--output",
        "windows.json",
    ])?;
    let windows: store::Results =
        serde_json::from_slice(&fs::read(dir.path().join("windows.json"))?)?;
    assert_eq!(windows.rows, all.rows);
    assert_eq!(scan(&["--yara-file", "sample.yara"])?.rows[0][1], "shared");
    let conflicting = command(&[
        "analyze",
        "--yara-library",
        "--image",
        "image.raw",
        "--plugin",
        "linux.yarascan",
        "--yara-set",
        "alpha",
        "--output",
        "hits.json",
    ])?;
    assert!(!conflicting.status.success());
    assert!(String::from_utf8_lossy(&conflicting.stderr).contains("互斥"));
    run(&["yara", "disable", "alpha"])?;
    assert_eq!(scan(&["--yara-library"])?.rows[0][1], "default:shared");
    run(&["yara", "enable", "alpha"])?;
    run(&["yara", "remove", "default"])?;
    assert_eq!(scan(&["--yara-set", "alpha"])?.rows[0][1], "alpha:shared");
    assert_eq!(fs::read_to_string(dir.path().join("sample.yara"))?, rule);

    fs::write(
        dir.path().join("sample.yar"),
        "rule broken { condition: nope }",
    )?;
    let failed = command(&["yara", "check", "alpha", "--json"])?;
    assert!(!failed.status.success());
    let report: serde_json::Value = serde_json::from_slice(&failed.stdout)?;
    assert!(
        report[0]["last_check"]["error"]
            .as_str()
            .unwrap()
            .contains("nope")
    );
    Ok(())
}

#[test]
fn cli_and_mcp_exports_protect_includes_and_registry() -> Result<()> {
    use std::process::Command;
    use zero_tui::yara_library::{yara_library_add, yara_library_list};
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let cache = root.join(".zero/rust");
    let rule = r#"rule sentinel { strings: $a = "EXPORT_SENTINEL" condition: $a }"#;
    fs::write(
        root.join("rule.yar"),
        "include \"source.json\"\ninclude \"source.csv\"",
    )?;
    fs::write(root.join("source.json"), rule)?;
    fs::write(root.join("source.csv"), "// extra included source")?;
    fs::write(root.join("image.raw"), b"EXPORT_SENTINEL")?;
    yara_library_add(&cache, "safe", &root.join("rule.yar"))?;
    let registry = fs::read(cache.join("yara-library.json"))?;
    for (file, error) in [
        (".zero/rust/yara-library.json", "登记文件或锁"),
        (".zero/rust/yara-library.lock", "登记文件或锁"),
        ("source.json", "规则源文件"),
        ("source.csv", "规则源文件"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_zero"))
            .current_dir(root)
            .args([
                "--offline",
                "analyze",
                "--image",
                "image.raw",
                "--plugin",
                "linux.yarascan",
                "--os",
                "linux",
                "--yara-library",
                "--output",
                file,
            ])
            .output()?;
        assert!(!out.status.success(), "{file}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(error),
            "{out:?}"
        );
        let request = mcp_call(
            1,
            "zero_analyze",
            json!({
                "image": "image.raw", "plugin": "linux.yarascan", "os": "linux",
                "offline": true, "yara_library": true, "output": file
            }),
        );
        let replies = mcp_exchange(root, &request.to_string())?;
        let response = &replies[0]["result"];
        assert_eq!(response["isError"], true, "{file}: {response}");
        assert!(
            response["structuredContent"]["error"]
                .as_str()
                .unwrap()
                .contains(error)
        );
        if error == "登记文件或锁" {
            assert_eq!(fs::read(cache.join("yara-library.json"))?, registry);
        }
    }
    assert_eq!(fs::read_to_string(root.join("source.json"))?, rule);
    assert_eq!(
        fs::read_to_string(root.join("source.csv"))?,
        "// extra included source"
    );
    assert_eq!(yara_library_list(&cache)?[0].name, "safe");
    assert_eq!(fs::metadata(cache.join("yara-library.lock"))?.len(), 0);
    Ok(())
}

#[test]
fn cli_yara_no_cache_does_not_refresh_the_registry() -> Result<()> {
    use std::process::Command;
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let cache = root.join(".zero/rust");
    fs::write(
        root.join("a.yar"),
        r#"rule test { strings: $a = "SENTINEL" condition: $a }"#,
    )?;
    fs::write(root.join("image.raw"), b"before SENTINEL after")?;
    zero_tui::yara_library::yara_library_add(&cache, "test", &root.join("a.yar"))?;
    let registry = cache.join("yara-library.json");
    let before = fs::read(&registry)?;
    let output = Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(root)
        .args([
            "--offline",
            "analyze",
            "--image",
            "image.raw",
            "--plugin",
            "linux.yarascan",
            "--os",
            "linux",
            "--yara-library",
            "--no-cache",
            "--output",
            "hits.json",
        ])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&registry)?, before);
    let result: store::Results = serde_json::from_slice(&fs::read(root.join("hits.json"))?)?;
    assert!(result.complete);
    assert_eq!(result.rows.len(), 1);
    Ok(())
}

#[test]
fn mcp_snapshot_and_dump_exports_keep_yara_inputs_and_registry_intact() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let cache = root.join(".zero/rust");
    let (mut bytes, isf) = discoverable_dump();
    bytes[0x200..0x208].copy_from_slice(b"SENTINEL");
    fs::write(root.join("image.raw"), bytes)?;
    fs::write(root.join("symbols.json"), serde_json::to_vec(&isf.data)?)?;
    fs::write(root.join("a.yar"), "include \"source.json\"")?;
    let source = r#"rule test { strings: $a = "SENTINEL" condition: $a }"#;
    fs::write(root.join("source.json"), source)?;
    zero_tui::yara_library::yara_library_add(&cache, "test", &root.join("a.yar"))?;
    let registry = cache.join("yara-library.json");
    let before = fs::read(&registry)?;
    let requests = [
        mcp_call(
            1,
            "zero_analyze",
            json!({
                "image":"image.raw","plugin":"linux.yarascan","os":"linux","offline":true,
                "yara_library":true,"no_cache":true
            }),
        ),
        mcp_call(
            2,
            "zero_results",
            json!({"result_id":"$last","output":"source.json"}),
        ),
        mcp_call(
            3,
            "zero_results",
            json!({"result_id":"$last","output":".zero/rust/yara-library.json"}),
        ),
        mcp_call(
            4,
            "zero_results",
            json!({"result_id":"$last","output":".zero/rust/yara-library.lock"}),
        ),
        mcp_call(
            5,
            "zero_results",
            json!({"result_id":"$last","output":"export.csv"}),
        ),
        mcp_call(
            6,
            "zero_dump",
            json!({
                "image":"image.raw","symbols":"symbols.json","offline":true,"mode":"range",
                "pid":1,"start":"0x4ffc","end":"0x5004","dump_dir":"evidence","output":".zero/rust/yara-library.json"
            }),
        ),
        mcp_call(
            7,
            "zero_inspect",
            json!({
                "image":"image.raw","os":"linux","offline":true,"space":"physical","address":"0x200","length":8,
                "output":".zero/rust/yara-library.json"
            }),
        ),
    ];
    let input = requests
        .iter()
        .map(|request| format!("{request}\n"))
        .collect::<String>();
    let replies = mcp_exchange(root, &input)?;
    assert_eq!(replies[0]["result"]["isError"], false);
    assert_eq!(replies[4]["result"]["isError"], false);
    for (index, expected) in [
        (1, "规则源文件"),
        (2, "登记文件或锁（yara-library.json）"),
        (3, "登记文件或锁（yara-library.lock）"),
        (5, "登记文件或锁（yara-library.json）"),
        (6, "登记文件或锁（yara-library.json）"),
    ] {
        let reply = &replies[index]["result"];
        assert_eq!(reply["isError"], true, "{reply}");
        let error = reply["structuredContent"]["error"].as_str().unwrap();
        assert!(error.contains(expected), "{error}");
    }
    assert!(!root.join("evidence").exists());
    assert_eq!(fs::read_to_string(root.join("source.json"))?, source);
    assert_eq!(fs::read(&registry)?, before);
    assert_eq!(fs::metadata(cache.join("yara-library.lock"))?.len(), 0);
    assert!(root.join("export.csv").is_file());
    Ok(())
}

#[test]
fn local_symbol_library_matches_complete_banner_and_reports_corruption() -> Result<()> {
    use zero_tui::symbols::match_local_files;
    let (bytes, isf) = discoverable();
    let dir = tempfile::tempdir()?;
    let exact = dir.path().join("exact.json");
    let duplicate = dir.path().join("duplicate.json");
    let wrong = dir.path().join("same-version.json");
    let broken = dir.path().join("broken.json");
    let json = serde_json::to_vec(&isf.data)?;
    fs::write(&exact, &json)?;
    fs::write(&duplicate, &json)?;
    let mut different = isf.data.clone();
    different["symbols"]["linux_banner"]["constant_data"] =
        json!(STANDARD.encode(b"Linux version synthetic different-build\n\0"));
    fs::write(&wrong, serde_json::to_vec(&different)?)?;
    fs::write(&broken, b"invalid-json")?;
    let report = match_local_files(
        &[exact.clone(), duplicate, wrong, broken],
        &image(&bytes),
        &Job::default(),
    )?;
    assert_eq!(report.matched.len(), 1);
    assert_eq!(report.matched[&exact].len(), 1);
    assert_eq!(report.diagnostics.len(), 1);
    assert!(report.diagnostics[0].contains("broken.json"));
    assert!(
        match_local_files(&[], &image(&bytes), &Job::default())?
            .matched
            .is_empty()
    );
    Ok(())
}
fn discoverable_dump() -> (Vec<u8>, Isf) {
    let (img, mut isf) = dump_fixture();
    // Use the discoverable kernel alias while preserving the separate process PGD.
    let mut bytes = vec![0; 0x12000];
    img.read(0, &mut bytes).unwrap();
    put(&mut bytes, 0x4000 + 9 * 8, 0x8003);
    for physical in [
        0x8200, 0x8208, 0x8300, 0x8308, 0x8318, 0x8400, 0x8408, 0x8418,
    ] {
        let old = u64::from_le_bytes(bytes[physical..physical + 8].try_into().unwrap());
        put(&mut bytes, physical, old + 0x8000);
    }
    isf.data["symbols"]["linux_banner"]["address"] = json!(0x9100);
    isf.data["symbols"]["init_task"]["address"] = json!(0x9200);
    isf.data["symbols"]["init_level4_pgt"]["address"] = json!(0x2000);
    bytes[0x8100..0x8100 + isf.banner.len()].copy_from_slice(&isf.banner);
    (bytes, isf)
}
#[test]
fn unified_dump_cli_exports_explicit_range() -> Result<()> {
    let (bytes, isf) = discoverable_dump();
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("image.raw"), bytes)?;
    fs::write(
        dir.path().join("symbols.json"),
        serde_json::to_vec(&isf.data)?,
    )?;
    let command = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
            .current_dir(dir.path())
            .args([
                "--offline",
                "dump",
                "--image",
                "image.raw",
                "--symbols",
                "symbols.json",
                "--mode",
                "range",
                "--pid",
                "1",
                "--dump-dir",
                "evidence",
                "--output",
                "manifest.json",
            ])
            .args(extra)
            .output()
    };
    let invalid = command(&[])?;
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("--start"));
    let output = command(&["--start", "0x4ffc", "--end", "0x5004"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: store::Results =
        serde_json::from_slice(&fs::read(dir.path().join("manifest.json"))?)?;
    assert!(result.complete);
    assert_eq!(result.rows.len(), 1);
    let evidence = dir.path().join(&result.rows[0][6]);
    assert_eq!(fs::read(evidence)?, b"Evidence");
    Ok(())
}

fn mcp_exchange(root: &std::path::Path, input: &str) -> Result<Vec<serde_json::Value>> {
    use std::process::{Command, Stdio};
    let external = tempfile::tempdir()?;
    let mut process = Command::new(env!("CARGO_BIN_EXE_zero"))
        .arg("mcp")
        .current_dir(external.path())
        .env("ZERO_ROOT", root)
        .env_remove("ZERO_MCP_DWARF2JSON")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    use std::io::{BufRead, BufReader};
    let mut stdin = process.stdin.take().unwrap();
    let mut stdout = BufReader::new(process.stdout.take().unwrap());
    let mut replies = Vec::new();
    let mut last_snapshot = serde_json::Value::Null;
    for line in input.lines() {
        let mut request = serde_json::from_str::<serde_json::Value>(line).ok();
        if let Some(request) = &mut request
            && request["params"]["arguments"]["result_id"] == "$last"
        {
            request["params"]["arguments"]["result_id"] = last_snapshot.clone();
        }
        let outgoing = request
            .as_ref()
            .map_or_else(|| line.to_owned(), ToString::to_string);
        writeln!(stdin, "{outgoing}")?;
        stdin.flush()?;
        if request.as_ref().is_some_and(|r| {
            r.is_object()
                && r["jsonrpc"] == "2.0"
                && r["method"].is_string()
                && r.get("id").is_none()
        }) {
            continue;
        }
        let mut response = String::new();
        assert!(
            stdout.read_line(&mut response)? > 0,
            "MCP closed without a reply"
        );
        let reply: serde_json::Value = serde_json::from_str(&response)?;
        if reply["result"]["structuredContent"]["result_id"].is_string() {
            last_snapshot = reply["result"]["structuredContent"]["result_id"].clone();
        }
        replies.push(reply);
    }
    drop(stdin);
    let output = process.wait_with_output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(replies)
}

#[test]
fn mcp_yara_library_tools_share_analysis_registry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(
        dir.path().join("rule.yar"),
        r#"rule sentinel { strings: $a = "MCP_SENTINEL" condition: $a }"#,
    )?;
    fs::write(dir.path().join("image.raw"), b"sample with MCP_SENTINEL")?;
    let analysis = json!({
        "image": "image.raw", "plugin": "linux.yarascan", "os": "linux",
        "offline": true, "yara_sets": ["mcp"]
    });
    let input = [
        ("zero_yara_library_add", json!({"name":"mcp", "path":"rule.yar"})),
        ("zero_yara_library_check", json!({"name":"mcp"})),
        ("zero_yara_library_list", json!({})),
        ("zero_analyze", analysis.clone()),
        ("zero_yara_library_set_enabled", json!({"name":"mcp", "enabled":false})),
        ("zero_analyze", analysis),
        ("zero_yara_library_remove", json!({"name":"mcp"})),
    ]
    .into_iter()
    .enumerate()
    .map(|(id, (name, arguments))| {
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}})
            .to_string()
    })
    .collect::<Vec<_>>()
    .join("\n");
    let replies = mcp_exchange(dir.path(), &input)?;
    let result = |index: usize| &replies[index]["result"]["structuredContent"];
    assert_eq!(result(0)["enabled"], true);
    assert_eq!(result(1)["valid"], true);
    assert_eq!(result(1)["sets"], result(2)["sets"]);
    assert_eq!(result(3)["rows"][0][1], "mcp:sentinel");
    assert_eq!(result(4)["enabled"], false);
    assert_eq!(replies[5]["result"]["isError"], true);
    assert!(result(5)["error"].as_str().unwrap().contains("已停用"));
    assert_eq!(result(6)["name"], "mcp");
    assert!(dir.path().join("rule.yar").exists());
    Ok(())
}

#[test]
fn cli_and_mcp_yara_vars_tags_and_rule_metadata_end_to_end() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = r#"
        rule flagged_hit : critical c2 {
            meta:
                author = "zero-test"
                severity = 8
            strings:
                $a = "TARGET_SENTINEL"
            condition:
                $a and min_score >= 5 and active and env_name == "prod"
        }
        rule noise_hit : noise {
            meta:
                author = "ignored"
            strings:
                $b = "TARGET_SENTINEL"
            condition:
                $b
        }
    "#;
    fs::write(dir.path().join("image.raw"), b"xxxx TARGET_SENTINEL yyyy")?;
    let cli_out = dir.path().join("cli_hits.json");
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .args([
            "--offline",
            "--os",
            "linux",
            "analyze",
            "--image",
            "image.raw",
            "--plugin",
            "linux.yarascan",
            "--yara-rules",
            rule,
            "--yara-var",
            "min_score=7",
            "--yara-var",
            "active=true",
            "--yara-var",
            "env_name=prod",
            "--yara-tag",
            "critical",
            "--output",
            cli_out.to_str().unwrap(),
        ])
        .output()?;
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let cli_json: serde_json::Value = serde_json::from_slice(&fs::read(&cli_out)?)?;
    assert_eq!(cli_json["rows"].as_array().unwrap().len(), 1);
    assert_eq!(cli_json["rows"][0][1], "flagged_hit");
    let cli_meta = &cli_json["kernel_identity"]["yara_rule_metadata"]["flagged_hit"];
    assert_eq!(cli_meta["tags"], json!(["critical", "c2"]));
    assert_eq!(cli_meta["meta"]["author"], "zero-test");
    assert_eq!(cli_meta["meta"]["severity"], 8);

    // MCP: same rule with passing vars+tag vs failing vars must isolate cache and expose metadata.
    let input = [
        (
            "zero_analyze",
            json!({
                "image": "image.raw",
                "plugin": "linux.yarascan",
                "os": "linux",
                "offline": true,
                "yara_rules": rule,
                "yara_vars": { "min_score": 6, "active": true, "env_name": "prod" },
                "yara_tags": ["c2"]
            }),
        ),
        (
            "zero_analyze",
            json!({
                "image": "image.raw",
                "plugin": "linux.yarascan",
                "os": "linux",
                "offline": true,
                "yara_rules": rule,
                "yara_vars": { "min_score": 1, "active": true, "env_name": "prod" },
                "yara_tags": ["c2"]
            }),
        ),
    ]
    .into_iter()
    .enumerate()
    .map(|(id, (name, arguments))| mcp_call(id as u64, name, arguments).to_string())
    .collect::<Vec<_>>()
    .join("\n");
    let replies = mcp_exchange(dir.path(), &input)?;
    let hit_reply = &replies[0]["result"]["structuredContent"];
    assert_eq!(hit_reply["rows"].as_array().unwrap().len(), 1);
    assert_eq!(hit_reply["rows"][0][1], "flagged_hit");
    assert_eq!(
        hit_reply["kernel_identity"]["yara_rule_metadata"]["flagged_hit"]["tags"],
        json!(["critical", "c2"])
    );
    let miss_reply = &replies[1]["result"]["structuredContent"];
    assert_eq!(miss_reply["rows"].as_array().unwrap().len(), 0);
    Ok(())
}

fn mcp_call(id: u64, name: &str, arguments: serde_json::Value) -> serde_json::Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}})
}

#[test]
fn inspect_cli_and_mcp_preserve_physical_bytes_at_end_of_image() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut original = [0x90; 32];
    original[31] = 0xc3;
    fs::write(dir.path().join("image.raw"), original)?;
    let cli = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
            .current_dir(dir.path())
            .args([
                "--offline",
                "inspect",
                "--image",
                "image.raw",
                "--space",
                "physical",
            ])
            .args(args)
            .output()
    };
    let help = cli(&["--help"])?;
    assert!(
        help.status.success(),
        "{}",
        String::from_utf8_lossy(&help.stderr)
    );
    let output = cli(&["--address", "31", "--length", "2", "--json"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["bytes"], json!([0xc3, 0]));
    assert_eq!(report["valid_mask"], json!([true, false]));
    assert_eq!(report["complete"], false);

    let overwrite = cli(&["--address", "0", "--output", "image.raw"])?;
    assert!(!overwrite.status.success());
    assert!(String::from_utf8_lossy(&overwrite.stderr).contains("输出不能覆盖"));
    assert_eq!(fs::read(dir.path().join("image.raw"))?, original);

    let requests = [
        mcp_call(
            1,
            "zero_inspect",
            json!({"image":"image.raw","space":"physical",
            "address":"31","length":2,"offline":true,"disasm":false}),
        ),
        mcp_call(
            2,
            "zero_inspect",
            json!({"image":"image.raw","space":"physical",
            "symbol":"init_task","offline":true}),
        ),
    ];
    let input = requests.map(|request| request.to_string()).join("\n");
    let replies = mcp_exchange(dir.path(), &input)?;
    assert_eq!(
        replies[0]["result"]["structuredContent"]["valid_mask"],
        json!([true, false])
    );
    assert_eq!(replies[1]["result"]["isError"], true);
    assert!(
        replies[1]["result"]["structuredContent"]["error"]
            .as_str()
            .is_some_and(|error| error.contains("只接受物理地址"))
    );
    Ok(())
}

#[test]
fn inspect_telescope_cli_and_mcp_expand_pointer_chains_and_validate_depth() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut img = vec![0u8; 256];
    // Slot 0 @ 0x00 -> 0x40 -> 0x80 -> ASCII "telescope-ok"
    img[0x00..0x08].copy_from_slice(&0x40u64.to_le_bytes());
    img[0x40..0x48].copy_from_slice(&0x80u64.to_le_bytes());
    img[0x80..0x8d].copy_from_slice(b"telescope-ok\0");
    // Slot 1 @ 0x08 -> self-cycle 0x08
    img[0x08..0x10].copy_from_slice(&0x08u64.to_le_bytes());
    fs::write(dir.path().join("phys.raw"), &img)?;

    let text_out = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .args([
            "--offline",
            "inspect",
            "--image",
            "phys.raw",
            "--space",
            "physical",
            "--address",
            "0x0",
            "--length",
            "16",
            "--view",
            "telescope",
        ])
        .output()?;
    assert!(
        text_out.status.success(),
        "{}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(stdout.contains("Telescope 指针链"), "{stdout}");
    assert!(stdout.contains("\"telescope-ok\""), "{stdout}");
    assert!(stdout.contains("[环 -> 0x8]"), "{stdout}");

    let requests = [
        mcp_call(
            1,
            "zero_inspect",
            json!({
                "image": "phys.raw",
                "space": "physical",
                "address": "0x0",
                "length": 16,
                "view": "telescope",
                "telescope_depth": 6,
                "offline": true
            }),
        ),
        mcp_call(
            2,
            "zero_inspect",
            json!({
                "image": "phys.raw",
                "space": "physical",
                "address": "0x0",
                "length": 16,
                "view": "telescope",
                "telescope_depth": 99,
                "offline": true
            }),
        ),
    ];
    let input = requests.map(|r| r.to_string()).join("\n");
    let replies = mcp_exchange(dir.path(), &input)?;
    assert_eq!(replies[0]["result"]["isError"], false, "{replies:?}");
    let slots = replies[0]["result"]["structuredContent"]["telescope"]
        .as_array()
        .unwrap();
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0]["stop_reason"], "string");
    assert_eq!(slots[0]["preview"]["text"], "telescope-ok");
    assert_eq!(slots[1]["stop_reason"], "cycle");
    assert_eq!(replies[1]["result"]["isError"], true);

    // CLI inspect also strictly rejects out-of-range --telescope-depth (0 and 99) instead of clamping.
    for bad_depth in ["0", "99"] {
        let bad_out = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
            .current_dir(dir.path())
            .args([
                "--offline",
                "inspect",
                "--image",
                "phys.raw",
                "--space",
                "physical",
                "--address",
                "0x0",
                "--length",
                "16",
                "--view",
                "telescope",
                "--telescope-depth",
                bad_depth,
            ])
            .output()?;
        assert!(
            !bad_out.status.success(),
            "expected failure for --telescope-depth {bad_depth}"
        );
        let stderr = String::from_utf8_lossy(&bad_out.stderr);
        assert!(
            stderr.contains("telescope_depth"),
            "depth={bad_depth} stderr={stderr}"
        );
    }
    Ok(())
}

#[test]
fn pslist_dump_preserves_single_pid_filter_through_cli_and_mcp() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (bytes, mut isf) = discoverable();
    isf.data["base_types"]["char"] = json!({"size":1});
    let fields = &mut isf.data["user_types"]["task_struct"]["fields"];
    fields["comm"]["type"]["subtype"] = json!({"kind":"base","name":"char"});
    fields["real_parent"]["type"]["subtype"] = json!({"kind":"struct","name":"task_struct"});
    fields["mm"] = json!({"offset":48,"type":{"kind":"pointer"}});
    fs::write(dir.path().join("image.raw"), bytes)?;
    fs::write(
        dir.path().join("symbols.json"),
        serde_json::to_vec(&isf.data)?,
    )?;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .args([
            "--offline",
            "analyze",
            "--image",
            "image.raw",
            "--symbols",
            "symbols.json",
            "--plugin",
            "linux.pslist.PsList",
            "--pid",
            "1",
            "--dump-dir",
            "cli-dumps",
            "--output",
            "pslist.json",
        ])
        .output()?;
    let result = fs::read(dir.path().join("pslist.json"))
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stderr)));
    let result: store::Results = serde_json::from_slice(&result)?;
    assert_eq!(result.plugin, Plugin::LinuxPslist.name());
    assert_eq!(result.rows.len(), 1);
    assert_eq!(result.rows[0][0], "1");
    let request = mcp_call(
        1,
        "zero_analyze",
        json!({
            "image":"image.raw", "symbols":"symbols.json", "plugin":"linux.pslist.PsList",
            "pid":1, "dump_dir":"mcp-dumps", "offline":true
        }),
    );
    let replies = mcp_exchange(dir.path(), &request.to_string())?;
    assert_eq!(replies[0]["result"]["isError"], false, "{replies:?}");
    let page = &replies[0]["result"]["structuredContent"];
    assert_eq!(page["plugin"], Plugin::LinuxPslist.name());
    assert_eq!(page["total_rows"], 1);
    assert_eq!(page["rows"][0][0], "1");
    Ok(())
}

#[test]
fn mcp_tools_analyze_page_export_and_dump_all_modes() -> Result<()> {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir()?;
    let (bytes, isf) = discoverable_dump();
    fs::write(dir.path().join("image.raw"), bytes)?;
    fs::write(
        dir.path().join("symbols.json"),
        serde_json::to_vec(&isf.data)?,
    )?;
    fs::create_dir_all(dir.path().join(".zero/rust/symbols"))?;
    fs::write(
        dir.path().join(".zero/rust/symbols/banners_plain.json"),
        b"{}",
    )?;
    let analyze = json!({"image":"image.raw","symbols":"symbols.json","plugin":"pslist","offline":true,"limit":1,"output":"all.json"});
    let second_page = json!({"result_id":"$last","offset":1,"limit":1,"output":"all.csv"});
    let beyond_page = json!({"result_id":"$last","offset":usize::MAX,"limit":1});
    let mut requests = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        mcp_call(3, "zero_plugins", json!({})),
        mcp_call(
            4,
            "zero_symbols",
            json!({"image":"image.raw","offline":true}),
        ),
        mcp_call(5, "zero_analyze", analyze.clone()),
        mcp_call(6, "zero_results", second_page),
        mcp_call(7, "zero_results", beyond_page),
        mcp_call(8, "zero_cache_list", json!({})),
    ];
    for (id, mode) in [(9, "range"), (10, "process"), (11, "elf")] {
        let mut args = json!({"image":"image.raw","symbols":"symbols.json","offline":true,"mode":mode,"pid":1,"dump_dir":"evidence","output":format!("{mode}.json")});
        if mode == "range" {
            args["start"] = json!("0x4ffc");
            args["end"] = json!("0x5004");
        }
        requests.push(mcp_call(id, "zero_dump", args));
    }
    let input = requests
        .iter()
        .map(|r| format!("{r}\n"))
        .collect::<String>();
    let replies = mcp_exchange(dir.path(), &input)?;
    assert_eq!(replies.len(), requests.len() - 1);
    for reply in &replies {
        assert!(reply.get("error").is_none(), "{reply}");
        assert_ne!(reply["result"]["isError"], true, "{reply}");
    }
    let result = |id| replies.iter().find(|r| r["id"] == id).unwrap()["result"].clone();
    let tool_list = result(2)["tools"].as_array().unwrap().clone();
    assert_eq!(tool_list.len(), 17);
    for expected in [
        "zero_dossier",
        "zero_triage",
        "zero_inspect",
        "zero_yara_library_list",
        "zero_yara_library_add",
        "zero_yara_library_remove",
        "zero_yara_library_set_enabled",
        "zero_yara_library_check",
    ] {
        assert!(
            tool_list.iter().any(|t| t["name"] == expected),
            "missing MCP tool {expected}"
        );
    }
    assert_eq!(
        result(3)["structuredContent"]["plugins"]
            .as_array()
            .unwrap()
            .len(),
        zero_tui::linux::PLUGINS.len()
    );
    assert!(
        !result(4)["structuredContent"]["banners"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let full: store::Results = serde_json::from_slice(&fs::read(dir.path().join("all.json"))?)?;
    assert!(full.complete);
    assert_eq!(full.rows.len(), 2);
    assert_eq!(
        store::exported(&dir.path().join("all.csv"))?.rows,
        full.rows
    );
    let first = result(5)["structuredContent"].clone();
    let second = result(6)["structuredContent"].clone();
    assert_eq!(first["total_rows"], 2);
    assert_eq!(first["rows"], json!([full.rows[0]]));
    assert_eq!(first["next_offset"], 1);
    assert_eq!(second["rows"], json!([full.rows[1]]));
    assert!(second["next_offset"].is_null());
    let beyond = result(7)["structuredContent"].clone();
    assert_eq!(beyond["rows"], json!([]));
    assert!(beyond["next_offset"].is_null());
    for (id, mode) in [(9, "range"), (10, "process"), (11, "elf")] {
        let manifest: store::Results =
            serde_json::from_slice(&fs::read(dir.path().join(format!("{mode}.json")))?)?;
        assert!(manifest.complete, "{:?}", manifest.diagnostics);
        assert_eq!(
            result(id)["structuredContent"]["rows"],
            json!(manifest.rows)
        );
        assert_eq!(manifest.rows.len(), 1);
        let row = &manifest.rows[0];
        let evidence = fs::read(&row[6])?;
        assert_eq!(row[5], format!("{:x}", Sha256::digest(&evidence)));
        if mode == "range" {
            assert_eq!(evidence, b"Evidence");
        } else {
            assert_eq!(evidence.len(), 8192);
            assert!(evidence.starts_with(b"\x7fELF"));
        }
    }
    Ok(())
}

#[test]
fn mcp_rejects_bad_arguments_and_recovers_from_invalid_json() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let requests = [
        mcp_call(
            1,
            "zero_analyze",
            json!({"image":"missing","plugin":"pslist","limit":0}),
        ),
        mcp_call(
            2,
            "zero_analyze",
            json!({"image":"missing","plugin":"pslist","offine":true}),
        ),
        mcp_call(
            3,
            "zero_dump",
            json!({"image":"missing","mode":"range","pid":1,"dump_dir":"evidence","output":"manifest.json"}),
        ),
        mcp_call(4, "zero_plugins", json!({"unused":true})),
        mcp_call(5, "unknown_tool", json!({})),
        json!({"jsonrpc":"2.0","id":6,"method":"unknown_method"}),
        json!({"jsonrpc":"2.0","id":7,"method":"ping"}),
    ];
    let input = format!(
        "{{invalid\n[]\n{}",
        requests
            .iter()
            .map(|r| format!("{r}\n"))
            .collect::<String>()
    );
    let replies = mcp_exchange(dir.path(), &input)?;
    assert_eq!(replies.len(), requests.len() + 2);
    assert_eq!(replies[0]["error"]["code"], -32700);
    assert_eq!(replies[1]["error"]["code"], -32600);
    for reply in &replies[2..7] {
        assert_eq!(reply["result"]["isError"], true, "{reply}");
    }
    assert!(
        replies[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown field")
    );
    assert_eq!(replies[7]["error"]["code"], -32601);
    assert_eq!(replies[8]["result"], json!({}));
    Ok(())
}

#[test]
fn mcp_symbols_generate_returns_offline_candidates_and_rejects_tool_override() -> Result<()> {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir()?;
    let pool = "https://deb.debian.org/debian/pool/main/l/linux/";
    let index = dir.path().join(format!(
        ".zero/rust/symbols/build/indexes/{:x}.html",
        Sha256::digest(pool.as_bytes())
    ));
    fs::create_dir_all(index.parent().unwrap())?;
    let mut listing = String::new();
    let mut image = String::new();
    for version in ["6.12.105", "6.12.106"] {
        let release = format!("{version}+deb13-amd64");
        image.push_str(&format!(
            "Linux version {release} (build@debian) (x86_64-linux-gnu-gcc-14) #1 SMP Debian {version}-1\n\0"
        ));
        for suffix in ["-dbg", "-unsigned"] {
            listing.push_str(&format!(
                "<a href=\"linux-image-{release}{suffix}_{version}-1_amd64.deb\">package</a>\n"
            ));
        }
    }
    fs::write(index, listing)?;
    fs::write(dir.path().join("image.raw"), image)?;
    let requests = [
        mcp_call(
            1,
            "zero_symbols_generate",
            json!({"image":"image.raw","auto":true,"offline":true}),
        ),
        mcp_call(
            2,
            "zero_symbols_generate",
            json!({"image":"image.raw","auto":true,"offline":true,"candidate":3}),
        ),
        mcp_call(
            3,
            "zero_symbols_generate",
            json!({"image":"image.raw","auto":true,"offline":true,"tool":"converter"}),
        ),
    ];
    let input = requests
        .iter()
        .map(|r| format!("{r}\n"))
        .collect::<String>();
    let replies = mcp_exchange(dir.path(), &input)?;
    assert_eq!(replies[0]["result"]["isError"], false);
    let selection = &replies[0]["result"]["structuredContent"];
    assert_eq!(selection["needs_candidate"], true);
    let expected: Vec<_> = ["6.12.105", "6.12.106"]
        .into_iter()
        .enumerate()
        .map(|(i, version)| {
            json!({
                "candidate": i + 1,
                "distribution": "Debian",
                "release": format!("{version}+deb13-amd64"),
                "architecture": "amd64",
                "version": format!("{version}-1"),
                "debug_url": format!("{pool}linux-image-{version}+deb13-amd64-dbg_{version}-1_amd64.deb"),
            })
        })
        .collect();
    assert_eq!(selection["candidates"], json!(expected));
    assert_eq!(replies[1]["result"]["isError"], true);
    assert!(
        replies[1]["result"]["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("1..=2")
    );
    assert_eq!(replies[2]["result"]["isError"], true);
    assert!(
        replies[2]["result"]["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("unknown field `tool`")
    );
    Ok(())
}

#[test]
fn mcp_offline_identification_without_remote_index_uses_banners() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (bytes, _) = discoverable();
    fs::write(dir.path().join("image.raw"), bytes)?;
    let requests = [
        mcp_call(
            1,
            "zero_symbols",
            json!({"image":"image.raw","offline":true}),
        ),
        mcp_call(
            2,
            "zero_analyze",
            json!({"image":"image.raw","plugin":"banners","offline":true}),
        ),
    ];
    let input = requests
        .iter()
        .map(|r| format!("{r}\n"))
        .collect::<String>();
    let replies = mcp_exchange(dir.path(), &input)?;
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0]["result"]["isError"], true);
    assert!(
        replies[0]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("索引缓存")
    );
    let result = &replies[1]["result"];
    assert_eq!(result["isError"], false);
    assert_eq!(result["structuredContent"]["complete"], true);
    assert!(
        !result["structuredContent"]["rows"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !dir.path()
            .join(".zero/rust/symbols/banners_plain.json")
            .exists()
    );
    Ok(())
}

#[test]
fn mcp_busy_ping_cancel_and_worker_recovery() -> Result<()> {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let dir = tempfile::tempdir()?;
    fs::File::create(dir.path().join("large.raw"))?.set_len(8 * 1024 * 1024 * 1024)?;
    let (bytes, _) = discoverable();
    fs::write(dir.path().join("small.raw"), bytes)?;
    let mut process = Command::new(env!("CARGO_BIN_EXE_zero"))
        .arg("mcp")
        .env("ZERO_ROOT", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = process.stdin.take().unwrap();
    let stdout = process.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let receive = || -> Result<serde_json::Value> {
        let line = receiver.recv_timeout(std::time::Duration::from_secs(20))??;
        Ok(serde_json::from_str(&line)?)
    };
    for request in [
        mcp_call(
            1,
            "zero_analyze",
            json!({"image":"large.raw","plugin":"banners","offline":true}),
        ),
        mcp_call(
            2,
            "zero_analyze",
            json!({"image":"small.raw","plugin":"banners","offline":true}),
        ),
        json!({"jsonrpc":"2.0","id":3,"method":"ping"}),
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}),
    ] {
        writeln!(stdin, "{request}")?;
    }
    stdin.flush()?;
    let replies = [receive()?, receive()?, receive()?];
    assert_eq!(
        replies.iter().find(|v| v["id"] == 2).unwrap()["error"]["code"],
        -32000
    );
    assert_eq!(
        replies.iter().find(|v| v["id"] == 3).unwrap()["result"],
        json!({})
    );
    let cancelled = replies.iter().find(|v| v["id"] == 1).unwrap();
    assert_eq!(cancelled["result"]["isError"], true);
    assert!(cancelled.to_string().contains("cancelled"));
    writeln!(
        stdin,
        "{}",
        mcp_call(
            4,
            "zero_analyze",
            json!({"image":"small.raw","plugin":"banners","offline":true})
        )
    )?;
    stdin.flush()?;
    let result = receive()?;
    assert_eq!(result["result"]["isError"], false);
    let id = result["result"]["structuredContent"]["result_id"].clone();
    // A snapshot is immutable even if its input disappears.
    fs::remove_file(dir.path().join("small.raw"))?;
    writeln!(
        stdin,
        "{}",
        mcp_call(
            5,
            "zero_results",
            json!({"result_id":id,"offset":0,"limit":1})
        )
    )?;
    stdin.flush()?;
    assert_eq!(receive()?["result"]["isError"], false);
    drop(stdin);
    assert!(process.wait()?.success());
    reader.join().unwrap();
    Ok(())
}

#[test]
fn mcp_yara_check_reports_progress_and_can_be_cancelled() -> Result<()> {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let dir = tempfile::tempdir()?;
    let root = dir.path().join("rules");
    let cache = dir.path().join(".zero/rust");
    fs::create_dir(&root)?;
    let filler = vec![b'a'; 8 * 1024 * 1024];
    for idx in 0..6 {
        let mut file = fs::File::create(root.join(format!("{idx}.yar")))?;
        file.write_all(b"/*")?;
        file.write_all(&filler)?;
        writeln!(file, "*/ rule r{idx} {{ condition: true }}")?;
    }
    zero_tui::yara_library::yara_library_add(&cache, "slow", &root)?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_zero"))
        .arg("mcp")
        .env("ZERO_ROOT", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (progress_tx, progress_rx) = std::sync::mpsc::channel();
    let progress_thread = std::thread::spawn(move || {
        for line in BufReader::new(stderr)
            .lines()
            .map_while(std::result::Result::ok)
        {
            let _ = progress_tx.send(line);
        }
    });
    let (reply_tx, reply_rx) = std::sync::mpsc::channel();
    let reply_thread = std::thread::spawn(move || {
        for line in BufReader::new(stdout)
            .lines()
            .map_while(std::result::Result::ok)
        {
            let _ = reply_tx.send(line);
        }
    });
    let exercise = (|| -> Result<()> {
        writeln!(
            stdin,
            "{}",
            mcp_call(1, "zero_yara_library_check", json!({"name": "slow"}))
        )?;
        stdin.flush()?;
        let progress = progress_rx.recv_timeout(Duration::from_secs(15))?;
        assert!(progress.contains("正在校验 YARA 规则集 slow"), "{progress}");
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","id":2,"method":"ping"}))?;
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}})
        )?;
        stdin.flush()?;
        for id in [2, 1] {
            let reply: serde_json::Value =
                serde_json::from_str(&reply_rx.recv_timeout(Duration::from_secs(15))?)?;
            assert_eq!(reply["id"], id, "{reply}");
            if id == 1 {
                assert_eq!(reply["result"]["isError"], true);
                assert!(reply.to_string().contains("任务已取消"));
            }
        }
        Ok(())
    })();
    drop(stdin);
    if exercise.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    progress_thread.join().unwrap();
    reply_thread.join().unwrap();
    exercise?;
    assert!(status.success());
    assert!(
        zero_tui::yara_library::yara_library_list(&cache)?[0]
            .last_check
            .is_none()
    );
    Ok(())
}

#[test]
fn mcp_partial_snapshot_keeps_diagnostics_and_rejects_legacy_offset() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut bytes, isf) = discoverable();
    put(&mut bytes, 0x8600, 0x9600); // module list cycle; valid task list still discovers the kernel
    fs::write(dir.path().join("image.raw"), bytes)?;
    fs::write(
        dir.path().join("kernel.json"),
        serde_json::to_vec(&isf.data)?,
    )?;
    let requests = [
        mcp_call(
            1,
            "zero_analyze",
            json!({"image":"image.raw","symbols":"kernel.json","plugin":"lsmod","offline":true}),
        ),
        mcp_call(
            2,
            "zero_results",
            json!({"result_id":"$last","offset":0,"limit":1}),
        ),
        mcp_call(
            3,
            "zero_analyze",
            json!({"image":"image.raw","plugin":"banners","offset":0,"offline":true}),
        ),
        mcp_call(4, "zero_results", json!({"result_id":"expired-id"})),
    ];
    let input = requests
        .iter()
        .map(|r| format!("{r}\n"))
        .collect::<String>();
    let replies = mcp_exchange(dir.path(), &input)?;
    let first = &replies[0]["result"]["structuredContent"];
    let next = &replies[1]["result"]["structuredContent"];
    assert_eq!(first["complete"], false);
    assert_eq!(first["diagnostics"], next["diagnostics"]);
    assert_eq!(first["rows"], next["rows"]);
    assert!(!first["diagnostics"].as_array().unwrap().is_empty());
    // The partial result is kept in the partial cache only, never as a success.
    let results: Vec<_> = zero_tui::cache::inventory(&dir.path().join(".zero/rust"))?
        .into_iter()
        .filter(|e| matches!(e.scope, zero_tui::cache::Scope::Results))
        .map(|e| e.path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(results.len(), 1, "{results:?}");
    assert!(results[0].ends_with(".partial.json"), "{results:?}");
    assert!(
        replies[2]["result"]["isError"] == true && replies[2].to_string().contains("zero_results")
    );
    assert_eq!(replies[3]["result"]["isError"], true);
    Ok(())
}

#[test]
fn a_configured_symbol_repository_has_its_own_urls_index_and_download_check() -> Result<()> {
    use zero_tui::symbols::{self, Repository};
    // Only GitHub repositories, with an optional branch.
    let custom = Repository::parse("https://github.com/me/my-symbols/tree/main/")?;
    assert_eq!(custom.web, "https://github.com/me/my-symbols");
    assert_eq!(
        custom.url("Debian/amd64/a.json.xz")?,
        "https://raw.githubusercontent.com/me/my-symbols/main/Debian/amd64/a.json.xz"
    );
    assert_eq!(
        custom.url("releases/download/t/a.json.xz")?,
        "https://github.com/me/my-symbols/releases/download/t/a.json.xz"
    );
    assert_eq!(
        Repository::parse("https://github.com/me/my-symbols.git")?.url("a/b.json.xz")?,
        "https://raw.githubusercontent.com/me/my-symbols/master/a/b.json.xz"
    );
    for rejected in [
        "http://github.com/me/r",
        "https://gitlab.com/me/r",
        "https://github.com/me",
        "https://github.com/me/r/blob/main",
        "https://github.com/../r",
        "https://github.com/me/r/tree/a/../b",
        "https://github.com/me/r?x=1",
    ] {
        assert!(Repository::parse(rejected).is_err(), "{rejected}");
    }
    // Release assets are normalized only for the repository that owns them.
    let theirs =
        "https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/t/a.json.xz";
    assert!(custom.index_path(theirs).is_err());
    assert_eq!(
        custom.index_path("https://github.com/me/my-symbols/releases/download/t/a.json.xz")?,
        "releases/download/t/a.json.xz"
    );

    // Each repository keeps its own saved index; the default keeps the old name.
    let dir = tempfile::tempdir()?;
    let default = Repository::default_repository();
    assert_eq!(
        default.index_file(dir.path()),
        dir.path().join("symbols/banners_plain.json")
    );
    assert_ne!(
        custom.index_file(dir.path()),
        default.index_file(dir.path())
    );

    let mut settings = store::settings(dir.path())?;
    assert_eq!(settings.symbol_repository, symbols::REPOSITORY);
    settings.symbol_repository = "https://example.com/me/r".into();
    assert!(store::save_settings(dir.path(), &settings).is_err());
    settings.symbol_repository = "https://github.com/me/my-symbols/tree/main".into();
    store::save_settings(dir.path(), &settings)?;
    assert_eq!(Repository::configured(dir.path())?, custom);

    // The catalog reads the configured repository's index, never the default one.
    store::atomic_write(
        &default.index_file(dir.path()),
        &serde_json::to_vec(
            &json!({"Linux version 1.0.0 (default)": ["Debian/amd64/default.json.xz"]}),
        )?,
    )?;
    assert!(
        symbols::catalog(dir.path(), "", 10, false, &Job::default()).is_err(),
        "offline without its own index"
    );
    store::atomic_write(
        &custom.index_file(dir.path()),
        &serde_json::to_vec(&json!({"Linux version 2.0.0 (mine)": ["Debian/amd64/mine.json.xz"]}))?,
    )?;
    let page = symbols::catalog(dir.path(), "", 10, false, &Job::default())?;
    assert_eq!(page.matches.len(), 1);
    assert_eq!(
        page.matches[0].url,
        "https://raw.githubusercontent.com/me/my-symbols/main/Debian/amd64/mine.json.xz"
    );
    // A download link from another repository is refused before any request.
    let foreign = symbols::RemoteMatch {
        banner: "Linux version 1.0.0 (default)".into(),
        path: "Debian/amd64/default.json.xz".into(),
        url: symbols::repository_url("Debian/amd64/default.json.xz")?,
    };
    let refused = symbols::download_catalog(&foreign, dir.path(), false, &Job::default())
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(refused.contains("不属于设置中的符号仓库"), "{refused}");
    // Both index files are listed (and cleared) with the symbol cache.
    let inventory = zero_tui::cache::inventory(dir.path())?;
    for file in [
        default.index_file(dir.path()),
        custom.index_file(dir.path()),
    ] {
        assert!(
            inventory
                .iter()
                .any(|e| e.path == file && e.scope == zero_tui::cache::Scope::Symbols)
        );
    }
    Ok(())
}

#[test]
fn rejected_kernel_root_reports_both_backlinks_without_weakening_validation() -> Result<()> {
    for (physical, broken, expected) in [
        (0x8308, 0x9500, "next.prev=0x9500, prev.next=0x9200"),
        (0x8400, 0x9600, "next.prev=0x9200, prev.next=0x9600"),
    ] {
        let (mut bytes, isf) = discoverable();
        put(&mut bytes, physical, broken);
        let error = zero_tui::linux::discover(&image(&bytes), &isf, &Job::default()).unwrap_err();
        let message = format!("{error:#}");
        for detail in [
            "完整 banner / PID 0 / swapper 已通过",
            "init_task=0x9200, tasks_offset=0x0, head=0x9200",
            "next=0x9300, prev=0x9400",
            expected,
        ] {
            assert!(message.contains(detail), "missing {detail}: {message}");
        }
        assert_eq!(isf.slide.load(Ordering::Relaxed), 0);
    }
    Ok(())
}
#[test]
fn missing_backlink_page_is_reported_with_the_other_backlink_and_root_is_rejected() -> Result<()> {
    let (mut bytes, isf) = discoverable();
    put(&mut bytes, 0x8208, 0x3000);
    let error = zero_tui::linux::discover(&image(&bytes), &isf, &Job::default()).unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("next.prev=0x9200, prev.next=读取失败("),
        "{message}"
    );
    assert!(message.contains("缺页 VA 0x3000"), "{message}");
    Ok(())
}

#[test]
fn kernel_diagnostic_report_preserves_failed_evidence_and_exports_without_overwriting_sources()
-> Result<()> {
    use zero_tui::{
        analysis::Os,
        kernel_diagnostics::{self, Request},
        linux::Session,
    };
    let dir = tempfile::tempdir()?;
    let image_path = dir.path().join("capture.lime");
    let symbol_path = dir.path().join("exact.json");
    let cache = dir.path().join("cache");
    let (mut bytes, isf) = discoverable();
    let clean =
        b"Linux version 6.12.105+deb13-amd64 (test@test) (gcc version 14.2.0) #1 SMP Debian\n\0";
    bytes[0xa000..0xa000 + clean.len()].copy_from_slice(clean);
    let noise = b"Linux version 5.4.0-test (test@test) (gcc version 9) #1 SMP',\nconst SAVED = { jsonrpc: '2.0' };\0";
    bytes[0xb000..0xb000 + noise.len()].copy_from_slice(noise);
    put(&mut bytes, 0x8308, 0x9500);
    let mut lime = Vec::new();
    lime.extend_from_slice(&0x4c694d45u32.to_le_bytes());
    lime.extend_from_slice(&1u32.to_le_bytes());
    lime.extend_from_slice(&0u64.to_le_bytes());
    lime.extend_from_slice(&(bytes.len() as u64 - 1).to_le_bytes());
    lime.extend_from_slice(&[0; 8]);
    lime.extend_from_slice(&bytes);
    fs::write(&image_path, &lime)?;
    fs::write(&symbol_path, serde_json::to_vec(&isf.data)?)?;
    let report = kernel_diagnostics::run(
        &mut Session::default(),
        Request {
            image: &image_path,
            symbols: &symbol_path,
            cache: &cache,
            choice: None,
            os: Os::Auto,
            previous_error: Some("old error\x1b[31m".into()),
        },
        &Job::default(),
    )?;
    assert!(report.failure.is_none(), "{:?}", report.failure);
    assert_eq!(report.identities.len(), 1);
    assert!(report.identities[0].contains("6.12.105+deb13-amd64"));
    assert!(!report.text().contains("const SAVED"));
    assert!(
        report
            .stages
            .iter()
            .any(|stage| stage.contains("过滤 2 个噪声"))
    );
    assert_eq!(report.image_format.as_deref(), Some("LiME"));
    assert_eq!(report.image_sha256.as_ref().unwrap().len(), 64);
    assert_eq!(report.passed(), 0);
    assert_eq!(report.candidates.len(), 1);
    assert!(
        report.candidates[0]
            .evidence
            .contains("next.prev=0x9500, prev.next=0x9200")
    );
    assert!(report.text().contains("内核身份"));
    assert!(!report.text().contains('\x1b'));
    assert!(report.export(&image_path, &Job::default()).is_err());
    assert!(report.export(&symbol_path, &Job::default()).is_err());
    assert_eq!(fs::read(&image_path)?, lime);
    let json_path = dir.path().join("report.json");
    report.export(&json_path, &Job::default())?;
    let exported: serde_json::Value = serde_json::from_slice(&fs::read(json_path)?)?;
    assert_eq!(exported["candidates"][0]["passed"], false);
    let text_path = dir.path().join("report.txt");
    report.export(&text_path, &Job::default())?;
    assert_eq!(fs::read_to_string(text_path)?, report.text());
    assert!(
        report
            .export(&dir.path().join("report.csv"), &Job::default())
            .is_err()
    );
    Ok(())
}
#[test]
fn kernel_diagnostic_can_pass_and_reports_missing_sources_and_cancellation_separately() -> Result<()>
{
    use zero_tui::{
        analysis::Os,
        kernel_diagnostics::{self, Request},
        linux::Session,
    };
    let dir = tempfile::tempdir()?;
    let image_path = dir.path().join("capture.raw");
    let symbol_path = dir.path().join("exact.json");
    let cache = dir.path().join("cache");
    let (bytes, isf) = discoverable();
    fs::write(&image_path, &bytes)?;
    fs::write(&symbol_path, serde_json::to_vec(&isf.data)?)?;
    let run = |session: &mut Session, job: &Job| {
        kernel_diagnostics::run(
            session,
            Request {
                image: &image_path,
                symbols: &symbol_path,
                cache: &cache,
                choice: None,
                os: Os::Auto,
                previous_error: None,
            },
            job,
        )
    };
    let report = run(&mut Session::default(), &Job::default())?;
    assert_eq!(report.passed(), 1, "{:?}", report.failure);
    assert_eq!(report.candidates[0].page_table, Some(0x1000));
    assert!(report.candidates[0].evidence.contains("通过"));
    let mut serialized = report.clone();
    serialized.candidates[0].relocation_or_kernel_base = Some(0xffff_f800_0000_0123);
    let value = serde_json::to_value(serialized)?;
    assert_eq!(value["candidates"][0]["page_table"], "0x1000");
    assert_eq!(
        value["candidates"][0]["relocation_or_kernel_base"],
        "0xfffff80000000123"
    );
    let job = Job::default();
    job.cancel.store(true, Ordering::Relaxed);
    assert!(run(&mut Session::default(), &job).is_err());
    let output = dir.path().join("cancelled.json");
    assert!(report.export(&output, &job).is_err());
    assert!(!output.exists());
    fs::remove_file(&image_path)?;
    let report = run(&mut Session::default(), &Job::default())?;
    assert!(
        report
            .failure
            .as_deref()
            .unwrap()
            .contains("镜像读取／校验失败")
    );
    assert!(report.candidates.is_empty());
    Ok(())
}

#[test]
fn diagnose_cli_returns_failure_and_keeps_the_report() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut bytes, isf) = discoverable();
    let image = dir.path().join("capture.raw");
    fs::write(&image, &bytes)?;
    fs::write(
        dir.path().join("exact.json"),
        serde_json::to_vec(&isf.data)?,
    )?;
    let diagnose = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
            .current_dir(dir.path())
            .args([
                "diagnose",
                "--image",
                "capture.raw",
                "--symbols",
                "exact.json",
            ])
            .args(extra)
            .output()
    };
    let passed = diagnose(&[])?;
    assert!(passed.status.success(), "{passed:?}");

    put(&mut bytes, 0x8308, 0x9500);
    fs::write(&image, bytes)?;
    let failed = diagnose(&["--output", "failed.json"])?;
    assert_eq!(failed.status.code(), Some(1));
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join("failed.json"))?)?;
    assert_eq!(report["candidates"][0]["passed"], false);

    fs::remove_file(image)?;
    let missing = diagnose(&[])?;
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8(missing.stdout)?.contains("镜像读取／校验失败"));
    Ok(())
}

#[test]
fn stale_task_head_recovers_only_a_fully_validated_forward_cycle_and_marks_all_results_partial()
-> Result<()> {
    use zero_tui::linux::{Outcome, Request, Session};
    let (mut bytes, isf) = discoverable();
    // head.prev still names PID 1; forward links already include PID 2 as tail.
    put(&mut bytes, 0x8208, 0x9300);
    let img = image(&bytes);
    let root = zero_tui::linux::discover(&img, &isf, &Job::default())?;
    let engine = Linux {
        vm: VirtualMemory::new(&img, root),
        isf: &isf,
    };
    let listed = engine.run(Plugin::Pslist, &Job::default())?;
    assert_eq!(
        listed
            .rows
            .iter()
            .map(|r| r[0].as_str())
            .collect::<Vec<_>>(),
        ["1", "2"]
    );
    assert!(!listed.complete);
    assert!(
        listed
            .diagnostics
            .iter()
            .any(|d| d.contains("表头 prev 指向链内非尾节点"))
    );
    let info = engine.run(Plugin::Systeminfo, &Job::default())?;
    assert!(!info.complete);
    assert!(
        info.rows
            .iter()
            .any(|r| r[0] == "Validation" && r[1].contains("部分结果"))
    );
    let modules = engine.run(Plugin::Lsmod, &Job::default())?;
    assert_eq!(modules.rows.len(), 1);
    assert!(!modules.complete);

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("capture.lime");
    let symbols = dir.path().join("exact.json");
    let cache = dir.path().join("cache");
    let mut lime = Vec::new();
    lime.extend_from_slice(&0x4c694d45u32.to_le_bytes());
    lime.extend_from_slice(&1u32.to_le_bytes());
    lime.extend_from_slice(&0u64.to_le_bytes());
    lime.extend_from_slice(&(bytes.len() as u64 - 1).to_le_bytes());
    lime.extend_from_slice(&[0; 8]);
    lime.extend_from_slice(&bytes);
    fs::write(&path, lime)?;
    fs::write(&symbols, serde_json::to_vec(&isf.data)?)?;
    let mut session = Session::default();
    let digest = session
        .prepare_image(&path, &cache, &Job::default())?
        .digest
        .clone();
    let symbol_digest = Isf::parse(&fs::read(&symbols)?, "exact.json".into())?.digest;
    for (index, plugin) in [Plugin::Pslist, Plugin::Lsmod, Plugin::Pslist]
        .into_iter()
        .enumerate()
    {
        let job = Job::default();
        let Outcome::Ready(result) = session.analyze(
            &Request {
                image: &path,
                symbols: &symbols,
                choice: None,
                plugin,
                cache: &cache,
                use_cache: true,
                network: false,
            },
            &job,
        )?
        else {
            panic!("unexpected symbol choice")
        };
        assert!(!result.complete);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.contains("内核校验部分恢复"))
        );
        assert_eq!(job.served_from_cache(), index == 2);
        let key = store::key(&digest, &symbol_digest, plugin.name());
        assert!(store::load_partial(&cache, &key).is_some());
        // The full-result cache must never contain this recovered analysis.
        assert!(store::load(&cache, &key).is_none());
    }
    let report = zero_tui::kernel_diagnostics::run(
        &mut session,
        zero_tui::kernel_diagnostics::Request {
            image: &path,
            symbols: &symbols,
            cache: &cache,
            choice: None,
            os: zero_tui::analysis::Os::Linux,
            previous_error: None,
        },
        &Job::default(),
    )?;
    assert_eq!(report.passed(), 1);
    assert!(report.candidates[0].partial);
    assert!(report.summary().contains("部分恢复"));
    assert!(report.candidates[0].evidence.contains("内核校验部分恢复"));
    assert_eq!(report.candidates[0].page_table, Some(root));
    Ok(())
}

#[test]
fn stale_head_recovery_rejects_internal_corruption_invalid_tasks_and_unclosed_cycles() {
    for (offset, value) in [
        (0x8408, 0x9200),        // Interior prev no longer names the preceding task.
        (0x8400, 0x9300),        // A cycle that never returns to init_task.
        (0x8400, 0x3000),        // Missing successor page.
        (0x8208, 0x9500),        // Recorded tail is not in the tasks list.
        (0x8410, 0),             // Invalid PID/TGID.
        (0x8410, 0x1_0000_0001), // Duplicate PID/TGID.
        (0x8420, 0),             // Empty task name.
    ] {
        let (mut bytes, isf) = discoverable();
        put(&mut bytes, 0x8208, 0x9300);
        put(&mut bytes, offset, value);
        assert!(
            zero_tui::linux::discover(&image(&bytes), &isf, &Job::default()).is_err(),
            "offset {offset:#x}"
        );
    }
}

#[test]
fn independent_init_files_proof_separates_kernel_validation_from_broken_task_links() -> Result<()> {
    let (mut bytes, mut isf) = discoverable();
    isf.data["symbols"]["init_files"] = json!({"address": 0x9700});
    isf.data["user_types"]["task_struct"]["fields"]["files"] = json!({
        "offset":48, "type":{"kind":"pointer"}
    });
    put(&mut bytes, 0x8230, 0x9700);
    put(&mut bytes, 0x8200, 0x3000); // Unreadable forward entry, valid reverse view.
    let img = image(&bytes);
    assert_eq!(
        zero_tui::linux::discover(&img, &isf, &Job::default())?,
        0x1000
    );
    let engine = Linux {
        vm: VirtualMemory::new(&img, 0x1000),
        isf: &isf,
    };
    let tasks = engine.run(Plugin::Pslist, &Job::default())?;
    assert!(!tasks.complete);
    assert_eq!(
        tasks.rows.iter().map(|r| r[0].as_str()).collect::<Vec<_>>(),
        ["2", "1"]
    );
    assert!(
        tasks
            .diagnostics
            .iter()
            .any(|d| d.contains("独立 init_files"))
    );
    let modules = engine.run(Plugin::Lsmod, &Job::default())?;
    assert_eq!(modules.rows.len(), 1);
    assert!(!modules.complete);
    // A bad independent pointer cannot unlock a broken task list.
    put(&mut bytes, 0x8230, 0x9801);
    assert!(zero_tui::linux::discover(&image(&bytes), &isf, &Job::default()).is_err());
    Ok(())
}

#[test]
fn directional_task_recovery_keeps_valid_objects_and_reports_conflicts_without_inventing_links()
-> Result<()> {
    let (mut bytes, isf) = discoverable();
    put(&mut bytes, 0x8300, 0x9300); // PID 1's forward link loops at itself.
    let img = image(&bytes);
    let engine = Linux {
        vm: VirtualMemory::new(&img, 0x1000),
        isf: &isf,
    };
    let result = engine.run(Plugin::Pslist, &Job::default())?;
    assert_eq!(result.rows.len(), 2, "PID 2 remains reachable in reverse");
    assert!(!result.complete);
    assert!(
        result.kernel_identity["task_recovery"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["direction"] == "next" && e["kind"] == "invalid_link")
    );
    put(&mut bytes, 0x8410, 0x1_0000_0001); // PID collision at a different object.
    let img = image(&bytes);
    let result = Linux {
        vm: VirtualMemory::new(&img, 0x1000),
        isf: &isf,
    }
    .run(Plugin::Pslist, &Job::default())?;
    assert_eq!(result.rows.len(), 1);
    assert!(result.diagnostics.iter().any(|d| d.contains("重复 PID")));
    let job = Job::default();
    job.cancel.store(true, Ordering::Relaxed);
    assert!(engine.run(Plugin::Pslist, &job).is_err());
    Ok(())
}

#[test]
fn official_pslist_missing_supplementary_fields_preserves_tasks_as_partial() {
    let bytes = linked();
    let memory = image(&bytes);
    let mut isf = symbols();
    for (field, offset) in [("mm", 48), ("active_mm", 56)] {
        isf.data["user_types"]["task_struct"]["fields"][field] = json!({"offset":offset,"type":{"kind":"pointer","subtype":{"kind":"struct","name":"mm_struct"}}});
    }
    isf.data["user_types"]["task_struct"]["fields"]["real_parent"]["type"]["subtype"] =
        json!({"kind":"struct","name":"task_struct"});
    isf.data["user_types"]["mm_struct"] = json!({"size":16,"fields":{}});
    isf.invalidate_layouts();
    let linux = Linux {
        isf: &isf,
        vm: VirtualMemory::new(&memory, 0x1000),
    };
    let result = linux.run(Plugin::LinuxPslist, &Job::default()).unwrap();
    assert_eq!(result.rows.len(), 2);
    assert_eq!(result.columns.len(), 11);
    assert_eq!(result.rows[0][0], "1");
    assert_eq!(&result.rows[0][5..9], &["", "", "", ""]);
    assert_eq!(result.rows[0][10], "Disabled");
    assert!(!result.complete);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.contains("creation time"))
    );
    assert_eq!(
        <Plugin as clap::ValueEnum>::from_str("linux.pslist.full", false).unwrap(),
        Plugin::LinuxPslist
    );
    assert_eq!(
        <Plugin as clap::ValueEnum>::from_str("linux.pslist.PsList", false).unwrap(),
        Plugin::LinuxPslist
    );
}

#[test]
fn modern_boottime_uses_exact_anonymous_symbol_type() {
    let mut bytes = linked();
    let mut data = symbols().data.clone();
    data["base_types"]["long"] = json!({"size":8,"signed":false});
    data["symbols"]["tk_core"] =
        json!({"address":0x1700,"type":{"kind":"struct","name":"unnamed_exact_core"}});
    data["user_types"]["unnamed_exact_core"] = json!({"size":24,"fields":{
        "timekeeper":{"offset":8,"type":{"kind":"struct","name":"timekeeper"}}}});
    data["user_types"]["timekeeper"] = json!({"size":16,"fields":{
        "offs_real":{"offset":0,"type":{"kind":"base","name":"long"}},
        "offs_boot":{"offset":8,"type":{"kind":"base","name":"long"}}}});
    put(&mut bytes, 0x8708, 1_700_000_123_456_789_000);
    put(&mut bytes, 0x8710, 123_000_000_000);
    let isf = Isf::parse(&serde_json::to_vec(&data).unwrap(), "anonymous.json".into()).unwrap();
    let memory = image(&bytes);
    let linux = Linux {
        isf: &isf,
        vm: VirtualMemory::new(&memory, 0x1000),
    };
    let result = linux.run(Plugin::Boottime, &Job::default()).unwrap();
    assert!(result.complete);
    assert_eq!(result.rows[0], ["BootTimeUnix", "1700000000"]);
    assert_eq!(result.rows[2], ["BootTimeNanos", "456789000"]);
}

#[test]
fn kernel_module_cli_and_mcp_validate_selectors_before_image_access() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cli = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .args([
            "--offline",
            "analyze",
            "--image",
            "absent.raw",
            "--plugin",
            "linux.module_extract.ModuleExtract",
            "--dump-dir",
            "evidence",
            "--output",
            "manifest.json",
        ])
        .output()?;
    assert!(!cli.status.success());
    assert!(String::from_utf8_lossy(&cli.stderr).contains("--base"));
    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        mcp_call(
            2,
            "zero_dump",
            json!({"image":"absent.raw","mode":"kernel-module","dump_dir":"evidence","output":"manifest.json","offline":true}),
        ),
        mcp_call(
            3,
            "zero_dump",
            json!({"image":"absent.raw","mode":"kernel-module","pid":1,"start":"0xffffffffa00230f0","dump_dir":"evidence","output":"manifest.json","offline":true}),
        ),
        mcp_call(
            4,
            "zero_dump",
            json!({"image":"absent.raw","mode":"process","dump_dir":"evidence","output":"manifest.json","offline":true}),
        ),
    ];
    let input = requests
        .iter()
        .map(|r| format!("{r}\n"))
        .collect::<String>();
    let replies = mcp_exchange(dir.path(), &input)?;
    let tool = replies[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "zero_dump")
        .unwrap();
    assert!(
        tool["inputSchema"]["properties"]["mode"]["enum"]
            .as_array()
            .unwrap()
            .contains(&json!("kernel-module"))
    );
    assert!(
        !tool["inputSchema"]["required"]
            .as_array()
            .unwrap()
            .contains(&json!("pid"))
    );
    for (reply, expected) in replies[1..]
        .iter()
        .zip(["--base", "不接受 PID", "必须指定非零 PID"])
    {
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        assert!(
            reply["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(expected),
            "{reply}"
        );
    }
    assert!(!dir.path().join("manifest.json").exists());
    assert!(!dir.path().join("evidence").exists());
    Ok(())
}

#[test]
fn containers_and_lsass_plugins_cli_mcp_and_gating_end_to_end() -> Result<()> {
    let dir = tempfile::tempdir()?;

    // 1. `zero plugins` lists both linux.containers and windows.lsass with 12 columns.
    let plugins_out = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .arg("plugins")
        .output()?;
    assert!(plugins_out.status.success());
    let catalog: serde_json::Value = serde_json::from_slice(&plugins_out.stdout)?;
    let list = catalog["plugins"].as_array().unwrap();
    let containers = list
        .iter()
        .find(|p| p["name"] == "linux.containers")
        .expect("linux.containers registered");
    assert_eq!(containers["os"], "linux");
    assert_eq!(containers["columns"].as_array().unwrap().len(), 12);
    let lsass = list
        .iter()
        .find(|p| p["name"] == "windows.lsass")
        .expect("windows.lsass registered");
    assert_eq!(lsass["os"], "windows");
    assert_eq!(lsass["columns"].as_array().unwrap().len(), 12);

    // 2. CLI rejects --reveal-secrets on non-windows.lsass plugins before opening image.
    let bad_cli = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .args([
            "--offline",
            "analyze",
            "--image",
            "missing.raw",
            "--plugin",
            "windows.pslist",
            "--reveal-secrets",
            "--output",
            "out.json",
        ])
        .output()?;
    assert!(!bad_cli.status.success());
    assert!(
        String::from_utf8_lossy(&bad_cli.stderr).contains("reveal-secrets"),
        "{}",
        String::from_utf8_lossy(&bad_cli.stderr)
    );

    // 3. MCP exposes reveal_secrets on zero_analyze and rejects it on non-lsass plugins.
    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        mcp_call(
            2,
            "zero_analyze",
            json!({"image":"missing.raw","plugin":"windows.pslist","reveal_secrets":true,"offline":true}),
        ),
    ];
    let input = requests
        .iter()
        .map(|r| format!("{r}\n"))
        .collect::<String>();
    let replies = mcp_exchange(dir.path(), &input)?;
    let analyze_tool = replies[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "zero_analyze")
        .unwrap();
    assert_eq!(
        analyze_tool["inputSchema"]["properties"]["reveal_secrets"]["type"],
        "boolean"
    );
    assert_eq!(replies[1]["result"]["isError"], true);
    assert!(
        replies[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("reveal-secrets")
    );

    // 4. End-to-end synthetic Linux container analysis via CLI `zero analyze --plugin linux.containers`.
    let (mut bytes, isf) = discoverable();
    bytes.resize(0x20000, 0);
    // Map VA 0xa000..0xe000 -> phys 0xa000..0xe000 in page table at 0x4000 (entries 10..14).
    for page in 10..14usize {
        put(&mut bytes, 0x4000 + page * 8, (page * 0x1000) as u64 | 3);
    }
    let mut data = isf.data.clone();
    let ptr = |o| json!({"offset": o, "type": {"kind": "pointer"}});
    let u32f = |o| json!({"offset": o, "type": {"kind": "base", "name": "int"}});
    let u64f = |o| json!({"offset": o, "type": {"kind": "base", "name": "u64"}});
    data["base_types"]["u64"] = json!({"size": 8});
    data["user_types"]["task_struct"]["size"] = json!(80);
    data["user_types"]["task_struct"]["fields"]["nsproxy"] = ptr(48);
    data["user_types"]["task_struct"]["fields"]["cgroups"] = ptr(56);
    data["user_types"]["task_struct"]["fields"]["real_cred"] = ptr(64);
    data["user_types"]["ns_common"] = json!({"size": 8, "fields": {"inum": u32f(0)}});
    data["user_types"]["nsproxy"] = json!({
        "size": 48,
        "fields": {
            "uts_ns": ptr(0),
            "ipc_ns": ptr(8),
            "mnt_ns": ptr(16),
            "pid_ns_for_children": ptr(24),
            "net_ns": ptr(32),
            "cgroup_ns": ptr(40),
        }
    });
    for name in [
        "uts_namespace",
        "ipc_namespace",
        "mnt_namespace",
        "pid_namespace",
        "net",
        "cgroup_namespace",
    ] {
        data["user_types"][name] = json!({
            "size": 16,
            "fields": {"ns": {"offset": 0, "type": {"kind": "struct", "name": "ns_common"}}}
        });
    }
    data["user_types"]["css_set"] = json!({"size": 16, "fields": {"dfl_cgrp": ptr(0)}});
    data["user_types"]["cgroup"] = json!({"size": 16, "fields": {"kn": ptr(0)}});
    data["user_types"]["kernfs_node"] =
        json!({"size": 16, "fields": {"parent": ptr(0), "name": ptr(8)}});
    data["user_types"]["cred"] = json!({
        "size": 16,
        "fields": {"cap_permitted": u64f(0), "cap_effective": u64f(8)}
    });
    data["symbols"]["init_nsproxy"] = json!({"address": 0xa000});

    // VA 0xa000..0xdfff is identity-mapped to phys 0xa000..0xdfff.
    for (i, ns_va) in [0xa100u64, 0xa120, 0xa140, 0xa160, 0xa180, 0xa1a0]
        .iter()
        .enumerate()
    {
        put(&mut bytes, 0xa000 + i * 8, *ns_va);
        bytes[*ns_va as usize..*ns_va as usize + 4]
            .copy_from_slice(&(4_026_531_800u32 + i as u32).to_le_bytes());
    }
    // Container nsproxy at VA 0xa200: isolated mnt/uts/ipc/cgroup, shared HOST pid & net!
    put(&mut bytes, 0xa200, 0xa300);
    put(&mut bytes, 0xa208, 0xa320);
    put(&mut bytes, 0xa210, 0xa340);
    put(&mut bytes, 0xa218, 0xa160); // host pid_ns!
    put(&mut bytes, 0xa220, 0xa180); // host net_ns!
    put(&mut bytes, 0xa228, 0xa360);
    for (i, ns_va) in [0xa300usize, 0xa320, 0xa340, 0xa360].iter().enumerate() {
        bytes[*ns_va..*ns_va + 4].copy_from_slice(&(4_026_532_900u32 + i as u32).to_le_bytes());
    }
    // Host cgroup "/" at VA 0xa400, container cgroup "/system.slice/docker-<64hex>.scope" at VA 0xa500.
    put(&mut bytes, 0xa400, 0xa420); // host css_set.dfl_cgrp
    put(&mut bytes, 0xa420, 0xa440); // host cgroup.kn
    put(&mut bytes, 0xa440, 0); // root kn parent=0
    put(&mut bytes, 0xa448, 0xa460);
    put(&mut bytes, 0xa500, 0xa520); // container css_set.dfl_cgrp
    put(&mut bytes, 0xa520, 0xa540); // container cgroup.kn -> leaf
    put(&mut bytes, 0xa540, 0xa560); // leaf.parent -> system.slice
    put(&mut bytes, 0xa548, 0xa600);
    let leaf = b"docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\0";
    bytes[0xa600..0xa600 + leaf.len()].copy_from_slice(leaf);
    put(&mut bytes, 0xa560, 0xa440); // system.slice.parent -> root
    put(&mut bytes, 0xa568, 0xa680);
    bytes[0xa680..0xa680 + 13].copy_from_slice(b"system.slice\0");
    // Host cred (VA 0xa700: 0 caps) vs container cred (VA 0xa720: CAP_SYS_ADMIN).
    put(&mut bytes, 0xa720, 1u64 << 21);
    put(&mut bytes, 0xa728, 1u64 << 21);
    // Attach to PID 1 (phys 0x8300) and PID 2 (phys 0x8400).
    put(&mut bytes, 0x8300 + 48, 0xa000);
    put(&mut bytes, 0x8300 + 56, 0xa400);
    put(&mut bytes, 0x8300 + 64, 0xa700);
    put(&mut bytes, 0x8400 + 48, 0xa200);
    put(&mut bytes, 0x8400 + 56, 0xa500);
    put(&mut bytes, 0x8400 + 64, 0xa720);

    let img_path = dir.path().join("containers.raw");
    let isf_path = dir.path().join("containers.json");
    let out_path = dir.path().join("containers-out.json");
    fs::write(&img_path, &bytes)?;
    fs::write(&isf_path, serde_json::to_vec(&data)?)?;

    // CLI runs and exports partial result (since synthetic ISF intentionally omits mount tables).
    let cli = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .args([
            "--offline",
            "analyze",
            "--image",
            img_path.to_str().unwrap(),
            "--symbols",
            isf_path.to_str().unwrap(),
            "--plugin",
            "linux.containers",
            "--output",
            out_path.to_str().unwrap(),
        ])
        .output()?;
    // Missing mount fields mark result partial -> exported to out_path with explicit diagnostic!
    assert!(!cli.status.success());
    assert!(
        out_path.exists(),
        "stderr: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let exported: serde_json::Value = serde_json::from_slice(&fs::read(&out_path)?)?;
    assert_eq!(exported["complete"], false);
    assert_eq!(exported["rows"].as_array().unwrap().len(), 2);
    assert_eq!(exported["rows"][1][3], "docker");
    assert_eq!(
        exported["rows"][1][4],
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    let clues = exported["rows"][1][11].as_str().unwrap();
    assert!(clues.contains("SHARED_HOST_PID_NS"), "{clues}");
    assert!(clues.contains("SHARED_HOST_NET_NS"), "{clues}");
    assert!(
        clues.contains("NON_ROOT_NS_HIGH_RISK_CAPS(sys_admin)"),
        "{clues}"
    );
    assert_eq!(
        exported["kernel_identity"]["containers"]["container_count"],
        1
    );

    // 5. MCP `zero_analyze` runs linux.containers with `pids: [2]` end-to-end.
    let mcp_req = format!(
        "{}\n",
        mcp_call(
            3,
            "zero_analyze",
            json!({
                "image": img_path,
                "symbols": isf_path,
                "plugin": "linux.containers",
                "pids": [2],
                "offline": true
            }),
        )
    );
    let mcp_out = mcp_exchange(dir.path(), &mcp_req)?;
    assert_ne!(mcp_out[0]["result"]["isError"], true, "{}", mcp_out[0]);
    let body: serde_json::Value =
        serde_json::from_str(mcp_out[0]["result"]["content"][0]["text"].as_str().unwrap())?;
    assert_eq!(body["rows"].as_array().unwrap().len(), 1);
    assert_eq!(body["rows"][0][0], "2");
    assert_eq!(body["rows"][0][3], "docker");
    Ok(())
}

#[test]
fn pe_layout_cli_and_mcp_validate_mode_and_expose_findevil_in_catalog() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cli = std::process::Command::new(env!("CARGO_BIN_EXE_zero"))
        .current_dir(dir.path())
        .args([
            "--offline",
            "dump",
            "--image",
            "absent.raw",
            "--mode",
            "process",
            "--pid",
            "1",
            "--pe-layout",
            "realign",
            "--dump-dir",
            "evidence",
            "--output",
            "manifest.json",
        ])
        .output()?;
    assert!(!cli.status.success());
    assert!(
        String::from_utf8_lossy(&cli.stderr).contains("pe_layout"),
        "stderr={}",
        String::from_utf8_lossy(&cli.stderr)
    );

    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        mcp_call(2, "zero_plugins", json!({})),
        mcp_call(
            3,
            "zero_dump",
            json!({
                "image":"absent.raw",
                "mode":"process",
                "pid":1,
                "pe_layout":"unmap",
                "dump_dir":"evidence",
                "output":"manifest.json",
                "offline":true
            }),
        ),
    ];
    let input = requests
        .iter()
        .map(|r| format!("{r}\n"))
        .collect::<String>();
    let replies = mcp_exchange(dir.path(), &input)?;
    let tool = replies[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "zero_dump")
        .unwrap();
    assert_eq!(
        tool["inputSchema"]["properties"]["pe_layout"]["enum"],
        json!(["raw", "realign", "unmap"])
    );
    let plugins = replies[1]["result"]["structuredContent"]["plugins"]
        .as_array()
        .unwrap();
    let findevil = plugins
        .iter()
        .find(|p| p["name"] == "windows.findevil")
        .expect("windows.findevil missing from zero_plugins");
    assert_eq!(findevil["os"], "windows");
    assert_eq!(replies[2]["result"]["isError"], true);
    assert!(
        replies[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("pe_layout")
    );
    Ok(())
}

#[test]
fn kdump_and_aff4_containers_run_full_linux_discovery_and_plugins() -> Result<()> {
    let (raw, mut isf) = discoverable();
    assert!(raw.len().is_multiple_of(4096));
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();

    // 1. Pack synthetic Linux RAM into a kdump v6 compressed dump with filtered zero pages,
    //    mixed zlib/zstd/raw pages, and VMCOREINFO in kdump_sub_header.
    let block_size = 4096usize;
    let total_pages = raw.len() / block_size;
    let max_mapnr = (total_pages + 4) as u64;
    let single_bm = (max_mapnr as usize).div_ceil(8).div_ceil(block_size) * block_size;
    let bitmap_blocks = ((single_bm * 2) / block_size) as u32;

    let mut hdr = vec![0u8; block_size];
    hdr[0..8].copy_from_slice(zero_tui::containers::kdump::KDUMP_SIGNATURE);
    hdr[8..12].copy_from_slice(&6u32.to_le_bytes());
    hdr[272..278].copy_from_slice(b"x86_64");
    hdr[424..428]
        .copy_from_slice(&zero_tui::containers::kdump::DUMP_DH_COMPRESSED_ZSTD.to_le_bytes());
    hdr[428..432].copy_from_slice(&(block_size as u32).to_le_bytes());
    hdr[432..436].copy_from_slice(&1u32.to_le_bytes()); // sub_hdr_size
    hdr[436..440].copy_from_slice(&bitmap_blocks.to_le_bytes());
    hdr[440..444].copy_from_slice(&(max_mapnr as u32).to_le_bytes());

    let vmcore_text = "OSRELEASE=synthetic\nPAGESIZE=4096\nKERNELOFFSET=0\n";
    let mut sub = vec![0u8; block_size];
    sub[8..12].copy_from_slice(&zero_tui::containers::kdump::DL_EXCLUDE_ZERO.to_le_bytes());
    let vmcore_off = (block_size + 256) as u64;
    sub[32..40].copy_from_slice(&vmcore_off.to_le_bytes());
    sub[40..48].copy_from_slice(&(vmcore_text.len() as u64).to_le_bytes());
    sub[96..104].copy_from_slice(&max_mapnr.to_le_bytes());
    sub[256..256 + vmcore_text.len()].copy_from_slice(vmcore_text.as_bytes());

    let mut bm1 = vec![0u8; single_bm];
    let mut bm2 = vec![0u8; single_bm];
    let mut dumped: Vec<(u32, Vec<u8>)> = Vec::new();
    for pfn in 0..total_pages {
        let page = &raw[pfn * block_size..(pfn + 1) * block_size];
        bm1[pfn >> 3] |= 1u8 << (pfn & 7);
        if page.iter().all(|&b| b == 0) {
            // Filtered zero page (bitmap1=1, bitmap2=0 with DL_EXCLUDE_ZERO)
            continue;
        }
        bm2[pfn >> 3] |= 1u8 << (pfn & 7);
        let (flags, payload) = match pfn % 3 {
            0 => {
                let mut enc =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(page)?;
                (
                    zero_tui::containers::kdump::DUMP_DH_COMPRESSED_ZLIB,
                    enc.finish()?,
                )
            }
            1 => {
                let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1)?;
                enc.write_all(page)?;
                (
                    zero_tui::containers::kdump::DUMP_DH_COMPRESSED_ZSTD,
                    enc.finish()?,
                )
            }
            _ => (0, page.to_vec()),
        };
        dumped.push((flags, payload));
    }

    let desc_off = block_size * (1 + 1 + bitmap_blocks as usize);
    let data_base = desc_off + dumped.len() * 24;
    let mut descs = Vec::with_capacity(dumped.len() * 24);
    let mut data_buf = Vec::new();
    for (flags, payload) in dumped {
        let off = (data_base + data_buf.len()) as u64;
        data_buf.extend_from_slice(&payload);
        descs.extend_from_slice(&off.to_le_bytes());
        descs.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        descs.extend_from_slice(&flags.to_le_bytes());
        descs.extend_from_slice(&0u64.to_le_bytes());
    }
    let mut kdump_bytes = Vec::new();
    kdump_bytes.extend_from_slice(&hdr);
    kdump_bytes.extend_from_slice(&sub);
    kdump_bytes.extend_from_slice(&bm1);
    kdump_bytes.extend_from_slice(&bm2);
    kdump_bytes.extend_from_slice(&descs);
    kdump_bytes.extend_from_slice(&data_buf);

    let kdump_path = dir.path().join("kernel.kdump");
    fs::write(&kdump_path, &kdump_bytes)?;

    // 2. Pack the same synthetic Linux RAM into a standard AFF4 ZIP container using
    //    `aff4:Map` (mapping non-zero pages to Zstd bevy chunks and zero pages to `aff4:Zero`).
    let vol = "aff4://deadbeef-0000-4000-8000-000000000001";
    let mut bevy_data = Vec::new();
    let mut bevy_idx = Vec::new();
    let mut map_bin = Vec::new();
    let mut stream_chunks = 0u64;
    for pfn in 0..total_pages {
        let phys = (pfn * block_size) as u64;
        let page = &raw[pfn * block_size..(pfn + 1) * block_size];
        if page.iter().all(|&b| b == 0) {
            map_bin.extend_from_slice(&phys.to_le_bytes());
            map_bin.extend_from_slice(&(block_size as u64).to_le_bytes());
            map_bin.extend_from_slice(&0u64.to_le_bytes());
            map_bin.extend_from_slice(&1u32.to_le_bytes()); // target 1 = aff4:Zero
        } else {
            let chunk_off = bevy_data.len() as u64;
            let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1)?;
            enc.write_all(page)?;
            let comp = enc.finish()?;
            let stored = if comp.len() < block_size {
                comp
            } else {
                page.to_vec()
            };
            bevy_idx.extend_from_slice(&chunk_off.to_le_bytes());
            bevy_idx.extend_from_slice(&(stored.len() as u32).to_le_bytes());
            bevy_data.extend_from_slice(&stored);
            let target_off = stream_chunks * block_size as u64;
            stream_chunks += 1;
            map_bin.extend_from_slice(&phys.to_le_bytes());
            map_bin.extend_from_slice(&(block_size as u64).to_le_bytes());
            map_bin.extend_from_slice(&target_off.to_le_bytes());
            map_bin.extend_from_slice(&0u32.to_le_bytes()); // target 0 = PhysicalMemory/data
        }
    }
    let stream_size = stream_chunks * block_size as u64;
    let turtle = format!(
        r#"
@prefix aff4: <http://aff4.org/Schema#> .
<{vol}> a aff4:ZipVolume .
<{vol}/PhysicalMemory>
    a aff4:Map, aff4:Image ;
    aff4:category aff4:memory/physical ;
    aff4:size {} .
<{vol}/PhysicalMemory/data>
    a aff4:ImageStream ;
    aff4:chunkSize {block_size} ;
    aff4:chunksPerSegment 256 ;
    aff4:compressionMethod <https://facebook.github.io/zstd/> ;
    aff4:size {stream_size} .
"#,
        raw.len()
    );
    let idx_text = format!("{vol}/PhysicalMemory/data\nhttp://aff4.org/Schema#Zero\n");
    let aff4_path = dir.path().join("capture.aff4");
    {
        let mut writer = zip::ZipWriter::new(fs::File::create(&aff4_path)?);
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        let deflated = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, bytes, opts) in [
            ("container.description", vol.as_bytes(), stored),
            ("information.turtle", turtle.as_bytes(), deflated),
            ("PhysicalMemory/idx", idx_text.as_bytes(), deflated),
            ("PhysicalMemory/map", map_bin.as_slice(), deflated),
            ("PhysicalMemory/data/00000000", bevy_data.as_slice(), stored),
            (
                "PhysicalMemory/data/00000000.index",
                bevy_idx.as_slice(),
                stored,
            ),
        ] {
            writer.start_file(name, opts)?;
            writer.write_all(bytes)?;
        }
        writer.finish()?;
    }

    // 3. Verify BOTH containers end-to-end through Image::open, linux::discover, Pslist, Lsmod, Systeminfo!
    for (path, expected_format) in [(&kdump_path, "Linux kdump"), (&aff4_path, "AFF4")] {
        let img = Image::open(path, &cache, &job)?;
        assert_eq!(img.format, expected_format);
        let banners = img.banners(&job)?;
        assert_eq!(banners.len(), 1, "{expected_format}");
        isf.locations = banners.iter().map(|(addr, _)| *addr).collect();

        let root = zero_tui::linux::discover(&img, &isf, &job)?;
        assert_eq!(root, 0x1000, "{expected_format}");

        let engine = Linux {
            vm: VirtualMemory::new(&img, root),
            isf: &isf,
        };
        let pslist = engine.run(Plugin::Pslist, &job)?;
        assert!(
            pslist.complete,
            "{expected_format}: {:?}",
            pslist.diagnostics
        );
        assert_eq!(pslist.rows.len(), 2, "{expected_format}");

        let lsmod = engine.run(Plugin::Lsmod, &job)?;
        assert!(lsmod.complete, "{expected_format}: {:?}", lsmod.diagnostics);
        assert_eq!(lsmod.rows.len(), 1, "{expected_format}");
        assert_eq!(lsmod.rows[0][1], "test");

        let sysinfo = engine.run(Plugin::Systeminfo, &job)?;
        assert!(sysinfo.complete);
        assert!(
            sysinfo
                .rows
                .iter()
                .any(|r| r[0] == "ImageFormat" && r[1] == expected_format),
            "{expected_format}: {:?}",
            sysinfo.rows
        );
    }

    // 4. Verify workspace format label classification for new extensions
    for (name, expected) in [
        ("capture.aff4", "AFF4"),
        ("crash.kdump", "Linux kdump"),
        ("kernel.vmcore", "Linux kdump"),
        ("vmcore", "Linux kdump"),
    ] {
        let asset = zero_tui::workspace::Asset {
            path: dir.path().join(name),
            kind: zero_tui::workspace::Kind::Image,
            bytes: 0,
            available: true,
            directory: false,
            stamp: None,
            origin: "test",
        };
        assert_eq!(asset.format(), expected, "{name}");
    }
    Ok(())
}
