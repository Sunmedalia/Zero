use super::*;
use crate::{Job, image::Image};
use std::{fs, io::Write};

fn build_elf64_core(
    segments: &[(u64, &[u8])],
    qemu_cr3: Option<(u64, u64)>,
    vmcoreinfo: Option<&str>,
) -> Vec<u8> {
    let mut notes = Vec::new();
    let push_note = |buf: &mut Vec<u8>, name: &[u8], n_type: u32, desc: &[u8]| {
        buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        buf.extend_from_slice(&n_type.to_le_bytes());
        buf.extend_from_slice(name);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
        buf.extend_from_slice(desc);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    };
    if let Some((rip, cr3)) = qemu_cr3 {
        let mut cpu = vec![0u8; 432];
        cpu[0..4].copy_from_slice(&432u32.to_le_bytes()); // size
        cpu[4..8].copy_from_slice(&1u32.to_le_bytes()); // version
        cpu[8 + 6 * 8..8 + 7 * 8].copy_from_slice(&0xffff_8880_0000_1234u64.to_le_bytes()); // rsp
        cpu[136..144].copy_from_slice(&rip.to_le_bytes());
        cpu[392..400].copy_from_slice(&0x8005_0033u64.to_le_bytes()); // cr0
        cpu[416..424].copy_from_slice(&cr3.to_le_bytes()); // cr3
        cpu[424..432].copy_from_slice(&0x0000_06f0u64.to_le_bytes()); // cr4
        push_note(&mut notes, b"QEMU\0", 0, &cpu);
    }
    if let Some(info) = vmcoreinfo {
        push_note(&mut notes, b"VMCOREINFO\0", 0, info.as_bytes());
    }

    let phnum = segments.len() + usize::from(!notes.is_empty());
    let phoff = 64u64;
    let phentsize = 56u16;
    let data_start = phoff + (phnum * usize::from(phentsize)) as u64;

    let mut out = vec![0u8; data_start as usize];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELF64
    out[5] = 1; // LE
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[32..40].copy_from_slice(&phoff.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&phentsize.to_le_bytes());
    out[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

    let mut ph_idx = 0usize;
    let mut write_ph = |out: &mut [u8], p_type: u32, offset: u64, paddr: u64, filesz: u64| {
        let base = phoff as usize + ph_idx * usize::from(phentsize);
        out[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
        out[base + 8..base + 16].copy_from_slice(&offset.to_le_bytes());
        out[base + 24..base + 32].copy_from_slice(&paddr.to_le_bytes());
        out[base + 32..base + 40].copy_from_slice(&filesz.to_le_bytes());
        out[base + 40..base + 48].copy_from_slice(&filesz.to_le_bytes());
        ph_idx += 1;
    };

    if !notes.is_empty() {
        let note_off = out.len() as u64;
        out.extend_from_slice(&notes);
        write_ph(&mut out, 4, note_off, 0, notes.len() as u64);
    }
    for &(paddr, data) in segments {
        let seg_off = out.len() as u64;
        out.extend_from_slice(data);
        write_ph(&mut out, 1, seg_off, paddr, data.len() as u64);
    }
    out
}

fn push_vmware_tag(buf: &mut Vec<u8>, name: &str, indices: &[u32], value: &[u8]) {
    let flags = ((indices.len() as u8) << 6) | (value.len() as u8);
    buf.push(flags);
    buf.push(name.len() as u8);
    buf.extend_from_slice(name.as_bytes());
    for &idx in indices {
        buf.extend_from_slice(&idx.to_le_bytes());
    }
    buf.extend_from_slice(value);
}

fn push_vmware_block_tag_64(buf: &mut Vec<u8>, name: &str, indices: &[u32], payload: &[u8]) {
    let flags = ((indices.len() as u8) << 6) | 0x3f;
    buf.push(flags);
    buf.push(name.len() as u8);
    buf.extend_from_slice(name.as_bytes());
    for &idx in indices {
        buf.extend_from_slice(&idx.to_le_bytes());
    }
    buf.extend_from_slice(&(payload.len() as u64).to_le_bytes()); // disk_size
    buf.extend_from_slice(&(payload.len() as u64).to_le_bytes()); // mem_size
    buf.extend_from_slice(&0u16.to_le_bytes()); // pad_size
    buf.extend_from_slice(payload);
}

fn build_vmware_checkpoint(
    regions: &[(u64, u64, u64)],
    embedded_mem: Option<&[u8]>,
    vcpu_cr3: u64,
    vcpu_rip: u64,
) -> Vec<u8> {
    let mut mem_group = Vec::new();
    push_vmware_tag(
        &mut mem_group,
        "regionsCount",
        &[],
        &(regions.len() as u32).to_le_bytes(),
    );
    for (i, &(ppn, page_num, size_pages)) in regions.iter().enumerate() {
        let idx = i as u32;
        push_vmware_tag(&mut mem_group, "regionPPN", &[idx], &ppn.to_le_bytes());
        push_vmware_tag(
            &mut mem_group,
            "regionPageNum",
            &[idx],
            &page_num.to_le_bytes(),
        );
        push_vmware_tag(
            &mut mem_group,
            "regionSize",
            &[idx],
            &size_pages.to_le_bytes(),
        );
    }
    if let Some(mem) = embedded_mem {
        push_vmware_block_tag_64(&mut mem_group, "Memory", &[0, 0], mem);
    }
    mem_group.extend_from_slice(&[0, 0]);

    let mut cpu_group = Vec::new();
    push_vmware_tag(&mut cpu_group, "cr", &[0, 3], &vcpu_cr3.to_le_bytes());
    push_vmware_tag(&mut cpu_group, "rip", &[0], &vcpu_rip.to_le_bytes());
    cpu_group.extend_from_slice(&[0, 0]);

    let dir_size = 2 * 80;
    let mem_off = (12 + dir_size) as u64;
    let cpu_off = mem_off + mem_group.len() as u64;

    let mut out = Vec::new();
    out.extend_from_slice(&0xbed2_bed2u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());

    for (name, off, sz) in [
        ("memory", mem_off, mem_group.len() as u64),
        ("cpu", cpu_off, cpu_group.len() as u64),
    ] {
        let mut entry = [0u8; 80];
        entry[..name.len()].copy_from_slice(name.as_bytes());
        entry[64..72].copy_from_slice(&off.to_le_bytes());
        entry[72..80].copy_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&entry);
    }
    out.extend_from_slice(&mem_group);
    out.extend_from_slice(&cpu_group);
    out
}

fn push_avml_range(out: &mut Vec<u8>, start: u64, data: &[u8], compressed: bool) {
    let end_inclusive = start + data.len() as u64 - 1;
    out.extend_from_slice(&avml::AVML_MAGIC.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&end_inclusive.to_le_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(&snappy::encode_framed(data, compressed));
}

fn push_lime_range(out: &mut Vec<u8>, start: u64, data: &[u8]) {
    let end_inclusive = start + data.len() as u64 - 1;
    out.extend_from_slice(&avml::LIME_MAGIC.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&end_inclusive.to_le_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(data);
}

#[test]
fn qemu_elf64_core_dump_reads_segments_and_notes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;

    let mut seg0 = vec![0u8; 8192];
    let banner = b"Linux version 6.8.0-qemu-test (gcc)\0";
    seg0[0x200..0x200 + banner.len()].copy_from_slice(banner);
    let mut seg1 = vec![0x5au8; 4096];
    seg1[0x10..0x18].copy_from_slice(b"KVM_HIGH");

    let elf = build_elf64_core(
        &[(0x0, &seg0), (0x10_0000, &seg1)],
        Some((0xffff_ffff_8100_1234, 0x001a_2000)),
        Some("OSRELEASE=6.8.0-qemu-test\nPAGESIZE=4096\n"),
    );
    let path = dir.path().join("guest.elf");
    fs::write(&path, &elf)?;

    let job = Job::default();
    let img = Image::open(&path, &cache, &job)?;
    assert_eq!(img.format, "ELF Core (QEMU/KVM)");
    assert_eq!(img.segments.len(), 2);

    let mut got = [0u8; 8];
    img.read(0x10_0010, &mut got)?;
    assert_eq!(&got, b"KVM_HIGH");
    assert!(img.read(0x4000, &mut got).is_err());

    let banners = img.banners(&job)?;
    assert_eq!(banners.len(), 1);
    assert_eq!(banners[0].0, 0x200);
    assert_eq!(banners[0].1, banner);

    let vm = img.vm_metadata.as_ref().expect("vm_metadata");
    assert_eq!(vm.architecture.as_deref(), Some("x86_64"));
    assert_eq!(vm.vcpus.len(), 1);
    assert_eq!(vm.vcpus[0].rip, Some(0xffff_ffff_8100_1234));
    assert_eq!(vm.vcpus[0].cr3, Some(0x001a_2000));
    assert_eq!(vm.cr3_hints(), vec![0x001a_2000]);
    assert!(
        vm.vmcoreinfo
            .as_deref()
            .unwrap()
            .contains("OSRELEASE=6.8.0")
    );
    Ok(())
}

#[test]
fn elf64_core_extracts_gnu_build_id_from_pt_note() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;

    let seg = vec![0u8; 4096];
    let build_id: [u8; 20] = [
        0xde, 0xad, 0xbe, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0,
        0xc0, 0xd0, 0xe0, 0xf0, 0x01,
    ];
    let mut note = Vec::new();
    note.extend_from_slice(&4u32.to_le_bytes());
    note.extend_from_slice(&(build_id.len() as u32).to_le_bytes());
    note.extend_from_slice(&3u32.to_le_bytes());
    note.extend_from_slice(b"GNU\0");
    note.extend_from_slice(&build_id);

    let phoff = 64u64;
    let data_start = phoff + 2 * 56;
    let mut out = vec![0u8; data_start as usize];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&4u16.to_le_bytes());
    out[18..20].copy_from_slice(&62u16.to_le_bytes());
    out[32..40].copy_from_slice(&phoff.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&2u16.to_le_bytes());
    let note_off = out.len() as u64;
    out.extend_from_slice(&note);
    let seg_off = out.len() as u64;
    out.extend_from_slice(&seg);
    // PH 0: PT_NOTE
    out[64..68].copy_from_slice(&4u32.to_le_bytes());
    out[72..80].copy_from_slice(&note_off.to_le_bytes());
    out[96..104].copy_from_slice(&(note.len() as u64).to_le_bytes());
    out[104..112].copy_from_slice(&(note.len() as u64).to_le_bytes());
    // PH 1: PT_LOAD
    out[120..124].copy_from_slice(&1u32.to_le_bytes());
    out[128..136].copy_from_slice(&seg_off.to_le_bytes());
    out[152..160].copy_from_slice(&(seg.len() as u64).to_le_bytes());
    out[160..168].copy_from_slice(&(seg.len() as u64).to_le_bytes());

    let path = dir.path().join("buildid.elf");
    fs::write(&path, &out)?;
    let img = Image::open(&path, &cache, &Job::default())?;
    let meta = img.vm_metadata.as_ref().expect("vm_metadata");
    assert_eq!(
        meta.gnu_build_ids,
        vec!["deadbeef102030405060708090a0b0c0d0e0f001"]
    );
    Ok(())
}

#[test]
fn vmware_vmem_and_vmsn_companion_and_embedded_snapshots() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;

    // Two 4 KiB pages in backing store: page 0 -> GPA 0x0, page 1 -> GPA 0x100000 (PCI hole)
    let mut backing = vec![0u8; 8192];
    let banner = b"Linux version 6.6.0-vmware (clang)\0";
    backing[0x100..0x100 + banner.len()].copy_from_slice(banner);
    backing[4096 + 0x40..4096 + 0x48].copy_from_slice(b"VMW_HIGH");

    // 1. Companion pair: guest.vmem + guest.vmsn
    let vmem_path = dir.path().join("guest.vmem");
    let vmsn_path = dir.path().join("guest.vmsn");
    fs::write(&vmem_path, &backing)?;
    let vmsn = build_vmware_checkpoint(
        &[(0, 0, 1), (0x100, 1, 1)],
        None,
        0x002b_4000,
        0xffff_f800_0123_4567,
    );
    fs::write(&vmsn_path, &vmsn)?;

    let job = Job::default();
    for open_path in [&vmem_path, &vmsn_path] {
        let img = Image::open(open_path, &cache, &job)?;
        assert_eq!(img.format, "VMware (.vmem+.vmsn)");
        assert_eq!(img.segments.len(), 2);
        let mut high = [0u8; 8];
        img.read(0x10_0040, &mut high)?;
        assert_eq!(&high, b"VMW_HIGH");
        assert!(img.read(0x2000, &mut high).is_err());
        let banners = img.banners(&job)?;
        assert_eq!(banners.len(), 1);
        assert_eq!(banners[0].0, 0x100);
        let vm = img.vm_metadata.as_ref().expect("vm_metadata");
        assert_eq!(vm.cr3_hints(), vec![0x002b_4000]);
        assert_eq!(vm.vcpus[0].rip, Some(0xffff_f800_0123_4567));
        // Identification cache reuse
        let reopened = Image::open_identified(open_path, &cache, &job)?;
        assert_eq!(reopened.format, "VMware (.vmem+.vmsn)");
        assert_eq!(reopened.banners(&job)?, banners);
    }

    // 2. Standalone embedded snapshot (.vmss)
    let vmss_path = dir.path().join("embedded.vmss");
    let vmss = build_vmware_checkpoint(
        &[(0, 0, 1), (0x200, 1, 1)],
        Some(&backing),
        0x003c_0000,
        0x401000,
    );
    fs::write(&vmss_path, &vmss)?;
    let img = Image::open(&vmss_path, &cache, &job)?;
    assert_eq!(img.format, "VMware Snapshot");
    let mut high = [0u8; 8];
    img.read(0x20_0040, &mut high)?;
    assert_eq!(&high, b"VMW_HIGH");
    assert_eq!(
        img.vm_metadata.as_ref().unwrap().cr3_hints(),
        vec![0x003c_0000]
    );

    // 3. Standalone .vmsn with no embedded memory and no .vmem fails explicitly
    let orphan = dir.path().join("orphan.vmsn");
    fs::write(&orphan, &vmsn)?;
    assert!(Image::open(&orphan, &cache, &job).is_err());
    Ok(())
}

#[test]
fn avml_snappy_v2_multi_chunk_and_mixed_lime_reads_and_scans() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;

    // Range 0: 70 KiB (spans 2 Snappy 64 KiB framed chunks) compressed at 0x1000
    let mut range0: Vec<u8> = (0..70_000).map(|i| (i * 17 % 251) as u8).collect();
    let banner = b"Linux version 6.1.0-avml-snappy (gcc)\0";
    // Place banner straddling the 64 KiB chunk boundary!
    range0[65_530..65_530 + banner.len()].copy_from_slice(banner);

    // Range 1: uncompressed Snappy chunk at 0x40000
    let range1 = vec![0xab; 4096];
    // Range 2: standard LiME v1 range mixed in the same file at 0x80000
    let mut range2 = vec![0xcd; 4096];
    range2[16..24].copy_from_slice(b"LIME_MIX");

    let mut avml_bytes = Vec::new();
    push_avml_range(&mut avml_bytes, 0x1000, &range0, true);
    push_avml_range(&mut avml_bytes, 0x4_0000, &range1, false);
    push_lime_range(&mut avml_bytes, 0x8_0000, &range2);

    let path = dir.path().join("capture.avml");
    fs::write(&path, &avml_bytes)?;

    let job = Job::default();
    let img = Image::open(&path, &cache, &job)?;
    assert_eq!(img.format, "AVML");
    assert_eq!(img.segments.len(), 3);

    // Cross-chunk read
    let mut out = vec![0u8; banner.len()];
    img.read(0x1000 + 65_530, &mut out)?;
    assert_eq!(out, banner);

    // Uncompressed Snappy chunk read
    let mut u = [0u8; 16];
    img.read(0x4_0000, &mut u)?;
    assert_eq!(u, [0xab; 16]);

    // Mixed LiME v1 range read
    let mut m = [0u8; 8];
    img.read(0x8_0010, &mut m)?;
    assert_eq!(&m, b"LIME_MIX");

    // Hole returns error
    assert!(img.read(0x3_0000, &mut m).is_err());

    // Banner scan works across chunk boundary
    let banners = img.banners(&job)?;
    assert_eq!(banners.len(), 1);
    assert_eq!(banners[0].0, 0x1000 + 65_530);
    assert_eq!(banners[0].1, banner);
    Ok(())
}

#[test]
fn zstd_and_xz_compressed_images_auto_detect_and_reuse_cache() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;

    let mut raw = vec![0u8; 16_384];
    let banner = b"Linux version 6.8.0-compressed (gcc)\0";
    raw[0x400..0x400 + banner.len()].copy_from_slice(banner);
    let elf = build_elf64_core(&[(0x1000, &raw)], Some((0x1234, 0x5000)), None);

    // 1. Zstandard (.zst) wrapping an ELF Core dump
    let zst_path = dir.path().join("guest.elf.zst");
    {
        let mut enc = zstd::stream::write::Encoder::new(fs::File::create(&zst_path)?, 1)?;
        enc.write_all(&elf)?;
        enc.finish()?;
    }

    // 2. XZ (.xz) wrapping a RAW image
    let xz_path = dir.path().join("memory.raw.xz");
    {
        let mut enc = xz2::write::XzEncoder::new(fs::File::create(&xz_path)?, 1);
        enc.write_all(&raw)?;
        enc.finish()?;
    }

    let job = Job::default();
    let img_zst = Image::open(&zst_path, &cache, &job)?;
    assert_eq!(img_zst.format, "ELF Core (QEMU/KVM)");
    assert_eq!(img_zst.banners(&job)?.len(), 1);
    assert_eq!(img_zst.banners(&job)?[0].0, 0x1400);
    let reopened_zst = Image::open_identified(&zst_path, &cache, &job)?;
    assert_eq!(reopened_zst.format, "ELF Core (QEMU/KVM)");

    let img_xz = Image::open(&xz_path, &cache, &job)?;
    assert_eq!(img_xz.format, "RAW");
    assert_eq!(img_xz.banners(&job)?.len(), 1);
    assert_eq!(img_xz.banners(&job)?[0].0, 0x400);
    let reopened_xz = Image::open_identified(&xz_path, &cache, &job)?;
    assert_eq!(reopened_xz.format, "RAW");
    Ok(())
}

#[test]
fn vmware_companion_edit_changes_image_digest() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;

    let vmem_path = dir.path().join("guest.vmem");
    let vmsn_path = dir.path().join("guest.vmsn");
    fs::write(&vmem_path, vec![0xabu8; 8192])?;
    fs::write(
        &vmsn_path,
        build_vmware_checkpoint(&[(0x1, 0, 2)], None, 0x2000, 0x1000),
    )?;

    let job = Job::default();
    let first = Image::open(&vmem_path, &cache, &job)?;
    assert_eq!(first.format, "VMware (.vmem+.vmsn)");
    let first_digest = first.digest.clone();
    drop(first);

    // Changing the companion checkpoint layout must produce a distinct image digest.
    fs::write(
        &vmsn_path,
        build_vmware_checkpoint(&[(0x4, 0, 2)], None, 0x3000, 0x1000),
    )?;
    let second = Image::open(&vmem_path, &cache, &job)?;
    assert_ne!(first_digest, second.digest);
    Ok(())
}

// ---------- Kdump synthetic builders & tests ----------

#[derive(Clone, Copy)]
enum TestKdumpAbi {
    X86_64,
    I686,
    Armv7,
    S390xBe,
}

#[derive(Clone)]
struct KdumpPageSpec {
    pfn: u64,
    in_bitmap1: bool,
    in_bitmap2: bool,
    flags: u32,
    payload: Vec<u8>,
    override_offset: Option<u64>,
}

struct KdumpBuildOpts<'a> {
    version: u32,
    abi: TestKdumpAbi,
    block_size: u32,
    status: u32,
    dump_level: u32,
    max_mapnr: u64,
    split_range: Option<(u64, u64)>,
    phys_base: u64,
    vmcoreinfo: Option<&'a str>,
    elf_notes: Option<&'a [u8]>,
    pages: Vec<KdumpPageSpec>,
}

fn write_u32_end(buf: &mut [u8], at: usize, val: u32, be: bool) {
    let bytes = if be {
        val.to_be_bytes()
    } else {
        val.to_le_bytes()
    };
    buf[at..at + 4].copy_from_slice(&bytes);
}

fn write_u64_end(buf: &mut [u8], at: usize, val: u64, be: bool) {
    let bytes = if be {
        val.to_be_bytes()
    } else {
        val.to_le_bytes()
    };
    buf[at..at + 8].copy_from_slice(&bytes);
}

fn compress_zlib(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn compress_raw_deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn compress_zstd(data: &[u8]) -> Vec<u8> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn build_kdump(opts: &KdumpBuildOpts<'_>) -> Vec<u8> {
    let bs = opts.block_size as usize;
    let be = matches!(opts.abi, TestKdumpAbi::S390xBe);
    let machine = match opts.abi {
        TestKdumpAbi::X86_64 => "x86_64",
        TestKdumpAbi::I686 => "i686",
        TestKdumpAbi::Armv7 => "armv7l",
        TestKdumpAbi::S390xBe => "s390x",
    };

    let single_bm_bytes = (opts.max_mapnr as usize).div_ceil(8).div_ceil(bs) * bs;
    let bitmap_blocks = ((single_bm_bytes * 2) / bs) as u32;
    let sub_hdr_blocks = 1u32;

    let mut hdr = vec![0u8; bs];
    hdr[0..8].copy_from_slice(kdump::KDUMP_SIGNATURE);
    write_u32_end(&mut hdr, 8, opts.version, be);
    hdr[12..17].copy_from_slice(b"Linux");
    hdr[142..153].copy_from_slice(b"6.8.0-kdump");
    hdr[272..272 + machine.len()].copy_from_slice(machine.as_bytes());
    let base = match opts.abi {
        TestKdumpAbi::X86_64 | TestKdumpAbi::S390xBe => 424usize,
        TestKdumpAbi::I686 | TestKdumpAbi::Armv7 => 412usize,
    };
    write_u32_end(&mut hdr, base, opts.status, be);
    write_u32_end(&mut hdr, base + 4, opts.block_size, be);
    write_u32_end(&mut hdr, base + 8, sub_hdr_blocks, be);
    write_u32_end(&mut hdr, base + 12, bitmap_blocks, be);
    write_u32_end(
        &mut hdr,
        base + 16,
        if opts.version >= 6 && opts.max_mapnr > u64::from(u32::MAX) {
            u32::MAX
        } else {
            opts.max_mapnr as u32
        },
        be,
    );
    write_u32_end(&mut hdr, base + 36, 4, be); // nr_cpus

    let mut sub = vec![0u8; bs * sub_hdr_blocks as usize];
    let mut extra_cursor = 256usize;
    let (vmcore_off, vmcore_sz) = if let Some(info) = opts.vmcoreinfo {
        let off = bs as u64 + extra_cursor as u64;
        sub[extra_cursor..extra_cursor + info.len()].copy_from_slice(info.as_bytes());
        extra_cursor += info.len() + 16;
        (off, info.len() as u64)
    } else {
        (0, 0)
    };
    let (note_off, note_sz) = if let Some(notes) = opts.elf_notes {
        let off = bs as u64 + extra_cursor as u64;
        sub[extra_cursor..extra_cursor + notes.len()].copy_from_slice(notes);
        (off, notes.len() as u64)
    } else {
        (0, 0)
    };

    let (split_flag, s_pfn, e_pfn) = match opts.split_range {
        Some((s, e)) => (1u32, s, e),
        None => (0u32, 0u64, 0u64),
    };
    match opts.abi {
        TestKdumpAbi::X86_64 | TestKdumpAbi::S390xBe => {
            write_u64_end(&mut sub, 0, opts.phys_base, be);
            write_u32_end(&mut sub, 8, opts.dump_level, be);
            if opts.version >= 2 {
                write_u32_end(&mut sub, 12, split_flag, be);
                write_u64_end(&mut sub, 16, s_pfn, be);
                write_u64_end(&mut sub, 24, e_pfn, be);
            }
            if opts.version >= 3 {
                write_u64_end(&mut sub, 32, vmcore_off, be);
                write_u64_end(&mut sub, 40, vmcore_sz, be);
            }
            if opts.version >= 4 {
                write_u64_end(&mut sub, 48, note_off, be);
                write_u64_end(&mut sub, 56, note_sz, be);
            }
            if opts.version >= 6 {
                write_u64_end(&mut sub, 80, s_pfn, be);
                write_u64_end(&mut sub, 88, e_pfn, be);
                write_u64_end(&mut sub, 96, opts.max_mapnr, be);
            }
        }
        TestKdumpAbi::I686 => {
            write_u32_end(&mut sub, 0, opts.phys_base as u32, be);
            write_u32_end(&mut sub, 4, opts.dump_level, be);
            if opts.version >= 2 {
                write_u32_end(&mut sub, 8, split_flag, be);
                write_u32_end(&mut sub, 12, s_pfn as u32, be);
                write_u32_end(&mut sub, 16, e_pfn as u32, be);
            }
            if opts.version >= 3 {
                write_u64_end(&mut sub, 20, vmcore_off, be);
                write_u32_end(&mut sub, 28, vmcore_sz as u32, be);
            }
            if opts.version >= 4 {
                write_u64_end(&mut sub, 32, note_off, be);
                write_u32_end(&mut sub, 40, note_sz as u32, be);
            }
            if opts.version >= 6 {
                write_u64_end(&mut sub, 56, s_pfn, be);
                write_u64_end(&mut sub, 64, e_pfn, be);
                write_u64_end(&mut sub, 72, opts.max_mapnr, be);
            }
        }
        TestKdumpAbi::Armv7 => {
            write_u32_end(&mut sub, 0, opts.phys_base as u32, be);
            write_u32_end(&mut sub, 4, opts.dump_level, be);
            if opts.version >= 2 {
                write_u32_end(&mut sub, 8, split_flag, be);
                write_u32_end(&mut sub, 12, s_pfn as u32, be);
                write_u32_end(&mut sub, 16, e_pfn as u32, be);
            }
            if opts.version >= 3 {
                write_u64_end(&mut sub, 24, vmcore_off, be);
                write_u32_end(&mut sub, 32, vmcore_sz as u32, be);
            }
            if opts.version >= 4 {
                write_u64_end(&mut sub, 40, note_off, be);
                write_u32_end(&mut sub, 48, note_sz as u32, be);
            }
            if opts.version >= 6 {
                write_u64_end(&mut sub, 72, s_pfn, be);
                write_u64_end(&mut sub, 80, e_pfn, be);
                write_u64_end(&mut sub, 88, opts.max_mapnr, be);
            }
        }
    }

    let mut bm1 = vec![0u8; single_bm_bytes];
    let mut bm2 = vec![0u8; single_bm_bytes];
    let mut dumped_pages: Vec<&KdumpPageSpec> = Vec::new();
    for p in &opts.pages {
        let byte_idx = (p.pfn >> 3) as usize;
        let bit = 1u8 << (p.pfn & 7);
        if p.in_bitmap1 {
            bm1[byte_idx] |= bit;
        }
        if p.in_bitmap2 {
            bm2[byte_idx] |= bit;
            if opts
                .split_range
                .is_none_or(|(s, e)| p.pfn >= s && p.pfn < e)
            {
                dumped_pages.push(p);
            }
        }
    }
    dumped_pages.sort_by_key(|p| p.pfn);

    let desc_offset = bs * (1 + sub_hdr_blocks as usize + bitmap_blocks as usize);
    let data_base = desc_offset + dumped_pages.len() * 24;
    let mut desc_buf = Vec::with_capacity(dumped_pages.len() * 24);
    let mut data_buf = Vec::new();

    for p in dumped_pages {
        let mut entry = [0u8; 24];
        let (off, sz) = if let Some(ov) = p.override_offset {
            (ov, p.payload.len() as u32)
        } else {
            let off = (data_base + data_buf.len()) as u64;
            data_buf.extend_from_slice(&p.payload);
            (off, p.payload.len() as u32)
        };
        write_u64_end(&mut entry, 0, off, be);
        write_u32_end(&mut entry, 8, sz, be);
        write_u32_end(&mut entry, 12, p.flags, be);
        desc_buf.extend_from_slice(&entry);
    }

    let mut out = Vec::with_capacity(data_base + data_buf.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&sub);
    out.extend_from_slice(&bm1);
    out.extend_from_slice(&bm2);
    out.extend_from_slice(&desc_buf);
    out.extend_from_slice(&data_buf);
    out
}

fn build_elf_vmcoreinfo_note(text: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    let name = b"VMCOREINFO\0";
    let desc = text.as_bytes();
    buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(name);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
    buf.extend_from_slice(desc);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
    buf
}

#[test]
fn kdump_v1_through_v6_headers_all_codecs_and_vmcoreinfo() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();

    // 5 pages across PFN 0..5, one for each compression format, with a banner straddling PFN 0 -> PFN 1!
    let mut p0 = vec![0x11u8; 4096];
    let mut p1 = vec![0x22u8; 4096];
    let p2 = vec![0x33u8; 4096];
    let p3 = vec![0x44u8; 4096];
    let p4 = vec![0x55u8; 4096];
    let banner = b"Linux version 6.8.0-kdump-multi (gcc)\0";
    p0[4086..4096].copy_from_slice(&banner[..10]);
    p1[0..banner.len() - 10].copy_from_slice(&banner[10..]);

    let make_pages = || {
        vec![
            KdumpPageSpec {
                pfn: 0,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: 0, // raw uncompressed
                payload: p0.clone(),
                override_offset: None,
            },
            KdumpPageSpec {
                pfn: 1,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
                payload: compress_zlib(&p1),
                override_offset: None,
            },
            KdumpPageSpec {
                pfn: 2,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_LZO,
                payload: kdump::encode_lzo1x_literals_only(&p2),
                override_offset: None,
            },
            KdumpPageSpec {
                pfn: 3,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_SNAPPY,
                payload: snappy::encode_raw_literals(&p3),
                override_offset: None,
            },
            KdumpPageSpec {
                pfn: 4,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_ZSTD,
                payload: compress_zstd(&p4),
                override_offset: None,
            },
        ]
    };

    for version in 1..=6u32 {
        let vmcore_str =
            format!("OSRELEASE=6.8.0-v{version}\nPAGESIZE=4096\nKERNELOFFSET=100000\n");
        let elf_note = build_elf_vmcoreinfo_note(&vmcore_str);
        let bytes = build_kdump(&KdumpBuildOpts {
            version,
            abi: TestKdumpAbi::X86_64,
            block_size: 4096,
            status: kdump::DUMP_DH_COMPRESSED_ZSTD,
            dump_level: 0,
            max_mapnr: 8,
            split_range: (version == 2).then_some((0, 5)),
            phys_base: 0x0100_0000,
            vmcoreinfo: (version >= 3 && version != 4).then_some(vmcore_str.as_str()),
            elf_notes: (version == 4).then_some(elf_note.as_slice()),
            pages: make_pages(),
        });
        let path = dir.path().join(format!("dump-v{version}.kdump"));
        fs::write(&path, &bytes)?;

        let img = Image::open(&path, &cache, &job)?;
        assert_eq!(img.format, "Linux kdump");
        let k = img.kdump.as_ref().expect("kdump");
        assert_eq!(k.info.header_version, version);
        assert_eq!(k.info.dumped_pages, 5);

        // Verify cross-page banner read & scan
        let mut cross = vec![0u8; banner.len()];
        img.read(4086, &mut cross)?;
        assert_eq!(cross, banner);
        let banners = img.banners(&job)?;
        assert_eq!(banners.len(), 1);
        assert_eq!(banners[0].0, 4086);
        assert_eq!(banners[0].1, banner);

        // Verify every codec page
        for (pfn, expected_byte) in [(2u64, 0x33u8), (3, 0x44), (4, 0x55)] {
            let mut got = [0u8; 16];
            img.read(pfn * 4096 + 128, &mut got)?;
            assert_eq!(got, [expected_byte; 16], "v{version} pfn {pfn}");
        }

        // Verify VMCOREINFO extraction in v3+ (direct in v3/v5/v6, ELF PT_NOTE fallback in v4)
        let vm = img.vm_metadata.as_ref().expect("vm_metadata");
        assert_eq!(vm.architecture.as_deref(), Some("x86_64"));
        if version >= 3 {
            assert!(
                vm.vmcoreinfo
                    .as_deref()
                    .unwrap()
                    .contains(&format!("OSRELEASE=6.8.0-v{version}")),
                "v{version} vmcoreinfo"
            );
        } else {
            assert!(vm.vmcoreinfo.is_none());
        }

        // Cache reuse via open_identified
        let reopened = Image::open_identified(&path, &cache, &job)?;
        assert_eq!(reopened.format, "Linux kdump");
        assert_eq!(reopened.banners(&job)?, banners);
    }
    Ok(())
}

#[test]
fn kdump_bitmap_distinguishes_present_filtered_zero_excluded_holes_and_high_rank()
-> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();

    // Span > 512 PFNs (PFN 0, 1, 2, 3, and PFN 600) to exercise multi-block rank_prefix!
    let p0 = vec![0xaau8; 4096];
    let mut p600 = vec![0xbbu8; 4096];
    p600[0..8].copy_from_slice(b"HIGH_PFN");
    let pages = vec![
        KdumpPageSpec {
            pfn: 0,
            in_bitmap1: true,
            in_bitmap2: true,
            flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
            payload: compress_zlib(&p0),
            override_offset: None,
        },
        KdumpPageSpec {
            pfn: 1,
            in_bitmap1: true,
            in_bitmap2: false, // filtered page
            flags: 0,
            payload: Vec::new(),
            override_offset: None,
        },
        // PFN 2: bitmap1=0, bitmap2=0 -> physical memory hole!
        KdumpPageSpec {
            pfn: 600,
            in_bitmap1: true,
            in_bitmap2: true,
            flags: kdump::DUMP_DH_COMPRESSED_ZSTD,
            payload: compress_zstd(&p600),
            override_offset: None,
        },
    ];

    // 1. dump_level == DL_EXCLUDE_ZERO (0x1): PFN 1 is provably a filtered zero page!
    let zero_only = build_kdump(&KdumpBuildOpts {
        version: 6,
        abi: TestKdumpAbi::X86_64,
        block_size: 4096,
        status: kdump::DUMP_DH_COMPRESSED_ZSTD,
        dump_level: kdump::DL_EXCLUDE_ZERO,
        max_mapnr: 640,
        split_range: None,
        phys_base: 0,
        vmcoreinfo: None,
        elf_notes: None,
        pages: pages.clone(),
    });
    let path_z = dir.path().join("zero_only.kdump");
    fs::write(&path_z, &zero_only)?;
    let img_z = Image::open(&path_z, &cache, &job)?;
    let info_z = &img_z.kdump.as_ref().unwrap().info;
    assert_eq!(info_z.ram_pages, 3);
    assert_eq!(info_z.dumped_pages, 2);
    assert_eq!(info_z.filtered_zero_pages, 1);
    assert_eq!(info_z.excluded_pages, 0);

    // PFN 0 + PFN 1 are contiguous readable bytes (0xaa then 0x00)
    let mut span = [0xffu8; 8];
    img_z.read(4092, &mut span)?;
    assert_eq!(span, [0xaa, 0xaa, 0xaa, 0xaa, 0x00, 0x00, 0x00, 0x00]);
    // PFN 2 is a physical hole -> error!
    assert!(img_z.read(2 * 4096, &mut span).is_err());
    // PFN 600 across rank checkpoint reads accurately!
    let mut hi = [0u8; 8];
    img_z.read(600 * 4096, &mut hi)?;
    assert_eq!(&hi, b"HIGH_PFN");

    // 2. dump_level == 0x1f (excludes cache/user/free in addition to zero):
    // PFN 1 is excluded non-provably-zero -> MUST return an explicit error, NOT zeros!
    let multi_excl = build_kdump(&KdumpBuildOpts {
        version: 6,
        abi: TestKdumpAbi::X86_64,
        block_size: 4096,
        status: kdump::DUMP_DH_COMPRESSED_ZSTD,
        dump_level: 0x1f,
        max_mapnr: 640,
        split_range: None,
        phys_base: 0,
        vmcoreinfo: None,
        elf_notes: None,
        pages,
    });
    let path_e = dir.path().join("excluded.kdump");
    fs::write(&path_e, &multi_excl)?;
    let img_e = Image::open(&path_e, &cache, &job)?;
    let info_e = &img_e.kdump.as_ref().unwrap().info;
    assert_eq!(info_e.filtered_zero_pages, 0);
    assert_eq!(info_e.excluded_pages, 1);
    let err = img_e.read(4096, &mut span).unwrap_err().to_string();
    assert!(err.contains("过滤排除"), "{err}");
    // PFN 600 still readable
    img_e.read(600 * 4096, &mut hi)?;
    assert_eq!(&hi, b"HIGH_PFN");
    Ok(())
}

#[test]
fn kdump_32bit_x86_arm_and_big_endian_headers() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let job = Job::default();

    for (abi, expected_arch, tag) in [
        (TestKdumpAbi::I686, "x86", "i686"),
        (TestKdumpAbi::Armv7, "arm", "armv7"),
        (TestKdumpAbi::S390xBe, "s390x", "s390x-be"),
    ] {
        let mut page = vec![0u8; 4096];
        page[0..8].copy_from_slice(b"ABI_TEST");
        let vmcore = format!("OSRELEASE=6.6.0-{tag}\nPAGESIZE=4096\n");
        let bytes = build_kdump(&KdumpBuildOpts {
            version: 6,
            abi,
            block_size: 4096,
            status: kdump::DUMP_DH_COMPRESSED_ZLIB,
            dump_level: 0,
            max_mapnr: 4,
            split_range: None,
            phys_base: 0x1000,
            vmcoreinfo: Some(&vmcore),
            elf_notes: None,
            pages: vec![KdumpPageSpec {
                pfn: 1,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
                payload: compress_zlib(&page),
                override_offset: None,
            }],
        });
        let path = dir.path().join(format!("{tag}.vmcore"));
        fs::write(&path, &bytes)?;
        let img = Image::from_file(fs::File::open(&path)?, tag.into())?;
        assert_eq!(img.format, "Linux kdump");
        let vm = img.vm_metadata.as_ref().unwrap();
        assert_eq!(vm.architecture.as_deref(), Some(expected_arch));
        assert!(vm.vmcoreinfo.as_deref().unwrap().contains(tag));
        let mut got = [0u8; 8];
        img.read(4096, &mut got)?;
        assert_eq!(&got, b"ABI_TEST");
        assert!(img.read(0, &mut got).is_err());
        let _ = &job;
    }
    Ok(())
}

#[test]
fn kdump_corrupt_truncated_incomplete_and_cancelled_diagnostics() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();

    // 1. Corrupt compressed page + healthy pages in the same kdump:
    // Image::open MUST succeed with fault-tolerant scanning, recover healthy banner,
    // NOT synthesize a false banner bridged across corrupt PFN 1, and record diagnostics!
    let banner = b"Linux version 6.8.0-kdump-corrupt-ok (gcc)\0";
    let mut good_p0 = vec![0x77u8; 4096];
    good_p0[0x100..0x100 + banner.len()].copy_from_slice(banner);
    // Split a decoy banner prefix/suffix across corrupt PFN 1 to prove tail is cleared on fault!
    good_p0[4088..4096].copy_from_slice(b"Linux ve");
    let mut good_p3 = vec![0x88u8; 4096];
    good_p3[0..14].copy_from_slice(b"rsion 9.9.9\0\0\0");

    let mixed = build_kdump(&KdumpBuildOpts {
        version: 6,
        abi: TestKdumpAbi::X86_64,
        block_size: 4096,
        status: kdump::DUMP_DH_COMPRESSED_ZLIB,
        dump_level: 0,
        max_mapnr: 4,
        split_range: None,
        phys_base: 0,
        vmcoreinfo: None,
        elf_notes: None,
        pages: vec![
            KdumpPageSpec {
                pfn: 0,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
                payload: compress_zlib(&good_p0),
                override_offset: None,
            },
            KdumpPageSpec {
                pfn: 1,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
                payload: vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x11], // invalid zlib stream
                override_offset: None,
            },
            KdumpPageSpec {
                pfn: 2,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_ZLIB | kdump::DUMP_DH_COMPRESSED_ZSTD, // conflicting
                payload: vec![1, 2, 3, 4],
                override_offset: None,
            },
            KdumpPageSpec {
                pfn: 3,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
                payload: compress_zlib(&good_p3),
                override_offset: None,
            },
        ],
    });
    let mixed_path = dir.path().join("corrupt_page.kdump");
    fs::write(&mixed_path, &mixed)?;
    let img = Image::open(&mixed_path, &cache, &job)?;
    assert_eq!(img.format, "Linux kdump");
    let banners = img.banners(&job)?;
    assert_eq!(banners.len(), 1);
    assert_eq!(banners[0].0, 0x100);
    assert_eq!(banners[0].1, banner);
    assert!(
        img.scan_diagnostics().len() >= 2,
        "expected skipped corrupt pages in scan_diagnostics: {:?}",
        img.scan_diagnostics()
    );
    assert!(
        img.vm_metadata
            .as_ref()
            .unwrap()
            .notes
            .iter()
            .any(|n| n.contains("跳过")),
        "expected corrupt-page scan warning in vm_metadata.notes"
    );
    let mut buf = [0u8; 8];
    img.read(0, &mut buf)?;
    assert_eq!(buf, [0x77; 8]);
    let err_zlib = img.read(4096, &mut buf).unwrap_err().to_string();
    assert!(
        err_zlib.contains("zlib") && err_zlib.contains("0x1"),
        "{err_zlib}"
    );
    let err_flags = img.read(8192, &mut buf).unwrap_err().to_string();
    assert!(err_flags.contains("冲突"), "{err_flags}");

    // 2. Incomplete dump with unwritten page (offset=0, size=0): opens via Image::open cleanly,
    // excludes unwritten PFN 1 from segments, records unwritten_pages=1, and recovers PFN 0 banner!
    let incomplete = build_kdump(&KdumpBuildOpts {
        version: 6,
        abi: TestKdumpAbi::X86_64,
        block_size: 4096,
        status: kdump::DUMP_DH_COMPRESSED_INCOMPLETE,
        dump_level: 0,
        max_mapnr: 4,
        split_range: None,
        phys_base: 0,
        vmcoreinfo: None,
        elf_notes: None,
        pages: vec![
            KdumpPageSpec {
                pfn: 0,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: 0,
                payload: good_p0.clone(),
                override_offset: None,
            },
            KdumpPageSpec {
                pfn: 1,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: 0,
                payload: Vec::new(),
                override_offset: Some(0),
            },
            KdumpPageSpec {
                pfn: 2,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: 0,
                payload: good_p3.clone(),
                override_offset: None,
            },
        ],
    });
    let inc_path = dir.path().join("incomplete.kdump");
    fs::write(&inc_path, &incomplete)?;
    let img_inc = Image::open(&inc_path, &cache, &job)?;
    let inc_info = &img_inc.kdump.as_ref().unwrap().info;
    assert!(inc_info.incomplete);
    assert_eq!(inc_info.unwritten_pages, 1);
    assert_eq!(img_inc.segments.len(), 2); // PFN 0 and PFN 2; unwritten PFN 1 excluded!
    assert_eq!(img_inc.segments[0].start, 0);
    assert_eq!(img_inc.segments[0].end, 4096);
    assert_eq!(img_inc.segments[1].start, 8192);
    assert_eq!(img_inc.segments[1].end, 12288);
    assert_eq!(img_inc.banners(&job)?.len(), 1);
    img_inc.read(0, &mut buf)?;
    assert_eq!(buf, [0x77; 8]);
    assert!(img_inc.read(4096, &mut buf).is_err());

    // 3. Invalid header version (7), odd bitmap_blocks (1 / 3), inconsistent bitmap2 > bitmap1,
    // and truncated page_desc table must fail explicitly.
    let mut bad_ver = mixed.clone();
    bad_ver[8..12].copy_from_slice(&7u32.to_le_bytes());
    let bad_ver_path = dir.path().join("bad_ver.kdump");
    fs::write(&bad_ver_path, &bad_ver)?;
    assert!(Image::from_file(fs::File::open(&bad_ver_path)?, "badv".into()).is_err());

    for odd_blocks in [1u32, 3u32] {
        let mut odd_bm = mixed.clone();
        odd_bm[424 + 12..424 + 16].copy_from_slice(&odd_blocks.to_le_bytes());
        let odd_path = dir.path().join(format!("odd_bm_{odd_blocks}.kdump"));
        fs::write(&odd_path, &odd_bm)?;
        let err = Image::from_file(fs::File::open(&odd_path)?, "oddbm".into())
            .err()
            .expect("odd bitmap_blocks must error")
            .to_string();
        assert!(err.contains("偶数"), "{err}");
    }

    let bad_bm = build_kdump(&KdumpBuildOpts {
        version: 6,
        abi: TestKdumpAbi::X86_64,
        block_size: 4096,
        status: 0,
        dump_level: 0,
        max_mapnr: 4,
        split_range: None,
        phys_base: 0,
        vmcoreinfo: None,
        elf_notes: None,
        pages: vec![KdumpPageSpec {
            pfn: 0,
            in_bitmap1: false,
            in_bitmap2: true, // invalid: dumped bit set in non-RAM hole
            flags: 0,
            payload: good_p0,
            override_offset: None,
        }],
    });
    let bad_bm_path = dir.path().join("bad_bm.kdump");
    fs::write(&bad_bm_path, &bad_bm)?;
    assert!(Image::from_file(fs::File::open(&bad_bm_path)?, "badbm".into()).is_err());

    // Truncated page_desc table
    let trunc_path = dir.path().join("trunc.kdump");
    fs::write(&trunc_path, &mixed[..4096 * 4 + 10])?;
    assert!(Image::from_file(fs::File::open(&trunc_path)?, "trunc".into()).is_err());

    // 4. Job cancellation aborts Kdump::parse immediately
    let cancelled = Job::default();
    cancelled
        .cancel
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let err = kdump::Kdump::parse(&fs::File::open(&mixed_path)?, &cancelled)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("取消") || err.contains("cancelled"), "{err}");
    Ok(())
}

// ---------- AFF4 synthetic builders & tests ----------

#[derive(Clone, Copy)]
enum BevyIndexStyle {
    U32Offsets,
    U32OffsetsSentinel,
    U32Pairs,
    U64U32Pairs,
}

fn encode_bevy(
    chunks: &[&[u8]],
    codec: aff4::CompressionCodec,
    style: BevyIndexStyle,
    force_raw_chunk_idx: Option<usize>,
) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    let mut lengths = Vec::new();

    for (idx, chunk) in chunks.iter().enumerate() {
        let off = data.len() as u64;
        let stored = if force_raw_chunk_idx == Some(idx) {
            chunk.to_vec()
        } else {
            match codec {
                aff4::CompressionCodec::Stored => chunk.to_vec(),
                aff4::CompressionCodec::Zlib => compress_zlib(chunk),
                aff4::CompressionCodec::RawDeflate => compress_raw_deflate(chunk),
                aff4::CompressionCodec::Snappy => snappy::encode_raw_literals(chunk),
                aff4::CompressionCodec::Zstd => compress_zstd(chunk),
            }
        };
        offsets.push(off);
        lengths.push(stored.len() as u32);
        data.extend_from_slice(&stored);
    }

    let index = match style {
        BevyIndexStyle::U32Offsets => {
            let mut idx = Vec::new();
            for off in offsets {
                idx.extend_from_slice(&(off as u32).to_le_bytes());
            }
            Some(idx)
        }
        BevyIndexStyle::U32OffsetsSentinel => {
            let mut idx = Vec::new();
            for off in offsets {
                idx.extend_from_slice(&(off as u32).to_le_bytes());
            }
            idx.extend_from_slice(&(data.len() as u32).to_le_bytes());
            Some(idx)
        }
        BevyIndexStyle::U32Pairs => {
            let mut idx = Vec::new();
            for (off, len) in offsets.into_iter().zip(lengths) {
                idx.extend_from_slice(&(off as u32).to_le_bytes());
                idx.extend_from_slice(&len.to_le_bytes());
            }
            Some(idx)
        }
        BevyIndexStyle::U64U32Pairs => {
            let mut idx = Vec::new();
            for (off, len) in offsets.into_iter().zip(lengths) {
                idx.extend_from_slice(&off.to_le_bytes());
                idx.extend_from_slice(&len.to_le_bytes());
            }
            Some(idx)
        }
    };
    (data, index)
}

fn push_aff4_map_entry(buf: &mut Vec<u8>, mapped: u64, len: u64, target_off: u64, target_id: u32) {
    buf.extend_from_slice(&mapped.to_le_bytes());
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&target_off.to_le_bytes());
    buf.extend_from_slice(&target_id.to_le_bytes());
}

fn write_zip_entries(entries: &[(&str, &[u8], zip::CompressionMethod)]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        for &(name, data, method) in entries {
            let opts = zip::write::SimpleFileOptions::default().compression_method(method);
            writer.start_file(name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

#[test]
fn aff4_map_all_codecs_bevies_sparse_zero_symbolic_and_holes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();

    let vol = "aff4://11111111-2222-3333-4444-555555555555";
    let chunk_size = 1024usize;

    // Stream 0 (Stored, 2 bevies with 2 chunks/bevy = 3 chunks = 3072 bytes):
    // banner straddles chunk 0 -> chunk 1 boundary!
    let mut s0_c0 = vec![0x10u8; chunk_size];
    let mut s0_c1 = vec![0x11u8; chunk_size];
    let s0_c2 = vec![0x12u8; chunk_size];
    let banner = b"Linux version 6.8.0-aff4-test (clang)\0";
    s0_c0[chunk_size - 12..chunk_size].copy_from_slice(&banner[..12]);
    s0_c1[0..banner.len() - 12].copy_from_slice(&banner[12..]);
    let (s0_b0, s0_b0_idx) = encode_bevy(
        &[&s0_c0, &s0_c1],
        aff4::CompressionCodec::Stored,
        BevyIndexStyle::U32Offsets,
        None,
    );
    let (s0_b1, s0_b1_idx) = encode_bevy(
        &[&s0_c2],
        aff4::CompressionCodec::Stored,
        BevyIndexStyle::U32Offsets,
        None,
    );

    // Stream 1 (Zlib rfc1950, 12-byte u64+u32 AFF4 v1.0a index, chunk 1 raw-incompressible fallback)
    let s1_c0 = vec![0x21u8; chunk_size];
    let s1_c1: Vec<u8> = (0..chunk_size).map(|i| ((i * 73) ^ 0x5a) as u8).collect();
    let (s1_b0, s1_b0_idx) = encode_bevy(
        &[&s1_c0, &s1_c1],
        aff4::CompressionCodec::Zlib,
        BevyIndexStyle::U64U32Pairs,
        Some(1),
    );

    // Stream 2 (Raw Deflate rfc1951, 8-byte u32+u32 index)
    let s2_c0 = vec![0x31u8; chunk_size];
    let (s2_b0, s2_b0_idx) = encode_bevy(
        &[&s2_c0],
        aff4::CompressionCodec::RawDeflate,
        BevyIndexStyle::U32Pairs,
        None,
    );

    // Stream 3 (Snappy, sentinel-terminated u32 offset index)
    let s3_c0 = vec![0x41u8; chunk_size];
    let s3_c1 = vec![0x42u8; 512]; // partial tail chunk
    let (s3_b0, s3_b0_idx) = encode_bevy(
        &[&s3_c0, &s3_c1],
        aff4::CompressionCodec::Snappy,
        BevyIndexStyle::U32OffsetsSentinel,
        None,
    );

    // Stream 4 (Zstd, u32 offset index)
    let s4_c0 = vec![0x51u8; chunk_size];
    let (s4_b0, s4_b0_idx) = encode_bevy(
        &[&s4_c0],
        aff4::CompressionCodec::Zstd,
        BevyIndexStyle::U32Offsets,
        None,
    );

    let turtle = format!(
        r#"
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix aff4: <http://aff4.org/Schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<{vol}>
    a aff4:ZipVolume ;
    aff4:tool "ZeroSyntheticAff4" ;
    aff4:caseName "Track3Test" .

<{vol}/PhysicalMemory>
    a aff4:Map, aff4:Image ;
    aff4:category aff4:memory/physical ;
    aff4:architecture "x86_64" ;
    aff4:size 131072 .

<{vol}/s0>
    a aff4:ImageStream ;
    aff4:chunkSize {chunk_size} ;
    aff4:chunksPerSegment 2 ;
    aff4:compressionMethod aff4:Stored ;
    aff4:size 3072 .

<{vol}/s1>
    a aff4:ImageStream ;
    aff4:chunkSize {chunk_size} ;
    aff4:chunksPerSegment 4 ;
    aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950> ;
    aff4:size 2048 .

<{vol}/s2>
    a aff4:ImageStream ;
    aff4:chunkSize {chunk_size} ;
    aff4:chunksPerSegment 4 ;
    aff4:compressionMethod <https://www.ietf.org/rfc/rfc1951> ;
    aff4:size 1024 .

<{vol}/s3>
    a aff4:ImageStream ;
    aff4:chunkSize {chunk_size} ;
    aff4:chunksPerSegment 4 ;
    aff4:compressionMethod <http://code.google.com/p/snappy/> ;
    aff4:size 1536 .

<{vol}/s4>
    a aff4:ImageStream ;
    aff4:chunkSize {chunk_size} ;
    aff4:chunksPerSegment 4 ;
    aff4:compressionMethod <https://facebook.github.io/zstd/> ;
    aff4:size 1024 .

<{vol}/sym5a>
    a aff4:SymbolicStream ;
    aff4:symbol "0x5a" .
"#
    );

    let idx_text = format!(
        "{vol}/s0\n{vol}/s1\n{vol}/s2\n{vol}/s3\n{vol}/s4\nhttp://aff4.org/Schema#Zero\n{vol}/sym5a\nhttp://aff4.org/Schema#UnknownData\n"
    );
    // Physical layout:
    // 0x0000..0x0c00 -> s0 (Stored, 2 bevies)
    // 0x0c00..0x1400 -> s1 (Zlib + raw fallback)
    // 0x1400..0x1800 -> s2 (Raw Deflate)
    // 0x1800..0x1e00 -> s3 (Snappy + tail chunk)
    // 0x1e00..0x2200 -> s4 (Zstd)
    // 0x2200..0x3200 -> Zero (sparse 4 KiB zeros)
    // 0x3200..0x3600 -> sym5a (1 KiB of 0x5a)
    // 0x4000..0x5000 -> UnknownData (explicit unreadable)
    // (0x3600..0x4000 is an unmapped PCI hole!)
    let mut map_bin = Vec::new();
    push_aff4_map_entry(&mut map_bin, 0x0000, 3072, 0, 0);
    push_aff4_map_entry(&mut map_bin, 0x0c00, 2048, 0, 1);
    push_aff4_map_entry(&mut map_bin, 0x1400, 1024, 0, 2);
    push_aff4_map_entry(&mut map_bin, 0x1800, 1536, 0, 3);
    push_aff4_map_entry(&mut map_bin, 0x1e00, 1024, 0, 4);
    push_aff4_map_entry(&mut map_bin, 0x2200, 4096, 0, 5);
    push_aff4_map_entry(&mut map_bin, 0x3200, 1024, 0, 6);
    push_aff4_map_entry(&mut map_bin, 0x4000, 4096, 0, 7);

    let stored = zip::CompressionMethod::Stored;
    let deflated = zip::CompressionMethod::Deflated;
    let zip_bytes = write_zip_entries(&[
        ("container.description", vol.as_bytes(), stored),
        ("version.txt", b"major=1\nminor=0\ntool=ZeroTest\n", stored),
        ("information.turtle", turtle.as_bytes(), deflated),
        ("PhysicalMemory/idx", idx_text.as_bytes(), deflated),
        ("PhysicalMemory/map", &map_bin, deflated),
        ("s0/00000000", &s0_b0, stored),
        ("s0/00000000.index", s0_b0_idx.as_deref().unwrap(), stored),
        ("s0/00000001", &s0_b1, stored),
        ("s0/00000001.index", s0_b1_idx.as_deref().unwrap(), stored),
        ("s1/00000000", &s1_b0, stored),
        ("s1/00000000.index", s1_b0_idx.as_deref().unwrap(), stored),
        ("s2/00000000", &s2_b0, stored),
        ("s2/00000000.index", s2_b0_idx.as_deref().unwrap(), stored),
        ("s3/00000000", &s3_b0, stored),
        ("s3/00000000.idx", s3_b0_idx.as_deref().unwrap(), stored),
        ("s4/00000000", &s4_b0, stored),
        ("s4/00000000.index", s4_b0_idx.as_deref().unwrap(), stored),
    ]);

    let path = dir.path().join("memory.aff4");
    fs::write(&path, &zip_bytes)?;

    let img = Image::open(&path, &cache, &job)?;
    assert_eq!(img.format, "AFF4");
    let aff4_info = &img.aff4.as_ref().unwrap().info;
    assert_eq!(aff4_info.volume_urn.as_deref(), Some(vol));
    assert_eq!(aff4_info.unreadable_ranges, 1);
    assert_eq!(aff4_info.sparse_fill_bytes, 4096 + 1024);

    // Cross-chunk banner scan & read
    let banners = img.banners(&job)?;
    assert_eq!(banners.len(), 1);
    assert_eq!(banners[0].0, (chunk_size - 12) as u64);
    assert_eq!(banners[0].1, banner);

    // Cross-bevy read (s0 chunk 1 -> chunk 2)
    let mut cross_bevy = [0u8; 8];
    img.read((2 * chunk_size - 4) as u64, &mut cross_bevy)?;
    assert_eq!(cross_bevy, [0x11, 0x11, 0x11, 0x11, 0x12, 0x12, 0x12, 0x12]);

    // Zlib + raw-fallback chunk
    let mut got_s1_c0 = [0u8; 16];
    let mut got_s1_c1 = vec![0u8; chunk_size];
    img.read(0x0c00, &mut got_s1_c0)?;
    assert_eq!(got_s1_c0, [0x21; 16]);
    img.read(0x0c00 + chunk_size as u64, &mut got_s1_c1)?;
    assert_eq!(got_s1_c1, s1_c1);

    // Raw deflate, Snappy (including tail chunk), Zstd, Zero, Symbolic 0x5a
    let mut got = [0u8; 16];
    img.read(0x1400, &mut got)?;
    assert_eq!(got, [0x31; 16]);
    img.read(0x1800, &mut got)?;
    assert_eq!(got, [0x41; 16]);
    img.read(0x1800 + chunk_size as u64 + 496, &mut got)?;
    assert_eq!(got, [0x42; 16]);
    img.read(0x1e00, &mut got)?;
    assert_eq!(got, [0x51; 16]);
    img.read(0x2200, &mut got)?;
    assert_eq!(got, [0x00; 16]);
    img.read(0x3200, &mut got)?;
    assert_eq!(got, [0x5a; 16]);

    // Unmapped PCI hole & UnknownData both fail explicitly
    assert!(img.read(0x3700, &mut got).is_err());
    let unk_err = img.read(0x4100, &mut got).unwrap_err().to_string();
    assert!(unk_err.contains("UnknownData"), "{unk_err}");

    // Metadata & open_identified cache reuse
    let vm = img.vm_metadata.as_ref().unwrap();
    assert_eq!(vm.architecture.as_deref(), Some("x86_64"));
    assert!(vm.notes.iter().any(|n| n.contains("Track3Test")));
    let reopened = Image::open_identified(&path, &cache, &job)?;
    assert_eq!(reopened.format, "AFF4");
    assert_eq!(reopened.banners(&job)?, banners);
    Ok(())
}

#[test]
fn aff4_standalone_imagestream_gap_default_zero_and_direct_deflated_member() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();
    let stored = zip::CompressionMethod::Stored;
    let deflated = zip::CompressionMethod::Deflated;

    // 1. Standalone ImageStream (no Map), percent-encoded URN member, Stored bevy with NO .index!
    let stream_urn = "aff4://aaaa-bbbb/linear";
    let mut raw_mem = vec![0x3cu8; 4096];
    let banner = b"Linux version 6.6.0-aff4-linear (gcc)\0";
    raw_mem[0x80..0x80 + banner.len()].copy_from_slice(banner);
    let turtle1 = format!(
        r#"
@prefix aff4: <http://aff4.org/Schema#> .
<{stream_urn}>
    a aff4:ImageStream ;
    aff4:category aff4:memory/physical ;
    aff4:chunkSize 2048 ;
    aff4:chunksPerSegment 4 ;
    aff4:size 4096 .
"#
    );
    let zip1 = write_zip_entries(&[
        ("information.turtle", turtle1.as_bytes(), stored),
        ("aff4%3A%2F%2Faaaa-bbbb/linear/00000000", &raw_mem, stored),
    ]);
    let p1 = dir.path().join("linear.aff4");
    fs::write(&p1, &zip1)?;
    let img1 = Image::open(&p1, &cache, &job)?;
    assert_eq!(img1.format, "AFF4");
    assert_eq!(img1.banners(&job)?.len(), 1);
    let mut got = [0u8; 8];
    img1.read(0x900, &mut got)?;
    assert_eq!(got, [0x3c; 8]);

    // 2. Map with `aff4:mapGapDefaultStream aff4:Zero` + Direct ZIP-Deflated stream member
    let vol2 = "aff4://vol-gap";
    let turtle2 = format!(
        r#"
@prefix aff4: <http://aff4.org/Schema#> .
<{vol2}> a aff4:ZipVolume .
<{vol2}/Mem>
    a aff4:Map ;
    aff4:category aff4:memory/physical ;
    aff4:mapGapDefaultStream aff4:Zero ;
    aff4:size 8192 .
<{vol2}/Mem/flat>
    a aff4:ImageStream ;
    aff4:size 1024 .
"#
    );
    let mut map2 = Vec::new();
    push_aff4_map_entry(&mut map2, 0x1000, 1024, 0, 0);
    let flat_data = vec![0x99u8; 1024];
    let zip2 = write_zip_entries(&[
        ("container.description", vol2.as_bytes(), stored),
        ("information.turtle", turtle2.as_bytes(), deflated),
        ("Mem/idx", format!("{vol2}/Mem/flat\n").as_bytes(), stored),
        ("Mem/map", &map2, stored),
        ("Mem/flat", &flat_data, deflated),
    ]);
    let p2 = dir.path().join("gap_zero.aff4");
    fs::write(&p2, &zip2)?;
    let img2 = Image::open(&p2, &cache, &job)?;
    assert_eq!(img2.format, "AFF4");
    // Gap before 0x1000 and after 0x1400 is explicitly zero-filled per mapGapDefaultStream!
    img2.read(0x0, &mut got)?;
    assert_eq!(got, [0; 8]);
    img2.read(0x1000, &mut got)?;
    assert_eq!(got, [0x99; 8]);
    img2.read(0x1800, &mut got)?;
    assert_eq!(got, [0; 8]);

    // 3. Outer zstd compression wrapping an AFF4 container still works seamlessly
    let zst_path = dir.path().join("wrapped.aff4.zst");
    {
        let mut enc = zstd::stream::write::Encoder::new(fs::File::create(&zst_path)?, 1)?;
        enc.write_all(&zip1)?;
        enc.finish()?;
    }
    let img_zst = Image::open(&zst_path, &cache, &job)?;
    assert_eq!(img_zst.format, "AFF4");
    assert_eq!(img_zst.banners(&job)?.len(), 1);
    Ok(())
}

#[test]
fn aff4_malformed_truncated_corrupt_chunks_and_cancellation() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();
    let stored = zip::CompressionMethod::Stored;

    let vol = "aff4://vol-err";
    let turtle = format!(
        r#"
@prefix aff4: <http://aff4.org/Schema#> .
<{vol}> a aff4:ZipVolume .
<{vol}/PhysicalMemory>
    a aff4:Map ;
    aff4:category aff4:memory/physical ;
    aff4:size 4096 .
<{vol}/data>
    a aff4:ImageStream ;
    aff4:chunkSize 1024 ;
    aff4:chunksInSegment 4 ;
    aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950> ;
    aff4:size 3072 .
"#
    );
    let banner = b"Linux version 6.8.0-aff4-corrupt-ok (gcc)\0";
    let mut good0_plain = vec![0x66u8; 1024];
    good0_plain[64..64 + banner.len()].copy_from_slice(banner);
    good0_plain[1016..1024].copy_from_slice(b"Linux ve");
    let mut good2_plain = vec![0x77u8; 1024];
    good2_plain[0..14].copy_from_slice(b"rsion 9.9.9\0\0\0");
    let good_chunk0 = compress_zlib(&good0_plain);
    let bad_chunk = vec![0xde, 0xad, 0xbe, 0xef, 0x42]; // corrupt zlib
    let good_chunk2 = compress_zlib(&good2_plain);
    let mut bevy_data = Vec::new();
    let mut bevy_idx = Vec::new();
    bevy_idx.extend_from_slice(&0u32.to_le_bytes());
    bevy_data.extend_from_slice(&good_chunk0);
    bevy_idx.extend_from_slice(&(bevy_data.len() as u32).to_le_bytes());
    bevy_data.extend_from_slice(&bad_chunk);
    bevy_idx.extend_from_slice(&(bevy_data.len() as u32).to_le_bytes());
    bevy_data.extend_from_slice(&good_chunk2);

    let mut map_bin = Vec::new();
    push_aff4_map_entry(&mut map_bin, 0, 3072, 0, 0);

    let valid_with_corrupt_chunk = write_zip_entries(&[
        ("information.turtle", turtle.as_bytes(), stored),
        ("container.description", vol.as_bytes(), stored),
        (
            "PhysicalMemory/idx",
            format!("{vol}/data\n").as_bytes(),
            stored,
        ),
        ("PhysicalMemory/map", &map_bin, stored),
        ("data/00000000", &bevy_data, stored),
        ("data/00000000.index", &bevy_idx, stored),
    ]);

    // 1. Corrupt chunk inside Stored bevy: Image::open MUST succeed with fault-tolerant scanning,
    // recover healthy banner in chunk 0, NOT bridge across corrupt chunk 1, and record diagnostics!
    let corrupt_path = dir.path().join("corrupt_chunk.aff4");
    fs::write(&corrupt_path, &valid_with_corrupt_chunk)?;
    let img = Image::open(&corrupt_path, &cache, &job)?;
    assert_eq!(img.format, "AFF4");
    let banners = img.banners(&job)?;
    assert_eq!(banners.len(), 1);
    assert_eq!(banners[0].0, 64);
    assert_eq!(banners[0].1, banner);
    assert!(
        !img.scan_diagnostics().is_empty(),
        "expected corrupt chunk diagnostic from Image::open"
    );
    let mut buf = [0u8; 8];
    img.read(0, &mut buf)?;
    assert_eq!(buf, [0x66; 8]);
    img.read(2048 + 32, &mut buf)?;
    assert_eq!(buf, [0x77; 8]);
    let err = format!("{:#}", img.read(1024, &mut buf).unwrap_err());
    assert!(err.contains("损坏") && err.contains("Zlib"), "{err}");

    // 2. Truncated AFF4 ZIP (missing Central Directory) must be recognized as AFF4 and fail
    // explicitly rather than silently falling back to RAW!
    let trunc_path = dir.path().join("truncated.aff4");
    fs::write(&trunc_path, &valid_with_corrupt_chunk[..120])?;
    let trunc_err = Image::from_file(fs::File::open(&trunc_path)?, "trunc".into())
        .err()
        .expect("truncated AFF4 must error")
        .to_string();
    assert!(trunc_err.contains("AFF4"), "{trunc_err}");

    // 3. Malformed ZIP Stored member whose uncompressed_size != compressed_size must be rejected!
    let mut tampered_stored = valid_with_corrupt_chunk.clone();
    // Locate the Central Directory header ("PK\x01\x02") for "data/00000000" and inflate uncompressed_size.
    let needle = b"data/00000000";
    let mut patched = false;
    for i in 0..tampered_stored.len().saturating_sub(46 + needle.len()) {
        if &tampered_stored[i..i + 4] == b"PK\x01\x02" {
            let name_len =
                u16::from_le_bytes([tampered_stored[i + 28], tampered_stored[i + 29]]) as usize;
            if name_len == needle.len() && &tampered_stored[i + 46..i + 46 + name_len] == needle {
                let comp = u32::from_le_bytes(tampered_stored[i + 20..i + 24].try_into()?);
                tampered_stored[i + 24..i + 28].copy_from_slice(&(comp + 64).to_le_bytes());
                patched = true;
                break;
            }
        }
    }
    assert!(patched, "failed to patch central directory header");
    let bad_stored_path = dir.path().join("bad_stored.aff4");
    fs::write(&bad_stored_path, &tampered_stored)?;
    let bad_stored_err = Image::from_file(fs::File::open(&bad_stored_path)?, "badstored".into())
        .err()
        .expect("mismatched Stored size must error")
        .to_string();
    assert!(bad_stored_err.contains("不一致"), "{bad_stored_err}");

    // 4. Overlapping map entries must fail explicitly
    let mut overlap_map = Vec::new();
    push_aff4_map_entry(&mut overlap_map, 0, 1024, 0, 0);
    push_aff4_map_entry(&mut overlap_map, 512, 1024, 0, 0);
    let overlap_zip = write_zip_entries(&[
        ("information.turtle", turtle.as_bytes(), stored),
        ("container.description", vol.as_bytes(), stored),
        (
            "PhysicalMemory/idx",
            format!("{vol}/data\n").as_bytes(),
            stored,
        ),
        ("PhysicalMemory/map", &overlap_map, stored),
        ("data/00000000", &bevy_data, stored),
        ("data/00000000.index", &bevy_idx, stored),
    ]);
    let overlap_path = dir.path().join("overlap.aff4");
    fs::write(&overlap_path, &overlap_zip)?;
    assert!(Image::from_file(fs::File::open(&overlap_path)?, "overlap".into()).is_err());

    // 5. Truncated / non-28-byte-multiple map must fail explicitly
    let bad_map_zip = write_zip_entries(&[
        ("information.turtle", turtle.as_bytes(), stored),
        ("container.description", vol.as_bytes(), stored),
        (
            "PhysicalMemory/idx",
            format!("{vol}/data\n").as_bytes(),
            stored,
        ),
        ("PhysicalMemory/map", &[0u8; 20], stored),
        ("data/00000000", &bevy_data, stored),
        ("data/00000000.index", &bevy_idx, stored),
    ]);
    let bad_map_path = dir.path().join("bad_map.aff4");
    fs::write(&bad_map_path, &bad_map_zip)?;
    assert!(Image::from_file(fs::File::open(&bad_map_path)?, "badmap".into()).is_err());

    // 6. Job cancellation aborts Aff4::parse immediately
    let cancelled = Job::default();
    cancelled
        .cancel
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let cancel_err = aff4::Aff4::parse(&fs::File::open(&corrupt_path)?, &cancelled)
        .err()
        .unwrap()
        .to_string();
    assert!(
        cancel_err.contains("取消") || cancel_err.contains("cancelled"),
        "{cancel_err}"
    );
    Ok(())
}

#[test]
fn aff4_bevy_radix_17_plus_decimal_and_hex_no_cross_radix_corruption() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();
    let stored = zip::CompressionMethod::Stored;
    let chunk_size = 512usize;
    let bevy_count = 18usize; // covers IDs 0..=17 (exercises 10 vs 0x0a and 16 vs 0x10!)

    for (mode, with_size) in [
        ("decimal", true),
        ("decimal", false),
        ("hex_lower", true),
        ("hex_lower", false),
        ("hex_upper", true),
    ] {
        let vol = format!("aff4://radix-{mode}-{with_size}");
        let size_line = if with_size {
            format!("    aff4:size {} ;\n", bevy_count * chunk_size)
        } else {
            String::new()
        };
        let turtle = format!(
            "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol}> a aff4:ZipVolume .\n\
<{vol}/PhysicalMemory>\n\
    a aff4:ImageStream ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:chunkSize {chunk_size} ;\n\
    aff4:chunksInSegment 1 ;\n\
{size_line}    aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950> .\n"
        );

        let mut owned_entries: Vec<(String, Vec<u8>)> = vec![
            ("container.description".into(), vol.as_bytes().to_vec()),
            ("information.turtle".into(), turtle.as_bytes().to_vec()),
        ];

        for i in 0..bevy_count {
            let mut plain = vec![(i as u8).wrapping_add(1); chunk_size];
            let tag = format!("{mode}_{i:02}");
            plain[0..tag.len()].copy_from_slice(tag.as_bytes());
            let (bdata, bidx) = encode_bevy(
                &[&plain],
                aff4::CompressionCodec::Zlib,
                BevyIndexStyle::U32Offsets,
                None,
            );
            let id_str = match mode {
                "decimal" => format!("{i:08}"),
                "hex_lower" => format!("{i:08x}"),
                "hex_upper" => format!("{i:08X}"),
                _ => unreachable!(),
            };
            owned_entries.push((format!("PhysicalMemory/{id_str}"), bdata));
            owned_entries.push((format!("PhysicalMemory/{id_str}.index"), bidx.unwrap()));
        }

        // For hex_lower, inject a decoy decimal `00000016` to verify zero cross-radix fallback!
        if mode == "hex_lower" {
            let decoy = vec![0xeeu8; chunk_size];
            let (bdata, bidx) = encode_bevy(
                &[&decoy],
                aff4::CompressionCodec::Zlib,
                BevyIndexStyle::U32Offsets,
                None,
            );
            owned_entries.push(("PhysicalMemory/00000016".into(), bdata));
            owned_entries.push(("PhysicalMemory/00000016.index".into(), bidx.unwrap()));
        }

        let refs: Vec<(&str, &[u8], zip::CompressionMethod)> = owned_entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice(), stored))
            .collect();
        let bytes = write_zip_entries(&refs);
        let path = dir.path().join(format!("radix_{mode}_{with_size}.aff4"));
        fs::write(&path, &bytes)?;

        let img = Image::open(&path, &cache, &job)?;
        assert_eq!(img.format, "AFF4");
        assert_eq!(
            img.aff4.as_ref().unwrap().info.logical_size,
            (bevy_count * chunk_size) as u64,
            "{mode} with_size={with_size}"
        );
        // Verify EVERY single bevy (especially #10, #16, #17) reads its own exact payload!
        for i in 0..bevy_count {
            let expected = format!("{mode}_{i:02}");
            let mut got = vec![0u8; expected.len()];
            img.read((i * chunk_size) as u64, &mut got)?;
            assert_eq!(
                got,
                expected.as_bytes(),
                "mode={mode} with_size={with_size} bevy={i}"
            );
        }
    }

    // Conflicting 0000000a and 0000000A in the same stream must fail explicitly
    let vol = "aff4://radix-conflict";
    let turtle = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol}> a aff4:ZipVolume .\n\
<{vol}/Mem> a aff4:ImageStream ; aff4:category aff4:memory/physical ; aff4:chunkSize 512 ; aff4:chunksInSegment 1 .\n"
    );
    let raw = vec![0x11u8; 512];
    let conflict_zip = write_zip_entries(&[
        ("container.description", vol.as_bytes(), stored),
        ("information.turtle", turtle.as_bytes(), stored),
        ("Mem/00000000", &raw, stored),
        ("Mem/0000000a", &raw, stored),
        ("Mem/0000000A", &raw, stored),
    ]);
    let conflict_path = dir.path().join("radix_conflict.aff4");
    fs::write(&conflict_path, &conflict_zip)?;
    assert!(Image::from_file(fs::File::open(&conflict_path)?, "conflict".into()).is_err());
    Ok(())
}

#[test]
fn aff4_chunks_in_segment_and_inferred_bevy_uniformity() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();
    let stored = zip::CompressionMethod::Stored;
    let chunk_size = 512usize;

    let c0 = vec![0x10u8; chunk_size];
    let c1 = vec![0x11u8; chunk_size];
    let c2 = vec![0x20u8; chunk_size];
    let c3 = vec![0x21u8; chunk_size];
    let c4 = vec![0x30u8; chunk_size];

    let (b0, i0) = encode_bevy(
        &[&c0, &c1],
        aff4::CompressionCodec::Zlib,
        BevyIndexStyle::U32Offsets,
        None,
    );
    let (b1, i1) = encode_bevy(
        &[&c2, &c3],
        aff4::CompressionCodec::Zlib,
        BevyIndexStyle::U32Offsets,
        None,
    );
    let (b2, i2) = encode_bevy(
        &[&c4],
        aff4::CompressionCodec::Zlib,
        BevyIndexStyle::U32Offsets,
        None,
    );

    // 1. Standard `aff4:chunksInSegment 2` without `aff4:size` AND without `chunksPerSegment`
    for (tag, cps_prop) in [("declared", "aff4:chunksInSegment 2 ;"), ("inferred", "")] {
        let vol = format!("aff4://cps-{tag}");
        let turtle = format!(
            "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol}> a aff4:ZipVolume .\n\
<{vol}/Mem>\n\
    a aff4:ImageStream ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:chunkSize {chunk_size} ;\n\
    {cps_prop}\n\
    aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950> .\n"
        );
        let bytes = write_zip_entries(&[
            ("container.description", vol.as_bytes(), stored),
            ("information.turtle", turtle.as_bytes(), stored),
            ("Mem/00000000", &b0, stored),
            ("Mem/00000000.index", i0.as_deref().unwrap(), stored),
            ("Mem/00000001", &b1, stored),
            ("Mem/00000001.index", i1.as_deref().unwrap(), stored),
            ("Mem/00000002", &b2, stored),
            ("Mem/00000002.index", i2.as_deref().unwrap(), stored),
        ]);
        let path = dir.path().join(format!("cps_{tag}.aff4"));
        fs::write(&path, &bytes)?;
        let img = Image::open(&path, &cache, &job)?;
        assert_eq!(
            img.aff4.as_ref().unwrap().info.logical_size,
            (5 * chunk_size) as u64
        );
        let mut got = [0u8; 4];
        img.read((4 * chunk_size) as u64, &mut got)?;
        assert_eq!(got, [0x30; 4]);
    }

    // 2. Non-final bevy with wrong chunk count (bevy 0 has 2 chunks, bevy 1 has 1, bevy 2 has 1) -> error!
    let vol_bad = "aff4://cps-bad";
    let turtle_bad = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol_bad}> a aff4:ZipVolume .\n\
<{vol_bad}/Mem>\n\
    a aff4:ImageStream ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:chunkSize {chunk_size} ;\n\
    aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950> .\n"
    );
    let bad_bytes = write_zip_entries(&[
        ("container.description", vol_bad.as_bytes(), stored),
        ("information.turtle", turtle_bad.as_bytes(), stored),
        ("Mem/00000000", &b0, stored),
        ("Mem/00000000.index", i0.as_deref().unwrap(), stored),
        ("Mem/00000001", &b2, stored), // only 1 chunk in non-final bevy!
        ("Mem/00000001.index", i2.as_deref().unwrap(), stored),
        ("Mem/00000002", &b2, stored),
        ("Mem/00000002.index", i2.as_deref().unwrap(), stored),
    ]);
    let bad_path = dir.path().join("cps_bad.aff4");
    fs::write(&bad_path, &bad_bytes)?;
    assert!(Image::from_file(fs::File::open(&bad_path)?, "cpsbad".into()).is_err());

    // 3. Conflicting `chunksInSegment` vs `chunksPerSegment` -> error!
    let turtle_conflict = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol_bad}> a aff4:ZipVolume .\n\
<{vol_bad}/Mem>\n\
    a aff4:ImageStream ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:chunkSize {chunk_size} ;\n\
    aff4:chunksInSegment 2 ;\n\
    aff4:chunksPerSegment 4 ;\n\
    aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950> .\n"
    );
    let conflict_bytes = write_zip_entries(&[
        ("container.description", vol_bad.as_bytes(), stored),
        ("information.turtle", turtle_conflict.as_bytes(), stored),
        ("Mem/00000000", &b0, stored),
        ("Mem/00000000.index", i0.as_deref().unwrap(), stored),
    ]);
    let conflict_path = dir.path().join("cps_conflict.aff4");
    fs::write(&conflict_path, &conflict_bytes)?;
    assert!(Image::from_file(fs::File::open(&conflict_path)?, "cpsconf".into()).is_err());
    Ok(())
}

#[test]
fn aff4_map_dos_limits_and_fast_sparse_zero_scan() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();
    let stored = zip::CompressionMethod::Stored;

    let vol = "aff4://dos-test";
    let mut page_lo = vec![0x41u8; 4096];
    let banner_lo = b"Linux version 6.8.0-before-sparse\0";
    page_lo[0x20..0x20 + banner_lo.len()].copy_from_slice(banner_lo);
    // Place "System" right at the end of page_lo so "System\0" straddles into the sparse zero run!
    page_lo[4090..4096].copy_from_slice(b"System");
    let mut page_hi = vec![0x42u8; 4096];
    let banner_hi = b"Linux version 6.8.0-after-sparse\0";
    page_hi[0x40..0x40 + banner_hi.len()].copy_from_slice(banner_hi);

    // 1. Valid 16 GiB sparse zero gap between page_lo and page_hi:
    // Image::open must finish almost instantaneously (O(1) zero skip) while preserving boundary hits!
    let sparse_len: u64 = 16 * 1024 * 1024 * 1024;
    let hi_addr = 4096u64 + sparse_len;
    let total_size = hi_addr + 4096;
    let turtle_ok = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol}> a aff4:ZipVolume .\n\
<{vol}/PhysicalMemory>\n\
    a aff4:Map ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:size {total_size} .\n\
<{vol}/data>\n\
    a aff4:ImageStream ;\n\
    aff4:size 8192 .\n"
    );
    let mut data_flat = Vec::with_capacity(8192);
    data_flat.extend_from_slice(&page_lo);
    data_flat.extend_from_slice(&page_hi);
    let mut map_ok = Vec::new();
    push_aff4_map_entry(&mut map_ok, 0, 4096, 0, 0);
    push_aff4_map_entry(&mut map_ok, 4096, sparse_len, 0, 1); // 16 GiB aff4:Zero
    push_aff4_map_entry(&mut map_ok, hi_addr, 4096, 4096, 0);
    let idx_text = format!("{vol}/data\nhttp://aff4.org/Schema#Zero\n");
    let ok_bytes = write_zip_entries(&[
        ("container.description", vol.as_bytes(), stored),
        ("information.turtle", turtle_ok.as_bytes(), stored),
        ("PhysicalMemory/idx", idx_text.as_bytes(), stored),
        ("PhysicalMemory/map", &map_ok, stored),
        ("data", &data_flat, stored),
    ]);
    let ok_path = dir.path().join("sparse_16gib.aff4");
    fs::write(&ok_path, &ok_bytes)?;

    let started = std::time::Instant::now();
    let img = Image::open(&ok_path, &cache, &job)?;
    assert!(
        started.elapsed().as_secs() < 5,
        "16 GiB sparse zero AFF4 scan took too long: {:?}",
        started.elapsed()
    );
    let banners = img.banners(&job)?;
    assert_eq!(banners.len(), 2);
    assert_eq!(banners[0].0, 0x20);
    assert_eq!(banners[1].0, hi_addr + 0x40);
    // Boundary needle "System\0" straddling page_lo -> sparse zero run MUST be found!
    let sys_hits = img.scan(b"System\0", &job)?;
    assert_eq!(sys_hits, vec![4090]);

    // 2. Oversized sparse fill (> 64 GiB) via explicit aff4:Zero MUST fail immediately
    let too_big_sparse: u64 = 65 * 1024 * 1024 * 1024;
    let turtle_big_sparse = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol}> a aff4:ZipVolume .\n\
<{vol}/PhysicalMemory>\n\
    a aff4:Map ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:size {} .\n\
<{vol}/data> a aff4:ImageStream ; aff4:size 4096 .\n",
        4096 + too_big_sparse
    );
    let mut map_big_sparse = Vec::new();
    push_aff4_map_entry(&mut map_big_sparse, 0, 4096, 0, 0);
    push_aff4_map_entry(&mut map_big_sparse, 4096, too_big_sparse, 0, 1);
    let big_sparse_bytes = write_zip_entries(&[
        ("container.description", vol.as_bytes(), stored),
        ("information.turtle", turtle_big_sparse.as_bytes(), stored),
        ("PhysicalMemory/idx", idx_text.as_bytes(), stored),
        ("PhysicalMemory/map", &map_big_sparse, stored),
        ("data", &page_lo, stored),
    ]);
    let big_sparse_path = dir.path().join("dos_sparse.aff4");
    fs::write(&big_sparse_path, &big_sparse_bytes)?;
    let err_sparse = Image::from_file(fs::File::open(&big_sparse_path)?, "dossparse".into())
        .err()
        .expect("oversized sparse fill must error")
        .to_string();
    assert!(err_sparse.contains("稀疏填充"), "{err_sparse}");

    // 3. Oversized logical size (> 256 TiB) MUST fail immediately
    let huge_size: u64 = 1u64 << 50;
    let turtle_huge = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol}> a aff4:ZipVolume .\n\
<{vol}/PhysicalMemory>\n\
    a aff4:Map ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:mapGapDefaultStream aff4:Zero ;\n\
    aff4:size {huge_size} .\n\
<{vol}/data> a aff4:ImageStream ; aff4:size 4096 .\n"
    );
    let mut map_tiny = Vec::new();
    push_aff4_map_entry(&mut map_tiny, 0, 4096, 0, 0);
    let huge_bytes = write_zip_entries(&[
        ("container.description", vol.as_bytes(), stored),
        ("information.turtle", turtle_huge.as_bytes(), stored),
        (
            "PhysicalMemory/idx",
            format!("{vol}/data\n").as_bytes(),
            stored,
        ),
        ("PhysicalMemory/map", &map_tiny, stored),
        ("data", &page_lo, stored),
    ]);
    let huge_path = dir.path().join("dos_huge.aff4");
    fs::write(&huge_path, &huge_bytes)?;
    assert!(Image::from_file(fs::File::open(&huge_path)?, "doshuge".into()).is_err());
    Ok(())
}

#[test]
fn aff4_map_selected_via_data_stream_with_bom_base_and_escaped_category() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path().join("cache");
    fs::create_dir_all(&cache)?;
    let job = Job::default();
    let stored = zip::CompressionMethod::Stored;

    let vol = "aff4://vol-ds-map";
    // Include UTF-8 BOM, @base without trailing slash, PN_LOCAL_ESC `memory\/physical`,
    // standalone top-level `[ ... ] .`, and a secondary "Pagefile" Map to confirm the
    // opaque UUID Map referenced via `aff4:dataStream` gets score 100 and wins!
    let turtle = format!(
        "\u{feff}@prefix aff4: <http://aff4.org/Schema#> .\n\
@base <{vol}> .\n\
[ a aff4:Note ; aff4:comment \"top-level blank\" ] .\n\
<{vol}> a aff4:ZipVolume .\n\
<ImageWrapper>\n\
    a aff4:Image ;\n\
    aff4:category aff4:memory\\/physical ;\n\
    aff4:dataStream <urn-map-opaque> .\n\
<urn-map-opaque>\n\
    a aff4:Map ;\n\
    aff4:size 4096 .\n\
<Pagefile>\n\
    a aff4:Map ;\n\
    aff4:size 4096 .\n\
<ram_raw> a aff4:ImageStream ; aff4:size 4096 .\n\
<pagefile_raw> a aff4:ImageStream ; aff4:size 4096 .\n"
    );
    let mut ram_bytes = vec![0x22u8; 4096];
    let banner = b"Linux version 6.8.0-datastream-map\0";
    ram_bytes[0x10..0x10 + banner.len()].copy_from_slice(banner);
    let pf_bytes = vec![0x99u8; 4096];
    let mut map_bin = Vec::new();
    push_aff4_map_entry(&mut map_bin, 0, 4096, 0, 0);

    let zip_bytes = write_zip_entries(&[
        ("container.description", vol.as_bytes(), stored),
        ("information.turtle", turtle.as_bytes(), stored),
        (
            "urn-map-opaque/idx",
            format!("{vol}/ram_raw\n").as_bytes(),
            stored,
        ),
        ("urn-map-opaque/map", &map_bin, stored),
        (
            "Pagefile/idx",
            format!("{vol}/pagefile_raw\n").as_bytes(),
            stored,
        ),
        ("Pagefile/map", &map_bin, stored),
        ("ram_raw", &ram_bytes, stored),
        ("pagefile_raw", &pf_bytes, stored),
    ]);
    let path = dir.path().join("datastream_map.aff4");
    fs::write(&path, &zip_bytes)?;

    let img = Image::open(&path, &cache, &job)?;
    assert_eq!(img.format, "AFF4");
    assert_eq!(
        img.aff4.as_ref().unwrap().info.primary_stream_urn,
        format!("{vol}/urn-map-opaque")
    );
    let mut got = [0u8; 4];
    img.read(0, &mut got)?;
    assert_eq!(got, [0x22; 4]);
    assert_eq!(img.banners(&job)?.len(), 1);
    Ok(())
}

#[test]
fn corrupt_kdump_and_aff4_propagate_partial_diagnostics_and_never_poison_caches()
-> anyhow::Result<()> {
    use crate::{
        linux::{Outcome, Request, Session, banner_result},
        plugin::Plugin,
    };

    let dir = tempfile::tempdir()?;
    let sym_dir = dir.path().join("symbols");
    fs::create_dir_all(&sym_dir)?;
    let job = Job::default();
    let stored = zip::CompressionMethod::Stored;

    let banner = b"Linux version 6.8.0-fault-propagation (gcc)\0";
    let mut page0 = vec![0x41u8; 4096];
    page0[0x80..0x80 + banner.len()].copy_from_slice(banner);

    // 1. corrupt_page.kdump: healthy PFN 0 + corrupt zlib PFN 1
    let corrupt_kdump = build_kdump(&KdumpBuildOpts {
        version: 6,
        abi: TestKdumpAbi::X86_64,
        block_size: 4096,
        status: kdump::DUMP_DH_COMPRESSED_ZLIB,
        dump_level: 0,
        max_mapnr: 2,
        split_range: None,
        phys_base: 0,
        vmcoreinfo: None,
        elf_notes: None,
        pages: vec![
            KdumpPageSpec {
                pfn: 0,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
                payload: compress_zlib(&page0),
                override_offset: None,
            },
            KdumpPageSpec {
                pfn: 1,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
                payload: vec![0xde, 0xad, 0xbe, 0xef, 0x11, 0x22],
                override_offset: None,
            },
        ],
    });
    let corrupt_kdump_path = dir.path().join("corrupt_page.kdump");
    fs::write(&corrupt_kdump_path, &corrupt_kdump)?;

    // 2. corrupt_chunk.aff4: healthy chunk 0 + corrupt zlib chunk 1
    let vol_corrupt = "aff4://vol-corrupt-cache";
    let turtle_corrupt = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol_corrupt}> a aff4:ZipVolume .\n\
<{vol_corrupt}/PhysicalMemory>\n\
    a aff4:Map ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:size 8192 .\n\
<{vol_corrupt}/PhysicalMemory/data>\n\
    a aff4:ImageStream ;\n\
    aff4:chunkSize 4096 ;\n\
    aff4:chunksInSegment 4 ;\n\
    aff4:compressionMethod <http://www.ietf.org/rfc/rfc1950.txt> ;\n\
    aff4:size 8192 .\n"
    );
    let c0 = compress_zlib(&page0);
    let c1 = vec![0x78, 0x9c, 0xff, 0x00, 0xde, 0xad];
    let mut bevy_data = Vec::new();
    let mut bevy_idx = Vec::new();
    bevy_idx.extend_from_slice(&0u64.to_le_bytes());
    bevy_idx.extend_from_slice(&(c0.len() as u32).to_le_bytes());
    bevy_data.extend_from_slice(&c0);
    bevy_idx.extend_from_slice(&(bevy_data.len() as u64).to_le_bytes());
    bevy_idx.extend_from_slice(&(c1.len() as u32).to_le_bytes());
    bevy_data.extend_from_slice(&c1);
    let mut map_8k = Vec::new();
    push_aff4_map_entry(&mut map_8k, 0, 8192, 0, 0);
    let corrupt_aff4 = write_zip_entries(&[
        ("container.description", vol_corrupt.as_bytes(), stored),
        ("information.turtle", turtle_corrupt.as_bytes(), stored),
        (
            "PhysicalMemory/idx",
            format!("{vol_corrupt}/PhysicalMemory/data\n").as_bytes(),
            stored,
        ),
        ("PhysicalMemory/map", &map_8k, stored),
        ("PhysicalMemory/data/00000000", &bevy_data, stored),
        ("PhysicalMemory/data/00000000.index", &bevy_idx, stored),
    ]);
    let corrupt_aff4_path = dir.path().join("corrupt_chunk.aff4");
    fs::write(&corrupt_aff4_path, &corrupt_aff4)?;

    let count_files_with_suffix = |root: &std::path::Path, suffix: &str| -> usize {
        fs::read_dir(root)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(suffix))
            .count()
    };

    for (label, path) in [
        ("corrupt_kdump", &corrupt_kdump_path),
        ("corrupt_aff4", &corrupt_aff4_path),
    ] {
        let cache = dir.path().join(format!("cache_{label}"));
        fs::create_dir_all(&cache)?;

        // Direct Image::open + banner_result
        let img = Image::open(path, &cache, &job)?;
        assert!(img.has_scan_faults(), "{label}: expected scan faults");
        assert_eq!(
            count_files_with_suffix(&cache.join("identification"), ".json"),
            0,
            "{label}: corrupt image must NOT persist identification manifest"
        );
        let direct_res = banner_result(&img, &job)?;
        assert!(
            !direct_res.complete,
            "{label}: banner_result must be partial"
        );
        assert!(
            !direct_res.diagnostics.is_empty(),
            "{label}: banner_result must carry scan fault diagnostics"
        );
        assert_eq!(
            direct_res.rows.len(),
            1,
            "{label}: healthy banner recovered"
        );
        let _ = img.windows_candidates(&job)?;
        assert_eq!(
            count_files_with_suffix(&cache.join("identification"), ".json"),
            0,
            "{label}: windows_candidates must NOT persist identification manifest on faulty image"
        );

        // Session::analyze(Plugin::Banners, use_cache: true) — first run
        let req = Request {
            image: path,
            symbols: &sym_dir,
            choice: None,
            plugin: Plugin::Banners,
            cache: &cache,
            use_cache: true,
            network: false,
        };
        let mut session1 = Session::default();
        let Outcome::Ready(res1) = session1.analyze(&req, &job)? else {
            panic!("{label}: expected Ready outcome");
        };
        assert!(!res1.complete, "{label}: session1 result must be partial");
        assert!(
            !res1.diagnostics.is_empty(),
            "{label}: session1 diagnostics"
        );
        assert_eq!(res1.rows.len(), 1);
        assert_eq!(
            count_files_with_suffix(&cache, ".result.json"),
            0,
            "{label}: partial banners result must NEVER write *.result.json"
        );
        assert_eq!(
            count_files_with_suffix(&cache, ".partial.json"),
            1,
            "{label}: partial banners result should persist to *.partial.json"
        );
        assert_eq!(
            count_files_with_suffix(&cache.join("identification"), ".json"),
            0,
            "{label}: identification manifest must stay absent after session1"
        );

        // Second open via open_identified + fresh Session: warnings must NOT disappear!
        let reopened = Image::open_identified(path, &cache, &job)?;
        assert!(
            reopened.has_scan_faults() && !reopened.scan_diagnostics().is_empty(),
            "{label}: open_identified must not lose corrupt scan warnings"
        );
        let mut session2 = Session::default();
        let Outcome::Ready(res2) = session2.analyze(&req, &job)? else {
            panic!("{label}: expected Ready outcome on session2");
        };
        assert!(!res2.complete, "{label}: session2 must stay partial");
        assert!(
            !res2.diagnostics.is_empty(),
            "{label}: session2 must preserve diagnostics"
        );
        assert_eq!(
            count_files_with_suffix(&cache, ".result.json"),
            0,
            "{label}: *.result.json must still not exist after session2"
        );
    }

    // 3. Incomplete kdump with unwritten_pages > 0 & AFF4 with aff4:Unknown unreadable_ranges > 0
    //    must ALSO mark Results complete == false and never write *.result.json!
    let inc_kdump = build_kdump(&KdumpBuildOpts {
        version: 6,
        abi: TestKdumpAbi::X86_64,
        block_size: 4096,
        status: kdump::DUMP_DH_COMPRESSED_ZLIB | kdump::DUMP_DH_COMPRESSED_INCOMPLETE,
        dump_level: 0,
        max_mapnr: 2,
        split_range: None,
        phys_base: 0,
        vmcoreinfo: None,
        elf_notes: None,
        pages: vec![
            KdumpPageSpec {
                pfn: 0,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
                payload: compress_zlib(&page0),
                override_offset: None,
            },
            KdumpPageSpec {
                pfn: 1,
                in_bitmap1: true,
                in_bitmap2: true,
                flags: 0,
                payload: Vec::new(),
                override_offset: Some(0), // unwritten page
            },
        ],
    });
    let inc_kdump_path = dir.path().join("incomplete_unwritten.kdump");
    fs::write(&inc_kdump_path, &inc_kdump)?;

    let vol_unreadable = "aff4://vol-unreadable-cache";
    let turtle_unreadable = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol_unreadable}> a aff4:ZipVolume .\n\
<{vol_unreadable}/PhysicalMemory>\n\
    a aff4:Map ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:size 8192 .\n\
<{vol_unreadable}/data> a aff4:ImageStream ; aff4:size 4096 .\n"
    );
    let mut map_unreadable = Vec::new();
    push_aff4_map_entry(&mut map_unreadable, 0, 4096, 0, 0);
    push_aff4_map_entry(&mut map_unreadable, 4096, 4096, 0, 1); // target 1 = aff4:Unknown
    let unreadable_aff4 = write_zip_entries(&[
        ("container.description", vol_unreadable.as_bytes(), stored),
        ("information.turtle", turtle_unreadable.as_bytes(), stored),
        (
            "PhysicalMemory/idx",
            format!("{vol_unreadable}/data\nhttp://aff4.org/Schema#UnknownData\n").as_bytes(),
            stored,
        ),
        ("PhysicalMemory/map", &map_unreadable, stored),
        ("data", &page0, stored),
    ]);
    let unreadable_aff4_path = dir.path().join("unreadable_range.aff4");
    fs::write(&unreadable_aff4_path, &unreadable_aff4)?;

    for (label, path, expected_diag) in [
        (
            "incomplete_kdump",
            &inc_kdump_path,
            "DUMP_DH_COMPRESSED_INCOMPLETE",
        ),
        (
            "unreadable_aff4",
            &unreadable_aff4_path,
            "UnknownData/UnreadableData",
        ),
    ] {
        let cache = dir.path().join(format!("cache_{label}"));
        fs::create_dir_all(&cache)?;
        let req = Request {
            image: path,
            symbols: &sym_dir,
            choice: None,
            plugin: Plugin::Banners,
            cache: &cache,
            use_cache: true,
            network: false,
        };
        let mut session = Session::default();
        let Outcome::Ready(res) = session.analyze(&req, &job)? else {
            panic!("{label}: expected Ready");
        };
        assert!(!res.complete, "{label}: must be partial");
        assert!(
            res.diagnostics.iter().any(|d| d.contains(expected_diag)),
            "{label}: missing expected diagnostic '{expected_diag}' in {:?}",
            res.diagnostics
        );
        assert_eq!(count_files_with_suffix(&cache, ".result.json"), 0);
        assert_eq!(count_files_with_suffix(&cache, ".partial.json"), 1);
    }
    Ok(())
}

#[test]
fn aff4_unindexed_stored_bevy_validation_and_standalone_size_limit() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let job = Job::default();
    let stored = zip::CompressionMethod::Stored;

    let build_stored_stream =
        |vol: &str, size_line: &str, cps_line: &str, bevies: &[(&str, &[u8])]| -> Vec<u8> {
            let turtle = format!(
                "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol}> a aff4:ZipVolume .\n\
<{vol}/PhysicalMemory>\n\
    a aff4:ImageStream ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:chunkSize 4096 ;\n\
    {cps_line}\n\
    aff4:compressionMethod <https://aff4.org/Schema#Stored> \
    {size_line} .\n"
            );
            let mut entries: Vec<(String, Vec<u8>)> = vec![
                ("container.description".into(), vol.as_bytes().to_vec()),
                ("information.turtle".into(), turtle.into_bytes()),
            ];
            for (name, data) in bevies {
                entries.push((format!("PhysicalMemory/{name}"), data.to_vec()));
            }
            let refs: Vec<(&str, &[u8], zip::CompressionMethod)> = entries
                .iter()
                .map(|(n, b)| (n.as_str(), b.as_slice(), stored))
                .collect();
            write_zip_entries(&refs)
        };

    // 1. 0-byte unindexed Stored bevy with declared aff4:size (small or 16 TiB) MUST be rejected!
    for (name, declared) in [("zero_8k.aff4", 8192u64), ("zero_16t.aff4", 16u64 << 40)] {
        let bytes = build_stored_stream(
            "aff4://vol-zero-bevy",
            &format!("; aff4:size {declared}"),
            "aff4:chunksInSegment 1024 ;",
            &[("00000000", &[])],
        );
        let path = dir.path().join(name);
        fs::write(&path, &bytes)?;
        let err = aff4::Aff4::parse(&fs::File::open(&path)?, &job)
            .err()
            .expect("0-byte Stored bevy must fail");
        assert!(
            format!("{err:#}").contains("为空") || format!("{err:#}").contains("超限"),
            "{name}: unexpected err: {err:#}"
        );
    }

    // 2. Truncated unindexed Stored bevy with declared aff4:size MUST be rejected!
    let trunc_bytes = build_stored_stream(
        "aff4://vol-trunc-bevy",
        "; aff4:size 4096",
        "aff4:chunksInSegment 4 ;",
        &[("00000000", &vec![0xaa; 4095])],
    );
    let trunc_path = dir.path().join("trunc_stored.aff4");
    fs::write(&trunc_path, &trunc_bytes)?;
    let err = aff4::Aff4::parse(&fs::File::open(&trunc_path)?, &job)
        .err()
        .expect("truncated Stored bevy must fail");
    assert!(format!("{err:#}").contains("预期字节数"), "{err:#}");

    // 3. Declared aff4:size == None with non-final unindexed Stored bevy shorter than
    //    chunksInSegment * chunkSize (4097 bytes = 2 chunks via div_ceil, but < 8192) MUST fail!
    let bad_nonfinal = build_stored_stream(
        "aff4://vol-nonfinal-short",
        "",
        "aff4:chunksInSegment 2 ;",
        &[
            ("00000000", &vec![0x11; 4097]),
            ("00000001", &vec![0x22; 4096]),
        ],
    );
    let bad_nonfinal_path = dir.path().join("nonfinal_short_stored.aff4");
    fs::write(&bad_nonfinal_path, &bad_nonfinal)?;
    let err = aff4::Aff4::parse(&fs::File::open(&bad_nonfinal_path)?, &job)
        .err()
        .expect("short non-final Stored bevy without aff4:size must fail");
    assert!(
        format!("{err:#}").contains("chunksInSegment*chunkSize"),
        "{err:#}"
    );

    // 4. Standalone ImageStream exceeding MAX_MAP_LOGICAL_END (256 TiB) MUST be rejected!
    let over_limit = (1u64 << 48) + 4096;
    let huge_stream = build_stored_stream(
        "aff4://vol-huge-standalone",
        &format!("; aff4:size {over_limit}"),
        "aff4:chunksInSegment 1048576 ;",
        &[("00000000", &vec![0x33; 4096])],
    );
    let huge_path = dir.path().join("huge_standalone.aff4");
    fs::write(&huge_path, &huge_stream)?;
    let err = aff4::Aff4::parse(&fs::File::open(&huge_path)?, &job)
        .err()
        .expect("standalone ImageStream > 256 TiB must fail");
    assert!(format!("{err:#}").contains("超过上限"), "{err:#}");

    // 5. Valid exact-sized (5000 B) and final-chunk-padded (8192 B for size=5000) unindexed
    //    Stored bevies MUST succeed and read exact bytes!
    let mut payload_exact = vec![0x55u8; 5000];
    payload_exact[4992..5000].copy_from_slice(b"ENDEXACT");
    let exact_bytes = build_stored_stream(
        "aff4://vol-valid-exact",
        "; aff4:size 5000",
        "aff4:chunksInSegment 4 ;",
        &[("00000000", &payload_exact)],
    );
    let exact_path = dir.path().join("valid_exact_stored.aff4");
    fs::write(&exact_path, &exact_bytes)?;
    let exact_img = Image::from_file(fs::File::open(&exact_path)?, "validexact".into())?;
    let mut tail = [0u8; 8];
    exact_img.read(4992, &mut tail)?;
    assert_eq!(&tail, b"ENDEXACT");

    let mut payload_padded = vec![0u8; 8192];
    payload_padded[..5000].copy_from_slice(&payload_exact);
    let padded_bytes = build_stored_stream(
        "aff4://vol-valid-padded",
        "; aff4:size 5000",
        "aff4:chunksInSegment 4 ;",
        &[("00000000", &payload_padded)],
    );
    let padded_path = dir.path().join("valid_padded_stored.aff4");
    fs::write(&padded_path, &padded_bytes)?;
    let padded_img = Image::from_file(fs::File::open(&padded_path)?, "validpadded".into())?;
    let mut tail2 = [0u8; 8];
    padded_img.read(4992, &mut tail2)?;
    assert_eq!(&tail2, b"ENDEXACT");
    Ok(())
}

#[test]
fn aff4_map_stream_amplification_limit() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let job = Job::default();
    let stored = zip::CompressionMethod::Stored;
    let vol = "aff4://vol-map-amp";
    let backing = vec![0xab; 4096];

    let build_repeated_map = |repeats: u64| -> Vec<u8> {
        let total = repeats * 4096;
        let turtle = format!(
            "@prefix aff4: <http://aff4.org/Schema#> .\n\
<{vol}> a aff4:ZipVolume .\n\
<{vol}/PhysicalMemory>\n\
    a aff4:Map ;\n\
    aff4:category aff4:memory/physical ;\n\
    aff4:size {total} .\n\
<{vol}/data> a aff4:ImageStream ; aff4:size 4096 .\n"
        );
        let mut map_bin = Vec::new();
        for i in 0..repeats {
            push_aff4_map_entry(&mut map_bin, i * 4096, 4096, 0, 0);
        }
        write_zip_entries(&[
            ("container.description", vol.as_bytes(), stored),
            ("information.turtle", turtle.as_bytes(), stored),
            (
                "PhysicalMemory/idx",
                format!("{vol}/data\n").as_bytes(),
                stored,
            ),
            ("PhysicalMemory/map", &map_bin, stored),
            ("data", &backing, stored),
        ])
    };

    // 4x duplication (<= 8x limit) succeeds
    let ok_path = dir.path().join("amp_ok.aff4");
    fs::write(&ok_path, build_repeated_map(4))?;
    let img = Image::from_file(fs::File::open(&ok_path)?, "ampok".into())?;
    let mut got = [0u8; 8];
    img.read(3 * 4096, &mut got)?;
    assert_eq!(got, [0xab; 8]);

    // 9x duplication (> 8x limit) MUST be rejected by Aff4::parse
    let bad_path = dir.path().join("amp_bomb.aff4");
    fs::write(&bad_path, build_repeated_map(9))?;
    let err = aff4::Aff4::parse(&fs::File::open(&bad_path)?, &job)
        .err()
        .expect("9x map stream amplification must be rejected");
    assert!(format!("{err:#}").contains("放大上限"), "{err:#}");
    Ok(())
}

#[test]
fn scan_fault_counter_above_256_and_total_loss_circuit_breaker() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let job = Job::default();

    // Case A: 1 healthy banner page + 300 corrupt zlib pages (> 256 diagnostic sample cap)
    let banner = b"Linux version 6.8.0-many-faults (gcc)\0";
    let mut good_p0 = vec![0x33u8; 4096];
    good_p0[0x40..0x40 + banner.len()].copy_from_slice(banner);
    let mut pages_300 = Vec::with_capacity(301);
    pages_300.push(KdumpPageSpec {
        pfn: 0,
        in_bitmap1: true,
        in_bitmap2: true,
        flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
        payload: compress_zlib(&good_p0),
        override_offset: None,
    });
    for pfn in 1..=300u64 {
        pages_300.push(KdumpPageSpec {
            pfn,
            in_bitmap1: true,
            in_bitmap2: true,
            flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
            payload: vec![0xde, 0xad, 0xbe, 0xef, (pfn & 0xff) as u8],
            override_offset: None,
        });
    }
    let kdump_300 = build_kdump(&KdumpBuildOpts {
        version: 6,
        abi: TestKdumpAbi::X86_64,
        block_size: 4096,
        status: kdump::DUMP_DH_COMPRESSED_ZLIB,
        dump_level: 0,
        max_mapnr: 301,
        split_range: None,
        phys_base: 0,
        vmcoreinfo: None,
        elf_notes: None,
        pages: pages_300,
    });
    let cache_a = dir.path().join("cache_300");
    fs::create_dir_all(&cache_a)?;
    let path_a = dir.path().join("corrupt_300.kdump");
    fs::write(&path_a, &kdump_300)?;
    let img_a = Image::open(&path_a, &cache_a, &job)?;
    assert_eq!(img_a.banners(&job)?.len(), 1);
    assert_eq!(img_a.scan_skipped_units(), 300);
    let diags_a = img_a.scan_diagnostics();
    assert_eq!(diags_a.len(), 257, "1 total summary + 256 samples");
    assert!(
        diags_a[0].contains("300") && diags_a[0].contains("256"),
        "{}",
        diags_a[0]
    );
    assert!(
        img_a
            .vm_metadata
            .as_ref()
            .unwrap()
            .notes
            .iter()
            .any(|n| n.contains("跳过 300 处")),
        "vm_metadata.notes must report exact 300 skipped units: {:?}",
        img_a.vm_metadata.as_ref().unwrap().notes
    );
    let res_a = crate::linux::banner_result(&img_a, &job)?;
    assert!(!res_a.complete);
    assert!(res_a.diagnostics.iter().any(|d| d.contains("300")));

    // Case B: 1200 corrupt zlib pages with 0 healthy pages -> total-loss circuit breaker at 1024
    let mut pages_all_bad = Vec::with_capacity(1200);
    for pfn in 0..1200u64 {
        pages_all_bad.push(KdumpPageSpec {
            pfn,
            in_bitmap1: true,
            in_bitmap2: true,
            flags: kdump::DUMP_DH_COMPRESSED_ZLIB,
            payload: vec![0xba, 0xad, 0xf0, 0x0d, (pfn & 0xff) as u8],
            override_offset: None,
        });
    }
    let kdump_all_bad = build_kdump(&KdumpBuildOpts {
        version: 6,
        abi: TestKdumpAbi::X86_64,
        block_size: 4096,
        status: kdump::DUMP_DH_COMPRESSED_ZLIB,
        dump_level: 0,
        max_mapnr: 1200,
        split_range: None,
        phys_base: 0,
        vmcoreinfo: None,
        elf_notes: None,
        pages: pages_all_bad,
    });
    let cache_b = dir.path().join("cache_all_bad");
    fs::create_dir_all(&cache_b)?;
    let path_b = dir.path().join("all_corrupt_1200.kdump");
    fs::write(&path_b, &kdump_all_bad)?;
    let img_b = Image::open(&path_b, &cache_b, &job)?;
    assert_eq!(img_b.banners(&job)?.len(), 0);
    assert_eq!(
        img_b.scan_skipped_units(),
        1024,
        "total-loss circuit breaker should trip at 1024 skipped units"
    );
    assert!(
        img_b
            .scan_diagnostics()
            .iter()
            .any(|d| d.contains("全损熔断")),
        "{:?}",
        img_b.scan_diagnostics().first()
    );
    let res_b = crate::linux::banner_result(&img_b, &job)?;
    assert!(!res_b.complete);
    assert!(res_b.diagnostics.iter().any(|d| d.contains("全损熔断")));
    Ok(())
}
