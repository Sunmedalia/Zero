//! VMCOREINFO notes from captured memory or an ELF PT_NOTE.
//!
//! Only notes whose `OSRELEASE` equals the image banner's release are read, and
//! the caller accepts one only after every exported `SYMBOL()` it shares with
//! the decoded kallsyms agrees exactly. The note is text the kernel formats
//! itself: `KEY=value` lines, hex for addresses and decimal for numbers.
use crate::{Job, image::Image};
use anyhow::Result;
use std::collections::BTreeMap;

/// The kernel allocates one page for the note text.
const MAX_NOTE: usize = 4096;
pub(crate) const ANCHOR: &[u8] = b"OSRELEASE=";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Physical(u64),
    ElfPtNote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Vmcoreinfo {
    pub source: Source,
    pub kernel_offset: Option<u64>,
    pub build_id: Option<String>,
    pub symbols: BTreeMap<String, u64>,
    pub numbers: BTreeMap<String, i64>,
}

impl Vmcoreinfo {
    /// Whether `NUMBER(pgtable_l5_enabled)` explicitly reports 5-level paging (LA57).
    pub(crate) fn pgtable_l5_enabled(&self) -> Option<bool> {
        match self.numbers.get("pgtable_l5_enabled").copied() {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        }
    }
}

fn parse_build_id(value: &str) -> Option<String> {
    super::build_id::normalize_build_id(value).ok()
}

pub(crate) fn parse_text(text: &str, release: &str, source: Source) -> Option<Vmcoreinfo> {
    parse(text, release, source)
}

fn parse(text: &str, release: &str, source: Source) -> Option<Vmcoreinfo> {
    let mut lines = text.lines();
    if lines.next()?.strip_prefix("OSRELEASE=")? != release {
        return None;
    }
    let mut info = Vmcoreinfo {
        source,
        kernel_offset: None,
        build_id: None,
        symbols: BTreeMap::new(),
        numbers: BTreeMap::new(),
    };
    let mut seen = BTreeMap::new();
    for line in lines {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if (key == "OSRELEASE"
            || key == "KERNELOFFSET"
            || key == "BUILD-ID"
            || key.starts_with("SYMBOL(")
            || key.starts_with("NUMBER("))
            && seen.insert(key, value).is_some_and(|previous| {
                if key == "BUILD-ID" {
                    !previous.eq_ignore_ascii_case(value)
                } else {
                    previous != value
                }
            })
        {
            return None;
        }
        if key == "OSRELEASE" && value != release {
            return None;
        }
        if key == "KERNELOFFSET" {
            info.kernel_offset = Some(u64::from_str_radix(value, 16).ok()?);
        } else if key == "BUILD-ID" {
            let normalized = parse_build_id(value)?;
            if info
                .build_id
                .as_deref()
                .is_some_and(|prev| prev != normalized)
            {
                return None;
            }
            info.build_id = Some(normalized);
        } else if let Some(name) = key
            .strip_prefix("SYMBOL(")
            .and_then(|k| k.strip_suffix(')'))
        {
            info.symbols
                .insert(name.to_owned(), u64::from_str_radix(value, 16).ok()?);
        } else if let Some(name) = key
            .strip_prefix("NUMBER(")
            .and_then(|k| k.strip_suffix(')'))
        {
            // Most numbers are decimal; a few (VMALLOC_START) are printed as hex.
            let number = match value.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok().map(u64::cast_signed),
                None => value.parse().ok(),
            };
            if let Some(number) = number {
                info.numbers.insert(name.to_owned(), number);
            }
        }
    }
    Some(info)
}

/// Distinct notes in captured memory, followed by the ELF note if present.
pub(crate) fn find(image: &Image, release: &str, job: &Job) -> Result<Vec<Vmcoreinfo>> {
    let mut out: Vec<Vmcoreinfo> = Vec::new();
    for hit in image.scan(ANCHOR, job)? {
        job.check()?;
        let Some((_, end)) = super::image_kallsyms::run(image, hit) else {
            continue;
        };
        let length = usize::try_from((end - hit).min(u64::try_from(MAX_NOTE)?))?;
        let mut bytes = vec![0; length];
        image.read(hit, &mut bytes)?;
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        let Some(text) = bytes.get(..end).and_then(|b| std::str::from_utf8(b).ok()) else {
            continue;
        };
        // A clipped final line cannot establish a complete address or offset.
        let text = if end == bytes.len() {
            text.rfind('\n')
                .and_then(|at| text.get(..=at))
                .unwrap_or("")
        } else {
            text
        };
        if let Some(info) = parse(text, release, Source::Physical(hit))
            && !out.iter().any(|o| {
                o.kernel_offset == info.kernel_offset
                    && o.build_id == info.build_id
                    && o.symbols == info.symbols
                    && o.numbers == info.numbers
            })
        {
            out.push(info);
        }
    }
    if let Some(text) = image
        .vm_metadata
        .as_ref()
        .and_then(|meta| meta.vmcoreinfo.as_deref())
        && let Some(info) = parse(text, release, Source::ElfPtNote)
    {
        out.push(info);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_matching_release_and_exact_fields() {
        let text = "OSRELEASE=6.12.74+deb13+1-cloud-amd64\nPAGESIZE=4096\nSYMBOL(init_top_pgt)=ffffffffae622000\nNUMBER(phys_base)=-304087040\nNUMBER(pgtable_l5_enabled)=0\nKERNELOFFSET=2ba00000\n";
        let info = parse(
            text,
            "6.12.74+deb13+1-cloud-amd64",
            Source::Physical(0x1000),
        )
        .unwrap();
        assert_eq!(info.kernel_offset, Some(0x2ba0_0000));
        assert_eq!(info.symbols["init_top_pgt"], 0xffff_ffff_ae62_2000);
        assert_eq!(info.numbers["phys_base"], -304_087_040);
        assert_eq!(info.pgtable_l5_enabled(), Some(false));
        assert!(parse(text, "6.12.74", Source::Physical(0)).is_none());
        let with_build_id = parse(
            "OSRELEASE=6.12.0\nBUILD-ID=AABBCCDD11223344556677889900AABBCCDDEEFF\nNUMBER(pgtable_l5_enabled)=1\n",
            "6.12.0",
            Source::Physical(0),
        )
        .unwrap();
        assert_eq!(
            with_build_id.build_id.as_deref(),
            Some("aabbccdd11223344556677889900aabbccddeeff")
        );
        assert_eq!(with_build_id.pgtable_l5_enabled(), Some(true));
        // Duplicate BUILD-ID differing only in case is accepted; conflicting or malformed is rejected.
        assert!(
            parse(
                "OSRELEASE=x\nBUILD-ID=0102030405060708\nBUILD-ID=0102030405060708\n",
                "x",
                Source::Physical(0)
            )
            .is_some()
        );
        assert!(
            parse(
                "OSRELEASE=x\nBUILD-ID=0102030405060708\nBUILD-ID=1102030405060708\n",
                "x",
                Source::Physical(0)
            )
            .is_none()
        );
        assert!(parse("OSRELEASE=x\nBUILD-ID=nothex!!\n", "x", Source::Physical(0)).is_none());
        let hex = parse(
            "OSRELEASE=x\nNUMBER(VMALLOC_START)=0xffffcdff00000000\n",
            "x",
            Source::Physical(0),
        )
        .unwrap();
        assert_eq!(
            hex.numbers["VMALLOC_START"].cast_unsigned(),
            0xffff_cdff_0000_0000
        );
        assert!(parse("OSRELEASE=x\nKERNELOFFSET=zz\n", "x", Source::Physical(0)).is_none());
    }

    #[test]
    fn find_includes_container_vmcoreinfo_note_when_ram_lacks_one() {
        let mut img = Image::from_file(tempfile::tempfile().unwrap(), "empty".into())
            .unwrap_or_else(|_| {
                let mut file = tempfile::tempfile().unwrap();
                std::io::Write::write_all(&mut file, &[0u8; 4096]).unwrap();
                Image::from_file(file, "zero".into()).unwrap()
            });
        img.vm_metadata = Some(crate::containers::VmMetadata {
            container: "ELF Core (QEMU/KVM)".into(),
            vmcoreinfo: Some(
                "OSRELEASE=6.8.0-qemu\nKERNELOFFSET=1200000\nSYMBOL(init_top_pgt)=ffffffff82000000\n"
                    .into(),
            ),
            ..Default::default()
        });
        let notes = find(&img, "6.8.0-qemu", &Job::default()).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].source, Source::ElfPtNote);
        assert_eq!(notes[0].kernel_offset, Some(0x120_0000));
        assert_eq!(notes[0].symbols["init_top_pgt"], 0xffff_ffff_8200_0000);
    }

    #[test]
    fn find_extracts_vmcoreinfo_injected_from_kdump_sub_header() {
        let block_size = 4096usize;
        let vmcore_text = "OSRELEASE=6.8.0-kdump-btf\nPAGESIZE=4096\nKERNELOFFSET=2400000\nSYMBOL(init_top_pgt)=ffffffff83400000\nNUMBER(phys_base)=0\n";
        let mut raw = vec![0u8; block_size * 6];
        // Block 0: disk_dump_header (v6, x86_64, LE)
        raw[0..8].copy_from_slice(crate::containers::kdump::KDUMP_SIGNATURE);
        raw[8..12].copy_from_slice(&6u32.to_le_bytes());
        raw[272..278].copy_from_slice(b"x86_64");
        raw[428..432].copy_from_slice(&(block_size as u32).to_le_bytes());
        raw[432..436].copy_from_slice(&1u32.to_le_bytes()); // sub_hdr_size
        raw[436..440].copy_from_slice(&2u32.to_le_bytes()); // bitmap_blocks
        raw[440..444].copy_from_slice(&1u32.to_le_bytes()); // max_mapnr

        // Block 1: kdump_sub_header + embedded vmcoreinfo at offset block_size + 256
        let vmcore_off = (block_size + 256) as u64;
        raw[block_size + 32..block_size + 40].copy_from_slice(&vmcore_off.to_le_bytes());
        raw[block_size + 40..block_size + 48]
            .copy_from_slice(&(vmcore_text.len() as u64).to_le_bytes());
        raw[block_size + 96..block_size + 104].copy_from_slice(&1u64.to_le_bytes());
        raw[vmcore_off as usize..vmcore_off as usize + vmcore_text.len()]
            .copy_from_slice(vmcore_text.as_bytes());

        // Block 2 (1st bitmap) & Block 3 (2nd bitmap): PFN 0 present and dumped
        raw[block_size * 2] = 0x01;
        raw[block_size * 3] = 0x01;

        // Block 4: page_desc_t for PFN 0 pointing to Block 5 (all zeros, no VMCOREINFO in RAM)
        let desc_off = block_size * 4;
        let data_off = (block_size * 5) as u64;
        raw[desc_off..desc_off + 8].copy_from_slice(&data_off.to_le_bytes());
        raw[desc_off + 8..desc_off + 12].copy_from_slice(&(block_size as u32).to_le_bytes());

        let mut file = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut file, &raw).unwrap();
        let img = Image::from_file(file, "kdump-vmcoreinfo".into()).unwrap();
        assert_eq!(img.format, "Linux kdump");

        let notes = find(&img, "6.8.0-kdump-btf", &Job::default()).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].source, Source::ElfPtNote);
        assert_eq!(notes[0].kernel_offset, Some(0x240_0000));
        assert_eq!(notes[0].symbols["init_top_pgt"], 0xffff_ffff_8340_0000);
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use std::io::Write;

    fn image(parts: &[(u64, &[u8])]) -> Image {
        let mut file = tempfile::tempfile().unwrap();
        for (address, bytes) in parts {
            for word in [
                0x0000_0001_4c69_4d45,
                *address,
                address + bytes.len() as u64 - 1,
                0,
            ] {
                file.write_all(&word.to_le_bytes()).unwrap();
            }
            file.write_all(bytes).unwrap();
        }
        Image::from_file(file, "fixture".into()).unwrap()
    }

    #[test]
    fn identical_notes_retain_both_sources() {
        let note = "OSRELEASE=x\nSYMBOL(init_top_pgt)=ffffffff80001000\n";
        let bytes = format!("{note}\0");
        let mut image = image(&[(0x1000, bytes.as_bytes())]);
        image.vm_metadata = Some(crate::containers::VmMetadata {
            vmcoreinfo: Some(note.into()),
            ..Default::default()
        });

        let notes = find(&image, "x", &Job::default()).unwrap();
        assert_eq!(notes.len(), 2);
        assert_eq!(notes[0].source, Source::Physical(0x1000));
        assert_eq!(notes[1].source, Source::ElfPtNote);
        assert_eq!(notes[0].symbols, notes[1].symbols);
    }

    #[test]
    fn clips_exactly_at_segment_end_and_crosses_only_adjacent_segments() {
        let note = b"OSRELEASE=x\nSYMBOL(init_top_pgt)=ffffffff80001000\nKERNELOFFSET=12345000\n\0";
        let cut = 19;
        for parts in [
            vec![(0x1000, note.as_slice())],
            vec![(0x1000, &note[..cut]), (0x1000 + cut as u64, &note[cut..])],
        ] {
            let found = find(&image(&parts), "x", &Job::default()).unwrap();
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].kernel_offset, Some(0x12345000));
            assert_eq!(found[0].symbols["init_top_pgt"], 0xffffffff80001000);
        }
        let before_hole = b"OSRELEASE=x\nKERNELOFFSET=1234";
        let found = find(
            &image(&[(0x1000, before_hole), (0x2000, b"5000\n\0")]),
            "x",
            &Job::default(),
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].kernel_offset, None,
            "incomplete final field is ignored"
        );
    }

    #[test]
    fn conflicting_duplicate_fields_are_rejected_and_equal_values_are_allowed() {
        for fields in [
            "KERNELOFFSET=1\nKERNELOFFSET=2\n",
            "SYMBOL(x)=1\nSYMBOL(x)=2\n",
            "NUMBER(x)=1\nNUMBER(x)=2\n",
            "OSRELEASE=y\n",
        ] {
            assert!(parse(&format!("OSRELEASE=x\n{fields}"), "x", Source::Physical(0)).is_none());
        }
        assert!(
            parse(
                "OSRELEASE=x\nKERNELOFFSET=1\nKERNELOFFSET=1\n",
                "x",
                Source::Physical(0)
            )
            .is_some()
        );
        // All-zero BUILD-ID must be rejected via normalize_build_id.
        assert!(
            parse(
                "OSRELEASE=x\nBUILD-ID=0000000000000000000000000000000000000000\n",
                "x",
                Source::Physical(0),
            )
            .is_none()
        );
    }
}
