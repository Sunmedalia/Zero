use super::lsass_layout;
use super::tests::{K, fixture, image, put};
use super::*;
use aes::cipher::{BlockEncrypt, KeyInit as _, generic_array::GenericArray};
use serde_json::json;
use std::collections::BTreeMap;

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn aes128_cfb128_encrypt(key: &[u8; 16], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let cipher = aes::Aes128::new(GenericArray::from_slice(key));
    let mut out = plain.to_vec();
    let mut feedback = *iv;
    for chunk in out.chunks_mut(16) {
        let mut ks = feedback;
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut ks));
        for (b, m) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *m;
        }
        if chunk.len() == 16 {
            feedback.copy_from_slice(chunk);
        }
    }
    out
}

fn tdes_cbc_encrypt(key24: &[u8; 24], iv8: &[u8; 8], plain: &[u8]) -> Vec<u8> {
    assert_eq!(plain.len() % 8, 0);
    let cipher = des::TdesEde3::new(GenericArray::from_slice(key24));
    let mut out = plain.to_vec();
    let mut prev = *iv8;
    for chunk in out.chunks_exact_mut(8) {
        for (b, p) in chunk.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
        prev.copy_from_slice(chunk);
    }
    out
}

/// Build a minimal synthetic x64 PE image with RSDS debug directory so `pe_identity_for_machine`
/// extracts the exact PDB name, GUID, and age.
fn write_synthetic_pe(
    mem: &mut [u8],
    phys_base: usize,
    size_of_image: u32,
    pdb_name: &str,
    guid_bytes: [u8; 16],
) {
    mem[phys_base..phys_base + 2].copy_from_slice(b"MZ");
    put32(mem, phys_base + 60, 0x80);
    mem[phys_base + 0x80..phys_base + 0x84].copy_from_slice(b"PE\0\0");
    put16(mem, phys_base + 0x84, 0x8664); // AMD64
    put16(mem, phys_base + 0x94, 240); // SizeOfOptionalHeader
    put16(mem, phys_base + 0x98, 0x20b); // PE32+
    put32(mem, phys_base + 0xd0, size_of_image); // SizeOfImage
    put32(mem, phys_base + 0x104, 16); // NumberOfRvaAndSizes
    // Debug directory is data directory index 6 -> 0x108 + 6*8 = 0x138
    put32(mem, phys_base + 0x138, 0x200); // Debug dir RVA
    put32(mem, phys_base + 0x13c, 28); // Debug dir Size
    // IMAGE_DEBUG_DIRECTORY at RVA 0x200
    put32(mem, phys_base + 0x200 + 12, 2); // IMAGE_DEBUG_TYPE_CODEVIEW
    let rsds_len = 24 + pdb_name.len() + 1;
    put32(mem, phys_base + 0x200 + 16, rsds_len as u32);
    put32(mem, phys_base + 0x200 + 20, 0x240); // AddressOfRawData (RVA)
    // RSDS record at RVA 0x240
    mem[phys_base + 0x240..phys_base + 0x244].copy_from_slice(b"RSDS");
    mem[phys_base + 0x244..phys_base + 0x254].copy_from_slice(&guid_bytes);
    put32(mem, phys_base + 0x254, 1); // age = 1
    let name_bytes = pdb_name.as_bytes();
    mem[phys_base + 0x258..phys_base + 0x258 + name_bytes.len()].copy_from_slice(name_bytes);
    mem[phys_base + 0x258 + name_bytes.len()] = 0;
}

fn write_module_isf(
    cache: &std::path::Path,
    pdb_name: &str,
    guid_hex: &str,
    symbols: &[(&str, u64)],
) {
    let dir = cache.join("symbols/isf/windows");
    std::fs::create_dir_all(&dir).unwrap();
    let mut syms = serde_json::Map::new();
    for &(name, rva) in symbols {
        syms.insert(name.into(), json!({"address": rva}));
    }
    let data = json!({
        "base_types": {"pointer": {"size": 8}},
        "metadata": {
            "windows": {
                "pdb": {"database": pdb_name, "GUID": guid_hex, "age": 1, "machine_type": 0x8664}
            }
        },
        "symbols": syms,
        "user_types": {}
    });
    let path = dir.join(format!("{pdb_name}-{guid_hex}1.json"));
    std::fs::write(path, serde_json::to_vec(&data).unwrap()).unwrap();
}

fn write_unicode_string(mem: &mut [u8], at: usize, len: u16, max_len: u16, buf_va: u64) {
    put16(mem, at, len);
    put16(mem, at + 2, max_len);
    put(mem, at + 8, buf_va);
}

struct SyntheticLsass {
    bytes: Vec<u8>,
    isf: Isf,
    cache: tempfile::TempDir,
    nt_hash: [u8; 16],
    lm_hash: [u8; 16],
    sha1_hash: [u8; 20],
    dpapi_mk: [u8; 64],
}

/// Build a full synthetic Windows 10 19041 x64 memory image with lsass.exe, PPL protection,
/// all 5 core modules, BCrypt AES+3DES keys, and MSV/WDigest/Kerberos/TSPkg/DPAPI records.
fn build_synthetic_lsass(is_iso: bool, include_lsaiso: bool) -> SyntheticLsass {
    let (mut b, mut isf) = fixture();
    // Expand physical memory to 0x60000 so we have dedicated user pages for all 5 modules + heap.
    b.resize(0x60000, 0);

    // NtBuildNumber = 19041 (Windows 10 2004 x64 -> nt6_win10_1803_x64).
    put32(&mut b, 0x8200, 19041);

    // Add _EPROCESS.Protection (u8) at offset 120 and rename child process (PID 8) to lsass.exe.
    isf.data["base_types"]["u8"] = json!({"size": 1});
    isf.data["user_types"]["_EPROCESS"]["fields"]["Protection"] =
        json!({"offset": 120, "type": {"kind": "base", "name": "u8"}});
    b[0xa030..0xa040].fill(0);
    b[0xa030..0xa039].copy_from_slice(b"lsass.exe");
    b[0xa000 + 120] = 0x41; // Type=1 (PPL), Signer=4 (Lsa) -> PPL(Lsa)

    // Optionally link a third process LsaIso.exe (PID 12) at K + 0x5000 (phys 0xd000).
    // In fixture(): PsActiveProcessHead is at K+0x400 (phys 0x8400), ActiveProcessLinks is at +16.
    if include_lsaiso {
        put(&mut b, 0x8408, K + 0x5010); // head.Blink = LsaIso.ActiveProcessLinks
        put(&mut b, 0xa010, K + 0x5010); // lsass.Flink = LsaIso.ActiveProcessLinks
        put(&mut b, 0xd010, K + 0x400); // LsaIso.Flink = head
        put(&mut b, 0xd018, K + 0x2010); // LsaIso.Blink = lsass.ActiveProcessLinks
        put(&mut b, 0xd020, 12); // PID = 12
        put(&mut b, 0xd028, 4); // PPID = 4
        b[0xd030..0xd03a].copy_from_slice(b"LsaIso.exe");
        put(&mut b, 0xd048, 2); // ActiveThreads
        put(&mut b, 0xd070, 0x1000); // DTB (offset 112 = 0x70)
    }

    // Add PEB / LDR / UNICODE_STRING definitions so dlls_partial finds all 5 modules cleanly.
    let ptr = |offset| json!({"offset": offset, "type": {"kind": "pointer"}});
    isf.data["user_types"]["_PEB"] = json!({"size": 32, "fields": {"Ldr": ptr(0)}});
    isf.data["user_types"]["_PEB_LDR_DATA"] = json!({
        "size": 32,
        "fields": {"InLoadOrderModuleList": {"offset": 0, "type": {"kind": "struct", "name": "_LIST_ENTRY"}}}
    });
    isf.data["user_types"]["_LDR_DATA_TABLE_ENTRY"] = json!({
        "size": 64,
        "fields": {
            "InLoadOrderLinks": {"offset": 0, "type": {"kind": "struct", "name": "_LIST_ENTRY"}},
            "DllBase": ptr(16),
            "SizeOfImage": {"offset": 24, "type": {"kind": "base", "name": "u32"}},
            "FullDllName": {"offset": 32, "type": {"kind": "struct", "name": "_UNICODE_STRING"}}
        }
    });
    isf.data["base_types"]["u32"] = json!({"size": 4});
    isf.data["base_types"]["u16"] = json!({"size": 2});
    isf.data["user_types"]["_UNICODE_STRING"] = json!({
        "size": 16,
        "fields": {
            "Length": {"offset": 0, "type": {"kind": "base", "name": "u16"}},
            "MaximumLength": {"offset": 2, "type": {"kind": "base", "name": "u16"}},
            "Buffer": ptr(8)
        }
    });

    // Map user virtual space (PML4[0] -> PDPT 0x20000 -> PD 0x21000 -> PT 0x22000).
    // User VAs 0x10000..0x24000 map to physical 0x30000..0x44000 (20 contiguous 4KiB pages).
    put(&mut b, 0x1000, 0x20003); // PML4[0]
    put(&mut b, 0x20000, 0x21003); // PDPT[0]
    put(&mut b, 0x21000, 0x22003); // PD[0]
    for page in 0..24usize {
        let va_page = 0x10 + page; // VA = (0x10 + page) * 0x1000
        let phys_page = 0x30000 + page * 0x1000;
        put(&mut b, 0x22000 + va_page * 8, (phys_page as u64) | 3);
    }
    // Helper: user VA -> physical offset in `b`
    let u2p = |va: u64| -> usize { (va - 0x10000 + 0x30000) as usize };

    // PEB at VA 0x10000 (phys 0x30000), LDR at VA 0x10100 (phys 0x30100).
    put(&mut b, 0xa068, 0x10000); // lsass.Peb = 0x10000
    put(&mut b, u2p(0x10000), 0x10100); // PEB.Ldr = 0x10100

    // 5 core modules at VAs 0x11000, 0x12000, 0x13000, 0x14000, 0x15000 (each 0x1000 bytes).
    let modules = [
        (
            "lsasrv.dll",
            "lsasrv.pdb",
            0x11000u64,
            [0x11; 16],
            "11111111111111111111111111111111",
        ),
        (
            "wdigest.dll",
            "wdigest.pdb",
            0x12000u64,
            [0x22; 16],
            "22222222222222222222222222222222",
        ),
        (
            "kerberos.dll",
            "kerberos.pdb",
            0x13000u64,
            [0x33; 16],
            "33333333333333333333333333333333",
        ),
        (
            "tspkg.dll",
            "tspkg.pdb",
            0x14000u64,
            [0x44; 16],
            "44444444444444444444444444444444",
        ),
        (
            "dpapisrv.dll",
            "dpapisrv.pdb",
            0x15000u64,
            [0x55; 16],
            "55555555555555555555555555555555",
        ),
    ];
    let ldr_head = 0x10100u64;
    for (idx, &(dll, pdb, base, guid_bytes, _)) in modules.iter().enumerate() {
        let entry_va = 0x10200 + (idx as u64) * 0x80;
        let next_va = if idx + 1 < modules.len() {
            0x10200 + ((idx + 1) as u64) * 0x80
        } else {
            ldr_head
        };
        let prev_va = if idx == 0 {
            ldr_head
        } else {
            0x10200 + ((idx - 1) as u64) * 0x80
        };
        if idx == 0 {
            put(&mut b, u2p(ldr_head), entry_va);
        }
        if idx + 1 == modules.len() {
            put(&mut b, u2p(ldr_head + 8), entry_va);
        }
        put(&mut b, u2p(entry_va), next_va);
        put(&mut b, u2p(entry_va + 8), prev_va);
        put(&mut b, u2p(entry_va + 16), base);
        put32(&mut b, u2p(entry_va + 24), 0x1000);
        let full_path = format!("C:\\Windows\\System32\\{dll}");
        let name_utf16 = utf16_bytes(&full_path);
        let name_va = 0x10600 + (idx as u64) * 0x100;
        b[u2p(name_va)..u2p(name_va) + name_utf16.len()].copy_from_slice(&name_utf16);
        write_unicode_string(
            &mut b,
            u2p(entry_va + 32),
            name_utf16.len() as u16,
            name_utf16.len() as u16,
            name_va,
        );
        write_synthetic_pe(&mut b, u2p(base), 0x1000, pdb, guid_bytes);
    }

    // Write cached exact module ISFs into tempdir.
    let cache = tempfile::tempdir().unwrap();
    write_module_isf(
        cache.path(),
        "lsasrv.pdb",
        "11111111111111111111111111111111",
        &[
            ("InitializationVector", 0x500),
            ("h3DesKey", 0x520),
            ("hAesKey", 0x530),
            ("LogonSessionListCount", 0x540),
            ("LogonSessionList", 0x550),
        ],
    );
    write_module_isf(
        cache.path(),
        "wdigest.pdb",
        "22222222222222222222222222222222",
        &[("l_LogSessList", 0x500)],
    );
    write_module_isf(
        cache.path(),
        "kerberos.pdb",
        "33333333333333333333333333333333",
        &[("KerbLogonSessionList", 0x500)],
    );
    write_module_isf(
        cache.path(),
        "tspkg.pdb",
        "44444444444444444444444444444444",
        &[("TSGlobalCredTable", 0x500)],
    );
    write_module_isf(
        cache.path(),
        "dpapisrv.pdb",
        "55555555555555555555555555555555",
        &[("g_MasterKeyCacheList", 0x500)],
    );

    // LSA cryptographic key material:
    let iv: [u8; 16] = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
        0x01,
    ];
    let iv8: [u8; 8] = iv[..8].try_into().unwrap();
    let aes_key: [u8; 16] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];
    let tdes_key: [u8; 24] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x01, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
    ];

    // Write IV into lsasrv.dll + 0x500.
    b[u2p(0x11500)..u2p(0x11510)].copy_from_slice(&iv);
    // h3DesKey handle at 0x16000 -> key81 at 0x16100 (hardkey at +60).
    put(&mut b, u2p(0x11520), 0x16000);
    put32(&mut b, u2p(0x16004), 0x5255_5555); // "UUUR"
    put(&mut b, u2p(0x16010), 0x16100);
    put32(&mut b, u2p(0x16104), 0x4b53_534d); // "MSSK"
    put32(&mut b, u2p(0x16100 + 60), 24);
    b[u2p(0x16100 + 64)..u2p(0x16100 + 64 + 24)].copy_from_slice(&tdes_key);
    // hAesKey handle at 0x16200 -> key81 at 0x16300 (hardkey at +60).
    put(&mut b, u2p(0x11530), 0x16200);
    put32(&mut b, u2p(0x16204), 0x5255_5555); // "UUUR"
    put(&mut b, u2p(0x16210), 0x16300);
    put32(&mut b, u2p(0x16304), 0x4b53_534d); // "MSSK"
    put32(&mut b, u2p(0x16300 + 60), 16);
    b[u2p(0x16300 + 64)..u2p(0x16300 + 64 + 16)].copy_from_slice(&aes_key);

    // LogonSessionListCount = 1, LogonSessionList -> bucket array at 0x17000 -> entry at 0x17100.
    let luid: u64 = 0x0000_0000_0003_e700;
    put32(&mut b, u2p(0x11540), 1);
    put(&mut b, u2p(0x11550), 0x17000);
    put(&mut b, u2p(0x17000), 0x17100); // bucket[0].Flink
    put(&mut b, u2p(0x17008), 0x17100); // bucket[0].Blink
    put(&mut b, u2p(0x17100), 0x17000); // entry.Flink -> head
    put(&mut b, u2p(0x17108), 0x17000); // entry.Blink -> head

    // Populate MSV1_0_LIST entry using declared nt6_win10_1803_x64 offsets.
    let layout = lsass_layout::select_layout(Architecture::X64, 19041, None)
        .unwrap()
        .layout;
    let ls = &layout.logon_session;
    put(&mut b, u2p(0x17100 + ls.luid_offset as u64), luid);
    put32(&mut b, u2p(0x17100 + ls.session_offset as u64), 1);
    put32(&mut b, u2p(0x17100 + ls.logon_type_offset as u64), 2); // Interactive
    put(
        &mut b,
        u2p(0x17100 + ls.logon_time_offset as u64),
        133_500_000_000_000_000,
    );
    let user_u16 = utf16_bytes("alice");
    b[u2p(0x17400)..u2p(0x17400) + user_u16.len()].copy_from_slice(&user_u16);
    write_unicode_string(
        &mut b,
        u2p(0x17100 + ls.username_offset as u64),
        user_u16.len() as u16,
        user_u16.len() as u16,
        0x17400,
    );
    let dom_u16 = utf16_bytes("CORP");
    b[u2p(0x17440)..u2p(0x17440) + dom_u16.len()].copy_from_slice(&dom_u16);
    write_unicode_string(
        &mut b,
        u2p(0x17100 + ls.domain_offset as u64),
        dom_u16.len() as u16,
        dom_u16.len() as u16,
        0x17440,
    );

    // MSV credentials chain -> MSV1_0_CREDENTIALS at 0x17500 -> Primary at 0x17540.
    let mc = &layout.msv_credentials;
    let dp = &mc.decrypted_primary;
    put(&mut b, u2p(0x17100 + ls.credentials_offset as u64), 0x17500);
    put(
        &mut b,
        u2p(0x17500 + mc.primary_credentials_offset as u64),
        0x17540,
    );
    b[u2p(0x175a0)..u2p(0x175a7)].copy_from_slice(b"Primary");
    write_unicode_string(
        &mut b,
        u2p(0x17540 + mc.primary_name_offset as u64),
        7,
        8,
        0x175a0,
    );

    let nt_hash: [u8; 16] = core::array::from_fn(|i| 0xa0 + i as u8);
    let lm_hash: [u8; 16] = core::array::from_fn(|i| 0xb0 + i as u8);
    let sha1_hash: [u8; 20] = core::array::from_fn(|i| 0xc0 + i as u8);
    // 120 bytes (multiple of 8 -> 3DES-CBC encrypted!)
    let mut msv_plain = vec![0u8; 120];
    if is_iso {
        msv_plain[dp.is_iso_offset.unwrap()] = 1;
    } else {
        msv_plain[dp.is_nt_offset] = 1;
        msv_plain[dp.is_lm_offset] = 1;
        msv_plain[dp.is_sha_offset] = 1;
        msv_plain[dp.nt_hash_offset..dp.nt_hash_offset + 16].copy_from_slice(&nt_hash);
        msv_plain[dp.lm_hash_offset..dp.lm_hash_offset + 16].copy_from_slice(&lm_hash);
        msv_plain[dp.sha1_hash_offset..dp.sha1_hash_offset + 20].copy_from_slice(&sha1_hash);
    }
    let msv_enc = tdes_cbc_encrypt(&tdes_key, &iv8, &msv_plain);
    b[u2p(0x17600)..u2p(0x17600) + msv_enc.len()].copy_from_slice(&msv_enc);
    write_unicode_string(
        &mut b,
        u2p(0x17540 + mc.primary_blob_offset as u64),
        msv_enc.len() as u16,
        msv_enc.len() as u16,
        0x17600,
    );

    // WDigest entry at 0x18000 (AES-CFB128 encrypted 22-byte UTF-16LE password "Summer2026!").
    let wd = &layout.wdigest;
    put(&mut b, u2p(0x12500), 0x18000);
    put(&mut b, u2p(0x12508), 0x18000);
    put(&mut b, u2p(0x18000), 0x12500);
    put(&mut b, u2p(0x18008), 0x12500);
    put(&mut b, u2p(0x18000 + wd.luid_offset as u64), luid);
    let wd_plain = utf16_bytes("Summer2026!");
    assert_eq!(wd_plain.len() % 8, 6); // exercises AES-CFB128 path!
    let wd_enc = aes128_cfb128_encrypt(&aes_key, &iv, &wd_plain);
    b[u2p(0x18200)..u2p(0x18200) + wd_enc.len()].copy_from_slice(&wd_enc);
    write_unicode_string(
        &mut b,
        u2p(0x18000 + wd.password_offset as u64),
        wd_enc.len() as u16,
        wd_enc.len() as u16,
        0x18200,
    );

    // Kerberos RTL_AVL_TABLE at 0x13500 -> RightChild (+16) = node at 0x19000.
    let kb = &layout.kerberos;
    put(&mut b, u2p(0x13500 + 16), 0x19000);
    let kb_payload = 0x19000 + kb.avl_payload_offset as u64;
    put(&mut b, u2p(kb_payload + kb.luid_offset as u64), luid);
    b[u2p(0x19200)..u2p(0x19200) + wd_enc.len()].copy_from_slice(&wd_enc);
    write_unicode_string(
        &mut b,
        u2p(kb_payload + kb.password_offset as u64),
        wd_enc.len() as u16,
        wd_enc.len() as u16,
        0x19200,
    );
    // Attach 1 cached ticket node at ticket_lists[0] -> 0x19300
    let t_head = kb_payload + kb.ticket_lists[0] as u64;
    put(&mut b, u2p(t_head), 0x19300);
    put(&mut b, u2p(t_head + 8), 0x19300);
    put(&mut b, u2p(0x19300), t_head);
    put(&mut b, u2p(0x19308), t_head);

    // TSPkg RTL_AVL_TABLE at 0x14500 -> RightChild (+16) = node at 0x1a000 -> primary 0x1a200.
    let ts = &layout.tspkg;
    put(&mut b, u2p(0x14500 + 16), 0x1a000);
    let ts_payload = 0x1a000 + ts.avl_payload_offset as u64;
    put(&mut b, u2p(ts_payload + ts.luid_offset as u64), luid);
    put(
        &mut b,
        u2p(ts_payload + ts.primary_ptr_offset as u64),
        0x1a200,
    );
    let ts_plain = utf16_bytes("Admin123"); // 16 bytes -> 3DES-CBC!
    let ts_enc = tdes_cbc_encrypt(&tdes_key, &iv8, &ts_plain);
    b[u2p(0x1a300)..u2p(0x1a300) + ts_enc.len()].copy_from_slice(&ts_enc);
    write_unicode_string(
        &mut b,
        u2p(0x1a200 + ts.primary_password_offset as u64),
        ts_enc.len() as u16,
        ts_enc.len() as u16,
        0x1a300,
    );

    // DPAPI MasterKey cache entry at 0x1b000 (64-byte MasterKey encrypted with 3DES-CBC).
    let dpapi = &layout.dpapi;
    put(&mut b, u2p(0x15500), 0x1b000);
    put(&mut b, u2p(0x15508), 0x1b000);
    put(&mut b, u2p(0x1b000), 0x15500);
    put(&mut b, u2p(0x1b008), 0x15500);
    put(&mut b, u2p(0x1b000 + dpapi.luid_offset as u64), luid);
    let guid_raw: [u8; 16] = [
        0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];
    b[u2p(0x1b000 + dpapi.key_guid_offset as u64)
        ..u2p(0x1b000 + dpapi.key_guid_offset as u64) + 16]
        .copy_from_slice(&guid_raw);
    put(
        &mut b,
        u2p(0x1b000 + dpapi.insert_time_offset as u64),
        133_500_000_000_000_999,
    );
    let dpapi_mk: [u8; 64] = core::array::from_fn(|i| 0x40 + i as u8);
    let dpapi_enc = tdes_cbc_encrypt(&tdes_key, &iv8, &dpapi_mk);
    put32(&mut b, u2p(0x1b000 + dpapi.key_size_offset as u64), 64);
    b[u2p(0x1b000 + dpapi.key_offset as u64)..u2p(0x1b000 + dpapi.key_offset as u64) + 64]
        .copy_from_slice(&dpapi_enc);

    SyntheticLsass {
        bytes: b,
        isf,
        cache,
        nt_hash,
        lm_hash,
        sha1_hash,
        dpapi_mk,
    }
}

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn lsass_redacts_by_default_and_decrypts_all_packages_when_revealed() {
    let syn = build_synthetic_lsass(false, false);
    let img = image(&syn.bytes);
    let engine = Windows {
        vm: Memory::new(&img, 0x1000, &syn.isf, None),
        base: K,
        pdb: PdbIdentity::from_isf(&syn.isf).unwrap(),
    };

    // 1. Default redacted view (reveal_secrets = false)
    let redacted = engine
        .lsass(
            &Options::default(),
            Some((syn.cache.path(), false)),
            &Job::default(),
        )
        .unwrap();
    // Synthetic layout emits an explicit synthetic-validation diagnostic (never falsely claims real).
    assert!(!redacted.complete);
    assert_eq!(redacted.rows.len(), 5, "{:?}", redacted.diagnostics);
    let packages: Vec<&str> = redacted.rows.iter().map(|r| r[6].as_str()).collect();
    assert_eq!(packages, ["MSV", "WDigest", "Kerberos", "TSPkg", "DPAPI"]);
    assert_eq!(redacted.rows[0][3], "alice");
    assert_eq!(redacted.rows[0][4], "CORP");
    assert_eq!(redacted.rows[0][5], "Interactive");
    assert_eq!(redacted.rows[0][9], "PPL(Lsa)");
    assert_eq!(redacted.rows[0][10], "AES-128(ok)+3DES(ok)");
    assert!(redacted.rows[0][8].contains("NT=<redacted:16B>"));
    assert!(redacted.rows[1][8].contains("Password=<redacted:11chars>"));
    assert!(redacted.rows[2][8].contains("CachedTickets=1"));
    assert!(redacted.rows[3][8].contains("Password=<redacted:8chars>"));
    assert!(redacted.rows[4][8].contains("{11223344-5566-7788-99aa-bbccddeeff00}"));
    assert!(redacted.rows[4][8].contains("MasterKey=<redacted:64B>"));
    // Verify NO raw secret material leaks in redacted mode (neither rows nor kernel_identity).
    let serialized = serde_json::to_string(&redacted).unwrap();
    assert!(!serialized.contains(&hex_str(&syn.nt_hash)));
    assert!(!serialized.contains("Summer2026!"));
    assert!(!serialized.contains("Admin123"));
    assert!(!serialized.contains(&hex_str(&syn.dpapi_mk)));
    assert!(
        redacted.kernel_identity["lsass"]["keys"]
            .get("aes_key_hex")
            .is_none()
    );

    // 2. Explicit reveal view (reveal_secrets = true)
    let revealed = engine
        .lsass(
            &Options {
                reveal_secrets: true,
                ..Default::default()
            },
            Some((syn.cache.path(), false)),
            &Job::default(),
        )
        .unwrap();
    assert_eq!(revealed.rows.len(), 5);
    assert!(revealed.rows[0][8].contains(&format!("NT={}", hex_str(&syn.nt_hash))));
    assert!(revealed.rows[0][8].contains(&format!("LM={}", hex_str(&syn.lm_hash))));
    assert!(revealed.rows[0][8].contains(&format!("SHA1={}", hex_str(&syn.sha1_hash))));
    assert_eq!(revealed.rows[1][8], "Password=Summer2026!");
    assert_eq!(revealed.rows[2][8], "Password=Summer2026! CachedTickets=1");
    assert_eq!(revealed.rows[3][8], "Password=Admin123");
    let mk_sha1 = security::sha1(&syn.dpapi_mk);
    assert!(revealed.rows[4][8].contains(&format!("MasterKey={}", hex_str(&syn.dpapi_mk))));
    assert!(revealed.rows[4][8].contains(&format!("SHA1={}", hex_str(&mk_sha1))));
    assert_eq!(revealed.kernel_identity["lsass"]["reveal_secrets"], true);
}

#[test]
fn lsass_detects_credential_guard_and_isolated_msv_blobs() {
    let syn = build_synthetic_lsass(true, true);
    let img = image(&syn.bytes);
    let engine = Windows {
        vm: Memory::new(&img, 0x1000, &syn.isf, None),
        base: K,
        pdb: PdbIdentity::from_isf(&syn.isf).unwrap(),
    };
    let result = engine
        .lsass(
            &Options::default(),
            Some((syn.cache.path(), false)),
            &Job::default(),
        )
        .unwrap();
    assert!(!result.complete);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.contains("Credential Guard") && d.contains("LsaIso.exe")),
        "{:?}",
        result.diagnostics
    );
    assert_eq!(result.rows[0][7], "Isolated(CredGuard)");
    assert_eq!(result.rows[0][9], "PPL(Lsa)+CredGuard");
    assert_eq!(
        result.kernel_identity["lsass"]["protection"]["credential_guard"],
        true
    );
}

#[test]
fn lsass_rejects_unknown_builds_and_diagnoses_paged_out_memory() {
    let mut syn = build_synthetic_lsass(false, false);
    // Unknown build 99999 must fail explicitly without guessing offsets.
    put32(&mut syn.bytes, 0x8200, 99999);
    let img = image(&syn.bytes);
    let engine = Windows {
        vm: Memory::new(&img, 0x1000, &syn.isf, None),
        base: K,
        pdb: PdbIdentity::from_isf(&syn.isf).unwrap(),
    };
    let err = engine
        .lsass(
            &Options::default(),
            Some((syn.cache.path(), false)),
            &Job::default(),
        )
        .unwrap_err();
    assert!(err.to_string().contains("不支持"), "{err:#}");

    // Restore valid build 19041, then page out the BCrypt key page (VA 0x16000 -> PT entry 0x16).
    put32(&mut syn.bytes, 0x8200, 19041);
    put(&mut syn.bytes, 0x22000 + 0x16 * 8, 0);
    let img = image(&syn.bytes);
    let engine = Windows {
        vm: Memory::new(&img, 0x1000, &syn.isf, None),
        base: K,
        pdb: PdbIdentity::from_isf(&syn.isf).unwrap(),
    };
    let partial_res = engine
        .lsass(
            &Options::default(),
            Some((syn.cache.path(), false)),
            &Job::default(),
        )
        .unwrap();
    assert!(!partial_res.complete);
    assert!(
        partial_res
            .diagnostics
            .iter()
            .any(|d| d.contains("h3DesKey") || d.contains("hAesKey")),
        "{:?}",
        partial_res.diagnostics
    );
    // Logon session itself is still recovered as SessionOnly even when keys are paged out!
    assert!(
        partial_res
            .rows
            .iter()
            .any(|r| r[6] == "MSV" && r[3] == "alice")
    );

    // Cancellation stops cleanly.
    let job = Job::default();
    job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(
        engine
            .lsass(&Options::default(), Some((syn.cache.path(), false)), &job)
            .is_err()
    );
}

#[test]
fn lsass_without_module_pdbs_reports_protection_modules_and_partial_diagnostics() {
    let syn = build_synthetic_lsass(false, false);
    let empty_cache = tempfile::tempdir().unwrap();
    let img = image(&syn.bytes);
    let engine = Windows {
        vm: Memory::new(&img, 0x1000, &syn.isf, None),
        base: K,
        pdb: PdbIdentity::from_isf(&syn.isf).unwrap(),
    };
    let result = engine
        .lsass(
            &Options::default(),
            Some((empty_cache.path(), false)),
            &Job::default(),
        )
        .unwrap();
    assert!(!result.complete);
    assert!(result.rows.is_empty());
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.contains("lsasrv.dll") && d.contains("拒绝猜测偏移")),
        "{:?}",
        result.diagnostics
    );
    let meta = &result.kernel_identity["lsass"];
    assert_eq!(meta["protection"]["protection_type"], "PPL");
    assert_eq!(meta["protection"]["signer"], "Lsa");
    assert_eq!(meta["modules"]["lsasrv.dll"]["found"], true);
    assert_eq!(meta["modules"]["lsasrv.dll"]["header_readable"], true);
    assert_eq!(meta["modules"]["wdigest.dll"]["found"], true);
    assert_eq!(meta["modules"]["kerberos.dll"]["found"], true);
    assert_eq!(meta["modules"]["tspkg.dll"]["found"], true);
    assert_eq!(meta["modules"]["dpapisrv.dll"]["found"], true);
}

#[test]
fn lsass_supports_x86_win7_layout_and_aes256_cfb128() {
    // Exercise x86 (32-bit PAE/non-PAE) Windows 7 build 7601 single LogonSessionList + AES-256-CFB128.
    let (mut b, mut isf) = fixture();
    b.resize(0x60000, 0);
    // Switch fixture to x86 non-PAE paging (pointer size 4, kernel base 0x80000000).
    let k32 = 0x8000_0000u64;
    isf.data["base_types"]["pointer"]["size"] = json!(4);
    isf.data["metadata"]["windows"]["pdb"]["machine_type"] = json!(0x14c);
    isf.data["base_types"]["u32"] = json!({"size": 4});
    isf.data["base_types"]["u16"] = json!({"size": 2});
    isf.data["base_types"]["u8"] = json!({"size": 1});
    // Set up 2-level x86 non-PAE page directory at 0x1000:
    //   PDE[0] -> PT at 0x2000 (user VA 0x0001_0000..0x0002_0000 -> phys 0x30000..0x40000)
    //   PDE[512] (0x8000_0000) -> PT at 0x3000 (kernel VA k32..k32+0x8000 -> phys 0x8000..0x10000)
    b[0x1000..0x4000].fill(0);
    put32(&mut b, 0x1000, 0x2003); // PDE[0]
    put32(&mut b, 0x1000 + 512 * 4, 0x3003); // PDE[512] for 0x8000_0000
    for page in 0..16usize {
        put32(
            &mut b,
            0x2000 + (0x10 + page) * 4,
            (0x30000 + page * 0x1000) as u32 | 3,
        );
    }
    for page in 0..8usize {
        put32(
            &mut b,
            0x3000 + page * 4,
            (0x8000 + page * 0x1000) as u32 | 3,
        );
    }
    // Minimal x86 kernel types (4-byte pointers):
    let ptr32 = |o| json!({"offset": o, "type": {"kind": "pointer"}});
    isf.data["user_types"]["_LIST_ENTRY"] =
        json!({"size": 8, "fields": {"Flink": ptr32(0), "Blink": ptr32(4)}});
    isf.data["user_types"]["_KPROCESS"] = json!({"size": 8, "fields": {"DirectoryTableBase": {"offset": 0, "type": {"kind": "base", "name": "u32"}}}});
    isf.data["user_types"]["_EPROCESS"] = json!({
        "size": 128,
        "fields": {
            "ActiveProcessLinks": {"offset": 0, "type": {"kind": "struct", "name": "_LIST_ENTRY"}},
            "UniqueProcessId": ptr32(8),
            "InheritedFromUniqueProcessId": ptr32(12),
            "ImageFileName": {"offset": 16, "type": {"kind": "array", "count": 16}},
            "Pcb": {"offset": 32, "type": {"kind": "struct", "name": "_KPROCESS"}},
            "ActiveThreads": {"offset": 40, "type": {"kind": "base", "name": "u32"}},
            "CreateTime": {"offset": 48, "type": {"kind": "base", "name": "u64"}},
            "ExitTime": {"offset": 56, "type": {"kind": "base", "name": "u64"}},
            "Peb": ptr32(64),
            "ProtectedProcess": {"offset": 68, "type": {"kind": "base", "name": "u8"}}
        }
    });
    isf.data["symbols"]["PsActiveProcessHead"] = json!({"address": 0x100});
    isf.data["symbols"]["NtBuildNumber"] = json!({"address": 0x200});
    // NtBuildNumber = 7601 (Win7 x86 -> nt6_win7_x86)
    put32(&mut b, 0x8200, 7601);
    // ActiveProcessLinks: head(k32+0x100) <-> lsass.exe(k32+0x2000)
    b[0xa000..0xa100].fill(0);
    put32(&mut b, 0x8100, (k32 + 0x2000) as u32);
    put32(&mut b, 0x8104, (k32 + 0x2000) as u32);
    put32(&mut b, 0xa000, (k32 + 0x100) as u32);
    put32(&mut b, 0xa004, (k32 + 0x100) as u32);
    put32(&mut b, 0xa008, 444); // PID
    put32(&mut b, 0xa00c, 4); // PPID
    b[0xa010..0xa019].copy_from_slice(b"lsass.exe");
    put32(&mut b, 0xa020, 0x1000); // DTB
    put32(&mut b, 0xa028, 3); // threads
    b[0xa044] = 1; // ProtectedProcess = 1

    let u2p = |va: u64| -> usize { (va - 0x10000 + 0x30000) as usize };
    let layout = lsass_layout::select_layout(Architecture::X86, 7601, None)
        .unwrap()
        .layout;
    // AES-256 key (32 bytes) + IV
    let iv: [u8; 16] = [0x05; 16];
    let aes256: [u8; 32] = core::array::from_fn(|i| 0x60 + i as u8);
    let cipher = aes::Aes256::new(GenericArray::from_slice(&aes256));
    let mut wd_enc = utf16_bytes("Win7x86Pwd!"); // 22 bytes -> AES-256-CFB128
    let mut fb = iv;
    for chunk in wd_enc.chunks_mut(16) {
        let mut ks = fb;
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut ks));
        for (byte, mask) in chunk.iter_mut().zip(ks.iter()) {
            *byte ^= *mask;
        }
        if chunk.len() == 16 {
            fb.copy_from_slice(chunk);
        }
    }

    // Write IV + hAesKey (Win7 x86 BCRYPT_KEY hardkey at +28) into lsasrv.dll (VA 0x11000)
    b[u2p(0x11500)..u2p(0x11510)].copy_from_slice(&iv);
    put32(&mut b, u2p(0x11530), 0x16000); // hAesKey -> handle
    put32(&mut b, u2p(0x16004), 0x5255_5555); // UUUR
    put32(&mut b, u2p(0x1600c), 0x16100); // key_ptr at +12
    put32(&mut b, u2p(0x16104), 0x4b53_534d); // MSSK
    put32(&mut b, u2p(0x16100 + 28), 32);
    b[u2p(0x16100 + 32)..u2p(0x16100 + 32 + 32)].copy_from_slice(&aes256);

    // Inline LogonSessionList (supports_bucket_count = false) at 0x11550 -> empty (self-linked)
    put32(&mut b, u2p(0x11550), 0x11550);
    put32(&mut b, u2p(0x11554), 0x11550);

    // WDigest list at 0x12500 -> entry at 0x18000
    let wd = &layout.wdigest;
    put32(&mut b, u2p(0x12500), 0x18000);
    put32(&mut b, u2p(0x12504), 0x18000);
    put32(&mut b, u2p(0x18000), 0x12500);
    put32(&mut b, u2p(0x18004), 0x12500);
    put(&mut b, u2p(0x18000 + wd.luid_offset as u64), 0x3e7);
    let user_u16 = utf16_bytes("bob");
    b[u2p(0x18100)..u2p(0x18100) + user_u16.len()].copy_from_slice(&user_u16);
    put16(
        &mut b,
        u2p(0x18000 + wd.username_offset as u64),
        user_u16.len() as u16,
    );
    put16(
        &mut b,
        u2p(0x18000 + wd.username_offset as u64 + 2),
        user_u16.len() as u16,
    );
    put32(
        &mut b,
        u2p(0x18000 + wd.username_offset as u64 + 4),
        0x18100,
    );
    b[u2p(0x18200)..u2p(0x18200) + wd_enc.len()].copy_from_slice(&wd_enc);
    put16(
        &mut b,
        u2p(0x18000 + wd.password_offset as u64),
        wd_enc.len() as u16,
    );
    put16(
        &mut b,
        u2p(0x18000 + wd.password_offset as u64 + 2),
        wd_enc.len() as u16,
    );
    put32(
        &mut b,
        u2p(0x18000 + wd.password_offset as u64 + 4),
        0x18200,
    );

    let img = image(&b);
    let engine = Windows {
        vm: Memory::new(&img, 0x1000, &isf, None),
        base: k32,
        pdb: PdbIdentity::from_isf(&isf).unwrap(),
    };
    let proc = engine.process(k32 + 0x2000).unwrap();
    let vm = engine.process_memory(&proc).unwrap();
    let resolved = lsass_layout::select_layout(Architecture::X86, 7601, None).unwrap();

    let lsasrv_isf = Isf::parse(
        &serde_json::to_vec(&json!({
            "base_types": {"pointer": {"size": 4}},
            "metadata": {"windows": {"pdb": {"database": "lsasrv.pdb", "GUID": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "age": 1, "machine_type": 0x14c}}},
            "symbols": {"InitializationVector": {"address": 0x500}, "hAesKey": {"address": 0x530}, "LogonSessionList": {"address": 0x550}},
            "user_types": {}
        })).unwrap(),
        "lsasrv-x86.json".into(),
    ).unwrap();
    let wdigest_isf = Isf::parse(
        &serde_json::to_vec(&json!({
            "base_types": {"pointer": {"size": 4}},
            "metadata": {"windows": {"pdb": {"database": "wdigest.pdb", "GUID": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "age": 1, "machine_type": 0x14c}}},
            "symbols": {"l_LogSessList": {"address": 0x500}},
            "user_types": {}
        })).unwrap(),
        "wdigest-x86.json".into(),
    ).unwrap();
    let mut mod_status = BTreeMap::new();
    mod_status.insert(
        "lsasrv.dll".into(),
        lsass::ModuleStatus {
            name: "lsasrv.dll".into(),
            found: true,
            base: 0x11000,
            size: 0x1000,
            header_readable: true,
            machine_valid: true,
            symbols_loaded: true,
            ..Default::default()
        },
    );
    mod_status.insert(
        "wdigest.dll".into(),
        lsass::ModuleStatus {
            name: "wdigest.dll".into(),
            found: true,
            base: 0x12000,
            size: 0x1000,
            header_readable: true,
            machine_valid: true,
            symbols_loaded: true,
            ..Default::default()
        },
    );
    let mut mod_isfs = BTreeMap::new();
    mod_isfs.insert("lsasrv.dll".into(), lsasrv_isf);
    mod_isfs.insert("wdigest.dll".into(), wdigest_isf);
    let mut prot = engine.inspect_lsass_protection(&proc, std::slice::from_ref(&proc));
    assert_eq!(prot.summary(), "Protected");
    let mut result = engine.result(Plugin::WinLsass);
    engine
        .extract_lsass_records(
            &proc,
            &vm,
            &resolved.layout,
            &resolved,
            7601,
            Architecture::X86,
            &mut prot,
            &mod_status,
            &mod_isfs,
            true,
            &mut result,
            &Job::default(),
        )
        .unwrap();
    assert_eq!(result.rows.len(), 1, "{:?}", result.diagnostics);
    assert_eq!(result.rows[0][3], "bob");
    assert_eq!(result.rows[0][6], "WDigest");
    assert_eq!(result.rows[0][8], "Password=Win7x86Pwd!");
    assert_eq!(result.rows[0][9], "Protected");
    assert_eq!(result.rows[0][10], "AES-256(ok)+3DES(missing)");
}
