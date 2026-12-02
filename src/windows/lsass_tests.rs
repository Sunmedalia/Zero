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
    dpapi_prot: [u8; 16],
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

    // Write cached exact module ISFs into tempdir using REAL Microsoft public PDB C++ mangled
    // global variable names (as preserved by `windows_symbols::public_symbol_name`).
    let cache = tempfile::tempdir().unwrap();
    write_module_isf(
        cache.path(),
        "lsasrv.pdb",
        "11111111111111111111111111111111",
        &[
            ("?InitializationVector@@3PAEA", 0x500),
            ("?h3DesKey@@3PEAXEA", 0x520),
            ("?hAesKey@@3PEAXEA", 0x530),
            ("?LogonSessionListCount@@3KA", 0x540),
            ("?LogonSessionList@@3PAU_LIST_ENTRY@@A", 0x550),
        ],
    );
    write_module_isf(
        cache.path(),
        "wdigest.pdb",
        "22222222222222222222222222222222",
        &[("?l_LogSessList@@3U_LIST_ENTRY@@A", 0x500)],
    );
    write_module_isf(
        cache.path(),
        "kerberos.pdb",
        "33333333333333333333333333333333",
        &[("?KerbGlobalLogonSessionTable@@3U_RTL_AVL_TABLE@@A", 0x500)],
    );
    write_module_isf(
        cache.path(),
        "tspkg.pdb",
        "44444444444444444444444444444444",
        &[("?TSGlobalCredTable@@3PEAU_RTL_AVL_TABLE@@EA", 0x500)],
    );
    write_module_isf(
        cache.path(),
        "dpapisrv.pdb",
        "55555555555555555555555555555555",
        &[("?g_MasterKeyCacheList@@3U_LIST_ENTRY@@A", 0x500)],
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
    // Real Windows x64 KIWI_BCRYPT_HANDLE_KEY (LE bytes b"RUUU" at +4, key ptr at +0x10)
    // -> KIWI_BCRYPT_KEY81 (LE bytes b"KSSM" at +4, KIWI_HARD_KEY at +0x38 = 56).
    put(&mut b, u2p(0x11520), 0x16000); // h3DesKey
    b[u2p(0x16004)..u2p(0x16008)].copy_from_slice(b"RUUU");
    put(&mut b, u2p(0x16010), 0x16100);
    b[u2p(0x16104)..u2p(0x16108)].copy_from_slice(b"KSSM");
    put32(&mut b, u2p(0x16100 + 0x38), 24);
    b[u2p(0x16100 + 0x3c)..u2p(0x16100 + 0x3c + 24)].copy_from_slice(&tdes_key);

    put(&mut b, u2p(0x11530), 0x16200); // hAesKey
    b[u2p(0x16204)..u2p(0x16208)].copy_from_slice(b"RUUU");
    put(&mut b, u2p(0x16210), 0x16300);
    b[u2p(0x16304)..u2p(0x16308)].copy_from_slice(b"KSSM");
    put32(&mut b, u2p(0x16300 + 0x38), 16);
    b[u2p(0x16300 + 0x3c)..u2p(0x16300 + 0x3c + 16)].copy_from_slice(&aes_key);

    // Inline LogonSessionList[2] at lsasrv+0x550 (VA 0x11550):
    //   bucket[0] at 0x11550 is empty (self-linked)
    //   bucket[1] at 0x11560 links to KIWI_MSV1_0_LIST_63 entry at 0x17100.
    let luid: u64 = 0x0000_0000_0003_e700;
    put32(&mut b, u2p(0x11540), 2);
    put(&mut b, u2p(0x11550), 0x11550); // bucket[0].Flink = self
    put(&mut b, u2p(0x11558), 0x11550); // bucket[0].Blink = self
    put(&mut b, u2p(0x11560), 0x17100); // bucket[1].Flink -> entry
    put(&mut b, u2p(0x11568), 0x17100); // bucket[1].Blink -> entry
    put(&mut b, u2p(0x17100), 0x11560); // entry.Flink -> bucket[1]
    put(&mut b, u2p(0x17108), 0x11560); // entry.Blink -> bucket[1]

    // Independent hardcoded Windows 10 x64 KIWI_MSV1_0_LIST_63 offsets (NO select_layout!):
    //   +0x70 (112): LocallyUniqueIdentifier
    //   +0x78 (120): SecondaryLocallyUniqueIdentifier (distinct sentinel 0xdead_beef to prove session != +0x78!)
    //   +0x90 (144): UserName
    //   +0xa0 (160): Domaine
    //   +0xd0 (208): pSid
    //   +0xd8 (216): LogonType
    //   +0xe8 (232): Session
    //   +0xf0 (240): LogonTime
    //   +0xf8 (248): LogonServer
    //   +0x108 (264): Credentials
    put(&mut b, u2p(0x17100 + 0x70), luid);
    put(&mut b, u2p(0x17100 + 0x78), 0x0000_0000_dead_beef);
    put32(&mut b, u2p(0x17100 + 0xd8), 2); // Interactive
    put32(&mut b, u2p(0x17100 + 0xe8), 7); // Session ID = 7
    put(&mut b, u2p(0x17100 + 0xf0), 133_500_000_000_000_000);
    let user_u16 = utf16_bytes("alice");
    b[u2p(0x17400)..u2p(0x17400) + user_u16.len()].copy_from_slice(&user_u16);
    write_unicode_string(
        &mut b,
        u2p(0x17100 + 0x90),
        user_u16.len() as u16,
        user_u16.len() as u16,
        0x17400,
    );
    let dom_u16 = utf16_bytes("CORP");
    b[u2p(0x17440)..u2p(0x17440) + dom_u16.len()].copy_from_slice(&dom_u16);
    write_unicode_string(
        &mut b,
        u2p(0x17100 + 0xa0),
        dom_u16.len() as u16,
        dom_u16.len() as u16,
        0x17440,
    );

    // MSV credentials chain -> KIWI_MSV1_0_CREDENTIALS at 0x17500 -> Primary at 0x17540.
    put(&mut b, u2p(0x17100 + 0x108), 0x17500);
    put(&mut b, u2p(0x17500 + 0x10), 0x17540);
    b[u2p(0x175a0)..u2p(0x175a7)].copy_from_slice(b"Primary");
    write_unicode_string(&mut b, u2p(0x17540 + 0x08), 7, 8, 0x175a0);

    // Independent hardcoded Windows 10 1607+ MSV1_0_PRIMARY_CREDENTIAL_10_1607 offsets:
    //   +0x28 (40): isIso
    //   +0x29 (41): isNtOwfPassword
    //   +0x2a (42): isLmOwfPassword
    //   +0x2b (43): isShaOwPassword
    //   +0x2c (44): isDPAPIProtected
    //   +0x36 (54): DPAPIProtected[16]
    //   +0x4a (74): NtOwfPassword[16]
    //   +0x5a (90): LmOwfPassword[16]
    //   +0x6a (106): ShaOwPassword[20]
    let nt_hash: [u8; 16] = core::array::from_fn(|i| 0xa0 + i as u8);
    let lm_hash: [u8; 16] = core::array::from_fn(|i| 0xb0 + i as u8);
    let sha1_hash: [u8; 20] = core::array::from_fn(|i| 0xc0 + i as u8);
    let dpapi_prot: [u8; 16] = core::array::from_fn(|i| 0xd0 + i as u8);
    // 128 bytes (>= 126 and multiple of 8 -> 3DES-CBC encrypted!)
    let mut msv_plain = vec![0u8; 128];
    if is_iso {
        msv_plain[0x28] = 1;
    } else {
        msv_plain[0x29] = 1;
        msv_plain[0x2a] = 1;
        msv_plain[0x2b] = 1;
        msv_plain[0x2c] = 1;
        msv_plain[0x36..0x36 + 16].copy_from_slice(&dpapi_prot);
        msv_plain[0x4a..0x4a + 16].copy_from_slice(&nt_hash);
        msv_plain[0x5a..0x5a + 16].copy_from_slice(&lm_hash);
        msv_plain[0x6a..0x6a + 20].copy_from_slice(&sha1_hash);
    }
    let msv_enc = tdes_cbc_encrypt(&tdes_key, &iv8, &msv_plain);
    b[u2p(0x17600)..u2p(0x17600) + msv_enc.len()].copy_from_slice(&msv_enc);
    write_unicode_string(
        &mut b,
        u2p(0x17540 + 0x18),
        msv_enc.len() as u16,
        msv_enc.len() as u16,
        0x17600,
    );

    // WDigest entry at 0x18000 (x64: LUID=+0x20, User=+0x30, Domain=+0x40, Password=+0x50).
    put(&mut b, u2p(0x12500), 0x18000);
    put(&mut b, u2p(0x12508), 0x18000);
    put(&mut b, u2p(0x18000), 0x12500);
    put(&mut b, u2p(0x18008), 0x12500);
    put(&mut b, u2p(0x18000 + 0x20), luid);
    let wd_plain = utf16_bytes("Summer2026!");
    assert_eq!(wd_plain.len() % 8, 6); // exercises AES-CFB128 path!
    let wd_enc = aes128_cfb128_encrypt(&aes_key, &iv, &wd_plain);
    b[u2p(0x18200)..u2p(0x18200) + wd_enc.len()].copy_from_slice(&wd_enc);
    write_unicode_string(
        &mut b,
        u2p(0x18000 + 0x50),
        wd_enc.len() as u16,
        wd_enc.len() as u16,
        0x18200,
    );

    // Kerberos RTL_AVL_TABLE at 0x13500 -> BalancedRoot.Parent = self, RightChild (+0x10) = AVL node at 0x19000.
    // AVL node +0x20 (OrderedPointer) -> PKIWI_KERBEROS_LOGON_SESSION_10_1607 at 0x19100:
    //   +0x48 (72): LUID, +0x88 (136): User, +0x98 (152): Domain, +0xb0 (176): type=2 (normal),
    //   +0xb8 (184): Password, +0x128 (296) / +0x140 (320) / +0x158 (344): ticket lists.
    put(&mut b, u2p(0x13500), 0x13500); // BalancedRoot.Parent = self
    put(&mut b, u2p(0x13500 + 0x10), 0x19000);
    put(&mut b, u2p(0x19000 + 0x20), 0x19100); // AVL OrderedPointer -> Kerberos session struct
    put(&mut b, u2p(0x19100 + 72), luid);
    put32(&mut b, u2p(0x19100 + 176), 2); // normal (non-ISO) credential
    b[u2p(0x19400)..u2p(0x19400) + wd_enc.len()].copy_from_slice(&wd_enc);
    write_unicode_string(
        &mut b,
        u2p(0x19100 + 184),
        wd_enc.len() as u16,
        wd_enc.len() as u16,
        0x19400,
    );
    // Attach 1 cached ticket at Tickets_1 (+296) and self-link empty Tickets_2 (+320) and Tickets_3 (+344).
    let t1_head = 0x19100 + 296;
    put(&mut b, u2p(t1_head), 0x19500);
    put(&mut b, u2p(t1_head + 8), 0x19500);
    put(&mut b, u2p(0x19500), t1_head);
    put(&mut b, u2p(0x19508), t1_head);
    for t_empty in [0x19100 + 320, 0x19100 + 344] {
        put(&mut b, u2p(t_empty), t_empty);
        put(&mut b, u2p(t_empty + 8), t_empty);
    }

    // TSPkg: tspkg!TSGlobalCredTable at 0x14500 is a PRTL_AVL_TABLE POINTER -> heap RTL_AVL_TABLE at 0x1a000!
    //   0x1a000.RightChild (+0x10) -> AVL node at 0x1a100
    //   0x1a100.OrderedPointer (+0x20) -> KIWI_TS_CREDENTIAL_1607 at 0x1a200 (LUID=+112, pTsPrimary=+136)
    //   pTsPrimary -> KIWI_TS_PRIMARY_CREDENTIAL at 0x1a400 (Domain=+8, UserName=+24, Password=+40).
    put(&mut b, u2p(0x14500), 0x1a000); // PRTL_AVL_TABLE pointer dereference!
    put(&mut b, u2p(0x1a000), 0x1a000); // BalancedRoot.Parent = self
    put(&mut b, u2p(0x1a000 + 0x10), 0x1a100);
    put(&mut b, u2p(0x1a100 + 0x20), 0x1a200); // AVL OrderedPointer -> KIWI_TS_CREDENTIAL_1607
    put(&mut b, u2p(0x1a200 + 112), luid);
    put(&mut b, u2p(0x1a200 + 136), 0x1a400);
    let ts_plain = utf16_bytes("Admin123"); // 16 bytes -> 3DES-CBC!
    let ts_enc = tdes_cbc_encrypt(&tdes_key, &iv8, &ts_plain);
    b[u2p(0x1a500)..u2p(0x1a500) + ts_enc.len()].copy_from_slice(&ts_enc);
    write_unicode_string(
        &mut b,
        u2p(0x1a400 + 40),
        ts_enc.len() as u16,
        ts_enc.len() as u16,
        0x1a500,
    );

    // DPAPI MasterKey cache entry at 0x1b000 (x64: LUID=+16, GUID=+24, Time=+40, Size=+48, Key=+52).
    put(&mut b, u2p(0x15500), 0x1b000);
    put(&mut b, u2p(0x15508), 0x1b000);
    put(&mut b, u2p(0x1b000), 0x15500);
    put(&mut b, u2p(0x1b008), 0x15500);
    put(&mut b, u2p(0x1b000 + 16), luid);
    let guid_raw: [u8; 16] = [
        0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];
    b[u2p(0x1b000 + 24)..u2p(0x1b000 + 40)].copy_from_slice(&guid_raw);
    put(&mut b, u2p(0x1b000 + 40), 133_500_000_000_000_999);
    let dpapi_mk: [u8; 64] = core::array::from_fn(|i| 0x40 + i as u8);
    let dpapi_enc = tdes_cbc_encrypt(&tdes_key, &iv8, &dpapi_mk);
    put32(&mut b, u2p(0x1b000 + 48), 64);
    b[u2p(0x1b000 + 52)..u2p(0x1b000 + 52 + 64)].copy_from_slice(&dpapi_enc);

    SyntheticLsass {
        bytes: b,
        isf,
        cache,
        nt_hash,
        lm_hash,
        sha1_hash,
        dpapi_prot,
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
    // Session must come from KIWI_MSV1_0_LIST_63 +0xe8 (7), NOT +0x78 (0xdead_beef SecondaryLUID).
    assert_eq!(redacted.rows[0][2], "7");
    assert_eq!(redacted.rows[0][3], "alice");
    assert_eq!(redacted.rows[0][4], "CORP");
    assert_eq!(redacted.rows[0][5], "Interactive");
    assert_eq!(redacted.rows[0][9], "PPL(Lsa)");
    assert_eq!(redacted.rows[0][10], "AES-128(ok)+3DES(ok)");
    assert!(redacted.rows[0][8].contains("NT=<redacted:16B>"));
    assert!(redacted.rows[0][8].contains("DPAPI=<redacted:16B>"));
    assert!(redacted.rows[1][8].contains("Password=<redacted:11chars>"));
    assert!(redacted.rows[2][8].contains("CachedTickets=1"));
    assert!(redacted.rows[3][8].contains("Password=<redacted:8chars>"));
    assert!(redacted.rows[4][8].contains("{11223344-5566-7788-99aa-bbccddeeff00}"));
    assert!(redacted.rows[4][8].contains("MasterKey=<redacted:64B>"));
    // Verify NO raw secret material leaks in redacted mode (neither rows nor kernel_identity).
    let serialized = serde_json::to_string(&redacted).unwrap();
    assert!(!serialized.contains(&hex_str(&syn.nt_hash)));
    assert!(!serialized.contains(&hex_str(&syn.dpapi_prot)));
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
    assert!(revealed.rows[0][8].contains(&format!("DPAPI={}", hex_str(&syn.dpapi_prot))));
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
    // Independent hardcoded Windows 7 x86 offsets (NO select_layout used to construct fixture!):
    //   KIWI_BCRYPT_HANDLE_KEY x86: tag=+4 (b"RUUU"), key ptr=+12
    //   KIWI_BCRYPT_KEY x86 (Win7): tag=+4 (b"KSSM"), hardkey (cbSecret + data)=+24 (0x18)
    //   KIWI_WDIGEST_LIST_ENTRY x86: LUID=+16, UserName=+32, Domain=+40, Password=+48
    //   KIWI_MASTERKEY_CACHE_ENTRY x86 (in lsasrv!g_MasterKeyCacheList on Win7):
    //     LUID=+8, KeyGuid=+16, InsertTime=+32, KeySize=+40, Key=+44
    let iv: [u8; 16] = [0x05; 16];
    let iv8: [u8; 8] = [0x05; 8];
    let aes256: [u8; 32] = core::array::from_fn(|i| 0x60 + i as u8);
    let tdes_key: [u8; 24] = core::array::from_fn(|i| 0x10 + i as u8);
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

    // Write IV + h3DesKey + hAesKey (Win7 x86 KIWI_BCRYPT_KEY hardkey at +24 = 0x18) into lsasrv.dll
    b[u2p(0x11500)..u2p(0x11510)].copy_from_slice(&iv);
    put32(&mut b, u2p(0x11520), 0x16200); // h3DesKey -> handle
    b[u2p(0x16204)..u2p(0x16208)].copy_from_slice(b"RUUU");
    put32(&mut b, u2p(0x1620c), 0x16300); // key_ptr at +12
    b[u2p(0x16304)..u2p(0x16308)].copy_from_slice(b"KSSM");
    put32(&mut b, u2p(0x16300 + 24), 24);
    b[u2p(0x16300 + 28)..u2p(0x16300 + 28 + 24)].copy_from_slice(&tdes_key);

    put32(&mut b, u2p(0x11530), 0x16000); // hAesKey -> handle
    b[u2p(0x16004)..u2p(0x16008)].copy_from_slice(b"RUUU");
    put32(&mut b, u2p(0x1600c), 0x16100); // key_ptr at +12
    b[u2p(0x16104)..u2p(0x16108)].copy_from_slice(b"KSSM");
    put32(&mut b, u2p(0x16100 + 24), 32);
    b[u2p(0x16100 + 28)..u2p(0x16100 + 28 + 32)].copy_from_slice(&aes256);

    // Inline LogonSessionList (supports_bucket_count = false) at 0x11550 -> empty (self-linked)
    put32(&mut b, u2p(0x11550), 0x11550);
    put32(&mut b, u2p(0x11554), 0x11550);

    // Win7 DPAPI MasterKey cache lives inside lsasrv!g_MasterKeyCacheList (0x11580) -> entry at 0x19000.
    let dpapi_mk_x86: [u8; 64] = core::array::from_fn(|i| 0x80 + i as u8);
    let dpapi_enc_x86 = tdes_cbc_encrypt(&tdes_key, &iv8, &dpapi_mk_x86);
    put32(&mut b, u2p(0x11580), 0x19000);
    put32(&mut b, u2p(0x11584), 0x19000);
    put32(&mut b, u2p(0x19000), 0x11580);
    put32(&mut b, u2p(0x19004), 0x11580);
    put(&mut b, u2p(0x19000 + 8), 0x3e7); // LUID at +8
    let guid_raw_x86: [u8; 16] = [
        0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];
    b[u2p(0x19000 + 16)..u2p(0x19000 + 32)].copy_from_slice(&guid_raw_x86);
    put(&mut b, u2p(0x19000 + 32), 130_000_000_000_000_000);
    put32(&mut b, u2p(0x19000 + 40), 64);
    b[u2p(0x19000 + 44)..u2p(0x19000 + 44 + 64)].copy_from_slice(&dpapi_enc_x86);

    // WDigest list at 0x12500 -> entry at 0x18000 (x86: LUID=+16, User=+32, Domain=+40, Password=+48)
    put32(&mut b, u2p(0x12500), 0x18000);
    put32(&mut b, u2p(0x12504), 0x18000);
    put32(&mut b, u2p(0x18000), 0x12500);
    put32(&mut b, u2p(0x18004), 0x12500);
    put(&mut b, u2p(0x18000 + 16), 0x3e7);
    let user_u16 = utf16_bytes("bob");
    b[u2p(0x18100)..u2p(0x18100) + user_u16.len()].copy_from_slice(&user_u16);
    put16(&mut b, u2p(0x18000 + 32), user_u16.len() as u16);
    put16(&mut b, u2p(0x18000 + 34), user_u16.len() as u16);
    put32(&mut b, u2p(0x18000 + 36), 0x18100);
    b[u2p(0x18200)..u2p(0x18200) + wd_enc.len()].copy_from_slice(&wd_enc);
    put16(&mut b, u2p(0x18000 + 48), wd_enc.len() as u16);
    put16(&mut b, u2p(0x18000 + 50), wd_enc.len() as u16);
    put32(&mut b, u2p(0x18000 + 52), 0x18200);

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
            "symbols": {
                "?InitializationVector@@3PAEA": {"address": 0x500},
                "?h3DesKey@@3PAXA": {"address": 0x520},
                "?hAesKey@@3PAXA": {"address": 0x530},
                "?LogonSessionList@@3U_LIST_ENTRY@@A": {"address": 0x550},
                "?g_MasterKeyCacheList@@3U_LIST_ENTRY@@A": {"address": 0x580}
            },
            "user_types": {}
        })).unwrap(),
        "lsasrv-x86.json".into(),
    ).unwrap();
    let wdigest_isf = Isf::parse(
        &serde_json::to_vec(&json!({
            "base_types": {"pointer": {"size": 4}},
            "metadata": {"windows": {"pdb": {"database": "wdigest.pdb", "GUID": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "age": 1, "machine_type": 0x14c}}},
            "symbols": {"?l_LogSessList@@3U_LIST_ENTRY@@A": {"address": 0x500}},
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
    assert_eq!(result.rows.len(), 2, "{:?}", result.diagnostics);
    assert_eq!(result.rows[0][3], "bob");
    assert_eq!(result.rows[0][6], "WDigest");
    assert_eq!(result.rows[0][8], "Password=Win7x86Pwd!");
    assert_eq!(result.rows[0][9], "Protected");
    assert_eq!(result.rows[0][10], "AES-256(ok)+3DES(ok)");
    // Win7 DPAPI fallback to lsasrv!g_MasterKeyCacheList
    assert_eq!(result.rows[1][6], "DPAPI");
    assert!(result.rows[1][8].contains("{12345678-9abc-def0-1122-334455667788}"));
    assert!(result.rows[1][8].contains(&format!("MasterKey={}", hex_str(&dpapi_mk_x86))));
}

#[test]
fn lsass_reports_missing_symbols_ambiguous_mangling_and_package_read_errors() {
    // 1. Bare + unambiguous MSVC mangled resolution, plus rejection of ambiguous MSVC mangled matches.
    let isf = Isf::parse(
        &serde_json::to_vec(&json!({
            "base_types": {"pointer": {"size": 8}},
            "metadata": {"windows": {"pdb": {"database": "test.pdb", "GUID": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", "age": 1, "machine_type": 0x8664}}},
            "symbols": {
                "BareOnly": {"address": 0x100},
                "?KerbGlobalLogonSessionTable@@3U_RTL_AVL_TABLE@@A": {"address": 0x200},
                "?AmbiguousSym@@3PEAXEA": {"address": 0x300},
                "?AmbiguousSym@@3PAXA": {"address": 0x308},
                "?SameAddrAlias@@3PEAXEA": {"address": 0x400},
                "?SameAddrAlias@@3PAXA": {"address": 0x400}
            },
            "user_types": {}
        }))
        .unwrap(),
        "mangling.json".into(),
    )
    .unwrap();
    assert_eq!(
        lsass::resolve_module_symbol(&isf, &["BareOnly"]).unwrap(),
        0x100
    );
    assert_eq!(
        lsass::resolve_module_symbol(&isf, &["KerbGlobalLogonSessionTable"]).unwrap(),
        0x200
    );
    assert_eq!(
        lsass::resolve_module_symbol(&isf, &["SameAddrAlias"]).unwrap(),
        0x400
    );
    let ambig = lsass::resolve_module_symbol(&isf, &["AmbiguousSym"]).unwrap_err();
    assert!(ambig.to_string().contains("歧义"), "{ambig:#}");
    assert!(lsass::resolve_module_symbol(&isf, &["Missing"]).is_err());

    // 2. Missing package symbols and paged-out package buffers emit explicit partial diagnostics
    //    instead of being silently swallowed.
    let mut syn = build_synthetic_lsass(false, false);
    // Replace kerberos.pdb ISF with one that has ONLY legacy NT5 KerbLogonSessionList (missing KerbGlobalLogonSessionTable).
    write_module_isf(
        syn.cache.path(),
        "kerberos.pdb",
        "33333333333333333333333333333333",
        &[("KerbLogonSessionList", 0x500)],
    );
    // Point tspkg!TSGlobalCredTable to an unmapped user VA (0x500000) so PRTL_AVL_TABLE dereference fails.
    let u2p = |va: u64| -> usize { (va - 0x10000 + 0x30000) as usize };
    put(&mut syn.bytes, u2p(0x14500), 0x500000);
    // Point WDigest password buffer to an unmapped user VA so password read fails.
    write_unicode_string(&mut syn.bytes, u2p(0x18000 + 0x50), 22, 22, 0x500000);

    let img = image(&syn.bytes);
    let engine = Windows {
        vm: Memory::new(&img, 0x1000, &syn.isf, None),
        base: K,
        pdb: PdbIdentity::from_isf(&syn.isf).unwrap(),
    };
    let res = engine
        .lsass(
            &Options::default(),
            Some((syn.cache.path(), false)),
            &Job::default(),
        )
        .unwrap();
    assert!(!res.complete);
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.contains("KerbGlobalLogonSessionTable")),
        "missing KerbGlobalLogonSessionTable diagnostic: {:?}",
        res.diagnostics
    );
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.contains("TSGlobalCredTable")),
        "missing TSGlobalCredTable read diagnostic: {:?}",
        res.diagnostics
    );
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.contains("WDigest password")),
        "missing WDigest password read diagnostic: {:?}",
        res.diagnostics
    );
}

#[test]
fn windows_analyze_lsass_with_use_cache_never_writes_result_cache() {
    let syn = build_synthetic_lsass(false, false);
    let work = tempfile::tempdir().unwrap();
    let img_path = work.path().join("lsass-mem.raw");
    std::fs::write(&img_path, &syn.bytes).unwrap();
    let sym_dir = work.path().join("syms");
    std::fs::create_dir_all(&sym_dir).unwrap();
    std::fs::write(
        sym_dir.join("ntkrnlmp.json"),
        serde_json::to_vec(&syn.isf.data).unwrap(),
    )
    .unwrap();

    let open_cache = work.path().join("open_cache");
    std::fs::create_dir_all(&open_cache).unwrap();
    let img = Image::open(&img_path, &open_cache, &Job::default()).unwrap();
    assert!(
        !img.digest.is_empty(),
        "file-backed image must carry a non-empty digest so cache paths are exercised"
    );

    let req = crate::linux::Request {
        image: &img_path,
        symbols: &sym_dir,
        choice: None,
        plugin: Plugin::WinLsass,
        cache: syn.cache.path(),
        use_cache: true,
        network: false,
    };
    let opts = Options {
        reveal_secrets: true,
        ..Default::default()
    };

    for run_idx in 0..2 {
        let job = Job::default();
        let outcome = crate::windows::analyze(&img, &req, None, &opts, &job).unwrap();
        let Outcome::Ready(res) = outcome else {
            panic!("expected Outcome::Ready on run {run_idx}");
        };
        assert!(
            !job.served_from_cache(),
            "windows.lsass must never serve cached results (run {run_idx})"
        );
        assert_eq!(res.rows.len(), 5, "{:?}", res.diagnostics);
        assert_eq!(res.rows[1][8], "Password=Summer2026!");
    }

    // Walk the entire cache directory: ONLY pre-populated `symbols/` entries and the empty
    // `cache.lock` file (acquired by module symbol lookup) may exist. No result cache files
    // (`results/`, `partial/`, `.json`, `.zst`, or any file containing secrets) may be written.
    let mut unexpected_files = Vec::new();
    let mut stack = vec![syn.cache.path().to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name().and_then(|n| n.to_str()) != Some("symbols") {
                    stack.push(path);
                }
            } else if path.file_name().and_then(|n| n.to_str()) == Some("cache.lock")
                && std::fs::metadata(&path).unwrap().len() == 0
            {
                continue;
            } else {
                unexpected_files.push(path);
            }
        }
    }
    assert!(
        unexpected_files.is_empty(),
        "windows.lsass with use_cache=true must not write disk cache files: {unexpected_files:?}"
    );
    assert!(!syn.cache.path().join("results").exists());
    assert!(!syn.cache.path().join("partial").exists());
}
