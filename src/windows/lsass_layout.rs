//! Declarative version and architecture layouts for offline Windows LSA memory inspection.
//! Rejects undeclared OS builds and architectures without offset guessing.
use super::*;
use serde::Deserialize;
use std::collections::BTreeMap;

pub(super) const LAYOUTS: &str = include_str!("lsass_layouts.json");

#[derive(Clone, Debug, Deserialize)]
pub(super) struct LayoutManifest {
    pub version: String,
    #[serde(default)]
    pub identities: BTreeMap<String, String>,
    pub builds: BTreeMap<String, String>,
    pub profiles: BTreeMap<String, LsassLayout>,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct BcryptHandleLayout {
    pub size: usize,
    pub tag_offset: usize,
    pub key_ptr_offset: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct BcryptKeyLayout {
    pub size: usize,
    pub tag_offset: usize,
    pub hardkey_offset: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct LogonSessionLayout {
    pub entry_size: usize,
    pub luid_offset: usize,
    pub session_offset: usize,
    pub logon_type_offset: usize,
    pub logon_time_offset: usize,
    pub username_offset: usize,
    pub domain_offset: usize,
    pub logon_server_offset: usize,
    pub sid_offset: usize,
    pub credentials_offset: usize,
    pub supports_bucket_count: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct DecryptedPrimaryLayout {
    pub min_size: usize,
    pub is_iso_offset: Option<usize>,
    pub is_nt_offset: usize,
    pub is_lm_offset: usize,
    pub is_sha_offset: usize,
    pub is_dpapi_offset: Option<usize>,
    pub nt_hash_offset: usize,
    pub lm_hash_offset: usize,
    pub sha1_hash_offset: usize,
    pub dpapi_offset: Option<usize>,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct MsvCredentialsLayout {
    pub next_offset: usize,
    pub auth_package_id_offset: usize,
    pub primary_credentials_offset: usize,
    pub primary_next_offset: usize,
    pub primary_name_offset: usize,
    pub primary_blob_offset: usize,
    pub decrypted_primary: DecryptedPrimaryLayout,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct WdigestLayout {
    pub entry_size: usize,
    pub luid_offset: usize,
    pub username_offset: usize,
    pub domain_offset: usize,
    pub password_offset: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct KerberosLayout {
    pub avl_payload_offset: usize,
    pub entry_size: usize,
    pub luid_offset: usize,
    pub username_offset: usize,
    pub domain_offset: usize,
    #[serde(default)]
    pub cred_type_offset: Option<usize>,
    pub password_offset: usize,
    pub ticket_lists: [usize; 3],
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct TspkgLayout {
    pub avl_payload_offset: usize,
    pub luid_offset: usize,
    pub primary_ptr_offset: usize,
    pub primary_username_offset: usize,
    pub primary_domain_offset: usize,
    pub primary_password_offset: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct DpapiLayout {
    pub entry_size: usize,
    pub luid_offset: usize,
    pub key_guid_offset: usize,
    pub insert_time_offset: usize,
    pub key_size_offset: usize,
    pub key_offset: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct LsassLayout {
    pub pointer_size: usize,
    pub source: String,
    pub validation: String,
    pub bcrypt_handle: BcryptHandleLayout,
    pub bcrypt_key: BcryptKeyLayout,
    pub logon_session: LogonSessionLayout,
    pub msv_credentials: MsvCredentialsLayout,
    pub wdigest: WdigestLayout,
    pub kerberos: KerberosLayout,
    pub tspkg: TspkgLayout,
    pub dpapi: DpapiLayout,
}

#[derive(Clone, Debug)]
pub(super) struct ResolvedLayout {
    pub manifest_version: String,
    pub profile: String,
    pub layout: LsassLayout,
    pub matched_by: &'static str,
}

fn manifest() -> Result<&'static LayoutManifest> {
    static MANIFEST: std::sync::OnceLock<Result<LayoutManifest, String>> =
        std::sync::OnceLock::new();
    MANIFEST
        .get_or_init(|| serde_json::from_str(LAYOUTS).map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| anyhow::anyhow!("内置 LSASS 布局表无效: {e}"))
}

impl LsassLayout {
    pub(super) fn unicode_string_size(&self) -> usize {
        if self.pointer_size == 8 { 16 } else { 8 }
    }

    pub(super) fn validate(&self, arch: Architecture) -> Result<()> {
        ensure!(
            self.pointer_size == arch.pointer_size(),
            "LSASS 布局架构与目标架构不一致"
        );
        let ustr = self.unicode_string_size();
        ensure!(
            self.bcrypt_handle.size <= 4096
                && self.bcrypt_handle.tag_offset + 4 <= self.bcrypt_handle.size
                && self.bcrypt_handle.key_ptr_offset + self.pointer_size <= self.bcrypt_handle.size,
            "BCRYPT_HANDLE_KEY 布局越界"
        );
        ensure!(
            self.bcrypt_key.size <= 4096
                && self.bcrypt_key.tag_offset + 4 <= self.bcrypt_key.size
                && self.bcrypt_key.hardkey_offset + 4 <= self.bcrypt_key.size,
            "BCRYPT_KEY 布局越界"
        );
        let ls = &self.logon_session;
        ensure!(
            ls.entry_size <= 4096
                && ls.luid_offset + 8 <= ls.entry_size
                && ls.session_offset + 4 <= ls.entry_size
                && ls.logon_type_offset + 4 <= ls.entry_size
                && ls.logon_time_offset + 8 <= ls.entry_size
                && ls.username_offset + ustr <= ls.entry_size
                && ls.domain_offset + ustr <= ls.entry_size
                && ls.logon_server_offset + ustr <= ls.entry_size
                && ls.sid_offset + self.pointer_size <= ls.entry_size
                && ls.credentials_offset + self.pointer_size <= ls.entry_size,
            "LogonSession 布局越界"
        );
        let mc = &self.msv_credentials;
        ensure!(
            mc.next_offset <= 64
                && mc.auth_package_id_offset <= 64
                && mc.primary_credentials_offset <= 64
                && mc.primary_next_offset <= 64
                && mc.primary_name_offset <= 64
                && mc.primary_blob_offset <= 64,
            "MSV Credentials 偏移越界"
        );
        let dp = &self.msv_credentials.decrypted_primary;
        ensure!(
            dp.min_size <= 4096
                && dp.is_nt_offset < dp.min_size
                && dp.is_lm_offset < dp.min_size
                && dp.is_sha_offset < dp.min_size
                && dp.is_dpapi_offset.is_none_or(|o| o < dp.min_size)
                && dp.is_iso_offset.is_none_or(|o| o < dp.min_size)
                && dp.nt_hash_offset + 16 <= dp.min_size
                && dp.lm_hash_offset + 16 <= dp.min_size
                && dp.sha1_hash_offset + 20 <= dp.min_size
                && dp.dpapi_offset.is_none_or(|o| o + 16 <= dp.min_size),
            "MSV Primary 解密布局越界"
        );
        let wd = &self.wdigest;
        ensure!(
            wd.entry_size <= 4096
                && wd.luid_offset + 8 <= wd.entry_size
                && wd.username_offset + ustr <= wd.entry_size
                && wd.domain_offset + ustr <= wd.entry_size
                && wd.password_offset + ustr <= wd.entry_size,
            "WDigest 布局越界"
        );
        let kb = &self.kerberos;
        ensure!(
            kb.avl_payload_offset == self.pointer_size * 4
                && kb.entry_size <= 4096
                && kb.luid_offset + 8 <= kb.entry_size
                && kb.username_offset + ustr <= kb.entry_size
                && kb.domain_offset + ustr <= kb.entry_size
                && kb.cred_type_offset.is_none_or(|o| o + 4 <= kb.entry_size)
                && kb.password_offset + ustr <= kb.entry_size
                && kb
                    .ticket_lists
                    .iter()
                    .all(|&o| o + self.pointer_size * 2 <= kb.entry_size),
            "Kerberos 布局越界"
        );
        let ts = &self.tspkg;
        ensure!(
            ts.avl_payload_offset == self.pointer_size * 4,
            "TSPkg AVL 头部偏移无效"
        );
        let dpapi = &self.dpapi;
        ensure!(
            dpapi.entry_size <= 4096
                && dpapi.luid_offset + 8 <= dpapi.entry_size
                && dpapi.key_guid_offset + 16 <= dpapi.entry_size
                && dpapi.insert_time_offset + 8 <= dpapi.entry_size
                && dpapi.key_size_offset + 4 <= dpapi.entry_size
                && dpapi.key_offset <= dpapi.entry_size,
            "DPAPI MasterKey 缓存布局越界"
        );
        Ok(())
    }
}

/// Strictly select a declared LSASS layout by exact module PDB identity or `(arch, os_build)`.
/// Unknown builds or unsupported architectures fail explicitly without guessing.
pub(super) fn select_layout(
    arch: Architecture,
    build: u32,
    lsasrv_pdb: Option<&PdbIdentity>,
) -> Result<ResolvedLayout> {
    let arch_name = match arch {
        Architecture::X64 => "x64",
        Architecture::X86 => "x86",
        Architecture::Arm64 => bail!("不支持: windows.lsass 尚未声明 ARM64 架构布局"),
        Architecture::Auto => bail!("不支持: 无法确定 Windows 架构，拒绝猜测 LSASS 布局"),
    };
    let data = manifest()?;
    let (profile_name, matched_by) = if let Some(id) = lsasrv_pdb
        && let Some(profile) = data.identities.get(&id.key())
    {
        (profile.as_str(), "exact-module-pdb")
    } else {
        let key = format!("{arch_name}:{build}");
        let profile = data.builds.get(&key).with_context(|| {
            format!("不支持: windows.lsass 未声明 {arch_name} build {build} 布局（绝不猜测偏移）")
        })?;
        (profile.as_str(), "declared-os-build")
    };
    let suffix = format!("_{arch_name}");
    ensure!(
        profile_name.ends_with(&suffix),
        "LSASS 布局表配置与架构不一致: {profile_name}"
    );
    let layout = data
        .profiles
        .get(profile_name)
        .with_context(|| format!("LSASS 布局表缺少配置项: {profile_name}"))?
        .clone();
    layout.validate(arch)?;
    Ok(ResolvedLayout {
        manifest_version: data.version.clone(),
        profile: profile_name.to_owned(),
        layout,
        matched_by,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_declared_lsass_profile_validates_and_rejects_unknown_builds() {
        let data = manifest().unwrap();
        assert!(!data.version.is_empty());
        assert!(!data.builds.is_empty());
        for (name, profile) in &data.profiles {
            let arch = if name.ends_with("_x64") {
                Architecture::X64
            } else if name.ends_with("_x86") {
                Architecture::X86
            } else {
                panic!("unexpected profile architecture suffix: {name}");
            };
            profile.validate(arch).unwrap();
            assert_eq!(profile.validation, "synthetic");
        }
        for (key, profile_name) in &data.builds {
            assert!(
                data.profiles.contains_key(profile_name),
                "missing profile {profile_name} for {key}"
            );
            let (arch_str, build_str) = key.split_once(':').unwrap();
            let arch = if arch_str == "x64" {
                Architecture::X64
            } else {
                Architecture::X86
            };
            let build: u32 = build_str.parse().unwrap();
            let resolved = select_layout(arch, build, None).unwrap();
            assert_eq!(resolved.profile, *profile_name);
        }
        // Unknown build, NT5 Server 2003 (3790), and ARM64 must all be rejected.
        assert!(select_layout(Architecture::X64, 99999, None).is_err());
        assert!(select_layout(Architecture::X64, 3790, None).is_err());
        assert!(select_layout(Architecture::X86, 3790, None).is_err());
        assert!(select_layout(Architecture::Arm64, 22621, None).is_err());

        // Independent real Windows C-struct offset assertions (mimikatz/pypykatz verified):
        let win7_64 = select_layout(Architecture::X64, 7601, None).unwrap().layout;
        assert_eq!(win7_64.bcrypt_key.hardkey_offset, 24); // KIWI_BCRYPT_KEY x64 = 0x18
        assert_eq!(win7_64.logon_session.luid_offset, 112); // LIST_61 x64 = 0x70
        assert_eq!(win7_64.logon_session.sid_offset, 176); // 0xb0
        assert_eq!(win7_64.logon_session.logon_type_offset, 184); // 0xb8
        assert_eq!(win7_64.logon_session.session_offset, 188); // 0xbc

        let win8_64 = select_layout(Architecture::X64, 9200, None).unwrap().layout;
        assert_eq!(win8_64.bcrypt_key.hardkey_offset, 40); // KIWI_BCRYPT_KEY8 x64 = 0x28
        assert_eq!(win8_64.logon_session.sid_offset, 192); // LIST_62 x64 = 0xc0
        assert_eq!(win8_64.logon_session.logon_type_offset, 200); // 0xc8
        assert_eq!(win8_64.logon_session.session_offset, 216); // 0xd8

        let win10_1507_64 = select_layout(Architecture::X64, 10240, None)
            .unwrap()
            .layout;
        assert_eq!(
            win10_1507_64
                .msv_credentials
                .decrypted_primary
                .is_iso_offset,
            Some(32)
        );
        assert_eq!(
            win10_1507_64
                .msv_credentials
                .decrypted_primary
                .nt_hash_offset,
            38
        );

        let win10_19041_64 = select_layout(Architecture::X64, 19041, None)
            .unwrap()
            .layout;
        assert_eq!(win10_19041_64.bcrypt_key.hardkey_offset, 56); // KIWI_BCRYPT_KEY81 x64 = 0x38
        assert_eq!(win10_19041_64.logon_session.luid_offset, 112); // 0x70
        assert_eq!(win10_19041_64.logon_session.username_offset, 144); // 0x90
        assert_eq!(win10_19041_64.logon_session.domain_offset, 160); // 0xa0
        assert_eq!(win10_19041_64.logon_session.sid_offset, 208); // 0xd0
        assert_eq!(win10_19041_64.logon_session.logon_type_offset, 216); // 0xd8
        assert_eq!(win10_19041_64.logon_session.session_offset, 232); // 0xe8
        assert_eq!(win10_19041_64.logon_session.logon_time_offset, 240); // 0xf0
        assert_eq!(win10_19041_64.logon_session.logon_server_offset, 248); // 0xf8
        assert_eq!(win10_19041_64.logon_session.credentials_offset, 264); // 0x108
        let dp1607 = &win10_19041_64.msv_credentials.decrypted_primary;
        assert_eq!(dp1607.min_size, 126);
        assert_eq!(dp1607.is_iso_offset, Some(40));
        assert_eq!(dp1607.is_dpapi_offset, Some(44));
        assert_eq!(dp1607.dpapi_offset, Some(54)); // 0x36
        assert_eq!(dp1607.nt_hash_offset, 74); // 0x4a
        assert_eq!(dp1607.lm_hash_offset, 90); // 0x5a
        assert_eq!(dp1607.sha1_hash_offset, 106); // 0x6a
        assert_eq!(win10_19041_64.kerberos.luid_offset, 72);
        assert_eq!(win10_19041_64.kerberos.password_offset, 184);
        assert_eq!(win10_19041_64.tspkg.luid_offset, 112);
        assert_eq!(win10_19041_64.tspkg.primary_ptr_offset, 136);
        assert_eq!(win10_19041_64.tspkg.primary_domain_offset, 8);
        assert_eq!(win10_19041_64.tspkg.primary_username_offset, 24);
        assert_eq!(win10_19041_64.tspkg.primary_password_offset, 40);

        let win7_86 = select_layout(Architecture::X86, 7601, None).unwrap().layout;
        assert_eq!(win7_86.bcrypt_key.hardkey_offset, 24);
        assert_eq!(win7_86.wdigest.luid_offset, 16);
        assert_eq!(win7_86.wdigest.username_offset, 32);
        assert_eq!(win7_86.wdigest.password_offset, 48);

        let win10_86 = select_layout(Architecture::X86, 19041, None)
            .unwrap()
            .layout;
        assert_eq!(win10_86.bcrypt_key.hardkey_offset, 52); // KIWI_BCRYPT_KEY81 x86 = 0x34
        assert_eq!(win10_86.logon_session.luid_offset, 64);
        assert_eq!(win10_86.logon_session.sid_offset, 124);
        assert_eq!(win10_86.logon_session.logon_type_offset, 128);
        assert_eq!(win10_86.logon_session.session_offset, 136);
    }
}
