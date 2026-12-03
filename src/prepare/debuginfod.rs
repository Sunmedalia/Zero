//! Optional elfutils `debuginfod` client (`/buildid/<hex>/debuginfo`).
//!
//! Strictly routes every transfer through `crate::symbols::http` (native rustls
//! HTTPS-only, hard size cap, immediate `Job` cancellation) and enforces `--offline`.
//! Never contacts any server unless explicitly invoked with configured HTTPS URLs
//! (CLI `--debuginfod-url` or `DEBUGINFOD_URLS` allowlist). Every downloaded ELF
//! has its `.note.gnu.build-id` verified against the requested Build ID before caching.

use super::{build_id, stages};
use crate::{
    Job,
    image::digest_reader,
    store,
    symbols::{http, is_not_found},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    fs::{self, File},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    time::Duration,
};

/// Upper bound for a single kernel debuginfo ELF downloaded via debuginfod.
pub const MAX_DEBUGINFO_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SERVERS: usize = 16;

/// Well-known official Linux distribution HTTPS debuginfod endpoints (reference only;
/// never contacted unless explicitly configured by the user).
pub const OFFICIAL_SERVERS: &[&str] = &[
    "https://debuginfod.elfutils.org",
    "https://debuginfod.debian.net",
    "https://debuginfod.ubuntu.com",
    "https://debuginfod.fedoraproject.org",
    "https://debuginfod.archlinux.org",
    "https://debuginfod.opensuse.org",
    "https://debuginfod.centos.org",
    "https://debuginfod.kali.org",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebuginfodArtifact {
    pub path: PathBuf,
    pub build_id: String,
    pub sha256: String,
    pub url: Option<String>,
    pub cached: bool,
}

/// Validate a single debuginfod server base URL under strict HTTPS-only policy.
pub fn validate_server_url(raw: &str) -> Result<String> {
    validate_server_url_inner(raw, true)
}

/// Whether `raw` is a valid HTTPS URL matching one of `OFFICIAL_SERVERS` (case-insensitive origin).
pub fn is_official_server(raw: &str) -> bool {
    let Ok(normalized) = validate_server_url(raw) else {
        return false;
    };
    let lower = normalized.to_ascii_lowercase();
    OFFICIAL_SERVERS.contains(&lower.as_str())
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    let [first_seg, ..] = ip.segments();
    let is_link_local = (first_seg & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_link_local
}

fn extract_host(authority: &str) -> Result<&str> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .with_context(|| format!("debuginfod IPv6 主机格式无效: {authority}"))?;
        ensure!(
            host.parse::<Ipv6Addr>().is_ok(),
            "debuginfod IPv6 地址无效: {authority}"
        );
        if !tail.is_empty() {
            let port_str = tail
                .strip_prefix(':')
                .with_context(|| format!("debuginfod 端口格式无效: {authority}"))?;
            let port = port_str
                .parse::<u16>()
                .with_context(|| format!("debuginfod 端口无效: {authority}"))?;
            ensure!(port != 0, "debuginfod 端口不能为 0: {authority}");
        }
        return Ok(host);
    }
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            ensure!(
                !port_str.contains(':'),
                "debuginfod 主机名包含多个冒号: {authority}"
            );
            let port = port_str
                .parse::<u16>()
                .with_context(|| format!("debuginfod 端口无效: {authority}"))?;
            ensure!(port != 0, "debuginfod 端口不能为 0: {authority}");
            h
        }
        None => authority,
    };
    ensure!(
        !host.is_empty()
            && !host.starts_with(['.', '-'])
            && !host.ends_with(['.', '-'])
            && !host.contains(".."),
        "debuginfod 服务器主机名无效: {authority}"
    );
    Ok(host)
}

fn validate_server_url_inner(raw: &str, https_only: bool) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "debuginfod 服务器 URL 不能为空");
    ensure!(
        !trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
        "debuginfod 服务器 URL 包含非法空白或控制字符"
    );
    let rest = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if !https_only && let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else {
        bail!("debuginfod 仅允许 HTTPS 服务器 URL（已拒绝: {trimmed}）");
    };
    ensure!(
        !rest.contains(['?', '#', '@']),
        "debuginfod 服务器 URL 不允许携带凭据、查询参数或片段: {trimmed}"
    );
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, path),
        None => (rest, ""),
    };
    ensure!(!authority.is_empty(), "debuginfod 服务器 URL 缺少主机名");
    let valid_authority = authority
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    ensure!(valid_authority, "debuginfod 服务器主机名无效: {authority}");
    let host = extract_host(authority)?;
    if https_only {
        let lower_host = host.to_ascii_lowercase();
        ensure!(
            lower_host != "localhost" && !lower_host.ends_with(".localhost"),
            "debuginfod 生产 URL 不允许指向回环主机: {trimmed}"
        );
        if let Ok(ip) = host.parse::<IpAddr>() {
            let forbidden = match ip {
                IpAddr::V4(v4) => is_forbidden_ipv4(v4),
                IpAddr::V6(v6) => is_forbidden_ipv6(v6),
            };
            ensure!(
                !forbidden,
                "debuginfod 生产 URL 不允许指向回环、未指定或链路本地 IP: {trimmed}"
            );
        }
    }
    if !path.is_empty() {
        let valid_path = path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'));
        ensure!(
            valid_path,
            "debuginfod 服务器路径包含不允许的字符（禁止 %、\\ 等编码或转义字符）: {trimmed}"
        );
        for segment in path.trim_end_matches('/').split('/') {
            ensure!(
                !segment.is_empty() && segment != ".." && segment != ".",
                "debuginfod 服务器 URL 不允许包含空路径段或相对路径段: {trimmed}"
            );
        }
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

/// Resolve and validate debuginfod servers from explicit CLI URLs or `DEBUGINFOD_URLS`.
///
/// Explicit URLs take precedence when non-empty. Otherwise `env_urls` (space-separated
/// per the elfutils specification) is parsed. Returns an empty `Vec` if neither is set.
pub fn parse_server_urls(explicit: &[String], env_urls: Option<&str>) -> Result<Vec<String>> {
    parse_server_urls_inner(explicit, env_urls, true)
}

fn parse_server_urls_inner(
    explicit: &[String],
    env_urls: Option<&str>,
    https_only: bool,
) -> Result<Vec<String>> {
    let raw_entries: Vec<&str> = if !explicit.is_empty() {
        explicit
            .iter()
            .flat_map(|item| item.split_ascii_whitespace())
            .collect()
    } else if let Some(env_value) = env_urls {
        env_value.split_ascii_whitespace().collect()
    } else {
        Vec::new()
    };
    let mut servers = Vec::new();
    for entry in raw_entries {
        ensure!(
            servers.len() < MAX_SERVERS,
            "debuginfod 服务器列表超过 {MAX_SERVERS} 个上限"
        );
        let validated = validate_server_url_inner(entry, https_only)?;
        if !servers.contains(&validated) {
            servers.push(validated);
        }
    }
    Ok(servers)
}

/// Read configured servers from explicit arguments or the process `DEBUGINFOD_URLS` env var.
pub fn configured_servers(explicit: &[String]) -> Result<Vec<String>> {
    let env_value = std::env::var("DEBUGINFOD_URLS").ok();
    parse_server_urls(explicit, env_value.as_deref())
}

fn has_any_cached_debuginfo(cache: &Path) -> bool {
    let Ok(entries) = fs::read_dir(cache.join("symbols/build/debuginfod")) else {
        return false;
    };
    entries
        .flatten()
        .any(|entry| entry.path().join("debuginfo").is_file())
}

fn validate_request_with_env(
    explicit_build_id: Option<&str>,
    debuginfod_urls: &[String],
    env_urls: Option<&str>,
    cache: &Path,
    network: bool,
) -> Result<(Option<String>, Vec<String>)> {
    let normalized_id = explicit_build_id
        .map(build_id::normalize_build_id)
        .transpose()?;
    let servers = parse_server_urls(debuginfod_urls, env_urls)?;
    if network && servers.is_empty() {
        let has_cached = match &normalized_id {
            Some(id) => cache
                .join("symbols/build/debuginfod")
                .join(id)
                .join("debuginfo")
                .is_file(),
            None => has_any_cached_debuginfo(cache),
        };
        ensure!(
            has_cached,
            "未配置 debuginfod 服务器；请通过 --debuginfod-url 指定 HTTPS 地址，或设置 DEBUGINFOD_URLS 环境变量白名单（如 {}）",
            OFFICIAL_SERVERS.join(" ")
        );
    }
    Ok((normalized_id, servers))
}

/// Validate debuginfod parameters before expensive image hashing or Build ID scanning.
///
/// Rejects malformed or non-HTTPS URLs immediately, normalizes an explicit Build ID
/// when provided, and in online mode fails fast when no server is configured unless
/// a matching local debuginfod cache artifact already exists.
pub fn validate_request(
    explicit_build_id: Option<&str>,
    debuginfod_urls: &[String],
    cache: &Path,
    network: bool,
) -> Result<(Option<String>, Vec<String>)> {
    let env_value = std::env::var("DEBUGINFOD_URLS").ok();
    validate_request_with_env(
        explicit_build_id,
        debuginfod_urls,
        env_value.as_deref(),
        cache,
        network,
    )
}

pub fn debuginfo_endpoint(server_base: &str, build_id: &str) -> Result<String> {
    let base = validate_server_url(server_base)?;
    let id = build_id::normalize_build_id(build_id)?;
    Ok(format!("{base}/buildid/{id}/debuginfo"))
}

fn verify_elf_matches_build_id(path: &Path, expected_build_id: &str) -> Result<()> {
    let actual = build_id::extract_from_elf_file(path)?.with_context(|| {
        format!("下载的 debuginfo 缺少 .note.gnu.build-id（期望 {expected_build_id}）")
    })?;
    ensure!(
        actual == expected_build_id,
        "debuginfo GNU Build ID 不匹配：期望 {expected_build_id}，实际 {actual}"
    );
    Ok(())
}

/// Fetch (or reuse from cache) the exact debuginfo ELF for `build_id`.
///
/// Strictly enforces HTTPS-only URLs, `--offline` (`network == false`), hard size
/// limits, `Job` cancellation, and post-download GNU Build ID verification.
pub fn fetch_debuginfo(
    build_id: &str,
    servers: &[String],
    cache: &Path,
    network: bool,
    job: &Job,
) -> Result<DebuginfodArtifact> {
    let validated_servers = parse_server_urls_inner(servers, None, true)?;
    fetch_debuginfo_inner(
        build_id,
        &validated_servers,
        cache,
        network,
        MAX_DEBUGINFO_BYTES,
        true,
        job,
    )
}

fn fetch_debuginfo_inner(
    raw_build_id: &str,
    servers: &[String],
    cache: &Path,
    network: bool,
    limit: u64,
    https_only: bool,
    job: &Job,
) -> Result<DebuginfodArtifact> {
    job.check()?;
    let id = build_id::normalize_build_id(raw_build_id)?;
    let _cache_lock = crate::cache::lock(cache, false)?;
    let root = cache.join("symbols/build/debuginfod").join(&id);
    let _artifact_lock = stages::artifact_lock(
        &root.join("download.lock"),
        "相同 Build ID 的 debuginfod 符号正在下载",
        job,
    )?;
    let target = root.join("debuginfo");
    let sidecar = root.join("source.json");

    if target.is_file() {
        match verify_elf_matches_build_id(&target, &id) {
            Ok(()) => {
                let sha256 = digest_reader(File::open(&target)?, job)?;
                let url = stages::read_json(&sidecar)
                    .and_then(|v| v.get("url").and_then(|u| u.as_str()).map(str::to_owned));
                job.report(format!("复用已验证的 debuginfod 本地缓存: {id}"));
                return Ok(DebuginfodArtifact {
                    path: target,
                    build_id: id,
                    sha256,
                    url,
                    cached: true,
                });
            }
            Err(error) => {
                let _ = fs::remove_file(&target);
                let _ = fs::remove_file(&sidecar);
                if !network {
                    return Err(error.context(format!(
                        "本地 debuginfod 缓存校验失败且处于离线模式（Build ID {id}）"
                    )));
                }
                job.report(format!(
                    "本地 debuginfod 缓存损坏，已清理并重新拉取: {error:#}"
                ));
            }
        }
    }

    ensure!(
        network,
        "离线模式且本地缺少 Build ID {id} 的 debuginfod 缓存；请取消 --offline 或提前拉取符号"
    );
    ensure!(
        !servers.is_empty(),
        "未配置 debuginfod 服务器；请通过 --debuginfod-url 指定 HTTPS 地址，或设置 DEBUGINFOD_URLS 环境变量白名单（如 {}）",
        OFFICIAL_SERVERS.join(" ")
    );

    fs::create_dir_all(&root)?;
    let mut errors = Vec::new();
    for server in servers {
        job.check()?;
        let base = validate_server_url_inner(server, https_only)?;
        let url = format!("{base}/buildid/{id}/debuginfo");
        job.report(format!("通过 debuginfod 拉取精确符号: {url}"));
        let temporary = tempfile::NamedTempFile::new_in(&root)?;
        let download_result = http::download(
            http::Request {
                url: &url,
                range: None,
                limit,
                timeout: Duration::from_secs(1800),
                https_only,
            },
            temporary.reopen()?,
            job,
        );
        match download_result {
            Ok(_) => {
                job.check()?;
                if let Err(error) = verify_elf_matches_build_id(temporary.path(), &id) {
                    errors.push(format!("{url}: {error:#}"));
                    continue;
                }
                let sha256 = digest_reader(File::open(temporary.path())?, job)?;
                temporary.as_file().sync_all()?;
                temporary.persist(&target).map_err(|e| e.error)?;
                let provenance = json!({
                    "source": "debuginfod",
                    "build_id": id,
                    "server": base,
                    "url": url,
                    "official_server": is_official_server(&base),
                    "debuginfo_sha256": sha256,
                });
                store::atomic_write(&sidecar, &serde_json::to_vec_pretty(&provenance)?)?;
                job.report(format!("已通过 debuginfod 获取并验证 Build ID {id}"));
                return Ok(DebuginfodArtifact {
                    path: target,
                    build_id: id,
                    sha256,
                    url: Some(url),
                    cached: false,
                });
            }
            Err(error) => {
                job.check()?;
                if is_not_found(&error) {
                    errors.push(format!("{url}: HTTP 404 未收录此 Build ID"));
                } else {
                    errors.push(format!("{url}: {error:#}"));
                }
            }
        }
    }

    bail!(
        "所有配置的 debuginfod 服务器均未返回 Build ID {id} 的有效调试符号：{}",
        errors.join("；")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::atomic::Ordering,
        thread,
    };

    fn synthetic_elf_with_build_id(raw_id: &[u8]) -> Vec<u8> {
        let mut note = Vec::new();
        note.extend_from_slice(&4u32.to_le_bytes());
        note.extend_from_slice(&(raw_id.len() as u32).to_le_bytes());
        note.extend_from_slice(&3u32.to_le_bytes());
        note.extend_from_slice(b"GNU\0");
        note.extend_from_slice(raw_id);
        while !note.len().is_multiple_of(4) {
            note.push(0);
        }
        let mut elf = vec![0u8; 512];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        // PT_NOTE
        elf[64..68].copy_from_slice(&4u32.to_le_bytes());
        elf[72..80].copy_from_slice(&256u64.to_le_bytes());
        elf[96..104].copy_from_slice(&(note.len() as u64).to_le_bytes());
        elf[112..120].copy_from_slice(&4u64.to_le_bytes());
        elf[256..256 + note.len()].copy_from_slice(&note);
        elf
    }

    fn serve(responses: Vec<Vec<u8>>) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let mut heads = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                while reader.read_line(&mut head).unwrap() > 2 && !head.ends_with("\r\n\r\n") {}
                heads.push(head);
                let _ = stream.write_all(&response);
            }
            heads
        });
        (url, handle)
    }

    fn reply(status: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn url_validation_enforces_https_only_and_rejects_unsafe_forms() {
        assert_eq!(
            validate_server_url("https://debuginfod.debian.net/").unwrap(),
            "https://debuginfod.debian.net"
        );
        assert!(is_official_server("https://debuginfod.fedoraproject.org/"));
        assert!(!is_official_server("https://custom.internal.example"));
        for bad in [
            "http://debuginfod.debian.net",
            "file:///etc/passwd",
            "https://user:pass@debuginfod.debian.net",
            "https://debuginfod.debian.net?q=1",
            "https://debuginfod.debian.net#frag",
            "https://debuginfod.debian.net/../escape",
            "https://debuginfod.debian.net/%2e%2e/escape",
            "https://debuginfod.debian.net/foo\\bar",
            "https://debuginfod.debian.net//double",
            "https://localhost",
            "https://sub.localhost",
            "https://127.0.0.1",
            "https://127.0.0.1:8443",
            "https://0.0.0.0",
            "https://169.254.169.254",
            "https://[::1]",
            "https://[::]",
            "https://[fe80::1]",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:169.254.169.254]",
            "",
        ] {
            assert!(validate_server_url(bad).is_err(), "should reject: {bad}");
        }
        assert!(is_official_server("https://debuginfod.elfutils.org/"));
        assert!(is_official_server("https://DEBUGINFOD.UBUNTU.COM"));
        assert!(!is_official_server("https://mirror.corp.example"));
        assert!(!is_official_server(
            "https://debuginfod.elfutils.org/subpath"
        ));
        let parsed = parse_server_urls(
            &[],
            Some("https://debuginfod.debian.net/ https://debuginfod.ubuntu.com https://debuginfod.debian.net"),
        )
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                "https://debuginfod.debian.net",
                "https://debuginfod.ubuntu.com"
            ]
        );
    }

    #[test]
    fn production_fetch_rejects_plain_http_and_offline_before_network() {
        let dir = tempfile::tempdir().unwrap();
        let id = "0102030405060708090a0b0c0d0e0f1011121314";
        let err = fetch_debuginfo(
            id,
            &["http://127.0.0.1:9".into()],
            dir.path(),
            true,
            &Job::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("HTTPS"), "{err:#}");

        let err = fetch_debuginfo(
            id,
            &["https://debuginfod.debian.net".into()],
            dir.path(),
            false,
            &Job::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("离线模式"), "{err:#}");
    }

    #[test]
    fn fetches_verifies_build_id_caches_and_falls_back_after_404() {
        let dir = tempfile::tempdir().unwrap();
        let raw_id: [u8; 20] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
        ];
        let hex_id = "0102030405060708090a0b0c0d0e0f1011121314";
        let elf = synthetic_elf_with_build_id(&raw_id);
        let wrong_elf = synthetic_elf_with_build_id(&[0xff; 20]);

        let (s1, h1) = serve(vec![reply("404 Not Found", b"missing")]);
        let (s2, h2) = serve(vec![reply("200 OK", &wrong_elf)]);
        let (s3, h3) = serve(vec![reply("200 OK", &elf)]);

        let fetched = fetch_debuginfo_inner(
            hex_id,
            &[s1, s2, s3],
            dir.path(),
            true,
            1024 * 1024,
            false,
            &Job::default(),
        )
        .unwrap();
        assert!(!fetched.cached);
        assert_eq!(fetched.build_id, hex_id);
        assert_eq!(fs::read(&fetched.path).unwrap(), elf);

        let r1 = h1.join().unwrap();
        let _ = h2.join().unwrap();
        let r3 = h3.join().unwrap();
        assert!(r1[0].starts_with(&format!("GET /buildid/{hex_id}/debuginfo HTTP/1.1")));
        assert!(r3[0].starts_with(&format!("GET /buildid/{hex_id}/debuginfo HTTP/1.1")));

        // Cached artifact is reused even in offline mode with zero server list.
        let reused = fetch_debuginfo(hex_id, &[], dir.path(), false, &Job::default()).unwrap();
        assert!(reused.cached);
        assert_eq!(reused.path, fetched.path);
        assert_eq!(reused.sha256, fetched.sha256);
    }

    #[test]
    fn enforces_size_limit_and_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let raw_id = [0x42u8; 20];
        let hex_id = "42".repeat(20);
        let elf = synthetic_elf_with_build_id(&raw_id);
        let (s1, h1) = serve(vec![reply("200 OK", &elf)]);
        let err = fetch_debuginfo_inner(
            &hex_id,
            &[s1],
            dir.path(),
            true,
            128,
            false,
            &Job::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("大小限制"), "{err:#}");
        h1.join().unwrap();

        let job = Job::default();
        job.cancel.store(true, Ordering::Relaxed);
        let err = fetch_debuginfo(
            &hex_id,
            &["https://debuginfod.debian.net".into()],
            dir.path(),
            true,
            &job,
        )
        .unwrap_err();
        assert!(err.to_string().contains("cancelled"), "{err:#}");
    }

    #[test]
    fn validate_request_fails_fast_on_bad_url_bad_build_id_and_empty_online_servers() {
        let dir = tempfile::tempdir().unwrap();
        let err = validate_request(
            None,
            &["http://debuginfod.debian.net".into()],
            dir.path(),
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("HTTPS"), "{err:#}");

        let err =
            validate_request(None, &["https://127.0.0.1".into()], dir.path(), false).unwrap_err();
        assert!(err.to_string().contains("回环"), "{err:#}");

        let err = validate_request(
            Some("0000000000000000000000000000000000000000"),
            &["https://debuginfod.debian.net".into()],
            dir.path(),
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("全为零"), "{err:#}");

        // Valid URL + explicit Build ID normalizes cleanly.
        let (id, servers) = validate_request(
            Some("AABBCCDD01020304"),
            &["https://debuginfod.debian.net/".into()],
            dir.path(),
            true,
        )
        .unwrap();
        assert_eq!(id.as_deref(), Some("aabbccdd01020304"));
        assert_eq!(servers, vec!["https://debuginfod.debian.net"]);

        // Online mode with no servers fails early when cache is empty, unless a cached ELF exists.
        let err = validate_request_with_env(Some("aabbccdd01020304"), &[], None, dir.path(), true)
            .unwrap_err();
        assert!(
            err.to_string().contains("未配置 debuginfod 服务器"),
            "{err:#}"
        );

        let (id_env, servers_env) = validate_request_with_env(
            Some("aabbccdd01020304"),
            &[],
            Some("https://debuginfod.ubuntu.com/"),
            dir.path(),
            true,
        )
        .unwrap();
        assert_eq!(id_env.as_deref(), Some("aabbccdd01020304"));
        assert_eq!(servers_env, vec!["https://debuginfod.ubuntu.com"]);

        let cached = dir.path().join("symbols/build/debuginfod/aabbccdd01020304");
        fs::create_dir_all(&cached).unwrap();
        fs::write(cached.join("debuginfo"), b"placeholder").unwrap();
        let (id, servers) =
            validate_request_with_env(Some("aabbccdd01020304"), &[], None, dir.path(), true)
                .unwrap();
        assert_eq!(id.as_deref(), Some("aabbccdd01020304"));
        assert!(servers.is_empty());
        let (id_none, servers_none) =
            validate_request_with_env(None, &[], None, dir.path(), true).unwrap();
        assert_eq!(id_none, None);
        assert!(servers_none.is_empty());
    }
}
