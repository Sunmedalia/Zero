//! Cloud-native Linux container context and isolation-boundary clue analysis (`linux.containers`).
//! Inspired by Tracee / Inspektor Gadget metadata models; strictly ISF-driven, read-only,
//! and review-lead-only (never treats structural clues as verdicts, and preserves partial bounds).
use super::*;
use crate::analysis::Options;
use crate::bytes::JsonKey as _;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_CGROUP_SUBSYS: u64 = 64;
const MAX_ENV_BYTES: u64 = 8192;

/// High-risk Linux capabilities frequently relevant to container escape review.
const HIGH_RISK_CAPS: &[(u32, &str)] = &[
    (2, "dac_read_search"),
    (12, "net_admin"),
    (16, "sys_module"),
    (17, "sys_rawio"),
    (19, "sys_ptrace"),
    (21, "sys_admin"),
    (38, "perfmon"),
    (39, "bpf"),
    (40, "checkpoint_restore"),
];

const PRIVILEGED_CORE_MASK: u64 = (1u64 << 21) | (1u64 << 16) | (1u64 << 17);

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
struct Namespaces {
    mnt: Option<u64>,
    pid: Option<u64>,
    net: Option<u64>,
    uts: Option<u64>,
    ipc: Option<u64>,
    cgroup: Option<u64>,
    #[serde(skip_serializing)]
    mnt_ptr: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    uts_nodename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid_level: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
struct CgroupEntry {
    version: &'static str,
    subsystem: String,
    path: String,
}

#[derive(Clone, Debug, Default)]
struct CachedCgroups {
    entries: Vec<CgroupEntry>,
    issues: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
struct ContainerIdentity {
    runtime: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pod_uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qos_class: Option<String>,
    is_conmon: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
struct OverlayMount {
    mount_id: u64,
    merged: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    upperdir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workdir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lowerdir: Option<String>,
    devname: String,
    mount_flags: String,
}

#[derive(Clone, Debug, Default)]
struct MountNsInspection {
    overlays: Vec<OverlayMount>,
    root_sb: Option<u64>,
    root_dev: Option<u64>,
    host_root_clues: Vec<String>,
    mount_count: usize,
    issues: Vec<String>,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
struct ContainerSummary {
    runtime: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pod_uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qos_class: Option<String>,
    cgroup_version: String,
    cgroup_paths: BTreeSet<String>,
    pids: Vec<String>,
    process_names: BTreeSet<String>,
    hostnames: BTreeSet<String>,
    k8s_env_hints: BTreeSet<String>,
    overlays: Vec<OverlayMount>,
    namespaces: Option<Namespaces>,
    anomaly_clues: BTreeSet<String>,
}

fn is_hex_id(text: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Normalize a 36-char UUID written with either `-` or `_` separators, or a 32-hex UUID.
fn normalize_uuid(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    if lower.len() == 36 {
        let normalized = lower.replace('_', "-");
        let parts: Vec<&str> = normalized.split('-').collect();
        if parts.len() == 5
            && parts.first().is_some_and(|p| is_hex_id(p, 8, 8))
            && parts.get(1).is_some_and(|p| is_hex_id(p, 4, 4))
            && parts.get(2).is_some_and(|p| is_hex_id(p, 4, 4))
            && parts.get(3).is_some_and(|p| is_hex_id(p, 4, 4))
            && parts.get(4).is_some_and(|p| is_hex_id(p, 12, 12))
        {
            return Some(normalized);
        }
    } else if is_hex_id(&lower, 32, 32) {
        let a = lower.get(0..8)?;
        let b = lower.get(8..12)?;
        let c = lower.get(12..16)?;
        let d = lower.get(16..20)?;
        let e = lower.get(20..32)?;
        return Some(format!("{a}-{b}-{c}-{d}-{e}"));
    }
    None
}

fn strip_unit_suffix(segment: &str) -> &str {
    segment
        .strip_suffix(".scope")
        .or_else(|| segment.strip_suffix(".slice"))
        .or_else(|| segment.strip_suffix(".service"))
        .unwrap_or(segment)
}

fn extract_pod_uid(segment: &str) -> Option<(String, Option<&'static str>)> {
    let trimmed = strip_unit_suffix(segment);
    let lower = trimmed.to_ascii_lowercase();
    let qos = if lower.contains("burstable") {
        Some("burstable")
    } else if lower.contains("besteffort") {
        Some("besteffort")
    } else if lower.starts_with("kubepods-pod") || lower.starts_with("pod") {
        Some("guaranteed")
    } else {
        None
    };
    let pos = lower.rfind("pod")?;
    let candidate = trimmed.get(pos + 3..)?;
    let uid = normalize_uuid(candidate)?;
    Some((uid, qos))
}

/// Parse a Linux cgroup v1/v2 path into runtime, Container ID, and Kubernetes Pod UID.
fn parse_cgroup_path(path: &str) -> ContainerIdentity {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut id = ContainerIdentity {
        runtime: "host".into(),
        ..Default::default()
    };
    let mut in_kubepods = false;

    for segment in &segments {
        let lower = segment.to_ascii_lowercase();
        if lower.starts_with("kubepods") {
            in_kubepods = true;
            if lower.contains("burstable") && id.qos_class.is_none() {
                id.qos_class = Some("burstable".into());
            } else if lower.contains("besteffort") && id.qos_class.is_none() {
                id.qos_class = Some("besteffort".into());
            }
        } else if in_kubepods && id.qos_class.is_none() {
            if lower == "burstable" {
                id.qos_class = Some("burstable".into());
            } else if lower == "besteffort" {
                id.qos_class = Some("besteffort".into());
            }
        }
        if id.pod_uid.is_none()
            && let Some((uid, qos)) = extract_pod_uid(segment)
        {
            id.pod_uid = Some(uid);
            if id.qos_class.is_none()
                && let Some(q) = qos
            {
                id.qos_class = Some(q.into());
            }
        }
    }

    // Walk segments deepest-first to tolerate cgroup v2 child sub-cgroups (e.g. `.../container`).
    for (idx, segment) in segments.iter().enumerate().rev() {
        let stripped = strip_unit_suffix(segment);
        let lower = stripped.to_ascii_lowercase();
        let parent = idx
            .checked_sub(1)
            .and_then(|p| segments.get(p))
            .map(|s| strip_unit_suffix(s).to_ascii_lowercase());

        if let Some(rest) = lower.strip_prefix("cri-containerd-")
            && is_hex_id(rest, 12, 64)
        {
            id.runtime = "containerd".into();
            id.container_id = Some(rest.into());
            break;
        }
        if let Some(rest) = lower.strip_prefix("containerd-")
            && is_hex_id(rest, 12, 64)
        {
            id.runtime = "containerd".into();
            id.container_id = Some(rest.into());
            break;
        }
        if let Some(rest) = lower.strip_prefix("docker-")
            && is_hex_id(rest, 12, 64)
        {
            id.runtime = "docker".into();
            id.container_id = Some(rest.into());
            break;
        }
        if let Some(rest) = lower.strip_prefix("crio-conmon-")
            && is_hex_id(rest, 12, 64)
        {
            id.runtime = "cri-o".into();
            id.container_id = Some(rest.into());
            id.is_conmon = true;
            break;
        }
        if let Some(rest) = lower.strip_prefix("crio-")
            && is_hex_id(rest, 12, 64)
        {
            id.runtime = "cri-o".into();
            id.container_id = Some(rest.into());
            break;
        }
        if let Some(rest) = lower.strip_prefix("libpod-conmon-")
            && is_hex_id(rest, 12, 64)
        {
            id.runtime = "podman".into();
            id.container_id = Some(rest.into());
            id.is_conmon = true;
            break;
        }
        if let Some(rest) = lower.strip_prefix("libpod-")
            && is_hex_id(rest, 12, 64)
        {
            id.runtime = "podman".into();
            id.container_id = Some(rest.into());
            break;
        }
        if let Some(rest) = stripped.strip_prefix("lxc.payload.")
            && !rest.is_empty()
        {
            id.runtime = "lxc".into();
            id.container_id = Some(rest.into());
            break;
        }
        if is_hex_id(&lower, 12, 64) {
            match parent.as_deref() {
                Some("docker" | "docker-ce") => {
                    id.runtime = "docker".into();
                    id.container_id = Some(lower);
                    break;
                }
                Some("k8s.io" | "default" | "containerd") if lower.len() == 64 => {
                    id.runtime = "containerd".into();
                    id.container_id = Some(lower);
                    break;
                }
                Some(p) if (in_kubepods || p.starts_with("pod")) && lower.len() == 64 => {
                    id.runtime = "kubernetes".into();
                    id.container_id = Some(lower);
                    break;
                }
                _ => {}
            }
        }
    }

    if id.runtime == "host" && (in_kubepods || id.pod_uid.is_some()) {
        id.runtime = "kubernetes".into();
    }
    id
}

/// Extract runtime and optional container ID hints from an OverlayFS mount's paths.
fn parse_overlay_runtime_hints(overlay: &OverlayMount) -> Option<(&'static str, Option<String>)> {
    let candidates = [
        Some(overlay.merged.as_str()),
        overlay.upperdir.as_deref(),
        overlay.workdir.as_deref(),
        overlay.lowerdir.as_deref(),
    ];
    for text in candidates.into_iter().flatten() {
        if text.contains("/docker/overlay2/") || text.contains("/docker/overlay/") {
            return Some(("docker", None));
        }
        if let Some(after) = text.split("io.containerd.runtime.v2.task/").nth(1) {
            let parts: Vec<&str> = after.split('/').collect();
            let cid = parts
                .get(1)
                .filter(|s| is_hex_id(s, 12, 64))
                .map(|s| s.to_ascii_lowercase());
            return Some(("containerd", cid));
        }
        if text.contains("io.containerd.snapshotter") || text.contains("/var/lib/containerd/") {
            return Some(("containerd", None));
        }
        if text.contains("/containers/storage/overlay") {
            return Some(("cri-o", None));
        }
    }
    None
}

fn high_risk_cap_names(mask: u64) -> Vec<&'static str> {
    HIGH_RISK_CAPS
        .iter()
        .filter_map(|&(bit, name)| (mask & (1u64 << bit) != 0).then_some(name))
        .collect()
}

fn format_namespaces(ns: &Namespaces, host: Option<&Namespaces>) -> String {
    let fmt = |label: &str, value: Option<u64>, baseline: Option<u64>| -> String {
        match value {
            Some(v) => {
                let diff = baseline.is_some_and(|b| b != v);
                if diff {
                    format!("{label}:{v}*")
                } else {
                    format!("{label}:{v}")
                }
            }
            None => format!("{label}:N/A"),
        }
    };
    [
        fmt("mnt", ns.mnt, host.and_then(|h| h.mnt)),
        fmt("pid", ns.pid, host.and_then(|h| h.pid)),
        fmt("net", ns.net, host.and_then(|h| h.net)),
        fmt("uts", ns.uts, host.and_then(|h| h.uts)),
        fmt("ipc", ns.ipc, host.and_then(|h| h.ipc)),
        fmt("cgroup", ns.cgroup, host.and_then(|h| h.cgroup)),
    ]
    .join(" ")
}

fn overlay_matches_container(overlay: &OverlayMount, container_id: &str) -> bool {
    if parse_overlay_runtime_hints(overlay)
        .and_then(|(_, cid)| cid)
        .is_some_and(|cid| cid.eq_ignore_ascii_case(container_id))
    {
        return true;
    }
    let cid_lower = container_id.to_ascii_lowercase();
    [
        Some(overlay.merged.as_str()),
        overlay.upperdir.as_deref(),
        overlay.workdir.as_deref(),
        overlay.lowerdir.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|text| text.to_ascii_lowercase().contains(&cid_lower))
}

fn format_overlays(overlays: &[OverlayMount]) -> String {
    if overlays.is_empty() {
        return "-".into();
    }
    overlays
        .iter()
        .map(|o| {
            let mut parts = vec![format!("merged={}", o.merged)];
            if let Some(upper) = &o.upperdir {
                parts.push(format!("upperdir={upper}"));
            }
            parts.join(" ")
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn decode_mount_rw(flags: u64, sb_flags: Option<u64>) -> bool {
    flags & 0x40 == 0 && sb_flags.is_none_or(|f| f & 0x01 == 0)
}

fn sensitive_host_mount_target(mount_point: &str) -> bool {
    let lower = mount_point.to_ascii_lowercase();
    lower.ends_with("/docker.sock")
        || lower.ends_with("/containerd.sock")
        || lower.ends_with("/crio.sock")
        || lower == "/proc/kcore"
        || lower == "/host"
        || lower == "/hostfs"
        || lower.starts_with("/host/")
        || lower.starts_with("/hostfs/")
}

fn evaluate_anomaly_clues(
    identity: &ContainerIdentity,
    ns: &Namespaces,
    host: Option<&Namespaces>,
    high_risk_caps: &[&'static str],
    cap_mask: u64,
    mount_info: Option<&MountNsInspection>,
) -> Vec<String> {
    let mut clues = Vec::new();
    let is_container = identity.runtime != "host" || identity.container_id.is_some();
    let non_root_mnt =
        ns.mnt.is_some() && host.and_then(|h| h.mnt).is_some_and(|b| Some(b) != ns.mnt);
    let non_root_pid =
        ns.pid.is_some() && host.and_then(|h| h.pid).is_some_and(|b| Some(b) != ns.pid);
    let non_root_net =
        ns.net.is_some() && host.and_then(|h| h.net).is_some_and(|b| Some(b) != ns.net);
    let non_root_ipc =
        ns.ipc.is_some() && host.and_then(|h| h.ipc).is_some_and(|b| Some(b) != ns.ipc);
    let non_root_uts =
        ns.uts.is_some() && host.and_then(|h| h.uts).is_some_and(|b| Some(b) != ns.uts);
    let non_root_cgroup = ns.cgroup.is_some()
        && host
            .and_then(|h| h.cgroup)
            .is_some_and(|b| Some(b) != ns.cgroup);
    let any_non_root_ns = non_root_mnt
        || non_root_pid
        || non_root_net
        || non_root_ipc
        || non_root_uts
        || non_root_cgroup;

    if is_container && !identity.is_conmon {
        if let Some(host) = host {
            if ns.pid.is_some() && ns.pid == host.pid {
                clues.push("SHARED_HOST_PID_NS".into());
            }
            if ns.net.is_some() && ns.net == host.net {
                clues.push("SHARED_HOST_NET_NS".into());
            }
            if ns.mnt.is_some() && ns.mnt == host.mnt {
                clues.push("SHARED_HOST_MNT_NS".into());
            }
            if ns.ipc.is_some() && ns.ipc == host.ipc {
                clues.push("SHARED_HOST_IPC_NS".into());
            }
        }
    } else if !is_container && non_root_pid {
        clues.push("UNCONTAINED_PID_NAMESPACE".into());
    }

    let check_caps = if identity.is_conmon {
        any_non_root_ns
    } else {
        is_container || any_non_root_ns
    };
    if check_caps && !high_risk_caps.is_empty() {
        clues.push(format!(
            "NON_ROOT_NS_HIGH_RISK_CAPS({})",
            high_risk_caps.join(",")
        ));
        if (cap_mask & PRIVILEGED_CORE_MASK) == PRIVILEGED_CORE_MASK {
            clues.push("PRIVILEGED_CONTAINER_CAPS".into());
        }
    }

    if ((is_container && !identity.is_conmon) || non_root_mnt)
        && let Some(mount_info) = mount_info
    {
        for clue in &mount_info.host_root_clues {
            clues.push(clue.clone());
        }
    }

    clues
}

impl Linux<'_> {
    fn ns_inum(&self, ptr: u64, struct_name: &str) -> Result<Option<u64>> {
        if ptr == 0 {
            return Ok(None);
        }
        if self.isf.field(struct_name, "ns").is_ok() && self.isf.field("ns_common", "inum").is_ok()
        {
            Ok(Some(self.number(ptr, struct_name, "ns.inum")?))
        } else if self.isf.field(struct_name, "proc_inum").is_ok() {
            Ok(Some(self.number(ptr, struct_name, "proc_inum")?))
        } else {
            Ok(None)
        }
    }

    fn pid_ns_field(&self) -> Result<&'static str> {
        if self.isf.field("nsproxy", "pid_ns_for_children").is_ok() {
            Ok("pid_ns_for_children")
        } else if self.isf.field("nsproxy", "pid_ns").is_ok() {
            Ok("pid_ns")
        } else {
            bail!("不支持: 缺少 nsproxy.pid_ns_for_children / nsproxy.pid_ns")
        }
    }

    fn read_nsproxy(
        &self,
        proxy: u64,
        pid_field: &str,
        has_cgroup_ns: bool,
        issues: &mut Vec<String>,
    ) -> Result<Namespaces> {
        let mut ns = Namespaces::default();
        if proxy == 0 {
            return Ok(ns);
        }
        let mnt_ptr = self.number(proxy, "nsproxy", "mnt_ns")?;
        ns.mnt_ptr = mnt_ptr;
        match self.ns_inum(mnt_ptr, "mnt_namespace") {
            Ok(v) => ns.mnt = v,
            Err(e) => issues.push(format!("mnt_ns @ {mnt_ptr:#x}: {e:#}")),
        }
        let pid_ptr = self.number(proxy, "nsproxy", pid_field)?;
        match self.ns_inum(pid_ptr, "pid_namespace") {
            Ok(v) => ns.pid = v,
            Err(e) => issues.push(format!("pid_ns @ {pid_ptr:#x}: {e:#}")),
        }
        if pid_ptr != 0 && self.isf.field("pid_namespace", "level").is_ok() {
            ns.pid_level = self.number(pid_ptr, "pid_namespace", "level").ok();
        }
        let net_ptr = self.number(proxy, "nsproxy", "net_ns")?;
        match self.ns_inum(net_ptr, "net") {
            Ok(v) => ns.net = v,
            Err(e) => issues.push(format!("net_ns @ {net_ptr:#x}: {e:#}")),
        }
        let uts_ptr = self.number(proxy, "nsproxy", "uts_ns")?;
        match self.ns_inum(uts_ptr, "uts_namespace") {
            Ok(v) => ns.uts = v,
            Err(e) => issues.push(format!("uts_ns @ {uts_ptr:#x}: {e:#}")),
        }
        if uts_ptr != 0
            && self.isf.field("uts_namespace", "name").is_ok()
            && self.isf.field("new_utsname", "nodename").is_ok()
        {
            match self
                .field_address(uts_ptr, "uts_namespace", "name")
                .and_then(|name| self.string(name, "new_utsname", "nodename"))
            {
                Ok(host) if !host.is_empty() => ns.uts_nodename = Some(host),
                Ok(_) => {}
                Err(e) => issues.push(format!("uts_ns nodename @ {uts_ptr:#x}: {e:#}")),
            }
        }
        let ipc_ptr = self.number(proxy, "nsproxy", "ipc_ns")?;
        match self.ns_inum(ipc_ptr, "ipc_namespace") {
            Ok(v) => ns.ipc = v,
            Err(e) => issues.push(format!("ipc_ns @ {ipc_ptr:#x}: {e:#}")),
        }
        if has_cgroup_ns {
            let cgroup_ptr = self.number(proxy, "nsproxy", "cgroup_ns")?;
            match self.ns_inum(cgroup_ptr, "cgroup_namespace") {
                Ok(v) => ns.cgroup = v,
                Err(e) => issues.push(format!("cgroup_ns @ {cgroup_ptr:#x}: {e:#}")),
            }
        }
        Ok(ns)
    }

    fn cgroup_path(&self, cgrp: u64, job: &Job) -> Result<String> {
        ensure!(cgrp != 0, "cgroup 指针为空");
        if self.isf.field("cgroup", "kn").is_ok() {
            // Linux 6.13+ renamed `kernfs_node.parent` to RCU-annotated `__parent`.
            let parent_field = if self.isf.field("kernfs_node", "parent").is_ok() {
                "parent"
            } else if self.isf.field("kernfs_node", "__parent").is_ok() {
                "__parent"
            } else {
                bail!("ISF 缺少 kernfs_node.parent / kernfs_node.__parent 字段");
            };
            ensure!(
                self.isf.field("kernfs_node", "name").is_ok(),
                "ISF 缺少 kernfs_node.name 字段"
            );
            let mut kn = self.number(cgrp, "cgroup", "kn")?;
            ensure!(kn != 0, "cgroup.kn 为空");
            let mut parts = Vec::new();
            let mut seen = HashSet::new();
            for _ in 0..DEPTH_LIMIT {
                job.check()?;
                ensure!(seen.insert(kn), "kernfs_node 父链循环 @ {}", hex(kn));
                let parent = self.number(kn, "kernfs_node", parent_field)?;
                let name_ptr = self.number(kn, "kernfs_node", "name")?;
                if name_ptr != 0 {
                    let name = self.kernel_text(name_ptr, 256)?;
                    if !name.is_empty() && name != "/" {
                        parts.push(name);
                    }
                }
                if parent == 0 || parent == kn {
                    parts.reverse();
                    return Ok(format!("/{}", parts.join("/")));
                }
                kn = parent;
            }
            bail!("cgroup kernfs 深度超过 {DEPTH_LIMIT}")
        } else if self.isf.field("cgroup", "dentry").is_ok() {
            let dentry = self.number(cgrp, "cgroup", "dentry")?;
            if dentry == 0 {
                Ok("/".into())
            } else {
                self.dentry_path(dentry)
            }
        } else {
            bail!("ISF 缺少 cgroup.kn 或 cgroup.dentry 路径字段")
        }
    }

    fn read_cgroups_cached(
        &self,
        css_set: u64,
        cache: &mut HashMap<u64, CachedCgroups>,
        job: &Job,
    ) -> Result<CachedCgroups> {
        if css_set == 0 {
            return Ok(CachedCgroups::default());
        }
        if let Some(cached) = cache.get(&css_set) {
            return Ok(cached.clone());
        }
        let mut out = CachedCgroups::default();
        let mut seen_paths: HashSet<(&'static str, String)> = HashSet::new();
        let mut dfl_ptr = 0u64;

        if self.isf.field("css_set", "dfl_cgrp").is_ok() {
            match self.number(css_set, "css_set", "dfl_cgrp") {
                Ok(ptr) if ptr != 0 => {
                    dfl_ptr = ptr;
                    match self.cgroup_path(ptr, job) {
                        Ok(path) => {
                            if seen_paths.insert(("v2", path.clone())) {
                                out.entries.push(CgroupEntry {
                                    version: "v2",
                                    subsystem: "unified".into(),
                                    path,
                                });
                            }
                        }
                        Err(e) => {
                            job.check()?;
                            out.issues.push(format!("dfl_cgrp @ {}: {e:#}", hex(ptr)));
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => out
                    .issues
                    .push(format!("css_set.dfl_cgrp @ {}: {e:#}", hex(css_set))),
            }
        }

        if let Ok(subsys_field) = self.isf.field("css_set", "subsys") {
            let count = subsys_field["type"]
                .key("count")
                .as_u64()
                .unwrap_or(0)
                .min(MAX_CGROUP_SUBSYS);
            let width = self
                .isf
                .data
                .key("base_types")
                .get("pointer")
                .and_then(|p| p.get("size"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(8);
            let width_usize = usize::try_from(width).context("pointer size 无效")?;
            ensure!(matches!(width_usize, 4 | 8), "ISF pointer size 无效");
            let base = self.field_address(css_set, "css_set", "subsys")?;
            let has_ss = self.isf.field("cgroup_subsys_state", "ss").is_ok()
                && self.isf.field("cgroup_subsys", "name").is_ok();
            let has_root_hid = self.isf.field("cgroup", "root").is_ok()
                && self.isf.field("cgroup_root", "hierarchy_id").is_ok();

            for i in 0..count {
                job.check()?;
                let slot = add(base, i.checked_mul(width).context("subsys 偏移溢出")?)?;
                let css = match self.vm.uint(slot, width_usize) {
                    Ok(v) => v,
                    Err(e) => {
                        out.issues
                            .push(format!("css_set.subsys[{i}] @ {}: {e:#}", hex(slot)));
                        continue;
                    }
                };
                if css == 0 {
                    continue;
                }
                let cgrp = match self.number(css, "cgroup_subsys_state", "cgroup") {
                    Ok(v) => v,
                    Err(e) => {
                        out.issues
                            .push(format!("css[{i}].cgroup @ {}: {e:#}", hex(css)));
                        continue;
                    }
                };
                if cgrp == 0 || (dfl_ptr != 0 && cgrp == dfl_ptr) {
                    continue;
                }
                let version = if has_root_hid {
                    match self
                        .number(cgrp, "cgroup", "root")
                        .and_then(|root| self.number(root, "cgroup_root", "hierarchy_id"))
                    {
                        Ok(0) => "v2",
                        Ok(_) => "v1",
                        Err(_) => "v1",
                    }
                } else {
                    "v1"
                };
                let subsystem = if has_ss {
                    self.number(css, "cgroup_subsys_state", "ss")
                        .ok()
                        .filter(|&ss| ss != 0)
                        .and_then(|ss| self.number(ss, "cgroup_subsys", "name").ok())
                        .filter(|&ptr| ptr != 0)
                        .and_then(|ptr| self.kernel_text(ptr, 64).ok())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("subsys{i}"))
                } else {
                    format!("subsys{i}")
                };
                match self.cgroup_path(cgrp, job) {
                    Ok(path) => {
                        if seen_paths.insert((version, path.clone())) {
                            out.entries.push(CgroupEntry {
                                version,
                                subsystem,
                                path,
                            });
                        }
                    }
                    Err(e) => {
                        job.check()?;
                        out.issues
                            .push(format!("cgroup[{subsystem}] @ {}: {e:#}", hex(cgrp)));
                    }
                }
            }
        }

        cache.insert(css_set, out.clone());
        Ok(out)
    }

    fn read_overlay_config(
        &self,
        sb: u64,
        issues: &mut Vec<String>,
        job: &Job,
    ) -> Result<(Option<String>, Option<String>, Option<String>)> {
        job.check()?;
        if self.isf.field("super_block", "s_fs_info").is_err()
            || self.isf.field("ovl_fs", "config").is_err()
        {
            return Ok((None, None, None));
        }
        let fs_info = match self.number(sb, "super_block", "s_fs_info") {
            Ok(v) => v,
            Err(e) => {
                job.check()?;
                issues.push(format!("overlay s_fs_info @ {}: {e:#}", hex(sb)));
                return Ok((None, None, None));
            }
        };
        if fs_info == 0 {
            return Ok((None, None, None));
        }
        let config = match self.field_address(fs_info, "ovl_fs", "config") {
            Ok(v) => v,
            Err(e) => {
                job.check()?;
                issues.push(format!("ovl_fs.config @ {}: {e:#}", hex(fs_info)));
                return Ok((None, None, None));
            }
        };
        let mut read_opt = |field: &str| -> Result<Option<String>> {
            job.check()?;
            if self.isf.field("ovl_config", field).is_err() {
                return Ok(None);
            }
            let ptr = match self.number(config, "ovl_config", field) {
                Ok(p) => p,
                Err(e) => {
                    job.check()?;
                    issues.push(format!("ovl_config.{field} @ {}: {e:#}", hex(config)));
                    return Ok(None);
                }
            };
            if ptr == 0 {
                return Ok(None);
            }
            match self.kernel_text(ptr, 4096) {
                Ok(text) => Ok((!text.is_empty()).then_some(text)),
                Err(e) => {
                    job.check()?;
                    issues.push(format!("ovl_config.{field} 字符串 @ {}: {e:#}", hex(ptr)));
                    Ok(None)
                }
            }
        };
        let upper = read_opt("upperdir")?;
        let work = read_opt("workdir")?;
        let lower = read_opt("lowerdir")?;
        Ok((upper, work, lower))
    }

    fn mount_inspection_supported(&self) -> bool {
        let common = self.isf.field("vfsmount", "mnt_root").is_ok()
            && self.isf.field("vfsmount", "mnt_sb").is_ok()
            && self.isf.field("vfsmount", "mnt_flags").is_ok()
            && self.isf.field("super_block", "s_type").is_ok()
            && self.isf.field("file_system_type", "name").is_ok();
        if !common {
            return false;
        }
        if self.modern_mount() {
            self.isf.field("mnt_namespace", "root").is_ok()
                && self.isf.field("mount", "mnt_mounts").is_ok()
                && self.isf.field("mount", "mnt_child").is_ok()
                && self.isf.field("mount", "mnt").is_ok()
                && self.isf.field("mount", "mnt_id").is_ok()
                && self.isf.field("mount", "mnt_devname").is_ok()
        } else {
            self.isf.field("mnt_namespace", "list").is_ok()
                && self.isf.field("vfsmount", "mnt_list").is_ok()
                && self.isf.field("vfsmount", "mnt_id").is_ok()
                && self.isf.field("vfsmount", "mnt_devname").is_ok()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_mount_ns(
        &self,
        mnt_ns: u64,
        check_non_host_clues: bool,
        ovl_supported: bool,
        host_root_sb: Option<u64>,
        host_root_dev: Option<u64>,
        cache: &mut HashMap<u64, MountNsInspection>,
        job: &Job,
    ) -> Result<MountNsInspection> {
        if mnt_ns == 0 {
            return Ok(MountNsInspection::default());
        }
        if let Some(cached) = cache.get(&mnt_ns) {
            return Ok(cached.clone());
        }
        let mut info = MountNsInspection::default();
        let modern = self.modern_mount();

        let entries: Vec<(u64, u64, u64, u64, u64, u64)> = if modern {
            let offset = self.isf.offset("mount", "mnt")?;
            let root = self.number(mnt_ns, "mnt_namespace", "root")?;
            let mut stack = if root != 0 { vec![root] } else { Vec::new() };
            let mut seen = HashSet::new();
            let mut list = Vec::new();
            while let Some(m) = stack.pop() {
                job.check()?;
                if m == 0 || !seen.insert(m) || seen.len() > LIMIT {
                    info.issues.push(format!("挂载树循环或上限 @ {}", hex(m)));
                    break;
                }
                match self.list_objects(
                    self.field_address(m, "mount", "mnt_mounts")?,
                    self.isf.offset("mount", "mnt_child")?,
                    job,
                ) {
                    Ok(kids) => stack.extend(kids.into_iter().rev()),
                    Err(e) => {
                        job.check()?;
                        info.issues.push(format!("mnt_mounts @ {}: {e:#}", hex(m)));
                    }
                }
                let read = (|| -> Result<(u64, u64, u64, u64, u64, u64)> {
                    let vfs = add(m, offset)?;
                    Ok((
                        self.number(m, "mount", "mnt_id")?,
                        self.number(vfs, "vfsmount", "mnt_sb")?,
                        vfs,
                        self.number(vfs, "vfsmount", "mnt_root")?,
                        self.number(m, "mount", "mnt_devname")?,
                        self.number(vfs, "vfsmount", "mnt_flags")?,
                    ))
                })();
                match read {
                    Ok(item) => list.push(item),
                    Err(e) => info.issues.push(format!("mount @ {}: {e:#}", hex(m))),
                }
            }
            list
        } else {
            let head = self.field_address(mnt_ns, "mnt_namespace", "list")?;
            let offset = self.isf.offset("vfsmount", "mnt_list")?;
            let mut list = Vec::new();
            match self.list_objects(head, offset, job) {
                Ok(mounts) => {
                    for m in mounts {
                        job.check()?;
                        let read = (|| -> Result<(u64, u64, u64, u64, u64, u64)> {
                            Ok((
                                self.number(m, "vfsmount", "mnt_id")?,
                                self.number(m, "vfsmount", "mnt_sb")?,
                                m,
                                self.number(m, "vfsmount", "mnt_root")?,
                                self.number(m, "vfsmount", "mnt_devname")?,
                                self.number(m, "vfsmount", "mnt_flags")?,
                            ))
                        })();
                        match read {
                            Ok(item) => list.push(item),
                            Err(e) => info.issues.push(format!("vfsmount @ {}: {e:#}", hex(m))),
                        }
                    }
                }
                Err(e) => {
                    job.check()?;
                    info.issues
                        .push(format!("mnt_namespace.list @ {}: {e:#}", hex(mnt_ns)));
                }
            }
            list
        };

        info.mount_count = entries.len();
        let mut noted_missing_ovl = false;
        for (mount_id, sb, vfs, mnt_root, dev_ptr, mnt_flags) in entries {
            job.check()?;
            let fstype = match self
                .number(sb, "super_block", "s_type")
                .and_then(|ty| self.number(ty, "file_system_type", "name"))
                .and_then(|ptr| self.kernel_text(ptr, 128))
            {
                Ok(v) => v,
                Err(e) => {
                    job.check()?;
                    info.issues
                        .push(format!("mount {mount_id} fstype @ {}: {e:#}", hex(sb)));
                    continue;
                }
            };
            let mount_point = match self.resolve_path(mnt_root, vfs, None, job) {
                Ok(p) => p,
                Err(e) => {
                    job.check()?;
                    info.issues.push(format!(
                        "mount {mount_id} mount_point @ {}: {e:#}",
                        hex(mnt_root)
                    ));
                    "[unresolved]".into()
                }
            };
            let root_path: Option<String> = match self.dentry_path(mnt_root) {
                Ok(p) => Some(p),
                Err(e) => {
                    job.check()?;
                    info.issues.push(format!(
                        "mount {mount_id} dentry_path @ {}: {e:#}",
                        hex(mnt_root)
                    ));
                    None
                }
            };
            let devname = if dev_ptr == 0 {
                "none".into()
            } else {
                match self.kernel_text(dev_ptr, 4096) {
                    Ok(v) => v,
                    Err(e) => {
                        job.check()?;
                        info.issues.push(format!(
                            "mount {mount_id} devname @ {}: {e:#}",
                            hex(dev_ptr)
                        ));
                        "[unreadable]".into()
                    }
                }
            };
            let s_dev = self.number(sb, "super_block", "s_dev").ok();
            let sb_flags = self.number(sb, "super_block", "s_flags").ok();
            let is_rw = decode_mount_rw(mnt_flags, sb_flags);

            if mount_point == "/" && info.root_sb.is_none() {
                info.root_sb = Some(sb);
                info.root_dev = s_dev;
            }

            if fstype == "overlay" || fstype == "overlayfs" {
                let (upperdir, workdir, lowerdir) = if ovl_supported {
                    self.read_overlay_config(sb, &mut info.issues, job)?
                } else {
                    if !noted_missing_ovl {
                        info.issues.push(
                            "发现 overlay 挂载但 ISF 缺少 super_block.s_fs_info 或 ovl_fs.config，无法解析 upperdir/workdir/lowerdir"
                                .into(),
                        );
                        noted_missing_ovl = true;
                    }
                    (None, None, None)
                };
                info.overlays.push(OverlayMount {
                    mount_id,
                    merged: mount_point.clone(),
                    upperdir,
                    workdir,
                    lowerdir,
                    devname: devname.clone(),
                    mount_flags: if is_rw { "rw".into() } else { "ro".into() },
                });
            }

            if check_non_host_clues {
                if sensitive_host_mount_target(&mount_point) {
                    info.host_root_clues
                        .push(format!("SENSITIVE_HOST_MOUNT({mount_point})"));
                } else if root_path.as_deref() == Some("/") && is_rw {
                    let matches_host_sb = host_root_sb.is_some_and(|hsb| hsb != 0 && hsb == sb);
                    let matches_host_dev = host_root_dev.is_some_and(|hd| {
                        hd != 0
                            && s_dev == Some(hd)
                            && matches!(fstype.as_str(), "ext4" | "ext3" | "ext2" | "xfs" | "btrfs")
                    });
                    if matches_host_sb || matches_host_dev {
                        info.host_root_clues
                            .push(format!("HOST_ROOT_MOUNT_VISIBLE({mount_point})"));
                    }
                }
            }
        }

        cache.insert(mnt_ns, info.clone());
        Ok(info)
    }

    /// Optional bounded read of container-relevant environment hints (only safe metadata keys).
    fn container_env_hints(&self, task: u64, job: &Job) -> Vec<String> {
        if self.isf.field("task_struct", "mm").is_err()
            || self.isf.field("mm_struct", "env_start").is_err()
            || self.isf.field("mm_struct", "env_end").is_err()
            || self.isf.field("mm_struct", "pgd").is_err()
        {
            return Vec::new();
        }
        let Ok(mm) = self.number(task, "task_struct", "mm") else {
            return Vec::new();
        };
        if mm == 0 {
            return Vec::new();
        }
        let (Ok(start), Ok(end)) = (
            self.number(mm, "mm_struct", "env_start"),
            self.number(mm, "mm_struct", "env_end"),
        ) else {
            return Vec::new();
        };
        let Some(length) = end
            .checked_sub(start)
            .filter(|&len| (1..=MAX_ENV_BYTES).contains(&len))
        else {
            return Vec::new();
        };
        let Ok(len_usize) = usize::try_from(length) else {
            return Vec::new();
        };
        let Ok(Some(vm)) = self.process_vm(task) else {
            return Vec::new();
        };
        let mut bytes = vec![0u8; len_usize];
        if vm.read(start, &mut bytes).is_err() {
            return Vec::new();
        }
        let mut hints = Vec::new();
        for entry in nul_strings(&bytes) {
            if job.check().is_err() {
                break;
            }
            if let Some((key, value)) = entry.split_once('=')
                && matches!(
                    key,
                    "KUBERNETES_SERVICE_HOST" | "HOSTNAME" | "container" | "CONTAINER_NAME"
                )
            {
                hints.push(format!("{key}={value}"));
            }
        }
        hints
    }

    fn read_task_high_risk_caps(&self, task: u64, cap_last: Option<i64>) -> Result<Option<u64>> {
        let cred_field = if self.isf.field("task_struct", "real_cred").is_ok() {
            "real_cred"
        } else if self.isf.field("task_struct", "cred").is_ok() {
            "cred"
        } else {
            return Ok(None);
        };
        if self.isf.field("cred", "cap_effective").is_err()
            && self.isf.field("cred", "cap_permitted").is_err()
        {
            return Ok(None);
        }
        let cred = self.number(task, "task_struct", cred_field)?;
        ensure!(cred != 0, "{cred_field} 指针为空");
        let eff = if self.isf.field("cred", "cap_effective").is_ok() {
            self.capability_value(cred, "cap_effective")?
        } else {
            0
        };
        let perm = if self.isf.field("cred", "cap_permitted").is_ok() {
            self.capability_value(cred, "cap_permitted")?
        } else {
            0
        };
        let full = match cap_last {
            Some(last) if last < 0 => 0,
            Some(last) if last >= 63 => u64::MAX,
            Some(last) => (1u64 << (last + 1)) - 1,
            None => u64::MAX,
        };
        Ok(Some((eff | perm) & full))
    }

    pub(super) fn linux_containers(&self, options: &Options, job: &Job) -> Result<Results> {
        let pid_field = self.pid_ns_field()?;
        self.require(&[
            ("task_struct", "nsproxy"),
            ("nsproxy", "mnt_ns"),
            ("nsproxy", pid_field),
            ("nsproxy", "net_ns"),
            ("nsproxy", "uts_ns"),
            ("nsproxy", "ipc_ns"),
        ])?;
        let has_cgroup_ns = self.isf.field("nsproxy", "cgroup_ns").is_ok();
        let has_task_cgroups = self.isf.field("task_struct", "cgroups").is_ok();
        let mount_supported = self.mount_inspection_supported();
        let ovl_supported = self.isf.field("super_block", "s_fs_info").is_ok()
            && self.isf.field("ovl_fs", "config").is_ok();
        let cap_last = self.capabilities_last().ok();

        let (mut result, tasks) = self.tasks(Plugin::LinuxContainers, job)?;
        let pids: BTreeSet<u32> = options.pids.iter().copied().chain(options.pid).collect();

        if !has_task_cgroups {
            partial(
                &mut result,
                "linux.containers",
                anyhow::anyhow!("ISF 缺少 task_struct.cgroups，cgroup 路径与容器 ID 识别受限"),
            );
        }
        if !mount_supported {
            partial(
                &mut result,
                "linux.containers",
                anyhow::anyhow!("ISF 缺少完整挂载表字段，OverlayFS 与宿主根挂载交叉检测受限"),
            );
        }

        // Establish host baseline namespaces from init_nsproxy -> init_task.nsproxy -> PID 1.
        let mut host_source = "unavailable";
        let mut host_issues = Vec::new();
        let mut host_ns: Option<Namespaces> = None;
        let has_any_ns = |ns: &Namespaces| {
            ns.mnt.is_some()
                || ns.pid.is_some()
                || ns.net.is_some()
                || ns.uts.is_some()
                || ns.ipc.is_some()
                || ns.cgroup.is_some()
        };
        if let Ok(addr) = self.isf.address("init_nsproxy") {
            match self.read_nsproxy(addr, pid_field, has_cgroup_ns, &mut host_issues) {
                Ok(ns) if has_any_ns(&ns) => {
                    host_source = "init_nsproxy";
                    host_ns = Some(ns);
                }
                Ok(_) => partial(
                    &mut result,
                    "host baseline init_nsproxy",
                    anyhow::anyhow!("init_nsproxy 中未读取到有效 namespace inum"),
                ),
                Err(e) => partial(&mut result, "host baseline init_nsproxy", e),
            }
        }
        if host_ns.is_none()
            && let Ok(init_task) = self.isf.address("init_task")
        {
            match self
                .number(init_task, "task_struct", "nsproxy")
                .and_then(|p| self.read_nsproxy(p, pid_field, has_cgroup_ns, &mut host_issues))
            {
                Ok(ns) if has_any_ns(&ns) => {
                    host_source = "init_task.nsproxy";
                    host_ns = Some(ns);
                }
                Ok(_) => partial(
                    &mut result,
                    "host baseline init_task",
                    anyhow::anyhow!("init_task.nsproxy 中未读取到有效 namespace inum"),
                ),
                Err(e) => partial(&mut result, "host baseline init_task", e),
            }
        }
        if host_ns.is_none()
            && let Some(pid1) = tasks.iter().find(|t| t.pid == "1")
        {
            match self
                .number(pid1.address, "task_struct", "nsproxy")
                .and_then(|p| self.read_nsproxy(p, pid_field, has_cgroup_ns, &mut host_issues))
            {
                Ok(ns) if has_any_ns(&ns) => {
                    host_source = "pid_1.nsproxy";
                    host_ns = Some(ns);
                }
                Ok(_) => partial(
                    &mut result,
                    "host baseline pid 1",
                    anyhow::anyhow!("PID 1 nsproxy 中未读取到有效 namespace inum"),
                ),
                Err(e) => partial(&mut result, "host baseline pid 1", e),
            }
        }
        for issue in host_issues {
            partial(
                &mut result,
                "host baseline namespaces",
                anyhow::anyhow!(issue),
            );
        }
        if host_ns.is_none() {
            partial(
                &mut result,
                "host baseline",
                anyhow::anyhow!("无法建立宿主机基线命名空间，命名空间逃逸交叉检测受限"),
            );
        }

        let mut mount_cache: HashMap<u64, MountNsInspection> = HashMap::new();
        let mut cgroup_cache: HashMap<u64, CachedCgroups> = HashMap::new();
        let mut reported_mount_issues: HashSet<u64> = HashSet::new();
        let (host_root_sb, host_root_dev) = if mount_supported
            && let Some(host_mnt_ptr) = host_ns.as_ref().map(|h| h.mnt_ptr).filter(|&p| p != 0)
        {
            match self.inspect_mount_ns(
                host_mnt_ptr,
                false,
                ovl_supported,
                None,
                None,
                &mut mount_cache,
                job,
            ) {
                Ok(info) => {
                    if !info.issues.is_empty() {
                        reported_mount_issues.insert(host_mnt_ptr);
                    }
                    for issue in info.issues {
                        partial(&mut result, "host mnt_ns", anyhow::anyhow!(issue));
                    }
                    (info.root_sb, info.root_dev)
                }
                Err(e) => {
                    job.check()?;
                    partial(&mut result, "host mnt_ns", e);
                    (None, None)
                }
            }
        } else {
            (None, None)
        };

        let mut by_container: BTreeMap<String, ContainerSummary> = BTreeMap::new();
        let mut reported_cgroup_issues: HashSet<u64> = HashSet::new();
        let mut total_anomalies = 0usize;

        for task in tasks {
            job.check()?;
            if !pids.is_empty() && !task.pid.parse::<u32>().is_ok_and(|pid| pids.contains(&pid)) {
                continue;
            }
            let addr = task.address;
            let ppid = self
                .task_parent_tgid(addr)
                .map(|p| p.to_string())
                .unwrap_or_else(|_| "N/A".into());

            // 1. Namespaces
            let mut ns_issues = Vec::new();
            let ns = match self.number(addr, "task_struct", "nsproxy") {
                Ok(proxy) => {
                    match self.read_nsproxy(proxy, pid_field, has_cgroup_ns, &mut ns_issues) {
                        Ok(ns) => ns,
                        Err(e) => {
                            partial(&mut result, format!("PID {} nsproxy", task.pid), e);
                            Namespaces::default()
                        }
                    }
                }
                Err(e) => {
                    partial(&mut result, format!("PID {} nsproxy", task.pid), e);
                    Namespaces::default()
                }
            };
            for issue in ns_issues {
                partial(
                    &mut result,
                    format!("PID {} namespaces", task.pid),
                    anyhow::anyhow!(issue),
                );
            }

            // 2. Cgroups v1/v2
            let cgroup_data = if has_task_cgroups {
                match self.number(addr, "task_struct", "cgroups") {
                    Ok(css_set) => {
                        match self.read_cgroups_cached(css_set, &mut cgroup_cache, job) {
                            Ok(data) => {
                                if !data.issues.is_empty() && reported_cgroup_issues.insert(css_set)
                                {
                                    for issue in &data.issues {
                                        partial(
                                            &mut result,
                                            format!("PID {} cgroups", task.pid),
                                            anyhow::anyhow!(issue.clone()),
                                        );
                                    }
                                }
                                Some(data)
                            }
                            Err(e) => {
                                job.check()?;
                                partial(&mut result, format!("PID {} cgroups", task.pid), e);
                                None
                            }
                        }
                    }
                    Err(e) => {
                        partial(&mut result, format!("PID {} task.cgroups", task.pid), e);
                        None
                    }
                }
            } else {
                None
            };

            let (cgroup_version, primary_cgroup_path, mut identity) = if let Some(data) =
                &cgroup_data
            {
                let has_v2 = data.entries.iter().any(|e| e.version == "v2");
                let has_v1 = data.entries.iter().any(|e| e.version == "v1");
                let version = match (has_v1, has_v2) {
                    (true, true) => "hybrid",
                    (false, true) => "v2",
                    (true, false) => "v1",
                    (false, false) => "N/A",
                };
                let mut chosen_path = String::from("/");
                let mut chosen_id = ContainerIdentity {
                    runtime: "host".into(),
                    ..Default::default()
                };
                for entry in &data.entries {
                    let parsed = parse_cgroup_path(&entry.path);
                    let better = parsed.container_id.is_some() && chosen_id.container_id.is_none()
                        || (parsed.runtime != "host" && chosen_id.runtime == "host")
                        || (chosen_id.runtime == "host" && entry.path.len() > chosen_path.len());
                    if better {
                        chosen_path = entry.path.clone();
                        chosen_id = parsed;
                    }
                }
                if data.entries.is_empty() {
                    chosen_path = "N/A".into();
                }
                (version.to_owned(), chosen_path, chosen_id)
            } else {
                (
                    "N/A".into(),
                    "N/A".into(),
                    ContainerIdentity {
                        runtime: "unknown".into(),
                        ..Default::default()
                    },
                )
            };

            // 3. Mount namespace & OverlayFS correlation
            let is_host_mnt = host_ns
                .as_ref()
                .is_some_and(|h| h.mnt_ptr != 0 && h.mnt_ptr == ns.mnt_ptr);
            let non_host_mnt = host_ns.is_some() && !is_host_mnt;
            let mount_info = if mount_supported && ns.mnt_ptr != 0 {
                match self.inspect_mount_ns(
                    ns.mnt_ptr,
                    non_host_mnt,
                    ovl_supported,
                    host_root_sb,
                    host_root_dev,
                    &mut mount_cache,
                    job,
                ) {
                    Ok(info) => {
                        if !info.issues.is_empty() && reported_mount_issues.insert(ns.mnt_ptr) {
                            for issue in &info.issues {
                                partial(
                                    &mut result,
                                    format!("PID {} mnt_ns {}", task.pid, hex(ns.mnt_ptr)),
                                    anyhow::anyhow!(issue.clone()),
                                );
                            }
                        }
                        Some(info)
                    }
                    Err(e) => {
                        job.check()?;
                        partial(&mut result, format!("PID {} mnt_ns", task.pid), e);
                        None
                    }
                }
            } else {
                None
            };

            // Only backfill runtime/container_id from OverlayFS mounts inside a verified non-host
            // mount namespace; the host mnt_ns on containerd/Docker nodes mounts every container's
            // rootfs and must never reclassify host daemons as containers.
            if non_host_mnt && let Some(info) = &mount_info {
                for overlay in &info.overlays {
                    if let Some((ovl_runtime, ovl_cid)) = parse_overlay_runtime_hints(overlay) {
                        if matches!(identity.runtime.as_str(), "kubernetes" | "unknown" | "host") {
                            identity.runtime = ovl_runtime.into();
                        }
                        if identity.container_id.is_none()
                            && let Some(cid) = ovl_cid
                        {
                            identity.container_id = Some(cid);
                        }
                    }
                }
            }

            let relevant_overlays: Vec<OverlayMount> = match &mount_info {
                Some(info) if non_host_mnt => info.overlays.clone(),
                Some(info) => match identity.container_id.as_deref() {
                    Some(cid) => info
                        .overlays
                        .iter()
                        .filter(|ovl| overlay_matches_container(ovl, cid))
                        .cloned()
                        .collect(),
                    None => Vec::new(),
                },
                None => Vec::new(),
            };

            // 4. Capabilities
            let (cap_mask, high_risk_caps, cap_cell) =
                match self.read_task_high_risk_caps(addr, cap_last) {
                    Ok(Some(mask)) => {
                        let names = high_risk_cap_names(mask);
                        let cell = if names.is_empty() {
                            "-".into()
                        } else {
                            names.join(",")
                        };
                        (mask, names, cell)
                    }
                    Ok(None) => (0, Vec::new(), "N/A".into()),
                    Err(e) => {
                        partial(&mut result, format!("PID {} capabilities", task.pid), e);
                        (0, Vec::new(), "N/A".into())
                    }
                };

            // 5. Isolation boundary anomaly clues (review-only structural leads)
            let clues = evaluate_anomaly_clues(
                &identity,
                &ns,
                host_ns.as_ref(),
                &high_risk_caps,
                cap_mask,
                mount_info.as_ref(),
            );
            if !clues.is_empty() {
                total_anomalies += 1;
            }
            let clue_cell = if clues.is_empty() {
                "-".into()
            } else {
                format!("待复核线索: {}", clues.join("; "))
            };

            let env_hints = if identity.runtime != "host" {
                self.container_env_hints(addr, job)
            } else {
                Vec::new()
            };

            // 6. Aggregate into container-dimension summary when container context or non-host NS is present.
            if identity.runtime != "host" || identity.container_id.is_some() {
                let key = format!(
                    "{}:{}:{}",
                    identity.runtime,
                    identity.pod_uid.as_deref().unwrap_or("-"),
                    identity
                        .container_id
                        .as_deref()
                        .unwrap_or(&primary_cgroup_path)
                );
                let summary = by_container.entry(key).or_insert_with(|| ContainerSummary {
                    runtime: identity.runtime.clone(),
                    container_id: identity.container_id.clone(),
                    pod_uid: identity.pod_uid.clone(),
                    qos_class: identity.qos_class.clone(),
                    cgroup_version: cgroup_version.clone(),
                    overlays: relevant_overlays.clone(),
                    namespaces: Some(ns.clone()),
                    ..Default::default()
                });
                summary.pids.push(task.pid.clone());
                summary.process_names.insert(task.name.clone());
                if primary_cgroup_path != "N/A" {
                    summary.cgroup_paths.insert(primary_cgroup_path.clone());
                }
                if let Some(host_name) = &ns.uts_nodename {
                    summary.hostnames.insert(host_name.clone());
                }
                for hint in env_hints {
                    summary.k8s_env_hints.insert(hint);
                }
                for clue in &clues {
                    summary.anomaly_clues.insert(clue.clone());
                }
            }

            let overlays_cell = format_overlays(&relevant_overlays);
            result.rows.push(vec![
                task.pid,
                ppid,
                task.name,
                identity.runtime,
                identity.container_id.unwrap_or_else(|| "-".into()),
                identity.pod_uid.unwrap_or_else(|| "-".into()),
                cgroup_version,
                primary_cgroup_path,
                format_namespaces(&ns, host_ns.as_ref()),
                overlays_cell,
                cap_cell,
                clue_cell,
            ]);
            job.report(format!("linux.containers: {} 条", result.rows.len()));
        }

        if !result.kernel_identity.is_object() {
            result.kernel_identity = serde_json::json!({"system": "linux"});
        }
        *result.kernel_identity.key_mut("containers")? = serde_json::json!({
            "host_baseline_source": host_source,
            "host_namespaces": host_ns,
            "cgroup_ns_supported": has_cgroup_ns,
            "task_cgroups_supported": has_task_cgroups,
            "mount_inspection_supported": mount_supported,
            "overlay_config_supported": ovl_supported,
            "container_count": by_container.len(),
            "tasks_with_clues": total_anomalies,
            "by_container": by_container.into_values().collect::<Vec<_>>(),
            "disclaimer": "隔离边界异常均为待复核结构线索，不构成恶意或逃逸定论；缺页或缺失字段不能证明无异常"
        });
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::tests::{engine, fixture, image};
    use serde_json::json;

    fn put(b: &mut [u8], at: usize, value: u64) {
        b[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn put_str(b: &mut [u8], at: usize, text: &str) {
        let raw = text.as_bytes();
        b[at..at + raw.len()].copy_from_slice(raw);
        b[at + raw.len()] = 0;
    }

    #[test]
    fn parses_docker_containerd_crio_podman_and_kubernetes_cgroup_paths() {
        let cid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pod_under = "12345678_9abc_4def_8123_456789abcdef";
        let pod_dash = "12345678-9abc-4def-8123-456789abcdef";

        let d1 = parse_cgroup_path(&format!("/system.slice/docker-{cid}.scope"));
        assert_eq!(d1.runtime, "docker");
        assert_eq!(d1.container_id.as_deref(), Some(cid));
        assert!(d1.pod_uid.is_none());

        let d2 = parse_cgroup_path(&format!("/docker/{cid}"));
        assert_eq!(d2.runtime, "docker");
        assert_eq!(d2.container_id.as_deref(), Some(cid));

        let k_cd = parse_cgroup_path(&format!(
            "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{pod_under}.slice/cri-containerd-{cid}.scope"
        ));
        assert_eq!(k_cd.runtime, "containerd");
        assert_eq!(k_cd.container_id.as_deref(), Some(cid));
        assert_eq!(k_cd.pod_uid.as_deref(), Some(pod_dash));
        assert_eq!(k_cd.qos_class.as_deref(), Some("burstable"));

        let k_crio = parse_cgroup_path(&format!(
            "/kubepods.slice/kubepods-pod{pod_under}.slice/crio-{cid}.scope/container"
        ));
        assert_eq!(k_crio.runtime, "cri-o");
        assert_eq!(k_crio.container_id.as_deref(), Some(cid));
        assert_eq!(k_crio.pod_uid.as_deref(), Some(pod_dash));
        assert_eq!(k_crio.qos_class.as_deref(), Some("guaranteed"));

        let k_cgroupfs = parse_cgroup_path(&format!("/kubepods/besteffort/pod{pod_dash}/{cid}"));
        assert_eq!(k_cgroupfs.runtime, "kubernetes");
        assert_eq!(k_cgroupfs.container_id.as_deref(), Some(cid));
        assert_eq!(k_cgroupfs.pod_uid.as_deref(), Some(pod_dash));
        assert_eq!(k_cgroupfs.qos_class.as_deref(), Some("besteffort"));

        let podman = parse_cgroup_path(&format!(
            "/user.slice/user-1000.slice/libpod-{cid}.scope/container"
        ));
        assert_eq!(podman.runtime, "podman");
        assert_eq!(podman.container_id.as_deref(), Some(cid));

        let host = parse_cgroup_path("/system.slice/sshd.service");
        assert_eq!(host.runtime, "host");
        assert!(host.container_id.is_none());
        assert!(host.pod_uid.is_none());
    }

    fn container_fixture() -> (Vec<u8>, Isf) {
        let (mut b, mut isf) = fixture();
        // Expand task_struct with nsproxy, cgroups, real_cred.
        for (field, offset) in [("nsproxy", 72), ("cgroups", 80), ("real_cred", 88)] {
            isf.data["user_types"]["task_struct"]["fields"][field] =
                json!({"offset": offset, "type": {"kind": "pointer"}});
        }
        isf.data["user_types"]["task_struct"]["size"] = json!(112);

        let ptr = |offset| json!({"offset": offset, "type": {"kind": "pointer"}});
        let u32f = |offset| json!({"offset": offset, "type": {"kind": "base", "name": "u32"}});
        let u64f = |offset| json!({"offset": offset, "type": {"kind": "base", "name": "u64"}});
        isf.data["base_types"]["u32"] = json!({"size": 4});
        isf.data["user_types"]["ns_common"] = json!({"size": 16, "fields": {"inum": u32f(0)}});
        isf.data["user_types"]["nsproxy"] = json!({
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
            "pid_namespace",
            "net",
            "cgroup_namespace",
        ] {
            isf.data["user_types"][name] = json!({
                "size": 32,
                "fields": {"ns": {"offset": 0, "type": {"kind": "struct", "name": "ns_common"}}}
            });
        }
        isf.data["user_types"]["new_utsname"] = json!({
            "size": 65,
            "fields": {"nodename": {"offset": 0, "type": {"kind": "array", "count": 65}}}
        });
        isf.data["user_types"]["uts_namespace"]["fields"]["name"] =
            json!({"offset": 16, "type": {"kind": "struct", "name": "new_utsname"}});
        isf.data["user_types"]["uts_namespace"]["size"] = json!(96);

        isf.data["user_types"]["mnt_namespace"] = json!({
            "size": 48,
            "fields": {
                "ns": {"offset": 0, "type": {"kind": "struct", "name": "ns_common"}},
                "list": {"offset": 16, "type": {"kind": "struct", "name": "list_head"}},
            }
        });
        isf.data["user_types"]["vfsmount"] = json!({
            "size": 96,
            "fields": {
                "mnt_root": ptr(0),
                "mnt_parent": ptr(8),
                "mnt_mountpoint": ptr(16),
                "mnt_list": {"offset": 24, "type": {"kind": "struct", "name": "list_head"}},
                "mnt_id": u32f(40),
                "mnt_sb": ptr(48),
                "mnt_devname": ptr(56),
                "mnt_flags": u64f(64),
            }
        });
        isf.data["user_types"]["super_block"] = json!({
            "size": 40,
            "fields": {
                "s_dev": u32f(0),
                "s_flags": u64f(8),
                "s_type": ptr(16),
                "s_fs_info": ptr(24),
            }
        });
        isf.data["user_types"]["file_system_type"] =
            json!({"size": 16, "fields": {"name": ptr(0)}});
        isf.data["user_types"]["ovl_config"] = json!({
            "size": 24,
            "fields": {"lowerdir": ptr(0), "upperdir": ptr(8), "workdir": ptr(16)}
        });
        isf.data["user_types"]["ovl_fs"] = json!({
            "size": 32,
            "fields": {"config": {"offset": 0, "type": {"kind": "struct", "name": "ovl_config"}}}
        });
        isf.data["user_types"]["dentry"]["fields"]["d_sb"] = ptr(32);

        // Cgroups v2 (dfl_cgrp) + v1 (subsys[2]) via kernfs_node.
        isf.data["user_types"]["css_set"] = json!({
            "size": 32,
            "fields": {
                "dfl_cgrp": ptr(0),
                "subsys": {"offset": 8, "type": {"kind": "array", "count": 2, "subtype": {"kind": "pointer"}}},
            }
        });
        isf.data["user_types"]["cgroup_subsys_state"] =
            json!({"size": 16, "fields": {"cgroup": ptr(0), "ss": ptr(8)}});
        isf.data["user_types"]["cgroup_subsys"] = json!({"size": 8, "fields": {"name": ptr(0)}});
        isf.data["user_types"]["cgroup_root"] =
            json!({"size": 8, "fields": {"hierarchy_id": u32f(0)}});
        isf.data["user_types"]["cgroup"] =
            json!({"size": 16, "fields": {"kn": ptr(0), "root": ptr(8)}});
        isf.data["user_types"]["kernfs_node"] =
            json!({"size": 16, "fields": {"parent": ptr(0), "name": ptr(8)}});
        isf.data["user_types"]["kernel_cap_t"] = json!({"size": 8, "fields": {"val": u64f(0)}});
        isf.data["user_types"]["cred"] = json!({
            "size": 32,
            "fields": {
                "cap_permitted": {"offset": 0, "type": {"kind": "struct", "name": "kernel_cap_t"}},
                "cap_effective": {"offset": 8, "type": {"kind": "struct", "name": "kernel_cap_t"}},
            }
        });

        // init_nsproxy symbol at 0x10000
        isf.data["symbols"]["init_nsproxy"] = json!({"address": 0x10000});

        // Host namespaces: uts=0x10100, ipc=0x10200, mnt=0x10300, pid=0x10400, net=0x10500, cgroup=0x10600
        put(&mut b, 0x10000, 0x10100);
        put(&mut b, 0x10008, 0x10200);
        put(&mut b, 0x10010, 0x10300);
        put(&mut b, 0x10018, 0x10400);
        put(&mut b, 0x10020, 0x10500);
        put(&mut b, 0x10028, 0x10600);
        put(&mut b, 0x10100, 4026531838); // host uts
        put_str(&mut b, 0x10110, "k8s-node-01");
        put(&mut b, 0x10200, 4026531839); // host ipc
        put(&mut b, 0x10300, 4026531840); // host mnt
        put(&mut b, 0x10400, 4026531836); // host pid
        put(&mut b, 0x10500, 4026531992); // host net
        put(&mut b, 0x10600, 4026531835); // host cgroup

        // Host mount namespace list -> single ext4 root mount at 0x11000
        put(&mut b, 0x10310, 0x11018);
        put(&mut b, 0x10318, 0x11018);
        put(&mut b, 0x11000, 0x11200); // mnt_root
        put(&mut b, 0x11008, 0x11000); // mnt_parent (self)
        put(&mut b, 0x11010, 0x11200); // mnt_mountpoint
        put(&mut b, 0x11018, 0x10310); // list.next
        put(&mut b, 0x11020, 0x10310); // list.prev
        put(&mut b, 0x11028, 1); // mnt_id
        put(&mut b, 0x11030, 0x11300); // mnt_sb (host root sb!)
        put(&mut b, 0x11038, 0x11400); // devname
        put(&mut b, 0x11040, 0); // rw
        put(&mut b, 0x11200, 0x11200); // root dentry parent=self
        put(&mut b, 0x11220, 0x11300); // d_sb
        put(&mut b, 0x11300, (8u64 << 20) | 1); // s_dev = 8:1
        put(&mut b, 0x11310, 0x11380); // s_type
        put(&mut b, 0x11380, 0x113a0);
        put_str(&mut b, 0x113a0, "ext4");
        put_str(&mut b, 0x11400, "/dev/sda1");

        // Task 1 (PID 1, host init at 0xa000): uses host nsproxy, root cgroup, normal caps
        put(&mut b, 0xa048, 0x10000); // nsproxy
        put(&mut b, 0xa050, 0x12000); // cgroups -> host css_set
        put(&mut b, 0xa058, 0x12800); // real_cred -> host root caps
        put(&mut b, 0x12000, 0x12100); // dfl_cgrp
        put(&mut b, 0x12100, 0x12200); // kn
        put(&mut b, 0x12200, 0); // root kn parent=0
        put(&mut b, 0x12208, 0x12220);
        put_str(&mut b, 0x12220, "");
        put(&mut b, 0x12800, 1u64 << 21); // host PID 1 has cap_sys_admin (should NOT flag escape!)
        put(&mut b, 0x12808, 1u64 << 21);

        // Task 2 (PID 2, container at 0xa100): K8s containerd cgroup v2 + OverlayFS + escape clues!
        // Container nsproxy at 0x13000:
        //   isolated uts/ipc/mnt/cgroup, BUT shares HOST pid_ns (0x10400) & HOST net_ns (0x10500)!
        put(&mut b, 0xa148, 0x13000);
        put(&mut b, 0xa150, 0x14000); // cgroups -> container css_set
        put(&mut b, 0xa158, 0x14800); // real_cred -> CAP_SYS_ADMIN | CAP_SYS_MODULE | CAP_SYS_RAWIO
        put(&mut b, 0x13000, 0x13100); // uts_ns (isolated)
        put(&mut b, 0x13008, 0x13200); // ipc_ns (isolated)
        put(&mut b, 0x13010, 0x13300); // mnt_ns (isolated)
        put(&mut b, 0x13018, 0x10400); // pid_ns == HOST pid_ns! -> SHARED_HOST_PID_NS
        put(&mut b, 0x13020, 0x10500); // net_ns == HOST net_ns! -> SHARED_HOST_NET_NS
        put(&mut b, 0x13028, 0x13600); // cgroup_ns (isolated)
        put(&mut b, 0x13100, 4026532501);
        put_str(&mut b, 0x13110, "web-pod-7f8b");
        put(&mut b, 0x13200, 4026532502);
        put(&mut b, 0x13300, 4026532503);
        put(&mut b, 0x13600, 4026532504);

        // Container mnt_ns (0x13300) has 2 mounts:
        //   1) OverlayFS root at / (0x15000) with upperdir=/var/lib/containerd/.../fs
        //   2) Host root ext4 bind-mounted rw at /host (0x15100) using host_root_sb (0x11300)!
        put(&mut b, 0x13310, 0x15018);
        put(&mut b, 0x13318, 0x15118);
        // Mount 1: overlay at 0x15000
        put(&mut b, 0x15000, 0x15200); // mnt_root
        put(&mut b, 0x15008, 0x15000); // mnt_parent (self)
        put(&mut b, 0x15010, 0x15200); // mnt_mountpoint
        put(&mut b, 0x15018, 0x15118); // list.next -> mount 2
        put(&mut b, 0x15020, 0x13310); // list.prev -> head
        put(&mut b, 0x15028, 40); // mnt_id
        put(&mut b, 0x15030, 0x15300); // overlay sb
        put(&mut b, 0x15038, 0x15400); // devname
        put(&mut b, 0x15040, 0); // rw
        put(&mut b, 0x15200, 0x15200); // dentry root
        put(&mut b, 0x15220, 0x15300);
        put(&mut b, 0x15300, 0x33);
        put(&mut b, 0x15310, 0x15380); // s_type
        put(&mut b, 0x15318, 0x15500); // s_fs_info -> ovl_fs
        put(&mut b, 0x15380, 0x153a0);
        put_str(&mut b, 0x153a0, "overlay");
        put_str(&mut b, 0x15400, "overlay");
        put(&mut b, 0x15500, 0x15520); // lowerdir
        put(&mut b, 0x15508, 0x15580); // upperdir
        put(&mut b, 0x15510, 0x15600); // workdir
        put_str(
            &mut b,
            0x15520,
            "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs",
        );
        put_str(
            &mut b,
            0x15580,
            "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/2/fs",
        );
        put_str(
            &mut b,
            0x15600,
            "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/2/work",
        );

        // Mount 2: host root mount at /host (0x15100)
        put(&mut b, 0x15100, 0x11200); // mnt_root = host root dentry ("/")
        put(&mut b, 0x15108, 0x15000); // mnt_parent = overlay root
        put(&mut b, 0x15110, 0x15280); // mnt_mountpoint = dentry("host")
        put(&mut b, 0x15118, 0x13310); // list.next -> head
        put(&mut b, 0x15120, 0x15018); // list.prev -> mount 1
        put(&mut b, 0x15128, 41);
        put(&mut b, 0x15130, 0x11300); // host root sb!
        put(&mut b, 0x15138, 0x11400);
        put(&mut b, 0x15140, 0); // rw
        put(&mut b, 0x15280, 0x15200); // d_parent = overlay root dentry
        put(&mut b, 0x15288, 4); // qstr.len = 4
        put(&mut b, 0x15290, 0x152b0); // qstr.name = "host"
        put(&mut b, 0x152a0, 0x15300);
        put_str(&mut b, 0x152b0, "host");

        // Container cgroup v2 chain (0x14000 -> dfl_cgrp 0x14100 -> kn chain):
        //   /kubepods.slice/kubepods-burstable-pod12345678_9abc_4def_8123_456789abcdef.slice/cri-containerd-aa...aa.scope
        // Plus a cgroup v1 subsys entry pointing to /docker/bb...bb to test hybrid detection!
        put(&mut b, 0x14000, 0x14100); // dfl_cgrp
        put(&mut b, 0x14008, 0x14300); // subsys[0] -> v1 css
        put(&mut b, 0x14100, 0x14200); // dfl_cgrp.kn -> leaf
        put(&mut b, 0x14108, 0x14180); // root (hierarchy_id = 0)
        put(&mut b, 0x14200, 0x14220); // leaf.parent -> pod slice
        put(&mut b, 0x14208, 0x14400);
        put_str(
            &mut b,
            0x14400,
            "cri-containerd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope",
        );
        put(&mut b, 0x14220, 0x14240); // pod slice.parent -> kubepods.slice
        put(&mut b, 0x14228, 0x14480);
        put_str(
            &mut b,
            0x14480,
            "kubepods-burstable-pod12345678_9abc_4def_8123_456789abcdef.slice",
        );
        put(&mut b, 0x14240, 0x12200); // kubepods.slice.parent -> root kn
        put(&mut b, 0x14248, 0x14500);
        put_str(&mut b, 0x14500, "kubepods.slice");

        // v1 css at 0x14300 -> cgroup 0x14320 (root hierarchy_id = 1)
        put(&mut b, 0x14300, 0x14320);
        put(&mut b, 0x14308, 0x14360);
        put(&mut b, 0x14360, 0x14370);
        put_str(&mut b, 0x14370, "memory");
        put(&mut b, 0x14320, 0x14340);
        put(&mut b, 0x14328, 0x14380);
        put(&mut b, 0x14380, 1); // hierarchy_id = 1 (v1)
        put(&mut b, 0x14340, 0x12200);
        put(&mut b, 0x14348, 0x14520);
        put_str(&mut b, 0x14520, "legacy-v1");

        // Container real_cred caps: SYS_ADMIN(21) | SYS_MODULE(16) | SYS_RAWIO(17)
        put(&mut b, 0x14800, PRIVILEGED_CORE_MASK);
        put(&mut b, 0x14808, PRIVILEGED_CORE_MASK);

        (b, isf)
    }

    #[test]
    fn extracts_container_context_overlayfs_and_escape_clues() {
        let (b, isf) = container_fixture();
        let img = image(&b);
        let linux = engine(&img, &isf);
        let result = linux
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(result.complete, "{:?}", result.diagnostics);
        assert_eq!(result.rows.len(), 2);

        // PID 1: host process should have no escape clues even with CAP_SYS_ADMIN.
        assert_eq!(result.rows[0][0], "1");
        assert_eq!(result.rows[0][3], "host");
        assert_eq!(result.rows[0][4], "-");
        assert_eq!(result.rows[0][11], "-");

        // PID 2: K8s containerd process with hybrid cgroups, OverlayFS upperdir, and escape clues.
        let c = &result.rows[1];
        assert_eq!(c[0], "2");
        assert_eq!(c[3], "containerd");
        assert_eq!(
            c[4],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(c[5], "12345678-9abc-4def-8123-456789abcdef");
        assert_eq!(c[6], "hybrid");
        assert!(c[7].contains("cri-containerd-aaaa"));
        assert!(c[8].contains("mnt:4026532503*"));
        assert!(c[8].contains("pid:4026531836 ")); // matches host pid_ns (no '*')
        assert!(c[9].contains("merged=/"));
        assert!(c[9].contains("upperdir=/var/lib/containerd/"));
        assert!(c[10].contains("sys_admin"));
        assert!(c[11].starts_with("待复核线索:"));
        assert!(c[11].contains("SHARED_HOST_PID_NS"));
        assert!(c[11].contains("SHARED_HOST_NET_NS"));
        assert!(c[11].contains("NON_ROOT_NS_HIGH_RISK_CAPS"));
        assert!(c[11].contains("PRIVILEGED_CONTAINER_CAPS"));
        assert!(c[11].contains("SENSITIVE_HOST_MOUNT(/host)"));

        // Container-dimension aggregation in kernel_identity.
        let meta = &result.kernel_identity["containers"];
        assert_eq!(meta["container_count"], 1);
        assert_eq!(meta["tasks_with_clues"], 1);
        assert_eq!(meta["by_container"][0]["runtime"], "containerd");
        assert_eq!(meta["by_container"][0]["hostnames"][0], "web-pod-7f8b");
        assert_eq!(meta["by_container"][0]["pids"], json!(["2"]));
    }

    #[test]
    fn missing_pages_and_cancellation_preserve_partial_diagnostics() {
        let (mut b, isf) = container_fixture();
        // Point PID 2's cgroups pointer to an unmapped page -> partial diagnostic, row retained.
        put(&mut b, 0xa150, 0x90000);
        let img = image(&b);
        let linux = engine(&img, &isf);
        let result = linux
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(!result.complete);
        assert_eq!(result.rows.len(), 2);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.contains("PID 2") && d.contains("cgroups")),
            "{:?}",
            result.diagnostics
        );
        // Even with cgroup missing, OverlayFS hint still identifies containerd!
        assert_eq!(result.rows[1][3], "containerd");

        // Cancellation is honored promptly.
        let job = Job::default();
        job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(linux.linux_containers(&Options::default(), &job).is_err());
    }

    #[test]
    fn normal_container_file_bind_mount_does_not_false_positive_host_root() {
        let (mut b, isf) = container_fixture();
        // Change mount 2 inside container mnt_ns from /host (mnt_root="/") to /etc/hosts
        // whose mnt_root dentry is a child file (d_parent != self) -> NOT host root "/"!
        put(&mut b, 0x15100, 0x15700); // mnt_root = file dentry
        put(&mut b, 0x15700, 0x11200); // d_parent = host root dentry
        put(&mut b, 0x15708, 5); // qstr.len = 5
        put(&mut b, 0x15710, 0x15740); // qstr.name = "hosts"
        put_str(&mut b, 0x15740, "hosts");
        put_str(&mut b, 0x152b0, "etc_hosts"); // mountpoint = /etc_hosts (not /host)
        put(&mut b, 0x15288, 9);
        // Also isolate pid_ns and net_ns and drop high-risk caps.
        put(&mut b, 0x13018, 0x13200);
        put(&mut b, 0x13020, 0x13200);
        put(&mut b, 0x14800, 0);
        put(&mut b, 0x14808, 0);

        let img = image(&b);
        let linux = engine(&img, &isf);
        let result = linux
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(result.complete, "{:?}", result.diagnostics);
        assert_eq!(result.rows[1][11], "-");
    }

    #[test]
    fn detects_host_root_mount_at_arbitrary_path_and_supports_legacy_v1_dentry_and_pid_filter() {
        // 1. Test HOST_ROOT_MOUNT_VISIBLE on a non-/host mountpoint (e.g., /mnt_root) with PID filter.
        let (mut b, isf) = container_fixture();
        put_str(&mut b, 0x152b0, "mnt_root");
        put(&mut b, 0x15288, 8);
        let img = image(&b);
        let linux = engine(&img, &isf);
        let filtered = linux
            .linux_containers(
                &Options {
                    pids: vec![2],
                    ..Default::default()
                },
                &Job::default(),
            )
            .unwrap();
        assert!(filtered.complete, "{:?}", filtered.diagnostics);
        assert_eq!(filtered.rows.len(), 1);
        assert_eq!(filtered.rows[0][0], "2");
        assert!(
            filtered.rows[0][11].contains("HOST_ROOT_MOUNT_VISIBLE(/mnt_root)"),
            "{}",
            filtered.rows[0][11]
        );

        // 2. Test legacy cgroup v1 (cgroup.dentry) + legacy proc_inum namespace layout.
        let (mut b2, mut isf2) = container_fixture();
        // Switch namespaces from ns_common.inum to proc_inum and remove cgroup_ns.
        isf2.data["user_types"]["nsproxy"]["fields"]
            .as_object_mut()
            .unwrap()
            .remove("cgroup_ns");
        for name in [
            "uts_namespace",
            "ipc_namespace",
            "mnt_namespace",
            "pid_namespace",
            "net",
        ] {
            isf2.data["user_types"][name]["fields"]
                .as_object_mut()
                .unwrap()
                .remove("ns");
            isf2.data["user_types"][name]["fields"]["proc_inum"] =
                json!({"offset": 0, "type": {"kind": "base", "name": "u32"}});
        }
        // Switch cgroup from kernfs `kn` to legacy `dentry` and remove `dfl_cgrp`.
        isf2.data["user_types"]["css_set"]["fields"]
            .as_object_mut()
            .unwrap()
            .remove("dfl_cgrp");
        isf2.data["user_types"]["cgroup"] = json!({
            "size": 16,
            "fields": {"dentry": {"offset": 0, "type": {"kind": "pointer"}}}
        });
        // Point v1 cgroup (0x14320) dentry to /docker/<64-hex> dentry chain!
        put(&mut b2, 0x14320, 0x16000); // cgroup.dentry -> leaf dentry
        put(&mut b2, 0x16000, 0x16040); // leaf.d_parent -> docker dir dentry
        put(&mut b2, 0x16008, 64);
        put(&mut b2, 0x16010, 0x16100);
        put_str(
            &mut b2,
            0x16100,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        );
        put(&mut b2, 0x16040, 0x16080); // docker.d_parent -> root dentry
        put(&mut b2, 0x16048, 6);
        put(&mut b2, 0x16050, 0x16180);
        put_str(&mut b2, 0x16180, "docker");
        put(&mut b2, 0x16080, 0x16080); // root dentry (parent == self)

        let img2 = image(&b2);
        let linux2 = engine(&img2, &isf2);
        let legacy_res = linux2
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(legacy_res.complete, "{:?}", legacy_res.diagnostics);
        assert_eq!(legacy_res.rows[1][3], "docker");
        assert_eq!(
            legacy_res.rows[1][4],
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert_eq!(legacy_res.rows[1][6], "v1");
        assert!(legacy_res.rows[1][8].contains("cgroup:N/A"));
    }

    #[test]
    fn host_mnt_ns_containerd_overlays_and_conmon_do_not_misclassify_host_processes() {
        let (mut b, mut isf) = container_fixture();
        // Mount a containerd OverlayFS entry directly inside the HOST mnt_ns (0x10300),
        // mirroring a real Kubernetes/containerd node where host mnt_ns holds every container rootfs.
        // Host mnt_ns list head at 0x10310: mount 1 (ext4 "/" at 0x11000) <-> mount 2 (overlay at 0x17000)
        put(&mut b, 0x11018, 0x17018); // mount1.next -> overlay_host
        put(&mut b, 0x10318, 0x17018); // head.prev -> overlay_host
        put(&mut b, 0x17000, 0x17200); // mnt_root
        put(&mut b, 0x17008, 0x11000); // mnt_parent = host root
        put(&mut b, 0x17010, 0x17280); // mnt_mountpoint
        put(&mut b, 0x17018, 0x10310); // list.next -> host head
        put(&mut b, 0x17020, 0x11018); // list.prev -> mount1
        put(&mut b, 0x17028, 99);
        put(&mut b, 0x17030, 0x15300); // reuse overlay super_block (upperdir=/var/lib/containerd/...)
        put(&mut b, 0x17038, 0x15400);
        put(&mut b, 0x17040, 0);
        put(&mut b, 0x17200, 0x17200);
        // dentry chain for /run/containerd/k8s.io/<cid>/rootfs -> name containing container ID
        put(&mut b, 0x17280, 0x11200); // d_parent = host root
        let host_ovl_seg =
            "containerd-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        put(&mut b, 0x17288, host_ovl_seg.len() as u64);
        put(&mut b, 0x17290, 0x17300);
        put_str(&mut b, 0x17300, host_ovl_seg);

        let img = image(&b);
        let linux = engine(&img, &isf);
        let result = linux
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(result.complete, "{:?}", result.diagnostics);

        // PID 1 (host process in host mnt_ns) MUST stay "host", ContainerID="-", OverlayFS="-", Clues="-"!
        let host_row = &result.rows[0];
        assert_eq!(host_row[0], "1");
        assert_eq!(host_row[3], "host");
        assert_eq!(host_row[4], "-");
        assert_eq!(host_row[9], "-");
        assert_eq!(host_row[11], "-");
        assert_eq!(result.kernel_identity["containers"]["container_count"], 1);

        // Verify Podman conmon in host namespaces with high-risk caps does NOT trigger container cap clues.
        let conmon_id = parse_cgroup_path(
            "/machine.slice/libpod-conmon-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd.scope",
        );
        assert!(conmon_id.is_conmon);
        let host_ns = Namespaces {
            mnt: Some(100),
            pid: Some(101),
            net: Some(102),
            uts: Some(103),
            ipc: Some(104),
            cgroup: Some(105),
            ..Default::default()
        };
        let conmon_clues = evaluate_anomaly_clues(
            &conmon_id,
            &host_ns,
            Some(&host_ns),
            &["sys_admin"],
            PRIVILEGED_CORE_MASK,
            None,
        );
        assert!(conmon_clues.is_empty(), "{conmon_clues:?}");

        // Verify host_ns == None reports host_baseline_source="unavailable" and NEVER misclassifies host PID 1!
        // Remove init_nsproxy and point both init_task (0x9000) and PID 1 (0xa000) nsproxy to unmapped VA
        // so init_task.nsproxy and PID 1 fallback both fail while task list traversal still succeeds.
        isf.data["symbols"]
            .as_object_mut()
            .unwrap()
            .remove("init_nsproxy");
        put(&mut b, 0x9048, 0x90000); // init_task.nsproxy unmapped
        put(&mut b, 0xa048, 0x90000); // PID 1 nsproxy unmapped -> fallback fails!
        let img2 = image(&b);
        let linux2 = engine(&img2, &isf);
        let no_base = linux2
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(!no_base.complete);
        assert_eq!(
            no_base.kernel_identity["containers"]["host_baseline_source"],
            "unavailable"
        );
        assert_eq!(no_base.rows[0][3], "host");
        assert_eq!(no_base.rows[0][4], "-");
    }

    #[test]
    fn dentry_path_missing_page_and_missing_ovl_fields_emit_partial_without_false_host_root() {
        // 1. Corrupt mnt_root dentry on mount 2 (/mnt_data) so dentry_path fails:
        //    must record diagnostic and NOT fabricate "/" -> NO false HOST_ROOT_MOUNT_VISIBLE!
        let (mut b, isf) = container_fixture();
        put_str(&mut b, 0x152b0, "mnt_data");
        put(&mut b, 0x15288, 8);
        put(&mut b, 0x15100, 0x90000); // unmapped mnt_root dentry -> dentry_path & resolve_path fail
        // Isolate PID/Net and drop caps so only mount clues could fire.
        put(&mut b, 0x13018, 0x13200);
        put(&mut b, 0x13020, 0x13200);
        put(&mut b, 0x14800, 0);
        put(&mut b, 0x14808, 0);

        let img = image(&b);
        let linux = engine(&img, &isf);
        let res = linux
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(!res.complete);
        assert!(
            res.diagnostics.iter().any(|d| d.contains("dentry_path")),
            "{:?}",
            res.diagnostics
        );
        assert!(
            !res.rows[1][11].contains("HOST_ROOT_MOUNT_VISIBLE"),
            "{}",
            res.rows[1][11]
        );

        // 2. Remove ovl_fs from ISF while an overlay mount exists -> explicit partial diagnostic.
        let (b2, mut isf2) = container_fixture();
        isf2.data["user_types"]
            .as_object_mut()
            .unwrap()
            .remove("ovl_fs");
        let img2 = image(&b2);
        let linux2 = engine(&img2, &isf2);
        let res2 = linux2
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(!res2.complete);
        assert!(
            res2.diagnostics.iter().any(|d| d.contains("ovl_fs.config")),
            "{:?}",
            res2.diagnostics
        );
    }

    #[test]
    fn resolves_cgroup_paths_with_linux_6_13_kernfs_node_double_underscore_parent() {
        let (b, orig_isf) = container_fixture();
        let img = image(&b);
        let expected = engine(&img, &orig_isf)
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(expected.complete, "{:?}", expected.diagnostics);

        // Linux 6.13+ / 7.0 renamed `kernfs_node.parent` to `__parent`.
        let mut isf = orig_isf;
        isf.data["user_types"]["kernfs_node"] = json!({
            "size": 16,
            "fields": {
                "__parent": {"offset": 0, "type": {"kind": "pointer"}},
                "name": {"offset": 8, "type": {"kind": "pointer"}}
            }
        });
        let linux = engine(&img, &isf);
        let res = linux
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(res.complete, "{:?}", res.diagnostics);
        assert!(res.diagnostics.is_empty(), "{:?}", res.diagnostics);
        assert_eq!(res.rows, expected.rows);
        assert_eq!(res.kernel_identity, expected.kernel_identity);

        // Missing both `parent` and `__parent` reports an explicit kernfs_node diagnostic.
        isf.data["user_types"]["kernfs_node"] = json!({
            "size": 16,
            "fields": {
                "name": {"offset": 8, "type": {"kind": "pointer"}}
            }
        });
        let linux_missing = engine(&img, &isf);
        let missing = linux_missing
            .linux_containers(&Options::default(), &Job::default())
            .unwrap();
        assert!(!missing.complete);
        assert!(
            missing
                .diagnostics
                .iter()
                .any(|d| d.contains("kernfs_node.parent / kernfs_node.__parent")),
            "{:?}",
            missing.diagnostics
        );
    }
}
