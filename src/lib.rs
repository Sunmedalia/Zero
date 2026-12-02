#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]
pub mod byte_regex;
pub mod cache;
pub mod containers;
mod file_io;
pub mod framebuffer;
pub mod image;
mod intel_scan;
pub mod kernel_diagnostics;
pub mod linux;
pub mod pattern;
mod physical;
pub mod plugin;
pub mod regex_scan;
mod report;
mod stack_scan;
pub mod store;
mod symbol_index;
pub mod symbols;
pub mod tui;
pub mod yara;
pub mod yara_library;

use anyhow::{Result, bail};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

// Upgrade Windows/Linux forensic capabilities (handles KCB, dumpfiles VACB/physaddr, malfind RX-dirty/WOW64, etwpatch/processghosting/suspicious_threads, check_afinfo 4.18+/netfilter netdev/perf_events PMU+eBPF/check_syscall ia32, pstree 13-col+lineage, printkey all-hives, consoles ScreenText, recover_fs tmpfs+archive, timeliner filter+sources, netscan/netstat include_corrupt, expanded --pids).
pub const ENGINE_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "-native-135");
#[derive(Clone)]
pub struct Job {
    pub cancel: Arc<AtomicBool>,
    progress: Arc<dyn Fn(String) + Send + Sync>,
    cached: Arc<AtomicBool>,
    prepared: Arc<AtomicBool>,
}
impl Default for Job {
    fn default() -> Self {
        Self::new(|_| {})
    }
}
impl Job {
    pub fn new(progress: impl Fn(String) + Send + Sync + 'static) -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            progress: Arc::new(progress),
            cached: Arc::new(AtomicBool::new(false)),
            prepared: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn check(&self) -> Result<()> {
        if self.cancel.load(Ordering::Relaxed) {
            bail!("任务已取消 / cancelled");
        }
        Ok(())
    }
    pub fn report(&self, message: impl Into<String>) {
        (self.progress)(message.into());
    }
    /// Record that the result was read from the successful-result cache.
    pub fn mark_cached(&self) {
        self.cached.store(true, Ordering::Relaxed);
    }
    pub fn served_from_cache(&self) -> bool {
        self.cached.load(Ordering::Relaxed)
    }
    /// Record that this job verified a newly opened image's full content digest.
    pub fn mark_prepared(&self) {
        self.prepared.store(true, Ordering::Relaxed);
    }
    pub fn prepared_image(&self) -> bool {
        self.prepared.load(Ordering::Relaxed)
    }
}

// Hosts are 64-bit (see README); this makes every u64-to-usize conversion lossless.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("Zero requires a 64-bit host");

mod bytes;
pub mod prepare;

pub mod workspace;

pub mod browser;
pub mod dossier;
pub mod dump;
pub mod inspector;

pub mod analysis;
pub mod windows;
pub mod windows_symbols;

pub mod resources;

pub mod result_view;

pub mod snapshots;

mod windows_symbols_archive;

mod engine_service;
