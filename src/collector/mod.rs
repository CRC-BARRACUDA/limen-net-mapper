pub(crate) mod active;

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) mod bsd;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) mod windows_lines;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::run_deep_scan;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::run_deep_scan;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::run_deep_scan;

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
pub fn run_deep_scan() -> Result<crate::model::ScanData, String> {
    Ok(crate::model::ScanData::default())
}

pub use active::{probe_host_ports, run_active_resolve, ActiveResolveResult};
