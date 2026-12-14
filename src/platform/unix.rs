//! The parts of the platform module that every Unix system shares. What
//! differs between systems comes from `os`, the module for the system in use.

pub mod fs;
pub mod ipc;
#[cfg(target_os = "linux")]
mod linux;
pub mod process;

#[cfg(target_os = "linux")]
use linux as os;

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and can't fail.
    unsafe { libc::geteuid() }
}
