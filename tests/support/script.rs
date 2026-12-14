//! The fake programs that tests run. The unit tests and `tests/cli.rs` both
//! include this file, so they write them the same way.

use std::path::{Path, PathBuf};

/// Write `script` as the program `name` in `dir`, and return its path.
///
/// `sh` writes it, so this process never holds it open for writing. A process
/// that another test forks at that moment would keep that descriptor until it
/// execs, and running the script would then fail with ETXTBSY.
#[cfg(unix)]
pub fn write_script(dir: &Path, name: &str, script: &str) -> PathBuf {
    let path = dir.join(name);
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(r#"printf %s "$1" > "$2" && chmod 700 "$2""#)
        .arg("sh")
        .arg(script)
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success());
    path
}

/// Write `script` as the batch file `name.cmd` in `dir`, and return its path.
#[cfg(windows)]
pub fn write_script(dir: &Path, name: &str, script: &str) -> PathBuf {
    let path = dir.join(format!("{name}.cmd"));
    std::fs::write(&path, format!("@echo off\r\n{script}\r\n")).unwrap();
    path
}
