//! What the Unix parts of the platform module do the Linux way: where the
//! config and the daemon's socket go, who the process at the other end of a
//! socket runs as, which files a launched process gets, and keeping the
//! daemon's memory away from other processes and out of swap.

use std::env;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::PathBuf;
use std::ptr;

use super::effective_uid;
use super::ipc::MAX_SOCKET_PATH_LEN;

/// The directory the config is in: `$XDG_CONFIG_HOME/op-cache`, or
/// `$HOME/.config/op-cache` when that variable isn't set or isn't an absolute
/// path. `None` when `HOME` isn't an absolute path either, since a relative
/// one would read a config from whatever directory op-cache runs in.
pub(super) fn config_dir() -> Option<PathBuf> {
    config_dir_for(env::var_os("XDG_CONFIG_HOME"), env::var_os("HOME"))
}

fn config_dir_for(config_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let absolute = |dir: Option<OsString>| dir.map(PathBuf::from).filter(|dir| dir.is_absolute());
    let config_home = absolute(config_home).or_else(|| Some(absolute(home)?.join(".config")))?;
    Some(config_home.join("op-cache"))
}

/// Where the daemon's socket goes when the config names none:
/// `$XDG_RUNTIME_DIR/op-cache/daemon.sock`, or
/// `/tmp/op-cache-<uid>/daemon.sock` when that variable isn't set, isn't an
/// absolute path, or makes the path too long to bind.
pub(super) fn default_socket_path() -> PathBuf {
    socket_path_for(env::var_os("XDG_RUNTIME_DIR"), effective_uid())
}

fn socket_path_for(runtime_dir: Option<OsString>, uid: u32) -> PathBuf {
    if let Some(dir) = runtime_dir.map(PathBuf::from)
        && dir.is_absolute()
    {
        let path = dir.join("op-cache").join("daemon.sock");
        if path.as_os_str().len() <= MAX_SOCKET_PATH_LEN {
            return path;
        }
    }
    PathBuf::from(format!("/tmp/op-cache-{uid}")).join("daemon.sock")
}

/// The user id of the process at the other end of a connected Unix socket, as
/// the kernel recorded it when the connection was made.
pub(super) fn peer_uid(socket: BorrowedFd<'_>) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the socket is open while it's borrowed, `cred` and `len` are
    // writable, and `len` is the size of `cred`.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            ptr::from_mut(&mut cred).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

/// Mark every open descriptor from 3 up close-on-exec, so the program a
/// process runs next gets only its standard input, output and error. They're
/// marked rather than closed so Rust can still report a failed exec through
/// the pipe it keeps for that. Meant for a `pre_exec` hook, so it makes one
/// system call and nothing else. A kernel older than 5.11 can't do this and
/// leaves the descriptors as they are. It always returns `Ok`, because
/// `pre_exec` needs a result and a failure here is ignored.
pub(super) fn close_on_exec_from_3() -> io::Result<()> {
    let first: libc::c_uint = 3;
    // SAFETY: close_range takes plain values and only changes the flags of
    // this process's descriptors.
    unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    Ok(())
}

/// Stop other processes of the same user from attaching to this one or
/// reading its memory, and stop it from dumping core.
pub(super) fn make_undumpable() -> io::Result<()> {
    let off: libc::c_ulong = 0;
    // SAFETY: PR_SET_DUMPABLE takes one plain value. The others are unused.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, off, off, off, off) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Lock every page this process has, and every one it gets later, into
/// memory. Refused unless the hard limit on locked memory is unlimited,
/// because with locking set for later pages, allocations fail once the locked
/// total reaches a limit.
pub(super) fn lock_all_memory() -> io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is writable.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    match memlock_limit(&limit) {
        MemlockLimit::Finite => {
            return Err(io::Error::other(format!(
                "the hard limit on locked memory is {} bytes, and locking all memory needs it to be unlimited",
                limit.rlim_max
            )));
        }
        MemlockLimit::Raisable => {
            let unlimited = libc::rlimit {
                rlim_cur: libc::RLIM_INFINITY,
                rlim_max: libc::RLIM_INFINITY,
            };
            // SAFETY: `unlimited` is a valid limit that outlives the call.
            if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &unlimited) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        MemlockLimit::Unlimited => {}
    }
    // SAFETY: mlockall takes plain values.
    if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// What a limit on locked memory allows.
#[derive(Debug, PartialEq, Eq)]
enum MemlockLimit {
    /// No limit at all.
    Unlimited,
    /// A soft limit, which the process can raise to unlimited first.
    Raisable,
    /// A hard limit, which only a privileged process could raise.
    Finite,
}

fn memlock_limit(limit: &libc::rlimit) -> MemlockLimit {
    if limit.rlim_max != libc::RLIM_INFINITY {
        MemlockLimit::Finite
    } else if limit.rlim_cur != libc::RLIM_INFINITY {
        MemlockLimit::Raisable
    } else {
        MemlockLimit::Unlimited
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};

    use super::{
        MAX_SOCKET_PATH_LEN, MemlockLimit, config_dir_for, effective_uid, make_undumpable,
        memlock_limit, peer_uid, socket_path_for,
    };

    const FALLBACK: &str = "/tmp/op-cache-1000/daemon.sock";

    #[test]
    fn config_goes_in_the_config_home() {
        assert_eq!(
            config_dir_for(Some("/home/u/.cfg".into()), Some("/home/u".into())),
            Some(PathBuf::from("/home/u/.cfg/op-cache"))
        );
    }

    #[test]
    fn missing_relative_or_empty_config_home_falls_back_to_home() {
        for config_home in [None, Some("home/u/.cfg"), Some("")] {
            assert_eq!(
                config_dir_for(config_home.map(Into::into), Some("/home/u".into())),
                Some(PathBuf::from("/home/u/.config/op-cache")),
                "{config_home:?}"
            );
        }
    }

    #[test]
    fn missing_relative_or_empty_home_means_no_config_dir() {
        for home in [None, Some("home/u"), Some("")] {
            assert_eq!(config_dir_for(None, home.map(Into::into)), None, "{home:?}");
        }
    }

    #[test]
    fn socket_path_limit_is_107_bytes() {
        assert_eq!(MAX_SOCKET_PATH_LEN, 107);
    }

    #[test]
    fn socket_goes_in_the_runtime_directory() {
        assert_eq!(
            socket_path_for(Some("/run/user/1000".into()), 1000),
            Path::new("/run/user/1000/op-cache/daemon.sock")
        );
    }

    #[test]
    fn missing_runtime_directory_falls_back_to_tmp() {
        assert_eq!(socket_path_for(None, 1000), Path::new(FALLBACK));
    }

    #[test]
    fn relative_or_empty_runtime_directory_falls_back_to_tmp() {
        for dir in ["run/user/1000", ""] {
            assert_eq!(
                socket_path_for(Some(dir.into()), 1000),
                Path::new(FALLBACK),
                "{dir:?}"
            );
        }
    }

    #[test]
    fn runtime_directory_too_long_to_bind_falls_back_to_tmp() {
        let room = MAX_SOCKET_PATH_LEN - "/op-cache/daemon.sock".len();
        let longest = PathBuf::from(format!("/{}", "a".repeat(room - 1)));
        let path = socket_path_for(Some(longest.clone().into()), 1000);
        assert_eq!(path.as_os_str().len(), MAX_SOCKET_PATH_LEN);
        assert!(path.starts_with(&longest));

        let too_long = format!("/{}", "a".repeat(room));
        assert_eq!(
            socket_path_for(Some(too_long.into()), 1000),
            Path::new(FALLBACK)
        );
    }

    #[test]
    fn peer_of_a_socket_pair_is_the_current_user() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(a.as_fd()).unwrap(), effective_uid());
    }

    #[test]
    fn peer_of_a_file_cannot_be_read() {
        let file = File::open("/dev/null").unwrap();
        assert!(peer_uid(file.as_fd()).is_err());
    }

    #[test]
    fn undumpable_process_reports_so() {
        make_undumpable().unwrap();

        // SAFETY: PR_GET_DUMPABLE takes no arguments.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
    }

    #[test]
    fn only_an_unlimited_hard_limit_allows_locking_all_memory() {
        let cases = [
            (
                libc::RLIM_INFINITY,
                libc::RLIM_INFINITY,
                MemlockLimit::Unlimited,
            ),
            (8 << 20, libc::RLIM_INFINITY, MemlockLimit::Raisable),
            (0, libc::RLIM_INFINITY, MemlockLimit::Raisable),
            (8 << 20, 8 << 20, MemlockLimit::Finite),
            (64 << 10, 8 << 20, MemlockLimit::Finite),
            (0, 0, MemlockLimit::Finite),
        ];
        for (rlim_cur, rlim_max, expected) in cases {
            let limit = libc::rlimit { rlim_cur, rlim_max };
            assert_eq!(memlock_limit(&limit), expected, "{rlim_cur} {rlim_max}");
        }
    }
}
