//! What tests of more than one module share: waiting with a limit, the
//! frames a fake daemon answers with, and the fake daemon itself.

use std::ffi::OsString;
use std::future;
use std::path::PathBuf;
use std::time::Duration;

use tempfile::TempDir;
use zeroize::Zeroizing;

use crate::client::session::request_name;
use crate::config::Config;
use crate::daemon::{Cache, Settings, serve};
use crate::key::Key;
use crate::platform::ipc::{Endpoint, Listener};
use crate::platform::tests::test_endpoint;
use crate::protocol::{
    BUILD, DaemonSettings, PROTOCOL, Request, Response, read_frame, write_frame,
};

/// How long a test waits for what it runs to finish, so a daemon or client
/// that doesn't fails the test instead of hanging the run.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// Run `future`, failing the test if it doesn't finish within [`TIMEOUT`].
pub async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(TIMEOUT, future)
        .await
        .expect("the test didn't finish in time")
}

/// A config with `endpoint` and `op_path`, and a value for each other setting.
pub fn test_config(endpoint: Endpoint, op_path: PathBuf) -> Config {
    Config {
        daemon: Settings {
            endpoint,
            ttl: Duration::from_secs(60),
            max_entries: 100,
            lock_memory: false,
        },
        op_path,
        op_timeout: Duration::from_secs(30),
    }
}

/// A reference whose value can be cached.
pub const REFERENCE: &str = "op://vault/item/field";

/// A reference for tests that need two different ones, with `SECOND`.
pub const FIRST: &str = "op://vault/item/first";

/// Another reference.
pub const SECOND: &str = "op://vault/item/second";

/// A socket path the daemon accepts.
#[cfg(unix)]
pub const SOCKET: &str = "/tmp/op-cache-test/daemon.sock";
#[cfg(windows)]
pub const SOCKET: &str = r"\\.\pipe\op-cache-test";

/// A socket path the daemon can't use.
#[cfg(unix)]
pub fn unusable_socket() -> &'static str {
    "op-cache/daemon.sock"
}

/// A pipe path the daemon can't use.
#[cfg(windows)]
pub fn unusable_socket() -> &'static str {
    r"C:\op-cache\daemon"
}

/// The empty value, a trailing newline, an embedded NUL and invalid UTF-8.
pub const SAMPLES: [&[u8]; 4] = [b"", b"line\n", b"a\0b", b"\xff\xfe"];

/// An environment of the variables `pairs`.
pub fn vars(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    pairs
        .iter()
        .map(|&(name, value)| (name.into(), value.into()))
        .collect()
}

/// `text` followed by a byte that can't start a character, so it isn't
/// valid UTF-8.
#[cfg(unix)]
pub fn not_utf8(text: &str) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec([text.as_bytes(), b"\xff"].concat())
}

/// `text` followed by a lone surrogate, so it isn't valid UTF-16, and
/// isn't valid UTF-8 either.
#[cfg(windows)]
pub fn not_utf8(text: &str) -> OsString {
    use std::os::windows::ffi::OsStringExt;
    let wide: Vec<u16> = text.encode_utf16().chain([0xD800]).collect();
    OsString::from_wide(&wide)
}

/// A key whose bytes are all `n`, so a test can name keys by number.
pub fn key(n: u8) -> Key {
    Key::from_bytes([n; Key::LEN])
}

/// A lookup result that found `value`, as a test compares it.
pub fn hit(value: &[u8]) -> Option<Vec<u8>> {
    Some(value.to_vec())
}

/// A fake daemon's answer: the frame for `response`.
pub fn answer(response: Response<'_>) -> Option<Zeroizing<Vec<u8>>> {
    Some(response.encode().unwrap())
}

/// A `Welcome` from a daemon of this version, as a fake daemon's answer.
pub fn welcome() -> Option<Zeroizing<Vec<u8>>> {
    answer(Response::Welcome {
        protocol: PROTOCOL,
        build: BUILD,
        pid: 1,
    })
}

/// A `Welcome` from a daemon of this protocol and another build, as a fake
/// daemon's answer.
pub fn other_version() -> Option<Zeroizing<Vec<u8>>> {
    answer(Response::Welcome {
        protocol: PROTOCOL,
        build: "0.0.0-other",
        pid: 1,
    })
}

/// A cache that holds up to 100 entries for 60 seconds.
pub fn test_cache() -> Cache {
    Cache::new(Duration::from_secs(60), 100)
}

/// The settings the daemon of a test reports, which are those of
/// [`test_config`].
pub fn test_settings() -> DaemonSettings {
    DaemonSettings {
        ttl_seconds: 60,
        max_entries: 100,
        lock_memory: false,
    }
}

/// A `Settings` with those of [`test_config`], as a fake daemon's answer.
pub fn same_settings() -> Option<Zeroizing<Vec<u8>>> {
    answer(Response::Settings(test_settings()))
}

/// Run the real daemon's server on the listener `bind` produces, with an
/// empty cache, until `stop` is done, while `client` runs, and return what
/// `client` does.
pub async fn real_daemon<T>(
    bind: impl Future<Output = Listener>,
    stop: impl Future<Output = ()>,
    client: impl Future<Output = T>,
) -> T {
    let daemon = async {
        serve(bind.await, test_cache(), test_settings(), stop).await;
    };
    within(async { tokio::join!(daemon, client).1 }).await
}

/// An endpoint that no other test uses: a socket in a new temporary
/// directory, or on Windows a pipe named after one.
pub struct TempEndpoint {
    pub endpoint: Endpoint,
    _temp: TempDir,
}

impl TempEndpoint {
    pub fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        Self {
            endpoint: test_endpoint(temp.path()),
            _temp: temp,
        }
    }

    /// Serve the endpoint with the daemon's server until `stop` completes or
    /// a client asks the daemon to stop, run `client` meanwhile, and return
    /// what it does once both are done.
    pub async fn serve<T>(
        &self,
        stop: impl Future<Output = ()>,
        client: impl Future<Output = T>,
    ) -> T {
        serve_endpoint(&self.endpoint, stop, client).await
    }
}

/// Serve `endpoint` with the daemon's server until `stop` completes or a
/// client asks the daemon to stop, run `client` meanwhile, and return what it
/// does once both are done.
pub async fn serve_endpoint<T>(
    endpoint: &Endpoint,
    stop: impl Future<Output = ()>,
    client: impl Future<Output = T>,
) -> T {
    let listener = Listener::bind(endpoint).unwrap();
    real_daemon(future::ready(listener), stop, client).await
}

/// Run a fake daemon at `endpoint` while `client` runs, and return what
/// `client` does and the name of each request the fake received. The fake
/// takes one connection and answers each request on it with the next of
/// `answers`: a frame, or `None` to close the connection instead. Once out of
/// answers, it reads requests without answering them until the client hangs
/// up. Once the connection is closed, the fake stops listening, unless
/// `keep_listening`, in which case it stops once `client` is done.
pub async fn fake_daemon<T>(
    endpoint: &Endpoint,
    answers: Vec<Option<Zeroizing<Vec<u8>>>>,
    keep_listening: bool,
    client: impl Future<Output = T>,
) -> (T, Vec<&'static str>) {
    let mut listener = Listener::bind(endpoint).unwrap();
    let daemon = async move {
        let mut stream = listener.accept().await.unwrap();
        let mut answers = answers.into_iter();
        let mut received = Vec::new();
        // A read fails if the client hangs up partway through a frame.
        while let Ok(Some(payload)) = read_frame(&mut stream).await {
            received.push(request_name(&Request::decode(&payload).unwrap()));
            match answers.next() {
                Some(Some(frame)) => write_frame(&mut stream, &frame).await.unwrap(),
                Some(None) => break,
                None => {}
            }
        }
        drop(stream);
        (received, keep_listening.then_some(listener))
    };
    let (value, (received, _listener)) = within(async { tokio::join!(client, daemon) }).await;
    (value, received)
}
