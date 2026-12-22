//! Reading a command's secrets through the cache, over one session: one
//! lookup of every value that can be cached, `op read` for each value the
//! cache doesn't have, and one store of what `op` read. When the cache can't
//! be used, `op` reads every value, unless the daemon isn't trusted, and then
//! none is read.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::PathBuf;

use tokio::task::JoinSet;

use super::launch;
use super::session::{self, Session};
use crate::config::Config;
use crate::identity::Identity;
use crate::key::Key;
use crate::op;
use crate::platform::Untrusted;
use crate::reference::Reference;
use crate::secret::Secret;

/// The secrets for a command's references.
#[derive(Debug)]
pub struct Resolved {
    /// One secret for each reference, in the same order.
    pub secrets: Vec<Secret>,
    /// Why the cache wasn't fully used, if it wasn't. The secrets are right
    /// either way.
    pub warning: Option<Warning>,
}

/// Return the secret for each of `references`, in the same order, read as
/// `account` when one is given.
///
/// Values the cache has are taken from it. `op` reads the rest, up to four at
/// a time, and those that can be cached are then stored. A value that's never
/// cached, such as a one-time password, is always read with `op`, and when no
/// value can be cached, no session is opened and no daemon is started.
///
/// When the cache can't be used, `op` reads every value and the reason comes
/// back as a warning, unless the daemon isn't trusted: then no value is read.
/// When storing fails, the secrets are still returned, with a warning. When
/// `op` fails, the values it read are still stored, so they needn't be read
/// again, and the error of the first failed reference is returned, along with
/// any warning.
///
/// With [`Cache::Refresh`], the cached values are dropped before `op` runs, so
/// none of them is served again even if `op` or storing fails. `op` reads
/// every value, and what it read is stored. With [`Cache::Bypass`], no value
/// is looked up or stored: `op` reads every value, and no session is opened
/// and no daemon is started.
///
/// `exe` is the result of looking up the op-cache program, which starts the
/// daemon. When the lookup failed and a daemon has to be started, that's one
/// more reason the cache can't be used.
///
/// The session stays open while `op` runs, which is fine because the daemon
/// doesn't close idle connections. This may start the daemon, so as with
/// [`launch::open`], don't start another process while it runs.
pub async fn resolve(
    exe: io::Result<PathBuf>,
    config: &Config,
    references: &[Reference],
    account: Option<&OsStr>,
    cache: Cache,
) -> Result<Resolved, Error> {
    let keys = match cache {
        Cache::Use | Cache::Refresh => keys(references, account),
        Cache::Bypass => vec![None; references.len()],
    };
    let misses = || references.iter().map(|_| None).collect();
    let (session, cached, mut warning) = if keys.iter().all(Option::is_none) {
        (None, misses(), None)
    } else {
        match look_up(exe, config, &keys, cache == Cache::Refresh).await {
            Ok((session, cached)) => (Some(session), cached, None),
            Err(error) => {
                let warning = match fall_back(error)? {
                    Warning::Unavailable(error) if cache == Cache::Refresh => {
                        Warning::NotRefreshed(error)
                    }
                    warning => warning,
                };
                (None, misses(), Some(warning))
            }
        }
    };

    // The keys of the values `op` reads, which are stored once `op` is done,
    // even if it fails on one.
    let to_store: Vec<Option<Key>> = keys
        .iter()
        .zip(&cached)
        .map(|(key, cached)| key.filter(|_| cached.is_none()))
        .collect();
    let (secrets, failure) = read_misses(config, references, account, cached).await;

    if let Some(mut session) = session {
        // The identity can change while `op` runs, for example when another
        // terminal signs in to a different account, so a value is stored only
        // under a key that's still the same: otherwise it could be cached for
        // an account it wasn't read as.
        let current = self::keys(references, account);
        let entries: Vec<(Key, &Secret)> = to_store
            .iter()
            .zip(&current)
            .zip(&secrets)
            .filter_map(|((key, current), secret)| match (key, secret) {
                (Some(key), Some(secret)) if current.as_ref() == Some(key) => Some((*key, secret)),
                _ => None,
            })
            .collect();
        if !entries.is_empty()
            && let Err(error) = session.store(&entries).await
        {
            warning = Some(Warning::NotStored(error));
        }
    }
    match failure {
        Some(error) => Err(Error::Op(error, warning)),
        None => Ok(Resolved {
            secrets: secrets.into_iter().flatten().collect(),
            warning,
        }),
    }
}

/// How a read uses the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cache {
    /// Take cached values, and store what `op` reads.
    Use,
    /// Drop what's cached, have `op` read every value, and store what it read.
    Refresh,
    /// Have `op` read every value, without the cache or the daemon.
    Bypass,
}

impl Cache {
    /// The mode for the `--no-cache` and `--refresh` flags, which a command
    /// doesn't accept together.
    pub fn from_flags(no_cache: bool, refresh: bool) -> Self {
        if no_cache {
            Self::Bypass
        } else if refresh {
            Self::Refresh
        } else {
            Self::Use
        }
    }
}

/// How many `op` processes run at once.
const MAX_CONCURRENT_READS: usize = 4;

/// Take each value `cached` has, and have `op` read the others, up to
/// [`MAX_CONCURRENT_READS`] at a time. Return one entry for each reference, in
/// order: the value, or `None` for one `op` didn't read. When a read fails,
/// no more are started, the ones running finish, and the failure that comes
/// first in reference order is returned, along with the values that were read.
async fn read_misses(
    config: &Config,
    references: &[Reference],
    account: Option<&OsStr>,
    cached: Vec<Option<Secret>>,
) -> (Vec<Option<Secret>>, Option<op::Error>) {
    let mut values = cached;
    let mut misses = (0..references.len())
        .filter(|&index| values[index].is_none())
        .collect::<Vec<_>>()
        .into_iter();
    let mut running = JoinSet::new();
    let mut failures: Vec<(usize, op::Error)> = Vec::new();
    loop {
        while failures.is_empty() && running.len() < MAX_CONCURRENT_READS {
            let Some(index) = misses.next() else { break };
            let op_path = config.op_path.clone();
            let reference = references[index].clone();
            let account = account.map(OsStr::to_owned);
            let timeout = config.op_timeout;
            running.spawn(async move {
                let result = op::read(&op_path, &reference, account.as_deref(), timeout).await;
                (index, result)
            });
        }
        let Some(finished) = running.join_next().await else {
            break;
        };
        match finished {
            Ok((index, Ok(secret))) => values[index] = Some(secret),
            Ok((index, Err(error))) => failures.push((index, error)),
            // A read task only panics on a bug, and isn't cancelled.
            Err(error) => std::panic::resume_unwind(error.into_panic()),
        }
    }
    let failure = failures
        .into_iter()
        .min_by_key(|(index, _)| *index)
        .map(|(_, error)| error);
    (values, failure)
}

/// The cache key for each of `references`, or `None` for one whose value is
/// never cached. The identity is read once for all of them, and dropped
/// before anything else happens, which wipes its tokens.
fn keys(references: &[Reference], account: Option<&OsStr>) -> Vec<Option<Key>> {
    let identity = Identity::from_env(account);
    references
        .iter()
        .map(|reference| Key::new(reference, &identity))
        .collect()
}

/// Open a session with the daemon, as [`launch::open`] does, starting one if
/// none is listening, and look up every key there is in one request. Return the
/// session and, for each of `keys`, the cached value, or `None` when the
/// cache has none or there's no key. With `refresh`, the daemon is told to
/// drop the values instead of being asked for them, so every value is `None`.
async fn look_up(
    exe: io::Result<PathBuf>,
    config: &Config,
    keys: &[Option<Key>],
    refresh: bool,
) -> Result<(Session, Vec<Option<Secret>>), launch::Error> {
    let mut session = launch::open(exe, config).await?;
    let present: Vec<Key> = keys.iter().flatten().copied().collect();
    if refresh {
        // Before `op` runs, so no old value outlives a refresh that fails.
        session
            .forget(&present)
            .await
            .map_err(launch::Error::Session)?;
        return Ok((session, keys.iter().map(|_| None).collect()));
    }
    let mut found = session
        .lookup(&present)
        .await
        .map_err(launch::Error::Session)?
        .into_iter();
    // `lookup` returns one entry for each key it's given, in the same order.
    let cached = keys
        .iter()
        .map(|key| key.and_then(|_| found.next().flatten()))
        .collect();
    Ok((session, cached))
}

/// Decide what happens when the cache can't be used. `op` reads every value
/// and `error` becomes a warning, unless the daemon isn't trusted. Then no
/// value is read: another user's process is listening where the daemon
/// should be, and reading anyway would hide that.
///
/// A daemon folder that other users can reach still falls back. Nothing has
/// been sent at that point, and refusing to read would let another user who
/// created the folder first stop every read.
///
/// Every variant is named, so a new one has to be placed here before this
/// compiles.
fn fall_back(error: launch::Error) -> Result<Warning, Error> {
    use launch::Error as LaunchError;
    use session::Error as SessionError;

    match error {
        LaunchError::Session(SessionError::Untrusted(untrusted)) => {
            Err(Error::Untrusted(untrusted))
        }
        LaunchError::Session(
            SessionError::Connect(_)
            | SessionError::Io(_)
            | SessionError::Closed
            | SessionError::Protocol(_)
            | SessionError::Unexpected { .. }
            | SessionError::WrongCount { .. }
            | SessionError::OtherProtocol { .. }
            | SessionError::TimedOut,
        )
        | LaunchError::Exe(_)
        | LaunchError::Dir(_)
        | LaunchError::Log { .. }
        | LaunchError::Launch { .. }
        | LaunchError::Exited { .. }
        | LaunchError::TimedOut { .. }
        | LaunchError::NotStopped { .. } => Ok(Warning::Unavailable(error)),
    }
}

/// Why the cache wasn't fully used, whether or not `op` then read
/// every secret.
#[derive(Debug)]
pub enum Warning {
    /// The cache couldn't be used, so `op` was asked for every value.
    Unavailable(launch::Error),
    /// As [`Unavailable`](Self::Unavailable), for a refresh, which then may
    /// have left the old values cached.
    NotRefreshed(launch::Error),
    /// What `op` read couldn't be stored, so the next read runs `op` again.
    NotStored(session::Error),
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(error) => write!(
                f,
                "couldn't use the cache, so op was asked for the secrets directly: {error}"
            ),
            Self::NotRefreshed(error) => write!(
                f,
                "couldn't use the cache, so op was asked for the secrets directly: {error}. \
                 The cache may still hold old values, so run `op-cache clear` before the next read"
            ),
            Self::NotStored(error) => write!(f, "couldn't cache what op read: {error}"),
        }
    }
}

/// Why the secrets weren't read. No variant holds anything `op` wrote to
/// stdout or the daemon sent, so no error can show a secret.
#[derive(Debug)]
pub enum Error {
    /// The daemon isn't trusted, so no value was read, not even with `op`.
    Untrusted(Untrusted),
    /// `op` couldn't read a value. The warning is why the cache wasn't fully
    /// used, if it wasn't.
    Op(op::Error, Option<Warning>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Untrusted(error) => write!(f, "no secret was read: {error}"),
            Self::Op(error, _) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use std::future;
    use std::io;
    use std::path::PathBuf;
    use std::time::Duration;

    use tempfile::TempDir;

    use super::{Cache, Error, Resolved, Warning, fall_back, resolve};
    use crate::client::launch;
    use crate::client::session::{self, Session};
    use crate::config::Config;
    use crate::op::{self, tests::FAIL_WITH_MESSAGE, tests::NEWLINE, tests::fake_op};
    use crate::platform::tests::test_endpoint;
    use crate::platform::{DirError, Untrusted};
    use crate::protocol::Stats;
    use crate::protocol::{PROTOCOL, Response};
    use crate::reference::Reference;
    use crate::testing::{
        FIRST, SECOND, answer, fake_daemon, same_settings, serve_endpoint, test_config, welcome,
        within,
    };

    /// A reference whose value is never cached, since it names a variable.
    const UNCACHEABLE: &str = "op://$vault/item/field";

    /// A fake `op` script that creates an entry of its own in the directory
    /// `calls` beside it, so a test can count how often it ran, and writes its
    /// arguments to stdout on one line. Runs can overlap, and two of them
    /// appending to one file can lose a line. On Unix the entry is a file named
    /// by the process id. On Windows it's a directory named by the first free
    /// number, because `mkdir` fails if another run took the name, and
    /// `%RANDOM%` repeats between processes started in the same second.
    #[cfg(unix)]
    const COUNT_AND_ECHO: &str = "echo x > \"$(dirname \"$0\")/calls/$$\"\necho \"$@\"";
    #[cfg(windows)]
    const COUNT_AND_ECHO: &str = "set n=0\r\n:claim\r\nset /a n+=1\r\nif %n% GTR 1000 exit /b 1\r\nmkdir \"%~dp0calls\\%n%\" 2>nul || goto claim\r\necho %*";

    /// What `COUNT_AND_ECHO` writes for `reference`.
    fn echoed(reference: &str) -> String {
        format!("read --no-newline {reference}{NEWLINE}")
    }

    /// The secrets in `resolved`, as text.
    fn values(resolved: &Resolved) -> Vec<String> {
        resolved
            .secrets
            .iter()
            .map(|secret| String::from_utf8(secret.expose().to_vec()).unwrap())
            .collect()
    }

    /// A config whose endpoint no other test uses, with a fake `op` in a
    /// temporary directory. No daemon is ever started: a test runs one in
    /// this process when it needs one.
    struct Test {
        config: Config,
        temp: TempDir,
    }

    impl Test {
        /// A test whose `op` runs `script`.
        fn new(script: &str) -> Self {
            let temp = tempfile::tempdir().unwrap();
            std::fs::create_dir(temp.path().join("calls")).unwrap();
            let config = test_config(test_endpoint(temp.path()), fake_op(temp.path(), script));
            Self { config, temp }
        }

        /// Run `resolve` for the references `texts`. The program it's given
        /// to start the daemon with isn't there, so a test that starts one
        /// fails.
        async fn read(&self, texts: &[&str]) -> Result<Resolved, Error> {
            let missing = self.temp.path().join("missing");
            self.read_with(Ok(missing), texts, Cache::Use).await
        }

        /// As [`read`](Self::read), with the result of looking up the program
        /// and the cache mode given.
        async fn read_with(
            &self,
            exe: io::Result<PathBuf>,
            texts: &[&str],
            cache: Cache,
        ) -> Result<Resolved, Error> {
            let references: Vec<Reference> = texts
                .iter()
                .map(|text| Reference::parse(text).unwrap())
                .collect();
            resolve(exe, &self.config, &references, None, cache).await
        }

        /// How many times `op` has run.
        fn calls(&self) -> usize {
            std::fs::read_dir(self.temp.path().join("calls"))
                .unwrap()
                .count()
        }

        /// Run the daemon's server at the endpoint while `client` runs, and
        /// returns what `client` does. The server runs until a client asks
        /// it to stop, as [`stats_and_stop`](Self::stats_and_stop) does.
        async fn serve<T>(&self, client: impl Future<Output = T>) -> T {
            serve_endpoint(&self.config.daemon.endpoint, future::pending(), client).await
        }

        /// Return the cache's statistics, and stop the daemon.
        async fn stats_and_stop(&self) -> Stats {
            let mut session = Session::open(&self.config.daemon.endpoint).await.unwrap();
            let stats = session.stats().await.unwrap();
            session.shutdown().await.unwrap();
            stats
        }
    }

    #[tokio::test]
    async fn a_value_op_reads_is_cached_for_the_next_read() {
        let test = Test::new(COUNT_AND_ECHO);

        let stats = test
            .serve(async {
                for _ in 0..2 {
                    let resolved = test.read(&[FIRST]).await.unwrap();
                    assert_eq!(values(&resolved), [echoed(FIRST)]);
                    assert!(resolved.warning.is_none(), "{:?}", resolved.warning);
                }
                test.stats_and_stop().await
            })
            .await;

        assert_eq!(test.calls(), 1);
        assert_eq!((stats.entries, stats.hits, stats.misses), (1, 1, 1));
    }

    #[tokio::test]
    async fn values_keep_their_order_and_only_cacheable_ones_are_cached() {
        let test = Test::new(COUNT_AND_ECHO);
        let mix = [SECOND, FIRST, UNCACHEABLE];

        let stats = test
            .serve(async {
                test.read(&[FIRST]).await.unwrap();
                // `op` reads SECOND and UNCACHEABLE the first time, and only
                // UNCACHEABLE the second.
                for calls in [3, 4] {
                    let resolved = test.read(&mix).await.unwrap();
                    assert_eq!(values(&resolved), mix.map(echoed));
                    assert!(resolved.warning.is_none(), "{:?}", resolved.warning);
                    assert_eq!(test.calls(), calls);
                }
                test.stats_and_stop().await
            })
            .await;

        assert_eq!((stats.entries, stats.hits, stats.misses), (2, 3, 2));
    }

    /// No daemon is listening, and none can be started, so a session opened
    /// here would give a warning.
    #[tokio::test]
    async fn values_that_are_never_cached_need_no_daemon() {
        let test = Test::new(COUNT_AND_ECHO);

        let resolved = within(test.read(&[UNCACHEABLE])).await.unwrap();
        assert_eq!(values(&resolved), [echoed(UNCACHEABLE)]);
        assert!(resolved.warning.is_none(), "{:?}", resolved.warning);
        assert_eq!(test.calls(), 1);

        let resolved = within(test.read(&[])).await.unwrap();
        assert!(resolved.secrets.is_empty());
        assert!(resolved.warning.is_none(), "{:?}", resolved.warning);
    }

    /// A daemon is serving and has the value, yet it isn't asked for it, and
    /// isn't given the value `op` reads.
    #[tokio::test]
    async fn without_the_cache_op_reads_every_value_and_no_session_opens() {
        let test = Test::new(COUNT_AND_ECHO);

        let stats = test
            .serve(async {
                test.read(&[FIRST]).await.unwrap();
                let references = [Reference::parse(FIRST).unwrap()];
                let missing = test.temp.path().join("missing");
                for _ in 0..2 {
                    let resolved = resolve(
                        Ok(missing.clone()),
                        &test.config,
                        &references,
                        None,
                        Cache::Bypass,
                    )
                    .await
                    .unwrap();
                    assert_eq!(values(&resolved), [echoed(FIRST)]);
                    assert!(resolved.warning.is_none(), "{:?}", resolved.warning);
                }
                test.stats_and_stop().await
            })
            .await;

        assert_eq!(test.calls(), 3);
        assert_eq!((stats.entries, stats.hits, stats.misses), (1, 0, 1));
    }

    /// A lookup of the op-cache program that failed.
    fn no_exe() -> io::Result<PathBuf> {
        Err(io::Error::other("no such program"))
    }

    #[tokio::test]
    async fn a_running_daemon_is_used_when_the_program_cant_be_found() {
        let test = Test::new(COUNT_AND_ECHO);

        let stats = test
            .serve(async {
                for _ in 0..2 {
                    let resolved = test
                        .read_with(no_exe(), &[FIRST], Cache::Use)
                        .await
                        .unwrap();
                    assert_eq!(values(&resolved), [echoed(FIRST)]);
                    assert!(resolved.warning.is_none(), "{:?}", resolved.warning);
                }
                test.stats_and_stop().await
            })
            .await;

        assert_eq!(test.calls(), 1);
        assert_eq!((stats.entries, stats.hits, stats.misses), (1, 1, 1));
    }

    #[tokio::test]
    async fn op_reads_every_value_when_the_program_cant_be_found() {
        let test = Test::new(COUNT_AND_ECHO);

        let resolved = within(test.read_with(no_exe(), &[FIRST], Cache::Use))
            .await
            .unwrap();
        assert_eq!(values(&resolved), [echoed(FIRST)]);
        assert_eq!(
            resolved.warning.unwrap().to_string(),
            "couldn't use the cache, so op was asked for the secrets directly: \
             can't find the op-cache program to start the daemon from: no such program"
        );

        let resolved = within(test.read_with(no_exe(), &[FIRST], Cache::Bypass))
            .await
            .unwrap();
        assert_eq!(values(&resolved), [echoed(FIRST)]);
        assert!(resolved.warning.is_none(), "{:?}", resolved.warning);
        assert_eq!(test.calls(), 2);
    }

    /// The daemon gives a wrong answer to the handshake in the first case and
    /// to the settings request in the second, and closes the connection on the
    /// lookup in the third.
    #[tokio::test]
    async fn op_reads_every_value_when_the_cache_cant_be_used() {
        let cases: [(_, &[&str], &str); 3] = [
            (
                vec![answer(Response::Stored)],
                &["Hello"],
                "the daemon answered Hello with Stored",
            ),
            (
                vec![welcome(), answer(Response::Stored)],
                &["Hello", "Settings"],
                "the daemon answered Settings with Stored",
            ),
            (
                vec![welcome(), same_settings(), None],
                &["Hello", "Settings", "Lookup"],
                "the daemon closed the connection without answering",
            ),
        ];
        for (answers, requests, reason) in cases {
            let test = Test::new(COUNT_AND_ECHO);

            let (result, received) = fake_daemon(
                &test.config.daemon.endpoint,
                answers,
                false,
                test.read(&[FIRST, UNCACHEABLE]),
            )
            .await;

            let resolved = result.unwrap();
            assert_eq!(values(&resolved), [echoed(FIRST), echoed(UNCACHEABLE)]);
            assert_eq!(test.calls(), 2);
            let warning = resolved.warning.unwrap();
            assert!(
                matches!(warning, Warning::Unavailable(launch::Error::Session(_))),
                "{warning:?}"
            );
            assert_eq!(
                warning.to_string(),
                format!(
                    "couldn't use the cache, so op was asked for the secrets directly: {reason}"
                )
            );
            assert_eq!(received, requests);
        }
    }

    #[tokio::test]
    async fn values_that_cant_be_stored_are_still_returned() {
        let test = Test::new(COUNT_AND_ECHO);
        let answers = vec![
            welcome(),
            same_settings(),
            answer(Response::Values { values: vec![None] }),
            None,
        ];

        let (result, received) = fake_daemon(
            &test.config.daemon.endpoint,
            answers,
            false,
            test.read(&[FIRST]),
        )
        .await;

        let resolved = result.unwrap();
        assert_eq!(values(&resolved), [echoed(FIRST)]);
        let warning = resolved.warning.unwrap();
        assert!(
            matches!(warning, Warning::NotStored(session::Error::Closed)),
            "{warning:?}"
        );
        assert_eq!(
            warning.to_string(),
            "couldn't cache what op read: the daemon closed the connection without answering"
        );
        assert_eq!(received, ["Hello", "Settings", "Lookup", "Store"]);
    }

    /// A fake `op` script that fails for the reference `SECOND` and echoes
    /// its arguments for any other.
    #[cfg(unix)]
    const FAIL_FOR_SECOND: &str =
        "case \"$*\" in *second*) echo '[ERROR] no such item' >&2; exit 1;; esac\necho \"$@\"";
    #[cfg(windows)]
    const FAIL_FOR_SECOND: &str = "echo %*| findstr second >nul\r\nif not errorlevel 1 (\r\necho   [ERROR] no such item  1>&2\r\nexit /b 1\r\n)\r\necho %*";

    /// A fake `op` script that creates the file `started-` plus the last
    /// character of its arguments beside it, then waits for the files of
    /// `a`, `b`, `c` and `d`, so it only succeeds when four of them run at
    /// the same time. Waiting for twenty seconds without that is an error.
    #[cfg(unix)]
    const WAIT_FOR_FOUR: &str = "dir=\"$(dirname \"$0\")\"\nargs=\"$*\"\n: > \"$dir/started-${args#\"${args%?}\"}\"\ni=0\nwhile ! { [ -e \"$dir/started-a\" ] && [ -e \"$dir/started-b\" ] && [ -e \"$dir/started-c\" ] && [ -e \"$dir/started-d\" ]; }; do\n  i=$((i+1))\n  if [ $i -ge 200 ]; then echo '[ERROR] not run together' >&2; exit 1; fi\n  sleep 0.1\ndone\necho \"$@\"";
    #[cfg(windows)]
    const WAIT_FOR_FOUR: &str = "set args=%*\r\necho x>\"%~dp0started-%args:~-1%\"\r\nset tries=0\r\n:wait\r\nif exist \"%~dp0started-a\" if exist \"%~dp0started-b\" if exist \"%~dp0started-c\" if exist \"%~dp0started-d\" goto done\r\nset /a tries+=1\r\nif %tries% GEQ 200 (\r\necho   [ERROR] not run together  1>&2\r\nexit /b 1\r\n)\r\nping -n 1 -w 100 192.0.2.1 >nul\r\ngoto wait\r\n:done\r\necho %*";

    /// The values aren't cached, so no daemon is needed.
    #[tokio::test]
    async fn op_reads_several_values_at_the_same_time() {
        let test = Test::new(WAIT_FOR_FOUR);
        let texts = [
            "op://$vault/item/a",
            "op://$vault/item/b",
            "op://$vault/item/c",
            "op://$vault/item/d",
        ];

        let resolved = test.read(&texts).await.unwrap();

        assert_eq!(values(&resolved), texts.map(echoed));
    }

    #[tokio::test]
    async fn values_read_before_op_fails_are_still_cached() {
        let test = Test::new(FAIL_FOR_SECOND);

        let stats = test
            .serve(async {
                let error = test.read(&[FIRST, SECOND]).await.unwrap_err();
                assert!(
                    matches!(error, Error::Op(op::Error::Failed { .. }, _)),
                    "{error:?}"
                );
                // FIRST comes from the cache now, so `op` isn't asked for it.
                let resolved = test.read(&[FIRST]).await.unwrap();
                assert_eq!(values(&resolved), [echoed(FIRST)]);
                test.stats_and_stop().await
            })
            .await;

        assert_eq!((stats.entries, stats.hits), (1, 1));
    }

    #[tokio::test]
    async fn a_failing_op_is_an_error_and_nothing_is_cached() {
        let test = Test::new(FAIL_WITH_MESSAGE);

        let stats = test
            .serve(async {
                let error = test.read(&[FIRST]).await.unwrap_err();
                assert!(
                    matches!(error, Error::Op(op::Error::Failed { .. }, _)),
                    "{error:?}"
                );
                assert_eq!(error.to_string(), "[ERROR] no such item");
                test.stats_and_stop().await
            })
            .await;

        assert_eq!((stats.entries, stats.misses), (0, 1));
    }

    /// A test can't make the daemon run as another user, so this checks how
    /// each kind of error is handled directly.
    #[test]
    fn only_an_untrusted_daemon_keeps_op_from_reading() {
        let error = fall_back(launch::Error::Session(session::Error::Untrusted(
            Untrusted::Mismatch("it runs as another user"),
        )))
        .unwrap_err();
        assert!(
            matches!(error, Error::Untrusted(Untrusted::Mismatch(_))),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "no secret was read: the process at the other end of the connection isn't trusted because it runs as another user"
        );

        let error = fall_back(launch::Error::Session(session::Error::Untrusted(
            Untrusted::Unknown(io::Error::other("no answer")),
        )))
        .unwrap_err();
        assert!(
            matches!(error, Error::Untrusted(Untrusted::Unknown(_))),
            "{error:?}"
        );

        let unavailable = [
            launch::Error::Session(session::Error::Connect(io::ErrorKind::NotFound.into())),
            launch::Error::Session(session::Error::TimedOut),
            launch::Error::Session(session::Error::OtherProtocol {
                protocol: PROTOCOL + 1,
            }),
            launch::Error::Dir(DirError::Insecure {
                dir: PathBuf::from("dir"),
                reason: "other users have permissions on it",
            }),
            launch::Error::NotStopped {
                pid: 1,
                waited: Duration::from_secs(2),
            },
        ];
        for error in unavailable {
            let message = format!(
                "couldn't use the cache, so op was asked for the secrets directly: {error}"
            );
            let warning = fall_back(error).unwrap();
            assert!(matches!(warning, Warning::Unavailable(_)), "{warning:?}");
            assert_eq!(warning.to_string(), message);
        }
    }
}
