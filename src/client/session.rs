//! A session with the daemon: one connection, which a command opens with the
//! handshake and then sends all its requests over.

use std::fmt;
use std::io;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::key::Key;
use crate::platform::Untrusted;
use crate::platform::ipc::{self, ClientStream, Endpoint};
use crate::protocol::{
    self, BUILD, DaemonSettings, PROTOCOL, Request, Response, SecretBytes, Stats, read_frame,
    write_frame,
};
use crate::secret::Secret;

/// How long the daemon has to answer. Opening a session, which takes
/// connecting, checking the daemon and the handshake, has this long, and so
/// does each request after that. The daemon answers from memory, so one that
/// takes longer is stuck.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// The daemon at the other end of a session, as its `Welcome` describes it.
#[derive(Debug)]
pub struct Daemon {
    /// The protocol version it speaks.
    pub protocol: u32,
    /// The version of op-cache it runs.
    pub build: String,
    /// Its process ID.
    pub pid: u32,
}

impl Daemon {
    /// Whether this daemon runs this version of op-cache, so it can be used as
    /// it is.
    pub fn is_this_version(&self) -> bool {
        self.protocol == PROTOCOL && self.build == BUILD
    }
}

/// One connection to the daemon, opened with the handshake. A command opens
/// one and sends every request over it.
///
/// After an error, drop the session: the connection may have stopped partway
/// through a frame, so nothing more read from it can be trusted.
#[derive(Debug)]
pub struct Session {
    stream: ClientStream,
    daemon: Daemon,
}

impl Session {
    /// Connect to the daemon at `endpoint`, check that it's trusted with
    /// secrets, as [`ipc::verify_server`] does, before sending it anything,
    /// and do the handshake.
    ///
    /// A daemon of another protocol still gives a session, so the caller can
    /// see which version it is and stop it with [`shutdown`](Self::shutdown),
    /// the only request such a daemon takes.
    pub async fn open(endpoint: &Endpoint) -> Result<Self, Error> {
        within_timeout(Self::open_unbounded(endpoint)).await
    }

    /// Like [`open`](Self::open), but gives `None` when nothing is listening
    /// at `endpoint`, which is the one failure that says no daemon is running:
    /// no socket or pipe, or a socket left behind that refuses connections.
    /// Any other error, such as a refused permission, is returned as it is.
    pub async fn try_open(endpoint: &Endpoint) -> Result<Option<Self>, Error> {
        match Self::open(endpoint).await {
            Ok(session) => Ok(Some(session)),
            Err(Error::Connect(cause))
                if matches!(
                    cause.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Open the session, however long that takes.
    async fn open_unbounded(endpoint: &Endpoint) -> Result<Self, Error> {
        let mut stream = ipc::connect(endpoint).await.map_err(Error::Connect)?;
        ipc::verify_server(&stream).map_err(Error::Untrusted)?;
        let hello = Request::Hello {
            protocol: PROTOCOL,
            build: BUILD,
        };
        let payload = exchange(&mut stream, &hello).await?;
        match Response::decode(&payload)? {
            Response::Welcome {
                protocol,
                build,
                pid,
            } => Ok(Self {
                stream,
                daemon: Daemon {
                    protocol,
                    build: build.to_owned(),
                    pid,
                },
            }),
            other => Err(unexpected(&hello, &other)),
        }
    }

    /// The daemon at the other end.
    pub fn daemon(&self) -> &Daemon {
        &self.daemon
    }

    /// Look up the values cached under `keys`, and return an entry for each
    /// key, in the same order: the value, or `None` if the daemon doesn't
    /// have one. Each value is copied once, out of the received frame, which
    /// is wiped when dropped.
    pub async fn lookup(&mut self, keys: &[Key]) -> Result<Vec<Option<Secret>>, Error> {
        let request = Request::Lookup {
            keys: keys.to_vec(),
        };
        self.request(&request, |response| match response {
            Response::Values { values } if values.len() == keys.len() => Some(Ok(values
                .iter()
                .map(|value| {
                    value
                        .as_ref()
                        .map(|value| Secret::copy_from_slice(value.expose()))
                })
                .collect())),
            Response::Values { values } => Some(Err(Error::WrongCount {
                keys: keys.len(),
                values: values.len(),
            })),
            _ => None,
        })
        .await
    }

    /// Ask the daemon to cache each value under its key. They're sent in
    /// one frame, so together they can't be larger than
    /// [`MAX_PAYLOAD`](protocol::MAX_PAYLOAD).
    pub async fn store(&mut self, entries: &[(Key, &Secret)]) -> Result<(), Error> {
        let request = Request::Store {
            entries: entries
                .iter()
                .map(|&(key, value)| (key, SecretBytes::new(value.expose())))
                .collect(),
        };
        self.request(&request, |response| {
            matches!(response, Response::Stored).then_some(Ok(()))
        })
        .await
    }

    /// Ask for the cache's statistics.
    pub async fn stats(&mut self) -> Result<Stats, Error> {
        self.request(&Request::Stats, |response| match *response {
            Response::Stats(stats) => Some(Ok(stats)),
            _ => None,
        })
        .await
    }

    /// Ask for the settings the daemon was started with.
    pub async fn settings(&mut self) -> Result<DaemonSettings, Error> {
        self.request(&Request::Settings, |response| match *response {
            Response::Settings(settings) => Some(Ok(settings)),
            _ => None,
        })
        .await
    }

    /// Ask the daemon to drop every cached value.
    pub async fn clear(&mut self) -> Result<(), Error> {
        self.request(&Request::Clear, |response| {
            matches!(response, Response::Cleared).then_some(Ok(()))
        })
        .await
    }

    /// Ask the daemon to drop the values cached under `keys`.
    pub async fn forget(&mut self, keys: &[Key]) -> Result<(), Error> {
        let request = Request::Forget {
            keys: keys.to_vec(),
        };
        self.request(&request, |response| {
            matches!(response, Response::Forgotten).then_some(Ok(()))
        })
        .await
    }

    /// Ask the daemon to stop, and wait for it to say it will. A daemon of
    /// any protocol takes this request.
    pub async fn shutdown(mut self) -> Result<(), Error> {
        exchange_decoded(&mut self.stream, &Request::Shutdown, |response| {
            matches!(response, Response::ShuttingDown).then_some(Ok(()))
        })
        .await
    }

    /// Send `request` to a daemon that speaks this protocol and pass the
    /// answer to `handle`, which returns `None` for an answer it doesn't
    /// expect.
    async fn request<T>(
        &mut self,
        request: &Request<'_>,
        handle: impl FnOnce(&Response<'_>) -> Option<Result<T, Error>>,
    ) -> Result<T, Error> {
        self.check_protocol()?;
        exchange_decoded(&mut self.stream, request, handle).await
    }

    /// Check that the daemon speaks this protocol. Only then can it take
    /// requests other than `Shutdown`, whose encoding never changes, so
    /// nothing else is sent to it until then.
    fn check_protocol(&self) -> Result<(), Error> {
        if self.daemon.protocol == PROTOCOL {
            Ok(())
        } else {
            Err(Error::OtherProtocol {
                protocol: self.daemon.protocol,
            })
        }
    }
}

/// Run `future`, giving up once [`REQUEST_TIMEOUT`] has passed.
async fn within_timeout<T>(future: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    tokio::time::timeout(REQUEST_TIMEOUT, future)
        .await
        .unwrap_or(Err(Error::TimedOut))
}

/// Send `request` and return the payload of the answer, which is wiped
/// when dropped.
async fn exchange(
    stream: &mut ClientStream,
    request: &Request<'_>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    write_frame(stream, &request.encode()?).await?;
    read_frame(stream).await?.ok_or(Error::Closed)
}

/// Send `request` within [`REQUEST_TIMEOUT`], decode the answer and pass
/// it to `handle`, which returns `None` for an answer it doesn't expect, and
/// that is an [`Error::Unexpected`]. The answer's frame is wiped when dropped,
/// so `handle` can't keep anything that borrows from it.
async fn exchange_decoded<T>(
    stream: &mut ClientStream,
    request: &Request<'_>,
    handle: impl FnOnce(&Response<'_>) -> Option<Result<T, Error>>,
) -> Result<T, Error> {
    let payload = within_timeout(exchange(stream, request)).await?;
    let response = Response::decode(&payload)?;
    handle(&response).unwrap_or_else(|| Err(unexpected(request, &response)))
}

/// The error for `request` answered with `response`, which names both and
/// holds nothing either carries.
fn unexpected(request: &Request<'_>, response: &Response<'_>) -> Error {
    Error::Unexpected {
        request: request_name(request),
        response: response_name(response),
    }
}

pub(crate) fn request_name(request: &Request<'_>) -> &'static str {
    match request {
        Request::Hello { .. } => "Hello",
        Request::Lookup { .. } => "Lookup",
        Request::Store { .. } => "Store",
        Request::Stats => "Stats",
        Request::Clear => "Clear",
        Request::Forget { .. } => "Forget",
        Request::Settings => "Settings",
        Request::Shutdown => "Shutdown",
    }
}

fn response_name(response: &Response<'_>) -> &'static str {
    match response {
        Response::Welcome { .. } => "Welcome",
        Response::Values { .. } => "Values",
        Response::Stored => "Stored",
        Response::Stats(_) => "Stats",
        Response::Cleared => "Cleared",
        Response::Forgotten => "Forgotten",
        Response::Settings(_) => "Settings",
        Response::ShuttingDown => "ShuttingDown",
    }
}

/// Why a session couldn't be opened, or a request on it failed. No error's
/// message shows any text the daemon sent, so no error can show a secret.
#[derive(Debug)]
pub enum Error {
    /// Connecting failed, e.g. because no daemon is running.
    Connect(io::Error),
    /// The daemon isn't trusted with secrets, so nothing was sent to it.
    Untrusted(Untrusted),
    /// Sending a request or reading the answer failed.
    Io(io::Error),
    /// The daemon closed the connection instead of answering.
    Closed,
    /// A request couldn't be encoded, or the answer couldn't be decoded.
    Protocol(protocol::Error),
    /// The daemon answered `request` with a response to another request.
    Unexpected {
        request: &'static str,
        response: &'static str,
    },
    /// The daemon answered a lookup of `keys` keys with `values` values.
    WrongCount { keys: usize, values: usize },
    /// The daemon speaks `protocol`, not this one, so it can only be stopped.
    OtherProtocol { protocol: u32 },
    /// The daemon didn't answer within [`REQUEST_TIMEOUT`].
    TimedOut,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(error) => write!(f, "couldn't connect to the daemon: {error}"),
            Self::Untrusted(error) => write!(f, "{error}"),
            Self::Io(error) => write!(f, "couldn't talk to the daemon: {error}"),
            Self::Closed => f.write_str("the daemon closed the connection without answering"),
            Self::Protocol(error) => {
                write!(f, "a message to or from the daemon can't be used: {error}")
            }
            Self::Unexpected { request, response } => {
                write!(f, "the daemon answered {request} with {response}")
            }
            Self::WrongCount { keys, values } => write!(
                f,
                "the daemon answered a lookup of {keys} keys with {values} values"
            ),
            Self::OtherProtocol { protocol } => write!(
                f,
                "the daemon speaks protocol {protocol}, not {PROTOCOL}, so it can only be stopped"
            ),
            Self::TimedOut => write!(
                f,
                "the daemon didn't answer within {} s",
                REQUEST_TIMEOUT.as_secs_f64()
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<protocol::Error> for Error {
    fn from(error: protocol::Error) -> Self {
        Self::Protocol(error)
    }
}

#[cfg(test)]
mod tests {
    use std::future;
    use std::io;

    use zeroize::Zeroizing;

    use super::{Daemon, Error, Session};
    use crate::key::Key;
    use crate::protocol::{self, BUILD, PROTOCOL, Response, SecretBytes};
    use crate::secret::Secret;
    use crate::testing::{SAMPLES, TempEndpoint, answer, fake_daemon, key, welcome};

    #[test]
    fn only_a_daemon_of_this_protocol_and_build_is_this_version() {
        let daemon = |protocol, build: &str| Daemon {
            protocol,
            build: build.to_owned(),
            pid: 1,
        };

        assert!(daemon(PROTOCOL, BUILD).is_this_version());
        assert!(!daemon(PROTOCOL, "0.0.0-other").is_this_version());
        assert!(!daemon(PROTOCOL + 1, BUILD).is_this_version());
    }

    #[tokio::test]
    async fn open_does_the_handshake() {
        let test = TempEndpoint::new();
        test.serve(future::pending(), async {
            let session = Session::open(&test.endpoint).await.unwrap();
            let daemon = session.daemon();
            assert_eq!(daemon.protocol, PROTOCOL);
            assert_eq!(daemon.build, BUILD);
            assert_eq!(daemon.pid, std::process::id());
            session.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn lookups_return_stored_values_exactly() {
        let test = TempEndpoint::new();
        test.serve(future::pending(), async {
            let mut session = Session::open(&test.endpoint).await.unwrap();
            let secrets: Vec<Secret> = SAMPLES.into_iter().map(Secret::copy_from_slice).collect();
            let entries: Vec<(Key, &Secret)> = (1..).map(key).zip(&secrets).collect();
            session.store(&entries).await.unwrap();

            let keys = [key(4), key(9), key(1), key(2), key(3)];
            let values = session.lookup(&keys).await.unwrap();
            let values: Vec<Option<&[u8]>> = values
                .iter()
                .map(|value| value.as_ref().map(Secret::expose))
                .collect();
            assert_eq!(
                values,
                [
                    Some(SAMPLES[3]),
                    None,
                    Some(SAMPLES[0]),
                    Some(SAMPLES[1]),
                    Some(SAMPLES[2]),
                ]
            );
            session.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn stats_count_and_clear_empties_the_cache() {
        let test = TempEndpoint::new();
        test.serve(future::pending(), async {
            let mut session = Session::open(&test.endpoint).await.unwrap();
            let (one, second) = (
                Secret::copy_from_slice(b"one"),
                Secret::copy_from_slice(b"second"),
            );
            session
                .store(&[(key(1), &one), (key(2), &second)])
                .await
                .unwrap();
            session.lookup(&[key(1), key(3)]).await.unwrap();

            let stats = session.stats().await.unwrap();
            assert_eq!(
                (stats.entries, stats.bytes, stats.hits, stats.misses),
                (2, 9, 1, 1)
            );

            session.clear().await.unwrap();
            let stats = session.stats().await.unwrap();
            assert_eq!(
                (stats.entries, stats.bytes, stats.hits, stats.misses),
                (0, 0, 0, 0)
            );
            session.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn opening_with_no_daemon_is_a_connect_error() {
        let test = TempEndpoint::new();
        let error = Session::open(&test.endpoint).await.unwrap_err();
        assert!(
            matches!(&error, Error::Connect(cause) if cause.kind() == io::ErrorKind::NotFound),
            "{error:?}"
        );
        assert!(
            error
                .to_string()
                .starts_with("couldn't connect to the daemon: "),
            "{error}"
        );
    }

    #[tokio::test]
    async fn try_open_gives_none_when_no_daemon_is_listening() {
        let test = TempEndpoint::new();
        assert!(Session::try_open(&test.endpoint).await.unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn try_open_gives_none_for_a_socket_nothing_is_serving() {
        let test = TempEndpoint::new();
        drop(std::os::unix::net::UnixListener::bind(test.endpoint.path()).unwrap());
        assert!(test.endpoint.path().exists());
        assert!(Session::try_open(&test.endpoint).await.unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn try_open_returns_the_error_when_the_socket_refuses_permission() {
        use std::fs::{self, Permissions};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{UnixListener, UnixStream};

        let test = TempEndpoint::new();
        let _listener = UnixListener::bind(test.endpoint.path()).unwrap();
        fs::set_permissions(test.endpoint.path(), Permissions::from_mode(0o000)).unwrap();
        if UnixStream::connect(test.endpoint.path()).is_ok() {
            // Root ignores the mode, so there's no refusal to see.
            return;
        }

        let error = Session::try_open(&test.endpoint).await.unwrap_err();
        assert!(
            matches!(&error, Error::Connect(cause) if cause.kind() == io::ErrorKind::PermissionDenied),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_daemon_of_another_protocol_can_only_be_stopped() {
        let test = TempEndpoint::new();
        let other = PROTOCOL + 1;
        let answers = vec![
            answer(Response::Welcome {
                protocol: other,
                build: "9.9.9",
                pid: 1,
            }),
            answer(Response::ShuttingDown),
        ];
        let ((), received) = fake_daemon(&test.endpoint, answers, false, async {
                let mut session = Session::open(&test.endpoint).await.unwrap();
                assert_eq!(session.daemon().protocol, other);
                assert_eq!(session.daemon().build, "9.9.9");

                let secret = Secret::copy_from_slice(b"value");
                for error in [
                    session.lookup(&[key(1)]).await.unwrap_err(),
                    session.store(&[(key(1), &secret)]).await.unwrap_err(),
                    session.stats().await.unwrap_err(),
                    session.clear().await.unwrap_err(),
                ] {
                    assert!(
                        matches!(error, Error::OtherProtocol { protocol } if protocol == other),
                        "{error:?}"
                    );
                    assert_eq!(
                        error.to_string(),
                        format!(
                            "the daemon speaks protocol {other}, not {PROTOCOL}, so it can only be stopped"
                        )
                    );
                }
                session.shutdown().await.unwrap();
            })
            .await;
        assert_eq!(received, ["Hello", "Shutdown"]);
    }

    #[tokio::test]
    async fn an_answer_to_another_request_is_an_error() {
        let test = TempEndpoint::new();
        let values = answer(Response::Values {
            values: vec![Some(SecretBytes::new(b"leaked-value"))],
        });
        let (error, _) = fake_daemon(&test.endpoint, vec![values], false, async {
            Session::open(&test.endpoint).await.unwrap_err()
        })
        .await;
        assert!(
            matches!(
                error,
                Error::Unexpected {
                    request: "Hello",
                    response: "Values"
                }
            ),
            "{error:?}"
        );
        assert_eq!(error.to_string(), "the daemon answered Hello with Values");
        assert!(!format!("{error:?}").contains("leaked-value"));

        let test = TempEndpoint::new();
        let answers = vec![welcome(), answer(Response::Cleared)];
        let (error, _) = fake_daemon(&test.endpoint, answers, false, async {
            let mut session = Session::open(&test.endpoint).await.unwrap();
            session.lookup(&[key(1)]).await.unwrap_err()
        })
        .await;
        assert_eq!(error.to_string(), "the daemon answered Lookup with Cleared");
    }

    #[tokio::test]
    async fn a_lookup_answered_with_the_wrong_count_is_an_error() {
        let test = TempEndpoint::new();
        let answers = vec![
            welcome(),
            answer(Response::Values {
                values: vec![None, None, None],
            }),
        ];
        let (error, _) = fake_daemon(&test.endpoint, answers, false, async {
            let mut session = Session::open(&test.endpoint).await.unwrap();
            session.lookup(&[key(1), key(2)]).await.unwrap_err()
        })
        .await;
        assert!(
            matches!(error, Error::WrongCount { keys: 2, values: 3 }),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "the daemon answered a lookup of 2 keys with 3 values"
        );
    }

    #[tokio::test]
    async fn a_daemon_that_closes_without_answering_is_an_error() {
        let test = TempEndpoint::new();
        let (error, _) = fake_daemon(&test.endpoint, vec![None], false, async {
            Session::open(&test.endpoint).await.unwrap_err()
        })
        .await;
        assert!(matches!(error, Error::Closed), "{error:?}");

        let test = TempEndpoint::new();
        let (error, _) = fake_daemon(&test.endpoint, vec![welcome(), None], false, async {
            let mut session = Session::open(&test.endpoint).await.unwrap();
            session.stats().await.unwrap_err()
        })
        .await;
        assert!(matches!(error, Error::Closed), "{error:?}");
        assert_eq!(
            error.to_string(),
            "the daemon closed the connection without answering"
        );
    }

    #[tokio::test]
    async fn a_malformed_answer_is_a_protocol_error() {
        let test = TempEndpoint::new();
        let unknown_tag = Some(Zeroizing::new(vec![0, 0, 0, 1, 99]));
        let (error, _) = fake_daemon(&test.endpoint, vec![welcome(), unknown_tag], false, async {
            let mut session = Session::open(&test.endpoint).await.unwrap();
            session.stats().await.unwrap_err()
        })
        .await;
        assert!(
            matches!(error, Error::Protocol(protocol::Error::UnknownTag(99))),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "a message to or from the daemon can't be used: the message has an unknown tag"
        );
    }

    /// Take the full request timeout to run.
    #[tokio::test]
    async fn an_unanswered_handshake_times_out() {
        let test = TempEndpoint::new();
        let (error, received) = fake_daemon(&test.endpoint, vec![], false, async {
            Session::open(&test.endpoint).await.unwrap_err()
        })
        .await;
        assert_eq!(received, ["Hello"]);
        assert!(matches!(error, Error::TimedOut), "{error:?}");
        assert_eq!(error.to_string(), "the daemon didn't answer within 2 s");
    }

    /// Take the full request timeout to run.
    #[tokio::test]
    async fn an_unanswered_request_times_out() {
        let test = TempEndpoint::new();
        let (error, received) = fake_daemon(&test.endpoint, vec![welcome()], false, async {
            let mut session = Session::open(&test.endpoint).await.unwrap();
            session.stats().await.unwrap_err()
        })
        .await;
        assert_eq!(received, ["Hello", "Stats"]);
        assert!(matches!(error, Error::TimedOut), "{error:?}");
    }
}
