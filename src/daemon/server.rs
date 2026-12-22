//! The daemon's server: it accepts connections, checks who's at the other
//! end of each, and answers requests from the cache until it stops, which is
//! when a client asks it to, its stop signal arrives, or its socket is deleted
//! or replaced.

use std::fmt;
use std::io;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior};
use zeroize::Zeroizing;

use super::cache::{Cache, Now};
use super::log::log;
use crate::key::Key;
use crate::platform::ipc::{self, Listener, ServerStream};
use crate::protocol::{
    self, BUILD, DaemonSettings, PROTOCOL, Request, Response, SecretBytes, ValuesBudget,
    read_frame, write_frame,
};
use crate::secret::Secret;

/// How often expired entries are removed, so a value that's no longer looked
/// up is still wiped soon after its TTL passes, and how often the daemon
/// checks that its socket is still there.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30);

/// How long to wait after a failed accept before trying again, so a failure
/// that lasts, such as running out of file descriptors, doesn't spin.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Why a request from a client of another protocol closes its connection.
const ONLY_SHUTDOWN: &str = "a client of another protocol can only ask the daemon to stop";

/// Serve connections from `listener` out of `cache`, reporting `settings` to
/// a client that asks for them, until a client asks the
/// daemon to stop, `stop` completes, or the listener's socket is deleted or
/// replaced, since then no client can reach this daemon. Then it closes every
/// connection, clears the cache and drops the listener, so the daemon is no
/// longer listening and holds no secrets.
pub async fn serve(
    listener: Listener,
    cache: Cache,
    settings: DaemonSettings,
    stop: impl Future<Output = ()>,
) {
    serve_with_interval(listener, cache, settings, stop, MAINTENANCE_INTERVAL).await;
}

/// [`serve`], running maintenance every `maintenance_interval`.
async fn serve_with_interval(
    mut listener: Listener,
    cache: Cache,
    settings: DaemonSettings,
    stop: impl Future<Output = ()>,
    maintenance_interval: Duration,
) {
    // Never locked across an await, so a connection waiting on its client
    // can't hold up the others.
    let cache = Arc::new(Mutex::new(cache));
    let mut connections = JoinSet::new();
    let mut maintenance =
        tokio::time::interval_at(Instant::now() + maintenance_interval, maintenance_interval);
    maintenance.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut stop = pin!(stop);
    loop {
        // Stopping comes first and accepting last, so a stream of new
        // connections can't hold off the rest.
        tokio::select! {
            biased;
            () = &mut stop => {
                log!("stopping because the daemon was told to");
                break;
            }
            Some(ended) = connections.join_next() => match ended {
                Ok(Ended::Closed) => {}
                Ok(Ended::ShutdownRequested) => {
                    log!("stopping because a client asked");
                    break;
                }
                // A connection panics only on a bug, so the daemon stops
                // rather than keep serving from a cache that may be in a bad
                // state.
                Err(error) => {
                    log!("stopping because a connection failed: {error}");
                    break;
                }
            },
            _ = maintenance.tick() => {
                lock(&cache).remove_expired(Now::get());
                if !listener.is_still_bound() {
                    log!("stopping because its socket was deleted or replaced");
                    break;
                }
            }
            accepted = listener.accept() => match accepted {
                Ok(stream) => {
                    connections.spawn(connection(stream, Arc::clone(&cache), settings));
                }
                Err(error) => {
                    log!("couldn't accept a connection: {error}");
                    tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                }
            },
        }
    }
    // Every connection is gone before the cache is cleared, so nothing can
    // be stored in it afterward.
    connections.shutdown().await;
    lock(&cache).clear();
    drop(listener);
}

/// Lock the cache. A connection that panics while holding the lock poisons
/// it, and the server then stops, so the poisoning is ignored: the cache
/// still has to be cleared.
fn lock(cache: &Mutex<Cache>) -> MutexGuard<'_, Cache> {
    cache.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How a connection ended.
enum Ended {
    /// The connection is closed, and the server carries on.
    Closed,
    /// The client asked the daemon to stop.
    ShutdownRequested,
}

/// Why a connection was closed before the client hung up.
enum Closed {
    /// Reading or writing failed.
    Io(io::Error),
    /// A request couldn't be decoded, or a response couldn't be encoded.
    Protocol(protocol::Error),
    /// The connection can't take the request at this point.
    OutOfOrder(&'static str),
}

impl fmt::Display for Closed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Protocol(error) => write!(f, "{error}"),
            Self::OutOfOrder(reason) => f.write_str(reason),
        }
    }
}

impl From<io::Error> for Closed {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<protocol::Error> for Closed {
    fn from(error: protocol::Error) -> Self {
        Self::Protocol(error)
    }
}

/// Serve one connection. A client that isn't the current user, or on
/// Windows runs at another elevation level, is dropped before anything is
/// read from it. A connection that fails is logged, without anything the
/// client sent, and closed, and the others carry on.
async fn connection(
    mut stream: ServerStream,
    cache: Arc<Mutex<Cache>>,
    settings: DaemonSettings,
) -> Ended {
    if let Err(error) = ipc::verify_client(&stream) {
        log!("refused a connection: {error}");
        return Ended::Closed;
    }
    match converse(&mut stream, &cache, settings).await {
        Ok(ended) => ended,
        Err(error) => {
            log!("closed a connection: {error}");
            Ended::Closed
        }
    }
}

/// The most characters of a client's build string that the log holds.
const MAX_LOGGED_BUILD: usize = 64;

/// A client's build string as the log shows it: cut to `MAX_LOGGED_BUILD`
/// characters, with a note when it was cut, and quoted with control
/// characters escaped so a client can't forge log lines.
fn loggable_build(build: &str) -> String {
    match build.char_indices().nth(MAX_LOGGED_BUILD) {
        Some((end, _)) => format!("{:?} (cut)", &build[..end]),
        None => format!("{build:?}"),
    }
}

/// Answer requests until the client hangs up or asks the daemon to stop.
/// The first request has to be `Hello`. A client of another protocol gets
/// its `Welcome`, so it can tell the versions differ, and after that can only
/// ask the daemon to stop, so it can replace the daemon with its own version.
async fn converse(
    stream: &mut ServerStream,
    cache: &Mutex<Cache>,
    settings: DaemonSettings,
) -> Result<Ended, Closed> {
    let Some(hello) = read_frame(stream).await? else {
        return Ok(Ended::Closed);
    };
    let Request::Hello { protocol, build } = Request::decode(&hello)? else {
        return Err(Closed::OutOfOrder("the first request wasn't Hello"));
    };
    let same_protocol = protocol == PROTOCOL;
    if !same_protocol {
        log!(
            "a client of build {} speaks protocol {protocol}, not {PROTOCOL}",
            loggable_build(build)
        );
    }
    let welcome = Response::Welcome {
        protocol: PROTOCOL,
        build: BUILD,
        pid: std::process::id(),
    };
    write_frame(stream, &welcome.encode()?).await?;

    while let Some(payload) = read_frame(stream).await? {
        let request = match Request::decode(&payload) {
            Ok(request) => request,
            Err(_) if !same_protocol => return Err(Closed::OutOfOrder(ONLY_SHUTDOWN)),
            Err(error) => return Err(error.into()),
        };
        let response = match request {
            Request::Shutdown => {
                let frame = Response::ShuttingDown.encode()?;
                // The daemon stops even if the client hung up without
                // waiting for the answer.
                if let Err(error) = write_frame(stream, &frame).await {
                    log!("couldn't answer Shutdown: {error}");
                }
                return Ok(Ended::ShutdownRequested);
            }
            _ if !same_protocol => return Err(Closed::OutOfOrder(ONLY_SHUTDOWN)),
            Request::Hello { .. } => return Err(Closed::OutOfOrder("Hello came a second time")),
            Request::Lookup { keys } => lookup(cache, &keys)?,
            Request::Store { entries } => {
                let now = Now::get();
                let mut cache = lock(cache);
                for (key, value) in entries {
                    cache.store(key, Secret::copy_from_slice(value.expose()), now);
                }
                Response::Stored.encode()?
            }
            Request::Stats => {
                let stats = lock(cache).stats(Now::get());
                Response::Stats(stats).encode()?
            }
            Request::Clear => {
                lock(cache).clear();
                Response::Cleared.encode()?
            }
            Request::Forget { keys } => {
                lock(cache).forget(&keys);
                Response::Forgotten.encode()?
            }
            Request::Settings => Response::Settings(settings).encode()?,
        };
        write_frame(stream, &response).await?;
    }
    Ok(Ended::Closed)
}

/// The `Values` frame answering a lookup of `keys`. Each hit is copied once,
/// from the cache straight into the frame, which is wiped when dropped. Hits
/// are kept in order while they fit, and one that would take the payload past
/// [`protocol::MAX_PAYLOAD`] is sent as a miss, so the client reads that value
/// from 1Password instead. A smaller hit after it can still fit.
fn lookup(cache: &Mutex<Cache>, keys: &[Key]) -> Result<Zeroizing<Vec<u8>>, protocol::Error> {
    let mut cache = lock(cache);
    let mut budget = ValuesBudget::new(keys.len());
    let values = cache
        .lookup(keys, Now::get(), |value_len| budget.admit(value_len))
        .into_iter()
        .map(|hit| hit.map(|secret| SecretBytes::new(secret.expose())))
        .collect();
    Response::Values { values }.encode()
}

#[cfg(test)]
mod tests {
    use std::future;
    use std::ops::Deref;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, DuplexStream};
    use zeroize::Zeroizing;

    use super::{MAX_LOGGED_BUILD, loggable_build, serve_with_interval};
    use crate::platform::ipc::{self, ClientStream, Listener};
    #[cfg(unix)]
    use crate::platform::tests::test_endpoint;
    use crate::protocol::{
        BUILD, MAX_PAYLOAD, PROTOCOL, Request, Response, SecretBytes, Stats, read_frame,
        write_frame,
    };
    use crate::testing::{SAMPLES, TempEndpoint, hit, key, test_cache, test_settings, within};

    #[test]
    fn a_long_build_string_is_cut_for_the_log() {
        let at_limit = "a".repeat(MAX_LOGGED_BUILD);
        assert_eq!(loggable_build(&at_limit), format!("{at_limit:?}"));

        let long = "é".repeat(MAX_LOGGED_BUILD + 1);
        let expected = format!("{:?} (cut)", "é".repeat(MAX_LOGGED_BUILD));
        assert_eq!(loggable_build(&long), expected);
    }

    #[test]
    fn control_characters_in_a_build_string_are_escaped_for_the_log() {
        assert_eq!(loggable_build("a\nb\u{1b}"), r#""a\nb\u{1b}""#);
    }

    /// A [`TempEndpoint`] that also connects as a client.
    struct Test(TempEndpoint);

    impl Test {
        fn new() -> Self {
            Self(TempEndpoint::new())
        }

        /// Connect as a client of `protocol`, and return the connection
        /// and the payload answering its Hello.
        async fn connect_as(&self, protocol: u32) -> (ClientStream, Zeroizing<Vec<u8>>) {
            let mut stream = ipc::connect(&self.endpoint).await.unwrap();
            let hello = Request::Hello {
                protocol,
                build: BUILD,
            };
            let welcome = exchange(&mut stream, &hello)
                .await
                .expect("Hello wasn't answered");
            (stream, welcome)
        }

        /// Connect as a client of this protocol.
        async fn connect(&self) -> ClientStream {
            self.connect_as(PROTOCOL).await.0
        }
    }

    impl Deref for Test {
        type Target = TempEndpoint;

        fn deref(&self) -> &TempEndpoint {
            &self.0
        }
    }

    /// Send `request` and return the answer's payload, or `None` if the
    /// daemon closed the connection instead.
    async fn exchange(
        stream: &mut ClientStream,
        request: &Request<'_>,
    ) -> Option<Zeroizing<Vec<u8>>> {
        send_raw(stream, &request.encode().unwrap()).await
    }

    /// Send `frame`, which needn't hold a valid request, and return the
    /// answer's payload, or `None` if the daemon closed the connection
    /// instead.
    async fn send_raw(stream: &mut ClientStream, frame: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        write_frame(stream, frame).await.unwrap();
        read_frame(stream).await.unwrap()
    }

    /// Send `request` and check that `expected` answers it.
    async fn ask(stream: &mut ClientStream, request: Request<'_>, expected: Response<'_>) {
        let payload = exchange(stream, &request)
            .await
            .expect("the daemon closed the connection");
        assert_eq!(Response::decode(&payload), Ok(expected));
    }

    /// Store each value under the key numbered beside it.
    async fn store(stream: &mut ClientStream, values: &[(u8, &[u8])]) {
        let entries = values
            .iter()
            .map(|&(n, value)| (key(n), SecretBytes::new(value)))
            .collect();
        ask(stream, Request::Store { entries }, Response::Stored).await;
    }

    /// Look up the keys numbered `ns`, and copy each value found.
    async fn lookup(stream: &mut ClientStream, ns: &[u8]) -> Vec<Option<Vec<u8>>> {
        let keys = ns.iter().copied().map(key).collect();
        let payload = exchange(stream, &Request::Lookup { keys })
            .await
            .expect("the daemon closed the connection");
        let Ok(Response::Values { values }) = Response::decode(&payload) else {
            panic!("a lookup wasn't answered with Values");
        };
        values
            .into_iter()
            .map(|value| value.map(|value| value.expose().to_vec()))
            .collect()
    }

    /// Ask the daemon to stop, and check that it answers.
    async fn shut_down(stream: &mut ClientStream) {
        ask(stream, Request::Shutdown, Response::ShuttingDown).await;
    }

    /// Whether the daemon closed `stream` without sending anything more.
    async fn is_closed(stream: &mut ClientStream) -> bool {
        read_frame(stream).await.unwrap().is_none()
    }

    /// A future for `serve` to stop on, and a handle that completes it when
    /// dropped.
    fn stop_handle() -> (DuplexStream, impl Future<Output = ()>) {
        let (handle, mut watched) = tokio::io::duplex(1);
        let stop = async move {
            // Ends once the handle is dropped.
            let _ = watched.read(&mut [0]).await;
        };
        (handle, stop)
    }

    #[tokio::test]
    async fn welcome_gives_the_daemons_protocol_build_and_pid() {
        let test = Test::new();
        test.serve(future::pending(), async {
            let (mut stream, welcome) = test.connect_as(PROTOCOL).await;
            assert_eq!(
                Response::decode(&welcome),
                Ok(Response::Welcome {
                    protocol: PROTOCOL,
                    build: BUILD,
                    pid: std::process::id(),
                })
            );
            shut_down(&mut stream).await;
        })
        .await;
    }

    #[tokio::test]
    async fn requests_out_of_order_close_the_connection() {
        let test = Test::new();
        test.serve(future::pending(), async {
            let mut before_hello = ipc::connect(&test.endpoint).await.unwrap();
            assert_eq!(exchange(&mut before_hello, &Request::Stats).await, None);

            let mut second_hello = test.connect().await;
            let hello = Request::Hello {
                protocol: PROTOCOL,
                build: BUILD,
            };
            assert_eq!(exchange(&mut second_hello, &hello).await, None);

            shut_down(&mut test.connect().await).await;
        })
        .await;
    }

    #[tokio::test]
    async fn lookups_return_stored_values_exactly_and_in_order() {
        let test = Test::new();
        test.serve(future::pending(), async {
            let mut stream = test.connect().await;
            store(&mut stream, &[(1, SAMPLES[0]), (2, SAMPLES[1])]).await;
            // Every connection shares the cache.
            let mut other = test.connect().await;
            store(&mut other, &[(3, SAMPLES[2]), (4, SAMPLES[3])]).await;

            assert_eq!(
                lookup(&mut stream, &[3, 9, 1, 2, 4, 1]).await,
                [
                    hit(SAMPLES[2]),
                    None,
                    hit(SAMPLES[0]),
                    hit(SAMPLES[1]),
                    hit(SAMPLES[3]),
                    hit(SAMPLES[0]),
                ]
            );
            assert!(lookup(&mut stream, &[]).await.is_empty());
            shut_down(&mut stream).await;
        })
        .await;
    }

    #[tokio::test]
    async fn stats_count_and_clear_empties_the_cache() {
        let test = Test::new();
        test.serve(future::pending(), async {
            let mut stream = test.connect().await;
            store(&mut stream, &[(1, b"one"), (2, b"second")]).await;
            lookup(&mut stream, &[1, 3]).await;
            let stats = Response::Stats(Stats {
                entries: 2,
                bytes: 9,
                hits: 1,
                misses: 1,
            });
            ask(&mut stream, Request::Stats, stats).await;

            ask(&mut stream, Request::Clear, Response::Cleared).await;

            let stats = Response::Stats(Stats {
                entries: 0,
                bytes: 0,
                hits: 0,
                misses: 0,
            });
            ask(&mut stream, Request::Stats, stats).await;
            assert_eq!(lookup(&mut stream, &[1, 2]).await, [None, None]);
            shut_down(&mut stream).await;
        })
        .await;
    }

    #[tokio::test]
    async fn clients_of_another_protocol_can_only_stop_the_daemon() {
        let test = Test::new();
        test.serve(future::pending(), async {
            let (mut stream, welcome) = test.connect_as(PROTOCOL + 1).await;
            assert!(matches!(
                Response::decode(&welcome),
                Ok(Response::Welcome {
                    protocol: PROTOCOL,
                    ..
                })
            ));
            assert_eq!(exchange(&mut stream, &Request::Stats).await, None);

            let (mut stream, _) = test.connect_as(PROTOCOL + 1).await;
            assert_eq!(send_raw(&mut stream, &[0, 0, 0, 1, 0xff]).await, None);

            let (mut stream, _) = test.connect_as(PROTOCOL + 1).await;
            shut_down(&mut stream).await;
        })
        .await;
    }

    #[tokio::test]
    async fn malformed_frames_close_only_their_own_connection() {
        let max = u32::try_from(MAX_PAYLOAD).unwrap();
        let test = Test::new();
        test.serve(future::pending(), async {
            let mut good = test.connect().await;
            store(&mut good, &[(1, b"one")]).await;

            let unknown_tag = [0, 0, 0, 1, 0xff];
            let truncated_lookup = [0, 0, 0, 1, 2];
            let oversized_header = (max + 1).to_be_bytes();
            for frame in [&unknown_tag[..], &truncated_lookup, &oversized_header] {
                let mut bad = test.connect().await;
                assert_eq!(send_raw(&mut bad, frame).await, None);
            }

            assert_eq!(lookup(&mut good, &[1]).await, [hit(b"one")]);
            shut_down(&mut good).await;
        })
        .await;
    }

    #[tokio::test]
    async fn hits_that_would_overflow_the_response_are_sent_as_misses() {
        // The payload is the tag, the count, three presence bytes, and the
        // length and bytes of each hit sent. `first` and `last` fill it
        // exactly, so `middle`, one byte longer than `last`, doesn't fit.
        let first = vec![b'f'; MAX_PAYLOAD / 2];
        let last = vec![b'l'; MAX_PAYLOAD - (1 + 4 + 3) - (4 + first.len()) - 4];
        let middle = vec![b'm'; last.len() + 1];
        let test = Test::new();
        test.serve(future::pending(), async {
            let mut stream = test.connect().await;
            // Stored one at a time, since a Store has the same limit.
            store(&mut stream, &[(1, &first)]).await;
            store(&mut stream, &[(2, &middle)]).await;
            store(&mut stream, &[(3, &last)]).await;

            let keys = vec![key(1), key(2), key(3)];
            let payload = exchange(&mut stream, &Request::Lookup { keys })
                .await
                .unwrap();
            assert_eq!(payload.len(), MAX_PAYLOAD);
            let Ok(Response::Values { values }) = Response::decode(&payload) else {
                panic!("a lookup wasn't answered with Values");
            };
            let values: Vec<Option<&[u8]>> = values
                .iter()
                .map(|value| value.as_ref().map(SecretBytes::expose))
                .collect();
            // Not assert_eq, which would print megabytes on failure.
            assert!(values == [Some(&first[..]), None, Some(&last[..])]);

            // The value sent as a miss counts as one.
            let stats = Response::Stats(Stats {
                entries: 3,
                bytes: (first.len() + middle.len() + last.len()) as u64,
                hits: 2,
                misses: 1,
            });
            ask(&mut stream, Request::Stats, stats).await;

            // On its own, `middle` fits.
            assert!(lookup(&mut stream, &[2]).await == [hit(&middle)]);
            shut_down(&mut stream).await;
        })
        .await;
    }

    #[tokio::test]
    async fn settings_are_those_the_daemon_was_given() {
        let test = Test::new();
        test.serve(future::pending(), async {
            let mut stream = test.connect().await;
            let settings = Response::Settings(test_settings());
            ask(&mut stream, Request::Settings, settings).await;
            shut_down(&mut stream).await;
        })
        .await;
    }

    #[tokio::test]
    async fn shutdown_closes_every_connection_and_stops_listening() {
        let test = Test::new();
        let mut open = test
            .serve(future::pending(), async {
                let open = test.connect().await;
                shut_down(&mut test.connect().await).await;
                open
            })
            .await;

        assert!(is_closed(&mut open).await);
        drop(open);
        assert!(!ipc::is_listening(&test.endpoint));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deleting_the_socket_stops_the_daemon_on_the_next_tick() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let listener = Listener::bind(&endpoint).unwrap();
        std::fs::remove_file(endpoint.path()).unwrap();
        let cache = test_cache();

        within(serve_with_interval(
            listener,
            cache,
            test_settings(),
            future::pending(),
            Duration::from_millis(10),
        ))
        .await;
    }

    #[tokio::test]
    async fn the_daemon_keeps_serving_across_ticks_while_its_socket_is_in_place() {
        let test = Test::new();
        let listener = Listener::bind(&test.endpoint).unwrap();
        let cache = test_cache();
        let daemon = serve_with_interval(
            listener,
            cache,
            test_settings(),
            future::pending(),
            Duration::from_millis(10),
        );
        let client = async {
            // Long enough for many ticks.
            tokio::time::sleep(Duration::from_millis(200)).await;
            shut_down(&mut test.connect().await).await;
        };

        within(async { tokio::join!(daemon, client) }).await;
    }

    #[tokio::test]
    async fn stopping_closes_every_connection_and_stops_listening() {
        let test = Test::new();
        let (handle, stop) = stop_handle();
        let mut open = test
            .serve(stop, async {
                let mut open = test.connect().await;
                store(&mut open, &[(1, b"one")]).await;
                drop(handle);
                open
            })
            .await;

        assert!(is_closed(&mut open).await);
        drop(open);
        assert!(!ipc::is_listening(&test.endpoint));
    }
}
