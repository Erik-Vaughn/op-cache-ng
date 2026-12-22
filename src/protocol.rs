//! The messages the client and daemon exchange, and how they're encoded.
//!
//! Each message travels in a frame: a u32 big-endian payload length, then the
//! payload. A payload is a tag byte, then the message's fields. Integers are
//! big-endian, keys are their 32 raw bytes, and strings, values and lists are
//! each preceded by a u32 length or count. A response has the tag of the
//! request it answers.
//!
//! A connection starts with `Hello` and `Welcome`, so each side learns the
//! other's protocol version and build. The encodings of those two and of
//! `Shutdown` and `ShuttingDown` never change, so a client of any version can
//! stop a daemon of any other.
//!
//! Decoding borrows values from the payload instead of copying them, so the
//! receiver decides where its one copy of each secret goes. Encoded frames
//! are wiped when dropped.

mod io;
mod wire;

use std::fmt;

use zeroize::Zeroizing;

use crate::key::Key;
use wire::{LENGTH_LEN, Reader};

pub use wire::{HEADER_LEN, MAX_PAYLOAD, payload_len};

pub use io::{read_frame, write_frame};

/// The protocol version this build speaks. It changes whenever an encoding
/// does, other than the four that never change.
pub const PROTOCOL: u32 = 3;

/// This build's version, sent in `Hello` and `Welcome` so a mismatch can be
/// reported.
pub const BUILD: &str = env!("CARGO_PKG_VERSION");

// The tag of each request, which the response answering it shares.
const HELLO: u8 = 1;
const LOOKUP: u8 = 2;
const STORE: u8 = 3;
const STATS: u8 = 4;
const CLEAR: u8 = 5;
const SHUTDOWN: u8 = 6;
const FORGET: u8 = 7;
const SETTINGS: u8 = 8;

// The byte before each entry in `Values`: whether a value follows.
const MISS: u8 = 0;
const HIT: u8 = 1;

// A yes or no, such as `lock_memory` in `Settings`.
const NO: u8 = 0;
const YES: u8 = 1;

/// A message from the client to the daemon.
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub enum Request<'a> {
    /// Open every connection with the client's protocol version and build.
    Hello { protocol: u32, build: &'a str },
    /// Ask for the values cached under `keys`.
    Lookup { keys: Vec<Key> },
    /// Ask the daemon to cache each value under its key.
    Store {
        entries: Vec<(Key, SecretBytes<'a>)>,
    },
    /// Ask for the cache's statistics.
    Stats,
    /// Ask the daemon to drop every cached value.
    Clear,
    /// Ask the daemon to drop the values cached under `keys`.
    Forget { keys: Vec<Key> },
    /// Ask for the settings the daemon was started with.
    Settings,
    /// Ask the daemon to exit.
    Shutdown,
}

impl<'a> Request<'a> {
    /// Encode the request as a frame. A payload over [`MAX_PAYLOAD`] is an
    /// error.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        wire::frame(|writer| match self {
            Self::Hello { protocol, build } => {
                writer.put_u8(HELLO);
                writer.put_u32(*protocol);
                writer.put_bytes(build.as_bytes());
            }
            Self::Lookup { keys } => {
                writer.put_u8(LOOKUP);
                writer.put_length(keys.len());
                for key in keys {
                    writer.put_key(key);
                }
            }
            Self::Store { entries } => {
                writer.put_u8(STORE);
                writer.put_length(entries.len());
                for (key, value) in entries {
                    writer.put_key(key);
                    writer.put_bytes(value.0);
                }
            }
            Self::Stats => writer.put_u8(STATS),
            Self::Clear => writer.put_u8(CLEAR),
            Self::Shutdown => writer.put_u8(SHUTDOWN),
            Self::Settings => writer.put_u8(SETTINGS),
            Self::Forget { keys } => {
                writer.put_u8(FORGET);
                writer.put_length(keys.len());
                for key in keys {
                    writer.put_key(key);
                }
            }
        })
    }

    /// Decode a frame's payload, borrowing the build and values from it.
    /// Anything but exactly one well-formed request is an error.
    pub fn decode(payload: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(payload);
        let request = match reader.read_u8()? {
            HELLO => Self::Hello {
                protocol: reader.read_u32()?,
                build: reader.read_str()?,
            },
            LOOKUP => Self::Lookup {
                keys: reader.read_list(Key::LEN, Reader::read_key)?,
            },
            STORE => Self::Store {
                entries: reader.read_list(Key::LEN + LENGTH_LEN, |reader| {
                    Ok((reader.read_key()?, SecretBytes(reader.read_bytes()?)))
                })?,
            },
            STATS => Self::Stats,
            CLEAR => Self::Clear,
            SHUTDOWN => Self::Shutdown,
            SETTINGS => Self::Settings,
            FORGET => Self::Forget {
                keys: reader.read_list(Key::LEN, Reader::read_key)?,
            },
            tag => return Err(Error::UnknownTag(tag)),
        };
        reader.finish()?;
        Ok(request)
    }
}

/// The cache's statistics, as the `Stats` response carries them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// The entries that can still be served.
    pub entries: u64,
    /// What those entries' values add up to, in bytes.
    pub bytes: u64,
    /// The keys looked up and found since the cache was created or cleared.
    pub hits: u64,
    /// The keys looked up and not found, or found expired, since the cache
    /// was created or cleared.
    pub misses: u64,
}

/// The settings a daemon was started with, as the `Settings` response
/// carries them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonSettings {
    /// How long a secret stays in the cache, in seconds.
    pub ttl_seconds: u64,
    /// How many secrets the cache holds at most.
    pub max_entries: u64,
    /// Whether it was asked to keep its memory out of swap, whether or not
    /// that worked.
    pub lock_memory: bool,
}

/// A message from the daemon to the client, answering a [`Request`].
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub enum Response<'a> {
    /// Answer `Hello` with the daemon's protocol version, build and process
    /// ID.
    Welcome {
        protocol: u32,
        build: &'a str,
        pid: u32,
    },
    /// Answer `Lookup` with an entry for each key, in the same order: the
    /// cached value, or `None` if there isn't one.
    Values {
        values: Vec<Option<SecretBytes<'a>>>,
    },
    /// Answer `Store` once the values are cached.
    Stored,
    /// Answer `Stats` with the cache's statistics.
    Stats(Stats),
    /// Answer `Clear` once the cache is empty.
    Cleared,
    /// Answer `Forget` once the values are dropped.
    Forgotten,
    /// Answer `Settings` with what the daemon was started with.
    Settings(DaemonSettings),
    /// Answer `Shutdown` before the daemon exits.
    ShuttingDown,
}

impl<'a> Response<'a> {
    /// Encode the response as a frame. A payload over [`MAX_PAYLOAD`] is an
    /// error.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        wire::frame(|writer| match self {
            Self::Welcome {
                protocol,
                build,
                pid,
            } => {
                writer.put_u8(HELLO);
                writer.put_u32(*protocol);
                writer.put_bytes(build.as_bytes());
                writer.put_u32(*pid);
            }
            Self::Values { values } => {
                writer.put_u8(LOOKUP);
                writer.put_length(values.len());
                for value in values {
                    match value {
                        None => writer.put_u8(MISS),
                        Some(value) => {
                            writer.put_u8(HIT);
                            writer.put_bytes(value.0);
                        }
                    }
                }
            }
            Self::Stored => writer.put_u8(STORE),
            Self::Stats(stats) => {
                writer.put_u8(STATS);
                writer.put_u64(stats.entries);
                writer.put_u64(stats.bytes);
                writer.put_u64(stats.hits);
                writer.put_u64(stats.misses);
            }
            Self::Cleared => writer.put_u8(CLEAR),
            Self::ShuttingDown => writer.put_u8(SHUTDOWN),
            Self::Forgotten => writer.put_u8(FORGET),
            Self::Settings(settings) => {
                writer.put_u8(SETTINGS);
                writer.put_u64(settings.ttl_seconds);
                writer.put_u64(settings.max_entries);
                writer.put_u8(if settings.lock_memory { YES } else { NO });
            }
        })
    }

    /// Decode a frame's payload, borrowing the build and values from it.
    /// Anything but exactly one well-formed response is an error.
    pub fn decode(payload: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(payload);
        let response = match reader.read_u8()? {
            HELLO => Self::Welcome {
                protocol: reader.read_u32()?,
                build: reader.read_str()?,
                pid: reader.read_u32()?,
            },
            // Each entry takes at least its presence byte.
            LOOKUP => Self::Values {
                values: reader.read_list(1, |reader| match reader.read_u8()? {
                    MISS => Ok(None),
                    HIT => Ok(Some(SecretBytes(reader.read_bytes()?))),
                    byte => Err(Error::BadPresence(byte)),
                })?,
            },
            STORE => Self::Stored,
            STATS => Self::Stats(Stats {
                entries: reader.read_u64()?,
                bytes: reader.read_u64()?,
                hits: reader.read_u64()?,
                misses: reader.read_u64()?,
            }),
            CLEAR => Self::Cleared,
            SHUTDOWN => Self::ShuttingDown,
            FORGET => Self::Forgotten,
            SETTINGS => Self::Settings(DaemonSettings {
                ttl_seconds: reader.read_u64()?,
                max_entries: reader.read_u64()?,
                lock_memory: match reader.read_u8()? {
                    NO => false,
                    YES => true,
                    byte => return Err(Error::BadFlag(byte)),
                },
            }),
            tag => return Err(Error::UnknownTag(tag)),
        };
        reader.finish()?;
        Ok(response)
    }
}

/// Track how large a `Values` payload gets as hits are added to it, so the
/// sender can leave out a hit that would take the payload past
/// [`MAX_PAYLOAD`].
#[derive(Debug)]
pub struct ValuesBudget {
    len: usize,
}

impl ValuesBudget {
    /// Start a budget for a `Values` payload answering `keys` keys, with
    /// every entry a miss: the tag, the count, and a presence byte for each
    /// entry.
    ///
    /// Each key in the request took [`Key::LEN`] bytes of a payload no larger
    /// than this one may be, so the starting size always fits.
    pub fn new(keys: usize) -> Self {
        Self {
            len: 1 + LENGTH_LEN + keys,
        }
    }

    /// Add a hit with a value of `value_len` bytes in place of a miss, if the
    /// payload stays within [`MAX_PAYLOAD`]. Return whether it did. A hit
    /// that doesn't fit changes nothing, so a smaller one after it can still
    /// fit.
    pub fn admit(&mut self, value_len: usize) -> bool {
        let added = LENGTH_LEN + value_len;
        if added > MAX_PAYLOAD - self.len {
            return false;
        }
        self.len += added;
        true
    }
}

/// A secret value borrowed from a [`Secret`](crate::secret::Secret) being
/// sent, or from a frame being decoded. Its Debug form shows neither the
/// value nor its length.
#[cfg_attr(test, derive(PartialEq))]
pub struct SecretBytes<'a>(&'a [u8]);

impl<'a> SecretBytes<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Return the value's bytes.
    pub fn expose(&self) -> &'a [u8] {
        self.0
    }
}

impl fmt::Debug for SecretBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// Why a message can't be encoded or decoded.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The payload is longer than [`MAX_PAYLOAD`].
    TooLarge(usize),
    /// The payload ends partway through the message.
    Truncated,
    /// The payload has bytes left over after the message.
    TrailingBytes,
    /// The payload starts with a tag no message has.
    UnknownTag(u8),
    /// A presence byte in `Values` is neither 0 nor 1.
    BadPresence(u8),
    /// A yes-or-no byte is neither 0 nor 1.
    BadFlag(u8),
    /// A build string isn't valid UTF-8.
    NotUtf8,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(_) => write!(f, "the payload is over the {MAX_PAYLOAD}-byte limit"),
            Self::Truncated => f.write_str("the message ends early"),
            Self::TrailingBytes => f.write_str("the message has bytes left over"),
            Self::UnknownTag(_) => f.write_str("the message has an unknown tag"),
            Self::BadPresence(_) => f.write_str("a presence byte is neither 0 nor 1"),
            Self::BadFlag(_) => f.write_str("a yes-or-no byte is neither 0 nor 1"),
            Self::NotUtf8 => f.write_str("a build string isn't valid UTF-8"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use tokio::io::BufWriter;

    use super::{
        BUILD, DaemonSettings, Error, HEADER_LEN, MAX_PAYLOAD, PROTOCOL, Request, Response,
        SecretBytes, Stats, ValuesBudget, payload_len, read_frame, write_frame,
    };
    use crate::key::Key;
    use crate::testing::SAMPLES;

    const A: Key = Key::from_bytes([0xaa; 32]);
    const B: Key = Key::from_bytes([0xbb; 32]);

    #[test]
    fn error_messages_leave_out_what_the_peer_sent() {
        for (error, sent) in [
            (Error::TooLarge(123_456_789), "123456789"),
            (Error::UnknownTag(231), "231"),
            (Error::BadPresence(247), "247"),
            (Error::BadFlag(239), "239"),
        ] {
            let message = error.to_string();
            assert!(!message.contains(sent), "{message:?} shows {sent}");
        }
    }

    /// Every kind of request, with lists empty and not.
    fn requests() -> Vec<Request<'static>> {
        vec![
            Request::Hello {
                protocol: PROTOCOL,
                build: BUILD,
            },
            Request::Lookup { keys: vec![] },
            Request::Lookup { keys: vec![A, B] },
            Request::Store { entries: vec![] },
            Request::Store {
                entries: SAMPLES
                    .into_iter()
                    .map(|sample| (A, SecretBytes::new(sample)))
                    .collect(),
            },
            Request::Stats,
            Request::Clear,
            Request::Shutdown,
            Request::Forget { keys: vec![] },
            Request::Forget { keys: vec![A, B] },
            Request::Settings,
        ]
    }

    /// Every kind of response, with lists empty and not.
    fn responses() -> Vec<Response<'static>> {
        vec![
            Response::Welcome {
                protocol: PROTOCOL,
                build: BUILD,
                pid: std::process::id(),
            },
            Response::Values { values: vec![] },
            Response::Values {
                values: SAMPLES
                    .into_iter()
                    .map(|sample| Some(SecretBytes::new(sample)))
                    .chain([None])
                    .collect(),
            },
            Response::Stored,
            Response::Stats(Stats {
                entries: 1,
                bytes: 2,
                hits: 3,
                misses: u64::MAX,
            }),
            Response::Cleared,
            Response::ShuttingDown,
            Response::Forgotten,
            Response::Settings(DaemonSettings {
                ttl_seconds: 1,
                max_entries: u64::MAX,
                lock_memory: false,
            }),
            Response::Settings(DaemonSettings {
                ttl_seconds: u64::MAX,
                max_entries: 2,
                lock_memory: true,
            }),
        ]
    }

    /// Check a frame's header against its length and return its payload.
    fn payload(frame: &[u8]) -> &[u8] {
        let (header, payload) = frame.split_first_chunk::<HEADER_LEN>().unwrap();
        assert_eq!(payload_len(*header), Ok(payload.len()));
        payload
    }

    #[test]
    fn every_request_survives_a_round_trip() {
        for request in requests() {
            let frame = request.encode().unwrap();
            assert_eq!(Request::decode(payload(&frame)), Ok(request));
        }
    }

    #[test]
    fn every_response_survives_a_round_trip() {
        for response in responses() {
            let frame = response.encode().unwrap();
            assert_eq!(Response::decode(payload(&frame)), Ok(response));
        }
    }

    #[test]
    fn frames_fill_their_allocation_exactly() {
        let requests = requests();
        let responses = responses();
        let frames = requests
            .iter()
            .map(Request::encode)
            .chain(responses.iter().map(Response::encode));
        for frame in frames {
            let frame = frame.unwrap();
            assert_eq!(frame.capacity(), frame.len());
        }
    }

    #[test]
    fn frozen_messages_keep_their_bytes() {
        let hello = Request::Hello {
            protocol: 1,
            build: "1.2.3",
        };
        assert_eq!(
            *hello.encode().unwrap(),
            [&[0, 0, 0, 14, 1, 0, 0, 0, 1, 0, 0, 0, 5][..], b"1.2.3"].concat()
        );

        let welcome = Response::Welcome {
            protocol: 1,
            build: "1.2.3",
            pid: 0x0102_0304,
        };
        assert_eq!(
            *welcome.encode().unwrap(),
            [
                &[0, 0, 0, 18, 1, 0, 0, 0, 1, 0, 0, 0, 5][..],
                b"1.2.3",
                &[1, 2, 3, 4]
            ]
            .concat()
        );

        assert_eq!(*Request::Shutdown.encode().unwrap(), [0, 0, 0, 1, 6]);
        assert_eq!(*Response::ShuttingDown.encode().unwrap(), [0, 0, 0, 1, 6]);
    }

    #[test]
    fn other_messages_have_the_documented_bytes() {
        let lookup = Request::Lookup { keys: vec![A] };
        assert_eq!(
            *lookup.encode().unwrap(),
            [&[0, 0, 0, 37, 2, 0, 0, 0, 1][..], &[0xaa; 32]].concat()
        );

        let store = Request::Store {
            entries: vec![(A, SecretBytes::new(b"ab"))],
        };
        assert_eq!(
            *store.encode().unwrap(),
            [
                &[0, 0, 0, 43, 3, 0, 0, 0, 1][..],
                &[0xaa; 32],
                &[0, 0, 0, 2],
                b"ab"
            ]
            .concat()
        );

        let values = Response::Values {
            values: vec![
                Some(SecretBytes::new(b"ab")),
                None,
                Some(SecretBytes::new(b"")),
            ],
        };
        assert_eq!(
            *values.encode().unwrap(),
            [
                &[0, 0, 0, 18, 2, 0, 0, 0, 3, 1, 0, 0, 0, 2][..],
                b"ab",
                &[0, 1, 0, 0, 0, 0]
            ]
            .concat()
        );

        let stats = Response::Stats(Stats {
            entries: 1,
            bytes: 2,
            hits: 3,
            misses: 4,
        });
        assert_eq!(
            *stats.encode().unwrap(),
            [
                &[0, 0, 0, 33, 4][..],
                &1u64.to_be_bytes(),
                &2u64.to_be_bytes(),
                &3u64.to_be_bytes(),
                &4u64.to_be_bytes()
            ]
            .concat()
        );

        assert_eq!(*Response::Stored.encode().unwrap(), [0, 0, 0, 1, 3]);

        let forget = Request::Forget { keys: vec![A] };
        assert_eq!(
            *forget.encode().unwrap(),
            [&[0, 0, 0, 37, 7, 0, 0, 0, 1][..], &[0xaa; 32]].concat()
        );
        assert_eq!(*Response::Forgotten.encode().unwrap(), [0, 0, 0, 1, 7]);

        assert_eq!(*Request::Settings.encode().unwrap(), [0, 0, 0, 1, 8]);
        let settings = Response::Settings(DaemonSettings {
            ttl_seconds: 900,
            max_entries: 1000,
            lock_memory: true,
        });
        assert_eq!(
            *settings.encode().unwrap(),
            [
                &[0, 0, 0, 18, 8][..],
                &900u64.to_be_bytes(),
                &1000u64.to_be_bytes(),
                &[1]
            ]
            .concat()
        );
    }

    #[test]
    fn oversized_payloads_are_not_encoded() {
        // A Store of one entry is its tag, count, key and value length, then
        // the value.
        let value = vec![0; MAX_PAYLOAD + 1 - (1 + 4 + 32 + 4)];
        let store = |len| {
            let entries = vec![(A, SecretBytes::new(&value[..len]))];
            Request::Store { entries }.encode().map(|frame| frame.len())
        };
        assert_eq!(store(value.len() - 1), Ok(HEADER_LEN + MAX_PAYLOAD));
        assert_eq!(store(value.len()), Err(Error::TooLarge(MAX_PAYLOAD + 1)));
    }

    #[test]
    fn the_values_budget_matches_the_encoded_size() {
        // Two entries, so the budget starts at the tag, the count and two
        // presence bytes. The largest value that fits makes a payload of
        // exactly MAX_PAYLOAD.
        let largest = MAX_PAYLOAD - (1 + 4 + 2) - 4;
        let value = vec![0; largest + 1];
        let values = |len| {
            let values = vec![Some(SecretBytes::new(&value[..len])), None];
            Response::Values { values }
                .encode()
                .map(|frame| frame.len())
        };

        let mut budget = ValuesBudget::new(2);
        assert!(budget.admit(largest));
        assert_eq!(values(largest), Ok(HEADER_LEN + MAX_PAYLOAD));
        // Nothing more fits, not even an empty value.
        assert!(!budget.admit(0));

        assert!(!ValuesBudget::new(2).admit(largest + 1));
        assert_eq!(values(largest + 1), Err(Error::TooLarge(MAX_PAYLOAD + 1)));
    }

    #[test]
    fn a_hit_that_does_not_fit_leaves_room_for_a_smaller_one() {
        let mut budget = ValuesBudget::new(2);
        assert!(!budget.admit(MAX_PAYLOAD));
        assert!(budget.admit(10));
    }

    #[test]
    fn oversized_headers_are_rejected() {
        let max = u32::try_from(MAX_PAYLOAD).unwrap();
        assert_eq!(payload_len([0; 4]), Ok(0));
        assert_eq!(payload_len(max.to_be_bytes()), Ok(MAX_PAYLOAD));
        assert_eq!(
            payload_len((max + 1).to_be_bytes()),
            Err(Error::TooLarge(MAX_PAYLOAD + 1))
        );
        assert_eq!(
            payload_len([0xff; 4]),
            Err(Error::TooLarge(usize::try_from(u32::MAX).unwrap()))
        );
    }

    #[test]
    fn every_prefix_is_truncated() {
        for request in requests() {
            let frame = request.encode().unwrap();
            let payload = payload(&frame);
            for len in 0..payload.len() {
                assert_eq!(Request::decode(&payload[..len]), Err(Error::Truncated));
            }
        }
        for response in responses() {
            let frame = response.encode().unwrap();
            let payload = payload(&frame);
            for len in 0..payload.len() {
                assert_eq!(Response::decode(&payload[..len]), Err(Error::Truncated));
            }
        }
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        for request in requests() {
            let mut payload = payload(&request.encode().unwrap()).to_vec();
            payload.push(0);
            assert_eq!(Request::decode(&payload), Err(Error::TrailingBytes));
        }
        for response in responses() {
            let mut payload = payload(&response.encode().unwrap()).to_vec();
            payload.push(0);
            assert_eq!(Response::decode(&payload), Err(Error::TrailingBytes));
        }
    }

    #[test]
    fn unknown_tags_are_rejected() {
        for tag in [0, 9, 255] {
            assert_eq!(Request::decode(&[tag]), Err(Error::UnknownTag(tag)));
            assert_eq!(Response::decode(&[tag]), Err(Error::UnknownTag(tag)));
        }
    }

    #[test]
    fn presence_bytes_must_be_0_or_1() {
        for byte in [2, 255] {
            assert_eq!(
                Response::decode(&[2, 0, 0, 0, 1, byte]),
                Err(Error::BadPresence(byte))
            );
        }
    }

    #[test]
    fn flag_bytes_must_be_0_or_1() {
        for byte in [2, 255] {
            let mut payload = [0; 18];
            (payload[0], payload[17]) = (8, byte);
            assert_eq!(Response::decode(&payload), Err(Error::BadFlag(byte)));
        }
    }

    #[test]
    fn build_strings_must_be_utf8() {
        assert_eq!(
            Request::decode(&[1, 0, 0, 0, 1, 0, 0, 0, 1, 0xff]),
            Err(Error::NotUtf8)
        );
        assert_eq!(
            Response::decode(&[1, 0, 0, 0, 1, 0, 0, 0, 1, 0xff, 0, 0, 0, 0]),
            Err(Error::NotUtf8)
        );
    }

    /// Without the check before allocating, the counts of `u32::MAX` here
    /// would ask for tens of gigabytes and abort the test run.
    #[test]
    fn lengths_beyond_the_payload_are_rejected() {
        let mut lookup = vec![2, 0, 0, 0, 1];
        lookup.extend_from_slice(&[0xaa; 31]);
        let mut store = vec![3, 0, 0, 0, 1];
        store.extend_from_slice(&[0xaa; 34]);
        let mut long_value = vec![3, 0, 0, 0, 1];
        long_value.extend_from_slice(&[0xaa; 32]);
        long_value.extend_from_slice(&[0xff; 4]);
        for request in [
            &[2, 0xff, 0xff, 0xff, 0xff][..],
            &[3, 0xff, 0xff, 0xff, 0xff],
            &[1, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff],
            &lookup,
            &store,
            &long_value,
        ] {
            assert_eq!(Request::decode(request), Err(Error::Truncated));
        }
        assert_eq!(
            Response::decode(&[2, 0xff, 0xff, 0xff, 0xff]),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn debug_output_hides_values() {
        const VALUE: &[u8] = b"sample-value";
        let store = Request::Store {
            entries: vec![(A, SecretBytes::new(VALUE))],
        };
        let values = Response::Values {
            values: vec![Some(SecretBytes::new(VALUE)), None],
        };
        for debug in [
            format!("{store:?}"),
            format!("{store:#?}"),
            format!("{values:?}"),
            format!("{values:#?}"),
        ] {
            assert!(debug.contains("SecretBytes(<redacted>)"));
            assert!(!debug.contains("sample-value"));
        }
        assert_eq!(
            format!("{:?}", SecretBytes::new(VALUE)),
            "SecretBytes(<redacted>)"
        );
    }

    /// Every frame comes back as its exact payload, in order, and the stream
    /// ending after the last one reads as no frame. The stream holds three
    /// bytes at a time, so headers and payloads arrive in pieces.
    #[tokio::test]
    async fn frames_survive_a_trip_through_a_stream() {
        let requests = requests();
        let responses = responses();
        let frames: Vec<_> = requests
            .iter()
            .map(Request::encode)
            .chain(responses.iter().map(Response::encode))
            .map(Result::unwrap)
            .collect();
        let (mut sender, mut receiver) = tokio::io::duplex(3);
        let send = async {
            for frame in &frames {
                write_frame(&mut sender, frame).await.unwrap();
            }
            drop(sender);
        };
        let receive = async {
            let mut payloads = Vec::new();
            while let Some(payload) = read_frame(&mut receiver).await.unwrap() {
                payloads.push(payload);
            }
            payloads
        };
        let ((), payloads) = tokio::join!(send, receive);
        let received: Vec<&[u8]> = payloads.iter().map(|payload| &payload[..]).collect();
        let sent: Vec<&[u8]> = frames.iter().map(|frame| &frame[HEADER_LEN..]).collect();
        assert_eq!(received, sent);
    }

    /// Only a stream that ends before a frame starts ends cleanly, so a peer
    /// that hangs up partway through a frame isn't mistaken for one that's
    /// done.
    #[tokio::test]
    async fn streams_ending_partway_through_a_frame_are_errors() {
        let frame = Request::Lookup { keys: vec![A] }.encode().unwrap();
        assert!(read_frame(&mut &frame[..0]).await.unwrap().is_none());
        for len in 1..frame.len() {
            let Err(error) = read_frame(&mut &frame[..len]).await else {
                panic!("{len} bytes of a frame were read as a whole one");
            };
            assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{len} bytes");
        }
    }

    #[tokio::test]
    async fn oversized_frames_are_refused_before_their_payload_is_read() {
        let max = u32::try_from(MAX_PAYLOAD).unwrap();
        let oversized = [&(max + 1).to_be_bytes()[..], b"rest"].concat();
        let mut stream = &oversized[..];
        let Err(error) = read_frame(&mut stream).await else {
            panic!("an oversized frame was read");
        };
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<Error>()),
            Some(&Error::TooLarge(MAX_PAYLOAD + 1))
        );
        assert_eq!(stream, b"rest");

        let mut largest = max.to_be_bytes().to_vec();
        largest.resize(HEADER_LEN + MAX_PAYLOAD, 0);
        let payload = read_frame(&mut &largest[..]).await.unwrap().unwrap();
        assert_eq!(payload.len(), MAX_PAYLOAD);
    }

    /// A writer that buffers doesn't hold the frame back from the peer.
    #[tokio::test]
    async fn written_frames_are_flushed() {
        let frame = Request::Stats.encode().unwrap();
        let mut writer = BufWriter::new(Vec::new());
        write_frame(&mut writer, &frame).await.unwrap();
        assert_eq!(writer.get_ref(), &*frame);
    }
}
