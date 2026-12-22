# Protocol

How the `op-cache` client and its daemon talk to each other. This is protocol version 3. Only op-cache uses it, and it can change between releases (see [Versions](#versions)). op-cache 0.x speaks a different protocol on a different socket or pipe, so it never talks to this one.

## Connections

The daemon listens on a Unix domain socket on Linux and a named pipe on Windows, at the path [Configuration](../README.md#configuration) gives. It serves any number of connections at once, all from the same cache.

Before either side sends or reads anything, it checks who is at the other end:

- On Linux, the peer's user ID, as the kernel reports it, must be the same
- On Windows, the peer must run as the same user at the same elevation level. The client also checks that the pipe belongs to the same user

A daemon that fails the client's check is an error: the client sends it nothing, and `read`, `run` and `inject` read no secret, not even with `op`. A client that fails the daemon's check is logged and disconnected.

A command opens one connection and sends every request over it:

| Command | Requests after `Hello` |
|---|---|
| `read`, `run`, `inject` | `Settings`, `Lookup`, then `Store` if `op` read anything that can be cached |
| `read`, `run`, `inject` with `--refresh` | `Settings`, `Forget`, then `Store` if `op` read anything that can be cached |
| `status` | `Settings` |
| `stats` | `Stats` |
| `clear` | `Clear` |
| `stop` | `Shutdown` |

A command that just started the daemon doesn't send `Settings`, and neither does `status` to a daemon of another version.

`read`, `run` and `inject` don't connect when none of their references can be cached.

Requests and responses alternate: the client sends a request and reads its response before sending the next. Each response has the same tag as the request it answers. The client gives opening the connection, which takes connecting, the check and the handshake, 2 seconds, and gives each request after that 2 seconds. The daemon doesn't close idle connections, so a connection stays open while `op` reads the secrets the cache didn't have.

There are no error messages. The daemon closes the connection when a request can't be decoded or comes out of order, and logs why, without anything the client sent. The client drops the connection after any error, such as a response that can't be decoded, answers another request, has the wrong number of values or doesn't arrive in time. `read`, `run` and `inject` then print a warning and carry on without the cache. The other commands report an error.

## Frames

Every message is one frame: the payload's length as a u32 big-endian, then the payload. A payload is at most 10 MiB (10,485,760 bytes). A receiver refuses a larger length before reading or allocating anything for it, and a sender refuses to encode one.

A payload is a tag byte, then the message's fields in order, using these types:

| Type | Encoding |
|---|---|
| `u8` | 1 byte |
| `u32` | 4 bytes, big-endian |
| `u64` | 8 bytes, big-endian |
| `key` | 32 bytes, as they are |
| `bytes` | a `u32` length, then that many bytes |
| `string` | `bytes` that are valid UTF-8 |
| `list<T>` | a `u32` count, then that many `T` |

A payload holds exactly one message. One that ends early, has bytes left over, starts with an unknown tag or holds a field that isn't valid is an error. A list's count is checked against the bytes left before anything is allocated for its items.

Secret values are `bytes`, kept exactly as they are, whether empty, holding NUL bytes or not UTF-8.

## Messages

| Tag | Request | Response |
|---|---|---|
| 1 | `Hello` | `Welcome` |
| 2 | `Lookup` | `Values` |
| 3 | `Store` | `Stored` |
| 4 | `Stats` | `Stats` |
| 5 | `Clear` | `Cleared` |
| 6 | `Shutdown` | `ShuttingDown` |
| 7 | `Forget` | `Forgotten` |
| 8 | `Settings` | `Settings` |

The examples show whole frames in hex, header first. `aa…` stands for a key of 32 `aa` bytes.

### `Hello` and `Welcome`

Every connection starts with `Hello`, and the daemon answers it with `Welcome` whatever protocol the client speaks.

| `Hello` field | Type | Holds |
|---|---|---|
| protocol | `u32` | the client's protocol version, 3 |
| build | `string` | the client's op-cache version, such as `0.3.0` |

| `Welcome` field | Type | Holds |
|---|---|---|
| protocol | `u32` | the daemon's protocol version |
| build | `string` | the daemon's op-cache version |
| pid | `u32` | the daemon's process ID |

A first request other than `Hello`, or a second `Hello`, closes the connection.

```
Hello { protocol: 1, build: "1.2.3" }
00 00 00 0e  01  00 00 00 01  00 00 00 05 31 2e 32 2e 33

Welcome { protocol: 1, build: "1.2.3", pid: 0x01020304 }
00 00 00 12  01  00 00 00 01  00 00 00 05 31 2e 32 2e 33  01 02 03 04
```

### `Lookup` and `Values`

| `Lookup` field | Type | Holds |
|---|---|---|
| keys | `list<key>` | the keys to look up |

| `Values` field | Type | Holds |
|---|---|---|
| values | `list<entry>` | one entry for each key, in the same order |

Each entry starts with a `u8`. It's `0` for a miss, with nothing after it, or `1` for a hit, followed by the value as `bytes`. Any other byte is an error. The client checks that there are as many entries as keys.

Each key counts as a hit or a miss in the statistics. An expired value is a miss, and the daemon removes it. A hit that would take the payload past 10 MiB is sent as a miss, so the client reads that secret with `op`. A smaller hit after it can still be sent.

```
Lookup { keys: [aa…] }
00 00 00 25  02  00 00 00 01  aa…

Values { values: [hit "ab", miss, hit ""] }
00 00 00 12  02  00 00 00 03  01 00 00 00 02 61 62  00  01 00 00 00 00
```

### `Store` and `Stored`

| `Store` field | Type | Holds |
|---|---|---|
| entries | `list<entry>` | the values to cache, each a `key` followed by the value as `bytes` |

`Stored` has no fields.

The daemon caches each value under its key for the TTL and answers `Stored`. A value already under the key is dropped first, even when the new one isn't kept, so an older value is never served in place of a newer one. When the cache is full, expired values are removed, then the values nearest expiry, until the new one fits. `Stored` doesn't say which values were kept.

The client sends every value in one `Store`, so together they must fit in one frame. When they don't, the `Store` isn't sent, and the command prints a warning.

```
Store { entries: [(aa…, "ab")] }
00 00 00 2b  03  00 00 00 01  aa…  00 00 00 02 61 62

Stored
00 00 00 01  03
```

### `Stats`

The `Stats` request has no fields. The response has these:

| Field | Type | Holds |
|---|---|---|
| entries | `u64` | the values cached |
| bytes | `u64` | their total size in bytes |
| hits | `u64` | keys looked up and found |
| misses | `u64` | keys looked up and not found, or found expired |

The daemon removes expired values before counting, so entries and bytes count only values it can still serve. Hits and misses count from when the daemon started or was last cleared. The client works out the hit rate.

```
Stats
00 00 00 01  04

Stats { entries: 1, bytes: 2, hits: 3, misses: 4 }
00 00 00 21  04  00 00 00 00 00 00 00 01  00 00 00 00 00 00 00 02
                 00 00 00 00 00 00 00 03  00 00 00 00 00 00 00 04
```

### `Clear` and `Cleared`

Neither has fields. The daemon drops every value, which wipes it, resets the hit and miss counts, and answers `Cleared`. It keeps running.

```
Clear          00 00 00 01  05
Cleared        00 00 00 01  05
```

### `Shutdown` and `ShuttingDown`

Neither has fields. The daemon answers `ShuttingDown`. Then it closes every other connection, clears the cache, stops listening and exits. It stops even if the client hangs up before reading the answer. The client then waits up to 2 seconds for the daemon to stop listening.

```
Shutdown       00 00 00 01  06
ShuttingDown   00 00 00 01  06
```

### `Forget` and `Forgotten`

| `Forget` field | Type | Holds |
|---|---|---|
| keys | `list<key>` | the keys whose values to drop |

`Forgotten` has no fields.

The daemon drops the value under each key that has one, which wipes it, and answers `Forgotten`. The hit and miss counts stay as they are. A client sends it before `op` reads the secrets again, so an old value isn't served if reading or storing the new one fails.

```
Forget { keys: [aa…] }
00 00 00 25  07  00 00 00 01  aa…

Forgotten
00 00 00 01  07
```

### `Settings`

The `Settings` request has no fields. The response has what the daemon was started with:

| Field | Type | Holds |
|---|---|---|
| ttl_seconds | `u64` | how long a secret is kept, in seconds |
| max_entries | `u64` | how many secrets are kept at most |
| lock_memory | `u8` | `1` if the daemon was asked to lock its memory, whether or not that worked, or `0`. Any other byte is an error |

```
Settings
00 00 00 01  08

Settings { ttl_seconds: 900, max_entries: 1000, lock_memory: true }
00 00 00 12  08  00 00 00 00 00 00 03 84  00 00 00 00 00 00 03 e8  01
```

## Versions

The protocol version changes whenever an encoding does. The exceptions are `Hello`, `Welcome`, `Shutdown` and `ShuttingDown`, whose encodings never change, so a client of any version can learn any daemon's version and stop it.

When a client speaks another protocol, the daemon logs the client's protocol and build, with the build cut to 64 characters, and answers its `Hello`. After that it takes only `Shutdown`, and any other request closes the connection. A client sends nothing but `Shutdown` to a daemon of another protocol.

`read`, `run` and `inject` use a daemon only when its protocol and build both match the client's, and its settings match the client's config. Otherwise they stop it and start their own, which empties the cache. Because builds are compared too, a client that finds a daemon already listening uses it only if it runs the same code. When two clients start a daemon at the same moment, each uses whichever daemon starts listening, even one of another build or with other settings, so they don't keep replacing each other's. The next `read`, `run` or `inject` then replaces such a daemon.

The other commands work like this:

- `status` shows a daemon of another version and says it will be replaced
- `stats` and `clear` work with a daemon of another build that speaks this protocol, and report an error for one that doesn't
- `stop` stops any daemon

## Cache keys

The daemon never sees a reference or a token, only 32-byte keys. The client makes each key with BLAKE3 in key-derivation mode, using the context string `op-cache-ng 2026-12-08 cache key v1`. It hashes these inputs, in order:

1. The reference, as a `u64` big-endian length followed by its bytes
2. Eight settings, in this order, each as a `00` byte if unset, or a `01` byte followed by a `u64` big-endian length and the value:
   1. `--account`, else `OP_ACCOUNT`
   2. `OP_SERVICE_ACCOUNT_TOKEN`
   3. `OP_CONNECT_HOST`
   4. `OP_CONNECT_TOKEN`
   5. `OP_SESSION`
   6. `OP_BIOMETRIC_UNLOCK_ENABLED`
   7. `OP_CONFIG_DIR`
   8. The contents of `op`'s config file
3. The number of `OP_SESSION_*` variables as a `u64` big-endian, then each name, sorted, as a `u64` big-endian length followed by the name. The tokens are left out, so signing in again to the same account keeps the cache

An empty variable counts as unset. A value that isn't valid UTF-8 is hashed as its bytes on Linux, and in the encoding Rust's `OsStr` uses on Windows. On Windows, variable names match whatever their case. A reference that's never cached, such as a one-time password, gets no key, so it's never sent.

The lengths mean two different inputs never hash the same bytes. The context's version changes whenever this encoding does, so a key made one way never matches a key made another way.

## Secrets in memory

- Each side builds every frame in a buffer sized for it in advance. The buffer never grows, so it never leaves behind a copy of what it held, and it's wiped when dropped. Received payloads are wiped when dropped too
- Decoding reads values in place instead of copying them, so each side's own code copies a secret once. The daemon copies it into its cache, or from its cache straight into a `Values` frame. The client copies it out of the `Values` frame
- On Windows, Tokio's named pipes copy what they send and receive into buffers of their own, which op-cache can't reach. op-cache zeros all memory as it frees it, which wipes those buffers once they're freed
- The daemon logs nothing a client sends, except the protocol and build of a client of another protocol, with the build cut to 64 characters
