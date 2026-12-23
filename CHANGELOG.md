# Changelog

## Unreleased

### Fixed

- On Windows, `inject --force` gives the new file exactly the access list the old file had, and does so before writing secrets to it. A file that had been moved into its folder could also get the folder's access, which let more users read it.
- On Windows, `inject --force` moves the new file into place with a plain rename, so it no longer makes a `.op-cache-*.old` copy of the old file. A hidden or encrypted file stays so, but its creation time, other attributes such as compression, and alternate data streams are no longer kept.
- On Linux, `inject --force` keeps the old file's ACL, so the new file no longer gives the group more access than the old one did.
- On Windows, `run` finds a `.com`, `.bat` or `.cmd` program named without its extension, including a name with another dot in it, such as `tool.v2`. A match in `PATH` is used ahead of an `.exe` of the same name in `op-cache`'s own folder or the Windows system folders.
- A client whose daemon is being replaced by another client tries again, instead of falling back to `op`.
- `run --env-file` reports a variable that a file expands and that isn't valid Unicode, instead of expanding it to nothing.
- On Windows, the client and daemon wipe the copies of secrets left in the pipe's buffers when those buffers are freed.
- `status` says that `inject`, as well as `read` and `run`, replaces a daemon of another version or with other settings.
- On Windows, `inject --force` finds a file you can write to but not delete, which it can't replace, before `op` reads any secret.
- On Windows, `inject -o` writes to a folder that lets you make files but not delete them. It refused to, leaving an empty `.op-cache-*.tmp` file behind.
- On Windows, `inject -o` to a device, such as `NUL` or `CONOUT$`, no longer fails.

## 0.3.0

### Changed

- The protocol between the client and daemon is now version 3, so the first `read`, `run` or `inject` that uses the cache after upgrading replaces a running daemon, which empties the cache.

### Fixed

- A change to `ttl_seconds`, `max_entries` or `lock_memory` now reaches a running daemon: `read`, `run` and `inject` replace a daemon that was started with other settings, and `status` says when the next one will.
- A `--refresh` that fails no longer leaves the old value cached.
- A failed `inject --force` no longer destroys the output file. The new file is written next to it and moved into place, so the folder has to be writable. On Unix it keeps the old file's owner and group, or the command stops. Extended attributes and Unix ACLs aren't kept, other hard links keep the old contents, and killing `op-cache` while it writes can leave a `.op-cache-*.tmp` file holding secrets. On Windows, a `.op-cache-*.old` file with the old file's contents may also be left, if `op-cache` is killed or fails while replacing the file, or can't remove this copy afterward.
- The umask no longer reduces the permissions `--file-mode` gives a new file.
- `read`, `run` and `inject` no longer fail when the path of the `op-cache` program can't be found and no daemon has to be started.
- `inject` finds an output it can't write, such as a folder, a read-only file or a file in a folder that's missing or read-only, a path ending in a separator where there's no folder, or without `--force` a symlink leading nowhere, before `op` reads any secret.
- An error or warning of several lines, such as one from `op`, is printed as one line.
- When `op` fails, the warning that the cache couldn't be used is still printed, and it no longer says `op` read the secrets.
- `--separator` takes a value that starts with `-`, such as `---`.
- `read` has `op` read a reference once, however often it's given.

## 0.2.0

### Added

- `read` and `run` take `--no-cache`, which has `op` read every secret without looking in the cache, storing in it or contacting the daemon.
- `run` takes `--env-file FILE`, as `op run` does, which sets the variables in a `.env` file for the command before the references are replaced. It can be given more than once.
- `read` takes several references, printing the secrets in order with a newline between them, or what `--separator` gives. Nothing is printed if any of them can't be read.
- `read`, `run` and `inject` take `--refresh`, which has `op` read every secret without looking in the cache and stores what it read in place of the cached value. It can't be combined with `--no-cache`.
- `inject` fills in a template, from stdin or `-i FILE`, replacing each `{{ op://vault/item/field }}` with its secret, read through the cache, and writes it to stdout or `-o FILE`. It takes `--force`, `--file-mode`, `--account` and `--no-cache`. It doesn't take `op inject`'s `--strict`, `--no-warning`, `$VARIABLE`s in references, or quoted strings in `{{ }}`.

### Fixed

- On Windows, the cache key now includes the contents of `op`'s config file, as on Linux, so signing in to another account no longer serves values cached under the previous one.

## 0.1.0

The first release of op-cache-ng, a rewrite of op-cache with the same commands: `read`, `run`, `status`, `stats`, `clear` and `stop`. The command is still `op-cache`. Before installing it, follow [Upgrading from op-cache 0.x](README.md#upgrading-from-op-cache-0x).

These are the changes from op-cache's last version, 0.3.0 with the changes its changelog lists as unreleased.

### Changed

- The config file is `config.toml`, in TOML, in the folder that held `config.yaml`, with the same settings. When the folder has a `config.yaml` and no `config.toml`, each command warns that `config.yaml` isn't read.
- A `ttl_seconds` or `max_entries` of 0 is an error, as an `op_timeout_seconds` of 0 already was.
- The default socket on Linux is `daemon.sock` instead of `op-cache.sock`, in the same directory, and the default pipe on Windows is `\\.\pipe\op-cache-daemon-<your SID>` instead of `\\.\pipe\op-cache-<your SID>`. The client and daemon speak a new protocol, so op-cache-ng can't talk to a daemon op-cache 0.x started.
- Each command opens one connection to the daemon, looks up all its secrets in one request, and stores what `op` read in one more. op-cache opened a connection for each secret it looked up or stored.
- `run` has `op` read the secrets the cache doesn't have up to 4 at a time instead of up to 8 at once, and stops at the first one `op` can't read instead of reporting each failure.
- `run` stores the secrets `op` read for it in one message, so when together they're over 10 MiB, none of them is stored, and the command prints a warning.
- `status` also shows the daemon's version, and whether the next read will replace it.
- `stats` also shows the total size of the cached secrets.
- `status` and `stats` print "daemon not running" only when no socket or pipe exists or the socket refuses connections. When the connection fails another way, such as a socket you can't open, they print the error and exit 1, and `read` and `run` fall back to `op` with a warning instead of starting another daemon.
- Errors and warnings each go to stderr as one line that starts with `op-cache:`. op-cache started an error with `Error:` and could spread it over several lines.
- On Linux, the directory for the socket, pid file and log file is refused when it gives other users any permission, not only when they can write to it.
- Building op-cache takes Rust 1.100 or later.

### Added

- `OP_CACHE_CONFIG` names a config file to read in place of the default one.
- On Linux, the daemon also stops cleanly on SIGINT.
- On Linux, the daemon stops within 30 seconds of its socket being deleted or replaced, as when logout removes the runtime directory, so it no longer keeps running out of reach of `status` and `stop`. It also leaves a socket that replaced its own alone when it exits.

### Security

- The cache key also covers `OP_SESSION` and `OP_BIOMETRIC_UNLOCK_ENABLED`, so a value read with one setting isn't served with another.
- More references are never cached, so `op` reads them every time: a reference with any query parameter besides `attribute` or `attr` set to `type`, `value`, `id`, `purpose`, `content`, `size` or `name`, and `ssh-format=openssh`, and a reference containing `$` or `%`.
- The daemon starts with an empty environment, or only `SystemRoot` on Windows, instead of the client's environment without its `OP_` variables.
- On Windows, the daemon lets your other processes only query, wait for and end it, so they can't read or write its memory, start threads in it or debug it.
- The client wipes its copies of each secret once it's done with them.
