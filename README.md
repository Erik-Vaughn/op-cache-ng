# op-cache-ng

A local caching proxy for the 1Password CLI. The command is `op-cache`.

## Why?

Every `op read` runs the 1Password CLI, which has to ask the 1Password app or service for the secret. Scripts that read the same secrets again and again, such as shell startup files and build steps, wait for that each time.

`op-cache` keeps the secrets `op` read in a local daemon's memory for a while, 15 minutes by default, so reading one again doesn't run `op` at all. `op-cache read`, `op-cache run` and `op-cache inject` stand in for `op read`, `op run` and `op inject`.

## Installation

op-cache runs on Linux and Windows. Building it takes Rust 1.100 or later, and reading secrets takes the 1Password CLI, `op`.

From a checkout of this repository:

```bash
cargo install --locked --path .
```

On Windows, run `op-cache stop` before you reinstall. Windows can't replace a running program, so `cargo install` fails while the daemon is running. A `read`, `run` or `inject` that uses the cache starts the daemon again, so don't run any of them until the install finishes. On Linux there's no need to stop it: the next `read`, `run` or `inject` that uses the cache replaces a daemon left running by another version.

### Upgrading from op-cache 0.x

Both packages install a command named `op-cache`, and the new one can't talk to the old daemon.

1. Run `op-cache stop` while the old command is still installed.
2. Run `cargo uninstall op-cache`.
3. Install op-cache-ng as above.
4. Move your settings from `config.yaml` to `config.toml`, in the same folder (see [Configuration](#configuration)). Until you do, each command warns that `config.yaml` isn't read.

## Usage

```bash
# Print a secret, from the cache when it's there
op-cache read op://vault/item/field

# Read it from a given account, by sign-in address, ID or email
op-cache read --account my.1password.com op://vault/item/field

# Read it with op, without the cache or the daemon, as after the secret changed
op-cache read --no-cache op://vault/item/field

# Print several secrets, one per line, with one lookup in the cache
op-cache read op://vault/item/one op://vault/item/two

# Separate them with a NUL instead, for xargs -0
op-cache read --separator '\0' op://vault/item/one op://vault/item/two

# Run a command with each secret reference in its environment replaced by the secret
op-cache run ./my-app

# Also set the variables in a .env file, with its references replaced too
op-cache run --env-file .env ./my-app

# Print a template with each {{ op://vault/item/field }} replaced by its secret
op-cache inject -i config.tpl -o config.yml

# Show whether the daemon is running, with its process ID and version
op-cache status

# Show how many secrets are cached and how often reads found them
op-cache stats

# Forget every cached secret, leaving the daemon running
op-cache clear

# Stop the daemon, which forgets every cached secret
op-cache stop
```

`read`, `run` and `inject` start the daemon when they need it. `status`, `stats`, `clear` and `stop` never do: when no daemon is running, they print `daemon not running`.

`--no-cache`, for `read`, `run` and `inject`, has `op` read every secret and neither looks in the cache nor stores what `op` read: no daemon is contacted or started. A secret already cached stays there until it expires or `op-cache clear` drops it, so after changing a secret, `op-cache clear` makes the next read without `--no-cache` read it again.

`--refresh`, for `read`, `run` and `inject`, drops the cached values of the secrets you name, has `op` read them and caches what it read. When `op` or caching then fails, the old value is still gone, so the next read runs `op` again. Use it after changing a secret to update just the secrets you name, where `op-cache clear` drops all of them. It uses the daemon, so it can't be combined with `--no-cache`.

`read` prints the secret's exact bytes and nothing after them, like `op read --no-newline`. If you need a trailing newline, use `op-cache read op://vault/item/field && echo`.

`read` takes any number of references. It looks them all up in one request to the daemon, runs `op` once for each one it doesn't have, up to four at a time, and prints the secrets in the order given, with a newline between them and none after the last. `--separator TEXT` replaces the newline, and `\n`, `\r`, `\t`, `\0` and `\\` in it stand for a newline, a carriage return, a tab, a NUL and a backslash. A separator is added only between secrets, so a single reference is printed as it is. A secret can hold any bytes, newlines included, so use `\0` when a script has to split the output safely. `--account` and `--no-cache` apply to every reference. If `op` can't read one of them, `read` prints no secret at all and reports the first failure in the order given, so a script never takes partial output for all of it. The secrets that were read are still cached.

Errors and warnings each go to stderr as one line that starts with `op-cache:`. After a warning, such as one saying the cache couldn't be used, the command still succeeds. After an error, it exits with 1. A mistake in the command line is instead reported by the argument parser, over several lines, and exits with 2.

### Running commands with secrets

`op-cache run` replaces each environment variable whose value starts with `op://` with its secret, read through the cache, and runs the command with every other variable as it was, including names and values that aren't valid Unicode. A reference that several variables hold is read once. Everything from the program onward belongs to the command, so its own options reach it unchanged and no `--` is needed. When no variable holds a reference, `run` reads nothing and starts no daemon.

`--env-file FILE` sets the variables in a `.env` file for the command, and any whose value starts with `op://` are replaced with their secrets like the rest. Give it more than once to use several files: a file's variables win over the environment's, and a later file's over an earlier one's, as with `op run`. The file is read the way `op run` reads it, which is checked against `op` 2.43:

- A line is `NAME=value`. Blank lines, lines starting with `#`, spaces around the `=` and a leading `export` are all allowed.
- A value in single quotes is taken as it is. A value in double quotes can span lines and has the escapes `\n`, `\"`, `\\`, `\$` and `\uXXXX`; any other backslash is kept. An unquoted value ends at the first `#`, and `\\`, `\$` and `\#` stand for the character after the backslash.
- `$NAME`, `${NAME}` and `${NAME:-default}` are replaced outside single quotes, with a variable set above in the same file, else one in op-cache's environment, else nothing. The default is used only when the variable isn't set, and has no spaces. So `op://$APP_ENV/db/password` picks its vault from `APP_ENV`.
- Nothing after a quoted value but a comment is allowed.

A file that can't be read, isn't UTF-8, is over 1 MiB or has a mistake stops the command before anything is read. The error names the file, line and column, and never shows any of its text. A file that expands a variable whose value in `op-cache`'s environment isn't valid Unicode stops the command too, and the error names the variable.

The command isn't run if `op` can't read a secret, an `op://` value isn't valid UTF-8, or a secret contains a NUL byte, which no environment variable can hold. On Windows, a secret must also be valid UTF-8, since a variable's value there is text. The error names the variable, or is what `op` reported.

On Linux, the command replaces the `op-cache` process. Windows can't replace a process, so there `op-cache` waits for the command, leaves Ctrl+C and Ctrl+Break to it, and exits with its exit code. A command that can't be started is reported as an error. On Windows, a program named without an extension is looked for in each folder of `PATH` as a `.com`, `.exe`, `.bat` or `.cmd` file, in the order `PATHEXT` lists them. A dot elsewhere in the name, as in `tool.v2`, doesn't count as an extension. Unlike `cmd`, the search doesn't include the current folder.

Unlike `op run`, `op-cache run` doesn't mask secrets in the command's output.

```bash
export DATABASE_URL="op://Private/DB/url"
export API_KEY="op://Private/API/token"
op-cache run ./my-app
op-cache run docker compose up
```

In PowerShell:

```powershell
$env:API_KEY = "op://Private/API/token"
op-cache run .\my-app.exe
```

### Filling in templates

`op-cache inject` copies a template, from stdin or `-i FILE`, to stdout or `-o FILE`, with each `{{ op://vault/item/field }}` replaced by its secret, read through the cache. Spaces and tabs inside the braces are optional. A reference that comes more than once is read once, and the template can hold any bytes outside the braces. Nothing else is replaced: a bare `op://` in the text stays as it is, and a secret that looks like a template isn't expanded again.

Anything inside `{{ }}` that isn't a reference starting with `op://`, and a `{{` with no `}}`, stops the command before anything is read. The error names the line and column of the `{{`, and never shows the template's text. A template with no references reads nothing and starts no daemon. If `op` can't read a secret, nothing is written: no output file is made and nothing goes to stdout.

`-o FILE` doesn't replace a file that exists unless `-f`/`--force` is given: `op-cache inject` has no prompt, so it stops instead. That, and an output that can't be written, such as a folder, a read-only file or a file in a folder that's missing or read-only, are found before any secret is read, by making and removing an empty temporary file where needed. A new file gets the permissions `--file-mode` gives, 0600 by default, which Windows ignores. With `--force`, the output is written to a temporary file in the same folder and then moved into place, so the old file stays as it was if the write fails, and the folder has to be writable. On Windows, you also need permission to delete the old file. A file that's replaced keeps its permissions (on Windows, its access list), and on Unix its owner, group and ACL, or the command stops if it can't. A symlink stays a link to the replaced file. Other extended attributes aren't kept, and other hard links keep the old contents. On Windows, a hidden or encrypted file stays so, but its creation time, other attributes such as compression, and alternate data streams aren't kept. Pipes, devices and `/dev/stdout` are written to directly. If `op-cache` is killed while writing, a `.op-cache-*.tmp` file holding secrets may be left. The secrets are in the output as they are, so delete it when you're done, and keep references in quotes where the format allows. `--account` and `--no-cache` work as for `read`.

Unlike `op inject`, it doesn't take `--strict` or `--no-warning`, doesn't expand `$VARIABLE`s in a reference, and doesn't take quoted strings or escapes in `{{ }}`.

### Example

```console
$ op-cache read op://Private/API/token && echo
sk-abc123

$ op-cache stats
Cache Statistics:
  Entries:  1
  Size:     9 bytes
  Hits:     0
  Misses:   1
  Hit Rate: 0.0%

$ op-cache read op://Private/API/token && echo
sk-abc123

$ op-cache stats
Cache Statistics:
  Entries:  1
  Size:     9 bytes
  Hits:     1
  Misses:   1
  Hit Rate: 50.0%

$ op-cache status
daemon running (pid 4242, version 0.3.1)
```

Before the first lookup, `stats` shows `Hit Rate: n/a`, since `0.0%` would suggest every lookup missed.

## How It Works

```
┌─────────────┐   Unix socket (Linux)  ┌─────────────┐
│  op-cache   │◄──────────────────────►│   Daemon    │
│  (client)   │  named pipe (Windows)  │  (cache)    │
└──────┬──────┘                        └─────────────┘
       │
       │ cache miss
       ▼
┌─────────────┐
│   op read   │
└─────────────┘
```

1. The client works out a cache key for each reference, a hash of the reference and of the settings that pick the 1Password identity (see [Security](#security)). The daemon only ever sees these keys, never a reference or a token
2. The client opens one connection to the daemon and looks up every key in one request
3. For each secret the cache doesn't have, the client runs `op read --no-newline`, up to four at a time, then stores what `op` read in one request
4. The first `read`, `run` or `inject` that needs the daemon starts it in the background, with an empty environment (on Windows, only `SystemRoot`). A daemon left running by another version, or started with other settings, is stopped and replaced, which empties the cache
5. If the daemon can't be started or doesn't answer in time, the client prints a warning and `op` reads every secret, so a broken cache never breaks a read. A daemon that fails the check on who is serving it (see [Security](#security)) is an error instead, and no secret is read at all

The client, not the daemon, runs `op`. So `op` runs in your terminal session with your environment, and 1Password app integration works as it does when you run `op` yourself.

Limits:

- A secret is kept for `ttl_seconds`, 15 minutes by default
- The cache holds at most `max_entries` secrets, 1000 by default, and at most 64 MiB of secrets in total. When it's full, the secrets closest to expiring are dropped to make room
- A message between the client and the daemon holds at most 10 MiB. A secret larger than that can't be stored, and neither can any of the secrets one command has `op` read when together they're larger: the command prints a warning, and the next read runs `op` again
- The daemon has 5 seconds to start, and a start that fails is reported up to 2 seconds later, after the client's last connection attempt. It then has 2 seconds to answer each request
- `op` has `op_timeout_seconds`, 30 by default, to read a secret, and is then stopped

The daemon writes its process ID to a pid file, which also keeps a second daemon from starting, and one line per event to a log file, each starting with the time in UTC. The log is emptied each time a daemon starts. [Configuration](#configuration) says where both are.

[docs/PROTOCOL.md](docs/PROTOCOL.md) describes, byte by byte, the messages the client and daemon send each other, and how the client makes each cache key.

## Configuration

Config file:

- Linux: `$XDG_CONFIG_HOME/op-cache/config.toml`, or `~/.config/op-cache/config.toml` when `XDG_CONFIG_HOME` isn't set or isn't an absolute path
- Windows: `%APPDATA%\op-cache\config\config.toml`

`OP_CACHE_CONFIG` names a config file to read in place of that one. Unlike the default file, the one it names has to exist. An empty `OP_CACHE_CONFIG` is ignored. When there's no config file, or no home folder to look for one in, the defaults are used.

```toml
# socket_path: see below for the default and the rules on each system
ttl_seconds = 900        # How long a secret is kept, in seconds (default: 15 minutes)
max_entries = 1000       # How many secrets are kept at most
op_path = "op"           # Path to the op CLI
op_timeout_seconds = 30  # How long op gets to read a secret, in seconds
lock_memory = false      # Linux only: lock the daemon's memory so secrets never reach swap
```

Every setting is optional. A key not listed above is an error, and so is a value of 0, so a misspelled or impossible setting isn't silently ignored. When the folder has a `config.yaml` and no `config.toml`, each command warns that `config.yaml` isn't read.

Changes apply from the next command, with no need to run `op-cache stop`. After a change to `ttl_seconds`, `max_entries` or `lock_memory`, the next `read`, `run` or `inject` that uses the cache restarts the daemon, which empties the cache. Until then the old settings stay in effect, and `op-cache status` says so. If you switch between config files that differ in these three settings, give each its own `socket_path`, or every switch empties the cache. A daemon on a `socket_path` you no longer use keeps running, so run `op-cache stop` before you change that one.

### `socket_path` on Linux

The default is `$XDG_RUNTIME_DIR/op-cache/daemon.sock`, or `/tmp/op-cache-<uid>/daemon.sock` if `XDG_RUNTIME_DIR` isn't set, isn't an absolute path, or makes the path too long for a socket.

`socket_path` must be an absolute path ending in a file name, of at most 107 bytes (the limit for a socket on Linux). `~` isn't expanded. It can't end in `.pid` or `.log`, which name the daemon's own files. The pid file and log file are the socket's path with `.pid` and `.log` added. The socket, pid file and log file live in the same directory, which must be a real directory (not a symlink), owned by you, that gives no one else any permission. If the directory doesn't exist, `op-cache` creates it, and any missing parent directories, with mode 0700.

### `socket_path` on Windows

`socket_path` names a pipe. The default is `\\.\pipe\op-cache-daemon-<your SID>`, with `-elevated` added in an elevated process, so elevated and non-elevated commands each use their own daemon.

A custom value must start with `\\.\pipe\`, be at most 256 UTF-16 units long (characters such as emoji count as two), and have a name after the prefix that works as a file name (none of `\ / : * ? " < > |` or control characters). In TOML, put it in single quotes, as in `socket_path = '\\.\pipe\my-op-cache'`, because double quotes treat backslashes as escapes.

The pid file and log file are the pipe's name with `.pid` and `.log` added, in `%LOCALAPPDATA%\op-cache`. That folder must be a real folder (not a link or junction), owned by you, that gives access to no one besides you, SYSTEM, Administrators, CREATOR OWNER and OWNER RIGHTS. If it doesn't exist, `op-cache` creates it with access for you alone.

### `lock_memory`

On Linux, `lock_memory = true` only takes effect when the `RLIMIT_MEMLOCK` hard limit is unlimited, because every secret the daemon later receives must be locked too. With a finite limit, the daemon writes a warning to its log file and runs unlocked. To use it, make the limit unlimited, for example with `LimitMEMLOCK=infinity` in a systemd unit or a `memlock unlimited` line in `/etc/security/limits.conf`.

On Windows, memory can't be kept out of the page file, so `lock_memory = true` only writes a warning to the log file.

## Security

- Secrets are kept in the daemon's memory, never in a file. Unless `lock_memory` takes effect, the system can swap that memory to disk
- Only your own processes can talk to the daemon. Both sides check who is at the other end before anything is sent. Linux compares the socket peer's user ID (`SO_PEERCRED`). On Windows, the client checks the pipe's owner and the daemon's user and elevation, and the daemon checks the client's user and elevation. The pipe gives access to you alone and refuses remote clients
- On Linux, the socket, pid file and log file are created 0600, in a directory only you can use. On Windows, the pid file and log file take their access from their folder (see [Configuration](#configuration))
- The daemon keeps its memory away from your other processes, such as a debugger, and out of crash dumps. On Linux, it turns off core dumps and marks itself non-dumpable, so a process of yours can't attach to it or read its memory, and with `lock_memory` it locks its pages. On Windows, it keeps its heap out of Windows error reports, and lets your other processes only query, wait for and end it: they can't read or write its memory, start threads in it or debug it. Its threads can only be queried and waited for, and as its owner you can't widen these lists later. A step that fails is written to the log as a warning, and the daemon runs without it
- Cached values are kept separate for each 1Password identity: the account (`--account` or `OP_ACCOUNT`), service-account token (`OP_SERVICE_ACCOUNT_TOKEN`), Connect server (`OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`), session token (`OP_SESSION`), `OP_BIOMETRIC_UNLOCK_ENABLED`, config directory (`OP_CONFIG_DIR`), the names of any `OP_SESSION_*` variables, and the contents of `op`'s config file. These are hashed into the cache key, so the daemon never receives the tokens
- Without `--account` or `OP_ACCOUNT`, `op` uses the account you most recently signed in to, which it records in its config file. Signing in to another account changes that file, so op-cache stops serving values cached under the previous one. 1Password doesn't document where `op` keeps that file on Windows. op-cache looks in the same folders as on Linux, and `.config\op` in your user profile is where it was found on a Windows machine, so on Windows this relies on `op` keeping its config there
- Some references are never cached, so `op` reads them every time: one-time passwords (`?attribute=otp` or `?attr=otp`, including when `totp` is written in place of `otp`), a reference with any query parameter besides `attribute` or `attr` set to `type`, `value`, `id`, `purpose`, `content`, `size` or `name`, and `ssh-format=openssh`, and a reference containing `$` or `%`. References that differ only in case are cached separately
- Secrets expire after the TTL, which counts time the machine spends asleep, so a secret whose TTL ran out during sleep is never served after waking. Cached values are wiped from memory within 30 seconds of expiring, or of waking if they expired during sleep, and at once when they're evicted or replaced or `op-cache clear` clears them
- The log holds only a few fixed events, such as the daemon starting and stopping and the connections it refused. Nothing a client sends is logged except the protocol and build of a client that speaks another protocol, with the build cut to 64 characters, so no secret or reference reaches the log
- The daemon stops cleanly on `op-cache stop`, and on Linux also on SIGTERM or SIGINT, as at system shutdown: it closes every connection, wipes the cache, removes its socket if the socket is still its own, and empties its pid file. On Linux it also stops this way when its socket is deleted or replaced, which it checks every 30 seconds, as when logout removes the runtime directory. On Windows the background daemon has no console to notify it, so sign-out or shutdown simply ends the process

What this does not protect against: any process running as you can still ask the daemon for a secret it can name, without a 1Password prompt, until the TTL expires or you run `op-cache clear`. Such a process can also store a value of its own under a reference, and `read`, `run` and `inject` then use it in place of the real secret until it expires or you run `op-cache clear`. This reaches further than `op` alone. 1Password authorizes `op` for one terminal session at a time (on Windows, for one calling process), and that authorization ends after 10 minutes unused, after 12 hours, or when 1Password locks ([1Password CLI app integration security](https://developer.1password.com/docs/cli/app-integration-security)). The cache outlives all three, and serves every process of yours, not just the terminal that read the secret.

Plaintext copies also pass through the client process and through kernel socket, pipe and output buffers. The client wipes its own copies once it's done with them, but some are out of its reach, such as the one in the standard output buffer and those the standard library makes to start `run`'s command. On Linux, `run` replaces itself with your command, which hands its memory back to the kernel. On Windows, `run` keeps those copies in memory until your command exits. On Windows, `op-cache` also zeros all memory as it frees it, in both the client and the daemon, which covers copies made by the libraries it uses, such as those in the pipe's buffers. A copy stays until its memory is freed.

## Acknowledgments

op-cache-ng is a rewrite of [op-cache](https://github.com/SamSaffron/op-cache) by Sam Saffron.

## License

MIT. See [LICENSE](LICENSE).
