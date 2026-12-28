# mcpjail

`mcpjail` is a rootless jail for one command, aimed first at local (stdio)
MCP servers. `mcpjail` starts the server itself, so it knows exactly which
process to confine. The kernel inherits the sandbox rules to every child
process the server spawns. No root daemon, no boot changes.

```
mcpjail run --policy fs-server.toml -- node ./mcp-server.js
```

## What it blocks

- Reading or writing any file the policy does not grant. Only granted paths
  exist inside the jail, so secret files, the Docker socket, and `$HOME`
  simply are not there.
- Reaching any domain the policy does not list. Inside the jail there is no
  network route except a proxy on a Unix socket. The proxy resolves DNS,
  rejects private, loopback, and link-local addresses (including cloud
  metadata endpoints), connects to the exact address it checked, and logs
  every allow and deny.
- Planting code that runs outside the jail. `.git/hooks`, `.git/config`,
  `.mcp.json`, and `.claude/` inside granted trees are forced read-only.
- Leaking environment variables. Only variables named in `env.pass` reach
  the jailed process.
- Host process attacks. Landlock applies a second file check, and a seccomp
  filter blocks `ptrace`, `mount`, `bpf`, `io_uring_setup`, and namespace
  creation.
- Escapes by symlink, rename, copy, or hardlink. Symlink targets outside the
  jail do not exist inside it. `mcpjail` refuses to start at all if a granted
  tree contains a hardlinked file, because a hardlink can alias a secret
  inode from outside.

If any layer cannot be set up, the process does not start. MCP stdin and
stdout pass through unchanged.

## What it does not block

This list is deliberate. `mcpjail` does not stop:

- Sending data to an allowed domain. A server allowed to call
  `api.github.com` can post a secret there as a gist.
- Damaging files the policy lets it write.
- Returning lies or injected text to the agent. That layer belongs to
  tool-call gating such as ScopeGate. ScopeGate decides whether an agent may
  call a tool; `mcpjail` decides what that tool's process can touch.
- Prompt injection, TLS or prompt capture, and kernel exploits. Use a VM
  for hostile code. macOS and Windows are not supported in v1.

## Install

Requirements: Linux with kernel 5.13 or newer (Landlock), and `bubblewrap`
(`bwrap`) on `PATH`. Kernel 6.7 or newer enables Landlock TCP rules; this
design relies on namespaces for network isolation, so older kernels still
work for file and env confinement.

Build from source. Signed release binaries are planned for the 1.0 milestone
and are not available yet.

```
cargo build --release
sudo install -m755 target/release/mcpjail /usr/local/bin/
```

Run `mcpjail doctor` to check the kernel, Landlock, `bwrap`, and AppArmor.
Ubuntu 24.04 note: AppArmor can block `bwrap` from creating user namespaces.
`mcpjail doctor` detects the common cases and prints a fix. Installing an
AppArmor profile needs `sudo` once.

## Policy

One TOML file. Unknown keys are errors. Nothing listed means denied.

```toml
version = 1

[fs]
read  = ["$PROJECT"]
write = ["$PROJECT/out", "$TMP"]
mask  = [".env", ".env.*", "*.pem"]

[net]
allow = ["api.github.com:443"]

[env]
pass = ["PATH", "LANG", "GITHUB_TOKEN"]
```

Rules worth knowing:

- System libraries and interpreters under `/usr` are read-only by a built-in
  base set. An interpreter installed elsewhere (for example nvm-managed
  Node under `$HOME`) needs an explicit `read` grant for its directory.
  `mcpjail run` fails at startup with that instruction when the command
  binary is not visible inside the jail.
- `$PROJECT` is the directory `mcpjail run` was started from. `$TMP` is
  `$TMPDIR` or `/tmp`. `$HOME` is never visible unless granted.
- `mask` patterns match files that exist at launch. Matched files are
  served as empty writable files. Files created later are not masked.
- Relative paths resolve against `$PROJECT`.

## Commands

| Command | Does |
|---|---|
| `mcpjail run --policy P -- CMD` | Run a command jailed by policy `P` |
| `mcpjail learn -- CMD` | Run under `strace` without protection and print a draft policy for review. Trusted code only |
| `mcpjail check P` | Validate a policy and print the effective grants |
| `mcpjail explain P PATH` | Say whether a path or domain is allowed, and by which rule |
| `mcpjail doctor` | Check kernel, Landlock ABI, `bwrap`, and AppArmor |

`learn` never auto-grants `$HOME` paths or domains. It emits them as
`# REVIEW` comments. File denials inside the jail cannot be reported
precisely without root: the program sees "permission denied" or
"no such file". Use `explain` and `learn` to debug file access. Network
denials are logged by the proxy.

## Development

```
cargo test
```

Unit tests cover policy parsing, explanations, the proxy, and the `learn`
strace parser. `tests/attack.rs` is the release gate: each attack (secret
reads, symlink and hardlink escapes, `.git/hooks` writes, direct TCP/UDP/DNS
exfiltration, metadata endpoints, Unix sockets, env leaks, `ptrace`, signals
to host processes, thread storms, and killing the `mcpjail` parent) also has
an allowed-action control that must keep working. The attack suite skips
with a printed reason when the environment cannot create namespaces or
Landlock; CI on Ubuntu 24.04 is the real gate.

Status: `0.x`. The policy format is frozen only at 1.0, after all attack
gates pass on a real kernel and someone outside this project has tried to
break it.
