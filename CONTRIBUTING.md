# Contributing

Prerequisites: Rust (stable), `bubblewrap`, and optionally `strace` for
`mcpjail learn`. Linux kernel 5.13+ with Landlock for the attack suite.

```
cargo build
cargo test
```

`cargo test` runs unit tests plus the attack suite in `tests/attack.rs`. The
attack suite needs user namespaces and Landlock; where those are unavailable
it prints `SKIP` and passes, so a green local run is not proof. CI on Ubuntu
24.04 (`.github/workflows/mcpjail-ci.yml`) is the gate.

Keep changes small and layered the way the code is laid out: `policy.rs`
(pure policy logic), `jail.rs` (outer `bwrap` setup), `inner.rs` (in-jail
Landlock and seccomp), `proxy.rs` (egress proxy), `learn.rs` (strace draft
policies). Every new deny needs a matching allowed-action test.
