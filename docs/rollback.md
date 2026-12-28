# Rollback

Honest status: the CLI serves `watch`, `profile list`, `policy check`,
and `stop [--release]` (`cmd/aks/main.go`). Maps are pinned by name under
`/sys/fs/bpf/aks` (`internal/loader/loader_linux.go:81-111`, links under
`links/`); `kill -9` therefore leaves enforcement attached (fail-closed)
while the pins survive.

## Rollback per phase (code)
- `git revert` the phase's commits. No shared history rewrites.

## Stop enforcement on a test host
1. Prefer the CLI: `sudo aks stop` keeps pins and pinned links, so
   enforcement continues after the daemon exits;
   `sudo aks stop --release` detaches and unpins everything under
   `/sys/fs/bpf/aks` (`loader.UnpinAll`, `cmd/aks/main.go:131-144`).
2. Fallback: kill the `aks watch` process. `Close()` closes FDs; pinned
   links and maps stay attached, so this does NOT stop enforcement.
3. WARNING: because links are pinned, `kill -9` does NOT detach them
   (fail-closed). The only teardown is `aks stop --release` (or step 2 in
   Host recovery: delete `/sys/fs/bpf/aks`).
   Verify with `sudo bpftool prog show | grep aks` (empty = detached).
4. Remove a stale build: `make clean` (deletes `aks`, `bpf/*.o`).

## Host recovery (bad policy / unusable host)
1. Reboot into the GRUB entry WITHOUT `lsm=bpf` (keep one permanently —
   spec §16.1). Enforcement cannot load there.
2. Delete stale pins (fallback when `aks stop --release` cannot run):
   `sudo rm -rf /sys/fs/bpf/aks`.
3. Fix the profile (`aks policy check <file>` must print `ok`), reboot
   back, re-run the e2e suite before trusting the host.
