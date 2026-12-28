# Changelog

## 0.1.0 — Unreleased

- New `mcpjail` binary: rootless jail for stdio MCP servers built on
  bubblewrap namespaces, Landlock, seccomp, an env allowlist, and a
  domain-allowlist egress proxy with DNS pinning.
- Commands: `run`, `learn`, `check`, `explain`, `doctor`.
- The previous root eBPF daemon (AKS) is preserved at tag `legacy-ebpf`
  and removed from this tree. eBPF may return later as an optional observer,
  not as the boundary.
