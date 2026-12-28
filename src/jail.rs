//! Outer jail (runs outside): validate policy, prepare tempdir + proxy,
//! invoke bwrap. The wrapped command only ever runs via __inner inside.

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::policy::{self, Resolved};

fn tmp_root() -> Result<PathBuf, String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("mcpjail-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("tempdir create {}: {e}", dir.display()))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("tempdir chmod: {e}"))?;
    Ok(dir)
}

/// All regular files under granted dirs (bounded walk, no symlink dirs).
fn walk_files(r: &Resolved) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut stack: Vec<(PathBuf, usize)> = Vec::new();
    for g in r.read.iter().chain(r.write.iter()) {
        if g.is_dir() {
            stack.push((g.clone(), 0));
        }
    }
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if !seen.insert(dir.clone()) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            visited += 1;
            if visited > 200_000 {
                eprintln!("mcpjail: grant walk cap hit, some files may be missed");
                return out;
            }
            let path = ent.path();
            let Ok(ft) = ent.file_type() else { continue };
            if ft.is_dir() && !ft.is_symlink() && depth < 8 {
                stack.push((path, depth + 1));
            } else if ft.is_file() {
                out.push(path);
            }
        }
    }
    out
}

fn find_masked(r: &Resolved, files: &[PathBuf]) -> Vec<PathBuf> {
    if r.mask.is_empty() {
        return Vec::new();
    }
    files
        .iter()
        .filter(|p| r.mask.iter().any(|m| policy::glob_match(m, p)))
        .cloned()
        .collect()
}

/// Hardlinked files (nlink>1) inside grants can alias a secret inode from
/// outside: mounts and Landlock cannot tell them apart. Refuse to start.
fn find_hardlinked(files: &[PathBuf]) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    files
        .iter()
        .filter(|p| std::fs::metadata(p).map(|m| m.nlink() > 1).unwrap_or(false))
        .cloned()
        .collect()
}

/// Fail fast with an actionable message when the command binary itself is
/// not visible inside the jail (e.g. nvm-managed node under $HOME).
fn resolve_cmd_visible(r: &Resolved, cmd0: &str) -> Result<PathBuf, String> {
    let found: Option<PathBuf> = if cmd0.contains('/') {
        let p = Path::new(cmd0);
        let abs = if p.is_absolute() { p.to_path_buf() } else { r.project.join(p) };
        if abs.exists() { Some(abs) } else { None }
    } else {
        std::env::var_os("PATH")
            .map(|paths| {
                std::env::split_paths(&paths)
                    .map(|d| d.join(cmd0))
                    .find(|c| c.exists())
            })
            .unwrap_or(None)
    };
    let Some(found) = found else {
        return Err(format!("command {cmd0:?} not found (looked in PATH)"));
    };
    let canon = found.canonicalize().unwrap_or(found.clone());
    let visible = policy::base_reads().iter().any(|b| {
        let bc = b.canonicalize().unwrap_or_else(|_| b.clone());
        canon.starts_with(&bc)
    }) || r.read.iter().chain(r.write.iter()).any(|g| canon.starts_with(g));
    if !visible {
        return Err(format!(
            "command {} is not visible inside the jail: grant read on its directory {} in the policy, or install it under /usr",
            canon.display(),
            canon.parent().map(|p| p.display().to_string()).unwrap_or_default()
        ));
    }
    Ok(canon)
}

fn forced_ro_candidates(g: &Path) -> Vec<PathBuf> {
    [".git/hooks", ".git/config", ".mcp.json", ".claude"]
        .iter()
        .map(|c| g.join(c))
        .filter(|p| p.exists())
        .collect()
}

pub fn run(policy_path: &Path, cmd: &[String]) -> Result<i32, String> {
    if cmd.is_empty() {
        return Err("empty command".into());
    }
    let pol = policy::load(policy_path)?;
    let r = pol.resolve(&crate::project_dir(), &crate::tmp_dir())?;

    // Create missing write-grant dirs (leaf may legitimately not exist yet).
    for w in &r.write {
        if !w.exists() {
            std::fs::create_dir_all(w).map_err(|e| format!("create write grant {}: {e}", w.display()))?;
        }
    }

    let canon_cmd0 = resolve_cmd_visible(&r, &cmd[0])?;
    let mut owned: Vec<String> = cmd.to_vec();
    owned[0] = canon_cmd0.display().to_string();
    let tmp = tmp_root()?;
    let result = run_inner(&pol, &r, &tmp, &owned);
    std::fs::remove_dir_all(&tmp).ok();
    result
}

fn run_inner(pol: &policy::Policy, r: &Resolved, tmp: &Path, cmd: &[String]) -> Result<i32, String> {
    // Expanded jail policy + self-copy (binary may live outside granted paths).
    let pol_text = pol.to_expanded_toml(r);
    std::fs::write(tmp.join("policy.toml"), &pol_text).map_err(|e| format!("write jail policy: {e}"))?;
    std::fs::set_permissions(tmp.join("policy.toml"), std::fs::Permissions::from_mode(0o600)).ok();
    let self_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    std::fs::create_dir_all(tmp.join("bin")).map_err(|e| format!("mkdir bin: {e}"))?;
    std::fs::copy(&self_exe, tmp.join("bin/mcpjail")).map_err(|e| format!("copy self for jail: {e}"))?;
    std::fs::create_dir_all(tmp.join("sock")).map_err(|e| format!("mkdir sock: {e}"))?;
    std::fs::create_dir_all(tmp.join("home")).map_err(|e| format!("mkdir home: {e}"))?;
    std::fs::write(tmp.join("empty"), b"").map_err(|e| format!("write empty mask file: {e}"))?;

    // Proxy only when domains are allowed; otherwise network stays fully off.
    let proxy_port: Option<u16> = if r.net_allow.is_empty() {
        None
    } else {
        let sock = tmp.join("sock/proxy.sock");
        crate::proxy::serve(&sock, r.net_allow.clone())
            .map_err(|e| format!("proxy listen {}: {e}", sock.display()))?;
        Some(crate::proxy::free_tcp_port())
    };

    let mut a: Vec<String> = Vec::new();
    let push = |a: &mut Vec<String>, s: &str| a.push(s.to_string());
    for s in [
        "--die-with-parent", "--unshare-user", "--unshare-pid", "--unshare-net",
        "--unshare-ipc", "--unshare-uts", "--new-session", "--cap-drop", "ALL",
        "--hostname", "mcpjail", "--clearenv",
    ] {
        push(&mut a, s);
    }
    a.push("--chdir".into());
    a.push(r.project.display().to_string());

    // Env: only policy-passed vars (from outer env), plus plumbing.
    let path_var = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    let mut envs: Vec<(String, String)> = vec![
        ("PATH".into(), path_var),
        ("HOME".into(), "/home/jail".into()),
        ("MJ_PROJECT".into(), r.project.display().to_string()),
    ];
    for v in &r.env_pass {
        if let Ok(val) = std::env::var(v) {
            envs.push((v.clone(), val));
        }
    }
    if let Some(port) = proxy_port {
        let url = format!("http://127.0.0.1:{port}");
        for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            envs.push((k.into(), url.clone()));
        }
        envs.push(("MJ_PROXY_PORT".into(), port.to_string()));
        envs.push(("MJ_PROXY_SOCK".into(), "/run/mcpjail/sock/proxy.sock".into()));
    }
    for (k, v) in &envs {
        a.push("--setenv".into());
        a.push(k.clone());
        a.push(v.clone());
    }

    // Mounts: base read-only set, then grants, then overlays.
    let ro = |a: &mut Vec<String>, src: &Path, dst: &Path| {
        a.push("--ro-bind".into());
        a.push(src.display().to_string());
        a.push(dst.display().to_string());
    };
    let rw = |a: &mut Vec<String>, src: &Path, dst: &Path| {
        a.push("--bind".into());
        a.push(src.display().to_string());
        a.push(dst.display().to_string());
    };

    if Path::new("/usr").exists() {
        ro(&mut a, Path::new("/usr"), Path::new("/usr"));
    }
    for b in policy::base_reads() {
        if b == Path::new("/usr") {
            continue;
        }
        // /bin -> usr/bin etc: recreate the symlink (dynamic loader lives
        // under /lib64 -> usr/lib64); a plain bind would duplicate /usr.
        if let Ok(target) = std::fs::read_link(&b) {
            let t = target
                .strip_prefix("/")
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|_| target.clone());
            a.push("--symlink".into());
            a.push(t.display().to_string());
            a.push(b.display().to_string());
            continue;
        }
        if let Ok(c) = b.canonicalize() {
            if c.starts_with("/usr") {
                continue;
            }
        }
        ro(&mut a, &b, &b);
    }
    push(&mut a, "--dev");
    push(&mut a, "/dev");
    push(&mut a, "--proc");
    push(&mut a, "/proc");

    for p in &r.read {
        ro(&mut a, p, p);
    }
    for p in &r.write {
        rw(&mut a, p, p);
    }
    // Forced read-only overlays inside granted dirs (after rw binds).
    for g in r.read.iter().chain(r.write.iter()) {
        if g.is_dir() {
            for c in forced_ro_candidates(g) {
                ro(&mut a, &c, &c);
            }
        }
    }
    // Password files never legitimately readable, even via a broad /etc grant.
    for p in ["/etc/shadow", "/etc/gshadow"] {
        if Path::new(p).exists() {
            ro(&mut a, Path::new("/dev/null"), Path::new(p));
        }
    }
    // Refuse hardlinked files inside grants (they can alias outside secrets).
    let grant_files = walk_files(r);
    let hardlinked = find_hardlinked(&grant_files);
    if !hardlinked.is_empty() {
        let list: Vec<String> = hardlinked.iter().take(5).map(|p| p.display().to_string()).collect();
        return Err(format!(
            "refusing to start: hardlinked file(s) inside granted paths {:?} (a hardlink can alias a secret outside the jail; replace with a copy)",
            list.join(", ")
        ));
    }

    // Masked files: empty writable file per match (created later ≠ masked).
    let empty = tmp.join("empty");
    for t in find_masked(r, &grant_files) {
        rw(&mut a, &empty, &t);
    }

    push(&mut a, "--tmpfs");
    push(&mut a, "/run/mcpjail");
    ro(&mut a, &tmp.join("policy.toml"), Path::new("/run/mcpjail/policy.toml"));
    ro(&mut a, &tmp.join("bin/mcpjail"), Path::new("/run/mcpjail/mcpjail"));
    rw(&mut a, &tmp.join("sock"), Path::new("/run/mcpjail/sock"));
    rw(&mut a, &tmp.join("home"), Path::new("/home/jail"));

    a.push("--".into());
    a.push("/run/mcpjail/mcpjail".into());
    a.push("__inner".into());
    a.push("/run/mcpjail/policy.toml".into());
    a.push("--".into());
    for c in cmd {
        a.push(c.clone());
    }

    let status = Command::new("bwrap")
        .args(&a)
        .status()
        .map_err(|e| format!("spawn bwrap (installed?): {e}"))?;
    Ok(match status.code() {
        Some(c) => c,
        None => 128 + status.signal().unwrap_or(1),
    })
}

pub fn learn(cmd: &[String]) -> Result<i32, String> {
    crate::learn_impl(cmd)
}
