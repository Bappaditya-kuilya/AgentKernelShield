//! Inner: runs inside all namespaces (pid 1 under bwrap).
//! Optionally forks a dumb TCP->Unix forwarder (proxy mode), then the jail
//! child applies Landlock + seccomp and execs the real command, whose
//! stdin/stdout/stderr pass through untouched.

use std::collections::HashSet;
use std::net::TcpListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use landlock::{path_beneath_rules, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI};

const JAIL_POLICY: &str = "/run/mcpjail/policy.toml";

pub fn run(args: &[String]) -> Result<i32, String> {
    if args.len() < 3 || args[1] != "--" {
        return Err(format!("usage: __inner <policy> -- <cmd>... (got {args:?})"));
    }
    let policy_path = &args[0];
    let cmd: Vec<&String> = args[2..].iter().collect();
    if cmd.is_empty() {
        return Err("empty command".into());
    }
    let text = std::fs::read_to_string(policy_path)
        .map_err(|e| format!("cannot read jail policy {policy_path}: {e}"))?;
    let pol = crate::policy::parse(&text)?;
    let project = std::env::var_os("MJ_PROJECT")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")));
    let r = pol.resolve(&project, Path::new("/tmp"))?;

    // Bring loopback up inside the fresh netns (needed for the forwarder).
    lo_up();

    let proxy_port: Option<u16> = std::env::var("MJ_PROXY_PORT").ok().and_then(|v| v.parse().ok());
    match proxy_port {
        Some(port) => supervise(port, &r, cmd),
        None => restrict_and_exec(&r, cmd),
    }
}

fn supervise(port: u16, r: &crate::policy::Resolved, cmd: Vec<&String>) -> Result<i32, String> {
    let sock = std::env::var("MJ_PROXY_SOCK").unwrap_or_else(|_| "/run/mcpjail/sock/proxy.sock".into());

    // Forwarder process (unrestricted, dies with us via PDEATHSIG).
    let fwd = unsafe { libc::fork() };
    if fwd == 0 {
        set_pdeathsig();
        forwarder(port, &sock);
        unsafe { libc::_exit(0) }
    }
    if fwd < 0 {
        return Err("fork forwarder failed".into());
    }

    // Jail process.
    let jail_pid = unsafe { libc::fork() };
    if jail_pid == 0 {
        set_pdeathsig();
        match restrict_and_exec(r, cmd) {
            Ok(code) => unsafe { libc::_exit(code) },
            Err(e) => {
                eprintln!("mcpjail: inner: {e}");
                unsafe { libc::_exit(127) }
            }
        }
    }
    if jail_pid < 0 {
        unsafe { libc::kill(fwd, libc::SIGKILL) };
        return Err("fork jail child failed".into());
    }

    let mut status: libc::c_int = 0;
    loop {
        let w = unsafe { libc::waitpid(jail_pid, &mut status, 0) };
        if w >= 0 {
            break;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
    unsafe { libc::kill(fwd, libc::SIGKILL) };
    let mut st2: libc::c_int = 0;
    unsafe { libc::waitpid(fwd, &mut st2, 0) };
    Ok(exit_code(status))
}

fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

fn set_pdeathsig() {
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as usize, 0, 0, 0);
    }
}

fn lo_up() {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return;
        }
        // ifreq: ifr_name[16] then ifr_flags (short) at offset 16.
        let mut req = [0u8; 40];
        req[0] = b'l';
        req[1] = b'o';
        let flags = (libc::IFF_UP | libc::IFF_RUNNING) as u16;
        req[16..18].copy_from_slice(&flags.to_ne_bytes());
        libc::ioctl(fd, libc::SIOCSIFFLAGS, req.as_mut_ptr());
        libc::close(fd);
    }
}

/// Dumb splice: 127.0.0.1:port (TCP) <-> proxy Unix socket. All policy
/// decisions happen in the outer proxy; this just moves bytes.
fn forwarder(port: u16, sock_path: &str) {
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("mcpjail: forwarder bind 127.0.0.1:{port}: {e}");
            return;
        }
    };
    for conn in listener.incoming() {
        let Ok(mut tcp) = conn else { continue };
        let path = sock_path.to_string();
        std::thread::spawn(move || {
            let Ok(mut unix) = std::os::unix::net::UnixStream::connect(&path) else {
                return;
            };
            let mut tcp2 = match tcp.try_clone() {
                Ok(x) => x,
                Err(_) => return,
            };
            let mut unix2 = match unix.try_clone() {
                Ok(x) => x,
                Err(_) => return,
            };
            let t = std::thread::spawn(move || {
                let _ = std::io::copy(&mut unix, &mut tcp);
                let _ = tcp.shutdown(std::net::Shutdown::Both);
            });
            let _ = std::io::copy(&mut tcp2, &mut unix2);
            let _ = unix2.shutdown(std::net::Shutdown::Both);
            let _ = t.join();
        });
    }
}

fn abi() -> Result<ABI, String> {
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32,
        )
    };
    Ok(match r {
        1 => ABI::V1,
        2 => ABI::V2,
        3 => ABI::V3,
        4 => ABI::V4,
        5 => ABI::V5,
        6 => ABI::V6,
        7 => ABI::V7,
        8 => ABI::V8,
        9 => ABI::V9,
        _ if r > 9 => ABI::V10,
        _ => return Err(format!("Landlock unavailable (probe errno {})", std::io::Error::last_os_error())),
    })
}

fn apply_landlock(r: &crate::policy::Resolved) -> Result<(), String> {
    let abi = abi()?;
    let read_access = AccessFs::from_read(abi);
    let all = AccessFs::from_all(abi);
    let write_access = all; // write paths imply read+execute too

    let mut reads: HashSet<PathBuf> = HashSet::new();
    for p in crate::policy::base_reads() {
        reads.insert(p);
    }
    for p in &r.read {
        reads.insert(p.clone());
    }
    for p in ["/run/mcpjail", "/proc", "/dev", JAIL_POLICY] {
        reads.insert(PathBuf::from(p));
    }
    let mut writes: HashSet<PathBuf> = HashSet::new();
    for p in &r.write {
        writes.insert(p.clone());
    }
    for p in ["/home/jail", "/run/mcpjail", "/dev"] {
        writes.insert(PathBuf::from(p));
    }
    // Anything both read and write: write rule wins (add both; kernel unions).
    let mut ruleset = Ruleset::default()
        .handle_access(all)
        .map_err(|e| format!("landlock handle_access: {e:?}"))?
        .set_compatibility(CompatLevel::HardRequirement)
        .create()
        .map_err(|e| format!("landlock create (kernel without Landlock?): {e:?}"))?;
    for p in &reads {
        if !p.exists() {
            continue;
        }
        for rule in path_beneath_rules([p.as_path()], read_access) {
            let rule = rule.map_err(|e| format!("landlock open {}: {e:?}", p.display()))?;
            ruleset = ruleset
                .add_rule(rule)
                .map_err(|e| format!("landlock add read rule {}: {e:?}", p.display()))?;
        }
    }
    for p in &writes {
        if !p.exists() {
            continue;
        }
        for rule in path_beneath_rules([p.as_path()], write_access) {
            let rule = rule.map_err(|e| format!("landlock open {}: {e:?}", p.display()))?;
            ruleset = ruleset
                .add_rule(rule)
                .map_err(|e| format!("landlock add write rule {}: {e:?}", p.display()))?;
        }
    }
    let status = ruleset
        .restrict_self()
        .map_err(|e| format!("landlock restrict_self: {e:?}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err(format!("Landlock not fully enforced ({status:?}); refusing to run unjailed"));
    }
    Ok(())
}

fn apply_seccomp() -> Result<(), String> {
    // Default ALLOW, EPERM for escape syscalls (see list). Arg-check clone.
    #[cfg(target_arch = "x86_64")]
    const HOST_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const HOST_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const HOST_ARCH: u32 = 0;

    const CLONE_NEWNS: u32 = 0x0002_0000;
    const CLONE_NEWCGROUP: u32 = 0x0200_0000;
    const CLONE_NEWUTS: u32 = 0x0400_0000;
    const CLONE_NEWIPC: u32 = 0x0800_0000;
    const CLONE_NEWUSER: u32 = 0x1000_0000;
    const CLONE_NEWPID: u32 = 0x2000_0000;
    const CLONE_NEWNET: u32 = 0x4000_0000;
    const NEW_MASK: u32 = CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;

    let deny: &[i64] = &[
        libc::SYS_ptrace as i64,
        libc::SYS_mount as i64,
        libc::SYS_umount2 as i64,
        libc::SYS_pivot_root as i64,
        libc::SYS_move_mount as i64,
        libc::SYS_bpf as i64,
        libc::SYS_io_uring_setup as i64,
        libc::SYS_unshare as i64,
        libc::SYS_setns as i64,
        libc::SYS_open_by_handle_at as i64,
        libc::SYS_kexec_load as i64,
        libc::SYS_init_module as i64,
        libc::SYS_finit_module as i64,
        libc::SYS_delete_module as i64,
        libc::SYS_process_vm_readv as i64,
        libc::SYS_process_vm_writev as i64,
    ];
    let clone_nr = libc::SYS_clone as i64;

    let ld = |off: u32| libc::sock_filter { code: (libc::BPF_LD + libc::BPF_W + libc::BPF_ABS) as u16, jt: 0, jf: 0, k: off };
    let jeq = |k: u32, jt: u8, jf: u8| libc::sock_filter { code: (libc::BPF_JMP + libc::BPF_JEQ + libc::BPF_K) as u16, jt, jf, k };
    let ret_allow = |_| libc::sock_filter { code: (libc::BPF_RET + libc::BPF_K) as u16, jt: 0, jf: 0, k: libc::SECCOMP_RET_ALLOW };
    let ret_errno = |errno: u32| libc::sock_filter { code: (libc::BPF_RET + libc::BPF_K) as u16, jt: 0, jf: 0, k: libc::SECCOMP_RET_ERRNO | errno };

    // Layout: [arch][checks][clone3 check][clone check][clone args][ALLOW][DENY=EPERM][DENY=ENOSYS]
    // clone3 gets ENOSYS (not EPERM) so glibc pthread_create falls back to
    // the arg-inspected clone(); EPERM there would break all threading.
    let clone3_nr = libc::SYS_clone3 as i64;
    let n_checks = deny.len() + 2; // clone3 + clone
    let idx_arch = 0;
    let idx_first_check = 2;
    let idx_clone_args = idx_first_check + 2 * n_checks; // LD arg0lo, AND, JEQ
    let idx_allow = idx_clone_args + 3;
    let idx_deny = idx_allow + 1; // EPERM
    let idx_enosys = idx_deny + 1;
    let total = idx_enosys + 1;
    let rel = |from: usize, to: usize| -> u8 {
        // jump target = from + 1 + offset
        ((to as isize) - (from as isize) - 1) as u8
    };
    let check_at = |i: usize| idx_first_check + 2 * i;

    let mut prog: Vec<libc::sock_filter> = Vec::with_capacity(total);
    prog.push(ld(4)); // arch
    prog.push(jeq(HOST_ARCH, 0, rel(idx_arch + 1, idx_deny)));
    for (i, nr) in deny.iter().enumerate() {
        let at = check_at(i);
        prog.push(ld(0)); // nr
        prog.push(jeq(*nr as u32, rel(at + 1, idx_deny), rel(at + 1, at + 2)));
    }
    let c3 = check_at(deny.len());
    prog.push(ld(0));
    prog.push(jeq(clone3_nr as u32, rel(c3 + 1, idx_enosys), rel(c3 + 1, c3 + 2)));
    let ci = check_at(deny.len() + 1);
    prog.push(ld(0));
    prog.push(jeq(clone_nr as u32, 0, rel(ci + 1, idx_allow))); // jt falls into args check; non-clone -> ALLOW
    // clone args: arg0 low32 (offset 16), mask with NEW_MASK, nonzero -> DENY else ALLOW
    prog.push(ld(16));
    prog.push(libc::sock_filter { code: (libc::BPF_ALU + libc::BPF_AND + libc::BPF_K) as u16, jt: 0, jf: 0, k: NEW_MASK });
    prog.push(jeq(0, rel(idx_clone_args + 2, idx_allow), rel(idx_clone_args + 2, idx_deny)));
    prog.push(ret_allow(0));
    prog.push(ret_errno(libc::EPERM as u32));
    prog.push(ret_errno(libc::ENOSYS as u32));
    debug_assert_eq!(prog.len(), total, "seccomp prog layout mismatch");

    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1usize, 0, 0, 0) != 0 {
            return Err("prctl NO_NEW_PRIVS failed".into());
        }
        let fprog = libc::sock_fprog {
            len: prog.len() as u16,
            filter: prog.as_mut_ptr(),
        };
        let r = libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0usize, &fprog);
        if r != 0 {
            return Err(format!("seccomp install failed errno {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn restrict_and_exec(r: &crate::policy::Resolved, cmd: Vec<&String>) -> Result<i32, String> {
    apply_landlock(r)?;
    apply_seccomp()?;
    // Scrub outer->inner plumbing vars before the real command sees env.
    let mj: Vec<std::ffi::OsString> = std::env::vars_os().map(|(k, _)| k).filter(|k| k.to_string_lossy().starts_with("MJ_")).collect();
    for k in mj {
        std::env::remove_var(k);
    }
    let mut c = Command::new(cmd[0].as_str());
    c.args(&cmd[1..]);
    // stdin/stdout/stderr inherited: exec replaces us, MCP traffic untouched.
    match c.exec() {
        e => Err(format!("exec {} failed: {e}", cmd[0])),
    }
}
