mod inner;
mod jail;
mod learn;
mod policy;
mod proxy;

use clap::{Arg, Command};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn tmp_dir() -> PathBuf {
    std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

fn project_dir() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(|s| s.as_str()) == Some("__inner") {
        return match inner::run(&argv[2..]) {
            Ok(code) => ExitCode::from(code as u8),
            Err(e) => {
                eprintln!("mcpjail: inner: {e}");
                ExitCode::from(2)
            }
        };
    }

    let m = Command::new("mcpjail")
        .about("Rootless jail for stdio MCP servers")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("run")
                .about("Run a command jailed by a policy file")
                .arg(
                    Arg::new("policy")
                        .long("policy")
                        .value_name("FILE")
                        .required(true)
                        .help("TOML policy file"),
                )
                .arg(
                    Arg::new("cmd")
                        .value_name("CMD")
                        .required(true)
                        .num_args(1..)
                        .last(true)
                        .help("Command to run, after --"),
                ),
        )
        .subcommand(
            Command::new("check")
                .about("Validate a policy and print effective grants")
                .arg(Arg::new("policy").value_name("FILE").required(true)),
        )
        .subcommand(
            Command::new("explain")
                .about("Say whether a path or domain is allowed, and by which rule")
                .arg(Arg::new("policy").value_name("FILE").required(true))
                .arg(Arg::new("target").value_name("PATH_OR_DOMAIN").required(true)),
        )
        .subcommand(Command::new("doctor").about("Check kernel, Landlock, bwrap, AppArmor"))
        .subcommand(
            Command::new("learn")
                .about("Run under strace (UNPROTECTED) and draft a policy for review")
                .arg(
                    Arg::new("cmd")
                        .value_name("CMD")
                        .required(true)
                        .num_args(1..)
                        .last(true),
                ),
        )
        .get_matches();

    let code: Result<i32, String> = match m.subcommand() {
        Some(("run", sm)) => {
            let policy = PathBuf::from(sm.get_one::<String>("policy").unwrap());
            let cmd: Vec<String> = sm.get_many::<String>("cmd").unwrap().cloned().collect();
            jail::run(&policy, &cmd)
        }
        Some(("check", sm)) => check(Path::new(sm.get_one::<String>("policy").unwrap())),
        Some(("explain", sm)) => {
            let policy = Path::new(sm.get_one::<String>("policy").unwrap());
            match load_resolved(policy) {
                Ok(r) => {
                    println!("{}", policy::explain(&r, sm.get_one::<String>("target").unwrap()));
                    Ok(0)
                }
                Err(e) => Err(e),
            }
        }
        Some(("doctor", _)) => Ok(doctor()),
        Some(("learn", sm)) => {
            let cmd: Vec<String> = sm.get_many::<String>("cmd").unwrap().cloned().collect();
            jail::learn(&cmd)
        }
        _ => unreachable!(),
    };

    match code {
        Ok(c) => ExitCode::from(c as u8),
        Err(e) => {
            eprintln!("mcpjail: {e}");
            ExitCode::from(2)
        }
    }
}

fn load_resolved(policy_path: &Path) -> Result<policy::Resolved, String> {
    let p = policy::load(policy_path)?;
    p.resolve(&project_dir(), &tmp_dir())
}

fn check(policy_path: &Path) -> Result<i32, String> {
    let p = policy::load(policy_path)?;
    let r = p.resolve(&project_dir(), &tmp_dir())?;
    println!("policy: {} (version 1, valid)", policy_path.display());
    println!("project: {}", r.project.display());
    for (label, list) in [
        ("fs.read", r.read.iter().map(|x| x.display().to_string()).collect::<Vec<_>>()),
        ("fs.write", r.write.iter().map(|x| x.display().to_string()).collect::<Vec<_>>()),
        ("base.read (built-in)", policy::base_reads().iter().map(|x| x.display().to_string()).collect::<Vec<_>>()),
        ("fs.mask", r.mask.clone()),
        ("net.allow", r.net_allow.clone()),
        ("env.pass", r.env_pass.clone()),
    ] {
        if list.is_empty() {
            println!("{label}: (none — default deny)");
        } else {
            println!("{label}:");
            for x in &list {
                println!("  {x}");
            }
        }
    }
    println!("network: {}", if r.net_allow.is_empty() { "fully off (no proxy)" } else { "proxy allowlist only" });
    Ok(0)
}

fn learn_impl(cmd: &[String]) -> Result<i32, String> {
    learn::run(cmd)
}

fn landlock_abi() -> Option<i32> {
    // LANDLOCK_CREATE_RULESET_VERSION probe: returns ABI version or -1.
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32, // LANDLOCK_CREATE_RULESET_VERSION
        )
    };
    if r < 0 {
        None
    } else {
        Some(r as i32)
    }
}

fn bwrap_probe() -> bool {
    std::process::Command::new("bwrap")
        .args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "/bin/true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn doctor() -> i32 {
    let mut fail = false;
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string();
    let parts: Vec<u32> = release.split(['.', '-']).filter_map(|s| s.parse().ok()).collect();
    let (maj, min) = (parts.first().copied().unwrap_or(0), parts.get(1).copied().unwrap_or(0));
    println!("kernel: {release} (Landlock needs >= 5.13, net rules >= 6.7/ABI4)");
    if (maj, min) < (5, 13) {
        println!("  FAIL: kernel too old for Landlock");
        fail = true;
    }
    match landlock_abi() {
        Some(abi) => println!("landlock: ABI {abi}"),
        None => {
            println!("  FAIL: Landlock syscall unavailable (kernel built without it, or LSM disabled)");
            fail = true;
        }
    }
    let has_bwrap = std::process::Command::new("which")
        .arg("bwrap")
        .stdout(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !has_bwrap {
        println!("bwrap: FAIL not found in PATH (install: sudo apt install bubblewrap)");
        fail = true;
    } else if bwrap_probe() {
        println!("bwrap: ok (user namespaces work)");
    } else {
        println!("bwrap: FAIL namespace probe failed");
        let apparmor = std::fs::read_to_string("/sys/module/apparmor/parameters/enabled")
            .unwrap_or_default();
        if apparmor.trim() == "Y" {
            println!("  hint: AppArmor is enabled. Ubuntu may block bwrap from creating user");
            println!("  namespaces (unprivileged_userns_restrict). Fix: install an AppArmor");
            println!("  profile allowing bwrap namespaces, then reload AppArmor:");
            println!("    sudo apt install bubblewrap");
            println!("    sudo apparmor_parser -r /etc/apparmor.d/bwrap 2>/dev/null || true  # if a bwrap profile ships");
            println!("    # or set kernel.apparmor_restrict_unprivileged_userns=0 (weakens LSM, last resort)");
        }
        fail = true;
    }
    match std::process::Command::new("which").arg("strace").status() {
        Ok(s) if s.success() => println!("strace: ok (learn available)"),
        _ => println!("strace: missing (learn unavailable; install: sudo apt install strace)"),
    }
    if fail {
        println!("doctor: FAIL");
        1
    } else {
        println!("doctor: ok");
        0
    }
}
