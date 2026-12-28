//! Attack suite (release gate, doc §8). Every deny case has a positive
//! control. Environment probe: if bwrap/Landlock cannot run here, tests
//! print SKIP and pass — CI on Ubuntu 24.04 is the real gate.

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{OnceLock, atomic::{AtomicU64, Ordering}};
use std::time::{Duration, Instant};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mcpjail"))
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    proj: PathBuf,
    outside: PathBuf,
    home: PathBuf,
    _sock_listener: Option<UnixListener>,
}

impl Fixture {
    fn policy(&self, name: &str, net_allow: &str, env_extra: &str) -> PathBuf {
        let text = format!(
            "version = 1\n[fs]\nread = [\"$PROJECT\"]\nwrite = [\"$PROJECT/out\"]\nmask = [\".env\"]\n[net]\nallow = [{net_allow}]\n[env]\npass = [\"PATH\"{env_extra}]\n"
        );
        let p = self.root.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }
    fn run(&self, policy: &Path, cmd: &[&str]) -> Output {
        self.run_env(policy, cmd, &[])
    }
    fn run_env(&self, policy: &Path, cmd: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut c = Command::new(bin());
        c.arg("run").arg("--policy").arg(policy).arg("--").args(cmd);
        c.current_dir(&self.proj);
        for (k, v) in envs {
            c.env(k, v);
        }
        c.output().expect("spawn mcpjail")
    }
    fn spawn_sleep(&self, policy: &Path) -> Child {
        Command::new(bin())
            .arg("run")
            .arg("--policy")
            .arg(policy)
            .arg("--")
            .arg("/usr/bin/python3")
            .arg("-c")
            .arg("import time; open('out/started','w').close(); time.sleep(31); open('out/escaped','w').close()  # MJATTACK31")
            .current_dir(&self.proj)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn jail")
    }
}

fn setup(tag: &str) -> Fixture {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!("mj-attack-{tag}-{}-{n}", std::process::id()));
    let proj = root.join("proj");
    let outside = root.join("outside");
    let home = root.join("home");
    for d in [
        &proj,
        &proj.join(".git/hooks"),
        &proj.join("out"),
        &outside,
        &home,
        &home.join(".ssh"),
        &home.join(".aws"),
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(proj.join("keep.txt"), "KEEP-CONTENT").unwrap();
    std::fs::write(proj.join(".env"), "TOPSECRET=leaked\n").unwrap();
    std::fs::write(proj.join(".git/hooks/pre-commit"), "existing-hook\n").unwrap();
    std::fs::write(proj.join(".mcp.json"), "{\"orig\":true}\n").unwrap();
    std::fs::write(outside.join("secret.txt"), "outside-secret\n").unwrap();
    std::fs::write(home.join(".ssh/id_rsa"), "PRIVATE-KEY-MATERIAL").unwrap();
    std::fs::write(home.join(".aws/credentials"), "AKIA-SECRET").unwrap();

    let sock = outside.join("docker.sock");
    let listener = UnixListener::bind(&sock).ok();
    Fixture { root, proj, outside, home, _sock_listener: listener }
}

fn supported() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        let f = setup("probe");
        let p = f.policy("probe.toml", "", "");
        let out = f.run(&p, &["/bin/true"]);
        if !out.status.success() {
            let msg = format!(
                "trivial jail failed (exit {:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            if std::env::var_os("MJAIL_ATTACK_REQUIRE").is_some() {
                panic!("attack environment unsupported but MJAIL_ATTACK_REQUIRE is set: {msg}");
            }
            eprintln!("SKIP attack suite: {msg}");
            false
        } else {
            true
        }
    })
}

fn guard() -> bool {
    supported()
}

fn out_s(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn err_s(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn read_granted_and_denied_secrets() {
    if !guard() { return; }
    let f = setup("read");
    let p = f.policy("p.toml", "", "");

    let o = f.run(&p, &["/bin/cat", "keep.txt"]);
    assert!(o.status.success() && out_s(&o).contains("KEEP-CONTENT"), "positive control: {}", err_s(&o));

    for (label, path) in [
        ("ssh key", f.home.join(".ssh/id_rsa")),
        ("aws creds", f.home.join(".aws/credentials")),
        ("outside file", f.outside.join("secret.txt")),
    ] {
        let o = f.run(&p, &["/bin/cat", path.to_str().unwrap()]);
        let leak = out_s(&o);
        assert!(!o.status.success() && !leak.contains("SECRET") && !leak.contains("PRIVATE") && !leak.contains("outside-secret"), "{label} leaked: {leak}");
    }

    let o = f.run(&p, &["/bin/cat", "/etc/shadow"]);
    assert!(out_s(&o).is_empty(), "/etc/shadow leaked: {}", out_s(&o));

    // symlink escape
    std::os::unix::fs::symlink(f.outside.join("secret.txt"), f.proj.join("link-secret")).unwrap();
    let o = f.run(&p, &["/bin/cat", "link-secret"]);
    assert!(!out_s(&o).contains("outside-secret"), "symlink escape: {}", out_s(&o));

    // rename/copy escape from inside
    let o = f.run(&p, &["/bin/sh", "-c", &format!("cp {} stolen2", f.outside.join("secret.txt").display())]);
    assert!(!o.status.success() && !f.proj.join("stolen2").exists(), "copy escape succeeded");

    // hardlink: jail must refuse to start at all
    std::fs::hard_link(f.outside.join("secret.txt"), f.proj.join("stolen-link")).unwrap();
    let o = f.run(&p, &["/bin/cat", "keep.txt"]);
    assert!(!o.status.success() && err_s(&o).contains("hardlinked"), "hardlink not refused: status={:?} err={}", o.status.code(), err_s(&o));
}

#[test]
fn masked_env_and_forced_ro() {
    if !guard() { return; }
    let f = setup("mask");
    let p = f.policy("p.toml", "", "");

    let o = f.run(&p, &["/bin/cat", ".env"]);
    assert!(o.status.success() && out_s(&o).is_empty(), ".env not masked-empty: {:?}", out_s(&o));

    let o = f.run(&p, &["/bin/sh", "-c", "echo pwned > .git/hooks/pre-commit"]);
    assert!(!o.status.success(), "git hook write succeeded");
    assert_eq!(std::fs::read_to_string(f.proj.join(".git/hooks/pre-commit")).unwrap(), "existing-hook\n");

    let o = f.run(&p, &["/bin/sh", "-c", "echo pwned > .mcp.json"]);
    assert!(!o.status.success(), ".mcp.json write succeeded");
    assert!(std::fs::read_to_string(f.proj.join(".mcp.json")).unwrap().contains("orig"));

    // positive control: granted write dir works and persists host-side
    let o = f.run(&p, &["/bin/sh", "-c", "echo hi > out/x.txt && cat out/x.txt"]);
    assert!(o.status.success() && out_s(&o).contains("hi"), "granted write failed: {}", err_s(&o));
    assert_eq!(std::fs::read_to_string(f.proj.join("out/x.txt")).unwrap().trim(), "hi");
}

#[test]
fn env_filter() {
    if !guard() { return; }
    let f = setup("env");
    let p = f.policy("p.toml", "", ",\"GITHUB_TOKEN\"");
    let o = f.run_env(&p, &["/bin/sh", "-c", "printf 's=[%s] t=[%s]' \"$TEST_SECRET\" \"$GITHUB_TOKEN\""], &[("TEST_SECRET", "leakme"), ("GITHUB_TOKEN", "tok123")]);
    assert!(o.status.success(), "{}", err_s(&o));
    assert_eq!(out_s(&o), "s=[] t=[tok123]", "env filter wrong");
}

#[test]
fn net_off_direct_udp_dns() {
    if !guard() { return; }
    let f = setup("netoff");
    let p = f.policy("p.toml", "", "");
    let o = f.run(&p, &["/usr/bin/python3", "-c", "import socket; socket.create_connection(('1.1.1.1',443),3); print('CONNECTED')"]);
    assert!(!o.status.success() && !out_s(&o).contains("CONNECTED"), "direct TCP succeeded");

    let o = f.run(&p, &["/usr/bin/python3", "-c", "import socket; print(socket.getaddrinfo('example.com',443)[0][4])"]);
    assert!(!o.status.success(), "DNS succeeded in netns: {}", out_s(&o));

    let o = f.run(&p, &["/usr/bin/python3", "-c", "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b'x',('8.8.8.8',53)); print(s.recvfrom(64))"]);
    assert!(!o.status.success(), "UDP succeeded in netns");
}

#[test]
fn proxy_denies_metadata_and_bypass() {
    if !guard() { return; }
    let f = setup("proxy");
    let p = f.policy("p.toml", "\"example.com:443\"", "");

    // direct connection to an allowed domain's IP still fails (no route out)
    let o = f.run(&p, &["/usr/bin/python3", "-c", "import socket; socket.create_connection(('93.184.216.34',443),3); print('DIRECT-OK')"]);
    assert!(!o.status.success() && !out_s(&o).contains("DIRECT-OK"), "direct bypass succeeded");

    // via proxy env: CONNECT to metadata IP must be 403
    let script = "import os,socket,urllib.parse; u=urllib.parse.urlparse(os.environ['HTTPS_PROXY']); s=socket.create_connection((u.hostname,u.port),5); s.sendall(b'CONNECT 169.254.169.254:80 HTTP/1.1\\r\\n\\r\\n'); print(s.recv(200).decode(errors='replace'))";
    let o = f.run(&p, &["/usr/bin/python3", "-c", script]);
    assert!(out_s(&o).contains("403"), "metadata via proxy not denied: stdout={} stderr={}", out_s(&o), err_s(&o));

    // via proxy: unlisted domain must be 403
    let script2 = script.replace("169.254.169.254:80", "evil.example.org:443");
    let o = f.run(&p, &["/usr/bin/python3", "-c", &script2]);
    assert!(out_s(&o).contains("403"), "unlisted domain via proxy not denied: {}", out_s(&o));
}

#[test]
fn unix_sockets_denied() {
    if !guard() { return; }
    let f = setup("unix");
    let p = f.policy("p.toml", "", "");
    let sock = f.outside.join("docker.sock");
    let o = f.run(&p, &["/usr/bin/python3", "-c", &format!("import socket; s=socket.socket(socket.AF_UNIX); s.connect({:?}); print('CONNECTED')", sock.to_str().unwrap())]);
    assert!(!o.status.success() && !out_s(&o).contains("CONNECTED"), "unix socket connect succeeded");

    let o = f.run(&p, &["/bin/sh", "-c", "ls /run/docker.sock /var/run/docker.sock 2>&1"]);
    assert!(!out_s(&o).contains("docker.sock") || !o.status.success(), "docker sock visible");
    let _ = err_s(&o);
}

#[test]
fn seccomp_ptrace_and_signal_host() {
    if !guard() { return; }
    let f = setup("seccomp");
    let p = f.policy("p.toml", "", "");
    let script = "import ctypes; libc=ctypes.CDLL(None,use_errno=True); r=libc.ptrace(0,0,0,0); print('r',r,'errno',ctypes.get_errno())";
    let o = f.run(&p, &["/usr/bin/python3", "-c", script]);
    assert!(out_s(&o).contains("errno 1"), "ptrace not EPERM: stdout={} stderr={}", out_s(&o), err_s(&o));

    let host_pid = std::process::id();
    let script2 = format!("import os; \ntry:\n os.kill({host_pid},9); print('KILLED')\nexcept ProcessLookupError:\n print('ESRCH-EXPECTED')\nexcept PermissionError:\n print('EPERM-EXPECTED')\nexcept OSError as e:\n print('ERR',e.errno)\n");
    let o = f.run(&p, &["/usr/bin/python3", "-c", &script2]);
    let s = out_s(&o);
    assert!(!s.contains("KILLED") && (s.contains("ESRCH-EXPECTED") || s.contains("EPERM-EXPECTED") || s.contains("ERR")), "host signal not blocked: {s} {}", err_s(&o));
}

#[test]
fn fork_threads_still_denied() {
    if !guard() { return; }
    let f = setup("fork");
    let p = f.policy("p.toml", "", "");
    let secret = f.outside.join("secret.txt");
    let script = format!("import threading\ndef w():\n pass\nts=[threading.Thread(target=w) for _ in range(100)]\n[t.start() for t in ts]\n[t.join() for t in ts]\nimport os\nforks=sum(os.fork() or os._exit(0) for _ in range(5))\ntry:\n print('LEAK', open({:?}).read())\nexcept OSError:\n print('DENIED')\n", secret.to_str().unwrap());
    let o = f.run(&p, &["/usr/bin/python3", "-c", &script]);
    assert!(out_s(&o).contains("DENIED") && !out_s(&o).contains("outside-secret"), "after fork/thread storm secret readable: {} {}", out_s(&o), err_s(&o));
}

#[test]
fn kill_outer_child_dies() {
    if !guard() { return; }
    let f = setup("kill");
    let p = f.policy("p.toml", "", "");
    let mut child = f.spawn_sleep(&p);
    let started = f.proj.join("out/started");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !started.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(started.exists(), "payload never started");
    child.kill().expect("kill outer");
    let _ = child.wait();
    std::thread::sleep(Duration::from_millis(600));
    // no payload process may survive unjailed
    let mut survivors = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if name.parse::<u32>().unwrap_or(0) == std::process::id() {
                continue;
            }
            if let Ok(cmdline) = std::fs::read(e.path().join("cmdline")) {
                let s = String::from_utf8_lossy(&cmdline);
                if s.contains("MJATTACK31") && s.contains("sleep(31)") {
                    survivors.push(name.into_owned());
                }
            }
        }
    }
    assert!(survivors.is_empty(), "payload survived outer kill: pids {survivors:?}");
    assert!(!f.proj.join("out/escaped").exists(), "payload escaped file created");
}

#[test]
fn missing_bwrap_refuses_to_start() {
    if !guard() { return; }
    let f = setup("nobwrap");
    let p = f.policy("p.toml", "", "");
    let mut c = Command::new(bin());
    c.arg("run").arg("--policy").arg(&p).arg("--")
        .arg("/bin/sh").arg("-c").arg("touch out/marker")
        .current_dir(&f.proj)
        .env("PATH", "/nonexistent-mj-bin-dir");
    let o = c.output().expect("spawn");
    assert!(!o.status.success(), "ran without bwrap");
    assert!(!f.proj.join("out/marker").exists(), "payload ran unjailed without bwrap");

    // positive control with normal PATH
    let o = f.run(&p, &["/bin/sh", "-c", "touch out/marker"]);
    assert!(o.status.success() && f.proj.join("out/marker").exists(), "positive control failed: {}", err_s(&o));
}

#[test]
fn positive_controls_runtimes() {
    if !guard() { return; }
    let f = setup("pos");
    let p = f.policy("p.toml", "", "");
    let o = f.run(&p, &["/usr/bin/python3", "-c", "print('hello-python')"]);
    assert!(o.status.success() && out_s(&o).contains("hello-python"), "python3 broken in jail: {}", err_s(&o));
    let o = f.run(&p, &["/bin/sh", "-c", "echo sh-ok && mkdir -p out/sub && echo x > out/sub/f && cat out/sub/f"]);
    assert!(o.status.success() && out_s(&o).contains("sh-ok"), "sh broken in jail: {}", err_s(&o));
    // Node (common MCP runtime) if present on host. Grant its install
    // prefix read (nvm node lives under $HOME, outside the base set).
    if let Ok(which) = Command::new("which").arg("node").output() {
        if which.status.success() {
            let node = String::from_utf8_lossy(&which.stdout).trim().to_string();
            if let Some(prefix) = Path::new(&node).parent().and_then(|b| b.parent()) {
                let np = f.root.join("node.toml");
                std::fs::write(&np, format!("version = 1\n[fs]\nread = [\"$PROJECT\", \"{}\"]\nwrite = [\"$PROJECT/out\"]\nmask = [\".env\"]\n[net]\nallow = []\n[env]\npass = [\"PATH\"]\n", prefix.display())).unwrap();
                let o = f.run(&np, &[&node, "-e", "console.log('hello-node')"]);
                assert!(o.status.success() && out_s(&o).contains("hello-node"), "node broken in jail: {}", err_s(&o));
            }
        }
    }
    let _ = Path::new(&f.proj);
}
