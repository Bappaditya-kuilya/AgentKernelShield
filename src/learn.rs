//! `learn`: run a command under strace WITHOUT protection, draft a policy.
//! Trusted code only. $HOME paths and domains are never auto-granted:
//! they are emitted as REVIEW comments for a human.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Default, PartialEq)]
pub struct Draft {
    pub read: BTreeSet<String>,
    pub write: BTreeSet<String>,
    pub mask: BTreeSet<String>,
    pub review: BTreeSet<String>,
    pub net_review: BTreeSet<String>,
}

fn is_secretish(base: &str) -> bool {
    let b = base.to_ascii_lowercase();
    b == ".env"
        || b.starts_with(".env.")
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials", ".npmrc", ".netrc"]
            .contains(&base)
        || b.contains("secret")
        || b.contains("token")
        || b.contains("-key")
}

fn first_quoted(s: &str) -> Option<String> {
    let start = s.find('"')? + 1;
    let mut out = String::new();
    let mut chars = s[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            }
            _ => out.push(c),
        }
    }
    None
}

fn succeeded(line: &str) -> bool {
    // strace tail: ") = 3" ok, ") = -1 ..." failed, unfinished/resumed skipped.
    let Some(pos) = line.rfind(") = ") else { return false };
    let tail = line[pos + 4..].trim_start();
    !tail.starts_with('-')
}

fn skip_system(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.starts_with("/proc/")
        || s.starts_with("/sys/")
        || s.starts_with("/dev/")
        || crate::policy::base_reads().iter().any(|b| p.starts_with(b))
}

fn tokenize(dir: &Path, project: &Path) -> String {
    if dir == project {
        return "$PROJECT".into();
    }
    match dir.strip_prefix(project) {
        Ok(rel) => format!("$PROJECT/{}", rel.display()),
        Err(_) => dir.display().to_string(),
    }
}

/// Parse strace -f output into a draft. Pure; unit-tested with fixtures.
pub fn parse(text: &str, project: &Path, home: &Path) -> Draft {
    let mut d = Draft::default();
    for line in text.lines() {
        if !succeeded(line) {
            continue;
        }
        if let Some(ci) = line.find("connect(") {
            let args = &line[ci..];
            if let (Some(ip), Some(port)) = (
                args.split("inet_addr(\"").nth(1).and_then(|s| s.split('"').next()),
                args.split("htons(").nth(1).and_then(|s| s.split(')').next()),
            ) {
                d.net_review.insert(format!("{ip}:{port}"));
            }
            continue;
        }
        let is_exec = line.contains("execve(");
        let Some(open_pos) = find_syscall(line) else { continue };
        let args = &line[open_pos..];
        let Some(raw) = first_quoted(args) else { continue };
        if raw.is_empty() {
            continue;
        }
        let is_write = !is_exec
            && (args.contains("O_WRONLY") || args.contains("O_RDWR") || args.contains("O_APPEND") || args.contains("O_TRUNC"));
        let mut p = PathBuf::from(&raw);
        if p.is_relative() {
            p = project.join(&p);
        }
        if skip_system(&p) {
            continue;
        }
        let base = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        if is_secretish(&base) {
            d.mask.insert(base.clone());
            continue;
        }
        let parent = p.parent().map(|x| x.to_path_buf()).unwrap_or_else(|| project.to_path_buf());
        if p.starts_with(project) {
            if is_exec || p.is_dir() {
                continue;
            }
            let tok = tokenize(&parent, project);
            if is_write {
                d.write.insert(tok);
            } else {
                d.read.insert(tok);
            }
        } else if p.starts_with(home) {
            d.review.insert(format!("read{}: {}", if is_write { " (write)" } else { "" }, p.display()));
        } else {
            d.review.insert(format!("read{}: {}", if is_write { " (write)" } else { "" }, p.display()));
        }
    }
    d
}

fn find_syscall(line: &str) -> Option<usize> {
    ["openat(", "open(", "creat(", "execve("]
        .iter()
        .filter_map(|n| line.find(n))
        .min()
}

fn toml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn render(d: &Draft) -> String {
    let arr = |set: &BTreeSet<String>| -> String {
        if set.is_empty() {
            "[]".into()
        } else {
            let items: Vec<String> = set.iter().map(|s| toml_str(s)).collect();
            format!("[\n{}\n]", items.iter().map(|i| format!("  {i}")).collect::<Vec<_>>().join(",\n"))
        }
    };
    let mut out = String::new();
    out.push_str("# Draft policy from `mcpjail learn` — REVIEW every line before use.\n");
    out.push_str("# learn ran the command UNPROTECTED under strace. $HOME paths and\n");
    out.push_str("# domains are commented as REVIEW, never auto-granted.\n");
    out.push_str("version = 1\n\n[fs]\n");
    out.push_str(&format!("read = {}\n", arr(&d.read)));
    out.push_str(&format!("write = {}\n", arr(&d.write)));
    out.push_str(&format!("mask = {}\n", arr(&d.mask)));
    if !d.review.is_empty() {
        out.push_str("# REVIEW (not granted):\n");
        for r in &d.review {
            out.push_str(&format!("#   {r}\n"));
        }
    }
    out.push_str("\n[net]\nallow = [\n");
    out.push_str("# REVIEW endpoints seen (IP only from strace; find the domain, then uncomment):\n");
    for n in &d.net_review {
        out.push_str(&format!("# {}\n", toml_str(n)));
    }
    out.push_str("]\n\n[env]\n");
    out.push_str("# learn cannot see env usage; keep only what your server needs.\n");
    out.push_str("pass = [\"PATH\", \"LANG\", \"LC_ALL\", \"USER\", \"TERM\", \"TMPDIR\"]\n");
    out
}

pub fn run(cmd: &[String]) -> Result<i32, String> {
    if cmd.is_empty() {
        return Err("empty command".into());
    }
    // Fail loud before running anything if strace is unavailable.
    match Command::new("strace").arg("--version").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status() {
        Ok(_) => {}
        Err(e) => return Err(format!("strace not available ({e}); install: sudo apt install strace")),
    }
    eprintln!("mcpjail learn: WARNING running UNPROTECTED under strace (trusted code only): {cmd:?}");

    let trace = std::env::temp_dir().join(format!("mcpjail-trace-{}", std::process::id()));
    let mut c = Command::new("strace");
    c.args(["-f", "-qq", "-o", &trace.display().to_string(), "-e", "trace=open,openat,creat,execve,connect", "-s", "4096", "--"]);
    c.args(cmd);
    let status = c.status().map_err(|e| format!("spawn strace: {e}"))?;
    let text = std::fs::read_to_string(&trace).unwrap_or_default();
    std::fs::remove_file(&trace).ok();

    let project = crate::project_dir()
        .canonicalize()
        .unwrap_or_else(|_| crate::project_dir());
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/nonexistent-home"));
    let draft = parse(&text, &project, &home);
    println!("{}", render(&draft));
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proj() -> PathBuf {
        PathBuf::from("/work/proj")
    }
    fn home() -> PathBuf {
        PathBuf::from("/home/u")
    }

    #[test]
    fn parses_read_write_skip_and_secrets() {
        let log = "\
123 openat(AT_FDCWD, \"/work/proj/data.txt\", O_RDONLY) = 3
123 openat(AT_FDCWD, \"/work/proj/out/result.json\", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 4
123 openat(AT_FDCWD, \"/etc/hosts\", O_RDONLY) = 5
123 openat(AT_FDCWD, \"/usr/lib/libc.so.6\", O_RDONLY) = 6
123 openat(AT_FDCWD, \"/work/proj/.env\", O_RDONLY) = 7
123 openat(AT_FDCWD, \"/home/u/.ssh/id_rsa\", O_RDONLY) = 8
123 openat(AT_FDCWD, \"/home/u/.config/app/settings\", O_RDONLY) = 9
123 openat(AT_FDCWD, \"/work/proj/missing.txt\", O_RDONLY) = -1 ENOENT (No such file or directory)
123 execve(\"/usr/bin/python3\", [\"python3\"], 0x1) = 0
124 connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(\"93.184.216.34\")}, 16) = 0
";
        let d = parse(log, &proj(), &home());
        assert!(d.read.contains("$PROJECT"), "read={:?}", d.read);
        assert!(d.write.contains("$PROJECT/out"), "write={:?}", d.write);
        assert!(d.mask.contains(".env") && d.mask.contains("id_rsa"), "mask={:?}", d.mask);
        assert!(d.review.iter().any(|r| r.contains("/home/u/.config/app/settings")), "review={:?}", d.review);
        assert!(d.net_review.contains("93.184.216.34:443"), "net={:?}", d.net_review);
        assert!(!d.read.iter().any(|r| r.contains("/etc") || r.contains("/usr")), "system path leaked into grants");
    }

    #[test]
    fn relative_paths_and_render() {
        let log = "9 openat(AT_FDCWD, \"sub/f.txt\", O_RDWR) = 3\n";
        let d = parse(log, &proj(), &home());
        assert!(d.write.contains("$PROJECT/sub"), "write={:?}", d.write);
        let text = render(&d);
        assert!(text.contains("version = 1"));
        assert!(text.contains("# REVIEW"));
        assert!(crate::policy::parse(&text).is_ok(), "rendered draft must parse: {text}");
    }
}
