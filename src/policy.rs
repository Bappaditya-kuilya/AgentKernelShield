//! Policy: strict TOML parse, token expansion, explain logic.
//! Unknown keys are errors. Nothing listed = denied.

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    #[serde(default)]
    pub fs: FsPolicy,
    #[serde(default)]
    pub net: NetPolicy,
    #[serde(default)]
    pub env: EnvPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FsPolicy {
    #[serde(default)]
    pub read: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
    #[serde(default)]
    pub mask: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetPolicy {
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EnvPolicy {
    #[serde(default)]
    pub pass: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub read: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
    pub mask: Vec<String>,
    pub net_allow: Vec<String>,
    pub env_pass: Vec<String>,
    pub project: PathBuf,
}

pub fn parse(text: &str) -> Result<Policy, String> {
    let p: Policy = toml::from_str(text).map_err(|e| format!("policy parse error: {e}"))?;
    validate(&p)?;
    Ok(p)
}

pub fn load(path: &Path) -> Result<Policy, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read policy {}: {e}", path.display()))?;
    parse(&text)
}

fn validate(p: &Policy) -> Result<(), String> {
    if p.version != 1 {
        return Err(format!("unsupported policy version {} (expected 1)", p.version));
    }
    for e in &p.net.allow {
        parse_host_port(e)?;
    }
    for v in &p.env.pass {
        if v.is_empty()
            || !v.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false)
            || !v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(format!("invalid env var name {v:?}"));
        }
    }
    Ok(())
}

/// Parse `host:port` (host may be `*.suffix`). Returns (host, port).
pub fn parse_host_port(s: &str) -> Result<(String, u16), String> {
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("net entry {s:?} must be host:port"))?;
    if host.is_empty() || host.contains('/') || host.contains(char::is_whitespace) {
        return Err(format!("net entry {s:?} has invalid host"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("net entry {s:?} has invalid port"))?;
    if port == 0 {
        return Err(format!("net entry {s:?} has invalid port 0"));
    }
    Ok((host.to_ascii_lowercase(), port))
}

/// Domain match: exact host, or `*.suffix` matches any subdomain (not suffix itself).
pub fn host_matches(pattern_host: &str, host: &str) -> bool {
    if let Some(suffix) = pattern_host.strip_prefix("*.") {
        host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        pattern_host == host
    }
}

pub fn net_allows(allow: &[String], host: &str, port: u16) -> bool {
    let host = host.to_ascii_lowercase();
    allow.iter().any(|e| match parse_host_port(e) {
        Ok((h, p)) => p == port && host_matches(&h, &host),
        Err(_) => false,
    })
}

/// Built-in read-only base: system libraries + interpreter live here.
pub fn base_reads() -> Vec<PathBuf> {
    ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"]
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect()
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

/// Expand `$PROJECT`, `$TMP`, `$HOME`, relative-to-project. Lexical normalize.
fn expand_token(raw: &str, project: &Path, tmp: &Path) -> PathBuf {
    let p = Path::new(raw);
    let mut out = PathBuf::new();
    let mut comps = p.components().peekable();
    match comps.peek() {
        Some(Component::Normal(first)) if *first == "$PROJECT" => {
            comps.next();
            out.push(project);
        }
        Some(Component::Normal(first)) if *first == "$TMP" => {
            comps.next();
            out.push(tmp);
        }
        Some(Component::Normal(first)) if *first == "$HOME" => {
            comps.next();
            out.push(home_dir());
        }
        Some(Component::CurDir) => {
            comps.next();
            out.push(project);
        }
        Some(Component::Normal(_)) if !p.is_absolute() => out.push(project),
        _ => {}
    }
    for c in comps {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir => {
                if out.as_os_str().is_empty() {
                    out.push("/");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Canonicalize existing path; for a missing leaf, canonicalize parent + leaf.
fn canon_or_parent(p: &Path) -> Result<PathBuf, String> {
    if p.exists() {
        return p
            .canonicalize()
            .map_err(|e| format!("cannot resolve {}: {e}", p.display()));
    }
    let parent = p.parent().ok_or_else(|| format!("path {} has no parent", p.display()))?;
    let leaf = p
        .file_name()
        .ok_or_else(|| format!("path {} has no file name", p.display()))?;
    let parent = parent
        .canonicalize()
        .map_err(|e| format!("path {} does not exist and parent cannot be resolved: {e}", p.display()))?;
    Ok(parent.join(leaf))
}

impl Policy {
    pub fn resolve(&self, project: &Path, tmp: &Path) -> Result<Resolved, String> {
        let project = project
            .canonicalize()
            .map_err(|e| format!("cannot resolve project dir {}: {e}", project.display()))?;
        let mut read = Vec::new();
        for r in &self.fs.read {
            let p = expand_token(r, &project, tmp);
            if !p.exists() {
                return Err(format!("read grant {r:?} ({}) does not exist", p.display()));
            }
            read.push(canon_or_parent(&p)?);
        }
        let mut write = Vec::new();
        for w in &self.fs.write {
            let p = expand_token(w, &project, tmp);
            write.push(canon_or_parent(&p)?);
        }
        Ok(Resolved {
            read,
            write,
            mask: self.fs.mask.clone(),
            net_allow: self.net.allow.clone(),
            env_pass: self.env.pass.clone(),
            project,
        })
    }

    /// Expanded policy as absolute paths (for the in-jail copy the inner reads).
    pub fn to_expanded_toml(&self, r: &Resolved) -> String {
        let p = Policy {
            version: 1,
            fs: FsPolicy {
                read: r.read.iter().map(|p| p.display().to_string()).collect(),
                write: r.write.iter().map(|p| p.display().to_string()).collect(),
                mask: r.mask.clone(),
            },
            net: NetPolicy { allow: r.net_allow.clone() },
            env: EnvPolicy { pass: r.env_pass.clone() },
        };
        toml::to_string(&p).expect("policy serialize")
    }
}

/// Segment glob match with `*` inside a segment and `**` = any depth.
/// Pattern without `/` matches the basename at any depth.
pub fn glob_match(pattern: &str, path: &Path) -> bool {
    let pat: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let segs: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if !pattern.contains('/') {
        return segs.last().map(|b| seg_match(&pat[0], b)).unwrap_or(false);
    }
    // Path patterns match the full path or any suffix (relative patterns
    // like `keys/*.pem` should not need the absolute prefix).
    (0..segs.len()).any(|n| match_here(&pat, &segs[n..]))
}

fn match_here(pat: &[&str], segs: &[String]) -> bool {
    if pat.is_empty() {
        return segs.is_empty();
    }
    if pat[0] == "**" {
        return (0..=segs.len()).any(|n| match_here(&pat[1..], &segs[n..]));
    }
    if segs.is_empty() {
        return false;
    }
    seg_match(pat[0], &segs[0]) && match_here(&pat[1..], &segs[1..])
}

fn seg_match(pat: &str, text: &str) -> bool {
    // classic wildcard match, `*` only
    let (p, t) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut ti, mut star, mut mark) = (0usize, 0usize, usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Paths forced read-only inside writable trees (plant-code prevention).
pub fn is_forced_ro(path: &Path) -> bool {
    let segs: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    for w in segs.windows(2) {
        if w[0] == ".git" && (w[1] == "hooks" || (w[1] == "config" && segs.last().map(|l| l == "config").unwrap_or(false))) {
            return true;
        }
    }
    segs.iter().any(|s| s == ".mcp.json" || s == ".claude")
}

fn under(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

/// Explain one path or domain against a resolved policy. Returns verdict text.
pub fn explain(r: &Resolved, target: &str) -> String {
    // domain form: no '/', and (contains ':' with port or looks like a host)
    let is_path = target.contains('/') || target.starts_with('.');
    if !is_path && !target.is_empty() {
        let (host, port) = match target.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
                (h.to_string(), p.parse::<u16>().unwrap_or(0))
            }
            _ => (target.to_string(), 0),
        };
        let hit = r.net_allow.iter().find(|e| match parse_host_port(e) {
            Ok((h, p)) => host_matches(&h, &host.to_ascii_lowercase()) && (port == 0 || p == port),
            Err(_) => false,
        });
        return match hit {
            Some(e) => format!("ALLOW {target} — net.allow entry {e:?}"),
            None => format!("DENY {target} — not in net.allow (default deny)"),
        };
    }
    let p = expand_token(target, &r.project, Path::new("/tmp"));
    let p = canon_or_parent(&p).unwrap_or(p);
    if r.mask.iter().any(|m| glob_match(m, &p)) {
        return format!("MASKED {} — matches fs.mask, served as empty file", p.display());
    }
    if is_forced_ro(&p) && (r.write.iter().any(|w| under(&p, w)) || r.read.iter().any(|w| under(&p, w))) {
        return format!("READ-ONLY {} — forced read-only inside granted tree", p.display());
    }
    if let Some(w) = r.write.iter().find(|w| under(&p, w)) {
        return format!("ALLOW read/write {} — fs.write {:?}", p.display(), w.display());
    }
    if let Some(w) = r.read.iter().find(|w| under(&p, w)) {
        return format!("ALLOW read {} — fs.read {:?}", p.display(), w.display());
    }
    if let Some(b) = base_reads().iter().find(|w| under(&p, w)) {
        return format!("ALLOW read {} — built-in base {:?}", p.display(), b.display());
    }
    format!("DENY {} — not granted (default deny)", p.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol(s: &str) -> Policy {
        parse(s).unwrap()
    }

    #[test]
    fn unknown_key_is_error() {
        assert!(parse("version=1\nbogus=1\n").is_err());
        assert!(parse("version=1\n[fs]\nread=[]\nbogus=[]\n").is_err());
        assert!(parse("version=1\n[net]\nallow=[]\nextra=1\n").is_err());
    }

    #[test]
    fn version_must_be_1() {
        assert!(parse("version=2\n").is_err());
        assert!(parse("version=1\n").is_ok());
        assert!(parse("").is_err());
    }

    #[test]
    fn net_validation() {
        assert!(parse_host_port("api.github.com:443").is_ok());
        assert!(parse_host_port("*.example.com:443").is_ok());
        assert!(parse_host_port("api.github.com").is_err());
        assert!(parse_host_port(":443").is_err());
        assert!(parse_host_port("h:0").is_err());
        assert!(parse_host_port("h:99999").is_err());
        assert!(parse_host_port("h/x:443").is_err());
    }

    #[test]
    fn env_validation() {
        assert!(parse("version=1\n[env]\npass=[\"PATH\"]\n").is_ok());
        assert!(parse("version=1\n[env]\npass=[\"1BAD\"]\n").is_err());
        assert!(parse("version=1\n[env]\npass=[\"A-B\"]\n").is_err());
    }

    #[test]
    fn wildcard_host() {
        assert!(host_matches("*.example.com", "a.example.com"));
        assert!(host_matches("*.example.com", "a.b.example.com"));
        assert!(!host_matches("*.example.com", "example.com"));
        assert!(!host_matches("*.example.com", "badexample.com"));
        assert!(host_matches("api.github.com", "api.github.com"));
    }

    #[test]
    fn glob_basename_and_path() {
        assert!(glob_match(".env", Path::new("/proj/.env")));
        assert!(glob_match(".env.*", Path::new("/proj/.env.local")));
        assert!(glob_match("*.pem", Path::new("/a/b/key.pem")));
        assert!(!glob_match("*.pem", Path::new("/a/b/key.txt")));
        assert!(glob_match("**/.env", Path::new("/a/b/.env")));
        assert!(!glob_match(".env", Path::new("/proj/.envrc")));
    }

    #[test]
    fn forced_ro_detection() {
        assert!(is_forced_ro(Path::new("/p/.git/hooks/pre-commit")));
        assert!(is_forced_ro(Path::new("/p/.git/config")));
        assert!(is_forced_ro(Path::new("/p/.mcp.json")));
        assert!(is_forced_ro(Path::new("/p/.claude/settings.json")));
        assert!(!is_forced_ro(Path::new("/p/.gitignore")));
        assert!(!is_forced_ro(Path::new("/p/src/main.rs")));
        assert!(!is_forced_ro(Path::new("/p/.git/config.bak/x")));
    }

    #[test]
    fn expand_and_resolve() {
        let dir = std::env::temp_dir().join(format!("mj-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("out")).unwrap();
        let p = pol("version=1\n[fs]\nread=[\"$PROJECT\"]\nwrite=[\"$PROJECT/out\",\"$PROJECT/newdir\",\"$TMP\"]\n");
        let r = p.resolve(&dir, Path::new("/tmp")).unwrap();
        assert_eq!(r.read[0], dir.canonicalize().unwrap());
        assert!(r.write[0].ends_with("out"));
        assert!(r.write[1].ends_with("newdir"));
        assert_eq!(r.write[2], Path::new("/tmp"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolve_missing_read_fails() {
        let p = pol("version=1\n[fs]\nread=[\"/nonexistent-mj-xyz\"]\n");
        assert!(p.resolve(Path::new("/tmp"), Path::new("/tmp")).is_err());
    }

    #[test]
    fn explain_rules() {
        let dir = std::env::temp_dir().join(format!("mj-exp-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".git/hooks")).unwrap();
        std::fs::write(dir.join(".env"), "SECRET=1").unwrap();
        let p = pol("version=1\n[fs]\nread=[\"$PROJECT\"]\nwrite=[\"$PROJECT\"]\nmask=[\".env\"]\n[net]\nallow=[\"api.github.com:443\"]\n");
        let r = p.resolve(&dir, Path::new("/tmp")).unwrap();
        let root = dir.canonicalize().unwrap();
        assert!(explain(&r, &root.join("src/main.rs").display().to_string()).starts_with("ALLOW read/write"));
        assert!(explain(&r, &root.join(".env").display().to_string()).starts_with("MASKED"));
        assert!(explain(&r, &root.join(".git/hooks/pre-commit").display().to_string()).starts_with("READ-ONLY"));
        assert!(explain(&r, "/etc/hostname").starts_with("ALLOW read"), "base: {}", explain(&r, "/etc/hostname"));
        assert!(explain(&r, "/root/.ssh/id_rsa").starts_with("DENY"));
        assert!(explain(&r, "api.github.com:443").starts_with("ALLOW"));
        assert!(explain(&r, "evil.com:443").starts_with("DENY"));
        assert!(explain(&r, "api.github.com:80").starts_with("DENY"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn expanded_toml_roundtrips() {
        let p = pol("version=1\n[fs]\nread=[\"/tmp\"]\nmask=[\".env\"]\n[net]\nallow=[\"a.com:443\"]\n[env]\npass=[\"PATH\"]\n");
        let r = p.resolve(Path::new("/tmp"), Path::new("/tmp")).unwrap();
        let text = p.to_expanded_toml(&r);
        let p2 = pol(&text);
        assert_eq!(p2.fs.read, vec!["/tmp".to_string()]);
        assert_eq!(p2.net.allow, vec!["a.com:443".to_string()]);
        assert_eq!(p2.env.pass, vec!["PATH".to_string()]);
    }

    #[test]
    fn net_allows_matcher() {
        let allow = vec!["api.github.com:443".to_string(), "*.example.com:8443".to_string()];
        assert!(net_allows(&allow, "API.GitHub.com", 443));
        assert!(!net_allows(&allow, "api.github.com", 80));
        assert!(net_allows(&allow, "x.example.com", 8443));
        assert!(!net_allows(&allow, "example.com", 8443));
    }
}
