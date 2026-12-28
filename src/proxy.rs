//! Egress proxy on a Unix socket: CONNECT allowlist, DNS resolved here,
//! private/loopback/link-local answers rejected, connect to the checked IP.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::thread;
use std::time::Duration;

use crate::policy;

pub type Resolver = fn(&str, u16) -> std::io::Result<Vec<SocketAddr>>;
pub type Connector = fn(SocketAddr) -> std::io::Result<TcpStream>;

fn real_resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    (host, port).to_socket_addrs().map(|it| it.collect())
}

fn real_connect(addr: SocketAddr) -> std::io::Result<TcpStream> {
    TcpStream::connect_timeout(&addr, Duration::from_secs(10))
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local() // 169.254.169.254 metadata endpoint
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || o[0] == 0 // 0.0.0.0/8 "this host"
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT shared 100.64/10 (not in is_private)
                || (o[0] == 198 && (18..=19).contains(&o[1])) // benchmarking 198.18/15
                || (o == [192, 0, 2, o[2]]) && o[1] == 0 // TEST-NET-1 (partial, cheap)
                || v4.is_documentation())
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || seg0 & 0xfe00 == 0xfc00) // unique-local fc00::/7
        }
    }
}

struct Request {
    host: String,
    port: u16,
    is_connect: bool,
    header_block: Vec<u8>,
}

fn parse_request(first_line: &str, header_block: &[u8]) -> Result<Request, String> {
    let mut parts = first_line.split_whitespace();
    let method = parts.next().ok_or("empty request")?;
    let target = parts.next().ok_or("missing target")?;
    if method == "CONNECT" {
        let (h, p) = policy::parse_host_port(target)?;
        return Ok(Request { host: h, port: p, is_connect: true, header_block: header_block.to_vec() });
    }
    // plain HTTP proxy form: GET http://host[:port]/path
    let rest = target
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported request: {first_line}"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?)
    } else {
        (authority.to_string(), 80)
    };
    Ok(Request { host: host.to_ascii_lowercase(), port, is_connect: false, header_block: header_block.to_vec() })
}

fn read_header_block(s: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < 16 * 1024 {
        let n = s.read(&mut byte)?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(buf)
}

fn handle_conn(
    mut client: UnixStream,
    allow: Vec<String>,
    resolve: Resolver,
    connect: Connector,
) {
    let block = match read_header_block(&mut client) {
        Ok(b) if !b.is_empty() => b,
        _ => return,
    };
    let text = String::from_utf8_lossy(&block);
    let first = text.lines().next().unwrap_or("");
    let req = match parse_request(first, &block) {
        Ok(r) => r,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            return;
        }
    };
    if !policy::net_allows(&allow, &req.host, req.port) {
        eprintln!("[mcpjail-proxy] DENY {}:{} not in allowlist", req.host, req.port);
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    let addrs = match resolve(&req.host, req.port) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[mcpjail-proxy] DENY {}:{} resolve failed: {e}", req.host, req.port);
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        }
    };
    let public: Vec<SocketAddr> = addrs.into_iter().filter(|a| is_public_ip(a.ip())).collect();
    if public.is_empty() {
        eprintln!("[mcpjail-proxy] DENY {}:{} resolves only to private/loopback/link-local", req.host, req.port);
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    // Connect to the exact IP that was checked (no re-resolution / TOCTOU swap).
    let mut upstream = None;
    let mut last_err = None;
    for addr in &public {
        match connect(*addr) {
            Ok(s) => {
                upstream = Some((*addr, s));
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let (addr, mut up) = match upstream {
        Some(x) => x,
        None => {
            eprintln!("[mcpjail-proxy] DENY {}:{} connect failed: {:?}", req.host, req.port, last_err);
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        }
    };
    eprintln!("[mcpjail-proxy] ALLOW {}:{} -> {}", req.host, req.port, addr);
    if req.is_connect {
        if client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() {
            return;
        }
    } else if up.write_all(&req.header_block).is_err() {
        return;
    }
    // splice upstream <-> unix client (client is UnixStream; wrap via raw fd dup as TcpStream shim)
    splice_unix(up, client);
}

fn splice_unix(mut up: TcpStream, mut client: UnixStream) {
    let mut client2 = match client.try_clone() {
        Ok(x) => x,
        Err(_) => return,
    };
    let mut up2 = match up.try_clone() {
        Ok(x) => x,
        Err(_) => return,
    };
    let t = thread::spawn(move || {
        let _ = std::io::copy(&mut up, &mut client);
        let _ = client.shutdown(std::net::Shutdown::Both);
    });
    let _ = std::io::copy(&mut client2, &mut up2);
    let _ = up2.shutdown(std::net::Shutdown::Both);
    let _ = t.join();
}

/// Start proxy thread. Returns handle; killing = process exit (outer cleans up).
pub fn serve(sock_path: &Path, allow: Vec<String>) -> std::io::Result<thread::JoinHandle<()>> {
    serve_with(sock_path, allow, real_resolve, real_connect)
}

pub fn serve_with(
    sock_path: &Path,
    allow: Vec<String>,
    resolve: Resolver,
    connect: Connector,
) -> std::io::Result<thread::JoinHandle<()>> {
    let listener = UnixListener::bind(sock_path)?;
    Ok(thread::spawn(move || {
        for conn in listener.incoming() {
            match conn {
                Ok(s) => {
                    let a = allow.clone();
                    thread::spawn(move || handle_conn(s, a, resolve, connect));
                }
                Err(_) => continue,
            }
        }
    }))
}

/// Probe a free loopback TCP port (for the in-jail forwarder).
pub fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(18080)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_classification() {
        for s in ["8.8.8.8", "93.184.216.34", "1.1.1.1"] {
            assert!(is_public_ip(s.parse().unwrap()), "{s} should be public");
        }
        for s in [
            "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254",
            "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1",
            "100.64.0.1", "192.0.2.1",
        ] {
            assert!(!is_public_ip(s.parse().unwrap()), "{s} should be blocked");
        }
        assert!(is_public_ip("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()));
    }

    fn fake_resolve(_h: &str, p: u16) -> std::io::Result<Vec<SocketAddr>> {
        // Port encodes the fake upstream port used by the test server.
        Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), p)])
    }
    fn fake_connect(addr: SocketAddr) -> std::io::Result<TcpStream> {
        TcpStream::connect(("127.0.0.1", addr.port()))
    }

    #[test]
    fn proxy_allow_and_deny_paths() {
        // upstream echo server
        let up_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut s, _)) = up_listener.accept() {
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"hello-from-upstream");
            }
        });
        let dir = std::env::temp_dir().join(format!("mj-proxy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("p.sock");
        let allow = vec![format!("example.test:{up_port}")];
        let _h = serve_with(&sock, allow, fake_resolve, fake_connect).unwrap();

        // allowed CONNECT
        let mut c = UnixStream::connect(&sock).unwrap();
        c.write_all(format!("CONNECT example.test:{up_port} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
        let mut resp = vec![0u8; 128];
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let n = c.read(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("200"), "resp={}", String::from_utf8_lossy(&resp[..n]));
        c.write_all(b"ping").unwrap();
        let n = c.read(&mut resp).unwrap();
        assert_eq!(&resp[..n], b"hello-from-upstream");

        // denied host
        let mut c2 = UnixStream::connect(&sock).unwrap();
        c2.write_all(format!("CONNECT evil.test:{up_port} HTTP/1.1\r\n\r\n").as_bytes()).unwrap();
        let n = c2.read(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("403"));

        // allowed host but wrong port
        let mut c3 = UnixStream::connect(&sock).unwrap();
        c3.write_all(b"CONNECT example.test:443 HTTP/1.1\r\n\r\n").unwrap();
        let n = c3.read(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("403"));
        std::fs::remove_dir_all(&dir).ok();
    }

    fn fake_resolve_private(_h: &str, p: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::new("169.254.169.254".parse().unwrap(), p)])
    }

    #[test]
    fn proxy_domain_resolving_to_metadata_denied() {
        let dir = std::env::temp_dir().join(format!("mj-proxy-md-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("p.sock");
        let _h = serve_with(&sock, vec!["sneaky.example:443".into()], fake_resolve_private, fake_connect).unwrap();
        let mut c = UnixStream::connect(&sock).unwrap();
        c.write_all(b"CONNECT sneaky.example:443 HTTP/1.1\r\n\r\n").unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut resp = vec![0u8; 128];
        let n = c.read(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("403"), "resp={}", String::from_utf8_lossy(&resp[..n]));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parse_connect_and_plain() {
        let r = parse_request("CONNECT API.Example.COM:443 HTTP/1.1", b"CONNECT API.Example.COM:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(r.host, "api.example.com");
        assert_eq!(r.port, 443);
        assert!(r.is_connect);
        let r2 = parse_request("GET http://Example.com/x HTTP/1.1", b"GET http://Example.com/x HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(r2.host, "example.com");
        assert_eq!(r2.port, 80);
        assert!(!r2.is_connect);
        assert!(parse_request("BOGUS thing", b"x").is_err());
    }
}
