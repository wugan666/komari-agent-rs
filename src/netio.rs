//! Network plumbing: dialing (custom DNS, Happy Eyeballs, proxies from the
//! environment), TLS streams, and public IP discovery.

use crate::config::Config;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Url {
    pub scheme: String,
    pub tls: bool,
    pub host: String,
    pub port: u16,
    /// Path and query, always starting with '/'.
    pub target: String,
    explicit_port: bool,
}

impl Url {
    /// Host header value (brackets for IPv6, port only when not default).
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.explicit_port {
            format!("{host}:{}", self.port)
        } else {
            host
        }
    }

    pub fn host_port(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn to_string(&self) -> String {
        format!("{}://{}{}", self.scheme, self.authority(), self.target)
    }

    /// Resolves a redirect Location against this URL.
    pub fn join(&self, location: &str) -> Result<Url, String> {
        if location.contains("://") {
            return parse_url(location);
        }
        if let Some(rest) = location.strip_prefix("//") {
            return parse_url(&format!("{}://{rest}", self.scheme));
        }
        let target = if location.starts_with('/') {
            location.to_string()
        } else {
            let path = self.target.split('?').next().unwrap_or("/");
            let dir = &path[..path.rfind('/').map(|i| i + 1).unwrap_or(1)];
            format!("{dir}{location}")
        };
        Ok(Url {
            target,
            ..self.clone()
        })
    }
}

pub fn parse_url(url: &str) -> Result<Url, String> {
    let (scheme, rest) = url.split_once("://").ok_or("URL is missing a scheme")?;
    let scheme = scheme.to_ascii_lowercase();
    let tls = match scheme.as_str() {
        "https" | "wss" => true,
        "http" | "ws" => false,
        other => return Err(format!("unsupported URL scheme {other:?}")),
    };
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split];
    let mut target = rest[split..].split('#').next().unwrap_or("").to_string();
    if !target.starts_with('/') {
        target.insert(0, '/');
    }
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']').ok_or("bad IPv6 host in URL")?;
        (
            stripped[..end].to_string(),
            stripped[end + 1..].strip_prefix(':'),
        )
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    let explicit_port = matches!(port, Some(p) if !p.is_empty());
    let port = match port {
        Some(p) if !p.is_empty() => p.parse().map_err(|_| format!("bad port {p:?} in URL"))?,
        _ if tls => 443,
        _ => 80,
    };
    if host.is_empty() {
        return Err("URL has no host".into());
    }
    if !host.is_ascii() {
        return Err("internationalized host names must be given in punycode (xn--...)".into());
    }
    Ok(Url {
        scheme,
        tls,
        host,
        port,
        target,
        explicit_port,
    })
}

/// Percent-encodes everything but RFC 3986 unreserved characters.
pub fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 3 <= bytes.len() {
            if let Ok(b) = u8::from_str_radix(&value[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ---------------------------------------------------------------- dialing

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    Any,
    V4,
    V6,
}

/// How a connection is made.
#[derive(Clone, Debug)]
pub struct Opts {
    pub timeout: Duration,
    pub insecure: bool,
    pub prefer: String,
    pub family: Family,
    /// Use HTTP(S)_PROXY / NO_PROXY from the environment.
    pub proxy: bool,
    /// Resolve with --custom-dns (otherwise the system resolver).
    pub custom_dns: bool,
    /// Tunnel through an HTTP proxy with CONNECT even for plain http/ws.
    pub always_tunnel: bool,
}

impl Opts {
    /// Panel control connections: honour --ignore-unsafe-cert and proxies.
    pub fn control(cfg: &Config, timeout: Duration) -> Opts {
        Opts {
            timeout,
            insecure: cfg.ignore_unsafe_cert,
            prefer: cfg.prefer_ip_version.clone(),
            family: Family::Any,
            proxy: true,
            custom_dns: true,
            always_tunnel: false,
        }
    }

    /// Always-verifying connections (binary downloads, public lookups).
    pub fn verified(timeout: Duration) -> Opts {
        Opts {
            timeout,
            insecure: false,
            prefer: String::new(),
            family: Family::Any,
            proxy: true,
            custom_dns: true,
            always_tunnel: false,
        }
    }
}

const FALLBACK_DELAY: Duration = Duration::from_millis(300);
const MIN_ATTEMPT: Duration = Duration::from_secs(2);
const MAX_CONNECT: Duration = Duration::from_secs(30);

/// Address family of the last successful dual-stack dial (0 = none).
static LAST_GOOD: AtomicU8 = AtomicU8::new(0);

fn has_ipv4() -> bool {
    static V4: OnceLock<bool> = OnceLock::new();
    *V4.get_or_init(|| unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return true;
        }
        let mut found = false;
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            if ifa.ifa_addr.is_null()
                || ifa.ifa_flags & libc::IFF_UP as u32 == 0
                || ifa.ifa_flags & libc::IFF_LOOPBACK as u32 != 0
            {
                continue;
            }
            if (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                found = true;
                break;
            }
        }
        libc::freeifaddrs(head);
        found
    })
}

fn family_of(ip: &IpAddr) -> u8 {
    if ip.is_ipv4() { 4 } else { 6 }
}

/// Orders addresses: explicit preference, last good family, local IPv4.
fn order_ips(ips: &mut [IpAddr], prefer: &str) {
    let want = match prefer {
        "4" => 4,
        "6" => 6,
        _ => match LAST_GOOD.load(Ordering::Relaxed) {
            0 => {
                if has_ipv4() {
                    4
                } else {
                    6
                }
            }
            f => f,
        },
    };
    ips.sort_by_key(|ip| family_of(ip) != want);
}

fn keepalive(tcp: &TcpStream) {
    let sock = socket2::SockRef::from(tcp);
    let _ =
        sock.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(Duration::from_secs(30)));
    let _ = tcp.set_nodelay(true);
}

fn dial_serial(
    ips: &[IpAddr],
    port: u16,
    deadline: Instant,
    cancel: &AtomicBool,
) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no usable address");
    for (i, ip) in ips.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "dial timed out"));
        }
        let per = (remaining / (ips.len() - i) as u32)
            .max(MIN_ATTEMPT)
            .min(remaining);
        match TcpStream::connect_timeout(&SocketAddr::new(*ip, port), per) {
            Ok(s) => return Ok(s),
            Err(e) => last = io::Error::new(e.kind(), format!("{ip}: {e}")),
        }
    }
    Err(last)
}

/// Resolves and dials host:port with RFC 8305 style family racing.
pub fn dial(host: &str, port: u16, opts: &Opts) -> io::Result<TcpStream> {
    let mut ips = if opts.custom_dns {
        crate::dns::lookup(host)?
    } else {
        lookup_system(host)?
    };
    match opts.family {
        Family::V4 => ips.retain(|ip| ip.is_ipv4()),
        Family::V6 => ips.retain(|ip| ip.is_ipv6()),
        Family::Any => {}
    }
    if ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no usable address for {host}"),
        ));
    }
    order_ips(&mut ips, &opts.prefer);
    let deadline = Instant::now() + opts.timeout.min(MAX_CONNECT);
    let primary_family = family_of(&ips[0]);
    let (primary, fallback): (Vec<IpAddr>, Vec<IpAddr>) =
        ips.iter().partition(|ip| family_of(ip) == primary_family);
    if fallback.is_empty() {
        let tcp = dial_serial(&primary, port, deadline, &AtomicBool::new(false))?;
        keepalive(&tcp);
        return Ok(tcp);
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<(io::Result<TcpStream>, u8)>();
    let start = |list: Vec<IpAddr>, family: u8| {
        let (tx, cancel) = (tx.clone(), cancel.clone());
        let _ = std::thread::Builder::new()
            .name("dial".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let _ = tx.send((dial_serial(&list, port, deadline, &cancel), family));
            });
    };
    start(primary, primary_family);
    let mut pending = 1;
    let mut fallback = Some(fallback);
    let fallback_at = Instant::now() + FALLBACK_DELAY;
    let mut errors = Vec::new();
    loop {
        let wait = if fallback.is_some() {
            fallback_at.saturating_duration_since(Instant::now())
        } else {
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(100)
        };
        match rx.recv_timeout(wait) {
            Ok((Ok(tcp), family)) => {
                cancel.store(true, Ordering::Relaxed);
                LAST_GOOD.store(family, Ordering::Relaxed);
                keepalive(&tcp);
                return Ok(tcp);
            }
            Ok((Err(e), _)) => {
                pending -= 1;
                errors.push(e.to_string());
                if let Some(list) = fallback.take() {
                    start(list, if primary_family == 4 { 6 } else { 4 });
                    pending += 1;
                } else if pending == 0 {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(list) = fallback.take() {
                    start(list, if primary_family == 4 { 6 } else { 4 });
                    pending += 1;
                } else {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    cancel.store(true, Ordering::Relaxed);
    Err(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        format!(
            "failed to dial to any of the resolved IPs: {}",
            errors.join("; ")
        ),
    ))
}

/// The system resolver (getaddrinfo), ignoring --custom-dns.
pub fn lookup_system(host: &str) -> io::Result<Vec<IpAddr>> {
    use std::net::ToSocketAddrs;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let ips: Vec<IpAddr> = (host, 0).to_socket_addrs()?.map(|a| a.ip()).collect();
    if ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("lookup {host}: no such host"),
        ));
    }
    Ok(ips)
}

// ---------------------------------------------------------------- proxies

#[derive(Clone, Debug)]
struct Proxy {
    socks: bool,
    host: String,
    port: u16,
    auth: Option<(String, String)>,
}

fn env_any(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| std::env::var(n).ok().filter(|v| !v.trim().is_empty()))
}

fn parse_proxy(raw: &str) -> Option<Proxy> {
    let raw = raw.trim();
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    let (scheme, rest) = with_scheme.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let socks = match scheme.as_str() {
        "http" => false,
        "socks5" | "socks5h" => true,
        other => {
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                log!("Unsupported proxy scheme {other:?}; connecting directly");
            }
            return None;
        }
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let auth = userinfo.map(|u| {
        let (user, pass) = u.split_once(':').unwrap_or((u, ""));
        (percent_decode(user), percent_decode(pass))
    });
    let default_port = if socks { 1080 } else { 80 };
    let url = parse_url(&format!("http://{hostport}")).ok()?;
    let port = if url.explicit_port {
        url.port
    } else {
        default_port
    };
    Some(Proxy {
        socks,
        host: url.host,
        port,
        auth,
    })
}

fn no_proxy_matches(list: &str, host: &str, port: u16) -> bool {
    let host = host.to_ascii_lowercase();
    let ip = host.parse::<IpAddr>().ok();
    for entry in list.split(',') {
        let entry = entry.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        // CIDR
        if let Some((net, bits)) = entry.split_once('/') {
            if let (Ok(net), Ok(bits), Some(ip)) = (net.parse::<IpAddr>(), bits.parse::<u32>(), ip)
            {
                if cidr_contains(net, bits, ip) {
                    return true;
                }
            }
            continue;
        }
        let (name, entry_port) = match entry.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || h.ends_with(']') => (
                h.trim_matches(|c| c == '[' || c == ']').to_string(),
                p.parse::<u16>().ok(),
            ),
            _ => (
                entry.trim_matches(|c| c == '[' || c == ']').to_string(),
                None,
            ),
        };
        if entry_port.is_some_and(|p| p != port) {
            continue;
        }
        if let (Ok(e), Some(ip)) = (name.parse::<IpAddr>(), ip) {
            if e == ip {
                return true;
            }
            continue;
        }
        let name = name.trim_start_matches('*');
        if let Some(suffix) = name.strip_prefix('.') {
            if host.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if host == name || host.ends_with(&format!(".{name}")) {
            return true;
        }
    }
    false
}

fn cidr_contains(net: IpAddr, bits: u32, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) if bits <= 32 => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) if bits <= 128 => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// net/http's ProxyFromEnvironment for the given target.
fn proxy_for(url: &Url) -> Option<Proxy> {
    let host = url.host.to_ascii_lowercase();
    if host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
        return None;
    }
    let raw = if url.tls {
        env_any(&["HTTPS_PROXY", "https_proxy"])?
    } else {
        if std::env::var_os("REQUEST_METHOD").is_some() {
            return None;
        }
        env_any(&["HTTP_PROXY", "http_proxy"])?
    };
    if let Some(list) = env_any(&["NO_PROXY", "no_proxy"]) {
        if no_proxy_matches(&list, &host, url.port) {
            return None;
        }
    }
    parse_proxy(&raw)
}

fn read_head(tcp: &mut TcpStream) -> io::Result<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if tcp.read(&mut byte)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "proxy closed the connection",
            ));
        }
        head.push(byte[0]);
        if head.len() > 16 * 1024 {
            return Err(io::Error::other("proxy response header too large"));
        }
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

fn connect_tunnel(tcp: &mut TcpStream, proxy: &Proxy, url: &Url) -> io::Result<()> {
    let target = url.host_port();
    let mut req =
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: komari-agent\r\n");
    if let Some((user, pass)) = &proxy.auth {
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64(format!("{user}:{pass}").as_bytes())
        ));
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes())?;
    let head = read_head(tcp)?;
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        return Err(io::Error::other(format!(
            "proxy CONNECT failed: {}",
            head.lines().next().unwrap_or("").trim()
        )));
    }
    Ok(())
}

fn socks5(tcp: &mut TcpStream, proxy: &Proxy, url: &Url) -> io::Result<()> {
    let methods: &[u8] = if proxy.auth.is_some() {
        &[5, 2, 0, 2]
    } else {
        &[5, 1, 0]
    };
    tcp.write_all(methods)?;
    let mut reply = [0u8; 2];
    tcp.read_exact(&mut reply)?;
    match reply[1] {
        0 => {}
        2 => {
            let (user, pass) = proxy.auth.clone().unwrap_or_default();
            let mut msg = vec![1, user.len().min(255) as u8];
            msg.extend_from_slice(&user.as_bytes()[..user.len().min(255)]);
            msg.push(pass.len().min(255) as u8);
            msg.extend_from_slice(&pass.as_bytes()[..pass.len().min(255)]);
            tcp.write_all(&msg)?;
            tcp.read_exact(&mut reply)?;
            if reply[1] != 0 {
                return Err(io::Error::other("SOCKS5 authentication failed"));
            }
        }
        _ => {
            return Err(io::Error::other(
                "SOCKS5 proxy offered no acceptable authentication",
            ));
        }
    }
    let mut req = vec![5, 1, 0];
    match url.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(1);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(4);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            req.push(3);
            req.push(url.host.len().min(255) as u8);
            req.extend_from_slice(&url.host.as_bytes()[..url.host.len().min(255)]);
        }
    }
    req.extend_from_slice(&url.port.to_be_bytes());
    tcp.write_all(&req)?;
    let mut head = [0u8; 4];
    tcp.read_exact(&mut head)?;
    if head[1] != 0 {
        return Err(io::Error::other(format!(
            "SOCKS5 connect failed (code {})",
            head[1]
        )));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            tcp.read_exact(&mut len)?;
            len[0] as usize
        }
        _ => return Err(io::Error::other("bad SOCKS5 reply")),
    };
    let mut rest = vec![0u8; skip + 2];
    tcp.read_exact(&mut rest)?;
    Ok(())
}

// ---------------------------------------------------------------- TLS

#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// ring keeps the build free of C toolchains beyond what zig provides for
/// every target; post-quantum key exchange is not needed for a metrics agent.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    static P: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

fn tls_client_config(insecure: bool) -> Arc<ClientConfig> {
    static VERIFIED: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    static INSECURE: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let cell = if insecure { &INSECURE } else { &VERIFIED };
    cell.get_or_init(|| {
        let builder = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions");
        let config = if insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify(provider())))
                .with_no_client_auth()
        } else {
            let roots = RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            builder.with_root_certificates(roots).with_no_client_auth()
        };
        Arc::new(config)
    })
    .clone()
}

pub enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Stream {
    pub fn tcp(&self) -> &TcpStream {
        match self {
            Stream::Plain(s) => s,
            Stream::Tls(s) => &s.sock,
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(s) => match s.read(buf) {
                // A peer closing without close_notify is an ordinary EOF here.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
                other => other,
            },
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
        }
    }
}

/// How a request must be written on an opened connection.
pub enum Via {
    Direct,
    /// Plain HTTP through an HTTP proxy: absolute-form request target and an
    /// optional Proxy-Authorization value.
    HttpProxy(Option<String>),
}

/// Opens a connection to the URL's host (through a proxy when configured) and
/// performs the TLS handshake for https/wss.
pub fn open(url: &Url, opts: &Opts) -> io::Result<(Stream, Via)> {
    let proxy = if opts.proxy { proxy_for(url) } else { None };
    let (tcp, via) = match &proxy {
        None => (dial(&url.host, url.port, opts)?, Via::Direct),
        Some(p) => {
            let mut tcp = dial(
                &p.host,
                p.port,
                &Opts {
                    family: Family::Any,
                    ..opts.clone()
                },
            )?;
            tcp.set_read_timeout(Some(opts.timeout))?;
            tcp.set_write_timeout(Some(opts.timeout))?;
            if p.socks {
                socks5(&mut tcp, p, url)?;
                (tcp, Via::Direct)
            } else if url.tls || opts.always_tunnel {
                connect_tunnel(&mut tcp, p, url)?;
                (tcp, Via::Direct)
            } else {
                let auth = p
                    .auth
                    .as_ref()
                    .map(|(u, pw)| format!("Basic {}", base64(format!("{u}:{pw}").as_bytes())));
                (tcp, Via::HttpProxy(auth))
            }
        }
    };
    tcp.set_read_timeout(Some(opts.timeout))?;
    tcp.set_write_timeout(Some(opts.timeout))?;
    if !url.tls {
        return Ok((Stream::Plain(tcp), via));
    }
    let name = ServerName::try_from(url.host.clone())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let conn =
        ClientConnection::new(tls_client_config(opts.insecure), name).map_err(io::Error::other)?;
    let mut stream = StreamOwned::new(conn, tcp);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    Ok((Stream::Tls(Box::new(stream)), Via::Direct))
}

/// A connection for WebSockets (always tunnelled through HTTP proxies).
pub fn connect(url: &Url, cfg: &Config, timeout: Duration) -> io::Result<Stream> {
    let opts = Opts {
        always_tunnel: true,
        ..Opts::control(cfg, timeout)
    };
    open(url, &opts).map(|(s, _)| s)
}

// ---------------------------------------------------------------- public IP discovery

const IPV4_SOURCES: &[&str] = &[
    "https://www.visa.cn/cdn-cgi/trace",
    "https://www.qualcomm.cn/cdn-cgi/trace",
    "https://www.toutiao.com/stream/widget/local_weather/data/",
    "https://edge-ip.html.zone/geo",
    "https://vercel-ip.html.zone/geo",
    "https://ipv4.ip.sb",
    "https://api.ipify.org?format=json",
];

const IPV6_SOURCES: &[&str] = &[
    "https://v6.ip.zxinc.org/info.php?type=json",
    "https://api6.ipify.org?format=json",
    "https://ipv6.icanhazip.com",
    "https://api-ipv6.ip.sb/geoip",
];

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_private())
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast()
                || (seg0 & 0xffc0) == 0xfe80 // link-local
                || (seg0 & 0xfe00) == 0xfc00) // unique local
        }
    }
}

pub fn parse_public_ip(text: &str, want_v4: bool) -> Option<String> {
    text.split(|c: char| !(c.is_ascii_hexdigit() || c == ':' || c == '.'))
        .filter_map(|candidate| candidate.parse::<IpAddr>().ok())
        .find(|ip| ip.is_ipv4() == want_v4 && is_public(*ip))
        .map(|ip| ip.to_string())
}

fn lookup_public_ip(sources: &[&str], family: Family, want_v4: bool) -> String {
    let deadline = Instant::now() + Duration::from_secs(12);
    for source in sources {
        if Instant::now() >= deadline {
            break;
        }
        let opts = Opts {
            family,
            ..Opts::verified(Duration::from_secs(4))
        };
        let req = crate::http::Request::get(*source).header("User-Agent", "curl/8.0.1");
        let Ok(resp) = req.send(&opts) else {
            continue;
        };
        if resp.status != 200 {
            continue;
        }
        let Ok(body) = resp.into_string(64 * 1024) else {
            continue;
        };
        if let Some(ip) = parse_public_ip(&body, want_v4) {
            return ip;
        }
    }
    String::new()
}

fn nic_addresses(cfg: &Config) -> (String, String) {
    let allowed = crate::metrics::interface_list(cfg);
    let (mut v4, mut v6) = (String::new(), String::new());
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return (v4, v6);
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            if ifa.ifa_addr.is_null() || (ifa.ifa_flags & libc::IFF_UP as u32) == 0 {
                continue;
            }
            let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy();
            if !allowed.iter().any(|n| n == &name) {
                continue;
            }
            match (*ifa.ifa_addr).sa_family as i32 {
                libc::AF_INET if v4.is_empty() => {
                    let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                    if !ip.is_loopback() {
                        v4 = ip.to_string();
                    }
                }
                libc::AF_INET6 if v6.is_empty() => {
                    let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    let ip = std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr);
                    if !ip.is_loopback() && (ip.segments()[0] & 0xffc0) != 0xfe80 {
                        v6 = ip.to_string();
                    }
                }
                _ => {}
            }
        }
        libc::freeifaddrs(head);
    }
    (v4, v6)
}

/// Returns (ipv4, ipv6) for basic info, honouring custom and NIC options.
pub fn public_ips(cfg: &Config) -> (String, String) {
    if cfg.get_ip_addr_from_nic {
        let (v4, v6) = nic_addresses(cfg);
        if !v4.is_empty() || !v6.is_empty() {
            return (v4, v6);
        }
    }
    let want_v4 = cfg.custom_ipv4.is_empty();
    let want_v6 = cfg.custom_ipv6.is_empty();
    let v6_thread =
        want_v6.then(|| std::thread::spawn(|| lookup_public_ip(IPV6_SOURCES, Family::V6, false)));
    let v4 = if want_v4 {
        lookup_public_ip(IPV4_SOURCES, Family::V4, true)
    } else {
        cfg.custom_ipv4.clone()
    };
    let v6 = match v6_thread {
        Some(handle) => handle.join().unwrap_or_default(),
        None => cfg.custom_ipv6.clone(),
    };
    (v4, v6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = parse_url("wss://panel.example:8443/api/x?token=a").unwrap();
        assert!(
            u.tls && u.host == "panel.example" && u.port == 8443 && u.target == "/api/x?token=a"
        );
        assert_eq!(u.authority(), "panel.example:8443");
        let u = parse_url("http://[2001:db8::1]").unwrap();
        assert!(!u.tls && u.host == "2001:db8::1" && u.port == 80 && u.target == "/");
        assert_eq!(u.authority(), "[2001:db8::1]");
        assert!(parse_url("ftp://x").is_err());
        let j = parse_url("https://a.b/x/y?q").unwrap();
        assert_eq!(j.join("/z").unwrap().to_string(), "https://a.b/z");
        assert_eq!(j.join("w").unwrap().to_string(), "https://a.b/x/w");
        assert_eq!(j.join("https://c.d/e").unwrap().host, "c.d");
    }

    #[test]
    fn proxies() {
        let p = parse_proxy("user:p%40ss@proxy.local:3128").unwrap();
        assert!(!p.socks && p.host == "proxy.local" && p.port == 3128);
        assert_eq!(p.auth, Some(("user".into(), "p@ss".into())));
        let p = parse_proxy("socks5://[::1]").unwrap();
        assert!(p.socks && p.host == "::1" && p.port == 1080);
        assert!(no_proxy_matches("example.com", "a.example.com", 443));
        assert!(no_proxy_matches("example.com", "example.com", 443));
        assert!(!no_proxy_matches(".example.com", "example.com", 443));
        assert!(no_proxy_matches("10.0.0.0/8", "10.1.2.3", 80));
        assert!(no_proxy_matches("a.b:8443", "a.b", 8443));
        assert!(!no_proxy_matches("a.b:8443", "a.b", 443));
        assert!(no_proxy_matches("*", "x", 1));
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"ab"), "YWI=");
    }

    #[test]
    fn public_ip_parsing() {
        assert_eq!(
            parse_public_ip("ip=1.2.3.4\nts=1", true).as_deref(),
            Some("1.2.3.4")
        );
        assert_eq!(parse_public_ip("{\"ip\":\"10.0.0.1\"}", true), None);
        assert_eq!(
            parse_public_ip("2001:4860::8888", false).as_deref(),
            Some("2001:4860::8888")
        );
        assert_eq!(encode("a b/c"), "a%20b%2Fc");
    }
}
