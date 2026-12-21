//! Network plumbing: TCP/TLS streams for WebSockets, shared HTTP clients and
//! public IP discovery.

use crate::config::Config;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use ureq::Agent;
use ureq::config::IpFamily;
use ureq::tls::{TlsConfig, TlsProvider};

pub struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

pub fn parse_url(url: &str) -> Result<Url, String> {
    let (scheme, rest) = url.split_once("://").ok_or("URL is missing a scheme")?;
    let tls = match scheme.to_ascii_lowercase().as_str() {
        "https" | "wss" => true,
        "http" | "ws" => false,
        other => return Err(format!("unsupported URL scheme {other:?}")),
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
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
    Ok(Url { tls, host, port })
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

fn sort_by_preference(addrs: &mut [SocketAddr], prefer: &str) {
    match prefer {
        "4" => addrs.sort_by_key(|a| !a.is_ipv4()),
        "6" => addrs.sort_by_key(|a| !a.is_ipv6()),
        _ => {}
    }
}

pub fn connect_tcp(
    host: &str,
    port: u16,
    timeout: Duration,
    prefer: &str,
) -> io::Result<TcpStream> {
    let mut addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    sort_by_preference(&mut addrs, prefer);
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("no addresses for {host}"));
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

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
            Stream::Tls(s) => s.read(buf),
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

/// Opens a TCP (and TLS for https/wss) connection with timeouts applied.
pub fn connect(url: &Url, cfg: &Config, timeout: Duration) -> io::Result<Stream> {
    let tcp = connect_tcp(&url.host, url.port, timeout, &cfg.prefer_ip_version)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    if !url.tls {
        return Ok(Stream::Plain(tcp));
    }
    let name = ServerName::try_from(url.host.clone())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let conn = ClientConnection::new(tls_client_config(cfg.ignore_unsafe_cert), name)
        .map_err(io::Error::other)?;
    let mut stream = StreamOwned::new(conn, tcp);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    Ok(Stream::Tls(Box::new(stream)))
}

fn build_agent(timeout: Duration, insecure: bool, family: IpFamily, pool: bool) -> Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .disable_verification(insecure)
        .unversioned_rustls_crypto_provider(provider())
        .build();
    let mut builder = Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .tls_config(tls)
        .ip_family(family)
        .user_agent(format!("komari-agent-rs/{}", crate::VERSION));
    if !pool {
        builder = builder.max_idle_connections(0);
    }
    builder.build().new_agent()
}

/// Client for the panel's control endpoints (honours --ignore-unsafe-cert).
pub fn control_agent(cfg: &Config) -> Agent {
    static A: OnceLock<Agent> = OnceLock::new();
    A.get_or_init(|| {
        build_agent(
            Duration::from_secs(35),
            cfg.ignore_unsafe_cert,
            IpFamily::Any,
            true,
        )
    })
    .clone()
}

/// Always-verifying client for downloads that replace the binary.
pub fn verified_agent() -> Agent {
    static A: OnceLock<Agent> = OnceLock::new();
    A.get_or_init(|| build_agent(Duration::from_secs(120), false, IpFamily::Any, false))
        .clone()
}

/// Client for HTTP ping tasks: no connection reuse, so every probe includes
/// the connection setup like the Go agent's.
pub fn ping_agent() -> Agent {
    static A: OnceLock<Agent> = OnceLock::new();
    A.get_or_init(|| build_agent(Duration::from_secs(10), false, IpFamily::Any, false))
        .clone()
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

fn lookup_public_ip(sources: &[&str], family: IpFamily, want_v4: bool) -> String {
    let agent = build_agent(Duration::from_secs(4), false, family, false);
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    for source in sources {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let Ok(mut resp) = agent.get(*source).header("User-Agent", "curl/8.0.1").call() else {
            continue;
        };
        if resp.status().as_u16() != 200 {
            continue;
        }
        let Ok(body) = resp
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_string()
        else {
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
    let v6_thread = want_v6
        .then(|| std::thread::spawn(|| lookup_public_ip(IPV6_SOURCES, IpFamily::Ipv6Only, false)));
    let v4 = if want_v4 {
        lookup_public_ip(IPV4_SOURCES, IpFamily::Ipv4Only, true)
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
        assert!(u.tls && u.host == "panel.example" && u.port == 8443);
        let u = parse_url("http://[2001:db8::1]/").unwrap();
        assert!(!u.tls && u.host == "2001:db8::1" && u.port == 80);
        assert!(parse_url("ftp://x").is_err());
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
