//! Host name resolution with the Go agent's --custom-dns semantics: /etc/hosts
//! first, then the custom server (falling back to a built-in list when it
//! cannot be reached). Without --custom-dns the system resolver is used.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::OnceLock;
use std::time::Duration;

const FALLBACK_SERVERS: &[&str] = &[
    "[2606:4700:4700::1111]:53",
    "[2606:4700:4700::1001]:53",
    "[2001:4860:4860::8888]:53",
    "[2001:4860:4860::8844]:53",
    "114.114.114.114:53",
    "1.1.1.1:53",
    "8.8.8.8:53",
    "8.8.4.4:53",
    "223.5.5.5:53",
    "119.29.29.29:53",
];
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const ATTEMPTS: usize = 2;

static CUSTOM: OnceLock<String> = OnceLock::new();

/// Normalises the --custom-dns value to host:port like the Go agent.
pub fn normalize_server(s: &str) -> String {
    let s = s.trim();
    if (s.starts_with('[') && s.contains("]:")) || (s.matches(':').count() == 1 && !s.contains(']'))
    {
        return s.to_string();
    }
    if s.matches(':').count() >= 2 && !s.contains(']') {
        return format!("[{s}]:53");
    }
    if !s.contains(':') {
        return format!("{s}:53");
    }
    s.to_string()
}

pub fn set_custom_server(server: &str) {
    if !server.trim().is_empty() {
        let _ = CUSTOM.set(normalize_server(server));
    }
}

pub fn custom_server() -> Option<&'static str> {
    CUSTOM.get().map(String::as_str)
}

/// Resolves a host to IP addresses (literals are returned as is).
pub fn lookup(host: &str) -> std::io::Result<Vec<IpAddr>> {
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let Some(server) = custom_server() else {
        let addrs: Vec<IpAddr> = (host, 0).to_socket_addrs()?.map(|a| a.ip()).collect();
        return if addrs.is_empty() {
            Err(not_found(host))
        } else {
            Ok(addrs)
        };
    };
    if let Some(ips) = hosts_file(host) {
        return Ok(ips);
    }
    let mut last = not_found(host);
    let mut servers = vec![server.to_string()];
    servers.extend(
        FALLBACK_SERVERS
            .iter()
            .filter(|s| **s != server)
            .map(|s| s.to_string()),
    );
    for (i, server) in servers.iter().enumerate() {
        let Some(addr) = server_addr(server) else {
            continue;
        };
        match query_both(addr, host) {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => return Err(not_found(host)),
            // Like the Go resolver, only an unreachable server moves on to the
            // fallback list; an answer without addresses is final.
            Err(e) => {
                if i == 0 {
                    log!("Custom DNS server {server} is unreachable, trying fallback servers");
                }
                last = e;
            }
        }
    }
    Err(last)
}

fn not_found(host: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("lookup {host}: no such host"),
    )
}

fn server_addr(server: &str) -> Option<SocketAddr> {
    server
        .parse()
        .ok()
        .or_else(|| server.to_socket_addrs().ok()?.next())
}

fn hosts_file(host: &str) -> Option<Vec<IpAddr>> {
    let text = std::fs::read_to_string("/etc/hosts").ok()?;
    let mut ips = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        let Some(ip) = fields
            .next()
            .and_then(|f| f.split('%').next()?.parse::<IpAddr>().ok())
        else {
            continue;
        };
        if fields.any(|name| name.eq_ignore_ascii_case(host)) {
            ips.push(ip);
        }
    }
    (!ips.is_empty()).then_some(ips)
}

/// Queries A and AAAA; an error means the server could not be used at all.
fn query_both(server: SocketAddr, host: &str) -> std::io::Result<Vec<IpAddr>> {
    let v6 = {
        let host = host.to_string();
        std::thread::spawn(move || query(server, &host, 28))
    };
    let v4 = query(server, host, 1);
    let v6 = v6
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("resolver thread failed")));
    match (v4, v6) {
        (Err(e), Err(_)) => Err(e),
        (a, b) => {
            let mut ips = a.unwrap_or_default();
            ips.extend(b.unwrap_or_default());
            Ok(ips)
        }
    }
}

fn build_query(id: u16, host: &str, qtype: u16) -> Vec<u8> {
    let mut msg = Vec::with_capacity(32 + host.len());
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, 1 question
    for label in host.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        msg.push(bytes.len().min(63) as u8);
        msg.extend_from_slice(&bytes[..bytes.len().min(63)]);
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg
}

fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(pos + 2);
        }
        pos += 1 + len;
    }
}

/// Parses a response; Err(true) means truncated (retry over TCP).
fn parse_response(msg: &[u8], id: u16, qtype: u16) -> Result<Vec<IpAddr>, bool> {
    if msg.len() < 12 || u16::from_be_bytes([msg[0], msg[1]]) != id || msg[2] & 0x80 == 0 {
        return Err(false);
    }
    if msg[2] & 0x02 != 0 {
        return Err(true);
    }
    let rcode = msg[3] & 0x0f;
    if rcode != 0 && rcode != 3 {
        return Err(false);
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(msg, pos).ok_or(false)? + 4;
    }
    let mut ips = Vec::new();
    for _ in 0..an {
        pos = skip_name(msg, pos).ok_or(false)?;
        let rr = msg.get(pos..pos + 10).ok_or(false)?;
        let rtype = u16::from_be_bytes([rr[0], rr[1]]);
        let rdlen = u16::from_be_bytes([rr[8], rr[9]]) as usize;
        let data = msg.get(pos + 10..pos + 10 + rdlen).ok_or(false)?;
        if rtype == qtype && qtype == 1 && rdlen == 4 {
            ips.push(IpAddr::from([data[0], data[1], data[2], data[3]]));
        } else if rtype == qtype && qtype == 28 && rdlen == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(data);
            ips.push(IpAddr::from(b));
        }
        pos += 10 + rdlen;
    }
    Ok(ips)
}

fn query(server: SocketAddr, host: &str, qtype: u16) -> std::io::Result<Vec<IpAddr>> {
    let id = (crate::timefmt::unix_nanos() as u16) ^ qtype;
    let msg = build_query(id, host, qtype);
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .unwrap();
    let socket = UdpSocket::bind(bind)?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(QUERY_TIMEOUT))?;
    let mut buf = [0u8; 1500];
    let mut last = std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS query timed out");
    for _ in 0..ATTEMPTS {
        socket.send(&msg)?;
        loop {
            match socket.recv(&mut buf) {
                Ok(n) => match parse_response(&buf[..n], id, qtype) {
                    Ok(ips) => return Ok(ips),
                    Err(true) => return query_tcp(server, &msg, id, qtype),
                    Err(false) => continue,
                },
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    last = e;
                    break;
                }
            }
        }
    }
    Err(last)
}

fn query_tcp(server: SocketAddr, msg: &[u8], id: u16, qtype: u16) -> std::io::Result<Vec<IpAddr>> {
    let mut stream = TcpStream::connect_timeout(&server, QUERY_TIMEOUT)?;
    stream.set_read_timeout(Some(QUERY_TIMEOUT))?;
    stream.set_write_timeout(Some(QUERY_TIMEOUT))?;
    let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(msg);
    stream.write_all(&framed)?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut resp)?;
    parse_response(&resp, id, qtype).map_err(|_| std::io::Error::other("bad DNS response"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize() {
        assert_eq!(normalize_server("1.1.1.1"), "1.1.1.1:53");
        assert_eq!(normalize_server("1.1.1.1:5353"), "1.1.1.1:5353");
        assert_eq!(normalize_server("2606:4700::1111"), "[2606:4700::1111]:53");
        assert_eq!(normalize_server("[::1]:53"), "[::1]:53");
    }

    #[test]
    fn parse() {
        let q = build_query(7, "a.b", 1);
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1; // one answer
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert_eq!(
            parse_response(&r, 7, 1),
            Ok(vec!["1.2.3.4".parse().unwrap()])
        );
        assert_eq!(parse_response(&r, 8, 1), Err(false));
    }
}
