//! ICMP, TCP and HTTP latency probes with the Go agent's retry rules.

use crate::config::Config;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(3);
const HIGH_LATENCY_MS: u64 = 1000;
const TCP_RETRANSMIT_DROP_MS: u64 = 800;
const HIGH_LATENCY_RETRIES: usize = 3;

static SEQ: AtomicU16 = AtomicU16::new(1);

pub fn run_task(
    cfg: &'static Config,
    task_id: u64,
    kind: String,
    target: String,
    ws: Option<Sender<String>>,
) {
    if task_id == 0 {
        log!("Invalid task ID: 0");
        return;
    }
    let measure = || -> Result<u64, String> {
        match kind.as_str() {
            "icmp" => icmp(&target),
            "tcp" => tcp(&target),
            "http" => http(&target),
            _ => Err("unsupported ping type".into()),
        }
    };
    let result = (|| {
        let first = measure()?;
        if first <= HIGH_LATENCY_MS {
            return Ok(first);
        }
        for attempt in 0..HIGH_LATENCY_RETRIES {
            let second = measure()?;
            if second <= HIGH_LATENCY_MS {
                if kind == "tcp" && first.saturating_sub(second) > TCP_RETRANSMIT_DROP_MS {
                    return Err("suspicious retransmission detected in tcp handshake".to_string());
                }
                return Ok(second);
            }
            if attempt == HIGH_LATENCY_RETRIES - 1 {
                return Err("latency remains high after retries".to_string());
            }
        }
        Ok(first)
    })();
    let value = match result {
        Ok(ms) => ms as i64,
        Err(e) => {
            log!("Ping task {task_id} failed: {e}");
            -1
        }
    };
    crate::agent::send_ping_result(cfg, ws, task_id, &kind, value);
}

/// net.SplitHostPort semantics: "[v6]:port", "host:port"; None without a port.
fn split_host_port(s: &str) -> Option<(String, String)> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let port = rest[end + 1..].strip_prefix(':')?;
        return Some((rest[..end].to_string(), port.to_string()));
    }
    let (host, port) = s.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    Some((host.to_string(), port.to_string()))
}

fn resolve(host: &str) -> Result<IpAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    (host, 0)
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .map(|a| a.ip())
        .ok_or_else(|| "failed to resolve target".to_string())
}

fn icmp(target: &str) -> Result<u64, String> {
    let host = split_host_port(target)
        .map(|(h, _)| h)
        .unwrap_or_else(|| target.to_string());
    let ip = resolve(host.trim_matches(|c| c == '[' || c == ']'))?;
    icmp_echo(ip, TIMEOUT).map(|rtt| rtt.as_millis() as u64)
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum += word as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmp_echo(ip: IpAddr, timeout: Duration) -> Result<Duration, String> {
    let (domain, protocol, request, reply) = match ip {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4, 8u8, 0u8),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6, 128u8, 129u8),
    };
    // Raw sockets need root/CAP_NET_RAW; datagram ICMP sockets work for users
    // in net.ipv4.ping_group_range.
    let (socket, raw) = match Socket::new(domain, Type::RAW, Some(protocol)) {
        Ok(s) => (s, true),
        Err(_) => (
            Socket::new(domain, Type::DGRAM, Some(protocol))
                .map_err(|e| format!("cannot open ICMP socket: {e}"))?,
            false,
        ),
    };
    let ident = (std::process::id() as u16) ^ 0x4b4d;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut packet = [0u8; 40];
    packet[0] = request;
    packet[4..6].copy_from_slice(&ident.to_be_bytes());
    packet[6..8].copy_from_slice(&seq.to_be_bytes());
    for (i, b) in packet[8..].iter_mut().enumerate() {
        *b = b'K' + (i % 16) as u8;
    }
    if ip.is_ipv4() {
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    let dest = SockAddr::from(SocketAddr::new(ip, 0));
    let start = Instant::now();
    socket.send_to(&packet, &dest).map_err(|e| e.to_string())?;
    let deadline = start + timeout;
    let mut buf = [MaybeUninit::<u8>::uninit(); 1500];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("no packets received".into());
        }
        socket
            .set_read_timeout(Some(deadline - now))
            .map_err(|e| e.to_string())?;
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err("no packets received".into());
            }
            Err(e) => return Err(e.to_string()),
        };
        let data: Vec<u8> = buf[..n]
            .iter()
            .map(|b| unsafe { b.assume_init() })
            .collect();
        let icmp = if raw && ip.is_ipv4() {
            let ihl = ((data.first().copied().unwrap_or(0) & 0x0f) as usize) * 4;
            if data.len() < ihl + 8 {
                continue;
            }
            &data[ihl..]
        } else {
            &data[..]
        };
        if icmp.len() < 8 || icmp[0] != reply {
            continue;
        }
        if from.as_socket().map(|s| s.ip()) != Some(ip) {
            continue;
        }
        let reply_id = u16::from_be_bytes([icmp[4], icmp[5]]);
        let reply_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
        if reply_seq != seq || (raw && reply_id != ident) {
            continue;
        }
        return Ok(start.elapsed());
    }
}

fn tcp(target: &str) -> Result<u64, String> {
    let (host, port) =
        split_host_port(target).unwrap_or_else(|| (target.to_string(), "80".to_string()));
    let ip = resolve(host.trim_matches(|c| c == '[' || c == ']'))?;
    let port: u16 = port.parse().map_err(|_| format!("invalid port {port:?}"))?;
    let start = Instant::now();
    TcpStream::connect_timeout(&SocketAddr::new(ip, port), TIMEOUT).map_err(|e| e.to_string())?;
    Ok(start.elapsed().as_millis() as u64)
}

fn http(target: &str) -> Result<u64, String> {
    let mut url = target.to_string();
    if url.contains(':') && !url.contains('[') {
        if let Ok(IpAddr::V6(_)) = url.parse::<IpAddr>() {
            url = format!("[{url}]");
        }
    }
    if !url.starts_with("http://") && !url.starts_with("https://") {
        url = format!("http://{url}");
    }
    // Like the Go agent: no proxy, system resolver, certificate checks on.
    let opts = crate::netio::Opts {
        proxy: false,
        custom_dns: false,
        ..crate::netio::Opts::verified(TIMEOUT)
    };
    let start = Instant::now();
    let resp = crate::http::Request::get(url)
        .total(TIMEOUT)
        .send(&opts)
        .map_err(|e| e.to_string())?;
    let latency = start.elapsed().as_millis() as u64;
    if (200..400).contains(&resp.status) {
        Ok(latency)
    } else {
        Err("http status not ok".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port() {
        assert_eq!(
            split_host_port("a.b:443"),
            Some(("a.b".into(), "443".into()))
        );
        assert_eq!(
            split_host_port("[::1]:80"),
            Some(("::1".into(), "80".into()))
        );
        assert_eq!(split_host_port("::1"), None);
        assert_eq!(split_host_port("a.b"), None);
    }

    #[test]
    fn icmp_checksum() {
        // Echo request with id 0, seq 0 and no payload.
        assert_eq!(checksum(&[8, 0, 0, 0, 0, 0, 0, 0]), 0xf7ff);
    }

    #[test]
    fn tcp_localhost_refused_or_ok() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(tcp(&format!("127.0.0.1:{port}")).is_ok());
    }
}
