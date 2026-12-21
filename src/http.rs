//! A small blocking HTTP/1.1 client on top of netio: custom DNS, proxies,
//! TLS options, timeouts, redirects for GET, chunked and length-delimited
//! bodies, streaming request bodies and cancellable responses.

use crate::netio::{self, Opts, Stream, Url, Via};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 64 * 1024;

pub enum Body<'a> {
    Empty,
    Bytes(&'a [u8]),
    Reader(&'a mut dyn Read, u64),
}

pub struct Request<'a> {
    method: &'static str,
    url: String,
    headers: Vec<(String, String)>,
    body: Body<'a>,
    max_redirects: u8,
    total: Option<Duration>,
    idle: Option<Duration>,
}

impl<'a> Request<'a> {
    pub fn new(method: &'static str, url: impl Into<String>) -> Self {
        Request {
            method,
            url: url.into(),
            headers: Vec::new(),
            body: Body::Empty,
            max_redirects: if method == "GET" { 10 } else { 0 },
            total: None,
            idle: None,
        }
    }

    pub fn get(url: impl Into<String>) -> Self {
        Self::new("GET", url)
    }

    pub fn post(url: impl Into<String>) -> Self {
        Self::new("POST", url)
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    pub fn body(mut self, body: &'a [u8]) -> Self {
        self.body = Body::Bytes(body);
        self
    }

    pub fn reader(mut self, reader: &'a mut dyn Read, len: u64) -> Self {
        self.body = Body::Reader(reader, len);
        self
    }

    /// Overall deadline (defaults to the connection timeout).
    pub fn total(mut self, d: Duration) -> Self {
        self.total = Some(d);
        self
    }

    /// Per read/write inactivity limit (defaults to the connection timeout).
    pub fn idle(mut self, d: Duration) -> Self {
        self.idle = Some(d);
        self
    }

    fn has_header(&self, name: &str) -> bool {
        self.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    pub fn send(mut self, opts: &Opts) -> io::Result<Response> {
        let deadline = Instant::now() + self.total.unwrap_or(opts.timeout);
        let idle = self.idle.unwrap_or(opts.timeout);
        let mut url = netio::parse_url(&self.url).map_err(invalid)?;
        let mut redirects = self.max_redirects;
        loop {
            let conn_opts = Opts {
                timeout: opts.timeout.min(remaining(deadline)?),
                ..opts.clone()
            };
            let (stream, via) = netio::open(&url, &conn_opts)?;
            let mut conn = Conn {
                stream,
                buf: vec![0; 16 * 1024],
                start: 0,
                end: 0,
                deadline,
                idle,
            };
            self.write_request(&mut conn, &url, &via)?;
            let mut resp = loop {
                let resp = read_head(conn, &url, deadline, idle, self.method == "HEAD")?;
                if (100..200).contains(&resp.status) && resp.status != 101 {
                    conn = resp.conn;
                    continue;
                }
                break resp;
            };
            let redirect = matches!(resp.status, 301 | 302 | 303 | 307 | 308)
                && redirects > 0
                && matches!(self.body, Body::Empty)
                && matches!(self.method, "GET" | "HEAD");
            if redirect {
                if let Some(location) = resp.header("location").map(str::to_string) {
                    redirects -= 1;
                    url = url.join(&location).map_err(invalid)?;
                    resp.mode = Mode::Done;
                    continue;
                }
            }
            return Ok(resp);
        }
    }

    fn write_request(&mut self, conn: &mut Conn, url: &Url, via: &Via) -> io::Result<()> {
        let target = match via {
            Via::Direct => url.target.clone(),
            Via::HttpProxy(_) => url.to_string(),
        };
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            self.method,
            target,
            url.authority()
        );
        if !self.has_header("user-agent") {
            head.push_str(&format!(
                "User-Agent: komari-agent-rs/{}\r\n",
                crate::VERSION
            ));
        }
        head.push_str("Connection: close\r\n");
        match &self.body {
            Body::Bytes(b) => head.push_str(&format!("Content-Length: {}\r\n", b.len())),
            Body::Reader(_, len) => head.push_str(&format!("Content-Length: {len}\r\n")),
            Body::Empty if matches!(self.method, "POST" | "PUT" | "PATCH") => {
                head.push_str("Content-Length: 0\r\n")
            }
            Body::Empty => {}
        }
        if let Via::HttpProxy(Some(auth)) = via {
            head.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        for (k, v) in &self.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        conn.write_all(head.as_bytes())?;
        match &mut self.body {
            Body::Empty => {}
            Body::Bytes(b) => conn.write_all(b)?,
            Body::Reader(reader, len) => {
                let mut left = *len;
                let mut buf = vec![0u8; 256 * 1024];
                while left > 0 {
                    let want = buf.len().min(left as usize);
                    let n = reader.read(&mut buf[..want])?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "request body ended early",
                        ));
                    }
                    conn.write_all(&buf[..n])?;
                    left -= n as u64;
                }
            }
        }
        conn.flush()
    }
}

fn invalid(e: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(io::Error::new(io::ErrorKind::TimedOut, "request timed out"))
    } else {
        Ok(left)
    }
}

struct Conn {
    stream: Stream,
    buf: Vec<u8>,
    start: usize,
    end: usize,
    deadline: Instant,
    idle: Duration,
}

impl Conn {
    fn limit(&self) -> io::Result<Duration> {
        Ok(remaining(self.deadline)?.min(self.idle))
    }

    fn fill(&mut self) -> io::Result<usize> {
        if self.start > 0 {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        if self.end == self.buf.len() {
            self.buf.resize(self.buf.len() * 2, 0);
        }
        self.stream.tcp().set_read_timeout(Some(self.limit()?))?;
        loop {
            match self.stream.read(&mut self.buf[self.end..]) {
                Ok(n) => {
                    self.end += n;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "read timed out"));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn read_line(&mut self) -> io::Result<String> {
        loop {
            if let Some(i) = self.buf[self.start..self.end]
                .iter()
                .position(|&b| b == b'\n')
            {
                let line = String::from_utf8_lossy(&self.buf[self.start..self.start + i])
                    .trim_end_matches('\r')
                    .to_string();
                self.start += i + 1;
                return Ok(line);
            }
            if self.end - self.start > 8192 {
                return Err(io::Error::other("HTTP line too long"));
            }
            if self.fill()? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed",
                ));
            }
        }
    }

    fn read_some(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.start == self.end && self.fill()? == 0 {
            return Ok(0);
        }
        let n = out.len().min(self.end - self.start);
        out[..n].copy_from_slice(&self.buf[self.start..self.start + n]);
        self.start += n;
        Ok(n)
    }
}

impl Write for Conn {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream.tcp().set_write_timeout(Some(self.limit()?))?;
        self.stream.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

enum Mode {
    Done,
    Length(u64),
    Chunked(u64),
    ChunkStart,
    Eof,
}

pub struct Response {
    pub status: u16,
    /// Status code and reason phrase, e.g. "404 Not Found".
    pub status_text: String,
    headers: Vec<(String, String)>,
    conn: Conn,
    mode: Mode,
}

fn read_head(
    mut conn: Conn,
    url: &Url,
    deadline: Instant,
    idle: Duration,
    head_only: bool,
) -> io::Result<Response> {
    let _ = (deadline, idle);
    let status_line = conn.read_line()?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(io::Error::other(format!(
            "malformed HTTP response {:?}",
            status_line.chars().take(60).collect::<String>()
        )));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::other("malformed HTTP status"))?;
    let status_text = format!("{status} {}", parts.next().unwrap_or("").trim())
        .trim_end()
        .to_string();
    let mut headers = Vec::new();
    let mut size = 0;
    loop {
        let line = conn.read_line()?;
        size += line.len();
        if size > MAX_HEAD {
            return Err(io::Error::other("HTTP response header too large"));
        }
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let get = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let mode = if head_only || (100..200).contains(&status) || status == 204 || status == 304 {
        Mode::Done
    } else if get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        Mode::ChunkStart
    } else if let Some(len) = get("content-length").and_then(|v| v.parse::<u64>().ok()) {
        if len == 0 {
            Mode::Done
        } else {
            Mode::Length(len)
        }
    } else {
        Mode::Eof
    };
    let _ = url;
    Ok(Response {
        status,
        status_text,
        headers,
        conn,
        mode,
    })
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn content_length(&self) -> Option<u64> {
        if self.header("transfer-encoding").is_some() {
            return None;
        }
        self.header("content-length").and_then(|v| v.parse().ok())
    }

    /// A handle whose shutdown() aborts a blocked body read.
    pub fn canceller(&self) -> Option<TcpStream> {
        self.conn.stream.tcp().try_clone().ok()
    }

    pub fn into_vec(mut self, limit: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = self.read(&mut buf)?;
            if n == 0 {
                return Ok(out);
            }
            if out.len() + n > limit {
                return Err(io::Error::other(format!(
                    "response body exceeds {limit} bytes"
                )));
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    pub fn into_string(self, limit: usize) -> io::Result<String> {
        self.into_vec(limit)
            .map(|v| String::from_utf8_lossy(&v).into_owned())
    }
}

impl Read for Response {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match self.mode {
                Mode::Done => return Ok(0),
                Mode::Eof => return self.conn.read_some(out),
                Mode::Length(left) => {
                    let want = out.len().min(left as usize);
                    let n = self.conn.read_some(&mut out[..want])?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "response body ended early",
                        ));
                    }
                    self.mode = if left - n as u64 == 0 {
                        Mode::Done
                    } else {
                        Mode::Length(left - n as u64)
                    };
                    return Ok(n);
                }
                Mode::ChunkStart => {
                    let line = self.conn.read_line()?;
                    let size = line.split(';').next().unwrap_or("").trim();
                    let size = u64::from_str_radix(size, 16)
                        .map_err(|_| io::Error::other("bad chunk size"))?;
                    if size == 0 {
                        while !self.conn.read_line()?.is_empty() {}
                        self.mode = Mode::Done;
                        return Ok(0);
                    }
                    self.mode = Mode::Chunked(size);
                }
                Mode::Chunked(left) => {
                    let want = out.len().min(left as usize);
                    let n = self.conn.read_some(&mut out[..want])?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunked body ended early",
                        ));
                    }
                    if left - n as u64 == 0 {
                        self.conn.read_line()?;
                        self.mode = Mode::ChunkStart;
                    } else {
                        self.mode = Mode::Chunked(left - n as u64);
                    }
                    return Ok(n);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn serve(response: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(response);
            }
        });
        format!("http://{addr}/x")
    }

    fn opts() -> Opts {
        Opts {
            proxy: false,
            custom_dns: false,
            ..Opts::verified(Duration::from_secs(5))
        }
    }

    #[test]
    fn length_body() {
        let url = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        let resp = Request::get(url).send(&opts()).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.into_string(100).unwrap(), "hello");
    }

    #[test]
    fn chunked_body() {
        let url = serve(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n");
        let resp = Request::get(url).send(&opts()).unwrap();
        assert_eq!(resp.into_string(100).unwrap(), "abcde");
    }

    #[test]
    fn eof_body_and_limit() {
        let url = serve(b"HTTP/1.0 404 Not Found\r\n\r\n0123456789");
        let resp = Request::get(url).send(&opts()).unwrap();
        assert_eq!(resp.status, 404);
        assert!(resp.into_vec(5).is_err());
    }
}
