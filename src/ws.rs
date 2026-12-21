//! WebSocket helpers shared by the panel connection and terminal sessions:
//! dialing with handshake status, a wake pipe and readiness polling.

use crate::config::Config;
use crate::netio;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;
use tungstenite::WebSocket;
use tungstenite::client::IntoClientRequest;
use tungstenite::handshake::HandshakeError;
use tungstenite::protocol::WebSocketConfig;

pub type Ws = WebSocket<netio::Stream>;

pub struct DialError {
    pub status: Option<u16>,
    pub message: String,
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// http(s):// to ws(s)://.
pub fn to_ws(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => format!("wss://{rest}"),
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => format!("ws://{rest}"),
        _ => url.to_string(),
    }
}

pub fn connect(cfg: &Config, url: &str) -> Result<Ws, DialError> {
    let err = |message: String| DialError {
        status: None,
        message,
    };
    let parsed = netio::parse_url(url).map_err(err)?;
    let stream =
        netio::connect(&parsed, cfg, Duration::from_secs(15)).map_err(|e| err(e.to_string()))?;
    let request = url.into_client_request().map_err(|e| err(e.to_string()))?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(16 << 20))
        .max_frame_size(Some(16 << 20));
    match tungstenite::client::client_with_config(request, stream, Some(config)) {
        Ok((ws, _)) => Ok(ws),
        Err(HandshakeError::Failure(tungstenite::Error::Http(resp))) => Err(DialError {
            status: Some(resp.status().as_u16()),
            message: format!("websocket: bad handshake (status code: {})", resp.status()),
        }),
        Err(HandshakeError::Failure(e)) => Err(err(e.to_string())),
        Err(HandshakeError::Interrupted(_)) => Err(err("WebSocket handshake timed out".into())),
    }
}

/// Read timeouts (and signals interrupting a timed read) are not failures.
pub fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

/// A self-pipe that wakes a thread blocked in [`poll`].
pub struct Waker {
    read: OwnedFd,
    write: OwnedFd,
}

impl Waker {
    pub fn new() -> std::io::Result<Waker> {
        let mut fds = [0; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe {
            Waker {
                read: OwnedFd::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
            }
        })
    }

    pub fn wake(&self) {
        let _ = unsafe { libc::write(self.write.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
    }

    pub fn drain(&self) {
        let mut buf = [0u8; 64];
        while unsafe { libc::read(self.read.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) } > 0 {
        }
    }

    pub fn fd(&self) -> RawFd {
        self.read.as_raw_fd()
    }
}

/// Waits until one of the descriptors is readable; returns which ones.
pub fn poll(fds: &[RawFd], timeout: Duration) -> Vec<bool> {
    let mut pfds: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    let n = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, ms) };
    if n <= 0 {
        return vec![false; fds.len()];
    }
    pfds.iter().map(|p| p.revents != 0).collect()
}
