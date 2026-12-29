//! tmux queries and actions for the app's visual tmux panel, ported from the
//! Go agent's terminal/tmux.go.
//!
//! The app sends `{"type":"tmux","id":"7","args":[...]}` on a terminal
//! session's control channel; `tmux <args>` runs directly (no shell) and the
//! result rides back inside a meta frame, the only agent-to-browser control
//! frame besides heartbeat that the controller relays. Whoever can send
//! control frames can already type into the PTY, so this adds no privilege.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ARGS: usize = 64;
const MAX_ARG_BYTES: usize = 8 << 10;
pub const MAX_ID_BYTES: usize = 64;
/// The controller drops a connection that sends a frame over 1 MiB, and JSON
/// escaping turns one byte into up to six (control characters), so the output
/// leaves that much room.
const MAX_OUTPUT: usize = 128 << 10;
const MAX_STDERR: usize = 4 << 10;
const MAX_RUNNING: usize = 4;

/// tmux did not run: not installed, bad arguments, timed out or too busy.
const CODE_FAILED: i32 = -1;

static RUNNING: AtomicUsize = AtomicUsize::new(0);

pub struct Reply {
    pub code: i32,
    pub out: String,
    pub err: String,
}

fn failed(err: impl Into<String>) -> Reply {
    Reply {
        code: CODE_FAILED,
        out: String::new(),
        err: err.into(),
    }
}

struct Slot;

impl Slot {
    fn take() -> Option<Slot> {
        if RUNNING.fetch_add(1, Ordering::SeqCst) < MAX_RUNNING {
            return Some(Slot);
        }
        RUNNING.fetch_sub(1, Ordering::SeqCst);
        None
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Keeps the first `limit` bytes and drains the rest.
fn capture(mut reader: impl Read, limit: usize) -> String {
    let mut data = Vec::new();
    let mut buf = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let room = limit - data.len();
                data.extend_from_slice(&buf[..n.min(room)]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&data).into_owned()
}

fn capture_in_thread<R: Read + Send + 'static>(
    reader: Option<R>,
    limit: usize,
) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    if let Some(reader) = reader {
        let _ = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || {
                let _ = tx.send(capture(reader, limit));
            });
    }
    rx
}

fn may_start_server(args: &[String]) -> bool {
    args.iter()
        .any(|a| matches!(a.as_str(), "new-session" | "new" | "start-server" | "start"))
}

pub fn run(args: &[String]) -> Reply {
    if args.is_empty()
        || args.len() > MAX_ARGS
        || args
            .iter()
            .any(|a| a.len() > MAX_ARG_BYTES || a.contains('\0'))
    {
        return failed("invalid tmux arguments");
    }
    let Some(_slot) = Slot::take() else {
        return failed("too many tmux requests");
    };
    // The command-line client's working directory is where new-session and
    // new-window start by default: the home directory, not the agent's own.
    let home = std::env::var("HOME")
        .ok()
        .filter(|h| h.starts_with('/'))
        .unwrap_or_else(|| "/".to_string());
    // A command that may start the tmux server moves into a scope of its own
    // first: left in the agent's systemd service, the server would be killed
    // with the agent's next restart (see scope.rs).
    let prelude = if may_start_server(args) {
        crate::scope::prelude()
    } else {
        String::new()
    };
    let mut cmd = if prelude.is_empty() {
        Command::new("tmux")
    } else {
        if crate::terminal::look_path("tmux").is_none() {
            return failed("tmux: not found");
        }
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(prelude + r#"exec "$@""#)
            .args(["komari-scope", "tmux"]);
        cmd
    };
    let mut child = match cmd
        .args(args)
        // An agent started by hand inside a tmux pane would aim at that pane.
        .env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .current_dir(home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return failed("tmux: not found"),
        Err(e) => return failed(format!("tmux: {e}")),
    };
    let out = capture_in_thread(child.stdout.take(), MAX_OUTPUT);
    let err = capture_in_thread(child.stderr.take(), MAX_STDERR);

    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    // The pipes close with the process; the wait only guards against a
    // stray descendant that kept them open.
    let grace = Duration::from_secs(1);
    let out = out.recv_timeout(grace).unwrap_or_default();
    let err = err.recv_timeout(grace).unwrap_or_default();
    let err = err.trim().to_string();
    match status {
        None => failed("tmux timed out"),
        Some(status) => match status.code() {
            Some(code) => Reply { code, out, err },
            None => Reply {
                code: CODE_FAILED,
                out,
                err: if err.is_empty() {
                    status.to_string()
                } else {
                    err
                },
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// The controller's limit on one frame is 1 MiB: however much of the
    /// output needs escaping, the reply stays under it.
    #[test]
    fn reply_fits_controller_frame() {
        let fill = |n: usize| "\u{1}".repeat(n);
        let frame = serde_json::json!({"type": "meta", "meta": {
            "cwd": "d".repeat(4096), "cmdline": "c".repeat(4096), "tty": "/dev/pts/0", "tmux_rpc": true,
            "tmux": {"id": fill(MAX_ID_BYTES), "code": 0, "out": fill(MAX_OUTPUT), "err": fill(MAX_STDERR)},
        }})
        .to_string();
        assert!(frame.len() < 1 << 20, "{} bytes", frame.len());
    }

    #[test]
    fn rejects_bad_arguments() {
        assert_eq!(run(&[]).code, CODE_FAILED);
        assert_eq!(run(&args(&["list-sessions\0"])).code, CODE_FAILED);
        assert_eq!(run(&vec![String::new(); MAX_ARGS + 1]).code, CODE_FAILED);
    }

    #[test]
    fn commands_that_may_start_the_server() {
        for list in [
            &["new-session", "-d", "-s", "x"][..],
            &["-u", "new", "-A"],
            &["start-server"],
        ] {
            assert!(may_start_server(&args(list)), "{list:?}");
        }
        for list in [
            &["list-sessions"][..],
            &["new-window", "-t", "$0:"],
            &["kill-session", "-t", "$1"],
        ] {
            assert!(!may_start_server(&args(list)), "{list:?}");
        }
    }

    #[test]
    fn private_server() {
        if Command::new("tmux").arg("-V").output().is_err() {
            return;
        }
        let socket = format!("komari-agent-rs-test-{}", std::process::id());
        let with = |rest: &[&str]| {
            let mut all = args(&["-L", &socket, "-f", "/dev/null"]);
            all.extend(args(rest));
            run(&all)
        };
        let none = with(&["list-sessions"]);
        assert!(none.code != 0 && !none.err.is_empty());
        assert_eq!(
            with(&["new-session", "-d", "-s", "main", "-x", "80", "-y", "24"]).code,
            0
        );
        let list = with(&[
            "-u",
            "list-sessions",
            "-F",
            "S\t#{session_name}",
            ";",
            "list-windows",
            "-a",
            "-F",
            "W\t#{window_index}",
        ]);
        with(&["kill-server"]);
        assert_eq!(list.code, 0);
        assert!(list.out.contains("S\tmain\n") && list.out.contains("W\t0\n"));
    }
}
