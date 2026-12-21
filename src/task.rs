//! Remote command execution (agent.exec), ported from the Go agent: the
//! command runs through `sh -s`, each stream keeps at most 1 MiB while the
//! rest is drained, stderr follows stdout.

use crate::config::Config;
use serde_json::json;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

const MAX_OUTPUT: usize = 1 << 20;
const TRUNCATED: &str = "\n[Komari: output truncated at 1 MiB; redirect large output to a file.]\n";

pub fn run(cfg: &Config, task_id: String, command: String) {
    if task_id.is_empty() {
        return;
    }
    let (result, exit_code) = if command.trim().is_empty() {
        ("No command provided".to_string(), 0)
    } else if cfg.disable_web_ssh {
        ("Remote control is disabled.".to_string(), -1)
    } else {
        log!("Executing task {task_id} ({} command bytes)", command.len());
        run_command(&command)
    };
    let payload = crate::agent::notification(
        "agent.taskResult",
        json!({"task_id": task_id, "result": result, "exit_code": exit_code, "finished_at": crate::timefmt::rfc3339_now()}),
    );
    if let Err(e) = crate::agent::post_v2(cfg, &payload, crate::agent::CONTROL_TIMEOUT) {
        log!("Failed to upload task result: {e}");
    }
}

fn capture(mut reader: impl Read) -> (Vec<u8>, bool) {
    let mut data = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 32 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let room = MAX_OUTPUT - data.len();
                if n > room {
                    truncated = true;
                    data.extend_from_slice(&buf[..room]);
                } else {
                    data.extend_from_slice(&buf[..n]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (data, truncated)
}

fn render((data, truncated): (Vec<u8>, bool)) -> String {
    let mut s = String::from_utf8_lossy(&data).into_owned();
    if truncated {
        s.push_str(TRUNCATED);
    }
    s
}

fn append_error(result: String, err: &str) -> String {
    if result.is_empty() {
        err.to_string()
    } else {
        format!("{result}\n{err}")
    }
}

pub fn run_command(command: &str) -> (String, i32) {
    let mut child = match Command::new("sh")
        .arg("-s")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => return (format!("exec: \"sh\": {e}"), -1),
    };
    let stdin = child.stdin.take();
    let script = command.as_bytes().to_vec();
    let writer = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || {
            if let Some(mut stdin) = stdin {
                let _ = stdin.write_all(&script);
            }
        });
    let stderr = child.stderr.take();
    let err_reader = std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || stderr.map(capture).unwrap_or_default());
    let out = child.stdout.take().map(capture).unwrap_or_default();
    let err = err_reader
        .ok()
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if let Ok(h) = writer {
        let _ = h.join();
    }
    let status = child.wait();
    let has_err = !err.0.is_empty();
    let mut result = render(out);
    if has_err {
        result = append_error(result, &render(err));
    }
    let mut result = result.replace("\r\n", "\n");
    let code = match status {
        Ok(status) => status.code().unwrap_or(-1),
        Err(e) => {
            result = append_error(result, &e.to_string());
            -1
        }
    };
    (result, code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_and_exit_code() {
        let (out, code) = run_command("echo hi; echo oops >&2; printf 'a\\r\\nb'; exit 3");
        assert_eq!(code, 3);
        assert_eq!(out, "hi\na\nb\noops\n");
    }

    #[test]
    fn truncation() {
        let (out, code) = run_command("head -c 1100000 /dev/zero | tr '\\0' x");
        assert_eq!(code, 0);
        assert!(out.ends_with(TRUNCATED));
        assert_eq!(out.len(), MAX_OUTPUT + TRUNCATED.len());
    }
}
