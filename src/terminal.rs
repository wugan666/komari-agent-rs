//! Web terminal sessions, ported from the Go agent's terminal package.
//!
//! One WebSocket carries PTY output and input as binary frames and control
//! messages (heartbeat/resize/ready/input/terminate/abort/meta) as text
//! frames. A PTY outlives its WebSocket for a retention window so the panel
//! can reattach with the same request id.

use crate::config::Config;
use crate::netio;
use crate::ws::{self, Waker, Ws};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread::sleep;
use std::time::{Duration, Instant};
use tungstenite::Message;

const DEFAULT_RETENTION: Duration = Duration::from_secs(30 * 60);
const DEFAULT_RETRY_WINDOW: Duration = Duration::from_secs(30 * 60);
const PING_INTERVAL: Duration = Duration::from_secs(30);
const READ_WAIT: Duration = Duration::from_secs(75);
const WRITE_WAIT: Duration = Duration::from_secs(10);
const META_INTERVAL: Duration = Duration::from_millis(1500);
const TERMINATE: &str = r#"{"type":"terminate"}"#;
const MOTD_PRELUDE: &str = r#"for f in /etc/update-motd.d/*; do [ -e "$f" ] && [ -x "$f" ] && "$f"; done; [ -r /etc/motd ] && cat /etc/motd; exec "$@""#;

const BASH_SCRIPT: &str = include_str!("../scripts/shellIntegration-bash.sh");
const ZSHENV_SCRIPT: &str = include_str!("../scripts/zsh/zshenv");
const ZSHRC_SCRIPT: &str = include_str!("../scripts/zsh/zshrc");
const FISH_SCRIPT: &str = include_str!("../scripts/shellIntegration-fish.fish");
const PWSH_SCRIPT: &str = include_str!("../scripts/shellIntegration-pwsh.ps1");

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- meta

#[derive(Clone, Default, PartialEq, Debug)]
struct Meta {
    pid: i32,
    shell: String,
    cmdline: String,
    fg_pid: i32,
    fg_process: String,
    cwd: String,
    shell_integration: bool,
    /// PTY slave path: lets the app find its own client in `tmux list-clients`.
    tty: String,
}

impl Meta {
    fn to_json(&self) -> Value {
        let mut m = Map::new();
        if self.pid != 0 {
            m.insert("pid".into(), self.pid.into());
        }
        for (k, v) in [("shell", &self.shell), ("cmdline", &self.cmdline)] {
            if !v.is_empty() {
                m.insert(k.into(), v.clone().into());
            }
        }
        if self.fg_pid != 0 {
            m.insert("fg_pid".into(), self.fg_pid.into());
        }
        for (k, v) in [("fg_process", &self.fg_process), ("cwd", &self.cwd)] {
            if !v.is_empty() {
                m.insert(k.into(), v.clone().into());
            }
        }
        m.insert("shell_integration".into(), self.shell_integration.into());
        if !self.tty.is_empty() {
            m.insert("tty".into(), self.tty.clone().into());
        }
        // This agent answers tmux control messages (see tmux.rs).
        m.insert("tmux_rpc".into(), true.into());
        Value::Object(m)
    }
}

fn read_comm(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    let comm = comm.trim();
    (!comm.is_empty()).then(|| comm.to_string())
}

fn read_cwd(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let cwd = std::fs::read_link(format!("/proc/{pid}/cwd")).ok()?;
    let cwd = cwd.to_string_lossy().into_owned();
    (!cwd.is_empty()).then_some(cwd)
}

// ---------------------------------------------------------------- PTY

struct Pty {
    master: File,
    child: Mutex<Option<Child>>,
    pid: i32,
    shell: String,
    cmdline: String,
    shell_integration: bool,
}

fn open_pty() -> io::Result<(File, File)> {
    unsafe {
        let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = File::from_raw_fd(fd);
        if libc::grantpt(fd) != 0 || libc::unlockpt(fd) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut n: libc::c_uint = 0;
        if libc::ioctl(fd, libc::TIOCGPTN, &mut n) != 0 {
            return Err(io::Error::last_os_error());
        }
        let slave = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(format!("/dev/pts/{n}"))?;
        Ok((master, slave))
    }
}

fn set_size(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Writes with a deadline (used while shutting a session down).
fn write_fd_timeout(fd: RawFd, mut data: &[u8], timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    while !data.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pty write timed out",
            ));
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let n = unsafe { libc::poll(&mut pfd, 1, left.as_millis().max(1) as i32) };
        if n <= 0 {
            continue;
        }
        if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(e);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

impl Pty {
    fn write(&self, data: &[u8]) -> io::Result<()> {
        (&self.master).write_all(data)
    }

    fn resize(&self, cols: i64, rows: i64) {
        let _ = set_size(
            self.master.as_raw_fd(),
            cols.clamp(1, 65535) as u16,
            rows.clamp(1, 65535) as u16,
        );
    }

    fn inspect(&self) -> Meta {
        let mut meta = Meta {
            shell: self.shell.clone(),
            cmdline: self.cmdline.clone(),
            shell_integration: self.shell_integration,
            ..Meta::default()
        };
        let pid = self.pid;
        if pid <= 0 {
            return meta;
        }
        meta.pid = pid;
        let mut ptn: libc::c_uint = 0;
        if unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCGPTN, &mut ptn) } == 0 {
            meta.tty = format!("/dev/pts/{ptn}");
        }
        let mut fg = pid;
        let mut pgrp: libc::pid_t = 0;
        if unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCGPGRP, &mut pgrp) } == 0
            && pgrp > 0
        {
            fg = pgrp;
        }
        if let Some(comm) = read_comm(fg) {
            meta.fg_pid = fg;
            meta.fg_process = comm;
        } else if let Some(comm) = read_comm(pid) {
            meta.fg_pid = pid;
            meta.fg_process = comm;
            fg = pid;
        }
        if let Some(cwd) = read_cwd(fg) {
            meta.cwd = cwd;
        } else if fg != pid {
            if let Some(cwd) = read_cwd(pid) {
                meta.cwd = cwd;
            }
        }
        meta
    }

    /// SIGTERM to the process group, SIGKILL after 5 seconds.
    fn kill(&self) {
        let Some(mut child) = lock(&self.child).take() else {
            return;
        };
        let pid = child.id() as i32;
        let mut pgid = unsafe { libc::getpgid(pid) };
        if pgid <= 0 {
            pgid = pid;
        }
        log!("Sending SIGTERM to process group {pgid}...");
        unsafe { libc::kill(-pgid, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => {}
            }
            if Instant::now() >= deadline {
                break;
            }
            sleep(Duration::from_millis(50));
        }
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
        let _ = child.wait();
    }

    /// Asks the shell to exit (^C x3, ^D, exit) before killing it.
    fn graceful_close(&self) {
        let fd = self.master.as_raw_fd();
        let w = |data: &[u8]| write_fd_timeout(fd, data, Duration::from_secs(1));
        'shutdown: {
            for _ in 0..3 {
                if w(&[3]).is_err() {
                    break 'shutdown;
                }
                sleep(Duration::from_millis(50));
            }
            sleep(Duration::from_millis(200));
            let _ = w(&[4]);
            sleep(Duration::from_millis(100));
            let _ = w(b"exit\n");
            sleep(Duration::from_millis(100));
        }
        self.kill();
    }
}

fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

pub fn look_path(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return is_executable(&p).then_some(p);
    }
    let path = std::env::var("PATH")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    path.split(':')
        .filter(|d| !d.is_empty())
        .map(|d| Path::new(d).join(name))
        .find(|p| is_executable(p))
}

/// The login shell from /etc/passwd, falling back to zsh, bash or sh.
fn find_shell() -> Option<String> {
    let uid = unsafe { libc::getuid() };
    let mut shell = String::new();
    match std::fs::read_to_string("/etc/passwd") {
        Ok(passwd) => {
            for line in passwd.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 7
                    && parts[2].parse::<u32>().ok() == Some(uid)
                    && !parts[6].is_empty()
                {
                    shell = parts[6].to_string();
                    break;
                }
            }
        }
        Err(e) => log!("Error reading /etc/passwd: {e}"),
    }
    if !shell.is_empty() && look_path(&shell).is_none() {
        log!("Shell '{shell}' from /etc/passwd not found in PATH, falling back.");
        shell.clear();
    }
    if shell.is_empty() {
        log!("Shell not found or invalid, trying default shells.");
        for candidate in ["zsh", "bash", "sh"] {
            if look_path(candidate).is_some() {
                log!("Using default shell: {candidate}");
                shell = candidate.to_string();
                break;
            }
        }
    }
    (!shell.is_empty()).then_some(shell)
}

// ---------------------------------------------------------------- shell integration

static SCRIPT_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

fn script_dir() -> io::Result<PathBuf> {
    let mut dir = lock(&SCRIPT_DIR);
    if let Some(d) = dir.as_ref().filter(|d| d.is_dir()) {
        return Ok(d.clone());
    }
    let template = std::env::temp_dir().join("komari-si-XXXXXX");
    let template =
        CString::new(template.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
    let mut raw = template.into_bytes_with_nul();
    if unsafe { libc::mkdtemp(raw.as_mut_ptr().cast()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    raw.pop();
    let path = PathBuf::from(String::from_utf8_lossy(&raw).into_owned());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    *dir = Some(path.clone());
    Ok(path)
}

fn materialize(rel: &str, content: &str) -> io::Result<PathBuf> {
    let target = script_dir()?.join(rel);
    if std::fs::metadata(&target).is_ok_and(|m| m.is_file() && m.len() > 0) {
        return Ok(target);
    }
    if let Some(parent) = target.parent() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&target)?;
    f.write_all(content.as_bytes())?;
    Ok(target)
}

struct Launch {
    args: Vec<String>,
    env: Vec<(String, String)>,
    cmdline: String,
    enabled: bool,
}

fn quote_arg(arg: &str) -> String {
    if arg.is_empty() || arg.contains([' ', '\t', '\n', '"']) {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

fn format_cmdline(shell: &str, args: &[String]) -> String {
    if args.is_empty() {
        return shell.to_string();
    }
    std::iter::once(shell)
        .chain(args.iter().map(String::as_str))
        .map(quote_arg)
        .collect::<Vec<_>>()
        .join(" ")
}

fn upsert(env: &mut Vec<(String, String)>, key: &str, value: String) {
    env.retain(|(k, _)| k != key);
    env.push((key.to_string(), value));
}

fn lookup_env(env: &[(String, String)], key: &str) -> Option<String> {
    env.iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var(key).ok())
}

fn prepare_shell_integration(shell: &str, base_env: &[(String, String)], enabled: bool) -> Launch {
    let mut env = base_env.to_vec();
    let plain = |env: Vec<(String, String)>| Launch {
        args: Vec::new(),
        env,
        cmdline: shell.to_string(),
        enabled: false,
    };
    if !enabled {
        return plain(env);
    }
    let base = Path::new(shell)
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match base.as_str() {
        "bash" => match materialize("shellIntegration-bash.sh", BASH_SCRIPT) {
            Ok(path) => {
                let args = vec![
                    "--init-file".to_string(),
                    path.to_string_lossy().into_owned(),
                ];
                Launch {
                    cmdline: format_cmdline(shell, &args),
                    args,
                    env,
                    enabled: true,
                }
            }
            Err(_) => plain(env),
        },
        "zsh" => {
            let Ok(zshenv) = materialize("zsh/.zshenv", ZSHENV_SCRIPT) else {
                return plain(env);
            };
            if materialize("zsh/.zshrc", ZSHRC_SCRIPT).is_err() {
                return plain(env);
            }
            let dir = zshenv
                .parent()
                .unwrap_or(Path::new("/"))
                .to_string_lossy()
                .into_owned();
            if let Some(orig) = lookup_env(&env, "ZDOTDIR") {
                upsert(&mut env, "KOMARI_ORIG_ZDOTDIR", orig);
            }
            upsert(&mut env, "ZDOTDIR", dir.clone());
            upsert(&mut env, "_KOMARI_ZDOTDIR", dir);
            Launch {
                args: Vec::new(),
                env,
                cmdline: shell.to_string(),
                enabled: true,
            }
        }
        "fish" => {
            let Ok(script) = materialize(
                "fish_xdg/fish/vendor_conf.d/komari_shell_integration.fish",
                FISH_SCRIPT,
            ) else {
                return plain(env);
            };
            let xdg = script
                .ancestors()
                .nth(3)
                .unwrap_or(Path::new("/"))
                .to_string_lossy()
                .into_owned();
            let orig = lookup_env(&env, "XDG_DATA_DIRS")
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
            upsert(&mut env, "XDG_DATA_DIRS", format!("{xdg}:{orig}"));
            upsert(&mut env, "_KOMARI_FISH_XDG_DIR", xdg);
            Launch {
                args: Vec::new(),
                env,
                cmdline: shell.to_string(),
                enabled: true,
            }
        }
        "pwsh" | "powershell" => match materialize("shellIntegration-pwsh.ps1", PWSH_SCRIPT) {
            Ok(path) => {
                let path = path.to_string_lossy().into_owned();
                let args: Vec<String> = if base == "powershell" {
                    vec![
                        "-NoExit".into(),
                        "-ExecutionPolicy".into(),
                        "Bypass".into(),
                        "-File".into(),
                        path,
                    ]
                } else {
                    vec!["-NoExit".into(), "-File".into(), path]
                };
                Launch {
                    cmdline: format_cmdline(shell, &args),
                    args,
                    env,
                    enabled: true,
                }
            }
            Err(_) => plain(env),
        },
        _ => plain(env),
    }
}

fn spawn_on_pty(
    program: &str,
    args: &[String],
    env: &[(String, String)],
    slave: &File,
) -> io::Result<Child> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave.try_clone()?));
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn()
}

fn new_pty(shell_integration: bool) -> io::Result<Pty> {
    let shell = find_shell()
        .ok_or_else(|| io::Error::other("no supported shell found among [zsh bash sh]"))?;
    let base_env: Vec<(String, String)> = [
        ("TERM", "xterm-256color"),
        ("LANG", "C.UTF-8"),
        ("LC_ALL", "C.UTF-8"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let launch = prepare_shell_integration(&shell, &base_env, shell_integration);
    let (master, slave) = open_pty()?;
    let _ = set_size(master.as_raw_fd(), 80, 24);
    let mut args = vec![
        "-c".to_string(),
        // In a systemd service the shell first moves into a scope of its own,
        // so that what it starts outlives the agent: see scope.rs.
        format!("{}{MOTD_PRELUDE}", crate::scope::prelude()),
        "komari-motd".to_string(),
        shell.clone(),
    ];
    args.extend(launch.args.iter().cloned());
    let (child, cmdline, enabled) = match spawn_on_pty("/bin/sh", &args, &launch.env, &slave) {
        Ok(child) => (child, launch.cmdline, launch.enabled),
        Err(_) => match spawn_on_pty(&shell, &[], &base_env, &slave) {
            Ok(child) => (child, shell.clone(), false),
            Err(e) => {
                return Err(io::Error::other(format!(
                    "failed to start pty with argv0 prelude and plain shell: {e}"
                )));
            }
        },
    };
    drop(slave);
    Ok(Pty {
        master,
        pid: child.id() as i32,
        child: Mutex::new(Some(child)),
        shell,
        cmdline,
        shell_integration: enabled,
    })
}

// ---------------------------------------------------------------- sessions

/// Control channel of one WebSocket connection, driven by its own thread.
struct ConnCtl {
    waker: Waker,
    texts: Mutex<Vec<String>>,
    close: AtomicBool,
}

impl ConnCtl {
    fn push_text(&self, text: String) {
        lock(&self.texts).push(text);
        self.waker.wake();
    }

    fn request_close(&self) {
        self.close.store(true, Ordering::SeqCst);
        self.waker.wake();
    }
}

struct Sink {
    id: u64,
    tx: SyncSender<Vec<u8>>,
    ctl: Arc<ConnCtl>,
}

#[derive(Default)]
struct State {
    sink: Option<Sink>,
    timer_gen: u64,
    timer_deadline: Option<Instant>,
    browser_detached: bool,
    removed: bool,
    meta_force: bool,
    meta_notify: bool,
}

struct Session {
    id: String,
    pty: Arc<Pty>,
    retention: Option<Duration>,
    state: Mutex<State>,
    cond: Condvar,
    input: Mutex<Option<Sender<Vec<u8>>>>,
    input_rx: Mutex<Option<Receiver<Vec<u8>>>>,
}

#[derive(Clone, Copy)]
pub struct StartOptions {
    pub shell_integration: bool,
    pub retention: Option<Duration>,
}

static SESSIONS: OnceLock<Mutex<HashMap<String, Arc<Session>>>> = OnceLock::new();
static DIALS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static NEXT_CONN: AtomicU64 = AtomicU64::new(1);

fn sessions() -> MutexGuard<'static, HashMap<String, Arc<Session>>> {
    lock(SESSIONS.get_or_init(Default::default))
}

impl Session {
    fn retention(&self) -> Duration {
        self.retention.unwrap_or(DEFAULT_RETENTION)
    }

    fn start_timer(&self, st: &mut State) {
        if st.timer_deadline.is_some() || st.removed {
            return;
        }
        st.timer_gen += 1;
        st.timer_deadline = Some(Instant::now() + self.retention());
        self.cond.notify_all();
    }

    fn stop_timer(st: &mut State) {
        st.timer_gen += 1;
        st.timer_deadline = None;
    }

    fn mark_active(&self) {
        let mut st = lock(&self.state);
        if !st.removed {
            st.browser_detached = false;
            Self::stop_timer(&mut st);
        }
    }

    fn mark_detached(&self) {
        let mut st = lock(&self.state);
        if !st.removed {
            st.browser_detached = true;
            self.start_timer(&mut st);
        }
    }

    fn trigger_meta(&self, force: bool) {
        let mut st = lock(&self.state);
        if st.removed {
            return;
        }
        if force {
            st.meta_force = true;
        }
        st.meta_notify = true;
        self.cond.notify_all();
    }

    fn input(&self, data: Vec<u8>) {
        if let Some(tx) = lock(&self.input).as_ref() {
            let _ = tx.send(data);
        }
    }

    /// Keeps the PTY and waits for a reattach with the same request id.
    fn detach(&self, conn_id: u64) {
        let mut st = lock(&self.state);
        if st.removed || st.sink.as_ref().map(|s| s.id) != Some(conn_id) {
            return;
        }
        st.sink = None;
        self.start_timer(&mut st);
    }
}

fn close_session(expected: &Arc<Session>, notify_peer: bool, generation: Option<u64>) {
    let sink = {
        let mut map = sessions();
        match map.get(&expected.id) {
            Some(s) if Arc::ptr_eq(s, expected) => {}
            _ => return,
        }
        let mut st = lock(&expected.state);
        if st.removed
            || generation.is_some_and(|g| st.timer_gen != g || st.timer_deadline.is_none())
        {
            return;
        }
        st.removed = true;
        Session::stop_timer(&mut st);
        expected.cond.notify_all();
        map.remove(&expected.id);
        st.sink.take()
    };
    lock(&expected.input).take();
    if let Some(sink) = sink {
        if notify_peer {
            sink.ctl.push_text(TERMINATE.into());
        }
        sink.ctl.request_close();
    }
    let pty = expected.pty.clone();
    crate::spawn("term-close", move || pty.graceful_close());
}

pub fn has_session(id: &str) -> bool {
    if id.is_empty() {
        return false;
    }
    let session = sessions().get(id).cloned();
    session.is_some_and(|s| !lock(&s.state).removed)
}

fn session_deadline(id: &str) -> Option<Instant> {
    let session = sessions().get(id).cloned()?;
    let st = lock(&session.state);
    if st.removed { None } else { st.timer_deadline }
}

fn close_session_by_id(id: &str) {
    let session = sessions().get(id).cloned();
    if let Some(session) = session {
        close_session(&session, false, None);
    }
}

fn acquire_session(
    id: &str,
    sink: Sink,
    opts: StartOptions,
    allow_create: bool,
) -> io::Result<(Arc<Session>, bool)> {
    let gone = || io::Error::new(io::ErrorKind::NotFound, "terminal session no longer exists");
    let existing = sessions().get(id).cloned();
    let mut orphan: Option<Arc<Pty>> = None;
    let mut first = false;
    let created = match existing {
        Some(_) => None,
        None => {
            if !allow_create {
                return Err(gone());
            }
            let pty = Arc::new(new_pty(opts.shell_integration)?);
            let (tx, rx) = mpsc::channel();
            Some(Arc::new(Session {
                id: id.to_string(),
                pty,
                retention: opts.retention,
                state: Mutex::new(State::default()),
                cond: Condvar::new(),
                input: Mutex::new(Some(tx)),
                input_rx: Mutex::new(Some(rx)),
            }))
        }
    };
    let mut map = sessions();
    let session = match (map.get(id).cloned(), created) {
        (Some(current), created) => {
            orphan = created.map(|s| s.pty.clone());
            current
        }
        (None, Some(new)) => {
            map.insert(id.to_string(), new.clone());
            first = true;
            new
        }
        (None, None) => return Err(gone()),
    };
    let mut st = lock(&session.state);
    if st.removed {
        drop(st);
        drop(map);
        if let Some(pty) = orphan {
            crate::spawn("term-close", move || pty.graceful_close());
        }
        return Err(gone());
    }
    // While the browser is known to be away, a server reconnect keeps the
    // retention countdown until the browser itself comes back.
    if !st.browser_detached {
        Session::stop_timer(&mut st);
    }
    let old = st.sink.replace(sink);
    drop(st);
    drop(map);
    if let Some(pty) = orphan {
        crate::spawn("term-close", move || pty.graceful_close());
    }
    if let Some(old) = old {
        old.ctl.request_close();
    }
    Ok((session, first))
}

fn read_output(session: Arc<Session>) {
    let fd = session.pty.master.as_raw_fd();
    let mut buf = vec![0u8; 8192];
    loop {
        if lock(&session.state).removed {
            return;
        }
        if !ws::poll(&[fd], Duration::from_secs(1))[0] {
            continue;
        }
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
        }
        if n <= 0 {
            // The shell ended: tell the panel not to wait for a reconnect.
            close_session(&session, true, None);
            return;
        }
        let sink = lock(&session.state)
            .sink
            .as_ref()
            .map(|s| (s.id, s.tx.clone(), s.ctl.clone()));
        let Some((id, tx, ctl)) = sink else {
            continue;
        };
        if tx.send(buf[..n as usize].to_vec()).is_err() {
            session.detach(id);
            continue;
        }
        ctl.waker.wake();
    }
}

fn write_input(pty: Arc<Pty>, rx: Receiver<Vec<u8>>) {
    while let Ok(data) = rx.recv() {
        let _ = pty.write(&data);
    }
}

fn send_meta_if_needed(session: &Session, force: bool, last: &mut Option<Meta>) {
    let meta = session.pty.inspect();
    let ctl = {
        let st = lock(&session.state);
        if st.removed || st.browser_detached {
            return;
        }
        match st.sink.as_ref() {
            Some(s) => s.ctl.clone(),
            None => return,
        }
    };
    if !force && last.as_ref() == Some(&meta) {
        return;
    }
    ctl.push_text(json!({"type": "meta", "meta": meta.to_json()}).to_string());
    *last = Some(meta);
}

/// Sends meta updates and enforces the retention deadline.
fn watch(session: Arc<Session>) {
    let mut last = None;
    send_meta_if_needed(&session, true, &mut last);
    let mut next_meta = Instant::now() + META_INTERVAL;
    let mut st = lock(&session.state);
    loop {
        if st.removed {
            return;
        }
        let now = Instant::now();
        if let Some(deadline) = st.timer_deadline {
            if now >= deadline {
                let generation = st.timer_gen;
                drop(st);
                close_session(&session, true, Some(generation));
                st = lock(&session.state);
                continue;
            }
        }
        let periodic = now >= next_meta;
        if st.meta_notify || periodic {
            st.meta_notify = false;
            let force = std::mem::take(&mut st.meta_force);
            drop(st);
            send_meta_if_needed(&session, force, &mut last);
            if periodic {
                next_meta = Instant::now() + META_INTERVAL;
            }
            st = lock(&session.state);
            continue;
        }
        let until = st.timer_deadline.map_or(next_meta, |d| d.min(next_meta));
        let wait = until
            .saturating_duration_since(now)
            .max(Duration::from_millis(10));
        st = session
            .cond
            .wait_timeout(st, wait)
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
}

fn notify_terminate(ws: &mut Ws) {
    let _ = ws.get_ref().tcp().set_write_timeout(Some(WRITE_WAIT));
    let _ = ws.send(Message::text(TERMINATE));
}

fn close_ws(ws: &mut Ws) {
    let _ = ws.get_ref().tcp().set_nonblocking(false);
    let _ = ws
        .get_ref()
        .tcp()
        .set_write_timeout(Some(Duration::from_secs(2)));
    let _ = ws.close(None);
    let _ = ws.flush();
    let _ = ws.get_ref().tcp().shutdown(std::net::Shutdown::Both);
}

/// Runs `tmux <args>` off the connection thread and answers in a meta frame.
fn handle_tmux(session: &Arc<Session>, cmd: &Value) {
    // The id is echoed back, so an oversized one is ignored: the reply has to
    // fit one frame of the controller.
    let Some(id) = cmd["id"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= crate::tmux::MAX_ID_BYTES)
    else {
        return;
    };
    let id = id.to_string();
    // A non-string argument empties the list, which tmux::run rejects.
    let args: Vec<String> = cmd["args"]
        .as_array()
        .and_then(|list| {
            list.iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let worker = session.clone();
    let worker_id = id.clone();
    let spawned = std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || reply_tmux(&worker, &worker_id, crate::tmux::run(&args)));
    if spawned.is_err() {
        let busy = crate::tmux::Reply {
            code: -1,
            out: String::new(),
            err: "too many tmux requests".into(),
        };
        reply_tmux(session, &id, busy);
    }
}

fn reply_tmux(session: &Session, id: &str, reply: crate::tmux::Reply) {
    let ctl = {
        let st = lock(&session.state);
        if st.removed {
            return;
        }
        match st.sink.as_ref() {
            Some(s) => s.ctl.clone(),
            None => return,
        }
    };
    let mut meta = session.pty.inspect().to_json();
    let mut tmux = json!({"id": id, "code": reply.code, "out": reply.out});
    if !reply.err.is_empty() {
        tmux["err"] = reply.err.into();
    }
    meta["tmux"] = tmux;
    ctl.push_text(json!({"type": "meta", "meta": meta}).to_string());
}

/// Handles one control/data frame; false ends the connection loop.
fn handle_message(session: &Arc<Session>, ctl: &ConnCtl, conn_id: u64, msg: Message) -> bool {
    match msg {
        Message::Binary(data) => {
            session.mark_active();
            session.input(data.to_vec());
        }
        Message::Text(text) => {
            let control = serde_json::from_str::<Value>(text.as_str())
                .ok()
                .filter(|v| v.is_object() && v["type"].as_str().is_some_and(|t| !t.is_empty()));
            let Some(cmd) = control else {
                session.mark_active();
                session.input(text.as_bytes().to_vec());
                return true;
            };
            match cmd["type"].as_str().unwrap_or("") {
                "ready" => {
                    session.mark_active();
                    session.trigger_meta(true);
                }
                "resize" => {
                    session.mark_active();
                    let cols = cmd["cols"].as_i64().unwrap_or(0);
                    let rows = cmd["rows"].as_i64().unwrap_or(0);
                    if cols > 0 && rows > 0 {
                        session.pty.resize(cols, rows);
                    }
                }
                "input" => {
                    session.mark_active();
                    if let Some(input) = cmd["input"].as_str().filter(|s| !s.is_empty()) {
                        session.input(input.as_bytes().to_vec());
                    }
                }
                "terminate" | "close" => {
                    // The server ended the session: final, no reconnect.
                    close_session(session, false, None);
                    return false;
                }
                "abort" => session.mark_detached(),
                "heartbeat" => {
                    session.mark_active();
                    if let Some(id) = cmd["id"].as_str().filter(|s| !s.is_empty()) {
                        ctl.push_text(json!({"type": "heartbeat", "id": id}).to_string());
                    }
                }
                "tmux" => {
                    session.mark_active();
                    handle_tmux(session, &cmd);
                }
                // Unknown control messages are ignored, never written to the PTY.
                _ => {}
            }
        }
        Message::Close(_) => {
            session.detach(conn_id);
            return false;
        }
        _ => {}
    }
    true
}

fn handle_input(
    session: &Arc<Session>,
    ws: &mut Ws,
    conn_id: u64,
    rx: Receiver<Vec<u8>>,
    ctl: Arc<ConnCtl>,
) {
    let fd = ws.get_ref().tcp().as_raw_fd();
    let _ = ws.get_ref().tcp().set_write_timeout(Some(WRITE_WAIT));
    let mut last_read = Instant::now();
    let mut next_ping = Instant::now() + PING_INTERVAL;
    loop {
        while let Ok(data) = rx.try_recv() {
            if ws.send(Message::Binary(data.into())).is_err() {
                session.detach(conn_id);
                return;
            }
        }
        let texts = std::mem::take(&mut *lock(&ctl.texts));
        for text in texts {
            if ws.send(Message::text(text)).is_err() {
                session.detach(conn_id);
                return;
            }
        }
        if ctl.close.load(Ordering::SeqCst) {
            return;
        }
        let now = Instant::now();
        if now >= next_ping {
            next_ping = now + PING_INTERVAL;
            // A ping stuck behind backpressure means the connection is dead.
            if ws.send(Message::Ping(Vec::new().into())).is_err() {
                session.detach(conn_id);
                return;
            }
        }
        if now.duration_since(last_read) >= READ_WAIT {
            session.detach(conn_id);
            return;
        }
        let _ = ws.get_ref().tcp().set_nonblocking(true);
        let mut keep = true;
        loop {
            match ws.read() {
                Ok(msg) => {
                    last_read = Instant::now();
                    if !handle_message(session, &ctl, conn_id, msg) {
                        keep = false;
                        break;
                    }
                }
                Err(tungstenite::Error::Io(e)) if ws::is_timeout(&e) => break,
                Err(_) => {
                    session.detach(conn_id);
                    keep = false;
                    break;
                }
            }
        }
        let _ = ws.get_ref().tcp().set_nonblocking(false);
        if !keep {
            return;
        }
        let _ = ws.flush();
        let wait = next_ping
            .min(last_read + READ_WAIT)
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        if ws::poll(&[fd, ctl.waker.fd()], wait)[1] {
            ctl.waker.drain();
        }
    }
}

/// Serves one WebSocket for a session; true when the session lives on and the
/// caller should reconnect.
fn start_terminal(
    cfg: &Config,
    mut ws: Ws,
    id: &str,
    opts: StartOptions,
    allow_create: bool,
) -> bool {
    if cfg.disable_web_ssh || id.is_empty() {
        notify_terminate(&mut ws);
        close_ws(&mut ws);
        return false;
    }
    let ctl = match Waker::new() {
        Ok(waker) => Arc::new(ConnCtl {
            waker,
            texts: Mutex::new(Vec::new()),
            close: AtomicBool::new(false),
        }),
        Err(e) => {
            log!("Failed to create terminal waker: {e}");
            notify_terminate(&mut ws);
            close_ws(&mut ws);
            return false;
        }
    };
    let (tx, rx) = mpsc::sync_channel(64);
    let conn_id = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
    let sink = Sink {
        id: conn_id,
        tx,
        ctl: ctl.clone(),
    };
    let (session, first) = match acquire_session(id, sink, opts, allow_create) {
        Ok(v) => v,
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                log!("Failed to start terminal: {e}");
            }
            notify_terminate(&mut ws);
            close_ws(&mut ws);
            return false;
        }
    };
    if first {
        let s = session.clone();
        crate::spawn("term-read", move || read_output(s));
        let s = session.clone();
        crate::spawn("term-meta", move || watch(s));
        if let Some(rx) = lock(&session.input_rx).take() {
            let pty = session.pty.clone();
            crate::spawn("term-write", move || write_input(pty, rx));
        }
    } else {
        session.trigger_meta(true);
    }
    handle_input(&session, &mut ws, conn_id, rx, ctl);
    close_ws(&mut ws);
    !lock(&session.state).removed
}

fn parse_retention(seconds: i64) -> Option<Duration> {
    if seconds <= 0 {
        return None;
    }
    Some(
        Duration::from_secs(seconds as u64)
            .clamp(Duration::from_secs(10), Duration::from_secs(24 * 3600)),
    )
}

/// Handles agent.terminal.request.
pub fn handle_request(cfg: &'static Config, params: &Value) -> bool {
    let id = params["request_id"].as_str().unwrap_or("").to_string();
    if id.trim().is_empty() {
        log!("bad v2 terminal params: empty request_id");
        return false;
    }
    let shell_integration = params["shell_integration"].as_bool().unwrap_or(true);
    let retention = parse_retention(params["retention_seconds"].as_i64().unwrap_or(0));
    crate::spawn("terminal", move || {
        establish(cfg, id, shell_integration, retention)
    });
    true
}

struct DialGuard(String);

impl Drop for DialGuard {
    fn drop(&mut self) {
        lock(DIALS.get_or_init(Default::default)).remove(&self.0);
    }
}

fn establish(cfg: &Config, id: String, shell_integration: bool, retention: Option<Duration>) {
    if !lock(DIALS.get_or_init(Default::default)).insert(id.clone()) {
        return;
    }
    let _guard = DialGuard(id.clone());
    let url = ws::to_ws(&format!(
        "{}/api/clients/terminal?token={}&id={}",
        cfg.endpoint.trim_end_matches('/'),
        netio::encode(&cfg.token),
        netio::encode(&id)
    ));
    let window = retention.unwrap_or(DEFAULT_RETRY_WINDOW);
    let mut deadline = Instant::now() + window;
    let mut established = false;
    while Instant::now() < deadline {
        let ws = match ws::connect(cfg, &url) {
            Ok(ws) => ws,
            Err(e) => {
                if let Some(status) = e.status.filter(|s| matches!(s, 401 | 403 | 404 | 410)) {
                    log!(
                        "Terminal session {id} rejected by server ({status}), closing local session"
                    );
                    close_session_by_id(&id);
                    return;
                }
                if cfg.disable_web_ssh || (established && !has_session(&id)) {
                    return;
                }
                log!("Failed to establish terminal connection, retrying in 15s: {e}");
                sleep(
                    Duration::from_secs(15).min(deadline.saturating_duration_since(Instant::now())),
                );
                continue;
            }
        };
        let opts = StartOptions {
            shell_integration,
            retention,
        };
        if cfg.disable_web_ssh {
            start_terminal(cfg, ws, &id, opts, true);
            return;
        }
        let retry = if established {
            start_terminal(cfg, ws, &id, opts, false)
        } else {
            established = true;
            start_terminal(cfg, ws, &id, opts, true)
        };
        if !retry {
            break;
        }
        if let Some(d) = session_deadline(&id) {
            deadline = d;
        } else if !has_session(&id) {
            deadline = deadline.min(Instant::now() + Duration::from_secs(5));
        } else {
            deadline = Instant::now() + window;
        }
        sleep(Duration::from_secs(2).min(deadline.saturating_duration_since(Instant::now())));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_clamp() {
        assert_eq!(parse_retention(0), None);
        assert_eq!(parse_retention(3), Some(Duration::from_secs(10)));
        assert_eq!(parse_retention(999_999), Some(Duration::from_secs(86400)));
    }

    #[test]
    fn cmdline_quoting() {
        assert_eq!(format_cmdline("bash", &[]), "bash");
        assert_eq!(
            format_cmdline("/bin/bash", &["--init-file".into(), "/tmp/a b".into()]),
            "/bin/bash --init-file \"/tmp/a b\""
        );
    }

    #[test]
    fn meta_json() {
        let m = Meta {
            shell: "bash".into(),
            ..Meta::default()
        };
        assert_eq!(
            m.to_json().to_string(),
            r#"{"shell":"bash","shell_integration":false,"tmux_rpc":true}"#
        );
    }

    /// The whole path of a tmux request: the control frame comes in and the
    /// reply leaves in a meta frame; an oversized id gets no reply.
    #[test]
    fn tmux_request_replies_in_meta() {
        let (master, slave) = open_pty().unwrap();
        let child =
            spawn_on_pty("/bin/sh", &["-c".into(), "sleep 30".into()], &[], &slave).unwrap();
        drop(slave);
        let pid = child.id() as i32;
        let ctl = Arc::new(ConnCtl {
            waker: Waker::new().unwrap(),
            texts: Mutex::new(Vec::new()),
            close: AtomicBool::new(false),
        });
        let (tx, _rx) = mpsc::sync_channel(1);
        let session = Arc::new(Session {
            id: "tmux-rpc".into(),
            pty: Arc::new(Pty {
                master,
                child: Mutex::new(Some(child)),
                pid,
                shell: "/bin/sh".into(),
                cmdline: "sh".into(),
                shell_integration: false,
            }),
            retention: None,
            state: Mutex::new(State {
                sink: Some(Sink {
                    id: 1,
                    tx,
                    ctl: ctl.clone(),
                }),
                ..State::default()
            }),
            cond: Condvar::new(),
            input: Mutex::new(None),
            input_rx: Mutex::new(None),
        });

        let socket = format!("komari-agent-rs-rpc-{}", std::process::id());
        let request =
            |id: &str| json!({"type": "tmux", "id": id, "args": ["-L", socket, "list-sessions"]});
        handle_tmux(
            &session,
            &request(&"x".repeat(crate::tmux::MAX_ID_BYTES + 1)),
        );
        handle_tmux(&session, &request("q1"));

        let deadline = Instant::now() + Duration::from_secs(10);
        let frames = loop {
            let frames = std::mem::take(&mut *lock(&ctl.texts));
            if !frames.is_empty() {
                break frames;
            }
            assert!(Instant::now() < deadline, "no tmux reply");
            sleep(Duration::from_millis(20));
        };
        if let Some(mut child) = lock(&session.pty.child).take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert_eq!(frames.len(), 1, "{frames:?}");
        let frame: Value = serde_json::from_str(&frames[0]).unwrap();
        assert_eq!(frame["type"], "meta");
        assert_eq!(frame["meta"]["tmux_rpc"], true);
        // No server on that socket (or no tmux at all): the command fails, and
        // the reply still names its request.
        let reply = &frame["meta"]["tmux"];
        assert_eq!(reply["id"], "q1");
        assert_ne!(reply["code"], 0);
        assert!(
            reply["err"].as_str().is_some_and(|e| !e.is_empty()),
            "{reply}"
        );
    }

    #[test]
    fn pty_roundtrip() {
        let (master, slave) = open_pty().unwrap();
        let mut child =
            spawn_on_pty("/bin/sh", &["-c".into(), "printf ok".into()], &[], &slave).unwrap();
        drop(slave);
        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe { libc::read(master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        child.wait().unwrap();
        assert_eq!(String::from_utf8_lossy(&out), "ok");
    }

    fn tmux_has_session(socket: &str) -> bool {
        Command::new("tmux")
            .args(["-L", socket, "has-session", "-t", "x"])
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// The real thing: a terminal is opened inside a systemd service, tmux is
    /// started in it, and the service's main process exits. A tmux server
    /// that registered a scope is still there; the control (no registration)
    /// is cleaned up with the service. Needs root and systemd, otherwise it
    /// does nothing.
    #[test]
    fn terminal_survives_service_stop() {
        if let Ok(socket) = std::env::var("KOMARI_SCOPE_TEST_SOCKET") {
            let mode = std::env::var("KOMARI_SCOPE_TEST_MODE").unwrap_or_default();
            return scope_test_child(&socket, &mode);
        }
        let tools = ["systemd-run", "busctl", "tmux"];
        if unsafe { libc::geteuid() } != 0
            || !Path::new("/run/systemd/system").exists()
            || tools.iter().any(|t| look_path(t).is_none())
        {
            return;
        }
        let exe = std::env::current_exe().unwrap();
        // scope: started in the terminal; rpc: the app's panel has the agent
        // create the session; plain: the control; hangup: the terminal is
        // still open when the agent goes away, and since systemd no longer
        // cleans up the shell, the hangup has to end it.
        for mode in ["scope", "rpc", "plain", "hangup"] {
            let unit = format!("komari-agent-rs-scope-test-{mode}-{}", std::process::id());
            let home = std::env::temp_dir().join(&unit);
            std::fs::create_dir_all(&home).unwrap();
            // Keep first-run wizards and personal settings out of it.
            for rc in [".zshrc", ".bashrc", ".profile"] {
                std::fs::write(home.join(rc), "").unwrap();
            }
            let out = Command::new("systemd-run")
                .args(["--wait", "--collect", "--quiet", "--pipe", "--unit", &unit])
                .args(["--property", "RuntimeMaxSec=90"])
                .arg(format!("--setenv=KOMARI_SCOPE_TEST_SOCKET={unit}"))
                .arg(format!("--setenv=KOMARI_SCOPE_TEST_MODE={mode}"))
                .arg(format!("--setenv=HOME={}", home.display()))
                .arg(format!(
                    "--setenv=PATH={}",
                    std::env::var("PATH").unwrap_or_default()
                ))
                .arg(&exe)
                .args(["--exact", "terminal::tests::terminal_survives_service_stop"])
                .args(["--nocapture", "--test-threads=1"])
                .output()
                .unwrap();
            // systemd-run --wait returns once the service is gone, and with it
            // everything that was left in its cgroup.
            let alive = tmux_has_session(&unit);
            let _ = Command::new("tmux")
                .args(["-L", &unit, "kill-server"])
                .output();
            let shell_pid = std::fs::read_to_string(home.join("shell.pid"));
            let _ = std::fs::remove_dir_all(&home);
            assert!(
                out.status.success(),
                "{mode}: {}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if mode == "hangup" {
                let proc = format!("/proc/{}", shell_pid.unwrap().trim());
                let deadline = Instant::now() + Duration::from_secs(10);
                while Path::new(&proc).exists() {
                    assert!(Instant::now() < deadline, "shell {proc} is still running");
                    sleep(Duration::from_millis(50));
                }
            } else {
                assert_eq!(
                    alive,
                    mode != "plain",
                    "{mode}: tmux server alive = {alive}"
                );
            }
        }
    }

    /// Runs inside the transient service: opens a terminal the way the agent
    /// does, starts tmux in it, and leaves.
    fn scope_test_child(socket: &str, mode: &str) {
        let scoped = mode != "plain";
        crate::scope::ENABLED_IN_TESTS.store(scoped, Ordering::SeqCst);
        let cgroup_of =
            |pid: &str| std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        let check_server = || {
            let out = Command::new("tmux")
                .args(["-L", socket, "display-message", "-p", "-t", "x", "#{pid}"])
                .output()
                .unwrap();
            assert!(out.status.success(), "tmux server did not start");
            let cgroup = cgroup_of(String::from_utf8_lossy(&out.stdout).trim());
            assert_eq!(cgroup.contains("komari-terminal-"), scoped, "{cgroup}");
        };
        if mode == "rpc" {
            let args = [
                "-L",
                socket,
                "-f",
                "/dev/null",
                "new-session",
                "-d",
                "-s",
                "x",
            ];
            let reply = crate::tmux::run(&args.map(String::from));
            assert_eq!(reply.code, 0, "{}", reply.err);
            return check_server();
        }
        let pty = new_pty(false).unwrap();
        if mode == "hangup" {
            // Leave as soon as the shell is in its scope, without ending it:
            // the master closes and the shell gets SIGHUP.
            let deadline = Instant::now() + Duration::from_secs(10);
            while !cgroup_of(&pty.pid.to_string()).contains("komari-terminal-") {
                assert!(Instant::now() < deadline, "shell never entered its scope");
                sleep(Duration::from_millis(20));
            }
            let home = std::env::var("HOME").unwrap();
            std::fs::write(Path::new(&home).join("shell.pid"), pty.pid.to_string()).unwrap();
            return;
        }
        let line = format!("tmux -L {socket} -f /dev/null new-session -d -s x; exit\n");
        (&pty.master).write_all(line.as_bytes()).unwrap();
        // Read until the shell is gone and the slave side closes.
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut fds = libc::pollfd {
            fd: pty.master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let mut buf = [0u8; 4096];
        loop {
            assert!(Instant::now() < deadline, "shell did not exit");
            if unsafe { libc::poll(&mut fds, 1, 100) } <= 0 {
                continue;
            }
            if unsafe { libc::read(fds.fd, buf.as_mut_ptr().cast(), buf.len()) } <= 0 {
                break;
            }
        }
        pty.kill();
        check_server();
    }
}
