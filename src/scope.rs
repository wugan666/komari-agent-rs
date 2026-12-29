//! Keeps what a terminal starts alive across agent restarts, ported from the
//! Go agent's terminal/scope_linux.go.
//!
//! When a service's main process exits, systemd kills whatever is left in the
//! service's cgroup (KillMode=control-group). The terminal's shell is a child
//! of the agent, so a tmux server or a nohup job started in the terminal died
//! with every agent restart and self-update. sshd does not have the problem:
//! each login session sits in its own scope.
//!
//! The same is done here. Before the shell starts, the /bin/sh that is about
//! to exec it asks systemd (StartTransientUnit, through busctl) to move it
//! into a scope of its own; the pid stays the same. systemd collects the scope
//! once its last process exits. Every failure falls through to starting the
//! shell as before, and outside a systemd service (started by hand, OpenRC, a
//! container) nothing is done.
//!
//! Root registers with the system manager. Others are not allowed to and can
//! only use their own user manager, which stops, with everything in it, when
//! the user's last login session ends, unless linger is on. So a system
//! service running as a normal user registers only after `loginctl
//! enable-linger`, and otherwise stays as it was ("tmux died when I closed
//! SSH" is harder to understand than "tmux died when the agent updated"). An
//! agent that is itself a user service (`systemctl --user`) registers
//! directly: the scope lives as long as the agent would.

use std::path::Path;
use std::sync::OnceLock;

struct Bus {
    /// Absolute path of busctl.
    busctl: String,
    /// Register with the user manager instead of the system manager.
    user: bool,
    uid: u32,
    /// When set, this file has to exist before registering (a normal user's
    /// system service: /var/lib/systemd/linger/<name>).
    linger_file: Option<String>,
}

/// Tests run with registration off unless one turns it on: the result must not
/// depend on whether the test process itself runs inside a systemd service.
#[cfg(test)]
pub static ENABLED_IN_TESTS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The cgroup path of the systemd service this process belongs to, from the
/// contents of /proc/self/cgroup. cgroup v2 has one line,
/// "0::/system.slice/x.service"; on v1 systemd's own hierarchy is named
/// name=systemd.
fn service_path(cgroup: &str) -> Option<&str> {
    cgroup.lines().find_map(|line| {
        let mut parts = line.trim().splitn(3, ':');
        let (_, controllers, path) = (parts.next()?, parts.next()?, parts.next()?);
        if !controllers.is_empty() && controllers != "name=systemd" {
            return None;
        }
        let path = path.trim_end_matches('/');
        path.rsplit('/')
            .next()?
            .ends_with(".service")
            .then_some(path)
    })
}

fn user_name(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let parts: Vec<&str> = line.split(':').collect();
        (parts.len() >= 3 && parts[2].parse::<u32>().ok() == Some(uid) && !parts[0].is_empty())
            .then(|| parts[0].to_string())
    })
}

fn detect() -> Option<Bus> {
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let unit = service_path(&cgroup)?;
    let busctl = crate::terminal::look_path("busctl")?.to_str()?.to_string();
    if !busctl.starts_with('/') || busctl.contains(['\'', '\n']) {
        return None;
    }
    let uid = unsafe { libc::geteuid() };
    let mut linger_file = None;
    if uid != 0 && !unit.contains(&format!("/user@{uid}.service/")) {
        let name = user_name(uid).filter(|n| !n.contains('/'))?;
        linger_file = Some(format!("/var/lib/systemd/linger/{name}"));
    }
    Some(Bus {
        busctl,
        user: uid != 0,
        uid,
        linger_file,
    })
}

fn bus() -> Option<&'static Bus> {
    #[cfg(test)]
    if !ENABLED_IN_TESTS.load(std::sync::atomic::Ordering::SeqCst) {
        return None;
    }
    static BUS: OnceLock<Option<Bus>> = OnceLock::new();
    let bus = BUS.get_or_init(detect).as_ref()?;
    // Checked every time: linger may be turned on after the agent started.
    match &bus.linger_file {
        Some(file) if !Path::new(file).exists() => None,
        _ => Some(bus),
    }
}

fn new_unit_name() -> String {
    use std::io::Read;
    let mut raw = [0u8; 4];
    let id = match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut raw)) {
        Ok(()) => u32::from_ne_bytes(raw) as u128,
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    };
    format!("komari-terminal-{id:08x}.scope")
}

impl Bus {
    fn prelude(&self, unit: &str) -> String {
        let call = if self.user {
            // A system service has no XDG_RUNTIME_DIR in its environment; the
            // user bus is at the usual place.
            format!(
                r#"XDG_RUNTIME_DIR="${{XDG_RUNTIME_DIR:-/run/user/{}}}" '{}' --user"#,
                self.uid, self.busctl
            )
        } else {
            format!("'{}' --system", self.busctl)
        };
        // CollectMode has the scope collected even when it ends as failed; a
        // very old systemd does not know it, so the call is retried without.
        // The move has usually happened by the time StartTransientUnit
        // returns; the loop makes sure (tens of milliseconds at most).
        format!(
            concat!(
                "komari_scope() {{ {call} --timeout=2 call org.freedesktop.systemd1 /org/freedesktop/systemd1",
                " org.freedesktop.systemd1.Manager StartTransientUnit 'ssa(sv)a(sa(sv))' {unit}",
                r#" fail "$@" 0 </dev/null >/dev/null 2>&1; }}; "#,
                r#"if komari_scope 3 PIDs au 1 "$$" Description s 'Komari terminal' CollectMode s inactive-or-failed"#,
                r#" || komari_scope 2 PIDs au 1 "$$" Description s 'Komari terminal'; then "#,
                r#"komari_i=0; while [ "$komari_i" -lt 50 ]; do case $(cat "/proc/$$/cgroup" 2>/dev/null) in *{unit}"#,
                "*) break;; esac; komari_i=$((komari_i+1)); done; fi; ",
            ),
            call = call,
            unit = unit,
        )
    }
}

/// A snippet for the start of a /bin/sh script that moves that sh process into
/// a scope of its own, or nothing when that does not apply. The script goes on
/// to exec the real program, which then lives in the scope with its children.
pub fn prelude() -> String {
    bus().map_or_else(String::new, |bus| bus.prelude(&new_unit_name()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    #[test]
    fn service_paths() {
        let cases = [
            (
                "0::/system.slice/komari-agent.service\n",
                Some("/system.slice/komari-agent.service"),
            ),
            (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/komari-agent.service\n",
                Some(
                    "/user.slice/user-1000.slice/user@1000.service/app.slice/komari-agent.service",
                ),
            ),
            (
                "12:pids:/system.slice/a.service\n1:name=systemd:/system.slice/a.service\n0::/system.slice/a.service\n",
                Some("/system.slice/a.service"),
            ),
            (
                "12:pids:/user.slice\n1:name=systemd:/system.slice/a.service\n",
                Some("/system.slice/a.service"),
            ),
            // Started by hand in a login session.
            ("0::/user.slice/user-0.slice/session-12.scope\n", None),
            (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-foo.scope\n",
                None,
            ),
            // Already in a terminal's scope (never the agent, but its shells).
            ("0::/system.slice/komari-terminal-1a2b3c4d.scope\n", None),
            // A container: no systemd, or the root of a cgroup namespace.
            ("0::/\n", None),
            ("0::/docker/0123456789abcdef\n", None),
            // Another hierarchy naming a service does not count.
            (
                "12:pids:/system.slice/a.service\n1:name=systemd:/user.slice/user-0.slice/session-1.scope\n",
                None,
            ),
            ("", None),
        ];
        for (cgroup, want) in cases {
            assert_eq!(service_path(cgroup), want, "{cgroup:?}");
        }
    }

    fn bus(busctl: &str, user: bool) -> Bus {
        Bus {
            busctl: busctl.to_string(),
            user,
            uid: 4242,
            linger_file: None,
        }
    }

    #[test]
    fn prelude_is_posix_sh() {
        for user in [false, true] {
            let script = bus("/usr/bin/busctl", user).prelude(&new_unit_name()) + r#"exec "$@""#;
            let out = Command::new("/bin/sh")
                .args(["-n", "-c", &script])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{script}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// With a fake busctl: the process that registers is the one that goes on
    /// to become the program, and the program starts whatever busctl says.
    #[test]
    fn prelude_registers_itself_and_fails_open() {
        let dir = std::env::temp_dir().join(format!("komari-scope-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("calls");
        let fake = dir.join("busctl");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\nprintf '%s|%s\\n' \"$XDG_RUNTIME_DIR\" \"$*\" >> '{}'\nexit \"$FAKE_EXIT\"\n",
                record.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        const UNIT: &str = "komari-terminal-test.scope";
        let run = |bus: Bus, exit: &str| -> (String, Vec<String>) {
            let _ = std::fs::remove_file(&record);
            let out = Command::new("/bin/sh")
                .arg("-c")
                .arg(bus.prelude(UNIT) + r#"exec "$@""#)
                .args(["komari-scope", "/bin/sh", "-c", "echo $$"])
                .env_remove("XDG_RUNTIME_DIR")
                .env("FAKE_EXIT", exit)
                .output()
                .unwrap();
            assert!(out.status.success());
            let calls = std::fs::read_to_string(&record).unwrap_or_default();
            (
                String::from_utf8_lossy(&out.stdout).trim().to_string(),
                calls.lines().map(str::to_string).collect(),
            )
        };
        let fake_path = fake.to_str().unwrap();

        let (pid, calls) = run(bus(fake_path, false), "0");
        assert_eq!(
            calls,
            [format!(
                "|--system --timeout=2 call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
                 org.freedesktop.systemd1.Manager StartTransientUnit ssa(sv)a(sa(sv)) {UNIT} fail 3 PIDs au 1 {pid} \
                 Description s Komari terminal CollectMode s inactive-or-failed 0"
            )]
        );

        // The first call fails (a very old systemd without CollectMode): one
        // more try without it, and the program starts either way.
        let (pid, calls) = run(bus(fake_path, false), "1");
        assert!(!pid.is_empty());
        assert_eq!(calls.len(), 2);
        assert!(calls[1].ends_with(&format!(
            " fail 2 PIDs au 1 {pid} Description s Komari terminal 0"
        )));

        // Not root: the user manager, whose bus is under /run/user/<uid>.
        let (_, calls) = run(bus(fake_path, true), "0");
        assert_eq!(calls.len(), 1);
        assert!(
            calls[0].starts_with("/run/user/4242|--user --timeout=2 call "),
            "{calls:?}"
        );

        // No busctl at all.
        let (pid, _) = run(bus(dir.join("missing").to_str().unwrap(), false), "0");
        assert!(!pid.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
