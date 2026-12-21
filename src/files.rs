//! File management (agent.file), ported from the Go agent's files.go and
//! files_unix.go. Results are JSON values matching the Go agent's.

use crate::config::Config;
use serde_json::{Map, Value, json};
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, BufRead, BufReader};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SEARCH_LIMIT: usize = 500;
pub type Args = Map<String, Value>;
pub type OpResult = Result<Value, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// The OS message without Rust's " (os error N)" suffix, lowercased like Go.
fn os_msg(e: &io::Error) -> String {
    let msg = e.to_string();
    msg.split(" (os error")
        .next()
        .unwrap_or(&msg)
        .to_lowercase()
}

/// Formats an io::Error the way Go prints *PathError: "op path: message".
fn path_err(op: &str, path: &str, e: io::Error) -> String {
    format!("{op} {path}: {}", os_msg(&e))
}

pub fn arg_str<'a>(args: &'a Args, key: &str) -> &'a str {
    args.get(key).and_then(Value::as_str).unwrap_or("")
}

pub fn arg_bool(args: &Args, key: &str) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub fn arg_i64(args: &Args, key: &str) -> i64 {
    match args.get(key) {
        Some(v) => v
            .as_i64()
            .or_else(|| v.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        None => 0,
    }
}

/// Handles one agent.file request and posts the result.
pub fn handle(cfg: &'static Config, params: Value) {
    let uuid = params["uuid"].as_str().unwrap_or("").to_string();
    let request_id = params["request_id"].as_str().unwrap_or("").to_string();
    let op = params["op"].as_str().unwrap_or("").to_string();
    let args = params
        .get("args")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let outcome = if cfg.disable_web_ssh {
        Err("web control is disabled".to_string())
    } else {
        execute(cfg, &op, &args)
    };
    let mut result = json!({"uuid": uuid, "request_id": request_id, "ok": outcome.is_ok()});
    match outcome {
        Ok(value) => result["result"] = value,
        Err(e) => {
            log!(
                "[file-transfer] operation failed op={op} request_id={request_id} upload_id={} transfer_id={}: {e}",
                arg_str(&args, "upload_id"),
                arg_str(&args, "transfer_id")
            );
            result["error"] = e.into();
        }
    }
    post_result(cfg, &result);
}

fn post_result(cfg: &Config, result: &Value) {
    let body = crate::agent::notification("agent.file.result", result.clone()).to_string();
    let url = format!(
        "{}/api/clients/v2/rpc?token={}",
        cfg.endpoint.trim_end_matches('/'),
        crate::netio::encode(&cfg.token)
    );
    let opts = crate::netio::Opts::control(cfg, Duration::from_secs(60));
    for attempt in 1..=4u64 {
        let resp = crate::http::Request::post(url.clone())
            .header("Content-Type", "application/json")
            .body(body.as_bytes())
            .send(&opts);
        match resp {
            Ok(r) if (200..300).contains(&r.status) => {
                let _ = r.into_vec(1 << 20);
                return;
            }
            Ok(r) if (400..500).contains(&r.status) => {
                log!("file result endpoint returned {}", r.status);
                return;
            }
            Ok(r) if attempt == 4 => log!("file result endpoint returned {}", r.status),
            Err(e) if attempt == 4 => log!("failed to return file result: {e}"),
            _ => std::thread::sleep(Duration::from_millis(500 * attempt)),
        }
    }
}

fn execute(cfg: &Config, op: &str, args: &Args) -> OpResult {
    match op {
        "list" => list(arg_str(args, "path")),
        "list_roots" => list_roots(),
        "stat" => stat(arg_str(args, "path")),
        "create" => create(arg_str(args, "path")),
        "mkdir" => mkdir(arg_str(args, "path"), arg_str(args, "mode")),
        "delete" => delete(arg_str(args, "path")),
        "move" => move_path(arg_str(args, "source"), arg_str(args, "destination")),
        "copy" => copy_path(arg_str(args, "source"), arg_str(args, "destination")),
        "chmod" => chmod(arg_str(args, "path"), arg_str(args, "mode")),
        "chown" => chown(args),
        "search" => search(args),
        "download_stream" => crate::file_stream::download(cfg, args),
        "upload_stream" => crate::file_stream::upload(cfg, args),
        "upload_commit" => crate::file_stream::commit(args),
        "upload_cancel" => crate::file_stream::cancel(args),
        other => Err(format!("unsupported file operation: {other}")),
    }
}

// ---------------------------------------------------------------- paths

/// Lexical path cleaning with Go's filepath.Clean semantics.
pub fn clean(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let rooted = path.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|p| *p != "..") {
                    out.pop();
                } else if !rooted {
                    out.push("..");
                }
            }
            p => out.push(p),
        }
    }
    let joined = out.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

pub fn resolve(path: &str) -> String {
    let trimmed = path.trim();
    let trimmed = if trimmed.is_empty() { "/" } else { trimmed };
    if trimmed == "~" || trimmed.starts_with("~/") {
        if let Some(home) = std::env::var("HOME").ok().filter(|h| !h.is_empty()) {
            if trimmed == "~" {
                return home;
            }
            return clean(&format!("{home}/{}", &trimmed[2..]));
        }
    }
    clean(trimmed)
}

pub fn dir_of(path: &str) -> String {
    match path.rfind('/') {
        Some(0) => "/".into(),
        Some(i) => clean(&path[..i]),
        None => ".".into(),
    }
}

pub fn base_of(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".into();
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed).to_string()
}

fn join(dir: &str, name: &str) -> String {
    clean(&format!("{dir}/{name}"))
}

pub fn same_path(a: &str, b: &str) -> bool {
    clean(a) == clean(b)
}

fn path_contains(parent: &str, child: &str) -> bool {
    let (p, c) = (clean(parent), clean(child));
    if p.starts_with('/') != c.starts_with('/') || p == c {
        return false;
    }
    if p == "/" {
        return true;
    }
    if p == "." {
        return !(c == ".." || c.starts_with("../"));
    }
    c.starts_with(&format!("{p}/"))
}

pub fn mkdir_all(path: &str, mode: u32) -> io::Result<()> {
    if Path::new(path).is_dir() {
        return Ok(());
    }
    DirBuilder::new().recursive(true).mode(mode).create(path)
}

/// Creates a uniquely named file like Go's os.CreateTemp (mode 0600).
pub fn create_temp(dir: &str, pattern: &str) -> io::Result<(File, String)> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let (prefix, suffix) = pattern.rsplit_once('*').unwrap_or((pattern, ""));
    for _ in 0..10_000 {
        let seed = crate::timefmt::unix_nanos() as u64
            ^ (std::process::id() as u64) << 32
            ^ SEQ
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let name = join(dir, &format!("{prefix}{}{suffix}", seed % 10_000_000_000));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&name)
        {
            Ok(f) => return Ok((f, name)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("failed to create a temporary file"))
}

pub fn sync_dir(dir: &str) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

pub fn parse_mode(value: &str) -> Result<u32, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("mode is required".into());
    }
    u32::from_str_radix(value.strip_prefix("0o").unwrap_or(value), 8)
        .map_err(|_| format!("invalid octal mode: {value}"))
}

// ---------------------------------------------------------------- file info

/// Go's fs.FileMode.String() for a Unix st_mode.
fn mode_string(mode: u32) -> String {
    let fmt = mode & libc::S_IFMT;
    let mut s = String::new();
    if fmt == libc::S_IFDIR {
        s.push('d');
    }
    if fmt == libc::S_IFLNK {
        s.push('L');
    }
    if fmt == libc::S_IFBLK || fmt == libc::S_IFCHR {
        s.push('D');
    }
    if fmt == libc::S_IFIFO {
        s.push('p');
    }
    if fmt == libc::S_IFSOCK {
        s.push('S');
    }
    if mode & libc::S_ISUID != 0 {
        s.push('u');
    }
    if mode & libc::S_ISGID != 0 {
        s.push('g');
    }
    if fmt == libc::S_IFCHR {
        s.push('c');
    }
    if mode & libc::S_ISVTX != 0 {
        s.push('t');
    }
    if s.is_empty() {
        s.push('-');
    }
    const RWX: &[u8; 9] = b"rwxrwxrwx";
    for (i, c) in RWX.iter().enumerate() {
        s.push(if mode & (1 << (8 - i)) != 0 {
            *c as char
        } else {
            '-'
        });
    }
    s
}

fn account_field(key: &str, file: &str, key_field: usize, value_field: usize) -> Option<String> {
    let text = fs::read_to_string(file).ok()?;
    let key = key.trim();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() <= key_field.max(value_field) {
            continue;
        }
        if fields[key_field] == key {
            return Some(fields[value_field].to_string());
        }
    }
    None
}

fn mtime(meta: &Metadata) -> SystemTime {
    let (secs, nanos) = (meta.mtime(), meta.mtime_nsec());
    if secs >= 0 {
        UNIX_EPOCH + Duration::new(secs as u64, nanos as u32)
    } else {
        UNIX_EPOCH
    }
}

fn fill_info(item: &mut Map<String, Value>, meta: &Metadata) {
    item.insert("is_dir".into(), meta.is_dir().into());
    item.insert("size".into(), (meta.size() as i64).into());
    item.insert("mode".into(), mode_string(meta.mode()).into());
    item.insert(
        "mode_octal".into(),
        format!("{:04o}", meta.mode() & 0o777).into(),
    );
    item.insert("uid".into(), meta.uid().into());
    item.insert("gid".into(), meta.gid().into());
    item.insert(
        "owner".into(),
        account_field(&meta.uid().to_string(), "/etc/passwd", 2, 0)
            .unwrap_or_default()
            .into(),
    );
    item.insert(
        "group".into(),
        account_field(&meta.gid().to_string(), "/etc/group", 2, 0)
            .unwrap_or_default()
            .into(),
    );
    item.insert(
        "modified_at".into(),
        crate::timefmt::rfc3339(mtime(meta)).into(),
    );
}

fn describe(path: &str, symlink: bool) -> io::Result<Value> {
    let meta = if symlink {
        fs::symlink_metadata(path)?
    } else {
        fs::metadata(path)?
    };
    let mut item = Map::new();
    item.insert("name".into(), base_of(path).into());
    item.insert("path".into(), path.into());
    item.insert("is_dir".into(), false.into());
    item.insert("is_symlink".into(), symlink.into());
    fill_info(&mut item, &meta);
    if symlink {
        if let Ok(target) = fs::read_link(path) {
            item.insert(
                "target".into(),
                target.to_string_lossy().into_owned().into(),
            );
            if let Ok(target_meta) = fs::metadata(path) {
                fill_info(&mut item, &target_meta);
            }
        }
    }
    // Keep Go's field order for readability of raw results.
    let order = [
        "name",
        "path",
        "is_dir",
        "is_symlink",
        "size",
        "mode",
        "mode_octal",
        "uid",
        "gid",
        "owner",
        "group",
        "modified_at",
        "target",
    ];
    let mut ordered = Map::new();
    for key in order {
        if let Some(v) = item.remove(key) {
            ordered.insert(key.into(), v);
        }
    }
    Ok(Value::Object(ordered))
}

fn is_symlink(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

// ---------------------------------------------------------------- operations

fn list(root: &str) -> OpResult {
    let root = resolve(root);
    let mut entries: Vec<(String, bool)> = fs::read_dir(&root)
        .map_err(|e| path_err("open", &root, e))?
        .filter_map(|e| e.ok())
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                e.file_type().is_ok_and(|t| t.is_symlink()),
            )
        })
        .collect();
    entries.sort();
    let mut files: Vec<Value> = entries
        .iter()
        .filter_map(|(name, link)| describe(&join(&root, name), *link).ok())
        .collect();
    files.sort_by(|a, b| {
        let (da, db) = (
            a["is_dir"].as_bool().unwrap_or(false),
            b["is_dir"].as_bool().unwrap_or(false),
        );
        db.cmp(&da).then_with(|| {
            let na = a["name"].as_str().unwrap_or("").to_lowercase();
            let nb = b["name"].as_str().unwrap_or("").to_lowercase();
            na.cmp(&nb)
        })
    });
    Ok(Value::Array(files))
}

fn list_roots() -> OpResult {
    let mut info = describe("/", false).map_err(|e| path_err("stat", "/", e))?;
    info["name"] = "/".into();
    info["path"] = "/".into();
    Ok(json!([info]))
}

fn stat(path: &str) -> OpResult {
    let path = resolve(path);
    describe(&path, is_symlink(&path)).map_err(|e| path_err("stat", &path, e))
}

fn create(path: &str) -> OpResult {
    let path = resolve(path);
    if path == "/" || path == "." {
        return Err("file path is required".into());
    }
    let dir = dir_of(&path);
    mkdir_all(&dir, 0o755).map_err(|e| path_err("mkdir", &dir, e))?;
    let mut mode = 0o644;
    match fs::metadata(&path) {
        Ok(meta) if meta.is_dir() => return Err("cannot replace a directory with a file".into()),
        Ok(meta) => mode = meta.mode() & 0o777,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(path_err("stat", &path, e)),
    }
    let (file, temp) =
        create_temp(&dir, ".komari-empty-*").map_err(|e| path_err("open", &dir, e))?;
    let result = (|| {
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| path_err("chmod", &temp, e))?;
        drop(file);
        fs::rename(&temp, &path).map_err(|e| format!("rename {temp} {path}: {}", os_msg(&e)))?;
        Ok::<(), String>(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    sync_dir(&dir).map_err(err)?;
    Ok(json!({"created": true, "size": 0}))
}

fn mkdir(path: &str, mode: &str) -> OpResult {
    let path = resolve(path);
    let mode = if mode.trim().is_empty() {
        0o755
    } else {
        parse_mode(mode)?
    };
    mkdir_all(&path, mode & 0o777).map_err(|e| path_err("mkdir", &path, e))?;
    Ok(json!({"created": true}))
}

fn remove_all(path: &str) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn delete(path: &str) -> OpResult {
    let path = resolve(path);
    if path == "/" {
        return Err("refusing to delete a filesystem root".into());
    }
    fs::symlink_metadata(&path).map_err(|e| path_err("lstat", &path, e))?;
    remove_all(&path).map_err(|e| path_err("unlinkat", &path, e))?;
    Ok(json!({"deleted": true}))
}

fn set_mtime(path: &str, t: SystemTime) -> io::Result<()> {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let ts = libc::timespec {
        tv_sec: d.as_secs() as _,
        tv_nsec: d.subsec_nanos() as _,
    };
    let times = [ts, ts];
    let c = std::ffi::CString::new(path).map_err(io::Error::other)?;
    if unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn copy_regular(source: &str, destination: &str, meta: &Metadata) -> io::Result<()> {
    let mut input = File::open(source)?;
    mkdir_all(&dir_of(destination), 0o755)?;
    let perm = meta.mode() & 0o777;
    let mut output = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(perm)
        .open(destination)?;
    if let Err(e) = io::copy(&mut input, &mut output) {
        drop(output);
        let _ = fs::remove_file(destination);
        return Err(e);
    }
    drop(output);
    fs::set_permissions(destination, fs::Permissions::from_mode(perm))?;
    set_mtime(destination, mtime(meta))
}

fn copy_symlink(source: &str, destination: &str) -> io::Result<()> {
    let target = fs::read_link(source)?;
    mkdir_all(&dir_of(destination), 0o755)?;
    match fs::symlink_metadata(destination) {
        Ok(existing) => {
            if existing.is_dir() {
                return Err(io::Error::other(
                    "cannot replace destination directory with a symlink",
                ));
            }
            fs::remove_file(destination)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::os::unix::fs::symlink(target, destination)
}

fn copy_directory(source: &str, destination: &str) -> io::Result<()> {
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() {
        return copy_symlink(source, destination);
    }
    if !meta.is_dir() {
        return copy_regular(source, destination, &meta);
    }
    let perm = meta.mode() & 0o777;
    mkdir_all(destination, perm)?;
    fs::set_permissions(destination, fs::Permissions::from_mode(perm))?;
    set_mtime(destination, mtime(&meta))?;
    let mut names: Vec<String> = fs::read_dir(source)?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?;
    names.sort();
    for name in names {
        copy_directory(&join(source, &name), &join(destination, &name))?;
    }
    Ok(())
}

fn move_path(source: &str, destination: &str) -> OpResult {
    let (source, destination) = (resolve(source), resolve(destination));
    if same_path(&source, &destination) {
        return Ok(json!({"moved": true}));
    }
    if path_contains(&source, &destination) {
        return Err("cannot move a path into itself".into());
    }
    mkdir_all(&dir_of(&destination), 0o755).map_err(err)?;
    if let Err(e) = fs::rename(&source, &destination) {
        if !matches!(e.raw_os_error(), Some(libc::EXDEV) | Some(17)) {
            return Err(format!("rename {source} {destination}: {}", os_msg(&e)));
        }
        let meta = fs::symlink_metadata(&source).map_err(|e| path_err("lstat", &source, e))?;
        if meta.file_type().is_symlink() {
            copy_symlink(&source, &destination).map_err(err)?;
        } else if meta.is_dir() {
            copy_directory(&source, &destination).map_err(err)?;
        } else {
            copy_regular(&source, &destination, &meta).map_err(err)?;
        }
        remove_all(&source).map_err(err)?;
    }
    Ok(json!({"moved": true}))
}

fn copy_path(source: &str, destination: &str) -> OpResult {
    let (source, destination) = (resolve(source), resolve(destination));
    if same_path(&source, &destination) {
        return Err("source and destination are the same".into());
    }
    let meta = fs::symlink_metadata(&source).map_err(|e| path_err("lstat", &source, e))?;
    if meta.is_dir() {
        if path_contains(&source, &destination) {
            return Err("cannot copy a directory into itself".into());
        }
        copy_directory(&source, &destination).map_err(err)?;
    } else if meta.file_type().is_symlink() {
        copy_symlink(&source, &destination).map_err(err)?;
    } else {
        copy_regular(&source, &destination, &meta).map_err(err)?;
    }
    Ok(json!({"copied": true}))
}

fn chmod(path: &str, mode: &str) -> OpResult {
    let path = resolve(path);
    let mode = parse_mode(mode)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(mode & 0o777))
        .map_err(|e| path_err("chmod", &path, e))?;
    Ok(json!({"mode": format!("{mode:04o}")}))
}

fn resolve_account(value: &str, user: bool) -> Result<i64, String> {
    let value = value.trim();
    if value.is_empty() || value == "-" {
        return Ok(-1);
    }
    if let Ok(n) = value.parse::<i64>() {
        return Ok(n);
    }
    let kind = if user { "user" } else { "group" };
    let file = if user { "/etc/passwd" } else { "/etc/group" };
    match account_field(value, file, 0, 2) {
        Some(id) => id
            .parse()
            .map_err(|_| format!("invalid {kind} id for {value}")),
        None => Err(format!("unknown {kind}: {value}")),
    }
}

fn chown(args: &Args) -> OpResult {
    let path = resolve(arg_str(args, "path"));
    let mut uid: i64 = -1;
    let mut gid: i64 = -1;
    if args.contains_key("uid") {
        uid = arg_i64(args, "uid");
    }
    let owner = arg_str(args, "owner");
    if !owner.is_empty() {
        uid = resolve_account(owner, true)?;
    }
    if args.contains_key("gid") {
        gid = arg_i64(args, "gid");
    }
    let group = arg_str(args, "group");
    if !group.is_empty() {
        gid = resolve_account(group, false)?;
    }
    let c = std::ffi::CString::new(path.as_str()).map_err(err)?;
    if unsafe { libc::chown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) } != 0 {
        return Err(path_err("chown", &path, io::Error::last_os_error()));
    }
    Ok(json!({"uid": uid, "gid": gid}))
}

fn match_content(path: &str, lower_query: &str) -> Option<Value> {
    let meta = fs::metadata(path).ok()?;
    if meta.is_dir() || meta.len() > 10 * 1024 * 1024 {
        return None;
    }
    let mut reader = BufReader::with_capacity(64 * 1024, File::open(path).ok()?);
    let mut line = Vec::new();
    let mut number = 0;
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        if line.len() > 1024 * 1024 {
            return None;
        }
        number += 1;
        if line.last() == Some(&b'\n') {
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
        }
        let text = String::from_utf8_lossy(&line);
        if text.to_lowercase().contains(lower_query) {
            let cut = String::from_utf8_lossy(&line[..line.len().min(300)]).into_owned();
            return Some(json!({"path": path, "line": number, "text": cut, "is_dir": false}));
        }
    }
}

struct Search<'a> {
    lower_query: &'a str,
    content: bool,
    matches: Vec<Value>,
}

impl Search<'_> {
    fn full(&self) -> bool {
        self.matches.len() >= SEARCH_LIMIT
    }

    fn visit(&mut self, path: &str, name: &str, is_dir: bool, is_link: bool) {
        let name_match = name.to_lowercase().contains(self.lower_query);
        if name_match && !self.content {
            self.matches
                .push(json!({"path": path, "line": 0, "is_dir": is_dir}));
        } else if self.content && !is_dir && !is_link {
            if let Some(m) = match_content(path, self.lower_query) {
                self.matches.push(m);
            }
        }
    }

    fn walk_dir(&mut self, dir: &str) -> io::Result<()> {
        let mut entries: Vec<(String, bool, bool)> = fs::read_dir(dir)?
            .filter_map(|e| e.ok())
            .map(|e| {
                let t = e.file_type().ok();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    t.is_some_and(|t| t.is_dir()),
                    t.is_some_and(|t| t.is_symlink()),
                )
            })
            .collect();
        entries.sort();
        for (name, is_dir, is_link) in entries {
            if self.full() {
                return Ok(());
            }
            let path = join(dir, &name);
            self.visit(&path, &name, is_dir, is_link);
            if is_dir {
                // Unreadable subdirectories are skipped.
                let _ = self.walk_dir(&path);
            }
        }
        Ok(())
    }
}

fn search(args: &Args) -> OpResult {
    let query = arg_str(args, "query");
    if query.is_empty() {
        return Err("query is required".into());
    }
    let root = resolve(arg_str(args, "path"));
    let lower = query.to_lowercase();
    let mut s = Search {
        lower_query: &lower,
        content: arg_bool(args, "content"),
        matches: Vec::new(),
    };
    let meta = fs::symlink_metadata(&root).map_err(|e| path_err("lstat", &root, e))?;
    s.visit(
        &root,
        &base_of(&root),
        meta.is_dir(),
        meta.file_type().is_symlink(),
    );
    if meta.is_dir() && !s.full() {
        s.walk_dir(&root).map_err(|e| path_err("open", &root, e))?;
    }
    let limited = s.full();
    Ok(json!({"matches": s.matches, "limited": limited}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleaning() {
        assert_eq!(clean("/a/b/../c/./"), "/a/c");
        assert_eq!(clean("/../x"), "/x");
        assert_eq!(clean("a/../../b"), "../b");
        assert_eq!(clean(""), ".");
        assert_eq!(dir_of("/a/b"), "/a");
        assert_eq!(dir_of("/a"), "/");
        assert_eq!(base_of("/a/b/"), "b");
        assert!(path_contains("/a", "/a/b"));
        assert!(!path_contains("/a", "/ab"));
        assert!(!path_contains("/a", "/a"));
        assert!(path_contains("/", "/x"));
    }

    #[test]
    fn modes() {
        assert_eq!(mode_string(libc::S_IFDIR | 0o755), "drwxr-xr-x");
        assert_eq!(mode_string(libc::S_IFREG | 0o644), "-rw-r--r--");
        assert_eq!(
            mode_string(libc::S_IFDIR | libc::S_ISVTX | 0o777),
            "dtrwxrwxrwx"
        );
        assert_eq!(mode_string(libc::S_IFCHR | 0o666), "Dcrw-rw-rw-");
        assert_eq!(
            mode_string(libc::S_IFREG | libc::S_ISUID | 0o755),
            "urwxr-xr-x"
        );
        assert_eq!(mode_string(libc::S_IFLNK | 0o777), "Lrwxrwxrwx");
        assert_eq!(parse_mode("0o755"), Ok(0o755));
        assert!(parse_mode("9").is_err());
    }

    #[test]
    fn operations() {
        let dir = std::env::temp_dir().join(format!("komari-files-test-{}", std::process::id()));
        let d = dir.to_string_lossy().into_owned();
        let _ = fs::remove_dir_all(&dir);
        mkdir(&format!("{d}/x/y"), "").unwrap();
        create(&format!("{d}/x/f.txt")).unwrap();
        fs::write(format!("{d}/x/f.txt"), "hello\nNeedle here\n").unwrap();
        copy_path(&format!("{d}/x"), &format!("{d}/z")).unwrap();
        assert!(copy_path(&format!("{d}/x"), &format!("{d}/x/inner")).is_err());
        move_path(&format!("{d}/z/f.txt"), &format!("{d}/z/g.txt")).unwrap();
        let listing = list(&format!("{d}/z")).unwrap();
        assert_eq!(listing[0]["name"], "y");
        assert_eq!(listing[1]["name"], "g.txt");
        assert_eq!(listing[1]["size"], 18);
        let mut a = Args::new();
        a.insert("path".into(), d.clone().into());
        a.insert("query".into(), "needle".into());
        a.insert("content".into(), true.into());
        let found = search(&a).unwrap();
        assert_eq!(found["matches"].as_array().unwrap().len(), 2);
        assert_eq!(found["matches"][0]["line"], 2);
        assert_eq!(
            chmod(&format!("{d}/z/g.txt"), "600").unwrap()["mode"],
            "0600"
        );
        delete(&d).unwrap();
        assert!(delete("/").is_err());
    }
}
