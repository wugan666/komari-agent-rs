//! File contents travel through the panel's raw transfer endpoint
//! (/api/clients/transfer/:id), ported from the Go agent's file_stream.go:
//! ranged downloads, chunked uploads into a private part file, commit and
//! cancel with in-flight stream cancellation.

use crate::config::Config;
use crate::files::{self, Args, OpResult, arg_bool, arg_i64, arg_str};
use crate::http;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::net::TcpStream;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const DEFAULT_CHUNK: i64 = 25 << 20;
const MAX_CHUNK: i64 = 128 << 20;
const STREAM_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const BUFFER: usize = 512 * 1024;
const MAX_STREAMS: usize = 8;
const MAX_UPLOADS: usize = 64;
const UPLOAD_IDLE: Duration = Duration::from_secs(3600);
const CANCEL_TOMBSTONE: Duration = Duration::from_secs(15 * 60);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- stream slots

static SLOTS: Mutex<usize> = Mutex::new(0);
static SLOT_FREED: Condvar = Condvar::new();

struct Slot;

impl Drop for Slot {
    fn drop(&mut self) {
        *lock(&SLOTS) -= 1;
        SLOT_FREED.notify_one();
    }
}

fn acquire_slot(deadline: Instant, cancel: Option<&CancelHandle>) -> Result<Slot, String> {
    let mut used = lock(&SLOTS);
    loop {
        if cancel.is_some_and(|c| c.is_canceled()) {
            return Err("context canceled".into());
        }
        if *used < MAX_STREAMS {
            *used += 1;
            return Ok(Slot);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("context deadline exceeded".into());
        }
        used = SLOT_FREED
            .wait_timeout(used, left.min(Duration::from_secs(1)))
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
}

// ---------------------------------------------------------------- cancellation

#[derive(Default)]
struct CancelHandle {
    canceled: AtomicBool,
    stream: Mutex<Option<TcpStream>>,
}

impl CancelHandle {
    fn is_canceled(&self) -> bool {
        self.canceled.load(Ordering::SeqCst)
    }

    fn cancel(&self) {
        self.canceled.store(true, Ordering::SeqCst);
        if let Some(s) = lock(&self.stream).as_ref() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Registers the live connection; false when already cancelled.
    fn attach(&self, stream: Option<TcpStream>) -> bool {
        let mut slot = lock(&self.stream);
        *slot = stream;
        if self.is_canceled() {
            if let Some(s) = slot.as_ref() {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            return false;
        }
        true
    }
}

#[derive(Default)]
struct Lifecycle {
    active: usize,
    canceled: bool,
    canceled_at: Option<Instant>,
    streams: HashMap<String, Arc<CancelHandle>>,
}

static LIFECYCLES: Mutex<Option<HashMap<String, Lifecycle>>> = Mutex::new(None);
static LIFECYCLE_IDLE: Condvar = Condvar::new();

fn prune_lifecycles(map: &mut HashMap<String, Lifecycle>, now: Instant) {
    map.retain(|_, s| {
        !(s.canceled
            && s.active == 0
            && s.canceled_at
                .is_none_or(|t| now.duration_since(t) >= CANCEL_TOMBSTONE))
    });
}

struct StreamGuard {
    upload_id: String,
    stream_id: String,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let mut guard = lock(&LIFECYCLES);
        let map = guard.get_or_insert_with(HashMap::new);
        let mut remove = false;
        if let Some(state) = map.get_mut(&self.upload_id) {
            if !self.stream_id.is_empty() {
                state.streams.remove(&self.stream_id);
            }
            if state.active > 0 {
                state.active -= 1;
                if state.active == 0 {
                    remove = !state.canceled;
                    LIFECYCLE_IDLE.notify_all();
                }
            }
        }
        if remove {
            map.remove(&self.upload_id);
        }
    }
}

fn begin_stream(
    upload_id: &str,
    stream_id: &str,
    handle: Arc<CancelHandle>,
) -> Result<Option<StreamGuard>, String> {
    if upload_id.is_empty() {
        return Ok(None);
    }
    let mut guard = lock(&LIFECYCLES);
    let map = guard.get_or_insert_with(HashMap::new);
    prune_lifecycles(map, Instant::now());
    let state = map.entry(upload_id.to_string()).or_default();
    if state.canceled {
        return Err("upload session was cancelled".into());
    }
    state.active += 1;
    if !stream_id.is_empty() {
        state.streams.insert(stream_id.to_string(), handle);
    }
    Ok(Some(StreamGuard {
        upload_id: upload_id.to_string(),
        stream_id: stream_id.to_string(),
    }))
}

fn wait_streams(upload_id: &str) {
    if upload_id.is_empty() {
        return;
    }
    let mut guard = lock(&LIFECYCLES);
    loop {
        let map = guard.get_or_insert_with(HashMap::new);
        match map.get(upload_id) {
            Some(state) if state.active > 0 => {}
            Some(state) => {
                if !state.canceled {
                    map.remove(upload_id);
                }
                return;
            }
            None => return,
        }
        guard = LIFECYCLE_IDLE
            .wait(guard)
            .unwrap_or_else(|e| e.into_inner());
    }
}

fn cancel_streams(upload_id: &str) {
    if upload_id.is_empty() {
        return;
    }
    let handles: Vec<Arc<CancelHandle>> = {
        let mut guard = lock(&LIFECYCLES);
        let map = guard.get_or_insert_with(HashMap::new);
        prune_lifecycles(map, Instant::now());
        let state = map.entry(upload_id.to_string()).or_default();
        state.canceled = true;
        state.canceled_at = Some(Instant::now());
        state.streams.values().cloned().collect()
    };
    for handle in handles {
        handle.cancel();
    }
}

// ---------------------------------------------------------------- upload sessions

struct UploadState {
    size: i64,
    expected_size: i64,
    chunk_size: i64,
    target_path: String,
    parts: HashSet<i64>,
    part_count: i64,
    temp_path: String,
    file: Arc<File>,
    dev: u64,
    ino: u64,
    active_writes: usize,
    touched: Instant,
}

static UPLOADS: Mutex<Option<HashMap<String, UploadState>>> = Mutex::new(None);
static WRITE_LOCKS: Mutex<Option<HashMap<String, Arc<Mutex<()>>>>> = Mutex::new(None);

fn write_lock(upload_id: &str) -> Arc<Mutex<()>> {
    lock(&WRITE_LOCKS)
        .get_or_insert_with(HashMap::new)
        .entry(upload_id.to_string())
        .or_default()
        .clone()
}

fn forget_write_lock(upload_id: &str) {
    if let Some(map) = lock(&WRITE_LOCKS).as_mut() {
        map.remove(upload_id);
    }
}

fn verify_part(state: &UploadState) -> Result<(), String> {
    let meta = fs::symlink_metadata(&state.temp_path)
        .map_err(|e| format!("upload part file is unavailable: {e}"))?;
    if !meta.file_type().is_file() || meta.dev() != state.dev || meta.ino() != state.ino {
        return Err("upload part file was replaced".into());
    }
    Ok(())
}

/// Removes a session and its part file (only if it is still ours).
fn remove_upload_locked(map: &mut HashMap<String, UploadState>, upload_id: &str) -> io::Result<()> {
    let Some(state) = map.remove(upload_id) else {
        return Ok(());
    };
    if verify_part(&state).is_ok() {
        if let Err(e) = fs::remove_file(&state.temp_path) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    Ok(())
}

fn prune_uploads_locked(map: &mut HashMap<String, UploadState>, now: Instant) {
    let stale: Vec<String> = map
        .iter()
        .filter(|(_, s)| s.active_writes == 0 && now.duration_since(s.touched) > UPLOAD_IDLE)
        .map(|(id, _)| id.clone())
        .collect();
    for id in stale {
        let _ = remove_upload_locked(map, &id);
    }
}

// ---------------------------------------------------------------- transfers

fn transfer_url(cfg: &Config, args: &Args) -> Result<String, String> {
    let id = arg_str(args, "transfer_id").trim();
    let token = arg_str(args, "transfer_token").trim();
    if id.is_empty() || token.is_empty() {
        return Err("transfer_id and transfer_token are required".into());
    }
    let endpoint = cfg.endpoint.trim();
    let parsed =
        crate::netio::parse_url(endpoint).map_err(|_| "invalid agent endpoint".to_string())?;
    let base = endpoint
        .split(['?', '#'])
        .next()
        .unwrap_or(endpoint)
        .trim_end_matches('/');
    let _ = parsed;
    Ok(format!(
        "{base}/api/clients/transfer/{}?token={}&transfer_token={}",
        crate::netio::encode(id),
        crate::netio::encode(&cfg.token),
        crate::netio::encode(token)
    ))
}

fn transfer_request<'a>(url: &str, args: &Args, offset: i64, length: i64) -> http::Request<'a> {
    http::Request::post(url.to_string())
        .header("Accept-Encoding", "identity")
        .header("X-Komari-Transfer-ID", arg_str(args, "transfer_id").trim())
        .header(
            "X-Komari-Transfer-Token",
            arg_str(args, "transfer_token").trim(),
        )
        .header("X-Komari-Transfer-Offset", offset.to_string())
        .header("X-Komari-Transfer-Length", length.to_string())
        .total(STREAM_TIMEOUT)
        .idle(STREAM_TIMEOUT)
}

fn transfer_opts(cfg: &Config) -> crate::netio::Opts {
    crate::netio::Opts::control(cfg, Duration::from_secs(30))
}

fn endpoint_error(prefix: &str, resp: http::Response) -> String {
    let status = resp.status_text.clone();
    let message = resp
        .into_vec(4096)
        .map(|m| String::from_utf8_lossy(&m).trim().to_string())
        .unwrap_or_default();
    if message.is_empty() {
        format!("{prefix}: file transfer endpoint returned {status}")
    } else {
        format!("{prefix}: file transfer endpoint returned {status}: {message}")
    }
}

pub fn download(cfg: &Config, args: &Args) -> OpResult {
    let path = files::resolve(arg_str(args, "path"));
    let offset = arg_i64(args, "offset");
    let length = arg_i64(args, "length");
    if offset < 0 || length <= 0 || length > MAX_CHUNK {
        return Err(format!(
            "download_stream: invalid range offset={offset} length={length}"
        ));
    }
    let url =
        transfer_url(cfg, args).map_err(|e| format!("download_stream: build transfer URL: {e}"))?;
    let meta = fs::metadata(&path).map_err(|e| format!("download_stream: stat {path:?}: {e}"))?;
    if meta.is_dir() {
        return Err("download_stream: cannot download a directory".into());
    }
    let size = meta.len() as i64;
    if offset > size || length > size - offset {
        return Err(format!(
            "download_stream: range offset={offset} length={length} exceeds file size={size}"
        ));
    }
    let file_size = arg_i64(args, "file_size");
    if file_size > 0 && size != file_size {
        return Err("download_stream: file changed while opening stream".into());
    }
    let modified = arg_str(args, "modified_at").trim();
    if !modified.is_empty() {
        if let Some((secs, nanos)) = crate::timefmt::parse_rfc3339(modified) {
            if (meta.mtime(), meta.mtime_nsec() as u32) != (secs, nanos) {
                return Err("download_stream: file changed while opening stream".into());
            }
        }
    }
    let mut file = File::open(&path).map_err(|e| format!("download_stream: open {path:?}: {e}"))?;
    file.seek(SeekFrom::Start(offset as u64))
        .map_err(|e| format!("download_stream: open {path:?}: {e}"))?;
    let mut section = (&file).take(length as u64);
    let _slot = acquire_slot(Instant::now() + STREAM_TIMEOUT, None)
        .map_err(|e| format!("download_stream: acquire stream slot: {e}"))?;
    let mut request = transfer_request(&url, args, offset, length)
        .header("Content-Type", "application/octet-stream")
        .header("Accept", "application/json");
    if file_size > 0 {
        request = request.header(
            "Content-Range",
            format!("bytes {offset}-{}/{file_size}", offset + length - 1),
        );
    }
    let resp = request
        .reader(&mut section, length as u64)
        .send(&transfer_opts(cfg))
        .map_err(|e| format!("download_stream: HTTP request: {e}"))?;
    if !(200..300).contains(&resp.status) {
        return Err(endpoint_error("download_stream", resp));
    }
    let _ = resp.into_vec(1 << 20);
    Ok(json!({"sent": length}))
}

struct Spec {
    path: String,
    upload_id: String,
    offset: i64,
    chunk_index: i64,
    chunk_count: i64,
    total_size: i64,
    chunk_size: i64,
    expected: i64,
    first: bool,
}

fn chunk_count(size: i64, chunk: i64) -> i64 {
    if size <= 0 || chunk <= 0 {
        0
    } else {
        (size + chunk - 1) / chunk
    }
}

fn parse_spec(args: &Args) -> Result<Spec, String> {
    let mut spec = Spec {
        path: files::resolve(arg_str(args, "path")),
        upload_id: arg_str(args, "upload_id").trim().to_string(),
        offset: arg_i64(args, "offset"),
        chunk_index: arg_i64(args, "chunk_index"),
        chunk_count: arg_i64(args, "chunk_count"),
        total_size: arg_i64(args, "total_size"),
        chunk_size: arg_i64(args, "chunk_size"),
        expected: 0,
        first: arg_bool(args, "first"),
    };
    if spec.chunk_size == 0 {
        spec.chunk_size = DEFAULT_CHUNK;
    }
    if spec.upload_id.is_empty() {
        return Err("upload_id is required".into());
    }
    if spec.path == "/" || spec.path == "." {
        return Err("upload path must be a file".into());
    }
    if spec.offset < 0 || spec.chunk_count <= 0 || spec.total_size <= 0 {
        return Err("invalid upload stream metadata".into());
    }
    if spec.chunk_size <= 0 || spec.chunk_size > MAX_CHUNK {
        return Err(format!(
            "chunk_size must be between 1 and {MAX_CHUNK} bytes"
        ));
    }
    if spec.chunk_count != chunk_count(spec.total_size, spec.chunk_size) {
        return Err("chunk_count does not match total_size".into());
    }
    if spec.chunk_index < 0
        || spec.chunk_index >= spec.chunk_count
        || spec.offset != spec.chunk_index * spec.chunk_size
    {
        return Err("invalid upload chunk offset".into());
    }
    spec.expected = spec.chunk_size.min(spec.total_size - spec.offset);
    if spec.expected <= 0 {
        return Err("invalid upload chunk size".into());
    }
    Ok(spec)
}

pub fn upload(cfg: &Config, args: &Args) -> OpResult {
    let spec = parse_spec(args).map_err(|e| format!("upload_stream: invalid metadata: {e}"))?;
    let url =
        transfer_url(cfg, args).map_err(|e| format!("upload_stream: build transfer URL: {e}"))?;
    let handle = Arc::new(CancelHandle::default());
    let stream_key = arg_str(args, "transfer_id").trim().to_string();
    let _guard = begin_stream(&spec.upload_id, &stream_key, handle.clone())?;
    let _slot = acquire_slot(Instant::now() + STREAM_TIMEOUT, Some(&handle))
        .map_err(|e| format!("upload_stream: acquire stream slot: {e}"))?;
    let mut resp = transfer_request(&url, args, spec.offset, spec.expected)
        .header("Accept", "application/octet-stream")
        .send(&transfer_opts(cfg))
        .map_err(|e| format!("upload_stream: HTTP request: {e}"))?;
    if !handle.attach(resp.canceller()) {
        return Err("upload_stream: HTTP request: context canceled".into());
    }
    if !(200..300).contains(&resp.status) {
        return Err(endpoint_error("upload_stream", resp));
    }
    if let Some(len) = resp.content_length() {
        if len as i64 != spec.expected {
            return Err(format!(
                "upload_stream: response content length {len}, want {}",
                spec.expected
            ));
        }
    }
    write_chunk(&spec, &mut resp, &handle).map_err(|e| {
        format!(
            "upload_stream: write chunk offset={} length={}: {e}",
            spec.offset, spec.expected
        )
    })
}

fn write_chunk(spec: &Spec, source: &mut http::Response, handle: &CancelHandle) -> OpResult {
    let file = {
        let mut guard = lock(&UPLOADS);
        let map = guard.get_or_insert_with(HashMap::new);
        if !map.contains_key(&spec.upload_id) {
            if !spec.first {
                return Err("unknown upload session".into());
            }
            prune_uploads_locked(map, Instant::now());
            if map.len() >= MAX_UPLOADS {
                return Err(
                    "too many unfinished uploads; finish or cancel an existing upload".into(),
                );
            }
            let pattern = format!(".{}.komari-upload-*.part", files::base_of(&spec.path));
            let dir = files::dir_of(&spec.path);
            let (file, temp) = files::create_temp(&dir, &pattern)
                .map_err(|e| format!("open {dir}/{pattern}: {e}"))?;
            let meta = match file.metadata() {
                Ok(m) => m,
                Err(e) => {
                    let _ = fs::remove_file(&temp);
                    return Err(e.to_string());
                }
            };
            map.insert(
                spec.upload_id.clone(),
                UploadState {
                    size: 0,
                    expected_size: spec.total_size,
                    chunk_size: spec.chunk_size,
                    target_path: spec.path.clone(),
                    parts: HashSet::new(),
                    part_count: spec.chunk_count,
                    temp_path: temp,
                    file: Arc::new(file),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    active_writes: 0,
                    touched: Instant::now(),
                },
            );
        }
        let state = map
            .get_mut(&spec.upload_id)
            .expect("upload session present");
        if !state.target_path.is_empty()
            && files::clean(&state.target_path) != files::clean(&spec.path)
        {
            return Err("upload target path does not match session".into());
        }
        if state.expected_size != 0 && state.expected_size != spec.total_size {
            return Err("upload total size does not match session".into());
        }
        if state.chunk_size != 0 && state.chunk_size != spec.chunk_size {
            return Err("upload chunk size does not match session".into());
        }
        if state.part_count != 0 && state.part_count != spec.chunk_count {
            return Err("upload chunk count does not match session".into());
        }
        verify_part(state)?;
        state.active_writes += 1;
        state.touched = Instant::now();
        state.file.clone()
    };
    let finish = || {
        if let Some(state) = lock(&UPLOADS)
            .as_mut()
            .and_then(|m| m.get_mut(&spec.upload_id))
        {
            if Arc::ptr_eq(&state.file, &file) {
                state.active_writes = state.active_writes.saturating_sub(1);
                state.touched = Instant::now();
            }
        }
    };
    let copied = (|| -> Result<i64, String> {
        let mut buf = vec![0u8; BUFFER];
        let mut written: i64 = 0;
        while written < spec.expected {
            if handle.is_canceled() {
                return Err("context canceled".into());
            }
            let want = buf.len().min((spec.expected - written) as usize);
            let n = match source.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if handle.is_canceled() => return Err(format!("context canceled: {e}")),
                Err(e) => return Err(e.to_string()),
            };
            file.write_all_at(&buf[..n], (spec.offset + written) as u64)
                .map_err(|e| e.to_string())?;
            written += n as i64;
        }
        if written != spec.expected {
            return Err(format!(
                "upload stream ended after {written} of {} bytes",
                spec.expected
            ));
        }
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(written)
    })();
    finish();
    let written = copied?;
    let mut guard = lock(&UPLOADS);
    let Some(state) = guard.as_mut().and_then(|m| m.get_mut(&spec.upload_id)) else {
        return Err("upload session was cancelled while receiving the stream".into());
    };
    state.expected_size = spec.total_size;
    state.chunk_size = spec.chunk_size;
    state.part_count = spec.chunk_count;
    state.size = state.size.max(spec.offset + written);
    if state.target_path.is_empty() {
        state.target_path = spec.path.clone();
    }
    state.parts.insert(spec.chunk_index);
    state.touched = Instant::now();
    Ok(json!({"received": written, "offset": spec.offset + written}))
}

pub fn cancel(args: &Args) -> OpResult {
    let upload_id = arg_str(args, "upload_id").trim().to_string();
    if upload_id.is_empty() {
        return Err("upload_id is required".into());
    }
    // Stop in-flight body readers before removing the part file.
    cancel_streams(&upload_id);
    wait_streams(&upload_id);
    let wl = write_lock(&upload_id);
    let result = (|| {
        let _held = lock(&wl);
        let target = arg_str(args, "path").trim();
        let target = if target.is_empty() {
            String::new()
        } else {
            files::resolve(target)
        };
        let mut guard = lock(&UPLOADS);
        let map = guard.get_or_insert_with(HashMap::new);
        if let Some(state) = map.get(&upload_id) {
            if !target.is_empty()
                && !state.target_path.is_empty()
                && !files::same_path(&target, &state.target_path)
            {
                return Err("upload target path does not match session".to_string());
            }
            remove_upload_locked(map, &upload_id).map_err(|e| e.to_string())?;
        }
        Ok(json!({"cancelled": true}))
    })();
    forget_write_lock(&upload_id);
    result
}

pub fn commit(args: &Args) -> OpResult {
    let upload_id = arg_str(args, "upload_id").trim().to_string();
    let path = files::resolve(arg_str(args, "path"));
    let total = arg_i64(args, "total_size");
    let mut chunk = arg_i64(args, "chunk_size");
    let count = arg_i64(args, "chunk_count");
    if upload_id.is_empty() {
        return Err("upload_id is required".into());
    }
    if path == "/" || path == "." {
        return Err("upload path must be a file".into());
    }
    if total <= 0 || count <= 0 {
        return Err("chunk_count and total_size are required".into());
    }
    if chunk == 0 {
        chunk = DEFAULT_CHUNK;
    }
    if chunk <= 0 || chunk > MAX_CHUNK {
        return Err(format!(
            "chunk_size must be between 1 and {MAX_CHUNK} bytes"
        ));
    }
    if count != chunk_count(total, chunk) {
        return Err(format!(
            "chunk_count {count} does not match total_size {total}"
        ));
    }
    // Streams write independent offsets concurrently; wait for all of them.
    wait_streams(&upload_id);
    let wl = write_lock(&upload_id);
    let result = (|| {
        let _held = lock(&wl);
        let file = {
            let guard = lock(&UPLOADS);
            let Some(state) = guard.as_ref().and_then(|m| m.get(&upload_id)) else {
                return Err("unknown upload session".to_string());
            };
            if !state.target_path.is_empty() && !files::same_path(&state.target_path, &path) {
                return Err("upload target path does not match session".into());
            }
            if state.expected_size != 0 && state.expected_size != total {
                return Err("upload total size does not match session".into());
            }
            if state.chunk_size != 0 && state.chunk_size != chunk {
                return Err("upload chunk size does not match session".into());
            }
            if state.part_count != 0 && state.part_count != count {
                return Err("upload chunk count does not match session".into());
            }
            if state.parts.len() as i64 != count {
                return Err(format!(
                    "upload incomplete: received {} of {count} chunks",
                    state.parts.len()
                ));
            }
            verify_part(state)?;
            state.file.clone()
        };
        let size = file.metadata().map_err(|e| e.to_string())?.len() as i64;
        if size < total {
            return Err(format!("upload part file is {size} bytes, want {total}"));
        }
        if size > total {
            file.set_len(total as u64).map_err(|e| e.to_string())?;
        }
        let target_dir = files::dir_of(&path);
        files::mkdir_all(&target_dir, 0o755).map_err(|e| format!("mkdir {target_dir}: {e}"))?;
        let mode = match fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => {
                return Err("cannot replace a directory with a file".into());
            }
            Ok(meta) => meta.mode() & 0o777,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0o644,
            Err(e) => return Err(format!("stat {path}: {e}")),
        };
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        // Every failure from here on ends the session.
        let state = lock(&UPLOADS).as_mut().and_then(|m| m.remove(&upload_id));
        let Some(state) = state else {
            return Err("unknown upload session".into());
        };
        let temp = state.temp_path.clone();
        let outcome = verify_part(&state).and_then(|_| {
            fs::rename(&temp, &path).map_err(|e| format!("rename {temp} {path}: {e}"))
        });
        if let Err(e) = outcome {
            if verify_part(&state).is_ok() {
                let _ = fs::remove_file(&temp);
            }
            return Err(e);
        }
        drop(state);
        files::sync_dir(&target_dir).map_err(|e| e.to_string())?;
        Ok(json!({"received": total, "final": true, "offset": total}))
    })();
    forget_write_lock(&upload_id);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: serde_json::Value) -> Args {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn spec_validation() {
        let ok = parse_spec(&args(json!({"path": "/tmp/x", "upload_id": "u", "offset": 10, "chunk_index": 1, "chunk_count": 3, "total_size": 25, "chunk_size": 10}))).unwrap();
        assert_eq!(ok.expected, 10);
        let last = parse_spec(&args(json!({"path": "/tmp/x", "upload_id": "u", "offset": 20, "chunk_index": 2, "chunk_count": 3, "total_size": 25, "chunk_size": 10}))).unwrap();
        assert_eq!(last.expected, 5);
        assert!(parse_spec(&args(json!({"path": "/tmp/x", "upload_id": "u", "offset": 5, "chunk_index": 1, "chunk_count": 3, "total_size": 25, "chunk_size": 10}))).is_err());
        assert!(
            parse_spec(&args(
                json!({"path": "/", "upload_id": "u", "chunk_count": 1, "total_size": 1})
            ))
            .is_err()
        );
    }

    #[test]
    fn cancel_unknown_upload() {
        assert_eq!(
            cancel(&args(json!({"upload_id": "nope"}))).unwrap(),
            json!({"cancelled": true})
        );
        assert!(begin_stream("nope", "t", Arc::new(CancelHandle::default())).is_err());
    }
}
