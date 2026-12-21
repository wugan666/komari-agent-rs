//! Panel connection: v2 JSON-RPC over WebSocket with the Go agent's POST
//! fallback, event handling and basic info uploads.

use crate::config::Config;
use crate::{metrics, netio, ping, timefmt};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use tungstenite::client::IntoClientRequest;
use tungstenite::handshake::HandshakeError;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Message, WebSocket};

type Ws = WebSocket<netio::Stream>;

const CONTROL_TIMEOUT: Duration = Duration::from_secs(35);
const HEARTBEAT: Duration = Duration::from_secs(30);
const UNSUPPORTED: &str = "Remote control is not available in komari-agent-rs (slim agent).";
const PULL_CAPABILITIES: &[&str] = &["ping", "message", "event", "startup_config"];

static ACKS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static SEEN: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);
static BASIC_INFO_BUSY: AtomicBool = AtomicBool::new(false);

fn rpc_url(cfg: &Config) -> String {
    format!(
        "{}/api/clients/v2/rpc?token={}",
        cfg.endpoint,
        netio::encode(&cfg.token)
    )
}

fn to_ws(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => format!("wss://{rest}"),
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => format!("ws://{rest}"),
        _ => url.to_string(),
    }
}

fn gzip(data: &[u8]) -> Option<Vec<u8>> {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;
    let mut enc = GzEncoder::new(
        Vec::with_capacity(data.len() / 3 + 64),
        Compression::default(),
    );
    enc.write_all(data).ok()?;
    enc.finish().ok()
}

fn snippet(text: &str) -> String {
    text.chars().take(120).collect()
}

/// POSTs one JSON-RPC payload to the v2 endpoint and validates the response.
pub fn post_v2(cfg: &Config, payload: &Value, timeout: Duration) -> Result<Value, String> {
    let raw = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let compressed = if cfg.disable_compression {
        None
    } else {
        gzip(&raw)
    };
    let mut request = netio::control_agent(cfg)
        .post(rpc_url(cfg))
        .header("Content-Type", "application/json");
    if compressed.is_some() {
        request = request.header("Content-Encoding", "gzip");
    }
    let body = compressed.unwrap_or(raw);
    let mut resp = request
        .config()
        .timeout_global(Some(timeout))
        .build()
        .send(&body[..])
        .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let text = resp
        .body_mut()
        .with_config()
        .limit(16 << 20)
        .read_to_string()
        .map_err(|e| e.to_string())?;
    if status != 200 {
        return Err(format!("status code: {status},{}", snippet(&text)));
    }
    let value: Value = serde_json::from_str(&text).map_err(|e| {
        format!(
            "invalid v2 JSON-RPC response: {e}, body: {:?}",
            snippet(&text)
        )
    })?;
    if value["jsonrpc"] != "2.0" {
        return Err(format!(
            "invalid v2 JSON-RPC version, body: {:?}",
            snippet(&text)
        ));
    }
    if let Some(err) = value.get("error").filter(|e| !e.is_null()) {
        return Err(format!(
            "v2 rpc error {}: {}",
            err["code"],
            err["message"].as_str().unwrap_or("")
        ));
    }
    Ok(value)
}

fn notification(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "method": method, "params": params})
}

// ---------------------------------------------------------------- basic info

fn cpu_static() -> &'static metrics::CpuStatic {
    static CPU: OnceLock<metrics::CpuStatic> = OnceLock::new();
    CPU.get_or_init(metrics::cpu_static)
}

fn virtualization() -> &'static str {
    static VIRT: OnceLock<String> = OnceLock::new();
    VIRT.get_or_init(metrics::virtualization)
}

fn basic_info(cfg: &Config) -> Value {
    let cpu = cpu_static();
    let (ipv4, ipv6) = netio::public_ips(cfg);
    let ((mem_total, _), (swap_total, _)) = metrics::memory(cfg);
    json!({
        "cpu_name": cpu.name,
        "cpu_cores": cpu.cores,
        "cpu_physical_cores": cpu.physical_cores,
        "arch": metrics::arch(),
        "os": metrics::os_name(),
        "kernel_version": metrics::kernel_version(),
        "ipv4": ipv4,
        "ipv6": ipv6,
        "mem_total": mem_total,
        "swap_total": swap_total,
        "disk_total": metrics::disk(cfg).0,
        "gpu_name": "",
        "virtualization": virtualization(),
        "version": crate::reported_version(),
    })
}

pub fn upload_basic_info(cfg: &Config) {
    if BASIC_INFO_BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let result = post_v2(
        cfg,
        &notification("agent.basicInfo", json!({"info": basic_info(cfg)})),
        CONTROL_TIMEOUT,
    );
    BASIC_INFO_BUSY.store(false, Ordering::SeqCst);
    match result {
        Ok(_) => log!("Basic info uploaded successfully"),
        Err(e) => log!("Error uploading basic info: {e}"),
    }
}

pub fn basic_info_loop(cfg: &'static Config) {
    let every = Duration::from_secs(60 * cfg.info_report_interval.max(1) as u64);
    loop {
        upload_basic_info(cfg);
        thread::sleep(every);
    }
}

// ---------------------------------------------------------------- event bookkeeping

fn snapshot_acks() -> Vec<String> {
    ACKS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn clear_acks(sent: &[String]) {
    if sent.is_empty() {
        return;
    }
    ACKS.lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|id| !sent.contains(id));
}

fn add_ack(id: &str) {
    if !id.is_empty() {
        ACKS.lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(id.to_string());
    }
}

/// Returns false when the event id was already processed recently.
fn mark_seen(id: &str) -> bool {
    if id.is_empty() {
        return true;
    }
    let mut guard = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let seen = guard.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    seen.retain(|_, at| now.duration_since(*at) <= Duration::from_secs(600));
    if seen.contains_key(id) {
        return false;
    }
    if seen.len() >= 4096 {
        if let Some(oldest) = seen
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(k, _)| k.clone())
        {
            seen.remove(&oldest);
        }
    }
    seen.insert(id.to_string(), now);
    true
}

fn str_param<'a>(params: &'a Value, key: &str) -> &'a str {
    params.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Handles one panel event; returns true when it should be acknowledged.
fn process_event(
    cfg: &'static Config,
    method: &str,
    params: &Value,
    event_id: &str,
    ws: Option<Sender<String>>,
) -> bool {
    if !mark_seen(event_id) {
        return true;
    }
    match method {
        "agent.ping" => {
            let Some(task_id) = params.get("ping_task_id").and_then(Value::as_u64) else {
                log!("bad v2 ping params: {params}");
                return false;
            };
            let kind = str_param(params, "ping_type").to_string();
            let target = str_param(params, "ping_target").to_string();
            crate::spawn("ping", move || {
                ping::run_task(cfg, task_id, kind, target, ws)
            });
            true
        }
        "agent.exec" => {
            let task_id = str_param(params, "task_id").to_string();
            if !task_id.is_empty() {
                crate::spawn("task", move || {
                    let payload = notification(
                        "agent.taskResult",
                        json!({"task_id": task_id, "result": UNSUPPORTED, "exit_code": -1, "finished_at": timefmt::rfc3339_now()}),
                    );
                    if let Err(e) = post_v2(cfg, &payload, CONTROL_TIMEOUT) {
                        log!("Failed to upload task result: {e}");
                    }
                });
            }
            true
        }
        "agent.terminal.request" => {
            let request_id = str_param(params, "request_id").trim().to_string();
            if request_id.is_empty() {
                log!("bad v2 terminal params: empty request_id");
                return false;
            }
            crate::spawn("terminal", move || refuse_terminal(cfg, &request_id));
            true
        }
        "agent.message" | "agent.event" => {
            log!("received v2 {method}: {params}");
            true
        }
        "agent.file" => {
            let result = json!({
                "uuid": str_param(params, "uuid"),
                "request_id": str_param(params, "request_id"),
                "ok": false,
                "error": UNSUPPORTED,
            });
            crate::spawn("file", move || {
                if let Err(e) = post_v2(
                    cfg,
                    &notification("agent.file.result", result),
                    CONTROL_TIMEOUT,
                ) {
                    log!("failed to return file operation result: {e}");
                }
            });
            true
        }
        "agent.startupConfig" => {
            let request_id = str_param(params, "request_id").to_string();
            if request_id.is_empty() {
                log!("bad v2 startup configuration params");
                return false;
            }
            crate::spawn("startup-config", move || {
                let payload = json!({
                    "jsonrpc": "2.0",
                    "method": "agent.startupConfig.result",
                    "params": {"request_id": request_id, "config": cfg.startup_config()},
                    "id": request_id,
                });
                if post_v2(cfg, &payload, Duration::from_secs(15)).is_err() {
                    log!("failed to return agent startup configuration");
                }
            });
            true
        }
        "agent.switchVersion" => {
            log!(
                "Panel-driven version switching is not supported; komari-agent-rs updates itself from GitHub releases"
            );
            true
        }
        _ => {
            log!("unknown v2 event method {method}");
            false
        }
    }
}

fn process_response_events(cfg: &'static Config, resp: &Value) {
    let Some(events) = resp.pointer("/result/events").and_then(Value::as_array) else {
        return;
    };
    for event in events {
        let id = str_param(event, "id");
        let method = str_param(event, "method");
        let params = event.get("params").cloned().unwrap_or(Value::Null);
        if process_event(cfg, method, &params, id, None) {
            add_ack(id);
        }
    }
}

/// Sends a ping result over the live WebSocket when there is one, otherwise
/// over the POST endpoint.
pub fn send_ping_result(
    cfg: &Config,
    ws: Option<Sender<String>>,
    task_id: u64,
    kind: &str,
    value: i64,
) {
    let payload = notification(
        "agent.pingResult",
        json!({"task_id": task_id, "ping_type": kind, "value": value, "finished_at": timefmt::rfc3339_now()}),
    );
    if let Some(tx) = ws {
        if tx.send(payload.to_string()).is_ok() {
            return;
        }
    }
    if let Err(e) = post_v2(cfg, &payload, CONTROL_TIMEOUT) {
        log!("Failed to upload ping result: {e}");
    }
}

/// Tells the panel's terminal relay that this agent has no terminal.
fn refuse_terminal(cfg: &Config, request_id: &str) {
    let url = format!(
        "{}/api/clients/terminal?token={}&id={}",
        to_ws(&cfg.endpoint),
        netio::encode(&cfg.token),
        netio::encode(request_id)
    );
    match connect_ws(cfg, &url) {
        Ok(mut ws) => {
            let _ = ws.send(Message::text(r#"{"type":"terminate"}"#));
            let _ = ws.close(None);
            let _ = ws.flush();
        }
        Err(e) => log!("Failed to refuse terminal session {request_id}: {e}"),
    }
}

// ---------------------------------------------------------------- WebSocket

fn connect_ws(cfg: &Config, url: &str) -> Result<Ws, String> {
    let parsed = netio::parse_url(url)?;
    let stream =
        netio::connect(&parsed, cfg, Duration::from_secs(15)).map_err(|e| e.to_string())?;
    let request = url.into_client_request().map_err(|e| e.to_string())?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(16 << 20))
        .max_frame_size(Some(16 << 20));
    match tungstenite::client::client_with_config(request, stream, Some(config)) {
        Ok((ws, _)) => Ok(ws),
        Err(HandshakeError::Failure(tungstenite::Error::Http(resp))) => {
            Err(format!("status code: {}", resp.status()))
        }
        Err(HandshakeError::Failure(e)) => Err(e.to_string()),
        Err(HandshakeError::Interrupted(_)) => Err("WebSocket handshake timed out".into()),
    }
}

/// Read timeouts (and signals interrupting a timed read) are not failures.
fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

/// Runs one live WebSocket session until it fails.
fn serve(cfg: &'static Config, mut ws: Ws) {
    let (tx, rx) = mpsc::channel::<String>();
    let interval = Duration::from_secs_f64(cfg.interval.max(1.0));
    let mut next_report = Instant::now();
    let mut next_heartbeat = Instant::now() + HEARTBEAT;
    let _ = ws
        .get_ref()
        .tcp()
        .set_write_timeout(Some(Duration::from_secs(15)));
    loop {
        while let Ok(text) = rx.try_recv() {
            if let Err(e) = ws.send(Message::text(text)) {
                log!("Failed to send WebSocket message: {e}");
                return;
            }
        }
        let now = Instant::now();
        if now >= next_report {
            next_report = now + interval;
            let payload = notification("agent.report", json!({"report": metrics::report(cfg)}));
            if let Err(e) = ws.send(Message::text(payload.to_string())) {
                log!("Failed to send WebSocket message: {e}");
                return;
            }
        }
        if now >= next_heartbeat {
            next_heartbeat = now + HEARTBEAT;
            if let Err(e) = ws.send(Message::Ping(Vec::new().into())) {
                log!("Failed to send heartbeat: {e}");
                return;
            }
        }
        let wait = next_report
            .min(next_heartbeat)
            .saturating_duration_since(Instant::now())
            .clamp(Duration::from_millis(50), Duration::from_millis(500));
        let _ = ws.get_ref().tcp().set_read_timeout(Some(wait));
        match ws.read() {
            Ok(Message::Text(text)) => handle_ws_text(cfg, text.as_str(), &tx),
            Ok(Message::Close(_)) => return,
            Ok(_) => {}
            Err(tungstenite::Error::Io(e)) if is_timeout(&e) => {}
            Err(e) => {
                log!("WebSocket read error: {e}");
                return;
            }
        }
    }
}

fn handle_ws_text(cfg: &'static Config, text: &str, tx: &Sender<String>) {
    let Ok(message) = serde_json::from_str::<Value>(text) else {
        log!("Bad ws message: {:?}", snippet(text));
        return;
    };
    if message["jsonrpc"] != "2.0" {
        log!("Bad v2 ws message version");
        return;
    }
    let method = str_param(&message, "method");
    if method.is_empty() {
        return;
    }
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    process_event(cfg, method, &params, "", Some(tx.clone()));
}

fn report_request(cfg: &Config, acks: &[String]) -> Value {
    let mut params = json!({"report": metrics::report(cfg)});
    if !acks.is_empty() {
        params["ack_event_ids"] = json!(acks);
    }
    json!({"jsonrpc": "2.0", "method": "agent.report", "params": params, "id": format!("report-{}", timefmt::unix_nanos())})
}

fn pull_loop(cfg: &'static Config, stop: Arc<AtomicBool>) {
    let backoff = Duration::from_secs(cfg.reconnect_interval.max(1) as u64);
    while !stop.load(Ordering::SeqCst) {
        let acks = snapshot_acks();
        let mut params = json!({"capabilities": PULL_CAPABILITIES});
        if !acks.is_empty() {
            params["ack_event_ids"] = json!(acks);
        }
        let payload = json!({"jsonrpc": "2.0", "method": "agent.pull", "params": params, "id": format!("pull-{}", timefmt::unix_nanos())});
        match post_v2(cfg, &payload, CONTROL_TIMEOUT) {
            Ok(resp) => {
                clear_acks(&acks);
                process_response_events(cfg, &resp);
            }
            Err(e) => {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                log!("Failed to POST v2 pull: {e}");
                thread::sleep(backoff);
            }
        }
    }
}

/// Reports over HTTP POST while the WebSocket is unavailable and returns a new
/// WebSocket once one can be opened again.
fn post_fallback(cfg: &'static Config, ws_url: &str) -> Ws {
    log!("Entering v2 POST fallback mode");
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        crate::spawn("pull", move || pull_loop(cfg, stop));
    }
    let interval = Duration::from_secs_f64(cfg.interval.max(1.0));
    let reconnect = Duration::from_secs(cfg.reconnect_interval.max(1) as u64);
    let mut next_report = Instant::now() + interval;
    let mut next_reconnect = Instant::now() + reconnect;
    loop {
        let now = Instant::now();
        if now >= next_report {
            next_report = now + interval;
            let acks = snapshot_acks();
            match post_v2(cfg, &report_request(cfg, &acks), CONTROL_TIMEOUT) {
                Ok(resp) => {
                    clear_acks(&acks);
                    process_response_events(cfg, &resp);
                }
                Err(e) => log!("Failed to POST v2 report: {e}"),
            }
        }
        if now >= next_reconnect {
            next_reconnect = Instant::now() + reconnect;
            match connect_ws(cfg, ws_url) {
                Ok(ws) => {
                    stop.store(true, Ordering::SeqCst);
                    log!("WebSocket recovered from POST fallback");
                    return ws;
                }
                Err(e) => log!("POST fallback WebSocket recovery failed: {e}"),
            }
        }
        thread::sleep(
            next_report
                .min(next_reconnect)
                .saturating_duration_since(Instant::now()),
        );
    }
}

/// Keeps the panel connection alive; returns only after a session ended.
pub fn run_connection(cfg: &'static Config) {
    let ws_url = to_ws(&rpc_url(cfg));
    let mut failures: i64 = 0;
    loop {
        log!("Attempting to connect to WebSocket...");
        match connect_ws(cfg, &ws_url) {
            Ok(ws) => {
                log!("v2 WebSocket connected");
                serve(cfg, ws);
                log!("WebSocket disconnected");
                return;
            }
            Err(e) => log!("Failed to connect to WebSocket: {e}"),
        }
        failures += 1;
        if failures > cfg.max_retries.max(0) {
            log!("Max retries reached.");
            let ws = post_fallback(cfg, &ws_url);
            serve(cfg, ws);
            log!("WebSocket disconnected");
            return;
        }
        log!("Retrying websocket connection, attempt: {failures}");
        thread::sleep(Duration::from_secs(cfg.reconnect_interval.max(0) as u64));
    }
}

// ---------------------------------------------------------------- auto discovery

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn auto_discovery(cfg: &mut Config) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let path = exe_dir().join("auto-discovery.json");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        let saved: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse auto-discovery config: {e}"))?;
        cfg.token = str_param(&saved, "token").to_string();
        log!(
            "Using existing auto-discovery token for UUID: {}",
            str_param(&saved, "uuid")
        );
        return Ok(());
    }
    log!("Auto-discovery config not found, registering with server...");
    let url = format!(
        "{}/api/clients/register?name={}",
        cfg.endpoint,
        netio::encode(&hostname())
    );
    let mut resp = netio::control_agent(cfg)
        .post(&url)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            &format!("Bearer {}", cfg.auto_discovery_key),
        )
        .send(json!({"key": cfg.auto_discovery_key}).to_string())
        .map_err(|e| format!("failed to send register request: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp
        .body_mut()
        .with_config()
        .limit(1 << 20)
        .read_to_string()
        .unwrap_or_default();
    if status != 200 {
        return Err(format!(
            "register request failed with status {status}: {}",
            snippet(&text)
        ));
    }
    let body: Value = serde_json::from_str(&text)
        .map_err(|e| format!("failed to parse register response: {e}"))?;
    if body["status"] != "success" {
        return Err(format!(
            "register request failed: {}",
            str_param(&body, "message")
        ));
    }
    let uuid = body
        .pointer("/data/uuid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let token = body
        .pointer("/data/token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if token.is_empty() {
        return Err("register response has no token".into());
    }
    let saved =
        serde_json::to_string_pretty(&json!({"uuid": uuid, "token": token})).unwrap_or_default();
    crate::secrets::write_atomic(&path, saved.as_bytes(), 0o600)
        .map_err(|e| format!("failed to save auto-discovery config: {e}"))?;
    log!("Auto-discovery config saved to: {}", path.display());
    cfg.token = token;
    log!("Successfully registered with auto-discovery. UUID: {uuid}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_urls() {
        assert_eq!(to_ws("https://a.b/api"), "wss://a.b/api");
        assert_eq!(to_ws("http://a.b"), "ws://a.b");
    }

    #[test]
    fn seen_events() {
        assert!(mark_seen("e1"));
        assert!(!mark_seen("e1"));
        assert!(mark_seen(""));
        assert!(mark_seen(""));
    }
}
