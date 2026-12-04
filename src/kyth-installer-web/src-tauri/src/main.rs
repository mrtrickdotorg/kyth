// Unprivileged shell for the React installer frontend.
//
// The Rust daemon and typed execution helper own all disk/boot operations.
// This process only embeds the frontend and exposes the fixed, allowlisted
// transport supplied by the root-owned launcher. There is deliberately no
// generic filesystem or command bridge.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod installer_accounts;
mod installer_bootc;
mod installer_configuration;
#[allow(dead_code)]
mod installer_disk;
mod installer_executor;
mod installer_guard;
mod installer_journal;
mod installer_manual;
mod installer_mount;
mod installer_network;
mod installer_plan;
mod installer_probe;
mod installer_recovery;
mod installer_secure_boot;
mod installer_storage;
mod installer_stream;
mod installer_transaction;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

const BACKEND_URL: &str = "http://127.0.0.1:7777";
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

struct InstallerTokens(Mutex<Option<InstallerConnection>>);
struct InstallerStream(Mutex<Option<Arc<AtomicBool>>>);

#[derive(Clone, Deserialize, Serialize)]
struct InstallerConnection {
    base_url: String,
    session_token: String,
    transport: String,
    socket_path: Option<String>,
}

/// The connection description handed to the webview. This deliberately
/// carries NO tokens: the session token stays in Rust state
/// only (the `installer_request` proxy attaches the session token from
/// Rust state on every call). Returning tokens to JavaScript would let any
/// XSS in the webview bypass the Tauri route allowlist and speak to the
/// privileged daemon directly.
#[derive(Clone, Serialize)]
struct InstallerConnectionInfo {
    base_url: String,
    transport: String,
    socket_path: Option<String>,
}

#[derive(Serialize)]
struct InstallerResponse {
    status: u16,
    body: String,
}

fn arg_value<S: AsRef<str>>(argv: &[S], name: &str) -> Option<String> {
    argv.iter()
        .position(|arg| arg.as_ref() == name)
        .and_then(|index| argv.get(index + 1))
        .map(|value| value.as_ref().to_string())
}

fn valid_child_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Load `(bootstrap_token, session_token)` handed over through `--tokens-file`.
///
/// The launcher writes this file mode 0600 for exactly the child's uid so
/// tokens never cross argv (world-readable via /proc) or a launcher URL.
/// Anything unexpected — missing file, symlink, loose permissions,
/// malformed JSON, bad token shape — yields empty tokens, which the
/// connection logic rejects visibly instead of authenticating half-open.
/// (Mirrored in native_main.rs for the Slint shell.)
fn load_tokens_file(path: &str) -> (String, String) {
    let empty = (String::new(), String::new());
    if path.is_empty() || path.len() > 4096 || path.contains('\0') {
        return empty;
    }
    let file_path = std::path::Path::new(path);
    let metadata = std::fs::symlink_metadata(file_path)
        .ok()
        .filter(|metadata| !metadata.file_type().is_symlink() && metadata.is_file());
    let Some(metadata) = metadata else {
        return empty;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return empty;
        }
    }
    if metadata.len() == 0 || metadata.len() > 8192 {
        return empty;
    }
    let Ok(content) = std::fs::read_to_string(file_path) else {
        return empty;
    };
    let value: serde_json::Value = serde_json::from_str(&content).unwrap_or_default();
    let bootstrap = value
        .get("bootstrap_token")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let session = value
        .get("session_token")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if !valid_child_token(bootstrap) || !valid_child_token(session) {
        return empty;
    }
    (bootstrap.to_string(), session.to_string())
}

#[tauri::command]
fn installer_connection(
    state: tauri::State<InstallerTokens>,
) -> Result<InstallerConnectionInfo, String> {
    let value = state
        .0
        .lock()
        .map_err(|_| "installer connection state unavailable".to_string())?
        .clone()
        .ok_or_else(|| "installer shell was not given backend tokens".to_string())?;
    // Tokens never cross into JavaScript: the proxy below attaches them
    // from Rust state. See `InstallerConnectionInfo`.
    Ok(InstallerConnectionInfo {
        base_url: value.base_url,
        transport: value.transport,
        socket_path: value.socket_path,
    })
}

#[tauri::command]
fn installer_validate_plan(
    request: serde_json::Value,
) -> Result<installer_plan::InstallerPlan, String> {
    let input: installer_plan::InstallerPlanInput = serde_json::from_value(request)
        .map_err(|error| format!("invalid installer request: {error}"))?;
    installer_plan::build_plan(input)
}

#[tauri::command]
fn installer_recovery_guidance(status: String) -> installer_recovery::RecoveryGuidance {
    installer_recovery::rescue_guidance(Some(&status))
}

#[tauri::command]
fn installer_execution_plan(
    request: serde_json::Value,
) -> Result<installer_executor::InstallerExecutionPlan, String> {
    let input: installer_executor::InstallerExecutionInput = serde_json::from_value(request)
        .map_err(|error| format!("invalid installer execution request: {error}"))?;
    installer_executor::build_plan(input)
}

#[tauri::command]
async fn installer_wifi_networks() -> Result<installer_network::WifiScanResult, String> {
    tauri::async_runtime::spawn_blocking(installer_network::scan_wifi)
        .await
        .map_err(|error| format!("Wi-Fi scan task failed: {error}"))?
}

#[tauri::command]
async fn installer_connect_wifi(selected: installer_network::WifiNetwork) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || installer_network::connect_wifi(&selected))
        .await
        .map_err(|error| format!("Wi-Fi connection task failed: {error}"))?
}

fn connection(state: &tauri::State<InstallerTokens>) -> Result<InstallerConnection, String> {
    state
        .0
        .lock()
        .map_err(|_| "installer connection state unavailable".to_string())?
        .clone()
        .ok_or_else(|| "installer shell was not given backend tokens".to_string())
}

fn allowlisted_path(method: &str, path: &str) -> bool {
    if path.is_empty() || path.len() > 4096 || path.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return false;
    }
    let route = path.split('?').next().unwrap_or(path);
    match method {
        "GET" => matches!(
            route,
            "/api/config"
                | "/api/disks"
                | "/api/partitions"
                | "/api/free-space"
                | "/api/timezones"
                | "/api/locales"
                | "/api/keymaps"
                | "/api/disk/pending"
                | "/api/disk/filesystems"
                | "/api/report"
                | "/api/rescue/probe"
                | "/api/log"
        ),
        "POST" => matches!(
            route,
            "/api/start"
                | "/api/cancel"
                | "/api/reboot"
                | "/api/disk/new-table"
                | "/api/disk/create"
                | "/api/disk/delete"
                | "/api/disk/resize"
                | "/api/disk/format"
                | "/api/disk/set-mountpoint"
                | "/api/disk/pending/remove"
                | "/api/disk/commit"
                | "/api/disk/rollback"
                | "/api/rescue/logs-to-usb"
        ),
        _ => false,
    }
}

fn socket_path(value: &InstallerConnection) -> Result<&str, String> {
    if value.transport != "unix" {
        return Err("Unix-socket transport is not enabled".to_string());
    }
    value
        .socket_path
        .as_deref()
        .ok_or_else(|| "installer socket path is missing".to_string())
}

fn read_http_response<R: Read>(stream: R) -> Result<InstallerResponse, String> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|err| format!("could not read installer response: {err}"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "installer returned an invalid HTTP status".to_string())?
        .parse::<u16>()
        .map_err(|_| "installer returned an invalid HTTP status".to_string())?;
    let mut content_length = None;
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|err| format!("could not read installer headers: {err}"))?;
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length:") {
            content_length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "invalid installer response length".to_string())?,
            );
        }
    }
    let length =
        content_length.ok_or_else(|| "installer response had no bounded body".to_string())?;
    if length > MAX_RESPONSE_BYTES {
        return Err("installer response exceeded the size limit".to_string());
    }
    let mut body = vec![0_u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|err| format!("could not read installer response body: {err}"))?;
    let body =
        String::from_utf8(body).map_err(|_| "installer response was not UTF-8".to_string())?;
    Ok(InstallerResponse { status, body })
}

fn response_timeout(path: &str) -> Duration {
    // Filesystem resize helpers can legitimately run for 30 minutes. Let a
    // complete partition commit finish before the client times out while the
    // daemon is still mutating the disk.
    if path == "/api/disk/commit" {
        Duration::from_secs(4 * 60 * 60 + 60)
    } else {
        Duration::from_secs(610)
    }
}

fn send_socket_request(
    value: &InstallerConnection,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<InstallerResponse, String> {
    if !allowlisted_path(method, path) {
        return Err("installer route is not allowlisted".to_string());
    }
    let mut stream = UnixStream::connect(socket_path(value)?)
        .map_err(|err| format!("could not connect to installer service: {err}"))?;
    stream.set_read_timeout(Some(response_timeout(path))).ok();
    // A dead backend that never reads must fail fast on write instead of
    // wedging install Send/Cancel behind the 610 s read bound.
    stream.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let payload = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: kyth-installer.local\r\nX-Kyth-Session-Token: {}\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        value.session_token, payload.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("could not contact installer service: {err}"))?;
    read_http_response(stream)
}

fn send_http_request(
    value: &InstallerConnection,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<InstallerResponse, String> {
    if value.base_url != BACKEND_URL || !allowlisted_path(method, path) {
        return Err("installer HTTP route is not allowlisted".to_string());
    }
    let mut stream = TcpStream::connect("127.0.0.1:7777")
        .map_err(|err| format!("could not connect to installer HTTP service: {err}"))?;
    stream.set_read_timeout(Some(response_timeout(path))).ok();
    // Same write bound as the socket path: fail fast against a dead
    // backend instead of blocking forever in write_all.
    stream.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let payload = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Kyth-Session-Token: {}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        value.session_token, payload.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("could not contact installer HTTP service: {err}"))?;
    read_http_response(stream)
}

#[tauri::command]
fn installer_request(
    method: String,
    path: String,
    body: Option<String>,
    state: tauri::State<InstallerTokens>,
) -> Result<InstallerResponse, String> {
    let value = connection(&state)?;
    match value.transport.as_str() {
        "unix" => send_socket_request(&value, &method, &path, body.as_deref()),
        "http" => send_http_request(&value, &method, &path, body.as_deref()),
        _ => Err("unknown installer transport".to_string()),
    }
}

/// Read one line from the event stream, treating the 1 s read timeout as a
/// liveness poll: `Ok(false)` means the stream ended or the shell asked to
/// stop, and only real I/O failures return `Err`. Partial frames stay in
/// `line` across timeouts instead of being dropped.
fn read_stream_line<R: BufRead>(
    reader: &mut R,
    line: &mut String,
    stop: &AtomicBool,
) -> Result<bool, String> {
    loop {
        match reader.read_line(line) {
            Ok(0) => return Ok(false),
            Ok(_) => return Ok(true),
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if stop.load(Ordering::Relaxed) {
                    return Ok(false);
                }
            }
            Err(err) => return Err(format!("could not read installer stream: {err}")),
        }
    }
}

/// The two events that end an installation. `api.ts` treats the same pair as
/// terminal, so the shell must not report a clean end on anything else.
fn stream_event_is_terminal(event: &serde_json::Value) -> bool {
    matches!(
        event.get("type").and_then(serde_json::Value::as_str),
        Some("done" | "error")
    )
}

/// Turn a refused stream response into the message the UI shows. The daemon
/// answers `/api/stream` with `{"error": ...}` instead of an event stream when
/// no job is running (409) or the session token is stale (403); parsing only
/// `data:` lines discarded that answer, leaving the install screen at 0 % with
/// no explanation.
fn stream_refusal_message(status: u16, body: &str) -> String {
    let detail = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .or_else(|| value.get("message"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            let trimmed = body.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
        // A stale session token is answered with an empty body, so name the
        // one cause that status always means.
        .or_else(|| (status == 403).then(|| "the installer session is no longer valid".to_string()))
        .map(|detail| {
            if detail.chars().count() > 300 {
                detail.chars().take(300).collect::<String>() + "..."
            } else {
                detail
            }
        });
    match detail {
        Some(detail) => {
            format!("The installer service refused the event stream (HTTP {status}): {detail}")
        }
        None => format!("The installer service refused the event stream (HTTP {status})."),
    }
}

fn start_socket_stream(
    app: tauri::AppHandle,
    value: InstallerConnection,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    let mut stream = UnixStream::connect(socket_path(&value)?)
        .map_err(|err| format!("could not connect to installer stream: {err}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(1))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let request = format!(
        "GET /api/stream HTTP/1.1\r\nHost: kyth-installer.local\r\nX-Kyth-Session-Token: {}\r\nAccept: text/event-stream\r\n\r\n",
        value.session_token
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("could not contact installer stream: {err}"))?;
    let mut reader = BufReader::new(stream);

    // The response opens with an HTTP status line, then headers. The daemon
    // refuses the stream with a JSON body instead of SSE when nothing is
    // running (409) or the session token is stale (403); reading events
    // without looking at the status discarded that answer entirely.
    let mut status_line = String::new();
    if !read_stream_line(&mut reader, &mut status_line, &stop)? {
        return if stop.load(Ordering::Relaxed) {
            Ok(())
        } else {
            Err("The installer service closed the event stream before answering.".to_string())
        };
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| {
            format!(
                "The installer service returned an invalid event-stream status: {}",
                status_line.trim()
            )
        })?;

    let mut content_length: Option<usize> = None;
    let mut header_line = String::new();
    let mut header_count = 0_usize;
    loop {
        header_count += 1;
        if header_count > 64 {
            return Err(format!(
                "The installer service sent too many response headers for its HTTP {status} response."
            ));
        }
        if !read_stream_line(&mut reader, &mut header_line, &stop)? {
            return if stop.load(Ordering::Relaxed) {
                Ok(())
            } else {
                Err(format!(
                    "The installer service closed the event stream while sending its HTTP {status} response headers."
                ))
            };
        }
        if header_line.trim().is_empty() {
            break;
        }
        if let Some(value) = header_line.trim().strip_prefix("Content-Length:") {
            content_length = value.trim().parse::<usize>().ok();
        }
        header_line.clear();
    }

    if status != 200 {
        let mut body = Vec::new();
        if let Some(length) = content_length.filter(|length| *length > 0 && *length <= 64 * 1024) {
            // Take the announced length but keep whatever arrived: a short
            // refusal body still carries the daemon's message, and read_exact
            // would replace it with a "failed to fill whole buffer" I/O error.
            reader
                .by_ref()
                .take(length as u64)
                .read_to_end(&mut body)
                .map_err(|err| {
                    format!("could not read the installer stream refusal body: {err}")
                })?;
        }
        return Err(stream_refusal_message(
            status,
            &String::from_utf8_lossy(&body),
        ));
    }

    // A 200 response is the event stream. The daemon closes it immediately
    // after forwarding a terminal event, so any other close means the install
    // stopped reporting and the UI must not be left waiting at 0 %.
    let mut event_line = String::new();
    let mut terminal = false;
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if !read_stream_line(&mut reader, &mut event_line, &stop)? {
            break;
        }
        if let Some(payload) = event_line.strip_prefix("data: ") {
            let event: serde_json::Value = serde_json::from_str(payload.trim())
                .map_err(|err| format!("invalid installer event: {err}"))?;
            terminal |= stream_event_is_terminal(&event);
            app.emit("installer-event", event)
                .map_err(|err| format!("could not deliver installer event: {err}"))?;
        }
        event_line.clear();
    }
    if stop.load(Ordering::Relaxed) || terminal {
        return Ok(());
    }
    Err("The installer event stream ended before reporting a result, so the installation may have stopped without finishing.".to_string())
}

#[tauri::command]
fn installer_stream(
    app: tauri::AppHandle,
    state: tauri::State<InstallerTokens>,
    stream_state: tauri::State<InstallerStream>,
) -> Result<(), String> {
    let value = connection(&state)?;
    let stop = Arc::new(AtomicBool::new(false));
    {
        let mut guard = stream_state
            .0
            .lock()
            .map_err(|_| "installer stream state unavailable".to_string())?;
        // A re-subscribe must retire the previous thread first: it would
        // otherwise keep looping on read timeouts and emit duplicate
        // installer-event streams.
        if let Some(previous) = guard.take() {
            previous.store(true, Ordering::Relaxed);
        }
        *guard = Some(stop.clone());
    }
    std::thread::spawn(move || {
        if let Err(error) = start_socket_stream(app.clone(), value, stop) {
            let _ = app.emit("installer-stream-error", error);
        }
    });
    Ok(())
}

#[tauri::command]
fn installer_stream_stop(stream_state: tauri::State<InstallerStream>) -> Result<(), String> {
    if let Some(stop) = stream_state
        .0
        .lock()
        .map_err(|_| "installer stream state unavailable".to_string())?
        .take()
    {
        stop.store(true, Ordering::Relaxed);
    }
    Ok(())
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let file_tokens = arg_value(&argv, "--tokens-file")
        .map(|path| load_tokens_file(&path))
        .unwrap_or_default();
    let tokens = InstallerConnection {
        base_url: BACKEND_URL.to_string(),
        // SECURITY: Tokens are only loaded from --tokens-file (0600).
        // Passing tokens via argv (--bootstrap-token/--session-token) or env
        // (KYTH_INSTALLER_SESSION_TOKEN) is not supported: they would be
        // visible to other local users via /proc/<pid>/cmdline and
        // /proc/<pid>/environ.
        // file_tokens.0 (bootstrap) is validated by load_tokens_file as a
        // tokens-file consistency check but deliberately not retained:
        // only the Chromium fallback consumes it, via the daemon. This
        // shell authenticates with the session token alone.
        session_token: file_tokens.1,
        socket_path: arg_value(&argv, "--socket-path"),
        transport: if argv.iter().any(|arg| arg == "--socket-path") {
            "unix".to_string()
        } else {
            "http".to_string()
        },
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .manage(InstallerTokens(Mutex::new(Some(tokens))))
        .manage(InstallerStream(Mutex::new(None)))
        .invoke_handler(tauri::generate_handler![
            installer_connection,
            installer_validate_plan,
            installer_recovery_guidance,
            installer_execution_plan,
            installer_request,
            installer_stream,
            installer_stream_stop,
            installer_wifi_networks,
            installer_connect_wifi
        ])
        .run(tauri::generate_context!())
        .expect("error while running the KythOS installer shell");
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn long_partition_commits_get_a_matching_client_wait_bound() {
        assert!(response_timeout("/api/disk/commit") > Duration::from_secs(1800));
        assert_eq!(
            response_timeout("/api/disk/pending"),
            Duration::from_secs(610)
        );
    }

    #[test]
    fn all_backend_writes_are_bounded() {
        // Every backend write path (socket request, HTTP request, event
        // stream) must bound writes: a dead backend that never reads must
        // fail fast instead of wedging install Send/Cancel behind the
        // long read timeout.
        let source = include_str!("main.rs");
        let bounded_write = ["stream.set_write_timeout", "(Some"].concat();
        assert_eq!(source.matches(&bounded_write).count(), 3);
    }

    #[test]
    fn routes_are_strictly_allowlisted() {
        assert!(allowlisted_path("GET", "/api/disks"));
        assert!(allowlisted_path("POST", "/api/start"));
        assert!(!allowlisted_path("POST", "/api/exec"));
        assert!(!allowlisted_path("GET", "http://127.0.0.1:7777/api/disks"));
        assert!(!allowlisted_path("GET", "/api/disks\nX-Bad: yes"));
    }

    #[test]
    fn stream_refusals_surface_the_daemon_message() {
        let message = stream_refusal_message(409, r#"{"error":"No installation is running."}"#);
        assert!(message.contains("HTTP 409"), "{message}");
        assert!(message.contains("No installation is running."), "{message}");
        let message = stream_refusal_message(403, "Forbidden");
        assert!(message.contains("HTTP 403"), "{message}");
        assert!(message.contains("Forbidden"), "{message}");
        let message = stream_refusal_message(500, "");
        assert!(message.contains("HTTP 500"), "{message}");
        assert!(!message.contains(": "), "{message}");
    }

    #[test]
    fn only_done_and_error_end_the_event_stream() {
        assert!(stream_event_is_terminal(
            &serde_json::json!({"type": "done"})
        ));
        assert!(stream_event_is_terminal(
            &serde_json::json!({"type": "error", "message": "x"})
        ));
        assert!(!stream_event_is_terminal(
            &serde_json::json!({"type": "progress"})
        ));
        assert!(!stream_event_is_terminal(
            &serde_json::json!({"type": "log"})
        ));
        assert!(!stream_event_is_terminal(
            &serde_json::json!({"kind": "done"})
        ));
        assert!(!stream_event_is_terminal(&serde_json::json!(null)));
    }

    #[test]
    fn http_transport_is_pinned_to_loopback_backend() {
        let value = InstallerConnection {
            base_url: "http://127.0.0.1:7778".to_string(),
            session_token: String::new(),
            transport: "http".to_string(),
            socket_path: None,
        };
        assert!(send_http_request(&value, "GET", "/api/disks", None).is_err());
    }

    fn write_tokens_file(directory: &std::path::Path, contents: &str, mode: u32) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = directory.join("child-tokens.json");
        std::fs::write(&path, contents).expect("tokens fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("tokens fixture mode");
        path.to_str().expect("fixture path").to_string()
    }

    #[test]
    fn tokens_file_hands_both_tokens_to_the_child() {
        let directory = tempfile::tempdir().expect("tokens fixture directory");
        let path = write_tokens_file(
            directory.path(),
            r#"{"bootstrap_token":"boot-123_ABC","session_token":"sess-456_DEF"}"#,
            0o600,
        );
        assert_eq!(
            load_tokens_file(&path),
            ("boot-123_ABC".to_string(), "sess-456_DEF".to_string())
        );
    }

    #[test]
    fn tokens_file_fails_closed_on_loose_unsafe_or_malformed_input() {
        let directory = tempfile::tempdir().expect("tokens fixture directory");
        // Group/other-readable files may have leaked: refuse them.
        let loose = write_tokens_file(
            directory.path(),
            r#"{"bootstrap_token":"boot","session_token":"sess"}"#,
            0o640,
        );
        assert_eq!(load_tokens_file(&loose), (String::new(), String::new()));
        // Malformed JSON and bad token shapes authenticate nothing.
        let malformed = write_tokens_file(directory.path(), "not-json", 0o600);
        assert_eq!(load_tokens_file(&malformed), (String::new(), String::new()));
        let shaped = write_tokens_file(
            directory.path(),
            r#"{"bootstrap_token":"has spaces","session_token":"sess"}"#,
            0o600,
        );
        // NOTE: write_tokens_file reuses one filename; each write replaces it.
        assert_eq!(load_tokens_file(&shaped), (String::new(), String::new()));
        // Missing files and symlinks also yield empty tokens.
        assert_eq!(
            load_tokens_file(directory.path().join("absent.json").to_str().unwrap()),
            (String::new(), String::new())
        );
        let target = write_tokens_file(
            directory.path(),
            r#"{"bootstrap_token":"boot","session_token":"sess"}"#,
            0o600,
        );
        let link = directory.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).expect("tokens fixture link");
        assert_eq!(
            load_tokens_file(link.to_str().unwrap()),
            (String::new(), String::new())
        );
    }
}
