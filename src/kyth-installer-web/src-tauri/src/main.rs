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

use kyth_shared::installer_stream::{stream_event_is_terminal, stream_refusal_message};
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

/// Which part of an HTTP response head a line belongs to.
#[derive(Debug, Clone, Copy)]
enum HeadStage {
    StatusLine,
    Headers,
}

/// How a response framed its body. A malformed length stays distinct from an
/// absent one: a one-shot request must reject it, while the event stream only
/// uses the value to bound a refusal body.
#[derive(Debug, Clone, Copy)]
enum ContentLength {
    Absent,
    Known(usize),
    Malformed,
}

/// The status line and headers both transports open with.
#[derive(Debug)]
struct ResponseHead {
    status: u16,
    content_length: ContentLength,
}

/// Why a response head could not be read.
#[derive(Debug)]
enum HeadError {
    /// The transport failed; the message is already worded by the caller.
    Read(String),
    /// The peer closed before sending a status line.
    ClosedBeforeStatus,
    /// The peer closed while sending headers; carries the status already read.
    ClosedDuringHeaders(u16),
    /// The peer stayed silent past its liveness-poll budget before a status.
    StalledBeforeStatus,
    /// The peer stalled while sending headers; carries the status already read.
    StalledDuringHeaders(u16),
    /// The status line carried no numeric status code.
    InvalidStatus(String),
    /// A `Content-Length` that is not a number (one-shot framing only).
    InvalidContentLength(u16),
    /// More header lines than the caller's policy allows.
    TooManyHeaders(u16),
}

/// The most header lines the event stream accepts. The daemon's `send_error`
/// pages send a handful; a peer that keeps writing header lines is wedged,
/// not verbose.
const MAX_RESPONSE_HEADERS: usize = 64;

/// The stream's 1 s read timeout is a liveness poll. The Slint shell has always
/// given a silent peer 60 polls to answer and 1800 polls of silence on the
/// event body; the Tauri shell must not wait forever on a daemon that accepts
/// the connection and then goes quiet.
const MAX_STREAM_HEAD_POLLS: usize = 60;
const MAX_STREAM_SILENT_READS: usize = 1800;

/// Framing differences between the two readers. The one-shot path has always
/// rejected a malformed length immediately and put no ceiling on the header
/// count; the event stream treats a malformed length as "no bounded refusal
/// body", caps the head so a wedged peer cannot stream headers forever, and
/// bounds a silent peer with liveness polls.
#[derive(Debug, Clone, Copy)]
struct HeadPolicy {
    max_headers: usize,
    reject_malformed_length: bool,
    /// Silent polls a peer gets per head stage. The one-shot path blocks on its
    /// own read timeout, so its closure never reports a poll.
    max_stall_polls: usize,
}

impl HeadPolicy {
    const REQUEST: Self = Self {
        max_headers: usize::MAX,
        reject_malformed_length: true,
        max_stall_polls: usize::MAX,
    };

    const STREAM: Self = Self {
        max_headers: MAX_RESPONSE_HEADERS,
        reject_malformed_length: false,
        max_stall_polls: MAX_STREAM_HEAD_POLLS,
    };
}

/// Read one line: `StreamLine` reports a filled `line`, one liveness-poll
/// timeout that left a partial frame in place, or a close. `policy` carries the
/// one-shot or event-stream framing rules, while the caller owns the read
/// policy: one-shot requests block, the stream polls and handles its stop flag.
fn read_response_head(
    policy: HeadPolicy,
    mut next_line: impl FnMut(HeadStage, &mut String) -> Result<StreamLine, String>,
) -> Result<ResponseHead, HeadError> {
    let mut status_line = String::new();
    let mut status_polls = 0_usize;
    loop {
        match next_line(HeadStage::StatusLine, &mut status_line).map_err(HeadError::Read)? {
            StreamLine::Line => break,
            StreamLine::Timeout => {
                status_polls += 1;
                if status_polls > policy.max_stall_polls {
                    return Err(HeadError::StalledBeforeStatus);
                }
            }
            StreamLine::Eof => return Err(HeadError::ClosedBeforeStatus),
        }
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| HeadError::InvalidStatus(status_line.trim().to_string()))?;
    let mut content_length = ContentLength::Absent;
    let mut header_line = String::new();
    let mut header_count = 0_usize;
    let mut header_polls = 0_usize;
    loop {
        match next_line(HeadStage::Headers, &mut header_line).map_err(HeadError::Read)? {
            StreamLine::Line => {}
            StreamLine::Timeout => {
                header_polls += 1;
                if header_polls > policy.max_stall_polls {
                    return Err(HeadError::StalledDuringHeaders(status));
                }
                continue;
            }
            StreamLine::Eof => return Err(HeadError::ClosedDuringHeaders(status)),
        }
        if header_line.trim().is_empty() {
            return Ok(ResponseHead {
                status,
                content_length,
            });
        }
        header_count += 1;
        if header_count >= policy.max_headers {
            return Err(HeadError::TooManyHeaders(status));
        }
        if let Some(value) = header_line.trim().strip_prefix("Content-Length:") {
            content_length = match value.trim().parse::<usize>() {
                Ok(length) => ContentLength::Known(length),
                Err(_) if policy.reject_malformed_length => {
                    return Err(HeadError::InvalidContentLength(status))
                }
                Err(_) => ContentLength::Malformed,
            };
        }
        header_line.clear();
    }
}

fn read_http_response<R: Read>(stream: R) -> Result<InstallerResponse, String> {
    let mut reader = BufReader::new(stream);
    let head = read_response_head(HeadPolicy::REQUEST, |stage, line| {
        let read = reader.read_line(line).map_err(|err| match stage {
            HeadStage::StatusLine => format!("could not read installer response: {err}"),
            HeadStage::Headers => format!("could not read installer headers: {err}"),
        })?;
        Ok(if read > 0 {
            StreamLine::Line
        } else {
            StreamLine::Eof
        })
    })
    .map_err(|error| match error {
        HeadError::Read(message) => message,
        HeadError::ClosedBeforeStatus => "installer returned an invalid HTTP status".to_string(),
        HeadError::ClosedDuringHeaders(_) => {
            "could not read installer headers: installer response ended before its headers"
                .to_string()
        }
        // The one-shot transport blocks on its own read timeout, so a poll
        // budget never applies to it; these arms keep the match total.
        HeadError::StalledBeforeStatus => {
            "the installer service did not answer the request".to_string()
        }
        HeadError::StalledDuringHeaders(status) => {
            format!("the installer service stopped sending its HTTP {status} response headers")
        }
        HeadError::InvalidStatus(_) => "installer returned an invalid HTTP status".to_string(),
        HeadError::InvalidContentLength(_) => "invalid installer response length".to_string(),
        HeadError::TooManyHeaders(_) => "installer returned too many response headers".to_string(),
    })?;
    let length = match head.content_length {
        ContentLength::Known(length) => length,
        ContentLength::Malformed => return Err("invalid installer response length".to_string()),
        ContentLength::Absent => return Err("installer response had no bounded body".to_string()),
    };
    if length > MAX_RESPONSE_BYTES {
        return Err("installer response exceeded the size limit".to_string());
    }
    let mut body = vec![0_u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|err| format!("could not read installer response body: {err}"))?;
    let body =
        String::from_utf8(body).map_err(|_| "installer response was not UTF-8".to_string())?;
    Ok(InstallerResponse {
        status: head.status,
        body,
    })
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

/// One line of the event stream. The 1 s read timeout is a liveness poll, not
/// a failure; a partial frame survives it because the caller keeps appending
/// to the same buffer.
#[derive(Debug, Clone, Copy)]
enum StreamLine {
    Line,
    Timeout,
    Eof,
}

/// Read one line from the event stream. Only real I/O failures return `Err`; a
/// timeout is reported so the caller can decide whether the pause is still
/// tolerable, and a stop request reports a close instead of a stall so a cancel
/// is never mistaken for a silent daemon.
fn read_stream_line<R: BufRead>(
    reader: &mut R,
    line: &mut String,
    stop: &AtomicBool,
) -> Result<StreamLine, String> {
    match reader.read_line(line) {
        Ok(0) => Ok(StreamLine::Eof),
        Ok(_) => Ok(StreamLine::Line),
        Err(err)
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::TimedOut =>
        {
            if stop.load(Ordering::Relaxed) {
                return Ok(StreamLine::Eof);
            }
            Ok(StreamLine::Timeout)
        }
        Err(err) => Err(format!("could not read installer stream: {err}")),
    }
}

/// The end of the event stream. A deliberate stop (cancel or re-subscribe) or
/// an install that already reported a terminal event is a clean finish;
/// anything else is the failure the window must show instead of waiting at 0 %.
fn stream_end_result(
    stop: &AtomicBool,
    finished: bool,
    message: impl FnOnce() -> String,
) -> Result<(), String> {
    if stop.load(Ordering::Relaxed) || finished {
        Ok(())
    } else {
        Err(message())
    }
}

/// Drive the SSE body until a terminal event, a stop, or the peer closes. Only
/// consecutive silent reads are counted: the daemon keepalives an event-quiet
/// install every 15 s, and a budget that counted traffic would fail a healthy
/// installation after half an hour of waiting.
fn drive_event_stream<R: BufRead>(
    reader: &mut R,
    stop: &AtomicBool,
    mut emit: impl FnMut(serde_json::Value) -> Result<(), String>,
) -> Result<(), String> {
    let mut event_line = String::new();
    let mut terminal = false;
    let mut silent_reads = 0_usize;
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if silent_reads >= MAX_STREAM_SILENT_READS {
            return Err("The installer event stream stopped delivering updates before reporting a result, so the installation may have stopped without finishing.".to_string());
        }
        match read_stream_line(reader, &mut event_line, stop)? {
            StreamLine::Timeout => {
                silent_reads += 1;
                continue;
            }
            StreamLine::Eof => break,
            StreamLine::Line => silent_reads = 0,
        }
        if let Some(payload) = event_line.strip_prefix("data: ") {
            let event: serde_json::Value = serde_json::from_str(payload.trim())
                .map_err(|err| format!("invalid installer event: {err}"))?;
            terminal |= stream_event_is_terminal(&event);
            emit(event)?;
        }
        event_line.clear();
    }
    stream_end_result(stop, terminal, || {
        "The installer event stream ended before reporting a result, so the installation may have stopped without finishing.".to_string()
    })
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
    // refuses the subscription instead of streaming when the session token is
    // stale (403) or every stream slot is held (503), answering with Python's
    // send_error HTML page; a JSON `{"error": ...}` refusal is handled too.
    // Reading events without looking at the status discarded that answer.
    let head = match read_response_head(HeadPolicy::STREAM, |_, line| {
        read_stream_line(&mut reader, line, &stop)
    }) {
        Ok(head) => head,
        Err(HeadError::Read(message)) => return Err(message),
        Err(HeadError::ClosedBeforeStatus) => {
            return stream_end_result(&stop, false, || {
                "The installer service closed the event stream before answering.".to_string()
            });
        }
        Err(HeadError::ClosedDuringHeaders(status)) => {
            return stream_end_result(&stop, false, || {
                format!(
                    "The installer service closed the event stream while sending its HTTP {status} response headers."
                )
            });
        }
        Err(HeadError::StalledBeforeStatus) => {
            return Err(
                "The installer service did not answer the event-stream request.".to_string(),
            );
        }
        Err(HeadError::StalledDuringHeaders(status)) => {
            return Err(format!(
                "The installer service did not finish sending its HTTP {status} response headers."
            ));
        }
        Err(HeadError::InvalidStatus(line)) => {
            return Err(format!(
                "The installer service returned an invalid event-stream status: {line}"
            ));
        }
        Err(HeadError::InvalidContentLength(status)) => {
            return Err(format!(
                "The installer service sent an invalid Content-Length for its HTTP {status} response."
            ));
        }
        Err(HeadError::TooManyHeaders(status)) => {
            return Err(format!(
                "The installer service sent too many response headers for its HTTP {status} response."
            ));
        }
    };
    let status = head.status;

    if status != 200 {
        let mut body = Vec::new();
        if let ContentLength::Known(length) = head.content_length {
            if length > 0 && length <= 64 * 1024 {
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
        }
        return Err(stream_refusal_message(
            status,
            &String::from_utf8_lossy(&body),
        ));
    }

    // A 200 response is the event stream. The daemon closes it immediately
    // after forwarding a terminal event, so any other close means the install
    // stopped reporting and the UI must not be left waiting at 0 %.
    drive_event_stream(&mut reader, &stop, |event| {
        app.emit("installer-event", event)
            .map_err(|err| format!("could not deliver installer event: {err}"))
    })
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

#[cfg(test)]
mod stream_framing_tests {
    use super::*;

    fn head(policy: HeadPolicy, lines: &[&str]) -> Result<ResponseHead, HeadError> {
        let mut lines = lines.iter();
        read_response_head(policy, |_, line| {
            let Some(next) = lines.next() else {
                return Ok(StreamLine::Eof);
            };
            line.push_str(next);
            Ok(StreamLine::Line)
        })
    }

    #[test]
    fn reads_the_status_and_content_length_from_the_shared_head() {
        let parsed = head(
            HeadPolicy::STREAM,
            &[
                "HTTP/1.1 503 Service Unavailable\r\n",
                "Content-Length: 12\r\n",
                "Content-Type: text/html\r\n",
                "\r\n",
            ],
        )
        .expect("valid head");
        assert_eq!(parsed.status, 503);
        assert!(matches!(parsed.content_length, ContentLength::Known(12)));
    }

    #[test]
    fn a_truncated_head_is_a_close_not_an_endless_header_loop() {
        assert!(matches!(
            head(HeadPolicy::STREAM, &[]),
            Err(HeadError::ClosedBeforeStatus)
        ));
        assert!(matches!(
            head(HeadPolicy::STREAM, &["HTTP/1.1 200 OK\r\n"]),
            Err(HeadError::ClosedDuringHeaders(200))
        ));
    }

    #[test]
    fn a_malformed_length_is_not_the_same_as_an_absent_one() {
        assert!(matches!(
            head(
                HeadPolicy::STREAM,
                &["HTTP/1.1 200 OK\r\n", "Content-Length: nope\r\n", "\r\n"]
            ),
            Ok(ResponseHead {
                content_length: ContentLength::Malformed,
                ..
            })
        ));
        assert!(matches!(
            head(HeadPolicy::STREAM, &["HTTP/1.1 200 OK\r\n", "\r\n"]),
            Ok(ResponseHead {
                content_length: ContentLength::Absent,
                ..
            })
        ));
    }

    #[test]
    fn the_stream_cap_allows_sixty_three_headers_and_rejects_the_next() {
        let mut allowed = vec!["HTTP/1.1 200 OK\r\n"];
        allowed.resize(1 + MAX_RESPONSE_HEADERS - 1, "X-Filler: yes\r\n");
        allowed.push("\r\n");
        assert!(head(HeadPolicy::STREAM, &allowed).is_ok());

        let mut flooded = vec!["HTTP/1.1 200 OK\r\n"];
        flooded.resize(1 + MAX_RESPONSE_HEADERS, "X-Filler: yes\r\n");
        flooded.push("\r\n");
        assert!(matches!(
            head(HeadPolicy::STREAM, &flooded),
            Err(HeadError::TooManyHeaders(200))
        ));
    }

    #[test]
    fn a_truncated_request_head_fails_instead_of_waiting_for_headers() {
        let error = read_http_response(std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n".as_slice(),
        ))
        .err()
        .expect("truncated request head must fail");
        assert_eq!(
            error,
            "could not read installer headers: installer response ended before its headers"
        );
    }

    #[test]
    fn the_request_path_keeps_its_strict_framing() {
        let cases = [
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n".as_slice(),
                "invalid installer response length",
            ),
            (
                b"HTTP/1.1 200 OK\r\n\r\n".as_slice(),
                "installer response had no bounded body",
            ),
        ];
        for (response, expected) in cases {
            let error = read_http_response(std::io::Cursor::new(response))
                .err()
                .expect("strict request framing must fail");
            assert_eq!(error, expected);
        }

        let oversized = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_RESPONSE_BYTES + 1
        );
        let error = read_http_response(std::io::Cursor::new(oversized.into_bytes()))
            .err()
            .expect("oversized response must fail");
        assert_eq!(error, "installer response exceeded the size limit");
    }

    #[test]
    fn the_request_path_is_not_bound_by_the_stream_header_cap() {
        let mut response = String::from("HTTP/1.1 200 OK\r\n");
        for index in 0..=MAX_RESPONSE_HEADERS {
            response.push_str(&format!("X-Filler-{index}: yes\r\n"));
        }
        response.push_str("Content-Length: 2\r\n\r\n{}");
        let parsed = read_http_response(std::io::Cursor::new(response.into_bytes()))
            .expect("one-shot heads have no stream cap");
        assert_eq!(parsed.body, "{}");
    }

    #[test]
    fn a_known_length_bounds_the_request_body() {
        let response = read_http_response(std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
        ))
        .expect("valid response");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "{}");
    }

    #[test]
    fn the_stream_end_helper_only_quietens_a_stop_or_a_finished_install() {
        let stop = AtomicBool::new(false);
        assert!(stream_end_result(&stop, false, || "failed".to_string()).is_err());
        assert!(stream_end_result(&stop, true, || "failed".to_string()).is_ok());
        let stopped = AtomicBool::new(true);
        assert!(stream_end_result(&stopped, false, || "failed".to_string()).is_ok());
    }

    #[derive(Clone, Copy)]
    enum Step {
        Line(&'static str),
        Timeout,
    }

    fn scripted_head(policy: HeadPolicy, steps: &[Step]) -> Result<ResponseHead, HeadError> {
        let mut steps = steps.iter();
        read_response_head(policy, |_, line| match steps.next() {
            Some(Step::Line(text)) => {
                line.push_str(text);
                Ok(StreamLine::Line)
            }
            Some(Step::Timeout) => Ok(StreamLine::Timeout),
            None => Ok(StreamLine::Eof),
        })
    }

    #[test]
    fn a_silent_head_is_bounded_like_the_slint_shell() {
        // 60 one-second polls are tolerated; the 61st fails the stage.
        let mut tolerated = vec![Step::Timeout; MAX_STREAM_HEAD_POLLS];
        tolerated.push(Step::Line("HTTP/1.1 200 OK\r\n"));
        tolerated.push(Step::Line("\r\n"));
        assert_eq!(
            scripted_head(HeadPolicy::STREAM, &tolerated)
                .expect("sixty silent polls are still allowed")
                .status,
            200
        );

        let silent = vec![Step::Timeout; MAX_STREAM_HEAD_POLLS + 1];
        assert!(matches!(
            scripted_head(HeadPolicy::STREAM, &silent),
            Err(HeadError::StalledBeforeStatus)
        ));

        let mut stalled_headers = vec![Step::Line("HTTP/1.1 503 Service Unavailable\r\n")];
        stalled_headers.extend(vec![Step::Timeout; MAX_STREAM_HEAD_POLLS + 1]);
        assert!(matches!(
            scripted_head(HeadPolicy::STREAM, &stalled_headers),
            Err(HeadError::StalledDuringHeaders(503))
        ));

        // The one-shot transport blocks on its own read timeout and carries no
        // poll budget, so a scripted silence there is only ever a close.
        assert!(matches!(
            scripted_head(HeadPolicy::REQUEST, &silent),
            Err(HeadError::ClosedBeforeStatus)
        ));
    }

    #[derive(Clone)]
    enum Probe {
        Timeout,
        Data(&'static str),
    }

    /// A BufRead that can time out on demand, so the stream's liveness poll is
    /// exercised without waiting or opening a socket.
    struct ProbeStream {
        probes: std::vec::IntoIter<Probe>,
        pending: &'static [u8],
    }

    impl ProbeStream {
        fn new(probes: Vec<Probe>) -> Self {
            Self {
                probes: probes.into_iter(),
                pending: &[],
            }
        }
    }

    impl std::io::Read for ProbeStream {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let pending = self.fill_buf()?;
            let take = pending.len().min(buffer.len());
            buffer[..take].copy_from_slice(&pending[..take]);
            self.consume(take);
            Ok(take)
        }
    }

    impl std::io::BufRead for ProbeStream {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            loop {
                if !self.pending.is_empty() {
                    return Ok(self.pending);
                }
                match self.probes.next() {
                    Some(Probe::Data(text)) => self.pending = text.as_bytes(),
                    Some(Probe::Timeout) => {
                        return Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
                    }
                    None => return Ok(&[]),
                }
            }
        }

        fn consume(&mut self, amount: usize) {
            self.pending = &self.pending[amount..];
        }
    }

    #[test]
    fn a_silent_event_stream_trips_the_silent_read_budget() {
        let stop = AtomicBool::new(false);
        let mut reader = ProbeStream::new(vec![Probe::Timeout; MAX_STREAM_SILENT_READS + 1]);
        let error = drive_event_stream(&mut reader, &stop, |_| Ok(()))
            .expect_err("a silent stream must not wait forever");
        assert_eq!(
            error,
            "The installer event stream stopped delivering updates before reporting a result, so the installation may have stopped without finishing."
        );
    }

    #[test]
    fn an_event_line_resets_the_silent_read_budget() {
        let stop = AtomicBool::new(false);
        let mut probes = vec![Probe::Timeout; MAX_STREAM_SILENT_READS - 1];
        probes.push(Probe::Data("data: {\"type\":\"progress\"}\n\n"));
        probes.extend(vec![Probe::Timeout; MAX_STREAM_SILENT_READS - 1]);
        let mut reader = ProbeStream::new(probes);
        let error = drive_event_stream(&mut reader, &stop, |_| Ok(()))
            .expect_err("the stream ends without a terminal event");
        // Traffic resets the budget: this close is an ordinary truncation, not
        // a half-hour of silence.
        assert_eq!(
            error,
            "The installer event stream ended before reporting a result, so the installation may have stopped without finishing."
        );
    }

    #[test]
    fn a_terminal_event_still_finishes_the_stream_cleanly() {
        let stop = AtomicBool::new(false);
        let mut reader = ProbeStream::new(vec![Probe::Data("data: {\"type\":\"done\"}\n\n")]);
        let mut emitted = 0_usize;
        drive_event_stream(&mut reader, &stop, |_| {
            emitted += 1;
            Ok(())
        })
        .expect("a terminal event ends the stream cleanly");
        assert_eq!(emitted, 1);
    }
}
