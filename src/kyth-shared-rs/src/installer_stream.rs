//! The installer daemon's `/api/stream` refusal contract, shared by both
//! shipped clients (the Tauri shell in `kyth-installer-web` and the legacy
//! Slint shell).
//!
//! The daemon refuses a subscription instead of streaming events when the
//! session token is stale (`send_error(403, "Forbidden")`) or when every
//! stream slot is held (`send_error(503, "Too many event streams")`). Python's
//! `send_error` answers with an HTML error page, and a client that parses only
//! `data:` lines silently drops that answer — leaving the install screen at
//! 0 % with no message. Markup must never reach the window, so a reason is
//! taken only from a JSON body or a short plain-text one; every other answer
//! falls back to a sentence about the status.

use serde_json::Value;

/// The two events that end an installation, matching `api.ts`.
pub fn stream_event_is_terminal(event: &Value) -> bool {
    matches!(
        event.get("type").and_then(Value::as_str),
        Some("done" | "error")
    )
}

/// One sentence naming the refusal and, when the daemon supplied one, its
/// reason.
pub fn stream_refusal_message(status: u16, body: &str) -> String {
    match refusal_detail(status, body) {
        Some(detail) => {
            format!("The installer service refused the event stream (HTTP {status}): {detail}")
        }
        None => format!("The installer service refused the event stream (HTTP {status})."),
    }
}

fn refusal_detail(status: u16, body: &str) -> Option<String> {
    json_detail(body)
        .or_else(|| plain_detail(body))
        .or_else(|| status_detail(status).map(str::to_string))
        .map(|detail| limit(detail, 300))
}

fn json_detail(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body).ok().and_then(|value| {
        value
            .get("error")
            .or_else(|| value.get("message"))
            .and_then(Value::as_str)
            .map(str::to_string)
    })
}

/// A deliberately small plain-text window: no markup, one line, no essays.
/// Python's `send_error` pages fail every clause, which is the point.
fn plain_detail(body: &str) -> Option<String> {
    let trimmed = body.trim();
    let usable = !trimmed.is_empty()
        && trimmed.chars().count() <= 200
        && !trimmed.contains('<')
        && !trimmed.contains('>')
        && !trimmed.contains('\n')
        && !trimmed.contains('\r');
    usable.then(|| trimmed.to_string())
}

/// What each status means on `/api/stream`, used when the body carries no
/// usable reason (which is what the daemon's own refusals do).
fn status_detail(status: u16) -> Option<&'static str> {
    match status {
        403 => Some("the installer session is no longer valid; relaunch the installer"),
        409 => Some("no installation is currently running"),
        503 => Some("the installer is already serving another window; close it and retry"),
        _ => None,
    }
}

fn limit(detail: String, max: usize) -> String {
    if detail.chars().count() > max {
        detail.chars().take(max).collect::<String>() + "..."
    } else {
        detail
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Captured from `BaseHTTPRequestHandler.send_error(403, "Forbidden")` on
    /// Python 3.12: the exact body the daemon sends for a stale token.
    const SEND_ERROR_403: &str = "<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        <title>Error response</title>\n    </head>\n    <body>\n        <h1>Error response</h1>\n        <p>Error code: 403</p>\n        <p>Message: Forbidden.</p>\n        <p>Error code explanation: 403 - Request forbidden -- authorization will not help.</p>\n    </body>\n</html>\n";

    /// The same page for `send_error(503, "Too many event streams")`.
    const SEND_ERROR_503: &str = "<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        <title>Error response</title>\n    </head>\n    <body>\n        <h1>Error response</h1>\n        <p>Error code: 503</p>\n        <p>Message: Too many event streams.</p>\n        <p>Error code explanation: 503 - Service unavailable.</p>\n    </body>\n</html>\n";

    #[test]
    fn the_daemons_refusal_page_never_reaches_the_window() {
        let message = stream_refusal_message(403, SEND_ERROR_403);
        assert!(message.contains("HTTP 403"), "{message}");
        assert!(message.contains("no longer valid"), "{message}");
        assert!(!message.contains('<'), "{message}");
        assert!(!message.contains("DOCTYPE"), "{message}");
        assert!(!message.contains("html"), "{message}");
    }

    #[test]
    fn a_full_stream_table_names_the_other_window() {
        let message = stream_refusal_message(503, SEND_ERROR_503);
        assert!(message.contains("HTTP 503"), "{message}");
        assert!(message.contains("another window"), "{message}");
        assert!(!message.contains('<'), "{message}");
    }

    #[test]
    fn a_json_refusal_keeps_the_daemons_reason() {
        let message = stream_refusal_message(409, r#"{"error":"No installation is running."}"#);
        assert!(message.contains("HTTP 409"), "{message}");
        assert!(message.contains("No installation is running."), "{message}");
        // A structured reason is preferred over the status sentence.
        assert!(
            !message.contains("no installation is currently running"),
            "{message}"
        );
    }

    #[test]
    fn a_short_plain_body_is_a_reason() {
        let message = stream_refusal_message(502, "Bad gateway from installer");
        assert!(message.contains("Bad gateway from installer"), "{message}");
    }

    #[test]
    fn markup_and_multi_line_bodies_are_not_reasons() {
        for body in [
            SEND_ERROR_403,
            "<p>broken</p>",
            "first line\nsecond line",
            "",
        ] {
            let message = stream_refusal_message(403, body);
            assert!(!message.contains('<'), "{body:?} -> {message}");
            assert!(!message.contains("DOCTYPE"), "{body:?} -> {message}");
        }
    }

    #[test]
    fn an_unknown_status_still_names_the_status() {
        let message = stream_refusal_message(418, SEND_ERROR_403);
        assert!(message.contains("HTTP 418"), "{message}");
        assert!(!message.contains('<'), "{message}");
    }

    #[test]
    fn the_reason_is_bounded() {
        let body = json!({ "error": "x".repeat(4000) }).to_string();
        let message = stream_refusal_message(400, &body);
        assert!(message.chars().count() < 400, "{}", message.chars().count());
        assert!(message.ends_with("..."), "{message}");
    }

    #[test]
    fn only_done_and_error_end_an_install() {
        for kind in ["log", "progress", "phase"] {
            assert!(!stream_event_is_terminal(&json!({ "type": kind })));
        }
        assert!(!stream_event_is_terminal(&json!(null)));
        assert!(!stream_event_is_terminal(&json!({})));
        assert!(stream_event_is_terminal(&json!({ "type": "done" })));
        assert!(stream_event_is_terminal(&json!({ "type": "error" })));
    }
}
