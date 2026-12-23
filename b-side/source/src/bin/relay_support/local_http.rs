//! Optional LAN HTTP endpoint for the B-side relay.
//!
//! The original daemon only talks to a relay_server (`/api/b/poll` +
//! `/api/b/result`).  With `OMMEGA_RELAY_LOCAL_BIND` set, this module exposes
//! the A-side's `/api/*` surface directly on the LAN and runs the same hardware
//! TEE task functions in-process.  No external server or database is involved.
//!
//! The listener is deliberately tiny: plain HTTP/1.1, one request per
//! connection, `Connection: close`, and a hard request-size / concurrency cap.
//! Authentication uses the same `X-Relay-Token` header as the cloud relay,
//! checked against `OMMEGA_RELAY_LOCAL_TOKEN`.

use super::{handle_decrypt, handle_generate_attest, handle_sign, handle_soter, RelayConfig};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_ACTIVE_CONNECTIONS: usize = 32;
const READ_TIMEOUT: Duration = Duration::from_secs(20);
const WRITE_TIMEOUT: Duration = Duration::from_secs(20);

static ACTIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static SOTER_LOCK: Mutex<()> = Mutex::new(());

struct ActiveGuard;

impl ActiveGuard {
    fn acquire() -> Option<Self> {
        let mut current = ACTIVE_CONNECTIONS.load(Ordering::Acquire);
        loop {
            if current >= MAX_ACTIVE_CONNECTIONS {
                return None;
            }
            match ACTIVE_CONNECTIONS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        ACTIVE_CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Response {
    fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.into().into_bytes(),
        }
    }

    fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }
}

/// Bind the LAN listener and run its accept loop on a background thread.
///
/// The caller owns the returned handle.  The listener address is fixed for the
/// lifetime of the thread; changing `OMMEGA_RELAY_LOCAL_BIND` needs a relay
/// restart.  The shared token is read from the live config on every request.
pub(super) fn spawn(shared: Arc<RwLock<RelayConfig>>) -> Result<thread::JoinHandle<()>> {
    let bind = shared
        .read()
        .map_err(|_| anyhow!("config lock poisoned"))?
        .local_bind
        .clone();
    let addr: SocketAddr = bind
        .parse()
        .with_context(|| format!("invalid local bind address {bind:?}"))?;
    let listener = TcpListener::bind(addr)
        .with_context(|| format!("bind local relay HTTP listener on {addr}"))?;
    let local_addr = listener.local_addr().unwrap_or(addr);
    log::info!("local relay HTTP listening on http://{local_addr} (no cloud server required)");

    thread::Builder::new()
        .name("local-http".to_string())
        .spawn(move || accept_loop(listener, shared))
        .context("spawn local relay HTTP thread")
}

fn accept_loop(listener: TcpListener, shared: Arc<RwLock<RelayConfig>>) {
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(e) => {
                log::warn!("local relay accept failed: {e}");
                thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        let shared = Arc::clone(&shared);
        let peer = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "<unknown>".to_string());
        let spawned = thread::Builder::new()
            .name("local-http-conn".to_string())
            .spawn(move || serve_connection(stream, shared, peer.clone()));
        if let Err(e) = spawned {
            log::warn!("local relay could not spawn connection thread: {e}");
        }
    }
}

fn serve_connection(mut stream: TcpStream, shared: Arc<RwLock<RelayConfig>>, peer: String) {
    let _guard = match ActiveGuard::acquire() {
        Some(guard) => guard,
        None => {
            log::warn!("local relay rejecting {peer}: too many active connections");
            let _ = write_response(&mut stream, &Response::text(503, "busy"));
            return;
        }
    };
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);

    let started = Instant::now();
    let request = match read_request(&mut stream) {
        Ok(Some(request)) => request,
        Ok(None) => return,
        Err(e) => {
            log::debug!("local relay bad request from {peer}: {e:#}");
            let _ = write_response(&mut stream, &Response::text(400, "bad request"));
            return;
        }
    };
    let method = request.method.clone();
    let target = request.target.clone();
    let response = dispatch(&shared, &request, &peer);
    if let Err(e) = write_response(&mut stream, &response) {
        log::warn!("local relay write to {peer} failed: {e}");
    }
    log::debug!(
        "local relay {peer} {method} {target} -> {} ({}B, {}ms)",
        response.status,
        response.body.len(),
        started.elapsed().as_millis()
    );
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn read_request(stream: &mut TcpStream) -> Result<Option<Request>> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(anyhow!("request headers exceed {MAX_HEADER_BYTES} bytes"));
        }
        let n = stream.read(&mut chunk).context("read request headers")?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(anyhow!("connection closed before end of headers"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    if header_end > MAX_HEADER_BYTES {
        return Err(anyhow!("request headers exceed {MAX_HEADER_BYTES} bytes"));
    }

    let head = std::str::from_utf8(&buf[..header_end - 4])
        .context("request headers are not valid UTF-8")?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing request target"))?
        .to_string();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(anyhow!("unsupported HTTP version {version:?}"));
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| anyhow!("malformed header line"))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    if let Some(encoding) = header_value(&headers, "transfer-encoding")
        .filter(|encoding| !encoding.eq_ignore_ascii_case("identity"))
    {
        return Err(anyhow!("unsupported transfer-encoding {encoding:?}"));
    }
    let content_length = match header_value(&headers, "content-length") {
        Some(value) => value
            .parse::<usize>()
            .with_context(|| format!("invalid content-length {value:?}"))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err(anyhow!("request body exceeds {MAX_BODY_BYTES} bytes"));
    }

    let mut body = buf[header_end..].to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    }
    if body.len() < content_length {
        let missing = content_length - body.len();
        let old_len = body.len();
        body.resize(content_length, 0);
        stream
            .read_exact(&mut body[old_len..old_len + missing])
            .context("read request body")?;
    }

    Ok(Some(Request {
        method,
        target,
        headers,
        body,
    }))
}

fn write_response(stream: &mut TcpStream, response: &Response) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        response.status,
        response.content_type,
        response.body.len()
    );
    stream.write_all(head.as_bytes())?;
    if !response.body.is_empty() {
        stream.write_all(&response.body)?;
    }
    stream.flush()
}

fn route_of(target: &str) -> &str {
    let path = target.split('?').next().unwrap_or(target);
    path.trim_end_matches('/')
}

fn token_matches(expected: &str, provided: Option<&str>) -> bool {
    if expected.is_empty() {
        return false;
    }
    let Some(provided) = provided.filter(|token| !token.is_empty()) else {
        return false;
    };
    constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn dispatch(shared: &Arc<RwLock<RelayConfig>>, request: &Request, peer: &str) -> Response {
    let cfg = match shared.read() {
        Ok(cfg) => cfg.clone(),
        Err(_) => return Response::json(500, json!({"error": "config lock poisoned"})),
    };
    let route = route_of(&request.target);

    if route == "/api/ping" {
        return if request.method == "GET" {
            Response::text(200, "pong")
        } else {
            Response::text(405, "method not allowed")
        };
    }

    if !token_matches(&cfg.local_token, request.header("x-relay-token")) {
        log::warn!(
            "local relay unauthorized request from {peer} for {:?}",
            request.target
        );
        return Response::json(
            401,
            json!({"error": "unauthorized: missing or invalid token"}),
        );
    }

    match (request.method.as_str(), route) {
        ("GET", "/api/health") => Response::json(
            200,
            json!({
                "status": "ok",
                "mode": "physical",
                // Direct B-side relay has no server keybox.  Keep the same
                // default as the server's physical mode: auth-bound keys are
                // minted locally on the A side.
                "auth_bound": "local",
                "tasks": {"pending": 0, "assigned": 0, "completed": 0, "failed": 0},
                "connected_devices": [{"device_id": cfg.device_id, "last_seen_ms": now_ms()}],
                "server_time_ms": now_ms(),
            }),
        ),
        ("POST", "/api/attest") => match json_body(request) {
            Ok(body) => handle_attest(&cfg, &body),
            Err(response) => response,
        },
        ("POST", "/api/sign") => match json_body(request) {
            Ok(body) => handle_tee_operation(&body, "sign"),
            Err(response) => response,
        },
        ("POST", "/api/decrypt") => match json_body(request) {
            Ok(body) => handle_tee_operation(&body, "decrypt"),
            Err(response) => response,
        },
        // The real B TEE does not implement AGREE_KEY safely.  A 5xx makes the
        // A side treat the remote as unavailable and use its local fallback,
        // matching the cloud server's behavior when every layer fails.
        ("POST", "/api/agree") => Response::json(
            500,
            json!({"error": "unsupported task type: agree (A side falls back locally)"}),
        ),
        ("POST", "/api/soter") => match json_body(request) {
            Ok(body) => handle_soter_local(&cfg, &body),
            Err(response) => response,
        },
        (
            _,
            "/api/health" | "/api/attest" | "/api/sign" | "/api/decrypt" | "/api/agree"
            | "/api/soter",
        ) => Response::text(405, "method not allowed"),
        _ => Response::text(404, "not found"),
    }
}

fn json_body(request: &Request) -> std::result::Result<Value, Response> {
    let value: Value = serde_json::from_slice(&request.body)
        .map_err(|e| Response::json(400, json!({"error": format!("bad json: {e}")})))?;
    if !value.is_object() {
        return Err(Response::json(
            400,
            json!({"error": "json object body required"}),
        ));
    }
    Ok(value)
}

fn handle_attest(cfg: &RelayConfig, body: &Value) -> Response {
    // The B side can only mint keys itself; it cannot sign a caller-supplied
    // public-key-only certificate.  Tell the A side to mint that one locally,
    // exactly like the cloud server's physical mode.
    if chain_only_requested(body) {
        return Response::json(
            200,
            json!({
                "error": "auth-bound key: cert-only attestation is disabled by policy",
                "relay_error_kind": "chain_only_refused",
                "auth_bound": "local",
                "mode": "physical",
            }),
        );
    }
    let first = match handle_generate_attest(cfg, "attest", body) {
        Ok(value) => value,
        Err(e) => json!({"error": format!("{e:#}")}),
    };
    if first.get("error").is_none() {
        return attest_success(cfg, first);
    }

    // A real B-side TEE can only attest its OWN device IDs.  When A and B are
    // different phones, A forwards its brand/model/device IDs and the TEE
    // rejects generation with km_error=-66 (CannotAttestIds).  The cloud
    // deployment has a keybox fallback for this; LAN direct mode does not.
    // Retry once without the ID-attestation field so the chain is still minted
    // by B's real hardware TEE.  A accepts an ID-less chain (the rest of its
    // key/attestation flow is unchanged); same-device requests never retry.
    let Some((reason, retry_body)) = strip_attestation_ids(body) else {
        log::warn!("local attest failed without attestation_ids: {first}");
        return Response::json(500, first);
    };
    if !attest_id_mismatch(&first) {
        log::warn!("local attest failed: {first}");
        return Response::json(500, first);
    }
    log::warn!(
        "local attest device IDs belong to another device ({reason}); retrying without attestation_ids"
    );
    match handle_generate_attest(cfg, "attest", &retry_body) {
        Ok(value) if value.get("error").is_none() => attest_success(cfg, value),
        Ok(value) => {
            log::warn!("local attest retry without device IDs also failed: {value}");
            Response::json(500, value)
        }
        Err(e) => Response::json(500, json!({"error": format!("{e:#}")})),
    }
}

fn attest_success(cfg: &RelayConfig, mut value: Value) -> Response {
    if let Some(object) = value.as_object_mut() {
        if !cfg.device_id.is_empty() {
            object
                .entry("device_id".to_string())
                .or_insert_with(|| json!(cfg.device_id));
        }
        object
            .entry("mode".to_string())
            .or_insert_with(|| json!("physical"));
    }
    Response::json(200, value)
}

/// Remove the A-supplied device-ID attestation so B's real TEE can mint a
/// chain for a different device.  Returns the reason and the rewritten body.
fn strip_attestation_ids(body: &Value) -> Option<(String, Value)> {
    let mut retry = body.clone();
    let mut removed = false;
    if let Some(ctx) = retry
        .get_mut("device_attest_context")
        .and_then(Value::as_object_mut)
    {
        removed |= ctx.remove("attestation_ids").is_some();
    }
    if let Some(object) = retry.as_object_mut() {
        removed |= object.remove("attestation_ids").is_some();
    }
    removed.then(|| {
        (
            "attestation_ids removed for cross-device LAN attestation".to_string(),
            retry,
        )
    })
}

fn attest_id_mismatch(value: &Value) -> bool {
    value
        .get("error")
        .and_then(Value::as_str)
        .is_some_and(|error| {
            error.contains("km_error=-66")
                || error.contains("CannotAttestIds")
                || error.contains("CANNOT_ATTEST_IDS")
        })
}

fn handle_tee_operation(body: &Value, kind: &str) -> Response {
    let result = match kind {
        "sign" => handle_sign("sign", body),
        "decrypt" => handle_decrypt("decrypt", body),
        _ => Err(anyhow!("unsupported tee operation {kind}")),
    };
    match result {
        Ok(value) => Response::json(200, value),
        Err(e) => {
            let message = format!("{e:#}");
            if message.contains("no key for alias") {
                Response::json(
                    200,
                    json!({"error": message, "relay_error_kind": "key_not_found"}),
                )
            } else {
                Response::json(500, json!({"error": message}))
            }
        }
    }
}

fn handle_soter_local(cfg: &RelayConfig, body: &Value) -> Response {
    // The server serialises all SOTER work for one device; keep that
    // invariant for direct LAN requests too.  The B-side SOTER layer still
    // applies its own per-uid serialisation and concurrency limit.
    let _guard = match SOTER_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    match handle_soter(cfg, "soter", body) {
        Ok(value) => Response::json(200, value),
        Err(e) => Response::json(500, json!({"error": format!("{e:#}")})),
    }
}

fn chain_only_requested(body: &Value) -> bool {
    let nested = body
        .get("device_attest_context")
        .and_then(|ctx| ctx.get("subject_public_key"));
    nested
        .or_else(|| body.get("subject_public_key"))
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_trims_query_and_trailing_slash() {
        assert_eq!(route_of("/api/attest/?x=1"), "/api/attest");
        assert_eq!(route_of("/api/sign"), "/api/sign");
        assert_eq!(route_of("/api/ping/"), "/api/ping");
        assert_eq!(route_of("/"), "");
    }

    #[test]
    fn token_check_is_exact() {
        assert!(token_matches("secret", Some("secret")));
        assert!(!token_matches("secret", Some("secre")));
        assert!(!token_matches("secret", Some("Secret")));
        assert!(!token_matches("secret", None));
        assert!(!token_matches("", Some("")));
    }

    #[test]
    fn chain_only_detection_covers_nested_and_flat_forms() {
        assert!(chain_only_requested(&json!({
            "device_attest_context": {"subject_public_key": "AQID"}
        })));
        assert!(chain_only_requested(&json!({"subject_public_key": "AQID"})));
        assert!(!chain_only_requested(&json!({
            "device_attest_context": {"subject_public_key": "  "}
        })));
        assert!(!chain_only_requested(&json!({"alias": "x"})));
    }

    #[test]
    fn attestation_id_retry_removes_both_forms() {
        let nested = json!({
            "alias": "x",
            "device_attest_context": {"attestation_ids": [[710, "UmVkbWk="]], "key_size": 256}
        });
        let (_, retry) = strip_attestation_ids(&nested).expect("nested ids should be removed");
        assert!(retry["device_attest_context"]
            .get("attestation_ids")
            .is_none());
        assert_eq!(retry["device_attest_context"]["key_size"], 256);

        let flat = json!({"alias": "x", "attestation_ids": [[710, "UmVkbWk="]]});
        let (_, retry) = strip_attestation_ids(&flat).expect("flat ids should be removed");
        assert!(retry.get("attestation_ids").is_none());

        assert!(strip_attestation_ids(&json!({"alias": "x"})).is_none());
    }

    #[test]
    fn only_id_mismatch_triggers_the_retry() {
        assert!(attest_id_mismatch(&json!({
            "error": "generateKey failed [km_error=-66]: CannotAttestIds"
        })));
        assert!(!attest_id_mismatch(&json!({"error": "km_error=-49"})));
        assert!(!attest_id_mismatch(&json!({"cert_chain": []})));
    }
}
