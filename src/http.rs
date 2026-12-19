//! Bounded pure-stdlib HTTP/1.1 server framing and `MemPalace` MCP HTTP/SSE client.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde_json::Value;

pub const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 128;
pub const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
const COALESCED_WRITE_THRESHOLD: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub content_type: &'static str,
    pub allow: Option<&'static str>,
}

impl HttpResponse {
    #[must_use]
    pub fn json(status: u16, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            body,
            content_type: "application/json",
            allow: None,
        }
    }

    #[must_use]
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            body: Vec::new(),
            content_type: "application/json",
            allow: None,
        }
    }

    #[must_use]
    pub fn error(status: u16, detail: &str) -> Self {
        Self::json(status, &serde_json::json!({ "detail": detail }))
    }

    #[must_use]
    pub fn method_not_allowed(allow: &'static str) -> Self {
        let mut resp = Self::error(405, "method not allowed");
        resp.allow = Some(allow);
        resp
    }
}

#[must_use]
pub const fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

/// Wraps a `TcpStream` so every read is bounded by a single wall-clock deadline,
/// preventing slowloris clients or stalled upstreams from stretching timeouts indefinitely.
#[derive(Debug)]
pub struct DeadlineReader<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl<'a> DeadlineReader<'a> {
    #[must_use]
    pub fn new(stream: &'a mut TcpStream, timeout: Duration) -> Self {
        Self {
            stream,
            deadline: Instant::now()
                .checked_add(timeout)
                .unwrap_or_else(Instant::now),
        }
    }
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let now = Instant::now();
        let Some(remaining) = self.deadline.checked_duration_since(now) else {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "I/O deadline exceeded",
            ));
        };
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "I/O deadline exceeded",
            ));
        }
        let _ = self.stream.set_read_timeout(Some(remaining));
        self.stream.read(buf)
    }
}

const fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_http_tchar)
}

fn is_valid_header_value(val: &str) -> bool {
    !val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn read_line_internal<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    require_crlf: bool,
) -> Result<Option<String>, String> {
    let mut line = Vec::new();
    let mut saw_lf = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("read error: {err}")),
        };
        if avail.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (take, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos.saturating_add(1), true),
            None => (avail.len(), false),
        };
        if line.len().saturating_add(take) > max_bytes {
            return Err("HTTP line exceeds limit".to_owned());
        }
        if let Some(slice) = avail.get(..take) {
            line.extend_from_slice(slice);
        }
        reader.consume(take);
        if done {
            saw_lf = true;
            break;
        }
    }
    if require_crlf {
        if !saw_lf || !line.ends_with(b"\r\n") {
            return Err("HTTP line missing CRLF terminator".to_owned());
        }
        let _ = line.pop();
        let _ = line.pop();
    } else {
        if line.ends_with(b"\n") {
            let _ = line.pop();
        }
        if line.ends_with(b"\r") {
            let _ = line.pop();
        }
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| "invalid UTF-8 in HTTP header".to_owned())
}

pub fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    read_line_internal(reader, max_bytes, false)
}

fn read_chunked_body_coded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    require_crlf: bool,
) -> Result<Vec<u8>, (u16, String)> {
    let mut out = Vec::new();
    loop {
        let line = read_line_internal(reader, 1024, require_crlf)
            .map_err(|e| (400, e))?
            .ok_or_else(|| (400, "unexpected EOF in chunked body".to_owned()))?;
        let hex = line.split(';').next().unwrap_or("").trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err((400, "invalid chunk size".to_owned()));
        }
        let size =
            usize::from_str_radix(hex, 16).map_err(|_| (400, "invalid chunk size".to_owned()))?;
        if size == 0 {
            let mut saw_end = false;
            for _ in 0..=MAX_HEADERS {
                match read_line_internal(reader, 1024, require_crlf).map_err(|e| (400, e))? {
                    Some(l) if l.is_empty() => {
                        saw_end = true;
                        break;
                    }
                    Some(_) => {}
                    None => {
                        saw_end = true;
                        break;
                    }
                }
            }
            if !saw_end {
                return Err((431, "too many chunked trailer headers".to_owned()));
            }
            break;
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err((413, "chunked body exceeds limit".to_owned()));
        }
        let start = out.len();
        out.resize(start.saturating_add(size), 0);
        if let Some(slice) = out.get_mut(start..) {
            reader
                .read_exact(slice)
                .map_err(|e| (400, format!("chunk read error: {e}")))?;
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| (400, format!("chunk CRLF read error: {e}")))?;
        if crlf != *b"\r\n" {
            return Err((400, "malformed chunk terminator".to_owned()));
        }
    }
    Ok(out)
}

pub fn read_chunked_body<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, String> {
    read_chunked_body_coded(reader, max_bytes, true).map_err(|(_, msg)| msg)
}

pub fn read_http_request<R: Read>(stream: R) -> Result<Option<HttpRequest>, (u16, String)> {
    let mut reader = BufReader::new(stream);
    read_http_request_buf(&mut reader)
}

pub fn read_http_request_buf<R: BufRead>(
    reader: &mut R,
) -> Result<Option<HttpRequest>, (u16, String)> {
    let Some(request_line) =
        read_line_internal(reader, MAX_HEADER_LINE_BYTES, true).map_err(|e| (400, e))?
    else {
        return Ok(None);
    };
    if request_line.is_empty() {
        return Ok(None);
    }
    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (400, "missing HTTP method".to_owned()))?;
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (400, "missing HTTP target".to_owned()))?;
    let version = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP version".to_owned()))?;
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err((400, "malformed HTTP request line".to_owned()));
    }
    if !is_valid_header_name(method) || !is_valid_header_value(target) {
        return Err((400, "malformed HTTP request line".to_owned()));
    }
    let path = target.split_once('?').map_or(target, |(p, _)| p).to_owned();

    let mut headers = BTreeMap::new();
    let mut saw_end = false;
    for _ in 0..=MAX_HEADERS {
        let line = read_line_internal(reader, MAX_HEADER_LINE_BYTES, true)
            .map_err(|e| (400, e))?
            .ok_or_else(|| (400, "truncated HTTP headers".to_owned()))?;
        if line.is_empty() {
            saw_end = true;
            break;
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err((400, "malformed HTTP header".to_owned()));
        };
        // RFC 9112 §5.1: no whitespace between header field-name and colon.
        if !is_valid_header_name(raw_name) {
            return Err((400, "invalid HTTP header name".to_owned()));
        }
        let val = raw_val.trim();
        if !is_valid_header_value(val) {
            return Err((400, "invalid HTTP header value".to_owned()));
        }
        let key = raw_name.to_ascii_lowercase();
        if (key == "content-length" || key == "authorization" || key == "transfer-encoding")
            && headers.contains_key(&key)
        {
            return Err((400, format!("duplicate {key} header")));
        }
        headers.insert(key, val.to_owned());
    }
    if !saw_end {
        return Err((431, "too many HTTP headers".to_owned()));
    }

    let has_te = headers.contains_key("transfer-encoding");
    let has_cl = headers.contains_key("content-length");
    if has_te && has_cl {
        return Err((
            400,
            "conflicting Transfer-Encoding and Content-Length headers".to_owned(),
        ));
    }

    let body = if let Some(te) = headers.get("transfer-encoding") {
        if !te.eq_ignore_ascii_case("chunked") {
            return Err((400, "unsupported Transfer-Encoding".to_owned()));
        }
        read_chunked_body_coded(reader, MAX_REQUEST_BODY_BYTES, true)?
    } else if let Some(cl_raw) = headers.get("content-length") {
        if cl_raw.is_empty() || !cl_raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err((400, "invalid Content-Length".to_owned()));
        }
        let len = cl_raw
            .parse::<usize>()
            .map_err(|_| (400, "invalid Content-Length".to_owned()))?;
        if len > MAX_REQUEST_BODY_BYTES {
            return Err((413, "request body exceeds limit".to_owned()));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| (400, format!("failed reading request body: {e}")))?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method: method.to_owned(),
        path,
        headers,
        body,
    }))
}

pub fn write_http_response<W: Write>(stream: &mut W, resp: &HttpResponse) -> std::io::Result<()> {
    let allow_line = resp
        .allow
        .map_or_else(String::new, |allow| format!("Allow: {allow}\r\n"));
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n{allow_line}Connection: close\r\n\r\n",
        resp.status,
        status_reason(resp.status),
        resp.content_type,
        resp.body.len()
    );
    if resp.body.len() <= COALESCED_WRITE_THRESHOLD {
        let mut combined = Vec::with_capacity(header.len().saturating_add(resp.body.len()));
        combined.extend_from_slice(header.as_bytes());
        combined.extend_from_slice(&resp.body);
        stream.write_all(&combined)?;
    } else {
        stream.write_all(header.as_bytes())?;
        stream.write_all(&resp.body)?;
    }
    stream.flush()
}

fn has_header_unsafe_chars(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl ParsedHttpUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if has_header_unsafe_chars(trimmed)
            || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err("MEMPALACE_URL contains invalid control or space characters".to_owned());
        }
        let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
            "MEMPALACE_URL must start with http:// (memory-internal network)".to_owned()
        })?;
        let (hostport, path) = match rest.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (rest, "/".to_owned()),
        };
        let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
            let (h, after) = bracketed
                .split_once(']')
                .ok_or_else(|| "unclosed IPv6 literal in MEMPALACE_URL".to_owned())?;
            let port = if after.is_empty() {
                80
            } else {
                let p_str = after
                    .strip_prefix(':')
                    .ok_or_else(|| "invalid port separator in MEMPALACE_URL".to_owned())?;
                p_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port '{p_str}'"))?
            };
            (h.to_owned(), port)
        } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{p_str}'"))?;
            (h.to_owned(), port)
        } else {
            (hostport.to_owned(), 80)
        };
        if host.is_empty() || port == 0 {
            return Err("MEMPALACE_URL missing host or valid port".to_owned());
        }
        Ok(Self { host, port, path })
    }

    #[must_use]
    pub fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn read_upstream_response<R: BufRead>(reader: &mut R) -> Result<Value, String> {
    let status_line = read_line_bounded(reader, MAX_HEADER_LINE_BYTES)?
        .ok_or_else(|| "empty upstream HTTP response".to_owned())?;
    let mut parts = status_line.split_whitespace();
    let ver = parts
        .next()
        .ok_or_else(|| "invalid upstream status line".to_owned())?;
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return Err("invalid upstream HTTP version".to_owned());
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "invalid upstream status code".to_owned())?;

    let mut headers = BTreeMap::new();
    let mut saw_end = false;
    for _ in 0..=MAX_HEADERS {
        let line = read_line_bounded(reader, MAX_HEADER_LINE_BYTES)?
            .ok_or_else(|| "truncated upstream headers".to_owned())?;
        if line.is_empty() {
            saw_end = true;
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    if !saw_end {
        return Err("too many upstream HTTP headers".to_owned());
    }
    if headers.contains_key("transfer-encoding") && headers.contains_key("content-length") {
        return Err("conflicting upstream Transfer-Encoding and Content-Length".to_owned());
    }

    let raw_body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked_body_coded(reader, MAX_RESPONSE_BODY_BYTES, false).map_err(|(_, msg)| msg)?
    } else if let Some(cl_raw) = headers.get("content-length") {
        if cl_raw.is_empty() || !cl_raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid upstream Content-Length".to_owned());
        }
        let len = cl_raw
            .parse::<usize>()
            .map_err(|_| "invalid upstream Content-Length".to_owned())?;
        if len > MAX_RESPONSE_BODY_BYTES {
            return Err("upstream response exceeds limit".to_owned());
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("upstream read error: {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take(u64::try_from(MAX_RESPONSE_BODY_BYTES.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut buf)
            .map_err(|e| format!("upstream EOF read error: {e}"))?;
        if buf.len() > MAX_RESPONSE_BODY_BYTES {
            return Err("upstream response exceeds limit".to_owned());
        }
        buf
    };

    if !(200..300).contains(&status) {
        return Err(format!("upstream HTTP {status}"));
    }

    let text = String::from_utf8_lossy(&raw_body);
    parse_mcp_response_text(&text)
}

pub fn post_mcp_json(
    url: &ParsedHttpUrl,
    token: &str,
    body: &Value,
    timeout: Duration,
) -> Result<Value, String> {
    if has_header_unsafe_chars(token) {
        return Err("upstream token contains invalid header characters".to_owned());
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);

    let mut addrs = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve upstream host '{}': {e}", url.host))?;
    let mut stream_opt = None;
    let mut last_err = None;
    for addr in &mut addrs {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err("upstream connect timeout".to_owned());
        };
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let Some(mut stream) = stream_opt else {
        let msg = last_err.map_or_else(|| "no addresses".to_owned(), |e| e.to_string());
        return Err(format!("upstream connect failed: {msg}"));
    };
    let _ = stream.set_nodelay(true);
    let remaining_write = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::from_millis(1));
    let _ = stream.set_write_timeout(Some(remaining_write));

    let payload = serde_json::to_vec(body).map_err(|e| format!("JSON encode error: {e}"))?;
    let host_hdr = url.host_header();
    let req_head = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Authorization: Bearer {}\r\n\
         Content-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\r\n",
        url.path,
        token,
        payload.len()
    );
    if payload.len() <= COALESCED_WRITE_THRESHOLD {
        let mut combined = Vec::with_capacity(req_head.len().saturating_add(payload.len()));
        combined.extend_from_slice(req_head.as_bytes());
        combined.extend_from_slice(&payload);
        stream
            .write_all(&combined)
            .map_err(|e| format!("upstream write error: {e}"))?;
    } else {
        stream
            .write_all(req_head.as_bytes())
            .map_err(|e| format!("upstream write error: {e}"))?;
        stream
            .write_all(&payload)
            .map_err(|e| format!("upstream body write error: {e}"))?;
    }
    stream
        .flush()
        .map_err(|e| format!("upstream flush error: {e}"))?;

    let remaining_read = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::ZERO);
    let deadline_reader = DeadlineReader::new(&mut stream, remaining_read);
    let mut reader = BufReader::new(deadline_reader);
    read_upstream_response(&mut reader)
}

/// Parses plain JSON (single-line or pretty-printed) or SSE `data: {...}` frames
/// returned by an MCP HTTP server. Never echoes raw upstream body bytes in errors.
pub fn parse_mcp_response_text(text: &str) -> Result<Value, String> {
    let trimmed = text.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        return Ok(val);
    }
    for line in text.lines() {
        let stripped = line.strip_prefix("data:").unwrap_or(line).trim();
        if stripped.starts_with('{') {
            return serde_json::from_str(stripped).map_err(|_| "invalid upstream JSON".to_owned());
        }
    }
    Err("unparseable upstream response".to_owned())
}
