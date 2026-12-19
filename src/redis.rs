//! Pure-stdlib pooled RESP2 Redis client for memory policy lookup, usage metering, and audit streams.

use std::fmt;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::{
    COUNTER_PREFIX, COUNTER_TTL_SECS, EVENTS_MAXLEN, EVENTS_PREFIX, LogLevel, POLICY_PREFIX,
    STREAM_TTL_SECS, log_line,
};

const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REDIS_IO_TIMEOUT: Duration = Duration::from_secs(5);
const REDIS_MAX_IDLE_CONNS: usize = 16;
const REDIS_MAX_IDLE_AGE: Duration = Duration::from_secs(60);
const MAX_LINE_BYTES: usize = 65_536;
const MAX_ARRAY_LEN: usize = 1024;
const MAX_BULK_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_POLICY_BLOB_BYTES: usize = 256 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct RedisUrl {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: u32,
}

impl fmt::Debug for RedisUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisUrl")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("db", &self.db)
            .finish()
    }
}

impl RedisUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.starts_with("rediss://") {
            return Err("TLS rediss:// URLs are not supported".to_owned());
        }
        let rest = trimmed
            .strip_prefix("redis://")
            .ok_or_else(|| "REDIS_URL must start with redis://".to_owned())?;
        let without_query = rest.split_once('?').map_or(rest, |(a, _)| a);
        let (authority, db) = match without_query.split_once('/') {
            Some((auth, path)) => {
                let db_str = path.trim();
                let db = if db_str.is_empty() {
                    0
                } else {
                    db_str
                        .parse::<u32>()
                        .map_err(|_| format!("invalid Redis DB index '{db_str}'"))?
                };
                (auth, db)
            }
            None => (without_query, 0),
        };

        let (username, password, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                let (u, p) = if let Some((u_raw, p_raw)) = userinfo.split_once(':') {
                    let u = if u_raw.is_empty() {
                        None
                    } else {
                        Some(percent_decode(u_raw))
                    };
                    let p = if p_raw.is_empty() {
                        None
                    } else {
                        Some(percent_decode(p_raw))
                    };
                    (u, p)
                } else {
                    let u = if userinfo.is_empty() {
                        None
                    } else {
                        Some(percent_decode(userinfo))
                    };
                    (u, None)
                };
                (u, p, hp)
            }
            None => (None, None, authority),
        };

        let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
            let (h, after) = bracketed
                .split_once(']')
                .ok_or_else(|| "unclosed IPv6 literal in REDIS_URL".to_owned())?;
            let port = if after.is_empty() {
                6379
            } else {
                let p_str = after
                    .strip_prefix(':')
                    .ok_or_else(|| "invalid port separator in REDIS_URL".to_owned())?;
                p_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid Redis port '{p_str}'"))?
            };
            (h.to_owned(), port)
        } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid Redis port '{p_str}'"))?;
            (h.to_owned(), port)
        } else {
            (hostport.to_owned(), 6379)
        };

        if host.is_empty() || port == 0 {
            return Err("REDIS_URL missing host or valid port".to_owned());
        }
        Ok(Self {
            host,
            port,
            username,
            password,
            db,
        })
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&h1), Some(&h2)) =
                (bytes.get(i.wrapping_add(1)), bytes.get(i.wrapping_add(2)))
            && let (Some(d1), Some(d2)) = (hex_val(h1), hex_val(h2))
        {
            out.push((d1 << 4) | d2);
            i = i.wrapping_add(3);
            continue;
        }
        out.push(b);
        i = i.wrapping_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

pub trait RedisStore: Send + Sync {
    fn get_policy(&self, run_id: &str) -> Result<Option<String>, String>;
    fn usage(&self, run_id: &str) -> Result<(u64, u64), String>;
    fn record_event(
        &self,
        run_id: &str,
        decision: &str,
        tool: &str,
        detail: &str,
        size: u64,
        calls: u64,
    );
}

#[derive(Debug)]
enum RespValue {
    Simple(String),
    Int(i64),
    Bulk(String),
    Null,
    Array(Vec<RespValue>),
}

impl RespValue {
    fn as_u64(&self) -> u64 {
        match self {
            Self::Bulk(s) | Self::Simple(s) => s.parse::<u64>().unwrap_or(0),
            Self::Int(n) => u64::try_from(*n).unwrap_or(0),
            Self::Null | Self::Array(_) => 0,
        }
    }
}

#[derive(Debug)]
struct RespConn {
    reader: BufReader<TcpStream>,
    last_used: Instant,
}

impl RespConn {
    fn connect(url: &RedisUrl) -> Result<Self, String> {
        let mut addrs = (url.host.as_str(), url.port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve Redis host '{}': {e}", url.host))?;
        let mut last_err = None;
        let mut stream_opt = None;
        for addr in &mut addrs {
            match TcpStream::connect_timeout(&addr, REDIS_CONNECT_TIMEOUT) {
                Ok(s) => {
                    stream_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let Some(stream) = stream_opt else {
            let err = last_err.map_or_else(|| "no addresses".to_owned(), |e| e.to_string());
            return Err(format!("Redis connect failed: {err}"));
        };
        let _ = stream.set_read_timeout(Some(REDIS_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(REDIS_IO_TIMEOUT));
        let _ = stream.set_nodelay(true);
        let mut conn = Self {
            reader: BufReader::new(stream),
            last_used: Instant::now(),
        };
        if let Some(password) = &url.password {
            if let Some(username) = &url.username {
                conn.command(&[b"AUTH", username.as_bytes(), password.as_bytes()])?;
            } else {
                conn.command(&[b"AUTH", password.as_bytes()])?;
            }
        }
        if url.db != 0 {
            let db_str = url.db.to_string();
            conn.command(&[b"SELECT", db_str.as_bytes()])?;
        }
        Ok(conn)
    }

    fn command(&mut self, args: &[&[u8]]) -> Result<RespValue, String> {
        self.command_bounded(args, MAX_BULK_BYTES)
    }

    fn command_bounded(&mut self, args: &[&[u8]], max_bulk: usize) -> Result<RespValue, String> {
        let mut buf = Vec::with_capacity(128);
        encode_cmd(args, &mut buf);
        self.write_all(&buf)?;
        self.read_reply_depth(0, max_bulk)
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        let stream = self.reader.get_mut();
        stream
            .write_all(data)
            .map_err(|e| format!("Redis write error: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("Redis flush error: {e}"))
    }

    fn read_line_trimmed(&mut self) -> Result<String, String> {
        let mut line = Vec::new();
        loop {
            let avail = match self.reader.fill_buf() {
                Ok(buf) => buf,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(format!("Redis read error: {err}")),
            };
            if avail.is_empty() {
                return Err("Redis closed connection".to_owned());
            }
            let (take, done) = match avail.iter().position(|&b| b == b'\n') {
                Some(pos) => (pos.saturating_add(1), true),
                None => (avail.len(), false),
            };
            if line.len().saturating_add(take) > MAX_LINE_BYTES {
                return Err("RESP line exceeds limit".to_owned());
            }
            if let Some(slice) = avail.get(..take) {
                line.extend_from_slice(slice);
            }
            self.reader.consume(take);
            if done {
                break;
            }
        }
        if line.ends_with(b"\n") {
            let _ = line.pop();
        }
        if line.ends_with(b"\r") {
            let _ = line.pop();
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    fn read_reply(&mut self) -> Result<RespValue, String> {
        self.read_reply_depth(0, MAX_BULK_BYTES)
    }

    fn read_reply_depth(&mut self, depth: u8, max_bulk: usize) -> Result<RespValue, String> {
        if depth > 8 {
            return Err("RESP nesting too deep".to_owned());
        }
        let line = self.read_line_trimmed()?;
        let mut chars = line.chars();
        let prefix = chars.next().ok_or_else(|| "empty RESP reply".to_owned())?;
        let rest = chars.as_str();
        match prefix {
            '+' => Ok(RespValue::Simple(rest.to_owned())),
            '-' => Err(format!("Redis error: {rest}")),
            ':' => rest
                .parse::<i64>()
                .map(RespValue::Int)
                .map_err(|_| format!("invalid RESP int '{rest}'")),
            '$' => {
                let len = rest
                    .parse::<isize>()
                    .map_err(|_| format!("invalid RESP bulk len '{rest}'"))?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let ulen = usize::try_from(len).map_err(|_| "negative bulk len".to_owned())?;
                if ulen > max_bulk {
                    return Err(format!("RESP bulk exceeds limit ({max_bulk} bytes)"));
                }
                let mut data = vec![0u8; ulen];
                self.reader
                    .read_exact(&mut data)
                    .map_err(|e| format!("Redis read bulk error: {e}"))?;
                let mut crlf = [0u8; 2];
                self.reader
                    .read_exact(&mut crlf)
                    .map_err(|e| format!("Redis read CRLF error: {e}"))?;
                if crlf != *b"\r\n" {
                    return Err("malformed RESP bulk terminator".to_owned());
                }
                Ok(RespValue::Bulk(String::from_utf8_lossy(&data).into_owned()))
            }
            '*' => {
                let len = rest
                    .parse::<isize>()
                    .map_err(|_| format!("invalid RESP array len '{rest}'"))?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let ulen = usize::try_from(len).map_err(|_| "negative array len".to_owned())?;
                if ulen > MAX_ARRAY_LEN {
                    return Err("RESP array exceeds limit".to_owned());
                }
                let mut items = Vec::with_capacity(ulen);
                for _ in 0..ulen {
                    items.push(self.read_reply_depth(depth.saturating_add(1), max_bulk)?);
                }
                Ok(RespValue::Array(items))
            }
            other => Err(format!("unexpected RESP prefix '{other}'")),
        }
    }
}

fn encode_cmd(args: &[&[u8]], buf: &mut Vec<u8>) {
    buf.push(b'*');
    buf.extend_from_slice(args.len().to_string().as_bytes());
    buf.extend_from_slice(b"\r\n");
    for arg in args {
        buf.push(b'$');
        buf.extend_from_slice(arg.len().to_string().as_bytes());
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(arg);
        buf.extend_from_slice(b"\r\n");
    }
}

#[derive(Debug)]
pub struct RespClient {
    url: RedisUrl,
    pool: Mutex<Vec<RespConn>>,
}

impl RespClient {
    pub fn new(raw_url: &str) -> Result<Self, String> {
        let url = RedisUrl::parse(raw_url)?;
        Ok(Self {
            url,
            pool: Mutex::new(Vec::new()),
        })
    }

    fn take_conn(&self) -> Option<RespConn> {
        let now = Instant::now();
        let mut guard = self.pool.lock().ok()?;
        while let Some(conn) = guard.pop() {
            if now.saturating_duration_since(conn.last_used) <= REDIS_MAX_IDLE_AGE {
                return Some(conn);
            }
        }
        None
    }

    fn return_conn(&self, mut conn: RespConn) {
        conn.last_used = Instant::now();
        if let Ok(mut guard) = self.pool.lock()
            && guard.len() < REDIS_MAX_IDLE_CONNS
        {
            guard.push(conn);
        }
    }

    fn run_pipeline(&self, buf: &[u8], expected_replies: usize) -> Result<(), String> {
        if let Some(mut conn) = self.take_conn() {
            let first = conn.write_all(buf).and_then(|()| {
                if expected_replies > 0 {
                    conn.read_reply().map(|_| ())
                } else {
                    Ok(())
                }
            });
            match first {
                Ok(()) => {
                    for _ in 1..expected_replies {
                        let _ = conn.read_reply()?;
                    }
                    self.return_conn(conn);
                    return Ok(());
                }
                Err(err) if err.starts_with("Redis error:") => {
                    // Server answered with a protocol error; do not retry writes.
                    return Err(err);
                }
                Err(_) => {
                    // Stale/closed pooled connection before first reply; retry once on a fresh socket.
                }
            }
        }
        let mut fresh = RespConn::connect(&self.url)?;
        fresh.write_all(buf)?;
        for _ in 0..expected_replies {
            let _ = fresh.read_reply()?;
        }
        self.return_conn(fresh);
        Ok(())
    }

    fn run_idempotent<T, F>(&self, mut f: F) -> Result<T, String>
    where
        F: FnMut(&mut RespConn) -> Result<T, String>,
    {
        if let Some(mut conn) = self.take_conn()
            && let Ok(val) = f(&mut conn)
        {
            self.return_conn(conn);
            return Ok(val);
        }
        let mut fresh = RespConn::connect(&self.url)?;
        let val = f(&mut fresh)?;
        self.return_conn(fresh);
        Ok(val)
    }
}

impl RedisStore for RespClient {
    fn get_policy(&self, run_id: &str) -> Result<Option<String>, String> {
        let key = format!("{POLICY_PREFIX}{run_id}");
        self.run_idempotent(|conn| {
            match conn.command_bounded(&[b"GET", key.as_bytes()], MAX_POLICY_BLOB_BYTES)? {
                RespValue::Bulk(s) | RespValue::Simple(s) => Ok(Some(s)),
                RespValue::Null => Ok(None),
                RespValue::Int(n) => Ok(Some(n.to_string())),
                RespValue::Array(_) => Err("unexpected RESP array for GET".to_owned()),
            }
        })
    }

    fn usage(&self, run_id: &str) -> Result<(u64, u64), String> {
        let calls_key = format!("{COUNTER_PREFIX}{run_id}:allowed");
        let bytes_key = format!("{COUNTER_PREFIX}{run_id}:bytes");
        match self.run_idempotent(|conn| {
            conn.command(&[b"MGET", calls_key.as_bytes(), bytes_key.as_bytes()])
        })? {
            RespValue::Array(items) => {
                let calls = items.first().map_or(0, RespValue::as_u64);
                let bytes = items.get(1).map_or(0, RespValue::as_u64);
                Ok((calls, bytes))
            }
            _ => Err("unexpected RESP reply for MGET".to_owned()),
        }
    }

    fn record_event(
        &self,
        run_id: &str,
        decision: &str,
        tool: &str,
        detail: &str,
        size: u64,
        calls: u64,
    ) {
        let stream = format!("{EVENTS_PREFIX}{run_id}");
        let maxlen = EVENTS_MAXLEN.to_string();
        let stream_ttl = STREAM_TTL_SECS.to_string();
        let counter_ttl = COUNTER_TTL_SECS.to_string();
        let size_str = size.to_string();
        let suffix = if decision == "allowed" {
            "allowed"
        } else {
            "refused"
        };
        let counter_key = format!("{COUNTER_PREFIX}{run_id}:{suffix}");
        let calls_str = calls.max(1).to_string();

        let mut buf = Vec::with_capacity(512);
        let mut count = 4usize;
        encode_cmd(
            &[
                b"XADD",
                stream.as_bytes(),
                b"MAXLEN",
                b"~",
                maxlen.as_bytes(),
                b"*",
                b"decision",
                decision.as_bytes(),
                b"tool",
                tool.as_bytes(),
                b"detail",
                detail.as_bytes(),
                b"bytes",
                size_str.as_bytes(),
            ],
            &mut buf,
        );
        encode_cmd(
            &[b"EXPIRE", stream.as_bytes(), stream_ttl.as_bytes()],
            &mut buf,
        );
        encode_cmd(
            &[b"INCRBY", counter_key.as_bytes(), calls_str.as_bytes()],
            &mut buf,
        );
        encode_cmd(
            &[b"EXPIRE", counter_key.as_bytes(), counter_ttl.as_bytes()],
            &mut buf,
        );
        if size > 0 {
            let bytes_key = format!("{COUNTER_PREFIX}{run_id}:bytes");
            encode_cmd(
                &[b"INCRBY", bytes_key.as_bytes(), size_str.as_bytes()],
                &mut buf,
            );
            encode_cmd(
                &[b"EXPIRE", bytes_key.as_bytes(), counter_ttl.as_bytes()],
                &mut buf,
            );
            count = count.saturating_add(2);
        }

        if let Err(err) = self.run_pipeline(&buf, count) {
            log_line(
                LogLevel::Debug,
                &format!("failed to record memory event: {err}"),
            );
        }
    }
}
