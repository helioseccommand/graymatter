//! Configuration and structured stderr logging for `graymatter`.

use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

pub const POLICY_PREFIX: &str = "agent:memory:policy:";
pub const EVENTS_PREFIX: &str = "agent:memory:events:";
pub const COUNTER_PREFIX: &str = "agent:memory:";
pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const STREAM_TTL_SECS: u64 = 7200;
pub const COUNTER_TTL_SECS: u64 = 86_400;
pub const EVENTS_MAXLEN: usize = 2000;
pub const SEARCH_FANOUT_CAP: usize = 8;
pub const MAX_AGENT_CONNS: usize = 128;
pub const MAX_ADMIN_CONNS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl LogLevel {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ERROR" | "CRITICAL" => Self::Error,
            "WARN" | "WARNING" => Self::Warn,
            "DEBUG" => Self::Debug,
            _ => Self::Info,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
}

static LOG_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn set_log_level(level: LogLevel) {
    LOG_LEVEL.store(level as u8, Ordering::Relaxed);
}

#[must_use]
pub fn log_enabled(level: LogLevel) -> bool {
    (level as u8) <= LOG_LEVEL.load(Ordering::Relaxed)
}

#[must_use]
pub fn sanitize_log_msg(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for ch in msg.chars() {
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn log_line(level: LogLevel, msg: &str) {
    if log_enabled(level) {
        if msg.bytes().any(|b| b < 0x20 || b == 0x7f) {
            let escaped = sanitize_log_msg(msg);
            eprintln!("{} graymatter: {escaped}", level.as_str());
        } else {
            eprintln!("{} graymatter: {msg}", level.as_str());
        }
    }
}

fn redact_url_credentials(raw: &str) -> String {
    if let Some((scheme, rest)) = raw.split_once("://")
        && let Some((authority, tail)) = match rest.split_once('/') {
            Some((a, t)) => Some((a, Some(t))),
            None => Some((rest, None)),
        }
        && let Some((_, hostport)) = authority.rsplit_once('@')
    {
        return match tail {
            Some(path) => format!("{scheme}://[REDACTED]@{hostport}/{path}"),
            None => format!("{scheme}://[REDACTED]@{hostport}"),
        };
    }
    raw.to_owned()
}

#[derive(Clone)]
pub struct Config {
    pub redis_url: String,
    pub upstream_url: String,
    pub upstream_token: String,
    pub admin_token: String,
    pub agent_port: u16,
    pub admin_port: u16,
    pub upstream_timeout: Duration,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("redis_url", &redact_url_credentials(&self.redis_url))
            .field("upstream_url", &redact_url_credentials(&self.upstream_url))
            .field(
                "upstream_token",
                &if self.upstream_token.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "admin_token",
                &if self.admin_token.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("agent_port", &self.agent_port)
            .field("admin_port", &self.admin_port)
            .field("upstream_timeout", &self.upstream_timeout)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            redis_url: "redis://redis:6379/0".to_owned(),
            upstream_url: "http://mempalace:8765/mcp".to_owned(),
            upstream_token: String::new(),
            admin_token: String::new(),
            agent_port: 8765,
            admin_port: 8766,
            upstream_timeout: Duration::from_secs(60),
        }
    }
}

#[must_use]
pub fn parse_upstream_timeout(raw: &str, default: Duration) -> Duration {
    match raw.trim().parse::<f64>() {
        Ok(secs) if secs.is_finite() && secs > 0.0 => {
            Duration::from_secs_f64(secs.clamp(0.1, 3600.0))
        }
        _ => default,
    }
}

impl Config {
    #[must_use]
    pub fn from_env() -> Self {
        let def = Self::default();
        if let Ok(raw) = std::env::var("LOG_LEVEL") {
            set_log_level(LogLevel::parse(&raw));
        }
        let agent_port = std::env::var("BROKER_AGENT_PORT")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(def.agent_port);
        let admin_port = std::env::var("BROKER_ADMIN_PORT")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(def.admin_port);
        let upstream_timeout = std::env::var("BROKER_UPSTREAM_TIMEOUT")
            .ok()
            .map_or(def.upstream_timeout, |raw| {
                parse_upstream_timeout(&raw, def.upstream_timeout)
            });

        Self {
            redis_url: std::env::var("REDIS_URL").unwrap_or(def.redis_url),
            upstream_url: std::env::var("MEMPALACE_URL").unwrap_or(def.upstream_url),
            upstream_token: std::env::var("MEMPALACE_MCP_HTTP_TOKEN").unwrap_or_default(),
            admin_token: std::env::var("MEMORY_BROKER_ADMIN_TOKEN").unwrap_or_default(),
            agent_port,
            admin_port,
            upstream_timeout,
        }
    }
}
