//! Per-run RBAC, wing-pinning, and credential-redacting MCP broker for `MemPalace`.

pub mod config;
pub mod grants;
pub mod http;
pub mod policy;
pub mod redis;
pub mod server;

use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use crate::http::{MAX_HEADER_LINE_BYTES, read_line_bounded};

pub fn check_resolv_conf(path: &Path) -> Result<(), String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if content.contains("NO EXTERNAL NAMESERVERS") {
        return Err(
            "container started before host DNS was ready (NO EXTERNAL NAMESERVERS)".to_owned(),
        );
    }
    Ok(())
}

pub fn run_healthcheck(port: u16, resolv_path: &Path) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let timeout = Duration::from_secs(2);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("graymatter port {port} unreachable: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("graymatter healthcheck write failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("graymatter healthcheck flush failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    let status_line = read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES)?
        .ok_or_else(|| format!("graymatter port {port} returned empty healthz response"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());
    if status != Some(200) {
        return Err(format!(
            "graymatter port {port} healthz returned unexpected status '{status_line}'"
        ));
    }
    check_resolv_conf(resolv_path)
}
