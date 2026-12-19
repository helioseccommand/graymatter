use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use graymatter::config::{Config, LogLevel, log_line};
use graymatter::redis::RespClient;
use graymatter::run_healthcheck;
use graymatter::server::{BrokerState, HttpUpstreamClient, run_listener_bound};

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("healthcheck") => {
            let port: u16 = std::env::var("BROKER_AGENT_PORT")
                .ok()
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(8765);
            match run_healthcheck(port, Path::new("/etc/resolv.conf")) {
                Ok(()) => ExitCode::SUCCESS,
                Err(msg) => {
                    eprintln!("graymatter healthcheck failed: {msg}");
                    ExitCode::FAILURE
                }
            }
        }
        None => run_daemon(),
        Some(other) => {
            eprintln!("unknown subcommand '{other}'; expected: healthcheck");
            ExitCode::from(2)
        }
    }
}

fn run_daemon() -> ExitCode {
    let config = Config::from_env();
    if config.upstream_token.is_empty() {
        log_line(
            LogLevel::Error,
            "MEMPALACE_MCP_HTTP_TOKEN is required; refusing to start",
        );
        return ExitCode::FAILURE;
    }

    let redis = match RespClient::new(&config.redis_url) {
        Ok(c) => Arc::new(c),
        Err(msg) => {
            eprintln!("graymatter redis configuration error: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let upstream = match HttpUpstreamClient::new(
        &config.upstream_url,
        config.upstream_token.clone(),
        config.upstream_timeout,
    ) {
        Ok(u) => Arc::new(u),
        Err(msg) => {
            eprintln!("graymatter upstream configuration error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let agent_port = config.agent_port;
    let admin_port = config.admin_port;
    let agent_addr = SocketAddr::from(([0, 0, 0, 0], agent_port));
    let admin_addr = SocketAddr::from(([0, 0, 0, 0], admin_port));

    // Bind both surfaces synchronously before serving so either bind failure aborts startup.
    let agent_listener = match TcpListener::bind(agent_addr) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("graymatter failed to bind agent listener {agent_addr}: {err}");
            return ExitCode::FAILURE;
        }
    };
    let admin_listener = match TcpListener::bind(admin_addr) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("graymatter failed to bind admin listener {admin_addr}: {err}");
            return ExitCode::FAILURE;
        }
    };

    let state = Arc::new(BrokerState::new(config, redis, upstream));
    let admin_state = Arc::clone(&state);
    if let Err(err) = std::thread::Builder::new()
        .name("graymatter-admin".to_owned())
        .spawn(move || {
            if let Err(listen_err) = run_listener_bound(&admin_listener, &admin_state, true) {
                log_line(
                    LogLevel::Error,
                    &format!("admin listener failed on {admin_addr}: {listen_err}"),
                );
            }
        })
    {
        eprintln!("graymatter failed to spawn admin listener thread: {err}");
        return ExitCode::FAILURE;
    }

    log_line(
        LogLevel::Info,
        &format!("memory broker: agents on :{agent_port}, platform on :{admin_port}"),
    );
    match run_listener_bound(&agent_listener, &state, false) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("graymatter agent listener failed on {agent_addr}: {err}");
            ExitCode::FAILURE
        }
    }
}
