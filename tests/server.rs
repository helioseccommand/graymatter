use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eclipse::REDACTED;
use graymatter::config::Config;
use graymatter::http::{
    HttpRequest, HttpResponse, MAX_HEADERS, ParsedHttpUrl, parse_mcp_response_text,
    read_http_request, write_http_response,
};
use graymatter::redis::{MAX_POLICY_BLOB_BYTES, RedisStore, RedisUrl, RespClient};
use graymatter::run_healthcheck;
use graymatter::server::{BrokerState, HttpUpstreamClient, UpstreamClient, serve_connection};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn sha256_hex(s: &str) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(s.as_bytes()) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Default)]
struct MockRedis {
    policies: Mutex<BTreeMap<String, String>>,
    allowed: Mutex<u64>,
    bytes: Mutex<u64>,
    fail_usage: AtomicBool,
    events: Mutex<Vec<(String, String, String, u64)>>,
}

impl RedisStore for MockRedis {
    fn get_policy(&self, run_id: &str) -> Result<Option<String>, String> {
        Ok(self
            .policies
            .lock()
            .ok()
            .and_then(|m| m.get(run_id).cloned()))
    }

    fn usage(&self, _run_id: &str) -> Result<(u64, u64), String> {
        if self.fail_usage.load(Ordering::SeqCst) {
            return Err("redis unavailable".to_owned());
        }
        let c = self.allowed.lock().map(|g| *g).unwrap_or(0);
        let b = self.bytes.lock().map(|g| *g).unwrap_or(0);
        Ok((c, b))
    }

    fn record_event(
        &self,
        _run_id: &str,
        decision: &str,
        tool: &str,
        detail: &str,
        size: u64,
        calls: u64,
    ) {
        if let Ok(mut e) = self.events.lock() {
            e.push((
                decision.to_owned(),
                tool.to_owned(),
                detail.to_owned(),
                calls,
            ));
        }
        if decision == "allowed" {
            if let Ok(mut c) = self.allowed.lock() {
                *c = c.saturating_add(calls);
            }
            if let Ok(mut b) = self.bytes.lock() {
                *b = b.saturating_add(size);
            }
        }
    }
}

type DrawerPlace = Option<(String, Option<String>)>;

#[derive(Default)]
struct MockUpstream {
    calls: Mutex<Vec<(String, Value)>>,
    drawer_locations: Mutex<BTreeMap<String, DrawerPlace>>,
    default_wing: String,
    default_room: String,
    fail_tools_list_count: AtomicUsize,
    call_delay_ms: u64,
}

impl UpstreamClient for MockUpstream {
    #[allow(clippy::too_many_lines)]
    fn call(&self, method: &str, params: &Value, _req_id: u64) -> Result<Value, String> {
        if self.call_delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.call_delay_ms));
        }
        if let Ok(mut g) = self.calls.lock() {
            g.push((method.to_owned(), params.clone()));
        }
        if method == "tools/list" {
            let rem = self.fail_tools_list_count.load(Ordering::SeqCst);
            if rem > 0 {
                self.fail_tools_list_count.fetch_sub(1, Ordering::SeqCst);
                return Ok(json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": { "code": -32603, "message": "warming up" }
                }));
            }
            return Ok(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [
                        { "name": "mempalace_add_drawer", "inputSchema": { "properties": { "content": {}, "added_by": {} }, "required": ["content", "added_by"] } },
                        { "name": "mempalace_delete_drawer", "inputSchema": { "properties": { "drawer_id": {} } } },
                        { "name": "mempalace_mine", "inputSchema": { "properties": {} } },
                        { "name": "mempalace_unknown_tool", "inputSchema": { "properties": {} } }
                    ]
                }
            }));
        }
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params.get("arguments");
        if name == "mempalace_get_drawer" {
            let did = args
                .and_then(|a| a.get("drawer_id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Ok(map) = self.drawer_locations.lock()
                && let Some(entry) = map.get(did)
            {
                return match entry {
                    Some((w, r)) => Ok(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string(&json!({ "wing": w, "room": r })).unwrap_or_default()
                            }]
                        }
                    })),
                    None => Ok(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string(&json!({ "error": "Drawer not found" })).unwrap_or_default()
                            }]
                        }
                    })),
                };
            }
            return Ok(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string(&json!({
                            "wing": self.default_wing,
                            "room": self.default_room
                        })).unwrap_or_default()
                    }]
                }
            }));
        }
        if name == "mempalace_search" {
            let wing = args
                .and_then(|a| a.get("wing"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let room = args
                .and_then(|a| a.get("room"))
                .and_then(Value::as_str)
                .unwrap_or("general");
            let dist = if wing == "architecture" { 0.15 } else { 0.35 };
            return Ok(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string(&json!({
                            "results": [
                                { "wing": wing, "room": room, "effective_distance": dist, "text": format!("hit-{wing}-{room}") },
                                { "wing": "forbidden-wing", "room": "secret", "effective_distance": 0.01, "text": "leaked" }
                            ]
                        })).unwrap_or_default()
                    }]
                }
            }));
        }
        Ok(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{ "type": "text", "text": "{\"ok\":true}" }]
            }
        }))
    }
}

fn req(method: &str, path: &str, auth: Option<&str>, body: Option<Value>) -> HttpRequest {
    let mut headers = BTreeMap::new();
    if let Some(a) = auth {
        headers.insert("authorization".to_owned(), a.to_owned());
    }
    HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        headers,
        body: body
            .map(|v| serde_json::to_vec(&v).unwrap_or_default())
            .unwrap_or_default(),
    }
}

fn rpc_body(resp: &graymatter::http::HttpResponse) -> Value {
    serde_json::from_slice(&resp.body).unwrap_or(Value::Null)
}

#[test]
#[allow(clippy::too_many_lines)]
fn agent_mcp_auth_redaction_prechecks_caps_and_admin_surface() {
    let run_token = "run-secret-token-value";
    let redis = Arc::new(MockRedis::default());
    if let Ok(mut p) = redis.policies.lock() {
        p.insert(
            "abc12345".to_owned(),
            json!({
                "v": 2,
                "token_hash": sha256_hex(run_token),
                "home_wing": "soc-agent",
                "agent_name": "triage",
                "added_by": "run-abc12345",
                "kg_access": "none",
                "max_calls": 2,
                "grants": [{ "wing": "soc-agent", "room": null, "access": "manage" }]
            })
            .to_string(),
        );
    }
    let upstream = Arc::new(MockUpstream {
        calls: Mutex::new(Vec::new()),
        drawer_locations: Mutex::new(BTreeMap::new()),
        default_wing: "other-wing".to_owned(),
        default_room: "secrets".to_owned(),
        fail_tools_list_count: AtomicUsize::new(0),
        call_delay_ms: 0,
    });
    let cfg = Config {
        admin_token: "admin-secret".to_owned(),
        upstream_token: "palace-token".to_owned(),
        ..Config::default()
    };
    let state = BrokerState::new(cfg, redis.clone(), upstream.clone());
    let auth = format!("Bearer run-abc12345:{run_token}");

    // 405 Method Not Allowed and 404 Not Found.
    let mna = state.handle_agent(&req("GET", "/mcp", None, None));
    assert_eq!(mna.status, 405);
    assert_eq!(mna.allow, Some("POST"));
    assert_eq!(
        state
            .handle_agent(&req("POST", "/healthz", None, None))
            .status,
        405
    );
    assert_eq!(
        state.handle_agent(&req("GET", "/nope", None, None)).status,
        404
    );

    // Missing / malformed auth rejected.
    assert_eq!(
        state
            .handle_agent(&req("POST", "/mcp", None, Some(json!({}))))
            .status,
        401
    );
    assert_eq!(
        state
            .handle_agent(&req(
                "POST",
                "/mcp",
                Some("Bearer run-bad\nid:tok"),
                Some(json!({})),
            ))
            .status,
        401
    );

    let init = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" })),
    ));
    assert_eq!(init.status, 200);
    assert_eq!(
        rpc_body(&init)
            .get("result")
            .and_then(|r| r.get("serverInfo"))
            .and_then(|s| s.get("name")),
        Some(&json!("graymatter"))
    );

    let ping = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({ "jsonrpc": "2.0", "id": 9, "method": "ping" })),
    ));
    assert_eq!(ping.status, 200);
    assert_eq!(rpc_body(&ping).get("result"), Some(&json!({})));

    let unsupported = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({ "jsonrpc": "2.0", "id": 10, "method": "resources/list" })),
    ));
    assert_eq!(
        rpc_body(&unsupported)
            .get("error")
            .and_then(|e| e.get("code")),
        Some(&json!(-32601))
    );

    let bad_args = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "mempalace_add_drawer", "arguments": "not-an-object" }
        })),
    ));
    assert_eq!(
        rpc_body(&bad_args).get("error").and_then(|e| e.get("code")),
        Some(&json!(-32602))
    );

    let notif = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })),
    ));
    assert_eq!(notif.status, 202);

    let list = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })),
    ));
    let tools = rpc_body(&list)
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(tools.len(), 2);

    let write_resp = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "mempalace_add_drawer",
                "arguments": {
                    "room": "notes",
                    "content": "leaked Bearer abcdefghijklmnopqrstu.vwxyz"
                }
            }
        })),
    ));
    assert_eq!(write_resp.status, 200);
    let last_call = upstream
        .calls
        .lock()
        .ok()
        .and_then(|c| c.last().cloned())
        .map_or(Value::Null, |(_, p)| p);
    assert_eq!(
        last_call.get("arguments").and_then(|a| a.get("content")),
        Some(&json!(format!("leaked {REDACTED}")))
    );

    let cross_wing_del = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "mempalace_delete_drawer",
                "arguments": { "drawer_id": "drawer_soc-agent_notes_111" }
            }
        })),
    ));
    assert_eq!(
        rpc_body(&cross_wing_del)
            .get("error")
            .and_then(|e| e.get("code")),
        Some(&json!(-32004))
    );

    // Admin surface checks: 405, wrong token, forbidden tool, operator redaction, /admin/tools.
    assert_eq!(
        state
            .handle_admin(&req(
                "GET",
                "/admin/call",
                Some("Bearer admin-secret"),
                None
            ))
            .status,
        405
    );
    assert_eq!(
        state
            .handle_admin(&req(
                "GET",
                "/admin/tools",
                Some("Bearer wrong-len-tok"),
                None,
            ))
            .status,
        401
    );
    let admin_forb = state.handle_admin(&req(
        "POST",
        "/admin/call",
        Some("Bearer admin-secret"),
        Some(json!({ "name": "mempalace_mine", "arguments": {} })),
    ));
    assert_eq!(admin_forb.status, 400);

    let admin_write = state.handle_admin(&req(
        "POST",
        "/admin/call",
        Some("Bearer admin-secret"),
        Some(json!({
            "name": "mempalace_add_drawer",
            "arguments": { "wing": "shared-context", "room": "ops", "content": "key AKIAIOSFODNN7EXAMPLE" }
        })),
    ));
    assert_eq!(admin_write.status, 200);
    let last_admin = upstream
        .calls
        .lock()
        .ok()
        .and_then(|c| c.last().cloned())
        .map_or(Value::Null, |(_, p)| p);
    assert_eq!(
        last_admin.get("arguments").and_then(|a| a.get("content")),
        Some(&json!(format!("key {REDACTED}")))
    );

    let admin_tools = state.handle_admin(&req(
        "GET",
        "/admin/tools",
        Some("Bearer admin-secret"),
        None,
    ));
    assert_eq!(admin_tools.status, 200);
    let admin_tools_json = rpc_body(&admin_tools);
    assert_eq!(
        admin_tools_json.get("unclassified"),
        Some(&json!(["mempalace_unknown_tool"]))
    );
    assert_eq!(
        admin_tools_json.get("forbidden"),
        Some(&json!(["mempalace_mine"]))
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn prechecks_verify_live_drawer_locations_and_destinations() {
    let run_token = "tok-precheck";
    let redis = Arc::new(MockRedis::default());
    if let Ok(mut p) = redis.policies.lock() {
        p.insert(
            "run1".to_owned(),
            json!({
                "v": 2,
                "token_hash": sha256_hex(run_token),
                "home_wing": "ti-ledger",
                "agent_name": "threat-intel",
                "added_by": "run-1",
                "kg_access": "manage",
                "grants": [
                    { "wing": "ti-ledger", "room": null, "access": "manage" },
                    { "wing": "architecture", "room": "stack", "access": "read" }
                ]
            })
            .to_string(),
        );
    }
    let upstream = Arc::new(MockUpstream::default());
    if let Ok(mut loc) = upstream.drawer_locations.lock() {
        loc.insert(
            "drawer_ti-ledger_x_h".to_owned(),
            Some(("ti-ledger".to_owned(), Some("findings".to_owned()))),
        );
        loc.insert(
            "drawer_ti-ledger_moved_h".to_owned(),
            Some(("other-agent".to_owned(), Some("x".to_owned()))),
        );
        loc.insert("drawer_ti-ledger_missing_h".to_owned(), None);
        loc.insert(
            "drawer_hr_salaries_h".to_owned(),
            Some(("hr".to_owned(), Some("salaries".to_owned()))),
        );
    }
    let state = BrokerState::new(Config::default(), redis, upstream);
    let auth = format!("Bearer run-run1:{run_token}");

    // Delete succeeds when drawer is actually in ti-ledger.
    let ok_del = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "mempalace_delete_drawer", "arguments": { "drawer_id": "drawer_ti-ledger_x_h" } }
        })),
    ));
    assert!(rpc_body(&ok_del).get("error").is_none());

    // Delete fails when drawer was moved elsewhere despite id prefix, and does NOT leak destination wing/room.
    let moved_del = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "mempalace_delete_drawer", "arguments": { "drawer_id": "drawer_ti-ledger_moved_h" } }
        })),
    ));
    let moved_msg = rpc_body(&moved_del)
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    assert!(moved_msg.contains("may not change"));
    assert!(!moved_msg.contains("other-agent"));

    // Update re-filing into a read-only wing fails closed.
    let bad_refile = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "mempalace_update_drawer", "arguments": { "drawer_id": "drawer_ti-ledger_x_h", "wing": "architecture" } }
        })),
    ));
    assert!(
        rpc_body(&bad_refile)
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("re-file into"))
    );

    // Missing drawer fails closed.
    let missing_del = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "mempalace_delete_drawer", "arguments": { "drawer_id": "drawer_ti-ledger_missing_h" } }
        })),
    ));
    assert_eq!(
        rpc_body(&missing_del)
            .get("error")
            .and_then(|e| e.get("code")),
        Some(&json!(-32004))
    );

    // Tunnel cannot launder a drawer filed elsewhere.
    let launder = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {
                "name": "mempalace_create_tunnel",
                "arguments": {
                    "source_room": "findings",
                    "target_wing": "architecture",
                    "target_room": "stack",
                    "target_drawer_id": "drawer_hr_salaries_h"
                }
            }
        })),
    ));
    assert!(
        rpc_body(&launder)
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("is not filed in"))
    );

    // kg_add source_drawer_id requires read access to that drawer's live location.
    let bad_kg = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {
                "name": "mempalace_kg_add",
                "arguments": {
                    "subject": "a", "predicate": "b", "object": "c",
                    "source_drawer_id": "drawer_hr_salaries_h"
                }
            }
        })),
    ));
    assert_eq!(
        rpc_body(&bad_kg).get("error").and_then(|e| e.get("code")),
        Some(&json!(-32004))
    );

    // Garbage drawer id refused before touching store.
    let garbage = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": { "name": "mempalace_delete_drawer", "arguments": { "drawer_id": "../../etc" } }
        })),
    ));
    assert!(
        rpc_body(&garbage)
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("unparseable"))
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn parallel_search_fanout_caps_and_non_poisoning_tools_cache() {
    let run_token = "tok-fanout";
    let redis = Arc::new(MockRedis::default());
    if let Ok(mut p) = redis.policies.lock() {
        p.insert(
            "fan1".to_owned(),
            json!({
                "v": 2,
                "token_hash": sha256_hex(run_token),
                "home_wing": "ti-ledger",
                "max_calls": 3,
                "max_bytes": 10_000,
                "grants": [
                    { "wing": "ti-ledger", "room": null, "access": "write" },
                    { "wing": "architecture", "room": "stack", "access": "read" }
                ]
            })
            .to_string(),
        );
    }
    let upstream = Arc::new(MockUpstream {
        fail_tools_list_count: AtomicUsize::new(1),
        ..MockUpstream::default()
    });
    let cfg = Config {
        admin_token: "adm".to_owned(),
        ..Config::default()
    };
    let state = BrokerState::new(cfg, redis.clone(), upstream);
    let auth = format!("Bearer run-fan1:{run_token}");

    // First tools/list sees upstream error -> returns 502 and does NOT poison the cache.
    assert_eq!(
        state
            .handle_admin(&req("GET", "/admin/tools", Some("Bearer adm"), None))
            .status,
        502
    );
    // Second tools/list succeeds and returns the full inventory.
    let ok_tools = state.handle_admin(&req("GET", "/admin/tools", Some("Bearer adm"), None));
    assert_eq!(ok_tools.status, 200);
    assert_eq!(rpc_body(&ok_tools).get("total"), Some(&json!(4)));

    // Fan-out search across 2 places runs in parallel, merges nearest first, drops leaked hit.
    let search = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "mempalace_search", "arguments": { "query": "tls", "limit": 5 } }
        })),
    ));
    assert_eq!(search.status, 200);
    let text = rpc_body(&search)
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(|c| c.get(0))
        .and_then(|b| b.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let payload: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let hits = payload
        .get("results")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(hits.len(), 2);
    assert_eq!(
        hits.first().and_then(|h| h.get("text")),
        Some(&json!("hit-architecture-stack"))
    );
    // Fan-out billed 2 calls.
    assert_eq!(
        redis.usage("fan1").ok(),
        Some((2, redis.usage("fan1").map_or(0, |u| u.1)))
    );

    // Another 2-place fan-out would exceed max_calls (2 + 2 > 3) -> refused with -32004.
    let over_cap = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "mempalace_search", "arguments": { "query": "tls" } }
        })),
    ));
    assert_eq!(
        rpc_body(&over_cap).get("error").and_then(|e| e.get("code")),
        Some(&json!(-32004))
    );

    // Single-place search takes 1 call (2 + 1 == 3), succeeding.
    let last_ok = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "mempalace_search", "arguments": { "query": "tls", "wing": "ti-ledger" } }
        })),
    ));
    assert!(rpc_body(&last_ok).get("error").is_none());

    // Next call hits per-run call cap -> -32003.
    let capped = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "mempalace_search", "arguments": { "query": "tls", "wing": "ti-ledger" } }
        })),
    ));
    assert_eq!(
        rpc_body(&capped).get("error").and_then(|e| e.get("code")),
        Some(&json!(-32003))
    );
}

#[test]
fn http_framing_security_url_validation_and_sse_parsing() {
    // Valid chunked request.
    let raw_chunked = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
    let parsed = read_http_request(Cursor::new(raw_chunked)).ok().flatten();
    assert_eq!(
        parsed.as_ref().map(|r| r.body.as_slice()),
        Some(b"{}".as_slice())
    );

    // Request smuggling: Transfer-Encoding + Content-Length rejected with 400.
    let smuggle =
        b"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n";
    assert_eq!(
        read_http_request(Cursor::new(smuggle))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );

    // Duplicate Content-Length rejected with 400.
    let dup_cl = b"POST /mcp HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
    assert_eq!(
        read_http_request(Cursor::new(dup_cl)).err().map(|(s, _)| s),
        Some(400)
    );

    // Duplicate Authorization rejected with 400.
    let dup_auth =
        b"POST /mcp HTTP/1.1\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n";
    assert_eq!(
        read_http_request(Cursor::new(dup_auth))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );

    // Too many headers (> MAX_HEADERS) rejected with 431 instead of framing desync.
    let mut too_many = String::from("GET /healthz HTTP/1.1\r\n");
    for i in 0..=MAX_HEADERS {
        let _ = write!(too_many, "X-H-{i}: v\r\n");
    }
    too_many.push_str("\r\n");
    assert_eq!(
        read_http_request(Cursor::new(too_many.as_bytes()))
            .err()
            .map(|(s, _)| s),
        Some(431)
    );

    // Malformed chunk terminator rejected with 400.
    let bad_chunk = b"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}XX0\r\n\r\n";
    assert_eq!(
        read_http_request(Cursor::new(bad_chunk))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );

    // Pretty-printed multi-line JSON and both SSE `data:` variants parse cleanly.
    let pretty = "{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 7,\n  \"result\": {\"ok\": true}\n}";
    assert_eq!(
        parse_mcp_response_text(pretty)
            .ok()
            .and_then(|v| v.get("id").cloned()),
        Some(json!(7))
    );
    let sse_compact = "event: message\ndata:{\"jsonrpc\":\"2.0\",\"id\":8,\"result\":{}}\n\n";
    assert_eq!(
        parse_mcp_response_text(sse_compact)
            .ok()
            .and_then(|v| v.get("id").cloned()),
        Some(json!(8))
    );

    // IPv6 host header formatting & header injection rejection.
    let v6 = ParsedHttpUrl::parse("http://[::1]:8765/mcp").ok();
    assert_eq!(
        v6.as_ref().map(ParsedHttpUrl::host_header).as_deref(),
        Some("[::1]:8765")
    );
    assert!(ParsedHttpUrl::parse("http://mempalace:8765/mcp\r\nX-Inject: 1").is_err());
    assert!(
        HttpUpstreamClient::new(
            "http://mempalace:8765/mcp",
            "tok\r\nX-Evil: 1".to_owned(),
            Duration::from_secs(5),
        )
        .is_err()
    );
}

#[test]
fn redis_resp2_mget_usage_and_stale_connection_retry() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let commands_seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&commands_seen);

    let server = std::thread::spawn(move || {
        // Conn 1: serves GET (policy) and MGET (usage), then closes so the next pooled call hits EOF.
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream);
            for _ in 0..2 {
                if let Some(cmd) = read_resp_cmd(&mut reader) {
                    let head = cmd.first().cloned().unwrap_or_default();
                    if let Ok(mut g) = seen_bg.lock() {
                        g.push(head.clone());
                    }
                    let reply: &[u8] = if head == "GET" {
                        b"$13\r\n{\"v\":2,\"g\":1}\r\n"
                    } else {
                        b"*2\r\n$2\r\n12\r\n$4\r\n4096\r\n"
                    };
                    let _ = reader.get_mut().write_all(reply);
                    let _ = reader.get_mut().flush();
                }
            }
            // Drop conn 1 to simulate Redis closing an idle pooled socket.
        }
        // Conn 2: receives the retried record_event pipeline
        // (6 commands: XADD, EXPIRE stream, INCRBY counter, EXPIRE counter, INCRBY bytes, EXPIRE bytes).
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream);
            for _ in 0..6 {
                if let Some(cmd) = read_resp_cmd(&mut reader) {
                    let head = cmd.first().cloned().unwrap_or_default();
                    if let Ok(mut g) = seen_bg.lock() {
                        g.push(head);
                    }
                    let _ = reader.get_mut().write_all(b":1\r\n");
                }
            }
            let _ = reader.get_mut().flush();
        }
        // Conn 3: oversized policy blob (> MAX_POLICY_BLOB_BYTES) must be rejected.
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream);
            if read_resp_cmd(&mut reader).is_some() {
                let oversized = MAX_POLICY_BLOB_BYTES.saturating_add(1);
                let _ = write!(reader.get_mut(), "${oversized}\r\n");
                let _ = reader.get_mut().flush();
            }
        }
    });

    let Ok(client) = RespClient::new(&format!("redis://127.0.0.1:{port}/0")) else {
        return;
    };
    let pol = client.get_policy("r1").ok().flatten();
    assert_eq!(pol.as_deref(), Some("{\"v\":2,\"g\":1}"));
    // Single-RTT MGET returns both counters.
    assert_eq!(client.usage("r1").ok(), Some((12, 4096)));
    // Conn 1 is now closed by server; record_event must retry on Conn 2 cleanly.
    client.record_event("r1", "allowed", "mempalace_search", "ok", 128, 1);
    // Oversized policy blob is rejected by MAX_POLICY_BLOB_BYTES cap.
    assert!(client.get_policy("huge").is_err());

    let _ = server.join();
    let seen = commands_seen.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(
        seen,
        vec![
            "GET", "MGET", "XADD", "EXPIRE", "INCRBY", "EXPIRE", "INCRBY", "EXPIRE"
        ]
    );
}

fn read_resp_cmd<R: BufRead>(reader: &mut R) -> Option<Vec<String>> {
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let count: usize = line.trim().strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        line.clear();
        reader.read_line(&mut line).ok()?;
        let len: usize = line.trim().strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).ok()?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).ok()?;
        args.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Some(args)
}

#[test]
fn parses_sse_and_runs_loopback_healthcheck() {
    let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
    let parsed = parse_mcp_response_text(sse).unwrap_or(Value::Null);
    assert_eq!(parsed.get("id"), Some(&json!(1)));

    let state = Arc::new(BrokerState::new(
        Config::default(),
        Arc::new(MockRedis::default()),
        Arc::new(MockUpstream::default()),
    ));
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((stream, _)) = listener.accept() {
                serve_connection(stream, &st, false);
            }
        }
    });
    let tmp_resolv = std::env::temp_dir().join("graymatter_test_resolv.conf");
    let _ = std::fs::write(&tmp_resolv, "nameserver 1.1.1.1\n");
    assert!(run_healthcheck(port, &tmp_resolv).is_ok());

    let _ = std::fs::write(&tmp_resolv, "# NO EXTERNAL NAMESERVERS\n");
    assert!(run_healthcheck(port, &tmp_resolv).is_err());

    let _ = std::fs::remove_file(&tmp_resolv);
    let _ = handle.join();
}

#[test]
#[allow(clippy::too_many_lines)]
fn security_hardening_toctou_caps_fail_closed_debug_and_http_strictness() {
    // Medium #4: Concurrent burst cannot bypass max_calls, fail-closed usage, and write byte cap.
    let run_token = "tok-burst";
    let redis = Arc::new(MockRedis::default());
    if let Ok(mut p) = redis.policies.lock() {
        p.insert(
            "burst1".to_owned(),
            json!({
                "v": 2,
                "token_hash": sha256_hex(run_token),
                "home_wing": "ti-ledger",
                "max_calls": 2,
                "max_bytes": 512,
                "grants": [{ "wing": "ti-ledger", "room": null, "access": "write" }]
            })
            .to_string(),
        );
    }
    let upstream = Arc::new(MockUpstream {
        call_delay_ms: 40,
        ..MockUpstream::default()
    });
    let state = Arc::new(BrokerState::new(
        Config::default(),
        redis.clone(),
        upstream.clone(),
    ));
    let auth = format!("Bearer run-burst1:{run_token}");

    // Write payload larger than max_bytes is refused before hitting upstream.
    let big_write = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "mempalace_add_drawer",
                "arguments": { "room": "notes", "content": "A".repeat(1024) }
            }
        })),
    ));
    assert_eq!(
        rpc_body(&big_write)
            .get("error")
            .and_then(|e| e.get("code")),
        Some(&json!(-32003))
    );
    assert_eq!(upstream.calls.lock().map(|c| c.len()).unwrap_or(99), 0);

    // Fail-closed usage: Redis error on a capped run refuses with -32603.
    redis.fail_usage.store(true, Ordering::SeqCst);
    let fail_closed = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "mempalace_search", "arguments": { "query": "x", "wing": "ti-ledger" } }
        })),
    ));
    assert_eq!(
        rpc_body(&fail_closed)
            .get("error")
            .and_then(|e| e.get("code")),
        Some(&json!(-32603))
    );
    redis.fail_usage.store(false, Ordering::SeqCst);

    // 8 concurrent threads race against max_calls = 2 -> at most 2 upstream calls succeed.
    let mut handles = Vec::new();
    for i in 0..8 {
        let st = Arc::clone(&state);
        let a = auth.clone();
        handles.push(std::thread::spawn(move || {
            let resp = st.handle_agent(&req(
                "POST",
                "/mcp",
                Some(&a),
                Some(json!({
                    "jsonrpc": "2.0", "id": i, "method": "tools/call",
                    "params": { "name": "mempalace_search", "arguments": { "query": "x", "wing": "ti-ledger" } }
                })),
            ));
            rpc_body(&resp).get("error").is_none()
        }));
    }
    let allowed_count = handles
        .into_iter()
        .filter_map(|h| h.join().ok())
        .filter(|&ok| ok)
        .count();
    assert_eq!(allowed_count, 2);
    assert_eq!(upstream.calls.lock().map(|c| c.len()).unwrap_or(0), 2);

    // Medium #8: Debug impls redact secrets, and parse_mcp_response_text does not echo raw body.
    let cfg = Config {
        redis_url: "redis://user:super-secret-redis-pw@redis:6379/0".to_owned(),
        upstream_token: "super-secret-upstream-tok".to_owned(),
        admin_token: "super-secret-admin-tok".to_owned(),
        ..Config::default()
    };
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("super-secret-redis-pw"));
    assert!(!cfg_dbg.contains("super-secret-upstream-tok"));
    assert!(!cfg_dbg.contains("super-secret-admin-tok"));

    let up_client = HttpUpstreamClient::new(
        "http://mempalace:8765/mcp",
        "super-secret-upstream-tok".to_owned(),
        Duration::from_secs(5),
    );
    assert!(!format!("{up_client:?}").contains("super-secret-upstream-tok"));

    let rurl = RedisUrl::parse("redis://:super-secret-redis-pw@redis:6379/0");
    assert!(!format!("{rurl:?}").contains("super-secret-redis-pw"));

    let err_str = parse_mcp_response_text("CONFIDENTIAL_UPSTREAM_BODY_999")
        .err()
        .unwrap_or_default();
    assert!(!err_str.contains("CONFIDENTIAL_UPSTREAM_BODY_999"));

    // Medium #9: Strict HTTP/1.1 anti-smuggling checks.
    // Bare LF without CR rejected.
    let bare_lf = b"GET /healthz HTTP/1.1\nHost: localhost\n\n";
    assert_eq!(
        read_http_request(Cursor::new(bare_lf))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );
    // Space before colon in header name rejected (RFC 9112 §5.1).
    let space_colon = b"POST /mcp HTTP/1.1\r\nContent-Length : 2\r\n\r\n{}";
    assert_eq!(
        read_http_request(Cursor::new(space_colon))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );
    // Leading '+' in Content-Length rejected.
    let plus_cl = b"POST /mcp HTTP/1.1\r\nContent-Length: +2\r\n\r\n{}";
    assert_eq!(
        read_http_request(Cursor::new(plus_cl))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );
    // Leading '+' in chunk size rejected.
    let plus_chunk =
        b"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\n{}\r\n0\r\n\r\n";
    assert_eq!(
        read_http_request(Cursor::new(plus_chunk))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );
    // Control byte in header value rejected.
    let ctrl_val = b"GET /healthz HTTP/1.1\r\nX-Test: a\x01b\r\n\r\n";
    assert_eq!(
        read_http_request(Cursor::new(ctrl_val))
            .err()
            .map(|(s, _)| s),
        Some(400)
    );

    // Low #10: JSON-RPC id validation (reject objects, arrays, booleans, oversized strings).
    let bad_obj_id = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({ "jsonrpc": "2.0", "id": { "nested": 1 }, "method": "ping" })),
    ));
    assert_eq!(
        rpc_body(&bad_obj_id)
            .get("error")
            .and_then(|e| e.get("code")),
        Some(&json!(-32600))
    );
    let long_id = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some(&auth),
        Some(json!({ "jsonrpc": "2.0", "id": "x".repeat(300), "method": "ping" })),
    ));
    assert_eq!(
        rpc_body(&long_id).get("error").and_then(|e| e.get("code")),
        Some(&json!(-32600))
    );

    // Low #13: Security response headers present on serialized HTTP responses.
    let mut wire = Vec::new();
    let _ = write_http_response(&mut wire, &HttpResponse::json(200, &json!({ "ok": true })));
    let wire_str = String::from_utf8_lossy(&wire);
    assert!(wire_str.contains("X-Content-Type-Options: nosniff\r\n"));
    assert!(wire_str.contains("Cache-Control: no-store\r\n"));

    // Low #15: Unknown run_id and active run_id with bad token return identical 401 body.
    let unknown_run = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some("Bearer run-nonexistent:wrong"),
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })),
    ));
    let wrong_tok = state.handle_agent(&req(
        "POST",
        "/mcp",
        Some("Bearer run-burst1:wrong"),
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })),
    ));
    assert_eq!(unknown_run.status, 401);
    assert_eq!(wrong_tok.status, 401);
    assert_eq!(unknown_run.body, wrong_tok.body);
}
