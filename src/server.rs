//! Dual-port MCP agent surface (:8765) and platform governance surface (:8766).

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::{
    Config, LogLevel, MAX_ADMIN_CONNS, MAX_AGENT_CONNS, PROTOCOL_VERSION, log_line,
};
use crate::grants::{
    MemoryPolicy, RANK_WRITE, is_forbidden_tool, is_known_tool, is_read_tool, is_write_tool,
    normalize_policy,
};
use crate::http::{
    DeadlineReader, HttpRequest, HttpResponse, ParsedHttpUrl, post_mcp_json, read_http_request_buf,
    write_http_response,
};
use crate::policy::{
    CallPlan, PolicyViolation, apply_policy, drawer_location_from_result, filter_answer,
    format_place, merge_search, redact_args, require_level, strip_pinned,
};
use crate::redis::RedisStore;

const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);
const WORKER_STACK_BYTES: usize = 512 * 1024;
const MAX_RUN_ID_LEN: usize = 128;
const MAX_RPC_ID_LEN: usize = 256;
const BUSY_RESPONSE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 24\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{\"detail\":\"server busy\"}";

pub trait UpstreamClient: Send + Sync {
    fn call(&self, method: &str, params: &Value, req_id: u64) -> Result<Value, String>;
}

pub struct HttpUpstreamClient {
    url: ParsedHttpUrl,
    token: String,
    timeout: Duration,
}

impl fmt::Debug for HttpUpstreamClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpUpstreamClient")
            .field("url", &self.url)
            .field(
                "token",
                &if self.token.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl HttpUpstreamClient {
    pub fn new(raw_url: &str, token: String, timeout: Duration) -> Result<Self, String> {
        if token.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err("MEMPALACE_MCP_HTTP_TOKEN contains invalid header characters".to_owned());
        }
        let url = ParsedHttpUrl::parse(raw_url)?;
        Ok(Self {
            url,
            token,
            timeout,
        })
    }
}

impl UpstreamClient for HttpUpstreamClient {
    fn call(&self, method: &str, params: &Value, req_id: u64) -> Result<Value, String> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });
        post_mcp_json(&self.url, &self.token, &body, self.timeout)
    }
}

pub struct BrokerState {
    pub config: Config,
    pub redis: Arc<dyn RedisStore>,
    pub upstream: Arc<dyn UpstreamClient>,
    tools_cache: Mutex<Option<Arc<Vec<Value>>>>,
    tools_fetch_lock: Mutex<()>,
    inflight_budget: Mutex<BTreeMap<String, (u64, u64)>>,
}

struct BudgetReservation<'a> {
    map: &'a Mutex<BTreeMap<String, (u64, u64)>>,
    run_id: String,
    calls: u64,
    bytes: u64,
}

impl Drop for BudgetReservation<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock()
            && let Some(entry) = guard.get_mut(&self.run_id)
        {
            entry.0 = entry.0.saturating_sub(self.calls);
            entry.1 = entry.1.saturating_sub(self.bytes);
            if entry.0 == 0 && entry.1 == 0 {
                guard.remove(&self.run_id);
            }
        }
    }
}

impl std::fmt::Debug for BrokerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerState")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn ct_eq_secret(provided: &str, expected: &str) -> bool {
    let a = Sha256::digest(provided.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    bool::from(a.as_slice().ct_eq(b.as_slice()))
}

fn rpc_error(req_id: &Value, code: i64, message: &str) -> HttpResponse {
    HttpResponse::json(
        200,
        &json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": code, "message": message },
        }),
    )
}

fn bearer_token(authorization: Option<&str>) -> Option<&str> {
    let auth = authorization?;
    let (scheme, rest) = auth.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn validate_rpc_id(raw: Option<&Value>) -> Result<Value, ()> {
    match raw {
        None | Some(Value::Null) => Ok(Value::Null),
        Some(Value::Number(n)) => Ok(Value::Number(n.clone())),
        Some(Value::String(s)) if s.len() <= MAX_RPC_ID_LEN => Ok(Value::String(s.clone())),
        Some(_) => Err(()),
    }
}

fn is_valid_run_id(run_id: &str) -> bool {
    !run_id.is_empty()
        && run_id.len() <= MAX_RUN_ID_LEN
        && !run_id
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn audit_upstream_err(err: &str) -> String {
    if let Some(code) = err.strip_prefix("upstream HTTP ") {
        let digits: String = code
            .chars()
            .take_while(char::is_ascii_digit)
            .take(3)
            .collect();
        if !digits.is_empty() {
            return format!("upstream failure: HTTP {digits}");
        }
    }
    if err.contains("timeout") || err.contains("TimedOut") {
        return "upstream failure: timeout".to_owned();
    }
    if err.contains("connect") || err.contains("resolve") {
        return "upstream failure: connect".to_owned();
    }
    if err.contains("unparseable") || err.contains("invalid upstream") {
        return "upstream failure: invalid response".to_owned();
    }
    "upstream failure".to_owned()
}

impl BrokerState {
    #[must_use]
    pub fn new(
        config: Config,
        redis: Arc<dyn RedisStore>,
        upstream: Arc<dyn UpstreamClient>,
    ) -> Self {
        Self {
            config,
            redis,
            upstream,
            tools_cache: Mutex::new(None),
            tools_fetch_lock: Mutex::new(()),
            inflight_budget: Mutex::new(BTreeMap::new()),
        }
    }

    fn inflight_for(&self, run_id: &str) -> (u64, u64) {
        self.inflight_budget
            .lock()
            .ok()
            .and_then(|m| m.get(run_id).copied())
            .unwrap_or((0, 0))
    }

    fn reserve_budget(
        &self,
        run_id: &str,
        policy: &MemoryPolicy,
        redis_usage: (u64, u64),
        requested: (u64, u64),
        is_fanout: bool,
    ) -> Result<BudgetReservation<'_>, (i64, &'static str)> {
        let (redis_calls, redis_bytes) = redis_usage;
        let (req_calls, req_bytes) = requested;
        let Ok(mut guard) = self.inflight_budget.lock() else {
            return Err((-32603, "memory usage metering unavailable"));
        };
        let entry = guard.entry(run_id.to_owned()).or_insert((0, 0));
        let eff_calls = redis_calls.saturating_add(entry.0);
        let eff_bytes = redis_bytes.saturating_add(entry.1);
        if policy.max_calls > 0 && eff_calls >= policy.max_calls {
            if entry.0 == 0 && entry.1 == 0 {
                guard.remove(run_id);
            }
            return Err((-32003, "memory call cap reached for this run"));
        }
        if policy.max_calls > 0 && eff_calls.saturating_add(req_calls) > policy.max_calls {
            if entry.0 == 0 && entry.1 == 0 {
                guard.remove(run_id);
            }
            let msg = if is_fanout {
                "this search would pass the per-run memory call cap; name a wing"
            } else {
                "memory call cap reached for this run"
            };
            let code = if is_fanout { -32004 } else { -32003 };
            return Err((code, msg));
        }
        if policy.max_bytes > 0
            && (eff_bytes >= policy.max_bytes
                || eff_bytes.saturating_add(req_bytes) > policy.max_bytes)
        {
            if entry.0 == 0 && entry.1 == 0 {
                guard.remove(run_id);
            }
            return Err((-32003, "memory byte cap reached for this run"));
        }
        entry.0 = entry.0.saturating_add(req_calls);
        entry.1 = entry.1.saturating_add(req_bytes);
        Ok(BudgetReservation {
            map: &self.inflight_budget,
            run_id: run_id.to_owned(),
            calls: req_calls,
            bytes: req_bytes,
        })
    }

    fn authenticate(
        &self,
        authorization: Option<&str>,
    ) -> Result<(String, MemoryPolicy), HttpResponse> {
        let Some(raw) = bearer_token(authorization) else {
            return Err(HttpResponse::error(401, "missing run credential"));
        };
        let Some((username, token)) = raw.split_once(':') else {
            return Err(HttpResponse::error(401, "malformed run credential"));
        };
        let Some(run_id) = username.strip_prefix("run-") else {
            return Err(HttpResponse::error(401, "malformed run credential"));
        };
        if !is_valid_run_id(run_id) || token.is_empty() {
            return Err(HttpResponse::error(401, "malformed run credential"));
        }

        let blob = match self.redis.get_policy(run_id) {
            Ok(Some(b)) => b,
            Ok(None) => {
                log_line(
                    LogLevel::Debug,
                    &format!("no active memory policy for run {run_id}"),
                );
                return Err(HttpResponse::error(401, "invalid run credential"));
            }
            Err(_) => return Err(HttpResponse::error(503, "policy store unavailable")),
        };
        let Ok(parsed) = serde_json::from_str::<Value>(&blob) else {
            log_line(
                LogLevel::Debug,
                &format!("unparseable memory policy JSON for run {run_id}"),
            );
            return Err(HttpResponse::error(401, "invalid run credential"));
        };
        let Ok(policy) = normalize_policy(&parsed) else {
            log_line(
                LogLevel::Debug,
                &format!("invalid memory policy schema for run {run_id}"),
            );
            return Err(HttpResponse::error(401, "invalid run credential"));
        };

        let provided = sha256_hex(token);
        if !bool::from(provided.as_bytes().ct_eq(policy.token_hash.as_bytes())) {
            return Err(HttpResponse::error(401, "invalid run credential"));
        }
        Ok((run_id.to_owned(), policy))
    }

    fn require_admin(&self, authorization: Option<&str>) -> Result<(), HttpResponse> {
        if self.config.admin_token.is_empty() {
            return Err(HttpResponse::error(503, "admin surface not configured"));
        }
        let Some(tok) = bearer_token(authorization) else {
            return Err(HttpResponse::error(401, "missing admin credential"));
        };
        if !ct_eq_secret(tok, &self.config.admin_token) {
            return Err(HttpResponse::error(401, "invalid admin credential"));
        }
        Ok(())
    }

    fn upstream_tools(&self) -> Result<Arc<Vec<Value>>, String> {
        if let Ok(guard) = self.tools_cache.lock()
            && let Some(cached) = guard.as_ref()
        {
            return Ok(Arc::clone(cached));
        }

        // Serialize cold-start fetches so concurrent requests do not stampede upstream.
        let _fetch_guard = self.tools_fetch_lock.lock();
        if let Ok(guard) = self.tools_cache.lock()
            && let Some(cached) = guard.as_ref()
        {
            return Ok(Arc::clone(cached));
        }

        let resp = self.upstream.call("tools/list", &json!({}), 1)?;
        if let Some(err_val) = resp.get("error").filter(|v| !v.is_null()) {
            return Err(format!("upstream tools/list error: {err_val}"));
        }
        let Some(tools_arr) = resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array)
        else {
            return Err("upstream tools/list response missing result.tools array".to_owned());
        };
        let tools = Arc::new(tools_arr.clone());
        let mut unknown: Vec<String> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .filter(|name| !is_known_tool(name))
            .map(str::to_owned)
            .collect();
        if !unknown.is_empty() {
            unknown.sort();
            log_line(
                LogLevel::Warn,
                &format!(
                    "MemPalace exposes {} unclassified tool(s); NOT reachable by agents: {}",
                    unknown.len(),
                    unknown.join(", ")
                ),
            );
        }
        // Only cache non-empty inventories so a warming-up upstream cannot poison the cache.
        if !tools.is_empty()
            && let Ok(mut guard) = self.tools_cache.lock()
        {
            *guard = Some(Arc::clone(&tools));
        }
        Ok(tools)
    }

    fn drawer_location(
        &self,
        drawer_id: &str,
    ) -> Result<(String, Option<String>), PolicyViolation> {
        let res = self
            .upstream
            .call(
                "tools/call",
                &json!({ "name": "mempalace_get_drawer", "arguments": { "drawer_id": drawer_id } }),
                1,
            )
            .map_err(|err| {
                log_line(
                    LogLevel::Warn,
                    &format!("location lookup failed for {drawer_id}: {err}"),
                );
                PolicyViolation("could not verify where this drawer is filed".to_owned())
            })?;
        drawer_location_from_result(&res).ok_or_else(|| {
            PolicyViolation("drawer not found, or its wing could not be determined".to_owned())
        })
    }

    fn run_prechecks(&self, plan: &CallPlan, policy: &MemoryPolicy) -> Result<(), PolicyViolation> {
        for (drawer_id, need) in &plan.prechecks {
            let (wing, room) = self.drawer_location(drawer_id)?;
            if policy.level(Some(&wing), room.as_deref()) < *need {
                let verb = if *need > RANK_WRITE { "change" } else { "read" };
                log_line(
                    LogLevel::Debug,
                    &format!(
                        "precheck refused {drawer_id} in {} (need rank {need})",
                        format_place(Some(&wing), room.as_deref())
                    ),
                );
                return Err(PolicyViolation(format!(
                    "drawer is outside this run's memory role; may not {verb} it"
                )));
            }
            if let Some((dest_w, dest_r)) = &plan.destination {
                let dw = dest_w.as_deref().unwrap_or(&wing);
                let dr = dest_r.as_deref().or(room.as_deref());
                require_level(policy, Some(dw), dr, RANK_WRITE, "re-file into")?;
            }
        }
        for (drawer_id, wing, room) in &plan.located {
            let actual = self.drawer_location(drawer_id)?;
            if actual.0 != *wing || actual.1.as_deref() != Some(room.as_str()) {
                return Err(PolicyViolation(format!(
                    "drawer {drawer_id} is not filed in {}",
                    format_place(Some(wing), Some(room))
                )));
            }
        }
        Ok(())
    }

    fn execute_upstream_calls(
        &self,
        tool: &str,
        calls: Vec<Map<String, Value>>,
    ) -> Result<Vec<Value>, String> {
        if calls.len() <= 1 {
            let mut results = Vec::with_capacity(calls.len());
            for call_args in calls {
                results.push(self.upstream.call(
                    "tools/call",
                    &json!({ "name": tool, "arguments": Value::Object(call_args) }),
                    1,
                )?);
            }
            return Ok(results);
        }

        // Execute multi-place search fan-out in parallel while preserving result order.
        let upstream = &self.upstream;
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(calls.len());
            for call_args in calls {
                handles.push(scope.spawn(move || {
                    upstream.call(
                        "tools/call",
                        &json!({ "name": tool, "arguments": Value::Object(call_args) }),
                        1,
                    )
                }));
            }
            let mut results = Vec::with_capacity(handles.len());
            for handle in handles {
                let res = handle
                    .join()
                    .map_err(|_| "upstream fan-out worker failed".to_owned())??;
                results.push(res);
            }
            Ok(results)
        })
    }

    pub fn handle_agent(&self, req: &HttpRequest) -> HttpResponse {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/healthz") => HttpResponse::json(200, &json!({ "status": "ok" })),
            (_, "/healthz") => HttpResponse::method_not_allowed("GET"),
            ("POST", "/mcp") => self.handle_mcp(req),
            (_, "/mcp") => HttpResponse::method_not_allowed("POST"),
            _ => HttpResponse::error(404, "not found"),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn handle_mcp(&self, req: &HttpRequest) -> HttpResponse {
        let (run_id, policy) = match self.authenticate(req.header("authorization")) {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };
        let payload: Value = match serde_json::from_slice::<Value>(&req.body) {
            Ok(v) if v.is_object() => v,
            _ => return rpc_error(&Value::Null, -32700, "parse error"),
        };
        let Ok(req_id) = validate_rpc_id(payload.get("id")) else {
            return rpc_error(&Value::Null, -32600, "invalid request id");
        };
        let method = payload.get("method").and_then(Value::as_str).unwrap_or("");
        let params = payload.get("params").and_then(Value::as_object);

        if req_id.is_null() && method.starts_with("notifications/") {
            return HttpResponse::empty(202);
        }

        if method == "initialize" {
            return HttpResponse::json(
                200,
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "graymatter", "version": "1" }
                    }
                }),
            );
        }

        if method == "ping" {
            return HttpResponse::json(
                200,
                &json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
            );
        }

        if method == "tools/list" {
            let tools = match self.upstream_tools() {
                Ok(t) => t,
                Err(err) => {
                    log_line(
                        LogLevel::Warn,
                        &format!("upstream tools/list failed: {err}"),
                    );
                    return rpc_error(&req_id, -32603, "memory unavailable");
                }
            };
            let visible: Vec<Value> = tools
                .iter()
                .filter(|t| {
                    t.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| policy.allows_tool(name))
                })
                .map(|t| {
                    let mut obj = t.as_object().cloned().unwrap_or_default();
                    let schema = obj.get("inputSchema").cloned().unwrap_or(Value::Null);
                    obj.insert("inputSchema".to_owned(), strip_pinned(&schema));
                    Value::Object(obj)
                })
                .collect();
            return HttpResponse::json(
                200,
                &json!({ "jsonrpc": "2.0", "id": req_id, "result": { "tools": visible } }),
            );
        }

        if method != "tools/call" {
            return rpc_error(&req_id, -32601, &format!("method '{method}' not supported"));
        }

        let tool = params
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let args = match params.and_then(|p| p.get("arguments")) {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(obj)) => obj.clone(),
            Some(_) => return rpc_error(&req_id, -32602, "invalid arguments: must be an object"),
        };

        let (calls, used) = match self.redis.usage(&run_id) {
            Ok(pair) => pair,
            Err(err) => {
                if policy.max_calls > 0 || policy.max_bytes > 0 {
                    log_line(
                        LogLevel::Warn,
                        &format!("redis usage check failed for capped run {run_id}: {err}"),
                    );
                    return rpc_error(&req_id, -32603, "memory usage metering unavailable");
                }
                (0, 0)
            }
        };
        let (inflight_calls, inflight_bytes) = self.inflight_for(&run_id);
        if policy.max_calls > 0 && calls.saturating_add(inflight_calls) >= policy.max_calls {
            self.redis.record_event(
                &run_id,
                "refused",
                tool,
                "per-run memory call cap reached",
                0,
                1,
            );
            return rpc_error(&req_id, -32003, "memory call cap reached for this run");
        }
        if policy.max_bytes > 0 && used.saturating_add(inflight_bytes) >= policy.max_bytes {
            self.redis.record_event(
                &run_id,
                "refused",
                tool,
                "per-run memory byte cap reached",
                0,
                1,
            );
            return rpc_error(&req_id, -32003, "memory byte cap reached for this run");
        }

        let plan = match apply_policy(tool, &args, &policy) {
            Ok(p) => p,
            Err(err) => {
                self.redis
                    .record_event(&run_id, "refused", tool, &err.0, 0, 1);
                return rpc_error(&req_id, -32004, &err.0);
            }
        };

        let req_calls = plan
            .fanout
            .as_ref()
            .map_or(1, |fan| u64::try_from(fan.len()).unwrap_or(u64::MAX));
        let write_bytes = if is_write_tool(tool) {
            u64::try_from(serde_json::to_vec(&plan.args).map_or(0, |b| b.len())).unwrap_or(0)
        } else {
            0
        };
        let _budget_guard = match self.reserve_budget(
            &run_id,
            &policy,
            (calls, used),
            (req_calls, write_bytes),
            plan.fanout.is_some(),
        ) {
            Ok(g) => g,
            Err((code, msg)) => {
                self.redis.record_event(&run_id, "refused", tool, msg, 0, 1);
                return rpc_error(&req_id, code, msg);
            }
        };

        if let Err(err) = self.run_prechecks(&plan, &policy) {
            self.redis
                .record_event(&run_id, "refused", tool, &err.0, 0, 1);
            return rpc_error(&req_id, -32004, &err.0);
        }

        let calls_out: Vec<Map<String, Value>> = match &plan.fanout {
            Some(f) => f.clone(),
            None => vec![plan.args.clone()],
        };
        let mut redacted_calls = Vec::with_capacity(calls_out.len());
        let mut redacted = false;
        for call_args in &calls_out {
            let (scrubbed, changed) = redact_args(call_args);
            redacted = redacted || changed;
            redacted_calls.push(scrubbed);
        }

        let mut detail = if plan.notes.is_empty() {
            "ok".to_owned()
        } else {
            plan.notes.join("; ")
        };
        if let Some(fan) = &plan.fanout {
            let _ = write!(detail, "; searched {} places the role reads", fan.len());
        }
        if redacted {
            detail.push_str("; credential-shaped content redacted before storage");
        }

        let results = match self.execute_upstream_calls(tool, redacted_calls) {
            Ok(r) => r,
            Err(err) => {
                log_line(
                    LogLevel::Warn,
                    &format!("upstream tools/call {tool} failed: {err}"),
                );
                let audit_detail = audit_upstream_err(&err);
                self.redis
                    .record_event(&run_id, "error", tool, &audit_detail, 0, 1);
                return rpc_error(&req_id, -32603, "memory backend error");
            }
        };

        let num_calls = u64::try_from(results.len()).unwrap_or(1);
        let merged_or_single = if plan.fanout.is_some() {
            let limit = plan
                .args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n > 0)
                .unwrap_or(5);
            merge_search(&results, limit)
        } else {
            results
                .into_iter()
                .next()
                .ok_or_else(|| PolicyViolation("empty upstream result".to_owned()))
        };

        let final_result = match merged_or_single.and_then(|res| match plan.post {
            Some(post) => filter_answer(post, &res, &policy, &plan.args),
            None => Ok(res),
        }) {
            Ok(res) => res,
            Err(err) => {
                self.redis
                    .record_event(&run_id, "refused", tool, &err.0, 0, num_calls);
                return rpc_error(&req_id, -32004, &err.0);
            }
        };

        let result_obj = final_result
            .get("result")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let body_len =
            u64::try_from(serde_json::to_vec(&result_obj).map_or(0, |b| b.len())).unwrap_or(0);
        let metered_bytes = body_len.saturating_add(write_bytes);
        self.redis
            .record_event(&run_id, "allowed", tool, &detail, metered_bytes, num_calls);

        HttpResponse::json(
            200,
            &json!({ "jsonrpc": "2.0", "id": req_id, "result": result_obj }),
        )
    }

    pub fn handle_admin(&self, req: &HttpRequest) -> HttpResponse {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/healthz") => HttpResponse::json(200, &json!({ "status": "ok" })),
            ("POST", "/admin/call") => self.handle_admin_call(req),
            (_, "/admin/call") => HttpResponse::method_not_allowed("POST"),
            ("GET", "/admin/tools") => self.handle_admin_tools(req),
            (_, "/healthz" | "/admin/tools") => HttpResponse::method_not_allowed("GET"),
            _ => HttpResponse::error(404, "not found"),
        }
    }

    fn handle_admin_call(&self, req: &HttpRequest) -> HttpResponse {
        if let Err(resp) = self.require_admin(req.header("authorization")) {
            return resp;
        }
        let payload: Value = match serde_json::from_slice::<Value>(&req.body) {
            Ok(v) if v.is_object() => v,
            _ => return HttpResponse::error(400, "body must be a JSON object"),
        };
        let tool = payload.get("name").and_then(Value::as_str).unwrap_or("");
        if is_forbidden_tool(tool) || !is_known_tool(tool) {
            return HttpResponse::error(400, &format!("tool '{tool}' is not available"));
        }
        let raw_args = match payload.get("arguments") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(obj)) => obj.clone(),
            Some(_) => return HttpResponse::error(400, "arguments must be a JSON object"),
        };
        let (scrubbed, _) = redact_args(&raw_args);
        let result = match self.upstream.call(
            "tools/call",
            &json!({ "name": tool, "arguments": Value::Object(scrubbed) }),
            1,
        ) {
            Ok(r) => r,
            Err(err) => {
                log_line(
                    LogLevel::Warn,
                    &format!("admin tools/call {tool} failed: {err}"),
                );
                return HttpResponse::error(502, "memory backend error");
            }
        };
        if let Some(err_val) = result.get("error").filter(|v| !v.is_null()) {
            return HttpResponse::error(400, &err_val.to_string());
        }
        HttpResponse::json(200, result.get("result").unwrap_or(&json!({})))
    }

    fn handle_admin_tools(&self, req: &HttpRequest) -> HttpResponse {
        if let Err(resp) = self.require_admin(req.header("authorization")) {
            return resp;
        }
        let tools = match self.upstream_tools() {
            Ok(t) => t,
            Err(err) => {
                log_line(LogLevel::Warn, &format!("admin tools/list failed: {err}"));
                return HttpResponse::error(502, "memory backend error");
            }
        };
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        let read: Vec<&str> = names.iter().copied().filter(|n| is_read_tool(n)).collect();
        let write: Vec<&str> = names.iter().copied().filter(|n| is_write_tool(n)).collect();
        let forbidden: Vec<&str> = names
            .iter()
            .copied()
            .filter(|n| is_forbidden_tool(n))
            .collect();
        let mut unclassified: Vec<&str> = names
            .iter()
            .copied()
            .filter(|n| !is_known_tool(n))
            .collect();
        unclassified.sort_unstable();

        HttpResponse::json(
            200,
            &json!({
                "read": read,
                "write": write,
                "forbidden": forbidden,
                "unclassified": unclassified,
                "total": names.len(),
            }),
        )
    }
}

struct ActiveConnGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_slot(active: &Arc<AtomicUsize>, max: usize) -> Option<ActiveConnGuard> {
    let mut current = active.load(Ordering::Acquire);
    loop {
        if current >= max {
            return None;
        }
        match active.compare_exchange_weak(
            current,
            current.saturating_add(1),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(ActiveConnGuard {
                    active: Arc::clone(active),
                });
            }
            Err(actual) => current = actual,
        }
    }
}

pub fn serve_connection(mut stream: TcpStream, state: &BrokerState, admin: bool) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
    let req_result = {
        let deadline_reader = DeadlineReader::new(&mut stream, CLIENT_IO_TIMEOUT);
        let mut reader = BufReader::new(deadline_reader);
        read_http_request_buf(&mut reader)
    };
    let resp = match req_result {
        Ok(Some(req)) => {
            if admin {
                state.handle_admin(&req)
            } else {
                state.handle_agent(&req)
            }
        }
        Ok(None) => return,
        Err((status, msg)) => HttpResponse::error(status, &msg),
    };
    let _ = write_http_response(&mut stream, &resp);
}

pub fn run_listener_bound(
    listener: &TcpListener,
    state: &Arc<BrokerState>,
    admin: bool,
) -> std::io::Result<()> {
    let max_conns = if admin {
        MAX_ADMIN_CONNS
    } else {
        MAX_AGENT_CONNS
    };
    let active = Arc::new(AtomicUsize::new(0));
    let thread_prefix = if admin { "gm-admin" } else { "gm-agent" };

    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                let Some(guard) = try_acquire_slot(&active, max_conns) else {
                    log_line(
                        LogLevel::Warn,
                        &format!(
                            "{thread_prefix} concurrency limit ({max_conns}) reached; rejecting connection"
                        ),
                    );
                    // Non-blocking write so a slow/zero-window client can never stall the accept thread.
                    let _ = stream.set_nonblocking(true);
                    let _ = stream.write(BUSY_RESPONSE);
                    continue;
                };
                let st = Arc::clone(state);
                let spawn_res = std::thread::Builder::new()
                    .name(thread_prefix.to_owned())
                    .stack_size(WORKER_STACK_BYTES)
                    .spawn(move || {
                        let _guard = guard;
                        serve_connection(stream, &st, admin);
                    });
                if let Err(err) = spawn_res {
                    log_line(LogLevel::Warn, &format!("worker spawn failed: {err}"));
                }
            }
            Err(err) => log_line(LogLevel::Warn, &format!("accept error: {err}")),
        }
    }
    Ok(())
}

pub fn run_listener(
    addr: SocketAddr,
    state: &Arc<BrokerState>,
    admin: bool,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    run_listener_bound(&listener, state, admin)
}
