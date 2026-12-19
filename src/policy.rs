//! Pure MCP call policy rewriting, identity pinning, redaction (via `eclipse`),
//! search fan-out merging, and fail-closed answer filtering.

use std::borrow::Cow;
use std::fmt;

use eclipse::{REDACTED, redact_patterns_cow};
use serde_json::{Map, Value, json};

use crate::config::SEARCH_FANOUT_CAP;
use crate::grants::{
    DIARY_ROOM, MemoryPolicy, RANK_MANAGE, RANK_READ, RANK_WRITE, is_forbidden_tool, is_known_tool,
    is_write_tool,
};

pub const IDENTITY_ARGS: &[&str] = &["added_by", "agent_name", "source_closet"];
pub const CONTENT_ARGS: &[&str] = &[
    "content",
    "entry",
    "object",
    "old_object",
    "new_object",
    "subject",
    "predicate",
    "label",
    "topic",
    "description",
    "summary",
    "title",
];
const MAX_REDACT_DEPTH: u8 = 32;

#[must_use]
pub fn drawer_id_arg(tool: &str) -> Option<&'static str> {
    match tool {
        "mempalace_delete_drawer" | "mempalace_update_drawer" | "mempalace_get_drawer" => {
            Some("drawer_id")
        }
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyViolation(pub String);

impl fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PolicyViolation {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostFilter {
    Search,
    ListDrawers,
    GetDrawer,
    ListRooms,
}

#[derive(Debug, Clone)]
pub struct CallPlan {
    pub args: Map<String, Value>,
    pub notes: Vec<String>,
    pub fanout: Option<Vec<Map<String, Value>>>,
    pub prechecks: Vec<(String, u8)>,
    pub destination: Option<(Option<String>, Option<String>)>,
    pub located: Vec<(String, String, String)>,
    pub post: Option<PostFilter>,
}

/// Scrubs credential-shaped strings in content fields, nested `items`, and nested `diary`.
#[must_use]
pub fn redact_args(args: &Map<String, Value>) -> (Map<String, Value>, bool) {
    redact_args_depth(args, 0)
}

fn redact_args_depth(args: &Map<String, Value>, depth: u8) -> (Map<String, Value>, bool) {
    if depth >= MAX_REDACT_DEPTH {
        let mut scrubbed = Map::with_capacity(args.len());
        for key in args.keys() {
            scrubbed.insert(key.clone(), Value::String(REDACTED.to_owned()));
        }
        return (scrubbed, !args.is_empty());
    }
    let next_depth = depth.saturating_add(1);
    let mut changed = false;
    let mut out = Map::with_capacity(args.len());
    for (key, value) in args {
        if CONTENT_ARGS.contains(&key.as_str())
            && let Some(s) = value.as_str()
        {
            match redact_patterns_cow(s) {
                Cow::Borrowed(_) => {
                    out.insert(key.clone(), value.clone());
                }
                Cow::Owned(scrubbed) => {
                    changed = true;
                    out.insert(key.clone(), Value::String(scrubbed));
                }
            }
        } else if key == "items"
            && let Some(items) = value.as_array()
        {
            let mut new_items = Vec::with_capacity(items.len());
            for item in items {
                if let Some(obj) = item.as_object() {
                    let (scrubbed, item_changed) = redact_args_depth(obj, next_depth);
                    changed = changed || item_changed;
                    new_items.push(Value::Object(scrubbed));
                } else {
                    new_items.push(item.clone());
                }
            }
            out.insert(key.clone(), Value::Array(new_items));
        } else if key == "diary"
            && let Some(obj) = value.as_object()
        {
            let (scrubbed, diary_changed) = redact_args_depth(obj, next_depth);
            changed = changed || diary_changed;
            out.insert(key.clone(), Value::Object(scrubbed));
        } else {
            out.insert(key.clone(), value.clone());
        }
    }
    (out, changed)
}

/// Removes platform-owned identity arguments from an advertised MCP tool inputSchema.
#[must_use]
pub fn strip_pinned(schema: &Value) -> Value {
    let Some(obj) = schema.as_object() else {
        return schema.clone();
    };
    let mut out = obj.clone();
    if let Some(props) = out.get("properties").and_then(Value::as_object) {
        let filtered: Map<String, Value> = props
            .iter()
            .filter(|(k, _)| !IDENTITY_ARGS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        out.insert("properties".to_owned(), Value::Object(filtered));
    }
    if let Some(required) = out.get("required").and_then(Value::as_array) {
        let filtered: Vec<Value> = required
            .iter()
            .filter(|r| r.as_str().is_none_or(|s| !IDENTITY_ARGS.contains(&s)))
            .cloned()
            .collect();
        out.insert("required".to_owned(), Value::Array(filtered));
    }
    Value::Object(out)
}

/// Parses `drawer_{wing}_{room}_{hash}` returning `wing`.
#[must_use]
pub fn wing_of_drawer_id(drawer_id: &str) -> Option<&str> {
    let rest = drawer_id.strip_prefix("drawer_")?;
    let (wing, remainder) = rest.split_once('_')?;
    if wing.is_empty() || remainder.is_empty() {
        None
    } else {
        Some(wing)
    }
}

#[must_use]
pub fn format_place(wing: Option<&str>, room: Option<&str>) -> String {
    let w = wing.unwrap_or("None");
    if let Some(r) = room.filter(|s| !s.is_empty()) {
        format!("{w}/{r}")
    } else {
        w.to_owned()
    }
}

pub fn require_level(
    policy: &MemoryPolicy,
    wing: Option<&str>,
    room: Option<&str>,
    need: u8,
    verb: &str,
) -> Result<(), PolicyViolation> {
    if policy.level(wing, room) < need {
        return Err(PolicyViolation(format!(
            "this run's memory role may not {verb} {}",
            format_place(wing, room)
        )));
    }
    Ok(())
}

fn opt_non_empty_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, PolicyViolation> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(PolicyViolation(format!(
            "argument '{key}' must be a string"
        ))),
    }
}

fn non_empty_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn is_truthy_json(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn object_place(obj: &Map<String, Value>) -> (Option<&str>, Option<&str>) {
    let meta = obj.get("metadata").and_then(Value::as_object);
    let wing = non_empty_str(obj, "wing").or_else(|| meta.and_then(|m| non_empty_str(m, "wing")));
    let room = non_empty_str(obj, "room").or_else(|| meta.and_then(|m| non_empty_str(m, "room")));
    (wing, room)
}

#[allow(clippy::too_many_lines)]
pub fn apply_policy(
    tool: &str,
    raw_args: &Map<String, Value>,
    policy: &MemoryPolicy,
) -> Result<CallPlan, PolicyViolation> {
    if is_forbidden_tool(tool) {
        return Err(PolicyViolation(format!(
            "tool '{tool}' is never available to agents"
        )));
    }
    if !is_known_tool(tool) {
        return Err(PolicyViolation(format!(
            "tool '{tool}' is not in the platform inventory"
        )));
    }
    if !policy.allows_tool(tool) {
        return Err(PolicyViolation(format!(
            "tool '{tool}' is outside this run's memory role"
        )));
    }

    let mut args = raw_args.clone();
    let mut plan = CallPlan {
        args: Map::new(),
        notes: Vec::new(),
        fanout: None,
        prechecks: Vec::new(),
        destination: None,
        located: Vec::new(),
        post: None,
    };

    let home = policy.home_wing.as_str();
    let agent_name = policy.agent_name.as_str();
    let added_by = policy.added_by.as_str();
    let universal = policy.universal_read();

    if is_write_tool(tool) {
        for &key in IDENTITY_ARGS {
            if args.remove(key).is_some() {
                plan.notes
                    .push(format!("agent supplied pinned argument '{key}'"));
            }
        }
    }

    match tool {
        "mempalace_search" => {
            if universal {
                plan.args = args;
                return Ok(plan);
            }
            let wing = opt_non_empty_str(&args, "wing")?.map(str::to_owned);
            let room = opt_non_empty_str(&args, "room")?.map(str::to_owned);
            if let (Some(w), Some(r)) = (wing.as_deref(), room.as_deref()) {
                require_level(policy, Some(w), Some(r), RANK_READ, "read")?;
            } else if let Some(w) = wing.as_deref() {
                if policy.wing_level(Some(w)) < RANK_READ {
                    let rooms: Vec<String> = policy
                        .rooms_in(w)
                        .into_iter()
                        .filter(|r| policy.level(Some(w), Some(r)) >= RANK_READ)
                        .collect();
                    if rooms.is_empty() {
                        return Err(PolicyViolation(format!(
                            "this run's memory role may not read {w}"
                        )));
                    }
                    if rooms.len() > SEARCH_FANOUT_CAP {
                        let sample: Vec<&str> = rooms
                            .iter()
                            .take(SEARCH_FANOUT_CAP)
                            .map(String::as_str)
                            .collect();
                        return Err(PolicyViolation(format!(
                            "this role reads {} rooms in {w}; name a room to search ({}, ...)",
                            rooms.len(),
                            sample.join(", ")
                        )));
                    }
                    let fan: Vec<Map<String, Value>> = rooms
                        .into_iter()
                        .map(|r| {
                            let mut m = args.clone();
                            m.insert("wing".to_owned(), Value::String(w.to_owned()));
                            m.insert("room".to_owned(), Value::String(r));
                            m
                        })
                        .collect();
                    plan.fanout = Some(fan);
                }
            } else {
                if room.is_some() {
                    return Err(PolicyViolation("name the wing that room is in".to_owned()));
                }
                let targets = policy.readable_targets();
                if targets.is_empty() {
                    return Err(PolicyViolation(
                        "this run's memory role reads nothing to search".to_owned(),
                    ));
                }
                if targets.len() > SEARCH_FANOUT_CAP {
                    let sample: Vec<String> = targets
                        .iter()
                        .take(SEARCH_FANOUT_CAP)
                        .map(|(w, r)| format_place(Some(w), r.as_deref()))
                        .collect();
                    return Err(PolicyViolation(format!(
                        "this role reads {} places; name a wing to search ({}, ...)",
                        targets.len(),
                        sample.join(", ")
                    )));
                }
                let fan: Vec<Map<String, Value>> = targets
                    .into_iter()
                    .map(|(w, r)| {
                        let mut m = args.clone();
                        m.insert("wing".to_owned(), Value::String(w));
                        if let Some(rm) = r {
                            m.insert("room".to_owned(), Value::String(rm));
                        }
                        m
                    })
                    .collect();
                plan.fanout = Some(fan);
            }
            plan.post = Some(PostFilter::Search);
            plan.args = args;
            Ok(plan)
        }
        "mempalace_list_drawers" => {
            if universal {
                plan.args = args;
                return Ok(plan);
            }
            let mut wing = opt_non_empty_str(&args, "wing")?.map(str::to_owned);
            let mut room = opt_non_empty_str(&args, "room")?.map(str::to_owned);
            if wing.is_none() {
                let targets = policy.readable_targets();
                if targets.len() != 1 {
                    let places: Vec<String> = targets
                        .iter()
                        .map(|(w, r)| format_place(Some(w), r.as_deref()))
                        .collect();
                    return Err(PolicyViolation(format!(
                        "name a wing to list; this role reads {}",
                        places.join(", ")
                    )));
                }
                if let Some((w, r)) = targets.into_iter().next() {
                    args.insert("wing".to_owned(), Value::String(w.clone()));
                    if let Some(rm) = r.clone() {
                        args.insert("room".to_owned(), Value::String(rm));
                    }
                    wing = Some(w);
                    room = r;
                    plan.notes
                        .push("listing pinned to the one place this role reads".to_owned());
                }
            }
            if let Some(r) = room.as_deref() {
                require_level(policy, wing.as_deref(), Some(r), RANK_READ, "read")?;
            } else if policy.wing_level(wing.as_deref()) < RANK_READ {
                let w = wing.as_deref().unwrap_or("");
                let rooms = policy.rooms_in(w);
                let list = if rooms.is_empty() {
                    "none".to_owned()
                } else {
                    rooms.join(", ")
                };
                return Err(PolicyViolation(format!(
                    "this role reads only some rooms of {w}; name one ({list})"
                )));
            }
            plan.post = Some(PostFilter::ListDrawers);
            plan.args = args;
            Ok(plan)
        }
        "mempalace_get_drawer" => {
            if !universal {
                plan.post = Some(PostFilter::GetDrawer);
            }
            plan.args = args;
            Ok(plan)
        }
        "mempalace_list_rooms" => {
            if universal {
                plan.args = args;
                return Ok(plan);
            }
            let wing = opt_non_empty_str(&args, "wing")?;
            if wing.is_none() || policy.any_level(wing) < RANK_READ {
                return Err(PolicyViolation(
                    "name a wing this role reads to list its rooms".to_owned(),
                ));
            }
            plan.post = Some(PostFilter::ListRooms);
            plan.args = args;
            Ok(plan)
        }
        "mempalace_diary_read" => {
            let w = opt_non_empty_str(&args, "wing")?.unwrap_or(home).to_owned();
            args.insert("wing".to_owned(), Value::String(w.clone()));
            let effective_agent = opt_non_empty_str(&args, "agent_name")?
                .unwrap_or(agent_name)
                .to_owned();
            args.insert("agent_name".to_owned(), Value::String(effective_agent));
            require_level(
                policy,
                Some(&w),
                Some(DIARY_ROOM),
                RANK_READ,
                "read the diary in",
            )?;
            plan.args = args;
            Ok(plan)
        }
        "mempalace_add_drawer" => {
            let w = opt_non_empty_str(&args, "wing")?.unwrap_or(home).to_owned();
            args.insert("wing".to_owned(), Value::String(w.clone()));
            let Some(room) = opt_non_empty_str(&args, "room")?.map(str::to_owned) else {
                return Err(PolicyViolation("add_drawer needs a room".to_owned()));
            };
            require_level(policy, Some(&w), Some(&room), RANK_WRITE, "file into")?;
            args.insert("added_by".to_owned(), Value::String(added_by.to_owned()));
            plan.args = args;
            Ok(plan)
        }
        "mempalace_update_drawer" => {
            let did = drawer_id_arg(tool)
                .and_then(|k| non_empty_str(&args, k))
                .filter(|id| wing_of_drawer_id(id).is_some())
                .ok_or_else(|| PolicyViolation(format!("unparseable drawer id for {tool}")))?
                .to_owned();
            plan.prechecks.push((did, RANK_MANAGE));
            let dest_w = opt_non_empty_str(&args, "wing")?.map(str::to_owned);
            let dest_r = opt_non_empty_str(&args, "room")?.map(str::to_owned);
            if dest_w.is_some() || dest_r.is_some() {
                plan.destination = Some((dest_w, dest_r));
            }
            plan.args = args;
            Ok(plan)
        }
        "mempalace_delete_drawer" => {
            let did = drawer_id_arg(tool)
                .and_then(|k| non_empty_str(&args, k))
                .filter(|id| wing_of_drawer_id(id).is_some())
                .ok_or_else(|| PolicyViolation(format!("unparseable drawer id for {tool}")))?
                .to_owned();
            plan.prechecks.push((did, RANK_MANAGE));
            plan.args = args;
            Ok(plan)
        }
        "mempalace_checkpoint" => {
            if let Some(items_val) = args.get("items")
                && !items_val.is_null()
            {
                let Some(items) = items_val.as_array() else {
                    return Err(PolicyViolation(
                        "checkpoint items must be a list".to_owned(),
                    ));
                };
                let mut pinned = Vec::with_capacity(items.len());
                for item in items {
                    let Some(obj) = item.as_object() else {
                        return Err(PolicyViolation(
                            "each checkpoint item must be an object".to_owned(),
                        ));
                    };
                    let mut obj = obj.clone();
                    let w = opt_non_empty_str(&obj, "wing")?.unwrap_or(home).to_owned();
                    obj.insert("wing".to_owned(), Value::String(w.clone()));
                    let Some(room) = opt_non_empty_str(&obj, "room")?.map(str::to_owned) else {
                        return Err(PolicyViolation(
                            "each checkpoint item needs a room".to_owned(),
                        ));
                    };
                    require_level(policy, Some(&w), Some(&room), RANK_WRITE, "file into")?;
                    pinned.push(Value::Object(obj));
                }
                args.insert("items".to_owned(), Value::Array(pinned));
            }
            if let Some(diary_val) = args.get("diary")
                && !diary_val.is_null()
            {
                let Some(diary_obj) = diary_val.as_object() else {
                    return Err(PolicyViolation(
                        "a checkpoint's diary must be an object".to_owned(),
                    ));
                };
                let mut diary = diary_obj.clone();
                let w = opt_non_empty_str(&diary, "wing")?
                    .unwrap_or(home)
                    .to_owned();
                diary.insert(
                    "agent_name".to_owned(),
                    Value::String(agent_name.to_owned()),
                );
                diary.insert("wing".to_owned(), Value::String(w.clone()));
                require_level(
                    policy,
                    Some(&w),
                    Some(DIARY_ROOM),
                    RANK_WRITE,
                    "write the diary in",
                )?;
                args.insert("diary".to_owned(), Value::Object(diary));
            }
            args.insert("added_by".to_owned(), Value::String(added_by.to_owned()));
            plan.args = args;
            Ok(plan)
        }
        "mempalace_diary_write" => {
            let w = opt_non_empty_str(&args, "wing")?.unwrap_or(home).to_owned();
            args.insert(
                "agent_name".to_owned(),
                Value::String(agent_name.to_owned()),
            );
            args.insert("wing".to_owned(), Value::String(w.clone()));
            require_level(
                policy,
                Some(&w),
                Some(DIARY_ROOM),
                RANK_WRITE,
                "write the diary in",
            )?;
            plan.args = args;
            Ok(plan)
        }
        "mempalace_kg_add" => {
            // Wire-compatible provenance prefix; tracked in mempalace handoffs for coordinated cutover.
            args.insert(
                "source_closet".to_owned(),
                Value::String(format!("aegis-wing:{home}")),
            );
            if let Some(src_id) = opt_non_empty_str(&args, "source_drawer_id")? {
                plan.prechecks.push((src_id.to_owned(), RANK_READ));
            }
            plan.args = args;
            Ok(plan)
        }
        "mempalace_create_tunnel" => {
            let src_w = opt_non_empty_str(&args, "source_wing")?
                .unwrap_or(home)
                .to_owned();
            args.insert("source_wing".to_owned(), Value::String(src_w.clone()));
            let Some(src_r) = opt_non_empty_str(&args, "source_room")?.map(str::to_owned) else {
                return Err(PolicyViolation(
                    "create_tunnel needs source_room".to_owned(),
                ));
            };
            let Some(tgt_w) = opt_non_empty_str(&args, "target_wing")?.map(str::to_owned) else {
                return Err(PolicyViolation(
                    "create_tunnel needs target_wing".to_owned(),
                ));
            };
            let Some(tgt_r) = opt_non_empty_str(&args, "target_room")?.map(str::to_owned) else {
                return Err(PolicyViolation(
                    "create_tunnel needs target_room".to_owned(),
                ));
            };
            require_level(
                policy,
                Some(&src_w),
                Some(&src_r),
                RANK_WRITE,
                "tunnel out of",
            )?;
            require_level(policy, Some(&tgt_w), Some(&tgt_r), RANK_READ, "tunnel into")?;
            if let Some(sd) = opt_non_empty_str(&args, "source_drawer_id")? {
                plan.located.push((sd.to_owned(), src_w, src_r));
            }
            if let Some(td) = opt_non_empty_str(&args, "target_drawer_id")? {
                plan.located.push((td.to_owned(), tgt_w, tgt_r));
            }
            plan.args = args;
            Ok(plan)
        }
        _ => {
            plan.args = args;
            Ok(plan)
        }
    }
}

#[must_use]
pub fn result_payload(result: &Value) -> Option<Value> {
    let payload = result.get("result").unwrap_or(result);
    let blocks = payload.get("content")?.as_array()?;
    for block in blocks {
        if block.get("type").and_then(Value::as_str) != Some("text") {
            continue;
        }
        let text = block.get("text").and_then(Value::as_str).unwrap_or("");
        return serde_json::from_str(text).ok();
    }
    None
}

#[must_use]
pub fn with_payload(result: &Value, payload: &Value) -> Value {
    let orig_inner = result.get("result").unwrap_or(result).as_object();
    let mut inner = Map::new();
    let pretty = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_owned());
    inner.insert(
        "content".to_owned(),
        json!([{ "type": "text", "text": pretty }]),
    );
    if let Some(is_err) = orig_inner.and_then(|o| o.get("isError")) {
        inner.insert("isError".to_owned(), is_err.clone());
    }
    let mut outer = result.as_object().cloned().unwrap_or_default();
    outer.insert("result".to_owned(), Value::Object(inner));
    Value::Object(outer)
}

fn sanitize_scoped_passthrough(result: &Value) -> Result<Value, PolicyViolation> {
    let orig_inner = result
        .get("result")
        .unwrap_or(result)
        .as_object()
        .ok_or_else(|| {
            PolicyViolation(
                "memory answered in a shape the broker cannot scope; refused".to_owned(),
            )
        })?;
    let Some(blocks) = orig_inner.get("content").and_then(Value::as_array) else {
        return Err(PolicyViolation(
            "memory answered in a shape the broker cannot scope; refused".to_owned(),
        ));
    };
    if blocks.len() != 1 {
        return Err(PolicyViolation(
            "memory answered with multiple content blocks the broker cannot scope; refused"
                .to_owned(),
        ));
    }
    let mut inner = Map::new();
    inner.insert("content".to_owned(), Value::Array(blocks.clone()));
    if let Some(is_err) = orig_inner.get("isError") {
        inner.insert("isError".to_owned(), is_err.clone());
    }
    let mut outer = result.as_object().cloned().unwrap_or_default();
    outer.insert("result".to_owned(), Value::Object(inner));
    Ok(Value::Object(outer))
}

#[must_use]
pub fn drawer_location_from_result(result: &Value) -> Option<(String, Option<String>)> {
    let drawer = result_payload(result)?;
    let obj = drawer.as_object()?;
    if obj.get("error").is_some_and(is_truthy_json) {
        return None;
    }
    let (wing, room) = object_place(obj);
    Some((wing?.to_owned(), room.map(str::to_owned)))
}

fn hit_distance(hit: &Value) -> f64 {
    for key in ["effective_distance", "distance"] {
        if let Some(f) = hit.get(key).and_then(Value::as_f64) {
            return f;
        }
    }
    f64::INFINITY
}

pub fn merge_search(results: &[Value], limit: usize) -> Result<Value, PolicyViolation> {
    let Some(first) = results.first() else {
        return Err(PolicyViolation(
            "search answered in a shape the broker cannot scope; refused".to_owned(),
        ));
    };
    let mut payloads = Vec::with_capacity(results.len());
    for res in results {
        let Some(p) = result_payload(res) else {
            return Err(PolicyViolation(
                "search answered in a shape the broker cannot scope; refused".to_owned(),
            ));
        };
        if !p.is_object() || p.get("results").and_then(Value::as_array).is_none() {
            return Err(PolicyViolation(
                "search answered in a shape the broker cannot scope; refused".to_owned(),
            ));
        }
        payloads.push(p);
    }

    let mut hits: Vec<Value> = payloads
        .iter()
        .filter_map(|p| p.get("results").and_then(Value::as_array))
        .flat_map(|arr| arr.iter().filter(|h| h.is_object()).cloned())
        .collect();
    hits.sort_by(|a, b| hit_distance(a).total_cmp(&hit_distance(b)));
    hits.truncate(limit);

    let mut merged = payloads
        .first()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    merged.insert("results".to_owned(), Value::Array(hits));
    merged.insert("filters".to_owned(), json!({ "scoped_to_role": true }));
    Ok(with_payload(first, &Value::Object(merged)))
}

pub fn filter_answer(
    post: PostFilter,
    result: &Value,
    policy: &MemoryPolicy,
    args: &Map<String, Value>,
) -> Result<Value, PolicyViolation> {
    let Some(payload) = result_payload(result) else {
        return Err(PolicyViolation(
            "memory answered in a shape the broker cannot scope; refused".to_owned(),
        ));
    };
    let Some(obj) = payload.as_object() else {
        return Err(PolicyViolation(
            "memory answered in a shape the broker cannot scope; refused".to_owned(),
        ));
    };
    if obj.get("error").is_some_and(is_truthy_json) {
        return sanitize_scoped_passthrough(result);
    }

    match post {
        PostFilter::Search => {
            let Some(hits) = obj.get("results").and_then(Value::as_array) else {
                return Err(PolicyViolation(
                    "search answered in a shape the broker cannot scope; refused".to_owned(),
                ));
            };
            let kept: Vec<Value> = hits
                .iter()
                .filter(|h| {
                    h.as_object().is_some_and(|hit_obj| {
                        let (wing, room) = object_place(hit_obj);
                        policy.level(wing, room) >= RANK_READ
                    })
                })
                .cloned()
                .collect();
            let mut next = obj.clone();
            next.insert("results".to_owned(), Value::Array(kept));
            Ok(with_payload(result, &Value::Object(next)))
        }
        PostFilter::ListDrawers => {
            let Some(drawers) = obj.get("drawers").and_then(Value::as_array) else {
                return Err(PolicyViolation(
                    "list_drawers answered in a shape the broker cannot scope; refused".to_owned(),
                ));
            };
            let any_outside = drawers.iter().any(|d| {
                d.as_object().is_none_or(|drawer_obj| {
                    let (wing, room) = object_place(drawer_obj);
                    policy.level(wing, room) < RANK_READ
                })
            });
            if any_outside {
                return Err(PolicyViolation(
                    "this page holds drawers outside the role; narrow it by room".to_owned(),
                ));
            }
            sanitize_scoped_passthrough(result)
        }
        PostFilter::GetDrawer => {
            let (wing, room) = object_place(obj);
            if policy.level(wing, room) < RANK_READ {
                return Err(PolicyViolation(
                    "that drawer is outside this run's memory role".to_owned(),
                ));
            }
            sanitize_scoped_passthrough(result)
        }
        PostFilter::ListRooms => {
            let wing = non_empty_str(args, "wing");
            let Some(rooms) = obj.get("rooms").and_then(Value::as_object) else {
                return Err(PolicyViolation(
                    "list_rooms answered in a shape the broker cannot scope; refused".to_owned(),
                ));
            };
            if policy.wing_level(wing) >= RANK_READ {
                return sanitize_scoped_passthrough(result);
            }
            let kept: Map<String, Value> = rooms
                .iter()
                .filter(|(r, _)| policy.level(wing, Some(r.as_str())) >= RANK_READ)
                .map(|(r, n)| (r.clone(), n.clone()))
                .collect();
            let mut next = obj.clone();
            next.insert("rooms".to_owned(), Value::Object(kept));
            Ok(with_payload(result, &Value::Object(next)))
        }
    }
}
