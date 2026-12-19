//! Memory roles, tool inventory partition, and concrete grant evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::Value;

pub const POLICY_VERSION: u64 = 2;

pub const READ: &str = "read";
pub const WRITE: &str = "write";
pub const MANAGE: &str = "manage";

pub const RANK_NONE: u8 = 0;
pub const RANK_READ: u8 = 1;
pub const RANK_WRITE: u8 = 2;
pub const RANK_MANAGE: u8 = 3;

pub const KG_NONE: &str = "none";
pub const KG_READ: &str = "read";
pub const KG_WRITE: &str = "write";
pub const KG_MANAGE: &str = "manage";

pub const ANY_WING: &str = "*";
pub const AGENT_PLACEHOLDER: &str = "{agent}";
pub const PROFILE_PLACEHOLDER: &str = "{profile}";
pub const DIARY_ROOM: &str = "diary";

pub const LEGACY_NONE: &str = "none";
pub const LEGACY_READ: &str = "read";
pub const LEGACY_READ_WRITE: &str = "read_write";
pub const LEGACY_OWN_WING: &str = "own_wing";
pub const LEGACY_ALL_WINGS: &str = "all_wings";

pub const READ_TOOLS: &[&str] = &[
    "mempalace_status",
    "mempalace_search",
    "mempalace_list_wings",
    "mempalace_list_rooms",
    "mempalace_list_drawers",
    "mempalace_get_drawer",
    "mempalace_get_taxonomy",
    "mempalace_get_aaak_spec",
    "mempalace_check_duplicate",
    "mempalace_kg_query",
    "mempalace_kg_timeline",
    "mempalace_kg_stats",
    "mempalace_traverse",
    "mempalace_find_tunnels",
    "mempalace_follow_tunnels",
    "mempalace_list_tunnels",
    "mempalace_list_hallways",
    "mempalace_graph_stats",
    "mempalace_diary_read",
    "mempalace_memories_filed_away",
];

pub const WRITE_TOOLS: &[&str] = &[
    "mempalace_add_drawer",
    "mempalace_update_drawer",
    "mempalace_delete_drawer",
    "mempalace_checkpoint",
    "mempalace_diary_write",
    "mempalace_kg_add",
    "mempalace_kg_invalidate",
    "mempalace_kg_supersede",
    "mempalace_create_tunnel",
];

pub const FORBIDDEN_TOOLS: &[&str] = &[
    "mempalace_mine",
    "mempalace_sync",
    "mempalace_delete_by_source",
    "mempalace_delete_tunnel",
    "mempalace_delete_hallway",
    "mempalace_hook_settings",
    "mempalace_reconnect",
];

pub const PALACE_WIDE_READ_TOOLS: &[&str] = &[
    "mempalace_status",
    "mempalace_list_wings",
    "mempalace_get_taxonomy",
    "mempalace_graph_stats",
    "mempalace_traverse",
    "mempalace_find_tunnels",
    "mempalace_list_hallways",
    "mempalace_check_duplicate",
    "mempalace_list_tunnels",
    "mempalace_follow_tunnels",
];

pub const ANY_GRANT_TOOLS: &[&str] = &["mempalace_get_aaak_spec", "mempalace_memories_filed_away"];

pub const SCOPED_READ_TOOLS: &[&str] = &[
    "mempalace_search",
    "mempalace_list_rooms",
    "mempalace_list_drawers",
    "mempalace_get_drawer",
    "mempalace_diary_read",
];

pub const KG_READ_TOOLS: &[&str] = &[
    "mempalace_kg_query",
    "mempalace_kg_timeline",
    "mempalace_kg_stats",
];

pub const APPEND_TOOLS: &[&str] = &[
    "mempalace_add_drawer",
    "mempalace_checkpoint",
    "mempalace_diary_write",
    "mempalace_create_tunnel",
];

pub const MANAGE_TOOLS: &[&str] = &["mempalace_update_drawer", "mempalace_delete_drawer"];
pub const KG_WRITE_TOOLS: &[&str] = &["mempalace_kg_add"];
pub const KG_MANAGE_TOOLS: &[&str] = &["mempalace_kg_invalidate", "mempalace_kg_supersede"];

#[must_use]
pub fn is_read_tool(name: &str) -> bool {
    READ_TOOLS.contains(&name)
}

#[must_use]
pub fn is_write_tool(name: &str) -> bool {
    WRITE_TOOLS.contains(&name)
}

#[must_use]
pub fn is_forbidden_tool(name: &str) -> bool {
    FORBIDDEN_TOOLS.contains(&name)
}

#[must_use]
pub fn is_known_tool(name: &str) -> bool {
    is_read_tool(name) || is_write_tool(name) || is_forbidden_tool(name)
}

#[must_use]
pub fn known_tool_order(name: &str) -> Option<usize> {
    if let Some(pos) = READ_TOOLS.iter().position(|&t| t == name) {
        return Some(pos);
    }
    if let Some(pos) = WRITE_TOOLS.iter().position(|&t| t == name) {
        return Some(READ_TOOLS.len().saturating_add(pos));
    }
    if let Some(pos) = FORBIDDEN_TOOLS.iter().position(|&t| t == name) {
        return Some(
            READ_TOOLS
                .len()
                .saturating_add(WRITE_TOOLS.len())
                .saturating_add(pos),
        );
    }
    None
}

#[must_use]
pub fn access_rank(access: &str) -> Option<u8> {
    match access {
        READ => Some(RANK_READ),
        WRITE => Some(RANK_WRITE),
        MANAGE => Some(RANK_MANAGE),
        _ => None,
    }
}

#[must_use]
pub fn kg_rank(kg: &str) -> Option<u8> {
    match kg {
        KG_NONE => Some(RANK_NONE),
        KG_READ => Some(RANK_READ),
        KG_WRITE => Some(RANK_WRITE),
        KG_MANAGE => Some(RANK_MANAGE),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError(pub String);

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PolicyError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub wing: String,
    pub room: Option<String>,
    pub access: String,
    pub rank: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryPolicy {
    pub token_hash: String,
    pub home_wing: String,
    pub agent_name: String,
    pub added_by: String,
    pub kg_access: String,
    pub kg_rank_val: u8,
    pub grants: Vec<Grant>,
    pub max_calls: u64,
    pub max_bytes: u64,
}

fn legacy_grants(mode: &str, read_scope: &str, wing: &str) -> (Vec<Grant>, &'static str, u8) {
    if mode == LEGACY_READ {
        let g = if read_scope == LEGACY_OWN_WING {
            Grant {
                wing: wing.to_owned(),
                room: None,
                access: READ.to_owned(),
                rank: RANK_READ,
            }
        } else {
            Grant {
                wing: ANY_WING.to_owned(),
                room: None,
                access: READ.to_owned(),
                rank: RANK_READ,
            }
        };
        return (vec![g], KG_READ, RANK_READ);
    }
    if mode == LEGACY_READ_WRITE {
        let mut grants = vec![Grant {
            wing: wing.to_owned(),
            room: None,
            access: MANAGE.to_owned(),
            rank: RANK_MANAGE,
        }];
        if read_scope != LEGACY_OWN_WING {
            grants.insert(
                0,
                Grant {
                    wing: ANY_WING.to_owned(),
                    room: None,
                    access: READ.to_owned(),
                    rank: RANK_READ,
                },
            );
        }
        return (grants, KG_MANAGE, RANK_MANAGE);
    }
    (Vec::new(), KG_NONE, RANK_NONE)
}

pub fn validate_grants(value: &Value) -> Result<Vec<Grant>, PolicyError> {
    let Some(arr) = value.as_array() else {
        return Err(PolicyError("grants must be a list".to_owned()));
    };
    let mut out = Vec::with_capacity(arr.len());
    for raw in arr {
        let Some(obj) = raw.as_object() else {
            return Err(PolicyError("a grant must be an object".to_owned()));
        };
        let wing = obj.get("wing").and_then(Value::as_str).unwrap_or("");
        if wing.is_empty() || wing == AGENT_PLACEHOLDER || wing == PROFILE_PLACEHOLDER {
            return Err(PolicyError(format!(
                "unresolved or empty wing in grant: '{wing}'"
            )));
        }
        let room = match obj.get("room") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => return Err(PolicyError("a grant's room is a name or null".to_owned())),
        };
        let access = obj.get("access").and_then(Value::as_str).unwrap_or("");
        let Some(rank) = access_rank(access) else {
            return Err(PolicyError(format!("unknown access level '{access}'")));
        };
        if wing == ANY_WING && (access != READ || room.is_some()) {
            return Err(PolicyError(
                "'*' is only ever a whole-palace read grant".to_owned(),
            ));
        }
        out.push(Grant {
            wing: wing.to_owned(),
            room,
            access: access.to_owned(),
            rank,
        });
    }
    Ok(out)
}

fn parse_cap(obj: &serde_json::Map<String, Value>, key: &str) -> Result<u64, PolicyError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| PolicyError(format!("invalid {key} in policy"))),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(0)
            } else {
                trimmed
                    .parse::<u64>()
                    .map_err(|_| PolicyError(format!("invalid {key} in policy")))
            }
        }
        Some(_) => Err(PolicyError(format!("invalid {key} in policy"))),
    }
}

pub fn normalize_policy(raw: &Value) -> Result<MemoryPolicy, PolicyError> {
    let Some(obj) = raw.as_object() else {
        return Err(PolicyError("policy must be an object".to_owned()));
    };
    let token_hash = obj
        .get("token_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let max_calls = parse_cap(obj, "max_calls")?;
    let max_bytes = parse_cap(obj, "max_bytes")?;

    let version = obj.get("v");
    if version.is_none() || version == Some(&Value::Null) {
        let wing = obj
            .get("wing")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mode = obj
            .get("mode")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(LEGACY_NONE);
        let read_scope = obj
            .get("read_scope")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(LEGACY_ALL_WINGS);
        let (grants, kg_str, kg_r) = legacy_grants(mode, read_scope, &wing);
        let agent_name = obj
            .get("agent_name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&wing)
            .to_owned();
        let added_by = obj
            .get("added_by")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&wing)
            .to_owned();
        return Ok(MemoryPolicy {
            token_hash,
            home_wing: wing,
            agent_name,
            added_by,
            kg_access: kg_str.to_owned(),
            kg_rank_val: kg_r,
            grants,
            max_calls,
            max_bytes,
        });
    }

    if version.and_then(Value::as_u64) != Some(POLICY_VERSION) {
        return Err(PolicyError(format!(
            "unsupported memory policy version {version:?}"
        )));
    }

    let kg = match obj.get("kg_access") {
        None => KG_NONE,
        Some(Value::String(s)) => s.as_str(),
        Some(other) => return Err(PolicyError(format!("unknown kg_access {other}"))),
    };
    let Some(kg_r) = kg_rank(kg) else {
        return Err(PolicyError(format!("unknown kg_access '{kg}'")));
    };
    let grants_val = obj
        .get("grants")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let grants = validate_grants(&grants_val)?;
    let home_wing = obj
        .get("home_wing")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let agent_name = obj
        .get("agent_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&home_wing)
        .to_owned();
    let added_by = obj
        .get("added_by")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&home_wing)
        .to_owned();

    Ok(MemoryPolicy {
        token_hash,
        home_wing,
        agent_name,
        added_by,
        kg_access: kg.to_owned(),
        kg_rank_val: kg_r,
        grants,
        max_calls,
        max_bytes,
    })
}

fn matches_wing(grant: &Grant, wing: &str) -> bool {
    grant.wing == ANY_WING || grant.wing == wing
}

impl MemoryPolicy {
    #[must_use]
    pub fn level(&self, wing: Option<&str>, room: Option<&str>) -> u8 {
        let Some(w) = wing.filter(|s| !s.is_empty()) else {
            return 0;
        };
        let mut best = 0u8;
        for g in &self.grants {
            if matches_wing(g, w) && (g.room.is_none() || g.room.as_deref() == room) {
                best = best.max(g.rank);
            }
        }
        best
    }

    #[must_use]
    pub fn wing_level(&self, wing: Option<&str>) -> u8 {
        let Some(w) = wing.filter(|s| !s.is_empty()) else {
            return 0;
        };
        self.grants
            .iter()
            .filter(|g| matches_wing(g, w) && g.room.is_none())
            .map(|g| g.rank)
            .max()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn any_level(&self, wing: Option<&str>) -> u8 {
        let Some(w) = wing.filter(|s| !s.is_empty()) else {
            return 0;
        };
        self.grants
            .iter()
            .filter(|g| matches_wing(g, w))
            .map(|g| g.rank)
            .max()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn universal_read(&self) -> bool {
        self.grants.iter().any(|g| g.wing == ANY_WING)
    }

    #[must_use]
    pub fn max_rank(&self) -> u8 {
        self.grants.iter().map(|g| g.rank).max().unwrap_or(0)
    }

    #[must_use]
    pub fn readable_targets(&self) -> Vec<(String, Option<String>)> {
        let wide: BTreeSet<&str> = self
            .grants
            .iter()
            .filter(|g| g.wing != ANY_WING && g.room.is_none())
            .map(|g| g.wing.as_str())
            .collect();
        let mut targets: Vec<(String, Option<String>)> =
            wide.iter().map(|&w| (w.to_owned(), None)).collect();
        let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
        for g in &self.grants {
            let Some(room) = g.room.as_deref() else {
                continue;
            };
            if g.wing == ANY_WING || wide.contains(g.wing.as_str()) {
                continue;
            }
            if seen.insert((g.wing.as_str(), room)) {
                targets.push((g.wing.clone(), Some(room.to_owned())));
            }
        }
        targets
    }

    #[must_use]
    pub fn rooms_in(&self, wing: &str) -> Vec<String> {
        let set: BTreeSet<String> = self
            .grants
            .iter()
            .filter(|g| g.wing == wing)
            .filter_map(|g| g.room.clone())
            .collect();
        set.into_iter().collect()
    }

    /// Zero-allocation check whether this policy permits calling `tool`.
    #[must_use]
    pub fn allows_tool(&self, tool: &str) -> bool {
        let granted = self.max_rank();
        if granted > 0 {
            if ANY_GRANT_TOOLS.contains(&tool) || SCOPED_READ_TOOLS.contains(&tool) {
                return true;
            }
            if self.universal_read() && PALACE_WIDE_READ_TOOLS.contains(&tool) {
                return true;
            }
        }
        if self.kg_rank_val >= RANK_READ && KG_READ_TOOLS.contains(&tool) {
            return true;
        }
        if granted >= RANK_WRITE && APPEND_TOOLS.contains(&tool) {
            return true;
        }
        if granted >= RANK_MANAGE && MANAGE_TOOLS.contains(&tool) {
            return true;
        }
        if self.kg_rank_val >= RANK_WRITE && KG_WRITE_TOOLS.contains(&tool) {
            return true;
        }
        if self.kg_rank_val >= RANK_MANAGE && KG_MANAGE_TOOLS.contains(&tool) {
            return true;
        }
        false
    }

    #[must_use]
    pub fn tools(&self) -> Vec<&'static str> {
        let granted = self.max_rank();
        let mut set: BTreeSet<&'static str> = BTreeSet::new();
        if granted > 0 {
            set.extend(ANY_GRANT_TOOLS);
            set.extend(SCOPED_READ_TOOLS);
            if self.universal_read() {
                set.extend(PALACE_WIDE_READ_TOOLS);
            }
        }
        if self.kg_rank_val >= RANK_READ {
            set.extend(KG_READ_TOOLS);
        }
        if granted >= RANK_WRITE {
            set.extend(APPEND_TOOLS);
        }
        if granted >= RANK_MANAGE {
            set.extend(MANAGE_TOOLS);
        }
        if self.kg_rank_val >= RANK_WRITE {
            set.extend(KG_WRITE_TOOLS);
        }
        if self.kg_rank_val >= RANK_MANAGE {
            set.extend(KG_MANAGE_TOOLS);
        }
        let mut ordered: Vec<&'static str> = set.into_iter().collect();
        ordered.sort_by_key(|name| known_tool_order(name).unwrap_or(usize::MAX));
        ordered
    }
}

#[must_use]
pub fn summarize(grants: &[Grant]) -> BTreeMap<&'static str, Vec<String>> {
    let mut out = BTreeMap::new();
    out.insert(MANAGE, Vec::new());
    out.insert(WRITE, Vec::new());
    out.insert(READ, Vec::new());
    for g in grants {
        let place = if g.wing == ANY_WING {
            "every wing".to_owned()
        } else if let Some(room) = &g.room {
            format!("{}/{room}", g.wing)
        } else {
            g.wing.clone()
        };
        if let Some(bucket) = out.get_mut(g.access.as_str()) {
            bucket.push(place);
        }
    }
    out
}
