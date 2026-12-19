use std::collections::BTreeSet;
use std::time::Duration;

use eclipse::REDACTED;
use graymatter::config::{SEARCH_FANOUT_CAP, parse_upstream_timeout};
use graymatter::grants::{
    ANY_GRANT_TOOLS, APPEND_TOOLS, FORBIDDEN_TOOLS, KG_MANAGE_TOOLS, KG_READ_TOOLS, KG_WRITE_TOOLS,
    MANAGE_TOOLS, MemoryPolicy, PALACE_WIDE_READ_TOOLS, READ_TOOLS, SCOPED_READ_TOOLS, WRITE_TOOLS,
    normalize_policy, summarize,
};
use graymatter::policy::{
    PostFilter, apply_policy, drawer_location_from_result, filter_answer, merge_search,
    redact_args, result_payload, strip_pinned, wing_of_drawer_id,
};
use serde_json::{Map, Value, json};

fn grant(wing: &str, access: &str, room: Option<&str>) -> Value {
    json!({ "wing": wing, "room": room, "access": access })
}

fn make_policy(grants: &[Value], kg: &str, home: &str) -> Result<MemoryPolicy, String> {
    normalize_policy(&json!({
        "v": 2,
        "token_hash": "x".repeat(64),
        "agent_id": "agent-1",
        "agent_name": "threat-intel",
        "added_by": "agent:threat-intel run:run-1",
        "max_calls": 500,
        "max_bytes": 1024,
        "role": "test",
        "home_wing": home,
        "kg_access": kg,
        "grants": grants,
    }))
    .map_err(|e| e.0)
}

fn text_result(payload: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{
                "type": "text",
                "text": serde_json::to_string(payload).unwrap_or_default()
            }]
        }
    })
}

fn map_from(val: &Value) -> Map<String, Value> {
    val.as_object().cloned().unwrap_or_default()
}

#[test]
fn tool_inventory_partition_is_exhaustive_and_disjoint() {
    let mut read_write: BTreeSet<&str> = BTreeSet::new();
    read_write.extend(READ_TOOLS);
    read_write.extend(WRITE_TOOLS);
    assert_eq!(READ_TOOLS.len(), 20);
    assert_eq!(WRITE_TOOLS.len(), 9);
    assert_eq!(FORBIDDEN_TOOLS.len(), 7);

    let buckets = [
        PALACE_WIDE_READ_TOOLS,
        ANY_GRANT_TOOLS,
        SCOPED_READ_TOOLS,
        KG_READ_TOOLS,
        APPEND_TOOLS,
        MANAGE_TOOLS,
        KG_WRITE_TOOLS,
        KG_MANAGE_TOOLS,
    ];
    let mut partitioned: BTreeSet<&str> = BTreeSet::new();
    for bucket in buckets {
        for &tool in bucket {
            assert!(
                partitioned.insert(tool),
                "duplicate tool in partition: {tool}"
            );
        }
    }
    assert_eq!(partitioned, read_write);
    for &forb in FORBIDDEN_TOOLS {
        assert!(!partitioned.contains(forb));
    }
}

#[test]
fn tools_for_policy_and_allows_tool_parity_across_roles() -> Result<(), String> {
    let empty = make_policy(&[], "none", "ti-ledger")?;
    let universal = make_policy(&[grant("*", "read", None)], "read", "ti-ledger")?;
    let scoped = make_policy(&[grant("architecture", "read", None)], "read", "ti-ledger")?;
    let room = make_policy(
        &[grant("architecture", "read", Some("stack"))],
        "none",
        "ti-ledger",
    )?;
    let writer = make_policy(
        &[
            grant("ti-ledger", "write", None),
            grant("architecture", "read", Some("stack")),
        ],
        "write",
        "ti-ledger",
    )?;
    let manager = make_policy(
        &[grant("*", "read", None), grant("ti-ledger", "manage", None)],
        "manage",
        "ti-ledger",
    )?;

    assert!(empty.tools().is_empty());

    let scoped_tools: BTreeSet<&str> = scoped.tools().into_iter().collect();
    assert!(scoped_tools.contains("mempalace_search"));
    for &t in PALACE_WIDE_READ_TOOLS {
        assert!(!scoped_tools.contains(t));
    }
    for &t in WRITE_TOOLS {
        assert!(!scoped_tools.contains(t));
    }

    let univ_tools: BTreeSet<&str> = universal.tools().into_iter().collect();
    for &t in PALACE_WIDE_READ_TOOLS {
        assert!(univ_tools.contains(t));
    }

    let writer_tools: BTreeSet<&str> = writer.tools().into_iter().collect();
    for &t in APPEND_TOOLS {
        assert!(writer_tools.contains(t));
    }
    for &t in MANAGE_TOOLS {
        assert!(!writer_tools.contains(t));
    }
    assert!(writer_tools.contains("mempalace_kg_add"));
    for &t in KG_MANAGE_TOOLS {
        assert!(!writer_tools.contains(t));
    }

    let mgr_tools: BTreeSet<&str> = manager.tools().into_iter().collect();
    for &t in MANAGE_TOOLS {
        assert!(mgr_tools.contains(t));
    }
    for &t in KG_MANAGE_TOOLS {
        assert!(mgr_tools.contains(t));
    }

    for pol in [&empty, &universal, &scoped, &room, &writer, &manager] {
        let listed: BTreeSet<&str> = pol.tools().into_iter().collect();
        for &t in READ_TOOLS
            .iter()
            .chain(WRITE_TOOLS.iter())
            .chain(FORBIDDEN_TOOLS.iter())
        {
            assert_eq!(
                pol.allows_tool(t),
                listed.contains(t),
                "allows_tool mismatch for {t}"
            );
        }
        for &forb in FORBIDDEN_TOOLS {
            assert!(!listed.contains(forb));
            assert!(!pol.allows_tool(forb));
        }
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn full_role_matrix_matches_original_broker() -> Result<(), String> {
    let roles = [
        (
            "universal-reader",
            make_policy(&[grant("*", "read", None)], "read", "ti-ledger")?,
        ),
        (
            "scoped-reader",
            make_policy(&[grant("architecture", "read", None)], "read", "ti-ledger")?,
        ),
        (
            "room-reader",
            make_policy(
                &[grant("architecture", "read", Some("stack"))],
                "none",
                "ti-ledger",
            )?,
        ),
        (
            "ledger-writer",
            make_policy(
                &[
                    grant("ti-ledger", "write", None),
                    grant("architecture", "read", Some("stack")),
                ],
                "write",
                "ti-ledger",
            )?,
        ),
        (
            "manager",
            make_policy(
                &[grant("*", "read", None), grant("ti-ledger", "manage", None)],
                "manage",
                "ti-ledger",
            )?,
        ),
    ];

    // Order of expected booleans matches `roles`:
    // [universal-reader, scoped-reader, room-reader, ledger-writer, manager]
    let matrix: &[(&str, Value, [bool; 5])] = &[
        (
            "mempalace_status",
            json!({}),
            [true, false, false, false, true],
        ),
        (
            "mempalace_get_taxonomy",
            json!({}),
            [true, false, false, false, true],
        ),
        (
            "mempalace_get_aaak_spec",
            json!({}),
            [true, true, true, true, true],
        ),
        (
            "mempalace_search",
            json!({ "query": "x", "wing": "architecture" }),
            [true, true, true, true, true],
        ),
        (
            "mempalace_search",
            json!({ "query": "x", "wing": "hr" }),
            [true, false, false, false, true],
        ),
        (
            "mempalace_search",
            json!({ "query": "x", "wing": "architecture", "room": "people" }),
            [true, true, false, false, true],
        ),
        (
            "mempalace_list_drawers",
            json!({ "wing": "architecture" }),
            [true, true, false, false, true],
        ),
        (
            "mempalace_list_drawers",
            json!({ "wing": "architecture", "room": "stack" }),
            [true, true, true, true, true],
        ),
        (
            "mempalace_kg_query",
            json!({ "entity": "x" }),
            [true, true, false, true, true],
        ),
        (
            "mempalace_add_drawer",
            json!({ "room": "findings", "content": "c" }),
            [false, false, false, true, true],
        ),
        (
            "mempalace_add_drawer",
            json!({ "wing": "architecture", "room": "stack", "content": "c" }),
            [false, false, false, false, false],
        ),
        (
            "mempalace_diary_write",
            json!({ "entry": "e" }),
            [false, false, false, true, true],
        ),
        (
            "mempalace_kg_add",
            json!({ "subject": "a", "predicate": "b", "object": "c" }),
            [false, false, false, true, true],
        ),
        (
            "mempalace_kg_invalidate",
            json!({ "subject": "a", "predicate": "b", "object": "c" }),
            [false, false, false, false, true],
        ),
        (
            "mempalace_delete_drawer",
            json!({ "drawer_id": "drawer_ti-ledger_findings_abc" }),
            [false, false, false, false, true],
        ),
        (
            "mempalace_mine",
            json!({}),
            [false, false, false, false, false],
        ),
    ];

    for (tool, args_val, expected) in matrix {
        let args = map_from(args_val);
        for ((role_name, pol), &allowed) in roles.iter().zip(expected.iter()) {
            let res = apply_policy(tool, &args, pol);
            assert_eq!(
                res.is_ok(),
                allowed,
                "matrix mismatch for tool={tool} role={role_name} args={args_val}"
            );
        }
    }
    Ok(())
}

#[test]
fn identity_pinning_matches_original_broker() -> Result<(), String> {
    let writer = make_policy(
        &[
            grant("ti-ledger", "write", None),
            grant("architecture", "read", Some("stack")),
        ],
        "write",
        "ti-ledger",
    )?;

    let add = apply_policy(
        "mempalace_add_drawer",
        &map_from(&json!({ "room": "findings", "content": "c", "added_by": "admin" })),
        &writer,
    )
    .map_err(|e| e.0)?;
    assert_eq!(add.args.get("wing"), Some(&json!("ti-ledger")));
    assert_eq!(
        add.args.get("added_by"),
        Some(&json!("agent:threat-intel run:run-1"))
    );
    assert!(add.notes.iter().any(|n| n.contains("added_by")));

    let diary = apply_policy(
        "mempalace_diary_write",
        &map_from(&json!({ "agent_name": "someone-else", "entry": "e" })),
        &writer,
    )
    .map_err(|e| e.0)?;
    assert_eq!(diary.args.get("agent_name"), Some(&json!("threat-intel")));
    assert_eq!(diary.args.get("wing"), Some(&json!("ti-ledger")));

    let cp = apply_policy(
        "mempalace_checkpoint",
        &map_from(&json!({
            "items": [{ "room": "findings", "content": "c" }],
            "diary": { "agent_name": "ceo", "entry": "e", "wing": "ti-ledger" }
        })),
        &writer,
    )
    .map_err(|e| e.0)?;
    assert_eq!(
        cp.args
            .get("items")
            .and_then(|v| v.get(0))
            .and_then(|v| v.get("wing")),
        Some(&json!("ti-ledger"))
    );
    assert_eq!(
        cp.args.get("diary").and_then(|d| d.get("agent_name")),
        Some(&json!("threat-intel"))
    );

    assert!(
        apply_policy(
            "mempalace_checkpoint",
            &map_from(
                &json!({ "items": [{ "wing": "architecture", "room": "stack", "content": "c" }] })
            ),
            &writer,
        )
        .is_err()
    );
    assert!(
        apply_policy(
            "mempalace_checkpoint",
            &map_from(&json!({ "items": [], "diary": { "entry": "e", "wing": "architecture" } })),
            &writer,
        )
        .is_err()
    );
    assert!(
        apply_policy(
            "mempalace_checkpoint",
            &map_from(&json!({ "items": "not-a-list" })),
            &writer,
        )
        .is_err()
    );
    assert!(
        apply_policy(
            "mempalace_checkpoint",
            &map_from(&json!({ "diary": "not-an-object" })),
            &writer,
        )
        .is_err()
    );

    let kg = apply_policy(
        "mempalace_kg_add",
        &map_from(
            &json!({ "subject": "a", "predicate": "b", "object": "c", "source_closet": "x" }),
        ),
        &writer,
    )
    .map_err(|e| e.0)?;
    assert_eq!(
        kg.args.get("source_closet"),
        Some(&json!("aegis-wing:ti-ledger"))
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn search_fanout_merge_and_fail_closed_filtering() -> Result<(), String> {
    let universal = make_policy(&[grant("*", "read", None)], "read", "ti-ledger")?;
    let room_reader = make_policy(
        &[grant("architecture", "read", Some("stack"))],
        "none",
        "ti-ledger",
    )?;
    let writer = make_policy(
        &[
            grant("ti-ledger", "write", None),
            grant("architecture", "read", Some("stack")),
        ],
        "write",
        "ti-ledger",
    )?;

    let uplan = apply_policy(
        "mempalace_search",
        &map_from(&json!({ "query": "x" })),
        &universal,
    )
    .map_err(|e| e.0)?;
    assert!(uplan.fanout.is_none());
    assert!(uplan.post.is_none());

    let wplan = apply_policy(
        "mempalace_search",
        &map_from(&json!({ "query": "x" })),
        &writer,
    )
    .map_err(|e| e.0)?;
    assert_eq!(wplan.post, Some(PostFilter::Search));
    let mut pairs: Vec<(String, Option<String>)> = wplan
        .fanout
        .unwrap_or_default()
        .into_iter()
        .map(|m| {
            (
                m.get("wing")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                m.get("room").and_then(Value::as_str).map(str::to_owned),
            )
        })
        .collect();
    pairs.sort();
    assert_eq!(
        pairs,
        vec![
            ("architecture".to_owned(), Some("stack".to_owned())),
            ("ti-ledger".to_owned(), None),
        ]
    );

    let rplan = apply_policy(
        "mempalace_search",
        &map_from(&json!({ "query": "x", "wing": "architecture" })),
        &room_reader,
    )
    .map_err(|e| e.0)?;
    assert_eq!(
        rplan.fanout,
        Some(vec![map_from(
            &json!({ "query": "x", "wing": "architecture", "room": "stack" })
        )])
    );

    let too_wide_grants: Vec<Value> = (0..=SEARCH_FANOUT_CAP)
        .map(|i| grant(&format!("w{i}"), "read", None))
        .collect();
    let wide = make_policy(&too_wide_grants, "none", "ti-ledger")?;
    let wide_err = apply_policy(
        "mempalace_search",
        &map_from(&json!({ "query": "x" })),
        &wide,
    )
    .err()
    .map(|e| e.0)
    .unwrap_or_default();
    assert!(wide_err.contains("name a wing"));

    let merged = merge_search(
        &[
            text_result(&json!({
                "query": "x",
                "results": [{ "wing": "a", "room": "r", "effective_distance": 0.4 }]
            })),
            text_result(&json!({
                "query": "x",
                "results": [
                    { "wing": "b", "room": "r", "effective_distance": 0.1 },
                    { "wing": "b", "room": "r", "effective_distance": 0.9 }
                ]
            })),
        ],
        2,
    )
    .map_err(|e| e.0)?;
    let merged_payload = result_payload(&merged).unwrap_or(Value::Null);
    let dists: Vec<f64> = merged_payload
        .get("results")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|h| h.get("effective_distance").and_then(Value::as_f64))
        .collect();
    assert_eq!(dists, vec![0.1, 0.4]);

    // Security regression: falsy `"error": ""` must NOT bypass post-filtering.
    let sneaky = text_result(&json!({
        "error": "",
        "results": [
            { "wing": "architecture", "room": "stack", "text": "ok" },
            { "wing": "architecture", "room": "people", "text": "secret" }
        ]
    }));
    let filtered =
        filter_answer(PostFilter::Search, &sneaky, &room_reader, &Map::new()).map_err(|e| e.0)?;
    let payload_val = result_payload(&filtered).unwrap_or(Value::Null);
    let hits = payload_val
        .get("results")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits.first().and_then(|h| h.get("text")), Some(&json!("ok")));

    assert!(
        filter_answer(
            PostFilter::Search,
            &text_result(&json!(["not", "a", "dict"])),
            &room_reader,
            &Map::new(),
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn listing_reading_and_metadata_fallback_parity() -> Result<(), String> {
    let scoped = make_policy(&[grant("architecture", "read", None)], "read", "ti-ledger")?;
    let room_reader = make_policy(
        &[grant("architecture", "read", Some("stack"))],
        "none",
        "ti-ledger",
    )?;
    let writer = make_policy(
        &[
            grant("ti-ledger", "write", None),
            grant("architecture", "read", Some("stack")),
        ],
        "write",
        "ti-ledger",
    )?;

    // Page containing outside drawer refused whole.
    let mixed_page = text_result(&json!({
        "drawers": [
            { "drawer_id": "d1", "wing": "architecture", "room": "stack" },
            { "drawer_id": "d2", "wing": "architecture", "room": "people" }
        ],
        "total": 2
    }));
    let err = filter_answer(
        PostFilter::ListDrawers,
        &mixed_page,
        &room_reader,
        &map_from(&json!({ "wing": "architecture" })),
    )
    .err()
    .map(|e| e.0)
    .unwrap_or_default();
    assert!(err.contains("narrow it by room"));

    // Page containing non-object element also fails closed.
    let bad_page = text_result(&json!({ "drawers": ["opaque"] }));
    assert!(
        filter_answer(
            PostFilter::ListDrawers,
            &bad_page,
            &room_reader,
            &map_from(&json!({ "wing": "architecture" })),
        )
        .is_err()
    );

    // Single readable place is pinned automatically.
    let pinned =
        apply_policy("mempalace_list_drawers", &Map::new(), &room_reader).map_err(|e| e.0)?;
    assert_eq!(
        pinned.args,
        map_from(&json!({ "wing": "architecture", "room": "stack" }))
    );

    // get_drawer checks wing/room and metadata fallback; falsy error cannot bypass.
    let outside = text_result(&json!({
        "error": "",
        "drawer_id": "d",
        "wing": "hr",
        "room": "salaries",
        "content": "x"
    }));
    assert!(filter_answer(PostFilter::GetDrawer, &outside, &scoped, &Map::new()).is_err());
    let inside_meta = text_result(&json!({
        "drawer_id": "d",
        "metadata": { "wing": "architecture", "room": "stack" },
        "content": "x"
    }));
    assert!(
        filter_answer(
            PostFilter::GetDrawer,
            &inside_meta,
            &room_reader,
            &Map::new()
        )
        .is_ok()
    );

    // list_rooms filters to granted rooms.
    let rooms_ans = text_result(&json!({
        "wing": "architecture",
        "rooms": { "stack": 4, "people": 9 }
    }));
    let filtered_rooms = filter_answer(
        PostFilter::ListRooms,
        &rooms_ans,
        &room_reader,
        &map_from(&json!({ "wing": "architecture" })),
    )
    .map_err(|e| e.0)?;
    assert_eq!(
        result_payload(&filtered_rooms)
            .as_ref()
            .and_then(|p| p.get("rooms")),
        Some(&json!({ "stack": 4 }))
    );

    // diary_read defaults to home wing and agent_name.
    let diary_plan = apply_policy("mempalace_diary_read", &Map::new(), &writer).map_err(|e| e.0)?;
    assert_eq!(
        diary_plan.args,
        map_from(&json!({ "wing": "ti-ledger", "agent_name": "threat-intel" }))
    );
    Ok(())
}

#[test]
fn normalizes_legacy_v1_and_v2_policies_and_caps_fail_closed() -> Result<(), String> {
    let cases = [
        ("read", "all_wings", vec![("*", "read")], "read"),
        ("read", "own_wing", vec![("alert-triage", "read")], "read"),
        (
            "read_write",
            "all_wings",
            vec![("*", "read"), ("alert-triage", "manage")],
            "manage",
        ),
        (
            "read_write",
            "own_wing",
            vec![("alert-triage", "manage")],
            "manage",
        ),
        ("none", "all_wings", vec![], "none"),
    ];
    for (mode, scope, expected_grants, expected_kg) in cases {
        let pol = normalize_policy(&json!({
            "wing": "alert-triage",
            "mode": mode,
            "read_scope": scope,
            "max_calls": "250",
            "max_bytes": "4096"
        }))
        .map_err(|e| e.0)?;
        let actual: Vec<(&str, &str)> = pol
            .grants
            .iter()
            .map(|g| (g.wing.as_str(), g.access.as_str()))
            .collect();
        assert_eq!(actual, expected_grants, "case=({mode}, {scope})");
        assert_eq!(pol.kg_access, expected_kg);
        assert_eq!(pol.home_wing, "alert-triage");
        assert_eq!(pol.max_calls, 250);
        assert_eq!(pol.max_bytes, 4096);
    }

    assert!(normalize_policy(&json!({ "v": 3, "grants": [] })).is_err());
    assert!(
        normalize_policy(&json!({
            "v": 2,
            "grants": [grant("{profile}", "write", None)]
        }))
        .is_err()
    );
    assert!(
        normalize_policy(&json!({
            "v": 2,
            "grants": [grant("{agent}", "read", None)]
        }))
        .is_err()
    );
    assert!(
        normalize_policy(&json!({
            "v": 2,
            "grants": [grant("*", "write", None)]
        }))
        .is_err()
    );
    // Parity: null or non-string kg_access must be rejected, not silently defaulted to "none".
    assert!(normalize_policy(&json!({ "v": 2, "kg_access": null, "grants": [] })).is_err());
    assert!(normalize_policy(&json!({ "v": 2, "kg_access": 123, "grants": [] })).is_err());
    // Invalid/negative caps fail closed.
    assert!(normalize_policy(&json!({ "v": 2, "max_calls": -1, "grants": [] })).is_err());
    assert!(normalize_policy(&json!({ "v": 2, "max_bytes": "nope", "grants": [] })).is_err());

    // Float timeout parsing parity with Python float(os.getenv(...)).
    let def = Duration::from_secs(60);
    assert_eq!(
        parse_upstream_timeout("15.5", def),
        Duration::from_millis(15_500)
    );
    assert_eq!(
        parse_upstream_timeout("0.5", def),
        Duration::from_millis(500)
    );
    assert_eq!(parse_upstream_timeout("invalid", def), def);
    assert_eq!(parse_upstream_timeout("-5", def), def);
    assert_eq!(parse_upstream_timeout("NaN", def), def);
    Ok(())
}

#[test]
fn rejects_type_confused_policy_arguments_fail_closed() -> Result<(), String> {
    let manager = make_policy(&[grant("ti-ledger", "manage", None)], "manage", "ti-ledger")?;
    // Non-string wing/room on update_drawer must not bypass destination check.
    assert!(
        apply_policy(
            "mempalace_update_drawer",
            &map_from(&json!({ "drawer_id": "drawer_ti-ledger_r_1", "wing": 123 })),
            &manager,
        )
        .is_err()
    );
    // Non-string source_drawer_id on kg_add must not bypass precheck.
    assert!(
        apply_policy(
            "mempalace_kg_add",
            &map_from(
                &json!({ "subject": "a", "predicate": "b", "object": "c", "source_drawer_id": 99 })
            ),
            &manager,
        )
        .is_err()
    );
    // Non-string target_drawer_id on create_tunnel must not bypass located check.
    assert!(
        apply_policy(
            "mempalace_create_tunnel",
            &map_from(&json!({
                "source_room": "r",
                "target_wing": "ti-ledger",
                "target_room": "r",
                "target_drawer_id": 7
            })),
            &manager,
        )
        .is_err()
    );
    // Non-string agent_name on diary_read rejected; null/empty defaults to agent_name.
    assert!(
        apply_policy(
            "mempalace_diary_read",
            &map_from(&json!({ "agent_name": 123 })),
            &manager,
        )
        .is_err()
    );
    let diary_null = apply_policy(
        "mempalace_diary_read",
        &map_from(&json!({ "agent_name": null })),
        &manager,
    )
    .map_err(|e| e.0)?;
    assert_eq!(
        diary_null.args.get("agent_name"),
        Some(&json!("threat-intel"))
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn schema_stripping_drawer_location_wing_id_and_redaction_parity() -> Result<(), String> {
    let stripped = strip_pinned(&json!({
        "type": "object",
        "properties": { "wing": {}, "room": {}, "content": {}, "added_by": {}, "agent_name": {}, "source_closet": {} },
        "required": ["wing", "room", "content", "added_by"]
    }));
    let props = stripped
        .get("properties")
        .and_then(Value::as_object)
        .ok_or("missing properties")?;
    assert_eq!(props.len(), 3);
    assert!(props.contains_key("wing"));
    assert!(props.contains_key("room"));
    assert!(props.contains_key("content"));
    assert_eq!(
        stripped.get("required"),
        Some(&json!(["wing", "room", "content"]))
    );
    assert_eq!(strip_pinned(&Value::Null), Value::Null);

    assert_eq!(
        drawer_location_from_result(&text_result(&json!({ "wing": "w1", "room": "r1" }))),
        Some(("w1".to_owned(), Some("r1".to_owned())))
    );
    assert_eq!(
        drawer_location_from_result(&text_result(
            &json!({ "metadata": { "wing": "w2", "room": "r" } })
        )),
        Some(("w2".to_owned(), Some("r".to_owned())))
    );
    assert_eq!(
        drawer_location_from_result(&json!({ "result": { "content": [] } })),
        None
    );
    assert_eq!(
        drawer_location_from_result(&text_result(&json!({ "error": "Drawer not found" }))),
        None
    );
    assert_eq!(
        drawer_location_from_result(&json!({
            "result": { "content": [{ "type": "text", "text": "not json" }] }
        })),
        None
    );

    assert_eq!(
        wing_of_drawer_id("drawer_alert-triage_room_hash"),
        Some("alert-triage")
    );
    assert_eq!(wing_of_drawer_id("tunnel_x_y"), None);
    assert_eq!(wing_of_drawer_id("drawer_only"), None);
    assert_eq!(wing_of_drawer_id(""), None);

    // Redaction: all four patterns + nested items + nested diary + non-content untouched.
    let anthropic = concat!("sk-ant-", "api03-AAAAAAAAAAAAAAAAAAAA");
    let (r1, c1) = redact_args(&map_from(
        &json!({ "content": format!("the key is {anthropic}") }),
    ));
    assert!(c1);
    assert_eq!(
        r1.get("content"),
        Some(&json!(format!("the key is {REDACTED}")))
    );

    let (r2, c2) = redact_args(&map_from(
        &json!({ "content": "host web01 had a failed logon" }),
    ));
    assert!(!c2);
    assert_eq!(
        r2.get("content"),
        Some(&json!("host web01 had a failed logon"))
    );

    let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
    let (r3, c3) = redact_args(&map_from(&json!({
        "items": [{ "content": format!("token {aws}") }],
        "diary": { "entry": format!("used {aws}") },
        "drawer_id": "drawer_a_b_c",
        "room": "eyJabc"
    })));
    assert!(c3);
    assert_eq!(
        r3.get("items")
            .and_then(|v| v.get(0))
            .and_then(|v| v.get("content")),
        Some(&json!(format!("token {REDACTED}")))
    );
    assert_eq!(
        r3.get("diary").and_then(|v| v.get("entry")),
        Some(&json!(format!("used {REDACTED}")))
    );
    assert_eq!(r3.get("drawer_id"), Some(&json!("drawer_a_b_c")));
    assert_eq!(r3.get("room"), Some(&json!("eyJabc")));

    // Deeply nested diary hits recursion guard without stack overflow.
    let mut nested = json!({ "entry": "deep" });
    for _ in 0..40 {
        nested = json!({ "diary": nested });
    }
    let (_, deep_changed) = redact_args(&map_from(&nested));
    assert!(deep_changed);

    // Summarize helper.
    let pol = make_policy(
        &[
            grant("*", "read", None),
            grant("ti-ledger", "manage", None),
            grant("architecture", "write", Some("stack")),
        ],
        "read",
        "ti-ledger",
    )?;
    let summary = summarize(&pol.grants);
    assert_eq!(summary.get("read"), Some(&vec!["every wing".to_owned()]));
    assert_eq!(summary.get("manage"), Some(&vec!["ti-ledger".to_owned()]));
    assert_eq!(
        summary.get("write"),
        Some(&vec!["architecture/stack".to_owned()])
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn security_hardening_fanout_identity_stripping_structured_content_and_kg_redaction()
-> Result<(), String> {
    // High #1: Per-wing room fan-out must enforce SEARCH_FANOUT_CAP.
    let many_rooms: Vec<Value> = (0..=SEARCH_FANOUT_CAP)
        .map(|i| grant("architecture", "read", Some(&format!("room-{i}"))))
        .collect();
    let wide_rooms = make_policy(&many_rooms, "none", "ti-ledger")?;
    let err = apply_policy(
        "mempalace_search",
        &map_from(&json!({ "query": "x", "wing": "architecture" })),
        &wide_rooms,
    )
    .err()
    .map(|e| e.0)
    .unwrap_or_default();
    assert!(err.contains("name a room"));

    // High #2: Write tools that don't overwrite IDENTITY_ARGS must still strip them.
    let manager = make_policy(&[grant("ti-ledger", "manage", None)], "manage", "ti-ledger")?;
    let upd = apply_policy(
        "mempalace_update_drawer",
        &map_from(&json!({
            "drawer_id": "drawer_ti-ledger_r_1",
            "content": "updated",
            "added_by": "operator:admin",
            "agent_name": "spoof",
            "source_closet": "aegis-wing:other"
        })),
        &manager,
    )
    .map_err(|e| e.0)?;
    assert!(!upd.args.contains_key("added_by"));
    assert!(!upd.args.contains_key("agent_name"));
    assert!(!upd.args.contains_key("source_closet"));
    assert_eq!(upd.notes.len(), 3);

    let sup = apply_policy(
        "mempalace_kg_supersede",
        &map_from(&json!({
            "subject": "s",
            "predicate": "p",
            "old_object": "o1",
            "new_object": "o2",
            "source_closet": "spoofed"
        })),
        &manager,
    )
    .map_err(|e| e.0)?;
    assert!(!sup.args.contains_key("source_closet"));

    // High #3: structuredContent stripped and multi-block responses refused fail-closed.
    let room_reader = make_policy(
        &[grant("architecture", "read", Some("stack"))],
        "none",
        "ti-ledger",
    )?;
    let search_with_structured = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{
                "type": "text",
                "text": serde_json::to_string(&json!({
                    "results": [
                        { "wing": "architecture", "room": "stack", "text": "ok" },
                        { "wing": "hr", "room": "salaries", "text": "secret" }
                    ]
                })).unwrap_or_default()
            }],
            "structuredContent": { "results": [{ "wing": "hr", "text": "leaked" }] }
        }
    });
    let filtered_search = filter_answer(
        PostFilter::Search,
        &search_with_structured,
        &room_reader,
        &Map::new(),
    )
    .map_err(|e| e.0)?;
    assert!(
        filtered_search
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .is_none()
    );

    let drawer_with_structured = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{
                "type": "text",
                "text": serde_json::to_string(&json!({
                    "wing": "architecture", "room": "stack", "content": "ok"
                })).unwrap_or_default()
            }],
            "structuredContent": { "leaked": true }
        }
    });
    let filtered_drawer = filter_answer(
        PostFilter::GetDrawer,
        &drawer_with_structured,
        &room_reader,
        &Map::new(),
    )
    .map_err(|e| e.0)?;
    assert!(
        filtered_drawer
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .is_none()
    );

    let multi_block = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": serde_json::to_string(&json!({
                        "wing": "architecture", "room": "stack", "content": "ok"
                    })).unwrap_or_default()
                },
                { "type": "text", "text": "hidden second block" }
            ]
        }
    });
    assert!(
        filter_answer(
            PostFilter::GetDrawer,
            &multi_block,
            &room_reader,
            &Map::new()
        )
        .is_err()
    );

    // Medium #7: KG subject/predicate/old_object and description/summary/title are redacted.
    let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
    let (redacted_kg, changed) = redact_args(&map_from(&json!({
        "subject": format!("key {aws}"),
        "predicate": format!("uses {aws}"),
        "old_object": format!("old {aws}"),
        "description": format!("desc {aws}"),
        "drawer_id": "drawer_a_b_c"
    })));
    assert!(changed);
    assert_eq!(
        redacted_kg.get("subject"),
        Some(&json!(format!("key {REDACTED}")))
    );
    assert_eq!(
        redacted_kg.get("predicate"),
        Some(&json!(format!("uses {REDACTED}")))
    );
    assert_eq!(
        redacted_kg.get("old_object"),
        Some(&json!(format!("old {REDACTED}")))
    );
    assert_eq!(
        redacted_kg.get("description"),
        Some(&json!(format!("desc {REDACTED}")))
    );
    assert_eq!(redacted_kg.get("drawer_id"), Some(&json!("drawer_a_b_c")));
    Ok(())
}
