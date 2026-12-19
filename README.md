# HELIOSPHERE SECURITY GRAYMATTER

Per-run RBAC, wing/room pinning, search fan-out scoping, and credential-redacting MCP broker for MemPalace.

MemPalace does not enforce per-caller authorization natively (`wing` and `added_by` are ordinary tool arguments). `graymatter` sits in front of MemPalace on two isolated ports:

- **`:8765` (agent MCP surface):** Authenticates per-run `Bearer run-<id>:<token>` credentials against Redis, enforces fail-closed tool allowlists and wing/room grants, verifies live drawer locations before mutations, scrubs credential-shaped text via [`eclipse`](../eclipse/), meters call and byte caps, and streams audit events to Redis.
- **`:8766` (governance surface):** Authenticated platform admin surface (`/admin/call`, `/admin/tools`) that still refuses non-scopable forbidden tools and redacts operator writes.

## Usage

```sh
MEMPALACE_MCP_HTTP_TOKEN=... MEMORY_BROKER_ADMIN_TOKEN=... ./graymatter
./graymatter healthcheck
```

## Verification

```sh
./check.sh
```

## License

Licensed under [GPL-3.0-only](LICENSE). See [TRADEMARKS.md](TRADEMARKS.md) for trademark terms.
