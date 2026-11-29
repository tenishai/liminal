# liminal Status — 2026-06-11

> **HISTORICAL SNAPSHOT, kept for the record.** This is where the repo stood on
> 2026-06-11, four days in. It is months out of date: the test count below is
> 176 against a suite that now runs several hundred, and everything landed
> since — scope-gated federated targets, the multi-issuer trust registry, the
> SQLite policy store, the federation admin surface — is absent from the "not
> built yet" list. **Read README.md for what liminal is today.** This file is
> not maintained.

First commits laying the foundation. Working from `docs/design.md` (the
proposal carried over from the Cabal workspace).

## Headline

- **GitHub**: https://github.com/tenishai/liminal — private, MCP server landing.
- **Tests**: 176 passing, ~1.1s.
- **Handlers shipped**: `scratchpad` (per-agent k/v notes), `web` (allowlisted HTTP fetch with SSRF defense), `files` (scoped read/write/list/exists with path-traversal defense), `memory` (techne-backed knowledge recall + commit), `notify` (transport-agnostic notifications; webhook in v1).
- **Credential plumbing complete**: `cabal_tool_extras` JWT claim → Context.extra; `CabalCoreCredentialResolver` fetches per-(persona, handler) secrets from Cabal Core with TTL caching.
- **CLI works**: `liminal version`, `liminal list-handlers --cards`, `liminal serve` round-trip.
- **MCP server works end-to-end**: handshake, JWT auth, tools/list, tools/call, per-(persona, agent) isolation.
- **MCP client lib ships**: sync `MCPClient` + async `AsyncMCPClient` — any consumer (Cabal, third-party) imports `liminal.client` for a typed surface.

## What landed in this commit (Phase Z)

| Layer | File(s) | What it ships |
|---|---|---|
| protocol | `src/liminal/protocol/{handler,context,tool,card}.py` | Handler Protocol, Context dataclass, ToolSpec / ToolResult pydantic models, CapabilityCard schema + validator |
| registry | `src/liminal/registry/discover.py` | Entry-point group discovery (`liminal.handlers`), per-handler fail-open error handling, name-keyed Registry, explicit-register escape hatch for tests |
| dispatch | `src/liminal/dispatch/local.py` | InProcessDispatcher; list_tools prefixes with handler name; handler exceptions become ToolResult.failure not propagating raises |
| handlers | `src/liminal/handlers/scratchpad.py` | Reference handler — per-(identity, agent) ephemeral notes, no credentials, full set / get / list / clear |
| cli | `src/liminal/cli.py` | `liminal version` + `liminal list-handlers [--cards]` + `liminal serve` |
| docs | `docs/design.md` | The original proposal, vendored from cabal workspace |

## What landed in Phase AA — MCP HTTP server

| Layer | File(s) | What it ships |
|---|---|---|
| server/mcp_types | `mcp_types.py` | JSON-RPC envelope + InitializeParams/Result, ToolsListResult, ToolCallParams/Result, ServerInfo, error codes (-32700..-32603 standard + -32001..-32003 server-defined) |
| server/auth | `auth.py` | JWTVerifier Protocol; StaticKeySetVerifier (tests) and URLJWKSVerifier (prod) with TTL cache + kid-miss refresh. Returns VerifiedClaims{identity, agent_name, raw} extracted from cabal_persona + sub claims |
| server/routes | `routes.py` | POST /mcp dispatching initialize / notifications/initialized / ping / tools/list / tools/call; auth gate skips public methods; tool_call resolves credentials via injectable callable and builds Context for the dispatcher. GET /healthz |
| server/app | `app.py` | create_app(jwt_verifier, registry, credential_resolver, server_name) — registry defaults to discover_handlers(), credential_resolver defaults to None (empty credentials) |

## What landed in Phase BB — MCP client lib

| Layer | File(s) | What it ships |
|---|---|---|
| client/mcp | `mcp.py` | `MCPClient` (sync) + `AsyncMCPClient` (async), same surface: `initialize`, `list_tools`, `call_tool`, `ping`. Auto-handshake on first authenticated call. `token_provider` is a callable invoked per request — short-lived JWTs refresh transparently. Errors split into `MCPTransportError` (network/HTTP) vs `MCPRemoteError` (JSON-RPC error body); base `MCPError` catches either. `Tool` and `ToolCallOutcome` dataclasses make the typed surface usable. |
| client/__init__ | `__init__.py` | Public re-exports. |

## What works end-to-end now

- A package declares `[project.entry-points."liminal.handlers"]` with a
  `name = "module:get_handler"` line.
- `pip install`-ing the package registers it.
- `liminal list-handlers` shows it.
- `InProcessDispatcher.dispatch(tool_name="<handler>.<tool>", payload, ctx)`
  invokes it with the right Context (identity, agent, credentials).
- Failures inside the handler don't propagate; they come back as
  ToolResult.failure with a readable message.
- Per-(identity, agent_name) isolation in scratchpad is enforced + tested.

## What landed in Phase EE — memory handler

| Layer | File(s) | What it ships |
|---|---|---|
| handlers/memory | `memory.py` | `memory.recall(query, limit?)` + `memory.commit(content, type?, tags?, confidence?)`. Lazy techne import — handler usable even when techne isn't installed (every dispatch returns a structured "techne not available" error rather than crashing). Query sanitizer mirrors Cabal's TechneMemoryStore (strip FTS5 specials, drop stopwords, OR-join) so personas using this handler and Archivist's direct path see identical recall semantics. `type` enum validated against techne's VALID_TYPES (fact/decision/pattern/evaluation/procedure); `confidence` against low/medium/high; missing DB on first commit gets bootstrapped via `techne.init_db`. Per-persona `ctx.extra["memory.db_path"]` override. |
| entry-points | pyproject.toml | `memory = "liminal.handlers.memory:get_handler"` |
| deps | (dev) | sibling-installed `techne` for tests (`pip install -e ../techne`) |

18 new tests across query sanitizer (4 cases), pre-flight refusals
(no DB, empty query, all-stopwords, empty content, invalid type,
invalid confidence, non-string tags), roundtrip (commit then recall
finds it), limit clamp at 50, auto-init DB on first commit, per-
persona DB override, techne-not-importable error path, entry-point
discovery + card shape.

## What landed in Phase DD — files handler

| Layer | File(s) | What it ships |
|---|---|---|
| handlers/files | `files.py` | `files.read` / `files.write` / `files.list` / `files.exists`. Allowlist of operator-resolved absolute path prefixes; every request: (1) must be an absolute path, (2) rejects `..` segments, (3) `expanduser().resolve()` then check the resolved path is under one of the allowlist prefixes. Symlinks that escape the allowlist are caught at resolve(). Read size cap with truncate, write size cap with refuse-before-touch, list entry cap. Per-persona `ctx.extra["files.allowed_paths"]` swaps the default for that dispatch. Empty default allowlist refuses everything — safe default for a freshly-installed liminal. `files.write` refuses agent-instruction files (CLAUDE.md, CLAUDE.local.md, AGENTS.md, GEMINI.md, .cursorrules, anything under `.claude/`; case-insensitive, requested and resolved path) unless the server-side grant holds `files:protected_writes`; every decision on such a path is logged, and in sovereign mode also recorded through `policy_store.record_access` (#108). The same grant covers code-execution paths (`.git/`, `.mcp.json`, `.claude.json`, `.gemini/`, `.vscode/mcp.json`; and, from #155, `.envrc`, `.vscode/tasks.json`, `.vscode/settings.json`, `*.code-workspace` (#270), `.pre-commit-config.yaml`, lefthook's configs and `.husky/`), other tools' instruction files, any hard-linked regular file (when the extra link exists at the check; a link made after the open-time re-check and before the write ends is not caught), and operator fnmatch patterns from `LIMINAL_FILES_PROTECTED_PATTERNS`, which add to the built-ins and cannot remove them (#110). |
| entry-points | pyproject.toml | `files = "liminal.handlers.files:get_handler"` |

26 new tests across safety (empty allowlist, relative path, `..`
segment, outside allowlist, symlink escape, empty path), read (text,
missing, on-dir, truncate, caller cap reduces), write (creates,
mkdir parents, no-create flag, oversized refused before touching disk,
outside allowlist, non-string content), list (entries + sort,
truncate, missing, on-file), exists, per-persona override, entry-point.

## What landed in Phase CC — web handler

| Layer | File(s) | What it ships |
|---|---|---|
| handlers/web | `web.py` | `web.fetch` + `web.head` with: hostname allowlist (wildcards, exact, glob, suffix; case-insensitive), private-IP denylist enforced via DNS resolution + IP-family check (catches DNS rebinding + metadata-service pivots), response-size cap with stream-and-truncate, content-type allowlist (text/json/html by default), follow_redirects=False so a 302 can't dump us into a denied host. Per-persona `ctx.extra["web.allowed_hosts"]` overrides the handler default — Cabal forwards it when wired. |
| entry-points | pyproject.toml | `web = "liminal.handlers.web:get_handler"` |

21 new tests across allowlist matcher (4 cases), pre-flight refusals
(scheme / empty URL / not-in-allowlist), SSRF defense (loopback,
metadata service, RFC1918, DNS failure), fetch happy path
(text + json), size cap + caller-supplied max_bytes cap, content-type
refusal of image, HEAD round-trip, per-persona ctx.extra override,
entry-point discovery, capability-card shape.

## What's NOT built yet — next targets

- **Subprocess JSON-RPC mode** (scale mode): the same Handler contract, but
  with the handler running in a separate process. Adds crash-loop circuit
  breaker (5 in 60s → QUARANTINED). Phase 2.
- **`toolset.yaml`** loader: per-persona handler allowlists.
- **`patterns` handler**: Architect pattern corpus surface.

## Sibling-checkout convention

Matches Cabal D-008. Operators clone all three repos as siblings:

```
parent/
├── cabal/
├── liminal/
└── techne/
```

Cabal integration (when it lands) will use `pip install -e ../liminal` the
same way it currently does `pip install -e ../techne`. PyPI publish gates
public release of all three (see Cabal's STATUS.md checklist).
