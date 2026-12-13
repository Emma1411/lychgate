# Event schema v2 (draft 2.0)

🇬🇧 English | 🇫🇷 [Français](EVENT_SCHEMA.fr.md)

One event = one request or operation observed **server side**.

## Principles

1. OpenTelemetry attribute names where a convention exists, `lychgate.*` otherwise. Goal: map existing OTel telemetry to events instead of writing a bespoke adapter per stack.
2. Identity first. The IP is one entity key among several, not the unit of detection.
3. No secrets, no content. Tokens are pseudonymized; tool arguments are reduced to shape features.
4. Robust ingestion. Unknown fields are ignored and counted. Missing required fields reject the event and are counted. Neither is ever fatal.

## Pinned conventions

- MCP attributes: OpenTelemetry GenAI semantic conventions, `docs/gen-ai/mcp.md`. Status: Development (read on 2026-12-07). It references core semantic conventions v1.45.0.
- HTTP, network, client, server and error names come from the core conventions.
- Before freezing v2.0: regenerate the list of OTel names used in this document from the registry and diff it against the table below (a few HTTP body-size names are written from memory). Any upstream rename means a schema version bump.

## Event kinds

- HTTP event: has `http.request.method`, `url.path`, `http.response.status_code`.
- MCP event: has `mcp.method.name`. A `tools/call` also requires `gen_ai.tool.name`.
- An MCP call carried over HTTP may have both.
- Always required: `lychgate.schema_version`, `timestamp`, `client.address`.

## Fields

| Field | Origin | Notes |
|---|---|---|
| `lychgate.schema_version` | lychgate | `"2.x"` |
| `timestamp` | lychgate | RFC 3339, time observed by the producer |
| `lychgate.event_id` | lychgate | required in datasets (join key with labels), optional in production |
| `lychgate.source` | lychgate | producer id (nginx, mcp-middleware-node, ...) |
| `client.address`, `client.port` | OTel | caller address as seen behind trusted proxies |
| `http.request.method`, `url.path`, `url.query`, `http.response.status_code` | OTel | `url.query` is discouraged (may hold secrets) |
| `http.request.body.size`, `http.response.body.size` | OTel | volume / exfiltration signals |
| `lychgate.route` | lychgate | templated route, e.g. `/api/v1/orders/{id}` |
| `user_agent.original` | OTel | capped at 512 chars |
| `network.transport`, `network.protocol.name`, `network.protocol.version` | OTel | |
| `mcp.method.name`, `mcp.session.id`, `mcp.protocol.version`, `mcp.resource.uri` | OTel MCP | resource URIs are high cardinality: normalize before using as a key |
| `gen_ai.operation.name`, `gen_ai.tool.name` | OTel GenAI | `execute_tool` for tool calls |
| `jsonrpc.request.id` | OTel | per request, NOT an identity |
| `rpc.status_code`, `error.type` | OTel | see detection notes |
| `lychgate.identity.token_id` | lychgate | pseudonymous credential id |
| `lychgate.identity.client_id` | lychgate | application or agent (e.g. OAuth client_id) |
| `lychgate.identity.subject` | lychgate | delegating user, pseudonymized |
| `lychgate.identity.session_id` | lychgate | application session if distinct from `mcp.session.id` |
| `lychgate.agent.declared_name` | lychgate | what the caller claims to be |
| `lychgate.agent.verification` | lychgate | none, signature_valid, signature_invalid, rdns_confirmed, rdns_failed, ip_range_match, ip_range_mismatch |
| `lychgate.args.shape` | lychgate | see below |
| `lychgate.transient.numeric_ids` | lychgate | in memory only, see below |
| `lychgate.signal.injection` | lychgate | external signal (score 0-1), see below |

## Identity model

Entity keys the engine scores independently and links in alerts: `token`, `client`, `subject`, `session`, `ip`, and a derived `ua_fp` (hash of the normalized user agent).

Why several levels: a stolen token, a hijacked agent and a compromised user look different. A stolen token appears from new IPs with the same `client_id`; a hijacked agent keeps its token and IP but changes its tool sequence; a compromised user keeps their identity but the `client_id` is unexpected.

Rules:
- `token_id` is produced as a truncated HMAC of the credential with a secret held by the producer. Raw credentials never enter lychgate.
- New identities are scored from day one but start in probation (policy, not schema): their alerts do not trigger enforcement alone.
- Linking identities (shared ASN, TLS fingerprint, rhythm) is future work, not in v2.0.

## Arguments: shape, not values

A hash of the arguments is blind to enumeration: `get_invoice(1001)`, `get_invoice(1002)` give unrelated hashes. So producers emit `lychgate.args.shape` instead: sorted argument names, a type per argument, a length class (`0`, `1-8`, `9-32`, `33-128`, `129-512`, `513+`) and a value class (`numeric_id`, `uuid`, `email_like`, `path_like`, `url`, `free_text`, `enum_like`, `empty`). No values.

Sequence features (same / +1 / monotonic / random) need values. `lychgate.transient.numeric_ids` lets a trusted co-located producer pass numeric ids; the engine derives the delta class per (identity, tool, argument) and drops the values immediately. They are never persisted, logged, put in alerts or in datasets.

Raw `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result` and `gen_ai.prompt.variables` are marked sensitive and opt-in by OpenTelemetry. lychgate strips them at ingestion and counts them.

## Detection notes taken from the OTel MCP spec

- On server spans the spec says JSON-RPC codes `-32700`, `-32600`, `-32601`, `-32602` (also returned for an unknown tool) and `-32002` should not be treated as errors. Span status therefore hides probing and tool-name enumeration. Detectors must read `rpc.status_code` directly.
- `mcp.session.id` is a grouping key, not proof of identity: a caller can open new sessions at will.
- stdio transport (`network.transport = pipe`) has no network caller: out of scope for v1.
- Trace context may travel in `params._meta` (`traceparent`). It is optional, but lets alerts link to traces.

## External signals

Prompt-injection scoring is not computed by lychgate. A guardrail or WAF may attach `lychgate.signal.injection` (`source`, `score`, optional `label`); the engine treats it as one weighted signal.

## Limits

- Field limits are in `docs/schemas/event.v2.schema.json` (for example `url.path` 2048, `user_agent.original` 512, `gen_ai.tool.name` 128).
- Events larger than 16 KB are rejected (ingestion limit, not enforced by the schema).
- Rejections and unknown fields are counted per source and exposed as metrics.

## Versioning and legacy

- SemVer. 2.x only adds optional fields. Renaming or removing a field bumps the major version.
- The spike log format is legacy (spike only): `ts` -> `timestamp`, `src_ip` -> `client.address`, `token_id` -> `lychgate.identity.token_id`, `method` -> `http.request.method`, `path` -> `url.path`, `status` -> `http.response.status_code`.

## Labels (benchmark only)

Labels never appear in events. They live in `labels.jsonl`, joined on `lychgate.event_id`. The label schema is updated alongside dataset v0 (entity keys become token, client, subject, session, ip, ua_fp).

## Open questions

1. Numeric-id deltas: engine side (trusted co-located producer) or producer SDK side?
2. Accept OTLP directly in v1, or JSONL first with a documented mapping?
3. Tool-name enumeration: learn the valid tool set from `tools/list` events, or ask the operator to declare it?
4. Which linking features (ASN, TLS fingerprint, rhythm) are worth the privacy cost?