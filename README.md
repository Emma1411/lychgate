# lychgate

🇬🇧 English | 🇫🇷 [Français](README.fr.md)

Open-source behavioral detection and evaluation benchmark for API and MCP traffic from AI agents.

**Status: pre-alpha. The core hypothesis is not validated yet.** Nothing here is production-ready. The plan and the success criteria are public in [docs/PREREGISTRATION.md](docs/PREREGISTRATION.md).

## Why

Agent traffic does not map cleanly to IP addresses: rotating or shared cloud IPs, spoofed browser headers, long sessions, sequences of tool calls. Most open-source tooling keys on the IP. lychgate explores detection keyed on the **identity** (client, delegating user, session, token) instead, and measures whether that actually helps.

## Approach

- Entity-level risk score with time decay; alerts are explainable (events, rule, score, window).
- Out-of-band by default (consumes logs/telemetry, fail-open). Events follow OpenTelemetry conventions, including the MCP ones (pinned version, still in Development).
- Complementary to CrowdSec and WAFs, not a replacement.
- Defensive agents (triage, investigation) may propose actions, never execute them. Their own security is tested in the benchmark.

## Deliverables, in order

1. A public, labeled benchmark of agent / human / attack traffic, with hard negatives, and an evaluation harness.
2. Baselines: IP-only, CrowdSec grouped by token, per-token EWMA.
3. A reference implementation, only if it beats the baselines (see the preregistration).
4. Adapters and a dashboard.

## Non-goals

- No content inspection. Prompt injection is treated as an external signal, not computed here.
- No inline blocking in v1.
- No LLM in the detection path.
- No multi-tenant mode in v1.

## Honesty note

Metrics on synthetic data measure the coverage of our scenarios, not production performance. Replay on your own logs in dry-run is the intended validation.

## Contributing

The most useful contributions right now: attack scenarios, hard-negative (legitimate) traffic profiles, baselines, and attempts to break the evaluation. Read the preregistration first.

## License

Apache-2.0