# lychgate dataset (v0)

🇬🇧 English | 🇫🇷 [Français](README.fr.md)


Synthetic, labeled API and MCP traffic. Metrics on it measure the coverage of our scenarios, not production performance.

## Generate

    cd dataset/gen
    python -m unittest discover -s tests          # 10 tests
    python -m lychgate_gen.cli --split dev  --preset default --out ../out/dev
    python -m lychgate_gen.cli --split test --preset default --out ../out/test

Presets: tiny (1 h, golden set), small (2 h), default (8 h, about 190k events, 268 actors of which 64 hostile).
Every preset covers all 16 (family, variant) clusters per split (4 families x 4 variants).

Benign-only replay for the alert budget (see PREREGISTRATION, Amendment 1):

    python -m lychgate_gen.cli --split dev --preset default --no-hostile \
      --benign-counts human=8500,integration=200,retry=130,crawler=12,agent=1200,dev=120 \
      --out ../out/dev-benign-large

## Files per run

- events.jsonl: events in schema v2 (docs/schemas/event.v2.schema.json), the only file a detector may read
- labels.jsonl: one label per event (event_id, actor_id, phase), kept out of the stream
- actors.json: actor-level truth (class, scenario, family, variant, attack window, entity keys)
- manifest.json: seed, preset, counts, SHA-256 of events.jsonl

## Splits (frozen by the preregistration)

- dev families (tuning): credential_stuffing, endpoint_enumeration, scraping, token_abuse
- test families (never used to tune): distributed, low_and_slow, agent_impersonation, mcp_read_then_export
- not in v0, reported separately later: prompt_injection, attack_on_defender, unique_key_flood

Do not record the test SHA-256 in docs/PREREGISTRATION.md until the harness is validated on dev only.

## Hard negatives included

CGNAT (many users behind a few IPs), integrations walking ids sequentially at a regular rhythm, 401 retry storms after token expiry, a verified crawler with a regular sequential rhythm, legitimate LLM agents calling tools over MCP, a developer debugging with 401/403/404.

The CGNAT pool grows with the population (about 12 users per shared address).

## Known limits

- One author wrote both the generator and the rules to come: circularity risk. Outside contributions of scenarios are the main mitigation.
- Benign test traffic reuses the dev profiles with widened ranges and another seed; it is not independent.
- Synthetic addresses (10.x.x.x): no ASN or geography. No daily cycle.
- Mixed sets have about 24% hostile actors at the default preset, far above real base rates. Use them for recall and time to detect, never for false-alert rates.
- The generator holds everything in memory (about 2.4 GB for 7,760 actors over 2 h). A streaming writer is still to do.
