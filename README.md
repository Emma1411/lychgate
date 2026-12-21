# lychgate

An open, reproducible benchmark for detecting abusive traffic from AI agents on APIs and MCP servers,
with baselines, a preregistered evaluation protocol, and one experimental detector.

**Status: pre-alpha research. There is no production engine here.** The results below come from a
preregistered run on synthetic data. The experimental detector passed one criterion and failed two.

## Why

Agent traffic does not map cleanly to IP addresses: rotating or shared cloud IPs, spoofed browser headers,
long sessions, sequences of tool calls. Most open tooling keys on the IP. lychgate asks a measurable
question: does detection keyed on identities (token, client, user agent) and on agent/MCP-specific signals
beat simple baselines at the same false-alert budget, and does it survive a shift in benign traffic?

## Results of the preregistered run (candidate v2, frozen before the test split was generated)

Window 8 h. Calibration: smallest threshold with zero false alerts on two pooled benign replays
(2 x 10,162 actors). Test: 64 hostile actors in 16 held-out clusters, plus a separate benign-only replay
of 10,162 actors generated with a wider benign parameter range.

| Detector | Recall (64 hostile) | 95% CI | Benign actors blocked (10,162) |
|---|---|---|---|
| B0a: per-IP request rate | 0.25 | 0.06 - 0.50 | 0 |
| B0b: per-IP auth failures | 0.12 | 0.00 - 0.31 | 0 |
| B2: per-token EWMA | 0.00 | - | 0 |
| B_union: B0b or B2 | 0.12 | 0.00 - 0.31 | 0 |
| lychgate candidate v2 | **0.75** | 0.50 - 0.94 | **3** |

| Criterion | Outcome |
|---|---|
| G1: gain of at least 15 points over the best baseline (paired, lower bound at least 5) | **Met**: +50.0 points (95% +25.0 to +75.0) |
| G2: median time to detect not worse than the best baseline | Not met (17.5 s vs 13.4 s) |
| G3: false-alert budget (at most 5 per 10,000 actors, upper 95% bound) and at most 1 benign actor blocked per 10,000 | **Not met**: 3 benign actors flagged, upper bound 11.65 per 10,000 |
| G4: installation test by external users | Not assessed |

What this shows, and what it does not:
- The candidate detects all actors in three of four held-out attack families (agent impersonation, distributed abuse
  behind one identity, MCP read-then-export). B0a also detects agent impersonation; the baselines miss the distributed
  and MCP families entirely.
- It misses low-and-slow abuse, like every baseline.
- Its calibration did not survive a shift in benign traffic: three benign sync integrations with cycles
  shorter than anything seen in calibration were flagged. The baselines were not.
- The author wrote both the held-out attack families and the schema fields the candidate relies on.
  The candidate's perfect scores on three families partly reflect that. The benign traffic is a model,
  not real traffic. None of this is evidence of performance in production.

Full details, protocol deviations and the post-mortem: [docs/RESULTS_v0.md](docs/RESULTS_v0.md),
[docs/PREREGISTRATION.md](docs/PREREGISTRATION.md) (amendments 1 to 5), [docs/CANDIDATE_LOG.md](docs/CANDIDATE_LOG.md).

## What is in the repository

    docs/                 preregistration, event schema (OpenTelemetry-aligned), results, candidate log
    dataset/gen/          synthetic traffic generator (streaming, deterministic), unit tests
    eval/                 evaluation harness: baselines, candidate, calibration, paired comparison, tests
    spike/                feasibility check: CrowdSec scenarios grouped by token (Linux/WSL)
    tools/                JSON Schema validator for events

## Reproduce

Python 3.9+ (tested on 3.12). The generator and harness have no dependencies; the validator needs
`pip install "jsonschema[format]"`.

    cd dataset/gen
    python -m unittest discover -s tests
    python -m lychgate_gen.cli --split dev --preset small --out ../out/dev-small
    cd ../../eval
    python -m unittest discover -s tests

Official-scale run (about 2 million events per benign replay, about 1 GB of disk and 1.3 GB of RAM each):

    cd dataset/gen
    python -m lychgate_gen.cli --split dev --preset default --no-hostile --seed 1001 --benign-counts human=8500,integration=200,retry=130,crawler=12,agent=1200,dev=120 --out ../out/dev-benign-8h-s1001
    python -m lychgate_gen.cli --split dev --preset default --no-hostile --seed 1002 --benign-counts human=8500,integration=200,retry=130,crawler=12,agent=1200,dev=120 --out ../out/dev-benign-8h-s1002
    cd ../../eval
    python -m lychgate_eval.cli calibrate --mode zero --detectors b0a,b0b,b2,lg --benign ../dataset/out/dev-benign-8h-s1001,../dataset/out/dev-benign-8h-s1002 --out ../dataset/out/thresholds-final.json

The v0 test split is consumed (see below). Its SHA-256 values are recorded in docs/CANDIDATE_LOG.md so that anyone
can regenerate it and verify the reported numbers.

## Method in short

- Events follow an OpenTelemetry-aligned schema (docs/EVENT_SCHEMA.md). No payload content, no raw credentials.
- Detection is scored per entity (token, client, ip, user agent). A hostile actor is detected if an alert fires on
  one of its entities inside its attack window; benign actors owning an alerted entity count as blocked.
- Every detector is calibrated by the same rule and evaluated at an equal, preregistered false-alert budget.
- Confidence intervals resample scenario clusters (family x variant), not events. The key comparison is paired.

## Known limitations

- Synthetic data from a single author. Real traffic has a benign tail nobody has measured here.
- The v0 test split is consumed. A new candidate needs a new preregistered split.
- Not yet covered: low-and-slow detection, prompt-injection and attack-on-defender families, a CrowdSec baseline,
  a real-traffic dry-run.

## Contributing

The most useful thing right now is **scenarios written by people who have not seen the candidate**, for the next
held-out split. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0
