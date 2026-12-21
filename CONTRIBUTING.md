# Contributing

The project's main weakness is that one person wrote the attacks, the benign traffic and the detector.
The most valuable contributions reduce that circularity.

## 1. Propose attack scenarios for the next held-out split (blind contributions)

Rules:
- Write the scenario **before reading** eval/lychgate_eval/candidate.py or any threshold. Blind scenarios are what make
  the next test meaningful. Maintainers freeze the split composition before any detector sees it.
- Describe behaviour at the level of traffic metadata (events as defined in docs/EVENT_SCHEMA.md). No exploit code,
  no payloads, no real data of any kind.
- Open an issue with the "Scenario proposal" template: threat story, which identity the attacker uses, per-event
  behaviour (rates, status codes, sequences, tool calls), four variants, what a plain per-IP rule sees, and the
  benign look-alike that should NOT alert.

## 2. Hard negatives

Benign traffic that looks suspicious breaks detectors. Examples we lack: batch jobs with irregular bursts, mobile apps
behind carrier NAT with real diurnal cycles, retry storms of different shapes, monitoring probes. Describe them with the
same template (mark as "benign").

## 3. Baselines and adapters

- A CrowdSec baseline grouped by token (spike/ shows the building blocks).
- Baselines from other tools, calibrated with the same rule.
- Adapters from real logs (nginx, Caddy, OpenTelemetry) to the event schema, with documented field mappings.

## 4. Review the protocol

Read docs/PREREGISTRATION.md and try to break it: unfair baselines, leaks, statistical weaknesses. Amendments are
append-only and dated; changes after results must say so.

## 5. Real-traffic dry runs

Replay the harness on your own logs locally. Never share logs. Sharing only aggregate counts (alerts per 10,000
actors, kinds of entities flagged) is welcome.

## Development

    cd dataset/gen && python -m unittest discover -s tests
    cd ../../eval && python -m unittest discover -s tests

Keep changes small and tested. Do not edit frozen artifacts (preregistration text, recorded hashes); add amendments.
Be respectful in issues and reviews.
