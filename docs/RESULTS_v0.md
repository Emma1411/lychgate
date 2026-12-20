# Results v0 (preregistered run, candidate v2 frozen)

Window 8 h, calibration: pooled dev benign replays (2 x 10,162 actors), zero false alerts rule.
Test split: 64 hostile actors in 16 held-out clusters (4 families x 4 variants); benign replay: 10,162 actors.

| Detector | Recall | 95% CI (clusters) | Median TTD | Benign false alerts (10,162) | Benign blocked |
|---|---|---|---|---|---|
| B0a ip rate | 16/64 = 0.25 | 0.06 - 0.50 | 13.4 s | 0 | 0 |
| B0b ip auth failures | 8/64 = 0.12 | 0.00 - 0.31 | 2.6 s | 0 | 0 |
| B2 token EWMA | 0/64 = 0.00 | - | - | 0 | 0 |
| B_union (B0b or B2) | 8/64 = 0.12 | 0.00 - 0.31 | 2.6 s | 0 | 0 |
| lychgate candidate v2 | 48/64 = 0.75 | 0.50 - 0.94 | 17.5 s | 6 (3 actors) | 3 (mixed set: 10) |

Paired gain of the candidate over the best baseline: +50.0 points (95% +25.0 to +75.0).

| Criterion | Result |
|---|---|
| G1 | PASS |
| G2 | not met (17.5 s vs 13.4 s) |
| G3 / budget | not met (upper95 11.65 per 10,000 by alerts; 3 benign actors blocked) |
| G4 | not assessed |

By family (candidate / best baseline): agent_impersonation 16/16 / 16/16, distributed 16/16 / 0/16,
mcp_read_then_export 16/16 / 0/16, low_and_slow 0/16 / 0/16.

Caveats: synthetic data written by one author, who also wrote the test families and the schema fields
the candidate uses; benign traffic is a model, not real traffic. The 16/16 results reflect this.
The candidate's false alerts come from benign integrations with sync cycles shorter than the range
seen in calibration: calibration did not transfer under a benign distribution shift.
Not covered: low-and-slow abuse, prompt-injection and attack-on-defender families, a real-traffic test.

Reproduce: see docs/CANDIDATE_LOG.md and eval/README.md (commands, seeds, hashes).
