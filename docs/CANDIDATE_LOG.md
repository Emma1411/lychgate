# Candidate log (dev only)

All trials, in order. Dev is the tuning set; none of these numbers is a result.

| Step | Setting | Dev recall (64 hostile) | Best baseline | Paired gain (95% cluster bootstrap) |
|---|---|---|---|---|
| half-life grid | 30 s / 90 s / 300 s (v0) | 0.53 / 0.56 / 0.52 | B_union 0.52 | not computed; kept 90 s |
| v0 | first prototype | 0.56 | 0.52 | +4.7 (-4.7 to +15.6) |
| v1 | HTTP walk counts only if it fails; volume deviation; rhythm | 0.62 | 0.52 | +10.9 (+3.1 to +20.3) |
| v2 | shared client id / user agent is not an identity | 0.84 | 0.52 | +32.8 (+14.1 to +53.1) |
| v2, official scale, pooled zero-FP calibration | 8 h, 2 x 10,162 benign actors | 0.80 | B_union 0.55 | +25.0 (+9.4 to +43.8) |

Corrections after dev analysis (not family-specific): browser user agents never form an identity key.
Calibration check: thresholds calibrated at the budget boundary on one population gave the candidate
2 false alerts (upper95 6.20 per 10,000) on a fresh population; hence Amendment 4.
Held-out benign population (seed 1003): 0 false alerts for every detector with the pooled zero-FP thresholds.

Frozen state (recorded after the evaluation; see Amendment 5):
- git commit of the candidate (`git rev-parse candidate-frozen`): 63040dededf23e86150637f39e8255a8f349adc6
- SHA-256 of the test events.jsonl: d83fad1ab75fd1c7cca4da7f6a5099971f832bfb5a8802beb830f56745535bef
- SHA-256 of the test benign-only events.jsonl: f7c1ca8116e2f4c4f86e37ee9604548983264ec92e42b01c047476eca92700b5
- Recorded after the evaluation; test split consumed for this candidate lineage.
