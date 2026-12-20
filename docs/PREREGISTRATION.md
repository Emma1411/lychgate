# Preregistration v1

🇬🇧 English | 🇫🇷 [Français](PREREGISTRATION.fr.md)

Committed before any experiment result exists. Changes after results are allowed only as dated amendments (section 8); the original thresholds stay visible.

## 1. Hypotheses

- H1: entity-level scoring beats IP-keyed detection on token-centric scenarios at equal alert budget.
- H2: cumulative multi-signal scoring beats the best simple per-entity baseline. If it does not, the added complexity is not justified.
- H3: a first-time user reaches a useful alert in 15 minutes or less.

## 2. CrowdSec spike (timebox: 1 day)

Question: can CrowdSec express the core detections with scenarios grouped by token?

- Q1: "one token used from N distinct IPs in a window" (distinct + groupby on token)
- Q2: "one token enumerating many distinct normalized paths" (distinct on path)
- Q3: cumulative weak signals per token (bayesian or conditional bucket)
- Q4: can a decision target a non-IP scope (token/identity)?
- Q5: can a bouncer act on that scope (revoke or restrict a token)?

Outcomes:
- Q1-Q3 all reproducible: plan B becomes the default (CrowdSec MCP collection + token-aware bouncer + the benchmark). The engine is built only if the benchmark later shows a measured gap.
- Q3 not reproducible (cumulative scoring with decay across heterogeneous signals): the engine is justified on that specific delta.
- Q4/Q5 negative: a token-level enforcer is a distinct contribution regardless of detection.

Record the result in spike/RESULT.md with the exact scenarios used.

## 3. Evaluation protocol

- Unit: the actor, not the event. A hostile actor is detected if an alert fires on one of its entities during its attack phase. A benign actor is a false positive if an alert fires on one of its entities.
- Alert budget: at most 5 alerts per 10,000 active actors per day, measured on benign replay that includes the hard negatives (CGNAT, verified crawlers, high-volume integrations, retry storms after token expiry, legitimate LLM agents).
- Metrics at equal budget: actor-level recall, precision, median time to detect, legitimate actors that enforce-mode would have blocked.
- Uncertainty: 95% confidence intervals by cluster bootstrap over scenario templates, not over events. Report the effective sample size.

Baselines:
- B0: IP-only thresholds
- B1: CrowdSec scenarios grouped by token (from the spike)
- B2: per-token EWMA / z-score
- B3: Navil, only if traffic can be replayed against it (optional)

## 4. Dataset splits (frozen now)

- Dev families (used to tune): credential_stuffing, endpoint_enumeration, scraping, token_abuse.
- Test families (never used to tune): distributed, low_and_slow, agent_impersonation, mcp_read_then_export.
- Reported separately: prompt_injection (external signal), attack_on_defender (defender security test), unique_key_flood (robustness).
- The test set is generated once; its SHA-256 is recorded here at freeze time: TODO.
- Part of the benign traffic comes from real agents calling mock MCP servers.
- An adaptive white-box attacker (knows the rules) is evaluated separately; report evasion cost.

## 5. Go / no-go thresholds

On the test families, at the alert budget above, against the best of B0-B3:

- G1: recall at least +15 points absolute, with the lower bound of the 95% CI at least +5 points.
- G2: median time to detect not worse than the best baseline.
- G3: at most 1 legitimate actor per 10,000 would be blocked in enforce simulation.
- G4: at least 3 external testers (outside the author's circle); median time from git clone to the first alert naming the injected hostile identity is 15 minutes or less, and no tester exceeds 30 minutes.

Decision:
- GO engine: G1-G4 all met.
- GO plan B: spike Q1-Q3 positive and G1 not met against B1/B2.
- NO-GO engine: publish the benchmark and baselines only.

## 6. Anti-circularity rules

- Split by scenario family, never by random seed.
- The test set is not inspected during development.
- No rule, threshold or prompt is changed after viewing test results without an amendment.
- Synthetic results are reported as scenario coverage, not production performance.

## 7. Deadline

Go/no-go decision date: YYYY-MM-DD (set to about 6 weeks after the first commit; slipping requires an amendment).

## 8. Amendments

### Amendment 1 (2026-12-13, before any benchmark result)

Reason: sample size. With zero false alerts among N benign actors, the one-sided
95% upper bound on the false-alert rate is about 3/N (one false alert: 4.7/N).
The mixed dev/test sets hold about 200 benign actors, so they cannot support a
budget of 5 per 10,000.

Change to section 3 (alert budget):
- The budget is measured on a separate benign-only replay of at least 10,000
  benign actors (generator: --no-hostile --benign-counts ...), over the standard
  8-hour window.
- Unit: alerts per 10,000 benign actors per 8-hour window (no extrapolation to a day).
- The criterion uses the exact one-sided 95% Poisson upper bound of that rate: it must be <= 5.
- The alert threshold is calibrated on the dev benign-only replay and applied
  unchanged to the test families.

Note: 5 per 8 hours is about 3x more lenient per hour than the original "5 per day".
Stricter alternative (2 per window) would need about 25,000 benign actors.

### Amendment 3 (2026-12-14, before any test-split result)

Candidate protocol.
1. Candidate v0 (tag candidate-v0) on dev: recall 0.56 vs best baseline B_union 0.52,
   paired gain +4.7 points (cluster bootstrap 95%: -4.7 to +15.6). Recorded as history.
2. At most two further candidate iterations on dev, using only signals defined on schema
   fields and independent of any scenario family (identity baseline deviation, rhythm
   regularity, route novelty).
3. Then freeze: record the git commit hash and the SHA-256 of the test events here, generate
   the test split once, run evaluate once, and report the outcome whatever it is.
4. No change to thresholds, weights or half-life after seeing test results.
5. Disclosure: the same author wrote the test families and the schema fields the candidate
   uses (verification state, -32602 probing, id deltas). A pass on test partly reflects this
   and must be reported with that caveat.

### Amendment 4 (2026-12-20, before any test-split result)

1. Calibration rule (all detectors, same rule): the threshold is the smallest one producing
   zero false alerts on the POOLED dev benign-only replays (2 seeds x 10,162 actors, 8 h window).
   Rationale: calibrating at the budget boundary and then trying to demonstrate that same
   boundary on a similar-sized population fails by construction (observed: the candidate
   had 2 false alerts, upper95 6.20 per 10,000, on a fresh dev population).
2. Budget demonstration: on a benign-only replay held out from calibration (dev seed 1003
   for the rehearsal; the test-parameter benign replay for the official run), the exact
   one-sided 95% Poisson upper bound of false alerts per 10,000 benign actors must be <= 5
   (at most 1 false alert among about 10,000 actors).
3. Counting convention: an alert is counted per alerted entity (token, client, ip, ua_fp),
   which is conservative for detectors that score several keys. A benign actor is "blocked"
   if it owns any alerted entity.
4. G3 is measured on that held-out benign replay (blocked benign actors <= 1 per 10,000).
   G4 (external installation test) is not covered by the harness and stays pending.
5. Frozen state: the git commit hash of the candidate and the SHA-256 of the test events are
   recorded here BEFORE the test evaluation is run (see docs/CANDIDATE_LOG.md).

### Amendment 5 (2026-12-21, after the single test-split evaluation of candidate v2)

Outcome of the preregistered run (frozen candidate v2, dev-calibrated thresholds):
- G1: PASS. 48/64 vs 16/64 (best baseline B0a): +50.0 points, cluster bootstrap 95% +25.0 to +75.0.
- G2: not met (median time to detect 17.5 s vs 13.4 s for B0a; medians cover different detected sets).
- G3 / budget: not met. 3 benign actors blocked among 10,162 (6 alerts; upper95 11.65 per 10,000
  by alerts, 7.63 by actor). All four baselines: 0 false alerts.
- G4: not assessed.
- Decision: not a GO for the engine. The decision rule did not cover "G1 met, G3 not met";
  recorded here as a gap in the preregistration.

Protocol deviation: the frozen candidate commit and the test benign-only SHA-256 were recorded
before evaluation, but the final SHA-256 of the test events was not. The test-event hash was
recorded after the evaluation. Both hashes are
d83fad1ab75fd1c7cca4da7f6a5099971f832bfb5a8802beb830f56745535bef (test) and
f7c1ca8116e2f4c4f86e37ee9604548983264ec92e42b01c047476eca92700b5 (test benign-only), recorded after
the fact and independently reproduced from the generator.

The test split used here is consumed for this candidate lineage. Any later candidate version needs
a new preregistered test split (new seeds, new benign parameter draw).
Exploratory post-mortem (not used to modify the frozen candidate): the false alerts come from
3 benign sync integrations with cycles shorter than the dev range (12 to 20 s); collateral on the
mixed set comes from application ids shared by hostile and benign agents.
