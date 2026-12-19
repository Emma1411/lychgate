# lychgate evaluation harness (v0)

Replays a dataset through baseline scorers, calibrates a threshold on a benign-only replay so that the
false-alert rate meets the preregistered budget, then evaluates recall at that equal budget.

Baselines: b0a, b0b, b2 and b_union (alert if b0b or b2 alerts; the budget's false-alert allowance is shared).
Still to add: b1 (CrowdSec grouped by token, from the spike) and the lychgate candidate.
Paired comparison for G1: python -m lychgate_eval.cli evaluate ... --json r.json, then compare --results r.json --a <name>.

## Run (dev split only until the harness and the generator are frozen)

    cd dataset/gen
    python -m lychgate_gen.cli --split dev --preset small --no-hostile \
      --benign-counts human=6500,integration=150,retry=100,crawler=10,agent=900,dev=100 \
      --out ../out/dev-benign-large
    python -m lychgate_gen.cli --split dev --preset small --out ../out/dev-small
    cd ../../eval
    python -m lychgate_eval.cli calibrate --benign ../dataset/out/dev-benign-large --out ../dataset/out/thresholds.json
    python -m lychgate_eval.cli evaluate  --mixed  ../dataset/out/dev-small --thresholds ../dataset/out/thresholds.json

Calibration and evaluation must use the same window (the harness refuses a mismatch).
The official run uses --preset default (8 h) and at least 10,000 benign actors; that size has not been run yet
(2 h and 7,760 actors take about 1 minute to calibrate and need about 2.4 GB of RAM).

## Rules the harness enforces

- A benign population below 5,992 actors cannot demonstrate a budget of 5 per 10,000 (UNDERPOWERED, threshold = infinity).
- Budget = exact one-sided 95% Poisson upper bound of the false-alert rate on the benign-only replay.
- Recall is per actor (an alert on any of its entities inside its attack window plus 60 s). Alerts outside it are false.
- "Benign blocked" counts benign actors owning any alerted entity (shared IP, shared user agent).
- Confidence intervals: cluster bootstrap over (family, variant), not over events.
- Do not run evaluate on the test split until thresholds, baselines and generator are frozen.

## Tests

    python -m unittest discover -s tests -v
