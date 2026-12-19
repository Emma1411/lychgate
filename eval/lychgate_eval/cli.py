"""Usage (from eval/):
    python -m lychgate_eval.cli calibrate --benign ../dataset/out/dev-benign-large --out thresholds.json
    python -m lychgate_eval.cli evaluate  --mixed  ../dataset/out/dev --thresholds thresholds.json
"""
import argparse
import json
import sys

from .core import calibrate, evaluate
from .data import load_json
from .detectors import REGISTRY, score_dir


def _hours(d):
    try:
        return load_json(d, "manifest.json")["hours"]
    except Exception:
        return None


def cmd_calibrate(a):
    names = a.detectors.split(",")
    actors = load_json(a.benign, "actors.json")
    n = len(actors)
    assert not any(x["hostile"] for x in actors), "calibration needs a benign-only replay (--no-hostile)"
    curves = score_dir(a.benign, names)
    out = {"budget_per_10k": a.budget, "mode": a.mode, "n_benign": n, "window_hours": _hours(a.benign), "detectors": {}}
    for name in names:
        r = calibrate(curves[name], n, a.budget, mode=a.mode)
        out["detectors"][name] = r
        flag = "  ** UNDERPOWERED: budget cannot be demonstrated, need >= %d benign actors **" % r["min_actors_needed"] if r["underpowered"] else ""
        print(f"{name:16} theta={r['theta']:<10.3f} false_alerts={r['false_alerts']:<3} "
              f"upper95={r['rate_per_10k_upper95']:.2f}/10k (N={n}){flag}")
    json.dump(out, open(a.out, "w"), indent=1)
    print("wrote", a.out)


def cmd_evaluate(a):
    th = json.load(open(a.thresholds))
    hours = _hours(a.mixed)
    if th.get("window_hours") and hours and th["window_hours"] != hours and not a.allow_window_mismatch:
        sys.exit(f"window mismatch: calibrated on {th['window_hours']} h, evaluating on {hours} h "
                 "(alerts scale with exposure). Use --allow-window-mismatch for smoke tests only.")
    names = list(th["detectors"])
    actors = load_json(a.mixed, "actors.json")
    curves = score_dir(a.mixed, names)
    results = {}
    print(f"budget {th['budget_per_10k']}/10k benign actors/window, mode={th['mode']}, "
          f"calibration N={th['n_benign']}, hostile clusters = (family, variant)\n")
    for name in names:
        t = th["detectors"][name]
        r = evaluate(curves[name], t["theta"], actors)
        results[name] = r
        lo, hi = r["recall_cluster_bootstrap95"]
        print(f"{name:16} recall {r['detected']}/{r['hostile_actors']} = {r['recall']:.2f} "
              f"(cluster-bootstrap95 {lo:.2f}-{hi:.2f}, {r['n_clusters']} clusters) "
              f"| median TTD {r['median_time_to_detect_s']}s | benign blocked {r['benign_actors_blocked']} "
              f"| false alerts in mixed set {r['false_alerts']} (not budget-valid)")
        print("                 per family:", {f: f"{v['detected']}/{v['n']}" for f, v in r["per_family"].items()})
    if a.json:
        json.dump(results, open(a.json, "w"), indent=1, default=str)


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("calibrate")
    c.add_argument("--benign", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--budget", type=float, default=5.0)
    c.add_argument("--mode", choices=["ub", "point"], default="ub")
    c.add_argument("--detectors", default=",".join(REGISTRY))
    c.set_defaults(fn=cmd_calibrate)
    e = sub.add_parser("evaluate")
    e.add_argument("--mixed", required=True)
    e.add_argument("--thresholds", required=True)
    e.add_argument("--json")
    e.add_argument("--allow-window-mismatch", action="store_true")
    e.set_defaults(fn=cmd_evaluate)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()