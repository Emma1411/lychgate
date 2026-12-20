"""Usage (from eval/):
    python -m lychgate_eval.cli calibrate --benign ../dataset/out/dev-benign-large --out thresholds.json
    python -m lychgate_eval.cli evaluate  --mixed  ../dataset/out/dev --thresholds thresholds.json
"""
import argparse
import json
import sys

from .core import calibrate, calibrate_union, evaluate, evaluate_multi, merge_curves, paired_gain
from .stats import rate_upper_per
from .data import load_json
from .detectors import REGISTRY, score_dir


def _hours(d):
    try:
        return load_json(d, "manifest.json")["hours"]
    except Exception:
        return None


def cmd_calibrate(a):
    names = a.detectors.split(",")
    dirs = a.benign.split(",")                                 # several benign replays are pooled
    actors = [x for d in dirs for x in load_json(d, "actors.json")]
    n = len(actors)
    assert not any(x["hostile"] for x in actors), "calibration needs benign-only replays (--no-hostile)"
    per_dir = [score_dir(d, names) for d in dirs]
    curves = {name: merge_curves([c[name] for c in per_dir]) for name in names}
    hours = {_hours(d) for d in dirs}
    assert len(hours) == 1, f"calibration replays have different windows: {hours}"
    out = {"budget_per_10k": a.budget, "mode": a.mode, "n_benign": n, "window_hours": hours.pop(), "calibration_dirs": dirs,
           "detectors": {}}
    for name in names:
        r = calibrate(curves[name], n, a.budget, mode=a.mode)
        out["detectors"][name] = r
        flag = "  ** UNDERPOWERED: budget cannot be demonstrated, need >= %d benign actors **" % r["min_actors_needed"] if r["underpowered"] else ""
        print(f"{name:16} theta={r['theta']:<10.3f} false_alerts={r['false_alerts']:<3} "
              f"upper95={r['rate_per_10k_upper95']:.2f}/10k (N={n}){flag}")
    out["unions"] = {}
    members = [m for m in a.union.split("+") if m] if a.union else []
    if members and all(m in curves for m in members):
        u = calibrate_union(curves, members, n, a.budget, mode=a.mode)
        out["unions"]["b_union"] = u
        flag = "  ** UNDERPOWERED **" if u["underpowered"] else ""
        print(f"{'b_union('+'+'.join(members)+')':16} false_alerts={u['false_alerts']:<3} "
              f"upper95={u['rate_per_10k_upper95']:.2f}/10k (N={n}) thetas="
              f"{ {m: round(v['theta'], 2) for m, v in u['members'].items()} }{flag}")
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
    if not any(x["hostile"] for x in actors):                 # benign-only replay: does the calibration transfer?
        n = len(actors)
        print(f"benign-only replay, N={n} actors, thresholds calibrated on N={th['n_benign']} (budget {th['budget_per_10k']}/10k)\n")
        for name in names:
            r = evaluate(curves[name], th["detectors"][name]["theta"], actors)
            results[name] = r
            print(f"{name:16} false alerts {r['false_alerts']} -> upper95 {rate_upper_per(r['false_alerts'], n):.2f}/10k "
                  f"| benign actors blocked {r['benign_actors_blocked']}")
        for uname, u in th.get("unions", {}).items():
            r = evaluate_multi([(curves[m], v["theta"]) for m, v in u["members"].items()], actors)
            results[uname] = r
            print(f"{uname:16} false alerts {r['false_alerts']} -> upper95 {rate_upper_per(r['false_alerts'], n):.2f}/10k "
                  f"| benign actors blocked {r['benign_actors_blocked']}")
        if a.json:
            json.dump(results, open(a.json, "w"), indent=1, default=str)
        return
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
    for uname, u in th.get("unions", {}).items():
        pairs = [(curves[m], v["theta"]) for m, v in u["members"].items()]
        r = evaluate_multi(pairs, actors)
        results[uname] = r
        lo, hi = r["recall_cluster_bootstrap95"]
        print(f"{uname:16} recall {r['detected']}/{r['hostile_actors']} = {r['recall']:.2f} "
              f"(cluster-bootstrap95 {lo:.2f}-{hi:.2f}, {r['n_clusters']} clusters) "
              f"| median TTD {r['median_time_to_detect_s']}s | benign blocked {r['benign_actors_blocked']} "
              f"| members {list(u['members'])}")
        print("                 per family:", {f: f"{v['detected']}/{v['n']}" for f, v in r["per_family"].items()})
    if a.json:
        json.dump(results, open(a.json, "w"), indent=1, default=str)


def cmd_compare(a):
    res = json.load(open(a.results))
    base_names = a.baselines.split(",") if a.baselines else [k for k in res if k != a.a]
    best = max(base_names, key=lambda k: res[k]["recall"])
    gain, lo, hi = paired_gain(res[a.a], res[best])
    print(f"candidate {a.a}: recall {res[a.a]['recall']:.2f}")
    print(f"best baseline {best}: recall {res[best]['recall']:.2f}")
    print(f"paired gain {gain*100:+.1f} points (cluster-bootstrap95 {lo*100:+.1f} to {hi*100:+.1f}, same actors)")
    ok = gain >= a.min_gain and lo >= a.min_lower
    print(f"G1 (gain >= {a.min_gain*100:.0f} points and lower bound >= {a.min_lower*100:.0f} points): {'PASS' if ok else 'FAIL'}")


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("calibrate")
    c.add_argument("--benign", required=True, help="benign-only replay dir, or several separated by commas (pooled)")
    c.add_argument("--out", required=True)
    c.add_argument("--budget", type=float, default=5.0)
    c.add_argument("--mode", choices=["ub", "point", "zero"], default="ub",
                   help="ub: Poisson upper bound <= budget; zero: no false alert on the pooled calibration set; point: smoke tests")
    c.add_argument("--detectors", default=",".join(REGISTRY))
    c.add_argument("--union", default="b0b+b2", help="members of the union baseline, e.g. b0b+b2 ('' to disable)")
    c.set_defaults(fn=cmd_calibrate)
    e = sub.add_parser("evaluate")
    e.add_argument("--mixed", required=True)
    e.add_argument("--thresholds", required=True)
    e.add_argument("--json")
    e.add_argument("--allow-window-mismatch", action="store_true")
    e.set_defaults(fn=cmd_evaluate)
    k = sub.add_parser("compare", help="paired gain of one detector over the best baseline (G1 check)")
    k.add_argument("--results", required=True, help="JSON written by evaluate --json")
    k.add_argument("--a", required=True, help="candidate (or any detector) name")
    k.add_argument("--baselines", help="comma-separated baseline names (default: all others)")
    k.add_argument("--min-gain", type=float, default=0.15)
    k.add_argument("--min-lower", type=float, default=0.05)
    k.set_defaults(fn=cmd_compare)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()