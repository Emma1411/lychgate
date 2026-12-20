"""Calibration and evaluation at equal alert budget."""
import bisect
import statistics
from collections import defaultdict

from .detectors import parse_ts
from .stats import cluster_bootstrap_ci, min_actors_for_zero_fp, paired_cluster_bootstrap, rate_upper_per, wilson

GRACE = 60.0   # seconds after the end of an attack during which an alert still counts as a detection


def alerts_at(curves, theta):
    """First crossing time of theta for every entity."""
    out = []
    for ent, steps in curves.steps.items():
        for t, sc in steps:
            if sc >= theta:
                out.append((t, ent))
                break
    return out


def merge_curves(curves_list):
    """Pool several benign replays: entity keys are prefixed per replay (addresses repeat across replays)."""
    from .curves import Curves
    out = Curves()
    for i, c in enumerate(curves_list):
        for key, v in c.best.items():
            out.best[f"{i}/{key}"] = v
        for key, steps in c.steps.items():
            out.steps[f"{i}/{key}"] = list(steps)
    return out


def max_false_alerts(n_benign, budget=5.0, per=10_000, mode="ub"):
    """Largest number of false alerts compatible with the budget on a benign-only replay of n_benign actors.
    mode 'zero': allow zero false alerts for calibration."""
    if mode == "zero":
        return 0
    k = -1
    while True:
        nxt = k + 1
        rate = rate_upper_per(nxt, n_benign, per) if mode == "ub" else nxt / n_benign * per
        if rate > budget:
            return k
        k = nxt
        if k > 10_000:
            return k


def threshold_for_k(curves, k_allowed):
    """Smallest threshold producing at most k_allowed false alerts (alert = entity peak >= threshold)."""
    peaks = sorted(v for v in curves.best.values() if v > 0)
    for theta in sorted(set(peaks)):
        k = len(peaks) - bisect.bisect_left(peaks, theta)
        if k <= k_allowed:
            return theta, k
    return ((peaks[-1] + 1.0) if peaks else 1.0), 0


def calibrate(curves, n_benign, budget=5.0, per=10_000, mode="ub"):
    """Smallest threshold whose false-alert rate meets the budget on a benign-only replay.
    mode 'ub'   : exact one-sided 95% Poisson upper bound must be <= budget (valid budget demonstration).
    mode 'point': k/n must be <= budget (development smoke tests only)."""
    need = min_actors_for_zero_fp(budget, per)
    underpowered = mode == "ub" and n_benign < need
    chosen, kchosen = float("inf"), 0
    if not underpowered:
        chosen, kchosen = threshold_for_k(curves, max_false_alerts(n_benign, budget, per, mode))
    return {"theta": chosen, "false_alerts": kchosen, "n_benign": n_benign, "mode": mode,
            "min_actors_needed": need, "underpowered": underpowered,
            "rate_per_10k_point": kchosen / n_benign * per if n_benign else None,
            "rate_per_10k_upper95": rate_upper_per(kchosen, n_benign, per) if n_benign else None}


def calibrate_union(curves_by_name, members, n_benign, budget=5.0, per=10_000, mode="ub"):
    """A union alerts when ANY member alerts, so the TOTAL false alerts must meet the budget.
    The allowed false alerts are split as evenly as possible across members (remainder to the first ones)."""
    need = min_actors_for_zero_fp(budget, per)
    underpowered = mode == "ub" and n_benign < need
    k_max = -1 if underpowered else max_false_alerts(n_benign, budget, per, mode)
    out = {"members": {}, "underpowered": underpowered, "n_benign": n_benign, "mode": mode,
           "min_actors_needed": need, "false_alerts": 0}
    for i, m in enumerate(members):
        alloc = max(k_max, 0) // len(members) + (1 if i < max(k_max, 0) % len(members) else 0)
        theta, k = (float("inf"), 0) if underpowered else threshold_for_k(curves_by_name[m], alloc)
        out["members"][m] = {"theta": theta, "false_alerts": k}
        out["false_alerts"] += k
    out["rate_per_10k_upper95"] = rate_upper_per(out["false_alerts"], n_benign, per) if n_benign else None
    return out


def evaluate(curves, theta, actors):
    return evaluate_multi([(curves, theta)], actors)


def evaluate_multi(pairs, actors):
    """pairs: [(curves, theta), ...]. Alerts of all members are merged (union)."""
    owners = defaultdict(set)
    for a in actors:
        for kind, vals in a["entity_keys"].items():
            for v in vals:
                owners[f"{kind}:{v}"].add(a["actor_id"])
    by_id = {a["actor_id"]: a for a in actors}
    hostile = [a for a in actors if a["hostile"]]
    win = {a["actor_id"]: (parse_ts(a["attack_start"]), parse_ts(a["attack_end"])) for a in hostile}
    detected, false_alerts, blocked = {}, [], set()
    merged = sorted((al for c, th in pairs for al in alerts_at(c, th)), key=lambda x: x[0])
    for t, ent in merged:
        credited = False
        for aid in owners.get(ent, ()):
            if aid in win and win[aid][0] <= t <= win[aid][1] + GRACE:
                credited = True
                if aid not in detected or t < detected[aid]:
                    detected[aid] = t
            if not by_id[aid]["hostile"]:
                blocked.add(aid)
        if not credited:
            false_alerts.append((t, ent))
    per_family, clusters = defaultdict(lambda: [0, 0]), defaultdict(list)
    for a in hostile:
        hit = 1 if a["actor_id"] in detected else 0
        per_family[a["family"]][0] += hit
        per_family[a["family"]][1] += 1
        clusters[(a["family"], a.get("variant", "default"))].append(hit)
    ttd = [detected[a["actor_id"]] - win[a["actor_id"]][0] for a in hostile if a["actor_id"] in detected]
    n_h, k_h = len(hostile), len(detected)
    return {"theta": [th for _, th in pairs] if len(pairs) > 1 else pairs[0][1],
            "hostile_actors": n_h, "detected": k_h,
            "detected_ids": sorted(detected),
            "actor_clusters": {a["actor_id"]: f"{a['family']}|{a.get('variant', 'default')}" for a in hostile},
            "recall": k_h / n_h if n_h else None,
            "recall_wilson95": wilson(k_h, n_h), "recall_cluster_bootstrap95": cluster_bootstrap_ci(clusters),
            "n_clusters": len(clusters),
            "median_time_to_detect_s": statistics.median(ttd) if ttd else None,
            "false_alerts": len(false_alerts),
            "benign_actors_blocked": len(blocked),
            "per_family": {f: {"detected": v[0], "n": v[1]} for f, v in sorted(per_family.items())}}


def paired_gain(res_a, res_b, b=2000, seed=7):
    """Recall(a) - recall(b) on the same hostile actors, with a cluster bootstrap over (family, variant)."""
    da, db = set(res_a["detected_ids"]), set(res_b["detected_ids"])
    clusters = defaultdict(list)
    for aid, cl in res_a["actor_clusters"].items():
        clusters[cl].append((1 if aid in da else 0, 1 if aid in db else 0))
    return paired_cluster_bootstrap(clusters, b=b, seed=seed)
