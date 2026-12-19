"""Calibration and evaluation at equal alert budget."""
import bisect
import statistics
from collections import defaultdict

from .detectors import parse_ts
from .stats import cluster_bootstrap_ci, min_actors_for_zero_fp, rate_upper_per, wilson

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


def calibrate(curves, n_benign, budget=5.0, per=10_000, mode="ub"):
    """Smallest threshold whose false-alert rate meets the budget on a benign-only replay.
    mode 'ub'   : exact one-sided 95% Poisson upper bound must be <= budget (valid budget demonstration).
    mode 'point': k/n must be <= budget (development smoke tests only)."""
    peaks = sorted(v for v in curves.best.values() if v > 0)
    need = min_actors_for_zero_fp(budget, per)
    underpowered = mode == "ub" and n_benign < need
    chosen, kchosen = float("inf"), 0
    if not underpowered:
        for theta in sorted(set(peaks)):
            k = len(peaks) - bisect.bisect_left(peaks, theta)
            ok = rate_upper_per(k, n_benign, per) <= budget if mode == "ub" else k / n_benign * per <= budget
            if ok:
                chosen, kchosen = theta, k
                break
        else:
            chosen = (peaks[-1] + 1.0) if peaks else 1.0
    return {"theta": chosen, "false_alerts": kchosen, "n_benign": n_benign, "mode": mode,
            "min_actors_needed": need, "underpowered": underpowered,
            "rate_per_10k_point": kchosen / n_benign * per if n_benign else None,
            "rate_per_10k_upper95": rate_upper_per(kchosen, n_benign, per) if n_benign else None}


def evaluate(curves, theta, actors):
    owners = defaultdict(set)
    for a in actors:
        for kind, vals in a["entity_keys"].items():
            for v in vals:
                owners[f"{kind}:{v}"].add(a["actor_id"])
    by_id = {a["actor_id"]: a for a in actors}
    hostile = [a for a in actors if a["hostile"]]
    win = {a["actor_id"]: (parse_ts(a["attack_start"]), parse_ts(a["attack_end"])) for a in hostile}
    detected, false_alerts, blocked = {}, [], set()
    for t, ent in alerts_at(curves, theta):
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
    return {"theta": theta, "hostile_actors": n_h, "detected": k_h,
            "recall": k_h / n_h if n_h else None,
            "recall_wilson95": wilson(k_h, n_h), "recall_cluster_bootstrap95": cluster_bootstrap_ci(clusters),
            "n_clusters": len(clusters),
            "median_time_to_detect_s": statistics.median(ttd) if ttd else None,
            "false_alerts": len(false_alerts),
            "benign_actors_blocked": len(blocked),
            "per_family": {f: {"detected": v[0], "n": v[1]} for f, v in sorted(per_family.items())}}