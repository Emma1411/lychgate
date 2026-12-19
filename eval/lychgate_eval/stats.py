"""Small statistics helpers (no external dependencies)."""
import math
import random
from collections import defaultdict


def poisson_cdf(k: int, lam: float) -> float:
    term = math.exp(-lam)
    total = term
    for i in range(1, k + 1):
        term *= lam / i
        total += term
    return total


def poisson_upper(k: int, conf: float = 0.95) -> float:
    """Exact one-sided upper bound of a Poisson mean given k observed events (k=0 -> 2.996, k=1 -> 4.744)."""
    lo, hi, target = 0.0, 10.0 + 10.0 * k, 1.0 - conf
    for _ in range(100):
        mid = (lo + hi) / 2
        if poisson_cdf(k, mid) > target:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def rate_upper_per(k: int, n: int, per: int = 10_000, conf: float = 0.95) -> float:
    return poisson_upper(k, conf) / n * per


def min_actors_for_zero_fp(budget_per_10k: float, per: int = 10_000, conf: float = 0.95) -> int:
    """Smallest benign population for which the budget can be demonstrated even with zero false alerts."""
    return math.ceil(poisson_upper(0, conf) / budget_per_10k * per)


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def cluster_bootstrap_ci(clusters: dict, b: int = 2000, seed: int = 7, alpha: float = 0.05):
    """clusters: {cluster_key: [0/1 detected per actor]}. Resample clusters, then pool actors."""
    keys = list(clusters)
    if not keys:
        return (0.0, 1.0)
    rng = random.Random(seed)
    stats = []
    for _ in range(b):
        hits = n = 0
        for _ in keys:
            c = clusters[rng.choice(keys)]
            hits += sum(c)
            n += len(c)
        stats.append(hits / n if n else 0.0)
    stats.sort()
    return (stats[int(alpha / 2 * b)], stats[min(b - 1, int((1 - alpha / 2) * b))])


def paired_cluster_bootstrap(clusters: dict, b: int = 2000, seed: int = 7, alpha: float = 0.05):
    """clusters: {cluster_key: [(hit_a, hit_b), ...]} on the SAME actors.
    Returns (mean difference recall_a - recall_b, ci_low, ci_high). Resamples clusters, pools actors."""
    keys = list(clusters)
    pairs = [p for c in clusters.values() for p in c]
    if not keys or not pairs:
        return (0.0, 0.0, 0.0)
    point = sum(a - b_ for a, b_ in pairs) / len(pairs)
    rng = random.Random(seed)
    diffs = []
    for _ in range(b):
        s = n = 0
        for _ in keys:
            c = clusters[rng.choice(keys)]
            s += sum(a - b_ for a, b_ in c)
            n += len(c)
        diffs.append(s / n if n else 0.0)
    diffs.sort()
    return (point, diffs[int(alpha / 2 * b)], diffs[min(b - 1, int((1 - alpha / 2) * b))])
