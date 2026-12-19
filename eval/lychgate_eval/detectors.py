"""Baseline scorers. Each emits, per entity, a monotone step curve of its running-max score,
so any threshold can be applied offline without replaying (cheap calibration sweeps)."""
import math
from collections import defaultdict, deque
from datetime import datetime

from .data import iter_events


def parse_ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


class Curves:
    def __init__(self):
        self.best = {}
        self.steps = defaultdict(list)

    def observe(self, key, t, score):
        if score > self.best.get(key, 0.0):
            self.best[key] = score
            self.steps[key].append((t, score))


class IpRate:
    """B0a: classic per-IP rate limiting. Score = requests from this IP in the last 60 s."""
    name = "b0a_ip_rate"

    def __init__(self, window=60.0):
        self.w, self.q, self.c = window, defaultdict(deque), Curves()

    def update(self, ev, t):
        ip = ev["client.address"]
        q = self.q[ip]
        q.append(t)
        while t - q[0] > self.w:
            q.popleft()
        self.c.observe("ip:" + ip, t, float(len(q)))


class IpAuthFail:
    """B0b: per-IP authentication failures (401/403) in the last 60 s (fail2ban-like)."""
    name = "b0b_ip_authfail"

    def __init__(self, window=60.0):
        self.w, self.q, self.c = window, defaultdict(deque), Curves()

    def update(self, ev, t):
        if ev.get("http.response.status_code") not in (401, 403):
            return
        ip = ev["client.address"]
        q = self.q[ip]
        q.append(t)
        while t - q[0] > self.w:
            q.popleft()
        self.c.observe("ip:" + ip, t, float(len(q)))


class TokenEwma:
    """B2: per-token EWMA of per-minute request counts; score = z-score of the current minute so far.
    Entities without a token are ignored (a real limitation of token-keyed baselines)."""
    name = "b2_token_ewma"
    ALPHA, WARMUP, MAX_GAP = 0.2, 5, 30

    def __init__(self):
        self.st, self.c = {}, Curves()

    def _close(self, s, x):
        if s["n"] == 0:
            s["mean"], s["var"] = float(x), 0.0
        else:
            d = x - s["mean"]
            s["mean"] += self.ALPHA * d
            s["var"] = (1 - self.ALPHA) * (s["var"] + self.ALPHA * d * d)
        s["n"] += 1

    def update(self, ev, t):
        tok = ev.get("lychgate.identity.token_id")
        if not tok:
            return
        m = int(t // 60)
        s = self.st.get(tok)
        if s is None:
            s = self.st[tok] = {"bucket": m, "cur": 0, "mean": 0.0, "var": 0.0, "n": 0}
        if m > s["bucket"]:
            self._close(s, s["cur"])
            for _ in range(min(m - s["bucket"] - 1, self.MAX_GAP)):
                self._close(s, 0)
            s["bucket"], s["cur"] = m, 0
        s["cur"] += 1
        if s["n"] >= self.WARMUP:
            self.c.observe("token:" + tok, t, max(0.0, (s["cur"] - s["mean"]) / math.sqrt(s["var"] + 1.0)))


REGISTRY = {"b0a": IpRate, "b0b": IpAuthFail, "b2": TokenEwma}


def score_dir(directory, names):
    dets = {n: REGISTRY[n]() for n in names}
    for ev in iter_events(directory):
        t = parse_ts(ev["timestamp"])
        for d in dets.values():
            d.update(ev, t)
    return {n: d.c for n, d in dets.items()}