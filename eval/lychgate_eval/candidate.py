"""lychgate prototype candidate: cumulative risk score per identity key, with exponential decay.

Every event adds points to the identity keys it touches (token, client, ip, rare user agent). The score of a
key decays with a half-life, so an alert reflects the recent accumulation of several weak signals rather than
one rule. Declared agents are judged by their verification state, not by their user-agent string.
Weights are fixed by reasoning about the signals, NOT fitted; only the half-life is tuned, on dev only.
"""
import hashlib
import math
from collections import defaultdict, deque

from .curves import Curves

TOKEN, CLIENT = "lychgate.identity.token_id", "lychgate.identity.client_id"
VERIFIED = {"signature_valid", "rdns_confirmed", "ip_range_match"}
BAD = {"signature_invalid", "rdns_failed", "ip_range_mismatch"}
WEIGHTS = dict(fail=1.0, notfound=0.4, rpc_unknown=2.0, seq=0.5, new_ip=1.5, bad_verif=4.0, export=1.5, burst=0.2,
               vol=0.3, rhythm=0.3)
LN2 = math.log(2)


class LychgateProto:
    name = "lychgate_proto"

    def __init__(self, half_life=90.0, weights=None, version=2):
        # version 0 = first prototype; 1 = iteration 1; 2 = iteration 2 (all on dev, history kept)
        self.v = version
        self.h = half_life
        self.w = {**WEIGHTS, **(weights or {})}
        self.s, self.c = {}, Curves()
        self.fpc = {}
        self.ua_tokens, self.ua_ips = defaultdict(set), defaultdict(set)
        self.client_tokens = defaultdict(set)
        self.tok_ips, self.tok_n = defaultdict(set), defaultdict(int)
        self.last_id, self.win = {}, defaultdict(deque)
        self.rh = defaultdict(lambda: deque(maxlen=13))      # last arrival times per identity (rhythm)
        self.vol = {}                                        # per-identity per-minute EWMA state (volume baseline)

    def _fp(self, ua):
        v = self.fpc.get(ua)
        if v is None:
            v = self.fpc[ua] = hashlib.sha1(ua.encode()).hexdigest()[:10]
        return v

    def _bump(self, key, t, pts):
        st = self.s.get(key)
        v = pts if st is None else st[0] * math.exp(-LN2 * (t - st[1]) / self.h) + pts
        self.s[key] = (v, t)
        self.c.observe(key, t, v)

    def _volume(self, key, t):
        """Deviation of the current minute's request count from the identity's own EWMA baseline."""
        m = int(t // 60)
        st = self.vol.get(key)
        if st is None:
            st = self.vol[key] = {"bucket": m, "cur": 0, "mean": 0.0, "var": 0.0, "n": 0}
        if m > st["bucket"]:
            for x in [st["cur"]] + [0] * min(m - st["bucket"] - 1, 30):
                if st["n"] == 0:
                    st["mean"], st["var"] = float(x), 0.0
                else:
                    d = x - st["mean"]
                    st["mean"] += 0.2 * d
                    st["var"] = 0.8 * (st["var"] + 0.2 * d * d)
                st["n"] += 1
            st["bucket"], st["cur"] = m, 0
        st["cur"] += 1
        if st["n"] >= 5 and (st["cur"] - st["mean"]) / math.sqrt(st["var"] + 1.0) > 4.0:
            return self.w["vol"]
        return 0.0

    def _rhythm(self, key, t):
        """Machine-like cadence: the last 12 inter-arrival times are nearly constant and short."""
        q = self.rh[key]
        q.append(t)
        if len(q) < 13:
            return 0.0
        gaps = [q[i + 1] - q[i] for i in range(12)]
        mean = sum(gaps) / 12.0
        if mean <= 0 or mean >= 30.0:
            return 0.0
        std = math.sqrt(sum((g - mean) ** 2 for g in gaps) / 12.0)
        return self.w["rhythm"] if std / mean < 0.25 else 0.0

    def update(self, ev, t):
        w = self.w
        ip, tok, cli = ev["client.address"], ev.get(TOKEN), ev.get(CLIENT)
        ua, declared = ev.get("user_agent.original"), ev.get("lychgate.agent.declared_name")
        verification = ev.get("lychgate.agent.verification")
        trust = 0.1 if verification in VERIFIED else 1.0

        uf, rare = None, False
        if ua:
            uf = self._fp(ua)
            if tok and len(self.ua_tokens[uf]) <= 3:
                self.ua_tokens[uf].add(tok)
            if len(self.ua_ips[uf]) <= 400:
                self.ua_ips[uf].add(ip)
            # browser strings are shared by too many people to identify an actor; declared agents are judged by verification
            max_tokens = 1 if self.v >= 2 else 2          # v2: an identifier seen with several tokens is shared
            rare = (len(self.ua_tokens[uf]) <= max_tokens and len(self.ua_ips[uf]) <= 400
                    and not declared and not ua.startswith("Mozilla/"))
        if cli and tok and len(self.client_tokens[cli]) <= 6:
            self.client_tokens[cli].add(tok)
        # a shared app id is not an identity (v0 tolerated up to 5 tokens: shared ids accumulated points at start-up)
        client_is_identity = bool(cli) and len(self.client_tokens[cli]) <= (1 if self.v >= 2 else 5)

        ident = (["token:" + tok] if tok else []) + (["client:" + cli] if client_is_identity else [])
        net = ["ip:" + ip] + (["ua_fp:" + uf] if rare else [])
        both = ident + net

        pts = 0.0
        status = ev.get("http.response.status_code")
        if status in (401, 403):
            pts += w["fail"]
        elif status == 404:
            pts += w["notfound"]
        if ev.get("rpc.status_code") in ("-32601", "-32602"):
            pts += w["rpc_unknown"]

        primary = tok or (cli if client_is_identity else None) or (("ua:" + uf) if rare else None) or ip
        route, num = ev.get("lychgate.route") or ev.get("gen_ai.tool.name"), None
        ids = ev.get("lychgate.transient.numeric_ids")
        if ids:
            num = next(iter(ids.values()))
        elif ev.get("url.path"):
            last = ev["url.path"].rsplit("/", 1)[-1]
            num = int(last) if last.isdigit() else None
        if num is not None and route:
            k = (primary, route)
            prev = self.last_id.get(k)
            self.last_id[k] = num
            if prev is not None and 1 <= num - prev <= 3:
                # v1: over HTTP a sequential walk that SUCCEEDS is what a sync job does; one that fails is probing
                if self.v == 0 or status is None or status >= 400:
                    pts += w["seq"]

        dq = self.win[primary]
        dq.append(t)
        while t - dq[0] > 10.0:
            dq.popleft()
        if len(dq) > 8:
            pts += w["burst"]

        if self.v >= 1:
            pts += self._volume(primary, t) + self._rhythm(primary, t)

        if pts:
            for k in both:
                self._bump(k, t, pts * trust)

        if tok:
            known, n = self.tok_ips[tok], self.tok_n[tok]
            self.tok_n[tok] = n + 1
            if ip not in known:
                if len(known) < 64:
                    known.add(ip)
                if n >= 20:                                   # an established identity appears from a new address
                    for k in ident:
                        self._bump(k, t, w["new_ip"] * trust)

        if verification in BAD:
            for k in ident + ["ip:" + ip]:
                self._bump(k, t, w["bad_verif"])

        tool = ev.get("gen_ai.tool.name") or ""
        if "export" in tool or "dump" in tool or "download" in tool:
            for k in ident + ["ip:" + ip]:
                self._bump(k, t, w["export"] * trust)