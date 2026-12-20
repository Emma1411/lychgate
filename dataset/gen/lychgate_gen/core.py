"""Shared building blocks: virtual clock, event construction (schema v2), sink."""
import hashlib
import random
import re
import uuid as _uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

EPOCH = datetime(2026, 12, 1, tzinfo=timezone.utc)
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
ID_SEG = re.compile(r"/\d+")


def ts(t: float) -> str:
    """Seconds since EPOCH -> RFC 3339 (millisecond precision)."""
    return (EPOCH + timedelta(seconds=t)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def actor_rng(seed: int, actor_id: str) -> random.Random:
    """One independent RNG per actor: adding actors never changes the others."""
    return random.Random(f"{seed}|{actor_id}")


def hid(seed: int, actor_id: str, salt: str = "", n: int = 8) -> str:
    return hashlib.sha256(f"{seed}|{actor_id}|{salt}".encode()).hexdigest()[:n]


def route_of(path: str) -> str:
    return ID_SEG.sub("/{id}", path)


class IPAlloc:
    """Synthetic addresses in 10.<o2>.x.y (no real-world ASN information in v0)."""

    def __init__(self, o2: int):
        self.o2, self.n = o2, 0

    def next(self) -> str:
        self.n += 1
        c, d = divmod(self.n, 250)
        return f"10.{self.o2}.{c + 1}.{d + 1}"


# ---- argument shape features (no values) -----------------------------------
def _type(v):
    if v is None: return "null"
    if isinstance(v, bool): return "bool"
    if isinstance(v, int): return "int"
    if isinstance(v, float): return "float"
    if isinstance(v, str): return "string"
    if isinstance(v, (list, tuple)): return "array"
    return "object"


def _len_class(v):
    n = len(str(v))
    for hi, name in ((0, "0"), (8, "1-8"), (32, "9-32"), (128, "33-128"), (512, "129-512")):
        if n <= hi: return name
    return "513+"


def _value_class(v):
    if isinstance(v, bool): return "enum_like"
    if isinstance(v, int): return "numeric_id"
    s = str(v)
    if s == "": return "empty"
    if UUID_RE.match(s): return "uuid"
    if "@" in s: return "email_like"
    if s.startswith(("http://", "https://")): return "url"
    if "/" in s: return "path_like"
    if len(s) <= 16 and s.replace("_", "").isalnum(): return "enum_like"
    return "free_text"


def shape_of(args: dict) -> dict:
    keys = sorted(args)[:32]
    return {
        "keys": keys,
        "types": {k: _type(args[k]) for k in keys},
        "len_class": {k: _len_class(args[k]) for k in keys},
        "value_class": {k: _value_class(args[k]) for k in keys},
    }


# ---- actors ----------------------------------------------------------------
@dataclass
class Actor:
    actor_id: str
    actor_class: str          # benign_human | benign_agent | benign_bot | benign_integration | hostile_agent
    scenario: str
    family: str               # scenario family (dev/test split unit); "benign" for benign actors
    ips: list = field(default_factory=list)
    token_id: str = None
    client_id: str = None
    subject: str = None
    ua: str = None
    declared_name: str = None
    verification: str = None
    variant: str = ""
    attack_start: float = None
    attack_end: float = None
    tokens_seen: set = field(default_factory=set)
    ips_seen: set = field(default_factory=set)
    uas_seen: set = field(default_factory=set)

    @property
    def hostile(self) -> bool:
        return self.actor_class == "hostile_agent"


def ua_fp(ua):
    return hashlib.sha1(ua.encode()).hexdigest()[:10] if ua else None


class Sink:
    def __init__(self):
        self.rows = []      # (t, seq, event, label_base)
        self.actors = {}
        self._seq = 0

    def register(self, a: Actor):
        self.actors[a.actor_id] = a
        return a

    def _phase(self, a: Actor, t: float) -> str:
        if not a.hostile: return "none"
        if t < a.attack_start: return "warmup"
        if t <= a.attack_end: return "attack"
        return "cooldown"

    def _add(self, t, a, ev, ip, session=None):
        ev["timestamp"] = ts(t)
        ev["lychgate.schema_version"] = "2.0"
        ev["client.address"] = ip
        if a.token_id: ev["lychgate.identity.token_id"] = a.token_id; a.tokens_seen.add(a.token_id)
        if a.client_id: ev["lychgate.identity.client_id"] = a.client_id
        if a.subject: ev["lychgate.identity.subject"] = a.subject
        if a.declared_name:
            ev["lychgate.agent.declared_name"] = a.declared_name
            ev["lychgate.agent.verification"] = a.verification or "none"
        a.ips_seen.add(ip)
        if a.ua: a.uas_seen.add(a.ua)
        self._seq += 1
        label = {"actor_id": a.actor_id}
        self.rows.append((t, self._seq, ev, label))

    def http(self, t, a, method, path, status, ip=None, size=None, source="nginx"):
        ev = {"lychgate.source": source, "http.request.method": method, "url.path": path,
              "lychgate.route": route_of(path), "http.response.status_code": status}
        if a.ua: ev["user_agent.original"] = a.ua
        if size is not None: ev["http.response.body.size"] = int(size)
        self._add(t, a, ev, ip or a.ips[0])

    def mcp(self, t, a, method="tools/call", tool=None, args=None, rpc_status=None,
            session=None, ip=None, size=None):
        ev = {"lychgate.source": "mcp-middleware", "mcp.method.name": method,
              "mcp.protocol.version": "2025-06-18", "network.transport": "tcp",
              "network.protocol.name": "http", "network.protocol.version": "2"}
        if session: ev["mcp.session.id"] = session
        if a.ua: ev["user_agent.original"] = a.ua
        if method == "tools/call":
            ev["gen_ai.operation.name"] = "execute_tool"
            ev["gen_ai.tool.name"] = tool
            if args is not None:
                ev["lychgate.args.shape"] = shape_of(args)
                ids = {k: v for k, v in args.items() if isinstance(v, int) and not isinstance(v, bool)}
                if ids: ev["lychgate.transient.numeric_ids"] = dict(list(ids.items())[:8])
        if rpc_status is not None: ev["rpc.status_code"] = str(rpc_status)
        if size is not None: ev["http.response.body.size"] = int(size)
        self._add(t, a, ev, ip or a.ips[0], session=session)

    def chunk_rows(self):
        """Rows sorted by (timestamp, seq) for one chunk of actors; global event ids are assigned at merge time."""
        out = []
        for t, seq, ev, lab in self.rows:
            out.append((ev["timestamp"], seq, ev, lab["actor_id"], self._phase(self.actors[lab["actor_id"]], t)))
        out.sort(key=lambda r: (r[0], r[1]))
        return out

    def finalize(self):
        self.rows.sort(key=lambda r: (r[0], r[1]))
        events, labels = [], []
        for i, (t, _, ev, lab) in enumerate(self.rows, 1):
            lab["phase"] = self._phase(self.actors[lab["actor_id"]], t)   # attack windows are known only now
            eid = f"ev-{i:07d}"
            ev = {"lychgate.event_id": eid, **ev}
            events.append(ev)
            labels.append({"v": 2, "event_id": eid, **lab})
        return events, labels


def new_session_id(rng) -> str:
    return _uuid.UUID(int=rng.getrandbits(128)).hex
