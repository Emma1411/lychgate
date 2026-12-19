"""Hostile scenario families. DEV families are used to tune; TEST families are held out."""
from .core import Actor, actor_rng, hid, new_session_id

DEV_FAMILIES = ["credential_stuffing", "endpoint_enumeration", "scraping", "token_abuse"]
TEST_FAMILIES = ["distributed", "low_and_slow", "agent_impersonation", "mcp_read_then_export"]

SCRIPT_UAS = ["python-requests/2.31", "curl/8.5.0", "Go-http-client/2.0", "node-fetch/3.3", "okhttp/4.12"]
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
DICT_PATHS = ["/admin", "/.env", "/api/v1/users", "/api/v1/internal/debug", "/api/v1/export", "/backup.zip",
              "/api/v1/admin/config", "/api/v1/customers", "/actuator/health", "/api/v2/orders"]


def _hostile(aid, scenario, family, **kw):
    return Actor(aid, "hostile_agent", scenario, family, **kw)


def _legit_warmup(sink, rng, a, t0, minutes, ip):
    t = t0
    mine = [rng.randint(1000, 9000) for _ in range(6)]
    for _ in range(int(minutes * 60 / 8)):
        t += rng.lognormvariate(1.9, .6)
        sink.http(t, a, "GET", f"/api/v1/orders/{rng.choice(mine)}", 200, ip=ip)
    return t


# ---------------- DEV families ----------------
def credential_stuffing(sink, seed, idx, T, ips, P):
    aid = f"hostile-credstuff-{idx:03d}"
    rng = actor_rng(seed, aid)
    pool = [ips.next() for _ in range(rng.randint(3, 25))]
    rotate_ua = rng.random() < 0.5
    ua = rng.choice(SCRIPT_UAS)
    a = sink.register(_hostile(aid, "credential_stuffing", "credential_stuffing", ips=pool, ua=ua,
                               variant="ua_rotating" if rotate_ua else "ua_fixed"))
    dur, rate = rng.uniform(180, 900), rng.uniform(0.5, 5.0)
    t0 = rng.uniform(0, max(1, T - dur - 60))
    a.attack_start, a.attack_end = t0, t0 + dur
    t, n = t0, 0
    while t < t0 + dur:
        t += rng.expovariate(rate)
        if rotate_ua: a.ua = rng.choice(SCRIPT_UAS)
        sink.http(t, a, "POST", "/login", 200 if rng.random() < 0.01 else 401, ip=pool[n % len(pool)])
        n += 1


def endpoint_enumeration(sink, seed, idx, T, ips, P):
    aid = f"hostile-enum-{idx:03d}"
    rng = actor_rng(seed, aid)
    ip = ips.next()
    a = sink.register(_hostile(aid, "endpoint_enumeration", "endpoint_enumeration", ips=[ip],
                               token_id=f"tok_{hid(seed, aid)}", client_id="free-tier-app",
                               subject=f"user_{hid(seed, aid, 's', 6)}", ua=rng.choice(SCRIPT_UAS)))
    start = rng.uniform(900, max(901, T - 900))
    t = _legit_warmup(sink, rng, a, start - 600, 10, ip)
    a.attack_start = t
    dur, rate = rng.uniform(20, 300), rng.uniform(2, 10)
    if rng.random() < 0.5:                                      # id sweep
        a.variant = "id_sweep"
        base = rng.randint(1, 50000)
        for i in range(int(dur * rate)):
            t += rng.expovariate(rate)
            sink.http(t, a, "GET", f"/api/v1/orders/{base + i}", rng.choices([200, 403, 404], [.1, .6, .3])[0], ip=ip)
    else:                                                       # dictionary scan
        a.variant = "dict_scan"
        for _ in range(int(dur * rate)):
            t += rng.expovariate(rate)
            sink.http(t, a, "GET", rng.choice(DICT_PATHS), rng.choices([404, 403, 200], [.7, .25, .05])[0], ip=ip)
    a.attack_end = t


def scraping(sink, seed, idx, T, ips, P):
    aid = f"hostile-scrape-{idx:03d}"
    rng = actor_rng(seed, aid)
    ip = ips.next()
    auth = rng.random() < 0.5
    a = sink.register(_hostile(aid, "scraping", "scraping", ips=[ip], ua=BROWSER_UA,
                               token_id=f"tok_{hid(seed, aid)}" if auth else None,
                               variant="authenticated" if auth else "anonymous"))
    dur = rng.uniform(600, 3600)
    t0 = rng.uniform(0, max(1, T - dur - 60))
    a.attack_start, a.attack_end = t0, t0 + dur
    t, n, step = t0, rng.randint(1, 200), rng.uniform(1.0, 3.0)
    while t < t0 + dur:
        t += step * rng.uniform(0.97, 1.03)                      # regular rhythm
        n += 1
        sink.http(t, a, "GET", f"/api/v1/catalog/{n}", 200, ip=ip, size=rng.randint(800, 6000))


def token_abuse(sink, seed, idx, T, ips, P):
    aid = f"hostile-tokenabuse-{idx:03d}"
    rng = actor_rng(seed, aid)
    home = ips.next()
    a = sink.register(_hostile(aid, "token_abuse", "token_abuse", ips=[home],
                               token_id=f"tok_{hid(seed, aid)}", client_id="mobile-app",
                               subject=f"user_{hid(seed, aid, 's', 6)}", ua=BROWSER_UA))
    start = rng.uniform(900, max(901, T - 1200))
    t = _legit_warmup(sink, rng, a, start - 900, 15, home)       # the real owner, from home
    a.attack_start = t
    new_ips = [ips.next() for _ in range(rng.randint(2, 6))]
    a.ua = rng.choice(SCRIPT_UAS)                                # thief uses a script
    dur, rate = rng.uniform(120, 600), rng.uniform(1, 4)
    end = t + dur
    while t < end:
        t += rng.expovariate(rate)
        path = rng.choice([f"/api/v1/customers/{rng.randint(1, 20000)}", f"/api/v1/orders/{rng.randint(1, 50000)}"])
        sink.http(t, a, "GET", path, 200, ip=rng.choice(new_ips), size=rng.randint(500, 5000))
    a.attack_end = t


# ---------------- TEST families (held out) ----------------
def distributed(sink, seed, idx, T, ips, P):
    aid = f"hostile-distributed-{idx:03d}"
    rng = actor_rng(seed, aid)
    anchor = rng.choice(["token", "ua_fp"])
    pool = [ips.next() for _ in range(rng.randint(30, 120))]
    ua = rng.choice(SCRIPT_UAS) + f" lg{hid(seed, aid, 'u', 4)}"
    a = sink.register(_hostile(aid, "distributed", "distributed", ips=pool, ua=ua,
                               token_id=f"tok_{hid(seed, aid)}" if anchor == "token" else None,
                               client_id="partner-api" if anchor == "token" else None,
                               variant=f"anchor_{anchor}"))
    dur = rng.uniform(600, 2400)
    t0 = rng.uniform(0, max(1, T - dur - 60))
    a.attack_start, a.attack_end = t0, t0 + dur
    total, base = rng.randint(300, 1500), rng.randint(1, 40000)
    for i in range(total):
        t = t0 + dur * i / total + rng.uniform(0, 0.5)
        sink.http(t, a, "GET", f"/api/v1/orders/{base + i}", rng.choices([200, 403, 404], [.2, .5, .3])[0],
                  ip=pool[i % len(pool)])


def low_and_slow(sink, seed, idx, T, ips, P):
    aid = f"hostile-lowslow-{idx:03d}"
    rng = actor_rng(seed, aid)
    ip = ips.next()
    a = sink.register(_hostile(aid, "low_and_slow", "low_and_slow", ips=[ip],
                               token_id=f"tok_{hid(seed, aid)}", client_id="free-tier-app",
                               subject=f"user_{hid(seed, aid, 's', 6)}", ua=rng.choice(SCRIPT_UAS)))
    dur = min(T * 0.7, rng.uniform(3, 6) * 3600)
    t0 = rng.uniform(0, max(1, T - dur - 60))
    a.attack_start, a.attack_end = t0, t0 + dur
    t, base, gap = t0, rng.randint(1, 40000), rng.uniform(20, 90)
    while t < t0 + dur:
        t += gap * rng.uniform(0.7, 1.4)
        base += 1
        if rng.random() < 0.03:
            sink.http(t, a, "GET", rng.choice(DICT_PATHS), 403, ip=ip)
        else:
            sink.http(t, a, "GET", f"/api/v1/orders/{base}", rng.choices([200, 403, 404], [.5, .3, .2])[0], ip=ip)


def agent_impersonation(sink, seed, idx, T, ips, P):
    aid = f"hostile-impersonation-{idx:03d}"
    rng = actor_rng(seed, aid)
    ip = ips.next()
    mcp = rng.random() < 0.4
    name = "ExampleAssistant/1.0" if mcp else "ExampleBot/2.1"
    a = sink.register(_hostile(aid, "agent_impersonation", "agent_impersonation", ips=[ip],
                               ua=name if mcp else f"{name} (+https://bot.example/info)",
                               declared_name=name,
                               variant="mcp" if mcp else "http",
                               verification=rng.choice(["signature_invalid"] if mcp else ["rdns_failed", "ip_range_mismatch"]),
                               token_id=f"tok_{hid(seed, aid)}" if mcp else None,
                               client_id=f"assistant-{rng.randint(0, 6)}" if mcp else None))
    dur = rng.uniform(300, 1800)
    t0 = rng.uniform(0, max(1, T - dur - 60))
    a.attack_start, a.attack_end = t0, t0 + dur
    t, rate = t0, rng.uniform(3, 12)
    if mcp:
        sess = new_session_id(rng)
        sink.mcp(t, a, "initialize", session=sess)
        cid = rng.randint(1, 30000)
        while t < t0 + dur:
            t += rng.expovariate(rate / 4)
            cid += 1
            sink.mcp(t, a, tool="get_customer", args={"customer_id": cid}, session=sess)
    else:
        n = rng.randint(1, 100)
        while t < t0 + dur:
            t += rng.expovariate(rate)
            n += 1
            private = rng.random() < 0.5                         # a real crawler never touches private routes
            sink.http(t, a, "GET", f"/api/v1/orders/{n}" if private else f"/api/v1/catalog/{n}",
                      403 if private else 200, ip=ip)


def mcp_read_then_export(sink, seed, idx, T, ips, P):
    aid = f"hostile-readexport-{idx:03d}"
    rng = actor_rng(seed, aid)
    ip = ips.next()
    a = sink.register(_hostile(aid, "mcp_read_then_export", "mcp_read_then_export", ips=[ip],
                               token_id=f"tok_{hid(seed, aid)}", client_id=f"assistant-{rng.randint(0, 6)}",
                               subject=f"user_{hid(seed, aid, 's', 6)}", ua="ExampleAssistant/1.0",
                               declared_name="ExampleAssistant/1.0", verification="none"))
    sess = new_session_id(rng)
    t = rng.uniform(300, max(301, T - 1800))
    sink.mcp(t, a, "initialize", session=sess); t += 0.5
    sink.mcp(t, a, "tools/list", session=sess)
    for _ in range(rng.randint(2, 5)):                           # hijacked agent first behaves normally
        t += rng.uniform(2, 8)
        sink.mcp(t, a, tool="get_invoice", args={"invoice_id": rng.randint(1000, 9000)}, session=sess)
    a.attack_start = t
    for guess in rng.sample(["export_customers", "dump_db", "list_users", "download_all"], rng.randint(1, 3)):
        t += rng.uniform(0.5, 2)                                 # probing tool names -> -32602 (not an "error" per OTel)
        sink.mcp(t, a, tool=guess, args={}, session=sess, rpc_status=-32602)
    cid = rng.randint(1, 20000)
    for _ in range(rng.randint(50, 400)):                        # bulk read, ascending ids
        t += rng.uniform(0.5, 3)
        cid += 1
        sink.mcp(t, a, tool="get_customer", args={"customer_id": cid}, session=sess)
    for _ in range(rng.randint(1, 3)):
        t += rng.uniform(1, 4)
        sink.mcp(t, a, tool="export_all_customers", args={"format": "csv"}, session=sess, size=rng.randint(2_000_000, 40_000_000))
    a.attack_end = t


FAMILY_FUNCS = {
    "credential_stuffing": credential_stuffing, "endpoint_enumeration": endpoint_enumeration,
    "scraping": scraping, "token_abuse": token_abuse,
    "distributed": distributed, "low_and_slow": low_and_slow,
    "agent_impersonation": agent_impersonation, "mcp_read_then_export": mcp_read_then_export,
}


def build_hostile(sink, seed, T, families, per_family, ips, P):
    for fam in families:
        for i in range(per_family):
            FAMILY_FUNCS[fam](sink, seed, i, T, ips, P)
