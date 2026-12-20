"""Benign traffic profiles, including the hard negatives that break naive detectors."""
from .core import Actor, actor_rng, hid, new_session_id

BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile Safari/604.1",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
]
TOOLS_LOOKUP = ["search_orders", "get_invoice", "get_customer", "list_customers", "export_report"]


def _status(rng, p404=0.03, p401=0.01):
    r = rng.random()
    return 404 if r < p404 else 401 if r < p404 + p401 else 200


def human_web(sink, seed, idx, T, ips, cgnat, P):
    aid = f"benign-human-{idx:04d}"
    rng = actor_rng(seed, aid)
    shared = rng.random() < 0.4
    home = ips.next()
    a = sink.register(Actor(aid, "benign_human", "human_web", "benign", ips=[home],
                            token_id=f"tok_{hid(seed, aid)}", subject=f"user_{hid(seed, aid, 's', 6)}",
                            ua=rng.choice(BROWSERS)))
    mine = [rng.randint(1000, 9000) for _ in range(rng.randint(5, 25))]
    for _ in range(rng.randint(1, 3)):
        t = rng.uniform(0, max(1, T - 900))
        ip = rng.choice(cgnat) if shared else home
        for _ in range(rng.randint(10, int(60 * P["len"]))):
            t += rng.lognormvariate(1.8, P["sigma"])
            k = rng.random()
            path = ("/api/v1/orders" if k < .25 else f"/api/v1/orders/{rng.choice(mine)}" if k < .70
                    else f"/api/v1/invoices/{rng.choice(mine)}" if k < .90 else f"/api/v1/catalog/{rng.randint(1, 500)}")
            sink.http(t, a, "GET", path, _status(rng), ip=ip, size=rng.randint(300, 9000))


def integration(sink, seed, idx, T, ips, P):
    aid = f"benign-integration-{idx:03d}"
    rng = actor_rng(seed, aid)
    pool = [ips.next() for _ in range(rng.randint(1, 3))]
    a = sink.register(Actor(aid, "benign_integration", "integration_sync", "benign", ips=pool,
                            token_id=f"tok_{hid(seed, aid)}", client_id=f"acme-sync-{idx:03d}",
                            ua=f"acme-sync/2.{idx % 9} (python-requests/2.31)"))
    interval = rng.uniform(*P["sync_interval"])
    pointer = rng.randint(100_000, 900_000)       # sequential ids: a hard negative for enumeration
    t, cyc = rng.uniform(0, interval), 0
    while t < T:
        ip, tt = pool[cyc % len(pool)], t
        sink.http(tt, a, "GET", "/api/v1/orders", 200, ip=ip, size=rng.randint(2000, 20000))
        for _ in range(rng.randint(3, 15)):
            tt += rng.uniform(0.2, 0.6)
            pointer += 1
            r = rng.random()
            sink.http(tt, a, "GET", f"/api/v1/orders/{pointer}", 500 if r < .007 else 429 if r < .01 else 200,
                      ip=ip, size=rng.randint(500, 4000))
        t += interval * rng.uniform(0.95, 1.05)
        cyc += 1


def retry_storm(sink, seed, idx, T, ips, P):
    aid = f"benign-retrystorm-{idx:03d}"
    rng = actor_rng(seed, aid)
    ip = ips.next()
    a = sink.register(Actor(aid, "benign_integration", "retry_storm", "benign", ips=[ip],
                            token_id=f"tok_{hid(seed, aid, 'a')}", client_id=f"acme-batch-{idx:03d}",
                            ua="acme-batch/1.4 (java-http-client/21)"))
    interval = rng.uniform(60, 180)
    t_exp = rng.uniform(0.2 * T, 0.8 * T)
    t, expired_done = rng.uniform(0, interval), False
    while t < T:
        if not expired_done and t >= t_exp:                      # token expired: 401 burst with backoff
            back, tt = 1.0, t
            for _ in range(rng.randint(5, 15)):
                sink.http(tt, a, "GET", "/api/v1/orders", 401, ip=ip)
                tt += back * rng.uniform(0.8, 1.2)
                back = min(back * 2, 30)
            a.token_id = f"tok_{hid(seed, aid, 'b')}"            # refreshed credential
            t, expired_done = tt, True
        for j in range(rng.randint(2, 8)):
            sink.http(t + 0.3 * j, a, "GET", f"/api/v1/orders/{rng.randint(1, 9000)}", 200, ip=ip)
        t += interval * rng.uniform(0.9, 1.1)


def verified_crawler(sink, seed, idx, T, ips, P):
    aid = f"benign-crawler-{idx:02d}"
    rng = actor_rng(seed, aid)
    a = sink.register(Actor(aid, "benign_bot", "verified_crawler", "benign", ips=[ips.next()],
                            ua="ExampleBot/2.1 (+https://bot.example/info)",
                            declared_name="ExampleBot/2.1", verification="rdns_confirmed"))
    t, n = rng.uniform(0, 60), rng.randint(1, 100)
    sink.http(t, a, "GET", "/robots.txt", 200)
    while t < T:                                                # regular + sequential: scraper lookalike
        t += rng.uniform(1.5, 3.0) * P["crawl"]
        n += 1
        sink.http(t, a, "GET", f"/api/v1/catalog/{n}", 200, size=rng.randint(800, 6000))


def llm_agent(sink, seed, idx, T, ips, P):
    aid = f"benign-agent-{idx:03d}"
    rng = actor_rng(seed, aid)
    ip = ips.next()
    verified = rng.random() < 0.5
    a = sink.register(Actor(aid, "benign_agent", "llm_agent", "benign", ips=[ip],
                            token_id=f"tok_{hid(seed, aid)}", client_id=f"assistant-{idx % 7}",
                            subject=f"user_{hid(seed, aid, 's', 6)}", ua="ExampleAssistant/1.0",
                            declared_name="ExampleAssistant/1.0",
                            verification="signature_valid" if verified else "none"))
    mine = [rng.randint(1000, 9000) for _ in range(rng.randint(5, 20))]
    for _ in range(rng.randint(1, 3)):
        sess, t = new_session_id(rng), rng.uniform(0, max(1, T - 600))
        sink.mcp(t, a, "initialize", session=sess); t += rng.uniform(0.2, 1)
        sink.mcp(t, a, "tools/list", session=sess)
        pattern = rng.choice(["lookup", "review", "report"])
        calls = {"lookup": [("search_orders", {"query": "late deliveries"})] + [("get_invoice", None)] * rng.randint(2, 6),
                 "review": [("list_customers", {"page": 1})] + [("get_customer", None)] * rng.randint(1, 5),
                 "report": [("search_orders", {"query": "monthly"}), ("get_invoice", None), ("get_invoice", None),
                            ("export_report", None)]}[pattern]
        for tool, args in calls:
            t += rng.uniform(1.0, 6.0) * P["agent"]
            if args is None:
                key = {"get_invoice": "invoice_id", "get_customer": "customer_id", "export_report": "report_id"}[tool]
                args = {key: rng.choice(mine)}
            sink.mcp(t, a, tool=tool, args=args, session=sess, rpc_status=-32602 if rng.random() < .02 else None)


def dev_noise(sink, seed, idx, T, ips, P):
    aid = f"benign-dev-{idx:02d}"
    rng = actor_rng(seed, aid)
    a = sink.register(Actor(aid, "benign_human", "dev_noise", "benign", ips=[ips.next()],
                            token_id=f"tok_{hid(seed, aid)}", client_id="dev-postman",
                            subject=f"user_{hid(seed, aid, 's', 6)}", ua="PostmanRuntime/7.43"))
    t = rng.uniform(0, max(1, T - 900))
    for status in [401] * rng.randint(3, 10) + [403] * rng.randint(0, 4) + [404] * rng.randint(1, 6) + [200] * rng.randint(3, 10):
        t += rng.uniform(2, 20)
        sink.http(t, a, "GET", f"/api/v1/orders/{rng.randint(1, 9000)}", status)


def build_benign(sink, seed, T, counts, ips, cgnat, P):
    for i in range(counts["human"]):       human_web(sink, seed, i, T, ips, cgnat, P)
    for i in range(counts["integration"]): integration(sink, seed, i, T, ips, P)
    for i in range(counts["retry"]):       retry_storm(sink, seed, i, T, ips, P)
    for i in range(counts["crawler"]):     verified_crawler(sink, seed, i, T, ips, P)
    for i in range(counts["agent"]):       llm_agent(sink, seed, i, T, ips, P)
    for i in range(counts["dev"]):         dev_noise(sink, seed, i, T, ips, P)


BENIGN_ORDER = ("human", "integration", "retry", "crawler", "agent", "dev")


def benign_tasks(counts):
    return [(k, i) for k in BENIGN_ORDER for i in range(counts[k])]


def run_benign(kind, sink, seed, idx, T, ips, cgnat, P):
    if kind == "human": human_web(sink, seed, idx, T, ips, cgnat, P)
    elif kind == "integration": integration(sink, seed, idx, T, ips, P)
    elif kind == "retry": retry_storm(sink, seed, idx, T, ips, P)
    elif kind == "crawler": verified_crawler(sink, seed, idx, T, ips, P)
    elif kind == "agent": llm_agent(sink, seed, idx, T, ips, P)
    elif kind == "dev": dev_noise(sink, seed, idx, T, ips, P)
    else: raise ValueError(f"unknown benign actor kind: {kind}")
