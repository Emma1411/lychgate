#!/usr/bin/env python3
"""Generate a tiny labeled API log (JSONL) + labels.json for the CrowdSec spike.

Feasibility check only: NOT the evaluation dataset (see docs/PREREGISTRATION.md).
"""
import json, random, sys
from datetime import datetime, timedelta, timezone

out_events, out_labels = sys.argv[1], sys.argv[2]
random.seed(7)
t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
ev = []

def add(t, ip, tok, path, status, method="GET"):
    ev.append({"ts": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "src_ip": ip, "token_id": tok,
               "method": method, "path": path, "status": status})

# benign A: steady client, one IP
for i in range(60):
    add(t0 + timedelta(seconds=10 * i), "198.51.100.10", "tok_benign_A",
        f"/api/v1/orders/{random.choice([5, 6, 7])}", 200)
# benign B: integration, two IPs, steady volume over many distinct orders
for i in range(120):
    add(t0 + timedelta(seconds=5 * i), random.choice(["198.51.100.20", "198.51.100.21"]),
        "tok_benign_B", f"/api/v1/orders/{2000 + i}", 200)
# benign C: retry storm after token expiry (6x 401 then success)
for i in range(6):
    add(t0 + timedelta(seconds=2 * i), "198.51.100.30", "tok_benign_C", "/api/v1/orders/9", 401)
add(t0 + timedelta(seconds=20), "198.51.100.30", "tok_benign_C", "/api/v1/orders/9", 200)
# hostile H1: stolen token used from 5 IPs in ~4 minutes  (Q1)
for i, ip in enumerate(["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5"]):
    add(t0 + timedelta(seconds=50 * i), ip, "tok_hostile_H1", "/api/v1/orders/1", 200)
# hostile H2: ID enumeration, 40 ids in 20 seconds  (Q2)
for i in range(40):
    add(t0 + timedelta(seconds=0.5 * i), "203.0.113.50", "tok_hostile_H2",
        f"/api/v1/orders/{1000 + i}", random.choice([200, 404]))
# hostile H3: low and slow, weak signals over ~15 min  (Q3)
add(t0 + timedelta(seconds=0),   "203.0.113.60", "tok_hostile_H3", "/api/v1/orders/3", 401)
add(t0 + timedelta(seconds=200), "203.0.113.60", "tok_hostile_H3", "/api/v1/orders/3", 401)
add(t0 + timedelta(seconds=400), "203.0.113.61", "tok_hostile_H3", "/api/v1/orders/3", 403)
add(t0 + timedelta(seconds=700), "203.0.113.61", "tok_hostile_H3", "/admin/export", 403)
add(t0 + timedelta(seconds=900), "203.0.113.60", "tok_hostile_H3", "/api/v1/orders/4", 200)

ev.sort(key=lambda e: e["ts"])
with open(out_events, "w") as f:
    for e in ev:
        f.write(json.dumps(e) + "\n")

labels = {
    "tok_benign_A": {"hostile": False, "note": "steady client"},
    "tok_benign_B": {"hostile": False, "note": "multi-IP integration, high volume"},
    "tok_benign_C": {"hostile": False, "note": "401 retry storm after expiry"},
    "tok_hostile_H1": {"hostile": True, "expected_by": "q1", "note": "token used from 5 IPs"},
    "tok_hostile_H2": {"hostile": True, "expected_by": "q2", "note": "ID enumeration"},
    "tok_hostile_H3": {"hostile": True, "expected_by": "q3", "note": "low and slow weak signals"},
}
json.dump(labels, open(out_labels, "w"), indent=2)
print(f"{len(ev)} events, {len(labels)} actors")