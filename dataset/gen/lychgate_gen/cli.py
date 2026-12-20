"""Usage (from dataset/gen):
    python -m lychgate_gen.cli --split dev  --out ../out/dev
    python -m lychgate_gen.cli --split test --out ../out/test --seed 2001 --preset small
"""
import argparse, hashlib, json, os, sys
from collections import Counter

from . import __version__
from .benign import build_benign
from .core import IPAlloc, Sink, ts, ua_fp
from .hostile import DEV_FAMILIES, TEST_FAMILIES, build_hostile

PRESETS = {
    "tiny":    {"hours": 1, "benign": dict(human=12, integration=2, retry=2, crawler=0, agent=4, dev=2), "per_family": 4},
    "small":   {"hours": 2, "benign": dict(human=30, integration=4, retry=3, crawler=1, agent=8, dev=3), "per_family": 4},
    "default": {"hours": 8, "benign": dict(human=150, integration=12, retry=8, crawler=3, agent=25, dev=6), "per_family": 16},
}
# Benign parameter ranges. The test split widens them so benign test traffic is not a clone of dev.
PARAMS = {
    "dev":  {"sync_interval": (20, 120), "sigma": 0.7, "len": 1.0, "crawl": 1.0, "agent": 1.0},
    "test": {"sync_interval": (12, 200), "sigma": 0.9, "len": 1.4, "crawl": 0.7, "agent": 1.5},
}
DEFAULT_SEED = {"dev": 1001, "test": 2001}


def generate(split, seed, preset, benign_scale=1.0, hostile=True, benign_counts=None, per_family=None):
    cfg = PRESETS[preset]
    T = cfg["hours"] * 3600.0
    P = PARAMS[split]
    sink = Sink()
    benign_ips, cgnat_ips, bot_ips, hostile_ips = IPAlloc(1), IPAlloc(2), IPAlloc(3), IPAlloc(66)
    counts = {k: (0 if v == 0 else max(1, round(v * benign_scale))) for k, v in cfg["benign"].items()}
    counts.update(benign_counts or {})
    # ~12 mobile users per shared CGNAT address, whatever the population size (a fixed pool would
    # make shared-IP load grow linearly with the number of actors and distort IP-keyed baselines)
    cgnat = [cgnat_ips.next() for _ in range(max(4, round(counts["human"] * 0.4 / 12)))]
    build_benign(sink, seed, T, counts, benign_ips, cgnat, P)
    if hostile:
        build_hostile(sink, seed, T, DEV_FAMILIES if split == "dev" else TEST_FAMILIES,
                      per_family or cfg["per_family"], hostile_ips, P)
    return sink, T


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", choices=["dev", "test"], required=True)
    ap.add_argument("--seed", type=int)
    ap.add_argument("--preset", choices=list(PRESETS), default="default")
    ap.add_argument("--out", required=True)
    ap.add_argument("--benign-scale", type=float, default=1.0, help="multiply benign actor counts (FP-budget runs)")
    ap.add_argument("--benign-counts", help="override counts, e.g. human=6000,integration=150,agent=800")
    ap.add_argument("--per-family", type=int, help="override hostile actors per family (multiple of 4 keeps clusters balanced)")
    ap.add_argument("--no-hostile", action="store_true", help="benign-only replay, to measure the alert budget")
    args = ap.parse_args(argv)
    seed = args.seed if args.seed is not None else DEFAULT_SEED[args.split]
    sink, T = generate(args.split, seed, args.preset, args.benign_scale, not args.no_hostile,
                       {k: int(v) for k, v in (kv.split("=") for kv in args.benign_counts.split(","))} if args.benign_counts else None,
                       args.per_family)
    events, labels = sink.finalize()
    os.makedirs(args.out, exist_ok=True)
    paths = {n: os.path.join(args.out, n) for n in ("events.jsonl", "labels.jsonl", "actors.json", "manifest.json")}
    with open(paths["events.jsonl"], "w") as f:
        for e in events: f.write(json.dumps(e, separators=(",", ":")) + "\n")
    with open(paths["labels.jsonl"], "w") as f:
        for l in labels: f.write(json.dumps(l, separators=(",", ":")) + "\n")
    counts = Counter(l["actor_id"] for l in labels)
    actors = []
    for a in sink.actors.values():
        actors.append({"actor_id": a.actor_id, "actor_class": a.actor_class, "scenario": a.scenario, "family": a.family,
                       "variant": a.variant or "default",
                       "hostile": a.hostile, "n_events": counts.get(a.actor_id, 0),
                       "attack_start": ts(a.attack_start) if a.attack_start is not None else None,
                       "attack_end": ts(a.attack_end) if a.attack_end is not None else None,
                       "entity_keys": {"token": sorted(a.tokens_seen), "ip": sorted(a.ips_seen),
                                       "ua_fp": sorted({ua_fp(u) for u in a.uas_seen}),
                                       "client": [a.client_id] if a.client_id else [],
                                       "subject": [a.subject] if a.subject else []}})
    json.dump(actors, open(paths["actors.json"], "w"), indent=1)
    digest = hashlib.sha256(open(paths["events.jsonl"], "rb").read()).hexdigest()
    manifest = {"generator_version": __version__, "split": args.split, "seed": seed, "preset": args.preset,
                "hours": T / 3600, "benign_scale": args.benign_scale, "hostile_included": not args.no_hostile, "n_events": len(events), "n_actors": len(actors),
                "actors_by_class": dict(Counter(a["actor_class"] for a in actors)),
                "hostile_actors_by_family": dict(Counter(a["family"] for a in actors if a["hostile"])),
                "events_sha256": digest}
    json.dump(manifest, open(paths["manifest.json"], "w"), indent=1)
    print(json.dumps(manifest, indent=1))


if __name__ == "__main__":
    sys.exit(main())
