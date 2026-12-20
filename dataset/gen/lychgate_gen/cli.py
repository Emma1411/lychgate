"""Usage (from dataset/gen):
    python -m lychgate_gen.cli --split dev  --out ../out/dev
    python -m lychgate_gen.cli --split test --out ../out/test --seed 2001 --preset small

Generation is chunked (CHUNK actors at a time) and merged with a k-way merge, so memory stays bounded
whatever the population size (the official benign-only replay has 10,000+ actors over 8 hours).
"""
import argparse, hashlib, heapq, json, os, shutil, sys
from collections import Counter

from . import __version__
from .benign import benign_tasks, build_benign, run_benign
from .core import IPAlloc, Sink, ts, ua_fp
from .hostile import DEV_FAMILIES, FAMILY_FUNCS, TEST_FAMILIES, build_hostile, hostile_tasks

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
CHUNK = 300


def _setup(split, preset, benign_scale, benign_counts, per_family):
    cfg = PRESETS[preset]
    counts = {k: (0 if v == 0 else max(1, round(v * benign_scale))) for k, v in cfg["benign"].items()}
    counts.update(benign_counts or {})
    return cfg, counts, per_family or cfg["per_family"]


def generate(split, seed, preset, benign_scale=1.0, hostile=True, benign_counts=None, per_family=None):
    """In-memory generation (tests, small presets)."""
    cfg, counts, pf = _setup(split, preset, benign_scale, benign_counts, per_family)
    T, P, sink = cfg["hours"] * 3600.0, PARAMS[split], Sink()
    benign_ips, cgnat_ips, hostile_ips = IPAlloc(1), IPAlloc(2), IPAlloc(66)
    # ~12 mobile users per shared CGNAT address, whatever the population size (a fixed pool would
    # make shared-IP load grow linearly with the number of actors and distort IP-keyed baselines)
    cgnat = [cgnat_ips.next() for _ in range(max(4, round(counts["human"] * 0.4 / 12)))]
    build_benign(sink, seed, T, counts, benign_ips, cgnat, P)
    if hostile:
        build_hostile(sink, seed, T, DEV_FAMILIES if split == "dev" else TEST_FAMILIES, pf, hostile_ips, P)
    return sink, T


def _actor_dict(a, n_events):
    return {"actor_id": a.actor_id, "actor_class": a.actor_class, "scenario": a.scenario, "family": a.family,
            "variant": a.variant or "default", "hostile": a.hostile, "n_events": n_events,
            "attack_start": ts(a.attack_start) if a.attack_start is not None else None,
            "attack_end": ts(a.attack_end) if a.attack_end is not None else None,
            "entity_keys": {"token": sorted(a.tokens_seen), "ip": sorted(a.ips_seen),
                            "ua_fp": sorted({ua_fp(u) for u in a.uas_seen}),
                            "client": [a.client_id] if a.client_id else [],
                            "subject": [a.subject] if a.subject else []}}


def generate_chunks(split, seed, preset, benign_scale=1.0, hostile=True, benign_counts=None, per_family=None, chunk=CHUNK):
    """Yield (rows, actor_dicts, T) per chunk of actors. Same actors, same order, same RNG as generate()."""
    cfg, counts, pf = _setup(split, preset, benign_scale, benign_counts, per_family)
    T, P = cfg["hours"] * 3600.0, PARAMS[split]
    benign_ips, cgnat_ips, hostile_ips = IPAlloc(1), IPAlloc(2), IPAlloc(66)
    cgnat = [cgnat_ips.next() for _ in range(max(4, round(counts["human"] * 0.4 / 12)))]
    fams = DEV_FAMILIES if split == "dev" else TEST_FAMILIES
    tasks = [("b", k, i) for k, i in benign_tasks(counts)]
    if hostile:
        tasks += [("h", f, i) for f, i in hostile_tasks(fams, pf)]
    for start in range(0, len(tasks), chunk):
        sink = Sink()
        for kind, name, i in tasks[start:start + chunk]:
            if kind == "b":
                run_benign(name, sink, seed, i, T, benign_ips, cgnat, P)
            else:
                FAMILY_FUNCS[name](sink, seed, i, T, hostile_ips, P)
        rows = sink.chunk_rows()
        per_actor = Counter(r[3] for r in rows)
        yield rows, [_actor_dict(a, per_actor.get(a.actor_id, 0)) for a in sink.actors.values()], T


def write_dataset(out, chunk_iter, meta):
    os.makedirs(out, exist_ok=True)
    tmp = os.path.join(out, ".chunks")
    os.makedirs(tmp, exist_ok=True)
    files, actors, T = [], [], 0.0
    for ci, (rows, acts, T) in enumerate(chunk_iter):
        path = os.path.join(tmp, f"{ci:05d}.part")
        with open(path, "w") as f:
            for li, (tstr, _seq, ev, aid, phase) in enumerate(rows):
                f.write(f"{tstr}\t{ci:05d}\t{li:08d}\t{aid}\t{phase}\t{json.dumps(ev, separators=(',', ':'))}\n")
        files.append(path)
        actors += acts
        del rows
    handles = [open(p) for p in files]
    sha, n = hashlib.sha256(), 0
    try:
        merged = heapq.merge(*handles, key=lambda line: tuple(line.split("\t", 3)[:3]))
        with open(os.path.join(out, "events.jsonl"), "w") as fe, open(os.path.join(out, "labels.jsonl"), "w") as fl:
            for line in merged:
                _t, _c, _l, aid, phase, ev_json = line.rstrip("\n").split("\t", 5)
                n += 1
                eid = f"ev-{n:07d}"
                ev_line = '{"lychgate.event_id":"%s",%s\n' % (eid, ev_json[1:])
                fe.write(ev_line)
                sha.update(ev_line.encode())
                fl.write(json.dumps({"v": 2, "event_id": eid, "actor_id": aid, "phase": phase}, separators=(",", ":")) + "\n")
    finally:
        for h in handles:
            h.close()
    shutil.rmtree(tmp)
    json.dump(actors, open(os.path.join(out, "actors.json"), "w"), indent=1)
    manifest = {"generator_version": __version__, **meta, "hours": T / 3600, "n_events": n, "n_actors": len(actors),
                "actors_by_class": dict(Counter(a["actor_class"] for a in actors)),
                "hostile_actors_by_family": dict(Counter(a["family"] for a in actors if a["hostile"])),
                "events_sha256": sha.hexdigest()}
    json.dump(manifest, open(os.path.join(out, "manifest.json"), "w"), indent=1)
    return manifest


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
    ap.add_argument("--chunk", type=int, default=CHUNK, help="actors generated per in-memory chunk")
    args = ap.parse_args(argv)
    seed = args.seed if args.seed is not None else DEFAULT_SEED[args.split]
    bc = {k: int(v) for k, v in (kv.split("=") for kv in args.benign_counts.split(","))} if args.benign_counts else None
    chunks = generate_chunks(args.split, seed, args.preset, args.benign_scale, not args.no_hostile, bc, args.per_family, args.chunk)
    meta = {"split": args.split, "seed": seed, "preset": args.preset, "benign_scale": args.benign_scale,
            "hostile_included": not args.no_hostile}
    print(json.dumps(write_dataset(args.out, chunks, meta), indent=2))


if __name__ == "__main__":
    sys.exit(main())
