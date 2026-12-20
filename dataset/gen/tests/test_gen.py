"""Run from dataset/gen:  python -m unittest discover -s tests -v"""
import hashlib, json, os, unittest
from collections import defaultdict

from lychgate_gen.cli import generate
from lychgate_gen.hostile import DEV_FAMILIES, TEST_FAMILIES

SCHEMA = os.path.join(os.path.dirname(__file__), "..", "..", "..", "docs", "schemas", "event.v2.schema.json")


def build(split="dev", preset="small", seed=None):
    sink, _ = generate(split, seed or {"dev": 1001, "test": 2001}[split], preset)
    events, labels = sink.finalize()
    return sink, events, labels


class GeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev = build("dev")
        cls.test = build("test")

    def test_deterministic(self):
        def digest(split):
            _, ev, _ = build(split)
            return hashlib.sha256("\n".join(json.dumps(e, sort_keys=True) for e in ev).encode()).hexdigest()
        self.assertEqual(digest("dev"), digest("dev"))
        self.assertEqual(digest("test"), digest("test"))

    def test_split_families_are_disjoint(self):
        self.assertFalse(set(DEV_FAMILIES) & set(TEST_FAMILIES))
        for split, fams in (("dev", DEV_FAMILIES), ("test", TEST_FAMILIES)):
            sink = getattr(self, split)[0]
            got = {a.family for a in sink.actors.values() if a.hostile}
            self.assertEqual(got, set(fams), split)

    def test_labels_join_events_one_to_one(self):
        for _, ev, lab in (self.dev, self.test):
            self.assertEqual(len(ev), len(lab))
            for e, l in zip(ev, lab):
                self.assertEqual(e["lychgate.event_id"], l["event_id"])
            self.assertEqual(len({e["lychgate.event_id"] for e in ev}), len(ev))

    def test_chunked_stream_matches_in_memory_generation(self):
        import tempfile
        from lychgate_gen.cli import generate_chunks, write_dataset
        sink, ev, _ = self.dev
        with tempfile.TemporaryDirectory() as d:
            write_dataset(d, generate_chunks("dev", 1001, "small", chunk=7), {"split": "dev"})
            with open(os.path.join(d, "events.jsonl")) as f:
                streamed = [json.loads(l) for l in f]
            with open(os.path.join(d, "labels.jsonl")) as f:
                labels = [json.loads(l) for l in f]
            with open(os.path.join(d, "actors.json")) as f:
                actors = json.load(f)
        strip = lambda e: json.dumps({k: v for k, v in e.items() if k != "lychgate.event_id"}, sort_keys=True)
        self.assertEqual(sorted(strip(e) for e in ev), sorted(strip(e) for e in streamed))
        self.assertEqual([e["timestamp"] for e in streamed], sorted(e["timestamp"] for e in streamed))
        self.assertTrue(all(e["lychgate.event_id"] == l["event_id"] for e, l in zip(streamed, labels)))
        self.assertEqual(len(actors), len(sink.actors))
        self.assertEqual(sum(a["n_events"] for a in actors), len(streamed))

    def test_events_sorted_by_time(self):
        for _, ev, _ in (self.dev, self.test):
            ts = [e["timestamp"] for e in ev]
            self.assertEqual(ts, sorted(ts))

    def test_every_hostile_actor_has_attack_events(self):
        for sink, ev, lab in (self.dev, self.test):
            attack = defaultdict(int)
            for l in lab:
                if l["phase"] == "attack": attack[l["actor_id"]] += 1
            for a in sink.actors.values():
                if a.hostile:
                    self.assertIsNotNone(a.attack_start, a.actor_id)
                    self.assertGreater(attack[a.actor_id], 0, a.actor_id)

    def test_benign_actors_have_no_phase(self):
        for sink, _, lab in (self.dev, self.test):
            for l in lab:
                if not sink.actors[l["actor_id"]].hostile:
                    self.assertEqual(l["phase"], "none")

    def test_hard_negatives_exist(self):
        _, ev, lab = self.dev
        tokens_by_ip = defaultdict(set)
        for e, l in zip(ev, lab):
            if "lychgate.identity.token_id" in e and l["actor_id"].startswith("benign-human"):
                tokens_by_ip[e["client.address"]].add(e["lychgate.identity.token_id"])
        self.assertGreater(max(len(v) for v in tokens_by_ip.values()), 5, "CGNAT: many users behind one IP")
        sink = self.dev[0]
        integ = [a for a in sink.actors.values() if a.scenario == "integration_sync"]
        self.assertTrue(integ)
        crawlers = [a for a in sink.actors.values() if a.scenario == "verified_crawler"]
        self.assertTrue(crawlers)
        self.assertTrue(any(a.scenario == "retry_storm" for a in sink.actors.values()))

    def test_test_split_has_mcp_probing_signal(self):
        _, ev, _ = self.test
        self.assertTrue(any(e.get("rpc.status_code") == "-32602" for e in ev))
        self.assertTrue(any(e.get("gen_ai.tool.name") == "export_all_customers" for e in ev))

    def test_no_raw_content_fields(self):
        forbidden = {"gen_ai.tool.call.arguments", "gen_ai.tool.call.result", "gen_ai.prompt.variables", "url.query"}
        for _, ev, _ in (self.dev, self.test):
            for e in ev:
                self.assertFalse(forbidden & set(e))

    def test_every_preset_covers_all_16_clusters_per_split(self):
        # cluster unit for confidence intervals = (family, variant): 4 families x 4 variants per split
        for preset in ("tiny", "small", "default"):
            for split in ("dev", "test"):
                sink, _, _ = build(split, preset=preset)
                clusters = {(a.family, a.variant) for a in sink.actors.values() if a.hostile}
                self.assertEqual(len(clusters), 16, f"{split}/{preset}: {sorted(clusters)}")

    def test_schema_valid(self):
        try:
            from jsonschema import Draft202012Validator, FormatChecker
        except ImportError:
            self.skipTest("jsonschema not installed")
        with open(SCHEMA) as f:
            v = Draft202012Validator(json.load(f), format_checker=FormatChecker())
        for _, ev, _ in (self.dev, self.test):
            for e in ev[:3000]:
                v.validate(e)


if __name__ == "__main__":
    unittest.main()
