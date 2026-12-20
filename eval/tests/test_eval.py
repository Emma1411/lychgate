"""Run from eval/:  python -m unittest discover -s tests -v"""
import unittest

from lychgate_eval.core import (calibrate, calibrate_union, evaluate, evaluate_multi, max_false_alerts, merge_curves,
                                paired_gain, threshold_for_k)
from lychgate_eval.detectors import Curves, IpAuthFail, IpRate, TokenEwma
from lychgate_eval.stats import cluster_bootstrap_ci, min_actors_for_zero_fp, poisson_upper, wilson


def ev(ip="1.1.1.1", status=200, token=None):
    e = {"client.address": ip, "http.response.status_code": status}
    if token:
        e["lychgate.identity.token_id"] = token
    return e


class StatsTests(unittest.TestCase):
    def test_poisson_bounds(self):
        self.assertAlmostEqual(poisson_upper(0), 2.996, places=2)
        self.assertAlmostEqual(poisson_upper(1), 4.744, places=2)
        self.assertAlmostEqual(poisson_upper(2), 6.296, places=2)

    def test_zero_fp_population_for_budget_5(self):
        self.assertEqual(min_actors_for_zero_fp(5), 5992)

    def test_wilson_and_bootstrap(self):
        lo, hi = wilson(8, 10)
        self.assertTrue(0.4 < lo < 0.8 < hi < 1.0)
        self.assertEqual(cluster_bootstrap_ci({"a": [1, 1], "b": [1]}), (1.0, 1.0))


class DetectorTests(unittest.TestCase):
    def test_ip_rate_window(self):
        d = IpRate()
        for t in (0, 10, 20):
            d.update(ev(), t)
        self.assertEqual(d.c.best["ip:1.1.1.1"], 3.0)
        d2 = IpRate()
        for t in (0, 100, 200):
            d2.update(ev(), t)
        self.assertEqual(d2.c.best["ip:1.1.1.1"], 1.0)

    def test_authfail_ignores_success(self):
        d = IpAuthFail()
        d.update(ev(status=200), 0)
        self.assertEqual(d.c.best, {})
        d.update(ev(status=401), 1)
        d.update(ev(status=403), 2)
        self.assertEqual(d.c.best["ip:1.1.1.1"], 2.0)

    def test_ewma_ignores_tokenless_and_flags_burst(self):
        d = TokenEwma()
        d.update(ev(), 0)
        self.assertEqual(d.c.best, {})
        for minute in range(10):                      # quiet baseline: 1 request per minute
            d.update(ev(token="tok"), minute * 60 + 1)
        base = d.c.best.get("token:tok", 0.0)
        for i in range(40):                           # burst inside one minute
            d.update(ev(token="tok"), 700 + i * 0.5)
        self.assertGreater(d.c.best["token:tok"], max(base, 5.0))


class CalibrationTests(unittest.TestCase):
    def curves(self, peaks):
        c = Curves()
        for i, p in enumerate(peaks):
            c.observe(f"ip:{i}", float(i), float(p))
        return c

    def test_picks_smallest_threshold_meeting_upper_bound(self):
        r = calibrate(self.curves([1, 1, 2, 3, 5]), n_benign=20000, budget=5.0)
        self.assertEqual(r["theta"], 2.0)
        self.assertEqual(r["false_alerts"], 3)
        self.assertLessEqual(r["rate_per_10k_upper95"], 5.0)
        self.assertFalse(r["underpowered"])

    def test_refuses_underpowered_population(self):
        r = calibrate(self.curves([1, 2, 3]), n_benign=100, budget=5.0)
        self.assertTrue(r["underpowered"])
        self.assertEqual(r["theta"], float("inf"))

    def test_point_mode_is_marked_and_allowed_on_small_sets(self):
        r = calibrate(self.curves([1, 2, 3]), n_benign=100, budget=5.0, mode="point")
        self.assertFalse(r["underpowered"])
        self.assertEqual(r["mode"], "point")


class UnionAndPairedTests(unittest.TestCase):
    def test_max_false_alerts_by_population(self):
        self.assertEqual(max_false_alerts(5000, 5.0), -1)    # cannot demonstrate the budget at all
        self.assertEqual(max_false_alerts(7760, 5.0), 0)
        self.assertEqual(max_false_alerts(10000, 5.0), 1)
        self.assertEqual(max_false_alerts(20000, 5.0), 4)

    def test_threshold_for_k(self):
        c = Curves()
        for i, p in enumerate([1, 2, 3, 4]):
            c.observe(f"ip:{i}", float(i), float(p))
        self.assertEqual(threshold_for_k(c, 2), (3.0, 2))
        self.assertEqual(threshold_for_k(c, 0), (5.0, 0))

    def test_union_shares_the_false_alert_budget(self):
        a, b = Curves(), Curves()
        for i, p in enumerate([1, 2, 3]):
            a.observe(f"ip:{i}", float(i), float(p))
            b.observe(f"token:{i}", float(i), float(p))
        u = calibrate_union({"x": a, "y": b}, ["x", "y"], n_benign=10000, budget=5.0)
        self.assertEqual(u["false_alerts"], 1)               # K=1 in total, not 1 per member
        self.assertEqual(u["members"]["x"]["false_alerts"], 1)
        self.assertEqual(u["members"]["y"]["false_alerts"], 0)
        self.assertLessEqual(u["rate_per_10k_upper95"], 5.0)

    def test_union_merges_alerts_from_members(self):
        from lychgate_eval.detectors import parse_ts
        t0 = parse_ts("2026-12-01T00:00:00.000Z")
        actors = [{"actor_id": "H1", "hostile": True, "family": "f", "variant": "v1",
                   "attack_start": "2026-12-01T00:00:00.000Z", "attack_end": "2026-12-01T00:10:00.000Z",
                   "entity_keys": {"ip": ["9.9.9.9"], "token": []}},
                  {"actor_id": "H2", "hostile": True, "family": "f", "variant": "v2",
                   "attack_start": "2026-12-01T00:00:00.000Z", "attack_end": "2026-12-01T00:10:00.000Z",
                   "entity_keys": {"ip": ["8.8.8.8"], "token": ["tokX"]}}]
        ip_c, tok_c = Curves(), Curves()
        ip_c.observe("ip:9.9.9.9", t0 + 5, 9.0)
        tok_c.observe("token:tokX", t0 + 7, 9.0)
        r = evaluate_multi([(ip_c, 5.0), (tok_c, 5.0)], actors)
        self.assertEqual(r["detected"], 2)
        self.assertEqual(sorted(r["detected_ids"]), ["H1", "H2"])

    def test_paired_gain_uses_same_actors(self):
        ra = {"detected_ids": ["a1", "a2", "b1", "b2"], "actor_clusters":
              {"a1": "A", "a2": "A", "b1": "B", "b2": "B", "a3": "A", "b3": "B"}}
        rb = {"detected_ids": ["a1", "b1"], "actor_clusters": ra["actor_clusters"]}
        gain, lo, hi = paired_gain(ra, rb)
        self.assertAlmostEqual(gain, 2 / 6, places=6)
        self.assertLessEqual(lo, gain)
        self.assertGreaterEqual(hi, gain)


class ZeroModeAndPoolingTests(unittest.TestCase):
    def test_zero_mode_never_allows_a_false_alert(self):
        c = Curves()
        for i, p in enumerate([1, 2, 3, 4]):
            c.observe(f"ip:{i}", float(i), float(p))
        r = calibrate(c, n_benign=20000, budget=5.0, mode="zero")
        self.assertEqual(r["false_alerts"], 0)
        self.assertEqual(r["theta"], 5.0)
        self.assertFalse(r["underpowered"])

    def test_pooled_replays_keep_same_named_entities_apart(self):
        a, b = Curves(), Curves()
        a.observe("ip:10.1.1.1", 1.0, 3.0)
        b.observe("ip:10.1.1.1", 1.0, 7.0)            # same address, different replay
        m = merge_curves([a, b])
        self.assertEqual(sorted(m.best.values()), [3.0, 7.0])
        self.assertEqual(len(m.best), 2)


class EvaluateTests(unittest.TestCase):
    def actors(self):
        return [
            {"actor_id": "H", "hostile": True, "family": "f", "variant": "v",
             "attack_start": "2026-12-01T00:00:00.000Z", "attack_end": "2026-12-01T00:01:40.000Z",
             "entity_keys": {"ip": ["9.9.9.9"], "token": []}},
            {"actor_id": "B", "hostile": False, "family": "benign", "variant": "default",
             "attack_start": None, "attack_end": None, "entity_keys": {"ip": ["2.2.2.2"], "token": []}},
        ]

    def test_credit_false_alert_and_collateral(self):
        from lychgate_eval.detectors import parse_ts
        t0 = parse_ts("2026-12-01T00:00:00.000Z")
        c = Curves()
        c.observe("ip:9.9.9.9", t0 + 10, 5.0)          # inside the attack window: detection
        c.observe("ip:2.2.2.2", t0 + 10, 5.0)          # benign actor flagged: false alert + blocked
        r = evaluate(c, 3.0, self.actors())
        self.assertEqual(r["detected"], 1)
        self.assertEqual(r["median_time_to_detect_s"], 10.0)
        self.assertEqual(r["false_alerts"], 1)
        self.assertEqual(r["benign_actors_blocked"], 1)

    def test_alert_before_attack_does_not_count(self):
        from lychgate_eval.detectors import parse_ts
        t0 = parse_ts("2026-12-01T00:00:00.000Z")
        c = Curves()
        c.observe("ip:9.9.9.9", t0 - 30, 5.0)
        r = evaluate(c, 3.0, self.actors())
        self.assertEqual(r["detected"], 0)
        self.assertEqual(r["false_alerts"], 1)


if __name__ == "__main__":
    unittest.main()
