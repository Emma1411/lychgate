"""Run from eval/:  python -m unittest discover -s tests -v"""
import unittest

from lychgate_eval.candidate import LychgateProto

TOK, CLI = "lychgate.identity.token_id", "lychgate.identity.client_id"


def ev(ip="1.1.1.1", status=200, **extra):
    e = {"client.address": ip, "http.response.status_code": status}
    e.update(extra)
    return e


class CandidateTests(unittest.TestCase):
    def test_score_decays_with_half_life(self):
        d = LychgateProto(half_life=60.0)
        d.update(ev(status=401), 0.0)
        d.update(ev(status=401), 60.0)
        self.assertAlmostEqual(d.c.best["ip:1.1.1.1"], 1.5, places=6)    # 1.0 * 0.5 + 1.0

    def test_verified_agents_are_trusted(self):
        d = LychgateProto()
        d.update(ev(status=403, **{"lychgate.agent.verification": "rdns_confirmed",
                                   "lychgate.agent.declared_name": "ExampleBot/2.1"}), 0.0)
        self.assertAlmostEqual(d.c.best["ip:1.1.1.1"], 0.1, places=6)

    def test_bad_verification_adds_points_to_identity_and_ip(self):
        d = LychgateProto()
        d.update(ev(**{TOK: "tokA", "lychgate.agent.verification": "signature_invalid",
                       "lychgate.agent.declared_name": "ExampleAssistant/1.0"}), 0.0)
        self.assertEqual(d.c.best["ip:1.1.1.1"], 4.0)
        self.assertEqual(d.c.best["token:tokA"], 4.0)

    def test_sequential_ids_score_only_after_the_first(self):
        d = LychgateProto(version=0)
        d.update(ev(**{TOK: "tokA", "url.path": "/o/10", "lychgate.route": "/o/{id}"}), 0.0)
        self.assertNotIn("token:tokA", d.c.best)
        d.update(ev(**{TOK: "tokA", "url.path": "/o/11", "lychgate.route": "/o/{id}"}), 1.0)
        self.assertAlmostEqual(d.c.best["token:tokA"], 0.5, places=6)

    def test_browser_user_agents_never_form_an_identity_key(self):
        d = LychgateProto()
        d.update(ev(status=401, **{"user_agent.original": "Mozilla/5.0 (X11; Linux x86_64)"}), 0.0)
        self.assertFalse([k for k in d.c.best if k.startswith("ua_fp:")])

    def test_rare_script_user_agent_forms_an_identity_key(self):
        d = LychgateProto()
        d.update(ev(status=401, **{"user_agent.original": "curl/8.5.0 lg1234"}), 0.0)
        self.assertTrue([k for k in d.c.best if k.startswith("ua_fp:")])

    def test_declared_agents_are_not_keyed_by_user_agent(self):
        d = LychgateProto()
        d.update(ev(status=403, **{"user_agent.original": "ExampleBot/2.1", "lychgate.agent.declared_name": "ExampleBot/2.1",
                                   "lychgate.agent.verification": "rdns_failed"}), 0.0)
        self.assertFalse([k for k in d.c.best if k.startswith("ua_fp:")])

    def test_new_address_for_an_established_identity(self):
        d = LychgateProto(version=0)
        for i in range(21):                                  # 15 s apart: no burst signal
            d.update(ev(ip="1.1.1.1", **{TOK: "tokA"}), i * 15.0)
        self.assertNotIn("token:tokA", d.c.best)
        d.update(ev(ip="2.2.2.2", **{TOK: "tokA"}), 400.0)
        self.assertAlmostEqual(d.c.best["token:tokA"], 1.5, places=6)

    def test_shared_client_ids_are_not_identities(self):
        d = LychgateProto()
        for i in range(8):                                   # 8 different tokens behind one application id
            d.update(ev(status=401, **{TOK: f"tok{i}", CLI: "app-shared"}), float(i))
        self.assertTrue(any(k.startswith("client:") for k in d.c.best))   # still an identity while few tokens
        d2 = LychgateProto()
        for i in range(8):
            d2.update(ev(status=401, **{TOK: f"tok{i}", CLI: "app-shared"}), float(100 + i))
        last = {k: v for k, v in d2.s.items() if k.startswith("client:")}
        self.assertEqual(len(d2.client_tokens["app-shared"]) > 5, True)
        self.assertLess(last["client:app-shared"][1], 107.0)  # no longer updated once it became shared


class Iteration1Tests(unittest.TestCase):
    def walk(self, d, statuses, **extra):
        for i, st in enumerate(statuses):
            d.update(ev(status=st, **{TOK: "tokA", "url.path": f"/o/{10 + i}", "lychgate.route": "/o/{id}", **extra}), i * 40.0)

    def test_successful_http_walk_is_not_probing(self):
        d = LychgateProto()
        self.walk(d, [200, 200, 200, 200])
        self.assertNotIn("token:tokA", d.c.best)

    def test_failing_http_walk_is_probing(self):
        d = LychgateProto()
        self.walk(d, [404, 404, 404, 404])
        self.assertGreater(d.c.best["token:tokA"], 1.0)

    def test_mcp_walk_without_status_still_counts(self):
        d = LychgateProto()
        for i in range(4):
            d.update({"client.address": "1.1.1.1", TOK: "tokA", "gen_ai.tool.name": "get_customer",
                      "lychgate.transient.numeric_ids": {"customer_id": 100 + i}}, i * 40.0)
        self.assertGreater(d.c.best["token:tokA"], 1.0)

    def test_regular_machine_rhythm_is_flagged_but_irregular_is_not(self):
        reg, irr = LychgateProto(), LychgateProto()
        gaps = [0.5, 3.0, 1.0, 8.0, 0.7, 5.0, 2.0, 9.0, 0.4, 6.0, 1.5, 7.0, 0.9, 4.0, 2.5, 10.0]
        t = 0.0
        for i in range(16):
            reg.update(ev(**{TOK: "tokA"}), i * 2.0)         # exactly every 2 s
            t += gaps[i]
            irr.update(ev(**{TOK: "tokB"}), t)
        self.assertGreater(reg.c.best["token:tokA"], 0.0)
        self.assertNotIn("token:tokB", irr.c.best)

    def test_volume_burst_against_own_baseline(self):
        d = LychgateProto()
        for minute in range(7):                              # quiet baseline: one request per minute
            d.update(ev(**{TOK: "tokA"}), minute * 60.0 + 1)
        self.assertNotIn("token:tokA", d.c.best)
        for i in range(40):                                  # sudden burst in one minute
            d.update(ev(**{TOK: "tokA"}), 7 * 60.0 + i * 1.3)
        self.assertGreater(d.c.best["token:tokA"], 0.0)


if __name__ == "__main__":
    unittest.main()
