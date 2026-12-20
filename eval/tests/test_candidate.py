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
        d = LychgateProto()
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
        d = LychgateProto()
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


if __name__ == "__main__":
    unittest.main()