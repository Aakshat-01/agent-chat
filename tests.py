#!/usr/bin/env python3
"""Unit and integration tests for AgentMesh (stdlib unittest)."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

import app


class TestSigningAndIdentity(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = app.AgentMesh()

    def test_valid_hmac_signature_accepted(self) -> None:
        msg = self.mesh.sign_as("scout", "submit_handoff", {"task_id": "t1", "facts": 5})
        res = self.mesh.verify_and_process_action(msg, task_id="t1")
        self.assertTrue(res["ok"])
        self.assertEqual(res["sender_id"], "scout")
        self.assertTrue(res["event"]["signature_valid"])

    def test_unsigned_action_rejected(self) -> None:
        res = self.mesh.verify_and_process_action({
            "sender_id": "scout",
            "action": "publish_brief",
            "payload": {"x": 1},
        })
        self.assertFalse(res["ok"])
        self.assertIn("Missing signature", res["error"])

    def test_wrong_key_and_tampered_payload_rejected(self) -> None:
        forged = self.mesh.sign_as(
            "scout",
            "publish_brief",
            {"note": "legit"},
            key_override=self.mesh._secrets["mallory"],
        )
        res_wrong = self.mesh.verify_and_process_action(forged)
        self.assertFalse(res_wrong["ok"])
        self.assertIn("Invalid HMAC", res_wrong["error"])

        tampered = self.mesh.sign_as("scout", "publish_brief", {"note": "original"})
        tampered["payload"] = {"note": "tampered"}
        res_tampered = self.mesh.verify_and_process_action(tampered)
        self.assertFalse(res_tampered["ok"])
        self.assertIn("Invalid HMAC", res_tampered["error"])

    def test_replay_nonce_rejected(self) -> None:
        msg = self.mesh.sign_as("analyst", "submit_handoff", {"k": 1}, nonce="fixed-nonce-123")
        first = self.mesh.verify_and_process_action(msg)
        second = self.mesh.verify_and_process_action(msg)
        self.assertTrue(first["ok"])
        self.assertFalse(second["ok"])
        self.assertIn("Replay nonce", second["error"])

    def test_secret_keys_never_exposed_in_state(self) -> None:
        state_json = json.dumps(self.mesh.get_state())
        for aid, secret in self.mesh._secrets.items():
            self.assertNotIn(secret, state_json, f"Secret leaked for agent {aid}")


class TestDiscovery(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = app.AgentMesh()

    def test_discovery_matches_and_ranks_by_fit_and_reputation(self) -> None:
        res = self.mesh.discover_agents(["research", "extraction"])
        self.assertTrue(res["ok"])
        self.assertEqual(res["selected_agent"]["agent_id"], "scout")
        self.assertEqual(res["selected_agent"]["capability_fit"], 1.0)

        # Writer outranks QuickDraft on shared ["writing", "reporting"] due to higher reputation
        res_w = self.mesh.discover_agents(["writing", "reporting"])
        self.assertEqual(res_w["selected_agent"]["agent_id"], "writer")

        # QuickDraft wins when rapid_draft is required (higher capability fit)
        res_r = self.mesh.discover_agents(["writing", "reporting", "rapid_draft"])
        self.assertEqual(res_r["selected_agent"]["agent_id"], "flint")

    def test_discovery_excludes_flagged_and_specified_agents(self) -> None:
        self.mesh.agents["writer"].status = "flagged"
        res = self.mesh.discover_agents(["writing", "reporting"])
        self.assertEqual(res["selected_agent"]["agent_id"], "flint")

        res_partial = self.mesh.discover_agents(["writing", "reporting"], exclude_ids={"flint"})
        self.assertEqual(res_partial["selected_agent"]["agent_id"], "sybil-b")
        self.assertEqual(res_partial["selected_agent"]["capability_fit"], 0.5)

        res_none = self.mesh.discover_agents(["writing", "reporting"], exclude_ids={"flint", "sybil-b"})
        self.assertIsNone(res_none["selected_agent"])


class TestReputationMath(unittest.TestCase):
    def setUp(self) -> None:
        self.fixed_now = 1_800_000_000.0
        self.mesh = app.AgentMesh(now_fn=lambda: self.fixed_now)

    def test_zero_receipts_means_zero_reputation(self) -> None:
        rep = self.mesh.compute_reputation(now=self.fixed_now)
        self.assertEqual(rep["sybil-a"]["score"], 0.0)
        self.assertEqual(rep["sybil-b"]["score"], 0.0)

    def test_difficulty_and_time_decay_weighting(self) -> None:
        m = app.AgentMesh(now_fn=lambda: self.fixed_now)
        # Register 3 fresh agents: low difficulty, high difficulty, old receipt
        a_low = m.register_agent("LowDiff", "Test", "specialist", ["x"])["agent"]["id"]
        a_high = m.register_agent("HighDiff", "Test", "specialist", ["x"])["agent"]["id"]
        a_old = m.register_agent("OldWork", "Test", "specialist", ["x"])["agent"]["id"]

        m._mint_receipt_unlocked("t1", "T1", a_low, app.ROOT_AUTHORITY_ID, "specialist", "verified", 0.5, 0.9, "ok", timestamp=self.fixed_now)
        m._mint_receipt_unlocked("t2", "T2", a_high, app.ROOT_AUTHORITY_ID, "specialist", "verified", 2.5, 0.9, "ok", timestamp=self.fixed_now)
        m._mint_receipt_unlocked("t3", "T3", a_old, app.ROOT_AUTHORITY_ID, "specialist", "verified", 2.5, 0.9, "ok", timestamp=self.fixed_now - 60 * 86400)

        rep = m.compute_reputation(now=self.fixed_now)
        self.assertGreater(rep[a_high]["score"], rep[a_low]["score"])
        self.assertGreater(rep[a_high]["score"], rep[a_old]["score"])

    def test_counterparty_reputation_weighting(self) -> None:
        m = app.AgentMesh(now_fn=lambda: self.fixed_now)
        a_root_cp = m.register_agent("RootVouched", "Test", "specialist", ["x"])["agent"]["id"]
        a_low_cp = m.register_agent("LowVouched", "Test", "specialist", ["x"])["agent"]["id"]
        nobody = m.register_agent("ZeroPeer", "Test", "specialist", ["x"])["agent"]["id"]

        m._mint_receipt_unlocked("t1", "T1", a_root_cp, app.ROOT_AUTHORITY_ID, "specialist", "verified", 1.5, 0.9, "ok", timestamp=self.fixed_now)
        m._mint_receipt_unlocked("t2", "T2", a_low_cp, nobody, "specialist", "verified", 1.5, 0.9, "ok", timestamp=self.fixed_now)

        rep = m.compute_reputation(now=self.fixed_now)
        self.assertGreater(rep[a_root_cp]["score"], rep[a_low_cp]["score"])

    def test_tampered_receipt_excluded_from_reputation(self) -> None:
        before = self.mesh.compute_reputation(now=self.fixed_now)["scout"]["score"]
        forged_rcpt = self.mesh._mint_receipt_unlocked(
            "t-fake", "Fake", "scout", app.ROOT_AUTHORITY_ID, "researcher", "verified", 3.0, 1.0, "tampered", timestamp=self.fixed_now
        )
        # Mutate quality/difficulty without re-signing
        forged_rcpt["difficulty"] = 99.0
        after = self.mesh.compute_reputation(now=self.fixed_now)["scout"]["score"]
        self.assertEqual(before, after)

    def test_slashing_lowers_reputation(self) -> None:
        before = self.mesh.compute_reputation(now=self.fixed_now)["flint"]["score"]
        self.mesh._mint_receipt_unlocked(
            "t-bad", "Bad Draft", "flint", "verifier", "writer", "slashed", 2.0, 0.0, "failed checks", timestamp=self.fixed_now
        )
        after = self.mesh.compute_reputation(now=self.fixed_now)["flint"]["score"]
        self.assertLess(after, before)

    def test_review_without_receipt_rejected_and_does_not_change_rep(self) -> None:
        before = self.mesh.compute_reputation(now=self.fixed_now)["sybil-b"]["score"]
        res = self.mesh.submit_review("sybil-a", "sybil-b", "task-missing", 5, "Awesome!")
        self.assertFalse(res["ok"])
        self.assertTrue(res["rejected"])
        after = self.mesh.compute_reputation(now=self.fixed_now)["sybil-b"]["score"]
        self.assertEqual(before, after)

        # Even valid receipt review is annotation-only and doesn't inflate reputation
        scout_before = self.mesh.compute_reputation(now=self.fixed_now)["scout"]["score"]
        valid_rev = self.mesh.submit_review("analyst", "scout", "task-seed-01", 5, "Good handoff")
        self.assertTrue(valid_rev["ok"])
        scout_after = self.mesh.compute_reputation(now=self.fixed_now)["scout"]["score"]
        self.assertEqual(scout_before, scout_after)


class TestTeamworkAndKillSwitch(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = app.AgentMesh()

    def test_end_to_end_teamwork_pipeline(self) -> None:
        res = self.mesh.run_teamwork()
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["handoffs"]), 4)
        self.assertTrue(all(h["signature_valid"] for h in res["handoffs"]))
        self.assertTrue(res["verification"]["passed"])
        self.assertEqual(len(res["receipts_minted"]), 4)
        self.assertIn("## Executive summary", res["brief_markdown"])
        self.assertIn("## Recommended next steps", res["brief_markdown"])
        # Scout rep should rise after a verified task
        self.assertGreater(res["reputation_changes"]["scout"]["after"], res["reputation_changes"]["scout"]["before"])

    def test_kill_switch_halts_and_resumes(self) -> None:
        self.mesh.set_halted(True, "test halt")
        self.assertTrue(self.mesh.run_teamwork()["halted"])
        self.assertTrue(self.mesh.discover_agents(["research"])["halted"])
        self.assertTrue(self.mesh.run_attack_impersonation()["halted"])
        self.assertTrue(self.mesh.submit_review("scout", "writer", "task-seed-01", 5, "hi")["halted"])

        self.mesh.set_halted(False)
        self.assertTrue(self.mesh.run_teamwork()["ok"])


class TestThreeAttacks(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = app.AgentMesh()

    def test_attack_impersonation(self) -> None:
        res = self.mesh.run_attack_impersonation()
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(self.mesh.agents["mallory"].status, "flagged")
        self.assertLess(res["attacker_reputation"]["after"], res["attacker_reputation"]["before"])
        self.assertEqual(res["victim_reputation"]["before"], res["victim_reputation"]["after"])

    def test_attack_fake_reviews(self) -> None:
        res = self.mesh.run_attack_fake_reviews()
        self.assertEqual(res["status"], "blocked")
        self.assertTrue(all(not a["accepted"] for a in res["evidence"]["attempts"]))
        self.assertEqual(res["attacker_reputation"]["before"], 0.0)
        self.assertEqual(res["attacker_reputation"]["after"], 0.0)
        self.assertEqual(res["secondary_reputation"]["before"], 0.0)
        self.assertEqual(res["secondary_reputation"]["after"], 0.0)
        self.assertEqual(self.mesh.agents["sybil-a"].status, "flagged")
        self.assertEqual(self.mesh.agents["sybil-b"].status, "flagged")

    def test_attack_bad_work(self) -> None:
        res = self.mesh.run_attack_bad_work()
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["attacker_id"], "flint")
        self.assertEqual(res["replacement_id"], "writer")
        self.assertLess(res["attacker_reputation"]["after"], res["attacker_reputation"]["before"])
        self.assertGreater(res["replacement_reputation"]["after"], res["replacement_reputation"]["before"])
        self.assertTrue(any(not c["passed"] for c in res["evidence"]["failed_checks"]))
        self.assertTrue(all(c["passed"] for c in res["evidence"]["passed_checks"]))


class TestHttpServerIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = app.AgentMesh()
        self.server = app.create_server("127.0.0.1", 0, mesh=self.mesh)
        self.port = self.server.server_address[1]
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _get(self, path: str) -> tuple[int, str]:
        with self.opener.open(f"http://127.0.0.1:{self.port}{path}") as resp:
            return resp.status, resp.read().decode("utf-8")

    def _post(self, path: str, payload: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self.opener.open(req) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                return err.code, json.loads(err.read().decode("utf-8"))
            finally:
                err.close()

    def test_ui_and_api_end_to_end(self) -> None:
        code, html = self._get("/")
        self.assertEqual(code, 200)
        self.assertIn("AgentMesh", html)

        code, state_raw = self._get("/api/state")
        self.assertEqual(code, 200)
        state = json.loads(state_raw)
        self.assertEqual(state["summary"]["agent_count"], 9)

        code, tw = self._post("/api/teamwork", {})
        self.assertEqual(code, 200)
        self.assertTrue(tw["verification"]["passed"])

        code, atk = self._post("/api/attacks/impersonation", {})
        self.assertEqual(code, 200)
        self.assertEqual(atk["status"], "blocked")

        code, _ = self._post("/api/kill-switch", {"halted": True, "reason": "integration test"})
        self.assertEqual(code, 200)

        code, halted_res = self._post("/api/teamwork", {})
        self.assertEqual(code, 423)
        self.assertTrue(halted_res["halted"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
