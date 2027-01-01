"""Core contract engine, declarative scenario runner, and red-team safety guardrail tests."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import tempfile
import threading
import unittest

from pm_verify.contracts import ContractRegistry
from pm_verify.runner import export_receipt, probe_loopback_http, run_scenario
from pm_verify.safety import (
    SafetyBlockedError,
    assert_loopback_url,
    assert_no_real_secrets,
    sanitized_env,
)


class TestContractsAndScenarios(unittest.TestCase):
    def setUp(self) -> None:
        self.reg = ContractRegistry()

    def test_compact_query_and_retired_alias(self) -> None:
        res = self.reg.query("dispatch_guard")
        self.assertGreaterEqual(res["match_count"], 2)
        retired = self.reg.query("claim_next_node")
        self.assertEqual(retired["matches"][0]["error_code"], -32602)

    def test_side_effect_audit_catches_all_traps(self) -> None:
        audit = self.reg.audit_side_effects([
            {"target": "get_verification_job", "args": {"job_id": "vj_001"}},
            {"target": "get_verification_job", "args": {"submission_id": "sub_1"}},
            {"target": "PROOFMESH_RUST_DISPATCH_GUARD_TTL_SECS", "args": {"value": 0}},
            {"target": "pm-goldbach-adapter reconcile"},
            {"target": "PMBridgeClient()"},
        ])
        self.assertEqual(audit["high_risk_traps"], 4)
        self.assertEqual(audit["results"][0]["side_effect"], "STATE_MUTATING_READ")
        self.assertEqual(audit["results"][1]["side_effect"], "PURE_READ")
        self.assertEqual(audit["results"][2]["side_effect"], "CONFIG_TRAP")
        self.assertEqual(audit["results"][3]["side_effect"], "EXTERNAL_SIDE_EFFECT")

    def test_l0_validate_catches_legacy_42f7ba38_and_legacy_3class_enum(self) -> None:
        # 1. Legacy Host 42f7ba38 rejects evidence_level with 400
        v1 = self.reg.validate_payload(
            "rest.v4.projects.dispatch_guard.acquire",
            {
                "guard_id": "00000000-0000-4000-8000-000000000001",
                "manifest_version": "0.1.0", "bench_id": "lean4-proof", "kind": "proof",
                "delivery_id": "d1",
                "work_version": 1,
                "lease_epoch": 2,
                "content_sha256": "a" * 64,
                "evidence_level": "l2_merged",
            },
            direction="request",
            target_pin="daemon-42f7ba38",
        )
        self.assertTrue(v1["valid_on_current"])
        self.assertFalse(v1["pin_compatible"])
        self.assertIn("evidence_level", v1["compat_issues"][0]["rejected_fields"])

        # 2. Legacy 3-class verifier consumers omit failure_class='invalid_input'
        v2 = self.reg.validate_payload(
            "verifier.v1.status",
            next(step["payload"] for step in self.reg.scenarios["verifier_hmac_and_enum"]["steps"]
                 if step["kind"] == "payload_compat_check"),
            direction="response",
            target_pin="verifier-legacy-3class",
        )
        self.assertTrue(v2["valid_on_current"])
        self.assertFalse(v2["pin_compatible"])
        self.assertEqual(v2["compat_issues"][0]["unsupported_enum"]["value"], "invalid_input")

    def test_dispatch_guard_response_allows_null_expiry_but_requires_the_field(self) -> None:
        def validate(payload: dict) -> dict:
            return self.reg.validate_payload(
                "rest.v4.projects.dispatch_guard.acquire",
                payload,
                direction="response",
                target_pin="daemon-42f7ba38",
            )

        guard = {"guard_id": "g1", "active": True}
        for expiry in (None, "2027-01-01T00:00:00Z"):
            with self.subTest(expiry=expiry):
                result = validate({**guard, "expires_at": expiry})
                self.assertTrue(result["valid_on_current"], result["errors"])
                self.assertTrue(result["pin_compatible"], result["compat_issues"])

        self.assertIn("Missing required field: expires_at", validate(guard)["errors"])
        self.assertFalse(validate({**guard, "expires_at": 0})["valid_on_current"])
        self.assertFalse(validate({**guard, "active": None, "expires_at": None})["valid_on_current"])

    def test_all_declarative_scenarios_pass_and_export_receipt(self) -> None:
        runs = [run_scenario(sid, registry=self.reg) for sid in sorted(self.reg.scenarios.keys())]
        self.assertEqual(len(runs), 4)
        for r in runs:
            self.assertTrue(r["passed"], msg=f"Scenario failed: {r}")
            self.assertEqual(r["skipped_steps"], 0)
            self.assertEqual(r["unexpected_mutations"], 0)
            self.assertTrue(r["zero_external_egress"])

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "verification-receipt.json"
            receipt = export_receipt(runs, registry=self.reg, out_path=out)
            self.assertTrue(receipt["all_passed"])
            self.assertTrue(out.is_file())
            self.assertEqual(len(receipt["receipt_sha256"]), 64)


class TestRedTeamSafetyGuardrails(unittest.TestCase):
    def test_blocks_external_hosts_and_public_ips(self) -> None:
        for bad in (
            "https://goldbach.example.com/api/task",
            "https://github.com/ProofMesh-org",
            "http://8.8.8.8:8788/api/health",
            "http://192.168.1.5:8788/api/health",
            "http://user:pass@127.0.0.1:8788/api/health",
            "file:///etc/passwd",
        ):
            with self.assertRaises(SafetyBlockedError) as ctx:
                assert_loopback_url(bad)
            self.assertEqual(ctx.exception.code, "BlockedExternal")

        self.assertEqual(assert_loopback_url("http://127.0.0.1:18788"), "http://127.0.0.1:18788")

    def test_blocks_3xx_redirect_escape(self) -> None:
        class Redirector(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                self.send_response(302)
                self.send_header("Location", "https://evil.example.com/steal")
                self.end_headers()

        srv = HTTPServer(("127.0.0.1", 0), Redirector)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            with self.assertRaises(SafetyBlockedError) as ctx:
                probe_loopback_http(url, "GET", "/bounce")
            self.assertEqual(ctx.exception.code, "BlockedExternal")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_blocks_real_tokens_but_allows_synthetic(self) -> None:
        assert_no_real_secrets({"token": "pmsynth_member_token_0001"})
        for real_like in (
            {"auth": "pmt_realprod1234567890"},
            {"auth": "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234"},
            {"env": "PM_VERIFY_RECEIPT_KEY=Kx9mP2qR7vW4zB8nL5cF1jH6yT3dS0aE"},
        ):
            with self.assertRaises(SafetyBlockedError) as ctx:
                assert_no_real_secrets(real_like)
            self.assertEqual(ctx.exception.code, "BlockedRealSecret")

    def test_sanitized_env_strips_secrets_and_holds_quarantine(self) -> None:
        old = os.environ.get("PROOFMESH_TOKEN")
        os.environ["PROOFMESH_TOKEN"] = "pmt_should_be_stripped_999999"
        try:
            env = sanitized_env()
            self.assertNotIn("PROOFMESH_TOKEN", env)
            self.assertEqual(env["PM_VERIFY_HOLD_QUARANTINE_NOTICES"], "1")
            self.assertEqual(env["PROOFMESH_RUST_ALLOW_PUBLIC_BIND"], "0")
        finally:
            if old is None:
                os.environ.pop("PROOFMESH_TOKEN", None)
            else:
                os.environ["PROOFMESH_TOKEN"] = old


if __name__ == "__main__":
    unittest.main()
