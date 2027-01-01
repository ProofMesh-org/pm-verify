"""Public Host and Verifier wire fixtures. No production requests or secrets."""

import json
from pathlib import Path
import tempfile
import unittest

from pm_verify.contracts import ContractRegistry
from pm_verify.drift import audit_drift
from pm_verify.mcp_server import McpDispatcher
from pm_verify.runner import probe_loopback_http
from pm_verify.sandbox import LocalContractSandbox, sign_verifier_receipt, verify_verifier_receipt


ACQUIRE = "rest.v4.projects.dispatch_guard.acquire"
RELEASE = "rest.v4.projects.dispatch_guard.release"
STATUS = "verifier.v1.status"
GUARD = {
    "guard_id": "00000000-0000-4000-8000-000000000001", "delivery_id": "deliv-1",
    "work_version": 1, "lease_epoch": 1, "manifest_version": "0.1.0",
    "bench_id": "lean4-proof", "kind": "proof", "content_sha256": "a" * 64,
}
REQUEST = {
    "schema_version": 1, "request_id": "req-1", "project_id": "demo", "bench_id": "lean4-proof",
    "manifest_version": "0.1.0", "work_id": "L-1", "work_version": 1, "delivery_id": "deliv-1",
    "capability": "lean4:l1", "environment_id": "lean436", "content_sha256": "a" * 64,
}


class WireContracts(unittest.TestCase):
    def setUp(self):
        self.reg = ContractRegistry()

    def test_guard_current_and_legacy_requests(self):
        def check(body):
            return self.reg.validate_payload(ACQUIRE, body, target_pin="daemon-42f7ba38")

        self.assertTrue(check(GUARD)["valid_on_current"])
        self.assertTrue(check(GUARD)["pin_compatible"])
        for key in GUARD:
            with self.subTest(missing=key):
                result = check({k: v for k, v in GUARD.items() if k != key})
                self.assertFalse(result["valid_on_current"])
                self.assertEqual(result["compat_issues"][0]["missing_fields"], [key])
        for extra in ({"ttl_secs": 60}, {"ttl_secs": 86400}, {"ttl_secs": None},
                      {"evidence_level": "custom:verified"}, {"evidence_level": None}):
            with self.subTest(extra=extra):
                result = check(GUARD | extra)
                self.assertTrue(result["valid_on_current"])
                self.assertFalse(result["pin_compatible"])
        for invalid in ({"ttl_secs": 59}, {"ttl_secs": 86401}, {"work_version": True},
                        {"lease_epoch": 2**63}, {"unknown": 1}, {"guard_id": "bad"},
                        {"kind": ".."}, {"manifest_version": "a" * 129}, {"bench_id": None},
                        {"evidence_level": "x/y"}, {"delivery_id": "a..b"}, {"content_sha256": "F" * 64}):
            with self.subTest(invalid=invalid):
                self.assertFalse(check(GUARD | invalid)["valid_on_current"])

    def test_guard_acquire_and_release_responses(self):
        guard = {"guard_id": GUARD["guard_id"]}
        acquired = dict(guard, active=True, expires_at=None)
        result = self.reg.validate_payload(ACQUIRE, acquired, "response", "daemon-42f7ba38")
        self.assertTrue(result["valid_on_current"] and result["pin_compatible"])
        for body in (dict(guard, active=True), dict(acquired, active=None), dict(acquired, expires_at=0)):
            self.assertFalse(self.reg.validate_payload(ACQUIRE, body, "response")["valid_on_current"])
        self.assertTrue(self.reg.validate_payload(RELEASE, guard)["valid_on_current"])
        self.assertFalse(self.reg.validate_payload(RELEASE, GUARD)["valid_on_current"])
        self.assertTrue(self.reg.validate_payload(RELEASE, dict(guard, active=False), "response")["valid_on_current"])
        self.assertFalse(self.reg.validate_payload(RELEASE, acquired, "response")["valid_on_current"])

    def test_sandbox_guard_identity_and_legacy_expiry(self):
        def submit(url, **changes):
            return probe_loopback_http(url, "POST", "/api/v4/projects/demo/work/L1/dispatch-guard",
                                       role="project_owner", payload=GUARD | changes)

        with LocalContractSandbox() as sb:
            first = submit(sb.current_url)
            self.assertEqual(first["status"], 200)
            self.assertEqual(first["body"]["guard_id"], GUARD["guard_id"])
            self.assertEqual(submit(sb.current_url, ttl_secs=120)["body"], first["body"])
            self.assertEqual(submit(sb.current_url, bench_id="other")["status"], 409)
            self.assertEqual(submit(sb.legacy_url, ttl_secs=120)["status"], 400)
            self.assertEqual(submit(sb.legacy_url)["body"], {"guard_id": GUARD["guard_id"], "active": True})

    def status(self, body):
        return self.reg.validate_payload(STATUS, body, "response", "verifier-legacy-3class")

    def test_pending_and_exhausted(self):
        self.assertTrue(self.reg.validate_payload(STATUS, {"request_id": "job-1"})["valid_on_current"])
        self.assertFalse(self.reg.validate_payload(STATUS, {"request_id": "a..b"})["valid_on_current"])
        pending = dict(state="queued", request=REQUEST, attempts=0, signed=None)
        for state in ("queued", "leased", "exhausted"):
            view = dict(pending, state=state, scheduling={"reason": "waiting_for_eligible_worker"})
            self.assertTrue(self.status(view)["valid_on_current"])
        self.assertTrue(self.status(dict(pending, request=dict(REQUEST, capability="lean4:l1-draft"),
                                         draft_result=None))["valid_on_current"])
        for bad in (dict(pending, status="queued"), dict(pending, attempts=False),
                    dict(pending, request={}), dict(pending, state="completed"),
                    dict(pending, signed={}), dict(pending, failure_class=None),
                    {k: v for k, v in pending.items() if k != "signed"}):
            self.assertFalse(self.status(bad)["valid_on_current"])

    def test_draft_is_never_signed_or_trusted(self):
        draft = sign_verifier_receipt(dict(REQUEST, capability="lean4:l1-draft"), "passed", None)
        draft["draft_result"]["peak_rss_mb"] = 1.25
        self.assertTrue(self.status(draft)["valid_on_current"])
        signed = sign_verifier_receipt(REQUEST, "passed", None)["signed"]
        for bad in (dict(draft, signed=signed), dict(draft, draft_result=None),
                    dict(draft, draft_result=dict(draft["draft_result"], trusted=True)),
                    dict(draft, state="queued"), dict(draft, request=REQUEST)):
            self.assertFalse(self.status(bad)["valid_on_current"])

    def test_status_accepts_flattened_receipt_and_rejects_old_wrapper(self):
        receipt = dict(REQUEST, lease_id="lease-0000000000000001", worker_id="worker-1",
                       epoch=2, attempt=3, outcome="passed", trusted=True, failure_class=None,
                       detail=None, elapsed_ms=13, peak_rss_kb=5000)
        view = dict(state="completed", request=REQUEST, attempts=3,
                    signed={"payload": json.dumps(receipt), "mac": "b" * 64})
        self.assertTrue(self.status(view)["valid_on_current"])
        self.assertFalse(self.status(dict(view, outcome="passed"))["valid_on_current"])
        old = dict(status="completed", request=REQUEST, outcome="passed", trusted=True, signed=None)
        self.assertFalse(self.status(old)["valid_on_current"])

    def test_formal_receipt_binding_and_pinned_enum(self):
        view = sign_verifier_receipt(REQUEST, "infra_fault", "invalid_input")
        view["signed"]["kid"] = "test-key-id"
        result = self.status(view)
        self.assertTrue(result["valid_on_current"], result["errors"])
        self.assertFalse(result["pin_compatible"])
        self.assertEqual(result["compat_issues"][0]["unsupported_enum"]["value"], "invalid_input")
        self.assertTrue(self.status(sign_verifier_receipt(REQUEST, "failed", "proof_rejected"))["pin_compatible"])
        for invalid in (dict(view, state="leased"), dict(view, attempts=2), dict(view, signed=None),
                        dict(view, request=dict(REQUEST, work_version=2)), dict(view, signed={"payload": "{}"}),
                        dict(view, signed=dict(view["signed"], mac="broken"))):
            self.assertFalse(self.status(invalid)["valid_on_current"])
        data = json.loads(view["signed"]["payload"])
        for changes in ({"trusted": "false"}, {"attempt": True}, {"schema_version": True},
                        {"failure_class": None}, {"failure_class": "unexpected"},
                        {"epoch": 0}, {"lease_id": "lease-0000000000000000"}, {"detail": "测" * 1366}):
            bad = dict(view["signed"], payload=json.dumps(data | changes))
            self.assertFalse(self.status(dict(view, signed=bad))["valid_on_current"])
        for payload in ("{", "[]", '{"attempt":2,' + view["signed"]["payload"][1:]):
            bad = dict(view["signed"], payload=payload)
            self.assertFalse(self.status(dict(view, signed=bad))["valid_on_current"])

    def test_l0_checks_shape_and_l1_checks_the_exact_payload(self):
        view = sign_verifier_receipt(REQUEST, "passed", None)
        self.assertTrue(verify_verifier_receipt(view)["delivery_verified"])
        view["signed"]["payload"] += " "
        self.assertTrue(self.status(view)["valid_on_current"])
        self.assertFalse(verify_verifier_receipt(view)["delivery_verified"])
        self.assertFalse(self.status(sign_verifier_receipt(REQUEST, "passed", "timeout"))["valid_on_current"])

    def test_mcp_invalid_direction_cannot_skip_pin_checks(self):
        args = {"contract_id": STATUS, "direction": "RESPONSE", "target_pin": "verifier-legacy-3class",
                "payload": sign_verifier_receipt(REQUEST, "infra_fault", "invalid_input")}
        reply = McpDispatcher().handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                        "params": {"name": "pmv_validate_payload", "arguments": args}})
        result = reply["result"]["structuredContent"]
        self.assertFalse(result["valid_on_current"])
        self.assertFalse(result["pin_compatible"])


class ConsumerLedger(unittest.TestCase):
    def test_missing_sources_and_missing_or_forbidden_symbols(self):
        reg = ContractRegistry()
        check = {"repo": "example", "path": "contract.rs", "pattern": "Required"}
        reg.consumer_ledger = {"tracked_symbols": [{
            "id": "demo", "required_in": [check, dict(check, path="extra.rs", optional_for_status=True)],
            "forbidden_in": [dict(check, pattern="Retired")],
        }]}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "example/contract.rs"
            source.parent.mkdir()
            missing = audit_drift(root, reg)["ledger_violations"]
            self.assertCountEqual([m["severity"] for m in missing], ["error", "error", "warning"])
            self.assertTrue(all("Missing source file" in m["detail"] for m in missing))
            source.write_text("Retired")
            hits = audit_drift(root, reg)["ledger_violations"]
            self.assertEqual(sum(m["severity"] == "error" for m in hits), 2)
            source.write_text("Required")
            source.with_name("extra.rs").write_text("Required")
            self.assertEqual(audit_drift(root, reg)["ledger_violation_count"], 0)
