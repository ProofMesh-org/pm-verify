"""Deterministic loopback contract sandbox + real pm-verifier-v1 HMAC signer + fault proxy."""

from __future__ import annotations

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
from typing import Any

# Ephemeral synthetic-only credentials (never usable in production)
SYNTH_TOKENS: dict[str, str] = {
    "pmsynth_member_token_0001": "member",
    "pmsynth_owner_token_0002": "project_owner",
    "pmsynth_admin_token_0003": "host_admin",
    "pmsynth_verifier_cb_0004": "verifier_callback",
}
ROLE_TO_TOKEN: dict[str, str] = {v: k for k, v in SYNTH_TOKENS.items()}
SYNTH_RECEIPT_KEY = b"pmsynth_hmac_key_only_for_local_contract_sandbox_v1"

ENVELOPE_11_FIELDS = (
    "schema_version",
    "request_id",
    "project_id",
    "bench_id",
    "manifest_version",
    "work_id",
    "work_version",
    "delivery_id",
    "capability",
    "environment_id",
    "content_sha256",
)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_verifier_receipt(envelope: dict[str, Any], outcome: str, failure_class: str | None) -> dict[str, Any]:
    """Produce a real pm-verifier-v1 HMAC-SHA256 receipt (drafts must stay unsigned)."""
    for field in ENVELOPE_11_FIELDS:
        if field not in envelope:
            raise ValueError(f"Missing required 11-field envelope key: {field}")

    cap = envelope["capability"]
    if cap == "lean4:l1-draft":
        return {
            "request": envelope,
            "status": "completed",
            "outcome": outcome,
            "failure_class": failure_class,
            "trusted": False,
            "signed": None,
            "draft_result": {"outcome": outcome},
        }

    payload_obj = {
        "request": envelope,
        "lease_id": "lease-synth-1",
        "worker_id": "worker-synth-1",
        "epoch": 1,
        "attempt": 1,
        "outcome": outcome,
        "failure_class": failure_class,
        "trusted": outcome == "passed",
    }
    raw_bytes = canonical_json(payload_obj)
    mac = hmac.new(SYNTH_RECEIPT_KEY, b"pm-verifier-v1\n" + raw_bytes, hashlib.sha256).hexdigest()
    return {
        "request": envelope,
        "status": "completed",
        "outcome": outcome,
        "failure_class": failure_class,
        "trusted": outcome == "passed",
        "signed": {
            "payload_json": raw_bytes.decode("utf-8"),
            "hmac_sha256": mac,
        },
    }


def verify_verifier_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    """Verify HMAC-SHA256 signature and evaluate ProofMesh delivery verified promotion rule."""
    cap = receipt.get("request", {}).get("capability", "")
    signed = receipt.get("signed")
    if cap == "lean4:l1-draft":
        return {
            "hmac_valid": False,
            "signed_is_null": signed is None,
            "delivery_verified": False,
        }
    if not isinstance(signed, dict):
        return {"hmac_valid": False, "signed_is_null": True, "delivery_verified": False}
    raw = str(signed.get("payload_json", "")).encode("utf-8")
    expected = hmac.new(SYNTH_RECEIPT_KEY, b"pm-verifier-v1\n" + raw, hashlib.sha256).hexdigest()
    sig_ok = hmac.compare_digest(expected, str(signed.get("hmac_sha256", "")))
    # Strict ProofMesh rule: ONLY trusted lean4:l1 with passed promotes delivery to verified!
    promoted = bool(sig_ok and receipt.get("outcome") == "passed" and receipt.get("trusted") and cap == "lean4:l1")
    return {
        "hmac_valid": sig_ok,
        "signed_is_null": False,
        "delivery_verified": promoted,
    }


class _SandboxState:
    def __init__(self, archive_dir: Path, legacy_mode: bool = False) -> None:
        self.archive_dir = archive_dir
        self.legacy_mode = legacy_mode
        self.lock = threading.Lock()
        self.guards: dict[str, dict[str, Any]] = {}
        self.write_count = 0

    def emit_event(self, stream: str, stage: str, detail: dict[str, Any]) -> None:
        seg = self.archive_dir / "segment-0001.jsonl"
        record = {
            "schema": "pm.event.v2",
            "service": "pm-host",
            "stream": stream,
            "stage": stage,
            "detail": detail,
        }
        line = json.dumps(record, separators=(",", ":")) + "\n"
        with seg.open("a", encoding="utf-8") as fh:
            fh.write(line)


def _make_handler(state: _SandboxState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _role(self) -> str:
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                tok = auth[7:].strip()
                return SYNTH_TOKENS.get(tok, "invalid")
            return "anonymous"

        def _send_json(self, code: int, obj: Any) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            role = self._role()
            if path == "/api/cluster/live":
                if role in ("anonymous", "draft_verifier"):
                    self._send_json(200, {"members": [], "verifiers": [], "models": ["demo"], "tools": ["mcp"]})
                else:
                    self._send_json(200, {"members": ["ada"], "verifiers": ["w1"], "internal_diag": {"ok": True}})
                return
            if path == "/api/goldbach/sync-health":
                self._send_json(404, {"error": "route_retired", "replacement": "pm-goldbach-adapter status"})
                return
            if path.endswith("/roster") and path.startswith("/api/v4/projects/"):
                if state.legacy_mode:
                    self._send_json(404, {"error": "not_found"})
                    return
                if role == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if role not in ("member", "planner", "project_owner"):
                    self._send_json(403, {"error": "forbidden_named_member_required"})
                    return
                self._send_json(200, {"members": [{"member_id": "ada", "role": "prover"}]})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            role = self._role()

            if path == "/internal/verifiers/quarantine":
                if self.headers.get("X-Forwarded-For") or self.headers.get("Forwarded"):
                    self._send_json(403, {"error": "forwarded_header_forbidden"})
                    return
                if role != "verifier_callback":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                with state.lock:
                    state.write_count += 1
                self._send_json(200, {"quarantined": True})
                return

            if path.endswith("/dispatch-guard") and path.startswith("/api/v4/projects/"):
                if role == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if role != "project_owner":
                    self._send_json(403, {"error": "project_owner_required"})
                    return
                body = self._read_json()
                if state.legacy_mode:
                    allowed = {"delivery_id", "work_version", "lease_epoch", "content_sha256", "ttl_secs"}
                    if set(body.keys()) - allowed:
                        self._send_json(400, {"error": "invalid_project_json", "detail": "unknown field"})
                        return
                key = f"{path}:{body.get('delivery_id')}:{body.get('work_version')}"
                fp = (body.get("lease_epoch"), body.get("content_sha256"), body.get("evidence_level"))
                with state.lock:
                    existing = state.guards.get(key)
                    if existing is not None:
                        if existing["fp"] == fp:
                            self._send_json(200, existing["resp"])
                            return
                        self._send_json(409, {"error": "dispatch_guard_conflict"})
                        return
                    resp = {"guard_id": f"grd-{len(state.guards)+1}", "active": True, "expires_at": "2026-12-26T18:00:00Z"}
                    state.guards[key] = {"fp": fp, "resp": resp}
                    state.write_count += 1
                    state.emit_event("state", "project.dispatch_guard.acquired", {"guard_id": resp["guard_id"]})
                self._send_json(200, resp)
                return

            self._send_json(404, {"error": "not_found"})

    return Handler


class LocalContractSandbox:
    """Context manager spinning up isolated 127.0.0.1 current + legacy Host stubs."""

    def __init__(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="pm_verify_sandbox_")
        self.archive_dir = Path(self._tmpdir.name) / "archive"
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        self.current_state = _SandboxState(self.archive_dir, legacy_mode=False)
        self.legacy_state = _SandboxState(self.archive_dir, legacy_mode=True)
        self._srv_current: ThreadingHTTPServer | None = None
        self._srv_legacy: ThreadingHTTPServer | None = None

    def __enter__(self) -> "LocalContractSandbox":
        self._srv_current = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.current_state))
        self._srv_legacy = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.legacy_state))
        threading.Thread(target=self._srv_current.serve_forever, daemon=True).start()
        threading.Thread(target=self._srv_legacy.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc: Any) -> None:
        for srv in (self._srv_current, self._srv_legacy):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        self._tmpdir.cleanup()

    @property
    def current_url(self) -> str:
        assert self._srv_current is not None
        return f"http://127.0.0.1:{self._srv_current.server_address[1]}"

    @property
    def legacy_url(self) -> str:
        assert self._srv_legacy is not None
        return f"http://127.0.0.1:{self._srv_legacy.server_address[1]}"


def simulate_drop_ack_recovery(submission_key: str) -> dict[str, Any]:
    """Deterministic simulation of Adapter UncertainAwaitingQuery recovery (zero double-submit)."""
    remote_ledger: dict[str, int] = {}
    adapter_state = "Pending"
    release_called = False

    # Step 1: Remote commits submission, then network drops ACK before Adapter receives it
    adapter_state = "Dispatching"
    remote_ledger[submission_key] = remote_ledger.get(submission_key, 0) + 1
    # Simulated IO timeout -> Adapter enters UncertainAwaitingQuery
    adapter_state = "UncertainAwaitingQuery"

    # Step 2: Reconcile MUST query remote status BEFORE considering retry
    found_on_remote = remote_ledger.get(submission_key, 0) > 0
    if found_on_remote:
        adapter_state = "Reconciled"
        release_called = True
    else:
        remote_ledger[submission_key] = remote_ledger.get(submission_key, 0) + 1
        adapter_state = "RetryScheduled"

    return {
        "submission_key": submission_key,
        "final_adapter_state": adapter_state,
        "remote_submit_count": remote_ledger.get(submission_key, 0),
        "release_called": release_called,
    }
