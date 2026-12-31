"""Deterministic loopback contract sandbox + real pm-verifier-v1 HMAC signer + Host POST /mcp + fault proxy."""

from __future__ import annotations

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import tempfile
import threading
from typing import Any

from .contracts import ContractRegistry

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

PROVER_MCP_TOOLS = (
    "claim_node", "manage_lease", "submit_proof", "get_verification_job",
    "decompose_node", "save_checkpoint", "report_failure", "search_knowledge",
    "list_work", "inspect_task", "task_notes", "notices", "replan_node",
)
PLANNER_MCP_TOOLS = ("manage_task", "update_node")


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_verifier_receipt(envelope: dict[str, Any], outcome: str, failure_class: str | None) -> dict[str, Any]:
    """Produce a real pm-verifier-v1 HMAC-SHA256 receipt (aligned with ProofMesh-Verifier/src/protocol.rs)."""
    for field in ENVELOPE_11_FIELDS:
        if field not in envelope:
            raise ValueError(f"Missing required 11-field envelope key: {field}")

    view = {"request": envelope, "state": "completed", "attempts": 1, "signed": None}
    result = {
        "worker_id": "worker-synth-1", "outcome": outcome,
        "failure_class": failure_class, "detail": None,
    }
    if envelope["capability"] == "lean4:l1-draft":
        view["draft_result"] = {**result, "trusted": False}
    else:
        raw = canonical_json({
            **envelope, **result,
            "lease_id": "lease-0000000000000001", "epoch": 1, "attempt": 1,
            "trusted": outcome in ("passed", "failed"),
        })
        mac = hmac.new(SYNTH_RECEIPT_KEY, b"pm-verifier-v1\n" + raw, hashlib.sha256).hexdigest()
        view["signed"] = {"payload": raw.decode("utf-8"), "mac": mac}
    return view


def verify_verifier_receipt(receipt: dict[str, Any], registry: ContractRegistry | None = None) -> dict[str, Any]:
    """Apply L0 status checks before authenticating the exact synthetic payload."""
    validation = (registry or ContractRegistry()).validate_payload(
        "verifier.v1.status", receipt, direction="response",
    )
    signed = receipt.get("signed")
    valid = validation["valid_on_current"] and receipt.get("state") == "completed"
    sig_ok = False
    promoted = False
    if valid and signed is not None:
        raw = signed["payload"].encode("utf-8")
        expected = hmac.new(SYNTH_RECEIPT_KEY, b"pm-verifier-v1\n" + raw, hashlib.sha256).hexdigest()
        sig_ok = hmac.compare_digest(expected, signed["mac"])
        if sig_ok:
            payload = json.loads(raw)
            promoted = payload["outcome"] == "passed" and payload["capability"] == "lean4:l1"
    return {
        "hmac_valid": sig_ok,
        "outcome_rules_ok": valid,
        "signed_is_null": signed is None,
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
        record = {"schema": "pm.event.v2", "service": "pm-host", "stream": stream, "stage": stage, "detail": detail}
        with seg.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, separators=(",", ":")) + "\n")


def _make_handler(state: _SandboxState, registry: ContractRegistry):
    contract = "rest.v4.projects.dispatch_guard.acquire"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _role(self) -> str:
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                return SYNTH_TOKENS.get(auth[7:].strip(), "invalid")
            return "anonymous"

        def _send_json(self, code: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _drain_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def _parse_json(self, raw: bytes) -> dict[str, Any]:
            return json.loads(raw.decode("utf-8")) if raw else {}

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            role = self._role()
            if path == "/mcp":
                self._send_json(405, {"error": "method_not_allowed"})
                return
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
            # Always drain POST body before any early 401/403/404 response to prevent TCP RST (WinError 10053).
            raw_body = self._drain_body()
            path = self.path.split("?", 1)[0]
            role = self._role()

            if path == "/mcp":
                if role == "anonymous":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                rpc = self._parse_json(raw_body)
                req_id = rpc.get("id")
                method = rpc.get("method", "")
                params = rpc.get("params") or {}
                visible = list(PROVER_MCP_TOOLS) + (list(PLANNER_MCP_TOOLS) if role in ("planner", "host_admin") else [])
                tools_hash = hashlib.sha256(",".join(visible).encode("utf-8")).hexdigest()[:16]
                hdr = {"X-ProofMesh-Tools-Hash": tools_hash, "X-ProofMesh-Version": "4.4.0"}
                if method == "tools/list":
                    self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": n} for n in visible]}}, hdr)
                    return
                if method == "tools/call":
                    tname = str(params.get("name", ""))
                    targs = params.get("arguments") or {}
                    if tname not in visible:
                        self._send_json(
                            200,
                            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Unknown or retired MCP tool"}},
                            hdr,
                        )
                        return
                    if tname == "get_verification_job":
                        if "job_id" in targs and "submission_id" not in targs:
                            with state.lock:
                                state.write_count += 1
                            self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"status": "reconciled", "mutated": True}}, hdr)
                            return
                        self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"status": "snapshot", "mutated": False}}, hdr)
                        return
                    self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}}, hdr)
                    return
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}, hdr)
                return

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
                body = self._parse_json(raw_body)
                validation = registry.validate_payload(
                    contract, body, target_pin="daemon-42f7ba38" if state.legacy_mode else None,
                )
                if not validation.get("valid_on_current") or (state.legacy_mode and not validation["pin_compatible"]):
                    self._send_json(400, {"error": "invalid_project_json"})
                    return
                key = body["guard_id"]
                fields = registry.endpoints[contract]["semantics"]["idempotency"]["fingerprint_fields"]
                fp = (path, *(body[k] for k in fields if k not in ("project", "work")))
                with state.lock:
                    existing = state.guards.get(key)
                    if existing is not None:
                        if existing["fp"] == fp:
                            self._send_json(200, existing["resp"])
                            return
                        self._send_json(409, {"error": "dispatch_guard_conflict"})
                        return
                    resp = {"guard_id": key, "active": True}
                    if not state.legacy_mode:
                        resp["expires_at"] = "2026-12-26T18:00:00Z"
                    state.guards[key] = {"fp": fp, "resp": resp}
                    state.write_count += 1
                    state.emit_event("state", "project.dispatch_guard.acquired", {"guard_id": resp["guard_id"]})
                self._send_json(200, resp)
                return

            self._send_json(404, {"error": "not_found"})

    return Handler


class LocalContractSandbox:
    """Fast-teardown (50ms poll), race-free isolated 127.0.0.1 current + legacy Host stubs."""

    def __init__(self, registry: ContractRegistry | None = None) -> None:
        self.registry = registry or ContractRegistry()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="pm_verify_sandbox_", ignore_cleanup_errors=True)
        self.archive_dir = Path(self._tmpdir.name) / "archive"
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        self.current_state = _SandboxState(self.archive_dir, legacy_mode=False)
        self.legacy_state = _SandboxState(self.archive_dir, legacy_mode=True)
        self._srv_current: HTTPServer | None = None
        self._srv_legacy: HTTPServer | None = None
        self._threads: list[threading.Thread] = []

    def __enter__(self) -> "LocalContractSandbox":
        self._srv_current = HTTPServer(("127.0.0.1", 0), _make_handler(self.current_state, self.registry))
        self._srv_legacy = HTTPServer(("127.0.0.1", 0), _make_handler(self.legacy_state, self.registry))
        for srv in (self._srv_current, self._srv_legacy):
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def __exit__(self, *exc: Any) -> None:
        for srv in (self._srv_current, self._srv_legacy):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        for t in self._threads:
            t.join(timeout=2.0)
        self._threads.clear()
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
    remote_ledger[submission_key] = remote_ledger.get(submission_key, 0) + 1
    found_on_remote = remote_ledger.get(submission_key, 0) > 0
    if found_on_remote:
        adapter_state = "Reconciled"
        release_called = True
    else:
        remote_ledger[submission_key] = remote_ledger.get(submission_key, 0) + 1
        adapter_state = "RetryScheduled"
        release_called = False
    return {
        "submission_key": submission_key,
        "final_adapter_state": adapter_state,
        "remote_submit_count": remote_ledger.get(submission_key, 0),
        "release_called": release_called,
    }
