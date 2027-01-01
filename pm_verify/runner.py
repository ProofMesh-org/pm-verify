"""Declarative scenario runner, loopback HTTP prober, and tamper-evident receipt exporter."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any
import urllib.error
import urllib.request

from .contracts import ContractRegistry
from .safety import assert_loopback_url, assert_no_real_secrets, build_safe_opener
from .sandbox import (
    LocalContractSandbox,
    ROLE_TO_TOKEN,
    sign_verifier_receipt,
    simulate_drop_ack_recovery,
    verify_verifier_receipt,
)


def probe_loopback_http(
    base_url: str,
    method: str,
    path: str,
    role: str = "anonymous",
    payload: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute a safe loopback-only HTTP request with zero redirect & zero real secret contact."""
    safe_base = assert_loopback_url(base_url).rstrip("/")
    assert_no_real_secrets(payload, "payload")
    assert_no_real_secrets(extra_headers, "headers")

    url = f"{safe_base}{path}"
    headers = {"Accept": "application/json", "Connection": "close"}
    if role != "anonymous" and role in ROLE_TO_TOKEN:
        headers["Authorization"] = f"Bearer {ROLE_TO_TOKEN[role]}"
    if extra_headers:
        headers.update(extra_headers)

    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    opener = build_safe_opener()
    try:
        with opener.open(req, timeout=5) as resp:
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        status = err.code
        resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        with err:
            raw = err.read().decode("utf-8", errors="replace")

    try:
        parsed = json.loads(raw) if raw else None
    except json.JSONDecodeError:
        parsed = raw

    assert_no_real_secrets(parsed, "response")
    return {"status": status, "headers": resp_headers, "body": parsed}


def run_scenario(
    scenario_id: str,
    registry: ContractRegistry | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    """Execute a declarative JSON scenario and return structured step results."""
    reg = registry or ContractRegistry()
    if scenario_id not in reg.scenarios:
        return {"passed": False, "error": f"Unknown scenario_id: {scenario_id!r}"}

    sc = reg.scenarios[scenario_id]
    if base_url:
        assert_loopback_url(base_url)

    step_results: list[dict[str, Any]] = []
    unexpected_mutations = 0

    with LocalContractSandbox(reg) as sb:
        target_current = base_url or sb.current_url
        target_legacy = sb.legacy_url

        for step in sc["steps"]:
            kind = step["kind"]
            name = step["name"]
            ok = True
            detail: dict[str, Any] = {}

            if kind == "authz_matrix":
                matrix_out = {}
                for role, exp_status in step["expect_by_role"].items():
                    r = probe_loopback_http(target_current, step["method"], step["path"], role=role, payload=step.get("payload"))
                    matrix_out[role] = {"got": r["status"], "expected": exp_status}
                    if r["status"] != exp_status:
                        ok = False
                detail["matrix"] = matrix_out

            elif kind == "idempotency_triad":
                p1 = dict(step["payload"])
                p3 = dict(step["payload"])
                p3[step["mutate_field"]] = step["mutate_value"]
                statuses = [
                    probe_loopback_http(target_current, step["method"], step["path"], role=step["role"], payload=p1)["status"],
                    probe_loopback_http(target_current, step["method"], step["path"], role=step["role"], payload=p1)["status"],
                    probe_loopback_http(target_current, step["method"], step["path"], role=step["role"], payload=p3)["status"],
                ]
                ok = statuses == step["expect_statuses"]
                detail = {"got_statuses": statuses, "expected": step["expect_statuses"]}

            elif kind == "http_request":
                url_used = target_legacy if step.get("target") == "legacy_host_42f7ba38" else target_current
                writes_before = sb.current_state.write_count
                r = probe_loopback_http(
                    url_used,
                    step["method"],
                    step["path"],
                    role=step.get("role", "anonymous"),
                    payload=step.get("payload"),
                    extra_headers=step.get("headers"),
                )
                writes_delta = sb.current_state.write_count - writes_before
                if step.get("assert_zero_writes") and writes_delta != 0:
                    ok = False
                    unexpected_mutations += writes_delta
                if r["status"] != step["expect_status"]:
                    ok = False
                body = r["body"] if isinstance(r["body"], dict) else {}
                for k, v in step.get("expect_json_subset", {}).items():
                    if body.get(k) != v:
                        ok = False
                for list_key in step.get("expect_empty_lists", []):
                    if body.get(list_key) != []:
                        ok = False
                for forbid_key in step.get("forbid_keys", []):
                    if forbid_key in body:
                        ok = False
                detail = {"status": r["status"], "writes_delta": writes_delta, "body": r["body"]}

            elif kind == "fault_drop_ack_recovery":
                sim = simulate_drop_ack_recovery(step["submission_key"])
                ok = (
                    sim["remote_submit_count"] == step["expect_remote_submits"]
                    and sim["release_called"] == step["expect_release_called"]
                )
                detail = sim

            elif kind == "archive_check":
                seg_files = list(sb.archive_dir.glob("segment-*.jsonl"))
                soak_files = list(sb.archive_dir.glob("soak-*.jsonl"))
                matched_event = False
                for sf in seg_files:
                    for line in sf.read_text(encoding="utf-8").splitlines():
                        rec = json.loads(line)
                        if rec.get("stream") == step["expect_stream"] and rec.get("stage") == step["expect_stage"]:
                            matched_event = True
                ok = matched_event and (not step.get("forbid_soak_prefix") or len(soak_files) == 0)
                detail = {"segment_files": len(seg_files), "soak_files": len(soak_files), "matched_event": matched_event}

            elif kind == "verifier_receipt_check":
                env = {
                    "schema_version": 1,
                    "request_id": f"req-{name}",
                    "project_id": "goldbach",
                    "bench_id": "lean4-proof",
                    "manifest_version": "0.1.0",
                    "work_id": "L-001",
                    "work_version": 1,
                    "delivery_id": "deliv-1",
                    "capability": step["capability"],
                    "environment_id": "lean436",
                    "content_sha256": "e" * 64,
                }
                rec = sign_verifier_receipt(env, step["outcome"], step.get("failure_class"))
                if step.get("tamper_signature") and isinstance(rec.get("signed"), dict):
                    rec["signed"]["mac"] = "0" * 64
                ver = verify_verifier_receipt(rec, reg)
                ok = ver["outcome_rules_ok"]
                if "expect_hmac_valid" in step and ver["hmac_valid"] != step["expect_hmac_valid"]:
                    ok = False
                if "expect_signed_null" in step and ver["signed_is_null"] != step["expect_signed_null"]:
                    ok = False
                if "expect_delivery_verified" in step and ver["delivery_verified"] != step["expect_delivery_verified"]:
                    ok = False
                detail = ver

            elif kind == "mcp_rpc":
                writes_before = sb.current_state.write_count
                r = probe_loopback_http(
                    target_current,
                    "POST",
                    step.get("path", "/mcp"),
                    role=step.get("role", "member"),
                    payload=step["rpc"],
                )
                writes_delta = sb.current_state.write_count - writes_before
                body = r["body"] if isinstance(r["body"], dict) else {}
                hdrs = r.get("headers") or {}
                if r["status"] != 200:
                    ok = False
                if step.get("assert_zero_writes") and writes_delta != 0:
                    ok = False
                    unexpected_mutations += writes_delta
                if "expect_writes_delta" in step and writes_delta != step["expect_writes_delta"]:
                    ok = False
                if step.get("expect_tools_hash_header") and not hdrs.get("x-proofmesh-tools-hash"):
                    ok = False
                if "expect_tools_count" in step:
                    tools_list = (body.get("result") or {}).get("tools", [])
                    if len(tools_list) != step["expect_tools_count"]:
                        ok = False
                if "expect_rpc_error_code" in step:
                    err_code = (body.get("error") or {}).get("code")
                    if err_code != step["expect_rpc_error_code"]:
                        ok = False
                detail = {"status": r["status"], "writes_delta": writes_delta, "tools_hash": hdrs.get("x-proofmesh-tools-hash"), "body": body}

            elif kind == "payload_compat_check":
                val = reg.validate_payload(
                    step["contract_id"],
                    step["payload"],
                    direction="response",
                    target_pin=step.get("target_pin"),
                )
                ok = (
                    val["valid_on_current"] == step["expect_current_valid"]
                    and val["pin_compatible"] == step["expect_pin_compatible"]
                )
                detail = val

            else:
                ok = False
                detail = {"error": f"Unknown step kind: {kind}"}

            step_results.append({"step": name, "kind": kind, "passed": ok, "detail": detail})

    passed_all = all(s["passed"] for s in step_results)
    return {
        "scenario_id": scenario_id,
        "title": sc.get("title"),
        "tier": "L1_SYNTHETIC" if not base_url else "L1_LOCAL_TARGET",
        "passed": passed_all,
        "total_steps": len(step_results),
        "failed_steps": sum(1 for s in step_results if not s["passed"]),
        "skipped_steps": 0,
        "unexpected_mutations": unexpected_mutations,
        "zero_external_egress": True,
        "steps": step_results,
    }


def export_receipt(
    runs: list[dict[str, Any]],
    registry: ContractRegistry | None = None,
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Generate a deterministic, tamper-evident SHA-256 verification receipt."""
    reg = registry or ContractRegistry()
    body = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "bom_id": reg.bom.get("bom_id"),
        "tier": runs[0]["tier"] if runs else "L0_CONTRACT",
        "all_passed": all(r.get("passed", False) for r in runs),
        "scenarios_run": len(runs),
        "skipped_count": sum(r.get("skipped_steps", 0) for r in runs),
        "unexpected_mutations": sum(r.get("unexpected_mutations", 0) for r in runs),
        "zero_external_egress": True,
        "results": [
            {
                "scenario_id": r["scenario_id"],
                "passed": r["passed"],
                "total_steps": r["total_steps"],
                "failed_steps": r["failed_steps"],
            }
            for r in runs
        ],
    }
    digest = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    receipt = {**body, "receipt_sha256": digest}
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(receipt, indent=2, ensure_ascii=False), encoding="utf-8")
        receipt["written_to"] = str(out_path)
    return receipt
