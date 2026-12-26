"""5% Thin stdio MCP Shell (`pm-verify-mcp`) — ZERO business logic, pure delegation to pm_verify core.

Strict isolation guarantees:
- Runs ONLY locally over stdio JSON-RPC 2.0 (never mounted on ProofMesh Host `POST /mcp`).
- All tool names carry the `pmv_` prefix to prevent any collision with business MCP tools.
- Every call enforces SafetyBlockedError guardrails (loopback-only, zero real secrets).
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

from . import __version__
from .contracts import ContractRegistry
from .drift import audit_drift
from .runner import export_receipt, probe_loopback_http, run_scenario
from .safety import SafetyBlockedError

SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26")

TOOLS: list[dict[str, Any]] = [
    {
        "name": "pmv_contract_query",
        "description": "[ReadOnly] Look up compact ProofMesh SSOT contract spec, authz matrix, compat pins, and known traps. Use before coding or calling endpoints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "contract_id, route, MCP tool, CLI command, or 'all'"}
            },
            "required": ["query"],
        },
    },
    {
        "name": "pmv_audit_side_effects",
        "description": "[ReadOnly] Audit planned REST/MCP/CLI/env operations for hidden write traps (e.g. get_verification_job(job_id), reconcile, TTL=0, dry_run=False).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "calls": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "target": {"type": "string"},
                            "args": {"type": "object"},
                        },
                        "required": ["target"],
                    },
                }
            },
            "required": ["calls"],
        },
    },
    {
        "name": "pmv_validate_payload",
        "description": "[ReadOnly][L0] Sub-second schema and cross-version pin compatibility check (e.g. target_pin='daemon-42f7ba38' or 'verifier-legacy-3class').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "contract_id": {"type": "string"},
                "payload": {"type": "object"},
                "direction": {"type": "string", "enum": ["request", "response"], "default": "request"},
                "target_pin": {"type": "string"},
            },
            "required": ["contract_id", "payload"],
        },
    },
    {
        "name": "pmv_drift_audit",
        "description": "[ReadOnly] Scan local ProofMesh repo clones for BOM pin drift, missing enums, public->private leaks, duplicate fixtures, and test LOC ratchet violations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sources_dir": {"type": "string"},
                "max_test_loc": {"type": "integer", "default": 500},
            },
            "required": ["sources_dir"],
        },
    },
    {
        "name": "pmv_scenario_run",
        "description": "[LocalMutate][L1] Run declarative contract + fault-injection scenarios in an isolated loopback sandbox (or loopback base_url) and emit a tamper-evident receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario_id": {"type": "string", "description": "Specific scenario_id, or 'all' to run every scenario"},
                "base_url": {"type": "string", "description": "Optional loopback-only target URL (127.0.0.1 / localhost)"},
            },
            "required": ["scenario_id"],
        },
    },
    {
        "name": "pmv_probe_loopback",
        "description": "[LocalMutate] Safely probe a local loopback HTTP endpoint with synthetic pmsynth_* roles (blocks external URLs, redirects, and real secrets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string"},
                "method": {"type": "string", "default": "GET"},
                "path": {"type": "string"},
                "role": {"type": "string", "default": "anonymous"},
                "payload": {"type": "object"},
            },
            "required": ["base_url", "path"],
        },
    },
    {
        "name": "pmv_receipt_export",
        "description": "[LocalMutate] Run scenarios and export a signed-digest verification-receipt.json file for PR / CI evidence.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario_ids": {"type": "array", "items": {"type": "string"}},
                "out_path": {"type": "string"},
            },
            "required": ["out_path"],
        },
    },
]


class McpDispatcher:
    """Stateless JSON-RPC 2.0 dispatcher delegating 100% of logic to pm_verify core."""

    def __init__(self, contracts_dir: Path | None = None) -> None:
        self.registry = ContractRegistry(contracts_dir)

    def _call_tool(self, name: str, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        try:
            if name == "pmv_contract_query":
                return self.registry.query(str(args["query"])), False
            if name == "pmv_audit_side_effects":
                return self.registry.audit_side_effects(list(args["calls"])), False
            if name == "pmv_validate_payload":
                return (
                    self.registry.validate_payload(
                        str(args["contract_id"]),
                        dict(args["payload"]),
                        direction=str(args.get("direction", "request")),
                        target_pin=args.get("target_pin"),
                    ),
                    False,
                )
            if name == "pmv_drift_audit":
                return (
                    audit_drift(
                        Path(str(args["sources_dir"])),
                        registry=self.registry,
                        max_test_loc=int(args.get("max_test_loc", 500)),
                    ),
                    False,
                )
            if name == "pmv_scenario_run":
                sid = str(args["scenario_id"])
                ids = sorted(self.registry.scenarios.keys()) if sid == "all" else [sid]
                runs = [run_scenario(i, registry=self.registry, base_url=args.get("base_url")) for i in ids]
                receipt = export_receipt(runs, registry=self.registry)
                return {"runs": runs, "receipt": receipt}, (not receipt["all_passed"])
            if name == "pmv_probe_loopback":
                res = probe_loopback_http(
                    str(args["base_url"]),
                    str(args.get("method", "GET")),
                    str(args["path"]),
                    role=str(args.get("role", "anonymous")),
                    payload=args.get("payload"),
                )
                return res, False
            if name == "pmv_receipt_export":
                ids = args.get("scenario_ids") or sorted(self.registry.scenarios.keys())
                runs = [run_scenario(str(i), registry=self.registry) for i in ids]
                receipt = export_receipt(runs, registry=self.registry, out_path=Path(str(args["out_path"])))
                return receipt, (not receipt["all_passed"])
            return {"error": f"Unknown tool: {name}"}, True
        except SafetyBlockedError as blocked:
            return {"blocked": True, "code": blocked.code, "message": blocked.message}, True
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)}, True

    def handle(self, req: dict[str, Any]) -> dict[str, Any] | None:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "initialize":
            client_proto = str(params.get("protocolVersion", SUPPORTED_PROTOCOLS[0]))
            proto = client_proto if client_proto in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "pm-verify-mcp", "version": __version__},
                    "instructions": (
                        "Local ProofMesh contract verification tool (pmv_*). "
                        "Loopback-only, zero real secrets. Never used for live proof collaboration."
                    ),
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            payload, is_err = self._call_tool(name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                    "structuredContent": payload,
                    "isError": is_err,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def main() -> int:
    dispatcher = McpDispatcher()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
        else:
            resp = dispatcher.handle(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
