"""SSOT contract registry: compact query, side-effect audit, and L0 payload validation."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from . import default_contracts_dir
from .safety import assert_no_real_secrets


class ContractRegistry:
    """Loads machine-readable ProofMesh contracts from `contracts/`."""

    def __init__(self, contracts_dir: Path | None = None, overlay_dir: Path | None = None) -> None:
        self.contracts_dir = (contracts_dir or default_contracts_dir()).resolve()
        self.overlay_dir = overlay_dir.resolve() if overlay_dir else None
        self.specs: dict[str, dict[str, Any]] = {}
        self.endpoints: dict[str, dict[str, Any]] = {}
        self.mcp_tools: dict[str, dict[str, Any]] = {}
        self.cli_effects: dict[str, dict[str, Any]] = {}
        self.retired_mcp_aliases: set[str] = set()
        self.bom: dict[str, Any] = {}
        self.consumer_ledger: dict[str, Any] = {}
        self.scenarios: dict[str, dict[str, Any]] = {}
        self._load_dir(self.contracts_dir)
        if self.overlay_dir and self.overlay_dir.is_dir():
            self._load_dir(self.overlay_dir)

    def _load_dir(self, base_dir: Path) -> None:
        specs_dir = base_dir / "specs"
        if specs_dir.is_dir():
            for path in sorted(specs_dir.glob("*.json")):
                data = json.loads(path.read_text(encoding="utf-8"))
                self.specs[data.get("bundle_id", path.stem)] = data
                for ep in data.get("endpoints", []):
                    self.endpoints[ep["contract_id"]] = ep
                for tool in data.get("canonical_tools", []):
                    self.mcp_tools[tool["name"]] = tool
                for alias in data.get("retired_aliases_sample", []):
                    self.retired_mcp_aliases.add(alias)
                for cli in data.get("cli_side_effects", []):
                    self.cli_effects[cli["command"]] = cli

        bom_path = base_dir / "release-bom.v1.json"
        if bom_path.is_file():
            new_bom = json.loads(bom_path.read_text(encoding="utf-8"))
            if not self.bom:
                self.bom = new_bom
            else:
                self.bom.setdefault("components", {}).update(new_bom.get("components", {}))

        ledger_path = base_dir / "consumer-ledger.json"
        if ledger_path.is_file():
            new_ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
            if not self.consumer_ledger:
                self.consumer_ledger = new_ledger
            else:
                self.consumer_ledger.setdefault("tracked_symbols", []).extend(
                    new_ledger.get("tracked_symbols", [])
                )

        scen_dir = base_dir / "scenarios"
        if scen_dir.is_dir():
            for path in sorted(scen_dir.glob("*.json")):
                sc = json.loads(path.read_text(encoding="utf-8"))
                self.scenarios[sc["scenario_id"]] = sc

    def list_summary(self) -> dict[str, Any]:
        return {
            "bom_id": self.bom.get("bom_id"),
            "platform_train": self.bom.get("platform_train"),
            "endpoints": sorted(self.endpoints.keys()),
            "mcp_tools": sorted(self.mcp_tools.keys()),
            "cli_commands": sorted(self.cli_effects.keys()),
            "scenarios": sorted(self.scenarios.keys()),
        }

    def query(self, needle: str) -> dict[str, Any]:
        """Return compact, Agent-friendly contract matches by ID, path, tool, or CLI command."""
        q = needle.strip().lower()
        if not q or q in ("*", "list", "all"):
            return self.list_summary()

        matches: list[dict[str, Any]] = []
        for cid, ep in self.endpoints.items():
            path = ep.get("transport", {}).get("path", "")
            title = ep.get("title", "")
            if q in cid.lower() or q in path.lower() or q in title.lower():
                matches.append({"kind": "endpoint", "contract_id": cid, "spec": ep})

        for name, tool in self.mcp_tools.items():
            if q in name.lower():
                matches.append({"kind": "mcp_tool", "tool_name": name, "spec": tool})

        for cmd, info in self.cli_effects.items():
            if q in cmd.lower():
                matches.append({"kind": "cli_or_sdk", "command": cmd, "spec": info})

        if q in self.retired_mcp_aliases:
            matches.append({
                "kind": "retired_mcp_alias",
                "tool_name": needle,
                "error_code": -32602,
                "warning": "Retired MCP alias (#1195). Migrate to canonical 15 orthogonal tools.",
            })

        return {
            "query": needle,
            "match_count": len(matches),
            "matches": matches,
        }

    def audit_side_effects(self, calls: list[dict[str, Any]]) -> dict[str, Any]:
        """Inspect planned API / MCP / CLI / env operations and flag hidden write traps."""
        assert_no_real_secrets(calls, "calls")
        results: list[dict[str, Any]] = []
        high_risk_count = 0

        for call in calls:
            target = str(call.get("target", "")).strip()
            args = call.get("args") or {}
            entry: dict[str, Any] = {
                "target": target,
                "side_effect": "UNKNOWN",
                "warnings": [],
                "safe_alternative": None,
            }

            # 1. Special parameter-dependent MCP trap: get_verification_job
            if target == "get_verification_job" or target.endswith(".get_verification_job"):
                if "job_id" in args and "submission_id" not in args:
                    entry["side_effect"] = "STATE_MUTATING_READ"
                    entry["warnings"].append(
                        "Calling get_verification_job with `job_id` triggers outbound verifier polling and DB settlement!"
                    )
                    entry["safe_alternative"] = (
                        "Pass `submission_id` + `operation` + `node_id` + `lease_epoch` for PURE_READ snapshot."
                    )
                    high_risk_count += 1
                else:
                    entry["side_effect"] = "PURE_READ"
                    entry["warnings"].append("Updates ephemeral in-memory MCP presence heartbeat only.")
            # 2. Parameter trap: PROOFMESH_RUST_DISPATCH_GUARD_TTL_SECS=0
            elif "DISPATCH_GUARD_TTL_SECS" in target.upper():
                val = args.get("value")
                entry["side_effect"] = "CONFIG_TRAP"
                if str(val) == "0":
                    entry["warnings"].append(
                        "Setting PROOFMESH_RUST_DISPATCH_GUARD_TTL_SECS=0 does NOT disable guards; it creates NEVER-EXPIRING guards!"
                    )
                    high_risk_count += 1
            # 3. Direct endpoint match
            elif target in self.endpoints:
                ep = self.endpoints[target]
                sem = ep.get("semantics", {})
                entry["side_effect"] = sem.get("side_effect", "UNKNOWN")
                entry["warnings"].extend(sem.get("traps", []))
                if target == "rest.cluster.live" and args.get("public") in (1, "1", True) and args.get("authenticated"):
                    entry["warnings"].append(
                        "Authenticated request with ?public=1 STILL leaks internal diagnostic fields! Test with anonymous session."
                    )
                    high_risk_count += 1
                if entry["side_effect"] in ("EXTERNAL_SIDE_EFFECT", "STATE_MUTATING_READ"):
                    high_risk_count += 1
            # 4. MCP tool match
            elif target in self.mcp_tools:
                tool = self.mcp_tools[target]
                entry["side_effect"] = tool.get("side_effect", "UNKNOWN")
                entry["warnings"].extend(tool.get("traps", []))
                if entry["side_effect"] in ("EXTERNAL_SIDE_EFFECT", "STATE_MUTATING_READ"):
                    high_risk_count += 1
            # 5. CLI / SDK match
            else:
                matched_cli = None
                for cmd, info in self.cli_effects.items():
                    if target == cmd or target.lower() in cmd.lower():
                        matched_cli = info
                        break
                if matched_cli:
                    entry["side_effect"] = matched_cli["side_effect"]
                    if "warning" in matched_cli:
                        entry["warnings"].append(matched_cli["warning"])
                    elif "note" in matched_cli:
                        entry["warnings"].append(matched_cli["note"])
                    if entry["side_effect"] in ("EXTERNAL_SIDE_EFFECT", "STATE_MUTATING_READ"):
                        high_risk_count += 1
                        if "reconcile" in target.lower():
                            entry["safe_alternative"] = "Use `pm-goldbach-adapter status` for read-only inspection."
                        elif "PMBridgeClient" in target:
                            entry["safe_alternative"] = "Explicitly pass `dry_run=True` or use `e6_handoff.py --stage dry-run`."
                elif target in self.retired_mcp_aliases:
                    entry["side_effect"] = "RETIRED_ERROR"
                    entry["warnings"].append("Retired MCP alias returns JSON-RPC -32602.")
                    high_risk_count += 1

            results.append(entry)

        return {
            "tier": "L0_CONTRACT",
            "audited_calls": len(results),
            "high_risk_traps": high_risk_count,
            "results": results,
        }

    def validate_payload(
        self,
        contract_id: str,
        payload: dict[str, Any],
        direction: str = "request",
        target_pin: str | None = None,
    ) -> dict[str, Any]:
        """L0 sub-second schema + cross-version pin compatibility validator."""
        assert_no_real_secrets(payload, "payload")
        if contract_id not in self.endpoints:
            return {
                "valid": False,
                "tier": "L0_CONTRACT",
                "errors": [f"Unknown contract_id: {contract_id!r}"],
            }

        ep = self.endpoints[contract_id]
        schema_key = "request_schema" if direction == "request" else "response_schema"
        schema = ep.get(schema_key) or {}
        errors: list[str] = []
        compat_issues: list[dict[str, Any]] = []

        if not isinstance(payload, dict):
            return {"valid": False, "tier": "L0_CONTRACT", "errors": ["Payload must be a JSON object."]}

        # Required means present. The property check below handles nullable values.
        for req_field in schema.get("required", []):
            if req_field not in payload:
                errors.append(f"Missing required field: {req_field}")

        props = schema.get("properties", {})
        # Strict deny on L0 security surfaces
        if schema.get("evolution_mode") == "strict_deny":
            unknown = sorted(set(payload.keys()) - set(props.keys()))
            if unknown:
                errors.append(f"strict_deny rejects unknown fields: {unknown}")

        # Property type / range / regex / enum checks
        for key, val in payload.items():
            if key not in props:
                continue
            spec = props[key]
            if val is None:
                if not spec.get("nullable", False):
                    errors.append(f"Field {key!r} is not nullable.")
                continue
            expected_type = spec.get("type")
            if expected_type == "string":
                if not isinstance(val, str):
                    errors.append(f"Field {key!r} must be string, got {type(val).__name__}")
                    continue
                if "minLength" in spec and len(val) < spec["minLength"]:
                    errors.append(f"Field {key!r} shorter than minLength={spec['minLength']}")
                if "pattern" in spec and not re.fullmatch(spec["pattern"], val):
                    errors.append(f"Field {key!r} does not match pattern {spec['pattern']}")
            elif expected_type == "integer":
                if isinstance(val, bool) or not isinstance(val, int):
                    errors.append(f"Field {key!r} must be integer, got {type(val).__name__}")
                    continue
                if "minimum" in spec and val < spec["minimum"]:
                    errors.append(f"Field {key!r}={val} below minimum={spec['minimum']}")
                if "maximum" in spec and val > spec["maximum"]:
                    errors.append(f"Field {key!r}={val} exceeds maximum={spec['maximum']}")
            elif expected_type == "boolean":
                if not isinstance(val, bool):
                    errors.append(f"Field {key!r} must be boolean, got {type(val).__name__}")
            elif expected_type == "object":
                if not isinstance(val, dict):
                    errors.append(f"Field {key!r} must be object, got {type(val).__name__}")

            if "enum" in spec and val not in spec["enum"]:
                errors.append(f"Field {key!r}={val!r} not in allowed enum {spec['enum']}")

        # Cross-version pin compatibility simulation (e.g. daemon-42f7ba38, verifier-legacy-3class)
        compat_pins = ep.get("compat_pins", {})
        pins_to_check = [target_pin] if target_pin else list(compat_pins.keys())
        for pin_name in pins_to_check:
            if pin_name not in compat_pins:
                compat_issues.append({"pin": pin_name, "compatible": False, "reason": f"Unknown target_pin {pin_name!r}"})
                continue
            rule = compat_pins[pin_name]
            if rule.get("route_missing"):
                compat_issues.append({
                    "pin": pin_name,
                    "compatible": False,
                    "expected_http": rule.get("expected_http", 404),
                    "reason": "Route does not exist on this pinned version.",
                })
            elif direction == "request" and rule.get("deny_unknown_fields"):
                allowed = set(rule.get("allowed_fields", []))
                rejected = sorted(set(payload.keys()) - allowed)
                if rejected:
                    compat_issues.append({
                        "pin": pin_name,
                        "compatible": False,
                        "rejected_fields": rejected,
                        "on_unknown_field": rule.get("on_unknown_field"),
                        "reason": rule.get("note", "Pinned version rejects unknown fields."),
                    })
            elif direction == "response" and "failure_class_enum" in rule:
                fc = payload.get("failure_class")
                if fc is not None and fc not in rule["failure_class_enum"]:
                    compat_issues.append({
                        "pin": pin_name,
                        "compatible": False,
                        "unsupported_enum": {"field": "failure_class", "value": fc},
                        "reason": rule.get("note", "Pinned version omits enum variant."),
                    })

        return {
            "contract_id": contract_id,
            "direction": direction,
            "tier": "L0_CONTRACT",
            "valid_on_current": len(errors) == 0,
            "errors": errors,
            "target_pin_checked": target_pin or "all_known_pins",
            "pin_compatible": len(compat_issues) == 0,
            "compat_issues": compat_issues,
        }
