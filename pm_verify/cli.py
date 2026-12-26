"""95% Core CLI (`pm-verify`) — usable directly by humans, CI pipelines, and wrapped by mcp_server.py."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .contracts import ContractRegistry
from .drift import audit_drift
from .extract import check_source_sync
from .ratchet import evaluate_ratchet, generate_ratchet_toml
from .runner import export_receipt, probe_loopback_http, run_scenario
from .safety import SafetyBlockedError


def _emit(data: dict) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pm-verify",
        description="ProofMesh SSOT contract verifier CLI (zero external dependencies).",
    )
    parser.add_argument("--contracts", type=Path, default=None, help="Path to contracts/ directory")
    parser.add_argument("--overlay", type=Path, default=None, help="Optional local overlay contracts directory")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_q = sub.add_parser("query", help="Query compact SSOT contract spec & known traps")
    p_q.add_argument("needle", nargs="?", default="all", help="contract_id, route, tool, or 'all'")

    p_eff = sub.add_parser("audit-effects", help="Audit planned API/MCP/CLI calls for hidden write traps")
    p_eff.add_argument("--calls-json", required=True, help="JSON array of {target, args?}")

    p_val = sub.add_parser("validate", help="L0 validate payload against current & pinned contracts")
    p_val.add_argument("--contract-id", required=True)
    p_val.add_argument("--payload-json", required=True)
    p_val.add_argument("--direction", choices=("request", "response"), default="request")
    p_val.add_argument("--target-pin", default=None)

    p_drift = sub.add_parser("drift", help="Audit live local repo clones for pin/enum/leak/ratchet drift")
    p_drift.add_argument("--sources", type=Path, required=True)
    p_drift.add_argument("--max-test-loc", type=int, default=500)

    p_sync = sub.add_parser("sync-check", help="Extract live Rust/JSON contract facts from sources and verify zero drift")
    p_sync.add_argument("--sources", type=Path, required=True)

    p_rat = sub.add_parser("ratchet", help="Evaluate or generate a DEC-36 freeze-only test LOC ratchet")
    p_rat.add_argument("--repo", type=Path, required=True)
    p_rat.add_argument("--max-lines", type=int, default=500)
    p_rat.add_argument("--config", type=Path, default=None)
    p_rat.add_argument("--generate", action="store_true", help="Print a freeze-only test-loc-ratchet.toml")

    p_scen = sub.add_parser("scenario", help="Run declarative contract & fault-injection scenarios")
    p_scen.add_argument("--id", dest="scenario_id", default=None)
    p_scen.add_argument("--all", action="store_true")
    p_scen.add_argument("--base-url", default=None, help="Optional local loopback Host URL")
    p_scen.add_argument("--receipt-out", type=Path, default=None)

    p_probe = sub.add_parser("probe", help="Safely probe a local loopback HTTP endpoint")
    p_probe.add_argument("--base-url", required=True)
    p_probe.add_argument("--method", default="GET")
    p_probe.add_argument("--path", required=True)
    p_probe.add_argument("--role", default="anonymous")
    p_probe.add_argument("--payload-json", default=None)

    args = parser.parse_args(argv)
    reg = ContractRegistry(args.contracts, overlay_dir=args.overlay)

    try:
        if args.cmd == "query":
            _emit(reg.query(args.needle))
            return 0

        if args.cmd == "audit-effects":
            calls = json.loads(args.calls_json)
            _emit(reg.audit_side_effects(calls))
            return 0

        if args.cmd == "validate":
            payload = json.loads(args.payload_json)
            res = reg.validate_payload(
                args.contract_id, payload, direction=args.direction, target_pin=args.target_pin
            )
            _emit(res)
            return 0 if (res.get("valid_on_current") and (not args.target_pin or res.get("pin_compatible"))) else 1

        if args.cmd == "drift":
            res = audit_drift(args.sources, registry=reg, max_test_loc=args.max_test_loc)
            _emit(res)
            return 0

        if args.cmd == "sync-check":
            res = check_source_sync(args.sources, registry=reg)
            _emit(res)
            return 0 if res["in_sync"] else 1

        if args.cmd == "ratchet":
            if args.generate:
                print(generate_ratchet_toml(args.repo, default_max_lines=args.max_lines), end="")
                return 0
            res = evaluate_ratchet(args.repo, default_max_lines=args.max_lines, ratchet_toml=args.config)
            _emit(res)
            return 0 if res["passed"] else 1

        if args.cmd == "scenario":
            ids = sorted(reg.scenarios.keys()) if args.all else ([args.scenario_id] if args.scenario_id else [])
            if not ids:
                sys.stderr.write("Specify --id <scenario_id> or --all\n")
                return 2
            runs = [run_scenario(sid, registry=reg, base_url=args.base_url) for sid in ids]
            receipt = export_receipt(runs, registry=reg, out_path=args.receipt_out)
            _emit({"runs": runs, "receipt": receipt})
            return 0 if receipt["all_passed"] else 1

        if args.cmd == "probe":
            payload = json.loads(args.payload_json) if args.payload_json else None
            _emit(probe_loopback_http(args.base_url, args.method, args.path, role=args.role, payload=payload))
            return 0

    except SafetyBlockedError as blocked:
        _emit({"blocked": True, "code": blocked.code, "message": blocked.message})
        return 3
    except Exception as exc:  # noqa: BLE001
        _emit({"error": str(exc)})
        return 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
