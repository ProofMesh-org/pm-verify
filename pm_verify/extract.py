"""Source-derived contract extractor & zero-drift verifier for public ProofMesh repos.

Directly parses real Rust / JSON sources (zero third-party dependencies):
- ProofMesh `catalog.rs` (canonical 15 MCP tools + protocol versions)
- ProofMesh `registration.rs` (retired 404 routes)
- ProofMesh `pm-domain/src/lib.rs` (HOST_VERSION, RECOMMENDED_CLIENT_VERSION)
- ProofMesh-Verifier `src/protocol.rs` (Outcome, FailureClass, PARITY_CAPABILITIES, 11-field Request)
- ProofMesh-Adapter-Goldbach `contracts/interface.json` & `contracts/states.json`
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .contracts import ContractRegistry


def _to_snake(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _extract_rust_str_array(text: str, const_name: str) -> list[str]:
    m = re.search(rf"pub\s+const\s+{re.escape(const_name)}\s*:[^=]+=\s*&?\[([^\]]+)\]", text, re.S)
    if not m:
        return []
    return re.findall(r'"([^"]+)"', m.group(1))


def _extract_rust_enum_snake(text: str, enum_name: str) -> list[str]:
    m = re.search(rf"pub\s+enum\s+{re.escape(enum_name)}\s*\{{([^}}]+)\}}", text, re.S)
    if not m:
        return []
    variants: list[str] = []
    for raw_line in m.group(1).splitlines():
        line = raw_line.split("//", 1)[0].strip().rstrip(",")
        if not line or line.startswith("#["):
            continue
        ident = line.split("(")[0].split("{")[0].strip()
        if re.fullmatch(r"[A-Z][A-Za-z0-9]*", ident):
            variants.append(_to_snake(ident))
    return variants


def _extract_rust_struct_fields(text: str, struct_name: str) -> list[str]:
    m = re.search(rf"pub\s+struct\s+{re.escape(struct_name)}\s*\{{([^}}]+)\}}", text, re.S)
    if not m:
        return []
    fields: list[str] = []
    for raw_line in m.group(1).splitlines():
        line = raw_line.split("//", 1)[0].strip()
        fm = re.match(r"pub\s+([a-z][a-z0-9_]*)\s*:", line)
        if fm:
            fields.append(fm.group(1))
    return fields


def extract_from_sources(sources_dir: Path) -> dict[str, Any]:
    """Extract live contract facts from local public ProofMesh repository clones."""
    root = sources_dir.resolve()
    out: dict[str, Any] = {"sources_dir": str(root), "extracted": {}, "missing_files": []}

    # 1. ProofMesh Host versions
    dom_path = root / "ProofMesh" / "rust" / "crates" / "pm-domain" / "src" / "lib.rs"
    if dom_path.is_file():
        txt = dom_path.read_text(encoding="utf-8", errors="replace")
        hv = re.search(r'pub\s+const\s+HOST_VERSION:\s*&str\s*=\s*"([^"]+)"', txt)
        cv = re.search(r'pub\s+const\s+RECOMMENDED_CLIENT_VERSION:\s*&str\s*=\s*"([^"]+)"', txt)
        out["extracted"]["host_versions"] = {
            "host_version": hv.group(1) if hv else None,
            "recommended_client_version": cv.group(1) if cv else None,
        }
    else:
        out["missing_files"].append("ProofMesh/rust/crates/pm-domain/src/lib.rs")

    # 2. ProofMesh canonical MCP tools & protocol versions
    cat_path = root / "ProofMesh" / "rust" / "crates" / "pm-service" / "src" / "mcp" / "catalog.rs"
    if cat_path.is_file():
        txt = cat_path.read_text(encoding="utf-8", errors="replace")
        prover = _extract_rust_str_array(txt, "CANONICAL_PROVER_TOOLS")
        planner = _extract_rust_str_array(txt, "CANONICAL_PLANNER_TOOLS")
        protos = _extract_rust_str_array(txt, "MCP_PROTOCOL_VERSIONS")
        out["extracted"]["host_mcp"] = {
            "protocol_versions": protos,
            "prover_tools": prover,
            "planner_tools": planner,
            "all_canonical_tools": prover + planner,
        }
    else:
        out["missing_files"].append("ProofMesh/rust/crates/pm-service/src/mcp/catalog.rs")

    # 3. ProofMesh retired HTTP routes from registration.rs
    reg_path = root / "ProofMesh" / "rust" / "crates" / "pm-router" / "src" / "registration.rs"
    if reg_path.is_file():
        txt = reg_path.read_text(encoding="utf-8", errors="replace")
        fn_block = txt.split("pub fn build_router", 1)[0]
        retired_literals = sorted(set(re.findall(r'"(/api/[^"]+)"', fn_block)))
        out["extracted"]["host_retired_routes"] = retired_literals
    else:
        out["missing_files"].append("ProofMesh/rust/crates/pm-router/src/registration.rs")

    # 4. ProofMesh-Verifier protocol enums, capabilities, and 11-field Request
    proto_path = root / "ProofMesh-Verifier" / "src" / "protocol.rs"
    if proto_path.is_file():
        txt = proto_path.read_text(encoding="utf-8", errors="replace")
        out["extracted"]["verifier_protocol"] = {
            "outcome": _extract_rust_enum_snake(txt, "Outcome"),
            "failure_class": _extract_rust_enum_snake(txt, "FailureClass"),
            "parity_capabilities": _extract_rust_str_array(txt, "PARITY_CAPABILITIES"),
            "request_fields": _extract_rust_struct_fields(txt, "Request"),
        }
    else:
        out["missing_files"].append("ProofMesh-Verifier/src/protocol.rs")

    # 5. ProofMesh-Adapter-Goldbach source-derived interface.json & states.json
    ad_if = root / "ProofMesh-Adapter-Goldbach" / "contracts" / "interface.json"
    ad_st = root / "ProofMesh-Adapter-Goldbach" / "contracts" / "states.json"
    if ad_if.is_file():
        if_data = json.loads(ad_if.read_text(encoding="utf-8"))
        st_data = json.loads(ad_st.read_text(encoding="utf-8")) if ad_st.is_file() else {}
        cli_block = if_data.get("cli") or {}
        adv = cli_block.get("advertised", []) if isinstance(cli_block, dict) else []
        out["extracted"]["adapter_surface"] = {
            "env_count": len(if_data.get("env", [])),
            "http_outbound_count": len(if_data.get("http_outbound", [])),
            "cli_advertised": sorted(str(x) for x in adv),
            "states_schema": st_data.get("schema_version") or st_data.get("schema"),
        }

    return out


def check_source_sync(sources_dir: Path, registry: ContractRegistry | None = None) -> dict[str, Any]:
    """Compare real extracted source facts against `contracts/specs/*.json` and BOM."""
    reg = registry or ContractRegistry()
    ext_report = extract_from_sources(sources_dir)
    ext = ext_report["extracted"]
    mismatches: list[dict[str, Any]] = []

    # Check Host version against BOM
    hv = ext.get("host_versions", {})
    bom_host_ver = (reg.bom.get("components", {}).get("host") or {}).get("semver")
    if hv.get("host_version") and bom_host_ver and hv["host_version"] != bom_host_ver:
        mismatches.append({
            "surface": "release-bom.v1.json:host.semver",
            "contract": bom_host_ver,
            "source": hv["host_version"],
        })

    # Check canonical 15 MCP tools
    hmcp = ext.get("host_mcp")
    if hmcp:
        src_tools = set(hmcp["all_canonical_tools"])
        reg_tools = set(reg.mcp_tools.keys())
        if src_tools != reg_tools:
            mismatches.append({
                "surface": "host_mcp_tools.json:canonical_tools",
                "missing_in_contract": sorted(src_tools - reg_tools),
                "extra_in_contract": sorted(reg_tools - src_tools),
            })

    # Check Verifier protocol enums & 11 fields
    vp = ext.get("verifier_protocol")
    vspec = reg.specs.get("verifier.v1", {})
    if vp and vspec:
        for key in ("outcome", "failure_class"):
            src_vals = sorted(vp.get(key, []))
            reg_vals = sorted((vspec.get("enums") or {}).get(key, []))
            if src_vals != reg_vals:
                mismatches.append({
                    "surface": f"verifier_v1.json:enums.{key}",
                    "contract": reg_vals,
                    "source": src_vals,
                })
        src_fields = vp.get("request_fields", [])
        reg_fields = (vspec.get("signing") or {}).get("envelope_11_fields", [])
        if src_fields and src_fields != reg_fields:
            mismatches.append({
                "surface": "verifier_v1.json:signing.envelope_11_fields",
                "contract": reg_fields,
                "source": src_fields,
            })
        src_caps = sorted(vp.get("parity_capabilities", []))
        reg_caps = sorted(vspec.get("parity_capabilities", []))
        if src_caps and reg_caps and src_caps != reg_caps:
            mismatches.append({
                "surface": "verifier_v1.json:parity_capabilities",
                "contract": reg_caps,
                "source": src_caps,
            })

    return {
        "tier": "L0_SOURCE_SYNC",
        "in_sync": len(mismatches) == 0 and len(ext_report["missing_files"]) == 0,
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
        "missing_files": ext_report["missing_files"],
        "extracted_summary": {
            "host_version": hv.get("host_version"),
            "recommended_client_version": hv.get("recommended_client_version"),
            "canonical_mcp_tools": len(hmcp["all_canonical_tools"]) if hmcp else 0,
            "retired_routes_found": len(ext.get("host_retired_routes", [])),
            "verifier_failure_classes": vp.get("failure_class", []) if vp else [],
            "verifier_parity_capabilities": len(vp.get("parity_capabilities", [])) if vp else 0,
            "adapter_surface": ext.get("adapter_surface"),
        },
    }
