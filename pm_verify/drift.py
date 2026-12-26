"""Live multi-repo drift, consumer-ledger, duplicate-fixture, and LOC-ratchet auditor."""

from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
from typing import Any

from .contracts import ContractRegistry

TEST_FILE_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec)/|(?:^|/)test_[^/]*\.py$|(?:_test\.rs|_tests\.rs|tests\.rs|\.test\.tsx?|\.spec\.tsx?)$",
    re.I,
)
SKIP_RE = re.compile(r"#\[\s*ignore(?:\s*=\s*\"[^\"]*\")?\s*\]|@pytest\.mark\.skip|pytest\.skip\(")
PROD_MIX_PATTERNS = [
    ("allow_unwired", re.compile(r"PROOFMESH_RUST_ALLOW_UNWIRED")),
    ("dry_run_default_false", re.compile(r"dry_run\s*:\s*bool\s*=\s*False|dry_run\s*=\s*False")),
]
IGNORE_DIRS = {".git", "target", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".lake"}
CODE_EXTS = {".rs", ".py", ".ts", ".tsx", ".js", ".mjs", ".lean", ".sql"}
FIXTURE_EXTS = {".json", ".yaml", ".yml", ".toml"}


def _git_head(repo_dir: Path) -> str | None:
    if not (repo_dir / ".git").exists():
        return None
    res = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    )
    return res.stdout.strip() if res.returncode == 0 else None


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def audit_drift(
    sources_dir: Path,
    registry: ContractRegistry | None = None,
    max_test_loc: int = 500,
) -> dict[str, Any]:
    """Audit live repository clones against the SSOT BOM, consumer ledger, and test-debt gates."""
    reg = registry or ContractRegistry()
    root = sources_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Sources directory not found: {root}")

    bom_components = reg.bom.get("components", {})
    live_heads: dict[str, str] = {}
    missing_repos: list[str] = []

    for cid, meta in bom_components.items():
        repo_dir = root / meta["repo"]
        head = _git_head(repo_dir)
        if head:
            live_heads[cid] = head
        else:
            missing_repos.append(meta["repo"])

    # 1. Live pin drift check across key pin files
    pin_drifts: list[dict[str, Any]] = []
    daemon_pins = root / "proofmesh-daemon" / "release-pins.json"
    if daemon_pins.is_file():
        dp = json.loads(daemon_pins.read_text(encoding="utf-8"))
        for key, cid in [
            ("engine_commit", "host"),
            ("web_commit", "web"),
            ("verifier_commit", "verifier"),
            ("client_commit", "client"),
        ]:
            pinned = dp.get(key, "")
            live = live_heads.get(cid, "")
            if pinned and live and not live.startswith(pinned) and pinned != live:
                pin_drifts.append({
                    "pin_file": "proofmesh-daemon/release-pins.json",
                    "target": cid,
                    "pinned": pinned[:12],
                    "live_head": live[:12],
                })

    host_rel = root / "ProofMesh" / "deploy" / "production" / "release.json"
    if host_rel.is_file():
        hr = json.loads(host_rel.read_text(encoding="utf-8"))
        for cid in ("client", "web", "verifier"):
            pinned = hr.get(cid, "")
            live = live_heads.get(cid, "")
            if pinned and live and pinned != live:
                pin_drifts.append({
                    "pin_file": "ProofMesh/deploy/production/release.json",
                    "target": cid,
                    "pinned": pinned[:12],
                    "live_head": live[:12],
                })

    wb_pins = root / "ProofMesh" / "tests" / "cross_repo" / "workbenches-v1.json"
    if wb_pins.is_file():
        wb = json.loads(wb_pins.read_text(encoding="utf-8"))
        for block_key, cid in [("bench_725", "bench725"), ("bench_lean4", "lean4"), ("verifier", "verifier")]:
            pinned = (wb.get(block_key) or {}).get("commit", "")
            live = live_heads.get(cid, "")
            if pinned and live and pinned != live:
                pin_drifts.append({
                    "pin_file": "ProofMesh/tests/cross_repo/workbenches-v1.json",
                    "target": cid,
                    "pinned": pinned[:12],
                    "live_head": live[:12],
                })

    # 2. Consumer-ledger checks (missing enums/routes, forbidden soak paths, public->private firewall)
    ledger_violations: list[dict[str, Any]] = []
    for sym in reg.consumer_ledger.get("tracked_symbols", []):
        sid = sym["id"]
        for req in sym.get("required_in", []):
            p = root / req["repo"] / req["path"]
            if not p.is_file():
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
            if req["pattern"] not in txt:
                ledger_violations.append({
                    "symbol": sid,
                    "severity": "warning" if req.get("optional_for_status") else "error",
                    "repo": req["repo"],
                    "path": req["path"],
                    "detail": f"Missing required symbol/pattern `{req['pattern']}`",
                })
        for forb in sym.get("forbidden_in", []):
            p = root / forb["repo"] / forb["path"]
            if not p.is_file():
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
            if forb["pattern"] in txt:
                ledger_violations.append({
                    "symbol": sid,
                    "severity": "error",
                    "repo": forb["repo"],
                    "path": forb["path"],
                    "detail": f"Found forbidden pattern `{forb['pattern']}`: {forb.get('reason', '')}",
                })
        if "private_markers" in sym:
            for pub_repo in sym.get("public_repos", []):
                rdir = root / pub_repo
                if not rdir.is_dir():
                    continue
                for fpath in rdir.rglob("*"):
                    if not fpath.is_file() or any(part in IGNORE_DIRS for part in fpath.parts):
                        continue
                    if fpath.suffix.lower() not in {".md", ".rs", ".py", ".ts", ".tsx", ".json", ".yml", ".yaml"}:
                        continue
                    if fpath.stat().st_size > 1_048_576:
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                    for marker in sym["private_markers"]:
                        if marker in content:
                            ledger_violations.append({
                                "symbol": sid,
                                "severity": "error",
                                "repo": pub_repo,
                                "path": fpath.relative_to(rdir).as_posix(),
                                "detail": f"Public repo references private marker `{marker}`",
                            })

    # 3. Test bloat ratchet, duplicate fixtures, skips, and prod/test mixing
    ratchet_violations: list[dict[str, Any]] = []
    tests_in_src: list[dict[str, Any]] = []
    fixture_hashes: dict[str, list[dict[str, Any]]] = defaultdict(list)
    skip_counts: Counter[str] = Counter()
    prod_mix_counts: Counter[str] = Counter()

    for repo_dir in sorted(p for p in root.iterdir() if p.is_dir() and (p / ".git").exists()):
        repo_name = repo_dir.name
        for fpath in repo_dir.rglob("*"):
            if not fpath.is_file() or any(part in IGNORE_DIRS for part in fpath.parts):
                continue
            rel = fpath.relative_to(repo_dir).as_posix()
            ext = fpath.suffix.lower()

            if ext in FIXTURE_EXTS and fpath.name not in {"Cargo.toml", "package.json", "tsconfig.json", "pyproject.toml"}:
                sz = fpath.stat().st_size
                if 80 <= sz <= 512_000:
                    fixture_hashes[_sha256(fpath)].append({"repo": repo_name, "path": rel, "bytes": sz})

            if ext not in CODE_EXTS:
                continue

            is_test = bool(TEST_FILE_RE.search(rel))
            lines = sum(1 for _ in fpath.open("rb"))
            if is_test and lines > max_test_loc:
                item = {"repo": repo_name, "path": rel, "lines": lines, "cap": max_test_loc}
                ratchet_violations.append(item)
                if "/src/" in rel or rel.startswith("src/"):
                    tests_in_src.append(item)

            if fpath.stat().st_size <= 1_048_576:
                txt = fpath.read_text(encoding="utf-8", errors="replace")
                if is_test or ext in {".rs", ".py"}:
                    hits = len(SKIP_RE.findall(txt))
                    if hits:
                        skip_counts[repo_name] += hits
                if not is_test and ext in {".rs", ".py", ".ts", ".tsx"}:
                    for kind, pat in PROD_MIX_PATTERNS:
                        c = len(pat.findall(txt))
                        if c:
                            prod_mix_counts[kind] += c

    ratchet_violations.sort(key=lambda x: -x["lines"])
    tests_in_src.sort(key=lambda x: -x["lines"])
    duplicate_fixtures = [
        {"sha256_prefix": h[:12], "repos": sorted({c["repo"] for c in copies}), "copies": copies}
        for h, copies in fixture_hashes.items()
        if len({c["repo"] for c in copies}) >= 2
    ]
    duplicate_fixtures.sort(key=lambda x: -len(x["repos"]))

    return {
        "tier": "L0_CONTRACT",
        "scanned_repos": len(live_heads),
        "missing_bom_repos": missing_repos,
        "pin_drift_count": len(pin_drifts),
        "pin_drifts": pin_drifts,
        "ledger_violation_count": len(ledger_violations),
        "ledger_violations": ledger_violations,
        "duplicate_fixture_groups": len(duplicate_fixtures),
        "duplicate_fixtures": duplicate_fixtures,
        "test_ratchet_cap": max_test_loc,
        "test_ratchet_exceeded_count": len(ratchet_violations),
        "top_10_oversized_tests": ratchet_violations[:10],
        "tests_inside_prod_src_count": len(tests_in_src),
        "top_tests_inside_prod_src": tests_in_src[:10],
        "skip_ignore_by_repo": dict(skip_counts.most_common()),
        "prod_test_mixing_hits": dict(prod_mix_counts),
    }
