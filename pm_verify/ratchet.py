"""DEC-36 compatible freeze-only LOC ratchet for both production `src/` and `tests/`.

Prevents AI Agent Test Slop by capping new test files at <= `default_max_lines` (default 500)
while freezing legacy oversized files in `test-loc-ratchet.toml` so they can only shrink.
"""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from .drift import CODE_EXTS, IGNORE_DIRS, TEST_FILE_RE


def _load_toml(path: Path) -> dict[str, Any]:
    import tomllib

    return tomllib.loads(path.read_text(encoding="utf-8"))


def scan_repo_test_files(repo_dir: Path, include_prod: bool = False) -> list[dict[str, Any]]:
    root = repo_dir.resolve()
    items: list[dict[str, Any]] = []
    for fpath in sorted(root.rglob("*")):
        if not fpath.is_file() or any(part in IGNORE_DIRS for part in fpath.parts):
            continue
        if fpath.suffix.lower() not in CODE_EXTS:
            continue
        rel = fpath.relative_to(root).as_posix()
        is_test = bool(TEST_FILE_RE.search(rel))
        if not is_test and not include_prod:
            continue
        lines = sum(1 for _ in fpath.open("rb"))
        items.append({
            "path": rel,
            "lines": lines,
            "is_test": is_test,
            "in_prod_src": is_test and ("/src/" in rel or rel.startswith("src/")),
        })
    return items


def evaluate_ratchet(
    repo_dir: Path,
    default_max_lines: int = 500,
    ratchet_toml: Path | None = None,
    shrink_hint_margin: int = 50,
) -> dict[str, Any]:
    """Evaluate a repository's test files against a freeze-only LOC ratchet."""
    ratchet_caps: dict[str, int] = {}
    if ratchet_toml and ratchet_toml.is_file():
        cfg = _load_toml(ratchet_toml)
        default_max_lines = int(cfg.get("default_max_lines", default_max_lines))
        shrink_hint_margin = int(cfg.get("shrink_hint_margin", shrink_hint_margin))
        ratchet_caps = {
            str(k).replace("\\", "/"): int(v) for k, v in (cfg.get("ratchet") or {}).items()
        }

    files = scan_repo_test_files(repo_dir, include_prod=False)
    violations: list[dict[str, Any]] = []
    shrink_hints: list[dict[str, Any]] = []
    in_src_tests: list[dict[str, Any]] = []
    seen: set[str] = set()

    for f in files:
        rel = f["path"]
        lines = f["lines"]
        seen.add(rel)
        if f["in_prod_src"]:
            in_src_tests.append({"path": rel, "lines": lines})
        cap = ratchet_caps.get(rel, default_max_lines)
        if lines > cap:
            violations.append({
                "path": rel,
                "lines": lines,
                "cap": cap,
                "delta": lines - cap,
                "source": "ratchet_cap" if rel in ratchet_caps else "default_cap",
            })
        elif rel in ratchet_caps and (lines <= default_max_lines or lines < cap - shrink_hint_margin):
            shrink_hints.append({"path": rel, "lines": lines, "old_cap": cap})

    stale_entries = sorted(set(ratchet_caps.keys()) - seen)
    violations.sort(key=lambda x: -x["lines"])

    return {
        "repo": repo_dir.resolve().name,
        "default_max_lines": default_max_lines,
        "checked_test_files": len(files),
        "passed": len(violations) == 0,
        "violation_count": len(violations),
        "violations": violations,
        "shrink_hints": shrink_hints,
        "stale_entries": stale_entries,
        "tests_inside_prod_src_count": len(in_src_tests),
    }


def generate_ratchet_toml(repo_dir: Path, default_max_lines: int = 500) -> str:
    """Generate a DEC-36 compatible freeze-only `test-loc-ratchet.toml` for a repository."""
    files = scan_repo_test_files(repo_dir, include_prod=False)
    oversized = [f for f in files if f["lines"] > default_max_lines]
    lines = [
        f"# Freeze-only test LOC ratchet for {repo_dir.resolve().name} (aligned with DEC-36).",
        f"# New test files MUST stay <= {default_max_lines} lines; legacy oversized files may only shrink.",
        f"default_max_lines = {default_max_lines}",
        "shrink_hint_margin = 50",
        "",
        "[ratchet]",
    ]
    for f in sorted(oversized, key=lambda x: x["path"]):
        safe_key = re.sub(r'"', r'\"', f["path"])
        lines.append(f'"{safe_key}" = {f["lines"]}')
    return "\n".join(lines) + "\n"
