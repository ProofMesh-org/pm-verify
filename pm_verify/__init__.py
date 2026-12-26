"""pm-verify: ProofMesh SSOT contract verifier CLI (95%) + thin stdio MCP shell (5%)."""

from __future__ import annotations

from pathlib import Path

__version__ = "0.2.1"


def default_contracts_dir() -> Path:
    """Locate the bundled `contracts/` directory relative to the package root."""
    return Path(__file__).resolve().parent.parent / "contracts"
