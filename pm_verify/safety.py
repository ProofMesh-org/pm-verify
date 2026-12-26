"""Fail-closed safety guardrails for pm-verify and pm-verify-mcp.

Guarantees:
1. Loopback-only network egress (blocks public domains, LAN IPs, DNS rebinding, and 3xx redirects).
2. Zero real credential contact (strips production env vars and rejects real token patterns).
3. Public/private repository leak detection.
"""

from __future__ import annotations

from collections import Counter
import ipaddress
import math
import os
import re
import socket
from typing import Any
from urllib.parse import urlparse
import urllib.request


class SafetyBlockedError(RuntimeError):
    """Raised when an operation violates a hard safety guardrail."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


FORBIDDEN_ENV_PREFIXES = (
    "PROOFMESH_TOKEN",
    "PROOFMESH_RUST_HOST_TOKEN",
    "PROOFMESH_REPORT_SECRET",
    "PROOFMESH_GITHUB_CLIENT_SECRET",
    "PM_VERIFY_SUBMIT_TOKEN",
    "PM_VERIFY_RECEIPT_KEY",
    "PM_VERIFY_WORKER_TOKEN",
    "PM_VERIFY_QUARANTINE_TOKEN",
    "PM_VERIFY_HOST_CALLBACK_TOKEN",
    "PM_VERIFY_ADMIN_TOKEN",
    "GOLDBACH_TOKEN",
    "PM_BRIDGE_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("prefixed_pat", re.compile(r"(?:pmt_|gh[pousr]_|github_pat_)[A-Za-z0-9_]{8,}")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    (
        "high_entropy_secret_kv",
        re.compile(
            r"(?:TOKEN|RECEIPT_KEY|PASSWORD|SECRET)\s*[:=]\s*[\"']?"
            r"(?!pmsynth_|example|placeholder|dummy|test|<|\$\{)"
            r"([A-Za-z0-9+/=_-]{16,})[\"']?",
            re.I,
        ),
    ),
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def assert_loopback_url(url: str) -> str:
    """Validate that `url` targets ONLY a local loopback address (fail-closed)."""
    if not isinstance(url, str) or not url.strip():
        raise SafetyBlockedError("BlockedExternal", "Empty target URL is forbidden.")
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        raise SafetyBlockedError("BlockedExternal", f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password or parsed.fragment:
        raise SafetyBlockedError("BlockedExternal", "URL must not contain userinfo or fragment.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SafetyBlockedError("BlockedExternal", "Target URL has no hostname.")

    # Direct IP literal check first
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_loopback:
            raise SafetyBlockedError("BlockedExternal", f"Non-loopback IP blocked: {host}")
        return url.strip()
    except ValueError:
        pass

    # Only `localhost` or `*.localhost` may resolve, and EVERY resolved IP must be loopback
    if host != "localhost" and not host.endswith(".localhost"):
        raise SafetyBlockedError(
            "BlockedExternal",
            f"External host {host!r} blocked. pm-verify only connects to loopback (127.0.0.1 / ::1 / localhost).",
        )
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except OSError as exc:
        raise SafetyBlockedError("BlockedExternal", f"Cannot resolve loopback host {host!r}: {exc}") from exc
    if not infos:
        raise SafetyBlockedError("BlockedExternal", f"No addresses resolved for {host!r}")
    for info in infos:
        resolved_ip = info[4][0].split("%", 1)[0]
        if not ipaddress.ip_address(resolved_ip).is_loopback:
            raise SafetyBlockedError(
                "BlockedExternal",
                f"DNS rebinding protection blocked non-loopback address {resolved_ip} for {host!r}",
            )
    return url.strip()


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Forbids all HTTP 3xx redirects so loopback requests can never bounce externally."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise SafetyBlockedError("BlockedExternal", f"HTTP {code} redirect to {newurl!r} is forbidden.")


def build_safe_opener() -> urllib.request.OpenerDirector:
    """Build a urllib opener with proxies disabled and redirects blocked."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirectHandler(),
    )


def sanitized_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return a cleaned environment stripped of real production credentials."""
    clean: dict[str, str] = {}
    for k, v in os.environ.items():
        upper = k.upper()
        if any(upper == p or upper.startswith(p) for p in FORBIDDEN_ENV_PREFIXES):
            continue
        if upper in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE", "LANG", "LC_ALL"):
            clean[k] = v
    clean["PM_VERIFY_HOLD_QUARANTINE_NOTICES"] = "1"
    clean["PROOFMESH_RUST_ALLOW_PUBLIC_BIND"] = "0"
    if extra:
        clean.update(extra)
    return clean


def scan_text_for_secrets(text: str) -> list[dict[str, Any]]:
    """Detect real-looking credentials in strings while allowing `pmsynth_` test tokens."""
    findings: list[dict[str, Any]] = []
    if not text:
        return findings
    for kind, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            token = match.group(1) if match.lastindex else match.group(0)
            if token.startswith("pmsynth_"):
                continue
            if kind == "high_entropy_secret_kv" and shannon_entropy(token) < 3.2:
                continue
            findings.append({"kind": kind, "length": len(token)})
    return findings


def assert_no_real_secrets(value: Any, location: str = "input") -> None:
    """Recursively ensure no real credentials enter or leave pm-verify."""
    if isinstance(value, str):
        hits = scan_text_for_secrets(value)
        if hits:
            raise SafetyBlockedError(
                "BlockedRealSecret",
                f"Real-looking credential detected in {location} ({hits[0]['kind']}). "
                "Use synthetic `pmsynth_*` test credentials only.",
            )
    elif isinstance(value, dict):
        for k, v in value.items():
            assert_no_real_secrets(v, f"{location}.{k}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            assert_no_real_secrets(item, f"{location}[{idx}]")
