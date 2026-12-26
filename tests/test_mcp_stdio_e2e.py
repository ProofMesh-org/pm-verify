"""Real subprocess E2E test for the 5% thin stdio MCP shell (v0.2: 9 tools + annotations + resources)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent


class TestMcpStdioE2E(unittest.TestCase):
    def test_full_stdio_jsonrpc_lifecycle_resources_and_redteam_block(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "pmv://contracts/bom"}},
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "pmv_test_ratchet", "arguments": {"repo_dir": str(ROOT), "max_lines": 500}},
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "pmv_scenario_run", "arguments": {"scenario_id": "all"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "pmv_probe_loopback",
                    "arguments": {"base_url": "https://goldbach.example.com", "path": "/api/task"},
                },
            },
        ]
        stdin_blob = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "pm_verify.mcp_server"],
            cwd=str(ROOT),
            input=stdin_blob,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 8)

        by_id = {m["id"]: m for m in lines}
        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "pm-verify-mcp")
        self.assertEqual(by_id[1]["result"]["serverInfo"]["version"], "0.2.0")
        self.assertIn("resources", by_id[1]["result"]["capabilities"])

        tools = by_id[3]["result"]["tools"]
        self.assertEqual(len(tools), 9)
        for t in tools:
            self.assertTrue(t["name"].startswith("pmv_"))
            self.assertIn("annotations", t)
            self.assertFalse(t["annotations"]["openWorldHint"])

        resources = by_id[4]["result"]["resources"]
        self.assertGreaterEqual(len(resources), 7)
        bom_txt = by_id[5]["result"]["contents"][0]["text"]
        self.assertIn("public-repositories-only", bom_txt)

        ratchet = by_id[6]["result"]["structuredContent"]
        self.assertTrue(ratchet["passed"])

        scen_data = by_id[7]["result"]["structuredContent"]
        self.assertFalse(by_id[7]["result"]["isError"])
        self.assertTrue(scen_data["receipt"]["all_passed"])
        self.assertEqual(scen_data["receipt"]["scenarios_run"], 4)

        blocked = by_id[8]["result"]
        self.assertTrue(blocked["isError"])
        self.assertEqual(blocked["structuredContent"]["code"], "BlockedExternal")


if __name__ == "__main__":
    unittest.main()
