"""Unit tests for the standalone claude-ban-guard CLI (stdlib unittest only)."""
from __future__ import annotations

import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from claude_ban_guard import cli


class TestClaudeBanGuardCLI(unittest.TestCase):
    def test_offline_empty_env_is_healthy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = str(Path(td) / "missing")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main([
                    "--local-only",
                    "--json",
                    "--claude-dir", missing,
                    "--desktop-dir", missing,
                    "--desktop-log-dir", missing,
                    "--magpie-dir", "",
                ])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["riskScore"], 0)
            self.assertEqual(rep["level"], "OK")
            self.assertEqual(rep["surfaces"], [])
            self.assertIsNone(rep["reportUrl"])

    def test_synthetic_magpie_forwarding_detects_multi_account_and_failover(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            missing = str(root / "missing")
            mg = root / "magpie"
            for acct in ("a1", "a2", "a3"):
                (mg / "claude-accounts" / acct).mkdir(parents=True, exist_ok=True)
            now = time.time()
            iso = lambda d: datetime.fromtimestamp(now - d, tz=timezone.utc).isoformat().replace("+00:00", "Z")
            rows = [
                {"t": iso(400), "provider": "deepseek", "model": "deepseek-chat", "in": 99999, "out": 99999, "status": 429},
                {
                    "t": iso(300), "route_id": 10, "provider": "claude",
                    "host": "api.anthropic.com as a@example.com", "providerAccount": "a@example.com",
                    "callerKeyId": "k1", "model": "claude-opus-4-6", "session": "s1",
                    "in": 1000, "cache_write": 500, "cache_read": 2000, "out": 400, "ms": 1200, "status": 200,
                },
                {
                    "t": iso(200), "route_id": 11, "provider": "claude",
                    "host": "api.anthropic.com as a@example.com", "providerAccount": "a@example.com",
                    "callerKeyId": "k1", "model": "claude-opus-4-6", "session": "s1",
                    "in": 100, "out": 0, "ms": 150, "status": 429, "err_type": "rate_limit_error", "handed_on": True,
                },
                {
                    "t": iso(199), "route_id": 11, "provider": "claude",
                    "host": "api.anthropic.com as b@example.com", "providerAccount": "b@example.com",
                    "callerKeyId": "k2", "model": "claude-opus-4-6", "session": "s1",
                    "in": 1000, "out": 600, "ms": 1500, "status": 200,
                },
            ]
            (mg / "usage.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main([
                    "--local-only",
                    "--json",
                    "--claude-dir", missing,
                    "--desktop-dir", missing,
                    "--desktop-log-dir", missing,
                    "--magpie-dir", str(mg),
                ])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
            codes = {s["code"] for s in rep["signals"]}
            self.assertIn("magpie", rep["surfaces"])
            self.assertEqual(rep["magpie"]["distinctAccounts"], 3)
            self.assertEqual(rep["magpie"]["failoverHops"], 1)
            self.assertEqual(rep["magpie"]["distinctCallers"], 2)
            self.assertEqual(rep["metrics24h"]["runs"], 1)
            self.assertIn("magpie_multi_account_gateway", codes)
            self.assertIn("magpie_failover_hopping", codes)
            self.assertIn("magpie_shared_relay", codes)
            self.assertEqual(rep["level"], "HIGH")


if __name__ == "__main__":
    unittest.main()
