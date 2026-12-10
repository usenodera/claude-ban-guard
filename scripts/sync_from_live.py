#!/usr/bin/env python3
"""Sync src/claude_ban_guard/cli.py from the live NODERA behavior-cli endpoint."""
from __future__ import annotations

import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "src" / "claude_ban_guard" / "cli.py"
PYPROJECT = ROOT / "pyproject.toml"
INIT_FILE = ROOT / "src" / "claude_ban_guard" / "__init__.py"
URL = "https://usenodera.com/api/diagnostics/behavior-cli?lang=en"


def main() -> int:
    req = urllib.request.Request(URL, headers={"User-Agent": "claude-ban-guard-sync/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        code = resp.read().decode("utf-8")
    if "def evaluate_local(" not in code or "def main(" not in code:
        print("Error: fetched script does not look like behavior-cli", file=sys.stderr)
        return 1
    m = re.search(r'CLI_VERSION\s*=\s*"([0-9]+\.[0-9]+(?:\.[0-9]+)?)"', code)
    ver = m.group(1) if m else "1.4"
    semver = ver if ver.count(".") == 2 else f"{ver}.0"

    TARGET.write_text(code, encoding="utf-8")
    TARGET.chmod(0o755)

    for path, pat, repl in (
        (PYPROJECT, r'(?m)^version = "[^"]+"$', f'version = "{semver}"'),
        (INIT_FILE, r'(?m)^__version__ = "[^"]+"$', f'__version__ = "{semver}"'),
    ):
        txt = path.read_text(encoding="utf-8")
        path.write_text(re.sub(pat, repl, txt, count=1), encoding="utf-8")

    print(f"Synced {TARGET} (CLI_VERSION={ver}, package={semver}, {len(code)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
