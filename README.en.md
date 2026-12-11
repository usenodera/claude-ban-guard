# claude-ban-guard

**Zero-dependency, read-only local account health & usage hygiene auditor for Claude Desktop, Claude Code CLI (including multi-profile), and Magpie gateways.**

[中文主页](./README.md) · [Online IP + Behavior Audit](https://usenodera.com/en/claude-check) · [Live Community Risk Radar](https://usenodera.com/en/claude-radar) · [Live SHA-256 Source Audit](https://usenodera.com/en/open-source)

---

## Why this exists

Paying Claude Pro / Max / Ultra developers frequently hit unexpected lockouts, 429 walls, or confusing `"organization has been disabled"` errors caused by local misconfigurations they don't realize are happening:

- A stale `ANTHROPIC_API_KEY` left in `.zshrc` or `.env` silently overriding OAuth and throwing fake ban errors
- A runaway agent / subagent retry loop hammering 429s or spinning 24/7 overnight like a cron bot
- Massive uncached input burn or >3M context bloat sessions chewing through the 5h & 7d caps
- Overlapping Claude Desktop accounts, multiple `CLAUDE_CONFIG_DIR` (`~/.claude-*`) profiles, or a local Magpie gateway auto-failing over between accounts after a 429

`claude-ban-guard` audits your local metadata in ~2 seconds and gives you a clear **0–100 risk score** across 5 pillars with concrete, copyable fixes.

---

## Strict Privacy Contract

- **100% Python 3 standard library (3.9+)** — zero third-party packages; audit the single file [`src/claude_ban_guard/cli.py`](./src/claude_ban_guard/cli.py) line by line.
- **Read-only, zero Anthropic traffic** — never calls `api.anthropic.com` or `claude.ai`.
- **Never reads secrets or content** — never reads prompts, chat transcripts, code diffs, cookies, API key values, or OAuth tokens.
- **Offline mode first-class** — pass `--local-only` (or `--no-upload`) to keep 100% of output inside your terminal.

---

## Quick Start

```bash
# 100% offline local audit (English)
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3 - --local-only

# With interactive web report (What-If fix simulator)
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3

# Custom Magpie / Docker volume path
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3 - --local-only --magpie-dir /path/to/magpie/data

# 24/7 silent background guardian (alerts ONLY on HIGH / CRITICAL)
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3 - --install-watch --local-only
```

---

## License

MIT License · Maintained by [NODERA](https://usenodera.com/en/claude-check).
