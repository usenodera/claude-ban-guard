# claude-ban-guard

**Zero-dependency, read-only local account health & usage hygiene auditor for Claude Desktop, Claude Code CLI, and Magpie gateways.**

[中文文档](./README.zh-CN.md) · [Online IP + Behavior Audit](https://usenodera.com/en/claude-check) · [Live Community Risk Radar](https://usenodera.com/en/claude-radar)

---

## Why this exists

Paying Claude Pro / Max / Ultra developers frequently hit unexpected lockouts, 429 walls, or confusing `"organization has been disabled"` errors caused by local misconfigurations they don't realize are happening:

- A stale `ANTHROPIC_API_KEY` left in `.zshrc` or `.env` silently overriding OAuth and throwing fake ban errors
- A runaway agent / subagent retry loop hammering 429s or spinning 24/7 overnight like a cron bot
- Massive uncached input burn or >3M context bloat sessions chewing through the 7-day cap
- Overlapping Claude Desktop accounts, multiple `CLAUDE_CONFIG_DIR` profiles, or a local Magpie gateway auto-failing over between accounts on the same machine

`claude-ban-guard` audits your local metadata in ~2 seconds and gives you a clear **0–100 risk score** across 5 pillars with concrete, copyable fixes.

---

## Strict Privacy Contract

- **100% Python 3 standard library** — zero third-party packages, easy to read end-to-end in [`src/claude_ban_guard/cli.py`](./src/claude_ban_guard/cli.py).
- **Read-only, zero Anthropic traffic** — never calls `api.anthropic.com` or `claude.ai`.
- **Never reads secrets or content** — never reads prompts, chat transcripts, code diffs, cookies, API key values, or OAuth tokens.
- **Offline mode first-class** — pass `--local-only` (or `--no-upload`) to keep 100% of output inside your terminal. When upload is enabled, only anonymized numeric counters are sent to generate a shareable interactive web report.

---

## Quick Start

### Option 1 — Run via `uvx` (recommended)
```bash
# Offline local audit (zero network upload)
uvx claude-ban-guard --local-only

# Generate an interactive web report (What-If fix simulator)
uvx claude-ban-guard
```

### Option 2 — One-liner with built-in Python 3 (macOS / Linux / Windows)
```bash
# English, offline
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3 - --local-only

# English, with interactive web report
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3
```

### Option 3 — Magpie Gateway / Docker / Custom Directories
`claude-ban-guard` auto-discovers `~/.config/magpie`, `$XDG_CONFIG_HOME/magpie`, `/home/*/.config/magpie` (when run as root on Linux), and sibling Claude Code profiles. For Docker volumes or non-standard paths:
```bash
uvx claude-ban-guard --local-only --magpie-dir /path/to/magpie/data
```

### Option 4 — 24/7 Background Guardian or Claude Code Startup Hook
```bash
# Silent check every 2 hours (OS notification ONLY on HIGH / CRITICAL)
uvx claude-ban-guard --install-watch --local-only

# Check on Claude Code SessionStart (zero output when healthy)
uvx claude-ban-guard --install-hook --local-only

# Update installed guard script in place
python3 ~/.nodera-ban-guard/guard.py --update
```

---

## What It Checks (5 Pillars)

| Pillar | Signals Audited |
|---|---|
| **Identity & Multi-Account** | Multiple Claude Desktop accounts on one device ID, post-cap account switching (quota-hopping), multiple active `CLAUDE_CONFIG_DIR` CLI profiles, Magpie multi-account pools, failover account switches, shared gateway caller keys |
| **Sleep & Cadence** | 24/7 active hour spread, overnight 01:00–07:00 bursts, missing human sleep gap, metronomic cron-like call spacing (low inter-arrival CV) |
| **Usage Volume & Burn** | 5h & 24h session bursts, output token spikes, uncached input spikes, Opus concentration, >3M context-bloat sessions, 5h/7d quota wall hits |
| **Concurrency & Automation** | Peak parallel overlapping sessions, heavy 24h subagent fan-out |
| **Errors & Hygiene** | 429 rate-limit bursts, 30-min runaway retry clusters, 401/403 auth failures, safety/policy refusal streaks, stale `ANTHROPIC_API_KEY`, disabled telemetry, non-official base URL / relay overrides, cross-platform proxy/TUN detection |

---

## Use as an AI Agent Skill

This repository includes a standard [`SKILL.md`](./SKILL.md) compatible with Claude Code, Cursor, Codex, and Antigravity. Point your agent at this repo so it can run `--local-only --json` diagnostics before debugging 429s or auth errors.

---

## Companion Web Tools

- **Browser IP + Behavior Combined Audit**: [usenodera.com/en/claude-check](https://usenodera.com/en/claude-check) — pairs your local CLI behavior report with exit-IP cleanliness (datacenter/VPN/WebRTC/region checks) and an interactive What-If risk reduction simulator.
- **Live Community Risk Radar**: [usenodera.com/en/claude-radar](https://usenodera.com/en/claude-radar) — hourly anonymized community telemetry across recent diagnostics.

---

## License & Attribution

MIT License. Maintained by [NODERA](https://usenodera.com/en/claude-check).
