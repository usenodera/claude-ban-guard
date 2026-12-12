# claude-ban-guard

**Zero-dependency, read-only local account health, quota hygiene & anti-ban auditor for Claude Desktop, Claude Code CLI (including multi-profile setups), and Magpie gateways.**

<p align="left">
  <a href="https://github.com/usenodera/claude-ban-guard/stargazers"><img src="https://img.shields.io/github/stars/usenodera/claude-ban-guard?style=flat-square&logo=github&color=a4f6c3" alt="GitHub Stars" /></a>
  <a href="https://pypi.org/project/claude-ban-guard/"><img src="https://img.shields.io/pypi/v/claude-ban-guard?style=flat-square&logo=pypi&color=67e8f9" alt="PyPI" /></a>
  <a href="https://github.com/usenodera/claude-ban-guard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/usenodera/claude-ban-guard/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/python-3.9%2B%20stdlib%20only-34d399?style=flat-square" alt="Python 3.9+ stdlib only" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License" /></a>
</p>

[中文主页](./README.md) · [Online IP + Behavior Audit](https://usenodera.com/en/claude-check) · [Live Community Risk Radar](https://usenodera.com/en/claude-radar) · [Live SHA-256 Source Audit](https://usenodera.com/en/open-source)

> Found this useful? Please **⭐ Star** the repo so more Claude Code & Claude Desktop developers can catch hidden quota/ban landmines early.

![claude-ban-guard terminal audit demo](./docs/demo.svg)

---

## Why this exists

Paying Claude Pro / Max / Ultra developers frequently hit unexpected lockouts, 429 walls, or confusing `"organization has been disabled"` / `"oauth_org_not_allowed"` errors caused by local misconfigurations they don't realize are happening:

- **New-account cold-start overload**: Brand-new accounts (< 7 days old) immediately running 4+ parallel `bypassPermissions` sessions on flagship models
- **CLI profile quota-hopping**: Hitting a 5-hour 429 on `~/.claude` and immediately switching to another local `~/.claude-*` profile or Magpie failover account within 2 hours
- **Stale `ANTHROPIC_API_KEY` in shell / `.env`**: Silently overriding OAuth login and triggering fake ban errors
- **Proxy reset storms & 24/7 bot cadence**: Repeated `ECONNRESET` mid-session drops, runaway subagent retry loops, or 1–7am metronomic cron bursts

`claude-ban-guard` audits your local metadata in ~2 seconds and gives you a clear **0–100 risk score** across 5 pillars with concrete, copyable fixes.

---

## Strict Privacy Contract

- **100% Python 3 standard library (3.9+)** — zero third-party packages; audit the single file [`src/claude_ban_guard/cli.py`](./src/claude_ban_guard/cli.py) line by line.
- **Read-only, zero Anthropic traffic** — never calls `api.anthropic.com` or `claude.ai`.
- **Never reads secrets or content** — never reads prompts, chat transcripts, code diffs, emails, org names, cookies, API key values, or OAuth tokens (refusals count only the top-level `stop_reason == "refusal"` metadata enum; account age is reduced to integer days locally).
- **Offline mode first-class** — pass `--local-only` (or `--no-upload`) to keep 100% of output inside your terminal.

---

## Quick Start (macOS / Linux / Windows)

```bash
# Instant run via uvx (PyPI with OIDC attestations)
uvx claude-ban-guard --lang en --local-only

# Or install via pip
pip install claude-ban-guard && claude-ban-guard --lang en --local-only

# Or zero-install with system Python 3
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3 - --local-only

# With interactive web report (What-If fix simulator)
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3

# Custom Magpie / Docker volume path (scans usage.jsonl + rotated usage-*.jsonl)
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3 - --local-only --magpie-dir /path/to/magpie/data

# 24/7 silent background guardian (alerts ONLY on HIGH / CRITICAL)
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3 - --install-watch --local-only

# Update an existing local install in place
python3 ~/.nodera-ban-guard/guard.py --update
```

Or clone and run offline directly:
```bash
git clone https://github.com/usenodera/claude-ban-guard.git
cd claude-ban-guard
python3 src/claude_ban_guard/cli.py --lang en --local-only
```

---

## Quick Error Reference: True Ban vs. Expiry / Misconfiguration

| Local Error Pattern | Actual Cause | True T&S Ban? | What to Do |
|---|---|---|---|
| `This organization has been disabled` + `Reference: TS-...` | Trust & Safety disable | **Yes (CRITICAL)** | Run `env \| grep ANTHROPIC` to rule out a stale API key, then appeal |
| `oauth_org_not_allowed` / `Your organization has disabled Claude subscription access for Claude Code` | **Cancelled / expired plan** or org toggle | **Not always (often expiry)** | Check `claude.ai/settings/billing` first before assuming a ban |
| `OAuth token has been revoked` | Revoked session token | **High warning** | Run `/login`; if it repeats, stop automation & proxy rotation |
| `Login expired` / `OAuth token has expired` | Normal token expiry | **No** | Run `/login` — don't switch accounts |
| `Credit balance is too low` / `402` | Billing / extra-usage cap | **No** | Top up billing; don't hop accounts |
| `Third-party apps now draw from your extra usage` | Client/relay flagged as third-party | **Warning** | Switch back to the official client or use an API key |
| Repeated `Connection dropped (ECONNRESET)` | Unstable proxy / mid-session IP switch | **Warning** | Pin one static residential exit; disable auto-node switching |
| `429 rate_limit` / `5-hour limit` | Quota window hit | **No (hopping is risky)** | Wait for reset — never switch to another account immediately |

---

## License

MIT License · Maintained by [NODERA](https://usenodera.com/en/claude-check). Issues & PRs welcome for additional gateway/switcher paths!
