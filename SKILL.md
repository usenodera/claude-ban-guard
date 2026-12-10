---
name: claude-ban-guard
description: Run a read-only local account health, quota hygiene, and anomaly audit for Claude Desktop, Claude Code CLI (single or multi-profile), and Magpie gateways. Use when diagnosing unexpected 429 rate limits, stale ANTHROPIC_API_KEY auth failures ("organization has been disabled"), runaway subagent/retry loops, context bloat, or multi-account/gateway misconfigurations.
---

# claude-ban-guard

Read-only, stdlib-only Python diagnostic for Claude Desktop, Claude Code CLI, and Magpie local gateways.

## Privacy Guarantee
- **Read-only**, zero extra requests to Anthropic.
- **Never reads** chat/prompt text, code diffs, cookies, API key values, or OAuth tokens.
- Reads only local session timestamps, token counters, status codes, and config hygiene flags.

## Commands

### Local offline audit (nothing uploaded)
```bash
uvx claude-ban-guard --local-only --json
```
Or without `uvx`:
```bash
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli?lang=en" | python3 - --local-only --json
```

### Generate an interactive web report (What-If fix simulator + 30-day tracking)
```bash
uvx claude-ban-guard
```

### Audit a custom Magpie or Docker volume directory
```bash
uvx claude-ban-guard --local-only --magpie-dir /path/to/magpie-data
```

### Install 24/7 silent background guardian (alerts only on HIGH / CRITICAL)
```bash
uvx claude-ban-guard --install-watch --local-only
```

## Interpreting Results
- **Stale `ANTHROPIC_API_KEY`**: Often causes false `"organization has been disabled"` errors when overriding OAuth. Fix with `unset ANTHROPIC_API_KEY`.
- **Runaway retry loop / 429 burst**: Stop the failing script or agent loop immediately and let the rolling 5h quota window recover.
- **Context bloat (>3M input tokens) / high uncached input**: Run `/compact` or `/clear` and route routine edits to Sonnet.
- **Multi-profile / gateway failover**: Separate workloads onto dedicated official Console API keys for headless/cron/shared-team tasks.
- **Full IP + Behavior cross-check**: Open the generated report URL (or https://usenodera.com/en/claude-check) to inspect exit-IP cleanliness alongside local behavior signals.
