#!/usr/bin/env python3
"""NODERA Claude Desktop + Claude Code + Magpie Behavior Anti-Ban Audit (Open-Source, Read-Only)

Source : https://usenodera.com/api/diagnostics/behavior-cli
Privacy: Pure stdlib Python 3.9+. Zero extra requests to Anthropic.
         NEVER reads chat/prompt text, code diffs, cookies, API keys, or OAuth tokens.
         Reads ONLY local session timestamps, token counters, Desktop device/quota counts,
         Magpie gateway usage counters (~/.config/magpie/usage.jsonl), and error status codes
         from Claude Desktop, Claude Code (~/.claude + every ~/.claude-* profile), and Magpie.
         Relay env vars (ANTHROPIC_BASE_URL / *_TOKEN / *_API_KEY) are checked for PRESENCE only;
         settings.json base URLs are reduced to a 3-way host class, never sent raw.
         Uploads ONLY the anonymized numeric summary unless --no-upload is passed.
Update : python3 ~/.nodera-ban-guard/guard.py --update  (keeps config + install-id)
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import ipaddress
import json
import math
import os
import platform as _plat_mod
import re
import select
import shutil
import subprocess
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

SITE_BASE = "https://usenodera.com"
DEFAULT_LANG = "zh"
CLI_VERSION = "1.6.1"
GUARD_HOME = Path.home() / ".nodera-ban-guard"
LAUNCH_LABEL = "com.nodera.ban-guard"

# Short zh/en copy shared with the web report (src/lib/diagnostics/behavior-report.ts).
SHORT_COPY: dict[str, Any] = json.loads("{\"signals\":{\"desktop_multi_account_device\":{\"head\":[\"同机绑定 {accounts} 个号（{orgs} 个组织）\",\"{accounts} accounts on one device ({orgs} orgs)\"],\"act\":[\"一机一号，换号前先清缓存\",\"One account per device; clear cache first\"],\"label\":[\"同机多号\",\"Multi-account device\"]},\"quota_hopping_account_switch\":{\"head\":[\"额度顶满后同机切号 {hops} 次\",\"Switched accounts at quota cap ({hops}×)\"],\"act\":[\"停止接力换号，等额度自然冷却\",\"Stop hopping; wait for the window to reset\"],\"label\":[\"顶满切号\",\"Quota hopping\"]},\"magpie_multi_account_gateway\":{\"head\":[\"Magpie 网关挂载 {mgAccounts} 个号\",\"{mgAccounts} Claude accounts in Magpie\"],\"act\":[\"拆成一机一号，避免同 IP 池化\",\"Isolate 1 account per IP/machine\"],\"label\":[\"网关多号\",\"Gateway multi-acct\"]},\"magpie_failover_hopping\":{\"head\":[\"Magpie 限流后自动切号 {mgHops} 次\",\"Magpie auto-failover {mgHops}× on limit\"],\"act\":[\"关闭多号自动故障转移\",\"Disable multi-account failover\"],\"label\":[\"转发自动切号\",\"Gateway failover\"]},\"magpie_shared_relay\":{\"head\":[\"Magpie 转发被 {mgCallers} 个调用方共享\",\"{mgCallers} callers sharing Claude relay\"],\"act\":[\"停止多人/多端共用同一订阅号\",\"Stop sharing one subscription\"],\"label\":[\"多端共享转发\",\"Shared relay\"]},\"quota_wall_7d\":{\"head\":[\"周额度用到 {pct7d}%\",\"Weekly quota at {pct7d}%\"],\"act\":[\"常规任务切到 Sonnet\",\"Route routine work to Sonnet\"],\"label\":[\"周额度见顶\",\"Weekly cap\"]},\"quota_wall_5h_hit\":{\"head\":[\"5 小时额度用到 {pct5h}%\",\"5h quota at {pct5h}%\"],\"act\":[\"等窗口恢复，别重试别换号\",\"Wait for reset; no retries, no hopping\"],\"label\":[\"5h 额度顶满\",\"5h cap hit\"]},\"cron_cadence_detected\":{\"head\":[\"调用间隔像定时脚本\",\"Calls look like a cron job\"],\"act\":[\"定时任务改用 API Key\",\"Move scheduled jobs to an API key\"],\"label\":[\"定时脚本\",\"Cron cadence\"]},\"regular_interval_cadence\":{\"head\":[\"调用间隔过于规律\",\"Call spacing is too regular\"],\"act\":[\"关掉自动唤醒 / 轮询脚本\",\"Disable auto-resume / polling scripts\"],\"label\":[\"节奏过规律\",\"Too regular\"]},\"no_sleep_gap\":{\"head\":[\"24h 最长静默仅 {gap}h\",\"Longest quiet gap only {gap}h\"],\"act\":[\"每天留 6 小时以上静默\",\"Keep a 6h+ quiet window daily\"],\"label\":[\"没有睡眠窗口\",\"No sleep gap\"]},\"short_sleep_gap\":{\"head\":[\"24h 最长静默仅 {gap}h\",\"Longest quiet gap only {gap}h\"],\"act\":[\"减少凌晨无人值守任务\",\"Cut unattended overnight runs\"],\"label\":[\"静默偏短\",\"Short sleep gap\"]},\"cadence_24x7\":{\"head\":[\"24h 内 {hours} 个小时都在用\",\"Active {hours} of 24 hours\"],\"act\":[\"暂停夜间和后台任务\",\"Pause overnight & background jobs\"],\"label\":[\"全天在线\",\"24/7 pattern\"]},\"overnight_heavy\":{\"head\":[\"凌晨 1–7 点调用 {overnight} 次\",\"{overnight} runs between 1–7am\"],\"act\":[\"夜间任务改用 API Key\",\"Move night jobs to an API key\"],\"label\":[\"凌晨高频\",\"Overnight burst\"]},\"parallel_concurrency_high\":{\"head\":[\"峰值 {conc} 个会话并行\",\"{conc} sessions in parallel\"],\"act\":[\"并发控制在 1–2 个\",\"Keep to 1–2 parallel sessions\"],\"label\":[\"高并发\",\"High concurrency\"]},\"subagent_fanout_high\":{\"head\":[\"24h 扇出 {subagents} 个子代理\",\"{subagents} subagents in 24h\"],\"act\":[\"限制子代理数，常用 /compact\",\"Cap subagents; /compact often\"],\"label\":[\"子代理扇出\",\"Subagent fan-out\"]},\"runs_24h_high\":{\"head\":[\"24h 会话 {runs24} 次\",\"{runs24} sessions in 24h\"],\"act\":[\"放慢节奏，新号先养两周\",\"Slow down; warm new accounts 2 weeks\"],\"label\":[\"会话过多\",\"High volume\"]},\"runs_5h_high\":{\"head\":[\"5h 内会话 {runs5} 次\",\"{runs5} sessions in 5h\"],\"act\":[\"先暂停 1–2 小时\",\"Pause for 1–2 hours\"],\"label\":[\"短时突刺\",\"5h burst\"]},\"output_tokens_high\":{\"head\":[\"24h 输出 {out24} token\",\"{out24} output tokens in 24h\"],\"act\":[\"常规修改交给 Sonnet\",\"Use Sonnet for routine edits\"],\"label\":[\"输出量大\",\"Heavy output\"]},\"uncached_input_high\":{\"head\":[\"24h 未缓存输入 {uncached24} token\",\"{uncached24} uncached input tokens\"],\"act\":[\"复用会话，多用 /compact\",\"Reuse sessions; run /compact\"],\"label\":[\"未缓存输入高\",\"Uncached input\"]},\"context_bloat\":{\"head\":[\"{bloat} 个会话上下文超 3M\",\"{bloat} sessions over 3M context\"],\"act\":[\"定期 /compact 或 /clear\",\"Run /compact or /clear\"],\"label\":[\"上下文膨胀\",\"Context bloat\"]},\"opus_burst_high\":{\"head\":[\"24h Opus 调用 {opus} 次\",\"{opus} Opus sessions in 24h\"],\"act\":[\"日常任务切回 Sonnet\",\"Switch everyday work to Sonnet\"],\"label\":[\"Opus 集中\",\"Opus burst\"]},\"runaway_retry_loop\":{\"head\":[\"30 分钟内连续失败 {fail30} 次\",\"{fail30} failures within 30 min\"],\"act\":[\"立刻停掉报错的脚本 / Agent\",\"Kill the failing script / agent now\"],\"label\":[\"失控重试\",\"Retry loop\"]},\"safety_refusal_streak\":{\"head\":[\"24h 触发安全拦截 {refusals} 次\",\"{refusals} safety refusals in 24h\"],\"act\":[\"停发被拦提示词，别换措辞硬试\",\"Stop retrying flagged prompts\"],\"label\":[\"安全拦截\",\"Safety refusals\"]},\"rate_limit_burst\":{\"head\":[\"24h 撞 429 限流 {ratelimits} 次\",\"{ratelimits} rate-limit (429) hits\"],\"act\":[\"撞 429 立刻停手等恢复\",\"Back off right after a 429\"],\"label\":[\"频繁限流\",\"Rate limited\"]},\"repeated_auth_errors\":{\"head\":[\"24h 认证失败 {auth} 次\",\"{auth} auth failures (401/403)\"],\"act\":[\"先 unset ANTHROPIC_API_KEY\",\"Run unset ANTHROPIC_API_KEY first\"],\"label\":[\"认证失败\",\"Auth failures\"]},\"stale_api_key_env\":{\"head\":[\"环境里残留旧 API Key\",\"Stale API key in your shell\"],\"act\":[\"unset ANTHROPIC_API_KEY\",\"unset ANTHROPIC_API_KEY\"],\"label\":[\"残留旧 Key\",\"Stale API key\"]},\"telemetry_disabled_env\":{\"head\":[\"客户端遥测被关闭\",\"Client telemetry disabled\"],\"act\":[\"恢复默认遥测设置\",\"Restore default telemetry\"],\"label\":[\"遥测已关\",\"Telemetry off\"]},\"country_hop\":{\"head\":[\"出口国家发生跳变\",\"Exit country changed\"],\"act\":[\"固定一个出口国家\",\"Stick to one exit country\"],\"label\":[\"出口跳国\",\"Country hop\"]},\"ban\":{\"head\":[\"检测到封禁 / 停用报错\",\"Ban / disabled error detected\"],\"act\":[\"先排查旧 Key，再去官网申诉\",\"Rule out a stale key, then appeal\"],\"label\":[\"封禁报错\",\"Ban error\"]},\"multi_profile_cli\":{\"head\":[\"同机 {profiles} 个终端配置目录轮换使用\",\"{profiles} Claude Code profiles on one machine\"],\"act\":[\"固定一个主号，停用其余目录\",\"Keep one main profile; retire the rest\"],\"label\":[\"多配置目录\",\"Multi-profile\"]},\"oauth_token_revoked\":{\"head\":[\"24h 登录凭证被吊销 {revoked} 次\",\"OAuth token revoked {revoked}× in 24h\"],\"act\":[\"重新登录；反复吊销先停自动化\",\"Re-login; if it repeats, stop automation\"],\"label\":[\"登录被吊销\",\"Token revoked\"]},\"third_party_extra_usage\":{\"head\":[\"被识别为第三方客户端，改扣额外用量\",\"Flagged as third-party; billed to extra\"],\"act\":[\"换回官方客户端或改用 API Key\",\"Use the official client or an API key\"],\"label\":[\"第三方计费\",\"Third-party billing\"]},\"magpie_account_pressure\":{\"head\":[\"Magpie 撞 429 后立刻切号 {mgInstant} 次\",\"Magpie switched right after 429 ({mgInstant}×)\"],\"act\":[\"撞 429 后先冷却，别立刻换号\",\"Cool down after 429; don't switch at once\"],\"label\":[\"撞限流即切号\",\"Instant failover\"]},\"oauth_token_conflict\":{\"head\":[\"订阅登录与 API Key 同时设置\",\"OAuth token and API key both set\"],\"act\":[\"unset ANTHROPIC_API_KEY\",\"unset ANTHROPIC_API_KEY\"],\"label\":[\"登录方式冲突\",\"Auth conflict\"]},\"third_party_relay_base_url\":{\"head\":[\"Claude Code 走第三方中转地址\",\"Claude Code routed via a third-party relay\"],\"act\":[\"改回官方地址，勿用共享中转\",\"Point back to the official API\"],\"label\":[\"第三方中转\",\"Third-party relay\"]},\"local_gateway_base_url\":{\"head\":[\"Claude Code 经本机网关转发\",\"Claude Code routed via a local gateway\"],\"act\":[\"网关只挂一个号，不对外共享\",\"Keep the gateway single-account, private\"],\"label\":[\"本机网关\",\"Local gateway\"]},\"relay_env_override\":{\"head\":[\"终端环境变量改写了接口地址\",\"Shell env overrides the Claude endpoint\"],\"act\":[\"不用中转就删掉这两个变量\",\"Unset them unless you mean to relay\"],\"label\":[\"环境变量改路由\",\"Env override\"]},\"account_pool_proxy\":{\"head\":[\"本机装有订阅号池转发工具\",\"Account-pool relay tool installed\"],\"act\":[\"号池最易连坐，建议停用\",\"Pools chain-ban; retire it\"],\"label\":[\"号池转发\",\"Account pool\"]},\"config_switcher_detected\":{\"head\":[\"装有账号 / 接口切换工具\",\"Account / provider switcher installed\"],\"act\":[\"别在同一台机器上频繁切号\",\"Don't rotate accounts on one machine\"],\"label\":[\"切号工具\",\"Switcher\"]},\"billing_credit_low\":{\"head\":[\"余额 / 额外用量不足 {billing} 次（非封号）\",\"{billing} billing / credit errors (not a ban)\"],\"act\":[\"去账单页充值或开额外用量\",\"Top up or enable extra usage\"],\"label\":[\"余额不足\",\"Low credit\"]},\"oauth_session_expired\":{\"head\":[\"登录已过期（非封号）\",\"Login session expired (not a ban)\"],\"act\":[\"重新登录即可，别急着换号\",\"Log in again; don't switch accounts\"],\"label\":[\"登录过期\",\"Login expired\"]},\"new_account_heavy_burn\":{\"head\":[\"仅 {ageDays} 天的新号就拉满高强度调用\",\"Brand-new ({ageDays}d) account running heavy load\"],\"act\":[\"新号前 7 天并发≤1，先温和养号\",\"Warm up for 7d; keep concurrency ≤1\"],\"label\":[\"新号重烧\",\"New-acct heavy\"]},\"cli_quota_hopping\":{\"head\":[\"终端撞限流后立刻换目录接力 {cliHops} 次\",\"Switched CLI profile after 429 ({cliHops}×)\"],\"act\":[\"停止多目录接力，等 5h 窗口恢复\",\"Stop profile hopping; wait for reset\"],\"label\":[\"多目录接力\",\"CLI quota hop\"]},\"sub_access_disabled\":{\"head\":[\"订阅授权关闭或已到期（非必封号）\",\"Subscription access disabled or expired\"],\"act\":[\"先去账单页核对是否到期\",\"Check billing first; may be expiry\"],\"label\":[\"订阅权限关闭\",\"Sub access off\"]},\"proxy_drop_burst\":{\"head\":[\"24h 代理异常断连 {connDrops} 次\",\"{connDrops} proxy/network drops in 24h\"],\"act\":[\"固定单一节点，关闭自动切出口\",\"Pin one static exit; no auto-switch\"],\"label\":[\"代理断流\",\"Proxy drops\"]},\"unattended_bypass_env\":{\"head\":[\"开启了 bypassPermissions 自动执行\",\"Unattended bypassPermissions mode on\"],\"act\":[\"自动批量任务改用 API Key\",\"Move unattended loops to an API key\"],\"label\":[\"无人值守模式\",\"Unattended mode\"]}},\"aliases\":{\"quota_wall_7d_high\":\"quota_wall_7d\",\"quota_wall_7d_warn\":\"quota_wall_7d\",\"cadence_wide\":\"cadence_24x7\",\"overnight_active\":\"overnight_heavy\",\"parallel_concurrency_warn\":\"parallel_concurrency_high\",\"high_concurrency\":\"parallel_concurrency_high\",\"high_subagent_fanout\":\"subagent_fanout_high\",\"runs_24h_warn\":\"runs_24h_high\",\"runs_5h_warn\":\"runs_5h_high\",\"output_tokens_warn\":\"output_tokens_high\",\"uncached_input_warn\":\"uncached_input_high\",\"retry_failure_cluster\":\"runaway_retry_loop\",\"safety_refusal_hit\":\"safety_refusal_streak\",\"rate_limit_friction\":\"rate_limit_burst\",\"rate_limit_errors\":\"rate_limit_burst\",\"auth_errors\":\"repeated_auth_errors\",\"stale_anthropic_api_key\":\"stale_api_key_env\",\"cron_cadence\":\"cron_cadence_detected\",\"country_hop_detected\":\"country_hop\",\"multi_profile_cli_warn\":\"multi_profile_cli\",\"oauth_revoked\":\"oauth_token_revoked\",\"third_party_relay\":\"third_party_relay_base_url\",\"local_gateway\":\"local_gateway_base_url\",\"billing_error\":\"billing_credit_low\",\"oauth_expired\":\"oauth_session_expired\",\"new_account_heavy_burn_warn\":\"new_account_heavy_burn\",\"oauth_org_not_allowed\":\"sub_access_disabled\"},\"pillars\":[[\"identity_network\",\"同机多号\",\"Multi-account\"],[\"cadence_humanity\",\"作息节奏\",\"Sleep cadence\"],[\"volume_burn\",\"用量消耗\",\"Usage volume\"],[\"concurrency_automation\",\"并发扇出\",\"Concurrency\"],[\"friction_safety\",\"报错限流\",\"Errors & limits\"]],\"tiers\":{\"low\":{\"zh\":\"低风险\",\"en\":\"Low risk\",\"verdictZh\":\"状态健康\",\"verdictEn\":\"Looks healthy\"},\"medium\":{\"zh\":\"中风险\",\"en\":\"Medium risk\",\"verdictZh\":\"建议留意\",\"verdictEn\":\"Worth a look\"},\"high\":{\"zh\":\"高危\",\"en\":\"High risk\",\"verdictZh\":\"建议立刻处理\",\"verdictEn\":\"Fix this now\"},\"critical\":{\"zh\":\"极危\",\"en\":\"Critical\",\"verdictZh\":\"立刻停用自动化\",\"verdictEn\":\"Stop all automation now\"}}}")

LEVEL_RANK = {"OK": 0, "WARN": 1, "HIGH": 2, "CRITICAL": 3}
PILLARS = (
    "identity_network",
    "cadence_humanity",
    "volume_burn",
    "concurrency_automation",
    "friction_safety",
)

BAN_ERROR_PATTERNS = [
    (re.compile(r"organization has been disabled", re.I), "org_disabled"),
    (re.compile(r"reference:\s*ts-[0-9a-f-]{8,}", re.I), "ts_disabled"),
    (re.compile(r"account.{0,30}(disabled|suspended|banned|restricted|terminated)", re.I), "account_disabled"),
    (re.compile(r"\b403\b.{0,40}(forbidden|disabled|suspended|blocked)", re.I), "http_403_blocked"),
]
# Not bans: a revoked / expired login, an empty credit balance, an org/plan subscription-access toggle
# (oauth_org_not_allowed on expired/cancelled plans), or the third-party extra-usage notice.
SUB_ACCESS_DISABLED_RE = re.compile(
    r"(oauth_org_not_allowed|disabled claude subscription access|subscription access.{0,30}disabled)",
    re.I,
)
CONN_DROP_RE = re.compile(
    r"(econnreset|connection dropped|socket connection was closed|etimedout|econnrefused|tls.{0,20}handshake)",
    re.I,
)
THIRD_PARTY_RE = re.compile(r"third[- ]party (apps?|clients?|tools?).{0,40}extra usage", re.I)
BILLING_RE = re.compile(
    r"(credit balance is too low|insufficient (credit|balance|funds)|payment required|\b402\b|purchase (more )?credits|out of extra usage|extra usage (is )?(off|disabled|exhausted|limit)|billing[_ ]error)",
    re.I,
)
OAUTH_REVOKED_RE = re.compile(r"(oauth.{0,30}revoked|token (has been |was )?revoked|revoked.{0,20}(token|session))", re.I)
OAUTH_EXPIRED_RE = re.compile(r"(oauth.{0,30}expired|token (has )?expired|session (has )?expired|login (has )?expired)", re.I)
AUTH_ERROR_RE = re.compile(r"(api error:\s*40[13]\b|authentication_(error|failed)|failed to authenticate|not logged in|returned 40[13]\b)", re.I)
RATE_LIMIT_RE = re.compile(r"(429\b|rate[ _-]?limit|5-hour limit|usage limit|hit your .*limit|too many requests)", re.I)
SAFETY_REFUSAL_RE = re.compile(
    r"(usage policy|content filter|safety filter|policy violation|flagged for review|harmful content|acceptable use)",
    re.I,
)
DESKTOP_LOG_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+(.*)$")
DESKTOP_ERR_RE = re.compile(
    r"(429\b|rate[ _-]?limit|status[ :=]+40[13]\b|401 Unauthorized|403 Forbidden|returned 40[13]\b|organization has been disabled|account.{0,25}disabled)",
    re.I,
)
TUN_IFACE_RE = re.compile(r"^(tun\d*|utun\d*|tap\d+|meta|mihomo\w*|clash\w*|sing-?box\w*|sbox\w*|xray\w*|v2ray\w*|nekoray\w*|hiddify\w*|wintun\w*)$", re.I)
VPN_IFACE_RE = re.compile(r"^(wg\w*|tailscale\w*|nordlynx|proton\w*|ppp\d+|ipsec\w*|warp|cloudflarewarp)$", re.I)
OFFICIAL_API_HOSTS = ("anthropic.com", "claude.ai", "claude.com")
NOISE_ERR_KINDS = ("billing", "third_party", "expired", "sub_access_disabled")


def _classify_err(part: str) -> str:
    """Bucket ONE error string. Billing / expired / sub-access-disabled / third-party notices are never bans."""
    if not part:
        return ""
    if SUB_ACCESS_DISABLED_RE.search(part):
        return "sub_access_disabled"
    if THIRD_PARTY_RE.search(part):
        return "third_party"
    if BILLING_RE.search(part):
        return "billing"
    for pat, tag in BAN_ERROR_PATTERNS:
        if pat.search(part):
            return "ban:" + tag
    if OAUTH_REVOKED_RE.search(part):
        return "revoked"
    if OAUTH_EXPIRED_RE.search(part):
        return "expired"
    if CONN_DROP_RE.search(part):
        return "conn_drop"
    if SAFETY_REFUSAL_RE.search(part):
        return "safety"
    if RATE_LIMIT_RE.search(part):
        return "rate_limit"
    if AUTH_ERROR_RE.search(part):
        return "auth"
    return "other"


def _api_error_text(msg: Any) -> str:
    """Text of a client-generated API error banner (isApiErrorMessage entries only).

    Kept only when it reads like an API error, so prompts / chat text can never leak.
    """
    content = msg.get("content") if isinstance(msg, dict) else None
    txt = ""
    if isinstance(content, str):
        txt = content
    elif isinstance(content, list):
        for c in content[:2]:
            if isinstance(c, dict) and c.get("type") == "text" and isinstance(c.get("text"), str):
                txt = c["text"]
                break
    txt = txt.strip()[:200].replace("|", "/")
    if not txt:
        return ""
    if txt.lower().startswith("api error") or _classify_err(txt) not in ("", "other"):
        return txt
    return ""


def _platform_name() -> str:
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "win32":
        return "windows"
    return "unknown"


def _default_desktop_dir() -> str:
    if sys.platform == "darwin":
        return "~/Library/Application Support/Claude"
    if sys.platform == "win32":
        return os.path.join(os.environ.get("APPDATA") or "~", "Claude")
    return "~/.config/Claude"


def _default_desktop_log_dir() -> str:
    if sys.platform == "darwin":
        return "~/Library/Logs/Claude"
    if sys.platform == "win32":
        return os.path.join(os.environ.get("LOCALAPPDATA") or "~", "Claude", "Logs")
    return "~/.config/Claude/logs"


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError):
        return None


def _parse_ts(raw: Any) -> float | None:
    if isinstance(raw, (int, float)):
        val = float(raw)
        return val / 1000.0 if val > 1e11 else val
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return dt.datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def _local_tz() -> dt.tzinfo:
    return dt.datetime.now().astimezone().tzinfo or dt.timezone.utc


def _local_tz_name() -> str:
    tz = _local_tz()
    name = getattr(tz, "key", None) or dt.datetime.now().astimezone().tzname() or "UTC"
    return str(name)[:80]


def _default_claude_dir() -> Path:
    env_dir = (os.environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    return Path(os.path.expanduser(env_dir)) if env_dir else Path.home() / ".claude"


def _discover_claude_dirs(claude_dir: str | None, *, all_users: bool = True) -> list[Path]:
    """Explicit --claude-dir stays isolated; default auto-discovers every Claude Code profile."""
    if claude_dir is not None:
        return [Path(os.path.expanduser(claude_dir))] if claude_dir.strip() else []
    home = Path.home()
    cands: list[Path] = [_default_claude_dir(), home / ".claude"]
    cands += [Path(p) for p in sorted(glob.glob(str(home / ".claude-*")))]
    cands += [Path(p) for p in sorted(glob.glob(str(home / ".claude-profiles" / "*")))]
    if all_users and sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
        for pat in ("/home/*/.claude", "/home/*/.claude-*"):
            cands += [Path(p) for p in sorted(glob.glob(pat))]
    found: list[Path] = []
    seen: set[str] = set()
    for c in cands:
        # Magpie keeps per-account Claude homes under claude-accounts/ — counted by the Magpie loader.
        if "claude-accounts" in c.parts:
            continue
        try:
            key = str(c.resolve())
            ok = c.is_dir() and (c / "projects").is_dir()
        except OSError:
            continue
        if not ok or key in seen:
            continue
        seen.add(key)
        found.append(c)
    return found[:16]


def _profile_state_fresh(cdir: Path, since_epoch: float) -> bool:
    """Was this profile launched in the window? stat() only — the state file is never opened.

    Multi-account setups often symlink projects/ into one shared tree, so transcripts alone
    credit every session to the first profile; each profile still owns its .claude.json
    (the default ~/.claude keeps it at ~/.claude.json)."""
    home = Path.home()
    cands = [cdir / ".claude.json"]
    try:
        if cdir.resolve() == (home / ".claude").resolve():
            cands.insert(0, home / ".claude.json")
    except OSError:
        pass
    for c in cands:
        try:
            if os.stat(c).st_mtime >= since_epoch:
                return True
        except OSError:
            continue
    return False


def load_claude_code_tasks(claude_dir: str, since_epoch: float, profile_idx: int = 0) -> tuple[list[dict[str, Any]], bool]:
    base = Path(os.path.expanduser(claude_dir)) / "projects"
    if not base.exists():
        return [], False
    tasks: list[dict[str, Any]] = []
    for fp in glob.glob(str(base / "**" / "*.jsonl"), recursive=True):
        try:
            st = os.stat(fp)
        except OSError:
            continue
        if st.st_mtime < since_epoch:
            continue
        started: float | None = None
        finished: float | None = None
        model = ""
        msg_usage: dict[str, tuple[int, int, int, float, str]] = {}
        anon_idx = 0
        errors: list[str] = []
        rl_timestamps: list[float] = []
        conn_drop_hits = 0
        refusal_hits = 0
        sid = Path(fp).stem
        parent_name = Path(fp).parent.name
        is_subagent = parent_name == "subagents"
        try:
            with open(fp, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    ts = _parse_ts(ev.get("timestamp"))
                    if ts is not None:
                        if ts < since_epoch:
                            continue
                        started = ts if started is None else min(started, ts)
                        finished = ts if finished is None else max(finished, ts)
                    msg = ev.get("message") if isinstance(ev.get("message"), dict) else {}
                    ev_model = str(msg.get("model") or "")
                    if ev_model:
                        model = ev_model
                    # Metadata-only refusal detection: stop_reason is a top-level Anthropic API enum (never reads chat text).
                    stop_reason = str(msg.get("stop_reason") or ev.get("stop_reason") or "").strip().lower()
                    if stop_reason == "refusal":
                        refusal_hits += 1
                    usage = msg.get("usage") if isinstance(msg.get("usage"), dict) else ev.get("usage")
                    if isinstance(usage, dict):
                        u_in = int(usage.get("input_tokens") or 0)
                        u_cc = int(usage.get("cache_creation_input_tokens") or 0)
                        u_cr = int(usage.get("cache_read_input_tokens") or 0)
                        u_out = int(usage.get("output_tokens") or 0)
                        total_in = u_in + u_cc + u_cr
                        mkey = str(ev.get("requestId") or msg.get("id") or "")
                        if not mkey:
                            anon_idx += 1
                            mkey = f"anon-{anon_idx}"
                        req_ts = ts if ts is not None else st.st_mtime
                        prev = msg_usage.get(mkey)
                        if prev is None:
                            msg_usage[mkey] = (total_in, u_cr, u_out, req_ts, ev_model or model)
                        else:
                            msg_usage[mkey] = (
                                max(prev[0], total_in),
                                max(prev[1], u_cr),
                                max(prev[2], u_out),
                                prev[3],
                                ev_model or prev[4],
                            )
                    if ev.get("isApiErrorMessage") or ev.get("error"):
                        raw_err = ev.get("error")
                        err_txt = ""
                        if isinstance(raw_err, str):
                            err_txt = raw_err[:200].replace("|", "/")
                        elif isinstance(raw_err, dict):
                            err_txt = " ".join(
                                str(raw_err.get(k) or "") for k in ("formatted", "message", "type")
                            ).strip()[:200].replace("|", "/")
                        if ev.get("isApiErrorMessage"):
                            banner = _api_error_text(msg)
                            if banner:
                                err_txt = f"{err_txt} {banner}".strip()[:240]
                        if not err_txt and ev.get("isApiErrorMessage"):
                            err_txt = "api_error"
                        if err_txt:
                            ek = _classify_err(err_txt)
                            if ek == "rate_limit" and ts is not None:
                                rl_timestamps.append(ts)
                            elif ek == "conn_drop":
                                conn_drop_hits += 1
                            errors.append(err_txt)
        except OSError:
            continue
        ts_start = started if started is not None else st.st_mtime
        ts_end = finished if finished is not None else st.st_mtime
        if ts_end < since_epoch:
            continue
        inp = sum(v[0] for v in msg_usage.values())
        cached = sum(v[1] for v in msg_usage.values())
        out = sum(v[2] for v in msg_usage.values())
        req_events = [(v[3], v[4]) for v in msg_usage.values()]
        tasks.append({
            "id": sid,
            "profile_idx": profile_idx,
            "model": model,
            "started": ts_start,
            "finished": max(ts_start, ts_end),
            "status": "failed" if errors else "succeeded",
            "source": "claude-code:subagents" if is_subagent else "claude-code:cli",
            "is_subagent": is_subagent,
            "error": " | ".join(errors[:3]) if errors else "",
            "rl_timestamps": rl_timestamps,
            "conn_drop_hits": conn_drop_hits,
            "refusal_hits": refusal_hits,
            "req_events": req_events,
            "inp": inp,
            "cache_read": cached,
            "uncached": max(0, inp - cached),
            "out": out,
        })
    return tasks, True


def load_claude_desktop_data(desktop_dir: str, log_dir: str, since_epoch: float) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    d_base = Path(os.path.expanduser(desktop_dir))
    l_base = Path(os.path.expanduser(log_dir))
    present = d_base.exists() or l_base.exists()
    tasks: list[dict[str, Any]] = []
    account_ids: set[str] = set()
    org_ids: set[str] = set()
    quota_fh_peak: float | None = None
    quota_sd_peak: float | None = None
    quota_hop_events = 0
    log_err_count = 0
    tz = _local_tz()

    for folder, src_label in (
        ("claude-code-sessions", "desktop:code"),
        ("local-agent-mode-sessions", "desktop:cowork"),
    ):
        root = d_base / folder
        if not root.exists():
            continue
        for acct_dir in root.iterdir():
            if acct_dir.is_dir() and len(acct_dir.name) >= 8:
                account_ids.add(acct_dir.name)
                for org_dir in acct_dir.iterdir():
                    if org_dir.is_dir() and len(org_dir.name) >= 8:
                        org_ids.add(org_dir.name)
        for fp in glob.glob(str(root / "**" / "local_*.json"), recursive=True):
            try:
                st = os.stat(fp)
            except OSError:
                continue
            if st.st_mtime < since_epoch:
                continue
            doc = _read_json(Path(fp))
            if not isinstance(doc, dict):
                continue
            ts_start = _parse_ts(doc.get("createdAt")) or st.st_mtime
            ts_end = _parse_ts(doc.get("lastActivityAt")) or ts_start
            if ts_end < since_epoch:
                continue
            tasks.append({
                "id": str(doc.get("sessionId") or Path(fp).stem),
                "cli_session_id": str(doc.get("cliSessionId") or ""),
                "model": str(doc.get("model") or ""),
                "started": ts_start,
                "finished": max(ts_start, ts_end),
                "status": "succeeded",
                "source": src_label,
                "is_subagent": False,
                "error": "",
                "inp": 0,
                "uncached": 0,
                "out": 0,
            })

    adr = _read_json(d_base / "ant-device-registry.json")
    if isinstance(adr, dict):
        for k in adr.keys():
            if isinstance(k, str) and len(k) >= 8:
                account_ids.add(k)

    puh = _read_json(d_base / "plan-usage-history.json")
    if isinstance(puh, dict):
        samples = [s for s in (puh.get("samples") or []) if isinstance(s, dict)]
        samples.sort(key=lambda s: _parse_ts(s.get("t")) or 0.0)
        prev_org: str | None = None
        prev_ts: float | None = None
        prev_fh = 0.0
        for s in samples:
            org = str(s.get("org") or "")
            if org:
                org_ids.add(org)
            ts = _parse_ts(s.get("t"))
            u = s.get("u") if isinstance(s.get("u"), dict) else {}
            if ts is None:
                continue
            fh_val = float(u["fh"]) if isinstance(u.get("fh"), (int, float)) else None
            sd_val = float(u["sd"]) if isinstance(u.get("sd"), (int, float)) else None
            if org and prev_org and org != prev_org and prev_ts is not None:
                if (ts - prev_ts) <= 6 * 3600 and prev_fh >= 90.0:
                    quota_hop_events += 1
            if org:
                prev_org = org
                prev_ts = ts
                if fh_val is not None:
                    prev_fh = fh_val
            if ts < since_epoch or not u:
                continue
            if fh_val is not None:
                quota_fh_peak = fh_val if quota_fh_peak is None else max(quota_fh_peak, fh_val)
            if sd_val is not None:
                quota_sd_peak = sd_val if quota_sd_peak is None else max(quota_sd_peak, sd_val)

    for lname in ("main.log", "claude.ai-web.log"):
        lpath = l_base / lname
        if not lpath.exists():
            continue
        try:
            with open(lpath, encoding="utf-8", errors="ignore") as f:
                for idx, line in enumerate(f):
                    if not DESKTOP_ERR_RE.search(line):
                        continue
                    m = DESKTOP_LOG_TS_RE.match(line.strip())
                    if not m:
                        continue
                    try:
                        ts = dt.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=tz).timestamp()
                    except ValueError:
                        continue
                    if ts < since_epoch:
                        continue
                    log_err_count += 1
                    tasks.append({
                        "id": f"desktop-log-{idx}",
                        "model": "",
                        "started": ts,
                        "finished": ts + 1.0,
                        "status": "failed",
                        "source": f"desktop:{lname}",
                        "is_subagent": False,
                        "error": m.group(3)[:180],
                        "inp": 0,
                        "uncached": 0,
                        "out": 0,
                    })
        except OSError:
            continue

    return tasks, {
        "present": present,
        "distinctAccounts": min(100, len(account_ids)),
        "distinctOrgs": min(100, len(org_ids)),
        "quotaHopEvents": min(500, quota_hop_events),
        "quotaFhPeakPct": quota_fh_peak,
        "quotaSdPeakPct": quota_sd_peak,
        "logErrors": log_err_count,
    }


def _is_magpie_dir(d: Path) -> bool:
    try:
        if not d.is_dir():
            return False
        for marker in ("usage.jsonl", "claude-accounts", "providers.json", "settings.json"):
            if (d / marker).exists():
                return True
        if glob.glob(str(d / "usage-*.jsonl")):
            return True
    except OSError:
        return False
    return False


def _expand_magpie_root(root: Path, shallow_scan: bool = False) -> list[Path]:
    """Resolve a Magpie data dir from root or common Docker/compose layouts (e.g. /config/magpie)."""
    if _is_magpie_dir(root):
        return [root]
    hits: list[Path] = []
    # Official Magpie Docker image mounts -v <host>:/config and stores files under /config/magpie/.
    sub_rel = (
        ("magpie",),
        ("data",),
        ("config",),
        (".config", "magpie"),
        ("config", "magpie"),
        ("data", "magpie"),
        ("magpie-config",),
        ("magpie-config", "magpie"),
        ("magpie-data",),
        ("magpie-data", "magpie"),
        ("_data",),
        ("_data", "magpie"),
    )
    for parts in sub_rel:
        cand = root.joinpath(*parts)
        if _is_magpie_dir(cand):
            hits.append(cand)
    if hits or not shallow_scan:
        return hits
    try:
        if root.is_dir():
            for child in sorted(root.iterdir()):
                if not child.is_dir() or child.name.startswith("."):
                    continue
                if _is_magpie_dir(child):
                    hits.append(child)
                elif _is_magpie_dir(child / "magpie"):
                    hits.append(child / "magpie")
    except OSError:
        pass
    return hits


def _discover_docker_magpie_roots() -> list[Path]:
    """Read-only discovery of Magpie Docker mounts/volumes (never reads env vars or runs docker exec)."""
    if os.environ.get("CLAUDE_BAN_GUARD_NO_DOCKER"):
        return []
    roots: list[Path] = []
    if sys.platform.startswith("linux"):
        for pat in (
            "/var/lib/docker/volumes/*magpie*/_data",
            "/var/lib/docker/volumes/*magpie*/_data/magpie",
        ):
            for match in glob.glob(pat):
                roots.append(Path(match))
    docker_bin = shutil.which("docker")
    if docker_bin:
        try:
            ps = subprocess.run(
                [docker_bin, "ps", "--format", "{{.ID}}\t{{.Image}}\t{{.Names}}"],
                capture_output=True, text=True, timeout=2, check=False,
            )
            cids: list[str] = []
            if ps.returncode == 0:
                for line in ps.stdout.splitlines():
                    parts = line.split("\t")
                    if len(parts) >= 3 and "magpie" in (parts[1] + " " + parts[2]).lower():
                        cids.append(parts[0].strip())
            if cids:
                insp = subprocess.run(
                    [docker_bin, "inspect", "--format", "{{json .Mounts}}", *cids[:8]],
                    capture_output=True, text=True, timeout=2, check=False,
                )
                if insp.returncode == 0:
                    for line in insp.stdout.splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            mounts = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(mounts, list):
                            for m in mounts:
                                src = str((m or {}).get("Source") or "").strip()
                                if src:
                                    roots.append(Path(src))
                # Ephemeral Docker containers without host volume mounts (Linux root read-only overlay2 fallback)
                if sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
                    ov = subprocess.run(
                        [docker_bin, "inspect", "--format", "{{.GraphDriver.Data.MergedDir}}", *cids[:8]],
                        capture_output=True, text=True, timeout=2, check=False,
                    )
                    if ov.returncode == 0:
                        for line in ov.stdout.splitlines():
                            md = line.strip()
                            if md and os.path.isdir(md):
                                roots.append(Path(md) / "config" / "magpie")
                                roots.append(Path(md) / "root" / ".config" / "magpie")
        except (OSError, subprocess.SubprocessError):
            pass
    return roots


def _discover_magpie_dirs(magpie_dir: str | None) -> list[Path]:
    if magpie_dir is not None:
        if not magpie_dir.strip():
            return []
        p = Path(os.path.expanduser(magpie_dir))
        found_explicit: list[Path] = []
        seen_explicit: set[str] = set()
        for hit in _expand_magpie_root(p, shallow_scan=True):
            try:
                key = str(hit.resolve())
            except OSError:
                key = str(hit)
            if key not in seen_explicit:
                seen_explicit.add(key)
                found_explicit.append(hit)
        return found_explicit

    candidates: list[Path] = []
    xdg = os.environ.get("XDG_CONFIG_HOME") or ""
    if xdg and os.path.isabs(xdg):
        candidates.append(Path(xdg) / "magpie")
    candidates.append(Path.home() / ".config" / "magpie")
    if sys.platform == "win32":
        for env_key in ("APPDATA", "LOCALAPPDATA"):
            if os.environ.get(env_key):
                candidates.append(Path(os.environ[env_key]) / "magpie")
    exe = shutil.which("magpie")
    if exe:
        try:
            candidates.append(Path(exe).resolve().parent / "data")
        except OSError:
            pass
    if sys.platform.startswith("linux"):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            for home_cfg in glob.glob("/home/*/.config/magpie"):
                candidates.append(Path(home_cfg))
        for srv_dir in (
            "/config/magpie",
            "/config",
            "/opt/magpie/data",
            "/opt/magpie",
            "/var/lib/magpie",
            "/srv/magpie/data",
            "/srv/magpie",
            "/data/magpie",
            "/root/magpie/data",
            "/root/magpie",
        ):
            candidates.append(Path(srv_dir))
    candidates.extend(_discover_docker_magpie_roots())

    found: list[Path] = []
    seen: set[str] = set()
    for c in candidates:
        for hit in _expand_magpie_root(c, shallow_scan=False):
            try:
                key = str(hit.resolve())
            except OSError:
                key = str(hit)
            if key in seen:
                continue
            seen.add(key)
            found.append(hit)
    return found


def load_magpie_data(
    magpie_dir: str | None,
    since_epoch: float,
    now: float,
    existing_cli_ids: set[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    dirs = _discover_magpie_dirs(magpie_dir)
    if not dirs:
        return [], {
            "present": False,
            "distinctAccounts": 0,
            "distinctCallers": 0,
            "failoverHops": 0,
            "claudeCalls24h": 0,
            "claudeCalls7d": 0,
            "immediateSwitches": 0,
            "peakAccountRateLimits": 0,
        }

    saved_acct_dirs: set[str] = set()
    usage_accounts: set[str] = set()
    callers: set[str] = set()
    claude_recs: list[dict[str, Any]] = []
    since_24h = now - 86400.0
    calls_24h = 0

    for d in dirs:
        acct_root = d / "claude-accounts"
        try:
            if acct_root.is_dir():
                for sub in acct_root.iterdir():
                    if sub.is_dir() and not sub.name.startswith("."):
                        saved_acct_dirs.add(str(sub.resolve()))
        except OSError:
            pass

        log_files: list[Path] = []
        seen_logs: set[str] = set()
        for cand in [d / "usage.jsonl"] + [Path(p) for p in sorted(glob.glob(str(d / "usage-*.jsonl")))]:
            try:
                if not cand.is_file():
                    continue
                lkey = str(cand.resolve())
            except OSError:
                continue
            if lkey not in seen_logs:
                seen_logs.add(lkey)
                log_files.append(cand)
        for log_path in log_files:
            try:
                with open(log_path, encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if not line.strip():
                            continue
                        low = line.lower()
                        if not any(k in low for k in ("claude", "anthropic", "sonnet", "opus", "haiku", "fable")):
                            continue
                        try:
                            rec = json.loads(line)
                        except ValueError:
                            continue
                        if not isinstance(rec, dict) or rec.get("rejected") is True:
                            continue
                        ts = _parse_ts(rec.get("t"))
                        if ts is None or ts < since_epoch:
                            continue
                        prov = str(rec.get("provider") or "").strip().lower()
                        host_raw = str(rec.get("host") or "").strip()
                        host = host_raw.lower()
                        model_raw = " ".join(str(rec.get(k) or "") for k in ("model", "served", "req")).lower()
                        endpoint = str(rec.get("endpoint") or "").strip().lower()
                        is_claude = (
                            "claude" in prov
                            or "anthropic" in prov
                            or "anthropic.com" in host
                            or "claude.ai" in host
                            or "claude.com" in host
                            or "claude" in model_raw
                            or (endpoint.startswith("/v1/messages") and any(fam in model_raw for fam in ("sonnet", "opus", "haiku", "fable")))
                        )
                        if not is_claude:
                            continue
                        acct = str(rec.get("providerAccount") or "").strip()
                        if not acct and " as " in host_raw:
                            acct = host_raw.split(" as ", 1)[1].strip()
                        if acct:
                            usage_accounts.add(acct)
                        caller = str(rec.get("callerKeyId") or rec.get("callerKeyName") or "").strip()
                        if caller:
                            callers.add(caller)
                        if ts >= since_24h:
                            calls_24h += 1
                        status_code = int(rec.get("status") or 0)
                        err_type = str(rec.get("err_type") or "").strip()
                        err_msg = str(rec.get("err") or "").strip()
                        err_str = ""
                        if status_code >= 400 or err_msg or err_type:
                            parts = [p for p in (f"returned {status_code}" if status_code >= 400 else "", err_type, err_msg) if p]
                            err_str = " ".join(parts)[:200]
                        claude_recs.append({
                            "ts": ts,
                            "dur": max(0.1, float(rec.get("ms") or 0) / 1000.0),
                            "acct": acct,
                            "caller": caller,
                            "agent": str(rec.get("agent") or "").strip(),
                            "model": str(rec.get("served") or rec.get("model") or "").strip(),
                            "session": str(rec.get("session") or rec.get("native_session") or "").strip(),
                            "subagent": str(rec.get("subagent") or "").strip(),
                            "route_id": str(rec.get("route_id") or "").strip(),
                            "handed_on": bool(rec.get("handed_on")),
                            "status": status_code,
                            "err": err_str,
                            "inp": int(rec.get("in") or 0),
                            "cache_read": int(rec.get("cache_read") or 0),
                            "cache_write": int(rec.get("cache_write") or 0),
                            "out": int(rec.get("out") or 0),
                        })
            except OSError:
                continue

    claude_recs.sort(key=lambda r: r["ts"])

    # Detect failover / quota-hopping across Claude accounts on the same gateway
    failover_hops = 0
    immediate_switches = 0
    acct_rl_24h: dict[str, int] = {}
    failover_routes: set[str] = set()
    last_limit_ts: dict[str, float] = {}
    prev_acct = ""
    for r in claude_recs:
        r["kind"] = _classify_err(r["err"])
        is_rl = r["status"] == 429 or r["kind"] == "rate_limit"
        rid = r["route_id"]
        if is_rl and r["acct"] and r["ts"] >= since_24h:
            acct_rl_24h[r["acct"]] = acct_rl_24h.get(r["acct"], 0) + 1
        if r["handed_on"] and is_rl:
            key = rid or f"t:{int(r['ts'])}"
            if key not in failover_routes:
                failover_routes.add(key)
                failover_hops += 1
            if r["acct"]:
                last_limit_ts[r["acct"]] = r["ts"]
        elif is_rl and r["acct"]:
            last_limit_ts[r["acct"]] = r["ts"]
        acct = r["acct"]
        if acct and prev_acct and acct != prev_acct:
            lim_t = last_limit_ts.get(prev_acct)
            if lim_t is not None and (r["ts"] - lim_t) <= 6 * 3600:
                if not rid or rid not in failover_routes:
                    failover_hops += 1
                    if rid:
                        failover_routes.add(rid)
                # Per-account pressure: a 429 followed by a switch within 2 minutes is pool rotation, not a human.
                if (r["ts"] - lim_t) <= 120:
                    immediate_switches += 1
                del last_limit_ts[prev_acct]
        if acct:
            prev_acct = acct

    # Group individual gateway requests into session-level tasks (matching Claude Code granularity)
    grouped: dict[str, dict[str, Any]] = {}
    anon_buckets: dict[tuple[str, str, str], tuple[str, float]] = {}
    anon_seq = 0
    for r in claude_recs:
        sess = r["session"]
        sub = r["subagent"]
        if sess and not sub and sess in existing_cli_ids:
            continue
        if sess:
            gkey = f"sess:{sess}:{sub}"
            sid = f"{sess}:{sub}" if sub else sess
        else:
            akey = (r["acct"], r["caller"], r["agent"])
            prev = anon_buckets.get(akey)
            if prev is not None and (r["ts"] - prev[1]) <= 300.0:
                gkey = prev[0]
            else:
                anon_seq += 1
                gkey = f"anon:{anon_seq}"
            anon_buckets[akey] = (gkey, r["ts"] + r["dur"])
            sid = f"magpie-{gkey}"

        g = grouped.get(gkey)
        total_in = r["inp"] + r["cache_write"] + r["cache_read"]
        uncached = r["inp"] + r["cache_write"]
        kind = r["kind"]
        is_rl = kind == "rate_limit"
        is_auth = kind == "auth"
        is_fail = bool(r["err"]) and kind not in NOISE_ERR_KINDS
        if g is None:
            grouped[gkey] = {
                "id": sid,
                "model": r["model"],
                "started": r["ts"],
                "finished": r["ts"] + r["dur"],
                "status": "failed" if is_fail else "succeeded",
                "source": "magpie:subagent" if sub else "magpie:gateway",
                "is_subagent": bool(sub),
                "errors": [r["err"]] if r["err"] else [],
                "fail_timestamps": [r["ts"]] if is_fail else [],
                "rate_limit_hits": 1 if is_rl else 0,
                "auth_error_hits": 1 if is_auth else 0,
                "req_events": [(r["ts"], r["model"])],
                "inp": total_in,
                "cache_read": r["cache_read"],
                "uncached": uncached,
                "out": r["out"],
            }
        else:
            g["started"] = min(g["started"], r["ts"])
            g["finished"] = max(g["finished"], r["ts"] + r["dur"])
            if r["model"]:
                if "opus" in r["model"].lower() or "fable" in r["model"].lower() or ("opus" not in g["model"].lower() and "fable" not in g["model"].lower()):
                    g["model"] = r["model"]
            g["req_events"].append((r["ts"], r["model"]))
            g["inp"] += total_in
            g["cache_read"] += r["cache_read"]
            g["uncached"] += uncached
            g["out"] += r["out"]
            if is_fail:
                g["status"] = "failed"
                g["fail_timestamps"].append(r["ts"])
                if r["err"] and len(g["errors"]) < 4 and r["err"] not in g["errors"]:
                    g["errors"].append(r["err"])
            if is_rl:
                g["rate_limit_hits"] += 1
            if is_auth:
                g["auth_error_hits"] += 1

    tasks: list[dict[str, Any]] = []
    for g in grouped.values():
        tasks.append({
            "id": g["id"],
            "model": g["model"],
            "started": g["started"],
            "finished": max(g["started"], g["finished"]),
            "status": g["status"],
            "source": g["source"],
            "is_subagent": g["is_subagent"],
            "error": " | ".join(g["errors"][:3]),
            "fail_timestamps": g["fail_timestamps"],
            "rate_limit_hits": g["rate_limit_hits"],
            "auth_error_hits": g["auth_error_hits"],
            "req_events": g["req_events"],
            "inp": g["inp"],
            "cache_read": g["cache_read"],
            "uncached": g["uncached"],
            "out": g["out"],
        })

    return tasks, {
        "present": True,
        # Clamped to the server schema caps so a huge relay never fails upload validation.
        "distinctAccounts": min(100, max(len(usage_accounts), len(saved_acct_dirs))),
        "distinctCallers": min(1000, len(callers)),
        "failoverHops": min(500, failover_hops),
        "claudeCalls24h": min(1_000_000, calls_24h),
        "claudeCalls7d": min(5_000_000, len(claude_recs)),
        "immediateSwitches": min(5000, immediate_switches),
        "peakAccountRateLimits": min(100_000, max(acct_rl_24h.values()) if acct_rl_24h else 0),
    }


def _peak_concurrency(tasks: list[dict[str, Any]], now: float, w_start: float) -> int:
    events: list[tuple[float, int]] = []
    for t in tasks:
        s = float(t["started"])
        e = float(t["finished"])
        if e < w_start or s > now:
            continue
        s = max(s, w_start)
        e = min(max(e, s), now)
        events.append((s, 1))
        events.append((e, -1))
    events.sort(key=lambda x: (x[0], x[1]))
    cur = peak = 0
    for _, d in events:
        cur += d
        if cur > peak:
            peak = cur
    return peak


def _model_family(name: str) -> str:
    low = (name or "").lower()
    if "opus" in low or "fable" in low:
        return "opus"
    if "sonnet" in low:
        return "sonnet"
    if "haiku" in low:
        return "haiku"
    return "other"


def _coarse_os_version() -> str:
    try:
        if sys.platform == "darwin":
            v = _plat_mod.mac_ver()[0]
            major = v.split(".")[0] if v else ""
            return f"macOS-{major}" if major else "macOS"
        if sys.platform.startswith("linux"):
            rel = _plat_mod.release()
            major = rel.split(".")[0] if rel else ""
            return f"Linux-{major}" if major else "Linux"
        if sys.platform == "win32":
            ver = _plat_mod.release()
            return f"Win-{ver}"[:24] if ver else "Windows"
    except Exception:
        pass
    return _platform_name()


def _collect_account_meta(claude_dirs: list[Path], now: float) -> tuple[dict[str, Any], str]:
    """Read ONLY non-PII numeric/enum metadata from local Claude state & settings.

    Never touches emails, tokens, org names, or chat text; skips unreadable (e.g. 000) files cleanly.
    """
    home = Path.home()
    acct_ages: list[int] = []
    sub_ages: list[int] = []
    billing_type: str | None = None
    has_extra_usage: bool | None = None
    bypass_perms = False
    effort_level: str | None = None
    total_startups = 0
    cc_version = ""
    valid_billing = {"stripe_subscription", "apple", "google", "enterprise"}
    valid_efforts = {"low", "medium", "high", "xhigh", "max"}
    effort_rank = {"low": 1, "medium": 2, "high": 3, "xhigh": 4, "max": 5}
    seen_state: set[str] = set()

    for cdir in claude_dirs:
        state_cands = [cdir / ".claude.json"]
        try:
            if cdir.resolve() == (home / ".claude").resolve():
                state_cands.insert(0, home / ".claude.json")
        except OSError:
            pass
        for sf in state_cands:
            try:
                key = str(sf.resolve())
            except OSError:
                continue
            if key in seen_state:
                continue
            seen_state.add(key)
            data = _read_json(sf)
            if not isinstance(data, dict):
                continue
            ns = data.get("numStartups")
            if isinstance(ns, int) and ns > 0:
                total_startups = min(1_000_000, total_startups + ns)
            rel = data.get("lastReleaseNotesSeen")
            if isinstance(rel, str) and re.match(r"^\d+\.\d+(?:\.\d+)?$", rel.strip()):
                cc_version = rel.strip()[:24]
            acct = data.get("oauthAccount")
            if isinstance(acct, dict):
                ats = _parse_ts(acct.get("accountCreatedAt"))
                if ats is not None and ats <= now:
                    acct_ages.append(max(0, min(3650, int((now - ats) // 86400))))
                sts = _parse_ts(acct.get("subscriptionCreatedAt"))
                if sts is not None and sts <= now:
                    sub_ages.append(max(0, min(3650, int((now - sts) // 86400))))
                bt = str(acct.get("billingType") or "").strip().lower()
                if bt:
                    billing_type = bt if bt in valid_billing else (billing_type or "other")
                if isinstance(acct.get("hasExtraUsageEnabled"), bool):
                    has_extra_usage = bool(has_extra_usage or acct["hasExtraUsageEnabled"])
            del data

        for sname in ("settings.json", "settings.local.json"):
            sdata = _read_json(cdir / sname)
            if not isinstance(sdata, dict):
                continue
            perms = sdata.get("permissions")
            if isinstance(perms, dict) and str(perms.get("defaultMode") or "") == "bypassPermissions":
                bypass_perms = True
            if sdata.get("skipDangerousModePermissionPrompt") is True:
                bypass_perms = True
            eff = str(sdata.get("effortLevel") or "").strip().lower()
            if eff in valid_efforts:
                if effort_level is None or effort_rank[eff] > effort_rank[effort_level]:
                    effort_level = eff
            del sdata

    return {
        "accountAgeDays": min(acct_ages) if acct_ages else None,
        "subscriptionAgeDays": min(sub_ages) if sub_ages else None,
        "billingType": billing_type,
        "hasExtraUsage": has_extra_usage,
        "bypassPermissions": bypass_perms,
        "effortLevel": effort_level,
        "totalStartups": total_startups,
    }, cc_version


def _age_bucket_from_days(days: int | None) -> str | None:
    if days is None or days < 0:
        return None
    if days < 7:
        return "lt_7d"
    if days < 14:
        return "7_14d"
    if days < 30:
        return "14_30d"
    return "gt_30d"


def _detect_cli_quota_hops(tasks: list[dict[str, Any]], w_start: float) -> int:
    """Count CLI multi-profile rate-limit -> switch-to-another-profile hops within 2h."""
    rl_events: list[tuple[float, int]] = []
    starts_by_prof: dict[int, list[float]] = {}
    for t in tasks:
        pidx = t.get("profile_idx")
        if not isinstance(pidx, int):
            continue
        s = float(t["started"])
        if s >= w_start:
            starts_by_prof.setdefault(pidx, []).append(s)
        for rts in (t.get("rl_timestamps") or []):
            if float(rts) >= w_start:
                rl_events.append((float(rts), pidx))
    if not rl_events or len(starts_by_prof) < 2:
        return 0
    for lst in starts_by_prof.values():
        lst.sort()
    rl_events.sort()
    hops = 0
    last_hop_ts = -1e9
    for rts, src_p in rl_events:
        if rts - last_hop_ts < 1800.0:
            continue
        switched = False
        for dst_p, dst_starts in starts_by_prof.items():
            if dst_p == src_p:
                continue
            for ds in dst_starts:
                if rts < ds <= rts + 7200.0:
                    switched = True
                    break
            if switched:
                break
        if switched:
            hops += 1
            last_hop_ts = rts
    return min(500, hops)


def _window_metrics(tasks: list[dict[str, Any]], now: float, window_s: float) -> dict[str, Any]:
    w_start = now - window_s
    tz = _local_tz()
    sub = [t for t in tasks if float(t["started"]) >= w_start]
    starts = sorted(float(t["started"]) for t in sub)
    active_hours: set[int] = set()
    active_days: set[str] = set()
    overnight = opus = subagent = auto = bloat = rl = auth = safety = failed = 0
    billing = revoked = expired = third_party = conn_drops = sub_access_disabled = 0
    inp_tot = uncached_tot = out_tot = cache_read_tot = 0
    api_requests = 0
    hourly_hist = [0] * 24
    hourly_buckets: dict[str, int] = {}
    model_mix = {"opus": 0, "sonnet": 0, "haiku": 0, "other": 0}
    ban_hits: list[tuple[str, str]] = []
    fail_ts: list[float] = []

    for t in sub:
        inp_tot += int(t["inp"])
        uncached_tot += int(t["uncached"])
        out_tot += int(t["out"])
        cache_read_tot += int(t.get("cache_read") or max(0, int(t["inp"]) - int(t["uncached"])))
        m_low = str(t["model"]).lower()
        if "opus" in m_low or "fable" in m_low:
            opus += 1
        if t.get("is_subagent"):
            subagent += 1
            auto += 1
        if int(t["inp"]) >= 3_000_000:
            bloat += 1
        safety += int(t.get("refusal_hits") or 0)
        req_evs = t.get("req_events")
        if isinstance(req_evs, list) and req_evs:
            for r_ts, r_mod in req_evs:
                if float(r_ts) < w_start:
                    continue
                api_requests += 1
                rdt = dt.datetime.fromtimestamp(float(r_ts), tz=tz)
                hourly_hist[rdt.hour] += 1
                hk = rdt.strftime("%Y-%m-%d %H")
                hourly_buckets[hk] = hourly_buckets.get(hk, 0) + 1
                active_days.add(rdt.strftime("%Y-%m-%d"))
                model_mix[_model_family(str(r_mod or t.get("model") or ""))] += 1
        else:
            api_requests += 1
            sdt = dt.datetime.fromtimestamp(float(t["started"]), tz=tz)
            hourly_hist[sdt.hour] += 1
            hk = sdt.strftime("%Y-%m-%d %H")
            hourly_buckets[hk] = hourly_buckets.get(hk, 0) + 1
            active_days.add(sdt.strftime("%Y-%m-%d"))
            model_mix[_model_family(str(t.get("model") or ""))] += 1

        err = str(t.get("error") or "")
        kinds = [k for k in (_classify_err(x.strip()) for x in err.split(" | ")) if k] if err else []
        # A run whose only errors are billing / expired-login / sub-access-disabled / third-party notices is not a failed run.
        real_fail = t["status"] == "failed" and (not kinds or any(k not in NOISE_ERR_KINDS for k in kinds))
        if real_fail:
            failed += 1
            fts = t.get("fail_timestamps")
            if isinstance(fts, list) and fts:
                fail_ts.extend(float(x) for x in fts if float(x) >= w_start)
            else:
                fail_ts.append(float(t["started"]))
        h = dt.datetime.fromtimestamp(float(t["started"]), tz=tz).hour
        active_hours.add(h)
        if 1 <= h < 7:
            overnight += 1
        if kinds:
            if "rate_limit" in kinds:
                rl += int(t.get("rate_limit_hits") or 1)
            if "auth" in kinds:
                auth += int(t.get("auth_error_hits") or 1)
            if "safety" in kinds:
                safety += 1
            if "conn_drop" in kinds:
                conn_drops += max(1, int(t.get("conn_drop_hits") or 1))
            if "sub_access_disabled" in kinds:
                sub_access_disabled += 1
            billing += 1 if "billing" in kinds else 0
            revoked += 1 if "revoked" in kinds else 0
            expired += 1 if "expired" in kinds else 0
            third_party += 1 if "third_party" in kinds else 0
            ban_tag = next((k[4:] for k in kinds if k.startswith("ban:")), "")
            if ban_tag:
                ban_hits.append((ban_tag, err[:160]))

    # Longest quiet gap
    if not starts:
        max_gap_h = round(window_s / 3600.0, 2)
        cv = None
    else:
        bounds = [w_start] + starts + [now]
        max_gap_h = round(max(bounds[i + 1] - bounds[i] for i in range(len(bounds) - 1)) / 3600.0, 2)
        gaps = [starts[i + 1] - starts[i] for i in range(len(starts) - 1) if (starts[i + 1] - starts[i]) >= 10.0]
        cv = None
        if len(gaps) >= 6:
            mean_g = sum(gaps) / len(gaps)
            if mean_g > 0:
                var = sum((g - mean_g) ** 2 for g in gaps) / len(gaps)
                cv = round(math.sqrt(var) / mean_g, 3)

    fail_ts.sort()
    fail_30m = 0
    left = 0
    for right, ts in enumerate(fail_ts):
        while ts - fail_ts[left] > 1800.0:
            left += 1
        fail_30m = max(fail_30m, right - left + 1)

    return {
        "runs": len(sub),
        "failed": failed,
        "opusRuns": opus,
        "automatedRuns": auto,
        "subagentRuns": subagent,
        "activeHours": len(active_hours),
        "activeDays": min(7, len(active_days)),
        "overnightRuns": overnight,
        "maxIdleGapHours": max_gap_h,
        "interArrivalCv": cv,
        "peakConcurrency": _peak_concurrency(tasks, now, w_start),
        "uncachedInputTokens": uncached_tot,
        "outputTokens": out_tot,
        "cacheReadTokens": cache_read_tot,
        "apiRequests": min(5_000_000, api_requests),
        "peakHourlyRequests": min(200_000, max(hourly_buckets.values()) if hourly_buckets else 0),
        "hourlyHistogram": [min(100_000, x) for x in hourly_hist],
        "modelMix": {k: min(500_000, v) for k, v in model_mix.items()},
        "contextBloatRuns": bloat,
        "rateLimitHits": rl,
        "failureBurst30m": fail_30m,
        "safetyRefusals": safety,
        "authErrors": auth,
        "billingErrors": billing,
        "oauthRevoked": revoked,
        "oauthExpired": expired,
        "thirdPartyExtraUsage": third_party,
        "connDrops": min(10_000, conn_drops),
        "subAccessDisabled": min(10_000, sub_access_disabled),
        "cliQuotaHops": _detect_cli_quota_hops(tasks, w_start),
        "banHits": ban_hits,
    }


def _grade(score: int) -> str:
    if score <= 15:
        return "S"
    if score <= 30:
        return "A"
    if score <= 50:
        return "B"
    if score <= 75:
        return "C"
    return "D"


def _linux_tunnel_ifaces(sys_net: str = "/sys/class/net") -> tuple[bool, bool]:
    """(tun_active, vpn_active) from interface names that are administratively UP."""
    tun = vpn = False
    try:
        names = sorted(os.listdir(sys_net))
    except OSError:
        return False, False
    for name in names:
        is_tun = bool(TUN_IFACE_RE.match(name))
        is_vpn = bool(VPN_IFACE_RE.match(name))
        if not (is_tun or is_vpn):
            continue
        up = False
        try:
            flags = Path(sys_net, name, "flags").read_text(encoding="utf-8", errors="ignore").strip()
            up = bool(int(flags, 16) & 0x1)
        except (OSError, ValueError):
            try:
                up = Path(sys_net, name, "operstate").read_text(encoding="utf-8", errors="ignore").strip() in ("up", "unknown")
            except OSError:
                up = False
        if up:
            tun = tun or is_tun
            vpn = vpn or is_vpn
    return tun, vpn


def _windows_proxy_and_tunnels() -> tuple[bool, bool, bool]:
    """(system_proxy, tun_active, vpn_active) via HKCU Internet Settings + netsh."""
    sys_proxy = tun = vpn = False
    try:
        import winreg  # type: ignore[import-not-found]

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            try:
                sys_proxy = int(winreg.QueryValueEx(k, "ProxyEnable")[0] or 0) == 1
            except OSError:
                pass
            try:
                sys_proxy = sys_proxy or bool(str(winreg.QueryValueEx(k, "AutoConfigURL")[0] or "").strip())
            except OSError:
                pass
    except Exception:
        pass
    try:
        out = subprocess.check_output(["netsh", "interface", "show", "interface"], stderr=subprocess.DEVNULL, timeout=4).decode("utf-8", "ignore")
        for line in out.splitlines():
            connected = bool(re.search(r"\bConnected\b", line)) or ("已连接" in line and "断开" not in line)
            if not connected:
                continue
            name = line.split()[-1] if line.split() else ""
            low = line.lower()
            if TUN_IFACE_RE.match(name) or re.search(r"\b(meta|mihomo|clash|sing-?box|wintun|v2ray|xray)\b", low):
                tun = True
            if VPN_IFACE_RE.match(name) or re.search(r"\b(wireguard|tailscale|openvpn|nordlynx|protonvpn|warp)\b", low):
                vpn = True
    except Exception:
        pass
    return sys_proxy, tun, vpn


def _detect_network_context(sys_net: str = "/sys/class/net", plat: str | None = None) -> dict[str, bool]:
    plat = plat or sys.platform
    proxy_env = any(bool(os.environ.get(k)) for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"))
    mac_sys_proxy = win_sys_proxy = tun_active = vpn_active = False
    if plat == "darwin":
        try:
            out = subprocess.check_output(["scutil", "--proxy"], stderr=subprocess.DEVNULL, timeout=3).decode("utf-8", "ignore")
            mac_sys_proxy = bool(re.search(r"(HTTPSEnable|HTTPEnable|SOCKSEnable|ProxyAutoConfigEnable)\s*:\s*1", out))
        except Exception:
            pass
        try:
            out = subprocess.check_output(["ifconfig"], stderr=subprocess.DEVNULL, timeout=3).decode("utf-8", "ignore")
            tun_active = bool(re.search(r"utun\d+:[\s\S]{0,400}?inet\s+(198\.1[89]\.|172\.|10\.)", out))
        except Exception:
            pass
    elif plat.startswith("linux"):
        tun_active, vpn_active = _linux_tunnel_ifaces(sys_net)
    elif plat == "win32":
        win_sys_proxy, tun_active, vpn_active = _windows_proxy_and_tunnels()
    return {
        "proxyEnvActive": proxy_env,
        "macSystemProxyActive": mac_sys_proxy,
        "tunActive": tun_active,
        "winSystemProxyActive": win_sys_proxy,
        "vpnIfaceActive": vpn_active,
    }


def _classify_base_url(raw: str) -> str:
    """official | local_gateway | third_party_relay | none — the URL itself never leaves this function."""
    s = (raw or "").strip()
    if not s:
        return "none"
    if "://" not in s:
        s = "http://" + s
    try:
        host = (urllib.parse.urlsplit(s).hostname or "").lower().strip(".")
    except ValueError:
        return "third_party_relay"
    if not host:
        return "third_party_relay"
    if any(host == h or host.endswith("." + h) for h in OFFICIAL_API_HOSTS):
        return "official"
    if host in ("localhost", "host.docker.internal", "gateway.docker.internal") or host.endswith((".localhost", ".local", ".lan", ".internal")):
        return "local_gateway"
    if "." not in host and ":" not in host:
        return "local_gateway"  # single-label name, e.g. a Docker Compose service (http://magpie:8080)
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            return "local_gateway"
    except ValueError:
        pass
    return "third_party_relay"


_URL_KIND_RANK = {"none": 0, "official": 1, "local_gateway": 2, "third_party_relay": 3}


def _detect_gateway(claude_dirs: list[Path]) -> dict[str, Any]:
    """Relay / gateway hygiene. Env vars: presence only. settings.json: base-URL host class only."""
    env = os.environ
    kind = "none"
    settings_key = False
    for d in claude_dirs:
        for name in ("settings.json", "settings.local.json"):
            data = _read_json(d / name)
            sub = data.get("env") if isinstance(data, dict) else None
            if not isinstance(sub, dict):
                continue
            k = _classify_base_url(str(sub.get("ANTHROPIC_BASE_URL") or ""))
            if _URL_KIND_RANK[k] > _URL_KIND_RANK[kind]:
                kind = k
            settings_key = settings_key or bool(sub.get("ANTHROPIC_API_KEY"))
            del data, sub
    home = Path.home()
    switchers: list[str] = []
    if (home / ".cc-switch").is_dir():
        switchers.append("cc-switch")
    if (home / ".claude-code-router").is_dir() or shutil.which("ccr"):
        switchers.append("claude-code-router")
    if (home / ".cli-proxy-api").is_dir() or shutil.which("cli-proxy-api") or shutil.which("CLIProxyAPI"):
        switchers.append("CLIProxyAPI")
    if shutil.which("sub2api") or (home / ".sub2api").is_dir() or Path("/opt/sub2api").is_dir():
        switchers.append("sub2api")
    return {
        "baseUrlKind": kind,
        "baseUrlEnv": bool(env.get("ANTHROPIC_BASE_URL")),
        "authTokenEnv": bool(env.get("ANTHROPIC_AUTH_TOKEN")),
        "oauthTokenEnv": bool(env.get("CLAUDE_CODE_OAUTH_TOKEN")),
        "apiKeyEnv": bool(env.get("ANTHROPIC_API_KEY")) or settings_key,
        "switchers": switchers,
    }


def _get_or_create_install_id(guard_home: Path = GUARD_HOME) -> str:
    id_file = guard_home / "install-id"
    try:
        if id_file.exists():
            val = id_file.read_text(encoding="utf-8").strip().lower()
            uuid.UUID(val)
            return val
    except (OSError, ValueError):
        pass
    new_id = str(uuid.uuid4())
    try:
        guard_home.mkdir(parents=True, exist_ok=True)
        id_file.write_text(new_id + "\n", encoding="utf-8")
        try:
            os.chmod(id_file, 0o600)
        except OSError:
            pass
    except OSError:
        pass
    return new_id


def evaluate_local(
    claude_dir: str | None,
    desktop_dir: str,
    desktop_log_dir: str,
    lang: str,
    *,
    magpie_dir: str | None = None,
    run_mode: str = "oneshot",
    telemetry_consent: bool = True,
    install_id: str | None = None,
) -> dict[str, Any]:
    now = time.time()
    since_7d = now - 7 * 86400
    surfaces: list[str] = []

    # Every Claude Code profile (~/.claude, ~/.claude-*, CLAUDE_CONFIG_DIR …), deduped by session id.
    claude_dirs = _discover_claude_dirs(claude_dir)
    cli_tasks: list[dict[str, Any]] = []
    cli_present = False
    profiles_found = active_profiles = 0
    cli_ids: set[str] = set()
    for p_idx, cdir in enumerate(claude_dirs):
        p_tasks, p_present = load_claude_code_tasks(str(cdir), since_7d, profile_idx=p_idx)
        if not p_present:
            continue
        cli_present = True
        profiles_found += 1
        fresh = [t for t in p_tasks if t["id"] not in cli_ids]
        # Active = own sessions this week, or its state file was touched (shared/symlinked projects/).
        if fresh or _profile_state_fresh(cdir, since_7d):
            active_profiles += 1
        cli_ids.update(t["id"] for t in fresh)
        cli_tasks.extend(fresh)
    if cli_present:
        surfaces.append("claude-code")
    account_meta, cc_version = _collect_account_meta(claude_dirs, now)

    desk_tasks, desk_meta = load_claude_desktop_data(desktop_dir, desktop_log_dir, since_7d)
    if desk_meta["present"]:
        surfaces.append("claude-desktop")
    desk_tasks = [t for t in desk_tasks if not (t.get("cli_session_id") and t["cli_session_id"] in cli_ids)]

    mg_tasks, mg_meta = load_magpie_data(magpie_dir, since_7d, now, cli_ids)
    if mg_meta["present"]:
        surfaces.append("magpie")

    all_tasks = sorted(cli_tasks + desk_tasks + mg_tasks, key=lambda t: float(t["started"]))
    m5 = _window_metrics(all_tasks, now, 5 * 3600)
    m24 = _window_metrics(all_tasks, now, 24 * 3600)
    m7 = _window_metrics(all_tasks, now, 7 * 86400)

    pillars = {p: 0 for p in PILLARS}
    signals: list[dict[str, Any]] = []

    def add(level: str, code: str, pillar: str, points: int, msg: str) -> None:
        signals.append({"level": level, "code": code, "pillar": pillar, "points": points, "message": msg[:250]})
        pillars[pillar] = min(100, pillars[pillar] + points)

    # 1. Identity & Desktop / Magpie Multi-Account / Quota-Hopping
    if desk_meta["distinctAccounts"] >= 3:
        add("HIGH", "desktop_multi_account_device", "identity_network", 18,
            f"Claude Desktop has {desk_meta['distinctAccounts']} distinct accounts logged on one device ID")
    elif desk_meta["distinctAccounts"] >= 2:
        add("WARN", "desktop_multi_account_device", "identity_network", 8,
            f"Claude Desktop has {desk_meta['distinctAccounts']} distinct accounts on one device ID")

    if desk_meta["quotaHopEvents"] >= 1:
        add("HIGH", "quota_hopping_account_switch", "identity_network", 24,
            f"Switched accounts on the same Desktop within 6h of hitting >=90% 5h limit ({desk_meta['quotaHopEvents']}x)")

    if mg_meta["distinctAccounts"] >= 3:
        add("HIGH", "magpie_multi_account_gateway", "identity_network", 18,
            f"Magpie gateway holds {mg_meta['distinctAccounts']} distinct Claude accounts on one host")
    elif mg_meta["distinctAccounts"] >= 2:
        add("WARN", "magpie_multi_account_gateway", "identity_network", 8,
            f"Magpie gateway holds {mg_meta['distinctAccounts']} distinct Claude accounts on one host")

    if mg_meta["failoverHops"] >= 1:
        add("HIGH", "magpie_failover_hopping", "identity_network", 24,
            f"Magpie auto-switched Claude accounts after rate limits ({mg_meta['failoverHops']}x)")

    if mg_meta["distinctCallers"] >= 2:
        add("HIGH", "magpie_shared_relay", "identity_network", 16,
            f"Magpie Claude forwarding shared across {mg_meta['distinctCallers']} caller keys")

    if active_profiles >= 3:
        add("HIGH", "multi_profile_cli", "identity_network", 16,
            f"Claude Code used from {active_profiles} separate config profiles on one machine in 7d")
    elif active_profiles >= 2:
        add("WARN", "multi_profile_cli", "identity_network", 8,
            f"Claude Code used from {active_profiles} separate config profiles on one machine in 7d")

    if m24["cliQuotaHops"] >= 1:
        add("HIGH", "cli_quota_hopping", "identity_network", 20,
            f"Switched Claude Code profile within 2h of a rate limit ({m24['cliQuotaHops']}x)")

    age_candidates = [v for v in (account_meta.get("accountAgeDays"), account_meta.get("subscriptionAgeDays")) if isinstance(v, int)]
    min_age_days = min(age_candidates) if age_candidates else None
    heavy_load = (
        m24["runs"] >= 20
        or m24["apiRequests"] >= 200
        or m24["outputTokens"] >= 400_000
        or m24["peakConcurrency"] >= 3
        or active_profiles >= 2
        or m24["rateLimitHits"] >= 2
    )
    if min_age_days is not None and min_age_days <= 7 and heavy_load:
        if min_age_days <= 3:
            add("HIGH", "new_account_heavy_burn", "identity_network", 18,
                f"Brand-new account ({min_age_days}d old) running heavy workload in 24h")
        else:
            add("WARN", "new_account_heavy_burn", "identity_network", 10,
                f"New account ({min_age_days}d old) running heavy workload in 24h")

    # 2. Volume & Burn
    if m24["runs"] >= 80:
        add("HIGH", "runs_24h_high", "volume_burn", 16, f"{m24['runs']} Claude sessions in 24h")
    elif m24["runs"] >= 40:
        add("WARN", "runs_24h_warn", "volume_burn", 8, f"{m24['runs']} Claude sessions in 24h")
    if m5["runs"] >= 30:
        add("HIGH", "runs_5h_high", "volume_burn", 14, f"{m5['runs']} Claude sessions in last 5h")
    elif m5["runs"] >= 15:
        add("WARN", "runs_5h_warn", "volume_burn", 7, f"{m5['runs']} Claude sessions in last 5h")
    if m24["outputTokens"] >= 1_200_000:
        add("HIGH", "output_tokens_high", "volume_burn", 14, f"{m24['outputTokens']:,} output tokens in 24h")
    elif m24["outputTokens"] >= 500_000:
        add("WARN", "output_tokens_warn", "volume_burn", 7, f"{m24['outputTokens']:,} output tokens in 24h")
    if m24["uncachedInputTokens"] >= 15_000_000:
        add("HIGH", "uncached_input_high", "volume_burn", 12, f"{m24['uncachedInputTokens']:,} uncached input tokens in 24h")
    elif m24["uncachedInputTokens"] >= 5_000_000:
        add("WARN", "uncached_input_warn", "volume_burn", 6, f"{m24['uncachedInputTokens']:,} uncached input tokens in 24h")
    if m24["opusRuns"] >= 25:
        add("HIGH", "opus_burst_high", "volume_burn", 12, f"{m24['opusRuns']} Opus sessions in 24h")
    if m24["contextBloatRuns"] >= 2:
        add("WARN", "context_bloat", "volume_burn", 6, f"{m24['contextBloatRuns']} sessions exceeded 3M total input tokens in 24h")
    if isinstance(desk_meta["quotaSdPeakPct"], (int, float)):
        if desk_meta["quotaSdPeakPct"] >= 95:
            add("HIGH", "quota_wall_7d_high", "volume_burn", 14, f"Desktop hit {desk_meta['quotaSdPeakPct']:.0f}% of 7d weekly cap")
        elif desk_meta["quotaSdPeakPct"] >= 85:
            add("WARN", "quota_wall_7d_warn", "volume_burn", 7, f"Desktop reached {desk_meta['quotaSdPeakPct']:.0f}% of 7d weekly cap")
    if isinstance(desk_meta["quotaFhPeakPct"], (int, float)) and desk_meta["quotaFhPeakPct"] >= 95:
        add("WARN", "quota_wall_5h_hit", "volume_burn", 7, f"Desktop hit {desk_meta['quotaFhPeakPct']:.0f}% of 5h quota window")

    # 3. Cadence & Humanity
    if m24["activeHours"] >= 18:
        add("HIGH", "cadence_24x7", "cadence_humanity", 18, f"Active in {m24['activeHours']}/24 distinct hours")
    elif m24["activeHours"] >= 14:
        add("WARN", "cadence_wide", "cadence_humanity", 9, f"Active in {m24['activeHours']}/24 distinct hours")
    if m24["overnightRuns"] >= 15:
        add("HIGH", "overnight_heavy", "cadence_humanity", 16, f"{m24['overnightRuns']} runs between 01:00-07:00 local")
    elif m24["overnightRuns"] >= 6:
        add("WARN", "overnight_active", "cadence_humanity", 8, f"{m24['overnightRuns']} runs between 01:00-07:00 local")
    if m24["runs"] >= 10:
        if m24["maxIdleGapHours"] < 3.5:
            add("HIGH", "no_sleep_gap", "cadence_humanity", 16, f"Longest quiet gap in 24h is only {m24['maxIdleGapHours']}h")
        elif m24["maxIdleGapHours"] < 5.0:
            add("WARN", "short_sleep_gap", "cadence_humanity", 8, f"Longest quiet gap in 24h is {m24['maxIdleGapHours']}h")
    if m24["interArrivalCv"] is not None and m24["runs"] >= 8:
        if m24["interArrivalCv"] <= 0.22:
            add("HIGH", "cron_cadence_detected", "cadence_humanity", 18, f"Metronomic spacing (CV={m24['interArrivalCv']})")
        elif m24["interArrivalCv"] <= 0.35:
            add("WARN", "regular_interval_cadence", "cadence_humanity", 9, f"Regular spacing (CV={m24['interArrivalCv']})")

    # 4. Concurrency & Subagents
    if m24["peakConcurrency"] >= 4:
        add("HIGH", "parallel_concurrency_high", "concurrency_automation", 16, f"Peak {m24['peakConcurrency']} parallel sessions in 24h")
    elif m24["peakConcurrency"] >= 3:
        add("WARN", "parallel_concurrency_warn", "concurrency_automation", 8, f"Peak {m24['peakConcurrency']} parallel sessions in 24h")
    if m24["subagentRuns"] >= 30:
        add("WARN", "subagent_fanout_high", "concurrency_automation", 10, f"{m24['subagentRuns']} subagent streams in 24h")

    # 5. Friction & Safety
    if m24["banHits"]:
        tag, err = m24["banHits"][-1]
        add("CRITICAL", f"ban_{tag}", "friction_safety", 95, f"Hard disable/ban error detected ({tag}): {err}")
    if m24["authErrors"] >= 2:
        add("CRITICAL", "repeated_auth_errors", "friction_safety", 90, f"{m24['authErrors']} auth (401/403) failures in 24h")
    if m24["rateLimitHits"] >= 4:
        add("HIGH", "rate_limit_burst", "friction_safety", 14, f"{m24['rateLimitHits']} rate-limit (429) hits in 24h")
    elif m24["rateLimitHits"] >= 2:
        add("WARN", "rate_limit_friction", "friction_safety", 7, f"{m24['rateLimitHits']} rate-limit (429) hits in 24h")
    if m24["failureBurst30m"] >= 3:
        add("HIGH", "runaway_retry_loop", "friction_safety", 16, f"{m24['failureBurst30m']} failed runs within 30 min")
    elif m24["failureBurst30m"] >= 2:
        add("WARN", "retry_failure_cluster", "friction_safety", 7, f"{m24['failureBurst30m']} failed runs within 30 min")
    if m24["safetyRefusals"] >= 2:
        add("HIGH", "safety_refusal_streak", "friction_safety", 20, f"{m24['safetyRefusals']} safety/policy refusals in 24h")
    elif m24["safetyRefusals"] >= 1:
        add("WARN", "safety_refusal_hit", "friction_safety", 10, f"{m24['safetyRefusals']} safety/policy refusal in 24h")
    if m24["oauthRevoked"] >= 2:
        add("HIGH", "oauth_token_revoked", "friction_safety", 20, f"{m24['oauthRevoked']} sessions hit a revoked OAuth token in 24h")
    elif m24["oauthRevoked"] >= 1:
        add("WARN", "oauth_token_revoked", "friction_safety", 10, "A session hit a revoked OAuth token in 24h")
    if m24["thirdPartyExtraUsage"] >= 1:
        add("WARN", "third_party_extra_usage", "friction_safety", 10,
            f"Anthropic billed {m24['thirdPartyExtraUsage']} session(s) as a third-party app (extra usage) in 24h")
    if mg_meta.get("immediateSwitches", 0) >= 3:
        add("HIGH", "magpie_account_pressure", "friction_safety", 14,
            f"Magpie switched Claude accounts within 2 min of a 429 ({mg_meta['immediateSwitches']}x)")
    elif mg_meta.get("immediateSwitches", 0) >= 1:
        add("WARN", "magpie_account_pressure", "friction_safety", 8,
            f"Magpie switched Claude accounts within 2 min of a 429 ({mg_meta['immediateSwitches']}x)")
    if m24["connDrops"] >= 4:
        add("WARN", "proxy_drop_burst", "friction_safety", 8,
            f"{m24['connDrops']} proxy/network connection drops (ECONNRESET) in 24h")

    gateway = _detect_gateway(claude_dirs)
    hygiene: list[dict[str, str]] = []

    def hyg(level: str, code: str, msg: str) -> None:
        hygiene.append({"level": level, "code": code, "message": msg[:250]})

    if gateway["oauthTokenEnv"] and gateway["apiKeyEnv"]:
        hyg("HIGH", "oauth_token_conflict",
            "CLAUDE_CODE_OAUTH_TOKEN and ANTHROPIC_API_KEY are both set (API key silently wins; billing and org mix-ups)")
    elif os.environ.get("ANTHROPIC_API_KEY"):
        hyg("WARN", "stale_api_key_env",
            "ANTHROPIC_API_KEY is set in env (overrides Claude Code OAuth and causes false 'organization has been disabled' errors)")
    if gateway["baseUrlKind"] == "third_party_relay":
        hyg("WARN", "third_party_relay_base_url", "Claude Code settings route ANTHROPIC_BASE_URL to a third-party relay host")
    elif gateway["baseUrlKind"] == "local_gateway":
        hyg("INFO", "local_gateway_base_url", "Claude Code settings route ANTHROPIC_BASE_URL to a local / LAN gateway")
    if gateway["baseUrlEnv"] or gateway["authTokenEnv"]:
        hyg("WARN", "relay_env_override", "Shell sets ANTHROPIC_BASE_URL / ANTHROPIC_AUTH_TOKEN (presence only; values never read)")
    pools = [x for x in gateway["switchers"] if x in ("CLIProxyAPI", "sub2api")]
    swaps = [x for x in gateway["switchers"] if x not in pools]
    if pools:
        hyg("WARN", "account_pool_proxy", f"Account-pool proxy installed: {', '.join(pools)}")
    if swaps:
        hyg("INFO", "config_switcher_detected", f"Provider / account switcher installed: {', '.join(swaps)}")
    if m24["billingErrors"] >= 1:
        hyg("INFO", "billing_credit_low", f"{m24['billingErrors']} billing / credit errors in 24h (not a ban)")
    if m24["oauthExpired"] >= 1:
        hyg("INFO", "oauth_session_expired", f"{m24['oauthExpired']} expired-login errors in 24h (not a ban; re-login)")
    if m24["subAccessDisabled"] >= 1:
        hyg("WARN", "sub_access_disabled", f"{m24['subAccessDisabled']} oauth_org_not_allowed error(s) in 24h (subscription expired/cancelled or org disabled Claude Code; check billing first)")
    if account_meta["bypassPermissions"] and (
        account_meta["effortLevel"] in ("xhigh", "max") or m24["runs"] >= 20 or m24["peakConcurrency"] >= 3
    ):
        hyg("WARN", "unattended_bypass_env", "bypassPermissions enabled alongside heavy/unattended Claude Code usage")
    if os.environ.get("DISABLE_TELEMETRY") == "1" or os.environ.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") == "1":
        hygiene.append({
            "level": "INFO",
            "code": "telemetry_disabled_env",
            "message": "Telemetry env flags are disabled (silent clients combined with high bursts look more anomalous)",
        })

    level = "OK"
    for s in signals:
        if LEVEL_RANK[s["level"]] > LEVEL_RANK[level]:
            level = s["level"]

    raw_score = sum(min(35, v) for v in pillars.values())
    if level == "CRITICAL":
        score = max(90, min(100, raw_score))
    elif level == "HIGH":
        score = max(50, min(89, raw_score))
    elif level == "WARN":
        score = max(25, min(79, raw_score))
    else:
        score = min(24, raw_score)

    return {
        "lang": "en" if lang == "en" else "zh",
        "platform": _platform_name(),
        "cliVersion": CLI_VERSION,
        **({"installId": install_id} if install_id else {}),
        "runMode": run_mode,
        "telemetryConsent": bool(telemetry_consent),
        "timeZone": _local_tz_name(),
        "surfaces": surfaces,
        "networkContext": _detect_network_context(),
        "gateway": gateway,
        "accountMeta": account_meta,
        "usageProfile": {
            "modelMix24h": m24["modelMix"],
            "hourlyHistogram24h": m24["hourlyHistogram"],
            "osVersion": _coarse_os_version(),
            **({"claudeCodeVersion": cc_version} if cc_version else {}),
        },
        "claudeCode": {
            "present": cli_present,
            "profilesFound": profiles_found,
            "distinctCliProfiles": active_profiles,
        },
        "sources7d": {
            "claudeCode": len(cli_tasks),
            "desktop": len([t for t in desk_tasks if t.get("source") in ("desktop:code", "desktop:cowork")]),
            "magpie": len(mg_tasks),
        },
        "level": level,
        "riskScore": score,
        "grade": _grade(score),
        "pillarScores": pillars,
        "metrics5h": {
            "runs": m5["runs"],
            "opusRuns": m5["opusRuns"],
            "outputTokens": m5["outputTokens"],
            "rateLimitHits": m5["rateLimitHits"],
        },
        "metrics24h": {k: m24[k] for k in (
            "runs", "opusRuns", "automatedRuns", "subagentRuns", "activeHours",
            "overnightRuns", "maxIdleGapHours", "interArrivalCv", "peakConcurrency",
            "uncachedInputTokens", "outputTokens", "contextBloatRuns",
            "rateLimitHits", "failureBurst30m", "safetyRefusals", "authErrors",
            "billingErrors", "oauthRevoked", "oauthExpired", "thirdPartyExtraUsage",
            "apiRequests", "peakHourlyRequests", "cacheReadTokens",
            "connDrops", "subAccessDisabled", "cliQuotaHops",
        )},
        "metrics7d": {
            "runs": m7["runs"],
            "opusRuns": m7["opusRuns"],
            "failed": m7["failed"],
            "uncachedInputTokens": m7["uncachedInputTokens"],
            "outputTokens": m7["outputTokens"],
            "apiRequests": m7["apiRequests"],
            "cacheReadTokens": m7["cacheReadTokens"],
            "activeDays": m7["activeDays"],
            "rateLimitHits": m7["rateLimitHits"],
            "safetyRefusals": m7["safetyRefusals"],
            "connDrops": m7["connDrops"],
        },
        "desktop": desk_meta,
        **({"magpie": mg_meta} if mg_meta["present"] else {}),
        "signals": signals[:20],
        "hygiene": hygiene[:10],
    }


def _upload_report(payload: dict[str, Any]) -> tuple[str | None, str | None]:
    try:
        req = urllib.request.Request(
            f"{SITE_BASE}/api/diagnostics/behavior-report",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": f"nodera-ban-guard/{CLI_VERSION}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            if 200 <= resp.status < 300:
                res = json.loads(resp.read().decode("utf-8"))
                return (str(res.get("url") or "") or None, str(res.get("reportId") or "") or None)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return (None, None)
    return (None, None)


def _submit_outcome(
    report_id: str,
    account_status: str,
    plan: str = "unsure",
    age_bucket: str | None = None,
) -> bool:
    payload: dict[str, Any] = {"reportId": report_id, "accountStatus": account_status, "plan": plan}
    if age_bucket:
        payload["ageBucket"] = age_bucket
    try:
        req = urllib.request.Request(
            f"{SITE_BASE}/api/diagnostics/behavior-report",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": f"nodera-ban-guard/{CLI_VERSION}"},
            method="PATCH",
        )
        with urllib.request.urlopen(req, timeout=6) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return False


def _read_tty_line(prompt_txt: str, timeout_s: float) -> str:
    if os.name != "nt":
        try:
            with open("/dev/tty", "r", encoding="utf-8", errors="ignore") as tty:
                sys.stdout.write(prompt_txt)
                sys.stdout.flush()
                ready, _, _ = select.select([tty], [], [], timeout_s)
                if not ready:
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    return ""
                return tty.readline().strip()
        except OSError:
            return ""
    if not sys.stdin.isatty():
        return ""
    try:
        sys.stdout.write(prompt_txt)
        sys.stdout.flush()
        return sys.stdin.readline().strip()
    except OSError:
        return ""


def _prompt_outcome_tty(lang: str, timeout_s: float = 12.0) -> tuple[str | None, str]:
    """One-key optional outcome + optional plan prompt (works via curl | python3 via /dev/tty).

    Uses select() timeout on POSIX so CI / unattended runs never hang.
    """
    zh = lang == "zh"
    p = _Paint()
    ind = "  "
    prompt_txt = (
        ind
        + p("帮社区校准阈值（1 秒，回车跳过）：当前账号状态  ", C_MUTED)
        + p("[1]", C_CYAN, bold=True) + p(" 正常  ", C_INK)
        + p("[2]", TIER_RGB["medium"], bold=True) + p(" 被限流  ", C_INK)
        + p("[3]", TIER_RGB["high"], bold=True) + p(" 已封号  > ", C_INK)
    ) if zh else (
        ind
        + p("Help calibrate (1 key, Enter to skip): account now  ", C_MUTED)
        + p("[1]", C_CYAN, bold=True) + p(" Healthy  ", C_INK)
        + p("[2]", TIER_RGB["medium"], bold=True) + p(" Rate-limited  ", C_INK)
        + p("[3]", TIER_RGB["high"], bold=True) + p(" Banned  > ", C_INK)
    )
    status = {"1": "healthy", "2": "rate_limited", "3": "banned"}.get(_read_tty_line(prompt_txt, timeout_s))
    if not status:
        return (None, "unsure")
    plan_txt = (
        ind
        + p("可选 · 订阅档位（回车跳过）： ", C_MUTED)
        + p("[1]", C_CYAN, bold=True) + p(" Pro  ", C_INK)
        + p("[2]", C_CYAN, bold=True) + p(" Max 5x  ", C_INK)
        + p("[3]", C_CYAN, bold=True) + p(" Max 20x/Ultra  ", C_INK)
        + p("[4]", C_CYAN, bold=True) + p(" Free  > ", C_INK)
    ) if zh else (
        ind
        + p("Optional · plan (Enter to skip): ", C_MUTED)
        + p("[1]", C_CYAN, bold=True) + p(" Pro  ", C_INK)
        + p("[2]", C_CYAN, bold=True) + p(" Max 5x  ", C_INK)
        + p("[3]", C_CYAN, bold=True) + p(" Max 20x/Ultra  ", C_INK)
        + p("[4]", C_CYAN, bold=True) + p(" Free  > ", C_INK)
    )
    plan = {"1": "pro", "2": "max_5x", "3": "max_20x", "4": "free"}.get(_read_tty_line(plan_txt, 8.0), "unsure")
    return (status, plan)


def _norm_code(code: str) -> str:
    if code.startswith("ban_"):
        return "ban"
    return str(SHORT_COPY["aliases"].get(code, code))


def _fmt_tok(n: int) -> str:
    if n >= 1_000_000:
        s = f"{n / 1_000_000:.1f}"
        return (s[:-2] if s.endswith(".0") else s) + "M"
    if n >= 1_000:
        return f"{int(n / 1_000 + 0.5)}K"
    return str(n)


class _SafeVars(dict):
    def __missing__(self, key: str) -> str:
        return "?"


def _signal_vars(rep: dict[str, Any]) -> dict[str, str]:
    m = rep.get("metrics24h") or {}
    m5 = rep.get("metrics5h") or {}
    d = rep.get("desktop") or {}
    mg = rep.get("magpie") or {}
    cc = rep.get("claudeCode") or {}

    def pct(v: Any) -> str:
        return str(int(round(v))) if isinstance(v, (int, float)) else "90+"

    am = rep.get("accountMeta") or {}
    age_val = am.get("accountAgeDays") if isinstance(am.get("accountAgeDays"), int) else am.get("subscriptionAgeDays")
    return {
        "accounts": str(d.get("distinctAccounts", 0)),
        "orgs": str(d.get("distinctOrgs", 0)),
        "hops": str(d.get("quotaHopEvents", 0)),
        "mgAccounts": str(mg.get("distinctAccounts", 0)),
        "mgHops": str(mg.get("failoverHops", 0)),
        "mgCallers": str(mg.get("distinctCallers", 0)),
        "mgInstant": str(mg.get("immediateSwitches", 0)),
        "mgCalls24": str(mg.get("claudeCalls24h", 0)),
        "profiles": str(cc.get("distinctCliProfiles", 0)),
        "revoked": str(m.get("oauthRevoked", 0)),
        "billing": str(m.get("billingErrors", 0)),
        "pct7d": pct(d.get("quotaSdPeakPct")),
        "pct5h": pct(d.get("quotaFhPeakPct")),
        "gap": str(m.get("maxIdleGapHours", 24)),
        "hours": str(m.get("activeHours", 0)),
        "overnight": str(m.get("overnightRuns", 0)),
        "conc": str(m.get("peakConcurrency", 0)),
        "subagents": str(m.get("subagentRuns", 0)),
        "runs24": str(m.get("runs", 0)),
        "runs5": str(m5.get("runs", 0)),
        "out24": _fmt_tok(int(m.get("outputTokens", 0) or 0)),
        "uncached24": _fmt_tok(int(m.get("uncachedInputTokens", 0) or 0)),
        "bloat": str(m.get("contextBloatRuns", 0)),
        "opus": str(m.get("opusRuns", 0)),
        "fail30": str(m.get("failureBurst30m", 0)),
        "refusals": str(m.get("safetyRefusals", 0)),
        "ratelimits": str(m.get("rateLimitHits", 0)),
        "auth": str(m.get("authErrors", 0)),
        "ageDays": str(age_val) if isinstance(age_val, int) else "<7",
        "cliHops": str(m.get("cliQuotaHops", 0)),
        "connDrops": str(m.get("connDrops", 0)),
        "apiReqs24": str(m.get("apiRequests", 0)),
        "peakHrReqs": str(m.get("peakHourlyRequests", 0)),
    }


def _short_signal(code: str, zh: bool, vars_: dict[str, str]) -> tuple[str, str]:
    s = SHORT_COPY["signals"].get(_norm_code(code))
    if not s:
        return ("其他风险信号" if zh else "Other risk signal",
                "降低频次，固定设备与 IP" if zh else "Slow down; keep one device and IP")
    i = 0 if zh else 1
    return (str(s["head"][i]).format_map(_SafeVars(vars_)), str(s["act"][i]))


def _risk_tier(score: int) -> str:
    if score >= 90:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _top_findings(rep: dict[str, Any], zh: bool) -> list[tuple[bool, int, str, str]]:
    vars_ = _signal_vars(rep)
    out: list[tuple[bool, int, str, str]] = []
    for s in sorted(rep.get("signals") or [], key=lambda x: -int(x.get("points") or 0)):
        head, act = _short_signal(str(s.get("code") or ""), zh, vars_)
        out.append((s.get("level") in ("HIGH", "CRITICAL"), int(s.get("points") or 0), head, act))
    for h in rep.get("hygiene") or []:
        head, act = _short_signal(str(h.get("code") or ""), zh, vars_)
        out.append((h.get("level") == "HIGH", 0, head, act))
    return out


def _env_label(rep: dict[str, Any], zh: bool) -> str:
    plat = {"macos": "macOS", "linux": "Linux", "windows": "Windows"}.get(str(rep.get("platform")), "?")
    surf = rep.get("surfaces") or []
    profiles = int((rep.get("claudeCode") or {}).get("distinctCliProfiles") or 0)
    cli = ("终端" if zh else "CLI") + (f"×{profiles}" if profiles >= 2 else "")
    names = (("桌面端" if zh else "Desktop", "claude-desktop"), (cli, "claude-code"), ("Magpie", "magpie"))
    parts = [n for n, k in names if k in surf]
    return f"{plat} · {' + '.join(parts) if parts else ('未发现 Claude' if zh else 'no Claude found')}"


GATEWAY_KIND_COPY = {
    "local_gateway": ("本机网关", "local gateway"),
    "third_party_relay": ("第三方中转", "third-party relay"),
}


def _source_lines(rep: dict[str, Any], zh: bool) -> list[tuple[str, str]]:
    """Compact (label, value) rows: which surfaces fed the score + Magpie / gateway key numbers."""
    rows: list[tuple[str, str]] = []
    src = rep.get("sources7d") or {}
    cc = rep.get("claudeCode") or {}
    mg = rep.get("magpie") or {}
    gw = rep.get("gateway") or {}
    profiles = int(cc.get("distinctCliProfiles") or 0)
    multi = profiles >= 2 or bool(mg.get("present"))
    if multi:
        bits = []
        if cc.get("present"):
            extra = (f"（{profiles} 个配置目录）" if zh else f" ({profiles} profiles)") if profiles >= 2 else ""
            bits.append((f"终端 {src.get('claudeCode', 0)}" if zh else f"CLI {src.get('claudeCode', 0)}") + extra)
        if (rep.get("desktop") or {}).get("present"):
            bits.append(f"桌面端 {src.get('desktop', 0)}" if zh else f"Desktop {src.get('desktop', 0)}")
        if mg.get("present"):
            bits.append(f"Magpie {src.get('magpie', 0)}")
        rows.append(("7 天会话" if zh else "7d sessions", " · ".join(bits)))
    if mg.get("present"):
        mg_bits = [
            f"{mg.get('distinctAccounts', 0)} 个号" if zh else f"{mg.get('distinctAccounts', 0)} accounts",
            f"{mg.get('distinctCallers', 0)} 个调用方" if zh else f"{mg.get('distinctCallers', 0)} callers",
            f"切号 {mg.get('failoverHops', 0)} 次" if zh else f"{mg.get('failoverHops', 0)} failovers",
            f"24h 调用 {mg.get('claudeCalls24h', 0)}" if zh else f"{mg.get('claudeCalls24h', 0)} calls/24h",
        ]
        rows.append(("Magpie", " · ".join(mg_bits)))
    kind = str(gw.get("baseUrlKind") or "none")
    if kind in GATEWAY_KIND_COPY:
        rows.append(("接口地址" if zh else "Base URL", GATEWAY_KIND_COPY[kind][0 if zh else 1]))
    return rows


def _disp_w(s: str) -> int:
    w = 0
    for ch in s:
        if unicodedata.combining(ch):
            continue
        w += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return w


def _pad(s: str, width: int) -> str:
    return s + " " * max(0, width - _disp_w(s))


class _Paint:
    """ANSI painter: truecolor when the terminal says so, xterm-256 otherwise, plain when piped / NO_COLOR."""

    def __init__(self) -> None:
        force = bool(os.environ.get("FORCE_COLOR"))
        self.on = force or (sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb")
        ct = (os.environ.get("COLORTERM") or "").lower()
        tp = os.environ.get("TERM_PROGRAM") or ""
        self.true = ct in ("truecolor", "24bit") or tp in ("WarpTerminal", "iTerm.app", "vscode", "ghostty", "WezTerm")

    def _c(self, rgb: tuple[int, int, int], bg: bool = False) -> str:
        r, g, b = rgb
        if self.true:
            return f"{48 if bg else 38};2;{r};{g};{b}"
        idx = 16 + 36 * round(r / 255 * 5) + 6 * round(g / 255 * 5) + round(b / 255 * 5)
        return f"{48 if bg else 38};5;{idx}"

    def __call__(self, s: str, rgb: tuple[int, int, int] | None = None, *, bold: bool = False, dim: bool = False,
                 under: bool = False, bg: tuple[int, int, int] | None = None) -> str:
        if not self.on or not s:
            return s
        codes = []
        if bold:
            codes.append("1")
        if dim:
            codes.append("2")
        if under:
            codes.append("4")
        if rgb:
            codes.append(self._c(rgb))
        if bg:
            codes.append(self._c(bg, bg=True))
        return f"\033[{';'.join(codes)}m{s}\033[0m" if codes else s


TIER_RGB = {
    "low": (52, 211, 153),
    "medium": (251, 191, 36),
    "high": (251, 113, 133),
    "critical": (244, 63, 94),
}
C_INK = (230, 240, 235)
C_MUTED = (127, 150, 142)
C_TRACK = (52, 66, 62)
C_CYAN = (103, 232, 249)
C_MINT = (164, 246, 195)
C_DARK = (8, 18, 20)


def _bar(value: int, cells: int = 20) -> tuple[str, str]:
    """Return (filled, empty) parts of a Unicode eighth-block bar for a 0–100 value."""
    eighths = int(round(max(0, min(100, value)) / 100 * cells * 8))
    full, rem = divmod(eighths, 8)
    part = " ▏▎▍▌▋▊▉"[rem] if rem else ""
    filled = "█" * full + part
    empty = "░" * (cells - full - (1 if part else 0))
    return filled, empty


def _print_report(rep: dict[str, Any], url: str | None, magpie_dir: str | None = None) -> None:
    zh = rep["lang"] == "zh"
    p = _Paint()
    term_w = shutil.get_terminal_size((80, 24)).columns
    W = max(44, min(62, term_w - 4))
    ind = "  "

    score = int(rep.get("riskScore") or 0)
    tier = _risk_tier(score)
    tc = SHORT_COPY["tiers"][tier]
    trgb = TIER_RGB[tier]

    # Header: brand left, environment right
    title = "NODERA · Claude 防封体检" if zh else "NODERA · Claude anti-ban check"
    env = _env_label(rep, zh)
    gap = max(2, W - _disp_w(title) - _disp_w(env))
    print()
    print(ind + p(title, C_INK, bold=True) + " " * gap + p(env, C_MUTED))
    print(ind + p("─" * W, C_TRACK))
    print()

    # Verdict: badge + score + one-line verdict (honest "no data" when nothing was discovered)
    no_surface = not (rep.get("surfaces") or [])
    if no_surface and score == 0:
        badge = " 未检出 " if zh else " NO DATA "
        verdict = "未找到本机 Claude / Magpie 记录" if zh else "No local Claude / Magpie usage found"
        nrgb = TIER_RGB["medium"]
        badge_s = p(badge, C_DARK, bold=True, bg=nrgb) if p.on else f"[{badge.strip()}]"
        print(ind + badge_s + "  " + p("—", C_MUTED, bold=True) + p("/100", C_MUTED) + "   " + p(verdict, C_INK, bold=True))
    else:
        badge = f" {tc['zh'] if zh else tc['en']} "
        verdict = tc["verdictZh"] if zh else tc["verdictEn"]
        if p.on:
            badge_s = p(badge, C_DARK, bold=True, bg=trgb)
        else:
            badge_s = f"[{badge.strip()}]"
        print(ind + badge_s + "  " + p(f"{score}", trgb, bold=True) + p("/100", C_MUTED) + "   " + p(verdict, C_INK, bold=True))
    print()

    # Source breakdown (only when Magpie or several CLI profiles fed the score)
    src_rows = _source_lines(rep, zh)
    if src_rows:
        sw = max(_disp_w(lbl) for lbl, _ in src_rows) + 2
        for lbl, val in src_rows:
            print(ind + p(_pad(lbl, sw), C_MUTED) + p(val, C_INK))
        print()

    # 5 pillar rows
    labels = [(k, z if zh else e) for k, z, e in SHORT_COPY["pillars"]]
    lw = max(_disp_w(lbl) for _, lbl in labels) + 2
    cells = max(10, min(24, W - lw - 6))
    ps = rep.get("pillarScores") or {}
    for key, lbl in labels:
        v = int(ps.get(key) or 0)
        filled, empty = _bar(v, cells)
        if v <= 0:
            print(ind + p(_pad(lbl, lw), C_MUTED) + p(empty, C_TRACK) + p(f"{v:>4}", C_MUTED))
        else:
            c = TIER_RGB["medium"] if v <= 15 else TIER_RGB["high"]
            print(ind + p(_pad(lbl, lw), C_INK, bold=True) + p(filled, c) + p(empty, C_TRACK) + p(f"{v:>4}", c, bold=True))
    print()

    # Findings: max 3, one headline + one fix each
    findings = _top_findings(rep, zh)
    if magpie_dir and magpie_dir.strip() and "magpie" not in (rep.get("surfaces") or []):
        mp = Path(os.path.expanduser(magpie_dir))
        if not mp.exists():
            msg = f"指定的 --magpie-dir 不存在：{mp}" if zh else f"Specified --magpie-dir does not exist: {mp}"
        else:
            msg = (
                f"指定的 --magpie-dir ({mp}) 下未找到 usage.jsonl / claude-accounts / settings.json"
                if zh
                else f"No usage.jsonl / claude-accounts / settings.json found under --magpie-dir ({mp})"
            )
        print(ind + p("! " + msg, TIER_RGB["medium"], bold=True))
        print(
            ind
            + "  "
            + p(
                "Docker 部署（ghcr.io/yetone/magpie）数据在挂载卷的 magpie/ 子目录下，先查宿主机路径："
                if zh
                else "Magpie Docker (ghcr.io/yetone/magpie) stores data inside <host_mount>/magpie/; find it with:",
                C_MUTED,
            )
        )
        print(ind + "  " + p("docker inspect <容器名> --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}'" if zh else "docker inspect <container> --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}'", C_CYAN))
        print()
    if no_surface:
        print(ind + p("○ " + ("本机没找到 Claude 使用记录（以下 0 分仅代表无数据，不代表安全）" if zh else "No Claude usage found here (0 means no data, not verified safe)"), TIER_RGB["medium"], bold=True))
        if sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
            print(ind + "  " + p("已以 root 自动扫描 /root、/home/* 与 Docker Magpie 挂载卷；如自定义目录请指定：" if zh else "Scanned /root, /home/* & Docker Magpie mounts as root; for custom paths pass:", C_MUTED))
        print(ind + "  " + p("Magpie Docker 挂载卷：" if zh else "Magpie Docker mount:    ", C_MUTED) + p("--magpie-dir /var/lib/docker/volumes/<卷名>/_data/magpie" if zh else "--magpie-dir /var/lib/docker/volumes/<vol>/_data/magpie", C_CYAN))
        print(ind + "  " + p("Claude Code 自定义目录：" if zh else "Custom Claude Code dir: ", C_MUTED) + p("--claude-dir <配置目录>" if zh else "--claude-dir <config dir>", C_CYAN))
        if findings:
            print()
    if not findings:
        if not no_surface:
            print(ind + p("✓ " + ("没有命中高危行为" if zh else "No risky behavior found"), TIER_RGB["low"], bold=True))
    else:
        for bad, pts, head, act in findings[:3]:
            c = TIER_RGB["high"] if bad else TIER_RGB["medium"]
            pts_s = f"+{pts}" if pts else ""
            room = max(2, W - 2 - _disp_w(head) - len(pts_s))
            print(ind + p("●", c) + " " + p(head, C_INK, bold=True) + " " * room + p(pts_s, c, bold=True))
            print(ind + "  " + p("→ " + act, C_MUTED))
        if len(findings) > 3:
            more = len(findings) - 3
            print(ind + "  " + p(f"还有 {more} 项 · 见完整报告" if zh else f"+{more} more in the full report", C_MUTED))
    print()

    # Footer: report link + privacy hint
    print(ind + p("─" * W, C_TRACK))
    if url:
        print(ind + p("报告  " if zh else "Report  ", C_MUTED) + p(url, C_CYAN, under=True))
    else:
        print(ind + p("离线模式 · 未上传任何数据" if zh else "Offline mode · nothing uploaded", C_MUTED))
    print(ind + p("仅本地统计 · 绝不读聊天/密钥" if zh else "Local counts only · never reads chats or keys", C_MINT))
    print()


def _send_os_notification(title: str, body: str) -> bool:
    try:
        if sys.platform == "darwin":
            script = "on run argv\n  display notification (item 2 of argv) with title (item 1 of argv) sound name \"Glass\"\nend run"
            subprocess.run(["osascript", "-e", script, title[:120], body[:240]], check=False, timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        if sys.platform.startswith("linux") and shutil.which("notify-send"):
            subprocess.run(["notify-send", title[:120], body[:240]], check=False, timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        if sys.platform == "win32":
            ps = (
                "Add-Type -AssemblyName System.Windows.Forms;"
                "$n = New-Object System.Windows.Forms.NotifyIcon;"
                "$n.Icon = [System.Drawing.SystemIcons]::Warning;"
                "$n.Visible = $true;"
                "$n.ShowBalloonTip(8000, $env:NBG_TITLE, $env:NBG_BODY, [System.Windows.Forms.ToolTipIcon]::Warning);"
                "Start-Sleep -Seconds 2; $n.Dispose()"
            )
            env = {**os.environ, "NBG_TITLE": title[:120], "NBG_BODY": body[:240]}
            subprocess.run(["powershell", "-NoProfile", "-Command", ps], env=env, check=False, timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
    except Exception:
        return False
    return False


def _save_local_guard_script(lang: str, guard_home: Path = GUARD_HOME) -> Path:
    guard_home.mkdir(parents=True, exist_ok=True)
    target = guard_home / "guard.py"
    src_file = getattr(sys.modules[__name__], "__file__", "") or ""
    if src_file and src_file != "<stdin>" and os.path.isfile(src_file):
        if Path(src_file).resolve() != target.resolve():
            shutil.copyfile(src_file, target)
    else:
        url = f"{SITE_BASE}/api/diagnostics/behavior-cli?lang={'en' if lang == 'en' else 'zh'}"
        req = urllib.request.Request(url, headers={"User-Agent": f"nodera-ban-guard/{CLI_VERSION}"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            target.write_bytes(resp.read())
    try:
        os.chmod(target, 0o755)
    except OSError:
        pass
    return target


CUSTOM_DIR_KEYS = ("claude_dir", "magpie_dir", "desktop_dir", "desktop_log_dir")


def _write_guard_config(guard_home: Path, cfg: dict[str, Any]) -> None:
    """Merge into config.json so custom dirs from an earlier install survive a re-install / --update."""
    guard_home.mkdir(parents=True, exist_ok=True)
    cur = _read_json(guard_home / "config.json")
    merged = {**(cur if isinstance(cur, dict) else {}), **{k: v for k, v in cfg.items() if v is not None}}
    (guard_home / "config.json").write_text(json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _guard_cfg(install_id: str, share: bool, lang: str, dirs: dict[str, str | None] | None) -> dict[str, Any]:
    cfg: dict[str, Any] = {"install_id": install_id, "share": share, "lang": lang, "interval_s": 7200}
    for k in CUSTOM_DIR_KEYS:
        v = (dirs or {}).get(k)
        if v is not None:
            cfg[k] = v
    return cfg


def self_update(lang: str, guard_home: Path = GUARD_HOME, source: str | None = None) -> int:
    """Refresh guard.py in place from the site (or --update-source). config.json + install-id untouched."""
    cfg = _read_json(guard_home / "config.json")
    if isinstance(cfg, dict) and cfg.get("lang") in ("zh", "en"):
        lang = str(cfg["lang"])
    zh = lang == "zh"
    p = _Paint()
    target = guard_home / "guard.py"
    ver_re = re.compile(r'^CLI_VERSION = "([^"]+)"', re.M)
    old_ver = ""
    try:
        m_old = ver_re.search(target.read_text(encoding="utf-8", errors="ignore")) if target.is_file() else None
        old_ver = m_old.group(1) if m_old else ""
    except OSError:
        pass
    src = source or f"{SITE_BASE}/api/diagnostics/behavior-cli?lang={'en' if lang == 'en' else 'zh'}"
    try:
        if re.match(r"^https?://", src):
            req = urllib.request.Request(src, headers={"User-Agent": f"nodera-ban-guard/{CLI_VERSION}"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = resp.read()
        else:
            body = Path(os.path.expanduser(src)).read_bytes()
        text = body.decode("utf-8")
        m_new = ver_re.search(text)
        if not text.startswith("#!") or not m_new or "def main(" not in text or "NODERA" not in text[:400]:
            raise ValueError("not a NODERA guard script")
        compile(text, str(target), "exec")
    except Exception:
        print(p("✗ " + ("更新失败：下载或校验没通过，原脚本未改动" if zh else "Update failed: download or check did not pass; old script kept"), TIER_RGB["high"], bold=True))
        return 1
    new_ver = m_new.group(1)
    guard_home.mkdir(parents=True, exist_ok=True)
    tmp = guard_home / ".guard.py.tmp"
    tmp.write_text(text, encoding="utf-8")
    try:
        os.chmod(tmp, 0o755)
    except OSError:
        pass
    os.replace(tmp, target)
    was = (f"（原 v{old_ver}）" if zh else f" (was v{old_ver})") if old_ver else ""
    kept = "配置与安装 ID 已保留" if zh else "config + install ID kept"
    if old_ver == new_ver:
        print(p("✓ " + (f"已是最新 v{new_ver}" if zh else f"Already on v{new_ver}"), TIER_RGB["low"], bold=True) + p(f"  {kept}", C_MUTED))
    else:
        print(p("✓ " + (f"已更新到 v{new_ver}" if zh else f"Updated to v{new_ver}") + was, TIER_RGB["low"], bold=True) + p(f"  {kept}", C_MUTED))
    print(p(f"  {target}", C_MUTED))
    return 0


def install_watch(lang: str, share: bool, guard_home: Path = GUARD_HOME, dirs: dict[str, str | None] | None = None) -> int:
    zh = lang == "zh"
    install_id = _get_or_create_install_id(guard_home)
    script_path = _save_local_guard_script(lang, guard_home)
    py_exe = sys.executable or shutil.which("python3") or "python3"
    _write_guard_config(guard_home, _guard_cfg(install_id, share, lang, dirs))

    if sys.platform == "darwin":
        plist_dir = Path.home() / "Library" / "LaunchAgents"
        plist_dir.mkdir(parents=True, exist_ok=True)
        plist = plist_dir / f"{LAUNCH_LABEL}.plist"
        log_path = guard_home / "watch.log"
        plist.write_text(
            f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>{LAUNCH_LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{py_exe}</string><string>{script_path}</string><string>--watch-tick</string></array>
  <key>StartInterval</key><integer>7200</integer>
  <key>RunAtLoad</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>{log_path}</string>
  <key>StandardErrorPath</key><string>{log_path}</string>
</dict></plist>
""",
            encoding="utf-8",
        )
        uid = os.getuid()
        subprocess.run(["launchctl", "bootout", f"gui/{uid}/{LAUNCH_LABEL}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(plist)], check=False)
    elif sys.platform.startswith("linux"):
        cur = ""
        try:
            cur = subprocess.check_output(["crontab", "-l"], stderr=subprocess.DEVNULL).decode("utf-8", "ignore")
        except Exception:
            cur = ""
        lines = [ln for ln in cur.splitlines() if "nodera-ban-guard" not in ln]
        lines.append(f"0 */2 * * * {py_exe} {script_path} --watch-tick >> {guard_home / 'watch.log'} 2>&1 # nodera-ban-guard")
        subprocess.run(["crontab", "-"], input=("\n".join(lines) + "\n").encode("utf-8"), check=False)
    elif sys.platform == "win32":
        subprocess.run(
            ["schtasks", "/Create", "/F", "/TN", "NoderaBanGuard", "/SC", "HOURLY", "/MO", "2",
             "/TR", f'"{py_exe}" "{script_path}" --watch-tick'],
            check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    p = _Paint()
    if zh:
        print(p("✓ 后台守护已开启", TIER_RGB["low"], bold=True) + p("  每 2 小时静默检查，高危才弹窗", C_MUTED))
        print(p(f"  上传 {'开 · 每天 ≤1 次纯数字' if share else '关 · 纯本地'}   卸载  {py_exe} {script_path} --uninstall-watch", C_MUTED))
    else:
        print(p("✓ Background watch on", TIER_RGB["low"], bold=True) + p("  silent check every 2h · alerts only on high risk", C_MUTED))
        print(p(f"  Upload {'on · ≤1 numeric ping/day' if share else 'off · local only'}   Uninstall  {py_exe} {script_path} --uninstall-watch", C_MUTED))
    return 0


def uninstall_watch(lang: str, guard_home: Path = GUARD_HOME) -> int:
    zh = lang == "zh"
    if sys.platform == "darwin":
        uid = os.getuid()
        subprocess.run(["launchctl", "bootout", f"gui/{uid}/{LAUNCH_LABEL}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        plist = Path.home() / "Library" / "LaunchAgents" / f"{LAUNCH_LABEL}.plist"
        if plist.exists():
            plist.unlink()
    elif sys.platform.startswith("linux"):
        try:
            cur = subprocess.check_output(["crontab", "-l"], stderr=subprocess.DEVNULL).decode("utf-8", "ignore")
            lines = [ln for ln in cur.splitlines() if "nodera-ban-guard" not in ln]
            subprocess.run(["crontab", "-"], input=("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), check=False)
        except Exception:
            pass
    elif sys.platform == "win32":
        subprocess.run(["schtasks", "/Delete", "/F", "/TN", "NoderaBanGuard"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("✓ 后台守护已卸载" if zh else "✓ Background watch removed")
    return 0


def _hook_targets(claude_dir: str | None) -> list[Path]:
    """Explicit dir only; otherwise the active profile plus every ~/.claude-* profile of THIS user."""
    if claude_dir is not None:
        return [Path(os.path.expanduser(claude_dir))] if claude_dir.strip() else []
    out = [_default_claude_dir()]
    for d in _discover_claude_dirs(None, all_users=False):
        if all(d.resolve() != o.resolve() for o in out):
            out.append(d)
    return out


def install_hook(lang: str, share: bool, claude_dir: str | None, guard_home: Path = GUARD_HOME, dirs: dict[str, str | None] | None = None) -> int:
    zh = lang == "zh"
    install_id = _get_or_create_install_id(guard_home)
    script_path = _save_local_guard_script(lang, guard_home)
    py_exe = sys.executable or shutil.which("python3") or "python3"
    _write_guard_config(guard_home, _guard_cfg(install_id, share, lang, dirs))
    hook_cmd = f"{py_exe} {script_path} --hook-tick"
    targets = _hook_targets(claude_dir)
    for c_path in targets:
        c_path.mkdir(parents=True, exist_ok=True)
        settings_p = c_path / "settings.json"
        data = _read_json(settings_p)
        if not isinstance(data, dict):
            data = {}
        hooks = data.setdefault("hooks", {})
        if not isinstance(hooks, dict):
            hooks = {}
            data["hooks"] = hooks
        ss = hooks.setdefault("SessionStart", [])
        if not isinstance(ss, list):
            ss = []
            hooks["SessionStart"] = ss
        already = any(
            isinstance(entry, dict)
            and any(isinstance(h, dict) and "--hook-tick" in str(h.get("command") or "") for h in (entry.get("hooks") or []))
            for entry in ss
        )
        if not already:
            ss.append({"hooks": [{"type": "command", "command": hook_cmd}]})
            settings_p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    p = _Paint()
    n_t = len(targets)
    if zh:
        print(p("✓ 启动钩子已安装", TIER_RGB["low"], bold=True) + p(("" if n_t <= 1 else f"（{n_t} 个配置目录）") + "  Claude Code 启动时检查，正常零输出", C_MUTED))
        print(p(f"  卸载  {py_exe} {script_path} --uninstall-hook", C_MUTED))
    else:
        print(p("✓ Claude Code hook installed", TIER_RGB["low"], bold=True) + p(("" if n_t <= 1 else f" ({n_t} profiles)") + "  checks on start · silent when OK", C_MUTED))
        print(p(f"  Uninstall  {py_exe} {script_path} --uninstall-hook", C_MUTED))
    return 0


def uninstall_hook(lang: str, claude_dir: str | None) -> int:
    zh = lang == "zh"
    for c_path in _hook_targets(claude_dir):
        settings_p = c_path / "settings.json"
        data = _read_json(settings_p)
        if isinstance(data, dict) and isinstance(data.get("hooks"), dict) and isinstance(data["hooks"].get("SessionStart"), list):
            data["hooks"]["SessionStart"] = [
                entry for entry in data["hooks"]["SessionStart"]
                if not (
                    isinstance(entry, dict)
                    and any(isinstance(h, dict) and "--hook-tick" in str(h.get("command") or "") for h in (entry.get("hooks") or []))
                )
            ]
            settings_p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("✓ 启动钩子已移除" if zh else "✓ Claude Code hook removed")
    return 0


def run_background_tick(
    mode: str,
    claude_dir: str | None,
    desktop_dir: str | None,
    desktop_log_dir: str | None,
    guard_home: Path = GUARD_HOME,
    magpie_dir: str | None = None,
) -> int:
    cfg = _read_json(guard_home / "config.json")
    if not isinstance(cfg, dict):
        cfg = {}
    lang = str(cfg.get("lang") or DEFAULT_LANG)
    share = bool(cfg.get("share", False))
    install_id = str(cfg.get("install_id") or _get_or_create_install_id(guard_home))

    def pick(arg: str | None, key: str) -> str | None:
        v = arg if arg is not None else cfg.get(key)
        return str(v) if v is not None else None

    # CLI flags win; otherwise the dirs saved at install time (custom --claude-dir / --magpie-dir survive).
    claude_dir = pick(claude_dir, "claude_dir")
    desktop_dir = pick(desktop_dir, "desktop_dir") or _default_desktop_dir()
    desktop_log_dir = pick(desktop_log_dir, "desktop_log_dir") or _default_desktop_log_dir()
    eff_magpie_dir = pick(magpie_dir, "magpie_dir")
    state_p = guard_home / "watch-state.json"
    st = _read_json(state_p) or {}
    now = time.time()

    # In hook mode, throttle to at most once every 2 hours so Claude Code starts instantly
    if mode == "hook" and (now - float(st.get("last_check_ts") or 0)) < 7200:
        return 0

    rep = evaluate_local(
        claude_dir, desktop_dir, desktop_log_dir, lang,
        magpie_dir=eff_magpie_dir,
        run_mode=mode, telemetry_consent=share, install_id=install_id,
    )
    prev_level = str(st.get("last_level") or "OK")
    escalated = LEVEL_RANK[rep["level"]] > LEVEL_RANK.get(prev_level, 0) and rep["level"] in ("HIGH", "CRITICAL")
    sig_key = "|".join(sorted(s["code"] for s in rep["signals"]))

    # Upload heartbeat ONLY if opted in AND (24h elapsed OR severity escalated)
    url = st.get("last_url")
    if share and (escalated or (now - float(st.get("last_upload_ts") or 0)) >= 86400):
        new_url, _ = _upload_report(rep)
        if new_url:
            url = new_url
            st["last_upload_ts"] = now
            st["last_url"] = new_url

    # Alert user ONLY on HIGH / CRITICAL (12h dedup per signal set)
    if rep["level"] in ("HIGH", "CRITICAL"):
        zh = lang == "zh"
        tier_c = SHORT_COPY["tiers"][_risk_tier(int(rep["riskScore"]))]
        tier_lbl = tier_c["zh"] if zh else tier_c["en"]
        top = _top_findings(rep, zh)
        top_head, top_act = (top[0][2], top[0][3]) if top else ("", "")
        top_msg = f"{top_head} → {top_act}" if top_head else ""
        if mode == "hook":
            if zh:
                print(f"⚠ NODERA 防封 · {tier_lbl} {rep['riskScore']}/100 · {top_msg}" + (f" · {url}" if url else ""))
            else:
                print(f"⚠ NODERA Ban-Guard [{rep['level']} {rep['riskScore']}/100] {top_msg}" + (f" · {url}" if url else ""))
        else:
            last_alert_ts = float(st.get("last_alert_ts") or 0)
            last_alert_sig = str(st.get("last_alert_sig") or "")
            if (now - last_alert_ts) >= 43200 or sig_key != last_alert_sig:
                title = f"NODERA 防封 · {tier_lbl} {rep['riskScore']}/100" if zh else f"NODERA · {tier_lbl} {rep['riskScore']}/100"
                _send_os_notification(title, top_msg or (f"{len(rep['signals'])} 项高危行为" if zh else f"{len(rep['signals'])} high-risk signals"))
                st["last_alert_ts"] = now
                st["last_alert_sig"] = sig_key

    st["last_check_ts"] = now
    st["last_level"] = rep["level"]
    try:
        guard_home.mkdir(parents=True, exist_ok=True)
        state_p.write_text(json.dumps(st, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="NODERA · Claude anti-ban check (Desktop + CLI + Magpie, read-only)")
    ap.add_argument("--lang", choices=["zh", "en"], default=os.environ.get("NODERA_LANG") or DEFAULT_LANG)
    ap.add_argument("--claude-dir", default=None, help="Claude Code config dir (default: ~/.claude + every ~/.claude-* profile)")
    ap.add_argument("--desktop-dir", default=None)
    ap.add_argument("--desktop-log-dir", default=None)
    ap.add_argument("--magpie-dir", default=None, help="Magpie config/data dir (default: auto-discover ~/.config/magpie)")
    ap.add_argument("--guard-home", default=str(GUARD_HOME))
    ap.add_argument("--share", action="store_true", help="Explicitly opt in to anonymous numeric telemetry")
    ap.add_argument("--no-upload", "--local-only", dest="no_upload", action="store_true", help="Local offline mode only (no upload)")
    ap.add_argument("--install-watch", action="store_true", help="Install 2h background anti-ban guardian (macOS/Linux/Windows)")
    ap.add_argument("--uninstall-watch", action="store_true", help="Remove background anti-ban guardian")
    ap.add_argument("--install-hook", action="store_true", help="Install Claude Code SessionStart warning hook")
    ap.add_argument("--uninstall-hook", action="store_true", help="Remove Claude Code SessionStart hook")
    ap.add_argument("--watch-tick", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--hook-tick", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--update", action="store_true", help="Refresh ~/.nodera-ban-guard/guard.py to the latest version (keeps config)")
    ap.add_argument("--update-source", default=None, help=argparse.SUPPRESS)
    ap.add_argument("--status", choices=["healthy", "rate_limited", "banned"], default=None, help="Optionally report current account status to calibrate thresholds")
    ap.add_argument("--plan", choices=["free", "pro", "max_5x", "max_20x", "team_enterprise", "unsure"], default="unsure", help="Optional Claude plan paired with --status")
    ap.add_argument("--no-prompt", action="store_true", help="Skip the 1-key terminal calibration prompt")
    ap.add_argument("--json", action="store_true", help="Print JSON output only")
    args = ap.parse_args(argv)

    g_home = Path(os.path.expanduser(args.guard_home))
    custom_dirs = {
        "claude_dir": args.claude_dir,
        "magpie_dir": args.magpie_dir,
        "desktop_dir": args.desktop_dir,
        "desktop_log_dir": args.desktop_log_dir,
    }

    if args.update:
        return self_update(args.lang, g_home, args.update_source)
    if args.uninstall_watch:
        return uninstall_watch(args.lang, g_home)
    if args.uninstall_hook:
        return uninstall_hook(args.lang, args.claude_dir)
    if args.watch_tick:
        return run_background_tick("watch", args.claude_dir, args.desktop_dir, args.desktop_log_dir, g_home, args.magpie_dir)
    if args.hook_tick:
        return run_background_tick("hook", args.claude_dir, args.desktop_dir, args.desktop_log_dir, g_home, args.magpie_dir)

    share = not args.no_upload
    if args.install_watch:
        rc = install_watch(args.lang, share, g_home, custom_dirs)
        if rc != 0:
            return rc
    if args.install_hook:
        rc = install_hook(args.lang, share, args.claude_dir, g_home, custom_dirs)
        if rc != 0:
            return rc

    install_id = _get_or_create_install_id(g_home) if share else None
    rep = evaluate_local(
        args.claude_dir,
        args.desktop_dir or _default_desktop_dir(),
        args.desktop_log_dir or _default_desktop_log_dir(),
        args.lang,
        magpie_dir=args.magpie_dir,
        run_mode="watch" if args.install_watch else "hook" if args.install_hook else "oneshot",
        telemetry_consent=share,
        install_id=install_id,
    )
    url, report_id = (None, None) if args.no_upload else _upload_report(rep)
    am = rep.get("accountMeta") or {}
    age_days_raw = am.get("accountAgeDays") if isinstance(am.get("accountAgeDays"), int) else am.get("subscriptionAgeDays")
    auto_age_bucket = _age_bucket_from_days(age_days_raw if isinstance(age_days_raw, int) else None)
    outcome_saved: str | None = None
    if report_id and args.status:
        if _submit_outcome(report_id, args.status, args.plan, auto_age_bucket):
            outcome_saved = args.status
    if args.json:
        out = {**rep, "reportUrl": url, **({"reportId": report_id} if report_id else {}), **({"outcomeSubmitted": outcome_saved} if outcome_saved else {})}
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        _print_report(rep, url, magpie_dir=args.magpie_dir)
        p = _Paint()
        zh = rep["lang"] == "zh"
        if outcome_saved:
            print("  " + p("✓ " + ("已匿名记录账号状态，谢谢帮助校准风控阈值" if zh else "Account status recorded anonymously — thanks"), TIER_RGB["low"], bold=True))
            print()
        elif (
            report_id
            and not args.no_prompt
            and not args.install_watch
            and not args.install_hook
            and sys.stdout.isatty()
            and bool(rep.get("surfaces"))
        ):
            picked, picked_plan = _prompt_outcome_tty(rep["lang"])
            eff_plan = args.plan if args.plan != "unsure" else picked_plan
            if picked and _submit_outcome(report_id, picked, eff_plan, auto_age_bucket):
                print("  " + p("✓ " + ("已匿名记录，谢谢帮助校准风控阈值" if zh else "Recorded anonymously — thanks for helping calibrate"), TIER_RGB["low"], bold=True))
                print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
