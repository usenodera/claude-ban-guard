# claude-ban-guard

**零依赖、纯只读的 Claude 账号健康与防封行为自检工具 —— 支持 Claude Desktop、Claude Code CLI（含多配置目录）与 Magpie 转发网关。**

<p align="left">
  <a href="https://github.com/usenodera/claude-ban-guard/stargazers"><img src="https://img.shields.io/github/stars/usenodera/claude-ban-guard?style=flat-square&logo=github&color=a4f6c3" alt="GitHub Stars" /></a>
  <a href="https://pypi.org/project/claude-ban-guard/"><img src="https://img.shields.io/pypi/v/claude-ban-guard?style=flat-square&logo=pypi&color=67e8f9" alt="PyPI" /></a>
  <a href="https://github.com/usenodera/claude-ban-guard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/usenodera/claude-ban-guard/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/python-3.9%2B%20stdlib%20only-34d399?style=flat-square" alt="Python 3.9+ stdlib only" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License" /></a>
</p>

[English README](./README.en.md) · [在线 IP + 行为联合体检](https://usenodera.com/zh/claude-check) · [实时社区风控雷达](https://usenodera.com/zh/claude-radar) · [官网源码 & SHA-256 校验](https://usenodera.com/zh/open-source)

> 如果这个工具帮你排出了隐形封号雷或省下一个 Pro / Max / Ultra 账号，欢迎点一下右上角 **⭐ Star** 支持一下，让更多 Claude Code / Magpie 开发者搜到它。

![claude-ban-guard 终端体检效果](./docs/demo.svg)

---

## 为什么做这个工具

过去 7 天我们统计了 **2,700+ 份**社区真实 Claude 体检样本（见[实时风控雷达](https://usenodera.com/zh/claude-radar)），**60% 的出口落在 B/C/D 风险区间**，提交反馈的用户中 **65% 曾经历过封号或停用**。

很多正经付费的 Claude Pro / Max / Ultra 开发者突然撞 429、限流甚至遇到 `"organization has been disabled"` / `"oauth_org_not_allowed"`，往往不是故意违规，而是本地环境里藏着自己没注意到的隐形雷：

- **新号冷启动直接拉满**：刚注册/开订阅不到 7 天的新号就开 4+ 并发、`bypassPermissions` 无人值守跑重旗舰模型
- **多配置目录撞限接力（CLI Quota Hopping）**：`~/.claude` 撞 5h 429 后 2 小时内直接切到 `~/.claude-max2` / `Magpie` 另一个号继续跑
- **Shell 残留旧 `ANTHROPIC_API_KEY`**：静默覆盖 Claude Code OAuth 登录，触发“假封号”报错
- **代理断流风暴与出口漂移**：频繁出现 `ECONNRESET`、后台 Agent 失控重试循环，或凌晨 1–7 点 24/7 机器曲线

`claude-ban-guard` 2 秒扫完本地统计元数据，按 **5 个维度给出 0–100 风险评分** 和可直接复制执行的修复建议。

---

## 隐私硬承诺

- **100% Python 3 标准库（Python 3.9+）**：零第三方依赖，无需 `pip` 装任何外部包，单文件源码 [`src/claude_ban_guard/cli.py`](./src/claude_ban_guard/cli.py) 随时可逐行审计。
- **纯只读、零额外请求 Anthropic**：绝不向 `api.anthropic.com` 或 `claude.ai` 发任何探测请求。
- **绝不读聊天内容与密钥**：不读 prompt、对话正文、代码 diff、邮箱、组织名、Cookie、API Key 明文或 OAuth Token（安全拒答仅统计 API 顶层 `stop_reason == "refusal"` 元数据；新号年龄仅换算为整数天数）。
- **离线模式一等公民**：加 `--local-only`（或 `--no-upload`）100% 不联网；默认模式下也仅上传脱敏后的纯数字/枚举计数，用于生成带交互式降分模拟器的在线报告。

---

## 快速开始（macOS / Linux / Windows 通用）

### 方式一：PyPI 一键运行（`uvx` / `pip`，支持 OIDC 签名溯源）
```bash
# 无需安装，uvx 一行离线运行
uvx claude-ban-guard --local-only

# 或 pip 安装后全局调用
pip install claude-ban-guard
claude-ban-guard --local-only
```

### 方式二：系统自带 Python 3 零安装直跑
```bash
# 纯离线本地体检（不上传任何数据）
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli" | python3 - --local-only

# 生成带交互式降分模拟器的在线报告
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli" | python3
```

Windows PowerShell：
```powershell
iwr -useb "https://usenodera.com/api/diagnostics/behavior-cli" | python - --local-only
```

### 方式三：克隆本仓库本地运行（100% 离线可审计）
```bash
git clone https://github.com/usenodera/claude-ban-guard.git
cd claude-ban-guard
python3 src/claude_ban_guard/cli.py --local-only
```

### 方式三：Linux 服务器 / Docker 跑 Magpie 转发
脚本会自动发现 `~/.config/magpie`、`$XDG_CONFIG_HOME/magpie`、Windows `%APPDATA%` / `%LOCALAPPDATA%\magpie`、Linux `/home/*/.config/magpie` / `/opt/magpie*` / `/srv/magpie*` / `/data/magpie` / `/var/lib/magpie`，并扫描 `usage.jsonl` 与轮转日志 `usage-*.jsonl`（含自定义中转跑 Claude 模型）。Docker 挂载卷或自定义路径显式传 `--magpie-dir`：
```bash
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli" | python3 - --local-only --magpie-dir /你的magpie数据目录
```

### 方式四：24/7 静默后台守护 / Claude Code 启动钩子
```bash
# 每 2 小时静默复测，只有高危/极危才系统弹窗（加 --local-only 纯本地不上传）
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli" | python3 - --install-watch --local-only

# 安装到 Claude Code SessionStart 钩子，正常零输出
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli" | python3 - --install-hook --local-only

# 原地升级已安装的本地守护脚本到最新版（保留配置与安装 ID）
python3 ~/.nodera-ban-guard/guard.py --update
```

> 常用参数：`--lang en` 切英文输出；`--json` 输出结构化 JSON；`--no-prompt` 跳过终端 1 键校准提示；`--status healthy|rate_limited|banned --plan pro|max_5x|max_20x|free` 非交互上报校准状态。

---

## 常见 Claude 报错对照表：真封号 vs 到期 / 误报

很多人看到报错就以为被封号了，`claude-ban-guard v1.6` 会帮你精准区分：

| 本地日志报错特征 | 真实原因 | 是否真封号 | 建议动作 |
|---|---|---|---|
| `This organization has been disabled` + `Reference: TS-...` | Trust & Safety 封禁 | **是（CRITICAL）** | 先 `env \| grep ANTHROPIC` 排除旧 API Key，确认后走官方 appeal |
| `oauth_org_not_allowed` / `Your organization has disabled Claude subscription access for Claude Code` | **订阅到期取消**或组织管理员关闭 Claude Code 授权 | **不一定（常见于到期）** | 先登 `claude.ai/settings/billing` 核对续费/到期状态，别急着判死刑 |
| `OAuth token has been revoked` | 凭证被吊销 | **高危预警** | 重新 `/login`，反复吊销立刻停掉自动化与代理切换 |
| `Login expired` / `OAuth token has expired` | 正常会话过期 | **否** | 执行 `/login` 即可，别急着换号 |
| `Credit balance is too low` / `402` | 余额或额外用量耗尽 | **否** | 去账单页充值，别切号绕过 |
| `Third-party apps now draw from your extra usage` | 客户端或中转被识别为第三方 | **风险预警** | 换回官方客户端或改走 API Key |
| `Connection dropped (ECONNRESET)` 频繁出现 | 代理链路抖动 / 中途切出口 IP | **风险预警** | 锁定单一住宅静态节点，关闭自动测速切线 |
| `429 rate_limit` / `5-hour limit` | 撞 5 小时或周限额 | **否（但切号高危）** | 立刻停手等冷却，**切忌马上换另一个号接力** |

---

## 覆盖的 5 大检测维度（v1.6）

| 维度 | 核心检测项 |
|---|---|
| **同机多号 & 网关** | Desktop 同设备多号、5h 顶满切号、多套 `CLAUDE_CONFIG_DIR` 活跃目录、**CLI 多目录 2h 内撞限接力 (`cli_quota_hopping`)**、**新号冷启动重烧 (`new_account_heavy_burn`, ≤7d/≤3d)**、Magpie 多号池化与 429 自动 failover（含自定义中转与轮转日志） |
| **作息节奏** | 24h 活跃小时过宽（24/7 机器特征）、凌晨 1–7 点高频、缺少人类睡眠静默窗口、定时脚本式极低间隔方差 |
| **用量消耗** | 5h / 24h 会话与真实 API 请求突刺、单小时峰值请求、输出与未缓存输入 Token、Opus / Fable 重旗舰模型集中度、单会话上下文超 3M、周/5h 配额见顶 |
| **并发扇出** | 多会话重叠峰值并发、24h 子代理（subagent）大量扇出 |
| **报错与配置体检** | 429 限流突刺、30 分钟失控重试、401/403 认证失败、区分真封号 (`TS-`) vs 订阅到期 (`oauth_org_not_allowed`) vs 余额/过期、**纯元数据 `stop_reason == "refusal"` 安全拒答**、**24h `ECONNRESET` 代理断流风暴**、`bypassPermissions` 无人值守提醒、残留 `ANTHROPIC_API_KEY`、非官方 `ANTHROPIC_BASE_URL` 分类、`cc-switch`/`CLIProxyAPI`/`sub2api` 检测 |

---

## 作为 AI Agent Skill 使用

仓库根目录自带标准 [`SKILL.md`](./SKILL.md)，兼容 Claude Code、Cursor、Codex 与 Antigravity，可直接让 Agent 在排查 429、断流或认证报错时自动跑 `--local-only --json` 自检。

---

## 配套免费在线工具

- **IP 纯净度 + 行为联合体检**：[usenodera.com/zh/claude-check](https://usenodera.com/zh/claude-check) — 浏览器出口 IP 检测（机房/VPN/WebRTC/地区）+ 本地行为联合研判 + What-If 勾选降分模拟器。
- **社区实时风控雷达**：[usenodera.com/zh/claude-radar](https://usenodera.com/zh/claude-radar) — 基于近 7 天真实匿名体检样本每小时刷新。
- **官网源码 & SHA-256 逐行审计**：[usenodera.com/zh/open-source](https://usenodera.com/zh/open-source) — 实时对照线上脚本 SHA-256 校验值。

---

## 参与贡献与开源协议

MIT License · 由 [NODERA](https://usenodera.com/zh/claude-check) 维护。
欢迎点 **⭐ Star** 收藏，也欢迎提 [Issue](https://github.com/usenodera/claude-ban-guard/issues) 补充你用到的转发网关路径或匿名封号/误报样本！
