# claude-ban-guard

**零依赖、纯只读的 Claude 账号健康与防封行为自检工具 —— 支持 Claude Desktop、Claude Code CLI（含多配置目录）与 Magpie 转发网关。**

[English README](./README.en.md) · [在线 IP + 行为联合体检](https://usenodera.com/zh/claude-check) · [实时社区风控雷达](https://usenodera.com/zh/claude-radar) · [官网源码 & SHA-256 校验](https://usenodera.com/zh/open-source)

---

## 为什么做这个工具

过去 7 天我们统计了 **2,000+ 份**社区真实 Claude 体检样本（见[实时风控雷达](https://usenodera.com/zh/claude-radar)），**60% 的出口落在 B/C/D 风险区间**，问卷用户中 **66% 曾经历过封号或停用**。

很多正经付费的 Claude Pro / Max / Ultra 开发者突然撞 429、限流甚至遇到 `"organization has been disabled"`，往往不是故意违规，而是本地环境里藏着自己没注意到的隐形雷：

- Shell 或 `.env` 里残留过期组织的 `ANTHROPIC_API_KEY`，静默覆盖 OAuth 触发“假封号”报错
- 后台 Agent / 子代理出现失控重试循环，30 分钟狂撞 429，或定时脚本把账号刷成 24/7 机器人曲线
- 单会话上下文滚雪球超 3M / 未缓存输入暴涨，迅速打穿 5h 与 7d 配额墙
- 同机 Claude Desktop 绑定多号、多套 `CLAUDE_CONFIG_DIR`（`~/.claude-*`）混跑，或在 Linux / Docker 上跑 **Magpie 转发**开了 429 自动 failover 切号接力

`claude-ban-guard` 2 秒扫完本地统计元数据，按 **5 个维度给出 0–100 风险评分** 和可直接复制执行的修复建议。

---

## 隐私硬承诺

- **100% Python 3 标准库（Python 3.9+）**：零第三方依赖，无需 `pip` 装任何外部包，单文件源码 [`src/claude_ban_guard/cli.py`](./src/claude_ban_guard/cli.py) 随时可逐行审计。
- **纯只读、零额外请求 Anthropic**：绝不向 `api.anthropic.com` 或 `claude.ai` 发任何探测请求。
- **绝不读聊天内容与密钥**：不读 prompt、对话文本、代码 diff、Cookie、API Key 明文或 OAuth Token（多配置目录活跃度仅用 `stat()` 读 mtime，绝不打开文件）。
- **离线模式一等公民**：加 `--local-only`（或 `--no-upload`）100% 不联网；默认模式下也仅上传脱敏后的纯数字计数，用于生成带交互式降分模拟器的在线报告。

---

## 快速开始（macOS / Linux / Windows 通用）

### 方式一：一行命令直接跑（系统自带 Python 3，推荐）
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

### 方式二：克隆本仓库本地运行（100% 离线可审计）
```bash
git clone https://github.com/usenodera/claude-ban-guard.git
cd claude-ban-guard
python3 src/claude_ban_guard/cli.py --local-only
```

### 方式三：Linux 服务器 / Docker 跑 Magpie 转发
脚本会自动发现 `~/.config/magpie`、`$XDG_CONFIG_HOME/magpie`、Linux root 下的 `/home/*/.config/magpie` 以及同级多套 `~/.claude-*` 配置目录。如 Magpie 跑在 Docker 挂载卷或自定义路径，显式传入 `--magpie-dir` 即可：
```bash
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli" | python3 - --local-only --magpie-dir /你的magpie数据目录
```

### 方式四：24/7 静默后台守护 / Claude Code 启动钩子
```bash
# 每 2 小时静默复测，只有高危/极危才系统弹窗（加 --local-only 纯本地不上传）
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli" | python3 - --install-watch --local-only

# 安装到 Claude Code SessionStart 钩子，正常零输出
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli" | python3 - --install-hook --local-only

# 原地升级已安装的本地守护脚本到最新版
python3 ~/.nodera-ban-guard/guard.py --update
```

> 需要英文终端输出？加上 `--lang en` 即可。

---

## 覆盖的 5 大检测维度

| 维度 | 核心检测项 |
|---|---|
| **同机多号 & 网关** | Desktop 同设备多号、5h 顶满后同机切号、多套 `CLAUDE_CONFIG_DIR` 活跃目录、Magpie 多号池化、撞 429 后的 `handed_on` 自动切号接力、多 `callerKeyId` 共享转发 |
| **作息节奏** | 24h 活跃小时过宽（24/7 机器特征）、凌晨 1–7 点高频、缺少人类睡眠静默窗口、定时脚本式极低间隔方差 |
| **用量消耗** | 5h / 24h 会话突刺、输出 Token 过高、未缓存输入过高、Opus 集中调用、单会话上下文超 3M、周/5h 配额见顶 |
| **并发扇出** | 多会话重叠峰值并发、24h 子代理（subagent）大量扇出 |
| **报错与配置体检** | 429 限流突刺、30 分钟失控重试循环、401/403 认证失败、区分余额不足/OAuth 过期与真封号、安全分类器拦截、残留 `ANTHROPIC_API_KEY`、非官方 `ANTHROPIC_BASE_URL` 分类、`cc-switch`/`CLIProxyAPI`/`sub2api` 检测、macOS/Linux/Windows 代理与 TUN 识别 |

---

## 作为 AI Agent Skill 使用

仓库根目录自带标准 [`SKILL.md`](./SKILL.md)，兼容 Claude Code、Cursor、Codex 与 Antigravity，可直接让 Agent 在排查 429 或认证报错时自动跑 `--local-only --json` 自检。

---

## 配套免费在线工具

- **IP 纯净度 + 行为联合体检**：[usenodera.com/zh/claude-check](https://usenodera.com/zh/claude-check) — 结合浏览器出口 IP 检测（机房/VPN/WebRTC/地区）与本地行为报告，提供联合研判、What-If 勾选降分模拟器与免费 30 天风险曲线追踪。
- **社区实时风控雷达**：[usenodera.com/zh/claude-radar](https://usenodera.com/zh/claude-radar) — 基于近 7 天真实匿名体检样本每小时刷新的出口与风险统计。
- **官网源码 & SHA-256 逐行审计**：[usenodera.com/zh/open-source](https://usenodera.com/zh/open-source) — 实时对照线上脚本 SHA-256 校验值。

---

## 开源协议

MIT License · 由 [NODERA](https://usenodera.com/zh/claude-check) 维护。欢迎提 Issue 补充你用到的转发网关或本地配置路径！
