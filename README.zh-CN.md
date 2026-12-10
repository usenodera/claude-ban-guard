# claude-ban-guard

**零依赖、纯只读的 Claude 账号健康与用量防误伤自检工具 —— 支持 Claude Desktop、Claude Code CLI（含多配置目录）与 Magpie 转发网关。**

[English README](./README.md) · [在线 IP + 行为联合体检](https://usenodera.com/zh/claude-check) · [实时社区风控雷达](https://usenodera.com/zh/claude-radar)

---

## 为什么做这个工具

很多正经付费的 Claude Pro / Max / Ultra 开发者，突然遇到 429 撞墙、限流甚至莫名其妙的 `"organization has been disabled"`，往往是因为本地环境里藏着自己没意识到的隐患：

- Shell 或 `.env` 里残留旧的 `ANTHROPIC_API_KEY`，静默覆盖 OAuth 导致“假封号”报错
- 后台 Agent / 子代理出现失控重试循环，或者 24/7 定时脚本把账号刷成机器人节律
- 单会话上下文滚雪球超 3M / 未缓存输入暴涨，迅速打穿 5h 与 7d 配额墙
- 同机 Claude Desktop 绑定多号、多个 `CLAUDE_CONFIG_DIR` 并发、或本地 Magpie 网关撞限流自动切号

`claude-ban-guard` 2 秒扫完本地统计元数据，按 **5 个维度给出 0–100 风险评分** 和可直接复制执行的修复建议。

---

## 隐私硬承诺

- **100% Python 3 标准库**：零第三方依赖，单文件源码 [`src/claude_ban_guard/cli.py`](./src/claude_ban_guard/cli.py) 随时可逐行审计。
- **纯只读、零额外请求 Anthropic**：绝不向 `api.anthropic.com` 或 `claude.ai` 发任何探测请求。
- **绝不读聊天/密钥**：不读对话内容、代码 diff、Cookie、API Key 明文或 OAuth Token。
- **离线模式一等公民**：加 `--local-only`（或 `--no-upload`）100% 不联网；默认模式下也仅上传脱敏纯数字指标，用于生成带交互式降分模拟器的在线报告。

---

## 快速开始

### 方式一：通过 `uvx` 运行（推荐）
```bash
# 纯离线本地体检（不上传任何数据）
uvx claude-ban-guard --local-only

# 生成交互式在线体检报告（含 What-If 勾选降分模拟器）
uvx claude-ban-guard
```

### 方式二：系统自带 Python 3 一键运行（macOS / Linux / Windows）
```bash
# 纯离线本地体检
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli" | python3 - --local-only

# 生成在线报告
curl -fsSL "https://usenodera.com/api/diagnostics/behavior-cli" | python3
```

### 方式三：Magpie 转发 / Docker / 自定义目录
脚本会自动发现 `~/.config/magpie`、`$XDG_CONFIG_HOME/magpie`、Linux root 下的 `/home/*/.config/magpie` 以及同级多套 Claude Code 配置目录。如 Magpie 跑在 Docker 挂载卷或自定义目录，显式传入即可：
```bash
uvx claude-ban-guard --local-only --magpie-dir /你的magpie数据目录
```

### 方式四：24/7 静默后台守护 / Claude Code 启动钩子
```bash
# 每 2 小时静默复测，仅高危才系统弹窗（可加 --local-only 纯本地）
uvx claude-ban-guard --install-watch --local-only

# 安装到 Claude Code SessionStart 钩子，正常零输出
uvx claude-ban-guard --install-hook --local-only

# 原地升级已安装的守护脚本
python3 ~/.nodera-ban-guard/guard.py --update
```

---

## 覆盖的 5 大检测维度

| 维度 | 核心检测项 |
|---|---|
| **同机多号 & 网关** | Desktop 同设备多号、5h 顶满后同机切号、多套 `CLAUDE_CONFIG_DIR` 活跃配置、Magpie 多号池化、撞 429 自动 failover 切号、多调用方共享转发 |
| **作息节奏** | 24h 活跃小时过宽（24/7 特征）、凌晨 1–7 点高频、缺少人类睡眠静默窗口、定时脚本式极低间隔方差 |
| **用量消耗** | 5h / 24h 会话突刺、输出 token 过高、未缓存输入过高、Opus 集中调用、单会话上下文超 3M、周/5h 配额见顶 |
| **并发扇出** | 多会话重叠峰值并发、24h 子代理（subagent）大量扇出 |
| **报错与配置体检** | 429 限流突刺、30 分钟连续失败重试、401/403 认证失败、安全分类器拦截、残留 `ANTHROPIC_API_KEY`、遥测关闭、非官方 `ANTHROPIC_BASE_URL` 覆盖、macOS/Linux/Windows 代理与 TUN 识别 |

---

## 配套在线工具

- **IP 纯净度 + 行为联合体检**：[usenodera.com/zh/claude-check](https://usenodera.com/zh/claude-check) — 结合浏览器出口 IP 风险检测（机房/VPN/WebRTC/地区）与本地行为报告，提供交互式降分计划与免费 30 天趋势追踪。
- **社区实时风控雷达**：[usenodera.com/zh/claude-radar](https://usenodera.com/zh/claude-radar) — 基于近 7 天真实匿名体检样本每小时更新的出口与风险统计。

---

## 开源协议

MIT License · 由 [NODERA](https://usenodera.com/zh/claude-check) 维护。
