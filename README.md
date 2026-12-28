# ProxyLens

**ProxyLens** 是一款零第三方运行时依赖的 Windows 本地代理链路诊断与可回滚修复工具（仅依赖 Python 3.10–3.13 标准库，Web/HTML 界面完全内联、零外部 CDN）。

它专门解决本地开发与日常办公中常见的「明明开了代理但 Git / npm / 浏览器 / 终端不通」「关闭客户端后残留僵尸系统代理」「TUN 路由冲突」「Fake-IP DNS 滞留」「系统时钟漂移导致 TLS 失败」等问题。

## 诊断能力（L1–L5 + 确定性根因引擎）

1. **L1 · 进程与端口协议握手**：检测常见代理客户端进程与监听端口，并发探测 HTTP / SOCKS5 协议握手。
2. **L2 · 7 层代理配置对比**：横向对齐 `WinINet`、`WinHTTP`、`环境变量`、`Git`、`npm`、`pip`、`WSL2`（`.wslconfig`）配置，识别冲突与僵尸端点。
3. **L3 · TUN / VPN 虚拟网卡与路由**：识别 TUN/VPN 网卡、默认路由归属、Fake-IP 路由与接口 Metric 冲突。
4. **L4 · Hosts 与 DNS / Fake-IP**：检查 `hosts` 条目（含 `localhost` IPv6 优先告警）与 Fake-IP DNS 解析是否滞留。
5. **L5 · 时钟偏移与拓扑感知连通性**：检测本机时钟偏差，按标准双路（直连 vs 经代理）或 TUN 默认路由模式并发探测国内/国际基线目标。
6. **11 条确定性根因规则**：在 8 秒总预算内收敛输出根因、证据、手动排查步骤与安全修复资格评估；`layers` 快速模式不调用 PowerShell。

## 隐私与安全红线

- **绝不读取节点配置**：永不扫描、读取、记录或展示 `guiNConfig.json`、Clash 订阅/节点配置、订阅 URL、UUID 或密码。
- **两级强制脱敏**：
  - **Tier 1（默认全局生效）**：CLI、Web、JSON、HTML、MCP 与错误文本中的 `user:pass@` 均自动脱敏为 `***@`；`fixer.py` 拒绝自动修改或向快照写入任何含凭证配置。
  - **Tier 2（`--share-safe`）**：额外脱敏 Windows 用户名、本机主机名及非公开/内网域名，便于对外求助分享。
- **回环限定与可回滚修复**：自动修复白名单严格限定为 6 项：
  - `clear_zombie_sysproxy`
  - `disable_wpad`
  - `flush_dns`
  - `clear_stale_env_proxy`
  - `clear_stale_git_proxy`
  - `sync_git_proxy_to_active`
  - 所有 `clear_*` 动作仅限本地回环目标（`127.0.0.1`、`localhost`、`::1`），非回环/企业代理受保护；写入系统前强制执行原子快照落盘，支持 `rollback` 一键回滚。
- **本地 Web 安全边界**：严格绑定 `127.0.0.1`，所有 `POST` 接口强制校验随机每会话 `X-ProxyLens-Token`、`Host` 与 `Origin`。
- **MCP Server 严格只读**：`proxylens mcp` 仅暴露 3 个只读诊断工具（`proxylens_diagnose`、`proxylens_check_layers`、`proxylens_probe_url`），拒绝任何未知或写操作调用，且绝不向 `stdout` 输出非 JSON-RPC 内容。

## 快速开始

### 1. 免安装桌面版（推荐 · 无需 Python 环境）

前往 [GitHub Releases](https://github.com/FuzzyLogic112/proxylens/releases) 下载 Windows x64 安装版或绿色便携版：

- **标准安装版**：`ProxyLens-v1.0.0-Windows-x64-Setup.exe`（免管理员权限，支持桌面快捷方式与干净卸载）
- **绿色便携压缩包**：`ProxyLens-v1.0.0-Windows-x64-Portable.zip`（解压后双击 `ProxyLens.exe` 秒开）
- **单文件免安装版**：`ProxyLens-v1.0.0-Windows-x64-Standalone.exe`（单文件随身急救）

无参双击运行将自动启动仅限 `127.0.0.1` 的 **苹果丝滑冰雾 6 主题工坊**（丝滑冰雾 / 原色钛金属 / 松针青雾 / 暖瓷薄雾 / 星夜深空 / 深空钛黑，支持磨砂透明度/模糊度/圆角实时调节与持久化），并优先通过 Edge/Chrome `--app` 以独立桌面窗口打开；传入 `check` / `layers` / `mcp` 等子命令时自动透传 CLI。

### 2. 源码双击启动本地体检台

直接双击仓库根目录的 `启动体检台.bat`，会自动启动本地桌面体检台与控制窗。

### 3. CLI 常用命令

```powershell
# 完整诊断（L1–L5，彩色中文终端输出）
python -m proxylens check

# 纯文本无着色 / JSON 输出
python -m proxylens check --no-color
python -m proxylens check --json

# 导出二级脱敏的离线自包含 HTML 报告（可安全分享）
python -m proxylens check --html report.html --share-safe

# 自定义代理或探测目标
python -m proxylens check --proxy http://127.0.0.1:7890 --targets https://github.com,https://cloudflare.com

# 快速检查 L1+L2（不调用 PowerShell）
python -m proxylens layers --json

# 启动本地 Web 体检台（不自动打开浏览器）
python -m proxylens web --port 0 --no-browser

# 查看当前建议修复动作
python -m proxylens fix --list

# 执行白名单安全修复（必须显式传入 --yes，且先落盘原子快照）
python -m proxylens fix --apply clear_zombie_sysproxy --yes

# 查看与回滚历史快照
python -m proxylens snapshots
python -m proxylens rollback "<快照文件路径.json>"
```

安装为命令行入口（可选，无第三方运行时依赖）：

```powershell
pip install --no-build-isolation -e .
proxylens check
```

### 3. MCP 接入配置（Antigravity / Claude / Codex）

`proxylens mcp` 同时兼容换行分隔 JSON-RPC 与 `Content-Length:` 帧协议，仅提供 3 个严格只读诊断工具：

- `proxylens_diagnose`
- `proxylens_check_layers`
- `proxylens_probe_url`

在客户端 `mcp_config.json` 中添加如下配置（若已执行 `pip install -e .`，也可将 `command` 改为 `"proxylens"`、`args` 改为 `["mcp"]`）：

```json
{
  "mcpServers": {
    "proxylens": {
      "command": "python",
      "args": ["-m", "proxylens", "mcp"],
      "env": {
        "PYTHONPATH": "C:\\path\\to\\proxylens"
      }
    }
  }
}
```

### 4. 可选：打包单文件 `proxylens.exe`

PyInstaller 仅用于可选打包分发，**不是**运行时依赖：

```powershell
python -m pip install pyinstaller
powershell -ExecutionPolicy Bypass -File .\scripts\build_exe.ps1
```

## 运行测试

```powershell
python -B -W error -m unittest discover -s tests -v
```

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
