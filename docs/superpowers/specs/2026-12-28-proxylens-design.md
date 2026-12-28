# ProxyLens（通不通）— 本地代理网络全链路诊断与可逆修复工具设计文档

- **日期**：2026-12-28
- **状态**：待用户审批（已通过独立工程评审并补全关键边界）
- **选定方案**：方案 A — Python 3.13（兼容 3.10+）零第三方运行依赖全栈版（CLI + 内置本地 Web 体检台 + 离线单文件 HTML 报告 + 只读 stdio MCP Server）
- **拟议代码目录**：`./proxylens`（设计文档归档至 `docs/superpowers/specs/2026-12-28-proxylens-design.md`）
- **Hub 协作项目**：`PROXYLENS`（已就位，批准后同步初始任务与定稿设计记忆）

---

## 1. 背景与核心意图（Intent & Why）

在 Windows 上使用本地代理工具（v2rayN / Xray / v2ray / Clash / Mihomo / sing-box / Hiddify 等）时，用户与开发者高频遇到难以精准归因的网络故障：

- 客户端开着却打不开网页，或浏览器能开但 PowerShell / Git / npm / pip / Python / Node / AI CLI 全部超时；
- 退出或异常关闭代理软件后，Windows 系统代理（含手动代理或本地 PAC 地址）未清除，形成「僵尸系统代理」导致全网断联；
- 系统代理（WinINet）、WinHTTP、环境变量、`git config`、`.npmrc`、`pip.ini`、WSL2 `.wslconfig` 各自保存一套旧代理配置，彼此冲突；
- 开启/关闭 TUN 虚拟网卡后与 Tailscale / 企业 VPN 抢占默认路由，或系统 DNS 缓存残留 `198.18.0.0/15` Fake-IP 导致解析黑洞；
- Windows 系统时钟漂移超过 ±90 秒，导致 v2ray（VMess/VLESS）/ TLS 握手静默失败；
- 难以判断究竟是「本机代理链路配置有问题」还是「远端节点/线路本身故障」。

现有开源方案（如 `WinHttpDiag`、`proxydoc`、`wsl2-dns-agent`）均仅覆盖单一切面，客户端自带测速也不排查操作系统与开发工具链冲突。**ProxyLens（通不通）** 提供 **100% 本地运行、零上传、零外部运行依赖、不触碰节点隐私配置** 的全链路体检与可逆修复工具，在几秒内给出精准归因，并支持带快照回滚的安全修复。

---

## 2. 目标、非目标与红线（Goals, Non-Goals, Anti-Goals）

### 2.1 目标（Goals）
1. **6 层确定性全链路诊断**：覆盖进程与端口协议握手（L1）、7 层代理配置脑裂矩阵（L2）、TUN/VPN 网卡与路由跃点（L3）、DNS/Fake-IP 滞留与 `hosts` 冲突（L4）、时钟漂移与双路/TUN 感知连通对照（L5），输出带清晰中文解释、实测证据与修复指引的根因结论。
2. **四种开箱即用形态**：
   - 双击启动的本地 Web 交互体检台（可视化看板 + 多层对比矩阵 + 勾选修复 + 回滚 + 导出报告）；
   - 终端 CLI（人类可读摘要 + `--json` 机器输出 + `--html` 离线报告）；
   - 自包含单文件离线 HTML 报告（零外部 CDN，默认提供分享安全脱敏模式）；
   - 严格只读 stdio MCP Server（供 Antigravity / Claude / Codex 自查本机代理连通性）。
3. **默认只读 + 快照可逆修复（L6）**：诊断模式 100% 只读；所有白名单自动修复执行前强制落盘 JSON 快照，支持一键精确回滚。
4. **零依赖高可测**：纯 Python 3.10–3.13 标准库实现运行期核心，通过可注入的系统/网络适配层覆盖离线单元测试。

### 2.2 非目标（Non-Goals）
- 不充当代理客户端，不解析、不读取、不管理任何代理软件的节点配置与订阅（如 `guiNConfig.json`、Clash profile 节点段、UUID/密码）；
- 不自动执行高危或需重启电脑的系统网络栈重置（`netsh winsock reset` / `netsh int ip reset` / `route -f` 仅作为手工参考命令呈现）；
- 不内置联网遥测、广告或自动更新检查；
- 首版聚焦 Windows 10/11（通过适配层隔离平台逻辑，非 Windows 环境优雅跳过 Windows 专属项）。

### 2.3 红线（Anti-Goals — 技术能跑但仍判定失败）
1. **凭据与隐私零泄露**：任何 CLI/Web/JSON/HTML/MCP 输出及磁盘快照中**绝不落盘或暴露**代理凭据（`scheme://user:pass@host:port` 必须脱敏为 `scheme://***@host:port`，且自动修复拒绝写入含明文凭据的项）。
2. **只读越权或不可逆改动**：只读诊断修改了任何系统状态，或修复前快照写入失败仍继续改动，或误清理非回环（企业/局域网）代理配置。
3. **被坏代理拖死**：即使系统代理指向死端口或全网断开，全量体检也必须在 **8 秒预算内** 收敛并输出完整结论，绝不挂死或抛出未捕获异常。
4. **本地 Web 接口暴露或 CSRF**：Web 服务必须严格绑定 `127.0.0.1`（绝不监听 `0.0.0.0`），所有写操作强制校验一次性随机 CSRF Token 与 `Host`/`Origin` 同源。

---

## 3. 技术方案对比与选定理由（Approaches）

| 方案 | 实现方式 | 权衡要点 | 结论 |
| :--- | :--- | :--- | :--- |
| **方案 A（选定）** | **Python 3.13 零第三方依赖全栈版**（CLI + 内置本地 Web + 离线 HTML + 只读 MCP） | 零依赖、并发 Socket/SOCKS5/TLS/NTP 探测与单测最干净、一鱼四吃兼顾普通用户与开发者/AI；分发给无 Python 环境需可选 PyInstaller 打包 | **用户已选定** |
| 方案 B | .NET 8 原生 Windows 单文件 `.exe` | 原生 Win32/WinHTTP API、分发单文件体验好；但绑定 Windows、体积大（30–60MB）、源码扩展与 MCP 集成不如 Python 轻快 | 未选 |
| 方案 C | 纯 PowerShell 5.1 脚本 + 静态 HTML 报告 | 零运行库、极小体积、无杀软误报；但缺交互式 Web 面板，PowerShell 5.1 写并发底层协议握手与单测笨重 | 未选 |

---

## 4. 系统架构与核心模块设计（Parts Decided）

> 标有 `【工程拍板】` 的条款为结合独立工程评审结果所做的默认边界决策，审批时如有异议可直接指定调整。

### 4.1 工程目录结构

```text
proxylens/
├── pyproject.toml                  # 纯标准库包配置与 CLI 入口 proxylens
├── README.md                       # 中文快速上手、排障场景示例与 MCP 接入说明
├── 启动体检台.bat                   # Windows 双击启动入口（唤起本地 Web 看板）
├── docs/superpowers/specs/         # 设计文档存档
├── scripts/
│   └── build_exe.ps1               # 可选 PyInstaller 单文件打包脚本模板（非运行前置依赖）
├── proxylens/
│   ├── __init__.py
│   ├── __main__.py                 # 支持 python -m proxylens
│   ├── models.py                   # 强类型 dataclass 诊断契约
│   ├── sanitize.py                 # 两级脱敏器（Tier 1 凭据必脱 + Tier 2 分享隐私脱敏）
│   ├── sysadapter.py               # Windows 系统采集/写回适配层（可注入 mock）
│   ├── probes/
│   │   ├── __init__.py
│   │   ├── l1_process_port.py      # L1: 代理进程识别 + 监听端口映射 + HTTP/SOCKS5 握手
│   │   ├── l2_proxy_layers.py      # L2: 7 层代理配置脑裂矩阵采集
│   │   ├── l3_tun_routing.py       # L3: TUN/VPN 虚拟网卡、跃点与默认路由检测
│   │   ├── l4_dns_hosts.py         # L4: hosts localhost 冲突 + DNS 与 Fake-IP 滞留检测
│   │   └── l5_clock_connect.py     # L5: SNTP/HTTP 时钟漂移 + TUN 感知双路连通对照
│   ├── analyzer.py                 # 确定性根因归因引擎（11 条高频故障规则）
│   ├── runner.py                   # 并发编排器（全量 <= 8s，快速模式仅 L1+L2）
│   ├── fixer.py                    # L6: 严格回环限定白名单修复 + JSON 快照 + 精确回滚
│   ├── report_html.py              # 自包含单文件离线 HTML 报告生成器（零外链 CDN）
│   ├── web_assets.py               # 内置本地 Web 体检台单页 HTML/CSS/JS
│   ├── web.py                      # 127.0.0.1 本地 Web 服务（CSRF Token + Host/Origin 校验）
│   ├── cli.py                      # 命令行接口
│   └── mcp_server.py               # 纯标准库 stdio JSON-RPC 2.0 只读 MCP Server
└── tests/
    ├── test_sanitize.py
    ├── test_probes_l1_l5.py
    ├── test_analyzer.py
    ├── test_fixer.py
    ├── test_report_and_web.py
    └── test_mcp_server.py
```

### 4.2 两级脱敏机制（`sanitize.py`）【工程拍板 #7】

- **Tier 1（默认全局强制 — CLI / 本地 Web / MCP / JSON）**：
  - 所有代理地址与配置字段均经脱敏，将 `scheme://user:pass@host:port`（含 URL 编码凭据）统一替换为 `scheme://***@host:port`，保留原字段是否含凭据的布尔标记 `has_credentials: bool`（供 `fixer.py` 做拒写保护）。
  - 保留本机文件路径与具体 `hosts` 条目，方便用户在自己电脑上直接定位到出错文件和行号。
- **Tier 2（分享脱敏模式 — `--share-safe` / Web 端「分享脱敏导出」默认勾选）**：
  - 在 Tier 1 基础上，进一步将 Windows 路径中的用户名脱敏为 `C:\Users\<USER>\...`，将主机名脱敏为 `<HOSTNAME>`，并将 `hosts` / `ProxyOverride` / `NO_PROXY` 中非公共基准域名的内网/私有域名替换为 `<INTERNAL_DOMAIN>`，同时脱敏非回环私网/内网主机名，确保导出 HTML 可直接发群或提 Issue 求助。

### 4.3 六层探针设计（L1–L5）

#### L1：代理内核进程、监听端口与协议握手（`l1_process_port.py`）【工程拍板 #5】
- **零 PowerShell 冷启动快速采集**：L1 进程与监听套接字改用 Windows 原生高速命令 `tasklist /fo csv /nh` 与 `netstat -ano -p tcp`（以及 IPv6 `netstat -ano -p tcpv6`），避免 PowerShell 5.1 冷启动耗时 1–2 秒，使快速检查模式（`proxylens_check_layers`）在 1–2 秒内稳定完成。
- **进程匹配**：不区分大小写识别常见本地代理客户端与内核（`v2rayn`, `xray`, `v2ray`, `mihomo`, `clash`, `clash-verge`, `clash-nyanpasu`, `clash-meta`, `sing-box`, `hiddify`, `nekoray`, `nekobox`, `flclash`, `naive`, `ss-local`, `trojan`）。
- **端口归属与占用判断**：关联本地监听地址（`127.0.0.1` / `0.0.0.0` / `::1` / `::`）、端口与进程名；对所有代理进程监听端口及 L2 配置引用的回环端口发起协议探测（全量模式单端口超时 1.2s，快速模式收紧至 0.8s）：
  - **SOCKS5 握手**：发送 `\x05\x01\x00`，收到 2 字节且首字节为 `\x05` 判为支持 SOCKS5；
  - **HTTP 代理握手**：发送合法轻量 HTTP 代理请求/CONNECT 探针，验证按代理协议响应（排除普通 Web 服务的误判）；
  - 均支持则标为 `mixed`（适配新版 v2rayN / Mihomo）。

#### L2：7 层代理配置脑裂矩阵（`l2_proxy_layers.py`）【工程拍板 #2 & #4】
全部采用毫秒级本地文件/注册表读取，除 WinHTTP 与 Git 外不启重型子进程：
1. **WinINet 系统代理**（`winreg` 读 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`）：读取 `ProxyEnable`、`ProxyServer`（支持 `host:port` 与分协议格式）、`ProxyOverride`、`AutoConfigURL`（**同时检测本地回环 PAC 地址是否失效**）、以及 `Connections\DefaultConnectionSettings` WPAD 标志位（`0x08`）。
2. **WinHTTP**：执行 `netsh winhttp show proxy`，容错解析中英文输出。
3. **环境变量**：分别读取「当前进程」「用户持久化 `HKCU\Environment`」「系统持久化 `HKLM\...\Environment`」的 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`（大小写兼容）。
4. **Git 代理**：执行 `git config --show-origin --get-regexp '^https?\.proxy$'`（未安装 Git 标 `skipped`）。
5. **npm / pnpm 代理**：直接只读解析 `%USERPROFILE%\.npmrc` 与 `npm_config_*proxy` 环境变量。
6. **pip 代理**：直接只读解析 `%APPDATA%\pip\pip.ini` 与 `%USERPROFILE%\pip\pip.ini`。
7. **WSL2 配置**：直接只读解析 `%USERPROFILE%\.wslconfig` 中的 `networkingMode` / `dnsTunneling` / `autoProxy`（不主动唤醒 WSL VM）。
- **回环 vs 非回环标注**：每个归一化后的代理端点均显式标注 `scope: "loopback" | "lan_or_external"`（回环仅限 `127.0.0.1`、`localhost`、`::1`）。

#### L3：TUN 虚拟网卡与路由冲突（`l3_tun_routing.py`）
- 仅在全量体检时执行 **1 次合并 PowerShell 只读调用**（与 L5 网络探测并发运行，不阻塞总耗时），一次性以 JSON 输出 `Get-NetAdapter`、`Get-NetIPInterface -AddressFamily IPv4`、`Get-NetRoute -AddressFamily IPv4`（规避中英文系统文本解析差异）。
- 识别活跃 TUN/VPN 虚拟网卡（`wintun`、`sing-tun`、`Clash`、`Mihomo`、`Meta`、`v2rayN`、`Tailscale`、`WireGuard`、`TAP-Windows`、`OpenVPN`、`ZeroTier`），核对 `0.0.0.0/0` 默认路由出口网卡及有效跃点（`RouteMetric + InterfaceMetric`），输出 `tun_active: bool`、`tun_owns_default_route: bool`、`has_fake_ip_route: bool` 与多虚拟网卡共存风险。

#### L4：DNS、Fake-IP 滞留与 `hosts` 冲突（`l4_dns_hosts.py`）
- 只读解析 `C:\Windows\System32\drivers\etc\hosts`，检查 `localhost` 的 `127.0.0.1` / `::1` 条目及常见目标域名的过期静态映射。
- 并发调用 `socket.getaddrinfo` 解析基准域名（默认 `www.baidu.com`、`github.com`、`www.cloudflare.com`），识别是否落入 `198.18.0.0/15` Fake-IP 网段；结合 L3 的 `tun_active` 精准区分「TUN 正常使用 Fake-IP」与「TUN 已关闭但 DNS 缓存滞留 Fake-IP」。

#### L5：时钟漂移与 TUN 感知双路连通对照（`l5_clock_connect.py`）【工程拍板 #1, #4, #6】
- **时钟漂移探测**：并发向公共 NTP 服务器（`ntp.aliyun.com`、`ntp.tencent.com`、`time.windows.com`，UDP 123，超时 2.0s）发送 SNTP（RFC 4330）报文；若 UDP 123 被阻断，自动回退读取直连 HTTPS HEAD 响应头 `Date` 计算粗略秒级偏差。`|drift| > 60s` 标 `warn`，`> 90s` 标 `error`。
- **双路基准目标参数化**：
  - 默认国内基准：`https://connect.rom.miui.com/generate_204`、`https://www.baidu.com`
  - 默认国际代理基准：`https://www.gstatic.com/generate_204`、`https://api.github.com`
  - CLI/MCP 参数语义明确区分：`--targets`（或 `--proxy-targets`）仅覆盖**代理/目标验证组**；`--direct-targets` 可选覆盖国内基准组；`--no-direct-baseline` 允许在隔离内网彻底跳过默认国内基准（跳过后归因引擎自动降级为仅报告目标代理路径结果）。
- **TUN 感知拓扑分支（消除误判！）**：
  - **常规模式（`tun_owns_default_route == False`）**：执行真正的 `direct`（绕过系统/环境代理直连）与 `via_proxy`（显式走选定代理端口，支持 HTTP CONNECT 与纯标准库 RFC 1928 SOCKS5 远端域名解析 `ATYP=0x03`）双路对照。若存在配置的非回环代理（如路由器局域网 Clash `192.168.x.x:7890` 或 `--proxy` 指定地址），同样允许对其做只读连通性实测。
  - **TUN 接管默认路由模式（`tun_owns_default_route == True`）**：不伪称普通 socket 是物理网卡直连，而是明确将该路径标注为 `os_default_route (via TUN)`；若同时存在活跃本地 HTTP/SOCKS5 入站端口，则额外对比 `via_proxy_port`；若为纯 TUN 无入站端口，则直接基于 TUN 路径对国内/国际目标组的可达性进行诊断，**彻底禁止将 TUN 断流误判为「运营商物理断网」**。

### 4.4 确定性根因归因引擎（`analyzer.py`）

首版实现 11 条确定性归因规则，按 `critical` > `warning` > `info` 排序：
1. `ZOMBIE_SYSTEM_PROXY`（critical）：WinINet `ProxyEnable=1` 指向无进程监听的**回环**端口，**或** `AutoConfigURL`（PAC）指向无进程监听的**回环** URL → 提供一键修复 `clear_zombie_sysproxy`。
2. `PROXY_PORT_HIJACKED`（critical）：配置指向的回环端口被非代理进程占用，或端口握手既非 HTTP 也非 SOCKS5。
3. `SYSTEM_PROXY_MISMATCH`（warning/critical）：活跃代理进程监听了某端口，但系统代理指向另一个未监听的回环端口。
4. `CLOCK_DRIFT_CRITICAL`（critical）：本机时钟偏差超过 90 秒，给出 VMess/VLESS/TLS 握手失败预警与对时指引。
5. `FAKE_IP_STALE_CACHE`（critical）：TUN 未运行但系统 DNS 仍解析出 `198.18.0.0/15` → 提供一键修复 `flush_dns`。
6. `TERMINAL_BROWSER_SPLIT`（warning）：系统代理可用但终端环境变量/Git 缺失代理配置（或端口不一致），解释「浏览器能通、终端/Git 超时」并可选提供 `sync_git_proxy_to_active`。
7. `STALE_TOOL_PROXY`（warning）：细分两类——
   - **可一键修复**：用户级 `HKCU\Environment` 或 `git config --global` 中指向死**回环**端口且**不含明文凭据**的项（关联 `clear_stale_env_proxy` / `clear_stale_git_proxy`）；
   - **仅手工指引**：`.npmrc`、`pip.ini`、系统级 `HKLM` 环境变量、非回环企业/局域网代理，或含 `user:pass@` 凭据的条目（精确给出文件路径/键名与手工清理命令，绝不自动改写）。
8. `WPAD_CONFLICT`（warning）：同时启用了手动代理与 WPAD 自动检测 → 提供一键修复 `disable_wpad`。
9. `TUN_VPN_ROUTE_CONFLICT`（warning）：TUN 虚拟网卡与 Tailscale / 其他 VPN 虚拟网卡共存且存在路由/跃点冲突。
10. `WSL2_LOCALHOST_ISOLATION`（info/warning）：存在 WSL2 配置但未设 `networkingMode=mirrored` 且本地代理仅绑定 `127.0.0.1`。
11. `UPSTREAM_NODE_OR_NETWORK_FAULT`（critical/info）：**TUN 感知定界规则**——
    - 非 TUN 模式：本地链路与代理握手健康 + 国内直连通 + 经代理访问国际失败 → 明确判定「本地代理链路正常，问题在远端节点/协议或上游线路」；国内直连亦失败 → 判定「基础物理网络或运营商异常」；若跳过直连基线则仅陈述代理路径失败；
    - TUN 接管模式：通过 TUN 路径国内通、国际不通 → 判定「TUN 分流正常，代理出站节点或上游线路异常」；通过 TUN 路径全部不通 → 判定「TUN 虚拟网卡接管默认路由后断流（疑似路由环路、TUN 协议栈异常或代理内核失联），建议先切回系统代理模式验证物理网络」。

### 4.5 快照可逆修复安全边界（`fixer.py`）【工程拍板 #2, #3, #4】

- **三条不可逾越的安全护栏**：
  1. **仅限回环目标**：任何 `clear_*` 清理动作只允许操作经核实指向 `127.0.0.1` / `localhost` / `::1` 的失效本地配置，**永不触碰企业/局域网非回环代理**；
  2. **零凭据落盘**：若某条待清理的环境变量或 Git 代理值包含 `user:pass@`（`has_credentials=True`），`fixer.py` 拒绝自动修改与落盘，降级为只读手工指引，彻底避免凭据出现在任何快照文件；
  3. **先快照后写回**：所有变更前读取原值并原子写入 `%LOCALAPPDATA%\ProxyLens\snapshots\snapshot-YYYYMMDD-HHMMSS-<rand>.json`（支持 `--snapshot-dir` 覆盖用于测试隔离），快照写入失败则中止执行。
- **白名单动作（严格限定 6 项）**：
  1. `clear_zombie_sysproxy`：关闭指向死回环端口的 `ProxyEnable=0`，及/或清除指向不可达回环 URL 的 `AutoConfigURL`，并调用 `wininet.dll` `InternetSetOptionW` 立即生效；
  2. `disable_wpad`：仅清除 `DefaultConnectionSettings` 中 `0x08`（WPAD）标志位并通知系统刷新；
  3. `flush_dns`：执行 `ipconfig /flushdns`；
  4. `clear_stale_env_proxy`：仅删除 `HKCU\Environment` 中指向死回环端口且无凭据的代理变量，并广播 `WM_SETTINGCHANGE`；
  5. `clear_stale_git_proxy`：仅取消 `git config --global` 中指向死回环端口且无凭据的 `http.proxy`/`https.proxy`；
  6. `sync_git_proxy_to_active`：用户显式勾选时，将 Git 全局代理对齐到当前握手通过的活跃回环代理端口。
- `rollback(snapshot_file)`：按快照逆向精确恢复原注册表项、用户环境变量与 Git 配置。

### 4.6 CLI、本地 Web 与只读 MCP 契约

- **CLI 子命令**：
  - `proxylens check [--proxy URL] [--targets URL1,URL2] [--direct-targets URL1,URL2] [--no-direct-baseline] [--json] [--html report.html] [--share-safe] [--no-color]`
  - `proxylens layers [--json]`（快速仅查 L1+L2）
  - `proxylens web [--port 0] [--no-browser]`
  - `proxylens fix --list` / `proxylens fix --apply <action_id> [--yes] [--snapshot-dir DIR]`
  - `proxylens snapshots [--snapshot-dir DIR]` / `proxylens rollback <snapshot_path>`
  - `proxylens mcp`（stdio JSON-RPC 2.0，日志严禁写 stdout，只写 stderr）
- **本地 Web API（严格绑定 `127.0.0.1`）**：
  - `GET /`：返回内嵌中文单页体检台（注入本次运行随机生成的 `X-ProxyLens-Token`）
  - `GET /api/report` / `POST /api/diagnose`：执行体检并返回 Tier 1 脱敏 JSON
  - `GET /api/export/html?share_safe=1|0`：下载离线单文件 HTML 报告（前端「分享脱敏导出」默认 `share_safe=1`）
  - `POST /api/fix` / `GET /api/snapshots` / `POST /api/rollback`：所有 POST 接口强制校验 `X-ProxyLens-Token`、`Host` 为 `127.0.0.1:<port>` 或 `localhost:<port>` 及 `Origin` 同源
- **只读 MCP Server（`proxylens mcp`）**：
  - 兼容换行 JSON-RPC 与 `Content-Length` 帧；严格只暴露 3 个只读工具（绝不暴露写工具）：
    1. `proxylens_diagnose(proxy?, targets?, direct_targets?, no_direct_baseline?)`：全量 L1–L5 诊断与修复建议；
    2. `proxylens_check_layers()`：快速 L1+L2（无 PowerShell 冷启动，通常 1–2 秒内完成）；
    3. `proxylens_probe_url(url, proxy?)`：对单个 URL 做直连/TUN 与本地代理对照实测。

---

## 5. 留给实现阶段自主决定的细节（Left to the Builder）

- 本地 Web 看板与离线 HTML 报告的视觉配色、布局排版与交互动效（要求纯内联、断网 100% 可用、信息层级清晰）；
- 各探针线程池并发度与单子项超时微调（满足全量 ≤ 8s、快速模式 1–2s 即可）；
- `DefaultConnectionSettings` 字节数组长度不足或损坏时的只读防御回退；
- `scripts/build_exe.ps1` 的 PyInstaller 打包参数模板。
