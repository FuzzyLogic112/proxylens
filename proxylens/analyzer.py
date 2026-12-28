"""Deterministic 11-rule root-cause analyzer for ProxyLens diagnostics."""

from __future__ import annotations

import ipaddress
from typing import Any

from proxylens.models import (
    Finding,
    FixActionSpec,
    L1Result,
    L2Result,
    L3Result,
    L4Result,
    L5Result,
    LayerEntry,
    ListeningPort,
    ProxyEndpoint,
    Severity,
)
from proxylens.sanitize import is_loopback_host, parse_proxy_endpoint, string_has_credentials

_SEVERITY_RANK: dict[Severity, int] = {"critical": 0, "warning": 1, "info": 2}
_TOOL_LAYERS: tuple[str, ...] = ("env", "git", "npm", "pip")
_LOOPBACK_ENV_PREFIX = "env:user:"
_GLOBAL_GIT_PREFIX = "git:global:"


def _normalize_host(host: str) -> str:
    return host.strip().strip("[]").lower().rstrip(".")


def _is_ipv4_loopback(host: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv4Address) and ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_ipv6_loopback(host: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address) and ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def matches_listener(lp: ListeningPort, host: str, port: int) -> bool:
    """Return True if listening socket ``lp`` covers loopback target ``host:port``."""
    if lp.port != port:
        return False
    addr_low = _normalize_host(lp.address)
    cand_low = _normalize_host(host)
    if addr_low == cand_low:
        return True
    if addr_low == "0.0.0.0":
        return cand_low == "localhost" or _is_ipv4_loopback(cand_low)
    if addr_low == "::":
        return cand_low == "localhost" or _is_ipv6_loopback(cand_low) or _is_ipv4_loopback(cand_low)
    return cand_low == "localhost" and is_loopback_host(addr_low)


def _matching_listeners(l1: L1Result, host: str, port: int) -> list[ListeningPort]:
    return [lp for lp in l1.listening_ports if matches_listener(lp, host, port)]


def _matching_active_ports(l1: L1Result, host: str, port: int) -> list[ListeningPort]:
    return [lp for lp in l1.active_proxy_ports if matches_listener(lp, host, port)]


def _default_pac_port(ep: ProxyEndpoint) -> int | None:
    if ep.port is not None:
        return ep.port
    if ep.scheme == "https":
        return 443
    if ep.scheme == "http":
        return 80
    return None


def _format_proxy_url(scheme: str, host: str, port: int) -> str:
    clean_host = _normalize_host(host)
    formatted_host = f"[{clean_host}]" if ":" in clean_host else clean_host
    return f"{scheme}://{formatted_host}:{port}"


def _dedupe_preserve(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _layer_map(l2: L2Result) -> dict[str, LayerEntry]:
    return {entry.layer: entry for entry in l2.layers}


def _wininet_manual_enabled(wininet: LayerEntry | None) -> bool:
    if wininet is None:
        return False
    if "ProxyEnable" in wininet.details:
        return bool(wininet.details.get("ProxyEnable"))
    return bool(wininet.endpoints)


def _rule_1_zombie_system_proxy(
    l1: L1Result,
    wininet: LayerEntry | None,
    findings: list[Finding],
    fixes: dict[str, FixActionSpec],
) -> None:
    if wininet is None:
        return

    manual_enabled = _wininet_manual_enabled(wininet)
    dead_proxy_eps: list[ProxyEndpoint] = []
    live_proxy_eps: list[ProxyEndpoint] = []
    has_non_loopback_proxy = False
    has_portless_proxy = False
    has_unparseable_proxy = False

    raw_ps = wininet.details.get("ProxyServer")
    if manual_enabled:
        if isinstance(raw_ps, str) and raw_ps.strip():
            chunks = [c.strip() for c in raw_ps.split(";") if c.strip()]
            if len(wininet.endpoints) != len(chunks):
                has_unparseable_proxy = True
        for ep in wininet.endpoints:
            if ep.scope != "loopback":
                has_non_loopback_proxy = True
            elif ep.port is None:
                has_portless_proxy = True
            elif _matching_listeners(l1, ep.host, ep.port):
                live_proxy_eps.append(ep)
            else:
                dead_proxy_eps.append(ep)

    dead_pac_ep: ProxyEndpoint | None = None
    dead_pac_port: int | None = None
    pac_has_cred = bool(wininet.pac_has_credentials)
    pac_skipped_note: str | None = None
    if wininet.pac_url:
        pac_ep = parse_proxy_endpoint(wininet.pac_url, source="wininet:pac")
        if pac_ep is None:
            pac_skipped_note = "已跳过无法安全解析的 AutoConfigURL"
        else:
            pac_has_cred = pac_has_cred or pac_ep.has_credentials
            if pac_ep.scope != "loopback":
                pac_skipped_note = "已保留非回环 PAC 地址，仅关闭失效回环 ProxyEnable"
            else:
                pac_port = _default_pac_port(pac_ep)
                if pac_port is None:
                    pac_skipped_note = "已跳过缺少端口信息的 AutoConfigURL"
                elif _matching_listeners(l1, pac_ep.host, pac_port):
                    pac_skipped_note = f"已保留仍在监听的本地 PAC 地址 (端口 {pac_port})"
                else:
                    dead_pac_ep = pac_ep
                    dead_pac_port = pac_port

    if not dead_proxy_eps and dead_pac_ep is None:
        return

    evidence: list[str] = []
    if dead_proxy_eps:
        for ep in dead_proxy_eps:
            evidence.append(f"WinINet 系统代理指向无监听的回环端口: {ep.raw_redacted}")
    if dead_pac_ep is not None and dead_pac_port is not None:
        evidence.append(f"WinINet PAC (AutoConfigURL) 指向无监听的回环端口 {dead_pac_port}: {wininet.pac_url}")

    proxy_has_cred = manual_enabled and (
        any(ep.has_credentials for ep in wininet.endpoints)
        or (isinstance(raw_ps, str) and bool(raw_ps.strip()) and string_has_credentials(raw_ps, split_semicolon=True))
    )
    cred_blocked = proxy_has_cred or (bool(wininet.pac_url) and pac_has_cred)

    proxy_block_reasons: list[str] = []
    if has_non_loopback_proxy:
        proxy_block_reasons.append("WinINet 同时包含非回环/企业代理地址，受保护跳过自动关闭 ProxyEnable")
    if live_proxy_eps:
        live_ports = ", ".join(str(ep.port) for ep in live_proxy_eps if ep.port is not None)
        proxy_block_reasons.append(
            f"WinINet ProxyServer 仍包含在监听中的回环端口 ({live_ports})，拒绝自动关闭 ProxyEnable"
        )
    if has_portless_proxy:
        proxy_block_reasons.append("WinINet ProxyServer 存在缺少端口信息的回环条目，无法安全自动关闭 ProxyEnable")
    if has_unparseable_proxy:
        proxy_block_reasons.append("WinINet ProxyServer 存在无法安全解析的条目，拒绝自动关闭 ProxyEnable")

    proxy_can_clear = (not cred_blocked) and bool(dead_proxy_eps) and not proxy_block_reasons
    pac_can_clear = (not cred_blocked) and (dead_pac_ep is not None)
    safe_auto = proxy_can_clear or pac_can_clear

    targets: list[str] = []
    notes: list[str] = []
    if cred_blocked:
        notes.append("检测到代理地址或 PAC URL 包含凭证信息，拒绝自动修改或写入快照")
        if dead_proxy_eps:
            targets.append("ProxyEnable")
        if dead_pac_ep is not None:
            targets.append("AutoConfigURL")
    elif safe_auto:
        if proxy_can_clear:
            targets.append("ProxyEnable")
        if pac_can_clear:
            targets.append("AutoConfigURL")
        if proxy_can_clear and not pac_can_clear and pac_skipped_note:
            notes.append(pac_skipped_note)
        if pac_can_clear and not proxy_can_clear and proxy_block_reasons:
            notes.extend(proxy_block_reasons)
    else:
        notes.extend(proxy_block_reasons)
        if dead_proxy_eps:
            targets.append("ProxyEnable")
        if dead_pac_ep is not None:
            targets.append("AutoConfigURL")

    blocked_reason = "；".join(_dedupe_preserve(notes)) if notes else None

    manual_steps: list[str] = []
    if not safe_auto:
        manual_steps.append("打开 Windows「设置 → 网络和 Internet → 代理」，手动核对并关闭失效的本地回环代理或 PAC 地址。")
        manual_steps.append("如使用代理客户端，请在客户端内重新切换「系统代理」状态。")

    fixes["clear_zombie_sysproxy"] = FixActionSpec(
        id="clear_zombie_sysproxy",
        title="清理失效的本地回环系统代理/PAC",
        description="关闭指向未监听回环端口的 WinINet 系统代理或清空失效的本地 PAC 地址（先原子备份快照）。",
        safe_auto=safe_auto,
        targets=_dedupe_preserve(targets),
        blocked_reason=blocked_reason,
    )
    findings.append(
        Finding(
            id="ZOMBIE_SYSTEM_PROXY",
            severity="critical",
            layer="L2",
            title="检测到僵尸系统代理或失效本地 PAC",
            evidence=evidence,
            explanation=(
                "WinINet 系统代理或 PAC 自动配置脚本仍指向已关闭的本机回环端口，"
                "导致浏览器及遵循系统代理的应用请求被拒绝或超时。"
            ),
            recommended_fix_id="clear_zombie_sysproxy" if safe_auto else None,
            manual_steps=manual_steps,
        )
    )


def _rule_2_proxy_port_hijacked(
    l1: L1Result,
    layers: dict[str, LayerEntry],
    findings: list[Finding],
) -> None:
    hijacked_seen: set[tuple[str, int, int, str]] = set()
    evidence: list[str] = []

    for layer_name in ("wininet", "env", "git"):
        entry = layers.get(layer_name)
        if entry is None:
            continue
        for ep in entry.endpoints:
            if ep.scope != "loopback" or ep.port is None:
                continue
            matching = _matching_listeners(l1, ep.host, ep.port)
            if not matching or any(lp.protocols for lp in matching):
                continue
            for lp in matching:
                if lp.is_proxy_process or lp.protocols:
                    continue
                key = (lp.address, lp.port, lp.pid, lp.process_name)
                if key in hijacked_seen:
                    continue
                hijacked_seen.add(key)
                err_note = f", handshake={lp.handshake_error}" if lp.handshake_error else ""
                evidence.append(
                    f"{ep.source} 引用的 {ep.raw_redacted} 被非代理进程占用: "
                    f"{lp.process_name} (PID {lp.pid}, {lp.address}:{lp.port}{err_note})"
                )

    if not evidence:
        return

    findings.append(
        Finding(
            id="PROXY_PORT_HIJACKED",
            severity="critical",
            layer="L1",
            title="代理端口被非代理进程占用且协议握手失败",
            evidence=evidence,
            explanation=(
                "系统或工具代理指向的本机端口正被非代理进程监听，"
                "且 HTTP 与 SOCKS5 协议握手均未通过，客户端流量可能被错误服务吞掉。"
            ),
            manual_steps=[
                "使用 `tasklist /fi \"PID eq <PID>\"` 或任务管理器确认占用端口的程序。",
                "停止冲突程序，或在代理客户端中更换监听端口并重新同步系统/工具代理。",
            ],
        )
    )


def _rule_3_system_proxy_mismatch(
    l1: L1Result,
    wininet: LayerEntry | None,
    findings: list[Finding],
) -> None:
    if not l1.active_proxy_ports or wininet is None or not _wininet_manual_enabled(wininet):
        return

    loopback_eps = [ep for ep in wininet.endpoints if ep.scope == "loopback" and ep.port is not None]
    if not loopback_eps:
        return

    mismatched_eps = [ep for ep in loopback_eps if not _matching_active_ports(l1, ep.host, ep.port or 0)]
    if not mismatched_eps:
        return

    any_matched = len(mismatched_eps) < len(loopback_eps)
    all_dead = all(not _matching_listeners(l1, ep.host, ep.port or 0) for ep in mismatched_eps)
    severity: Severity = "critical" if (all_dead and not any_matched) else "warning"

    active_desc = [
        f"{lp.address}:{lp.port} ({lp.process_name}, {'/'.join(lp.protocols)})"
        for lp in l1.active_proxy_ports
    ]
    evidence = [f"WinINet 当前指向: {ep.raw_redacted}" for ep in mismatched_eps]
    evidence.append(f"L1 检测到活跃代理端口: {', '.join(active_desc)}")

    findings.append(
        Finding(
            id="SYSTEM_PROXY_MISMATCH",
            severity=severity,
            layer="L2",
            title="系统代理端口与实际运行中的代理客户端端口不一致",
            evidence=evidence,
            explanation=(
                "本机已有通过 HTTP/SOCKS5 协议握手的活跃代理端口，"
                "但 WinINet 系统代理仍指向其他未活跃或已变更的回环端口。"
            ),
            manual_steps=[
                "在代理客户端中重新勾选/刷新「设为系统代理」，或手动将系统代理端口改为 L1 检测到的活跃端口。",
            ],
        )
    )


def _rule_4_clock_drift(
    l5: L5Result | None,
    findings: list[Finding],
) -> None:
    if l5 is None or l5.clock.drift_seconds is None:
        return

    drift = l5.clock.drift_seconds
    abs_drift = abs(drift)
    if abs_drift <= 60.0:
        return

    severity: Severity = "critical" if abs_drift > 90.0 else "warning"
    findings.append(
        Finding(
            id="CLOCK_DRIFT_CRITICAL",
            severity=severity,
            layer="L5",
            title=f"系统时钟偏差过大 ({drift:+.1f}s)",
            evidence=[
                f"时钟来源: {l5.clock.source}",
                f"本地相对标准时间偏差: {drift:+.1f}s（阈值: warning > 60s, critical > 90s）",
            ],
            explanation=(
                "本机系统时间偏差过大，会直接导致 VMess/VLESS 等协议鉴权失败及 TLS 证书握手异常。"
            ),
            manual_steps=[
                "以管理员身份运行 `net start w32time` 后执行 `w32tm /resync` 立即同步时间。",
                "或在 Windows「设置 → 时间和语言 → 日期和时间」中开启自动设置时间并点击「立即同步」。",
            ],
        )
    )


def _rule_5_fake_ip_stale(
    l4: L4Result | None,
    findings: list[Finding],
    fixes: dict[str, FixActionSpec],
) -> None:
    if l4 is None or not l4.fake_ip_stale:
        return

    evidence = [
        f"{res.domain} -> {', '.join(res.ips)}"
        for res in l4.resolutions
        if res.is_fake_ip
    ]
    evidence.append("L3 显示 TUN 虚拟网卡当前未启用，198.18.0.0/15 Fake-IP 属于残留 DNS 缓存。")

    fixes["flush_dns"] = FixActionSpec(
        id="flush_dns",
        title="刷新本地 DNS 缓存 (ipconfig /flushdns)",
        description="清除残留的 198.18.0.0/15 Fake-IP DNS 缓存记录，恢复正常域名解析。",
        safe_auto=True,
        targets=["ipconfig /flushdns"],
    )
    findings.append(
        Finding(
            id="FAKE_IP_STALE_CACHE",
            severity="critical",
            layer="L4",
            title="检测到残留 Fake-IP DNS 缓存（TUN 未开启）",
            evidence=evidence,
            explanation=(
                "退出 TUN 模式后系统仍缓存了 198.18.0.0/15 的虚拟 Fake-IP 解析结果，"
                "导致访问对应域名时流量被发往不存在的本地路由。"
            ),
            recommended_fix_id="flush_dns",
        )
    )


def _pick_git_sync_target(
    matched_pairs: list[tuple[ProxyEndpoint, ListeningPort]],
) -> tuple[str, bool]:
    # Prefer an HTTP-capable active listener so git config --global http.proxy works cleanly.
    for ep, lp in matched_pairs:
        if "http" in lp.protocols and ep.port is not None:
            return _format_proxy_url("http", ep.host, ep.port), ep.has_credentials
    for ep, lp in matched_pairs:
        if "socks5" in lp.protocols and ep.port is not None:
            return _format_proxy_url("socks5h", ep.host, ep.port), ep.has_credentials
    first_ep, _ = matched_pairs[0]
    return first_ep.raw_redacted, first_ep.has_credentials


def _rule_6_terminal_browser_split(
    l1: L1Result,
    layers: dict[str, LayerEntry],
    l3: L3Result | None,
    findings: list[Finding],
    fixes: dict[str, FixActionSpec],
) -> None:
    if l3 is not None and l3.tun_owns_default_route:
        return

    wininet = layers.get("wininet")
    if wininet is None or not _wininet_manual_enabled(wininet):
        return

    matched_pairs: list[tuple[ProxyEndpoint, ListeningPort]] = []
    matched_ports: set[int] = set()
    for ep in wininet.endpoints:
        if ep.scope != "loopback" or ep.port is None:
            continue
        active_matches = _matching_active_ports(l1, ep.host, ep.port)
        if active_matches:
            matched_pairs.append((ep, active_matches[0]))
            matched_ports.add(ep.port)

    if not matched_pairs:
        return

    env_layer = layers.get("env")
    git_layer = layers.get("git")
    env_eps = env_layer.endpoints if env_layer is not None else []
    git_eps = git_layer.endpoints if git_layer is not None else []

    env_matches = any(ep.scope == "loopback" and ep.port in matched_ports for ep in env_eps)
    git_matches = any(ep.scope == "loopback" and ep.port in matched_ports for ep in git_eps)
    if env_matches or git_matches:
        return

    target_url, target_has_cred = _pick_git_sync_target(matched_pairs)
    git_has_cred = any(ep.has_credentials for ep in git_eps)
    git_has_non_loopback = any(ep.scope == "lan_or_external" for ep in git_eps)

    blocked_reasons: list[str] = []
    if target_has_cred:
        blocked_reasons.append("活动系统代理地址包含凭证，拒绝自动同步到 Git")
    if git_has_cred:
        blocked_reasons.append("现有 Git 代理配置包含凭证，拒绝自动覆盖或写入快照")
    if git_has_non_loopback:
        blocked_reasons.append("现有 Git 配置包含非回环/企业代理，拒绝自动覆盖")

    safe_auto = not blocked_reasons
    blocked_reason = "；".join(blocked_reasons) if blocked_reasons else None

    evidence = [
        f"WinINet 活动代理: {matched_pairs[0][0].raw_redacted}（对应 L1 活跃端口 {', '.join(str(p) for p in sorted(matched_ports))}）",
        f"env 代理匹配状态: {'未配置' if not env_eps else '端口不一致 (' + ', '.join(ep.raw_redacted for ep in env_eps) + ')'}",
        f"git 代理匹配状态: {'未配置' if not git_eps else '端口不一致 (' + ', '.join(ep.raw_redacted for ep in git_eps) + ')'}",
    ]
    manual_steps = [
        f"PowerShell 临时设置终端代理: `$env:HTTPS_PROXY='{target_url}'; $env:HTTP_PROXY='{target_url}'`",
        f"Git 全局代理设置: `git config --global http.proxy {target_url}` 与 `git config --global https.proxy {target_url}`",
    ]
    if l3 is None:
        manual_steps.append("注：快速模式未检测 L3 TUN 路由；如已开启 TUN 且终端正常连通可忽略此提示。")

    fixes["sync_git_proxy_to_active"] = FixActionSpec(
        id="sync_git_proxy_to_active",
        title="将 Git 全局代理同步到当前活跃系统代理",
        description=f"将 git --global http.proxy / https.proxy 设置为 {target_url}（先原子备份快照）。",
        safe_auto=safe_auto,
        targets=[target_url],
        blocked_reason=blocked_reason,
    )
    findings.append(
        Finding(
            id="TERMINAL_BROWSER_SPLIT",
            severity="warning",
            layer="L2",
            title="浏览器与终端/Git 代理配置割裂",
            evidence=evidence,
            explanation=(
                "浏览器默认读取 WinINet 系统代理，而 PowerShell、Git 等命令行工具通常只读取环境变量或各自配置。"
                "因此在未开启 TUN 默认路由时，会出现浏览器能访问但终端/Git 超时的现象。"
            ),
            recommended_fix_id="sync_git_proxy_to_active" if safe_auto else None,
            manual_steps=manual_steps,
        )
    )


def _find_git_entry_meta(git_layer: LayerEntry, ep: ProxyEndpoint) -> dict[str, Any] | None:
    entries = git_layer.details.get("entries")
    if not isinstance(entries, list):
        return None
    parts = ep.source.split(":", 2)
    scope = parts[1] if len(parts) > 1 else ""
    key = parts[2] if len(parts) > 2 else ""
    for item in entries:
        if not isinstance(item, dict):
            continue
        if item.get("scope") == scope and item.get("key") == key and item.get("value") == ep.raw_redacted:
            return item
    for item in entries:
        if isinstance(item, dict) and item.get("scope") == scope and item.get("key") == key:
            return item
    return None


def _find_pip_config_path(pip_layer: LayerEntry, ep: ProxyEndpoint) -> str:
    entries = pip_layer.details.get("entries")
    if isinstance(entries, list):
        for item in entries:
            if isinstance(item, dict) and item.get("value") == ep.raw_redacted and item.get("config_path"):
                return str(item["config_path"])
    raw_path = pip_layer.details.get("config_path")
    return str(raw_path) if raw_path else r"%APPDATA%\pip\pip.ini"


def _manual_step_for_tool_endpoint(layer: LayerEntry, ep: ProxyEndpoint) -> str:
    src = ep.source
    cred_note = "（含凭证，禁止自动修改）" if ep.has_credentials else ""
    if src.startswith("env:user:"):
        var_name = src.split(":", 2)[2]
        return f"{src}{cred_note}: 手动删除用户环境变量 `{var_name}`（`[Environment]::SetEnvironmentVariable('{var_name}', $null, 'User')`）。"
    if src.startswith("env:system:"):
        var_name = src.split(":", 2)[2]
        return f"{src}{cred_note}: 需管理员权限清理系统环境变量 `{var_name}`（`[Environment]::SetEnvironmentVariable('{var_name}', $null, 'Machine')`）。"
    if src.startswith("env:process:"):
        var_name = src.split(":", 2)[2]
        return f"{src}{cred_note}: 仅当前进程环境变量失效，可在终端执行 `Remove-Item Env:{var_name}` 或检查父进程启动脚本。"
    if src.startswith("git:"):
        meta = _find_git_entry_meta(layer, ep)
        parts = src.split(":", 2)
        scope = parts[1] if len(parts) > 1 else "unknown"
        key = parts[2] if len(parts) > 2 else "http.proxy"
        origin = str(meta.get("origin")) if meta and meta.get("origin") else scope
        scope_flag = f"--{scope} " if scope in {"global", "system", "local"} else ""
        return f"{src}{cred_note} ({origin}): 执行 `git config {scope_flag}--unset {key}`。"
    if src.startswith("npm:npmrc:"):
        cfg_path = str(layer.details.get("config_path") or r"%USERPROFILE%\.npmrc")
        key = src.split(":", 2)[2]
        return f"{src}{cred_note}: 编辑 `{cfg_path}` 删除 `{key}` 行，或执行 `npm config delete {key}`。"
    if src.startswith("npm:env:"):
        parts = src.split(":", 3)
        scope = parts[2] if len(parts) > 2 else "process"
        var_name = parts[3] if len(parts) > 3 else "NPM_CONFIG_PROXY"
        return f"{src}{cred_note}: 手动清理 {scope} 级 npm 环境变量 `{var_name}`。"
    if src.startswith("pip:"):
        cfg_path = _find_pip_config_path(layer, ep)
        return f"{src}{cred_note}: 编辑 `{cfg_path}` 删除 `[global]` 下的 `proxy` 配置，或执行 `pip config unset global.proxy`。"
    return f"{src}{cred_note}: 手动检查并清理失效代理配置 `{ep.raw_redacted}`。"


def _dedupe_ci(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        low = item.lower()
        if low not in seen:
            seen.add(low)
            out.append(item)
    return out


def _rule_7_stale_tool_proxy(
    l1: L1Result,
    layers: dict[str, LayerEntry],
    findings: list[Finding],
    fixes: dict[str, FixActionSpec],
) -> None:
    stale_evidence: list[str] = []
    protected_evidence: list[str] = []
    manual_steps: list[str] = []

    blocked_env_user_reasons: dict[str, list[str]] = {}
    blocked_git_global_reasons: dict[str, list[str]] = {}
    stale_env_user_candidates: list[tuple[LayerEntry, ProxyEndpoint]] = []
    stale_git_global_candidates: list[tuple[LayerEntry, ProxyEndpoint]] = []

    skipped_env_notes: list[str] = []
    skipped_git_notes: list[str] = []

    def _record_block(bucket: dict[str, list[str]], source: str, reason: str) -> None:
        reasons = bucket.setdefault(source.lower(), [])
        if reason not in reasons:
            reasons.append(reason)

    for layer_name in _TOOL_LAYERS:
        layer = layers.get(layer_name)
        if layer is None:
            continue
        for ep in layer.endpoints:
            is_env_user = ep.source.startswith(_LOOPBACK_ENV_PREFIX)
            is_git_global = ep.source.startswith(_GLOBAL_GIT_PREFIX) or ep.source == "git:global"
            block_bucket = (
                blocked_env_user_reasons
                if is_env_user
                else (blocked_git_global_reasons if is_git_global else None)
            )

            if ep.has_credentials and block_bucket is not None:
                _record_block(block_bucket, ep.source, "含凭证")

            if ep.scope == "lan_or_external":
                protected_evidence.append(f"受保护非回环代理 ({ep.source}): {ep.raw_redacted}")
                if block_bucket is not None:
                    _record_block(block_bucket, ep.source, "存在非回环代理")
                continue
            if ep.scope != "loopback":
                continue
            if ep.port is None:
                if block_bucket is not None:
                    _record_block(block_bucket, ep.source, "存在无端口/未校验条目")
                continue
            if _matching_listeners(l1, ep.host, ep.port):
                if block_bucket is not None:
                    _record_block(block_bucket, ep.source, "存在仍在监听的同名条目")
                continue

            stale_evidence.append(f"失效回环代理 ({ep.source}): {ep.raw_redacted}")
            if is_env_user:
                stale_env_user_candidates.append((layer, ep))
            elif is_git_global:
                stale_git_global_candidates.append((layer, ep))
            else:
                manual_steps.append(_manual_step_for_tool_endpoint(layer, ep))
                if ep.source.startswith("env:"):
                    skipped_env_notes.append(f"非用户级环境变量跳过: {ep.source}")
                elif ep.source.startswith("git:"):
                    skipped_git_notes.append(f"非 global Git 配置跳过: {ep.source}")

    clean_env_user: list[str] = []
    blocked_env_user: list[str] = []
    for layer, ep in stale_env_user_candidates:
        reasons = blocked_env_user_reasons.get(ep.source.lower(), [])
        if reasons:
            blocked_env_user.append(ep.source)
            reason_text = "、".join(reasons)
            skipped_env_notes.append(f"冲突/受限跳过: {ep.source}（{reason_text}）")
            manual_steps.append(f"{_manual_step_for_tool_endpoint(layer, ep)}（同键冲突/受限原因：{reason_text}）")
        else:
            clean_env_user.append(ep.source)

    clean_git_global: list[str] = []
    blocked_git_global: list[str] = []
    for layer, ep in stale_git_global_candidates:
        reasons = blocked_git_global_reasons.get(ep.source.lower(), [])
        if reasons:
            blocked_git_global.append(ep.source)
            reason_text = "、".join(reasons)
            skipped_git_notes.append(f"冲突/受限跳过: {ep.source}（{reason_text}）")
            manual_steps.append(f"{_manual_step_for_tool_endpoint(layer, ep)}（同键冲突/受限原因：{reason_text}）")
        else:
            clean_git_global.append(ep.source)

    clean_env_user = _dedupe_ci(clean_env_user)
    blocked_env_user = _dedupe_ci(blocked_env_user)
    clean_git_global = _dedupe_ci(clean_git_global)
    blocked_git_global = _dedupe_ci(blocked_git_global)

    if clean_env_user:
        fixes["clear_stale_env_proxy"] = FixActionSpec(
            id="clear_stale_env_proxy",
            title="清理失效的用户级回环代理环境变量",
            description="移除 HKCU\\Environment 中指向未监听回环端口且无凭证的代理环境变量（先原子备份快照）。",
            safe_auto=True,
            targets=clean_env_user,
            blocked_reason="；".join(_dedupe_preserve(skipped_env_notes)) if skipped_env_notes else None,
        )
    elif blocked_env_user:
        fixes["clear_stale_env_proxy"] = FixActionSpec(
            id="clear_stale_env_proxy",
            title="清理失效的用户级回环代理环境变量",
            description="检测到含凭证或存在同键冲突的用户级代理环境变量，拒绝自动修改。",
            safe_auto=False,
            targets=blocked_env_user,
            blocked_reason="；".join(_dedupe_preserve(skipped_env_notes))
            or "环境变量包含凭证或存在同键冲突，拒绝自动修改或写入快照，请手动清理。",
        )

    if clean_git_global:
        fixes["clear_stale_git_proxy"] = FixActionSpec(
            id="clear_stale_git_proxy",
            title="清理失效的 Git 全局回环代理",
            description="移除 ~/.gitconfig 中指向未监听回环端口且无凭证的 http.proxy/https.proxy（先原子备份快照）。",
            safe_auto=True,
            targets=clean_git_global,
            blocked_reason="；".join(_dedupe_preserve(skipped_git_notes)) if skipped_git_notes else None,
        )
    elif blocked_git_global:
        fixes["clear_stale_git_proxy"] = FixActionSpec(
            id="clear_stale_git_proxy",
            title="清理失效的 Git 全局回环代理",
            description="检测到含凭证或存在多值/同键冲突的 Git 全局代理配置，拒绝自动修改。",
            safe_auto=False,
            targets=blocked_git_global,
            blocked_reason="；".join(_dedupe_preserve(skipped_git_notes))
            or "Git 代理配置包含凭证或存在同键冲突，拒绝自动修改或写入快照，请手动清理。",
        )

    if stale_evidence:
        recommended_fix_id: str | None = None
        if clean_env_user:
            recommended_fix_id = "clear_stale_env_proxy"
        elif clean_git_global:
            recommended_fix_id = "clear_stale_git_proxy"
        findings.append(
            Finding(
                id="STALE_TOOL_PROXY",
                severity="warning",
                layer="L2",
                title="检测到残留或失效的命令行工具代理配置",
                evidence=stale_evidence + protected_evidence,
                explanation=(
                    "部分 CLI 工具（环境变量、Git、npm、pip）仍指向未监听的本机回环端口。"
                    "仅无凭证的用户级环境变量与 Git 全局回环代理支持自动清理，其余项及非回环代理均需人工确认。"
                ),
                recommended_fix_id=recommended_fix_id,
                manual_steps=_dedupe_preserve(manual_steps),
            )
        )
    elif protected_evidence:
        findings.append(
            Finding(
                id="STALE_TOOL_PROXY",
                severity="info",
                layer="L2",
                title="检测到非回环/企业代理配置（已受保护跳过自动清理）",
                evidence=protected_evidence,
                explanation=(
                    "上述工具代理指向局域网或外部主机，可能属于企业代理配置。"
                    "ProxyLens 绝不会对非回环地址执行自动清理操作。"
                ),
                recommended_fix_id=None,
                manual_steps=["如需确认企业代理是否可用，请使用 `proxylens check --proxy <proxy_url> --targets <url>` 定向测试。"],
            )
        )


def _rule_8_wpad_conflict(
    wininet: LayerEntry | None,
    findings: list[Finding],
    fixes: dict[str, FixActionSpec],
) -> None:
    if wininet is None or not _wininet_manual_enabled(wininet) or wininet.wpad_enabled is not True:
        return

    has_cred = (
        any(ep.has_credentials for ep in wininet.endpoints)
        or bool(wininet.pac_has_credentials)
        or bool(wininet.details.get("has_credentials"))
        or bool(wininet.details.get("conn_blob_has_credentials"))
    )
    safe_auto = not has_cred
    blocked_reason = (
        "检测到 WinINet 代理、PAC 或 DefaultConnectionSettings 包含凭证信息，拒绝自动修改或写入快照"
        if has_cred
        else None
    )
    manual_steps: list[str] = []
    if not safe_auto:
        manual_steps.append("打开 Windows「设置 → 网络和 Internet → 代理」，手动关闭「自动检测设置 (WPAD)」。")

    fixes["disable_wpad"] = FixActionSpec(
        id="disable_wpad",
        title="关闭 WinINet 自动检测设置 (WPAD)",
        description="清除 DefaultConnectionSettings 中的 WPAD 标志位 (0x08)，避免与手动代理冲突（先原子备份快照）。",
        safe_auto=safe_auto,
        targets=["DefaultConnectionSettings"],
        blocked_reason=blocked_reason,
    )
    findings.append(
        Finding(
            id="WPAD_CONFLICT",
            severity="warning",
            layer="L2",
            title="手动系统代理与 WPAD 自动检测同时开启",
            evidence=[
                "WinINet ProxyEnable=1（已启用手动代理）",
                "DefaultConnectionSettings 第 9 字节 WPAD 标志位 (0x08) 为开启状态",
            ],
            explanation=(
                "同时开启手动代理和 WPAD 自动检测可能导致部分应用首包探测卡顿、超时或回退到错误代理。"
            ),
            recommended_fix_id="disable_wpad" if safe_auto else None,
            manual_steps=manual_steps,
        )
    )


def _rule_9_tun_vpn_route_conflict(
    l3: L3Result | None,
    findings: list[Finding],
) -> None:
    if l3 is None or not l3.metric_conflicts:
        return

    evidence = list(l3.metric_conflicts)
    if l3.tun_adapters:
        evidence.append("TUN 网卡: " + ", ".join(f"{a.name} ({a.status})" for a in l3.tun_adapters))
    if l3.vpn_adapters:
        evidence.append("VPN 网卡: " + ", ".join(f"{a.name} ({a.status})" for a in l3.vpn_adapters))

    findings.append(
        Finding(
            id="TUN_VPN_ROUTE_CONFLICT",
            severity="warning",
            layer="L3",
            title="TUN 与 VPN/多默认路由存在跃点数或抢占冲突",
            evidence=evidence,
            explanation=(
                "多个虚拟网卡同时处于启用状态或竞争 0.0.0.0/0 默认路由，"
                "易造成分流失效、内网断联或路由环路。"
            ),
            manual_steps=[
                "临时关闭其中一个 TUN/VPN 客户端，确认是否恢复正常。",
                "如必须共存，请在代理或 VPN 客户端中配置路由排除规则或调整网卡跃点数 (metric)。",
            ],
        )
    )


def _rule_10_wsl2_localhost_isolation(
    l1: L1Result,
    wsl2: LayerEntry | None,
    findings: list[Finding],
) -> None:
    if wsl2 is None:
        return
    if not (wsl2.enabled or bool(wsl2.details.get("config_exists"))):
        return
    networking_mode = str(wsl2.details.get("networkingMode") or "").strip().lower()
    if networking_mode == "mirrored":
        return
    if not l1.active_proxy_ports:
        return
    if not all(is_loopback_host(lp.address) for lp in l1.active_proxy_ports):
        return

    cfg_path = str(wsl2.details.get("config_path") or r"%USERPROFILE%\.wslconfig")
    ports_desc = ", ".join(f"{lp.address}:{lp.port}" for lp in l1.active_proxy_ports)
    findings.append(
        Finding(
            id="WSL2_LOCALHOST_ISOLATION",
            severity="info",
            layer="L2",
            title="WSL2 未开启 mirrored 网络且代理仅监听回环地址",
            evidence=[
                f"WSL2 配置文件: {cfg_path} (networkingMode={networking_mode or '未设置/默认 nat'})",
                f"L1 活跃代理仅绑定回环地址: {ports_desc}",
            ],
            explanation=(
                "WSL2 在默认 NAT 模式下无法通过 127.0.0.1 直接访问宿主机回环代理端口，"
                "可能导致 WSL2 内部 curl/git/apt 等工具无法走宿主机代理。"
            ),
            manual_steps=[
                f"在 Windows 11 22H2+ 可编辑 `{cfg_path}`，于 `[wsl2]` 下设置 `networkingMode=mirrored` 后执行 `wsl --shutdown`。",
                "或在代理客户端中开启「允许局域网连接 (Allow LAN)」并在 WSL2 中使用宿主机网关 IP。",
            ],
        )
    )


def _active_proxy_handshake_ok(l1: L1Result, proxy_used: str | None) -> bool:
    if not proxy_used:
        return bool(l1.active_proxy_ports)
    ep = parse_proxy_endpoint(proxy_used, source="l5")
    if ep is None:
        return bool(l1.active_proxy_ports)
    if ep.scope == "lan_or_external":
        return True
    if ep.port is None:
        return False
    return bool(_matching_active_ports(l1, ep.host, ep.port))


def _format_probe_evidence(label: str, probes: list[Any]) -> str:
    if not probes:
        return f"{label}: 未执行"
    ok_count = sum(1 for p in probes if p.ok)
    parts = [f"{p.url} ({'OK ' + str(p.status_code) if p.ok else (p.error or 'fail')})" for p in probes]
    return f"{label} ({ok_count}/{len(probes)}): " + "; ".join(parts)


def _rule_11_upstream_or_network_fault(
    l1: L1Result,
    l5: L5Result | None,
    findings: list[Finding],
) -> None:
    if l5 is None:
        return

    if l5.topology_mode == "tun_default_route":
        domestic_tun = [p for p in l5.direct_probes if p.group == "domestic"]
        intl_tun = list(l5.proxy_probes) + [
            p
            for p in l5.direct_probes
            if p.group == "international" or (p.group == "custom" and p.path == "os_default_route_via_tun")
        ]
        custom_tun = [p for p in l5.direct_probes if p.group == "custom"]
        all_tun = list(l5.direct_probes) + list(l5.proxy_probes)

        if (
            domestic_tun
            and any(p.ok for p in domestic_tun)
            and intl_tun
            and all(not p.ok for p in intl_tun)
        ):
            findings.append(
                Finding(
                    id="UPSTREAM_NODE_OR_NETWORK_FAULT",
                    severity="critical",
                    layer="L5",
                    title="TUN 分流正常，但代理出站节点或上游线路异常",
                    evidence=[
                        _format_probe_evidence("国内 TUN 路径探测", domestic_tun),
                        _format_probe_evidence("国际/代理探测", intl_tun),
                    ],
                    explanation=(
                        "TUN 默认路由下国内目标可正常连通，说明虚拟网卡及本地分流工作正常；"
                        "但海外/代理目标全部失败，故障集中于远端节点、协议参数或上游线路。"
                    ),
                    manual_steps=[
                        "在代理客户端切换其他节点或核对协议/端口/TLS 参数与客户端核心日志。",
                    ],
                )
            )
            return

        if all_tun and all(not p.ok for p in all_tun):
            if domestic_tun or custom_tun:
                findings.append(
                    Finding(
                        id="UPSTREAM_NODE_OR_NETWORK_FAULT",
                        severity="critical",
                        layer="L5",
                        title="TUN 虚拟网卡接管默认路由后断流（疑似路由环路、TUN 协议栈异常或内核失联），建议先切回系统代理模式验证物理网络",
                        evidence=[_format_probe_evidence("TUN 默认路由探测", all_tun)],
                        explanation=(
                            "当前 0.0.0.0/0 默认路由被 TUN 虚拟网卡接管，所有流量均经 TUN 转发后失败，"
                            "因此不能直接判定为物理网络或宽带故障。"
                        ),
                        manual_steps=[
                            "先关闭 TUN 模式并切回系统代理模式，再重跑 `proxylens check` 验证物理直连网络。",
                            "检查代理客户端内核是否存活及 TUN 路由规则是否产生环路。",
                        ],
                    )
                )
            else:
                findings.append(
                    Finding(
                        id="UPSTREAM_NODE_OR_NETWORK_FAULT",
                        severity="warning",
                        layer="L5",
                        title="未测国内直连基线，经 TUN 访问目标全部失败，建议先切回系统代理模式验证物理网络",
                        evidence=[_format_probe_evidence("TUN 目标探测", all_tun)],
                        explanation=(
                            "本次诊断跳过了国内直连基线且 TUN 接管了默认路由，"
                            "无法区分是 TUN 协议栈故障还是上游节点异常，请勿直接归因为宽带断网。"
                        ),
                        manual_steps=[
                            "去除 `--no-direct-baseline` 重跑诊断，或切回系统代理模式验证。",
                        ],
                    )
                )
        return

    # Standard (non-TUN) topology
    domestic = [p for p in l5.direct_probes if p.group == "domestic"]
    baseline = domestic if domestic else list(l5.direct_probes)
    proxy_probes = list(l5.proxy_probes)

    if (
        baseline
        and any(p.ok for p in baseline)
        and proxy_probes
        and all(not p.ok for p in proxy_probes)
        and _active_proxy_handshake_ok(l1, l5.proxy_used)
    ):
        findings.append(
            Finding(
                id="UPSTREAM_NODE_OR_NETWORK_FAULT",
                severity="critical",
                layer="L5",
                title="本地代理链路正常，故障位于远端节点、协议参数或上游线路",
                evidence=[
                    _format_probe_evidence("国内直连基线", baseline),
                    _format_probe_evidence("经代理探测", proxy_probes),
                    f"活跃代理端点: {l5.proxy_used or 'local active port'}",
                ],
                explanation=(
                    "国内直连连通性正常且本地代理协议握手已通过，因此无需盲目重置本机系统代理配置。"
                    "问题大概率位于远端节点可用性、服务端鉴权/协议参数或上游跨境线路。"
                ),
                manual_steps=[
                    "切换节点或检查代理客户端核心日志中的远端连接/TLS/鉴权报错。",
                    "确认本机时间偏差正常且订阅节点未过期（请勿向工具暴露订阅或节点密钥）。",
                ],
            )
        )
        return

    if baseline and all(not p.ok for p in baseline):
        findings.append(
            Finding(
                id="UPSTREAM_NODE_OR_NETWORK_FAULT",
                severity="critical",
                layer="L5",
                title="基础物理网络或运营商直连异常",
                evidence=[
                    _format_probe_evidence("国内直连基线", baseline),
                    _format_probe_evidence("经代理探测", proxy_probes),
                ],
                explanation=(
                    "非 TUN 模式下所有国内直连基线探测均失败，本机到公网的基础物理连接、路由器或 DNS 可能已中断。"
                ),
                manual_steps=[
                    "检查网线/Wi-Fi 连接状态、默认网关及本地路由器是否可访问。",
                    "检查 DNS 解析状态并在网络恢复后重新运行 `proxylens check`。",
                ],
            )
        )
        return

    if not baseline and proxy_probes and all(not p.ok for p in proxy_probes):
        findings.append(
            Finding(
                id="UPSTREAM_NODE_OR_NETWORK_FAULT",
                severity="warning",
                layer="L5",
                title="未测国内直连基线，经代理访问目标全部失败",
                evidence=[_format_probe_evidence("经代理探测", proxy_probes)],
                explanation=(
                    "本次诊断跳过了国内直连基线测试，仅确认经代理访问目标全部失败；"
                    "在未完成直连基线验证前不判定为物理网络中断。"
                ),
                manual_steps=[
                    "去除 `--no-direct-baseline` 参数重新运行 `proxylens check` 以区分本地直连与节点故障。",
                ],
            )
        )


def analyze_report(
    l1: L1Result,
    l2: L2Result,
    l3: L3Result | None,
    l4: L4Result | None,
    l5: L5Result | None,
) -> tuple[list[Finding], list[FixActionSpec]]:
    """Run all 11 deterministic root-cause rules and return severity-sorted findings and fixes."""
    findings: list[Finding] = []
    fixes: dict[str, FixActionSpec] = {}
    layers = _layer_map(l2)
    wininet = layers.get("wininet")

    _rule_1_zombie_system_proxy(l1, wininet, findings, fixes)
    _rule_2_proxy_port_hijacked(l1, layers, findings)
    _rule_3_system_proxy_mismatch(l1, wininet, findings)
    _rule_4_clock_drift(l5, findings)
    _rule_5_fake_ip_stale(l4, findings, fixes)
    _rule_6_terminal_browser_split(l1, layers, l3, findings, fixes)
    _rule_7_stale_tool_proxy(l1, layers, findings, fixes)
    _rule_8_wpad_conflict(wininet, findings, fixes)
    _rule_9_tun_vpn_route_conflict(l3, findings)
    _rule_10_wsl2_localhost_isolation(l1, layers.get("wsl2"), findings)
    _rule_11_upstream_or_network_fault(l1, l5, findings)

    findings.sort(key=lambda item: _SEVERITY_RANK[item.severity])
    return findings, list(fixes.values())
