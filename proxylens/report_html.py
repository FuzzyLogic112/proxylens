"""Offline self-contained two-tier sanitized HTML diagnostic report generator."""

from __future__ import annotations

import html
from typing import Any

from proxylens import __version__
from proxylens.models import DiagnosticReport
from proxylens.sanitize import sanitize_report_dict

_LAYER_ORDER: tuple[str, ...] = ("wininet", "winhttp", "env", "git", "npm", "pip", "wsl2")
_LAYER_LABELS: dict[str, str] = {
    "wininet": "WinINet 系统代理",
    "winhttp": "WinHTTP 服务代理",
    "env": "环境变量",
    "git": "Git",
    "npm": "npm",
    "pip": "pip",
    "wsl2": "WSL2",
}
_STATUS_META: dict[str, tuple[str, str]] = {
    "ok": ("正常", "badge-ok"),
    "warn": ("警告", "badge-warn"),
    "error": ("异常", "badge-error"),
    "info": ("提示", "badge-info"),
    "skipped": ("跳过", "badge-muted"),
}
_SEVERITY_META: dict[str, tuple[str, str, str]] = {
    "critical": ("严重", "badge-error", "finding-critical"),
    "warning": ("警告", "badge-warn", "finding-warning"),
    "info": ("提示", "badge-info", "finding-info"),
}
_PATH_LABELS: dict[str, str] = {
    "direct": "直连",
    "via_proxy": "经代理",
    "os_default_route_via_tun": "TUN 默认路由",
}
_GROUP_LABELS: dict[str, str] = {
    "domestic": "国内",
    "international": "国际",
    "custom": "自定义",
}
_CATEGORY_LABELS: dict[str, str] = {
    "physical": "物理网卡",
    "tun": "TUN 虚拟网卡",
    "vpn": "VPN 网卡",
    "other": "其他",
}


def _esc(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _as_dict_list(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _as_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def _compute_health(report: dict[str, Any]) -> tuple[str, str]:
    findings = _as_dict_list(report.get("findings"))
    if any(f.get("severity") == "critical" for f in findings):
        return "严重异常", "badge-error"
    for key in ("l1", "l2", "l3", "l4", "l5"):
        section = report.get(key)
        if isinstance(section, dict) and section.get("status") == "error":
            return "存在异常", "badge-error"
    if any(f.get("severity") == "warning" for f in findings):
        return "存在警告", "badge-warn"
    for key in ("l1", "l2", "l3", "l4", "l5"):
        section = report.get(key)
        if isinstance(section, dict) and section.get("status") == "warn":
            return "存在警告", "badge-warn"
    return "运行正常", "badge-ok"


def _topology_label(report: dict[str, Any]) -> str:
    l5 = report.get("l5")
    if isinstance(l5, dict):
        mode = l5.get("topology_mode")
        if mode == "tun_default_route":
            return "TUN 接管路由"
        if mode == "standard":
            return "标准双路"
    if report.get("mode") == "layers_fast":
        return "快速检查 (L1+L2)"
    return "标准双路"


def _status_badge(status: Any) -> str:
    label, css = _STATUS_META.get(str(status or "info"), (str(status or "未知"), "badge-muted"))
    return f'<span class="badge {css}">{_esc(label)}</span>'


def _render_findings(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return (
            '<div class="empty-ok">'
            "<strong>未发现代理或路由异常</strong>"
            "<span>当前检测层级未命中根因告警规则。</span>"
            "</div>"
        )
    cards: list[str] = []
    for item in findings:
        sev = str(item.get("severity") or "info")
        sev_label, sev_badge, card_cls = _SEVERITY_META.get(sev, ("提示", "badge-info", "finding-info"))
        layer = _esc(item.get("layer") or "—")
        title = _esc(item.get("title") or "未命名问题")
        explanation = _esc(item.get("explanation") or "")
        fix_id = item.get("recommended_fix_id")
        evidence = _as_str_list(item.get("evidence"))
        steps = _as_str_list(item.get("manual_steps"))

        meta_parts = [
            f'<span class="badge {sev_badge}">{_esc(sev_label)}</span>',
            f'<span class="pill mono">{layer}</span>',
        ]
        if fix_id:
            meta_parts.append(f'<span class="pill pill-fix mono">建议动作: {_esc(fix_id)}</span>')

        evidence_html = ""
        if evidence:
            lis = "".join(f'<li class="mono">{_esc(line)}</li>' for line in evidence)
            evidence_html = f'<div class="finding-sub"><div class="sub-label">证据</div><ul>{lis}</ul></div>'

        steps_html = ""
        if steps:
            lis = "".join(f"<li>{_esc(step)}</li>" for step in steps)
            steps_html = f'<div class="finding-sub"><div class="sub-label">手动排查建议</div><ol>{lis}</ol></div>'

        cards.append(
            f'<article class="finding-card {card_cls}">'
            f'<div class="finding-head"><h3>{title}</h3><div class="finding-tags">{"".join(meta_parts)}</div></div>'
            f'<p class="finding-desc">{explanation}</p>'
            f"{evidence_html}{steps_html}"
            "</article>"
        )
    return "\n".join(cards)


def _render_fix_actions(fix_actions: list[dict[str, Any]]) -> str:
    if not fix_actions:
        return ""
    rows: list[str] = []
    for action in fix_actions:
        safe_auto = bool(action.get("safe_auto"))
        badge = (
            '<span class="badge badge-ok">可自动执行</span>'
            if safe_auto
            else '<span class="badge badge-muted">受限/手动</span>'
        )
        blocked = action.get("blocked_reason")
        blocked_html = f'<div class="note-amber">{_esc(blocked)}</div>' if blocked else ""
        targets = ", ".join(_as_str_list(action.get("targets"))) or "—"
        rows.append(
            "<tr>"
            f'<td class="mono">{_esc(action.get("id"))}</td>'
            f"<td><strong>{_esc(action.get('title'))}</strong><div class=\"muted\">{_esc(action.get('description'))}</div>{blocked_html}</td>"
            f"<td>{badge}</td>"
            f'<td class="mono">{_esc(targets)}</td>'
            "</tr>"
        )
    return (
        '<section class="card">'
        '<div class="section-head"><h2>修复建议清单（离线只读）</h2></div>'
        '<div class="table-wrap"><table>'
        "<thead><tr><th>动作 ID</th><th>说明</th><th>自动修复资格</th><th>目标范围</th></tr></thead>"
        f'<tbody>{"".join(rows)}</tbody>'
        "</table></div></section>"
    )


def _format_layer_extras(entry: dict[str, Any]) -> str:
    parts: list[str] = []
    bypass = _as_str_list(entry.get("bypass"))
    if bypass:
        parts.append(f'<div><span class="sub-inline">绕过:</span> <span class="mono">{_esc("; ".join(bypass))}</span></div>')
    pac_url = entry.get("pac_url")
    if pac_url:
        cred_tag = ' <span class="badge badge-warn">含凭证已脱敏</span>' if entry.get("pac_has_credentials") else ""
        parts.append(f'<div><span class="sub-inline">PAC:</span> <span class="mono">{_esc(pac_url)}</span>{cred_tag}</div>')
    wpad = entry.get("wpad_enabled")
    if wpad is not None:
        wpad_text = "开启" if wpad else "关闭"
        parts.append(f'<div><span class="sub-inline">WPAD:</span> {_esc(wpad_text)}</div>')
    details = entry.get("details")
    if isinstance(details, dict):
        if entry.get("layer") == "wsl2":
            wsl_items = [
                f"{key}={details[key]}"
                for key in ("networkingMode", "dnsTunneling", "autoProxy")
                if details.get(key) is not None
            ]
            if wsl_items:
                parts.append(f'<div class="mono">{_esc(", ".join(wsl_items))}</div>')
        elif details.get("config_path"):
            parts.append(
                f'<div><span class="sub-inline">配置:</span> <span class="mono">{_esc(details.get("config_path"))}</span></div>'
            )
    return "".join(parts) or '<span class="muted">—</span>'


def _render_layer_matrix(l2: dict[str, Any] | None) -> str:
    raw_layers = _as_dict_list(l2.get("layers")) if isinstance(l2, dict) else []
    by_name = {str(item.get("layer") or "").lower(): item for item in raw_layers}
    ordered: list[tuple[str, dict[str, Any] | None]] = [(name, by_name.pop(name, None)) for name in _LAYER_ORDER]
    for extra_name, extra_entry in by_name.items():
        ordered.append((extra_name, extra_entry))

    rows: list[str] = []
    for name, entry in ordered:
        label = _LAYER_LABELS.get(name, name)
        if entry is None:
            rows.append(
                f"<tr><td><strong>{_esc(label)}</strong></td>"
                f"<td>{_status_badge('skipped')}</td>"
                '<td>—</td><td><span class="muted">未采集</span></td><td>—</td><td>—</td></tr>'
            )
            continue
        enabled = bool(entry.get("enabled"))
        enabled_html = (
            '<span class="badge badge-info">已启用</span>'
            if enabled
            else '<span class="badge badge-muted">未启用</span>'
        )
        endpoints = _as_dict_list(entry.get("endpoints"))
        if endpoints:
            ep_lines: list[str] = []
            for ep in endpoints:
                scope_label = "回环" if ep.get("scope") == "loopback" else "非回环"
                cred_html = ' <span class="badge badge-warn">含凭证</span>' if ep.get("has_credentials") else ""
                ep_lines.append(
                    f'<div class="ep-item"><span class="mono">{_esc(ep.get("raw_redacted") or "—")}</span> '
                    f'<span class="pill">{_esc(scope_label)}</span>{cred_html}</div>'
                )
            ep_html = "".join(ep_lines)
        else:
            ep_html = '<span class="muted">无</span>'

        rows.append(
            "<tr>"
            f"<td><strong>{_esc(label)}</strong></td>"
            f"<td>{_status_badge(entry.get('status'))}</td>"
            f"<td>{enabled_html}</td>"
            f"<td>{ep_html}</td>"
            f"<td>{_format_layer_extras(entry)}</td>"
            f'<td>{_esc(entry.get("note") or "—")}</td>'
            "</tr>"
        )

    return (
        '<div class="table-wrap"><table>'
        "<thead><tr><th>层级</th><th>状态</th><th>启用</th><th>代理端点</th><th>绕过 / 附加信息</th><th>备注</th></tr></thead>"
        f'<tbody>{"".join(rows)}</tbody>'
        "</table></div>"
    )


def _render_l1(l1: dict[str, Any] | None) -> str:
    if not isinstance(l1, dict):
        return '<p class="muted">未执行 L1 进程与端口探测。</p>'
    processes = _as_dict_list(l1.get("processes"))
    active_ports = _as_dict_list(l1.get("active_proxy_ports"))
    listening = _as_dict_list(l1.get("listening_ports"))

    proc_html = (
        " ".join(
            f'<span class="pill mono">{_esc(p.get("name"))} (PID {_esc(p.get("pid"))})</span>'
            for p in processes
        )
        or '<span class="muted">未发现常见代理客户端进程</span>'
    )

    def _port_rows(items: list[dict[str, Any]]) -> str:
        if not items:
            return '<tr><td colspan="6" class="muted">无记录</td></tr>'
        out: list[str] = []
        for lp in items:
            protos = ", ".join(_as_str_list(lp.get("protocols"))) or "—"
            is_proxy = "是" if lp.get("is_proxy_process") else "否"
            out.append(
                "<tr>"
                f'<td class="mono">{_esc(lp.get("address"))}:{_esc(lp.get("port"))}</td>'
                f'<td class="mono">{_esc(lp.get("pid"))}</td>'
                f'<td class="mono">{_esc(lp.get("process_name"))}</td>'
                f"<td>{_esc(is_proxy)}</td>"
                f'<td class="mono">{_esc(protos)}</td>'
                f'<td class="mono">{_esc(lp.get("handshake_error") or "—")}</td>'
                "</tr>"
            )
        return "".join(out)

    note_html = f'<p class="muted">{_esc(l1.get("note"))}</p>' if l1.get("note") else ""
    return (
        f'<div class="kv-row"><span>状态：{_status_badge(l1.get("status"))}</span>'
        f"<span>代理进程：{len(processes)}</span>"
        f"<span>活跃代理端口：{len(active_ports)}</span>"
        f"<span>监听端口总数：{len(listening)}</span></div>"
        f"{note_html}"
        f'<div class="block"><h4>检测到的代理进程</h4><div class="pill-list">{proc_html}</div></div>'
        '<div class="block"><h4>活跃代理端口握手</h4><div class="table-wrap"><table>'
        "<thead><tr><th>地址:端口</th><th>PID</th><th>进程</th><th>代理进程</th><th>协议</th><th>握手错误</th></tr></thead>"
        f"<tbody>{_port_rows(active_ports)}</tbody></table></div></div>"
        '<div class="block"><h4>相关监听端口</h4><div class="table-wrap"><table>'
        "<thead><tr><th>地址:端口</th><th>PID</th><th>进程</th><th>代理进程</th><th>协议</th><th>握手错误</th></tr></thead>"
        f"<tbody>{_port_rows(listening)}</tbody></table></div></div>"
    )


def _render_l3(l3: dict[str, Any] | None) -> str:
    if not isinstance(l3, dict):
        return '<p class="muted">快速模式未执行 L3 网卡与路由探测。</p>'
    adapters = _as_dict_list(l3.get("tun_adapters")) + _as_dict_list(l3.get("vpn_adapters"))
    routes = _as_dict_list(l3.get("default_routes"))
    conflicts = _as_str_list(l3.get("metric_conflicts"))

    adapter_rows = (
        "".join(
            "<tr>"
            f'<td class="mono">{_esc(a.get("name"))}</td>'
            f"<td>{_esc(a.get('description'))}</td>"
            f"<td>{_esc(_CATEGORY_LABELS.get(str(a.get('category')), a.get('category')))}</td>"
            f"<td>{_esc(a.get('status'))}</td>"
            f'<td class="mono">{_esc(a.get("if_index") if a.get("if_index") is not None else "—")}</td>'
            f'<td class="mono">{_esc(a.get("metric") if a.get("metric") is not None else "—")}</td>'
            "</tr>"
            for a in adapters
        )
        or '<tr><td colspan="6" class="muted">未检测到 TUN/VPN 虚拟网卡</td></tr>'
    )
    route_rows = (
        "".join(
            "<tr>"
            f'<td class="mono">{_esc(r.get("destination"))}</td>'
            f'<td class="mono">{_esc(r.get("next_hop"))}</td>'
            f'<td class="mono">{_esc(r.get("interface_alias"))} (#{_esc(r.get("if_index"))})</td>'
            f'<td class="mono">{_esc(r.get("route_metric"))}</td>'
            f'<td class="mono">{_esc(r.get("interface_metric"))}</td>'
            f'<td class="mono"><strong>{_esc(r.get("effective_metric"))}</strong></td>'
            "</tr>"
            for r in routes
        )
        or '<tr><td colspan="6" class="muted">无默认路由记录</td></tr>'
    )
    conflicts_html = (
        '<div class="block"><h4>Metric 冲突提示</h4><ul>'
        + "".join(f"<li>{_esc(c)}</li>" for c in conflicts)
        + "</ul></div>"
        if conflicts
        else ""
    )
    return (
        f'<div class="kv-row"><span>状态：{_status_badge(l3.get("status"))}</span>'
        f'<span>TUN 活跃：{"是" if l3.get("tun_active") else "否"}</span>'
        f'<span>TUN 接管默认路由：{"是" if l3.get("tun_owns_default_route") else "否"}</span>'
        f'<span>Fake-IP 路由：{"是" if l3.get("has_fake_ip_route") else "否"}</span></div>'
        f'{conflicts_html}'
        '<div class="block"><h4>TUN / VPN 网卡</h4><div class="table-wrap"><table>'
        "<thead><tr><th>名称</th><th>描述</th><th>类别</th><th>状态</th><th>索引</th><th>Metric</th></tr></thead>"
        f"<tbody>{adapter_rows}</tbody></table></div></div>"
        '<div class="block"><h4>默认路由表</h4><div class="table-wrap"><table>'
        "<thead><tr><th>目标</th><th>下一跳</th><th>接口</th><th>路由 Metric</th><th>接口 Metric</th><th>综合 Metric</th></tr></thead>"
        f"<tbody>{route_rows}</tbody></table></div></div>"
    )


def _render_l4(l4: dict[str, Any] | None) -> str:
    if not isinstance(l4, dict):
        return '<p class="muted">快速模式未执行 L4 Hosts 与 DNS 探测。</p>'
    hosts = _as_dict_list(l4.get("hosts_entries"))
    resolutions = _as_dict_list(l4.get("resolutions"))

    host_rows = (
        "".join(
            f'<tr><td class="mono">{_esc(h.get("ip"))}</td><td class="mono">{_esc(h.get("host"))}</td></tr>'
            for h in hosts
        )
        or '<tr><td colspan="2" class="muted">无自定义 hosts 条目</td></tr>'
    )
    res_rows = (
        "".join(
            "<tr>"
            f'<td class="mono">{_esc(r.get("domain"))}</td>'
            f'<td class="mono">{_esc(", ".join(_as_str_list(r.get("ips"))) or "—")}</td>'
            f'<td>{"是" if r.get("is_fake_ip") else "否"}</td>'
            f'<td class="mono">{_esc(r.get("duration_ms"))} ms</td>'
            f'<td class="mono">{_esc(r.get("error") or "—")}</td>'
            "</tr>"
            for r in resolutions
        )
        or '<tr><td colspan="5" class="muted">无 DNS 解析样本</td></tr>'
    )
    note_html = f'<p class="muted">{_esc(l4.get("note"))}</p>' if l4.get("note") else ""
    return (
        f'<div class="kv-row"><span>状态：{_status_badge(l4.get("status"))}</span>'
        f'<span>localhost IPv6 优先：{"是" if l4.get("localhost_ipv6_first") else "否"}</span>'
        f'<span>检测到 Fake-IP：{"是" if l4.get("fake_ip_detected") else "否"}</span>'
        f'<span>Fake-IP 滞留：{"是" if l4.get("fake_ip_stale") else "否"}</span></div>'
        f"{note_html}"
        '<div class="block"><h4>DNS 解析结果</h4><div class="table-wrap"><table>'
        "<thead><tr><th>域名</th><th>解析 IP</th><th>Fake-IP</th><th>耗时</th><th>错误</th></tr></thead>"
        f"<tbody>{res_rows}</tbody></table></div></div>"
        '<div class="block"><h4>Hosts 条目</h4><div class="table-wrap"><table>'
        "<thead><tr><th>IP</th><th>主机名</th></tr></thead>"
        f"<tbody>{host_rows}</tbody></table></div></div>"
    )


def _render_probe_table(probes: list[dict[str, Any]]) -> str:
    if not probes:
        return '<tr><td colspan="6" class="muted">无探测结果</td></tr>'
    rows: list[str] = []
    for probe in probes:
        ok = bool(probe.get("ok"))
        res_badge = (
            '<span class="badge badge-ok">连通</span>'
            if ok
            else '<span class="badge badge-error">失败</span>'
        )
        path_label = _PATH_LABELS.get(str(probe.get("path")), str(probe.get("path") or "—"))
        group_label = _GROUP_LABELS.get(str(probe.get("group")), str(probe.get("group") or "—"))
        detail = f"HTTP {probe.get('status_code')}" if probe.get("status_code") is not None else (probe.get("error") or "—")
        rows.append(
            "<tr>"
            f'<td class="mono">{_esc(probe.get("url"))}</td>'
            f"<td>{_esc(path_label)}</td>"
            f"<td>{_esc(group_label)}</td>"
            f"<td>{res_badge}</td>"
            f'<td class="mono">{_esc(probe.get("latency_ms"))} ms</td>'
            f'<td class="mono">{_esc(detail)}</td>'
            "</tr>"
        )
    return "".join(rows)


def _render_l5(l5: dict[str, Any] | None) -> str:
    if not isinstance(l5, dict):
        return '<p class="muted">快速模式未执行 L5 时钟与连通性探测。</p>'
    clock = l5.get("clock") if isinstance(l5.get("clock"), dict) else {}
    drift = clock.get("drift_seconds")
    drift_text = (
        f"{float(drift):+.1f} s"
        if isinstance(drift, (int, float)) and not isinstance(drift, bool)
        else "未知"
    )
    direct_probes = _as_dict_list(l5.get("direct_probes"))
    proxy_probes = _as_dict_list(l5.get("proxy_probes"))
    note_html = f'<p class="muted">{_esc(l5.get("note"))}</p>' if l5.get("note") else ""
    return (
        f'<div class="kv-row"><span>状态：{_status_badge(l5.get("status"))}</span>'
        f"<span>时钟偏移：{_esc(drift_text)}（{_esc(clock.get('source') or '—')}）</span>"
        f'<span>时钟状态：{_status_badge(clock.get("status"))}</span>'
        f'<span>测速代理：<span class="mono">{_esc(l5.get("proxy_used") or "无")}</span></span></div>'
        f"{note_html}"
        '<div class="block"><h4>直连 / TUN 默认路由基线</h4><div class="table-wrap"><table>'
        "<thead><tr><th>目标 URL</th><th>路径</th><th>分组</th><th>结果</th><th>耗时</th><th>状态/错误</th></tr></thead>"
        f"<tbody>{_render_probe_table(direct_probes)}</tbody></table></div></div>"
        '<div class="block"><h4>经代理连通性探测</h4><div class="table-wrap"><table>'
        "<thead><tr><th>目标 URL</th><th>路径</th><th>分组</th><th>结果</th><th>耗时</th><th>状态/错误</th></tr></thead>"
        f"<tbody>{_render_probe_table(proxy_probes)}</tbody></table></div></div>"
    )


_REPORT_CSS = """
:root {
  color-scheme: light;
  --bg: #ebf1f8;
  --mist-1: rgba(210, 227, 248, 0.85);
  --mist-2: rgba(0, 113, 227, 0.09);
  --surface: rgba(255, 255, 255, 0.82);
  --surface-strong: rgba(255, 255, 255, 0.94);
  --border: rgba(15, 32, 56, 0.09);
  --specular: rgba(255, 255, 255, 0.92);
  --ink: #111c2a;
  --muted: #5a6c82;
  --accent: #0071e3;
  --ok-bg: rgba(21, 115, 71, 0.10); --ok-ink: #157347; --ok-bd: rgba(21, 115, 71, 0.28);
  --warn-bg: rgba(217, 119, 6, 0.11); --warn-ink: #a16207; --warn-bd: rgba(217, 119, 6, 0.30);
  --err-bg: rgba(180, 35, 24, 0.10); --err-ink: #b42318; --err-bd: rgba(180, 35, 24, 0.28);
  --info-bg: rgba(0, 113, 227, 0.10); --info-ink: #0071e3; --info-bd: rgba(0, 113, 227, 0.26);
  --mut-bg: rgba(100, 116, 139, 0.10); --mut-ink: #5a6c82; --mut-bd: rgba(100, 116, 139, 0.24);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background:
    radial-gradient(920px 560px at 14% 8%, var(--mist-1), transparent 68%),
    radial-gradient(760px 520px at 88% 16%, var(--mist-2), transparent 64%),
    var(--bg);
  color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "PingFang SC", "Microsoft YaHei UI", "Segoe UI", sans-serif;
  font-size: 14px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.mono {
  font-family: "SF Mono", "Cascadia Mono", Consolas, ui-monospace, monospace;
  font-size: 12.5px;
  font-variant-numeric: tabular-nums;
}
.wrap {
  max-width: 1120px;
  margin: 0 auto;
  padding: 26px 18px 44px;
}
.hero {
  background: linear-gradient(135deg, #0071e3 0%, #0b4da2 100%);
  color: #ffffff;
  border-radius: 16px;
  padding: 22px 24px;
  margin-bottom: 18px;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.32), 0 14px 34px rgba(0, 113, 227, 0.20);
}
.hero-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 14px;
}
.hero h1 {
  margin: 0;
  font-size: 22px;
  letter-spacing: -0.015em;
}
.hero-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.tier-badge {
  display: inline-flex;
  align-items: center;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  background: rgba(255, 255, 255, 0.18);
  border: 1px solid rgba(255, 255, 255, 0.36);
  color: #ffffff;
}
.tier-badge.share { background: rgba(16, 185, 129, 0.28); border-color: rgba(167, 243, 208, 0.62); }
.hero-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 10px;
}
.hero-stat {
  background: rgba(255, 255, 255, 0.12);
  border: 1px solid rgba(255, 255, 255, 0.20);
  border-radius: 11px;
  padding: 9px 12px;
}
.hero-stat .k { font-size: 11.5px; color: rgba(255, 255, 255, 0.80); }
.hero-stat .v { font-size: 14px; font-weight: 600; margin-top: 2px; word-break: break-word; }
.card {
  background: var(--surface);
  backdrop-filter: blur(20px) saturate(170%);
  -webkit-backdrop-filter: blur(20px) saturate(170%);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 18px 20px;
  margin-bottom: 16px;
  box-shadow: inset 0 1px 0 var(--specular), 0 10px 30px rgba(15, 32, 56, 0.06);
  break-inside: avoid;
}
.section-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
}
.section-head h2 {
  margin: 0;
  font-size: 16px;
  color: var(--ink);
}
.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
}
.badge-ok { background: var(--ok-bg); color: var(--ok-ink); border-color: var(--ok-bd); }
.badge-warn { background: var(--warn-bg); color: var(--warn-ink); border-color: var(--warn-bd); }
.badge-error { background: var(--err-bg); color: var(--err-ink); border-color: var(--err-bd); }
.badge-info { background: var(--info-bg); color: var(--info-ink); border-color: var(--info-bd); }
.badge-muted { background: var(--mut-bg); color: var(--mut-ink); border-color: var(--mut-bd); }
.pill {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 6px;
  background: #f1f5f9;
  color: #334155;
  font-size: 12px;
  border: 1px solid #e2e8f0;
}
.pill-fix { background: var(--info-bg); color: var(--info-ink); border-color: var(--info-bd); }
.pill-list { display: flex; flex-wrap: wrap; gap: 6px; }
.finding-card {
  border: 1px solid var(--border);
  border-left-width: 4px;
  border-radius: 10px;
  padding: 14px 16px;
  margin-bottom: 10px;
  background: #fff;
  break-inside: avoid;
}
.finding-critical { border-left-color: #dc2626; background: #fffafa; }
.finding-warning { border-left-color: #d97706; background: #fffdf7; }
.finding-info { border-left-color: #2563eb; background: #f8fbff; }
.finding-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 8px;
}
.finding-head h3 { margin: 0; font-size: 15px; }
.finding-tags { display: flex; flex-wrap: wrap; gap: 6px; }
.finding-desc { margin: 8px 0; color: #334155; }
.finding-sub { margin-top: 8px; font-size: 13px; }
.finding-sub ul, .finding-sub ol { margin: 4px 0 0; padding-left: 20px; }
.sub-label { font-weight: 600; color: var(--muted); font-size: 12px; }
.sub-inline { color: var(--muted); font-size: 12px; font-weight: 600; }
.empty-ok {
  display: flex;
  flex-direction: column;
  gap: 2px;
  background: var(--ok-bg);
  border: 1px solid var(--ok-bd);
  color: var(--ok-ink);
  border-radius: 10px;
  padding: 14px 16px;
}
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td {
  text-align: left;
  padding: 9px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: #f8fafc;
  color: var(--muted);
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
}
tr:last-child td { border-bottom: none; }
.ep-item { margin-bottom: 4px; word-break: break-all; }
.ep-item:last-child { margin-bottom: 0; }
.muted { color: var(--muted); font-size: 12.5px; }
.note-amber {
  margin-top: 4px;
  color: var(--warn-ink);
  background: var(--warn-bg);
  border: 1px solid var(--warn-bd);
  border-radius: 6px;
  padding: 2px 7px;
  font-size: 12px;
  display: inline-block;
}
details.layer-detail {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  margin-bottom: 12px;
  overflow: hidden;
  break-inside: avoid;
}
details.layer-detail summary {
  cursor: pointer;
  padding: 13px 18px;
  font-weight: 600;
  font-size: 14.5px;
  background: #f8fafc;
  border-bottom: 1px solid transparent;
  display: flex;
  justify-content: space-between;
  align-items: center;
  list-style: none;
}
details.layer-detail[open] summary { border-bottom-color: var(--border); }
details.layer-detail summary::-webkit-details-marker { display: none; }
.detail-body { padding: 14px 18px; }
.kv-row {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  padding-bottom: 10px;
  margin-bottom: 12px;
  border-bottom: 1px dashed var(--border);
  font-size: 13px;
}
.block { margin-top: 12px; }
.block:first-child { margin-top: 0; }
.block h4 { margin: 0 0 6px; font-size: 13px; color: var(--muted); }
footer {
  margin-top: 22px;
  text-align: center;
  color: var(--muted);
  font-size: 12px;
}
@media print {
  body { background: #fff; }
  .wrap { max-width: none; padding: 0; }
  .hero { box-shadow: none; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
""".strip()


def render_offline_html(
    report: DiagnosticReport | dict[str, Any],
    share_safe: bool = True,
) -> str:
    """Render a self-contained offline HTML report after mandatory two-tier sanitization."""
    raw = report.to_dict() if isinstance(report, DiagnosticReport) else dict(report)
    safe = sanitize_report_dict(raw, share_safe=share_safe)

    meta = safe.get("meta") if isinstance(safe.get("meta"), dict) else {}
    health_label, health_badge = _compute_health(safe)
    tier_label = "分享脱敏版" if share_safe else "本机完整路径版"
    tier_cls = "tier-badge share" if share_safe else "tier-badge"
    topology = _topology_label(safe)
    duration_ms = safe.get("duration_ms", 0)
    findings = _as_dict_list(safe.get("findings"))
    fix_actions = _as_dict_list(safe.get("fix_actions"))

    l1 = safe.get("l1") if isinstance(safe.get("l1"), dict) else None
    l2 = safe.get("l2") if isinstance(safe.get("l2"), dict) else None
    l3 = safe.get("l3") if isinstance(safe.get("l3"), dict) else None
    l4 = safe.get("l4") if isinstance(safe.get("l4"), dict) else None
    l5 = safe.get("l5") if isinstance(safe.get("l5"), dict) else None

    l1_badge = _status_badge(l1.get("status")) if l1 else _status_badge("skipped")
    l3_badge = _status_badge(l3.get("status")) if l3 else _status_badge("skipped")
    l4_badge = _status_badge(l4.get("status")) if l4 else _status_badge("skipped")
    l5_badge = _status_badge(l5.get("status")) if l5 else _status_badge("skipped")

    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>ProxyLens 诊断报告 · {_esc(tier_label)}</title>\n"
        f"<style>{_REPORT_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '<div class="wrap">\n'
        '<header class="hero">\n'
        '<div class="hero-top">\n'
        "<h1>ProxyLens 网络代理体检报告</h1>\n"
        '<div class="hero-badges">'
        f'<span class="{tier_cls}">{_esc(tier_label)}</span>'
        f'<span class="badge {health_badge}">{_esc(health_label)}</span>'
        "</div></div>\n"
        '<div class="hero-grid">'
        f'<div class="hero-stat"><div class="k">生成时间</div><div class="v mono">{_esc(meta.get("timestamp") or "—")}</div></div>'
        f'<div class="hero-stat"><div class="k">诊断耗时</div><div class="v mono">{_esc(duration_ms)} ms</div></div>'
        f'<div class="hero-stat"><div class="k">拓扑模式</div><div class="v">{_esc(topology)}</div></div>'
        f'<div class="hero-stat"><div class="k">活跃代理</div><div class="v mono">{_esc(meta.get("active_proxy") or "未检测到")}</div></div>'
        f'<div class="hero-stat"><div class="k">主机 / 平台</div><div class="v mono">{_esc(meta.get("hostname") or "—")} · {_esc(meta.get("platform") or "—")}</div></div>'
        "</div></header>\n"
        '<section class="card">\n'
        f'<div class="section-head"><h2>根因诊断结果（{len(findings)} 项）</h2></div>\n'
        f"{_render_findings(findings)}\n"
        "</section>\n"
        f"{_render_fix_actions(fix_actions)}\n"
        '<section class="card">\n'
        '<div class="section-head"><h2>7 层代理配置对比矩阵</h2>'
        f'{_status_badge(l2.get("status")) if l2 else _status_badge("skipped")}</div>\n'
        f"{_render_layer_matrix(l2)}\n"
        "</section>\n"
        f'<details class="layer-detail" open><summary><span>L1 · 代理进程与端口握手</span>{l1_badge}</summary><div class="detail-body">{_render_l1(l1)}</div></details>\n'
        f'<details class="layer-detail" open><summary><span>L3 · TUN / VPN 虚拟网卡与路由</span>{l3_badge}</summary><div class="detail-body">{_render_l3(l3)}</div></details>\n'
        f'<details class="layer-detail"><summary><span>L4 · Hosts 与 DNS / Fake-IP</span>{l4_badge}</summary><div class="detail-body">{_render_l4(l4)}</div></details>\n'
        f'<details class="layer-detail" open><summary><span>L5 · 系统时钟与连通性探针</span>{l5_badge}</summary><div class="detail-body">{_render_l5(l5)}</div></details>\n'
        f'<footer>ProxyLens v{_esc(meta.get("version") or __version__)} · 完全离线自包含 HTML · 绝不读取代理客户端节点配置或订阅链接</footer>\n'
        "</div>\n</body>\n</html>\n"
    )
