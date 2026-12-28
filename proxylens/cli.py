"""Command-line interface for ProxyLens."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
from typing import Any, TextIO
import webbrowser

from proxylens import __version__
from proxylens.fixer import apply_fix, list_snapshots, rollback_snapshot
from proxylens.mcp_server import McpServer
from proxylens.models import DiagnosticReport
from proxylens.report_html import render_offline_html
from proxylens.runner import run_diagnose, run_layers_fast
from proxylens.sanitize import sanitize_report_dict
from proxylens.sysadapter import SystemAdapter, WindowsSystemAdapter
from proxylens.web import create_web_server

_ANSI_RESET = "\x1b[0m"
_ANSI_BOLD = "\x1b[1m"
_ANSI_DIM = "\x1b[2m"
_ANSI_GREEN = "\x1b[32m"
_ANSI_YELLOW = "\x1b[33m"
_ANSI_RED = "\x1b[31m"
_ANSI_CYAN = "\x1b[36m"

_LAYER_ORDER: tuple[str, ...] = ("wininet", "winhttp", "env", "git", "npm", "pip", "wsl2")
_LAYER_LABELS: dict[str, str] = {
    "wininet": "WinINet",
    "winhttp": "WinHTTP",
    "env": "Env",
    "git": "Git",
    "npm": "npm",
    "pip": "pip",
    "wsl2": "WSL2",
}
_STATUS_LABELS: dict[str, tuple[str, str]] = {
    "ok": ("OK", _ANSI_GREEN),
    "warn": ("WARN", _ANSI_YELLOW),
    "error": ("ERROR", _ANSI_RED),
    "info": ("INFO", _ANSI_CYAN),
    "skipped": ("SKIP", _ANSI_DIM),
}
_SEVERITY_LABELS: dict[str, tuple[str, str]] = {
    "critical": ("严重", _ANSI_RED),
    "warning": ("警告", _ANSI_YELLOW),
    "info": ("提示", _ANSI_CYAN),
}


def _colorize(text: str, code: str, use_color: bool) -> str:
    if not use_color or not code:
        return text
    return f"{code}{text}{_ANSI_RESET}"


def _reconfigure_utf8(stream: TextIO) -> None:
    reconfig = getattr(stream, "reconfigure", None)
    if callable(reconfig):
        try:
            reconfig(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


def _stream_is_tty(stream: TextIO) -> bool:
    isatty = getattr(stream, "isatty", None)
    if callable(isatty):
        try:
            return bool(isatty())
        except (OSError, ValueError):
            return False
    return False


def _parse_csv_targets(raw: str | None) -> list[str] | None:
    if raw is None:
        return None
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return items or None


def _as_dict_list(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _status_tag(status: Any, use_color: bool) -> str:
    label, color = _STATUS_LABELS.get(str(status or "info"), (str(status or "INFO"), _ANSI_DIM))
    return _colorize(f"[{label}]", color, use_color)


def _write_json(stream: TextIO, data: dict[str, Any]) -> None:
    stream.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    stream.flush()


def format_report_text(report_dict: dict[str, Any], use_color: bool = True) -> str:
    """Format a sanitized diagnostic report dict into concise Chinese terminal output."""
    safe = sanitize_report_dict(report_dict, share_safe=False)
    meta = safe.get("meta") if isinstance(safe.get("meta"), dict) else {}
    mode_raw = str(safe.get("mode") or meta.get("mode") or "full")
    mode_label = "快速模式 (L1+L2)" if mode_raw == "layers_fast" else "完整模式 (L1-L5)"
    duration_ms = safe.get("duration_ms", 0)
    active_proxy = meta.get("active_proxy") or "未检测到"

    l1 = safe.get("l1") if isinstance(safe.get("l1"), dict) else None
    l2 = safe.get("l2") if isinstance(safe.get("l2"), dict) else None
    l3 = safe.get("l3") if isinstance(safe.get("l3"), dict) else None
    l4 = safe.get("l4") if isinstance(safe.get("l4"), dict) else None
    l5 = safe.get("l5") if isinstance(safe.get("l5"), dict) else None

    lines: list[str] = [
        _colorize(
            f"ProxyLens v{meta.get('version') or __version__} 网络代理诊断报告",
            _ANSI_BOLD,
            use_color,
        ),
        f"模式：{mode_label} | 耗时：{duration_ms} ms | 活跃代理：{active_proxy}",
        f"平台：{meta.get('platform') or '—'} | 主机：{meta.get('hostname') or '—'}",
    ]
    if isinstance(l5, dict):
        topo = "TUN 接管默认路由" if l5.get("topology_mode") == "tun_default_route" else "标准双路"
        lines.append(f"拓扑：{topo}")

    lines.append("")
    lines.append(_colorize("== L1 进程与端口 ==", _ANSI_BOLD, use_color))
    if l1 is not None:
        procs = _as_dict_list(l1.get("processes"))
        active_ports = _as_dict_list(l1.get("active_proxy_ports"))
        listening = _as_dict_list(l1.get("listening_ports"))
        lines.append(
            f"{_status_tag(l1.get('status'), use_color)} "
            f"代理进程 {len(procs)} 个 | 活跃代理端口 {len(active_ports)} 个 | 监听端口 {len(listening)} 个"
        )
        if procs:
            proc_desc = ", ".join(f"{p.get('name')}({p.get('pid')})" for p in procs)
            lines.append(f"  进程：{proc_desc}")
        if active_ports:
            for lp in active_ports:
                protos = ",".join(str(x) for x in (lp.get("protocols") or [])) or "unknown"
                lines.append(
                    f"  端口：{lp.get('address')}:{lp.get('port')} "
                    f"[{protos}] ({lp.get('process_name')} PID {lp.get('pid')})"
                )
        if l1.get("note"):
            lines.append(f"  备注：{l1.get('note')}")
    else:
        lines.append(f"{_status_tag('skipped', use_color)} 未执行")

    lines.append("")
    lines.append(_colorize("== L2 7 层代理配置 ==", _ANSI_BOLD, use_color))
    if l2 is not None:
        raw_layers = _as_dict_list(l2.get("layers"))
        by_name = {str(item.get("layer") or "").lower(): item for item in raw_layers}
        ordered: list[tuple[str, dict[str, Any] | None]] = [
            (name, by_name.pop(name, None)) for name in _LAYER_ORDER
        ]
        for extra_name, extra_entry in by_name.items():
            ordered.append((extra_name, extra_entry))

        for name, entry in ordered:
            label = _LAYER_LABELS.get(name, name)
            if entry is None:
                lines.append(f"  {label:<8} {_status_tag('skipped', use_color)} 未采集")
                continue
            eps = _as_dict_list(entry.get("endpoints"))
            ep_text = ", ".join(str(ep.get("raw_redacted") or "—") for ep in eps) if eps else "无"
            state_text = "启用" if entry.get("enabled") else "未启用"
            extras: list[str] = []
            if entry.get("pac_url"):
                extras.append(f"PAC={entry['pac_url']}")
            if entry.get("wpad_enabled") is True:
                extras.append("WPAD=开启")
            extra_suffix = f" ({'; '.join(extras)})" if extras else ""
            lines.append(
                f"  {label:<8} {_status_tag(entry.get('status'), use_color)} "
                f"{state_text} | {ep_text}{extra_suffix}"
            )
            if entry.get("note"):
                lines.append(f"    备注：{entry['note']}")
        if l2.get("note"):
            lines.append(f"  备注：{l2['note']}")
    else:
        lines.append(f"{_status_tag('skipped', use_color)} 未执行")

    if l3 is not None:
        lines.append("")
        lines.append(_colorize("== L3 TUN / VPN 与路由 ==", _ANSI_BOLD, use_color))
        lines.append(
            f"{_status_tag(l3.get('status'), use_color)} "
            f"TUN 活跃={'是' if l3.get('tun_active') else '否'} | "
            f"TUN 接管默认路由={'是' if l3.get('tun_owns_default_route') else '否'} | "
            f"Fake-IP 路由={'是' if l3.get('has_fake_ip_route') else '否'}"
        )
        for conflict in l3.get("metric_conflicts") or []:
            lines.append(f"  Metric 冲突：{conflict}")
        if l3.get("note"):
            lines.append(f"  备注：{l3.get('note')}")

    if l4 is not None:
        lines.append("")
        lines.append(_colorize("== L4 Hosts 与 DNS / Fake-IP ==", _ANSI_BOLD, use_color))
        lines.append(
            f"{_status_tag(l4.get('status'), use_color)} "
            f"Fake-IP={'是' if l4.get('fake_ip_detected') else '否'} | "
            f"滞留={'是' if l4.get('fake_ip_stale') else '否'} | "
            f"localhost IPv6 优先={'是' if l4.get('localhost_ipv6_first') else '否'}"
        )
        if l4.get("note"):
            lines.append(f"  备注：{l4.get('note')}")

    if l5 is not None:
        lines.append("")
        lines.append(_colorize("== L5 时钟与连通性探针 ==", _ANSI_BOLD, use_color))
        clock = l5.get("clock") if isinstance(l5.get("clock"), dict) else {}
        drift = clock.get("drift_seconds")
        drift_text = (
            f"{float(drift):+.1f}s"
            if isinstance(drift, (int, float)) and not isinstance(drift, bool)
            else "未知"
        )
        direct_probes = _as_dict_list(l5.get("direct_probes"))
        proxy_probes = _as_dict_list(l5.get("proxy_probes"))
        d_ok = sum(1 for p in direct_probes if p.get("ok"))
        p_ok = sum(1 for p in proxy_probes if p.get("ok"))
        lines.append(
            f"{_status_tag(l5.get('status'), use_color)} "
            f"时钟偏移={drift_text} ({clock.get('source') or '—'}) | "
            f"直连 {d_ok}/{len(direct_probes)} 连通 | "
            f"代理 {p_ok}/{len(proxy_probes)} 连通"
        )
        for probe in direct_probes + proxy_probes:
            mark = _colorize("OK", _ANSI_GREEN, use_color) if probe.get("ok") else _colorize("FAIL", _ANSI_RED, use_color)
            detail = f"HTTP {probe['status_code']}" if probe.get("status_code") is not None else (probe.get("error") or "—")
            lines.append(
                f"  [{mark}] {probe.get('path')}: {probe.get('url')} "
                f"({probe.get('latency_ms', 0)} ms, {detail})"
            )
        if l5.get("note"):
            lines.append(f"  备注：{l5['note']}")

    findings = _as_dict_list(safe.get("findings"))
    lines.append("")
    lines.append(_colorize(f"== 根因诊断 ({len(findings)} 项) ==", _ANSI_BOLD, use_color))
    if not findings:
        lines.append(_colorize("  未发现代理或路由异常。", _ANSI_GREEN, use_color))
    else:
        for item in findings:
            sev = str(item.get("severity") or "info")
            sev_label, sev_color = _SEVERITY_LABELS.get(sev, (sev, _ANSI_CYAN))
            lines.append(
                f"  {_colorize(f'[{sev_label}]', sev_color, use_color)} "
                f"[{item.get('layer') or '—'}] {item.get('title') or '未命名问题'}"
            )
            if item.get("explanation"):
                lines.append(f"    说明：{item['explanation']}")
            for ev in item.get("evidence") or []:
                lines.append(f"    证据：{ev}")
            if item.get("recommended_fix_id"):
                lines.append(f"    建议修复动作：{item['recommended_fix_id']}")
            manual_steps = item.get("manual_steps") or []
            if manual_steps:
                lines.append("    手工操作：")
                for step in manual_steps:
                    lines.append(f"      - {step}")

    fix_actions = _as_dict_list(safe.get("fix_actions"))
    if fix_actions:
        lines.append("")
        lines.append(_colorize(f"== 修复建议 ({len(fix_actions)} 项) ==", _ANSI_BOLD, use_color))
        for action in fix_actions:
            tag = (
                _colorize("[可自动]", _ANSI_GREEN, use_color)
                if action.get("safe_auto")
                else _colorize("[受限/手动]", _ANSI_YELLOW, use_color)
            )
            lines.append(f"  {tag} {action.get('id')} — {action.get('title')}")
            if action.get("blocked_reason"):
                lines.append(f"    限制原因：{action['blocked_reason']}")

    return "\n".join(lines) + "\n"


def _format_fix_actions_text(actions: list[dict[str, Any]], use_color: bool) -> str:
    if not actions:
        return "当前未检测到可建议的修复动作。\n"
    lines = [_colorize(f"修复动作清单（共 {len(actions)} 项）：", _ANSI_BOLD, use_color)]
    for action in actions:
        tag = (
            _colorize("[可自动]", _ANSI_GREEN, use_color)
            if action.get("safe_auto")
            else _colorize("[受限/手动]", _ANSI_YELLOW, use_color)
        )
        targets = ", ".join(str(t) for t in (action.get("targets") or [])) or "—"
        lines.append(f"  {tag} {action.get('id')} — {action.get('title')}")
        if action.get("description"):
            lines.append(f"    说明：{action['description']}")
        lines.append(f"    目标：{targets}")
        if action.get("blocked_reason"):
            lines.append(f"    限制：{action['blocked_reason']}")
    lines.append("执行自动修复请显式添加 --yes：proxylens fix --apply <ACTION_ID> --yes")
    return "\n".join(lines) + "\n"


def _format_execution_result_text(result: dict[str, Any], use_color: bool) -> str:
    ok = bool(result.get("ok"))
    status = _colorize("[成功]", _ANSI_GREEN, use_color) if ok else _colorize("[失败]", _ANSI_RED, use_color)
    lines = [f"{status} {result.get('action_id')}: {result.get('message')}"]
    if result.get("snapshot_path"):
        lines.append(f"  快照：{result['snapshot_path']}")
    for change in result.get("changes") or []:
        lines.append(f"  变更：{change}")
    return "\n".join(lines) + "\n"


def _format_snapshots_text(records: list[dict[str, Any]]) -> str:
    if not records:
        return "暂无回滚快照记录。\n"
    lines = [f"回滚快照列表（共 {len(records)} 项，按时间倒序）："]
    for rec in records:
        lines.append(f"  [{rec.get('created_at')}] {rec.get('action_id')} ({rec.get('id')})")
        if rec.get("changes_summary"):
            lines.append(f"    摘要：{rec['changes_summary']}")
        lines.append(f"    路径：{rec.get('path')}")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ProxyLens CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="proxylens",
        description="零依赖 Windows 本地代理链路诊断与可回滚修复工具",
    )
    parser.add_argument("--version", action="version", version=f"proxylens {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_p = subparsers.add_parser("check", help="运行完整 L1–L5 诊断")
    check_p.add_argument("--proxy", default=None, help="手动指定代理 URL 覆盖自动探测")
    check_p.add_argument("--targets", default=None, help="逗号分隔的经代理探测目标 URL")
    check_p.add_argument("--direct-targets", default=None, help="逗号分隔的直连基线目标 URL")
    check_p.add_argument("--no-direct-baseline", action="store_true", help="跳过直连基线探测")
    check_p.add_argument("--json", action="store_true", help="以 JSON 格式输出诊断报告")
    check_p.add_argument("--html", default=None, metavar="PATH", help="导出离线自包含 HTML 报告")
    check_p.add_argument("--share-safe", action="store_true", help="启用二级脱敏（隐藏用户名/主机名/内网域名）")
    check_p.add_argument("--no-color", action="store_true", help="禁用 ANSI 终端着色")

    layers_p = subparsers.add_parser("layers", help="快速检查 L1+L2（不调用 PowerShell）")
    layers_p.add_argument("--json", action="store_true", help="以 JSON 格式输出")
    layers_p.add_argument("--no-color", action="store_true", help="禁用 ANSI 终端着色")

    web_p = subparsers.add_parser("web", help="启动仅限 127.0.0.1 的本地 Web 体检台")
    web_p.add_argument("--port", type=int, default=0, help="监听端口（默认 0 自动分配）")
    web_p.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    web_p.add_argument("--snapshot-dir", default=None, metavar="DIR", help="自定义快照目录")

    fix_p = subparsers.add_parser("fix", help="列出或执行回环限定、可回滚的安全修复动作")
    fix_mode = fix_p.add_mutually_exclusive_group(required=True)
    fix_mode.add_argument("--list", action="store_true", help="列出当前诊断建议的修复动作")
    fix_mode.add_argument("--apply", dest="apply_action_id", metavar="ACTION_ID", help="执行指定白名单修复动作")
    fix_p.add_argument("--yes", action="store_true", help="显式确认执行 --apply 修改")
    fix_p.add_argument("--snapshot-dir", default=None, metavar="DIR", help="自定义快照目录")
    fix_p.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    snaps_p = subparsers.add_parser("snapshots", help="列出历史回滚快照")
    snaps_p.add_argument("--snapshot-dir", default=None, metavar="DIR", help="自定义快照目录")
    snaps_p.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    rb_p = subparsers.add_parser("rollback", help="从指定快照文件回滚系统配置")
    rb_p.add_argument("snapshot_path", help="快照 JSON 文件路径")
    rb_p.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    subparsers.add_parser("mcp", help="以严格只读 stdio 模式启动 MCP Server")
    return parser


def _report_to_dict(report: Any) -> dict[str, Any]:
    if isinstance(report, DiagnosticReport):
        return report.to_dict()
    if hasattr(report, "to_dict") and callable(report.to_dict):
        return dict(report.to_dict())
    if isinstance(report, dict):
        return dict(report)
    raise TypeError(f"Unsupported report type: {type(report).__name__}")


def main(
    argv: list[str] | None = None,
    *,
    adapter: SystemAdapter | None = None,
    diagnose_fn: Callable[..., DiagnosticReport] | None = None,
    layers_fn: Callable[..., DiagnosticReport] | None = None,
    probe_url_fn: Callable[..., Any] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Entry point for the ``proxylens`` CLI."""
    out_stream: TextIO = sys.stdout if stdout is None else stdout
    err_stream: TextIO = sys.stderr if stderr is None else stderr

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        _reconfigure_utf8(err_stream)
        server = McpServer(
            diagnose_fn=diagnose_fn,
            layers_fn=layers_fn,
            probe_url_fn=probe_url_fn,
            adapter=adapter,
        )
        server.serve_streams(sys.stdin.buffer, sys.stdout.buffer, err_stream)
        return 0

    _reconfigure_utf8(out_stream)
    _reconfigure_utf8(err_stream)

    sys_adapter: SystemAdapter = adapter or WindowsSystemAdapter()
    diag_runner: Callable[..., DiagnosticReport] = diagnose_fn or run_diagnose
    layers_runner: Callable[..., DiagnosticReport] = layers_fn or run_layers_fast

    no_color_flag = bool(getattr(args, "no_color", False))
    use_color = (
        (not no_color_flag)
        and (not os.environ.get("NO_COLOR"))
        and _stream_is_tty(out_stream)
    )

    if args.command == "check":
        report = diag_runner(
            adapter=sys_adapter,
            proxy_override=args.proxy,
            proxy_targets=_parse_csv_targets(args.targets),
            direct_targets=_parse_csv_targets(args.direct_targets),
            no_direct_baseline=bool(args.no_direct_baseline),
        )
        raw_dict = _report_to_dict(report)
        safe_dict = sanitize_report_dict(raw_dict, share_safe=bool(args.share_safe))

        html_notice: str | None = None
        if args.html:
            html_path = Path(args.html)
            try:
                html_doc = render_offline_html(raw_dict, share_safe=bool(args.share_safe))
                html_path.parent.mkdir(parents=True, exist_ok=True)
                html_path.write_text(html_doc, encoding="utf-8")
                html_notice = f"离线 HTML 报告已保存至：{html_path}"
            except OSError as exc:
                err_stream.write(f"导出 HTML 报告失败：{exc}\n")
                err_stream.flush()
                return 1

        if args.json:
            _write_json(out_stream, safe_dict)
            if html_notice:
                err_stream.write(html_notice + "\n")
                err_stream.flush()
        else:
            out_stream.write(format_report_text(safe_dict, use_color=use_color))
            if html_notice:
                out_stream.write("\n" + html_notice + "\n")
            out_stream.flush()
        return 0

    if args.command == "layers":
        report = layers_runner(adapter=sys_adapter)
        safe_dict = sanitize_report_dict(_report_to_dict(report), share_safe=False)
        if args.json:
            _write_json(out_stream, safe_dict)
        else:
            out_stream.write(format_report_text(safe_dict, use_color=use_color))
            out_stream.flush()
        return 0

    if args.command == "web":
        if not (0 <= args.port <= 65535):
            err_stream.write("错误：--port 必须在 0–65535 范围内。\n")
            err_stream.flush()
            return 2
        snap_dir = Path(args.snapshot_dir) if args.snapshot_dir else None
        server = create_web_server(
            port=args.port,
            adapter=sys_adapter,
            snapshot_dir=snap_dir,
            diagnose_fn=diag_runner,
        )
        out_stream.write(
            f"ProxyLens 本地体检台已启动：{server.url}\n"
            "仅绑定 127.0.0.1（本机访问），按 Ctrl+C 停止服务。\n"
        )
        out_stream.flush()
        try:
            if not args.no_browser:
                try:
                    webbrowser.open(server.url)
                except Exception:
                    pass
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0

    if args.command == "fix":
        snap_dir = Path(args.snapshot_dir) if args.snapshot_dir else None
        if args.list:
            report = diag_runner(adapter=sys_adapter)
            safe_dict = sanitize_report_dict(_report_to_dict(report), share_safe=False)
            actions = _as_dict_list(safe_dict.get("fix_actions"))
            if args.json:
                _write_json(out_stream, {"fix_actions": actions})
            else:
                out_stream.write(_format_fix_actions_text(actions, use_color=use_color))
                out_stream.flush()
            return 0

        action_id = str(args.apply_action_id)
        if not args.yes:
            raw_refusal_msg = (
                f"已拒绝执行修复动作 '{action_id}'：为防止脚本误改系统设置，"
                "必须显式传入 --yes 确认参数。"
            )
            safe_refusal = sanitize_report_dict(
                {"ok": False, "action_id": action_id, "message": raw_refusal_msg},
                share_safe=False,
            )
            if args.json:
                _write_json(out_stream, safe_refusal)
            else:
                err_stream.write(str(safe_refusal["message"]) + "\n")
                err_stream.flush()
            return 2

        report = diag_runner(adapter=sys_adapter)
        result = apply_fix(action_id, sys_adapter, report, snapshot_dir=snap_dir)
        safe_result = sanitize_report_dict(asdict(result), share_safe=False)
        if args.json:
            _write_json(out_stream, safe_result)
        else:
            out_stream.write(_format_execution_result_text(safe_result, use_color=use_color))
            out_stream.flush()
        return 0 if result.ok else 1

    if args.command == "snapshots":
        snap_dir = Path(args.snapshot_dir) if args.snapshot_dir else None
        records = list_snapshots(snap_dir)
        if args.json:
            _write_json(out_stream, {"snapshots": records})
        else:
            out_stream.write(_format_snapshots_text(records))
            out_stream.flush()
        return 0

    if args.command == "rollback":
        result = rollback_snapshot(Path(args.snapshot_path), sys_adapter)
        safe_result = sanitize_report_dict(asdict(result), share_safe=False)
        if args.json:
            _write_json(out_stream, safe_result)
        else:
            out_stream.write(_format_execution_result_text(safe_result, use_color=use_color))
            out_stream.flush()
        return 0 if result.ok else 1

    parser.error(f"Unsupported command: {args.command}")
    return 2
