"""L3 probe: TUN/VPN adapter classification, IPv4 default routes, and Fake-IP routing."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Literal

from proxylens.models import AdapterInfo, L3Result, RouteInfo
from proxylens.sysadapter import SystemAdapter

_FAKE_IP_NETWORK = ipaddress.IPv4Network("198.18.0.0/15")

_PS_SCRIPT = (
    "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
    "$ErrorActionPreference='SilentlyContinue';"
    "$obj=@{"
    "adapters=@(Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,ifIndex);"
    "interfaces=@(Get-NetIPInterface -AddressFamily IPv4 | Select-Object ifIndex,InterfaceAlias,InterfaceMetric,ConnectionState);"
    "routes=@(Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,ifIndex,InterfaceAlias,RouteMetric,InterfaceMetric)"
    "};"
    "$obj | ConvertTo-Json -Depth 4 -Compress"
)

_VPN_KEYWORDS: tuple[str, ...] = (
    "tailscale",
    "wireguard",
    "tap-windows",
    "openvpn",
    "zerotier",
    "cisco",
    "anyconnect",
    "globalprotect",
    "fortinet",
    "sangfor",
)
_TUN_KEYWORDS: tuple[str, ...] = (
    "wintun",
    "sing-tun",
    "clash",
    "mihomo",
    "v2rayn",
    "flclash",
    "nekobox",
    "hiddify",
)
_META_RE = re.compile(r"(?:^|[^a-z0-9])meta(?:$|[^a-z0-9]|tunnel)")
_PHYSICAL_KEYWORDS: tuple[str, ...] = (
    "ethernet",
    "wi-fi",
    "wifi",
    "realtek",
    "intel",
    "broadcom",
    "mediatek",
    "qualcomm",
    "wlan",
)


def _as_dict_list(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def _safe_int(value: Any, default: int | None = None) -> int | None:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _classify_adapter(name: str, description: str) -> Literal["physical", "tun", "vpn", "other"]:
    combined = f"{name} {description}".lower()
    # Check VPN signatures before TUN so Tailscale/WireGuard backed by Wintun stay classified as VPN.
    if any(keyword in combined for keyword in _VPN_KEYWORDS):
        return "vpn"
    if any(keyword in combined for keyword in _TUN_KEYWORDS) or _META_RE.search(combined):
        return "tun"
    if any(keyword in combined for keyword in _PHYSICAL_KEYWORDS):
        return "physical"
    return "other"


def _is_up(adapter: AdapterInfo) -> bool:
    return adapter.status.strip().lower() == "up"


def _is_fake_ip_prefix(destination: str) -> bool:
    cleaned = destination.strip()
    if not cleaned:
        return False
    try:
        network = ipaddress.IPv4Network(cleaned, strict=False)
    except ValueError:
        return False
    return network.subnet_of(_FAKE_IP_NETWORK)


def _empty_result(status: Literal["skipped", "warn"], note: str) -> L3Result:
    return L3Result(
        tun_active=False,
        tun_owns_default_route=False,
        has_fake_ip_route=False,
        tun_adapters=[],
        vpn_adapters=[],
        default_routes=[],
        metric_conflicts=[],
        status=status,
        note=note,
    )


def _find_metric_conflicts(
    active_tun: list[AdapterInfo],
    active_vpn: list[AdapterInfo],
    default_routes: list[RouteInfo],
) -> list[str]:
    conflicts: list[str] = []
    if active_tun and active_vpn:
        tun_names = ", ".join(a.name for a in active_tun)
        vpn_names = ", ".join(a.name for a in active_vpn)
        conflicts.append(
            f"TUN 网卡 ({tun_names}) 与 VPN 网卡 ({vpn_names}) 同时处于启用状态，可能发生路由或 DNS 抢占冲突。"
        )

    active_tun_indices = {a.if_index for a in active_tun if a.if_index is not None}
    active_vpn_indices = {a.if_index for a in active_vpn if a.if_index is not None}
    active_tunnel_indices = active_tun_indices | active_vpn_indices

    tunnel_defaults: dict[int, RouteInfo] = {}
    for route in default_routes:
        if route.if_index in active_tunnel_indices and route.if_index not in tunnel_defaults:
            tunnel_defaults[route.if_index] = route

    if len(tunnel_defaults) >= 2:
        desc = "、".join(
            f"{route.interface_alias or f'if{route.if_index}'} (metric={route.effective_metric})"
            for route in sorted(tunnel_defaults.values(), key=lambda r: (r.effective_metric, r.if_index))
        )
        conflicts.append(f"多个启用中的 TUN/VPN 网卡竞争 0.0.0.0/0 默认路由：{desc}。")

    if default_routes:
        min_metric = default_routes[0].effective_metric
        tied_by_if: dict[int, RouteInfo] = {}
        for route in default_routes:
            if route.effective_metric == min_metric and route.if_index not in tied_by_if:
                tied_by_if[route.if_index] = route
        if len(tied_by_if) >= 2 and (set(tied_by_if) & active_tunnel_indices):
            tied_desc = "、".join(
                route.interface_alias or f"if{route.if_index}"
                for route in sorted(tied_by_if.values(), key=lambda r: r.if_index)
            )
            conflicts.append(
                f"最低有效跃点数 metric={min_metric} 的默认路由存在并列冲突：{tied_desc}。"
            )
    return conflicts


def probe_l3(adapter: SystemAdapter, timeout: float = 3.0) -> L3Result:
    """Query Windows adapters, IPv4 interfaces, and IPv4 routes via one PowerShell call."""
    if adapter.platform_name() != "win32":
        return _empty_result("skipped", "L3 TUN/routing probe requires Windows PowerShell")

    cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_SCRIPT]
    res = adapter.run_command(cmd, timeout=timeout)
    if res.timed_out:
        return _empty_result("warn", "PowerShell L3 probe timed out")
    if res.returncode != 0:
        detail = res.stderr.strip() or f"PowerShell exited with code {res.returncode}"
        return _empty_result("warn", f"PowerShell L3 probe failed: {detail}")

    raw_stdout = res.stdout.strip()
    if not raw_stdout:
        return _empty_result("warn", "PowerShell L3 probe returned empty output")

    try:
        payload = json.loads(raw_stdout)
    except json.JSONDecodeError as exc:
        return _empty_result("warn", f"PowerShell L3 probe returned invalid JSON: {exc}")

    if not isinstance(payload, dict):
        return _empty_result("warn", "PowerShell L3 probe returned unexpected JSON root type")

    if_metrics: dict[int, int] = {}
    if_aliases: dict[int, str] = {}
    for item in _as_dict_list(payload.get("interfaces")):
        if_index = _safe_int(
            item.get("ifIndex") if item.get("ifIndex") is not None else item.get("InterfaceIndex")
        )
        if if_index is None:
            continue
        metric = _safe_int(item.get("InterfaceMetric"))
        if metric is not None:
            if_metrics[if_index] = metric
        alias = str(item.get("InterfaceAlias") or "").strip()
        if alias:
            if_aliases[if_index] = alias

    tun_adapters: list[AdapterInfo] = []
    vpn_adapters: list[AdapterInfo] = []
    for item in _as_dict_list(payload.get("adapters")):
        name = str(item.get("Name") or "").strip()
        description = str(item.get("InterfaceDescription") or "").strip()
        status_text = str(item.get("Status") or "").strip()
        if_index = _safe_int(
            item.get("ifIndex") if item.get("ifIndex") is not None else item.get("InterfaceIndex")
        )
        category = _classify_adapter(name, description)
        info = AdapterInfo(
            name=name,
            description=description,
            status=status_text,
            if_index=if_index,
            metric=if_metrics.get(if_index) if if_index is not None else None,
            category=category,
        )
        if category == "tun":
            tun_adapters.append(info)
        elif category == "vpn":
            vpn_adapters.append(info)

    default_routes: list[RouteInfo] = []
    has_fake_ip_route = False
    for item in _as_dict_list(payload.get("routes")):
        destination = str(item.get("DestinationPrefix") or "").strip()
        if not destination:
            continue
        if _is_fake_ip_prefix(destination):
            has_fake_ip_route = True
        if destination != "0.0.0.0/0":
            continue
        if_index = _safe_int(
            item.get("ifIndex") if item.get("ifIndex") is not None else item.get("InterfaceIndex"),
            0,
        ) or 0
        route_metric = _safe_int(item.get("RouteMetric"), 0) or 0
        raw_if_metric = _safe_int(item.get("InterfaceMetric"))
        interface_metric = raw_if_metric if raw_if_metric is not None else if_metrics.get(if_index, 0)
        alias = str(item.get("InterfaceAlias") or if_aliases.get(if_index, "")).strip()
        default_routes.append(
            RouteInfo(
                destination=destination,
                next_hop=str(item.get("NextHop") or "").strip(),
                if_index=if_index,
                interface_alias=alias,
                route_metric=route_metric,
                interface_metric=interface_metric,
                effective_metric=route_metric + interface_metric,
            )
        )

    default_routes.sort(key=lambda r: (r.effective_metric, r.route_metric, r.if_index))

    active_tun = [a for a in tun_adapters if _is_up(a)]
    active_vpn = [a for a in vpn_adapters if _is_up(a)]
    active_tun_indices = {a.if_index for a in active_tun if a.if_index is not None}

    tun_active = bool(active_tun)
    tun_owns_default_route = bool(default_routes) and default_routes[0].if_index in active_tun_indices
    metric_conflicts = _find_metric_conflicts(active_tun, active_vpn, default_routes)

    if metric_conflicts:
        status: Literal["ok", "warn"] = "warn"
        note = f"detected {len(metric_conflicts)} routing/adapter conflict(s)"
    else:
        status = "ok"
        note = (
            f"tun_active={tun_active}, tun_owns_default_route={tun_owns_default_route}, "
            f"fake_ip_route={has_fake_ip_route}"
        )

    return L3Result(
        tun_active=tun_active,
        tun_owns_default_route=tun_owns_default_route,
        has_fake_ip_route=has_fake_ip_route,
        tun_adapters=tun_adapters,
        vpn_adapters=vpn_adapters,
        default_routes=default_routes,
        metric_conflicts=metric_conflicts,
        status=status,
        note=note,
    )
