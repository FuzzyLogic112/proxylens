"""Concurrent diagnostic runner orchestrating L1–L5 probes and root-cause analysis."""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import asdict
from datetime import datetime, timezone
import time
from typing import Any

from proxylens import __version__
from proxylens.analyzer import analyze_report, matches_listener
from proxylens.models import (
    CheckStatus,
    ClockDriftResult,
    DiagnosticReport,
    L1Result,
    L2Result,
    L3Result,
    L4Result,
    L5Result,
    ListeningPort,
    ProxyEndpoint,
    TargetProbeResult,
)
from proxylens.probes.l1_process_port import probe_l1
from proxylens.probes.l2_proxy_layers import probe_l2
from proxylens.probes.l3_tun_routing import probe_l3
from proxylens.probes.l4_dns_hosts import probe_l4
from proxylens.probes.l5_clock_connect import (
    probe_clock_drift,
    probe_l5,
    probe_url_direct,
    probe_url_via_proxy,
)
from proxylens.sanitize import parse_proxy_endpoint, sanitize_report_dict, sanitize_url
from proxylens.sysadapter import SystemAdapter, WindowsSystemAdapter

_WILDCARD_TO_LOOPBACK: dict[str, str] = {"0.0.0.0": "127.0.0.1", "::": "::1"}
_SELECTION_LAYERS: tuple[str, ...] = ("wininet", "env", "git")


def _format_endpoint_url(scheme: str, host: str, port: int, *, has_credentials: bool) -> str:
    clean_host = host.strip().strip("[]")
    formatted_host = f"[{clean_host}]" if ":" in clean_host else clean_host
    auth = "***@" if has_credentials else ""
    return f"{scheme}://{auth}{formatted_host}:{port}"


def _coerce_endpoint_for_listener(ep: ProxyEndpoint, lp: ListeningPort) -> ProxyEndpoint:
    has_http = "http" in lp.protocols
    has_socks5 = "socks5" in lp.protocols
    scheme = ep.scheme.lower()
    raw_redacted = ep.raw_redacted

    if has_socks5 and not has_http and scheme not in {"socks5", "socks5h", "socks"} and ep.port is not None:
        scheme = "socks5"
        raw_redacted = _format_endpoint_url(
            scheme,
            ep.host,
            ep.port,
            has_credentials=ep.has_credentials,
        )
    elif (
        ep.source == "wininet"
        and ep.protocol_key == "https"
        and has_http
        and scheme == "https"
        and ep.port is not None
    ):
        # In WinINet ProxyServer syntax, "https=" selects the proxy for HTTPS targets (plaintext HTTP CONNECT).
        scheme = "http"
        raw_redacted = _format_endpoint_url(
            scheme,
            ep.host,
            ep.port,
            has_credentials=ep.has_credentials,
        )

    return ProxyEndpoint(
        raw_redacted=raw_redacted,
        scheme=scheme,
        host=ep.host,
        port=ep.port,
        scope=ep.scope,
        has_credentials=ep.has_credentials,
        source=ep.source,
        protocol_key=ep.protocol_key,
    )


def _endpoint_preference(ep: ProxyEndpoint, lp: ListeningPort) -> int:
    has_http = "http" in lp.protocols
    scheme = ep.scheme.lower()
    if scheme == "http" and has_http:
        return 0
    if has_http and scheme != "https":
        return 1
    if scheme in {"socks5", "socks5h", "socks"} or "socks5" in lp.protocols:
        return 2
    return 3


def _endpoint_from_listener(lp: ListeningPort) -> ProxyEndpoint:
    host = _WILDCARD_TO_LOOPBACK.get(lp.address, lp.address.strip("[]"))
    scheme = "http" if "http" in lp.protocols else "socks5"
    raw_redacted = _format_endpoint_url(scheme, host, lp.port, has_credentials=False)
    return ProxyEndpoint(
        raw_redacted=raw_redacted,
        scheme=scheme,
        host=host,
        port=lp.port,
        scope="loopback",
        has_credentials=False,
        source="l1:active",
        protocol_key=scheme,
    )


def select_active_proxy(
    l1: L1Result,
    l2: L2Result,
    proxy_override: str | None = None,
) -> ProxyEndpoint | None:
    """Select the active proxy endpoint (explicit override, matched L2+L1, active L1, or non-loopback L2)."""
    if proxy_override is not None and proxy_override.strip():
        return parse_proxy_endpoint(proxy_override, source="override")

    layers = {entry.layer: entry for entry in l2.layers}
    for layer_name in _SELECTION_LAYERS:
        layer = layers.get(layer_name)
        if layer is None or not layer.endpoints:
            continue
        matched: list[tuple[int, int, ProxyEndpoint]] = []
        for idx, ep in enumerate(layer.endpoints):
            if ep.scope != "loopback" or ep.port is None:
                continue
            for lp in l1.active_proxy_ports:
                if matches_listener(lp, ep.host, ep.port):
                    coerced = _coerce_endpoint_for_listener(ep, lp)
                    matched.append((_endpoint_preference(coerced, lp), idx, coerced))
                    break
        if matched:
            matched.sort(key=lambda item: (item[0], item[1]))
            return matched[0][2]

    if l1.active_proxy_ports:
        ordered = sorted(
            l1.active_proxy_ports,
            key=lambda lp: (0 if "http" in lp.protocols else 1, lp.port),
        )
        return _endpoint_from_listener(ordered[0])

    for layer_name in _SELECTION_LAYERS:
        layer = layers.get(layer_name)
        if layer is None:
            continue
        for ep in layer.endpoints:
            if ep.scope == "lan_or_external":
                return ep
    return None


def _collect_candidate_loopback_ports(l2: L2Result) -> list[tuple[str, int]]:
    candidates: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()

    def _add(host: str, port: int | None) -> None:
        if port is None or not (1 <= port <= 65535):
            return
        clean = host.strip().strip("[]")
        key = (clean.lower(), port)
        if key not in seen:
            seen.add(key)
            candidates.append((clean, port))

    for layer in l2.layers:
        for ep in layer.endpoints:
            if ep.scope == "loopback":
                _add(ep.host, ep.port)
        if layer.layer == "wininet" and layer.pac_url:
            pac_ep = parse_proxy_endpoint(layer.pac_url, source="wininet:pac")
            if pac_ep is not None and pac_ep.scope == "loopback":
                pac_port = pac_ep.port
                if pac_port is None:
                    pac_port = 443 if pac_ep.scheme == "https" else 80 if pac_ep.scheme == "http" else None
                _add(pac_ep.host, pac_port)
    return candidates


def _build_meta(
    adapter: SystemAdapter,
    *,
    mode: str,
    active_proxy: ProxyEndpoint | None,
) -> dict[str, Any]:
    raw_meta: dict[str, Any] = {
        "version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "platform": adapter.platform_name(),
        "hostname": adapter.hostname(),
        "mode": mode,
        "active_proxy": active_proxy.raw_redacted if active_proxy is not None else None,
    }
    return sanitize_report_dict(raw_meta, share_safe=False)


def _is_l3_state_verified(l3: L3Result, l3_timed_out_or_crashed: bool) -> bool:
    """Return True only when L3 completed cleanly enough to trust ``l3.tun_active``."""
    if l3_timed_out_or_crashed:
        return False
    if l3.status in ("error", "skipped"):
        return False
    if l3.status == "warn" and not l3.metric_conflicts:
        return False
    return True


def _reconcile_l4_with_l3(
    l4: L4Result,
    l3: L3Result,
    *,
    l3_timed_out_or_crashed: bool = False,
) -> L4Result:
    notes: list[str] = []
    if "hosts file unreadable" in l4.note:
        notes.append("hosts file unreadable")
    if (not _is_l3_state_verified(l3, l3_timed_out_or_crashed)) and l4.fake_ip_detected:
        l4.fake_ip_stale = False
        status: CheckStatus = "warn"
        notes.append("L3 探测未完成，无法确认 Fake-IP 是否滞留")
        if l4.localhost_ipv6_first:
            notes.append("hosts maps ::1 to localhost ahead of 127.0.0.1")
    else:
        l4.fake_ip_stale = l4.fake_ip_detected and (not l3.tun_active)
        if l4.fake_ip_stale:
            status = "error"
            notes.append("stale Fake-IP DNS records detected while TUN is inactive")
        elif l4.localhost_ipv6_first:
            status = "warn"
            notes.append("hosts maps ::1 to localhost ahead of 127.0.0.1")
        elif l4.resolutions and all(item.error is not None for item in l4.resolutions):
            status = "warn"
            notes.append("all DNS test resolutions failed")
        elif l4.fake_ip_detected:
            status = "info"
            notes.append("Fake-IP DNS detected with active TUN")
        else:
            status = "ok"
            if not notes:
                notes.append("DNS and hosts look clean")
    l4.status = status
    l4.note = "; ".join(notes)
    return l4


def _sanitize_target_probe(item: TargetProbeResult) -> TargetProbeResult:
    safe_url, _ = sanitize_url(item.url)
    safe_proxy = sanitize_url(item.proxy_used)[0] if item.proxy_used is not None else None
    safe_error = sanitize_report_dict({"error": item.error})["error"] if item.error is not None else None
    return TargetProbeResult(
        url=safe_url,
        path=item.path,
        group=item.group,
        ok=item.ok,
        status_code=item.status_code,
        latency_ms=item.latency_ms,
        error=safe_error,
        proxy_used=safe_proxy,
    )


def _sanitize_l5(l5: L5Result) -> L5Result:
    safe_proxy_used = sanitize_url(l5.proxy_used)[0] if l5.proxy_used is not None else None
    return L5Result(
        clock=l5.clock,
        topology_mode=l5.topology_mode,
        proxy_used=safe_proxy_used,
        direct_probes=[_sanitize_target_probe(p) for p in l5.direct_probes],
        proxy_probes=[_sanitize_target_probe(p) for p in l5.proxy_probes],
        status=l5.status,
        note=sanitize_report_dict({"note": l5.note})["note"],
    )


def _fallback_l3(note: str) -> L3Result:
    return L3Result(
        tun_active=False,
        tun_owns_default_route=False,
        has_fake_ip_route=False,
        tun_adapters=[],
        vpn_adapters=[],
        default_routes=[],
        metric_conflicts=[],
        status="warn",
        note=note,
    )


def _fallback_l4(note: str) -> L4Result:
    return L4Result(
        hosts_entries=[],
        localhost_ipv6_first=False,
        resolutions=[],
        fake_ip_detected=False,
        fake_ip_stale=False,
        status="warn",
        note=note,
    )


def _fallback_clock(note: str) -> ClockDriftResult:
    return ClockDriftResult(drift_seconds=None, source="timeout", status="warn", note=note)


def run_layers_fast(adapter: SystemAdapter | None = None) -> DiagnosticReport:
    """Run only fast PowerShell-free L2+L1 checks and deterministic rule analysis."""
    started = time.monotonic()
    sys_adapter = adapter or WindowsSystemAdapter()
    l2 = probe_l2(sys_adapter)
    candidates = _collect_candidate_loopback_ports(l2)
    l1 = probe_l1(sys_adapter, candidate_ports=candidates, handshake_timeout=0.8)
    active_proxy = select_active_proxy(l1, l2)
    findings, fix_actions = analyze_report(l1, l2, None, None, None)
    meta = _build_meta(sys_adapter, mode="layers_fast", active_proxy=active_proxy)
    duration_ms = int((time.monotonic() - started) * 1000)
    return DiagnosticReport(
        meta=meta,
        l1=l1,
        l2=l2,
        l3=None,
        l4=None,
        l5=None,
        findings=findings,
        fix_actions=fix_actions,
        duration_ms=duration_ms,
        mode="layers_fast",
    )


def run_diagnose(
    adapter: SystemAdapter | None = None,
    proxy_override: str | None = None,
    proxy_targets: Sequence[str] | None = None,
    direct_targets: Sequence[str] | None = None,
    no_direct_baseline: bool = False,
    overall_timeout: float = 8.0,
) -> DiagnosticReport:
    """Run full L1–L5 diagnostics concurrently within ``overall_timeout`` seconds."""
    started = time.monotonic()
    deadline = started + max(0.5, overall_timeout)
    sys_adapter = adapter or WindowsSystemAdapter()

    # Step 1: Fast sequential L2 + L1 (so L1 probes loopback ports referenced by L2).
    l2 = probe_l2(sys_adapter)
    candidates = _collect_candidate_loopback_ports(l2)
    handshake_budget = min(1.2, max(0.1, (deadline - time.monotonic()) * 0.25))
    l1 = probe_l1(sys_adapter, candidate_ports=candidates, handshake_timeout=handshake_budget)
    active_proxy = select_active_proxy(l1, l2, proxy_override=proxy_override)

    # Step 2: Run L3 (max 2.5s), L4 DNS/hosts, and L5 clock drift concurrently.
    stage2_remaining = max(0.1, deadline - time.monotonic())
    l3_budget = min(2.5, max(0.1, stage2_remaining * 0.5))
    l4_budget = min(2.0, max(0.1, stage2_remaining * 0.45))
    clock_budget = min(2.0, max(0.1, stage2_remaining * 0.45))
    stage2_wait = min(
        max(l3_budget, l4_budget, clock_budget) + 0.15,
        max(0.1, deadline - time.monotonic() - 0.1),
    )

    pool = ThreadPoolExecutor(max_workers=3)
    try:
        l3_fut: Future[L3Result] = pool.submit(probe_l3, sys_adapter, timeout=l3_budget)
        l4_fut: Future[L4Result] = pool.submit(
            probe_l4,
            sys_adapter,
            tun_active=False,
            timeout=l4_budget,
        )
        clock_fut: Future[ClockDriftResult] = pool.submit(
            probe_clock_drift,
            timeout=clock_budget,
            allow_http_fallback=not no_direct_baseline,
        )
        done, _ = wait((l3_fut, l4_fut, clock_fut), timeout=stage2_wait)

        l3_timed_out_or_crashed = False
        if l3_fut in done:
            try:
                l3 = l3_fut.result()
            except Exception as exc:
                l3_timed_out_or_crashed = True
                l3 = _fallback_l3(f"L3 probe failed: {exc}")
        else:
            l3_fut.cancel()
            l3_timed_out_or_crashed = True
            l3 = _fallback_l3("L3 probe timed out within overall budget")

        if l4_fut in done:
            try:
                l4 = l4_fut.result()
            except Exception as exc:
                l4 = _fallback_l4(f"L4 probe failed: {exc}")
        else:
            l4_fut.cancel()
            l4 = _fallback_l4("L4 probe timed out within overall budget")

        if clock_fut in done:
            try:
                clock_result = clock_fut.result()
            except Exception as exc:
                clock_result = _fallback_clock(f"clock probe failed: {exc}")
        else:
            clock_fut.cancel()
            clock_result = _fallback_clock("clock probe timed out within overall budget")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    # Step 3: Reconcile Fake-IP staleness against verified L3 TUN active state.
    l4 = _reconcile_l4_with_l3(l4, l3, l3_timed_out_or_crashed=l3_timed_out_or_crashed)

    # Step 4: Run L5 connectivity probes within the remaining overall timeout budget.
    l5_remaining = deadline - time.monotonic()
    if l5_remaining <= 0.1:
        topology = "tun_default_route" if l3.tun_owns_default_route else "standard"
        l5 = L5Result(
            clock=clock_result,
            topology_mode=topology,
            proxy_used=active_proxy.raw_redacted if active_proxy is not None else None,
            direct_probes=[],
            proxy_probes=[],
            status="warn",
            note="L5 connectivity probes skipped due to overall timeout budget",
        )
    else:
        # Leave slack for probe_l5's internal wait(+0.5s) while capping probes at 3.5s.
        l5_probe_timeout = min(3.5, max(0.05, l5_remaining - 0.55 if l5_remaining > 0.65 else l5_remaining * 0.8))
        l5_pool = ThreadPoolExecutor(max_workers=1)
        try:
            l5_fut = l5_pool.submit(
                probe_l5,
                active_proxy=active_proxy,
                tun_owns_default_route=l3.tun_owns_default_route,
                proxy_targets=proxy_targets,
                direct_targets=direct_targets,
                no_direct_baseline=no_direct_baseline,
                timeout=l5_probe_timeout,
                clock_fn=lambda _t: clock_result,
            )
            done_l5, _ = wait((l5_fut,), timeout=max(0.05, l5_remaining - 0.05))
            if l5_fut in done_l5:
                l5 = l5_fut.result()
            else:
                l5_fut.cancel()
                topology = "tun_default_route" if l3.tun_owns_default_route else "standard"
                l5 = L5Result(
                    clock=clock_result,
                    topology_mode=topology,
                    proxy_used=active_proxy.raw_redacted if active_proxy is not None else None,
                    direct_probes=[],
                    proxy_probes=[],
                    status="warn",
                    note="L5 connectivity probes timed out within overall budget",
                )
        finally:
            l5_pool.shutdown(wait=False, cancel_futures=True)

    l5 = _sanitize_l5(l5)
    findings, fix_actions = analyze_report(l1, l2, l3, l4, l5)
    meta = _build_meta(sys_adapter, mode="full", active_proxy=active_proxy)
    duration_ms = int((time.monotonic() - started) * 1000)
    return DiagnosticReport(
        meta=meta,
        l1=l1,
        l2=l2,
        l3=l3,
        l4=l4,
        l5=l5,
        findings=findings,
        fix_actions=fix_actions,
        duration_ms=duration_ms,
        mode="full",
    )


def run_probe_url(
    url: str,
    adapter: SystemAdapter | None = None,
    proxy_override: str | None = None,
    timeout: float = 3.5,
) -> dict[str, Any]:
    """Probe a single URL via direct OS route and via the active proxy, Tier-1 sanitized."""
    sys_adapter = adapter or WindowsSystemAdapter()
    l2 = probe_l2(sys_adapter)
    candidates = _collect_candidate_loopback_ports(l2)
    handshake_budget = min(0.8, max(0.1, timeout * 0.25))
    l1 = probe_l1(sys_adapter, candidate_ports=candidates, handshake_timeout=handshake_budget)
    active_proxy = select_active_proxy(l1, l2, proxy_override=proxy_override)

    with ThreadPoolExecutor(max_workers=2) as pool:
        direct_fut = pool.submit(probe_url_direct, url, timeout=timeout, group="custom")
        proxy_fut = (
            pool.submit(probe_url_via_proxy, url, active_proxy, timeout=timeout, group="custom")
            if active_proxy is not None
            else None
        )
        direct_res = direct_fut.result()
        proxy_res = proxy_fut.result() if proxy_fut is not None else None

    payload: dict[str, Any] = {
        "url": url,
        "proxy_used": active_proxy.raw_redacted if active_proxy is not None else None,
        "direct": asdict(direct_res),
        "via_proxy": asdict(proxy_res) if proxy_res is not None else None,
    }
    return sanitize_report_dict(payload, share_safe=False)
