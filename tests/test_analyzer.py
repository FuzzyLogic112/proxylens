from __future__ import annotations

from collections.abc import Callable, Sequence
import struct
import threading
import time
import unittest
from unittest import mock
from typing import Any

from proxylens.analyzer import analyze_report
from proxylens.models import (
    AdapterInfo,
    ClockDriftResult,
    DnsResolution,
    L1Result,
    L2Result,
    L3Result,
    L4Result,
    L5Result,
    LayerEntry,
    ListeningPort,
    ProcessInfo,
    ProxyEndpoint,
    RouteInfo,
    TargetProbeResult,
)
from proxylens.runner import (
    run_diagnose,
    run_layers_fast,
    run_probe_url,
    select_active_proxy,
)
from proxylens.sysadapter import CommandResult, SystemAdapter


def _ep(
    raw: str,
    host: str = "127.0.0.1",
    port: int | None = 7890,
    *,
    scheme: str = "http",
    scope: str = "loopback",
    has_credentials: bool = False,
    source: str = "wininet",
    protocol_key: str = "",
) -> ProxyEndpoint:
    return ProxyEndpoint(
        raw_redacted=raw,
        scheme=scheme,
        host=host,
        port=port,
        scope=scope,  # type: ignore[arg-type]
        has_credentials=has_credentials,
        source=source,
        protocol_key=protocol_key,
    )


def _empty_l1(
    *,
    ports: list[ListeningPort] | None = None,
    active: list[ListeningPort] | None = None,
    processes: list[ProcessInfo] | None = None,
) -> L1Result:
    listening = list(ports or [])
    active_list = list(active) if active is not None else [p for p in listening if p.protocols]
    return L1Result(
        processes=list(processes or []),
        listening_ports=listening,
        active_proxy_ports=active_list,
        status="ok" if active_list else "info",
    )


def _l2(*entries: LayerEntry) -> L2Result:
    by_name = {entry.layer: entry for entry in entries}
    ordered: list[LayerEntry] = []
    for name in ("wininet", "winhttp", "env", "git", "npm", "pip", "wsl2"):
        if name in by_name:
            ordered.append(by_name[name])
        else:
            ordered.append(LayerEntry(layer=name, enabled=False, endpoints=[]))
    return L2Result(layers=ordered, status="ok")


def _active_port(
    port: int = 7890,
    *,
    address: str = "127.0.0.1",
    pid: int = 4242,
    process_name: str = "mihomo.exe",
    is_proxy_process: bool = True,
    protocols: list[str] | None = None,
) -> ListeningPort:
    return ListeningPort(
        address=address,
        port=port,
        pid=pid,
        process_name=process_name,
        is_proxy_process=is_proxy_process,
        protocols=["http", "socks5", "mixed"] if protocols is None else list(protocols),
    )


def _l5(
    *,
    topology_mode: str = "standard",
    drift_seconds: float | None = 0.5,
    proxy_used: str | None = "http://127.0.0.1:7890",
    direct_probes: list[TargetProbeResult] | None = None,
    proxy_probes: list[TargetProbeResult] | None = None,
) -> L5Result:
    return L5Result(
        clock=ClockDriftResult(drift_seconds=drift_seconds, source="sntp:test", status="ok"),
        topology_mode=topology_mode,  # type: ignore[arg-type]
        proxy_used=proxy_used,
        direct_probes=list(direct_probes or []),
        proxy_probes=list(proxy_probes or []),
        status="ok",
    )


def _findings_by_id(findings: list[Any]) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = {}
    for finding in findings:
        grouped.setdefault(finding.id, []).append(finding)
    return grouped


def _fixes_by_id(fixes: list[Any]) -> dict[str, Any]:
    return {fix.id: fix for fix in fixes}


class FakeRunnerAdapter(SystemAdapter):
    def __init__(
        self,
        *,
        platform: str = "win32",
        wininet: dict[str, Any] | None = None,
        env_vars: dict[str, dict[str, str]] | None = None,
        files: dict[str, str] | None = None,
        dns_map: dict[str, list[str]] | None = None,
        command_fn: Callable[[Sequence[str], float], CommandResult] | None = None,
        hostname_val: str = "WORKSTATION-42",
    ) -> None:
        self._platform = platform
        self._wininet = wininet or {
            "ProxyEnable": 0,
            "ProxyServer": None,
            "ProxyOverride": None,
            "AutoConfigURL": None,
            "DefaultConnectionSettings": None,
        }
        self._env_vars = env_vars or {"process": {}, "user": {}, "system": {}}
        self._files = files or {}
        self._dns_map = dns_map or {}
        self._command_fn = command_fn
        self._hostname_val = hostname_val
        self.calls: list[list[str]] = []
        self._lock = threading.Lock()

    def platform_name(self) -> str:
        return self._platform

    def run_command(self, args: Sequence[str], timeout: float = 3.0) -> CommandResult:
        cmd = list(args)
        with self._lock:
            self.calls.append(cmd)
        if self._command_fn is not None:
            return self._command_fn(cmd, timeout)
        return CommandResult(returncode=0, stdout="", stderr="")

    def read_wininet_settings(self) -> dict[str, Any]:
        return dict(self._wininet)

    def write_wininet_settings(self, values: dict[str, Any]) -> None:
        raise AssertionError("diagnostic runner must never mutate wininet")

    def read_env_vars(self) -> dict[str, dict[str, str]]:
        return {k: dict(v) for k, v in self._env_vars.items()}

    def write_user_env_var(self, name: str, value: str | None) -> None:
        raise AssertionError("diagnostic runner must never mutate env vars")

    def read_file_text(self, path: str) -> str | None:
        return self._files.get(path)

    def broadcast_proxy_refresh(self) -> None:
        raise AssertionError("diagnostic runner must never broadcast refresh")

    def resolve_host(self, hostname: str) -> list[str]:
        return list(self._dns_map.get(hostname, []))

    def hostname(self) -> str:
        return self._hostname_val


class TestAnalyzerRules(unittest.TestCase):
    def test_rule1_zombie_system_proxy_dead_loopback(self) -> None:
        l1 = _empty_l1()
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("127.0.0.1:7890", port=7890)],
                details={"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890"},
            )
        )
        findings, fixes = analyze_report(l1, l2, None, None, None)
        by_id = _findings_by_id(findings)
        self.assertIn("ZOMBIE_SYSTEM_PROXY", by_id)
        finding = by_id["ZOMBIE_SYSTEM_PROXY"][0]
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.layer, "L2")
        self.assertEqual(finding.recommended_fix_id, "clear_zombie_sysproxy")

        fix_map = _fixes_by_id(fixes)
        self.assertIn("clear_zombie_sysproxy", fix_map)
        self.assertTrue(fix_map["clear_zombie_sysproxy"].safe_auto)

    def test_rule1_zombie_system_proxy_dead_loopback_pac(self) -> None:
        l1 = _empty_l1()
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[],
                pac_url="http://127.0.0.1:9191/pac.js",
                pac_has_credentials=False,
                details={"ProxyEnable": 0, "ProxyServer": None},
            )
        )
        findings, fixes = analyze_report(l1, l2, None, None, None)
        self.assertIn("ZOMBIE_SYSTEM_PROXY", _findings_by_id(findings))
        fix = _fixes_by_id(fixes)["clear_zombie_sysproxy"]
        self.assertTrue(fix.safe_auto)
        self.assertIn("AutoConfigURL", fix.targets)

    def test_rule1_dead_loopback_pac_with_credentials_blocks_autofix(self) -> None:
        l1 = _empty_l1()
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[],
                pac_url="http://***@127.0.0.1:9191/pac.js",
                pac_has_credentials=True,
                details={"ProxyEnable": 0, "ProxyServer": None, "has_credentials": True},
            )
        )
        findings, fixes = analyze_report(l1, l2, None, None, None)
        finding = _findings_by_id(findings)["ZOMBIE_SYSTEM_PROXY"][0]
        self.assertIsNone(finding.recommended_fix_id)
        self.assertTrue(finding.manual_steps)
        fix = _fixes_by_id(fixes)["clear_zombie_sysproxy"]
        self.assertFalse(fix.safe_auto)
        self.assertTrue(fix.blocked_reason)

    def test_rule1_non_loopback_corporate_wininet_not_zombie(self) -> None:
        l1 = _empty_l1()
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[
                    _ep("http://proxy.corp.example:8080", host="proxy.corp.example", port=8080, scope="lan_or_external")
                ],
                details={"ProxyEnable": 1, "ProxyServer": "http://proxy.corp.example:8080"},
            )
        )
        findings, fixes = analyze_report(l1, l2, None, None, None)
        self.assertNotIn("ZOMBIE_SYSTEM_PROXY", _findings_by_id(findings))
        self.assertNotIn("clear_zombie_sysproxy", _fixes_by_id(fixes))

    def test_rule1_mixed_loopback_and_non_loopback_wininet_blocks_autofix(self) -> None:
        l1 = _empty_l1()
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[
                    _ep("127.0.0.1:7890", port=7890, protocol_key="http"),
                    _ep("10.0.0.5:8080", host="10.0.0.5", port=8080, scope="lan_or_external", protocol_key="https"),
                ],
                details={"ProxyEnable": 1},
            )
        )
        findings, fixes = analyze_report(l1, l2, None, None, None)
        self.assertIn("ZOMBIE_SYSTEM_PROXY", _findings_by_id(findings))
        fix = _fixes_by_id(fixes)["clear_zombie_sysproxy"]
        self.assertFalse(fix.safe_auto)
        self.assertTrue(fix.blocked_reason)

    def test_rule1_alignment_with_fixer_multi_protocol_and_mixed_corporate_pac(self) -> None:
        # 1. Multi-protocol ProxyServer where one loopback port is dead (7890) and one is live (10808)
        live_socks = _active_port(10808, protocols=["socks5"])
        l1_live = _empty_l1(ports=[live_socks], active=[live_socks])
        l2_mixed_live = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[
                    _ep("127.0.0.1:7890", port=7890, protocol_key="http"),
                    _ep("127.0.0.1:10808", port=10808, protocol_key="socks"),
                ],
                details={"ProxyEnable": 1, "ProxyServer": "http=127.0.0.1:7890;socks=127.0.0.1:10808"},
            )
        )
        findings_ml, fixes_ml = analyze_report(l1_live, l2_mixed_live, None, None, None)
        finding_ml = _findings_by_id(findings_ml)["ZOMBIE_SYSTEM_PROXY"][0]
        self.assertIsNone(finding_ml.recommended_fix_id)
        fix_ml = _fixes_by_id(fixes_ml)["clear_zombie_sysproxy"]
        self.assertFalse(fix_ml.safe_auto)
        self.assertIn("10808", fix_ml.blocked_reason or "")

        # 2. Multi-protocol ProxyServer with a portless loopback endpoint or unparseable chunk
        l2_portless = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[
                    _ep("127.0.0.1:7890", port=7890, protocol_key="http"),
                    _ep("127.0.0.1", port=None, protocol_key="socks"),
                ],
                details={"ProxyEnable": 1},
            )
        )
        findings_pl, fixes_pl = analyze_report(_empty_l1(), l2_portless, None, None, None)
        self.assertIsNone(_findings_by_id(findings_pl)["ZOMBIE_SYSTEM_PROXY"][0].recommended_fix_id)
        self.assertFalse(_fixes_by_id(fixes_pl)["clear_zombie_sysproxy"].safe_auto)

        l2_unparseable = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("127.0.0.1:7890", port=7890, protocol_key="http")],
                details={"ProxyEnable": 1, "ProxyServer": "http=127.0.0.1:7890;https=://bad"},
            )
        )
        findings_up, fixes_up = analyze_report(_empty_l1(), l2_unparseable, None, None, None)
        self.assertIsNone(_findings_by_id(findings_up)["ZOMBIE_SYSTEM_PROXY"][0].recommended_fix_id)
        self.assertFalse(_fixes_by_id(fixes_up)["clear_zombie_sysproxy"].safe_auto)

        # 3. Dead loopback ProxyEnable=1 + corporate non-loopback PAC -> safe_auto=True (ProxyEnable only, preserves PAC)
        l2_dead_pe_corp_pac = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("127.0.0.1:7890", port=7890)],
                pac_url="http://corp.example.com/wpad.dat",
                pac_has_credentials=False,
                details={"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890"},
            )
        )
        findings_cp, fixes_cp = analyze_report(_empty_l1(), l2_dead_pe_corp_pac, None, None, None)
        self.assertEqual(_findings_by_id(findings_cp)["ZOMBIE_SYSTEM_PROXY"][0].recommended_fix_id, "clear_zombie_sysproxy")
        fix_cp = _fixes_by_id(fixes_cp)["clear_zombie_sysproxy"]
        self.assertTrue(fix_cp.safe_auto)
        self.assertEqual(fix_cp.targets, ["ProxyEnable"])
        self.assertIn("非回环 PAC", fix_cp.blocked_reason or "")

        # 4. Corporate ProxyEnable=1 + dead loopback PAC -> safe_auto=True (AutoConfigURL only, preserves ProxyEnable)
        l2_corp_pe_dead_pac = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("192.168.1.2:7890", host="192.168.1.2", port=7890, scope="lan_or_external")],
                pac_url="http://127.0.0.1:8081/pac",
                pac_has_credentials=False,
                details={"ProxyEnable": 1, "ProxyServer": "192.168.1.2:7890"},
            )
        )
        findings_dp, fixes_dp = analyze_report(_empty_l1(), l2_corp_pe_dead_pac, None, None, None)
        self.assertEqual(_findings_by_id(findings_dp)["ZOMBIE_SYSTEM_PROXY"][0].recommended_fix_id, "clear_zombie_sysproxy")
        fix_dp = _fixes_by_id(fixes_dp)["clear_zombie_sysproxy"]
        self.assertTrue(fix_dp.safe_auto)
        self.assertEqual(fix_dp.targets, ["AutoConfigURL"])
        self.assertTrue(fix_dp.blocked_reason)

    def test_rule2_proxy_port_hijacked(self) -> None:
        hijacked = ListeningPort(
            address="127.0.0.1",
            port=7890,
            pid=9001,
            process_name="python.exe",
            is_proxy_process=False,
            protocols=[],
            handshake_error="invalid_http_response",
        )
        l1 = _empty_l1(ports=[hijacked], active=[])
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("127.0.0.1:7890", port=7890)],
                details={"ProxyEnable": 1},
            )
        )
        findings, _ = analyze_report(l1, l2, None, None, None)
        finding = _findings_by_id(findings)["PROXY_PORT_HIJACKED"][0]
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.layer, "L1")
        self.assertIn("python.exe", " ".join(finding.evidence))

    def test_rule2_not_triggered_for_proxy_process_or_passing_handshake(self) -> None:
        failing_proxy = ListeningPort(
            address="127.0.0.1",
            port=7890,
            pid=555,
            process_name="xray.exe",
            is_proxy_process=True,
            protocols=[],
        )
        passing_unknown = ListeningPort(
            address="127.0.0.1",
            port=7897,
            pid=556,
            process_name="custom_tunnel.exe",
            is_proxy_process=False,
            protocols=["http"],
        )
        l1 = _empty_l1(ports=[failing_proxy, passing_unknown], active=[passing_unknown])
        l2 = _l2(
            LayerEntry(
                layer="env",
                enabled=True,
                endpoints=[
                    _ep("http://127.0.0.1:7890", port=7890, source="env:user:HTTP_PROXY"),
                    _ep("http://127.0.0.1:7897", port=7897, source="env:user:HTTPS_PROXY"),
                ],
            )
        )
        findings, _ = analyze_report(l1, l2, None, None, None)
        self.assertNotIn("PROXY_PORT_HIJACKED", _findings_by_id(findings))

    def test_rule3_system_proxy_mismatch(self) -> None:
        active = _active_port(7897)
        l1 = _empty_l1(ports=[active], active=[active])
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("127.0.0.1:10809", port=10809)],
                details={"ProxyEnable": 1},
            )
        )
        findings, _ = analyze_report(l1, l2, None, None, None)
        finding = _findings_by_id(findings)["SYSTEM_PROXY_MISMATCH"][0]
        self.assertIn(finding.severity, ("warning", "critical"))
        self.assertEqual(finding.layer, "L2")
        self.assertIn("7897", " ".join(finding.evidence))

    def test_rule4_clock_drift_thresholds(self) -> None:
        l1 = _empty_l1()
        l2 = _l2()

        ok_findings, _ = analyze_report(l1, l2, None, None, _l5(drift_seconds=60.0))
        self.assertNotIn("CLOCK_DRIFT_CRITICAL", _findings_by_id(ok_findings))

        warn_findings, _ = analyze_report(l1, l2, None, None, _l5(drift_seconds=-75.0))
        warn_f = _findings_by_id(warn_findings)["CLOCK_DRIFT_CRITICAL"][0]
        self.assertEqual(warn_f.severity, "warning")
        self.assertEqual(warn_f.layer, "L5")
        self.assertIn("w32tm /resync", " ".join(warn_f.manual_steps))

        crit_findings, _ = analyze_report(l1, l2, None, None, _l5(drift_seconds=125.0))
        crit_f = _findings_by_id(crit_findings)["CLOCK_DRIFT_CRITICAL"][0]
        self.assertEqual(crit_f.severity, "critical")
        self.assertIn("VMess", crit_f.explanation)

    def test_rule5_fake_ip_stale_cache(self) -> None:
        l4_stale = L4Result(
            hosts_entries=[],
            localhost_ipv6_first=False,
            resolutions=[DnsResolution(domain="github.com", ips=["198.18.0.12"], is_fake_ip=True)],
            fake_ip_detected=True,
            fake_ip_stale=True,
            status="error",
        )
        findings, fixes = analyze_report(_empty_l1(), _l2(), None, l4_stale, None)
        finding = _findings_by_id(findings)["FAKE_IP_STALE_CACHE"][0]
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.layer, "L4")
        self.assertEqual(finding.recommended_fix_id, "flush_dns")
        self.assertTrue(_fixes_by_id(fixes)["flush_dns"].safe_auto)

        l4_active_tun = L4Result(
            hosts_entries=[],
            localhost_ipv6_first=False,
            resolutions=[DnsResolution(domain="github.com", ips=["198.18.0.12"], is_fake_ip=True)],
            fake_ip_detected=True,
            fake_ip_stale=False,
            status="info",
        )
        active_findings, active_fixes = analyze_report(_empty_l1(), _l2(), None, l4_active_tun, None)
        self.assertNotIn("FAKE_IP_STALE_CACHE", _findings_by_id(active_findings))
        self.assertNotIn("flush_dns", _fixes_by_id(active_fixes))

    def test_rule6_terminal_browser_split_and_tun_suppression(self) -> None:
        active = _active_port(7890)
        l1 = _empty_l1(ports=[active], active=[active])
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("127.0.0.1:7890", port=7890)],
                details={"ProxyEnable": 1},
            ),
            LayerEntry(
                layer="git",
                enabled=True,
                endpoints=[_ep("http://127.0.0.1:10809", port=10809, source="git:global:http.proxy")],
            ),
        )
        findings, fixes = analyze_report(l1, l2, None, None, None)
        finding = _findings_by_id(findings)["TERMINAL_BROWSER_SPLIT"][0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.layer, "L2")
        self.assertEqual(finding.recommended_fix_id, "sync_git_proxy_to_active")
        fix = _fixes_by_id(fixes)["sync_git_proxy_to_active"]
        self.assertTrue(fix.safe_auto)
        self.assertEqual(fix.targets, ["http://127.0.0.1:7890"])

        # Suppressed when TUN owns default route
        l3_tun = L3Result(
            tun_active=True,
            tun_owns_default_route=True,
            has_fake_ip_route=True,
            tun_adapters=[AdapterInfo(name="Mihomo", description="Wintun", status="Up", if_index=9, category="tun")],
            vpn_adapters=[],
            default_routes=[],
            metric_conflicts=[],
            status="ok",
        )
        tun_findings, _ = analyze_report(l1, l2, l3_tun, None, None)
        self.assertNotIn("TERMINAL_BROWSER_SPLIT", _findings_by_id(tun_findings))

    def test_rule7_stale_tool_proxy_split_auto_vs_manual_vs_cred_vs_non_loopback(self) -> None:
        l1 = _empty_l1()
        l2 = _l2(
            LayerEntry(
                layer="env",
                enabled=True,
                endpoints=[
                    _ep("http://127.0.0.1:7890", port=7890, source="env:user:HTTP_PROXY"),
                    _ep(
                        "http://***@127.0.0.1:7891",
                        port=7891,
                        has_credentials=True,
                        source="env:user:HTTPS_PROXY",
                    ),
                    _ep("http://127.0.0.1:7892", port=7892, source="env:system:ALL_PROXY"),
                    _ep("http://127.0.0.1:7893", port=7893, source="env:process:HTTP_PROXY"),
                    _ep(
                        "http://10.20.30.40:8080",
                        host="10.20.30.40",
                        port=8080,
                        scope="lan_or_external",
                        source="env:user:FTP_PROXY",
                    ),
                ],
            ),
            LayerEntry(
                layer="git",
                enabled=True,
                endpoints=[
                    _ep("http://127.0.0.1:10809", port=10809, source="git:global:http.proxy"),
                    _ep(
                        "http://***@127.0.0.1:10810",
                        port=10810,
                        has_credentials=True,
                        source="git:global:https.proxy",
                    ),
                ],
                details={
                    "entries": [
                        {"scope": "global", "origin": "file:C:/Users/Alice/.gitconfig", "key": "http.proxy", "value": "http://127.0.0.1:10809", "has_credentials": False},
                        {"scope": "global", "origin": "file:C:/Users/Alice/.gitconfig", "key": "https.proxy", "value": "http://***@127.0.0.1:10810", "has_credentials": True},
                    ]
                },
            ),
            LayerEntry(
                layer="npm",
                enabled=True,
                endpoints=[_ep("http://127.0.0.1:8888", port=8888, source="npm:npmrc:proxy")],
                details={"config_path": r"C:\Users\Alice\.npmrc", "entries": {"proxy": "http://127.0.0.1:8888"}},
            ),
            LayerEntry(
                layer="pip",
                enabled=True,
                endpoints=[_ep("http://127.0.0.1:9999", port=9999, source="pip:pip.ini:global.proxy")],
                details={
                    "config_path": r"C:\Users\Alice\AppData\Roaming\pip\pip.ini",
                    "entries": [{"config_path": r"C:\Users\Alice\AppData\Roaming\pip\pip.ini", "value": "http://127.0.0.1:9999", "has_credentials": False}],
                },
            ),
        )
        findings, fixes = analyze_report(l1, l2, None, None, None)
        finding = _findings_by_id(findings)["STALE_TOOL_PROXY"][0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.layer, "L2")
        steps_text = "\n".join(finding.manual_steps)
        self.assertIn(r"C:\Users\Alice\.npmrc", steps_text)
        self.assertIn(r"C:\Users\Alice\AppData\Roaming\pip\pip.ini", steps_text)
        self.assertIn("env:system:ALL_PROXY", steps_text)
        self.assertIn("env:process:HTTP_PROXY", steps_text)

        fix_map = _fixes_by_id(fixes)
        env_fix = fix_map["clear_stale_env_proxy"]
        self.assertTrue(env_fix.safe_auto)
        self.assertEqual(env_fix.targets, ["env:user:HTTP_PROXY"])
        self.assertTrue(env_fix.blocked_reason)
        self.assertNotIn("env:user:HTTPS_PROXY", env_fix.targets)
        self.assertNotIn("env:user:FTP_PROXY", env_fix.targets)

        git_fix = fix_map["clear_stale_git_proxy"]
        self.assertTrue(git_fix.safe_auto)
        self.assertEqual(git_fix.targets, ["git:global:http.proxy"])
        self.assertTrue(git_fix.blocked_reason)
        self.assertNotIn("git:global:https.proxy", git_fix.targets)

    def test_rule7_only_credentialed_env_and_git_rejected_from_safe_auto(self) -> None:
        l2 = _l2(
            LayerEntry(
                layer="env",
                enabled=True,
                endpoints=[
                    _ep("http://***@127.0.0.1:7890", port=7890, has_credentials=True, source="env:user:HTTP_PROXY")
                ],
            ),
            LayerEntry(
                layer="git",
                enabled=True,
                endpoints=[
                    _ep("http://***@127.0.0.1:7890", port=7890, has_credentials=True, source="git:global:http.proxy")
                ],
            ),
        )
        _, fixes = analyze_report(_empty_l1(), l2, None, None, None)
        fix_map = _fixes_by_id(fixes)
        self.assertFalse(fix_map["clear_stale_env_proxy"].safe_auto)
        self.assertTrue(fix_map["clear_stale_env_proxy"].blocked_reason)
        self.assertFalse(fix_map["clear_stale_git_proxy"].safe_auto)
        self.assertTrue(fix_map["clear_stale_git_proxy"].blocked_reason)

    def test_rule7_colliding_git_global_and_env_user_keys_excluded_from_safe_auto(self) -> None:
        live = _active_port(7897)
        l1 = _empty_l1(ports=[live], active=[live])
        l2 = _l2(
            LayerEntry(
                layer="git",
                enabled=True,
                endpoints=[
                    # Dead clean loopback collides with credentialed, non-loopback, and live entries on same key
                    _ep("http://127.0.0.1:10809", port=10809, source="git:global:http.proxy"),
                    _ep(
                        "http://***@127.0.0.1:10810",
                        port=10810,
                        has_credentials=True,
                        source="git:global:HTTP.PROXY",
                    ),
                    _ep("http://127.0.0.1:10811", port=10811, source="git:global:https.proxy"),
                    _ep(
                        "http://corp.proxy:8080",
                        host="corp.proxy",
                        port=8080,
                        scope="lan_or_external",
                        source="git:global:https.proxy",
                    ),
                    _ep("http://127.0.0.1:10812", port=10812, source="git:global:http.proxy"),
                ],
            ),
            LayerEntry(
                layer="env",
                enabled=True,
                endpoints=[
                    # Case-insensitive colliding env:user:HTTP_PROXY with live listener on 7897
                    _ep("http://127.0.0.1:10809", port=10809, source="env:user:HTTP_PROXY"),
                    _ep("http://127.0.0.1:7897", port=7897, source="env:user:http_proxy"),
                    # Distinct clean key with credentialed collision on same name
                    _ep("http://127.0.0.1:10813", port=10813, source="env:user:HTTPS_PROXY"),
                    _ep(
                        "http://***@127.0.0.1:10814",
                        port=10814,
                        has_credentials=True,
                        source="env:user:https_proxy",
                    ),
                    # Non-loopback collision on ALL_PROXY
                    _ep("http://127.0.0.1:10815", port=10815, source="env:user:ALL_PROXY"),
                    _ep(
                        "http://10.0.0.5:8080",
                        host="10.0.0.5",
                        port=8080,
                        scope="lan_or_external",
                        source="env:user:all_proxy",
                    ),
                ],
            ),
        )
        findings, fixes = analyze_report(l1, l2, None, None, None)
        finding = _findings_by_id(findings)["STALE_TOOL_PROXY"][0]
        self.assertIsNone(finding.recommended_fix_id)
        self.assertTrue(finding.manual_steps)
        fix_map = _fixes_by_id(fixes)
        self.assertFalse(fix_map["clear_stale_git_proxy"].safe_auto)
        self.assertTrue(fix_map["clear_stale_git_proxy"].blocked_reason)
        self.assertFalse(fix_map["clear_stale_env_proxy"].safe_auto)
        self.assertTrue(fix_map["clear_stale_env_proxy"].blocked_reason)
        steps_text = "\n".join(finding.manual_steps)
        self.assertIn("git:global:http.proxy", steps_text)
        self.assertIn("git:global:https.proxy", steps_text)
        self.assertIn("env:user:HTTP_PROXY", steps_text)
        self.assertIn("env:user:HTTPS_PROXY", steps_text)
        self.assertIn("env:user:ALL_PROXY", steps_text)

    def test_rule7_non_loopback_corporate_tool_proxy_protected(self) -> None:
        l2 = _l2(
            LayerEntry(
                layer="env",
                enabled=True,
                endpoints=[
                    _ep(
                        "http://corp.proxy:8080",
                        host="corp.proxy",
                        port=8080,
                        scope="lan_or_external",
                        source="env:user:HTTP_PROXY",
                    )
                ],
            )
        )
        findings, fixes = analyze_report(_empty_l1(), l2, None, None, None)
        self.assertFalse(any(fix.id.startswith("clear_") for fix in fixes))
        by_id = _findings_by_id(findings)
        self.assertIn("STALE_TOOL_PROXY", by_id)
        self.assertEqual(by_id["STALE_TOOL_PROXY"][0].severity, "info")

    def test_rule8_wpad_conflict(self) -> None:
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("127.0.0.1:7890", port=7890)],
                wpad_enabled=True,
                details={"ProxyEnable": 1},
            )
        )
        active = _active_port(7890)
        findings, fixes = analyze_report(_empty_l1(ports=[active], active=[active]), l2, None, None, None)
        finding = _findings_by_id(findings)["WPAD_CONFLICT"][0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.layer, "L2")
        self.assertEqual(finding.recommended_fix_id, "disable_wpad")
        self.assertTrue(_fixes_by_id(fixes)["disable_wpad"].safe_auto)

    def test_rule8_wpad_conflict_blocks_autofix_when_wininet_or_conn_blob_has_credentials(self) -> None:
        from proxylens.probes.l2_proxy_layers import probe_l2

        secret_proxy = b"http://alice:TopSecretPass99@127.0.0.1:10809"
        cred_blob = (
            struct.pack("<III", 0x46, 5, 0x0B)
            + struct.pack("<I", len(secret_proxy))
            + secret_proxy
            + struct.pack("<II", 0, 0)
            + (b"\x00" * 32)
        )
        adapter = FakeRunnerAdapter(
            wininet={
                "ProxyEnable": 1,
                "ProxyServer": "127.0.0.1:10809",
                "ProxyOverride": None,
                "AutoConfigURL": None,
                "DefaultConnectionSettings": cred_blob,
            }
        )
        l2_from_probe = probe_l2(adapter)
        active = _active_port(10809)
        findings, fixes = analyze_report(_empty_l1(ports=[active], active=[active]), l2_from_probe, None, None, None)
        finding = _findings_by_id(findings)["WPAD_CONFLICT"][0]
        self.assertIsNone(finding.recommended_fix_id)
        self.assertTrue(finding.manual_steps)
        fix = _fixes_by_id(fixes)["disable_wpad"]
        self.assertFalse(fix.safe_auto)
        self.assertTrue(fix.blocked_reason)

        # Also blocks when endpoints or pac_has_credentials carry credentials
        for wininet_entry in (
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("http://***@127.0.0.1:10809", port=10809, has_credentials=True)],
                wpad_enabled=True,
                details={"ProxyEnable": 1},
            ),
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("127.0.0.1:10809", port=10809)],
                pac_url="http://***@127.0.0.1:8080/pac",
                pac_has_credentials=True,
                wpad_enabled=True,
                details={"ProxyEnable": 1},
            ),
        ):
            f_list, fix_list = analyze_report(
                _empty_l1(ports=[active], active=[active]),
                _l2(wininet_entry),
                None,
                None,
                None,
            )
            self.assertIsNone(_findings_by_id(f_list)["WPAD_CONFLICT"][0].recommended_fix_id)
            self.assertFalse(_fixes_by_id(fix_list)["disable_wpad"].safe_auto)

    def test_rule9_tun_vpn_route_conflict(self) -> None:
        l3 = L3Result(
            tun_active=True,
            tun_owns_default_route=True,
            has_fake_ip_route=True,
            tun_adapters=[AdapterInfo(name="Mihomo", description="Wintun", status="Up", if_index=9, category="tun")],
            vpn_adapters=[AdapterInfo(name="Tailscale", description="Wintun", status="Up", if_index=12, category="vpn")],
            default_routes=[
                RouteInfo(destination="0.0.0.0/0", next_hop="0.0.0.0", if_index=9, interface_alias="Mihomo", route_metric=0, interface_metric=5, effective_metric=5)
            ],
            metric_conflicts=["TUN 网卡 (Mihomo) 与 VPN 网卡 (Tailscale) 同时处于启用状态"],
            status="warn",
        )
        findings, _ = analyze_report(_empty_l1(), _l2(), l3, None, None)
        finding = _findings_by_id(findings)["TUN_VPN_ROUTE_CONFLICT"][0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.layer, "L3")

    def test_rule10_wsl2_localhost_isolation(self) -> None:
        active_loopback = _active_port(7890, address="127.0.0.1")
        l2 = _l2(
            LayerEntry(
                layer="wsl2",
                enabled=True,
                endpoints=[],
                details={"config_exists": True, "config_path": r"C:\Users\Alice\.wslconfig", "networkingMode": "nat"},
            )
        )
        findings, _ = analyze_report(_empty_l1(ports=[active_loopback], active=[active_loopback]), l2, None, None, None)
        finding = _findings_by_id(findings)["WSL2_LOCALHOST_ISOLATION"][0]
        self.assertIn(finding.severity, ("info", "warning"))
        self.assertEqual(finding.layer, "L2")

        # Suppressed when networkingMode=mirrored or bound to 0.0.0.0
        l2_mirrored = _l2(
            LayerEntry(
                layer="wsl2",
                enabled=True,
                endpoints=[],
                details={"config_exists": True, "networkingMode": "mirrored"},
            )
        )
        self.assertNotIn(
            "WSL2_LOCALHOST_ISOLATION",
            _findings_by_id(analyze_report(_empty_l1(ports=[active_loopback], active=[active_loopback]), l2_mirrored, None, None, None)[0]),
        )
        active_lan = _active_port(7890, address="0.0.0.0")
        self.assertNotIn(
            "WSL2_LOCALHOST_ISOLATION",
            _findings_by_id(analyze_report(_empty_l1(ports=[active_lan], active=[active_lan]), l2, None, None, None)[0]),
        )

    def test_rule11_standard_upstream_fault_vs_isp_vs_no_baseline(self) -> None:
        active = _active_port(7890)
        l1 = _empty_l1(ports=[active], active=[active])
        l2 = _l2()

        # Domestic OK, proxy all fail -> remote/node fault
        f_node, _ = analyze_report(
            l1,
            l2,
            None,
            None,
            _l5(
                topology_mode="standard",
                direct_probes=[TargetProbeResult(url="https://www.baidu.com", path="direct", group="domestic", ok=True, status_code=200)],
                proxy_probes=[TargetProbeResult(url="https://api.github.com", path="via_proxy", group="international", ok=False, error="timeout")],
            ),
        )
        node_finding = _findings_by_id(f_node)["UPSTREAM_NODE_OR_NETWORK_FAULT"][0]
        self.assertEqual(node_finding.severity, "critical")
        self.assertIn("本地代理链路正常，故障位于远端节点、协议参数或上游线路", node_finding.title)

        # Domestic all fail -> ISP/physical outage
        f_isp, _ = analyze_report(
            l1,
            l2,
            None,
            None,
            _l5(
                topology_mode="standard",
                direct_probes=[TargetProbeResult(url="https://www.baidu.com", path="direct", group="domestic", ok=False, error="timeout")],
                proxy_probes=[TargetProbeResult(url="https://api.github.com", path="via_proxy", group="international", ok=False, error="timeout")],
            ),
        )
        isp_finding = _findings_by_id(f_isp)["UPSTREAM_NODE_OR_NETWORK_FAULT"][0]
        self.assertEqual(isp_finding.severity, "critical")
        self.assertIn("基础物理网络或运营商直连异常", isp_finding.title)

        # --no-direct-baseline -> must NOT claim ISP outage
        f_nobase, _ = analyze_report(
            l1,
            l2,
            None,
            None,
            _l5(
                topology_mode="standard",
                direct_probes=[],
                proxy_probes=[TargetProbeResult(url="https://api.github.com", path="via_proxy", group="international", ok=False, error="timeout")],
            ),
        )
        nobase_finding = _findings_by_id(f_nobase)["UPSTREAM_NODE_OR_NETWORK_FAULT"][0]
        self.assertIn("未测国内直连基线，经代理访问目标全部失败", nobase_finding.title)
        self.assertNotIn("运营商直连异常", nobase_finding.title)

    def test_rule11_tun_mode_domestic_ok_vs_all_fail(self) -> None:
        l1 = _empty_l1()
        l2 = _l2()

        # Pure TUN: international target sits in direct_probes with path=os_default_route_via_tun and group=international
        f_tun_node, _ = analyze_report(
            l1,
            l2,
            None,
            None,
            _l5(
                topology_mode="tun_default_route",
                proxy_used=None,
                direct_probes=[
                    TargetProbeResult(url="https://www.baidu.com", path="os_default_route_via_tun", group="domestic", ok=True, status_code=200),
                    TargetProbeResult(url="https://api.github.com", path="os_default_route_via_tun", group="international", ok=False, error="timeout"),
                ],
                proxy_probes=[],
            ),
        )
        tun_node_finding = _findings_by_id(f_tun_node)["UPSTREAM_NODE_OR_NETWORK_FAULT"][0]
        self.assertEqual(tun_node_finding.severity, "critical")
        self.assertIn("TUN 分流正常，但代理出站节点或上游线路异常", tun_node_finding.title)

        # Pure TUN: custom proxy_targets sit in direct_probes with path=os_default_route_via_tun and group=custom
        f_tun_custom, _ = analyze_report(
            l1,
            l2,
            None,
            None,
            _l5(
                topology_mode="tun_default_route",
                proxy_used=None,
                direct_probes=[
                    TargetProbeResult(url="https://www.baidu.com", path="os_default_route_via_tun", group="domestic", ok=True, status_code=200),
                    TargetProbeResult(url="https://custom.example.org", path="os_default_route_via_tun", group="custom", ok=False, error="timeout"),
                ],
                proxy_probes=[],
            ),
        )
        tun_custom_finding = _findings_by_id(f_tun_custom)["UPSTREAM_NODE_OR_NETWORK_FAULT"][0]
        self.assertEqual(tun_custom_finding.severity, "critical")
        self.assertIn("TUN 分流正常，但代理出站节点或上游线路异常", tun_custom_finding.title)

        # Pure TUN: ALL probes fail -> MUST NOT blame ISP physical outage
        f_tun_all, _ = analyze_report(
            l1,
            l2,
            None,
            None,
            _l5(
                topology_mode="tun_default_route",
                proxy_used=None,
                direct_probes=[
                    TargetProbeResult(url="https://www.baidu.com", path="os_default_route_via_tun", group="domestic", ok=False, error="timeout"),
                    TargetProbeResult(url="https://api.github.com", path="os_default_route_via_tun", group="international", ok=False, error="timeout"),
                ],
                proxy_probes=[],
            ),
        )
        tun_all_finding = _findings_by_id(f_tun_all)["UPSTREAM_NODE_OR_NETWORK_FAULT"][0]
        self.assertEqual(tun_all_finding.severity, "critical")
        self.assertIn("TUN 虚拟网卡接管默认路由后断流", tun_all_finding.title)
        self.assertNotIn("运营商", tun_all_finding.title)

    def test_findings_sorted_by_severity(self) -> None:
        active_loopback = _active_port(7890, address="127.0.0.1")
        l1 = _empty_l1(ports=[active_loopback], active=[active_loopback])
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("127.0.0.1:7890", port=7890)],
                wpad_enabled=True,
                details={"ProxyEnable": 1},
            ),
            LayerEntry(
                layer="wsl2",
                enabled=True,
                endpoints=[],
                details={"config_exists": True, "networkingMode": "nat"},
            ),
        )
        l4 = L4Result(
            hosts_entries=[],
            localhost_ipv6_first=False,
            resolutions=[DnsResolution(domain="github.com", ips=["198.18.0.5"], is_fake_ip=True)],
            fake_ip_detected=True,
            fake_ip_stale=True,
            status="error",
        )
        findings, _ = analyze_report(l1, l2, None, l4, None)
        ranks = {"critical": 0, "warning": 1, "info": 2}
        severities = [ranks[f.severity] for f in findings]
        self.assertEqual(severities, sorted(severities))
        self.assertIn(0, severities)
        self.assertIn(1, severities)
        self.assertIn(2, severities)

    def test_manual_steps_never_reference_nonexistent_diagnose_or_probe_subcommands(self) -> None:
        scenarios = [
            (
                _empty_l1(),
                _l2(
                    LayerEntry(
                        layer="env",
                        enabled=True,
                        endpoints=[
                            _ep(
                                "http://proxy.corp.example:8080",
                                host="proxy.corp.example",
                                port=8080,
                                scope="lan_or_external",
                                source="env:user:HTTP_PROXY",
                            )
                        ],
                    )
                ),
                None,
                None,
                None,
            ),
            (
                _empty_l1(),
                _l2(),
                None,
                None,
                _l5(
                    topology_mode="tun_default_route",
                    proxy_used=None,
                    direct_probes=[
                        TargetProbeResult(url="https://www.baidu.com", path="os_default_route_via_tun", group="domestic", ok=False, error="timeout")
                    ],
                ),
            ),
            (
                _empty_l1(),
                _l2(),
                None,
                None,
                _l5(
                    topology_mode="standard",
                    direct_probes=[
                        TargetProbeResult(url="https://www.baidu.com", path="direct", group="domestic", ok=False, error="timeout")
                    ],
                    proxy_probes=[
                        TargetProbeResult(url="https://api.github.com", path="via_proxy", group="international", ok=False, error="timeout")
                    ],
                ),
            ),
            (
                _empty_l1(),
                _l2(),
                None,
                None,
                _l5(
                    topology_mode="standard",
                    direct_probes=[],
                    proxy_probes=[
                        TargetProbeResult(url="https://api.github.com", path="via_proxy", group="international", ok=False, error="timeout")
                    ],
                ),
            ),
        ]
        all_steps: list[str] = []
        for l1, l2, l3, l4, l5 in scenarios:
            findings, _ = analyze_report(l1, l2, l3, l4, l5)
            for finding in findings:
                all_steps.extend(finding.manual_steps)

        combined = "\n".join(all_steps)
        self.assertIn("proxylens check", combined)
        self.assertIn("proxylens check --proxy <proxy_url> --targets <url>", combined)
        self.assertNotIn("proxylens diagnose", combined)
        self.assertNotIn("proxylens probe ", combined)


class TestRunner(unittest.TestCase):
    def test_select_active_proxy_override_and_protocol_coercion(self) -> None:
        override = select_active_proxy(_empty_l1(), _l2(), proxy_override="http://user:secret@127.0.0.1:8888")
        self.assertIsNotNone(override)
        assert override is not None
        self.assertEqual(override.raw_redacted, "http://***@127.0.0.1:8888")
        self.assertTrue(override.has_credentials)

        socks_only = _active_port(10808, protocols=["socks5"])
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[_ep("127.0.0.1:10808", port=10808, scheme="http", source="wininet")],
                details={"ProxyEnable": 1},
            )
        )
        picked = select_active_proxy(_empty_l1(ports=[socks_only], active=[socks_only]), l2)
        self.assertIsNotNone(picked)
        assert picked is not None
        self.assertEqual(picked.scheme, "socks5")
        self.assertEqual(picked.port, 10808)

    def test_select_active_proxy_coerces_wininet_https_key_to_http_when_l1_is_http(self) -> None:
        http_port = _active_port(7890, protocols=["http"])
        l2 = _l2(
            LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[
                    _ep(
                        "127.0.0.1:7890",
                        port=7890,
                        scheme="https",
                        source="wininet",
                        protocol_key="https",
                    )
                ],
                details={"ProxyEnable": 1, "ProxyServer": "https=127.0.0.1:7890"},
            )
        )
        picked = select_active_proxy(_empty_l1(ports=[http_port], active=[http_port]), l2)
        self.assertIsNotNone(picked)
        assert picked is not None
        self.assertEqual(picked.scheme, "http")
        self.assertEqual(picked.raw_redacted, "http://127.0.0.1:7890")
        self.assertEqual(picked.protocol_key, "https")

    def test_run_layers_fast_never_calls_l3_l5_or_powershell(self) -> None:
        adapter = FakeRunnerAdapter(
            wininet={
                "ProxyEnable": 1,
                "ProxyServer": "127.0.0.1:10809",
                "ProxyOverride": None,
                "AutoConfigURL": None,
                "DefaultConnectionSettings": None,
            },
            command_fn=lambda cmd, _t: CommandResult(
                returncode=0,
                stdout='"mihomo.exe","1234","Console","1","10,000 K"\n' if cmd[0] == "tasklist" else "",
                stderr="",
            ),
        )
        with (
            mock.patch("proxylens.runner.probe_l3", side_effect=AssertionError("L3 must not run")),
            mock.patch("proxylens.runner.probe_l4", side_effect=AssertionError("L4 must not run")),
            mock.patch("proxylens.runner.probe_l5", side_effect=AssertionError("L5 must not run")),
            mock.patch("proxylens.runner.probe_clock_drift", side_effect=AssertionError("clock must not run")),
        ):
            report = run_layers_fast(adapter)

        self.assertEqual(report.mode, "layers_fast")
        self.assertIsNone(report.l3)
        self.assertIsNone(report.l4)
        self.assertIsNone(report.l5)
        self.assertFalse(any("powershell" in cmd[0].lower() for cmd in adapter.calls))
        self.assertIn("ZOMBIE_SYSTEM_PROXY", _findings_by_id(report.findings))

    def test_run_diagnose_full_mode_uses_1_2s_l1_handshake_budget_while_fast_keeps_0_8s(self) -> None:
        adapter = FakeRunnerAdapter()
        with (
            mock.patch("proxylens.runner.probe_l1", return_value=_empty_l1()) as mock_l1,
            mock.patch("proxylens.runner.probe_l3", return_value=L3Result(tun_active=False, tun_owns_default_route=False, has_fake_ip_route=False, tun_adapters=[], vpn_adapters=[], default_routes=[], metric_conflicts=[], status="ok")),
            mock.patch("proxylens.runner.probe_l4", return_value=L4Result(hosts_entries=[], localhost_ipv6_first=False, resolutions=[], fake_ip_detected=False, fake_ip_stale=False, status="ok")),
            mock.patch("proxylens.runner.probe_clock_drift", return_value=ClockDriftResult(drift_seconds=0.1, source="sntp:mock", status="ok")),
            mock.patch("proxylens.runner.probe_l5", return_value=_l5(topology_mode="standard", proxy_used=None)),
        ):
            run_diagnose(adapter=adapter, overall_timeout=8.0)
            full_timeout = mock_l1.call_args.kwargs["handshake_timeout"]
            self.assertGreater(full_timeout, 0.8)
            self.assertLessEqual(full_timeout, 1.2)

        with mock.patch("proxylens.runner.probe_l1", return_value=_empty_l1()) as mock_l1_fast:
            run_layers_fast(adapter)
            self.assertEqual(mock_l1_fast.call_args.kwargs["handshake_timeout"], 0.8)

    def test_run_diagnose_reconciles_fake_ip_with_l3_and_is_bounded(self) -> None:
        def fake_cmd(cmd: Sequence[str], _timeout: float) -> CommandResult:
            if cmd[0].lower() == "powershell":
                return CommandResult(
                    returncode=0,
                    stdout='{"adapters":[{"Name":"Mihomo","InterfaceDescription":"Wintun","Status":"Up","ifIndex":9}],"interfaces":[{"ifIndex":9,"InterfaceAlias":"Mihomo","InterfaceMetric":5}],"routes":[{"DestinationPrefix":"0.0.0.0/0","NextHop":"0.0.0.0","ifIndex":9,"InterfaceAlias":"Mihomo","RouteMetric":0,"InterfaceMetric":5},{"DestinationPrefix":"198.18.0.0/16","NextHop":"0.0.0.0","ifIndex":9,"InterfaceAlias":"Mihomo","RouteMetric":0,"InterfaceMetric":5}]}',
                    stderr="",
                )
            return CommandResult(returncode=0, stdout="", stderr="")

        adapter = FakeRunnerAdapter(
            command_fn=fake_cmd,
            dns_map={"github.com": ["198.18.0.22"], "www.baidu.com": ["198.18.0.10"], "www.cloudflare.com": ["198.18.0.30"]},
        )
        fake_l5 = _l5(
            topology_mode="tun_default_route",
            proxy_used=None,
            direct_probes=[
                TargetProbeResult(url="https://www.baidu.com", path="os_default_route_via_tun", group="domestic", ok=True, status_code=200),
                TargetProbeResult(url="https://api.github.com", path="os_default_route_via_tun", group="international", ok=True, status_code=200),
            ],
        )
        started = time.monotonic()
        with (
            mock.patch("proxylens.runner.probe_clock_drift", return_value=ClockDriftResult(drift_seconds=0.2, source="sntp:mock", status="ok")),
            mock.patch("proxylens.runner.probe_l5", return_value=fake_l5) as mock_l5,
        ):
            report = run_diagnose(adapter=adapter, overall_timeout=3.0)
        elapsed = time.monotonic() - started

        self.assertLessEqual(elapsed, 3.0)
        self.assertEqual(report.mode, "full")
        assert report.l3 is not None and report.l4 is not None and report.l5 is not None
        self.assertTrue(report.l3.tun_active)
        self.assertTrue(report.l4.fake_ip_detected)
        self.assertFalse(report.l4.fake_ip_stale)
        self.assertEqual(report.l4.status, "info")
        self.assertNotIn("FAKE_IP_STALE_CACHE", _findings_by_id(report.findings))
        self.assertTrue(mock_l5.call_args.kwargs["tun_owns_default_route"])

    def test_run_diagnose_survives_slow_l3_inside_overall_timeout(self) -> None:
        def slow_cmd(cmd: Sequence[str], _timeout: float) -> CommandResult:
            if cmd[0].lower() == "powershell":
                time.sleep(2.0)
                return CommandResult(returncode=1, stdout="", stderr="late")
            return CommandResult(returncode=0, stdout="", stderr="")

        adapter = FakeRunnerAdapter(
            command_fn=slow_cmd,
            dns_map={"github.com": ["198.18.0.22"]},
        )
        started = time.monotonic()
        with (
            mock.patch("proxylens.runner.probe_clock_drift", return_value=ClockDriftResult(drift_seconds=1.0, source="sntp:mock", status="ok")),
            mock.patch(
                "proxylens.runner.probe_l5",
                return_value=_l5(topology_mode="standard", proxy_used=None),
            ),
        ):
            report = run_diagnose(adapter=adapter, overall_timeout=1.5)
        elapsed = time.monotonic() - started

        self.assertLess(elapsed, 1.9)
        assert report.l3 is not None and report.l4 is not None
        self.assertNotEqual(report.l3.status, "ok")
        self.assertTrue(report.l4.fake_ip_detected)
        self.assertFalse(report.l4.fake_ip_stale)
        self.assertEqual(report.l4.status, "warn")
        self.assertIn("L3 探测未完成，无法确认 Fake-IP 是否滞留", report.l4.note)
        self.assertNotIn("FAKE_IP_STALE_CACHE", _findings_by_id(report.findings))
        self.assertNotIn("flush_dns", _fixes_by_id(report.fix_actions))

    def test_run_diagnose_completed_l3_warn_with_metric_conflicts_still_flags_stale_fake_ip(self) -> None:
        adapter = FakeRunnerAdapter(dns_map={"github.com": ["198.18.0.22"]})
        completed_warn_l3 = L3Result(
            tun_active=False,
            tun_owns_default_route=False,
            has_fake_ip_route=False,
            tun_adapters=[],
            vpn_adapters=[
                AdapterInfo(name="Tailscale", description="Wintun", status="Up", if_index=12, category="vpn"),
                AdapterInfo(name="WireGuard", description="WireGuard Tunnel", status="Up", if_index=15, category="vpn"),
            ],
            default_routes=[],
            metric_conflicts=["多个启用中的 TUN/VPN 网卡竞争 0.0.0.0/0 默认路由：Tailscale、WireGuard。"],
            status="warn",
            note="detected 1 routing/adapter conflict(s)",
        )
        with (
            mock.patch("proxylens.runner.probe_l3", return_value=completed_warn_l3),
            mock.patch("proxylens.runner.probe_clock_drift", return_value=ClockDriftResult(drift_seconds=0.2, source="sntp:mock", status="ok")),
            mock.patch("proxylens.runner.probe_l5", return_value=_l5(topology_mode="standard", proxy_used=None)),
        ):
            report = run_diagnose(adapter=adapter, overall_timeout=3.0)

        assert report.l3 is not None and report.l4 is not None
        self.assertEqual(report.l3.status, "warn")
        self.assertFalse(report.l3.tun_active)
        self.assertTrue(report.l4.fake_ip_detected)
        self.assertTrue(report.l4.fake_ip_stale)
        self.assertEqual(report.l4.status, "error")
        self.assertIn("FAKE_IP_STALE_CACHE", _findings_by_id(report.findings))
        self.assertTrue(_fixes_by_id(report.fix_actions)["flush_dns"].safe_auto)

    def test_run_probe_url_sanitizes_credentials(self) -> None:
        adapter = FakeRunnerAdapter()
        fake_direct = TargetProbeResult(
            url="https://user:pass@example.com/test",
            path="direct",
            group="custom",
            ok=True,
            status_code=200,
        )
        fake_proxy = TargetProbeResult(
            url="https://user:pass@example.com/test",
            path="via_proxy",
            group="custom",
            ok=True,
            status_code=200,
            proxy_used="http://***@127.0.0.1:8888",
        )
        with (
            mock.patch("proxylens.runner.probe_url_direct", return_value=fake_direct),
            mock.patch("proxylens.runner.probe_url_via_proxy", return_value=fake_proxy),
        ):
            res = run_probe_url(
                "https://user:pass@example.com/test",
                adapter=adapter,
                proxy_override="http://alice:hunter2@127.0.0.1:8888",
                timeout=1.0,
            )

        serialized = str(res)
        self.assertNotIn("hunter2", serialized)
        self.assertNotIn("user:pass", serialized)
        self.assertEqual(res["proxy_used"], "http://***@127.0.0.1:8888")
        self.assertEqual(res["url"], "https://***@example.com/test")
        self.assertTrue(res["direct"]["ok"])
        self.assertTrue(res["via_proxy"]["ok"])


if __name__ == "__main__":
    unittest.main()
