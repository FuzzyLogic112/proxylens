from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import asdict
import json
import os
import socket
import struct
import threading
import time
import unittest
from unittest import mock
from typing import Any

from proxylens.models import ClockDriftResult, ProxyEndpoint, TargetProbeResult
from proxylens.probes.l3_tun_routing import probe_l3
from proxylens.probes.l4_dns_hosts import is_fake_ip, parse_hosts_file, probe_l4
from proxylens.probes.l5_clock_connect import (
    DEFAULT_DIRECT_TARGETS,
    DEFAULT_NTP_SERVERS,
    DEFAULT_PROXY_TARGETS,
    parse_sntp_response,
    probe_clock_drift,
    probe_l5,
    probe_url_direct,
    probe_url_via_proxy,
)
from proxylens.sysadapter import CommandResult, SystemAdapter

_NTP_EPOCH_OFFSET = 2208988800


class FakeAdapter(SystemAdapter):
    """In-memory SystemAdapter for hermetic L3/L4 unit tests."""

    def __init__(
        self,
        *,
        platform: str = "win32",
        command_fn: Callable[[Sequence[str], float], CommandResult] | None = None,
        files: dict[str, str] | None = None,
        dns_map: dict[str, list[str] | Exception] | None = None,
        dns_delay: float = 0.0,
    ) -> None:
        self._platform = platform
        self._command_fn = command_fn
        self.files = files or {}
        self.dns_map = dns_map or {}
        self.dns_delay = dns_delay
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
        return CommandResult(returncode=1, stdout="", stderr="no mock configured")

    def read_wininet_settings(self) -> dict[str, Any]:
        return {}

    def write_wininet_settings(self, values: dict[str, Any]) -> None:
        raise AssertionError("read-only probe must not write wininet")

    def read_env_vars(self) -> dict[str, dict[str, str]]:
        return {"process": {}, "user": {}, "system": {}}

    def write_user_env_var(self, name: str, value: str | None) -> None:
        raise AssertionError("read-only probe must not write env vars")

    def read_file_text(self, path: str) -> str | None:
        return self.files.get(path)

    def broadcast_proxy_refresh(self) -> None:
        raise AssertionError("read-only probe must not broadcast refresh")

    def resolve_host(self, hostname: str) -> list[str]:
        if self.dns_delay > 0:
            time.sleep(self.dns_delay)
        entry = self.dns_map.get(hostname)
        if isinstance(entry, Exception):
            raise entry
        if entry is None:
            return []
        return list(entry)

    def hostname(self) -> str:
        return "TEST-HOST"


class _LoopbackMockServer:
    """Ephemeral 127.0.0.1 TCP server with deterministic shutdown and cleanup."""

    def __init__(self, handler: Callable[[socket.socket, threading.Event], None]) -> None:
        self._handler = handler
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.05)
        self.port = int(self._sock.getsockname()[1])
        self._workers: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._accept_thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> _LoopbackMockServer:
        self._accept_thread.start()
        return self

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            worker = threading.Thread(target=self._run_conn, args=(conn,), daemon=True)
            with self._lock:
                self._workers.append(worker)
            worker.start()

    def _run_conn(self, conn: socket.socket) -> None:
        try:
            self._handler(conn, self._stop)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2.0)
        with self._lock:
            workers = list(self._workers)
        for worker in workers:
            worker.join(timeout=2.0)


def _recv_exact(conn: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = conn.recv(count - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _build_sntp_packet(server_ts: float) -> bytes:
    whole = int(server_ts) + _NTP_EPOCH_OFFSET
    frac = int((server_ts - int(server_ts)) * (1 << 32))
    packet = bytearray(48)
    packet[0] = 0x1C
    struct.pack_into("!II", packet, 40, whole, frac)
    return bytes(packet)


class TestProbesL3L5(unittest.TestCase):
    def test_l3_parses_combined_powershell_json_and_detects_tun_tailscale_conflict(self) -> None:
        payload = {
            "adapters": [
                {
                    "Name": "Mihomo",
                    "InterfaceDescription": "Meta Tunnel",
                    "Status": "Up",
                    "ifIndex": 42,
                },
                {
                    "Name": "Tailscale",
                    "InterfaceDescription": "Wintun Userspace Tunnel",
                    "Status": "Up",
                    "ifIndex": 55,
                },
                {
                    "Name": "Wi-Fi",
                    "InterfaceDescription": "Intel(R) Wi-Fi 6 AX201",
                    "Status": "Up",
                    "ifIndex": 12,
                },
                {
                    "Name": "OpenVPN",
                    "InterfaceDescription": "TAP-Windows Adapter V9",
                    "Status": "Disconnected",
                    "ifIndex": 60,
                },
            ],
            "interfaces": [
                {"ifIndex": 42, "InterfaceAlias": "Mihomo", "InterfaceMetric": 0},
                {"ifIndex": 55, "InterfaceAlias": "Tailscale", "InterfaceMetric": 5},
                {"ifIndex": 12, "InterfaceAlias": "Wi-Fi", "InterfaceMetric": 25},
                {"ifIndex": 60, "InterfaceAlias": "OpenVPN", "InterfaceMetric": 10},
            ],
            "routes": [
                {
                    "DestinationPrefix": "0.0.0.0/0",
                    "NextHop": "192.168.1.1",
                    "ifIndex": 12,
                    "InterfaceAlias": "Wi-Fi",
                    "RouteMetric": 0,
                    "InterfaceMetric": 25,
                },
                {
                    "DestinationPrefix": "0.0.0.0/0",
                    "NextHop": "198.18.0.1",
                    "ifIndex": 42,
                    "InterfaceAlias": "Mihomo",
                    "RouteMetric": 0,
                    "InterfaceMetric": 0,
                },
                {
                    "DestinationPrefix": "0.0.0.0/0",
                    "NextHop": "100.64.0.1",
                    "ifIndex": 55,
                    "InterfaceAlias": "Tailscale",
                    "RouteMetric": 0,
                    "InterfaceMetric": 5,
                },
                {
                    "DestinationPrefix": "198.18.0.0/15",
                    "NextHop": "0.0.0.0",
                    "ifIndex": 42,
                    "InterfaceAlias": "Mihomo",
                    "RouteMetric": 0,
                    "InterfaceMetric": 0,
                },
            ],
        }
        adapter = FakeAdapter(
            command_fn=lambda cmd, timeout: CommandResult(0, json.dumps(payload), "")
        )

        res = probe_l3(adapter, timeout=3.0)
        self.assertEqual(len(adapter.calls), 1)
        self.assertEqual(adapter.calls[0][:4], ["powershell", "-NoProfile", "-NonInteractive", "-Command"])

        self.assertTrue(res.tun_active)
        self.assertTrue(res.tun_owns_default_route)
        self.assertTrue(res.has_fake_ip_route)
        self.assertEqual([a.name for a in res.tun_adapters], ["Mihomo"])
        self.assertEqual([a.category for a in res.tun_adapters], ["tun"])
        self.assertEqual(res.tun_adapters[0].metric, 0)
        # Tailscale using Wintun driver must still be classified as vpn, not tun.
        self.assertEqual([a.name for a in res.vpn_adapters], ["Tailscale", "OpenVPN"])
        self.assertEqual([a.category for a in res.vpn_adapters], ["vpn", "vpn"])

        self.assertEqual(
            [(r.interface_alias, r.effective_metric) for r in res.default_routes],
            [("Mihomo", 0), ("Tailscale", 5), ("Wi-Fi", 25)],
        )
        self.assertEqual(res.status, "warn")
        joined_conflicts = " ".join(res.metric_conflicts)
        self.assertIn("Mihomo", joined_conflicts)
        self.assertIn("Tailscale", joined_conflicts)
        self.assertGreaterEqual(len(res.metric_conflicts), 2)

    def test_l3_single_object_json_graceful_errors_and_non_windows_skip(self) -> None:
        # PowerShell ConvertTo-Json emits a single object instead of array when only 1 item matches.
        single_payload = {
            "adapters": {
                "Name": "sing-tun",
                "InterfaceDescription": "sing-tun Tunnel",
                "Status": "Up",
                "ifIndex": 77,
            },
            "interfaces": {"ifIndex": 77, "InterfaceAlias": "sing-tun", "InterfaceMetric": 1},
            "routes": {
                "DestinationPrefix": "198.18.0.0/16",
                "NextHop": "0.0.0.0",
                "ifIndex": 77,
                "InterfaceAlias": "sing-tun",
                "RouteMetric": 0,
            },
        }
        res_single = probe_l3(
            FakeAdapter(command_fn=lambda cmd, timeout: CommandResult(0, json.dumps(single_payload), ""))
        )
        self.assertTrue(res_single.tun_active)
        self.assertFalse(res_single.tun_owns_default_route)
        self.assertTrue(res_single.has_fake_ip_route)
        self.assertEqual(res_single.tun_adapters[0].metric, 1)
        self.assertEqual(res_single.status, "ok")

        # Equal lowest metric between TUN and physical Wi-Fi should flag a metric conflict.
        tie_payload = {
            "adapters": [
                {"Name": "FlClash", "InterfaceDescription": "FlClash Tunnel", "Status": "Up", "ifIndex": 9},
                {"Name": "Ethernet", "InterfaceDescription": "Realtek PCIe GbE", "Status": "Up", "ifIndex": 3},
            ],
            "interfaces": [
                {"ifIndex": 9, "InterfaceAlias": "FlClash", "InterfaceMetric": 25},
                {"ifIndex": 3, "InterfaceAlias": "Ethernet", "InterfaceMetric": 25},
            ],
            "routes": [
                {"DestinationPrefix": "0.0.0.0/0", "NextHop": "192.168.1.1", "ifIndex": 3, "InterfaceAlias": "Ethernet", "RouteMetric": 0, "InterfaceMetric": 25},
                {"DestinationPrefix": "0.0.0.0/0", "NextHop": "198.18.0.1", "ifIndex": 9, "InterfaceAlias": "FlClash", "RouteMetric": 0, "InterfaceMetric": 25},
                {"DestinationPrefix": "198.20.0.0/16", "NextHop": "0.0.0.0", "ifIndex": 3, "InterfaceAlias": "Ethernet", "RouteMetric": 0, "InterfaceMetric": 25},
            ],
        }
        res_tie = probe_l3(
            FakeAdapter(command_fn=lambda cmd, timeout: CommandResult(0, json.dumps(tie_payload), ""))
        )
        self.assertFalse(res_tie.has_fake_ip_route)
        self.assertEqual(res_tie.status, "warn")
        self.assertTrue(any("25" in msg for msg in res_tie.metric_conflicts))

        res_non_win = probe_l3(FakeAdapter(platform="linux"))
        self.assertEqual(res_non_win.status, "skipped")
        self.assertFalse(res_non_win.tun_active)

        res_timeout = probe_l3(
            FakeAdapter(command_fn=lambda cmd, timeout: CommandResult(-1, "", "", timed_out=True))
        )
        self.assertEqual(res_timeout.status, "warn")
        self.assertIn("timed out", res_timeout.note.lower())

        res_bad_json = probe_l3(
            FakeAdapter(command_fn=lambda cmd, timeout: CommandResult(0, "{broken", ""))
        )
        self.assertEqual(res_bad_json.status, "warn")
        self.assertTrue(res_bad_json.note)

    def test_l4_detects_fake_ip_stale_when_tun_inactive_and_hosts_localhost_ipv6(self) -> None:
        self.assertTrue(is_fake_ip("198.18.0.1"))
        self.assertTrue(is_fake_ip("198.19.255.254"))
        self.assertFalse(is_fake_ip("198.17.255.255"))
        self.assertFalse(is_fake_ip("198.20.0.0"))
        self.assertFalse(is_fake_ip("2001:db8::1"))
        self.assertFalse(is_fake_ip("not-an-ip"))

        hosts_v6_first = (
            "# Windows hosts file\n"
            "\n"
            "  ::1   localhost   ip6-localhost  # inline comment\n"
            "127.0.0.1 localhost\n"
            "10.0.0.5 internal.corp\n"
        )
        entries, ipv6_first = parse_hosts_file(hosts_v6_first)
        self.assertTrue(ipv6_first)
        self.assertEqual(
            entries,
            [
                {"ip": "::1", "host": "localhost"},
                {"ip": "::1", "host": "ip6-localhost"},
                {"ip": "127.0.0.1", "host": "localhost"},
                {"ip": "10.0.0.5", "host": "internal.corp"},
            ],
        )

        _, ipv6_only = parse_hosts_file("::1 localhost\n")
        self.assertTrue(ipv6_only)

        _, ipv4_first = parse_hosts_file("127.0.0.1 localhost\n::1 localhost\n")
        self.assertFalse(ipv4_first)

        _, no_localhost = parse_hosts_file("127.0.0.1 example.local\n")
        self.assertFalse(no_localhost)

        hosts_path = r"C:\Windows\System32\drivers\etc\hosts"
        adapter = FakeAdapter(
            files={hosts_path: hosts_v6_first},
            dns_map={
                "www.baidu.com": ["110.242.68.66"],
                "github.com": ["198.18.0.42"],
                "www.cloudflare.com": socket.gaierror("resolution failed"),
            },
        )
        res_stale = probe_l4(adapter, tun_active=False, timeout=1.0)
        self.assertTrue(res_stale.localhost_ipv6_first)
        self.assertTrue(res_stale.fake_ip_detected)
        self.assertTrue(res_stale.fake_ip_stale)
        self.assertEqual(res_stale.status, "error")
        by_domain = {r.domain: r for r in res_stale.resolutions}
        self.assertEqual(
            [r.domain for r in res_stale.resolutions],
            ["www.baidu.com", "github.com", "www.cloudflare.com"],
        )
        self.assertFalse(by_domain["www.baidu.com"].is_fake_ip)
        self.assertTrue(by_domain["github.com"].is_fake_ip)
        self.assertIsNotNone(by_domain["www.cloudflare.com"].error)

        res_active = probe_l4(adapter, tun_active=True, timeout=1.0)
        self.assertTrue(res_active.fake_ip_detected)
        self.assertFalse(res_active.fake_ip_stale)
        self.assertEqual(res_active.status, "warn")

        # Slow DNS resolution must not exceed timeout bound.
        release = threading.Event()

        class SlowDnsAdapter(FakeAdapter):
            def resolve_host(self, hostname: str) -> list[str]:
                release.wait(timeout=2.0)
                return ["1.1.1.1"]

        self.addCleanup(release.set)
        start = time.monotonic()
        res_timeout = probe_l4(SlowDnsAdapter(), tun_active=False, domains=("slow.example",), timeout=0.15)
        elapsed = time.monotonic() - start
        self.assertLessEqual(elapsed, 0.5)
        self.assertEqual(res_timeout.resolutions[0].error, "timeout")

    def test_l5_sntp_drift_thresholds_and_http_date_fallback(self) -> None:
        self.assertEqual(
            DEFAULT_DIRECT_TARGETS,
            ("https://connect.rom.miui.com/generate_204", "https://www.baidu.com"),
        )
        self.assertEqual(
            DEFAULT_PROXY_TARGETS,
            ("https://www.gstatic.com/generate_204", "https://api.github.com"),
        )
        self.assertEqual(
            DEFAULT_NTP_SERVERS,
            ("ntp.aliyun.com", "ntp.tencent.com", "time.windows.com"),
        )

        server_ts = 1_700_000_000.5
        pkt = _build_sntp_packet(server_ts)
        self.assertAlmostEqual(parse_sntp_response(pkt, server_ts + 42.0), 42.0, places=3)
        self.assertAlmostEqual(parse_sntp_response(pkt, server_ts - 15.0), -15.0, places=3)
        with self.assertRaises(ValueError):
            parse_sntp_response(b"\x00" * 12, server_ts)
        with self.assertRaises(ValueError):
            parse_sntp_response(b"\x00" * 48, server_ts)

        ok_res = probe_clock_drift(
            timeout=1.0,
            sntp_fn=lambda server, timeout: 60.0 if server == DEFAULT_NTP_SERVERS[0] else None,
            http_date_fn=lambda url, timeout: (_ for _ in ()).throw(AssertionError("should not fallback")),
        )
        self.assertEqual(ok_res.status, "ok")
        self.assertEqual(ok_res.drift_seconds, 60.0)
        self.assertTrue(ok_res.source.startswith("sntp:"))

        warn_res = probe_clock_drift(
            timeout=1.0,
            sntp_fn=lambda server, timeout: -75.0,
        )
        self.assertEqual(warn_res.status, "warn")
        self.assertEqual(warn_res.drift_seconds, -75.0)

        err_res = probe_clock_drift(
            timeout=1.0,
            sntp_fn=lambda server, timeout: 95.0,
        )
        self.assertEqual(err_res.status, "error")
        self.assertEqual(err_res.drift_seconds, 95.0)

        def fail_sntp(server: str, timeout: float) -> float:
            raise TimeoutError("udp blocked")

        fallback_res = probe_clock_drift(
            timeout=1.0,
            sntp_fn=fail_sntp,
            http_date_fn=lambda url, timeout: 91.5 if url == DEFAULT_DIRECT_TARGETS[0] else None,
        )
        self.assertEqual(fallback_res.status, "error")
        self.assertEqual(fallback_res.drift_seconds, 91.5)
        self.assertTrue(fallback_res.source.startswith("http_date:"))

        unavail_res = probe_clock_drift(
            timeout=1.0,
            sntp_fn=fail_sntp,
            http_date_fn=lambda url, timeout: None,
        )
        self.assertIsNone(unavail_res.drift_seconds)
        self.assertEqual(unavail_res.status, "warn")
        self.assertEqual(unavail_res.source, "unavailable")

        no_fallback_res = probe_clock_drift(
            timeout=1.0,
            sntp_fn=fail_sntp,
            http_date_fn=lambda url, timeout: (_ for _ in ()).throw(
                AssertionError("http_date_fn must not run when allow_http_fallback=False")
            ),
            allow_http_fallback=False,
        )
        self.assertIsNone(no_fallback_res.drift_seconds)
        self.assertEqual(no_fallback_res.status, "warn")
        self.assertEqual(no_fallback_res.source, "unavailable")
        self.assertIn("no_direct_baseline", no_fallback_res.note)

    def test_l5_socks5_atyp03_and_http_connect_proxy_probe_against_local_mock(self) -> None:
        observed_socks: dict[str, Any] = {}

        def socks5_handler(conn: socket.socket, stop: threading.Event) -> None:
            conn.settimeout(0.5)
            greeting = _recv_exact(conn, 3)
            observed_socks["greeting"] = greeting
            if greeting != b"\x05\x01\x00":
                return
            conn.sendall(b"\x05\x00")
            header = _recv_exact(conn, 4)
            observed_socks["req_header"] = header
            if len(header) != 4 or header[3] != 0x03:
                return
            host_len = _recv_exact(conn, 1)[0]
            host_bytes = _recv_exact(conn, host_len)
            port = struct.unpack("!H", _recv_exact(conn, 2))[0]
            observed_socks["host"] = host_bytes.decode("ascii")
            observed_socks["port"] = port
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            req = conn.recv(1024)
            observed_socks["inner_req"] = req
            conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")

        socks5_auth_handler_seen = threading.Event()

        def socks5_auth_handler(conn: socket.socket, stop: threading.Event) -> None:
            conn.settimeout(0.5)
            _recv_exact(conn, 3)
            socks5_auth_handler_seen.set()
            conn.sendall(b"\x05\x02")

        observed_http_proxy: dict[str, Any] = {}

        def http_proxy_handler(conn: socket.socket, stop: threading.Event) -> None:
            conn.settimeout(0.5)
            data = conn.recv(2048)
            observed_http_proxy.setdefault("requests", []).append(data)
            if data.startswith(b"CONNECT "):
                # Respond 407 for CONNECT to verify header draining & 407 handling without external TLS.
                if b"auth-target.invalid:443" in data:
                    conn.sendall(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                        b"Proxy-Authenticate: Basic realm=\"test\"\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                else:
                    # Simulate proxy returning 200 Connection Established with extra header, then closing before TLS.
                    conn.sendall(
                        b"HTTP/1.1 200 Connection Established\r\n"
                        b"Proxy-Agent: MockProxy/1.0\r\n\r\n"
                    )
                    # Wait briefly to observe TLS ClientHello bytes from wrap_socket.
                    observed_http_proxy["client_hello"] = conn.recv(64)
            elif data.startswith(b"GET http://"):
                conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")

        def trickle_tarpit_handler(conn: socket.socket, stop: threading.Event) -> None:
            # Drip one byte periodically to verify monotonic deadline bounds the read loop.
            deadline = time.monotonic() + 1.5
            while not stop.is_set() and time.monotonic() < deadline:
                try:
                    conn.sendall(b"X")
                except OSError:
                    break
                stop.wait(timeout=0.06)

        def direct_http_handler(conn: socket.socket, stop: threading.Event) -> None:
            conn.settimeout(0.5)
            conn.recv(1024)
            conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")

        socks_srv = _LoopbackMockServer(socks5_handler).start()
        self.addCleanup(socks_srv.close)
        socks_auth_srv = _LoopbackMockServer(socks5_auth_handler).start()
        self.addCleanup(socks_auth_srv.close)
        http_proxy_srv = _LoopbackMockServer(http_proxy_handler).start()
        self.addCleanup(http_proxy_srv.close)
        tarpit_srv = _LoopbackMockServer(trickle_tarpit_handler).start()
        self.addCleanup(tarpit_srv.close)
        direct_srv = _LoopbackMockServer(direct_http_handler).start()
        self.addCleanup(direct_srv.close)

        socks_ep = ProxyEndpoint(
            raw_redacted=f"socks5://127.0.0.1:{socks_srv.port}",
            scheme="socks5",
            host="127.0.0.1",
            port=socks_srv.port,
            scope="loopback",
            has_credentials=False,
            source="l1",
        )
        res_socks = probe_url_via_proxy(
            "http://nonexistent.invalid:8080/generate_204",
            socks_ep,
            timeout=1.0,
        )
        self.assertTrue(res_socks.ok)
        self.assertEqual(res_socks.status_code, 204)
        self.assertEqual(res_socks.path, "via_proxy")
        self.assertEqual(res_socks.proxy_used, socks_ep.raw_redacted)
        self.assertEqual(observed_socks["greeting"], b"\x05\x01\x00")
        self.assertEqual(observed_socks["req_header"], b"\x05\x01\x00\x03")
        self.assertEqual(observed_socks["host"], "nonexistent.invalid")
        self.assertEqual(observed_socks["port"], 8080)
        self.assertIn(b"GET /generate_204 HTTP/1.1\r\n", observed_socks["inner_req"])

        # SOCKS5 requiring auth with redacted credentials must report auth failure without leaking creds.
        socks_auth_ep = ProxyEndpoint(
            raw_redacted=f"socks5://***@127.0.0.1:{socks_auth_srv.port}",
            scheme="socks5",
            host="127.0.0.1",
            port=socks_auth_srv.port,
            scope="loopback",
            has_credentials=True,
            source="env",
        )
        res_socks_auth = probe_url_via_proxy("http://example.invalid/", socks_auth_ep, timeout=1.0)
        self.assertFalse(res_socks_auth.ok)
        self.assertTrue(socks5_auth_handler_seen.is_set())
        self.assertEqual(res_socks_auth.proxy_used, socks_auth_ep.raw_redacted)
        self.assertIn("auth", (res_socks_auth.error or "").lower())

        # HTTP proxy: plain HTTP absolute-form GET.
        http_ep = ProxyEndpoint(
            raw_redacted=f"http://127.0.0.1:{http_proxy_srv.port}",
            scheme="http",
            host="127.0.0.1",
            port=http_proxy_srv.port,
            scope="loopback",
            has_credentials=False,
            source="wininet",
        )
        res_http = probe_url_via_proxy("http://plain.invalid/generate_204", http_ep, timeout=1.0)
        self.assertTrue(res_http.ok)
        self.assertEqual(res_http.status_code, 204)
        self.assertTrue(observed_http_proxy["requests"][0].startswith(b"GET http://plain.invalid/generate_204 HTTP/1.1\r\n"))

        # HTTP proxy: CONNECT tunnel returning 407 for credential-bearing endpoint.
        http_cred_ep = ProxyEndpoint(
            raw_redacted=f"http://***@127.0.0.1:{http_proxy_srv.port}",
            scheme="http",
            host="127.0.0.1",
            port=http_proxy_srv.port,
            scope="loopback",
            has_credentials=True,
            source="env",
        )
        res_407 = probe_url_via_proxy("https://auth-target.invalid/test", http_cred_ep, timeout=1.0)
        self.assertFalse(res_407.ok)
        self.assertEqual(res_407.status_code, 407)
        self.assertIn("407", res_407.error or "")
        self.assertEqual(res_407.proxy_used, http_cred_ep.raw_redacted)

        # HTTP proxy: CONNECT tunnel establishes 200 and starts TLS ClientHello (byte 0x16).
        res_connect = probe_url_via_proxy("https://tls-target.invalid/generate_204", http_ep, timeout=1.0)
        self.assertFalse(res_connect.ok)
        self.assertTrue(
            any(req.startswith(b"CONNECT tls-target.invalid:443 HTTP/1.1\r\n") for req in observed_http_proxy["requests"])
        )
        self.assertTrue(observed_http_proxy.get("client_hello", b"").startswith(b"\x16"))

        # Trickle tarpit must abort within bounded monotonic deadline.
        tarpit_ep = ProxyEndpoint(
            raw_redacted=f"http://127.0.0.1:{tarpit_srv.port}",
            scheme="http",
            host="127.0.0.1",
            port=tarpit_srv.port,
            scope="loopback",
            has_credentials=False,
            source="l1",
        )
        start = time.monotonic()
        res_tarpit = probe_url_via_proxy("http://slow.invalid/", tarpit_ep, timeout=0.25)
        elapsed = time.monotonic() - start
        self.assertFalse(res_tarpit.ok)
        self.assertLessEqual(elapsed, 0.7)

        # Direct probe bypasses HTTP_PROXY/HTTPS_PROXY environment variables.
        with mock.patch.dict(os.environ, {"HTTP_PROXY": f"http://127.0.0.1:{tarpit_srv.port}"}, clear=False):
            res_direct = probe_url_direct(f"http://127.0.0.1:{direct_srv.port}/generate_204", timeout=1.0)
        self.assertTrue(res_direct.ok)
        self.assertEqual(res_direct.status_code, 204)
        self.assertEqual(res_direct.path, "direct")

    def test_l5_tun_aware_topology_labels_os_route_and_honors_no_direct_baseline(self) -> None:
        recorded_direct: list[tuple[str, bool, str]] = []
        recorded_proxy: list[tuple[str, str, str]] = []

        def fake_clock(timeout: float) -> ClockDriftResult:
            return ClockDriftResult(drift_seconds=2.5, source="sntp:mock", status="ok")

        def fake_direct(
            url: str,
            timeout: float = 3.5,
            via_tun_label: bool = False,
            group: str = "domestic",
        ) -> TargetProbeResult:
            recorded_direct.append((url, via_tun_label, group))
            return TargetProbeResult(
                url=url,
                path="os_default_route_via_tun" if via_tun_label else "direct",
                group=group,  # type: ignore[arg-type]
                ok=True,
                status_code=204,
            )

        def fake_proxy(
            url: str,
            proxy_endpoint: ProxyEndpoint,
            timeout: float = 3.5,
            group: str = "international",
        ) -> TargetProbeResult:
            recorded_proxy.append((url, proxy_endpoint.raw_redacted, group))
            return TargetProbeResult(
                url=url,
                path="via_proxy",
                group=group,  # type: ignore[arg-type]
                ok=True,
                status_code=204,
                proxy_used=proxy_endpoint.raw_redacted,
            )

        # Pure TUN mode (no active local proxy): both domestic and international use os_default_route_via_tun.
        res_pure_tun = probe_l5(
            active_proxy=None,
            tun_owns_default_route=True,
            clock_fn=fake_clock,
            direct_probe_fn=fake_direct,
            proxy_probe_fn=fake_proxy,
        )
        self.assertEqual(res_pure_tun.topology_mode, "tun_default_route")
        self.assertIsNone(res_pure_tun.proxy_used)
        self.assertEqual(res_pure_tun.proxy_probes, [])
        self.assertEqual(len(res_pure_tun.direct_probes), len(DEFAULT_DIRECT_TARGETS) + len(DEFAULT_PROXY_TARGETS))
        self.assertTrue(all(p.path == "os_default_route_via_tun" for p in res_pure_tun.direct_probes))
        self.assertEqual(
            [p.group for p in res_pure_tun.direct_probes],
            ["domestic", "domestic", "international", "international"],
        )
        self.assertEqual(res_pure_tun.status, "ok")

        # no_direct_baseline=True with active proxy skips domestic direct targets completely.
        recorded_direct.clear()
        recorded_proxy.clear()
        ep = ProxyEndpoint(
            raw_redacted="http://127.0.0.1:7890",
            scheme="http",
            host="127.0.0.1",
            port=7890,
            scope="loopback",
            has_credentials=False,
            source="wininet",
        )
        res_no_base = probe_l5(
            active_proxy=ep,
            tun_owns_default_route=True,
            proxy_targets=["https://custom.example/"],
            no_direct_baseline=True,
            clock_fn=fake_clock,
            direct_probe_fn=fake_direct,
            proxy_probe_fn=fake_proxy,
        )
        self.assertEqual(res_no_base.topology_mode, "tun_default_route")
        self.assertEqual(res_no_base.proxy_used, "http://127.0.0.1:7890")
        self.assertEqual(recorded_direct, [])
        self.assertEqual(res_no_base.direct_probes, [])
        self.assertEqual(recorded_proxy, [("https://custom.example/", "http://127.0.0.1:7890", "custom")])
        self.assertEqual(res_no_base.proxy_probes[0].path, "via_proxy")
        self.assertEqual(res_no_base.proxy_probes[0].group, "custom")

        # Standard mode with active proxy uses path="direct" for baseline and path="via_proxy" for proxy targets.
        recorded_direct.clear()
        recorded_proxy.clear()
        res_std = probe_l5(
            active_proxy=ep,
            tun_owns_default_route=False,
            clock_fn=fake_clock,
            direct_probe_fn=fake_direct,
            proxy_probe_fn=fake_proxy,
        )
        self.assertEqual(res_std.topology_mode, "standard")
        self.assertTrue(all(p.path == "direct" for p in res_std.direct_probes))
        self.assertTrue(all(p.path == "via_proxy" for p in res_std.proxy_probes))
        self.assertIsInstance(asdict(res_std), dict)

    def test_l5_no_direct_baseline_skips_http_date_fallback_on_sntp_failure(self) -> None:
        ep = ProxyEndpoint(
            raw_redacted="http://127.0.0.1:7890",
            scheme="http",
            host="127.0.0.1",
            port=7890,
            scope="loopback",
            has_credentials=False,
            source="wininet",
        )
        with (
            mock.patch(
                "proxylens.probes.l5_clock_connect._query_sntp",
                side_effect=TimeoutError("udp blocked"),
            ) as mocked_sntp,
            mock.patch(
                "proxylens.probes.l5_clock_connect._query_http_date",
                side_effect=AssertionError("must not contact default domestic URLs"),
            ) as mocked_http_date,
        ):
            res = probe_l5(
                active_proxy=ep,
                tun_owns_default_route=False,
                proxy_targets=["https://custom.example/"],
                no_direct_baseline=True,
                timeout=1.0,
                direct_probe_fn=lambda *args, **kwargs: (_ for _ in ()).throw(
                    AssertionError("direct_probe_fn must not be called")
                ),
                proxy_probe_fn=lambda url, proxy_endpoint, timeout=3.5, group="international": TargetProbeResult(
                    url=url,
                    path="via_proxy",
                    group=group,  # type: ignore[arg-type]
                    ok=True,
                    status_code=204,
                    proxy_used=proxy_endpoint.raw_redacted,
                ),
            )
        self.assertGreaterEqual(mocked_sntp.call_count, 1)
        mocked_http_date.assert_not_called()
        self.assertEqual(res.direct_probes, [])
        self.assertIsNone(res.clock.drift_seconds)
        self.assertEqual(res.clock.status, "warn")
        self.assertEqual(res.clock.source, "unavailable")
        self.assertIn("no_direct_baseline", res.clock.note)

    def test_l5_rejects_tls_over_https_proxy_and_sanitizes_http_proxy_url(self) -> None:
        https_proxy_ep = ProxyEndpoint(
            raw_redacted="https://127.0.0.1:8443",
            scheme="https",
            host="127.0.0.1",
            port=8443,
            scope="loopback",
            has_credentials=False,
            source="env",
        )
        with mock.patch("proxylens.probes.l5_clock_connect.socket.create_connection") as mocked_conn:
            res_tls = probe_url_via_proxy("https://target.invalid/generate_204", https_proxy_ep, timeout=1.0)
        mocked_conn.assert_not_called()
        self.assertFalse(res_tls.ok)
        self.assertEqual(res_tls.error, "unsupported_tls_over_https_proxy")
        self.assertEqual(res_tls.proxy_used, https_proxy_ep.raw_redacted)

        observed_lines: list[bytes] = []

        def http_proxy_handler(conn: socket.socket, stop: threading.Event) -> None:
            conn.settimeout(0.5)
            observed_lines.append(conn.recv(2048))
            conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")

        proxy_srv = _LoopbackMockServer(http_proxy_handler).start()
        self.addCleanup(proxy_srv.close)
        http_ep = ProxyEndpoint(
            raw_redacted=f"http://127.0.0.1:{proxy_srv.port}",
            scheme="http",
            host="127.0.0.1",
            port=proxy_srv.port,
            scope="loopback",
            has_credentials=False,
            source="wininet",
        )

        bad_direct = probe_url_direct("ftp://user:secretpass@bad.invalid/path", timeout=1.0)
        self.assertFalse(bad_direct.ok)
        self.assertEqual(bad_direct.error, "unsupported_url:ftp://***@bad.invalid/path")
        self.assertNotIn("secretpass", bad_direct.error or "")

        bad_proxy = probe_url_via_proxy("ftp://user:secretpass@bad.invalid/path", http_ep, timeout=1.0)
        self.assertFalse(bad_proxy.ok)
        self.assertEqual(bad_proxy.error, "unsupported_url:ftp://***@bad.invalid/path")
        self.assertNotIn("secretpass", bad_proxy.error or "")

        sanitized_req = probe_url_via_proxy(
            "http://user:secretpass@plain.invalid:8080/p?q=1#frag",
            http_ep,
            timeout=1.0,
        )
        self.assertTrue(sanitized_req.ok)
        self.assertEqual(sanitized_req.status_code, 204)
        self.assertEqual(len(observed_lines), 1)
        self.assertTrue(
            observed_lines[0].startswith(b"GET http://plain.invalid:8080/p?q=1 HTTP/1.1\r\n")
        )
        self.assertNotIn(b"secretpass", observed_lines[0])
        self.assertNotIn(b"user:", observed_lines[0])
        self.assertNotIn(b"#frag", observed_lines[0])


if __name__ == "__main__":
    unittest.main()
