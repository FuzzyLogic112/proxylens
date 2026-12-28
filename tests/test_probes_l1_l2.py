from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import asdict
import socket
import struct
import threading
import time
import unittest
from unittest import mock
from typing import Any

from proxylens.probes.l1_process_port import (
    COMMON_PROXY_PORTS,
    KNOWN_PROXY_PROCESSES,
    probe_l1,
    probe_port_protocols,
)
from proxylens.probes.l2_proxy_layers import (
    parse_netsh_winhttp,
    parse_wpad_flag,
    probe_l2,
)
from proxylens.sysadapter import CommandResult, SystemAdapter


class FakeAdapter(SystemAdapter):
    """In-memory SystemAdapter recording all invoked commands for assertions."""

    def __init__(
        self,
        commands: dict[tuple[str, ...], CommandResult] | None = None,
        wininet: dict[str, Any] | None = None,
        env_vars: dict[str, dict[str, str]] | None = None,
        files: dict[str, str] | None = None,
    ) -> None:
        self.commands = commands or {}
        self.wininet = wininet or {
            "ProxyEnable": 0,
            "ProxyServer": None,
            "ProxyOverride": None,
            "AutoConfigURL": None,
            "DefaultConnectionSettings": None,
        }
        self.env_vars = env_vars or {"process": {}, "user": {}, "system": {}}
        self.files = files or {}
        self.calls: list[list[str]] = []
        self._calls_lock = threading.Lock()

    def platform_name(self) -> str:
        return "win32"

    def run_command(self, args: Sequence[str], timeout: float = 3.0) -> CommandResult:
        cmd = list(args)
        with self._calls_lock:
            self.calls.append(cmd)
        result = self.commands.get(tuple(cmd))
        if result is not None:
            return result
        return CommandResult(returncode=1, stdout="", stderr="")

    def read_wininet_settings(self) -> dict[str, Any]:
        return dict(self.wininet)

    def write_wininet_settings(self, values: dict[str, Any]) -> None:
        raise AssertionError("read-only probe must not write wininet settings")

    def read_env_vars(self) -> dict[str, dict[str, str]]:
        return {scope: dict(vals) for scope, vals in self.env_vars.items()}

    def write_user_env_var(self, name: str, value: str | None) -> None:
        raise AssertionError("read-only probe must not write user env vars")

    def read_file_text(self, path: str) -> str | None:
        return self.files.get(path)

    def broadcast_proxy_refresh(self) -> None:
        raise AssertionError("read-only probe must not broadcast refresh")

    def resolve_host(self, hostname: str) -> list[str]:
        return []

    def hostname(self) -> str:
        return "TEST-HOST"


class _LoopbackMockServer:
    """Ephemeral 127.0.0.1 TCP server with deterministic shutdown and socket cleanup."""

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


def _socks5_handler(conn: socket.socket, stop: threading.Event) -> None:
    conn.settimeout(0.5)
    data = conn.recv(64)
    if data.startswith(b"\x05\x01"):
        conn.sendall(b"\x05\x00")


def _http_proxy_handler(conn: socket.socket, stop: threading.Event) -> None:
    conn.settimeout(0.5)
    data = conn.recv(1024)
    if data.startswith(b"GET http://example.invalid/"):
        conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")


def _mixed_handler(conn: socket.socket, stop: threading.Event) -> None:
    conn.settimeout(0.5)
    data = conn.recv(1024)
    if data.startswith(b"\x05\x01"):
        conn.sendall(b"\x05\x00")
    elif data.startswith(b"GET http://example.invalid/"):
        conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")


def _non_proxy_http_handler(conn: socket.socket, stop: threading.Event) -> None:
    conn.settimeout(0.5)
    conn.recv(1024)
    conn.sendall(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")


def _tarpit_handler(conn: socket.socket, stop: threading.Event) -> None:
    stop.wait(timeout=2.0)


class TestProbesL1L2(unittest.TestCase):
    def _assert_no_powershell(self, adapter: FakeAdapter) -> None:
        for cmd in adapter.calls:
            joined = " ".join(cmd).lower()
            self.assertNotIn("powershell", joined, msg=f"unexpected powershell call: {cmd}")
            self.assertNotIn("pwsh", joined, msg=f"unexpected pwsh call: {cmd}")

    def test_l1_parses_tasklist_csv_and_netstat_ipv4_ipv6_without_powershell(self) -> None:
        self.assertIn("xray", KNOWN_PROXY_PROCESSES)
        self.assertIn("clash-verge-service", KNOWN_PROXY_PROCESSES)
        self.assertIn("hiddifycli", KNOWN_PROXY_PROCESSES)
        self.assertEqual(COMMON_PROXY_PORTS, (10808, 10809, 1080, 7890, 7897, 2080, 2081, 20170, 20171))

        tasklist_out = "\n".join(
            [
                '"xray.exe","1234","Console","1","42,100 K"',
                '"python.exe","5678","Console","1","18,200 K"',
                '"svchost.exe","400","Services","0","12,000 K"',
            ]
        )
        netstat_v4 = "\n".join(
            [
                "Active Connections",
                "  Proto  Local Address          Foreign Address        State           PID",
                "  TCP    127.0.0.1:10808        0.0.0.0:0              LISTENING       1234",
                "  TCP    127.0.0.1:7890         0.0.0.0:0              LISTENING       5678",
                "  TCP    127.0.0.1:19999        0.0.0.0:0              LISTENING       5678",
                "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       400",
                "  TCP    127.0.0.1:51234        127.0.0.1:10808        ESTABLISHED     1234",
            ]
        )
        netstat_v6 = "\n".join(
            [
                "活动连接",
                "  协议  本地地址          外部地址        状态           PID",
                "  TCP    [::1]:10808            [::]:0                 侦听            1234",
                "  TCP    [::]:7890              [::]:0                 LISTENING       5678",
            ]
        )
        adapter = FakeAdapter(
            commands={
                ("tasklist", "/fo", "csv", "/nh"): CommandResult(0, tasklist_out, ""),
                ("netstat", "-ano", "-p", "tcp"): CommandResult(0, netstat_v4, ""),
                ("netstat", "-ano", "-p", "tcpv6"): CommandResult(0, netstat_v6, ""),
            }
        )

        with mock.patch(
            "proxylens.probes.l1_process_port.probe_port_protocols",
            return_value=([], "mocked"),
        ) as mocked_probe:
            res = probe_l1(adapter, candidate_ports=[("127.0.0.1", 19999)], handshake_timeout=0.15)
        self._assert_no_powershell(adapter)
        probed_targets = {(call.args[0], call.args[1]) for call in mocked_probe.call_args_list}
        self.assertEqual(
            probed_targets,
            {
                ("127.0.0.1", 10808),
                ("::1", 10808),
                ("127.0.0.1", 7890),
                ("::1", 7890),
                ("127.0.0.1", 19999),
            },
        )
        self.assertEqual([(p.pid, p.name) for p in res.processes], [(1234, "xray.exe")])

        indexed = {(lp.address, lp.port): lp for lp in res.listening_ports}
        self.assertIn(("127.0.0.1", 10808), indexed)
        self.assertEqual(indexed[("127.0.0.1", 10808)].process_name, "xray.exe")
        self.assertTrue(indexed[("127.0.0.1", 10808)].is_proxy_process)

        self.assertIn(("::1", 10808), indexed)
        self.assertEqual(indexed[("::1", 10808)].process_name, "xray.exe")
        self.assertTrue(indexed[("::1", 10808)].is_proxy_process)

        self.assertIn(("127.0.0.1", 7890), indexed)
        self.assertEqual(indexed[("127.0.0.1", 7890)].process_name, "python.exe")
        self.assertFalse(indexed[("127.0.0.1", 7890)].is_proxy_process)

        self.assertIn(("::", 7890), indexed)
        self.assertEqual(indexed[("::", 7890)].process_name, "python.exe")
        self.assertFalse(indexed[("::", 7890)].is_proxy_process)

        self.assertIn(("127.0.0.1", 19999), indexed)
        self.assertFalse(indexed[("127.0.0.1", 19999)].is_proxy_process)

        self.assertNotIn(("0.0.0.0", 135), indexed)
        self.assertNotIn(("127.0.0.1", 51234), indexed)

    def test_l1_runs_os_commands_concurrently(self) -> None:
        barrier = threading.Barrier(3, timeout=1.0)

        class BarrierAdapter(FakeAdapter):
            def run_command(self, args: Sequence[str], timeout: float = 3.0) -> CommandResult:
                super().run_command(args, timeout=timeout)
                barrier.wait()
                return CommandResult(0, "", "")

        adapter = BarrierAdapter()
        with mock.patch("proxylens.probes.l1_process_port.probe_port_protocols", return_value=([], "mocked")):
            res = probe_l1(adapter)
        self.assertEqual(res.status, "info")
        self.assertEqual(len(adapter.calls), 3)
        self._assert_no_powershell(adapter)

    def test_l1_real_loopback_socks5_http_mixed_and_tarpit_handshakes(self) -> None:
        socks5_srv = _LoopbackMockServer(_socks5_handler).start()
        self.addCleanup(socks5_srv.close)
        http_srv = _LoopbackMockServer(_http_proxy_handler).start()
        self.addCleanup(http_srv.close)
        mixed_srv = _LoopbackMockServer(_mixed_handler).start()
        self.addCleanup(mixed_srv.close)
        web_srv = _LoopbackMockServer(_non_proxy_http_handler).start()
        self.addCleanup(web_srv.close)
        tarpit_srv = _LoopbackMockServer(_tarpit_handler).start()
        self.addCleanup(tarpit_srv.close)

        protos, err = probe_port_protocols("127.0.0.1", socks5_srv.port, timeout=0.4)
        self.assertEqual(protos, ["socks5"])
        self.assertIsNone(err)

        protos, err = probe_port_protocols("127.0.0.1", http_srv.port, timeout=0.4)
        self.assertEqual(protos, ["http"])
        self.assertIsNone(err)

        protos, err = probe_port_protocols("127.0.0.1", mixed_srv.port, timeout=0.4)
        self.assertEqual(protos, ["http", "socks5", "mixed"])
        self.assertIsNone(err)

        protos, err = probe_port_protocols("127.0.0.1", web_srv.port, timeout=0.4)
        self.assertEqual(protos, [])
        self.assertIsNotNone(err)

        start = time.monotonic()
        protos, err = probe_port_protocols("127.0.0.1", tarpit_srv.port, timeout=0.25)
        elapsed = time.monotonic() - start
        self.assertEqual(protos, [])
        self.assertIsNotNone(err)
        self.assertLessEqual(elapsed, 0.6)

        adapter = FakeAdapter(
            commands={
                ("tasklist", "/fo", "csv", "/nh"): CommandResult(
                    0, f'"mihomo.exe","2468","Console","1","50,000 K"\n', ""
                ),
                ("netstat", "-ano", "-p", "tcp"): CommandResult(
                    0,
                    f"  TCP    127.0.0.1:{mixed_srv.port}        0.0.0.0:0              LISTENING       2468\n",
                    "",
                ),
                ("netstat", "-ano", "-p", "tcpv6"): CommandResult(0, "", ""),
            }
        )
        l1 = probe_l1(adapter, handshake_timeout=0.4)
        self._assert_no_powershell(adapter)
        self.assertEqual(l1.status, "ok")
        self.assertEqual(len(l1.active_proxy_ports), 1)
        self.assertEqual(l1.active_proxy_ports[0].port, mixed_srv.port)
        self.assertEqual(l1.active_proxy_ports[0].protocols, ["http", "socks5", "mixed"])

    def test_l2_parses_wininet_pac_wpad_short_blob_and_chinese_winhttp(self) -> None:
        self.assertIsNone(parse_wpad_flag(None))
        self.assertIsNone(parse_wpad_flag(b"\x46\x00\x00\x00\x01"))
        self.assertTrue(parse_wpad_flag(bytes([0x46, 0, 0, 0, 1, 0, 0, 0, 0x09, 0, 0, 0])))
        self.assertFalse(parse_wpad_flag(bytes([0x46, 0, 0, 0, 1, 0, 0, 0, 0x03, 0, 0, 0])))

        cn_direct = "当前的 WinHTTP 代理服务器设置:\n\n    直接访问(没有代理服务器)。\n"
        self.assertEqual(parse_netsh_winhttp(cn_direct), ([], []))

        cn_proxy = (
            "当前的 WinHTTP 代理服务器设置:\n\n"
            "    代理服务器:  127.0.0.1:7890\n"
            "    绕过列表  :  localhost;127.*;<local>\n"
        )
        eps, bypass = parse_netsh_winhttp(cn_proxy)
        self.assertEqual([(e.host, e.port, e.scope) for e in eps], [("127.0.0.1", 7890, "loopback")])
        self.assertEqual(bypass, ["localhost", "127.*", "<local>"])

        en_direct = "Current WinHTTP proxy settings:\n\n    Direct access (no proxy server).\n"
        self.assertEqual(parse_netsh_winhttp(en_direct), ([], []))

        en_proxy = (
            "Current WinHTTP proxy settings:\n\n"
            "    Proxy Server(s) :  http=127.0.0.1:10809\n"
            "    Bypass List     :  (none)\n"
        )
        en_eps, en_bypass = parse_netsh_winhttp(en_proxy)
        self.assertEqual([(e.protocol_key, e.host, e.port) for e in en_eps], [("http", "127.0.0.1", 10809)])
        self.assertEqual(en_bypass, [])

        short_blob = b"\x46\x00\x00\x00\x01"
        adapter_short = FakeAdapter(
            commands={
                ("netsh", "winhttp", "show", "proxy"): CommandResult(0, cn_direct, ""),
                ("git", "config", "--show-origin", "--get-regexp", r"^https?\.proxy$"): CommandResult(1, "", ""),
            },
            wininet={
                "ProxyEnable": 1,
                "ProxyServer": "http=127.0.0.1:10809;socks=127.0.0.1:10808",
                "ProxyOverride": "localhost;127.*;<local>",
                "AutoConfigURL": "http://127.0.0.1:10809/pac",
                "DefaultConnectionSettings": short_blob,
            },
        )
        l2_short = probe_l2(adapter_short)
        self._assert_no_powershell(adapter_short)
        layers_short = {entry.layer: entry for entry in l2_short.layers}
        self.assertEqual(
            [entry.layer for entry in l2_short.layers],
            ["wininet", "winhttp", "env", "git", "npm", "pip", "wsl2"],
        )
        wininet_short = layers_short["wininet"]
        self.assertTrue(wininet_short.enabled)
        self.assertIsNone(wininet_short.wpad_enabled)
        self.assertEqual(wininet_short.pac_url, "http://127.0.0.1:10809/pac")
        self.assertFalse(wininet_short.pac_has_credentials)
        self.assertEqual(wininet_short.bypass, ["localhost", "127.*", "<local>"])
        self.assertEqual(wininet_short.details["pac_endpoint"]["host"], "127.0.0.1")
        self.assertEqual(wininet_short.details["pac_endpoint"]["port"], 10809)
        self.assertEqual(wininet_short.details["pac_endpoint"]["scope"], "loopback")
        self.assertEqual(
            [(e.protocol_key, e.host, e.port) for e in wininet_short.endpoints],
            [("http", "127.0.0.1", 10809), ("socks", "127.0.0.1", 10808)],
        )
        self.assertFalse(layers_short["winhttp"].enabled)

        wpad_blob = bytes([0x46, 0, 0, 0, 1, 0, 0, 0, 0x09, 0, 0, 0])
        adapter_wpad = FakeAdapter(
            commands={
                ("netsh", "winhttp", "show", "proxy"): CommandResult(0, cn_proxy, ""),
                ("git", "config", "--show-origin", "--get-regexp", r"^https?\.proxy$"): CommandResult(-1, "", "git not found"),
            },
            wininet={
                "ProxyEnable": 1,
                "ProxyServer": "127.0.0.1:7890",
                "ProxyOverride": "",
                "AutoConfigURL": "http://pacuser:pacpass@127.0.0.1:10809/pac",
                "DefaultConnectionSettings": wpad_blob,
            },
        )
        l2_wpad = probe_l2(adapter_wpad)
        layers_wpad = {entry.layer: entry for entry in l2_wpad.layers}
        self.assertTrue(layers_wpad["wininet"].wpad_enabled)
        self.assertEqual(layers_wpad["wininet"].pac_url, "http://***@127.0.0.1:10809/pac")
        self.assertTrue(layers_wpad["wininet"].pac_has_credentials)
        self.assertTrue(layers_wpad["winhttp"].enabled)
        self.assertEqual(layers_wpad["git"].status, "skipped")
        self.assertFalse(layers_wpad["git"].enabled)
        self.assertNotIn("pacpass", repr(asdict(l2_wpad)))
        self.assertFalse(layers_wpad["wininet"].details["conn_blob_has_credentials"])

        # DefaultConnectionSettings containing plaintext credentials must be flagged without leaking them
        secret_proxy = b"http://alice:TopSecretPass99@127.0.0.1:10809"
        cred_blob = (
            struct.pack("<III", 0x46, 5, 0x0B)
            + struct.pack("<I", len(secret_proxy))
            + secret_proxy
            + struct.pack("<II", 0, 0)
            + (b"\x00" * 32)
        )
        adapter_cred_blob = FakeAdapter(
            commands={
                ("netsh", "winhttp", "show", "proxy"): CommandResult(0, cn_direct, ""),
                ("git", "config", "--show-origin", "--get-regexp", r"^https?\.proxy$"): CommandResult(1, "", ""),
            },
            wininet={
                "ProxyEnable": 1,
                "ProxyServer": "127.0.0.1:10809",
                "ProxyOverride": "",
                "AutoConfigURL": None,
                "DefaultConnectionSettings": cred_blob,
            },
        )
        l2_cred_blob = probe_l2(adapter_cred_blob)
        wininet_cred_blob = {e.layer: e for e in l2_cred_blob.layers}["wininet"]
        self.assertTrue(wininet_cred_blob.wpad_enabled)
        self.assertTrue(wininet_cred_blob.details["conn_blob_has_credentials"])
        self.assertTrue(wininet_cred_blob.details["has_credentials"])
        self.assertEqual(wininet_cred_blob.status, "warn")
        self.assertNotIn("TopSecretPass99", repr(asdict(l2_cred_blob)))

    def test_l2_collects_env_git_npm_pip_wsl2_and_flags_credentials(self) -> None:
        user_profile = r"C:\Users\Alice"
        appdata = r"C:\Users\Alice\AppData\Roaming"
        npmrc_path = r"C:\Users\Alice\.npmrc"
        pip_appdata_path = r"C:\Users\Alice\AppData\Roaming\pip\pip.ini"
        pip_user_path = r"C:\Users\Alice\pip\pip.ini"
        wslconfig_path = r"C:\Users\Alice\.wslconfig"

        git_out = "\n".join(
            [
                "file:C:/Users/Alice/.gitconfig\thttp.proxy http://gu:gp@127.0.0.1:7890",
                "file:C:/Program Files/Git/etc/gitconfig\thttps.proxy http://192.168.1.2:7890",
            ]
        )
        adapter = FakeAdapter(
            commands={
                ("netsh", "winhttp", "show", "proxy"): CommandResult(
                    0, "Current WinHTTP proxy settings:\n    Direct access (no proxy server).\n", ""
                ),
                ("git", "config", "--show-origin", "--get-regexp", r"^https?\.proxy$"): CommandResult(0, git_out, ""),
            },
            env_vars={
                "process": {
                    "USERPROFILE": user_profile,
                    "APPDATA": appdata,
                    "HTTP_PROXY": "http://u:p@127.0.0.1:7890",
                    "no_proxy": "localhost,127.0.0.1",
                    "npm_config_https_proxy": "http://nu:np@127.0.0.1:8080",
                },
                "user": {
                    "HTTPS_PROXY": "http://192.168.1.2:7890",
                },
                "system": {
                    "ALL_PROXY": "socks5://127.0.0.1:10808",
                },
            },
            files={
                npmrc_path: (
                    "# comment line\n"
                    "; another comment\n"
                    "proxy=http://127.0.0.1:7890\n"
                    "https-proxy=http://muser:mpass@192.168.1.2:7890\n"
                ),
                pip_appdata_path: (
                    "[global]\n"
                    "proxy = http://pu:p%3Ass@127.0.0.1:10809\n"
                ),
                pip_user_path: "not valid ini [[[",
                wslconfig_path: (
                    "[wsl2]\n"
                    "networkingMode=mirrored\n"
                    "dnsTunneling=true\n"
                    "autoProxy=false\n"
                ),
            },
        )

        l2 = probe_l2(adapter)
        self._assert_no_powershell(adapter)
        for cmd in adapter.calls:
            self.assertNotIn("wsl", " ".join(cmd).lower())

        layers = {entry.layer: entry for entry in l2.layers}
        env_layer = layers["env"]
        self.assertTrue(env_layer.enabled)
        env_by_source = {ep.source: ep for ep in env_layer.endpoints}
        self.assertEqual(env_by_source["env:process:HTTP_PROXY"].raw_redacted, "http://***@127.0.0.1:7890")
        self.assertTrue(env_by_source["env:process:HTTP_PROXY"].has_credentials)
        self.assertEqual(env_by_source["env:process:HTTP_PROXY"].scope, "loopback")
        self.assertEqual(env_by_source["env:user:HTTPS_PROXY"].scope, "lan_or_external")
        self.assertEqual(env_by_source["env:system:ALL_PROXY"].scheme, "socks5")
        self.assertEqual(env_layer.bypass, ["localhost", "127.0.0.1"])
        self.assertEqual(env_layer.details["process"]["HTTP_PROXY"], "http://***@127.0.0.1:7890")
        self.assertEqual(env_layer.details["user"]["HTTPS_PROXY"], "http://192.168.1.2:7890")
        self.assertEqual(env_layer.details["system"]["ALL_PROXY"], "socks5://127.0.0.1:10808")

        git_layer = layers["git"]
        self.assertTrue(git_layer.enabled)
        self.assertEqual(len(git_layer.endpoints), 2)
        self.assertEqual(git_layer.endpoints[0].raw_redacted, "http://***@127.0.0.1:7890")
        self.assertTrue(git_layer.endpoints[0].has_credentials)
        self.assertEqual(git_layer.endpoints[1].scope, "lan_or_external")
        self.assertEqual(git_layer.details["entries"][0]["scope"], "global")
        self.assertEqual(git_layer.details["entries"][1]["scope"], "system")

        npm_layer = layers["npm"]
        self.assertTrue(npm_layer.enabled)
        self.assertEqual(npm_layer.details["config_path"], npmrc_path)
        npm_redacted = {ep.raw_redacted: ep for ep in npm_layer.endpoints}
        self.assertIn("http://127.0.0.1:7890", npm_redacted)
        self.assertIn("http://***@192.168.1.2:7890", npm_redacted)
        self.assertEqual(npm_redacted["http://***@192.168.1.2:7890"].scope, "lan_or_external")
        self.assertIn("http://***@127.0.0.1:8080", npm_redacted)

        pip_layer = layers["pip"]
        self.assertTrue(pip_layer.enabled)
        self.assertEqual(pip_layer.details["config_path"], pip_appdata_path)
        self.assertEqual(pip_layer.endpoints[0].raw_redacted, "http://***@127.0.0.1:10809")
        self.assertTrue(pip_layer.endpoints[0].has_credentials)

        wsl_layer = layers["wsl2"]
        self.assertTrue(wsl_layer.enabled)
        self.assertEqual(wsl_layer.details["config_path"], wslconfig_path)
        self.assertEqual(wsl_layer.details["networkingMode"], "mirrored")
        self.assertEqual(wsl_layer.details["dnsTunneling"], "true")
        self.assertEqual(wsl_layer.details["autoProxy"], "false")

        serialized = repr(asdict(l2))
        for secret in ("u:p@", "nu:np@", "gu:gp@", "muser:mpass@", "pu:p%3Ass@", "mpass", "p%3Ass"):
            self.assertNotIn(secret, serialized)


if __name__ == "__main__":
    unittest.main()
