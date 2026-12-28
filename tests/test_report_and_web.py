from __future__ import annotations

from collections.abc import Sequence
import http.client
import json
from pathlib import Path
import re
import tempfile
import threading
import unittest
from typing import Any
from unittest import mock

from proxylens.models import (
    AdapterInfo,
    ClockDriftResult,
    DiagnosticReport,
    DnsResolution,
    Finding,
    FixActionSpec,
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
from proxylens.sysadapter import CommandResult, SystemAdapter


class FakeWebAdapter(SystemAdapter):
    """Minimal in-memory SystemAdapter for offline web workbench tests."""

    def __init__(
        self,
        *,
        wininet: dict[str, Any] | None = None,
        user_env: dict[str, str] | None = None,
        git_global: dict[str, list[str]] | None = None,
    ) -> None:
        self.wininet: dict[str, Any] = {
            "ProxyEnable": 1,
            "ProxyServer": "http://127.0.0.1:7890",
            "ProxyOverride": "localhost;127.0.0.1;intranet.corp.local",
            "AutoConfigURL": None,
            "DefaultConnectionSettings": None,
        }
        if wininet:
            self.wininet.update(wininet)
        self.env_vars: dict[str, dict[str, str]] = {
            "process": {},
            "user": dict(user_env or {}),
            "system": {},
        }
        self.git_global: dict[str, list[str]] = {
            k: list(v) for k, v in (git_global or {}).items()
        }
        self.refresh_calls = 0

    def platform_name(self) -> str:
        return "Windows-11-Test"

    def run_command(self, args: Sequence[str], timeout: float = 3.0) -> CommandResult:
        if len(args) >= 4 and args[:3] == ["git", "config", "--global"]:
            op = args[3]
            if op == "--get-all" and len(args) == 5:
                vals = self.git_global.get(args[4], [])
                if not vals:
                    return CommandResult(returncode=1, stdout="", stderr="")
                return CommandResult(returncode=0, stdout="\n".join(vals) + "\n", stderr="")
            if op == "--unset-all" and len(args) == 5:
                self.git_global.pop(args[4], None)
                return CommandResult(returncode=0, stdout="", stderr="")
            if op == "--replace-all" and len(args) == 6:
                self.git_global[args[4]] = [args[5]]
                return CommandResult(returncode=0, stdout="", stderr="")
        if list(args) == ["ipconfig", "/flushdns"]:
            return CommandResult(returncode=0, stdout="Successfully flushed DNS", stderr="")
        return CommandResult(returncode=0, stdout="", stderr="")

    def read_wininet_settings(self) -> dict[str, Any]:
        return dict(self.wininet)

    def write_wininet_settings(self, values: dict[str, Any]) -> None:
        for key, value in values.items():
            if value is None:
                self.wininet[key] = None
            else:
                self.wininet[key] = value

    def read_env_vars(self) -> dict[str, dict[str, str]]:
        return {scope: dict(vals) for scope, vals in self.env_vars.items()}

    def write_user_env_var(self, name: str, value: str | None) -> None:
        if value is None:
            self.env_vars["user"].pop(name, None)
        else:
            self.env_vars["user"][name] = value

    def read_file_text(self, path: str) -> str | None:
        return None

    def broadcast_proxy_refresh(self) -> None:
        self.refresh_calls += 1

    def resolve_host(self, hostname: str) -> list[str]:
        return ["127.0.0.1"]

    def hostname(self) -> str:
        return "DESKTOP-SECRET99"


def _make_sample_report(
    *,
    wininet_enable: bool = True,
    with_sensitive: bool = True,
    with_xss: bool = False,
) -> DiagnosticReport:
    proxy_raw = (
        "http://alice:supersecret@127.0.0.1:7890"
        if with_sensitive
        else "http://127.0.0.1:7890"
    )
    user_path = r"C:\Users\AliceSmith\.gitconfig" if with_sensitive else r"C:\Users\<USER>\.gitconfig"
    hostname = "DESKTOP-SECRET99" if with_sensitive else "test-host"
    xss_payload = '<script>alert("xss")</script>' if with_xss else ""
    internal_domain = "git.corp.internal" if with_sensitive else "example.com"

    l1 = L1Result(
        processes=[ProcessInfo(pid=1234, name="clash.exe" + xss_payload)],
        listening_ports=[
            ListeningPort(
                address="127.0.0.1",
                port=7890,
                pid=1234,
                process_name="clash.exe",
                is_proxy_process=True,
                protocols=["http"],
            )
        ]
        if not wininet_enable
        else [],
        active_proxy_ports=[],
        status="warn" if wininet_enable else "ok",
        note=f"checked {user_path}",
    )
    l2 = L2Result(
        layers=[
            LayerEntry(
                layer="wininet",
                enabled=wininet_enable,
                endpoints=[
                    ProxyEndpoint(
                        raw_redacted=proxy_raw,
                        scheme="http",
                        host="127.0.0.1",
                        port=7890,
                        scope="loopback",
                        has_credentials=with_sensitive,
                        source="wininet",
                    )
                ]
                if wininet_enable
                else [],
                bypass=["localhost", "baidu.com", internal_domain],
                pac_url="http://pac.corp.local/proxy.pac" if with_sensitive else None,
                wpad_enabled=True,
                details={"ProxyEnable": int(wininet_enable), "ProxyServer": proxy_raw if wininet_enable else None},
                status="error" if wininet_enable else "ok",
                note=f"来源 {user_path} {xss_payload}".strip(),
            ),
            LayerEntry(layer="winhttp", enabled=False, endpoints=[], status="ok"),
            LayerEntry(layer="env", enabled=False, endpoints=[], status="ok"),
            LayerEntry(layer="git", enabled=False, endpoints=[], details={"config_path": user_path}, status="ok"),
            LayerEntry(layer="npm", enabled=False, endpoints=[], status="ok"),
            LayerEntry(layer="pip", enabled=False, endpoints=[], status="ok"),
            LayerEntry(
                layer="wsl2",
                enabled=True,
                endpoints=[],
                details={"networkingMode": "mirrored", "dnsTunneling": "true", "autoProxy": "true"},
                status="ok",
            ),
        ],
        status="error" if wininet_enable else "ok",
    )
    l3 = L3Result(
        tun_active=True,
        tun_owns_default_route=True,
        has_fake_ip_route=True,
        tun_adapters=[AdapterInfo(name="Mihomo", description="Meta Tunnel", status="Up", if_index=42, metric=5, category="tun")],
        vpn_adapters=[],
        default_routes=[
            RouteInfo(
                destination="0.0.0.0/0",
                next_hop="198.18.0.1",
                if_index=42,
                interface_alias="Mihomo",
                route_metric=0,
                interface_metric=5,
                effective_metric=5,
            )
        ],
        metric_conflicts=[],
        status="ok",
    )
    l4 = L4Result(
        hosts_entries=[{"ip": "127.0.0.1", "host": "localhost"}, {"ip": "10.0.0.2", "host": internal_domain}],
        localhost_ipv6_first=False,
        resolutions=[DnsResolution(domain="github.com", ips=["198.18.0.12"], is_fake_ip=True, duration_ms=12)],
        fake_ip_detected=True,
        fake_ip_stale=False,
        status="info",
    )
    l5 = L5Result(
        clock=ClockDriftResult(drift_seconds=0.4, source="ntp", status="ok"),
        topology_mode="tun_default_route",
        proxy_used=proxy_raw,
        direct_probes=[
            TargetProbeResult(
                url="https://baidu.com/",
                path="os_default_route_via_tun",
                group="domestic",
                ok=True,
                status_code=200,
                latency_ms=45,
            )
        ],
        proxy_probes=[
            TargetProbeResult(
                url="https://github.com/",
                path="via_proxy",
                group="international",
                ok=not wininet_enable,
                status_code=None if wininet_enable else 200,
                latency_ms=120,
                error=f"connection refused on {hostname}" if wininet_enable else None,
                proxy_used=proxy_raw,
            )
        ],
        status="error" if wininet_enable else "ok",
    )
    findings = [
        Finding(
            id="zombie_sysproxy",
            severity="critical",
            layer="L2:wininet",
            title=f"系统代理指向未监听端口 {xss_payload}".strip(),
            evidence=[f"配置路径: {user_path}", f"主机: {hostname}", f"代理: {proxy_raw}", f"内网域: {internal_domain}"],
            explanation=f"系统代理仍指向 {proxy_raw}，但本地无对应监听进程。",
            recommended_fix_id="clear_zombie_sysproxy",
            manual_steps=["检查代理客户端是否已退出", "执行一键清理失效系统代理"],
        )
    ]
    fix_actions = [
        FixActionSpec(
            id="clear_zombie_sysproxy",
            title="清理失效系统代理",
            description="关闭指向未监听回环端口的 WinINet ProxyEnable。",
            safe_auto=True,
            targets=["wininet:ProxyEnable"],
            blocked_reason="已跳过非回环条目（部分清理）",
        ),
        FixActionSpec(
            id="clear_stale_env_proxy",
            title="清理环境变量代理",
            description="检测到企业代理，禁止自动清理。",
            safe_auto=False,
            targets=["env:user:HTTP_PROXY"],
            blocked_reason="非回环/企业代理受保护",
        ),
    ]
    return DiagnosticReport(
        meta={
            "version": "0.1.0",
            "timestamp": "2026-12-28T12:00:00+00:00",
            "platform": "Windows-11-Test",
            "hostname": hostname,
            "mode": "full",
            "active_proxy": proxy_raw,
        },
        l1=l1,
        l2=l2,
        l3=l3,
        l4=l4,
        l5=l5,
        findings=findings,
        fix_actions=fix_actions,
        duration_ms=345,
        mode="full",
    )


def _start_server(server: Any) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def _stop_server(server: Any, thread: threading.Thread) -> None:
    server.shutdown()
    thread.join(timeout=5.0)
    server.server_close()


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        req_headers = dict(headers or {})
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


class ReportHtmlAndWebTests(unittest.TestCase):
    def test_offline_html_has_no_external_cdn_and_respects_share_safe_redaction(self) -> None:
        from proxylens.report_html import render_offline_html

        report = _make_sample_report(with_sensitive=True, with_xss=True)
        html_share = render_offline_html(report, share_safe=True)
        html_local = render_offline_html(report, share_safe=False)

        # Strictly zero external resource tags or CSS imports/fonts.
        for doc in (html_share, html_local):
            self.assertIsNone(re.search(r"<script[^>]+src=", doc, re.IGNORECASE))
            self.assertIsNone(re.search(r"<link[^>]+href=", doc, re.IGNORECASE))
            self.assertIsNone(re.search(r"@import\s+url\s*\(", doc, re.IGNORECASE))
            self.assertNotIn("fonts.googleapis.com", doc.lower())
            self.assertNotIn("fonts.gstatic.com", doc.lower())
            self.assertNotIn("cdn.", doc.lower())
            # Credentials MUST be redacted in both tiers.
            self.assertNotIn("alice:supersecret@", doc)
            self.assertIn("***@", doc)
            # XSS payload must be escaped, never injected raw.
            self.assertNotIn('<script>alert("xss")</script>', doc)
            self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", doc)
            # Core sections present.
            for label in ("WinINet", "WinHTTP", "环境变量", "Git", "npm", "pip", "WSL2"):
                self.assertIn(label, doc)
            self.assertIn("TUN 接管路由", doc)

        # Tier 2 share-safe redactions.
        self.assertIn("分享脱敏版", html_share)
        self.assertNotIn("AliceSmith", html_share)
        self.assertNotIn("DESKTOP-SECRET99", html_share)
        self.assertNotIn("git.corp.internal", html_share)
        self.assertNotIn("pac.corp.local", html_share)
        self.assertIn("&lt;USER&gt;", html_share)
        self.assertIn("&lt;HOSTNAME&gt;", html_share)
        self.assertIn("&lt;INTERNAL_DOMAIN&gt;", html_share)
        # Public benchmark domains stay readable.
        self.assertIn("baidu.com", html_share)
        self.assertIn("github.com", html_share)

        # Tier 1 local report keeps paths/hostname/internal domains (still masks password).
        self.assertIn("本机完整路径版", html_local)
        self.assertIn("AliceSmith", html_local)
        self.assertIn("DESKTOP-SECRET99", html_local)
        self.assertIn("git.corp.internal", html_local)

    def test_web_server_binds_only_127_0_0_1_and_injects_csrf_token(self) -> None:
        from proxylens.web import create_web_server

        with tempfile.TemporaryDirectory() as tmp:
            server = create_web_server(
                port=0,
                adapter=FakeWebAdapter(),
                snapshot_dir=Path(tmp),
                diagnose_fn=lambda **_kw: _make_sample_report(with_sensitive=True),
            )
            thread = _start_server(server)
            try:
                self.assertEqual(server.server_address[0], "127.0.0.1")
                self.assertGreater(server.port, 0)
                self.assertGreaterEqual(len(server.token), 32)
                self.assertTrue(server.url.startswith(f"http://127.0.0.1:{server.port}"))

                status, headers, body = _http_request(server.port, "GET", "/")
                html_text = body.decode("utf-8")
                self.assertEqual(status, 200)
                self.assertIn("text/html", headers.get("content-type", ""))
                self.assertIn("no-store", headers.get("cache-control", ""))
                self.assertIn(server.token, html_text)
                self.assertIsNone(re.search(r"<script[^>]+src=", html_text, re.IGNORECASE))
                self.assertIsNone(re.search(r"<link[^>]+href=", html_text, re.IGNORECASE))
                self.assertIsNone(re.search(r"@import\s+url\s*\(", html_text, re.IGNORECASE))
                self.assertIn("分享脱敏模式", html_text)
                self.assertIn("action.safe_auto", html_text)
            finally:
                _stop_server(server, thread)

    def test_web_post_rejects_missing_token_foreign_origin_and_spoofed_host(self) -> None:
        from proxylens.web import create_web_server

        with tempfile.TemporaryDirectory() as tmp:
            server = create_web_server(
                port=0,
                adapter=FakeWebAdapter(),
                snapshot_dir=Path(tmp),
                diagnose_fn=lambda **_kw: _make_sample_report(with_sensitive=False),
            )
            thread = _start_server(server)
            try:
                payload = json.dumps({"action_id": "clear_zombie_sysproxy"}).encode("utf-8")
                with mock.patch("proxylens.web.apply_fix") as mock_apply:
                    # 1. Missing CSRF token.
                    status, _, _ = _http_request(
                        server.port,
                        "POST",
                        "/api/fix",
                        headers={"Content-Type": "application/json"},
                        body=payload,
                    )
                    self.assertEqual(status, 403)

                    # 2. Wrong CSRF token.
                    status, _, _ = _http_request(
                        server.port,
                        "POST",
                        "/api/fix",
                        headers={
                            "Content-Type": "application/json",
                            "X-ProxyLens-Token": "wrong-token",
                        },
                        body=payload,
                    )
                    self.assertEqual(status, 403)

                    # 3. Foreign Origin with valid token.
                    status, _, _ = _http_request(
                        server.port,
                        "POST",
                        "/api/fix",
                        headers={
                            "Content-Type": "application/json",
                            "X-ProxyLens-Token": server.token,
                            "Origin": "http://evil.example",
                        },
                        body=payload,
                    )
                    self.assertEqual(status, 403)

                    # 4. Spoofed Host header on POST (DNS rebinding).
                    status, _, _ = _http_request(
                        server.port,
                        "POST",
                        "/api/fix",
                        headers={
                            "Host": "evil.example",
                            "Content-Type": "application/json",
                            "X-ProxyLens-Token": server.token,
                        },
                        body=payload,
                    )
                    self.assertEqual(status, 403)

                    # 5. Spoofed Host header on GET.
                    status, _, _ = _http_request(
                        server.port,
                        "GET",
                        "/api/report",
                        headers={"Host": "evil.example"},
                    )
                    self.assertEqual(status, 403)

                    # 6. Missing token on /api/diagnose and /api/rollback.
                    for route in ("/api/diagnose", "/api/rollback"):
                        status, _, _ = _http_request(
                            server.port,
                            "POST",
                            route,
                            headers={"Content-Type": "application/json"},
                            body=b"{}",
                        )
                        self.assertEqual(status, 403)

                    # 7. Oversized POST body rejected cleanly.
                    status, _, _ = _http_request(
                        server.port,
                        "POST",
                        "/api/diagnose",
                        headers={
                            "Content-Type": "application/json",
                            "X-ProxyLens-Token": server.token,
                        },
                        body=b"{" + b"a" * (70 * 1024) + b"}",
                    )
                    self.assertIn(status, (400, 413))

                    # 8. Malformed JSON rejected with 400.
                    status, _, _ = _http_request(
                        server.port,
                        "POST",
                        "/api/diagnose",
                        headers={
                            "Content-Type": "application/json",
                            "X-ProxyLens-Token": server.token,
                        },
                        body=b"{not-json",
                    )
                    self.assertEqual(status, 400)

                    mock_apply.assert_not_called()
            finally:
                _stop_server(server, thread)

    def test_web_rollback_rejects_path_traversal_outside_snapshot_dir(self) -> None:
        from proxylens.web import create_web_server

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snap_dir = root / "snapshots"
            snap_dir.mkdir()
            outside = root / "outside.json"
            outside.write_text(
                json.dumps({"action_id": "clear_zombie_sysproxy", "before": {"wininet": {"ProxyEnable": 1}}}),
                encoding="utf-8",
            )
            traversal = str(snap_dir / ".." / "outside.json")

            server = create_web_server(
                port=0,
                adapter=FakeWebAdapter(),
                snapshot_dir=snap_dir,
                diagnose_fn=lambda **_kw: _make_sample_report(with_sensitive=False),
            )
            thread = _start_server(server)
            try:
                with mock.patch("proxylens.web.rollback_snapshot") as mock_rollback:
                    for bad_path in (str(outside), traversal, "../outside.json", str(snap_dir)):
                        status, _, _ = _http_request(
                            server.port,
                            "POST",
                            "/api/rollback",
                            headers={
                                "Content-Type": "application/json",
                                "X-ProxyLens-Token": server.token,
                                "Origin": f"http://127.0.0.1:{server.port}",
                            },
                            body=json.dumps({"snapshot_path": bad_path}).encode("utf-8"),
                        )
                        self.assertIn(status, (400, 403), msg=f"expected rejection for {bad_path!r}")
                    mock_rollback.assert_not_called()
            finally:
                _stop_server(server, thread)

    def test_web_api_diagnose_export_fix_and_rollback_happy_path(self) -> None:
        from proxylens.web import create_web_server

        adapter = FakeWebAdapter()
        calls: list[dict[str, Any]] = []

        def fake_diagnose(**kwargs: Any) -> DiagnosticReport:
            calls.append(kwargs)
            return _make_sample_report(
                wininet_enable=bool(adapter.wininet.get("ProxyEnable")),
                with_sensitive=True,
            )

        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snapshots"
            server = create_web_server(
                port=0,
                adapter=adapter,
                snapshot_dir=snap_dir,
                diagnose_fn=fake_diagnose,
            )
            thread = _start_server(server)
            try:
                origin = f"http://localhost:{server.port}"
                post_headers = {
                    "Host": f"localhost:{server.port}",
                    "Origin": origin,
                    "X-ProxyLens-Token": server.token,
                    "Content-Type": "application/json",
                }

                # 1. Diagnose via POST.
                status, _, body = _http_request(
                    server.port,
                    "POST",
                    "/api/diagnose",
                    headers=post_headers,
                    body=json.dumps({"proxy": "http://127.0.0.1:7890", "no_direct_baseline": True}).encode("utf-8"),
                )
                self.assertEqual(status, 200)
                diag_json = json.loads(body.decode("utf-8"))
                self.assertNotIn("alice:supersecret@", body.decode("utf-8"))
                self.assertIn("***@", body.decode("utf-8"))
                self.assertEqual(diag_json["meta"]["hostname"], "DESKTOP-SECRET99")
                self.assertEqual(calls[-1].get("proxy_override"), "http://127.0.0.1:7890")
                self.assertTrue(calls[-1].get("no_direct_baseline"))

                # 2. Export offline HTML (default share_safe=1, and explicit share_safe=0).
                status, headers, html_bytes = _http_request(
                    server.port,
                    "GET",
                    "/api/export/html?share_safe=1",
                    headers={"Host": f"127.0.0.1:{server.port}"},
                )
                self.assertEqual(status, 200)
                self.assertIn("attachment", headers.get("content-disposition", ""))
                self.assertIn("proxylens-report.html", headers.get("content-disposition", ""))
                html_share = html_bytes.decode("utf-8")
                self.assertIn("分享脱敏版", html_share)
                self.assertNotIn("AliceSmith", html_share)
                self.assertNotIn("alice:supersecret@", html_share)

                status, _, html_local_bytes = _http_request(
                    server.port,
                    "GET",
                    "/api/export/html?share_safe=0",
                    headers={"Host": f"127.0.0.1:{server.port}"},
                )
                self.assertEqual(status, 200)
                html_local = html_local_bytes.decode("utf-8")
                self.assertIn("本机完整路径版", html_local)
                self.assertIn("AliceSmith", html_local)
                self.assertNotIn("alice:supersecret@", html_local)

                # 3. Apply safe fix -> creates snapshot and refreshes diagnosis.
                status, _, body = _http_request(
                    server.port,
                    "POST",
                    "/api/fix",
                    headers=post_headers,
                    body=json.dumps({"action_id": "clear_zombie_sysproxy"}).encode("utf-8"),
                )
                self.assertEqual(status, 200)
                fix_resp = json.loads(body.decode("utf-8"))
                self.assertTrue(fix_resp["result"]["ok"])
                self.assertEqual(adapter.wininet["ProxyEnable"], 0)
                self.assertEqual(fix_resp["report"]["l2"]["layers"][0]["enabled"], False)
                self.assertEqual(len(fix_resp["snapshots"]), 1)
                snap_path = fix_resp["snapshots"][0]["path"]

                # 4. List snapshots via GET.
                status, _, body = _http_request(server.port, "GET", "/api/snapshots")
                self.assertEqual(status, 200)
                snaps_resp = json.loads(body.decode("utf-8"))
                self.assertEqual(len(snaps_resp["snapshots"]), 1)
                self.assertEqual(snaps_resp["snapshots"][0]["path"], snap_path)

                # 5. Rollback snapshot -> restores ProxyEnable=1 and refreshes diagnosis.
                status, _, body = _http_request(
                    server.port,
                    "POST",
                    "/api/rollback",
                    headers=post_headers,
                    body=json.dumps({"snapshot_path": snap_path}).encode("utf-8"),
                )
                self.assertEqual(status, 200)
                rb_resp = json.loads(body.decode("utf-8"))
                self.assertTrue(rb_resp["result"]["ok"])
                self.assertEqual(adapter.wininet["ProxyEnable"], 1)
                self.assertEqual(rb_resp["report"]["l2"]["layers"][0]["enabled"], True)
            finally:
                _stop_server(server, thread)

    def test_web_assets_escape_closing_script_tag_in_token(self) -> None:
        from proxylens import __version__
        from proxylens.report_html import render_offline_html
        from proxylens.web_assets import render_web_ui

        malicious = '</script><script>alert(1)</script>'
        doc = render_web_ui(malicious)
        self.assertNotIn(malicious, doc)
        self.assertIn("&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;", doc)
        self.assertIn(".toFixed(1)", doc)

        # Offline HTML formats high-precision drift cleanly and uses __version__ fallback when meta.version absent
        report_dict = _make_sample_report(with_sensitive=True).to_dict()
        report_dict["meta"].pop("version", None)
        report_dict["meta"]["active_proxy"] = "proxy.acme-corp.com:8080"
        report_dict["l5"]["clock"]["drift_seconds"] = 0.12345678912345678
        html_doc = render_offline_html(report_dict, share_safe=True)
        self.assertIn("+0.1 s", html_doc)
        self.assertNotIn("0.12345678912345678", html_doc)
        self.assertIn(f"ProxyLens v{__version__}", html_doc)
        self.assertNotIn("acme-corp.com", html_doc)


if __name__ == "__main__":
    unittest.main()
