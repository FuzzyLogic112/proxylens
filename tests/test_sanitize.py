from __future__ import annotations

import subprocess
import sys
import unittest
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
from proxylens.sanitize import (
    blob_has_credentials,
    is_loopback_host,
    parse_proxy_endpoint,
    parse_wininet_proxy_server,
    sanitize_path_for_share,
    sanitize_report_dict,
    sanitize_url,
)
from proxylens.sysadapter import CommandResult, SystemAdapter, WindowsSystemAdapter


class TestSanitize(unittest.TestCase):
    def test_sanitize_url_masks_credentials_and_marks_flag(self) -> None:
        redacted, has_cred = sanitize_url("http://alice:s3cr3t@127.0.0.1:10809")
        self.assertEqual(redacted, "http://***@127.0.0.1:10809")
        self.assertTrue(has_cred)

        encoded_redacted, encoded_has_cred = sanitize_url(
            "socks5://user%40corp:p%3Ass%2Fw%21@[::1]:10808/path?a=1"
        )
        self.assertEqual(encoded_redacted, "socks5://***@[::1]:10808/path?a=1")
        self.assertTrue(encoded_has_cred)

        # Unencoded '@' inside password still masks everything up to the last '@' in authority.
        at_pw_redacted, at_pw_has_cred = sanitize_url("http://alice:p@ss@127.0.0.1:7890")
        self.assertEqual(at_pw_redacted, "http://***@127.0.0.1:7890")
        self.assertTrue(at_pw_has_cred)

        # '@' in path or query string must not be treated as credentials.
        path_url, path_has_cred = sanitize_url("https://example.com/@alice/profile?email=a@b.com")
        self.assertEqual(path_url, "https://example.com/@alice/profile?email=a@b.com")
        self.assertFalse(path_has_cred)

        # Bare authority with credentials (no scheme).
        bare_redacted, bare_has_cred = sanitize_url("bob:hunter2@127.0.0.1:8080")
        self.assertEqual(bare_redacted, "***@127.0.0.1:8080")
        self.assertTrue(bare_has_cred)

        clean_url, clean_has_cred = sanitize_url("http://127.0.0.1:10809")
        self.assertEqual(clean_url, "http://127.0.0.1:10809")
        self.assertFalse(clean_has_cred)

    def test_parse_wininet_multi_protocol_and_ipv6(self) -> None:
        eps = parse_wininet_proxy_server("http=127.0.0.1:10809;socks=[::1]:10808")
        self.assertEqual(
            [(e.protocol_key, e.host, e.port, e.scope) for e in eps],
            [
                ("http", "127.0.0.1", 10809, "loopback"),
                ("socks", "::1", 10808, "loopback"),
            ],
        )

        bare = parse_wininet_proxy_server("127.0.0.1:7890")
        self.assertEqual(len(bare), 1)
        self.assertEqual(bare[0].protocol_key, "")
        self.assertEqual(bare[0].scheme, "http")
        self.assertEqual(bare[0].host, "127.0.0.1")
        self.assertEqual(bare[0].port, 7890)
        self.assertEqual(bare[0].scope, "loopback")
        self.assertFalse(bare[0].has_credentials)

        cred_eps = parse_wininet_proxy_server("http=alice:pass@127.0.0.1:10809;")
        self.assertEqual(len(cred_eps), 1)
        self.assertTrue(cred_eps[0].has_credentials)
        self.assertNotIn("alice", cred_eps[0].raw_redacted)
        self.assertNotIn("pass", cred_eps[0].raw_redacted)
        self.assertIn("***@127.0.0.1:10809", cred_eps[0].raw_redacted)

    def test_non_loopback_scope_detection(self) -> None:
        ep = parse_proxy_endpoint("http://192.168.1.2:7890", source="env")
        self.assertIsNotNone(ep)
        assert ep is not None
        self.assertEqual(ep.scope, "lan_or_external")
        self.assertFalse(is_loopback_host("192.168.1.2"))
        self.assertFalse(is_loopback_host("0.0.0.0"))
        self.assertFalse(is_loopback_host("::"))

        for host in ("127.0.0.1", "127.0.0.2", "localhost", "LOCALHOST", "::1", "[::1]"):
            self.assertTrue(is_loopback_host(host), msg=f"expected loopback for {host}")

        for raw in ("http://127.0.0.1:7890", "http://localhost:7890", "socks5://[::1]:10808"):
            local_ep = parse_proxy_endpoint(raw, source="env")
            self.assertIsNotNone(local_ep)
            assert local_ep is not None
            self.assertEqual(local_ep.scope, "loopback")

    def test_tier2_share_safe_redacts_username_hostname_and_internal_domains(self) -> None:
        sample = {
            "meta": {"hostname": "DESKTOP-WORK01"},
            "l2": {
                "layers": [
                    {
                        "layer": "npm",
                        "bypass": ["localhost", "127.0.0.1", "*.corp.internal", "github.com", "<local>"],
                        "details": {
                            "config_path": r"C:\Users\TestUser\.npmrc",
                            "raw_note": "host DESKTOP-WORK01 via http://alice:s3cr3t@git.corp.local:8080 and http://wiki.corp.internal:9000",
                            "doc_link": "https://example.com/foo.local",
                        },
                    }
                ]
            },
            "l4": {
                "hosts_entries": [
                    {"host": "gitlab.corp.local", "ip": "10.0.0.8"},
                    {"host": "www.baidu.com", "ip": "110.242.68.66"},
                    {"host": "localhost", "ip": "127.0.0.1"},
                ],
                "resolutions": [
                    {"domain": "www.baidu.com", "ips": ["110.242.68.66"], "is_fake_ip": False},
                    {"domain": "github.com", "ips": ["20.205.243.166"], "is_fake_ip": False},
                    {"domain": "www.cloudflare.com", "ips": ["104.16.132.229"], "is_fake_ip": False},
                    {"domain": "intranet.mycompany.example", "ips": ["10.1.2.3"], "is_fake_ip": False},
                ],
            },
        }

        tier1 = sanitize_report_dict(sample, share_safe=False)
        self.assertEqual(tier1["meta"]["hostname"], "DESKTOP-WORK01")
        self.assertEqual(tier1["l2"]["layers"][0]["details"]["config_path"], r"C:\Users\TestUser\.npmrc")
        self.assertIn("http://***@git.corp.local:8080", tier1["l2"]["layers"][0]["details"]["raw_note"])
        self.assertNotIn("s3cr3t", tier1["l2"]["layers"][0]["details"]["raw_note"])

        out = sanitize_report_dict(sample, share_safe=True)
        # Input must not be mutated.
        self.assertEqual(sample["meta"]["hostname"], "DESKTOP-WORK01")
        self.assertEqual(out["meta"]["hostname"], "<HOSTNAME>")
        self.assertIn(r"C:\Users\<USER>\.npmrc", out["l2"]["layers"][0]["details"]["config_path"])
        self.assertIn("<HOSTNAME>", out["l2"]["layers"][0]["details"]["raw_note"])
        self.assertNotIn("s3cr3t", out["l2"]["layers"][0]["details"]["raw_note"])
        self.assertIn("http://***@<INTERNAL_DOMAIN>:8080", out["l2"]["layers"][0]["details"]["raw_note"])
        self.assertIn("http://<INTERNAL_DOMAIN>:9000", out["l2"]["layers"][0]["details"]["raw_note"])
        self.assertEqual(out["l2"]["layers"][0]["details"]["doc_link"], "https://example.com/foo.local")

        bypass = out["l2"]["layers"][0]["bypass"]
        self.assertIn("localhost", bypass)
        self.assertIn("127.0.0.1", bypass)
        self.assertIn("github.com", bypass)
        self.assertIn("<local>", bypass)
        self.assertIn("<INTERNAL_DOMAIN>", bypass)
        self.assertNotIn("*.corp.internal", bypass)

        hosts = out["l4"]["hosts_entries"]
        self.assertEqual(hosts[0]["host"], "<INTERNAL_DOMAIN>")
        self.assertEqual(hosts[1]["host"], "www.baidu.com")
        self.assertEqual(hosts[2]["host"], "localhost")

        resolutions = out["l4"]["resolutions"]
        self.assertEqual(resolutions[0]["domain"], "www.baidu.com")
        self.assertEqual(resolutions[1]["domain"], "github.com")
        self.assertEqual(resolutions[2]["domain"], "www.cloudflare.com")
        self.assertEqual(resolutions[3]["domain"], "<INTERNAL_DOMAIN>")

        # Path redaction leaves system Public/Default directories intact.
        self.assertEqual(sanitize_path_for_share(r"C:\Users\Public\Documents\a.txt"), r"C:\Users\Public\Documents\a.txt")
        self.assertEqual(sanitize_path_for_share(r"c:/Users/Alice/.pip/pip.ini"), r"c:/Users/<USER>/.pip/pip.ini")

    def test_diagnostic_report_to_dict_serializes_nested_dataclasses(self) -> None:
        ep = ProxyEndpoint(
            raw_redacted="http://127.0.0.1:10809",
            scheme="http",
            host="127.0.0.1",
            port=10809,
            scope="loopback",
            has_credentials=False,
            source="wininet",
            protocol_key="http",
        )
        port = ListeningPort(
            address="127.0.0.1",
            port=10809,
            pid=1234,
            process_name="xray.exe",
            is_proxy_process=True,
            protocols=["http", "socks5"],
        )
        report = DiagnosticReport(
            meta={"version": "1.0.0", "hostname": "TEST-PC"},
            l1=L1Result(
                processes=[ProcessInfo(pid=1234, name="xray.exe")],
                listening_ports=[port],
                active_proxy_ports=[port],
                status="ok",
            ),
            l2=L2Result(
                layers=[
                    LayerEntry(
                        layer="wininet",
                        enabled=True,
                        endpoints=[ep],
                        bypass=["localhost"],
                        pac_url=None,
                        pac_has_credentials=False,
                        wpad_enabled=False,
                        details={"ProxyEnable": 1},
                        status="ok",
                    )
                ],
                status="ok",
            ),
            l3=L3Result(
                tun_active=False,
                tun_owns_default_route=False,
                has_fake_ip_route=False,
                tun_adapters=[AdapterInfo(name="Ethernet", description="NIC", status="Up", if_index=1, metric=25, category="physical")],
                vpn_adapters=[],
                default_routes=[RouteInfo(destination="0.0.0.0/0", next_hop="192.168.1.1", if_index=1, interface_alias="Ethernet", route_metric=0, interface_metric=25, effective_metric=25)],
                metric_conflicts=[],
                status="ok",
            ),
            l4=L4Result(
                hosts_entries=[{"host": "localhost", "ip": "127.0.0.1"}],
                localhost_ipv6_first=False,
                resolutions=[DnsResolution(domain="github.com", ips=["20.205.243.166"], is_fake_ip=False, duration_ms=12)],
                fake_ip_detected=False,
                fake_ip_stale=False,
                status="ok",
            ),
            l5=L5Result(
                clock=ClockDriftResult(drift_seconds=0.4, source="ntp", status="ok"),
                topology_mode="standard",
                proxy_used="http://127.0.0.1:10809",
                direct_probes=[TargetProbeResult(url="https://www.baidu.com", path="direct", group="domestic", ok=True, status_code=200, latency_ms=40)],
                proxy_probes=[TargetProbeResult(url="https://api.github.com", path="via_proxy", group="international", ok=True, status_code=200, latency_ms=180, proxy_used="http://127.0.0.1:10809")],
                status="ok",
            ),
            findings=[
                Finding(
                    id="ALL_GOOD",
                    severity="info",
                    layer="summary",
                    title="ok",
                    evidence=["probe ok"],
                    explanation="all checks passed",
                    recommended_fix_id=None,
                    manual_steps=[],
                )
            ],
            fix_actions=[
                FixActionSpec(
                    id="flush_dns",
                    title="Flush DNS",
                    description="Run ipconfig /flushdns",
                    safe_auto=True,
                    targets=["dns"],
                )
            ],
            duration_ms=520,
            mode="full",
        )

        payload = report.to_dict()
        self.assertIsInstance(payload, dict)
        self.assertEqual(payload["l1"]["processes"][0]["name"], "xray.exe")
        self.assertEqual(payload["l2"]["layers"][0]["endpoints"][0]["raw_redacted"], "http://127.0.0.1:10809")
        self.assertEqual(payload["l3"]["default_routes"][0]["effective_metric"], 25)
        self.assertEqual(payload["l4"]["resolutions"][0]["domain"], "github.com")
        self.assertEqual(payload["l5"]["clock"]["source"], "ntp")
        self.assertEqual(payload["findings"][0]["id"], "ALL_GOOD")
        self.assertEqual(payload["fix_actions"][0]["safe_auto"], True)
        self.assertEqual(payload["duration_ms"], 520)

    def test_bare_and_wininet_credentials_redacted_in_report_dict(self) -> None:
        sample = {
            "l2": {
                "layers": [
                    {
                        "details": {
                            "ProxyServer": "http=alice:s3cr3t@127.0.0.1:10809;socks=bob:pw@[::1]:10808",
                            "HTTP_PROXY": "http://u1:p1@127.0.0.1:7890",
                            "HTTPS_PROXY": "u2:p2@127.0.0.1:7891",
                            "ALL_PROXY": "socks5://u3:p3@127.0.0.1:10808",
                            "FTP_PROXY": "u4:p4@127.0.0.1:2121",
                            "npm_config_proxy": "http://u5:p5@127.0.0.1:8080",
                            "https-proxy": "http://u6:p6@127.0.0.1:8081",
                            "http.proxy": "http://u7:p7@127.0.0.1:8082",
                            "https.proxy": "http://u8:p8@127.0.0.1:8083",
                        }
                    }
                ]
            },
            "findings": [
                {
                    "evidence": [
                        "alice:s3cr3t@127.0.0.1:10809",
                        "http=carol:pass123@127.0.0.1:8888",
                        "contact admin@example.com for access",
                    ]
                }
            ],
        }
        for share_safe in (False, True):
            out = sanitize_report_dict(sample, share_safe=share_safe)
            details = out["l2"]["layers"][0]["details"]
            self.assertEqual(
                details["ProxyServer"],
                "http=***@127.0.0.1:10809;socks=***@[::1]:10808",
            )
            self.assertEqual(details["HTTP_PROXY"], "http://***@127.0.0.1:7890")
            self.assertEqual(details["HTTPS_PROXY"], "***@127.0.0.1:7891")
            self.assertEqual(details["ALL_PROXY"], "socks5://***@127.0.0.1:10808")
            self.assertEqual(details["FTP_PROXY"], "***@127.0.0.1:2121")
            self.assertEqual(details["npm_config_proxy"], "http://***@127.0.0.1:8080")
            self.assertEqual(details["https-proxy"], "http://***@127.0.0.1:8081")
            self.assertEqual(details["http.proxy"], "http://***@127.0.0.1:8082")
            self.assertEqual(details["https.proxy"], "http://***@127.0.0.1:8083")
            evidence = out["findings"][0]["evidence"]
            self.assertEqual(evidence[0], "***@127.0.0.1:10809")
            self.assertEqual(evidence[1], "http=***@127.0.0.1:8888")
            self.assertEqual(evidence[2], "contact admin@example.com for access")
            serialized = repr(out)
            for secret in ("s3cr3t", "alice", "bob", "carol", "pass123", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"):
                self.assertNotIn(secret, serialized)

    def test_sanitize_path_for_share_multiple_paths_and_trailing_prose(self) -> None:
        self.assertEqual(
            sanitize_path_for_share(r"C:\Users\Alice and C:\Users\Bob\.npmrc"),
            r"C:\Users\<USER> and C:\Users\<USER>\.npmrc",
        )
        self.assertEqual(
            sanitize_path_for_share(r"found in C:\Users\Alice (profile)"),
            r"found in C:\Users\<USER> (profile)",
        )
        self.assertEqual(
            sanitize_path_for_share(r"C:\Users\Default User\AppData\Local"),
            r"C:\Users\Default User\AppData\Local",
        )
        self.assertEqual(
            sanitize_path_for_share(r"C:\Users\John Doe\.npmrc"),
            r"C:\Users\<USER>\.npmrc",
        )
        self.assertEqual(
            sanitize_path_for_share(r"C:/Users/John Doe/.gitconfig"),
            r"C:/Users/<USER>/.gitconfig",
        )
        self.assertEqual(
            sanitize_path_for_share(r"C:\Users\Mary Jane Watson\AppData\Roaming\pip\pip.ini"),
            r"C:\Users\<USER>\AppData\Roaming\pip\pip.ini",
        )
        self.assertEqual(
            sanitize_path_for_share(r"C:\Users\All Users\Documents\file.txt"),
            r"C:\Users\All Users\Documents\file.txt",
        )
        self.assertEqual(
            sanitize_path_for_share(r"C:\Users\Default\AppData\Local"),
            r"C:\Users\Default\AppData\Local",
        )
        self.assertEqual(
            sanitize_path_for_share(r"C:\Users\<USER>\.npmrc"),
            r"C:\Users\<USER>\.npmrc",
        )

    def test_tier2_share_safe_redacts_schemeless_corporate_proxy_hostnames_and_preserves_public_and_timestamps(self) -> None:
        sample = {
            "meta": {
                "timestamp": "2026-12-28T13:11:28Z",
                "hostname": "CORP-LAPTOP",
                "active_proxy": "proxy.acme-corp.com:8080",
            },
            "l2": {
                "layers": [
                    {
                        "layer": "wininet",
                        "endpoints": [
                            {"raw_redacted": "proxy.acme-corp.com:8080", "host": "proxy.acme-corp.com"},
                            {"raw_redacted": "***@proxy.acme-corp.com:8080", "host": "proxy.acme-corp.com"},
                            {"raw_redacted": "127.0.0.1:7890", "host": "127.0.0.1"},
                        ],
                        "details": {
                            "user": {
                                "HTTP_PROXY": "proxy.acme-corp.com:8080",
                                "HTTPS_PROXY": "alice:pw@proxy.acme-corp.com:8443",
                            }
                        },
                    },
                    {
                        "layer": "npm",
                        "details": {
                            "config_path": r"C:\Users\John Doe\.npmrc",
                            "entries": {
                                "proxy": "proxy.acme-corp.com:8080",
                                "https-proxy": "corpproxy:3128",
                            },
                        },
                    },
                    {
                        "layer": "git",
                        "details": {
                            "entries": [
                                {"scope": "global", "key": "http.proxy", "value": "proxy.acme-corp.com:8080"},
                                {"scope": "global", "key": "https.proxy", "value": "***@proxy.acme-corp.com:8443"},
                            ]
                        },
                    },
                    {
                        "layer": "pip",
                        "details": {
                            "entries": [
                                {"config_path": r"C:\Users\John Doe\pip\pip.ini", "value": "proxy.acme-corp.com:8080"}
                            ]
                        },
                    },
                ]
            },
            "findings": [
                {
                    "evidence": [
                        "受保护非回环代理 (env:user:HTTP_PROXY): proxy.acme-corp.com:8080",
                        "受保护非回环代理 (git:global:https.proxy): ***@proxy.acme-corp.com:8443",
                        "public benchmark api.github.com:443 at 12:34:56 and localhost:7890",
                        r"C:\Users\John Doe\.npmrc and C:\Users\Alice and C:\Users\Bob\.npmrc",
                    ]
                }
            ],
        }
        out = sanitize_report_dict(sample, share_safe=True)
        serialized = repr(out)
        self.assertNotIn("acme-corp.com", serialized)
        self.assertNotIn("corpproxy", serialized)
        self.assertNotIn("John Doe", serialized)
        self.assertNotIn("alice:pw", serialized)

        self.assertEqual(out["meta"]["timestamp"], "2026-12-28T13:11:28Z")
        self.assertEqual(out["meta"]["active_proxy"], "<INTERNAL_DOMAIN>:8080")
        wininet_eps = out["l2"]["layers"][0]["endpoints"]
        self.assertEqual(wininet_eps[0]["raw_redacted"], "<INTERNAL_DOMAIN>:8080")
        self.assertEqual(wininet_eps[1]["raw_redacted"], "***@<INTERNAL_DOMAIN>:8080")
        self.assertEqual(wininet_eps[2]["raw_redacted"], "127.0.0.1:7890")
        self.assertEqual(out["l2"]["layers"][0]["details"]["user"]["HTTP_PROXY"], "<INTERNAL_DOMAIN>:8080")
        self.assertEqual(out["l2"]["layers"][0]["details"]["user"]["HTTPS_PROXY"], "***@<INTERNAL_DOMAIN>:8443")
        self.assertEqual(out["l2"]["layers"][1]["details"]["config_path"], r"C:\Users\<USER>\.npmrc")
        self.assertEqual(out["l2"]["layers"][1]["details"]["entries"]["proxy"], "<INTERNAL_DOMAIN>:8080")
        self.assertEqual(out["l2"]["layers"][1]["details"]["entries"]["https-proxy"], "<INTERNAL_DOMAIN>:3128")
        self.assertEqual(out["l2"]["layers"][2]["details"]["entries"][0]["value"], "<INTERNAL_DOMAIN>:8080")
        self.assertEqual(out["l2"]["layers"][2]["details"]["entries"][1]["value"], "***@<INTERNAL_DOMAIN>:8443")
        self.assertEqual(out["l2"]["layers"][3]["details"]["entries"][0]["value"], "<INTERNAL_DOMAIN>:8080")
        evidence = out["findings"][0]["evidence"]
        self.assertEqual(evidence[0], "受保护非回环代理 (env:user:HTTP_PROXY): <INTERNAL_DOMAIN>:8080")
        self.assertEqual(evidence[1], "受保护非回环代理 (git:global:https.proxy): ***@<INTERNAL_DOMAIN>:8443")
        self.assertEqual(evidence[2], "public benchmark api.github.com:443 at 12:34:56 and localhost:7890")
        self.assertEqual(evidence[3], r"C:\Users\<USER>\.npmrc and C:\Users\<USER> and C:\Users\<USER>\.npmrc")

        # Also check idempotency of Tier-2 sanitization
        self.assertEqual(sanitize_report_dict(out, share_safe=True), out)

    def test_blob_has_credentials_detects_embedded_credentials_in_binary_blob(self) -> None:
        self.assertFalse(blob_has_credentials(None))
        self.assertFalse(blob_has_credentials(b"\x46\x00\x00\x00\x05\x00\x00\x00\x0b\x00\x00\x00\x0f\x00\x00\x00127.0.0.1:10809"))
        self.assertTrue(
            blob_has_credentials(
                b"\x46\x00\x00\x00\x05\x00\x00\x00\x0b\x00\x00\x00\x2c\x00\x00\x00"
                b"http://alice:TopSecretPass99@127.0.0.1:10809\x00\x00\x00\x00"
            )
        )
        self.assertTrue(
            blob_has_credentials(
                b"\x46\x00\x00\x00\x01\x00\x00\x00\x0b\x00\x00\x00"
                b"http=alice:TopSecretPass99@127.0.0.1:10809;socks=127.0.0.1:10808"
            )
        )

    def test_tier2_share_safe_redacts_non_public_url_hosts_in_evidence_and_details(self) -> None:
        sample = {
            "l2": {
                "layers": [
                    {
                        "details": {
                            "HTTP_PROXY": "http://proxy.secretcorp.com:8080",
                            "ProxyServer": "http=proxy.secretcorp.com:8080;socks=127.0.0.1:10808",
                            "doc_link": "https://example.com/foo.local",
                        }
                    }
                ]
            },
            "findings": [
                {
                    "evidence": [
                        "failed via http://proxy.secretcorp.com:8080",
                        "ok via https://api.github.com/zen",
                    ]
                }
            ],
        }
        out = sanitize_report_dict(sample, share_safe=True)
        details = out["l2"]["layers"][0]["details"]
        self.assertEqual(details["HTTP_PROXY"], "http://<INTERNAL_DOMAIN>:8080")
        self.assertEqual(
            details["ProxyServer"],
            "http=<INTERNAL_DOMAIN>:8080;socks=127.0.0.1:10808",
        )
        self.assertEqual(details["doc_link"], "https://example.com/foo.local")
        evidence = out["findings"][0]["evidence"]
        self.assertEqual(evidence[0], "failed via http://<INTERNAL_DOMAIN>:8080")
        self.assertEqual(evidence[1], "ok via https://api.github.com/zen")

    def test_windows_system_adapter_run_command_uses_devnull_stdin(self) -> None:
        adapter = WindowsSystemAdapter()
        fake_proc = subprocess.CompletedProcess(args=["cmd"], returncode=0, stdout=b"ok", stderr=b"")
        with mock.patch("proxylens.sysadapter.subprocess.run", return_value=fake_proc) as mocked_run:
            res = adapter.run_command(["cmd", "/c", "echo", "ok"], timeout=2.0)
        self.assertEqual(res.stdout, "ok")
        self.assertEqual(mocked_run.call_args.kwargs.get("stdin"), subprocess.DEVNULL)

    def test_cp936_output_on_non_chinese_windows(self) -> None:
        adapter = WindowsSystemAdapter()
        msg = "当前 WinHTTP 代理服务器设置"
        err = "连接失败"
        args = ["netsh", "winhttp", "show", "proxy"]
        for preferred in ("cp1252", "cp437", "utf-8", "gbk"):
            with self.subTest(preferred=preferred), mock.patch(
                "proxylens.sysadapter.locale.getpreferredencoding", return_value=preferred
            ), mock.patch("proxylens.sysadapter.subprocess.run") as run:
                run.return_value = subprocess.CompletedProcess(
                    args, 1, msg.encode("cp936"), err.encode("utf-8-sig")
                )
                result = adapter.run_command(args)
                self.assertEqual((result.stdout, result.stderr), (msg, err))
                run.side_effect = subprocess.TimeoutExpired(
                    args, 1, output=msg.encode("utf-8"), stderr=err.encode("cp936")
                )
                result = adapter.run_command(args)
                self.assertTrue(result.timed_out)
                self.assertEqual((result.stdout, result.stderr), (msg, err))

    def test_windows_decode_preserves_local_text_and_handles_bad_input(self) -> None:
        decode = WindowsSystemAdapter.decode_bytes
        with mock.patch("proxylens.sysadapter.locale.getpreferredencoding", return_value="cp1252"):
            self.assertEqual(decode(b""), "")
            for text in ("Café", "réseau", "proxy – actif"):
                self.assertEqual(decode(text.encode("cp1252")), text)
            self.assertEqual(decode("中文".encode("cp936")), "中文")
        with mock.patch("proxylens.sysadapter.locale.getpreferredencoding", return_value="cp932"):
            self.assertEqual(decode("接続設定".encode("cp932")), "接続設定")
        with mock.patch("proxylens.sysadapter.locale.getpreferredencoding", return_value="unknown"):
            self.assertEqual(decode(b"\xff"), "\ufffd")

    def test_windows_system_adapter_command_timeout_and_cp936_decode(self) -> None:
        adapter = WindowsSystemAdapter()
        self.assertIsInstance(adapter, SystemAdapter)

        timeout_res = adapter.run_command(
            [sys.executable, "-c", "import time; time.sleep(3)"],
            timeout=0.3,
        )
        self.assertIsInstance(timeout_res, CommandResult)
        self.assertTrue(timeout_res.timed_out)

        gbk_bytes = "当前 WinHTTP 代理服务器设置".encode("cp936")
        decoded = adapter.decode_bytes(gbk_bytes)
        self.assertEqual(decoded, "当前 WinHTTP 代理服务器设置")

        utf8_bytes = "当前 WinHTTP 代理服务器设置".encode("utf-8")
        self.assertEqual(adapter.decode_bytes(utf8_bytes), "当前 WinHTTP 代理服务器设置")


if __name__ == "__main__":
    unittest.main()
