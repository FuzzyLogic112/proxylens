from __future__ import annotations

from collections.abc import Sequence
import io
import json
from pathlib import Path
import tempfile
import unittest
from typing import Any

from proxylens import __version__
from proxylens.models import (
    DiagnosticReport,
    Finding,
    FixActionSpec,
    L1Result,
    L2Result,
    LayerEntry,
    ProxyEndpoint,
)
from proxylens.sysadapter import CommandResult, SystemAdapter


class FakeCliAdapter(SystemAdapter):
    def __init__(
        self,
        *,
        wininet: dict[str, Any] | None = None,
        user_env: dict[str, str] | None = None,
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
        self.commands: list[list[str]] = []
        self.refresh_calls = 0

    def platform_name(self) -> str:
        return "win32"

    def run_command(self, args: Sequence[str], timeout: float = 3.0) -> CommandResult:
        cmd = list(args)
        self.commands.append(cmd)
        if cmd == ["ipconfig", "/flushdns"]:
            return CommandResult(returncode=0, stdout="Successfully flushed DNS", stderr="")
        if len(cmd) >= 4 and cmd[:3] == ["git", "config", "--global"] and cmd[3] == "--get-all":
            return CommandResult(returncode=1, stdout="", stderr="")
        return CommandResult(returncode=0, stdout="", stderr="")

    def read_wininet_settings(self) -> dict[str, Any]:
        return dict(self.wininet)

    def write_wininet_settings(self, values: dict[str, Any]) -> None:
        for key, value in values.items():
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
        return "OFFICE-PC-99"


def _make_sample_report(mode: str = "full") -> DiagnosticReport:
    return DiagnosticReport(
        meta={
            "version": __version__,
            "timestamp": "2026-12-28T00:00:00+00:00",
            "platform": "win32",
            "hostname": "OFFICE-PC-99",
            "mode": mode,
            "active_proxy": "http://alice:topsecret@127.0.0.1:7890",
        },
        l1=L1Result(processes=[], listening_ports=[], active_proxy_ports=[], status="warn", note="zombie"),
        l2=L2Result(
            layers=[
                LayerEntry(
                    layer="wininet",
                    enabled=True,
                    endpoints=[
                        ProxyEndpoint(
                            raw_redacted="http://alice:topsecret@127.0.0.1:7890",
                            scheme="http",
                            host="127.0.0.1",
                            port=7890,
                            scope="loopback",
                            has_credentials=True,
                            source="wininet",
                        )
                    ],
                    bypass=["localhost", "secret-corp.internal"],
                    details={"config_path": r"C:\Users\AlicePrivate\AppData\Local\tool.ini"},
                    status="warn",
                    note="dead loopback port",
                )
            ],
            status="warn",
        ),
        l3=None,
        l4=None,
        l5=None,
        findings=[
            Finding(
                id="zombie_sysproxy",
                severity="critical",
                layer="wininet",
                title="系统代理指向未监听的本地端口",
                evidence=["http://alice:topsecret@127.0.0.1:7890"],
                explanation="WinINet 启用了 127.0.0.1:7890，但端口未监听。",
                recommended_fix_id="clear_zombie_sysproxy",
                manual_steps=["关闭系统代理或启动代理客户端"],
            )
        ],
        fix_actions=[
            FixActionSpec(
                id="clear_zombie_sysproxy",
                title="清理失效系统代理",
                description="关闭指向未监听回环端口的 ProxyEnable",
                safe_auto=True,
                targets=["wininet:ProxyEnable"],
            )
        ],
        duration_ms=45,
        mode=mode,  # type: ignore[arg-type]
    )


class CliTests(unittest.TestCase):
    def test_cli_check_json_and_html_share_safe_flags(self) -> None:
        from proxylens.cli import format_report_text, main

        captured_kwargs: dict[str, Any] = {}

        def fake_diagnose(**kwargs: Any) -> DiagnosticReport:
            captured_kwargs.update(kwargs)
            return _make_sample_report("full")

        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "out" / "report.html"
            stdout = io.StringIO()
            stderr = io.StringIO()
            rc = main(
                [
                    "check",
                    "--proxy",
                    "http://127.0.0.1:7890",
                    "--targets",
                    "https://github.com,https://cloudflare.com",
                    "--direct-targets",
                    "https://www.baidu.com",
                    "--no-direct-baseline",
                    "--json",
                    "--html",
                    str(html_path),
                    "--share-safe",
                ],
                adapter=FakeCliAdapter(),
                diagnose_fn=fake_diagnose,
                stdout=stdout,
                stderr=stderr,
            )

            self.assertEqual(rc, 0)
            self.assertEqual(captured_kwargs["proxy_override"], "http://127.0.0.1:7890")
            self.assertEqual(
                captured_kwargs["proxy_targets"],
                ["https://github.com", "https://cloudflare.com"],
            )
            self.assertEqual(captured_kwargs["direct_targets"], ["https://www.baidu.com"])
            self.assertTrue(captured_kwargs["no_direct_baseline"])

            # stdout must be strictly valid JSON and Tier-2 redacted.
            out_text = stdout.getvalue()
            payload = json.loads(out_text)
            self.assertEqual(payload["meta"]["active_proxy"], "http://***@127.0.0.1:7890")
            self.assertNotIn("topsecret", out_text)
            self.assertNotIn("AlicePrivate", out_text)
            self.assertNotIn("OFFICE-PC-99", out_text)
            self.assertNotIn("secret-corp.internal", out_text)

            # HTML file must be written offline and Tier-2 redacted with zero external links.
            self.assertTrue(html_path.is_file())
            html_text = html_path.read_text(encoding="utf-8")
            self.assertNotIn("topsecret", html_text)
            self.assertNotIn("AlicePrivate", html_text)
            self.assertNotIn("OFFICE-PC-99", html_text)
            self.assertNotIn("secret-corp.internal", html_text)
            self.assertNotIn("https://cdn.", html_text)

            plain = format_report_text(payload, use_color=False)
            self.assertNotIn("\x1b[", plain)
            self.assertIn("系统代理指向未监听的本地端口", plain)

    def test_cli_layers_fast_subcommand(self) -> None:
        from proxylens.cli import main

        called = False

        def fake_layers(**kwargs: Any) -> DiagnosticReport:
            nonlocal called
            called = True
            return _make_sample_report("layers_fast")

        adapter = FakeCliAdapter()
        stdout = io.StringIO()
        stderr = io.StringIO()
        rc = main(
            ["layers", "--json", "--no-color"],
            adapter=adapter,
            layers_fn=fake_layers,
            stdout=stdout,
            stderr=stderr,
        )
        self.assertEqual(rc, 0)
        self.assertTrue(called)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data["mode"], "layers_fast")
        self.assertNotIn("topsecret", stdout.getvalue())
        # Ensure no PowerShell command was invoked.
        for cmd in adapter.commands:
            self.assertNotIn("powershell", cmd[0].lower())

    def test_cli_fix_list_and_apply_requires_yes_flag(self) -> None:
        from proxylens.cli import main

        adapter = FakeCliAdapter()
        with tempfile.TemporaryDirectory() as tmp:
            # --list succeeds without mutating state.
            list_out = io.StringIO()
            rc_list = main(
                ["fix", "--list", "--snapshot-dir", tmp, "--json"],
                adapter=adapter,
                diagnose_fn=lambda **_: _make_sample_report("full"),
                stdout=list_out,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_list, 0)
            listed = json.loads(list_out.getvalue())
            self.assertEqual(listed["fix_actions"][0]["id"], "clear_zombie_sysproxy")
            self.assertEqual(adapter.wininet["ProxyEnable"], 1)

            # --apply WITHOUT --yes MUST refuse with non-zero exit code and zero mutations.
            deny_out = io.StringIO()
            deny_err = io.StringIO()
            rc_deny = main(
                ["fix", "--apply", "clear_zombie_sysproxy", "--snapshot-dir", tmp],
                adapter=adapter,
                diagnose_fn=lambda **_: _make_sample_report("full"),
                stdout=deny_out,
                stderr=deny_err,
            )
            self.assertNotEqual(rc_deny, 0)
            self.assertIn("--yes", deny_err.getvalue() + deny_out.getvalue())
            self.assertEqual(adapter.wininet["ProxyEnable"], 1)
            self.assertEqual(list(Path(tmp).glob("*.json")), [])

            # --apply WITH --yes succeeds, writes snapshot, and mutates adapter.
            apply_out = io.StringIO()
            rc_apply = main(
                ["fix", "--apply", "clear_zombie_sysproxy", "--yes", "--snapshot-dir", tmp, "--json"],
                adapter=adapter,
                diagnose_fn=lambda **_: _make_sample_report("full"),
                stdout=apply_out,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_apply, 0)
            apply_payload = json.loads(apply_out.getvalue())
            self.assertTrue(apply_payload["ok"])
            self.assertEqual(adapter.wininet["ProxyEnable"], 0)
            self.assertEqual(len(list(Path(tmp).glob("*.json"))), 1)

    def test_cli_snapshots_and_rollback(self) -> None:
        from proxylens.cli import main

        adapter = FakeCliAdapter()
        with tempfile.TemporaryDirectory() as tmp:
            apply_out = io.StringIO()
            rc_apply = main(
                ["fix", "--apply", "clear_zombie_sysproxy", "--yes", "--snapshot-dir", tmp, "--json"],
                adapter=adapter,
                diagnose_fn=lambda **_: _make_sample_report("full"),
                stdout=apply_out,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_apply, 0)
            self.assertEqual(adapter.wininet["ProxyEnable"], 0)

            snaps_out = io.StringIO()
            rc_snaps = main(
                ["snapshots", "--snapshot-dir", tmp, "--json"],
                adapter=adapter,
                stdout=snaps_out,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_snaps, 0)
            snaps = json.loads(snaps_out.getvalue())["snapshots"]
            self.assertEqual(len(snaps), 1)
            snap_path = snaps[0]["path"]

            rb_out = io.StringIO()
            rc_rb = main(
                ["rollback", snap_path, "--json"],
                adapter=adapter,
                stdout=rb_out,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc_rb, 0)
            rb_payload = json.loads(rb_out.getvalue())
            self.assertTrue(rb_payload["ok"])
            self.assertEqual(adapter.wininet["ProxyEnable"], 1)

    def test_cli_formats_manual_steps_layer_notes_and_redacts_refusal_stderr(self) -> None:
        from proxylens.cli import format_report_text, main

        report_dict = _make_sample_report("full").to_dict()
        report_dict["l2"]["note"] = "L2 summary note: check conflicts"
        report_dict["l5"] = {
            "clock": {"drift_seconds": 0.12345678912345678, "source": "sntp", "status": "ok", "note": ""},
            "topology_mode": "standard",
            "proxy_used": "http://127.0.0.1:7890",
            "direct_probes": [],
            "proxy_probes": [],
            "status": "warn",
            "note": "L5 connectivity note: baseline skipped",
        }
        rendered = format_report_text(report_dict, use_color=False)
        self.assertIn("时钟偏移=+0.1s", rendered)
        self.assertNotIn("0.12345678912345678", rendered)
        self.assertIn("dead loopback port", rendered)
        self.assertIn("L2 summary note: check conflicts", rendered)
        self.assertIn("L5 connectivity note: baseline skipped", rendered)
        self.assertIn("手工操作：", rendered)
        self.assertIn("关闭系统代理或启动代理客户端", rendered)

        err_buf = io.StringIO()
        out_buf = io.StringIO()
        rc = main(
            ["fix", "--apply", "http://bob:leakpass@127.0.0.1:7890"],
            adapter=FakeCliAdapter(),
            stdout=out_buf,
            stderr=err_buf,
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("--yes", err_buf.getvalue())
        self.assertNotIn("leakpass", err_buf.getvalue())
        self.assertIn("***@127.0.0.1:7890", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
