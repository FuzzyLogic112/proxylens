from __future__ import annotations

from collections.abc import Sequence
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock
from typing import Any

from proxylens.fixer import (
    ALLOWED_FIX_IDS,
    apply_fix,
    default_snapshot_dir,
    list_snapshots,
    rollback_snapshot,
)
from proxylens.models import (
    DiagnosticReport,
    FixActionSpec,
    L1Result,
    L2Result,
    LayerEntry,
    ListeningPort,
    ProxyEndpoint,
)
from proxylens.sysadapter import CommandResult, SystemAdapter


class FakeFixAdapter(SystemAdapter):
    """Hermetic in-memory SystemAdapter recording mutations and snapshot ordering."""

    def __init__(
        self,
        *,
        wininet: dict[str, Any] | None = None,
        user_env: dict[str, str] | None = None,
        system_env: dict[str, str] | None = None,
        git_global: dict[str, list[str]] | None = None,
        on_mutate: Any = None,
        flush_dns_result: CommandResult | None = None,
        git_get_error: dict[str, CommandResult] | None = None,
    ) -> None:
        self.wininet: dict[str, Any] = {
            "ProxyEnable": 0,
            "ProxyServer": None,
            "ProxyOverride": None,
            "AutoConfigURL": None,
            "DefaultConnectionSettings": None,
        }
        if wininet:
            self.wininet.update(wininet)
        self.env_vars: dict[str, dict[str, str]] = {
            "process": {},
            "user": dict(user_env or {}),
            "system": dict(system_env or {}),
        }
        self.git_global: dict[str, list[str]] = {
            k: list(v) for k, v in (git_global or {}).items()
        }
        self.on_mutate = on_mutate
        self.flush_dns_result = flush_dns_result or CommandResult(
            returncode=0, stdout="Successfully flushed the DNS Resolver Cache.\n", stderr=""
        )
        self.git_get_error = dict(git_get_error or {})
        self.commands: list[tuple[list[str], float]] = []
        self.wininet_writes: list[dict[str, Any]] = []
        self.env_writes: list[tuple[str, str | None]] = []
        self.refresh_count = 0

    def _notify_mutate(self, op: str) -> None:
        if self.on_mutate is not None:
            self.on_mutate(op)

    def platform_name(self) -> str:
        return "win32"

    def run_command(self, args: Sequence[str], timeout: float = 3.0) -> CommandResult:
        cmd = list(args)
        self.commands.append((cmd, timeout))
        if cmd == ["ipconfig", "/flushdns"]:
            self._notify_mutate("flush_dns")
            return self.flush_dns_result

        if len(cmd) >= 4 and cmd[:3] == ["git", "config", "--global"]:
            flag = cmd[3]
            if flag == "--get-all" and len(cmd) == 5:
                key = cmd[4]
                if key in self.git_get_error:
                    return self.git_get_error[key]
                vals = self.git_global.get(key)
                if not vals:
                    return CommandResult(returncode=1, stdout="", stderr="")
                return CommandResult(returncode=0, stdout="\n".join(vals) + "\n", stderr="")
            if flag == "--unset-all" and len(cmd) == 5:
                key = cmd[4]
                self._notify_mutate(f"git:unset-all:{key}")
                if key not in self.git_global:
                    return CommandResult(returncode=5, stdout="", stderr="")
                self.git_global.pop(key, None)
                return CommandResult(returncode=0, stdout="", stderr="")
            if flag == "--replace-all" and len(cmd) == 6:
                key, value = cmd[4], cmd[5]
                self._notify_mutate(f"git:replace-all:{key}")
                self.git_global[key] = [value]
                return CommandResult(returncode=0, stdout="", stderr="")
            if flag == "--add" and len(cmd) == 6:
                key, value = cmd[4], cmd[5]
                self._notify_mutate(f"git:add:{key}")
                self.git_global.setdefault(key, []).append(value)
                return CommandResult(returncode=0, stdout="", stderr="")
            if len(cmd) == 5 and not flag.startswith("-"):
                key, value = cmd[3], cmd[4]
                self._notify_mutate(f"git:set:{key}")
                existing = self.git_global.get(key, [])
                if len(existing) > 1:
                    return CommandResult(
                        returncode=5,
                        stdout="",
                        stderr="warning: key has multiple values",
                    )
                self.git_global[key] = [value]
                return CommandResult(returncode=0, stdout="", stderr="")

        return CommandResult(returncode=1, stdout="", stderr=f"unexpected command: {cmd}")

    def read_wininet_settings(self) -> dict[str, Any]:
        return dict(self.wininet)

    def write_wininet_settings(self, values: dict[str, Any]) -> None:
        self._notify_mutate("write_wininet_settings")
        self.wininet_writes.append(dict(values))
        for k, v in values.items():
            self.wininet[k] = v

    def read_env_vars(self) -> dict[str, dict[str, str]]:
        return {scope: dict(vals) for scope, vals in self.env_vars.items()}

    def write_user_env_var(self, name: str, value: str | None) -> None:
        self._notify_mutate(f"write_user_env_var:{name}")
        self.env_writes.append((name, value))
        if value is None:
            self.env_vars["user"].pop(name, None)
        else:
            self.env_vars["user"][name] = value

    def read_file_text(self, path: str) -> str | None:
        return None

    def broadcast_proxy_refresh(self) -> None:
        self._notify_mutate("broadcast_proxy_refresh")
        self.refresh_count += 1

    def resolve_host(self, hostname: str) -> list[str]:
        return []

    def hostname(self) -> str:
        return "TEST-HOST"


def _make_report(
    *,
    listening_ports: list[ListeningPort] | None = None,
    active_proxy_ports: list[ListeningPort] | None = None,
    wininet_layer: LayerEntry | None = None,
    env_layer: LayerEntry | None = None,
    git_layer: LayerEntry | None = None,
    fix_actions: list[FixActionSpec] | None = None,
) -> DiagnosticReport:
    listening = list(listening_ports or [])
    active = (
        list(active_proxy_ports)
        if active_proxy_ports is not None
        else [p for p in listening if p.protocols]
    )
    l1 = L1Result(
        processes=[],
        listening_ports=listening,
        active_proxy_ports=active,
        status="ok" if active else "info",
    )
    by_name: dict[str, LayerEntry] = {}
    if wininet_layer is not None:
        by_name["wininet"] = wininet_layer
    if env_layer is not None:
        by_name["env"] = env_layer
    if git_layer is not None:
        by_name["git"] = git_layer
    layers = [
        by_name.get(name, LayerEntry(layer=name, enabled=False, endpoints=[]))
        for name in ("wininet", "winhttp", "env", "git", "npm", "pip", "wsl2")
    ]
    return DiagnosticReport(
        meta={"version": "0.1.0", "hostname": "TEST-HOST"},
        l1=l1,
        l2=L2Result(layers=layers, status="ok"),
        l3=None,
        l4=None,
        l5=None,
        findings=[],
        fix_actions=list(fix_actions or []),
        duration_ms=10,
    )


def _active_port(
    port: int,
    *,
    address: str = "127.0.0.1",
    protocols: list[str] | None = None,
) -> ListeningPort:
    return ListeningPort(
        address=address,
        port=port,
        pid=1234,
        process_name="mihomo.exe",
        is_proxy_process=True,
        protocols=list(protocols if protocols is not None else ["http", "socks5"]),
    )


def _dir_has_text(directory: Path, needle: str) -> bool:
    if not directory.exists():
        return False
    for path in directory.rglob("*"):
        if path.is_file() and needle in path.read_text(encoding="utf-8", errors="replace"):
            return True
    return False


def _make_wininet_conn_blob(
    flags: int,
    *,
    proxy: str = "",
    bypass: str = "",
    pac: str = "",
) -> bytes:
    """Build a realistic Windows DefaultConnectionSettings binary blob."""
    parts = [struct.pack("<III", 0x46, 5, flags)]
    for text in (proxy, bypass, pac):
        raw = text.encode("ascii")
        parts.append(struct.pack("<I", len(raw)))
        parts.append(raw)
    parts.append(b"\x00" * 32)
    return b"".join(parts)


class TestFixer(unittest.TestCase):
    def test_rejects_unknown_action_id_and_refuses_non_loopback_proxy(self) -> None:
        self.assertEqual(
            ALLOWED_FIX_IDS,
            frozenset(
                {
                    "clear_zombie_sysproxy",
                    "disable_wpad",
                    "flush_dns",
                    "clear_stale_env_proxy",
                    "clear_stale_git_proxy",
                    "sync_git_proxy_to_active",
                }
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"

            # Unknown action_id
            adapter = FakeFixAdapter(wininet={"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890"})
            report = _make_report()
            for bad_id in ("reset_network", "delete_all", ""):
                res = apply_fix(bad_id, adapter, report, snapshot_dir=snap_dir)
                self.assertFalse(res.ok)
                self.assertIsNone(res.snapshot_path)
            self.assertFalse(snap_dir.exists())
            self.assertEqual(adapter.wininet_writes, [])
            self.assertEqual(adapter.refresh_count, 0)

            # Non-loopback WinINet ProxyServer (even when report.fix_actions falsely says safe_auto=True)
            spoofed_fix = FixActionSpec(
                id="clear_zombie_sysproxy",
                title="spoof",
                description="spoof",
                safe_auto=True,
                targets=["ProxyEnable"],
            )
            for corp_server in (
                "192.168.1.2:7890",
                "proxy.corp.com:8080",
                "http=127.0.0.1:7890;https=proxy.corp.com:8080",
                "",
            ):
                corp_adapter = FakeFixAdapter(
                    wininet={"ProxyEnable": 1, "ProxyServer": corp_server}
                )
                res = apply_fix(
                    "clear_zombie_sysproxy",
                    corp_adapter,
                    _make_report(fix_actions=[spoofed_fix]),
                    snapshot_dir=snap_dir,
                )
                self.assertFalse(res.ok, f"should refuse ProxyServer={corp_server!r}")
                self.assertEqual(corp_adapter.wininet_writes, [])
                self.assertEqual(corp_adapter.refresh_count, 0)
            self.assertFalse(snap_dir.exists())

            # Non-loopback PAC URL
            pac_adapter = FakeFixAdapter(
                wininet={"ProxyEnable": 0, "AutoConfigURL": "http://proxy.corp.com/wpad.dat"}
            )
            res = apply_fix("clear_zombie_sysproxy", pac_adapter, _make_report(), snapshot_dir=snap_dir)
            self.assertFalse(res.ok)
            self.assertEqual(pac_adapter.wininet_writes, [])
            self.assertFalse(snap_dir.exists())

            # Live listening loopback WinINet proxy must NOT be cleared
            live_adapter = FakeFixAdapter(
                wininet={"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890"}
            )
            res = apply_fix(
                "clear_zombie_sysproxy",
                live_adapter,
                _make_report(listening_ports=[_active_port(7890)]),
                snapshot_dir=snap_dir,
            )
            self.assertFalse(res.ok)
            self.assertEqual(live_adapter.wininet_writes, [])
            self.assertFalse(snap_dir.exists())

            # Non-loopback env + dead loopback system env only -> refuse, never touch system env
            env_adapter = FakeFixAdapter(
                user_env={"HTTP_PROXY": "http://proxy.corp.com:8080"},
                system_env={"HTTPS_PROXY": "http://127.0.0.1:7890"},
            )
            res = apply_fix("clear_stale_env_proxy", env_adapter, _make_report(), snapshot_dir=snap_dir)
            self.assertFalse(res.ok)
            self.assertEqual(env_adapter.env_writes, [])
            self.assertFalse(snap_dir.exists())

            # Case-insensitively colliding HKCU env keys (one dead loopback, one corp/live)
            # Only non-colliding clean ALL_PROXY may be cleared.
            colliding_env_adapter = FakeFixAdapter(
                user_env={
                    "HTTP_PROXY": "http://127.0.0.1:7890",
                    "http_proxy": "http://proxy.corp.com:8080",
                    "HTTPS_PROXY": "http://127.0.0.1:7890",
                    "https_proxy": "http://127.0.0.1:7891",
                    "ALL_PROXY": "socks5://127.0.0.1:7890",
                }
            )
            res = apply_fix(
                "clear_stale_env_proxy",
                colliding_env_adapter,
                _make_report(listening_ports=[_active_port(7891)]),
                snapshot_dir=snap_dir,
            )
            self.assertTrue(res.ok)
            self.assertEqual(colliding_env_adapter.env_writes, [("ALL_PROXY", None)])
            self.assertIn("HTTP_PROXY", colliding_env_adapter.env_vars["user"])
            self.assertIn("http_proxy", colliding_env_adapter.env_vars["user"])
            self.assertIn("HTTPS_PROXY", colliding_env_adapter.env_vars["user"])
            self.assertIn("https_proxy", colliding_env_adapter.env_vars["user"])
            self.assertNotIn("ALL_PROXY", colliding_env_adapter.env_vars["user"])

            # Multi-valued git global config with one dead loopback and one corp or live port
            git_adapter = FakeFixAdapter(
                git_global={
                    "http.proxy": ["http://127.0.0.1:7890", "http://proxy.corp.com:8080"],
                    "https.proxy": ["http://127.0.0.1:7890", "http://127.0.0.1:7891"],
                }
            )
            snap_dir_git = Path(tmp) / "snaps_git"
            res = apply_fix(
                "clear_stale_git_proxy",
                git_adapter,
                _make_report(listening_ports=[_active_port(7891)]),
                snapshot_dir=snap_dir_git,
            )
            self.assertFalse(res.ok)
            self.assertFalse(snap_dir_git.exists())
            unset_cmds = [c for c, _ in git_adapter.commands if "--unset-all" in c]
            self.assertEqual(unset_cmds, [])

            # Mixed: http.proxy multi-valued blocked, https.proxy clean single dead loopback
            git_partial_adapter = FakeFixAdapter(
                git_global={
                    "http.proxy": ["http://127.0.0.1:7890", "http://proxy.corp.com:8080"],
                    "https.proxy": ["http://127.0.0.1:7890"],
                }
            )
            res = apply_fix(
                "clear_stale_git_proxy",
                git_partial_adapter,
                _make_report(),
                snapshot_dir=snap_dir_git,
            )
            self.assertTrue(res.ok)
            self.assertIn("http.proxy", git_partial_adapter.git_global)
            self.assertNotIn("https.proxy", git_partial_adapter.git_global)

            # git --get-all error must fail closed
            git_err_adapter = FakeFixAdapter(
                git_global={"http.proxy": ["http://127.0.0.1:7890"]},
                git_get_error={"http.proxy": CommandResult(returncode=128, stdout="", stderr="fatal: bad config")},
            )
            snap_dir_git_err = Path(tmp) / "snaps_git_err"
            res = apply_fix("clear_stale_git_proxy", git_err_adapter, _make_report(), snapshot_dir=snap_dir_git_err)
            self.assertFalse(res.ok)
            self.assertFalse(snap_dir_git_err.exists())

    def test_refuses_credential_bearing_env_or_git_proxy_zero_creds_on_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"

            # Credentialed env vars (URL, bare user:pass@, colliding pair)
            for user_env, secret in (
                ({"HTTP_PROXY": "http://alice:s3cr3t@127.0.0.1:7890"}, "s3cr3t"),
                ({"HTTPS_PROXY": "bob:b0bp4ss@127.0.0.1:7890"}, "b0bp4ss"),
                (
                    {
                        "HTTP_PROXY": "http://127.0.0.1:7890",
                        "http_proxy": "http://carol:c4r0lpw@127.0.0.1:7890",
                    },
                    "c4r0lpw",
                ),
            ):
                adapter = FakeFixAdapter(user_env=user_env)
                res = apply_fix("clear_stale_env_proxy", adapter, _make_report(), snapshot_dir=snap_dir)
                self.assertFalse(res.ok)
                self.assertIsNone(res.snapshot_path)
                self.assertNotIn(secret, res.message)
                self.assertEqual(adapter.env_writes, [])
                self.assertFalse(_dir_has_text(snap_dir, secret))
                self.assertFalse(snap_dir.exists())

            # Credentialed git global config (single and multi-valued)
            for git_cfg, secret in (
                ({"http.proxy": ["http://dave:g1ts3cr3t@127.0.0.1:7890"]}, "g1ts3cr3t"),
                (
                    {
                        "http.proxy": [
                            "http://127.0.0.1:7890",
                            "http://eve:m3lt1pw@127.0.0.1:7890",
                        ]
                    },
                    "m3lt1pw",
                ),
            ):
                adapter = FakeFixAdapter(git_global=git_cfg)
                res = apply_fix("clear_stale_git_proxy", adapter, _make_report(), snapshot_dir=snap_dir)
                self.assertFalse(res.ok)
                self.assertNotIn(secret, res.message)
                self.assertFalse(_dir_has_text(snap_dir, secret))
                self.assertFalse(snap_dir.exists())
                # sync_git_proxy_to_active must also refuse when existing git proxy has creds
                res_sync = apply_fix(
                    "sync_git_proxy_to_active",
                    adapter,
                    _make_report(listening_ports=[_active_port(7890)]),
                    snapshot_dir=snap_dir,
                )
                self.assertFalse(res_sync.ok)
                self.assertNotIn(secret, res_sync.message)
                self.assertFalse(snap_dir.exists())

            # sync_git_proxy_to_active refuses when selected active proxy has credentials
            cred_wininet_layer = LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[
                    ProxyEndpoint(
                        raw_redacted="http://***@127.0.0.1:7890",
                        scheme="http",
                        host="127.0.0.1",
                        port=7890,
                        scope="loopback",
                        has_credentials=True,
                        source="wininet",
                    )
                ],
            )
            sync_cred_adapter = FakeFixAdapter()
            res = apply_fix(
                "sync_git_proxy_to_active",
                sync_cred_adapter,
                _make_report(
                    listening_ports=[_active_port(7890)],
                    wininet_layer=cred_wininet_layer,
                ),
                snapshot_dir=snap_dir,
            )
            self.assertFalse(res.ok)
            self.assertFalse(snap_dir.exists())

            # Credentialed WinINet ProxyServer (including semicolon-separated) and PAC URL
            for wininet, secret in (
                (
                    {
                        "ProxyEnable": 1,
                        "ProxyServer": "http=127.0.0.1:7890;https=u:w1npw@127.0.0.1:7890",
                    },
                    "w1npw",
                ),
                (
                    {
                        "ProxyEnable": 1,
                        "ProxyServer": "127.0.0.1:7890",
                        "AutoConfigURL": "http://u:p4cpw@127.0.0.1:8080/pac",
                    },
                    "p4cpw",
                ),
            ):
                adapter = FakeFixAdapter(wininet=wininet)
                res = apply_fix("clear_zombie_sysproxy", adapter, _make_report(), snapshot_dir=snap_dir)
                self.assertFalse(res.ok)
                self.assertNotIn(secret, res.message)
                self.assertEqual(adapter.wininet_writes, [])
                self.assertFalse(snap_dir.exists())

            # Query-string '@' in AutoConfigURL must NOT be misclassified as credentials
            pac_query_adapter = FakeFixAdapter(
                wininet={
                    "ProxyEnable": 0,
                    "AutoConfigURL": "http://127.0.0.1:8080/pac?email=u@example.com",
                }
            )
            res = apply_fix(
                "clear_zombie_sysproxy",
                pac_query_adapter,
                _make_report(),
                snapshot_dir=snap_dir,
            )
            self.assertTrue(res.ok)
            self.assertEqual(pac_query_adapter.wininet["AutoConfigURL"], "")

            # list_snapshots must sanitize even a hand-crafted snapshot containing secrets
            snap_dir_meta = Path(tmp) / "snaps_meta"
            snap_dir_meta.mkdir()
            (snap_dir_meta / "bad.json").write_text(
                json.dumps(
                    {
                        "id": "snap-1",
                        "created_at": "2026-12-28T10:00:00+00:00",
                        "action_id": "clear_stale_env_proxy",
                        "before": {"env_user": {"HTTP_PROXY": "http://admin:topsecret@127.0.0.1:7890"}},
                        "after": {"env_user": {"HTTP_PROXY": None}},
                        "changes_summary": "cleared http://admin:topsecret@127.0.0.1:7890",
                    }
                ),
                encoding="utf-8",
            )
            items = list_snapshots(snap_dir_meta)
            self.assertEqual(len(items), 1)
            self.assertNotIn("topsecret", json.dumps(items))
            self.assertIn("***@", items[0]["changes_summary"])

    def test_clear_zombie_sysproxy_handles_both_proxy_enable_and_loopback_pac_and_rolls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"

            # Verify snapshot exists BEFORE write_wininet_settings is invoked
            snap_exists_during_write: list[bool] = []

            def _check_snap(op: str) -> None:
                if op == "write_wininet_settings":
                    snaps = list(snap_dir.glob("*.json")) if snap_dir.exists() else []
                    snap_exists_during_write.append(bool(snaps))

            adapter = FakeFixAdapter(
                wininet={
                    "ProxyEnable": 1,
                    "ProxyServer": "http=127.0.0.1:7890;socks=[::1]:7891",
                    "AutoConfigURL": "http://localhost:8080/proxy.pac",
                },
                on_mutate=_check_snap,
            )
            res = apply_fix("clear_zombie_sysproxy", adapter, _make_report(), snapshot_dir=snap_dir)
            self.assertTrue(res.ok)
            self.assertIsNotNone(res.snapshot_path)
            self.assertEqual(snap_exists_during_write, [True])
            self.assertEqual(adapter.wininet["ProxyEnable"], 0)
            self.assertEqual(adapter.wininet["AutoConfigURL"], "")
            self.assertEqual(adapter.wininet["ProxyServer"], "http=127.0.0.1:7890;socks=[::1]:7891")
            self.assertEqual(adapter.refresh_count, 1)

            # Rollback restores exact original ProxyEnable & AutoConfigURL
            rb = rollback_snapshot(Path(res.snapshot_path or ""), adapter)
            self.assertTrue(rb.ok)
            self.assertEqual(adapter.wininet["ProxyEnable"], 1)
            self.assertEqual(adapter.wininet["AutoConfigURL"], "http://localhost:8080/proxy.pac")
            self.assertEqual(adapter.refresh_count, 2)

            # Dead loopback PAC only (with ProxyEnable=1 pointing to corporate LAN proxy):
            # clears PAC independently while keeping corporate ProxyEnable=1 untouched.
            mixed_adapter = FakeFixAdapter(
                wininet={
                    "ProxyEnable": 1,
                    "ProxyServer": "192.168.1.2:7890",
                    "AutoConfigURL": "http://127.0.0.1:8081/pac",
                }
            )
            res_pac = apply_fix("clear_zombie_sysproxy", mixed_adapter, _make_report(), snapshot_dir=snap_dir)
            self.assertTrue(res_pac.ok)
            self.assertEqual(mixed_adapter.wininet["ProxyEnable"], 1)
            self.assertEqual(mixed_adapter.wininet["ProxyServer"], "192.168.1.2:7890")
            self.assertEqual(mixed_adapter.wininet["AutoConfigURL"], "")

            # Dead loopback ProxyEnable only (with corporate PAC URL):
            # clears ProxyEnable independently while keeping corporate PAC untouched.
            mixed_adapter2 = FakeFixAdapter(
                wininet={
                    "ProxyEnable": 1,
                    "ProxyServer": "127.0.0.1:7890",
                    "AutoConfigURL": "http://corp.example.com/wpad.dat",
                }
            )
            res_pe = apply_fix("clear_zombie_sysproxy", mixed_adapter2, _make_report(), snapshot_dir=snap_dir)
            self.assertTrue(res_pe.ok)
            self.assertEqual(mixed_adapter2.wininet["ProxyEnable"], 0)
            self.assertEqual(mixed_adapter2.wininet["AutoConfigURL"], "http://corp.example.com/wpad.dat")

    def test_disable_wpad_clears_0x08_bit_and_fails_closed_on_short_blob(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"

            # Fail closed on None and <= 8 bytes
            for bad_blob in (None, b"", b"\x46\x00\x00\x00\x01\x00\x00\x00"):
                adapter = FakeFixAdapter(wininet={"DefaultConnectionSettings": bad_blob})
                res = apply_fix("disable_wpad", adapter, _make_report(), snapshot_dir=snap_dir)
                self.assertFalse(res.ok)
                self.assertEqual(adapter.wininet_writes, [])
                self.assertEqual(adapter.refresh_count, 0)
            self.assertFalse(snap_dir.exists())

            # Clear 0x08 bit at index 8, preserve all other bits & bytes, rollback cleanly
            orig_blob = bytes([0x46, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x0B, 0x01, 0x02])
            adapter = FakeFixAdapter(wininet={"DefaultConnectionSettings": orig_blob})
            res = apply_fix("disable_wpad", adapter, _make_report(), snapshot_dir=snap_dir)
            self.assertTrue(res.ok)
            self.assertIsNotNone(res.snapshot_path)
            updated = adapter.wininet["DefaultConnectionSettings"]
            expected = bytearray(orig_blob)
            expected[8] = 0x03  # 0x0B & ~0x08
            self.assertEqual(updated, bytes(expected))
            self.assertEqual(adapter.refresh_count, 1)

            # Verify snapshot stores hex-encoded before/after bytes
            snap_data = json.loads(Path(res.snapshot_path or "").read_text(encoding="utf-8"))
            self.assertEqual(snap_data["before"]["wininet"]["DefaultConnectionSettings"], orig_blob.hex())
            self.assertEqual(snap_data["after"]["wininet"]["DefaultConnectionSettings"], bytes(expected).hex())

            # Already-disabled blob is a clean no-op with zero writes and no extra snapshot
            snap_count_before = len(list(snap_dir.glob("*.json")))
            res_noop = apply_fix("disable_wpad", adapter, _make_report(), snapshot_dir=snap_dir)
            self.assertTrue(res_noop.ok)
            self.assertIsNone(res_noop.snapshot_path)
            self.assertEqual(len(adapter.wininet_writes), 1)
            self.assertEqual(len(list(snap_dir.glob("*.json"))), snap_count_before)

            # Rollback restores exact original bytes
            rb = rollback_snapshot(Path(res.snapshot_path or ""), adapter)
            self.assertTrue(rb.ok)
            self.assertEqual(adapter.wininet["DefaultConnectionSettings"], orig_blob)
            self.assertEqual(adapter.refresh_count, 2)

    def test_disable_wpad_refuses_credentials_in_connection_blob_or_wininet_and_blocks_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"
            cred_proxy = "http://alice:TopSecretPass99@127.0.0.1:10809"
            cred_blob = _make_wininet_conn_blob(
                0x0B,
                proxy=cred_proxy,
                bypass="localhost;<local>",
            )
            cred_pac_blob = _make_wininet_conn_blob(
                0x0B,
                proxy="127.0.0.1:10809",
                pac="http://bob:PacSecret88@127.0.0.1:8080/wpad.dat",
            )
            clean_blob = _make_wininet_conn_blob(0x0B, proxy="127.0.0.1:10809")

            cases = [
                (
                    {"DefaultConnectionSettings": cred_blob, "ProxyEnable": 1, "ProxyServer": "127.0.0.1:10809"},
                    "TopSecretPass99",
                ),
                (
                    {"DefaultConnectionSettings": cred_pac_blob, "ProxyEnable": 1, "ProxyServer": "127.0.0.1:10809"},
                    "PacSecret88",
                ),
                (
                    {"DefaultConnectionSettings": clean_blob, "ProxyEnable": 1, "ProxyServer": cred_proxy},
                    "TopSecretPass99",
                ),
                (
                    {
                        "DefaultConnectionSettings": clean_blob,
                        "ProxyEnable": 1,
                        "AutoConfigURL": "http://bob:PacSecret88@127.0.0.1:8080/wpad.dat",
                    },
                    "PacSecret88",
                ),
            ]
            for wininet_cfg, secret in cases:
                adapter = FakeFixAdapter(wininet=wininet_cfg)
                res = apply_fix("disable_wpad", adapter, _make_report(), snapshot_dir=snap_dir)
                self.assertFalse(res.ok)
                self.assertIsNone(res.snapshot_path)
                self.assertNotIn(secret, res.message)
                self.assertEqual(adapter.wininet_writes, [])
                self.assertEqual(adapter.refresh_count, 0)
                self.assertFalse(_dir_has_text(snap_dir, secret))
                self.assertFalse(snap_dir.exists())

            # Defense-in-depth: rollback_snapshot rejects hex-encoded credentialed DefaultConnectionSettings
            snap_dir.mkdir(parents=True, exist_ok=True)
            tainted_snap = snap_dir / "tainted_wpad.json"
            tainted_snap.write_text(
                json.dumps(
                    {
                        "id": "tainted-wpad",
                        "created_at": "2026-12-28T10:00:00+00:00",
                        "action_id": "disable_wpad",
                        "before": {"wininet": {"DefaultConnectionSettings": cred_blob.hex()}},
                        "after": {"wininet": {"DefaultConnectionSettings": clean_blob.hex()}},
                    }
                ),
                encoding="utf-8",
            )
            rb_adapter = FakeFixAdapter()
            rb_res = rollback_snapshot(tainted_snap, rb_adapter)
            self.assertFalse(rb_res.ok)
            self.assertEqual(rb_adapter.wininet_writes, [])

    def test_fixer_defensive_guards_oserror_spoofed_host_and_proxy_enable_range(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"
            snap_dir.mkdir()

            # list_snapshots tolerates OSError from iterdir
            with mock.patch.object(Path, "iterdir", side_effect=PermissionError("access denied")):
                self.assertEqual(list_snapshots(snap_dir), [])

            # sync_git_proxy_to_active rejects spoofed non-loopback host marked as scope='loopback'
            spoofed_layer = LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[
                    ProxyEndpoint(
                        raw_redacted="http://evil.example:7890",
                        scheme="http",
                        host="evil.example",
                        port=7890,
                        scope="loopback",
                        has_credentials=False,
                        source="wininet",
                    )
                ],
            )
            spoof_report = _make_report(
                listening_ports=[_active_port(7890, address="evil.example")],
                wininet_layer=spoofed_layer,
            )
            git_adapter = FakeFixAdapter()
            res_spoof = apply_fix("sync_git_proxy_to_active", git_adapter, spoof_report, snapshot_dir=snap_dir)
            self.assertFalse(res_spoof.ok)
            self.assertEqual(list(snap_dir.glob("*.json")), [])

            # rollback_snapshot rejects bool and out-of-range ProxyEnable values
            for bad_val in (True, False, 2, -1, 999):
                bad_snap = snap_dir / f"bad_pe_{type(bad_val).__name__}_{bad_val}.json"
                bad_snap.write_text(
                    json.dumps(
                        {
                            "id": "bad-pe",
                            "created_at": "2026-12-28T00:00:00+00:00",
                            "action_id": "clear_zombie_sysproxy",
                            "before": {"wininet": {"ProxyEnable": bad_val}},
                            "after": {"wininet": {"ProxyEnable": 0}},
                        }
                    ),
                    encoding="utf-8",
                )
                rb_adapter = FakeFixAdapter()
                rb = rollback_snapshot(bad_snap, rb_adapter)
                self.assertFalse(rb.ok, f"should reject ProxyEnable={bad_val!r}")
                self.assertEqual(rb_adapter.wininet_writes, [])

            # clear_zombie_sysproxy refuses multi-protocol ProxyServer if any loopback port is still listening
            live_mixed_adapter = FakeFixAdapter(
                wininet={
                    "ProxyEnable": 1,
                    "ProxyServer": "http=127.0.0.1:7890;socks=127.0.0.1:10808",
                }
            )
            res_live_mixed = apply_fix(
                "clear_zombie_sysproxy",
                live_mixed_adapter,
                _make_report(listening_ports=[_active_port(10808, protocols=["socks5"])]),
                snapshot_dir=snap_dir,
            )
            self.assertFalse(res_live_mixed.ok)
            self.assertEqual(live_mixed_adapter.wininet_writes, [])

    def test_clear_stale_env_clear_stale_git_sync_git_and_flush_dns_with_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"

            # 1. clear_stale_env_proxy + rollback (exact key casing restored, system env untouched)
            env_adapter = FakeFixAdapter(
                user_env={
                    "HTTP_PROXY": "http://127.0.0.1:7890",
                    "https_proxy": "http://localhost:7891",
                    "NO_PROXY": "localhost",
                },
                system_env={"HTTP_PROXY": "http://127.0.0.1:7899"},
            )
            res_env = apply_fix("clear_stale_env_proxy", env_adapter, _make_report(), snapshot_dir=snap_dir)
            self.assertTrue(res_env.ok)
            self.assertNotIn("HTTP_PROXY", env_adapter.env_vars["user"])
            self.assertNotIn("https_proxy", env_adapter.env_vars["user"])
            self.assertEqual(env_adapter.env_vars["user"]["NO_PROXY"], "localhost")
            self.assertEqual(env_adapter.env_vars["system"]["HTTP_PROXY"], "http://127.0.0.1:7899")
            self.assertEqual(env_adapter.refresh_count, 1)

            rb_env = rollback_snapshot(Path(res_env.snapshot_path or ""), env_adapter)
            self.assertTrue(rb_env.ok)
            self.assertEqual(env_adapter.env_vars["user"]["HTTP_PROXY"], "http://127.0.0.1:7890")
            self.assertEqual(env_adapter.env_vars["user"]["https_proxy"], "http://localhost:7891")
            self.assertEqual(env_adapter.refresh_count, 2)

            # 2. clear_stale_git_proxy + rollback (single & multi-valued dead loopback)
            git_adapter = FakeFixAdapter(
                git_global={
                    "http.proxy": ["http://127.0.0.1:7890"],
                    "https.proxy": ["http://127.0.0.1:7891", "socks5h://[::1]:7892"],
                }
            )
            res_git = apply_fix("clear_stale_git_proxy", git_adapter, _make_report(), snapshot_dir=snap_dir)
            self.assertTrue(res_git.ok)
            self.assertEqual(git_adapter.git_global, {})

            rb_git = rollback_snapshot(Path(res_git.snapshot_path or ""), git_adapter)
            self.assertTrue(rb_git.ok)
            self.assertEqual(git_adapter.git_global["http.proxy"], ["http://127.0.0.1:7890"])
            self.assertEqual(
                git_adapter.git_global["https.proxy"],
                ["http://127.0.0.1:7891", "socks5h://[::1]:7892"],
            )

            # 3. sync_git_proxy_to_active prefers HTTP over SOCKS5, rollback unsets when originally unset
            sync_adapter = FakeFixAdapter(git_global={})
            res_sync = apply_fix(
                "sync_git_proxy_to_active",
                sync_adapter,
                _make_report(
                    listening_ports=[
                        _active_port(1080, protocols=["socks5"]),
                        _active_port(7890, protocols=["http", "socks5"]),
                    ]
                ),
                snapshot_dir=snap_dir,
            )
            self.assertTrue(res_sync.ok)
            self.assertEqual(sync_adapter.git_global["http.proxy"], ["http://127.0.0.1:7890"])
            self.assertEqual(sync_adapter.git_global["https.proxy"], ["http://127.0.0.1:7890"])

            rb_sync = rollback_snapshot(Path(res_sync.snapshot_path or ""), sync_adapter)
            self.assertTrue(rb_sync.ok)
            self.assertEqual(sync_adapter.git_global, {})

            # 4. sync_git_proxy_to_active falls back to socks5h:// when only SOCKS5 is active
            socks_adapter = FakeFixAdapter(git_global={"http.proxy": ["http://127.0.0.1:7899"]})
            res_socks = apply_fix(
                "sync_git_proxy_to_active",
                socks_adapter,
                _make_report(listening_ports=[_active_port(1080, protocols=["socks5"])]),
                snapshot_dir=snap_dir,
            )
            self.assertTrue(res_socks.ok)
            self.assertEqual(socks_adapter.git_global["http.proxy"], ["socks5h://127.0.0.1:1080"])
            self.assertEqual(socks_adapter.git_global["https.proxy"], ["socks5h://127.0.0.1:1080"])

            rb_socks = rollback_snapshot(Path(res_socks.snapshot_path or ""), socks_adapter)
            self.assertTrue(rb_socks.ok)
            self.assertEqual(socks_adapter.git_global, {"http.proxy": ["http://127.0.0.1:7899"]})

            # sync_git_proxy_to_active refuses when no active loopback proxy exists or corporate git proxy exists
            no_proxy_adapter = FakeFixAdapter()
            corp_l2 = LayerEntry(
                layer="wininet",
                enabled=True,
                endpoints=[
                    ProxyEndpoint(
                        raw_redacted="http://proxy.corp.com:8080",
                        scheme="http",
                        host="proxy.corp.com",
                        port=8080,
                        scope="lan_or_external",
                        has_credentials=False,
                        source="wininet",
                    )
                ],
            )
            self.assertFalse(
                apply_fix(
                    "sync_git_proxy_to_active",
                    no_proxy_adapter,
                    _make_report(wininet_layer=corp_l2),
                    snapshot_dir=snap_dir,
                ).ok
            )
            corp_git_adapter = FakeFixAdapter(git_global={"http.proxy": ["http://proxy.corp.com:8080"]})
            self.assertFalse(
                apply_fix(
                    "sync_git_proxy_to_active",
                    corp_git_adapter,
                    _make_report(listening_ports=[_active_port(7890)]),
                    snapshot_dir=snap_dir,
                ).ok
            )
            bad_git_adapter = FakeFixAdapter(git_global={"http.proxy": ["://unparseable"]})
            self.assertFalse(
                apply_fix(
                    "sync_git_proxy_to_active",
                    bad_git_adapter,
                    _make_report(listening_ports=[_active_port(7890)]),
                    snapshot_dir=snap_dir,
                ).ok
            )

            # 5. flush_dns runs ipconfig /flushdns (timeout=5.0) and rollback is graceful no-op
            dns_adapter = FakeFixAdapter()
            res_dns = apply_fix("flush_dns", dns_adapter, _make_report(), snapshot_dir=snap_dir)
            self.assertTrue(res_dns.ok)
            self.assertIsNotNone(res_dns.snapshot_path)
            self.assertIn((["ipconfig", "/flushdns"], 5.0), dns_adapter.commands)
            rb_dns = rollback_snapshot(Path(res_dns.snapshot_path or ""), dns_adapter)
            self.assertTrue(rb_dns.ok)
            self.assertEqual(dns_adapter.wininet_writes, [])
            self.assertEqual(dns_adapter.env_writes, [])

            # 6. list_snapshots returns newest-first metadata and ignores .tmp / malformed JSON
            (snap_dir / "junk.tmp").write_text("partial", encoding="utf-8")
            (snap_dir / "corrupt.json").write_text("{not-json", encoding="utf-8")
            listed = list_snapshots(snap_dir)
            self.assertGreaterEqual(len(listed), 4)
            self.assertEqual(
                [item["created_at"] for item in listed],
                sorted([item["created_at"] for item in listed], reverse=True),
            )
            for item in listed:
                self.assertEqual(
                    set(item.keys()),
                    {"id", "created_at", "action_id", "path", "changes_summary"},
                )

            # 7. default_snapshot_dir respects PROXYLENS_SNAPSHOT_DIR and falls back cleanly
            with mock.patch.dict(os.environ, {"PROXYLENS_SNAPSHOT_DIR": str(snap_dir)}, clear=False):
                self.assertEqual(default_snapshot_dir(), snap_dir)
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(tmp)}, clear=False):
                env_copy = dict(os.environ)
                env_copy.pop("PROXYLENS_SNAPSHOT_DIR", None)
                with mock.patch.dict(os.environ, env_copy, clear=True):
                    self.assertEqual(
                        default_snapshot_dir(),
                        Path(tmp) / "ProxyLens" / "snapshots",
                    )

            # 8. rollback_snapshot rejects invalid schema / bad hex without mutating adapter
            bad_snap = snap_dir / "bad_hex.json"
            bad_snap.write_text(
                json.dumps(
                    {
                        "id": "bad",
                        "created_at": "2026-12-28T00:00:00+00:00",
                        "action_id": "disable_wpad",
                        "before": {"wininet": {"DefaultConnectionSettings": "not-hex!!"}},
                        "after": {},
                    }
                ),
                encoding="utf-8",
            )
            bad_adapter = FakeFixAdapter()
            self.assertFalse(rollback_snapshot(bad_snap, bad_adapter).ok)
            self.assertEqual(bad_adapter.wininet_writes, [])

    def test_aborts_mutation_if_snapshot_write_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"
            cases = [
                (
                    "clear_zombie_sysproxy",
                    FakeFixAdapter(wininet={"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890"}),
                    _make_report(),
                ),
                (
                    "disable_wpad",
                    FakeFixAdapter(
                        wininet={
                            "DefaultConnectionSettings": bytes([0x46, 0, 0, 0, 1, 0, 0, 0, 0x09])
                        }
                    ),
                    _make_report(),
                ),
                (
                    "clear_stale_env_proxy",
                    FakeFixAdapter(user_env={"HTTP_PROXY": "http://127.0.0.1:7890"}),
                    _make_report(),
                ),
                (
                    "clear_stale_git_proxy",
                    FakeFixAdapter(git_global={"http.proxy": ["http://127.0.0.1:7890"]}),
                    _make_report(),
                ),
                (
                    "sync_git_proxy_to_active",
                    FakeFixAdapter(git_global={}),
                    _make_report(listening_ports=[_active_port(7890)]),
                ),
            ]
            for action_id, adapter, report in cases:
                with mock.patch("proxylens.fixer.os.replace", side_effect=OSError("disk full")):
                    res = apply_fix(action_id, adapter, report, snapshot_dir=snap_dir)
                self.assertFalse(res.ok, f"{action_id} must abort when snapshot write fails")
                self.assertIsNone(res.snapshot_path)
                self.assertEqual(adapter.wininet_writes, [])
                self.assertEqual(adapter.env_writes, [])
                self.assertEqual(adapter.refresh_count, 0)
                mutating_git = [
                    c
                    for c, _ in adapter.commands
                    if any(flag in c for flag in ("--unset-all", "--replace-all", "--add"))
                ]
                self.assertEqual(mutating_git, [])
                leftover_tmp = list(snap_dir.glob("*.tmp")) if snap_dir.exists() else []
                self.assertEqual(leftover_tmp, [])


if __name__ == "__main__":
    unittest.main()
