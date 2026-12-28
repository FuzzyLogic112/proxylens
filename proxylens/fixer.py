"""Snapshot-backed, loopback-only reversible safe fixer for ProxyLens."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
from typing import Any

from proxylens.analyzer import matches_listener
from proxylens.models import (
    DiagnosticReport,
    FixExecutionResult,
    ListeningPort,
    ProxyEndpoint,
    SnapshotRecord,
)
from proxylens.runner import select_active_proxy
from proxylens.sanitize import (
    blob_has_credentials,
    is_loopback_host,
    parse_proxy_endpoint,
    parse_wininet_proxy_server,
    sanitize_report_dict,
    string_has_credentials,
)
from proxylens.sysadapter import CommandResult, SystemAdapter

ALLOWED_FIX_IDS: frozenset[str] = frozenset(
    {
        "clear_zombie_sysproxy",
        "disable_wpad",
        "flush_dns",
        "clear_stale_env_proxy",
        "clear_stale_git_proxy",
        "sync_git_proxy_to_active",
    }
)

_ENV_TARGET_KEYS: frozenset[str] = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"})
_GIT_TARGET_KEYS: tuple[str, ...] = ("http.proxy", "https.proxy")
_ALLOWED_SNAPSHOT_SECTIONS: frozenset[str] = frozenset(
    {"wininet", "env_user", "git_global", "dns_cache"}
)
_ALLOWED_WININET_SNAP_KEYS: frozenset[str] = frozenset(
    {"ProxyEnable", "AutoConfigURL", "DefaultConnectionSettings"}
)
_WILDCARD_TO_LOOPBACK: dict[str, str] = {"0.0.0.0": "127.0.0.1", "::": "::1"}
_BARE_CRED_AT_RE = re.compile(
    r"[^\s/;=@?#\"'<>]+:[^\s/;?#\"'<>]+@"
    r"(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)"
)


def default_snapshot_dir() -> Path:
    """Return the snapshot directory, honoring ``PROXYLENS_SNAPSHOT_DIR`` when set."""
    override = os.environ.get("PROXYLENS_SNAPSHOT_DIR")
    if override and override.strip():
        return Path(override.strip())
    local_app_data = os.environ.get("LOCALAPPDATA")
    base = Path(local_app_data) if local_app_data and local_app_data.strip() else Path.home()
    return base / "ProxyLens" / "snapshots"


def _string_has_credentials(raw: str, *, split_semicolon: bool = False) -> bool:
    return string_has_credentials(raw, split_semicolon=split_semicolon)


def _blob_has_credentials(raw: bytes | bytearray | None) -> bool:
    return blob_has_credentials(raw)


def _payload_has_credentials(obj: Any, *, key: str | None = None) -> bool:
    if isinstance(obj, dict):
        return any(
            _payload_has_credentials(k)
            or _payload_has_credentials(v, key=k if isinstance(k, str) else None)
            for k, v in obj.items()
        )
    if isinstance(obj, (list, tuple)):
        return any(_payload_has_credentials(item, key=key) for item in obj)
    if isinstance(obj, (bytes, bytearray)):
        return _blob_has_credentials(obj)
    if isinstance(obj, str):
        if key is not None and key.lower() == "defaultconnectionsettings":
            try:
                decoded = bytes.fromhex(obj)
            except ValueError:
                decoded = None
            if decoded is not None and _blob_has_credentials(decoded):
                return True
        return _string_has_credentials(obj, split_semicolon=True) or bool(
            _BARE_CRED_AT_RE.search(obj)
        )
    return False


def _is_listening(listening_ports: list[ListeningPort], host: str, port: int) -> bool:
    return any(matches_listener(lp, host, port) for lp in listening_ports)


def _default_pac_port(ep: ProxyEndpoint) -> int | None:
    if ep.port is not None:
        return ep.port
    if ep.scheme == "https":
        return 443
    if ep.scheme == "http":
        return 80
    return None


def _format_git_proxy_url(scheme: str, host: str, port: int) -> str:
    clean_host = host.strip().strip("[]").lower()
    clean_host = _WILDCARD_TO_LOOPBACK.get(clean_host, clean_host)
    formatted_host = f"[{clean_host}]" if ":" in clean_host else clean_host
    return f"{scheme}://{formatted_host}:{port}"


def _derive_changes_summary(action_id: str, before: dict[str, Any], after: dict[str, Any]) -> str:
    parts: list[str] = []
    for section in ("wininet", "env_user", "git_global"):
        sec_before = before.get(section)
        sec_after = after.get(section)
        if isinstance(sec_before, dict) and sec_before:
            keys = ", ".join(str(k) for k in sec_before)
            parts.append(f"{section}: {keys}")
        elif isinstance(sec_after, dict) and sec_after:
            keys = ", ".join(str(k) for k in sec_after)
            parts.append(f"{section}: {keys}")
    if "dns_cache" in before or "dns_cache" in after or action_id == "flush_dns":
        parts.append("dns_cache: flushed")
    summary = "; ".join(parts) if parts else action_id
    return sanitize_report_dict({"changes_summary": summary}, share_safe=False)["changes_summary"]


def list_snapshots(snapshot_dir: Path | None = None) -> list[dict[str, Any]]:
    """Return newest-first sanitized snapshot metadata dicts from ``snapshot_dir``."""
    target_dir = Path(snapshot_dir) if snapshot_dir is not None else default_snapshot_dir()
    try:
        if not target_dir.is_dir():
            return []
        entries = list(target_dir.iterdir())
    except OSError:
        return []

    records: list[dict[str, Any]] = []
    for entry in entries:
        if not entry.is_file() or entry.suffix.lower() != ".json":
            continue
        try:
            data = json.loads(entry.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        snap_id = data.get("id")
        created_at = data.get("created_at")
        action_id = data.get("action_id")
        before = data.get("before")
        after = data.get("after")
        if not (
            isinstance(snap_id, str)
            and isinstance(created_at, str)
            and isinstance(action_id, str)
            and isinstance(before, dict)
            and isinstance(after, dict)
        ):
            continue
        raw_summary = data.get("changes_summary")
        if isinstance(raw_summary, str) and raw_summary.strip():
            summary = raw_summary.strip()
        else:
            summary = _derive_changes_summary(action_id, before, after)

        meta = {
            "id": snap_id,
            "created_at": created_at,
            "action_id": action_id,
            "path": str(entry),
            "changes_summary": summary,
        }
        records.append(sanitize_report_dict(meta, share_safe=False))

    records.sort(key=lambda item: (item["created_at"], item["id"], item["path"]), reverse=True)
    return records


def _write_snapshot_atomic(
    action_id: str,
    before: dict[str, Any],
    after: dict[str, Any],
    snapshot_dir: Path | None,
    changes_summary: str,
) -> Path:
    if _payload_has_credentials(before) or _payload_has_credentials(after):
        raise ValueError("Refusing to persist credential-bearing values in snapshot")

    target_dir = Path(snapshot_dir) if snapshot_dir is not None else default_snapshot_dir()
    now = datetime.now(timezone.utc)
    snap_id = f"{now.strftime('%Y%m%dT%H%M%S_%fZ')}-{action_id}-{secrets.token_hex(4)}"
    final_path = target_dir / f"{snap_id}.json"

    record = SnapshotRecord(
        id=snap_id,
        created_at=now.isoformat(),
        action_id=action_id,
        path=str(final_path),
        before=before,
        after=after,
    )
    payload = asdict(record)
    payload["changes_summary"] = sanitize_report_dict(
        {"changes_summary": changes_summary},
        share_safe=False,
    )["changes_summary"]
    serialized = json.dumps(payload, ensure_ascii=False, indent=2)

    target_dir.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target_dir,
            prefix=f".{snap_id}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, final_path)
    except OSError:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    return final_path


def _write_snapshot_or_fail(
    action_id: str,
    before: dict[str, Any],
    after: dict[str, Any],
    snapshot_dir: Path | None,
    changes_summary: str,
) -> tuple[Path | None, FixExecutionResult | None]:
    try:
        return (
            _write_snapshot_atomic(action_id, before, after, snapshot_dir, changes_summary),
            None,
        )
    except ValueError:
        return None, FixExecutionResult(
            ok=False,
            action_id=action_id,
            message="检测到代理配置包含凭证信息，已拒绝写入快照及执行修改",
        )
    except OSError as exc:
        return None, FixExecutionResult(
            ok=False,
            action_id=action_id,
            message=f"快照写入失败，已中止所有修改: {exc}",
        )


def _read_git_global_values(
    adapter: SystemAdapter,
    key: str,
) -> tuple[list[str] | None, str | None]:
    res: CommandResult = adapter.run_command(
        ["git", "config", "--global", "--get-all", key],
        timeout=3.0,
    )
    if res.timed_out:
        return None, f"读取 git global {key} 超时，已中止修改"
    if res.returncode == 0:
        values = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        return values, None
    if res.returncode == 1 and not res.stdout.strip() and not res.stderr.strip():
        return [], None
    detail = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
    return None, f"读取 git global {key} 失败（{detail}），已中止修改"


def _evaluate_loopback_dead_value(
    raw_value: str,
    source: str,
    listening_ports: list[ListeningPort],
) -> tuple[str | None, str | None]:
    """Return ``(ok_reason, block_reason)`` for a single env/git value."""
    if _string_has_credentials(raw_value):
        return None, "含凭证"
    ep = parse_proxy_endpoint(raw_value, source=source)
    if ep is None:
        return None, "格式无法解析"
    if ep.has_credentials:
        return None, "含凭证"
    if ep.scope != "loopback":
        return None, "非回环/企业代理受保护"
    if ep.port is None:
        return None, "缺少端口信息"
    if _is_listening(listening_ports, ep.host, ep.port):
        return None, "目标端口仍在监听"
    return ep.raw_redacted, None


def _apply_clear_zombie_sysproxy(
    adapter: SystemAdapter,
    report: DiagnosticReport,
    snapshot_dir: Path | None,
) -> FixExecutionResult:
    action_id = "clear_zombie_sysproxy"
    settings = adapter.read_wininet_settings()
    listening_ports = report.l1.listening_ports

    proxy_enable = bool(settings.get("ProxyEnable"))
    raw_proxy_server = settings.get("ProxyServer")
    raw_pac = settings.get("AutoConfigURL")
    pac_text = raw_pac.strip() if isinstance(raw_pac, str) else ""

    # Refuse the whole action (zero snapshot, zero mutation) if any inspected field carries credentials.
    if proxy_enable and isinstance(raw_proxy_server, str) and raw_proxy_server.strip():
        if _string_has_credentials(raw_proxy_server, split_semicolon=True):
            return FixExecutionResult(
                ok=False,
                action_id=action_id,
                message="检测到系统代理 ProxyServer 包含凭证信息，拒绝自动修改或写入快照",
            )
    if pac_text and _string_has_credentials(pac_text):
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message="检测到系统 PAC (AutoConfigURL) 包含凭证信息，拒绝自动修改或写入快照",
        )

    before_wininet: dict[str, Any] = {}
    after_wininet: dict[str, Any] = {}
    changes: list[str] = []
    skipped_notes: list[str] = []

    if proxy_enable:
        if not isinstance(raw_proxy_server, str) or not raw_proxy_server.strip():
            skipped_notes.append("ProxyEnable=1 但 ProxyServer 为空，拒绝自动关闭")
        else:
            chunks = [c.strip() for c in raw_proxy_server.split(";") if c.strip()]
            endpoints = parse_wininet_proxy_server(raw_proxy_server, source="wininet")
            if not endpoints or len(endpoints) != len(chunks):
                skipped_notes.append("ProxyServer 格式无法安全解析，已跳过关闭 ProxyEnable")
            elif any(ep.scope != "loopback" for ep in endpoints):
                skipped_notes.append("ProxyServer 包含非回环/企业代理地址，受保护拒绝自动清空")
            elif any(ep.port is None for ep in endpoints):
                skipped_notes.append("ProxyServer 存在无端口回环条目，无法确认是否失效")
            elif any(_is_listening(listening_ports, ep.host, ep.port or 0) for ep in endpoints):
                skipped_notes.append("ProxyServer 指向的回环端口仍在监听，已跳过关闭 ProxyEnable")
            else:
                before_wininet["ProxyEnable"] = 1 if settings.get("ProxyEnable") else 0
                after_wininet["ProxyEnable"] = 0
                changes.append("关闭失效的 WinINet ProxyEnable (1 -> 0)")

    if pac_text:
        pac_ep = parse_proxy_endpoint(pac_text, source="wininet:pac")
        pac_port = _default_pac_port(pac_ep) if pac_ep is not None else None
        if pac_ep is None:
            skipped_notes.append("AutoConfigURL 格式无法安全解析，已跳过清空 PAC")
        elif pac_ep.scope != "loopback":
            skipped_notes.append("AutoConfigURL 指向非回环/企业地址，受保护拒绝自动清空")
        elif pac_port is None:
            skipped_notes.append("AutoConfigURL 缺少端口信息，已跳过清空 PAC")
        elif _is_listening(listening_ports, pac_ep.host, pac_port):
            skipped_notes.append(f"AutoConfigURL 回环端口 {pac_port} 仍在监听，已跳过清空 PAC")
        else:
            before_wininet["AutoConfigURL"] = str(raw_pac)
            after_wininet["AutoConfigURL"] = ""
            changes.append(f"清空失效的本地回环 AutoConfigURL ({pac_ep.raw_redacted})")

    if not after_wininet:
        msg = "；".join(skipped_notes) if skipped_notes else "未检测到需要清理的失效回环系统代理或 PAC"
        return FixExecutionResult(ok=False, action_id=action_id, message=msg)

    snap_path, err_result = _write_snapshot_or_fail(
        action_id,
        {"wininet": before_wininet},
        {"wininet": after_wininet},
        snapshot_dir,
        "; ".join(changes),
    )
    if err_result is not None or snap_path is None:
        return err_result or FixExecutionResult(ok=False, action_id=action_id, message="快照写入失败")

    try:
        adapter.write_wininet_settings(dict(after_wininet))
        adapter.broadcast_proxy_refresh()
    except (OSError, NotImplementedError, ValueError) as exc:
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message=f"写入 WinINet 设置失败: {exc}",
            snapshot_path=str(snap_path),
            changes=changes,
        )

    msg = "已清理失效的本地回环系统代理/PAC 并刷新系统设置"
    if skipped_notes:
        msg += f"（未修改项：{'；'.join(skipped_notes)}）"
    return FixExecutionResult(
        ok=True,
        action_id=action_id,
        message=msg,
        snapshot_path=str(snap_path),
        changes=changes,
    )


def _apply_disable_wpad(
    adapter: SystemAdapter,
    snapshot_dir: Path | None,
) -> FixExecutionResult:
    action_id = "disable_wpad"
    settings = adapter.read_wininet_settings()
    raw_blob = settings.get("DefaultConnectionSettings")
    if raw_blob is None or not isinstance(raw_blob, (bytes, bytearray)) or len(raw_blob) <= 8:
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message="DefaultConnectionSettings 缺失或长度不足（<= 8 字节），拒绝修改以保护注册表",
        )

    old_bytes = bytes(raw_blob)
    raw_proxy_server = settings.get("ProxyServer")
    raw_pac = settings.get("AutoConfigURL")
    if (
        _blob_has_credentials(old_bytes)
        or (
            isinstance(raw_proxy_server, str)
            and raw_proxy_server.strip()
            and _string_has_credentials(raw_proxy_server, split_semicolon=True)
        )
        or (
            isinstance(raw_pac, str)
            and raw_pac.strip()
            and _string_has_credentials(raw_pac)
        )
    ):
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message="检测到 WinINet 代理配置或 DefaultConnectionSettings 包含凭证信息，拒绝自动修改或写入快照",
        )

    if not (old_bytes[8] & 0x08):
        return FixExecutionResult(
            ok=True,
            action_id=action_id,
            message="WPAD 自动检测位 (0x08) 当前已关闭，无需修改",
            snapshot_path=None,
            changes=[],
        )

    new_blob = bytearray(old_bytes)
    new_blob[8] = old_bytes[8] & ~0x08
    new_bytes = bytes(new_blob)
    changes = [f"清除 DefaultConnectionSettings[8] 的 WPAD 标志位 (0x{old_bytes[8]:02X} -> 0x{new_bytes[8]:02X})"]

    snap_path, err_result = _write_snapshot_or_fail(
        action_id,
        {"wininet": {"DefaultConnectionSettings": old_bytes.hex()}},
        {"wininet": {"DefaultConnectionSettings": new_bytes.hex()}},
        snapshot_dir,
        changes[0],
    )
    if err_result is not None or snap_path is None:
        return err_result or FixExecutionResult(ok=False, action_id=action_id, message="快照写入失败")

    try:
        adapter.write_wininet_settings({"DefaultConnectionSettings": new_bytes})
        adapter.broadcast_proxy_refresh()
    except (OSError, NotImplementedError, ValueError) as exc:
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message=f"写入 DefaultConnectionSettings 失败: {exc}",
            snapshot_path=str(snap_path),
            changes=changes,
        )

    return FixExecutionResult(
        ok=True,
        action_id=action_id,
        message="已关闭 WinINet WPAD 自动检测并刷新系统设置",
        snapshot_path=str(snap_path),
        changes=changes,
    )


def _apply_flush_dns(
    adapter: SystemAdapter,
    snapshot_dir: Path | None,
) -> FixExecutionResult:
    action_id = "flush_dns"
    snap_path, err_result = _write_snapshot_or_fail(
        action_id,
        {"dns_cache": None},
        {"dns_cache": "flushed"},
        snapshot_dir,
        "ipconfig /flushdns",
    )
    if err_result is not None or snap_path is None:
        return err_result or FixExecutionResult(ok=False, action_id=action_id, message="快照写入失败")

    res = adapter.run_command(["ipconfig", "/flushdns"], timeout=5.0)
    if res.timed_out:
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message="执行 ipconfig /flushdns 超时",
            snapshot_path=str(snap_path),
        )
    if res.returncode != 0:
        detail = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message=f"刷新 DNS 缓存失败: {detail}",
            snapshot_path=str(snap_path),
        )

    return FixExecutionResult(
        ok=True,
        action_id=action_id,
        message="已刷新本地 DNS 缓存 (ipconfig /flushdns)",
        snapshot_path=str(snap_path),
        changes=["执行 ipconfig /flushdns"],
    )


def _apply_clear_stale_env_proxy(
    adapter: SystemAdapter,
    report: DiagnosticReport,
    snapshot_dir: Path | None,
) -> FixExecutionResult:
    action_id = "clear_stale_env_proxy"
    user_env = adapter.read_env_vars().get("user", {})
    listening_ports = report.l1.listening_ports

    grouped: dict[str, list[tuple[str, str]]] = {}
    for name, value in user_env.items():
        if not isinstance(value, str) or not value.strip():
            continue
        canonical = name.upper()
        if canonical in _ENV_TARGET_KEYS:
            grouped.setdefault(canonical, []).append((name, value))

    to_clear: list[tuple[str, str]] = []
    skipped_notes: list[str] = []
    for canonical in sorted(grouped):
        entries = grouped[canonical]
        reasons: list[str] = []
        for orig_name, raw_val in entries:
            _, block_reason = _evaluate_loopback_dead_value(
                raw_val,
                source=f"env:user:{orig_name}",
                listening_ports=listening_ports,
            )
            if block_reason and block_reason not in reasons:
                reasons.append(block_reason)
        if reasons:
            skipped_notes.append(f"{canonical}（{'、'.join(reasons)}）")
        else:
            to_clear.extend(entries)

    if not to_clear:
        msg = (
            f"未执行清理，受限或跳过项：{'；'.join(skipped_notes)}"
            if skipped_notes
            else "未检测到失效的用户级回环代理环境变量"
        )
        return FixExecutionResult(ok=False, action_id=action_id, message=msg)

    before_env = {name: val for name, val in to_clear}
    after_env = {name: None for name, _ in to_clear}
    changes = [f"删除 HKCU 用户环境变量 {name}" for name, _ in to_clear]

    snap_path, err_result = _write_snapshot_or_fail(
        action_id,
        {"env_user": before_env},
        {"env_user": after_env},
        snapshot_dir,
        "; ".join(changes),
    )
    if err_result is not None or snap_path is None:
        return err_result or FixExecutionResult(ok=False, action_id=action_id, message="快照写入失败")

    try:
        for name, _ in to_clear:
            adapter.write_user_env_var(name, None)
        adapter.broadcast_proxy_refresh()
    except (OSError, NotImplementedError, ValueError) as exc:
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message=f"删除用户环境变量失败: {exc}",
            snapshot_path=str(snap_path),
            changes=changes,
        )

    msg = f"已清理 {len(to_clear)} 个失效的用户级回环代理环境变量并广播刷新"
    if skipped_notes:
        msg += f"（已跳过受保护项：{'；'.join(skipped_notes)}）"
    return FixExecutionResult(
        ok=True,
        action_id=action_id,
        message=msg,
        snapshot_path=str(snap_path),
        changes=changes,
    )


def _apply_clear_stale_git_proxy(
    adapter: SystemAdapter,
    report: DiagnosticReport,
    snapshot_dir: Path | None,
) -> FixExecutionResult:
    action_id = "clear_stale_git_proxy"
    listening_ports = report.l1.listening_ports

    to_clear: dict[str, list[str]] = {}
    skipped_notes: list[str] = []

    for key in _GIT_TARGET_KEYS:
        values, read_err = _read_git_global_values(adapter, key)
        if read_err is not None:
            return FixExecutionResult(ok=False, action_id=action_id, message=read_err)
        if not values:
            continue
        reasons: list[str] = []
        for raw_val in values:
            _, block_reason = _evaluate_loopback_dead_value(
                raw_val,
                source=f"git:global:{key}",
                listening_ports=listening_ports,
            )
            if block_reason and block_reason not in reasons:
                reasons.append(block_reason)
        if reasons:
            skipped_notes.append(f"{key}（{'、'.join(reasons)}）")
        else:
            to_clear[key] = values

    if not to_clear:
        msg = (
            f"未执行清理，受限或跳过项：{'；'.join(skipped_notes)}"
            if skipped_notes
            else "未检测到失效的 Git 全局回环代理配置"
        )
        return FixExecutionResult(ok=False, action_id=action_id, message=msg)

    before_git = {key: list(vals) for key, vals in to_clear.items()}
    after_git = {key: None for key in to_clear}
    changes = [f"git config --global --unset-all {key}" for key in to_clear]

    snap_path, err_result = _write_snapshot_or_fail(
        action_id,
        {"git_global": before_git},
        {"git_global": after_git},
        snapshot_dir,
        "; ".join(changes),
    )
    if err_result is not None or snap_path is None:
        return err_result or FixExecutionResult(ok=False, action_id=action_id, message="快照写入失败")

    for key in to_clear:
        res = adapter.run_command(["git", "config", "--global", "--unset-all", key], timeout=3.0)
        if res.timed_out or res.returncode != 0:
            detail = "超时" if res.timed_out else (res.stderr.strip() or f"exit code {res.returncode}")
            return FixExecutionResult(
                ok=False,
                action_id=action_id,
                message=f"清理 git global {key} 失败: {detail}",
                snapshot_path=str(snap_path),
                changes=changes,
            )

    msg = f"已清理 {len(to_clear)} 项失效的 Git 全局回环代理配置"
    if skipped_notes:
        msg += f"（已跳过受保护项：{'；'.join(skipped_notes)}）"
    return FixExecutionResult(
        ok=True,
        action_id=action_id,
        message=msg,
        snapshot_path=str(snap_path),
        changes=changes,
    )


def _select_active_loopback_git_url(report: DiagnosticReport) -> tuple[str | None, str | None]:
    active = select_active_proxy(report.l1, report.l2)
    if active is None:
        return None, "未检测到可用的活跃本地回环代理端口"
    if active.has_credentials or _string_has_credentials(active.raw_redacted):
        return None, "活跃代理地址包含凭证信息，拒绝自动同步到 Git"
    if active.scope != "loopback" or not is_loopback_host(active.host) or active.port is None:
        return None, "未检测到可用的活跃本地回环代理端口（拒绝同步非回环代理）"

    matched_listeners = [
        lp for lp in report.l1.active_proxy_ports if matches_listener(lp, active.host, active.port)
    ]
    if not matched_listeners:
        return None, "L1 中未找到对应的活跃本地回环代理监听端口"

    has_http = any("http" in lp.protocols for lp in matched_listeners)
    has_socks5 = any("socks5" in lp.protocols for lp in matched_listeners)
    if has_http:
        scheme = "http"
    elif has_socks5:
        scheme = "socks5h"
    elif active.scheme in {"socks5", "socks5h", "socks"}:
        scheme = "socks5h"
    else:
        scheme = "http"
    return _format_git_proxy_url(scheme, active.host, active.port), None


def _apply_sync_git_proxy_to_active(
    adapter: SystemAdapter,
    report: DiagnosticReport,
    snapshot_dir: Path | None,
) -> FixExecutionResult:
    action_id = "sync_git_proxy_to_active"
    target_url, target_err = _select_active_loopback_git_url(report)
    if target_err is not None or target_url is None:
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message=target_err or "未检测到可用的活跃本地回环代理端口",
        )

    before_git: dict[str, list[str] | None] = {}
    for key in _GIT_TARGET_KEYS:
        values, read_err = _read_git_global_values(adapter, key)
        if read_err is not None:
            return FixExecutionResult(ok=False, action_id=action_id, message=read_err)
        for raw_val in values or []:
            if _string_has_credentials(raw_val):
                return FixExecutionResult(
                    ok=False,
                    action_id=action_id,
                    message=f"现有 Git 全局配置 {key} 包含凭证信息，拒绝覆盖或写入快照",
                )
            ep = parse_proxy_endpoint(raw_val, source=f"git:global:{key}")
            if ep is None:
                return FixExecutionResult(
                    ok=False,
                    action_id=action_id,
                    message=f"现有 Git 全局配置 {key} 格式无法安全解析，拒绝自动覆盖",
                )
            if ep.scope != "loopback":
                return FixExecutionResult(
                    ok=False,
                    action_id=action_id,
                    message=f"现有 Git 全局配置 {key} 指向非回环/企业代理，拒绝自动覆盖",
                )
        before_git[key] = list(values) if values else None

    after_git = {key: [target_url] for key in _GIT_TARGET_KEYS}
    changes = [f"git config --global --replace-all {key} {target_url}" for key in _GIT_TARGET_KEYS]

    snap_path, err_result = _write_snapshot_or_fail(
        action_id,
        {"git_global": before_git},
        {"git_global": after_git},
        snapshot_dir,
        f"sync git http/https proxy -> {target_url}",
    )
    if err_result is not None or snap_path is None:
        return err_result or FixExecutionResult(ok=False, action_id=action_id, message="快照写入失败")

    for key in _GIT_TARGET_KEYS:
        res = adapter.run_command(
            ["git", "config", "--global", "--replace-all", key, target_url],
            timeout=3.0,
        )
        if res.timed_out or res.returncode != 0:
            detail = "超时" if res.timed_out else (res.stderr.strip() or f"exit code {res.returncode}")
            return FixExecutionResult(
                ok=False,
                action_id=action_id,
                message=f"设置 git global {key} 失败: {detail}",
                snapshot_path=str(snap_path),
                changes=changes,
            )

    return FixExecutionResult(
        ok=True,
        action_id=action_id,
        message=f"已将 Git 全局代理同步至 {target_url}",
        snapshot_path=str(snap_path),
        changes=changes,
    )


def apply_fix(
    action_id: str,
    adapter: SystemAdapter,
    report: DiagnosticReport,
    snapshot_dir: Path | None = None,
) -> FixExecutionResult:
    """Execute one whitelisted safe fix after independent live safety guards and atomic snapshot."""
    if action_id not in ALLOWED_FIX_IDS:
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message=f"不支持的修复动作: {action_id}",
        )
    if action_id == "clear_zombie_sysproxy":
        return _apply_clear_zombie_sysproxy(adapter, report, snapshot_dir)
    if action_id == "disable_wpad":
        return _apply_disable_wpad(adapter, snapshot_dir)
    if action_id == "flush_dns":
        return _apply_flush_dns(adapter, snapshot_dir)
    if action_id == "clear_stale_env_proxy":
        return _apply_clear_stale_env_proxy(adapter, report, snapshot_dir)
    if action_id == "clear_stale_git_proxy":
        return _apply_clear_stale_git_proxy(adapter, report, snapshot_dir)
    return _apply_sync_git_proxy_to_active(adapter, report, snapshot_dir)


def _validate_and_decode_rollback_before(
    before: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, str | None], dict[str, list[str] | None], str | None]:
    unknown_sections = set(before) - _ALLOWED_SNAPSHOT_SECTIONS
    if unknown_sections:
        return {}, {}, {}, f"快照包含不支持的配置段: {sorted(unknown_sections)}"

    if _payload_has_credentials(before):
        return {}, {}, {}, "快照内容包含异常凭证字段，拒绝自动回滚"

    wininet_restore: dict[str, Any] = {}
    if "wininet" in before:
        sec = before["wininet"]
        if not isinstance(sec, dict):
            return {}, {}, {}, "快照 wininet 段格式无效"
        unknown_keys = set(sec) - _ALLOWED_WININET_SNAP_KEYS
        if unknown_keys:
            return {}, {}, {}, f"快照包含不支持的 WinINet 键: {sorted(unknown_keys)}"
        for key, value in sec.items():
            if key == "ProxyEnable":
                if value is None:
                    wininet_restore[key] = None
                elif isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 1:
                    wininet_restore[key] = value
                else:
                    return {}, {}, {}, "快照 ProxyEnable 值无效（必须为 0、1 或 null）"
            elif key == "AutoConfigURL":
                if value is None or isinstance(value, str):
                    wininet_restore[key] = value
                else:
                    return {}, {}, {}, "快照 AutoConfigURL 值类型无效"
            elif key == "DefaultConnectionSettings":
                if value is None:
                    wininet_restore[key] = None
                elif isinstance(value, str):
                    try:
                        decoded = bytes.fromhex(value)
                    except ValueError:
                        return {}, {}, {}, "快照 DefaultConnectionSettings 十六进制内容无效"
                    if _blob_has_credentials(decoded):
                        return {}, {}, {}, "快照 DefaultConnectionSettings 包含异常凭证信息，拒绝自动回滚"
                    wininet_restore[key] = decoded
                else:
                    return {}, {}, {}, "快照 DefaultConnectionSettings 值类型无效"

    env_restore: dict[str, str | None] = {}
    if "env_user" in before:
        sec = before["env_user"]
        if not isinstance(sec, dict):
            return {}, {}, {}, "快照 env_user 段格式无效"
        for name, value in sec.items():
            if not isinstance(name, str) or name.upper() not in _ENV_TARGET_KEYS:
                return {}, {}, {}, f"快照包含不支持的用户环境变量键: {name!r}"
            if value is not None and not isinstance(value, str):
                return {}, {}, {}, f"快照用户环境变量 {name} 值类型无效"
            env_restore[name] = value

    git_restore: dict[str, list[str] | None] = {}
    if "git_global" in before:
        sec = before["git_global"]
        if not isinstance(sec, dict):
            return {}, {}, {}, "快照 git_global 段格式无效"
        for key, value in sec.items():
            if key not in _GIT_TARGET_KEYS:
                return {}, {}, {}, f"快照包含不支持的 Git 配置键: {key!r}"
            if value is None:
                git_restore[key] = None
            elif isinstance(value, str):
                git_restore[key] = [value]
            elif isinstance(value, list) and all(isinstance(item, str) for item in value):
                git_restore[key] = list(value)
            else:
                return {}, {}, {}, f"快照 Git 配置键 {key} 值类型无效"

    return wininet_restore, env_restore, git_restore, None


def rollback_snapshot(snapshot_path: Path, adapter: SystemAdapter) -> FixExecutionResult:
    """Restore system/env/Git state strictly from a validated ProxyLens snapshot JSON file."""
    path = Path(snapshot_path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return FixExecutionResult(
            ok=False,
            action_id="unknown",
            message=f"读取快照文件失败: {exc}",
            snapshot_path=str(path),
        )

    if not isinstance(data, dict):
        return FixExecutionResult(
            ok=False,
            action_id="unknown",
            message="快照文件顶层结构无效",
            snapshot_path=str(path),
        )

    action_id = data.get("action_id")
    before = data.get("before")
    if not isinstance(action_id, str) or not action_id.strip() or not isinstance(before, dict):
        return FixExecutionResult(
            ok=False,
            action_id=action_id if isinstance(action_id, str) else "unknown",
            message="快照文件缺少必要字段 (action_id / before)",
            snapshot_path=str(path),
        )

    if action_id == "flush_dns" or (before and set(before) == {"dns_cache"}):
        return FixExecutionResult(
            ok=True,
            action_id=action_id,
            message="DNS 缓存刷新无需回滚（无持久化注册表或配置变更）",
            snapshot_path=str(path),
            changes=[],
        )

    wininet_restore, env_restore, git_restore, schema_err = _validate_and_decode_rollback_before(before)
    if schema_err is not None:
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message=schema_err,
            snapshot_path=str(path),
        )

    changes: list[str] = []
    need_refresh = False

    try:
        if wininet_restore:
            adapter.write_wininet_settings(wininet_restore)
            changes.append(f"恢复 WinINet 键: {', '.join(wininet_restore)}")
            need_refresh = True

        for name, orig_val in env_restore.items():
            adapter.write_user_env_var(name, orig_val)
            changes.append(f"恢复 HKCU 用户环境变量: {name}")
            need_refresh = True

        if need_refresh:
            adapter.broadcast_proxy_refresh()
    except (OSError, NotImplementedError, ValueError) as exc:
        return FixExecutionResult(
            ok=False,
            action_id=action_id,
            message=f"回滚注册表或环境变量失败: {exc}",
            snapshot_path=str(path),
            changes=changes,
        )

    for key, orig_vals in git_restore.items():
        if not orig_vals:
            res = adapter.run_command(["git", "config", "--global", "--unset-all", key], timeout=3.0)
            if res.timed_out or res.returncode not in (0, 5):
                detail = "超时" if res.timed_out else (res.stderr.strip() or f"exit code {res.returncode}")
                return FixExecutionResult(
                    ok=False,
                    action_id=action_id,
                    message=f"回滚撤销 git global {key} 失败: {detail}",
                    snapshot_path=str(path),
                    changes=changes,
                )
            changes.append(f"恢复移除 git global {key}")
        else:
            first, *rest = orig_vals
            res = adapter.run_command(
                ["git", "config", "--global", "--replace-all", key, first],
                timeout=3.0,
            )
            if res.timed_out or res.returncode != 0:
                detail = "超时" if res.timed_out else (res.stderr.strip() or f"exit code {res.returncode}")
                return FixExecutionResult(
                    ok=False,
                    action_id=action_id,
                    message=f"回滚恢复 git global {key} 失败: {detail}",
                    snapshot_path=str(path),
                    changes=changes,
                )
            for extra in rest:
                add_res = adapter.run_command(
                    ["git", "config", "--global", "--add", key, extra],
                    timeout=3.0,
                )
                if add_res.timed_out or add_res.returncode != 0:
                    detail = (
                        "超时"
                        if add_res.timed_out
                        else (add_res.stderr.strip() or f"exit code {add_res.returncode}")
                    )
                    return FixExecutionResult(
                        ok=False,
                        action_id=action_id,
                        message=f"回滚追加 git global {key} 失败: {detail}",
                        snapshot_path=str(path),
                        changes=changes,
                    )
            changes.append(f"恢复 git global {key} ({len(orig_vals)} 项)")

    return FixExecutionResult(
        ok=True,
        action_id=action_id,
        message=f"已根据快照成功回滚 ({action_id})",
        snapshot_path=str(path),
        changes=changes,
    )
