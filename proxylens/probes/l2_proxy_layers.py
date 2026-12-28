"""L2 fast probe: 7-layer proxy configuration matrix.

Collects WinINet, WinHTTP, environment variables (process/user/system), Git, npm,
pip, and WSL2 settings without invoking PowerShell or waking WSL.
"""

from __future__ import annotations

import configparser
import ntpath
import re
from typing import Any

from proxylens.models import L2Result, LayerEntry, ProxyEndpoint
from proxylens.sanitize import (
    blob_has_credentials,
    parse_proxy_endpoint,
    parse_wininet_proxy_server,
    sanitize_report_dict,
    sanitize_url,
)
from proxylens.sysadapter import SystemAdapter

_WINHTTP_KV_RE = re.compile(r"^\s*([^:：]+?)\s*[:：]\s*(.*?)\s*$")
_WINHTTP_PROXY_LABEL_RE = re.compile(r"^(?:proxy\s+server(?:\(s\))?|代理服务器)$", re.IGNORECASE)
_WINHTTP_BYPASS_LABEL_RE = re.compile(r"^(?:bypass\s+list|绕过列表)$", re.IGNORECASE)
_EMPTY_BYPASS_VALUES: frozenset[str] = frozenset({"(none)", "none", "(无)", "无"})
_ENV_PROXY_KEYS: dict[str, str] = {
    "HTTP_PROXY": "http",
    "HTTPS_PROXY": "https",
    "ALL_PROXY": "all",
}
_NPM_ENV_KEYS: dict[str, str] = {
    "NPM_CONFIG_PROXY": "http",
    "NPM_CONFIG_HTTPS_PROXY": "https",
}
_WSL2_KEYS: tuple[str, ...] = ("networkingMode", "dnsTunneling", "autoProxy")


def parse_wpad_flag(raw_bytes: bytes | None) -> bool | None:
    """Extract the WPAD auto-detect bit (``0x08``) from WinINet ``DefaultConnectionSettings``."""
    if raw_bytes is None or len(raw_bytes) <= 8:
        return None
    return bool(raw_bytes[8] & 0x08)


def parse_netsh_winhttp(output: str) -> tuple[list[ProxyEndpoint], list[str]]:
    """Parse English or Chinese ``netsh winhttp show proxy`` output."""
    if not output.strip():
        return [], []
    endpoints: list[ProxyEndpoint] = []
    bypass: list[str] = []
    for line in output.splitlines():
        low = line.lower()
        if "direct access" in low or "直接访问" in line:
            return [], []
        match = _WINHTTP_KV_RE.match(line)
        if not match:
            continue
        label, value = match.group(1).strip(), match.group(2).strip()
        if not value:
            continue
        if _WINHTTP_PROXY_LABEL_RE.match(label):
            endpoints = parse_wininet_proxy_server(value, source="winhttp")
        elif _WINHTTP_BYPASS_LABEL_RE.match(label):
            if value.lower() not in _EMPTY_BYPASS_VALUES:
                bypass = [item.strip() for item in value.split(";") if item.strip()]
    return endpoints, bypass


def _lookup_env_ci(env_all: dict[str, dict[str, str]], name: str) -> str | None:
    target = name.lower()
    for scope in ("process", "user", "system"):
        mapping = env_all.get(scope, {})
        for key, value in mapping.items():
            if key.lower() == target and value:
                return value
    return None


def _probe_wininet(adapter: SystemAdapter) -> LayerEntry:
    settings = adapter.read_wininet_settings()
    proxy_enable = bool(settings.get("ProxyEnable"))
    raw_proxy_server = settings.get("ProxyServer")
    raw_override = settings.get("ProxyOverride")
    raw_pac = settings.get("AutoConfigURL")
    raw_conn = settings.get("DefaultConnectionSettings")

    parsed_endpoints: list[ProxyEndpoint] = []
    sanitized_proxy_server: str | None = None
    if isinstance(raw_proxy_server, str) and raw_proxy_server.strip():
        parsed_endpoints = parse_wininet_proxy_server(raw_proxy_server, source="wininet")
        sanitized_proxy_server = sanitize_report_dict({"ProxyServer": raw_proxy_server})["ProxyServer"]

    endpoints = parsed_endpoints if proxy_enable else []
    bypass: list[str] = []
    if isinstance(raw_override, str) and raw_override.strip():
        bypass = [item.strip() for item in raw_override.split(";") if item.strip()]

    details: dict[str, Any] = {
        "ProxyEnable": int(proxy_enable),
        "ProxyServer": sanitized_proxy_server,
    }

    pac_url: str | None = None
    pac_has_credentials = False
    if isinstance(raw_pac, str) and raw_pac.strip():
        pac_url, pac_has_credentials = sanitize_url(raw_pac)
        pac_ep = parse_proxy_endpoint(raw_pac, source="wininet:pac")
        if pac_ep is not None and pac_ep.scope == "loopback":
            details["pac_endpoint"] = {
                "raw_redacted": pac_ep.raw_redacted,
                "scheme": pac_ep.scheme,
                "host": pac_ep.host,
                "port": pac_ep.port,
                "scope": pac_ep.scope,
                "has_credentials": pac_ep.has_credentials,
            }

    raw_conn_bytes = bytes(raw_conn) if isinstance(raw_conn, (bytes, bytearray)) else None
    wpad_enabled = parse_wpad_flag(raw_conn_bytes)
    conn_blob_has_credentials = blob_has_credentials(raw_conn_bytes)
    has_credentials = (
        any(ep.has_credentials for ep in parsed_endpoints)
        or pac_has_credentials
        or conn_blob_has_credentials
    )
    details["conn_blob_has_credentials"] = conn_blob_has_credentials
    details["has_credentials"] = has_credentials

    enabled = proxy_enable or bool(pac_url)
    status = "warn" if (proxy_enable and wpad_enabled) or has_credentials else "ok"
    return LayerEntry(
        layer="wininet",
        enabled=enabled,
        endpoints=endpoints,
        bypass=bypass,
        pac_url=pac_url,
        pac_has_credentials=pac_has_credentials,
        wpad_enabled=wpad_enabled,
        details=details,
        status=status,
    )


def _probe_winhttp(adapter: SystemAdapter) -> LayerEntry:
    res = adapter.run_command(["netsh", "winhttp", "show", "proxy"], timeout=2.0)
    if res.timed_out:
        return LayerEntry(
            layer="winhttp",
            enabled=False,
            endpoints=[],
            status="warn",
            note="netsh winhttp timed out",
        )
    if res.returncode != 0:
        return LayerEntry(
            layer="winhttp",
            enabled=False,
            endpoints=[],
            status="skipped",
            note=res.stderr.strip() or "netsh winhttp unavailable",
        )
    endpoints, bypass = parse_netsh_winhttp(res.stdout)
    has_credentials = any(ep.has_credentials for ep in endpoints)
    return LayerEntry(
        layer="winhttp",
        enabled=bool(endpoints),
        endpoints=endpoints,
        bypass=bypass,
        details={"has_credentials": has_credentials},
        status="warn" if has_credentials else "ok",
    )


def _probe_env(env_all: dict[str, dict[str, str]]) -> LayerEntry:
    endpoints: list[ProxyEndpoint] = []
    bypass: list[str] = []
    seen_bypass: set[str] = set()
    details: dict[str, Any] = {"process": {}, "user": {}, "system": {}}

    for scope in ("process", "user", "system"):
        scope_map = env_all.get(scope, {})
        for key, value in scope_map.items():
            if not value or not value.strip():
                continue
            upper = key.upper()
            if upper == "NO_PROXY":
                details[scope][key] = value.strip()
                for token in re.split(r"[,;]", value):
                    cleaned = token.strip()
                    if cleaned and cleaned.lower() not in seen_bypass:
                        seen_bypass.add(cleaned.lower())
                        bypass.append(cleaned)
            elif upper in _ENV_PROXY_KEYS:
                redacted, _ = sanitize_url(value)
                details[scope][key] = redacted
                ep = parse_proxy_endpoint(
                    value,
                    source=f"env:{scope}:{key}",
                    protocol_key=_ENV_PROXY_KEYS[upper],
                )
                if ep is not None:
                    endpoints.append(ep)

    has_credentials = any(ep.has_credentials for ep in endpoints)
    details["has_credentials"] = has_credentials
    return LayerEntry(
        layer="env",
        enabled=bool(endpoints),
        endpoints=endpoints,
        bypass=bypass,
        details=details,
        status="warn" if has_credentials else "ok",
    )


def _classify_git_origin(origin: str) -> str:
    low = origin.replace("\\", "/").lower()
    if "/etc/gitconfig" in low or "/program files" in low or "/programdata/" in low:
        return "system"
    if "/.git/config" in low:
        return "local"
    if low.endswith("/.gitconfig") or "/users/" in low or "/appdata/" in low or "/.config/git/" in low:
        return "global"
    return "unknown"


def _probe_git(adapter: SystemAdapter) -> LayerEntry:
    res = adapter.run_command(
        ["git", "config", "--show-origin", "--get-regexp", r"^https?\.proxy$"],
        timeout=2.0,
    )
    if res.timed_out:
        return LayerEntry(
            layer="git",
            enabled=False,
            endpoints=[],
            status="warn",
            note="git config timed out",
        )
    if res.returncode == -1:
        return LayerEntry(
            layer="git",
            enabled=False,
            endpoints=[],
            status="skipped",
            note=res.stderr.strip() or "git not available",
        )
    if res.returncode != 0 and not res.stdout.strip():
        if res.stderr.strip():
            return LayerEntry(
                layer="git",
                enabled=False,
                endpoints=[],
                status="warn",
                note=res.stderr.strip(),
            )
        return LayerEntry(
            layer="git",
            enabled=False,
            endpoints=[],
            details={"entries": [], "has_credentials": False},
            status="ok",
        )

    endpoints: list[ProxyEndpoint] = []
    entries: list[dict[str, Any]] = []
    for raw_line in res.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "\t" in line:
            origin, rest = line.split("\t", 1)
            kv = rest.strip().split(None, 1)
            if len(kv) != 2:
                continue
            key, raw_value = kv
        else:
            parts = line.split(None, 2)
            if len(parts) != 3:
                continue
            origin, key, raw_value = parts

        key_low = key.strip().lower()
        scope = _classify_git_origin(origin)
        redacted, has_cred = sanitize_url(raw_value)
        proto_key = "https" if key_low == "https.proxy" else "http"
        ep = parse_proxy_endpoint(
            raw_value,
            source=f"git:{scope}:{key_low}",
            protocol_key=proto_key,
        )
        if ep is not None:
            endpoints.append(ep)
        entries.append(
            {
                "scope": scope,
                "origin": origin.strip(),
                "key": key_low,
                "value": redacted,
                "has_credentials": has_cred,
            }
        )

    has_credentials = any(ep.has_credentials for ep in endpoints)
    return LayerEntry(
        layer="git",
        enabled=bool(endpoints),
        endpoints=endpoints,
        details={"entries": entries, "has_credentials": has_credentials},
        status="warn" if has_credentials else "ok",
    )


def _probe_npm(adapter: SystemAdapter, env_all: dict[str, dict[str, str]]) -> LayerEntry:
    userprofile = _lookup_env_ci(env_all, "USERPROFILE")
    npmrc_path = ntpath.join(userprofile, ".npmrc") if userprofile else None
    endpoints: list[ProxyEndpoint] = []
    file_entries: dict[str, str] = {}
    env_entries: dict[str, dict[str, str]] = {}
    config_exists = False

    if npmrc_path is not None:
        text = adapter.read_file_text(npmrc_path)
        if text is not None:
            config_exists = True
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith(("#", ";")) or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key_low = key.strip().lower()
                if key_low not in {"proxy", "https-proxy"}:
                    continue
                cleaned = value.strip().strip('"').strip("'")
                if not cleaned or cleaned.lower() in {"null", "false"}:
                    continue
                redacted, _ = sanitize_url(cleaned)
                file_entries[key_low] = redacted
                proto_key = "https" if key_low == "https-proxy" else "http"
                ep = parse_proxy_endpoint(cleaned, source=f"npm:npmrc:{key_low}", protocol_key=proto_key)
                if ep is not None:
                    endpoints.append(ep)

    for scope in ("process", "user", "system"):
        for key, value in env_all.get(scope, {}).items():
            upper = key.upper()
            if upper not in _NPM_ENV_KEYS or not value or not value.strip():
                continue
            redacted, _ = sanitize_url(value)
            env_entries.setdefault(scope, {})[key] = redacted
            ep = parse_proxy_endpoint(
                value,
                source=f"npm:env:{scope}:{key}",
                protocol_key=_NPM_ENV_KEYS[upper],
            )
            if ep is not None:
                endpoints.append(ep)

    has_credentials = any(ep.has_credentials for ep in endpoints)
    details: dict[str, Any] = {
        "config_path": npmrc_path if config_exists else None,
        "config_exists": config_exists,
        "entries": file_entries,
        "env": env_entries,
        "has_credentials": has_credentials,
    }
    return LayerEntry(
        layer="npm",
        enabled=bool(endpoints),
        endpoints=endpoints,
        details=details,
        status="warn" if has_credentials else "ok",
    )


def _read_ini_tolerant(text: str) -> configparser.ConfigParser | None:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except (configparser.Error, ValueError):
        return None
    return parser


def _find_section_ci(parser: configparser.ConfigParser, name: str) -> str | None:
    target = name.lower()
    for section in parser.sections():
        if section.lower() == target:
            return section
    return None


def _probe_pip(adapter: SystemAdapter, env_all: dict[str, dict[str, str]]) -> LayerEntry:
    userprofile = _lookup_env_ci(env_all, "USERPROFILE")
    appdata = _lookup_env_ci(env_all, "APPDATA")
    if not appdata and userprofile:
        appdata = ntpath.join(userprofile, "AppData", "Roaming")

    candidates: list[str] = []
    if appdata:
        candidates.append(ntpath.join(appdata, "pip", "pip.ini"))
    if userprofile:
        candidates.append(ntpath.join(userprofile, "pip", "pip.ini"))

    endpoints: list[ProxyEndpoint] = []
    existing_paths: list[str] = []
    matched_path: str | None = None
    notes: list[str] = []
    entries: list[dict[str, Any]] = []

    for path in candidates:
        text = adapter.read_file_text(path)
        if text is None:
            continue
        existing_paths.append(path)
        parser = _read_ini_tolerant(text)
        if parser is None:
            notes.append(f"malformed pip config skipped: {path}")
            continue
        section = _find_section_ci(parser, "global")
        if section is None:
            continue
        raw_proxy = parser.get(section, "proxy", fallback="").strip()
        if not raw_proxy:
            continue
        redacted, has_cred = sanitize_url(raw_proxy)
        ep = parse_proxy_endpoint(raw_proxy, source="pip:pip.ini:global.proxy", protocol_key="http")
        if ep is not None:
            endpoints.append(ep)
            if matched_path is None:
                matched_path = path
        entries.append({"config_path": path, "value": redacted, "has_credentials": has_cred})

    has_credentials = any(ep.has_credentials for ep in endpoints)
    details: dict[str, Any] = {
        "config_path": matched_path or (existing_paths[0] if existing_paths else None),
        "config_paths": existing_paths,
        "entries": entries,
        "has_credentials": has_credentials,
    }
    status = "warn" if has_credentials else "ok"
    return LayerEntry(
        layer="pip",
        enabled=bool(endpoints),
        endpoints=endpoints,
        details=details,
        status=status,
        note="; ".join(notes),
    )


def _probe_wsl2(adapter: SystemAdapter, env_all: dict[str, dict[str, str]]) -> LayerEntry:
    userprofile = _lookup_env_ci(env_all, "USERPROFILE")
    wslconfig_path = ntpath.join(userprofile, ".wslconfig") if userprofile else None
    details: dict[str, Any] = {
        "config_path": None,
        "config_exists": False,
        "networkingMode": None,
        "dnsTunneling": None,
        "autoProxy": None,
    }
    if wslconfig_path is None:
        return LayerEntry(layer="wsl2", enabled=False, endpoints=[], details=details, status="ok")

    text = adapter.read_file_text(wslconfig_path)
    if text is None:
        return LayerEntry(layer="wsl2", enabled=False, endpoints=[], details=details, status="ok")

    details["config_path"] = wslconfig_path
    details["config_exists"] = True
    parser = _read_ini_tolerant(text)
    if parser is None:
        return LayerEntry(
            layer="wsl2",
            enabled=False,
            endpoints=[],
            details=details,
            status="warn",
            note=f"malformed wslconfig: {wslconfig_path}",
        )

    section = _find_section_ci(parser, "wsl2")
    if section is None:
        return LayerEntry(layer="wsl2", enabled=False, endpoints=[], details=details, status="ok")

    for canonical in _WSL2_KEYS:
        value = parser.get(section, canonical, fallback="").strip()
        if value:
            details[canonical] = value

    return LayerEntry(layer="wsl2", enabled=True, endpoints=[], details=details, status="ok")


def probe_l2(adapter: SystemAdapter) -> L2Result:
    """Collect the 7-layer proxy configuration matrix without invoking PowerShell or WSL."""
    env_all = adapter.read_env_vars()
    layers = [
        _probe_wininet(adapter),
        _probe_winhttp(adapter),
        _probe_env(env_all),
        _probe_git(adapter),
        _probe_npm(adapter, env_all),
        _probe_pip(adapter, env_all),
        _probe_wsl2(adapter, env_all),
    ]
    enabled_names = [entry.layer for entry in layers if entry.enabled]
    has_warn = any(entry.status == "warn" for entry in layers)
    status = "warn" if has_warn else "ok"
    note = (
        f"active layers: {', '.join(enabled_names)}"
        if enabled_names
        else "no proxy configuration enabled across checked layers"
    )
    return L2Result(layers=layers, status=status, note=note)
