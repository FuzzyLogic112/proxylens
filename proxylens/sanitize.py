"""Two-tier sanitizer and proxy endpoint parser for ProxyLens.

Tier 1 (always enforced): mask URL authority credentials (``user:pass@``) to ``***@``.
Tier 2 (``share_safe=True``): additionally redact Windows usernames, machine hostname,
and non-public/internal domains while preserving public benchmark domains and localhost.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from proxylens.models import ProxyEndpoint

PUBLIC_BENCHMARK_DOMAINS: frozenset[str] = frozenset(
    {
        "baidu.com",
        "github.com",
        "gstatic.com",
        "cloudflare.com",
        "miui.com",
        "google.com",
        "googleapis.com",
        "microsoft.com",
        "windows.com",
        "aliyun.com",
        "tencent.com",
        "example.com",
    }
)

_PRESERVED_USER_DIRS: frozenset[str] = frozenset(
    {"public", "default", "default user", "all users", "<user>"}
)

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*$")
_EMBEDDED_CRED_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s?#\"'<>]+)@")
_BARE_CRED_AT_RE = re.compile(
    r"[^\s/;=@?#\"'<>]+:[^\s/;?#\"'<>]+@"
    r"(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)"
)
_BARE_CRED_PROXY_RE = re.compile(
    r"(?<![/\w+.-])"
    r"([^\s/;=@?#\"'<>]+:[^\s/;?#\"'<>]+)@"
    r"(\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?):(\d{1,5})(?![0-9])"
)
_PRINTABLE_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{4,}")
_WIN_USERS_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)"
    r"("
    r"[^\s\\/\r\n\"'<>(),;:]+(?: +[^\s\\/\r\n\"'<>(),;:]+)+(?=[\\/])"
    r"|Default User(?=[\\/\s\"'<>(),;:]|$)"
    r"|All Users(?=[\\/\s\"'<>(),;:]|$)"
    r"|[^\s\\/\r\n\"'<>(),;:]+(?=[\\/\s\"'<>(),;:]|$)"
    r")",
    re.IGNORECASE,
)
_URL_HOST_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://(?:\*\*\*@)?)(?!\*\*\*@)(\[[0-9a-fA-F:]+\]|[^/\s:?#\"'<>@]+)"
)
_BARE_HOST_PORT_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\-])"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*"
    r"\.[A-Za-z]{2,63})"
    r":([1-9]\d{0,4})(?![0-9A-Za-z_:])"
)
_INTERNAL_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_\\/-])"
    r"(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*"
    r"\.(?:local|internal|lan|corp|intranet|localdomain|home\.arpa|priv)"
    r"(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
_DOMAIN_LIST_KEYS: frozenset[str] = frozenset({"bypass", "no_proxy", "proxyoverride"})
_EXACT_URL_KEYS: frozenset[str] = frozenset(
    {
        "active_proxy",
        "proxy",
        "raw_redacted",
        "pac_url",
        "url",
        "proxy_used",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "ftp_proxy",
        "npm_config_proxy",
        "npm_config_https_proxy",
        "https-proxy",
        "http.proxy",
        "https.proxy",
    }
)
_PROXY_SERVER_KEYS: frozenset[str] = frozenset({"proxyserver"})
_DOMAIN_FIELD_KEYS: frozenset[str] = frozenset({"host", "domain"})


def is_loopback_host(host: str) -> bool:
    """Return True strictly for loopback addresses (``127.0.0.0/8``, ``localhost``, ``::1``)."""
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    cleaned = cleaned.rstrip(".")
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def sanitize_url(raw: str) -> tuple[str, bool]:
    """Redact credentials in a URL or bare authority string, returning ``(redacted, has_credentials)``."""
    value = raw.strip()
    if not value:
        return "", False

    scheme_sep_idx = value.find("://")
    if scheme_sep_idx != -1:
        scheme_prefix = value[: scheme_sep_idx + 3]
        rest = value[scheme_sep_idx + 3 :]
    else:
        scheme_prefix = ""
        rest = value

    # Split authority from path/query/fragment so '@' in paths or queries is never flagged.
    split_positions = [pos for pos in (rest.find("/"), rest.find("?"), rest.find("#")) if pos != -1]
    if split_positions:
        end_auth = min(split_positions)
        authority = rest[:end_auth]
        tail = rest[end_auth:]
    else:
        authority = rest
        tail = ""

    if "@" not in authority:
        return value, False

    _, host_part = authority.rsplit("@", 1)
    return f"{scheme_prefix}***@{host_part}{tail}", True


def parse_proxy_endpoint(raw: str, source: str, protocol_key: str = "") -> ProxyEndpoint | None:
    """Parse a single proxy endpoint string into a sanitized ``ProxyEndpoint``."""
    value = raw.strip()
    if not value:
        return None

    redacted, has_credentials = sanitize_url(value)
    has_scheme = "://" in redacted
    if has_scheme:
        scheme = redacted.split("://", 1)[0].lower()
    elif protocol_key:
        scheme = protocol_key.lower()
    else:
        scheme = "http"

    if has_credentials and not has_scheme:
        raw_redacted = f"{scheme}://{redacted}"
    else:
        raw_redacted = redacted

    parse_target = redacted if has_scheme else f"{scheme}://{redacted}"
    try:
        parsed = urlsplit(parse_target)
    except ValueError:
        return None

    host = parsed.hostname
    if not host:
        return None

    try:
        port = parsed.port
    except ValueError:
        port = None

    scope = "loopback" if is_loopback_host(host) else "lan_or_external"
    return ProxyEndpoint(
        raw_redacted=raw_redacted,
        scheme=scheme,
        host=host,
        port=port,
        scope=scope,
        has_credentials=has_credentials,
        source=source,
        protocol_key=protocol_key.lower(),
    )


def parse_wininet_proxy_server(raw: str, source: str = "wininet") -> list[ProxyEndpoint]:
    """Parse WinINet ``ProxyServer`` syntax (bare or ``proto=addr;proto=addr``)."""
    value = raw.strip()
    if not value:
        return []

    endpoints: list[ProxyEndpoint] = []
    for chunk in value.split(";"):
        part = chunk.strip()
        if not part:
            continue

        protocol_key = ""
        endpoint_raw = part
        eq_idx = part.find("=")
        scheme_idx = part.find("://")
        if eq_idx > 0 and (scheme_idx == -1 or eq_idx < scheme_idx):
            candidate = part[:eq_idx].strip().lower()
            if _SCHEME_RE.fullmatch(candidate):
                protocol_key = candidate
                endpoint_raw = part[eq_idx + 1 :].strip()

        ep = parse_proxy_endpoint(endpoint_raw, source=source, protocol_key=protocol_key)
        if ep is not None:
            endpoints.append(ep)
    return endpoints


def string_has_credentials(raw: str, *, split_semicolon: bool = False) -> bool:
    """Return True if ``raw`` contains URL or bare proxy authority credentials."""
    if sanitize_url(raw)[1]:
        return True
    if _EMBEDDED_CRED_URL_RE.search(raw) or _BARE_CRED_AT_RE.search(raw):
        return True
    if split_semicolon:
        for chunk in raw.split(";"):
            part = chunk.strip()
            if part and sanitize_url(part)[1]:
                return True
        if any(ep.has_credentials for ep in parse_wininet_proxy_server(raw, source="wininet")):
            return True
    return False


def blob_has_credentials(raw: bytes | bytearray | None) -> bool:
    """Inspect binary WinINet blobs (e.g. DefaultConnectionSettings) for embedded proxy credentials."""
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return False
    for run in _PRINTABLE_ASCII_RUN_RE.findall(bytes(raw)):
        chunk = run.decode("ascii", errors="ignore")
        if string_has_credentials(chunk, split_semicolon=True):
            return True
    return False


def sanitize_path_for_share(path: str) -> str:
    """Replace Windows user profile names in ``X:\\Users\\<name>\\...`` paths with ``<USER>``."""

    def _replace(match: re.Match[str]) -> str:
        prefix, user_seg = match.group(1), match.group(2)
        if user_seg.lower() in _PRESERVED_USER_DIRS:
            return match.group(0)
        return f"{prefix}<USER>"

    return _WIN_USERS_PATH_RE.sub(_replace, path)


def _is_ip_or_wildcard_ip(token: str) -> bool:
    cleaned = token.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass
    try:
        ipaddress.ip_network(cleaned, strict=False)
        return True
    except ValueError:
        pass
    return bool(re.fullmatch(r"[0-9.*]+", cleaned)) and any(ch.isdigit() for ch in cleaned)


def _is_public_benchmark_domain(domain: str) -> bool:
    cleaned = domain.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    elif cleaned.startswith("."):
        cleaned = cleaned[1:]
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    return any(
        cleaned == pub or cleaned.endswith(f".{pub}")
        for pub in PUBLIC_BENCHMARK_DOMAINS
    )


def _sanitize_domain_token(token: str) -> str:
    stripped = token.strip()
    if not stripped:
        return stripped
    low = stripped.lower()
    if low in {"localhost", "<local>", "<internal_domain>", "<hostname>", "*"}:
        return stripped
    if _is_ip_or_wildcard_ip(stripped):
        return stripped
    if _is_public_benchmark_domain(stripped):
        return stripped
    return "<INTERNAL_DOMAIN>"


def _redact_embedded_credentials(text: str) -> str:
    result = _EMBEDDED_CRED_URL_RE.sub(r"\1***@", text)
    return _BARE_CRED_PROXY_RE.sub(r"***@\2:\3", result)


def _redact_url_hosts_for_share(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        prefix, host = match.group(1), match.group(2)
        if _is_ip_or_wildcard_ip(host) or _is_public_benchmark_domain(host):
            return match.group(0)
        if host.lower() in {"<internal_domain>", "<hostname>"}:
            return match.group(0)
        return f"{prefix}<INTERNAL_DOMAIN>"

    return _URL_HOST_RE.sub(_replace, text)


def _redact_bare_host_ports_for_share(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        host, port_str = match.group(1), match.group(2)
        if int(port_str) > 65535:
            return match.group(0)
        if _is_ip_or_wildcard_ip(host) or _is_public_benchmark_domain(host):
            return match.group(0)
        return f"<INTERNAL_DOMAIN>:{port_str}"

    return _BARE_HOST_PORT_RE.sub(_replace, text)


def _sanitize_text(
    text: str,
    *,
    share_safe: bool,
    hostname_pattern: re.Pattern[str] | None,
) -> str:
    result = _redact_embedded_credentials(text)
    if not share_safe:
        return result
    result = sanitize_path_for_share(result)
    if hostname_pattern is not None:
        result = hostname_pattern.sub("<HOSTNAME>", result)
    result = _redact_url_hosts_for_share(result)
    result = _redact_bare_host_ports_for_share(result)
    result = _INTERNAL_DOMAIN_RE.sub("<INTERNAL_DOMAIN>", result)
    return result


def _sanitize_exact_url_value(
    value: str,
    *,
    share_safe: bool,
    hostname_pattern: re.Pattern[str] | None,
) -> str:
    redacted, _ = sanitize_url(value)
    result = _sanitize_text(
        redacted,
        share_safe=share_safe,
        hostname_pattern=hostname_pattern,
    )
    if share_safe and result.strip() and "://" not in result:
        stripped = result.strip()
        if not any(ch.isspace() for ch in stripped):
            lead_len = len(result) - len(result.lstrip())
            trail_len = len(result) - len(result.rstrip())
            lead = result[:lead_len]
            trail = result[len(result) - trail_len :] if trail_len else ""
            rewritten = _redact_url_hosts_for_share(f"http://{stripped}")[len("http://") :]
            result = f"{lead}{rewritten}{trail}"
    return result


def _sanitize_proxy_server_value(
    value: str,
    *,
    share_safe: bool,
    hostname_pattern: re.Pattern[str] | None,
) -> str:
    parts = value.split(";")
    sanitized_parts: list[str] = []
    for part in parts:
        stripped = part.strip()
        if not stripped:
            sanitized_parts.append(part)
            continue
        lead_len = len(part) - len(part.lstrip())
        trail_len = len(part) - len(part.rstrip())
        lead = part[:lead_len]
        trail = part[len(part) - trail_len :] if trail_len else ""

        prefix = ""
        endpoint_raw = stripped
        eq_idx = stripped.find("=")
        scheme_idx = stripped.find("://")
        if eq_idx > 0 and (scheme_idx == -1 or eq_idx < scheme_idx):
            candidate = stripped[:eq_idx].strip().lower()
            if _SCHEME_RE.fullmatch(candidate):
                prefix = stripped[: eq_idx + 1]
                endpoint_raw = stripped[eq_idx + 1 :]

        redacted, _ = sanitize_url(endpoint_raw)
        if share_safe:
            redacted = _sanitize_text(
                redacted,
                share_safe=True,
                hostname_pattern=hostname_pattern,
            )
            if "://" not in redacted:
                redacted = _redact_url_hosts_for_share(f"http://{redacted}")[len("http://") :]
        sanitized_parts.append(f"{lead}{prefix}{redacted}{trail}")
    return ";".join(sanitized_parts)


def _sanitize_domain_list_string(value: str) -> str:
    parts = re.split(r"([,;])", value)
    out: list[str] = []
    for part in parts:
        if part in {",", ";"}:
            out.append(part)
        elif not part.strip():
            out.append(part)
        else:
            lead_len = len(part) - len(part.lstrip())
            trail_len = len(part) - len(part.rstrip())
            lead = part[:lead_len]
            trail = part[len(part) - trail_len :] if trail_len else ""
            out.append(f"{lead}{_sanitize_domain_token(part)}{trail}")
    return "".join(out)


def sanitize_report_dict(data: dict[str, Any], share_safe: bool = False) -> dict[str, Any]:
    """Return a deep-sanitized copy of a report dictionary without mutating the input."""
    hostname_pattern: re.Pattern[str] | None = None
    if share_safe:
        meta = data.get("meta")
        raw_hostname = meta.get("hostname") if isinstance(meta, dict) else None
        if isinstance(raw_hostname, str) and raw_hostname.strip():
            escaped = re.escape(raw_hostname.strip())
            hostname_pattern = re.compile(
                rf"(?<![A-Za-z0-9_-]){escaped}(?![A-Za-z0-9_-])",
                re.IGNORECASE,
            )

    def _walk(obj: Any, key: str | None = None, parent_key: str | None = None) -> Any:
        key_low = key.lower() if key is not None else ""
        parent_low = parent_key.lower() if parent_key is not None else ""
        if isinstance(obj, dict):
            return {k: _walk(v, k, key_low) for k, v in obj.items()}
        if isinstance(obj, list):
            if share_safe and key_low in _DOMAIN_LIST_KEYS:
                return [
                    _sanitize_domain_token(item) if isinstance(item, str) else _walk(item, key, parent_key)
                    for item in obj
                ]
            return [_walk(item, key, parent_key) for item in obj]
        if isinstance(obj, tuple):
            if share_safe and key_low in _DOMAIN_LIST_KEYS:
                return [
                    _sanitize_domain_token(item) if isinstance(item, str) else _walk(item, key, parent_key)
                    for item in obj
                ]
            return [_walk(item, key, parent_key) for item in obj]
        if isinstance(obj, str):
            if key_low == "hostname" and share_safe and obj.strip():
                return "<HOSTNAME>"
            if key_low in _PROXY_SERVER_KEYS:
                return _sanitize_proxy_server_value(
                    obj,
                    share_safe=share_safe,
                    hostname_pattern=hostname_pattern,
                )
            if key_low in _EXACT_URL_KEYS or (key_low == "value" and parent_low == "entries"):
                return _sanitize_exact_url_value(
                    obj,
                    share_safe=share_safe,
                    hostname_pattern=hostname_pattern,
                )
            if share_safe and key_low in _DOMAIN_LIST_KEYS:
                return _sanitize_domain_list_string(
                    _sanitize_text(obj, share_safe=True, hostname_pattern=hostname_pattern)
                )
            if share_safe and key_low in _DOMAIN_FIELD_KEYS:
                return _sanitize_domain_token(obj)
            return _sanitize_text(obj, share_safe=share_safe, hostname_pattern=hostname_pattern)
        return obj

    return _walk(data)
