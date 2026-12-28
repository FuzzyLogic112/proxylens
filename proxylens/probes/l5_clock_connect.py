"""L5 probe: SNTP/HTTP-Date clock drift and TUN-aware direct/proxy connectivity."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from datetime import timezone
from email.utils import parsedate_to_datetime
import http.client
import re
import socket
import ssl
import struct
import time
from typing import Literal
from urllib.parse import urlsplit

from proxylens.models import CheckStatus, ClockDriftResult, L5Result, ProxyEndpoint, TargetProbeResult
from proxylens.sanitize import sanitize_url

DEFAULT_DIRECT_TARGETS: tuple[str, ...] = (
    "https://connect.rom.miui.com/generate_204",
    "https://www.baidu.com",
)
DEFAULT_PROXY_TARGETS: tuple[str, ...] = (
    "https://www.gstatic.com/generate_204",
    "https://api.github.com",
)
DEFAULT_NTP_SERVERS: tuple[str, ...] = (
    "ntp.aliyun.com",
    "ntp.tencent.com",
    "time.windows.com",
)

_NTP_EPOCH_OFFSET = 2208988800
_SNTP_REQUEST = b"\x1b" + (b"\x00" * 47)
_HTTP_STATUS_RE = re.compile(r"^HTTP/\d\.\d\s+(\d{3})\b")
_USER_AGENT = "ProxyLens/1.0"
_MAX_CONNECT_HEADER_BYTES = 16384
_MAX_STATUS_LINE_BYTES = 4096
_MAX_PROBE_WORKERS = 8


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("timeout")
    return left


def _recv_exact(sock: socket.socket, count: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        sock.settimeout(_remaining(deadline))
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def _recv_until(sock: socket.socket, marker: bytes, max_bytes: int, deadline: float) -> bytes:
    buf = bytearray()
    while marker not in buf:
        if len(buf) >= max_bytes:
            raise ValueError("response header exceeded maximum size")
        sock.settimeout(_remaining(deadline))
        chunk = sock.recv(min(1024, max_bytes - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _parse_http_status_code(header_bytes: bytes) -> int | None:
    first_line = header_bytes.split(b"\n", 1)[0].decode("ascii", errors="replace").strip()
    match = _HTTP_STATUS_RE.match(first_line)
    if not match:
        return None
    return int(match.group(1))


def _format_host_header(host: str, port: int, scheme: str) -> str:
    formatted_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    return formatted_host if port == default_port else f"{formatted_host}:{port}"


def _format_connect_authority(host: str, port: int) -> str:
    formatted_host = f"[{host}]" if ":" in host else host
    return f"{formatted_host}:{port}"


def parse_sntp_response(packet: bytes, now_ts: float) -> float:
    """Parse an RFC 4330 SNTP response and return signed drift ``now_ts - server_ts`` in seconds."""
    if len(packet) < 48:
        raise ValueError("SNTP response must be at least 48 bytes")
    seconds, fraction = struct.unpack("!II", packet[40:48])
    if seconds == 0:
        raise ValueError("SNTP transmit timestamp is zero")
    server_ts = (seconds - _NTP_EPOCH_OFFSET) + (fraction / (1 << 32))
    return float(now_ts - server_ts)


def _classify_drift_status(drift_seconds: float) -> CheckStatus:
    abs_drift = abs(drift_seconds)
    if abs_drift <= 60.0:
        return "ok"
    if abs_drift <= 90.0:
        return "warn"
    return "error"


def _query_sntp(server: str, timeout: float) -> float:
    deadline = time.monotonic() + max(0.05, timeout)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(_remaining(deadline))
        t0 = time.time()
        sock.sendto(_SNTP_REQUEST, (server, 123))
        sock.settimeout(_remaining(deadline))
        data, _ = sock.recvfrom(64)
        t1 = time.time()
    return parse_sntp_response(data, (t0 + t1) / 2.0)


def _open_direct_connection(
    scheme: str,
    host: str,
    port: int,
    deadline: float,
) -> http.client.HTTPConnection:
    conn_timeout = _remaining(deadline)
    if scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host,
            port=port,
            timeout=conn_timeout,
            context=ssl.create_default_context(),
        )
    elif scheme == "http":
        conn = http.client.HTTPConnection(host, port=port, timeout=conn_timeout)
    else:
        raise ValueError(f"unsupported_scheme:{scheme}")
    conn.connect()
    if conn.sock is not None:
        conn.sock.settimeout(_remaining(deadline))
    return conn


def _query_http_date(url: str, timeout: float) -> float | None:
    deadline = time.monotonic() + max(0.05, timeout)
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    if not host or scheme not in {"http", "https"}:
        return None
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn: http.client.HTTPConnection | None = None
    try:
        conn = _open_direct_connection(scheme, host, port, deadline)
        conn.request(
            "HEAD",
            path,
            headers={
                "Host": _format_host_header(host, port, scheme),
                "User-Agent": _USER_AGENT,
                "Connection": "close",
            },
        )
        if conn.sock is not None:
            conn.sock.settimeout(_remaining(deadline))
        resp = conn.getresponse()
        date_header = resp.getheader("Date")
        if not date_header:
            return None
        server_dt = parsedate_to_datetime(date_header)
        if server_dt.tzinfo is None:
            server_dt = server_dt.replace(tzinfo=timezone.utc)
        return float(time.time() - server_dt.timestamp())
    finally:
        if conn is not None:
            conn.close()


def probe_clock_drift(
    timeout: float = 2.0,
    sntp_fn: Callable[[str, float], float | None] | None = None,
    http_date_fn: Callable[[str, float], float | None] | None = None,
    allow_http_fallback: bool = True,
) -> ClockDriftResult:
    """Measure local clock drift via concurrent SNTP queries with optional HTTPS Date fallback."""
    total_budget = max(0.05, timeout)
    deadline = time.monotonic() + total_budget
    sntp_query = sntp_fn or _query_sntp
    http_query = http_date_fn or _query_http_date

    sntp_deadline = (
        min(deadline, time.monotonic() + max(0.05, total_budget * 0.6))
        if allow_http_fallback
        else deadline
    )
    pool = ThreadPoolExecutor(max_workers=len(DEFAULT_NTP_SERVERS))
    try:
        future_to_server: dict[Future[float | None], str] = {}
        for server in DEFAULT_NTP_SERVERS:
            fut = pool.submit(sntp_query, server, max(0.05, sntp_deadline - time.monotonic()))
            future_to_server[fut] = server
        pending = set(future_to_server.keys())
        while pending:
            remaining = sntp_deadline - time.monotonic()
            if remaining <= 0:
                break
            done, pending = wait(pending, timeout=remaining, return_when=FIRST_COMPLETED)
            if not done:
                break
            for fut in done:
                server = future_to_server[fut]
                try:
                    drift = fut.result()
                except Exception:
                    continue
                if drift is None:
                    continue
                drift_val = float(drift)
                return ClockDriftResult(
                    drift_seconds=drift_val,
                    source=f"sntp:{server}",
                    status=_classify_drift_status(drift_val),
                    note=f"drift={drift_val:+.1f}s via {server}",
                )
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    if not allow_http_fallback:
        return ClockDriftResult(
            drift_seconds=None,
            source="unavailable",
            status="warn",
            note="all SNTP probes failed; HTTP Date fallback skipped (no_direct_baseline)",
        )

    for url in DEFAULT_DIRECT_TARGETS:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            drift = http_query(url, remaining)
        except Exception:
            continue
        if drift is None:
            continue
        drift_val = float(drift)
        return ClockDriftResult(
            drift_seconds=drift_val,
            source=f"http_date:{url}",
            status=_classify_drift_status(drift_val),
            note=f"drift={drift_val:+.1f}s via HTTP Date fallback",
        )

    return ClockDriftResult(
        drift_seconds=None,
        source="unavailable",
        status="warn",
        note="all SNTP and HTTP Date clock probes failed",
    )


def _format_error(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "connection_refused"
    return str(exc) or exc.__class__.__name__


def probe_url_direct(
    url: str,
    timeout: float = 3.5,
    via_tun_label: bool = False,
    group: Literal["domestic", "international", "custom"] = "domestic",
) -> TargetProbeResult:
    """Probe ``url`` directly via ``http.client``, explicitly bypassing system/env proxies."""
    started = time.monotonic()
    deadline = started + max(0.05, timeout)
    path_label: Literal["direct", "os_default_route_via_tun"] = (
        "os_default_route_via_tun" if via_tun_label else "direct"
    )
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    if not host or scheme not in {"http", "https"}:
        redacted_url, _ = sanitize_url(url)
        return TargetProbeResult(
            url=url,
            path=path_label,
            group=group,
            ok=False,
            latency_ms=int((time.monotonic() - started) * 1000),
            error=f"unsupported_url:{redacted_url}",
        )
    port = parsed.port or (443 if scheme == "https" else 80)
    req_path = parsed.path or "/"
    if parsed.query:
        req_path = f"{req_path}?{parsed.query}"

    conn: http.client.HTTPConnection | None = None
    try:
        conn = _open_direct_connection(scheme, host, port, deadline)
        conn.request(
            "GET",
            req_path,
            headers={
                "Host": _format_host_header(host, port, scheme),
                "User-Agent": _USER_AGENT,
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        if conn.sock is not None:
            conn.sock.settimeout(_remaining(deadline))
        resp = conn.getresponse()
        status_code = int(resp.status)
        ok = 200 <= status_code < 400
        return TargetProbeResult(
            url=url,
            path=path_label,
            group=group,
            ok=ok,
            status_code=status_code,
            latency_ms=int((time.monotonic() - started) * 1000),
            error=None if ok else f"HTTP {status_code}",
        )
    except Exception as exc:
        return TargetProbeResult(
            url=url,
            path=path_label,
            group=group,
            ok=False,
            latency_ms=int((time.monotonic() - started) * 1000),
            error=_format_error(exc),
        )
    finally:
        if conn is not None:
            conn.close()


def _send_origin_get_and_read_status(
    sock: socket.socket,
    req_path: str,
    host_header: str,
    deadline: float,
) -> tuple[int | None, str | None]:
    request = (
        f"GET {req_path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"User-Agent: {_USER_AGENT}\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    sock.settimeout(_remaining(deadline))
    sock.sendall(request)
    status_bytes = _recv_until(sock, b"\n", _MAX_STATUS_LINE_BYTES, deadline)
    code = _parse_http_status_code(status_bytes)
    if code is None:
        return None, "invalid_http_response"
    return code, None


def _probe_via_socks5(
    active_sock: socket.socket,
    *,
    scheme: str,
    target_host: str,
    target_port: int,
    req_path: str,
    host_header: str,
    deadline: float,
) -> tuple[socket.socket, int | None, str | None]:
    active_sock.settimeout(_remaining(deadline))
    active_sock.sendall(b"\x05\x01\x00")
    method_reply = _recv_exact(active_sock, 2, deadline)
    if method_reply[0] != 5:
        return active_sock, None, "invalid_socks5_response"
    if method_reply[1] == 0x02:
        return active_sock, None, "proxy_auth_required"
    if method_reply[1] != 0x00:
        return active_sock, None, f"socks5_auth_rejected:{method_reply[1]}"

    host_bytes = target_host.encode("idna")
    if not (1 <= len(host_bytes) <= 255):
        return active_sock, None, "invalid_target_hostname"
    # Always send ATYP=0x03 so DNS resolution happens remotely on the proxy side.
    connect_req = (
        b"\x05\x01\x00\x03"
        + bytes([len(host_bytes)])
        + host_bytes
        + struct.pack("!H", target_port)
    )
    active_sock.settimeout(_remaining(deadline))
    active_sock.sendall(connect_req)

    reply_hdr = _recv_exact(active_sock, 4, deadline)
    if reply_hdr[0] != 5:
        return active_sock, None, "invalid_socks5_response"
    if reply_hdr[1] != 0:
        return active_sock, None, f"socks5_connect_failed:{reply_hdr[1]}"

    atyp = reply_hdr[3]
    if atyp == 0x01:
        _recv_exact(active_sock, 6, deadline)
    elif atyp == 0x04:
        _recv_exact(active_sock, 18, deadline)
    elif atyp == 0x03:
        bnd_len = _recv_exact(active_sock, 1, deadline)[0]
        _recv_exact(active_sock, bnd_len + 2, deadline)
    else:
        return active_sock, None, f"socks5_invalid_atyp:{atyp}"

    if scheme == "https":
        active_sock.settimeout(_remaining(deadline))
        active_sock = ssl.create_default_context().wrap_socket(
            active_sock,
            server_hostname=target_host,
        )

    code, err = _send_origin_get_and_read_status(active_sock, req_path, host_header, deadline)
    return active_sock, code, err


def _probe_via_http_proxy(
    active_sock: socket.socket,
    *,
    url: str,
    scheme: str,
    target_host: str,
    target_port: int,
    req_path: str,
    host_header: str,
    deadline: float,
) -> tuple[socket.socket, int | None, str | None]:
    if scheme == "https":
        connect_target = _format_connect_authority(target_host, target_port)
        connect_req = (
            f"CONNECT {connect_target} HTTP/1.1\r\n"
            f"Host: {connect_target}\r\n"
            f"User-Agent: {_USER_AGENT}\r\n"
            "Proxy-Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        active_sock.settimeout(_remaining(deadline))
        active_sock.sendall(connect_req)
        header_block = _recv_until(active_sock, b"\r\n\r\n", _MAX_CONNECT_HEADER_BYTES, deadline)
        connect_code = _parse_http_status_code(header_block)
        if connect_code is None:
            return active_sock, None, "invalid_proxy_connect_response"
        if connect_code == 407:
            return active_sock, 407, "407 Proxy Authentication Required"
        if not (200 <= connect_code < 300):
            return active_sock, connect_code, f"proxy_connect_failed:{connect_code}"

        active_sock.settimeout(_remaining(deadline))
        active_sock = ssl.create_default_context().wrap_socket(
            active_sock,
            server_hostname=target_host,
        )
        code, err = _send_origin_get_and_read_status(active_sock, req_path, host_header, deadline)
        return active_sock, code, err

    request = (
        f"GET {url} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"User-Agent: {_USER_AGENT}\r\n"
        "Accept: */*\r\n"
        "Proxy-Connection: close\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    active_sock.settimeout(_remaining(deadline))
    active_sock.sendall(request)
    status_bytes = _recv_until(active_sock, b"\n", _MAX_STATUS_LINE_BYTES, deadline)
    code = _parse_http_status_code(status_bytes)
    if code is None:
        return active_sock, None, "invalid_http_response"
    if code == 407:
        return active_sock, 407, "407 Proxy Authentication Required"
    return active_sock, code, None


def probe_url_via_proxy(
    url: str,
    proxy_endpoint: ProxyEndpoint,
    timeout: float = 3.5,
    group: Literal["domestic", "international", "custom"] = "international",
) -> TargetProbeResult:
    """Probe ``url`` through an HTTP/HTTPS or SOCKS5 proxy without sending raw credentials."""
    started = time.monotonic()
    deadline = started + max(0.05, timeout)
    proxy_used = proxy_endpoint.raw_redacted

    def _fail(error: str, status_code: int | None = None) -> TargetProbeResult:
        return TargetProbeResult(
            url=url,
            path="via_proxy",
            group=group,
            ok=False,
            status_code=status_code,
            latency_ms=int((time.monotonic() - started) * 1000),
            error=error,
            proxy_used=proxy_used,
        )

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    target_host = parsed.hostname
    if not target_host or scheme not in {"http", "https"}:
        redacted_url, _ = sanitize_url(url)
        return _fail(f"unsupported_url:{redacted_url}")
    target_port = parsed.port or (443 if scheme == "https" else 80)
    req_path = parsed.path or "/"
    if parsed.query:
        req_path = f"{req_path}?{parsed.query}"
    host_header = _format_host_header(target_host, target_port, scheme)
    request_url = f"{scheme}://{host_header}{req_path}"

    proxy_scheme = proxy_endpoint.scheme.lower()
    proxy_host = proxy_endpoint.host.strip().strip("[]")
    proxy_port = proxy_endpoint.port
    if not proxy_host:
        return _fail("missing_proxy_host")
    if proxy_port is None or not (1 <= proxy_port <= 65535):
        return _fail("missing_proxy_port")
    if proxy_scheme not in {"http", "https", "socks5", "socks5h", "socks"}:
        return _fail(f"unsupported_proxy_scheme:{proxy_scheme}")
    if proxy_scheme == "https" and scheme == "https":
        return _fail("unsupported_tls_over_https_proxy")

    active_sock: socket.socket | None = None
    try:
        active_sock = socket.create_connection((proxy_host, proxy_port), timeout=_remaining(deadline))
        if proxy_scheme == "https":
            active_sock.settimeout(_remaining(deadline))
            active_sock = ssl.create_default_context().wrap_socket(
                active_sock,
                server_hostname=proxy_host,
            )

        if proxy_scheme in {"socks5", "socks5h", "socks"}:
            active_sock, status_code, err = _probe_via_socks5(
                active_sock,
                scheme=scheme,
                target_host=target_host,
                target_port=target_port,
                req_path=req_path,
                host_header=host_header,
                deadline=deadline,
            )
        else:
            active_sock, status_code, err = _probe_via_http_proxy(
                active_sock,
                url=request_url,
                scheme=scheme,
                target_host=target_host,
                target_port=target_port,
                req_path=req_path,
                host_header=host_header,
                deadline=deadline,
            )

        if err is not None:
            return _fail(err, status_code=status_code)
        ok = status_code is not None and 200 <= status_code < 400
        return TargetProbeResult(
            url=url,
            path="via_proxy",
            group=group,
            ok=ok,
            status_code=status_code,
            latency_ms=int((time.monotonic() - started) * 1000),
            error=None if ok else f"HTTP {status_code}",
            proxy_used=proxy_used,
        )
    except Exception as exc:
        return _fail(_format_error(exc))
    finally:
        if active_sock is not None:
            try:
                active_sock.close()
            except OSError:
                pass


def probe_l5(
    active_proxy: ProxyEndpoint | None,
    tun_owns_default_route: bool,
    proxy_targets: Sequence[str] | None = None,
    direct_targets: Sequence[str] | None = None,
    no_direct_baseline: bool = False,
    timeout: float = 3.5,
    clock_fn: Callable[[float], ClockDriftResult] | None = None,
    direct_probe_fn: Callable[..., TargetProbeResult] | None = None,
    proxy_probe_fn: Callable[..., TargetProbeResult] | None = None,
) -> L5Result:
    """Run clock drift and TUN-aware direct/proxy reachability probes concurrently."""
    topology_mode: Literal["standard", "tun_default_route"] = (
        "tun_default_route" if tun_owns_default_route else "standard"
    )
    proxy_used = active_proxy.raw_redacted if active_proxy is not None else None
    run_clock = clock_fn or (
        lambda t: probe_clock_drift(timeout=t, allow_http_fallback=not no_direct_baseline)
    )
    run_direct = direct_probe_fn or probe_url_direct
    run_proxy = proxy_probe_fn or probe_url_via_proxy

    eff_direct_targets = list(direct_targets) if direct_targets is not None else list(DEFAULT_DIRECT_TARGETS)
    direct_group: Literal["domestic", "custom"] = "domestic" if direct_targets is None else "custom"
    eff_proxy_targets = list(proxy_targets) if proxy_targets is not None else list(DEFAULT_PROXY_TARGETS)
    proxy_group: Literal["international", "custom"] = "international" if proxy_targets is None else "custom"

    direct_jobs: list[tuple[str, bool, Literal["domestic", "international", "custom"]]] = []
    if not no_direct_baseline:
        for url in eff_direct_targets:
            direct_jobs.append((url, tun_owns_default_route, direct_group))

    proxy_jobs: list[tuple[str, Literal["international", "custom"]]] = []
    if active_proxy is not None:
        for url in eff_proxy_targets:
            proxy_jobs.append((url, proxy_group))
    elif tun_owns_default_route:
        for url in eff_proxy_targets:
            direct_jobs.append((url, True, proxy_group))

    total_tasks = 1 + len(direct_jobs) + len(proxy_jobs)
    pool = ThreadPoolExecutor(max_workers=min(_MAX_PROBE_WORKERS, max(1, total_tasks)))
    try:
        clock_timeout = min(2.0, max(0.05, timeout))
        clock_future = pool.submit(run_clock, clock_timeout)
        direct_futures = [
            (url, via_tun, grp, pool.submit(run_direct, url, timeout=timeout, via_tun_label=via_tun, group=grp))
            for url, via_tun, grp in direct_jobs
        ]
        proxy_futures = [
            (url, grp, pool.submit(run_proxy, url, active_proxy, timeout=timeout, group=grp))
            for url, grp in proxy_jobs
            if active_proxy is not None
        ]
        all_futs: list[Future[object]] = [clock_future]
        all_futs.extend(fut for _, _, _, fut in direct_futures)
        all_futs.extend(fut for _, _, fut in proxy_futures)
        done, _ = wait(all_futs, timeout=max(0.5, timeout + 0.5))

        if clock_future in done:
            try:
                clock_result = clock_future.result()
            except Exception as exc:
                clock_result = ClockDriftResult(
                    drift_seconds=None,
                    source="error",
                    status="warn",
                    note=_format_error(exc),
                )
        else:
            clock_future.cancel()
            clock_result = ClockDriftResult(
                drift_seconds=None,
                source="timeout",
                status="warn",
                note="clock probe timed out",
            )

        direct_probes: list[TargetProbeResult] = []
        for url, via_tun, grp, fut in direct_futures:
            path_label: Literal["direct", "os_default_route_via_tun"] = (
                "os_default_route_via_tun" if via_tun else "direct"
            )
            if fut in done:
                try:
                    direct_probes.append(fut.result())
                except Exception as exc:
                    direct_probes.append(
                        TargetProbeResult(url=url, path=path_label, group=grp, ok=False, error=_format_error(exc))
                    )
            else:
                fut.cancel()
                direct_probes.append(
                    TargetProbeResult(url=url, path=path_label, group=grp, ok=False, error="timeout")
                )

        proxy_probes: list[TargetProbeResult] = []
        for url, grp, fut in proxy_futures:
            if fut in done:
                try:
                    proxy_probes.append(fut.result())
                except Exception as exc:
                    proxy_probes.append(
                        TargetProbeResult(
                            url=url,
                            path="via_proxy",
                            group=grp,
                            ok=False,
                            error=_format_error(exc),
                            proxy_used=proxy_used,
                        )
                    )
            else:
                fut.cancel()
                proxy_probes.append(
                    TargetProbeResult(
                        url=url,
                        path="via_proxy",
                        group=grp,
                        ok=False,
                        error="timeout",
                        proxy_used=proxy_used,
                    )
                )
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    all_probes = direct_probes + proxy_probes
    if clock_result.status == "error":
        status: CheckStatus = "error"
    elif proxy_probes and not any(item.ok for item in proxy_probes):
        status = "error"
    elif tun_owns_default_route and active_proxy is None and all_probes and not any(item.ok for item in all_probes):
        status = "error"
    elif clock_result.status == "warn" or any(not item.ok for item in all_probes):
        status = "warn"
    elif not all_probes:
        status = "info"
    else:
        status = "ok"

    direct_ok = sum(1 for item in direct_probes if item.ok)
    proxy_ok = sum(1 for item in proxy_probes if item.ok)
    note = (
        f"topology={topology_mode}, clock={clock_result.status}, "
        f"direct={direct_ok}/{len(direct_probes)}, proxy={proxy_ok}/{len(proxy_probes)}"
    )
    return L5Result(
        clock=clock_result,
        topology_mode=topology_mode,
        proxy_used=proxy_used,
        direct_probes=direct_probes,
        proxy_probes=proxy_probes,
        status=status,
        note=note,
    )
