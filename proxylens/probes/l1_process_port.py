"""L1 fast probe: proxy processes, TCP/IPv6 listening ports, and protocol handshakes.

Uses only native Windows commands (``tasklist`` and ``netstat``) — never PowerShell —
so fast layer checks complete without shell cold-start overhead.
"""

from __future__ import annotations

from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
import csv
import io
import re
import socket

from proxylens.models import L1Result, ListeningPort, ProcessInfo
from proxylens.sanitize import is_loopback_host
from proxylens.sysadapter import SystemAdapter

KNOWN_PROXY_PROCESSES: frozenset[str] = frozenset(
    {
        "v2rayn",
        "xray",
        "v2ray",
        "mihomo",
        "verge-mihomo",
        "clash",
        "clash-verge",
        "clash-verge-service",
        "clash-nyanpasu",
        "clash-meta",
        "sing-box",
        "hiddify",
        "hiddifycli",
        "nekoray",
        "nekobox",
        "flclash",
        "naive",
        "ss-local",
        "trojan",
    }
)

COMMON_PROXY_PORTS: tuple[int, ...] = (10808, 10809, 1080, 7890, 7897, 2080, 2081, 20170, 20171)

_HTTP_PROXY_PROBE = (
    b"GET http://example.invalid/ HTTP/1.1\r\n"
    b"Host: example.invalid\r\n"
    b"Proxy-Connection: close\r\n"
    b"Connection: close\r\n\r\n"
)
_HTTP_STATUS_RE = re.compile(r"^HTTP/1\.[01]\s+(\d{3})\b")
_VALID_HTTP_PROXY_CODES: frozenset[int] = frozenset({200, 400, 403, 407, 502, 503, 504})
_WILDCARD_BIND_TO_LOOPBACK: dict[str, str] = {"0.0.0.0": "127.0.0.1", "::": "::1"}
_MAX_PORT_WORKERS = 8


def _is_known_proxy_process(name: str) -> bool:
    cleaned = name.strip().lower()
    if cleaned.endswith(".exe"):
        cleaned = cleaned[:-4]
    return cleaned in KNOWN_PROXY_PROCESSES


def _parse_tasklist_csv(output: str) -> dict[int, str]:
    pid_to_name: dict[int, str] = {}
    if not output.strip():
        return pid_to_name
    for row in csv.reader(io.StringIO(output)):
        if len(row) < 2:
            continue
        name = row[0].strip()
        if not name:
            continue
        try:
            pid = int(row[1].strip())
        except ValueError:
            continue
        pid_to_name[pid] = name
    return pid_to_name


def _parse_host_port(endpoint: str) -> tuple[str, int] | None:
    value = endpoint.strip()
    if not value:
        return None
    if value.startswith("["):
        close_idx = value.find("]")
        if close_idx <= 1 or close_idx + 2 >= len(value) or value[close_idx + 1] != ":":
            return None
        host = value[1:close_idx]
        port_str = value[close_idx + 2 :]
    else:
        if ":" not in value:
            return None
        host, port_str = value.rsplit(":", 1)
    try:
        port = int(port_str)
    except ValueError:
        return None
    if not host or not (1 <= port <= 65535):
        return None
    return host, port


def _parse_netstat_listening(output: str) -> list[tuple[str, int, int]]:
    entries: list[tuple[str, int, int]] = []
    for raw_line in output.splitlines():
        parts = raw_line.split()
        if len(parts) < 5:
            continue
        if parts[0].upper() not in {"TCP", "TCPV6"}:
            continue
        state = parts[3]
        if state.upper() != "LISTENING" and state != "侦听":
            continue
        parsed_addr = _parse_host_port(parts[1])
        if parsed_addr is None:
            continue
        try:
            pid = int(parts[4])
        except ValueError:
            continue
        host, port = parsed_addr
        entries.append((host, port, pid))
    return entries


def _probe_socks5(host: str, port: int, timeout: float) -> tuple[bool, str | None]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            buf = bytearray()
            while len(buf) < 2:
                chunk = sock.recv(2 - len(buf))
                if not chunk:
                    break
                buf.extend(chunk)
            if len(buf) == 2 and buf[0] == 5 and buf[1] in (0, 2):
                return True, None
            return False, "invalid_socks5_response"
    except TimeoutError:
        return False, "timeout"
    except ConnectionRefusedError:
        return False, "connection_refused"
    except OSError as exc:
        return False, str(exc) or exc.__class__.__name__


def _probe_http_proxy(host: str, port: int, timeout: float) -> tuple[bool, str | None]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(_HTTP_PROXY_PROBE)
            buf = bytearray()
            while b"\n" not in buf and len(buf) < 512:
                chunk = sock.recv(512 - len(buf))
                if not chunk:
                    break
                buf.extend(chunk)
            first_line = buf.split(b"\n", 1)[0].decode("ascii", errors="replace").strip()
            match = _HTTP_STATUS_RE.match(first_line)
            if match:
                code = int(match.group(1))
                if code in _VALID_HTTP_PROXY_CODES:
                    return True, None
                return False, f"unexpected_http_status:{code}"
            return False, "invalid_http_response"
    except TimeoutError:
        return False, "timeout"
    except ConnectionRefusedError:
        return False, "connection_refused"
    except OSError as exc:
        return False, str(exc) or exc.__class__.__name__


def probe_port_protocols(host: str, port: int, timeout: float = 1.2) -> tuple[list[str], str | None]:
    """Probe whether ``host:port`` speaks SOCKS5, HTTP proxy, or mixed protocols."""
    target_host = host.strip()
    if target_host.startswith("[") and target_host.endswith("]"):
        target_host = target_host[1:-1]

    # Run both handshakes concurrently so tarpit sockets converge within ~timeout.
    with ThreadPoolExecutor(max_workers=2) as pool:
        socks_future = pool.submit(_probe_socks5, target_host, port, timeout)
        http_future = pool.submit(_probe_http_proxy, target_host, port, timeout)
        socks_ok, socks_err = socks_future.result()
        http_ok, http_err = http_future.result()

    if http_ok and socks_ok:
        return ["http", "socks5", "mixed"], None
    if http_ok:
        return ["http"], None
    if socks_ok:
        return ["socks5"], None

    errors = [err for err in (socks_err, http_err) if err]
    for preferred in ("connection_refused", "timeout"):
        if preferred in errors:
            return [], preferred
    return [], errors[0] if errors else "handshake_failed"


def _probe_target_host(address: str) -> str | None:
    if address in _WILDCARD_BIND_TO_LOOPBACK:
        return _WILDCARD_BIND_TO_LOOPBACK[address]
    if is_loopback_host(address):
        return address.strip("[]")
    return None


def _matches_candidate(lp: ListeningPort, cand_host: str, cand_port: int) -> bool:
    if lp.port != cand_port:
        return False
    addr_low = lp.address.strip("[]").lower()
    cand_low = cand_host.strip("[]").lower()
    if addr_low == cand_low or addr_low in _WILDCARD_BIND_TO_LOOPBACK:
        return True
    return cand_low == "localhost" and is_loopback_host(addr_low)


def probe_l1(
    adapter: SystemAdapter,
    candidate_ports: Iterable[tuple[str, int]] = (),
    handshake_timeout: float = 1.2,
) -> L1Result:
    """Collect proxy processes, relevant listening ports, and protocol handshake results."""
    notes: list[str] = []

    # Run the three read-only OS lookups concurrently so worst-case latency stays ~2s.
    with ThreadPoolExecutor(max_workers=3) as pool:
        tasklist_future = pool.submit(adapter.run_command, ["tasklist", "/fo", "csv", "/nh"], 2.0)
        netstat_futures = {
            proto: pool.submit(adapter.run_command, ["netstat", "-ano", "-p", proto], 2.0)
            for proto in ("tcp", "tcpv6")
        }
        tasklist_res = tasklist_future.result()
        netstat_results = {proto: fut.result() for proto, fut in netstat_futures.items()}

    if tasklist_res.timed_out or tasklist_res.returncode != 0:
        notes.append("tasklist unavailable or failed")
    pid_to_name = _parse_tasklist_csv(tasklist_res.stdout)

    netstat_entries: list[tuple[str, int, int]] = []
    seen_netstat: set[tuple[str, int, int]] = set()
    for proto in ("tcp", "tcpv6"):
        ns_res = netstat_results[proto]
        if ns_res.timed_out or ns_res.returncode != 0:
            notes.append(f"netstat {proto} unavailable or failed")
            continue
        for item in _parse_netstat_listening(ns_res.stdout):
            if item not in seen_netstat:
                seen_netstat.add(item)
                netstat_entries.append(item)

    processes = sorted(
        (ProcessInfo(pid=pid, name=name) for pid, name in pid_to_name.items() if _is_known_proxy_process(name)),
        key=lambda proc: (proc.name.lower(), proc.pid),
    )

    normalized_candidates: list[tuple[str, int]] = []
    seen_candidates: set[tuple[str, int]] = set()
    for raw_host, raw_port in candidate_ports:
        if not isinstance(raw_port, int) or not (1 <= raw_port <= 65535):
            continue
        clean_host = raw_host.strip().strip("[]")
        if not is_loopback_host(clean_host):
            continue
        key = (clean_host.lower(), raw_port)
        if key not in seen_candidates:
            seen_candidates.add(key)
            normalized_candidates.append((clean_host, raw_port))

    common_set = set(COMMON_PROXY_PORTS)
    listening_ports: list[ListeningPort] = []
    for address, port, pid in netstat_entries:
        proc_name = pid_to_name.get(pid, "unknown")
        is_proxy = _is_known_proxy_process(proc_name)
        is_candidate = any(
            port == cand_port
            and (
                address.strip("[]").lower() == cand_host.lower()
                or address in _WILDCARD_BIND_TO_LOOPBACK
                or (cand_host.lower() == "localhost" and is_loopback_host(address))
            )
            for cand_host, cand_port in normalized_candidates
        )
        if not (is_proxy or port in common_set or is_candidate):
            continue
        listening_ports.append(
            ListeningPort(
                address=address,
                port=port,
                pid=pid,
                process_name=proc_name,
                is_proxy_process=is_proxy,
            )
        )

    targets_to_listeners: dict[tuple[str, int], list[ListeningPort]] = {}
    for lp in listening_ports:
        probe_host = _probe_target_host(lp.address)
        if probe_host is None:
            continue
        targets_to_listeners.setdefault((probe_host.lower(), lp.port), []).append(lp)

    extra_candidates: list[tuple[str, int]] = []
    for cand_host, cand_port in normalized_candidates:
        if any(_matches_candidate(lp, cand_host, cand_port) for lp in listening_ports):
            continue
        key = (cand_host.lower(), cand_port)
        if key not in targets_to_listeners:
            targets_to_listeners[key] = []
            extra_candidates.append((cand_host, cand_port))

    probe_targets = list(targets_to_listeners.keys())
    if probe_targets:
        workers = min(_MAX_PORT_WORKERS, max(1, len(probe_targets)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                target: pool.submit(probe_port_protocols, target[0], target[1], handshake_timeout)
                for target in probe_targets
            }
            for target, future in futures.items():
                protocols, err = future.result()
                listeners = targets_to_listeners[target]
                for lp in listeners:
                    lp.protocols = list(protocols)
                    lp.handshake_error = err
                if not listeners and protocols:
                    cand_host = next(
                        host for host, port in extra_candidates if (host.lower(), port) == target
                    )
                    listening_ports.append(
                        ListeningPort(
                            address=cand_host,
                            port=target[1],
                            pid=0,
                            process_name="unknown",
                            is_proxy_process=False,
                            protocols=list(protocols),
                            handshake_error=None,
                        )
                    )

    active_proxy_ports = [lp for lp in listening_ports if lp.protocols]
    if active_proxy_ports:
        status = "ok"
    elif processes or notes:
        status = "warn"
    else:
        status = "info"

    if not notes:
        if active_proxy_ports:
            note = f"detected {len(active_proxy_ports)} active local proxy port(s)"
        elif processes:
            note = "proxy process running without responding HTTP/SOCKS5 port"
        else:
            note = "no active local proxy process or port detected"
    else:
        note = "; ".join(notes)

    return L1Result(
        processes=processes,
        listening_ports=listening_ports,
        active_proxy_ports=active_proxy_ports,
        status=status,
        note=note,
    )
