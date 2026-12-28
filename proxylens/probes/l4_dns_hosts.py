"""L4 probe: Windows hosts file check, concurrent DNS resolution, and stale Fake-IP detection."""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
import ipaddress
import time

from proxylens.models import DnsResolution, L4Result
from proxylens.sysadapter import SystemAdapter

HOSTS_PATH = r"C:\Windows\System32\drivers\etc\hosts"
_FAKE_IP_NETWORK = ipaddress.IPv4Network("198.18.0.0/15")
_IPV4_LOOPBACK = ipaddress.IPv4Address("127.0.0.1")
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")
_MAX_DNS_WORKERS = 8


def is_fake_ip(ip: str) -> bool:
    """Return True if ``ip`` is an IPv4 address inside ``198.18.0.0/15``."""
    cleaned = ip.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and addr in _FAKE_IP_NETWORK


def parse_hosts_file(text: str) -> tuple[list[dict[str, str]], bool]:
    """Parse a hosts file into ``(entries, localhost_ipv6_first)`` ignoring comments and blanks."""
    entries: list[dict[str, str]] = []
    first_ipv6_idx: int | None = None
    first_ipv4_idx: int | None = None

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip_token = parts[0]
        try:
            parsed_ip = ipaddress.ip_address(ip_token)
        except ValueError:
            parsed_ip = None

        for host in parts[1:]:
            idx = len(entries)
            entries.append({"ip": ip_token, "host": host})
            if host.lower() == "localhost" and parsed_ip is not None:
                if parsed_ip == _IPV6_LOOPBACK and first_ipv6_idx is None:
                    first_ipv6_idx = idx
                elif parsed_ip == _IPV4_LOOPBACK and first_ipv4_idx is None:
                    first_ipv4_idx = idx

    localhost_ipv6_first = first_ipv6_idx is not None and (
        first_ipv4_idx is None or first_ipv6_idx < first_ipv4_idx
    )
    return entries, localhost_ipv6_first


def _resolve_one(adapter: SystemAdapter, domain: str) -> DnsResolution:
    started = time.monotonic()
    try:
        raw_ips = adapter.resolve_host(domain)
        ips = list(dict.fromkeys(str(ip).strip() for ip in raw_ips if str(ip).strip()))
        duration_ms = int((time.monotonic() - started) * 1000)
        return DnsResolution(
            domain=domain,
            ips=ips,
            is_fake_ip=any(is_fake_ip(ip) for ip in ips),
            error=None,
            duration_ms=duration_ms,
        )
    except Exception as exc:
        duration_ms = int((time.monotonic() - started) * 1000)
        return DnsResolution(
            domain=domain,
            ips=[],
            is_fake_ip=False,
            error=str(exc) or exc.__class__.__name__,
            duration_ms=duration_ms,
        )


def probe_l4(
    adapter: SystemAdapter,
    tun_active: bool,
    domains: Sequence[str] = ("www.baidu.com", "github.com", "www.cloudflare.com"),
    timeout: float = 2.0,
) -> L4Result:
    """Inspect hosts entries and resolve target domains concurrently with bounded timeout."""
    notes: list[str] = []
    hosts_text = adapter.read_file_text(HOSTS_PATH)
    if hosts_text is None:
        hosts_entries: list[dict[str, str]] = []
        localhost_ipv6_first = False
        notes.append("hosts file unreadable")
    else:
        hosts_entries, localhost_ipv6_first = parse_hosts_file(hosts_text)

    domain_list = list(domains)
    resolutions: list[DnsResolution] = []
    if domain_list:
        started = time.monotonic()
        budget = max(0.05, timeout)
        workers = min(_MAX_DNS_WORKERS, len(domain_list))
        pool = ThreadPoolExecutor(max_workers=workers)
        try:
            future_map: list[tuple[str, Future[DnsResolution]]] = [
                (domain, pool.submit(_resolve_one, adapter, domain)) for domain in domain_list
            ]
            done, _ = wait([fut for _, fut in future_map], timeout=budget)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            for domain, fut in future_map:
                if fut in done:
                    resolutions.append(fut.result())
                else:
                    fut.cancel()
                    resolutions.append(
                        DnsResolution(
                            domain=domain,
                            ips=[],
                            is_fake_ip=False,
                            error="timeout",
                            duration_ms=elapsed_ms,
                        )
                    )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    fake_ip_detected = any(item.is_fake_ip for item in resolutions)
    fake_ip_stale = fake_ip_detected and (not tun_active)

    if fake_ip_stale:
        status = "error"
        notes.append("stale Fake-IP DNS records detected while TUN is inactive")
    elif localhost_ipv6_first:
        status = "warn"
        notes.append("hosts maps ::1 to localhost ahead of 127.0.0.1")
    elif resolutions and all(item.error is not None for item in resolutions):
        status = "warn"
        notes.append("all DNS test resolutions failed")
    elif fake_ip_detected:
        status = "info"
        notes.append("Fake-IP DNS detected with active TUN")
    else:
        status = "ok"
        if not notes:
            notes.append("DNS and hosts look clean")

    return L4Result(
        hosts_entries=hosts_entries,
        localhost_ipv6_first=localhost_ipv6_first,
        resolutions=resolutions,
        fake_ip_detected=fake_ip_detected,
        fake_ip_stale=fake_ip_stale,
        status=status,
        note="; ".join(notes),
    )
