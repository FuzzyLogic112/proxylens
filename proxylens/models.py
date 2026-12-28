"""Strongly typed dataclass contracts for ProxyLens diagnostics and fixes."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

CheckStatus = Literal["ok", "warn", "error", "info", "skipped"]
Severity = Literal["critical", "warning", "info"]


@dataclass
class ProxyEndpoint:
    raw_redacted: str
    scheme: str
    host: str
    port: int | None
    scope: Literal["loopback", "lan_or_external"]
    has_credentials: bool
    source: str
    protocol_key: str = ""


@dataclass
class ProcessInfo:
    pid: int
    name: str


@dataclass
class ListeningPort:
    address: str
    port: int
    pid: int
    process_name: str
    is_proxy_process: bool
    protocols: list[str] = field(default_factory=list)
    handshake_error: str | None = None


@dataclass
class L1Result:
    processes: list[ProcessInfo]
    listening_ports: list[ListeningPort]
    active_proxy_ports: list[ListeningPort]
    status: CheckStatus
    note: str = ""


@dataclass
class LayerEntry:
    layer: str
    enabled: bool
    endpoints: list[ProxyEndpoint]
    bypass: list[str] = field(default_factory=list)
    pac_url: str | None = None
    pac_has_credentials: bool = False
    wpad_enabled: bool | None = None
    details: dict[str, Any] = field(default_factory=dict)
    status: CheckStatus = "ok"
    note: str = ""


@dataclass
class L2Result:
    layers: list[LayerEntry]
    status: CheckStatus
    note: str = ""


@dataclass
class AdapterInfo:
    name: str
    description: str
    status: str
    if_index: int | None = None
    metric: int | None = None
    category: Literal["physical", "tun", "vpn", "other"] = "other"


@dataclass
class RouteInfo:
    destination: str
    next_hop: str
    if_index: int
    interface_alias: str
    route_metric: int
    interface_metric: int
    effective_metric: int


@dataclass
class L3Result:
    tun_active: bool
    tun_owns_default_route: bool
    has_fake_ip_route: bool
    tun_adapters: list[AdapterInfo]
    vpn_adapters: list[AdapterInfo]
    default_routes: list[RouteInfo]
    metric_conflicts: list[str]
    status: CheckStatus
    note: str = ""


@dataclass
class DnsResolution:
    domain: str
    ips: list[str]
    is_fake_ip: bool
    error: str | None = None
    duration_ms: int = 0


@dataclass
class L4Result:
    hosts_entries: list[dict[str, str]]
    localhost_ipv6_first: bool
    resolutions: list[DnsResolution]
    fake_ip_detected: bool
    fake_ip_stale: bool
    status: CheckStatus
    note: str = ""


@dataclass
class ClockDriftResult:
    drift_seconds: float | None
    source: str
    status: CheckStatus
    note: str = ""


@dataclass
class TargetProbeResult:
    url: str
    path: Literal["direct", "via_proxy", "os_default_route_via_tun"]
    group: Literal["domestic", "international", "custom"]
    ok: bool
    status_code: int | None = None
    latency_ms: int = 0
    error: str | None = None
    proxy_used: str | None = None


@dataclass
class L5Result:
    clock: ClockDriftResult
    topology_mode: Literal["standard", "tun_default_route"]
    proxy_used: str | None
    direct_probes: list[TargetProbeResult]
    proxy_probes: list[TargetProbeResult]
    status: CheckStatus
    note: str = ""


@dataclass
class Finding:
    id: str
    severity: Severity
    layer: str
    title: str
    evidence: list[str]
    explanation: str
    recommended_fix_id: str | None = None
    manual_steps: list[str] = field(default_factory=list)


@dataclass
class FixActionSpec:
    id: str
    title: str
    description: str
    safe_auto: bool
    targets: list[str] = field(default_factory=list)
    blocked_reason: str | None = None


@dataclass
class DiagnosticReport:
    meta: dict[str, Any]
    l1: L1Result
    l2: L2Result
    l3: L3Result | None
    l4: L4Result | None
    l5: L5Result | None
    findings: list[Finding]
    fix_actions: list[FixActionSpec]
    duration_ms: int
    mode: Literal["full", "layers_fast"] = "full"

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report and all nested dataclasses to plain Python containers."""
        return asdict(self)


@dataclass
class SnapshotRecord:
    id: str
    created_at: str
    action_id: str
    path: str
    before: dict[str, Any]
    after: dict[str, Any]


@dataclass
class FixExecutionResult:
    ok: bool
    action_id: str
    message: str
    snapshot_path: str | None = None
    changes: list[str] = field(default_factory=list)
