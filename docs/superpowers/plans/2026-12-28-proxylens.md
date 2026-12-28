# ProxyLens（通不通）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build ProxyLens（通不通）V1.0 — a zero-third-party-dependency Python 3.10–3.13 Windows local proxy network diagnostic and snapshot-reversible fixer tool exposing CLI, localhost Web workbench, offline two-tier sanitized HTML report, and read-only stdio MCP Server.

**Architecture:** Six-layer read-only probe pipeline (`l1_process_port`..`l5_clock_connect`) built over an injectable `SystemAdapter` for offline deterministic unit testing, feeding an 11-rule deterministic `analyzer.py`, concurrent `runner.py` (≤ 8s full budget; PowerShell-free fast L1+L2 mode), strict 6-action loopback-only zero-credential `fixer.py`, self-contained HTML/Web views (`report_html.py`, `web.py`), `cli.py`, and read-only `mcp_server.py`.

**Tech Stack:** Python 3.13 (3.10+ compatible, standard library only: `socket`, `ssl`, `http.client`, `http.server`, `urllib`, `winreg`, `ctypes`, `subprocess`, `concurrent.futures`, `json`, `dataclasses`, `unittest`), vanilla inline HTML/CSS/JS, Windows native CLI (`tasklist`, `netstat`, `netsh`, `ipconfig`, PowerShell JSON for L3).

**Spec:** `docs/superpowers/specs/2026-12-28-proxylens-design.md`

## Global Constraints

- Zero third-party runtime dependencies (Python 3.10–3.13 stdlib only; inline Web/HTML with zero external CDN links).
- Never read, scan, log, or display any proxy client node configs (`guiNConfig.json`, Clash profiles, subscription URLs, UUIDs, passwords).
- All proxy URLs containing `user:pass@` must be redacted to `scheme://***@host:port` across CLI, Web, JSON, HTML, and MCP outputs; `fixer.py` refuses auto-modifying or persisting any credential-bearing entry to disk snapshots.
- Auto-fix whitelist strictly limited to 6 actions (`clear_zombie_sysproxy`, `disable_wpad`, `flush_dns`, `clear_stale_env_proxy`, `clear_stale_git_proxy`, `sync_git_proxy_to_active`); `clear_*` actions strictly restricted to loopback targets (`127.0.0.1`, `localhost`, `::1`); atomic snapshot write required before any mutation.
- Full diagnosis must converge within ≤ 8s even with dead proxy ports or offline network; fast L1+L2 check must not invoke PowerShell.
- Web server must bind strictly to `127.0.0.1` and enforce random per-session `X-ProxyLens-Token`, `Host`, and `Origin` checks on all POST endpoints.
- MCP Server (`proxylens mcp`) is strictly read-only (only 3 diagnostic tools) and never writes non-JSON-RPC output to `stdout`.

## Review Focus

- **Localized Windows CP936/GBK console output & multi-protocol `ProxyServer` syntax**: Chinese `netsh winhttp` / `tasklist` / `netstat` outputs and semicolon-delimited WinINet strings (`http=127.0.0.1:10809;socks=127.0.0.1:10808`) or IPv6 `[::1]:10808` must parse cleanly without encoding crashes. *(Pinned in Task 1 & Task 2)*
- **Short/corrupted `DefaultConnectionSettings` blob & credentialed proxy values**: Missing or `<9`-byte WPAD blobs must fail closed without corrupting registry data; `user:pass@` entries must be redacted everywhere and rejected by `fixer.py`. *(Pinned in Task 1, Task 2 & Task 5)*
- **Tarpitted/unresponsive local proxy port or dead DNS**: A port accepting TCP and hanging forever must time out cleanly within probe bounds and never stall `run_diagnose()` beyond budget or raise uncaught exceptions. *(Pinned in Task 2 & Task 3)*
- **Pure-TUN or TUN + Tailscale active without local HTTP/SOCKS5 inbound port**: L5 must label OS-default-route probes as `os_default_route_via_tun` and `analyzer.py` must avoid falsely reporting ISP physical outage or `ZOMBIE_SYSTEM_PROXY`. *(Pinned in Task 3 & Task 4)*
- **Local Web CSRF / DNS-rebinding `Host` spoofing & MCP stdout cleanliness**: Malicious cross-origin or invalid-Host/invalid-token POSTs to `/api/fix` or `/api/rollback` must return `403` with zero side effects; `proxylens mcp` must emit only valid JSON-RPC on `stdout` and reject write/unknown tools. *(Pinned in Task 6 & Task 7)*

---

### Task 1: Core Package, Data Contracts, Two-Tier Sanitizer & System Adapter

**Files:**
- Create: `pyproject.toml`
- Create: `proxylens/__init__.py`
- Create: `proxylens/__main__.py`
- Create: `proxylens/models.py`
- Create: `proxylens/sanitize.py`
- Create: `proxylens/sysadapter.py`
- Test: `tests/test_sanitize.py`

**Interfaces:**
- Consumes: Python stdlib only.
- Produces:
  - `proxylens.models`: `CheckStatus` (`Literal["ok","warn","error","info","skipped"]`), `Severity` (`Literal["critical","warning","info"]`), `ProxyEndpoint(raw_redacted, scheme, host, port, scope, has_credentials, source, protocol_key="")`, `ProcessInfo(pid, name)`, `ListeningPort(address, port, pid, process_name, is_proxy_process, protocols: list[str], handshake_error: str | None = None)`, `L1Result`, `LayerEntry(layer, enabled, endpoints: list[ProxyEndpoint], bypass: list[str], pac_url: str | None, wpad_enabled: bool | None, details: dict, status: CheckStatus, note: str = "")`, `L2Result`, `AdapterInfo`, `RouteInfo`, `L3Result(tun_active, tun_owns_default_route, has_fake_ip_route, tun_adapters, vpn_adapters, default_routes, metric_conflicts, status, note)`, `DnsResolution`, `L4Result`, `ClockDriftResult`, `TargetProbeResult`, `L5Result`, `Finding(id, severity, layer, title, evidence: list[str], explanation, recommended_fix_id: str | None = None, manual_steps: list[str] = ...)`, `FixActionSpec(id, title, description, safe_auto: bool, targets: list[str], blocked_reason: str | None = None)`, `DiagnosticReport` (with `.to_dict()`), `SnapshotRecord`, `FixExecutionResult`.
  - `proxylens.sanitize`: `is_loopback_host(host: str) -> bool`, `parse_proxy_endpoint(raw: str, source: str, protocol_key: str = "") -> ProxyEndpoint | None`, `parse_wininet_proxy_server(raw: str, source: str = "wininet") -> list[ProxyEndpoint]`, `sanitize_url(raw: str) -> tuple[str, bool]`, `sanitize_path_for_share(path: str) -> str`, `sanitize_report_dict(data: dict, share_safe: bool = False) -> dict`.
  - `proxylens.sysadapter`: `CommandResult(returncode, stdout, stderr, timed_out)`, `SystemAdapter` (Protocol/ABC with `platform_name()`, `run_command(args, timeout)`, `read_wininet_settings()`, `write_wininet_settings(values)`, `read_env_vars()`, `write_user_env_var(name, value_or_none)`, `read_file_text(path)`, `broadcast_proxy_refresh()`, `resolve_host(hostname)`, `hostname()`), and `WindowsSystemAdapter`.

- [ ] **Step 1: Write failing tests in `tests/test_sanitize.py`**

```python
import unittest
from proxylens.sanitize import (
    is_loopback_host,
    parse_proxy_endpoint,
    parse_wininet_proxy_server,
    sanitize_report_dict,
    sanitize_url,
)

class TestSanitize(unittest.TestCase):
    def test_sanitize_url_masks_credentials_and_marks_flag(self):
        redacted, has_cred = sanitize_url("http://alice:s3cr3t@127.0.0.1:10809")
        self.assertEqual(redacted, "http://***@127.0.0.1:10809")
        self.assertTrue(has_cred)

    def test_parse_wininet_multi_protocol_and_ipv6(self):
        eps = parse_wininet_proxy_server("http=127.0.0.1:10809;socks=[::1]:10808")
        self.assertEqual([(e.protocol_key, e.host, e.port, e.scope) for e in eps], [
            ("http", "127.0.0.1", 10809, "loopback"),
            ("socks", "::1", 10808, "loopback"),
        ])

    def test_non_loopback_scope_detection(self):
        ep = parse_proxy_endpoint("http://192.168.1.2:7890", source="env")
        self.assertEqual(ep.scope, "lan_or_external")
        self.assertFalse(is_loopback_host("192.168.1.2"))

    def test_tier2_share_safe_redacts_username_hostname_and_internal_domains(self):
        sample = {
            "meta": {"hostname": "DESKTOP-WORK01"},
            "l2": {
                "layers": [{
                    "layer": "npm",
                    "bypass": ["localhost", "127.0.0.1", "*.corp.internal"],
                    "details": {"config_path": r"C:\Users\TestUser\.npmrc"},
                }]
            },
            "l4": {"hosts_entries": [{"host": "gitlab.corp.local", "ip": "10.0.0.8"}]},
        }
        out = sanitize_report_dict(sample, share_safe=True)
        self.assertEqual(out["meta"]["hostname"], "<HOSTNAME>")
        self.assertIn(r"C:\Users\<USER>\.npmrc", out["l2"]["layers"][0]["details"]["config_path"])
        self.assertIn("<INTERNAL_DOMAIN>", out["l2"]["layers"][0]["bypass"])
        self.assertEqual(out["l4"]["hosts_entries"][0]["host"], "<INTERNAL_DOMAIN>")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m unittest tests.test_sanitize -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'proxylens'`

- [ ] **Step 3: Implement `pyproject.toml`, `proxylens/__init__.py`, `proxylens/__main__.py`, `proxylens/models.py`, `proxylens/sanitize.py`, and `proxylens/sysadapter.py`**

Create standard-library-only `pyproject.toml` with console script `proxylens = "proxylens.cli:main"`. Implement all dataclasses in `models.py` with `to_dict()` serialization. Implement `sanitize.py` covering URL-encoded & plain `user:pass@`, IPv6 `[::1]:port`, multi-protocol WinINet strings, loopback detection (`127.0.0.1`, `localhost`, `::1`, `127.x.x.x`), and Tier 2 recursive redaction of `C:\Users\<name>\`, hostname, and non-public/custom internal domains (keeping public benchmark domains like `baidu.com`, `github.com`, `gstatic.com`, `cloudflare.com`, `miui.com`, `localhost` intact). Implement `WindowsSystemAdapter` with safe CP936/UTF-8 decoding (`errors="replace"`), `winreg` access, `DefaultConnectionSettings` read/write, and `wininet.dll` `InternetSetOptionW` + `WM_SETTINGCHANGE` broadcast.

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m unittest tests.test_sanitize -v`
Expected: PASS (all tests OK)

- [ ] **Step 5: Commit**

```bash
git add .gitignore pyproject.toml docs/ proxylens/ tests/test_sanitize.py
git commit -m "feat: scaffold proxylens core models, two-tier sanitizer, and system adapter"
```

---

### Task 2: Fast L1 Process/Port/Handshake Probe & L2 7-Layer Proxy Matrix Probe

**Files:**
- Create: `proxylens/probes/__init__.py`
- Create: `proxylens/probes/l1_process_port.py`
- Create: `proxylens/probes/l2_proxy_layers.py`
- Test: `tests/test_probes_l1_l2.py`

**Interfaces:**
- Consumes: `proxylens.models`, `proxylens.sanitize`, `proxylens.sysadapter.SystemAdapter`.
- Produces:
  - `proxylens.probes.l1_process_port`: `KNOWN_PROXY_PROCESSES: frozenset[str]`, `probe_port_protocols(host: str, port: int, timeout: float = 1.2) -> tuple[list[str], str | None]`, `probe_l1(adapter: SystemAdapter, candidate_ports: Iterable[tuple[str, int]] = (), handshake_timeout: float = 1.2) -> L1Result`.
  - `proxylens.probes.l2_proxy_layers`: `parse_wpad_flag(raw_bytes: bytes | None) -> bool | None`, `parse_netsh_winhttp(output: str) -> tuple[list[ProxyEndpoint], list[str]]`, `probe_l2(adapter: SystemAdapter) -> L2Result`.

- [ ] **Step 1: Write failing tests in `tests/test_probes_l1_l2.py`**

```python
# Test cases to write:
# 1. test_l1_parses_tasklist_csv_and_netstat_ipv4_ipv6_without_powershell:
#    Verify FakeAdapter fails if "powershell" is called; verifies xray.exe on 127.0.0.1:10808
#    and [::1]:10808 plus non-proxy python.exe on 127.0.0.1:7890 are accurately mapped.
# 2. test_l1_real_loopback_socks5_http_and_tarpit_handshakes:
#    Spin up temporary local TCP servers: (a) responds b"\x05\x00" to SOCKS5 greeting,
#    (b) responds b"HTTP/1.1 400 Bad Request\r\n" / CONNECT response to HTTP probe,
#    (c) tarpit socket that accepts and sleeps 5s -> completes within <= 0.5s with timeout error.
# 3. test_l2_parses_wininet_pac_wpad_short_blob_and_chinese_winhttp:
#    - DefaultConnectionSettings of len 5 returns wpad_enabled=None (fail-closed, no IndexError).
#    - DefaultConnectionSettings with byte[8] & 0x08 returns wpad_enabled=True.
#    - AutoConfigURL="http://127.0.0.1:10809/pac" captured in pac_url.
#    - Chinese netsh output ("当前 WinHTTP 代理服务器设置:\n    直接访问(没有代理服务器)。")
#      and English ("Proxy Server(s) :  127.0.0.1:10809") both parse accurately.
# 4. test_l2_collects_env_git_npm_pip_wsl2_and_flags_credentials:
#    Verify HKCU/process env var with "http://u:p@127.0.0.1:7890" has raw_redacted="http://***@127.0.0.1:7890"
#    and has_credentials=True; verify .npmrc, pip.ini, git config, and .wslconfig parsing.
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m unittest tests.test_probes_l1_l2 -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `l1_process_port.py` and `l2_proxy_layers.py`**

In `l1_process_port.py`, use `tasklist /fo csv /nh` and `netstat -ano -p tcp` + `netstat -ano -p tcpv6` via `adapter.run_command` (strictly zero PowerShell). Run concurrent bounded protocol handshakes (`SOCKS5` greeting `\x05\x01\x00` expecting `resp[:1] == b"\x05"` and 2 bytes; HTTP proxy probe sending `GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n` or `CONNECT` check distinguishing proxy responses from connection-refused/non-HTTP noise; when both succeed, report `["http", "socks5", "mixed"]`). In `l2_proxy_layers.py`, read all 7 layers (`wininet`, `winhttp`, `env`, `git`, `npm`, `pip`, `wsl2`) cleanly with `sanitize.py`, preserving `scope` and `has_credentials`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m unittest tests.test_probes_l1_l2 -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add proxylens/probes/ tests/test_probes_l1_l2.py
git commit -m "feat: add fast PowerShell-free L1 process/port handshake and L2 7-layer matrix probes"
```

---

### Task 3: L3 TUN/Routing, L4 DNS/Fake-IP/Hosts, & L5 Clock/TUN-Aware Connectivity Probes

**Files:**
- Create: `proxylens/probes/l3_tun_routing.py`
- Create: `proxylens/probes/l4_dns_hosts.py`
- Create: `proxylens/probes/l5_clock_connect.py`
- Test: `tests/test_probes_l3_l5.py`

**Interfaces:**
- Consumes: `proxylens.models`, `proxylens.sanitize`, `proxylens.sysadapter.SystemAdapter`.
- Produces:
  - `proxylens.probes.l3_tun_routing`: `probe_l3(adapter: SystemAdapter, timeout: float = 3.0) -> L3Result`.
  - `proxylens.probes.l4_dns_hosts`: `is_fake_ip(ip: str) -> bool`, `parse_hosts_file(text: str) -> dict`, `probe_l4(adapter: SystemAdapter, tun_active: bool, domains: Sequence[str] = ("www.baidu.com", "github.com", "www.cloudflare.com"), timeout: float = 2.0) -> L4Result`.
  - `proxylens.probes.l5_clock_connect`: `DEFAULT_DIRECT_TARGETS: tuple[str, ...]`, `DEFAULT_PROXY_TARGETS: tuple[str, ...]`, `parse_sntp_response(packet: bytes, now_ts: float) -> float`, `probe_clock_drift(timeout: float = 2.0, sntp_fn=None, http_date_fn=None) -> ClockDriftResult`, `probe_url_via_proxy(url: str, proxy_endpoint: ProxyEndpoint, timeout: float = 3.5) -> TargetProbeResult`, `probe_url_direct(url: str, timeout: float = 3.5, via_tun_label: bool = False) -> TargetProbeResult`, `probe_l5(active_proxy: ProxyEndpoint | None, tun_owns_default_route: bool, proxy_targets: Sequence[str] | None = None, direct_targets: Sequence[str] | None = None, no_direct_baseline: bool = False, timeout: float = 3.5, ...) -> L5Result`.

- [ ] **Step 1: Write failing tests in `tests/test_probes_l3_l5.py`**

```python
# Test cases to write:
# 1. test_l3_parses_combined_powershell_json_and_detects_tun_tailscale_conflict:
#    Mock single PowerShell JSON containing Ethernet, sing-tun (metric 5, 0.0.0.0/0),
#    Tailscale (metric 15, 0.0.0.0/0), and 198.18.0.0/15 route -> asserts tun_active=True,
#    tun_owns_default_route=True, has_fake_ip_route=True, len(metric_conflicts) >= 1.
# 2. test_l4_detects_fake_ip_stale_when_tun_inactive_and_hosts_localhost_ipv6:
#    Mock hosts with "::1 localhost" before "127.0.0.1 localhost" and DNS resolving
#    github.com -> "198.18.0.42" with tun_active=False -> asserts fake_ip_stale=True.
# 3. test_l5_sntp_drift_thresholds_and_http_date_fallback:
#    Verify 30s -> "ok", 75s -> "warn", 120s -> "error"; verify HTTP Date fallback when UDP fails.
# 4. test_l5_socks5_atyp03_and_http_connect_proxy_probe_against_local_mock:
#    Run real local loopback mock HTTP proxy & mock SOCKS5 server (validating ATYP=0x03 domain
#    addressing) and verify probe_url_via_proxy returns structured ok/error without hanging.
# 5. test_l5_tun_aware_topology_labels_os_route_and_honors_no_direct_baseline:
#    With tun_owns_default_route=True and active_proxy=None -> probes labeled "os_default_route_via_tun";
#    with no_direct_baseline=True -> domestic direct targets skipped completely.
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m unittest tests.test_probes_l3_l5 -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `l3_tun_routing.py`, `l4_dns_hosts.py`, and `l5_clock_connect.py`**

In `l3_tun_routing.py`, issue ONE combined read-only PowerShell command emitting JSON for `adapters`, `interfaces`, and `routes` (handling single-object vs list JSON from PowerShell `ConvertTo-Json`). In `l4_dns_hosts.py`, check `ipaddress.IPv4Address(ip) in ipaddress.IPv4Network("198.18.0.0/15")` and parse `hosts` cleanly. In `l5_clock_connect.py`, implement stdlib SNTP (RFC 4330, 48-byte packet, NTP epoch `2208988800`), HTTP `Date` fallback, pure-stdlib SOCKS5 (`\x05\x01\x00` + `\x05\x01\x00\x03<len><host><port>`) and HTTP `CONNECT` tunneling over `ssl.create_default_context()`, supporting non-loopback LAN proxies and TUN-aware path labeling (`direct`, `via_proxy`, `os_default_route_via_tun`). Wrap all I/O in strict timeouts and concurrent futures.

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m unittest tests.test_probes_l3_l5 -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add proxylens/probes/l3_tun_routing.py proxylens/probes/l4_dns_hosts.py proxylens/probes/l5_clock_connect.py tests/test_probes_l3_l5.py
git commit -m "feat: add L3 TUN/routing, L4 DNS/Fake-IP, and L5 clock/TUN-aware connectivity probes"
```

---

### Task 4: Deterministic 11-Rule Root-Cause Analyzer & Concurrent Runner

**Files:**
- Create: `proxylens/analyzer.py`
- Create: `proxylens/runner.py`
- Test: `tests/test_analyzer.py`

**Interfaces:**
- Consumes: `proxylens.models`, `proxylens.probes.l1_process_port`..`l5_clock_connect`, `proxylens.sysadapter.SystemAdapter`.
- Produces:
  - `proxylens.analyzer`: `analyze_report(l1: L1Result, l2: L2Result, l3: L3Result | None, l4: L4Result | None, l5: L5Result | None) -> tuple[list[Finding], list[FixActionSpec]]`.
  - `proxylens.runner`: `run_diagnose(adapter: SystemAdapter | None = None, proxy_override: str | None = None, proxy_targets: Sequence[str] | None = None, direct_targets: Sequence[str] | None = None, no_direct_baseline: bool = False, overall_timeout: float = 8.0) -> DiagnosticReport`, `run_layers_fast(adapter: SystemAdapter | None = None) -> DiagnosticReport`, `run_probe_url(url: str, adapter: SystemAdapter | None = None, proxy_override: str | None = None) -> dict`.

- [ ] **Step 1: Write failing tests in `tests/test_analyzer.py`**

```python
# Test cases covering ALL 11 rules + runner behavior:
# 1. test_rule1_zombie_system_proxy_and_dead_loopback_pac
# 2. test_rule2_proxy_port_hijacked_by_non_proxy_process
# 3. test_rule3_system_proxy_port_mismatch
# 4. test_rule4_clock_drift_critical_over_90s
# 5. test_rule5_fake_ip_stale_cache_when_tun_off
# 6. test_rule6_terminal_browser_split_offers_sync_git
# 7. test_rule7_stale_tool_proxy_splits_autofix_vs_manual_only:
#    - HKCU dead loopback without creds -> FixActionSpec(safe_auto=True)
#    - .npmrc / pip.ini / HKLM / non-loopback corporate / credentialed HKCU -> manual only, never safe_auto
# 8. test_rule8_wpad_conflict_with_manual_proxy
# 9. test_rule9_tun_vpn_route_conflict
# 10. test_rule10_wsl2_localhost_isolation
# 11. test_rule11_upstream_node_fault_non_tun_vs_tun_outage_vs_no_direct_baseline:
#    - Non-TUN: domestic ok + proxy intl fail -> blames upstream node, NOT local config
#    - TUN active + all fail -> blames TUN route stall/loop, NEVER says ISP physical outage
# 12. test_runner_fast_layers_skips_l3_l5_and_full_diagnose_runs_l3_l5_concurrently
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m unittest tests.test_analyzer -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `analyzer.py` and `runner.py`**

Implement all 11 deterministic rules in `analyzer.py`, sorting `Finding` by `critical` > `warning` > `info` and emitting matching `FixActionSpec` items strictly aligned with the 6 whitelisted IDs (annotating blocked reasons for non-loopback or credential-bearing entries). In `runner.py`, execute L2 → L1 quickly first (so candidate ports are known), then fan out L3 + L4 + L5 concurrently under a bounded `ThreadPoolExecutor` respecting `overall_timeout <= 8.0s`, always returning a Tier 1 sanitized `DiagnosticReport`. `run_layers_fast()` runs only L2 + L1 (with `0.8s` handshake timeout) and leaves L3/L4/L5 as `None`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m unittest tests.test_analyzer -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add proxylens/analyzer.py proxylens/runner.py tests/test_analyzer.py
git commit -m "feat: add 11-rule deterministic root-cause analyzer and concurrent runner"
```

---

### Task 5: Snapshot-Backed Reversible Safe Fixer (`fixer.py`)

**Files:**
- Create: `proxylens/fixer.py`
- Test: `tests/test_fixer.py`

**Interfaces:**
- Consumes: `proxylens.models`, `proxylens.sanitize`, `proxylens.sysadapter.SystemAdapter`, `proxylens.runner.run_layers_fast`.
- Produces:
  - `proxylens.fixer`: `ALLOWED_FIX_IDS: frozenset[str]`, `default_snapshot_dir() -> Path`, `list_snapshots(snapshot_dir: Path | None = None) -> list[dict]`, `apply_fix(action_id: str, adapter: SystemAdapter, report: DiagnosticReport, snapshot_dir: Path | None = None) -> FixExecutionResult`, `rollback_snapshot(snapshot_path: Path, adapter: SystemAdapter) -> FixExecutionResult`.

- [ ] **Step 1: Write failing tests in `tests/test_fixer.py`**

```python
# Test cases:
# 1. test_rejects_unknown_action_id_and_refuses_non_loopback_proxy:
#    Attempting clear_zombie_sysproxy when ProxyServer is "192.168.1.2:7890" returns ok=False
#    without mutating adapter state.
# 2. test_refuses_credential_bearing_env_or_git_proxy_zero_creds_on_disk:
#    HKCU HTTP_PROXY="http://user:pass@127.0.0.1:7890" -> apply_fix("clear_stale_env_proxy")
#    refuses mutation and writes zero snapshot files containing "pass".
# 3. test_clear_zombie_sysproxy_handles_both_proxy_enable_and_loopback_pac_and_rolls_back:
#    Verify snapshot written atomically before mutation, ProxyEnable -> 0, AutoConfigURL -> "",
#    broadcast_proxy_refresh called, and rollback_snapshot restores exact original values.
# 4. test_disable_wpad_clears_0x08_bit_and_fails_closed_on_short_blob:
#    Byte[8] 0x09 -> 0x01 and rolls back to 0x09; 4-byte blob -> refuses without writing.
# 5. test_clear_stale_git_proxy_and_sync_git_proxy_and_flush_dns_with_rollback
# 6. test_aborts_mutation_if_snapshot_write_fails
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m unittest tests.test_fixer -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `proxylens/fixer.py`**

Enforce `ALLOWED_FIX_IDS` strictly (`clear_zombie_sysproxy`, `disable_wpad`, `flush_dns`, `clear_stale_env_proxy`, `clear_stale_git_proxy`, `sync_git_proxy_to_active`). Validate loopback-only scope and `has_credentials == False` before building the rollback payload. Atomically write JSON snapshot (`tmp` file + `os.replace`) before invoking any adapter mutation; fail immediately if snapshot persistence raises `OSError`. Implement exact inverse restoration in `rollback_snapshot()`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m unittest tests.test_fixer -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add proxylens/fixer.py tests/test_fixer.py
git commit -m "feat: add snapshot-backed loopback-only reversible fixer with zero-credential guard"
```

---

### Task 6: Offline Two-Tier Sanitized HTML Report & Secured Localhost Web Workbench

**Files:**
- Create: `proxylens/report_html.py`
- Create: `proxylens/web_assets.py`
- Create: `proxylens/web.py`
- Create: `启动体检台.bat`
- Test: `tests/test_report_and_web.py`

**Interfaces:**
- Consumes: `proxylens.models.DiagnosticReport`, `proxylens.sanitize.sanitize_report_dict`, `proxylens.runner.run_diagnose`, `proxylens.fixer`.
- Produces:
  - `proxylens.report_html`: `render_offline_html(report: DiagnosticReport | dict, share_safe: bool = True) -> str`.
  - `proxylens.web`: `ProxyLensWebServer` (wrapping `ThreadingHTTPServer` bound strictly to `("127.0.0.1", port)`, exposing `.port`, `.token`, `.url`, `.serve_forever()`, `.shutdown()`), `create_web_server(port: int = 0, adapter: SystemAdapter | None = None, snapshot_dir: Path | None = None, diagnose_fn=None) -> ProxyLensWebServer`.

- [ ] **Step 1: Write failing tests in `tests/test_report_and_web.py`**

```python
# Test cases:
# 1. test_offline_html_has_no_external_cdn_and_respects_share_safe_redaction:
#    Render HTML with share_safe=True -> assert no <script src="http or <link href="http,
#    assert username/hostname/internal domain scrubbed, Chinese findings rendered, valid HTML escaping.
# 2. test_web_server_binds_only_127_0_0_1_and_injects_csrf_token:
#    Start server on port 0, GET / -> 200 HTML containing server.token.
# 3. test_web_post_rejects_missing_token_foreign_origin_and_spoofed_host:
#    POST /api/fix with (a) no X-ProxyLens-Token, (b) Origin: https://evil.example,
#    (c) Host: evil.example -> all return 403 and never invoke fixer.
# 4. test_web_api_diagnose_export_fix_and_rollback_happy_path:
#    With valid Host + X-ProxyLens-Token -> POST /api/diagnose, GET /api/export/html?share_safe=1,
#    POST /api/fix, GET /api/snapshots, POST /api/rollback all return 200 JSON/HTML cleanly.
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m unittest tests.test_report_and_web -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `report_html.py`, `web_assets.py`, `web.py`, and `启动体检台.bat`**

Build a crisp, engineering-grade light-theme Chinese diagnostic workbench UI (pure inline CSS + JS, zero external fonts/CDNs) displaying: top status summary & duration, prioritized root-cause Finding cards with plain-Chinese explanations & evidence, 7-layer proxy configuration comparison matrix table, L1/L3/L4/L5 collapsible detail cards, selectable safe-fix checklist with snapshot history & rollback buttons, and one-click offline HTML download (defaulting `share_safe=1`「分享脱敏导出」with optional toggle). Enforce `127.0.0.1` bind, `secrets.token_urlsafe(32)` CSRF token, strict `Host` whitelist (`127.0.0.1:<port>`, `localhost:<port>`), and same-origin `Origin` check on all `POST` endpoints.

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m unittest tests.test_report_and_web -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add proxylens/report_html.py proxylens/web_assets.py proxylens/web.py 启动体检台.bat tests/test_report_and_web.py
git commit -m "feat: add self-contained offline HTML report and CSRF-protected localhost web workbench"
```

---

### Task 7: CLI, Strictly Read-Only stdio MCP Server, Packaging Script & Documentation

**Files:**
- Create: `proxylens/cli.py`
- Create: `proxylens/mcp_server.py`
- Create: `scripts/build_exe.ps1`
- Create: `README.md`
- Test: `tests/test_mcp_server.py`
- Test: `tests/test_cli.py`

**Interfaces:**
- Consumes: `proxylens.runner`, `proxylens.fixer`, `proxylens.report_html`, `proxylens.web`, `proxylens.sanitize`.
- Produces:
  - `proxylens.cli`: `build_parser() -> argparse.ArgumentParser`, `main(argv: list[str] | None = None) -> int`.
  - `proxylens.mcp_server`: `READONLY_TOOLS: list[dict]`, `McpServer(diagnose_fn, layers_fn, probe_url_fn)`, `McpServer.handle_message(msg: dict) -> dict | None`, `McpServer.serve_streams(stdin_bin, stdout_bin)`.

- [ ] **Step 1: Write failing tests in `tests/test_mcp_server.py` and `tests/test_cli.py`**

```python
# tests/test_mcp_server.py:
# 1. test_mcp_initialize_and_tools_list_exposes_exactly_3_readonly_tools:
#    Assert tool names == {"proxylens_diagnose", "proxylens_check_layers", "proxylens_probe_url"}.
# 2. test_mcp_supports_both_newline_jsonrpc_and_content_length_framing_with_clean_stdout:
#    Feed framed messages into serve_streams(BytesIO, BytesIO); parse every stdout response cleanly.
# 3. test_mcp_rejects_unknown_or_write_tool_calls:
#    Calling "proxylens_apply_fix" returns JSON-RPC error / isError=True without side effects.
#
# tests/test_cli.py:
# 1. test_cli_check_json_and_html_share_safe_flags
# 2. test_cli_layers_fast_subcommand
# 3. test_cli_fix_list_and_apply_requires_yes_or_confirmation
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_mcp_server tests.test_cli -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `cli.py`, `mcp_server.py`, `scripts/build_exe.ps1`, and `README.md`**

In `cli.py`, wire `check`, `layers`, `web`, `fix`, `snapshots`, `rollback`, and `mcp` subcommands with clean UTF-8 Windows console handling and human-readable + `--json` + `--html` (`--share-safe`) outputs. In `mcp_server.py`, support both newline-delimited JSON-RPC (standard MCP stdio) and `Content-Length:` framed JSON-RPC cleanly on binary stdin/stdout, logging any internal diagnostics exclusively to `stderr`, exposing only the 3 read-only tools. Write `scripts/build_exe.ps1` (optional PyInstaller build template) and thorough Chinese `README.md` (including Antigravity / Claude / Codex `mcp_config.json` snippet).

- [ ] **Step 4: Run full test suite and real Windows read-only smoke verification**

Run:
- `python -m unittest discover -s tests -v` (Expected: 100% PASS)
- `python -m proxylens layers --json` (Expected: valid JSON, exits 0, completes fast, zero credentials)
- `python -m proxylens check` (Expected: valid 6-layer Chinese report on current machine, exits 0, completes within ≤ 8s, zero mutations)

- [ ] **Step 5: Commit**

```bash
git add proxylens/cli.py proxylens/mcp_server.py scripts/build_exe.ps1 README.md tests/test_mcp_server.py tests/test_cli.py
git commit -m "feat: add CLI, read-only stdio MCP server, packaging script, and docs"
```
