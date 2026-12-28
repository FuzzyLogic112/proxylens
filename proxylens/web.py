"""Secured localhost-only HTTP workbench server for ProxyLens."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import threading
from typing import Any
from urllib.parse import parse_qs, urlsplit

from proxylens.fixer import apply_fix, default_snapshot_dir, list_snapshots, rollback_snapshot
from proxylens.models import DiagnosticReport
from proxylens.report_html import render_offline_html
from proxylens.runner import run_diagnose
from proxylens.sanitize import sanitize_report_dict
from proxylens.sysadapter import SystemAdapter, WindowsSystemAdapter
from proxylens.web_assets import render_web_ui

BIND_HOST = "127.0.0.1"
MAX_BODY_BYTES = 64 * 1024

_CSP_HEADER = (
    "default-src 'none'; "
    "script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class _ProxyLensHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, workbench: ProxyLensWebServer) -> None:
        self.workbench = workbench
        super().__init__((BIND_HOST, port), _ProxyLensRequestHandler)


class _ProxyLensRequestHandler(BaseHTTPRequestHandler):
    server: _ProxyLensHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        payload: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _check_host(self) -> bool:
        wb = self.server.workbench
        hosts = self.headers.get_all("Host")
        if not hosts or len(hosts) != 1:
            self._send_json(403, {"error": "Forbidden: missing or invalid Host header"})
            return False
        host_val = hosts[0].strip().lower()
        allowed = {f"127.0.0.1:{wb.port}", f"localhost:{wb.port}"}
        if wb.port == 80:
            allowed.update({"127.0.0.1", "localhost"})
        if host_val not in allowed:
            self._send_json(403, {"error": "Forbidden: invalid Host header"})
            return False
        return True

    def _check_post_security(self) -> bool:
        wb = self.server.workbench
        origins = self.headers.get_all("Origin")
        if origins:
            if len(origins) != 1:
                self._send_json(403, {"error": "Forbidden: invalid Origin header"})
                return False
            origin_val = origins[0].strip().lower()
            allowed_origins = {f"http://127.0.0.1:{wb.port}", f"http://localhost:{wb.port}"}
            if wb.port == 80:
                allowed_origins.update({"http://127.0.0.1", "http://localhost"})
            if origin_val not in allowed_origins:
                self._send_json(403, {"error": "Forbidden: foreign Origin header"})
                return False

        tokens = self.headers.get_all("X-ProxyLens-Token")
        if not tokens or len(tokens) != 1:
            self._send_json(403, {"error": "Forbidden: missing X-ProxyLens-Token"})
            return False
        if not hmac.compare_digest(tokens[0].encode("utf-8"), wb.token.encode("utf-8")):
            self._send_json(403, {"error": "Forbidden: invalid X-ProxyLens-Token"})
            return False
        return True

    def _read_json_body(self) -> tuple[dict[str, Any] | None, bool]:
        if self.headers.get("Transfer-Encoding"):
            self._send_json(400, {"error": "Transfer-Encoding is not supported"})
            return None, False
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or not raw_len.strip():
            return {}, True
        try:
            length = int(raw_len.strip())
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return None, False
        if length < 0:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return None, False
        if length > MAX_BODY_BYTES:
            self._send_json(413, {"error": "Request body exceeds 64 KiB limit"})
            return None, False
        if length == 0:
            return {}, True

        raw = self.rfile.read(length)
        if len(raw) != length:
            self._send_json(400, {"error": "Incomplete request body"})
            return None, False
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json(400, {"error": "Malformed JSON body"})
            return None, False
        if not isinstance(decoded, dict):
            self._send_json(400, {"error": "JSON body must be an object"})
            return None, False
        return decoded, True

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        wb = self.server.workbench
        parsed = urlsplit(self.path)
        route = parsed.path

        if route == "/":
            page = render_web_ui(wb.token).encode("utf-8")
            self._send_bytes(
                200,
                "text/html; charset=utf-8",
                page,
                extra_headers={"Content-Security-Policy": _CSP_HEADER},
            )
            return

        if route == "/favicon.ico":
            ico_bytes = wb.get_favicon_bytes()
            if ico_bytes:
                self._send_bytes(200, "image/x-icon", ico_bytes)
            else:
                self._send_bytes(204, "image/x-icon", b"")
            return

        if route == "/api/report":
            report_dict = wb.get_or_run_report_dict()
            self._send_json(200, report_dict)
            return

        if route == "/api/snapshots":
            self._send_json(200, {"snapshots": wb.list_snapshots()})
            return

        if route == "/api/export/html":
            params = parse_qs(parsed.query, keep_blank_values=True)
            share_param = params.get("share_safe", ["1"])[0]
            share_safe = share_param != "0"
            report_dict = wb.get_or_run_report_dict()
            doc = render_offline_html(report_dict, share_safe=share_safe).encode("utf-8")
            self._send_bytes(
                200,
                "text/html; charset=utf-8",
                doc,
                extra_headers={
                    "Content-Disposition": 'attachment; filename="proxylens-report.html"',
                },
            )
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        if not self._check_post_security():
            return
        body, ok = self._read_json_body()
        if not ok or body is None:
            return

        wb = self.server.workbench
        route = urlsplit(self.path).path

        if route == "/api/diagnose":
            proxy_opt = body.get("proxy")
            targets_opt = body.get("targets")
            direct_opt = body.get("direct_targets")
            no_direct_opt = body.get("no_direct_baseline", False)

            if proxy_opt is not None and not isinstance(proxy_opt, str):
                self._send_json(400, {"error": "proxy must be a string or null"})
                return
            if targets_opt is not None and (
                not isinstance(targets_opt, list) or not all(isinstance(x, str) for x in targets_opt)
            ):
                self._send_json(400, {"error": "targets must be a list of strings or null"})
                return
            if direct_opt is not None and (
                not isinstance(direct_opt, list) or not all(isinstance(x, str) for x in direct_opt)
            ):
                self._send_json(400, {"error": "direct_targets must be a list of strings or null"})
                return
            if not isinstance(no_direct_opt, bool):
                self._send_json(400, {"error": "no_direct_baseline must be a boolean"})
                return

            report_dict = wb.run_and_cache_diagnose(
                proxy_override=proxy_opt,
                proxy_targets=targets_opt,
                direct_targets=direct_opt,
                no_direct_baseline=no_direct_opt,
            )
            self._send_json(200, report_dict)
            return

        if route == "/api/fix":
            action_id = body.get("action_id")
            if not isinstance(action_id, str) or not action_id.strip():
                self._send_json(400, {"error": "action_id must be a non-empty string"})
                return
            payload = wb.execute_fix(action_id.strip())
            self._send_json(200, payload)
            return

        if route == "/api/rollback":
            snapshot_path = body.get("snapshot_path")
            resolved, err_status, err_msg = wb.validate_snapshot_path(snapshot_path)
            if err_status is not None or resolved is None:
                self._send_json(err_status or 400, {"error": err_msg or "Invalid snapshot_path"})
                return
            payload = wb.execute_rollback(resolved)
            self._send_json(200, payload)
            return

        self._send_json(404, {"error": "Not found"})


class ProxyLensWebServer:
    """Secured localhost workbench wrapping ``ThreadingHTTPServer`` on ``127.0.0.1``."""

    def __init__(
        self,
        port: int = 0,
        adapter: SystemAdapter | None = None,
        snapshot_dir: Path | None = None,
        diagnose_fn: Callable[..., DiagnosticReport] | None = None,
    ) -> None:
        self._adapter: SystemAdapter = adapter or WindowsSystemAdapter()
        self._snapshot_dir: Path = (
            Path(snapshot_dir) if snapshot_dir is not None else default_snapshot_dir()
        )
        self._diagnose_fn: Callable[..., DiagnosticReport] = diagnose_fn or run_diagnose
        self._token: str = secrets.token_urlsafe(32)
        self._lock = threading.Lock()
        self._latest_report: DiagnosticReport | None = None
        self._latest_dict: dict[str, Any] | None = None
        self._httpd = _ProxyLensHTTPServer(port, self)

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def server_address(self) -> tuple[str, int]:
        return (str(self._httpd.server_address[0]), int(self._httpd.server_address[1]))

    @property
    def token(self) -> str:
        return self._token

    @property
    def url(self) -> str:
        return f"http://{BIND_HOST}:{self.port}"

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def shutdown(self) -> None:
        self._httpd.shutdown()

    def server_close(self) -> None:
        self._httpd.server_close()

    def _run_diagnose_locked(
        self,
        *,
        proxy_override: str | None = None,
        proxy_targets: list[str] | None = None,
        direct_targets: list[str] | None = None,
        no_direct_baseline: bool = False,
    ) -> tuple[DiagnosticReport, dict[str, Any]]:
        report = self._diagnose_fn(
            adapter=self._adapter,
            proxy_override=proxy_override,
            proxy_targets=proxy_targets,
            direct_targets=direct_targets,
            no_direct_baseline=no_direct_baseline,
        )
        raw = report.to_dict() if isinstance(report, DiagnosticReport) else dict(report)
        safe_dict = sanitize_report_dict(raw, share_safe=False)
        self._latest_report = report
        self._latest_dict = safe_dict
        return report, safe_dict

    def get_or_run_report_dict(self) -> dict[str, Any]:
        with self._lock:
            if self._latest_dict is None:
                _, safe_dict = self._run_diagnose_locked()
                return safe_dict
            return self._latest_dict

    def run_and_cache_diagnose(
        self,
        *,
        proxy_override: str | None = None,
        proxy_targets: list[str] | None = None,
        direct_targets: list[str] | None = None,
        no_direct_baseline: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            _, safe_dict = self._run_diagnose_locked(
                proxy_override=proxy_override,
                proxy_targets=proxy_targets,
                direct_targets=direct_targets,
                no_direct_baseline=no_direct_baseline,
            )
            return safe_dict

    def get_favicon_bytes(self) -> bytes | None:
        import sys

        candidates: list[Path] = []
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.append(Path(meipass) / "packaging" / "app.ico")
        candidates.append(Path(__file__).resolve().parent.parent / "packaging" / "app.ico")
        for cand in candidates:
            if cand.is_file():
                try:
                    return cand.read_bytes()
                except OSError:
                    return None
        return None

    def list_snapshots(self) -> list[dict[str, Any]]:
        return list_snapshots(self._snapshot_dir)

    def validate_snapshot_path(self, raw_path: Any) -> tuple[Path | None, int | None, str | None]:
        """Ensure ``raw_path`` resolves strictly to a ``.json`` file inside ``snapshot_dir``."""
        if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
            return None, 400, "无效的 snapshot_path 参数"
        base_dir = self._snapshot_dir.resolve()
        candidate = Path(raw_path)
        if not candidate.is_absolute():
            try:
                rel_resolved = (base_dir / candidate).resolve(strict=False)
                rel_resolved.relative_to(base_dir)
            except (OSError, ValueError):
                return None, 403, "禁止访问快照目录以外的路径"
            return None, 400, "snapshot_path 必须为快照目录内的绝对路径"
        if candidate.is_symlink():
            return None, 403, "拒绝通过符号链接回滚快照"
        try:
            resolved = candidate.resolve(strict=False)
            resolved.relative_to(base_dir)
        except (OSError, ValueError):
            return None, 403, "禁止访问快照目录以外的路径"
        if resolved == base_dir or resolved.suffix.lower() != ".json":
            return None, 400, "snapshot_path 必须指向快照目录内的 .json 文件"
        if resolved.is_dir():
            return None, 400, "snapshot_path 不能为目录"
        return resolved, None, None

    def execute_fix(self, action_id: str) -> dict[str, Any]:
        with self._lock:
            if self._latest_report is None:
                self._run_diagnose_locked()
            assert self._latest_report is not None
            result = apply_fix(
                action_id,
                self._adapter,
                self._latest_report,
                snapshot_dir=self._snapshot_dir,
            )
            if result.ok:
                self._run_diagnose_locked()
            return {
                "result": sanitize_report_dict(asdict(result), share_safe=False),
                "report": self._latest_dict,
                "snapshots": list_snapshots(self._snapshot_dir),
            }

    def execute_rollback(self, snapshot_path: Path) -> dict[str, Any]:
        with self._lock:
            result = rollback_snapshot(snapshot_path, self._adapter)
            if result.ok:
                self._run_diagnose_locked()
            elif self._latest_dict is None:
                self._run_diagnose_locked()
            return {
                "result": sanitize_report_dict(asdict(result), share_safe=False),
                "report": self._latest_dict,
                "snapshots": list_snapshots(self._snapshot_dir),
            }


def create_web_server(
    port: int = 0,
    adapter: SystemAdapter | None = None,
    snapshot_dir: Path | None = None,
    diagnose_fn: Callable[..., DiagnosticReport] | None = None,
) -> ProxyLensWebServer:
    """Create a secured localhost-only ``ProxyLensWebServer`` instance."""
    return ProxyLensWebServer(
        port=port,
        adapter=adapter,
        snapshot_dir=snapshot_dir,
        diagnose_fn=diagnose_fn,
    )
